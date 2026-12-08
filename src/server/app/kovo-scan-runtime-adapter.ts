/**
 * Live host binding of the `KovoScanRuntime` port (EXPERIMENT-HARNESS-ARCH b, closes Opus pre-merge review R1).
 *
 * Binds the host capability ports so `scripts/arena-race.ts` can drive
 * `KovoEngine.run(KovoScanRuntime, KovoEngineConfig)` end to end:
 *   - broker    — in-scope HTTP sender with a per-persona header / cookie / CSRF jar, bounded same-origin
 *                 redirect following (`redirect: 'manual'` per hop), and safe `> 2 MiB` truncation instead of
 *                 crashing on `EgressDeniedError('response_too_large')`; every exchange is recorded into a
 *                 run-scoped HMAC-signed `HostFactLog`, `CapturedWireVault`, and `LiveRoleDenialLedger`;
 *   - kernel    — the public confirmation-kernel facade (`createKernel().evaluateTerminalOracle`) for both
 *                 single-hop and v8 oracle families; the adapter never mints `confirmed: true` itself and only
 *                 forwards evidence refs recorded by this runtime's own fact log;
 *   - vault     — live vault templates (plus optional `--templates-json` seeds) + live role-denial pair count;
 *   - browser   — an injected Playwright-style page when attached, else an HTTP GET through the broker;
 *   - repo      — read-only, realpath-jailed slice reader + file lister (`null` in black-box runs);
 *   - llm       — real OpenRouter / OpenAI-compatible client (`responses` & `chat-completions`) backed by
 *                 `$KOVO_DATA_DIR` credentials, tracking exact `spendUsd`, enforcing `budgetUsd`, defaulting
 *                 `reasoning.effort` to `'medium'` (per-call overridable), omitting `max_output_tokens` /
 *                 `max_tokens` unless explicitly passed by the caller, bounded `429/5xx` retries, and
 *                 strictly single-stringified `tool_calls` arguments on turn 2+;
 *   - personas  — secret-free metadata for all configured authenticated personas plus `anonymous`;
 *   - telemetry — counter map, spend meter (including LLM spend), elapsed seconds.
 * The host owns disposal: `dispose()` clears every per-run store.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { readdir, readFile, realpath } from 'node:fs/promises'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'
import type {
  KovoScanRuntime,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeProveResult,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import {
  EgressDeniedError,
  egressFetch,
  egressRawHttp1,
  resolveAndValidateHost,
} from '../boundary/egress/gateway.ts'
import { CSRF_HEADER_NAMES, CapturedWireVault } from '../engine/captured-wire-vault.ts'
import { LiveRoleDenialLedger } from '../engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../host-fact-log.ts'
import { createKernel } from '../kernel/index.ts'
import { normalizeRole, resolvePersonaIdentity, roleRank } from '../oracle-invariants.ts'
import type { ImpactStep, RoleName } from '../oracle-invariants.ts'
import { privateModelProfiles } from '../runtime/llm/model-settings.ts'
import { Store } from '../store.ts'

/** Response header carrying the host fact-log exchange id an engine passes back as `kernel.prove` evidence. */
export const RUNTIME_EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
/** Response header set when an oversized (`> 2 MiB`) response body was safely truncated instead of throwing. */
export const RUNTIME_TRUNCATED_HEADER = 'x-kovo-truncated'

/** Static per-persona wire credentials (headers + cookies) and metadata (tenant + role). */
export interface RuntimePersonaWire {
  readonly headers?: Readonly<Record<string, string>>
  readonly cookies?: Readonly<Record<string, string>>
  readonly tenant?: string | null
  readonly role?: string | null
}

/** Secret-free persona descriptor exposed to engines on `rt.personas`. */
export interface RuntimePersonaSummary {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
}

/** The subset of a Playwright `Page` the browser port drives. */
export interface RuntimeBrowserPage {
  goto(url: string): Promise<{ status(): number } | null>
  title(): Promise<string>
}

export type RuntimeReasoningEffort = 'low' | 'medium' | 'high'

export interface RuntimeLlmToolCall {
  readonly id: string
  readonly type: 'function'
  readonly function: {
    readonly name: string
    /** Strictly single-stringified JSON object string. */
    readonly arguments: string
  }
}

export interface RuntimeLlmMessage {
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string | null
  readonly name?: string
  readonly tool_call_id?: string
  readonly tool_calls?: readonly RuntimeLlmToolCall[]
}

export interface RuntimeLlmToolDef {
  readonly type: 'function'
  readonly function: {
    readonly name: string
    readonly description: string
    readonly parameters: Readonly<Record<string, unknown>>
  }
}

export interface RuntimeLlmRequest {
  readonly messages: readonly RuntimeLlmMessage[]
  readonly tools?: readonly RuntimeLlmToolDef[]
  readonly toolChoice?: 'auto' | 'none' | 'required'
  readonly temperature?: number
  readonly maxOutputTokens?: number
  /** Defaults to `'medium'` (matching `defaultThinkingForRole('tactical')`); callers may request `'low'` or `'high'`. */
  readonly reasoningEffort?: RuntimeReasoningEffort
}

export interface RuntimeLlmUsage {
  readonly inputTokens: number
  readonly cachedInputTokens: number
  readonly outputTokens: number
  readonly costUsd: number
}

export interface RuntimeLlmResponse {
  readonly text: string
  readonly toolCalls: readonly RuntimeLlmToolCall[]
  readonly finishReason: string | null
  readonly usage: RuntimeLlmUsage
  readonly model: string
}

export interface RuntimeLlmPort {
  readonly model: string
  complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse>
  calls(): number
  spendUsd(): number
}

export interface RuntimeLlmProfileConfig {
  readonly endpoint: string
  readonly model: string
  readonly protocol: 'responses' | 'chat-completions'
  readonly apiKey: string
  readonly inputCostPerMtok: number
  readonly cachedInputCostPerMtok: number
  readonly outputCostPerMtok: number
  readonly reasoningEffort?: RuntimeReasoningEffort
}

export class LlmBudgetExceededError extends Error {
  readonly spendUsd: number
  readonly budgetUsd: number
  constructor(spendUsd: number, budgetUsd: number) {
    super(`LLM budget exhausted (spend=$${spendUsd.toFixed(4)} >= budget=$${budgetUsd.toFixed(4)})`)
    this.name = 'LlmBudgetExceededError'
    this.spendUsd = spendUsd
    this.budgetUsd = budgetUsd
  }
}

export interface HostedRepoPort {
  readonly rootDir: string
  readSlice(relPath: string, startLine: number, endLine: number): Promise<string>
  listFiles(prefix?: string): Promise<readonly string[]>
}

export interface KovoScanRuntimeOptions {
  /** In-scope target URL; the broker refuses every other origin (fail-closed). */
  readonly target: string
  readonly runId?: string
  readonly personas?: Readonly<Record<string, RuntimePersonaWire>>
  readonly fetchImpl?: typeof fetch
  /** Per-persona headless page; personas without one fall back to an HTTP GET through the broker. */
  readonly browserPages?: Readonly<Record<string, RuntimeBrowserPage>>
  /** Repository root for white-box runs; `null` / absent => black-box (`repo: null`). */
  readonly repoDir?: string | null
  /** Optional wire templates loaded from `--templates-json` to seed `vault.listTemplates()`. */
  readonly seedTemplates?: readonly RuntimeWireTemplate[]
  /** Hard USD budget enforced by the LLM port (optional). */
  readonly budgetUsd?: number
  /** Direct LLM port override (primarily for hermetic tests). */
  readonly llm?: RuntimeLlmPort | null
  /** Explicit LLM profile configuration (endpoint, model, protocol, API key, pricing). */
  readonly llmConfig?: RuntimeLlmProfileConfig | null
  /** Kovo data directory containing `kovo.sqlite` + `credentials/` for OpenRouter profile lookup. */
  readonly dataDir?: string | null
  /** Profile name/model filter when loading from `dataDir` (default `'OpenRouter'`). */
  readonly profileFilter?: string
  /** Injectable fetch implementation for the OpenRouter LLM client (for unit tests). */
  readonly llmFetchImpl?: typeof fetch
  /** Injectable sleep implementation for bounded 429/5xx retry tests. */
  readonly llmSleepMs?: (ms: number) => Promise<void>
  /** Host LLM spend meter in USD; added to adapter-tracked LLM spend. */
  readonly spendMeter?: () => number
  readonly nowMs?: () => number
}

export interface HostedKovoScanRuntime extends KovoScanRuntime {
  readonly runId: string
  readonly personas: readonly RuntimePersonaSummary[]
  readonly llm: RuntimeLlmPort | null
  readonly repo: HostedRepoPort | null
  counters(): Readonly<Record<string, number>>
  dispose(): void
}

const TITLE_RE = /<title[^>]*>([^<]*)<\/title>/i
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024
const REDIRECT_HOP_DEPTH = 5
const LLM_RETRY_DEPTH = 3
const LLM_RETRY_BASE_MS = 400
const LLM_RETRY_MAX_MS = 8_000
const LLM_TIMEOUT_MS = 90_000
const REPO_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'tmp',
  'vendor',
])
const REPO_TEXT_EXT_RE =
  /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|rb|py|go|java|kt|php|rs|cs|erb|ejs|hbs|njk|twig|jinja2?|html|sql|graphql|gql|yaml|yml|json)$/i

function headersToRecord(h: Headers): Record<string, string> {
  const out: Record<string, string> = {}
  h.forEach((v, k) => {
    if (k !== 'set-cookie') out[k] = v
  })
  return out
}

function incomingHeadersToRecord(
  h: Readonly<Record<string, string | string[] | undefined>>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(h)) {
    const lower = k.toLowerCase()
    if (lower === 'set-cookie' || v === undefined) continue
    out[lower] = Array.isArray(v) ? v.join(', ') : v
  }
  return out
}

function cookieHeader(jar: ReadonlyMap<string, string>): string | null {
  return jar.size === 0 ? null : [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
}

function absorbSetCookiesFromLines(jar: Map<string, string>, lines: readonly string[]): void {
  for (const line of lines) {
    const pair = line.split(';', 1)[0] ?? ''
    const eq = pair.indexOf('=')
    const [name, value] = [pair.slice(0, eq).trim(), pair.slice(eq + 1).trim()]
    if (eq > 0) void (value === '' ? jar.delete(name) : jar.set(name, value))
  }
}

function inferPrivilege(persona: string, explicitRole?: string | null): RoleName | null {
  if (explicitRole) return normalizeRole(explicitRole)
  if (persona === 'anonymous') return null
  return resolvePersonaIdentity({ handle: persona, roleLabel: persona }).role
}

function inferTenant(persona: string, explicitTenant?: string | null): string | null {
  if (explicitTenant !== undefined) return explicitTenant
  if (persona === 'anonymous') return null
  return resolvePersonaIdentity({ handle: persona, roleLabel: persona }).tenant
}

function truncateUtf8(body: string, maxBytes: number): { text: string; truncated: boolean } {
  const buf = Buffer.from(body, 'utf8')
  if (buf.byteLength <= maxBytes) return { text: body, truncated: false }
  return { text: buf.subarray(0, maxBytes).toString('utf8'), truncated: true }
}

/** Read lines `start..end` (1-based, inclusive) of a file inside `rootDir`; `null` when it resolves outside. */
async function readJailedSlice(rootDir: string, relPath: string, start: number, end: number) {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) {
    throw new RangeError(`repo.readSlice needs 1-based start <= end (got ${start}..${end})`)
  }
  const root = await realpath(resolve(rootDir))
  const abs = await realpath(resolve(root, relPath))
  const rel = relative(root, abs)
  if (rel.startsWith('..') || isAbsolute(rel)) return null
  return (await readFile(abs, 'utf8'))
    .split('\n')
    .slice(start - 1, end)
    .join('\n')
}

async function listJailedFiles(rootDir: string, prefix?: string): Promise<string[]> {
  const root = await realpath(resolve(rootDir))
  const startAbs = prefix ? resolve(root, prefix) : root
  const resolvedStart = await realpath(startAbs).catch(() => null)
  if (!resolvedStart) return []
  const startRel = relative(root, resolvedStart)
  if (startRel.startsWith('..') || isAbsolute(startRel)) return []
  const out: string[] = []
  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true }).catch(() => [])
    for (const ent of entries) {
      if (REPO_SKIP_DIRS.has(ent.name)) continue
      const full = join(dir, ent.name)
      if (ent.isDirectory()) {
        await walk(full)
      } else if (ent.isFile() && REPO_TEXT_EXT_RE.test(ent.name)) {
        const rel = relative(root, full).split(sep).join('/')
        if (!rel.startsWith('..') && !isAbsolute(rel)) out.push(rel)
      }
    }
  }
  await walk(resolvedStart)
  return out.sort()
}

// ---------------------------------------------------------------------------
// OpenRouter / OpenAI-compatible LLM port
// ---------------------------------------------------------------------------

/**
 * Guarantee strictly single-stringified JSON object arguments for `tool_calls[].function.arguments`.
 * Unwraps accidental double-stringified JSON strings (`"{\"a\":1}"` -> `'{"a":1}'`) and stringifies
 * raw objects once, so turn 2+ replay never double-encodes tool call arguments.
 */
export function normalizeToolCallArguments(raw: unknown): string {
  if (raw === null || raw === undefined) return '{}'
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (trimmed === '') return '{}'
    try {
      const parsed: unknown = JSON.parse(trimmed)
      if (typeof parsed === 'string') {
        const inner = parsed.trim()
        if (inner.startsWith('{') || inner.startsWith('[')) {
          try {
            const innerParsed: unknown = JSON.parse(inner)
            if (innerParsed && typeof innerParsed === 'object') return JSON.stringify(innerParsed)
          } catch {
            return inner
          }
        }
        return JSON.stringify({ value: parsed })
      }
      if (parsed && typeof parsed === 'object') return JSON.stringify(parsed)
      return JSON.stringify({ value: parsed })
    } catch {
      return trimmed
    }
  }
  if (typeof raw === 'object') return JSON.stringify(raw)
  return JSON.stringify({ value: raw })
}

function normalizeToolCalls(
  calls: readonly RuntimeLlmToolCall[] | undefined,
): RuntimeLlmToolCall[] {
  if (!calls || calls.length === 0) return []
  return calls.map((c, idx) => ({
    id: c.id || `call_${idx + 1}`,
    type: 'function',
    function: {
      name: c.function.name,
      arguments: normalizeToolCallArguments(c.function.arguments),
    },
  }))
}

function buildChatCompletionsPayload(
  config: RuntimeLlmProfileConfig,
  req: RuntimeLlmRequest,
): Record<string, unknown> {
  const effort = req.reasoningEffort ?? config.reasoningEffort ?? 'medium'
  const messages = req.messages.map(m => {
    if (m.role === 'assistant' && m.tool_calls && m.tool_calls.length > 0) {
      return {
        role: 'assistant',
        content: m.content ?? null,
        tool_calls: normalizeToolCalls(m.tool_calls),
      }
    }
    if (m.role === 'tool') {
      return {
        role: 'tool',
        tool_call_id: m.tool_call_id ?? '',
        content: m.content ?? '',
      }
    }
    return {
      role: m.role,
      content: m.content ?? '',
      ...(m.name ? { name: m.name } : {}),
    }
  })
  return {
    model: config.model,
    messages,
    ...(req.maxOutputTokens !== undefined ? { max_tokens: req.maxOutputTokens } : {}),
    reasoning: { effort },
    ...(req.temperature !== undefined ? { temperature: req.temperature } : {}),
    ...(req.tools && req.tools.length > 0
      ? { tools: req.tools, tool_choice: req.toolChoice ?? 'auto' }
      : {}),
  }
}

function buildResponsesPayload(
  config: RuntimeLlmProfileConfig,
  req: RuntimeLlmRequest,
): Record<string, unknown> {
  const effort = req.reasoningEffort ?? config.reasoningEffort ?? 'medium'
  const input: Record<string, unknown>[] = []
  for (const m of req.messages) {
    if (m.role === 'tool') {
      input.push({
        type: 'function_call_output',
        call_id: m.tool_call_id ?? '',
        output: m.content ?? '',
      })
      continue
    }
    if (m.role === 'assistant' && m.tool_calls && m.tool_calls.length > 0) {
      if (m.content) input.push({ role: 'assistant', content: m.content })
      for (const tc of normalizeToolCalls(m.tool_calls)) {
        input.push({
          type: 'function_call',
          call_id: tc.id,
          name: tc.function.name,
          arguments: tc.function.arguments,
        })
      }
      continue
    }
    input.push({ role: m.role, content: m.content ?? '' })
  }
  const tools = (req.tools ?? []).map(t => ({
    type: 'function',
    name: t.function.name,
    description: t.function.description,
    parameters: t.function.parameters,
  }))
  return {
    model: config.model,
    input,
    ...(req.maxOutputTokens !== undefined ? { max_output_tokens: req.maxOutputTokens } : {}),
    reasoning: { effort },
    ...(req.temperature !== undefined ? { temperature: req.temperature } : {}),
    ...(tools.length > 0 ? { tools, tool_choice: req.toolChoice ?? 'auto' } : {}),
  }
}

function computeUsageUsd(
  config: RuntimeLlmProfileConfig,
  usageRaw: Record<string, unknown> | undefined,
): RuntimeLlmUsage {
  const inputTokens = Number(usageRaw?.input_tokens ?? usageRaw?.prompt_tokens ?? 0) || 0
  const outputTokens = Number(usageRaw?.output_tokens ?? usageRaw?.completion_tokens ?? 0) || 0
  const inputDetails = (usageRaw?.input_tokens_details ?? usageRaw?.prompt_tokens_details) as
    | Record<string, unknown>
    | undefined
  const cachedInputTokens = Number(inputDetails?.cached_tokens ?? 0) || 0
  const uncachedInput = Math.max(0, inputTokens - cachedInputTokens)
  const providerCost = usageRaw?.cost
  const computedCost =
    (uncachedInput * config.inputCostPerMtok +
      cachedInputTokens * config.cachedInputCostPerMtok +
      outputTokens * config.outputCostPerMtok) /
    1_000_000
  const costUsd =
    typeof providerCost === 'number' && Number.isFinite(providerCost) && providerCost >= 0
      ? providerCost
      : computedCost
  return { inputTokens, cachedInputTokens, outputTokens, costUsd }
}

function parseResponsesBody(
  config: RuntimeLlmProfileConfig,
  body: Record<string, unknown>,
): RuntimeLlmResponse {
  const output = Array.isArray(body.output) ? body.output : []
  const textParts: string[] = []
  const toolCalls: RuntimeLlmToolCall[] = []
  for (const item of output) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    if (rec.type === 'function_call') {
      toolCalls.push({
        id: String(rec.call_id ?? rec.id ?? `call_${toolCalls.length + 1}`),
        type: 'function',
        function: {
          name: String(rec.name ?? ''),
          arguments: normalizeToolCallArguments(rec.arguments),
        },
      })
    } else if (rec.type === 'message' && Array.isArray(rec.content)) {
      for (const part of rec.content) {
        if (!part || typeof part !== 'object') continue
        const p = part as Record<string, unknown>
        if (typeof p.text === 'string') textParts.push(p.text)
      }
    }
  }
  if (textParts.length === 0 && typeof body.output_text === 'string')
    textParts.push(body.output_text)
  return {
    text: textParts.join('\n').trim(),
    toolCalls,
    finishReason: typeof body.status === 'string' ? body.status : null,
    usage: computeUsageUsd(config, body.usage as Record<string, unknown> | undefined),
    model: typeof body.model === 'string' ? body.model : config.model,
  }
}

function parseChatCompletionsBody(
  config: RuntimeLlmProfileConfig,
  body: Record<string, unknown>,
): RuntimeLlmResponse {
  const choices = Array.isArray(body.choices) ? body.choices : []
  const first = (choices[0] ?? {}) as Record<string, unknown>
  const message = (first.message ?? {}) as Record<string, unknown>
  const rawCalls = Array.isArray(message.tool_calls) ? message.tool_calls : []
  const toolCalls: RuntimeLlmToolCall[] = rawCalls.map((c, idx) => {
    const rec = (c ?? {}) as Record<string, unknown>
    const fn = (rec.function ?? {}) as Record<string, unknown>
    return {
      id: String(rec.id ?? `call_${idx + 1}`),
      type: 'function',
      function: {
        name: String(fn.name ?? ''),
        arguments: normalizeToolCallArguments(fn.arguments),
      },
    }
  })
  return {
    text: typeof message.content === 'string' ? message.content.trim() : '',
    toolCalls,
    finishReason: typeof first.finish_reason === 'string' ? first.finish_reason : null,
    usage: computeUsageUsd(config, body.usage as Record<string, unknown> | undefined),
    model: typeof body.model === 'string' ? body.model : config.model,
  }
}

function parseRetryAfterMs(headerVal: string | null, attempt: number): number {
  if (headerVal) {
    const secs = Number(headerVal)
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.min(LLM_RETRY_MAX_MS, Math.max(LLM_RETRY_BASE_MS, Math.round(secs * 1000)))
    }
  }
  return Math.min(LLM_RETRY_MAX_MS, LLM_RETRY_BASE_MS * 2 ** attempt)
}

/**
 * Load an enabled OpenRouter (or filter-matching) model profile from `$KOVO_DATA_DIR` through Kovo's
 * canonical `Store` + `privateModelProfiles` loader (preserving HMAC credential pin verification).
 * Returns `null` if no matching enabled profile exists. Never logs or returns secrets in errors.
 */
export function resolveOpenRouterProfileFromDataDir(
  dataDir: string,
  profileFilter = 'OpenRouter',
): RuntimeLlmProfileConfig | null {
  const resolvedDir = resolve(dataDir)
  if (!existsSync(join(resolvedDir, 'kovo.sqlite'))) return null
  const store = new Store(resolvedDir)
  try {
    const profiles = privateModelProfiles(store)
    if (profiles.length === 0) return null
    const needle = profileFilter.trim().toLowerCase()
    const matching = needle
      ? profiles.filter(
          p =>
            p.name.toLowerCase().includes(needle) ||
            p.model.toLowerCase().includes(needle) ||
            p.endpoint.toLowerCase().includes(needle),
        )
      : profiles
    const picked = matching[0] ?? profiles[0]
    if (!picked) return null
    const protocol: 'responses' | 'chat-completions' =
      picked.protocol === 'responses' ? 'responses' : 'chat-completions'
    const reasoningEffort: RuntimeReasoningEffort =
      picked.thinkingLevel === 'low' ||
      picked.thinkingLevel === 'medium' ||
      picked.thinkingLevel === 'high'
        ? picked.thinkingLevel
        : 'medium'
    return {
      endpoint: picked.endpoint.replace(/\/+$/, ''),
      model: picked.model,
      protocol,
      apiKey: picked.key,
      inputCostPerMtok: picked.inputCostPerMtok,
      cachedInputCostPerMtok: picked.cachedInputCostPerMtok,
      outputCostPerMtok: picked.outputCostPerMtok,
      reasoningEffort,
    }
  } finally {
    store.close()
  }
}

export function createOpenRouterLlmPort(
  config: RuntimeLlmProfileConfig,
  opts: {
    readonly budgetUsd?: number
    readonly fetchImpl?: typeof fetch
    readonly sleepMs?: (ms: number) => Promise<void>
    readonly onCall?: (usage: RuntimeLlmUsage) => void
    readonly onRetry?: (status: number, attempt: number) => void
    readonly onBudgetExhausted?: () => void
  } = {},
): RuntimeLlmPort {
  const endpointBase = config.endpoint.replace(/\/+$/, '')
  const endpointUrl =
    config.protocol === 'responses'
      ? `${endpointBase}/responses`
      : `${endpointBase}/chat/completions`
  const endpointOrigin = new URL(endpointUrl).origin
  const llmFetch: typeof fetch =
    opts.fetchImpl ??
    ((input, init) =>
      egressFetch(input instanceof Request ? input.url : input, init, {
        allowedOrigins: [endpointOrigin],
        followRedirects: false,
        timeoutMs: LLM_TIMEOUT_MS,
      }))
  const sleep = opts.sleepMs ?? ((ms: number) => new Promise<void>(done => setTimeout(done, ms)))
  let callCount = 0
  let totalSpendUsd = 0

  return {
    model: config.model,
    calls: () => callCount,
    spendUsd: () => totalSpendUsd,
    async complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse> {
      if (opts.budgetUsd !== undefined && totalSpendUsd >= opts.budgetUsd) {
        opts.onBudgetExhausted?.()
        throw new LlmBudgetExceededError(totalSpendUsd, opts.budgetUsd)
      }
      const payload =
        config.protocol === 'responses'
          ? buildResponsesPayload(config, req)
          : buildChatCompletionsPayload(config, req)
      const headers: Record<string, string> = {
        authorization: `Bearer ${config.apiKey}`,
        'content-type': 'application/json',
        'http-referer': 'https://kovo.sh',
        'x-title': 'Kovo Defensive Scanner',
      }
      let lastErr: Error | null = null
      for (let attempt = 0; attempt <= LLM_RETRY_DEPTH; attempt += 1) {
        let res: Response
        try {
          res = await llmFetch(endpointUrl, {
            method: 'POST',
            headers,
            body: JSON.stringify(payload),
            redirect: 'manual',
          })
        } catch (err) {
          lastErr = err instanceof Error ? err : new Error(String(err))
          if (attempt < LLM_RETRY_DEPTH) {
            opts.onRetry?.(0, attempt + 1)
            await sleep(parseRetryAfterMs(null, attempt))
            continue
          }
          throw lastErr
        }
        if (res.status === 429 || (res.status >= 500 && res.status <= 599)) {
          const retryDelay = parseRetryAfterMs(res.headers.get('retry-after'), attempt)
          lastErr = new Error(`LLM upstream returned HTTP ${res.status}`)
          if (attempt < LLM_RETRY_DEPTH) {
            opts.onRetry?.(res.status, attempt + 1)
            await sleep(retryDelay)
            continue
          }
          throw lastErr
        }
        if (!res.ok) {
          throw new Error(`LLM upstream rejected request with HTTP ${res.status}`)
        }
        const parsed = (await res.json()) as Record<string, unknown>
        const out =
          config.protocol === 'responses'
            ? parseResponsesBody(config, parsed)
            : parseChatCompletionsBody(config, parsed)
        callCount += 1
        totalSpendUsd += out.usage.costUsd
        opts.onCall?.(out.usage)
        return out
      }
      throw lastErr ?? new Error('LLM request failed after retries')
    },
  }
}

// ---------------------------------------------------------------------------
// Single-hop proof receipt derivation from HostFactLog (never mints verdicts)
// ---------------------------------------------------------------------------

const AUTHZ_SINGLE_HOP_ORACLES = new Set(['bola', 'idor', 'bfla', 'authorization'])

function buildSingleHopProof(
  factLog: HostFactLog,
  origin: string,
  input: {
    readonly oracle: string
    readonly hypothesis: string
    readonly opId?: string
    readonly evidenceRefs: readonly string[]
  },
): {
  receipt: Record<string, unknown>
  armOverrides: Map<string, ImpactStep['arm']>
  attackerPersonas: string[]
} {
  const facts = factLog.orderedExchanges(input.evidenceRefs)
  const first = facts[0]
  const isStatus2xx = (s: number | null): boolean => s !== null && s >= 200 && s < 300
  const last2xx = [...facts].reverse().find(f => isStatus2xx(f.status)) ?? first
  const armOverrides = new Map<string, ImpactStep['arm']>()
  const okTenants = [
    ...new Set(facts.filter(f => isStatus2xx(f.status) && f.actorTenant).map(f => f.actorTenant!)),
  ]
  const resourceTenant = okTenants[0] ?? undefined
  const highRank = roleRank('admin') ?? 2
  const hasHighPrivControl = facts.some(
    f =>
      isStatus2xx(f.status) &&
      (roleRank(f.actorPrivilege) ?? -1) >= highRank &&
      (!resourceTenant || f.actorTenant === resourceTenant),
  )
  const attackerPersonas = new Set<string>()
  let hasProbe = false
  for (const f of facts) {
    const isAnon = !f.actor || f.actor === 'anonymous'
    if (isAnon) {
      armOverrides.set(f.exchangeId, 'control')
      continue
    }
    // Cross-tenant actor is ALWAYS the probe arm (even when it received 403/401 on a clean twin).
    if (resourceTenant && f.actorTenant && f.actorTenant !== resourceTenant) {
      armOverrides.set(f.exchangeId, 'probe')
      attackerPersonas.add(f.actor)
      hasProbe = true
      continue
    }
    // Lower-privilege actor in the same tenant is ALWAYS the probe arm when a privileged control exists.
    const actorRank = roleRank(f.actorPrivilege)
    if (hasHighPrivControl && actorRank !== null && actorRank < highRank) {
      armOverrides.set(f.exchangeId, 'probe')
      attackerPersonas.add(f.actor)
      hasProbe = true
      continue
    }
    armOverrides.set(f.exchangeId, 'control')
  }
  // Never promote an authorized control actor into a probe on authz oracles (fail closed on clean twins).
  if (!hasProbe && last2xx && !AUTHZ_SINGLE_HOP_ORACLES.has(input.oracle.toLowerCase())) {
    armOverrides.set(last2xx.exchangeId, 'probe')
    if (last2xx.actor && last2xx.actor !== 'anonymous') attackerPersonas.add(last2xx.actor)
  }
  return {
    receipt: {
      vulnClass: input.oracle,
      target: {
        origin,
        ...(last2xx?.method ? { method: last2xx.method } : {}),
        ...(last2xx?.pathAndQuery ? { pathAndQuery: last2xx.pathAndQuery } : {}),
      },
      exchangeIds: [...input.evidenceRefs],
      claimedDelta: input.hypothesis || `Verified ${input.oracle} on ${input.opId ?? origin}`,
      ...(resourceTenant ? { resourceTenant } : {}),
    },
    armOverrides,
    attackerPersonas: [...attackerPersonas],
  }
}

// ---------------------------------------------------------------------------
// Hosted KovoScanRuntime factory
// ---------------------------------------------------------------------------

function buildPersonaSummaries(
  personasMap: Readonly<Record<string, RuntimePersonaWire>>,
): readonly RuntimePersonaSummary[] {
  const list: RuntimePersonaSummary[] = Object.entries(personasMap).map(([id, wire]) => ({
    id,
    tenant: inferTenant(id, wire.tenant),
    role: inferPrivilege(id, wire.role) ?? wire.role ?? null,
    authenticated:
      Boolean(wire.headers && Object.keys(wire.headers).length > 0) ||
      Boolean(wire.cookies && Object.keys(wire.cookies).length > 0),
  }))
  if (!list.some(p => p.id === 'anonymous')) {
    list.push({ id: 'anonymous', tenant: null, role: null, authenticated: false })
  }
  return Object.freeze(list)
}

function resolveRuntimeLlm(
  opts: KovoScanRuntimeOptions,
  bump: (name: string, delta?: number) => void,
): RuntimeLlmPort | null {
  if (opts.llm !== undefined) return opts.llm
  const resolvedConfig =
    opts.llmConfig ??
    (opts.dataDir ? resolveOpenRouterProfileFromDataDir(opts.dataDir, opts.profileFilter) : null)
  if (!resolvedConfig) return null
  return createOpenRouterLlmPort(resolvedConfig, {
    ...(opts.budgetUsd !== undefined ? { budgetUsd: opts.budgetUsd } : {}),
    ...(opts.llmFetchImpl ? { fetchImpl: opts.llmFetchImpl } : {}),
    ...(opts.llmSleepMs ? { sleepMs: opts.llmSleepMs } : {}),
    onCall: () => bump('llm.calls'),
    onRetry: () => bump('llm.retries'),
    onBudgetExhausted: () => bump('llm.budget_exhausted'),
  })
}

async function executeSingleHop(params: {
  readonly fetchImpl: typeof fetch
  readonly usingDefaultEgress: boolean
  readonly egressPolicy: {
    readonly allowedOrigins: string[]
    readonly allowedPrivateHosts: string[]
    readonly followRedirects: false
    readonly maxResponseBytes: number
  }
  readonly url: URL
  readonly method: string
  readonly headers: Record<string, string>
  readonly body: string | undefined
}): Promise<{
  status: number
  respHeaders: Record<string, string>
  setCookies: string[]
  body: string
  truncated: boolean
}> {
  const { fetchImpl, usingDefaultEgress, egressPolicy, url, method, headers, body } = params
  try {
    const res = await fetchImpl(url, { method, headers, body, redirect: 'manual' })
    const rawBody = await res.text()
    const { text, truncated } = truncateUtf8(rawBody, MAX_RESPONSE_BYTES)
    const respHeaders = headersToRecord(res.headers)
    if (truncated) respHeaders[RUNTIME_TRUNCATED_HEADER] = '1'
    return {
      status: res.status,
      respHeaders,
      setCookies: res.headers.getSetCookie(),
      body: text,
      truncated,
    }
  } catch (err) {
    if (err instanceof EgressDeniedError && err.code === 'response_too_large') {
      if (usingDefaultEgress) {
        const validated = await resolveAndValidateHost(url.href, egressPolicy, method)
        const raw = await egressRawHttp1(validated.url, validated.addresses[0]!, {
          method,
          headers,
          body,
          readBody: true,
          maxBodyBytes: MAX_RESPONSE_BYTES,
        })
        const respHeaders = incomingHeadersToRecord(raw.headers)
        respHeaders[RUNTIME_TRUNCATED_HEADER] = 'response_too_large'
        const rawSetCookie = raw.headers['set-cookie']
        const setCookies = Array.isArray(rawSetCookie)
          ? rawSetCookie
          : rawSetCookie
            ? [rawSetCookie]
            : []
        return { status: raw.status, respHeaders, setCookies, body: raw.body, truncated: true }
      }
      return {
        status: 200,
        respHeaders: { [RUNTIME_TRUNCATED_HEADER]: 'response_too_large' },
        setCookies: [],
        body: '',
        truncated: true,
      }
    }
    throw err
  }
}

function createRuntimeRepoPort(
  repoDir: string | null,
  bump: (name: string, delta?: number) => void,
): HostedRepoPort | null {
  if (repoDir === null) return null
  return {
    rootDir: resolve(repoDir),
    readSlice: async (relPath, startLine, endLine) => {
      const slice = await readJailedSlice(repoDir, relPath, startLine, endLine)
      bump(slice === null ? 'repo.jail_refused' : 'repo.slices_read')
      if (slice === null)
        throw new Error(`repo.readSlice refused path outside the jail: ${relPath}`)
      return slice
    },
    listFiles: async (prefix?: string) => {
      bump('repo.list_files')
      return listJailedFiles(repoDir, prefix)
    },
  }
}

function createRuntimeKernelPort(deps: {
  readonly runId: string
  readonly origin: string
  readonly factLog: HostFactLog
  readonly recordedIds: ReadonlySet<string>
  readonly bump: (name: string, delta?: number) => void
}): KovoScanRuntime['kernel'] {
  const { runId, origin, factLog, recordedIds, bump } = deps
  const kernel = createKernel()
  const reject = (oracle: string, reasonCode: string): RuntimeProveResult => {
    bump(`kernel.rejected.${reasonCode}`)
    return { confirmed: false, oracle, reasonCode }
  }
  return {
    async prove(input) {
      bump('kernel.prove_calls')
      const v8Family = kernel.terminalOracles
        .listRegisteredV8Families()
        .find(f => f === input.oracle)
      const resolvedSpec =
        v8Family === undefined
          ? kernel.terminalOracles.resolveOracleSpec({ vulnClass: input.oracle })
          : null
      if (v8Family === undefined && resolvedSpec === null) {
        return reject(input.oracle, 'oracle_not_routable')
      }
      const refs = [...new Set(input.evidenceRefs)]
      if (refs.length === 0 || refs.some(r => !recordedIds.has(r))) {
        return reject(input.oracle, 'evidence_not_in_fact_log')
      }
      const res =
        v8Family !== undefined
          ? kernel.evaluateTerminalOracle(
              factLog,
              {
                kind: 'v8_family',
                family: v8Family,
                rawInput: {
                  hypothesis: input.hypothesis,
                  opId: input.opId ?? null,
                  exchangeIds: refs,
                },
              },
              { runId, allowedExchangeIds: new Set(refs) },
            )
          : (() => {
              const { receipt, armOverrides, attackerPersonas } = buildSingleHopProof(
                factLog,
                origin,
                { ...input, evidenceRefs: refs },
              )
              return kernel.evaluateTerminalOracle(
                factLog,
                { kind: 'single_hop', receipt, armOverrides },
                {
                  runId,
                  allowedExchangeIds: new Set(refs),
                  ...(attackerPersonas.length > 0 ? { attackerPersonas } : {}),
                },
              )
            })()
      if (!res.confirmed) return reject(input.oracle, 'kernel_rejected')
      bump('kernel.confirmed')
      const receiptId = `${runId}:${refs.join('+')}`
      // Relay the kernel's own verdict; the adapter never mints a constant confirmation.
      return { confirmed: res.confirmed, oracle: input.oracle, reasonCode: res.reason, receiptId }
    },
  }
}

export function createKovoScanRuntime(opts: KovoScanRuntimeOptions): HostedKovoScanRuntime {
  const targetUrl = new URL(opts.target)
  const origin = targetUrl.origin
  const runId = opts.runId ?? `rt-${randomUUID()}`
  // Default dialer is the canonical EgressGateway pinned to the in-scope origin (metadata blocked, manual redirects).
  const egressPolicy = {
    allowedOrigins: [origin],
    allowedPrivateHosts: [targetUrl.hostname],
    followRedirects: false as const,
    maxResponseBytes: MAX_RESPONSE_BYTES,
  }
  const usingDefaultEgress = opts.fetchImpl === undefined
  const fetchImpl: typeof fetch =
    opts.fetchImpl ??
    ((input, init) => egressFetch(input instanceof Request ? input.url : input, init, egressPolicy))
  const now = opts.nowMs ?? Date.now
  const startedMs = now()
  const personasMap = opts.personas ?? {}
  const personaSummaries = buildPersonaSummaries(personasMap)
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1): void => {
    counters.set(name, (counters.get(name) ?? 0) + delta)
  }
  const llm = resolveRuntimeLlm(opts, bump)
  const factLog = new HostFactLog({ signingKey: randomBytes(32).toString('hex'), runId })
  const recordedIds = new Set<string>()
  const vault = new CapturedWireVault()
  vault.bindRun(runId)
  const seedTemplates: readonly RuntimeWireTemplate[] = [...(opts.seedTemplates ?? [])]
  const ledger = new LiveRoleDenialLedger({ count: c => bump(c) })
  const cookieJars = new Map<string, Map<string, string>>()
  const csrfJars = new Map<string, Map<string, string>>()
  const jarFor = <V>(m: Map<string, Map<string, V>>, persona: string): Map<string, V> => {
    let jar = m.get(persona)
    if (!jar) m.set(persona, (jar = new Map()))
    return jar
  }
  let seq = 0
  let disposed = false

  async function send(persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> {
    if (disposed) throw new Error(`KovoScanRuntime ${runId} is disposed`)
    let currentUrl = new URL(req.url, targetUrl)
    if (currentUrl.origin !== origin) {
      bump('broker.off_scope_refused')
      throw new Error(`broker refused off-scope origin ${currentUrl.origin} (in scope: ${origin})`)
    }
    let currentMethod = req.method.toUpperCase()
    let currentBody = req.body
    const wire = personasMap[persona]
    const cookies = jarFor(cookieJars, persona)
    if (cookies.size === 0) {
      Object.entries(wire?.cookies ?? {}).forEach(([k, v]) => cookies.set(k, v))
    }
    const tenant = inferTenant(persona, wire?.tenant)
    const actorPrivilege = inferPrivilege(persona, wire?.role)
    let currentCustomHeaders: Record<string, string> = { ...req.headers }

    for (let hop = 0; hop <= REDIRECT_HOP_DEPTH; hop += 1) {
      const headers: Record<string, string> = { ...wire?.headers, ...currentCustomHeaders }
      const cookie = cookieHeader(cookies)
      if (cookie !== null && headers.cookie === undefined) headers.cookie = cookie
      if (!READ_METHODS.has(currentMethod)) {
        for (const [name, value] of jarFor(csrfJars, persona)) headers[name] ??= value
      }
      const exchangeId = `${runId}:x${++seq}`
      const startedAt = now()
      const res = await executeSingleHop({
        fetchImpl,
        usingDefaultEgress,
        egressPolicy,
        url: currentUrl,
        method: currentMethod,
        headers,
        body: currentBody,
      })
      if (res.truncated) bump('broker.response_truncated')
      absorbSetCookiesFromLines(cookies, res.setCookies)
      for (const name of CSRF_HEADER_NAMES) {
        const v = res.respHeaders[name]
        if (v) jarFor(csrfJars, persona).set(name, v)
      }
      const pathAndQuery = `${currentUrl.pathname}${currentUrl.search}`
      const status = res.status
      const common = {
        exchangeId,
        origin,
        method: currentMethod,
        pathAndQuery,
        status,
        requestHeaders: headers,
      }
      const requestBody = currentBody ?? null
      factLog.recordExchange({
        ...common,
        op: 'http',
        url: currentUrl.href,
        rawRequestBody: requestBody,
        responseHeaders: res.respHeaders,
        rawResponseBody: res.body,
        actor: persona,
        actorTenant: tenant,
        ...(actorPrivilege ? { actorPrivilege } : {}),
        startedAt,
        endedAt: now(),
      })
      recordedIds.add(exchangeId)
      const ledgerEx = {
        credKey: wire ? persona : null,
        tenant,
        requestBody,
        responseBody: res.body,
      }
      ledger.recordExchange({ ...common, ...ledgerEx, responseHeaders: res.respHeaders })
      vault.record({
        origin,
        method: currentMethod,
        path: pathAndQuery,
        requestHeaders: headers,
        requestBody: currentBody,
        responseStatus: status,
        responseHeaders: res.respHeaders,
        responseBody: res.body,
        personaLabel: persona,
        hostExchangeId: exchangeId,
      })
      bump('broker.exchanges')

      const location = res.respHeaders.location
      if (REDIRECT_STATUSES.has(status) && location && hop < REDIRECT_HOP_DEPTH) {
        let nextUrl: URL | null = null
        try {
          nextUrl = new URL(location, currentUrl)
        } catch {
          nextUrl = null
        }
        if (nextUrl && nextUrl.origin === origin) {
          bump('broker.redirects_followed')
          if (status === 303 || ((status === 301 || status === 302) && currentMethod === 'POST')) {
            currentMethod = 'GET'
            currentBody = undefined
            const cleaned: Record<string, string> = {}
            for (const [k, v] of Object.entries(currentCustomHeaders)) {
              const lower = k.toLowerCase()
              if (lower === 'content-type' || lower === 'content-length') continue
              cleaned[k] = v
            }
            currentCustomHeaders = cleaned
          }
          currentUrl = nextUrl
          continue
        }
        bump('broker.cross_origin_redirect_stopped')
      }

      return {
        status,
        headers: { ...res.respHeaders, [RUNTIME_EXCHANGE_ID_HEADER]: exchangeId },
        body: res.body,
      }
    }
    throw new Error(`broker exceeded redirect hop depth (${REDIRECT_HOP_DEPTH})`)
  }

  return {
    runId,
    personas: personaSummaries,
    llm,
    broker: { send, factLogCount: () => factLog.size },
    kernel: createRuntimeKernelPort({ runId, origin, factLog, recordedIds, bump }),
    vault: {
      listTemplates(limit?: number): readonly RuntimeWireTemplate[] {
        const seen = new Map<string, RuntimeWireTemplate>()
        for (const t of seedTemplates) {
          const key = `${t.method.toUpperCase()} ${t.pathTemplate}`
          if (!seen.has(key)) {
            seen.set(key, {
              method: t.method.toUpperCase(),
              pathTemplate: t.pathTemplate,
              opId: t.opId ?? key,
            })
          }
        }
        for (const f of vault.listTemplates(limit === undefined ? {} : { limit })) {
          const key = `${f.method} ${f.pathTemplate}`
          if (!seen.has(key)) {
            seen.set(key, { method: f.method, pathTemplate: f.pathTemplate, opId: f.operationKey })
          }
        }
        const all = [...seen.values()]
        return limit !== undefined && limit >= 0 ? all.slice(0, limit) : all
      },
      roleDenialCount: () => ledger.pairsRecorded,
    },
    browser: {
      async navigate(persona: string, url: string) {
        const page = opts.browserPages?.[persona]
        if (page) {
          const abs = new URL(url, targetUrl)
          if (abs.origin !== origin)
            throw new Error(`browser refused off-scope origin ${abs.origin}`)
          const res = await page.goto(abs.href)
          bump('browser.page_navigations')
          return { status: res?.status() ?? 0, title: await page.title() }
        }
        bump('browser.http_fallback')
        const res = await send(persona, { method: 'GET', url })
        const title = TITLE_RE.exec(res.body)?.[1]?.trim()
        return title ? { status: res.status, title } : { status: res.status }
      },
    },
    repo: createRuntimeRepoPort(opts.repoDir ?? null, bump),
    telemetry: {
      recordCounter: (name, delta = 1) => bump(name, delta),
      spendUsd: () => (opts.spendMeter?.() ?? 0) + (llm?.spendUsd() ?? 0),
      elapsedSec: () => (now() - startedMs) / 1000,
    },
    counters: () => Object.fromEntries([...counters].sort(([a], [b]) => a.localeCompare(b))),
    dispose(): void {
      if (disposed) return
      disposed = true
      vault.dispose()
      ledger.dispose()
      recordedIds.clear()
      cookieJars.clear()
      csrfJars.clear()
    },
  }
}
