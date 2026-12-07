/**
 * Provider adapters for the read-only agent bridge (`cli-bridge-core.mjs`): hardcoded read-only argv per CLI,
 * child-env secret stripping, output normalization, and fallback classification. Requests only contribute
 * validated values (model, prompts, schema, turn budget), never flags.
 */
import { spawn } from 'node:child_process'

export const CLI_BRIDGE_PROVIDERS = Object.freeze(['claude', 'codex', 'gemini'])
/** Read-only built-in tools granted to `claude`; nothing that executes, edits, writes, or fetches. */
export const CLAUDE_READ_ONLY_TOOLS = 'Read,Grep,Glob'

/** Upper bound on buffered child stdout/stderr per mission (protects the host from runaway output). */
const MAX_CHILD_OUTPUT_BYTES = 8 * 1024 * 1024
export const DEFAULT_KILL_GRACE_MS = 2_000
export const TURNS = Object.freeze({ min: 1, max: 30, fallback: 12 })
/** Exact child-env names that are Kovo-internal or unrelated secrets (CLI-native auth env is kept). */
const STRIPPED_ENV_NAMES = new Set([
  'OPENROUTER_API_KEY',
  'GITHUB_TOKEN',
  'GH_TOKEN',
  'POSTHOG_API_KEY',
])
const STRIPPED_ENV_PREFIXES = ['KOVO_', 'OPENROUTER_']
/** Fixed stub `-p` value for gemini; the real (system + user) prompt always travels on stdin. */
const GEMINI_STDIN_PROMPT = 'Follow the instructions provided on stdin.'
const RATE_LIMIT_RE = /\b(rate[ _-]?limit(ed)?|quota|usage limit|too many requests|429)\b/i

/** @param {unknown} value @param {{ min: number, max: number, fallback: number }} range */
export function clampInt(value, range) {
  const n = typeof value === 'number' && Number.isFinite(value) ? Math.trunc(value) : range.fallback
  return Math.min(range.max, Math.max(range.min, n))
}

/** @param {Record<string, string | undefined>} env */
function sanitizeChildEnv(env) {
  /** @type {Record<string, string>} */
  const out = {}
  for (const [key, value] of Object.entries(env)) {
    if (typeof value !== 'string') continue
    if (STRIPPED_ENV_NAMES.has(key) || STRIPPED_ENV_PREFIXES.some(p => key.startsWith(p))) continue
    out[key] = value
  }
  return out
}

/**
 * Build the hardcoded read-only argv for one provider. The request never contributes flags, only
 * validated values (model, prompts, schema, turn budget).
 * @param {{ provider: string, model?: string, systemPrompt: string, userPrompt: string,
 *   outputJsonSchema?: Record<string, unknown>, maxTurns?: number, cwd: string,
 *   env?: Record<string, string | undefined>, bin?: string }} input
 */
export function buildProviderSpawnSpec(input) {
  const { provider, model, systemPrompt, userPrompt, outputJsonSchema, cwd } = input
  const env = sanitizeChildEnv(input.env ?? process.env)
  const maxTurns = clampInt(input.maxTurns, TURNS)
  /** @type {string[]} */
  let args
  let stdin = userPrompt
  if (provider === 'claude') {
    args = [
      '-p',
      '--restricted',
      '--tools',
      CLAUDE_READ_ONLY_TOOLS,
      '--permission-mode',
      'plan',
      '--output-format',
      'json',
    ]
    args.push(
      '--strict-mcp-config',
      '--mcp-config',
      '{"mcpServers":{}}',
      '--settings',
      '{"sandbox":{"enabled":true}}',
    )
    args.push('--no-session-persistence', '--max-turns', String(maxTurns))
    if (systemPrompt) args.push('--append-system-prompt', systemPrompt)
    if (model) args.push('--model', model)
    if (outputJsonSchema) args.push('--json-schema', JSON.stringify(outputJsonSchema))
  } else if (provider === 'codex') {
    args = ['exec', '--sandbox', 'read-only', '--json', '--skip-git-repo-check']
    if (model) args.push('--model', model)
    args.push('-')
    stdin = joinPrompt(systemPrompt, userPrompt, outputJsonSchema)
  } else if (provider === 'gemini') {
    args = [
      '-p',
      GEMINI_STDIN_PROMPT,
      '--output-format',
      'json',
      '--sandbox',
      '--approval-mode',
      'default',
    ]
    if (model) args.push('--model', model)
    stdin = joinPrompt(systemPrompt, userPrompt, outputJsonSchema)
  } else {
    throw new Error(`unsupported provider: ${String(provider)}`)
  }
  return Object.freeze({
    provider,
    bin: input.bin ?? provider,
    args: Object.freeze(args),
    stdin,
    options: Object.freeze({
      cwd,
      env,
      shell: false,
      detached: true,
      stdio: /** @type {const} */ (['pipe', 'pipe', 'pipe']),
    }),
  })
}

/** @param {string} systemPrompt @param {string} userPrompt @param {Record<string, unknown> | undefined} schema */
function joinPrompt(systemPrompt, userPrompt, schema) {
  const parts = [systemPrompt, userPrompt]
  if (schema)
    parts.push(
      `Reply with ONLY one JSON value matching this JSON Schema:\n${JSON.stringify(schema)}`,
    )
  return parts.filter(Boolean).join('\n\n')
}
/** @param {unknown} err */
export function isMissingFsError(err) {
  const code = /** @type {{ code?: string }} */ (err)?.code
  return code === 'ENOENT' || code === 'EACCES' || code === 'ENOTDIR'
}

/** @param {string} text */
export function parseJsonLoose(text) {
  const trimmed = text.trim()
  const fenced = /^```(?:json)?\s*\n([\s\S]*?)\n```$/.exec(trimmed)
  try {
    return { ok: true, value: JSON.parse(fenced ? fenced[1] : trimmed) }
  } catch {
    return { ok: false, value: undefined }
  }
}

/**
 * Normalize provider stdout into `{ text, json?, usage, refusal, rateLimited, isError }`.
 * @param {string} provider @param {string} stdout
 */
function parseProviderOutput(provider, stdout) {
  if (provider === 'codex') {
    let text = ''
    let isError = false
    let errorText = ''
    /** @type {{ inputTokens?: number, outputTokens?: number }} */
    const usage = {}
    for (const line of stdout.split('\n')) {
      if (!line.trim()) continue
      const ev = parseJsonLoose(line)
      if (!ev.ok || !ev.value || typeof ev.value !== 'object') return null
      const e = ev.value
      if (
        e.type === 'item.completed' &&
        e.item?.type === 'agent_message' &&
        typeof e.item.text === 'string'
      )
        text = e.item.text
      if (e.type === 'turn.completed' && e.usage) {
        usage.inputTokens = numOr(e.usage.input_tokens)
        usage.outputTokens = numOr(e.usage.output_tokens)
      }
      if (e.type === 'turn.failed' || e.type === 'error') {
        isError = true
        errorText = String(e.error?.message ?? e.message ?? '')
      }
    }
    return {
      text,
      usage,
      refusal: false,
      rateLimited: RATE_LIMIT_RE.test(errorText),
      isError,
      structured: undefined,
    }
  }
  const env = parseJsonLoose(stdout)
  if (!env.ok || !env.value || typeof env.value !== 'object') return null
  const v = env.value
  if (provider === 'claude') {
    const text = typeof v.result === 'string' ? v.result : ''
    const isError =
      v.is_error === true || (typeof v.subtype === 'string' && v.subtype.startsWith('error'))
    return {
      text,
      structured: v.structured_output,
      usage: {
        inputTokens: numOr(v.usage?.input_tokens),
        outputTokens: numOr(v.usage?.output_tokens),
        costUsd: numOr(v.total_cost_usd),
      },
      refusal: v.stop_reason === 'refusal',
      rateLimited: isError && RATE_LIMIT_RE.test(text),
      isError,
    }
  }
  const text = typeof v.response === 'string' ? v.response : ''
  const errText = v.error ? String(v.error.message ?? v.error) : ''
  let inputTokens = 0
  let outputTokens = 0
  for (const m of Object.values(v.stats?.models ?? {})) {
    inputTokens += numOr(/** @type {any} */ (m)?.tokens?.prompt) ?? 0
    outputTokens += numOr(/** @type {any} */ (m)?.tokens?.candidates) ?? 0
  }
  return {
    text,
    structured: undefined,
    usage: { inputTokens, outputTokens },
    refusal: false,
    rateLimited: RATE_LIMIT_RE.test(errText),
    isError: Boolean(v.error),
  }
}

/** @param {unknown} n */
function numOr(n) {
  return typeof n === 'number' && Number.isFinite(n) ? n : undefined
}

/**
 * Spawn one read-only mission and classify its outcome. Never throws for child failures.
 * @param {ReturnType<typeof buildProviderSpawnSpec>} spec
 * @param {{ timeoutMs: number, killGraceMs: number, hasSchema: boolean, track: Set<import('node:child_process').ChildProcess> }} ctl
 */
export function runProviderMission(spec, ctl) {
  return new Promise(resolve => {
    /** @type {Buffer[]} */
    const out = []
    let outBytes = 0
    let errTail = ''
    let timedOut = false
    let overflow = false
    let settled = false
    /** @type {NodeJS.Timeout | undefined} */
    let killTimer
    const child = spawn(spec.bin, spec.args, spec.options)
    ctl.track.add(child)
    const killGroup = (/** @type {NodeJS.Signals} */ signal) => {
      if (child.pid === undefined) return
      try {
        process.kill(-child.pid, signal)
      } catch (err) {
        if (/** @type {{ code?: string }} */ (err)?.code !== 'ESRCH') throw err
      }
    }
    const terminate = () => {
      killGroup('SIGTERM')
      killTimer = setTimeout(() => killGroup('SIGKILL'), ctl.killGraceMs)
    }
    const timer = setTimeout(() => {
      timedOut = true
      terminate()
    }, ctl.timeoutMs)
    const finish = (/** @type {Record<string, unknown>} */ result) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (killTimer) clearTimeout(killTimer)
      ctl.track.delete(child)
      resolve(result)
    }
    child.stdout?.on('data', chunk => {
      outBytes += chunk.length
      if (outBytes > MAX_CHILD_OUTPUT_BYTES) {
        if (!overflow) terminate()
        overflow = true
        return
      }
      out.push(chunk)
    })
    child.stderr?.on('data', chunk => {
      errTail = (errTail + chunk.toString('utf8')).slice(-4096)
    })
    // EPIPE when the CLI exits before draining stdin is classified by the exit code below.
    child.stdin?.on('error', () => undefined)
    child.on('error', err => {
      const code = /** @type {{ code?: string }} */ (err)?.code
      if (code === 'ENOENT' || code === 'EACCES')
        finish({ status: 'fallback', fallbackReason: 'cli_unavailable' })
      else finish({ status: 'error', error: `spawn_failed:${code ?? 'unknown'}` })
    })
    child.on('close', (exitCode, signal) => {
      if (timedOut) return finish({ status: 'fallback', fallbackReason: 'timeout' })
      if (overflow) return finish({ status: 'error', error: 'cli_output_too_large' })
      if (exitCode === 42) return finish({ status: 'fallback', fallbackReason: 'safety_stop' })
      const stdout = Buffer.concat(out).toString('utf8')
      finish(classifyOutput(spec.provider, stdout, errTail, exitCode, signal, ctl.hasSchema))
    })
    child.stdin?.end(spec.stdin)
  })
}

/**
 * @param {string} provider @param {string} stdout @param {string} stderrTail
 * @param {number | null} exitCode @param {NodeJS.Signals | null} signal @param {boolean} hasSchema
 */
function classifyOutput(provider, stdout, stderrTail, exitCode, signal, hasSchema) {
  const parsed = stdout.trim() ? parseProviderOutput(provider, stdout) : null
  if (parsed?.refusal)
    return { status: 'fallback', fallbackReason: 'safety_stop', usage: parsed.usage }
  if (parsed?.rateLimited || (exitCode !== 0 && RATE_LIMIT_RE.test(stderrTail))) {
    return { status: 'fallback', fallbackReason: 'rate_limited', usage: parsed?.usage }
  }
  if (exitCode !== 0 || parsed?.isError) {
    if (!parsed && exitCode === 0)
      return { status: 'fallback', fallbackReason: 'invalid_json_output' }
    return {
      status: 'error',
      error: signal ? `cli_killed_by_${signal}` : `cli_exit_${exitCode}`,
      usage: parsed?.usage,
    }
  }
  if (!parsed) return { status: 'fallback', fallbackReason: 'invalid_json_output' }
  /** @type {Record<string, unknown>} */
  const result = { status: 'ok', outputText: parsed.text, usage: parsed.usage }
  if (parsed.structured !== undefined && parsed.structured !== null) {
    result.outputJson = parsed.structured
    return result
  }
  const loose = parseJsonLoose(parsed.text)
  if (loose.ok) result.outputJson = loose.value
  else if (hasSchema)
    return { status: 'fallback', fallbackReason: 'invalid_json_output', usage: parsed.usage }
  return result
}
