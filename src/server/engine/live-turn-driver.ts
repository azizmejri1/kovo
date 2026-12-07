/**
 * V9-B2 Live Turn Driver — wraps `providerPool` + `ProviderCircuitBreakerRouter` for the Option 7
 * investigator loop with bounded per-turn stall timeouts (derived from `resolveProviderRuntimePolicy`
 * `noTokenWatchdogMs`, never the 180s worker ceiling) and full-turn failover across all candidate
 * profiles (including mid-stream SSE stalls after `start` / partial deltas).
 *
 * Provider health is RUN-scoped (`runProviderCircuit`): every parallel hunter / planner / asset turn of a
 * run shares one circuit, so a sibling's stall / 429 / repeated 5xx cools that profile for everyone. Each
 * failover hop re-routes through the shared circuit (a profile cooled mid-turn is skipped in 0ms), and a
 * stall trip preempts sibling attempts still waiting on the same profile without any streamed content.
 */
import type { JsonObject, Message, Tool } from '@earendil-works/pi-ai'
import {
  DEFAULT_NO_TOKEN_WATCHDOG_MS, FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS, overflowHalveWindow, providerOptionsFor,
  resolveProviderRuntimePolicy, resolveTurnTimeouts,
} from '../provider-runtime-policy.ts'
import { redact, type NamedSecret } from '../redact.ts'
import {
  ASSISTANT_TURN_TEXT_MAX_CHARS, ASSISTANT_TURN_THINKING_MAX_CHARS, resolveSwarmTurnWindow, resolveV9GlobalTurnBudget,
  TOOL_ARGUMENTS_ERROR_MAX_CHARS,
} from '../run-safety-budgets.ts'
import { recordProfileFailure, recordProfileSuccess, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { BudgetExceededError, classifyProviderFailure, ProviderFailureError, providerPool } from '../runtime/llm/provider.ts'
import type { Run, Store } from '../store.ts'
import { createKvPrefixGuard, decodeAssistantTurn, type KvPrefixTelemetry } from './branch-compaction.ts'
import { createCassetteRecorder } from './cassette.ts'
import type { ContextMessage } from './context-fork.ts'
import type { ContextTurnUsage } from './context-compactor.ts'
import { attachAssistantOutput, markTextOnlySettle } from './live-transcript-writer.ts'
import { estimatePromptTokens } from './prompt-budget.ts'
import { attachTurnUsage } from './swarm-worker.ts'
import { createHash } from 'node:crypto'
import { terminatedTurn, type InvestigatorAction, type Option7TurnDriver, type Option7TurnRequest } from './option7-coordinator.ts'
import type { ProviderCircuitFailureKind } from './provider-circuit-breaker.ts'
import { runProviderCircuit } from './run-provider-circuit.ts'
import { RUN_SANDBOX_SCRIPT_PI_TOOL } from './sandbox-repl.ts'
import { VERIFY_FINDING_PI_TOOL } from './tools/verify-finding.ts'
import { READ_CALL_CHAIN_TOOL } from './code-auditor-callchain-pack.ts'
import { EMIT_BLUEPRINT_TOOL } from './code-auditor-emit.ts'
import {
  HTTP_SEND_TOOL,
  INSPECT_EXCHANGE_TOOL,
  SPAWN_WORKER_TOOL,
  CLAIM_WORK_TOOL,
  REPO_SEARCH_TOOL,
  RECORD_RECIPE_TOOL,
  HMAC_SIGN_TOOL,
  RACE_BURST_TOOL,
  MINT_CANARY_TOOL,
  CHECK_CANARY_TOOL,
  BROWSER_VERIFY_TOOL,
  READ_SOURCE_TOOL,
  GREP_SOURCE_TOOL,
  REPO_BASH_TOOL,
  CODE_GRAPH_TOOL,
  COMPLETE_TOOL,
} from './tools/registry.ts'
import { readEngineRunConfig } from '../core/config/index.ts'

export interface V9TurnTimeoutOverrides {
  readonly firstEventTimeoutMs?: number
  readonly idleTimeoutMs?: number
  readonly totalTimeoutMs?: number
}

export interface V9TurnDriverMetrics {
  costUsd: number
  tokens: number
  terminationReason: 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'
  /** Immutable messages[0..1] KV-cache prefix telemetry (`kvPrefixHash`, `kvPrefixStable`, `kvPrefixMutations` must stay 0). */
  kvPrefix?: KvPrefixTelemetry
  /** Live-trace counters (C17-E2 `swarm.turn.assistant_text_preserved`: sent turns whose history replayed Flash's own prose). */
  traceCounters?: Record<string, number>
}

/** C17-E2 live-trace counter key. */
export const ASSISTANT_TEXT_PRESERVED_COUNTER = 'swarm.turn.assistant_text_preserved'
/** Live-trace counter: assistant prose / thinking / argumentsError fields clipped at their run-safety ceiling. */
export const ASSISTANT_OUTPUT_TRUNCATED_COUNTER = 'swarm.turn.assistant_output_truncated'

export interface V9TurnDriverDeps {
  readonly storage: Store
  readonly signal: AbortSignal
  readonly run: Run
  readonly pool: readonly ResolvedModelProfile[]
  /** Optional `'reasoning'` model pool for specialist auditors & Tier-2 `ProofSynthesizer` (falls back to `pool` if empty). */
  readonly reasoningPool?: readonly ResolvedModelProfile[]
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9TurnDriverMetrics
  readonly deadlineMs: number
  readonly maxDurationMs?: number
  /** Run USD ceiling scaling the global turn backstop (default: the run row's `budgetUsd`). */
  readonly budgetUsd?: number
  readonly turnTimeouts?: V9TurnTimeoutOverrides
  readonly checkRunLimit: () => V9TurnDriverMetrics['terminationReason'] | null
  readonly assertRunLimit: () => void
}

const ZERO_USAGE = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } }

/** True for empty-tool turns whose prompts must never poison normal exploration turns. */
export function isOneShotPlannerRequest(req: Pick<Option7TurnRequest, 'asset' | 'toolNames'>): boolean {
  return req.toolNames.length === 0
}

/**
 * Global v9 turn safety ceiling scaled to the run window AND USD budget (`resolveV9GlobalTurnBudget`) so the budget
 * and wall-clock deadline govern the run; omitting `budgetUsd` keeps the legacy duration-only curve.
 */
export function computeV9MaxGlobalTurns(maxDurationMs?: number, budgetUsd?: number): number {
  return resolveV9GlobalTurnBudget({
    ...(maxDurationMs !== undefined ? { maxDurationMs } : {}),
    ...(budgetUsd !== undefined ? { budgetUsd } : {}),
  }).maxTurns
}

/** Provider tool schemas (declared once in the tool registry; a static list so the seam guard resolves every name). */
export const OPTION7_PI_TOOLS: readonly Tool[] = [
  HTTP_SEND_TOOL,
  INSPECT_EXCHANGE_TOOL,
  RUN_SANDBOX_SCRIPT_PI_TOOL,
  VERIFY_FINDING_PI_TOOL,
  SPAWN_WORKER_TOOL,
  CLAIM_WORK_TOOL,
  REPO_SEARCH_TOOL,
  RECORD_RECIPE_TOOL,
  HMAC_SIGN_TOOL,
  RACE_BURST_TOOL,
  MINT_CANARY_TOOL,
  CHECK_CANARY_TOOL,
  BROWSER_VERIFY_TOOL,
  READ_SOURCE_TOOL,
  GREP_SOURCE_TOOL,
  REPO_BASH_TOOL,
  CODE_GRAPH_TOOL,
  READ_CALL_CHAIN_TOOL,
  EMIT_BLUEPRINT_TOOL,
  COMPLETE_TOOL,
]

/** Turn request with an explicit tool-surface mode (`expand: false` offers `toolNames` verbatim). */
export interface Option7SurfaceTurnRequest extends Option7TurnRequest { readonly expand?: boolean }
/** Static C17 surface: when any verification/probe tool is offered and `expand` is true, always include `inspect_exchange` + `verify_finding`. */
export function expandOption7ToolNames(toolNames: readonly string[], expand = true): string[] {
  const unique = [...new Set(toolNames)]
  if (!expand || unique.length === 0) return unique
  if (!unique.some(t => t === 'http_send' || t === 'run_sandbox_script' || t === 'verify_finding')) return unique
  return [...new Set([...unique, 'inspect_exchange', 'verify_finding'])]
}
/** Provider tool schemas offered on one turn (declared `OPTION7_PI_TOOLS` filtered by the turn surface; empty turn => none). */
export function option7ActiveTools(toolNames: readonly string[], expand = true): Tool[] {
  const allowed = new Set(expandOption7ToolNames(toolNames, expand))
  return OPTION7_PI_TOOLS.filter(t => allowed.has(t.name))
}

function clampTimeoutMs(raw: number, remainingMs: number): number {
  return Math.max(50, Math.floor(Math.min(Math.max(50, remainingMs), raw)))
}

/**
 * Resolve bounded per-turn timeouts for a v9 candidate from ITS `ProviderRuntimePolicy` (no shadow table): a worker
 * turn's first-event window is the policy no-token watchdog (never the 120s worker first-event / 180s idle ceilings);
 * idle is the watchdog for reasoning tiers, else the slow-turn threshold floored at the default watchdog; a one-shot
 * planner uses the policy's `connection`-purpose windows. `resolveTurnTimeouts` then adds the prefill allowance for
 * `uncachedPromptTokens` and applies the `hasBackup` fast-switch windows (planners keep their wider first-byte switch).
 * Explicit `overrides` always win; every window clamps to the remaining run deadline.
 */
export function resolveV9TurnTimeouts(
  candidate: ResolvedModelProfile,
  remainingMs: number,
  overrides?: V9TurnTimeoutOverrides,
  opts?: {
    readonly isOneShotPlanner?: boolean; readonly role?: 'tactical' | 'reasoning'; readonly hasBackup?: boolean
    readonly uncachedPromptTokens?: number
  },
): { firstEventTimeoutMs: number; idleTimeoutMs: number; totalTimeoutMs: number } {
  const isPlanner = opts?.isOneShotPlanner === true
  const role = opts?.role ?? 'tactical'
  const policy = resolveProviderRuntimePolicy(candidate, { role, purpose: isPlanner ? 'connection' : 'worker' })
  const watchdog = policy.noTokenWatchdogMs
  const slowTurnIdle = Math.max(policy.slowTurnThresholdMs, DEFAULT_NO_TOKEN_WATCHDOG_MS)
  const turnIdle = policy.reasoningCapable ? watchdog : Math.min(watchdog, slowTurnIdle)
  const turnPolicy = isPlanner ? policy : { ...policy, firstEventTimeoutMs: watchdog, idleTimeoutMs: turnIdle }
  const fastSwitch = opts?.hasBackup === true
  const windows = resolveTurnTimeouts(turnPolicy, {
    hasBackup: fastSwitch && !isPlanner,
    ...(opts?.uncachedPromptTokens !== undefined ? { uncachedPromptTokens: opts.uncachedPromptTokens } : {}),
  })
  // A planner's queued backup switches at the planner first-byte window (its prompt is one large cold prefill).
  const plannerSwitch = isPlanner && fastSwitch
  const baseFirst = plannerSwitch
    ? Math.min(windows.firstEventTimeoutMs, FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS)
    : windows.firstEventTimeoutMs
  const baseIdle = plannerSwitch ? resolveTurnTimeouts(turnPolicy, { hasBackup: true }).idleTimeoutMs : windows.idleTimeoutMs
  const baseTotal = resolveTurnTimeouts(turnPolicy, {}).totalTimeoutMs + windows.prefillAllowanceMs
  const firstRaw = typeof overrides?.firstEventTimeoutMs === 'number' && overrides.firstEventTimeoutMs > 0 ? overrides.firstEventTimeoutMs : baseFirst
  const idleRaw = typeof overrides?.idleTimeoutMs === 'number' && overrides.idleTimeoutMs > 0 ? overrides.idleTimeoutMs : baseIdle
  const totalRaw = typeof overrides?.totalTimeoutMs === 'number' && overrides.totalTimeoutMs > 0 ? overrides.totalTimeoutMs : baseTotal
  const firstEventTimeoutMs = clampTimeoutMs(firstRaw, remainingMs)
  const idleTimeoutMs = clampTimeoutMs(idleRaw, remainingMs)
  const totalTimeoutMs = Math.max(firstEventTimeoutMs, idleTimeoutMs, clampTimeoutMs(totalRaw, remainingMs))
  return { firstEventTimeoutMs, idleTimeoutMs, totalTimeoutMs }
}

/** Provider prompt-cache / affinity keys stay <= this many chars (OpenAI clamps `prompt_cache_key` at 64). */
const V9_SESSION_KEY_MAX_CHARS = 48 // kovo-cap: physical:PROMPT_CACHE_KEY_CHARS (OpenAI clamps at 64)
const sessionDigest = (value: string, chars: number): string => createHash('sha256').update(value).digest('hex').slice(0, chars)

/**
 * Per-conversation session key `kovo:<run>:v9:<asset>:<branch>` bounded to 48 chars so `prompt_cache_key` routing is
 * never truncated (truncation would merge `hunter-1` with `hunter-1x` and miss the cache): short keys pass verbatim
 * (sim servers parse them); otherwise the run id becomes a 12-hex digest, then an over-long branch keeps a readable
 * prefix plus an 8-hex digest of its RAW value, and finally the asset collapses to a digest. Deterministic per input.
 */
export function v9SessionKey(runId: string, assetId: string, branchId: string): string {
  const raw = `kovo:${runId}:v9:${assetId}:${branchId}`
  if (raw.length <= V9_SESSION_KEY_MAX_CHARS) return raw
  const head = `kovo:${sessionDigest(runId, 12)}:v9:`
  const fit = (asset: string): string | undefined => {
    const room = V9_SESSION_KEY_MAX_CHARS - head.length - asset.length - 1
    if (branchId.length <= room) return `${head}${asset}:${branchId}`
    return room >= 12 ? `${head}${asset}:${branchId.slice(0, room - 9)}~${sessionDigest(branchId, 8)}` : undefined
  }
  return fit(assetId) ?? fit(sessionDigest(assetId, 8))!
}

/** Prompt-token estimate of one request (BPE prior); feeds the prefill-aware first-event window. */
const estimateRequestTokens = (messages: readonly ContextMessage[]): number =>
  messages.reduce((n, m) => n + estimatePromptTokens(m.content), 0)

function normalizeCallIdForApi(rawId: string, api: string): string {
  if (api === 'openai-responses') return rawId
  const sep = rawId.indexOf('|')
  return sep > 0 ? rawId.slice(0, sep) : rawId
}

/**
 * Convert v9 context messages into pi-ai messages aligned to the active candidate's API/model. An assistant turn replays
 * whole: Flash's prose AND every parallel tool call stay in ONE assistant message (grouped `{ text, toolCalls }` history,
 * `encodeAssistantTurn`); legacy one-call `{ tool, arguments }` messages and plain prose still decode.
 * `assistantTextPreserved` counts assistant messages whose prose was replayed.
 */
export function toV9PiMessages(
  messages: readonly ContextMessage[],
  model: { api: string; provider: string; id: string },
): { systemPrompt: string; piMessages: Message[]; assistantTextPreserved: number } {
  const systemPrompt = messages.find(m => m.role === 'system')?.content ?? ''
  const piMessages: Message[] = []
  const callNames = new Map<string, string>()
  const now = Date.now()
  let assistantTextPreserved = 0
  type ApiT = Extract<Message, { role: 'assistant' }>['api']
  type AssistantPart = Extract<Message, { role: 'assistant' }>['content'][number]
  for (const msg of messages) {
    if (msg.role === 'system') continue
    if (msg.role === 'user') { piMessages.push({ role: 'user', content: msg.content, timestamp: now }); continue }
    const turn = decodeAssistantTurn(msg)
    if (turn) {
      const content: AssistantPart[] = turn.text ? [{ type: 'text', text: turn.text }] : []
      turn.calls.forEach((call, i) => {
        const fallbackId = `call_${piMessages.length + 1}${i > 0 ? `_${i}` : ''}` // unnamed legacy call: pairs with its tool result
        const callId = normalizeCallIdForApi(call.id || fallbackId, model.api)
        callNames.set(callId, call.tool)
        content.push({ type: 'toolCall', id: callId, name: call.tool, arguments: call.arguments as JsonObject })
      })
      if (content.length === 0) continue
      if (turn.text && turn.calls.length > 0) assistantTextPreserved += 1
      const stopReason = turn.calls.length > 0 ? 'toolUse' : 'stop'
      const api = model.api as ApiT
      const { provider, id: modelId } = model
      piMessages.push({ role: 'assistant', content, api, provider, model: modelId, usage: ZERO_USAGE, stopReason, timestamp: now })
      continue
    }
    const callId = normalizeCallIdForApi(msg.name ?? `call_${piMessages.length}`, model.api)
    piMessages.push({ role: 'toolResult', toolCallId: callId, toolName: callNames.get(callId) ?? 'http_send', content: [{ type: 'text', text: msg.content }], isError: false, timestamp: now })
  }
  return { systemPrompt, piMessages, assistantTextPreserved }
}

/** Assistant-output fields clipped at a run-safety ceiling (reported through `extractActionsFromContent`'s `onTruncated`). */
type AssistantOutputField = 'text' | 'thinking' | 'argumentsError'

type AssistantContentPart = {
  type: string; name?: string; id?: string; arguments?: unknown; argumentsError?: string
  text?: string; thinking?: string; redacted?: boolean
}

/**
 * Map assistant content to investigator actions, carrying thinking + interleaved prose via `attachAssistantOutput`. A tool
 * call whose streamed JSON arguments were truncated/malformed keeps its name and carries `argumentsError` (the provider's
 * repair hint) instead of silently passing as `{}`, so executors can answer with a structured `TOOL_ARGS_MALFORMED` error.
 */
export function extractActionsFromContent(
  content: ReadonlyArray<AssistantContentPart>, onTruncated?: (field: AssistantOutputField, droppedChars: number) => void,
): InvestigatorAction[] {
  const clip = (field: AssistantOutputField, value: string, max: number): string => {
    if (value.length <= max) return value
    onTruncated?.(field, value.length - max)
    return `${value.slice(0, max)}\n[host] truncated ${value.length - max} chars (${field} ceiling ${max})`
  }
  const actions: InvestigatorAction[] = [], textParts: string[] = [], thinkingParts: string[] = []
  for (const part of content) {
    if (part.type === 'toolCall' && typeof part.name === 'string') {
      const args = (part.arguments && typeof part.arguments === 'object' && !Array.isArray(part.arguments)) ? part.arguments as Record<string, unknown> : {}
      const rawError = typeof part.argumentsError === 'string' ? part.argumentsError.trim() : ''
      const argumentsError = rawError ? clip('argumentsError', rawError, TOOL_ARGUMENTS_ERROR_MAX_CHARS) : undefined
      actions.push({ ...args, tool: part.name, callId: part.id, ...(argumentsError ? { argumentsError } : {}) } as InvestigatorAction)
    } else if (part.type === 'text' && typeof part.text === 'string' && part.text.trim()) {
      textParts.push(part.text.trim())
    } else if (part.type === 'thinking' && part.redacted !== true && typeof part.thinking === 'string' && part.thinking.trim()) {
      thinkingParts.push(part.thinking.trim())
    }
  }
  const text = clip('text', textParts.join('\n'), ASSISTANT_TURN_TEXT_MAX_CHARS)
  const thinking = thinkingParts.length > 0 ? clip('thinking', thinkingParts.join('\n'), ASSISTANT_TURN_THINKING_MAX_CHARS) : undefined
  const settle = { tool: 'complete', summary: text || 'investigator settled' } as InvestigatorAction
  const out = actions.length > 0 ? actions : [markTextOnlySettle(settle)]
  return attachAssistantOutput(out, { ...(thinking ? { thinking } : {}), ...(text ? { text } : {}) })
}

/** Durable run event carrying C17 live-trace counters (`metrics.traceCounters`). */
const TRACE_COUNTER_EVENT = 'v9.turn.trace_counter'

/**
 * Bump a C17 live-trace counter on `metrics.traceCounters` and surface it as a durable {@link TRACE_COUNTER_EVENT}: every
 * truncation (rare; carries the clipped field) and every power-of-two milestone of other counters (log-bounded volume).
 */
function bumpTraceCounter(deps: V9TurnDriverDeps, key: string, detail: Readonly<Record<string, unknown>> = {}): void {
  const counters = deps.metrics.traceCounters ??= {}
  const count = counters[key] = (counters[key] ?? 0) + 1
  if (key !== ASSISTANT_OUTPUT_TRUNCATED_COUNTER && (count & (count - 1)) !== 0) return
  try {
    const message = `Option 7 v9 live-trace counter ${key} reached ${count}.`
    deps.storage.event(deps.run.id, TRACE_COUNTER_EVENT, message, { key, count, ...detail, counters: { ...counters } })
  } catch { /* telemetry is additive; the counter on metrics.traceCounters stays authoritative */ }
}

function toCircuitFailureKind(typed: ProviderFailureError | null): ProviderCircuitFailureKind {
  if (!typed) return 'other'
  if (typed.kind === 'stall') return 'stall_timeout'
  if (typed.kind === 'rate_limited' || typed.kind === 'quota' || typed.kind === 'auth' || typed.kind === 'server' || typed.kind === 'stream_drop' || typed.kind === 'context_overflow') {
    return typed.kind
  }
  return 'other'
}

/** One in-flight provider attempt, tracked so a sibling's stall trip can preempt it. */
interface InFlightAttempt {
  readonly controller: AbortController
  readonly startedAtMs: number
  readonly preemptible: boolean
  /** True once the stream produced any content/tool/thinking event (a live stream is never preempted). */
  live: boolean
  preempted: boolean
}

const PREEMPTED_MESSAGE = 'Preempted: a sibling turn observed this provider stall; failing over early.'

interface CandidateAttemptOutcome {
  readonly ok: boolean
  readonly terminated: boolean
  readonly actions?: readonly InvestigatorAction[]
  readonly failureKind?: ProviderCircuitFailureKind
  readonly failureMessage?: string
  readonly retryable?: boolean
  readonly status?: number | null
  readonly retryAfterMs?: number | null
  readonly hard?: boolean
  readonly profileFailureRecorded?: boolean
  readonly preempted?: boolean
  readonly elapsedMs: number
}

async function runCandidateAttempt(
  deps: V9TurnDriverDeps,
  candidate: ResolvedModelProfile,
  req: Option7SurfaceTurnRequest,
  sessionKey: string,
  remainingMs: number,
  assertTurnBudget: () => void,
  attempt: InFlightAttempt,
  hasBackup: boolean,
  uncachedPromptTokens: number,
): Promise<CandidateAttemptOutcome> {
  const attemptStartMs = attempt.startedAtMs
  const oneShotPlanner = isOneShotPlannerRequest(req)
  const effectiveRole = req.role === 'reasoning' ? 'reasoning' : 'tactical'
  const timeouts = resolveV9TurnTimeouts(candidate, remainingMs, deps.turnTimeouts, {
    isOneShotPlanner: oneShotPlanner, role: effectiveRole, hasBackup, uncachedPromptTokens,
  })
  let usage: ContextTurnUsage | undefined
  const turnController = attempt.controller
  const preemptedOutcome = (elapsedMs: number): CandidateAttemptOutcome => ({
    ok: false, terminated: false, failureKind: 'stall_timeout', failureMessage: PREEMPTED_MESSAGE, retryable: true, hard: false, preempted: true, elapsedMs,
  })
  const hardGuardMs = Math.max(100, Math.min(remainingMs, timeouts.totalTimeoutMs + 500))
  const hardTimer = setTimeout(() => {
    turnController.abort(new ProviderFailureError('The v9 model turn timed out.', { kind: 'stall', emitted: false, retryable: true, hard: false, profileId: candidate.id }))
  }, hardGuardMs)
  hardTimer.unref?.()
  const attemptSignal = AbortSignal.any(req.signal ? [deps.signal, turnController.signal, req.signal] : [deps.signal, turnController.signal])
  let profileFailureRecorded = false

  try {
    const { models, model } = providerPool([candidate], 'v9-option7', providerOptionsFor(deps.run.id, effectiveRole, 'worker', {
      profile: candidate, signal: attemptSignal, secrets: deps.secrets, maxCalls: 2, maxTransportRetries: 0,
      firstEventTimeoutMs: timeouts.firstEventTimeoutMs, idleTimeoutMs: timeouts.idleTimeoutMs, totalTimeoutMs: timeouts.totalTimeoutMs,
      beforeCall: assertTurnBudget,
      // B2: the sanitized pi-ai stream buffers events until terminal, so liveness flips on the first upstream SSE
      // frame instead; a healthy, actively streaming sibling is never preempted by another turn's stall trip.
      onStreamActivity: () => { attempt.live = true },
      onUsage: u => {
        const tokens = u.inputTokens + u.outputTokens
        deps.metrics.costUsd += u.costUsd; deps.metrics.tokens += tokens
        // The served request's real prompt size calibrates the worker's ContextCompactor (closed loop).
        usage = { actualInputTokens: u.inputTokens, actualOutputTokens: u.outputTokens, cachedInputTokens: u.cachedInputTokens ?? 0 }
        try { deps.storage.recordLlmSpend(deps.run.id, { usd: u.costUsd, tokens, turns: 1 }) } catch { /* ignore */ }
      },
      onProfileSuccess: id => { try { recordProfileSuccess(id, deps.storage) } catch { /* ignore */ } },
      onProfileFailure: (id, err, hard) => {
        if (oneShotPlanner && !hard) return
        profileFailureRecorded = true
        try { recordProfileFailure(id, err, hard, deps.storage) } catch { /* ignore */ }
      },
    }))
    const { systemPrompt, piMessages, assistantTextPreserved } = toV9PiMessages(req.messages, model)
    if (assistantTextPreserved > 0) bumpTraceCounter(deps, ASSISTANT_TEXT_PRESERVED_COUNTER)
    const activeTools = option7ActiveTools(req.toolNames, req.expand !== false)
    const stream = models.stream(model, { systemPrompt, messages: piMessages, ...(activeTools.length > 0 ? { tools: activeTools } : {}) }, { sessionId: sessionKey, signal: attemptSignal })
    for await (const ev of stream) {
      const type = (ev as { type?: unknown }).type
      if (!attempt.live && type !== 'start' && type !== 'error' && type !== 'done') attempt.live = true
    }
    const result = await stream.result()
    const elapsedMs = Date.now() - attemptStartMs
    if (result.stopReason === 'aborted') {
      if (deps.signal.aborted || Date.now() >= deps.deadlineMs) {
        if (deps.metrics.terminationReason === 'completed') deps.metrics.terminationReason = Date.now() >= deps.deadlineMs ? 'timed_out' : 'aborted'
        return { ok: false, terminated: true, elapsedMs }
      }
      if (req.signal?.aborted) return { ok: false, terminated: true, elapsedMs } // stage-scoped cap: never a provider failure, never a run stop
      if (attempt.preempted) return preemptedOutcome(elapsedMs)
      return { ok: false, terminated: false, failureKind: 'stall_timeout', failureMessage: 'The v9 model turn timed out.', retryable: true, hard: false, profileFailureRecorded, elapsedMs }
    }
    if (result.stopReason === 'error') {
      const rawMsg = result.errorMessage ?? 'v9 provider turn failed'
      const attached = (result as { providerFailure?: ProviderFailureError }).providerFailure
      const typed = attached ?? classifyProviderFailure(rawMsg, { profileId: candidate.id })
      return {
        ok: false, terminated: false, failureKind: toCircuitFailureKind(typed), failureMessage: rawMsg,
        retryable: typed ? (typed.retryable || typed.kind === 'stall' || typed.kind === 'stream_drop') : true,
        status: typed?.status ?? null, retryAfterMs: typed?.retryAfterMs ?? null, hard: typed?.hard ?? false,
        profileFailureRecorded, elapsedMs,
      }
    }
    const actions = extractActionsFromContent(result.content as ReadonlyArray<AssistantContentPart>, (field, droppedChars) => {
      bumpTraceCounter(deps, ASSISTANT_OUTPUT_TRUNCATED_COUNTER, { assetId: req.asset.assetId, turn: req.turn, field, droppedChars })
    })
    return { ok: true, terminated: false, actions: usage ? attachTurnUsage(actions, usage) : actions, elapsedMs }
  } catch (err) {
    const elapsedMs = Date.now() - attemptStartMs
    if (err instanceof BudgetExceededError) { deps.metrics.terminationReason = 'budget_exhausted'; return { ok: false, terminated: true, elapsedMs } }
    if (deps.signal.aborted || Date.now() >= deps.deadlineMs) { deps.metrics.terminationReason = Date.now() >= deps.deadlineMs ? 'timed_out' : 'aborted'; return { ok: false, terminated: true, elapsedMs } }
    if (req.signal?.aborted) return { ok: false, terminated: true, elapsedMs }
    if (attempt.preempted) return preemptedOutcome(elapsedMs)
    const typed = err instanceof ProviderFailureError ? err : classifyProviderFailure(err, { profileId: candidate.id })
    const rawMsg = err instanceof Error ? err.message : String(err)
    return {
      ok: false, terminated: false, failureKind: toCircuitFailureKind(typed), failureMessage: rawMsg,
      retryable: typed ? (typed.retryable || typed.kind === 'stall' || typed.kind === 'stream_drop') : true,
      status: typed?.status ?? null, retryAfterMs: typed?.retryAfterMs ?? null, hard: typed?.hard ?? false,
      profileFailureRecorded, elapsedMs,
    }
  } finally {
    clearTimeout(hardTimer)
  }
}

function resolveCassetteOrigins(deps: V9TurnDriverDeps): string[] {
  const out: string[] = []
  const add = (raw: string): void => {
    try { const o = new URL(raw).origin.toLowerCase(); if (!out.includes(o)) out.push(o) } catch { /* ignore */ }
  }
  try {
    const project = (deps.storage as { project?: (id: string) => { seeds?: readonly string[] } | undefined }).project?.(deps.run.projectId)
    for (const seed of project?.seeds ?? []) add(seed)
  } catch { /* minimal mock store */ }
  const approved = new Set(deps.run.approved ?? [])
  const cands = (deps.run.candidates ?? []).filter(c => approved.size === 0 || approved.has(c.id))
  for (const origin of cands.map(c => c.origin).sort()) add(origin)
  return out
}

/** Build the resilient Option 7 turn driver with circuit-breaker failover and bounded turn timeouts. */
export function createV9TurnDriver(deps: V9TurnDriverDeps): Option7TurnDriver {
  const { llmCassettePlaybackPath: playbackPath, llmCassetteRecordPath: recordPath } = readEngineRunConfig()
  if (playbackPath) throw new Error('KOVO_LLM_CASSETTE_PLAYBACK in-process playback is retired: replay cassettes over the real /v1/responses SSE wire with Synth-LLM replayCassettePolicy.')
  const cassetteOrigins = recordPath ? resolveCassetteOrigins(deps) : []
  const recorder = recordPath ? createCassetteRecorder(recordPath, { knownOrigins: cassetteOrigins, secrets: deps.secrets }) : null
  const circuitRouter = runProviderCircuit(deps.run.id)
  const kvPrefix = createKvPrefixGuard()
  /** Estimated prompt tokens of each conversation's last served request (bounded by the run's conversations). */
  const servedPromptTokens = new Map<string, number>()
  const inFlight = new Map<string, Set<InFlightAttempt>>()
  /** Abort sibling attempts still silently waiting on a profile that just tripped on a stall. */
  const preemptSilentSiblings = (profileId: string, tripAtMs: number): number => {
    let preempted = 0
    for (const sibling of inFlight.get(profileId) ?? []) {
      if (!sibling.preemptible || sibling.live || sibling.preempted || sibling.startedAtMs >= tripAtMs) continue
      sibling.preempted = true
      preempted += 1
      sibling.controller.abort(new ProviderFailureError(PREEMPTED_MESSAGE, { kind: 'stall', emitted: false, retryable: true, hard: false, profileId }))
    }
    return preempted
  }
  let lastAllCoolingEventMs = 0
  const noteAllCooling = (req: Option7TurnRequest, profileIds: readonly string[]): void => {
    const now = Date.now()
    if (now - lastAllCoolingEventMs < 30_000) return
    lastAllCoolingEventMs = now
    try {
      deps.storage.event(deps.run.id, 'v9.option7.provider_cooldown_all_open', `Option 7 v9: every provider profile is cooling down; routing ${req.asset.assetId} turn ${req.turn} to the earliest-expiring profile.`, {
        assetId: req.asset.assetId, turn: req.turn, profileIds: [...profileIds],
        cooldownRemainingMs: profileIds.map(id => circuitRouter.cooldownRemainingMs(id)),
      })
    } catch { /* telemetry is additive */ }
  }
  // Swarm-start turn window: pre-swarm wall clock never shrinks the turn ceiling (the deadline still stops each turn).
  const turnWindow = resolveSwarmTurnWindow({ maxDurationMs: deps.maxDurationMs, deadlineMs: deps.deadlineMs, nowMs: Date.now() })
  const turnWindowMs = turnWindow.windowMs
  const turnBudgetUsd = deps.budgetUsd ?? Number(deps.run.budgetUsd)
  const maxGlobalTurns = computeV9MaxGlobalTurns(turnWindowMs, turnBudgetUsd)
  if (turnWindow.preSwarmShrinkAbsorbed) {
    try {
      deps.storage.event(deps.run.id, 'v9.turn_budget.swarm_window', `Option 7 v9 turn ceiling sized from the swarm window (${maxGlobalTurns} turns), not the ${turnWindow.remainingMs}ms left after pre-swarm stages.`, {
        maxTurns: maxGlobalTurns, windowMs: turnWindowMs, remainingMs: turnWindow.remainingMs, source: turnWindow.source,
      })
    } catch { /* telemetry is additive */ }
  }
  let logicalTurns = 0, turnCapReported = false
  // Structured truncation telemetry, emitted once: the host stop seam reads `terminationReason` to stop popping leads.
  const onTurnCap = (): readonly InvestigatorAction[] => {
    deps.metrics.terminationReason = 'budget_exhausted'
    if (!turnCapReported) {
      turnCapReported = true
      try {
        deps.storage.event(deps.run.id, 'v9.turn_budget.exhausted', `Option 7 v9 global turn ceiling reached (${maxGlobalTurns} turns).`, {
          maxTurns: maxGlobalTurns, maxDurationMs: turnWindowMs, ...(Number.isFinite(turnBudgetUsd) ? { budgetUsd: turnBudgetUsd } : {}),
        })
      } catch { /* telemetry is additive; the stop signal above is authoritative */ }
    }
    return terminatedTurn('budget_exhausted')
  }
  /** Tag an unserved turn with the run's stop reason (or a request-scoped abort when the run itself is live). */
  const terminated = (): readonly InvestigatorAction[] => {
    const stop = deps.checkRunLimit()
    return terminatedTurn(stop === null ? 'request_aborted' : stop === 'completed' ? 'aborted' : stop)
  }
  // Multi-turn branches send a byte-frozen messages[0..1]; upstream prefix rewrites ride in an append-only tail delta.
  const guardKvPrefix = (req: Option7TurnRequest): Option7TurnRequest => {
    const out = kvPrefix.apply(`${req.asset.assetId}\u0000${req.branchId}`, req.turn, req.messages)
    deps.metrics.kvPrefix = kvPrefix.telemetry()
    if (out.firstDrift) {
      try {
        deps.storage.event(deps.run.id, 'v9.kv_prefix.drift_absorbed', `Option 7 v9 kept the messages[0..1] prefix frozen on ${req.asset.assetId} turn ${req.turn}; host prefix rewrites moved to a tail delta.`, {
          assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, driftedIndexes: [...out.driftedIndexes], ...deps.metrics.kvPrefix,
        })
      } catch { /* telemetry is additive */ }
    }
    return out.messages === req.messages ? req : { ...req, messages: out.messages }
  }
  const assertTurnBudget = () => {
    deps.assertRunLimit()
    if (logicalTurns > maxGlobalTurns) throw new BudgetExceededError('The v9 turn budget for this run was reached.')
  }

  return async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    if (deps.checkRunLimit() !== null || req.signal?.aborted) return terminated()
    if (logicalTurns >= maxGlobalTurns) return onTurnCap()
    logicalTurns += 1
    const oneShotPlanner = isOneShotPlannerRequest(req)
    const sendReq = oneShotPlanner ? req : guardKvPrefix(req)
    const activePool = req.role === 'reasoning' && deps.reasoningPool && deps.reasoningPool.length > 0 ? deps.reasoningPool : deps.pool
    const sessionKey = v9SessionKey(deps.run.id, req.asset.assetId, req.branchId)
    // Prefill-aware first-event window: only the tail appended since this conversation's last served prompt is uncached.
    const promptTokens = estimateRequestTokens(sendReq.messages)
    const uncachedPromptTokens = Math.max(0, promptTokens - (servedPromptTokens.get(sessionKey) ?? 0))
    const { ordered, allOpenFallback } = circuitRouter.orderCandidates(activePool, oneShotPlanner ? undefined : { sessionId: sessionKey })
    if (allOpenFallback && ordered.length > 1) noteAllCooling(req, ordered.map(c => c.id))
    const single = ordered.length === 1
    const plan = single ? [ordered[0]!, ordered[0]!] : [...ordered]
    const failureSummaries: string[] = []
    const overflowWindows: number[] = []

    for (let i = 0; i < plan.length; i += 1) {
      if (deps.checkRunLimit() !== null || req.signal?.aborted) return terminated()
      const remainingMs = deps.deadlineMs - Date.now()
      if (remainingMs <= 0) { deps.metrics.terminationReason = 'timed_out'; return terminated() }
      if (i > 0 && !single && !allOpenFallback) {
        // Re-route the remaining hops through the shared run circuit: a sibling may have cooled one of them
        // while this turn's previous hop was in flight. All-cooling keeps ONE earliest-expiry hop (fail-available).
        const remaining = plan.slice(i)
        const rerouted = circuitRouter.orderCandidates(remaining)
        const next = rerouted.allOpenFallback ? rerouted.ordered.slice(0, 1) : rerouted.ordered
        const skipped = remaining.filter(c => !next.includes(c))
        if (skipped.length > 0) {
          try {
            deps.storage.event(deps.run.id, 'v9.option7.provider_cooldown_skip', `Option 7 v9 skipped ${skipped.length} cooling profile(s) on ${req.asset.assetId} turn ${req.turn}.`, {
              assetId: req.asset.assetId, turn: req.turn, skippedProfileIds: skipped.map(c => c.id),
              cooldownRemainingMs: skipped.map(c => circuitRouter.cooldownRemainingMs(c.id)), allCooling: rerouted.allOpenFallback,
            })
          } catch { /* telemetry is additive */ }
        }
        plan.splice(i, plan.length - i, ...next)
        if (i >= plan.length) break
      }
      const candidate = plan[i]!
      const attempt: InFlightAttempt = { controller: new AbortController(), startedAtMs: Date.now(), preemptible: !oneShotPlanner, live: false, preempted: false }
      const siblings = inFlight.get(candidate.id) ?? new Set<InFlightAttempt>()
      inFlight.set(candidate.id, siblings.add(attempt))
      let outcome: CandidateAttemptOutcome
      try {
        const hasBackup = !single && i + 1 < plan.length
        outcome = await runCandidateAttempt(
          deps, candidate, sendReq, sessionKey, remainingMs, assertTurnBudget, attempt, hasBackup, uncachedPromptTokens,
        )
      } finally {
        siblings.delete(attempt)
        if (siblings.size === 0 && inFlight.get(candidate.id) === siblings) inFlight.delete(candidate.id)
      }
      if (outcome.terminated) return terminated()
      if (outcome.ok && outcome.actions) {
        circuitRouter.recordSuccess(candidate.id, oneShotPlanner ? undefined : sessionKey, { startedAtMs: attempt.startedAtMs })
        if (!oneShotPlanner) servedPromptTokens.set(sessionKey, promptTokens)
        if (recorder) { try { recorder.recordTurn(req, outcome.actions, 'stop') } catch { /* never disrupt live turns */ } }
        return outcome.actions
      }
      const kind = outcome.failureKind ?? 'other'
      const cleanMsg = redact(outcome.failureMessage ?? 'v9 provider turn failed', deps.secrets).slice(0, 180)
      // Only a prompt-size failure (`context_overflow`) on a large one-shot planner turn is isolated from the shared
      // circuit: stalls, rate limits, stream drops and 5xx are provider-health evidence and MUST trip the breaker.
      const isolatePlannerFailure = oneShotPlanner && kind === 'context_overflow'
      // A preempted attempt is the sibling's stall evidence, already recorded: never double-count it.
      let siblingsPreempted = 0
      if (!isolatePlannerFailure && !outcome.preempted) {
        const failureAtMs = Date.now()
        circuitRouter.recordFailure(candidate.id, {
          kind, status: outcome.status ?? null, retryAfterMs: outcome.retryAfterMs ?? null,
          ...(kind === 'stall_timeout' ? { isStallTimeout: true, stallDurationMs: outcome.elapsedMs } : {}),
          hard: outcome.hard ?? false,
        }, sessionKey)
        if (kind === 'stall_timeout' && circuitRouter.getProviderState(candidate.id) === 'OPEN') siblingsPreempted = preemptSilentSiblings(candidate.id, failureAtMs)
        if (!outcome.profileFailureRecorded) {
          try { recordProfileFailure(candidate.id, cleanMsg, outcome.hard ?? false, deps.storage) } catch { /* ignore */ }
        }
      }
      failureSummaries.push(`${candidate.name} [${kind}, ${outcome.elapsedMs}ms]: ${cleanMsg}`)
      if (kind === 'context_overflow') overflowWindows.push(resolveProviderRuntimePolicy(candidate).contextWindow)
      const nextCandidate = plan[i + 1]
      if (ordered.length === 1 && !outcome.retryable) break
      if (nextCandidate) {
        try {
          deps.storage.event(deps.run.id, 'v9.option7.provider_failover', `Option 7 v9 failover on ${req.asset.assetId} turn ${req.turn}: ${candidate.name} (${kind}) -> ${nextCandidate.name}.`, {
            assetId: req.asset.assetId, turn: req.turn, fromProfileId: candidate.id, fromProfileName: candidate.name,
            toProfileId: nextCandidate.id, toProfileName: nextCandidate.name, failureKind: kind,
            attemptElapsedMs: outcome.elapsedMs, reason: cleanMsg,
            ...(isolatePlannerFailure ? { oneShotPlannerIsolated: true } : {}),
            ...(outcome.preempted ? { preemptedBySiblingStall: true } : {}),
            ...(siblingsPreempted > 0 ? { siblingsPreempted } : {}),
          })
        } catch { /* ignore */ }
      }
    }
    const failure = `v9 turn ${req.turn} (${req.asset.assetId}) failed across ${ordered.length} profile(s): ${failureSummaries.join(' | ')}`
    // Every candidate rejected the prompt size: a typed `context_overflow` lets the worker's ContextCompactor fold and
    // re-send this turn (one-shot planners keep the generic failure; they carry no foldable history).
    if (!oneShotPlanner && overflowWindows.length > 0 && overflowWindows.length === failureSummaries.length) {
      const contextWindow = Math.min(...overflowWindows)
      try {
        deps.storage.event(deps.run.id, 'v9.option7.context_overflow', `Option 7 v9 prompt overflowed every profile on ${req.asset.assetId} turn ${req.turn}.`, {
          assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, promptTokens, contextWindow,
          recoveryWindow: overflowHalveWindow(contextWindow),
        })
      } catch { /* telemetry is additive */ }
      throw new ProviderFailureError(failure, { kind: 'context_overflow', emitted: false, retryable: false, hard: false })
    }
    throw new Error(failure)
  }
}
