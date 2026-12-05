/**
 * Provider option/config types, transport tunables, cost + transcript-token estimation, and the
 * telemetry / proactive-cooldown helpers shared by the facade, stream, and pool modules.
 */
import { createHash } from 'node:crypto'
import type { ProviderSettings, RoleAffinity, ThinkingLevel } from '../../../domain.ts'
import type { ProviderFailureKind, UsageCallback } from '../../core/ports/llm-judge.ts'
import type { ProviderCircuitBreakerRouter } from '../../engine/provider-circuit-breaker.ts'
import {
  resolveBillingPricing,
  resolveCacheWriteCostPerMtok,
  type ProviderCallPurpose,
  type ProviderRuntimePolicy,
} from '../../provider-runtime-policy.ts'
import { clampRateLimitCooldownMs } from './failure-policy.ts'
import type { ProviderFailureError } from './provider-core-errors.ts'
import type { SseToolCallArgTracker } from './provider-core-tool-args.ts'
import {
  noteProfileCooldownHandoff,
  type ProviderStreamTelemetry,
  type SecretSource,
} from './provider-stream.ts'
import type { ProviderResponseCooldown } from './provider-transport-hooks.ts'
import { noteLatestProviderFailureForProfile } from './retry-backoff.ts'
import {
  recordProviderUsageTelemetry,
  recordTurnContext,
  type ProviderUsageTelemetryInput,
} from './token-telemetry.ts'

function nonNegativeTokens(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0
}

export type Protocol = 'openai-responses' | 'anthropic-messages' | 'openai-completions'

export const providerId = 'kovo'

export const defaultMaxRequestBytes = 4 * 1024 * 1024

export const maxRequestBytesCeiling = 12 * 1024 * 1024

export const defaultFirstEventTimeoutMs = 45_000

export const defaultIdleTimeoutMs = 60_000

export const defaultTotalTimeoutMs = 600_000

export const defaultMaxCalls = 220

export const defaultMaxTransportRetries = 2

export const defaultTransportRetryBaseMs = 350

export type ProviderCall = {
  scenario: string
  endpoint: string
  request: Record<string, unknown>
  status: number
  contentType: string
  body: string
}

export type CallRecorder = (call: ProviderCall) => void

export type TelemetryCallback = (event: ProviderUsageTelemetryInput) => void

export type ProviderConfig = Pick<ProviderSettings, 'endpoint' | 'model' | 'protocol' | 'key'> &
  Partial<ProviderSettings>

export interface ProviderFailureCallbackMeta {
  kind?: ProviderFailureKind
  status?: number | null
  retryAfterMs?: number | null
  burstExhausted?: boolean
}

export type ProviderOptions = {
  signal?: AbortSignal
  /** Optional session identifier propagated to prompt_cache_key and session-affinity headers. */
  sessionId?: string
  circuitBreaker?: ProviderCircuitBreakerRouter // V9-A5: shared sticky-session circuit-breaker router (`providerPool` default: one per pool).
  investigatorId?: string // V9-A5: persistent investigator affinity key (preferred over `sessionId` for sticky circuit routing).
  record?: CallRecorder
  secrets?: SecretSource
  maxCalls?: number
  /** Bounded transient 429/5xx transport retry cap (separate from logical `maxCalls` turn budget). */
  maxTransportRetries?: number
  /** Base exponential backoff delay in ms for transient transport retries (default 350ms). */
  transportRetryBaseMs?: number
  maxRequestBytes?: number
  responseLimit?: number
  firstEventTimeoutMs?: number
  idleTimeoutMs?: number
  totalTimeoutMs?: number
  thinkingLevel?: ThinkingLevel
  roleAffinity?: RoleAffinity
  /** Logical caller purpose used by `resolveProviderRuntimePolicy` across failover candidates. */
  purpose?: ProviderCallPurpose
  /** When true (set by `providerOptionsFor`), recompute timeouts per failover candidate from `ProviderRuntimePolicy`. */
  runtimePolicyManaged?: boolean
  /** Optional split `stallAborts` vs `slowTurns` stream telemetry tracker. */
  streamTelemetry?: ProviderStreamTelemetry
  /** Optional observer invoked whenever `ProviderRuntimePolicy` is resolved for a candidate (including failovers). */
  onCandidatePolicy?: (policy: ProviderRuntimePolicy, candidate: ProviderConfig) => void
  beforeCall?: () => void
  onUsage?: UsageCallback
  /** Optional run ID for structured per-run token, cost, cache, stall, and truncation telemetry. */
  runId?: string
  /** Optional direct telemetry sink for provider usage, retry, stall, and truncation events. */
  onTelemetry?: TelemetryCallback
  /** Called in real time on each upstream SSE data frame (resets no-token stall watchdogs). */
  onStreamActivity?: () => void
  onProfileSuccess?: (profileId: string) => void
  onProfileFailure?: (
    profileId: string,
    err: string,
    hard: boolean,
    meta?: ProviderFailureCallbackMeta,
  ) => void
  /** Optional test/embedder fetch seam (production traffic always routes through `EgressGateway`). */
  fetch?: typeof fetch
  /** Optional injectable DNS resolver passed to `EgressGateway` for deterministic SSRF/rebinding tests. */
  resolveHost?: (hostname: string) => Promise<string[]>
}

const SESSION_KEY_ASSET_CHARS = 8
const SESSION_KEY_WORKER_CHARS = 18

function sessionKeyHash(value: string, chars: number): string {
  return createHash('sha256').update(value).digest('hex').slice(0, chars)
}

function sessionKeySegment(raw: string, maxChars: number): string {
  const cleaned = String(raw ?? '').replace(/[^A-Za-z0-9_.-]/g, '_')
  if (cleaned && cleaned.length <= maxChars && cleaned === raw) return cleaned
  // Lossy or long segments keep a readable prefix plus a digest of the RAW value so distinct inputs never collide.
  const digest = sessionKeyHash(String(raw ?? ''), 8)
  const prefixChars = Math.max(0, maxChars - digest.length - 1)
  return prefixChars > 0 ? `${cleaned.slice(0, prefixChars)}~${digest}` : digest.slice(0, maxChars)
}

/**
 * Compact, collision-free prompt-cache / session-affinity key `kovo:<runHash12>:v9:<asset>:<worker>` (<= 48 chars), so
 * OpenAI's 64-char `prompt_cache_key` clamp never truncates `hunter-1` and `hunter-10..19` (or `sibling_sweep-*`) onto
 * the same key. Short safe worker ids are kept verbatim; long or unsafe segments become `prefix~digest8`.
 */
export function formatCompactSessionKey(runId: string, assetId: string, branchId: string): string {
  const run = sessionKeyHash(String(runId ?? ''), 12)
  const asset = sessionKeySegment(assetId, SESSION_KEY_ASSET_CHARS)
  const worker = sessionKeySegment(branchId, SESSION_KEY_WORKER_CHARS)
  return `kovo:${run}:v9:${asset}:${worker}`
}

/** OpenAI clamps `prompt_cache_key` to 64 chars; longer keys collide once truncated. */
const PROMPT_CACHE_KEY_LIMIT_CHARS = 64
const V9_SESSION_KEY_RE = /^kovo:([^:]+):v9:([^:]+):(.+)$/

/**
 * Wire-boundary session key: keys within the 64-char `prompt_cache_key` clamp pass through unchanged (sim servers and
 * cassettes parse them); longer v9 keys become `formatCompactSessionKey(...)`, any other long key a digest-suffixed
 * 64-char form, so truncation can never merge `hunter-1` with `hunter-1x`.
 */
export function compactWireSessionKey(key: string | undefined): string | undefined {
  if (!key || key.length <= PROMPT_CACHE_KEY_LIMIT_CHARS) return key
  const v9 = V9_SESSION_KEY_RE.exec(key)
  if (v9) return formatCompactSessionKey(v9[1]!, v9[2]!, v9[3]!)
  const digest = sessionKeyHash(key, 16)
  return `${key.slice(0, PROMPT_CACHE_KEY_LIMIT_CHARS - digest.length - 1)}~${digest}`
}

/** `{ cacheWriteInputTokens }` telemetry field when the usage snapshot reports cache writes, else `{}`. */
export function cacheWriteTelemetry(usage: { cacheWriteInputTokens?: number }): {
  cacheWriteInputTokens?: number
} {
  return usage.cacheWriteInputTokens ? { cacheWriteInputTokens: usage.cacheWriteInputTokens } : {}
}

/** `estimateCostUsd` over an SSE usage snapshot (cache reads + cache writes). */
export function estimateUsageCostUsd(
  profile: ProviderConfig,
  usage: {
    inputTokens: number
    outputTokens: number
    cachedInputTokens: number
    cacheWriteInputTokens?: number
  },
): number {
  return estimateCostUsd(
    profile,
    usage.inputTokens,
    usage.outputTokens,
    usage.cachedInputTokens,
    usage.cacheWriteInputTokens,
  )
}

/**
 * Token-rate USD estimate. `inputTokens` is the total prompt count; `cachedInputTokens` bill at the cached rate,
 * `cacheWriteInputTokens` at the explicit cache-write rate (default 1.25x input), and the rest at the input rate.
 */
export function estimateCostUsd(
  profile: ProviderConfig,
  inputTokens: number,
  outputTokens: number,
  cachedInputTokens = 0,
  cacheWriteInputTokens = 0,
): number {
  const pricing = resolveBillingPricing(profile)
  const cached = Math.max(0, Math.min(inputTokens, cachedInputTokens))
  const cacheWrite = Math.max(0, Math.min(inputTokens - cached, cacheWriteInputTokens || 0))
  const uncached = Math.max(0, inputTokens - cached - cacheWrite)
  return (
    (uncached * pricing.inputCostPerMtok +
      cached * pricing.cachedInputCostPerMtok +
      cacheWrite * resolveCacheWriteCostPerMtok(profile, pricing) +
      outputTokens * pricing.outputCostPerMtok) /
    1_000_000
  )
}

function estimateValueChars(
  value: unknown,
  cache: WeakMap<object, number>,
  cacheObjects: boolean,
  depth = 0,
): number {
  if (typeof value === 'string') return value.length + 2
  if (typeof value === 'number' || typeof value === 'boolean') return 8
  if (value === null || value === undefined) return 4
  if (typeof value !== 'object' || depth > 16) return 8

  if (cacheObjects) {
    const cached = cache.get(value)
    if (cached !== undefined) return cached
  }

  let total = 2
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      total += estimateValueChars(value[i], cache, true, depth + 1) + 1
    }
  } else {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      total += k.length + 4 + estimateValueChars(v, cache, true, depth + 1)
    }
  }
  if (cacheObjects) {
    cache.set(value, total)
  }
  return total
}

/**
 * Incremental transcript token estimator backed by a per-session `WeakMap` cache.
 * Avoids synchronous full-transcript serialization on every LLM turn:
 * previously seen message & tool objects hit the cache in O(1), measuring only new turns.
 */
export function createTranscriptTokenEstimator(): {
  estimate(transcript: unknown): number
  readonly cacheHits: number
  readonly cacheMisses: number
} {
  const cache = new WeakMap<object, number>()
  let hits = 0
  let misses = 0

  const measureEntry = (entry: unknown): number => {
    if (entry && typeof entry === 'object') {
      const cached = cache.get(entry)
      if (cached !== undefined) {
        hits += 1
        return cached
      }
      misses += 1
      return estimateValueChars(entry, cache, true, 0)
    }
    return estimateValueChars(entry, cache, false, 0)
  }

  return {
    get cacheHits() {
      return hits
    },
    get cacheMisses() {
      return misses
    },
    estimate(transcript: unknown): number {
      if (!transcript || typeof transcript !== 'object') {
        return Math.ceil(estimateValueChars(transcript, cache, false, 0) / 3.5)
      }
      const rec = transcript as Record<string, unknown>
      let chars = 2
      for (const [k, v] of Object.entries(rec)) {
        chars += k.length + 4
        if (Array.isArray(v)) {
          chars += 2
          for (let i = 0; i < v.length; i++) {
            chars += measureEntry(v[i]) + 1
          }
        } else {
          chars += estimateValueChars(v, cache, false, 1)
        }
      }
      return Math.ceil(chars / 3.5)
    },
  }
}

export interface MakeFetchInternalOptions {
  /** Charge logical turn budget (`callCounter.count++`) inside `makeFetch` (true for single `provider()`, false for `providerPool()`). */
  chargeLogicalTurn?: boolean
  /** Retry transient 429/5xx HTTP errors inside `makeFetch` without incrementing `callCounter` (true for single `provider()`). */
  retryTransientInFetch?: boolean
  /** Optional per-call tracker that captures raw tool-call JSON parse errors before stream redaction. */
  argTracker?: SseToolCallArgTracker
  /** Optional per-attempt marker set when `makeFetch` emits telemetry for this HTTP attempt. */
  attemptTelemetryState?: { recorded: boolean }
  /** Optional per-attempt typed failure carrier populated by `makeFetch` for `providerPool` / callers. */
  attemptFailureState?: { error?: ProviderFailureError }
  /** Optional per-attempt proactive cooldown carrier populated by transport hooks from 2xx headers. */
  attemptBurstCooldownState?: { cooldown?: ProviderResponseCooldown }
  /** Optional resolved session ID for session-affinity headers. */
  sessionId?: string
  /** Resolved per-candidate `ProviderRuntimePolicy` (recomputed per failover candidate). */
  candidatePolicy?: ProviderRuntimePolicy
}

/**
 * Facade-owned transport seam for the split provider modules. `makeFetch` (egress, env-tuned
 * timeouts) and `classifyProviderFailure` stay in `provider.ts`; the facade passes one frozen
 * host into `provider-core-stream.ts` / `provider-core-pool.ts` so no sub-module imports it back.
 */
export interface ProviderCoreHost {
  readonly makeFetch: (
    settings: ProviderConfig,
    scenario: string,
    options: ProviderOptions,
    callCounter: { count: number; maxCalls: number },
    profileId?: string,
    internal?: MakeFetchInternalOptions,
  ) => typeof fetch
  readonly classifyProviderFailure: (
    error: unknown,
    opts?: {
      status?: number
      retryAfterMs?: number
      emitted?: boolean
      profileId?: string
      body?: string
    },
  ) => ProviderFailureError | null
}

const STALL_ERROR_RE = /stall|timed?\s*out|no token/i

export function isStallAbortReason(reason: unknown): boolean {
  if (reason instanceof Error) return STALL_ERROR_RE.test(reason.message)
  return typeof reason === 'string' && STALL_ERROR_RE.test(reason)
}

export function createTelemetryEmitter(
  options: Pick<ProviderOptions, 'runId' | 'onTelemetry'>,
  defaults?: Pick<ProviderUsageTelemetryInput, 'profileId' | 'providerName' | 'model'>,
) {
  const normalizedRunId = typeof options.runId === 'string' ? options.runId.trim() : ''
  const hasRunId = normalizedRunId.length > 0
  const onTelemetry = options.onTelemetry
  if (!hasRunId && !onTelemetry) return undefined
  const effectiveRunId = hasRunId ? normalizedRunId : '__unscoped__'
  return (event: Omit<ProviderUsageTelemetryInput, 'runId'>) => {
    const payload: ProviderUsageTelemetryInput = {
      runId: effectiveRunId,
      ...defaults,
      ...event,
    }
    if (hasRunId) {
      try {
        recordProviderUsageTelemetry(payload)
        // Every usage-bearing model call is one turn for the prompt-size quartile buckets.
        if (nonNegativeTokens(payload.inputTokens) > 0) {
          recordTurnContext({
            runId: effectiveRunId,
            profileId: payload.profileId,
            inputTokens: payload.inputTokens,
            cachedInputTokens: payload.cachedInputTokens,
            cacheWriteInputTokens: payload.cacheWriteInputTokens,
            outputTokens: payload.outputTokens,
            reasoningTokens: payload.reasoningTokens,
            ...(payload.elapsedMs !== undefined ? { elapsedMs: payload.elapsedMs } : {}),
          })
        }
      } catch {
        /* telemetry must never throw */
      }
    }
    if (onTelemetry) {
      try {
        onTelemetry(payload)
      } catch {
        /* telemetry observer must never throw */
      }
    }
  }
}

export function resolveProviderEndpoint(
  settings: Pick<ProviderConfig, 'endpoint' | 'protocol'>,
): string {
  if (settings.protocol === 'responses') return settings.endpoint + '/responses'
  if (settings.protocol === 'chat-completions') return settings.endpoint + '/chat/completions'
  return settings.endpoint.replace(/\/v1$/, '') + '/v1/messages'
}

export function notifyProactiveBurstCooldown(
  profileId: string | undefined,
  status: number,
  burst: ProviderResponseCooldown,
  onProfileFailure?: ProviderOptions['onProfileFailure'],
): number {
  const now = Date.now()
  const cooldownUntilMs = now + clampRateLimitCooldownMs(burst.cooldownMs)
  if (profileId) {
    noteLatestProviderFailureForProfile(profileId, {
      kind: 'rate_limited',
      hard: false,
      status,
      recordedAt: now,
    })
    noteProfileCooldownHandoff(profileId, {
      retryAfterMs: burst.cooldownMs,
      cooldownUntilMs,
      burstExhausted: true,
      recordedAt: now,
    })
    onProfileFailure?.(profileId, burst.reason, false, {
      kind: 'rate_limited',
      status,
      retryAfterMs: burst.cooldownMs,
      burstExhausted: true,
    })
  }
  return cooldownUntilMs
}
