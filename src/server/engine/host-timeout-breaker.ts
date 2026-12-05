/**
 * Run-scoped per-origin timeout circuit breaker for the v9 live HTTP transport.
 *
 * A black-holed origin (TCP accepted, no response) used to burn ~30–35s per `http_send` with no
 * backoff. This breaker bounds every live probe with an explicit per-request timeout and, after
 * `maxConsecutiveTimeouts` consecutive timeouts on the same origin, quarantines that origin so every
 * later probe fails fast (<1ms, zero network) with a structured `BrokerCircuitOpen`-class error the
 * engine already maps to a "pivot to another origin" tool error.
 *
 * Quarantine is NOT permanent: after a bounded cooldown a single half-open probe is admitted; a response
 * closes the quarantine, another timeout re-quarantines with a doubled cooldown (capped). Rate-limit
 * deferrals (`BrokerThrottled`, 429 Retry-After admission waits) are never counted as timeouts.
 */

import { runtimeConfigEnv } from '../core/config/index.ts'
import type { ConfigEnv } from '../core/config/index.ts'

export const DEFAULT_V9_MAX_CONSECUTIVE_TIMEOUTS = 2
export const DEFAULT_V9_REQUEST_TIMEOUT_MS = 12_000
export const DEFAULT_V9_QUARANTINE_COOLDOWN_MS = 30_000
/** Half-open cooldown ceiling (doubling stops here) so a recovered host is re-admitted within a bounded wait. */
const MAX_QUARANTINE_COOLDOWN_MS = 15 * 60_000
/** Matches the broker's own per-request timeout clamp (`[1s, 60s]`). */
const MIN_REQUEST_TIMEOUT_MS = 1_000
const MAX_REQUEST_TIMEOUT_MS = 60_000
const MAX_CONSECUTIVE_TIMEOUTS_CAP = 50

const TIMEOUT_ERROR_NAMES: ReadonlySet<string> = new Set(['AbortError', 'TimeoutError', 'ConnectTimeoutError', 'HeadersTimeoutError', 'BodyTimeoutError'])
const TIMEOUT_ERROR_CODES: ReadonlySet<string> = new Set([
  'ETIMEDOUT', 'ECONNABORTED', 'ESOCKETTIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'ABORT_ERR',
])
/** Policy/budget errors are never transport hangs, even when their message mentions a timeout. */
const NON_TRANSPORT_ERROR_NAMES: ReadonlySet<string> = new Set(['BrokerDenied', 'BrokerCircuitOpen', 'BrokerThrottled', 'BudgetExceededError', 'HostQuarantinedError'])
/** Rate-limit deferrals: the host answered (politely) — never a hang, never quarantine evidence. */
const THROTTLE_ERROR_CODES: ReadonlySet<string> = new Set(['BROKER_THROTTLED'])
const TIMEOUT_MESSAGE_RE = /\btimed?\s*out\b|\btimeout\b/i

export interface HostTimeoutBreakerOptions {
  readonly maxConsecutiveTimeouts?: number
  readonly requestTimeoutMs?: number
  /** First half-open cooldown; doubles per re-trip up to 15 min (`KOVO_V9_HOST_QUARANTINE_COOLDOWN_MS`). */
  readonly quarantineCooldownMs?: number
  /** Injectable clock (tests). */
  readonly now?: () => number
}

export interface HostCheckResult { readonly quarantined: boolean; readonly reason?: string; readonly halfOpenProbe?: boolean }
/** Admission with explicit half-open probe ownership: `probeToken` is non-null ONLY for the caller that claimed the slot. */
export interface HostAdmission extends HostCheckResult { readonly probeToken: number | null }
/**
 * Probe ownership passed to verdict methods: the admission's token (`null` = this request owns no probe). Omitted only by
 * trusted direct callers (quarantine inheritance, single-threaded tests), which act on the current probe.
 */
export type HostProbeOwner = number | null | undefined
export interface HostTimeoutRecord { readonly newlyQuarantined: boolean; readonly count: number; readonly reason?: string }
export interface HostBreakerOriginStats {
  readonly origin: string; readonly responses: number; readonly timeouts: number
  readonly consecutiveTimeouts: number; readonly quarantined: boolean; readonly reason?: string
  readonly throttled: number; readonly recoveries: number
}

interface OriginState {
  responses: number; timeouts: number; consecutive: number; quarantineReason: string | null
  throttled: number; recoveries: number; trips: number; quarantinedUntil: number; probeToken: number
}

/** Structured fail-fast error for a quarantined origin (named like the broker's circuit error for engine mapping). */
export class HostQuarantinedError extends Error {
  readonly code = 'HOST_QUARANTINED'
  readonly origin: string
  readonly reason: string
  constructor(origin: string, reason: string) {
    super(`Host quarantined after consecutive timeouts: ${origin}`)
    this.name = 'BrokerCircuitOpen'
    this.origin = origin
    this.reason = reason
  }
}

/** Canonical breaker key: `new URL(url).origin.toLowerCase()`; unparsable input is trimmed + lowercased. */
export function normalizeBreakerOrigin(urlOrOrigin: string): string {
  try { return new URL(urlOrOrigin).origin.toLowerCase() } catch { return urlOrOrigin.trim().toLowerCase() }
}

function errorField(err: unknown, key: 'name' | 'code' | 'message'): string {
  const v = (err as Record<string, unknown> | null | undefined)?.[key]
  return typeof v === 'string' ? v : ''
}

/** True for broker rate-limit deferrals (Retry-After / admission queue over budget), walking `cause` like `isTimeoutError`. */
export function isThrottleError(err: unknown): boolean {
  let cur: unknown = err
  for (let depth = 0; depth < 4 && cur !== null && cur !== undefined; depth += 1) {
    if (THROTTLE_ERROR_CODES.has(errorField(cur, 'code')) || errorField(cur, 'name') === 'BrokerThrottled') return true
    cur = (cur as { cause?: unknown }).cause
  }
  return false
}

/** True for transport hang / timeout errors (walks up to 4 `cause` levels, e.g. undici `fetch failed`). */
export function isTimeoutError(err: unknown): boolean {
  let cur: unknown = err
  for (let depth = 0; depth < 4 && cur !== null && cur !== undefined; depth += 1) {
    const name = errorField(cur, 'name')
    if (NON_TRANSPORT_ERROR_NAMES.has(name)) return false
    if (TIMEOUT_ERROR_NAMES.has(name) || TIMEOUT_ERROR_CODES.has(errorField(cur, 'code')) || TIMEOUT_MESSAGE_RE.test(errorField(cur, 'message'))) return true
    cur = (cur as { cause?: unknown }).cause
  }
  return false
}

function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  const n = typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : typeof raw === 'number' ? raw : Number.NaN
  return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.trunc(n))) : fallback
}

/** Resolve breaker options: explicit option > `KOVO_V9_HTTP_TIMEOUT_MS` / `KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS` > defaults. */
export function resolveHostTimeoutBreakerOptions(
  opts: HostTimeoutBreakerOptions = {},
  env: ConfigEnv = runtimeConfigEnv(),
): Required<Omit<HostTimeoutBreakerOptions, 'now'>> {
  return {
    requestTimeoutMs: clampInt(opts.requestTimeoutMs ?? env.KOVO_V9_HTTP_TIMEOUT_MS, DEFAULT_V9_REQUEST_TIMEOUT_MS, MIN_REQUEST_TIMEOUT_MS, MAX_REQUEST_TIMEOUT_MS),
    maxConsecutiveTimeouts: clampInt(opts.maxConsecutiveTimeouts ?? env.KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS, DEFAULT_V9_MAX_CONSECUTIVE_TIMEOUTS, 1, MAX_CONSECUTIVE_TIMEOUTS_CAP),
    quarantineCooldownMs: clampInt(opts.quarantineCooldownMs ?? env.KOVO_V9_HOST_QUARANTINE_COOLDOWN_MS, DEFAULT_V9_QUARANTINE_COOLDOWN_MS, MIN_REQUEST_TIMEOUT_MS, MAX_QUARANTINE_COOLDOWN_MS),
  }
}

export class HostTimeoutBreaker {
  readonly requestTimeoutMs: number
  readonly maxConsecutiveTimeouts: number
  readonly quarantineCooldownMs: number
  private readonly now: () => number
  private readonly origins = new Map<string, OriginState>()
  private nextProbeToken = 1

  constructor(opts: HostTimeoutBreakerOptions = {}, env: ConfigEnv = runtimeConfigEnv()) {
    const resolved = resolveHostTimeoutBreakerOptions(opts, env)
    this.requestTimeoutMs = resolved.requestTimeoutMs
    this.maxConsecutiveTimeouts = resolved.maxConsecutiveTimeouts
    this.quarantineCooldownMs = resolved.quarantineCooldownMs
    this.now = opts.now ?? Date.now
  }

  private state(origin: string): OriginState {
    const key = normalizeBreakerOrigin(origin)
    let s = this.origins.get(key)
    if (!s) {
      s = {
        responses: 0, timeouts: 0, consecutive: 0, quarantineReason: null,
        throttled: 0, recoveries: 0, trips: 0, quarantinedUntil: 0, probeToken: 0,
      }
      this.origins.set(key, s)
    }
    return s
  }

  /** Pure in-memory lookup (never touches the network). Read-only: never claims the half-open probe slot. */
  check(origin: string): HostCheckResult {
    const s = this.origins.get(normalizeBreakerOrigin(origin))
    if (!s?.quarantineReason) return { quarantined: false }
    return s.probeToken === 0 && this.now() >= s.quarantinedUntil
      ? { quarantined: false, halfOpenProbe: true }
      : { quarantined: true, reason: s.quarantineReason }
  }

  /** Admission: like `check`, but an expired cooldown claims the single half-open probe slot (concurrent callers fail fast). */
  admit(origin: string): HostCheckResult {
    const { probeToken: _probeToken, ...res } = this.admitOwned(origin)
    return res
  }

  /** `admit` + the half-open probe token: only that token may later release the slot or escalate the cooldown. */
  admitOwned(origin: string): HostAdmission {
    const res = this.check(origin)
    if (!res.halfOpenProbe) return { ...res, probeToken: null }
    const probeToken = this.nextProbeToken++
    this.state(origin).probeToken = probeToken
    return { ...res, probeToken }
  }

  /** True when `owner` holds the active half-open probe (an omitted owner is a trusted direct caller). */
  private ownsProbe(s: OriginState, owner: HostProbeOwner): boolean {
    return s.probeToken !== 0 && (owner === undefined || owner === s.probeToken)
  }

  private releaseIfOwner(s: OriginState, owner: HostProbeOwner): void {
    if (this.ownsProbe(s, owner)) s.probeToken = 0
  }

  /** Any HTTP response (any status) proves the origin is live: reset its counter and close any quarantine. */
  recordSuccess(origin: string): void {
    const s = this.state(origin)
    s.responses += 1
    s.consecutive = 0
    if (s.quarantineReason) { s.quarantineReason = null; s.trips = 0; s.recoveries += 1 }
    // Proof of life closes the quarantine, so any outstanding probe claim is moot.
    s.probeToken = 0
  }

  /** A rate-limit deferral is neither a hang nor proof of life: it only releases a half-open probe slot. */
  recordThrottled(origin: string, owner?: HostProbeOwner): void {
    const s = this.state(origin)
    s.throttled += 1
    this.releaseIfOwner(s, owner)
  }

  /** Non-timeout, non-response failure (denied, aborted…): release a claimed half-open probe slot without a verdict. */
  releaseProbe(origin: string, owner?: HostProbeOwner): void { this.releaseIfOwner(this.state(origin), owner) }

  /** A stale (non-owner) timeout during a half-open probe counts but never clears the claim or escalates the cooldown. */
  recordTimeout(origin: string, detail?: string, owner?: HostProbeOwner): HostTimeoutRecord {
    const s = this.state(origin)
    s.timeouts += 1
    s.consecutive += 1
    const halfOpenFailure = this.ownsProbe(s, owner)
    if (halfOpenFailure) s.probeToken = 0
    if (s.quarantineReason && !halfOpenFailure) return { newlyQuarantined: false, count: s.consecutive, reason: s.quarantineReason }
    if (!halfOpenFailure && s.consecutive < this.maxConsecutiveTimeouts) return { newlyQuarantined: false, count: s.consecutive }
    s.trips += 1
    const cooldown = Math.min(MAX_QUARANTINE_COOLDOWN_MS, this.quarantineCooldownMs * 2 ** Math.min(16, s.trips - 1))
    s.quarantinedUntil = this.now() + cooldown
    const suffix = detail ? `: ${detail.replace(/[\r\n\0]+/g, ' ').slice(0, 160)}` : ''
    s.quarantineReason = `${s.consecutive} consecutive request timeouts (>${this.requestTimeoutMs}ms); half-open retry in ${Math.round(cooldown / 1000)}s${suffix}`
    return { newlyQuarantined: !halfOpenFailure, count: s.consecutive, reason: s.quarantineReason }
  }

  quarantinedOrigins(): string[] {
    return [...this.origins].filter(([, s]) => s.quarantineReason !== null).map(([origin]) => origin)
  }

  /** Per-origin telemetry for report coverage facts (only origins that were actually probed). */
  originStats(): HostBreakerOriginStats[] {
    return [...this.origins].map(([origin, s]) => ({
      origin, responses: s.responses, timeouts: s.timeouts, consecutiveTimeouts: s.consecutive,
      quarantined: s.quarantineReason !== null, throttled: s.throttled, recoveries: s.recoveries, ...(s.quarantineReason ? { reason: s.quarantineReason } : {}),
    }))
  }
}

/**
 * Breaker-guarded send: fail fast (zero network) on a quarantined origin, count any response as success, and count
 * only transport hangs (never run-level aborts) as timeouts; `emitQuarantined` fires ONCE per trip (`host.quarantined`).
 */
export async function sendThroughHostBreaker<T>(breaker: HostTimeoutBreaker, origin: string, opts: {
  readonly aborted: () => boolean; readonly emitQuarantined: (message: string, detail: Record<string, string | number>) => void
}, send: () => Promise<T>): Promise<T> {
  const key = normalizeBreakerOrigin(origin), q = breaker.admitOwned(key)
  if (q.quarantined) throw new HostQuarantinedError(key, q.reason ?? 'consecutive request timeouts')
  const owner = q.probeToken
  let out: T
  try { out = await send() } catch (err) {
    const throttled = isThrottleError(err)
    if (throttled) breaker.recordThrottled(key, owner)
    const detail = err instanceof Error ? err.message : String(err)
    const rec = !throttled && !opts.aborted() && isTimeoutError(err) ? breaker.recordTimeout(key, detail, owner) : null
    if (!rec && !throttled) breaker.releaseProbe(key, owner)
    if (rec?.newlyQuarantined) {
      opts.emitQuarantined(`Quarantined ${key} after ${rec.count} consecutive request timeouts; further probes fail fast.`,
        { origin: key, consecutiveTimeouts: rec.count, reason: rec.reason ?? 'consecutive request timeouts', requestTimeoutMs: breaker.requestTimeoutMs })
    }
    throw err
  }
  breaker.recordSuccess(key)
  return out
}

/** Honest report outcome for one probed/quarantined origin. */
export const hostCoverageOutcome = (st: HostBreakerOriginStats): string => [st.quarantined
  ? `Quarantined (timed out): ${st.timeouts} request timeout(s), ${st.responses} response(s) before quarantine.`
  : `Probed (${st.responses} request${st.responses === 1 ? '' : 's'}) by the Option 7 v9 sweep.`,
st.throttled > 0 ? `Rate-limited (deferred by Retry-After) ${st.throttled} time(s).` : '',
st.recoveries > 0 ? `Recovered from quarantine ${st.recoveries} time(s) via half-open probe.` : ''].filter(Boolean).join(' ')
