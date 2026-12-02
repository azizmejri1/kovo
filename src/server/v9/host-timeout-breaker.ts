/**
 * Run-scoped per-origin timeout circuit breaker for the v9 live HTTP transport.
 *
 * A black-holed origin (TCP accepted, no response) used to burn ~30–35s per `http_send` with no
 * backoff. This breaker bounds every live probe with an explicit per-request timeout and, after
 * `maxConsecutiveTimeouts` consecutive timeouts on the same origin, quarantines that origin so every
 * later probe fails fast (<1ms, zero network) with a structured `BrokerCircuitOpen`-class error the
 * engine already maps to a "pivot to another origin" tool error.
 */

export const DEFAULT_V9_MAX_CONSECUTIVE_TIMEOUTS = 2
export const DEFAULT_V9_REQUEST_TIMEOUT_MS = 12_000
/** Matches the broker's own per-request timeout clamp (`[1s, 60s]`). */
const MIN_REQUEST_TIMEOUT_MS = 1_000
const MAX_REQUEST_TIMEOUT_MS = 60_000
const MAX_CONSECUTIVE_TIMEOUTS_CAP = 50

const TIMEOUT_ERROR_NAMES: ReadonlySet<string> = new Set(['AbortError', 'TimeoutError', 'ConnectTimeoutError', 'HeadersTimeoutError', 'BodyTimeoutError'])
const TIMEOUT_ERROR_CODES: ReadonlySet<string> = new Set([
  'ETIMEDOUT', 'ECONNABORTED', 'ESOCKETTIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'ABORT_ERR',
])
/** Policy/budget errors are never transport hangs, even when their message mentions a timeout. */
const NON_TRANSPORT_ERROR_NAMES: ReadonlySet<string> = new Set(['BrokerDenied', 'BrokerCircuitOpen', 'BudgetExceededError', 'HostQuarantinedError'])
const TIMEOUT_MESSAGE_RE = /\btimed?\s*out\b|\btimeout\b/i

export interface HostTimeoutBreakerOptions {
  readonly maxConsecutiveTimeouts?: number
  readonly requestTimeoutMs?: number
}

export interface HostCheckResult { readonly quarantined: boolean; readonly reason?: string }
export interface HostTimeoutRecord { readonly newlyQuarantined: boolean; readonly count: number; readonly reason?: string }
export interface HostBreakerOriginStats {
  readonly origin: string; readonly responses: number; readonly timeouts: number
  readonly consecutiveTimeouts: number; readonly quarantined: boolean; readonly reason?: string
}

interface OriginState { responses: number; timeouts: number; consecutive: number; quarantineReason: string | null }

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
export function resolveHostTimeoutBreakerOptions(opts: HostTimeoutBreakerOptions = {}, env: NodeJS.ProcessEnv = process.env): Required<HostTimeoutBreakerOptions> {
  return {
    requestTimeoutMs: clampInt(opts.requestTimeoutMs ?? env.KOVO_V9_HTTP_TIMEOUT_MS, DEFAULT_V9_REQUEST_TIMEOUT_MS, MIN_REQUEST_TIMEOUT_MS, MAX_REQUEST_TIMEOUT_MS),
    maxConsecutiveTimeouts: clampInt(opts.maxConsecutiveTimeouts ?? env.KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS, DEFAULT_V9_MAX_CONSECUTIVE_TIMEOUTS, 1, MAX_CONSECUTIVE_TIMEOUTS_CAP),
  }
}

export class HostTimeoutBreaker {
  readonly requestTimeoutMs: number
  readonly maxConsecutiveTimeouts: number
  private readonly origins = new Map<string, OriginState>()

  constructor(opts: HostTimeoutBreakerOptions = {}, env: NodeJS.ProcessEnv = process.env) {
    const resolved = resolveHostTimeoutBreakerOptions(opts, env)
    this.requestTimeoutMs = resolved.requestTimeoutMs
    this.maxConsecutiveTimeouts = resolved.maxConsecutiveTimeouts
  }

  private state(origin: string): OriginState {
    const key = normalizeBreakerOrigin(origin)
    let s = this.origins.get(key)
    if (!s) { s = { responses: 0, timeouts: 0, consecutive: 0, quarantineReason: null }; this.origins.set(key, s) }
    return s
  }

  /** Pure in-memory lookup (never touches the network). */
  check(origin: string): HostCheckResult {
    const reason = this.origins.get(normalizeBreakerOrigin(origin))?.quarantineReason
    return reason ? { quarantined: true, reason } : { quarantined: false }
  }

  /** Any HTTP response (any status) proves the origin is live: reset its consecutive-timeout counter. */
  recordSuccess(origin: string): void {
    const s = this.state(origin)
    s.responses += 1
    s.consecutive = 0
  }

  recordTimeout(origin: string, detail?: string): HostTimeoutRecord {
    const s = this.state(origin)
    s.timeouts += 1
    s.consecutive += 1
    if (s.quarantineReason) return { newlyQuarantined: false, count: s.consecutive, reason: s.quarantineReason }
    if (s.consecutive < this.maxConsecutiveTimeouts) return { newlyQuarantined: false, count: s.consecutive }
    const suffix = detail ? `: ${detail.replace(/[\r\n\0]+/g, ' ').slice(0, 160)}` : ''
    s.quarantineReason = `${s.consecutive} consecutive request timeouts (>${this.requestTimeoutMs}ms)${suffix}`
    return { newlyQuarantined: true, count: s.consecutive, reason: s.quarantineReason }
  }

  quarantinedOrigins(): string[] {
    return [...this.origins].filter(([, s]) => s.quarantineReason !== null).map(([origin]) => origin)
  }

  /** Per-origin telemetry for report coverage facts (only origins that were actually probed). */
  originStats(): HostBreakerOriginStats[] {
    return [...this.origins].map(([origin, s]) => ({
      origin, responses: s.responses, timeouts: s.timeouts, consecutiveTimeouts: s.consecutive,
      quarantined: s.quarantineReason !== null, ...(s.quarantineReason ? { reason: s.quarantineReason } : {}),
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
  const key = normalizeBreakerOrigin(origin), q = breaker.check(key)
  if (q.quarantined) throw new HostQuarantinedError(key, q.reason ?? 'consecutive request timeouts')
  let out: T
  try { out = await send() } catch (err) {
    const rec = !opts.aborted() && isTimeoutError(err) ? breaker.recordTimeout(key, err instanceof Error ? err.message : String(err)) : null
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
export const hostCoverageOutcome = (st: HostBreakerOriginStats): string => st.quarantined
  ? `Quarantined (timed out): ${st.timeouts} request timeout(s), ${st.responses} response(s) before quarantine.`
  : `Probed (${st.responses} request${st.responses === 1 ? '' : 's'}) by the Option 7 v9 sweep.`
