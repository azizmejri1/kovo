/**
 * V9-A5: Sticky-session adaptive provider circuit-breaker router.
 *
 * Pure, dependency-free routing primitive layered over `ModelPool` candidate ordering in
 * `providerPool` (`src/server/runtime/llm/provider.ts`):
 *   - Sticky session affinity: a persistent investigator/session (`investigatorId ?? sessionId`) stays
 *     pinned to the provider that last served it successfully while that provider is routable.
 *   - Per-provider sliding-window circuit breaker (`CLOSED` -> `OPEN` -> `HALF_OPEN` -> `CLOSED`):
 *     trips ONLY on `>= consecutiveFailureThreshold` consecutive provider errors (429 / quota / auth /
 *     5xx / stall / stream drop / other) inside `windowMs`, on a windowed error rate, or on an explicit
 *     stall timeout. A single quota/auth failure never trips by itself (`providerPool` keeps per-turn
 *     failover parity). `OPEN` cooldowns back off exponentially across consecutive opens (capped,
 *     `Retry-After` honored up to `maxCooldownMs`), and `HALF_OPEN` admits exactly one in-flight probe.
 *   - Fail-available: routing never returns an empty list for a non-empty candidate set; when every
 *     candidate is shed, candidates are ordered by earliest `cooldownUntilMs`.
 *
 * Everything is typed records driven by an injectable clock (`now`) — no timers, no text parsing.
 */

export type ProviderCircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN'

/** Typed provider failure kinds (superset of the runtime `ProviderFailureKind`). */
export type ProviderCircuitFailureKind =
  | 'rate_limited'
  | 'quota'
  | 'auth'
  | 'server'
  | 'stall'
  | 'stall_timeout'
  | 'stream_drop'
  | 'context_overflow'
  | 'other'

export interface ProviderCircuitFailureInput {
  kind: ProviderCircuitFailureKind
  status?: number | null
  retryAfterMs?: number | null
  /** Observed no-token stall duration; trips immediately once `>= stallTimeoutMs`. */
  stallDurationMs?: number | null
  isStallTimeout?: boolean
  /** Hard (non-transient) failure flag from the typed classifier (telemetry only; never trips alone). */
  hard?: boolean
}

/** Session affinity input: a canonical key string, or `{ investigatorId ?? sessionId }`. */
export type SessionKeyInput = string | { sessionId?: string | null; investigatorId?: string | null } | null | undefined

export interface ProviderCircuitBreakerOptions {
  now?: () => number
  windowMs?: number
  cooldownMs?: number
  maxCooldownMs?: number
  consecutiveFailureThreshold?: number
  errorRateThreshold?: number
  minCallsForErrorRate?: number
  stallTimeoutMs?: number
  maxStickySessions?: number
  /** Lease after which an unreported `HALF_OPEN` probe slot is reclaimed (self-healing). */
  probeLeaseMs?: number
  /** Bound on tracked provider records (oldest inserted evicted on overflow). */
  maxTrackedProviders?: number
  /** Bound on sliding-window samples retained per provider. */
  maxWindowSamples?: number
}

export interface ProviderCircuitOutcome {
  atMs: number
  ok: boolean
  retryableError: boolean
}

export interface ProviderCircuitProviderSnapshot {
  state: ProviderCircuitState
  trips: number
  consecutiveFailures: number
  consecutiveOpens: number
  windowCalls: number
  windowErrors: number
  errorRate: number
  cooldownUntilMs: number | null
  halfOpenProbeInFlight: boolean
}

export interface ProviderCircuitTotals {
  trips: number
  stickyHits: number
  stickyFailovers: number
  avoidedRetries: number
  allOpenFallbacks: number
  activeStickySessions: number
}

export interface ProviderCircuitRouterSnapshot {
  providers: Record<string, ProviderCircuitProviderSnapshot>
  totals: ProviderCircuitTotals
}

export interface ProviderCircuitOrderResult<T> {
  ordered: T[]
  allOpenFallback: boolean
  probeProviderId: string | null
  /** Canonical session key used for affinity (pass back to `recordSuccess` / `recordFailure`). */
  sessionKey: string | null
}

export interface ProviderCircuitRouteDecision {
  providerId: string | null
  state: ProviderCircuitState | null
  sticky: boolean
  stickyFailover: boolean
  allOpenFallback: boolean
  probe: boolean
  sessionKey: string | null
}

interface ProviderCircuitConfig {
  windowMs: number
  cooldownMs: number
  maxCooldownMs: number
  consecutiveFailureThreshold: number
  errorRateThreshold: number
  minCallsForErrorRate: number
  stallTimeoutMs: number
  maxStickySessions: number
  probeLeaseMs: number
  maxTrackedProviders: number
  maxWindowSamples: number
}

interface ProviderCircuitRecord {
  state: ProviderCircuitState
  outcomes: ProviderCircuitOutcome[]
  consecutiveFailures: number
  consecutiveOpens: number
  trips: number
  cooldownUntilMs: number | null
  halfOpenProbeInFlight: boolean
  probeClaimedAtMs: number | null
}

type FailureSeverity = 'neutral' | 'retryable' | 'trip'

type CandidateAvailability = 'routable' | 'probe' | 'open' | 'busy'

function finiteAtLeast(value: number | undefined, fallback: number, min: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? Math.max(min, value) : fallback
}

function resolveConfig(options: ProviderCircuitBreakerOptions): ProviderCircuitConfig {
  const d = ProviderCircuitBreakerRouter.DEFAULTS
  const cooldownMs = finiteAtLeast(options.cooldownMs, d.cooldownMs, 0)
  const rate = finiteAtLeast(options.errorRateThreshold, d.errorRateThreshold, 0)
  return {
    windowMs: finiteAtLeast(options.windowMs, d.windowMs, 1),
    cooldownMs,
    maxCooldownMs: Math.max(cooldownMs, finiteAtLeast(options.maxCooldownMs, d.maxCooldownMs, 0)),
    consecutiveFailureThreshold: Math.floor(finiteAtLeast(options.consecutiveFailureThreshold, d.consecutiveFailureThreshold, 1)),
    errorRateThreshold: Math.min(1, rate),
    minCallsForErrorRate: Math.floor(finiteAtLeast(options.minCallsForErrorRate, d.minCallsForErrorRate, 1)),
    stallTimeoutMs: finiteAtLeast(options.stallTimeoutMs, d.stallTimeoutMs, 0),
    maxStickySessions: Math.floor(finiteAtLeast(options.maxStickySessions, d.maxStickySessions, 1)),
    probeLeaseMs: finiteAtLeast(options.probeLeaseMs, d.probeLeaseMs, 0),
    maxTrackedProviders: Math.floor(finiteAtLeast(options.maxTrackedProviders, d.maxTrackedProviders, 1)),
    maxWindowSamples: Math.floor(finiteAtLeast(options.maxWindowSamples, d.maxWindowSamples, 1)),
  }
}

function classifyFailure(failure: ProviderCircuitFailureInput, stallTimeoutMs: number): FailureSeverity {
  if (failure.kind === 'context_overflow') return 'neutral'
  if (failure.kind === 'stall_timeout' || failure.isStallTimeout === true) return 'trip'
  if (failure.kind === 'stall' && typeof failure.stallDurationMs === 'number' && failure.stallDurationMs >= stallTimeoutMs) return 'trip'
  return 'retryable'
}

function emptyRecord(): ProviderCircuitRecord {
  return {
    state: 'CLOSED',
    outcomes: [],
    consecutiveFailures: 0,
    consecutiveOpens: 0,
    trips: 0,
    cooldownUntilMs: null,
    halfOpenProbeInFlight: false,
    probeClaimedAtMs: null,
  }
}

export class ProviderCircuitBreakerRouter {
  static readonly DEFAULTS: Readonly<Required<Omit<ProviderCircuitBreakerOptions, 'now'>>> = Object.freeze({
    windowMs: 60_000,
    cooldownMs: 30_000,
    maxCooldownMs: 120_000,
    consecutiveFailureThreshold: 3,
    errorRateThreshold: 0.4,
    minCallsForErrorRate: 6,
    stallTimeoutMs: 30_000,
    maxStickySessions: 4096,
    probeLeaseMs: 120_000,
    maxTrackedProviders: 1024,
    maxWindowSamples: 512,
  })

  private readonly now: () => number
  private readonly config: ProviderCircuitConfig
  private readonly providers = new Map<string, ProviderCircuitRecord>()
  private readonly sessionAffinity = new Map<string, string>()
  private readonly totals: Omit<ProviderCircuitTotals, 'activeStickySessions'> = {
    trips: 0, stickyHits: 0, stickyFailovers: 0, avoidedRetries: 0, allOpenFallbacks: 0,
  }

  constructor(options: ProviderCircuitBreakerOptions = {}) {
    this.now = options.now ?? (() => Date.now())
    this.config = resolveConfig(options)
  }

  /** Canonical affinity key: a string is used as-is; objects resolve `investigatorId ?? sessionId`. */
  resolveSessionKey(session: SessionKeyInput): string | null {
    if (session === null || session === undefined) return null
    const raw = typeof session === 'string' ? session : (session.investigatorId?.trim() || session.sessionId)
    const key = raw?.trim()
    return key ? key : null
  }

  /** Current state, evaluated at `now()` (an expired `OPEN` reports `HALF_OPEN`). */
  getProviderState(providerId: string): ProviderCircuitState {
    const rec = this.providers.get(providerId)
    return rec ? this.refresh(rec, this.now()).state : 'CLOSED'
  }

  /** Pinned provider for a session, if any. */
  getStickyProvider(session: SessionKeyInput): string | null {
    const key = this.resolveSessionKey(session)
    return key ? this.sessionAffinity.get(key) ?? null : null
  }

  clearSession(sessionKey: string): void {
    const key = this.resolveSessionKey(sessionKey)
    if (key) this.sessionAffinity.delete(key)
  }

  reset(): void {
    this.providers.clear()
    this.sessionAffinity.clear()
    this.totals.trips = 0
    this.totals.stickyHits = 0
    this.totals.stickyFailovers = 0
    this.totals.avoidedRetries = 0
    this.totals.allOpenFallbacks = 0
  }

  /** Select the single best provider id (claims the `HALF_OPEN` probe slot when selected). */
  select(candidates: readonly string[], session?: SessionKeyInput): ProviderCircuitRouteDecision {
    const pinnedBefore = this.getStickyProvider(session)
    const failoversBefore = this.totals.stickyFailovers
    const result = this.orderCandidates(candidates.map(id => ({ id })), session)
    const providerId = result.ordered[0]?.id ?? null
    return {
      providerId,
      state: providerId === null ? null : this.getProviderState(providerId),
      sticky: providerId !== null && providerId === pinnedBefore && !result.allOpenFallback,
      stickyFailover: this.totals.stickyFailovers > failoversBefore,
      allOpenFallback: result.allOpenFallback,
      probe: providerId !== null && result.probeProviderId === providerId,
      sessionKey: result.sessionKey,
    }
  }

  /**
   * Order `ModelPool` candidates: sticky pin first when routable, `OPEN` / probe-busy `HALF_OPEN`
   * candidates shed (counted as avoided retries), and a fail-available earliest-cooldown fallback
   * when nothing is routable. Claims the `HALF_OPEN` probe slot if the first candidate needs one.
   */
  orderCandidates<T extends { id: string }>(candidates: readonly T[], session?: SessionKeyInput): ProviderCircuitOrderResult<T> {
    const sessionKey = this.resolveSessionKey(session)
    if (!candidates.length) return { ordered: [], allOpenFallback: false, probeProviderId: null, sessionKey }
    const now = this.now()
    const routable: T[] = []
    const shed: T[] = []
    let openSkipped = 0
    for (const candidate of candidates) {
      const availability = this.availability(candidate.id, now)
      if (availability === 'routable' || availability === 'probe') routable.push(candidate)
      else {
        shed.push(candidate)
        if (availability === 'open') openSkipped++
      }
    }
    if (!routable.length) return this.allOpenFallback(shed, sessionKey)
    this.totals.avoidedRetries += openSkipped
    const pinned = sessionKey ? this.sessionAffinity.get(sessionKey) : undefined
    if (pinned !== undefined) {
      const pinnedIdx = routable.findIndex(c => c.id === pinned)
      if (pinnedIdx >= 0) {
        this.totals.stickyHits++
        if (pinnedIdx > 0) routable.unshift(...routable.splice(pinnedIdx, 1))
      } else {
        this.totals.stickyFailovers++
      }
    }
    const first = routable[0]
    const probeProviderId = this.availability(first.id, now) === 'probe' ? this.claimProbe(first.id, now) : null
    return { ordered: routable, allOpenFallback: false, probeProviderId, sessionKey }
  }

  /** Record a successful turn: closes the circuit (probe or late success) and pins the session. */
  recordSuccess(providerId: string, session?: SessionKeyInput): void {
    const now = this.now()
    const rec = this.refresh(this.ensure(providerId), now)
    if (rec.state !== 'CLOSED') {
      rec.state = 'CLOSED'
      rec.consecutiveOpens = 0
      rec.cooldownUntilMs = null
      rec.outcomes = []
    }
    rec.halfOpenProbeInFlight = false
    rec.probeClaimedAtMs = null
    this.pushOutcome(rec, { atMs: now, ok: true, retryableError: false }, now)
    this.pin(session, providerId)
  }

  /** Record a typed failure: updates the sliding window / streak and trips `OPEN` when warranted. */
  recordFailure(providerId: string, failure: ProviderCircuitFailureInput, _session?: SessionKeyInput): void {
    const now = this.now()
    const rec = this.refresh(this.ensure(providerId), now)
    const severity = classifyFailure(failure, this.config.stallTimeoutMs)
    if (severity === 'neutral') {
      // Non-provider errors never penalize health; just release a probe slot without a verdict.
      rec.halfOpenProbeInFlight = false
      rec.probeClaimedAtMs = null
      return
    }
    this.pushOutcome(rec, { atMs: now, ok: false, retryableError: severity === 'retryable' }, now)
    if (rec.state === 'OPEN') return
    if (rec.state === 'HALF_OPEN' || severity === 'trip' || this.shouldTrip(rec)) this.trip(rec, now, failure.retryAfterMs)
  }

  getSnapshot(): ProviderCircuitRouterSnapshot {
    const now = this.now()
    const providers: Record<string, ProviderCircuitProviderSnapshot> = {}
    for (const [id, stored] of this.providers) {
      const rec = this.refresh(stored, now)
      this.pruneWindow(rec, now)
      const windowCalls = rec.outcomes.length
      const windowErrors = rec.outcomes.reduce((n, o) => n + (o.ok ? 0 : 1), 0)
      providers[id] = {
        state: rec.state,
        trips: rec.trips,
        consecutiveFailures: rec.consecutiveFailures,
        consecutiveOpens: rec.consecutiveOpens,
        windowCalls,
        windowErrors,
        errorRate: windowCalls ? windowErrors / windowCalls : 0,
        cooldownUntilMs: rec.cooldownUntilMs,
        halfOpenProbeInFlight: rec.halfOpenProbeInFlight,
      }
    }
    return { providers, totals: { ...this.totals, activeStickySessions: this.sessionAffinity.size } }
  }

  private allOpenFallback<T extends { id: string }>(shed: T[], sessionKey: string | null): ProviderCircuitOrderResult<T> {
    this.totals.allOpenFallbacks++
    const cooldownOf = (id: string): number => this.providers.get(id)?.cooldownUntilMs ?? Number.NEGATIVE_INFINITY
    const ordered = shed
      .map((candidate, idx) => ({ candidate, idx, until: cooldownOf(candidate.id) }))
      .sort((a, b) => (a.until - b.until) || (a.idx - b.idx))
      .map(entry => entry.candidate)
    return { ordered, allOpenFallback: true, probeProviderId: null, sessionKey }
  }

  private availability(providerId: string, now: number): CandidateAvailability {
    const rec = this.providers.get(providerId)
    if (!rec) return 'routable'
    this.refresh(rec, now)
    if (rec.state === 'CLOSED') return 'routable'
    if (rec.state === 'OPEN') return 'open'
    return rec.halfOpenProbeInFlight ? 'busy' : 'probe'
  }

  private claimProbe(providerId: string, now: number): string {
    const rec = this.ensure(providerId)
    rec.halfOpenProbeInFlight = true
    rec.probeClaimedAtMs = now
    return providerId
  }

  /** Lazy time-driven transitions: expired `OPEN` -> `HALF_OPEN`; stale probe leases reclaimed. */
  private refresh(rec: ProviderCircuitRecord, now: number): ProviderCircuitRecord {
    if (rec.state === 'OPEN' && rec.cooldownUntilMs !== null && now >= rec.cooldownUntilMs) {
      rec.state = 'HALF_OPEN'
      rec.halfOpenProbeInFlight = false
      rec.probeClaimedAtMs = null
    }
    if (rec.state === 'HALF_OPEN' && rec.halfOpenProbeInFlight && rec.probeClaimedAtMs !== null
      && now - rec.probeClaimedAtMs >= this.config.probeLeaseMs) {
      rec.halfOpenProbeInFlight = false
      rec.probeClaimedAtMs = null
    }
    return rec
  }

  private shouldTrip(rec: ProviderCircuitRecord): boolean {
    if (rec.consecutiveFailures >= this.config.consecutiveFailureThreshold) return true
    const windowCalls = rec.outcomes.length
    if (windowCalls < this.config.minCallsForErrorRate) return false
    const windowErrors = rec.outcomes.reduce((n, o) => n + (o.ok ? 0 : 1), 0)
    return windowErrors / windowCalls >= this.config.errorRateThreshold
  }

  private trip(rec: ProviderCircuitRecord, now: number, retryAfterMs: number | null | undefined): void {
    rec.consecutiveOpens++
    rec.trips++
    this.totals.trips++
    const backoff = Math.min(this.config.maxCooldownMs, this.config.cooldownMs * 2 ** (rec.consecutiveOpens - 1))
    const hinted = typeof retryAfterMs === 'number' && Number.isFinite(retryAfterMs) && retryAfterMs > 0
      ? Math.min(retryAfterMs, this.config.maxCooldownMs)
      : 0
    rec.state = 'OPEN'
    rec.cooldownUntilMs = now + Math.max(backoff, hinted)
    rec.halfOpenProbeInFlight = false
    rec.probeClaimedAtMs = null
  }

  private pushOutcome(rec: ProviderCircuitRecord, outcome: ProviderCircuitOutcome, now: number): void {
    rec.outcomes.push(outcome)
    this.pruneWindow(rec, now)
  }

  private pruneWindow(rec: ProviderCircuitRecord, now: number): void {
    const floor = now - this.config.windowMs
    let drop = 0
    while (drop < rec.outcomes.length && rec.outcomes[drop].atMs < floor) drop++
    const overflow = rec.outcomes.length - drop - this.config.maxWindowSamples
    if (overflow > 0) drop += overflow
    if (drop > 0) rec.outcomes.splice(0, drop)
    // Consecutive failures are the trailing error streak inside the window (errors older than
    // `windowMs` never count; neutral errors are not recorded and never break or extend a streak).
    let streak = 0
    for (let i = rec.outcomes.length - 1; i >= 0 && !rec.outcomes[i].ok; i--) streak++
    rec.consecutiveFailures = streak
  }

  private ensure(providerId: string): ProviderCircuitRecord {
    const existing = this.providers.get(providerId)
    if (existing) return existing
    if (this.providers.size >= this.config.maxTrackedProviders) {
      const oldest = this.providers.keys().next()
      if (!oldest.done) this.providers.delete(oldest.value)
    }
    const rec = emptyRecord()
    this.providers.set(providerId, rec)
    return rec
  }

  private pin(session: SessionKeyInput, providerId: string): void {
    const key = this.resolveSessionKey(session)
    if (!key) return
    this.sessionAffinity.delete(key)
    while (this.sessionAffinity.size >= this.config.maxStickySessions) {
      const oldest = this.sessionAffinity.keys().next()
      if (oldest.done) break
      this.sessionAffinity.delete(oldest.value)
    }
    this.sessionAffinity.set(key, providerId)
  }
}
