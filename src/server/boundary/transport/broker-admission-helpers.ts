/**
 * Request-broker circuit layer: aggregate (apex / IP) rate buckets, synchronized-batch locks, and
 * origin/route circuit breakers with exponential half-open backoff.
 *
 * Split out of `broker-admission.ts` (behavior-preserving, verbatim moves; `private` -> `protected`
 * where the admission layer calls the member). `RequestBroker` in `./broker.ts` is the only
 * concrete subclass.
 */
import type { SecondOrderStore } from './canary-broker.ts'
import {
  type AggregateBucketKind,
  classifyTargetClass,
  classifyTargetLoadStatus,
  normalizeIpBucketKey,
  TARGET_LOAD_POLICY_DEFAULTS,
  type TargetClass,
} from '../../target-load-policy.ts'
import { type OriginBudgetEvent, recordOriginWireFailure } from './origin-budget-breaker.ts'
import { BrokerJarBase } from './broker-jar.ts'
import {
  type AggregateRateBucket,
  BrokerCircuitOpen,
  BrokerDenied,
  type OriginHealth,
  routeCircuitKey,
  type RouteHealth,
  type RouteScope,
  routeScopeLabel,
  routeScopeTemplate,
} from './broker-types.ts'
import type { Grant } from './broker.ts'

export function resolveGrantMaxRps(grant: Grant, fallback: number): number {
  const live = grant.getMaxRpsPerOrigin ? grant.getMaxRpsPerOrigin() : grant.maxRpsPerOrigin
  return typeof live === 'number' && Number.isFinite(live) && live > 0 ? live : fallback
}

export function refillTokenBucket(
  bucket: { tokens: number; lastRefill: number },
  rps: number,
  now: number,
): void {
  const elapsedSec = Math.max(0, (now - bucket.lastRefill) / 1000)
  bucket.tokens = Math.min(rps, bucket.tokens + elapsedSec * rps)
  bucket.lastRefill = now
}

export function computeTokenWaitMs(tokens: number, rps: number): number {
  return tokens < 1 ? Math.min(250, Math.max(20, Math.ceil(((1 - tokens) / rps) * 1000))) : 0
}

/** Aggregate-bucket, batch-lock, and circuit-breaker layer of `RequestBroker`. */
export abstract class BrokerCircuitBase extends BrokerJarBase {
  private isAggregateKeyReferenced(kind: AggregateBucketKind, key: string): boolean {
    for (const runKinds of this.activeAggregateKeysByRun.values()) {
      if (runKinds.get(kind)?.has(key)) return true
    }
    return false
  }

  private evictAggregateBucketsIfNeeded(kind: AggregateBucketKind, now: number): void {
    const map = this.aggregateBuckets[kind]
    if (map.size < TARGET_LOAD_POLICY_DEFAULTS.maxAggregateBuckets) return
    for (const [key, bucket] of map) {
      if (
        bucket.inFlight <= 0 &&
        now - bucket.lastUsed >= TARGET_LOAD_POLICY_DEFAULTS.aggregateBucketIdleTtlMs &&
        !this.isAggregateKeyReferenced(kind, key)
      ) {
        map.delete(key)
      }
    }
    while (map.size >= TARGET_LOAD_POLICY_DEFAULTS.maxAggregateBuckets) {
      let evicted = false
      for (const [key, bucket] of map) {
        if (bucket.inFlight <= 0) {
          map.delete(key)
          evicted = true
          break
        }
      }
      if (!evicted) break
    }
  }

  protected acquireAggregateBucket(
    kind: AggregateBucketKind,
    key: string,
    rps: number,
    now: number,
    runKey?: string,
  ): AggregateRateBucket {
    const map = this.aggregateBuckets[kind]
    let bucket = map.get(key)
    if (!bucket) {
      this.evictAggregateBucketsIfNeeded(kind, now)
      bucket = { tokens: rps, lastRefill: now, lastUsed: now, inFlight: 0 }
      map.set(key, bucket)
    } else {
      map.delete(key)
      bucket.lastUsed = now
      map.set(key, bucket)
      refillTokenBucket(bucket, rps, now)
    }
    if (runKey) {
      let runKinds = this.activeAggregateKeysByRun.get(runKey)
      if (!runKinds) {
        runKinds = new Map()
        this.activeAggregateKeysByRun.set(runKey, runKinds)
      }
      let keys = runKinds.get(kind)
      if (!keys) {
        keys = new Set()
        runKinds.set(kind, keys)
      }
      keys.add(key)
    }
    return bucket
  }

  protected disposeAggregateBuckets(runKey: string, now: number): void {
    const runKinds = this.activeAggregateKeysByRun.get(runKey)
    this.activeAggregateKeysByRun.delete(runKey)
    for (const kind of ['apex', 'ip'] as const) {
      const map = this.aggregateBuckets[kind]
      const keys = runKinds?.get(kind)
      if (keys) {
        for (const key of keys) {
          if (!this.isAggregateKeyReferenced(kind, key)) {
            const bucket = map.get(key)
            if (!bucket || bucket.inFlight <= 0) {
              map.delete(key)
              this.lastAggregateWaitEventAt.delete(`${kind}:${key}`)
            }
          }
        }
      }
      for (const [key, bucket] of map) {
        if (
          bucket.inFlight <= 0 &&
          now - bucket.lastUsed >= TARGET_LOAD_POLICY_DEFAULTS.aggregateBucketIdleTtlMs &&
          !this.isAggregateKeyReferenced(kind, key)
        ) {
          map.delete(key)
          this.lastAggregateWaitEventAt.delete(`${kind}:${key}`)
        }
      }
    }
  }

  /** Read-only count of active external registrable-apex rate buckets (diagnostics/tests). */
  getApexBucketCount(): number {
    return this.aggregateBuckets.apex.size
  }

  /** Read-only count of active external per-IP aggregate rate/concurrency buckets (diagnostics/tests). */
  getIpBucketCount(): number {
    return this.aggregateBuckets.ip.size
  }

  /** Read-only aggregate in-flight count for an external IP bucket (diagnostics/tests). */
  getIpInFlight(ipAddress: string): number {
    const key = normalizeIpBucketKey(ipAddress)
    return key ? (this.aggregateBuckets.ip.get(key)?.inFlight ?? 0) : 0
  }

  protected isBatchLockActive(state: OriginHealth, now = this.now()): boolean {
    if (!state.batchLock) return false
    if (state.batchLock.expiresAt <= now) {
      state.batchLock = undefined
      return false
    }
    return true
  }

  protected acquireBatchLock(
    origin: string,
    defaultRps: number,
    owner: string,
    ttlMs: number,
  ): void {
    const state = this.health(origin, defaultRps)
    const now = this.now()
    if (this.isBatchLockActive(state, now)) {
      throw new BrokerDenied(`Another synchronized batch is already running for ${origin}.`)
    }
    state.batchLock = { owner, expiresAt: now + Math.max(1, ttlMs) }
  }

  protected releaseBatchLock(origin: string, owner: string): void {
    const state = this.origins.get(origin)
    if (state?.batchLock?.owner === owner) {
      state.batchLock = undefined
    }
  }

  /** Read-only per-origin in-flight slot count (diagnostics/tests). */
  getOriginInFlight(origin: string): number {
    return this.origins.get(origin)?.inFlight ?? 0
  }

  /** Read-only per-origin batch lock state respecting owner TTL (diagnostics/tests). */
  isOriginBatchLocked(origin: string): boolean {
    const state = this.origins.get(origin)
    return state ? this.isBatchLockActive(state) : false
  }

  /** Origin-wide circuit (connection resets/timeouts/global 502–504 & 520–526/429 exhaustion). */
  isCircuitOpen(origin: string): boolean {
    const state = this.origins.get(origin)
    if (!state?.openReason) return false
    if (state.openUntil !== undefined && this.now() >= state.openUntil) {
      // Half-open: allow a single recovery probe by clearing the hard block.
      state.openReason = undefined
      state.openUntil = undefined
      state.errors5xx = []
      return false
    }
    return true
  }

  /** Read-only breaker snapshot (tests/diagnostics); never contains request content. */
  getCircuitState(origin: string): {
    open: boolean
    reason: string | null
    openUntil: number | null
    backoffMs: number
    consecutiveOpens: number
    failures5xx: number
    errors429: number
    probeInduced5xx: number
    adaptiveRps: number | null
    retryAfterUntil: number | null
  } {
    const state = this.origins.get(origin)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? 30_000
    const inWindow = (ts: number) => now - ts < windowMs
    return {
      open: this.isCircuitOpen(origin),
      reason: state?.openReason ?? null,
      openUntil: state?.openUntil ?? null,
      backoffMs: state?.backoffMs ?? 0,
      consecutiveOpens: state?.consecutiveOpens ?? 0,
      failures5xx: state?.errors5xx.filter(inWindow).length ?? 0,
      errors429: state?.errors429.filter(inWindow).length ?? 0,
      probeInduced5xx: state?.probeInduced5xx.filter(inWindow).length ?? 0,
      adaptiveRps: state?.adaptiveRps ?? null,
      retryAfterUntil: state?.retryAfterUntil ?? null,
    }
  }

  /** Route-scoped breaker snapshot (tests/diagnostics); a bare template means `GET`. */
  getRouteCircuitState(
    origin: string,
    route: RouteScope,
  ): {
    open: boolean
    openUntil: number | null
    cooldownMs: number
    consecutiveOpens: number
    failures: number
  } {
    const h = this.routeCircuits.get(routeCircuitKey(origin, route))
    return {
      open: this.isRouteCircuitOpen(origin, route),
      openUntil: h?.openUntil ?? null,
      cooldownMs: h?.cooldownMs ?? 0,
      consecutiveOpens: h?.consecutiveOpens ?? 0,
      failures: h?.failures.length ?? 0,
    }
  }

  /** Route-scoped circuit for ordinary 5xx responses, keyed by method (+ Server Action selector). */
  isRouteCircuitOpen(origin: string, scope: RouteScope): boolean {
    const route = this.routeCircuits.get(routeCircuitKey(origin, scope))
    if (!route?.openUntil) return false
    if (this.now() >= route.openUntil) {
      route.halfOpen = true
      route.openUntil = undefined
      return false
    }
    return true
  }

  resetCircuit(origin?: string) {
    if (origin) {
      const h = this.origins.get(origin)
      if (h) {
        h.errors5xx = []
        h.errors429 = []
        h.openReason = undefined
        h.openUntil = undefined
        h.retryAfterUntil = undefined
        h.adaptiveRps = undefined
        h.consecutiveOpens = 0
        h.backoffMs = 0
        h.probeInduced5xx = []
      }
      for (const key of [...this.routeCircuits.keys()]) {
        if (key.startsWith(`${origin}\0`)) this.routeCircuits.delete(key)
      }
    } else {
      this.origins.clear()
      this.aggregateBuckets.apex.clear()
      this.aggregateBuckets.ip.clear()
      this.activeAggregateKeysByRun.clear()
      this.lastAggregateWaitEventAt.clear()
      this.routeCircuits.clear()
    }
  }

  /**
   * Per-origin exponential backoff. A first trip waits `base`; each consecutive re-trip doubles
   * the wait up to `max`, after which the circuit half-opens automatically (see `isCircuitOpen`).
   * A successful recovery response resets the sequence to zero.
   */
  protected cooldownMs(consecutiveOpens: number): number {
    const base = Math.max(
      1,
      this.options.circuitCooldownMs ??
        this.options.circuitBackoffBaseMs ??
        TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs,
    )
    const max = Math.max(
      base,
      this.options.circuitBackoffMaxMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffMaxMs,
    )
    const exponent = Math.min(16, Math.max(0, consecutiveOpens - 1))
    return Math.min(max, Math.round(base * 2 ** exponent))
  }

  protected assertRouteCircuit(origin: string, route: RouteScope): void {
    if (!this.isRouteCircuitOpen(origin, route)) return
    throw new BrokerCircuitOpen(
      origin,
      `Route ${routeScopeLabel(route)} tripped its 5xx circuit; half-open retry pending.`,
      'route',
      routeScopeTemplate(route),
    )
  }

  /** Open one route circuit (exponential half-open cooldown) and throw a route-scoped `BrokerCircuitOpen`. */
  protected openRouteCircuit(
    origin: string,
    scope: RouteScope,
    route: RouteHealth,
    status: number,
    audit: Grant['audit'],
    meta: {
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore | undefined
    },
    why: (cooldownSec: number) => string,
  ): never {
    route.consecutiveOpens += 1
    route.cooldownMs = this.cooldownMs(route.consecutiveOpens)
    route.openUntil = this.now() + route.cooldownMs
    route.halfOpen = false
    route.failures = []
    const routeTemplate = routeScopeTemplate(scope),
      reason = `Route ${routeScopeLabel(scope)} ${why(Math.round(route.cooldownMs / 1000))}`
    audit('circuit_open', origin, status)
    this.emitLoadEvent(
      {
        kind: 'broker.route_breaker_open',
        runId: meta.runId ?? null,
        origin,
        targetClass: meta.targetClass ?? classifyTargetClass(origin),
        status,
        statusClass: classifyTargetLoadStatus(status),
        routeTemplate,
        consecutiveOpens: route.consecutiveOpens,
        backoffMs: route.cooldownMs,
        reason,
      },
      meta.storage,
    )
    throw new BrokerCircuitOpen(origin, reason, 'route', routeTemplate)
  }

  /** Open the origin-wide circuit (exponential backoff, half-open on expiry) and throw an origin-scoped `BrokerCircuitOpen`. */
  protected openOriginCircuit(
    origin: string,
    state: OriginHealth,
    reason: string,
    audit: Grant['audit'],
    meta: {
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore | undefined
      status?: number
      retryAfterSec?: number
    },
  ): never {
    state.openReason = reason
    state.consecutiveOpens += 1
    state.backoffMs = this.cooldownMs(state.consecutiveOpens)
    state.openUntil = this.now() + state.backoffMs
    audit('circuit_open', origin, meta.status)
    this.emitLoadEvent(
      {
        kind: 'broker.origin_breaker_open',
        runId: meta.runId ?? null,
        origin,
        targetClass: meta.targetClass ?? classifyTargetClass(origin),
        ...(meta.status !== undefined
          ? { status: meta.status, statusClass: classifyTargetLoadStatus(meta.status) }
          : { statusClass: 'origin_down' as const }),
        ...(meta.retryAfterSec !== undefined ? { retryAfterSec: meta.retryAfterSec } : {}),
        consecutiveOpens: state.consecutiveOpens,
        backoffMs: state.backoffMs,
        reason,
      },
      meta.storage,
    )
    throw new BrokerCircuitOpen(origin, reason)
  }

  protected recordRouteStatus(
    origin: string,
    scope: RouteScope,
    status: number,
    audit: Grant['audit'],
    meta: {
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore | undefined
    } = {},
  ) {
    const key = routeCircuitKey(origin, scope)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitWindowMs
    const threshold =
      this.options.circuit5xxThreshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold
    let route = this.routeCircuits.get(key)
    if (!route) {
      route = { failures: [], cooldownMs: this.cooldownMs(1), halfOpen: false, consecutiveOpens: 0 }
      this.routeCircuits.set(key, route)
    }
    if (status >= 500 && status <= 599) {
      route.failures = route.failures.filter(ts => now - ts < windowMs)
      route.failures.push(now)
      if (route.halfOpen || route.failures.length >= threshold) {
        this.openRouteCircuit(
          origin,
          scope,
          route,
          status,
          audit,
          meta,
          sec => `observed ${threshold}+ HTTP 5xx responses; cooling down ${sec}s (half-open).`,
        )
      }
    } else if (status < 500) {
      // Healthy response: close a half-open route and decay the failure window.
      route.failures = []
      route.halfOpen = false
      route.consecutiveOpens = 0
    }
  }

  /** Wire failures (resets/timeouts) count toward the origin circuit; any healthy response in between resets the run. */
  protected recordTransportFailure(
    origin: string,
    audit: Grant['audit'],
    meta: {
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore | undefined
      err?: unknown
    } = {},
  ) {
    recordOriginWireFailure(
      meta.runId,
      origin,
      meta.err,
      this.originBudgetEmitter(origin, meta.runId ?? null, meta.storage, meta.targetClass),
    )
    const state = this.health(origin)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitWindowMs
    const threshold =
      this.options.circuit5xxThreshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold
    state.errors5xx = state.errors5xx.filter(ts => now - ts < windowMs)
    state.errors5xx.push(now)
    if (state.errors5xx.length >= threshold) {
      this.openOriginCircuit(
        origin,
        state,
        `Observed ${state.errors5xx.length} connection resets/timeouts within ${Math.round(windowMs / 1000)}s.`,
        audit,
        meta,
      )
    }
  }

  protected originBudgetEmitter(
    origin: string,
    runId: string | null,
    storage?: SecondOrderStore,
    targetClass?: TargetClass,
  ): (e: OriginBudgetEvent) => void {
    return e =>
      this.emitLoadEvent(
        {
          ...e,
          runId,
          targetClass:
            targetClass ??
            classifyTargetClass(origin, {
              ...(this.options.targetClassOverride !== undefined
                ? { targetClassOverride: this.options.targetClassOverride }
                : {}),
            }),
        },
        storage,
      )
  }
}
