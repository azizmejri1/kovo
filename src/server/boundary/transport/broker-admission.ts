/**
 * Request-broker admission layer: request admission and grant-scope checks, address resolution, aggregate
 * rate buckets, batch locks, and origin/route circuit breakers.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { EgressDeniedError, EgressGateway } from '../egress/gateway.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  type AggregateBucketKind, classifyTargetClass, classifyTargetLoadStatus, normalizeIpBucketKey,
  PROBE_INDUCED_EXEMPT_HTTP_STATUSES, TARGET_LOAD_POLICY_DEFAULTS, type TargetClass,
} from '../../target-load-policy.ts'
import { isErrorInducingProbe, resolveProbeInduced5xxThreshold } from './breaker-status-exemptions.ts'
import { type AdmissionDecision, type AdmissionRequest, isLocalLabEnabled } from './request-admission.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { withAbort } from './wire-helpers.ts'
import { type OriginBudgetEvent, recordOriginWireFailure } from './origin-budget-breaker.ts'
import { type BrokerRejection, err, ok, type Result, unwrapOrThrow } from '../../core/fx/index.ts'
import { BrokerJarBase } from './broker-jar.ts'
import {
  type AggregateRateBucket, type AllowedAdmissionDecision, BrokerApprovalRequired, BrokerCircuitOpen, BrokerDenied,
  type BrokerHttpRequest, BrokerThrottled, type GrantScopeCheck, type OriginHealth, parseRetryAfterSeconds,
  type PublicAddress, routeCircuitKey, type RouteHealth, type RouteScope, routeScopeLabel, routeScopeTemplate,
  routeTemplateForPath, toBrokerDenied,
} from './broker-types.ts'
import type { Grant, RequestBroker } from './broker.ts'

const sessionHandleRegex = /^[a-z0-9_-]{1,32}$/

export function resolveGrantMaxRps(grant: Grant, fallback: number): number {
  const live = grant.getMaxRpsPerOrigin ? grant.getMaxRpsPerOrigin() : grant.maxRpsPerOrigin
  return typeof live === 'number' && Number.isFinite(live) && live > 0 ? live : fallback
}

export function refillTokenBucket(bucket: { tokens: number; lastRefill: number }, rps: number, now: number): void {
  const elapsedSec = Math.max(0, (now - bucket.lastRefill) / 1000)
  bucket.tokens = Math.min(rps, bucket.tokens + elapsedSec * rps)
  bucket.lastRefill = now
}

export function computeTokenWaitMs(tokens: number, rps: number): number {
  return tokens < 1 ? Math.min(250, Math.max(20, Math.ceil(((1 - tokens) / rps) * 1000))) : 0
}

/** Admission, load-shaping, and circuit-breaker layer of `RequestBroker`. */
export abstract class BrokerAdmissionBase extends BrokerJarBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signatures are derived from it.
  protected abstract isEphemeralTokenAuthorized(
    ...args: Parameters<RequestBroker['isEphemeralTokenAuthorized']>
  ): ReturnType<RequestBroker['isEphemeralTokenAuthorized']>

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

  protected acquireBatchLock(origin: string, defaultRps: number, owner: string, ttlMs: number): void {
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
  getRouteCircuitState(origin: string, route: RouteScope): {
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
  private cooldownMs(consecutiveOpens: number): number {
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
    throw new BrokerCircuitOpen(origin, `Route ${routeScopeLabel(route)} tripped its 5xx circuit; half-open retry pending.`, 'route', routeScopeTemplate(route))
  }

  /** Open one route circuit (exponential half-open cooldown) and throw a route-scoped `BrokerCircuitOpen`. */
  private openRouteCircuit(origin: string, scope: RouteScope, route: RouteHealth, status: number, audit: Grant['audit'],
    meta: { runId?: string | null; targetClass?: TargetClass; storage?: SecondOrderStore }, why: (cooldownSec: number) => string): never {
    route.consecutiveOpens += 1
    route.cooldownMs = this.cooldownMs(route.consecutiveOpens)
    route.openUntil = this.now() + route.cooldownMs
    route.halfOpen = false
    route.failures = []
    const routeTemplate = routeScopeTemplate(scope), reason = `Route ${routeScopeLabel(scope)} ${why(Math.round(route.cooldownMs / 1000))}`
    audit('circuit_open', origin, status)
    this.emitLoadEvent({
      kind: 'broker.route_breaker_open', runId: meta.runId ?? null, origin, targetClass: meta.targetClass ?? classifyTargetClass(origin),
      status, statusClass: classifyTargetLoadStatus(status), routeTemplate, consecutiveOpens: route.consecutiveOpens, backoffMs: route.cooldownMs, reason,
    }, meta.storage)
    throw new BrokerCircuitOpen(origin, reason, 'route', routeTemplate)
  }

  /** Open the origin-wide circuit (exponential backoff, half-open on expiry) and throw an origin-scoped `BrokerCircuitOpen`. */
  private openOriginCircuit(origin: string, state: OriginHealth, reason: string, audit: Grant['audit'],
    meta: { runId?: string | null; targetClass?: TargetClass; storage?: SecondOrderStore; status?: number; retryAfterSec?: number }): never {
    state.openReason = reason
    state.consecutiveOpens += 1
    state.backoffMs = this.cooldownMs(state.consecutiveOpens)
    state.openUntil = this.now() + state.backoffMs
    audit('circuit_open', origin, meta.status)
    this.emitLoadEvent({
      kind: 'broker.origin_breaker_open', runId: meta.runId ?? null, origin, targetClass: meta.targetClass ?? classifyTargetClass(origin),
      ...(meta.status !== undefined ? { status: meta.status, statusClass: classifyTargetLoadStatus(meta.status) } : { statusClass: 'origin_down' as const }),
      ...(meta.retryAfterSec !== undefined ? { retryAfterSec: meta.retryAfterSec } : {}),
      consecutiveOpens: state.consecutiveOpens, backoffMs: state.backoffMs, reason,
    }, meta.storage)
    throw new BrokerCircuitOpen(origin, reason)
  }

  private recordRouteStatus(
    origin: string,
    scope: RouteScope,
    status: number,
    audit: Grant['audit'],
    meta: { runId?: string | null; targetClass?: TargetClass; storage?: SecondOrderStore } = {},
  ) {
    const key = routeCircuitKey(origin, scope)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitWindowMs
    const threshold = this.options.circuit5xxThreshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold
    let route = this.routeCircuits.get(key)
    if (!route) {
      route = { failures: [], cooldownMs: this.cooldownMs(1), halfOpen: false, consecutiveOpens: 0 }
      this.routeCircuits.set(key, route)
    }
    if (status >= 500 && status <= 599) {
      route.failures = route.failures.filter(ts => now - ts < windowMs)
      route.failures.push(now)
      if (route.halfOpen || route.failures.length >= threshold) {
        this.openRouteCircuit(origin, scope, route, status, audit, meta, sec => `observed ${threshold}+ HTTP 5xx responses; cooling down ${sec}s (half-open).`)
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
    meta: { runId?: string | null; targetClass?: TargetClass; storage?: SecondOrderStore; err?: unknown } = {},
  ) {
    recordOriginWireFailure(meta.runId, origin, meta.err, this.originBudgetEmitter(origin, meta.runId ?? null, meta.storage, meta.targetClass))
    const state = this.health(origin)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitWindowMs
    const threshold = this.options.circuit5xxThreshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold
    state.errors5xx = state.errors5xx.filter(ts => now - ts < windowMs)
    state.errors5xx.push(now)
    if (state.errors5xx.length >= threshold) {
      this.openOriginCircuit(origin, state, `Observed ${state.errors5xx.length} connection resets/timeouts within ${Math.round(windowMs / 1000)}s.`, audit, meta)
    }
  }

  protected originBudgetEmitter(origin: string, runId: string | null, storage?: SecondOrderStore, targetClass?: TargetClass): (e: OriginBudgetEvent) => void {
    return e => this.emitLoadEvent({ ...e, runId, targetClass: targetClass ?? classifyTargetClass(origin, { targetClassOverride: this.options.targetClassOverride }) }, storage)
  }

  /**
   * Admission lease wrapper. Callers arm the per-request wire deadline only AFTER this returns, so Retry-After / token /
   * queue waits never consume the network timeout; an admission abort while queued (run still live) is a typed
   * `BrokerThrottled` deferral, never a `TimeoutError` that host breakers would count as an origin hang.
   */
  protected async admitWithinBudget(origin: string, run: AbortSignal, admission: AbortSignal, lease: () => Promise<() => void>): Promise<() => void> {
    try { return await lease() } catch (err) {
      if (run.aborted || !admission.aborted || err instanceof BrokerCircuitOpen || err instanceof KillSwitchTrippedError) throw err
      const until = this.origins.get(origin)?.retryAfterUntil
      throw new BrokerThrottled(origin, Math.max(0, (until ?? this.now()) - this.now()), 'admission queue wait exceeded its budget')
    }
  }

  protected recordStatus(
    origin: string,
    status: number,
    audit: Grant['audit'],
    meta?: {
      routeTemplate?: RouteScope
      headers?: IncomingHttpHeaders
      configuredRps?: number
      /** Present on active probe traffic; error-inducing classes are excluded from breaker trips. */
      probeClass?: string
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore
    },
  ) {
    const state = this.health(origin, meta?.configuredRps ?? defaultMaxRpsPerOrigin)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitWindowMs
    const threshold5xx = this.options.circuit5xxThreshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold
    const threshold429 = this.options.circuit429Threshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit429Threshold
    const targetClass = meta?.targetClass ?? classifyTargetClass(origin, {
      targetClassOverride: this.options.targetClassOverride,
    })
    const statusClass = classifyTargetLoadStatus(status)
    state.errors5xx = state.errors5xx.filter(ts => now - ts < windowMs)
    state.errors429 = state.errors429.filter(ts => now - ts < windowMs)
    state.probeInduced5xx = state.probeInduced5xx.filter(ts => now - ts < windowMs)

    if (statusClass === 'throttled') {
      const retryAfter = parseRetryAfterSeconds(meta?.headers, now)
      if (retryAfter !== undefined && retryAfter > 0) {
        state.retryAfterUntil = now + retryAfter * 1000
      }
      const configured = Math.max(1, meta?.configuredRps ?? defaultMaxRpsPerOrigin)
      state.adaptiveRps = Math.max(1, Math.floor((state.adaptiveRps ?? configured) / 2))
      state.errors429.push(now)
      this.emitLoadEvent(
        {
          kind: 'broker.target_throttled',
          runId: meta?.runId ?? null,
          origin,
          targetClass,
          status,
          statusClass,
          ...(retryAfter !== undefined ? { retryAfterSec: retryAfter } : {}),
          adaptiveRps: state.adaptiveRps,
          configuredRps: configured,
          reason: retryAfter !== undefined && retryAfter > 0
            ? `Target ${origin} returned HTTP ${status} (Retry-After=${retryAfter}s; adaptiveRps=${state.adaptiveRps}/${configured}).`
            : `Target ${origin} returned HTTP ${status} (adaptiveRps=${state.adaptiveRps}/${configured}).`,
        },
        meta?.storage,
      )
      if (state.errors429.length >= threshold429) {
        this.openOriginCircuit(origin, state, `Observed ${state.errors429.length} HTTP 429 rate-limit responses within ${Math.round(windowMs / 1000)}s.`, audit,
          { runId: meta?.runId ?? null, targetClass, storage: meta?.storage, status, ...(retryAfter !== undefined ? { retryAfterSec: retryAfter } : {}) })
      }
      return
    }

    // Global gateway/availability/edge origin-down failures (502–504 and Cloudflare 520–526)
    // ALWAYS keep origin-wide protection regardless of worker-declared `probeClass` so dead or
    // edge-failing origins trip cleanly even during active injection phases.
    if (statusClass === 'origin_down') {
      state.errors5xx.push(now)
      if (state.errors5xx.length >= threshold5xx) {
        this.openOriginCircuit(origin, state, `Observed ${state.errors5xx.length} HTTP ${status} responses within ${Math.round(windowMs / 1000)}s.`, audit,
          { runId: meta?.runId ?? null, targetClass, storage: meta?.storage, status })
      }
      return
    }

    // Only plain 500/501 responses from error-inducing probes are treated as bounded target
    // evidence — NEVER origin-down statuses (502–504, 520–526) or transport failures. Enforce a
    // bounded per-window cap so sustained 500/501 storms still open the route breaker.
    if (
      statusClass === 'transient' &&
      PROBE_INDUCED_EXEMPT_HTTP_STATUSES.has(status) &&
      isErrorInducingProbe(meta?.probeClass)
    ) {
      const scope = meta?.routeTemplate ?? routeTemplateForPath('/')
      const key = routeCircuitKey(origin, scope)
      const existingRoute = this.routeCircuits.get(key)
      const probeInducedThreshold = resolveProbeInduced5xxThreshold(threshold5xx)
      state.probeInduced5xx.push(now)
      if (existingRoute?.halfOpen || state.probeInduced5xx.length >= probeInducedThreshold) {
        const route = existingRoute ?? { failures: [], cooldownMs: this.cooldownMs(1), halfOpen: false, consecutiveOpens: 0 }
        if (!existingRoute) this.routeCircuits.set(key, route)
        const used = state.probeInduced5xx.length
        this.openRouteCircuit(origin, scope, route, status, audit, { runId: meta?.runId ?? null, targetClass, storage: meta?.storage },
          sec => `exceeded probe-induced 5xx budget (${used}/${probeInducedThreshold} within ${Math.round(windowMs / 1000)}s); cooling down ${sec}s (half-open).`)
      }
      return
    }

    if (statusClass === 'transient') {
      const routeTemplate = meta?.routeTemplate ?? routeTemplateForPath('/')
      this.recordRouteStatus(origin, routeTemplate, status, audit, {
        runId: meta?.runId ?? null,
        targetClass,
        storage: meta?.storage,
      })
      return
    }

    // Any 2xx–4xx (non-429) response proves the origin is up: reset the wire/5xx failure run so scattered
    // failures separated by responses never accumulate into an origin trip.
    state.errors5xx = []
    // Healthy response: recover an adaptive RPS cap toward the configured ceiling.
    if (statusClass === 'healthy') {
      // A real success closes the origin breaker and restarts the backoff sequence.
      state.consecutiveOpens = 0
      state.backoffMs = 0
      if (state.openUntil === undefined || now >= state.openUntil) {
        state.openReason = undefined
        state.openUntil = undefined
      }
      const configured = Math.max(1, meta?.configuredRps ?? defaultMaxRpsPerOrigin)
      if (state.adaptiveRps !== undefined) {
        state.adaptiveRps = Math.min(configured, state.adaptiveRps + 1)
        if (state.adaptiveRps >= configured) state.adaptiveRps = undefined
      }
      if (state.retryAfterUntil !== undefined && now >= state.retryAfterUntil) state.retryAfterUntil = undefined
    }

    // Any non-5xx response from a route proves half-open recovery for that route only.
    if (status < 500 && meta?.routeTemplate) {
      const route = this.routeCircuits.get(routeCircuitKey(origin, meta.routeTemplate))
      if (route) {
        route.failures = []
        route.halfOpen = false
        route.consecutiveOpens = 0
        route.openUntil = undefined
      }
    }
  }

  protected toAdmissionRequest(
    req: BrokerHttpRequest,
    opts: { raceBurst?: boolean; kind?: 'http' | 'http2' } = {},
    grant?: Grant,
  ): AdmissionRequest {
    const kind = opts.kind ?? 'http'
    const stripPseudoHeaders = kind === 'http2'
    const runKey = this.resolveScopeRunKey(req, grant)
    const isAuthorizedEphemeralBearer = grant
      ? (digest: string) => this.isEphemeralTokenAuthorized(runKey, digest, req, grant)
      : undefined
    return {
      kind,
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      headers: req.headers,
      body: req.body,
      multipartParts: req.multipartParts,
      personaHandle: req.persona ?? req.personaHandle ?? null,
      authMutation: req.authMutation,
      scopeHook: req.scopeHook ?? null,
      stripPseudoHeaders,
      ...(isAuthorizedEphemeralBearer ? { isAuthorizedEphemeralBearer } : {}),
      isRaceBurst: opts.raceBurst === true,
      runId: req.runId,
      assignmentId: req.assignmentId,
    }
  }

  /**
   * fx-5 typed admission seam: performs the same deny/approval audit + out-of-scope jar purge as
   * before, but returns `Err(BrokerRejection)` (`denied` | `approval_required`) instead of throwing.
   */
  tryValidateRequestAdmission(
    decision: AdmissionDecision,
    req: { pathAndQuery: string; persona?: string; secrets?: readonly NamedSecret[]; runId?: string },
    grant: Grant,
  ): Result<AllowedAdmissionDecision, BrokerRejection> {
    if (decision.outcome === 'allow') return ok(decision as AllowedAdmissionDecision)
    const audit = (origin: string) => this.auditDenied(grant, origin, {
      reason: decision.reason, method: decision.normalizedMethod, path: req.pathAndQuery, ...(req.persona ? { persona: req.persona } : {}),
    }, req.secrets, req.runId)
    const meta = { origin: decision.normalizedOrigin ?? '', method: decision.normalizedMethod, reasonCode: decision.reasonCode }
    if (decision.outcome === 'require_approval') {
      if (decision.matchedRule === 'tier3_redirect_approval_required' && decision.normalizedOrigin) audit(decision.normalizedOrigin)
      return err({ kind: 'approval_required', message: decision.reason, meta })
    }
    const origin = decision.normalizedOrigin
    if (origin && (decision.reasonCode === 'out_of_scope' || decision.reasonCode === 'port_not_allowed' || decision.reasonCode === 'protocol_not_allowed')) {
      this.purgeSessionJars(req.runId ?? grant.scopePolicy?.runId ?? undefined, origin)
    }
    if (origin && decision.reasonCode !== 'tier_offline' && decision.reasonCode !== 'malformed_origin') audit(origin)
    return err({ kind: 'denied', message: decision.reason, meta })
  }

  /** Throwing wrapper over {@link tryValidateRequestAdmission}; public error types/messages unchanged. */
  protected enforceAdmission(
    decision: AdmissionDecision,
    req: { pathAndQuery: string; persona?: string; secrets?: readonly NamedSecret[]; runId?: string },
    grant: Grant,
  ): asserts decision is AllowedAdmissionDecision {
    unwrapOrThrow(this.tryValidateRequestAdmission(decision, req, grant), rejection => rejection.kind === 'approval_required'
      ? new BrokerApprovalRequired(decision.normalizedOrigin!, decision.normalizedMethod, req.pathAndQuery)
      : toBrokerDenied(rejection))
  }

  /** fx-5 typed grant-scope seam: tier-0 offline, session-handle shape, and scope-revision freshness. */
  tryCheckGrantScope(
    req: Pick<BrokerHttpRequest, 'runId' | 'session' | 'scopeRevision'>,
    grant: Grant,
  ): Result<GrantScopeCheck, BrokerRejection> {
    if ((grant.tier ?? 1) === 0) return err({ kind: 'denied', message: 'Live HTTP requests are disabled in Tier 0 (offline prepared mode).' })
    if (req.session !== undefined && !sessionHandleRegex.test(req.session)) {
      return err({ kind: 'denied', message: 'Invalid session handle; expected /^[a-z0-9_-]{1,32}$/.' })
    }
    const scopeRunId = this.resolveScopeRunKey(req, grant)
    const reqScopeRev = req.scopeRevision ?? grant.scopeRevision
    if (reqScopeRev === undefined) return ok({ scopeRunId })
    const latestForRun = this.latestScopeRevisionByRun.get(scopeRunId) ?? 0
    if (reqScopeRev < latestForRun) {
      return err({ kind: 'denied', message: 'Request scopeRevision is stale relative to the current scope revision.', meta: { requested: reqScopeRev, latest: latestForRun } })
    }
    return ok(reqScopeRev > latestForRun ? { scopeRunId, advanceToRevision: reqScopeRev } : { scopeRunId })
  }

  protected async resolveAndCheckAddresses(
    hostname: string,
    grant: Grant,
    deadline: AbortSignal,
    originForAudit: string,
    auditContext?: { method?: string; path?: string; persona?: string; secrets?: readonly NamedSecret[] },
    allowLocalLabOverride?: boolean,
  ): Promise<PublicAddress[]> {
    const localLab = allowLocalLabOverride !== undefined ? allowLocalLabOverride : isLocalLabEnabled(grant)
    const customResolve = this.options.resolve
    const bare = hostname.replace(/^\[|\]$/g, '')
    const validationUrl = `https://${bare.includes(':') ? `[${bare}]` : bare}/`
    try {
      const validated = await withAbort(
        EgressGateway.resolveAndValidateHost(validationUrl, {
          allowLocalLab: localLab,
          ...(customResolve
            ? { resolveHost: async host => (await customResolve(host)).map(a => a.address) }
            : {}),
        }),
        deadline,
      )
      deadline.throwIfAborted()
      return validated.addresses
    } catch (err) {
      if (err instanceof EgressDeniedError) {
        const reason = err.code === 'metadata_blocked'
          ? 'The target hostname resolved to a link-local/metadata address; cloud metadata and link-local endpoints are never permitted.'
          : 'The target hostname did not resolve exclusively to public addresses.'
        this.auditDenied(
          grant,
          originForAudit,
          {
            reason,
            ...(auditContext?.method ? { method: auditContext.method } : {}),
            ...(auditContext?.path ? { path: auditContext.path } : {}),
            ...(auditContext?.persona ? { persona: auditContext.persona } : {}),
          },
          auditContext?.secrets,
        )
        throw new BrokerDenied(reason)
      }
      throw err
    }
  }
}
