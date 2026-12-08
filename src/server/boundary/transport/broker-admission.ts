/**
 * Request-broker admission layer: request admission and grant-scope checks, address resolution,
 * admission leases, and status recording (circuit primitives live in `./broker-admission-helpers.ts`).
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { EgressDeniedError, EgressGateway } from '../egress/gateway.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  classifyTargetClass,
  classifyTargetLoadStatus,
  PROBE_INDUCED_EXEMPT_HTTP_STATUSES,
  TARGET_LOAD_POLICY_DEFAULTS,
  type TargetClass,
} from '../../target-load-policy.ts'
import {
  isErrorInducingProbe,
  resolveProbeInduced5xxThreshold,
} from './breaker-status-exemptions.ts'
import {
  type AdmissionDecision,
  type AdmissionRequest,
  isLocalLabEnabled,
} from './request-admission.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { withAbort } from './wire-helpers.ts'
import { type BrokerRejection, err, ok, type Result, unwrapOrThrow } from '../../core/fx/index.ts'
import { BrokerCircuitBase } from './broker-admission-helpers.ts'
import {
  type AllowedAdmissionDecision,
  BrokerApprovalRequired,
  BrokerCircuitOpen,
  BrokerDenied,
  type BrokerHttpRequest,
  BrokerThrottled,
  type GrantScopeCheck,
  parseRetryAfterSeconds,
  type PublicAddress,
  routeCircuitKey,
  type RouteScope,
  routeTemplateForPath,
  toBrokerDenied,
} from './broker-types.ts'
import type { Grant, RequestBroker } from './broker.ts'

const sessionHandleRegex = /^[a-z0-9_-]{1,32}$/

/** Admission, load-shaping, and circuit-breaker layer of `RequestBroker`. */
export abstract class BrokerAdmissionBase extends BrokerCircuitBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signatures are derived from it.
  protected abstract isEphemeralTokenAuthorized(
    ...args: Parameters<RequestBroker['isEphemeralTokenAuthorized']>
  ): ReturnType<RequestBroker['isEphemeralTokenAuthorized']>

  /**
   * Admission lease wrapper. Callers arm the per-request wire deadline only AFTER this returns, so Retry-After / token /
   * queue waits never consume the network timeout; an admission abort while queued (run still live) is a typed
   * `BrokerThrottled` deferral, never a `TimeoutError` that host breakers would count as an origin hang.
   */
  protected async admitWithinBudget(
    origin: string,
    run: AbortSignal,
    admission: AbortSignal,
    lease: () => Promise<() => void>,
  ): Promise<() => void> {
    try {
      return await lease()
    } catch (err) {
      if (
        run.aborted ||
        !admission.aborted ||
        err instanceof BrokerCircuitOpen ||
        err instanceof KillSwitchTrippedError
      )
        throw err
      const until = this.origins.get(origin)?.retryAfterUntil
      throw new BrokerThrottled(
        origin,
        Math.max(0, (until ?? this.now()) - this.now()),
        'admission queue wait exceeded its budget',
      )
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
      probeClass?: string | undefined
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore | undefined
    },
  ) {
    const state = this.health(origin, meta?.configuredRps ?? defaultMaxRpsPerOrigin)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitWindowMs
    const threshold5xx =
      this.options.circuit5xxThreshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold
    const threshold429 =
      this.options.circuit429Threshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit429Threshold
    const targetClass =
      meta?.targetClass ??
      classifyTargetClass(origin, {
        ...(this.options.targetClassOverride !== undefined
          ? { targetClassOverride: this.options.targetClassOverride }
          : {}),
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
          reason:
            retryAfter !== undefined && retryAfter > 0
              ? `Target ${origin} returned HTTP ${status} (Retry-After=${retryAfter}s; adaptiveRps=${state.adaptiveRps}/${configured}).`
              : `Target ${origin} returned HTTP ${status} (adaptiveRps=${state.adaptiveRps}/${configured}).`,
        },
        meta?.storage,
      )
      if (state.errors429.length >= threshold429) {
        this.openOriginCircuit(
          origin,
          state,
          `Observed ${state.errors429.length} HTTP 429 rate-limit responses within ${Math.round(windowMs / 1000)}s.`,
          audit,
          {
            runId: meta?.runId ?? null,
            targetClass,
            storage: meta?.storage,
            status,
            ...(retryAfter !== undefined ? { retryAfterSec: retryAfter } : {}),
          },
        )
      }
      return
    }

    // Global gateway/availability/edge origin-down failures (502–504 and Cloudflare 520–526)
    // ALWAYS keep origin-wide protection regardless of worker-declared `probeClass` so dead or
    // edge-failing origins trip cleanly even during active injection phases.
    if (statusClass === 'origin_down') {
      state.errors5xx.push(now)
      if (state.errors5xx.length >= threshold5xx) {
        this.openOriginCircuit(
          origin,
          state,
          `Observed ${state.errors5xx.length} HTTP ${status} responses within ${Math.round(windowMs / 1000)}s.`,
          audit,
          { runId: meta?.runId ?? null, targetClass, storage: meta?.storage, status },
        )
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
        const route = existingRoute ?? {
          failures: [],
          cooldownMs: this.cooldownMs(1),
          halfOpen: false,
          consecutiveOpens: 0,
        }
        if (!existingRoute) this.routeCircuits.set(key, route)
        const used = state.probeInduced5xx.length
        this.openRouteCircuit(
          origin,
          scope,
          route,
          status,
          audit,
          { runId: meta?.runId ?? null, targetClass, storage: meta?.storage },
          sec =>
            `exceeded probe-induced 5xx budget (${used}/${probeInducedThreshold} within ${Math.round(windowMs / 1000)}s); cooling down ${sec}s (half-open).`,
        )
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
      if (state.retryAfterUntil !== undefined && now >= state.retryAfterUntil)
        state.retryAfterUntil = undefined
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
      ...(req.rawWirePath === true ? { rawWirePath: true } : {}),
      headers: req.headers,
      body: req.body,
      multipartParts: req.multipartParts,
      personaHandle: req.persona ?? req.personaHandle ?? null,
      authMutation: req.authMutation,
      ...(req.allowSessionDestructive === true ? { allowSessionDestructive: true } : {}),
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
    req: {
      pathAndQuery: string
      persona?: string | undefined
      secrets?: readonly NamedSecret[] | undefined
      runId?: string | undefined
    },
    grant: Grant,
  ): Result<AllowedAdmissionDecision, BrokerRejection> {
    if (decision.outcome === 'allow') return ok(decision as AllowedAdmissionDecision)
    const audit = (origin: string) =>
      this.auditDenied(
        grant,
        origin,
        {
          reason: decision.reason,
          method: decision.normalizedMethod,
          path: req.pathAndQuery,
          ...(req.persona ? { persona: req.persona } : {}),
        },
        req.secrets,
        req.runId,
      )
    const meta = {
      origin: decision.normalizedOrigin ?? '',
      method: decision.normalizedMethod,
      reasonCode: decision.reasonCode,
    }
    if (decision.outcome === 'require_approval') {
      if (decision.matchedRule === 'tier3_redirect_approval_required' && decision.normalizedOrigin)
        audit(decision.normalizedOrigin)
      return err({ kind: 'approval_required', message: decision.reason, meta })
    }
    const origin = decision.normalizedOrigin
    if (
      origin &&
      (decision.reasonCode === 'out_of_scope' ||
        decision.reasonCode === 'port_not_allowed' ||
        decision.reasonCode === 'protocol_not_allowed')
    ) {
      this.purgeSessionJars(req.runId ?? grant.scopePolicy?.runId ?? undefined, origin)
    }
    if (
      origin &&
      decision.reasonCode !== 'tier_offline' &&
      decision.reasonCode !== 'malformed_origin'
    )
      audit(origin)
    return err({ kind: 'denied', message: decision.reason, meta })
  }

  /** Throwing wrapper over {@link tryValidateRequestAdmission}; public error types/messages unchanged. */
  protected enforceAdmission(
    decision: AdmissionDecision,
    req: {
      pathAndQuery: string
      persona?: string | undefined
      secrets?: readonly NamedSecret[] | undefined
      runId?: string | undefined
    },
    grant: Grant,
  ): asserts decision is AllowedAdmissionDecision {
    unwrapOrThrow(this.tryValidateRequestAdmission(decision, req, grant), rejection =>
      rejection.kind === 'approval_required'
        ? new BrokerApprovalRequired(
            decision.normalizedOrigin!,
            decision.normalizedMethod,
            req.pathAndQuery,
          )
        : toBrokerDenied(rejection),
    )
  }

  /** fx-5 typed grant-scope seam: tier-0 offline, session-handle shape, and scope-revision freshness. */
  tryCheckGrantScope(
    req: Pick<BrokerHttpRequest, 'runId' | 'session' | 'scopeRevision'>,
    grant: Grant,
  ): Result<GrantScopeCheck, BrokerRejection> {
    if ((grant.tier ?? 1) === 0)
      return err({
        kind: 'denied',
        message: 'Live HTTP requests are disabled in Tier 0 (offline prepared mode).',
      })
    if (req.session !== undefined && !sessionHandleRegex.test(req.session)) {
      return err({
        kind: 'denied',
        message: 'Invalid session handle; expected /^[a-z0-9_-]{1,32}$/.',
      })
    }
    const scopeRunId = this.resolveScopeRunKey(req, grant)
    const reqScopeRev = req.scopeRevision ?? grant.scopeRevision
    if (reqScopeRev === undefined) return ok({ scopeRunId })
    const latestForRun = this.latestScopeRevisionByRun.get(scopeRunId) ?? 0
    if (reqScopeRev < latestForRun) {
      return err({
        kind: 'denied',
        message: 'Request scopeRevision is stale relative to the current scope revision.',
        meta: { requested: reqScopeRev, latest: latestForRun },
      })
    }
    return ok(
      reqScopeRev > latestForRun ? { scopeRunId, advanceToRevision: reqScopeRev } : { scopeRunId },
    )
  }

  protected async resolveAndCheckAddresses(
    hostname: string,
    grant: Grant,
    deadline: AbortSignal,
    originForAudit: string,
    auditContext?: {
      method?: string
      path?: string
      persona?: string | undefined
      secrets?: readonly NamedSecret[] | undefined
    },
    allowLocalLabOverride?: boolean,
  ): Promise<PublicAddress[]> {
    const localLab =
      allowLocalLabOverride !== undefined ? allowLocalLabOverride : isLocalLabEnabled(grant)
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
        const reason =
          err.code === 'metadata_blocked'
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
