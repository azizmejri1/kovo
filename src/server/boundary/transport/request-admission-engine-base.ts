/**
 * RequestAdmissionEngine base layer (split from `request-admission.ts`).
 */
import { createHash } from 'node:crypto'
import type { CapabilityTier } from '../../../domain.ts'
import { computeApprovalHeadersDigest, normalizeOriginKey } from '../../approval-pattern.ts'
import {
  canonicalPathAndQuery,
  evaluateScopeRequest,
  hasUnsafeAdmissionPath,
  isRouteDenylisted,
  normalizeScopeOrigin,
  originRoleFor,
} from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import {
  admissionTierToCapabilityTier,
  capabilityTierToAdmissionTier,
  isLocalLabEnabled,
  isOriginInGrantScope,
  isSafeAdmissionUrl,
  resolveGrantApprovalContext,
} from './request-admission-scope.ts'
import type {
  AdmissionBudgetContext,
  AdmissionDecision,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionTier,
  BatchAdmissionDecision,
  RequestAdmissionEngineOptions,
} from './request-admission-types.ts'
import type { AdmissionGrant, RequestAdmissionEngine } from './request-admission.ts'
import { computeStateChangeBodyHash, isLocalLabAutoApprovalOrigin } from './approval-judge.ts'

/**
 * Abstract base of `RequestAdmissionEngine` (`request-admission.ts`): grant/origin/scope-hop/batch
 * admission and budget hooks. The concrete engine keeps `admit` and the facade-pinned
 * destructive-content primitive; this layer reaches them through the abstract members below.
 */
export abstract class RequestAdmissionEngineBase {
  protected readonly options: RequestAdmissionEngineOptions

  constructor(options: RequestAdmissionEngineOptions = {}) {
    this.options = options
  }

  protected env(): ConfigEnv | undefined {
    return this.options.env
  }

  protected checkExplicitDenylist(
    origin: string,
    pathAndQuery: string,
  ): { matchedRule: string; reason: string } | null {
    const denylist = this.options.explicitDenylist
    if (!denylist) return null
    if (denylist.origins?.length) {
      const normalizedTarget = normalizeScopeOrigin(origin) ?? origin
      for (const denied of denylist.origins) {
        const normDenied = normalizeScopeOrigin(denied) ?? denied
        if (normDenied === normalizedTarget) {
          return {
            matchedRule: `explicit_denylist:origin:${normDenied}`,
            reason: `Origin ${normalizedTarget} is explicitly denylisted.`,
          }
        }
      }
    }
    if (denylist.pathPrefixes?.length) {
      const pseudoPolicy: ScopePolicy = {
        mode: 'staging_isolated',
        targetOrigins: [origin],
        routeDenylist: denylist.pathPrefixes,
      }
      if (isRouteDenylisted(pseudoPolicy, pathAndQuery)) {
        return {
          matchedRule: 'explicit_denylist:path',
          reason: `Route ${pathAndQuery} is explicitly denylisted.`,
        }
      }
    }
    return null
  }

  /**
   * Origin-level admission check (used by VerifyRpcServer `scopeOrigin` & capability URL injection).
   * Enforces protocol (`http:` / `https:`), grant scope (including v6 `scopePolicy` auth/asset
   * roles), and engine-level explicit origin denylists.
   */
  admitOrigin(rawOrigin: string, grantArg?: AdmissionGrant): AdmissionDecision {
    const grant = grantArg ?? this.options.grantLookup?.({ origin: rawOrigin })
    const capabilityTier = admissionTierToCapabilityTier(grant?.tier)
    const effectiveTier = capabilityTierToAdmissionTier(capabilityTier)
    if (!grant) {
      return {
        outcome: 'deny',
        allowed: false,
        reason: 'No admission grant is configured for this request.',
        reasonCode: 'missing_grant',
        matchedRule: 'grant_required',
        effectiveTier,
        capabilityTier,
        normalizedMethod: 'GET',
        normalizedOrigin: null,
        normalizedPath: '/',
      }
    }
    let url: URL
    try {
      url = new URL(rawOrigin)
    } catch {
      return {
        outcome: 'deny',
        allowed: false,
        reason: 'Target origin is malformed.',
        reasonCode: 'malformed_origin',
        matchedRule: 'origin_syntax',
        effectiveTier,
        capabilityTier,
        normalizedMethod: 'GET',
        normalizedOrigin: null,
        normalizedPath: '/',
      }
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return {
        outcome: 'deny',
        allowed: false,
        reason: 'Destination protocol is outside the current assignment scope.',
        reasonCode: 'protocol_not_allowed',
        matchedRule: 'origin_protocol',
        effectiveTier,
        capabilityTier,
        normalizedMethod: 'GET',
        normalizedOrigin: url.origin,
        normalizedPath: '/',
      }
    }
    const denied = this.checkExplicitDenylist(url.origin, '/')
    if (denied) {
      return {
        outcome: 'deny',
        allowed: false,
        reason: denied.reason,
        reasonCode: 'explicit_denylist',
        matchedRule: denied.matchedRule,
        effectiveTier,
        capabilityTier,
        normalizedMethod: 'GET',
        normalizedOrigin: url.origin,
        normalizedPath: '/',
      }
    }
    const approvalMeta = resolveGrantApprovalContext(grant)
    const effectiveScopePolicy: ScopePolicy | undefined = grant.scopePolicy
      ? approvalMeta.liveEnvironmentMode &&
        approvalMeta.liveEnvironmentMode !== grant.scopePolicy.mode
        ? { ...grant.scopePolicy, mode: approvalMeta.liveEnvironmentMode }
        : grant.scopePolicy
      : undefined
    if (!isOriginInGrantScope(grant, url.origin, effectiveScopePolicy)) {
      return {
        outcome: 'deny',
        allowed: false,
        reason: 'Destination is outside the current assignment scope.',
        reasonCode: 'out_of_scope',
        matchedRule: 'grant_scope',
        effectiveTier,
        capabilityTier,
        normalizedMethod: 'GET',
        normalizedOrigin: url.origin,
        normalizedPath: '/',
      }
    }
    return {
      outcome: 'allow',
      allowed: true,
      reason: 'Origin is inside the approved scope.',
      reasonCode: 'allowed',
      matchedRule: 'grant_scope',
      effectiveTier,
      capabilityTier,
      normalizedMethod: 'GET',
      normalizedOrigin: url.origin,
      normalizedPath: '/',
      parsedUrl: url,
      localLab: isLocalLabEnabled(grant, this.env()),
    }
  }

  /**
   * Non-consuming URL & scope check for redirect hops and passive root hops.
   */
  admitScopeHop(
    url: URL,
    grant: AdmissionGrant,
    options: {
      allowQuery?: boolean
      requireTargetRole?: boolean
      redirectHop?: boolean
      rawWirePath?: boolean
    } = {},
  ): AdmissionDecision {
    const capabilityTier = admissionTierToCapabilityTier(grant.tier)
    const effectiveTier = capabilityTierToAdmissionTier(capabilityTier)
    const localLab = isLocalLabEnabled(grant, this.env())
    const normalizedOrigin = url.origin
    const fail = (
      reasonCode: AdmissionReasonCode,
      matchedRule: string,
      reason: string,
    ): AdmissionDecision => ({
      outcome: 'deny',
      allowed: false,
      reason,
      reasonCode,
      matchedRule,
      effectiveTier,
      capabilityTier,
      normalizedMethod: 'GET',
      normalizedOrigin,
      normalizedPath,
      localLab,
      parsedUrl: url,
      normalizedHeaders: {},
    })

    const allowRawWirePath =
      options.rawWirePath === true &&
      localLab &&
      options.redirectHop !== true &&
      options.requireTargetRole !== true
    const normalizedPath = `${url.pathname}${url.search}`
    const canonical = canonicalPathAndQuery(normalizedPath)
    if (
      (!allowRawWirePath && (canonical === null || hasUnsafeAdmissionPath(normalizedPath))) ||
      (allowRawWirePath &&
        (!normalizedPath.startsWith('/') ||
          normalizedPath.startsWith('//') ||
          /[\x00-\x1f\x7f]/.test(normalizedPath)))
    ) {
      return fail(
        'malformed_path',
        'path_syntax',
        'Redirect path is not canonical or contains ambiguous path syntax.',
      )
    }
    const effectiveCanonical = canonical ?? normalizedPath
    const safeUrl = allowRawWirePath
      ? isSafeAdmissionUrl(
          new URL('/', url.origin),
          options.allowQuery ?? true,
          localLab,
          grant.allowedPorts,
          this.env(),
        ) &&
        !url.username &&
        !url.password &&
        !url.hash &&
        !url.pathname.startsWith('//')
      : isSafeAdmissionUrl(
          url,
          options.allowQuery ?? true,
          localLab,
          grant.allowedPorts,
          this.env(),
        )
    if (!safeUrl) {
      return fail(
        'out_of_scope',
        'grant_scope',
        'Destination is outside the current assignment scope.',
      )
    }
    if (this.checkExplicitDenylist(normalizedOrigin, effectiveCanonical)) {
      return fail(
        'explicit_denylist',
        'explicit_denylist',
        'Redirect destination matches an explicit denylist.',
      )
    }

    if (options.redirectHop && localLab && !isLocalLabAutoApprovalOrigin(normalizedOrigin)) {
      return fail(
        'local_lab_redirect_escape',
        'local_lab_containment',
        'Local-lab requests may not follow redirects outside the isolated lab network.',
      )
    }
    const approvalMeta = resolveGrantApprovalContext(grant)
    const effectiveScopePolicy: ScopePolicy | undefined = grant.scopePolicy
      ? approvalMeta.liveEnvironmentMode &&
        approvalMeta.liveEnvironmentMode !== grant.scopePolicy.mode
        ? { ...grant.scopePolicy, mode: approvalMeta.liveEnvironmentMode }
        : grant.scopePolicy
      : undefined
    if (
      options.requireTargetRole &&
      effectiveScopePolicy &&
      originRoleFor(effectiveScopePolicy, normalizedOrigin) !== 'target'
    ) {
      return fail(
        'origin_role_restricted',
        'scope_policy:target_role_only',
        'Passive root discovery is only permitted for target origins.',
      )
    }
    if (effectiveScopePolicy) {
      const scopeDecision = evaluateScopeRequest(effectiveScopePolicy, {
        origin: normalizedOrigin,
        method: 'GET',
        pathAndQuery: effectiveCanonical,
        ...(options.redirectHop !== undefined ? { redirectHop: options.redirectHop } : {}),
        surface: 'broker',
      })
      if (!scopeDecision.allowed) {
        const code: AdmissionReasonCode =
          scopeDecision.code === 'out_of_scope'
            ? 'out_of_scope'
            : scopeDecision.code === 'auth_origin_active_probe'
              ? 'auth_origin_active_probe'
              : scopeDecision.code === 'asset_origin_active_probe'
                ? 'asset_origin_active_probe'
                : scopeDecision.code === 'invalid_path'
                  ? 'malformed_path'
                  : scopeDecision.code === 'staging_denylist'
                    ? 'staging_denylist'
                    : 'out_of_scope'
        return fail(code, `scope_policy:${scopeDecision.code}`, scopeDecision.reason)
      }
      if (
        (!allowRawWirePath || Boolean(effectiveScopePolicy.routeDenylist?.length)) &&
        isRouteDenylisted(effectiveScopePolicy, effectiveCanonical)
      ) {
        return fail(
          'staging_denylist',
          'scope_policy:staging_denylist',
          'Redirect destination is on the staging denylist.',
        )
      }
    }
    if (!isOriginInGrantScope(grant, normalizedOrigin, effectiveScopePolicy)) {
      return fail(
        'out_of_scope',
        'grant_scope',
        'Destination is outside the current assignment scope.',
      )
    }
    if (this.options.scopeHopValidator) {
      const validated = this.options.scopeHopValidator(url, options.redirectHop === true)
      if (!validated.allowed) return validated
    }
    if (this.hasDestructiveContent(effectiveCanonical)) {
      return fail(
        'destructive_payload',
        'denylist:destructive_payload',
        'Redirect destination is blocked by Kovo destructive-payload denylist.',
      )
    }
    return {
      outcome: 'allow',
      allowed: true,
      reason: 'Redirect hop is inside the approved scope.',
      reasonCode: 'allowed',
      matchedRule: 'grant_scope',
      effectiveTier,
      capabilityTier,
      normalizedMethod: 'GET',
      normalizedOrigin,
      normalizedPath,
      localLab,
      parsedUrl: url,
      normalizedHeaders: {},
    }
  }

  /**
   * H-4 Per-target Batch / Race Burst Admission:
   *   1. Enforces Tier >= 2 (`supervised` / `autonomous`) and 2..10 batch bounds.
   *   2. Phase 1 (non-consuming): runs all static scope/denylist/tier/header/destructive checks
   *      across EVERY item first so a bad sibling never burns an earlier item's single-use grant.
   *   3. Phase 2 (consuming): evaluates EVERY target individually against leases & exact approval
   *      grants — approval of item 0 NEVER authorizes a distinct item 1.
   */
  admitBatch(
    requests: readonly AdmissionRequest[],
    grantArg?: AdmissionGrant,
    options: { isRaceBurst?: boolean; minSize?: number; maxSize?: number } = {},
  ): BatchAdmissionDecision {
    const grant = grantArg ?? (requests[0] ? this.options.grantLookup?.(requests[0]) : undefined)
    const capabilityTier = admissionTierToCapabilityTier(grant?.tier)
    const effectiveTier = capabilityTierToAdmissionTier(capabilityTier)
    const isRace = options.isRaceBurst === true
    const minSize = options.minSize ?? 2
    const maxSize = options.maxSize ?? 10

    if (!grant) {
      return {
        outcome: 'deny',
        allowed: false,
        reason: 'No admission grant is configured for this batch.',
        reasonCode: 'missing_grant',
        matchedRule: 'grant_required',
        effectiveTier,
        capabilityTier,
        decisions: [],
        failedIndex: null,
      }
    }
    if (capabilityTier < 2) {
      return {
        outcome: 'deny',
        allowed: false,
        reason: isRace
          ? 'Safe race-condition burst execution (executeRaceBurst) requires Tier 2 or Tier 3.'
          : 'Synchronized parallel batches (executeBatch) require Tier 2 or Tier 3.',
        reasonCode: 'tier_insufficient',
        matchedRule: 'tier:batch_requires_supervised',
        effectiveTier,
        capabilityTier,
        decisions: [],
        failedIndex: null,
      }
    }
    if (!Array.isArray(requests) || requests.length < minSize || requests.length > maxSize) {
      return {
        outcome: 'deny',
        allowed: false,
        reason: isRace
          ? `executeRaceBurst requires between ${minSize} and ${maxSize} requests.`
          : `executeBatch requires between ${minSize} and ${maxSize} requests.`,
        reasonCode: 'batch_size_invalid',
        matchedRule: 'batch:size_bounds',
        effectiveTier,
        capabilityTier,
        decisions: [],
        failedIndex: null,
      }
    }

    // Phase 1: static non-consuming pre-flight across ALL items in the batch.
    const preflightDecisions: AdmissionDecision[] = []
    for (let i = 0; i < requests.length; i += 1) {
      const pre = this.admit({ ...requests[i]!, isRaceBurst: isRace }, grant, {
        evaluateConsumingHooks: false,
      })
      preflightDecisions.push(pre)
      if (!pre.allowed) {
        return {
          outcome: pre.outcome,
          allowed: false,
          reason: pre.reason,
          reasonCode: pre.reasonCode,
          matchedRule: pre.matchedRule,
          effectiveTier: pre.effectiveTier,
          capabilityTier: pre.capabilityTier,
          decisions: [pre],
          failedIndex: i,
        }
      }
    }

    const targetsHash = `batch-admit-v1:${createHash('sha256')
      .update(
        JSON.stringify(
          preflightDecisions.map((pre, idx) => {
            const req = requests[idx]!
            return [
              normalizeOriginKey(pre.normalizedOrigin ?? req.origin),
              pre.normalizedMethod,
              pre.classification?.effectiveMethod ?? pre.normalizedMethod,
              pre.normalizedPath,
              req.personaHandle ?? '',
              computeStateChangeBodyHash(req.body ?? null, req.multipartParts) ?? '',
              computeApprovalHeadersDigest(pre.normalizedHeaders ?? req.headers) ?? '',
              Boolean(pre.classification?.hasMultipart),
              Boolean(pre.classification?.hasCompressedBody),
              Boolean(pre.classification?.hasMethodOverride),
              Boolean(pre.classification?.hasOverCapBody),
              Boolean(pre.classification?.hasOverrideRisk),
            ]
          }),
        ),
        'utf8',
      )
      .digest('hex')}`

    // Phase 2: per-target consuming evaluation (H-4: every target evaluated individually).
    const decisions: AdmissionDecision[] = []
    for (let i = 0; i < requests.length; i += 1) {
      const dec = this.admit({ ...requests[i]!, isRaceBurst: isRace }, grant, {
        evaluateConsumingHooks: true,
        budgetWeight: 1,
      })
      decisions.push(dec)
      if (!dec.allowed) {
        return {
          outcome: dec.outcome,
          allowed: false,
          reason: dec.reason,
          reasonCode: dec.reasonCode,
          matchedRule: dec.matchedRule,
          effectiveTier: dec.effectiveTier,
          capabilityTier: dec.capabilityTier,
          decisions,
          failedIndex: i,
          targetsHash,
        }
      }
    }

    return {
      outcome: 'allow',
      allowed: true,
      reason: `All ${decisions.length} batch targets admitted.`,
      reasonCode: 'allowed',
      matchedRule: isRace ? 'batch:race_admitted' : 'batch:admitted',
      effectiveTier,
      capabilityTier,
      decisions,
      failedIndex: null,
      targetsHash,
    }
  }

  protected evaluateBudgetAndRateHooks(
    request: AdmissionRequest,
    grant: AdmissionGrant,
    normalizedOrigin: string,
    normalizedMethod: string,
    pathAndQuery: string,
    effectiveTier: AdmissionTier,
    capabilityTier: CapabilityTier,
    kind: AdmissionRequestKind,
    weight: number,
  ): AdmissionDecision | null {
    const budgetCtx: AdmissionBudgetContext = {
      origin: normalizedOrigin,
      method: normalizedMethod,
      pathAndQuery,
      effectiveTier,
      capabilityTier,
      kind,
      weight,
      ...(request.runId ? { runId: request.runId } : {}),
      ...(request.assignmentId ? { assignmentId: request.assignmentId } : {}),
    }
    if (this.options.budgetCheck) {
      const res = this.options.budgetCheck(budgetCtx)
      if (!res.allowed) {
        return {
          outcome: 'deny',
          allowed: false,
          reason: res.reason,
          reasonCode: res.reasonCode ?? 'budget_exhausted',
          matchedRule: 'hook:budget',
          effectiveTier,
          capabilityTier,
          normalizedMethod,
          normalizedOrigin,
          normalizedPath: pathAndQuery,
          ...(res.retryAfterMs !== undefined ? { retryAfterMs: res.retryAfterMs } : {}),
        }
      }
    }
    if (this.options.rateLimitCheck) {
      const maxRps = grant.getMaxRpsPerOrigin ? grant.getMaxRpsPerOrigin() : grant.maxRpsPerOrigin
      const res = this.options.rateLimitCheck({
        ...budgetCtx,
        ...(maxRps !== undefined ? { maxRpsPerOrigin: maxRps } : {}),
      })
      if (!res.allowed) {
        return {
          outcome: 'deny',
          allowed: false,
          reason: res.reason,
          reasonCode: res.reasonCode ?? 'rate_limited',
          matchedRule: 'hook:rate_limit',
          effectiveTier,
          capabilityTier,
          normalizedMethod,
          normalizedOrigin,
          normalizedPath: pathAndQuery,
          ...(res.retryAfterMs !== undefined ? { retryAfterMs: res.retryAfterMs } : {}),
        }
      }
    }
    return null
  }

  abstract admit(
    ...args: Parameters<RequestAdmissionEngine['admit']>
  ): ReturnType<RequestAdmissionEngine['admit']>

  /** Facade-pinned destructive payload primitive (`hasDestructiveContent` in `request-admission.ts`). */
  protected abstract hasDestructiveContent(text: string): boolean
}
