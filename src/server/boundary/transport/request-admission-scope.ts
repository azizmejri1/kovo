/**
 * Tier conversion, URL/port/origin scope, approval-context, and lease-eligibility primitives for request admission
 * (split from `request-admission.ts`).
 */
import type { ApprovalPolicy, ApprovedEndpointPattern, CapabilityTier } from '../../../domain.ts'
import { evaluateLeaseEligibility } from '../../approval-pattern.ts'
import type { LeaseEligibilityScope, LeaseMatchContext } from '../../approval-pattern.ts'
import { canonicalPathAndQuery, originRoleFor } from '../../core/scope/policy.ts'
import type { EnvironmentMode, ScopePolicy } from '../../core/scope/policy.ts'
import { grantAllowsLocalLab, resolveSafetyConfig } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import type {
  AdmissionTier,
  GrantApprovalContext,
  GrantApprovalDegradation,
  RequestMutationClassification,
} from './request-admission-types.ts'
import type { AdmissionGrant } from './request-admission.ts'

// ---------------------------------------------------------------------------
// Tier conversion helpers
// ---------------------------------------------------------------------------

export function admissionTierToCapabilityTier(
  tier: CapabilityTier | AdmissionTier | undefined,
): CapabilityTier {
  if (tier === undefined) return 1
  if (typeof tier === 'number') return tier
  switch (tier) {
    case 'offline':
      return 0
    case 'passive':
      return 1
    case 'supervised':
      return 2
    case 'autonomous':
      return 3
  }
}

export function capabilityTierToAdmissionTier(
  tier: CapabilityTier | AdmissionTier | undefined,
): AdmissionTier {
  const numeric = admissionTierToCapabilityTier(tier)
  switch (numeric) {
    case 0:
      return 'offline'
    case 1:
      return 'passive'
    case 2:
      return 'supervised'
    case 3:
      return 'autonomous'
  }
}

// ---------------------------------------------------------------------------
// URL, port, origin scope, header & denylist primitives
// ---------------------------------------------------------------------------

export function isLocalLabEnabled(
  grant: Pick<AdmissionGrant, 'allowLocalLab'>,
  env?: ConfigEnv,
): boolean {
  return grantAllowsLocalLab(grant, env)
}

export function operatorApprovedPorts(env?: ConfigEnv): readonly number[] {
  return resolveSafetyConfig(env).allowedPorts
}

export function isPortAllowed(
  port: string,
  protocol: string,
  allowedPorts?: readonly number[],
  env?: ConfigEnv,
): boolean {
  if (!port) return true
  const defaultPort = protocol === 'https:' ? '443' : '80'
  if (port === defaultPort) return true
  const numeric = Number(port)
  if (!Number.isInteger(numeric)) return false
  return Boolean(allowedPorts?.includes(numeric)) || operatorApprovedPorts(env).includes(numeric)
}

export function isSafeAdmissionUrl(
  url: URL,
  allowQuery: boolean,
  localLab: boolean,
  allowedPorts?: readonly number[],
  env?: ConfigEnv,
): boolean {
  const validProtocol = url.protocol === 'https:' || (localLab && url.protocol === 'http:')
  if (!validProtocol || url.username || url.password || url.hash) return false
  if (!localLab && !isPortAllowed(url.port, url.protocol, allowedPorts, env)) return false
  if (!allowQuery && !localLab && url.search) return false
  const full = url.pathname + url.search
  return canonicalPathAndQuery(full) !== null && !url.pathname.startsWith('//')
}

export function isOriginInGrantScope(
  grant: Pick<AdmissionGrant, 'canRead' | 'scopePolicy'>,
  origin: string,
  effectiveScopePolicy?: ScopePolicy,
): boolean {
  const policy = effectiveScopePolicy ?? grant.scopePolicy
  if (policy) {
    const role = originRoleFor(policy, origin)
    if (!role) return false
    if (role === 'auth' || role === 'asset') return true
  }
  return grant.canRead(origin)
}

export function resolveGrantApprovalContext(
  grant: Pick<AdmissionGrant, 'approvalPolicy' | 'scopePolicy' | 'storage'>,
): GrantApprovalContext {
  let effectivePolicy = grant.approvalPolicy
  let liveEnvironmentMode: EnvironmentMode | undefined
  let explicitEnvironmentMode = false
  let degradation: GrantApprovalDegradation | undefined
  const runId = grant.scopePolicy?.runId
  const store = grant.storage as
    | {
        run?: (id: string) => { approvalPolicy?: ApprovalPolicy; environmentMode?: EnvironmentMode }
        hasExplicitEnvironmentMode?: (id: string) => boolean
        eventsAfter?: (id: string, after: number, limit?: number) => Array<{ kind: string }>
        event?: (
          runId: string,
          kind: string,
          message: string,
          detail?: Record<string, unknown>,
        ) => unknown
      }
    | undefined
  if (runId && store && typeof store.run === 'function') {
    try {
      const liveRun = store.run(runId)
      if (liveRun.approvalPolicy) effectivePolicy = liveRun.approvalPolicy
      if (liveRun.environmentMode) liveEnvironmentMode = liveRun.environmentMode
      if (typeof store.hasExplicitEnvironmentMode === 'function') {
        explicitEnvironmentMode = Boolean(store.hasExplicitEnvironmentMode(runId))
      } else if (typeof store.eventsAfter === 'function') {
        // Transitional fallback when `store` has not yet forwarded `hasExplicitEnvironmentMode`.
        explicitEnvironmentMode = store
          .eventsAfter(runId, 0, 500)
          .some(e => e.kind === 'scope.environment_mode')
      }
    } catch (err) {
      // Fail closed (`R2-01`): a storage lookup failure MUST NEVER set `explicitEnvironmentMode = true`
      // or widen approval onto `allowed_environment_contract`, even if `grant.approvalPolicy` is undefined.
      explicitEnvironmentMode = false
      const message = err instanceof Error ? err.message : String(err)
      degradation = {
        kind: 'admission.env_mode_lookup_degraded',
        runId,
        error: message,
      }
      if (typeof store.event === 'function') {
        try {
          store.event(
            runId,
            'admission.env_mode_lookup_degraded',
            `Failed to resolve explicit environment mode for run ${runId}; failing closed (explicitEnvironmentMode=false).`,
            { runId, explicitEnvironmentMode: false, error: message },
          )
        } catch {
          // Best-effort persistence when storage itself is degraded.
        }
      }
    }
  } else {
    explicitEnvironmentMode = grant.approvalPolicy === undefined
  }
  return degradation
    ? { effectivePolicy, liveEnvironmentMode, explicitEnvironmentMode, degradation }
    : { effectivePolicy, liveEnvironmentMode, explicitEnvironmentMode }
}

export function matchesSandboxWriteAllowlist(
  origin: string,
  pathname: string,
  rawPathAndQuery: string,
  patterns: readonly ApprovedEndpointPattern[],
): boolean {
  const rawPathOnly = rawPathAndQuery.split('?')[0] ?? rawPathAndQuery
  if (
    rawPathOnly.includes('..') ||
    /%2e/i.test(rawPathOnly) ||
    /%25/i.test(rawPathOnly) ||
    pathname.includes('..') ||
    /[\r\n\0\\]/.test(rawPathOnly)
  ) {
    return false
  }
  // Iteratively decode up to 3 passes to catch double/triple-encoded path traversal
  let decoded = rawPathOnly
  for (let pass = 0; pass < 3; pass += 1) {
    let next: string
    try {
      next = decodeURIComponent(decoded)
    } catch {
      return false
    }
    if (next.includes('..') || /[\r\n\0\\]/.test(next)) return false
    if (next === decoded) break
    decoded = next
  }
  for (const pattern of patterns) {
    let patOrigin: string
    try {
      patOrigin = new URL(pattern.origin).origin
    } catch {
      continue
    }
    if (patOrigin !== origin) continue
    const patMethod = (pattern.method || 'POST').toUpperCase()
    if (patMethod !== 'POST' && patMethod !== '*') continue

    const rawPat = (pattern.pathPattern || '').trim()
    if (!rawPat || !rawPat.startsWith('/')) continue
    if (rawPat === '/*') return true
    if (rawPat.endsWith('/*')) {
      const prefix = rawPat.slice(0, -2)
      if (pathname === prefix || pathname.startsWith(`${prefix}/`)) return true
    } else if (rawPat.endsWith('*')) {
      const prefix = rawPat.slice(0, -1)
      if (pathname.startsWith(prefix)) return true
    } else if (pathname === rawPat) {
      return true
    }
  }
  return false
}

/**
 * Single authoritative durable-route-lease eligibility wrapper (`R3-H-1(b)` / `R2-09` / `R4-H-1`).
 *
 * Delegates directly to `evaluateLeaseEligibility` so broker admission and store lease matching
 * share one authoritative predicate.
 */
export function isDurableRouteLeaseEligible(
  classification: Pick<
    RequestMutationClassification,
    | 'hasCompressedBody'
    | 'hasMethodOverride'
    | 'hasOverCapBody'
    | 'overrideScanIncomplete'
    | 'hasOverrideRisk'
  > &
    Partial<
      Pick<
        RequestMutationClassification,
        'kind' | 'isStructuralMutation' | 'hasMultipart' | 'effectiveMethod'
      >
    >,
  options: {
    isRaceBurst?: boolean
    scope?: LeaseEligibilityScope
    pathAndQuery?: string
    context?: LeaseMatchContext
  } = {},
): boolean {
  // The classification is authoritative for these facts: drop the context's copies so an absent fact stays absent.
  const {
    hasMultipart: _contextMultipart,
    isStructuralMutation: _contextStructural,
    mutationKind: _contextMutationKind,
    ...context
  } = options.context ?? {}
  return evaluateLeaseEligibility({
    ...context,
    scope: options.scope ?? 'route',
    method: classification.effectiveMethod ?? 'POST',
    effectiveMethod: classification.effectiveMethod ?? 'POST',
    pathAndQuery: options.pathAndQuery ?? '/_lease/check',
    hasCompressedBody: classification.hasCompressedBody,
    hasMethodOverride: classification.hasMethodOverride,
    hasOverCapBody: classification.hasOverCapBody,
    overrideScanIncomplete: classification.overrideScanIncomplete,
    hasOverrideRisk: classification.hasOverrideRisk,
    ...(classification.hasMultipart !== undefined
      ? { hasMultipart: classification.hasMultipart }
      : {}),
    ...(classification.isStructuralMutation !== undefined
      ? { isStructuralMutation: classification.isStructuralMutation }
      : {}),
    ...(classification.kind !== undefined ? { mutationKind: classification.kind } : {}),
    isRaceBurst: options.isRaceBurst === true,
  }).eligible
}
