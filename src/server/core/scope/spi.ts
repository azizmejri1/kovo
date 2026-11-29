/**
 * `ScopeEvaluator` SPI (Wave 1 W1-A, `core/scope`).
 *
 * The single injectable seam over the pure scope-policy primitives in `./policy.ts`. Boundary
 * modules (egress gateway, browser-session auth, persona auth adapters) evaluate request scope,
 * target-origin admission, route denylists, and signed scope-manifest verification through this
 * interface instead of reaching into individual policy functions, so a hermetic test or a future
 * policy engine can swap the evaluator without touching every caller.
 *
 * Pure `core` layer: imports only `./policy.ts` (no I/O, no boundary/storage imports).
 *
 * Signed-scope request ENFORCEMENT and manifest SIGNING (`evaluateSignedScopeRequest`,
 * `signScopeManifest`) intentionally stay outside this SPI: they are `keep-unwired` under the
 * MEASURED-GATE-SIGNED-SCOPE ticket (`scripts/unwired-baseline.json`) and must not be wired live
 * through a side door. Manifest VERIFICATION is exposed because it is already live.
 */
import {
  canonicalPathAndQuery,
  evaluateBrowserScopeRequest,
  evaluateScopeRequest,
  isReadOnlyHttpMethod,
  isRouteDenylisted,
  normalizeScopeOrigin,
  originRoleFor,
  verifyScopeManifest,
} from './policy.ts'
import type {
  OriginRole,
  ScopeDecision,
  ScopeManifestVerification,
  ScopeManifestVerifyOptions,
  ScopePolicy,
  ScopeRequest,
} from './policy.ts'

export interface ScopeEvaluator {
  /** Canonical `scheme://host[:port]` origin (lowercased host, default port dropped, userinfo/path discarded); `null` when unparseable. */
  normalizeOrigin(value: string): string | null
  /** Canonical path+query used for route matching, or `null` when it cannot be canonicalized. */
  canonicalPathAndQuery(pathAndQuery: string): string | null
  /** Role of an origin inside the policy (`target`/`auth`/`asset`), `null` when not admitted. */
  originRole(policy: ScopePolicy, origin: string): OriginRole | null
  /** Target-origin admission: `true` iff the normalized origin holds any role in the policy. */
  admitsOrigin(policy: ScopePolicy, origin: string): boolean
  /** Whether a path+query hits the policy's route denylist. */
  isRouteDenylisted(policy: ScopePolicy, pathAndQuery: string): boolean
  /** Read-only method classification (GET/HEAD/OPTIONS plus override-aware body checks). */
  isReadOnlyMethod(method: string, body?: string | null): boolean
  /** Full request scope decision (method, origin, route, environment mode, tenant tag). */
  evaluateRequest(policy: ScopePolicy, request: ScopeRequest): ScopeDecision
  /** Browser-surface request scope decision (same classifier, `surface: 'browser'`). */
  evaluateBrowserRequest(policy: ScopePolicy, request: Omit<ScopeRequest, 'surface'>): ScopeDecision
  /** Verify a signed scope manifest (signature, expiry, payload shape). */
  verifyManifest(manifest: unknown, options: ScopeManifestVerifyOptions): ScopeManifestVerification
}

/**
 * Build a frozen `ScopeEvaluator`. With no overrides it delegates 1:1 to `./policy.ts`; overrides
 * replace individual members (hermetic tests, alternative policy engines). `admitsOrigin` is derived
 * from the (possibly overridden) `normalizeOrigin` + `originRole` members unless overridden itself.
 */
export function createScopeEvaluator(overrides: Partial<ScopeEvaluator> = {}): ScopeEvaluator {
  const normalizeOrigin = overrides.normalizeOrigin ?? normalizeScopeOrigin
  const originRole = overrides.originRole ?? originRoleFor
  const evaluator: ScopeEvaluator = {
    normalizeOrigin,
    canonicalPathAndQuery: overrides.canonicalPathAndQuery ?? canonicalPathAndQuery,
    originRole,
    admitsOrigin: overrides.admitsOrigin ?? ((policy, origin) => {
      const normalized = normalizeOrigin(origin)
      return normalized !== null && originRole(policy, normalized) !== null
    }),
    isRouteDenylisted: overrides.isRouteDenylisted ?? isRouteDenylisted,
    isReadOnlyMethod: overrides.isReadOnlyMethod ?? isReadOnlyHttpMethod,
    evaluateRequest: overrides.evaluateRequest ?? evaluateScopeRequest,
    evaluateBrowserRequest: overrides.evaluateBrowserRequest ?? evaluateBrowserScopeRequest,
    verifyManifest: overrides.verifyManifest ?? verifyScopeManifest,
  }
  return Object.freeze(evaluator)
}

/** Process-wide default evaluator backed directly by `./policy.ts`. */
export const defaultScopeEvaluator: ScopeEvaluator = createScopeEvaluator()
