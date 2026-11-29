/**
 * Dedup SPI (W2-D): one declarative, typed rule table deciding whether a candidate subject collapses onto
 * an existing one. Every rule is a pure predicate over two `DedupSubject`s under a `DedupPolicy`; a
 * dimension a subject does not declare (no method, no endpoint) is compatible by construction, so callers
 * only pay for the dimensions they supply.
 *
 * Origin equivalence is delegated to the D2=B `OriginPolicy` (`./origin-policy.ts`).
 *
 * Two rule kinds share the table: constraint rules (`origin`, `method`, `endpoint`) must all match, and the
 * `root_violation_quotient` rule (W2-P2, `./root-violation-edge.ts`) collapses lateral effects that fail a
 * constraint but flow from one shared root boundary violation onto a single primary finding.
 */
import { normalizeEndpointTemplate } from './finding-fingerprint.ts'
import { DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import { compareImpactDepth, extractRootViolationEdge, rootViolationEdgesEquivalent, rootViolationQuotientMatches, toBlastRadiusImpact } from './root-violation-edge.ts'
import type { BlastRadiusImpact, RootViolationEdge } from './root-violation-edge.ts'

export { createOriginPolicy, DEFAULT_ORIGIN_POLICY, defaultOriginPolicy, originsEquivalent } from './origin-policy.ts'
export type { OriginAliasDeclarations, OriginAliasRule, OriginEquivalence, OriginEquivalenceReason, OriginPolicy } from './origin-policy.ts'

export interface DedupSubject {
  /** Primary origin of the finding / proof. */
  readonly origin: string | null | undefined
  /** Additional origins the existing subject was observed on (multi-origin chains). */
  readonly sourceOrigins?: readonly string[] | null
  /** HTTP method; absent or `ANY` is compatible with every method. */
  readonly method?: string | null
  /** Endpoint route template; absent is compatible with every endpoint. */
  readonly endpoint?: string | null
  // Optional structural fields consumed only by the `root_violation_quotient` rule.
  readonly findingId?: string | null
  readonly cwe?: string | null
  readonly vulnClass?: string | null
  readonly terminalOracleFamily?: string | null
  readonly severity?: 'informational' | 'low' | 'medium' | 'high' | 'critical' | null
  readonly impactTier?: 'exec_or_mutation' | 'secret_read' | 'data_read' | 'metadata_read' | null
  /** Raw composite proof receipt (hops + causal edges + terminal impact). */
  readonly compositeReceipt?: unknown
  /** Host-resolved persona per composite hop id (`evidence.hopActors`); the root hop's entry anchors `sourcePrincipal`. */
  readonly hopActors?: Readonly<Record<string, string | null>> | null
  /** Explicitly supplied root boundary violation; wins over receipt extraction. */
  readonly rootViolationEdge?: RootViolationEdge | null
  readonly blastRadius?: readonly BlastRadiusImpact[] | null
}

export interface DedupPolicy {
  readonly origin: OriginPolicy
}

export type DedupRuleId = 'origin' | 'method' | 'endpoint' | 'root_violation_quotient'

export interface DedupRule {
  readonly id: DedupRuleId
  readonly description: string
  matches(candidate: DedupSubject, existing: DedupSubject, policy: DedupPolicy): boolean
}

export interface DedupDecision {
  readonly duplicate: boolean
  /** First rule that rejected the pair (`null` when every rule matched). */
  readonly rejectedBy: DedupRuleId | null
  /** Set only when the pair collapsed through the shared-root quotient rather than the constraint rules. */
  readonly reason?: 'root_violation_quotient'
  /** Quotient only: the candidate's terminal effect outranks the existing primary and should replace it. */
  readonly shouldPromoteCandidate?: boolean
  /** Quotient only: the lateral (non-primary) effect to roll into the primary's blast radius. */
  readonly blastRadiusEntry?: BlastRadiusImpact
}

export const DEFAULT_DEDUP_POLICY: DedupPolicy = Object.freeze({ origin: DEFAULT_ORIGIN_POLICY })

function methodToken(raw: string | null | undefined): string | null {
  const upper = typeof raw === 'string' ? raw.trim().toUpperCase() : ''
  return upper && upper !== 'ANY' ? upper : null
}

const QUOTIENT_RULE_ID = 'root_violation_quotient' satisfies DedupRuleId

/** Both subjects flow from one equivalent, host-anchored root boundary violation (`./root-violation-edge.ts`). */
export const rootViolationQuotient: DedupRule = Object.freeze<DedupRule>({
  id: QUOTIENT_RULE_ID,
  description: 'both subjects flow from one policy-equivalent, host-anchored root boundary violation edge (lateral blast radius)',
  matches: (candidate, existing, policy) => rootViolationQuotientMatches(candidate, existing, policy),
})

export const DEDUP_RULES: readonly DedupRule[] = Object.freeze([
  Object.freeze<DedupRule>({
    id: 'origin',
    description: 'candidate origin is policy-equivalent to the existing origin or one of its source origins',
    matches: (candidate, existing, policy) =>
      [existing.origin, ...(existing.sourceOrigins ?? [])].some(o => policy.origin.equivalent(candidate.origin, o)),
  }),
  Object.freeze<DedupRule>({
    id: 'method',
    description: 'methods are equal when both subjects declare a concrete method',
    matches: (candidate, existing) => {
      const a = methodToken(candidate.method)
      const b = methodToken(existing.method)
      return !a || !b || a === b
    },
  }),
  Object.freeze<DedupRule>({
    id: 'endpoint',
    description: 'normalized endpoint templates are equal when both subjects declare an endpoint',
    matches: (candidate, existing) =>
      !candidate.endpoint || !existing.endpoint
      || normalizeEndpointTemplate(candidate.endpoint) === normalizeEndpointTemplate(existing.endpoint),
  }),
  rootViolationQuotient,
])

/**
 * Evaluate `rules` in order. Constraint rules must all match (first failure is reported). When the table
 * carries `root_violation_quotient`:
 *  - constraints match: still a duplicate unless BOTH subjects carry non-equivalent root edges (distinct roots);
 *  - a constraint fails (or no constraint rules are present): the pair collapses iff the quotient matches,
 *    with the higher-impact terminal promoted and the other projected as a blast-radius entry.
 */
export function dedupe(
  candidate: DedupSubject,
  existing: DedupSubject,
  policy: DedupPolicy = DEFAULT_DEDUP_POLICY,
  rules: readonly DedupRule[] = DEDUP_RULES,
): DedupDecision {
  let failed: DedupRuleId | null = null
  let quotient: DedupRule | null = null
  let constraintCount = 0
  for (const rule of rules) {
    if (rule.id === QUOTIENT_RULE_ID) {
      quotient ??= rule
      continue
    }
    constraintCount += 1
    if (failed === null && !rule.matches(candidate, existing, policy)) failed = rule.id
  }
  if (!quotient) return failed === null ? { duplicate: true, rejectedBy: null } : { duplicate: false, rejectedBy: failed }
  if (constraintCount > 0 && failed === null) {
    // Distinct roots veto a constraint match on structural edge identity alone (anchoring only gates collapse).
    const a = extractRootViolationEdge(candidate)
    const b = a ? extractRootViolationEdge(existing) : null
    return a && b && !rootViolationEdgesEquivalent(a, b, policy)
      ? { duplicate: false, rejectedBy: QUOTIENT_RULE_ID }
      : { duplicate: true, rejectedBy: null }
  }
  if (!quotient.matches(candidate, existing, policy)) return { duplicate: false, rejectedBy: failed ?? QUOTIENT_RULE_ID }
  const shouldPromoteCandidate = compareImpactDepth(candidate, existing) > 0
  return {
    duplicate: true,
    rejectedBy: null,
    reason: QUOTIENT_RULE_ID,
    shouldPromoteCandidate,
    blastRadiusEntry: toBlastRadiusImpact(shouldPromoteCandidate ? existing : candidate),
  }
}
