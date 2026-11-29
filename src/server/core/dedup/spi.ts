/**
 * Dedup SPI (W2-D): one declarative, typed rule table deciding whether a candidate subject collapses onto
 * an existing one. Every rule is a pure predicate over two `DedupSubject`s under a `DedupPolicy`; a
 * dimension a subject does not declare (no method, no endpoint) is compatible by construction, so callers
 * only pay for the dimensions they supply.
 *
 * Origin equivalence is delegated to the D2=B `OriginPolicy` (`./origin-policy.ts`).
 */
import { normalizeEndpointTemplate } from './finding-fingerprint.ts'
import { DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'

export { createOriginPolicy, DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
export type { OriginAliasRule, OriginEquivalence, OriginEquivalenceReason, OriginPolicy } from './origin-policy.ts'

export interface DedupSubject {
  /** Primary origin of the finding / proof. */
  readonly origin: string | null | undefined
  /** Additional origins the existing subject was observed on (multi-origin chains). */
  readonly sourceOrigins?: readonly string[] | null
  /** HTTP method; absent or `ANY` is compatible with every method. */
  readonly method?: string | null
  /** Endpoint route template; absent is compatible with every endpoint. */
  readonly endpoint?: string | null
}

export interface DedupPolicy {
  readonly origin: OriginPolicy
}

export type DedupRuleId = 'origin' | 'method' | 'endpoint'

export interface DedupRule {
  readonly id: DedupRuleId
  readonly description: string
  matches(candidate: DedupSubject, existing: DedupSubject, policy: DedupPolicy): boolean
}

export interface DedupDecision {
  readonly duplicate: boolean
  /** First rule that rejected the pair (`null` when every rule matched). */
  readonly rejectedBy: DedupRuleId | null
}

export const DEFAULT_DEDUP_POLICY: DedupPolicy = Object.freeze({ origin: DEFAULT_ORIGIN_POLICY })

function methodToken(raw: string | null | undefined): string | null {
  const upper = typeof raw === 'string' ? raw.trim().toUpperCase() : ''
  return upper && upper !== 'ANY' ? upper : null
}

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
])

/** Evaluate `rules` in order; the pair is a duplicate only when every rule matches. */
export function dedupe(
  candidate: DedupSubject,
  existing: DedupSubject,
  policy: DedupPolicy = DEFAULT_DEDUP_POLICY,
  rules: readonly DedupRule[] = DEDUP_RULES,
): DedupDecision {
  for (const rule of rules) {
    if (!rule.matches(candidate, existing, policy)) return { duplicate: false, rejectedBy: rule.id }
  }
  return { duplicate: true, rejectedBy: null }
}
