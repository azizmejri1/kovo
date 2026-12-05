/** Root-violation quotient projection of chain findings and blast-radius rollup (split from `composite-chain-dedup.ts`). */
import type { Finding } from '../../../domain.ts'
import { DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import {
  blastRadiusImpactsEquivalent,
  rollupBlastRadius,
  toBlastRadiusImpact,
} from './root-violation-edge.ts'
import type {
  BlastRadiusImpact,
  CallerDenial,
  HopPrincipalMap,
  RootMintSubject,
} from './root-violation-edge.ts'
import { rootViolationQuotient } from './spi.ts'
import type { DedupPolicy } from './spi.ts'

/** Minimal finding shape the root-violation quotient reads (persisted rows and pre-persistence candidates alike). */
export type RootViolationFindingLike = Pick<Finding, 'origin'> &
  Partial<Pick<Finding, 'id' | 'cwe' | 'severity' | 'status'>> & {
    evidence?: Record<string, unknown> | null
  }

export type HopActorMap = Readonly<Record<string, string | null>>
export const hopActorsOf = (ev: Record<string, unknown> | null | undefined): HopActorMap | null =>
  ev?.hopActors && typeof ev.hopActors === 'object' && !Array.isArray(ev.hopActors)
    ? (ev.hopActors as HopActorMap)
    : null
export const evidenceOf = (
  f: RootViolationFindingLike | null | undefined,
): Record<string, unknown> | undefined =>
  f && typeof (f as { evidence?: unknown }).evidence === 'object' && f.evidence
    ? f.evidence
    : undefined

/** Dedup subject for a chain finding (root-violation quotient + blast-radius projection), threading host `hopActors`. */
export function chainFindingSubject(f: RootViolationFindingLike): RootMintSubject {
  const ev = f.evidence ?? undefined
  const receipt = ev?.compositeReceipt as { terminalVulnClass?: unknown } | undefined
  const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)
  return {
    origin: f.origin,
    findingId: f.id ?? null,
    cwe: f.cwe ?? null,
    severity: f.severity ?? null,
    compositeReceipt: ev?.compositeReceipt,
    hopActors: hopActorsOf(ev),
    vulnClass: str(receipt?.terminalVulnClass),
    terminalOracleFamily: str(ev?.terminalOracleFamily),
    endpoint: str(ev?.terminalEndpoint),
    blastRadius: Array.isArray(ev?.blastRadius) ? (ev.blastRadius as BlastRadiusImpact[]) : null,
    callerDenials: callerDenialsOf(ev),
    hopPrincipals: hopPrincipalsOf(ev),
  }
}
export const callerDenialsOf = (
  ev: Record<string, unknown> | null | undefined,
): CallerDenial[] | null =>
  Array.isArray(ev?.callerDenials) ? (ev.callerDenials as CallerDenial[]) : null
export const hopPrincipalsOf = (
  ev: Record<string, unknown> | null | undefined,
): HopPrincipalMap | null =>
  ev?.hopPrincipals && typeof ev.hopPrincipals === 'object' && !Array.isArray(ev.hopPrincipals)
    ? (ev.hopPrincipals as HopPrincipalMap)
    : null

/**
 * Store-chokepoint quotient classification of a candidate against an existing chain finding: `none` when they
 * do not share one equivalent host-anchored root edge, `same_terminal` when they also share the terminal effect,
 * `lateral` when the candidate is a distinct lateral effect of the same root (blast-radius rollup).
 */
export function classifyRootViolationQuotientPair(
  candidate: RootViolationFindingLike,
  existing: RootViolationFindingLike,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): 'none' | 'same_terminal' | 'lateral' {
  const a = chainFindingSubject(candidate),
    b = chainFindingSubject(existing)
  const dedupPolicy: DedupPolicy = { origin: policy }
  if (!rootViolationQuotient.matches(a, b, dedupPolicy)) return 'none'
  return blastRadiusImpactsEquivalent(toBlastRadiusImpact(a), toBlastRadiusImpact(b), dedupPolicy)
    ? 'same_terminal'
    : 'lateral'
}

/**
 * Fold `lateral`'s terminal (plus both blast radii) into `primary`'s `evidence.blastRadius[]`: deduplicated,
 * deterministic, never listing the primary's own terminal. Returns the primary's new evidence object.
 */
export function rollupRootViolationBlastRadius(
  primary: RootViolationFindingLike,
  lateral: RootViolationFindingLike,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): Record<string, unknown> {
  const p = chainFindingSubject(primary),
    l = chainFindingSubject(lateral)
  const dedupPolicy: DedupPolicy = { origin: policy }
  const primaryImpact = toBlastRadiusImpact(p)
  const blastRadius = [...(p.blastRadius ?? []), ...(l.blastRadius ?? []), toBlastRadiusImpact(l)]
    .reduce<readonly BlastRadiusImpact[]>(
      (acc, entry) => rollupBlastRadius(acc, entry, dedupPolicy),
      [],
    )
    .filter(entry => !blastRadiusImpactsEquivalent(entry, primaryImpact, dedupPolicy))
  return { ...(primary.evidence ?? {}), blastRadius }
}

/**
 * Re-dedup plan for a chain row restored by `restoreSupersededDependents`: when the store chokepoint found a
 * different, still-confirmed canonical finding, the restored row re-collapses onto it; a lateral terminal of the
 * same anchored root also yields the canonical finding's rolled-up evidence. `null` keeps the row restored.
 */
export function planRestoredChainRededup(
  restored: RootViolationFindingLike,
  canonical: (RootViolationFindingLike & { id: string }) | null | undefined,
  demotedFindingId: string,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): { canonicalId: string; canonicalEvidence: Record<string, unknown> | null } | null {
  if (!canonical || canonical.id === demotedFindingId || canonical.status !== 'confirmed')
    return null
  const lateral = classifyRootViolationQuotientPair(restored, canonical, policy) === 'lateral'
  return {
    canonicalId: canonical.id,
    canonicalEvidence: lateral ? rollupRootViolationBlastRadius(canonical, restored, policy) : null,
  }
}
