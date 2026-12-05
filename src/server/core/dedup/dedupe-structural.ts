import type { Finding } from '../../../domain.ts'
import { computeFindingFingerprint, normalizeMutatedInput } from './finding-fingerprint.ts'
import type { ComputedFindingFingerprint, FindingFingerprintInput } from './finding-fingerprint.ts'
import type {
  DedupeCandidate,
  ExistingFindingRef,
  StructuralDuplicateResult,
} from './dedupe-types.ts'

const SEVERITY_RANK: Record<Finding['severity'], number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
}

const STATUS_PRIORITY: Record<ExistingFindingRef['status'], number> = {
  confirmed: 0,
  static_verified: 1,
  needs_review: 2,
  pending: 3,
  inconclusive: 4,
  dismissed: 5,
}

export function severityRank(severity: Finding['severity']): number {
  return SEVERITY_RANK[severity] ?? 0
}

/** Fingerprint ignoring any explicit mutation (the deprecated first-key heuristic key). */
function computeLegacyFindingFingerprint(
  input: FindingFingerprintInput,
): ComputedFindingFingerprint {
  return computeFindingFingerprint({ ...input, mutated: null })
}

/**
 * Deprecated-heuristic view of a finding for backward compatibility: a param/graphql mutation is
 * projected onto `param`/`graphqlField`, so a v6 finding still matches a v5 row that only carried
 * the first-key heuristic. Header/RPC mutations have no legacy equivalent and return null.
 */
function computeLegacyEquivalentFingerprint(
  input: FindingFingerprintInput,
): ComputedFindingFingerprint | null {
  const mutated = normalizeMutatedInput(input.mutated)
  if (!mutated) return computeLegacyFindingFingerprint(input)
  if (mutated.kind !== 'param' && mutated.kind !== 'graphql') return null
  return computeLegacyFindingFingerprint({
    ...input,
    param: mutated.kind === 'param' ? input.param?.trim() || mutated.name : input.param,
    graphqlField:
      mutated.kind === 'graphql' ? input.graphqlField?.trim() || mutated.name : input.graphqlField,
  })
}

function fingerprintInputFromRef(
  ref: DedupeCandidate | ExistingFindingRef,
): FindingFingerprintInput {
  return {
    origin: ref.origin,
    cwe: ref.cwe,
    category: ref.category,
    endpoint: ref.endpoint,
    authState: ref.authState,
    specKind: ref.specKind,
    method: ref.method,
    param: ref.param,
    graphqlField: ref.graphqlField,
    mutated: ref.mutated,
    handler: ref.handler,
    verifiedEndpoint: ref.verifiedEndpoint,
  }
}

export function activeExistingFindings(
  existingFindings: readonly ExistingFindingRef[],
  excludeId?: string,
): ExistingFindingRef[] {
  return existingFindings.filter(f => f.id !== excludeId && f.status !== 'dismissed')
}

export function sortExistingByPrecedence(matches: ExistingFindingRef[]): ExistingFindingRef[] {
  return [...matches].sort((a, b) => {
    const statusDiff = (STATUS_PRIORITY[a.status] ?? 9) - (STATUS_PRIORITY[b.status] ?? 9)
    if (statusDiff !== 0) return statusDiff
    return severityRank(b.severity) - severityRank(a.severity)
  })
}

export function checkStructuralDuplicate(
  candidate: DedupeCandidate,
  existingFindings: readonly ExistingFindingRef[],
  excludeFindingId?: string,
): StructuralDuplicateResult {
  const fingerprint = computeFindingFingerprint(fingerprintInputFromRef(candidate))
  const candidateHash = candidate.fingerprintHash || fingerprint.hash
  const candidateMutated = fingerprint.mutated
  const candidateHandler = fingerprint.handler
  const active = activeExistingFindings(existingFindings, excludeFindingId ?? candidate.id)

  const matches = active.filter(existing => {
    const existingFp = computeFindingFingerprint(fingerprintInputFromRef(existing))
    const existingHash = existing.fingerprintHash || existingFp.hash
    const hashMatch = existingHash === candidateHash || existingHash === fingerprint.hash
    const existingHandler = existingFp.handler
    const handlerConflict = Boolean(
      candidateHandler && existingHandler && candidateHandler !== existingHandler,
    )

    // Two explicit mutations are distinct attack surfaces even when a deprecated stored hash
    // collides: never merge two parameters, a header vs a body field, two GraphQL operations or
    // two RPC procedures on one endpoint.
    if (candidateMutated && existingFp.mutated) {
      const sameMutation =
        candidateMutated.kind === existingFp.mutated.kind &&
        candidateMutated.name === existingFp.mutated.name
      return hashMatch && sameMutation && !handlerConflict
    }

    if (hashMatch) return !handlerConflict

    // Backward compatibility with findings fingerprinted before explicit mutations existed: only
    // param/graphql mutations can be projected onto the deprecated first-key heuristic.
    const mutatedSide = candidateMutated ?? existingFp.mutated
    if (mutatedSide && mutatedSide.kind !== 'param' && mutatedSide.kind !== 'graphql') return false

    const candidateLegacy = computeLegacyEquivalentFingerprint(fingerprintInputFromRef(candidate))
    const existingLegacy = computeLegacyEquivalentFingerprint(fingerprintInputFromRef(existing))
    if (!candidateLegacy || !existingLegacy) return false
    return (
      candidateLegacy.hash === existingLegacy.hash ||
      candidateLegacy.hash === existingHash ||
      existingLegacy.hash === candidateHash
    )
  })

  if (!matches.length) {
    return {
      isDuplicate: false,
      duplicateOfId: null,
      matchedFinding: null,
      fingerprint,
      shouldUpgrade: false,
      rationale: 'No structural fingerprint collision found.',
    }
  }

  const best = sortExistingByPrecedence(matches)[0]
  const shouldUpgrade = severityRank(candidate.severity) > severityRank(best.severity)
  return {
    isDuplicate: true,
    duplicateOfId: best.id,
    matchedFinding: best,
    fingerprint,
    shouldUpgrade,
    rationale: shouldUpgrade
      ? `Structural fingerprint matched existing finding ${best.id} (${best.severity} → ${candidate.severity}); upgrade existing finding instead of creating a duplicate.`
      : `Structural fingerprint matched existing finding ${best.id} (${fingerprint.key}).`,
  }
}
