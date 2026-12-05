import { UNCLASSIFIED_TAXONOMY_KEY, cweFamiliesConflict } from '../../../vuln-taxonomy.ts'
import {
  ORIGIN_WIDE_CWE_KEYS,
  normalizeCwe,
  normalizeEndpointTemplate,
  normalizeHandlerRef,
  normalizeMutatedInput,
  normalizeOrigin,
} from './finding-fingerprint.ts'
import { DEFAULT_ORIGIN_POLICY, originsEquivalent } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import type { SameFindingIdentity, SameFindingPredicateEvaluation } from './dedupe-types.ts'

/** D2=B origin match: identical normalized strings, or policy-equivalent origins (same-port loopback, declared aliases). */
export function originsMatch(
  a: string | null | undefined,
  b: string | null | undefined,
  policy: OriginPolicy,
): boolean {
  const na = normalizeOrigin(a ?? '')
  return (Boolean(na) && na === normalizeOrigin(b ?? '')) || originsEquivalent(a, b, policy)
}

function normalizeComparableMethod(method?: string | null): string {
  const normalized = (method ?? '').trim().toUpperCase()
  return normalized && normalized !== 'ANY' ? normalized : ''
}

function implicitMutationKind(
  ref: Pick<SameFindingIdentity, 'param' | 'graphqlField'>,
): 'param' | 'graphql' | null {
  if (ref.graphqlField?.trim()) return 'graphql'
  if (ref.param?.trim()) return 'param'
  return null
}

/**
 * Deterministic surface-identity predicate shared by the offline semantic fallback and the hard
 * veto on LLM semantic deduplication verdicts.
 *
 * Returns `{ allowed: true }` ONLY when two findings share the same origin and either:
 *  - belong to the same origin-wide CWE (`ORIGIN_WIDE_CWE_KEYS`, e.g. CORS/CSP/HSTS/TLS/cookies), OR
 *  - target the same normalized route template, compatible HTTP method, compatible input location
 *    and verified handler, with no conflicting parameter name, GraphQL field, or mutation class.
 */
export function evaluateSameFindingPredicate(
  candidate: SameFindingIdentity,
  existing: SameFindingIdentity,
  originPolicy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): SameFindingPredicateEvaluation {
  const candOrigin = normalizeOrigin(candidate.origin)
  const exOrigin = normalizeOrigin(existing.origin)
  if (!candOrigin || !originsMatch(candOrigin, exOrigin, originPolicy)) {
    return {
      allowed: false,
      reason: 'origin_mismatch',
      detail: `origin mismatch (${candOrigin || 'empty'} vs ${exOrigin || 'empty'})`,
    }
  }

  const candCwe = normalizeCwe(candidate.cwe, candidate.category)
  const exCwe = normalizeCwe(existing.cwe, existing.category)
  const sameCwe = candCwe !== 'unknown' && candCwe === exCwe

  // Same origin + same origin-wide CWE (e.g., CORS / CSP / HSTS / TLS / cookies):
  // distinct probe paths or handlers on the same host still collapse into one host-wide finding.
  if (sameCwe && ORIGIN_WIDE_CWE_KEYS.has(candCwe)) {
    return {
      allowed: true,
      reason: 'origin_wide_cwe',
      detail: `same origin (${candOrigin}) and origin-wide class ${candCwe}`,
    }
  }

  // R3-11 CWE-family veto:
  //  - Keep 'unclassified' findings visible and separate from classified findings on the same surface.
  //  - When BOTH findings carry taxonomy-known CWEs from strictly disjoint derived families (e.g.,
  //    SQLi CWE-89 vs CMDi CWE-78 / SSTI CWE-1336 / NoSQLi CWE-943 / XXE CWE-611 sharing
  //    `injection-input`, or BOLA CWE-639 vs Mass Assignment CWE-915), never collapse them.
  //  - Unlisted CWEs (e.g. generic CWE-20) are not treated as conflicting singletons.
  if (
    (candCwe === UNCLASSIFIED_TAXONOMY_KEY || exCwe === UNCLASSIFIED_TAXONOMY_KEY) &&
    candCwe !== exCwe
  ) {
    return {
      allowed: false,
      reason: 'cwe_family_conflict',
      detail: `unclassified finding cannot merge with classified CWE (${candCwe} vs ${exCwe})`,
    }
  }
  if (cweFamiliesConflict(candCwe, exCwe)) {
    return {
      allowed: false,
      reason: 'cwe_family_conflict',
      detail: `CWE family conflict (${candCwe} vs ${exCwe})`,
    }
  }

  const candEndpoint = normalizeEndpointTemplate(candidate.endpoint)
  const exEndpoint = normalizeEndpointTemplate(existing.endpoint)
  if (candEndpoint !== exEndpoint) {
    return {
      allowed: false,
      reason: 'endpoint_mismatch',
      detail: `normalized endpoint mismatch (${candEndpoint} vs ${exEndpoint})`,
    }
  }

  // Two probes that explicitly name different HTTP verbs, parameters, GraphQL fields, mutation
  // classes/locations, or verified handlers are distinct attack surfaces (GET vs DELETE BOLA,
  // two parameters, header vs body field, two resolvers, reverse-proxy microservices).
  const candMethod = normalizeComparableMethod(candidate.method)
  const exMethod = normalizeComparableMethod(existing.method)
  if (candMethod && exMethod && candMethod !== exMethod) {
    return {
      allowed: false,
      reason: 'method_conflict',
      detail: `HTTP method conflict (${candMethod} vs ${exMethod})`,
    }
  }

  const candMutated = normalizeMutatedInput(candidate.mutated)
  const exMutated = normalizeMutatedInput(existing.mutated)
  if (candMutated && exMutated) {
    if (candMutated.kind !== exMutated.kind || candMutated.name !== exMutated.name) {
      return {
        allowed: false,
        reason: 'mutation_conflict',
        detail: `mutated input conflict (${candMutated.kind}:${candMutated.name} vs ${exMutated.kind}:${exMutated.name})`,
      }
    }
    if (candMutated.location && exMutated.location && candMutated.location !== exMutated.location) {
      return {
        allowed: false,
        reason: 'input_location_conflict',
        detail: `input location conflict (${candMutated.location} vs ${exMutated.location})`,
      }
    }
  } else if (candMutated && !exMutated) {
    const exImplicit = implicitMutationKind(existing)
    if (
      candMutated.kind === 'header' ||
      candMutated.kind === 'rpc' ||
      (exImplicit && candMutated.kind !== exImplicit)
    ) {
      return {
        allowed: false,
        reason: 'mutation_conflict',
        detail: `mutation class conflict (${candMutated.kind}:${candMutated.name} vs ${exImplicit ?? 'unmutated'})`,
      }
    }
  } else if (!candMutated && exMutated) {
    const candImplicit = implicitMutationKind(candidate)
    if (
      exMutated.kind === 'header' ||
      exMutated.kind === 'rpc' ||
      (candImplicit && exMutated.kind !== candImplicit)
    ) {
      return {
        allowed: false,
        reason: 'mutation_conflict',
        detail: `mutation class conflict (${candImplicit ?? 'unmutated'} vs ${exMutated.kind}:${exMutated.name})`,
      }
    }
  }

  const candParam =
    (candidate.param ?? '').trim().toLowerCase() ||
    (candMutated?.kind === 'param' ? candMutated.name : '')
  const exParam =
    (existing.param ?? '').trim().toLowerCase() ||
    (exMutated?.kind === 'param' ? exMutated.name : '')
  if (candParam && exParam && candParam !== exParam) {
    return {
      allowed: false,
      reason: 'param_conflict',
      detail: `parameter conflict (${candParam} vs ${exParam})`,
    }
  }

  const candField =
    (candidate.graphqlField ?? '').trim().toLowerCase() ||
    (candMutated?.kind === 'graphql' ? candMutated.name : '')
  const exField =
    (existing.graphqlField ?? '').trim().toLowerCase() ||
    (exMutated?.kind === 'graphql' ? exMutated.name : '')
  if (candField && exField && candField !== exField) {
    return {
      allowed: false,
      reason: 'field_conflict',
      detail: `GraphQL field conflict (${candField} vs ${exField})`,
    }
  }

  const candHandler = normalizeHandlerRef(
    candidate.handler?.trim() ? candidate.handler : candidate.verifiedEndpoint,
  )
  const exHandler = normalizeHandlerRef(
    existing.handler?.trim() ? existing.handler : existing.verifiedEndpoint,
  )
  if (candHandler && exHandler && candHandler !== exHandler) {
    return {
      allowed: false,
      reason: 'handler_conflict',
      detail: `verified handler conflict (${candHandler} vs ${exHandler})`,
    }
  }

  return {
    allowed: true,
    reason: 'same_surface',
    detail: `same origin (${candOrigin}), normalized endpoint (${candEndpoint}), and compatible probe surface`,
  }
}

/**
 * Boolean convenience wrapper around `evaluateSameFindingPredicate`: true iff `candidate` and
 * `existing` refer to a mergeable attack surface (or the same origin-wide CWE class).
 */
export function sameFindingPredicate(
  candidate: SameFindingIdentity,
  existing: SameFindingIdentity,
  originPolicy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): boolean {
  return evaluateSameFindingPredicate(candidate, existing, originPolicy).allowed
}
