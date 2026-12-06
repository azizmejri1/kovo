import { normalizeCwe, normalizeOrigin } from './finding-fingerprint.ts'
import type { MutatedInput, MutatedInputKind } from './finding-fingerprint.ts'
import { DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import { DEDUP_RULES, dedupe, rootViolationQuotient } from './spi.ts'
import type { DedupSubject } from './spi.ts'
import { originsMatch } from './dedupe-same-finding.ts'
import { judgeSemanticDuplicate } from './dedupe-semantic.ts'
import { activeExistingFindings, checkStructuralDuplicate, sortExistingByPrecedence } from './dedupe-structural.ts'
import type {
  DedupeCandidate,
  EvaluateSubmissionDedupeParams,
  ExistingFindingRef,
  SameFindingPredicateReason,
  SpecDedupeFields,
  SubmissionDedupeDecision,
} from './dedupe-types.ts'

export {
  ORIGIN_WIDE_CWE_KEYS,
  computeFindingFingerprint,
  isOriginWideCwe,
  normalizeCwe,
  normalizeEndpointTemplate,
  normalizeHandlerRef,
  normalizeMutatedInput,
  normalizeOrigin,
} from './finding-fingerprint.ts'
export type {
  ComputedFindingFingerprint,
  FindingFingerprintInput,
  MutatedInput,
  MutatedInputKind,
} from './finding-fingerprint.ts'
export type {
  DedupeCandidate,
  EvaluateSubmissionDedupeParams,
  ExistingFindingRef,
  SameFindingIdentity,
  SameFindingPredicateEvaluation,
  SameFindingPredicateReason,
  SemanticDedupeLlmCall,
  SemanticDuplicateResult,
  SpecDedupeFields,
  StructuralDuplicateResult,
  SubmissionDedupeDecision,
} from './dedupe-types.ts'
export { checkStructuralDuplicate, severityRank } from './dedupe-structural.ts'
export { sameFindingPredicate } from './dedupe-same-finding.ts'
export { judgeSemanticDuplicate } from './dedupe-semantic.ts'

/**
 * Extract the first root field/resolver name from a GraphQL operation string. The `/graphql`
 * route is shared by every resolver, so the root field (not the path) is the dedupe unit.
 * Returns an empty string when the payload is not a recognisable GraphQL operation.
 */
export function extractGraphqlRootField(query?: string | null): string {
  if (typeof query !== 'string' || !query.trim()) return ''
  const stripped = query.replace(/#[^\n\r]*/g, ' ')
  const match = stripped.match(
    /^\s*(?:(?:query|mutation|subscription)\b(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*(?:\([^)]*\))?\s*)?\{\s*([A-Za-z_][A-Za-z0-9_]*)/,
  )
  return match?.[1]?.toLowerCase() ?? ''
}

/** Extract the first parameter name from a pathAndQuery string (`?a=1&b=2` → `a`). */
function firstQueryParam(pathAndQuery: string | undefined | null): string {
  if (!pathAndQuery) return ''
  const qIdx = pathAndQuery.indexOf('?')
  if (qIdx < 0) return ''
  const query = pathAndQuery.slice(qIdx + 1).split('#')[0]
  for (const pair of query.split('&')) {
    const name = pair.split('=')[0]?.trim()
    if (name) return decodeURIComponentSafe(name)
  }
  return ''
}

export function decodeURIComponentSafe(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

function firstJsonKey(value: unknown): string {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return ''
  const key = Object.keys(value as Record<string, unknown>)[0]
  return typeof key === 'string' ? key : ''
}

/**
 * Map a spec-declared `(paramName, paramLocation)` pair to the dedupe mutation unit. The location
 * decides whether the mutated input is a header, a GraphQL variable, or a body/query parameter.
 */
function declaredParamMutation(paramName: unknown, paramLocation: unknown): MutatedInput | undefined {
  if (typeof paramName !== 'string' || !paramName.trim()) return undefined
  const location = typeof paramLocation === 'string' ? paramLocation.trim().toLowerCase() : ''
  const kind: MutatedInputKind = location === 'header' ? 'header' : location === 'graphql_var' ? 'graphql' : 'param'
  return location ? { kind, name: paramName.trim(), location } : { kind, name: paramName.trim() }
}

/** Resolve the primary parameter for a ReplaySpec step (request body → query string). */
function primaryParamForRequest(request: { pathAndQuery?: string; jsonBody?: unknown; textBody?: string } | undefined): string {
  if (!request) return ''
  const jsonKey = firstJsonKey(request.jsonBody)
  if (jsonKey) return jsonKey
  const queryParam = firstQueryParam(request.pathAndQuery)
  if (queryParam) return queryParam
  if (typeof request.textBody === 'string') {
    const formParams = new URLSearchParams(request.textBody)
    const first = [...formParams.keys()][0]
    if (first) return first
  }
  return ''
}

function personaAuthState(personas: readonly (string | undefined)[]): string {
  const unique = [...new Set(personas.filter((p): p is string => Boolean(p && p.trim())))].sort()
  return unique.length ? `persona:${unique.join(',')}` : 'anonymous'
}

export function extractSpecDedupeFields(spec: unknown): SpecDedupeFields {
  if (!spec || typeof spec !== 'object') {
    return { endpoint: '/', authState: 'anonymous', specKind: 'http_chain', method: 'ANY', param: '', graphqlField: '' }
  }
  const s = spec as Record<string, unknown>
  const specKind = typeof s.kind === 'string' && s.kind.trim() ? s.kind.trim() : 'http_chain'

  if (specKind === 'http_chain' && Array.isArray(s.steps)) {
    const steps = s.steps as Array<{
      role?: string
      request?: { pathAndQuery?: string; persona?: string; method?: string; jsonBody?: unknown; textBody?: string }
    }>
    const probeStep = steps.find(st => st?.role === 'probe') ?? steps[0]
    const endpoint = probeStep?.request?.pathAndQuery ?? '/'
    const authState = personaAuthState(steps.filter(st => st?.role === 'probe').map(st => st?.request?.persona))
    const method = probeStep?.request?.method ?? 'ANY'
    const body = probeStep?.request?.jsonBody
    const graphqlQuery = body && typeof body === 'object' && !Array.isArray(body)
      ? (body as Record<string, unknown>).query
      : undefined
    const graphqlField = extractGraphqlRootField(typeof graphqlQuery === 'string' ? graphqlQuery : '')
    return {
      endpoint,
      authState,
      specKind,
      method,
      param: graphqlField ? '' : primaryParamForRequest(probeStep?.request),
      graphqlField,
      ...(graphqlField ? { mutated: { kind: 'graphql' as const, name: graphqlField } } : {}),
    }
  }

  if (specKind === 'browser_chain' && Array.isArray(s.steps)) {
    const steps = s.steps as Array<{ role?: string; pathAndQuery?: string; persona?: string }>
    const probeStep = steps.find(st => st?.role === 'probe') ?? steps[0]
    const endpoint = probeStep?.pathAndQuery ?? '/'
    const authState = probeStep?.persona ? `persona:${probeStep.persona}` : 'anonymous'
    return {
      endpoint,
      authState,
      specKind,
      method: 'ANY',
      param: firstQueryParam(endpoint),
      graphqlField: '',
    }
  }

  if (specKind === 'browser_dom') {
    const endpoint = typeof s.probePath === 'string' ? s.probePath : '/'
    const authState = typeof s.persona === 'string' && s.persona ? `persona:${s.persona}` : 'anonymous'
    return { endpoint, authState, specKind, method: 'ANY', param: firstQueryParam(endpoint), graphqlField: '' }
  }

  if (specKind === 'race_burst' && Array.isArray(s.burst)) {
    const first = s.burst[0] as { pathAndQuery?: string; persona?: string; method?: string } | undefined
    const endpoint = first?.pathAndQuery ?? '/'
    const authState = first?.persona ? `persona:${first.persona}` : 'anonymous'
    return { endpoint, authState, specKind, method: first?.method ?? 'ANY', param: firstQueryParam(endpoint), graphqlField: '' }
  }

  if (specKind === 'rce_proof') {
    const probeStep = s.probeStep as { request?: { pathAndQuery?: string; persona?: string; method?: string; jsonBody?: unknown } } | undefined
    const endpoint = probeStep?.request?.pathAndQuery ?? '/'
    const authState = probeStep?.request?.persona ? `persona:${probeStep.request.persona}` : 'anonymous'
    return {
      endpoint,
      authState,
      specKind,
      method: probeStep?.request?.method ?? 'ANY',
      param: primaryParamForRequest(probeStep?.request),
      graphqlField: '',
    }
  }

  if (specKind === 'sql_boolean_diff') {
    const probe = (s.probeRequest ?? s.targetRequest ?? s.request) as { pathAndQuery?: string; persona?: string; method?: string } | undefined
    const endpoint = (typeof s.pathAndQuery === 'string' ? s.pathAndQuery : probe?.pathAndQuery) ?? '/'
    const persona = (typeof s.persona === 'string' ? s.persona : probe?.persona)
    const method = (typeof s.method === 'string' ? s.method : probe?.method) ?? 'ANY'
    const param = typeof s.paramName === 'string' ? s.paramName : firstQueryParam(endpoint)
    const mutated = declaredParamMutation(s.paramName, s.paramLocation)
    return { endpoint, authState: persona ? `persona:${persona}` : 'anonymous', specKind, method, param, graphqlField: '', ...(mutated ? { mutated } : {}) }
  }

  if (specKind === 'sql_time_diff') {
    const endpoint = typeof s.pathAndQuery === 'string' ? s.pathAndQuery : '/'
    const persona = typeof s.persona === 'string' && s.persona
      ? `persona:${s.persona}`
      : typeof s.session === 'string' && s.session ? `session:${s.session}` : 'anonymous'
    const method = typeof s.method === 'string' ? s.method : 'ANY'
    const param = typeof s.paramName === 'string'
      ? s.paramName
      : firstJsonKey(s.jsonBody) || firstQueryParam(endpoint)
    const mutated = declaredParamMutation(s.paramName, s.paramLocation)
    return { endpoint, authState: persona, specKind, method, param, graphqlField: '', ...(mutated ? { mutated } : {}) }
  }

  if (specKind === 'auth_protocol_proof' && Array.isArray(s.steps)) {
    const steps = s.steps as Array<{
      role?: string
      request?: { pathAndQuery?: string; persona?: string; method?: string; jsonBody?: unknown; authMutation?: { kind?: string } }
    }>
    const probeStep = steps.find(st => st?.role === 'probe') ?? steps[0]
    const endpoint = probeStep?.request?.pathAndQuery ?? '/'
    const authState = personaAuthState(steps.filter(st => st?.role === 'probe').map(st => st?.request?.persona))
    const method = probeStep?.request?.method ?? 'ANY'
    const mutationKind = probeStep?.request?.authMutation?.kind
    const param = mutationKind ? `auth:${mutationKind}` : primaryParamForRequest(probeStep?.request)
    return { endpoint, authState, specKind, method, param, graphqlField: '' }
  }

  if (specKind === 'cache_differential') {
    const endpoint = typeof s.probePath === 'string' ? s.probePath : '/'
    const persona = typeof s.poisonPersona === 'string' && s.poisonPersona
      ? `persona:${s.poisonPersona}`
      : 'anonymous'
    const method = typeof s.method === 'string' ? s.method : 'ANY'
    const headers = s.poisonHeaders && typeof s.poisonHeaders === 'object' && !Array.isArray(s.poisonHeaders)
      ? Object.keys(s.poisonHeaders as Record<string, unknown>).map(k => k.toLowerCase()).sort()
      : []
    const param = headers[0] ?? firstQueryParam(endpoint)
    const mutated: MutatedInput | undefined = headers[0] ? { kind: 'header', name: headers[0], location: 'header' } : undefined
    return { endpoint, authState: persona, specKind, method, param, graphqlField: '', ...(mutated ? { mutated } : {}) }
  }

  if (specKind === 'ws_chain' && Array.isArray(s.steps)) {
    const steps = s.steps as Array<{ role?: string; pathAndQuery?: string; persona?: string }>
    const probeStep = steps.find(st => st?.role === 'probe') ?? steps[0]
    const endpoint = (typeof s.pathAndQuery === 'string' ? s.pathAndQuery : probeStep?.pathAndQuery) ?? '/'
    const persona = (typeof s.persona === 'string' ? s.persona : probeStep?.persona)
    return { endpoint, authState: persona ? `persona:${persona}` : 'anonymous', specKind, method: 'ANY', param: firstQueryParam(endpoint), graphqlField: '' }
  }

  if (specKind === 'upload_probe') {
    const uploadReq = (s.uploadRequest ?? s.uploadStep) as { pathAndQuery?: string; persona?: string; method?: string; fieldName?: string; request?: { pathAndQuery?: string; persona?: string; method?: string } } | undefined
    const endpoint = uploadReq?.pathAndQuery ?? uploadReq?.request?.pathAndQuery ?? (typeof s.uploadPath === 'string' ? s.uploadPath : '/')
    const persona = uploadReq?.persona ?? uploadReq?.request?.persona ?? (typeof s.persona === 'string' ? s.persona : undefined)
    const method = uploadReq?.method ?? uploadReq?.request?.method ?? 'ANY'
    const param = typeof uploadReq?.fieldName === 'string' ? uploadReq.fieldName : firstQueryParam(endpoint)
    const mutated: MutatedInput | undefined = typeof uploadReq?.fieldName === 'string' && uploadReq.fieldName.trim()
      ? { kind: 'param', name: uploadReq.fieldName.trim(), location: 'form' }
      : undefined
    return { endpoint, authState: persona ? `persona:${persona}` : 'anonymous', specKind, method, param, graphqlField: '', ...(mutated ? { mutated } : {}) }
  }

  if (specKind === 'static_ast_proof') {
    const repo = typeof s.repo === 'string' ? s.repo : ''
    const file = typeof s.file === 'string' ? s.file : ''
    const endpoint = file ? `/${[repo, file].filter(Boolean).join('/')}` : '/'
    const startLine = typeof s.startLine === 'number' ? String(s.startLine) : ''
    return { endpoint, authState: 'static', specKind, method: 'ANY', param: startLine, graphqlField: '' }
  }

  if (specKind === 'dns_takeover') {
    const endpoint = typeof s.probePath === 'string' ? s.probePath : '/'
    return { endpoint, authState: 'anonymous', specKind, method: 'ANY', param: '', graphqlField: '' }
  }

  if (specKind === 'tls_audit') {
    // TLS posture is origin-wide by definition; `/` is the correct unit of work here.
    return { endpoint: '/', authState: 'anonymous', specKind, method: 'ANY', param: '', graphqlField: '' }
  }

  return { endpoint: '/', authState: 'anonymous', specKind, method: 'ANY', param: '', graphqlField: '' }
}

export function findNearbyFindings(
  candidate: DedupeCandidate,
  existingFindings: readonly ExistingFindingRef[],
  excludeFindingId?: string,
  originPolicy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): ExistingFindingRef[] {
  const active = activeExistingFindings(existingFindings, excludeFindingId ?? candidate.id)
  const candOrigin = normalizeOrigin(candidate.origin)
  const candCat = (candidate.category ?? '').trim().toLowerCase()
  const candCwe = normalizeCwe(candidate.cwe, candidate.category)
  const candSources = new Set([candOrigin, ...(candidate.sourceOrigins ?? []).map(normalizeOrigin)].filter(Boolean))

  const nearby = active.filter(existing => {
    const exOrigin = normalizeOrigin(existing.origin)
    const exCat = (existing.category ?? '').trim().toLowerCase()
    const exCwe = normalizeCwe(existing.cwe, existing.category)
    const sameOrigin = originsMatch(candOrigin, exOrigin, originPolicy)
    const sameCategory = Boolean(candCat && exCat && candCat === exCat)
    const sameCwe = candCwe !== 'unknown' && exCwe === candCwe

    if (sameOrigin && (sameCategory || sameCwe)) return true

    const exSources = [exOrigin, ...(existing.sourceOrigins ?? []).map(normalizeOrigin)].filter(Boolean)
    const overlappingSources = exSources.some(src => [...candSources].some(c => originsMatch(c, src, originPolicy)))
    if (overlappingSources && (sameCategory || sameCwe)) return true

    return false
  })

  return sortExistingByPrecedence(nearby).slice(0, 12)
}

function quotientSubject(ref: DedupeCandidate | ExistingFindingRef): DedupSubject {
  return {
    origin: ref.origin, sourceOrigins: ref.sourceOrigins ?? null, method: ref.method ?? null, endpoint: ref.endpoint ?? null,
    findingId: ref.id ?? null, cwe: ref.cwe ?? null, severity: ref.severity, vulnClass: ref.vulnClass ?? null,
    terminalOracleFamily: ref.terminalOracleFamily ?? null, compositeReceipt: ref.compositeReceipt, rootViolationEdge: ref.rootViolationEdge ?? null,
    hopActors: ref.hopActors ?? null,
  }
}

/**
 * Shared-root quotient (W2-P2): the first active existing finding (precedence order) whose lateral terminal
 * differs but whose host-anchored `RootViolationEdge` is equivalent (`rootViolationQuotient`, which enforces
 * `isAnchoredRootEdge`). Only subjects that carry root-boundary structure qualify.
 */
function findRootViolationQuotientDuplicate(
  candidate: DedupeCandidate,
  existingFindings: readonly ExistingFindingRef[],
  excludeId: string | undefined,
  originPolicy: OriginPolicy,
): { existing: ExistingFindingRef; promote: boolean } | null {
  if (!candidate.rootViolationEdge && !candidate.compositeReceipt) return null
  const cand = quotientSubject(candidate)
  for (const existing of sortExistingByPrecedence(activeExistingFindings(existingFindings, excludeId))) {
    if (!existing.rootViolationEdge && !existing.compositeReceipt) continue
    const decision = dedupe(cand, quotientSubject(existing), { origin: originPolicy }, DEDUP_RULES)
    if (decision.reason === rootViolationQuotient.id) return { existing, promote: decision.shouldPromoteCandidate === true }
  }
  return null
}

export async function evaluateSubmissionDedupe(
  params: EvaluateSubmissionDedupeParams,
): Promise<SubmissionDedupeDecision> {
  const excludeId = params.excludeFindingId ?? params.candidate.id
  const structural = checkStructuralDuplicate(params.candidate, params.existingFindings, excludeId)

  if (structural.isDuplicate && structural.duplicateOfId) {
    const action = structural.shouldUpgrade ? 'upgrade_existing' : 'reject_duplicate'
    return {
      action,
      isDuplicate: true,
      duplicateOfId: structural.duplicateOfId,
      shouldUpgrade: structural.shouldUpgrade,
      stage: 'structural',
      fingerprintKey: structural.fingerprint.key,
      fingerprintHash: structural.fingerprint.hash,
      normalizedEndpoint: structural.fingerprint.normalizedEndpoint,
      rationale: structural.rationale,
      instruction: structural.shouldUpgrade
        ? `Duplicate of finding ${structural.duplicateOfId} with higher impact/severity. Call update_proposed_finding("${structural.duplicateOfId}") to upgrade its Replay Spec and severity instead of creating a new finding.`
        : `Duplicate of existing finding ${structural.duplicateOfId} (structural match). Do not re-submit; call update_proposed_finding("${structural.duplicateOfId}") only if you have a stronger Replay Spec or additional chain step.`,
    }
  }

  const originPolicy = params.originPolicy ?? DEFAULT_ORIGIN_POLICY
  const quotient = findRootViolationQuotientDuplicate(params.candidate, params.existingFindings, excludeId, originPolicy)
  if (quotient) {
    return {
      action: quotient.promote ? 'upgrade_existing' : 'reject_duplicate',
      isDuplicate: true,
      duplicateOfId: quotient.existing.id,
      shouldUpgrade: quotient.promote,
      stage: 'structural',
      fingerprintKey: structural.fingerprint.key,
      fingerprintHash: structural.fingerprint.hash,
      normalizedEndpoint: structural.fingerprint.normalizedEndpoint,
      rationale: `Shares the root boundary violation of finding ${quotient.existing.id}; this terminal effect is ${quotient.promote ? 'the higher-impact primary' : 'a lateral blast-radius effect'}.`,
      instruction: `Same root violation as finding ${quotient.existing.id}. Call update_proposed_finding("${quotient.existing.id}") to ${quotient.promote ? 'promote this higher-impact terminal' : 'record this lateral effect'} instead of creating a new finding.`,
      reason: 'root_violation_quotient',
    }
  }

  const nearby = findNearbyFindings(params.candidate, params.existingFindings, excludeId, originPolicy)
  let siblingVeto: { vetoedDuplicateOfId: string; vetoReason: SameFindingPredicateReason; rationale: string } | null = null
  if (nearby.length > 0) {
    const semantic = await judgeSemanticDuplicate(params.candidate, nearby, params.llmCall, originPolicy)
    if (semantic.isDuplicate && semantic.duplicateOfId) {
      const action = semantic.shouldUpgrade ? 'upgrade_existing' : 'reject_duplicate'
      return {
        action,
        isDuplicate: true,
        duplicateOfId: semantic.duplicateOfId,
        shouldUpgrade: semantic.shouldUpgrade,
        stage: 'semantic',
        fingerprintKey: structural.fingerprint.key,
        fingerprintHash: structural.fingerprint.hash,
        normalizedEndpoint: structural.fingerprint.normalizedEndpoint,
        rationale: semantic.rationale,
        instruction: semantic.shouldUpgrade
          ? `Same root cause as finding ${semantic.duplicateOfId}, with higher impact. Call update_proposed_finding("${semantic.duplicateOfId}") to supersede/upgrade it.`
          : `Same root cause as existing finding ${semantic.duplicateOfId}. Do not create a duplicate row; use update_proposed_finding("${semantic.duplicateOfId}") if adding a stronger proof.`,
      }
    }
    if (semantic.vetoedDuplicateOfId && semantic.vetoReason) {
      siblingVeto = {
        vetoedDuplicateOfId: semantic.vetoedDuplicateOfId,
        vetoReason: semantic.vetoReason,
        rationale: semantic.rationale,
      }
    }
  }

  return {
    action: 'accept',
    isDuplicate: false,
    duplicateOfId: null,
    shouldUpgrade: false,
    stage: 'none',
    fingerprintKey: structural.fingerprint.key,
    fingerprintHash: structural.fingerprint.hash,
    normalizedEndpoint: structural.fingerprint.normalizedEndpoint,
    rationale: siblingVeto ? siblingVeto.rationale : 'Accepted as a distinct finding.',
    ...(siblingVeto
      ? {
          siblingOfId: siblingVeto.vetoedDuplicateOfId,
          vetoReason: siblingVeto.vetoReason,
        }
      : {}),
  }
}
