import type { EndpointRow } from '../../store.ts'
import {
  getOriginRemaining,
  listAllEndpointsForOrigin,
  lookupOriginState,
  probeSingleCandidate,
  selectLowPrivilegePersona,
  extractPathFromProbedKey,
} from './phase0-sibling-verbs-probe.ts'
import type { ProbeRuntimeContext } from './phase0-sibling-verbs-probe.ts'
import {
  buildPriorityBuckets,
  collectObservedVerbState,
  drainRoundRobin,
  normalizeOriginSafe,
} from './phase0-sibling-verbs-routes.ts'
import type {
  ExtractSiblingVerbOptions,
  Phase0SiblingVerbPassParams,
  ProbeSiblingVerbParams,
  ProbeSiblingVerbResult,
  SiblingVerbCandidate,
  SiblingVerbEndpointInput,
} from './phase0-sibling-verbs-types.ts'

export type {
  DiscoveredSiblingVerbEndpoint,
  ExtractSiblingVerbOptions,
  Phase0SiblingVerbPassParams,
  ProbeSiblingVerbParams,
  ProbeSiblingVerbResult,
  SiblingVerbCandidate,
  SiblingVerbEndpointInput,
  SiblingVerbOriginIds,
  SiblingVerbOriginSnapshot,
  SiblingVerbOriginState,
} from './phase0-sibling-verbs-types.ts'

const DEFAULT_MAX_CANDIDATES_PER_ORIGIN = 24
const DEFAULT_MAX_TOTAL_CANDIDATES = 48
const DEFAULT_ORIGIN_BUDGET = 48
const DEFAULT_MAX_TOTAL_REQUESTS = 96

/**
 * Pure target-derived sibling-verb candidate extractor.
 * Derives sub-resource `<verb>` vocabulary strictly from the target's own observed
 * `<prefix>/<resource>/<id-or-param>/<verb>` routes (zero hardcoded verb wordlists) and
 * transfers those verbs to sibling `<prefix>/<siblingResource>/<concreteId>` families.
 */
export function extractSiblingVerbCandidates(options: ExtractSiblingVerbOptions): SiblingVerbCandidate[] {
  const maxPerOrigin = Math.max(0, Math.floor(options.maxCandidatesPerOrigin ?? DEFAULT_MAX_CANDIDATES_PER_ORIGIN))
  const maxTotal = Math.max(0, Math.floor(options.maxTotalCandidates ?? DEFAULT_MAX_TOTAL_CANDIDATES))
  if (maxPerOrigin === 0 || maxTotal === 0) return []

  const allowedOrigins = options.approvedOrigins
    ? new Set(options.approvedOrigins.map(normalizeOriginSafe).filter((o): o is string => Boolean(o)))
    : null

  const state = collectObservedVerbState(options, allowedOrigins)
  const sortedOrigins = [...state.familiesByOrigin.keys()].sort((a, b) => a.localeCompare(b))
  const { sameOriginBuckets, siblingOriginBuckets } = buildPriorityBuckets(state, sortedOrigins)

  const selected: SiblingVerbCandidate[] = []
  const perOriginCounts = new Map<string, number>()
  drainRoundRobin(sameOriginBuckets, sortedOrigins, perOriginCounts, selected, maxPerOrigin, maxTotal)
  drainRoundRobin(siblingOriginBuckets, sortedOrigins, perOriginCounts, selected, maxPerOrigin, maxTotal)
  return selected
}

/**
 * Safely probes target-derived sibling-verb candidates using strictly read-only methods
 * (`OPTIONS`, with a single `GET` fallback when `OPTIONS` returns `404`/`405`/`501` or an
 * Allow-less `200`/`204`). Never sends mutating HTTP verbs (`POST`/`PATCH`/`PUT`/`DELETE`).
 */
export async function probeSiblingVerbCandidates(params: ProbeSiblingVerbParams): Promise<ProbeSiblingVerbResult> {
  const defaultBudget = Math.max(0, Math.floor(params.defaultOriginBudget ?? DEFAULT_ORIGIN_BUDGET))
  const maxTotalRequests = Math.max(0, Math.floor(params.maxTotalRequests ?? DEFAULT_MAX_TOTAL_REQUESTS))
  const timeoutMs = Math.max(250, Math.min(Math.floor(params.requestTimeoutMs ?? 6_000), 10_000))

  const result: ProbeSiblingVerbResult = {
    candidatesConsidered: params.candidates.length,
    candidatesProbed: 0,
    requestsSent: 0,
    endpointsDiscovered: 0,
    paramsDiscovered: 0,
    skippedOutOfScope: 0,
    skippedBudget: 0,
    soft404Rejected: 0,
    discovered: [],
  }
  if (params.candidates.length === 0 || maxTotalRequests === 0) return result

  const ctx: ProbeRuntimeContext = {
    params,
    result,
    defaultBudget,
    maxTotalRequests,
    timeoutMs,
    remainingByOrigin: new Map<string, number>(),
    haltedOrigins: new Set<string>(),
    producersByOrigin: new Map<string, Map<string, EndpointRow>>(),
  }

  for (const candidate of params.candidates) {
    if (params.signal.aborted) break
    const normOrigin = normalizeOriginSafe(candidate.origin)
    if (!normOrigin || !params.grant.canRead(normOrigin)) {
      result.skippedOutOfScope += 1
      continue
    }
    const remaining = getOriginRemaining(ctx, normOrigin)
    if (ctx.haltedOrigins.has(normOrigin) || remaining <= 0 || result.requestsSent >= maxTotalRequests) {
      result.skippedBudget += 1
      continue
    }
    const originState = lookupOriginState(params.originStates, normOrigin)
    const persona = selectLowPrivilegePersona(params.personas, params.grant, normOrigin, originState?.persona)
    const flow = await probeSingleCandidate(ctx, candidate, normOrigin, originState, persona)
    if (flow === 'break') break
  }

  if (result.candidatesProbed > 0 || result.endpointsDiscovered > 0) {
    params.storage.event(
      params.runId,
      'phase0.sibling_verbs',
      `Sibling-verb transfer probed ${result.candidatesProbed}/${result.candidatesConsidered} candidate(s) (${result.requestsSent} read-only req(s)) and registered ${result.endpointsDiscovered} endpoint(s).`,
      {
        candidatesConsidered: result.candidatesConsidered,
        candidatesProbed: result.candidatesProbed,
        requestsSent: result.requestsSent,
        endpointsDiscovered: result.endpointsDiscovered,
        paramsDiscovered: result.paramsDiscovered,
        skippedOutOfScope: result.skippedOutOfScope,
        skippedBudget: result.skippedBudget,
        soft404Rejected: result.soft404Rejected,
      },
    )
  }

  return result
}

/**
 * Phase-0 post-discovery pass: collects discovered endpoints and harvested IDs across all
 * approved live origins, generates bounded sibling-verb candidates, and runs safe read-only probing.
 */
export async function runPhase0SiblingVerbPass(params: Phase0SiblingVerbPassParams): Promise<ProbeSiblingVerbResult> {
  const endpoints: SiblingVerbEndpointInput[] = []
  const idsByOrigin = new Map<string, ReadonlyMap<string, readonly string[]>>()
  const observedConcretePathsByOrigin = new Map<string, string[]>()
  const activeOrigins: string[] = []

  for (const rawOrigin of params.approvedOrigins) {
    const origin = normalizeOriginSafe(rawOrigin)
    if (!origin) continue
    const snapshot = params.originSnapshots.get(origin)
    if (!snapshot || snapshot.halted || !params.grant.canRead(origin)) continue
    activeOrigins.push(origin)
    idsByOrigin.set(origin, snapshot.idsByCollection)
    const concretePaths = [...snapshot.observedConcretePaths]
    if (snapshot.probedKeys) {
      for (const key of snapshot.probedKeys) {
        const extracted = extractPathFromProbedKey(key)
        if (extracted) concretePaths.push(extracted)
      }
    }
    observedConcretePathsByOrigin.set(origin, concretePaths)
    for (const row of listAllEndpointsForOrigin(params.storage, params.runId, origin)) {
      endpoints.push({ origin, method: row.method, path: row.pathTemplate })
    }
  }

  const candidates = extractSiblingVerbCandidates({
    endpoints,
    idsByOrigin,
    observedConcretePathsByOrigin,
    approvedOrigins: activeOrigins,
  })
  if (candidates.length === 0) {
    return {
      candidatesConsidered: 0,
      candidatesProbed: 0,
      requestsSent: 0,
      endpointsDiscovered: 0,
      paramsDiscovered: 0,
      skippedOutOfScope: 0,
      skippedBudget: 0,
      soft404Rejected: 0,
      discovered: [],
    }
  }

  return probeSiblingVerbCandidates({
    storage: params.storage,
    runId: params.runId,
    scopeRevision: params.scopeRevision,
    broker: params.broker,
    grant: params.grant,
    signal: params.signal,
    candidates,
    personas: params.personas,
    originStates: params.originSnapshots,
    requestTimeoutMs: params.requestTimeoutMs,
    assignmentId: params.assignmentId,
    onExchange: params.onExchange,
  })
}
