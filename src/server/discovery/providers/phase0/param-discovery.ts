/**
 * Phase-0 parameter discovery: query-param recording, usefulness/ordering of discovered names,
 * route-derived vocabularies, and the persisted per-endpoint discovery summary.
 */
import type { ParamLocation } from '../../../../domain.ts'
import type { Store } from '../../../store.ts'
import { phase0Host } from './host.ts'
import { CSRF_PARAM_RE, OBJECT_ID_PARAM_RE, isSafeParamName } from './js-harvest.ts'
import {
  compareDiscoveredParams,
  emptyProvenanceCounts,
  paramProvenanceOfSource,
  paramSourceSensitivityPassed,
  type DiscoveredParamCandidate,
  type ParamDiscoveryEndpointMetric,
  type ParamDiscoverySummary,
} from './param-provenance.ts'

/** Record every query-string parameter of a discovered URL onto its endpoint. */
export function recordQueryParamsForEndpoint(input: {
  rawPathAndQuery: string
  origin: string
  endpointId: string
  source: string
  storage: Store
  runId: string
  dynamicParams: Set<string>
}): number {
  const { capQueryParamNames } = phase0Host()
  const { rawPathAndQuery, endpointId, source, storage, runId, dynamicParams } = input
  const qIdx = rawPathAndQuery.indexOf('?')
  if (qIdx < 0) return 0
  let names: string[] = []
  try {
    names = [...new URL(rawPathAndQuery, input.origin).searchParams.keys()]
  } catch {
    return 0
  }
  let count = 0
  const observedSource = source.startsWith('observed') ? source : 'observed:url_query'
  // Sort keys so identical crawl input produces an identical insertion (and read) order.
  for (const name of capQueryParamNames([...new Set(names)].sort())) {
    if (!name || !isUsefulParamForLocation(name, 'query')) continue
    storage.upsertEndpointParam({
      runId,
      endpointId,
      name,
      location: 'query',
      isCsrf: CSRF_PARAM_RE.test(name),
      isObjectId: OBJECT_ID_PARAM_RE.test(name),
      source: observedSource,
    })
    dynamicParams.add(name)
    count += 1
  }
  return count
}

/**
 * Confidence in a discovered parameter name (0-100), derived deterministically from its source.
 * A sensitivity-checked inference is strong evidence for hypothesis priority but is *not* an
 * observation and can never, on its own, produce a finding.
 */
export function scoreParamDiscoveryConfidence(source: string): number {
  const raw = source.toLowerCase()
  if (raw.startsWith('observed:')) {
    if (raw.includes('url_query') || raw.includes('form_field')) return 95
    if (raw.includes('redirect_query')) return 90
    if (raw.includes('openapi') || raw.includes('route_map')) return 85
    return 85
  }
  if (raw.startsWith('inferred_')) {
    const sensitive = paramSourceSensitivityPassed(raw)
    if (raw.startsWith('inferred_bundle')) return sensitive ? 88 : 65
    if (raw.startsWith('inferred_html')) return sensitive ? 85 : 55
    if (raw.startsWith('inferred_ast')) return sensitive ? 85 : 65
    return sensitive ? 80 : 50
  }
  // Legacy source strings predate explicit provenance prefixes.
  if (raw === 'js_ast') return 65
  if (
    raw === 'openapi' ||
    raw === 'route_map' ||
    raw === 'graphql' ||
    raw === 'phase0_xml' ||
    raw === 'phase0_validation'
  )
    return 85
  if (
    raw === 'surface_probe' ||
    raw === 'spa_crawl' ||
    raw === 'phase0_html' ||
    raw === 'phase0_sibling'
  )
    return 90
  return 70
}

/** Whether a harvested literal is plausibly a request parameter (drops obvious JS/UI noise). */
export function isUsefulParamName(name: string): boolean {
  const { PARAM_NOISE_RE } = phase0Host()
  if (!isSafeParamName(name)) return false
  if (PARAM_NOISE_RE.test(name)) return false
  if (/^\d+$/.test(name)) return false
  if (/^(?:on[a-z]|aria-|data-)/i.test(name) && name.length > 2) return false
  // Dotted AST paths are legitimate JSON body fields (`filter.name`); callers reject them for
  // query locations, where a dot is never a wire key.
  return true
}

/** Location-aware usefulness: dotted names are body fields, not query keys. */
export function isUsefulParamForLocation(name: string, location: ParamLocation): boolean {
  if (!isUsefulParamName(name)) return false
  return !(location === 'query' && name.includes('.'))
}

export function orderDiscoveredParams<T extends DiscoveredParamCandidate>(
  candidates: readonly T[],
): T[] {
  const seen = new Set<string>()
  const out: T[] = []
  for (const candidate of [...candidates].sort(compareDiscoveredParams)) {
    const key = `${candidate.name}|${candidate.location}`
    if (
      !candidate.name ||
      seen.has(key) ||
      !isUsefulParamForLocation(candidate.name, candidate.location)
    )
      continue
    seen.add(key)
    out.push(candidate)
  }
  return out
}

/**
 * Candidate free-text parameter names implied by a route's semantics. These are *inferred* and are
 * only attached when independent evidence (a response field, a bundle literal, a form/link) already
 * points at the route; the name itself is never treated as observed.
 */
export function routeParamVocabulary(
  pathTemplate: string,
  method = 'GET',
): DiscoveredParamCandidate[] {
  const { FILE_ROUTE_HINT, REDIRECT_ROUTE_HINT, SEARCH_ROUTE_HINT, URL_ROUTE_HINT } = phase0Host()
  if (method.toUpperCase() !== 'GET') return []
  const bare = pathTemplate.split('?')[0] || '/'
  const names: string[] = []
  if (/(?:^|[/_.-])(?:logs?|journals?|audit)(?:$|[/_.-])/i.test(bare))
    names.push('filter', 'q', 'query')
  else if (SEARCH_ROUTE_HINT.test(bare)) names.push('q', 'query', 'term', 'keyword')
  if (FILE_ROUTE_HINT.test(bare)) names.push('file', 'path', 'name')
  if (URL_ROUTE_HINT.test(bare)) names.push('url', 'src', 'target')
  if (REDIRECT_ROUTE_HINT.test(bare)) names.push('next', 'returnUrl', 'redirect')
  return [...new Set(names)].map(name => ({
    name,
    location: 'query' as ParamLocation,
    source: 'inferred_html',
  }))
}

/**
 * Response field names that match the route's inferred vocabulary. A search route that publishes
 * `{"query": ...}` names its own reading parameter; the name is still only an inference until a
 * response differential verifies it.
 */
export function deriveResponseFieldParams(
  pathTemplate: string,
  responseFields: Iterable<string>,
  method = 'GET',
): DiscoveredParamCandidate[] {
  const fields = new Set<string>()
  for (const field of responseFields) fields.add(field.toLowerCase())
  return routeParamVocabulary(pathTemplate, method)
    .filter(candidate => fields.has(candidate.name.toLowerCase()))
    .map(candidate => ({ ...candidate, source: 'inferred_html' }))
}

/** Query keys carried by a same-origin redirect Location are wire-observed for the target route. */
export function paramCandidatesFromRedirect(
  searchParams: Iterable<string>,
): DiscoveredParamCandidate[] {
  const out: DiscoveredParamCandidate[] = []
  for (const name of searchParams) {
    if (!isSafeParamName(name)) continue
    out.push({ name, location: 'query', source: 'observed:redirect_query' })
  }
  return orderDiscoveredParams(out)
}

/** Deterministic per-endpoint parameter-discovery metrics for persisted `endpoint_params`. */
export function summarizeParamDiscovery(
  storage: Store,
  runId: string,
  maxEndpoints = 200,
): ParamDiscoverySummary {
  const { listParamSummaryEndpoints } = phase0Host()
  const endpoints = listParamSummaryEndpoints(storage, runId)
  const byId = new Map(endpoints.map(endpoint => [endpoint.id, endpoint]))
  const metricsById = new Map<string, ParamDiscoveryEndpointMetric>()
  const totals: ParamDiscoverySummary['totals'] = {
    observed: 0,
    inferred: 0,
    sensitivityPassed: 0,
    byProvenance: emptyProvenanceCounts(),
    bySource: {},
  }
  for (const param of storage.listEndpointParams(runId)) {
    const endpoint = byId.get(param.endpointId)
    const key = endpoint
      ? `${endpoint.method.toUpperCase()} ${endpoint.pathTemplate}`
      : param.endpointId
    const provenance = paramProvenanceOfSource(param.source)
    const sensitive = paramSourceSensitivityPassed(param.source)
    const metric = metricsById.get(key) ?? {
      endpoint: key,
      observed: 0,
      inferred: 0,
      sensitivityPassed: 0,
      byProvenance: emptyProvenanceCounts(),
      bySource: {},
    }
    if (provenance === 'observed') metric.observed += 1
    else metric.inferred += 1
    if (sensitive) metric.sensitivityPassed += 1
    metric.byProvenance[provenance] += 1
    metric.bySource[param.source] = (metric.bySource[param.source] ?? 0) + 1
    metricsById.set(key, metric)
    if (provenance === 'observed') totals.observed += 1
    else totals.inferred += 1
    if (sensitive) totals.sensitivityPassed += 1
    totals.byProvenance[provenance] += 1
    totals.bySource[param.source] = (totals.bySource[param.source] ?? 0) + 1
  }
  const sortRecord = (record: Record<string, number>): Record<string, number> =>
    Object.fromEntries(Object.entries(record).sort(([a], [b]) => a.localeCompare(b)))
  const endpointsOut = [...metricsById.values()]
    .sort((a, b) => a.endpoint.localeCompare(b.endpoint))
    .slice(0, maxEndpoints)
  totals.bySource = sortRecord(totals.bySource)
  for (const metric of endpointsOut) metric.bySource = sortRecord(metric.bySource)
  return { endpoints: endpointsOut, totals }
}
