/**
 * Track B Cut 1 — pure-fact World Graph snapshot (zero LLM, read-only).
 *
 * Projects bounded, already-observed run state (discovered endpoints, per-principal broker exchange
 * status outcomes, observed API dependencies, host-verified CapabilityLedger causal edges, untainted
 * worker facts/leads, optional in-memory program-graph controller routes, bounded open chain
 * hypotheses) into a compact, prioritized snapshot, and serializes it under a deterministic UTF-8
 * byte budget for the single-turn planner.
 */
import { isTerminalStepStatus } from '../../../step-status.ts'
import { DEAD_END_STRIKE_LIMIT } from '../../frontier-scheduler.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { Run, Store } from '../../store.ts'
import {
  extractDeclaredOperations,
  type WorldGraphDeclaredOperation,
  type WorldGraphEndpointParamSeed,
  type WorldGraphSpecInput,
} from './world-graph-openapi.ts'
import {
  summarizeBehavioralDossierForWorldGraph,
  type GreyBoxBehavioralDossier,
  type GreyBoxBehavioralDossierSummary,
} from '../providers/greybox-behavioral-dossier.ts'
import { buildWorldGraphBoundRoutes } from './world-graph-bound-routes.ts'

export { extractDeclaredOperations, type WorldGraphDeclaredOperation, type WorldGraphSpecInput }

const EXCHANGE_SAMPLE_LIMIT = 250
const API_DEPENDENCY_SAMPLE_LIMIT = 250
const FACT_SAMPLE_LIMIT = 250
const ENDPOINT_SAMPLE_LIMIT = 500
const LEDGER_EDGE_SAMPLE_LIMIT = 64
const GROUP_CAP = 40
const EDGE_CAP = 16
const FACT_CAP = 16
const CODE_ROUTE_CAP = 12
const CAPABILITY_CAP = 16
/** Max `opaque_object_ref` entries surfaced to the planner: plain leaked IDs never crowd out sealed capabilities. */
const PLANNER_OPAQUE_CAP = 4
/** Planner kind priority: sealed authority/reach capabilities first, every other kind next, plain leaked IDs strictly last. */
const PLANNER_KIND_RANK: Readonly<Record<string, number>> = {
  signing_material: 0, identity_session: 1, scoped_token: 2, signed_artifact_or_url: 3, internal_reach_handle: 4,
  state_handle: 5, write_sink_handle: 6, parser_or_cache_primitive: 7, policy_asymmetry: 8, opaque_object_ref: 99,
}
const DECLARED_OPERATION_CAP = 48
const SAMPLE_TEMPLATE_CAP = 3
const FACT_SUMMARY_MAX = 120
/** Multi-hop audit facts keep their `Hop 1 -> Hop 2 -> ...` skeleton within this bound. */
const FACT_MULTIHOP_SUMMARY_MAX = 240
const OPEN_CHAIN_CAP = 4
const OPEN_CHAIN_SUSPECT_SAMPLE_LIMIT = 500
const MAX_PARSED_HOPS = 12
const HOP_MARKER_RE = /\bhop\s*(\d{1,2})\b/gi
const HOP_ROUTE_RE = /(?:^|[\s(,])(?:(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?(\/[A-Za-z0-9_\-.~:{}[\]/]*)/i
const DEFAULT_BYTE_BUDGET = 4096
/**
 * Grey-/black-box planner budget: with no mounted source there are no code routes, so endpoint
 * groups (and their sample templates) are the planner's only map of the API surface.
 */
export const GREY_BOX_WORLD_GRAPH_BYTE_BUDGET = 12_288
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const LEAD_SUBKINDS: ReadonlySet<string> = new Set(['det_lead', 'code_audit_suspect', 'chain_hypothesis', 'lead', 'invariant_hypothesis'])

export type WorldGraphStatusClass = '2xx' | '401' | '403' | 'other'
export type WorldGraphAuthCounts = Record<WorldGraphStatusClass, number>
/** Per-principal status counts keyed by `personaHandle ?? 'anon'`. */
export type WorldGraphAuthMatrix = Record<string, WorldGraphAuthCounts>

export interface WorldGraphEndpointGroup {
  origin: string; prefix: string; methods: string[]; sampleTemplates: string[]; endpointCount: number
  authMatrix: WorldGraphAuthMatrix; authAsymmetric: boolean; mutating: boolean; confirmed: boolean; priority: number
}

export interface WorldGraphCausalEdge {
  id: string; source: 'api_dependency' | 'capability_ledger'; fromOrigin: string; from: string; toOrigin: string; to: string
  /** Capability-ledger edges: the endpoint the verified hop landed on (where a chain may stall). */
  endpoint?: string
  resourceKey?: string; crossOrigin: boolean; hostVerified: boolean
}

/** Bounded open chain hypothesis: declared hops exceed max host-verified hop depth. */
export interface WorldGraphOpenChain {
  /** Audit suspect fact id (cite it in `dependsOnFactIds` when proposing the next hop). */
  id: string; origin: string; declaredHops: number; maxVerifiedHop: number
  stalledEndpoint?: string; nextHop?: string; attempts: number
}

export interface WorldGraphFact { id: string; origin: string; kind: string; summary: string; route?: string; field?: string; header?: string; lead: boolean; confirmed: boolean }
export interface WorldGraphCodeRoute { method: string; path: string; file: string; guards: string[]; sinks: string[] }
/** Non-secret derived capability node projected from the run's CapabilityLedger. */
export interface WorldGraphCapability {
  capId: string; kind: string; surface: string; serviceOrigin: string; tenantScope: string; endpoint?: string
  producerRoute?: string; field?: string; header?: string
}
/** Compact producer-observed custom header surfaced verbatim for planner chain briefs. */
export interface WorldGraphObservedHeader { origin: string; route: string; header: string }

export interface WorldGraphTruncation {
  omittedGroups: number; omittedEdges: number; omittedFacts: number; omittedCodeRoutes: number; omittedOpenChains: number
  omittedCapabilities?: number; omittedDeclaredOperations?: number; omittedBoundRoutes?: number
  byteBudget: number; serializedBytes?: number
}

export interface WorldGraphSnapshot {
  version: 1; runId: string; principals: string[]
  groups: WorldGraphEndpointGroup[]; edges: WorldGraphCausalEdge[]; facts: WorldGraphFact[]; codeRoutes: WorldGraphCodeRoute[]
  openChains: WorldGraphOpenChain[]
  capabilities?: WorldGraphCapability[]
  observedHeaders?: WorldGraphObservedHeader[]
  declaredOperations?: WorldGraphDeclaredOperation[]
  /** Multi-origin only: `METHOD https://host:port/path [auth=<scheme>]` lines binding each route to its full origin + auth scheme. */
  boundRoutes?: string[]
  behavioralDossier?: GreyBoxBehavioralDossierSummary
  stats: { endpoints: number; exchangesSampled: number; apiDependencies: number; ledgerEdges: number; factsSeen: number; degraded?: string[] }
  truncation: WorldGraphTruncation
}

export interface WorldGraphEndpointInput { origin: string; method: string; pathTemplate: string; authRequirement?: string | null }
export interface WorldGraphExchangeInput { origin: string; method: string; pathAndQuery: string; personaHandle: string | null; status: number }
export interface WorldGraphApiDependencyInput {
  id: string; resourceKey: string; testedBola?: boolean
  producerOrigin: string; producerMethod: string; producerPath: string
  consumerOrigin: string; consumerMethod: string; consumerPath: string
}
export interface WorldGraphLedgerEdgeInput { edgeId: string; fromOrigin: string; from: string; toOrigin: string; to: string; endpoint?: string }
export interface WorldGraphFactInput { id: string; origin: string; kind: string; summary: string; data?: Record<string, unknown> | null }
export interface OpenChainStepInput { status: string; dependsOnFactIds: readonly string[] }
export interface WorldGraphConfirmedRef { origin?: string | null; method?: string | null; path: string }
/** Structural subset of the coordinator program graph (in-memory only; never walks the filesystem). */
export interface WorldGraphProgramGraphInput {
  routes: ReadonlyArray<{ id: string; method: string; path: string; file: string; guards?: readonly string[] }>
  nodes: ReadonlyArray<{ id: string; kind: string; symbol?: string; sinkKind?: string }>
  edges: ReadonlyArray<{ fromId: string; toId: string }>
}

export interface CollectWorldGraphOptions {
  approvedOrigins?: readonly string[]; confirmedRefs?: readonly WorldGraphConfirmedRef[]
  programGraph?: WorldGraphProgramGraphInput | null; byteBudget?: number
  specs?: readonly WorldGraphSpecInput[]
  onWarning?: (stage: string, error: unknown) => void
}

export interface BuildWorldGraphInput extends Omit<CollectWorldGraphOptions, 'onWarning'> {
  runId: string; endpoints: readonly WorldGraphEndpointInput[]; exchanges: readonly WorldGraphExchangeInput[]
  apiDependencies?: readonly WorldGraphApiDependencyInput[]; ledgerEdges?: readonly WorldGraphLedgerEdgeInput[]
  capabilities?: readonly WorldGraphCapability[]
  declaredOperations?: readonly WorldGraphDeclaredOperation[]
  behavioralDossier?: GreyBoxBehavioralDossier | null
  endpointParams?: readonly WorldGraphEndpointParamSeed[]
  facts?: readonly WorldGraphFactInput[]; degraded?: readonly string[]
  /** Audit/chain suspects for open-chain derivation (defaults to `code_audit_suspect` & `chain_hypothesis` entries in `facts`). */
  chainSuspects?: readonly WorldGraphFactInput[]
  /** Chain steps used to count attempts per open chain hypothesis. */
  chainSteps?: readonly OpenChainStepInput[]
}

const API_VERSION_SEG_RE = /^v\d+$/i
const API_NAMESPACE_SEGS: ReadonlySet<string> = new Set(['api', 'rest'])

/**
 * Group key prefix by REST resource (never a path parameter): `/{api|rest}/v<N>/<res>`,
 * `/{api|rest}/<res>`, top-level versioned `/v<N>/<res>`, else `/<seg>`. Version/namespace
 * segments alone never form a group, so a `/v1/*` API keeps one group per resource.
 */
export function groupPrefix(template: string): string {
  const segs = template.split('/').filter(Boolean)
  const isParam = (seg: string | undefined) => !seg || seg.startsWith(':') || seg.startsWith('{')
  const ns = segs[0]?.toLowerCase() ?? ''
  if (API_NAMESPACE_SEGS.has(ns) && API_VERSION_SEG_RE.test(segs[1] ?? '') && !isParam(segs[2])) return `/${segs[0]}/${segs[1]}/${segs[2]}`
  if (API_NAMESPACE_SEGS.has(ns) && !isParam(segs[1])) return `/${segs[0]}/${segs[1]}`
  if (API_VERSION_SEG_RE.test(segs[0] ?? '') && !isParam(segs[1])) return `/${segs[0]}/${segs[1]}`
  return isParam(segs[0]) ? '/' : `/${segs[0]}`
}

/** Serializer byte budget for the single-turn planner: 4 KB white-box, 12 KB grey-/black-box. */
export function worldGraphByteBudget(sourceMounted: boolean): number {
  return sourceMounted ? DEFAULT_BYTE_BUDGET : GREY_BOX_WORLD_GRAPH_BYTE_BUDGET
}

function statusClass(status: number): WorldGraphStatusClass {
  if (status >= 200 && status < 300) return '2xx'
  if (status === 401) return '401'
  if (status === 403) return '403'
  return 'other'
}

function isAuthAsymmetric(matrix: WorldGraphAuthMatrix): boolean {
  const principals = Object.keys(matrix)
  if (principals.length < 2) return false
  const allowed = principals.filter(p => matrix[p]!['2xx'] > 0)
  const denied = principals.filter(p => matrix[p]!['401'] + matrix[p]!['403'] > 0)
  if (allowed.some(a => denied.some(d => d !== a))) return true
  const dominant = new Set(principals.map(p => {
    const counts = matrix[p]!
    return (Object.keys(counts) as WorldGraphStatusClass[]).reduce((best, k) => (counts[k] > counts[best] ? k : best), '2xx')
  }))
  return dominant.size > 1
}

function isConfirmedTemplate(origin: string, template: string, refs: readonly WorldGraphConfirmedRef[]): boolean {
  return refs.some(ref => (!ref.origin || ref.origin === origin) && normalizeRouteTemplate(ref.path) === template)
}

function cleanText(text: string, max: number): string {
  const flat = text.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, Math.max(0, max - 1)).trimEnd()}…`
}

export interface DeclaredChainHop { hop: number; method?: string; endpoint?: string; label: string }

/**
 * Parse the audit's generic `Hop 1 (METHOD /path, file:line, sink) -> Hop 2 (...)` / `Hop N`
 * trajectory format into ordered hops (first occurrence of each hop number wins).
 */
export function parseDeclaredChainHops(text: string): DeclaredChainHop[] {
  const flat = text.replace(/[\u0000-\u001f\u007f]+/g, ' ')
  const markers = [...flat.matchAll(HOP_MARKER_RE)]
  const hops = new Map<number, DeclaredChainHop>()
  markers.forEach((marker, i) => {
    const hop = Number(marker[1])
    if (!Number.isInteger(hop) || hop < 1 || hop > MAX_PARSED_HOPS || hops.has(hop)) return
    const segment = flat.slice((marker.index ?? 0) + marker[0].length, markers[i + 1]?.index ?? flat.length)
      .replace(/^[\s:(]+/, '').replace(/[\s)>,;→-]+$/, '')
    const route = HOP_ROUTE_RE.exec(segment)
    const endpoint = route?.[2] && route[2].length > 1 ? normalizeRouteTemplate(route[2]) : undefined
    hops.set(hop, {
      hop, ...(route?.[1] ? { method: route[1].toUpperCase() } : {}), ...(endpoint ? { endpoint } : {}), label: cleanText(segment, 64),
    })
  })
  return [...hops.values()].sort((a, b) => a.hop - b.hop)
}

const hopRoute = (hop: DeclaredChainHop): string => [hop.method, hop.endpoint].filter(Boolean).join(' ')

/** Bounded multi-hop summary that keeps every hop's route (Hop 3+ never sliced away); null if < 2 hops. */
function compactMultiHopSummary(lead: string, hopSource: string, max: number): string | null {
  const hops = parseDeclaredChainHops(hopSource)
  if (hops.length < 2) return null
  const skeleton = hops.map(h => `Hop ${h.hop} ${hopRoute(h) || cleanText(h.label, 24)}`.trim()).join(' -> ')
  const leadText = cleanText(lead.split(/\bhop\s*\d/i)[0] ?? '', Math.max(0, max - skeleton.length - 3))
  return cleanText(leadText.length >= 16 ? `${leadText} | ${skeleton}` : skeleton, max)
}

function factHopSource(fact: Pick<WorldGraphFactInput, 'summary' | 'data'>): string {
  const hypothesis = typeof fact.data?.hypothesis === 'string' ? fact.data.hypothesis : ''
  return `${fact.summary} ${hypothesis}`
}

function factSummary(fact: WorldGraphFactInput): string {
  return compactMultiHopSummary(fact.summary, factHopSource(fact), FACT_MULTIHOP_SUMMARY_MAX) ?? cleanText(fact.summary, FACT_SUMMARY_MAX)
}

export interface OpenChainHypothesis extends WorldGraphOpenChain { converted: boolean; active: boolean; exhausted: boolean }

const isAuditSuspect = (fact: WorldGraphFactInput) =>
  fact.kind === 'code_audit_suspect'
  || fact.data?.subkind === 'code_audit_suspect'
  || fact.kind === 'chain_hypothesis'
  || fact.data?.subkind === 'chain_hypothesis'

/**
 * Derive open chain hypotheses: audit suspects whose declared hop count exceeds the max hop whose
 * endpoint matches a host-verified CapabilityLedger hop. A converted hypothesis is exhausted once
 * `attemptLimit` dependent steps reached a terminal state with none still in flight.
 */
export function deriveOpenChainHypotheses(input: {
  suspects: readonly WorldGraphFactInput[]; verifiedEndpoints: Iterable<string>
  steps?: readonly OpenChainStepInput[]; attemptLimit?: number
}): OpenChainHypothesis[] {
  const verified = new Set([...input.verifiedEndpoints].map(e => normalizeRouteTemplate(e)))
  const limit = Math.max(1, Math.floor(input.attemptLimit ?? DEAD_END_STRIKE_LIMIT))
  const out: OpenChainHypothesis[] = []
  const seen = new Set<string>()
  for (const fact of input.suspects) {
    if (seen.has(fact.id)) continue
    seen.add(fact.id)
    const hops = parseDeclaredChainHops(factHopSource(fact))
    const declaredHops = hops.reduce((max, h) => Math.max(max, h.hop), 0)
    const maxVerifiedHop = hops.reduce((max, h) => (h.endpoint && verified.has(h.endpoint) ? Math.max(max, h.hop) : max), 0)
    if (declaredHops < 1 || maxVerifiedHop >= declaredHops) continue
    const deps = (input.steps ?? []).filter(step => step.dependsOnFactIds.includes(fact.id))
    const attempts = deps.filter(step => isTerminalStepStatus(step.status)).length
    const active = deps.some(step => !isTerminalStepStatus(step.status))
    const stalled = hops.find(h => h.hop > maxVerifiedHop)
    const stalledEndpoint = stalled ? hopRoute(stalled) : ''
    out.push({
      id: fact.id, origin: fact.origin, declaredHops, maxVerifiedHop,
      ...(stalledEndpoint ? { stalledEndpoint: cleanText(stalledEndpoint, 72) } : {}),
      ...(stalled?.label ? { nextHop: cleanText(stalled.label, 64) } : {}),
      attempts, converted: deps.length > 0, active, exhausted: !active && attempts >= limit,
    })
  }
  return out.sort((a, b) => Number(a.exhausted) - Number(b.exhausted) || b.maxVerifiedHop - a.maxVerifiedHop ||
    b.declaredHops - a.declaredHops || a.id.localeCompare(b.id))
}

interface GroupAccumulator {
  origin: string; prefix: string; methods: Set<string>; templates: string[]; probed: Set<string>; endpointCount: number; matrix: WorldGraphAuthMatrix
}

function buildGroups(input: BuildWorldGraphInput, inScope: (origin: string) => boolean): WorldGraphEndpointGroup[] {
  const acc = new Map<string, GroupAccumulator>()
  const touch = (origin: string, template: string, method: string): GroupAccumulator => {
    const prefix = groupPrefix(template)
    const key = `${origin} ${prefix}`
    let group = acc.get(key)
    if (!group) acc.set(key, group = { origin, prefix, methods: new Set(), templates: [], probed: new Set(), endpointCount: 0, matrix: {} })
    group.methods.add(method.toUpperCase())
    if (!group.templates.includes(template)) group.templates.push(template)
    return group
  }
  for (const ep of input.endpoints) {
    if (!inScope(ep.origin)) continue
    touch(ep.origin, normalizeRouteTemplate(ep.pathTemplate), ep.method).endpointCount += 1
  }
  for (const ex of input.exchanges) {
    if (!inScope(ex.origin)) continue
    const template = normalizeRouteTemplate(ex.pathAndQuery)
    const group = touch(ex.origin, template, ex.method)
    group.probed.add(template)
    const principal = ex.personaHandle?.trim() || 'anon'
    const cell = group.matrix[principal] ??= { '2xx': 0, '401': 0, '403': 0, other: 0 }
    cell[statusClass(ex.status)] += 1
  }
  const refs = input.confirmedRefs ?? []
  return [...acc.values()].map(group => {
    const methods = [...group.methods].sort()
    const mutating = methods.some(m => MUTATING_METHODS.has(m))
    const authAsymmetric = isAuthAsymmetric(group.matrix)
    const confirmed = group.templates.length > 0 && group.templates.every(t => isConfirmedTemplate(group.origin, t, refs))
    // Confirmed groups keep only a residual asymmetry weight so unconfirmed surfaces always lead.
    const priority = (authAsymmetric ? (confirmed ? 10 : 40) : 0) + (confirmed ? 0 : 25) + (mutating ? 20 : 0) +
      Math.min(10, group.endpointCount) + Math.min(5, Object.keys(group.matrix).length)
    // Unconfirmed first, then not-yet-probed (no runtime exchange) templates, so samples point at fresh surface.
    const sampleTemplates = [...group.templates]
      .sort((a, b) => Number(isConfirmedTemplate(group.origin, a, refs)) - Number(isConfirmedTemplate(group.origin, b, refs)) ||
        Number(group.probed.has(a)) - Number(group.probed.has(b)) || a.localeCompare(b))
      .slice(0, SAMPLE_TEMPLATE_CAP)
    return {
      origin: group.origin, prefix: group.prefix, methods, sampleTemplates, endpointCount: group.endpointCount,
      authMatrix: group.matrix, authAsymmetric, mutating, confirmed, priority,
    }
  }).sort((a, b) => b.priority - a.priority || a.origin.localeCompare(b.origin) || a.prefix.localeCompare(b.prefix))
}

function buildEdges(input: BuildWorldGraphInput, inScope: (origin: string) => boolean): WorldGraphCausalEdge[] {
  const seen = new Set<string>()
  const edges: Array<WorldGraphCausalEdge & { tested: boolean }> = []
  const push = (edge: WorldGraphCausalEdge & { tested: boolean }) => {
    if (!inScope(edge.fromOrigin) && !inScope(edge.toOrigin)) return
    const key = `${edge.fromOrigin}|${edge.from}|${edge.toOrigin}|${edge.to}|${edge.resourceKey ?? ''}`
    if (seen.has(key)) return
    seen.add(key)
    edges.push(edge)
  }
  for (const dep of input.apiDependencies ?? []) {
    push({
      id: dep.id, source: 'api_dependency', fromOrigin: dep.producerOrigin,
      from: `${dep.producerMethod.toUpperCase()} ${normalizeRouteTemplate(dep.producerPath)}`,
      toOrigin: dep.consumerOrigin, to: `${dep.consumerMethod.toUpperCase()} ${normalizeRouteTemplate(dep.consumerPath)}`,
      resourceKey: cleanText(dep.resourceKey, 48), crossOrigin: dep.producerOrigin !== dep.consumerOrigin,
      hostVerified: false, tested: dep.testedBola === true,
    })
  }
  for (const edge of input.ledgerEdges ?? []) {
    push({
      id: edge.edgeId, source: 'capability_ledger', fromOrigin: edge.fromOrigin, from: cleanText(edge.from, 64),
      toOrigin: edge.toOrigin, to: cleanText(edge.to, 64),
      ...(edge.endpoint ? { endpoint: cleanText(normalizeRouteTemplate(edge.endpoint), 72) } : {}),
      crossOrigin: edge.fromOrigin !== edge.toOrigin, hostVerified: true, tested: false,
    })
  }
  return edges
    .sort((a, b) => Number(b.crossOrigin) - Number(a.crossOrigin) || Number(b.hostVerified) - Number(a.hostVerified) ||
      Number(a.tested) - Number(b.tested) || a.id.localeCompare(b.id))
    .map(({ tested: _tested, ...edge }) => edge)
}

function factRoute(data: Record<string, unknown> | null | undefined): string | undefined {
  for (const key of ['route', 'path', 'endpoint', 'pathTemplate']) {
    const value = data?.[key]
    if (typeof value === 'string' && value.trim().startsWith('/')) return normalizeRouteTemplate(value)
  }
  return undefined
}

const SAFE_ARTIFACT_IDENT_RE = /^[a-zA-Z0-9_.\-$]{1,64}$/
const GENERIC_ARTIFACT_FIELD_RE = /^(?:body|headers?)$/i
const OBSERVED_HEADER_CAP = 8

function sanitizeArtifactIdent(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const trimmed = raw.trim()
  return SAFE_ARTIFACT_IDENT_RE.test(trimmed) ? trimmed : undefined
}

function extractFieldAndHeaderBinding(meta: Record<string, unknown> | null | undefined): { field?: string; header?: string } {
  if (!meta) return {}
  let header = sanitizeArtifactIdent(meta.headerName ?? meta.header)?.toLowerCase()
  let field = sanitizeArtifactIdent(meta.fieldName)
  const rawField = typeof meta.field === 'string' ? meta.field.trim() : typeof meta.fieldPath === 'string' ? meta.fieldPath.trim() : ''
  if (rawField && !GENERIC_ARTIFACT_FIELD_RE.test(rawField)) {
    const hdrMatch = /^headers?\.(.+)$/i.exec(rawField)
    if (hdrMatch && !header) {
      header = sanitizeArtifactIdent(hdrMatch[1])?.toLowerCase()
    } else if (!hdrMatch && !field) {
      const stripped = rawField.replace(/^body\./i, '')
      const segs = stripped.split('.').filter(Boolean)
      if (segs.length > 0 && segs.every(s => SAFE_ARTIFACT_IDENT_RE.test(s))) {
        field = stripped.length <= 64 ? stripped : segs[segs.length - 1]
      }
    }
  }
  return { ...(field ? { field } : {}), ...(header ? { header } : {}) }
}

function buildObservedHeaders(
  dossier: GreyBoxBehavioralDossier | undefined,
  facts: readonly WorldGraphFactInput[] | undefined,
  inScope: (origin: string) => boolean,
): WorldGraphObservedHeader[] {
  const seen = new Set<string>()
  const out: WorldGraphObservedHeader[] = []
  const push = (origin: string, route: string, rawHeader: string) => {
    if (!inScope(origin) || out.length >= OBSERVED_HEADER_CAP) return
    const header = sanitizeArtifactIdent(rawHeader)?.toLowerCase()
    if (!header || !header.startsWith('x-')) return
    const cleanRoute = cleanText(route, 80)
    const key = `${origin}|${cleanRoute}|${header}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ origin, route: cleanRoute, header })
  }
  for (const r of dossier?.routes ?? []) {
    const route = `${r.method.toUpperCase()} ${r.path}`
    for (const h of Object.keys(r.headers ?? {})) push(r.origin, route, h)
  }
  for (const f of facts ?? []) {
    if (!f.data) continue
    const route = factRoute(f.data) ?? (typeof f.data.route === 'string' ? f.data.route : '')
    const method = typeof f.data.method === 'string' ? `${f.data.method.toUpperCase()} ` : ''
    const binding = extractFieldAndHeaderBinding(f.data)
    if (binding.header && route) push(f.origin, `${method}${route}`, binding.header)
    if (f.data.headers && typeof f.data.headers === 'object' && !Array.isArray(f.data.headers) && route) {
      for (const h of Object.keys(f.data.headers as Record<string, unknown>)) push(f.origin, `${method}${route}`, h)
    }
  }
  return out
}

function buildFacts(input: BuildWorldGraphInput, inScope: (origin: string) => boolean): WorldGraphFact[] {
  const refs = input.confirmedRefs ?? []
  const ranked = (input.facts ?? []).filter(fact => inScope(fact.origin)).map(fact => {
    const subkind = typeof fact.data?.subkind === 'string' ? fact.data.subkind : typeof fact.data?.kind === 'string' ? fact.data.kind : ''
    const lead = LEAD_SUBKINDS.has(subkind) || fact.kind === 'policy_gap'
    const route = factRoute(fact.data)
    const binding = extractFieldAndHeaderBinding(fact.data)
    const confirmed = route ? isConfirmedTemplate(fact.origin, route, refs) : false
    const score = (lead ? 30 : 0) + (confirmed ? 0 : 20) + (['auth', 'object_ref', 'cors', 'policy_gap'].includes(fact.kind) ? 10 : 0)
    const out: WorldGraphFact = {
      id: fact.id, origin: fact.origin, kind: subkind || fact.kind, summary: factSummary(fact),
      ...(route ? { route } : {}), ...(binding.field ? { field: binding.field } : {}), ...(binding.header ? { header: binding.header } : {}),
      lead, confirmed,
    }
    return { out, score }
  })
  return ranked.sort((a, b) => b.score - a.score || a.out.id.localeCompare(b.out.id)).map(r => r.out)
}

function buildCodeRoutes(graph: WorldGraphProgramGraphInput | null | undefined): WorldGraphCodeRoute[] {
  if (!graph) return []
  const sinkNodes = new Map(graph.nodes.filter(n => n.kind === 'sink' || n.sinkKind).map(n => [n.id, n.sinkKind ?? n.symbol ?? n.kind]))
  const sinksByRoute = new Map<string, string[]>()
  for (const edge of graph.edges) {
    const sink = sinkNodes.get(edge.toId)
    if (sink) sinksByRoute.set(edge.fromId, [...new Set([...(sinksByRoute.get(edge.fromId) ?? []), sink])])
  }
  return graph.routes.map(route => {
    const sinks = (sinksByRoute.get(route.id) ?? []).slice(0, 4).map(s => cleanText(s, 32))
    const guards = (route.guards ?? []).filter(g => g.trim()).slice(0, 3).map(g => cleanText(g, 40))
    const method = route.method.toUpperCase()
    const score = (sinks.length && !guards.length ? 30 : sinks.length ? 20 : 0) + (MUTATING_METHODS.has(method) ? 10 : 0)
    return { out: { method, path: normalizeRouteTemplate(route.path), file: cleanText(route.file, 80), guards, sinks }, score }
  }).sort((a, b) => b.score - a.score || a.out.path.localeCompare(b.out.path) || a.out.method.localeCompare(b.out.method))
    .map(r => r.out)
}

/**
 * Pure planner ranking: every non-opaque capability kind strictly before `opaque_object_ref` (ties keep input
 * order), opaque refs capped at `opaqueCap`, then `limit`. Shared by the ledger projection and the planner turn.
 */
export function rankCapabilitiesForPlanner<T extends { kind: string }>(items: readonly T[], options: { limit?: number; opaqueCap?: number } = {}): T[] {
  const opaqueCap = Math.max(0, Math.floor(options.opaqueCap ?? PLANNER_OPAQUE_CAP))
  let opaque = 0
  return items
    .map((item, idx) => ({ item, idx, rank: PLANNER_KIND_RANK[item.kind] ?? 50 }))
    .sort((a, b) => (a.rank - b.rank) || (a.idx - b.idx))
    .filter(entry => entry.item.kind !== 'opaque_object_ref' || (opaque += 1) <= opaqueCap)
    .slice(0, Math.max(0, Math.floor(options.limit ?? Number.MAX_SAFE_INTEGER)))
    .map(entry => entry.item)
}

function buildCapabilities(input: BuildWorldGraphInput, inScope: (origin: string) => boolean): WorldGraphCapability[] {
  const seen = new Set<string>()
  const out: WorldGraphCapability[] = []
  for (const cap of input.capabilities ?? []) {
    if (!cap.capId || seen.has(cap.capId) || (cap.serviceOrigin && !inScope(cap.serviceOrigin))) continue
    seen.add(cap.capId)
    const isNonOpaque = cap.kind !== 'opaque_object_ref'
    const binding = isNonOpaque ? extractFieldAndHeaderBinding({ field: cap.field, header: cap.header }) : {}
    const producerRoute = isNonOpaque && cap.producerRoute ? cleanText(cap.producerRoute, 80) : undefined
    out.push({
      capId: cleanText(cap.capId, 64),
      kind: cleanText(cap.kind, 32),
      surface: cleanText(cap.surface, 32),
      serviceOrigin: cap.serviceOrigin,
      tenantScope: cleanText(cap.tenantScope, 40),
      ...(cap.endpoint ? { endpoint: cleanText(normalizeRouteTemplate(cap.endpoint), 72) } : {}),
      ...(producerRoute ? { producerRoute } : {}),
      ...(binding.field ? { field: binding.field } : {}),
      ...(binding.header ? { header: binding.header } : {}),
    })
  }
  return out
}

/** Pure, deterministic snapshot builder over already-collected facts (no I/O, no LLM). */
export function buildWorldGraphSnapshot(input: BuildWorldGraphInput): WorldGraphSnapshot {
  const approved = new Set(input.approvedOrigins ?? [])
  const inScope = (origin: string) => approved.size === 0 || approved.has(origin)
  const groups = buildGroups(input, inScope)
  const edges = buildEdges(input, inScope)
  const facts = buildFacts(input, inScope)
  const codeRoutes = buildCodeRoutes(input.programGraph)
  const capabilities = buildCapabilities(input, inScope)
  const declaredOperations = input.programGraph
    ? []
    : (input.declaredOperations
        ? [...input.declaredOperations].filter(op => inScope(op.origin))
        : extractDeclaredOperations({
            specs: input.specs,
            endpoints: input.endpoints,
            endpointParams: input.endpointParams,
            approvedOrigins: input.approvedOrigins,
            maxOperations: DECLARED_OPERATION_CAP + 32,
          }))
  const principals = [...new Set(groups.flatMap(g => Object.keys(g.authMatrix)))].sort()
  const openChains = deriveOpenChainHypotheses({
    suspects: (input.chainSuspects ?? (input.facts ?? []).filter(isAuditSuspect)).filter(f => inScope(f.origin)),
    verifiedEndpoints: (input.ledgerEdges ?? []).flatMap(e => (e.endpoint ? [e.endpoint] : [])),
    steps: input.chainSteps,
  }).filter(c => !c.exhausted).map(({ converted: _c, active: _a, exhausted: _e, ...chain }) => chain)
  const rawDossier = !input.programGraph
    ? (input.behavioralDossier ?? (input.facts ?? []).find(f => f.data?.subkind === 'greybox_behavioral_dossier' && f.data?.dossier && typeof f.data.dossier === 'object')?.data?.dossier as GreyBoxBehavioralDossier | undefined)
    : undefined
  const behavioralDossier = rawDossier ? summarizeBehavioralDossierForWorldGraph(rawDossier) : undefined
  const observedHeaders = buildObservedHeaders(rawDossier, input.facts, inScope)
  const bound = buildWorldGraphBoundRoutes({ groups, declaredOperations })
  return {
    version: 1, runId: input.runId, principals, groups: groups.slice(0, GROUP_CAP), edges: edges.slice(0, EDGE_CAP),
    facts: facts.slice(0, FACT_CAP), codeRoutes: codeRoutes.slice(0, CODE_ROUTE_CAP), openChains: openChains.slice(0, OPEN_CHAIN_CAP),
    ...(capabilities.length ? { capabilities: capabilities.slice(0, CAPABILITY_CAP) } : {}),
    ...(observedHeaders.length ? { observedHeaders } : {}),
    ...(declaredOperations.length ? { declaredOperations: declaredOperations.slice(0, DECLARED_OPERATION_CAP) } : {}),
    ...(bound.boundRoutes.length ? { boundRoutes: bound.boundRoutes } : {}),
    ...(behavioralDossier ? { behavioralDossier } : {}),
    stats: {
      endpoints: input.endpoints.length, exchangesSampled: input.exchanges.length,
      apiDependencies: input.apiDependencies?.length ?? 0, ledgerEdges: input.ledgerEdges?.length ?? 0,
      factsSeen: input.facts?.length ?? 0, ...(input.degraded?.length ? { degraded: [...input.degraded] } : {}),
    },
    truncation: {
      omittedGroups: Math.max(0, groups.length - GROUP_CAP),
      omittedEdges: Math.max(0, edges.length - EDGE_CAP),
      omittedFacts: Math.max(0, facts.length - FACT_CAP),
      omittedCodeRoutes: Math.max(0, codeRoutes.length - CODE_ROUTE_CAP),
      omittedOpenChains: Math.max(0, openChains.length - OPEN_CHAIN_CAP),
      ...(capabilities.length ? { omittedCapabilities: Math.max(0, capabilities.length - CAPABILITY_CAP) } : {}),
      ...(declaredOperations.length ? { omittedDeclaredOperations: Math.max(0, declaredOperations.length - DECLARED_OPERATION_CAP) } : {}),
      ...(bound.boundRoutes.length ? { omittedBoundRoutes: bound.omitted } : {}),
      byteBudget: input.byteBudget ?? DEFAULT_BYTE_BUDGET,
    },
  }
}

function stringifyWithBytes(snap: WorldGraphSnapshot): { json: string; bytes: number } {
  let json = JSON.stringify(snap)
  for (let i = 0; i < 4; i += 1) {
    const bytes = Buffer.byteLength(json, 'utf8')
    if (snap.truncation.serializedBytes === bytes) return { json, bytes }
    snap.truncation.serializedBytes = bytes
    json = JSON.stringify(snap)
  }
  return { json, bytes: Buffer.byteLength(json, 'utf8') }
}

type PruneList = 'codeRoutes' | 'facts' | 'edges' | 'groups' | 'openChains' | 'capabilities' | 'declaredOperations' | 'boundRoutes'
const OMITTED_KEY: Record<PruneList, keyof Omit<WorldGraphTruncation, 'byteBudget' | 'serializedBytes'>> = {
  codeRoutes: 'omittedCodeRoutes',
  facts: 'omittedFacts',
  edges: 'omittedEdges',
  groups: 'omittedGroups',
  openChains: 'omittedOpenChains',
  capabilities: 'omittedCapabilities',
  declaredOperations: 'omittedDeclaredOperations',
  boundRoutes: 'omittedBoundRoutes',
}

/**
 * Deterministic UTF-8 byte-budget serializer. Ordered pruning ladder: trim declaredOperations →
 * trim sample templates one per group at a time, lowest-priority group first (stopping as soon as
 * the snapshot fits) → prune lowest-priority code routes / capabilities / facts / edges / groups
 * down to floors → tighten summaries → prune each list to zero → drop stats. `truncation.*` counts
 * stay exact on the serialized output.
 */
export function serializeWorldGraph(snapshot: WorldGraphSnapshot, maxBytes = DEFAULT_BYTE_BUDGET): string {
  const snap: WorldGraphSnapshot = structuredClone(snapshot)
  snap.truncation.byteBudget = maxBytes
  snap.openChains ??= []
  snap.truncation.omittedOpenChains ??= 0
  delete snap.truncation.serializedBytes
  let current = stringifyWithBytes(snap)
  const fits = () => (current = stringifyWithBytes(snap)).bytes <= maxBytes
  if (current.bytes <= maxBytes) return current.json
  const pruneTo = (list: PruneList, floor: number): boolean => {
    const arr = snap[list]
    if (!Array.isArray(arr)) return false
    const key = OMITTED_KEY[list]
    while (arr.length > floor) {
      arr.pop()
      snap.truncation[key] = (snap.truncation[key] ?? 0) + 1
      if (fits()) return true
    }
    return false
  }
  // Graduated sample trimming: high-priority groups keep their multi-template samples longest.
  const trimSamplesTo = (keep: number): boolean => {
    for (let i = snap.groups.length - 1; i >= 0; i -= 1) {
      const group = snap.groups[i]!
      if (group.sampleTemplates.length <= keep) continue
      group.sampleTemplates = group.sampleTemplates.slice(0, keep)
      if (fits()) return true
    }
    return false
  }
  const ladder: Array<() => boolean> = [
    () => pruneTo('boundRoutes', 16),
    () => pruneTo('declaredOperations', 24),
    () => pruneTo('declaredOperations', 12),
    () => pruneTo('declaredOperations', 0),
    () => pruneTo('boundRoutes', 0),
    () => { if (!snap.behavioralDossier) return false; delete snap.behavioralDossier; return fits() },
    ...Array.from({ length: Math.max(0, SAMPLE_TEMPLATE_CAP - 1) }, (_, i) => () => trimSamplesTo(SAMPLE_TEMPLATE_CAP - 1 - i)),
    () => pruneTo('codeRoutes', 4),
    () => pruneTo('capabilities', 6),
    () => pruneTo('facts', 6),
    () => pruneTo('edges', 6),
    () => pruneTo('groups', 8),
    () => pruneTo('openChains', 2),
    () => {
      for (const f of snap.facts) f.summary = compactMultiHopSummary('', f.summary, 96) ?? cleanText(f.summary, 48)
      return fits()
    },
    () => pruneTo('codeRoutes', 0),
    () => { if (!snap.observedHeaders) return false; delete snap.observedHeaders; return fits() },
    () => pruneTo('capabilities', 0),
    () => pruneTo('facts', 0),
    () => pruneTo('edges', 0),
    () => pruneTo('openChains', 0),
    () => pruneTo('groups', 0),
    () => { snap.principals = snap.principals.slice(0, 4); delete snap.stats.degraded; return fits() },
  ]
  for (const step of ladder) if (step()) return current.json
  const minimal = JSON.stringify({ version: 1, truncation: snap.truncation })
  return Buffer.byteLength(minimal, 'utf8') <= maxBytes ? minimal : maxBytes >= 2 ? '{}' : ''
}

function readStage<T>(stage: string, fallback: T, degraded: string[], opts: CollectWorldGraphOptions, read: () => T): T {
  try {
    return read()
  } catch (error) {
    degraded.push(stage)
    opts.onWarning?.(stage, error)
    return fallback
  }
}

/**
 * Collect a World Graph snapshot from the store via read-only SELECTs / read-only getters only.
 * Every projection is bounded (`broker_exchanges` / `api_dependencies` / facts `LIMIT 250`).
 */
export function collectWorldGraphFromStore(
  storage: Store,
  run: Pick<Run, 'id'> & { projectId?: string },
  opts: CollectWorldGraphOptions = {},
): WorldGraphSnapshot {
  const degraded: string[] = []
  const endpoints = readStage('endpoints', [] as WorldGraphEndpointInput[], degraded, opts, () =>
    storage.listEndpoints(run.id, { orderBy: 'risk', limit: ENDPOINT_SAMPLE_LIMIT }))
  const exchanges = readStage('broker_exchanges', [] as WorldGraphExchangeInput[], degraded, opts, () =>
    storage.client.prepare(
      `SELECT origin, method, path_and_query AS pathAndQuery, persona_handle AS personaHandle, status
         FROM broker_exchanges WHERE run_id = ? ORDER BY created_at DESC, id ASC LIMIT ${EXCHANGE_SAMPLE_LIMIT}`,
    ).all(run.id) as unknown as WorldGraphExchangeInput[])
  const apiDependencies = readStage('api_dependencies', [] as WorldGraphApiDependencyInput[], degraded, opts, () =>
    (storage.client.prepare(
      `SELECT d.id AS id, d.resource_key AS resourceKey, d.tested_bola AS testedBola,
              p.origin AS producerOrigin, p.method AS producerMethod, p.path_template AS producerPath,
              c.origin AS consumerOrigin, c.method AS consumerMethod, c.path_template AS consumerPath
         FROM api_dependencies d
         JOIN endpoints p ON p.id = d.producer_endpoint_id
         JOIN endpoints c ON c.id = d.consumer_endpoint_id
        WHERE d.run_id = ? ORDER BY d.created_at DESC, d.id ASC LIMIT ${API_DEPENDENCY_SAMPLE_LIMIT}`,
    ).all(run.id) as unknown as Array<WorldGraphApiDependencyInput & { testedBola: number | boolean }>)
      .map(dep => ({ ...dep, testedBola: Boolean(dep.testedBola) })))
  const { ledgerEdges, capabilities } = readStage(
    'capability_ledger',
    { ledgerEdges: [] as WorldGraphLedgerEdgeInput[], capabilities: [] as WorldGraphCapability[] },
    degraded,
    opts,
    () => {
      const ledger = storage.capabilityLedger(run.id)
      const edges = ledger.listCausalEdges().slice(-LEDGER_EDGE_SAMPLE_LIMIT).flatMap(edge => {
        const post = edge.postconditionCapId ? ledger.getCapability(edge.postconditionCapId) : null
        const fromOrigin = edge.actorContext.serviceOrigin ?? ''
        const toOrigin = post?.serviceOrigin ?? fromOrigin
        if (!fromOrigin || !toOrigin) return []
        const endpoint = ledgerEdgeEndpoint(edge.metadata, post?.metadata)
        return [{
          edgeId: edge.edgeId, fromOrigin, from: `${edge.actorContext.roleLabel ?? edge.actorContext.persona} ${edge.edgeBindingKind}`,
          toOrigin, to: post ? `${post.kind} ${post.surface}` : (edge.terminalImpact ?? 'terminal'), ...(endpoint ? { endpoint } : {}),
        }]
      })
      // One node per canonical (kind, artifact, tenant, actor, origin) tuple (latest wins), high-value kinds first.
      const nodes = ledger.listCapabilities().reverse()
      const canonical = new Map<string, (typeof nodes)[number]>()
      for (const node of nodes) {
        if (node.provenance === 'static_analysis' || node.provenance === 'attacker_seed') continue
        const key = [node.kind, node.artifactDigest, node.tenantScope, node.actorPersona, node.serviceOrigin].join('|')
        if (!canonical.has(key)) canonical.set(key, node)
      }
      const caps: WorldGraphCapability[] = rankCapabilitiesForPlanner([...canonical.values()], { limit: CAPABILITY_CAP * 2 })
        .map(node => {
          const endpoint = ledgerEdgeEndpoint(node.metadata)
          const isNonOpaque = node.kind !== 'opaque_object_ref'
          const binding = isNonOpaque ? extractFieldAndHeaderBinding(node.metadata) : {}
          const method = isNonOpaque && typeof node.metadata?.method === 'string' ? node.metadata.method.trim().toUpperCase() : ''
          const producerRoute = isNonOpaque && endpoint && method ? `${method} ${normalizeRouteTemplate(endpoint)}` : undefined
          return {
            capId: node.capId,
            kind: node.kind,
            surface: node.surface,
            serviceOrigin: node.serviceOrigin,
            tenantScope: node.tenantScope,
            ...(endpoint ? { endpoint } : {}),
            ...(producerRoute ? { producerRoute } : {}),
            ...(binding.field ? { field: binding.field } : {}),
            ...(binding.header ? { header: binding.header } : {}),
          }
        })
      return { ledgerEdges: edges, capabilities: caps }
    },
  )
  const facts = readStage('facts', [] as WorldGraphFactInput[], degraded, opts, () =>
    storage.listFacts(run.id, { includeTainted: false, limit: FACT_SAMPLE_LIMIT }))
  const chainSuspects = readStage('code_audit_suspects', [] as WorldGraphFactInput[], degraded, opts, () => [
    ...storage.listFacts(run.id, { includeTainted: false, kind: 'code_audit_suspect', limit: FACT_SAMPLE_LIMIT }),
    ...storage.listFacts(run.id, { includeTainted: false, kind: 'chain_hypothesis', limit: FACT_SAMPLE_LIMIT }),
  ])
  const chainSteps = readStage('chain_steps', [] as OpenChainStepInput[], degraded, opts, () => storage.listChainSteps(run.id))
  const specs = opts.programGraph
    ? undefined
    : opts.specs ?? (run.projectId
        ? readStage('specs', [] as WorldGraphSpecInput[], degraded, opts, () => storage.listProjectSpecsFull(run.projectId!))
        : undefined)
  return buildWorldGraphSnapshot({
    runId: run.id, approvedOrigins: opts.approvedOrigins, endpoints, exchanges, apiDependencies, ledgerEdges, capabilities, facts,
    specs, chainSuspects: [...chainSuspects, ...facts.filter(isAuditSuspect)], chainSteps,
    confirmedRefs: opts.confirmedRefs, programGraph: opts.programGraph, byteBudget: opts.byteBudget, degraded,
  })
}

/** Endpoint a host-verified ledger hop landed on (edge metadata first, then its postcondition capability). */
function ledgerEdgeEndpoint(...sources: Array<Record<string, unknown> | null | undefined>): string | undefined {
  for (const meta of sources) {
    for (const key of ['endpoint', 'targetRoute', 'route', 'path']) {
      const value = meta?.[key]
      if (typeof value === 'string' && value.trim().startsWith('/')) return value.trim()
    }
  }
  return undefined
}

/**
 * Store-backed open chain hypotheses for the stop guard: every untainted audit or LLM chain
 * hypothesis of the run (bounded page), matched against every host-verified CapabilityLedger hop.
 */
export function collectOpenChainHypotheses(storage: Store, run: Pick<Run, 'id' | 'goalRevision'>): OpenChainHypothesis[] {
  const suspects = [
    ...storage.listFacts(run.id, { includeTainted: false, kind: 'code_audit_suspect', limit: OPEN_CHAIN_SUSPECT_SAMPLE_LIMIT }),
    ...storage.listFacts(run.id, { includeTainted: false, kind: 'chain_hypothesis', limit: OPEN_CHAIN_SUSPECT_SAMPLE_LIMIT }),
  ]
  if (!suspects.length) return []
  const ledger = storage.capabilityLedger(run.id)
  const verifiedEndpoints = ledger.listCausalEdges().flatMap(edge => {
    const post = edge.postconditionCapId ? ledger.getCapability(edge.postconditionCapId) : null
    const endpoint = ledgerEdgeEndpoint(edge.metadata, post?.metadata)
    return endpoint ? [endpoint] : []
  })
  return deriveOpenChainHypotheses({ suspects, verifiedEndpoints, steps: storage.listChainSteps(run.id, run.goalRevision) })
}

// ---------------------------------------------------------------------------
// Recall Lever 1: Priority-Ordered Suspect Queue & Open-Chain Stop Hold
// ---------------------------------------------------------------------------

/** Wall-clock reserve below which open chain hypotheses no longer hold the run open. */
export const OPEN_CHAIN_WALL_RESERVE_MS = 60_000
/** Reserve share of `maxDurationMs` (the smaller of the two reserves applies). */
export const OPEN_CHAIN_WALL_RESERVE_SHARE = 0.1

export interface SuspectRankKey { priority: number; declaredHops: number; index: number }

/** Deterministic suspect order: priority desc, declared chain hops desc, then record order (`index`). */
export function rankSuspectsByPriority<T extends SuspectRankKey>(items: readonly T[]): T[] {
  return [...items].sort((a, b) => b.priority - a.priority || b.declaredHops - a.declaredHops || a.index - b.index)
}

export interface OpenChainHoldInput {
  /** Converted chain hypotheses whose declared hops exceed their max verified hop (not exhausted). */
  openChainCount: number
  /** Unconverted deferred/overflow audit suspects still awaiting dispatch. */
  deferredSuspectCount: number
  elapsedMs?: number; maxDurationMs?: number
  budgetUsdSpent?: number; budgetUsdLimit?: number
  requestsSpent?: number; requestBudget?: number
}

export type OpenChainHoldReason =
  | 'open_chain_hypotheses' | 'deferred_suspects' | 'no_open_work'
  | 'wall_reserve_exhausted' | 'budget_exhausted' | 'request_budget_exhausted'

export interface OpenChainHoldDecision { hold: boolean; reason: OpenChainHoldReason }

/**
 * Should open chain hypotheses / deferred suspects keep the high-priority queue "non-empty"?
 * Holds only while run budget, request budget, and a wall-clock reserve remain, so a run with
 * unresolvable hypotheses still terminates cleanly at its bounds (no infinite planner loop).
 */
export function evaluateOpenChainHold(input: OpenChainHoldInput): OpenChainHoldDecision {
  const openChains = Math.max(0, Math.floor(input.openChainCount || 0))
  const deferred = Math.max(0, Math.floor(input.deferredSuspectCount || 0))
  if (openChains + deferred === 0) return { hold: false, reason: 'no_open_work' }
  if ((input.budgetUsdLimit ?? 0) > 0 && (input.budgetUsdSpent ?? 0) >= input.budgetUsdLimit!) return { hold: false, reason: 'budget_exhausted' }
  if ((input.requestBudget ?? 0) > 0 && (input.requestsSpent ?? 0) >= input.requestBudget!) return { hold: false, reason: 'request_budget_exhausted' }
  const maxMs = input.maxDurationMs ?? 0
  if (maxMs > 0) {
    const reserve = Math.min(OPEN_CHAIN_WALL_RESERVE_MS, Math.floor(maxMs * OPEN_CHAIN_WALL_RESERVE_SHARE))
    if (maxMs - Math.max(0, input.elapsedMs ?? 0) <= reserve) return { hold: false, reason: 'wall_reserve_exhausted' }
  }
  return { hold: true, reason: deferred > 0 ? 'deferred_suspects' : 'open_chain_hypotheses' }
}
