/**
 * Declarative `DETECTORS` table (W2-B) — one `Detector` per differential probe class owned by the
 * static probe registry (`probes/registry.ts`), so detector coverage can never drift from the
 * probe families that actually execute.
 *
 * Each detector is data (`DETECTOR_SPECS`, exhaustive over `DifferentialProbeClass`) plus three
 * pure functions:
 *   - `hypotheses(view, surface)` -> testable claims over the merged discovery surface. Name shapes
 *     and program-graph sink reachability are prior-confidence *scores*; only HTTP method, param
 *     location and a structural route requirement gate eligibility.
 *   - `plan(h)` -> a benign control-vs-variant `DifferentialProbePlan` (path parameters stay as
 *     `{{id}}` placeholders the engine concretizes from harvested ids before execution).
 *   - `triage(h, obs)` -> a `LeadEvidence` only for a `signal` verdict; leads go to verification
 *     and are never findings on their own.
 * No I/O: execution stays with the engine/broker.
 */
import type { ProgramSinkKind, RouteSinkPath } from '../graph/program-graph.ts'
import type { DifferentialProbeClass, SurfaceParamLocation } from '../../probes/context.ts'
import { ownedProbeClasses, probeFamilyFor } from '../../probes/registry.ts'
import { defaultEnginePerProbeRequests, paramNameShape } from './deterministic-engine.ts'
import type { ParamValueShape } from './deterministic-engine.ts'
import type {
  Detector,
  DifferentialProbePlan,
  DiscoveredParamCandidate,
  EndpointObservation,
  EngineHypothesis,
  GraphView,
  LeadEvidence,
  Phase0TruncationRecord,
  ProbeObservation,
  SurfaceView,
} from '../spi.ts'

type NameShape = ParamValueShape | 'id'
type RouteRequirement = 'any' | 'object_id' | 'graphql' | 'webhook' | 'auth'

interface DetectorSpec {
  /** `param`: one hypothesis per surface parameter; `endpoint`: one per endpoint. */
  readonly target: 'param' | 'endpoint'
  /** Eligible HTTP methods (omitted = any). */
  readonly methods?: readonly string[]
  /** Eligible parameter locations (param target; omitted = any). */
  readonly locations?: readonly SurfaceParamLocation[]
  /** Structural route requirement (endpoint target; default `any`). */
  readonly route?: RouteRequirement
  /** Parameter name-shape families that raise prior confidence (scores, never gates). */
  readonly shapes?: readonly NameShape[]
  /** Program-graph sink kinds that raise prior confidence when the route reaches them. */
  readonly sinks?: readonly ProgramSinkKind[]
}

const STATE_CHANGING = ['POST', 'PUT', 'PATCH', 'DELETE'] as const
const BODY_METHODS = ['POST', 'PUT', 'PATCH'] as const

/** Exhaustive per-class applicability table (a new probe class fails typecheck until listed). */
const DETECTOR_SPECS: Readonly<Record<DifferentialProbeClass, DetectorSpec>> = {
  sqli_boolean: { target: 'param', shapes: ['text', 'id', 'number'], sinks: ['db_query'] },
  sqli_time_diff: { target: 'param', shapes: ['text', 'id', 'number'], sinks: ['db_query'] },
  nosqli_type: { target: 'param', locations: ['json', 'query', 'form'], shapes: ['text', 'id'], sinks: ['db_query'] },
  ssti_math: { target: 'param', shapes: ['text'], sinks: ['template'] },
  xss_context: { target: 'param', shapes: ['text', 'url'], sinks: ['template'] },
  command_injection: { target: 'param', shapes: ['text', 'path'], sinks: ['command'] },
  path_traversal_benign: { target: 'param', shapes: ['path'], sinks: ['file'] },
  ssrf_canary: { target: 'param', shapes: ['url'], sinks: ['outbound_fetch'] },
  open_redirect_differential: { target: 'param', methods: ['GET'], locations: ['query'], shapes: ['url'], sinks: ['redirect'] },
  xxe_canary: { target: 'endpoint', methods: BODY_METHODS },
  authz_matrix: { target: 'endpoint', route: 'object_id', sinks: ['db_query'] },
  workflow_invariant: { target: 'endpoint', methods: STATE_CHANGING, sinks: ['db_query'] },
  mass_assignment: { target: 'endpoint', methods: BODY_METHODS, sinks: ['db_query'] },
  csrf_state_change: { target: 'endpoint', methods: STATE_CHANGING },
  cache_poison_deception: { target: 'endpoint', methods: ['GET'] },
  auth_protocol_audit: { target: 'endpoint', route: 'auth' },
  webhook_signature_bypass: { target: 'endpoint', methods: ['POST'], route: 'webhook' },
  graphql_audit: { target: 'endpoint', route: 'graphql' },
}

const ROUTE_RE: Readonly<Record<Exclude<RouteRequirement, 'any' | 'object_id'>, RegExp>> = {
  graphql: /(?:^|\/)graphql(?:\/|$)/i,
  webhook: /(?:^|\/)(?:webhooks?|hooks?|callbacks?)(?:\/|$)/i,
  auth: /(?:^|\/)(?:oauth2?|openid|\.well-known|jwks(?:\.json)?|token|login|session|sso|auth)(?:\/|$)/i,
}

const PROBE_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
type ProbeMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

/** Ceiling on hypotheses kept per detector by `planDetectorHypotheses` (overflow is reported). */
const DETECTOR_HYPOTHESES_PER_CLASS = 64
const LEAD_SUMMARY_CHARS = 240

function clamp01(x: number): number {
  return Math.min(1, Math.max(0, x))
}

function routeMatches(requirement: RouteRequirement, endpoint: EndpointObservation, surface: SurfaceView): boolean {
  if (requirement === 'any') return true
  if (requirement === 'object_id') return /\/:[^/]+/.test(endpoint.routeTemplate)
  if (requirement === 'graphql' && surface.schemas.some(s => s.kind === 'graphql' && s.origin === endpoint.origin && s.path === endpoint.path)) return true
  return ROUTE_RE[requirement].test(endpoint.routeTemplate)
}

function sinkPathsFor(view: GraphView, method: string, routeTemplate: string, cache: Map<string, readonly RouteSinkPath[]>): readonly RouteSinkPath[] {
  const key = `${method} ${routeTemplate}`
  let paths = cache.get(key)
  if (!paths) {
    paths = view.routeSinks(key)
    cache.set(key, paths)
  }
  return paths
}

function anchorOf(spec: DetectorSpec, paths: readonly RouteSinkPath[]): { code?: EngineHypothesis['code']; sinkHit: boolean } {
  const hit = paths.find(p => spec.sinks?.includes(p.sinkKind))
  const chosen = hit ?? paths[0]
  return {
    ...(chosen ? { code: { file: chosen.sinkFile, line: chosen.sinkLine, sinkKind: chosen.sinkKind } } : {}),
    sinkHit: hit !== undefined,
  }
}

function hypothesisId(probeClass: DifferentialProbeClass, origin: string, method: string, routeTemplate: string, param?: DiscoveredParamCandidate): string {
  return `${probeClass}|${origin}|${method}|${routeTemplate}${param ? `|${param.location}:${param.name}` : ''}`
}

function paramHypotheses(probeClass: DifferentialProbeClass, spec: DetectorSpec, view: GraphView, surface: SurfaceView): EngineHypothesis[] {
  const out: EngineHypothesis[] = []
  const cache = new Map<string, readonly RouteSinkPath[]>()
  for (const param of surface.params) {
    if (spec.methods && !spec.methods.includes(param.method)) continue
    if (spec.locations && !spec.locations.includes(param.location)) continue
    const shape = paramNameShape(param.name)
    const shapeHit = spec.shapes?.includes(shape) === true
    const { code, sinkHit } = anchorOf(spec, sinkPathsFor(view, param.method, param.routeTemplate, cache))
    out.push({
      id: hypothesisId(probeClass, param.origin, param.method, param.routeTemplate, param),
      probeClass,
      origin: param.origin,
      method: param.method,
      routeTemplate: param.routeTemplate,
      param,
      confidence: clamp01(clamp01(param.confidence) * (0.5 + (shapeHit ? 0.25 : 0) + (sinkHit ? 0.25 : 0))),
      rationale: `${param.location} parameter (${shape}-shaped${sinkHit ? `, reaches ${code?.sinkKind ?? 'sink'} sink` : ''}) from ${param.source}`,
      ...(code ? { code } : {}),
    })
  }
  return out
}

function endpointHypotheses(probeClass: DifferentialProbeClass, spec: DetectorSpec, view: GraphView, surface: SurfaceView): EngineHypothesis[] {
  const out: EngineHypothesis[] = []
  const cache = new Map<string, readonly RouteSinkPath[]>()
  const seen = new Set<string>()
  for (const endpoint of surface.endpoints) {
    if (endpoint.soft404) continue
    if (spec.methods && !spec.methods.includes(endpoint.method)) continue
    if (!routeMatches(spec.route ?? 'any', endpoint, surface)) continue
    const id = hypothesisId(probeClass, endpoint.origin, endpoint.method, endpoint.routeTemplate)
    if (seen.has(id)) continue
    seen.add(id)
    const { code, sinkHit } = anchorOf(spec, sinkPathsFor(view, endpoint.method, endpoint.routeTemplate, cache))
    out.push({
      id,
      probeClass,
      origin: endpoint.origin,
      method: endpoint.method,
      routeTemplate: endpoint.routeTemplate,
      confidence: sinkHit ? 0.6 : 0.4,
      rationale: `${endpoint.method} endpoint from ${endpoint.source}${sinkHit ? ` reaching a ${code?.sinkKind ?? 'sink'} sink` : ''}`,
      ...(code ? { code } : {}),
    })
  }
  return out
}

function planFor(probeClass: DifferentialProbeClass, h: EngineHypothesis): DifferentialProbePlan {
  const method = PROBE_METHODS.has(h.method) ? h.method as ProbeMethod : undefined
  return {
    hypothesisId: h.id,
    probeClass,
    request: {
      probeClass,
      origin: h.origin,
      pathAndQuery: h.routeTemplate.replace(/\/:[^/]+/g, '/{{id}}'),
      ...(method ? { method } : {}),
      ...(h.param ? { param: h.param.name, paramLocation: h.param.location } : {}),
    },
    maxRequests: defaultEnginePerProbeRequests,
  }
}

function anomalyKinds(anomalies: ReadonlyArray<Readonly<Record<string, unknown>>>): string[] {
  const kinds = new Set<string>()
  for (const anomaly of anomalies) {
    const kind = anomaly.kind ?? anomaly.type
    if (typeof kind === 'string' && /^[a-z][a-z0-9_]{0,63}$/i.test(kind)) kinds.add(kind)
  }
  return [...kinds].sort()
}

function triageFor(detectorId: string, probeClass: DifferentialProbeClass, h: EngineHypothesis, obs: ProbeObservation): LeadEvidence | null {
  if (obs.hypothesisId !== h.id || obs.result.probeClass !== probeClass || obs.result.verdict !== 'signal') return null
  return {
    hypothesisId: h.id,
    detectorId,
    probeClass,
    origin: h.origin,
    method: h.method,
    routeTemplate: h.routeTemplate,
    ...(h.param ? { param: h.param.name } : {}),
    confidence: clamp01(h.confidence + (1 - h.confidence) / 2),
    summary: obs.result.summary.slice(0, LEAD_SUMMARY_CHARS),
    anomalyKinds: anomalyKinds(obs.result.anomalies),
    exchangeIds: [...obs.result.exchangeIds],
    ...(h.code ? { code: { file: h.code.file, line: h.code.line } } : {}),
  }
}

function createProbeDetector(probeClass: DifferentialProbeClass): Detector {
  const spec = DETECTOR_SPECS[probeClass]
  const id = `${probeFamilyFor(probeClass) ?? 'unowned'}:${probeClass}`
  return Object.freeze({
    id,
    probeClass,
    hypotheses: (view: GraphView, surface: SurfaceView) =>
      spec.target === 'param' ? paramHypotheses(probeClass, spec, view, surface) : endpointHypotheses(probeClass, spec, view, surface),
    plan: (h: EngineHypothesis) => planFor(probeClass, h),
    triage: (h: EngineHypothesis, obs: ProbeObservation) => triageFor(id, probeClass, h, obs),
  })
}

/** One detector per registry-owned probe class, in stable class order. */
export const DETECTORS: readonly Detector[] = Object.freeze(
  ownedProbeClasses().sort().map(createProbeDetector),
)

export interface DetectorHypothesisPlan {
  /** Kept hypotheses, highest prior confidence first within each detector. */
  readonly hypotheses: readonly EngineHypothesis[]
  readonly byProbeClass: Readonly<Partial<Record<DifferentialProbeClass, number>>>
  readonly truncations: readonly Phase0TruncationRecord[]
}

/** Run every detector's `hypotheses` over the merged surface (bounded per detector, overflow reported). */
export function planDetectorHypotheses(
  view: GraphView,
  surface: SurfaceView,
  detectors: readonly Detector[] = DETECTORS,
  maxPerDetector = DETECTOR_HYPOTHESES_PER_CLASS,
): DetectorHypothesisPlan {
  const hypotheses: EngineHypothesis[] = []
  const byProbeClass: Partial<Record<DifferentialProbeClass, number>> = {}
  const truncations: Phase0TruncationRecord[] = []
  const limit = Math.max(0, Math.floor(maxPerDetector))
  for (const detector of detectors) {
    const ranked = [...detector.hypotheses(view, surface)]
      .sort((a, b) => b.confidence - a.confidence || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    const kept = ranked.slice(0, limit)
    hypotheses.push(...kept)
    if (kept.length > 0) byProbeClass[detector.probeClass] = (byProbeClass[detector.probeClass] ?? 0) + kept.length
    if (ranked.length > limit) {
      truncations.push({ providerId: detector.id, budget: 'maxHypothesesPerDetector', limit, dropped: ranked.length - limit })
    }
  }
  return { hypotheses, byProbeClass, truncations }
}
