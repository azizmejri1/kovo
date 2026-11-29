/**
 * `program-graph` discovery provider (stage `static`, W2-B).
 *
 * Projects the static program graph already extracted for the run (`env.graph`) onto the
 * discovery surface: one `EndpointObservation` per declared route (with its `file:line` code
 * anchor) and one `DiscoveredParamCandidate` per declared path/query/body input. Zero network:
 * it never touches `env.http` or `env.browser`.
 *
 * Origin attribution is conservative: routes are attributed only when the target has exactly one
 * approved origin. Multi-origin targets keep routes unattributed (never misattributed to the
 * first origin) and report the dropped count as structured truncation telemetry.
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { ProgramRoute } from '../graph/program-graph.ts'
import type {
  DeepReadonly,
  DiscoveredParamCandidate,
  DiscoveryEnv,
  DiscoveryProvider,
  DiscoveryTarget,
  EndpointObservation,
  Phase0TruncationRecord,
  SurfaceDelta,
} from '../spi.ts'
import type { SurfaceParamLocation } from '../../probes/context.ts'
import { canonicalHttpOrigin } from './env.ts'

const PROGRAM_GRAPH_PROVIDER_ID = 'program-graph'

/** Ceiling on routes projected per run (bounded output; overflow is reported, never silent). */
const PROGRAM_GRAPH_ROUTE_CEILING = 5000

/** Prior confidence per extraction mode (AST declarations outrank regex fallbacks). */
const EXTRACTION_CONFIDENCE: Readonly<Record<ProgramRoute['extraction'], number>> = { ast: 0.65, regex: 0.5 }

const PARAM_NAME_RE = /^[A-Za-z_$][A-Za-z0-9_.$-]{0,63}$/
const ANY_METHOD = new Set(['ALL', 'ANY', 'USE', '*'])

function routeParams(origin: string, method: string, routeTemplate: string, route: DeepReadonly<ProgramRoute>, confidence: number): DiscoveredParamCandidate[] {
  const out: DiscoveredParamCandidate[] = []
  const seen = new Set<string>()
  const add = (rawName: string, location: SurfaceParamLocation) => {
    const name = rawName.replace(/^[:{<]+|[}>]+$/g, '').replace(/^[A-Za-z]+:/, '')
    const key = `${location}:${name}`
    if (!PARAM_NAME_RE.test(name) || seen.has(key)) return
    seen.add(key)
    out.push({ origin, method, routeTemplate, name, location, source: PROGRAM_GRAPH_PROVIDER_ID, confidence })
  }
  for (const name of route.input.params) add(name, 'path')
  for (const name of route.input.query) add(name, 'query')
  for (const name of route.input.body) add(name, 'json')
  return out
}

/** Project the run's static program graph onto a `SurfaceDelta` (pure, no I/O). */
async function discoverFromProgramGraph(target: DiscoveryTarget, env: DiscoveryEnv): Promise<SurfaceDelta> {
  if (env.signal.aborted) throw env.signal.reason ?? new DOMException('discovery aborted', 'AbortError')
  const origins = [...new Set(target.origins.map(canonicalHttpOrigin).filter((o): o is string => o !== null))]
  const routes = env.graph.graph.routes
  const truncations: Phase0TruncationRecord[] = []
  const endpoints: EndpointObservation[] = []
  const params: DiscoveredParamCandidate[] = []
  if (routes.length > 0 && origins.length !== 1) {
    truncations.push({
      providerId: PROGRAM_GRAPH_PROVIDER_ID,
      budget: 'originAttribution',
      limit: 1,
      dropped: routes.length,
      reason: origins.length === 0 ? 'no approved origin' : 'multi-origin target without a per-route origin mapping',
    })
  } else if (routes.length > 0) {
    const origin = origins[0]!
    const seen = new Set<string>()
    for (const route of routes.slice(0, PROGRAM_GRAPH_ROUTE_CEILING)) {
      const upper = route.method.toUpperCase()
      const method = ANY_METHOD.has(upper) ? 'GET' : upper
      const routeTemplate = normalizeRouteTemplate(route.path)
      const key = `${method} ${routeTemplate}`
      if (seen.has(key)) continue
      seen.add(key)
      const confidence = EXTRACTION_CONFIDENCE[route.extraction] ?? EXTRACTION_CONFIDENCE.regex
      endpoints.push({
        origin,
        method,
        path: route.path,
        routeTemplate,
        source: PROGRAM_GRAPH_PROVIDER_ID,
        code: { file: route.handlerFile ?? route.file, line: route.handlerLine ?? route.line },
      })
      params.push(...routeParams(origin, method, routeTemplate, route, confidence))
    }
    if (routes.length > PROGRAM_GRAPH_ROUTE_CEILING) {
      truncations.push({
        providerId: PROGRAM_GRAPH_PROVIDER_ID,
        budget: 'maxRoutes',
        limit: PROGRAM_GRAPH_ROUTE_CEILING,
        dropped: routes.length - PROGRAM_GRAPH_ROUTE_CEILING,
      })
    }
  }
  return { providerId: PROGRAM_GRAPH_PROVIDER_ID, endpoints, params, schemas: [], origins: [], graphPatch: null, truncations }
}

export const programGraphProvider: DiscoveryProvider = Object.freeze({
  id: PROGRAM_GRAPH_PROVIDER_ID,
  stage: 'static',
  requires: Object.freeze(['repo'] as const),
  discover: discoverFromProgramGraph,
})
