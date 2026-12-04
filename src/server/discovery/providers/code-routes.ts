/**
 * `code-routes` discovery provider (stage `static`, Council 9 Wave 2A) — default OFF behind `KOVO_ROUTE_IR_V2=1`.
 *
 * Thin hook over `extractRouteGuardIR` (`../route-ir/index.ts`): projects the unified `RouteGuardIR` records of
 * the run's repository (in-memory `StaticWorkspaceSnapshot` sources when available, else a bounded walk of the
 * repo root) onto the discovery surface — one `EndpointObservation` per HTTP / server-action operation (with its
 * `file:line` anchor) and one `DiscoveredParamCandidate` per declared parameter slot. tRPC (`#trpc:`) and GraphQL
 * (`#gql:`) operations have no standalone HTTP path and are not projected. Zero network.
 *
 * Origin attribution mirrors `program-graph`: records are attributed only to a single approved origin; multi- or
 * zero-origin targets report the unattributed count as truncation telemetry. Extraction ceilings are forwarded
 * as structured truncation records. With the flag off, `codeRoutesProviders` returns no provider, so default
 * Phase-0 discovery is byte-for-byte unchanged.
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { SurfaceParamLocation } from '../../probes/context.ts'
import { extractRouteGuardIR } from '../route-ir/index.ts'
import type { RouteGuardIRRecord, RouteIRResult, RouteIRSourceFile } from '../route-ir/index.ts'
import type { RouteIRParamLocation } from '../route-ir/types.ts'
import type {
  DiscoveredParamCandidate,
  DiscoveryEnv,
  DiscoveryProvider,
  DiscoveryTarget,
  EndpointObservation,
  Phase0TruncationRecord,
  SurfaceDelta,
} from '../spi.ts'
import { canonicalHttpOrigin } from './env.ts'

const CODE_ROUTES_PROVIDER_ID = 'code-routes'
const ROUTE_IR_V2_FLAG = 'KOVO_ROUTE_IR_V2'

const SLOT_LOCATION: Readonly<Record<RouteIRParamLocation, SurfaceParamLocation>> = { path: 'path', query: 'query', body: 'json', input: 'json' }

export interface CodeRoutesSource {
  /** Repository root (walked only when `files` is absent). */
  readonly root?: string
  /** In-memory repo sources (`StaticWorkspaceSnapshot.sourceByPath`). */
  readonly files?: ReadonlyMap<string, string> | Iterable<RouteIRSourceFile>
}

function projectRecord(origin: string, r: RouteGuardIRRecord): { endpoint: EndpointObservation; params: DiscoveredParamCandidate[] } {
  const method = r.method === 'ALL' ? 'GET' : r.method
  const routeTemplate = normalizeRouteTemplate(r.pathTemplate)
  const params = r.paramSlots.map(s => ({ origin, method, routeTemplate, name: s.name, location: SLOT_LOCATION[s.location], source: CODE_ROUTES_PROVIDER_ID, confidence: r.confidence }))
  return { endpoint: { origin, method, path: r.pathTemplate, routeTemplate, source: CODE_ROUTES_PROVIDER_ID, code: { file: r.sourceFile, line: r.line } }, params }
}

/** Project a `RouteIRResult` onto a `SurfaceDelta` for the target's approved origins (pure, no I/O). */
function routeIRDelta(target: DiscoveryTarget, result: RouteIRResult): SurfaceDelta {
  const origins = [...new Set(target.origins.map(canonicalHttpOrigin).filter((o): o is string => o !== null))]
  const http = result.records.filter(r => (r.protocol === 'http' || r.protocol === 'server_action') && r.pathTemplate.startsWith('/'))
  const truncations: Phase0TruncationRecord[] = result.truncated.map(t => ({ providerId: CODE_ROUTES_PROVIDER_ID, budget: t.budget, limit: t.limit, dropped: t.dropped, ...(t.reason ? { reason: t.reason } : {}) }))
  const endpoints: EndpointObservation[] = []
  const params: DiscoveredParamCandidate[] = []
  if (http.length > 0 && origins.length !== 1) {
    truncations.push({
      providerId: CODE_ROUTES_PROVIDER_ID, budget: 'originAttribution', limit: 1, dropped: http.length,
      reason: origins.length === 0 ? 'no approved origin' : 'multi-origin target without a per-route origin mapping',
    })
  } else if (http.length > 0) {
    const seen = new Set<string>()
    for (const r of http) {
      const projected = projectRecord(origins[0]!, r)
      const key = `${projected.endpoint.method} ${projected.endpoint.routeTemplate}`
      if (seen.has(key)) continue
      seen.add(key)
      endpoints.push(projected.endpoint)
      params.push(...projected.params)
    }
  }
  return { providerId: CODE_ROUTES_PROVIDER_ID, endpoints, params, schemas: [], origins: [], graphPatch: null, truncations }
}

/** Build the `code-routes` provider over one repository source (root walk or in-memory snapshot). */
function createCodeRoutesProvider(source: CodeRoutesSource): DiscoveryProvider {
  const discover = async (target: DiscoveryTarget, env: DiscoveryEnv): Promise<SurfaceDelta> => {
    if (env.signal.aborted) throw env.signal.reason ?? new DOMException('discovery aborted', 'AbortError')
    const result = extractRouteGuardIR({ ...(source.files ? { files: source.files } : { root: source.root }), signal: env.signal })
    return routeIRDelta(target, result)
  }
  return Object.freeze({ id: CODE_ROUTES_PROVIDER_ID, stage: 'static' as const, requires: Object.freeze(['repo'] as const), discover })
}

/**
 * Extra discovery providers contributed by the route IR: `[code-routes]` only when `KOVO_ROUTE_IR_V2=1` and a
 * repository source is attached, else `[]` (default behavior unchanged).
 */
export function codeRoutesProviders(source: CodeRoutesSource, env: Readonly<Record<string, string | undefined>> = process.env): DiscoveryProvider[] {
  if (env[ROUTE_IR_V2_FLAG] !== '1' || (!source.files && !source.root)) return []
  return [createCodeRoutesProvider(source)]
}
