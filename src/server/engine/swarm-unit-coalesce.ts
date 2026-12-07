/**
 * C29 micro-unit coalescing (planning-time, pure, structural). A planned `rest` / `proto` route-module unit whose module
 * binds exactly ONE endpoint on its origin (no host-authored chunk / static-mint brief, not observed all-404) is a
 * micro-unit: a whole hunter lease for one endpoint starves the rest of the queue. Micro-units of one origin, track and
 * method class (mutating vs read, so a pack never mixes structural tiers) pack in planned order into units of at most
 * `SWARM_AUTORIZE_COALESCE.maxOpsPerUnit` endpoints (the shared operation-pack bound): the
 * pack keeps its head unit's module / claim key (focus + dossier binding) and lists every member endpoint in its brief;
 * the member claim keys ride `coalescedClaimKeys` so Pass-2 never re-mints a covered module. Lone micro-units and every
 * other unit pass through unchanged, in planned order.
 */
import { SWARM_AUTORIZE_COALESCE } from '../core/budgets/run-safety-budgets-swarm.ts'
import type { SwarmObservation, SwarmPlanRoute, SwarmWorkUnit } from './swarm-blackboard.ts'
import { swarmModuleIsDead, type SwarmUnitTrack } from './swarm-unit-planning.ts'
import { routeShapeOf } from './swarm-route-shape.ts'

const COALESCIBLE_TRACKS: ReadonlySet<SwarmUnitTrack> = new Set<SwarmUnitTrack>(['rest', 'proto'])
/** HTTP safe methods (RFC 9110): every other method (or an `isMutation` route) is a mutating endpoint. */
const SAFE_HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])

interface MicroEndpoint {
  readonly endpoint: string
  readonly mutating: boolean
}

/** The single endpoint (`METHOD /path`) of each `(origin, module)` bound by exactly one route (`null` = several). */
function singleEndpointModules(
  routes: ReadonlyArray<SwarmPlanRoute>,
): Map<string, MicroEndpoint | null> {
  const out = new Map<string, MicroEndpoint | null>()
  for (const r of routes) {
    const key = `${r.origin} ${routeShapeOf(r.pathTemplate).module}`
    const method = (r.method ?? 'GET').toUpperCase()
    const endpoint = `${method} ${r.pathTemplate}`
    const mutating = r.isMutation === true || !SAFE_HTTP_METHODS.has(method)
    out.set(
      key,
      out.has(key) && out.get(key)?.endpoint !== endpoint ? null : { endpoint, mutating },
    )
  }
  return out
}

/** Split `items` into the fewest runs of at most `max`, sizes balanced (planned order kept). */
function packRuns<T>(items: readonly T[], max: number): T[][] {
  const runs = Math.ceil(items.length / Math.max(1, max))
  const size = Math.ceil(items.length / Math.max(1, runs))
  const out: T[][] = []
  for (let at = 0; at < items.length; at += size) out.push(items.slice(at, at + size))
  return out
}

function packUnit(
  pack: readonly SwarmWorkUnit[],
  endpoints: ReadonlyMap<SwarmWorkUnit, MicroEndpoint>,
) {
  const [head, ...members] = pack
  const listed = pack.map(u => endpoints.get(u)!.endpoint).join('; ')
  return {
    ...head!,
    coalescedClaimKeys: members.map(u => u.claimKey),
    brief:
      `Coalesced sweep unit on ${head!.origin}: ${pack.length} single-endpoint modules (${listed}). Exercise every ` +
      'endpoint across personas and call verify_finding for each observed anomaly before complete().',
  } satisfies SwarmWorkUnit
}

/** Coalesce single-endpoint `rest` / `proto` micro-units of one track (see module doc). Pure. */
export function coalesceMicroUnits(
  units: readonly SwarmWorkUnit[],
  routes: ReadonlyArray<SwarmPlanRoute>,
  track: SwarmUnitTrack,
  observations: ReadonlyArray<Pick<SwarmObservation, 'origin' | 'pathTemplate' | 'status'>> = [],
): SwarmWorkUnit[] {
  if (!COALESCIBLE_TRACKS.has(track)) return [...units]
  const single = singleEndpointModules(routes)
  const endpoints = new Map<SwarmWorkUnit, MicroEndpoint>()
  for (const u of units) {
    const endpoint = u.brief === undefined ? single.get(`${u.origin} ${u.module}`) : undefined
    if (endpoint && !swarmModuleIsDead(observations, u.origin, u.module)) endpoints.set(u, endpoint)
  }
  const groups = new Map<string, SwarmWorkUnit[]>()
  for (const u of units) {
    const micro = endpoints.get(u)
    if (!micro) continue
    const key = `${u.origin} ${micro.mutating}`
    groups.set(key, [...(groups.get(key) ?? []), u])
  }
  const packOf = new Map<SwarmWorkUnit, SwarmWorkUnit[]>()
  for (const micro of groups.values())
    for (const pack of packRuns(micro, SWARM_AUTORIZE_COALESCE.maxOpsPerUnit))
      if (pack.length > 1) for (const u of pack) packOf.set(u, pack)
  const out: SwarmWorkUnit[] = []
  for (const u of units) {
    const pack = packOf.get(u)
    if (!pack) out.push(u)
    else if (pack[0] === u) out.push(packUnit(pack, endpoints))
  }
  return out
}
