/**
 * C29 micro-unit coalescing (planning-time, pure, structural). A planned `rest` / `proto` route-module unit whose module
 * binds exactly ONE live endpoint on its origin (and carries no host-authored chunk / static-mint brief) is a micro-unit:
 * a whole hunter lease for one endpoint starves the rest of the queue. Consecutive micro-units of one origin and track
 * pack into units of at most `SWARM_AUTORIZE_COALESCE.maxOpsPerUnit` endpoints (the shared operation-pack bound): the
 * pack keeps its head unit's module / claim key (focus + dossier binding) and lists every member endpoint in its brief;
 * the member claim keys ride `coalescedClaimKeys` so Pass-2 never re-mints a covered module. Lone micro-units and every
 * other unit pass through unchanged, in planned order.
 */
import { SWARM_AUTORIZE_COALESCE } from '../core/budgets/run-safety-budgets-swarm.ts'
import type { SwarmPlanRoute, SwarmWorkUnit } from './swarm-blackboard.ts'
import type { SwarmUnitTrack } from './swarm-unit-planning.ts'
import { routeShapeOf } from './swarm-route-shape.ts'

const COALESCIBLE_TRACKS: ReadonlySet<SwarmUnitTrack> = new Set<SwarmUnitTrack>(['rest', 'proto'])

/** The single live endpoint (`METHOD /path`) of each `(origin, module)` bound by exactly one route. */
function singleEndpointModules(routes: ReadonlyArray<SwarmPlanRoute>): Map<string, string | null> {
  const out = new Map<string, string | null>()
  for (const r of routes) {
    const key = `${r.origin} ${routeShapeOf(r.pathTemplate).module}`
    const endpoint = `${(r.method ?? 'GET').toUpperCase()} ${r.pathTemplate}`
    out.set(key, out.has(key) && out.get(key) !== endpoint ? null : endpoint)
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

function packUnit(pack: readonly SwarmWorkUnit[], endpoints: ReadonlyMap<SwarmWorkUnit, string>) {
  const [head, ...members] = pack
  const listed = pack.map(u => endpoints.get(u)!).join('; ')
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
): SwarmWorkUnit[] {
  if (!COALESCIBLE_TRACKS.has(track)) return [...units]
  const single = singleEndpointModules(routes)
  const endpoints = new Map<SwarmWorkUnit, string>()
  for (const u of units) {
    const endpoint = u.brief === undefined ? single.get(`${u.origin} ${u.module}`) : undefined
    if (endpoint) endpoints.set(u, endpoint)
  }
  const byOrigin = new Map<string, SwarmWorkUnit[]>()
  for (const u of units) if (endpoints.has(u)) byOrigin.set(u.origin, [...(byOrigin.get(u.origin) ?? []), u])
  const packOf = new Map<SwarmWorkUnit, SwarmWorkUnit[]>()
  for (const micro of byOrigin.values())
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
