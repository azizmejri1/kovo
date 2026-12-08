/**
 * C32 2-lane fair-share admission for the swarm coordinator's hunter pump (`swarm-coordinator.ts`).
 *
 * Every free hunter slot runs ONE weighted deficit round-robin pick (`selectNextLaneUnit`) across the `leads` /
 * `surface` lanes: planned units ride their module / track lane, the streamed Code Auditor `bp/*` queue offers its
 * signal-density best unit to the `leads` lane, and auto-spawned `pending` workers (sibling sweeps / `spawn_worker`)
 * head the `surface` lane. An empty lane's share is stolen by the other. Once the soft wind-down latches, planned
 * admission narrows to Tier-0 units (`autorize/*` dossiers, `hyp/*` sink hypotheses) and re-queued `bp/*` blueprints.
 * Every admission is reported (`SWARM_LANE_ADMITTED_EVENT` + its per-lane counter); skipped low-tier units are counted,
 * never dropped silently.
 */
import { isAutorizeUnitModule } from './autorize-handoff.ts'
import {
  isHypothesisUnitModule,
  SWARM_BLUEPRINT_UNIT_PREFIX,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'
import {
  createLaneDeficits,
  selectNextLaneUnit,
  type LaneDeficits,
  type LaneQueueUnit,
  type SwarmLane,
} from './swarm-lane-scheduler.ts'

/** Units a wound-down swarm still launches: Tier-0 `autorize/*` / `hyp/*` and re-queued `bp/*` blueprints. */
export const isWindDownAdmissibleModule = (module: string): boolean =>
  isAutorizeUnitModule(module) ||
  isHypothesisUnitModule(module) ||
  module.startsWith(SWARM_BLUEPRINT_UNIT_PREFIX)

export const countBy = <T>(
  items: readonly T[],
  key: (item: T) => string,
): Record<string, number> => {
  const out: Record<string, number> = {}
  for (const item of items) out[key(item)] = (out[key(item)] ?? 0) + 1
  return out
}

/** Structured `swarm.wind_down.planned_units_skipped` detail: counts by module kind only (no paths or briefs). */
export const windDownSkipDetail = (skipped: readonly SwarmWorkUnit[]) => ({
  skipped: skipped.length,
  byModuleKind: countBy(skipped, u => u.module.split('/')[0] ?? ''),
})

/** Structured event: one hunter slot admitted from a fair-share lane (`selectNextLaneUnit`). */
export const SWARM_LANE_ADMITTED_EVENT = 'swarm.scheduler.lane_admitted'
/** Per-lane admission counter (`swarm.scheduler.lane_admitted.leads` / `.surface`), emitted beside the event. */
export const swarmLaneAdmittedCounter = (lane: SwarmLane) =>
  `${SWARM_LANE_ADMITTED_EVENT}.${lane}` as const

/** Per-coordinator admission state (instance-scoped on `SwarmCoordinator`, never module-level). */
export interface SwarmAdmissionState {
  readonly deficits: LaneDeficits
}

export const createSwarmAdmissionState = (): SwarmAdmissionState => ({
  deficits: createLaneDeficits(),
})

/** The `BlueprintUnitQueue` surface admission needs (signal-density best peek + take). */
export interface BlueprintQueueView {
  readonly length: number
  peek(): SwarmWorkUnit | undefined
  take(): SwarmWorkUnit | undefined
}

export interface SwarmAdmissionContext<T> {
  readonly state: SwarmAdmissionState
  readonly blueprints: BlueprintQueueView
  readonly units: SwarmWorkUnit[]
  readonly windingDown: boolean
  readonly pendingCount: () => number
  readonly takePending: () => T | undefined
  /** The coordinator's claim of one taken unit (`null` = skipped: quarantined, or demoted behind live work). */
  readonly claimUnit: (unit: SwarmWorkUnit) => T | null
  /** Structured admission telemetry (`SWARM_LANE_ADMITTED_EVENT`, `swarm.wind_down.planned_units_skipped`). */
  readonly onEvent: (kind: string, detail: Record<string, unknown>) => void
}

type LaneSource =
  | { readonly from: 'unit'; readonly at: number }
  | { readonly from: 'blueprint' }
  | { readonly from: 'pending' }
type LaneCandidate = LaneQueueUnit & { readonly source: LaneSource }

/** One lane-selection view: pending spawns head the `sweep` lane, then planned units, then the best `bp/*` unit. */
function laneCandidates<T>(ctx: SwarmAdmissionContext<T>): LaneCandidate[] {
  const out: LaneCandidate[] = []
  if (ctx.pendingCount() > 0) out.push({ module: '', laneHead: true, source: { from: 'pending' } })
  ctx.units.forEach((u, at) => {
    if (!ctx.windingDown || isWindDownAdmissibleModule(u.module))
      out.push({ ...laneUnitView(u), source: { from: 'unit', at } })
  })
  const bp = ctx.blueprints.peek()
  if (bp) out.push({ ...laneUnitView(bp), source: { from: 'blueprint' } })
  return out
}

const laneUnitView = (u: SwarmWorkUnit): LaneQueueUnit => ({
  module: u.module,
  ...(u.pass !== undefined ? { pass: u.pass } : {}),
  ...(u.track !== undefined ? { track: u.track } : {}),
  ...(u.structuralPriorityTier !== undefined
    ? { structuralPriorityTier: u.structuralPriorityTier }
    : {}),
})

/** Wound down with only low-tier planned units left: drain them (counted) so the swarm can go idle. */
function skipLowTierUnits<T>(ctx: SwarmAdmissionContext<T>): void {
  if (!ctx.windingDown || ctx.units.length === 0) return
  const skipped = ctx.units.splice(0, ctx.units.length)
  ctx.onEvent('swarm.wind_down.planned_units_skipped', windDownSkipDetail(skipped))
}

function admitted(
  ctx: SwarmAdmissionContext<unknown>,
  lane: SwarmLane,
  stolenFrom: readonly SwarmLane[],
  unit: SwarmWorkUnit | null,
): void {
  ctx.onEvent(swarmLaneAdmittedCounter(lane), { lane })
  ctx.onEvent(SWARM_LANE_ADMITTED_EVENT, {
    lane,
    stolenFrom: [...stolenFrom],
    ...(unit
      ? {
          origin: unit.origin,
          module: unit.module,
          structuralPriorityTier: unit.structuralPriorityTier ?? null,
        }
      : { pending: true }),
    queued: { units: ctx.units.length, blueprints: ctx.blueprints.length },
  })
}

/**
 * Next worker for one free hunter slot (`null` when nothing is admissible). Each pick charges the lane deficits once;
 * a skipped unit (quarantined origin / dead module demoted behind live work) is consumed and the next pick runs.
 */
export function admitNextSwarmWorker<T>(ctx: SwarmAdmissionContext<T>): T | null {
  for (;;) {
    const sel = selectNextLaneUnit(laneCandidates(ctx), ctx.state.deficits)
    if (!sel) {
      skipLowTierUnits(ctx)
      return null
    }
    const { source } = sel.unit
    if (source.from === 'pending') {
      const worker = ctx.takePending()
      if (worker === undefined) continue
      admitted(ctx, sel.lane, sel.stolenFrom, null)
      return worker
    }
    const unit =
      source.from === 'blueprint' ? ctx.blueprints.take() : ctx.units.splice(source.at, 1)[0]
    if (!unit) continue
    const worker = ctx.claimUnit(unit)
    if (worker === null) continue
    admitted(ctx, sel.lane, sel.stolenFrom, unit)
    return worker
  }
}
