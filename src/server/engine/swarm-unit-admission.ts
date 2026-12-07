/**
 * Planned work-unit admission for the swarm coordinator's hunter pump (`swarm-coordinator.ts`).
 *
 * Claim order per free hunter slot (`admitNextSwarmWorker`): streamed Code Auditor `bp/*` blueprints, fairly
 * interleaved with live-bound Tier-0 `hyp/*` sink-hypothesis units, then auto-spawned `pending` workers (sibling sweeps /
 * `spawn_worker`), then planned units. A blueprint burst never starves a compiled hypothesis: a crawled-space concrete
 * `k=v` guarded `hyp/*` unit outranks every repeat-class / repeat-endpoint blueprint, and live-bound `hyp/*` units
 * alternate with fresh blueprints under `SWARM_FAIR_SCHEDULING_BUDGETS.maxConsecutiveBlueprintPreempts`. Once the soft
 * wind-down latches, planned admission narrows to Tier-0 units (`autorize/*` dossiers, `hyp/*` sink hypotheses) and
 * re-queued `bp/*` blueprints. Skipped low-tier units and every fair interleave are reported, never dropped silently.
 */
import { SWARM_FAIR_SCHEDULING_BUDGETS } from '../run-safety-budgets.ts'
import { isAutorizeUnitModule } from './autorize-handoff.ts'
import {
  isHypothesisUnitModule,
  SWARM_BLUEPRINT_UNIT_PREFIX,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'

/** Units a wound-down swarm still launches: Tier-0 `autorize/*` / `hyp/*` and re-queued `bp/*` blueprints. */
export const isWindDownAdmissibleModule = (module: string): boolean =>
  isAutorizeUnitModule(module) ||
  isHypothesisUnitModule(module) ||
  module.startsWith(SWARM_BLUEPRINT_UNIT_PREFIX)

export interface PlannedUnitTake {
  readonly unit: SwarmWorkUnit | undefined
  /** Low-tier units removed from the queue because the wind-down latched (for `swarm.wind_down.*` accounting). */
  readonly skipped: readonly SwarmWorkUnit[]
}

/**
 * Take the next planned unit (mutates `units`). Outside wind-down: FIFO head. During wind-down: the first admissible
 * unit; once none remains, every low-tier unit left is skipped so the queue drains and the swarm can go idle.
 */
export function takePlannedUnit(units: SwarmWorkUnit[], windingDown: boolean): PlannedUnitTake {
  if (!windingDown) return { unit: units.shift(), skipped: [] }
  const at = units.findIndex(u => isWindDownAdmissibleModule(u.module))
  if (at >= 0) return { unit: units.splice(at, 1)[0], skipped: [] }
  return { unit: undefined, skipped: units.splice(0, units.length) }
}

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

/** Structured event: a free slot went to a live-bound `hyp/*` unit ahead of a queued `bp/*` blueprint. */
export const SWARM_FAIR_HYP_INTERLEAVED_EVENT = 'swarm.scheduler.fair_hyp_interleaved'

/** Per-coordinator admission state (instance-scoped on `SwarmCoordinator`, never module-level). */
export interface SwarmAdmissionState {
  consecutiveBlueprints: number
}

export type FairHypInterleaveReason = 'high_priority_over_repeat_bp' | 'interleave_quota'

export interface FairHypInterleaveDetail {
  readonly origin: string
  readonly module: string
  readonly hypothesisSpt: number
  readonly queuedBlueprints: number
  readonly blueprintBestRank: number
  readonly reason: FairHypInterleaveReason
}

/** The `BlueprintUnitQueue` surface admission needs (signal-density rank peek + take). */
export interface BlueprintQueueView {
  readonly length: number
  peekBestRank(): number | null
  take(): SwarmWorkUnit | undefined
}

const unitSpt = (u: SwarmWorkUnit): number => u.structuralPriorityTier ?? 0

/**
 * Take (mutates `units`) the earliest `hyp/*` unit at or above `minSpt`, preferring the high-priority guarded band
 * first so a top-tier unit is never held behind an unguarded one; planned (family-diversity) order is kept within a band.
 */
export function takeCompetingHypothesisUnit(
  units: SwarmWorkUnit[],
  minSpt: number,
): SwarmWorkUnit | undefined {
  const { highPriorityHypMinSpt } = SWARM_FAIR_SCHEDULING_BUDGETS
  const floors = minSpt < highPriorityHypMinSpt ? [highPriorityHypMinSpt, minSpt] : [minSpt]
  for (const floor of floors) {
    const at = units.findIndex(u => isHypothesisUnitModule(u.module) && unitSpt(u) >= floor)
    if (at >= 0) return units.splice(at, 1)[0]
  }
  return undefined
}

export interface SwarmAdmissionContext<T> {
  readonly state: SwarmAdmissionState
  readonly blueprints: BlueprintQueueView
  readonly units: SwarmWorkUnit[]
  readonly windingDown: boolean
  readonly takePending: () => T | undefined
  /** The coordinator's claim loop (quarantine skip, dead-module demotion); `null` when `take` ran dry. */
  readonly claimUnit: (take: () => SwarmWorkUnit | undefined) => T | null
  /** Structured admission telemetry (`SWARM_FAIR_HYP_INTERLEAVED_EVENT`, `swarm.wind_down.planned_units_skipped`). */
  readonly onEvent: (kind: string, detail: Record<string, unknown>) => void
}

/** Claim a competing `hyp/*` unit at `minSpt`, reporting the interleave; `null` when none is claimable. */
function claimCompetingHypothesis<T>(
  ctx: SwarmAdmissionContext<T>,
  minSpt: number,
  blueprintBestRank: number,
  reason: FairHypInterleaveReason,
): T | null {
  let last: SwarmWorkUnit | undefined
  const worker = ctx.claimUnit(() => (last = takeCompetingHypothesisUnit(ctx.units, minSpt)))
  if (!worker || !last) return null
  const detail: FairHypInterleaveDetail = {
    origin: last.origin,
    module: last.module,
    hypothesisSpt: unitSpt(last),
    queuedBlueprints: ctx.blueprints.length,
    blueprintBestRank,
    reason,
  }
  ctx.onEvent(SWARM_FAIR_HYP_INTERLEAVED_EVENT, { ...detail })
  return worker
}

/**
 * Next worker for one free hunter slot. With a blueprint queued: (A) a high-priority guarded `hyp/*` beats a
 * repeat-class / repeat-endpoint blueprint (rank > 0); (B) after `maxConsecutiveBlueprintPreempts` blueprint launches a
 * live-bound `hyp/*` takes the slot; otherwise the blueprint runs. Then pending spawns, then planned units.
 */
export function admitNextSwarmWorker<T>(ctx: SwarmAdmissionContext<T>): T | null {
  const budgets = SWARM_FAIR_SCHEDULING_BUDGETS
  const bpBestRank = ctx.blueprints.peekBestRank()
  if (bpBestRank !== null) {
    const hyp =
      (bpBestRank > 0
        ? claimCompetingHypothesis(
            ctx,
            budgets.highPriorityHypMinSpt,
            bpBestRank,
            'high_priority_over_repeat_bp',
          )
        : null) ??
      (ctx.state.consecutiveBlueprints >= budgets.maxConsecutiveBlueprintPreempts
        ? claimCompetingHypothesis(ctx, budgets.liveBoundHypMinSpt, bpBestRank, 'interleave_quota')
        : null)
    if (hyp) {
      ctx.state.consecutiveBlueprints = 0
      return hyp
    }
    const bp = ctx.claimUnit(() => ctx.blueprints.take())
    if (bp) {
      ctx.state.consecutiveBlueprints += 1
      return bp
    }
  }
  const next =
    ctx.takePending() ??
    ctx.claimUnit(() => {
      const { unit, skipped } = takePlannedUnit(ctx.units, ctx.windingDown)
      if (skipped.length > 0)
        ctx.onEvent('swarm.wind_down.planned_units_skipped', windDownSkipDetail(skipped))
      return unit
    })
  if (next) ctx.state.consecutiveBlueprints = 0
  return next
}
