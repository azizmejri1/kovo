/**
 * Planned work-unit admission for the swarm coordinator's hunter pump (`swarm-coordinator.ts`).
 *
 * Claim order per free hunter slot: streamed Code Auditor `bp/*` blueprints, then auto-spawned `pending` workers
 * (sibling sweeps / `spawn_worker`), then planned units. Once the soft wind-down latches, planned admission narrows to
 * Tier-0 units (`autorize/*` dossiers, `hyp/*` sink hypotheses) and re-queued `bp/*` blueprints, so the remaining turns
 * finish verifying high-signal leads instead of opening low-tier crawl modules. Skipped low-tier units are returned for
 * structured accounting, never dropped silently.
 */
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
