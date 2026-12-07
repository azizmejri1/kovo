/**
 * C29 coordinator-side hunter pacing (split from `swarm-coordinator.ts`): the elastic burn-rate pool pacer and the
 * finite work-class lease every launched swarm worker carries.
 *
 *   - `SwarmBurnRatePacer` re-resolves the active hunter pool width (`resolveBurnRatePoolWidth`) from the run's absolute
 *     burn sample (`SwarmRunProgress.burn`) and the process-wide `LlmConcurrencyGovernor` (in-flight limit + throttle
 *     decreases since the previous sample). The pool never narrows below its launch width and never widens past the
 *     governor limit or `SWARM_BURN_RATE_PACER.maxWidth`; without a burn sample it holds the launch width.
 *   - `resolveSwarmWorkerLease` resolves one worker's finite lease (`resolveWorkClassLease`): planned CRUD sweep units
 *     lift their base to the workload-scaled CRUD cap (`crudScaledLease`).
 */
import { LLM_CONCURRENCY_GOVERNOR_BOUNDS } from '../core/budgets/run-safety-budgets-llm.ts'
import type { SwarmCrudUnitTurnCap } from '../core/budgets/run-safety-budgets-swarm.ts'
import { llmConcurrencyGovernorTotals } from '../runtime/llm/llm-concurrency-governor.ts'
import type { SwarmWorkUnit } from './swarm-blackboard.ts'
import { crudScaledLease } from './swarm-impact-rank.ts'
import { resolveBurnRatePoolWidth, type BurnRatePoolWidth } from './swarm-lane-scheduler.ts'
import { resolveWorkClassLease, type WorkClassLease } from './swarm-turn-leases.ts'
import type { SwarmRunProgress } from './swarm-wind-down.ts'
import type { SwarmWorkerRole } from './swarm-worker.ts'

/** Structured event: the burn-rate pacer moved the active hunter pool width. */
export const SWARM_POOL_WIDTH_PACED_EVENT = 'swarm.scheduler.pool_width_paced'

/** Current governor view: the tightest per-profile in-flight limit and the summed throttle decreases. */
function governorView(): { readonly limit: number; readonly decreases: number } {
  const totals = llmConcurrencyGovernorTotals()
  const limits = Object.values(totals.profiles).map(p => p.limit)
  const limit =
    limits.length > 0 ? Math.min(...limits) : LLM_CONCURRENCY_GOVERNOR_BOUNDS.initialLimit
  return { limit, decreases: totals.decreases }
}

/** Burn-rate paced hunter pool width (one per coordinator). */
export class SwarmBurnRatePacer {
  private current: number
  private lastDecreases: number
  private readonly baseWidth: number

  constructor(baseWidth: number) {
    this.baseWidth = Math.max(1, Math.floor(baseWidth))
    this.current = this.baseWidth
    this.lastDecreases = governorView().decreases
  }

  get width(): number {
    return this.current
  }

  /** Re-pace from one run progress sample; returns the resolution when the width moved, else `null`. */
  sample(progress: SwarmRunProgress | null): BurnRatePoolWidth | null {
    const burn = progress?.burn
    if (!burn) return null
    const governor = governorView()
    const throttleRate = Math.max(0, governor.decreases - this.lastDecreases)
    this.lastDecreases = governor.decreases
    const res = resolveBurnRatePoolWidth({
      baseWidth: this.baseWidth,
      currentWidth: this.current,
      spentUsd: burn.spentUsd,
      elapsedMs: burn.elapsedMs,
      windowMs: burn.windowMs,
      ...(burn.budgetUsd !== undefined ? { budgetUsd: burn.budgetUsd } : {}),
      throttleRate,
      governorLimit: governor.limit,
    })
    if (res.width === this.current) return null
    this.current = res.width
    return res
  }
}

/** Finite lease of one swarm worker: a planned unit's (CRUD sweeps workload-scaled), else its role / focus class. */
export function resolveSwarmWorkerLease(input: {
  readonly role: SwarmWorkerRole
  readonly module?: string
  readonly unit?: SwarmWorkUnit
  readonly crud: SwarmCrudUnitTurnCap
}): WorkClassLease {
  const { role, unit, crud } = input
  if (!unit)
    return resolveWorkClassLease({ role, ...(input.module ? { module: input.module } : {}) })
  return crudScaledLease(resolveWorkClassLease({ ...unit, role }), unit, crud)
}
