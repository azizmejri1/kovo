/**
 * C29 W0A 4-lane fair-share hunter scheduler + burn-rate pacer. Pure structural logic over queued unit modules (zero
 * app vocabulary, never a model claim):
 *
 *   - `selectNextLaneUnit`: smooth weighted deficit round-robin across the `hyp` / `bp` / `autorize` / `sweep` lanes
 *     (`SWARM_LANE_SHARES`). Only non-empty lanes accrue credit, so an empty lane's share is stolen by the others. The
 *     `hyp` lane admits EVERY structural priority tier, highest SPT first (no SPT floor lockout). Pass-1 before Pass-2:
 *     while ANY untouched Pass-1 unit is queued, Pass-2 retries (`pass: 2`) are invisible to every lane, so a retry can
 *     never preempt fresh surface. The `sweep` lane orders by track (`policy-lead` > `proto` > other, FIFO within).
 *   - `resolveBurnRatePoolWidth`: widens the active hunter pool toward `SWARM_BURN_RATE_PACER.maxWidth` while spend lags
 *     the paced target burn and the provider 429 rate is zero, never past the `LlmConcurrencyGovernor` limit.
 *
 * Never silent: swarm admission (`swarm-unit-admission.ts`) emits every pick as `swarm.scheduler.lane_admitted` (a
 * registered seam counter).
 */
import {
  SWARM_BURN_RATE_PACER,
  SWARM_LANE_SHARES,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import { SWARM_BLUEPRINT_UNIT_PREFIX, SWARM_HYPOTHESIS_UNIT_PREFIX } from './swarm-blackboard.ts'

export type SwarmLane = keyof typeof SWARM_LANE_SHARES

/** Lane declaration order: deficit ties resolve to the earlier lane. */
export const SWARM_LANES: readonly SwarmLane[] = Object.freeze(['hyp', 'bp', 'autorize', 'sweep'])

/** Module prefix of each dedicated lane (every other unit rides `sweep`). Canonical home of the `autorize/` prefix. */
export const SWARM_LANE_UNIT_PREFIXES = Object.freeze({
  hyp: SWARM_HYPOTHESIS_UNIT_PREFIX,
  bp: SWARM_BLUEPRINT_UNIT_PREFIX,
  autorize: 'autorize/',
} as const)

/** Lane of a queued unit module. */
export function swarmLaneOf(module: string): SwarmLane {
  const p = SWARM_LANE_UNIT_PREFIXES
  if (module.startsWith(p.hyp)) return 'hyp'
  if (module.startsWith(p.bp)) return 'bp'
  if (module.startsWith(p.autorize)) return 'autorize'
  return 'sweep'
}

/** Structural view of a queued unit (`SwarmWorkUnit` satisfies it). */
export interface LaneQueueUnit {
  readonly module: string
  readonly structuralPriorityTier?: number
  /** Scheduling pass (omitted = Pass 1). Pass-2 retries only run once no Pass-1 unit is queued. */
  readonly pass?: 1 | 2
  /** Planned scheduling track (`SwarmUnitTrack`); orders the `sweep` lane. */
  readonly track?: string
  /** Pinned ahead of the lane's track order (auto-spawned sibling-sweep / `spawn_worker` workers). */
  readonly laneHead?: boolean
}

/** Mutable per-run deficit credits (one per lane). */
export type LaneDeficits = Record<SwarmLane, number>

export const createLaneDeficits = (): LaneDeficits => ({ hyp: 0, bp: 0, autorize: 0, sweep: 0 })

export interface LaneSelection<U extends LaneQueueUnit> {
  readonly unit: U
  /** Index of `unit` in the queue the caller passed (remove it to claim). */
  readonly index: number
  readonly lane: SwarmLane
  /** Empty lanes whose share was redistributed for this pick (work stealing). */
  readonly stolenFrom: readonly SwarmLane[]
}

const sptOf = (u: LaneQueueUnit): number =>
  Number.isFinite(u.structuralPriorityTier) ? (u.structuralPriorityTier as number) : 0

/** `sweep` lane track precedence (lower first): pinned spawns, `policy-lead`, `proto`, then every other track. */
const SWEEP_TRACK_RANK: Readonly<Record<string, number>> = Object.freeze({
  'policy-lead': 1,
  proto: 2,
})
const SWEEP_OTHER_RANK = 3

const sweepRankOf = (u: LaneQueueUnit): number =>
  u.laneHead
    ? 0
    : u.track !== undefined
      ? (SWEEP_TRACK_RANK[u.track] ?? SWEEP_OTHER_RANK)
      : SWEEP_OTHER_RANK

/**
 * Head of one lane: highest SPT first for `hyp`, track precedence for `sweep` (`sweepRankOf`), FIFO for the other
 * lanes and on every tie.
 */
function laneHead(
  queue: readonly LaneQueueUnit[],
  indices: readonly number[],
  lane: SwarmLane,
): number {
  if (lane !== 'hyp' && lane !== 'sweep') return indices[0]!
  const better =
    lane === 'hyp'
      ? (i: number, j: number) => sptOf(queue[i]!) > sptOf(queue[j]!)
      : (i: number, j: number) => sweepRankOf(queue[i]!) < sweepRankOf(queue[j]!)
  let best = indices[0]!
  for (const i of indices) if (better(i, best)) best = i
  return best
}

const isPass1 = (u: LaneQueueUnit): boolean => (u.pass ?? 1) === 1

/**
 * Pick the next unit to admit (`null` on an empty queue). Smooth weighted round-robin: every non-empty lane gains its
 * share, the lane with the most credit wins and pays back the total eligible share, so admissions converge to the lane
 * shares renormalized over the non-empty lanes. Only Pass-1 units are eligible while any is queued (on ANY lane), so a
 * lane holding only Pass-2 retries is treated as empty until Pass 1 drains.
 */
export function selectNextLaneUnit<U extends LaneQueueUnit>(
  queue: readonly U[],
  deficits: LaneDeficits,
): LaneSelection<U> | null {
  const pass1Only = queue.some(isPass1)
  const byLane = new Map<SwarmLane, number[]>()
  queue.forEach((u, i) => {
    if (pass1Only && !isPass1(u)) return
    const lane = swarmLaneOf(u.module)
    const list = byLane.get(lane) ?? []
    list.push(i)
    byLane.set(lane, list)
  })
  const eligible = SWARM_LANES.filter(l => byLane.has(l))
  if (eligible.length === 0) return null
  let total = 0
  let winner = eligible[0]!
  for (const lane of eligible) {
    deficits[lane] += SWARM_LANE_SHARES[lane]
    total += SWARM_LANE_SHARES[lane]
    if (deficits[lane] > deficits[winner]) winner = lane
  }
  deficits[winner] -= total
  const index = laneHead(queue, byLane.get(winner)!, winner)
  return {
    unit: queue[index]!,
    index,
    lane: winner,
    stolenFrom: SWARM_LANES.filter(l => !byLane.has(l)),
  }
}

export interface BurnRatePoolInput {
  /** Pool width the run launched with (the pacer never narrows below it). */
  readonly baseWidth: number
  /** Currently active pool width. */
  readonly currentWidth: number
  readonly spentUsd: number
  readonly elapsedMs: number
  readonly windowMs: number
  /** Run USD budget (caps the paced target; unbudgeted => `SWARM_BURN_RATE_PACER.targetUsd`). */
  readonly budgetUsd?: number
  /** Provider 429 / burn-cooldown rate over the recent window (`0` = clean). */
  readonly throttleRate: number
  /** Current `LlmConcurrencyGovernor` in-flight limit. */
  readonly governorLimit: number
}

export interface BurnRatePoolWidth {
  readonly width: number
  readonly targetSpendUsd: number
  readonly reason: 'lagging' | 'throttled' | 'ahead' | 'on_pace'
  readonly clampedBy: 'governor' | 'max_width' | null
}

const finiteNonNeg = (n: number | undefined): number =>
  n !== undefined && Number.isFinite(n) && n > 0 ? n : 0

/** Burn-rate paced active pool width (see `SWARM_BURN_RATE_PACER`). Pure. */
export function resolveBurnRatePoolWidth(input: BurnRatePoolInput): BurnRatePoolWidth {
  const b = SWARM_BURN_RATE_PACER
  const governor = Math.max(1, Math.floor(finiteNonNeg(input.governorLimit)) || 1)
  const ceiling = Math.min(b.maxWidth, governor)
  const base = Math.max(1, Math.min(ceiling, Math.floor(finiteNonNeg(input.baseWidth)) || 1))
  const current = Math.max(base, Math.min(ceiling, Math.floor(finiteNonNeg(input.currentWidth))))
  const budget = finiteNonNeg(input.budgetUsd)
  const target = budget > 0 ? Math.min(budget, b.targetUsd) : b.targetUsd
  const window = finiteNonNeg(input.windowMs)
  const progress = window > 0 ? Math.min(1, finiteNonNeg(input.elapsedMs) / window) : 0
  const targetSpendUsd = target * progress
  const spent = finiteNonNeg(input.spentUsd)
  let width = current
  let reason: BurnRatePoolWidth['reason'] = 'on_pace'
  if (finiteNonNeg(input.throttleRate) > 0) {
    width = Math.max(base, current - b.stepSlots)
    reason = 'throttled'
  } else if (targetSpendUsd > 0 && spent < targetSpendUsd * b.lagRatio) {
    width = Math.min(ceiling, current + b.stepSlots)
    reason = 'lagging'
  } else if (targetSpendUsd > 0 && spent > targetSpendUsd) {
    width = Math.max(base, current - b.stepSlots)
    reason = 'ahead'
  }
  const pinned = reason === 'lagging' && width === ceiling
  const clampedBy = !pinned ? null : governor < b.maxWidth ? 'governor' : 'max_width'
  return { width, targetSpendUsd, reason, clampedBy }
}
