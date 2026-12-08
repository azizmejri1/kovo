/**
 * C32 2-lane fair-share hunter scheduler + C29 burn-rate pacer. Pure structural logic over queued unit modules (zero
 * app vocabulary, never a model claim):
 *
 *   - `selectNextLaneUnit`: smooth weighted deficit round-robin across the `leads` / `surface` lanes
 *     (`SWARM_LANE_SHARES`). `leads` holds Code Auditor `bp/*` blueprints and Plane-1 differential leads
 *     (`autorize/*` dossiers, `autorize` / `policy-lead` tracks), alternating blueprint vs. differential head while both
 *     are queued; `surface` holds everything else (pending spawns head it, then unprobed `proto` mutations, then
 *     high-impact `hyp/*` sinks by SPT, FIFO within). Only non-empty lanes accrue credit (work stealing). Pass-1 before
 *     Pass-2: while ANY Pass-1 unit is queued, `pass: 2` lead retries are invisible to both lanes.
 *   - `resolveBurnRatePoolWidth`: widens the active hunter pool toward `SWARM_BURN_RATE_PACER.maxWidth` while spend lags
 *     the paced target burn and the provider 429 rate is zero, never past the `LlmConcurrencyGovernor` limit.
 *
 * Never silent: swarm admission (`swarm-unit-admission.ts`) emits every pick as `swarm.scheduler.lane_admitted` plus
 * its per-lane counter (registered seam counters).
 */
import {
  SWARM_BURN_RATE_PACER,
  SWARM_LANE_SHARES,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import { SWARM_BLUEPRINT_UNIT_PREFIX } from './swarm-blackboard.ts'
import { isHighImpactTrack } from './swarm-impact-rank.ts'

export type SwarmLane = keyof typeof SWARM_LANE_SHARES

/** Lane declaration order: deficit ties resolve to the earlier lane. */
export const SWARM_LANES: readonly SwarmLane[] = Object.freeze(['leads', 'surface'])

/** Module prefixes of `leads` lane units. Canonical home of the `autorize/` prefix. */
export const SWARM_LANE_UNIT_PREFIXES = Object.freeze({
  blueprint: SWARM_BLUEPRINT_UNIT_PREFIX,
  autorize: 'autorize/',
} as const)

/** Structural view of a queued unit (`SwarmWorkUnit` satisfies it). */
export interface LaneQueueUnit {
  readonly module: string
  readonly structuralPriorityTier?: number
  /** Scheduling pass (omitted = Pass 1). Pass-2 retries only run once no Pass-1 unit is queued. */
  readonly pass?: 1 | 2
  /** Planned scheduling track (`SwarmUnitTrack`); routes differential leads and orders the `surface` lane. */
  readonly track?: string
  /** Pinned ahead of the lane's track order (auto-spawned sibling-sweep / `spawn_worker` workers). */
  readonly laneHead?: boolean
}

const isBlueprintUnit = (u: Pick<LaneQueueUnit, 'module'>): boolean =>
  u.module.startsWith(SWARM_LANE_UNIT_PREFIXES.blueprint)

/** Plane-1 differential lead: an `autorize/*` dossier unit or a planned `autorize` / `policy-lead` track unit. */
const isDifferentialLead = (u: Pick<LaneQueueUnit, 'module' | 'track'>): boolean =>
  u.module.startsWith(SWARM_LANE_UNIT_PREFIXES.autorize) ||
  u.track === 'autorize' ||
  u.track === 'policy-lead'

/** Lane of a queued unit: CAM blueprints + differential leads ride `leads`, every other unit rides `surface`. */
export function swarmLaneOf(unit: Pick<LaneQueueUnit, 'module' | 'track'>): SwarmLane {
  return isBlueprintUnit(unit) || isDifferentialLead(unit) ? 'leads' : 'surface'
}

/** Mutable per-run deficit credits (one per lane) + the `leads` blueprint/differential alternation bit. */
export type LaneDeficits = Record<SwarmLane, number> & { blueprintNext: boolean }

export const createLaneDeficits = (): LaneDeficits => ({
  leads: 0,
  surface: 0,
  blueprintNext: true,
})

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

/** `surface` lane precedence (lower first): pinned spawns, unprobed `proto` mutations, high-impact sinks, the rest. */
const surfaceRankOf = (u: LaneQueueUnit): number =>
  u.laneHead ? 0 : u.track === 'proto' ? 1 : isHighImpactTrack(u.track) ? 2 : 3

const surfaceBetter = (a: LaneQueueUnit, b: LaneQueueUnit): boolean => {
  const ra = surfaceRankOf(a)
  const rb = surfaceRankOf(b)
  return ra !== rb ? ra < rb : sptOf(a) > sptOf(b)
}

/** `leads` head: alternate CAM blueprint vs. differential lead while both are queued (FIFO within each). */
function leadsHead(
  queue: readonly LaneQueueUnit[],
  indices: readonly number[],
  deficits: LaneDeficits,
): number {
  const bp = indices.find(i => isBlueprintUnit(queue[i]!))
  const diff = indices.find(i => !isBlueprintUnit(queue[i]!))
  const pick =
    bp === undefined ? diff! : diff === undefined ? bp : deficits.blueprintNext ? bp : diff
  deficits.blueprintNext = !isBlueprintUnit(queue[pick]!)
  return pick
}

function laneHead(
  queue: readonly LaneQueueUnit[],
  indices: readonly number[],
  lane: SwarmLane,
  deficits: LaneDeficits,
): number {
  if (lane === 'leads') return leadsHead(queue, indices, deficits)
  let best = indices[0]!
  for (const i of indices) if (surfaceBetter(queue[i]!, queue[best]!)) best = i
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
    const lane = swarmLaneOf(u)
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
  const index = laneHead(queue, byLane.get(winner)!, winner, deficits)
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
