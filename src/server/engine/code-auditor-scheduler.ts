/**
 * Elastic, backpressured work-stealing scheduler for Code-Auditor CAM missions (`code-auditor-missions.ts`).
 *
 * Ephemeral Flash mission workers lease the highest-priority queued mission whenever every bound holds:
 *   - concurrency: `<= missionGovernorShare` (30%) of the `LlmConcurrencyGovernor` live limit, clamped to
 *     `minWorkers..maxWorkers` (2..8) — the remaining >= 70% of permits stay reserved for live hunters;
 *   - spend: mission spend (plus the running per-mission average for in-flight missions) `<= missionUsdShare` (40%)
 *     of the run USD budget (`$3.20` of `$8.00`);
 *   - backpressure: leasing pauses once the hunter blueprint queue reaches the registered high watermark
 *     (`CODE_AUDITOR_POOL_BOUNDS`, `blueprintWatermarks`) and resumes only after it drains to the low one (hysteresis);
 *   - turns: mission turns (plus `missionMaxTurns` reserved per in-flight mission) `<= runTurnFraction` (40%) of the
 *     run's global `maxTotalTurns` (`resolveCodeAuditorTurnCeiling`), so >= 60% of the turn budget stays with hunters;
 *   - wall clock: no lease after `deadlineAt`.
 * A mission passes the Coverage Gate when `checkedTargets / assignedTargets >= 0.75` or it spent `missionMaxTurns`
 * turns; otherwise (or when its worker failed: the error text rides on the `requeued` / `incomplete` event and the
 * leftover) it is re-queued once. `stop()` is a clean wind-down: no new leases, active missions finish their
 * trace. `holdOpen` keeps an idle (empty queue, nothing active) scheduler from resolving while late Tier-D
 * enqueues can still arrive; it re-checks on every `poke()` and each `pollMs`. Missions left unaudited by a USD /
 * turn-budget / wall-clock cutoff are reported for the `auditor_missions_incomplete` coverage gap (`auditorMissionsIncompleteEvent`).
 */
import { resolveCodeAuditorUsdCeiling } from '../core/budgets/run-safety-budgets-llm.ts'
import {
  CODE_AUDITOR_POOL_BOUNDS as POOL,
  resolveCodeAuditorTurnCeiling,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import type { CodeAuditorMission, CodeAuditorMissionTier } from './code-auditor-missions.ts'
import { swarmErrorText } from './swarm-blackboard.ts'

/** Pool / turn / coverage bounds come from the registered `CODE_AUDITOR_POOL_BOUNDS` (one registry, no copies). */
export const CODE_AUDITOR_SCHEDULER_BOUNDS = Object.freeze({
  minWorkers: POOL.minSlots,
  maxWorkers: POOL.maxSlots,
  missionGovernorShare: POOL.governorShare,
  missionMaxTurns: POOL.missionMaxTurns,
  coverageRatio: POOL.missionMinReadFraction,
  attemptsPerMission: 2, // kovo-cap: physical:CAM_MISSION_COVERAGE_RETRY
  pollMs: 250,
})

export interface MissionRunOutcome {
  readonly assignedTargets: number
  readonly checkedTargets: number
  readonly turnsUsed: number
  readonly costUsd: number
}

/** What a mission worker reports; the scheduler-side wrapper meters its USD spend (`costUsd`). */
export type MissionCoverageOutcome = Omit<MissionRunOutcome, 'costUsd'>

export type MissionStopReason = 'usd' | 'wall_clock' | 'turn_budget' | 'stop'

export type MissionSchedulerEvent =
  | {
      readonly kind: 'leased' | 'completed' | 'requeued'
      readonly missionId: string
      readonly attempt: number
      /** Set on a `requeued` mission whose worker failed (never a silent coverage miss). */
      readonly error?: string
    }
  | {
      readonly kind: 'incomplete'
      readonly missionId: string
      readonly reason: 'coverage' | 'error'
      readonly error?: string
    }
  | { readonly kind: 'paused' | 'resumed'; readonly queueDepth: number }
  | { readonly kind: 'stopped'; readonly reason: MissionStopReason }

export interface MissionSchedulerOptions {
  readonly missions: readonly CodeAuditorMission[]
  readonly runMission: (mission: CodeAuditorMission, attempt: number) => Promise<MissionRunOutcome>
  /** `LlmConcurrencyGovernor` (only its live limit is read). */
  readonly governor?: { snapshot(): { readonly limit: number } }
  readonly runBudgetUsd: number
  /** The run's global turn budget (`maxTotalTurns`); mission turns are capped at the registered share of it. */
  readonly maxTotalTurns?: number
  /** Live hunter pool cap (sizes the blueprint-queue watermarks). */
  readonly poolCap: number
  readonly blueprintQueueDepth: () => number
  /** While true (and not stopped), an idle scheduler stays open for late `enqueue`s instead of resolving. */
  readonly holdOpen?: () => boolean
  readonly deadlineAt?: number
  readonly now?: () => number
  readonly onEvent?: (event: MissionSchedulerEvent) => void
}

export interface MissionLeftover {
  readonly id: string
  readonly tier: CodeAuditorMissionTier
  readonly reason: 'coverage' | 'error' | 'unleased'
  /** The mission worker's failure (`reason: 'error'`). */
  readonly error?: string
}

export interface MissionSchedulerResult {
  readonly completed: readonly string[]
  readonly incomplete: readonly MissionLeftover[]
  readonly spentUsd: number
  /** Mission turns consumed (a failed mission counts its worst case, `missionMaxTurns`). */
  readonly turnsUsed: number
  readonly maxConcurrent: number
  readonly stoppedBy?: MissionStopReason
}

/** Blueprint-queue hysteresis watermarks from the registered `CODE_AUDITOR_POOL_BOUNDS`, scaled by the hunter pool. */
export const blueprintWatermarks = (poolCap: number): { high: number; low: number } => {
  const cap = Math.max(0, Math.floor(poolCap))
  const high = Math.max(POOL.blueprintQueueHighFloor, POOL.blueprintQueueHighPerSlot * cap)
  return { high, low: Math.max(POOL.blueprintQueueLowFloor, cap) }
}

/** Mission USD cap: the registered Code Auditor share of the run budget (`Infinity` when unbudgeted). */
export const missionUsdCap = (runBudgetUsd: number): number =>
  resolveCodeAuditorUsdCeiling(runBudgetUsd).ceilingUsd

/**
 * Mission workers the governor share allows: `missionGovernorShare` (30%) of the live limit clamped to
 * `minWorkers..maxWorkers` (2..8), so a small positive limit never collapses CAM to one serial mission; `1` only for a
 * non-positive (stalled) limit, `minWorkers` when no governor is wired.
 */
export function missionWorkerCap(governorLimit: number | undefined): number {
  const b = CODE_AUDITOR_SCHEDULER_BOUNDS
  if (governorLimit === undefined) return b.minWorkers
  if (!(governorLimit > 0)) return 1
  const share = Math.floor(governorLimit * b.missionGovernorShare)
  return Math.max(b.minWorkers, Math.min(b.maxWorkers, share))
}

export function missionCoverageMet(o: MissionCoverageOutcome): boolean {
  const b = CODE_AUDITOR_SCHEDULER_BOUNDS
  if (o.turnsUsed >= b.missionMaxTurns) return true
  if (o.assignedTargets <= 0) return true
  return o.checkedTargets / o.assignedTargets >= b.coverageRatio
}

interface Queued {
  readonly mission: CodeAuditorMission
  readonly attempt: number
}

export class ElasticMissionScheduler {
  private readonly opts: MissionSchedulerOptions
  private readonly queue: Queued[] = []
  private readonly active = new Set<string>()
  private readonly completed: string[] = []
  private readonly leftovers: MissionLeftover[] = []
  private readonly seen = new Set<string>()
  private readonly marks: { high: number; low: number }
  private spentUsd = 0
  private turnsUsed = 0
  private readonly turnCap: number
  private finishedRuns = 0
  private maxConcurrent = 0
  private paused = false
  private started = false
  private stopReason: MissionStopReason | undefined
  private timer: ReturnType<typeof setTimeout> | undefined
  private resolveDone: ((r: MissionSchedulerResult) => void) | undefined
  private readonly done: Promise<MissionSchedulerResult>

  constructor(opts: MissionSchedulerOptions) {
    this.opts = opts
    this.marks = blueprintWatermarks(opts.poolCap)
    this.turnCap = resolveCodeAuditorTurnCeiling(opts.maxTotalTurns)
    this.done = new Promise(res => (this.resolveDone = res))
    for (const m of opts.missions) this.enqueue(m)
  }

  /** Add a mission (Tier-D variant sweeps at run time); deduped by id, ordered by priority. */
  enqueue(mission: CodeAuditorMission, attempt = 1): boolean {
    if (attempt === 1 && this.seen.has(mission.id)) return false
    this.seen.add(mission.id)
    const at = this.queue.findIndex(q => q.mission.priority < mission.priority)
    this.queue.splice(at < 0 ? this.queue.length : at, 0, { mission, attempt })
    if (this.started && attempt === 1) queueMicrotask(() => this.pump())
    return true
  }

  /** Re-evaluate bounds now (call when the blueprint queue drains or the governor grows). */
  poke(): void {
    this.pump()
  }

  /** Clean wind-down: stop leasing; active missions finish their trace. */
  stop(reason: MissionStopReason = 'stop'): void {
    if (this.stopReason) return
    this.stopReason = reason
    this.opts.onEvent?.({ kind: 'stopped', reason })
    this.pump()
  }

  run(): Promise<MissionSchedulerResult> {
    this.started = true
    queueMicrotask(() => this.pump())
    return this.done
  }

  private workerCap(): number {
    return missionWorkerCap(this.opts.governor?.snapshot().limit)
  }

  private backpressured(): boolean {
    const depth = this.opts.blueprintQueueDepth()
    const next = this.paused ? depth > this.marks.low : depth >= this.marks.high
    if (next !== this.paused) {
      this.paused = next
      this.opts.onEvent?.({ kind: next ? 'paused' : 'resumed', queueDepth: depth })
    }
    return next
  }

  private canLease(): boolean {
    if (this.stopReason || this.queue.length === 0) return false
    const now = (this.opts.now ?? Date.now)()
    if (this.opts.deadlineAt !== undefined && now >= this.opts.deadlineAt) {
      this.stop('wall_clock')
      return false
    }
    const cap = missionUsdCap(this.opts.runBudgetUsd)
    if (this.spentUsd >= cap) {
      this.stop('usd')
      return false
    }
    // Each in-flight mission may still spend up to `missionMaxTurns`: lease only while the worst case fits the cap.
    const reserve = (this.active.size + 1) * CODE_AUDITOR_SCHEDULER_BOUNDS.missionMaxTurns
    if (this.turnsUsed + reserve > this.turnCap) {
      if (this.active.size === 0) this.stop('turn_budget')
      return false
    }
    const avg = this.finishedRuns > 0 ? this.spentUsd / this.finishedRuns : 0
    if (this.spentUsd + (this.active.size + 1) * avg > cap && this.active.size > 0) return false
    return !this.backpressured()
  }

  private pump(): void {
    if (!this.started || !this.resolveDone) return
    while (this.active.size < this.workerCap() && this.canLease()) this.launch(this.queue.shift()!)
    if (this.paused && !this.stopReason && !this.timer && this.queue.length > 0) {
      this.timer = setTimeout(() => {
        this.timer = undefined
        this.pump()
      }, CODE_AUDITOR_SCHEDULER_BOUNDS.pollMs)
      this.timer.unref?.()
    }
    if (this.active.size > 0 || (this.queue.length > 0 && !this.stopReason)) return
    if (this.stopReason || !this.opts.holdOpen?.()) return this.finish()
    // Held open: re-check on a ref'd poll (the hold always ends: stop, or the awaited verdicts settle).
    this.timer ??= setTimeout(() => {
      this.timer = undefined
      this.pump()
    }, CODE_AUDITOR_SCHEDULER_BOUNDS.pollMs)
  }

  private launch(q: Queued): void {
    const { mission, attempt } = q
    this.active.add(mission.id)
    this.maxConcurrent = Math.max(this.maxConcurrent, this.active.size)
    this.opts.onEvent?.({ kind: 'leased', missionId: mission.id, attempt })
    const settle = (outcome: MissionRunOutcome | undefined, failure?: unknown) => {
      const error = outcome ? {} : { error: swarmErrorText(failure) }
      this.active.delete(mission.id)
      this.finishedRuns += 1
      this.spentUsd += Math.max(0, outcome?.costUsd ?? 0)
      // A failed worker's turns are unknown: fail closed on the per-mission worst case.
      this.turnsUsed += outcome
        ? Math.max(0, outcome.turnsUsed)
        : CODE_AUDITOR_SCHEDULER_BOUNDS.missionMaxTurns
      if (outcome && missionCoverageMet(outcome)) {
        this.completed.push(mission.id)
        this.opts.onEvent?.({ kind: 'completed', missionId: mission.id, attempt })
      } else if (attempt < CODE_AUDITOR_SCHEDULER_BOUNDS.attemptsPerMission) {
        this.enqueue(mission, attempt + 1)
        this.opts.onEvent?.({
          kind: 'requeued',
          missionId: mission.id,
          attempt: attempt + 1,
          ...error,
        })
      } else {
        const reason = outcome ? 'coverage' : 'error'
        this.leftovers.push({ id: mission.id, tier: mission.tier, reason, ...error })
        this.opts.onEvent?.({ kind: 'incomplete', missionId: mission.id, reason, ...error })
      }
      this.pump()
    }
    this.opts.runMission(mission, attempt).then(settle, (err: unknown) => settle(undefined, err))
  }

  private finish(): void {
    const resolve = this.resolveDone
    if (!resolve) return
    this.resolveDone = undefined
    if (this.timer) clearTimeout(this.timer)
    for (const q of this.queue.splice(0)) {
      this.leftovers.push({ id: q.mission.id, tier: q.mission.tier, reason: 'unleased' })
    }
    resolve({
      completed: [...this.completed],
      incomplete: [...this.leftovers],
      spentUsd: this.spentUsd,
      turnsUsed: this.turnsUsed,
      maxConcurrent: this.maxConcurrent,
      ...(this.stopReason ? { stoppedBy: this.stopReason } : {}),
    })
  }
}

/** Budget cutoffs reported as `auditor_missions_incomplete` (a manual `stop` is not a cutoff). */
const MISSION_CUTOFFS: Readonly<Record<MissionStopReason, string | undefined>> = {
  usd: 'usd_budget',
  turn_budget: 'turn_budget',
  wall_clock: 'wall_clock',
  stop: undefined,
}

/**
 * `auditor.missions_incomplete` run event (consumed by `buildCoverageGapReport` as a `capped_out` gap) when a USD /
 * turn-budget / wall-clock cutoff left Tier A/B/C/D missions unaudited; `undefined` when nothing was left behind by a cutoff.
 */
export function auditorMissionsIncompleteEvent(
  result: MissionSchedulerResult,
):
  | { kind: 'auditor.missions_incomplete'; message: string; detail: Record<string, unknown> }
  | undefined {
  const cutoff = result.stoppedBy ? MISSION_CUTOFFS[result.stoppedBy] : undefined
  if (!cutoff) return undefined
  const left = result.incomplete.filter(m => m.reason === 'unleased' || m.reason === 'coverage')
  if (left.length === 0) return undefined
  const byTier: Record<CodeAuditorMissionTier, number> = { A: 0, B: 0, C: 0, D: 0 }
  for (const m of left) byTier[m.tier] += 1
  return {
    kind: 'auditor.missions_incomplete',
    message: `${left.length} code-auditor mission(s) left unaudited at the ${cutoff} cutoff`,
    detail: { reason: 'auditor_missions_incomplete', cutoff, missions: left.length, byTier },
  }
}
