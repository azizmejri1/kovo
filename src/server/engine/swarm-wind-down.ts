/**
 * Swarm wind-down + Exploit Blueprint signal-density queue (white-box wall-clock / budget recovery).
 *
 * Two host primitives the `SwarmCoordinator` drives so a wall-clock / USD cutoff never silently loses the run's
 * highest-value queued work:
 *
 *   - `BlueprintUnitQueue` replaces the FIFO `bp/*` queue: the next unit served is the one with the best CVSS potential
 *     tier (`rankBlueprintByImpact`: severity band of the class, then pre-auth reach), then the highest expected signal
 *     density (a never-verified endpoint first, then a never-verified vulnerability class), while blueprints on an
 *     endpoint a hunter already verified WITHOUT a kernel confirmation (refuted) or that already confirmed rank last.
 *     Ties keep emission order (the auditor streams highest-risk first).
 *   - `swarmWindDownTrigger` latches a soft wind-down once the run's elapsed wall-clock or spent USD crosses
 *     `SWARM_WIND_DOWN_BUDGET_FRACTION`: the Code Auditor stops exploring, flushes its pending high-confidence blueprints
 *     and hands off to live verification, so blueprints are verified before the cutoff instead of dropped with the queue.
 */
import { SWARM_HUNTER_WIND_DOWN_RUN_FRACTION } from '../core/budgets/run-safety-budgets-swarm.ts'
import type { SwarmExploitBlueprint, SwarmWorkUnit } from './swarm-blackboard.ts'
import type { SwarmRunResult } from './swarm-coordinator.ts'
import {
  cvssPotentialTier,
  rankBlueprintByImpact,
  type BlueprintImpactKey,
} from './swarm-impact-rank.ts'
import type { SwarmWorkerSummary } from './swarm-worker.ts'

/** Share of the run's wall-clock / USD budget after which the swarm winds down (flush + verify, no new exploration). */
export const SWARM_WIND_DOWN_BUDGET_FRACTION = 0.8
// kovo-cap: wall-clock tail bound; exploration never freezes for more than the final 3 minutes of a run window
export const SWARM_WIND_DOWN_MAX_TAIL_MS = 180_000

/**
 * Pure: the wall-clock share at which a `windowMs` run winds down — `max(0.8 * window, window - 3m) / window`. Short
 * (<= 15m) runs keep the `0.8` fraction; on 30m / 60m runs the tail is bounded to the final 3 minutes instead of
 * freezing exploration for 6m / 12m.
 */
export function boundedWindDownFraction(
  windowMs: number,
  base = SWARM_WIND_DOWN_BUDGET_FRACTION,
): number {
  if (!Number.isFinite(windowMs) || windowMs <= 0) return base
  return Math.max(windowMs * base, windowMs - SWARM_WIND_DOWN_MAX_TAIL_MS) / windowMs
}

/** Run-level budget consumption the coordinator polls (each share is `null` when the run has no such budget). */
export interface SwarmRunProgress {
  /** Elapsed share of the run wall-clock window (`(now - start) / (deadline - start)`). */
  readonly wallClock: number | null
  /** Spent share of the run USD budget. */
  readonly spend: number | null
  /** Bounded-tail wall-clock threshold; present only when it lifts the threshold above the base fraction (> 15m runs). */
  readonly wallClockThreshold?: number
  /** Absolute burn sample (burn-rate pool pacer input); present only when the run has a wall-clock window. */
  readonly burn?: SwarmBurnSample
}

/** Absolute spend / clock of the run (`resolveBurnRatePoolWidth` input). */
export interface SwarmBurnSample {
  readonly spentUsd: number
  readonly elapsedMs: number
  readonly windowMs: number
  readonly budgetUsd?: number
}

export type SwarmWindDownTrigger = 'wall_clock' | 'spend'

export interface SwarmWindDownState {
  readonly trigger: SwarmWindDownTrigger
  /** The triggering budget share at entry (rounded to 3 decimals for telemetry). */
  readonly fraction: number
  readonly threshold: number
}

const finiteShare = (value: number | null | undefined): number | null =>
  typeof value === 'number' && Number.isFinite(value) ? Math.max(0, value) : null

/** Pure: the run's budget consumption from its clock / USD seams (absent or degenerate budgets => `null`). */
export function resolveSwarmRunProgress(input: {
  readonly nowMs: number
  readonly runStartedAtMs?: number | undefined
  readonly deadlineMs?: number | undefined
  readonly budgetUsd?: number | undefined
  readonly spentUsd?: number | undefined
}): SwarmRunProgress {
  const { nowMs, runStartedAtMs: start, deadlineMs: deadline, budgetUsd, spentUsd } = input
  const window = start !== undefined && deadline !== undefined ? deadline - start : 0
  const wallClock = window > 0 && start !== undefined ? finiteShare((nowMs - start) / window) : null
  const spend =
    budgetUsd !== undefined && budgetUsd > 0 && spentUsd !== undefined
      ? finiteShare(spentUsd / budgetUsd)
      : null
  const tail = boundedWindDownFraction(window)
  const burn: SwarmBurnSample | null =
    window > 0 && start !== undefined
      ? {
          spentUsd: spentUsd !== undefined && Number.isFinite(spentUsd) ? Math.max(0, spentUsd) : 0,
          elapsedMs: Math.max(0, nowMs - start),
          windowMs: window,
          ...(budgetUsd !== undefined && budgetUsd > 0 ? { budgetUsd } : {}),
        }
      : null
  return {
    wallClock,
    spend,
    ...(tail > SWARM_WIND_DOWN_BUDGET_FRACTION ? { wallClockThreshold: tail } : {}),
    ...(burn ? { burn } : {}),
  }
}

/**
 * Pure: the run-elapsed fraction fed to the active-hunter turn-lease wind-down preemption (`evaluateTurnLease`). The
 * wall-clock share is rescaled so the bounded-tail threshold (`wallClockThreshold`, > 15m runs) lands exactly on
 * `SWARM_HUNTER_WIND_DOWN_RUN_FRACTION` (active hunters are preempted together with the swarm wind-down, never minutes
 * earlier); spend counts as-is. `null` when the run has neither budget.
 */
export function hunterWindDownFraction(progress: SwarmRunProgress): number | null {
  const wall = finiteShare(progress.wallClock)
  const bar = Math.max(
    SWARM_WIND_DOWN_BUDGET_FRACTION,
    finiteShare(progress.wallClockThreshold) ?? 0,
  )
  const scaledWall = wall === null ? null : (wall / bar) * SWARM_HUNTER_WIND_DOWN_RUN_FRACTION
  const spend = finiteShare(progress.spend)
  if (scaledWall === null) return spend
  return spend === null ? scaledWall : Math.max(scaledWall, spend)
}

/** Wrap-up notice injected into a preempted hunter's final turn (finish in-flight verification, start nothing new). */
export const HUNTER_WIND_DOWN_NOTICE =
  'RUN WIND-DOWN: this is your final turn. Start no new exploration. Call verify_finding now for every anomaly you ' +
  'already observed (cite its scriptRunId or exchangeIds), then call complete().'

/** Pure: the most-consumed budget at or past `threshold`, or `null` while every budget is below it. */
export function swarmWindDownTrigger(
  progress: SwarmRunProgress,
  threshold: number = SWARM_WIND_DOWN_BUDGET_FRACTION,
): SwarmWindDownState | null {
  // The wall clock honors the bounded tail (never a longer freeze than `SWARM_WIND_DOWN_MAX_TAIL_MS`); spend does not.
  const tail = finiteShare(progress.wallClockThreshold)
  const candidates: Array<[SwarmWindDownTrigger, number | null, number]> = [
    ['wall_clock', finiteShare(progress.wallClock), Math.max(threshold, tail ?? 0)],
    ['spend', finiteShare(progress.spend), threshold],
  ]
  let best: SwarmWindDownState | null = null
  for (const [trigger, share, bar] of candidates) {
    if (share === null || share < bar || (best && share <= best.fraction)) continue
    best = { trigger, fraction: Math.round(share * 1000) / 1000, threshold: bar }
  }
  return best
}

/** Concise wind-down notice injected into the Code Auditor's next live turn. */
export function renderAuditorWindDownNotice(state: SwarmWindDownState): string {
  const pct = Math.round(state.fraction * 100)
  const budget = state.trigger === 'wall_clock' ? 'wall clock' : 'USD budget'
  return (
    `RUN WIND-DOWN (${pct}% of the ${budget} used): stop exploring. In this turn, emit_blueprint every pending ` +
    'high-confidence lead you have already traced (highest-risk first) so live hunters verify it before the cutoff, ' +
    'then call complete(). A wind-down turn that emits no new blueprint ends the audit.'
  )
}

interface QueuedBlueprint {
  readonly unit: SwarmWorkUnit
  readonly endpoint: string
  readonly vulnClass: string
  /** CVSS potential tier (`cvssPotentialTier`; 0 = best). */
  readonly tier: number
  readonly seq: number
}

/** Verification outcome of one launched blueprint unit. */
export type BlueprintVerificationOutcome = 'confirmed' | 'refuted' | 'inconclusive'

/**
 * A kernel confirmation wins; a `bp/*` unit settles `refuted` ONLY on a genuine target-behavior denial its Turn-0 receipt
 * or hunter recorded (`blueprintRefutation`: HTTP 401 / 403, GraphQL `FORBIDDEN`, refuted-class reject code). A stall,
 * a turn ceiling, a self-`complete()` without denial evidence, or a run stop is `inconclusive` (never Gate A damping).
 */
export function blueprintVerificationOutcome(
  summary: Pick<SwarmWorkerSummary, 'stopReason' | 'confirmedFindings' | 'blueprintRefutation'>,
): BlueprintVerificationOutcome {
  if (summary.confirmedFindings > 0) return 'confirmed'
  return summary.blueprintRefutation ? 'refuted' : 'inconclusive'
}

/** Snapshot of the queue's verification accounting (telemetry, never raw blueprint text). */
export interface BlueprintQueueStats {
  readonly queued: number
  readonly launched: number
  readonly confirmed: number
  readonly refuted: number
  readonly inconclusive: number
}

/**
 * Impact-first priority queue of streamed `bp/*` units (`rankBlueprintByImpact`). Unsettled endpoints serve by CVSS
 * potential tier, then signal density: a never-verified endpoint with a never-verified vulnerability class, a
 * never-verified endpoint, a never-verified class, any other unverified endpoint; then an endpoint that already
 * confirmed, and finally an endpoint a hunter already refuted. Ties keep FIFO.
 */
export class BlueprintUnitQueue {
  private readonly queue: QueuedBlueprint[] = []
  private readonly byModule = new Map<string, { endpoint: string; vulnClass: string }>()
  private readonly launchedEndpoints = new Set<string>()
  private readonly launchedClasses = new Set<string>()
  private readonly confirmedEndpoints = new Set<string>()
  private readonly refutedEndpoints = new Set<string>()
  private readonly counts = { launched: 0, confirmed: 0, refuted: 0, inconclusive: 0 }
  private seq = 0

  get length(): number {
    return this.queue.length
  }

  push(
    unit: SwarmWorkUnit,
    blueprint?: Pick<
      SwarmExploitBlueprint,
      'method' | 'endpoint' | 'vulnClass' | 'oracleId' | 'authGap'
    >,
  ): void {
    const endpoint = blueprint
      ? `${unit.origin} ${blueprint.method.toUpperCase()} ${blueprint.endpoint}`
      : unit.claimKey
    const vulnClass = blueprint?.vulnClass ?? (unit.module.split('/')[2] || unit.module)
    this.byModule.set(unit.claimKey, { endpoint, vulnClass })
    const tier = cvssPotentialTier(blueprint ?? { vulnClass })
    this.queue.push({ unit, endpoint, vulnClass, tier, seq: this.seq++ })
  }

  private rank(b: QueuedBlueprint): number {
    if (this.refutedEndpoints.has(b.endpoint)) return 5
    if (this.confirmedEndpoints.has(b.endpoint)) return 4
    const freshEndpoint = !this.launchedEndpoints.has(b.endpoint)
    const freshClass = !this.launchedClasses.has(b.vulnClass)
    if (freshEndpoint && freshClass) return 0
    if (freshEndpoint) return 1
    return freshClass ? 2 : 3
  }

  /** Index + signal-density rank of the unit `take()` would serve next (`idx: -1` when empty); ties keep FIFO. */
  private bestIndex(): { readonly idx: number; readonly rank: number } {
    let idx = -1
    let best: BlueprintImpactKey | null = null
    for (let i = 0; i < this.queue.length; i += 1) {
      const b = this.queue[i]!
      const key: BlueprintImpactKey = { novelty: this.rank(b), tier: b.tier, seq: b.seq }
      if (best === null || rankBlueprintByImpact(key, best) < 0) {
        best = key
        idx = i
      }
    }
    return { idx, rank: best?.novelty ?? Number.POSITIVE_INFINITY }
  }

  /** The unit `take()` would serve next (not removed), `undefined` when empty. */
  peek(): SwarmWorkUnit | undefined {
    const { idx } = this.bestIndex()
    return idx < 0 ? undefined : this.queue[idx]!.unit
  }

  /** Signal-density rank of the unit `take()` serves next (0 = fresh endpoint + class), `null` when empty. */
  peekBestRank(): number | null {
    const { idx, rank } = this.bestIndex()
    return idx < 0 ? null : rank
  }

  /** Serve (and mark launched) the highest signal-density unit. */
  take(): SwarmWorkUnit | undefined {
    const { idx: bestIdx } = this.bestIndex()
    if (bestIdx < 0) return undefined
    const [picked] = this.queue.splice(bestIdx, 1)
    this.launchedEndpoints.add(picked!.endpoint)
    this.launchedClasses.add(picked!.vulnClass)
    this.counts.launched += 1
    return picked!.unit
  }

  /** Feed a finished blueprint hunter's outcome back into the ranking (no-op for non-blueprint claim keys). */
  recordOutcome(claimKey: string, outcome: BlueprintVerificationOutcome): void {
    const meta = this.byModule.get(claimKey)
    if (!meta) return
    this.counts[outcome] += 1
    if (outcome === 'confirmed') this.confirmedEndpoints.add(meta.endpoint)
    else if (outcome === 'refuted' && !this.confirmedEndpoints.has(meta.endpoint))
      this.refutedEndpoints.add(meta.endpoint)
  }

  /** Drop every queued unit; returns how many were dropped (the caller accounts for them in telemetry). */
  clear(): number {
    const dropped = this.queue.length
    this.queue.length = 0
    return dropped
  }

  stats(): BlueprintQueueStats {
    return { queued: this.queue.length, ...this.counts }
  }
}

/**
 * Pure: the run-metrics `swarm` projection (`v9.option7.completed` detail). Lives beside the wind-down state so every
 * `SwarmRunResult` field the run summary reports (wind-down + blueprint verification accounting included) is projected
 * in one tested place instead of being dropped by a field-by-field copy at the call site.
 */
export function projectSwarmRunMetrics(swarm: SwarmRunResult) {
  return {
    workers: swarm.workers.length,
    turnsUsed: swarm.turnsUsed,
    durableTranscriptTurns: swarm.durableTranscriptTurns,
    transcriptInvariantOk: swarm.transcriptInvariantOk,
    siblingSweepsSpawned: swarm.siblingSweepsSpawned,
    originsVisited: swarm.originsVisited,
    originsQuarantined: swarm.originsQuarantined,
    peakConcurrency: swarm.peakConcurrency,
    codeAuditor: swarm.codeAuditor,
    blueprintUnits: swarm.blackboard.blueprints,
    blueprintsTruncated: swarm.blackboard.truncated.blueprints ?? 0,
    windDown: swarm.windDown,
    blueprintVerification: swarm.blueprintVerification,
  }
}
