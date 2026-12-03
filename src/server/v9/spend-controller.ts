/**
 * V10 Phase 2 — Budget-Driven SpendController.
 *
 * Replaces static work-bounded caps (`WAVE2_MAX_ROUNDS = 3`, `$0.25`-spend 12-card Flash lattice) with a
 * budget- and frontier-governed controller across 3 dynamic pools:
 *   - 35% `reasoning`: 4 parallel specialist auditors + Tier-2 stuck-lead escalation (`ProofSynthesizer`)
 *   - 55% `tactical`:  parallel focused lead investigators (pop next lead on confirm/refute)
 *   - 10% `closed_loop`: targeted follow-up pass when >25% USD & wall-clock remain after queue drain
 *
 * Single-profile (Flash-only) fallback widens branch concurrency to 8–12 and reallocates the reasoning share
 * into tactical so the full lead queue drains cleanly instead of stalling early.
 */

/** Feature gate env var for the v10 Lead Market + SpendController path (default-ON; `=0|false|off|no` opts out). */
export const KOVO_V10_LEAD_MARKET_ENV = 'KOVO_V10_LEAD_MARKET'

export type SpendPoolKind = 'reasoning' | 'tactical' | 'closed_loop'

export type SpendStopReason =
  | 'deadline_reached'
  | 'request_budget_reached'
  | 'budget_exhausted'
  | 'spend_target_reached'
  | 'frontier_provably_empty'

export interface SpendPoolAllocation {
  readonly reasoning: number
  readonly tactical: number
  readonly closed_loop: number
}

export interface SpendFrontierSnapshot {
  readonly queuedLeads: number
  readonly inFlightLeads: number
  readonly unresolvedOperations: number
  readonly unresolvedObligations: number
}

export interface SpendControllerInput {
  readonly budgetUsd?: number
  readonly spentUsd?: () => number
  readonly deadlineMs?: number
  readonly startedAtMs?: number
  readonly now?: () => number
  readonly requestBudget?: number
  readonly hasReasoningPool?: boolean
  readonly targetSpendRatio?: number
  readonly closedLoopMinRemainingFraction?: number
  readonly maxClosedLoopPasses?: number
}

export interface SpendStopDecision {
  readonly shouldStop: boolean
  readonly reason: SpendStopReason | null
  readonly spentUsd: number
  readonly budgetUsd: number
  readonly spentFraction: number
  readonly remainingUsdFraction: number
  readonly remainingWallFraction: number
  readonly elapsedMs: number
  readonly requestsUsed: number
  readonly requestBudget: number
  readonly frontierEmpty: boolean
}

export interface SpendControllerTelemetry {
  readonly budgetUsd: number
  readonly spentUsd: number
  readonly targetSpendRatio: number
  readonly hasReasoningPool: boolean
  readonly allocationsUsd: SpendPoolAllocation
  readonly poolSpendUsd: SpendPoolAllocation
  readonly requestsUsed: number
  readonly requestBudget: number
  readonly recommendedConcurrency: number
  readonly closedLoopPasses: number
  readonly stopReason: SpendStopReason | null
  readonly truncated: boolean
  readonly remainingUsdFraction: number
  readonly remainingWallFraction: number
}

export const SPEND_POOL_DEFAULT_SHARES: SpendPoolAllocation = {
  reasoning: 0.35,
  tactical: 0.55,
  closed_loop: 0.10,
}

export const SPEND_TARGET_UTILIZATION_RATIO = 0.65
export const CLOSED_LOOP_MIN_REMAINING_FRACTION = 0.25
export const FLASH_ONLY_MIN_CONCURRENCY = 8
export const FLASH_ONLY_MAX_CONCURRENCY = 12
export const HYBRID_MIN_CONCURRENCY = 4
export const HYBRID_MAX_CONCURRENCY = 8
/** Finite ceiling on closed-loop follow-up passes (each pass is also bounded by USD, wall-clock, abort, and host stop). */
export const MAX_CLOSED_LOOP_PASSES = 24

/** Explicit opt-out values for the certified default-ON v10 feature flags (case/whitespace-insensitive). */
export const DEFAULT_ON_FLAG_OPT_OUT_VALUES: ReadonlySet<string> = new Set(['0', 'false', 'off', 'no'])

/**
 * Shared parser for every certified default-ON v10 flag (lead market, matrix sweep, policy leads, browser discovery):
 * unset/empty/any other value => ON; only an explicit `0|false|off|no` opts out (A/B arms + rollback).
 */
export function isDefaultOnFlagEnabled(raw: string | undefined): boolean {
  return !DEFAULT_ON_FLAG_OPT_OUT_VALUES.has((raw ?? '').trim().toLowerCase())
}

/** Default-ON (Layer 1 + Layer 2 + OSS KVM certified); `KOVO_V10_LEAD_MARKET=0|false|off|no` opts out. */
export function isV10LeadMarketEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  return isDefaultOnFlagEnabled(env[KOVO_V10_LEAD_MARKET_ENV])
}

const finitePositive = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : 0)

export class SpendController {
  readonly budgetUsd: number
  readonly deadlineMs: number
  readonly startedAtMs: number
  readonly requestBudget: number
  readonly hasReasoningPool: boolean
  readonly targetSpendRatio: number
  readonly closedLoopMinRemainingFraction: number
  readonly maxClosedLoopPasses: number

  private readonly now: () => number
  private readonly spentProbe?: () => number
  private readonly poolSpend: { reasoning: number; tactical: number; closed_loop: number } = {
    reasoning: 0,
    tactical: 0,
    closed_loop: 0,
  }
  private requestsUsed = 0
  private closedLoopPasses = 0
  private lastStopReason: SpendStopReason | null = null

  constructor(input: SpendControllerInput = {}) {
    this.now = input.now ?? (() => Date.now())
    this.startedAtMs = typeof input.startedAtMs === 'number' && Number.isFinite(input.startedAtMs)
      ? input.startedAtMs
      : this.now()
    this.budgetUsd = finitePositive(input.budgetUsd)
    this.spentProbe = input.spentUsd
    this.deadlineMs = typeof input.deadlineMs === 'number' && Number.isFinite(input.deadlineMs) ? input.deadlineMs : 0
    this.requestBudget = finitePositive(input.requestBudget)
    this.hasReasoningPool = input.hasReasoningPool !== false
    const rawTarget = finitePositive(input.targetSpendRatio)
    this.targetSpendRatio = rawTarget > 0 && rawTarget <= 1 ? rawTarget : SPEND_TARGET_UTILIZATION_RATIO
    const rawClosedLoop = finitePositive(input.closedLoopMinRemainingFraction)
    this.closedLoopMinRemainingFraction = rawClosedLoop > 0 && rawClosedLoop < 1 ? rawClosedLoop : CLOSED_LOOP_MIN_REMAINING_FRACTION
    const rawPasses = finitePositive(input.maxClosedLoopPasses)
    // Budgeted runs deepen across `maxDynamicRounds()` closed-loop passes (6..24); unbudgeted runs keep a conservative 2.
    this.maxClosedLoopPasses = rawPasses >= 1
      ? Math.min(MAX_CLOSED_LOOP_PASSES, Math.floor(rawPasses))
      : (this.budgetUsd > 0 ? Math.min(MAX_CLOSED_LOOP_PASSES, this.maxDynamicRounds()) : 2)
  }

  /** Pool share fractions: 35/55/10 with a reasoning pool, or 0/90/10 in Flash-only fallback. */
  poolShares(): SpendPoolAllocation {
    if (this.hasReasoningPool) return { ...SPEND_POOL_DEFAULT_SHARES }
    return { reasoning: 0, tactical: 0.90, closed_loop: 0.10 }
  }

  /** USD ceiling assigned to each pool (0 when the run carries no positive USD budget). */
  allocationsUsd(): SpendPoolAllocation {
    const shares = this.poolShares()
    return {
      reasoning: Math.round(this.budgetUsd * shares.reasoning * 1_000_000) / 1_000_000,
      tactical: Math.round(this.budgetUsd * shares.tactical * 1_000_000) / 1_000_000,
      closed_loop: Math.round(this.budgetUsd * shares.closed_loop * 1_000_000) / 1_000_000,
    }
  }

  /** Current total USD spend (max of attributed pool spend and external run spend probe). */
  currentSpentUsd(): number {
    const attributed = this.poolSpend.reasoning + this.poolSpend.tactical + this.poolSpend.closed_loop
    if (!this.spentProbe) return attributed
    try {
      const probed = finitePositive(this.spentProbe())
      return Math.max(attributed, probed)
    } catch {
      return attributed
    }
  }

  /**
   * Pool that actually funds `pool`: Flash-only runs carry no reasoning share (0/90/10), so specialist
   * auditors and Tier-2 `ProofSynthesizer` draw from (and are charged to) the tactical pool instead of a 0-USD ceiling.
   */
  fundingPool(pool: SpendPoolKind): SpendPoolKind {
    return pool === 'reasoning' && !this.hasReasoningPool ? 'tactical' : pool
  }

  /** Attribute spend and request counts to one dynamic pool (reasoning spend lands on tactical in Flash-only runs). */
  recordSpend(pool: SpendPoolKind, usd: number, requests = 0): void {
    const deltaUsd = finitePositive(usd)
    if (deltaUsd > 0) this.poolSpend[this.fundingPool(pool)] += deltaUsd
    const deltaReq = finitePositive(requests)
    if (deltaReq > 0) this.requestsUsed += Math.floor(deltaReq)
  }

  /** Record live wire requests against the optional request budget. */
  recordRequests(count = 1): void {
    const delta = finitePositive(count)
    if (delta > 0) this.requestsUsed += Math.floor(delta)
  }

  /** Remaining USD headroom for a specific pool (`Infinity` when no USD budget is configured). */
  poolRemainingUsd(pool: SpendPoolKind): number {
    if (this.budgetUsd <= 0) return Number.POSITIVE_INFINITY
    const alloc = this.allocationsUsd()[pool]
    return Math.max(0, alloc - this.poolSpend[pool])
  }

  /** Whether `pool` has enough budget headroom for an upcoming call of `estimatedUsd`. */
  canSpendFromPool(pool: SpendPoolKind, estimatedUsd = 0.01): boolean {
    if (this.budgetUsd <= 0) return true
    const totalLeft = Math.max(0, this.budgetUsd - this.currentSpentUsd())
    if (totalLeft < finitePositive(estimatedUsd)) return false
    if (pool === 'reasoning' && !this.hasReasoningPool) return this.poolRemainingUsd('tactical') >= finitePositive(estimatedUsd)
    const poolLeft = this.poolRemainingUsd(pool)
    return poolLeft >= finitePositive(estimatedUsd) || (pool === 'tactical' && !this.hasReasoningPool)
  }

  /** Remaining USD fraction in [0, 1] (`1` when unbounded). */
  remainingUsdFraction(): number {
    if (this.budgetUsd <= 0) return 1
    return Math.max(0, Math.min(1, (this.budgetUsd - this.currentSpentUsd()) / this.budgetUsd))
  }

  /** Remaining wall-clock fraction in [0, 1] (`1` when no deadline is set). */
  remainingWallFraction(): number {
    if (this.deadlineMs <= 0) return 1
    const total = this.deadlineMs - this.startedAtMs
    if (total <= 0) return 0
    return Math.max(0, Math.min(1, (this.deadlineMs - this.now()) / total))
  }

  /**
   * Dynamic branch concurrency:
   *   - Single-profile (Flash-only): widens to 8–12 to drain the lead queue productively instead of stopping at $0.25.
   *   - Hybrid (reasoning + tactical): scales cleanly in 4–8 based on queue depth and budget.
   */
  recommendedConcurrency(queuedLeads: number): number {
    const queue = Math.max(1, Number.isFinite(queuedLeads) ? Math.floor(queuedLeads) : 1)
    if (!this.hasReasoningPool) {
      const budgetBoost = this.budgetUsd >= 10 ? 2 : this.budgetUsd >= 5 ? 1 : 0
      const desired = Math.min(FLASH_ONLY_MAX_CONCURRENCY, Math.max(FLASH_ONLY_MIN_CONCURRENCY, Math.ceil(queue / 2) + budgetBoost))
      return Math.max(FLASH_ONLY_MIN_CONCURRENCY, Math.min(FLASH_ONLY_MAX_CONCURRENCY, desired))
    }
    const desired = Math.min(HYBRID_MAX_CONCURRENCY, Math.max(HYBRID_MIN_CONCURRENCY, Math.ceil(queue / 3)))
    return Math.max(HYBRID_MIN_CONCURRENCY, Math.min(HYBRID_MAX_CONCURRENCY, desired))
  }

  /** Dynamic continuation round limit (replaces fixed `WAVE2_MAX_ROUNDS = 3` in Lead Market mode). */
  maxDynamicRounds(): number {
    if (this.budgetUsd <= 0) return 8
    return Math.max(6, Math.min(24, Math.ceil(this.budgetUsd * 2)))
  }

  /** Evaluate the budget / deadline / request-cap / provably-empty-frontier stop predicate. */
  evaluateStop(frontier?: SpendFrontierSnapshot): SpendStopDecision {
    const now = this.now()
    const elapsedMs = Math.max(0, now - this.startedAtMs)
    const spentUsd = this.currentSpentUsd()
    const spentFraction = this.budgetUsd > 0 ? spentUsd / this.budgetUsd : 0
    const remainingUsdFraction = this.remainingUsdFraction()
    const remainingWallFraction = this.remainingWallFraction()
    const frontierEmpty = frontier !== undefined
      && frontier.queuedLeads <= 0
      && frontier.inFlightLeads <= 0
      && frontier.unresolvedOperations <= 0
      && frontier.unresolvedObligations <= 0

    let reason: SpendStopReason | null = null
    if (this.deadlineMs > 0 && now >= this.deadlineMs) reason = 'deadline_reached'
    else if (this.requestBudget > 0 && this.requestsUsed >= this.requestBudget) reason = 'request_budget_reached'
    else if (this.budgetUsd > 0 && spentUsd >= this.budgetUsd) reason = 'budget_exhausted'
    else if (this.budgetUsd > 0 && spentUsd >= this.budgetUsd * this.targetSpendRatio) reason = 'spend_target_reached'
    else if (frontierEmpty) reason = 'frontier_provably_empty'

    if (reason !== null) this.lastStopReason = reason
    return {
      shouldStop: reason !== null,
      reason,
      spentUsd,
      budgetUsd: this.budgetUsd,
      spentFraction,
      remainingUsdFraction,
      remainingWallFraction,
      elapsedMs,
      requestsUsed: this.requestsUsed,
      requestBudget: this.requestBudget,
      frontierEmpty,
    }
  }

  /** True when primary queue is drained and >25% USD & wall-clock remain for a closed-loop follow-up pass. */
  shouldEnterClosedLoop(frontier: SpendFrontierSnapshot): boolean {
    if (this.closedLoopPasses >= this.maxClosedLoopPasses) return false
    if (frontier.queuedLeads > 0 || frontier.inFlightLeads > 0) return false
    const stop = this.evaluateStop({ ...frontier, unresolvedOperations: Math.max(1, frontier.unresolvedOperations) })
    if (stop.shouldStop) return false
    return stop.remainingUsdFraction > this.closedLoopMinRemainingFraction
      && stop.remainingWallFraction > this.closedLoopMinRemainingFraction
      && this.canSpendFromPool('closed_loop', 0.01)
  }

  /** Mark entry into a closed-loop follow-up pass. */
  noteClosedLoopPass(): number {
    this.closedLoopPasses += 1
    return this.closedLoopPasses
  }

  /** Structured telemetry summary for run events and diagnostics (never secrets). */
  snapshot(queuedLeads = 0): SpendControllerTelemetry {
    return {
      budgetUsd: this.budgetUsd,
      spentUsd: Math.round(this.currentSpentUsd() * 1_000_000) / 1_000_000,
      targetSpendRatio: this.targetSpendRatio,
      hasReasoningPool: this.hasReasoningPool,
      allocationsUsd: this.allocationsUsd(),
      poolSpendUsd: {
        reasoning: Math.round(this.poolSpend.reasoning * 1_000_000) / 1_000_000,
        tactical: Math.round(this.poolSpend.tactical * 1_000_000) / 1_000_000,
        closed_loop: Math.round(this.poolSpend.closed_loop * 1_000_000) / 1_000_000,
      },
      requestsUsed: this.requestsUsed,
      requestBudget: this.requestBudget,
      recommendedConcurrency: this.recommendedConcurrency(queuedLeads),
      closedLoopPasses: this.closedLoopPasses,
      stopReason: this.lastStopReason,
      truncated: this.lastStopReason !== null && this.lastStopReason !== 'frontier_provably_empty',
      remainingUsdFraction: this.remainingUsdFraction(),
      remainingWallFraction: this.remainingWallFraction(),
    }
  }
}
