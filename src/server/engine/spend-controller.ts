/**
 * V10 Phase 2 — Budget-Driven SpendController.
 *
 * Budget- and frontier-governed controller (v11 Move 3a: zero arbitrary halts). The run stops ONLY on the operator's
 * explicit budgets (`--budget-usd`, `--budget-requests`, `--timeout-sec` deadline), host stop / abort, a provably
 * exhausted turn driver, or a provably exhausted frontier — never on a spend-target ratio, a per-pool share, a
 * closed-loop pass count, or a remaining-fraction floor. Pool attribution (35/55/10 reasoning / tactical / closed_loop,
 * or 0/90/10 Flash-only) is telemetry only: any pool may spend while the run-wide USD budget has headroom.
 *
 * Single-profile (Flash-only) runs widen branch concurrency to 8–12 so the lead queue drains in parallel.
 */

/** Feature gate env var for the v10 Lead Market + SpendController path (default-ON; `=0|false|off|no` opts out). */
export const KOVO_V10_LEAD_MARKET_ENV = 'KOVO_V10_LEAD_MARKET'

export type SpendPoolKind = 'reasoning' | 'tactical' | 'closed_loop'

export type SpendStopReason =
  | 'deadline_reached'
  | 'request_budget_reached'
  | 'budget_exhausted'
  | 'frontier_provably_empty'
  | 'aborted'
  | 'host_stop'
  | 'turn_driver_exhausted'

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
  readonly hasReasoningPool: boolean
  readonly allocationsUsd: SpendPoolAllocation
  readonly poolSpendUsd: SpendPoolAllocation
  readonly requestsUsed: number
  readonly requestBudget: number
  readonly recommendedConcurrency: number
  readonly closedLoopPasses: number
  readonly stopReason: SpendStopReason | null
  /** Short secret-free detail for host stops (e.g. the host's stop label); absent for budget / frontier stops. */
  readonly stopDetail?: string
  readonly truncated: boolean
  readonly remainingUsdFraction: number
  readonly remainingWallFraction: number
}

export const SPEND_POOL_DEFAULT_SHARES: SpendPoolAllocation = {
  reasoning: 0.35,
  tactical: 0.55,
  closed_loop: 0.10,
}

export const FLASH_ONLY_MIN_CONCURRENCY = 8
export const FLASH_ONLY_MAX_CONCURRENCY = 12
export const HYBRID_MIN_CONCURRENCY = 4
export const HYBRID_MAX_CONCURRENCY = 8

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
  private lastStopDetail: string | undefined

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
  }

  /** Pool share fractions: 35/55/10 with a reasoning pool, or 0/90/10 in Flash-only fallback. */
  poolShares(): SpendPoolAllocation {
    if (this.hasReasoningPool) return { ...SPEND_POOL_DEFAULT_SHARES }
    return { reasoning: 0, tactical: 0.90, closed_loop: 0.10 }
  }

  /** Telemetry-only USD attribution target per pool (0 when the run carries no positive USD budget); never a ceiling. */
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

  /**
   * Whether an upcoming call of `estimatedUsd` fits the run-wide USD budget. Pool shares never gate spend (a drained
   * `reasoning` / `closed_loop` attribution target must not starve hunters or escalations while the run has headroom).
   */
  canSpendFromPool(_pool: SpendPoolKind, estimatedUsd = 0.01): boolean {
    if (this.budgetUsd <= 0) return true
    return Math.max(0, this.budgetUsd - this.currentSpentUsd()) >= finitePositive(estimatedUsd)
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

  /** Evaluate the operator budget (USD / requests / deadline) and provably-empty-frontier stop predicate. */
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
    else if (frontierEmpty) reason = 'frontier_provably_empty'

    if (reason !== null) this.noteStop(reason)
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

  /**
   * True when the primary queue drained but operator budget remains: the caller keeps working the uncovered frontier
   * (it exits on its own when a pass adds zero new work = provable frontier exhaustion). No pass cap, no fraction floor.
   */
  shouldEnterClosedLoop(frontier: SpendFrontierSnapshot): boolean {
    if (frontier.queuedLeads > 0 || frontier.inFlightLeads > 0) return false
    return !this.evaluateStop({ ...frontier, unresolvedOperations: Math.max(1, frontier.unresolvedOperations) }).shouldStop
      && this.canSpendFromPool('closed_loop', 0.01)
  }

  /** Record the exact reason the run stopped (first terminal reason wins; host stops carry a short detail label). */
  noteStop(reason: SpendStopReason, detail?: string): void {
    if (this.lastStopReason !== null && this.lastStopReason !== 'frontier_provably_empty') return
    this.lastStopReason = reason
    this.lastStopDetail = detail ? detail.slice(0, 120) : undefined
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
      ...(this.lastStopDetail ? { stopDetail: this.lastStopDetail } : {}),
      truncated: this.lastStopReason !== null && this.lastStopReason !== 'frontier_provably_empty',
      remainingUsdFraction: this.remainingUsdFraction(),
      remainingWallFraction: this.remainingWallFraction(),
    }
  }
}
