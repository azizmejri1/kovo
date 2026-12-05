/**
 * Dispatch planning primitives for the exec scheduler (split out of `exec-dispatch.ts`, which
 * re-exports every public name here): the frontier wave controller, the structured dispatch
 * funnel, dependency/origin blocking, multi-trial expansion, and the stop/breaker policies.
 */
import { defaultWorkerConcurrency } from '../../../domain.ts'
import type { HostTier } from '../../runtime/agent/agent-session.ts'
import {
  CapabilityLedger,
  type NegativeEdge as LedgerNegativeEdge,
  type NegativeEdgeReason as LedgerNegativeEdgeReason,
} from '../../capability-ledger.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/index.ts'
import {
  FrontierScheduler,
  MAX_CHAIN_DEPTH,
  MIN_CHAIN_DEPTH,
  computeNegativeEdgeKey,
  type AttemptUpdateResult,
  type DiscoverySurfaceCandidate,
  type FrontierBranch,
  type FrontierSchedulerOptions,
  type FrontierWasteTelemetry,
  type NegativeEdgeRecord,
  type PivotAttemptOutcome,
  type RouteSweepCandidate,
  type VerifiedHopReceiptEvent,
  type WaveProgressDecision,
  type WaveQuotaConfig,
  type WaveSelectionResult,
} from '../../frontier-scheduler.ts'
import { isTerminalStepStatus, stepBlocksDependent } from '../../../step-status.ts'
import type { ChainStep, Run } from '../../store.ts'
import { isSingleRouteHrcStub } from '../planner/greybox-coverage.ts'
import type {
  DispatchFunnelCountKey,
  DispatchFunnelCounts,
  DispatchFunnelStep,
  DispatchLane,
  DispatchLaneStep,
  DispatchStopEvaluation,
  DispatchStopReason,
  MultiTrialExpansion,
  TypedStepDispatchMeta,
} from './exec-dispatch-types.ts'

export interface FrontierWaveControllerOptions extends FrontierSchedulerOptions {
  ledger?: CapabilityLedger | null
}

function toLedgerNegativeReason(
  reason: PivotAttemptOutcome['failureReason'],
): LedgerNegativeEdgeReason {
  if (
    reason === 'control_blocked_cleanly' ||
    reason === 'decoy_guard_verified' ||
    reason === 'invariant_enforced_hardened'
  ) {
    return reason
  }
  return 'invariant_enforced_hardened'
}

/**
 * v8 M3 wave-progression controller binding `FrontierScheduler` to `CapabilityLedger`:
 *  - Syncs pruned negative edges from SQLite WAL `CapabilityLedger` before wave selection so
 *    dead-end `(preconditionCapIds, targetSurfaceKey, hypothesisClass)` tuples are never re-probed.
 *  - Records 2-strike dead-end pruning directly as negative edges in `CapabilityLedger`.
 *  - Emits strictly `<= 2 KB` pre-hydrated hop-checkpoint briefs on depth `>= 2` assignments.
 *  - Evaluates frontier-progress termination so waves continue whenever a host-verified
 *    `HopReceipt` expands tenant/role/service/surface reach even before terminal confirmation.
 */
export class FrontierWaveController {
  readonly scheduler: FrontierScheduler
  readonly ledger: CapabilityLedger | null

  constructor(options: FrontierWaveControllerOptions = {}) {
    this.scheduler = new FrontierScheduler(options)
    this.ledger = options.ledger ?? null
    this.syncNegativeEdgesFromLedger()
  }

  /** Pull every pruned negative edge from `CapabilityLedger` into `FrontierScheduler`. */
  syncNegativeEdgesFromLedger(): number {
    if (!this.ledger) return 0
    const pruned = this.ledger.listNegativeEdges({ prunedOnly: true })
    if (!pruned.length) return 0
    const records: NegativeEdgeRecord[] = pruned.map(neg => ({
      negativeEdgeKey: computeNegativeEdgeKey(
        neg.preconditionCapIds,
        neg.targetSurfaceKey,
        neg.hypothesisClass,
      ),
      branchKey: `ledger:${neg.preconditionKey}`,
      preconditionCapIds: [...neg.preconditionCapIds],
      targetSurfaceKey: neg.targetSurfaceKey,
      hypothesisClass: neg.hypothesisClass,
      reason: neg.reason,
      failedAttempts: neg.attemptCount,
      falsifiedByExchangeIds: [...neg.falsifiedByExchangeIds],
      recordedAtWave: 0,
    }))
    this.scheduler.seedNegativeEdges(records)
    return records.length
  }

  admitBranch(branch: FrontierBranch): boolean {
    this.syncNegativeEdgesFromLedger()
    return this.scheduler.admitBranch(branch)
  }

  admitBranches(branches: readonly FrontierBranch[]): number {
    this.syncNegativeEdgesFromLedger()
    return this.scheduler.admitBranches(branches)
  }

  /**
   * Single-authority admission helper for Wave-1, runtime chain, and hop-continuation steps:
   * constructs a normalized `FrontierBranch`, syncs pruned negative edges from `CapabilityLedger`,
   * and routes admission strictly through `this.admitBranch(...)`.
   */
  admitStepBranch(input: {
    branchKey: string
    parentBranchKey?: string | null
    depth?: number
    origin: string
    endpoint: string
    method?: string
    surface?: FrontierBranch['nextTarget']['surface']
    hypothesisClass: string
    goalSummary: string
    capabilityId?: string
    preconditionCapIds?: readonly string[]
    verifiedHops?: FrontierBranch['verifiedHops']
    feasibilityProb?: number
    terminalImpactWeight?: number
    surfaceNovelty?: number
    waveNo?: number
  }): { admitted: boolean; branchKey: string } {
    const cleanOrigin = (input.origin || 'unknown').trim() || 'unknown'
    const cleanEndpoint = normalizeEndpointTemplate((input.endpoint || '/').trim() || '/')
    const surface = input.surface ?? 'http'
    const depth = Math.max(MIN_CHAIN_DEPTH, Math.min(MAX_CHAIN_DEPTH, Math.floor(input.depth ?? 1)))
    const waveNo = Math.max(1, Math.floor(input.waveNo ?? 1))
    const verifiedHops: FrontierBranch['verifiedHops'] =
      input.verifiedHops && input.verifiedHops.length > 0
        ? input.verifiedHops
        : (input.preconditionCapIds?.length
            ? input.preconditionCapIds
            : input.capabilityId
              ? [input.capabilityId]
              : []
          ).map((capId, idx) => ({
            hopIndex: idx + 1,
            hopReceiptId: `seed:${capId}`,
            capabilityId: capId,
            kind: 'state_handle' as const,
            surface,
            serviceOrigin: cleanOrigin,
            tenantScope: 'observed',
            actorPersona: 'worker',
            endpoint: cleanEndpoint,
          }))
    const branch: FrontierBranch = {
      branchKey: input.branchKey,
      ...(input.parentBranchKey ? { parentBranchKey: input.parentBranchKey } : {}),
      depth,
      verifiedHops,
      nextTarget: {
        targetSurfaceKey: `${cleanOrigin}|${surface}|${cleanEndpoint}`,
        surface,
        serviceOrigin: cleanOrigin,
        endpoint: cleanEndpoint,
        ...(input.method ? { method: input.method.toUpperCase() } : {}),
        hypothesisClass: (input.hypothesisClass || 'unknown').trim() || 'unknown',
        goalSummary: input.goalSummary.slice(0, 180),
      },
      feasibilityProb: Math.max(0.05, Math.min(1, input.feasibilityProb ?? 0.65)),
      terminalImpactWeight: Math.max(0.1, Math.min(1, input.terminalImpactWeight ?? 0.75)),
      surfaceNovelty: Math.max(0.05, Math.min(1, input.surfaceNovelty ?? 0.8)),
      attemptsOnBranch: 0,
      consecutiveFailedAttempts: 0,
      lane: 'partial_chain',
      createdWave: waveNo,
      lastUpdatedWave: waveNo,
    }
    const admitted = this.admitBranch(branch)
    return { admitted, branchKey: branch.branchKey }
  }

  addDiscoverySurface(candidate: DiscoverySurfaceCandidate): void {
    this.scheduler.addDiscoverySurface(candidate)
  }

  addRouteSweepCandidate(candidate: RouteSweepCandidate): void {
    this.scheduler.addRouteSweepCandidate(candidate)
  }

  selectNextWave(waveCapacity: number, quotaOverride?: WaveQuotaConfig): WaveSelectionResult {
    this.syncNegativeEdgesFromLedger()
    return this.scheduler.selectNextWaveAssignments(waveCapacity, quotaOverride)
  }

  /**
   * Record a pivot attempt outcome in `FrontierScheduler` and persist failure strikes / 2-strike
   * pruning into `CapabilityLedger` as negative edges so sibling workers skip the dead end.
   */
  recordPivotOutcome(
    outcome: PivotAttemptOutcome,
  ): AttemptUpdateResult & { ledgerNegativeEdge?: LedgerNegativeEdge } {
    const branchBefore = this.scheduler.getBranch(outcome.branchKey)
    const result = this.scheduler.recordAttemptOutcome(outcome)
    let ledgerNegativeEdge: LedgerNegativeEdge | undefined
    if (this.ledger && outcome.status === 'failed') {
      const capIds = branchBefore?.verifiedHops.map(h => h.capabilityId).filter(Boolean) ?? []
      const preconditionCapIds = capIds.length > 0 ? capIds : [`branch:${outcome.branchKey}`]
      const hypothesisClass =
        outcome.hypothesisClass ?? branchBefore?.nextTarget.hypothesisClass ?? 'unknown'
      const exchanges = outcome.falsifiedByExchangeIds?.length
        ? outcome.falsifiedByExchangeIds
        : [`ex_strike_${outcome.waveNo ?? 0}_${outcome.branchKey}`]
      ledgerNegativeEdge = this.ledger.recordNegativeEdge({
        preconditionCapIds,
        targetSurfaceKey: outcome.targetSurfaceKey,
        hypothesisClass,
        falsifiedByExchangeIds: exchanges,
        reason: toLedgerNegativeReason(outcome.failureReason),
        forcePrune: result.pruned,
        notes: result.pruned
          ? `Pruned after ${this.scheduler.strikeLimit}-strike dead-end stagnation on ${outcome.branchKey}.`
          : `Failed pivot attempt (${result.reason}) on ${outcome.branchKey}.`,
      })
    }
    return { ...result, ...(ledgerNegativeEdge ? { ledgerNegativeEdge } : {}) }
  }

  evaluateWaveProgress(input: {
    completedAssignments: number
    confirmedCompositeReceipts?: readonly string[]
    verifiedHopReceipts?: readonly VerifiedHopReceiptEvent[]
    pendingAsyncOrOob?: number
    budgetUsdSpent?: number
    budgetUsdLimit?: number
    elapsedMs?: number
    maxDurationMs?: number
    requestsSpent?: number
    agentRequestBudget?: number
    coverageSettledCount?: number
  }): WaveProgressDecision {
    return this.scheduler.evaluateWaveProgress(input)
  }

  getTelemetry(): FrontierWasteTelemetry {
    return this.scheduler.getTelemetry()
  }
}

export function computeMultiTrialFanout(
  run: Pick<Run, 'multiTrialEnabled' | 'workerConcurrency'>,
  step: Pick<ChainStep, 'priority' | 'dependsOnFactIds' | 'trialGroupId'>,
  highSignalFactIds?: ReadonlySet<string>,
): number {
  if (step.trialGroupId) return 1
  if (run.multiTrialEnabled === false) return 1
  const concurrencyCap = Math.max(1, run.workerConcurrency || defaultWorkerConcurrency)
  const linkedHighSignal = step.dependsOnFactIds.some(id => highSignalFactIds?.has(id))
  // E1 pacing: at most ONE duplicate trial upfront; retries/continuations handle failures.
  if (step.priority >= 88 || linkedHighSignal) return Math.min(2, concurrencyCap)
  return 1
}

// ============================================================================
// v7 dispatch funnel — structured coverage accounting
//
// The v7 coverage defect was invisible in logs: the planner reported "added N steps" while the
// scheduler dispatched far fewer, because planned → enqueued → ready → dispatched is a funnel and
// every stage can silently drop work. These helpers make the funnel a structured object (never
// derived from log text) and pin the two product invariants:
//
//   1. multi-trial fanout may only spend *surplus* worker slots; it must never turn one planned
//      hypothesis into the whole fleet while distinct hypotheses wait in the queue, and
//   2. a dry-round/coordinator-done stop may not strand dispatchable ready steps unless the run is
//      genuinely out of budget/requests/wall clock.
// ============================================================================

/** Stop reasons that must never leave dispatchable planned work behind. */
export const STRANDED_READY_STOP_REASONS: readonly DispatchStopReason[] = [
  'dry_rounds',
  'coordinator_done',
]

export const DISPATCH_FUNNEL_COUNT_KEYS: readonly DispatchFunnelCountKey[] = [
  'planned',
  'filteredAlreadyConfirmed',
  'filteredCap',
  'filteredDep',
  'filteredDedupe',
  'filteredNoAsset',
  'filteredBudget',
  'enqueued',
]

export function emptyDispatchFunnel(roundNo = 0): DispatchFunnelCounts {
  return {
    roundNo,
    planned: 0,
    filteredAlreadyConfirmed: 0,
    filteredCap: 0,
    filteredDep: 0,
    filteredDedupe: 0,
    filteredNoAsset: 0,
    filteredBudget: 0,
    enqueued: 0,
    dispatched: 0,
    dispatchedThisRound: 0,
    remainingReady: 0,
    remainingReadyAtStop: 0,
    stopReason: 'running',
  }
}

/** Map a scheduler reason onto the funnel vocabulary (`diminishing_returns` is the dry stop). */
export function normalizeDispatchStopReason(reason: string | null | undefined): DispatchStopReason {
  switch ((reason ?? '').trim()) {
    case 'diminishing_returns':
    case 'dry_rounds':
    case 'frontier_stagnated':
    case 'frontier_exhausted':
      return 'dry_rounds'
    case 'coordinator_done':
      return 'coordinator_done'
    case 'budget_exhausted':
      return 'budget_exhausted'
    case 'requests_exhausted':
    case 'request_budget_exhausted':
      return 'requests_exhausted'
    case 'wallclock_exhausted':
    case 'duration_exhausted':
      return 'wallclock_exhausted'
    case 'circuit_open':
      return 'circuit_open'
    case 'provider_paused':
      return 'provider_paused'
    case 'paused':
      return 'run_paused'
    case 'stopped':
      return 'run_stopped'
    default:
      return 'running'
  }
}

/**
 * Single authoritative predicate (`R4-H-12`): true when every declared origin of `step` is
 * unavailable (origin-quarantined and/or circuit-open). Shared across `dispatchFrontierWave`,
 * `permanentlyBlockedStepIds`, `dispatchableReadySteps`,
 * `hasActiveInvestigationSteps`, `passOneCoverageFor`, and `reconcileUnavailableOriginSteps`.
 */
export function isStepOriginUnavailable(
  step: { sourceOrigins?: readonly string[]; origins?: readonly string[] },
  unavailableOrigins?: ReadonlySet<string>,
): boolean {
  if (!unavailableOrigins || unavailableOrigins.size === 0) return false
  const raw = Array.isArray(step.sourceOrigins)
    ? step.sourceOrigins
    : Array.isArray(step.origins)
      ? step.origins
      : []
  const origins = raw.map(o => o.trim()).filter(Boolean)
  return origins.length > 0 && origins.every(origin => unavailableOrigins.has(origin))
}

/**
 * Pending steps whose declared dependencies can never resolve: a step dependency that is missing,
 * has a terminal non-satisfying status per `STEP_STATUS` (or transitively depends on one), targets
 * exclusively unavailable (quarantined / circuit-open) origins, forms a dependency cycle with no
 * resolvable root, or (when the fact set is supplied) cites a fact id that does not exist.
 */
export function permanentlyBlockedStepIds(
  steps: readonly DispatchFunnelStep[],
  knownFactIds?: ReadonlySet<string>,
  unavailableOrigins?: ReadonlySet<string>,
): string[] {
  const byId = new Map(steps.map(step => [step.id, step]))
  const unavailableStepIds = new Set<string>()
  if (unavailableOrigins && unavailableOrigins.size > 0) {
    for (const step of steps) {
      if (
        step.status !== 'running' &&
        !isTerminalStepStatus(step.status) &&
        isStepOriginUnavailable(step, unavailableOrigins)
      ) {
        unavailableStepIds.add(step.id)
      }
    }
  }
  const blockedSet = new Set<string>()
  let changed = true
  while (changed) {
    changed = false
    for (const step of steps) {
      if (step.status !== 'pending' || blockedSet.has(step.id)) continue
      if (unavailableStepIds.has(step.id)) {
        blockedSet.add(step.id)
        changed = true
        continue
      }
      const deadStepDep = (step.dependsOnStepIds ?? []).some(id => {
        if (blockedSet.has(id) || unavailableStepIds.has(id)) return true
        const dep = byId.get(id)
        return !dep || stepBlocksDependent(dep.status)
      })
      const missingFactDep = knownFactIds
        ? (step.dependsOnFactIds ?? []).some(id => !knownFactIds.has(id))
        : false
      if (deadStepDep || missingFactDep) {
        blockedSet.add(step.id)
        changed = true
      }
    }
  }
  // Detect genuine dependency cycles among remaining pending steps (e.g. A -> B -> A with no
  // resolvable root). Acyclic chains rooted at a `pending` (deps=[]), `ready`, `running`, or
  // `complete` step remain resolvable and are NOT marked blocked.
  const resolvable = new Set<string>()
  for (const step of steps) {
    if (blockedSet.has(step.id) || unavailableStepIds.has(step.id)) continue
    if (step.status === 'ready' || step.status === 'running' || step.status === 'complete') {
      resolvable.add(step.id)
    } else if (step.status === 'pending' && (step.dependsOnStepIds ?? []).length === 0) {
      resolvable.add(step.id)
    }
  }
  let resolvedMore = true
  while (resolvedMore) {
    resolvedMore = false
    for (const step of steps) {
      if (step.status !== 'pending' || blockedSet.has(step.id) || resolvable.has(step.id)) continue
      const deps = step.dependsOnStepIds ?? []
      if (deps.length > 0 && deps.every(id => resolvable.has(id))) {
        resolvable.add(step.id)
        resolvedMore = true
      }
    }
  }
  for (const step of steps) {
    if (step.status === 'pending' && !blockedSet.has(step.id) && !resolvable.has(step.id)) {
      blockedSet.add(step.id)
    }
  }
  return steps.filter(step => blockedSet.has(step.id)).map(step => step.id)
}

/** Steps the scheduler could still dispatch: `ready`, plus `pending` with satisfiable deps.
 *  All terminal statuses (derived from `STEP_STATUS`), any step whose origins are all unavailable
 *  (quarantined / circuit-open), and any pending step whose dependency is terminal non-satisfying
 *  (directly or transitively) are excluded. */
export function dispatchableReadySteps<T extends DispatchFunnelStep>(
  steps: readonly T[],
  knownFactIds?: ReadonlySet<string>,
  unavailableOrigins?: ReadonlySet<string>,
): T[] {
  const blocked = new Set(permanentlyBlockedStepIds(steps, knownFactIds, unavailableOrigins))
  return steps.filter(
    step =>
      !isTerminalStepStatus(step.status) &&
      !isStepOriginUnavailable(step, unavailableOrigins) &&
      (step.status === 'ready' || (step.status === 'pending' && !blocked.has(step.id))),
  )
}

/**
 * Worker slots a multi-trial fanout may spend without starving a distinct hypothesis: the fleet
 * minus the hypotheses already queued and the assignments already running. With 6 slots and 19
 * planned steps this is 0, so each planned hypothesis gets its own worker; with 1 planned step and
 * 6 idle slots it is 5, so the intended deterministic-trial fanout still happens.
 */
export function multiTrialSurplusSlots(
  distinctQueued: number,
  concurrency: number,
  activeAssignments = 0,
): number {
  const busy = Math.max(0, Math.floor(distinctQueued)) + Math.max(0, Math.floor(activeAssignments))
  return Math.max(0, Math.max(1, Math.floor(concurrency)) - busy)
}

/**
 * Choose which queued hypotheses fan out into duplicate trials this tick. Expansion is capped by
 * {@link multiTrialSurplusSlots} so duplicate trials can never occupy a slot a distinct planned
 * hypothesis could use. Running assignments count as occupied slots, so a busy fleet never spawns
 * upfront duplicates. Order is the caller's (priority/seq) order, so the choice is deterministic.
 */
export function planMultiTrialExpansion<
  T extends DispatchFunnelStep & {
    priority: number
    trialGroupId?: string | null
    title?: string
  },
>(input: {
  steps: readonly T[]
  concurrency: number
  /** Assignments already holding a worker slot; duplicate trials only spend truly idle slots. */
  activeAssignments?: number
  multiTrialEnabled?: boolean
  highSignalFactIds?: ReadonlySet<string>
}): MultiTrialExpansion<T>[] {
  if (input.multiTrialEnabled === false) return []
  const concurrency = Math.max(1, Math.floor(input.concurrency))
  if (concurrency <= 1) return []
  const queued = input.steps.filter(
    step => (step.status === 'pending' || step.status === 'ready') && !step.trialGroupId,
  )
  // Existing queued trial-group members already occupy slots; count them so duplicates never
  // accumulate across ticks beyond actual idle worker capacity.
  const queuedInTrialGroups = input.steps.filter(
    step => (step.status === 'pending' || step.status === 'ready') && Boolean(step.trialGroupId),
  ).length
  let surplus = multiTrialSurplusSlots(
    queued.length + queuedInTrialGroups,
    concurrency,
    input.activeAssignments ?? 0,
  )
  if (surplus <= 0) return []
  const expansions: MultiTrialExpansion<T>[] = []
  for (const step of queued) {
    if (isSingleRouteHrcStub(step)) continue
    const requested = computeMultiTrialFanout(
      { multiTrialEnabled: true, workerConcurrency: concurrency },
      {
        priority: step.priority,
        dependsOnFactIds: [...(step.dependsOnFactIds ?? [])],
        trialGroupId: step.trialGroupId ?? null,
      },
      input.highSignalFactIds,
    )
    const fanout = Math.min(requested, surplus + 1)
    if (fanout <= 1) continue
    expansions.push({ step, fanout })
    surplus -= fanout - 1
    if (surplus <= 0) break
  }
  return expansions
}

/**
 * v7 coverage guard: never honour a dry-round/coordinator-done stop while dispatchable planned
 * work can still use a free worker slot. Budget/request/wall-clock exhaustion is terminal and is
 * reported as such (those steps are unaffordable, not stranded), and a genuinely empty queue (or a
 * queue waiting only on in-flight slots) still stops.
 */
export function evaluateDispatchStop(input: {
  decision: 'continue' | 'stop'
  reason: string
  remainingReady: number
  freeSlots?: number
  /** Investigation assignments still in flight; they release the slots queued work waits for. */
  inFlight?: number
  budgetExhausted?: boolean
  requestExhausted?: boolean
  wallExhausted?: boolean
  /** Pass-1 keys with a dispatchable step but no dispatch yet (never stop in front of these). */
  uninvestigatedFirstPassClasses?: readonly string[]
  /** Tier-A endpoints with no dispatched step (never stop in front of these). */
  uncoveredTierAEndpoints?: readonly string[]
}): DispatchStopEvaluation {
  const stopReason = normalizeDispatchStopReason(input.reason)
  const remainingReady = Math.max(0, Math.floor(input.remainingReady))
  if (input.decision !== 'stop') {
    return { decision: 'continue', stopReason, remainingReady, deferred: false, stranded: false }
  }
  const exhausted =
    input.budgetExhausted === true ||
    input.requestExhausted === true ||
    input.wallExhausted === true
  const guarded = STRANDED_READY_STOP_REASONS.includes(stopReason)
  // A dry/coordinator stop may only end *speculative* re-investigation. First-pass work that is
  // still dispatchable, or a Tier-A slice that was never dispatched, must block the stop; budget,
  // request and wall-clock exhaustion still win.
  const firstPassPending = (input.uninvestigatedFirstPassClasses?.length ?? 0) > 0
  const tierAUncovered = (input.uncoveredTierAEndpoints?.length ?? 0) > 0
  if (guarded && !exhausted && (firstPassPending || tierAUncovered)) {
    return { decision: 'continue', stopReason, remainingReady, deferred: true, stranded: false }
  }
  if (guarded && !exhausted && remainingReady > 0) {
    if ((input.freeSlots ?? 0) > 0) {
      return { decision: 'continue', stopReason, remainingReady, deferred: true, stranded: false }
    }
    // A busy fleet is not stranding: every ready step is queued behind an in-flight assignment and
    // the scheduler dispatches it as the slot frees. Only an idle fleet abandons planned work.
    if ((input.inFlight ?? 0) > 0) {
      return { decision: 'stop', stopReason, remainingReady, deferred: false, stranded: false }
    }
    return { decision: 'stop', stopReason, remainingReady, deferred: false, stranded: true }
  }
  return { decision: 'stop', stopReason, remainingReady, deferred: false, stranded: false }
}

/**
 * Breaker policy: a route-scoped 5xx cooldown is evidence (often the target's own response to an
 * approved probe) and must never block traffic or pause a run; only an origin-wide trip does.
 */
export function circuitBreakAction(input: {
  originWide: boolean
  approvedOrigins: readonly string[]
  trippedOrigin: string
  /** Predicate over the *other* approved origins (true when that origin's circuit is also open). */
  isOpen?: (origin: string) => boolean
}): 'continue' | 'block_origin' | 'pause_run' {
  if (!input.originWide) return 'continue'
  const others = input.approvedOrigins.filter(origin => origin !== input.trippedOrigin)
  const allTripped = others.length === 0 || others.every(origin => input.isOpen?.(origin) ?? false)
  return allTripped ? 'pause_run' : 'block_origin'
}

export interface RoundRobinDispatchOptions {
  /** Total concurrent lead assignments allowed (default {@link DET_LEAD_CONCURRENT_CAP}). */
  leadCap?: number
  /** Lead assignments already in flight; subtracted from the cap. */
  activeLeadCount?: number
  /** Host tiers used to order Tier-A/B routes ahead of low-value static hosts. */
  hostTiers?: Record<string, HostTier>
  /**
   * Tier-A Program-Graph step ids. They are dispatched first and do not consume the generic
   * concurrent-lead cap, so every Tier-A slice reaches a slot in Round 1.
   */
  tierALeadIds?: ReadonlySet<string>
  /**
   * v7 M2 white-box-first default: when repository source is mounted (`sourceDir` / `mountedRepos`),
   * AST/RBAC/dataflow/source-audit steps are prioritized strictly ahead of generic black-box steps
   * without being throttled by `DET_LEAD_CONCURRENT_CAP`.
   */
  sourceMounted?: boolean
  /** Additional white-box step ids (e.g. source-audit or RBAC policy diff steps). */
  whiteBoxStepIds?: ReadonlySet<string>
  /** Allow leads past the cap only when no non-lead ready step remains (default true). */
  allowLeadOverflow?: boolean
  /** Dedicated frontier slots reserved for ready multi-hop chain steps before generic lead/route fill. */
  chainReservedSlots?: number
  /** Multi-hop chain assignments already in flight; subtracted from the chain reservation. */
  activeChainCount?: number
  /** Optional EVI scores keyed by step ID (wired from `FrontierWaveController` / `planChainRound`). */
  eviByStepId?: ReadonlyMap<string, number>
  /** Optional active `FrontierWaveController` supplying live EVI beam scores & wave ranking. */
  frontierController?: FrontierWaveController | null
  /** Optional pre-registered typed step metadata keyed by step ID. */
  stepMetaById?: ReadonlyMap<string, Partial<TypedStepDispatchMeta>>
  /** Optional quarantined origins (edge-protected / dead) excluded from dispatch. */
  quarantinedOrigins?: ReadonlySet<string>
  /** W2-P2 live frontier closure: steps tagged with a closed root-violation edge key (e.g. `FrontierPort.isRootViolationEdgeClosed`) never dispatch. */
  isRootViolationEdgeClosed?: (rootViolationKey: string) => boolean
  /** Optional soft per-origin concentration cap (default 0.5 when >= 2 live origins have ready steps). */
  maxOriginShare?: number
  /** Optional starting cursor into `DISPATCH_LANE_ORDER` for equal-merit tie-breaking across waves. */
  laneCursor?: number
}

export type FrontierDispatchOptions = RoundRobinDispatchOptions

export interface RoundRobinDispatchPlan<T extends DispatchLaneStep> {
  ordered: T[]
  selectedByLane: Record<DispatchLane, number>
  leadCapRemaining: number
  deferredLeads: number
}

export interface FrontierDispatchPlan<
  T extends DispatchLaneStep,
> extends RoundRobinDispatchPlan<T> {
  whiteBoxSelected: number
  runtimeChainReserved: number
  eviRankedCount: number
  nextLaneCursor: number
  waveSelection?: WaveSelectionResult | null
}
