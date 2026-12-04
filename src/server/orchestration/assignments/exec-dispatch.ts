import { createHash } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import {
  defaultWorkerConcurrency,
  type OwaspCategory,
} from '../../../domain.ts'
import {
  classifyHostTier,
  type CodeAuditSuspectData,
  type HostTier,
  type PersonaResourceQueueItem,
} from '../../runtime/agent/agent-session.ts'
import type { AgentTrace } from '../../runtime/agent/agent-trace.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import {
  CapabilityLedger,
  type NegativeEdge as LedgerNegativeEdge,
  type NegativeEdgeReason as LedgerNegativeEdgeReason,
} from '../../capability-ledger.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/index.ts'
import { resolveTargetLoadPolicy } from '../../target-load-policy.ts'
import { registerRunDisposer } from '../../run-disposers.ts'; import type { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'
import { intentFamily } from '../../discovery/detectors/deterministic-engine.ts'
import type { ExecCoordinatorTask } from '../exec-exchange.ts'
import { classifyProviderFailure, type ProviderFailureError, type ProviderFailureKind } from '../../runtime/llm/provider.ts'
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
import { collectOpenChainHypotheses, evaluateOpenChainHold, parseDeclaredChainHops, rankSuspectsByPriority, type OpenChainHoldDecision } from '../../discovery/graph/world-graph.ts'
import type { LabTargetHandle } from '../../lab-runner.ts'
import { resolveRunSafetyBudgets, type RunSafetyBudgets } from '../../run-safety-budgets.ts'
import {
  chainStepRetryableStatuses,
  chainStepTerminalStatuses,
  isTerminalStepStatus,
  stepBlocksDependent,
  type ChainStepStatus,
  type ChainStepTerminalStatus,
} from '../../../step-status.ts'
import { findings } from '../../storage/schema.ts'
import { dedupeCodeAuditSuspects } from '../../discovery/audit/semantic-audit.ts'
import {
  type ChainStep,
  type Fact,
  type Run,
  type Store,
} from '../../store.ts'
import { createAssignmentLedger, createAssignmentPipeline } from './index.ts'; import { hasActiveSourceAuditContext, isClosedOrRefutedAuditFact, isSingleRouteHrcStub } from '../planner/greybox-coverage.ts'

export interface ProbeSelection<T> {
  targets: T[]
  usedPlan: boolean
  /** Every stored row paged out of the store for this lane, before origin/method filters. */
  storedRows: number
  /** Rows that passed the scope filter — i.e. the rows actually ranked for probing. */
  considered: number
  selected: number
  cap: number
  skippedStored: number
}

export interface CodeLeadTarget {
  origin: string
  method: string
  pathTemplate: string
  riskScore: number
  source?: string
  params: Array<{ name: string; location: string }>
}

export const hardChainStepsCeiling = 300
/** Legacy K=6 label retained for observability tests; it is no longer a halt threshold. */
export const diminishingReturnsDryThreshold = 6

/** Hard ceiling for Phase A (the sequential deterministic floor that runs before agents). */
export const deterministicFloorMaxWallClockMs = 180_000
/** Phase A may consume at most this share of the run's wall clock (25–30% target). */
export const deterministicFloorWallClockShare = 0.28

/**
 * v6 budget split (Phase-B starvation fix). The run's `budgetRequests` is one shared ledger, but
 * its consumption is accounted per phase:
 *
 *  - Phase A (deterministic floor) may spend at most `floor` requests, measured from the moment
 *    the floor starts (Phase-0 discovery/scope requests are not charged to it);
 *  - Phase B (agentic investigation and later agent-driven work) may spend at most `agent`
 *    requests, measured from the moment the floor settles;
 *  - neither phase may borrow the other's allowance;
 *  - the run-total request budget (and the USD/wall caps) still applies as a hard outer bound.
 *
 * Split budgets are opt-in. Without an option or env var the engine keeps the legacy single
 * shared budget (the floor is capped only by what remains of `run.budgetRequests`).
 */
export const DEFAULT_FLOOR_REQUEST_BUDGET = 6_000
export const DEFAULT_AGENT_REQUEST_BUDGET = 25_000

export interface PhaseRequestBudgets {
  /** Requests the deterministic floor (Phase A) may spend. */
  floor: number
  /** Requests agentic investigation (Phase B) may spend. Never borrowed from Phase A. */
  agent: number
}

function positiveRequestBudget(value: unknown): number | undefined {
  const parsed = Number(value)
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.trunc(parsed)
}

/**
 * Resolve the split request budgets. Returns `null` for the legacy single-budget path (no option
 * and no env var set). A single configured phase keeps the other phase's default so a run can
 * never accidentally starve a phase by configuring only one half.
 */
export function resolvePhaseRequestBudgets(
  options: { floorRequestBudget?: number; agentRequestBudget?: number } = {},
  env: NodeJS.ProcessEnv = process.env,
): PhaseRequestBudgets | null {
  const floor = positiveRequestBudget(options.floorRequestBudget)
    ?? positiveRequestBudget(env.KOVO_FLOOR_REQUEST_BUDGET)
  const agent = positiveRequestBudget(options.agentRequestBudget)
    ?? positiveRequestBudget(env.KOVO_AGENT_REQUEST_BUDGET)
  if (floor === undefined && agent === undefined) return null
  return {
    floor: floor ?? DEFAULT_FLOOR_REQUEST_BUDGET,
    agent: agent ?? DEFAULT_AGENT_REQUEST_BUDGET,
  }
}

/** Page a Store listing to exhaustion; the coordinator never plans from a fixed-size snapshot. */
export function collectAllPages<T>(
  fetchPage: (offset: number, limit: number) => readonly T[],
  pageSize = 500,
): T[] {
  const size = Math.max(1, Math.floor(pageSize))
  const out: T[] = []
  for (let offset = 0; ;) {
    const page = fetchPage(offset, size)
    out.push(...page)
    if (page.length < size) return out
    offset += page.length
  }
}

export interface CoordinatorSchedulerState {
  budgetExhausted: boolean
  budgetRequests: number
  spentRequests: number
  startedAt: number
  maxDurationMs: number
  emptyRounds?: number
  coordinatorDone?: boolean
  pendingOob?: number
  /** True when no ready/pending high-priority (det_lead / chain) step, open chain, or deferred suspect remains. */
  highPriorityQueueEmpty?: boolean
  /** Consecutive rounds with no new runtime_confirmed finding and no new chain primitive. */
  consecutiveDryRounds?: number
  /** v8 M3: count of host-verified HopReceipts that expanded tenant/role/service/surface reach. */
  verifiedHopReachExpansions?: number
  /** v8 M3: optional FrontierScheduler wave-progression evaluation for frontier-aware termination. */
  frontierDecision?: WaveProgressDecision | null
  /** Count of investigation assignments that reached a terminal state since the previous planner round. */
  completedSinceLastRound?: number
  /** Investigation workers still executing (e.g. steps woken by new evidence) when the round ends. */
  inFlightInvestigations?: number
}

export type LlmPlannerGateReason =
  | 'milestone_forced'
  | 'queue_draining'
  | 'milestone_confirmed_finding'
  | 'milestone_cross_origin_capability'
  | 'milestone_open_proof_gap'
  | 'round_one_bootstrap'
  | 'queue_below_buffer'
  | 'queue_saturated_deferred'

export interface LlmPlannerGateInput {
  roundNo: number
  readyStepCount: number
  activeWorkerCount: number
  waveBufferTarget: number
  /** Confirmed findings added since the previous planner round. */
  newConfirmedFindings?: number
  /** Newly sealed cross-origin / causal capabilities since the previous planner round. */
  newCrossOriginCapabilities?: number
  /** Unresolved proof gaps requiring coordinator attention. */
  openProofGaps?: number
  /** True when queue is drained or pre-stop review is required. */
  queueEmptyOrDraining?: boolean
  /** Explicit high-signal milestone override. */
  forceMilestone?: boolean
}

export interface LlmPlannerGateDecision { invokeLlm: boolean; reason: LlmPlannerGateReason }

export interface FrontierWaveControllerOptions extends FrontierSchedulerOptions {
  ledger?: CapabilityLedger | null
}

function toLedgerNegativeReason(reason: PivotAttemptOutcome['failureReason']): LedgerNegativeEdgeReason {
  if (reason === 'control_blocked_cleanly' || reason === 'decoy_guard_verified' || reason === 'invariant_enforced_hardened') {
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
      negativeEdgeKey: computeNegativeEdgeKey(neg.preconditionCapIds, neg.targetSurfaceKey, neg.hypothesisClass),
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
    const verifiedHops: FrontierBranch['verifiedHops'] = input.verifiedHops && input.verifiedHops.length > 0
      ? input.verifiedHops
      : (input.preconditionCapIds?.length
          ? input.preconditionCapIds
          : input.capabilityId ? [input.capabilityId] : []).map((capId, idx) => ({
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
  recordPivotOutcome(outcome: PivotAttemptOutcome): AttemptUpdateResult & { ledgerNegativeEdge?: LedgerNegativeEdge } {
    const branchBefore = this.scheduler.getBranch(outcome.branchKey)
    const result = this.scheduler.recordAttemptOutcome(outcome)
    let ledgerNegativeEdge: LedgerNegativeEdge | undefined
    if (this.ledger && outcome.status === 'failed') {
      const capIds = branchBefore?.verifiedHops.map(h => h.capabilityId).filter(Boolean) ?? []
      const preconditionCapIds = capIds.length > 0 ? capIds : [`branch:${outcome.branchKey}`]
      const hypothesisClass = outcome.hypothesisClass ?? branchBefore?.nextTarget.hypothesisClass ?? 'unknown'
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

export const compactText = (value: string, max = 160): string => value.length <= max ? value : `${value.slice(0, max - 1)}…`

/** clamp(24, crownJewels*2 + suspects, 200); grey-box runs with surface but no SAST suspects get a surface-scaled 80-step floor. */
export function computeDynamicStepBudget(storage: Store, runId: string, opts: { greyBox?: boolean } = {}): number {
  const endpoints = storage.listEndpoints(runId)
  const crownJewels = endpoints.filter(e => e.riskScore >= 80).length
  const suspects = storage.listFacts(runId, { includeTainted: false, kind: 'code_audit_suspect', limit: 500 }).length
  if (opts.greyBox === true && suspects === 0 && endpoints.length > 0) return Math.max(80, Math.min(200, crownJewels * 3 + Math.ceil(endpoints.length * 0.4)))
  return Math.max(24, Math.min(200, crownJewels * 2 + suspects))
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

/** Why the planner/dispatcher stopped (or `running` while it may continue). */
export type DispatchStopReason =
  | 'running'
  | 'dry_rounds'
  | 'coordinator_done'
  | 'budget_exhausted'
  | 'requests_exhausted'
  | 'wallclock_exhausted'
  | 'circuit_open'
  | 'provider_paused'
  | 'run_paused'
  | 'run_stopped'

/** Stop reasons that must never leave dispatchable planned work behind. */
export const STRANDED_READY_STOP_REASONS: readonly DispatchStopReason[] = ['dry_rounds', 'coordinator_done']

/** Structured per-round dispatch funnel. Every field is a count of step/hypothesis objects. */
export interface DispatchFunnelCounts {
  roundNo: number
  /** Hypotheses the planner/lead lanes produced this round, before any filtering. */
  planned: number
  /** Dropped because the route/class is already confirmed and the step cites no parent evidence. */
  filteredAlreadyConfirmed: number
  /** Dropped by the reinvestigation cap (same route+class re-emitted with no new evidence). */
  filteredCap: number
  /** Pending steps whose declared dependencies can never be satisfied (permanently blocked). */
  filteredDep: number
  /** Dropped as a duplicate title already queued for this goal revision. */
  filteredDedupe: number
  /** Dropped because no approved asset matches the hypothesis origins. */
  filteredNoAsset: number
  /** Dropped because the dynamic step budget had no remaining slot. */
  filteredBudget: number
  /** Steps actually persisted as chain steps this round. */
  enqueued: number
  /** Cumulative distinct steps that reached `running` (assignedWorkerId set). */
  dispatched: number
  /** Distinct steps dispatched during this round window. */
  dispatchedThisRound: number
  /** Steps currently dispatchable (ready, or pending without an unsatisfiable dependency). */
  remainingReady: number
  /** Dispatchable steps left when the stop decision was taken (0 when it may continue). */
  remainingReadyAtStop: number
  stopReason: DispatchStopReason
}

export type DispatchFunnelCountKey =
  | 'planned' | 'filteredAlreadyConfirmed' | 'filteredCap' | 'filteredDep'
  | 'filteredDedupe' | 'filteredNoAsset' | 'filteredBudget' | 'enqueued'

export const DISPATCH_FUNNEL_COUNT_KEYS: readonly DispatchFunnelCountKey[] = [
  'planned', 'filteredAlreadyConfirmed', 'filteredCap', 'filteredDep',
  'filteredDedupe', 'filteredNoAsset', 'filteredBudget', 'enqueued',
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

export const TERMINAL_CHAIN_STEP_STATUSES: ReadonlySet<ChainStepStatus> = new Set<ChainStepStatus>(chainStepTerminalStatuses)
export const RETRYABLE_CHAIN_STEP_STATUSES: ReadonlySet<ChainStepStatus> = new Set<ChainStepStatus>(chainStepRetryableStatuses)

export function isTerminalChainStepStatus(status: string): status is ChainStepTerminalStatus {
  return isTerminalStepStatus(status)
}

export type WorkerSessionExitStatus = 'completed' | 'turn_limit' | 'nudged_out' | 'wall_clock_rotated'

/** Classify an uncaught worker error into `model_failure` vs `infra_failed` via the single typed provider classifier. */
export function classifyWorkerErrorToStepStatus(error: unknown): 'model_failure' | 'infra_failed' {
  return classifyProviderFailure(error) !== null ? 'model_failure' : 'infra_failed'
}

export interface TransientProviderRetryInput {
  failure: ProviderFailureError
  retryKey: string
  priorKeyRetries: number
  stepSkills: readonly string[]
  stepTrialIndex?: number | null
  assignmentAttempt: number
  toolCallsExecutedInTurn: number
  runStatus: string
  runPhase: string
  budgetExhausted: boolean
  requestBudgetExhausted: boolean
  wallClockExhausted: boolean
  existingStepCount: number
  effectiveStepCap: number
  runProviderRetries: number
}

export interface TransientProviderRetryDecision {
  retry: boolean
  reason: string
  retryKey: string
  failureKind: ProviderFailureKind
}

/** Structured `(origin, METHOD, route, class)` target bound at chain-step creation. */
export interface StructuredStepTarget {
  origin: string
  method: string
  route: string
  vulnClass: string
}

/** Canonical `(origin, METHOD, normalizedRoute, classFamily)` coverage key. */
export function structuredCoverageKey(target: StructuredStepTarget): string {
  const origin = (target.origin ?? '').trim()
  const method = (target.method ?? 'ANY').trim().toUpperCase() || 'ANY'
  const rawRoute = (target.route ?? '').trim().replace(/^[A-Za-z]+\s+/, '')
  const normalizedRoute = normalizeEndpointTemplate(rawRoute.split(/[?#]/, 1)[0] ?? rawRoute)
  const family = confirmedCategoryFamily((target.vulnClass ?? '').trim() || 'unknown')
  return `${origin}\u0000${method}\u0000${normalizedRoute}\u0000${family}`
}

/** Canonical `(origin, METHOD, normalizedRoute)` key for route-level lookups. */
export function structuredCoverageRouteMethodKey(origin: string, method: string, route: string): string {
  const cleanOrigin = (origin ?? '').trim()
  const cleanMethod = (method ?? 'ANY').trim().toUpperCase() || 'ANY'
  const rawRoute = (route ?? '').trim().replace(/^[A-Za-z]+\s+/, '')
  const normalizedRoute = normalizeEndpointTemplate(rawRoute.split(/[?#]/, 1)[0] ?? rawRoute)
  return `${cleanOrigin}\u0000${cleanMethod}\u0000${normalizedRoute}`
}

export interface DispatchFunnelStep {
  id: string
  status: string
  dependsOnFactIds?: readonly string[]
  dependsOnStepIds?: readonly string[]
  sourceOrigins?: readonly string[]
}

const ORIGIN_QUARANTINE_SKILL_PREFIX = 'kovo:origin_quarantined:'
const ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG = 'kovo:quarantine_dependent_tainted'
const CIRCUIT_OPEN_SKILL_TAG = 'kovo:circuit_open'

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
      if (step.status !== 'running' && !isTerminalStepStatus(step.status) && isStepOriginUnavailable(step, unavailableOrigins)) {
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
  return steps.filter(step =>
    !isTerminalStepStatus(step.status)
    && !isStepOriginUnavailable(step, unavailableOrigins)
    && (step.status === 'ready' || (step.status === 'pending' && !blocked.has(step.id))),
  )
}

export interface ReconcileUnavailableOriginStepsInput {
  storage: Pick<Store, 'listChainSteps' | 'updateChainStep' | 'refreshReadyChainSteps' | 'event' | 'upsertCoverageEntry'>
  run: Run
  /** Currently quarantined origins -> quarantine record (`edge_protected` | `unreachable`). */
  quarantinedOrigins?: ReadonlyMap<string, QuarantinedOriginRecord>
  /** Origins whose defensive broker circuit breaker is currently open. */
  circuitOpenOrigins?: ReadonlySet<string>
  /** In-flight assignment IDs (running steps are never mutated mid-execution). */
  activeAssignmentIds?: ReadonlySet<string>
}

export interface ReconcileUnavailableOriginStepsResult {
  blockedForQuarantineIds: string[]
  blockedForCircuitIds: string[]
  restoredStepIds: string[]
  refreshed: boolean
}

function isOriginQuarantinedBlockedStep(step: Pick<ChainStep, 'status' | 'skills'>): boolean {
  return step.status === 'blocked' && step.skills.some(s => s.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX))
}

function isOriginQuarantineDependentTaintedStep(step: Pick<ChainStep, 'status' | 'skills'>): boolean {
  return step.status === 'tainted' && step.skills.includes(ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG)
}

/**
 * Single authoritative terminal-transition & restore primitive for BOTH origin quarantine and
 * circuit-open steps (`R4-H-12`).
 *
 * 1. When a previously quarantined origin is released (e.g. live response or authenticated persona),
 *    restores `blocked` steps tagged `kovo:origin_quarantined:*` (and any dependents tainted solely
 *    by them) to `pending` so `refreshReadyChainSteps` promotes them back to `ready`.
 * 2. Transitions every non-running active (`ready` / `pending`) step whose origins are all
 *    quarantined or circuit-open to typed `blocked` with a structured gap tag + coverage gap, then
 *    invokes `refreshReadyChainSteps` so downstream dependents never wedge in `pending`.
 */
export function reconcileUnavailableOriginSteps(
  input: ReconcileUnavailableOriginStepsInput,
): ReconcileUnavailableOriginStepsResult {
  const { storage, run, quarantinedOrigins, circuitOpenOrigins, activeAssignmentIds } = input
  const unavailableOrigins = new Set<string>()
  if (quarantinedOrigins) {
    for (const origin of quarantinedOrigins.keys()) unavailableOrigins.add(origin)
  }
  if (circuitOpenOrigins) {
    for (const origin of circuitOpenOrigins) unavailableOrigins.add(origin)
  }

  const steps = storage.listChainSteps(run.id, run.goalRevision)
  const restoredStepIds: string[] = []
  const restoredSet = new Set<string>()

  // 1. Restore steps whose quarantined origin(s) have since become available.
  for (const step of steps) {
    if (!isOriginQuarantinedBlockedStep(step)) continue
    if (isStepOriginUnavailable(step, unavailableOrigins)) continue
    const cleanedSkills = step.skills.filter(s => !s.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX))
    storage.updateChainStep(step.id, { status: 'pending', skills: cleanedSkills })
    restoredStepIds.push(step.id)
    restoredSet.add(step.id)
  }
  if (restoredSet.size > 0) {
    // Also restore downstream dependents that were tainted solely by a restored quarantined step.
    let restoredMore = true
    while (restoredMore) {
      restoredMore = false
      for (const step of steps) {
        if (restoredSet.has(step.id) || !isOriginQuarantineDependentTaintedStep(step)) continue
        if (isStepOriginUnavailable(step, unavailableOrigins)) continue
        if (!step.dependsOnStepIds.some(sid => restoredSet.has(sid))) continue
        const cleanedSkills = step.skills.filter(s => s !== ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG)
        storage.updateChainStep(step.id, { status: 'pending', skills: cleanedSkills })
        restoredStepIds.push(step.id)
        restoredSet.add(step.id)
        restoredMore = true
      }
    }
  }

  // 2. Transition non-running active steps whose origins are all unavailable to `blocked`.
  const blockedForQuarantineIds: string[] = []
  const blockedForCircuitIds: string[] = []
  const recordedGapOrigins = new Set<string>()
  if (unavailableOrigins.size > 0) {
    for (const step of steps) {
      if (step.status === 'running') continue
      if (step.assignedWorkerId && activeAssignmentIds?.has(step.assignedWorkerId)) continue
      if (isTerminalStepStatus(step.status)) continue
      if (!isStepOriginUnavailable(step, unavailableOrigins)) continue

      const stepOrigins = step.sourceOrigins.map(o => o.trim()).filter(Boolean)
      const allCircuit = Boolean(
        circuitOpenOrigins && circuitOpenOrigins.size > 0 && stepOrigins.every(o => circuitOpenOrigins.has(o)),
      )
      if (allCircuit) {
        const nextSkills = step.skills.includes(CIRCUIT_OPEN_SKILL_TAG)
          ? step.skills
          : [...step.skills, CIRCUIT_OPEN_SKILL_TAG]
        storage.updateChainStep(step.id, { status: 'blocked', skills: nextSkills })
        blockedForCircuitIds.push(step.id)
      } else {
        let primaryReason: OriginQuarantineReason = 'edge_protected'
        for (const o of stepOrigins) {
          if (quarantinedOrigins?.get(o)?.reason === 'unreachable') {
            primaryReason = 'unreachable'
            break
          }
        }
        const tag = `${ORIGIN_QUARANTINE_SKILL_PREFIX}${primaryReason}`
        const nextSkills = [
          ...step.skills.filter(s => !s.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX)),
          tag,
        ]
        storage.updateChainStep(step.id, { status: 'blocked', skills: nextSkills })
        blockedForQuarantineIds.push(step.id)

        for (const origin of stepOrigins) {
          const rec = quarantinedOrigins?.get(origin)
          if (!rec) continue
          const gapKey = `${origin}\0${rec.reason}`
          if (recordedGapOrigins.has(gapKey)) continue
          recordedGapOrigins.add(gapKey)
          const category = rec.reason === 'edge_protected' ? 'auth-identity' : 'misconfig-exposure'
          const summary = rec.reason === 'edge_protected'
            ? `Host quarantined (edge_protected): ${rec.detail}. Queued steps transitioned to blocked until an authenticated persona or live response unlocks this origin.`
            : `Host quarantined (unreachable): ${rec.detail}. Queued steps transitioned to blocked until a live response confirms recovery.`
          try {
            storage.upsertCoverageEntry(run, 'planner:host-quarantine', {
              origin,
              category,
              status: 'needs_follow_up',
              summary,
              proofGapReason: rec.reason,
            })
          } catch { /* coverage gap recording is best-effort */ }
        }
      }
    }
  }

  const changed = restoredStepIds.length > 0 || blockedForQuarantineIds.length > 0 || blockedForCircuitIds.length > 0
  if (changed) {
    storage.refreshReadyChainSteps(run.id, run.goalRevision)
    try {
      if (blockedForQuarantineIds.length > 0 || blockedForCircuitIds.length > 0) {
        storage.event(
          run.id,
          'scheduler.steps_blocked_origin_unavailable',
          `Transitioned ${blockedForQuarantineIds.length} quarantined-origin and ${blockedForCircuitIds.length} circuit-open step(s) to blocked.`,
          {
            blockedForQuarantineIds,
            blockedForCircuitIds,
            quarantinedOrigins: [...(quarantinedOrigins?.keys() ?? [])],
            circuitOpenOrigins: [...(circuitOpenOrigins ?? [])],
          },
        )
      }
      if (restoredStepIds.length > 0) {
        storage.event(
          run.id,
          'scheduler.steps_restored_origin_unquarantined',
          `Restored ${restoredStepIds.length} previously quarantined step(s) after origin recovery.`,
          { restoredStepIds },
        )
      }
    } catch { /* telemetry is best-effort */ }
  }

  return {
    blockedForQuarantineIds,
    blockedForCircuitIds,
    restoredStepIds,
    refreshed: changed,
  }
}

/**
 * Worker slots a multi-trial fanout may spend without starving a distinct hypothesis: the fleet
 * minus the hypotheses already queued and the assignments already running. With 6 slots and 19
 * planned steps this is 0, so each planned hypothesis gets its own worker; with 1 planned step and
 * 6 idle slots it is 5, so the intended deterministic-trial fanout still happens.
 */
export function multiTrialSurplusSlots(distinctQueued: number, concurrency: number, activeAssignments = 0): number {
  const busy = Math.max(0, Math.floor(distinctQueued)) + Math.max(0, Math.floor(activeAssignments))
  return Math.max(0, Math.max(1, Math.floor(concurrency)) - busy)
}

export interface MultiTrialExpansion<T> {
  step: T
  /** Total size of the trial group (1 = no expansion). Never exceeds the surplus budget. */
  fanout: number
}

/**
 * Choose which queued hypotheses fan out into duplicate trials this tick. Expansion is capped by
 * {@link multiTrialSurplusSlots} so duplicate trials can never occupy a slot a distinct planned
 * hypothesis could use. Running assignments count as occupied slots, so a busy fleet never spawns
 * upfront duplicates. Order is the caller's (priority/seq) order, so the choice is deterministic.
 */
export function planMultiTrialExpansion<T extends DispatchFunnelStep & {
  priority: number
  trialGroupId?: string | null
  title?: string
}>(input: {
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
  const queued = input.steps.filter(step =>
    (step.status === 'pending' || step.status === 'ready') && !step.trialGroupId)
  // Existing queued trial-group members already occupy slots; count them so duplicates never
  // accumulate across ticks beyond actual idle worker capacity.
  const queuedInTrialGroups = input.steps.filter(step =>
    (step.status === 'pending' || step.status === 'ready') && Boolean(step.trialGroupId)).length
  let surplus = multiTrialSurplusSlots(queued.length + queuedInTrialGroups, concurrency, input.activeAssignments ?? 0)
  if (surplus <= 0) return []
  const expansions: MultiTrialExpansion<T>[] = []
  for (const step of queued) {
    if (isSingleRouteHrcStub(step)) continue
    const requested = computeMultiTrialFanout(
      { multiTrialEnabled: true, workerConcurrency: concurrency },
      { priority: step.priority, dependsOnFactIds: [...(step.dependsOnFactIds ?? [])], trialGroupId: step.trialGroupId ?? null },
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

export interface DispatchStopEvaluation {
  /** Decision after the stranded-ready guard (`continue` wins when queued work can use a slot). */
  decision: 'continue' | 'stop'
  stopReason: DispatchStopReason
  remainingReady: number
  /** True when the guard deferred a stop so planned ready work could be dispatched. */
  deferred: boolean
  /** True when a dry/coordinator stop would abandon dispatchable planned work. */
  stranded: boolean
}

/** One step's contribution to Pass-1 coverage (pure input, no store access). */
export interface PassOneCoverageStep {
  id: string
  /** Ready/pending steps can still be dispatched this pass. */
  dispatchable: boolean
  /** True once any assignment was created for the step (legacy fallback when `covered` is omitted). */
  dispatched: boolean
  /**
   * Typed CQ-5 coverage flag: true ONLY for steps that reached a `proved` or `gap_coded`
   * completion (never `infra_failed`, `turn_capped`, `nudged_out`, `rotated_partial`, `model_failure`,
   * or merely assigned/running). When supplied, overrides `dispatched` for coverage accounting.
   */
  covered?: boolean
  /** Structured `(origin, METHOD, route, class)` targets bound at step creation. */
  structuredTargets?: readonly StructuredStepTarget[]
  /** Normalized route templates the step names (or derived from `structuredTargets`). */
  routes: readonly string[]
  /** `route|class` (or structured) coverage keys the step belongs to. */
  keys: readonly string[]
}

export interface PassOneCoverage {
  /** Tier-A endpoints (`METHOD /path`) with no covered step. */
  uncoveredTierAEndpoints: string[]
  /** Distinct first-pass keys with a dispatchable step but no proved/gap_coded coverage yet. */
  uninvestigatedFirstPassClasses: string[]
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
  const exhausted = input.budgetExhausted === true || input.requestExhausted === true || input.wallExhausted === true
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

/**
 * v7 precision guard: a `(normalizedRoute, vulnClass)` pair may be re-investigated at most this
 * many times unless new chain-primitive/parent evidence unlocks another pass. Tail-scraping the
 * same route/class is the dominant source of late-run false positives.
 */
export const REINVESTIGATION_CAP = 2

export interface ReinvestigationVerdict {
  /** False means the scheduler must not queue another pass for this route/class. */
  allowed: boolean
  /** Investigation count *after* this call when allowed (the attempted count when capped). */
  count: number
  capped: boolean
  /** New chain primitive / parent evidence bypassed (or re-opened) the cap. */
  unlocked: boolean
}

/**
 * Deterministic per-route+class reinvestigation counter. Pure bookkeeping: a caller records the
 * attempt and obeys `allowed`. `unlocked` (new chain primitive or parent evidence) lets the
 * investigation proceed beyond {@link REINVESTIGATION_CAP}.
 */
export class ReinvestigationGuard {
  private readonly counts = new Map<string, number>()
  private capped = 0
  readonly cap: number

  constructor(cap = REINVESTIGATION_CAP) {
    this.cap = Math.max(1, Math.floor(cap))
  }

  countFor(key: string): number {
    return this.counts.get(key) ?? 0
  }

  /** Record one investigation attempt for the route/class key. */
  record(key: string, unlocked = false): ReinvestigationVerdict {
    const previous = this.countFor(key)
    const allowed = unlocked || previous < Math.max(1, this.cap)
    if (!allowed) {
      this.capped += 1
      return { allowed: false, count: previous, capped: true, unlocked }
    }
    const count = previous + 1
    this.counts.set(key, count)
    return { allowed: true, count, capped: false, unlocked }
  }

  cappedCount(): number {
    return this.capped
  }

  /** Snapshot of the capped counter and per-key counts (telemetry only). */
  snapshot(): { capped: number; counts: Record<string, number> } {
    return { capped: this.capped, counts: Object.fromEntries([...this.counts.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) }
  }
}

/** A lead only reaches the scheduler when a control contrast / near-miss exists. */
export interface DetLeadEvidenceGate {
  admitted: boolean
  reason: string
}

export type DispatchLane = 'lead' | 'route' | 'workflow' | 'business_logic' | 'race' | 'chain' | 'other'

export interface EffectivePhaseBConcurrencyInput {
  configuredConcurrency: number
  /** Distinct primary (`trialIndex <= 0`) ready steps waiting in the Phase-B queue. */
  readyPrimarySteps: number
  /** Ready multi-hop chain steps (`isMultiHopChainStep`) waiting in the Phase-B queue. */
  readyChainSteps?: number
  /** Remaining USD budget for the run (omitted = unconstrained). */
  budgetUsdRemaining?: number
  /** Remaining request budget for the run (omitted = unconstrained). */
  budgetRequestsRemaining?: number
  /** Configured per-origin RPS limit (omitted = unconstrained). */
  maxRpsPerOrigin?: number
  /** Optional concurrency ceiling (defaults to `maxWorkerConcurrency`). */
  maxConcurrency?: number
}

export type PhaseBPressureKind =
  | 'llm_429'
  | 'target_429'
  | 'target_503'
  | 'target_timeout'
  | 'container_spawn_error'
  | 'container_pressure'

/** Explicit operator env override (`KOVO_PHASE_B_CONCURRENCY` or `KOVO_WORKER_CONCURRENCY`) via `resolveTargetLoadPolicy().lanes` (DD-05). */
export function parseEnvPhaseBConcurrencyOverride(env: NodeJS.ProcessEnv = process.env): number | undefined {
  return resolveTargetLoadPolicy({ env }).lanes.phaseBConcurrencyOverride ?? undefined
}

export interface PhaseBConcurrencyControllerOptions {
  cpuCount?: number
  availMemBytes?: number
  ceiling?: number
  warmStart?: number
  cleanWindowMs?: number
  cleanCompletionsThreshold?: number
  /** Explicit CLI/API/test concurrency override (always takes precedence over AIMD). */
  explicitOverride?: number
  env?: NodeJS.ProcessEnv
  now?: () => number
}

export interface PhaseBConcurrencySnapshot {
  current: number
  hardwareCap: number
  effectiveMaxCap: number
  override: number | null
  cleanCompletionsInWindow: number
  pressureCount: number
  increases: number
  decreases: number
  lastPressureKind: PhaseBPressureKind | null
}

export type StepOriginSource =
  | 'whitebox_code_audit'
  | 'whitebox_tier_a'
  | 'runtime_chain'
  | 'det_lead'
  | 'planner'
  | 'boundary_stub'

export interface DispatchLaneStep {
  id: string
  seq: number
  priority: number
  title: string
  category?: string | null
  hypothesis?: string | null
  skills?: readonly string[]
  dependsOnFactIds?: readonly string[]
  dependsOnStepIds?: readonly string[]
  sourceOrigins?: readonly string[]
  /** Multi-trial sibling index (`0` or omitted = primary hypothesis; `> 0` = unstarted duplicate). */
  trialIndex?: number | null
  /** Optional typed routing metadata (avoids free-text regex classification when stamped at creation). */
  lane?: DispatchLane
  evi?: number
  originSource?: StepOriginSource
  hopDepth?: number
  budgetClass?: AssignmentBudgetClass
}

export interface TypedStepDispatchMeta {
  lane: DispatchLane
  evi: number
  originSource: StepOriginSource
  hopDepth: number
  budgetClass: AssignmentBudgetClass
  whiteBox: boolean
  multiHop: boolean
  genericWave1Stub: boolean
  sealedCapability: boolean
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

export type OriginQuarantineReason = 'edge_protected' | 'unreachable'

export interface QuarantinedOriginRecord {
  origin: string
  reason: OriginQuarantineReason
  detail: string
  observedStatuses?: number[]
  requestsObserved?: number
  quarantinedAt?: number
  source: 'phase0_edge_protected' | 'phase0_dead_host' | 'telemetry_401_wall' | 'telemetry_52x_dead'
}

export interface QuarantineObservedExchange {
  origin: string
  status?: number | null
  error?: string | null
  personaHandle?: string | null
  pathAndQuery?: string
  createdAt?: number | null
  /** Assignment phase from `assignments.phase` (used to exclude arbitrary worker traffic). */
  assignmentPhase?: string | null
  /** Explicit probe provenance (`phase0`/`host` preferred; `worker` never triggers quarantine). */
  probeSource?: 'phase0' | 'host' | 'worker' | null
}

export interface DetectQuarantinedOriginsInput {
  approvedOrigins: readonly string[]
  /** Explicit uniform edge-protected origins reported by Phase-0 (string or structured entry). */
  edgeProtectedOrigins?: ReadonlyArray<string | { origin: string; reason?: string; status?: number; requestsUsed?: number }>
  /** Explicit dead/unreachable origins short-circuited by Phase-0. */
  skippedDeadHosts?: ReadonlyArray<{ origin: string; reason: string; requestsUsed?: number }>
  /** Observed HTTP exchanges / probe telemetry (per-origin sampled; host/Phase-0 probes preferred). */
  observedExchanges?: ReadonlyArray<QuarantineObservedExchange>
  /** Active authenticated personas with optional origin allowlist. */
  personas?: ReadonlyArray<{ handle?: string; originAllowlist?: readonly string[] | null }>
  /** Origins that have EVER recorded a live non-401/407/52x HTTP response during this run (lifetime immunity). */
  everLiveOrigins?: ReadonlySet<string>
  /** Origins that have EVER recorded any non-52x HTTP response during this run (never unreachable). */
  everReachableOrigins?: ReadonlySet<string>
  /** Optional overrides for `RunSafetyBudgets` quarantine thresholds (defaults via `resolveRunSafetyBudgets()`). */
  budgets?: Partial<Pick<
    RunSafetyBudgets,
    'originQuarantineMin52xCount' | 'originQuarantineMin401Count' | 'originQuarantineMinDistinctPaths' | 'originQuarantineWindowMs'
  >>
  /** Reference clock in epoch ms for `originQuarantineWindowMs` filtering (defaults to latest probe timestamp). */
  nowMs?: number
}

export interface DetectQuarantinedOriginsResult {
  quarantined: Map<string, QuarantinedOriginRecord>
  quarantinedSet: Set<string>
  activeOrigins: string[]
  records: QuarantinedOriginRecord[]
}

function isDead52xStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && status >= 520 && status <= 526
}

/** True for any live HTTP response from the target that is neither an edge 52x error nor a 401/407 auth wall. */
export function isLiveNon401HttpStatus(status: number | null | undefined): boolean {
  return (
    typeof status === 'number'
    && status >= 100
    && status < 600
    && status !== 401
    && status !== 407
    && !isDead52xStatus(status)
  )
}

function isReachableHttpStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && status >= 100 && status < 600 && !isDead52xStatus(status)
}

function isHostOriginatedQuarantineProbe(ex: QuarantineObservedExchange): boolean {
  if (ex.probeSource === 'worker') return false
  if (ex.probeSource === 'phase0' || ex.probeSource === 'host') return true
  if (typeof ex.assignmentPhase === 'string' && ex.assignmentPhase.trim()) {
    const phase = ex.assignmentPhase.trim().toLowerCase()
    return phase === 'discovery' || phase === 'threat_model'
  }
  return true
}

function normalizeQuarantineProbePath(pathAndQuery: string | undefined): string {
  const raw = (pathAndQuery ?? '/').trim()
  const base = raw.split(/[?#]/, 1)[0]?.trim() || '/'
  return base.startsWith('/') ? base : `/${base}`
}

const SCHEMED_ORIGIN_RE = /^[a-z][a-z0-9+.-]*:\/\//i
/** True when an authenticated persona may access `origin`; schemed allowlist entries must match the FULL origin (scheme+host+port). */
export function hasAuthenticatedPersonaForOrigin(
  origin: string,
  personas?: ReadonlyArray<{ handle?: string; originAllowlist?: readonly string[] | null }>,
): boolean {
  if (!personas || personas.length === 0) return false
  let target: URL | null = null
  try { target = new URL(origin) } catch { target = null }
  const hostname = target?.hostname.toLowerCase() ?? origin.toLowerCase(), host = target?.host.toLowerCase() ?? hostname
  for (const persona of personas) {
    const allowlist = persona.originAllowlist
    if (!allowlist || allowlist.length === 0) return true
    for (const allowed of allowlist) {
      const clean = allowed.trim(), bare = clean.toLowerCase()
      if (!clean) continue
      if (bare === origin.toLowerCase()) return true
      if (!SCHEMED_ORIGIN_RE.test(clean)) { if (bare === (bare.includes(':') ? host : hostname)) return true; continue }
      try { if (target && new URL(clean).origin === target.origin) return true } catch { /* malformed entry never grants */ }
    }
  }
  return false
}

/**
 * Evidence-based per-origin quarantine detector (`R4-H-11`).
 *
 * Thresholds come strictly from `resolveRunSafetyBudgets()`:
 *   - `originQuarantineMin52xCount` (default 3)
 *   - `originQuarantineMin401Count` (default 3)
 *   - `originQuarantineMinDistinctPaths` (default 2)
 *   - `originQuarantineWindowMs` (default 300_000 ms)
 *
 * Invariants:
 *   1. Samples strictly per origin (busy origin A can never scroll origin B's live rows out).
 *   2. Any live non-401 HTTP response ever recorded for an origin (host OR worker traffic) grants
 *      quarantine immunity and releases prior `unreachable` / `edge_protected` quarantine.
 *   3. Telemetry quarantine uses only Phase-0 / host-originated probes (never worker traffic) and
 *      requires both minimum probe count AND minimum distinct paths within `originQuarantineWindowMs`.
 */
export function detectQuarantinedOrigins(input: DetectQuarantinedOriginsInput): DetectQuarantinedOriginsResult {
  const approvedList = [...new Set(input.approvedOrigins.map(o => o.trim()).filter(Boolean))]
  const approvedSet = new Set(approvedList)
  const quarantined = new Map<string, QuarantinedOriginRecord>()

  const budgets = resolveRunSafetyBudgets({ overrides: input.budgets })
  const min52xCount = budgets.originQuarantineMin52xCount
  const min401Count = budgets.originQuarantineMin401Count
  const minDistinctPaths = budgets.originQuarantineMinDistinctPaths
  const windowMs = budgets.originQuarantineWindowMs

  // Collect per-origin lifetime liveness across ALL exchanges (host AND worker) + caller sets.
  const liveNon401Origins = new Set<string>(input.everLiveOrigins ?? [])
  const reachableOrigins = new Set<string>(input.everReachableOrigins ?? [])
  for (const o of liveNon401Origins) reachableOrigins.add(o)

  const hostProbesByOrigin = new Map<string, QuarantineObservedExchange[]>()
  for (const ex of input.observedExchanges ?? []) {
    const origin = (ex?.origin ?? '').trim()
    if (!origin || !approvedSet.has(origin)) continue
    if (isLiveNon401HttpStatus(ex.status)) {
      liveNon401Origins.add(origin)
      reachableOrigins.add(origin)
    } else if (isReachableHttpStatus(ex.status)) {
      reachableOrigins.add(origin)
    }
    if (isHostOriginatedQuarantineProbe(ex)) {
      const list = hostProbesByOrigin.get(origin)
      if (list) list.push(ex)
      else hostProbesByOrigin.set(origin, [ex])
    }
  }

  // 1. Explicit Phase-0 dead / unreachable hosts (superseded if a live/reachable response arrived).
  for (const dead of input.skippedDeadHosts ?? []) {
    const origin = (dead?.origin ?? '').trim()
    if (!origin || !approvedSet.has(origin) || quarantined.has(origin)) continue
    if (liveNon401Origins.has(origin) || reachableOrigins.has(origin)) continue
    quarantined.set(origin, {
      origin,
      reason: 'unreachable',
      detail: dead.reason?.trim() || 'Phase-0 short-circuited host as unreachable',
      ...(typeof dead.requestsUsed === 'number' ? { requestsObserved: dead.requestsUsed } : {}),
      source: 'phase0_dead_host',
    })
  }

  // 2. Explicit Phase-0 uniform edge-protected hosts (superseded by authenticated persona or live non-401 response).
  for (const entry of input.edgeProtectedOrigins ?? []) {
    const origin = (typeof entry === 'string' ? entry : entry?.origin ?? '').trim()
    if (!origin || !approvedSet.has(origin) || quarantined.has(origin)) continue
    if (liveNon401Origins.has(origin)) continue
    if (hasAuthenticatedPersonaForOrigin(origin, input.personas)) continue
    const detail = typeof entry === 'string'
      ? 'uniform edge authentication wall (no authenticated persona configured)'
      : (entry.reason?.trim() || `uniform edge auth wall (HTTP ${entry.status ?? 401}) with no authenticated persona`)
    quarantined.set(origin, {
      origin,
      reason: 'edge_protected',
      detail,
      ...(typeof entry !== 'string' && typeof entry.status === 'number' ? { observedStatuses: [entry.status] } : { observedStatuses: [401] }),
      ...(typeof entry !== 'string' && typeof entry.requestsUsed === 'number' ? { requestsObserved: entry.requestsUsed } : {}),
      source: 'phase0_edge_protected',
    })
  }

  // 3. Per-origin evidence-based telemetry fallback (strictly Phase-0 / host-originated probes).
  for (const [origin, probes] of hostProbesByOrigin.entries()) {
    if (!probes.length || quarantined.has(origin)) continue
    if (liveNon401Origins.has(origin)) continue

    const timestamps = probes
      .map(ex => ex.createdAt)
      .filter((ts): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts > 0)
    const refNow = typeof input.nowMs === 'number' && Number.isFinite(input.nowMs)
      ? input.nowMs
      : (timestamps.length > 0 ? Math.max(...timestamps) : Date.now())
    const windowed = probes.filter(ex =>
      typeof ex.createdAt !== 'number'
      || !Number.isFinite(ex.createdAt)
      || ex.createdAt <= 0
      || (ex.createdAt <= refNow && refNow - ex.createdAt <= windowMs),
    )
    if (!windowed.length) continue

    const statuses = windowed.map(ex => (typeof ex.status === 'number' && ex.status > 0 ? ex.status : 0))
    const uniqueStatuses = [...new Set(statuses.filter(s => s > 0))].sort((a, b) => a - b)
    const allDeadOrError = windowed.every((ex, idx) => {
      const st = statuses[idx]!
      return isDead52xStatus(st) || (st === 0 && Boolean(ex.error))
    })
    const distinctWindowPaths = new Set(windowed.map(ex => normalizeQuarantineProbePath(ex.pathAndQuery)))
    const hasDead52x = statuses.some(isDead52xStatus)
    if (
      !reachableOrigins.has(origin)
      && allDeadOrError
      && windowed.length >= min52xCount
      && distinctWindowPaths.size >= minDistinctPaths
    ) {
      quarantined.set(origin, {
        origin,
        reason: 'unreachable',
        detail: hasDead52x
          ? `host returned only origin/TLS error status(es) [${uniqueStatuses.join(', ')}] across ${windowed.length} host probe(s) (${distinctWindowPaths.size} path(s))`
          : `host failed all ${windowed.length} transport host probe(s) (${distinctWindowPaths.size} path(s)) with no live HTTP response`,
        ...(uniqueStatuses.length ? { observedStatuses: uniqueStatuses } : {}),
        requestsObserved: windowed.length,
        source: 'telemetry_52x_dead',
      })
      continue
    }

    if (hasAuthenticatedPersonaForOrigin(origin, input.personas)) continue
    const anonList = windowed.filter(ex => !ex.personaHandle || ex.personaHandle === 'anonymous')
    if (anonList.length < min401Count) continue
    const all401Wall = anonList.every(ex => ex.status === 401 || ex.status === 407)
    if (!all401Wall) continue
    const distinct401Paths = new Set(anonList.map(ex => normalizeQuarantineProbePath(ex.pathAndQuery)))
    if (distinct401Paths.size >= minDistinctPaths) {
      quarantined.set(origin, {
        origin,
        reason: 'edge_protected',
        detail: `uniform edge 401 auth wall across ${anonList.length} host probe(s) (${distinct401Paths.size} path(s)) with no authenticated persona`,
        observedStatuses: [...new Set(anonList.map(ex => ex.status!).filter(Boolean))].sort((a, b) => a - b),
        requestsObserved: anonList.length,
        source: 'telemetry_401_wall',
      })
    }
  }

  const records = approvedList
    .map(origin => quarantined.get(origin))
    .filter((rec): rec is QuarantinedOriginRecord => Boolean(rec))
  const quarantinedSet = new Set(quarantined.keys())
  const activeOrigins = approvedList.filter(origin => !quarantinedSet.has(origin))
  return { quarantined, quarantinedSet, activeOrigins, records }
}

export interface PerOriginFairnessOptions<T> {
  limit: number
  maxOriginShare?: number
  existingCountsByOrigin?: ReadonlyMap<string, number>
  existingTotal?: number
  originOf: (item: T) => string | undefined
  quarantinedOrigins?: ReadonlySet<string>
}

export type FrontierDispatchOptions = RoundRobinDispatchOptions

export interface RoundRobinDispatchPlan<T extends DispatchLaneStep> {
  ordered: T[]
  selectedByLane: Record<DispatchLane, number>
  leadCapRemaining: number
  deferredLeads: number
}

export interface FrontierDispatchPlan<T extends DispatchLaneStep> extends RoundRobinDispatchPlan<T> {
  whiteBoxSelected: number
  runtimeChainReserved: number
  eviRankedCount: number
  nextLaneCursor: number
  waveSelection?: WaveSelectionResult | null
}

/** A det_lead upgrade is identified by its title/hypothesis contract, not by numeric priority. */
export function isDetLeadDispatchStep(step: Pick<DispatchLaneStep, 'title' | 'hypothesis'>): boolean {
  const text = `${step.title} ${step.hypothesis ?? ''}`
  return /\bdet[_ ]lead\b/i.test(text) ||
    /\btier[- ]a code lead\b/i.test(text) ||
    /deterministic floor observed an unproven/i.test(text) ||
    /\bunproven\b[^.]{0,80}\blead\b/i.test(text) ||
    /\blead upgrade\b/i.test(text)
}

/** Maximum distinct sibling code-audit suspects attached to each Wave-1 multi-hop step. */
export const MAX_CODE_AUDIT_SIBLING_LEADS = 4

export interface HighRiskEndpointCandidate {
  origin: string
  method: string
  pathTemplate: string
  riskScore: number
  source?: string | null
  coveragePct?: number | null
  testedClasses?: readonly string[] | null
}

/** Endpoint templates named inside free text (title/hypothesis), normalized. */
export function templatesMentionedInText(text: string): string[] {
  const routes = new Set<string>()
  for (const match of text.matchAll(/(?:^|[\s`'"(,])((?:\/[A-Za-z0-9_\-.:{}[\]]+){2,})/g)) {
    const raw = match[1].replace(/[),.;:'"`]+$/, '')
    if (!raw.startsWith('/')) continue
    if (/^\/(?:api|v\d+)$/i.test(raw)) continue
    routes.add(normalizeEndpointTemplate(raw))
  }
  return [...routes]
}

export interface AssignmentBolaQueueInput {
  queue: readonly BolaTestQueueItem[]
  targetOrigins: readonly string[]
  step: {
    title: string
    hypothesis: string
    category?: string | null
    skills?: readonly string[]
    specialistProfile?: string | null
  }
  /** Defaults to {@link ASSIGNMENT_BOLA_QUEUE_MAX_ITEMS}. */
  maxItems?: number
  /** Defaults to {@link ASSIGNMENT_BOLA_QUEUE_MAX_BYTES}. */
  maxBytes?: number
}

export function countConsecutiveDrySteps(
  storage: Store,
  run: Pick<Run, 'id' | 'goalRevision'>,
  excludedAssignmentIds: ReadonlySet<string> = new Set(),
): number {
  const completedSteps = storage.listChainSteps(run.id, run.goalRevision)
    .filter(s => s.status === 'complete')
    .sort((a, b) => b.updatedAt - a.updatedAt || b.seq - a.seq)
  if (completedSteps.length === 0) return 0

  const productiveWorkerIds = new Set<string>()
  const runFacts = storage.listFacts(run.id, { includeTainted: false, limit: 500 })
  for (const f of runFacts) {
    // The concurrent deterministic lane (v5.1 Slice 3) is not a specialist step: its facts and
    // findings must never reset the K=6 dry-streak counter.
    if (f.data?.source === 'deterministic_engine') continue
    if (f.assignmentId && !excludedAssignmentIds.has(f.assignmentId)) productiveWorkerIds.add(f.assignmentId)
  }
  const runFindings = storage.db.select().from(findings).where(and(
    eq(findings.runId, run.id),
    eq(findings.goalRevision, run.goalRevision),
  )).all()
  const runSpecs = storage.listReplaySpecs(run.id)
  for (const sp of runSpecs) {
    if (sp.assignmentId && excludedAssignmentIds.has(sp.assignmentId)) continue
    if (runFindings.some(f => f.id === sp.findingId && f.finding.status !== 'dismissed')) {
      if (sp.assignmentId) productiveWorkerIds.add(sp.assignmentId)
    }
  }

  let dry = 0
  for (const st of completedSteps) {
    if (!st.assignedWorkerId || !productiveWorkerIds.has(st.assignedWorkerId)) {
      dry += 1
    } else {
      break
    }
  }
  return dry
}

export function derivedResult(result: { exitStatus: number; result: string; stdout: string }) {
  return JSON.stringify({ exitStatus: result.exitStatus, result: (result.result || result.stdout).slice(0, 1200) })
}

/** A provider generation longer than this is recorded as a stall turn (flag threshold). */
export const PROVIDER_STALL_TURN_MS = 10_000

/** Stable fingerprint of persona credential generations: a rotation changes the warm-pool policy. */
export function secretGenerationFingerprint(generations: readonly string[]): string {
  const hash = createHash('sha256')
  for (const entry of [...generations].sort()) {
    hash.update(entry)
    hash.update('\0')
  }
  return hash.digest('hex').slice(0, 16)
}

export type AssignmentBudgetClass = 'single_step' | 'multi_step' | 'multi_hop_chain'

export interface AssignmentStepDescriptor {
  title?: string
  hypothesis?: string | null
  category?: string | null
  skills?: readonly string[]
  /** Endpoint templates the step names (see `stepMentionedRoutes`). */
  routes?: readonly string[]
  /** Upstream evidence the step cites (`dependsOnFactIds`; the chain signal). */
  parentEvidenceIds?: readonly string[]
  dependsOnFactIds?: readonly string[]
  dependsOnStepIds?: readonly string[]
  /** Explicit pre-stamped budget class (bypasses heuristic classification when provided). */
  budgetClass?: AssignmentBudgetClass
  /** Explicit multi-step override (race / cross-persona / BOLA). */
  multiStep?: boolean
  /** Explicit multi-hop chain override. */
  multiHopChain?: boolean
}

/** Nearest-rank percentile (0 for an empty sample). */
export function percentile(values: readonly number[], p: number): number {
  if (!values.length) return 0
  const sorted = [...values].sort((a, b) => a - b)
  const rank = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))
  return sorted[rank]!
}

export interface TurnLatencySummary {
  samples: number
  p50: number
  p90: number
  /** Turns whose generation wall exceeded `stallMs`. */
  stallTurns: number
  stallMs: number
}

/** Run-level Phase-B throughput telemetry, mirrored into an event the scorecard can read. */
export interface AssignmentThroughputMetrics {
  reason: string
  assignmentsObserved: number
  assignmentsCompleted: number
  assignmentsPausedAtStop: number
  /** Assignment wall (dispatch → completion/stop) percentiles in ms. */
  assignmentWallP50: number
  assignmentWallP90: number
  assignmentWallSamples: number
  /** Wall p50 over assignments that reached `complete` (excludes wall-capped/failed attempts). */
  completedAssignmentWallP50: number
  completedAssignmentWallSamples: number
  /** Mean turns per observed investigation assignment. */
  turnsPerAssignment: number
  /** Turns saved by earned early exits (`agent.early_exit`) in this run. */
  earlyExitTurnsSaved: number
  providerStallTurns: number
  /** Bounded requeues triggered by the stall watchdog (max one per assignment). */
  providerStallRetries: number
  /** Times the per-turn no-token watchdog fired (28 s of silence). */
  providerStallTimeouts: number
  /** Wall estimated saved versus the previous 45–90 s generation watchdog, summed over timeouts. */
  providerStallWallSavedMs: number
  turnLatencyP50: number
  turnLatencyP90: number
  containersLaunched: number
  containersReused: number
  containerSessions: number
  coldContainerSessions: number
  idleWarmContainers: number
  warmCapacity: number
  /** `containersReused / containerSessions` (0..1); how often a session took a warm container. */
  containerReuseHitRate: number
  /** Warm pools retired because the run/tenant/credential-generation policy changed. */
  warmPoolPolicyRotations: number
  /** Clean bounded worker rotations enforced when an assignment hit its hard `wallClockMs` deadline. */
  wallClockRotations?: number
  /** Aggregated per-route proof-obligation stats forwarded from specialist sessions. */
  proofObligation?: {
    probedRoutes: number
    coveredRoutes: number
    gapRoutes: number
    demandedRoutes: number
    dischargedByGap: number
  }
  /** Aggregated coded proof-gap validation totals forwarded from specialist sessions. */
  gapValidation?: {
    accepted: number
    rejected: number
    byCode: Record<string, { accepted: number; rejected: number }>
  }
}

/** Per-turn generation latencies: p50/p90 + how many turns crossed the stall flag threshold. */
export function summarizeTurnLatencies(samples: readonly number[], stallMs = PROVIDER_STALL_TURN_MS): TurnLatencySummary {
  const clean = samples.filter(ms => Number.isFinite(ms) && ms >= 0)
  return {
    samples: clean.length,
    p50: Math.round(percentile(clean, 50)),
    p90: Math.round(percentile(clean, 90)),
    stallTurns: clean.filter(ms => ms > stallMs).length,
    stallMs,
  }
}

function sinkCategoryAndSkills(sinkKind: string): { category: OwaspCategory; skills: string[] } {
  switch (sinkKind) {
    case 'server_action':
    case 'api_route':
      return { category: 'broken-access-control', skills: ['source-first-audit', 'bola-idor-race', 'false-positive-elimination'] }
    case 'webhook':
    case 'auth_config':
      return { category: 'auth-identity', skills: ['source-first-audit', 'false-positive-elimination'] }
    case 'outbound_fetch':
    case 'redirect':
      return { category: 'ssrf-redirects', skills: ['source-first-audit', 'oob-ssrf-browser-chain', 'false-positive-elimination'] }
    case 'postmessage_iframe':
      return { category: 'cors-client-side', skills: ['cross-host-chaining', 'oob-ssrf-browser-chain'] }
    case 'upload_storage':
      return { category: 'upload-storage', skills: ['source-first-audit', 'false-positive-elimination'] }
    case 'db_query':
      return { category: 'injection-input', skills: ['source-first-audit', 'false-positive-elimination'] }
    default:
      return { category: 'broken-access-control', skills: ['source-first-audit', 'false-positive-elimination'] }
  }
}

const CODE_AUDIT_DEFECT_SIGNAL_RE = /\b(?:missing|absent|omits?|lacks?|without|bypass(?:es|able)?|unauthenticated|unverified|untrusted|forged?|spoof(?:ed|ing)?|broken|weak|improper|unsafe|inject(?:ion|able)?|idor|bola|bfla|ssrf|csrf|xss|sqli|rce|desync|smuggl(?:ing|ed)?|asymmetry|asymmetric|mismatch|inconsistent|cross[- ]?tenant|privilege\s+escalation|escalat(?:e|ion)|unauthorized|state[- ]?machine|creator\/approver|self[- ]?approv|replay|race\s+condition|toctou|mass\s+assignment|leak(?:s|ed|ing)?|expos(?:e|es|ed|ure)|plaintext|in[- ]?log|log\s+sink|cache\s+poison|trust[- ]?boundary|secret|token|signing\s+key|hmac|jwt|credential|api[- ]?key|private[- ]?key)\b/i
const CODE_AUDIT_BOUNDARY_SINK_RE = /\b(?:cross[- ]?service|multi[- ]?service|multi[- ]?hop|downstream|upstream|outbound[- ]?fetch|async[- ]?worker|background\s+worker|queue\s+consumer|webhook|graphql|websocket|sse|stream|proxy|edge\s+gateway|internal\s+service|x-forwarded|forwarded[- ]?header|cache[- ]?key|storage\s+sink|export\s+sink|server\s+action)\b/i
const CODE_AUDIT_NON_DEFECT_SUBKINDS = new Set(['hop_checkpoint', 'chain_hop'])

/**
 * Identify non-tainted facts produced during Source-First Code Audit that describe a concrete
 * security defect, authz asymmetry, trust-boundary leak, secret/token exposure, or multi-service
 * sink — even when recorded under a general fact kind rather than `code_audit_suspect`.
 */
export function isPromotableCodeAuditFact(fact: { kind: string; summary: string; data: unknown; tainted?: boolean }, options?: { sourceMounted?: boolean }): boolean {
  if (fact.tainted || options?.sourceMounted === false || isClosedOrRefutedAuditFact(fact)) return false
  const kind = String(fact.kind)
  const data = (fact.data && typeof fact.data === 'object' ? fact.data : {}) as Record<string, unknown>
  if (data.source === 'deterministic_engine') return false
  const subkind = typeof data.subkind === 'string' ? data.subkind : ''
  if (CODE_AUDIT_NON_DEFECT_SUBKINDS.has(subkind)) return false
  if (kind === 'code_audit_suspect' || subkind === 'code_audit_suspect') return true
  if (kind === 'tech_fingerprint') return false

  const dataPieces: string[] = []
  for (const key of [
    'hypothesis', 'defect', 'vulnerability', 'authCheck', 'ownershipCheck', 'sinkKind',
    'routeOrAction', 'endpoint', 'path', 'file', 'impact', 'trustBoundary', 'asymmetry',
    'category', 'title', 'detail', 'notes', 'summary',
  ]) {
    const val = data[key]
    if (typeof val === 'string' && val.trim()) dataPieces.push(val.trim())
  }
  const combined = `${fact.summary} ${dataPieces.join(' ')}`.slice(0, 2400)
  if (CODE_AUDIT_DEFECT_SIGNAL_RE.test(combined)) return true
  if (CODE_AUDIT_BOUNDARY_SINK_RE.test(combined)) {
    const hasConcreteAnchor = Boolean(
      (typeof data.file === 'string' && data.file.trim())
      || (typeof data.routeOrAction === 'string' && data.routeOrAction.trim())
      || (typeof data.endpoint === 'string' && data.endpoint.trim())
      || (typeof data.sinkKind === 'string' && data.sinkKind.trim())
      || /\/[A-Za-z0-9_\-.:{}[\]]+\/[A-Za-z0-9_\-.:{}[\]]+/.test(combined)
      || /\b[A-Za-z0-9_-]+\.(?:ts|tsx|js|jsx|py|go|java|rb):\d+\b/.test(combined),
    )
    if (hasConcreteAnchor) return true
  }
  return false
}

/**
 * Deduplicate promotable code-audit facts, keeping explicit `code_audit_suspect` facts ahead of
 * general cross-cutting facts and collapsing duplicates by `(repo, file, line, sinkKind)`,
 * normalized endpoint+sink, or normalized summary prefix.
 */
export function dedupePromotableCodeAuditFacts<T extends { id: string; kind: string; summary: string; data: unknown }>(
  facts: readonly T[],
): T[] {
  const ordered = [...facts].sort((a, b) => {
    const aExplicit = String(a.kind) === 'code_audit_suspect' || (a.data as Record<string, unknown> | undefined)?.subkind === 'code_audit_suspect'
    const bExplicit = String(b.kind) === 'code_audit_suspect' || (b.data as Record<string, unknown> | undefined)?.subkind === 'code_audit_suspect'
    return Number(bExplicit) - Number(aExplicit)
  })
  const byLocation = dedupeCodeAuditSuspects(ordered)
  const seenKeys = new Set<string>()
  const out: T[] = []
  for (const fact of byLocation) {
    const data = (fact.data && typeof fact.data === 'object' ? fact.data : {}) as Record<string, unknown>
    const file = typeof data.file === 'string' ? data.file.trim().toLowerCase() : ''
    const line = typeof data.line === 'number' && Number.isFinite(data.line) ? String(data.line) : ''
    const sink = typeof data.sinkKind === 'string' ? data.sinkKind.trim().toLowerCase() : ''
    let key: string
    if (file) {
      // Preserve distinct source locations (matching `codeAuditSuspectLocationKey`), while collapsing
      // duplicate explicit suspects and plain notes that cite the exact same file:line:sink.
      key = `loc:${file}:${line}:${sink}`
    } else {
      const endpoint = typeof data.endpoint === 'string' && data.endpoint.trim()
        ? normalizeEndpointTemplate(data.endpoint.trim())
        : typeof data.routeOrAction === 'string' && data.routeOrAction.trim()
          ? normalizeEndpointTemplate(data.routeOrAction.trim())
          : ''
      const summaryKey = fact.summary.trim().toLowerCase().replace(/\s+/g, ' ').slice(0, 96)
      key = endpoint && sink
        ? `ep:${endpoint}:${sink}`
        : summaryKey
          ? `sum:${summaryKey}`
          : `id:${fact.id}`
    }
    if (seenKeys.has(key)) continue
    seenKeys.add(key)
    out.push(fact)
  }
  return out
}

function inferSinkKindFromFactText(text: string): string {
  const lower = text.toLowerCase()
  if (/\bwebhook\b|hmac|x-signature|x-hub-signature/.test(lower)) return 'webhook'
  if (/\boutbound[- ]?fetch\b|\bssrf\b|internal\s+service|proxy|redirect/.test(lower)) return 'outbound_fetch'
  if (/\bjwt\b|\boauth\b|\boidc\b|signing\s+key|auth[-_ ]?config|token\s+(?:mint|forg|leak|expos)/.test(lower)) return 'auth_config'
  if (/\bupload\b|\bstorage\b|\bbucket\b|\bexport\b/.test(lower)) return 'upload_storage'
  if (/\bsql\b|db[._]query|raw\s+query|injection/.test(lower)) return 'db_query'
  return 'api_route'
}

type CodeAuditChainRole =
  | 'outbound_fetch' | 'signing_webhook' | 'info_disclosure' | 'auth_session' | 'privileged_mutation'
  | 'async_worker' | 'cache_permission' | 'request_parsing'

interface NormalizedCodeAuditSuspect {
  fact: Fact
  serviceScope: string
  sinkKind: string
  roles: ReadonlySet<CodeAuditChainRole>
  asset: Run['candidates'][number]
  explicitSuspect: boolean
  routeOrAction: string
  endpointHint: string
  fileLoc: string
  hypothesisBody: string
  authCheck: string
  ownershipCheck: string
  explicitCategory: string
  mappedSkills: string[]
  isCrown: boolean
  missingAuthOrOwner: boolean
  host: string
}


function inferServiceScopeFromSuspect(fileLoc: string, endpointHint: string, origin: string): string {
  const cleanFile = fileLoc.replace(/:\d+$/, '').replace(/^\/+/, '')
  if (cleanFile) {
    const parts = cleanFile.split('/').filter(Boolean)
    if (parts.length >= 2 && /^(?:services|apps|packages|microservices|workers|modules|src)$/i.test(parts[0]!)) {
      return `${parts[0]!.toLowerCase()}/${parts[1]!.toLowerCase()}`
    }
    if (parts.length >= 2) return parts[0]!.toLowerCase()
  }
  const routeSeg = endpointHint.replace(/^[A-Z]+\s+/, '').split('/').filter(Boolean)[0]
  const host = (() => {
    try { return new URL(origin).hostname.toLowerCase() } catch { return origin.toLowerCase() }
  })()
  return routeSeg ? `${host}/${routeSeg.toLowerCase()}` : host
}

function classifyCodeAuditChainRoles(input: {
  sinkKind: string
  text: string
}): ReadonlySet<CodeAuditChainRole> {
  const roles = new Set<CodeAuditChainRole>()
  const sink = input.sinkKind.toLowerCase()
  const lower = input.text.toLowerCase()

  if (
    sink === 'outbound_fetch'
    || sink === 'redirect'
    || /\b(?:outbound[- ]?fetch|ssrf|url[- ]?fetch|render(?:er)?|headless|pdf|open\s+redirect|redirect\s+to|edge\s+proxy|reverse\s+proxy|follows?\s+redirects?)\b/.test(lower)
  ) {
    roles.add('outbound_fetch')
  }
  if (
    sink === 'webhook'
    || /\b(?:webhook|hmac|x-signature|x-hub-signature|signature\s+verif|signing[- ]?key|signing[- ]?secret|signing[- ]?material|jwt\s+(?:sign|forg|mint)|jwks|hs256|rs256)\b/.test(lower)
  ) {
    roles.add('signing_webhook')
  }
  if (
    /\b(?:leak(?:s|ed|ing)?|expos(?:e|es|ed|ure)|disclos(?:e|es|ed|ure)|plaintext|in[- ]?log|log\s+sink|debug\s+endpoint|diagnostic|directory(?:\s+(?:listing|leak|expos|lookup|endpoint))?|member\s+list|user\s+lookup|enumerat(?:e|ion)|cache[- ]?key|cache\s+(?:deception|poison))\b/.test(lower)
  ) {
    roles.add('info_disclosure')
  }
  if (
    sink === 'auth_config'
    || /\b(?:session|jwt|oauth|oidc|sso|saml|invite|magic[- ]?link|impersonat|x-forwarded|forwarded[- ]?(?:role|user|identity|header)|trust[- ]?boundary|role[- ]?grant|roles\/grant|identity|token\s+(?:mint|forg|exchange|leak|expos)|revok(?:e|ed|ation)|cookie\s+scope)\b/.test(lower)
  ) {
    roles.add('auth_session')
  }
  if (
    sink === 'upload_storage'
    || sink === 'db_query'
    || /\b(?:transfer|payout|approve|self[- ]?approv|ledger|refund|credit|debit|billing|admin|roles\/grant|export|download|batch|delete|mutat(?:e|ion)|write|state[- ]?(?:machine|change)|creator\/approver|mass\s+assignment|cross[- ]?tenant|bola|bfla|idor|escalat(?:e|ion)|missing\s+authz?)\b/.test(lower)
  ) {
    roles.add('privileged_mutation')
  }
  if (
    /\b(?:async[- ]?worker|background\s+worker|queue|job|export|download|deliver|render(?:er)?|webhook|sse|stream|poll|callback)\b/.test(lower)
  ) {
    roles.add('async_worker')
  }
  if (
    /\b(?:cache[- ]?key|permission[- ]?cache|rbac[- ]?cache|policy[- ]?cache|tenant(?:less)?[- ]?cache|shared[- ]?cache|cache[- ]?(?:prime|priming|poison|deception|bleed)|edge[- ]?cache)\b/.test(lower)
  ) {
    roles.add('cache_permission')
  }
  if (
    /\b(?:request[- ]?pars(?:e|er|ing)|parser[- ]?differential|smuggl(?:e|ing)|desync|path[- ]?normaliz|url[- ]?normaliz|duplicate[- ]?(?:key|param|header)|content[- ]?type\s+(?:mismatch|confusion)|parameter\s+pollution|header\s+override|multipart\s+pars|json\s+pars)\b/.test(lower)
  ) {
    roles.add('request_parsing')
  }
  return roles
}




interface PlannedCodeAuditSuspect { item: NormalizedCodeAuditSuspect; title: string; priority: number; declaredHops: number; index: number }

/**
 * Recall Lever 1: priority-ranked conversion plan over every eligible audit suspect. A suspect is
 * converted once a step cites it as its primary dependency (sibling-lead mentions do not count), so
 * overflow suspects stay queued until promoted. Empty once the hard chain-step ceiling is reached.
 */
function planCodeAuditSuspectConversion(storage: Store, run: Run, suspects: readonly Fact[], hostTiers?: Record<string, HostTier>, options?: { sourceMounted?: boolean }): { planned: PlannedCodeAuditSuspect[]; normalized: NormalizedCodeAuditSuspect[]; totalSteps: number } {
  if (options?.sourceMounted === false) return { planned: [], normalized: [], totalSteps: storage.listChainSteps(run.id, run.goalRevision).length }
  const approvedOrigins = new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin))
  const existingSteps = storage.listChainSteps(run.id, run.goalRevision)
  const existingTitles = new Set(existingSteps.map(s => s.title.trim().toLowerCase()))
  const coveredFactIds = new Set(existingSteps.flatMap(s => s.dependsOnFactIds.slice(0, 1)))
  const text = (value: unknown): string => (typeof value === 'string' && value.trim() ? value.trim() : '')

  const normalized: NormalizedCodeAuditSuspect[] = []
  for (const fact of dedupePromotableCodeAuditFacts(suspects.filter(f => isPromotableCodeAuditFact(f, options)))) {
    const asset = !fact.tainted && approvedOrigins.has(fact.origin) ? run.candidates.find(c => c.origin === fact.origin && run.approved.includes(c.id)) : undefined
    if (!asset) continue
    const data = fact.data as Partial<CodeAuditSuspectData> & Record<string, unknown>
    const routeOrAction = text(data.routeOrAction)
    const endpointHint = text(data.endpoint) || routeOrAction || templatesMentionedInText(fact.summary)[0] || ''
    const fileLoc = text(data.file) ? `${text(data.file)}${typeof data.line === 'number' ? `:${data.line}` : ''}` : ''
    const hypothesisBody = text(data.hypothesis) || fact.summary
    const sinkKind = text(data.sinkKind) || inferSinkKindFromFactText(`${fact.summary} ${hypothesisBody} ${endpointHint}`)
    const authCheck = typeof data.authCheck === 'string' ? data.authCheck : 'unknown'
    const ownershipCheck = typeof data.ownershipCheck === 'string' ? data.ownershipCheck : 'unknown'
    const mapped = sinkCategoryAndSkills(sinkKind)
    normalized.push({
      fact, asset, routeOrAction, endpointHint, fileLoc, hypothesisBody, sinkKind, authCheck, ownershipCheck,
      explicitSuspect: String(fact.kind) === 'code_audit_suspect' || data.subkind === 'code_audit_suspect',
      explicitCategory: text(data.category) || mapped.category, mappedSkills: mapped.skills, host: new URL(fact.origin).hostname,
      isCrown: (hostTiers?.[fact.origin] ?? classifyHostTier(fact.origin)) === 'crown_jewel',
      missingAuthOrOwner: /missing|none|weak|bypass|absent|unverified|no |asymmetry|leak|expos|untrusted|forged|spoof/i.test(`${authCheck} ${ownershipCheck} ${fact.summary}`),
      serviceScope: inferServiceScopeFromSuspect(fileLoc, endpointHint, fact.origin),
      roles: classifyCodeAuditChainRoles({ sinkKind, text: `${fact.summary} ${hypothesisBody} ${endpointHint} ${fileLoc}` }),
    })
  }

  if (existingSteps.length >= hardChainStepsCeiling) return { planned: [], normalized, totalSteps: existingSteps.length }
  // Deterministic tie-break independent of the listing source: oldest suspect first, then fact id.
  const recordOrder = new Map([...normalized].sort((a, b) => a.fact.createdAt - b.fact.createdAt || (a.fact.id < b.fact.id ? -1 : a.fact.id > b.fact.id ? 1 : 0))
    .map((item, index) => [item.fact.id, index]))
  const planned: PlannedCodeAuditSuspect[] = []
  for (const item of normalized) {
    const title = `Source audit verify · ${item.routeOrAction ? item.routeOrAction.slice(0, 90) : item.fact.summary.slice(0, 80)} (${item.host})`
    if (coveredFactIds.has(item.fact.id) || existingTitles.has(title.toLowerCase())) continue
    existingTitles.add(title.toLowerCase())
    const declaredHops = parseDeclaredChainHops(`${item.fact.summary} ${item.hypothesisBody}`).reduce((max, h) => Math.max(max, h.hop), 0)
    planned.push({ item, title, priority: item.missingAuthOrOwner ? (item.isCrown ? 96 : 92) : (item.isCrown ? 90 : 85), declaredHops, index: recordOrder.get(item.fact.id) ?? 0 })
  }
  return { planned: rankSuspectsByPriority(planned), normalized, totalSteps: existingSteps.length }
}

/** Ranked eligible audit suspects not yet converted into chain steps (the deferred suspect queue). */
export function planDeferredCodeAuditSuspects(storage: Store, run: Run, suspects: readonly Fact[], hostTiers?: Record<string, HostTier>): Fact[] {
  return planCodeAuditSuspectConversion(storage, run, suspects, hostTiers).planned.map(p => p.item.fact)
}

/** Durable deferred-suspect pool: every untainted open audit suspect plus carried Wave-1 overflow (white-box only). */
export function deferredCodeAuditSuspectPool(storage: Store, run: Pick<Run, 'id' | 'projectId'>, carried: readonly Fact[] = [], options?: { sourceMounted?: boolean }): Fact[] {
  if (!hasActiveSourceAuditContext(storage, run, options?.sourceMounted)) return []
  const explicit = collectAllPages((offset, limit) => storage.listFacts(run.id, { includeTainted: false, kind: 'code_audit_suspect', limit, offset })).filter(f => isPromotableCodeAuditFact(f, { sourceMounted: true }))
  return dedupePromotableCodeAuditFacts([...explicit, ...carried.filter(f => isPromotableCodeAuditFact(f, { sourceMounted: true }) && !explicit.some(e => e.id === f.id))])
}

/** Lever 1 stop hold: open chain hypotheses and (unless `carried` is null) deferred suspects, within run bounds. */
export function openChainHoldForRun(storage: Store, run: Run, opts: { maxDurationMs: number; carried: readonly Fact[] | null }): OpenChainHoldDecision {
  const deferred = opts.carried ? planDeferredCodeAuditSuspects(storage, run, deferredCodeAuditSuspectPool(storage, run, opts.carried)).length : 0
  return evaluateOpenChainHold({ openChainCount: collectOpenChainHypotheses(storage, run).filter(c => c.converted && !c.exhausted).length, deferredSuspectCount: deferred,
    elapsedMs: Date.now() - run.createdAt, maxDurationMs: opts.maxDurationMs, budgetUsdSpent: run.spentUsd, budgetUsdLimit: run.budgetUsd, requestsSpent: run.spentRequests, requestBudget: run.budgetRequests })
}

export interface BolaConsumerVariant {
  method: 'GET' | 'PUT' | 'PATCH' | 'DELETE'
  endpoint: string
  /** Reversible write variants are benign; DELETE is only replayable at Tier 3 / local-lab. */
  destructive: boolean
  requiresTier: 1 | 2 | 3
}

export interface BolaTestQueueItem extends PersonaResourceQueueItem {
  resourceKey: string
  variants: BolaConsumerVariant[]
  source: 'fact' | 'sample'
}


const CONFIRMED_CATEGORY_FAMILY_RULES: ReadonlyArray<[RegExp, string]> = [
  [/access-control|authz|bola|bfla|idor/, 'authz'], [/injection/, 'sqli'], [/xss/, 'xss'],
  [/ssrf/, 'ssrf'], [/xxe/, 'xxe'], [/traversal/, 'traversal'], [/redirect/, 'redirect'],
  [/mass|overpost/, 'mass_assign'], [/csrf/, 'csrf'], [/logic|business/, 'logic'],
  [/disclos|exposure/, 'disclosure'], [/cmdi|command/, 'cmdi'],
]

/** v6 Phase 1: map a persisted finding category onto the engine family namespace. */
export function confirmedCategoryFamily(category: string): string {
  const raw = category.toLowerCase()
  return CONFIRMED_CATEGORY_FAMILY_RULES.find(([re]) => re.test(raw))?.[1] ?? intentFamily(category)
}


// ============================================================================
// Unified per-run orchestration state (Move O5: replaces 40+ parallel Maps/Sets)
// ============================================================================

export interface RunPlannerErrorState {
  goalRevision: number
  consecutiveErrors: number
  backoffUntil: number
  breakerTripped: boolean
}

export interface RunAgenticLaneJob {
  controller: AbortController
  promise: Promise<void>
  key: string
  assignmentId: string
  allowThreatModelPhase?: boolean
}

export interface RunProofObligationCounts {
  probedRoutes: number
  coveredRoutes: number
  gapRoutes: number
  demandedRoutes: number
  dischargedByGap: number
}

export interface RunGapValidationCounts {
  accepted: number
  rejected: number
  byCode: Record<string, { accepted: number; rejected: number }>
}

export interface RunOobDrainSummary {
  oobDrainMs: number
  promotedLate: number
  remaining: number
}

/**
 * Single cohesive per-run orchestration record (Move O5) consolidating planner, lane, auth, lab,
 * telemetry, staging, and frontier bookkeeping so run disposal reclaims every field atomically.
 */
export interface RunOrchestrationState {
  readonly runId: string
  // Coordinator & planner lifecycle
  coordinatorTask?: ExecCoordinatorTask
  threatModelingTask?: ExecCoordinatorTask
  plannerTask?: ExecCoordinatorTask
  plannerTimerCancel?: () => void
  plannerDirty: boolean
  plannerDoneRound?: number
  plannerErrorState?: RunPlannerErrorState
  dryStreakObserved?: number
  /** Wave-1 overflow audit suspects awaiting promotion (Recall Lever 1 deferred suspect queue). */
  deferredAuditSuspects?: Fact[]
  dispatchFunnel?: DispatchFunnelCounts
  strandedReadyEvents?: number
  reinvestigationGuard?: ReinvestigationGuard
  plannerEmptyRounds?: number
  plannerDryRounds?: number
  plannerCompletedAtLastRound?: number
  plannerEvidenceFrontier?: { confirmed: number; primitives: number }
  frontierController?: FrontierWaveController
  plannerSeenCausalEdges?: Set<string>
  quarantinedOrigins?: Map<string, QuarantinedOriginRecord>
  stepIds?: Set<string>
  runLifecycleUnsub?: () => void
  // Auth / lab / floor / vault / trace
  recordedPersonaResources?: Set<string>
  runAuthStarted?: string
  runAuthInFlight?: AbortController
  startedLabRun: boolean
  startedLabHandle?: LabTargetHandle
  agenticLaneJob?: RunAgenticLaneJob
  agenticLaneStopping: boolean
  verificationDraining: boolean
  laneStartedAt?: number
  laneWallMs?: number
  agenticFloorDispatchedAt?: number
  agenticFloorStartedAt?: number
  agenticFloorFinishedAt?: number
  runTrace?: AgentTrace
  capabilityVault?: DerivedCapabilityVault
  detLeadConsumedIds?: Set<string>
  // Phase-B throughput & stall telemetry
  assignmentWalls?: number[]
  completedAssignmentWalls?: number[]
  turnLatencies?: number[]
  earlyExitTurnsSaved?: number
  proofObligation?: RunProofObligationCounts
  gapValidation?: RunGapValidationCounts
  providerStallTurns?: number
  providerStallRetries?: number
  providerStallTimeouts?: number
  providerStallWallSaved?: number
  providerRetryCounts?: Map<string, number>
  providerRetriesTotal?: number
  wallClockRotations?: number
  warmSecretEpoch?: string
  warmPoolPolicyRotations?: number
  // Staging isolation
  stagingTaggedMutations?: number
  stagingUntaggedSkipped?: number
  stagingCleaned?: number
  stagingCreatedEntities?: Set<string>
  stagingGrant?: Grant
  // Sub-keyed run-scoped sets/maps (reclaimed in O(1) on disposeRun)
  prePhase0SeededSteps: Map<string, boolean>
  programGraphLeadsSeeded: Set<string>
  circuitNotified: Set<string>
  agenticLaneCompleted: Set<string>
  emittedSealedHandleSets: Map<string, Set<string>>
  detLeadStepKeys: Set<string>
  detLeadGateRejected: Set<string>
  cappedLeadReported: Set<string>
  tierAStepKeys: Set<string>
  strandedBackstopReported: Set<string>
}

export function createRunOrchestrationState(runId: string): RunOrchestrationState {
  return {
    runId,
    plannerDirty: false,
    startedLabRun: false,
    agenticLaneStopping: false,
    verificationDraining: false,
    prePhase0SeededSteps: new Map(),
    programGraphLeadsSeeded: new Set(),
    circuitNotified: new Set(),
    agenticLaneCompleted: new Set(),
    emittedSealedHandleSets: new Map(),
    detLeadStepKeys: new Set(),
    detLeadGateRejected: new Set(),
    cappedLeadReported: new Set(),
    tierAStepKeys: new Set(),
    strandedBackstopReported: new Set(),
  }
}

type RunBooleanField = NonNullable<{
  [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends boolean ? K : never
}[keyof RunOrchestrationState]>

type RunOptionalField = NonNullable<{
  [K in keyof RunOrchestrationState]-?: undefined extends RunOrchestrationState[K] ? K : never
}[keyof RunOrchestrationState]>

type RunSubMapField<V> = NonNullable<{
  [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends Map<string, V> ? K : never
}[keyof RunOrchestrationState]>

type RunSubSetField = NonNullable<{
  [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends Set<string> ? K : never
}[keyof RunOrchestrationState]>

function extractPrefixedRunId(key: string, delimiter: ':' | '\0'): string {
  const idx = key.indexOf(delimiter)
  return idx > 0 ? key.slice(0, idx) : key
}

export interface DisposeRunStateHooks {
  onStepIds?: (stepIds: ReadonlySet<string>) => void
  onDetLeadConsumedIds?: (factIds: ReadonlySet<string>) => void
}

function makeBackedMap<V>(ops: {
  entries: () => Generator<[string, V], void, unknown>
  get: (key: string) => V | undefined
  has: (key: string) => boolean
  set: (key: string, value: V) => void
  delete: (key: string) => boolean
  clear: () => void
  size: () => number
}): Map<string, V> {
  const entries = () => ops.entries() as unknown as MapIterator<[string, V]>
  const view: Map<string, V> = {
    get size() { return ops.size() },
    get: ops.get,
    has: ops.has,
    set(key, value) { ops.set(key, value); return view },
    delete: ops.delete,
    clear: ops.clear,
    forEach(cb, thisArg) { for (const [k, v] of ops.entries()) cb.call(thisArg, v, k, view) },
    entries,
    *keys(): MapIterator<string> { for (const [k] of ops.entries()) yield k },
    *values(): MapIterator<V> { for (const [, v] of ops.entries()) yield v },
    [Symbol.iterator]: entries,
    [Symbol.toStringTag]: 'Map',
  }
  return view
}

function makeBackedSet(ops: {
  values: () => Generator<string, void, unknown>
  has: (key: string) => boolean
  add: (key: string) => void
  delete: (key: string) => boolean
  clear: () => void
  size: () => number
}): Set<string> {
  const values = () => ops.values() as unknown as SetIterator<string>
  const view = {
    get size() { return ops.size() },
    has: ops.has,
    add(key: string) { ops.add(key); return view },
    delete: ops.delete,
    clear: ops.clear,
    forEach(cb: (v: string, v2: string, s: Set<string>) => void, thisArg?: unknown) {
      for (const v of ops.values()) cb.call(thisArg, v, v, view as unknown as Set<string>)
    },
    *entries(): SetIterator<[string, string]> { for (const v of ops.values()) yield [v, v] },
    keys: values,
    values,
    [Symbol.iterator]: values,
    [Symbol.toStringTag]: 'Set',
  } as unknown as Set<string>
  return view
}

/**
 * Cohesive per-run state store backing `Execution` and `ExecReconPlanner`.
 * Exposes live `Map`/`Set` projection views for legacy external adapters while guaranteeing that
 * a single `disposeRun(runId)` call cancels timers/controllers and reclaims every field atomically.
 */
export class RunOrchestrationStateStore {
  private readonly byRun = new Map<string, RunOrchestrationState>()
  /** W3-C: instance-owned assignment ledger + pipeline (no runners registered yet); `disposeRun` releases the run's leases. */
  private readonly assignmentLedger = createAssignmentLedger()
  readonly assignmentPipeline = createAssignmentPipeline({ ledger: this.assignmentLedger, runners: {} })

  get size(): number { return this.byRun.size }
  has(runId: string): boolean { return this.byRun.has(runId) }
  get(runId: string): RunOrchestrationState | undefined { return this.byRun.get(runId) }
  runIds(): string[] { return [...this.byRun.keys()] }

  ensure(runId: string): RunOrchestrationState {
    let state = this.byRun.get(runId)
    if (!state) {
      state = createRunOrchestrationState(runId)
      this.byRun.set(runId, state)
    }
    return state
  }

  /** Single-call atomic cleanup of all per-run orchestration state, timers, and abort controllers. */
  disposeRun(runId: string, hooks?: DisposeRunStateHooks): boolean {
    this.assignmentLedger.releaseRun(runId)
    const state = this.byRun.get(runId)
    if (!state) return false
    try { state.plannerTimerCancel?.() } catch { /* ignore */ }
    try { state.runAuthInFlight?.abort() } catch { /* ignore */ }
    try { state.agenticLaneJob?.controller.abort(new Error('run disposed')) } catch { /* ignore */ }
    try { state.runLifecycleUnsub?.() } catch { /* ignore */ }
    if (state.stepIds && hooks?.onStepIds) hooks.onStepIds(state.stepIds)
    if (state.detLeadConsumedIds && hooks?.onDetLeadConsumedIds) hooks.onDetLeadConsumedIds(state.detLeadConsumedIds)
    this.byRun.delete(runId)
    return true
  }

  clear(hooks?: DisposeRunStateHooks): void {
    for (const runId of [...this.byRun.keys()]) this.disposeRun(runId, hooks)
  }

  /** Live `Map<runId, V>` projection over an optional field of `RunOrchestrationState`. */
  mapView<K extends RunOptionalField>(field: K): Map<string, NonNullable<RunOrchestrationState[K]>> {
    type V = NonNullable<RunOrchestrationState[K]>
    const byRun = this.byRun
    return makeBackedMap<V>({
      *entries() {
        for (const [runId, state] of byRun.entries()) {
          const val = state[field]
          if (val !== undefined) yield [runId, val as V]
        }
      },
      size() {
        let n = 0
        for (const state of byRun.values()) if (state[field] !== undefined) n += 1
        return n
      },
      get: runId => byRun.get(runId)?.[field] as V | undefined,
      has: runId => byRun.get(runId)?.[field] !== undefined,
      set: (runId, value) => { (this.ensure(runId) as unknown as Record<string, unknown>)[field] = value },
      delete: runId => {
        const state = byRun.get(runId)
        if (!state || state[field] === undefined) return false
        ;(state as unknown as Record<string, unknown>)[field] = undefined
        return true
      },
      clear: () => {
        for (const state of byRun.values()) (state as unknown as Record<string, unknown>)[field] = undefined
      },
    })
  }

  /** Live `Set<runId>` projection over a boolean flag of `RunOrchestrationState`. */
  setView(field: RunBooleanField): Set<string> {
    const byRun = this.byRun
    return makeBackedSet({
      *values() { for (const [runId, state] of byRun.entries()) if (state[field]) yield runId },
      size() {
        let n = 0
        for (const state of byRun.values()) if (state[field]) n += 1
        return n
      },
      has: runId => Boolean(byRun.get(runId)?.[field]),
      add: runId => { this.ensure(runId)[field] = true },
      delete: runId => {
        const state = byRun.get(runId)
        if (!state || !state[field]) return false
        state[field] = false
        return true
      },
      clear: () => { for (const state of byRun.values()) state[field] = false },
    })
  }

  /** Live `Map<prefixedKey, V>` projection where keys carry `${runId}${delimiter}...`. */
  prefixedMapView<V, K extends RunSubMapField<V>>(field: K, delimiter: ':' | '\0'): Map<string, V> {
    const byRun = this.byRun
    const sub = (key: string) => byRun.get(extractPrefixedRunId(key, delimiter))?.[field] as Map<string, V> | undefined
    return makeBackedMap<V>({
      *entries() {
        for (const state of byRun.values()) yield* (state[field] as Map<string, V>).entries()
      },
      size() {
        let n = 0
        for (const state of byRun.values()) n += (state[field] as Map<string, V>).size
        return n
      },
      get: key => sub(key)?.get(key),
      has: key => Boolean(sub(key)?.has(key)),
      set: (key, value) => { (this.ensure(extractPrefixedRunId(key, delimiter))[field] as Map<string, V>).set(key, value) },
      delete: key => Boolean(sub(key)?.delete(key)),
      clear: () => { for (const state of byRun.values()) (state[field] as Map<string, V>).clear() },
    })
  }

  /** Live `Set<prefixedKey>` projection where keys carry `${runId}${delimiter}...`. */
  prefixedSetView(field: RunSubSetField, delimiter: ':' | '\0'): Set<string> {
    const byRun = this.byRun
    const sub = (key: string) => byRun.get(extractPrefixedRunId(key, delimiter))?.[field] as Set<string> | undefined
    return makeBackedSet({
      *values() {
        for (const state of byRun.values()) yield* (state[field] as Set<string>).values()
      },
      size() {
        let n = 0
        for (const state of byRun.values()) n += (state[field] as Set<string>).size
        return n
      },
      has: key => Boolean(sub(key)?.has(key)),
      add: key => { (this.ensure(extractPrefixedRunId(key, delimiter))[field] as Set<string>).add(key) },
      delete: key => Boolean(sub(key)?.delete(key)),
      clear: () => { for (const state of byRun.values()) (state[field] as Set<string>).clear() },
    })
  }
}

const autoDisposedRunStates = new Set<WeakRef<RunOrchestrationStateStore>>()
registerRunDisposer('exec-dispatch:auto-run-states', runId => { for (const r of [...autoDisposedRunStates]) { const s = r.deref(); if (!s) autoDisposedRunStates.delete(r); else s.disposeRun(runId) } })
