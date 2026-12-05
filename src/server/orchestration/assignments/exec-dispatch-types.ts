/**
 * Type-only contracts for the exec dispatch scheduler (split out of `exec-dispatch.ts`, which
 * re-exports every public name here). No runtime code lives in this module.
 */
import type { PersonaResourceQueueItem } from '../../runtime/agent/agent-session.ts'
import type { WaveProgressDecision } from '../../frontier-scheduler.ts'
import type { ProviderFailureError, ProviderFailureKind } from '../../runtime/llm/provider.ts'
import type { RunSafetyBudgets } from '../../run-safety-budgets.ts'
import type { Fact, Run, Store } from '../../store.ts'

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

export interface PhaseRequestBudgets {
  /** Requests the deterministic floor (Phase A) may spend. */
  floor: number
  /** Requests agentic investigation (Phase B) may spend. Never borrowed from Phase A. */
  agent: number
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

export interface LlmPlannerGateDecision {
  invokeLlm: boolean
  reason: LlmPlannerGateReason
}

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
  | 'planned'
  | 'filteredAlreadyConfirmed'
  | 'filteredCap'
  | 'filteredDep'
  | 'filteredDedupe'
  | 'filteredNoAsset'
  | 'filteredBudget'
  | 'enqueued'

export type WorkerSessionExitStatus =
  | 'completed'
  | 'turn_limit'
  | 'nudged_out'
  | 'wall_clock_rotated'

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

export interface DispatchFunnelStep {
  id: string
  status: string
  dependsOnFactIds?: readonly string[]
  dependsOnStepIds?: readonly string[]
  sourceOrigins?: readonly string[]
}

export interface ReconcileUnavailableOriginStepsInput {
  storage: Pick<
    Store,
    | 'listChainSteps'
    | 'updateChainStep'
    | 'refreshReadyChainSteps'
    | 'event'
    | 'upsertCoverageEntry'
  >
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

export interface MultiTrialExpansion<T> {
  step: T
  /** Total size of the trial group (1 = no expansion). Never exceeds the surplus budget. */
  fanout: number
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

export interface ReinvestigationVerdict {
  /** False means the scheduler must not queue another pass for this route/class. */
  allowed: boolean
  /** Investigation count *after* this call when allowed (the attempted count when capped). */
  count: number
  capped: boolean
  /** New chain primitive / parent evidence bypassed (or re-opened) the cap. */
  unlocked: boolean
}

/** A lead only reaches the scheduler when a control contrast / near-miss exists. */
export interface DetLeadEvidenceGate {
  admitted: boolean
  reason: string
}

export type DispatchLane =
  | 'lead'
  | 'route'
  | 'workflow'
  | 'business_logic'
  | 'race'
  | 'chain'
  | 'other'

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
  edgeProtectedOrigins?: ReadonlyArray<
    string | { origin: string; reason?: string; status?: number; requestsUsed?: number }
  >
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
  budgets?: Partial<
    Pick<
      RunSafetyBudgets,
      | 'originQuarantineMin52xCount'
      | 'originQuarantineMin401Count'
      | 'originQuarantineMinDistinctPaths'
      | 'originQuarantineWindowMs'
    >
  >
  /** Reference clock in epoch ms for `originQuarantineWindowMs` filtering (defaults to latest probe timestamp). */
  nowMs?: number
}

export interface DetectQuarantinedOriginsResult {
  quarantined: Map<string, QuarantinedOriginRecord>
  quarantinedSet: Set<string>
  activeOrigins: string[]
  records: QuarantinedOriginRecord[]
}

export interface PerOriginFairnessOptions<T> {
  limit: number
  maxOriginShare?: number
  existingCountsByOrigin?: ReadonlyMap<string, number>
  existingTotal?: number
  originOf: (item: T) => string | undefined
  quarantinedOrigins?: ReadonlySet<string>
}

export interface HighRiskEndpointCandidate {
  origin: string
  method: string
  pathTemplate: string
  riskScore: number
  source?: string | null
  coveragePct?: number | null
  testedClasses?: readonly string[] | null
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

export type CodeAuditChainRole =
  | 'outbound_fetch'
  | 'signing_webhook'
  | 'info_disclosure'
  | 'auth_session'
  | 'privileged_mutation'
  | 'async_worker'
  | 'cache_permission'
  | 'request_parsing'

export interface NormalizedCodeAuditSuspect {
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

export interface PlannedCodeAuditSuspect {
  item: NormalizedCodeAuditSuspect
  title: string
  priority: number
  declaredHops: number
  index: number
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
