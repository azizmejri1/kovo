/**
 * C15 split of `src/server/run-actor.ts` — the run-actor contract surface: the explicit per-run FSM
 * (`RunActorState`, validated `RUN_ACTOR_TRANSITIONS`, `canTransition`, `deriveRunActorState`) plus the
 * option / context / host interfaces shared by the supervisor, budget, telemetry and Tier 3 approval modules.
 * `run-actor.ts` re-exports every symbol here unchanged.
 */
import type { StateChangeApprovalLedger } from '../boundary/transport/approval-judge.ts'
import type { RequestBroker } from '../boundary/transport/broker.ts'
import type { ExecBoardManager } from './frontier/exec-board.ts'
import type { AssignmentThroughputMetrics } from './assignments/exec-dispatch.ts'
import type { ExecActiveJob } from './exec-exchange.ts'
import type {
  ExecGapValidationCounts,
  ExecProofObligationCounts,
} from './assignments/exec-worker-runner.ts'
import type { NamedSecret } from '../redact.ts'
import type { RunContext } from '../run-context.ts'
import type { Run, Store } from '../store.ts'
import type { BurstApprovalInstances } from '../tier3-approval.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'

export type RunActorState =
  | 'queued'
  | 'initializing'
  | 'recon'
  | 'awaiting_scope'
  | 'investigating'
  | 'verifying'
  | 'paused'
  | 'stopping'
  | 'completed'
  | 'failed'
  | 'canceled'

export type TerminalRunActorState = 'completed' | 'failed' | 'canceled'

export const TERMINAL_RUN_ACTOR_STATES: ReadonlySet<RunActorState> = new Set<RunActorState>([
  'completed',
  'failed',
  'canceled',
])

/**
 * Validated explicit FSM transition table.
 * Terminal states (`completed`, `failed`, `canceled`) have zero outgoing edges.
 * `stopping` may only settle into a terminal state.
 * `queued` / `paused` / `investigating` cannot jump directly to `completed` without `verifying` or `stopping`.
 */
export const RUN_ACTOR_TRANSITIONS: Readonly<Record<RunActorState, ReadonlySet<RunActorState>>> = {
  queued: new Set<RunActorState>([
    'initializing',
    'recon',
    'paused',
    'stopping',
    'failed',
    'canceled',
  ]),
  initializing: new Set<RunActorState>([
    'recon',
    'awaiting_scope',
    'investigating',
    'paused',
    'stopping',
    'failed',
    'canceled',
  ]),
  recon: new Set<RunActorState>([
    'awaiting_scope',
    'initializing',
    'investigating',
    'paused',
    'stopping',
    'failed',
    'canceled',
  ]),
  awaiting_scope: new Set<RunActorState>([
    'initializing',
    'recon',
    'investigating',
    'paused',
    'stopping',
    'failed',
    'canceled',
  ]),
  investigating: new Set<RunActorState>([
    'verifying',
    'initializing',
    'awaiting_scope',
    'paused',
    'stopping',
    'failed',
    'canceled',
  ]),
  verifying: new Set<RunActorState>([
    'completed',
    'investigating',
    'paused',
    'stopping',
    'failed',
    'canceled',
  ]),
  paused: new Set<RunActorState>([
    'initializing',
    'recon',
    'awaiting_scope',
    'investigating',
    'verifying',
    'stopping',
    'failed',
    'canceled',
  ]),
  stopping: new Set<RunActorState>(['completed', 'failed', 'canceled']),
  completed: new Set<RunActorState>(),
  failed: new Set<RunActorState>(),
  canceled: new Set<RunActorState>(),
}

export class InvalidRunTransitionError extends Error {
  readonly code = 'INVALID_RUN_TRANSITION'
  readonly runId: string
  readonly from: RunActorState
  readonly to: RunActorState

  constructor(runId: string, from: RunActorState, to: RunActorState, reason?: string) {
    super(
      `Invalid RunActor transition for run "${runId}": ${from} -> ${to}${reason ? ` (${reason})` : ''}.`,
    )
    this.name = 'InvalidRunTransitionError'
    this.runId = runId
    this.from = from
    this.to = to
  }
}

export function canTransition(from: RunActorState, to: RunActorState): boolean {
  if (from === to) return false
  return RUN_ACTOR_TRANSITIONS[from]?.has(to) ?? false
}

export function isTerminalRunActorState(state: RunActorState): state is TerminalRunActorState {
  return TERMINAL_RUN_ACTOR_STATES.has(state)
}

/** Map persisted Store `(status, phase)` onto canonical `RunActorState`. */
export function deriveRunActorState(run: Pick<Run, 'status' | 'phase'>): RunActorState {
  if (run.status === 'complete' || run.phase === 'complete') return 'completed'
  if (run.status === 'failed') return 'failed'
  if (run.status === 'stopped') return 'canceled'
  if (run.status === 'paused' || run.status === 'budget_paused') return 'paused'
  if (run.phase === 'review') return 'awaiting_scope'
  if (run.phase === 'discovery') return 'recon'
  if (run.phase === 'threat_model') return 'initializing'
  if (run.phase === 'investigation') return 'investigating'
  if (run.phase === 'verification') return 'verifying'
  return 'queued'
}

export interface RunActorTransitionRecord {
  from: RunActorState
  to: RunActorState
  reason: string
  at: number
}

export interface SpawnTaskOptions {
  /** Optional external AbortController to chain with the run's signal (defaults to a fresh one). */
  controller?: AbortController
  /** Optional additional AbortSignal whose abort also cancels this task. */
  signal?: AbortSignal
  /** Optional error observer invoked on non-abort failures (prevents unhandled rejections). */
  onError?: (error: unknown) => void
}

export interface SupervisedTask<T = void> {
  readonly id: number
  readonly label: string
  readonly controller: AbortController
  readonly signal: AbortSignal
  readonly promise: Promise<T | undefined>
  /** `false` when rejected because the supervisor/actor is draining, disposed, or aborted. */
  readonly started: boolean
  abort(reason?: unknown): void
}

export interface TaskDrainResult {
  total: number
  drained: number
  timedOut: number
  durationMs: number
}

export interface RunActorOptions {
  context: RunContext
  initialState?: RunActorState
  maxHistory?: number
}

export interface RunActorDisposeOptions {
  terminalState?: TerminalRunActorState
  reason?: string
  timeoutMs?: number
}

export interface OrphanedRejectionLogEntry {
  kind: 'run_actor.orphaned_abort_rejection'
  message: string
  isAbort: boolean
}

export interface PhaseRequestState {
  floorBudget: number
  agentBudget: number
  baselineRequests: number
  floorRequests: number
  floorSettled: boolean
  floorBudgetExhausted: boolean
  agentBudgetExhausted: boolean
  agentExhaustedReported: boolean
  floorExhaustedReported: boolean
  agentSettled: boolean
  agentRequests: number
}

export interface RequestBudgetSnapshot {
  requestBudgetMode: 'split' | 'single'
  floorRequests: number
  floorRequestBudget: number | null
  agentRequests: number | null
  agentRequestBudget: number | null
  totalRequestBudget: number | null
  floorBudgetExhausted: boolean
  agentBudgetExhausted: boolean
  terminationReason: string | null
}

export interface FloorMetricsContext {
  storage: Store
  safeEvent: (
    runId: string,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ) => void
  laneStartedAt: Map<string, number>
  laneWallByRun: Map<string, number>
  agenticFloorStartedAt: Map<string, number>
  agenticFloorFinishedAt: Map<string, number>
  agenticFloorDispatchedAt: Map<string, number>
  detLeadConsumed: Set<string>
  detLeadConsumedByRun?: Map<string, Set<string>>
  requestBudgetSnapshot: (runId: string, floorReportedRequests: number) => RequestBudgetSnapshot
}

export interface TrackedActiveRunChecks {
  disposingRuns: Map<string, unknown>
  actors: Map<string, { activeTaskCount: number }>
  timedOutActors: Map<string, { activeTaskCount: number }>
  runtime: { getRunContext: (runId: string) => { activeTaskCount: number } | undefined }
  coordinator: Map<string, unknown>
  threatModeling: Map<string, unknown>
  plannerTasks: Map<string, unknown>
  runAuthInFlight: Map<string, unknown>
  agenticLaneJobs: Map<string, unknown>
  verificationDraining: Set<string>
  active: Map<string, { assignment: { runId: string } }>
}

export interface AssignmentMetricsContext {
  storage: Store
  backend: WorkerBackend
  safeEvent: (
    runId: string,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ) => void
  assignmentWallByRun: Map<string, number[]>
  completedAssignmentWallByRun: Map<string, number[]>
  turnLatencyByRun: Map<string, number[]>
  earlyExitTurnsSavedByRun: Map<string, number>
  providerStallTurnsByRun: Map<string, number>
  providerStallRetriesByRun: Map<string, number>
  providerStallTimeoutsByRun: Map<string, number>
  providerStallWallSavedByRun: Map<string, number>
  warmPoolPolicyRotationsByRun: Map<string, number>
  wallClockRotationsByRun: Map<string, number>
  proofObligationByRun: Map<string, ExecProofObligationCounts>
  gapValidationByRun: Map<string, ExecGapValidationCounts>
  lastAssignmentMetrics: Map<string, AssignmentThroughputMetrics>
}

export interface Tier3ApprovalCoordinatorHost {
  storage: Store
  broker: RequestBroker
  active: Map<string, ExecActiveJob>
  pendingTier3ApprovalKeys: Set<string>
  stateChangeApprovals: StateChangeApprovalLedger
  burstApprovalInstances: BurstApprovalInstances
  authorize: (job: ExecActiveJob) => boolean
  check: (job: ExecActiveJob) => Run
  phaseRequestRemaining: (run: Run) => number | null
  postApprovalCard: (
    run: Run,
    assignmentId: string,
    input: Parameters<ExecBoardManager['postApprovalCard']>[2],
    secrets?: readonly NamedSecret[],
  ) => unknown
  postApprovalResolution: (
    run: Run,
    assignmentId: string,
    input: Parameters<ExecBoardManager['postApprovalResolution']>[2],
  ) => void
  registerTimer?: (runId: string, name: string, timer: ReturnType<typeof setInterval>) => () => void
  scheduleWake: () => void
}
