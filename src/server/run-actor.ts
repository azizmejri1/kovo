/**
 * Option 2 — Move 5B: Explicit Per-Run `RunActor` FSM + Structured `TaskSupervisor`.
 *
 * Replaces `Execution`'s implicit poll-loop split-brain and detached `void` async chains with:
 *  1. An explicit finite-state machine (`RunActorState`) and validated transition table
 *     (`canTransition`, `RunActor.transition`) preventing illegal phase/status splits.
 *  2. A structured per-run `TaskSupervisor` backed by `RunContext` (`trackTask` + chained
 *     `AbortController`s + timer registration) so zero untracked async jobs outlive `stop()`
 *     or `deleteRun()`, and `actor.drainAndDispose()` deterministically aborts + drains all
 *     in-flight jobs before hard-delete (`M-16` / `H-26`).
 *  3. Host-only planner control signal trust helpers (`M-47`) preventing untrusted worker
 *     `record_fact` calls from spoofing `det_lead` or `hop_checkpoint` control facts.
 *  4. Per-run budget/telemetry/code-audit helpers extracted from `execution.ts`.
 *
 * fx-5 (Effect-Lite): teardown runs on the native `core/fx` `RunScope`. `RunContext` defers every
 * `registerResource()` onto its scope, so `drainAndDispose()` disposes run resources in strict LIFO
 * order (last registered — e.g. `run-state:cleanup` — first), and each supervised task's abort
 * links are owned by a per-task scope that detaches them when the task settles.
 *
 * C15 split: this file is the backward-compatible facade. The FSM + shared contracts live in
 * `orchestration/run-actor-types.ts`, the `TaskSupervisor` / rejection guard / request budget tracker in
 * `orchestration/run-actor-state.ts`, the stateless run helpers in `orchestration/run-actor-helpers.ts`, and
 * the Tier 3 approval coordinator core in `orchestration/run-actor-handlers.ts`; every public symbol is
 * re-exported here unchanged. `RunActor` and the concrete `RunTier3ApprovalCoordinator` stay here.
 */
import { and, eq } from 'drizzle-orm'
import { ActiveClock, registerRunClock } from './orchestration/scope/active-clock.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant, RequestBroker } from './boundary/transport/broker.ts'
import { cleanupStagedEntities } from './discovery/detectors/deterministic-engine.ts'
import { isTerminalStepStatus, type ChainStepTerminalStatus } from '../step-status.ts'
import { classifyWorkerErrorToStepStatus } from './orchestration/assignments/exec-dispatch.ts'
import type { ExecActiveJob } from './orchestration/exec-exchange.ts'
import type { NamedSecret } from './redact.ts'
import { RunContext, type RunDrainReport, type RunResourceRegistration } from './run-context.ts'
import { createRunScope, RunScopeRegistry, type RunScope, type RunScopeOptions } from './orchestration/scope/run-scope.ts'
import { createInitialRunState, type RunState } from './orchestration/state/types.ts'
import { approvalRequests, findings } from './storage/schema.ts'
import type { Assignment, Run, Store } from './store.ts'
import { RunTier3ApprovalCoordinatorBase } from './orchestration/run-actor-handlers.ts'
import { TaskSupervisor } from './orchestration/run-actor-state.ts'
import {
  canTransition,
  InvalidRunTransitionError,
  isTerminalRunActorState,
  RUN_ACTOR_TRANSITIONS,
  type RunActorDisposeOptions,
  type RunActorOptions,
  type RunActorState,
  type RunActorTransitionRecord,
  type SpawnTaskOptions,
  type SupervisedTask,
  type TerminalRunActorState,
} from './orchestration/run-actor-types.ts'

export {
  canTransition,
  deriveRunActorState,
  InvalidRunTransitionError,
  isTerminalRunActorState,
  RUN_ACTOR_TRANSITIONS,
  TERMINAL_RUN_ACTOR_STATES,
} from './orchestration/run-actor-types.ts'
export type {
  AssignmentMetricsContext,
  FloorMetricsContext,
  OrphanedRejectionLogEntry,
  PhaseRequestState,
  RequestBudgetSnapshot,
  RunActorDisposeOptions,
  RunActorOptions,
  RunActorState,
  RunActorTransitionRecord,
  SpawnTaskOptions,
  SupervisedTask,
  TaskDrainResult,
  TerminalRunActorState,
  Tier3ApprovalCoordinatorHost,
  TrackedActiveRunChecks,
} from './orchestration/run-actor-types.ts'
export {
  installRunActorRejectionGuard,
  isOrphanedRunAbortError,
  PhaseRequestBudgetTracker,
  TaskSupervisor,
} from './orchestration/run-actor-state.ts'
export {
  buildWorkerApprovalRequestFacts,
  HOST_FLOOR_PRODUCER,
  HOST_PLANNER_PRODUCER,
  isExecutionRunTrackedActive,
  isTrustedHostControlFact,
  pauseRunsForKillSwitch,
  PHASE_A_FLOOR_MAX_WALL_CLOCK_MS,
  PHASE_A_FLOOR_MIN_WALL_CLOCK_MS,
  PHASE_A_FLOOR_WALL_CLOCK_SHARE,
  recordRunAssignmentMetrics,
  recordRunFloorMetrics,
  resolveAutoApprovalDecidedBy,
  resolvePhaseAFloorWallClockMs,
  resolveRunTenantId,
  rollbackRejectedWorkerSpawn,
  trackDetLeadFactForRun,
  TRUSTED_DET_LEAD_SOURCES,
  WORKER_FACT_PRODUCER,
} from './orchestration/run-actor-helpers.ts'

const DEFAULT_HISTORY_LIMIT = 64

export class RunActor {
  readonly runId: string
  readonly context: RunContext
  readonly supervisor: TaskSupervisor
  /** Pause-aware active clock for this run; automatically freezes while in `'paused'` state. */
  readonly clock: ActiveClock
  /** W3-A1 orchestration `RunScope` (LIFO disposers, tombstone telemetry); disposed in `drainAndDispose()`. */
  readonly scope: RunScope
  private readonly unregisterRunClock: () => void
  private currentState: RunActorState
  private readonly history: RunActorTransitionRecord[] = []
  private readonly maxHistory: number
  private draining = false
  private disposePromise: Promise<RunDrainReport> | null = null

  constructor(options: RunActorOptions) {
    this.context = options.context
    this.runId = options.context.runId
    this.supervisor = new TaskSupervisor(options.context)
    this.scope = createRunScope(this.runId, { parentSignal: options.context.signal })
    this.currentState = options.initialState ?? 'queued'
    this.maxHistory = Math.max(8, options.maxHistory ?? DEFAULT_HISTORY_LIMIT)
    this.clock = new ActiveClock()
    if (this.currentState === 'paused') {
      this.clock.pause('run_paused')
    } else if (isTerminalRunActorState(this.currentState)) {
      this.clock.pause('run_terminal')
    }
    this.unregisterRunClock = registerRunClock(this.runId, this.clock)
  }

  activeElapsedMs(): number {
    return this.clock.activeElapsedMs()
  }

  /** W3-A1 bridge: a fresh registry for orchestration-owned scopes (instance-owned, no module state). */
  static createScopeRegistry(opts?: RunScopeOptions): RunScopeRegistry { return new RunScopeRegistry(opts) }

  /** W3-A1 bridge: canonical initial orchestration `RunState`, with `status` mapped from the actor FSM. */
  initialRunState(): RunState {
    const s = this.currentState
    const status = s === 'queued' || s === 'awaiting_scope' ? 'waiting' : s === 'paused' ? 'paused' : s === 'completed' ? 'complete' : s === 'failed' ? 'failed' : s === 'canceled' ? 'stopped' : 'running'
    return createInitialRunState(this.runId, { status })
  }

  get state(): RunActorState {
    return this.currentState
  }

  get signal(): AbortSignal {
    return this.context.signal
  }

  get isTerminal(): boolean {
    return isTerminalRunActorState(this.currentState)
  }

  get isDraining(): boolean {
    return this.draining || this.disposePromise !== null || this.supervisor.isDraining || this.context.isDraining
  }

  /** True once the actor is draining, disposed, or its context has been aborted (R2-H-17). */
  get isDisposed(): boolean {
    return (
      this.draining
      || this.disposePromise !== null
      || this.supervisor.isDraining
      || this.context.isDisposed
      || this.context.isDraining
      || this.context.isAborted
    )
  }

  get activeTaskCount(): number {
    return this.supervisor.activeCount
  }

  get transitions(): ReadonlyArray<RunActorTransitionRecord> {
    return this.history
  }

  canTransitionTo(to: RunActorState): boolean {
    return canTransition(this.currentState, to)
  }

  /**
   * Perform a validated FSM state transition. Throws `InvalidRunTransitionError` if the edge
   * is illegal according to `RUN_ACTOR_TRANSITIONS`.
   */
  transition(to: RunActorState, reason = ''): RunActorState {
    if (!canTransition(this.currentState, to)) {
      throw new InvalidRunTransitionError(this.runId, this.currentState, to, reason)
    }
    const from = this.currentState
    this.currentState = to
    if (from !== 'paused' && to === 'paused') {
      this.clock.pause('run_paused')
      void this.context.reconcileResourcesForState('paused')
    } else if (from === 'paused' && to !== 'paused') {
      this.clock.resume('run_paused')
      if (!isTerminalRunActorState(to)) void this.context.reconcileResourcesForState('running')
    }
    if (isTerminalRunActorState(to)) {
      this.clock.pause('run_terminal')
    }
    this.history.push({ from, to, reason, at: Date.now() })
    if (this.history.length > this.maxHistory) {
      this.history.shift()
    }
    return this.currentState
  }

  /**
   * Synchronize actor state to `to`. Returns immediately if already in `to`, otherwise validates
   * via `transition(to, reason)`.
   */
  syncState(to: RunActorState, reason = ''): RunActorState {
    if (this.currentState === to) return this.currentState
    return this.transition(to, reason)
  }

  /**
   * Reconcile a non-terminal actor with a persisted SQLite state jump (e.g. `queued -> verifying`,
   * `recon -> verifying`, `investigating -> completed` after restore/skip) by walking the shortest
   * legal path in `RUN_ACTOR_TRANSITIONS`. Terminal actors are never mutated (caller must dispose
   * and mint a fresh actor on resume).
   */
  reconcileWithPersisted(to: RunActorState, reason = ''): RunActorState {
    if (this.currentState === to || this.isTerminal) return this.currentState
    if (canTransition(this.currentState, to)) {
      return this.transition(to, reason)
    }
    const queue: Array<{ state: RunActorState; path: RunActorState[] }> = [
      { state: this.currentState, path: [] },
    ]
    const visited = new Set<RunActorState>([this.currentState])
    while (queue.length > 0) {
      const current = queue.shift()!
      const nextStates = RUN_ACTOR_TRANSITIONS[current.state]
      if (!nextStates) continue
      for (const next of nextStates) {
        if (visited.has(next)) continue
        if (next === 'stopping' && to !== 'stopping') continue
        const nextPath = [...current.path, next]
        if (next === to) {
          for (let i = 0; i < nextPath.length; i += 1) {
            const hop = nextPath[i]!
            const hopReason = i === nextPath.length - 1 ? reason : `${reason || 'reconcile'}:hop`
            this.transition(hop, hopReason)
          }
          return this.currentState
        }
        visited.add(next)
        if (!isTerminalRunActorState(next)) {
          queue.push({ state: next, path: nextPath })
        }
      }
    }
    return this.currentState
  }

  /** Spawn a supervised async task bound to this run's `RunContext`. */
  spawn<T = void>(
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options?: SpawnTaskOptions,
  ): SupervisedTask<T> {
    return this.supervisor.spawn(label, fn, options)
  }

  /** Schedule a run-owned timer cleared automatically on stop/dispose. */
  scheduleTimer(label: string, delayMs: number, fn: () => void): () => void {
    return this.supervisor.scheduleTimer(label, delayMs, fn)
  }

  /** Register a disposable or pause-aware run resource on the underlying `RunContext`. */
  registerResource(name: string, disposeOrDescriptor: RunResourceRegistration): () => void {
    return this.context.registerResource(name, disposeOrDescriptor)
  }

  /** Register a raw Node timer on the underlying `RunContext`. */
  registerTimer(
    name: string,
    timer: ReturnType<typeof setTimeout> | ReturnType<typeof setInterval>,
  ): () => void {
    return this.context.registerTimer(name, timer)
  }

  /**
   * Deterministic teardown barrier:
   *  1. Transitions actor to `stopping` (if not already terminal/stopping).
   *  2. Aborts all supervised tasks & drains them via `TaskSupervisor` + `RunContext.drainAndDispose()`.
   *  3. Executes every registered disposer (vault RAM+disk eviction, OOB unsubscribe, lab stop, etc.).
   *  4. Settles actor into `terminalState` (default `'canceled'`).
   */
  drainAndDispose(options: RunActorDisposeOptions = {}): Promise<RunDrainReport> {
    if (this.disposePromise) {
      return this.disposePromise.then(report => ({ ...report, alreadyDisposed: true }))
    }
    this.draining = true
    this.supervisor.markDraining()
    this.disposePromise = this.performDrainAndDispose(options)
    return this.disposePromise
  }

  private async performDrainAndDispose(options: RunActorDisposeOptions): Promise<RunDrainReport> {
    const terminalState: TerminalRunActorState = options.terminalState ?? 'canceled'
    const reason = options.reason ?? `run ${terminalState}`

    if (!this.isTerminal && this.currentState !== 'stopping') {
      if (canTransition(this.currentState, 'stopping')) {
        this.transition('stopping', reason)
      }
    }

    const abortError = new Error(`RunActor "${this.runId}" stopping (${reason}).`)
    this.supervisor.abortAll(abortError)
    this.context.abort(abortError)

    const report = await this.context.drainAndDispose(options.timeoutMs)

    if (!this.isTerminal && canTransition(this.currentState, terminalState)) {
      this.transition(terminalState, reason)
    }

    await this.scope.dispose(reason)
    this.unregisterRunClock()
    this.clock.dispose()

    return report
  }
}

/** Bounded verification worker retry ceiling (`H-27`: 1 initial attempt + 1 retry). */
export const MAX_VERIFICATION_WORKER_ATTEMPTS = 2

/**
 * Record a verification or retest worker failure (`H-27`):
 *  - Verification workers retry up to `MAX_VERIFICATION_WORKER_ATTEMPTS` before marking `failed`.
 *  - Exhausted verification workers durably mark pending findings `inconclusive`.
 */
export function recordVerificationOrRetestFailure(
  storage: Store,
  run: Run,
  claimed: Assignment,
  eventPrefix: 'worker' | 'retest',
  failureLabel: string,
  msg: string,
): void {
  const isVerification = eventPrefix === 'worker' && claimed.phase === 'verification'
  const nextAttempt = (claimed.attempt ?? 0) + 1
  storage.transaction(() => {
    if (isVerification && nextAttempt < MAX_VERIFICATION_WORKER_ATTEMPTS) {
      storage.updateWorker(claimed.id, {
        status: 'queued',
        attempt: nextAttempt,
        outcome: `Attempt ${nextAttempt}/${MAX_VERIFICATION_WORKER_ATTEMPTS} failed (retrying): ${msg}`,
        lease: null,
        leaseExpiresAt: null,
      })
      storage.event(
        run.id,
        'worker.retrying',
        `${failureLabel} (attempt ${nextAttempt}/${MAX_VERIFICATION_WORKER_ATTEMPTS}); requeuing: ${msg}`,
        { assignmentId: claimed.id, attempt: nextAttempt, maxAttempts: MAX_VERIFICATION_WORKER_ATTEMPTS },
      )
      return
    }
    storage.updateWorker(claimed.id, {
      status: 'failed',
      attempt: nextAttempt,
      outcome: msg,
      lease: null,
      leaseExpiresAt: null,
    })
    storage.event(run.id, `${eventPrefix}.failed`, `${failureLabel}: ${msg}`, {
      assignmentId: claimed.id,
      attempt: nextAttempt,
    })
    if (isVerification && claimed.stepId) {
      const latestRun = storage.run(run.id)
      const rows = storage.db.select().from(findings).where(and(
        eq(findings.runId, run.id),
        eq(findings.goalRevision, claimed.goalRevision),
        eq(findings.replaySpecId, claimed.stepId),
      )).all()
      for (const row of rows) {
        if (row.finding.status !== 'pending') continue
        storage.updateProposedFinding(latestRun, row.id, {
          replaySpecId: claimed.stepId,
          verificationTier: null,
          finding: {
            status: 'inconclusive',
            verificationTier: undefined,
            reason: `Verification failed after ${nextAttempt} attempts: ${msg}`,
            confidence: 'low',
          },
        })
      }
    }
  }, { behavior: 'immediate' })
}

export async function drainTimedOutRunActor(
  runId: string,
  timedOutActors: Map<string, RunActor>,
  timeoutMs = 2_500,
): Promise<RunDrainReport | null> {
  const lingering = timedOutActors.get(runId)
  if (!lingering) return null
  const drain = await lingering.supervisor.drain(timeoutMs)
  if (lingering.activeTaskCount === 0) timedOutActors.delete(runId)
  return {
    runId,
    aborted: true,
    alreadyDisposed: true,
    tasksTotal: drain.total,
    tasksDrained: drain.drained,
    tasksTimedOut: lingering.activeTaskCount,
    resourcesTotal: 0,
    resourcesDisposed: 0,
    resourceErrors: [],
    durationMs: drain.durationMs,
  }
}

export async function teardownRunStaging(input: {
  runId: string
  storage: Store
  broker: RequestBroker
  stagingGrants: Map<string, Grant>
  stagingTaggedMutations: Map<string, number>
  stagingUntaggedSkipped: Map<string, number>
  stagingCleaned: Map<string, number>
  stagingCreatedEntities: Map<string, Set<string>>
}): Promise<void> {
  const { runId } = input
  const grant = input.stagingGrants.get(runId)
  if (!grant) return
  input.stagingGrants.delete(runId)
  try {
    if ((input.stagingTaggedMutations.get(runId) ?? 0) > 0) {
      const removed = await cleanupStagedEntities({
        endpoints: input.storage.listEndpoints(runId),
        runId,
        broker: input.broker,
        grant,
        signal: AbortSignal.timeout(8_000),
        log: (kind, message, data) => {
          try { input.storage.event(runId, kind, message, data ?? {}) } catch { /* run may be gone */ }
        },
      })
      if (removed > 0) input.stagingCleaned.set(runId, (input.stagingCleaned.get(runId) ?? 0) + removed)
      input.storage.event(runId, 'staging.teardown', `Staging teardown cleaned ${removed} tagged entit${removed === 1 ? 'y' : 'ies'}.`, {
        stagingTaggedMutations: input.stagingTaggedMutations.get(runId) ?? 0,
        stagingUntaggedSkipped: input.stagingUntaggedSkipped.get(runId) ?? 0,
        stagingCleaned: input.stagingCleaned.get(runId) ?? 0,
      })
    }
  } catch { /* teardown is best-effort; never block shutdown */ }
  input.stagingCreatedEntities.delete(runId)
  input.stagingTaggedMutations.delete(runId)
  input.stagingUntaggedSkipped.delete(runId)
  input.stagingCleaned.delete(runId)
}

/**
 * Concrete per-run Tier 3 approval coordinator: the `orchestration/run-actor-handlers.ts` core plus the
 * synchronized batch path, settled-worker reconciliation, and the one direct approval-row write.
 */
export class RunTier3ApprovalCoordinator extends RunTier3ApprovalCoordinatorBase {
  executeApprovedBatch(
    job: ExecActiveJob,
    requests: BrokerHttpRequest[],
    grant: Grant,
    signal: AbortSignal,
    options: {
      stepTitle: string
      rationale?: string
      secrets: readonly NamedSecret[]
      execute?: () => Promise<BrokerExchangeResult[]>
    },
  ): Promise<BrokerExchangeResult[]> {
    return this.executeApprovedBrokerGroup(job, requests, signal, {
      isRaceBurst: false,
      rationale: options.rationale ?? `Tier 3 synchronized batch (${requests.length} requests) during step "${options.stepTitle}"`,
      requestPreview: JSON.stringify({
        count: requests.length,
        items: requests.map((request, index) => ({
          index,
          method: request.method,
          origin: request.origin,
          pathAndQuery: request.pathAndQuery,
          persona: request.persona ?? null,
          bodyPreview: request.body?.slice(0, 300) ?? null,
          multipartPartsCount: request.multipartParts?.length ?? 0,
        })),
      }, null, 2),
      denyLabel: 'batch',
      secrets: options.secrets,
      execute: options.execute ?? (() => this.host.broker.executeBatch(requests, grant, signal)),
    })
  }

  protected settlePendingApprovalRequest(approvalId: string, status: 'expired' | 'canceled', decidedAt: number): void {
    this.host.storage.db.update(approvalRequests).set({ status, decidedAt })
      .where(and(eq(approvalRequests.id, approvalId), eq(approvalRequests.status, 'pending'))).run()
  }

  reconcileSettledApprovalWorkers(run: Run): void {
    const now = Date.now()
    const workers = this.host.storage.workerList(run.id)
    const waitingWorkers = workers.filter(
      w => w.status === 'waiting_approval' && !this.host.active.has(w.id) && !this.activeWaiters.has(w.id),
    )
    if (waitingWorkers.length > 0) {
      const requests = this.host.storage.listApprovalRequests(run.id)
      for (const worker of waitingWorkers) {
        const forWorker = requests.filter(r => r.assignmentId === worker.id)
        if (!forWorker.length) {
          this.reconcileApprovedOrOrphanedWaiter(run.id, worker, 'no approval request')
          continue
        }
        let hasLivePending = false
        for (const req of forWorker) {
          if (req.status !== 'pending') continue
          if (now >= req.expiresAt) {
            try {
              this.settlePendingApprovalRequest(req.id, 'expired', now)
              req.status = 'expired'
              req.decidedAt = now
            } catch { /* ignore */ }
          } else {
            hasLivePending = true
          }
        }
        if (hasLivePending) continue
        const latest = [...forWorker].sort((a, b) => (b.decidedAt ?? b.createdAt) - (a.decidedAt ?? a.createdAt))[0]
        if (!latest) continue
        if (latest.status === 'approved') {
          // R2-H-18 / H-28c: approved request with no active waiter must requeue/reset so runs never wedge.
          this.reconcileApprovedOrOrphanedWaiter(run.id, worker, 'approved without active waiter')
        } else if (latest.status === 'denied' || latest.status === 'expired' || latest.status === 'canceled') {
          this.terminateApprovalBlockedAssignment(run.id, worker.id, latest.status)
        }
      }
    }

    if (run.phase === 'investigation') {
      const workerById = new Map(this.host.storage.workerList(run.id).map(w => [w.id, w]))
      let updatedAnyStep = false
      for (const step of this.host.storage.listChainSteps(run.id, run.goalRevision)) {
        if (isTerminalStepStatus(step.status) || step.status !== 'running' || !step.assignedWorkerId) continue
        if (this.host.active.has(step.assignedWorkerId) || this.activeWaiters.has(step.assignedWorkerId)) continue
        const assigned = workerById.get(step.assignedWorkerId)
        if (!assigned) continue
        let reconciledStatus: ChainStepTerminalStatus | null = null
        if (assigned.status === 'complete') reconciledStatus = 'complete'
        else if (assigned.status === 'failed') reconciledStatus = classifyWorkerErrorToStepStatus(assigned.outcome)
        else if (assigned.status === 'canceled') {
          if (/Canceled by operator|Tier 3 approval/i.test(assigned.outcome ?? '')) reconciledStatus = 'canceled'
          else { this.host.storage.updateChainStep(step.id, { status: 'ready', assignedWorkerId: null }); updatedAnyStep = true }
        }
        if (reconciledStatus && isTerminalStepStatus(reconciledStatus)) {
          this.host.storage.updateChainStep(step.id, { status: reconciledStatus, assignedWorkerId: assigned.id })
          updatedAnyStep = true
        }
      }
      if (updatedAnyStep) {
        try { this.host.storage.refreshReadyChainSteps(run.id, run.goalRevision) } catch { /* ignore */ }
      }
    }
  }
}
