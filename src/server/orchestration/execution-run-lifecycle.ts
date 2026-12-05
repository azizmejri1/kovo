/**
 * `Execution` run-lifecycle layer: run actors and supervised tasks, liveness emission, run
 * disposal/deletion, scheduler start/stop, checkpoints and lifecycle/planner tracing.
 */
import { ExecutionContract } from './execution-contract.ts'
import { RunDeleteBusyError, type Run } from '../store.ts'
import { settleTerminalBoardMembers } from './run-wallclock-helper.ts'
import { emitRunLivenessViolations } from './execution-liveness.ts'
import {
  RunActor,
  deriveRunActorState,
  drainTimedOutRunActor,
  installRunActorRejectionGuard,
  isExecutionRunTrackedActive,
  resolveRunTenantId,
  teardownRunStaging,
  trackDetLeadFactForRun,
  type RunActorDisposeOptions,
  type SpawnTaskOptions,
  type SupervisedTask,
  type TerminalRunActorState,
} from '../run-actor.ts'
import type { RunOrchestrationState } from './assignments/exec-dispatch.ts'
import type { RunDrainReport } from '../run-context.ts'
import { recordRunCompletedTelemetry } from './telemetry/telemetry-hooks.ts'
import { deferRunCleanup, settleOrReportAsync } from '../run-disposers.ts'
import { closeOwnedScopedBrowser, releaseScopedBrowserForRun } from './browser-lifecycle.ts'
import { resetRunCustodyBudgets } from '../boundary/custody/derived.ts'
import { disposePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import { LinuxWorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { LabTargetHandle } from '../lab-runner.ts'
import type { Execution, ExecutionCheckpoint } from '../execution.ts'
import { resolve } from 'node:path'

const EXECUTION_SINGLETON_SYMBOL = Symbol.for('kovo.execution')
export function getExecutionRegistry(): Map<string, Execution> {
  const g = globalThis as Record<symbol, Map<string, Execution> | undefined>
  return (g[EXECUTION_SINGLETON_SYMBOL] ??= new Map<string, Execution>())
}
function unregisterExecutionInstance(directory: string, exec: ExecutionRunLifecycle): void {
  const key = resolve(directory)
  const reg = getExecutionRegistry()
  if (reg.get(key) === exec) reg.delete(key)
}

export abstract class ExecutionRunLifecycle extends ExecutionContract {
  /** Wake-loop liveness: settle terminal-assignment roster members, then run the emit-only checker on the same live set. */
  protected emitRunLiveness(run: Run): void {
    const live = new Set(this.active.keys()),
      emit = (id: string, k: string, m: string, d?: Record<string, unknown>) =>
        this.safeEvent(id, k, m, d)
    settleTerminalBoardMembers(this.board, run, live, emit)
    emitRunLivenessViolations(this.storage, run, live, this.livenessEmittedByRun, emit)
  }

  protected safeEvent(
    runId: string,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ): void {
    try {
      this.storage.event(runId, kind, message, detail)
    } catch {
      /* telemetry is best-effort */
    }
  }

  /** Return the active `RunActor` for `runId`, if initialized. */
  getRunActor(runId: string): RunActor | undefined {
    return this.actors.get(runId)
  }

  protected runTenantId(run: Pick<Run, 'id' | 'projectId'>): string | null {
    return resolveRunTenantId(this.storage, run)
  }

  protected trackDetLeadConsumed(factId: string): void {
    trackDetLeadFactForRun(this.storage, this.detLeadConsumedByRun, this.activeDetLeadRunId, factId)
  }

  protected trackMaintenance(task: Promise<unknown>): void {
    const tracked = task
      .catch(() => undefined)
      .finally(() => {
        this.maintenanceTasks.delete(tracked)
      })
    this.maintenanceTasks.add(tracked)
  }

  protected hasActiveRetest(runId: string): boolean {
    for (const job of this.active.values()) {
      if (job.assignment.runId === runId && job.assignment.phase === 'retest') return true
    }
    return false
  }

  /** Return the cohesive per-run orchestration state record for `runId`, if tracked. */
  getRunOrchestrationState(runId: string): RunOrchestrationState | undefined {
    return this.runState.get(runId)
  }

  protected scheduleRunDisposal(
    runId: string,
    terminalState: TerminalRunActorState,
    reason: string,
  ): Promise<RunDrainReport | null> {
    this.shadowRuns.terminate(runId, terminalState, reason)
    recordRunCompletedTelemetry(this.storage, runId)
    const p = this.disposeRun(runId, { terminalState, reason })
    this.trackMaintenance(p)
    return p
  }

  /**
   * Ensure a per-run `RunActor` + `RunContext` exists and owns structured resource disposal
   * (staging cleanup, capability vault RAM+disk eviction, OOB unsubscribe, persona refreshers,
   * lab target teardown, warm pool eviction, trace close, and timer cancellation).
   */
  protected ensureRunActor(runOrId: Run | string): RunActor {
    const runId = typeof runOrId === 'string' ? runOrId : runOrId.id
    const existing = this.actors.get(runId)
    if (existing) {
      if (
        !existing.isDisposed &&
        !existing.isTerminal &&
        existing.state !== 'stopping' &&
        !existing.signal.aborted
      ) {
        return existing
      }
      if (existing.context.isDisposed) {
        this.actors.delete(runId)
      } else {
        if (!this.disposingRuns.has(runId) && !existing.isDraining) {
          this.trackMaintenance(
            this.scheduleRunDisposal(runId, 'canceled', 'dispose stale actor').finally(() =>
              this.scheduleWake(),
            ),
          )
        }
        return existing
      }
    }

    let run: Run | undefined = typeof runOrId === 'string' ? undefined : runOrId
    if (!run) {
      try {
        run = this.storage.run(runId)
      } catch {
        run = undefined
      }
    }
    const tenantId = run ? this.runTenantId(run) : null
    const initialState = run ? deriveRunActorState(run) : 'queued'
    const existingCtx = this.runtime.getRunContext(runId)
    if (
      existingCtx &&
      (existingCtx.isAborted || existingCtx.isDraining) &&
      !existingCtx.isDisposed
    ) {
      if (!this.disposingRuns.has(runId)) {
        this.trackMaintenance(
          this.scheduleRunDisposal(runId, 'canceled', 'dispose aborted context').finally(() =>
            this.scheduleWake(),
          ),
        )
      }
      return new RunActor({ context: existingCtx, initialState })
    }
    const context =
      existingCtx && !existingCtx.isDisposed
        ? existingCtx
        : this.runtime.createRunContext(runId, { tenantId })
    const actor = new RunActor({ context, initialState })
    deferRunCleanup(
      runId,
      'scoped-browser:release',
      () => releaseScopedBrowserForRun(this.browser, runId),
      { parentSignal: actor.signal },
    ) // fx-2/fx-4: actor abort aborts the run scope's signal; ScopedBrowser contexts sit at the base of its LIFO stack
    actor.registerResource('staging:teardown', () =>
      teardownRunStaging({
        runId,
        storage: this.storage,
        broker: this.broker,
        stagingGrants: this.stagingGrants,
        stagingTaggedMutations: this.stagingTaggedMutations,
        stagingUntaggedSkipped: this.stagingUntaggedSkipped,
        stagingCleaned: this.stagingCleaned,
        stagingCreatedEntities: this.stagingCreatedEntities,
      }),
    )
    actor.registerResource('capability-vault:evict', () => {
      this.evictCapabilityVault(runId)
    })
    actor.registerResource('persona-auth:stop', () => {
      this.personaAuth.stopRunRefreshers(runId)
      this.runAuthStarted.delete(runId)
      const inflight = this.runAuthInFlight.get(runId)
      if (inflight) {
        try {
          inflight.abort()
        } catch {
          /* ignore */
        }
        this.runAuthInFlight.delete(runId)
      }
    })
    actor.registerResource('lab:stop', {
      holdIn: ['running', 'paused', 'budget_paused', 'waiting'],
      dispose: async () => {
        if (!this.startedLabRuns.has(runId) && !this.startedLabHandles.has(runId)) return
        this.startedLabRuns.delete(runId)
        this.startedLabHandles.delete(runId)
        await this.labRunner.stopLabTarget(runId).catch(() => undefined)
      },
    })
    const evictWarmPool = async (kind: string) => {
      await settleOrReportAsync(
        runId,
        kind,
        async () => {
          await this.backend.evictRunWarmPool?.(runId)
        },
        (id, k, m, d) => this.safeEvent(id, k, m, d),
      )
    }
    actor.registerResource('warm-pool:evict', {
      holdIn: ['running'],
      suspend: () => evictWarmPool('warm_pool.suspend'),
      dispose: () => evictWarmPool('warm_pool.evict'),
    })
    actor.registerResource('oob:canary-unsubscribe', {
      holdIn: ['running', 'paused', 'budget_paused', 'waiting'],
      dispose: () => {
        try {
          this.canaryBroker.unsubscribeRun(runId)
        } catch {
          /* ignore */
        }
      },
    })
    actor.registerResource('trace:close', () => {
      const trace = this.runTraces.get(runId)
      if (trace) {
        this.runTraces.delete(runId)
        try {
          trace.closeTrace()
        } catch {
          /* ignore */
        }
      }
    })
    actor.registerResource('broker-custody:dispose', () => {
      this.broker.disposeRun(runId)
      resetRunCustodyBudgets(runId)
    })
    actor.registerResource('run-state:cleanup', async () => {
      await this.cleanupRunState(runId, actor)
    })

    this.actors.set(runId, actor)
    return actor
  }

  /** Spawn a structured async job bound to the run's `RunActor` + `TaskSupervisor`. */
  protected spawnRunTask<T = void>(
    runId: string,
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options?: SpawnTaskOptions,
  ): SupervisedTask<T> {
    return this.ensureRunActor(runId).spawn(label, fn, options)
  }

  /** Run a background action (e.g. subdomain discovery) supervised by `RunActor` + `TaskSupervisor`. */
  runSupervisedBackgroundTask(
    runId: string,
    label: string,
    fn: (signal: AbortSignal) => Promise<void>,
  ): Promise<void> {
    return this.spawnRunTask(runId, label, fn).promise.then(() => undefined)
  }

  /** True when `runId` has any tracked in-flight actor task, worker, planner, lane, or drain. */
  isRunTrackedActive(runId: string): boolean {
    return isExecutionRunTrackedActive(
      runId,
      this as unknown as Parameters<typeof isExecutionRunTrackedActive>[1],
    )
  }

  protected evictCapabilityVault(runId: string): void {
    this.capabilityVaults.delete(runId)
    disposePrincipalCustodyStore(runId, this.storage.directory)
  }

  /**
   * Deterministically abort + drain all supervised jobs and dispose the run's `RunContext`
   * (evicting `capabilityVaults` RAM + disk, unsubscribing OOB, and releasing lab/auth resources).
   */
  disposeRun(runId: string, options: RunActorDisposeOptions = {}): Promise<RunDrainReport | null> {
    const inflight = this.disposingRuns.get(runId)
    if (inflight) return inflight
    const work = (async () => {
      const actor = this.actors.get(runId)
      let report: RunDrainReport | null = null
      if (actor) {
        report = await actor.drainAndDispose(options)
        if (this.actors.get(runId) === actor) this.actors.delete(runId)
        if (report.tasksTimedOut > 0 && actor.activeTaskCount > 0)
          this.timedOutActors.set(runId, actor)
        else this.timedOutActors.delete(runId)
      } else if (this.timedOutActors.has(runId)) {
        report = await drainTimedOutRunActor(runId, this.timedOutActors, options.timeoutMs)
      } else if (this.runtime.getRunContext(runId)) {
        report = await this.runtime.disposeRunContext(runId, options.timeoutMs)
      }
      if (!actor) {
        await settleOrReportAsync(
          runId,
          'warm_pool.evict',
          async () => {
            await this.backend.evictRunWarmPool?.(runId)
          },
          (id, k, m, d) => this.safeEvent(id, k, m, d),
        )
      }
      this.evictCapabilityVault(runId)
      await this.cleanupRunState(runId)
      try {
        this.canaryBroker.unsubscribeRun(runId)
      } catch {
        /* ignore */
      }
      return report
    })().finally(() => {
      if (this.disposingRuns.get(runId) === work) this.disposingRuns.delete(runId)
    })
    this.disposingRuns.set(runId, work)
    return work
  }

  /**
   * Drain and dispose all in-flight tasks for `runId` before deleting its SQLite rows and disk files
   * (`M-16` / `H-26` / `C4`: fail closed if tracked tasks time out instead of deleting under live writers).
   */
  async deleteRun(
    runId: string,
    options: { timeoutMs?: number } = {},
  ): Promise<{
    deleted: boolean
    projectId: string
    runId: string
    drainReport: RunDrainReport | null
  }> {
    const drainReport = await this.disposeRun(runId, {
      terminalState: 'canceled',
      reason: 'run deleted',
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    })
    if (drainReport && drainReport.tasksTimedOut > 0) {
      throw new RunDeleteBusyError([runId])
    }
    this.lastOobDrain.delete(runId)
    this.lastAssignmentMetrics.delete(runId)
    const deleted = this.storage.deleteRun(runId)
    return { ...deleted, drainReport }
  }

  start() {
    if (this.safetyTimer) return
    this.stopped = false
    this.releaseRejectionGuard ??= installRunActorRejectionGuard()
    try {
      this.storage.session.ensureHighConcurrencyPragmas()
    } catch {
      /* pragmas are best-effort */
    }
    if (this.isCanaryListenerConfigured()) {
      void this.canaryBroker
        .startListener({ enableDns: this.isCanaryDnsConfigured() })
        .catch(() => undefined)
    }
    this.unsubWake = this.storage.onWake(() => this.scheduleWake())
    this.safetyTimer = setInterval(() => this.wake(), 2_000)
    this.safetyTimer.unref()
    const reclaim = () => {
      void this.runtime
        .reapStartupLabContainers({ labRunner: this.labRunner })
        .catch(() => undefined)
      if (this.backend instanceof LinuxWorkerBackend) {
        void this.backend.reclaimInactive().catch(() => {
          /* retry on next cycle */
        })
      }
    }
    reclaim()
    this.reclaimTimer = setInterval(reclaim, 30_000)
    this.reclaimTimer.unref()
    this.scheduleWake()
  }

  stop(): Promise<void> {
    if (this.stopPromise) return this.stopPromise
    this.stopPromise = this.performStop()
    return this.stopPromise
  }

  private async performStop() {
    this.stopped = true
    unregisterExecutionInstance(this.storage.directory, this)
    this.unregisterRuntimeDisposer?.()
    this.unregisterRuntimeDisposer = null
    this.unsubKillSwitch?.()
    this.unsubKillSwitch = null
    try {
      const runIds = new Set<string>([
        ...[...this.active.values()].map(job => job.assignment.runId),
        ...this.actors.keys(),
        ...this.laneStartedAt.keys(),
        ...this.laneWallByRun.keys(),
        ...this.agenticFloorDispatchedAt.keys(),
      ])
      for (const runId of runIds) {
        try {
          this.recordFloorMetrics(runId, 'finalize')
        } catch {
          /* metrics are best-effort */
        }
        try {
          this.recordAssignmentMetrics(runId, 'finalize')
        } catch {
          /* metrics are best-effort */
        }
        try {
          this.recordDispatchFunnelSummary(runId)
        } catch {
          /* metrics are best-effort */
        }
      }
    } catch {
      /* store may be unavailable during teardown */
    }

    this.wakeScheduled = false
    this.unsubWake?.()
    this.unsubWake = undefined
    if (this.safetyTimer) {
      clearInterval(this.safetyTimer)
      this.safetyTimer = undefined
    }
    if (this.reclaimTimer) {
      clearInterval(this.reclaimTimer)
      this.reclaimTimer = undefined
    }

    // Abort & drain every active RunActor + RunContext deterministically before clearing residual state.
    const activeActors = [...this.actors.values()]
    this.actors.clear()
    await Promise.allSettled([
      ...activeActors.map(actor =>
        actor.drainAndDispose({ terminalState: 'canceled', reason: 'execution stopped' }),
      ),
      ...this.disposingRuns.values(),
      ...this.maintenanceTasks,
    ])
    this.disposingRuns.clear()

    // Tear down any remaining staging grants not covered by an actor.
    for (const runId of [...this.stagingGrants.keys()]) {
      await teardownRunStaging({
        runId,
        storage: this.storage,
        broker: this.broker,
        stagingGrants: this.stagingGrants,
        stagingTaggedMutations: this.stagingTaggedMutations,
        stagingUntaggedSkipped: this.stagingUntaggedSkipped,
        stagingCleaned: this.stagingCleaned,
        stagingCreatedEntities: this.stagingCreatedEntities,
      })
    }

    for (const job of this.active.values()) job.controller.abort()
    for (const task of this.coordinator.values()) task.controller.abort()
    for (const task of this.threatModeling.values()) task.controller.abort()
    for (const task of this.plannerTasks.values()) task.controller.abort()
    try {
      await this.backend.closeWarmPool?.()
    } catch {
      /* teardown is best-effort */
    }
    await closeOwnedScopedBrowser(this.browser, this.ownsBrowser) // terminate pooled Chromium + EgressLoopbackProxy so the process can exit
    for (const [assignmentId, tracked] of this.workerSessionClones) {
      for (const entry of tracked) entry.clone.dispose()
      this.workerSessionClones.delete(assignmentId)
    }
    for (const trace of this.runTraces.values()) {
      try {
        trace.closeTrace()
      } catch {
        /* tracing must never break shutdown */
      }
    }
    for (const runId of [...this.capabilityVaults.keys()]) {
      this.evictCapabilityVault(runId)
      try {
        this.canaryBroker.unsubscribeRun(runId)
      } catch {
        /* ignore */
      }
    }
    const labRunIds = [...new Set([...this.startedLabRuns, ...this.startedLabHandles.keys()])]
    this.runState.clear({
      onDetLeadConsumedIds: ids => {
        for (const factId of ids) this.detLeadConsumed.delete(factId)
      },
    })
    this.detLeadConsumed.clear()
    this.warm.clear()
    this.personaAuth.stopAll()
    if (this.ownsLabRunner) {
      await this.labRunner.stopAll().catch(() => undefined)
    } else {
      await Promise.allSettled(labRunIds.map(runId => this.labRunner.stopLabTarget(runId)))
    }
    await this.canaryBroker.stopListener().catch(() => undefined)
    const releaseGuard = this.releaseRejectionGuard
    this.releaseRejectionGuard = null
    try {
      releaseGuard?.()
    } catch {
      /* ignore */
    }
  }

  getLabTargetHandle(runId: string): LabTargetHandle | undefined {
    return this.startedLabHandles.get(runId)
  }

  /**
   * Best-effort checkpoint notification. Checkpoints are boundary-only and must never run inside
   * an open SQLite transaction (VACUUM INTO), so callers invoke this after their transaction.
   */
  private notifyCheckpoint(runId: string, checkpoint: ExecutionCheckpoint) {
    // When Phase A deterministic floor is still in flight (e.g. overlapped with code_audit), defer
    // `post-floor` until `startDeterministicLane` settles so snapshots capture completed floor.
    if (checkpoint === 'post-floor' && this.agenticLaneJobs.has(runId)) return
    this.traceLifecycle(runId, 'checkpoint', { checkpoint })
    if (!this.onCheckpoint) return
    try {
      this.onCheckpoint({ runId, checkpoint })
    } catch {
      /* snapshot capture is best-effort; never disturb the engine */
    }
  }

  protected traceLifecycle(
    runId: string,
    kind: 'lane_start' | 'lane_end' | 'checkpoint' | 'verdict' | 'abort',
    payload: Record<string, unknown> = {},
  ) {
    const trace = this.runTraces.get(runId)
    if (!trace) return
    try {
      trace.recordLifecycle(kind, payload)
    } catch {
      /* tracing is best-effort */
    }
  }

  protected tracePlannerDecision(
    runId: string,
    payload: {
      roundIdx: number
      factsCount: number
      detLeadsCount: number
      alreadyConfirmedCount: number
      spawnedSteps: number
      k6DryStreak: number
      dynamicStepBudget: number
      durationMs: number
      costUsd: number
      inputStateHash?: string
    },
  ) {
    const trace = this.runTraces.get(runId)
    if (!trace) return
    try {
      trace.recordPlannerDecision({
        roundIdx: payload.roundIdx,
        inputStateHash: payload.inputStateHash ?? '',
        factsCount: payload.factsCount,
        detLeadsCount: payload.detLeadsCount,
        alreadyConfirmedCount: payload.alreadyConfirmedCount,
        spawnedSteps: payload.spawnedSteps,
        k6DryStreak: payload.k6DryStreak,
        dynamicStepBudget: payload.dynamicStepBudget,
        durationMs: payload.durationMs,
        costUsd: payload.costUsd,
      })
    } catch {
      /* tracing is best-effort */
    }
  }

  protected scheduleWake() {
    if (this.stopped || this.wakeScheduled) return
    this.wakeScheduled = true
    queueMicrotask(() => {
      this.wakeScheduled = false
      if (this.stopped) return
      this.wake()
    })
  }
}
