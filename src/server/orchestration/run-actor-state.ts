/**
 * C15 split of `src/server/run-actor.ts` — per-run supervision state:
 *  - the structured `TaskSupervisor` backed by `RunContext` (`trackTask` + chained `AbortController`s), whose
 *    per-task abort links are owned by a per-task `core/fx` scope that detaches them when the task settles;
 *  - the idempotent process-level `unhandledRejection` safety net for orphaned run aborts;
 *  - the per-run split request budget tracker (Phase A floor / Phase B agents).
 * `run-actor.ts` re-exports every public symbol here unchanged.
 */
import type { PhaseRequestBudgets } from './assignments/exec-dispatch.ts'
import { KillSwitchTrippedError } from '../kill-switch.ts'
import { RunContext } from '../run-context.ts'
import { RunTombstonedError } from './scope/run-scope.ts'
import { RunScope as NativeRunScope } from '../core/fx/run-scope.ts'
import type { Run, Store } from '../store.ts'
import type {
  OrphanedRejectionLogEntry,
  PhaseRequestState,
  RequestBudgetSnapshot,
  SpawnTaskOptions,
  SupervisedTask,
  TaskDrainResult,
} from './run-actor-types.ts'

interface ActiveSupervisedTask {
  id: number
  label: string
  controller: AbortController
  settled: Promise<void>
}

export class TaskSupervisor {
  readonly context: RunContext
  private readonly tasks = new Map<number, ActiveSupervisedTask>()
  private nextTaskId = 1
  private draining = false

  constructor(context: RunContext) {
    this.context = context
  }

  get activeCount(): number {
    return this.tasks.size
  }

  activeLabels(): string[] {
    return [...this.tasks.values()].map(task => task.label)
  }

  get isDraining(): boolean {
    return this.draining || this.context.isDraining || this.context.isDisposed
  }

  /** Mark this supervisor as draining immediately so new spawns fail fast with `started: false`. */
  markDraining(): void {
    this.draining = true
  }

  /**
   * Spawn a structured async job bound to this run's `RunContext`.
   * The task's `AbortSignal` is automatically chained to `RunContext.signal` (which is chained
   * to `GlobalKillSwitch`) and tracked via `RunContext.trackTask()` so `drainAndDispose()` always
   * aborts and awaits its settlement. Rejections are caught cleanly (never unhandled).
   */
  spawn<T = void>(
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options: SpawnTaskOptions = {},
  ): SupervisedTask<T> {
    const cleanLabel = label.trim() || 'task'
    const id = this.nextTaskId++
    const controller = options.controller ?? new AbortController()
    const runSignal = this.context.signal

    const abortTask = (reason?: unknown) => {
      if (!controller.signal.aborted) {
        try {
          controller.abort(reason ?? new Error(`Task "${cleanLabel}" aborted.`))
        } catch {
          /* already aborted */
        }
      }
    }

    if (this.draining || this.context.isDisposed || this.context.isDraining || runSignal.aborted) {
      abortTask(runSignal.reason ?? new Error(`Run "${this.context.runId}" is stopping.`))
      return {
        id,
        label: cleanLabel,
        controller,
        signal: controller.signal,
        promise: Promise.resolve(undefined),
        started: false,
        abort: abortTask,
      }
    }

    // fx-5: per-task abort links (run signal + optional extra signal) are owned by a native
    // `RunScope` and detached in LIFO order when the task settles — no hand-rolled detach state.
    const links = new NativeRunScope()
    for (const source of options.signal ? [runSignal, options.signal] : [runSignal]) {
      if (source.aborted) {
        abortTask(source.reason)
        continue
      }
      const onAbort = () => abortTask(source.reason)
      source.addEventListener('abort', onAbort, { once: true })
      links.defer(() => source.removeEventListener('abort', onAbort))
    }

    let raw: Promise<T> | T
    try {
      raw = fn(controller.signal)
    } catch (syncError) {
      raw = Promise.reject(syncError)
    }

    const wrapped = Promise.resolve(raw)
      .catch(error => {
        if (!controller.signal.aborted && !runSignal.aborted) {
          try {
            options.onError?.(error)
          } catch {
            /* error observer must never throw */
          }
        }
        return undefined
      })
      .finally(() => {
        void links.dispose().catch(() => undefined)
        this.tasks.delete(id)
      })

    const settled = wrapped.then(
      () => undefined,
      () => undefined,
    )
    this.tasks.set(id, { id, label: cleanLabel, controller, settled })
    this.context.trackTask(cleanLabel, settled)

    return {
      id,
      label: cleanLabel,
      controller,
      signal: controller.signal,
      promise: wrapped,
      started: true,
      abort: abortTask,
    }
  }

  /**
   * Schedule a one-shot timer owned by this run's `RunContext`.
   * Automatically cleared if the run stops, aborts, or disposes before firing.
   */
  scheduleTimer(label: string, delayMs: number, fn: () => void): () => void {
    if (
      this.draining ||
      this.context.isDisposed ||
      this.context.isDraining ||
      this.context.isAborted
    ) {
      return () => {}
    }
    let released = false
    let unregister: () => void = () => {}
    const timer = setTimeout(
      () => {
        if (released) return
        released = true
        unregister()
        if (
          this.draining ||
          this.context.isDisposed ||
          this.context.isDraining ||
          this.context.isAborted
        )
          return
        fn()
      },
      Math.max(0, Math.floor(delayMs)),
    )
    timer.unref?.()
    unregister = this.context.registerTimer(label, timer)
    return () => {
      if (released) return
      released = true
      clearTimeout(timer)
      unregister()
    }
  }

  /** Abort all active child task controllers for this run. */
  abortAll(reason?: unknown): void {
    const abortReason =
      reason ?? new Error(`TaskSupervisor for run "${this.context.runId}" aborted.`)
    for (const task of this.tasks.values()) {
      if (!task.controller.signal.aborted) {
        try {
          task.controller.abort(abortReason)
        } catch {
          /* ignore */
        }
      }
    }
  }

  /** Abort all active tasks and await their settlement up to `timeoutMs`. */
  async drain(timeoutMs = 5_000, reason?: unknown): Promise<TaskDrainResult> {
    const startedAt = Date.now()
    this.draining = true
    this.abortAll(reason)

    const pending = [...this.tasks.values()]
    const total = pending.length
    let drained = 0

    if (total > 0) {
      const tracked = pending.map(entry =>
        entry.settled.then(() => {
          drained += 1
        }),
      )
      const allDone = Promise.allSettled(tracked).then(() => true)
      const capMs = Math.max(0, timeoutMs)
      if (capMs === 0) {
        await Promise.race([allDone, Promise.resolve(false)])
      } else {
        let timer: ReturnType<typeof setTimeout> | undefined
        const timedOut = new Promise<boolean>(resolve => {
          timer = setTimeout(() => resolve(false), capMs)
          timer.unref?.()
        })
        try {
          await Promise.race([allDone, timedOut])
        } finally {
          if (timer !== undefined) clearTimeout(timer)
        }
      }
    }

    return {
      total,
      drained,
      timedOut: Math.max(0, total - drained),
      durationMs: Math.max(0, Date.now() - startedAt),
    }
  }
}

const REJECTION_GUARD_SYMBOL = Symbol.for('kovo.runActorRejectionGuard')

export function isOrphanedRunAbortError(reason: unknown): boolean {
  if (reason instanceof KillSwitchTrippedError || reason instanceof RunTombstonedError) return true
  if (reason && typeof reason === 'object') {
    const name = (reason as { name?: unknown }).name
    if (name === 'AbortError') return true
    const message =
      typeof (reason as { message?: unknown }).message === 'string'
        ? (reason as { message: string }).message
        : ''
    if (
      /\b(?:aborted|RunContext\b.*\bdisposed|RunActor\b.*\bstopping|execution stopped|assignment is no longer authorized)\b/i.test(
        message,
      )
    ) {
      return true
    }
  }
  if (typeof reason === 'string' && /\b(?:aborted|execution stopped|run deleted)\b/i.test(reason)) {
    return true
  }
  return false
}

/**
 * Install an idempotent `process.on('unhandledRejection')` safety net that records structured
 * diagnostics for orphaned run-abort rejections without crashing the host process.
 * Calling multiple times is a safe no-op; returns an uninstall function.
 */
export function installRunActorRejectionGuard(
  logger: (entry: OrphanedRejectionLogEntry) => void = entry => {
    process.stderr.write(`${JSON.stringify(entry)}\n`)
  },
): () => void {
  const g = globalThis as Record<
    symbol,
    { listener: (reason: unknown) => void; refCount: number } | undefined
  >
  const existing = g[REJECTION_GUARD_SYMBOL]
  if (existing) {
    existing.refCount += 1
    let released = false
    return () => {
      if (released) return
      released = true
      existing.refCount -= 1
      if (existing.refCount <= 0 && g[REJECTION_GUARD_SYMBOL] === existing) {
        process.off('unhandledRejection', existing.listener)
        delete g[REJECTION_GUARD_SYMBOL]
      }
    }
  }

  const listener = (reason: unknown) => {
    const isAbort = isOrphanedRunAbortError(reason)
    if (!isAbort) return
    const message =
      reason instanceof Error ? reason.message.slice(0, 240) : String(reason).slice(0, 240)
    try {
      logger({
        kind: 'run_actor.orphaned_abort_rejection',
        message,
        isAbort: true,
      })
    } catch {
      /* logging must never throw */
    }
  }

  const record = { listener, refCount: 1 }
  g[REJECTION_GUARD_SYMBOL] = record
  process.on('unhandledRejection', listener)

  let released = false
  return () => {
    if (released) return
    released = true
    record.refCount -= 1
    if (record.refCount <= 0 && g[REJECTION_GUARD_SYMBOL] === record) {
      process.off('unhandledRejection', record.listener)
      delete g[REJECTION_GUARD_SYMBOL]
    }
  }
}

export class PhaseRequestBudgetTracker {
  private readonly storage: Store
  private readonly budgets: PhaseRequestBudgets | null
  private readonly safeEvent: (
    runId: string,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ) => void
  readonly stateByRun = new Map<string, PhaseRequestState>()
  readonly terminationReasonByRun = new Map<string, string>()

  constructor(
    storage: Store,
    budgets: PhaseRequestBudgets | null,
    safeEvent: (
      runId: string,
      kind: string,
      message: string,
      detail?: Record<string, unknown>,
    ) => void,
  ) {
    this.storage = storage
    this.budgets = budgets
    this.safeEvent = safeEvent
  }

  get enabled(): boolean {
    return this.budgets !== null
  }

  beginPhase(run: Run, phase: 'floor' | 'agent'): PhaseRequestState | null {
    if (!this.budgets) return null
    const existing = this.stateByRun.get(run.id)
    if (existing) return existing
    const state: PhaseRequestState = {
      floorBudget: this.budgets.floor,
      agentBudget: this.budgets.agent,
      baselineRequests: run.spentRequests,
      floorRequests: 0,
      floorSettled: phase === 'agent',
      floorBudgetExhausted: false,
      agentBudgetExhausted: false,
      agentExhaustedReported: false,
      floorExhaustedReported: false,
      agentSettled: false,
      agentRequests: 0,
    }
    this.stateByRun.set(run.id, state)
    this.safeEvent(
      run.id,
      'request_budget.phase_started',
      phase === 'floor'
        ? `Phase A request allowance ${state.floorBudget}; Phase B allowance ${state.agentBudget} (split budgets; no borrowing).`
        : `Phase B request allowance ${state.agentBudget} (no Phase-A floor in this run).`,
      {
        phase,
        floorRequestBudget: state.floorBudget,
        agentRequestBudget: state.agentBudget,
        totalRequestBudget: run.budgetRequests > 0 ? run.budgetRequests : null,
        spentRequestsAtStart: state.baselineRequests,
      },
    )
    return state
  }

  settleFloor(runId: string, reason: string): void {
    const state = this.stateByRun.get(runId)
    if (!state || state.floorSettled) return
    let run: Run
    try {
      run = this.storage.run(runId)
    } catch {
      return
    }
    state.floorRequests = Math.max(0, run.spentRequests - state.baselineRequests)
    state.floorSettled = true
    state.floorBudgetExhausted = state.floorRequests >= state.floorBudget
    this.safeEvent(
      runId,
      'request_budget.floor_settled',
      `Phase A used ${state.floorRequests}/${state.floorBudget} request(s); Phase B allowance is ${state.agentBudget}.`,
      {
        phase: 'floor',
        reason,
        floorRequests: state.floorRequests,
        floorRequestBudget: state.floorBudget,
        agentRequestBudget: state.agentBudget,
        totalRequestBudget: run.budgetRequests > 0 ? run.budgetRequests : null,
        spentRequestsAtStart: state.baselineRequests,
        spentRequestsAtSettle: run.spentRequests,
        floorBudgetExhausted: state.floorBudgetExhausted,
      },
    )
    if (state.floorBudgetExhausted && !state.floorExhaustedReported) {
      state.floorExhaustedReported = true
      this.safeEvent(
        runId,
        'request_budget.floor_exhausted',
        `Phase A floor exhausted its ${state.floorBudget}-request allowance; Phase B keeps its own allowance.`,
        {
          phase: 'floor',
          floorRequests: state.floorRequests,
          floorRequestBudget: state.floorBudget,
        },
      )
    }
  }

  settleAgent(runId: string, reason: string): void {
    const state = this.stateByRun.get(runId)
    if (!state || !state.floorSettled || state.agentSettled) return
    let run: Run
    try {
      run = this.storage.run(runId)
    } catch {
      return
    }
    state.agentRequests = Math.max(
      0,
      run.spentRequests - state.baselineRequests - state.floorRequests,
    )
    state.agentSettled = true
    if (state.agentRequests >= state.agentBudget) state.agentBudgetExhausted = true
    this.safeEvent(
      runId,
      'request_budget.phase_ended',
      `Phase B used ${state.agentRequests}/${state.agentBudget} request(s) (floor ${state.floorRequests}/${state.floorBudget}).`,
      {
        phase: 'agent',
        reason,
        agentRequests: state.agentRequests,
        agentRequestBudget: state.agentBudget,
        floorRequests: state.floorRequests,
        floorRequestBudget: state.floorBudget,
        totalRequestBudget: run.budgetRequests > 0 ? run.budgetRequests : null,
        agentBudgetExhausted: state.agentBudgetExhausted,
        terminationReason: this.terminationReasonByRun.get(runId) ?? null,
      },
    )
  }

  remaining(run: Run): number | null {
    const runRemaining =
      run.budgetRequests > 0 ? Math.max(0, run.budgetRequests - run.spentRequests) : null
    if (!this.budgets) return runRemaining
    const state = this.stateByRun.get(run.id)
    if (!state) return runRemaining
    const spent = Math.max(0, run.spentRequests - state.baselineRequests)
    const phaseRemaining = state.floorSettled
      ? Math.max(0, state.agentBudget - Math.max(0, spent - state.floorRequests))
      : Math.max(0, state.floorBudget - spent)
    if (state.floorSettled && phaseRemaining <= 0) state.agentBudgetExhausted = true
    return runRemaining === null ? phaseRemaining : Math.min(phaseRemaining, runRemaining)
  }

  snapshot(runId: string, floorReportedRequests: number): RequestBudgetSnapshot {
    let run: Pick<Run, 'spentRequests' | 'budgetRequests'>
    try {
      run = this.storage.run(runId)
    } catch {
      run = { spentRequests: 0, budgetRequests: 0 }
    }
    const state = this.stateByRun.get(runId) ?? null
    const totalRequestBudget = run.budgetRequests > 0 ? run.budgetRequests : null
    const terminationReason = this.terminationReasonByRun.get(runId) ?? null
    if (!this.budgets) {
      return {
        requestBudgetMode: 'single',
        floorRequests: floorReportedRequests,
        floorRequestBudget: null,
        agentRequests: Math.max(0, run.spentRequests - floorReportedRequests),
        agentRequestBudget: null,
        totalRequestBudget,
        floorBudgetExhausted: false,
        agentBudgetExhausted: false,
        terminationReason,
      }
    }
    const floorRequests = state?.floorSettled
      ? state.floorRequests
      : Math.max(0, run.spentRequests - (state?.baselineRequests ?? run.spentRequests))
    const agentRequests = state
      ? state.agentSettled
        ? state.agentRequests
        : Math.max(0, run.spentRequests - state.baselineRequests - floorRequests)
      : 0
    return {
      requestBudgetMode: 'split',
      floorRequests,
      floorRequestBudget: state?.floorBudget ?? this.budgets.floor,
      agentRequests,
      agentRequestBudget: state?.agentBudget ?? this.budgets.agent,
      totalRequestBudget,
      floorBudgetExhausted: state?.floorBudgetExhausted ?? false,
      agentBudgetExhausted: state?.agentBudgetExhausted ?? false,
      terminationReason,
    }
  }

  deleteRun(runId: string): void {
    this.stateByRun.delete(runId)
    this.terminationReasonByRun.delete(runId)
  }
}
