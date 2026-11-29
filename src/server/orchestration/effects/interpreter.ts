/**
 * W3-A2 — `EffectInterpreter`: executes the six pure-FSM `Effect` variants through injected ports.
 *
 *  - `dispatch` / `verify` / `persist` / `emit` / `dispose` call the matching port; `timer` arms or
 *    cancels a keyed timer whose expiry calls `ports.onTimer(key)`.
 *  - Effects run strictly in order, one at a time. Port failures (sync throws and rejections) are
 *    isolated per effect into the report and `onError`; `interpret()` never rejects.
 *  - `RunScope` cancellation: once `scope.disposed` or `scope.signal.aborted`, `dispatch`, `verify`,
 *    `persist` and `timer: set` are skipped (`skipped_disposed`). `emit` and `dispose` still run so
 *    terminal telemetry and teardown complete. A `dispose` effect calls `ports.dispose` and then
 *    `scope.dispose(reason)`. Every armed timer is cancelled through a scope disposer, so no timer
 *    outlives `scope.dispose()`.
 *
 * All state (armed timers) is instance-owned; there is no module-level mutable state.
 */
import type { RunScope } from '../scope/run-scope.ts'
import type { AssignmentPlan, Effect, EffectType, VerifyCandidate } from '../state/types.ts'

type MaybePromise<T> = T | Promise<T>

export interface EffectPorts {
  dispatch?(plan: AssignmentPlan, scope: RunScope): MaybePromise<unknown>
  verify?(candidate: VerifyCandidate, scope: RunScope): MaybePromise<unknown>
  persist?(entity: string, payload: Readonly<Record<string, unknown>>): MaybePromise<unknown>
  emit?(kind: string, message: string, detail?: Readonly<Record<string, unknown>>): MaybePromise<unknown>
  /** Called when an armed timer fires (never after the scope closed). */
  onTimer?(key: string): MaybePromise<unknown>
  /** Host teardown hook; runs before `scope.dispose(reason)`. */
  dispose?(reason: string): MaybePromise<unknown>
}

export type TimerHandle = unknown

export interface EffectInterpreterDeps {
  readonly scope: RunScope
  readonly ports: EffectPorts
  /** Timer primitives (default: `setTimeout` with `unref()` / `clearTimeout`). */
  readonly setTimer?: (fn: () => void, delayMs: number) => TimerHandle
  readonly clearTimer?: (handle: TimerHandle) => void
  /** Observer for isolated per-effect failures. Observer errors are swallowed. */
  readonly onError?: (effect: Effect, error: string) => void
}

export type EffectResultStatus = 'executed' | 'skipped_disposed' | 'skipped_no_port' | 'failed'

export interface EffectResult {
  readonly type: EffectType
  readonly status: EffectResultStatus
  /** The port's resolved return value (e.g. a verdict from `verify`). */
  readonly value?: unknown
  readonly error?: string
}

export interface EffectInterpretReport {
  readonly results: readonly EffectResult[]
  readonly executed: number
  readonly skipped: number
  readonly failed: number
}

export interface EffectInterpreter {
  execute(effect: Effect): Promise<EffectResult>
  interpret(effects: readonly Effect[]): Promise<EffectInterpretReport>
  /** Keys of currently armed timers, sorted. */
  activeTimers(): readonly string[]
  cancelAllTimers(): void
}

function describeError(err: unknown): string {
  if (err instanceof Error) return err.message || err.name
  return typeof err === 'string' ? err : String(err)
}

function defaultSetTimer(fn: () => void, delayMs: number): TimerHandle {
  const handle = setTimeout(fn, Math.max(0, delayMs))
  handle.unref?.()
  return handle
}

function defaultClearTimer(handle: TimerHandle): void {
  clearTimeout(handle as ReturnType<typeof setTimeout>)
}

function scopeClosed(scope: RunScope): boolean {
  return scope.disposed || scope.signal.aborted
}

/** Effects that still run after the scope closed (terminal telemetry + teardown). */
function runsAfterClose(effect: Effect): boolean {
  return effect.type === 'emit' || effect.type === 'dispose' || (effect.type === 'timer' && effect.action === 'cancel')
}

class DefaultEffectInterpreter implements EffectInterpreter {
  private readonly scope: RunScope
  private readonly ports: EffectPorts
  private readonly setTimer: (fn: () => void, delayMs: number) => TimerHandle
  private readonly clearTimer: (handle: TimerHandle) => void
  private readonly onError: EffectInterpreterDeps['onError']
  private readonly timers = new Map<string, TimerHandle>()

  constructor(deps: EffectInterpreterDeps) {
    this.scope = deps.scope
    this.ports = deps.ports
    this.setTimer = deps.setTimer ?? defaultSetTimer
    this.clearTimer = deps.clearTimer ?? defaultClearTimer
    this.onError = deps.onError
    // Registering on an already-disposed scope would count as a late write; nothing can be armed then anyway.
    if (!deps.scope.disposed) deps.scope.registerDisposer('effect-interpreter:timers', () => this.cancelAllTimers())
  }

  activeTimers(): readonly string[] {
    return Object.freeze([...this.timers.keys()].sort())
  }

  cancelAllTimers(): void {
    for (const handle of this.timers.values()) this.clearTimer(handle)
    this.timers.clear()
  }

  async interpret(effects: readonly Effect[]): Promise<EffectInterpretReport> {
    const results: EffectResult[] = []
    for (const effect of effects) results.push(await this.execute(effect))
    let executed = 0
    let skipped = 0
    let failed = 0
    for (const r of results) {
      if (r.status === 'executed') executed += 1
      else if (r.status === 'failed') failed += 1
      else skipped += 1
    }
    return Object.freeze({ results: Object.freeze(results), executed, skipped, failed })
  }

  async execute(effect: Effect): Promise<EffectResult> {
    if (scopeClosed(this.scope) && !runsAfterClose(effect)) return Object.freeze({ type: effect.type, status: 'skipped_disposed' })
    try {
      return await this.run(effect)
    } catch (err) {
      const error = describeError(err)
      this.report(effect, error)
      return Object.freeze({ type: effect.type, status: 'failed', error })
    }
  }

  private async run(effect: Effect): Promise<EffectResult> {
    const p = this.ports
    const done = (value: unknown): EffectResult => Object.freeze(value === undefined ? { type: effect.type, status: 'executed' } : { type: effect.type, status: 'executed', value })
    const noPort = (): EffectResult => Object.freeze({ type: effect.type, status: 'skipped_no_port' })
    switch (effect.type) {
      case 'dispatch': return p.dispatch ? done(await p.dispatch(effect.plan, this.scope)) : noPort()
      case 'verify': return p.verify ? done(await p.verify(effect.candidate, this.scope)) : noPort()
      case 'persist': return p.persist ? done(await p.persist(effect.entity, effect.payload)) : noPort()
      case 'emit': return p.emit ? done(await p.emit(effect.kind, effect.message, effect.detail)) : noPort()
      case 'timer':
        if (effect.action === 'cancel') this.cancelTimer(effect.key)
        else this.armTimer(effect.key, effect.delayMs)
        return done(undefined)
      case 'dispose': {
        const value = p.dispose ? await p.dispose(effect.reason) : undefined
        await this.scope.dispose(effect.reason)
        return done(value)
      }
    }
  }

  private armTimer(key: string, delayMs: number): void {
    this.cancelTimer(key)
    const handle = this.setTimer(() => {
      if (this.timers.get(key) !== handle) return
      this.timers.delete(key)
      if (scopeClosed(this.scope) || !this.ports.onTimer) return
      const timerEffect: Effect = { type: 'timer', key, delayMs, action: 'set' }
      Promise.resolve()
        .then(() => this.ports.onTimer?.(key))
        .catch(err => this.report(timerEffect, describeError(err)))
    }, delayMs)
    this.timers.set(key, handle)
  }

  private cancelTimer(key: string): void {
    const handle = this.timers.get(key)
    if (handle === undefined) return
    this.clearTimer(handle)
    this.timers.delete(key)
  }

  private report(effect: Effect, error: string): void {
    if (!this.onError) return
    try {
      this.onError(effect, error)
    } catch (observerErr) {
      // Error observers must never break effect interpretation.
      void observerErr
    }
  }
}

export function createEffectInterpreter(deps: EffectInterpreterDeps): EffectInterpreter {
  return new DefaultEffectInterpreter(deps)
}
