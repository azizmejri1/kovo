/**
 * W3-A1 — `RunScope`: per-run resource owner with LIFO disposal, idempotent drain and
 * 1-wave tombstone telemetry.
 *
 * fx-4: this is a thin keyed adapter over the ONE authoritative teardown engine, the Effect-Lite
 * `RunScope` in `core/fx/run-scope.ts` (native `AsyncDisposableStack` + `AbortController`). It adds
 * only what orchestration callers need on top: string keys, a per-key `RunDrainReport`, and the
 * late-write tombstone policy. `scope.native` exposes the backing scope so `AsyncDisposable`
 * resources and child scopes join the same LIFO stack.
 *
 *  - `own()` / `registerDisposer()` register resources while the scope is alive.
 *  - `dispose(reason)` aborts `signal` first, then runs every disposer exactly once in strict
 *    reverse (LIFO) registration order, awaiting each one in turn. Disposer failures (sync throws
 *    and rejected promises) are isolated into `report.errors` so the remaining resources still drain.
 *  - Writes that arrive after disposal began are "late writes". They are counted and reported to
 *    `onLateWriteAfterDispose`. In `'warn'` mode (the Wave 3 default) they degrade gracefully: the
 *    late resource is disposed immediately on a best-effort basis. In `'throw'` mode they throw
 *    `RunTombstonedError`. The plan is to flip the default to `'throw'` once telemetry is clean.
 *
 * `RunScopeRegistry` is instance-owned: this module holds no module-level mutable state.
 */
import { RunScope as NativeRunScope } from '../../core/fx/run-scope.ts'

export type TombstoneMode = 'warn' | 'throw'

export interface LateWriteAfterDisposeEvent {
  readonly runId: string
  readonly key: string
  readonly disposeReason: string
  readonly count: number
}

export class RunTombstonedError extends Error {
  readonly code = 'RUN_TOMBSTONED'
  readonly runId: string
  readonly key: string
  readonly disposeReason: string

  constructor(runId: string, key: string, disposeReason: string) {
    super(`RunScope "${runId}" is disposed (${disposeReason}); late write "${key}" rejected.`)
    this.name = 'RunTombstonedError'
    this.runId = runId
    this.key = key
    this.disposeReason = disposeReason
  }
}

export interface RunDrainReport {
  readonly runId: string
  readonly reason: string
  readonly disposedKeys: readonly string[]
  readonly errors: readonly { readonly key: string; readonly error: string }[]
  readonly durationMs: number
  readonly alreadyDisposed: boolean
}

export interface RunScopeOptions {
  /** Late-write policy after disposal. Defaults to `'warn'` in Wave 3. */
  readonly tombstoneMode?: TombstoneMode
  /** Optional parent signal; aborting it aborts `scope.signal` (it does not dispose the scope). */
  readonly parentSignal?: AbortSignal
  readonly onLateWriteAfterDispose?: (event: LateWriteAfterDisposeEvent) => void
}

export interface RunScope {
  readonly runId: string
  /** Aborted as soon as `dispose()` begins, before any disposer runs. */
  readonly signal: AbortSignal
  /** `true` from the moment `dispose()` begins. */
  readonly disposed: boolean
  /** Number of late `own()` / `registerDisposer()` / `assertAlive()` calls after disposal. */
  readonly lateWriteAfterDisposeCount: number
  /** The backing Effect-Lite scope: `use()` / `acquire()` / `child()` join this run's LIFO teardown. */
  readonly native: NativeRunScope
  own<T>(key: string, create: () => T, dispose: (v: T) => void | Promise<void>): T
  registerDisposer(key: string, dispose: () => void | Promise<void>): void
  /** `true` while alive. After disposal: `false` in `'warn'` mode, throws in `'throw'` mode. */
  assertAlive(operation: string): boolean
  dispose(reason: string): Promise<RunDrainReport>
}

function describeError(err: unknown): string {
  if (err instanceof Error) return err.message || err.name
  return String(err)
}

/** Best-effort disposal of a resource that arrived after the scope was tombstoned. */
function scheduleBestEffortDispose(dispose: () => void | Promise<void>): void {
  Promise.resolve()
    .then(() => dispose())
    .catch(err => {
      void err
    })
}

class DefaultRunScope implements RunScope {
  readonly runId: string
  readonly native: NativeRunScope
  private readonly tombstoneMode: TombstoneMode
  private readonly onLateWrite: ((event: LateWriteAfterDisposeEvent) => void) | undefined
  private readonly disposedKeys: string[] = []
  private readonly errors: { key: string; error: string }[] = []
  private disposeReason = ''
  private drainPromise: Promise<RunDrainReport> | null = null
  private lateWrites = 0

  constructor(runId: string, options: RunScopeOptions) {
    this.runId = runId
    this.tombstoneMode = options.tombstoneMode ?? 'warn'
    this.onLateWrite = options.onLateWriteAfterDispose
    this.native = new NativeRunScope(options.parentSignal)
  }

  get signal(): AbortSignal {
    return this.native.signal
  }

  get disposed(): boolean {
    return this.drainPromise !== null || this.native.disposed
  }

  get lateWriteAfterDisposeCount(): number {
    return this.lateWrites
  }

  own<T>(key: string, create: () => T, dispose: (v: T) => void | Promise<void>): T {
    if (this.disposed) {
      this.recordLateWrite(key)
      const lateValue = create()
      scheduleBestEffortDispose(() => dispose(lateValue))
      return lateValue
    }
    const value = create()
    this.deferKeyed(key, () => dispose(value))
    return value
  }

  registerDisposer(key: string, dispose: () => void | Promise<void>): void {
    if (this.disposed) {
      this.recordLateWrite(key)
      scheduleBestEffortDispose(dispose)
      return
    }
    this.deferKeyed(key, dispose)
  }

  assertAlive(operation: string): boolean {
    if (!this.disposed) return true
    this.recordLateWrite(operation)
    return false
  }

  dispose(reason: string): Promise<RunDrainReport> {
    if (this.drainPromise) {
      return this.drainPromise.then(report => ({ ...report, alreadyDisposed: true }))
    }
    this.disposeReason = reason
    this.drainPromise = this.drain(reason)
    return this.drainPromise
  }

  /** Keyed LIFO entry on the native stack; failures are isolated into the drain report, never thrown. */
  private deferKeyed(key: string, dispose: () => void | Promise<void>): void {
    this.native.defer(async () => {
      try {
        await dispose()
        this.disposedKeys.push(key)
      } catch (err) {
        this.errors.push({ key, error: describeError(err) })
      }
    })
  }

  /** Counts + reports a late write; throws `RunTombstonedError` in `'throw'` mode. */
  private recordLateWrite(key: string): void {
    this.lateWrites += 1
    const event: LateWriteAfterDisposeEvent = {
      runId: this.runId,
      key,
      disposeReason: this.disposeReason,
      count: this.lateWrites,
    }
    if (this.onLateWrite) {
      try {
        this.onLateWrite(event)
      } catch (observerErr) {
        // Telemetry observers must never break teardown or the late caller.
        void observerErr
      }
    }
    if (this.tombstoneMode === 'throw') {
      throw new RunTombstonedError(this.runId, key, this.disposeReason)
    }
  }

  private async drain(reason: string): Promise<RunDrainReport> {
    const startedAt = Date.now()
    try {
      // Aborts `signal` with a tombstone reason first, then runs the native LIFO stack.
      await this.native.dispose(new RunTombstonedError(this.runId, 'scope.signal', reason))
    } catch (err) {
      // Only raw `native.use()`/`acquire()`/`child()` resources can throw here; keyed entries never do.
      this.errors.push({ key: 'native', error: describeError(err) })
    }
    return Object.freeze({
      runId: this.runId,
      reason,
      disposedKeys: Object.freeze([...this.disposedKeys]),
      errors: Object.freeze([...this.errors]),
      durationMs: Math.max(0, Date.now() - startedAt),
      alreadyDisposed: false,
    })
  }
}

export function createRunScope(runId: string, options: RunScopeOptions = {}): RunScope {
  return new DefaultRunScope(runId, options)
}

/** Instance-owned registry of live `RunScope`s keyed by run id. */
export class RunScopeRegistry {
  private readonly scopes = new Map<string, RunScope>()
  private readonly defaults: RunScopeOptions

  constructor(defaults: RunScopeOptions = {}) {
    this.defaults = defaults
  }

  get size(): number {
    return this.scopes.size
  }

  /** Create a scope for `runId`. Throws if a scope for that run is already registered. */
  create(runId: string, opts: RunScopeOptions = {}): RunScope {
    if (this.scopes.has(runId)) {
      throw new Error(`RunScopeRegistry: scope for run "${runId}" already exists.`)
    }
    const scope = createRunScope(runId, { ...this.defaults, ...opts })
    this.scopes.set(runId, scope)
    return scope
  }

  get(runId: string): RunScope | undefined {
    return this.scopes.get(runId)
  }

  getOrCreate(runId: string, opts: RunScopeOptions = {}): RunScope {
    return this.scopes.get(runId) ?? this.create(runId, opts)
  }

  has(runId: string): boolean {
    return this.scopes.has(runId)
  }

  /** Dispose and forget one run's scope. Returns `null` when no scope is registered. */
  async dispose(runId: string, reason: string): Promise<RunDrainReport | null> {
    const scope = this.scopes.get(runId)
    if (!scope) return null
    this.scopes.delete(runId)
    return scope.dispose(reason)
  }

  /** Dispose every registered scope concurrently and clear the registry. */
  async disposeAll(reason: string): Promise<readonly RunDrainReport[]> {
    const scopes = [...this.scopes.values()]
    this.scopes.clear()
    return Promise.all(scopes.map(scope => scope.dispose(reason)))
  }

  activeRunIds(): readonly string[] {
    return [...this.scopes.keys()]
  }

  /** Forget every scope without disposing it (the caller owns their teardown). */
  clear(): void {
    this.scopes.clear()
  }
}
