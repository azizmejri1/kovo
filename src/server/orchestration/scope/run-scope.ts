/**
 * W3-A1 — `RunScope`: per-run resource owner with LIFO disposal, idempotent drain and
 * 1-wave tombstone telemetry.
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
  own<T>(key: string, create: () => T, dispose: (v: T) => void | Promise<void>): T
  registerDisposer(key: string, dispose: () => void | Promise<void>): void
  /** `true` while alive. After disposal: `false` in `'warn'` mode, throws in `'throw'` mode. */
  assertAlive(operation: string): boolean
  dispose(reason: string): Promise<RunDrainReport>
}

interface DisposerEntry {
  readonly key: string
  readonly dispose: () => void | Promise<void>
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
  private readonly controller = new AbortController()
  private readonly entries: DisposerEntry[] = []
  private readonly tombstoneMode: TombstoneMode
  private readonly onLateWrite: ((event: LateWriteAfterDisposeEvent) => void) | undefined
  private detachParent: (() => void) | null = null
  private disposeReason = ''
  private drainPromise: Promise<RunDrainReport> | null = null
  private lateWrites = 0

  constructor(runId: string, options: RunScopeOptions) {
    this.runId = runId
    this.tombstoneMode = options.tombstoneMode ?? 'warn'
    this.onLateWrite = options.onLateWriteAfterDispose
    const parent = options.parentSignal
    if (parent) {
      if (parent.aborted) {
        this.controller.abort(parent.reason)
      } else {
        const onAbort = (): void => this.controller.abort(parent.reason)
        parent.addEventListener('abort', onAbort, { once: true })
        this.detachParent = () => parent.removeEventListener('abort', onAbort)
      }
    }
  }

  get signal(): AbortSignal {
    return this.controller.signal
  }

  get disposed(): boolean {
    return this.drainPromise !== null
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
    this.entries.push({ key, dispose: () => dispose(value) })
    return value
  }

  registerDisposer(key: string, dispose: () => void | Promise<void>): void {
    if (this.disposed) {
      this.recordLateWrite(key)
      scheduleBestEffortDispose(dispose)
      return
    }
    this.entries.push({ key, dispose })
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
    if (!this.controller.signal.aborted) {
      this.controller.abort(new RunTombstonedError(this.runId, 'scope.signal', reason))
    }
    this.detachParent?.()
    this.detachParent = null
    const disposedKeys: string[] = []
    const errors: { key: string; error: string }[] = []
    // Splice so the entry list is released even if a disposer holds a reference to the scope.
    const entries = this.entries.splice(0, this.entries.length)
    for (let i = entries.length - 1; i >= 0; i -= 1) {
      const entry = entries[i]!
      try {
        await entry.dispose()
        disposedKeys.push(entry.key)
      } catch (err) {
        errors.push({ key: entry.key, error: describeError(err) })
      }
    }
    return Object.freeze({
      runId: this.runId,
      reason,
      disposedKeys: Object.freeze(disposedKeys),
      errors: Object.freeze(errors),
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
