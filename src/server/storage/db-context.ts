/**
 * W1-B storage primitive: the single authoritative SQLite transaction context.
 *
 * `DbContext` owns transaction nesting for one `DatabaseSync` connection:
 *
 *  - `read(fn)` hands `fn` a `DbReader`. It opens no transaction; inside an active `write()` it sees
 *    that transaction's uncommitted state (same connection), otherwise SQLite autocommit snapshots.
 *  - `write(fn)` runs `fn` inside `BEGIN IMMEDIATE` (or `DEFERRED` / `EXCLUSIVE`) and `COMMIT`s, or
 *    `ROLLBACK`s and rethrows when `fn` (or `COMMIT`) throws. A nested `write()` becomes a
 *    `SAVEPOINT sp_<depth>` that is released on success and rolled back on throw (the outer
 *    transaction survives a caught inner failure).
 *  - `afterCommit(fn)` (also on `DbTx`) queues a post-commit hook on the innermost frame. Hooks run in
 *    FIFO order strictly after the outermost `COMMIT` succeeds (committed state is visible to them);
 *    a rolled-back frame or savepoint discards its hooks. Outside a transaction the hook runs
 *    inline (there is nothing left to commit) and any error propagates to the caller unchanged.
 *  - Post-COMMIT hook failures are isolated: committed state is never undone, every remaining hook
 *    still runs, and each failure is reported through `DbContextOptions.reportError` (default:
 *    `console.warn`). `write()` still returns the committed result.
 *
 * `StoreSession.transaction` / `afterCommit` and the OOB relay repository both route through this
 * primitive, so there is exactly one BEGIN/SAVEPOINT/COMMIT implementation in the storage layer.
 */
import type { DatabaseSync } from 'node:sqlite'

/** SQLite transaction lock behavior for the outermost `write()`. */
export type DbWriteBehavior = 'deferred' | 'immediate' | 'exclusive'

/** Read-only view handed to `DbContext.read` callbacks. */
export interface DbReader {
  readonly client: DatabaseSync
}

/** Write handle handed to `DbContext.write` callbacks. */
export interface DbTx extends DbReader {
  /** 1 inside the outermost transaction, `n > 1` inside the `(n - 1)`th nested savepoint. */
  readonly depth: number
  /** Queue `fn` to run after the outermost COMMIT succeeds (dropped on rollback). */
  afterCommit(fn: () => void): void
}

/** Failure phases reported without hiding committed state or the original error. */
export type DbContextErrorPhase = 'afterCommit' | 'rollback'

export interface DbContextOptions {
  /** Runs before the outermost BEGIN (e.g. flush queued writes so ordering is preserved). */
  beforeOuterBegin?: () => void
  /** Sink for isolated `afterCommit` hook failures and failed rollbacks (default: `console.warn`). */
  reportError?: (phase: DbContextErrorPhase, error: unknown) => void
}

const busyRetrySleepBuffer = new Int32Array(new SharedArrayBuffer(4))

/** Bounded synchronous retry wrapper for transient SQLite BUSY/LOCKED errors. */
export function withBusyRetry<T>(fn: () => T, maxAttempts = 6, baseBackoffMs = 5): T {
  const attempts = Math.max(1, Math.floor(maxAttempts))
  let attempt = 0
  for (;;) {
    try {
      return fn()
    } catch (error) {
      attempt += 1
      const message = error instanceof Error ? error.message : String(error)
      const isBusy = /SQLITE_BUSY|database is locked/i.test(message)
      if (!isBusy || attempt >= attempts) throw error
      if (baseBackoffMs > 0) {
        const delayMs = Math.min(100, Math.max(1, Math.floor(baseBackoffMs * attempt)))
        try { Atomics.wait(busyRetrySleepBuffer, 0, 0, delayMs) } catch { /* ignore on restricted runtimes */ }
      }
    }
  }
}

function defaultReportError(phase: DbContextErrorPhase, error: unknown): void {
  const message = error instanceof Error ? error.message : String(error)
  console.warn(`[kovo] db-context ${phase} failed: ${message}`)
}

export class DbContext implements DbTx {
  readonly client: DatabaseSync
  private readonly beforeOuterBegin: (() => void) | undefined
  private readonly reportError: (phase: DbContextErrorPhase, error: unknown) => void
  /** One post-commit hook frame per open transaction / savepoint (innermost last). */
  private readonly frames: Array<Array<() => void>> = []

  constructor(client: DatabaseSync, options: DbContextOptions = {}) {
    this.client = client
    this.beforeOuterBegin = options.beforeOuterBegin
    this.reportError = options.reportError ?? defaultReportError
  }

  /** Current nesting depth (0 = no open transaction). */
  get depth(): number {
    return this.frames.length
  }

  read<T>(fn: (reader: DbReader) => T): T {
    return fn(this)
  }

  write<T>(fn: (tx: DbTx) => T, options: { behavior?: DbWriteBehavior } = {}): T {
    if (this.frames.length === 0) this.beforeOuterBegin?.()
    if (this.frames.length > 0) return this.writeSavepoint(fn)
    withBusyRetry(() => this.begin(options.behavior ?? 'immediate'))
    const frame: Array<() => void> = []
    this.frames.push(frame)
    let result: T
    try {
      result = fn(this)
      withBusyRetry(() => this.client.exec('COMMIT'))
    } catch (error) {
      this.frames.pop()
      this.rollbackOuter()
      throw error
    }
    this.frames.pop()
    this.runHooks(frame)
    return result
  }

  afterCommit(fn: () => void): void {
    const frame = this.frames.at(-1)
    if (frame) {
      frame.push(fn)
      return
    }
    fn()
  }

  private begin(behavior: DbWriteBehavior): void {
    switch (behavior) {
      case 'deferred':
        this.client.exec('BEGIN DEFERRED')
        return
      case 'exclusive':
        this.client.exec('BEGIN EXCLUSIVE')
        return
      default:
        this.client.exec('BEGIN IMMEDIATE')
    }
  }

  private writeSavepoint<T>(fn: (tx: DbTx) => T): T {
    const depth = this.frames.length + 1
    this.client.exec(`SAVEPOINT sp_${depth}`)
    const frame: Array<() => void> = []
    this.frames.push(frame)
    try {
      const result = fn(this)
      this.client.exec(`RELEASE SAVEPOINT sp_${depth}`)
      this.frames.pop()
      this.frames.at(-1)!.push(...frame)
      return result
    } catch (error) {
      if (this.frames.at(-1) === frame) this.frames.pop()
      try {
        this.client.exec(`ROLLBACK TO SAVEPOINT sp_${depth}`)
        this.client.exec(`RELEASE SAVEPOINT sp_${depth}`)
      } catch (rollbackError) {
        this.reportError('rollback', rollbackError)
      }
      throw error
    }
  }

  private rollbackOuter(): void {
    // A failed COMMIT can leave SQLite with no open transaction (it auto-rolled back).
    if (!this.client.isTransaction) return
    try {
      this.client.exec('ROLLBACK')
    } catch (rollbackError) {
      this.reportError('rollback', rollbackError)
    }
  }

  private runHooks(hooks: ReadonlyArray<() => void>): void {
    for (const hook of hooks) {
      try {
        hook()
      } catch (error) {
        this.reportError('afterCommit', error)
      }
    }
  }
}
