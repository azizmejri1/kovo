/**
 * `StoreSessionCore`: root of the `StoreSession` class chain. Owns the SQLite handles,
 * transaction nesting, the bounded broker-exchange write queue (flush/retry/dead-letter),
 * run events, and workspace-scoped project/run lookups. Raw SQL writes stay in the
 * store-owned `store-session.ts` facade (`applyExchangeBatch` is its abstract hook).
 */
import type { DatabaseSync } from 'node:sqlite'
import { and, eq } from 'drizzle-orm'
import type { PublicPersona } from '../../domain.ts'
import type { RunEventDto } from '../../shared/run-events.ts'
import { DbContext } from './db-context.ts'
import { RunEventSink } from './run-events.ts'
import * as tables from './schema.ts'
import type {
  FtsMode,
  PendingExchangeWrite,
  Project,
  Run,
  StoreDb,
  StoreSessionConfig,
  WorkspaceRow,
} from './store-session-types.ts'

/**
 * Identify SQLite foreign-key / deleted-run errors raised when a run (or its assignment) is
 * deleted concurrently while queued exchange writes are flushing. Genuine I/O or corruption
 * errors return false so they are never silently dropped.
 */
export function isDeadRunFkError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false
  const err = error as {
    message?: unknown
    code?: unknown
    errstr?: unknown
    errcode?: unknown
    cause?: unknown
  }
  const message = typeof err.message === 'string' ? err.message : ''
  const errstr = typeof err.errstr === 'string' ? err.errstr : ''
  const code = typeof err.code === 'string' ? err.code : ''
  const errcode = typeof err.errcode === 'number' ? err.errcode : undefined
  if (code === 'SQLITE_CONSTRAINT_FOREIGNKEY' || errcode === 787) return true
  if (
    /FOREIGN KEY constraint failed/i.test(message) ||
    /FOREIGN KEY constraint failed/i.test(errstr)
  )
    return true
  if (/\brun not found\b/i.test(message)) return true
  if (err.cause && err.cause !== error) return isDeadRunFkError(err.cause)
  return false
}

export abstract class StoreSessionCore {
  readonly db: StoreDb
  readonly client: DatabaseSync
  protected readonly rawClient: DatabaseSync
  readonly workspace: WorkspaceRow
  readonly directory: string
  readonly ftsMode: FtsMode
  readonly ftsMaxBodyBytes: number
  readonly maxFullFtsDbBytes: number
  readonly ftsAvailable: boolean
  readonly ftsTableExists: boolean
  readonly dbContext: DbContext
  /** Authoritative run-event persistence + post-commit `RunEventDto` fan-out (unscoped; never handed to tenant sessions). */
  readonly runEvents: RunEventSink
  private readonly listPersonasFn: (projectId: string) => PublicPersona[]

  /** Bounded async write queue for broker exchanges (flushed by microtask/size boundary). */
  private pendingExchanges: PendingExchangeWrite[] = []
  private readonly exchangeAttempts = new WeakMap<PendingExchangeWrite, number>()
  private readonly deadLetterExchanges: Array<{
    item: PendingExchangeWrite
    error: string
    at: number
  }> = []
  private flushScheduled = false
  private _flushing = false
  private flushError: unknown = null
  private static readonly maxPendingExchanges = 128
  private static readonly maxPoisonItemAttempts = 2
  private static readonly maxDeadLetterExchanges = 256

  constructor(config: StoreSessionConfig) {
    this.db = config.db
    this.client = config.client
    this.rawClient = config.rawClient ?? config.client
    this.workspace = config.workspace
    this.directory = config.directory
    // Preserve write ordering: never open a transaction while exchange writes are pending.
    this.dbContext = new DbContext(this.client, { beforeOuterBegin: () => this.flushNow() })
    this.runEvents = new RunEventSink({
      db: this.db,
      workspaceId: this.workspace.id,
      context: this.dbContext,
      emitter: config.emitter,
    })
    this.ftsMode = config.ftsMode
    this.ftsMaxBodyBytes = config.ftsMaxBodyBytes
    this.maxFullFtsDbBytes = config.maxFullFtsDbBytes
    this.ftsAvailable = config.ftsAvailable
    this.ftsTableExists = config.ftsTableExists
    this.listPersonasFn = config.listProjectPersonas
  }

  get txDepth(): number {
    return this.dbContext.depth
  }

  get isFlushing(): boolean {
    return this._flushing
  }

  listProjectPersonas(projectId: string): PublicPersona[] {
    return this.listPersonasFn(projectId)
  }

  tableExists(table: string): boolean {
    const row = this.client
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
      .get(table) as { name?: string } | undefined
    return Boolean(row?.name)
  }

  /**
   * Returns true when every child FK referencing `projects`, `runs`, `assignments`,
   * `replay_specs`, or `endpoints` in the opened SQLite DB declares `ON DELETE CASCADE`
   * (and the non-FK cascade triggers are installed). Legacy pre-cascade DBs return false and
   * automatically use the explicit topological child-before-parent delete fallback.
   */
  hasCascadeSchema(): boolean {
    const fkParents = new Set(['projects', 'runs', 'assignments', 'replay_specs', 'endpoints'])
    const childTables = [
      'project_assets',
      'project_specs',
      'personas',
      'runs',
      'threat_models',
      'chain_steps',
      'assignments',
      'facts',
      'graph_edges',
      'graph_digests',
      'broker_exchanges',
      'approval_requests',
      'approval_leases',
      'replay_specs',
      'retest_runs',
      'coverage_entries',
      'canaries',
      'evidence',
      'findings',
      'sast_runs',
      'surface_probes',
      'patch_proposals',
      'reports',
      'messages',
      'events',
      'endpoints',
      'endpoint_params',
      'api_dependencies',
      'second_order_canaries',
      'lab_telemetry',
      'board_members',
      'board_messages',
      'resource_samples',
      'lab_containers',
    ] as const
    for (const table of childTables) {
      if (!this.tableExists(table)) continue
      const fks = this.client.prepare(`PRAGMA foreign_key_list(${table})`).all() as Array<{
        table: string
        on_delete: string
      }>
      const relevant = fks.filter(fk => fkParents.has(fk.table))
      if (!relevant.length || relevant.some(fk => fk.on_delete.toUpperCase() !== 'CASCADE')) {
        return false
      }
    }
    const triggerNames = new Set(
      (
        this.client
          .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'")
          .all() as Array<{ name: string }>
      ).map(row => row.name),
    )
    if (!triggerNames.has('runs_after_delete_capability_ledger')) return false
    if (this.ftsTableExists && !triggerNames.has('runs_after_delete_fts')) return false
    return true
  }

  /** Exact pagination totals (indexed run_id COUNT); used by `runDetail` instead of hydration. */
  countRunRows(table: string, runId: string): number {
    const row = this.client
      .prepare(`SELECT count(*) AS c FROM ${table} WHERE run_id = ?`)
      .get(runId) as { c?: number } | undefined
    return Number(row?.c ?? 0)
  }

  effectiveRunTenant(runId: string): string | null {
    const row = this.rawClient
      .prepare(
        `SELECT COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') AS effective_tenant
       FROM runs r
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE r.id = ? AND r.workspace_id = ?`,
      )
      .get(runId, this.workspace.id) as { effective_tenant?: string | null } | undefined
    if (!row) return null
    return row.effective_tenant || 'default'
  }

  requireProject(projectId: string): Project {
    const project = this.db
      .select()
      .from(tables.projects)
      .where(
        and(eq(tables.projects.id, projectId), eq(tables.projects.workspaceId, this.workspace.id)),
      )
      .get()
    if (!project) throw new Error('Project not found.')
    return project
  }

  requireRun(runId: string): Run {
    const run = this.db
      .select()
      .from(tables.runs)
      .where(and(eq(tables.runs.id, runId), eq(tables.runs.workspaceId, this.workspace.id)))
      .get()
    if (!run) throw new Error('Run not found.')
    return run
  }

  /** Inspect dead-lettered poison exchange writes (diagnostics & tests). */
  getDeadLetterExchanges(): ReadonlyArray<{
    item: PendingExchangeWrite
    error: string
    at: number
  }> {
    return this.deadLetterExchanges
  }

  private recordDeadLetter(item: PendingExchangeWrite, error: unknown): void {
    const base = error instanceof Error ? error.message : String(error)
    const cause =
      error && typeof error === 'object' && 'cause' in error
        ? (error as { cause?: unknown }).cause
        : undefined
    const causeMsg = cause instanceof Error ? cause.message : typeof cause === 'string' ? cause : ''
    const message = causeMsg && !base.includes(causeMsg) ? `${base}: ${causeMsg}` : base
    this.deadLetterExchanges.push({ item, error: message, at: Date.now() })
    if (this.deadLetterExchanges.length > StoreSessionCore.maxDeadLetterExchanges) {
      this.deadLetterExchanges.shift()
    }
  }

  /**
   * Durably flush every queued exchange write. Called by tests, teardown, snapshot capture and
   * every read-after-write path (`getExchange`, `runDetail`, `searchExchanges`, report authoring).
   * Safe to call repeatedly; a no-op when the queue is empty.
   */
  flushNow(): void {
    if (this.txDepth > 0) return
    if (this._flushing) return
    const priorError = this.flushError
    this.flushError = null
    if (!this.pendingExchanges.length) {
      if (priorError) throw priorError
      return
    }
    const batch = this.pendingExchanges.splice(0, this.pendingExchanges.length)
    this._flushing = true
    try {
      let begun = false
      try {
        // Successful flush recovers cleanly; clear any stale priorError. Events publish after COMMIT.
        this.dbContext.write(() => {
          begun = true
          this.applyExchangeBatch(batch)
        })
      } catch (error) {
        if (!begun) {
          this.pendingExchanges.unshift(...batch)
          throw error
        }
        // M-16 & M1: isolate per item on BOTH dead-run FK errors and non-FK poison rows so one
        // bad row never head-of-line blocks healthy sibling writes or wedges unrelated readers.
        const requeuedItems: PendingExchangeWrite[] = []
        let firstError: unknown = null
        for (const item of batch) {
          try {
            this.dbContext.write(() => {
              this.applyExchangeBatch([item])
            })
          } catch (itemError) {
            if (isDeadRunFkError(itemError)) {
              // Dead run / deleted assignment: drop this stale write cleanly.
              continue
            }
            const msg = itemError instanceof Error ? itemError.message : String(itemError)
            const isTransientLock = /SQLITE_BUSY|database is locked/i.test(msg)
            const attempts = (this.exchangeAttempts.get(item) ?? 0) + 1
            this.exchangeAttempts.set(item, attempts)
            if (isTransientLock || attempts < StoreSessionCore.maxPoisonItemAttempts) {
              requeuedItems.push(item)
              firstError ??= itemError
            } else {
              // Repeated non-FK poison row: dead-letter it instead of infinite head-of-line blocking.
              this.recordDeadLetter(item, itemError)
            }
          }
        }
        if (requeuedItems.length > 0) {
          this.pendingExchanges.unshift(...requeuedItems)
          throw firstError ?? error
        }
      }
    } finally {
      this._flushing = false
    }
  }

  /** Queue one fully-redacted exchange row, flushing synchronously at the bounded size boundary. */
  enqueueExchange(item: PendingExchangeWrite): void {
    if (this.txDepth > 0) {
      this.applyExchangeBatch([item])
      return
    }
    this.pendingExchanges.push(item)
    if (this.pendingExchanges.length >= StoreSessionCore.maxPendingExchanges) {
      this.flushNow()
      return
    }
    this.scheduleFlush()
  }

  private scheduleFlush(): void {
    if (this.flushScheduled || this._flushing || this.txDepth > 0) return
    this.flushScheduled = true
    queueMicrotask(() => {
      this.flushScheduled = false
      if (!this.pendingExchanges.length || this._flushing || this.txDepth > 0) return
      try {
        this.flushNow()
      } catch (error) {
        this.flushError ??= error
      }
    })
  }

  afterCommit(fn: () => void): void {
    this.dbContext.afterCommit(fn)
  }

  transaction<T>(fn: () => T, options?: { behavior?: 'deferred' | 'immediate' | 'exclusive' }): T {
    return this.dbContext.write(() => fn(), options)
  }

  onRunEvent(runId: string, fn: (event: RunEventDto) => void): () => void {
    return this.runEvents.subscribe(runId, fn)
  }

  onWake(fn: () => void): () => void {
    return this.runEvents.onWake(fn)
  }

  emitWake(): void {
    this.runEvents.wake()
  }

  event(runId: string | null, kind: string, message: string, detail: Record<string, unknown> = {}) {
    return this.runEvents.append(runId, kind, message, detail)
  }

  /** Store-owned bulk insert of one exchange batch (implemented by the `StoreSession` facade). */
  protected abstract applyExchangeBatch(batch: readonly PendingExchangeWrite[]): void
}
