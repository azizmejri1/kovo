/**
 * Store-owned session facade. Re-exports the shared `DbSession` row/DTO types, disk artifact
 * layout, tenant isolation helpers, and row helpers from the cohesive `store-session-*.ts`
 * leaves, and owns every raw SQLite write path: schema migrations, the connection factory, and
 * the concrete `StoreSession` (exchange batch inserts, idempotent operations, messages, run row
 * deletion) atop the `StoreSessionCore` -> `StoreSessionArtifacts` class chain. Also owns the
 * FTS/retention tunables, secret-metadata sanitization, and untested-coverage synthesis.
 *
 * Strictly leaf-level within the store layer: never imports `store.ts` or any domain repository.
 */
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { and, eq } from 'drizzle-orm'
import type { Candidate, CheckCoverage, SelectedChecks } from '../../domain.ts'
import { isSafeMetadataPath, redact, secretMatchKinds } from '../redact.ts'
import type { NamedSecret, SecretMatch } from '../redact.ts'
import { withBusyRetry } from './db-context.ts'
import { accessPolicyReviews, responseReview } from './store-session-check-rules.ts'
import * as tables from './schema.ts'
import { StoreSessionArtifacts } from './store-session-artifacts.ts'
import type {
  DbSession,
  FtsMode,
  PendingExchangeWrite,
  ProjectSpec,
  ProjectSpecSummary,
} from './store-session-types.ts'

export {
  assertConfirmedVerificationClass,
  resolvePageLimit,
  resolvePageOffset,
  safeJsonParse,
  verificationClassForFinding,
} from '../core/ports/store-primitives.ts'
export type {
  AgentScriptProofRecord,
  ApiDependencyRow,
  AppendTenantAuditLogInput,
  ApprovalLeaseRow,
  ApprovalRequest,
  Assignment,
  BenchmarkRunRow,
  BoardMemberRow,
  BoardMessageRow,
  BrokerExchange,
  CanaryRow,
  ChainStep,
  ConfirmationBackingKind,
  ConfirmationEvidence,
  CoverageEntry,
  DbSession,
  EndpointParamRow,
  EndpointRow,
  Evidence,
  ExchangeSummary,
  Fact,
  FactKind,
  FindingProvenanceOptions,
  FtsMode,
  GraphDigest,
  GraphEdge,
  JsonValue,
  LabContainerRow,
  LabTelemetryRow,
  MessageRow,
  PaginationOptions,
  PatchProposal,
  PendingExchangeWrite,
  Project,
  ProjectSpec,
  ProjectSpecSummary,
  PruneExchangesOptions,
  PruneExchangesResult,
  PruneOptions,
  PruneResult,
  RawTenantAuditRow,
  RecoveryReport,
  ReplaySpecRow,
  ReportRow,
  ResourceSampleTableRow,
  RetestRun,
  Run,
  RunDetailOptions,
  RunEventPayload,
  RunShellIndexEntry,
  RunShellSummary,
  SastRun,
  SecondOrderCanaryRow,
  SerializableFact,
  SerializableReplaySpecRow,
  StoreDb,
  StoreFootprint,
  StoreSessionConfig,
  SurfaceProbe,
  TenantAuditLogEntry,
  TenantAuditOutcome,
  ThreatModel,
  WorkspaceProjectLatestRun,
  WorkspaceProjectSummary,
  WorkspaceRecentRunSummary,
  WorkspaceRow,
  WorkspaceSummary,
} from './store-session-types.ts'
export {
  TenantIsolationError,
  TenantScopedSession,
  computeTenantAuditHash,
  normalizeTenantId,
} from './store-session-tenant.ts'
export {
  assessmentAssignments,
  dataDirectory,
  evidenceTitle,
  inconclusiveReasons,
  inventoryTitle,
  normalizeFactKind,
  proofColumns,
  proofRecordOf,
  reportAccessOperation,
} from './store-session-rows.ts'
export {
  artifactBucket,
  artifactShardFile,
  boundedArtifactSize,
  capUtf8Bytes,
  cleanupRunFilesOnDisk,
  isSafePathSegment,
  readArtifactFileOnDisk,
  safeFileSize,
  tenantBlobFile,
  tenantBlobSegment,
  writeArtifactFileOnDisk,
} from './store-session-files.ts'
export {
  isDeadRunFkError,
} from './store-session-core.ts'

/** Local SQLite schema stamp (`PRAGMA user_version`), independent of Drizzle migrations. */
export const STORE_SCHEMA_VERSION = 13

/**
 * Thrown when opening a SQLite database whose `PRAGMA user_version` is newer than the highest
 * migration supported by this binary. Prevents silent schema corruption on downgrade.
 */
export class SchemaDowngradeError extends Error {
  readonly code = 'SCHEMA_DOWNGRADE_REFUSED'
  readonly dbVersion: number
  readonly supportedVersion: number

  constructor(dbVersion: number, supportedVersion: number) {
    super(
      `Database schema version ${dbVersion} is newer than supported version ${supportedVersion}. `
      + 'Refusing to open to prevent downgrade corruption; upgrade Kovo before opening this data directory.',
    )
    this.name = 'SchemaDowngradeError'
    this.dbVersion = dbVersion
    this.supportedVersion = supportedVersion
  }
}

export interface MigrationContext {
  readonly client: DatabaseSync
  tableExists(table: string): boolean
  existingColumns(table: string): Set<string>
  ensureColumn(table: string, column: string, definition: string): boolean
}

export interface MigrationStep {
  /** Target `PRAGMA user_version` stamped atomically when this step commits. */
  readonly version: number
  readonly name: string
  readonly up: (ctx: MigrationContext) => void
}

export interface MigrationRunReport {
  fromVersion: number
  toVersion: number
  applied: Array<{ version: number; name: string }>
}

/**
 * Execute an ordered list of schema migrations atomically (`v -> v+1`), running each step and
 * stamping `PRAGMA user_version` inside the same `BEGIN EXCLUSIVE` transaction.
 * Fails fast with `SchemaDowngradeError` when `dbVersion > maxSupportedVersion`.
 */
/** Schema-introspection helpers over a raw SQLite handle (migrations and startup drift repair). */
export function sqliteMigrationContext(client: DatabaseSync): MigrationContext {
  return {
    client,
    tableExists(table: string): boolean {
      const row = client.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
      ).get(table) as { name?: string } | undefined
      return Boolean(row?.name)
    },
    existingColumns(table: string): Set<string> {
      const rows = client.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>
      return new Set(rows.map(r => r.name))
    },
    ensureColumn(table: string, column: string, definition: string): boolean {
      if (!this.existingColumns(table).has(column)) {
        client.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition};`)
        return true
      }
      return false
    },
  }
}

export function runSqliteMigrations(
  client: DatabaseSync,
  steps: readonly MigrationStep[],
): MigrationRunReport {
  for (let i = 0; i < steps.length; i += 1) {
    const step = steps[i]!
    if (!Number.isInteger(step.version) || step.version <= 0) {
      throw new Error(`Invalid migration version ${String(step.version)} for step "${step.name}".`)
    }
    if (i > 0 && step.version <= steps[i - 1]!.version) {
      throw new Error(
        `Migrations must be strictly ordered by version (got ${step.version} after ${steps[i - 1]!.version}).`,
      )
    }
  }
  const targetVersion = steps.length > 0 ? steps[steps.length - 1]!.version : 0
  const currentVersion = Number(
    (client.prepare('PRAGMA user_version').get() as { user_version?: number } | undefined)?.user_version ?? 0,
  )
  if (currentVersion > targetVersion) {
    throw new SchemaDowngradeError(currentVersion, targetVersion)
  }

  const ctx = sqliteMigrationContext(client)

  const applied: Array<{ version: number; name: string }> = []
  let activeVersion = currentVersion
  for (const step of steps) {
    if (step.version <= activeVersion) continue
    withBusyRetry(() => client.exec('BEGIN EXCLUSIVE'))
    try {
      step.up(ctx)
      client.exec(`PRAGMA user_version = ${step.version};`)
      withBusyRetry(() => client.exec('COMMIT'))
      activeVersion = step.version
      applied.push({ version: step.version, name: step.name })
    } catch (error) {
      try { client.exec('ROLLBACK') } catch { /* ignore rollback error */ }
      const detail = error instanceof Error ? error.message : String(error)
      const wrapped = new Error(`Migration v${step.version} (${step.name}) failed: ${detail}`)
      ;(wrapped as Error & { cause?: unknown }).cause = error
      throw wrapped
    }
  }

  return {
    fromVersion: currentVersion,
    toVersion: activeVersion,
    applied,
  }
}

/**
 * Typed precision-integrity failure. Thrown when a write would persist a `confirmed` finding
 * without persisted evidence that satisfies the oracle (a confirming replay diff or ProofReceipt).
 */
export class InvariantError extends Error {
  readonly code: string
  constructor(code: string, message: string) {
    super(message)
    this.name = 'InvariantError'
    this.code = code
  }
}

/**
 * A persisted replay verdict that satisfies a runtime oracle. Zero-LLM `confirmed` is the only
 * runtime-confirming verdict: `static_verified` belongs to the advisory tier and must never back a
 * `runtime_confirmed` claim.
 */
export function replayVerdictConfirmsRuntime(verdict: string | null | undefined): boolean {
  return verdict === 'confirmed'
}


export const ftsModes: readonly FtsMode[] = ['off', 'preview', 'full']
export const DEFAULT_FTS_MODE: FtsMode = 'preview'
/** Hard per-exchange cap on the bytes of body text handed to the FTS index (default 8 KiB). */
export const DEFAULT_FTS_MAX_BODY_BYTES = 8 * 1024
export const MIN_FTS_MAX_BODY_BYTES = 512
export const MAX_FTS_MAX_BODY_BYTES = 1024 * 1024
/** A `full` index is refused above this DB size unless `forceFullFts` is set (default 512 MiB). */
export const DEFAULT_MAX_FULL_FTS_DB_BYTES = 512 * 1024 * 1024
/** Default exchange retention window applied by `Store.prune()`. */
export const DEFAULT_EXCHANGE_RETENTION_DAYS = 14

export interface StoreOptions {
  /** FTS indexing mode; defaults to `preview` (pre-v6 behaviour, bounded by `ftsMaxBodyBytes`). */
  ftsMode?: FtsMode
  /** Per-exchange cap on the body text indexed by FTS. Default 8 KiB. */
  ftsMaxBodyBytes?: number
  /** Refuse `ftsMode: 'full'` when the main DB file is larger than this. Default 512 MiB. */
  maxFullFtsDbBytes?: number
  /** Explicit operator override for the `full` size guard. */
  forceFullFts?: boolean
}

/** Thrown when `ftsMode: 'full'` is refused by the DB size guard. */
export class FtsModeRefusedError extends Error {
  readonly code = 'FTS_FULL_REFUSED'
  readonly dbBytes: number
  readonly maxFullFtsDbBytes: number
  constructor(dbBytes: number, maxFullFtsDbBytes: number) {
    super(
      `ftsMode 'full' refused: database is ${dbBytes} bytes (cap ${maxFullFtsDbBytes}). `
      + 'Pass { forceFullFts: true } or raise maxFullFtsDbBytes to opt in.',
    )
    this.name = 'FtsModeRefusedError'
    this.dbBytes = dbBytes
    this.maxFullFtsDbBytes = maxFullFtsDbBytes
  }
}

export const untestedReason = 'Verification had no saved result when this report was created.'

export function untestedCoverage(asset: Candidate, selection: SelectedChecks): CheckCoverage[] {
  const reviews = responseReview(null, undefined, selection.checks.filter(id => id !== 'access-policy'))
  if (selection.checks.includes('access-policy')) {
    reviews.push(...accessPolicyReviews(asset.accessPolicy?.origin === asset.origin ? asset.accessPolicy : undefined))
  }
  return reviews.map(({ coverage }) => ({
    ...coverage, observed: null, status: 'untested',
    reason: untestedReason,
  }))
}

export function toSpecSummary(spec: ProjectSpec): ProjectSpecSummary {
  return {
    id: spec.id,
    projectId: spec.projectId,
    name: spec.name,
    kind: spec.kind,
    origin: spec.origin,
    bytes: Buffer.byteLength(spec.content, 'utf8'),
    preview: spec.content.slice(0, 400),
    createdAt: spec.createdAt,
  }
}

const secretMatchKindSet: ReadonlySet<string> = new Set(secretMatchKinds)

/**
 * Whitelist-projects caller-supplied secret metadata before persistence. This is the last line of
 * defense: even if a caller mistakenly populates an extra field, only `kind`, `sha256Prefix`,
 * `fieldPath`, and `count` can reach the database, so raw tokens cannot be smuggled into storage.
 */
export function sanitizeSecretMatches(
  matches: readonly SecretMatch[] | undefined,
  secrets: readonly NamedSecret[],
): SecretMatch[] {
  if (!matches?.length) return []
  const out: SecretMatch[] = []
  for (const match of matches.slice(0, 64)) {
    if (!match || typeof match !== 'object') continue
    if (!secretMatchKindSet.has(match.kind)) continue
    const sha256Prefix = typeof match.sha256Prefix === 'string' ? match.sha256Prefix : ''
    if (!/^[0-9a-f]{12}$/.test(sha256Prefix)) continue
    let fieldPath = typeof match.fieldPath === 'string'
      ? match.fieldPath.replace(/[^\x20-\x7e]/g, '').slice(0, 256)
      : ''
    // Field paths are attacker-influenced. Drop the path rather than persist a secret-shaped key.
    if (fieldPath && !isSafeMetadataPath(fieldPath, secrets)) fieldPath = ''
    const count = Number.isFinite(match.count) ? Math.max(1, Math.min(1_000, Math.round(match.count))) : 1
    out.push({
      kind: match.kind,
      sha256Prefix,
      ...(fieldPath ? { fieldPath } : {}),
      count,
    })
  }
  return out
}

export function clampInteger(value: number, min: number, max: number): number {
  const numeric = Number.isFinite(value) ? value : min
  return Math.round(Math.min(max, Math.max(min, numeric)))
}

/** Default SQLite `busy_timeout` (ms) enforced across all Store and auxiliary SQLite connections. */
export const SQLITE_DEFAULT_BUSY_TIMEOUT_MS = 5_000
/** Default SQLite `journal_size_limit` (64 MiB) capping WAL file growth after checkpoints. */
export const SQLITE_JOURNAL_SIZE_LIMIT_BYTES = 64 * 1024 * 1024
/** Minimum SQLite `busy_timeout` (ms) enforced when high-concurrency Phase-B workers run. */
export const HIGH_CONCURRENCY_SQLITE_BUSY_TIMEOUT_MS = 15_000

/** Bounded synchronous retry wrapper for transient SQLite BUSY/LOCKED errors (owned by `db-context.ts`). */
export { withBusyRetry }

export interface OpenSqliteDatabaseOptions {
  busyTimeoutMs?: number
  journalSizeLimitBytes?: number
  foreignKeys?: boolean
  readOnly?: boolean
  createOwnerOnlyFile?: boolean
}

/**
 * Unified SQLite connection factory enforcing WAL mode, `synchronous = NORMAL`,
 * `busy_timeout = 5000`, `journal_size_limit = 64 MiB`, and `foreign_keys = ON`.
 */
export function openSqliteDatabase(
  path: string,
  options: OpenSqliteDatabaseOptions = {},
): DatabaseSync {
  const isMemory = path === ':memory:'
  const readOnly = Boolean(options.readOnly)
  const busyTimeoutMs = clampInteger(options.busyTimeoutMs ?? SQLITE_DEFAULT_BUSY_TIMEOUT_MS, 500, 60_000)
  const journalSizeLimitBytes = Math.max(0, Math.trunc(options.journalSizeLimitBytes ?? SQLITE_JOURNAL_SIZE_LIMIT_BYTES))

  if (!isMemory && !readOnly) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    if (options.createOwnerOnlyFile !== false && !existsSync(path)) {
      try {
        writeFileSync(path, '', { flag: 'wx', mode: 0o600 })
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
      }
    }
  }

  const client = new DatabaseSync(path, {
    timeout: busyTimeoutMs,
    ...(readOnly ? { readOnly: true } : {}),
  })
  try {
    if (!isMemory && !readOnly && options.createOwnerOnlyFile !== false) {
      try { chmodSync(path, 0o600) } catch { /* best-effort owner-only permissions */ }
    }
    if (readOnly) {
      withBusyRetry(() => client.exec(`PRAGMA busy_timeout = ${busyTimeoutMs};`))
    } else {
      const pragmas: string[] = []
      if (!isMemory) {
        // Enable incremental auto_vacuum on brand-new databases before the first page is allocated
        // so idle `PRAGMA incremental_vacuum` can reclaim freed pages without a blocking VACUUM.
        const pageRow = withBusyRetry(() => client.prepare('PRAGMA page_count').get()) as { page_count?: number } | undefined
        if (Number(pageRow?.page_count ?? 0) === 0) {
          pragmas.push('PRAGMA auto_vacuum = INCREMENTAL;')
        }
        pragmas.push('PRAGMA journal_mode = WAL;')
      }
      pragmas.push('PRAGMA synchronous = NORMAL;')
      pragmas.push(`PRAGMA busy_timeout = ${busyTimeoutMs};`)
      if (!isMemory) pragmas.push(`PRAGMA journal_size_limit = ${journalSizeLimitBytes};`)
      if (options.foreignKeys !== false) pragmas.push('PRAGMA foreign_keys = ON;')
      withBusyRetry(() => client.exec(pragmas.join(' ')))
    }
    return client
  } catch (error) {
    try { client.close() } catch { /* ignore */ }
    throw error
  }
}

/** Directory names directly under `artifacts/` (sharded run dirs), bounded and symlink-free. */
export function uniqueArtifactRunDirs(directory: string): string[] {
  const out: string[] = []
  try {
    for (const entry of readdirSync(join(directory, 'artifacts'), { withFileTypes: true })) {
      if (!entry.isDirectory() || out.length >= 500) continue
      out.push(entry.name)
    }
  } catch { /* empty artifacts dir */ }
  return out
}

/** Concrete `DbSession` implementation backing a single `Store` instance. */
export class StoreSession extends StoreSessionArtifacts implements DbSession {
  private operationsHasCreatedAt: boolean | null = null

  /**
   * Ensure SQLite WAL mode and a `busy_timeout >= minBusyTimeoutMs` (default 15s) are active
   * before high-concurrency Phase-B worker pools write events, facts, exchanges, and findings.
   */
  ensureHighConcurrencyPragmas(minBusyTimeoutMs = HIGH_CONCURRENCY_SQLITE_BUSY_TIMEOUT_MS): {
    journalMode: string
    busyTimeoutMs: number
  } {
    const targetTimeout = clampInteger(minBusyTimeoutMs, 10_000, 60_000)
    const journalRow = this.client.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined
    let journalMode = String(journalRow?.journal_mode ?? '').toLowerCase()
    if (journalMode && journalMode !== 'wal' && journalMode !== 'memory') {
      withBusyRetry(() => this.client.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;'))
      const updated = this.client.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined
      journalMode = String(updated?.journal_mode ?? journalMode).toLowerCase()
    }
    const busyRow = this.client.prepare('PRAGMA busy_timeout').get() as { timeout?: number } | undefined
    let busyTimeoutMs = Number(busyRow?.timeout ?? 0)
    if (!Number.isFinite(busyTimeoutMs) || busyTimeoutMs < targetTimeout) {
      withBusyRetry(() => this.client.exec(`PRAGMA busy_timeout = ${targetTimeout};`))
      const updatedBusy = this.client.prepare('PRAGMA busy_timeout').get() as { timeout?: number } | undefined
      busyTimeoutMs = Number(updatedBusy?.timeout ?? targetTimeout)
    }
    return { journalMode, busyTimeoutMs }
  }

  /**
   * Insert a batch of exchanges, their FTS rows, run/assignment request counters and audit events
   * inside one IMMEDIATE transaction. Bulk values keep a 128-exchange flush well under 50 ms.
   */
  protected applyExchangeBatch(batch: readonly PendingExchangeWrite[]): void {
    if (!batch.length) return
    const rows = batch.map(item => item.row)
    this.db.insert(tables.brokerExchanges).values(rows as typeof tables.brokerExchanges.$inferInsert[]).run()
    if (this.ftsAvailable) {
      const fts = this.client.prepare(
        `INSERT INTO broker_exchanges_fts (exchange_id, run_id, origin, method, path_and_query, req_headers, resp_headers, body_preview)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      for (const [index, row] of rows.entries()) {
        // `ftsBody` is capped at `ftsMaxBodyBytes` by recordExchange(); a null means FTS is off.
        const ftsBody = batch[index]?.ftsBody
        if (ftsBody == null) continue
        fts.run(row.id, row.runId, row.origin, row.method, row.pathAndQuery,
          JSON.stringify(row.reqHeaders ?? {}), JSON.stringify(row.respHeaders ?? {}), ftsBody)
      }
    }
    const byRun = new Map<string, number>()
    const byAssignment = new Map<string, number>()
    for (const row of rows) {
      byRun.set(row.runId, (byRun.get(row.runId) ?? 0) + 1)
      byAssignment.set(row.assignmentId, (byAssignment.get(row.assignmentId) ?? 0) + 1)
    }
    const bumpRun = this.client.prepare('UPDATE runs SET spent_requests = spent_requests + ? WHERE id = ?')
    for (const [runId, count] of byRun) bumpRun.run(count, runId)
    const bumpAssignment = this.client.prepare('UPDATE assignments SET requests_used = requests_used + ? WHERE id = ?')
    for (const [assignmentId, count] of byAssignment) bumpAssignment.run(count, assignmentId)

    this.runEvents.appendMany(batch.map(item => ({
      runId: item.row.runId,
      kind: 'broker.exchange',
      message: redact(item.eventMessage),
      detail: item.eventDetail,
      createdAt: item.row.createdAt ?? Date.now(),
    })))
  }

  private hasOperationsCreatedAt(): boolean {
    if (this.operationsHasCreatedAt !== null) return this.operationsHasCreatedAt
    try {
      const cols = this.rawClient.prepare('PRAGMA table_info(operations)').all() as Array<{ name: string }>
      this.operationsHasCreatedAt = cols.some(col => col.name === 'created_at')
    } catch {
      this.operationsHasCreatedAt = false
    }
    return this.operationsHasCreatedAt
  }

  operate<Result extends { id: string }>(input: { requestId: string }, apply: () => Result): Result {
    const fingerprint = createHash('sha256').update(JSON.stringify(input)).digest('hex')
    return this.transaction(() => {
      const existing = this.db.select().from(tables.operations).where(and(
        eq(tables.operations.id, input.requestId), eq(tables.operations.workspaceId, this.workspace.id),
      )).get()
      if (existing) {
        if (existing.fingerprint !== fingerprint) throw new Error('This action ID was already used.')
        return JSON.parse(existing.result) as Result
      }
      const result = apply()
      const serialized = JSON.stringify(result)
      if (this.hasOperationsCreatedAt()) {
        this.client.prepare(
          'INSERT INTO operations (id, workspace_id, fingerprint, result, created_at) VALUES (?, ?, ?, ?, ?)',
        ).run(input.requestId, this.workspace.id, fingerprint, serialized, Date.now())
      } else {
        this.db.insert(tables.operations).values({
          id: input.requestId, workspaceId: this.workspace.id, fingerprint, result: serialized,
        }).run()
      }
      return result
    }, { behavior: 'immediate' })
  }

  message(
    runId: string,
    threadId: string,
    role: typeof tables.messages.$inferSelect.role,
    content: string,
    replyTo?: string,
    evidenceIds?: string[],
    secrets: readonly NamedSecret[] = [],
  ): string {
    const id = randomUUID()
    this.db.insert(tables.messages).values({
      id, runId, threadId, role, content: redact(content, secrets), replyTo, evidenceIds, createdAt: Date.now(),
    }).onConflictDoNothing().run()
    this.runEvents.notifyMessage(runId, threadId, role)
    return id
  }

  deleteRunRowsInTx(runId: string, cascade = this.hasCascadeSchema()): {
    sessionIds: string[]
    flatArtifactIds: string[]
    tenantBlobFiles: string[]
  } {
    const runTenant = this.effectiveRunTenant(runId) ?? 'default'
    const { sessionIds, artifactIds } = this.collectRunCleanupFiles(runId)

    // Note: tenant_audit_log is an append-only immutable audit table with a BEFORE DELETE trigger
    // and no FK to runs, so it is intentionally preserved on both cascade and legacy paths.
    if (!cascade) {
      // Legacy pre-cascade DB fallback: delete in strict child-before-parent order for PRAGMA foreign_keys = ON.
      if (this.ftsTableExists) {
        this.client.prepare(`DELETE FROM broker_exchanges_fts WHERE run_id = ?`).run(runId)
      }
      const orderedTables = [
        'retest_runs',
        'replay_specs',
        'facts',
        'broker_exchanges',
        'approval_requests',
        'evidence',
        'sast_runs',
        'surface_probes',
        'endpoint_params',
        'api_dependencies',
        'capability_causal_edges',
        'capability_negative_edges',
        'capability_nodes',
        'lab_containers',
        'lab_telemetry',
        'board_messages',
        'board_members',
        'resource_samples',
        'second_order_canaries',
        'approval_leases',
        'patch_proposals',
        'findings',
        'coverage_entries',
        'canaries',
        'graph_edges',
        'graph_digests',
        'threat_models',
        'chain_steps',
        'reports',
        'messages',
        'events',
        'endpoints',
        'assignments',
      ] as const
      for (const table of orderedTables) {
        this.client.prepare(`DELETE FROM ${table} WHERE run_id = ?`).run(runId)
      }
    }
    this.client.prepare(`DELETE FROM runs WHERE id = ? AND workspace_id = ?`).run(runId, this.workspace.id)
    return {
      sessionIds,
      flatArtifactIds: this.filterUnreferencedFlatArtifacts(artifactIds),
      tenantBlobFiles: this.filterUnreferencedTenantBlobs(runTenant, artifactIds),
    }
  }
}
