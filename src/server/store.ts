import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { drizzle } from 'drizzle-orm/node-sqlite'
import { purgeExpiredArtifacts } from './storage/artifact-ttl.ts'
import type { ArtifactTtlPolicy, ArtifactTtlPurgeResult } from './storage/artifact-ttl.ts'
import type { NamedSecret } from './redact.ts'
import { CapabilityLedger, type CapabilityLedgerOptions } from './capability-ledger.ts'
import { SqliteNonceLedgerPersistence } from './storage/repos/nonces.ts'
import { FindingCodec } from './core/dedup/finding-codec.ts'
import { cancelOobDrainForRun } from './core/ports/oob-drain.ts'
import { listStoredProjectPersonas } from './storage/store-facade-personas.ts'
import { recordStoreStartupReclaimedContainers } from './core/ports/lifecycle.ts'
import * as tables from './storage/schema.ts'
import { FindingsRepository } from './storage/repos/findings.ts'
import { ProjectsRepository } from './storage/store-projects.ts'
import { RunsRepository } from './storage/repos/runs.ts'
import { buildStoreMigrations } from './storage/store-facade-migrations.ts'
import { hasSqliteJsonSupport, installPromotedFindingSyncTriggers, verifyStoreSchema } from './storage/store-facade-schema.ts'
import {
  DEFAULT_FTS_MAX_BODY_BYTES, DEFAULT_FTS_MODE, DEFAULT_MAX_FULL_FTS_DB_BYTES, FtsModeRefusedError,
  MAX_FTS_MAX_BODY_BYTES, MIN_FTS_MAX_BODY_BYTES, SQLITE_DEFAULT_BUSY_TIMEOUT_MS, SQLITE_JOURNAL_SIZE_LIMIT_BYTES, StoreSession,
  TenantScopedSession, capUtf8Bytes, dataDirectory, ftsModes, openSqliteDatabase, runSqliteMigrations, safeFileSize,
  type DbSession, type FtsMode, type MigrationContext, type MigrationRunReport, type MigrationStep, type StoreOptions,
} from './storage/store-session.ts'

export {
  RunDeleteBusyError,
  deleteProjectWithActiveGuard,
  deleteRunWithActiveGuard,
  type DeleteExecutionControl,
  type DeleteLabControl,
} from './storage/store-facade-delete-guard.ts'

export {
  collectionPathFor,
  extractResourceRefsFromExchange,
  isOpaqueResourceId,
  type ExtractedResourceRef,
  type ResourceHarvestExchange,
  type ResourceSampleRow,
} from './resource-harvest.ts'

export {
  DEFAULT_EXCHANGE_RETENTION_DAYS,
  DEFAULT_FTS_MAX_BODY_BYTES,
  DEFAULT_FTS_MODE,
  DEFAULT_MAX_FULL_FTS_DB_BYTES,
  FtsModeRefusedError,
  InvariantError,
  MAX_FTS_MAX_BODY_BYTES,
  MIN_FTS_MAX_BODY_BYTES,
  STORE_SCHEMA_VERSION,
  TenantIsolationError,
  assertConfirmedVerificationClass,
  assessmentAssignments,
  dataDirectory,
  ftsModes,
  replayVerdictConfirmsRuntime,
  resolvePageLimit,
  resolvePageOffset,
  verificationClassForFinding,
  type AgentScriptProofRecord,
  type ApiDependencyRow,
  type AppendTenantAuditLogInput,
  type ApprovalLeaseRow,
  type ApprovalRequest,
  type Assignment,
  type BenchmarkRunRow,
  type BoardMemberRow,
  type BoardMessageRow,
  type BrokerExchange,
  type CanaryRow,
  type ChainStep,
  type ConfirmationEvidence,
  type CoverageEntry,
  type DbSession,
  type EndpointParamRow,
  type EndpointRow,
  type Evidence,
  type ExchangeSummary,
  type Fact,
  type FactKind,
  type FindingProvenanceOptions,
  type FtsMode,
  type GraphDigest, type GraphEdge, type JsonValue, type LabContainerRow, type LabTelemetryRow,
  type MessageRow, type PaginationOptions, type PatchProposal, type Project,
  type ProjectSpec,
  type ProjectSpecSummary,
  type PruneExchangesOptions,
  type PruneExchangesResult,
  type PruneOptions,
  type PruneResult,
  type RecoveryReport,
  type ReplaySpecRow,
  type ReportRow,
  type ResourceSampleTableRow,
  type RetestRun,
  type Run,
  type RunDetailOptions,
  type RunEventPayload,
  type RunShellIndexEntry,
  type RunShellSummary,
  type SastRun,
  type SecondOrderCanaryRow,
  type SerializableFact,
  type SerializableReplaySpecRow,
  type StoreFootprint,
  type StoreOptions,
  type SurfaceProbe,
  type TenantAuditLogEntry,
  type TenantAuditOutcome,
  type ThreatModel,
  type WorkspaceProjectLatestRun,
  type WorkspaceProjectSummary,
  type WorkspaceRecentRunSummary,
  type WorkspaceSummary,
} from './storage/store-session.ts'

/** C3-P1 KIS: diagnostic-only, secret-free kernel-input snapshots (read offline by `scripts/kovo-why.ts`). */
const KERNEL_INPUT_SNAPSHOTS_DDL = `CREATE TABLE IF NOT EXISTS kernel_input_snapshots (id TEXT PRIMARY KEY NOT NULL,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, op_id TEXT,
  outcome TEXT NOT NULL, reason_code TEXT, snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS kernel_input_snapshots_run ON kernel_input_snapshots (run_id, attempt_index);`
/** Finite per-exchange cap on persisted (already redacted) request bodies; truncation is reported to the caller. */
const REQ_BODY_ARTIFACT_MAX_BYTES = 256 * 1024
export type KernelInputSnapshotRow = typeof tables.kernelInputSnapshots.$inferSelect

/**
 * Install fail-closed confirmation-evidence triggers on `findings`.
 *
 * Parity contract with TS `FindingsRepository.assertConfirmationEvidence`:
 *  - Agrees strictly on baseline checks, confirmed `last_verification_diff.verdict = 'confirmed'`,
 *    same-run `replay_specs` single (`receipt` object + `verification.confirmed === true`) and
 *    composite (`compositeReceipt` object + `compositeVerification.confirmed === true`) receipts,
 *    and uncontradicted `oob.receipt_confirmed` events.
 *  - Deliberately STRICTER than TS on legacy `floor_artifact` rows (which lack a confirming spec
 *    diff): raw SQL cannot spoof `provenance = 'floor'` without a confirming spec or OOB receipt.
 *  - Never swallows `syntax error`; fails closed if trigger DDL is invalid.
 */
function installConfirmationGuards(ctx: MigrationContext, jsonSupported = hasSqliteJsonSupport(ctx.client)): void {
  if (!ctx.tableExists('findings') || !ctx.tableExists('replay_specs')) return
  if (!jsonSupported) return
  const guard = (name: string, event: 'INSERT' | 'UPDATE OF verification_class, replay_spec_id, finding, verification_tier') => `
    DROP TRIGGER IF EXISTS ${name};
    CREATE TRIGGER ${name}
    BEFORE ${event} ON findings
    WHEN NEW.verification_class = 'runtime_confirmed'
      AND json_extract(NEW.finding, '$.status') = 'confirmed'
      AND coalesce(NEW.finding_kind, '') <> 'baseline_check'
      AND coalesce(NEW.verification_tier, json_extract(NEW.finding, '$.verificationTier'), '') <> 'baseline_confirmed'
      AND NOT EXISTS (
        SELECT 1 FROM replay_specs s
        WHERE s.id = NEW.replay_spec_id
          AND s.run_id = NEW.run_id
          AND (
            json_extract(s.last_verification_diff, '$.verdict') = 'confirmed'
            OR (
              json_extract(s.last_verification_diff, '$.verdict') IS NULL
              AND (
                (
                  json_type(s.proof_receipt, '$.receipt') = 'object'
                  AND json_type(s.proof_receipt, '$.verification.confirmed') = 'true'
                )
                OR (
                  json_type(s.proof_receipt, '$.compositeReceipt') = 'object'
                  AND json_type(s.proof_receipt, '$.compositeVerification.confirmed') = 'true'
                )
              )
            )
          )
      )
      ${ctx.tableExists('events') ? `AND NOT (
        EXISTS (
          SELECT 1 FROM events e
          WHERE e.run_id = NEW.run_id
            AND e.kind = 'oob.receipt_confirmed'
            AND json_extract(e.detail, '$.findingId') = NEW.id
        )
        AND NOT EXISTS (
          SELECT 1 FROM replay_specs s
          WHERE s.id = NEW.replay_spec_id
            AND s.run_id = NEW.run_id
            AND json_extract(s.last_verification_diff, '$.verdict') IS NOT NULL
            AND json_extract(s.last_verification_diff, '$.verdict') <> 'confirmed'
        )
      )` : ''}
    BEGIN
      SELECT RAISE(ABORT, 'invariant.confirmation_evidence');
    END;
  `
  ctx.client.exec(guard('findings_confirmation_evidence_insert', 'INSERT'))
  ctx.client.exec(guard('findings_confirmation_evidence_update', 'UPDATE OF verification_class, replay_spec_id, finding, verification_tier'))
}

function buildAdHocMigrationContext(client: DatabaseSync): MigrationContext {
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

/**
 * Idempotent startup repair for existing user data directories that may have been stamped at
 * v10/v11 prior to R2-12 (missing historical v10 promoted columns / ops created_at / v11 lease
 * columns, or pre-R2-12 confirmation triggers). Deliberately scoped to known historical columns
 * so unexpected / injected schema drift still fails closed in `Store.verifySchema()`.
 */
function repairKnownSchemaDrift(client: DatabaseSync, jsonSupported: boolean): void {
  const ctx = buildAdHocMigrationContext(client)
  if (ctx.tableExists('operations')) {
    const addedCreatedAt = ctx.ensureColumn('operations', 'created_at', 'INTEGER NOT NULL DEFAULT 0')
    if (addedCreatedAt) {
      client.prepare('UPDATE operations SET created_at = ? WHERE created_at = 0').run(Date.now())
      client.exec('CREATE INDEX IF NOT EXISTS operations_created ON operations (created_at);')
    }
  }
  if (ctx.tableExists('findings')) {
    const addedPromoted = [
      ctx.ensureColumn('findings', 'status', "TEXT NOT NULL DEFAULT 'pending'"),
      ctx.ensureColumn('findings', 'severity', "TEXT NOT NULL DEFAULT 'medium'"),
      ctx.ensureColumn('findings', 'cwe', 'TEXT'),
      ctx.ensureColumn('findings', 'origin', "TEXT NOT NULL DEFAULT ''"),
      ctx.ensureColumn('findings', 'triage_status', "TEXT NOT NULL DEFAULT 'open'"),
    ].some(Boolean)
    if (addedPromoted) {
      FindingCodec.backfillPromotedColumns(client)
      client.exec(`
        CREATE INDEX IF NOT EXISTS findings_run_verified
          ON findings (run_id, verification_class, superseded_by_finding_id);
        CREATE INDEX IF NOT EXISTS findings_run_status_severity
          ON findings (run_id, status, severity);
        CREATE INDEX IF NOT EXISTS findings_run_triage
          ON findings (run_id, triage_status);
        CREATE INDEX IF NOT EXISTS findings_run_origin_cwe
          ON findings (run_id, origin, cwe);
      `)
      installPromotedFindingSyncTriggers(ctx, jsonSupported)
    }
  }
  if (ctx.tableExists('approval_leases')) {
    ctx.ensureColumn('approval_leases', 'lease_scope', "TEXT NOT NULL DEFAULT 'route' CHECK (lease_scope IN ('route', 'prefix', 'host_nondestructive'))")
    ctx.ensureColumn('approval_leases', 'max_uses', 'INTEGER')
    ctx.ensureColumn('approval_leases', 'cross_persona', 'INTEGER NOT NULL DEFAULT 0')
  }
  if (ctx.tableExists('personas')) {
    ctx.ensureColumn('personas', 'tenant_ref', 'TEXT')
    ctx.ensureColumn('personas', 'privilege', 'TEXT')
  }
  if (ctx.tableExists('runs')) ctx.ensureColumn('runs', 'allow_web_search', 'INTEGER NOT NULL DEFAULT 1')
  if (ctx.tableExists('broker_exchanges')) { ctx.ensureColumn('broker_exchanges', 'req_body_artifact_id', 'TEXT'); ctx.ensureColumn('broker_exchanges', 'credential_fingerprint', 'TEXT') } // C3-P1 S6/KIS + C10 principal fingerprint (additive)
  if (ctx.tableExists('runs')) client.exec(KERNEL_INPUT_SNAPSHOTS_DDL)
  // Always ensure confirmation triggers match the current strict R2-12 SQL definition.
  installConfirmationGuards(ctx, jsonSupported)
}

const STORE_MIGRATIONS: readonly MigrationStep[] = buildStoreMigrations({ installConfirmationGuards })

export class Store {
  /** Ordered transactional SQLite schema migrations (`v -> v+1`). */
  static readonly migrations: readonly MigrationStep[] = STORE_MIGRATIONS

  /** Execute transactional migrations against a raw `DatabaseSync` handle (also exposed for tests). */
  static runMigrations(client: DatabaseSync, steps: readonly MigrationStep[] = STORE_MIGRATIONS): MigrationRunReport {
    return runSqliteMigrations(client, steps)
  }

  /** Verify live SQLite `PRAGMA table_info(...)` matches `src/server/schema.ts` and fail closed on drift. */
  static verifySchema(client: DatabaseSync): void {
    verifyStoreSchema(client)
  }

  readonly db
  readonly client: DatabaseSync
  readonly workspace
  readonly directory: string
  /** FTS indexing mode recorded in `store_settings` and honoured on every exchange write. */
  readonly ftsMode: FtsMode
  /** Bounded per-exchange body cap handed to FTS. */
  readonly ftsMaxBodyBytes: number
  /** DB size threshold above which `ftsMode: 'full'` is refused (unless forced). */
  readonly maxFullFtsDbBytes: number
  /** Migration execution summary for this open. */
  readonly migrationReport: MigrationRunReport
  /** Shared persistence session backing all domain repositories. */
  readonly session: DbSession
  readonly projectsRepo: ProjectsRepository
  readonly findingsRepo: FindingsRepository
  readonly runsRepo: RunsRepository
  readonly nonceLedgerPersistence: SqliteNonceLedgerPersistence
  private readonly processLock: DatabaseSync
  private readonly emitter = new EventEmitter()
  private ftsAvailable = false
  /** True whenever the FTS5 virtual table exists, even if the active mode is `off`. */
  private ftsTableExists = false
  constructor(directory: string, options: StoreOptions & { autoRecover?: boolean } = {}) {
    this.directory = directory
    const requestedMode = options.ftsMode ?? DEFAULT_FTS_MODE
    if (!ftsModes.includes(requestedMode)) {
      throw new Error(`Invalid ftsMode '${String(requestedMode)}' (expected ${ftsModes.join('|')}).`)
    }
    this.ftsMode = requestedMode
    this.ftsMaxBodyBytes = Math.round(Math.min(
      MAX_FTS_MAX_BODY_BYTES,
      Math.max(MIN_FTS_MAX_BODY_BYTES, options.ftsMaxBodyBytes ?? DEFAULT_FTS_MAX_BODY_BYTES),
    ))
    this.maxFullFtsDbBytes = Math.max(0, options.maxFullFtsDbBytes ?? DEFAULT_MAX_FULL_FTS_DB_BYTES)
    this.emitter.setMaxListeners(256)
    mkdirSync(directory, { recursive: true, mode: 0o700 })
    mkdirSync(join(directory, 'artifacts'), { recursive: true, mode: 0o700 })
    mkdirSync(join(directory, 'credentials'), { recursive: true, mode: 0o700 })
    this.processLock = new DatabaseSync(join(directory, 'process-lock.sqlite'))
    try {
      this.processLock.exec('BEGIN EXCLUSIVE')
    } catch {
      this.processLock.close()
      throw new Error('Another Kovo server is using this data directory.')
    }
    let rawClient: DatabaseSync | null = null
    try {
      const path = join(directory, 'kovo.sqlite')
      // Unified SQLite connection hygiene: WAL keeps readers non-blocking under the batched writer;
      // NORMAL skips per-commit fsync; busy_timeout = 5000 lets concurrent readers wait cleanly;
      // journal_size_limit = 64 MiB bounds WAL file size after checkpoints; foreign_keys = ON.
      rawClient = openSqliteDatabase(path, {
        busyTimeoutMs: SQLITE_DEFAULT_BUSY_TIMEOUT_MS,
        journalSizeLimitBytes: SQLITE_JOURNAL_SIZE_LIMIT_BYTES,
        foreignKeys: true,
      })
      // Transparent read-after-write safety: any direct `client.prepare/exec` (including engine code
      // and tests that bypass Store helpers) flushes queued exchanges first. Flush/transaction
      // internals are guarded, so this never recurses.
      this.client = new Proxy(rawClient, {
        get: (target, property) => {
          const value = Reflect.get(target, property, target)
          if (typeof value !== 'function') return value
          if (property === 'prepare' || property === 'exec') {
            return (...args: unknown[]) => {
              if (this.session && !this.session.isFlushing && this.session.txDepth === 0) {
                this.session.flushNow()
              }
              return (value as (...params: unknown[]) => unknown).apply(target, args)
            }
          }
          return value.bind(target)
        },
      }) as DatabaseSync
      this.db = drizzle({ client: this.client })
      this.migrationReport = runSqliteMigrations(rawClient, STORE_MIGRATIONS)
      const jsonSupported = hasSqliteJsonSupport(rawClient)
      repairKnownSchemaDrift(rawClient, jsonSupported)
      Store.verifySchema(rawClient)
      // v6.2 full-body FTS size guard: refuse to switch on an expensive index over a database that is
      // already large unless the operator explicitly forced it. Release the process lock so a
      // subsequent correctly-configured reopen can proceed.
      if (this.ftsMode === 'full' && !options.forceFullFts) {
        const dbBytes = safeFileSize(path)
        if (dbBytes > this.maxFullFtsDbBytes) {
          throw new FtsModeRefusedError(dbBytes, this.maxFullFtsDbBytes)
        }
      }
      this.initFts()
      const current = this.db.select().from(tables.workspaces).limit(1).get()
      this.workspace = current ?? this.db.insert(tables.workspaces).values({ id: randomUUID(), actorId: randomUUID(), name: 'Personal workspace', createdAt: Date.now() }).returning().get()
      this.recordStoreSettings()
      this.session = new StoreSession({
        db: this.db, client: this.client, rawClient, workspace: this.workspace, directory: this.directory,
        emitter: this.emitter, ftsMode: this.ftsMode, ftsMaxBodyBytes: this.ftsMaxBodyBytes,
        maxFullFtsDbBytes: this.maxFullFtsDbBytes, ftsAvailable: this.ftsAvailable, ftsTableExists: this.ftsTableExists,
        listProjectPersonas: projectId => listStoredProjectPersonas(this, projectId),
      })
      this.projectsRepo = new ProjectsRepository(this.session)
      this.findingsRepo = new FindingsRepository(this.session)
      this.runsRepo = new RunsRepository(this.session, this.projectsRepo, this.findingsRepo)
      this.nonceLedgerPersistence = new SqliteNonceLedgerPersistence(this.client)
      if (options.autoRecover !== false) recordStoreStartupReclaimedContainers(this, this.recover().reclaimedContainers)
    } catch (error) {
      if (rawClient) {
        try { rawClient.close() } catch { /* teardown is best-effort */ }
      }
      try { this.processLock.exec('ROLLBACK') } catch { /* ignore */ }
      try { this.processLock.close() } catch { /* ignore */ }
      throw error
    }
  }

  /**
   * Return a run-scoped v8 `CapabilityLedger` bound directly to this Store's shared WAL
   * `DatabaseSync` handle (zero extra SQLite connections; closing the returned view is a no-op).
   */
  capabilityLedger(runId: string, options: Omit<CapabilityLedgerOptions, 'runId'> = {}): CapabilityLedger {
    return new CapabilityLedger(this.client, { ...options, runId })
  }

  /** Durably record the storage/FTS configuration this DB was opened with. */
  private recordStoreSettings() {
    const upsert = this.client.prepare(
      'INSERT INTO store_settings (key, value, updated_at) VALUES (?, ?, ?) '
      + 'ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at',
    )
    const now = Date.now()
    upsert.run('fts_mode', this.ftsMode, now)
    upsert.run('fts_max_body_bytes', String(this.ftsMaxBodyBytes), now)
  }

  private initFts() {
    // Mode `off`: do not create a new index and do not write/query FTS rows. A pre-existing table
    // (from an earlier `preview`/`full` process) is preserved so re-enabling search is lossless.
    if (this.ftsMode === 'off') {
      const existing = this.client.prepare(
        "SELECT count(*) AS c FROM sqlite_master WHERE type = 'table' AND name = 'broker_exchanges_fts'",
      ).get() as { c?: number } | undefined
      this.ftsTableExists = Number(existing?.c ?? 0) > 0
      this.ftsAvailable = false
      if (this.ftsTableExists) this.ensureFtsCascadeTrigger()
      return
    }
    try {
      this.client.exec(`
        CREATE VIRTUAL TABLE IF NOT EXISTS broker_exchanges_fts USING fts5(
          exchange_id UNINDEXED,
          run_id UNINDEXED,
          origin,
          method,
          path_and_query,
          req_headers,
          resp_headers,
          body_preview,
          tokenize='trigram'
        );
      `)
      this.ftsAvailable = true
    } catch {
      try {
        this.client.exec(`
          CREATE VIRTUAL TABLE IF NOT EXISTS broker_exchanges_fts USING fts5(
            exchange_id UNINDEXED,
            run_id UNINDEXED,
            origin,
            method,
            path_and_query,
            req_headers,
            resp_headers,
            body_preview
          );
        `)
        this.ftsAvailable = true
      } catch {
        this.ftsAvailable = false
      }
    }
    this.ftsTableExists = this.ftsAvailable
    if (this.ftsTableExists) this.ensureFtsCascadeTrigger()
  }

  private ensureFtsCascadeTrigger() {
    this.client.exec(`
      CREATE TRIGGER IF NOT EXISTS runs_after_delete_fts
        AFTER DELETE ON runs
        BEGIN
          DELETE FROM broker_exchanges_fts WHERE run_id = OLD.id;
        END;
    `)
  }


  close() {
    try { this.flushNow() } catch { /* teardown is best-effort */ }
    try { this.client.close() } catch { /* ignore */ }
    try { this.processLock.exec('ROLLBACK') } catch { /* ignore */ }
    try { this.processLock.close() } catch { /* ignore */ }
    const registry = (globalThis as Record<symbol, Map<string, Store> | undefined>)[STORE_SINGLETON_SYMBOL]
    const resolvedDir = resolve(this.directory)
    if (registry?.get(resolvedDir) === this) {
      registry.delete(resolvedDir)
    }
  }

  // --- Shared DbSession Facade ---

  flushNow(): void { return this.session.flushNow() }

  transaction<T>(fn: () => T, options?: { behavior?: 'deferred' | 'immediate' | 'exclusive' }): T {
    return this.session.transaction(fn, options)
  }

  afterCommit(fn: () => void): void { this.session.afterCommit(fn) }
  /** Authoritative W1-B storage transaction context (`storage/db-context.ts`) behind `transaction` / `afterCommit`. */
  get dbContext() { return this.session.dbContext }

  operate<Result extends { id: string }>(input: { requestId: string }, apply: () => Result): Result
  operate(input: { requestId: string }, apply: () => { id: string }): { id: string } {
    return this.session.operate(input, apply)
  }

  hasCascadeSchema(): boolean { return this.session.hasCascadeSchema() }
  verifySchema(): void { Store.verifySchema(this.client) }
  onRunEvent(...args: Parameters<DbSession['onRunEvent']>) { return this.session.onRunEvent(...args) }
  onWake(...args: Parameters<DbSession['onWake']>) { return this.session.onWake(...args) }
  emitWake() { return this.session.emitWake() }
  event(...args: Parameters<DbSession['event']>) { return this.session.event(...args) }
  message(...args: Parameters<DbSession['message']>) { return this.session.message(...args) }
  writeBlob(...args: Parameters<DbSession['writeBlob']>) { return this.session.writeBlob(...args) }
  readBlob(...args: Parameters<DbSession['readBlob']>) { return this.session.readBlob(...args) }

  // --- Projects Repository Facade ---

  project(...args: Parameters<ProjectsRepository['project']>) { return this.projectsRepo.project(...args) }
  listWorkspace() { return this.projectsRepo.listWorkspace() }
  workspaceSummary(...args: Parameters<ProjectsRepository['workspaceSummary']>) {
    const summary = this.projectsRepo.workspaceSummary(...args)
    const runIds = [
      ...summary.projects.map(p => p.latestRun?.id).filter((id): id is string => Boolean(id)),
      ...summary.recentRuns.map(r => r.id),
    ]
    if (!runIds.length) return summary
    const rollups = this.findingsRepo.rollupFindingCountsByRunIds(runIds)
    return {
      ...summary,
      projects: summary.projects.map(project => {
        if (!project.latestRun) return project
        const rollup = rollups.get(project.latestRun.id)
        if (!rollup) return project
        return {
          ...project,
          latestRun: {
            ...project.latestRun,
            confirmedCount: rollup.confirmedCount,
            findingCount: rollup.findingCount,
          },
        }
      }),
      recentRuns: summary.recentRuns.map(run => {
        const rollup = rollups.get(run.id)
        if (!rollup) return run
        return {
          ...run,
          confirmedCount: rollup.confirmedCount,
          findings: rollup.findingCount,
        }
      }),
    }
  }
  listProjectSpecs(...args: Parameters<ProjectsRepository['listProjectSpecs']>) { return this.projectsRepo.listProjectSpecs(...args) }
  listProjectSpecsFull(...args: Parameters<ProjectsRepository['listProjectSpecsFull']>) { return this.projectsRepo.listProjectSpecsFull(...args) }
  getProjectSpec(...args: Parameters<ProjectsRepository['getProjectSpec']>) { return this.projectsRepo.getProjectSpec(...args) }
  importProjectSpec(...args: Parameters<ProjectsRepository['importProjectSpec']>) { return this.projectsRepo.importProjectSpec(...args) }
  upsertProjectSpecRaw(...args: Parameters<ProjectsRepository['upsertProjectSpecRaw']>) { return this.projectsRepo.upsertProjectSpecRaw(...args) }
  deleteProjectSpec(...args: Parameters<ProjectsRepository['deleteProjectSpec']>) { return this.projectsRepo.deleteProjectSpec(...args) }
  projectDetail(...args: Parameters<ProjectsRepository['projectDetail']>) {
    const detail = this.projectsRepo.projectDetail(...args)
    if (!detail.runs.length) return detail
    const rollups = this.findingsRepo.rollupFindingCountsByRunIds(detail.runs.map(r => r.id))
    return {
      ...detail,
      runs: detail.runs.map(run => {
        const rollup = rollups.get(run.id)
        if (!rollup) return run
        return {
          ...run,
          confirmedCount: rollup.confirmedCount,
          findingCount: rollup.findingCount,
        }
      }),
    }
  }
  deleteProject(...args: Parameters<ProjectsRepository['deleteProject']>) { return this.projectsRepo.deleteProject(...args) }
  createProject(...args: Parameters<ProjectsRepository['createProject']>) { return this.projectsRepo.createProject(...args) }
  updateProjectLabConfig(...args: Parameters<ProjectsRepository['updateProjectLabConfig']>) { return this.projectsRepo.updateProjectLabConfig(...args) }
  updateProjectSandboxWriteAllowlist(...args: Parameters<ProjectsRepository['updateProjectSandboxWriteAllowlist']>) { return this.projectsRepo.updateProjectSandboxWriteAllowlist(...args) }
  addProjectAsset(...args: Parameters<ProjectsRepository['addProjectAsset']>) { return this.projectsRepo.addProjectAsset(...args) }
  updateProjectAssetScope(...args: Parameters<ProjectsRepository['updateProjectAssetScope']>) { return this.projectsRepo.updateProjectAssetScope(...args) }
  importProjectDns(...args: Parameters<ProjectsRepository['importProjectDns']>) { return this.projectsRepo.importProjectDns(...args) }
  importProjectAccessPolicy(...args: Parameters<ProjectsRepository['importProjectAccessPolicy']>) { return this.projectsRepo.importProjectAccessPolicy(...args) }
  setProjectTenant(...args: Parameters<ProjectsRepository['setProjectTenant']>) { return this.projectsRepo.setProjectTenant(...args) }
  getProjectTenant(...args: Parameters<ProjectsRepository['getProjectTenant']>) { return this.projectsRepo.getProjectTenant(...args) }
  listProjectsForTenant(...args: Parameters<ProjectsRepository['listProjectsForTenant']>) { return this.projectsRepo.listProjectsForTenant(...args) }

  // --- Runs Repository Facade ---

  run(...args: Parameters<RunsRepository['run']>) { return this.runsRepo.run(...args) }
  recover(...args: Parameters<RunsRepository['recover']>) { return this.runsRepo.recover(...args) }
  recordLabContainer(...args: Parameters<RunsRepository['recordLabContainer']>) { return this.runsRepo.recordLabContainer(...args) }
  markLabContainerOrphaned(...args: Parameters<RunsRepository['markLabContainerOrphaned']>) { return this.runsRepo.markLabContainerOrphaned(...args) }
  listLabContainers(...args: Parameters<RunsRepository['listLabContainers']>) { return this.runsRepo.listLabContainers(...args) }
  scopePolicy(...args: Parameters<RunsRepository['scopePolicy']>) { return this.runsRepo.scopePolicy(...args) }
  hasExplicitEnvironmentMode(...args: Parameters<RunsRepository['hasExplicitEnvironmentMode']>) { return this.runsRepo.hasExplicitEnvironmentMode(...args) }
  setEnvironmentMode(...args: Parameters<RunsRepository['setEnvironmentMode']>) { return this.runsRepo.setEnvironmentMode(...args) }
  setRouteDenylist(...args: Parameters<RunsRepository['setRouteDenylist']>) { return this.runsRepo.setRouteDenylist(...args) }
  setOriginRole(...args: Parameters<RunsRepository['setOriginRole']>) { return this.runsRepo.setOriginRole(...args) }
  boardMember(...args: Parameters<RunsRepository['boardMember']>) { return this.runsRepo.boardMember(...args) }
  listBoardMembers(...args: Parameters<RunsRepository['listBoardMembers']>) { return this.runsRepo.listBoardMembers(...args) }
  upsertBoardMember(...args: Parameters<RunsRepository['upsertBoardMember']>) { return this.runsRepo.upsertBoardMember(...args) }
  updateBoardMemberState(...args: Parameters<RunsRepository['updateBoardMemberState']>) { return this.runsRepo.updateBoardMemberState(...args) }
  retireBoardMember(...args: Parameters<RunsRepository['retireBoardMember']>) { return this.runsRepo.retireBoardMember(...args) }
  postBoardMessage(...args: Parameters<RunsRepository['postBoardMessage']>) { return this.runsRepo.postBoardMessage(...args) }
  listBoardMessages(...args: Parameters<RunsRepository['listBoardMessages']>) { return this.runsRepo.listBoardMessages(...args) }
  taintBoardMessagesForRevokedOrigins(...args: Parameters<RunsRepository['taintBoardMessagesForRevokedOrigins']>) { return this.runsRepo.taintBoardMessagesForRevokedOrigins(...args) }
  eventsAfter(...args: Parameters<RunsRepository['eventsAfter']>) { return this.runsRepo.eventsAfter(...args) }
  runShellSummary(...args: Parameters<RunsRepository['runShellSummary']>) { return this.runsRepo.runShellSummary(...args) }
  runActivity(...args: Parameters<RunsRepository['runActivity']>) { return this.runsRepo.runActivity(...args) }
  isRunActive(...args: Parameters<RunsRepository['isRunActive']>) { return this.runsRepo.isRunActive(...args) }
  listActiveRunIdsForProject(...args: Parameters<RunsRepository['listActiveRunIdsForProject']>) { return this.runsRepo.listActiveRunIdsForProject(...args) }
  deleteRun(...args: Parameters<RunsRepository['deleteRun']>) {
    cancelOobDrainForRun(args[0])
    return this.runsRepo.deleteRun(...args)
  }
  runDetail(...args: Parameters<RunsRepository['runDetail']>) { return this.runsRepo.runDetail(...args) }
  workerList(...args: Parameters<RunsRepository['workerList']>) { return this.runsRepo.workerList(...args) }
  runnable() { return this.runsRepo.runnable() }
  runsWithPendingRetests() { return this.runsRepo.runsWithPendingRetests() }
  worker(...args: Parameters<RunsRepository['worker']>) { return this.runsRepo.worker(...args) }
  saveThreatModel(...args: Parameters<RunsRepository['saveThreatModel']>) { return this.runsRepo.saveThreatModel(...args) }
  latestThreatModel(...args: Parameters<RunsRepository['latestThreatModel']>) { return this.runsRepo.latestThreatModel(...args) }
  listChainSteps(...args: Parameters<RunsRepository['listChainSteps']>) { return this.runsRepo.listChainSteps(...args) }
  addChainStep(...args: Parameters<RunsRepository['addChainStep']>) { return this.runsRepo.addChainStep(...args) }
  updateChainStep(...args: Parameters<RunsRepository['updateChainStep']>) { return this.runsRepo.updateChainStep(...args) }
  refreshReadyChainSteps(...args: Parameters<RunsRepository['refreshReadyChainSteps']>) { return this.runsRepo.refreshReadyChainSteps(...args) }
  listDigests(...args: Parameters<RunsRepository['listDigests']>) { return this.runsRepo.listDigests(...args) }
  getDigest(...args: Parameters<RunsRepository['getDigest']>) { return this.runsRepo.getDigest(...args) }
  saveDigest(...args: Parameters<RunsRepository['saveDigest']>) { return this.runsRepo.saveDigest(...args) }
  createApprovalRequest(...args: Parameters<RunsRepository['createApprovalRequest']>) { return this.runsRepo.createApprovalRequest(...args) }
  recordAutoApprovalDecision(...args: Parameters<RunsRepository['recordAutoApprovalDecision']>) { return this.runsRepo.recordAutoApprovalDecision(...args) }
  getApprovalRequest(...args: Parameters<RunsRepository['getApprovalRequest']>) { return this.runsRepo.getApprovalRequest(...args) }
  listApprovalRequests(...args: Parameters<RunsRepository['listApprovalRequests']>) { return this.runsRepo.listApprovalRequests(...args) }
  grantApprovalLease(...args: Parameters<RunsRepository['grantApprovalLease']>) { return this.runsRepo.grantApprovalLease(...args) }
  listApprovalLeases(...args: Parameters<RunsRepository['listApprovalLeases']>) { return this.runsRepo.listApprovalLeases(...args) }
  revokeApprovalLease(...args: Parameters<RunsRepository['revokeApprovalLease']>) { return this.runsRepo.revokeApprovalLease(...args) }
  extendApprovalLease(...args: Parameters<RunsRepository['extendApprovalLease']>) { return this.runsRepo.extendApprovalLease(...args) }
  revokeApprovalLeasesForOrigin(...args: Parameters<RunsRepository['revokeApprovalLeasesForOrigin']>) { return this.runsRepo.revokeApprovalLeasesForOrigin(...args) }
  leaseAuthorizes(...args: Parameters<RunsRepository['leaseAuthorizes']>) { return this.runsRepo.leaseAuthorizes(...args) }
  approvalLeaseAuthorizer(...args: Parameters<RunsRepository['approvalLeaseAuthorizer']>) { return this.runsRepo.approvalLeaseAuthorizer(...args) }
  parkWorkerForApproval(...args: Parameters<RunsRepository['parkWorkerForApproval']>) { return this.runsRepo.parkWorkerForApproval(...args) }
  resumeParkedWorker(...args: Parameters<RunsRepository['resumeParkedWorker']>) { return this.runsRepo.resumeParkedWorker(...args) }
  parkedWorkerCount(...args: Parameters<RunsRepository['parkedWorkerCount']>) { return this.runsRepo.parkedWorkerCount(...args) }
  decideApproval(...args: Parameters<RunsRepository['decideApproval']>) { return this.runsRepo.decideApproval(...args) }
  setApprovalPolicy(...args: Parameters<RunsRepository['setApprovalPolicy']>) { return this.runsRepo.setApprovalPolicy(...args) }
  approveSimilarEndpoint(...args: Parameters<RunsRepository['approveSimilarEndpoint']>) { return this.runsRepo.approveSimilarEndpoint(...args) }
  approveAllPending(...args: Parameters<RunsRepository['approveAllPending']>) { return this.runsRepo.approveAllPending(...args) }
  recordLlmSpend(...args: Parameters<RunsRepository['recordLlmSpend']>) { return this.runsRepo.recordLlmSpend(...args) }
  checkBudgetExceeded(...args: Parameters<RunsRepository['checkBudgetExceeded']>) { return this.runsRepo.checkBudgetExceeded(...args) }
  createRun(...args: Parameters<RunsRepository['createRun']>) { return this.runsRepo.createRun(...args) }
  suggestCandidateHost(...args: Parameters<RunsRepository['suggestCandidateHost']>) { return this.runsRepo.suggestCandidateHost(...args) }
  makeWorker(...args: Parameters<RunsRepository['makeWorker']>) { return this.runsRepo.makeWorker(...args) }
  commitReviewPlan(...args: Parameters<RunsRepository['commitReviewPlan']>) { return this.runsRepo.commitReviewPlan(...args) }
  updateRun(...args: Parameters<RunsRepository['updateRun']>) { return this.runsRepo.updateRun(...args) }
  updateWorker(...args: Parameters<RunsRepository['updateWorker']>) { return this.runsRepo.updateWorker(...args) }
  setStatus(...args: Parameters<RunsRepository['setStatus']>) { return this.runsRepo.setStatus(...args) }
  writeReport(...args: Parameters<RunsRepository['writeReport']>) { return this.runsRepo.writeReport(...args) }
  command(...args: Parameters<RunsRepository['command']>) { return this.runsRepo.command(...args) }
  updateRunPhase0Completed(...args: Parameters<RunsRepository['updateRunPhase0Completed']>) { return this.runsRepo.updateRunPhase0Completed(...args) }
  updateRunDynamicStepBudget(...args: Parameters<RunsRepository['updateRunDynamicStepBudget']>) { return this.runsRepo.updateRunDynamicStepBudget(...args) }
  setRunTenant(...args: Parameters<RunsRepository['setRunTenant']>) { return this.runsRepo.setRunTenant(...args) }
  getRunTenant(...args: Parameters<RunsRepository['getRunTenant']>) { return this.runsRepo.getRunTenant(...args) }
  assertRunTenantAccess(...args: Parameters<RunsRepository['assertRunTenantAccess']>) { return this.runsRepo.assertRunTenantAccess(...args) }
  listRunsForTenant(...args: Parameters<RunsRepository['listRunsForTenant']>) { return this.runsRepo.listRunsForTenant(...args) }
  appendTenantAuditLog(...args: Parameters<RunsRepository['appendTenantAuditLog']>) { return this.runsRepo.appendTenantAuditLog(...args) }
  listTenantAuditLog(...args: Parameters<RunsRepository['listTenantAuditLog']>) { return this.runsRepo.listTenantAuditLog(...args) }
  verifyTenantAuditLogChain(...args: Parameters<RunsRepository['verifyTenantAuditLogChain']>) { return this.runsRepo.verifyTenantAuditLogChain(...args) }

  // --- Findings Repository Facade ---

  assignmentEvidence(...args: Parameters<FindingsRepository['assignmentEvidence']>) { return this.findingsRepo.assignmentEvidence(...args) }
  assignmentObservation(...args: Parameters<FindingsRepository['assignmentObservation']>) { return this.findingsRepo.assignmentObservation(...args) }
  brokerOrigins(...args: Parameters<FindingsRepository['brokerOrigins']>) { return this.findingsRepo.brokerOrigins(...args) }
  artifact(...args: Parameters<FindingsRepository['artifact']>) { return this.findingsRepo.artifact(...args) }
  addArtifact(...args: Parameters<FindingsRepository['addArtifact']>) { return this.findingsRepo.addArtifact(...args) }
  recordExchange(...args: Parameters<FindingsRepository['recordExchange']>) { return this.findingsRepo.recordExchange(...args) }
  getExchange(...args: Parameters<FindingsRepository['getExchange']>) { return this.findingsRepo.getExchange(...args) }
  /** C3-P1 S6: persist a redacted (named secrets + credential shapes), capped request body as an artifact on an exchange. */
  recordExchangeRequestBody(runId: string, exchangeId: string, body: string, secrets: readonly NamedSecret[] = []) {
    if (!body) return { artifactId: null, truncated: false }
    const capped = capUtf8Bytes(body, REQ_BODY_ARTIFACT_MAX_BYTES), artifactId = this.session.writeBlob(capped, secrets, runId, false).id
    this.client.prepare('UPDATE broker_exchanges SET req_body_artifact_id = ? WHERE id = ? AND run_id = ?').run(artifactId, exchangeId, runId)
    return { artifactId, truncated: capped.length < body.length }
  }
  insertKernelInputSnapshot(r: Omit<KernelInputSnapshotRow, 'id' | 'createdAt'> & { id?: string; createdAt?: string }): KernelInputSnapshotRow {
    const row = { ...r, id: r.id ?? randomUUID(), createdAt: r.createdAt ?? new Date().toISOString() }
    this.client.prepare('INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome, reason_code, snapshot_json, created_at) '
      + 'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(row.id, row.runId, row.attemptIndex, row.oracle, row.opId, row.outcome, row.reasonCode, row.snapshotJson, row.createdAt)
    return row
  }
  listKernelInputSnapshots(runId?: string): KernelInputSnapshotRow[] {
    const cols = 'id, run_id AS runId, attempt_index AS attemptIndex, oracle, op_id AS opId, outcome, reason_code AS reasonCode, '
      + 'snapshot_json AS snapshotJson, created_at AS createdAt FROM kernel_input_snapshots'
    const q = runId === undefined ? this.client.prepare(`SELECT ${cols} ORDER BY run_id, attempt_index`)
      : this.client.prepare(`SELECT ${cols} WHERE run_id = ? ORDER BY attempt_index`)
    return (runId === undefined ? q.all() : q.all(runId)) as unknown as KernelInputSnapshotRow[]
  }
  searchExchanges(...args: Parameters<FindingsRepository['searchExchanges']>) { return this.findingsRepo.searchExchanges(...args) }
  pruneExchanges(...args: Parameters<FindingsRepository['pruneExchanges']>) { return this.findingsRepo.pruneExchanges(...args) }
  prune(...args: Parameters<FindingsRepository['prune']>) { return this.findingsRepo.prune(...args) }
  storeFootprint() { return this.findingsRepo.storeFootprint() }
  addFact(...args: Parameters<FindingsRepository['addFact']>) { return this.findingsRepo.addFact(...args) }
  listFacts(...args: Parameters<FindingsRepository['listFacts']>) { return this.findingsRepo.listFacts(...args) }
  addGraphEdge(...args: Parameters<FindingsRepository['addGraphEdge']>) { return this.findingsRepo.addGraphEdge(...args) }
  listGraphEdges(...args: Parameters<FindingsRepository['listGraphEdges']>) { return this.findingsRepo.listGraphEdges(...args) }
  createReplaySpec(...args: Parameters<FindingsRepository['createReplaySpec']>) { return this.findingsRepo.createReplaySpec(...args) }
  setReplaySpecProof(...args: Parameters<FindingsRepository['setReplaySpecProof']>) { return this.findingsRepo.setReplaySpecProof(...args) }
  replaySpecProof(...args: Parameters<FindingsRepository['replaySpecProof']>) { return this.findingsRepo.replaySpecProof(...args) }
  agentProofForFinding(...args: Parameters<FindingsRepository['agentProofForFinding']>) { return this.findingsRepo.agentProofForFinding(...args) }
  getReplaySpec(...args: Parameters<FindingsRepository['getReplaySpec']>) { return this.findingsRepo.getReplaySpec(...args) }
  listReplaySpecs(...args: Parameters<FindingsRepository['listReplaySpecs']>) { return this.findingsRepo.listReplaySpecs(...args) }
  listReplaySpecsForFinding(...args: Parameters<FindingsRepository['listReplaySpecsForFinding']>) { return this.findingsRepo.listReplaySpecsForFinding(...args) }
  queryFindings(...args: Parameters<FindingsRepository['queryFindings']>) { return this.findingsRepo.queryFindings(...args) }
  confirmedFindingCount(...args: Parameters<FindingsRepository['confirmedFindingCount']>) { return this.findingsRepo.confirmedFindingCount(...args) }
  confirmationConflictCount(...args: Parameters<FindingsRepository['confirmationConflictCount']>) { return this.findingsRepo.confirmationConflictCount(...args) }
  assertConfirmationEvidence(...args: Parameters<FindingsRepository['assertConfirmationEvidence']>) { return this.findingsRepo.assertConfirmationEvidence(...args) }
  enforceConfirmationEvidence(runId: string, findingId: string, cause: string): boolean {
    return this.findingsRepo.enforceConfirmationEvidence(runId, findingId, cause)
  }
  incrementReplaySpecAttempt(...args: Parameters<FindingsRepository['incrementReplaySpecAttempt']>) { return this.findingsRepo.incrementReplaySpecAttempt(...args) }
  recordReplaySpecVerification(...args: Parameters<FindingsRepository['recordReplaySpecVerification']>) { return this.findingsRepo.recordReplaySpecVerification(...args) }
  recordRetestRun(...args: Parameters<FindingsRepository['recordRetestRun']>) { return this.findingsRepo.recordRetestRun(...args) }
  recordSastRun(...args: Parameters<FindingsRepository['recordSastRun']>) { return this.findingsRepo.recordSastRun(...args) }
  listSastRuns(...args: Parameters<FindingsRepository['listSastRuns']>) { return this.findingsRepo.listSastRuns(...args) }
  recordSurfaceProbe(...args: Parameters<FindingsRepository['recordSurfaceProbe']>) { return this.findingsRepo.recordSurfaceProbe(...args) }
  listSurfaceProbes(...args: Parameters<FindingsRepository['listSurfaceProbes']>) { return this.findingsRepo.listSurfaceProbes(...args) }
  savePatchProposal(...args: Parameters<FindingsRepository['savePatchProposal']>) { return this.findingsRepo.savePatchProposal(...args) }
  listPatchProposals(...args: Parameters<FindingsRepository['listPatchProposals']>) { return this.findingsRepo.listPatchProposals(...args) }
  getPatchProposal(...args: Parameters<FindingsRepository['getPatchProposal']>) { return this.findingsRepo.getPatchProposal(...args) }
  listOpenProofGaps(...args: Parameters<FindingsRepository['listOpenProofGaps']>) { return this.findingsRepo.listOpenProofGaps(...args) }
  updateProposedFinding(...args: Parameters<FindingsRepository['updateProposedFinding']>) { return this.findingsRepo.updateProposedFinding(...args) }
  upsertCoverageEntry(...args: Parameters<FindingsRepository['upsertCoverageEntry']>) { return this.findingsRepo.upsertCoverageEntry(...args) }
  listCoverageEntries(...args: Parameters<FindingsRepository['listCoverageEntries']>) { return this.findingsRepo.listCoverageEntries(...args) }
  findDuplicateChainFinding(...args: Parameters<FindingsRepository['findDuplicateChainFinding']>) { return this.findingsRepo.findDuplicateChainFinding(...args) }
  upsertChainFinding(...args: Parameters<FindingsRepository['upsertChainFinding']>) { return this.findingsRepo.upsertChainFinding(...args) }
  upsertFindingRecord(...args: Parameters<FindingsRepository['upsertFindingRecord']>) { return this.findingsRepo.upsertFindingRecord(...args) }
  upsertEndpoint(...args: Parameters<FindingsRepository['upsertEndpoint']>) { return this.findingsRepo.upsertEndpoint(...args) }
  listEndpoints(...args: Parameters<FindingsRepository['listEndpoints']>) { return this.findingsRepo.listEndpoints(...args) }
  updateEndpointCoverage(...args: Parameters<FindingsRepository['updateEndpointCoverage']>) { return this.findingsRepo.updateEndpointCoverage(...args) }
  upsertEndpointParam(...args: Parameters<FindingsRepository['upsertEndpointParam']>) { return this.findingsRepo.upsertEndpointParam(...args) }
  listEndpointParams(...args: Parameters<FindingsRepository['listEndpointParams']>) { return this.findingsRepo.listEndpointParams(...args) }
  recordApiDependency(...args: Parameters<FindingsRepository['recordApiDependency']>) { return this.findingsRepo.recordApiDependency(...args) }
  listApiDependencies(...args: Parameters<FindingsRepository['listApiDependencies']>) { return this.findingsRepo.listApiDependencies(...args) }
  markApiDependencyTestedBola(...args: Parameters<FindingsRepository['markApiDependencyTestedBola']>) { return this.findingsRepo.markApiDependencyTestedBola(...args) }
  recordResourceSample(...args: Parameters<FindingsRepository['recordResourceSample']>) { return this.findingsRepo.recordResourceSample(...args) }
  listResourceSamples(...args: Parameters<FindingsRepository['listResourceSamples']>) { return this.findingsRepo.listResourceSamples(...args) }
  trackExchangeResources(...args: Parameters<FindingsRepository['trackExchangeResources']>) { return this.findingsRepo.trackExchangeResources(...args) }
  noteEndpointProbe(...args: Parameters<FindingsRepository['noteEndpointProbe']>) { return this.findingsRepo.noteEndpointProbe(...args) }
  insertSecondOrderCanary(...args: Parameters<FindingsRepository['insertSecondOrderCanary']>) { return this.findingsRepo.insertSecondOrderCanary(...args) }
  markSecondOrderCanarySurfaced(...args: Parameters<FindingsRepository['markSecondOrderCanarySurfaced']>) { return this.findingsRepo.markSecondOrderCanarySurfaced(...args) }
  listSecondOrderCanaries(...args: Parameters<FindingsRepository['listSecondOrderCanaries']>) { return this.findingsRepo.listSecondOrderCanaries(...args) }
  insertLabTelemetry(...args: Parameters<FindingsRepository['insertLabTelemetry']>) { return this.findingsRepo.insertLabTelemetry(...args) }
  listLabTelemetry(...args: Parameters<FindingsRepository['listLabTelemetry']>) { return this.findingsRepo.listLabTelemetry(...args) }
  insertBenchmarkRun(...args: Parameters<FindingsRepository['insertBenchmarkRun']>) { return this.findingsRepo.insertBenchmarkRun(...args) }
  listBenchmarkRuns(...args: Parameters<FindingsRepository['listBenchmarkRuns']>) { return this.findingsRepo.listBenchmarkRuns(...args) }
  getLatestBenchmarkRun(...args: Parameters<FindingsRepository['getLatestBenchmarkRun']>) { return this.findingsRepo.getLatestBenchmarkRun(...args) }

  /**
   * Return a tenant-scoped repository boundary enforcing strict tenant isolation on every
   * project, run, child-entity, and content-addressed blob read/write. Single-tenant CLI/desktop
   * callers can continue using `Store` directly (defaulting to `'default'`) or call
   * `store.forTenant('default')`.
   */
  forTenant(tenantId: string) {
    const scopedSession = new TenantScopedSession(this.session, tenantId)
    const projectsRepo = new ProjectsRepository(scopedSession)
    const findingsRepo = new FindingsRepository(scopedSession)
    const runsRepo = new RunsRepository(scopedSession, projectsRepo, findingsRepo)
    return {
      tenantId: scopedSession.tenantId,
      workspace: scopedSession.workspace,
      directory: scopedSession.directory,
      session: scopedSession as DbSession,
      projectsRepo,
      findingsRepo,
      runsRepo,
      flushNow: () => scopedSession.flushNow(),
      transaction: <T>(fn: () => T, options?: { behavior?: 'deferred' | 'immediate' | 'exclusive' }) =>
        scopedSession.transaction(fn, options),
      afterCommit: (fn: () => void) => scopedSession.afterCommit(fn),
      writeBlob: (content: string, secrets?: Parameters<DbSession['writeBlob']>[1], runId?: string, durable?: boolean) =>
        scopedSession.writeBlob(content, secrets, runId, durable, scopedSession.tenantId),
      readBlob: (blobId: string, runId?: string) =>
        scopedSession.readBlob(blobId, runId, scopedSession.tenantId),
      // Projects
      project: (...args: Parameters<ProjectsRepository['project']>) => projectsRepo.project(...args),
      listWorkspace: () => projectsRepo.listWorkspace(),
      workspaceSummary: (...args: Parameters<ProjectsRepository['workspaceSummary']>) => {
        const summary = projectsRepo.workspaceSummary(...args)
        const runIds = [
          ...summary.projects.map(p => p.latestRun?.id).filter((id): id is string => Boolean(id)),
          ...summary.recentRuns.map(r => r.id),
        ]
        if (!runIds.length) return summary
        const rollups = findingsRepo.rollupFindingCountsByRunIds(runIds)
        return {
          ...summary,
          projects: summary.projects.map(project => {
            if (!project.latestRun) return project
            const rollup = rollups.get(project.latestRun.id)
            if (!rollup) return project
            return {
              ...project,
              latestRun: {
                ...project.latestRun,
                confirmedCount: rollup.confirmedCount,
                findingCount: rollup.findingCount,
              },
            }
          }),
          recentRuns: summary.recentRuns.map(run => {
            const rollup = rollups.get(run.id)
            if (!rollup) return run
            return {
              ...run,
              confirmedCount: rollup.confirmedCount,
              findings: rollup.findingCount,
            }
          }),
        }
      },
      projectDetail: (...args: Parameters<ProjectsRepository['projectDetail']>) => {
        const detail = projectsRepo.projectDetail(...args)
        if (!detail.runs.length) return detail
        const rollups = findingsRepo.rollupFindingCountsByRunIds(detail.runs.map(r => r.id))
        return {
          ...detail,
          runs: detail.runs.map(run => {
            const rollup = rollups.get(run.id)
            if (!rollup) return run
            return {
              ...run,
              confirmedCount: rollup.confirmedCount,
              findingCount: rollup.findingCount,
            }
          }),
        }
      },
      createProject: (...args: Parameters<ProjectsRepository['createProject']>) => projectsRepo.createProject(...args),
      updateProject: (...args: Parameters<ProjectsRepository['updateProject']>) => projectsRepo.updateProject(...args),
      deleteProject: (...args: Parameters<ProjectsRepository['deleteProject']>) => projectsRepo.deleteProject(...args),
      listProjectSpecs: (...args: Parameters<ProjectsRepository['listProjectSpecs']>) => projectsRepo.listProjectSpecs(...args),
      listProjectSpecsFull: (...args: Parameters<ProjectsRepository['listProjectSpecsFull']>) => projectsRepo.listProjectSpecsFull(...args),
      getProjectSpec: (...args: Parameters<ProjectsRepository['getProjectSpec']>) => projectsRepo.getProjectSpec(...args),
      importProjectSpec: (...args: Parameters<ProjectsRepository['importProjectSpec']>) => projectsRepo.importProjectSpec(...args),
      upsertProjectSpecRaw: (...args: Parameters<ProjectsRepository['upsertProjectSpecRaw']>) => projectsRepo.upsertProjectSpecRaw(...args),
      deleteProjectSpec: (...args: Parameters<ProjectsRepository['deleteProjectSpec']>) => projectsRepo.deleteProjectSpec(...args),
      addProjectAsset: (...args: Parameters<ProjectsRepository['addProjectAsset']>) => projectsRepo.addProjectAsset(...args),
      updateProjectAsset: (...args: Parameters<ProjectsRepository['updateProjectAsset']>) => projectsRepo.updateProjectAsset(...args),
      updateProjectAssetScope: (...args: Parameters<ProjectsRepository['updateProjectAssetScope']>) => projectsRepo.updateProjectAssetScope(...args),
      deleteProjectAsset: (...args: Parameters<ProjectsRepository['deleteProjectAsset']>) => projectsRepo.deleteProjectAsset(...args),
      getProjectTenant: (...args: Parameters<ProjectsRepository['getProjectTenant']>) => projectsRepo.getProjectTenant(...args),
      listProjectsForTenant: () => projectsRepo.listProjectsForTenant(scopedSession.tenantId),
      // Runs
      run: (...args: Parameters<RunsRepository['run']>) => runsRepo.run(...args),
      runDetail: (...args: Parameters<RunsRepository['runDetail']>) => runsRepo.runDetail(...args),
      runShellSummary: (...args: Parameters<RunsRepository['runShellSummary']>) => runsRepo.runShellSummary(...args),
      createRun: (...args: Parameters<RunsRepository['createRun']>) => runsRepo.createRun(...args),
      updateRun: (...args: Parameters<RunsRepository['updateRun']>) => runsRepo.updateRun(...args),
      deleteRun: (...args: Parameters<RunsRepository['deleteRun']>) => {
        cancelOobDrainForRun(args[0])
        return runsRepo.deleteRun(...args)
      },
      command: (...args: Parameters<RunsRepository['command']>) => runsRepo.command(...args),
      listRunsForTenant: () => runsRepo.listRunsForTenant(scopedSession.tenantId),
      getRunTenant: (...args: Parameters<RunsRepository['getRunTenant']>) => runsRepo.getRunTenant(...args),
      assertRunTenantAccess: (runId: string, actor?: string) => runsRepo.assertRunTenantAccess(runId, scopedSession.tenantId, actor),
      appendTenantAuditLog: (input: Omit<Parameters<RunsRepository['appendTenantAuditLog']>[0], 'tenantId'> & { tenantId?: string }) =>
        runsRepo.appendTenantAuditLog({ ...input, tenantId: input.tenantId ?? scopedSession.tenantId }),
      listTenantAuditLog: (options?: Parameters<RunsRepository['listTenantAuditLog']>[1]) =>
        runsRepo.listTenantAuditLog(scopedSession.tenantId, options),
      verifyTenantAuditLogChain: () => runsRepo.verifyTenantAuditLogChain(scopedSession.tenantId),
      workerList: (...args: Parameters<RunsRepository['workerList']>) => runsRepo.workerList(...args),
      worker: (...args: Parameters<RunsRepository['worker']>) => runsRepo.worker(...args),
      makeWorker: (...args: Parameters<RunsRepository['makeWorker']>) => runsRepo.makeWorker(...args),
      updateWorker: (...args: Parameters<RunsRepository['updateWorker']>) => runsRepo.updateWorker(...args),
      listChainSteps: (...args: Parameters<RunsRepository['listChainSteps']>) => runsRepo.listChainSteps(...args),
      addChainStep: (...args: Parameters<RunsRepository['addChainStep']>) => runsRepo.addChainStep(...args),
      updateChainStep: (...args: Parameters<RunsRepository['updateChainStep']>) => runsRepo.updateChainStep(...args),
      suggestCandidateHost: (...args: Parameters<RunsRepository['suggestCandidateHost']>) => runsRepo.suggestCandidateHost(...args),
      admitDynamicOrigin: (...args: Parameters<RunsRepository['admitDynamicOrigin']>) => runsRepo.admitDynamicOrigin(...args),
      boardMember: (...args: Parameters<RunsRepository['boardMember']>) => runsRepo.boardMember(...args),
      listBoardMembers: (...args: Parameters<RunsRepository['listBoardMembers']>) => runsRepo.listBoardMembers(...args),
      upsertBoardMember: (...args: Parameters<RunsRepository['upsertBoardMember']>) => runsRepo.upsertBoardMember(...args),
      postBoardMessage: (...args: Parameters<RunsRepository['postBoardMessage']>) => runsRepo.postBoardMessage(...args),
      listBoardMessages: (...args: Parameters<RunsRepository['listBoardMessages']>) => runsRepo.listBoardMessages(...args),
      getApprovalRequest: (...args: Parameters<RunsRepository['getApprovalRequest']>) => runsRepo.getApprovalRequest(...args),
      listApprovalRequests: (...args: Parameters<RunsRepository['listApprovalRequests']>) => runsRepo.listApprovalRequests(...args),
      createApprovalRequest: (...args: Parameters<RunsRepository['createApprovalRequest']>) => runsRepo.createApprovalRequest(...args),
      decideApproval: (...args: Parameters<RunsRepository['decideApproval']>) => runsRepo.decideApproval(...args),
      grantApprovalLease: (...args: Parameters<RunsRepository['grantApprovalLease']>) => runsRepo.grantApprovalLease(...args),
      listApprovalLeases: (...args: Parameters<RunsRepository['listApprovalLeases']>) => runsRepo.listApprovalLeases(...args),
      leaseAuthorizes: (...args: Parameters<RunsRepository['leaseAuthorizes']>) => runsRepo.leaseAuthorizes(...args),
      writeReport: (...args: Parameters<RunsRepository['writeReport']>) => runsRepo.writeReport(...args),
      eventsAfter: (...args: Parameters<RunsRepository['eventsAfter']>) => runsRepo.eventsAfter(...args),
      isRunActive: (...args: Parameters<RunsRepository['isRunActive']>) => runsRepo.isRunActive(...args),
      hasExplicitEnvironmentMode: (...args: Parameters<RunsRepository['hasExplicitEnvironmentMode']>) => runsRepo.hasExplicitEnvironmentMode(...args),
      // Findings & Exchanges
      artifact: (...args: Parameters<FindingsRepository['artifact']>) => findingsRepo.artifact(...args),
      addArtifact: (...args: Parameters<FindingsRepository['addArtifact']>) => findingsRepo.addArtifact(...args),
      recordExchange: (...args: Parameters<FindingsRepository['recordExchange']>) => findingsRepo.recordExchange(...args),
      getExchange: (...args: Parameters<FindingsRepository['getExchange']>) => findingsRepo.getExchange(...args),
      searchExchanges: (...args: Parameters<FindingsRepository['searchExchanges']>) => findingsRepo.searchExchanges(...args),
      pruneExchanges: (...args: Parameters<FindingsRepository['pruneExchanges']>) => findingsRepo.pruneExchanges(...args),
      prune: (...args: Parameters<FindingsRepository['prune']>) => findingsRepo.prune(...args),
      addFact: (...args: Parameters<FindingsRepository['addFact']>) => findingsRepo.addFact(...args),
      listFacts: (...args: Parameters<FindingsRepository['listFacts']>) => findingsRepo.listFacts(...args),
      createReplaySpec: (...args: Parameters<FindingsRepository['createReplaySpec']>) => findingsRepo.createReplaySpec(...args),
      getReplaySpec: (...args: Parameters<FindingsRepository['getReplaySpec']>) => findingsRepo.getReplaySpec(...args),
      listReplaySpecs: (...args: Parameters<FindingsRepository['listReplaySpecs']>) => findingsRepo.listReplaySpecs(...args),
      upsertChainFinding: (...args: Parameters<FindingsRepository['upsertChainFinding']>) => findingsRepo.upsertChainFinding(...args),
      upsertFindingRecord: (...args: Parameters<FindingsRepository['upsertFindingRecord']>) => findingsRepo.upsertFindingRecord(...args),
      updateProposedFinding: (...args: Parameters<FindingsRepository['updateProposedFinding']>) => findingsRepo.updateProposedFinding(...args),
      triageFinding: (...args: Parameters<FindingsRepository['triageFinding']>) => findingsRepo.triageFinding(...args),
      queryFindings: (...args: Parameters<FindingsRepository['queryFindings']>) => findingsRepo.queryFindings(...args),
      confirmedFindingCount: (...args: Parameters<FindingsRepository['confirmedFindingCount']>) => findingsRepo.confirmedFindingCount(...args),
      enforceConfirmationEvidence: (...args: Parameters<FindingsRepository['enforceConfirmationEvidence']>) => findingsRepo.enforceConfirmationEvidence(...args),
      upsertCoverageEntry: (...args: Parameters<FindingsRepository['upsertCoverageEntry']>) => findingsRepo.upsertCoverageEntry(...args),
      listCoverageEntries: (...args: Parameters<FindingsRepository['listCoverageEntries']>) => findingsRepo.listCoverageEntries(...args),
      upsertEndpoint: (...args: Parameters<FindingsRepository['upsertEndpoint']>) => findingsRepo.upsertEndpoint(...args),
      listEndpoints: (...args: Parameters<FindingsRepository['listEndpoints']>) => findingsRepo.listEndpoints(...args),
      updateEndpointCoverage: (...args: Parameters<FindingsRepository['updateEndpointCoverage']>) => findingsRepo.updateEndpointCoverage(...args),
      listPatchProposals: (...args: Parameters<FindingsRepository['listPatchProposals']>) => findingsRepo.listPatchProposals(...args),
      getPatchProposal: (...args: Parameters<FindingsRepository['getPatchProposal']>) => findingsRepo.getPatchProposal(...args),
      updatePatchProposalReview: (...args: Parameters<FindingsRepository['updatePatchProposalReview']>) => findingsRepo.updatePatchProposalReview(...args),
    }
  }

  /** Deterministically purge expired exchanges, artifacts, and temp files according to `policy`. */
  purgeArtifactsByTtl(policy: ArtifactTtlPolicy): ArtifactTtlPurgeResult {
    return purgeExpiredArtifacts(this, policy)
  }
}

export type TenantScopedStore = ReturnType<Store['forTenant']>
export type StoreRunDetail = ReturnType<Store['runDetail']>

const STORE_SINGLETON_SYMBOL = Symbol.for('kovo.storeSingleton')

function getStoreRegistry(): Map<string, Store> {
  const g = globalThis as Record<symbol, Map<string, Store> | undefined>
  let registry = g[STORE_SINGLETON_SYMBOL]
  if (!registry) {
    registry = new Map<string, Store>()
    g[STORE_SINGLETON_SYMBOL] = registry
  }
  return registry
}

export function store() {
  const dir = resolve(dataDirectory())
  const registry = getStoreRegistry()
  let existing = registry.get(dir)
  if (!existing) {
    existing = new Store(dir)
    registry.set(dir, existing)
  }
  return existing
}
