/**
 * Store-open steps extracted from the `store.ts` facade: idempotent startup repair of known
 * historical schema drift, and FTS5 exchange-index initialization for the configured `FtsMode`.
 * The confirmation-evidence trigger DDL itself stays in `store.ts` (passed in as a callback).
 */
import type { DatabaseSync } from 'node:sqlite'
import { FindingCodec } from '../core/dedup/finding-codec.ts'
import {
  installPromotedFindingSyncTriggers,
  repairStalePromotedFindingSync,
} from './store-facade-schema.ts'
import { sqliteMigrationContext, type FtsMode, type MigrationContext } from './store-session.ts'

/** C3-P1 KIS: diagnostic-only, secret-free kernel-input snapshots (read offline by `scripts/kovo-why.ts`). */
const KERNEL_INPUT_SNAPSHOTS_DDL = `CREATE TABLE IF NOT EXISTS kernel_input_snapshots (id TEXT PRIMARY KEY NOT NULL,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, op_id TEXT,
  outcome TEXT NOT NULL, reason_code TEXT, snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS kernel_input_snapshots_run ON kernel_input_snapshots (run_id, attempt_index);`

/**
 * Idempotent startup repair for existing user data directories that may have been stamped at
 * v10/v11 prior to R2-12 (missing historical v10 promoted columns / ops created_at / v11 lease
 * columns, or pre-R2-12 confirmation triggers). Deliberately scoped to known historical columns
 * so unexpected / injected schema drift still fails closed in `Store.verifySchema()`.
 */
export function repairKnownSchemaDrift(
  client: DatabaseSync,
  jsonSupported: boolean,
  installConfirmationGuards: (ctx: MigrationContext, jsonSupported: boolean) => void,
): void {
  const ctx = sqliteMigrationContext(client)
  if (ctx.tableExists('operations')) {
    const addedCreatedAt = ctx.ensureColumn(
      'operations',
      'created_at',
      'INTEGER NOT NULL DEFAULT 0',
    )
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
    } else repairStalePromotedFindingSync(ctx, jsonSupported)
  }
  if (ctx.tableExists('approval_leases')) {
    ctx.ensureColumn(
      'approval_leases',
      'lease_scope',
      "TEXT NOT NULL DEFAULT 'route' CHECK (lease_scope IN ('route', 'prefix', 'host_nondestructive'))",
    )
    ctx.ensureColumn('approval_leases', 'max_uses', 'INTEGER')
    ctx.ensureColumn('approval_leases', 'cross_persona', 'INTEGER NOT NULL DEFAULT 0')
  }
  if (ctx.tableExists('personas')) {
    ctx.ensureColumn('personas', 'tenant_ref', 'TEXT')
    ctx.ensureColumn('personas', 'privilege', 'TEXT')
  }
  if (ctx.tableExists('runs'))
    ctx.ensureColumn('runs', 'allow_web_search', 'INTEGER NOT NULL DEFAULT 1')
  if (ctx.tableExists('broker_exchanges')) {
    ctx.ensureColumn('broker_exchanges', 'req_body_artifact_id', 'TEXT')
    ctx.ensureColumn('broker_exchanges', 'credential_fingerprint', 'TEXT')
  } // C3-P1 S6/KIS + C10 principal fingerprint (additive)
  if (ctx.tableExists('runs')) client.exec(KERNEL_INPUT_SNAPSHOTS_DDL)
  // Always ensure confirmation triggers match the current strict R2-12 SQL definition.
  installConfirmationGuards(ctx, jsonSupported)
}

/** Durably record the storage/FTS configuration this DB was opened with. */
export function recordStoreSettings(
  client: DatabaseSync,
  ftsMode: FtsMode,
  ftsMaxBodyBytes: number,
): void {
  const upsert = client.prepare(
    'INSERT INTO store_settings (key, value, updated_at) VALUES (?, ?, ?) ' +
      'ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at',
  )
  const now = Date.now()
  upsert.run('fts_mode', ftsMode, now)
  upsert.run('fts_max_body_bytes', String(ftsMaxBodyBytes), now)
}

const FTS_COLUMNS = `exchange_id UNINDEXED,
  run_id UNINDEXED,
  origin,
  method,
  path_and_query,
  req_headers,
  resp_headers,
  body_preview`

function ensureFtsCascadeTrigger(client: DatabaseSync): void {
  client.exec(`
    CREATE TRIGGER IF NOT EXISTS runs_after_delete_fts
      AFTER DELETE ON runs
      BEGIN
        DELETE FROM broker_exchanges_fts WHERE run_id = OLD.id;
      END;
  `)
}

function createFtsTable(client: DatabaseSync): boolean {
  try {
    client.exec(
      `CREATE VIRTUAL TABLE IF NOT EXISTS broker_exchanges_fts USING fts5(${FTS_COLUMNS}, tokenize='trigram');`,
    )
    return true
  } catch {
    try {
      client.exec(
        `CREATE VIRTUAL TABLE IF NOT EXISTS broker_exchanges_fts USING fts5(${FTS_COLUMNS});`,
      )
      return true
    } catch {
      return false
    }
  }
}

/**
 * Initialize the exchange FTS5 index. Mode `off`: never create a new index nor write/query FTS
 * rows; a pre-existing table (from an earlier `preview`/`full` process) is preserved so
 * re-enabling search is lossless.
 */
export function initStoreFts(
  client: DatabaseSync,
  ftsMode: FtsMode,
): { ftsAvailable: boolean; ftsTableExists: boolean } {
  let ftsAvailable = false
  let ftsTableExists: boolean
  if (ftsMode === 'off') {
    const existing = client
      .prepare(
        "SELECT count(*) AS c FROM sqlite_master WHERE type = 'table' AND name = 'broker_exchanges_fts'",
      )
      .get() as { c?: number } | undefined
    ftsTableExists = Number(existing?.c ?? 0) > 0
  } else {
    ftsAvailable = createFtsTable(client)
    ftsTableExists = ftsAvailable
  }
  if (ftsTableExists) ensureFtsCascadeTrigger(client)
  return { ftsAvailable, ftsTableExists }
}
