import type { DatabaseSync } from 'node:sqlite'
import { getTableConfig, type SQLiteTable } from 'drizzle-orm/sqlite-core'
import {
  FindingCodec,
  PROMOTED_FINDING_COLUMNS,
  promotedFindingColumnSql,
  promotedFindingDriftSql,
} from '../core/dedup/finding-codec.ts'
import { validateCitingColumnsAgainstTables } from '../evidence-citations.ts'
import { FUNNEL_LEDGER_TABLE_COLUMNS } from './repos/run-funnel-ledger.ts'
import * as tables from './schema.ts'
import type { MigrationContext } from './store-session.ts'

// Store schema helpers moved verbatim from `src/server/store.ts` (facade re-wires them).

/**
 * Runtime columns added lazily by `RunsRepository` (`ensureDeclinedOriginsColumn`, `ensureRunLabelColumn`).
 * Allowed by `Store.verifySchema()` on reopened DBs so existing user data dirs remain valid without
 * relaxing drift detection on any unexpected column.
 */
const ALLOWED_LAZY_RUNTIME_COLUMNS: Readonly<Record<string, ReadonlySet<string>>> = {
  runs: new Set(['declined_origins', 'label']),
  approval_requests: new Set([
    'original_judge_decision',
    'original_risk_level',
    'host_floor',
    'fail_safe_reason',
  ]),
}

/**
 * Probe SQLite JSON1 (`json_extract` + `json_type`) capability once cleanly instead of catching
 * and swallowing trigger `syntax error` failures at install time.
 */
export function hasSqliteJsonSupport(client: DatabaseSync): boolean {
  try {
    const row = client
      .prepare(
        `SELECT json_extract('{"ok":true}', '$.ok') AS ok, json_type('{"ok":true}', '$.ok') AS kind`,
      )
      .get() as { ok?: unknown; kind?: unknown } | undefined
    return Number(row?.ok) === 1 && row?.kind === 'true'
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error)
    if (/no such function:\s*json_(?:extract|type)/i.test(msg)) return false
    throw error
  }
}

const PROMOTED_SYNC_TRIGGERS = [
  'findings_sync_promoted_insert',
  'findings_sync_promoted_update',
] as const

export function installPromotedFindingSyncTriggers(
  ctx: MigrationContext,
  jsonSupported = hasSqliteJsonSupport(ctx.client),
): void {
  if (!ctx.tableExists('findings')) return
  if (!jsonSupported) return
  // BH1-01: every CASE list derives from the domain enums (incl. `needs_review`) via FindingCodec.
  const sql = promotedFindingColumnSql('NEW.finding')
  const sets = PROMOTED_FINDING_COLUMNS.map(c => `${c} = (${sql[c]})`).join(',\n          ')
  const buildTrigger = (name: string, event: 'INSERT' | 'UPDATE OF finding') => `
    DROP TRIGGER IF EXISTS ${name};
    CREATE TRIGGER ${name}
    AFTER ${event} ON findings
    WHEN ${promotedFindingDriftSql('NEW.', 'NEW.finding')}
    BEGIN
      UPDATE findings
      SET ${sets}
      WHERE id = NEW.id;
    END;
  `
  ctx.client.exec(buildTrigger(PROMOTED_SYNC_TRIGGERS[0], 'INSERT'))
  ctx.client.exec(buildTrigger(PROMOTED_SYNC_TRIGGERS[1], 'UPDATE OF finding'))
}

/**
 * BH1-01 startup self-heal: data dirs whose promoted-column sync triggers predate a domain enum
 * member (e.g. the pre-fix trigger rewrote `needs_review -> pending`) get the triggers reinstalled
 * and the promoted columns re-backfilled from `finding` JSON. No-op once the triggers are current.
 */
export function repairStalePromotedFindingSync(
  ctx: MigrationContext,
  jsonSupported: boolean,
): boolean {
  if (!ctx.tableExists('findings') || !jsonSupported) return false
  const rows = ctx.client
    .prepare(`SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND name IN (?, ?)`)
    .all(...PROMOTED_SYNC_TRIGGERS) as Array<{ name: string; sql: string | null }>
  if (rows.length === 0) return false // pre-v10 DB: the ordered migration installs them.
  const expected = promotedFindingColumnSql('NEW.finding')
  const current =
    rows.length === PROMOTED_SYNC_TRIGGERS.length &&
    rows.every(r => PROMOTED_FINDING_COLUMNS.every(c => (r.sql ?? '').includes(expected[c])))
  if (current) return false
  FindingCodec.backfillPromotedColumns(ctx.client)
  installPromotedFindingSyncTriggers(ctx, jsonSupported)
  return true
}

function getDrizzleSchemaTables(): Array<ReturnType<typeof getTableConfig>> {
  const results: Array<ReturnType<typeof getTableConfig>> = []
  for (const value of Object.values(tables)) {
    if (!value || typeof value !== 'object') continue
    try {
      const config = getTableConfig(value as SQLiteTable)
      if (
        config &&
        typeof config.name === 'string' &&
        Array.isArray(config.columns) &&
        config.columns.length > 0
      ) {
        results.push(config)
      }
    } catch {
      // Non-table exports (constants, types)
    }
  }
  return results
}

/**
 * Fail-closed schema verification comparing live SQLite `PRAGMA table_info(...)` against every
 * Drizzle table in `src/server/schema.ts` plus the shared `CITING_COLUMNS` registry.
 */
export function verifyStoreSchema(client: DatabaseSync): void {
  const schemaTables = getDrizzleSchemaTables()
  const drift: string[] = []

  for (const config of schemaTables) {
    const rows = client.prepare(`PRAGMA table_info(${config.name})`).all() as Array<{
      name: string
      notnull: number
      pk: number
    }>
    if (rows.length === 0) {
      drift.push(`missing table "${config.name}"`)
      continue
    }
    const sqliteByName = new Map(rows.map(r => [r.name, r]))
    const drizzleByName = new Map(config.columns.map(c => [c.name, c]))
    const allowedLazy = ALLOWED_LAZY_RUNTIME_COLUMNS[config.name]

    for (const [colName, drCol] of drizzleByName) {
      const sqCol = sqliteByName.get(colName)
      if (!sqCol) {
        drift.push(`missing column "${config.name}.${colName}"`)
        continue
      }
      const expectedNotNull = Boolean(drCol.notNull || drCol.primary)
      const actualNotNull = Boolean(sqCol.notnull || sqCol.pk)
      if (expectedNotNull !== actualNotNull) {
        drift.push(
          `NOT NULL mismatch on "${config.name}.${colName}" (expected ${expectedNotNull ? 'NOT NULL' : 'NULL'}, got ${actualNotNull ? 'NOT NULL' : 'NULL'})`,
        )
      }
    }

    for (const colName of sqliteByName.keys()) {
      if (!drizzleByName.has(colName) && !allowedLazy?.has(colName)) {
        drift.push(`unexpected column "${config.name}.${colName}"`)
      }
    }
  }

  // Additive lazy funnel-ledger tables (`static_surface_rows`, `swarm_unit_ledger`): exact columns once created.
  for (const [table, columns] of Object.entries(FUNNEL_LEDGER_TABLE_COLUMNS)) {
    const live = (
      client.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>
    ).map(r => r.name)
    if (live.length === 0) continue // created on the run's first funnel write
    for (const c of columns) if (!live.includes(c)) drift.push(`missing column "${table}.${c}"`)
    for (const c of live) if (!columns.includes(c)) drift.push(`unexpected column "${table}.${c}"`)
  }

  for (const violation of validateCitingColumnsAgainstTables(schemaTables)) {
    drift.push(violation)
  }

  if (drift.length > 0) {
    throw new Error(
      `Schema verification failed (fail-closed on ${drift.length} drift issue${drift.length === 1 ? '' : 's'}): ${drift.join('; ')}`,
    )
  }
}
