import type { DatabaseSync } from 'node:sqlite'
import { getTableConfig, type SQLiteTable } from 'drizzle-orm/sqlite-core'
import { validateCitingColumnsAgainstTables } from '../evidence-citations.ts'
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

export function installPromotedFindingSyncTriggers(
  ctx: MigrationContext,
  jsonSupported = hasSqliteJsonSupport(ctx.client),
): void {
  if (!ctx.tableExists('findings')) return
  if (!jsonSupported) return
  const statusExpr = `CASE
    WHEN json_extract(NEW.finding, '$.status') IN ('pending', 'confirmed', 'static_verified', 'dismissed', 'inconclusive')
      THEN json_extract(NEW.finding, '$.status')
    ELSE 'pending'
  END`
  const severityExpr = `CASE
    WHEN json_extract(NEW.finding, '$.severity') IN ('critical', 'high', 'medium', 'low', 'informational')
      THEN json_extract(NEW.finding, '$.severity')
    ELSE 'medium'
  END`
  const cweExpr = `NULLIF(trim(coalesce(json_extract(NEW.finding, '$.cwe'), '')), '')`
  const originExpr = `trim(coalesce(json_extract(NEW.finding, '$.origin'), ''))`
  const triageExpr = `CASE
    WHEN json_extract(NEW.finding, '$.operatorTriage.status') IN ('open', 'confirmed_by_operator', 'accepted_risk', 'false_positive', 'fixed')
      THEN json_extract(NEW.finding, '$.operatorTriage.status')
    ELSE 'open'
  END`
  const buildTrigger = (name: string, event: 'INSERT' | 'UPDATE OF finding') => `
    DROP TRIGGER IF EXISTS ${name};
    CREATE TRIGGER ${name}
    AFTER ${event} ON findings
    WHEN NEW.status IS NULL OR NEW.status <> (${statusExpr})
      OR NEW.severity IS NULL OR NEW.severity <> (${severityExpr})
      OR coalesce(NEW.cwe, '') <> coalesce((${cweExpr}), '')
      OR NEW.origin IS NULL OR NEW.origin <> (${originExpr})
      OR NEW.triage_status IS NULL OR NEW.triage_status <> (${triageExpr})
    BEGIN
      UPDATE findings
      SET status = (${statusExpr}),
          severity = (${severityExpr}),
          cwe = (${cweExpr}),
          origin = (${originExpr}),
          triage_status = (${triageExpr})
      WHERE id = NEW.id;
    END;
  `
  ctx.client.exec(buildTrigger('findings_sync_promoted_insert', 'INSERT'))
  ctx.client.exec(buildTrigger('findings_sync_promoted_update', 'UPDATE OF finding'))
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

  for (const violation of validateCitingColumnsAgainstTables(schemaTables)) {
    drift.push(violation)
  }

  if (drift.length > 0) {
    throw new Error(
      `Schema verification failed (fail-closed on ${drift.length} drift issue${drift.length === 1 ? '' : 's'}): ${drift.join('; ')}`,
    )
  }
}
