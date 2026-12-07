/**
 * SQLite repository behind the engine `ScanContinuationLedger` (`engine/scan-continuation-ledger.ts`): one
 * `scan_continuation_outcomes` row per `(scope, operation_key, oracle)`. Every statement is literal SQL; writes run in
 * `BEGIN IMMEDIATE ... COMMIT` so concurrent continuation passes on a shared file never interleave a read-modify-write.
 */
import { DatabaseSync } from 'node:sqlite'

export interface ScanContinuationRowRecord {
  readonly operationKey: string
  readonly oracle: string
  readonly outcome: string
  readonly fingerprint: string
  readonly attempts: number
  readonly reasonCode: string | null
}

export interface ScanContinuationUpsert {
  readonly scope: string
  readonly operationKey: string
  readonly oracle: string
  readonly outcome: string
  readonly fingerprint: string
  readonly reasonCode: string | null
  readonly updatedAt: number
}

export class ScanContinuationRepo {
  private readonly db: DatabaseSync
  private closed = false

  /** `:memory:` keeps the rows for the process lifetime; a file path makes them durable (WAL). */
  constructor(path = ':memory:') {
    this.db = new DatabaseSync(path)
    if (path !== ':memory:') this.db.exec('PRAGMA journal_mode = WAL')
    this.db.exec(`CREATE TABLE IF NOT EXISTS scan_continuation_outcomes (
      scope TEXT NOT NULL, operation_key TEXT NOT NULL, oracle TEXT NOT NULL, outcome TEXT NOT NULL,
      fingerprint TEXT NOT NULL, attempts INTEGER NOT NULL, reason_code TEXT, updated_at INTEGER NOT NULL,
      PRIMARY KEY (scope, operation_key, oracle))`)
  }

  /** Run `fn` inside one `BEGIN IMMEDIATE` transaction (rolled back and rethrown on failure). */
  transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE')
    try {
      const out = fn()
      this.db.exec('COMMIT')
      return out
    } catch (err) {
      this.db.exec('ROLLBACK')
      throw err
    }
  }

  get(scope: string, operationKey: string, oracle: string): ScanContinuationRowRecord | undefined {
    const raw = this.db
      .prepare(`SELECT operation_key, oracle, outcome, fingerprint, attempts, reason_code
        FROM scan_continuation_outcomes WHERE scope = ? AND operation_key = ? AND oracle = ?`)
      .get(scope, operationKey, oracle) as Record<string, unknown> | undefined
    if (!raw) return undefined
    return {
      operationKey: String(raw.operation_key),
      oracle: String(raw.oracle),
      outcome: String(raw.outcome),
      fingerprint: String(raw.fingerprint),
      attempts: Number(raw.attempts),
      reasonCode: typeof raw.reason_code === 'string' ? raw.reason_code : null,
    }
  }

  count(scope: string): number {
    const raw = this.db
      .prepare(`SELECT COUNT(*) AS n FROM scan_continuation_outcomes WHERE scope = ?`)
      .get(scope) as { n?: number } | undefined
    return Number(raw?.n ?? 0)
  }

  /** Insert the pair, or bump its attempts and overwrite the outcome / fingerprint (precedence is the caller's). */
  upsert(row: ScanContinuationUpsert): void {
    this.db
      .prepare(`INSERT INTO scan_continuation_outcomes
        (scope, operation_key, oracle, outcome, fingerprint, attempts, reason_code, updated_at)
        VALUES (?, ?, ?, ?, ?, 1, ?, ?)
        ON CONFLICT (scope, operation_key, oracle) DO UPDATE SET outcome = excluded.outcome,
          fingerprint = excluded.fingerprint, attempts = attempts + 1,
          reason_code = COALESCE(excluded.reason_code, reason_code), updated_at = excluded.updated_at`)
      .run(
        row.scope,
        row.operationKey,
        row.oracle,
        row.outcome,
        row.fingerprint,
        row.reasonCode,
        row.updatedAt,
      )
  }

  /** Row counts per outcome for one scope. */
  outcomeCounts(scope: string): ReadonlyArray<{ readonly outcome: string; readonly n: number }> {
    const rows = this.db
      .prepare(
        `SELECT outcome, COUNT(*) AS n FROM scan_continuation_outcomes WHERE scope = ? GROUP BY outcome`,
      )
      .all(scope) as Array<{ outcome?: unknown; n?: unknown }>
    return rows.map(r => ({ outcome: String(r.outcome), n: Number(r.n ?? 0) }))
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    this.db.close()
  }
}
