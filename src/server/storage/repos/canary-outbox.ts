/**
 * C8-S5 — durable `canary_outbox` for inbound OOB callbacks and second-order canary sightings.
 *
 * Inbound sightings used to be promoted inline (`canaries` row update, OOB relay ingest, second-order
 * surface fact) behind `catch { return [] / 0 }`, so a SQLITE_BUSY or a crash between "observed" and
 * "promoted" silently lost real evidence. The outbox makes the lifecycle explicit and crash-safe:
 *
 *     observed ──promote ok──▶ promoted
 *        │
 *        └─promote fault (attempts < max)──▶ observed (retried by `drain()` / broker restart recovery)
 *        └─promote fault (attempts >= max)─▶ dead_letter (kept for operator diagnostics, never deleted
 *                                            by retention)
 *
 * Every write runs through `attempt()` with a bounded SQLITE_BUSY retry and returns a `StageResult`;
 * nothing is swallowed. `observe()` is idempotent on `dedupe_key`, so a replayed sighting never
 * double-promotes. Schema DDL is lazy (first write), mirroring `nonces.ts`.
 *
 * The repository structurally implements `CanaryOutboxPort` (`boundary/transport/canary-broker.ts`);
 * the broker receives it by injection so the boundary layer never value-imports storage.
 */
import { randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { attempt, stageFault, stageOk } from '../../core/result/stage-result.ts'
import type { AttemptRetryPolicy, StageFailure, StageResult } from '../../core/result/stage-result.ts'

export type CanaryOutboxKind = 'oob_callback' | 'second_order_scan'
export type CanaryOutboxStatus = 'observed' | 'promoted' | 'dead_letter'

export interface CanaryOutboxEntry {
  id: string
  kind: CanaryOutboxKind
  runId: string | null
  dedupeKey: string
  payload: Record<string, unknown>
  status: CanaryOutboxStatus
  attempts: number
  lastErrorCode: string | null
  createdAt: number
  updatedAt: number
  promotedAt: number | null
}

export interface CanaryOutboxObserveInput {
  kind: CanaryOutboxKind
  runId?: string | null
  dedupeKey: string
  payload: Record<string, unknown>
}

export interface CanaryOutboxDrainReport {
  scanned: number
  promoted: number
  failed: number
  deadLettered: number
}

export interface CanaryOutboxOptions {
  now?: () => number
  /** Promotion attempts before an entry is dead-lettered. Default 5. */
  maxPromotionAttempts?: number
  /** Bounded SQLITE_BUSY retry for every outbox statement. Default 6 attempts, 5ms linear backoff. */
  busyRetry?: AttemptRetryPolicy
}

/** Hard cap on serialized payload size (bytes of JSON) so a hostile callback cannot bloat SQLite. */
const MAX_PAYLOAD_JSON_CHARS = 32_768
const MAX_DEDUPE_KEY_CHARS = 512
const DEFAULT_DRAIN_LIMIT = 500

/** Initialize the `canary_outbox` table (idempotent). */
function initCanaryOutboxSchema(client: DatabaseSync): void {
  client.exec(`
    CREATE TABLE IF NOT EXISTS canary_outbox (
      id TEXT PRIMARY KEY NOT NULL,
      kind TEXT NOT NULL,
      run_id TEXT,
      dedupe_key TEXT NOT NULL UNIQUE,
      payload TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'observed',
      attempts INTEGER NOT NULL DEFAULT 0,
      last_error_code TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      promoted_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS canary_outbox_status_idx ON canary_outbox (status, created_at);
    CREATE INDEX IF NOT EXISTS canary_outbox_run_idx ON canary_outbox (run_id);
  `)
}

interface CanaryOutboxRow {
  id: string
  kind: string
  run_id: string | null
  dedupe_key: string
  payload: string
  status: string
  attempts: number
  last_error_code: string | null
  created_at: number
  updated_at: number
  promoted_at: number | null
}

function rowToEntry(row: CanaryOutboxRow): CanaryOutboxEntry {
  let payload: Record<string, unknown> = {}
  const parsed = JSON.parse(row.payload) as unknown
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) payload = parsed as Record<string, unknown>
  return {
    id: row.id,
    kind: row.kind === 'second_order_scan' ? 'second_order_scan' : 'oob_callback',
    runId: row.run_id,
    dedupeKey: row.dedupe_key,
    payload,
    status: row.status === 'promoted' ? 'promoted' : row.status === 'dead_letter' ? 'dead_letter' : 'observed',
    attempts: Number(row.attempts ?? 0),
    lastErrorCode: row.last_error_code,
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
    promotedAt: row.promoted_at === null ? null : Number(row.promoted_at),
  }
}

/** SQLite-backed durable canary outbox (structurally implements the broker's `CanaryOutboxPort`). */
export class SqliteCanaryOutbox {
  readonly client: DatabaseSync
  private readonly now: () => number
  private readonly maxPromotionAttempts: number
  private readonly busyRetry: AttemptRetryPolicy
  private schemaReady = false

  constructor(client: DatabaseSync, options: CanaryOutboxOptions = {}) {
    this.client = client
    this.now = options.now ?? (() => Date.now())
    this.maxPromotionAttempts = Math.max(1, Math.trunc(options.maxPromotionAttempts ?? 5))
    this.busyRetry = { maxAttempts: 6, backoffMs: 5, ...options.busyRetry }
  }

  /**
   * Run one outbox statement with bounded SQLITE_BUSY retry. Writes create the table lazily; read-only
   * / retention callers pass `ifMissing` so a DB that never saw a sighting is never mutated.
   */
  private run<T>(stage: string, fn: () => T, ifMissing?: () => T): StageResult<T> {
    return attempt(stage, () => {
      if (!this.schemaReady) {
        if (ifMissing) {
          const exists = this.client.prepare("SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = 'canary_outbox'").get()
          if (!exists) return ifMissing()
          this.schemaReady = true
        } else {
          initCanaryOutboxSchema(this.client)
          this.schemaReady = true
        }
      }
      return fn()
    }, this.busyRetry)
  }

  private byId(id: string): CanaryOutboxEntry | null {
    const row = this.client.prepare('SELECT * FROM canary_outbox WHERE id = ?').get(id) as CanaryOutboxRow | undefined
    return row ? rowToEntry(row) : null
  }

  /**
   * Durably record a sighting as `observed` BEFORE any promotion side effect. Idempotent on
   * `dedupeKey`: a repeat returns the existing entry (whatever its status) without a second row.
   */
  observe(input: CanaryOutboxObserveInput): StageResult<CanaryOutboxEntry> {
    const dedupeKey = input.dedupeKey.slice(0, MAX_DEDUPE_KEY_CHARS)
    const payloadJson = JSON.stringify(input.payload ?? {})
    if (payloadJson.length > MAX_PAYLOAD_JSON_CHARS) {
      return stageFault('canary_outbox.observe', {
        stage: 'canary_outbox.observe',
        code: 'payload_too_large',
        errorName: 'RangeError',
        message: `Outbox payload exceeds ${MAX_PAYLOAD_JSON_CHARS} chars.`,
        transient: false,
        attempts: 1,
      })
    }
    return this.run('canary_outbox.observe', () => {
      const now = this.now()
      this.client.prepare(
        `INSERT INTO canary_outbox (id, kind, run_id, dedupe_key, payload, status, attempts, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'observed', 0, ?, ?)
         ON CONFLICT (dedupe_key) DO NOTHING`,
      ).run(randomUUID(), input.kind, input.runId ?? null, dedupeKey, payloadJson, now, now)
      const row = this.client.prepare('SELECT * FROM canary_outbox WHERE dedupe_key = ?').get(dedupeKey) as CanaryOutboxRow | undefined
      if (!row) throw new Error('canary_outbox row vanished after insert')
      return rowToEntry(row)
    })
  }

  markPromoted(id: string): StageResult<CanaryOutboxEntry | null> {
    return this.run('canary_outbox.mark_promoted', () => {
      const now = this.now()
      this.client.prepare(
        `UPDATE canary_outbox SET status = 'promoted', promoted_at = ?, updated_at = ?, attempts = attempts + 1, last_error_code = NULL
         WHERE id = ? AND status = 'observed'`,
      ).run(now, now, id)
      return this.byId(id)
    })
  }

  /** Record a failed promotion attempt; dead-letters the entry once `maxPromotionAttempts` is reached. */
  recordFailure(id: string, failure: StageFailure): StageResult<CanaryOutboxEntry | null> {
    return this.run('canary_outbox.record_failure', () => {
      const now = this.now()
      this.client.prepare(
        `UPDATE canary_outbox
         SET attempts = attempts + 1,
             last_error_code = ?,
             updated_at = ?,
             status = CASE WHEN attempts + 1 >= ? THEN 'dead_letter' ELSE 'observed' END
         WHERE id = ? AND status = 'observed'`,
      ).run(String(failure.code).slice(0, 64), now, this.maxPromotionAttempts, id)
      return this.byId(id)
    })
  }

  listObserved(options: { runId?: string; limit?: number } = {}): StageResult<CanaryOutboxEntry[]> {
    const limit = Math.max(1, Math.min(10_000, Math.trunc(options.limit ?? DEFAULT_DRAIN_LIMIT)))
    return this.run('canary_outbox.list_observed', () => {
      const rows = options.runId
        ? this.client.prepare(
            "SELECT * FROM canary_outbox WHERE status = 'observed' AND run_id = ? ORDER BY created_at ASC LIMIT ?",
          ).all(options.runId, limit)
        : this.client.prepare(
            "SELECT * FROM canary_outbox WHERE status = 'observed' ORDER BY created_at ASC LIMIT ?",
          ).all(limit)
      return (rows as unknown as CanaryOutboxRow[]).map(rowToEntry)
    }, () => [])
  }

  counts(): StageResult<Record<CanaryOutboxStatus, number>> {
    return this.run('canary_outbox.counts', () => {
      const out: Record<CanaryOutboxStatus, number> = { observed: 0, promoted: 0, dead_letter: 0 }
      for (const row of this.client.prepare(
        'SELECT status, COUNT(*) AS n FROM canary_outbox GROUP BY status',
      ).all() as Array<{ status: string; n: number }>) {
        if (row.status === 'observed' || row.status === 'promoted' || row.status === 'dead_letter') out[row.status] = Number(row.n)
      }
      return out
    }, () => ({ observed: 0, promoted: 0, dead_letter: 0 }))
  }

  /**
   * Retention: delete `promoted` entries whose promotion is older than `olderThanMs`. `observed` and
   * `dead_letter` entries are never deleted here (they are undelivered evidence / diagnostics).
   */
  prunePromoted(olderThanMs: number, now = this.now()): StageResult<number> {
    if (!(olderThanMs > 0)) return stageOk('canary_outbox.prune', 0)
    return this.run('canary_outbox.prune', () => Number(this.client.prepare(
      "DELETE FROM canary_outbox WHERE status = 'promoted' AND promoted_at IS NOT NULL AND promoted_at < ?",
    ).run(now - olderThanMs).changes ?? 0), () => 0)
  }

  /**
   * Promote every `observed` entry through `promote`. A `fault` from `promote` keeps the entry (or
   * dead-letters it at the attempt cap); the drain itself only faults if the outbox cannot be read.
   */
  drain(
    promote: (entry: CanaryOutboxEntry) => StageResult<unknown>,
    options: { runId?: string; limit?: number } = {},
  ): StageResult<CanaryOutboxDrainReport> {
    const listed = this.listObserved(options)
    if (listed.status === 'fault') return listed
    const report: CanaryOutboxDrainReport = { scanned: listed.value.length, promoted: 0, failed: 0, deadLettered: 0 }
    for (const entry of listed.value) {
      const outcome = promote(entry)
      if (outcome.status !== 'fault') {
        const marked = this.markPromoted(entry.id)
        if (marked.status === 'fault') report.failed += 1
        else report.promoted += 1
        continue
      }
      report.failed += 1
      const recorded = this.recordFailure(entry.id, outcome.failure)
      if (recorded.status !== 'fault' && recorded.value?.status === 'dead_letter') report.deadLettered += 1
    }
    return stageOk('canary_outbox.drain', report)
  }
}
