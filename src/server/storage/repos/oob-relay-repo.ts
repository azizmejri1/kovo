/**
 * W1-B: SQLite repository for the OOB relay (`oob-relay.sqlite`, or `:memory:` without a directory).
 *
 * Owns the relay connection, its schema, and every SQL statement for token↔canary bindings,
 * durable `pending_oob` subscriptions, `oob_callbacks` ingest/claim/retention sweeps, the bounded
 * `oob_rejections` ring, quota counts, and status stats. Transactions go through the storage-layer
 * `DbContext` primitive. `OobRelay` (`../oob-relay.ts`) holds all domain logic and never touches SQL.
 * Methods return raw rows; row → domain mapping stays in the service.
 */
import { join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { DbContext } from '../db-context.ts'
import {
  SQLITE_DEFAULT_BUSY_TIMEOUT_MS,
  SQLITE_JOURNAL_SIZE_LIMIT_BYTES,
  openSqliteDatabase,
} from '../store-session.ts'

export interface OobSubscriptionRow {
  id: string
  run_id: string
  assignment_id: string
  canary_id: string
  token: string
  artifact: string
  protocol: string
  created_at: number
  immediate_ms: number
  window_ms: number
  expires_at: number
  status: string
  callback_id: string | null
  promoted_at: number | null
  allowlist: string | null
}

export interface OobCallbackRow {
  callback_id: string
  token: string
  protocol: string
  source_ip: string
  remote_ip: string
  method: string
  path: string
  query: string | null
  artifact: string | null
  run_id: string | null
  assignment_id: string | null
  canary_id: string | null
  received_at: number
  claimed_by: string | null
  detail: string | null
}

export interface OobBindingRow {
  token: string
  canary_id: string
  run_id: string
  assignment_id: string
  created_at: number
}

export interface OobRejectionRow {
  callback_id: string
  token: string | null
  reason: string
  detail: string | null
  created_at: number
}

/** Insert shape for a new `pending_oob` subscription (status is always `pending`). */
export interface OobNewSubscriptionRow {
  id: string
  runId: string
  assignmentId: string
  canaryId: string
  token: string
  artifact: string
  protocol: string
  createdAt: number
  immediateMs: number
  windowMs: number
  expiresAt: number
  allowlist: string | null
}

/** Outcome of the atomic subscription↔callback claim. */
export type OobClaimOutcome = 'claimed' | 'subscription_not_pending' | 'callback_already_claimed'

/** Retention policy for one callback prune sweep. */
export interface OobCallbackPrunePolicy {
  now: number
  protectedCallbackId: string | null
  claimedTtlMs: number
  maxClaimed: number
  unclaimedTtlMs: number
  maxUnclaimed: number
}

export interface OobStatusCounts {
  pending: number
  delivered: number
  promoted: number
  expired: number
  rejected: number
  bindings: number
  lastCallbackAt: number | null
}

type CountRow = { n: number | bigint } | undefined
type RunResult = { changes?: number | bigint }

const changes = (result: RunResult | undefined): number => Number(result?.changes ?? 0)
const countOf = (row: CountRow): number => Number(row?.n ?? 0)

/** Thrown inside `claimCallback`'s write to roll back a half-applied claim. */
class ClaimRaceRollback extends Error {}

export class OobRelayRepo {
  private readonly client: DatabaseSync
  private readonly ctx: DbContext

  constructor(directory: string | null) {
    const path = directory ? join(directory, 'oob-relay.sqlite') : ':memory:'
    this.client = openSqliteDatabase(path, {
      busyTimeoutMs: SQLITE_DEFAULT_BUSY_TIMEOUT_MS,
      journalSizeLimitBytes: SQLITE_JOURNAL_SIZE_LIMIT_BYTES,
      foreignKeys: true,
    })
    this.ctx = new DbContext(this.client)
    this.client.exec(`
      CREATE TABLE IF NOT EXISTS pending_oob (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        assignment_id TEXT NOT NULL,
        canary_id TEXT NOT NULL,
        token TEXT NOT NULL,
        artifact TEXT NOT NULL DEFAULT '',
        protocol TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        immediate_ms INTEGER NOT NULL,
        window_ms INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        status TEXT NOT NULL,
        callback_id TEXT,
        promoted_at INTEGER,
        allowlist TEXT
      );
      CREATE INDEX IF NOT EXISTS pending_oob_run ON pending_oob(run_id, status);
      CREATE INDEX IF NOT EXISTS pending_oob_token ON pending_oob(token, status);
      CREATE UNIQUE INDEX IF NOT EXISTS pending_oob_binding
        ON pending_oob(run_id, canary_id, artifact);
      CREATE TABLE IF NOT EXISTS oob_callbacks (
        callback_id TEXT PRIMARY KEY,
        token TEXT NOT NULL,
        protocol TEXT NOT NULL,
        source_ip TEXT NOT NULL DEFAULT '',
        remote_ip TEXT NOT NULL DEFAULT '',
        method TEXT NOT NULL DEFAULT 'GET',
        path TEXT NOT NULL DEFAULT '',
        query TEXT,
        artifact TEXT,
        run_id TEXT,
        assignment_id TEXT,
        canary_id TEXT,
        received_at INTEGER NOT NULL,
        claimed_by TEXT,
        detail TEXT
      );
      CREATE INDEX IF NOT EXISTS oob_callbacks_token ON oob_callbacks(token);
      CREATE INDEX IF NOT EXISTS oob_callbacks_run ON oob_callbacks(run_id);
      CREATE INDEX IF NOT EXISTS oob_callbacks_claim ON oob_callbacks(token, claimed_by);
      CREATE INDEX IF NOT EXISTS oob_callbacks_claim_received ON oob_callbacks(claimed_by, received_at);
      CREATE TABLE IF NOT EXISTS oob_bindings (
        token TEXT PRIMARY KEY,
        canary_id TEXT NOT NULL,
        run_id TEXT NOT NULL,
        assignment_id TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oob_rejections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        callback_id TEXT NOT NULL,
        token TEXT,
        reason TEXT NOT NULL,
        detail TEXT,
        created_at INTEGER NOT NULL
      );
    `)
  }

  /** Run `fn` (which may call other repo methods) inside one IMMEDIATE transaction. */
  transaction<T>(fn: () => T): T {
    return this.ctx.write(() => fn())
  }

  close(): void {
    try {
      this.client.close()
    } catch { /* already closed */ }
  }

  // --- token↔canary bindings -------------------------------------------------------------------

  upsertBinding(token: string, canaryId: string, runId: string, assignmentId: string, createdAt: number): void {
    this.client.prepare(`
      INSERT INTO oob_bindings (token, canary_id, run_id, assignment_id, created_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(token) DO UPDATE SET
        canary_id = excluded.canary_id,
        run_id = excluded.run_id,
        assignment_id = excluded.assignment_id
    `).run(token, canaryId, runId, assignmentId, createdAt)
  }

  bindingForToken(token: string): OobBindingRow | undefined {
    return this.ctx.read(({ client }) => client.prepare('SELECT * FROM oob_bindings WHERE token = ?')
      .get(token) as unknown as OobBindingRow | undefined)
  }

  bindingForCanary(canaryId: string): OobBindingRow | undefined {
    return this.ctx.read(({ client }) => client.prepare('SELECT * FROM oob_bindings WHERE canary_id = ?')
      .get(canaryId) as unknown as OobBindingRow | undefined)
  }

  deleteRunBindings(runId: string): number {
    return changes(this.client.prepare('DELETE FROM oob_bindings WHERE run_id = ?').run(runId) as RunResult)
  }

  // --- pending_oob subscriptions ---------------------------------------------------------------

  subscriptionById(id: string): OobSubscriptionRow | undefined {
    return this.ctx.read(({ client }) => client.prepare('SELECT * FROM pending_oob WHERE id = ?')
      .get(id) as unknown as OobSubscriptionRow | undefined)
  }

  subscriptionForBinding(runId: string, canaryId: string, artifact: string): OobSubscriptionRow | undefined {
    return this.ctx.read(({ client }) => client.prepare(
      'SELECT * FROM pending_oob WHERE run_id = ? AND canary_id = ? AND artifact = ?',
    ).get(runId, canaryId, artifact) as unknown as OobSubscriptionRow | undefined)
  }

  subscriptionsForToken(token: string): OobSubscriptionRow[] {
    return this.ctx.read(({ client }) => client.prepare(
      'SELECT * FROM pending_oob WHERE token = ? ORDER BY created_at ASC',
    ).all(token) as unknown as OobSubscriptionRow[])
  }

  /** True when `token` has at least one `pending` subscription. */
  hasPendingSubscription(token: string): boolean {
    return Boolean(this.ctx.read(({ client }) => client.prepare(
      "SELECT 1 AS ok FROM pending_oob WHERE token = ? AND status = 'pending' LIMIT 1",
    ).get(token)))
  }

  /** `pending` subscriptions (optionally scoped to one run), oldest first. */
  pendingSubscriptions(runId?: string): OobSubscriptionRow[] {
    return this.ctx.read(({ client }) => (runId
      ? client.prepare(
          "SELECT * FROM pending_oob WHERE status = 'pending' AND run_id = ? ORDER BY created_at ASC",
        ).all(runId)
      : client.prepare(
          "SELECT * FROM pending_oob WHERE status = 'pending' ORDER BY created_at ASC",
        ).all()) as unknown as OobSubscriptionRow[])
  }

  insertSubscription(row: OobNewSubscriptionRow): void {
    this.client.prepare(`
      INSERT INTO pending_oob (
        id, run_id, assignment_id, canary_id, token, artifact, protocol,
        created_at, immediate_ms, window_ms, expires_at, status, allowlist
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
    `).run(
      row.id, row.runId, row.assignmentId, row.canaryId, row.token, row.artifact,
      row.protocol, row.createdAt, row.immediateMs, row.windowMs, row.expiresAt, row.allowlist,
    )
  }

  refreshSubscriptionWindow(id: string, expiresAt: number, windowMs: number, immediateMs: number): void {
    this.client.prepare(
      'UPDATE pending_oob SET expires_at = ?, window_ms = ?, immediate_ms = ? WHERE id = ?',
    ).run(expiresAt, windowMs, immediateMs, id)
  }

  /** Expire every `pending` subscription of `runId`; returns the number expired. */
  expireRunSubscriptions(runId: string): number {
    return changes(this.client.prepare(
      "UPDATE pending_oob SET status = 'expired' WHERE run_id = ? AND status = 'pending'",
    ).run(runId) as RunResult)
  }

  /** Expire one subscription if still `pending`; true when it transitioned. */
  expireSubscription(id: string): boolean {
    return changes(this.client.prepare(
      "UPDATE pending_oob SET status = 'expired' WHERE id = ? AND status = 'pending'",
    ).run(id) as RunResult) > 0
  }

  // --- oob_callbacks ---------------------------------------------------------------------------

  /** `INSERT OR IGNORE` one callback (`claimed_by` NULL); true when a new row was written. */
  insertCallback(row: OobCallbackRow): boolean {
    return changes(this.client.prepare(`
      INSERT OR IGNORE INTO oob_callbacks (
        callback_id, token, protocol, source_ip, remote_ip, method, path, query,
        artifact, run_id, assignment_id, canary_id, received_at, claimed_by, detail
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
    `).run(
      row.callback_id, row.token, row.protocol, row.source_ip, row.remote_ip, row.method,
      row.path, row.query, row.artifact, row.run_id, row.assignment_id, row.canary_id,
      row.received_at, row.detail,
    ) as RunResult) > 0
  }

  callbackById(callbackId: string): OobCallbackRow | undefined {
    return this.ctx.read(({ client }) => client.prepare('SELECT * FROM oob_callbacks WHERE callback_id = ?')
      .get(callbackId) as unknown as OobCallbackRow | undefined)
  }

  callbacksForToken(token: string, limit: number): OobCallbackRow[] {
    return this.ctx.read(({ client }) => client.prepare(
      'SELECT * FROM oob_callbacks WHERE token = ? ORDER BY received_at ASC LIMIT ?',
    ).all(token, limit) as unknown as OobCallbackRow[])
  }

  unclaimedCallbacksForToken(token: string, limit: number): OobCallbackRow[] {
    return this.ctx.read(({ client }) => client.prepare(
      'SELECT * FROM oob_callbacks WHERE token = ? AND claimed_by IS NULL ORDER BY received_at ASC LIMIT ?',
    ).all(token, limit) as unknown as OobCallbackRow[])
  }

  callbacksForCanary(canaryId: string, limit: number): OobCallbackRow[] {
    return this.ctx.read(({ client }) => client.prepare(
      'SELECT * FROM oob_callbacks WHERE canary_id = ? ORDER BY received_at ASC LIMIT ?',
    ).all(canaryId, limit) as unknown as OobCallbackRow[])
  }

  callbacksForRun(runId: string, limit: number): OobCallbackRow[] {
    return this.ctx.read(({ client }) => client.prepare(
      'SELECT * FROM oob_callbacks WHERE run_id = ? ORDER BY received_at ASC LIMIT ?',
    ).all(runId, limit) as unknown as OobCallbackRow[])
  }

  /**
   * Atomically promote a `pending` subscription and claim an unclaimed callback for it. When the
   * subscription is no longer pending nothing changes; when the callback was claimed concurrently
   * the subscription promotion is rolled back so `claimed_by` is never orphaned.
   */
  claimCallback(subscriptionId: string, callbackId: string, now: number): OobClaimOutcome {
    try {
      return this.ctx.write(({ client }) => {
        const subUpdated = changes(client.prepare(
          "UPDATE pending_oob SET status = 'promoted', callback_id = ?, promoted_at = ? WHERE id = ? AND status = 'pending'",
        ).run(callbackId, now, subscriptionId) as RunResult)
        if (subUpdated === 0) return 'subscription_not_pending'
        const cbUpdated = changes(client.prepare(
          'UPDATE oob_callbacks SET claimed_by = ? WHERE callback_id = ? AND claimed_by IS NULL',
        ).run(subscriptionId, callbackId) as RunResult)
        if (cbUpdated === 0) throw new ClaimRaceRollback()
        return 'claimed'
      })
    } catch (error) {
      if (error instanceof ClaimRaceRollback) return 'callback_already_claimed'
      throw error
    }
  }

  countCallbacksForToken(token: string): number {
    return countOf(this.ctx.read(({ client }) => client.prepare(
      'SELECT COUNT(*) AS n FROM oob_callbacks WHERE token = ?',
    ).get(token) as unknown as CountRow))
  }

  countCallbacksForRun(runId: string): number {
    return countOf(this.ctx.read(({ client }) => client.prepare(
      'SELECT COUNT(*) AS n FROM oob_callbacks WHERE run_id = ?',
    ).get(runId) as unknown as CountRow))
  }

  /** Unclaimed callbacks whose token has an active `pending` subscription. */
  countProtectedCallbacks(): number {
    return countOf(this.ctx.read(({ client }) => client.prepare(`
      SELECT COUNT(*) AS n FROM oob_callbacks c
      WHERE c.claimed_by IS NULL
        AND EXISTS (
          SELECT 1 FROM pending_oob p
          WHERE p.token = c.token AND p.status = 'pending'
        )
    `).get() as unknown as CountRow))
  }

  /**
   * One IMMEDIATE retention sweep; returns rows deleted. Historical claimed rows are pruned only
   * against the claimed TTL/cap; orphaned unclaimed rows (no active `pending` subscription) only
   * against the unclaimed TTL/cap. Protected unclaimed rows and `protectedCallbackId` are never evicted.
   */
  pruneCallbacks(policy: OobCallbackPrunePolicy): number {
    const protectedId = policy.protectedCallbackId
    return this.ctx.write(({ client }) => {
      let totalDeleted = 0

      // 1. Historical claimed rows (`claimed_by IS NOT NULL`): TTL first, then bounded oldest-first cap.
      if (policy.claimedTtlMs > 0) {
        totalDeleted += changes(client.prepare(`
          DELETE FROM oob_callbacks
          WHERE claimed_by IS NOT NULL
            AND received_at < ?
            AND (? IS NULL OR callback_id != ?)
        `).run(policy.now - policy.claimedTtlMs, protectedId, protectedId) as RunResult)
      }
      const claimedTotal = countOf(client.prepare(
        'SELECT COUNT(*) AS n FROM oob_callbacks WHERE claimed_by IS NOT NULL',
      ).get() as unknown as CountRow)
      if (claimedTotal > policy.maxClaimed) {
        totalDeleted += changes(client.prepare(`
          DELETE FROM oob_callbacks
          WHERE callback_id IN (
            SELECT callback_id FROM oob_callbacks
            WHERE claimed_by IS NOT NULL
              AND (? IS NULL OR callback_id != ?)
            ORDER BY received_at ASC, rowid ASC
            LIMIT ?
          )
        `).run(protectedId, protectedId, claimedTotal - policy.maxClaimed) as RunResult)
      }

      // 2. Orphaned unclaimed rows (`claimed_by IS NULL` with NO active pending_oob subscription):
      //    protected pending rows are enforced by `maxProtectedCallbacks` at ingest and excluded here.
      if (policy.unclaimedTtlMs > 0) {
        totalDeleted += changes(client.prepare(`
          DELETE FROM oob_callbacks
          WHERE claimed_by IS NULL
            AND received_at < ?
            AND (? IS NULL OR callback_id != ?)
            AND NOT EXISTS (
              SELECT 1 FROM pending_oob p
              WHERE p.token = oob_callbacks.token AND p.status = 'pending'
            )
        `).run(policy.now - policy.unclaimedTtlMs, protectedId, protectedId) as RunResult)
      }
      const unprotectedTotal = countOf(client.prepare(`
        SELECT COUNT(*) AS n FROM oob_callbacks c
        WHERE c.claimed_by IS NULL
          AND NOT EXISTS (
            SELECT 1 FROM pending_oob p
            WHERE p.token = c.token AND p.status = 'pending'
          )
      `).get() as unknown as CountRow)
      if (unprotectedTotal > policy.maxUnclaimed) {
        totalDeleted += changes(client.prepare(`
          DELETE FROM oob_callbacks
          WHERE callback_id IN (
            SELECT c.callback_id FROM oob_callbacks c
            WHERE c.claimed_by IS NULL
              AND (? IS NULL OR c.callback_id != ?)
              AND NOT EXISTS (
                SELECT 1 FROM pending_oob p
                WHERE p.token = c.token AND p.status = 'pending'
              )
            ORDER BY c.received_at ASC, c.rowid ASC
            LIMIT ?
          )
        `).run(protectedId, protectedId, unprotectedTotal - policy.maxUnclaimed) as RunResult)
      }

      return totalDeleted
    })
  }

  // --- oob_rejections ring ---------------------------------------------------------------------

  /** Persist one rejection and trim the ring to the newest `maxStored` rows, in one transaction. */
  insertRejection(
    rejection: { callbackId: string; token: string | null; reason: string; detail: string | null; createdAt: number },
    maxStored: number,
  ): void {
    this.ctx.write(({ client }) => {
      client.prepare(
        'INSERT INTO oob_rejections (callback_id, token, reason, detail, created_at) VALUES (?, ?, ?, ?, ?)',
      ).run(rejection.callbackId, rejection.token, rejection.reason, rejection.detail, rejection.createdAt)
      client.prepare(`
        DELETE FROM oob_rejections
        WHERE id <= (
          SELECT id FROM oob_rejections ORDER BY id DESC LIMIT 1 OFFSET ?
        )
      `).run(maxStored)
    })
  }

  recentRejections(limit: number): OobRejectionRow[] {
    return this.ctx.read(({ client }) => client.prepare(
      'SELECT * FROM oob_rejections ORDER BY id DESC LIMIT ?',
    ).all(limit) as unknown as OobRejectionRow[])
  }

  // --- status ----------------------------------------------------------------------------------

  statusCounts(): OobStatusCounts {
    return this.ctx.read(({ client }) => {
      const row = client.prepare(`
        SELECT
          (SELECT COUNT(*) FROM pending_oob WHERE status = 'pending') AS pending,
          (SELECT COUNT(*) FROM oob_callbacks) AS delivered,
          (SELECT COUNT(*) FROM pending_oob WHERE status = 'promoted') AS promoted,
          (SELECT COUNT(*) FROM pending_oob WHERE status = 'expired') AS expired,
          (SELECT COUNT(*) FROM oob_rejections) AS rejected,
          (SELECT COUNT(*) FROM oob_bindings) AS bindings,
          (SELECT MAX(received_at) FROM oob_callbacks) AS last_callback_at
      `).get() as unknown as Record<string, number | bigint | null> | undefined
      return {
        pending: Number(row?.pending ?? 0),
        delivered: Number(row?.delivered ?? 0),
        promoted: Number(row?.promoted ?? 0),
        expired: Number(row?.expired ?? 0),
        rejected: Number(row?.rejected ?? 0),
        bindings: Number(row?.bindings ?? 0),
        lastCallbackAt: row?.last_callback_at == null ? null : Number(row.last_callback_at),
      }
    })
  }
}
