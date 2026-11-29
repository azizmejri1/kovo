/**
 * SQLite adapter for the R3-16 per-run HMAC nonce ledger (W4-C1 storage extraction).
 *
 * Implements the kernel's `NonceLedgerPersistence` port (`../../nonce-ledger.ts`, type-only import)
 * so the confirmation kernel stays pure: the ledger hands ONLY cited stamps + their run key to this
 * adapter; hot-path probes never reach SQLite. Schema DDL is lazy (first cited write), and reads
 * before any cited write never create tables.
 */
import type { DatabaseSync } from 'node:sqlite'
import type { NonceLedgerPersistence, NonceOracleId, NonceStamp, PersistedNonceStampRecord } from '../../nonce-ledger.ts'

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i

/** Initialize SQLite tables for persisted *cited* nonce stamps and per-run HMAC keys. */
export function initNonceLedgerSchema(client: DatabaseSync): void {
  client.exec(`
    CREATE TABLE IF NOT EXISTS nonce_ledger_run_keys (
      run_id TEXT PRIMARY KEY NOT NULL,
      key_hex TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS nonce_ledger_stamps (
      stamp_id TEXT PRIMARY KEY NOT NULL,
      run_id TEXT NOT NULL,
      oracle_id TEXT NOT NULL,
      arm_role TEXT,
      origin TEXT,
      method TEXT,
      route TEXT,
      param TEXT,
      exchange_id TEXT,
      payload_digest TEXT NOT NULL,
      mac TEXT NOT NULL,
      payload_json TEXT,
      minted_at_ms INTEGER NOT NULL,
      cited_at_ms INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS nonce_ledger_stamps_run
      ON nonce_ledger_stamps (run_id, oracle_id);
  `)
  const hasRuns = client.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'runs'").get()
  if (hasRuns) {
    client.exec('CREATE TRIGGER IF NOT EXISTS runs_after_delete_nonce_ledger AFTER DELETE ON runs BEGIN DELETE FROM nonce_ledger_stamps WHERE run_id = OLD.id; DELETE FROM nonce_ledger_run_keys WHERE run_id = OLD.id; END;')
  }
}

/**
 * SQLite-backed persistence storing ONLY cited nonce stamps (lazy DDL; zero hot-path DB writes).
 * Threat-model note: per-run HMAC keys (`nonce_ledger_run_keys`) and cited stamps (`nonce_ledger_stamps`)
 * co-reside in the host SQLite database so post-restart re-verification detects non-keyed payload tampering
 * or corruption, while an attacker with arbitrary host DB write access can modify both tables and is
 * outside the SQLite-local key threat model.
 */
export class SqliteNonceLedgerPersistence implements NonceLedgerPersistence {
  private readonly client: DatabaseSync
  private schemaReady = false

  constructor(client: DatabaseSync) {
    this.client = client
  }

  private ensureSchema(): void {
    if (this.schemaReady) return
    initNonceLedgerSchema(this.client)
    this.schemaReady = true
  }

  private hasTables(): boolean {
    if (this.schemaReady) return true
    const row = this.client.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nonce_ledger_stamps'").get()
    if (row) this.schemaReady = true
    return Boolean(row)
  }

  saveRunKeyIfAbsent(runId: string, keyHex: string, createdAtMs: number): void {
    this.ensureSchema()
    this.client.prepare(
      'INSERT OR IGNORE INTO nonce_ledger_run_keys (run_id, key_hex, created_at) VALUES (?, ?, ?)',
    ).run(runId, keyHex, createdAtMs)
  }

  loadRunKey(runId: string): string | null {
    if (!this.hasTables()) return null
    const row = this.client.prepare(
      'SELECT key_hex FROM nonce_ledger_run_keys WHERE run_id = ?',
    ).get(runId) as { key_hex?: unknown } | undefined
    return typeof row?.key_hex === 'string' && SHA256_HEX_RE.test(row.key_hex) ? row.key_hex : null
  }

  saveCitedStamp(record: PersistedNonceStampRecord): void {
    this.ensureSchema()
    const { stamp } = record
    this.client.prepare(`
      INSERT OR REPLACE INTO nonce_ledger_stamps (
        stamp_id, run_id, oracle_id, arm_role, origin, method, route, param,
        exchange_id, payload_digest, mac, payload_json, minted_at_ms, cited_at_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      stamp.stampId,
      stamp.runId,
      stamp.oracleId,
      stamp.armRole,
      stamp.origin,
      stamp.method,
      stamp.route,
      stamp.param,
      stamp.exchangeId,
      stamp.payloadDigest,
      stamp.mac,
      record.payloadJson,
      stamp.mintedAtMs,
      record.citedAtMs,
    )
  }

  loadCitedStamp(stampId: string): PersistedNonceStampRecord | null {
    if (!this.hasTables()) return null
    const row = this.client.prepare(`
      SELECT stamp_id, run_id, oracle_id, arm_role, origin, method, route, param,
             exchange_id, payload_digest, mac, payload_json, minted_at_ms, cited_at_ms
      FROM nonce_ledger_stamps WHERE stamp_id = ?
    `).get(stampId) as Record<string, unknown> | undefined
    return row ? this.rowToRecord(row) : null
  }

  listCitedStampsForRun(runId: string): readonly PersistedNonceStampRecord[] {
    if (!this.hasTables()) return []
    const rows = this.client.prepare(`
      SELECT stamp_id, run_id, oracle_id, arm_role, origin, method, route, param,
             exchange_id, payload_digest, mac, payload_json, minted_at_ms, cited_at_ms
      FROM nonce_ledger_stamps WHERE run_id = ? ORDER BY cited_at_ms ASC
    `).all(runId) as Record<string, unknown>[]
    return rows.map(r => this.rowToRecord(r))
  }

  deleteRun(runId: string): void {
    if (!this.hasTables()) return
    this.client.prepare('DELETE FROM nonce_ledger_stamps WHERE run_id = ?').run(runId)
    this.client.prepare('DELETE FROM nonce_ledger_run_keys WHERE run_id = ?').run(runId)
  }

  private rowToRecord(row: Record<string, unknown>): PersistedNonceStampRecord {
    const stamp: NonceStamp = Object.freeze({
      stampId: String(row.stamp_id),
      runId: String(row.run_id),
      oracleId: String(row.oracle_id) as NonceOracleId,
      armRole: typeof row.arm_role === 'string' ? row.arm_role : null,
      origin: typeof row.origin === 'string' ? row.origin : null,
      method: typeof row.method === 'string' ? row.method : null,
      route: typeof row.route === 'string' ? row.route : null,
      param: typeof row.param === 'string' ? row.param : null,
      exchangeId: typeof row.exchange_id === 'string' ? row.exchange_id : null,
      payloadDigest: String(row.payload_digest),
      mac: String(row.mac),
      mintedAtMs: Number(row.minted_at_ms),
    })
    return Object.freeze({
      stamp,
      payloadJson: typeof row.payload_json === 'string' ? row.payload_json : null,
      citedAtMs: Number(row.cited_at_ms),
    })
  }
}
