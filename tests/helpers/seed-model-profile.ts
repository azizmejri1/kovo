/**
 * Test fixture: seed one enabled model profile into a Kovo data dir.
 *
 * Web-UI scans fail closed without an enabled model profile (`MODEL_REQUIRED`), so UI suites that
 * drive "Start run" / "Approve & start" seed an inert loopback profile first. The endpoint points at
 * the discard port on 127.0.0.1 (connection refused, zero external egress) and the connection check
 * is skipped, so no LLM is ever contacted at seed time.
 *
 * Seed BEFORE spawning `scripts/serve.ts` (a running server holds the data-dir process lock). Suites that
 * need the no-model state at some point toggle/remove the seeded row afterwards with the raw-SQLite
 * helpers below, which are safe while the server is running (`modelReady` re-reads the table per request).
 */
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'

export const INERT_MODEL_ENDPOINT = 'http://127.0.0.1:9/v1'

export async function seedEnabledModelProfile(
  target: string | Store,
  overrides: { name?: string; endpoint?: string; enabled?: boolean } = {},
): Promise<string> {
  const storage = typeof target === 'string' ? new Store(target) : target
  const previousAllowLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  try {
    const saved = await saveModelProfile({
      name: overrides.name ?? 'Test fixture model',
      endpoint: overrides.endpoint ?? INERT_MODEL_ENDPOINT,
      model: 'kovo-test-fixture',
      protocol: 'responses',
      key: `sk-fixture-${randomUUID().replace(/-/g, '')}`,
      priority: 100,
      enabled: overrides.enabled ?? true,
      contextWindow: 128_000,
      maxTokens: 4096,
      thinkingLevel: 'medium',
      roleAffinity: 'any',
      inputCostPerMtok: 0,
      cachedInputCostPerMtok: 0,
      outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    return saved.id
  } finally {
    if (previousAllowLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = previousAllowLocal
    if (typeof target === 'string') storage.close()
  }
}

function withSqlite<T>(dataDir: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    return fn(db)
  } finally {
    db.close()
  }
}

/** Enable/disable a seeded fixture profile on a live data dir. */
export function setModelProfileEnabled(dataDir: string, profileId: string, enabled: boolean): void {
  withSqlite(dataDir, db => {
    const res = db.prepare('UPDATE model_profiles SET enabled = ? WHERE id = ?').run(enabled ? 1 : 0, profileId)
    if (res.changes !== 1) throw new Error(`Fixture model profile ${profileId} not found.`)
  })
}

/** A raw `model_profiles` row captured by {@link removeModelProfileRow}. */
export type ModelProfileRow = Record<string, string | number | null>

/**
 * Drop a seeded fixture profile row on a live data dir (suites that later assert an empty model pool).
 * Returns the row so {@link restoreModelProfileRow} can put it back; the credential file stays on disk.
 */
export function removeModelProfileRow(dataDir: string, profileId: string): ModelProfileRow {
  return withSqlite(dataDir, db => {
    const row = db.prepare('SELECT * FROM model_profiles WHERE id = ?').get(profileId) as ModelProfileRow | undefined
    if (!row) throw new Error(`Fixture model profile ${profileId} not found.`)
    db.prepare('DELETE FROM model_profiles WHERE id = ?').run(profileId)
    return row
  })
}

/** Re-insert a row captured by {@link removeModelProfileRow} (its credential file never left the data dir). */
export function restoreModelProfileRow(dataDir: string, row: ModelProfileRow): void {
  withSqlite(dataDir, db => {
    const columns = Object.keys(row)
    db.prepare(`INSERT INTO model_profiles (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')})`)
      .run(...columns.map(column => row[column] ?? null))
  })
}
