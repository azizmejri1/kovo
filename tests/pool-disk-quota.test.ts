/**
 * Usage-quota source separation: Antigravity IDE (`agy-usage`) snapshots never gate first-party `claude` CLI
 * dispatch unless `KOVO_QUOTA_ENFORCE_AGY=1`; any other (or omitted) source keeps the 3-tier gate fail-closed.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const dq = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/pool-disk-quota.mjs')).href)

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const snapshot = (weekly: number, source?: string) => ({
  available: true,
  ...(source === undefined ? {} : { source }),
  updatedAt: '2026-12-06T23:00:00Z',
  groups: [
    {
      name: 'Claude & GPT Models',
      buckets: [
        { window: 'weekly', remainingPct: weekly, resetAt: '2999-01-01T00:00:00Z' },
        { window: 'five_hour', remainingPct: 100, resetAt: '2999-01-01T00:00:00Z' },
      ],
    },
  ],
})
const quotaFor = (doc: unknown, extraEnv: Record<string, string> = {}) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pool-disk-quota-'))
  roots.push(dir)
  writeFileSync(join(dir, 'usage-quota.json'), JSON.stringify(doc))
  return dq.readUsageQuota({
    env: { KOVO_STATE_DIR: dir, ...extraEnv },
    now: Date.parse('2026-12-07T00:00:00Z'),
  })
}

describe('usage-quota source separation', () => {
  it('agy-usage snapshots report the AGY % but never gate claude CLI dispatch by default', () => {
    const q = quotaFor(snapshot(9.36, 'agy-usage'))
    assert.equal(q.tier, 'full')
    assert.equal(q.source, 'agy-usage-non-cli')
    assert.equal(q.weeklyPct, 9.36)
    assert.equal(q.fiveHourPct, 100)
    assert.equal(q.updatedAt, '2026-12-06T23:00:00Z')
    assert.equal(
      dq.quotaAdmission({ jobKind: 'coding-worker', lane: 'standard', quota: q }).ok,
      true,
    )
  })

  it('KOVO_QUOTA_ENFORCE_AGY=1 enforces the 3-tier gate on agy-usage snapshots', () => {
    const q = quotaFor(snapshot(9.36, 'agy-usage'), { KOVO_QUOTA_ENFORCE_AGY: '1' })
    assert.equal(q.tier, 'r305_only')
    assert.equal(q.source, 'file')
    assert.equal(
      dq.quotaAdmission({ jobKind: 'coding-worker', lane: 'standard', quota: q }).ok,
      false,
    )
  })

  it('claude-cli or omitted sources stay fail-closed under the 3-tier gate', () => {
    for (const source of ['claude-cli', 'anthropic-cli', undefined]) {
      const q = quotaFor(snapshot(9.36, source))
      assert.equal(q.tier, 'r305_only', `source=${source}`)
      assert.equal(q.source, 'file', `source=${source}`)
    }
  })
})
