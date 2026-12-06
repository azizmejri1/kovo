/**
 * `bench-compaction-ab.ts --stage live --dirs` paired warm-farm A/B scorecard ($0, synthetic SQLite arm dirs).
 *
 *   1. Three synthetic arm dirs (128K / 200K / 400K) aggregate into one exact, secret-free comparison table.
 *   2. The winner gate rejects arms under the KV-cache floor or with any context overflow.
 *   3. Malformed `--dirs` fails fast; a missing `data/kovo.sqlite` is reported, never guessed.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, test } from 'node:test'
import { main, parseDirsArg, runLiveDirsStage } from '../scripts/bench-compaction-ab.ts'

const root = mkdtempSync(join(tmpdir(), 'compaction-ab-live-'))
after(() => rmSync(root, { recursive: true, force: true }))

interface ArmFixture {
  spentUsd: number
  turnsUsed: number
  confirmed: number
  unconfirmed: number
  spend: Array<{ inputTokens: number; cachedInputTokens: number }>
  folds: number
  overflows: number
  durableTurns: number
  scorecard?: Record<string, unknown>
}

function makeArmDir(name: string, f: ArmFixture): string {
  const dir = join(root, name)
  mkdirSync(join(dir, 'data'), { recursive: true })
  const db = new DatabaseSync(join(dir, 'data', 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT, spent_usd REAL, turns_used INTEGER, created_at INTEGER);
    CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT, finding TEXT);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT,
                         created_at INTEGER);
  `)
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?, ?)').run(
    'run-1',
    'complete',
    f.spentUsd,
    f.turnsUsed,
    1_000,
  )
  const finding = db.prepare('INSERT INTO findings VALUES (?, ?, ?)')
  for (let i = 0; i < f.confirmed; i += 1)
    finding.run(`c${i}`, 'run-1', JSON.stringify({ status: 'confirmed' }))
  for (let i = 0; i < f.unconfirmed; i += 1)
    finding.run(`u${i}`, 'run-1', JSON.stringify({ status: 'candidate' }))
  let t = 1_000
  const event = db.prepare(
    'INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?)',
  )
  const emit = (kind: string, detail: Record<string, unknown>): void => {
    t += 1_000
    event.run('run-1', kind, kind, JSON.stringify(detail), t)
  }
  for (const s of f.spend) emit('llm.spend', s)
  for (let i = 0; i < f.folds; i += 1) emit('swarm.compactor.folded', { workerId: 'w1' })
  for (let i = 0; i < f.overflows; i += 1)
    emit('swarm.compactor.overflow_recovered', { workerId: 'w1', turn: i })
  for (let i = 0; i < f.durableTurns; i += 1)
    emit('swarm.durable_transcript.turns_written', { turn: i })
  db.close()
  if (f.scorecard) writeFileSync(join(dir, 'scorecard.json'), JSON.stringify(f.scorecard))
  return dir
}

// 128K: high reuse but one overflow -> ineligible. 200K: 92% reuse, 4 confirmed, cheap -> winner.
// 400K: 96% reuse, 4 confirmed, pricier -> loses the cost tie-break.
const dir128 = makeArmDir('a128', {
  spentUsd: 0.5,
  turnsUsed: 30,
  confirmed: 5,
  unconfirmed: 1,
  spend: [{ inputTokens: 1000, cachedInputTokens: 900 }],
  folds: 6,
  overflows: 1,
  durableTurns: 30,
  scorecard: { durationMs: 150_000 },
})
const dir200 = makeArmDir('a200', {
  spentUsd: 0.4,
  turnsUsed: 28,
  confirmed: 4,
  unconfirmed: 2,
  spend: [
    { inputTokens: 600, cachedInputTokens: 540 },
    { inputTokens: 400, cachedInputTokens: 380 },
  ],
  folds: 2,
  overflows: 0,
  durableTurns: 28,
  scorecard: { durationMs: 120_000 },
})
const dir400 = makeArmDir('a400', {
  spentUsd: 0.9,
  turnsUsed: 25,
  confirmed: 4,
  unconfirmed: 0,
  spend: [{ inputTokens: 1000, cachedInputTokens: 960 }],
  folds: 0,
  overflows: 0,
  durableTurns: 25,
})

const expectedArms = [
  {
    arm: '128K',
    contextWindowTokens: 128_000,
    runs: 1,
    confirmed: 5,
    costUsd: 0.5,
    turnsUsed: 30,
    durableTranscriptTurns: 30,
    kvCacheHitRatePct: 90,
    kvCacheSource: 'llm.spend',
    compactionFolds: 6,
    overflowErrors: 1,
    wallSec: 150,
    eligible: false,
  },
  {
    arm: '200K',
    contextWindowTokens: 200_000,
    runs: 1,
    confirmed: 4,
    costUsd: 0.4,
    turnsUsed: 28,
    durableTranscriptTurns: 28,
    kvCacheHitRatePct: 92,
    kvCacheSource: 'llm.spend',
    compactionFolds: 2,
    overflowErrors: 0,
    wallSec: 120,
    eligible: true,
  },
  {
    // No scorecard.json: wall time falls back to the event span (1 spend + 25 transcript events, 1s apart).
    arm: '400K',
    contextWindowTokens: 400_000,
    runs: 1,
    confirmed: 4,
    costUsd: 0.9,
    turnsUsed: 25,
    durableTranscriptTurns: 25,
    kvCacheHitRatePct: 96,
    kvCacheSource: 'llm.spend',
    compactionFolds: 0,
    overflowErrors: 0,
    wallSec: 25,
    eligible: true,
  },
]

test('live --dirs emits the exact paired A/B comparison table and winner', async () => {
  const lines: string[] = []
  const orig = console.log
  console.log = (msg: string) => void lines.push(msg)
  let code: number
  try {
    code = await main(['--stage', 'live', '--dirs', `128K=${dir128},200K=${dir200},400K=${dir400}`])
  } finally {
    console.log = orig
  }
  assert.equal(code, 0)
  const out = JSON.parse(lines.join('\n'))
  assert.deepEqual(out, {
    stage: 'live',
    mode: 'paired-dirs',
    gate: { minKvCacheHitRatePct: 88, maxOverflowErrors: 0 },
    windowControl: {
      profileField: 'contextWindow',
      compactTriggerEnv: 'KOVO_WORKING_SET_COMPACT_TOKENS',
    },
    arms: expectedArms,
    winner: {
      arm: '200K',
      reason: '2/3 arms passed the gate; highest confirmed (4), lowest cost tie-break',
    },
  })
  // Secret-free: no arm dir path leaks into the table.
  assert.ok(!lines.join('\n').includes(root))
})

test('winner gate: KV-cache floor from scorecard fallback, missing db, and no eligible arm', async () => {
  const lowKv = makeArmDir('low-kv', {
    spentUsd: 0.1,
    turnsUsed: 10,
    confirmed: 9,
    unconfirmed: 0,
    spend: [],
    folds: 0,
    overflows: 0,
    durableTurns: 10,
    scorecard: { tokenTelemetry: { cacheHitRate: 0.5 } },
  })
  const missing = join(root, 'empty-arm')
  mkdirSync(missing, { recursive: true })
  const out = await runLiveDirsStage([
    { arm: '128K', dir: lowKv },
    { arm: '200K', dir: missing },
  ])
  const arms = out.arms as Array<Record<string, unknown>>
  assert.equal(arms[0]!.kvCacheHitRatePct, 50)
  assert.equal(arms[0]!.kvCacheSource, 'scorecard')
  assert.equal(arms[0]!.eligible, false)
  assert.equal(arms[1]!.error, 'missing_db')
  assert.equal(arms[1]!.kvCacheHitRatePct, null)
  assert.deepEqual(out.winner, {
    arm: null,
    reason: 'no arm met >= 88% KV-cache hit rate with 0 overflows',
  })
})

test('parseDirsArg fails fast on malformed or duplicate entries', () => {
  assert.throws(() => parseDirsArg('128K'), /<arm>=<dir>/)
  assert.throws(() => parseDirsArg('128K=a,128K=b'), /duplicate arm/)
  assert.deepEqual(
    parseDirsArg('400K=/x').map(p => p.arm),
    ['400K'],
  )
})
