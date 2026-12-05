import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'velocity-gate.mjs')
const roots: string[] = []

interface Tripwire {
  id: string
  value: number
  threshold: number
  detail: string
}
interface GateResult {
  action: 'GREEN' | 'TRIPPED'
  windowHours: number
  tripped: Tripwire[]
  metrics: Record<string, { value: number; sampleCount: number }>
}

interface Fixture {
  merges?: Array<[status: string, elapsedSec: number]>
  workerLogs?: boolean[]
  timingsMs?: Record<string, number>
  redLockAgeMin?: number
  isolatedFiles?: string[]
  /** Timed files deliberately NOT created on disk (simulates a deleted test). */
  deletedFiles?: string[]
}

function runGate(fx: Fixture): GateResult {
  const root = mkdtempSync(join(tmpdir(), 'velocity-gate-'))
  roots.push(root)
  const mergeDir = join(root, 'merge-logs')
  const workerDir = join(root, 'worker-logs')
  mkdirSync(mergeDir)
  mkdirSync(workerDir)
  ;(fx.merges ?? []).forEach(([status, sec], i) => {
    const line = `merge-stream: ${status} (base=main aaaaaaaa..bbbbbbbb, stream=agents/s${i}, elapsed=${sec}s)`
    writeFileSync(join(mergeDir, `agents-s${i}.log`), `worker-gate: PASS\n${line}\n`)
  })
  ;(fx.workerLogs ?? []).forEach((pool, i) => {
    writeFileSync(
      join(workerDir, `w${i}.log`),
      pool ? '[run-batch] POOL_WAIT reason=headroom\n' : 'done\n',
    )
  })
  for (const rel of fx.isolatedFiles ?? []) {
    mkdirSync(join(root, 'tests'), { recursive: true })
    writeFileSync(join(root, rel), '// @isolated\nimport "node:test"\n')
  }
  const timingsMs = fx.timingsMs ?? { 'tests/a.test.ts': 900 }
  const isolated = new Set(fx.isolatedFiles ?? [])
  const deleted = new Set(fx.deletedFiles ?? [])
  for (const rel of Object.keys(timingsMs)) {
    if (isolated.has(rel) || deleted.has(rel)) continue
    mkdirSync(join(root, 'tests'), { recursive: true })
    writeFileSync(join(root, rel), 'import "node:test"\n')
  }
  const timings = join(root, 'fast-test-timings.json')
  writeFileSync(timings, JSON.stringify({ version: 1, files: timingsMs }))
  const redLock = join(root, 'main-red.lock')
  if (fx.redLockAgeMin !== undefined) {
    writeFileSync(redLock, 'red\n')
    const t = new Date(Date.now() - fx.redLockAgeMin * 60_000)
    utimesSync(redLock, t, t)
  }
  const out = execFileSync(
    process.execPath,
    [
      SCRIPT,
      '--json',
      '--skip-gh',
      '--merge-logs-dir',
      mergeDir,
      '--worker-logs-dir',
      workerDir,
      '--timings-file',
      timings,
      '--red-lock',
      redLock,
    ],
    { encoding: 'utf8', cwd: root, env: { ...process.env, KOVO_STATE_DIR: root } },
  )
  return JSON.parse(out) as GateResult
}

const ids = (r: GateResult) => r.tripped.map(t => t.id)

describe('velocity-gate tripwires', () => {
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })

  it('is GREEN with no tripped metrics when every metric is within threshold', () => {
    const r = runGate({
      merges: [
        ['PASS', 40],
        ['PASS', 55],
        ['PASS', 60],
        ['GATE_FAILED', 50],
        ['PASS', 45],
      ],
      workerLogs: [false, false, true, false, false],
      timingsMs: { 'tests/a.test.ts': 4000, 'tests/b.test.ts': 12_000 },
      redLockAgeMin: 3,
    })
    assert.equal(r.action, 'GREEN')
    assert.deepEqual(r.tripped, [])
    assert.equal(r.windowHours, 6)
    assert.equal(r.metrics.merge_median_sec.value, 50)
    assert.equal(r.metrics.merge_bounce_rate.value, 0.2)
  })

  it('stays GREEN with sampleCount 0 when all telemetry is absent', () => {
    const r = runGate({})
    assert.equal(r.action, 'GREEN')
    assert.equal(r.metrics.merge_median_sec.sampleCount, 0)
    assert.equal(r.metrics.pool_saturation_rate.sampleCount, 0)
    assert.equal(r.metrics.red_lock_stall_min.sampleCount, 0)
  })

  it('trips merge_median_sec when the median merge takes 95s', () => {
    const r = runGate({
      merges: [
        ['PASS', 90],
        ['PASS', 95],
        ['PASS', 120],
      ],
    })
    assert.equal(r.action, 'TRIPPED')
    assert.deepEqual(ids(r), ['merge_median_sec'])
    assert.equal(r.tripped[0].value, 95)
    assert.equal(r.tripped[0].threshold, 75)
  })

  it('trips merge_bounce_rate on 3/5 bounced merges', () => {
    const r = runGate({
      merges: [
        ['PASS', 30],
        ['GATE_FAILED', 30],
        ['BASE_MOVED', 30],
        ['CONFLICT', 30],
        ['PASS', 30],
      ],
    })
    assert.deepEqual(ids(r), ['merge_bounce_rate'])
    assert.equal(r.tripped[0].value, 0.6)
  })

  it('trips red_lock_stall_min on a main-red.lock held for 20 minutes', () => {
    const r = runGate({ redLockAgeMin: 20 })
    assert.deepEqual(ids(r), ['red_lock_stall_min'])
    assert.ok(r.tripped[0].value >= 19.9)
  })

  it('trips pool_saturation_rate when 2/4 worker logs hit POOL_WAIT', () => {
    const r = runGate({ workerLogs: [true, false, true, false] })
    assert.deepEqual(ids(r), ['pool_saturation_rate'])
    assert.equal(r.tripped[0].value, 0.5)
  })

  it('trips slow_fast_test_sec on a 19000ms fast-test file', () => {
    const r = runGate({ timingsMs: { 'tests/fast.test.ts': 2000, 'tests/slow.test.ts': 19_000 } })
    assert.deepEqual(ids(r), ['slow_fast_test_sec'])
    assert.equal(r.tripped[0].value, 19)
    assert.match(r.tripped[0].detail, /tests\/slow\.test\.ts=19s/)
  })

  it('excludes // @isolated files from slow_fast_test_sec', () => {
    const r = runGate({
      timingsMs: { 'tests/iso.test.ts': 30_000 },
      isolatedFiles: ['tests/iso.test.ts'],
    })
    assert.equal(r.action, 'GREEN')
    assert.equal((r.metrics.slow_fast_test_sec as unknown as { excluded: number }).excluded, 1)
  })

  it('ignores stale timing entries for deleted test files', () => {
    const r = runGate({
      timingsMs: { 'tests/kept.test.ts': 2000, 'tests/deleted.test.ts': 17_500 },
      deletedFiles: ['tests/deleted.test.ts'],
    })
    assert.equal(r.action, 'GREEN')
    const m = r.metrics.slow_fast_test_sec as unknown as { stale: number }
    assert.equal(m.stale, 1)
  })
})
