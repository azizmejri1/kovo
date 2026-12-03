/**
 * kovo-bench bounded parallel cell execution (`run --concurrency <n>` / `$KOVO_BENCH_CONCURRENCY`).
 *
 * Hermetic: no real scan, no LLM, no Docker. The end-to-end cases drive the real `executeRunPlan` against a fake
 * product checkout whose `scripts/cli.ts` records its timing + env, so the pool, ordering, failure isolation,
 * interrupt skip, and zero shared `process.env` mutation are proven through the actual front-door spawn path.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { after, describe, test } from 'node:test'

import {
  BENCH_CONCURRENCY_ENV,
  DEFAULT_BENCH_CONCURRENCY,
  FRONT_DOOR_CLI,
  MAX_BENCH_CONCURRENCY,
  USAGE,
  benchConcurrency,
  buildRunPlan,
  cellTag,
  executeRunPlan,
  parseFlags,
  runBoundedPool,
  type TargetPlan,
} from '../scripts/kovo-bench.ts'
import type { CommandProbe } from '../scripts/lib/kovo-bench-grader.ts'

const scratch = mkdtempSync(join(tmpdir(), 'kb-parallel-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms))

describe('benchConcurrency (--concurrency / KOVO_BENCH_CONCURRENCY)', () => {
  test('flag parses, wins over env, and is clamped to [1, MAX]', () => {
    assert.equal(benchConcurrency(parseFlags(['--concurrency', '3']), {}, 4), 3)
    assert.equal(benchConcurrency(parseFlags(['--concurrency', '1']), {}, 4), 1, 'explicit serial')
    assert.equal(benchConcurrency(parseFlags(['--concurrency', '2']), { [BENCH_CONCURRENCY_ENV]: '6' }, 4), 2, 'flag wins')
    assert.equal(benchConcurrency(parseFlags(['--concurrency', '64']), {}, 4), MAX_BENCH_CONCURRENCY)
    assert.equal(benchConcurrency(parseFlags(['--concurrency', '0']), {}, 4), 1)
    assert.equal(benchConcurrency({ concurrency: '-3' }, {}, 4), 1)
    assert.equal(MAX_BENCH_CONCURRENCY, 8)
  })

  test('env is read when the flag is absent (also clamped); blank env falls back to the default', () => {
    assert.equal(benchConcurrency({}, { [BENCH_CONCURRENCY_ENV]: '5' }, 4), 5)
    assert.equal(benchConcurrency({}, { [BENCH_CONCURRENCY_ENV]: ' 99 ' }, 4), MAX_BENCH_CONCURRENCY)
    assert.equal(benchConcurrency({}, { [BENCH_CONCURRENCY_ENV]: '   ' }, 4), DEFAULT_BENCH_CONCURRENCY)
  })

  test('defaults: 4 for multi-cell runs, 1 for a single cell', () => {
    assert.equal(DEFAULT_BENCH_CONCURRENCY, 4)
    assert.equal(benchConcurrency({}, {}, 4), 4)
    assert.equal(benchConcurrency({}, {}, 2), 4)
    assert.equal(benchConcurrency({}, {}, 1), 1)
  })

  test('non-integer values fail fast as usage errors naming the source (never a silent serial fallback)', () => {
    assert.throws(() => benchConcurrency({ concurrency: 'fast' }, {}, 4), (e: Error) => e.message.includes('--concurrency'))
    assert.throws(() => benchConcurrency({ concurrency: '2.5' }, {}, 4), (e: Error) => e.message.includes('--concurrency'))
    assert.throws(() => benchConcurrency({}, { [BENCH_CONCURRENCY_ENV]: 'max' }, 4), (e: Error) => e.message.includes(BENCH_CONCURRENCY_ENV))
  })

  test('usage documents the flag', () => {
    assert.ok(USAGE.includes('--concurrency <n>'))
    assert.ok(USAGE.includes('$KOVO_BENCH_CONCURRENCY'))
  })
})

describe('runBoundedPool', () => {
  test('runs N tasks with at most C in flight and returns results in input order, not completion order', async () => {
    for (const c of [1, 3, 8]) {
      let inFlight = 0
      let peak = 0
      const completion: number[] = []
      const items = Array.from({ length: 10 }, (_, i) => i)
      // Later items finish first, so completion order is (mostly) the reverse of input order.
      const out = await runBoundedPool(items, c, async (n, i) => {
        assert.equal(n, i)
        inFlight++
        peak = Math.max(peak, inFlight)
        await sleep(5 + (10 - n) * 3)
        inFlight--
        completion.push(n)
        return `r${n}`
      })
      assert.deepEqual(out, items.map((n) => `r${n}`), `c=${c}: results by input index`)
      assert.equal(peak, Math.min(c, items.length), `c=${c}: peak in-flight`)
      assert.equal(completion.length, 10)
      if (c > 1) assert.notDeepEqual(completion, items, `c=${c}: completion order really differs`)
    }
  })

  test('a failing task never stops its siblings; the first error is rethrown only after all settle', async () => {
    const done: number[] = []
    let settledBeforeReject = false
    await assert.rejects(
      runBoundedPool([0, 1, 2, 3, 4], 2, async (n) => {
        await sleep(n === 1 ? 1 : 20)
        if (n === 1) throw new Error('boom-1')
        done.push(n)
        if (done.length === 4) settledBeforeReject = true
        return n
      }),
      /boom-1/,
    )
    assert.deepEqual([...done].sort(), [0, 2, 3, 4])
    assert.ok(settledBeforeReject)
  })

  test('empty input and out-of-range widths are safe', async () => {
    assert.deepEqual(await runBoundedPool([], 4, async () => 1), [])
    assert.deepEqual(await runBoundedPool([1, 2], 0, async (n) => n * 2), [2, 4])
    assert.deepEqual(await runBoundedPool([1, 2], 50, async (n) => n * 2), [2, 4])
  })
})

/** Fake product checkout: `scripts/cli.ts` records timing + env, sleeps (later cells shorter), writes empty SARIF. */
const FAKE_CLI = `
import { writeFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
const argv = process.argv.slice(2)
const out = argv[argv.indexOf('--output-dir') + 1]
const origins = argv.flatMap((a, i) => (a === '--origin' ? [argv[i + 1]] : []))
const delay = Number(argv[argv.indexOf('--fake-delay-ms') + 1])
mkdirSync(out, { recursive: true })
const start = Date.now()
setTimeout(() => {
  writeFileSync(join(out, 'fake-cell.json'), JSON.stringify({
    start, end: Date.now(), origins,
    allowLocalLab: process.env.KOVO_ALLOW_LOCAL_LAB ?? null,
    cassetteRecord: process.env.KOVO_LLM_CASSETTE_RECORD ?? null,
  }))
  if (argv.includes('--fake-fail')) process.exit(1)
  writeFileSync(join(out, 'kovo.sarif.json'), JSON.stringify({ version: '2.1.0', runs: [{ results: [] }] }))
  process.exit(0)
}, delay)
`

const allRuntimes: CommandProbe = () => true

function fakeProduct(): string {
  const root = mkdtempSync(join(scratch, 'product-'))
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(join(root, 'package.json'), '{"type":"module"}\n')
  writeFileSync(join(root, FRONT_DOOR_CLI), FAKE_CLI)
  return root
}

/** Real 4-cell mechanism-kit plan (edgekit + railforge, vulnerable + clean), rewired to the fake front door. */
function fakePlan(outDir: string, opts: { failIndex?: number; bootIndex?: number } = {}) {
  const { plan, cases } = buildRunPlan({ suite: 'mechanism-kit', target: 'edgekit,railforge', 'out-dir': outDir }, {}, allRuntimes)
  assert.equal(plan.targets.length, 4)
  const n = plan.targets.length
  plan.targets = plan.targets.map((t, i): TargetPlan => {
    const scanArgv = [FRONT_DOOR_CLI, 'scan', '--output-dir', t.outputDir, '--fake-delay-ms', String(150 + (n - i) * 120)]
    if (i === opts.failIndex) scanArgv.push('--fake-fail')
    if (i !== opts.bootIndex) return { ...t, boot: undefined, scanArgv }
    // A real detached launcher: prints a loopback origin, then idles until the harness reaps its group.
    const script = "process.stdout.write('KOVO_BENCH_READY ' + JSON.stringify({ origins: ['http://127.0.0.1:4' + '9' + '1' + '7'] }) + String.fromCharCode(10)); setInterval(() => {}, 1000)"
    return { ...t, boot: { command: [process.execPath, '-e', script], cwd: '.', env: {}, ready: 'stdout-json' }, scanArgv: [...scanArgv, '--origin', '<origin:booted>'] }
  })
  return { plan, cases }
}

type FakeCell = { start: number; end: number; origins: string[]; allowLocalLab: string | null; cassetteRecord: string | null }
const readCell = (t: TargetPlan): FakeCell => JSON.parse(readFileSync(join(t.outputDir, 'fake-cell.json'), 'utf8')) as FakeCell

function peakOverlap(cells: readonly FakeCell[]): number {
  const edges = cells.flatMap((c) => [[c.start, 1], [c.end, -1]] as const).sort((a, b) => a[0] - b[0] || a[1] - b[1])
  let cur = 0
  let peak = 0
  for (const [, d] of edges) peak = Math.max(peak, (cur += d))
  return peak
}

describe('executeRunPlan (bounded parallel front-door cells)', () => {
  test('concurrency 2 overlaps cells, caps in-flight at 2, and writes findings/report in plan order', async () => {
    const product = fakeProduct()
    const outDir = join(scratch, 'run-c2')
    const { plan, cases } = fakePlan(outDir, { bootIndex: 1 })
    const envBefore = JSON.stringify(process.env)
    const report = await executeRunPlan(plan, cases, 60, outDir, { productRoot: product, concurrency: 2 })
    assert.equal(JSON.stringify(process.env), envBefore, 'process.env is never mutated by concurrent cells')

    const cells = plan.targets.map(readCell)
    assert.equal(peakOverlap(cells), 2, 'exactly 2 cells in flight at peak')
    const findings = JSON.parse(readFileSync(join(outDir, 'findings.json'), 'utf8')) as { runs: Array<{ targetId: string; status: string }> }
    assert.deepEqual(findings.runs.map((r) => r.targetId), plan.targets.map((t) => t.targetId), 'runs in plan order')
    assert.ok(findings.runs.every((r) => r.status === 'completed'))
    assert.ok(existsSync(join(outDir, 'report.json')))
    assert.equal(report.cells.length > 0, true)

    // Per-cell isolation: each child saw only its own output dir, the scan env overlay, and no cassette leak.
    assert.equal(new Set(plan.targets.map((t) => t.outputDir)).size, 4)
    for (const c of cells) {
      assert.equal(c.allowLocalLab, '1')
      assert.equal(c.cassetteRecord, null)
    }
    assert.deepEqual(cells[1].origins, ['http://127.0.0.1:4917'], 'booted cell got its own origin')
    assert.deepEqual(cells[0].origins, [])
  })

  test('concurrency 1 is strictly serial', async () => {
    const outDir = join(scratch, 'run-c1')
    const { plan, cases } = fakePlan(outDir)
    await executeRunPlan(plan, cases, 60, outDir, { productRoot: fakeProduct(), concurrency: 1 })
    const cells = plan.targets.map(readCell)
    assert.equal(peakOverlap(cells), 1)
    for (let i = 1; i < cells.length; i++) assert.ok(cells[i].start >= cells[i - 1].end, 'cell i starts after cell i-1 ends')
  })

  test('a failing cell is recorded as error without disturbing its concurrent siblings', async () => {
    const outDir = join(scratch, 'run-fail')
    const { plan, cases } = fakePlan(outDir, { failIndex: 2 })
    await executeRunPlan(plan, cases, 60, outDir, { productRoot: fakeProduct(), concurrency: 4 })
    const findings = JSON.parse(readFileSync(join(outDir, 'findings.json'), 'utf8')) as { runs: Array<{ targetId: string; status: string }> }
    assert.deepEqual(findings.runs.map((r) => r.status), ['completed', 'completed', 'error', 'completed'])
    assert.deepEqual(findings.runs.map((r) => r.targetId), plan.targets.map((t) => t.targetId))
  })

  test('an aborted signal skips queued cells (no child spawned) and still writes ordered partial results', async () => {
    const outDir = join(scratch, 'run-abort')
    const { plan, cases } = fakePlan(outDir)
    const ac = new AbortController()
    const pending = executeRunPlan(plan, cases, 60, outDir, { productRoot: fakeProduct(), concurrency: 1, signal: ac.signal })
    // Abort while cell 0 is in flight: it finishes (the CLI handler reaps children); cells 1..3 never start.
    setTimeout(() => ac.abort(), 50)
    await pending
    const findings = JSON.parse(readFileSync(join(outDir, 'findings.json'), 'utf8')) as { runs: Array<{ targetId: string; status: string }> }
    assert.deepEqual(findings.runs.map((r) => r.targetId), plan.targets.map((t) => t.targetId))
    assert.equal(findings.runs[0].status, 'completed')
    assert.deepEqual(findings.runs.slice(1).map((r) => r.status), ['error', 'error', 'error'])
    for (const t of plan.targets.slice(1)) assert.ok(!existsSync(join(t.outputDir, 'fake-cell.json')), `${basename(t.outputDir)} never spawned`)
  })

  test('cellTag prefixes progress lines with the cell id + mode', () => {
    assert.equal(cellTag({ targetId: 'mechanism-kit:edgekit:clean', mode: 'agentic' }), 'mechanism-kit:edgekit:clean agentic')
  })
})
