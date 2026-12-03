/**
 * Benchmark sprawl ratchet (`scripts/check-bench-sprawl.ts`): new or resurrected `benchmarks/*` dirs and new
 * `scripts/benchmark-*` runners fail closed; deleting legacy suites/runners passes; synthetic repos pass.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  BENCH_SUPPORT_DIRS,
  CANONICAL_BENCH_SUITES,
  LEGACY_BENCH_SUITES,
  LEGACY_BENCHMARK_RUNNERS,
  RETIRED_BENCH_SUITES,
  RETIRED_BENCHMARK_RUNNERS,
  checkBenchSprawl,
  main,
} from '../scripts/check-bench-sprawl.ts'
import { parseStaticCheckSpecs, specId, supportsInProcess } from '../scripts/run-static-checks.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

function tempRepo(t: { after: (fn: () => void) => void }, opts: { dirs?: readonly string[]; runners?: readonly string[]; noBenchmarks?: boolean } = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'bench-sprawl-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'scripts'))
  writeFileSync(join(root, 'scripts', 'kovo-bench.ts'), 'export {}\n')
  for (const r of opts.runners ?? LEGACY_BENCHMARK_RUNNERS) writeFileSync(join(root, 'scripts', r), 'export {}\n')
  if (!opts.noBenchmarks) {
    mkdirSync(join(root, 'benchmarks'))
    writeFileSync(join(root, 'benchmarks', 'CHANGELOG.md'), '# changelog\n')
    for (const d of opts.dirs ?? [...CANONICAL_BENCH_SUITES, ...BENCH_SUPPORT_DIRS, ...LEGACY_BENCH_SUITES]) mkdirSync(join(root, 'benchmarks', d))
  }
  return root
}

test('canonical suites + support dirs + legacy suites/runners pass', t => {
  const r = checkBenchSprawl(tempRepo(t))
  assert.equal(r.ok, true, JSON.stringify(r.violations))
  assert.equal(r.legacyBenchDirsRemaining, LEGACY_BENCH_SUITES.length)
  assert.equal(r.legacyRunnersRemaining, LEGACY_BENCHMARK_RUNNERS.length)
})

test('an unapproved new benchmarks/ suite dir fails closed', t => {
  const root = tempRepo(t)
  mkdirSync(join(root, 'benchmarks', 'new-toy-suite'))
  const r = checkBenchSprawl(root)
  assert.equal(r.ok, false)
  assert.deepEqual(r.violations.map(v => [v.code, v.path]), [['unapproved_bench_dir', 'benchmarks/new-toy-suite']])
})

test('resurrected retired suites (multihop-saas, realism-suite, reason-bench, xben-25) fail closed as retired', t => {
  assert.ok(RETIRED_BENCH_SUITES.includes('multihop-saas'), 'Benchmarks v2 P2 retired multihop-saas')
  for (const retired of RETIRED_BENCH_SUITES) {
    const root = tempRepo(t)
    mkdirSync(join(root, 'benchmarks', retired))
    const r = checkBenchSprawl(root)
    assert.equal(r.ok, false, retired)
    assert.deepEqual(r.violations.map(v => [v.code, v.path]), [['unapproved_bench_dir', `benchmarks/${retired}`]])
    assert.match(r.violations[0]!.detail, /^retired benchmark suite/)
  }
})

test('resurrected retired runner (benchmark-multihop) fails closed as retired, including extension swaps', t => {
  assert.ok(RETIRED_BENCHMARK_RUNNERS.includes('benchmark-multihop.ts'), 'Benchmarks v2 P2 retired benchmark-multihop.ts')
  for (const name of ['benchmark-multihop.ts', 'benchmark-multihop.mjs']) {
    const root = tempRepo(t)
    writeFileSync(join(root, 'scripts', name), 'export {}\n')
    const r = checkBenchSprawl(root)
    assert.equal(r.ok, false, name)
    assert.deepEqual(r.violations.map(v => [v.code, v.path]), [['unapproved_benchmark_runner', `scripts/${name}`]])
    assert.match(r.violations[0]!.detail, /^retired benchmark runner/)
  }
})

test('retired lockout lists never overlap the allowed suite/runner lists', () => {
  const allowedDirs = new Set([...CANONICAL_BENCH_SUITES, ...BENCH_SUPPORT_DIRS, ...LEGACY_BENCH_SUITES])
  assert.deepEqual(RETIRED_BENCH_SUITES.filter(d => allowedDirs.has(d)), [])
  assert.deepEqual(RETIRED_BENCHMARK_RUNNERS.filter(r => LEGACY_BENCHMARK_RUNNERS.includes(r)), [])
})

test('the real repo has retired multihop-saas and benchmark-multihop.ts', () => {
  const r = checkBenchSprawl()
  assert.ok(!r.benchDirs.includes('multihop-saas'))
  assert.ok(!r.runners.some(n => n.startsWith('benchmark-multihop.')))
})

test('an unapproved scripts/benchmark-*.ts runner fails closed (and extension swaps do not dodge it)', t => {
  for (const name of ['benchmark-toy.ts', 'benchmark-toy.mjs']) {
    const root = tempRepo(t)
    writeFileSync(join(root, 'scripts', name), 'export {}\n')
    const r = checkBenchSprawl(root)
    assert.equal(r.ok, false, name)
    assert.deepEqual(r.violations.map(v => [v.code, v.path]), [['unapproved_benchmark_runner', `scripts/${name}`]])
  }
})

test('deleting a legacy suite (realistic-bench) or legacy runner passes', t => {
  const dirs = [...CANONICAL_BENCH_SUITES, ...BENCH_SUPPORT_DIRS, ...LEGACY_BENCH_SUITES.filter(d => d !== 'realistic-bench')]
  const runners = LEGACY_BENCHMARK_RUNNERS.filter(r => r !== 'benchmark-realistic-matrix.ts')
  const r = checkBenchSprawl(tempRepo(t, { dirs, runners }))
  assert.equal(r.ok, true, JSON.stringify(r.violations))
  assert.equal(r.legacyBenchDirsRemaining, LEGACY_BENCH_SUITES.length - 1)
  assert.equal(r.legacyRunnersRemaining, LEGACY_BENCHMARK_RUNNERS.length - 1)
  // Everything legacy gone is the end state, and also passes.
  assert.equal(checkBenchSprawl(tempRepo(t, { dirs: CANONICAL_BENCH_SUITES, runners: [] })).ok, true)
})

test('synthetic repo without benchmarks/ (or scripts/) passes', t => {
  assert.equal(checkBenchSprawl(tempRepo(t, { noBenchmarks: true })).ok, true)
  const empty = mkdtempSync(join(tmpdir(), 'bench-sprawl-empty-'))
  t.after(() => rmSync(empty, { recursive: true, force: true }))
  assert.equal(checkBenchSprawl(empty).ok, true)
})

test('main() returns an exit code (never exits) and the real repo passes', async t => {
  const root = tempRepo(t)
  mkdirSync(join(root, 'benchmarks', 'new-toy-suite'))
  const logs: string[] = []
  const orig = console.log
  console.log = (...a: unknown[]) => { logs.push(a.join(' ')) }
  try {
    assert.equal(await main(['--root', root]), 1)
    assert.equal(await main([]), 0)
  } finally {
    console.log = orig
  }
  assert.match(logs[0]!, /^bench-sprawl FAIL /)
  assert.match(logs[1]!, /^bench-sprawl PASS /)
})

test('worker-gate registers the sprawl ratchet as an in-process static check', () => {
  const res = spawnSync('bash', [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-static-checks'], { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 })
  assert.equal(res.status, 0, res.stderr)
  const spec = parseStaticCheckSpecs(res.stdout).find(s => specId(s) === 'check-bench-sprawl')
  assert.ok(spec, 'check-bench-sprawl must be registered in worker-gate.sh')
  assert.ok(supportsInProcess(readFileSync(join(REPO_ROOT, spec.script), 'utf8')))
})
