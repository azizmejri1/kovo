/**
 * VELOCITY c — shared-process fast-test batching + affected-first ordering
 * (`scripts/lib/fast-test-batches.mjs`, `scripts/run-fast-tests.sh`).
 *
 *  1. Classification: quarantined / heavy-path / slow / process-global-mutating files stay
 *     process-isolated; pure files (including unseeded new files) and module-scope constant env
 *     profiles batch.
 *  2. Planning: chunks of <= N, env-profile segregation, batchSize=0 disables batching, affected
 *     files sort to the very front.
 *  3. Attribution: a real batched `node --test --test-isolation=none` child is split back into
 *     per-file TAP whose parsed cases equal each file's isolated run; truncated/mismatched streams
 *     are rejected (null).
 *  4. Runner e2e: a batch with hidden cross-file state interference is re-run file-by-file isolated,
 *     the run passes with exact case counts, and the interference is reported; batching off yields
 *     identical counts; low timing-seed coverage warns (never fails).
 *  5. `--shard k/N` packing: greedy longest-first over the seed is an exact disjoint partition of all
 *     files, floor/ceil count- and stratum-balanced, input-order independent, and beats round-robin.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { buildHermeticNodeTestArgs, parseTapOutput } from '../scripts/runtime-profile.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const HELPER_PATH = join(REPO_ROOT, 'scripts/lib/fast-test-batches.mjs')
const RUN_FAST_TESTS_SH = join(REPO_ROOT, 'scripts/run-fast-tests.sh')

interface FileClass {
  mode: 'batch' | 'isolated'
  reason: string
  envProfile: string
}
interface PlannedUnit {
  kind: 'batch' | 'isolated'
  files: string[]
  expectedMs: number
  affected: boolean
  envProfile?: string
}
interface BatchHelper {
  DEFAULT_FAST_TEST_BATCH_SIZE: number
  classifyFastTestFile(input: {
    file: string
    source?: string | null
    quarantined?: boolean
    seedMs?: number
    slowMs?: number
  }): FileClass
  scanGlobalMutation(source: string): string[]
  resolveBatchSize(raw: unknown): number
  planFastTestUnits(input: {
    files: string[]
    classOf: (file: string) => { mode: 'batch' | 'isolated'; envProfile?: string }
    expectedMs: (file: string) => number
    batchSize: number
    budgetMs?: number
    affected?: string[]
  }): PlannedUnit[]
  detectAffectedTestFiles(changed: string[], testFiles: string[], opts?: { max?: number }): string[]
  parseBatchEventsJsonl(text: string): Array<{ file: string; ok: boolean; durationMs: number }> | null
  splitBatchTapByFile(tapText: string, events: Array<{ file: string }>): Map<string, string> | null
  seedExpectedMs(seed: Map<string, number>): (file: string) => number
  packShards(input: {
    files: string[]
    shardTotal: number
    expectedMs: (file: string) => number
    stratumOf?: (file: string) => number
  }): Array<{ files: string[]; expectedMs: number }>
}

const B = (await import(pathToFileURL(HELPER_PATH).href)) as BatchHelper

function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const PURE_SRC = "import { test } from 'node:test'\ntest('x', () => {})\n"

// ============================================================================
// 1. Classification
// ============================================================================

test('classify: quarantined, heavy-path, and slow files stay process-isolated; unknown-seed pure files batch', () => {
  const base = { source: PURE_SRC, seedMs: 400 }
  assert.equal(B.classifyFastTestFile({ ...base, file: 'tests/a.test.ts', quarantined: true }).reason, 'quarantined')
  for (const file of [
    'tests/e2e-foo.test.ts',
    'tests/playwright-x.test.ts',
    'tests/sim/foo.test.ts',
    'tests/perf-budget.test.ts',
    'tests/ux-shell.test.ts',
    'tests/ui-modal.test.ts',
    'tests/r3-gate-speedups.test.ts',
    'tests/r3-10-x.test.ts',
    'tests/v4-m4-surface.test.ts',
    'tests/v6-auth-flow.test.ts',
  ]) {
    const c = B.classifyFastTestFile({ ...base, file })
    assert.equal(c.mode, 'isolated', file)
    assert.match(c.reason, /^path:/, file)
  }
  assert.match(B.classifyFastTestFile({ ...base, file: 'tests/a.test.ts', seedMs: 2600 }).reason, /^slow:/)
  assert.deepEqual(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: PURE_SRC }), { mode: 'batch', reason: 'pure', envProfile: '' })
  assert.equal(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: null, seedMs: 100 }).reason, 'unreadable')
  assert.deepEqual(B.classifyFastTestFile({ ...base, file: 'tests/a.test.ts' }), {
    mode: 'batch',
    reason: 'pure',
    envProfile: '',
  })
})

test('classify: process-global mutation (env, cwd, exit, listeners, globals, console, mocks, root hooks) isolates', () => {
  const cases: Array<[string, string]> = [
    ["test('x', () => { process.env.FOO = 'bar' })", 'process.env-assign'],
    ["test('x', () => { process.env['FOO'] = 'bar' })", 'process.env-assign'],
    ["test('x', () => { delete process.env.FOO })", 'process.env-delete'],
    ['Object.assign(process.env, { A: "1" })', 'process.env-assign-object'],
    ["test('x', () => { process.chdir('/tmp') })", 'process.chdir'],
    ['process.exitCode = 1', 'process.exit'],
    ["process.on('unhandledRejection', () => {})", 'process.listeners'],
    ['globalThis.fetch = async () => new Response()', 'globalThis-assign'],
    ['console.log = () => {}', 'console-assign'],
    ['Date.now = () => 0', 'builtin-static-assign'],
    ["mock.method(globalThis, 'fetch')", 'global-mock'],
    ["mock.timers.enable({ apis: ['Date'] })", 'global-mock'],
    ['beforeEach(() => {})', 'root-hook'],
    ['after(() => cleanup())', 'root-hook'],
    ['const t0 = performance.now()', 'timing-sensitive'],
    ["test.only('x', () => {})", 'test-only'],
  ]
  for (const [snippet, id] of cases) {
    const source = `import { test } from 'node:test'\n${snippet}\n`
    const c = B.classifyFastTestFile({ file: 'tests/a.test.ts', source, seedMs: 100 })
    assert.equal(c.mode, 'isolated', snippet)
    assert.ok(B.scanGlobalMutation(source).includes(id), `${snippet} -> ${id} (got ${B.scanGlobalMutation(source)})`)
  }
  // Suite-scoped hooks and reads of process.env are batch-safe.
  const scoped = "import { describe, test, beforeEach } from 'node:test'\nconst d = process.env.KOVO_DATA_DIR\ndescribe('s', () => {\n  beforeEach(() => {})\n  test('x', () => { if (process.env.X === '1') return })\n})\n"
  assert.equal(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: scoped, seedMs: 100 }).mode, 'batch')
})

test('classify: module-scope constant env writes form an env profile; conflicting/in-test writes isolate', () => {
  const lab = `process.env.KOVO_ALLOW_LOCAL_LAB = '1'\nprocess.env.KOVO_ALLOW_LOCAL_MODEL ??= '1'\n${PURE_SRC}`
  assert.deepEqual(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: lab, seedMs: 100 }), {
    mode: 'batch',
    reason: 'env-profile',
    envProfile: 'KOVO_ALLOW_LOCAL_LAB=1,KOVO_ALLOW_LOCAL_MODEL=1',
  })
  const conflict = `process.env.K = '1'\nprocess.env.K = '2'\n${PURE_SRC}`
  assert.equal(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: conflict, seedMs: 100 }).reason, 'global:env-profile-conflict')
  const mixed = `process.env.KOVO_ALLOW_LOCAL_LAB = '1'\ntest('y', () => { process.env.OTHER = 'x' })\n${PURE_SRC}`
  assert.equal(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: mixed, seedMs: 100 }).mode, 'isolated')
  const dynamic = `process.env.KOVO_DATA_DIR = mkdtempSync('x')\n${PURE_SRC}`
  assert.equal(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: dynamic, seedMs: 100 }).mode, 'isolated')
})

// ============================================================================
// 2. Planning + affected-first
// ============================================================================

test('plan: pure files batch into chunks of <= N, isolated files stay single, batchSize=0 disables batching', () => {
  const files = Array.from({ length: 40 }, (_, i) => `tests/p${String(i).padStart(2, '0')}.test.ts`)
  const iso = new Set(['tests/p03.test.ts', 'tests/p17.test.ts'])
  const classOf = (f: string) => ({ mode: iso.has(f) ? ('isolated' as const) : ('batch' as const), envProfile: '' })
  const units = B.planFastTestUnits({ files, classOf, expectedMs: () => 100, batchSize: 16, budgetMs: 1e9 })
  const batches = units.filter(u => u.kind === 'batch')
  const singles = units.filter(u => u.kind === 'isolated')
  assert.deepEqual(singles.map(u => u.files[0]).sort(), [...iso].sort())
  assert.equal(batches.length, 3)
  assert.ok(batches.every(u => u.files.length >= 2 && u.files.length <= 16))
  // Zero coverage loss: every file appears exactly once.
  const all = units.flatMap(u => u.files).sort()
  assert.deepEqual(all, [...files].sort())

  const off = B.planFastTestUnits({ files, classOf, expectedMs: () => 100, batchSize: 0 })
  assert.equal(off.length, files.length)
  assert.ok(off.every(u => u.kind === 'isolated' && u.files.length === 1))

  // Budget splits long batches; a 1-file remainder runs isolated.
  const budgeted = B.planFastTestUnits({ files: files.slice(0, 5), classOf: () => ({ mode: 'batch' }), expectedMs: () => 1000, batchSize: 16, budgetMs: 2000 })
  assert.deepEqual(budgeted.map(u => u.files.length).sort(), [1, 2, 2])
  assert.equal(budgeted.find(u => u.files.length === 1)?.kind, 'isolated')
})

test('plan: env profiles never share a batch; LPT order; affected units go to the very front', () => {
  const files = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts', 'tests/d.test.ts', 'tests/slow.test.ts']
  const profile: Record<string, string> = { 'tests/a.test.ts': '', 'tests/b.test.ts': '', 'tests/c.test.ts': 'K=1', 'tests/d.test.ts': 'K=1' }
  const classOf = (f: string) => (f in profile ? { mode: 'batch' as const, envProfile: profile[f] } : { mode: 'isolated' as const })
  const ms = (f: string) => (f === 'tests/slow.test.ts' ? 5000 : 100)
  const units = B.planFastTestUnits({ files, classOf, expectedMs: ms, batchSize: 16 })
  assert.equal(units[0].files[0], 'tests/slow.test.ts', 'LPT: slowest unit first')
  const batches = units.filter(u => u.kind === 'batch')
  assert.deepEqual(batches.map(u => u.files).sort(), [['tests/a.test.ts', 'tests/b.test.ts'], ['tests/c.test.ts', 'tests/d.test.ts']])

  const withAffected = B.planFastTestUnits({ files, classOf, expectedMs: ms, batchSize: 16, affected: ['tests/d.test.ts', 'tests/b.test.ts'] })
  assert.ok(withAffected[0].affected && withAffected[1].affected, 'affected units first, ahead of the slow LPT head')
  assert.deepEqual(withAffected.filter(u => u.affected).flatMap(u => u.files).sort(), ['tests/b.test.ts', 'tests/d.test.ts'])
  assert.equal(withAffected[2].files[0], 'tests/slow.test.ts')
  assert.deepEqual(withAffected.flatMap(u => u.files).sort(), [...files].sort())
})

test('affected-first: direct test edits, changed-file stems, and directories map to test files (generic names ignored)', () => {
  const testFiles = [
    'tests/foo-bar.test.ts',
    'tests/foo-bar-extra.test.ts',
    'tests/planner-core.test.ts',
    'tests/unrelated.test.ts',
    'tests/index-misc.test.ts',
  ]
  const affected = B.detectAffectedTestFiles(
    ['tests/unrelated.test.ts', 'src/server/foo-bar.ts', 'src/server/planner/state.ts', 'src/server/index.ts', 'README.md'],
    testFiles,
  )
  assert.equal(affected[0], 'tests/unrelated.test.ts', 'direct test edits rank first')
  assert.deepEqual(new Set(affected), new Set(['tests/unrelated.test.ts', 'tests/foo-bar.test.ts', 'tests/foo-bar-extra.test.ts', 'tests/planner-core.test.ts']))
  assert.ok(!affected.includes('tests/index-misc.test.ts'), 'generic stem "index" must not match')
  assert.equal(B.detectAffectedTestFiles(['src/server/foo-bar.ts'], testFiles, { max: 1 }).length, 1)
  assert.deepEqual(B.detectAffectedTestFiles([], testFiles), [])
})

test('resolveBatchSize: default, explicit, disable, and clamp', () => {
  assert.equal(B.resolveBatchSize(''), B.DEFAULT_FAST_TEST_BATCH_SIZE)
  assert.equal(B.resolveBatchSize(undefined), B.DEFAULT_FAST_TEST_BATCH_SIZE)
  assert.equal(B.resolveBatchSize('12'), 12)
  assert.equal(B.resolveBatchSize('0'), 0)
  assert.equal(B.resolveBatchSize('1'), 0)
  assert.equal(B.resolveBatchSize('off'), 0)
  assert.equal(B.resolveBatchSize('9999'), 64)
  assert.equal(B.resolveBatchSize('nope'), B.DEFAULT_FAST_TEST_BATCH_SIZE)
})

// ============================================================================
// 3. Per-file attribution from a real batched child
// ============================================================================

const FILE_A = [
  "import { describe, test } from 'node:test'",
  "describe('suite A', () => {",
  "  test('a1', () => {})",
  "  test('a2 # hash', () => {})",
  '})',
  "test('a top', () => {})",
  '',
].join('\n')
const FILE_B = [
  "import { test } from 'node:test'",
  "test('b skip', t => { t.skip() })",
  "test('b parent', async t => {",
  "  await t.test('b child', () => {})",
  '})',
  '',
].join('\n')

function runChild(dir: string, files: string[], withEvents: boolean) {
  const tapPath = join(dir, `${files.length}-${withEvents}.tap`)
  const evPath = join(dir, `${files.length}-${withEvents}.jsonl`)
  const extra = ['--test-force-exit', `--test-reporter-destination=${tapPath}`]
  if (withEvents) extra.push(`--test-reporter=${HELPER_PATH}`, `--test-reporter-destination=${evPath}`)
  const args = [...buildHermeticNodeTestArgs(files[0], extra), ...files.slice(1)]
  // Drop NODE_TEST_CONTEXT so the nested `node --test` writes its own reporter destinations.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k !== 'NODE_TEST_CONTEXT'))
  const res = spawnSync(process.execPath, args, { cwd: dir, env, encoding: 'utf8', timeout: 30_000 })
  assert.equal(res.status, 0, res.stderr)
  return { tap: readFileSync(tapPath, 'utf8'), events: withEvents ? readFileSync(evPath, 'utf8') : '' }
}

test('attribution: batched TAP splits into per-file segments whose cases equal isolated runs', t => {
  // Node reports realpaths in reporter events; hermetic TMPDIRs are often reached through a symlink.
  const dir = realpathSync(makeTempDir(t, 'kvel-attr-'))
  const a = join(dir, 'a.test.ts')
  const b = join(dir, 'b.test.ts')
  writeFileSync(a, FILE_A)
  writeFileSync(b, FILE_B)
  const batched = runChild(dir, [a, b], true)
  const events = B.parseBatchEventsJsonl(batched.events)
  assert.ok(events)
  assert.deepEqual(events.map(e => e.file), [a, a, b, b])
  const segs: Map<string, string> | null = B.splitBatchTapByFile(batched.tap, events)
  assert.ok(segs, 'segmentation must succeed')
  for (const file of [a, b]) {
    const iso: string[][] = parseTapOutput(runChild(dir, [file], false).tap).cases.map(c => [c.name, c.status])
    const seg: string = segs.get(file) ?? ''
    const fromBatch: string[][] = parseTapOutput(seg).cases.map(c => [c.name, c.status])
    assert.deepEqual(fromBatch, iso, `per-file cases for ${file}`)
    assert.ok(iso.length > 0)
  }
  // Truncated stream (no final plan) or event-count mismatch → reject.
  assert.equal(B.splitBatchTapByFile(batched.tap.replace(/^1\.\.\d+$/m, ''), events), null)
  assert.equal(B.splitBatchTapByFile(batched.tap, events.slice(1)), null)
  assert.equal(B.parseBatchEventsJsonl('{not json'), null)
})

// ============================================================================
// 4. Runner end-to-end: fallback on interference, exact counts, batching off parity
// ============================================================================

function runRunner(testsDir: string, extraEnv: Record<string, string>) {
  const res = spawnSync('bash', [RUN_FAST_TESTS_SH, '--suites-only', '--json', '--jobs', '2', '--tests-dir', testsDir], {
    cwd: REPO_ROOT,
    env: { ...process.env, KOVO_FAST_TEST_TIMINGS: '0', KOVO_AFFECTED_FIRST: '0', ...extraEnv },
    encoding: 'utf8',
    timeout: 90_000,
  })
  let parsed: any = null
  try {
    parsed = JSON.parse(res.stdout)
  } catch {
    parsed = null
  }
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr, parsed }
}

test('runner e2e: interfering batch is re-run file-by-file isolated with exact counts; batching off matches', t => {
  const root = makeTempDir(t, 'kvel-e2e-')
  mkdirSync(join(root, 'real-tests'))
  // Reach the tests dir through a symlink: attribution must still match Node's realpath'd files.
  const testsDir = join(root, 'tests')
  symlinkSync(join(root, 'real-tests'), testsDir)
  // Shared module state: p1 mutates it, p2 assumes a fresh process (passes isolated, fails batched).
  writeFileSync(join(testsDir, 'shared-state.mjs'), 'export const state = { touched: 0 }\n')
  writeFileSync(
    join(testsDir, 'p1-mutator.test.ts'),
    "import { test } from 'node:test'\nimport { state } from './shared-state.mjs'\ntest('p1 mutates', () => { state.touched += 1 })\n",
  )
  writeFileSync(
    join(testsDir, 'p2-victim.test.ts'),
    "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\nimport { state } from './shared-state.mjs'\ntest('p2 expects fresh state', () => { assert.equal(state.touched, 0) })\n",
  )
  writeFileSync(join(testsDir, 'p3-pure.test.ts'), FILE_A)
  writeFileSync(join(testsDir, 'p4-pure.test.ts'), FILE_B)
  writeFileSync(join(testsDir, 'p5-pure.test.ts'), "import { test } from 'node:test'\ntest('p5', () => {})\n")
  writeFileSync(join(testsDir, 'q-env.test.ts'), "import { test } from 'node:test'\ntest('q', () => { process.env.Q = '1' })\n")
  const seed = join(root, 'seed.json')
  const files = Object.fromEntries(
    ['p1-mutator', 'p2-victim', 'p3-pure', 'p4-pure', 'p5-pure', 'q-env'].map(n => [`tests/${n}.test.ts`, 100]),
  )
  writeFileSync(seed, JSON.stringify({ version: 1, files }))

  const batched = runRunner(testsDir, { KOVO_FAST_TEST_BATCH_SEED: seed, KOVO_FAST_TEST_BATCH_SIZE: '8' })
  assert.equal(batched.status, 0, `${batched.stdout}\n${batched.stderr}`)
  const r = batched.parsed
  assert.ok(r, batched.stdout)
  assert.equal(r.ok, true)
  assert.equal(r.fast, 6)
  assert.equal(r.totalFail, 0)
  assert.equal(r.batching.batches, 1)
  assert.equal(r.batching.plannedBatchedFiles, 5)
  assert.equal(r.batching.fallbacks.length, 1, 'the interfering batch must fall back')
  assert.match(r.batching.fallbacks[0].reason, /^exit /)
  assert.deepEqual(r.batching.fallbacks[0].culprits, ['tests/p2-victim.test.ts'])
  assert.deepEqual(r.batching.interference.map((i: { file: string }) => i.file), ['tests/p2-victim.test.ts'])
  const modes = Object.fromEntries(r.files.map((f: { file: string; mode: string }) => [f.file, f.mode]))
  assert.equal(modes['tests/q-env.test.ts'], 'isolated')
  assert.equal(modes['tests/p2-victim.test.ts'], 'batch-fallback')

  const off = runRunner(testsDir, { KOVO_FAST_TEST_BATCH_SEED: seed, KOVO_FAST_TEST_BATCH_SIZE: '0' })
  assert.equal(off.status, 0, `${off.stdout}\n${off.stderr}`)
  assert.equal(off.parsed.batching.batches, 0)
  assert.equal(off.parsed.totalTests, r.totalTests, 'zero dropped cases vs isolated')
  assert.equal(off.parsed.totalPass, r.totalPass)
  const perFile = (res: any) => Object.fromEntries(res.files.map((f: { file: string; tests: number }) => [f.file, f.tests]))
  assert.deepEqual(perFile(off.parsed), perFile(r))

  // Clean batch (no interference): files report mode=batch with exact per-file counts.
  rmSync(join(testsDir, 'p1-mutator.test.ts'))
  delete files['tests/p1-mutator.test.ts']
  writeFileSync(seed, JSON.stringify({ version: 1, files }))
  const clean = runRunner(testsDir, { KOVO_FAST_TEST_BATCH_SEED: seed, KOVO_FAST_TEST_BATCH_SIZE: '8' })
  assert.equal(clean.status, 0, `${clean.stdout}\n${clean.stderr}`)
  assert.equal(clean.parsed.batching.fallbacks.length, 0)
  assert.equal(clean.parsed.batching.batchedFiles, 4)
  const cleanFiles = Object.fromEntries(clean.parsed.files.map((f: { file: string; tests: number; mode: string }) => [f.file, f]))
  assert.equal(cleanFiles['tests/p3-pure.test.ts'].mode, 'batch')
  assert.equal(cleanFiles['tests/p3-pure.test.ts'].tests, 3)
  assert.equal(cleanFiles['tests/p4-pure.test.ts'].tests, 2)

  // Seed coverage: full coverage is silent; < 80% warns on stderr but never fails the run.
  assert.doesNotMatch(clean.stderr, /WARN: timing seed covers/)
  writeFileSync(seed, JSON.stringify({ version: 1, files: { 'tests/p3-pure.test.ts': 100 } }))
  const sparse = runRunner(testsDir, { KOVO_FAST_TEST_BATCH_SEED: seed, KOVO_FAST_TEST_BATCH_SIZE: '0' })
  assert.equal(sparse.status, 0, `${sparse.stdout}\n${sparse.stderr}`)
  assert.match(sparse.stderr, /WARN: timing seed covers 1\/5 selected-mode files \(20% < 80%\)/)
})

// ============================================================================
// 5. --shard k/N: deterministic greedy longest-first packing
// ============================================================================

function assertExactPartition(all: string[], shards: Array<{ files: string[] }>, label: string) {
  const seen = new Map<string, number>()
  for (const s of shards) for (const f of s.files) seen.set(f, (seen.get(f) ?? 0) + 1)
  const dupes = [...seen].filter(([, n]) => n > 1).map(([f]) => f)
  assert.deepEqual(dupes, [], `${label}: files on more than one shard`)
  assert.deepEqual([...seen.keys()].sort(), [...new Set(all)].sort(), `${label}: union must equal every file`)
}

const spread = (counts: number[]) => Math.max(...counts) - Math.min(...counts)

test('shards: synthetic skew — exact partition, balanced counts, and lower max load than round-robin', () => {
  // Heavy files sit at every 5th alphabetical slot, so round-robin over 5 shards stacks all on shard 1.
  const files = Array.from({ length: 60 }, (_, i) => `tests/f${String(i).padStart(2, '0')}.test.ts`)
  const ms = (f: string) => (Number(f.slice(7, 9)) % 5 === 0 ? 9000 : 300)
  const shards = B.packShards({ files, shardTotal: 5, expectedMs: ms })
  assertExactPartition(files, shards, 'synthetic')
  assert.equal(spread(shards.map(s => s.files.length)), 0)
  const rrMax = Math.max(...[0, 1, 2, 3, 4].map(k => files.filter((_, i) => i % 5 === k).reduce((n, f) => n + ms(f), 0)))
  const packedMax = Math.max(...shards.map(s => s.expectedMs))
  assert.ok(packedMax < rrMax, `packed max ${packedMax} must beat round-robin max ${rrMax}`)
  const total = files.reduce((n, f) => n + ms(f), 0)
  assert.ok(packedMax <= total / 5 + 9000, 'LPT bound: average + largest item')
  for (const s of shards) assert.equal(s.expectedMs, s.files.reduce((n, f) => n + ms(f), 0))
  const loads = shards.map(s => s.expectedMs)
  assert.deepEqual(loads, [...loads].sort((a, b) => b - a), 'heaviest first: shard N is the lightest')
  assert.deepEqual(B.packShards({ files: [...files].reverse(), shardTotal: 5, expectedMs: ms }), shards, 'order independent')
  assert.deepEqual(B.packShards({ files: [], shardTotal: 3, expectedMs: ms }).map(s => s.files), [[], [], []])
  assert.throws(() => B.packShards({ files, shardTotal: 0, expectedMs: ms }), /invalid shardTotal/)
  const unknown = B.seedExpectedMs(new Map([['a', 100], ['b', 300], ['c', 900]]))
  assert.equal(unknown('a'), 100)
  assert.equal(unknown('zzz'), 300, 'unseeded files are estimated at the seed median')
})

test('shards: real corpus + checked-in seed — exact disjoint, count- and UI-stratum-balanced for N=1..8', () => {
  const files: string[] = []
  for (const dir of ['tests', 'tests/sim', 'tests/kernel-prop', 'tests/chaos', 'tests/ui']) {
    for (const n of readdirSync(join(REPO_ROOT, dir))) if (n.endsWith('.test.ts')) files.push(`${dir}/${n}`)
  }
  const seedJson = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/fast-test-timings.json'), 'utf8'))
  const ms = B.seedExpectedMs(new Map(Object.entries(seedJson.files as Record<string, number>)))
  const uiRe = /^tests\/(?:ux|fix)-[^/]+\.test\.ts$/
  const stratumOf = (f: string) => (uiRe.test(f) ? 0 : 1)
  for (let n = 1; n <= 8; n += 1) {
    const shards = B.packShards({ files, shardTotal: n, expectedMs: ms, stratumOf })
    assert.equal(shards.length, n)
    assertExactPartition(files, shards, `N=${n}`)
    assert.ok(spread(shards.map(s => s.files.length)) <= 1, `N=${n}: file counts within 1`)
    assert.ok(spread(shards.map(s => s.files.filter(f => uiRe.test(f)).length)) <= 1, `N=${n}: ux-/fix- within 1`)
    assert.equal(Math.min(...shards.map(s => s.expectedMs)), shards[n - 1].expectedMs, `N=${n}: last shard lightest`)
    const shuffled = [...files].sort((a, b) => b.localeCompare(a))
    assert.deepEqual(B.packShards({ files: shuffled, shardTotal: n, expectedMs: ms, stratumOf }), shards)
  }
})
