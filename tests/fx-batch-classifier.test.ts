/**
 * fx-3 batch-by-default classifier guards (`scripts/lib/fast-test-batches.mjs`):
 *
 *  1. Unseeded pure files (new files missing from `scripts/fast-test-timings.json`) batch instead of
 *     isolating on `no-seed-timing`; a measured slow seed still isolates.
 *  2. Files whose only env writes go through `withEnv(...)` (`tests/helpers/with-env.ts`) batch as
 *     `pure`; any direct `process.env` write still isolates.
 *  3. Default batch size / budget tunables (24 files, 12s) and the planner honours them.
 *  4. `withEnv` restores the exact prior env (set, overwritten, and previously-absent keys) on
 *     dispose, after a callback throws, and after an async callback settles — the property that makes
 *     sequential shared-process batching of `withEnv` files leak-free.
 *  5. Census CLI reports the same classification the runner uses.
 *  6. Path isolation anchors on the file basename (`ui-`/`ux-` leading segment, `e2e`/`perf` whole
 *     segments), and test-context `t.mock.*` mocks batch while bare `mock.*` / module mocks isolate.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { withEnv } from './helpers/with-env.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const HELPER_PATH = join(REPO_ROOT, 'scripts/lib/fast-test-batches.mjs')

interface FileClass {
  mode: 'batch' | 'isolated'
  reason: string
  envProfile: string
}
interface BatchHelper {
  DEFAULT_FAST_TEST_BATCH_SIZE: number
  DEFAULT_BATCH_BUDGET_MS: number
  BATCH_SLOW_MS: number
  classifyFastTestFile(input: { file: string; source?: string | null; quarantined?: boolean; seedMs?: number }): FileClass
  planFastTestUnits(input: {
    files: string[]
    classOf: (file: string) => { mode: 'batch' | 'isolated'; envProfile?: string }
    expectedMs: (file: string) => number
    batchSize: number
    budgetMs?: number
  }): Array<{ kind: 'batch' | 'isolated'; files: string[]; expectedMs: number }>
}

const B = (await import(pathToFileURL(HELPER_PATH).href)) as BatchHelper

// Fixture sources are assembled from `PENV` so this suite's own text never matches the static
// env-write scanner (it must itself classify as batchable).
const PENV = ['process', 'env'].join('.')
const PURE_SRC = "import { test } from 'node:test'\ntest('x', () => {})\n"
// Assembled like PENV so this suite's own text never trips the mock scanner.
const MOCK = ['mo', 'ck'].join('')
const WITH_ENV_SRC = [
  "import { test } from 'node:test'",
  "import { withEnv } from './helpers/with-env.ts'",
  "test('scoped', () => {",
  "  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_OFFLINE: undefined })",
  '})',
  "test('callback', async t => {",
  "  await withEnv({ KOVO_DATA_DIR: '/tmp/x' }, async () => {})",
  "  const env = withEnv({ KOVO_WARM_WORKERS: '0' })",
  '  t.after(() => env[Symbol.dispose]())',
  '})',
  '',
].join('\n')

test('classify: unseeded pure files batch; measured slow seeds still isolate', () => {
  assert.deepEqual(B.classifyFastTestFile({ file: 'tests/new.test.ts', source: PURE_SRC }), {
    mode: 'batch',
    reason: 'pure',
    envProfile: '',
  })
  assert.equal(B.classifyFastTestFile({ file: 'tests/new.test.ts', source: PURE_SRC, seedMs: Number.NaN }).mode, 'batch')
  assert.match(B.classifyFastTestFile({ file: 'tests/new.test.ts', source: PURE_SRC, seedMs: B.BATCH_SLOW_MS + 1 }).reason, /^slow:/)
  // Unseeded files are still subject to every other isolation rule.
  assert.equal(B.classifyFastTestFile({ file: 'tests/new.test.ts', source: PURE_SRC, quarantined: true }).reason, 'quarantined')
  assert.match(B.classifyFastTestFile({ file: 'tests/ui-new.test.ts', source: PURE_SRC }).reason, /^path:/)
  assert.equal(B.classifyFastTestFile({ file: 'tests/new.test.ts', source: null }).reason, 'unreadable')
  const envWrite = `import { test } from 'node:test'\ntest('x', () => { ${PENV}.KOVO_X = '1' })\n`
  assert.equal(B.classifyFastTestFile({ file: 'tests/new.test.ts', source: envWrite }).reason, 'global:process.env-assign')
})

test('classify: withEnv-only env overrides batch as pure; direct env writes still isolate', () => {
  for (const seedMs of [undefined, 300]) {
    assert.deepEqual(B.classifyFastTestFile({ file: 'tests/with-env-user.test.ts', source: WITH_ENV_SRC, seedMs }), {
      mode: 'batch',
      reason: 'pure',
      envProfile: '',
    })
  }
  const mixed = `${WITH_ENV_SRC}test('raw', () => { delete ${PENV}.KOVO_OFFLINE })\n`
  assert.equal(B.classifyFastTestFile({ file: 'tests/with-env-user.test.ts', source: mixed, seedMs: 300 }).mode, 'isolated')
  const localHelper = `${WITH_ENV_SRC}function setEnv(k: string, v: string) { ${PENV}[k] = v }\n`
  assert.equal(
    B.classifyFastTestFile({ file: 'tests/with-env-user.test.ts', source: localHelper, seedMs: 300 }).reason,
    'global:process.env-assign',
  )
  // A module-scope constant profile combined with withEnv keeps its profile bucket.
  const profiled = `${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'\n${WITH_ENV_SRC}`
  assert.deepEqual(B.classifyFastTestFile({ file: 'tests/with-env-user.test.ts', source: profiled, seedMs: 300 }), {
    mode: 'batch',
    reason: 'env-profile',
    envProfile: 'KOVO_ALLOW_LOCAL_LAB=1',
  })
})

test('plan: default batch tunables (24 files / 12s budget) pack batches accordingly', () => {
  assert.equal(B.DEFAULT_FAST_TEST_BATCH_SIZE, 24)
  assert.equal(B.DEFAULT_BATCH_BUDGET_MS, 12_000)
  const files = Array.from({ length: 48 }, (_, i) => `tests/p${String(i).padStart(2, '0')}.test.ts`)
  const units = B.planFastTestUnits({
    files,
    classOf: () => ({ mode: 'batch' }),
    expectedMs: () => 400,
    batchSize: B.DEFAULT_FAST_TEST_BATCH_SIZE,
  })
  assert.equal(units.length, 2)
  for (const u of units) {
    assert.equal(u.kind, 'batch')
    assert.equal(u.files.length, 24)
    assert.ok(u.expectedMs <= B.DEFAULT_BATCH_BUDGET_MS)
  }
  // The budget still splits a bin whose summed seed time would exceed 12s.
  const heavy = B.planFastTestUnits({
    files: files.slice(0, 24),
    classOf: () => ({ mode: 'batch' }),
    expectedMs: () => 1_000,
    batchSize: B.DEFAULT_FAST_TEST_BATCH_SIZE,
  })
  assert.ok(heavy.every(u => u.expectedMs <= B.DEFAULT_BATCH_BUDGET_MS))
  assert.equal(heavy.reduce((n, u) => n + u.files.length, 0), 24)
})

test('withEnv: restores exact prior env on dispose, on throw, and after async settle', async () => {
  const KEY_SET = 'KOVO_FX3_PROBE_SET'
  const KEY_ABSENT = 'KOVO_FX3_PROBE_ABSENT'
  const outer = withEnv({ [KEY_SET]: 'outer', [KEY_ABSENT]: undefined })
  try {
    {
      using _env = withEnv({ [KEY_SET]: 'inner', [KEY_ABSENT]: 'present' })
      assert.equal(process.env[KEY_SET], 'inner')
      assert.equal(process.env[KEY_ABSENT], 'present')
    }
    assert.equal(process.env[KEY_SET], 'outer')
    assert.equal(Object.hasOwn(process.env, KEY_ABSENT), false, 'previously-absent key is deleted, not set to ""')

    assert.throws(() => withEnv({ [KEY_SET]: 'boom' }, () => { throw new Error('expected') }), /expected/)
    assert.equal(process.env[KEY_SET], 'outer')

    const seen = await withEnv({ [KEY_SET]: undefined }, async () => {
      await new Promise(r => setTimeout(r, 1))
      return process.env[KEY_SET]
    })
    assert.equal(seen, undefined)
    assert.equal(process.env[KEY_SET], 'outer')
    await assert.rejects(withEnv({ [KEY_SET]: 'async-boom' }, async () => { throw new Error('async expected') }), /async expected/)
    assert.equal(process.env[KEY_SET], 'outer')
  } finally {
    outer[Symbol.dispose]()
  }
  assert.equal(Object.hasOwn(process.env, KEY_SET), false)
})

test('classify: path isolation anchors on the file basename, not substrings', () => {
  const pure = (file: string) => B.classifyFastTestFile({ file, source: PURE_SRC, seedMs: 100 })
  for (const file of [
    'tests/broker-aux-cookie-isolation.test.ts',
    'tests/telemetry-ui-model.test.ts',
    'tests/tenancy-visibility-ui-hidden.test.ts',
    'tests/qa-ui-crawler-unit.test.ts',
    'tests/sys-q7-ui-reports.test.ts',
    'tests/arch-u1u4-ui-scale.test.ts',
    'tests/superperformance-budget.test.ts',
    'tests/de2e-lookalike.test.ts',
  ])
    assert.deepEqual(pure(file), { mode: 'batch', reason: 'pure', envProfile: '' }, file)
  const expected: Array<[string, string]> = [
    ['tests/ux-shell.test.ts', 'path:ux-'],
    ['tests/ui-modal.test.ts', 'path:ui-'],
    ['tests/ui/ui-polish-projects.test.ts', 'path:ui-'],
    ['tests/perf-broker-rps.test.ts', 'path:perf'],
    ['tests/e2e-org-in-a-box-docker.test.ts', 'path:e2e'],
    ['tests/v9-full-wiring-e2e.test.ts', 'path:e2e'],
    ['tests/suite-v6-auth-paging-and-verify.test.ts', 'path:v6-auth'],
    ['tests/r3-gate-speedups.test.ts', 'path:r3-gate'],
    ['tests/drive-playwright-flow.test.ts', 'path:playwright'],
    ['tests/sim/harness-smoke.test.ts', 'path:/sim/'],
  ]
  for (const [file, reason] of expected) assert.deepEqual(pure(file), { mode: 'isolated', reason, envProfile: '' })
})

test('classify: test-context t.mock.* batches; bare mock.* and module mocks isolate', () => {
  const src = (body: string) => `import { test } from 'node:test'\ntest('x', t => {\n  ${body}\n})\n`
  for (const body of [
    `t.${MOCK}.method(globalThis, 'fetch')`,
    `t.${MOCK}.timers.enable({ apis: ['Date'] })`,
    `context . ${MOCK} . getter(obj, 'x')`,
    `t.${MOCK}.fn()`,
  ])
    assert.equal(B.classifyFastTestFile({ file: 'tests/m.test.ts', source: src(body), seedMs: 100 }).mode, 'batch', body)
  for (const body of [`${MOCK}.method(globalThis, 'fetch')`, `${MOCK}.timers.enable()`, `t.${MOCK}.module('node:fs', {})`])
    assert.equal(B.classifyFastTestFile({ file: 'tests/m.test.ts', source: src(body), seedMs: 100 }).reason, 'global:global-mock', body)
})

test('census CLI: classifies the real corpus and reports isolated/batched counts', () => {
  const r = spawnSync(process.execPath, [HELPER_PATH, '--json', '--list'], { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 })
  assert.equal(r.status, 0, r.stderr)
  const census = JSON.parse(r.stdout) as {
    fastFiles: number
    isolated: number
    batched: number
    byReason: Record<string, number>
    isolatedFiles: Array<{ file: string; reason: string }>
  }
  assert.ok(census.fastFiles > 0)
  assert.equal(census.isolated + census.batched, census.fastFiles)
  assert.equal(census.isolatedFiles.length, census.isolated)
  assert.equal(census.byReason['no-seed-timing'], undefined, 'unseeded files no longer isolate on timing alone')
  assert.ok(!census.isolatedFiles.some(f => f.file === 'tests/fx-batch-classifier.test.ts'), 'this pure suite batches')
})
