/**
 * Kernel mutation-kill canary self-checks (`scripts/kernel-mutation-canary.ts`, `$0` LLM, < 4s).
 *
 * 1. AST mutant generation covers all five guard operators on a synthetic oracle with exact line numbers, and every
 *    mutant is valid TypeScript.
 * 2. `--list` over the real dual-principal-binding oracle is deterministic and never modifies the checkout.
 * 3. The hermetic runner flags a planted weak suite (100% survived -> exit 1) and fully kills mutants under a real
 *    rejecting pin suite (killRate 1.0 -> passed), removing its sandbox under `resolveKovoTmpDir()` every time.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  applyMutant,
  generateMutants,
  isSyntacticallyValid,
  main,
  MUTATION_OPS,
  runCanary,
  sampleMutants,
} from '../scripts/kernel-mutation-canary.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'kernel-mutation-canary.ts')
const DPB = 'src/server/kernel/oracles/dual-principal-binding.ts'

const ORACLE = [
  'export function verdict(a: number, b: number, ok: boolean, tag: string): string {',
  "  if (!ok) return 'reject_not_ok'",
  "  if (tag === 'anon' || a < 0) return 'reject_anon'",
  "  if (a > b) return 'reject_order'",
  "  return 'confirmed'",
  '}',
  '',
].join('\n')

const WEAK_TEST = [
  "import assert from 'node:assert/strict'",
  "import { test } from 'node:test'",
  "import { verdict } from '../src/oracle.ts'",
  "test('weak', () => { assert.equal(typeof verdict, 'function') })",
  '',
].join('\n')

const PIN_TEST = [
  "import assert from 'node:assert/strict'",
  "import { test } from 'node:test'",
  "import { verdict } from '../src/oracle.ts'",
  "test('pins', () => {",
  "  assert.equal(verdict(1, 2, true, 'x'), 'confirmed')",
  "  assert.equal(verdict(0, 2, true, 'x'), 'confirmed')",
  "  assert.equal(verdict(2, 2, true, 'x'), 'confirmed')",
  "  assert.equal(verdict(1, 2, false, 'x'), 'reject_not_ok')",
  "  assert.equal(verdict(1, 2, true, 'anon'), 'reject_anon')",
  "  assert.equal(verdict(3, 2, true, 'x'), 'reject_order')",
  '})',
  '',
].join('\n')

function canarySandboxes(): string[] {
  return readdirSync(resolveKovoTmpDir(process.env)).filter(n =>
    n.startsWith('kernel-mutation-canary-'),
  )
}

function withSyntheticRepo<T>(fn: (root: string) => Promise<T>): Promise<T> {
  const root = mkdtempSync(join(resolveKovoTmpDir(process.env), 'kmc-test-repo-'))
  mkdirSync(join(root, 'src'))
  mkdirSync(join(root, 'tests'))
  writeFileSync(join(root, 'package.json'), '{"type":"module"}\n')
  writeFileSync(join(root, 'src', 'oracle.ts'), ORACLE)
  writeFileSync(join(root, 'tests', 'weak.test.ts'), WEAK_TEST)
  writeFileSync(join(root, 'tests', 'pin.test.ts'), PIN_TEST)
  return fn(root).finally(() => rmSync(root, { recursive: true, force: true }))
}

test('mutation canary: synthetic oracle yields all five operators with exact lines and valid TS', () => {
  const mutants = generateMutants('src/oracle.ts', ORACLE)
  const got = mutants.map(m => `${m.line}:${m.op}:${m.replacement}`)
  assert.deepEqual(got, [
    '2:negation_drop:',
    '2:reject_guard_drop:false',
    '3:reject_guard_drop:false',
    '3:equality_flip:!==',
    '3:logical_op_flip:&&',
    '3:relational_flip:<=',
    '4:reject_guard_drop:false',
    '4:relational_flip:>=',
  ])
  assert.deepEqual(new Set(mutants.map(m => m.op)), new Set(MUTATION_OPS))
  assert.equal(new Set(mutants.map(m => m.id)).size, mutants.length)
  for (const m of mutants) {
    const out = applyMutant(ORACLE, m)
    assert.notEqual(out, ORACLE)
    assert.ok(isSyntacticallyValid(out), m.id)
    const before = ORACLE.split('\n')
    const changed = out.split('\n').flatMap((l, i) => (l === before[i] ? [] : [i + 1]))
    assert.deepEqual(changed, [m.line], 'span edit touches exactly the reported line')
  }
  assert.ok(applyMutant(ORACLE, mutants[0]!).includes('  if (ok) return'))
  assert.equal(isSyntacticallyValid('if (a &&) return'), false)
  const s1 = sampleMutants(mutants, 5, 7).map(m => m.id)
  assert.deepEqual(
    sampleMutants(mutants, 5, 7).map(m => m.id),
    s1,
    'seeded sampling is deterministic',
  )
  assert.deepEqual(new Set(sampleMutants(mutants, 5, 7).map(m => m.op)), new Set(MUTATION_OPS))
})

test('mutation canary: --list over dual-principal-binding is deterministic and read-only', () => {
  const before = statSync(join(ROOT, DPB)).mtimeMs
  const src = readFileSync(join(ROOT, DPB), 'utf8')
  const run = () =>
    spawnSync(process.execPath, [SCRIPT, '--list', '--file', DPB], { cwd: ROOT, encoding: 'utf8' })
  const a = run()
  const b = run()
  assert.equal(a.status, 0, a.stderr)
  assert.equal(a.stdout, b.stdout)
  const inv = JSON.parse(a.stdout) as {
    candidates: number
    sampled: number
    byOp: Record<string, number>
    mutants: Array<{
      id: string
      file: string
      line: number
      op: string
      snippet: string
      sampled: boolean
    }>
  }
  assert.ok(inv.candidates >= 50, `expected real guard mutants, got ${inv.candidates}`)
  assert.equal(inv.sampled, 24)
  for (const op of MUTATION_OPS) assert.ok(inv.byOp[op]! > 0, op)
  for (const m of inv.mutants) assert.equal(m.file, DPB)
  const lines = src.split('\n')
  for (const m of inv.mutants)
    assert.ok(lines[m.line - 1]!.trim().startsWith(m.snippet.replace(/…$/, '')), m.id)
  assert.equal(readFileSync(join(ROOT, DPB), 'utf8'), src)
  assert.equal(statSync(join(ROOT, DPB)).mtimeMs, before)
})

test('mutation canary: weak suite -> all survive, exit 1; rejecting pin suite -> killRate 1.0', async () => {
  const sandboxesBefore = canarySandboxes()
  await withSyntheticRepo(async root => {
    const oracle = join(root, 'src', 'oracle.ts')
    const base = ['--root', root, '--file', 'src/oracle.ts', '--concurrency', '1']
    const out = join(root, 'weak.json')
    const code = await main([
      ...base,
      '--test',
      'tests/weak.test.ts',
      '--max-mutants',
      '2',
      '--out',
      out,
    ])
    const weak = JSON.parse(readFileSync(out, 'utf8'))
    assert.equal(code, 1)
    assert.equal(weak.schema, 'kovo.kernel-mutation-canary.v1')
    assert.equal(weak.total, 2)
    assert.equal(weak.survived, 2)
    assert.equal(weak.killRate, 0)
    assert.equal(weak.survivedMutants.length, 2)
    for (const s of weak.survivedMutants)
      assert.deepEqual(Object.keys(s).sort(), ['file', 'line', 'op', 'snippet'])

    const strong = await runCanary({
      root,
      files: ['src/oracle.ts'],
      tests: ['tests/pin.test.ts'],
      maxMutants: 8,
      seed: 1,
      minKillRate: 0.75,
      timeoutMs: 30_000,
      concurrency: 1,
    })
    assert.equal(strong.total, 8)
    assert.equal(strong.killed, 8)
    assert.equal(strong.killRate, 1)
    assert.equal(strong.passed, true)
    assert.equal(readFileSync(oracle, 'utf8'), ORACLE, 'runner never mutates the source checkout')
  })
  assert.deepEqual(canarySandboxes(), sandboxesBefore, 'sandbox removed in finally')
})
