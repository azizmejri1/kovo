// @isolated: subprocess-heavy static-check runner and bug-museum mutation canary (~6s combined)
/**
 * Static-check runner, parse cache, fast-test batching, and test-signal ledger suite.
 *
 * Consolidates former Test-Suite v2 files (single-process static-check runner and shared parse cache, fast-test
 * batching, bug-museum canary and unwired-reachability signal ledger guards).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'
import {
  ACTIVE_WAVE_TICKET_PREFIXES,
  analyzeTestFileShape,
  BASELINE_SOURCE_TEXT_PROBES,
  scanTestShape,
  ticketPrefixOf,
} from '../scripts/check-test-shape.ts'
import { BUG_MUSEUM_FAULTS, classifyFaultRun, runTestSignalCanary } from '../scripts/check-test-signal.ts'
import type { BugMuseumFault } from '../scripts/check-test-signal.ts'
import {
  ACTIVE_ENGINE_UNREACHABLE_BASELINE,
  ACTIVE_ENGINE_ZONES,
  LEGACY_ENGINE_MODULES,
  runUnwiredCheck,
} from '../scripts/check-unwired.ts'
import type { UnwiredBaseline } from '../scripts/check-unwired.ts'
import { EMPTY_MOVE_LEDGER } from '../scripts/lib/path-aliases.ts'
import {
  createSourceFileCache,
  parseStaticCheckSpecs,
  specId,
  supportsInProcess,
} from '../scripts/run-static-checks.ts'
import { LEDGER_ROWS } from './scenarios/ledger.ts'

// Consolidated from tests/t2-ast-and-batch.test.ts.
describe('static-check runner, parse cache, and fast-test batching', async () => {
  /**
   * Test-Suite v2 Phase 0c + 1a (`t2-p1-ast-and-batch`):
   *
   *  1. `scripts/run-static-checks.ts` — single-process static-check runner: spec parsing, the shared
   *     single-parse `ts.createSourceFile` cache (cross-label hits, budget, doorkeeper, staleness), and
   *     faithful in-process CLI emulation (first `process.exit` wins, `exitCode`, return codes, throws,
   *     subprocess fallback, argv) driven end-to-end through the CLI + `--log-dir` contract the gate uses.
   *  2. `scripts/worker-gate.sh --print-static-checks` — the gate's check registry is the runner's input.
   *  3. `scripts/check-test-shape.ts` — `.includes()` / regex source-text probe ratchet + ticket-prefixed
   *     filename ratchet (new files fail, baselines hold, the active wave prefix is exempt).
   *  4. `scripts/lib/fast-test-batches.mjs` — `KOVO_ALLOW_LOCAL_LAB=1` batch env-flag profile,
   *     case-level quarantine batching, explicit isolated-header opt-in.
   *  5. `scripts/run-fast-tests.sh` — batches with quarantined failing cases pass with exact counts, the
   *     flag profile is pinned in the batch env, and a first-run failure is NEVER silently retried green.
   */

  interface FileClass {
    mode: 'batch' | 'isolated'
    reason: string
    envProfile: string
    quarantinedCases?: number
  }
  interface BatchesModule {
    BATCH_ENV_FLAGS: Readonly<Record<string, string>>
    classifyFastTestFile(input: {
      file: string
      source?: string | null
      quarantined?: boolean
      quarantinedCases?: number
      seedMs?: number
    }): FileClass
    parseIsolatedHeader(source: string): { reason: string } | null
    batchEnvForProfile(envProfile: string): Record<string, string>
    planFastTestUnits(input: {
      files: string[]
      classOf: (file: string) => { mode: 'batch' | 'isolated'; envProfile?: string }
      expectedMs: (file: string) => number
      batchSize: number
    }): Array<{ kind: 'isolated' | 'batch'; files: string[]; envProfile?: string }>
  }

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const RUNNER = join(REPO_ROOT, 'scripts/run-static-checks.ts')
  const B = (await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/fast-test-batches.mjs')).href)) as BatchesModule

  // Built by concatenation so this file's own source never matches the batch classifier's
  // process-global mutation patterns (it stays batchable).
  const PENV = ['process', 'env'].join('.')
  const PEXIT = ['process', 'exit'].join('.')
  const PEXITCODE = ['process', 'exitCode'].join('.')
  const HDR = ['@', 'isolated'].join('')
  const PURE_SRC = "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\ntest('x', () => { assert.equal(1, 1) })\n"

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  // ============================================================================
  // 1. run-static-checks.ts
  // ============================================================================

  test('runner: spec TSV parsing, ids, and in-process capability detection', () => {
    const specs = parseStaticCheckSpecs('lint a\tnode\tscripts/check-a.ts\n\nlint b\tnode\tscripts/check-b.ts\t--base\tmain\n')
    assert.deepEqual(specs, [
      { label: 'lint a', script: 'scripts/check-a.ts', args: [] },
      { label: 'lint b', script: 'scripts/check-b.ts', args: ['--base', 'main'] },
    ])
    assert.equal(specId(specs[1]!), 'check-b')
    assert.throws(() => parseStaticCheckSpecs('label only\n'), /spec line 1/)
    assert.throws(() => parseStaticCheckSpecs('x\tbash\tscripts/a.sh\n'), /spec line 1/)
    assert.equal(supportsInProcess('export function main(): void {}'), true)
    assert.equal(supportsInProcess('export async function main(argv: string[]) {}'), true)
    assert.equal(supportsInProcess('function main() {}\nmain()'), false)
  })

  test('parse cache: one parse per path across label styles; text change, parent upgrade, doorkeeper, and budget', () => {
    let realParses = 0
    const real: typeof ts.createSourceFile = (...args) => {
      realParses += 1
      return ts.createSourceFile(...args)
    }
    const cwd = '/repo'
    const text = 'export const a = 1\n'
    const noDoor = createSourceFileCache(real, cwd, { admitOnRepeat: false })
    const first = noDoor.createSourceFile('src/a.ts', text, ts.ScriptTarget.Latest, true)
    const second = noDoor.createSourceFile('/repo/src/a.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    assert.equal(second, first, 'relative and absolute labels for the same path share one tree')
    assert.equal(second.fileName, '/repo/src/a.ts', 'a hit is relabeled to the requesting caller')
    // setParentNodes:false is served from a parent-linked tree.
    assert.equal(noDoor.createSourceFile('src/a.ts', text, ts.ScriptTarget.Latest, false), first)
    assert.equal(realParses, 1)
    assert.deepEqual(
      { requests: noDoor.stats.requests, parses: noDoor.stats.parses, hits: noDoor.stats.hits },
      { requests: 3, parses: 1, hits: 2 },
    )
    // Changed text never returns a stale tree.
    const changed = noDoor.createSourceFile('src/a.ts', 'export const a = 2\n', ts.ScriptTarget.Latest, true)
    assert.notEqual(changed, first)
    assert.equal(changed.text, 'export const a = 2\n')
    // A parent-less cached tree is upgraded (re-parsed) when parents are requested.
    noDoor.createSourceFile('src/b.ts', text, ts.ScriptTarget.Latest, false)
    const upgraded = noDoor.createSourceFile('src/b.ts', text, ts.ScriptTarget.Latest, true)
    assert.equal(upgraded.statements[0]!.parent, upgraded)
    // Different script kinds never share a tree.
    assert.notEqual(noDoor.createSourceFile('src/a.ts', 'export const a = 2\n', ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX), changed)

    // Doorkeeper: first sighting is not retained; the second request is parsed and retained; third hits.
    realParses = 0
    const door = createSourceFileCache(real, cwd)
    door.createSourceFile('src/c.ts', text, ts.ScriptTarget.Latest, true)
    assert.equal(door.stats.retainedFiles, 0)
    door.createSourceFile('src/c.ts', text, ts.ScriptTarget.Latest, true)
    door.createSourceFile('src/c.ts', text, ts.ScriptTarget.Latest, true)
    assert.deepEqual({ parses: realParses, hits: door.stats.hits, retained: door.stats.retainedFiles }, { parses: 2, hits: 1, retained: 1 })

    // Budget: nothing beyond maxRetainedChars is retained, and nothing is evicted.
    const tiny = createSourceFileCache(real, cwd, { admitOnRepeat: false, maxRetainedChars: text.length })
    tiny.createSourceFile('src/d.ts', text, ts.ScriptTarget.Latest, true)
    tiny.createSourceFile('src/e.ts', text, ts.ScriptTarget.Latest, true)
    assert.equal(tiny.stats.retainedFiles, 1)
    assert.equal(tiny.stats.retainedChars, text.length)
    const hitsBefore = tiny.stats.hits
    tiny.createSourceFile('src/d.ts', text, ts.ScriptTarget.Latest, true)
    tiny.createSourceFile('src/e.ts', text, ts.ScriptTarget.Latest, true)
    assert.equal(tiny.stats.hits, hitsBefore + 1, 'only the admitted file hits')
  })

  test('runner CLI: in-process emulation is faithful (first exit wins, exitCode, return code, throw, argv) and no-main scripts run as subprocesses', t => {
    const dir = makeTempDir(t, 't2-rsc-')
    mkdirSync(join(dir, 'scripts'))
    const write = (name: string, body: string) => writeFileSync(join(dir, 'scripts', name), body)
    // Exit inside try: the surrounding catch must never run (its output and its exit(1) are discarded).
    write('check-exit.mjs', [
      'export function main() {',
      "  try { console.log('before'); " + PEXIT + "(3) } catch (err) { console.log('catch-ran'); " + PEXIT + '(1) }',
      '}',
    ].join('\n'))
    write('check-exitcode.mjs', 'export function main() { console.error("warn"); ' + PEXITCODE + ' = 4 }\n')
    write('check-return.mjs', 'export function main(argv) { console.log("args=" + argv.join(",") + " argv=" + process.argv.slice(2).join(",")); return 0 }\n')
    write('check-throw.mjs', 'export function main() { throw new Error("boom-in-check") }\n')
    write('check-async.mjs', 'export async function main() { await new Promise(r => setTimeout(r, 5)); return 5 }\n')
    write('check-nomain.mjs', 'console.log("standalone " + process.argv.slice(2).join(" "))\n' + PEXIT + '(6)\n')
    // Two checks importing `typescript` and parsing the same file share one parse via the shim.
    const parseCheck = (label: string) =>
      "import ts from 'typescript'\nimport { readFileSync } from 'node:fs'\n" +
      `export function main() { const sf = ts.createSourceFile('scripts/shared.ts', readFileSync('scripts/shared.ts', 'utf8'), ts.ScriptTarget.Latest, true); console.log('${label}', sf.statements.length); return 0 }\n`
    write('shared.ts', 'export const one = 1\nexport const two = 2\n')
    write('check-parse-a.mjs', parseCheck('a'))
    write('check-parse-b.mjs', parseCheck('b'))
    write('check-parse-c.mjs', parseCheck('c'))
    const specs = [
      ['exit', 'scripts/check-exit.mjs'],
      ['exitcode', 'scripts/check-exitcode.mjs'],
      ['return', 'scripts/check-return.mjs', '--base', 'main'],
      ['throw', 'scripts/check-throw.mjs'],
      ['async', 'scripts/check-async.mjs'],
      ['nomain', 'scripts/check-nomain.mjs', '--flag'],
      ['parse a', 'scripts/check-parse-a.mjs'],
      ['parse b', 'scripts/check-parse-b.mjs'],
      ['parse c', 'scripts/check-parse-c.mjs'],
    ]
    writeFileSync(join(dir, 'specs.tsv'), specs.map(([label, ...rest]) => [label, 'node', ...rest].join('\t')).join('\n') + '\n')
    const logDir = join(dir, 'logs')
    const res = spawnSync(process.execPath, [RUNNER, '--specs', 'specs.tsv', '--log-dir', logDir], { cwd: dir, encoding: 'utf8', timeout: 60_000 })
    assert.equal(res.status, 1, `runner must fail when any check fails:\n${res.stdout}\n${res.stderr}`)
    const log = (i: number) => readFileSync(join(logDir, `static-${i}.log`), 'utf8')
    const rc = (i: number) => Number(readFileSync(join(logDir, `static-${i}.rc`), 'utf8').trim())
    assert.equal(rc(0), 3)
    assert.equal(log(0), 'before\n', 'output after the first exit must be discarded')
    assert.equal(rc(1), 4)
    assert.equal(log(1), 'warn\n')
    assert.equal(rc(2), 0)
    assert.equal(log(2), 'args=--base,main argv=--base,main\n')
    assert.equal(rc(3), 1)
    assert.match(log(3), /boom-in-check/)
    assert.equal(rc(4), 5)
    assert.equal(rc(5), 6)
    assert.equal(log(5), 'standalone --flag\n')
    for (const i of [6, 7, 8]) assert.equal(rc(i), 0)
    assert.equal(readFileSync(join(logDir, 'static-firstfail'), 'utf8'), 'exit', 'fail-fast sentinel names the first failing check')
    assert.match(res.stdout, /in-proc {2}exit\n/)
    assert.match(res.stdout, /subproc {2}nomain\n/)
    // parse-a (first sighting, not retained) + parse-b (retained) parse; parse-c hits the shared tree.
    assert.match(res.stdout, /parsed 2\/3 source-file requests \(1 shared, 1 trees retained\)/)

    // --only selects by script id and still enforces exit codes; unknown ids are a config error.
    const only = spawnSync(process.execPath, [RUNNER, '--specs', 'specs.tsv', '--only', 'check-return,check-parse-a', '--json'], { cwd: dir, encoding: 'utf8', timeout: 60_000 })
    assert.equal(only.status, 0, only.stderr)
    const json = JSON.parse(only.stdout) as { ok: boolean; checks: number; inProcess: number }
    assert.deepEqual({ ok: json.ok, checks: json.checks, inProcess: json.inProcess }, { ok: true, checks: 2, inProcess: 2 })
    const bad = spawnSync(process.execPath, [RUNNER, '--specs', 'specs.tsv', '--only', 'check-nope'], { cwd: dir, encoding: 'utf8', timeout: 60_000 })
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /unknown check id/)
  })

  // ============================================================================
  // 2. worker-gate.sh registry -> runner
  // ============================================================================

  test('worker-gate --print-static-checks is the runner registry: every in-process check exports main()', () => {
    const res = spawnSync('bash', [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-static-checks'], { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 })
    assert.equal(res.status, 0, res.stderr)
    const specs = parseStaticCheckSpecs(res.stdout)
    const ids = specs.map(specId)
    for (const required of [
      'check-v8-contamination', 'check-test-shape', 'check-kernel-purity', 'check-layer-boundaries',
      'check-boundaries-fast', 'check-prod-deps', 'check-contract-change', 'check-verdict-flip', 'check-fix-provenance',
    ]) {
      assert.ok(ids.includes(required), `${required} must stay registered`)
    }
    assert.equal(new Set(ids).size, ids.length, 'no duplicate checks')
    assert.deepEqual(specs.find(s => specId(s) === 'check-kernel-purity')!.args, ['--strict-verdict-core'])
    for (const spec of specs) {
      assert.ok(
        supportsInProcess(readFileSync(join(REPO_ROOT, spec.script), 'utf8')),
        `${spec.script} must export main() so the single-process runner never forks it`,
      )
    }
  })

  // ============================================================================
  // 3. check-test-shape.ts probe + ticket ratchets
  // ============================================================================

  test('test-shape: .includes()/indexOf/regex probes on src/** text are detected through vars, helpers, and transforms', () => {
    const src = [
      "import assert from 'node:assert/strict'",
      "import { readFileSync } from 'node:fs'",
      "const text = readFileSync('src/server/a.ts', 'utf8')",
      'const lowered = text.toLowerCase().trim()',
      "const readRel = (rel: string) => readFileSync(rel, 'utf8')",
      "function readServer(name: string) { return readFileSync(`src/server/${name}`, 'utf8') }",
      "assert.ok(text.includes('needle'))",
      "assert.ok(lowered.indexOf('x') >= 0)",
      "assert.ok(readServer('b.ts').includes('y'))",
      "assert.ok(readRel('src/server/c.ts').startsWith('//'))",
      'assert.ok(/pattern/.test(text))',
      "assert.match(text, /counted-as-regex-assert-not-probe/)",
      "const fixture = readFileSync('tests/fixtures/x.json', 'utf8')",
      "assert.ok(fixture.includes('not-src'))",
      "assert.ok(['a'].includes('a'))",
    ].join('\n')
    const report = analyzeTestFileShape(src, 'tests/probe.test.ts')
    assert.deepEqual(report.sourceTextProbeHits.map(h => h.method), ['includes', 'indexOf', 'includes', 'startsWith', 'test'])
    assert.equal(report.sourceTextProbeCount, 5)
    assert.equal(report.sourceRegexAssertCount, 1)
    const behavioral = analyzeTestFileShape("import { x } from '../src/server/a.ts'\nif (!String(x).includes('y')) throw new Error()\n", 'tests/b.test.ts')
    assert.equal(behavioral.sourceTextProbeCount, 0)
  })

  test('test-shape: probe ratchet fails new files and growth; ticket-prefix ratchet fails new/grown prefixes; active wave exempt', t => {
    const dir = makeTempDir(t, 't2-shape-')
    mkdirSync(join(dir, 'tests'))
    const probeSrc = "import { readFileSync } from 'node:fs'\nconst s = readFileSync('src/a.ts', 'utf8')\nif (!s.includes('x')) throw new Error('x')\n"
    writeFileSync(join(dir, 'tests/domain.test.ts'), probeSrc)
    writeFileSync(join(dir, 'tests/v8-legacy.test.ts'), PURE_SRC)
    writeFileSync(join(dir, `tests/${ACTIVE_WAVE_TICKET_PREFIXES[0]}-wave.test.ts`), PURE_SRC)
    writeFileSync(join(dir, 'tests/e2e-flow.test.ts'), PURE_SRC)
    const base = { rootDir: dir, baselineByFile: {} }
    const kinds = (r: ReturnType<typeof scanTestShape>) => r.regressions.map(x => x.kind).sort()

    const ok = scanTestShape({ ...base, probeBaselineByFile: { 'tests/domain.test.ts': 1 }, ticketPrefixBaseline: { v8: 1 } })
    assert.equal(ok.ok, true, ok.regressions.map(r => r.detail).join('; '))
    assert.deepEqual(ok.ticketPrefixes.countsByPrefix, { v8: 1 }, 'e2e is not a ticket prefix; the active wave is exempt')

    const newProbe = scanTestShape({ ...base, probeBaselineByFile: {}, ticketPrefixBaseline: { v8: 1 } })
    assert.deepEqual(kinds(newProbe), ['probe_file_count_exceeded', 'probe_new_file', 'probe_total_exceeded'])

    writeFileSync(join(dir, 'tests/domain.test.ts'), `${probeSrc}if (s.indexOf('y') < 0) throw new Error('y')\n`)
    const grown = scanTestShape({ ...base, probeBaselineByFile: { 'tests/domain.test.ts': 1 }, ticketPrefixBaseline: { v8: 1 } })
    assert.ok(kinds(grown).includes('probe_count_increased'))

    const newPrefix = scanTestShape({ ...base, probeBaselineByFile: { 'tests/domain.test.ts': 2 }, ticketPrefixBaseline: {} })
    assert.deepEqual(kinds(newPrefix), ['ticket_prefix_new'])
    writeFileSync(join(dir, 'tests/v8-another.test.ts'), PURE_SRC)
    const grewPrefix = scanTestShape({ ...base, probeBaselineByFile: { 'tests/domain.test.ts': 2 }, ticketPrefixBaseline: { v8: 1 } })
    assert.deepEqual(kinds(grewPrefix), ['ticket_prefix_increased'])
    const exemptAll = scanTestShape({ ...base, probeBaselineByFile: { 'tests/domain.test.ts': 2 }, ticketPrefixBaseline: {}, exemptTicketPrefixes: ['v8', ...ACTIVE_WAVE_TICKET_PREFIXES] })
    assert.equal(exemptAll.ok, true)

    assert.equal(ticketPrefixOf('tests/r10-x.test.ts'), 'r10')
    assert.equal(ticketPrefixOf('tests/move3-x.test.ts'), 'move3')
    assert.equal(ticketPrefixOf('tests/e2e-x.test.ts'), null)
    assert.equal(ticketPrefixOf('tests/arch-w1a-x.test.ts'), null)

    // Real repo: at baseline, and the probe baseline is non-trivial (the loophole is actually closed).
    const repo = scanTestShape({ rootDir: REPO_ROOT })
    assert.equal(repo.ok, true, repo.regressions.map(r => r.detail).join('; '))
    assert.ok(Object.keys(BASELINE_SOURCE_TEXT_PROBES).length > 0)
    assert.ok(repo.sourceTextProbes.total <= repo.sourceTextProbes.baselineTotal)
  })

  // ============================================================================
  // 4. fast-test-batches.mjs classification
  // ============================================================================

  test('batch classifier: scoped KOVO_ALLOW_LOCAL_LAB set/restore joins the LOCAL_LAB=1 profile; other writes stay isolated', () => {
    const scoped = [
      `const prev = ${PENV}.KOVO_ALLOW_LOCAL_LAB`,
      "test('x', () => {",
      `  ${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'`,
      `  try { } finally { if (prev === undefined) delete ${PENV}.KOVO_ALLOW_LOCAL_LAB; else ${PENV}.KOVO_ALLOW_LOCAL_LAB = prev }`,
      '})',
    ].join('\n')
    const cls = B.classifyFastTestFile({ file: 'tests/lab.test.ts', source: scoped })
    assert.deepEqual(cls, { mode: 'batch', reason: 'env-flag', envProfile: 'KOVO_ALLOW_LOCAL_LAB=1' })
    // Same bucket as the module-scope constant profile, so they share one batch.
    const moduleProfile = B.classifyFastTestFile({ file: 'tests/mod.test.ts', source: `${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'\n${PURE_SRC}` })
    assert.equal(moduleProfile.envProfile, cls.envProfile)
    const units = B.planFastTestUnits({
      files: ['tests/lab.test.ts', 'tests/mod.test.ts'],
      classOf: f => (f === 'tests/lab.test.ts' ? cls : moduleProfile),
      expectedMs: () => 100,
      batchSize: 24,
    })
    assert.deepEqual(units.map(u => [u.kind, u.files, u.envProfile]), [['batch', ['tests/lab.test.ts', 'tests/mod.test.ts'], 'KOVO_ALLOW_LOCAL_LAB=1']])
    assert.deepEqual(B.batchEnvForProfile('KOVO_ALLOW_LOCAL_LAB=1,OTHER=x'), { KOVO_ALLOW_LOCAL_LAB: '1' })
    assert.equal(B.BATCH_ENV_FLAGS.KOVO_ALLOW_LOCAL_LAB, '1')

    const indented = (line: string) => `test('x', () => {\n  ${line}\n})\n`
    assert.equal(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: indented(`${PENV}.KOVO_ALLOW_LOCAL_LAB = '0'`) }).reason, 'global:env-flag-value')
    assert.equal(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: indented(`${PENV}.KOVO_ALLOW_LOCAL_LAB = pick()`) }).mode, 'isolated')
    assert.equal(B.classifyFastTestFile({ file: 'tests/a.test.ts', source: `${scoped}\n${indented(`${PENV}.KOVO_DATA_DIR = '/x'`)}` }).mode, 'isolated')
    assert.equal(
      B.classifyFastTestFile({ file: 'tests/a.test.ts', source: `${PENV}.KOVO_ALLOW_LOCAL_LAB = '0'\n${scoped}` }).reason,
      'global:env-profile-conflict',
    )
  })

  test('batch classifier: case-level quarantine batches; explicit isolated header isolates with its reason', () => {
    assert.deepEqual(B.classifyFastTestFile({ file: 'tests/q.test.ts', source: PURE_SRC, quarantinedCases: 2 }), {
      mode: 'batch',
      reason: 'pure',
      envProfile: '',
      quarantinedCases: 2,
    })
    assert.equal(B.classifyFastTestFile({ file: 'tests/q.test.ts', source: PURE_SRC, quarantined: true }).reason, 'quarantined')
    // Still isolated when something else requires it.
    assert.equal(B.classifyFastTestFile({ file: 'tests/q.test.ts', source: PURE_SRC, quarantinedCases: 1, seedMs: 9000 }).mode, 'isolated')

    assert.equal(B.classifyFastTestFile({ file: 'tests/h.test.ts', source: `// ${HDR}: binds a fixed port\n${PURE_SRC}` }).reason, `header:${HDR}: binds a fixed port`)
    assert.equal(B.classifyFastTestFile({ file: 'tests/h.test.ts', source: `/**\n * Suite.\n * ${HDR}\n */\n${PURE_SRC}` }).reason, `header:${HDR}`)
    assert.deepEqual(B.parseIsolatedHeader(`/* ${HDR} */\n`), { reason: '' })
    // Only the header counts: a mention deep in a test body or inside a string is not an opt-in.
    assert.equal(B.parseIsolatedHeader(`${'// filler\n'.repeat(500)}// ${HDR}\n`), null)
    assert.equal(B.classifyFastTestFile({ file: 'tests/h.test.ts', source: `const s = '${HDR}'\n${PURE_SRC}` }).mode, 'batch')
  })

  // ============================================================================
  // 5. run-fast-tests.sh: case-level quarantine in batches, flag env, no silent retry
  // ============================================================================

  // The runner treats its own checkout root (`cd "$(dirname BASH_SOURCE)/.."`, logical path) as `repoRoot` and fails `ok`
  // on ANY `benchmarks/results` drift there. Under the parallel gate a sibling suite deliberately leaks a ledger file into
  // the real checkout's `benchmarks/results/runs/`, which flipped these fixture runs to `ok: false`. Run the real script
  // through a per-test shadow root (symlinked `scripts/` + `node_modules`) so the drift snapshot only sees this sandbox.
  function runFastRunner(dir: string, args: string[]) {
    const root = join(dir, 'shadow-root')
    mkdirSync(root)
    symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
    const res = spawnSync('bash', [join(root, 'scripts/run-fast-tests.sh'), '--suites-only', '--json', '--jobs', '2', ...args], {
      cwd: root,
      env: { ...process.env, KOVO_FAST_TEST_TIMINGS: '0' },
      encoding: 'utf8',
      timeout: 90_000,
    })
    let parsed: Record<string, unknown> | null = null
    try {
      parsed = JSON.parse(res.stdout) as Record<string, unknown>
    } catch {
      parsed = null
    }
    return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr, parsed }
  }

  test('runner e2e: a quarantined failing case runs batched with exact counts; LOCAL_LAB flag is pinned for the batch', t => {
    const dir = makeTempDir(t, 't2-batch-')
    const testsDir = join(dir, 'tests')
    mkdirSync(testsDir)
    const head = "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\n"
    writeFileSync(join(testsDir, 'q-cases.test.ts'), `${head}test('known quarantined failure', () => { assert.equal(1, 2) })\ntest('passes', () => { assert.equal(1, 1) })\n`)
    writeFileSync(join(testsDir, 'pure-a.test.ts'), `${head}test('a', () => { assert.equal(1, 1) })\n`)
    // Scoped flag writer: sees the pinned flag BEFORE its own write (preset by the batch env).
    writeFileSync(join(testsDir, 'flag-scoped.test.ts'), [
      head.trimEnd(),
      "test('flag pinned for the whole batch', () => {",
      `  const prev = ${PENV}.KOVO_ALLOW_LOCAL_LAB`,
      "  assert.equal(prev, '1')",
      `  ${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'`,
      `  if (prev === undefined) delete ${PENV}.KOVO_ALLOW_LOCAL_LAB; else ${PENV}.KOVO_ALLOW_LOCAL_LAB = prev`,
      '})',
    ].join('\n') + '\n')
    writeFileSync(join(testsDir, 'flag-module.test.ts'), `${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'\n${head}test('m', () => { assert.equal(${PENV}.KOVO_ALLOW_LOCAL_LAB, '1') })\n`)
    const qPath = join(dir, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({
      version: 2,
      maxQuarantinedCases: 1,
      entries: [{ file: 'tests/q-cases.test.ts', testName: 'known quarantined failure', ownerStream: 'triage-t2', reason: 'tracked', expires: '2026-12-10' }],
    }))
    const res = runFastRunner(dir, ['--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-12-03'])
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    const p = res.parsed!
    assert.equal(p.ok, true)
    assert.equal(p.totalQuarantinedFail, 1)
    assert.equal(p.totalFail, 0)
    assert.equal(p.totalPass, 4)
    const modes = Object.fromEntries((p.files as Array<{ file: string; mode: string }>).map(f => [f.file, f.mode]))
    assert.deepEqual(modes, {
      'tests/flag-module.test.ts': 'batch',
      'tests/flag-scoped.test.ts': 'batch',
      'tests/pure-a.test.ts': 'batch',
      'tests/q-cases.test.ts': 'batch',
    })
    assert.deepEqual((p.batching as { fallbacks: unknown[] }).fallbacks, [], 'no batch may fall back to isolated re-runs')
  })

  test('runner e2e: a first-run failure is never silently retried green (flake masker removed)', t => {
    const dir = makeTempDir(t, 't2-noretry-')
    const testsDir = join(dir, 'tests')
    mkdirSync(testsDir)
    const marker = join(dir, 'ran-once')
    // Fails on its first execution and passes on any re-run: the old masker reported this green.
    writeFileSync(join(testsDir, 'flaky-once.test.ts'), [
      `// ${HDR}: deliberately order-dependent fixture`,
      "import assert from 'node:assert/strict'",
      "import { existsSync, writeFileSync } from 'node:fs'",
      "import { test } from 'node:test'",
      "test('fails first, passes on retry', () => {",
      `  const seen = existsSync(${JSON.stringify(marker)})`,
      `  writeFileSync(${JSON.stringify(marker)}, 'x')`,
      '  assert.equal(seen, true)',
      '})',
    ].join('\n') + '\n')
    writeFileSync(join(testsDir, 'ok.test.ts'), PURE_SRC)
    const qPath = join(dir, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    // The contention-flake retry is visible (FLAKY_PASS + flake ledger, tests/ci-flake-resilience.test.ts);
    // with it opted out, a first-run failure must still fail the run.
    const res = runFastRunner(dir, ['--tests-dir', testsDir, '--quarantine', qPath, '--no-flake-retry'])
    assert.notEqual(res.status, 0, `a failing file must fail the run:\n${res.stdout}`)
    const p = res.parsed!
    assert.equal(p.ok, false)
    assert.deepEqual((p.failedFiles as Array<{ file: string }>).map(f => f.file), ['tests/flaky-once.test.ts'])
    assert.equal('recoveredInIsolation' in p, false)
    const files = p.files as Array<{ file: string; mode: string }>
    assert.equal(files.find(f => f.file === 'tests/flaky-once.test.ts')?.mode, 'isolated', 'header opt-in isolates the file')
  })
})

// Consolidated from tests/t2-signal-ledger.test.ts.
describe('test-signal ledger guards', () => {
  /**
   * T2 signal ledger guards (Test-Suite v2 Move 4):
   *   1. the Bug Museum canary (`scripts/check-test-signal.ts`) catches 100% of its injected faults across >= 6 museum
   *      exhibits spanning all five escaped v9 bug classes, never mutates the working tree, and fails closed on stale
   *      anchors (`not_applied`) and inert mutations (`escaped`) so the kill rate can never be vacuous;
   *   2. `scripts/check-unwired.ts` active-engine reachability flags a synthetic active-zone module that is only imported
   *      by a legacy module, a test, a script, or nothing — while product-reachable (static + dynamic import) modules and
   *      type-only modules pass — and honors its shrink-only baseline.
   * Hermetic: temp repos + loopback-only child processes; $0 LLM.
   */

  const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const ESCAPED_V9_CLASSES = [
    'graphql-200-errors-typed-denial', 'monorepo-packages-traversal-false-reject', 'orm-unguarded-pk-lookup',
    'sca-unused-subpath-false-confirmed', 'multiplexed-nk-isolation',
  ] as const

  const sha = (rel: string): string => createHash('sha256').update(readFileSync(join(REPO_ROOT, rel))).digest('hex')

  // ---- 1. Bug Museum canary -------------------------------------------------------------------------------------

  test('bug museum: >= 6 exhibits covering all five escaped classes; every exhibit names real ledger rows', () => {
    assert.ok(BUG_MUSEUM_FAULTS.length >= 6, `need >= 6 exhibits, have ${BUG_MUSEUM_FAULTS.length}`)
    assert.equal(new Set(BUG_MUSEUM_FAULTS.map(f => f.id)).size, BUG_MUSEUM_FAULTS.length, 'duplicate exhibit id')
    const classes = new Set(BUG_MUSEUM_FAULTS.map(f => f.bugClass))
    for (const c of ESCAPED_V9_CLASSES) assert.ok(classes.has(c), `no museum exhibit for escaped class ${c}`)
    const rowIds = new Set(LEDGER_ROWS.map(r => r.id))
    for (const f of BUG_MUSEUM_FAULTS) {
      assert.ok(f.file.startsWith('src/server/'), `${f.id}: exhibits target engine source, got ${f.file}`)
      assert.ok(f.expectedRows.length > 0 && f.expectedRows.every(r => rowIds.has(r)), `${f.id}: unknown expected ledger row`)
      assert.notEqual(f.find, f.replace)
    }
  })

  test('bug museum: 100% kill rate, tree untouched, stale anchors and inert mutations fail closed', async () => {
    const stale: BugMuseumFault = {
      id: 'synthetic-stale-anchor', bugClass: 'synthetic', file: 'src/server/protocol/operation-ir.ts',
      find: 'this anchor does not exist in the module', replace: 'x', expectedRows: ['graphql-idor-vulnerable'],
    }
    const inert: BugMuseumFault = {
      id: 'synthetic-inert-comment', bugClass: 'synthetic', file: 'src/server/protocol/operation-ir.ts',
      find: 'Pure, synchronous, zero I/O, zero external dependencies', replace: 'Pure, synchronous, zero I/O, zero external deps (inert)',
      expectedRows: ['graphql-idor-vulnerable', 'graphql-idor-clean'],
    }
    const targets = [...new Set(BUG_MUSEUM_FAULTS.map(f => f.file))]
    const before = new Map(targets.map(f => [f, sha(f)] as const))

    const summary = await runTestSignalCanary({ faults: [...BUG_MUSEUM_FAULTS, stale, inert] })

    for (const f of targets) assert.equal(sha(f), before.get(f), `${f} was mutated on disk; faults must stay in memory`)
    assert.equal(summary.baseline.ok, true, `un-faulted ledger baseline must be green: ${summary.baseline.failedRows.join(', ')}`)
    const museum = summary.faults.filter(f => BUG_MUSEUM_FAULTS.some(m => m.id === f.id))
    const escapedOrBroken = museum.filter(f => f.verdict !== 'caught').map(f => `${f.id}=${f.verdict}${f.error ? `(${f.error})` : ''}`)
    assert.deepEqual(escapedOrBroken, [], 'every museum exhibit must be caught by one of its expected ledger rows')
    assert.equal(museum.length, BUG_MUSEUM_FAULTS.length)
    assert.equal(summary.faults.find(f => f.id === stale.id)?.verdict, 'not_applied', 'a missing anchor is never counted as caught')
    assert.equal(summary.faults.find(f => f.id === stale.id)?.anchorMatches, 0)
    assert.equal(summary.faults.find(f => f.id === inert.id)?.verdict, 'escaped', 'a behavior-preserving mutation must surface as an escape')
    assert.equal(summary.ok, false, 'any non-caught exhibit fails the canary')
    assert.equal(summary.caught, BUG_MUSEUM_FAULTS.length)
    assert.equal(summary.killRate, `${BUG_MUSEUM_FAULTS.length}/${BUG_MUSEUM_FAULTS.length + 2}`)
  })

  test('bug museum: classification only credits failures in the exhibit\'s expected rows', () => {
    const fault = BUG_MUSEUM_FAULTS[0]!
    const run = (applied: boolean, failed: string[]) => ({
      ok: failed.length === 0, elapsedMs: 1, fixtureErrors: {},
      fault: { id: fault.id, applied, anchorMatches: applied ? 1 : 0, loaded: true },
      rows: LEDGER_ROWS.map(r => ({ id: r.id, ok: !failed.includes(r.id), missing: [], unexpected: [] })),
    })
    assert.equal(classifyFaultRun(fault, run(true, [fault.expectedRows[0]!])).verdict, 'caught')
    assert.equal(classifyFaultRun(fault, run(true, ['sca-unused-subpath'])).verdict, 'escaped', 'an unrelated row failing is not a catch')
    assert.equal(classifyFaultRun(fault, run(true, [])).verdict, 'escaped')
    assert.equal(classifyFaultRun(fault, run(false, [fault.expectedRows[0]!])).verdict, 'not_applied')
  })

  // ---- 2. check-unwired active-engine reachability --------------------------------------------------------------

  const EMPTY_BASELINE: UnwiredBaseline = { version: 1, allowedCycles: [], keepUnwired: [], baselinedExports: [] }

  function withSyntheticRepo(fn: (root: string) => void): void {
    const root = mkdtempSync(join(tmpdir(), 'kovo-t2-unwired-'))
    const put = (rel: string, text: string): void => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), text) }
    try {
      put('src/server.ts', "import { Execution } from './server/execution.ts'\nexport const server = new Execution()\n")
      put('src/actions.ts', "export async function lazyAction() { const m = await import('./server/protocol/lazy-codec.ts'); return m.lazyCodec() }\n")
      put('src/server/execution.ts', [
        "import { liveHelper } from './engine/live-helper.ts'",
        "import { runRecon } from './discovery/providers/phase0-recon.ts'",
        'export class Execution { run() { return [liveHelper(), runRecon()] } }',
      ].join('\n'))
      put('src/server/discovery/providers/phase0-recon.ts', "import { legacyOnly } from '../../engine/legacy-only.ts'\nexport function runRecon() { return legacyOnly() }\n")
      put('src/server/engine/live-helper.ts', 'export function liveHelper() { return 1 }\n')
      put('src/server/engine/legacy-only.ts', 'export function legacyOnly() { return 2 }\n')
      put('src/server/engine/test-only.ts', 'export function testOnly() { return 3 }\n')
      put('src/server/discovery/audit/bench-only.ts', 'export function benchOnly() { return 4 }\n')
      put('src/server/engine/orphan.ts', 'export function orphan() { return 5 }\n')
      put('src/server/engine/shapes.ts', 'export interface Shape { readonly id: string }\n')
      put('src/server/protocol/lazy-codec.ts', 'export function lazyCodec() { return 6 }\n')
      put('tests/test-only.test.ts', "import { testOnly } from '../src/server/engine/test-only.ts'\ntestOnly()\n")
      put('scripts/bench.ts', "import { benchOnly } from '../src/server/discovery/audit/bench-only.ts'\nbenchOnly()\n")
      fn(root)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }

  test('check-unwired: active-engine module reached only via legacy / tests / scripts / nothing is flagged', () => {
    withSyntheticRepo(root => {
      const res = runUnwiredCheck({ rootDir: root, baseline: EMPTY_BASELINE, moveLedger: EMPTY_MOVE_LEDGER, requireCyclePins: false, activeEngineBaseline: [] })
      const ae = res.activeEngine
      const byFile = new Map(ae.unreachable.map(u => [u.file, u] as const))
      assert.equal(byFile.get('src/server/engine/legacy-only.ts')?.reason, 'legacy_only', 'imported only by phase0-recon: legacy transit confers no reachability')
      assert.deepEqual(byFile.get('src/server/engine/legacy-only.ts')?.importers, ['src/server/discovery/providers/phase0-recon.ts'])
      assert.equal(byFile.get('src/server/engine/test-only.ts')?.reason, 'test_only')
      assert.equal(byFile.get('src/server/discovery/audit/bench-only.ts')?.reason, 'scripts_only', 'benchmark scripts never make a module live')
      assert.equal(byFile.get('src/server/engine/orphan.ts')?.reason, 'orphan')
      for (const live of ['src/server/execution.ts', 'src/server/engine/live-helper.ts', 'src/server/protocol/lazy-codec.ts']) {
        assert.equal(byFile.has(live), false, `${live} is product-reachable (static or dynamic import) and must pass`)
      }
      assert.equal(byFile.has('src/server/engine/shapes.ts'), false, 'type-only modules are not wiring candidates')
      assert.deepEqual(ae.newUnreachable.map(u => u.file).sort(), [...byFile.keys()].sort(), 'empty baseline: every unreachable module is new')
      assert.equal(ae.unreachable.length, 4)
      assert.equal(res.ok, false, 'new unreachable active-engine modules fail the check')
    })
  })

  test('check-unwired: active-engine baseline ratchet absorbs known modules and reports stale entries', () => {
    withSyntheticRepo(root => {
      const known = ['src/server/discovery/audit/bench-only.ts', 'src/server/engine/legacy-only.ts', 'src/server/engine/orphan.ts', 'src/server/engine/test-only.ts']
      const res = runUnwiredCheck({
        rootDir: root, baseline: EMPTY_BASELINE, moveLedger: EMPTY_MOVE_LEDGER, requireCyclePins: false,
        activeEngineBaseline: [...known, 'src/server/engine/live-helper.ts'],
      })
      assert.deepEqual(res.activeEngine.newUnreachable, [])
      assert.deepEqual(res.activeEngine.staleBaseline, ['src/server/engine/live-helper.ts'], 'a baselined module that is now wired is a prune NOTE')
    })
  })

  test('check-unwired: active-engine constants are coherent (baseline entries live inside active zones; legacy outside)', () => {
    const inZone = (f: string): boolean => ACTIVE_ENGINE_ZONES.some(z => (z.endsWith('/') ? f.startsWith(z) : f === z))
    for (const b of ACTIVE_ENGINE_UNREACHABLE_BASELINE) assert.ok(inZone(b), `${b}: baseline entry outside active zones`)
    assert.equal(new Set(ACTIVE_ENGINE_UNREACHABLE_BASELINE).size, ACTIVE_ENGINE_UNREACHABLE_BASELINE.length)
    for (const l of LEGACY_ENGINE_MODULES) assert.equal(inZone(l), false, `${l}: a legacy module cannot also be an active zone`)
  })
})
