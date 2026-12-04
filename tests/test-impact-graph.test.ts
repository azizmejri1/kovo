/**
 * Reverse-import-graph test selector (`scripts/lib/test-impact.ts`) + opt-in `worker-gate.sh --scope=graph`.
 *
 *  1. Closure: transitive static imports, dynamic `import()`, barrel `export * from`, template-import
 *     directory prefixes, repo path literals (spawned files + their imports) select the right suites;
 *     type-only imports, comments, and import-looking text inside string fixtures do not.
 *  2. Always-on spine (kernel-*, path-parity, sys-contract-canary, finding-ledger, sim cassette replay) and
 *     opaque (`import(variable)`) suites are always selected; excluded/UI-pinned suites never are.
 *  3. Every fail-closed trigger forces `mode: 'full'`.
 *  4. Real repo: the graph builds with zero resolution errors, the regex scanner is a superset of the
 *     TypeScript-parser value edges for src/**, the reviewed dynamic-import table is fresh, and the
 *     selector stays within its CPU budget (best-of-3 thread CPU time, robust to gate CPU contention).
 *  5. worker-gate.sh: default plan unchanged (src diff → full); `--scope=graph` / KOVO_GATE_GRAPH_SCOPE=1
 *     plans mode=graph with the selected suites; KOVO_GATE_FULL=1 still wins.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildImportGraph,
  computeImpactedTests,
  DYNAMIC_IMPORT_RESOLUTIONS,
  type ImpactResult,
} from '../scripts/lib/test-impact.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const FILLERS = 20

function write(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
}

const T = (body: string): string => `import { test } from 'node:test'\n${body}\ntest('x', () => {})\n`

/** Hermetic mini-repo exercising every edge kind; FILLERS unrelated suites keep closures under 40%. */
function makeFixture(t: { after: (fn: () => void) => void }): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-test-impact-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  write(root, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: ['src/server/kernel/core.ts'] }))
  write(
    root,
    'scripts/run-fast-tests.sh',
    'EXCLUDE_SPECS=(\n  "docker-live|tests/excluded.test.ts|needs docker"\n)\n' +
      'UI_TIER_PINNED=(\n  "ui-pinned|tests/ui-pinned.test.ts|chromium"\n)\n',
  )
  write(root, 'src/c.ts', 'export const c = 1\n')
  write(root, 'src/b.ts', "import { c } from './c.ts'\nexport const b = c + 1\n")
  write(root, 'src/a.ts', "import { b } from './b.js'\nexport const a = b + 1\n")
  write(root, 'src/dyn-target.ts', 'export const d = 1\n')
  write(root, 'src/barrel/inner.ts', 'export const inner = 1\n')
  write(root, 'src/barrel/index.ts', "export * from './inner.ts'\n")
  write(root, 'src/typeonly.ts', 'export interface Shape { n: number }\n')
  write(root, 'src/spawned-dep.ts', 'export const dep = 1\n')
  write(root, 'src/spawned.ts', "import { dep } from './spawned-dep.ts'\nconsole.log(dep)\n")
  write(root, 'src/plugins/p1.ts', 'export const p = 1\n')
  write(root, 'src/hub.ts', 'export const hub = 1\n')
  write(root, 'src/server/kernel/core.ts', 'export const k = 1\n')
  write(root, 'src/server/storage/repo.ts', 'export const s = 1\n')
  write(root, 'src/server/boundary/auth.ts', 'export const g = 1\n')
  write(root, 'src/server/execution.ts', 'export const e = 1\n')
  write(root, 'src/skills/guide.md', '# guide\n')

  write(root, 'tests/transitive.test.ts', T("import { a } from '../src/a.ts'\nvoid a"))
  write(root, 'tests/dynamic.test.ts', T("const m = await import('../src/dyn-target.ts')\nvoid m"))
  write(root, 'tests/barrel.test.ts', T("import { inner } from '../src/barrel/index.ts'\nvoid inner"))
  write(root, 'tests/typeonly.test.ts', T("import type { Shape } from '../src/typeonly.ts'\nconst s: Shape = { n: 1 }\nvoid s"))
  write(
    root,
    'tests/spawner.test.ts',
    T("import { join } from 'node:path'\nconst REPO_ROOT = process.cwd()\nexport const entry = join(REPO_ROOT, 'src', 'spawned.ts')"),
  )
  write(root, 'tests/template.test.ts', T("const name = 'p1'\nconst m = await import(`../src/plugins/${name}.ts`)\nvoid m"))
  write(root, 'tests/opaque.test.ts', T('const target = process.env.TARGET ?? "x"\nawait import(target).catch(() => null)'))
  write(
    root,
    'tests/comment-only.test.ts',
    T('/**\n * Mentions `src/c.ts` and \'src/c.ts\' only inside a comment.\n */\n// see \'src/c.ts\''),
  )
  write(
    root,
    'tests/string-fixture.test.ts',
    T("export const fixture = `import { x } from '../src/does-not-exist.ts'\\nawait import('./nope.ts')`"),
  )
  write(root, 'tests/excluded.test.ts', T("import { c } from '../src/c.ts'\nvoid c"))
  write(root, 'tests/ui-pinned.test.ts', T("import { c } from '../src/c.ts'\nvoid c"))
  write(root, 'tests/helpers/uses-c.ts', "export { c } from '../../src/c.ts'\n")
  write(root, 'tests/via-helper.test.ts', T("import { c } from './helpers/uses-c.ts'\nvoid c"))
  write(root, 'tests/kernel-spine.test.ts', T(''))
  write(root, 'tests/path-parity.test.ts', T(''))
  write(root, 'tests/sim/v9-cassette-replay.test.ts', T(''))
  write(root, 'tests/sim/recall-default-on-replay.test.ts', T(''))
  for (let i = 0; i < FILLERS; i++) {
    const hub = i < 13 ? "import { hub } from '../src/hub.ts'\nvoid hub" : ''
    write(root, `tests/filler-${String(i).padStart(2, '0')}.test.ts`, T(hub))
  }
  return root
}

function scoped(root: string, changed: string[]): ImpactResult {
  const r = computeImpactedTests(root, changed, { env: {} })
  assert.equal(r.mode, 'scoped', `expected scoped for ${changed.join(',')}: ${r.reason}`)
  return r
}

const ALWAYS_ON = ['tests/kernel-spine.test.ts', 'tests/path-parity.test.ts', 'tests/sim/recall-default-on-replay.test.ts', 'tests/sim/v9-cassette-replay.test.ts']

describe('computeImpactedTests closure (hermetic fixture)', () => {
  test('transitive static imports select the importing suite (test -> a -> b -> changed c)', (t) => {
    const root = makeFixture(t)
    const r = scoped(root, ['src/c.ts'])
    assert.ok(r.closureTests.includes('tests/transitive.test.ts'), r.closureTests.join(','))
    assert.ok(r.closureTests.includes('tests/via-helper.test.ts'), 'helper re-export chain must be followed')
    for (const f of ALWAYS_ON) assert.ok(r.selectedTests.includes(f), `always-on ${f} missing`)
    assert.deepEqual(r.alwaysOnTests, [...ALWAYS_ON].sort())
    assert.ok(r.selectedTests.includes('tests/opaque.test.ts'), 'opaque suites are always selected')
    assert.deepEqual(r.opaqueTests, ['tests/opaque.test.ts'])
    for (const never of ['tests/excluded.test.ts', 'tests/ui-pinned.test.ts', 'tests/comment-only.test.ts', 'tests/filler-00.test.ts']) {
      assert.equal(r.selectedTests.includes(never), false, `${never} must not be selected`)
    }
    assert.equal(r.fastTestCount, 34)
  })

  test('dynamic import(), barrel export * from, template-import prefix, and path-literal spawn edges', (t) => {
    const root = makeFixture(t)
    assert.ok(scoped(root, ['src/dyn-target.ts']).closureTests.includes('tests/dynamic.test.ts'))
    assert.ok(scoped(root, ['src/barrel/inner.ts']).closureTests.includes('tests/barrel.test.ts'))
    assert.ok(scoped(root, ['src/plugins/p1.ts']).closureTests.includes('tests/template.test.ts'))
    // join(REPO_ROOT, 'src', 'spawned.ts') -> spawned.ts -> spawned-dep.ts: the spawned file's imports run too.
    assert.ok(scoped(root, ['src/spawned-dep.ts']).closureTests.includes('tests/spawner.test.ts'))
  })

  test('type-only imports, comments, and import text inside string fixtures add no edges or errors', (t) => {
    const root = makeFixture(t)
    const r = scoped(root, ['src/typeonly.ts'])
    assert.equal(r.closureTests.includes('tests/typeonly.test.ts'), false, 'import type is erased at runtime')
    // The unresolvable `../src/does-not-exist.ts` lives inside a template literal: not a graph error.
    assert.equal(scoped(root, ['src/c.ts']).closureTests.includes('tests/string-fixture.test.ts'), false)
  })

  test('a changed test file selects itself; allowlisted docs scope without a closure', (t) => {
    const root = makeFixture(t)
    assert.ok(scoped(root, ['tests/filler-19.test.ts']).selectedTests.includes('tests/filler-19.test.ts'))
    write(root, 'docs/guide.md', '# guide\n')
    const doc = scoped(root, ['docs/guide.md'])
    assert.deepEqual(doc.closureTests, [])
  })
})

describe('computeImpactedTests fail-closed triggers', () => {
  const cases: Array<[string, string[], RegExp]> = [
    ['confirmation-kernel manifest file', ['src/server/kernel/core.ts'], /confirmation-kernel/],
    ['src/server/storage/**', ['src/server/storage/repo.ts'], /storage layer/],
    ['src/server/boundary/**', ['src/server/boundary/auth.ts'], /boundary layer/],
    ['src/server/execution.ts', ['src/server/execution.ts'], /execution hub/],
    ['scripts/**', ['scripts/run-fast-tests.sh'], /scripts\/\*\*/],
    ['package.json', ['package.json'], /package manifest/],
    ['package-lock.json', ['package-lock.json'], /package manifest/],
    ['tsconfig.json', ['tsconfig.json'], /TypeScript config/],
    ['tests/QUARANTINE.json', ['tests/QUARANTINE.json'], /quarantine ledger/],
    ['tests/parity/**', ['tests/parity/corpus/case.json'], /parity corpus/],
    ['.github/**', ['.github/workflows/verify.yml'], /CI config/],
    ['non-code under src/', ['src/skills/guide.md'], /non-code file/],
    ['deleted code file', ['src/gone.ts'], /deleted\/missing/],
    ['path outside allowlist', ['benchmarks/x.ts'], /outside graph-scoping allowlist/],
    ['mixed: one trigger among scoped files', ['src/c.ts', 'src/server/storage/repo.ts'], /storage layer/],
    ['empty change list', [], /empty changed-file list/],
  ]
  for (const [label, changed, reason] of cases) {
    test(`${label} forces FULL`, (t) => {
      const root = makeFixture(t)
      const r = computeImpactedTests(root, changed, { env: {} })
      assert.equal(r.mode, 'full', `${label}: ${r.reason}`)
      assert.match(r.reason, reason)
      assert.deepEqual(r.selectedTests, [])
    })
  }

  test('KOVO_GATE_FULL=1 and forceFull force FULL', (t) => {
    const root = makeFixture(t)
    assert.equal(computeImpactedTests(root, ['src/c.ts'], { env: { KOVO_GATE_FULL: '1' } }).mode, 'full')
    assert.equal(computeImpactedTests(root, ['src/c.ts'], { env: {}, forceFull: true }).mode, 'full')
  })

  test('impacted closure above 40% of fast tests forces FULL (and the ratio is configurable)', (t) => {
    const root = makeFixture(t)
    const r = computeImpactedTests(root, ['src/hub.ts'], { env: {} })
    assert.equal(r.mode, 'full')
    assert.match(r.reason, /impacted closure 14\/34 .* exceeds 40%/)
    assert.equal(computeImpactedTests(root, ['src/hub.ts'], { env: {}, maxClosureRatio: 0.5 }).mode, 'scoped')
  })

  test('graph errors fail closed: unresolved real import, malformed kernel manifest', (t) => {
    const root = makeFixture(t)
    write(root, 'tests/broken.test.ts', T("import { nope } from '../src/nope.ts'\nvoid nope"))
    const broken = computeImpactedTests(root, ['src/c.ts'], { env: {} })
    assert.equal(broken.mode, 'full')
    assert.match(broken.reason, /graph builder error .*unresolved import '\.\.\/src\/nope\.ts'/)
    rmSync(join(root, 'tests/broken.test.ts'))
    write(root, 'scripts/kernel-manifest.json', '{not json')
    const bad = computeImpactedTests(root, ['src/c.ts'], { env: {} })
    assert.equal(bad.mode, 'full')
    assert.match(bad.reason, /graph builder error/)
  })
})

const GRAPH_CPU_BUDGET_MS = 1500

describe('real repository', () => {
  const fastRoots = (): string[] => readdirSync(join(REPO_ROOT, 'tests')).filter(n => n.endsWith('.test.ts')).map(n => `tests/${n}`)

  test('graph builds without resolution errors and stays within the CPU budget', () => {
    const target = 'src/server/core/fx/result.ts'
    const cpu = (): number => {
      const u = typeof process.threadCpuUsage === 'function' ? process.threadCpuUsage() : process.cpuUsage()
      return (u.user + u.system) / 1000
    }
    let best = Number.POSITIVE_INFINITY
    let last: ImpactResult | null = null
    // Best-of-N CPU (not wall-clock) with a contention-tolerant ceiling: under 10-worker merge-gate host load
    // (load avg 40-60) cache/scheduler pressure inflates even per-thread CPU by ~1.5-3x. 1500ms still catches an
    // O(N^2) graph build (multi-second on a 1000+ file repo) while surviving contention.
    for (let i = 0; i < 5; i++) {
      const c0 = cpu()
      last = computeImpactedTests(REPO_ROOT, [target], { env: {} })
      best = Math.min(best, cpu() - c0)
    }
    assert.ok(last)
    assert.doesNotMatch(last.reason, /graph builder error/, last.reason)
    assert.ok(last.fastTestCount >= 200 && last.scannedFiles > 1000, `${last.fastTestCount} tests / ${last.scannedFiles} files`)
    assert.ok(best < GRAPH_CPU_BUDGET_MS, `computeImpactedTests best-of-5 CPU ${best.toFixed(0)}ms >= ${GRAPH_CPU_BUDGET_MS}ms`)
    const kernel = computeImpactedTests(REPO_ROOT, ['src/server/protocol/codecs/rest.ts'], { env: {} })
    assert.equal(kernel.mode, 'full')
    assert.match(kernel.reason, /confirmation-kernel/)
  })

  test('regex scanner is a superset of TypeScript-parser value edges for every reachable src/** file', () => {
    const graph = buildImportGraph(REPO_ROOT, fastRoots())
    const config = loadResolverConfig(REPO_ROOT)
    const missing: string[] = []
    let checked = 0
    for (const [file, edges] of graph.forward) {
      if (!file.startsWith('src/') || !/\.tsx?$/.test(file)) continue
      for (const e of extractResolvedImports(file, config)) {
        if (e.kind !== 'value' || !e.isLocal || !e.resolved) continue
        checked++
        if (!edges.has(e.resolved)) missing.push(`${file} -> ${e.resolved} (${e.syntax} '${e.specifier}')`)
      }
    }
    assert.ok(checked > 1000, `expected >1000 value edges, saw ${checked}`)
    assert.deepEqual(missing, [])
  })

  test('DYNAMIC_IMPORT_RESOLUTIONS entries are fresh and callers-kind loaders only receive literals', () => {
    const keys = Object.keys(DYNAMIC_IMPORT_RESOLUTIONS)
    const exact = keys.filter(k => !k.endsWith('/'))
    const graph = buildImportGraph(REPO_ROOT, [...fastRoots(), ...exact])
    for (const key of keys) {
      const dynamic = key.endsWith('/') ? [...graph.dynamicFiles].some(f => f.startsWith(key)) : graph.dynamicFiles.has(key)
      assert.ok(dynamic, `stale DYNAMIC_IMPORT_RESOLUTIONS entry (no non-literal import left): ${key}`)
    }
    // `callers` loaders: every call site must pass a string literal (so the caller's path-literal edge exists).
    const nonLiteral: string[] = []
    for (const name of readdirSync(join(REPO_ROOT, 'tests'))) {
      if (!name.endsWith('.ts')) continue
      const text = readFileSync(join(REPO_ROOT, 'tests', name), 'utf8')
      for (const m of text.matchAll(/\bloadV4Module(?:<[^>]*>)?\(\s*([^)\s][^)]{0,80})/g)) {
        if (!/^['"`][^'"`$]+['"`]/.test(m[1]) && !/relPathFromRepoRoot: string/.test(m[1])) nonLiteral.push(`tests/${name}: ${m[1].slice(0, 40)}`)
      }
    }
    assert.deepEqual(nonLiteral, [])
  })
})

describe('worker-gate.sh --scope=graph wiring', () => {
  function gateRepo(t: { after: (fn: () => void) => void }): { repo: string; base: string } {
    const repo = makeFixture(t)
    mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
    copyFileSync(join(REPO_ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
    copyFileSync(join(REPO_ROOT, 'scripts/lib/test-impact.ts'), join(repo, 'scripts/lib/test-impact.ts'))
    write(repo, 'package.json', '{ "type": "module" }\n')
    const git = (...args: string[]): string => execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
    git('init', '-q', '-b', 'main')
    git('config', 'user.email', 'test-impact@example.invalid')
    git('config', 'user.name', 'Test Impact')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    const base = git('rev-parse', 'HEAD')
    git('checkout', '-q', '-b', 'feat/src-leaf')
    write(repo, 'src/c.ts', 'export const c = 2\n')
    git('commit', '-q', '-am', 'edit leaf')
    return { repo, base }
  }

  function plan(repo: string, base: string, args: string[], env: Record<string, string> = {}): Record<string, unknown> {
    const res = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, KOVO_GATE_BASE_REF: base, KOVO_GATE_FULL: '0', KOVO_GATE_GRAPH_SCOPE: '0', ...env },
    })
    assert.equal(res.status, 0, res.stderr)
    return JSON.parse(res.stdout) as Record<string, unknown>
  }

  test('default stays FULL; --scope=graph and KOVO_GATE_GRAPH_SCOPE=1 plan graph-scoped suites; KOVO_GATE_FULL wins', (t) => {
    const { repo, base } = gateRepo(t)
    const def = plan(repo, base, [])
    assert.equal(def.mode, 'full')
    assert.equal(def.reason, 'touches code/config path: src/c.ts')

    for (const [args, env] of [[['--scope=graph'], {}], [['--scope', 'graph'], {}], [[], { KOVO_GATE_GRAPH_SCOPE: '1' }]] as const) {
      const g = plan(repo, base, [...args], { ...env })
      assert.equal(g.mode, 'graph', JSON.stringify(g))
      assert.equal(g.fastTestMode, 'scoped')
      assert.equal(g.runTsc, true)
      assert.equal(g.runUnwired, true)
      const files = g.scopedTestFiles as string[]
      for (const f of ['tests/transitive.test.ts', 'tests/via-helper.test.ts', ...ALWAYS_ON]) assert.ok(files.includes(f), `${f} not in ${files}`)
      assert.equal(files.includes('tests/filler-00.test.ts'), false)
    }

    const forced = plan(repo, base, ['--scope=graph'], { KOVO_GATE_FULL: '1' })
    assert.equal(forced.mode, 'full')
    assert.match(String(forced.reason), /forced full gate/)
  })

  test('graph selector FULL verdicts keep the FULL plan with the selector reason appended', (t) => {
    const { repo, base } = gateRepo(t)
    write(repo, 'src/server/storage/repo.ts', 'export const s = 2\n')
    const p = plan(repo, base, ['--scope=graph'])
    assert.equal(p.mode, 'full')
    assert.equal(p.fastTestMode, 'full')
    assert.match(String(p.reason), /\[graph scope: full — touches storage layer/)
  })
})
