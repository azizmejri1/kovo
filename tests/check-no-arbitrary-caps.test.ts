/**
 * `scripts/check-no-arbitrary-caps.ts`: the four zero-arbitrary-caps AST rules, `kovo-cap: physical:` /
 * `kovo-cap: render:` exemptions, scan exclusions, and the per-file down-only ratchet.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  type ArbitraryCapBaseline,
  type ArbitraryCapRule,
  compareBaselineToBase,
  DEFAULT_BASELINE_REL,
  loadBaseline,
  maxAlternationBareWords,
  nextBaseline,
  runArbitraryCapsCheck,
  scanArbitraryCapsSource,
} from '../scripts/check-no-arbitrary-caps.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-no-arbitrary-caps.ts')

const scan = (source: string, serverRel = 'engine/x.ts', globalStringNames?: ReadonlySet<string>) =>
  scanArbitraryCapsSource(source, { serverRel, ...(globalStringNames ? { globalStringNames } : {}) })
const rules = (source: string, serverRel?: string): ArbitraryCapRule[] => scan(source, serverRel).hits.map(h => h.rule)

function scratchRepo(t: { after: (fn: () => void) => void }, files: Record<string, string>, baseline?: ArbitraryCapBaseline): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-arbitrary-caps-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) writeAt(root, rel, text)
  if (baseline) writeAt(root, DEFAULT_BASELINE_REL, JSON.stringify(baseline))
  return root
}

function writeAt(root: string, rel: string, text: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, text)
}

function cli(root: string, ...args: string[]): { code: number; out: string } {
  try {
    const out = execFileSync(process.execPath, [SCRIPT, '--root', root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    return { code: 0, out }
  } catch (err) {
    const e = err as { status: number; stdout: string; stderr: string }
    return { code: e.status, out: `${e.stdout}${e.stderr}` }
  }
}

test('rule (a) ARBITRARY-SLICE: literal count draws on arrays, not strings or structural slices', () => {
  assert.deepEqual(rules('export const f = (items: Lead[]) => items.filter(Boolean).slice(0, 5)\n'), ['ARBITRARY-SLICE'])
  assert.deepEqual(rules('export function f(xs: number[]) { xs.splice(10) }\n'), ['ARBITRARY-SLICE'], 'single-arg splice truncation')
  assert.deepEqual(rules('export const f = (rows: unknown) => (rows as Row[]).slice(0, 2 * 8)\n'), ['ARBITRARY-SLICE'], 'literal arithmetic counts')
  assert.deepEqual(rules('export const f = (o: { ids: string[] }) => o.ids.slice(0, 3)\n'), ['ARBITRARY-SLICE'], 'string[] is an array')
  // Strings and structural (non-cap) slices are not frontier draws.
  assert.deepEqual(rules([
    'export function f(name: string, opt?: string | undefined, xs: string[], n: number) {',
    '  const label = `${name}!`',
    "  const derived = name + '-x'",
    '  return [name.slice(0, 5), opt?.slice(0, 4), label.slice(0, 9), derived.slice(0, 3), name.trim().toLowerCase().slice(0, 8),',
    "    String(xs).slice(0, 7), JSON.stringify(xs).slice(0, 80), xs.join(',').slice(0, 40), 'abc'.slice(0, 1),",
    '    xs.slice(0, -1), xs.slice(0, n), xs.slice(1, 3), xs.splice(0), xs.splice(0, 1), randomUUID().slice(0, 8)]',
    '}',
  ].join('\n')), [])
  assert.deepEqual(rules('const clip = (s: unknown): string => String(s)\nexport const f = (v: unknown) => clip(v).slice(0, 12)\n'), [], 'same-file string-returning helper')
  assert.deepEqual(scan('export const f = (v: unknown) => redact(v).slice(0, 12)\n', 'engine/x.ts', new Set(['redact'])).hits, [], 'cross-file string-returning export')
  assert.deepEqual(rules('export const f = (v: unknown) => redact(v).slice(0, 12)\n'), ['ARBITRARY-SLICE'], 'unknown receivers are presumed arrays')
  assert.deepEqual(rules('export const f = (xs: Lead[]) => boundedTake(xs, { guardId: "LEADS_BYTES", maxBytes: 4096, spill })\n'), [], 'boundedTake is the sanctioned draw')
})

test('rule (b) COUNT-CAP-CONST: MAX_/DEFAULT_/_CAP/topN count literals; physical units and the budgets module allowed', () => {
  const src = [
    'export const MAX_LEADS = 50',
    'const DEFAULT_PAGE = 200',
    'const RESULT_CAP = 8, OTHER = 3',
    'const TOP_N = 5',
    'const topNLeads = 3',
    'const MAX_WINDOW = 8 * 1024',
    'const MAX_BODY_BYTES = 1024',
    'const DEFAULT_TIMEOUT_MS = 5_000',
    'const MAX_SPEND_USD = 2',
    'const MAX_REQUESTS_PER_RUN = 900',
    'const MAX_RPS = 20, MAX_GRAPH_DEPTH = 6, DEFAULT_CONCURRENCY = 4',
    "const MAX_LABEL = 'x'",
    'const MAX_FROM_BUDGET = budgets.maxLeads',
    'let MAX_MUTABLE = 5',
    'const LIMIT = 5',
  ].join('\n')
  const hits = scan(src).hits
  assert.deepEqual(hits.map(h => h.line), [1, 2, 3, 4, 5, 6], 'MAX_LEADS, DEFAULT_PAGE, RESULT_CAP, TOP_N, topNLeads, MAX_WINDOW')
  assert.ok(hits.every(h => h.rule === 'COUNT-CAP-CONST'))
  assert.deepEqual(rules('export const MAX_LEADS = 50\n', 'run-safety-budgets.ts'), [], 'the budgets module is where counts belong')
  assert.deepEqual(rules('function f() { const MAX_INNER = 9; return MAX_INNER }\n'), ['COUNT-CAP-CONST'], 'nested consts count too')
})

test('rule (c) UNPAGED-STORE-READ: literal page limits and single-page store reads outside the route layer', () => {
  const src = [
    'export function f(storage: S, runId: string, filter: F, limit: number, offset: number) {',
    '  resolvePageLimit(filter.limit, 500)',
    '  storage.listEndpoints(runId)',
    '  storage.listFacts(runId, { includeTainted: false, limit: 500 })',
    "  storage.searchExchanges(runId, '', { limit: 10 })",
    '  storage.listEndpoints(runId, filter)',
    '  storage.listEndpoints(runId, { ...filter })',
    // paged / forwarding forms
    '  resolvePageLimit(filter.limit, limit)',
    '  storage.listEndpoints(runId, { ...filter, limit, offset })',
    '  storage.listFacts(runId, { includeTainted: true, limit, offset: 0 })',
    "  storage.searchExchanges(runId, '', { offset, limit })",
    '  repo.listEndpoints(...args)',
    '  return runId.toString() + String(limit).toString()',
    '}',
  ].join('\n')
  assert.deepEqual(scan(src, 'engine/x.ts').hits.map(h => [h.rule, h.line]), [2, 3, 4, 5, 6, 7].map(l => ['UNPAGED-STORE-READ', l]))
  assert.deepEqual(rules(src, 'routes/runs.ts'), [], 'route layer pages on behalf of the client')
  assert.deepEqual(rules(src, 'app/rpc/runs.ts'), [], 'app/rpc is the current route layer')
})

test('rule (d) WORDLIST-REGEX: > 6 bare alternation words in engine/ and discovery/ only', () => {
  const seven = 'export const R = /\\b(?:alpha|bravo|charlie|delta|echo|foxtrot|golf)\\b/i\n'
  const six = 'export const R = /^(?:alpha|bravo|charlie|delta|echo|foxtrot)$/\n'
  assert.deepEqual(rules(seven, 'engine/x.ts'), ['WORDLIST-REGEX'])
  assert.deepEqual(rules(seven, 'discovery/providers/x.ts'), ['WORDLIST-REGEX'])
  assert.deepEqual(rules(seven, 'verify/x.ts'), [], 'out of scope directory')
  assert.deepEqual(rules(six, 'engine/x.ts'), [], 'six words is the ceiling')
  assert.deepEqual(rules("export const R = new RegExp('alpha|bravo|charlie|delta|echo|foxtrot|golf')\n", 'engine/x.ts'), ['WORDLIST-REGEX'])
  assert.deepEqual(rules('export const R = /"(get|post|put|patch|delete|head|options)"/i\n', 'engine/x.ts'), [], 'HTTP method grammar is not a word list')
  assert.deepEqual(rules('// kovo-cap: render:not-applicable\nexport const R = /alpha|bravo|charlie|delta|echo|foxtrot|golf/\n', 'engine/x.ts'), ['WORDLIST-REGEX'], 'kovo-cap annotations do not exempt word lists')
  assert.equal(maxAlternationBareWords('a(?:bb|cc)|[a|b|c|d|e|f|g|h]|\\|x'), 0, 'classes, escapes, and short tokens are opaque')
  assert.equal(maxAlternationBareWords('(?:one|two|six(?:alpha|bravo|charlie))'), 3)
})

test('exemptions: kovo-cap physical:<GUARD_ID> / render:<reason> on the hit or the comment block above it', () => {
  const exempt = [
    '// kovo-cap: physical:LEAD_DRAW_BYTES',
    'export const a = (xs: Lead[]) => xs.slice(0, 5)',
    'export const b = (xs: Lead[]) => xs.slice(0, 5) // kovo-cap: render:ui-preview',
    '// The prompt window only renders a handful of examples.',
    '// kovo-cap: render:prompt-example-window',
    'export const MAX_EXAMPLES = 3',
    'export const c = {',
    '  // kovo-cap: render:summary-chip',
    '  ids: ids.slice(0, 4),',
    '}',
  ].join('\n')
  const res = scan(exempt)
  assert.deepEqual(res.hits, [])
  assert.deepEqual(res.exemptions.map(e => [e.rule, e.kind, e.detail]), [
    ['ARBITRARY-SLICE', 'physical', 'LEAD_DRAW_BYTES'],
    ['ARBITRARY-SLICE', 'render', 'ui-preview'],
    ['COUNT-CAP-CONST', 'render', 'prompt-example-window'],
    ['ARBITRARY-SLICE', 'render', 'summary-chip'],
  ])
  // A comment separated by code does not govern the hit; malformed annotations are hits plus BAD-ANNOTATION.
  assert.deepEqual(rules('// kovo-cap: physical:X\nconst y = 1\nexport const a = (xs: Lead[]) => xs.slice(0, 5)\n'), ['ARBITRARY-SLICE'])
  const bad = scan('// kovo-cap: physical:\nexport const a = (xs: Lead[]) => xs.slice(0, 5)\n')
  assert.deepEqual(bad.hits.map(h => h.rule), ['ARBITRARY-SLICE'])
  assert.deepEqual(bad.badAnnotations.map(v => [v.rule, v.line]), [['BAD-ANNOTATION', 1]])
})

test('scan scope: src/server minus kernel/ and test files', t => {
  const hit = 'export const f = (xs: Lead[]) => xs.slice(0, 5)\n'
  const root = scratchRepo(t, {
    'src/server/engine/a.ts': hit,
    'src/server/kernel/k.ts': hit,
    'src/server/engine/a.test.ts': hit,
    'src/server/engine/a.spec.ts': hit,
    'src/server/engine/__tests__/b.ts': hit,
    'src/server/types.d.ts': hit,
  })
  const report = runArbitraryCapsCheck(root, { version: 1, files: {} })
  assert.equal(report.filesScanned, 1)
  assert.deepEqual(Object.keys(report.counts), ['src/server/engine/a.ts'])
})

test('ratchet: new hits and increases fail; decreases pass and lower via --update-baseline only', t => {
  const one = 'export const f = (xs: Lead[]) => xs.slice(0, 5)\n'
  const two = `${one}export const g = (xs: Lead[]) => xs.slice(0, 6)\n`
  const root = scratchRepo(t, { 'src/server/engine/a.ts': two })
  assert.equal(cli(root).code, 2, 'missing baseline is a usage error')
  assert.equal(cli(root, '--update-baseline').code, 2, 'bootstrap needs --force-init')
  assert.equal(cli(root, '--update-baseline', '--force-init').code, 0)
  const baselinePath = join(root, DEFAULT_BASELINE_REL)
  assert.deepEqual(loadBaseline(baselinePath)!.files, { 'src/server/engine/a.ts': { 'ARBITRARY-SLICE': 2 } })
  assert.equal(cli(root).code, 0)

  // Increase in a baselined file.
  writeAt(root, 'src/server/engine/a.ts', `${two}export const h = (xs: Lead[]) => xs.slice(0, 7)\n`)
  let r = cli(root)
  assert.equal(r.code, 1)
  assert.match(r.out, /MONOTONE-RATCHET\] ARBITRARY-SLICE count rose 2 -> 3/)
  assert.equal(cli(root, '--update-baseline').code, 1, 'update refuses to raise')
  assert.deepEqual(loadBaseline(baselinePath)!.files['src/server/engine/a.ts'], { 'ARBITRARY-SLICE': 2 })

  // New file / new rule in a baselined file.
  writeAt(root, 'src/server/engine/a.ts', two)
  writeAt(root, 'src/server/discovery/b.ts', 'export const MAX_ITEMS = 9\n')
  r = cli(root)
  assert.equal(r.code, 1)
  assert.match(r.out, /src\/server\/discovery\/b\.ts:1 \[MONOTONE-RATCHET\] new file has 1 COUNT-CAP-CONST/)
  writeAt(root, 'src/server/discovery/b.ts', 'export const MAX_ITEMS_BYTES = 9\n')

  // Decrease passes, is reported, and --update-baseline moves the baseline down.
  writeAt(root, 'src/server/engine/a.ts', one)
  r = cli(root)
  assert.equal(r.code, 0)
  assert.match(r.out, /1 file\(s\) below baseline/)
  assert.equal(cli(root, '--update-baseline').code, 0)
  assert.deepEqual(loadBaseline(baselinePath)!.files, { 'src/server/engine/a.ts': { 'ARBITRARY-SLICE': 1 } })
  writeAt(root, 'src/server/engine/a.ts', 'export const ok = 1\n')
  assert.equal(cli(root, '--update-baseline').code, 0)
  assert.deepEqual(loadBaseline(baselinePath)!.files, {}, 'fully retired files leave the baseline')

  // nextBaseline is the pure core of the same policy.
  const prev: ArbitraryCapBaseline = { version: 1, files: { 'src/server/x.ts': { 'WORDLIST-REGEX': 2 } } }
  const { baseline, refused } = nextBaseline(prev, { 'src/server/x.ts': { 'WORDLIST-REGEX': 3 }, 'src/server/y.ts': { 'COUNT-CAP-CONST': 1 } }, false)
  assert.deepEqual(baseline.files, { 'src/server/x.ts': { 'WORDLIST-REGEX': 2 } })
  assert.deepEqual(refused, ['src/server/x.ts WORDLIST-REGEX 2 -> 3', 'src/server/y.ts COUNT-CAP-CONST 0 -> 1'])
})

test('scripts/ scope: invented count / TTL / limit caps fail rule (b); telemetry and physical units pass', () => {
  const scriptRules = (source: string, serverRel = 'foo.ts') => scanArbitraryCapsSource(source, { serverRel, scope: 'scripts' }).hits
  assert.deepEqual(scriptRules('const MAX_ACTIVE_EXPERIMENTS = 3\n').map(h => [h.rule, h.file]), [['COUNT-CAP-CONST', 'scripts/foo.ts']])
  assert.deepEqual(scriptRules('export const MAX_TTL_DAYS = 14\n').map(h => h.rule), ['COUNT-CAP-CONST'])
  assert.deepEqual(scriptRules('const CACHE_TTL_MS = 14 * 24 * 3600 * 1000, RUN_LIMIT = 5, TTL_DAYS = 3\n').length, 3, 'TTL is never physical')
  assert.deepEqual(scriptRules('const MAX_ROUNDS = 4\n', 'lib/loop.mjs').length, 1, '.mjs parses as JS')
  // Informational telemetry and physical bounds are not caps; scripts/ holds rule (b) only (display slices are fine).
  assert.deepEqual(scriptRules([
    'const activeExperiments = experiments.length',
    "console.log(JSON.stringify({ event: 'experiments', active: activeExperiments, oldestAgeDays: ageDays(experiments) }))",
    'const MAX_WAIT_MS = 5_000, DEFAULT_CONCURRENCY = 4',
    'const head = rows.slice(0, 20)',
    "const MAX_LABEL = 'x'",
  ].join('\n')), [])
  // src/server keeps its original name set: `_LIMIT` / `_TTL_MS` widening is scripts-only.
  assert.deepEqual(rules('const CACHE_TTL_MS = 60_000, RUN_LIMIT = 5\n'), [])
})

test('scripts/ ratchet: new caps fail the CLI; the scope bootstraps once and is then down-only against the base', t => {
  const telemetry = 'export const report = (xs: unknown[]) => console.log(JSON.stringify({ active: xs.length }))\n'
  const root = scratchRepo(t, {
    'src/server/a.ts': 'export const ok = 1\n',
    'scripts/foo.ts': telemetry,
    'scripts/check-no-arbitrary-caps.ts': 'const MAX_SELF = 1\n',
    'scripts/foo.test.ts': 'const MAX_FIXTURE = 2\n',
  }, { version: 1, files: {} })
  assert.equal(cli(root).code, 0, 'telemetry-only scripts pass; the checker and tests are not scanned')
  for (const cap of ['const MAX_ACTIVE_EXPERIMENTS = 3', 'export const MAX_TTL_DAYS = 14']) {
    writeAt(root, 'scripts/foo.ts', `${telemetry}${cap}\n`)
    const r = cli(root)
    assert.equal(r.code, 1, cap)
    assert.match(r.out, /scripts\/foo\.ts:2 \[MONOTONE-RATCHET\] new file has 1 COUNT-CAP-CONST/)
  }
  writeAt(root, 'scripts/lib/bar.mjs', 'export const MAX_ROUNDS = 4\n')
  assert.match(cli(root).out, /scripts\/lib\/bar\.mjs:1 \[MONOTONE-RATCHET\]/)

  // A pre-`scopes` baseline (src/server only) bootstraps scripts/ once; afterwards scripts/ raises are refused.
  const legacy: ArbitraryCapBaseline = { version: 1, files: { 'src/server/x.ts': { 'COUNT-CAP-CONST': 1 } } }
  const counts = { 'src/server/x.ts': { 'COUNT-CAP-CONST': 2 }, 'scripts/foo.ts': { 'COUNT-CAP-CONST': 1 } }
  const boot = nextBaseline(legacy, counts, false)
  assert.deepEqual(boot.refused, ['src/server/x.ts COUNT-CAP-CONST 1 -> 2'])
  assert.deepEqual(boot.baseline.scopes, ['src/server', 'scripts'])
  assert.deepEqual(boot.baseline.files['scripts/foo.ts'], { 'COUNT-CAP-CONST': 1 })
  assert.deepEqual(compareBaselineToBase(legacy, boot.baseline), [], 'bootstrapping a new scope is not a raise')
  const raised: ArbitraryCapBaseline = { ...boot.baseline, files: { ...boot.baseline.files, 'scripts/new.mjs': { 'COUNT-CAP-CONST': 1 } } }
  assert.deepEqual(compareBaselineToBase(boot.baseline, raised), ['scripts/new.mjs COUNT-CAP-CONST 0 -> 1'])
  assert.deepEqual(nextBaseline(boot.baseline, { 'scripts/new.mjs': { 'COUNT-CAP-CONST': 1 } }, false).refused, ['scripts/new.mjs COUNT-CAP-CONST 0 -> 1'])
  const { scopes: _dropped, ...unscoped } = raised
  assert.deepEqual(compareBaselineToBase(boot.baseline, unscoped), ['scope scripts dropped', 'scripts/new.mjs COUNT-CAP-CONST 0 -> 1'])
})

test('malformed baselines fail closed; the committed baseline loads and never lists kernel or test files', t => {
  const root = scratchRepo(t, { 'src/server/a.ts': 'export const ok = 1\n' })
  writeAt(root, DEFAULT_BASELINE_REL, JSON.stringify({ version: 1, files: { 'src/server/a.ts': { 'NOT-A-RULE': 1 } } }))
  assert.equal(cli(root).code, 2)
  writeAt(root, DEFAULT_BASELINE_REL, JSON.stringify({ version: 1, files: { 'src/server/a.ts': { 'ARBITRARY-SLICE': -1 } } }))
  assert.equal(cli(root).code, 2)
  writeAt(root, DEFAULT_BASELINE_REL, JSON.stringify({ version: 1, scopes: ['src/server', 'tests'], files: {} }))
  assert.equal(cli(root).code, 2, 'unknown scan scope')

  const committed = loadBaseline(join(REPO_ROOT, DEFAULT_BASELINE_REL))
  assert.ok(committed && Object.keys(committed.files).length > 0)
  assert.deepEqual(committed.scopes, ['src/server', 'scripts'])
  for (const file of Object.keys(committed.files)) {
    const scoped = file.startsWith('src/server/') ? !file.startsWith('src/server/kernel/') : file.startsWith('scripts/')
    assert.ok(scoped && file !== 'scripts/check-no-arbitrary-caps.ts' && !/\.(?:test|spec)\.[^./]+$/.test(file), file)
  }
  assert.deepEqual(JSON.parse(readFileSync(join(REPO_ROOT, DEFAULT_BASELINE_REL), 'utf8')).version, 1)
})
