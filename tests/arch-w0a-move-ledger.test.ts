/**
 * W0-A Ratchet Move Ledger (`scripts/path-moves.json` + `scripts/lib/path-aliases.ts`).
 *
 * Fast hermetic unit tests (temp dirs under `os.tmpdir()`, removed in `after`) covering:
 *   1. Strict fail-closed ledger loading/validation.
 *   2. Canonical / split / lineage alias resolution.
 *   3. Pure re-export shim detection.
 *   4. On-disk ledger validation (targets, shims, expiry, AST fingerprints).
 *   5. `check-function-growth.ts` conserved-mass move/split rule + `--write-baseline`.
 *   6. Alias resolution in `check-unwired.ts`, `check-direct-db-writes.ts`, `check-run-scoped-state.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadSizeBaseline, runFunctionGrowthCheck } from '../scripts/check-function-growth.ts'
import { isSqlWriteStatement, scanDirectDbWrites } from '../scripts/check-direct-db-writes.ts'
import { scanRunScopedState } from '../scripts/check-run-scoped-state.ts'
import { canonicalizeCycle, runUnwiredCheck, updateBaselineMonotone } from '../scripts/check-unwired.ts'
import type { UnwiredBaseline } from '../scripts/check-unwired.ts'
import {
  EMPTY_MOVE_LEDGER,
  compareWaves,
  computeDeclarationsAstFingerprint,
  evaluateAliasedCountBaseline,
  expandKeyAliases,
  expandPathAliases,
  inspectReexportShim,
  isKovoRepoRoot,
  isPureReexportShim,
  ledgerLinkedGroup,
  loadMoveLedger,
  loadRepoMoveLedger,
  parseMoveLedger,
  resolveCanonicalPath,
  resolveHistoricalSources,
  resolveSplitTargets,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import type { PathMoveEntry, PathMoveLedger } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const TEMP_DIRS: string[] = []
after(() => {
  for (const dir of TEMP_DIRS) rmSync(dir, { recursive: true, force: true })
})

function tempRoot(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-w0a-${prefix}-`))
  TEMP_DIRS.push(dir)
  return dir
}

function put(root: string, rel: string, content: string): string {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
  return abs
}

function entry(from: string, to: string, kind: 'move' | 'split' = 'move', extra: Partial<PathMoveEntry> = {}): PathMoveEntry {
  return { from, to, wave: 'W1', shimExpiresWave: 'W4-D', kind, ...extra }
}

function ledgerOf(...moves: PathMoveEntry[]): PathMoveLedger {
  return parseMoveLedger({ version: 1, moves }, 'test-ledger')
}

function writeLedger(root: string, ...moves: PathMoveEntry[]): void {
  put(root, 'scripts/path-moves.json', `${JSON.stringify({ version: 1, moves }, null, 2)}\n`)
}

/** A function declaration spanning exactly `lines` source lines (>= 4). */
function fnSource(name: string, lines: number): string {
  const body = Array.from({ length: lines - 4 }, () => '  x += 1')
  return [`export function ${name}(): number {`, '  let x = 0', ...body, '  return x', '}', ''].join('\n')
}

// ---------------------------------------------------------------------------------------------
// 1. loadMoveLedger / parseMoveLedger
// ---------------------------------------------------------------------------------------------

describe('W0-A loadMoveLedger: strict fail-closed schema validation', () => {
  test('accepts empty and valid ledgers, normalizing repo-relative POSIX paths', () => {
    assert.deepEqual(parseMoveLedger({ version: 1, moves: [] }).moves, [])
    const fp = 'a'.repeat(64)
    const ledger = parseMoveLedger({
      version: 1,
      moves: [
        { from: './src\\server\\old.ts', to: 'src//server/new.ts', wave: 'W1', shimExpiresWave: 'W4-D', kind: 'move', symbols: ['foo'], astFingerprint: fp },
        { from: 'src/server/big.ts', to: 'src/server/big-a.ts', wave: 'W2', shimExpiresWave: 'W4-D', kind: 'split' },
        { from: 'src/server/big.ts', to: 'src/server/big-b.ts', wave: 'W2', shimExpiresWave: 'W4-D', kind: 'split' },
      ],
    })
    assert.equal(ledger.moves[0]!.from, 'src/server/old.ts')
    assert.equal(ledger.moves[0]!.to, 'src/server/new.ts')
    assert.deepEqual(ledger.moves[0]!.symbols, ['foo'])
    assert.equal(ledger.moves[0]!.astFingerprint, fp)

    // The repo's own ledger loads and validates against the tree.
    const repoLedger = loadMoveLedger(REPO_ROOT)
    assert.equal(repoLedger.version, 1)
    assert.deepEqual(validateLedgerEntries(REPO_ROOT, repoLedger).errors, [])
  })

  test('missing ledger fails closed unless explicitly opted in; foreign roots opt in, the owning repo never does', () => {
    const root = tempRoot('missing')
    assert.throws(() => loadMoveLedger(root), /move ledger not found/)
    assert.equal(loadMoveLedger(root, undefined, { allowMissing: true }), EMPTY_MOVE_LEDGER)
    assert.equal(isKovoRepoRoot(REPO_ROOT), true)
    assert.equal(isKovoRepoRoot(root), false)
    assert.equal(loadRepoMoveLedger(root), EMPTY_MOVE_LEDGER)
    put(root, 'scripts/path-moves.json', '{ "version": 1, "moves": [')
    assert.throws(() => loadMoveLedger(root, undefined, { allowMissing: true }), /invalid JSON/)
    assert.throws(() => loadRepoMoveLedger(root), /invalid JSON/)
  })

  test('rejects every malformed shape', () => {
    const base = { from: 'src/a.ts', to: 'src/b.ts', wave: 'W1', shimExpiresWave: 'W4-D', kind: 'move' }
    const bad: Array<[unknown, RegExp]> = [
      [null, /must be a JSON object/],
      [[], /must be a JSON object/],
      [{ version: 2, moves: [] }, /'version' must be 1/],
      [{ version: '1', moves: [] }, /'version' must be 1/],
      [{ version: 1, moves: {} }, /'moves' must be an array/],
      [{ version: 1, moves: [], extra: true }, /unknown top-level key/],
      [{ version: 1, moves: ['src/a.ts'] }, /must be an object/],
      [{ version: 1, moves: [{ ...base, from: undefined }] }, /'from' must be a non-empty string/],
      [{ version: 1, moves: [{ ...base, to: '' }] }, /'to' must be a non-empty string/],
      [{ version: 1, moves: [{ ...base, wave: 3 }] }, /'wave' must be a non-empty string/],
      [{ version: 1, moves: [{ ...base, shimExpiresWave: ' ' }] }, /'shimExpiresWave' must be a non-empty string/],
      [{ version: 1, moves: [{ ...base, kind: 'rename' }] }, /'kind' must be 'move' or 'split'/],
      [{ version: 1, moves: [{ ...base, from: '../outside.ts' }] }, /path traversal/],
      [{ version: 1, moves: [{ ...base, to: 'src/../../etc/x.ts' }] }, /path traversal/],
      [{ version: 1, moves: [{ ...base, from: '/etc/passwd' }] }, /absolute paths are forbidden/],
      [{ version: 1, moves: [{ ...base, to: 'C:\\x.ts' }] }, /absolute paths are forbidden/],
      [{ version: 1, moves: [{ ...base, to: './src/a.ts' }] }, /must differ/],
      [{ version: 1, moves: [base, { ...base }] }, /duplicate \(from, to\) pair/],
      [{ version: 1, moves: [base, { ...base, from: 'src/b.ts', to: 'src/a.ts' }] }, /cycle detected/],
      [
        { version: 1, moves: [base, { ...base, from: 'src/b.ts', to: 'src/c.ts' }, { ...base, from: 'src/c.ts', to: 'src/a.ts' }] },
        /cycle detected: src\/a\.ts -> src\/b\.ts -> src\/c\.ts -> src\/a\.ts/,
      ],
      [{ version: 1, moves: [base, { ...base, to: 'src/c.ts', kind: 'split' }] }, /has a 'move' entry plus other entries/],
      [{ version: 1, moves: [{ ...base, symbols: 'foo' }] }, /'symbols' must be a non-empty array/],
      [{ version: 1, moves: [{ ...base, symbols: ['foo', 7] }] }, /'symbols' must be a non-empty array/],
      [{ version: 1, moves: [{ ...base, symbols: ['foo', 'foo'] }] }, /'symbols' contains duplicates/],
      [{ version: 1, moves: [{ ...base, astFingerprint: '' }] }, /'astFingerprint' must be a 64-char/],
      [{ version: 1, moves: [{ ...base, astFingerprint: 'XYZ' }] }, /'astFingerprint' must be a 64-char/],
      [{ version: 1, moves: [{ ...base, wave: 'wave-1' }] }, /invalid 'wave'/],
      [{ version: 1, moves: [{ ...base, wave: 'W3', shimExpiresWave: 'W2' }] }, /precedes 'wave'/],
      [{ version: 1, moves: [{ ...base, note: 'x' }] }, /unknown key 'note'/],
    ]
    for (const [doc, re] of bad) {
      assert.throws(() => parseMoveLedger(doc), re, `expected ${re} for ${JSON.stringify(doc)}`)
    }
  })

  test('compareWaves orders W0 < W1 < W4 < W4-A < W4-D < W5 and rejects malformed ids', () => {
    const ordered = ['W0', 'W1', 'W2', 'W3', 'W4', 'W4-A', 'W4-D', 'W5', 'W10']
    for (let i = 0; i < ordered.length - 1; i += 1) {
      assert.ok(compareWaves(ordered[i]!, ordered[i + 1]!) < 0, `${ordered[i]} < ${ordered[i + 1]}`)
      assert.ok(compareWaves(ordered[i + 1]!, ordered[i]!) > 0)
    }
    assert.equal(compareWaves('W4-D', 'W4-D'), 0)
    assert.throws(() => compareWaves('4', 'W1'), /invalid wave identifier/)
  })
})

// ---------------------------------------------------------------------------------------------
// 2. Alias resolution
// ---------------------------------------------------------------------------------------------

describe('W0-A alias resolution: canonical, split targets, lineage, linked groups', () => {
  test('1:1 moves resolve transitively in both directions', () => {
    const ledger = ledgerOf(entry('src/a.ts', 'src/b.ts'), entry('src/b.ts', 'src/c.ts', 'move', { wave: 'W2' }))
    assert.equal(resolveCanonicalPath('src/a.ts', ledger), 'src/c.ts')
    assert.equal(resolveCanonicalPath('./src/b.ts', ledger), 'src/c.ts')
    assert.equal(resolveCanonicalPath('src/c.ts', ledger), 'src/c.ts')
    assert.equal(resolveCanonicalPath('src/untracked.ts', ledger), 'src/untracked.ts')
    assert.deepEqual(expandPathAliases('src/a.ts', ledger), ['src/a.ts', 'src/b.ts', 'src/c.ts'])
    assert.deepEqual(expandPathAliases('src/c.ts', ledger), ['src/c.ts', 'src/a.ts', 'src/b.ts'])
    assert.deepEqual(expandPathAliases('src/untracked.ts', ledger), ['src/untracked.ts'])
    assert.deepEqual(resolveHistoricalSources('src/c.ts', ledger), ['src/a.ts', 'src/b.ts'])
    assert.deepEqual(expandKeyAliases('src/c.ts::foo', ledger), ['src/c.ts::foo', 'src/a.ts::foo', 'src/b.ts::foo'])
    assert.deepEqual(expandPathAliases('src/a.ts', EMPTY_MOVE_LEDGER), ['src/a.ts'])
  })

  test('1:N splits: canonical stays ambiguous, split targets enumerate leaves, siblings are not lineage aliases', () => {
    const ledger = ledgerOf(
      entry('src/big.ts', 'src/big-a.ts', 'split'),
      entry('src/big.ts', 'src/big-b.ts', 'split'),
      entry('src/big-b.ts', 'src/deep/big-b.ts', 'move', { wave: 'W2' }),
    )
    assert.equal(resolveCanonicalPath('src/big.ts', ledger), 'src/big.ts')
    assert.deepEqual(resolveSplitTargets('src/big.ts', ledger), ['src/big-a.ts', 'src/deep/big-b.ts'])
    assert.deepEqual(resolveSplitTargets('src/untracked.ts', ledger), ['src/untracked.ts'])
    assert.deepEqual(expandPathAliases('src/big.ts', ledger), ['src/big.ts', 'src/big-a.ts', 'src/big-b.ts', 'src/deep/big-b.ts'])
    assert.deepEqual(expandPathAliases('src/big-a.ts', ledger), ['src/big-a.ts', 'src/big.ts'])
    assert.deepEqual(expandPathAliases('src/deep/big-b.ts', ledger), ['src/deep/big-b.ts', 'src/big-b.ts', 'src/big.ts'])
    assert.deepEqual(ledgerLinkedGroup('src/big-a.ts', ledger), ['src/big-a.ts', 'src/big-b.ts', 'src/big.ts', 'src/deep/big-b.ts'])
    // A single-target split resolves deterministically like a move.
    assert.equal(resolveCanonicalPath('src/x.ts', ledgerOf(entry('src/x.ts', 'src/y.ts', 'split'))), 'src/y.ts')
  })

  test('evaluateAliasedCountBaseline is the classic per-file rule without a ledger and conserves counts across a split', () => {
    assert.deepEqual(evaluateAliasedCountBaseline({ 'a.ts': 2, 'b.ts': 0 }, { 'a.ts': 2 }, EMPTY_MOVE_LEDGER), [])
    assert.deepEqual(evaluateAliasedCountBaseline({ 'a.ts': 3 }, { 'a.ts': 2 }, EMPTY_MOVE_LEDGER), [
      { group: ['a.ts'], actual: 3, allowed: 2, files: { 'a.ts': 3 } },
    ])
    assert.equal(evaluateAliasedCountBaseline({ 'new.ts': 1 }, {}, EMPTY_MOVE_LEDGER).length, 1)
    const split = ledgerOf(entry('a.ts', 'a1.ts', 'split'), entry('a.ts', 'a2.ts', 'split'))
    assert.deepEqual(evaluateAliasedCountBaseline({ 'a1.ts': 2, 'a2.ts': 1 }, { 'a.ts': 3 }, split), [])
    const over = evaluateAliasedCountBaseline({ 'a1.ts': 2, 'a2.ts': 2 }, { 'a.ts': 3 }, split)
    assert.equal(over.length, 1)
    assert.deepEqual(over[0]!.group, ['a.ts', 'a1.ts', 'a2.ts'])
    assert.equal(over[0]!.actual, 4)
    assert.equal(over[0]!.allowed, 3)
  })
})

// ---------------------------------------------------------------------------------------------
// 3. Pure re-export shim detection
// ---------------------------------------------------------------------------------------------

describe('W0-A isPureReexportShim: accepts only directive prologues + export ... from', () => {
  test('accepts every pure re-export form', () => {
    const root = tempRoot('shim-ok')
    const accepted = [
      "export * from './target.ts'\n",
      "export * as ns from './target.ts'\n",
      "export { a, type B } from './target.ts'\n",
      "export type * from './target.ts'\n",
      "export type { T } from './target.ts'\n",
      "'use strict'\n/** moved in W1 */\n// shim: delete in W4-D\nexport * from './target.ts'\nexport { c as d } from './other.ts'\n",
    ]
    accepted.forEach((src, i) => {
      const file = put(root, `ok-${i}.ts`, src)
      assert.equal(isPureReexportShim(file), true, `expected pure shim: ${src}`)
    })
    assert.deepEqual(inspectReexportShim(join(root, 'ok-5.ts')).specifiers, ['./target.ts', './other.ts'])
  })

  test('rejects executable code, imports, declarations, defaults, local exports, empty files and syntax errors', () => {
    const root = tempRoot('shim-bad')
    const rejected: Array<[string, RegExp]> = [
      ["export * from './t.ts'\nconst x = 1\n", /non-re-export statement/],
      ["export * from './t.ts'\nexport function f() { return 1 }\n", /non-re-export statement/],
      ["import { a } from './t.ts'\nexport { a }\n", /non-re-export statement/],
      ["import './side-effect.ts'\nexport * from './t.ts'\n", /non-re-export statement/],
      ["export * from './t.ts'\nconsole.log('side effect')\n", /non-re-export statement/],
      ["export * from './t.ts'\nexport default 42\n", /non-re-export statement/],
      ['const a = 1\nexport { a }\n', /non-re-export statement/],
      ["export { a }\nexport * from './t.ts'\n", /without a string-literal 'from'/],
      ["export * from './t.ts'\nexport type T = string\n", /non-re-export statement/],
      ["export * from './t.ts'\ninterface I { a: 1 }\n", /non-re-export statement/],
      ["export * from './t.ts'\nenum E { A }\n", /non-re-export statement/],
      ["export * from './t.ts'\nclass C {}\n", /non-re-export statement/],
      ["export * from './t.ts'\nlet y: number\n", /non-re-export statement/],
      ['', /empty shim/],
      ['// only a comment\n', /empty shim/],
      ["export * from './t.ts'\nexport { a from\n", /syntax error/],
      ["export * from './t.ts' with { type: 'json' }\n", /import attributes/],
    ]
    rejected.forEach(([src, re], i) => {
      const file = put(root, `bad-${i}.ts`, src)
      const res = inspectReexportShim(file)
      assert.equal(res.ok, false, `expected rejection: ${JSON.stringify(src)}`)
      assert.match(res.reason ?? '', re, `reason for ${JSON.stringify(src)}`)
      assert.equal(isPureReexportShim(file), false)
    })
    assert.equal(isPureReexportShim(join(root, 'does-not-exist.ts')), false)
    assert.equal(isPureReexportShim(root), false)
  })
})

// ---------------------------------------------------------------------------------------------
// 4. validateLedgerEntries + AST fingerprints
// ---------------------------------------------------------------------------------------------

describe('W0-A validateLedgerEntries + computeDeclarationsAstFingerprint', () => {
  test('passes with deleted source or a pure shim re-exporting the target; fails on missing target / logic / wrong shim target', () => {
    const root = tempRoot('validate')
    put(root, 'src/server/new.ts', fnSource('moved', 8))
    const move = ledgerOf(entry('src/server/old.ts', 'src/server/new.ts'))
    assert.deepEqual(validateLedgerEntries(root, move), { ok: true, errors: [] })

    put(root, 'src/server/old.ts', "// compatibility shim (W0-A)\nexport * from './new.ts'\n")
    assert.deepEqual(validateLedgerEntries(root, move).errors, [])
    put(root, 'src/server/old.ts', "export { moved } from './new.js'\n")
    assert.deepEqual(validateLedgerEntries(root, move).errors, [], '.js specifiers resolve to the .ts target')

    put(root, 'src/server/old.ts', "export * from './new.ts'\nexport const leftover = 1\n")
    assert.match(validateLedgerEntries(root, move).errors.join('\n'), /not a pure re-export shim/)

    put(root, 'src/server/elsewhere.ts', 'export const z = 1\n')
    put(root, 'src/server/old.ts', "export * from './elsewhere.ts'\n")
    assert.match(validateLedgerEntries(root, move).errors.join('\n'), /does not re-export from its ledger target/)

    const missing = ledgerOf(entry('src/server/old.ts', 'src/server/missing.ts'))
    assert.match(validateLedgerEntries(root, missing).errors.join('\n'), /target 'src\/server\/missing\.ts' does not exist/)

    // A target superseded by a later ledger move is fine.
    rmSync(join(root, 'src/server/old.ts'))
    const chain = ledgerOf(entry('src/server/old.ts', 'src/server/mid.ts'), entry('src/server/mid.ts', 'src/server/new.ts', 'move', { wave: 'W2' }))
    assert.deepEqual(validateLedgerEntries(root, chain).errors, [])
  })

  test('fails an expired shim once currentWave is strictly past shimExpiresWave', () => {
    const root = tempRoot('expiry')
    put(root, 'src/server/new.ts', fnSource('moved', 6))
    put(root, 'src/server/old.ts', "export * from './new.ts'\n")
    const ledger = ledgerOf(entry('src/server/old.ts', 'src/server/new.ts', 'move', { shimExpiresWave: 'W4-A' }))
    assert.deepEqual(validateLedgerEntries(root, ledger, { currentWave: 'W4-A' }).errors, [])
    assert.deepEqual(validateLedgerEntries(root, ledger, { currentWave: 'W2' }).errors, [])
    assert.match(validateLedgerEntries(root, ledger, { currentWave: 'W4-D' }).errors.join('\n'), /expired at W4-A/)
    assert.match(validateLedgerEntries(root, ledger, { currentWave: 'later' }).errors.join('\n'), /invalid currentWave/)
    rmSync(join(root, 'src/server/old.ts'))
    assert.deepEqual(validateLedgerEntries(root, ledger, { currentWave: 'W5' }).errors, [], 'deleted shim never expires')
  })

  test('fingerprint ignores comments/whitespace/export modifiers/import + module specifiers, but not logic', () => {
    const root = tempRoot('fp')
    const a = put(root, 'a.ts', [
      "import { dep } from './dep.ts'",
      'export function f(n: number): number {',
      '  return n + dep',
      '}',
      'export const k = 1',
      "export async function g() { return import('./lazy.ts') }",
      '',
    ].join('\n'))
    const b = put(root, 'deep/b.ts', [
      '// moved in W1',
      "import { dep } from '../dep.ts'",
      "export * from '../other.ts'",
      'export const k = 1 /* same */',
      'function f(n: number): number { return n + dep }',
      "export async function g() { return import('../lazy.ts') }",
      'export { f }',
      '',
    ].join('\n'))
    const fa = computeDeclarationsAstFingerprint(a)
    assert.match(fa, /^[0-9a-f]{64}$/)
    assert.equal(computeDeclarationsAstFingerprint(b), fa)
    const c = put(root, 'c.ts', 'export function f(n: number): number { return n - dep }\nexport const k = 1\nexport async function g() { return import(\'./lazy.ts\') }\n')
    assert.notEqual(computeDeclarationsAstFingerprint(c), fa)
    const d = put(root, 'd.ts', 'export function f(n: number): number { return n + dep }\nexport let k = 1\nexport async function g() { return import(\'./lazy.ts\') }\n')
    assert.notEqual(computeDeclarationsAstFingerprint(d), fa, 'const -> let changes the fingerprint')

    // Symbol filter: unrelated declarations don't matter, missing symbols fail closed.
    const e = put(root, 'e.ts', "export function f(n: number): number { return n + dep }\nexport const k = 99\n")
    assert.equal(computeDeclarationsAstFingerprint(a, ['f']), computeDeclarationsAstFingerprint(e, ['f']))
    assert.notEqual(computeDeclarationsAstFingerprint(a, ['k']), computeDeclarationsAstFingerprint(e, ['k']))
    assert.notEqual(computeDeclarationsAstFingerprint(a, ['f']), computeDeclarationsAstFingerprint(c, ['f']))
    assert.equal(computeDeclarationsAstFingerprint(a, ['k']), computeDeclarationsAstFingerprint(c, ['k']))
    assert.throws(() => computeDeclarationsAstFingerprint(a, ['f', 'nope']), /missing symbol\(s\) nope/)
    assert.throws(() => computeDeclarationsAstFingerprint(join(root, 'none.ts')), /missing file/)
  })

  test('validateLedgerEntries verifies a declared astFingerprint and fails on mismatch', () => {
    const root = tempRoot('fp-ledger')
    const target = put(root, 'src/server/new.ts', `${fnSource('moved', 8)}export const other = 2\n`)
    const fp = computeDeclarationsAstFingerprint(target, ['moved'])
    const ok = ledgerOf(entry('src/server/old.ts', 'src/server/new.ts', 'move', { symbols: ['moved'], astFingerprint: fp }))
    assert.deepEqual(validateLedgerEntries(root, ok).errors, [])
    put(root, 'src/server/new.ts', `${fnSource('moved', 8)}export const other = 3\n`)
    assert.deepEqual(validateLedgerEntries(root, ok).errors, [], 'unrelated symbol edits do not affect a symbol-scoped fingerprint')
    put(root, 'src/server/new.ts', `${fnSource('moved', 9)}export const other = 3\n`)
    assert.match(validateLedgerEntries(root, ok).errors.join('\n'), /astFingerprint mismatch/)
    const missingSym = ledgerOf(entry('src/server/old.ts', 'src/server/new.ts', 'move', { symbols: ['gone'], astFingerprint: fp }))
    assert.match(validateLedgerEntries(root, missingSym).errors.join('\n'), /missing symbol\(s\) gone/)
  })
})

// ---------------------------------------------------------------------------------------------
// 5. check-function-growth.ts conserved-mass rule
// ---------------------------------------------------------------------------------------------

describe('W0-A check-function-growth: conserved-mass move/split rule', () => {
  const LIMITS = { dir: 'src/server', maxFileLines: 40, maxFnLines: 10, commitMessages: [] as string[] }

  function bootstrap(prefix: string, files: Record<string, string>): string {
    const root = tempRoot(prefix)
    mkdirSync(join(root, 'scripts'), { recursive: true })
    for (const [rel, src] of Object.entries(files)) put(root, rel, src)
    const boot = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, writeBaseline: true })
    assert.equal(boot.ok, true, boot.error ?? '')
    return root
  }

  test('a baselined >limit function moved to a ledger-recorded target passes; unlisted target fails', () => {
    const root = bootstrap('fg-move', { 'src/server/big.ts': fnSource('handler', 30) })
    assert.equal(loadSizeBaseline(join(root, 'scripts/size-baseline.json'))?.functions['src/server/big.ts::handler'], 30)

    rmSync(join(root, 'src/server/big.ts'))
    put(root, 'src/server/moved.ts', fnSource('handler', 30))
    const unlisted = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
    assert.equal(unlisted.ok, false, 'moving to an UNLISTED file is unticketed growth')
    assert.equal(unlisted.baselineEval?.unticketedGrowthCount, 1)
    assert.equal(unlisted.baselineEval?.unprunedShrinkCount, 1)

    writeLedger(root, entry('src/server/big.ts', 'src/server/moved.ts'))
    const listed = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
    assert.equal(listed.ok, true, JSON.stringify(listed.baselineEval))
    assert.equal(listed.baselineEval?.unticketedGrowthCount, 0)
    assert.equal(listed.baselineEval?.unprunedShrinkCount, 0)
    const group = listed.baselineEval?.ledgerGroups?.find(g => g.dimension === 'function')
    assert.deepEqual(group?.group, ['src/server/big.ts', 'src/server/moved.ts'])
    assert.equal(group?.conserved, true)
    assert.equal(group?.allowanceMass, 20)
    assert.equal(group?.actualMass, 20)
    assert.deepEqual(group?.absorbedKeys, ['src/server/big.ts::handler', 'src/server/moved.ts::handler'])

    // Landing the function in a file OUTSIDE the ledger group is still unticketed growth.
    put(root, 'src/server/moved.ts', fnSource('tiny', 5))
    put(root, 'src/server/rogue.ts', fnSource('handler', 30))
    const rogue = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
    assert.equal(rogue.ok, false)
    assert.deepEqual(rogue.baselineEval?.grownFunctions.map(d => d.key), ['src/server/rogue.ts::handler'])
    assert.equal(rogue.baselineEval?.unprunedShrinkCount, 0, 'the ledger-recorded source removal itself is absorbed')
  })

  test('increasing total over-limit mass fails even when the move is ledger-recorded', () => {
    const root = bootstrap('fg-grow', { 'src/server/big.ts': fnSource('handler', 30) })
    rmSync(join(root, 'src/server/big.ts'))
    put(root, 'src/server/moved.ts', fnSource('handler', 31))
    writeLedger(root, entry('src/server/big.ts', 'src/server/moved.ts'))
    const res = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
    assert.equal(res.ok, false)
    assert.equal(res.baselineEval?.unticketedGrowthCount, 1)
    const group = res.baselineEval?.ledgerGroups?.find(g => g.dimension === 'function')
    assert.equal(group?.conserved, false)
    assert.equal(group?.actualMass, 21)
    assert.equal(group?.allowanceMass, 20)
  })

  test('1:N split into ledger targets conserves mass; splitting into more over-limit mass fails', () => {
    const root = bootstrap('fg-split', { 'src/server/big.ts': fnSource('handler', 40) })
    put(root, 'src/server/big.ts', "export * from './big-a.ts'\nexport * from './big-b.ts'\n")
    put(root, 'src/server/big-a.ts', fnSource('handlerA', 25))
    put(root, 'src/server/big-b.ts', fnSource('handlerB', 20))
    writeLedger(root, entry('src/server/big.ts', 'src/server/big-a.ts', 'split'), entry('src/server/big.ts', 'src/server/big-b.ts', 'split'))
    const ok = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
    assert.equal(ok.ok, true, JSON.stringify(ok.baselineEval))
    const group = ok.baselineEval?.ledgerGroups?.find(g => g.dimension === 'function')
    assert.equal(group?.allowanceMass, 30)
    assert.equal(group?.actualMass, 25)

    put(root, 'src/server/big-b.ts', fnSource('handlerB', 26))
    const over = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
    assert.equal(over.ok, false, 'split total 15 + 16 = 31 > 30 allowance')
  })

  test('shrinking a baselined file to a shim / removing the source function via a ledger move does not prune-fail', () => {
    const big = `${fnSource('handler', 30)}${Array.from({ length: 20 }, (_, i) => `export const c${i} = ${i}`).join('\n')}\n`
    const root = bootstrap('fg-prune', { 'src/server/big.ts': big })
    const baseline = loadSizeBaseline(join(root, 'scripts/size-baseline.json'))
    assert.equal(baseline?.files['src/server/big.ts'], 51)

    put(root, 'src/server/big.ts', "export * from './moved.ts'\n")
    put(root, 'src/server/moved.ts', big)
    const noLedger = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
    assert.equal(noLedger.ok, false)
    assert.ok((noLedger.baselineEval?.unprunedShrinkCount ?? 0) >= 2, 'file + function prune-fail without ledger')

    writeLedger(root, entry('src/server/big.ts', 'src/server/moved.ts'))
    const res = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
    assert.equal(res.ok, true, JSON.stringify(res.baselineEval))
    assert.equal(res.baselineEval?.unprunedShrinkCount, 0)
    assert.deepEqual(res.baselineEval?.ledgerGroups?.map(g => [g.dimension, g.conserved]), [['file', true], ['function', true]])

    // Expired compatibility shim fails --baseline via ledger validation.
    const expired = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true, currentWave: 'W5' })
    assert.equal(expired.ok, false)
    assert.match(expired.error ?? '', /expired at W4-D/)

    // A malformed ledger fails closed.
    put(root, 'scripts/path-moves.json', '{"version":1,"moves":[{"from":"../x.ts"}]}')
    const malformed = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
    assert.equal(malformed.ok, false)
    assert.match(malformed.error ?? '', /Move ledger validation failed/)
  })

  test('--write-baseline honors move-ledger entries and Split-ticket trailers (and still refuses unticketed growth)', () => {
    const root = bootstrap('fg-write', { 'src/server/big.ts': fnSource('handler', 30) })
    rmSync(join(root, 'src/server/big.ts'))
    put(root, 'src/server/moved.ts', fnSource('handler', 30))

    const refused = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, writeBaseline: true })
    assert.equal(refused.ok, false)
    assert.match(refused.error ?? '', /shrink\/removal-only/)

    writeLedger(root, entry('src/server/big.ts', 'src/server/moved.ts'))
    const rekeyed = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, writeBaseline: true })
    assert.equal(rekeyed.ok, true, rekeyed.error ?? '')
    const written = loadSizeBaseline(join(root, 'scripts/size-baseline.json'))
    assert.deepEqual(written?.functions, { 'src/server/moved.ts::handler': 30 })
    assert.equal(runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true }).ok, true)

    put(root, 'src/server/moved.ts', fnSource('handler', 33))
    const unticketed = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, writeBaseline: true })
    assert.equal(unticketed.ok, false)
    const ticketed = runFunctionGrowthCheck({
      rootDir: root,
      ...LIMITS,
      commitMessages: ['refactor: urgent fix\n\nSplit-ticket: W0-A-123'],
      writeBaseline: true,
    })
    assert.equal(ticketed.ok, true, ticketed.error ?? '')
    assert.equal(loadSizeBaseline(join(root, 'scripts/size-baseline.json'))?.functions['src/server/moved.ts::handler'], 33)
  })
})

// ---------------------------------------------------------------------------------------------
// 6. Alias resolution in the other ratchets
// ---------------------------------------------------------------------------------------------

function emptyUnwiredBaseline(extra: Partial<UnwiredBaseline> = {}): UnwiredBaseline {
  return { version: 1, allowedCycles: [], keepUnwired: [], baselinedExports: [], ...extra }
}

describe('W0-A check-unwired: move-ledger alias resolution', () => {
  test('re-keys baselined exports through a move and ignores the ledger-recorded pure shim', () => {
    const root = tempRoot('uw-move')
    put(root, 'src/server.ts', "import { liveFn } from './server/core.ts'\nconsole.log(liveFn())\n")
    put(root, 'src/server/engine.ts', 'export function liveFn(): number { return 1 }\nexport function deadFn(): number { return 2 }\n')
    put(root, 'src/server/core.ts', "export * from './engine.ts'\nexport * as engineNs from './engine.ts'\n")
    const baseline = emptyUnwiredBaseline({ baselinedExports: ['src/server/core.ts::deadFn'] })
    const ledger = ledgerOf(entry('src/server/core.ts', 'src/server/engine.ts'))

    const withLedger = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: ledger })
    assert.deepEqual(withLedger.newUnwiredExports.map(u => u.key), [])
    assert.deepEqual(withLedger.resolvedBaselineExports, [])
    assert.deepEqual(withLedger.ledgerShims, ['src/server/core.ts'])
    assert.equal(withLedger.ok, true)

    const noLedger = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER })
    assert.deepEqual(noLedger.newUnwiredExports.map(u => u.key).sort(), ['src/server/core.ts::engineNs', 'src/server/engine.ts::deadFn'])
    assert.deepEqual(noLedger.resolvedBaselineExports, ['src/server/core.ts::deadFn'])
    assert.equal(noLedger.ok, false)

    // A shim that is NOT pure is not exempt.
    put(root, 'src/server/core.ts', "export * from './engine.ts'\nexport * as engineNs from './engine.ts'\nexport const extra = 1\n")
    const impure = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: ledger })
    assert.deepEqual(impure.ledgerShims, [])
    assert.ok(impure.newUnwiredExports.some(u => u.key === 'src/server/core.ts::extra'))
  })

  test('removal-only --write-baseline re-keys moved entries instead of refusing them as additions', () => {
    const root = tempRoot('uw-write')
    put(root, 'src/server.ts', "import { liveFn } from './server/engine.ts'\nconsole.log(liveFn())\n")
    put(root, 'src/server/engine.ts', 'export function liveFn(): number { return 1 }\nexport function deadFn(): number { return 2 }\n')
    const baselinePath = put(root, 'scripts/unwired-baseline.json', JSON.stringify(emptyUnwiredBaseline({ baselinedExports: ['src/server/core.ts::deadFn'] })))
    const refused = updateBaselineMonotone({ rootDir: root, baselinePath, now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER })
    assert.equal(refused.ok, false)
    assert.deepEqual(refused.addedExports, ['src/server/engine.ts::deadFn'])
    const ok = updateBaselineMonotone({
      rootDir: root,
      baselinePath,
      now: '2026-11-28',
      moveLedger: ledgerOf(entry('src/server/core.ts', 'src/server/engine.ts')),
    })
    assert.equal(ok.ok, true, ok.error ?? '')
    assert.deepEqual(ok.addedExports, [])
    assert.deepEqual(ok.removedExports, [])
    assert.deepEqual(ok.baseline?.baselinedExports, ['src/server/engine.ts::deadFn'])
  })

  test('hard-coded reachability root (execution.ts::Execution) resolves through a ledger move', () => {
    const root = tempRoot('uw-root')
    put(root, 'src/server.ts', 'console.log(1)\n')
    put(root, 'src/server/exec/execution-core.ts', 'export class Execution { run(): number { return 1 } }\n')
    const key = 'src/server/exec/execution-core.ts::Execution'
    const noLedger = runUnwiredCheck({ rootDir: root, baseline: emptyUnwiredBaseline(), now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER })
    assert.ok(noLedger.reachability.unreachableKeys.includes(key), 'moved root is silently unreachable without the ledger')
    const withLedger = runUnwiredCheck({
      rootDir: root,
      baseline: emptyUnwiredBaseline(),
      now: '2026-11-28',
      moveLedger: ledgerOf(entry('src/server/execution.ts', 'src/server/exec/execution-core.ts')),
    })
    assert.equal(withLedger.reachability.unreachableKeys.includes(key), false)
    assert.equal(withLedger.reachability.testOnlyKeys.includes(key), false)
  })

  test('proof-kernel cycle pin resolves through ledger aliases and missing pins fail closed when required', () => {
    const root = tempRoot('uw-pin')
    put(root, 'src/server/proof/composite-receipt.ts', "import { reg } from '../terminal-oracle-registry.ts'\nexport const receipt = () => reg()\n")
    put(root, 'src/server/terminal-oracle-registry.ts', "import { receipt } from './proof/composite-receipt.ts'\nexport const reg = () => receipt\n")
    const ledger = ledgerOf(entry('src/server/composite-receipt.ts', 'src/server/proof/composite-receipt.ts'))
    const silent = runUnwiredCheck({ rootDir: root, baseline: emptyUnwiredBaseline(), now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER, requireCyclePins: true })
    assert.equal(silent.proofKernelCyclePresent, false, 'without the ledger the pin silently checks nothing...')
    assert.deepEqual(silent.missingCyclePins, ['src/server/composite-receipt.ts'], '...so the missing pin fails closed')
    assert.equal(silent.ok, false)
    const pinned = runUnwiredCheck({ rootDir: root, baseline: emptyUnwiredBaseline(), now: '2026-11-28', moveLedger: ledger, requireCyclePins: true })
    assert.deepEqual(pinned.missingCyclePins, [])
    assert.equal(pinned.proofKernelCyclePresent, true)
    assert.equal(pinned.ok, false)
  })

  test('baselined cycles re-key through a move, and a pure shim inside the cycle collapses onto its target', () => {
    const ledger = ledgerOf(entry('src/server/a.ts', 'src/server/c.ts'))
    const old = 'src/server/a.ts -> src/server/b.ts -> src/server/a.ts'
    assert.equal(canonicalizeCycle(old, ledger), 'src/server/b.ts -> src/server/c.ts -> src/server/b.ts')
    assert.equal(canonicalizeCycle('src/server/a.ts -> src/server/b.ts -> src/server/c.ts -> src/server/a.ts', ledger), 'src/server/b.ts -> src/server/c.ts -> src/server/b.ts')
    assert.equal(canonicalizeCycle(old, EMPTY_MOVE_LEDGER), old)

    const root = tempRoot('uw-cycle')
    put(root, 'src/server/c.ts', "import { b } from './b.ts'\nexport const c = () => b()\n")
    put(root, 'src/server/b.ts', "import { c } from './a.ts'\nexport const b = () => c\n")
    put(root, 'src/server/a.ts', "export * from './c.ts'\n")
    const baseline = emptyUnwiredBaseline({ allowedCycles: [old] })
    const withLedger = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: ledger })
    assert.equal(withLedger.cycles.length, 1)
    assert.deepEqual(withLedger.newCycles, [])
    assert.deepEqual(withLedger.fixedCycles, [])
    const noLedger = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER })
    assert.equal(noLedger.newCycles.length, 1)
    assert.deepEqual(noLedger.fixedCycles, [old])
  })
})

describe('W0-A check-direct-db-writes: store ownership aliasing + raw SQL write ratchet', () => {
  const RAW_FILE = [
    'declare const client: { prepare(s: string): unknown; exec(s: string): void }',
    'declare const sql: string',
    'export class Relay {',
    '  constructor(private readonly client: { prepare(s: string): unknown; exec(s: string): void }) {}',
    "  a() { return client.prepare('INSERT INTO relay_hits (id) VALUES (?)') }",
    '  b() { this.client.exec(`CREATE TABLE IF NOT EXISTS relay (id TEXT)`) }',
    "  c() { return client.prepare('SELECT replace(id, 1, 2) FROM relay') }",
    '  d() { return client.prepare(sql) }',
    "  e() { this.client.exec('BEGIN IMMEDIATE') }",
    '}',
    '',
  ].join('\n')

  test('detects raw SQL writes / dynamic SQL outside store files and honors (shrink-only) per-file baselines', () => {
    const root = tempRoot('db-raw')
    put(root, 'src/server/relay.ts', RAW_FILE)
    put(root, 'src/server/store-relay.ts', RAW_FILE)
    const strict = scanDirectDbWrites(root, { rawSqlWriteBaseline: {}, dynamicSqlBaseline: {} })
    assert.equal(strict.ok, false)
    assert.deepEqual(strict.rawSqlWriteCountsByFile, { 'src/server/relay.ts': 2 })
    assert.deepEqual(strict.dynamicSqlCountsByFile, { 'src/server/relay.ts': 1 })
    assert.deepEqual(strict.rawSqlWriteHits.map(h => h.method), ['client.prepare', 'client.exec'])
    assert.equal(strict.regressions.length, 2)
    assert.match(strict.regressions[0]!, /Raw SQL write .* src\/server\/relay\.ts: got 2, baseline max 0/)

    const baselined = scanDirectDbWrites(root, {
      rawSqlWriteBaseline: { 'src/server/relay.ts': 2 },
      dynamicSqlBaseline: { 'src/server/relay.ts': 1 },
    })
    assert.equal(baselined.ok, true, baselined.regressions.join('\n'))
    const lower = scanDirectDbWrites(root, {
      rawSqlWriteBaseline: { 'src/server/relay.ts': 5 },
      dynamicSqlBaseline: { 'src/server/relay.ts': 3 },
    })
    assert.equal(lower.ok, true, 'counts going down stay green')

    put(root, 'src/server/relay.ts', RAW_FILE.replace("  e() {", "  f() { return client.prepare('DELETE FROM relay') }\n  e() {"))
    const grown = scanDirectDbWrites(root, {
      rawSqlWriteBaseline: { 'src/server/relay.ts': 2 },
      dynamicSqlBaseline: { 'src/server/relay.ts': 1 },
    })
    assert.equal(grown.ok, false, 'a NEW raw SQL write fails immediately')
  })

  test('isSqlWriteStatement classifies statements, comments, CTEs and multi-statement scripts', () => {
    assert.equal(isSqlWriteStatement('  insert into t values (1)'), true)
    assert.equal(isSqlWriteStatement('-- note\nUPDATE t SET a = 1'), true)
    assert.equal(isSqlWriteStatement('/* x */ DROP TABLE t'), true)
    assert.equal(isSqlWriteStatement('PRAGMA foreign_keys = ON; ALTER TABLE t ADD c'), true)
    assert.equal(isSqlWriteStatement('WITH x AS (SELECT 1) DELETE FROM t WHERE id IN x'), true)
    assert.equal(isSqlWriteStatement('REPLACE INTO t VALUES (1)'), true)
    assert.equal(isSqlWriteStatement('SELECT replace(a, 1, 2), created_at FROM t'), false)
    assert.equal(isSqlWriteStatement('WITH x AS (SELECT 1) SELECT * FROM x'), false)
    assert.equal(isSqlWriteStatement('BEGIN IMMEDIATE'), false)
  })

  test('store ownership and per-file baselines resolve through the move ledger', () => {
    const root = tempRoot('db-alias')
    put(root, 'src/server/persistence/sqlite-store.ts', RAW_FILE)
    put(root, 'src/server/modern.ts', 'export function w(x: { db: { insert(t: unknown): unknown } }, runs: unknown) { return x.db.insert(runs) }\n')
    const opts = { drizzleBaseline: { 'src/server/legacy.ts': 1 }, rawSqlWriteBaseline: {}, dynamicSqlBaseline: {} }
    const noLedger = scanDirectDbWrites(root, { ...opts, moveLedger: EMPTY_MOVE_LEDGER })
    assert.equal(noLedger.ok, false)
    assert.equal(noLedger.regressions.length, 3)

    const ledger = ledgerOf(
      entry('src/server/store-relay.ts', 'src/server/persistence/sqlite-store.ts'),
      entry('src/server/legacy.ts', 'src/server/modern.ts'),
    )
    const aliased = scanDirectDbWrites(root, { ...opts, moveLedger: ledger })
    assert.equal(aliased.ok, true, aliased.regressions.join('\n'))
    assert.deepEqual(aliased.rawSqlWriteCountsByFile, {}, 'moved store file stays store-owned')
    assert.deepEqual(aliased.countsByFile, { 'src/server/modern.ts': 1 })

    // Sibling split targets do NOT inherit store ownership.
    const split = ledgerOf(
      entry('src/server/mixed.ts', 'src/server/store-mixed.ts', 'split'),
      entry('src/server/mixed.ts', 'src/server/persistence/sqlite-store.ts', 'split'),
    )
    const sibling = scanDirectDbWrites(root, { ...opts, drizzleBaseline: { 'src/server/modern.ts': 1 }, moveLedger: split })
    assert.deepEqual(sibling.rawSqlWriteCountsByFile, { 'src/server/persistence/sqlite-store.ts': 2 })
  })
})

describe('W0-A check-run-scoped-state: baselined keys + exempt files resolve through the move ledger', () => {
  test('moved baselined per-run Map stays matched; moved run-disposers.ts stays exempt', () => {
    const root = tempRoot('rs')
    put(root, 'src/server/new-home.ts', 'export const runCache = new Map<string, number>()\nexport function put(runId: string) { runCache.set(runId, 1) }\n')
    put(root, 'src/server/lifecycle/run-disposers.ts', 'export const runRegistry = new Map<string, number>()\n')
    const opts = { baselinedKeys: ['src/server/old-home.ts::runCache'], baselineMax: 1 }

    const noLedger = scanRunScopedState(root, { ...opts, moveLedger: EMPTY_MOVE_LEDGER })
    assert.equal(noLedger.ok, false)
    assert.deepEqual(noLedger.newViolations.map(v => v.key).sort(), [
      'src/server/lifecycle/run-disposers.ts::runRegistry',
      'src/server/new-home.ts::runCache',
    ])
    assert.deepEqual(noLedger.retiredBaselineKeys, ['src/server/old-home.ts::runCache'])

    const ledger = ledgerOf(
      entry('src/server/old-home.ts', 'src/server/new-home.ts'),
      entry('src/server/run-disposers.ts', 'src/server/lifecycle/run-disposers.ts'),
    )
    const withLedger = scanRunScopedState(root, { ...opts, moveLedger: ledger })
    assert.equal(withLedger.ok, true, JSON.stringify(withLedger.newViolations))
    assert.deepEqual(withLedger.newViolations, [])
    assert.deepEqual(withLedger.retiredBaselineKeys, [])
    assert.equal(withLedger.unregisteredCount, 1)
  })
})
