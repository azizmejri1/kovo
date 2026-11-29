/**
 * Stream W4-D0: hermetic tests for `scripts/codemod-retire-shims.ts` (AST shim-retirement import codemod)
 * plus a read-only dry-run against the real repository ledger.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'
import {
  planShimRetirement,
  resolveRetirementTarget,
  rewriteSourceImports,
  runCodemod,
  type RewriteContext,
} from '../scripts/codemod-retire-shims.ts'
import { parseMoveLedger, type PathMoveEntry } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/codemod-retire-shims.ts')

type MoveSpec = Pick<PathMoveEntry, 'from' | 'to'> & { kind?: 'move' | 'split' }
const entry = (m: MoveSpec) => ({ from: m.from, to: m.to, kind: m.kind ?? 'move', wave: 'W1', shimExpiresWave: 'W4-D' })
const ledgerOf = (moves: MoveSpec[]) => parseMoveLedger({ version: 1, moves: moves.map(entry) }, 'test-ledger')

function makeRepo(files: Record<string, string>, moves: MoveSpec[]): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-w4d0-'))
  const all = { ...files, 'scripts/path-moves.json': JSON.stringify({ version: 1, moves: moves.map(entry) }, null, 2) }
  for (const [rel, text] of Object.entries(all)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const read = (root: string, rel: string): string => readFileSync(join(root, rel), 'utf8')

describe('W4-D0 rewriteSourceImports (pure AST rewriter)', () => {
  const ctx: RewriteContext = {
    ledger: ledgerOf([
      { from: 'src/old.ts', to: 'src/new/mid.ts' },
      { from: 'src/new/mid.ts', to: 'src/final/c.ts' },
      { from: 'src/legacy.ts', to: 'src/core/legacy.ts' },
      { from: 'src/view.tsx', to: 'src/ui/view.tsx' },
    ]),
  }

  test('follows multi-hop move chains A -> B -> C', () => {
    assert.deepEqual(resolveRetirementTarget('src/old.ts', ctx), { target: 'src/final/c.ts', reason: null })
    assert.deepEqual(resolveRetirementTarget('src/new/mid.ts', ctx), { target: 'src/final/c.ts', reason: null })
  })

  test('rewrites every import/export/dynamic/require form, preserving quotes, extension style and comments', () => {
    const input = [
      '// leading comment mentions ../old.ts',
      "import { a } from '../old.ts' // trailing",
      'import type { T } from "../legacy.ts"',
      "import '../legacy.js'",
      "export * from '../old'",
      'export { x } from "../legacy.ts"',
      'export type { V } from \'../view.tsx\'',
      "const lazy = await import('../new/mid.ts')",
      'const req = require("../legacy.js")',
      "import { keep } from './unrelated.ts'",
      "import fs from 'node:fs'",
      "const literal = '../old.ts'",
      '',
    ].join('\n')
    const expected = [
      '// leading comment mentions ../old.ts',
      "import { a } from '../final/c.ts' // trailing",
      'import type { T } from "../core/legacy.ts"',
      "import '../core/legacy.js'",
      "export * from '../final/c'",
      'export { x } from "../core/legacy.ts"',
      'export type { V } from \'../ui/view.tsx\'',
      "const lazy = await import('../final/c.ts')",
      'const req = require("../core/legacy.js")',
      "import { keep } from './unrelated.ts'",
      "import fs from 'node:fs'",
      "const literal = '../old.ts'",
      '',
    ].join('\n')
    const r = rewriteSourceImports(input, 'src/app/main.ts', ctx)
    assert.equal(r.parseError, null)
    assert.equal(r.text, expected)
    assert.deepEqual(r.edits.map(e => e.kind), [
      'import', 'import', 'import', 'export', 'export', 'export', 'dynamic-import', 'require',
    ])
    assert.deepEqual(r.edits.map(e => e.line), [2, 3, 4, 5, 6, 7, 8, 9])
    assert.equal(r.remaining.length, 0)
  })

  test('computes ./ prefixes for same-directory and descendant targets', () => {
    const r = rewriteSourceImports("import { a } from './old.ts'\n", 'src/index.ts', ctx)
    assert.equal(r.text, "import { a } from './final/c.ts'\n")
    const deep = rewriteSourceImports("import { a } from '../../src/legacy'\n", 'tests/unit/a.test.ts', ctx)
    assert.equal(deep.text, "import { a } from '../../src/core/legacy'\n")
  })

  test('reports parse errors without throwing and without rewriting', () => {
    const text = "import { a } from '../old.ts'\nconst = ;\n"
    const r = rewriteSourceImports(text, 'src/app/broken.ts', ctx)
    assert.ok(r.parseError !== null)
    assert.equal(r.text, text)
    assert.equal(r.edits.length, 0)
  })

  test('leaves unresolved 1:N split references untouched as ambiguous-split', () => {
    const split: RewriteContext = {
      ledger: ledgerOf([
        { from: 'src/s.ts', to: 'src/s/a.ts', kind: 'split' },
        { from: 'src/s.ts', to: 'src/s/b.ts', kind: 'split' },
      ]),
    }
    const text = "import { a } from './s.ts'\n"
    const r = rewriteSourceImports(text, 'src/x.ts', split)
    assert.equal(r.text, text)
    assert.deepEqual(r.remaining.map(x => [x.shim, x.reason]), [['src/s.ts', 'ambiguous-split']])
    const resolved = rewriteSourceImports(text, 'src/x.ts', { ...split, splitResolutions: new Map([['src/s.ts', 'src/s/a.ts']]) })
    assert.equal(resolved.text, "import { a } from './s/a.ts'\n")
  })
})

const FIXTURE_MOVES: MoveSpec[] = [
  { from: 'src/server/older.ts', to: 'src/server/old-a.ts' },
  { from: 'src/server/old-a.ts', to: 'src/server/core/a.ts' },
  { from: 'src/server/split-one.ts', to: 'src/server/storage/one.ts', kind: 'split' },
  { from: 'src/server/split-one.ts', to: 'src/server/storage/one-repo.ts', kind: 'split' },
  { from: 'src/server/split-two.ts', to: 'src/server/storage/two.ts', kind: 'split' },
  { from: 'src/server/split-two.ts', to: 'src/server/storage/two-repo.ts', kind: 'split' },
  { from: 'src/server/notshim.ts', to: 'src/server/core/notshim.ts' },
]
const USER_SRC = [
  '/* consumer */',
  "import { a } from '../../old-a.ts'",
  "import { one } from '../../split-one.ts'",
  "import { two } from '../../split-two.ts'",
  'import { real } from "../../notshim.ts"',
  'export const all = [a, one, two, real]',
  '',
].join('\n')
const FIXTURE_FILES: Record<string, string> = {
  'src/server/older.ts': "export * from './old-a.ts'\n",
  'src/server/old-a.ts': "export * from './core/a.ts'\n",
  'src/server/core/a.ts': 'export const a = 1\n',
  'src/server/split-one.ts': "export * from './storage/one.ts'\n",
  'src/server/storage/one.ts': 'export const one = 1\n',
  'src/server/storage/one-repo.ts': 'export const oneRepo = 1\n',
  'src/server/split-two.ts': "export * from './storage/two.ts'\nexport * from './storage/two-repo.ts'\n",
  'src/server/storage/two.ts': 'export const two = 2\n',
  'src/server/storage/two-repo.ts': 'export const twoRepo = 2\n',
  'src/server/notshim.ts': 'export const real = 1\n',
  'src/server/core/notshim.ts': 'export const real = 1\n',
  'src/server/deep/nested/user.ts': USER_SRC,
  'src/web/page.tsx': 'import { a } from "../server/older"\nexport const Page = () => <div>{a}</div>\n',
  'tests/x.test.ts': "import { a } from '../src/server/old-a.ts'\nconst p = 'src/server/old-a.ts'\nexport { a, p }\n",
  'node_modules/pkg/index.ts': "import '../../src/server/old-a.ts'\n",
}

describe('W4-D0 runCodemod / planShimRetirement (hermetic temp repo)', () => {
  test('dry-run touches nothing and reports exact counts', () => {
    const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
    try {
      const r = runCodemod({ root })
      assert.equal(r.mode, 'dry-run')
      assert.deepEqual(r.parseErrors, [])
      assert.equal(r.scannedFiles, 14)
      assert.deepEqual(r.filesToRewrite.map(f => [f.file, f.edits.length]), [
        ['src/server/deep/nested/user.ts', 2],
        ['src/web/page.tsx', 1],
        ['tests/x.test.ts', 1],
      ])
      assert.equal(r.totalSpecifiersToRewrite, 4)
      assert.deepEqual(r.shimsEligibleForDeletion, ['src/server/old-a.ts', 'src/server/older.ts', 'src/server/split-one.ts'])
      assert.deepEqual(r.remainingShimReferences.map(x => [x.file, x.shim, x.reason]), [
        ['src/server/deep/nested/user.ts', 'src/server/split-two.ts', 'ambiguous-split'],
        ['src/server/deep/nested/user.ts', 'src/server/notshim.ts', 'non-shim-source'],
      ])
      assert.deepEqual(r.nonShimFiles.map(n => n.path), ['src/server/notshim.ts'])
      assert.ok(r.nonShimFiles[0]!.reason.includes('non-re-export statement'), r.nonShimFiles[0]!.reason)
      assert.deepEqual([r.written, r.deleted, r.sourceStringReferences], [[], [], []])
      for (const [rel, text] of Object.entries(FIXTURE_FILES)) assert.equal(read(root, rel), text, rel)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('--write --delete-shims rewrites nested consumers, skips shim internals, deletes only verified pure shims', () => {
    const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
    try {
      const r = runCodemod({ root, write: true, deleteShims: true })
      assert.equal(r.mode, 'write')
      assert.deepEqual(r.written, ['src/server/deep/nested/user.ts', 'src/web/page.tsx', 'tests/x.test.ts'])
      assert.deepEqual(r.deleted, ['src/server/old-a.ts', 'src/server/older.ts', 'src/server/split-one.ts'])
      assert.deepEqual(r.deleteRefused, [])
      assert.equal(read(root, 'src/server/deep/nested/user.ts'), USER_SRC
        .replace("'../../old-a.ts'", "'../../core/a.ts'")
        .replace("'../../split-one.ts'", "'../../storage/one.ts'"))
      assert.equal(read(root, 'src/web/page.tsx'), 'import { a } from "../server/core/a"\nexport const Page = () => <div>{a}</div>\n')
      assert.ok(read(root, 'tests/x.test.ts').startsWith("import { a } from '../src/server/core/a.ts'\nconst p = 'src/server/old-a.ts'\n"))
      for (const kept of ['src/server/split-two.ts', 'src/server/notshim.ts', 'src/server/storage/one-repo.ts']) {
        assert.ok(existsSync(join(root, kept)), kept)
      }
      assert.equal(read(root, 'src/server/split-two.ts'), FIXTURE_FILES['src/server/split-two.ts'])
      assert.equal(read(root, 'node_modules/pkg/index.ts'), FIXTURE_FILES['node_modules/pkg/index.ts'])
      const again = planShimRetirement({ root })
      assert.equal(again.totalSpecifiersToRewrite, 0)
      assert.deepEqual(again.absentShims, ['src/server/old-a.ts', 'src/server/older.ts', 'src/server/split-one.ts'])
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('--write alone never rewrites inside shim files and never deletes', () => {
    const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
    try {
      const r = runCodemod({ root, write: true })
      assert.deepEqual(r.deleted, [])
      assert.ok(!r.written.includes('src/server/older.ts'))
      assert.equal(read(root, 'src/server/older.ts'), FIXTURE_FILES['src/server/older.ts'])
      assert.ok(existsSync(join(root, 'src/server/old-a.ts')))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('a retained ambiguous shim keeps every shim it re-exports alive', () => {
    const root = makeRepo({
      'src/split.ts': "export * from './old.ts'\nexport * from './b.ts'\n",
      'src/old.ts': "export * from './a.ts'\n",
      'src/a.ts': 'export const a = 1\n',
      'src/b.ts': 'export const b = 1\n',
    }, [
      { from: 'src/split.ts', to: 'src/a.ts', kind: 'split' },
      { from: 'src/split.ts', to: 'src/b.ts', kind: 'split' },
      { from: 'src/old.ts', to: 'src/a.ts' },
    ])
    try {
      const r = runCodemod({ root, write: true, deleteShims: true })
      assert.deepEqual(r.shimsEligibleForDeletion, [])
      assert.deepEqual(r.remainingShimReferences.map(x => [x.file, x.shim, x.reason]), [
        ['src/split.ts', 'src/old.ts', 'retained-shim-reference'],
      ])
      assert.deepEqual(r.deleted, [])
      assert.ok(existsSync(join(root, 'src/old.ts')) && existsSync(join(root, 'src/split.ts')))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('rejects --delete-shims without --write (API and CLI)', () => {
    const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
    try {
      assert.throws(() => runCodemod({ root, deleteShims: true }), /requires --write/)
      const cli = spawnSync(process.execPath, [SCRIPT, '--root', root, '--delete-shims'], { encoding: 'utf8' })
      assert.equal(cli.status, 2)
      assert.ok(cli.stderr.includes('--delete-shims requires --write'), cli.stderr)
      for (const [rel, text] of Object.entries(FIXTURE_FILES)) assert.equal(read(root, rel), text, rel)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('--include-source-strings reports literal ledger paths without modifying them', () => {
    const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
    try {
      const cli = spawnSync(process.execPath, [SCRIPT, '--root', root, '--dry-run', '--include-source-strings'], { encoding: 'utf8' })
      assert.equal(cli.status, 0, cli.stderr)
      const summary = JSON.parse(cli.stdout) as { sourceStringReferences: unknown[]; totalSpecifiersToRewrite: number }
      assert.deepEqual(summary.sourceStringReferences, [{ file: 'tests/x.test.ts', line: 2, shim: 'src/server/old-a.ts' }])
      assert.equal(summary.totalSpecifiersToRewrite, 4)
      const written = runCodemod({ root, write: true, includeSourceStrings: true })
      assert.equal(written.sourceStringReferences.length, 1)
      assert.ok(read(root, 'tests/x.test.ts').includes("const p = 'src/server/old-a.ts'"))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('W4-D0 real-repo dry-run', () => {
  test('every scanned file parses and all ledger shims are clean, unambiguous and retirable', () => {
    const plan = planShimRetirement({ root: REPO_ROOT })
    assert.deepEqual(plan.parseErrors, [])
    assert.ok(plan.filesToRewrite.length > 0)
    assert.ok(plan.totalSpecifiersToRewrite > 0)
    assert.ok(plan.shimsEligibleForDeletion.length > 0)
    assert.deepEqual(plan.nonShimFiles, [])
    assert.deepEqual(plan.remainingShimReferences, [])
    for (const f of plan.filesToRewrite) {
      for (const e of f.edits) assert.ok(e.replacement.startsWith('./') || e.replacement.startsWith('../'), e.replacement)
    }
  })
})
