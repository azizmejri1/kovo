/**
 * Council #31 nominal brands: the zero-runtime leaf (`src/shared/brands.ts`) keeps every brand pairwise
 * non-assignable and unforgeable from outside (compile-time, via the TS compiler API), and the custody id
 * minters (`custody-ids.ts`) fail closed on malformed input.
 */
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

import {
  parseArtifactId,
  parseBlobRef,
  parseRunId,
  parseSessionId,
} from '../src/server/core/ids/custody-ids.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BRANDS = join(REPO_ROOT, 'src/shared/brands.ts')

/** Type-checks `body` (importing the brand leaf) and returns the error codes per `// case:<id>` line. */
function typeErrorsByCase(body: string): Map<string, number[]> {
  const file = join(REPO_ROOT, 'tests/__brand_contract_probe__.ts')
  const source = `import type * as B from '${BRANDS}'\nexport {}\n${body}`
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    skipLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const readFile = host.readFile.bind(host)
  host.readFile = name => (resolve(name) === file ? source : readFile(name))
  const fileExists = host.fileExists.bind(host)
  host.fileExists = name => resolve(name) === file || fileExists(name)
  const getSourceFile = host.getSourceFile.bind(host)
  host.getSourceFile = (name, lang, ...rest) =>
    resolve(name) === file
      ? ts.createSourceFile(name, source, lang)
      : getSourceFile(name, lang, ...rest)
  const program = ts.createProgram([file], options, host)
  const sf = program.getSourceFile(file)!
  const lines = source.split('\n')
  const out = new Map<string, number[]>()
  for (const d of ts.getPreEmitDiagnostics(program, sf)) {
    if (d.file?.fileName !== sf.fileName || d.start === undefined) continue
    const line = lines[sf.getLineAndCharacterOfPosition(d.start).line] ?? ''
    const id = /case:([\w-]+)/.exec(line)?.[1] ?? 'unlabelled'
    out.set(id, [...(out.get(id) ?? []), d.code])
  }
  return out
}

test('brands are pairwise non-assignable and unforgeable from raw strings or objects', () => {
  const errors = typeErrorsByCase(
    [
      'declare const run: B.RunId, ses: B.SessionId, art: B.ArtifactId, blob: B.BlobRef',
      'declare const repo: B.ScopedRepoPath, scratch: B.ScopedScratchPath, arte: B.ScopedArtifactPath',
      'const a1: B.SessionId = run // case:run-to-session',
      'const a2: B.ArtifactId = blob // case:blob-to-artifact',
      'const a3: B.RunId = ses // case:session-to-run',
      'const a4: B.BlobRef = art // case:artifact-to-blob',
      'const a5: B.ScopedArtifactPath = repo // case:repo-to-artifact',
      'const a6: B.ScopedRepoPath = scratch // case:scratch-to-repo',
      'const a7: B.ScopedScratchPath = arte // case:artifact-path-to-scratch',
      'const a8: B.ScopedRepoPath = run // case:run-to-repo-path',
      "const a9: B.RunId = 'run_1' // case:raw-string-to-run",
      "const a10: B.BlobRef = { toString: () => 'x' } // case:object-to-blob",
      "const a11: B.ScopedRepoPath = 'src/a.ts' // case:raw-string-to-repo-path",
      // Legitimate widenings must keep compiling.
      'const ok1: string = run',
      'const ok2: string = repo',
      'void [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, ok1, ok2]',
    ].join('\n'),
  )
  const expected = [
    'run-to-session',
    'blob-to-artifact',
    'session-to-run',
    'artifact-to-blob',
    'repo-to-artifact',
    'scratch-to-repo',
    'artifact-path-to-scratch',
    'run-to-repo-path',
    'raw-string-to-run',
    'object-to-blob',
    'raw-string-to-repo-path',
  ]
  for (const id of expected) assert.ok(errors.has(id), `expected a type error for case ${id}`)
  assert.deepEqual(
    [...errors.keys()].sort(),
    [...expected].sort(),
    'legitimate widenings must compile',
  )
})

test('custody id parsers accept custody tokens and reject traversal / operation / blank input', () => {
  const parsers = [parseRunId, parseSessionId, parseArtifactId]
  for (const parse of parsers) {
    for (const ok of ['gx-1f2e', 'run_abc123', 'exec:9f:rsc-readback', 'a', 'x'.repeat(256)]) {
      assert.equal(parse(ok), ok, `${parse.name} must accept ${ok}`)
    }
    const bad = [
      '',
      '   ',
      ' run_1',
      'run_1 ',
      'GET /api/users',
      '../etc/passwd',
      'a/../b',
      'a/b',
      'a\\b',
      '..',
      '.hidden',
      'a..b',
      'run\u0000x',
      'run\nx',
      'x'.repeat(257),
      null,
      undefined,
      42,
    ]
    for (const raw of bad)
      assert.equal(parse(raw), null, `${parse.name} must reject ${JSON.stringify(raw)}`)
  }
})

test('parseBlobRef accepts only the content-addressed blob-<sha256 hex> store id', () => {
  const digest = 'a'.repeat(64)
  assert.equal(parseBlobRef(`blob-${digest}`), `blob-${digest}`)
  for (const raw of [
    digest,
    `sha256:${digest}`,
    `blob-${'A'.repeat(64)}`,
    `blob-${digest}0`,
    `blob-${'a'.repeat(63)}`,
    `blob-${'g'.repeat(64)}`,
    `BLOB-${digest}`,
    ` blob-${digest}`,
    `blob-${digest}\n`,
    'blob-',
    '../x',
    '',
    null,
    undefined,
    42,
  ]) {
    assert.equal(parseBlobRef(raw), null, `must reject ${JSON.stringify(raw)}`)
  }
})
