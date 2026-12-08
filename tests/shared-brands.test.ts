/**
 * Council #31 nominal brands: the zero-runtime leaf (`src/shared/brands.ts`) keeps every brand pairwise
 * non-assignable and unforgeable from outside (compile-time, via the TS compiler API), and the core minters
 * (`custody-ids.ts`, `tenant-ref.ts`) fail closed on malformed input.
 */
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

import { definedProps } from '../src/shared/brands.ts'
import {
  mintExchangeId,
  parseArtifactId,
  parseBlobRef,
  parseExchangeId,
  parseRunId,
  parseSessionId,
} from '../src/server/core/ids/custody-ids.ts'
import { PUBLIC_TENANTS, parseTenantRef } from '../src/server/core/ids/tenant-ref.ts'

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

test('brands are pairwise non-assignable, unforgeable, and ForbidRedacted rejects redacted bodies', () => {
  const errors = typeErrorsByCase(
    [
      'declare const ex: B.ExchangeId, run: B.RunId, ses: B.SessionId, art: B.ArtifactId, blob: B.BlobRef',
      'declare const repo: B.ScopedRepoPath, scratch: B.ScopedScratchPath, key: B.CanonicalOperationKey',
      'declare const tpl: B.OperationTemplateKey, red: B.RedactedWireBody',
      'const a1: B.RunId = ex // case:ex-to-run',
      'const a2: B.SessionId = run // case:run-to-session',
      'const a3: B.ArtifactId = blob // case:blob-to-artifact',
      'const a4: B.ExchangeId = ses // case:session-to-ex',
      'const a5: B.ScopedArtifactPath = repo // case:repo-to-artifact',
      'const a6: B.ScopedRepoPath = scratch // case:scratch-to-repo',
      "const a7: B.TenantRef = 'acme' // case:raw-string-to-tenant",
      "const a8: B.ExchangeId = { toString: () => 'x' } // case:object-to-ex",
      'const a9: B.OperationTemplateKey = key // case:opkey-to-template',
      'const a10: B.ForbidRedacted<B.RedactedWireBody> = red // case:forbid-redacted',
      'const a11: B.KernelConfirmedVerdict<number> = { verdict: 1 } // case:forge-verdict',
      "const a12: B.SealedCanary = 'canary' // case:forge-canary",
      // Legitimate widenings / subtyping must keep compiling.
      'const ok1: string = ex',
      'const ok2: B.CanonicalOperationKey = tpl',
      "const ok3: B.ForbidRedacted<string> = 'plain body'",
      'void [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, ok1, ok2, ok3]',
    ].join('\n'),
  )
  const expected = [
    'ex-to-run',
    'run-to-session',
    'blob-to-artifact',
    'session-to-ex',
    'repo-to-artifact',
    'scratch-to-repo',
    'raw-string-to-tenant',
    'object-to-ex',
    'opkey-to-template',
    'forbid-redacted',
    'forge-verdict',
    'forge-canary',
  ]
  for (const id of expected) assert.ok(errors.has(id), `expected a type error for case ${id}`)
  assert.deepEqual(
    [...errors.keys()].sort(),
    [...expected].sort(),
    'legitimate widenings must compile',
  )
})

test('definedProps strips only undefined-valued keys', () => {
  const out = definedProps({ a: 1, b: undefined, c: null, d: '', e: 0, f: false })
  assert.deepEqual(out, { a: 1, c: null, d: '', e: 0, f: false })
  assert.equal(Object.hasOwn(out, 'b'), false)
})

test('custody id parsers accept custody tokens and reject traversal / operation / blank input', () => {
  const parsers = [parseExchangeId, parseRunId, parseSessionId, parseArtifactId]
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

test('mintExchangeId mints unique ids that round-trip through parseExchangeId', () => {
  const a = mintExchangeId()
  const b = mintExchangeId()
  assert.notEqual(a, b)
  assert.match(a, /^gx-[0-9a-f-]{36}$/)
  assert.equal(parseExchangeId(a), a)
})

test('parseBlobRef accepts only content-addressed sha256 references', () => {
  const digest = 'a'.repeat(64)
  assert.equal(parseBlobRef(`sha256:${digest}`), `sha256:${digest}`)
  for (const raw of [
    digest,
    `sha256:${'A'.repeat(64)}`,
    `sha256:${digest}0`,
    `sha1:${digest}`,
    '../x',
    '',
    null,
  ]) {
    assert.equal(parseBlobRef(raw), null)
  }
})

test('parseTenantRef normalizes named tenants and rejects every public sentinel', () => {
  assert.equal(parseTenantRef('  Acme-Corp '), 'acme-corp')
  assert.equal(parseTenantRef('tenant_42'), 'tenant_42')
  for (const sentinel of PUBLIC_TENANTS) {
    assert.equal(parseTenantRef(sentinel), null)
    assert.equal(parseTenantRef(` ${sentinel.toUpperCase()} `), null)
  }
  for (const raw of [null, undefined, '', '   ', 'acme\u0000', 'ac\nme'])
    assert.equal(parseTenantRef(raw), null)
})
