/**
 * Council #31 anti-cast AST gate (`scripts/check-brand-casts.ts`): an adversarial fixture mini-repo proves a
 * 100% kill rate on all 7 brand-escape vectors (plus the escape-cast ratchet), a clean twin of legitimate brand
 * usage stays at 0 findings, the baseline is fail-closed and down-only, the real tree passes, and worker-gate
 * registers the check as an in-process static check.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  BASELINE_FILE,
  REGISTRY_FILE,
  checkBrandCasts,
  main,
} from '../scripts/check-brand-casts.ts'
import type { BrandCastBaseline } from '../scripts/check-brand-casts.ts'
import type { BrandCastVector } from '../scripts/lib/brand-cast-ast.ts'
import { supportsInProcess } from '../scripts/run-static-checks.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const EMPTY_BASELINE: BrandCastBaseline = { version: 1, escapeCasts: {}, legacyRedeclarations: [] }
const BRANDS_IMPORT = "import type { ExchangeId, RunId, TenantRef } from '../../shared/brands.ts'"
const CUSTODY_OWNER = 'src/server/core/ids/custody-ids.ts'
const TENANT_OWNER = 'src/server/core/ids/tenant-ref.ts'
const KERNEL_OWNER = 'src/server/kernel/spi.ts'
const OWNER_STUBS = [CUSTODY_OWNER, TENANT_OWNER]

/** Synthetic brands leaf: the mini repo is self-contained and independent of the real brand set. */
const FIXTURE_BRANDS = [
  'declare const exchangeIdTag: unique symbol',
  'declare const runIdTag: unique symbol',
  'declare const sessionIdTag: unique symbol',
  'declare const artifactIdTag: unique symbol',
  'declare const blobRefTag: unique symbol',
  'declare const tenantRefTag: unique symbol',
  'declare const kernelConfirmedVerdictTag: unique symbol',
  'export type ExchangeId = string & { readonly [exchangeIdTag]: true }',
  'export type RunId = string & { readonly [runIdTag]: true }',
  'export type SessionId = string & { readonly [sessionIdTag]: true }',
  'export type ArtifactId = string & { readonly [artifactIdTag]: true }',
  'export type BlobRef = string & { readonly [blobRefTag]: true }',
  'export type TenantRef = string & { readonly [tenantRefTag]: true }',
  'export type KernelConfirmedVerdict<T = unknown> = Readonly<{ verdict: T }> & {',
  '  readonly [kernelConfirmedVerdictTag]: true',
  '}',
].join('\n')

/** Synthetic owner registry (same schema as `scripts/brand-registry.json`, incl. a kernel-only minter). */
const FIXTURE_REGISTRY = {
  version: 1,
  description: 'Synthetic brand owner registry for the anti-cast gate fixture mini-repo.',
  brandsFile: 'src/shared/brands.ts',
  brands: {
    ExchangeId: { ownerFile: CUSTODY_OWNER },
    RunId: { ownerFile: CUSTODY_OWNER },
    SessionId: { ownerFile: CUSTODY_OWNER },
    ArtifactId: { ownerFile: CUSTODY_OWNER },
    BlobRef: { ownerFile: CUSTODY_OWNER },
    TenantRef: { ownerFile: TENANT_OWNER },
    KernelConfirmedVerdict: {
      ownerFile: KERNEL_OWNER,
      minter: 'mintKernelConfirmedVerdict',
      allowedCallersManifest: 'scripts/kernel-manifest.json',
    },
  },
}

/** Adversarial cases: repo-relative file -> source; every file must produce >= 1 finding of `vector`. */
const ATTACKS: ReadonlyArray<{ file: string; vector: BrandCastVector; source: string }> = [
  {
    file: 'src/server/a/v1-direct.ts',
    vector: 'as-cast',
    source: `${BRANDS_IMPORT}\nexport const a = 'x' as ExchangeId`,
  },
  {
    file: 'src/server/a/v1-renamed.ts',
    vector: 'as-cast',
    source:
      "import type { RunId as Rid } from '../../shared/brands.ts'\nexport const a = 'x' as Rid",
  },
  {
    file: 'src/server/a/v1-alias-nested.ts',
    vector: 'as-cast',
    source: `${BRANDS_IMPORT}\ntype Ids = ReadonlyArray<Readonly<ExchangeId>>\ntype More = Ids\nexport const a = [] as More`,
  },
  {
    file: 'src/server/a/v1-double-unknown.ts',
    vector: 'as-cast',
    source: `${BRANDS_IMPORT}\nexport const a = 1 as unknown as TenantRef`,
  },
  {
    file: 'src/server/a/v1-double-any.ts',
    vector: 'as-cast',
    source: `${BRANDS_IMPORT}\nexport const a = 1 as any as RunId[]`,
  },
  {
    file: 'src/server/a/v1-namespace.ts',
    vector: 'as-cast',
    source:
      "import type * as B from '../../shared/brands.ts'\nexport const a = ('x' as B.SessionId)",
  },
  {
    file: 'scripts/v1-script.ts',
    vector: 'as-cast',
    source:
      "import type { BlobRef } from '../src/shared/brands.ts'\nexport const b = 'x' as BlobRef",
  },
  {
    file: 'src/server/a/v2-angle.ts',
    vector: 'angle-cast',
    source: `${BRANDS_IMPORT}\nexport const a = <ExchangeId>'x'`,
  },
  {
    file: 'src/server/a/v3-predicate.ts',
    vector: 'type-predicate',
    source: `${BRANDS_IMPORT}\nexport function isEx(x: string): x is ExchangeId {\n  return x.length > 0\n}`,
  },
  {
    file: 'src/server/a/v3-asserts.ts',
    vector: 'type-predicate',
    source: `${BRANDS_IMPORT}\nexport function assertTenant(x: unknown): asserts x is TenantRef {\n  if (!x) throw new Error('no')\n}`,
  },
  {
    file: 'src/server/a/v4-call-type-arg.ts',
    vector: 'call-type-arg',
    source: `${BRANDS_IMPORT}\ndeclare function decode<T>(raw: string): T\nexport const a = decode<RunId[]>('[]')`,
  },
  {
    file: 'src/server/core/ids/custody-ids.ts',
    vector: 'bare-cast-minter',
    source: [
      "import type { ArtifactId, RunId } from '../../../shared/brands.ts'",
      'export function parseRunId(raw: string): RunId {',
      '  return raw as RunId',
      '}',
      'export const mintArtifactId = (raw: string): ArtifactId => (raw as ArtifactId)',
    ].join('\n'),
  },
  {
    file: 'src/server/a/v6-redeclare.ts',
    vector: 'redeclaration',
    source: 'export type ExchangeId = string & { readonly __b: 1 }',
  },
  {
    file: 'src/server/a/v6-tag.ts',
    vector: 'redeclaration',
    source:
      'declare const runIdTag: unique symbol\nexport type Fake = string & { readonly [runIdTag]: true }',
  },
  {
    file: 'src/server/engine/v6-minter.ts',
    vector: 'kernel-minter-ref',
    source:
      "import { mintKernelConfirmedVerdict } from '../kernel/spi.ts'\nexport const v = mintKernelConfirmedVerdict(1)",
  },
  {
    file: 'src/server/a/v7-ignore.ts',
    vector: 'ts-directive',
    source: '// @ts-ignore\nexport const a: number = "x"',
  },
  {
    file: 'src/server/a/v7-nocheck.ts',
    vector: 'ts-directive',
    source: '/* @ts-nocheck */\nexport const a = 1',
  },
  {
    file: 'scripts/v7-expect.ts',
    vector: 'ts-directive',
    source: '// @ts-expect-error\nexport const a: number = "x"',
  },
  {
    file: 'src/server/a/v7-escape.ts',
    vector: 'escape-cast-ratchet',
    source: 'export const a = (1 as any) + (2 as unknown as number)',
  },
]

/** Legitimate brand usage that must produce zero findings. */
const CLEAN_TWIN: Record<string, string> = {
  'src/server/b/clean-usage.ts': [
    "import type { ExchangeId, TenantRef } from '../../shared/brands.ts'",
    "import { parseExchangeId } from '../core/ids/custody-ids-clean.ts'",
    '// A comment saying x as ExchangeId or // @ts-ignore is not code.',
    "export const note = 'use // @ts-ignore or x as ExchangeId only in prose'",
    'export const ids = new Map<ExchangeId, TenantRef | null>()',
    'export function keep(id: ExchangeId): ExchangeId[] {',
    "  return [id, parseExchangeId('gx-1') ?? id]",
    '}',
    'export const widened = (id: ExchangeId): string => id as string',
  ].join('\n'),
  'src/server/core/ids/custody-ids-clean.ts': [
    "import type { ExchangeId } from '../../../shared/brands.ts'",
    'export function parseExchangeId(raw: string): ExchangeId | null {',
    '  return raw.length > 0 ? null : null',
    '}',
  ].join('\n'),
  'src/server/kernel/oracles/uses-minter.ts':
    "import { mintKernelConfirmedVerdict } from '../spi.ts'\nexport const v = mintKernelConfirmedVerdict",
  'src/components/legacy-ignore.tsx':
    '// @ts-ignore outside src/server is not this gate\nexport const a = 1',
}

function write(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), `${text}\n`)
}

function miniRepo(t: { after: (fn: () => void) => void }, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'brand-casts-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src/shared'), { recursive: true })
  mkdirSync(join(root, 'scripts'), { recursive: true })
  write(root, FIXTURE_REGISTRY.brandsFile, FIXTURE_BRANDS)
  write(root, REGISTRY_FILE, JSON.stringify(FIXTURE_REGISTRY, null, 2))
  for (const stub of OWNER_STUBS) write(root, stub, 'export {}')
  write(
    root,
    KERNEL_OWNER,
    'export function mintKernelConfirmedVerdict(v: unknown): unknown {\n  return v\n}',
  )
  const manifest = {
    files: [KERNEL_OWNER, 'src/server/kernel/oracles/uses-minter.ts'],
  }
  write(root, 'scripts/kernel-manifest.json', JSON.stringify(manifest))
  write(root, BASELINE_FILE, JSON.stringify(EMPTY_BASELINE))
  for (const [rel, text] of Object.entries(files)) write(root, rel, text)
  return root
}

test('adversarial fixture: 100% kill rate across all 7 vectors and the escape-cast ratchet', t => {
  const root = miniRepo(t, Object.fromEntries(ATTACKS.map(a => [a.file, a.source])))
  const report = checkBrandCasts(root, EMPTY_BASELINE)
  const survivors = ATTACKS.filter(
    a => !report.violations.some(v => v.file === a.file && v.vector === a.vector),
  )
  assert.deepEqual(
    survivors.map(a => `${a.vector}:${a.file}`),
    [],
    'every attack must be killed',
  )
  const vectors = new Set(report.violations.map(v => v.vector))
  for (const vector of ATTACKS.map(a => a.vector)) assert.ok(vectors.has(vector), vector)
  const escape = report.violations.find(v => v.file === 'src/server/a/v7-escape.ts')
  const escapeCount = Number((escape?.detail ?? '').split(' ')[0])
  assert.equal(escapeCount, 2, 'as any + as unknown as count as two escape casts')
})

test('clean twin: legitimate brand usage, prose mentions and in-manifest minter calls produce 0 findings', t => {
  const root = miniRepo(t, CLEAN_TWIN)
  const report = checkBrandCasts(root, EMPTY_BASELINE)
  assert.deepEqual(report.violations, [])
})

test('baseline is fail-closed and down-only; legacy redeclarations are explicit', t => {
  const root = miniRepo(t, {
    'src/server/c/escapes.ts': 'export const a = 1 as any\nexport const b = 2 as any',
    'src/server/c/legacy.ts': 'export type RunId = string',
  })
  const baselinePath = join(root, BASELINE_FILE)
  write(
    root,
    BASELINE_FILE,
    JSON.stringify({ ...EMPTY_BASELINE, escapeCasts: { 'src/server/c/escapes.ts': 1 } }),
  )
  assert.equal(
    main(['--root', root]),
    1,
    'a count above the baseline and an unlisted redeclaration fail',
  )
  const legacy = ['src/server/c/legacy.ts::RunId']
  write(
    root,
    BASELINE_FILE,
    JSON.stringify({
      version: 1,
      escapeCasts: { 'src/server/c/escapes.ts': 2 },
      legacyRedeclarations: legacy,
    }),
  )
  assert.equal(main(['--root', root]), 0)
  write(root, 'src/server/c/escapes.ts', 'export const a = 1 as any')
  assert.equal(main(['--root', root, '--update-baseline']), 0)
  assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).escapeCasts, {
    'src/server/c/escapes.ts': 1,
  })
  write(
    root,
    'src/server/c/escapes.ts',
    'export const a = 1 as any\nexport const b = 2 as any\nexport const c = 3 as any',
  )
  assert.equal(
    main(['--root', root, '--update-baseline']),
    1,
    '--update-baseline never raises an allowance',
  )
  assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).escapeCasts, {
    'src/server/c/escapes.ts': 1,
  })
  rmSync(baselinePath)
  assert.equal(main(['--root', root]), 2, 'a missing baseline fails closed')
})

test('registry drift fails closed: unknown brand names and missing owner files', t => {
  const root = miniRepo(t, {})
  const registry = JSON.parse(readFileSync(join(root, REGISTRY_FILE), 'utf8'))
  write(
    root,
    REGISTRY_FILE,
    JSON.stringify({
      ...registry,
      brands: { ...registry.brands, NotABrand: { ownerFile: 'src/shared/brands.ts' } },
    }),
  )
  assert.equal(main(['--root', root]), 2)
  write(
    root,
    REGISTRY_FILE,
    JSON.stringify({
      ...registry,
      brands: { ...registry.brands, RunId: { ownerFile: 'src/nope.ts' } },
    }),
  )
  assert.equal(main(['--root', root]), 2)
})

test('real tree passes, and worker-gate registers the gate as an in-process static check', () => {
  assert.equal(main([]), 0)
  const gate = readFileSync(join(REPO_ROOT, 'scripts/worker-gate.sh'), 'utf8')
  assert.ok(gate.includes('node scripts/check-brand-casts.ts'))
  assert.ok(
    supportsInProcess(readFileSync(join(REPO_ROOT, 'scripts/check-brand-casts.ts'), 'utf8')),
  )
})
