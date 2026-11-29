/**
 * Wave 0 stream W0-C — layer DAG + extension footprint gates (fast, hermetic).
 *
 *   1. `scripts/lib/ts-imports.ts`: edge extraction + value/typeOnly classification + resolution.
 *   2. `scripts/check-layer-boundaries.ts`: assignment, shared purity, worker isolation, flat cap,
 *      forbidden edges, inter-layer cycles, ledger-shim tolerance, real-repo pass.
 *   3. `scripts/check-extension-footprint.ts`: `--self-check` schema + `--seam` git diff footprint.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { checkLayerBoundaries, createLayerResolver, layerSccs } from '../scripts/check-layer-boundaries.ts'
import type { LayerBoundaryReport } from '../scripts/check-layer-boundaries.ts'
import {
  checkExtensionFootprint,
  countChangedNonBlankLines,
  loadLayerMap,
  matchesGlob,
  selfCheckLayerMap,
  validateLayerMap,
} from '../scripts/check-extension-footprint.ts'
import {
  extractImports,
  isNodeBuiltinSpecifier,
  isPureReexportShim,
  loadResolverConfig,
  resolveSpecifier,
} from '../scripts/lib/ts-imports.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const TEMP_ROOTS: string[] = []
after(() => {
  for (const d of TEMP_ROOTS) rmSync(d, { recursive: true, force: true })
})

function tempRoot(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  TEMP_ROOTS.push(d)
  return d
}

function put(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
}

const SEAMS = {
  auth: { files: ['src/server/boundary/auth/adapters/*.ts', 'tests/auth-adapter-*.test.ts'], registry: 'src/server/boundary/auth/registry.ts', maxRegistryLines: 2 },
  discovery: { files: ['src/server/discovery/providers/*.ts'], registry: 'src/server/discovery/spi.ts', maxRegistryLines: 4 },
  verification: { files: ['src/server/kernel/primitives/*.ts'], registry: 'src/server/kernel/primitives/index.ts', maxRegistryLines: 4 },
  sandbox: { files: ['src/server/runtime/sandbox/runtimes/*.ts'], registry: 'src/server/runtime/sandbox/runtimes/index.ts', maxRegistryLines: 4 },
  provider: { files: ['src/server/runtime/llm/protocols/*.ts'], registry: 'src/server/runtime/llm/protocols/index.ts', maxRegistryLines: 4 },
}

/** Minimal synthetic layer map: shared(0) < core(1) < kernel(2) < storage/boundary(3) < runtime(4) < app(8), worker isolated. */
function syntheticMap(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: 1,
    layers: {
      shared: { rank: 0, globs: ['src/shared/**'], forbidNodeBuiltins: true },
      core: { rank: 1, globs: ['src/server/core/**'] },
      kernel: { rank: 2, globs: ['src/server/kernel/**'], purity: 'strict' },
      storage: { rank: 3, globs: ['src/server/storage/**'], dbWriter: true },
      boundary: { rank: 3, globs: ['src/server/boundary/**'] },
      runtime: { rank: 4, globs: ['src/server/runtime/**'] },
      app: { rank: 8, globs: ['src/server/app/**'] },
      worker: { globs: ['worker/**'], isolated: true },
    },
    allow: {
      shared: { value: ['shared'], typeOnly: [] },
      core: { value: ['shared', 'core'], typeOnly: [] },
      kernel: { value: ['shared', 'core', 'kernel'], typeOnly: [] },
      storage: { value: ['shared', 'core', 'storage'], typeOnly: ['kernel'] },
      boundary: { value: ['shared', 'core', 'boundary'], typeOnly: [] },
      runtime: { value: ['shared', 'core', 'boundary', 'runtime'], typeOnly: ['kernel', 'storage'] },
      app: { value: ['shared', 'core', 'kernel', 'storage', 'boundary', 'runtime', 'app'], typeOnly: [] },
      worker: { value: ['worker'], typeOnly: [] },
    },
    workerProtocol: { file: 'worker/protocol.ts', typeOnlyImporters: ['src/server/runtime/sandbox/**', 'src/server/worker-backend.ts'] },
    legacyAssign: { 'src/server/legacy-a.ts': 'kernel', 'src/server/worker-backend.ts': 'runtime' },
    entrypoints: ['src/server/app/**', 'worker/**'],
    seams: SEAMS,
    fileCaps: { default: 800, data: [] },
    maxFlatServerFiles: 2,
    ...overrides,
  }
}

/** Synthetic clean repo; every layer has one file; returns the root. */
function syntheticRepo(mapOverrides: Record<string, unknown> = {}): string {
  const root = tempRoot('kovo-w0c-layers-')
  put(root, 'scripts/layer-map.json', JSON.stringify(syntheticMap(mapOverrides), null, 2))
  put(root, 'scripts/layer-baseline.json', JSON.stringify({ version: 1, forbiddenEdges: [], layerCycles: [] }))
  put(root, 'src/shared/ids.ts', `export const ID = 'x'\n`)
  put(root, 'src/server/core/scope.ts', `import { ID } from '../../shared/ids.ts'\nexport const SCOPE = ID\n`)
  put(root, 'src/server/kernel/oracle.ts', `import { SCOPE } from '../core/scope.ts'\nexport interface Verdict { ok: boolean }\nexport const ORACLE = SCOPE\n`)
  put(root, 'src/server/storage/store.ts', `import type { Verdict } from '../kernel/oracle.ts'\nexport const save = (v: Verdict): boolean => v.ok\n`)
  put(root, 'src/server/runtime/agent.ts', `import type { Verdict } from '../kernel/oracle.ts'\nexport const run = (v: Verdict): boolean => v.ok\n`)
  put(root, 'src/server/app/main.ts', `import { ORACLE } from '../kernel/oracle.ts'\nimport { run } from '../runtime/agent.ts'\nexport const MAIN = [ORACLE, run]\n`)
  put(root, 'src/server/legacy-a.ts', `export const LEGACY = 1\n`)
  put(root, 'src/server/worker-backend.ts', `import type { Msg } from '../../worker/protocol.ts'\nexport type M = Msg\n`)
  put(root, 'worker/protocol.ts', `export interface Msg { id: string }\n`)
  put(root, 'worker/bridge.ts', `import type { Msg } from './protocol.ts'\nexport const B = (m: Msg): string => m.id\n`)
  return root
}

function check(root: string): LayerBoundaryReport {
  return checkLayerBoundaries({ rootDir: root })
}

function kinds(r: LayerBoundaryReport): string[] {
  return [...new Set(r.violations.map(v => v.kind))].sort()
}

// ---------------------------------------------------------------------------------------------
// 1. ts-imports
// ---------------------------------------------------------------------------------------------

describe('W0-C ts-imports extractor', () => {
  const src = [
    `import a from './a.ts'`,
    `import type { T } from './t.ts'`,
    `import { type A, b } from './mixed.ts'`,
    `import { type X, type Y } from './alltype.ts'`,
    `import './side-effect.ts'`,
    `import * as ns from './ns.ts'`,
    `export type { E } from './etype.ts'`,
    `export { type F } from './ftype.ts'`,
    `export * from './star.ts'`,
    `export * as starNs from './starns.ts'`,
    `export { g } from './g.ts'`,
    `import { readFileSync } from 'node:fs'`,
    `import path from 'path'`,
    `import { z } from 'zod'`,
    `export async function lazy() { return import('./lazy.ts') }`,
    `const req = require('./req.ts')`,
    `type Q = typeof import('./qtype.ts')`,
    `const dyn = (s: string) => import(s)`,
  ].join('\n')
  const edges = extractImports(src, 'src/x.ts')
  const kindOf = (spec: string): string | undefined => edges.find(e => e.specifier === spec)?.kind

  test('classifies value vs typeOnly edges', () => {
    assert.equal(kindOf('./a.ts'), 'value')
    assert.equal(kindOf('./t.ts'), 'typeOnly')
    assert.equal(kindOf('./mixed.ts'), 'value', 'inline `type A, b` keeps a value binding')
    assert.equal(kindOf('./alltype.ts'), 'typeOnly', 'all-inline-type named bindings are type-only')
    assert.equal(kindOf('./side-effect.ts'), 'value')
    assert.equal(kindOf('./ns.ts'), 'value')
    assert.equal(kindOf('./etype.ts'), 'typeOnly')
    assert.equal(kindOf('./ftype.ts'), 'typeOnly')
    assert.equal(kindOf('./star.ts'), 'value')
    assert.equal(kindOf('./starns.ts'), 'value')
    assert.equal(kindOf('./g.ts'), 'value')
    assert.equal(kindOf('./lazy.ts'), 'value')
    assert.equal(kindOf('./req.ts'), 'value')
    assert.equal(kindOf('./qtype.ts'), 'typeOnly')
    assert.equal(edges.find(e => e.specifier === './star.ts')?.syntax, 'export-star')
    assert.equal(edges.find(e => e.specifier === './lazy.ts')?.syntax, 'dynamic-import')
    assert.equal(edges.length, 17, 'non-literal dynamic import is not an edge')
  })

  test('detects node builtins (prefixed and bare)', () => {
    assert.equal(edges.find(e => e.specifier === 'node:fs')?.isNodeBuiltin, true)
    assert.equal(edges.find(e => e.specifier === 'path')?.isNodeBuiltin, true)
    assert.equal(edges.find(e => e.specifier === 'zod')?.isNodeBuiltin, false)
    assert.equal(isNodeBuiltinSpecifier('fs/promises'), true)
    assert.equal(isNodeBuiltinSpecifier('node:sqlite'), true)
    assert.equal(isNodeBuiltinSpecifier('react'), false)
  })

  test('resolves .js -> .ts, extensionless, index, .mjs -> .mts and tsconfig paths', () => {
    const root = tempRoot('kovo-w0c-resolve-')
    put(root, 'tsconfig.json', `{\n  // jsonc comment\n  "compilerOptions": { "baseUrl": ".", "paths": { "~/*": ["src/*"] }, },\n}\n`)
    put(root, 'src/a/b.ts', 'export const B = 1\n')
    put(root, 'src/a/c.tsx', 'export const C = 1\n')
    put(root, 'src/dir/index.ts', 'export const D = 1\n')
    put(root, 'src/m.mts', 'export const M = 1\n')
    const cfg = loadResolverConfig(root)
    const r = (spec: string): string | null => resolveSpecifier(spec, 'src/x.ts', cfg).resolved
    assert.equal(r('./a/b.js'), 'src/a/b.ts')
    assert.equal(r('./a/c.js'), 'src/a/c.tsx')
    assert.equal(r('./a/b'), 'src/a/b.ts')
    assert.equal(r('./dir'), 'src/dir/index.ts')
    assert.equal(r('./m.mjs'), 'src/m.mts')
    assert.equal(r('~/a/b.ts'), 'src/a/b.ts')
    assert.equal(r('./missing.ts'), null)
    assert.equal(resolveSpecifier('./missing.ts', 'src/x.ts', cfg).isLocal, true)
    assert.deepEqual(resolveSpecifier('zod', 'src/x.ts', cfg), { resolved: null, isLocal: false })
  })

  test('recognizes pure re-export shims', () => {
    assert.equal(isPureReexportShim(`'use strict'\nexport * from './x.ts'\nexport type { T } from './y.ts'\n`), true)
    assert.equal(isPureReexportShim(`export * from './x.ts'\nexport const extra = 1\n`), false)
    assert.equal(isPureReexportShim(`// only a comment\n`), false)
  })
})

// ---------------------------------------------------------------------------------------------
// 2. check-layer-boundaries
// ---------------------------------------------------------------------------------------------

describe('W0-C check-layer-boundaries', () => {
  test('clean synthetic repo passes (typeOnly-allowed edges + worker protocol allowance)', () => {
    const r = check(syntheticRepo())
    assert.deepEqual(r.violations, [])
    assert.equal(r.ok, true)
    assert.equal(r.flatServerFiles, 2)
    assert.equal(r.layerCounts.runtime, 2)
  })

  test('catches new forbidden value and typeOnly cross-layer edges', () => {
    const root = syntheticRepo()
    // kernel -> storage is forbidden entirely; storage -> kernel value is forbidden (typeOnly only).
    put(root, 'src/server/kernel/bad.ts', `import type { save } from '../storage/store.ts'\nexport type S = typeof save\n`)
    put(root, 'src/server/storage/bad.ts', `import { ORACLE } from '../kernel/oracle.ts'\nexport const X = ORACLE\n`)
    const r = check(root)
    assert.equal(r.ok, false)
    const details = r.violations.filter(v => v.kind === 'forbidden-edge').map(v => `${v.file} ${v.detail}`)
    assert.ok(details.some(d => d.startsWith('src/server/kernel/bad.ts kernel -> storage (typeOnly)')), details.join('\n'))
    assert.ok(details.some(d => d.startsWith('src/server/storage/bad.ts storage -> kernel (value)')), details.join('\n'))
  })

  test('baselined forbidden edges pass; value edge is not covered by a typeOnly baseline entry', () => {
    const root = syntheticRepo()
    put(root, 'src/server/storage/bad.ts', `import { ORACLE } from '../kernel/oracle.ts'\nexport const X = ORACLE\n`)
    const entry = { from: 'src/server/storage/bad.ts', to: 'src/server/kernel/oracle.ts', fromLayer: 'storage', toLayer: 'kernel' }
    put(root, 'scripts/layer-baseline.json', JSON.stringify({ version: 1, forbiddenEdges: [{ ...entry, kind: 'typeOnly' }], layerCycles: [] }))
    assert.deepEqual(kinds(check(root)), ['forbidden-edge'])
    put(root, 'scripts/layer-baseline.json', JSON.stringify({ version: 1, forbiddenEdges: [{ ...entry, kind: 'value' }], layerCycles: [] }))
    const r = check(root)
    assert.equal(r.ok, true, JSON.stringify(r.violations))
    assert.equal(r.baselinedForbiddenEdges, 1)
  })

  test('catches a new flat src/server/*.ts file beyond maxFlatServerFiles', () => {
    const root = syntheticRepo({ legacyAssign: { 'src/server/legacy-a.ts': 'kernel', 'src/server/worker-backend.ts': 'runtime', 'src/server/legacy-b.ts': 'core' } })
    put(root, 'src/server/legacy-b.ts', `export const B = 2\n`)
    const r = check(root)
    assert.deepEqual(kinds(r), ['flat-server-cap'])
    assert.equal(r.flatServerFiles, 3)
  })

  test('catches a node:* import in the shared layer', () => {
    const root = syntheticRepo()
    put(root, 'src/shared/hash.ts', `import { createHash } from 'node:crypto'\nexport const h = createHash\n`)
    put(root, 'src/server/core/fs-ok.ts', `import { readFileSync } from 'node:fs'\nexport const r = readFileSync\n`)
    const r = check(root)
    assert.deepEqual(kinds(r), ['node-builtin-in-shared'])
    assert.equal(r.violations[0]!.file, 'src/shared/hash.ts')
  })

  test('worker isolation: worker -> src fails; runtime typeOnly protocol import passes; value / non-runtime import fails', () => {
    const outbound = syntheticRepo()
    put(outbound, 'worker/leak.ts', `import { ID } from '../src/shared/ids.ts'\nexport const L = ID\n`)
    assert.deepEqual(kinds(check(outbound)), ['worker-imports-src'])

    const sandbox = syntheticRepo()
    put(sandbox, 'src/server/runtime/sandbox/backend.ts', `import type { Msg } from '../../../../worker/protocol.ts'\nexport type M2 = Msg\n`)
    assert.equal(check(sandbox).ok, true)

    const valueImport = syntheticRepo()
    put(valueImport, 'src/server/runtime/sandbox/backend.ts', `import * as P from '../../../../worker/protocol.ts'\nexport const p = P\n`)
    const rv = check(valueImport)
    assert.deepEqual(kinds(rv), ['forbidden-edge'])
    assert.ok(rv.violations[0]!.detail.includes('runtime -> worker (value)'), rv.violations[0]!.detail)

    const nonRuntime = syntheticRepo()
    put(nonRuntime, 'src/server/kernel/proto.ts', `import type { Msg } from '../../../worker/protocol.ts'\nexport type M3 = Msg\n`)
    put(nonRuntime, 'src/server/runtime/other.ts', `import type { Msg } from '../../../worker/protocol.ts'\nexport type M4 = Msg\n`)
    const rn = check(nonRuntime)
    assert.deepEqual(rn.violations.map(v => v.file).sort(), ['src/server/kernel/proto.ts', 'src/server/runtime/other.ts'])
  })

  test('catches an unassigned file under src/', () => {
    const root = syntheticRepo()
    put(root, 'src/misc/orphan.ts', `export const O = 1\n`)
    const r = check(root)
    assert.deepEqual(kinds(r), ['unassigned'])
    assert.equal(r.violations[0]!.file, 'src/misc/orphan.ts')
  })

  test('catches a new inter-layer cycle not in baseline; baselined SCC superset passes', () => {
    const root = syntheticRepo()
    // core -> boundary (forbidden, baselined) + boundary -> core (allowed) = {boundary, core} SCC.
    put(root, 'src/server/core/up.ts', `import { GW } from '../boundary/gw.ts'\nexport const U = GW\n`)
    put(root, 'src/server/boundary/gw.ts', `import { SCOPE } from '../core/scope.ts'\nexport const GW = SCOPE\n`)
    const edge = { from: 'src/server/core/up.ts', to: 'src/server/boundary/gw.ts', kind: 'value', fromLayer: 'core', toLayer: 'boundary' }
    put(root, 'scripts/layer-baseline.json', JSON.stringify({ version: 1, forbiddenEdges: [edge], layerCycles: [] }))
    const r = check(root)
    assert.deepEqual(kinds(r), ['layer-cycle'])
    assert.deepEqual(r.layerCycles, [['boundary', 'core']])
    put(root, 'scripts/layer-baseline.json', JSON.stringify({ version: 1, forbiddenEdges: [edge], layerCycles: [['boundary', 'core', 'kernel']] }))
    assert.equal(check(root).ok, true)
    assert.deepEqual(layerSccs([{ fromLayer: 'a', toLayer: 'b' }, { fromLayer: 'b', toLayer: 'c' }, { fromLayer: 'c', toLayer: 'a' }, { fromLayer: 'c', toLayer: 'd' }]), [['a', 'b', 'c']])
  })

  test('tolerates ledger-recorded pure export * shims (forwarding edge exempt, importers follow the alias)', () => {
    const root = syntheticRepo()
    // Legacy flat kernel file moved into the kernel layer dir, old path left as an `export *` shim.
    put(root, 'src/server/kernel/legacy-a.ts', `export const LEGACY = 1\n`)
    put(root, 'src/server/legacy-a.ts', `export * from './kernel/legacy-a.ts'\n`)
    put(root, 'scripts/path-moves.json', JSON.stringify({
      version: 1,
      moves: [{ from: 'src/server/legacy-a.ts', to: 'src/server/kernel/legacy-a.ts', wave: 'W1', shimExpiresWave: 'W4-D', kind: 'move' }],
    }))
    // An app importer of the OLD path is evaluated against the moved target (app -> kernel: allowed).
    put(root, 'src/server/app/uses-shim.ts', `import { LEGACY } from '../legacy-a.ts'\nexport const U = LEGACY\n`)
    // A legacy baselined edge keyed on the old path still matches through the alias.
    put(root, 'src/server/storage/legacy-user.ts', `import { LEGACY } from '../legacy-a.ts'\nexport const V = LEGACY\n`)
    put(root, 'scripts/layer-baseline.json', JSON.stringify({
      version: 1,
      forbiddenEdges: [{ from: 'src/server/storage/legacy-user.ts', to: 'src/server/legacy-a.ts', kind: 'value', fromLayer: 'storage', toLayer: 'kernel' }],
      layerCycles: [],
    }))
    const r = check(root)
    assert.equal(r.ok, true, JSON.stringify(r.violations))
    assert.deepEqual(r.shims, ['src/server/legacy-a.ts'])
    assert.equal(r.baselinedForbiddenEdges, 1)

    // The same shim WITHOUT a ledger record is an ordinary kernel file: storage -> kernel value edge is new debt.
    put(root, 'scripts/path-moves.json', JSON.stringify({ version: 1, moves: [] }))
    put(root, 'src/server/storage/legacy-user.ts', `import { LEGACY } from '../kernel/legacy-a.ts'\nexport const V = LEGACY\n`)
    const r2 = check(root)
    assert.deepEqual(kinds(r2), ['forbidden-edge'])
  })

  test('--write-baseline is removal-only once a baseline exists (unless --allow-add)', () => {
    const root = syntheticRepo()
    put(root, 'src/server/storage/bad.ts', `import { ORACLE } from '../kernel/oracle.ts'\nexport const X = ORACLE\n`)
    const refused = checkLayerBoundaries({ rootDir: root, writeBaseline: true })
    assert.equal(refused.wroteBaseline, undefined)
    assert.equal(refused.ok, false)
    const added = checkLayerBoundaries({ rootDir: root, writeBaseline: true, allowAdd: true })
    assert.ok(added.wroteBaseline)
    const written = JSON.parse(readFileSync(join(root, 'scripts/layer-baseline.json'), 'utf8')) as { forbiddenEdges: unknown[] }
    assert.equal(written.forbiddenEdges.length, 1)
    assert.equal(check(root).ok, true)
  })

  test('real repo: layer map + baseline pass, every scanned file assigned, all kernel-manifest files map to kernel', () => {
    const r = checkLayerBoundaries({ rootDir: REPO_ROOT })
    assert.deepEqual(r.violations, [])
    assert.equal(r.ok, true)
    const map = loadLayerMap(join(REPO_ROOT, 'scripts/layer-map.json'))
    assert.equal(r.flatServerFiles <= map.maxFlatServerFiles, true)
    const resolver = createLayerResolver(map)
    const manifest = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as { files: string[] }
    assert.equal(manifest.files.length >= 32, true)
    const raw = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
      entries: Array<{ file: string; reasons: string[] }>
    }
    for (const f of manifest.files) {
      const layer = resolver.layerOf(f)
      if (layer === 'core') {
        // W4-A3: a pure `core` primitive shared with discovery (e.g. core/text/response-similarity.ts) may be a
        // call-graph-reachable kernel member: core's allow-list (shared, core) is a subset of kernel's, so it can
        // never reach I/O layers. It must never be a kernel entry root or export-signature verdict producer.
        const reasons = raw.entries.find(e => e.file === f)?.reasons ?? []
        assert.deepEqual(reasons, ['call_graph_reachable'], `${f} (core) may only be a call-graph-reachable kernel helper (D1=A)`)
        continue
      }
      assert.equal(layer, 'kernel', `${f} must map to kernel (D1=A)`)
    }
  })
})

// ---------------------------------------------------------------------------------------------
// 3. check-extension-footprint
// ---------------------------------------------------------------------------------------------

describe('W0-C check-extension-footprint', () => {
  test('--self-check passes on the real layer map (CLI + API)', () => {
    const res = spawnSync(process.execPath, [join(REPO_ROOT, 'scripts/check-extension-footprint.ts'), '--self-check'], { encoding: 'utf8' })
    assert.equal(res.status, 0, res.stdout + res.stderr)
    assert.ok(res.stdout.includes('PASS'), res.stdout)
    const api = selfCheckLayerMap({ rootDir: REPO_ROOT })
    assert.deepEqual(api.errors, [])
    assert.deepEqual(api.seams, ['auth', 'discovery', 'provider', 'sandbox', 'verification'])
  })

  test('--self-check fails on malformed seams / structure', () => {
    const missingSeam = syntheticMap({ seams: { ...SEAMS, provider: undefined } })
    delete (missingSeam.seams as Record<string, unknown>).provider
    assert.ok(validateLayerMap(missingSeam).some(e => e.includes("missing required seam 'provider'")))
    const badSeam = syntheticMap({ seams: { ...SEAMS, auth: { files: [], registry: '', maxRegistryLines: 0 } } })
    const errs = validateLayerMap(badSeam)
    assert.ok(errs.some(e => e.startsWith('seams.auth.files')))
    assert.ok(errs.some(e => e.startsWith('seams.auth.registry')))
    assert.ok(errs.some(e => e.startsWith('seams.auth.maxRegistryLines')))
    assert.ok(validateLayerMap(syntheticMap({ version: 2 })).includes('version: must be 1'))
    const upward = syntheticMap()
    ;(upward.allow as Record<string, { value: string[] }>).core!.value.push('runtime')
    assert.ok(validateLayerMap(upward).some(e => e.includes('core -> runtime') && e.includes('DAG')))
    const unknown = syntheticMap()
    ;(unknown.allow as Record<string, { typeOnly: string[] }>).core!.typeOnly.push('nope')
    assert.ok(validateLayerMap(unknown).some(e => e.includes("unknown layer 'nope'")))

    const root = tempRoot('kovo-w0c-selfcheck-')
    put(root, 'scripts/layer-map.json', JSON.stringify(badSeam))
    const res = spawnSync(process.execPath, [join(REPO_ROOT, 'scripts/check-extension-footprint.ts'), '--self-check', '--root', root], { encoding: 'utf8' })
    assert.equal(res.status, 1, res.stdout + res.stderr)
  })

  test('glob semantics and registry line counting', () => {
    assert.equal(matchesGlob('src/server/boundary/auth/adapters/okta.ts', 'src/server/boundary/auth/adapters/*.ts'), true)
    assert.equal(matchesGlob('src/server/boundary/auth/adapters/x/okta.ts', 'src/server/boundary/auth/adapters/*.ts'), false)
    assert.equal(matchesGlob('tests/fixtures/llm/a/b.json', 'tests/fixtures/llm/**'), true)
    assert.equal(matchesGlob('src/routes/index.tsx', 'src/routes/**'), true)
    assert.equal(countChangedNonBlankLines('--- a/x\n+++ b/x\n@@ -1 +1,3 @@\n-old\n+new\n+\n+two\n'), 2)
  })

  test('--seam auth --base <ref>: valid diff passes; core file touch and registry overflow fail', () => {
    const root = tempRoot('kovo-w0c-seam-')
    const git = (...args: string[]): string =>
      execFileSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd: root, encoding: 'utf8' })
    git('init', '-q', '-b', 'main')
    put(root, 'scripts/layer-map.json', JSON.stringify(syntheticMap()))
    put(root, 'src/server/boundary/auth/registry.ts', `export const ADAPTERS = [\n]\n`)
    put(root, 'src/server/core/scope.ts', `export const SCOPE = 1\n`)
    git('add', '-A')
    git('commit', '-q', '-m', 'base')

    git('checkout', '-q', '-b', 'seam-ok')
    put(root, 'src/server/boundary/auth/adapters/okta.ts', `export const okta = { id: 'okta' }\n`)
    put(root, 'tests/auth-adapter-okta.test.ts', `export {}\n`)
    put(root, 'src/server/boundary/auth/registry.ts', `import { okta } from './adapters/okta.ts'\nexport const ADAPTERS = [\n  okta,\n]\n`)
    git('add', '-A')
    git('commit', '-q', '-m', 'seam ok')
    const ok = checkExtensionFootprint({ rootDir: root, seam: 'auth', base: 'main', head: 'HEAD' })
    assert.equal(ok.ok, true, JSON.stringify(ok.violations))
    assert.equal(ok.registryChangedLines, 2)
    assert.equal(ok.changedFiles.length, 3)

    // Worktree mode (no --head) also sees uncommitted + untracked touches.
    put(root, 'src/server/core/scope.ts', `export const SCOPE = 2\n`)
    const dirty = checkExtensionFootprint({ rootDir: root, seam: 'auth', base: 'main' })
    assert.deepEqual(dirty.violations.map(v => v.kind), ['outside-seam'])
    git('add', '-A')
    git('commit', '-q', '-m', 'touch core')
    const core = checkExtensionFootprint({ rootDir: root, seam: 'auth', base: 'main', head: 'HEAD' })
    assert.equal(core.ok, false)
    assert.deepEqual(core.violations.map(v => `${v.kind} ${v.file}`), ['outside-seam src/server/core/scope.ts'])

    git('checkout', '-q', 'main')
    git('checkout', '-q', '-b', 'seam-overflow')
    put(root, 'src/server/boundary/auth/adapters/saml.ts', `export const saml = 1\n`)
    put(root, 'src/server/boundary/auth/registry.ts', `import { saml } from './adapters/saml.ts'\nconst extra = true\nexport const ADAPTERS = [\n  saml,\n]\n`)
    git('add', '-A')
    git('commit', '-q', '-m', 'overflow')
    const over = checkExtensionFootprint({ rootDir: root, seam: 'auth', base: 'main', head: 'HEAD' })
    assert.deepEqual(over.violations.map(v => v.kind), ['registry-overflow'])
    assert.equal(over.registryChangedLines, 3)

    const cli = spawnSync(process.execPath, [join(REPO_ROOT, 'scripts/check-extension-footprint.ts'), '--seam', 'auth', '--base', 'main', '--head', 'HEAD', '--root', root, '--json'], { encoding: 'utf8' })
    assert.equal(cli.status, 1, cli.stderr)
    assert.equal((JSON.parse(cli.stdout) as { ok: boolean }).ok, false)
    const unknown = checkExtensionFootprint({ rootDir: root, seam: 'nope', base: 'main', head: 'HEAD' })
    assert.deepEqual(unknown.violations.map(v => v.kind), ['unknown-seam'])
  })
})
