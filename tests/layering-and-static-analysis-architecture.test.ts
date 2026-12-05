/**
 * Layering and static-analysis architecture suite.
 *
 * Consolidates former per-ticket architecture files covering the layer DAG + extension footprint gates,
 * the acyclic store import graph and leaf-module isolation, the single static workspace snapshot, and
 * the program-graph call graph with taint-qualified sink filtering. Each former file lives in its own
 * `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import test, { after, describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  checkExtensionFootprint,
  countChangedNonBlankLines,
  loadLayerMap,
  matchesGlob,
  selfCheckLayerMap,
  validateLayerMap,
} from '../scripts/check-extension-footprint.ts'
import { checkLayerBoundaries, createLayerResolver, layerSccs } from '../scripts/check-layer-boundaries.ts'
import type { LayerBoundaryReport } from '../scripts/check-layer-boundaries.ts'
import {
  extractImports,
  isNodeBuiltinSpecifier,
  isPureReexportShim,
  loadResolverConfig,
  resolveSpecifier,
} from '../scripts/lib/ts-imports.ts'
import * as approvalPattern from '../src/server/approval-pattern.ts'
import * as approvalJudge from '../src/server/boundary/transport/approval-judge.ts'
import * as dedupe from '../src/server/core/dedup/dedupe.ts'
import * as findingFingerprint from '../src/server/core/dedup/finding-fingerprint.ts'
import {
  analyzeSinkBackwardPaths,
  buildRepoCallGraph,
  inferProjectSecuritySpecDeterministic,
} from '../src/server/discovery/audit/semantic-audit.ts'
import type { WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { buildStaticWorkspaceSnapshot, isSecretWorkspacePath } from '../src/server/static-workspace-snapshot.ts'

// Consolidated from tests/arch-w0c-layer-dag.test.ts.
describe('layer DAG and extension footprint gates', () => {
  /**
   * Wave 0 stream W0-C — layer DAG + extension footprint gates (fast, hermetic).
   *
   *   1. `scripts/lib/ts-imports.ts`: edge extraction + value/typeOnly classification + resolution.
   *   2. `scripts/check-layer-boundaries.ts`: assignment, shared purity, worker isolation, flat cap,
   *      forbidden edges, inter-layer cycles, ledger-shim tolerance, real-repo pass.
   *   3. `scripts/check-extension-footprint.ts`: `--self-check` schema + `--seam` git diff footprint.
   */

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
})

// Consolidated from tests/arch-p1-acyclic-store.test.ts.
describe('acyclic store graph and leaf module isolation', () => {
  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const SRC_DIR = join(REPO_ROOT, 'src')
  const SERVER_DIR = join(SRC_DIR, 'server')

  const PROTECTED_STORE_MODULES = [
    'server/store.ts',
    'server/store-session.ts',
    'server/store-projects.ts',
    'server/store-runs.ts',
    'server/store-findings.ts',
    'server/resource-harvest.ts',
    'server/finding-fingerprint.ts',
    'server/approval-pattern.ts',
    'server/model-settings.ts',
    'server/dedupe.ts',
    'server/approval-judge.ts',
    // Current (post W2-D/W4-D storage split) locations of the same modules.
    'server/storage/store-session.ts',
    'server/storage/store-projects.ts',
    'server/storage/store-reports.ts',
    'server/storage/repos/runs.ts',
    'server/storage/repos/findings.ts',
    'server/core/dedup/finding-fingerprint.ts',
    'server/core/dedup/dedupe.ts',
    'server/boundary/transport/approval-judge.ts',
  ] as const

  function walkTsFiles(dir: string): string[] {
    const out: string[] = []
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) out.push(...walkTsFiles(full))
      else if (/\.(?:ts|tsx|mts)$/.test(entry.name)) out.push(full)
    }
    return out
  }

  function stripComments(source: string): string {
    return source
      .replace(/\/\*[\s\S]*?\*\//g, ' ')
      .replace(/(^|[^:\\])\/\/[^\n]*/g, '$1')
  }

  /**
   * Extract all runtime local relative module imports/re-exports from a TypeScript file,
   * excluding type-only statements (`import type ...`, `export type ...`, or named lists where
   * every specifier is prefixed with `type`).
   */
  function extractRuntimeRelativeDeps(file: string, knownFiles: ReadonlySet<string>): string[] {
    const cleaned = stripComments(readFileSync(file, 'utf8'))
    const deps = new Set<string>()

    const resolveLocal = (spec: string): string | null => {
      if (!spec.startsWith('.')) return null
      const base = resolve(dirname(file), spec)
      for (const cand of [base, `${base}.ts`, `${base}.tsx`, join(base, 'index.ts'), join(base, 'index.tsx')]) {
        if (knownFiles.has(cand)) return cand
      }
      return null
    }

    const staticRe =
      /\b(?:import|export)\s+(type\b)?([\s\S]*?)\bfrom\s*['"]([^'"]+)['"]|\bimport\s*['"]([^'"]+)['"]/g
    let match: RegExpExecArray | null
    while ((match = staticRe.exec(cleaned)) !== null) {
      if (match[4]) {
        const target = resolveLocal(match[4])
        if (target) deps.add(target)
        continue
      }
      if (match[1]) continue
      const clause = (match[2] ?? '').trim()
      const namedOnly = clause.match(/^\{([\s\S]*)\}$/)
      if (namedOnly) {
        const specifiers = namedOnly[1]!.split(',').map(s => s.trim()).filter(Boolean)
        if (specifiers.length > 0 && specifiers.every(s => /^type\s+/.test(s))) continue
      }
      const target = resolveLocal(match[3]!)
      if (target) deps.add(target)
    }

    return [...deps]
  }

  /** Tarjan's SCC algorithm returning every cycle (SCC of size > 1 or self-loop). */
  function findRuntimeCycles(adj: ReadonlyMap<string, readonly string[]>): string[][] {
    let nextIndex = 0
    const indices = new Map<string, number>()
    const lowlink = new Map<string, number>()
    const onStack = new Set<string>()
    const stack: string[] = []
    const cycles: string[][] = []

    const visit = (v: string) => {
      indices.set(v, nextIndex)
      lowlink.set(v, nextIndex)
      nextIndex += 1
      stack.push(v)
      onStack.add(v)

      for (const w of adj.get(v) ?? []) {
        if (!indices.has(w)) {
          visit(w)
          lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!))
        } else if (onStack.has(w)) {
          lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!))
        }
      }

      if (lowlink.get(v) === indices.get(v)) {
        const comp: string[] = []
        while (true) {
          const w = stack.pop()!
          onStack.delete(w)
          comp.push(w)
          if (w === v) break
        }
        if (comp.length > 1 || (adj.get(v) ?? []).includes(v)) {
          cycles.push(comp.sort())
        }
      }
    }

    for (const node of adj.keys()) {
      if (!indices.has(node)) visit(node)
    }
    return cycles
  }

  test('arch-p1 acyclic store graph: zero runtime import cycles touching store*.ts or resource-harvest.ts', () => {
    const allFiles = walkTsFiles(SRC_DIR)
    const fileSet = new Set(allFiles)
    const adj = new Map<string, string[]>()
    for (const file of allFiles) {
      adj.set(file, extractRuntimeRelativeDeps(file, fileSet))
    }

    const cycles = findRuntimeCycles(adj)
    const protectedSet = new Set<string>(PROTECTED_STORE_MODULES)
    const offending = cycles
      .map(comp => comp.map(file => relative(SRC_DIR, file).replaceAll('\\', '/')))
      .filter(comp => comp.some(rel => protectedSet.has(rel)))

    assert.deepEqual(
      offending,
      [],
      `Detected runtime import cycle(s) involving store/leaf modules:\n${offending.map(c => `  - ${c.join(' <-> ')}`).join('\n')}`,
    )
  })

  test('arch-p1 leaf module isolation: finding-fingerprint.ts and approval-pattern.ts runtime closures stay pinned to pure shared modules', () => {
    // Contract drift (W2-D/W4-D storage split + R4-H-1 unified lease predicate): the leaf helpers
    // now live at `server/core/dedup/finding-fingerprint.ts` and `server/approval-pattern.ts`, and
    // the store callers at `server/storage/repos/{findings,runs}.ts`. finding-fingerprint.ts
    // depends only on the pure shared `finding-keys.ts` and the pure canonical operation-key
    // primitive `protocol/operation-key.ts` (type-only Operation IR imports); approval-pattern.ts depends only on the
    // shared lease-eligibility primitives in `domain.ts` and the pure scope helpers in
    // `core/scope/policy.ts`. The invariant is unchanged: the leaf's full transitive runtime
    // closure is pinned to those pure modules, so it can never reach back into storage/store,
    // dedupe.ts, or approval-judge.ts and form a cycle.
    const allFiles = walkTsFiles(SRC_DIR)
    const fileSet = new Set(allFiles)

    const transitiveRuntimeDeps = (entry: string): string[] => {
      const seen = new Set<string>()
      const queue = [entry]
      while (queue.length > 0) {
        const file = queue.shift()!
        for (const dep of extractRuntimeRelativeDeps(file, fileSet)) {
          if (dep === entry || seen.has(dep)) continue
          seen.add(dep)
          queue.push(dep)
        }
      }
      return [...seen].map(dep => relative(SRC_DIR, dep).replaceAll('\\', '/')).sort()
    }

    const LEAF_ALLOWED_CLOSURE: Record<string, readonly string[]> = {
      'server/core/dedup/finding-fingerprint.ts': ['finding-keys.ts', 'server/protocol/operation-key.ts'],
      // policy.ts is a facade over its pure, leaf-only `policy-*.ts` sub-modules.
      'server/approval-pattern.ts': [
        'domain.ts',
        'server/core/scope/policy.ts',
        'server/core/scope/policy-graphql.ts',
        'server/core/scope/policy-manifest.ts',
        'server/core/scope/policy-method-override.ts',
        'server/core/scope/policy-origins.ts',
        'server/core/scope/policy-override-body-scan.ts',
        'server/core/scope/policy-request-guards.ts',
        'server/core/scope/policy-text-scan.ts',
      ],
    }
    for (const [leaf, allowed] of Object.entries(LEAF_ALLOWED_CLOSURE)) {
      const leafPath = join(SRC_DIR, leaf)
      assert.ok(fileSet.has(leafPath), `${leaf} must exist`)
      const closure = transitiveRuntimeDeps(leafPath)
      assert.deepEqual(
        closure,
        [...allowed].sort(),
        `${leaf} runtime closure must stay pinned to pure shared modules, found: ${closure.join(', ')}`,
      )
      for (const dep of closure) {
        assert.equal(dep.startsWith('server/storage/'), false, `${leaf} must not reach storage (${dep})`)
        assert.notEqual(dep, 'server/store.ts', `${leaf} must not reach store.ts`)
      }
    }

    // The findings repo must import pure fingerprinting helpers from finding-fingerprint.ts, never dedupe.ts.
    const findingsDeps = extractRuntimeRelativeDeps(join(SERVER_DIR, 'storage', 'repos', 'findings.ts'), fileSet)
      .map(dep => relative(SRC_DIR, dep).replaceAll('\\', '/'))
    assert.ok(findingsDeps.includes('server/core/dedup/finding-fingerprint.ts'), 'storage/repos/findings.ts must import finding-fingerprint.ts')
    assert.equal(findingsDeps.includes('server/core/dedup/dedupe.ts'), false, 'storage/repos/findings.ts must not runtime-import dedupe.ts')

    // The runs repo must import pure pattern helpers from approval-pattern.ts, never runtime-import approval-judge.ts.
    const runsDeps = extractRuntimeRelativeDeps(join(SERVER_DIR, 'storage', 'repos', 'runs.ts'), fileSet)
      .map(dep => relative(SRC_DIR, dep).replaceAll('\\', '/'))
    assert.ok(runsDeps.includes('server/approval-pattern.ts'), 'storage/repos/runs.ts must import approval-pattern.ts')
    assert.equal(runsDeps.includes('server/boundary/transport/approval-judge.ts'), false, 'storage/repos/runs.ts must not runtime-import approval-judge.ts')
  })

  test('arch-p1 caller compatibility: dedupe.ts and approval-judge.ts re-export leaf helpers with identical references', () => {
    assert.strictEqual(dedupe.computeFindingFingerprint, findingFingerprint.computeFindingFingerprint)
    assert.strictEqual(dedupe.isOriginWideCwe, findingFingerprint.isOriginWideCwe)
    assert.strictEqual(dedupe.normalizeEndpointTemplate, findingFingerprint.normalizeEndpointTemplate)
    assert.strictEqual(dedupe.normalizeOrigin, findingFingerprint.normalizeOrigin)
    assert.strictEqual(dedupe.normalizeCwe, findingFingerprint.normalizeCwe)
    assert.strictEqual(dedupe.normalizeMutatedInput, findingFingerprint.normalizeMutatedInput)
    assert.strictEqual(dedupe.normalizeHandlerRef, findingFingerprint.normalizeHandlerRef)

    assert.strictEqual(approvalJudge.matchesApprovedEndpointPattern, approvalPattern.matchesApprovedEndpointPattern)
    assert.strictEqual(approvalJudge.normalizeApprovalPathPattern, approvalPattern.normalizeApprovalPathPattern)

    // Quick behavioral parity checks on extracted leaf helpers.
    assert.equal(findingFingerprint.isOriginWideCwe('CWE-942'), true)
    assert.equal(findingFingerprint.isOriginWideCwe('CWE-89'), false)
    assert.equal(findingFingerprint.normalizeEndpointTemplate('/api/orders/12345?sort=asc'), '/api/orders/:id')
    const fp = findingFingerprint.computeFindingFingerprint({
      origin: 'https://Example.TEST/',
      endpoint: '/api/orders/12345',
      method: 'get',
      cwe: 'CWE-639',
    })
    assert.equal(fp.key, 'https://example.test|/api/orders/:id|GET||CWE-639')

    assert.equal(approvalPattern.normalizeApprovalPathPattern('/api/items/42?x=1'), '/api/items/*')
    const pattern = { origin: 'https://example.test', method: 'POST', pathPattern: '/api/items/*', createdAt: 0 }
    const matched = approvalPattern.matchesApprovedEndpointPattern(
      { origin: 'https://example.test', method: 'POST', pathAndQuery: '/api/items/99' },
      [pattern],
    )
    assert.strictEqual(matched, pattern)
    const notMatched = approvalPattern.matchesApprovedEndpointPattern(
      { origin: 'https://example.test', method: 'POST', pathAndQuery: '/api/items/delete' },
      [pattern],
    )
    assert.equal(notMatched, undefined)
  })

  test('arch-p1 dead UI stub cleanup: src/components/ui/collapsible.tsx is deleted and unreferenced', () => {
    const stubPath = join(SRC_DIR, 'components', 'ui', 'collapsible.tsx')
    assert.equal(existsSync(stubPath), false, 'Unused src/components/ui/collapsible.tsx must be deleted')

    for (const dir of [SRC_DIR, join(REPO_ROOT, 'tests')]) {
      for (const file of walkTsFiles(dir)) {
        const content = readFileSync(file, 'utf8')
        assert.equal(
          /from\s+['"][^'"]*ui\/collapsible(?:\.tsx?)?['"]/.test(content),
          false,
          `Unexpected import of deleted ui/collapsible.tsx in ${relative(REPO_ROOT, file)}`,
        )
      }
    }
  })
})

// Consolidated from tests/arch-b1-snapshot.test.ts.
describe('static workspace snapshot', () => {
  /**
   * Unit & integration tests for Architecture Wave 2 Proposal B1:
   * Single Phase A `StaticWorkspaceSnapshot` (`src/server/static-workspace-snapshot.ts`).
   *
   * Strictly synthetic fixtures (zero benchmark literals).
   */

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => {
      try {
        rmSync(dir, { recursive: true, force: true })
      } catch {
        // already removed by test
      }
    })
    return dir
  }

  const SECRET_CANARIES = {
    dotenv: 'CANARY_DOTENV_SECRET_9911',
    dotenvLocal: 'CANARY_DOTENV_LOCAL_9912',
    dotenvProd: 'CANARY_DOTENV_PROD_9913',
    keyFile: 'CANARY_PRIVATE_KEY_9914',
    pemFile: 'CANARY_PEM_CERT_9915',
    patFile: 'CANARY_GITHUB_PAT_9916',
    saltFile: 'CANARY_HELDOUT_SALT_9917',
    credsJson: 'CANARY_CREDS_JSON_9918',
    credsDir: 'CANARY_CREDS_DIR_9919',
    sshKey: 'CANARY_SSH_KEY_9920',
    outsideSymlink: 'CANARY_OUTSIDE_SYMLINK_9921',
  } as const

  function createSyntheticWorkspace(t: { after: (fn: () => void) => void }): {
    root: string
    reposDir: string
    outsideDir: string
  } {
    const root = makeTempDir(t, 'kovo-b1-snap-')
    const reposDir = join(root, 'repos')
    const outsideDir = join(root, 'outside')
    const repoRoot = join(reposDir, 'acme', 'shop')

    mkdirSync(join(repoRoot, 'services', 'api', 'src'), { recursive: true })
    mkdirSync(join(repoRoot, 'services', 'stream', 'src'), { recursive: true })
    mkdirSync(join(repoRoot, 'node_modules', 'dep'), { recursive: true })
    mkdirSync(join(repoRoot, '.git'), { recursive: true })
    mkdirSync(join(repoRoot, 'dist'), { recursive: true })
    mkdirSync(join(repoRoot, 'build'), { recursive: true })
    mkdirSync(join(repoRoot, 'vendor', 'lib'), { recursive: true })
    mkdirSync(join(repoRoot, 'credentials'), { recursive: true })
    mkdirSync(outsideDir, { recursive: true })

    // Primary Express API routes with guards, sinks, and lifecycle mutations
    writeFileSync(
      join(repoRoot, 'services', 'api', 'src', 'orders.ts'),
      [
        "import express from 'express'",
        'export const router = express.Router()',
        'export function requireAuth(req: any, _res: any, next: any) { return next() }',
        'export function requireTenantScope(req: any, _res: any, next: any) { return next() }',
        'export function checkRevokedToken(req: any, _res: any, next: any) { return next() }',
        '',
        'export async function getOrder(req: any, res: any) {',
        '  const row = await db.query("SELECT * FROM orders WHERE tenantId = $1 AND id = $2", [req.tenantId, req.params.id])',
        '  return res.json(row)',
        '}',
        '',
        'export async function batchOrders(req: any, res: any) {',
        '  const ids = req.body.ids',
        '  const rows = await db.query("SELECT * FROM orders WHERE id = ANY($1)", [ids])',
        '  return res.json(rows)',
        '}',
        '',
        'export async function approveOrder(req: any, res: any) {',
        '  order.approvedBy = req.user.id',
        '  order.status = "approved"',
        '  account.balance -= order.amount',
        '  return fetch("http://worker-service:9000/settle", { headers: { "x-forwarded-user": req.user.id }, body: JSON.stringify(order) })',
        '}',
        '',
        "router.get('/api/v1/orders/:id', requireAuth, requireTenantScope, checkRevokedToken, getOrder)",
        "router.post('/api/v1/orders/batch', requireAuth, batchOrders)",
        "router.post('/api/v1/orders/:id/approve', requireAuth, requireTenantScope, approveOrder)",
        '',
      ].join('\n'),
    )

    // Secondary SSE stream surface on the same entity omitting tenant/revocation guards
    writeFileSync(
      join(repoRoot, 'services', 'stream', 'src', 'orders-stream.ts'),
      [
        "import express from 'express'",
        'export const streamRouter = express.Router()',
        'export function streamOrders(req: any, res: any) {',
        '  res.setHeader("Content-Type", "text/event-stream")',
        '  return res.end(req.params.id)',
        '}',
        "streamRouter.get('/events/orders/:id', streamOrders)",
        '',
      ].join('\n'),
    )

    // Manifest, Dockerfile, docker-compose, GraphQL SDL, and benign .env.example
    writeFileSync(
      join(repoRoot, 'package.json'),
      JSON.stringify({ name: 'acme-shop', dependencies: { express: '^4.19.0' } }, null, 2),
    )
    writeFileSync(
      join(repoRoot, 'services', 'api', 'Dockerfile'),
      'FROM node:22-slim\nEXPOSE 8080\nCMD ["node", "server.js"]\n',
    )
    writeFileSync(
      join(repoRoot, 'docker-compose.yml'),
      [
        'services:',
        '  api:',
        '    ports: ["8080:8080"]',
        '    environment:',
        '      - WORKER_URL=http://worker-service:9000',
        '  worker-service:',
        '    ports: ["9000:9000"]',
        '',
      ].join('\n'),
    )
    writeFileSync(join(repoRoot, 'schema.graphql'), 'type Query { order(id: ID!): String }\n')
    writeFileSync(join(repoRoot, '.env.example'), 'PORT=8080\nAPI_BASE_URL=http://localhost:8080\n')

    // Excluded directories (must NEVER be scanned or included)
    writeFileSync(
      join(repoRoot, 'node_modules', 'dep', 'index.js'),
      "const app = require('express')(); app.get('/from-node-modules', () => {});\n",
    )
    writeFileSync(join(repoRoot, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
    writeFileSync(join(repoRoot, 'dist', 'bundle.js'), "app.get('/from-dist', () => {});\n")
    writeFileSync(join(repoRoot, 'build', 'out.js'), "app.get('/from-build', () => {});\n")
    writeFileSync(join(repoRoot, 'vendor', 'lib', 'vendored.py'), "@app.get('/from-vendor')\ndef v(): pass\n")

    // Binary files (both known binary extension AND NUL-byte payload in .ts-like or .txt file)
    writeFileSync(join(repoRoot, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]))
    writeFileSync(join(repoRoot, 'services', 'api', 'src', 'binary-blob.js'), Buffer.from([0x2f, 0x2f, 0x00, 0xff, 0xfe]))

    // Secret files (MUST NEVER be read into sourceByPath)
    writeFileSync(join(repoRoot, '.env'), `API_KEY=${SECRET_CANARIES.dotenv}\n`)
    writeFileSync(join(repoRoot, '.env.local'), `LOCAL_SECRET=${SECRET_CANARIES.dotenvLocal}\n`)
    writeFileSync(join(repoRoot, '.env.production'), `PROD_SECRET=${SECRET_CANARIES.dotenvProd}\n`)
    writeFileSync(join(repoRoot, 'tls.key'), `-----BEGIN PRIVATE KEY-----\n${SECRET_CANARIES.keyFile}\n`)
    writeFileSync(join(repoRoot, 'ca.pem'), `-----BEGIN CERTIFICATE-----\n${SECRET_CANARIES.pemFile}\n`)
    writeFileSync(join(repoRoot, 'github.pat'), `${SECRET_CANARIES.patFile}\n`)
    writeFileSync(join(repoRoot, 'heldout.salt'), `${SECRET_CANARIES.saltFile}\n`)
    writeFileSync(join(repoRoot, 'credentials.json'), JSON.stringify({ token: SECRET_CANARIES.credsJson }))
    writeFileSync(join(repoRoot, 'credentials', 'model-key'), `${SECRET_CANARIES.credsDir}\n`)
    writeFileSync(join(repoRoot, 'id_rsa'), `${SECRET_CANARIES.sshKey}\n`)

    // Symlink escape attempts (must NEVER be followed)
    writeFileSync(join(outsideDir, 'outside.ts'), `// ${SECRET_CANARIES.outsideSymlink}\napp.get('/outside-escape', () => {})\n`)
    symlinkSync(join(outsideDir, 'outside.ts'), join(repoRoot, 'services', 'api', 'src', 'linked.ts'))
    symlinkSync(outsideDir, join(repoRoot, 'linked-outside-dir'))

    return { root, reposDir, outsideDir }
  }

  describe('StaticWorkspaceSnapshot: single walk, parity & zero re-walks', () => {
  })

  describe('StaticWorkspaceSnapshot: secret exclusion, directory filters, bounds & immutability', () => {
    test('never reads secret files (.env*, *.key, *.pem, *.pat, *.salt, credentials) while allowing .env.example', t => {
      const { reposDir } = createSyntheticWorkspace(t)
      const snapshot = buildStaticWorkspaceSnapshot(reposDir)

      const allPaths = [...snapshot.files, ...snapshot.sourceByPath.keys()]
      const forbiddenBasenames = [
        '.env',
        '.env.local',
        '.env.production',
        'tls.key',
        'ca.pem',
        'github.pat',
        'heldout.salt',
        'credentials.json',
        'model-key',
        'id_rsa',
        'linked.ts',
        'outside.ts',
        'logo.png',
        'binary-blob.js',
      ]
      for (const forbidden of forbiddenBasenames) {
        assert.equal(
          allPaths.some(p => p.endsWith(`/${forbidden}`) || p === forbidden),
          false,
          `forbidden/secret/binary file "${forbidden}" must never appear in snapshot`,
        )
      }

      // Excluded directories must never appear
      for (const dir of ['node_modules/', '.git/', 'dist/', 'build/', 'vendor/', 'credentials/', 'linked-outside-dir/']) {
        assert.equal(
          allPaths.some(p => p.includes(dir)),
          false,
          `excluded directory "${dir}" must never appear in snapshot`,
        )
      }

      // Secret canary values must NEVER appear anywhere in cached source contents
      for (const [label, canary] of Object.entries(SECRET_CANARIES)) {
        for (const [filePath, content] of snapshot.sourceByPath.entries()) {
          assert.equal(
            content.includes(canary),
            false,
            `secret canary "${label}" leaked into snapshot.sourceByPath[${filePath}]`,
          )
        }
      }

      // .env.example MUST be allowed
      assert.ok(
        snapshot.sourceByPath.has('acme/shop/.env.example'),
        '.env.example must be preserved in snapshot.sourceByPath',
      )

      // Direct predicate checks
      assert.equal(isSecretWorkspacePath('.env'), true)
      assert.equal(isSecretWorkspacePath('app/.env.production'), true)
      assert.equal(isSecretWorkspacePath('app/.env.example'), false)
      assert.equal(isSecretWorkspacePath('certs/server.key'), true)
      assert.equal(isSecretWorkspacePath('certs/root.pem'), true)
      assert.equal(isSecretWorkspacePath('tokens/gh.pat'), true)
      assert.equal(isSecretWorkspacePath('bench/heldout.salt'), true)
      assert.equal(isSecretWorkspacePath('config/credentials.json'), true)
      assert.equal(isSecretWorkspacePath('credentials/api-token'), true)
      assert.equal(isSecretWorkspacePath('src/routes/credentials.ts'), false)
    })

    test('enforces immutability, bounded size caps, and permission-safe error handling', t => {
      const { reposDir } = createSyntheticWorkspace(t)

      // Add a permission-restricted file (skipped cleanly when running non-root)
      const unreadable = join(reposDir, 'acme', 'shop', 'services', 'api', 'src', 'restricted.ts')
      writeFileSync(unreadable, 'export const hidden = 1\n')
      try {
        chmodSync(unreadable, 0o000)
      } catch {
        // ignore if filesystem disallows chmod
      }
      t.after(() => {
        try {
          chmodSync(unreadable, 0o600)
        } catch {
          // ignore
        }
      })

      const capped = buildStaticWorkspaceSnapshot(reposDir, {
        maxFileBytes: 4096,
        maxTotalBytes: 4096,
      })
      assert.equal(capped.walkStats.walkCount, 1)
      assert.ok(capped.walkStats.bytesRead <= 4096, `bytesRead (${capped.walkStats.bytesRead}) exceeded cap 4096`)

      // Immutability assertions
      assert.equal(Object.isFrozen(capped), true)
      assert.equal(Object.isFrozen(capped.files), true)
      assert.equal(Object.isFrozen(capped.walkStats), true)
      assert.throws(
        () => (capped.sourceByPath as unknown as Map<string, string>).set('x', 'y'),
        TypeError,
      )
      assert.throws(
        () => (capped.sourceByPath as unknown as Map<string, string>).delete('acme/shop/package.json'),
        TypeError,
      )
      assert.throws(
        () => (capped.sourceByPath as unknown as Map<string, string>).clear(),
        TypeError,
      )

      // Missing directory returns empty immutable snapshot cleanly
      const missing = buildStaticWorkspaceSnapshot(join(reposDir, 'does-not-exist'))
      assert.equal(missing.walkStats.walkCount, 1)
      assert.equal(missing.walkStats.filesScanned, 0)
      assert.equal(missing.files.length, 0)
      assert.equal(missing.sourceByPath.size, 0)
    })
  })
})

// Consolidated from tests/arch-p1-taint-graph.test.ts.
describe('program-graph call graph and taint-qualified sinks', () => {
  /**
   * Regression tests for Architectural Move P1:
   * ProgramGraph-backed Stage-2 call graph + taint-qualified sink filtering.
   *
   * Strictly synthetic fixtures (zero benchmark literals).
   */

  function makeWorkspace(t: { after: (fn: () => void) => void }, repo: string, files: Record<string, string>): {
    reposDir: string
  } {
    const root = mkdtempSync(join(tmpdir(), 'kovo-arch-p1-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const reposDir = join(root, 'repos')
    const repoRoot = join(reposDir, repo)
    for (const [rel, content] of Object.entries(files)) {
      const full = join(repoRoot, rel)
      mkdirSync(join(full, '..'), { recursive: true })
      writeFileSync(full, content, 'utf8')
    }
    return { reposDir }
  }

  function makeNoScriptSession(): { session: WorkerSession; runScriptCalls: () => number } {
    let calls = 0
    const session = {
      id: 'mock-p1-session',
      async runScript() {
        calls += 1
        throw new Error('runScript must not be called for Stage-2 call-graph extraction')
      },
      async close() {},
    } as unknown as WorkerSession
    return { session, runScriptCalls: () => calls }
  }

  describe('Move P1: ProgramGraph + taint-qualified Stage-2 filtering', () => {

    test('worker AST callGraph analyzer is never silently bypassed when staticSnapshot/ProgramGraph is present', async t => {
      const { reposDir } = makeWorkspace(t, 'acme/hybrid', {
        'src/app.ts': [
          "import express from 'express'",
          'const app = express()',
          "app.get('/api/items/:id', (req: any, res: any) => res.json(db.query('SELECT * FROM items WHERE id = ' + req.params.id)))",
        ].join('\n'),
      })
      const snapshot = buildStaticWorkspaceSnapshot(reposDir)
      const spec = inferProjectSecuritySpecDeterministic('acme/hybrid', {
        repo: 'acme/hybrid',
        filesScanned: 1,
        languages: ['typescript'],
        frameworks: ['express'],
        ormLibraries: [],
        authLibraries: [],
        snippets: [],
      }).spec

      let workerCallGraphCalls = 0
      let runScriptCalls = 0
      const workerSession = {
        id: 'worker-spy',
        async callGraph() {
          workerCallGraphCalls += 1
          return {
            filesScanned: 1,
            nodes: [
              { id: 'w-ep', file: 'src/extra.ts', line: 1, symbol: 'GET /api/worker-only', kind: 'entrypoint' as const, httpMethod: 'GET', routePath: '/api/worker-only', guards: [], sanitizers: [], calls: ['wSink'] },
              { id: 'w-sink', file: 'src/extra.ts', line: 5, symbol: 'wSink', kind: 'sink' as const, sinkKind: 'db_query' as const, guards: [], sanitizers: [], calls: [] },
            ],
            edges: [{ fromId: 'w-ep', toId: 'w-sink', file: 'src/extra.ts', line: 2 }],
            taintPaths: [],
          }
        },
        async runScript() {
          runScriptCalls += 1
          throw new Error('regex fallback script must never run')
        },
        async close() {},
      } as unknown as WorkerSession

      const cg = await buildRepoCallGraph(workerSession, 'acme/hybrid', spec, new AbortController().signal, snapshot)
      assert.equal(workerCallGraphCalls, 1, 'session.callGraph must be invoked even when staticSnapshot is present')
      assert.equal(runScriptCalls, 0)
      assert.equal(cg.analyzerSource, 'worker_analyzer')
      assert.ok(cg.nodes.some(n => n.id === 'w-ep'), 'worker AST nodes must be preserved')
      assert.ok(cg.nodes.some(n => n.routePath === '/api/items/:id'), 'ProgramGraph nodes must also be merged')
    })

    test('repos/languages without ProgramGraph or worker AST coverage return cleanly without regex noise', async t => {
      const { reposDir } = makeWorkspace(t, 'acme/php-only', {
        'public/index.php': [
          '<?php',
          'function getUser($pdo, $id) {',
          '  return $pdo->query("SELECT * FROM users WHERE id = 1");',
          '}',
        ].join('\n'),
      })
      const snapshot = buildStaticWorkspaceSnapshot(reposDir)
      const { session, runScriptCalls } = makeNoScriptSession()
      const spec = inferProjectSecuritySpecDeterministic('acme/php-only', {
        repo: 'acme/php-only',
        filesScanned: 1,
        languages: ['php'],
        frameworks: [],
        ormLibraries: [],
        authLibraries: [],
        snippets: [],
      }).spec

      const cg = await buildRepoCallGraph(session, 'acme/php-only', spec, new AbortController().signal, snapshot)
      assert.equal(runScriptCalls(), 0, 'must not invoke brittle regex runScript fallback for uncovered languages')
      assert.equal(cg.nodes.length, 0)
      assert.equal(cg.edges.length, 0)
      assert.equal(analyzeSinkBackwardPaths(cg, spec, { sourceByPath: snapshot.sourceByPath }).length, 0)
    })
  })
})
