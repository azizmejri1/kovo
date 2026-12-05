/**
 * Architecture anti-entropy guards: `scripts/check-architecture-ratchets.ts` (G2 composition root, G3 optional
 * DI-bag fields, G4 duplicate tool-name sets, G5 process.env reads, G7 packed / effective lines) and the
 * edge-level inter-layer cycle enforcement in `scripts/check-layer-boundaries.ts` (G1).
 *
 * The real repo must pass both; synthetic temp repos prove every ratchet fails closed on a fresh regression.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { after, describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  BASELINE_REL,
  checkArchitectureRatchets,
  EFFECTIVE_LINE_CAP,
  main as ratchetMain,
  readBaseline,
  renderBaseline,
  scanArchitecture,
} from '../scripts/check-architecture-ratchets.ts'
import type { RatchetCounts, RatchetReport } from '../scripts/check-architecture-ratchets.ts'
import { checkLayerBoundaries, layerCycleEdges } from '../scripts/check-layer-boundaries.ts'
import type { LayerBoundaryReport } from '../scripts/check-layer-boundaries.ts'
import { loadLayerMap } from '../scripts/check-extension-footprint.ts'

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

describe('real repo passes the anti-entropy guards', () => {
  test('architecture ratchets pass against the committed baseline', () => {
    const r = checkArchitectureRatchets(REPO_ROOT, readBaseline(join(REPO_ROOT, BASELINE_REL)))
    assert.deepEqual(r.violations, [])
    assert.equal(r.ok, true)
    assert.ok(r.filesScanned > 100)
  })

  test('layer boundaries pass with an explicit edge-level cycle allowance and the engine layer', () => {
    const r = checkLayerBoundaries({ rootDir: REPO_ROOT })
    assert.deepEqual(r.violations, [])
    assert.equal(r.cycleEdgeSource, 'cycleEdges')
    assert.ok(r.cycleEdges.length > 0)
    const map = loadLayerMap(join(REPO_ROOT, 'scripts/layer-map.json'))
    assert.ok('engine' in map.layers)
    assert.equal('v9' in map.layers, false)
    const baseline = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/layer-baseline.json'), 'utf8')) as { layerCycles: string[][] }
    assert.equal(baseline.layerCycles.flat().includes('v9'), false)
  })
})

// ---------------------------------------------------------------------------------------------
// G2 / G3 / G4 / G5 / G7 synthetic ratchet repo
// ---------------------------------------------------------------------------------------------

describe('architecture ratchets fail closed on fresh regressions', () => {
  function ratchetRepo(): { root: string; baseline: RatchetCounts } {
    const root = tempRoot('kovo-arch-ratchets-')
    put(root, 'src/server/engine/option7-coordinator.ts', 'export interface Option7EngineDeps {\n  broker: unknown\n  relay?: unknown\n}\n')
    put(root, 'src/server/engine/index.ts', 'export interface V9Option7ExecutionSeam {\n  run(): void\n  probe?: () => void\n}\n')
    put(root, 'src/server/engine/live-adapters.ts', 'export interface V9LiveSeamHost {\n  host: string\n}\n')
    put(root, 'src/server/app/composition.ts', 'export const wire = (): unknown => null\n')
    put(root, 'src/server/core/plain.ts', 'export const PLAIN = 1\n')
    const baseline = scanArchitecture(root).counts
    put(root, BASELINE_REL, renderBaseline(baseline))
    return { root, baseline: readBaseline(join(root, BASELINE_REL)) }
  }

  const metricsOf = (r: RatchetReport): string[] => [...new Set(r.violations.map(v => `${v.guard}:${v.metric}`))].sort()

  test('clean synthetic repo passes its own baseline', () => {
    const { root, baseline } = ratchetRepo()
    const r = checkArchitectureRatchets(root, baseline)
    assert.equal(r.ok, true, JSON.stringify(r.violations))
    assert.deepEqual(baseline.optionalDeps, { Option7EngineDeps: 1, V9LiveSeamHost: 0, V9Option7ExecutionSeam: 1 })
  })

  test('G7: a new 320-char packed line fails; an engine module packed past the effective-line cap fails', () => {
    const { root, baseline } = ratchetRepo()
    put(root, 'src/server/core/plain.ts', `export const PLAIN = 1\nexport const PACKED = '${'x'.repeat(320)}'\n`)
    const r = checkArchitectureRatchets(root, baseline)
    assert.deepEqual(metricsOf(r), ['G7:packedLines'])
    assert.equal(r.violations[0]!.line, 2)

    const { root: root2, baseline: baseline2 } = ratchetRepo()
    const chunk = `export const A = '${'y'.repeat(250)}'\n`
    put(root2, 'src/server/engine/dense.ts', chunk.repeat(Math.ceil((EFFECTIVE_LINE_CAP * 100) / chunk.length) + 10))
    const r2 = checkArchitectureRatchets(root2, baseline2)
    assert.deepEqual(metricsOf(r2), ['G7:effectiveLines'])
    assert.ok(r2.violations[0]!.current > EFFECTIVE_LINE_CAP)
  })

  test('G5: a new `= process.env` default parameter fails (envReads + envDefaults); config dirs are exempt', () => {
    const { root, baseline } = ratchetRepo()
    put(root, 'src/server/core/plain.ts', 'export const PLAIN = 1\nexport const flag = (env: Record<string, string | undefined> = process.env): boolean => env.X === "1"\n')
    assert.deepEqual(metricsOf(checkArchitectureRatchets(root, baseline)), ['G5:envDefaults', 'G5:envReads'])
    put(root, 'src/server/core/plain.ts', 'export const PLAIN = 1\n')
    put(root, 'src/server/core/config/env.ts', 'export const read = (): string | undefined => process.env.KOVO_X\nexport const all = (e = process.env) => e\n')
    assert.equal(checkArchitectureRatchets(root, baseline).ok, true)
  })

  test('G4: a new VERDICT_TOOLS / tool-name set outside the tool registry fails', () => {
    const { root, baseline } = ratchetRepo()
    put(root, 'src/server/engine/branch.ts', "const VERDICT_TOOLS: ReadonlySet<string> = new Set(['verify_chain'])\nexport const n = VERDICT_TOOLS.size\n")
    assert.deepEqual(metricsOf(checkArchitectureRatchets(root, baseline)), ['G4:toolNameSets'])
    put(root, 'src/server/engine/branch.ts', "export const HUNTER_TOOL_NAMES: readonly string[] = ['read_source']\n")
    assert.deepEqual(metricsOf(checkArchitectureRatchets(root, baseline)), ['G4:toolNameSets'])
    put(root, 'src/server/engine/branch.ts', 'export const n = 1\n')
    put(root, 'src/server/engine/tools/registry.ts', "export const VERDICT_TOOLS: ReadonlySet<string> = new Set(['verify_chain'])\n")
    assert.equal(checkArchitectureRatchets(root, baseline).ok, true)
  })

  test('G2: run-scoped services built outside src/server/app/ fail; the composition root is exempt', () => {
    const { root, baseline } = ratchetRepo()
    put(root, 'src/server/engine/wiring.ts', "declare class RequestBroker { constructor(a: string) }\nexport const b = new RequestBroker('x')\nexport const id = (canaryRunId?: string) => canaryRunId ?? ''\n")
    const r = checkArchitectureRatchets(root, baseline)
    assert.deepEqual(metricsOf(r), ['G2:compositionRoot'])
    assert.equal(r.violations[0]!.current, 2)
    put(root, 'src/server/engine/wiring.ts', 'export const n = 1\n')
    put(root, 'src/server/app/composition.ts', "declare class RequestBroker { constructor(a: string) }\nexport const b = new RequestBroker('x')\n")
    assert.equal(checkArchitectureRatchets(root, baseline).ok, true)
  })

  test('G3: a new optional DI-bag field fails; a vanished tracked interface fails closed', () => {
    const { root, baseline } = ratchetRepo()
    put(root, 'src/server/engine/live-adapters.ts', 'export interface V9LiveSeamHost {\n  host: string\n  extra?: number\n}\n')
    assert.deepEqual(metricsOf(checkArchitectureRatchets(root, baseline)), ['G3:optionalDeps'])
    put(root, 'src/server/engine/live-adapters.ts', 'export interface RenamedHost {\n  host: string\n}\n')
    const r = checkArchitectureRatchets(root, baseline)
    assert.deepEqual(metricsOf(r), ['G3:optionalDeps'])
    assert.match(r.violations[0]!.detail, /not found/)
  })

  test('--update-baseline only lowers: refuses a regression, rewrites a reduction', () => {
    const { root } = ratchetRepo()
    put(root, 'src/server/engine/option7-coordinator.ts', 'export interface Option7EngineDeps {\n  broker: unknown\n}\n')
    const r = checkArchitectureRatchets(root, readBaseline(join(root, BASELINE_REL)))
    assert.equal(r.ok, true)
    assert.deepEqual(r.lowerable, [{ metric: 'optionalDeps', key: 'Option7EngineDeps', baseline: 1, current: 0 }])
    const log = console.log
    const err = console.error
    console.log = () => {}
    console.error = () => {}
    try {
      assert.equal(ratchetMain(['--root', root, '--update-baseline']), 0)
      assert.equal(readBaseline(join(root, BASELINE_REL)).optionalDeps.Option7EngineDeps, 0)
      put(root, 'src/server/core/plain.ts', `export const P = '${'z'.repeat(400)}'\n`)
      assert.equal(ratchetMain(['--root', root, '--update-baseline']), 1)
      assert.equal(ratchetMain(['--root', root]), 1)
      assert.deepEqual(readBaseline(join(root, BASELINE_REL)).packedLines, {})
    } finally {
      console.log = log
      console.error = err
    }
  })
})

// ---------------------------------------------------------------------------------------------
// G1 edge-level inter-layer cycle enforcement
// ---------------------------------------------------------------------------------------------

describe('layer boundaries enforce cycles at edge level', () => {
  const REAL_SEAMS = (JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/layer-map.json'), 'utf8')) as { seams: unknown }).seams
  const CORE_EDGE = { from: 'src/server/core/up.ts', to: 'src/server/boundary/gw.ts', kind: 'value', fromLayer: 'core', toLayer: 'boundary' }
  const KERNEL_EDGE = { from: 'src/server/core/k.ts', to: 'src/server/kernel/oracle.ts', kind: 'value', fromLayer: 'core', toLayer: 'kernel' }

  /** shared(0) < core(1) < kernel(2) < boundary(3); core -> boundary closes a {boundary, core} cycle. */
  function cycleRepo(baseline: Record<string, unknown>): string {
    const root = tempRoot('kovo-arch-cycles-')
    put(root, 'scripts/layer-map.json', JSON.stringify({
      version: 1,
      layers: {
        shared: { rank: 0, globs: ['src/shared/**'], forbidNodeBuiltins: true },
        core: { rank: 1, globs: ['src/server/core/**'] },
        kernel: { rank: 2, globs: ['src/server/kernel/**'] },
        boundary: { rank: 3, globs: ['src/server/boundary/**'] },
        worker: { globs: ['worker/**'], isolated: true },
      },
      allow: {
        shared: { value: ['shared'], typeOnly: [] },
        core: { value: ['shared', 'core'], typeOnly: [] },
        kernel: { value: ['shared', 'core', 'kernel'], typeOnly: [] },
        boundary: { value: ['shared', 'core', 'kernel', 'boundary'], typeOnly: [] },
        worker: { value: ['worker'], typeOnly: [] },
      },
      workerProtocol: { file: 'worker/protocol.ts', typeOnlyImporters: ['src/server/runtime/sandbox/**'] },
      legacyAssign: {},
      entrypoints: ['worker/**'],
      seams: REAL_SEAMS,
      fileCaps: { default: 800, data: [] },
      maxFlatServerFiles: 0,
    }))
    put(root, 'scripts/layer-baseline.json', JSON.stringify({ version: 1, ...baseline }))
    put(root, 'src/server/core/scope.ts', 'export const SCOPE = 1\n')
    put(root, 'src/server/core/up.ts', "import { GW } from '../boundary/gw.ts'\nexport const U = GW\n")
    put(root, 'src/server/kernel/oracle.ts', "import { SCOPE } from '../core/scope.ts'\nexport const ORACLE = SCOPE\n")
    put(root, 'src/server/boundary/gw.ts', "import { SCOPE } from '../core/scope.ts'\nexport const GW = SCOPE\n")
    put(root, 'worker/protocol.ts', 'export interface Msg { id: string }\n')
    return root
  }

  const kinds = (r: LayerBoundaryReport): string[] => [...new Set(r.violations.map(v => v.kind))].sort()

  test('a baselined superset SCC no longer blesses an un-baselined cycle edge', () => {
    const root = cycleRepo({ forbiddenEdges: [CORE_EDGE], layerCycles: [['boundary', 'core', 'kernel']], cycleEdges: [] })
    const r = checkLayerBoundaries({ rootDir: root })
    assert.deepEqual(kinds(r), ['layer-cycle-edge'])
    assert.equal(r.violations[0]!.file, 'src/server/core/up.ts')
    assert.deepEqual(r.cycleEdges, [{ fromLayer: 'core', toLayer: 'boundary' }])
    put(root, 'scripts/layer-baseline.json', JSON.stringify({
      version: 1, forbiddenEdges: [CORE_EDGE], layerCycles: [['boundary', 'core', 'kernel']], cycleEdges: [{ fromLayer: 'core', toLayer: 'boundary' }],
    }))
    assert.equal(checkLayerBoundaries({ rootDir: root }).ok, true)
  })

  test('a new cycle edge fails even when its file edge was force-added to forbiddenEdges', () => {
    const root = cycleRepo({
      forbiddenEdges: [CORE_EDGE, KERNEL_EDGE], layerCycles: [['boundary', 'core', 'kernel']], cycleEdges: [{ fromLayer: 'core', toLayer: 'boundary' }],
    })
    put(root, 'src/server/core/k.ts', "import { ORACLE } from '../kernel/oracle.ts'\nexport const K = ORACLE\n")
    const r = checkLayerBoundaries({ rootDir: root })
    assert.deepEqual(kinds(r), ['layer-cycle-edge'])
    assert.match(r.violations[0]!.detail, /core -> kernel/)
    // --write-baseline stays shrink-only for cycles: --allow-add alone refuses, --allow-cycle-add records it.
    const refused = checkLayerBoundaries({ rootDir: root, writeBaseline: true, allowAdd: true })
    assert.equal(refused.wroteBaseline, undefined)
    assert.ok(refused.warnings.some(w => w.includes('--allow-cycle-add')))
    const added = checkLayerBoundaries({ rootDir: root, writeBaseline: true, allowAdd: true, allowCycleAdd: true })
    assert.ok(added.wroteBaseline)
    const written = JSON.parse(readFileSync(join(root, 'scripts/layer-baseline.json'), 'utf8')) as { cycleEdges: unknown[] }
    assert.deepEqual(written.cycleEdges, [{ fromLayer: 'core', toLayer: 'boundary' }, { fromLayer: 'core', toLayer: 'kernel' }])
    assert.equal(checkLayerBoundaries({ rootDir: root }).ok, true)
  })

  test('legacy baselines without cycleEdges derive the allowance from forbiddenEdges layer pairs', () => {
    const r = checkLayerBoundaries({ rootDir: cycleRepo({ forbiddenEdges: [CORE_EDGE], layerCycles: [['boundary', 'core']] }) })
    assert.equal(r.ok, true, JSON.stringify(r.violations))
    assert.equal(r.cycleEdgeSource, 'forbiddenEdges')
    assert.ok(r.warnings.some(w => w.includes('no cycleEdges')))
    assert.deepEqual(
      layerCycleEdges([{ fromLayer: 'a', toLayer: 'b' }, { fromLayer: 'c', toLayer: 'd' }, { fromLayer: 'a', toLayer: 'b' }], [['a', 'b']]),
      [{ fromLayer: 'a', toLayer: 'b' }],
    )
  })
})
