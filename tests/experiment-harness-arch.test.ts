import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { validateExperimentsDir } from '../scripts/check-experiments.ts'
import { buildScoreRows, formatArenaScorecard, parseArenaArgs } from '../scripts/arena-race.ts'
import type { ArenaScoreRow } from '../scripts/arena-race.ts'
import {
  registerExperimentEngine,
  resolveExperimentEngine,
  listExperimentEngines,
} from '../src/server/experiments/registry.ts'
import type { ExperimentManifest, KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const NOW = Date.parse('2026-12-07T00:00:00Z')
const tmpRoots: string[] = []
after(() => tmpRoots.forEach(d => rmSync(d, { recursive: true, force: true })))

const manifest = (
  id: string,
  extra: Record<string, unknown> = {},
): ExperimentManifest & Record<string, unknown> => ({
  id,
  owner: 'arena-team',
  createdAt: '2026-11-07T00:00:00Z',
  hypothesis: 'h',
  winMetric: 'confirmed at 0 twin FP',
  killCriterion: 'no lift after 3 races',
  ...extra,
})

/** Build a hermetic `<root>/src/server` tree from `{ relPath: content }`. */
function tree(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-exp-'))
  tmpRoots.push(root)
  for (const [rel, body] of Object.entries(files)) {
    const abs = join(root, 'src/server', rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, typeof body === 'string' ? body : JSON.stringify(body))
  }
  const srcDir = join(root, 'src/server')
  return validateExperimentsDir({ experimentsDir: join(srcDir, 'experiments'), srcDir, nowMs: NOW })
}

describe('validateExperimentsDir structural invariants', () => {
  it('passes 5 valid experiments, 30 days old, 3,000 LOC — inventory is telemetry, never a cap', () => {
    const files: Record<string, string | object> = { 'experiments/registry.ts': 'export {}\n' }
    const bigBody = 'export const x = 1\n'.repeat(2999)
    for (let i = 1; i <= 5; i++) {
      files[`experiments/exp-${i}/EXPERIMENT.json`] = manifest(`exp-${i}`)
      files[`experiments/exp-${i}/engine.ts`] =
        `import type { KovoEngine } from '../../core/ports/kovo-scan-runtime.ts'\nimport '../registry.ts'\n${bigBody}`
    }
    const r = tree(files)
    assert.deepEqual(r.errors, [])
    assert.equal(r.ok, true)
    assert.equal(r.inventory.length, 5)
    for (const row of r.inventory) {
      assert.equal(row.ageDays, 30)
      assert.ok(row.loc >= 3000)
      assert.equal(row.status, 'active')
    }
  })

  it('fails a missing or malformed EXPERIMENT.json', () => {
    const missing = tree({ 'experiments/no-manifest/engine.ts': 'export {}\n' })
    assert.equal(missing.ok, false)
    assert.deepEqual(
      missing.errors.map(e => e.kind),
      ['manifest'],
    )
    const malformed = tree({ 'experiments/bad/EXPERIMENT.json': '{ not json' })
    assert.deepEqual(
      malformed.errors.map(e => e.kind),
      ['manifest'],
    )
    const wrongId = tree({ 'experiments/a/EXPERIMENT.json': manifest('b') })
    assert.match(wrongId.errors[0]!.detail, /must match folder name/)
    const badDate = tree({
      'experiments/a/EXPERIMENT.json': manifest('a', { createdAt: 'last tuesday' }),
    })
    assert.match(badDate.errors[0]!.detail, /ISO-8601/)
    const noOwner = tree({ 'experiments/a/EXPERIMENT.json': manifest('a', { owner: '' }) })
    assert.match(noOwner.errors[0]!.detail, /owner/)
    const badStatus = tree({
      'experiments/a/EXPERIMENT.json': manifest('a', { status: 'forever' }),
    })
    assert.equal(badStatus.ok, false)
  })

  it('fails a main-path import into experiments (1-way fence)', () => {
    const r = tree({
      'experiments/a/EXPERIMENT.json': manifest('a'),
      'experiments/a/engine.ts': 'export const engine = 1\n',
      'engine/coordinator.ts':
        "import { engine } from '../experiments/a/engine.ts'\nexport { engine }\n",
    })
    assert.deepEqual(
      r.errors.map(e => [e.kind, e.file]),
      [['fence', 'src/server/engine/coordinator.ts']],
    )
    const viaRegistry = tree({ 'core/x.ts': "export * from '../experiments/registry.ts'\n" })
    assert.deepEqual(
      viaRegistry.errors.map(e => e.kind),
      ['fence'],
    )
  })

  it('fails a cross-experiment A -> B import (anti-combinatorial fence)', () => {
    const r = tree({
      'experiments/a/EXPERIMENT.json': manifest('a'),
      'experiments/b/EXPERIMENT.json': manifest('b'),
      'experiments/b/engine.ts': 'export const b = 1\n',
      'experiments/a/engine.ts': "import { b } from '../b/engine.ts'\nexport const a = b\n",
    })
    assert.deepEqual(
      r.errors.map(e => [e.kind, e.line]),
      [['cross-experiment', 1]],
    )
  })

  it('fails a private kernel/oracles or kernel/support import, allows kernel/index + ports', () => {
    const r = tree({
      'experiments/a/EXPERIMENT.json': manifest('a'),
      'experiments/a/engine.ts': [
        "import '../../kernel/index.ts'",
        "import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'",
        "import { x } from '../../kernel/oracles/idor.ts'",
        "import { y } from '../../kernel/support/helpers.ts'",
      ].join('\n'),
    })
    assert.deepEqual(
      r.errors.map(e => [e.kind, e.line]),
      [
        ['kernel-private', 3],
        ['kernel-private', 4],
      ],
    )
  })

  it('the real repo tree passes', () => {
    const srcDir = join(ROOT, 'src/server')
    const r = validateExperimentsDir({
      experimentsDir: join(srcDir, 'experiments'),
      srcDir,
      nowMs: Date.now(),
    })
    assert.deepEqual(r.errors, [])
  })
})

describe('experiment registry is strictly single-selector', () => {
  const engine: KovoEngine = {
    id: 'arch-probe',
    experimental: true,
    run: async () => {
      throw new Error('unused')
    },
  }
  it('registers, resolves one slug, and rejects composite selectors', () => {
    registerExperimentEngine(manifest('arch-probe'), engine)
    assert.equal(resolveExperimentEngine('arch-probe').engine, engine)
    assert.ok(listExperimentEngines().some(e => e.manifest.id === 'arch-probe'))
    assert.throws(() => resolveExperimentEngine('arch-probe+other'), /one kebab-case slug/)
    assert.throws(() => resolveExperimentEngine('arch-probe,other'), /one kebab-case slug/)
    assert.throws(() => resolveExperimentEngine('missing'), /unknown experiment engine/)
    assert.throws(
      () => registerExperimentEngine(manifest('x'), { ...engine, id: 'y' }),
      /does not match/,
    )
    assert.throws(
      () => registerExperimentEngine(manifest('z'), { ...engine, id: 'z', experimental: false }),
      /experimental: true/,
    )
  })
})

describe('arena scorecard', () => {
  const row = (
    engineId: string,
    confirmed: number,
    twinFp: number,
    spendUsd = 2,
  ): ArenaScoreRow => ({
    engineId,
    confirmed,
    nonAuthz: 1,
    twinFp,
    twoXxRate: 0.5,
    distinct2xxOps: 10,
    turns: 20,
    spendUsd,
    wallSec: 90,
  })

  it('vetoes any engine with a clean-twin FP even when it has the most confirmations', () => {
    const out = formatArenaScorecard([row('default', 3, 0), row('exp-greedy', 9, 1)])
    assert.match(
      out,
      /^\| ENGINE \| CONFIRMED \| NON_AUTHZ \| TWIN_FP \| 2XX% \| OPS \| TURNS \| \$\/FINDING \| WALL_S \|/,
    )
    assert.match(out, /\| exp-greedy \| 9 \| 1 \| 1 VETO \|/)
    assert.match(out, /veto \(clean-twin FP > 0\): exp-greedy/)
    assert.match(out, /winner: default \(0 twin FP\)/)
    assert.match(formatArenaScorecard([row('a', 5, 2)]), /winner: none/)
  })

  it('folds twin confirmations into TWIN_FP only', () => {
    const base = {
      confirmedByOracle: {},
      distinct2xxOps: 4,
      twoXxRate: 0.5,
      turnsUsed: 3,
      spendUsd: 1,
      elapsedSec: 10,
    }
    const rows = buildScoreRows(
      [
        { ...base, engineId: 'e', target: 'app1', confirmedCount: 2, nonAuthzConfirmedCount: 1 },
        {
          ...base,
          engineId: 'e',
          target: 'app1-twin',
          confirmedCount: 1,
          nonAuthzConfirmedCount: 1,
        },
      ],
      ['app1-twin'],
    )
    assert.deepEqual(
      rows.map(r => [r.confirmed, r.nonAuthz, r.twinFp, r.distinct2xxOps, r.turns]),
      [[2, 1, 1, 4, 6]],
    )
  })

  it('rejects malformed CLI args', () => {
    assert.throws(() => parseArenaArgs(['--apps', 'a']), /--engines is required/)
    assert.throws(
      () => parseArenaArgs(['--engines', 'default', '--apps', 'a', '--budget', '0']),
      /--budget/,
    )
  })
})

describe('arena-race --dry-run', () => {
  it('prints a placement plan on each target home node without running scans', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-'))
    tmpRoots.push(dir)
    const topo = join(dir, 'topology.json')
    writeFileSync(
      topo,
      JSON.stringify({
        schema: 'warm-farm-topology/v1',
        nodes: {
          'kovo-worker-1': { apps: ['app1'], role: 'headless' },
          'kovo-worker-2': { apps: ['app2'], role: 'headless' },
        },
      }),
    )
    const res = spawnSync(
      process.execPath,
      [
        'scripts/arena-race.ts',
        '--engines',
        'default',
        '--apps',
        'app1,app2',
        '--twins',
        'app1-twin',
        '--budget',
        '3',
        '--dry-run',
      ],
      { cwd: ROOT, encoding: 'utf8', env: { ...process.env, KOVO_WARM_FARM_TOPOLOGY: topo } },
    )
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stderr, /experiments: count=\d+/)
    const plan = JSON.parse(res.stdout)
    assert.equal(plan.budgetUsdPerCell, 3)
    assert.deepEqual(
      plan.steps.map((s: { target: string; role: string; node: string }) => [
        s.target,
        s.role,
        s.node,
      ]),
      [
        ['app1', 'app', 'kovo-worker-1'],
        ['app2', 'app', 'kovo-worker-2'],
        ['app1-twin', 'twin', 'kovo-worker-1'],
      ],
    )
    const bad = spawnSync(
      process.execPath,
      ['scripts/arena-race.ts', '--engines', 'a+b', '--apps', 'app1', '--dry-run'],
      {
        cwd: ROOT,
        encoding: 'utf8',
        env: { ...process.env, KOVO_WARM_FARM_TOPOLOGY: topo },
      },
    )
    assert.notEqual(bad.status, 0)
  })
})
