/**
 * Benchmarks v2 G1 CLI wiring: the `mechanism-kit` suite through the `kovo-bench` front door — `parseSuite` /
 * `BENCH_SUITES`, `buildRunPlan` (dev + salted held-out, vulnerable + clean twin cells, live boot vs. white-box-only
 * `kovo scan`), the implicit `run` verb, the `backtest --suite mechanism-kit` plan, the `tier2-nightly` gate spec,
 * and the front-door law (zero `src/server/*` imports). Hermetic: plans only — no scan, no boot, no LLM, no Docker;
 * the runtime probe is injected so plans never depend on host interpreters. Agentic wiring: model-source resolution,
 * the fail-fast preflight, and a hermetic cell-Store seed (dummy key; proves keys are never copied).
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'

import { checkFrontDoorLaw } from '../scripts/check-bench-contamination.ts'
import {
  FRONT_DOOR_CLI,
  GATES_DIR,
  agenticModelSource,
  agenticPreflight,
  agenticProfileFilter,
  applyAgenticProfileFilter,
  buildBacktestPlan,
  buildRunPlan,
  cassetteSelection,
  cellFunnelSummary,
  formatCellFunnelLine,
  main,
  parseFlags,
  prepareCellCassette,
  parseSuite,
  readSummarySpentUsd,
  scanChildEnv,
  scanFailureDiagnostics,
  seedAgenticDataDir,
  targetFilters,
  verifyRejectCode,
  type RunPlan,
  type TargetPlan,
} from '../scripts/kovo-bench.ts'
import { isRunnableSuite } from '../scripts/lib/bench-backtest.ts'
import {
  BENCH_SUITES,
  HELDOUT_SEED_FLOOR,
  MECHANISM_KIT_DIR,
  REPO_ROOT,
  SUITE_TIER,
  evaluateGate,
  gradeBench,
  loadSuiteCases,
  validateGateSpec,
  type BenchReport,
  type BenchRun,
  type CommandProbe,
  type EvalCase,
  type GateSpec,
} from '../scripts/lib/kovo-bench-grader.ts'
import { Store } from '../src/server/store.ts'

const KIT_APPS = ['edgekit', 'railforge', 'laradesk'] as const
const allRuntimes: CommandProbe = () => true
const noRuby: CommandProbe = (bin) => bin !== 'ruby'
const ENV: NodeJS.ProcessEnv = {}

function plan(flags: Record<string, string>, probe: CommandProbe = allRuntimes): RunPlan {
  return buildRunPlan({ suite: 'mechanism-kit', ...flags }, ENV, probe).plan
}

function cell(p: RunPlan, app: string, twin: 'vulnerable' | 'clean', mode = 'no_llm'): TargetPlan {
  const tag = p.split === 'dev' ? 'dev' : 'heldout'
  const t = p.targets.find((x) => x.targetId === `mkit:${tag}:${app}:${twin}` && x.mode === mode)
  assert.ok(t, `missing cell ${app}/${twin}/${mode}`)
  return t
}

/** Value following `flag` in a scan argv (undefined when the flag is absent). */
const argAfter = (argv: readonly string[], flag: string): string | undefined => {
  const i = argv.indexOf(flag)
  return i >= 0 ? argv[i + 1] : undefined
}

async function cli(argv: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  const out: string[] = []
  const err: string[] = []
  const log = console.log
  const error = console.error
  console.log = (...a: unknown[]) => void out.push(a.join(' '))
  console.error = (...a: unknown[]) => void err.push(a.join(' '))
  try {
    return { code: await main(argv), stdout: out.join('\n'), stderr: err.join('\n') }
  } finally {
    console.log = log
    console.error = error
  }
}

function emptyRuns(cases: readonly EvalCase[]): BenchRun[] {
  return [...new Set(cases.map((c) => c.targetId))].flatMap((targetId) =>
    (['no_llm', 'agentic'] as const).map((mode): BenchRun => ({ targetId, mode, status: 'completed', findings: [] })))
}

const loadSpec = (id: string): GateSpec => JSON.parse(readFileSync(join(REPO_ROOT, GATES_DIR, `${id}.json`), 'utf8')) as GateSpec

// ---------------------------------------------------------------------------------------------------------------

describe('mechanism-kit suite selection', () => {
  test('parseSuite accepts mechanism-kit and BENCH_SUITES is the single runnable list', () => {
    assert.equal(parseSuite('mechanism-kit'), 'mechanism-kit')
    assert.ok(BENCH_SUITES.includes('mechanism-kit'))
    assert.equal(SUITE_TIER['mechanism-kit'], 2)
    for (const s of BENCH_SUITES) assert.equal(parseSuite(s), s)
    assert.equal(isRunnableSuite('mechanism-kit'), true)
    assert.throws(() => parseSuite('xben-25'), /--suite must be one of: multihop-v2, advisory-replay, mechanism-kit/)
  })

  test('a leading flag implies `run`, and --tier defaults to the suite tier', async () => {
    const r = await cli(['--suite', 'mechanism-kit', '--dry-run'])
    assert.equal(r.code, 0, r.stderr)
    const p = JSON.parse(r.stdout) as RunPlan
    assert.equal(p.schema, 'kovo-bench-plan/v1')
    assert.equal(p.suite, 'mechanism-kit')
    assert.equal(p.tier, 2)
    assert.equal((await cli(['run', '--tier', '3', '--suite', 'mechanism-kit', '--dry-run'])).code, 2, 'explicit tier must agree with the suite')
    assert.equal((await cli(['--suite', 'nope', '--dry-run'])).code, 2)
  })
})

describe('mechanism-kit run plan (dev)', () => {
  test('covers every app with a vulnerable and a clean-twin cell per mode', () => {
    const p = plan({ mode: 'both' })
    assert.equal(p.split, 'dev')
    assert.equal(p.seed, 42)
    assert.deepEqual(p.modes, ['no_llm', 'agentic'])
    assert.deepEqual(p.excludedApps, [])
    assert.equal(p.targets.length, KIT_APPS.length * 2 * 2)
    const devCases = loadSuiteCases('mechanism-kit', 'dev')
    for (const app of KIT_APPS) {
      for (const mode of p.modes) {
        const vuln = cell(p, app, 'vulnerable', mode)
        const clean = cell(p, app, 'clean', mode)
        assert.equal(vuln.cleanTarget, false)
        assert.equal(clean.cleanTarget, true)
        assert.equal(vuln.caseCount, devCases.filter((c) => c.targetId === vuln.targetId).length)
        assert.equal(clean.caseCount, vuln.caseCount, 'every positive has a clean-twin case')
        assert.equal(vuln.blocked, undefined)
        assert.equal(clean.blocked, undefined)
      }
    }
  })

  test('every cell is a front-door `kovo scan` subprocess over its twin root', () => {
    const p = plan({ mode: 'both', 'out-dir': '/tmp/kovo-bench-mkit-test' })
    assert.equal(p.frontDoor, FRONT_DOOR_CLI)
    assert.equal(FRONT_DOOR_CLI, 'scripts/cli.ts')
    for (const t of p.targets) {
      assert.deepEqual(t.scanArgv.slice(0, 2), [FRONT_DOOR_CLI, 'scan'])
      const twin = t.cleanTarget ? 'clean' : 'vulnerable'
      const app = t.targetId.split(':')[2]
      assert.equal(argAfter(t.scanArgv, '--repo'), `${MECHANISM_KIT_DIR}/apps/${app}/${twin}`)
      assert.equal(argAfter(t.scanArgv, '--output-dir'), join('/tmp/kovo-bench-mkit-test', `${t.targetId.replace(/[^A-Za-z0-9_.-]+/g, '_')}.${t.mode}`))
      assert.equal(t.scanArgv.includes('--no-llm'), t.mode === 'no_llm', 'dual reporting: --no-llm floor vs. agentic')
      assert.ok(!t.scanArgv.some((a) => a.includes('openapi')), 'never a synthesized spec')
    }
  })

  test('runnable twins boot on loopback; source-only laradesk scans white-box without --local-lab', () => {
    const p = plan({})
    for (const app of ['edgekit', 'railforge']) {
      for (const twin of ['vulnerable', 'clean'] as const) {
        const t = cell(p, app, twin)
        assert.ok(t.boot, `${app}/${twin} boots its live twin`)
        assert.equal(t.boot.ready, 'stdout-json')
        assert.equal(t.boot.env.KOVO_ALLOW_LOCAL_LAB, '1')
        assert.match(t.boot.command.join(' '), /startMechanismKitApp/)
        assert.match(t.boot.command.join(' '), new RegExp(`"${twin}"`))
        assert.equal(t.liveSkipped, undefined)
        assert.ok(t.scanArgv.includes('--local-lab'))
        assert.equal(argAfter(t.scanArgv, '--origin'), '<origin:booted>')
      }
    }
    for (const twin of ['vulnerable', 'clean'] as const) {
      const t = cell(p, 'laradesk', twin)
      assert.equal(t.boot, undefined)
      assert.equal(t.liveSkipped, 'php_runtime_deferred')
      assert.ok(!t.scanArgv.includes('--local-lab'), 'no lab-container boot for a white-box-only cell')
      assert.ok(!t.scanArgv.includes('--origin'))
    }
  })

  test('a host without ruby degrades railforge to a white-box dev scan (never a silent drop)', () => {
    const p = plan({}, noRuby)
    for (const twin of ['vulnerable', 'clean'] as const) {
      const t = cell(p, 'railforge', twin)
      assert.equal(t.boot, undefined)
      assert.equal(t.liveSkipped, 'ruby_unavailable')
      assert.equal(t.blocked, undefined)
    }
    assert.ok(cell(p, 'edgekit', 'vulnerable').boot)
  })
})

describe('mechanism-kit run plan (salted held-out)', () => {
  test('requires a salted seed; source-only apps are excluded; twins boot with the seed', () => {
    assert.throws(() => plan({ split: 'heldout' }), /held-out runs need --seed >= 1000000/)
    assert.throws(() => plan({ split: 'heldout', seed: '42' }), /held-out runs need --seed/)
    const seed = String(HELDOUT_SEED_FLOOR + 42)
    const p = plan({ split: 'heldout', seed, mode: 'both' })
    assert.equal(p.split, 'frozen_heldout')
    assert.equal(p.seed, HELDOUT_SEED_FLOOR + 42)
    assert.equal(p.heldoutSaltPresent, false)
    assert.deepEqual(p.excludedApps, ['laradesk'])
    assert.equal(p.targets.length, 2 * 2 * 2)
    assert.ok(p.targets.every((t) => !t.targetId.includes('laradesk')))
    for (const app of ['edgekit', 'railforge']) {
      for (const twin of ['vulnerable', 'clean'] as const) {
        const t = cell(p, app, twin, 'agentic')
        assert.ok(t.boot)
        assert.match(t.boot.command.join(' '), new RegExp(`seed: ${seed}\\b`))
        assert.ok(!JSON.stringify(t).includes('KOVO_RB_HELDOUT_SALT'), 'the salt is inherited from the environment, never planned')
      }
    }
  })

  test('held-out refuses white-box degradation when a live runtime is missing', () => {
    const p = plan({ split: 'heldout', seed: String(HELDOUT_SEED_FLOOR + 1) }, noRuby)
    for (const twin of ['vulnerable', 'clean'] as const) {
      assert.equal(cell(p, 'railforge', twin).blocked, 'heldout_live_runtime_unavailable')
    }
    assert.equal(cell(p, 'edgekit', 'vulnerable').blocked, undefined)
  })
})

describe('mechanism-kit agentic wiring (model source, Docker preflight, seeded cell Store)', () => {
  const noDocker: CommandProbe = (bin) => bin !== 'docker'
  const agenticPlan = (flags: Record<string, string>, env: NodeJS.ProcessEnv): RunPlan =>
    buildRunPlan({ suite: 'mechanism-kit', mode: 'both', ...flags }, env, allRuntimes).plan

  test('KOVO_DATA_DIR becomes the model source of agentic cells only; argv stays secret- and source-free', () => {
    const p = agenticPlan({}, { KOVO_DATA_DIR: '/srv/kovo-data' })
    for (const t of p.targets) {
      assert.equal(t.modelSource, t.mode === 'agentic' ? '/srv/kovo-data' : undefined, `${t.targetId}/${t.mode}`)
      assert.equal(t.scanArgv.includes('--no-llm'), t.mode === 'no_llm')
      assert.ok(!t.scanArgv.some((a) => a.includes('/srv/kovo-data')), 'scan never opens the source data dir')
      assert.equal(argAfter(t.scanArgv, '--output-dir'), t.outputDir, 'each cell keeps its own isolated <output-dir>/data')
    }
  })

  test('--data-dir overrides KOVO_DATA_DIR; no source leaves agentic cells unseeded', () => {
    const p = agenticPlan({ 'data-dir': '/srv/flag-data' }, { KOVO_DATA_DIR: '/srv/env-data' })
    assert.ok(p.targets.filter((t) => t.mode === 'agentic').every((t) => t.modelSource === '/srv/flag-data'))
    assert.equal(agenticModelSource({ 'data-dir': 'rel/dir' }, {}), resolve('rel/dir'))
    assert.equal(agenticModelSource({}, { KOVO_DATA_DIR: '  ' }), undefined)
    assert.ok(agenticPlan({}, {}).targets.every((t) => t.modelSource === undefined))
  })

  test('agenticPreflight fails fast without a model source, a Store, or Docker; no-llm plans skip it', () => {
    const src = mkdtempSync(join(tmpdir(), 'kb-agentic-src-'))
    try {
      assert.equal(agenticPreflight(plan({ mode: 'no-llm' }).targets, noDocker), null)
      assert.ok(agenticPreflight(agenticPlan({}, {}).targets, allRuntimes)?.includes('--data-dir'))
      assert.ok(agenticPreflight(agenticPlan({ 'data-dir': src }, {}).targets, allRuntimes)?.includes('no kovo.sqlite'))
      writeFileSync(join(src, 'kovo.sqlite'), '')
      assert.ok(agenticPreflight(agenticPlan({ 'data-dir': src }, {}).targets, noDocker)?.includes('newgrp docker'))
      assert.equal(agenticPreflight(agenticPlan({ 'data-dir': src }, {}).targets, allRuntimes), null)
    } finally {
      rmSync(src, { recursive: true, force: true })
    }
  })

  test('run exits 3 (prerequisites missing) for agentic cells without a model source', async () => {
    const prev = process.env.KOVO_DATA_DIR
    delete process.env.KOVO_DATA_DIR
    try {
      const r = await cli(['run', '--suite', 'mechanism-kit', '--mode', 'agentic', '--case', 'mkit:dev:edgekit:clean', '--out-dir', join(tmpdir(), 'kb-agentic-none')])
      assert.equal(r.code, 3, r.stderr)
      assert.ok(r.stderr.includes('no model profile source'), r.stderr)
    } finally {
      if (prev !== undefined) process.env.KOVO_DATA_DIR = prev
    }
  })

  test('scanChildEnv hands keys over read-only and never forwards the source data dir', () => {
    const base = { KOVO_DATA_DIR: '/srv/kovo-data', PATH: '/bin' }
    const agentic = scanChildEnv(base, { credentialsDir: '/srv/kovo-data/credentials' })
    assert.equal(agentic.KOVO_DATA_DIR, undefined)
    assert.equal(agentic.KOVO_CREDENTIALS_DIR, '/srv/kovo-data/credentials')
    assert.equal(agentic.KOVO_ALLOW_LOCAL_LAB, '1')
    assert.deepEqual(scanChildEnv(base), { ...base, KOVO_ALLOW_LOCAL_LAB: '1' }, 'no-llm env is unchanged')
  })

  test('seedAgenticDataDir copies only enabled profile rows; the key never leaves the source credentials dir', () => {
    const root = mkdtempSync(join(tmpdir(), 'kb-agentic-seed-'))
    const src = join(root, 'src')
    const fakeKey = 'kb-test-not-a-real-key-7f3a'
    try {
      new Store(src).close()
      const db = new DatabaseSync(join(src, 'kovo.sqlite'))
      const ws = (db.prepare('select id from workspaces limit 1').get() as { id: string }).id
      const ins = db.prepare('insert into model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, enabled, updated_at) values (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      ins.run('p-on', ws, 'Enabled Profile', 'https://llm.example.test/v1', 'm-1', 'responses', 'cred-on', 1, Date.now())
      ins.run('p-off', ws, 'Disabled Profile', 'https://llm.example.test/v1', 'm-2', 'responses', 'cred-off', 0, Date.now())
      db.close()
      chmodSync(join(src, 'credentials'), 0o700)
      writeFileSync(join(src, 'credentials', 'cred-on'), fakeKey, { mode: 0o600 })

      const target = join(root, 'cell', 'data')
      const seeded = seedAgenticDataDir(src, target)
      assert.deepEqual(seeded, { credentialsDir: join(src, 'credentials'), profiles: 1 })
      assert.deepEqual(readdirSync(join(target, 'credentials')), [], 'cell credentials dir stays empty')
      const out = new DatabaseSync(join(target, 'kovo.sqlite'), { readOnly: true })
      try {
        assert.deepEqual(out.prepare('select name, credential_id from model_profiles').all().map((r) => ({ ...r })), [{ name: 'Enabled Profile', credential_id: 'cred-on' }])
      } finally {
        out.close()
      }
      for (const f of readdirSync(target)) {
        if (statSync(join(target, f)).isFile()) assert.ok(!readFileSync(join(target, f), 'latin1').includes(fakeKey), `${f} must not contain the key`)
      }
      assert.throws(() => seedAgenticDataDir(join(root, 'missing'), join(root, 'cell2', 'data')), (e: Error) => e.message.startsWith('agentic_seed_failed:') && e.message.includes('kovo.sqlite'))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('--profile-filter / KOVO_BENCH_PROFILE_FILTER pins agentic cells only; unset keeps every profile', () => {
    assert.equal(agenticProfileFilter({}, {}), undefined)
    assert.equal(agenticProfileFilter({}, { KOVO_BENCH_PROFILE_FILTER: '  ' }), undefined)
    assert.equal(agenticProfileFilter({}, { KOVO_BENCH_PROFILE_FILTER: ' OpenRouter ' }), 'OpenRouter')
    assert.equal(agenticProfileFilter({ 'profile-filter': 'deepseek' }, { KOVO_BENCH_PROFILE_FILTER: 'OpenRouter' }), 'deepseek')
    const pinned = agenticPlan({}, { KOVO_DATA_DIR: '/srv/kovo-data', KOVO_BENCH_PROFILE_FILTER: 'OpenRouter' })
    for (const t of pinned.targets) assert.equal(t.profileFilter, t.mode === 'agentic' ? 'OpenRouter' : undefined, `${t.targetId}/${t.mode}`)
    assert.ok(!pinned.targets.some((t) => t.scanArgv.includes('OpenRouter')), 'the filter never reaches kovo scan argv')
    assert.ok(agenticPlan({}, { KOVO_DATA_DIR: '/srv/kovo-data' }).targets.every((t) => t.profileFilter === undefined), 'default keeps all profiles')
  })

  test('applyAgenticProfileFilter keeps only matching seeded profiles and fails closed on no match', () => {
    const root = mkdtempSync(join(tmpdir(), 'kb-agentic-filter-'))
    try {
      const cell = join(root, 'cell', 'data')
      const seedCell = (): void => {
        rmSync(cell, { recursive: true, force: true })
        new Store(cell).close()
        const db = new DatabaseSync(join(cell, 'kovo.sqlite'))
        const ws = (db.prepare('select id from workspaces limit 1').get() as { id: string }).id
        const ins = db.prepare('insert into model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, enabled, updated_at) values (?, ?, ?, ?, ?, ?, ?, 1, ?)')
        ins.run('p-or', ws, 'OpenRouter Primary', 'https://llm-a.example.test/v1', 'vendor/model-a', 'responses', 'cred-a', Date.now())
        ins.run('p-slow', ws, 'Secondary Stalling', 'https://llm-b.example.test/v1', 'vendor/model-b', 'responses', 'cred-b', Date.now())
        db.close()
      }
      const names = (): string[] => {
        const db = new DatabaseSync(join(cell, 'kovo.sqlite'), { readOnly: true })
        try { return (db.prepare('select name from model_profiles order by name').all() as Array<{ name: string }>).map((r) => r.name) } finally { db.close() }
      }
      seedCell()
      assert.equal(applyAgenticProfileFilter(cell, 'openrouter'), 1, 'case-insensitive name match')
      assert.deepEqual(names(), ['OpenRouter Primary'])
      seedCell()
      assert.equal(applyAgenticProfileFilter(cell, 'MODEL-B'), 1, 'model id match')
      assert.deepEqual(names(), ['Secondary Stalling'])
      seedCell()
      assert.equal(applyAgenticProfileFilter(cell, 'vendor/'), 2)
      assert.throws(() => applyAgenticProfileFilter(cell, 'no-such-provider'), (e: Error) => e.message.startsWith('agentic_profile_filter_no_match:') && !e.message.includes('no-such-provider'))
      assert.deepEqual(names(), ['OpenRouter Primary', 'Secondary Stalling'], 'a failed filter leaves the cell untouched')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('readSummarySpentUsd surfaces kovo scan spend as run.costUsd; unmeasured cells stay undefined', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kb-agentic-cost-'))
    try {
      assert.equal(readSummarySpentUsd(dir), undefined, 'no summary.json')
      writeFileSync(join(dir, 'summary.json'), JSON.stringify({ status: 'complete', spentUsd: 0.4275 }))
      assert.equal(readSummarySpentUsd(dir), 0.4275)
      writeFileSync(join(dir, 'summary.json'), JSON.stringify({ status: 'complete', spentUsd: 0 }))
      assert.equal(readSummarySpentUsd(dir), 0)
      writeFileSync(join(dir, 'summary.json'), JSON.stringify({ status: 'complete' }))
      assert.equal(readSummarySpentUsd(dir), undefined, 'pre-spentUsd summaries stay unmeasured')
      writeFileSync(join(dir, 'summary.json'), JSON.stringify({ spentUsd: '1.5' }))
      assert.equal(readSummarySpentUsd(dir), undefined)
      writeFileSync(join(dir, 'summary.json'), JSON.stringify({ spentUsd: -1 }))
      assert.equal(readSummarySpentUsd(dir), undefined)
      writeFileSync(join(dir, 'summary.json'), '{not json')
      assert.equal(readSummarySpentUsd(dir), undefined)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('scanFailureDiagnostics surfaces summary + failure codes, never raw event messages', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kb-agentic-diag-'))
    try {
      writeFileSync(join(dir, 'scan.log'), '{"runId":"r"}\n')
      writeFileSync(join(dir, 'summary.json'), JSON.stringify({ status: 'failed', phase: 'threat_model', exitCode: 1, findingsTotal: 0, sarifPath: '/x y' }))
      mkdirSync(join(dir, 'data'))
      const db = new DatabaseSync(join(dir, 'data', 'kovo.sqlite'))
      db.exec('create table events (id text, kind text, message text, created_at integer)')
      db.prepare('insert into events values (?, ?, ?, ?)').run('1', 'threat_model.failed', 'Threat modeling failed: V9_MODEL_REQUIRED: needs a model; body=SECRET-BODY-123', 2)
      db.prepare('insert into events values (?, ?, ?, ?)').run('2', 'worker.progress', 'ok', 3)
      db.close()
      const diag = scanFailureDiagnostics(dir)
      assert.ok(diag.includes('summary status=failed phase=threat_model exitCode=1 findings=0'), diag.join(' | '))
      assert.ok(diag.includes('event threat_model.failed code=V9_MODEL_REQUIRED'), diag.join(' | '))
      assert.ok(!diag.join('\n').includes('SECRET-BODY-123'))
      assert.ok(!diag.some((l) => l.includes('worker.progress')))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('fast inner loop: --target pin, LLM cassettes, per-cell funnel line', () => {
  const agentic = (flags: Record<string, string>, env: NodeJS.ProcessEnv = {}): RunPlan =>
    buildRunPlan({ suite: 'mechanism-kit', mode: 'agentic', 'data-dir': '/srv/kovo-data', ...flags }, env, allRuntimes).plan

  test('--target edgekit keeps exactly the edgekit vulnerable + clean twin cells (and only their cases)', () => {
    const { plan: p, cases } = buildRunPlan({ suite: 'mechanism-kit', mode: 'both', target: 'EdgeKit' }, ENV, allRuntimes)
    assert.deepEqual([...new Set(p.targets.map((t) => t.targetId))].sort(), ['mkit:dev:edgekit:clean', 'mkit:dev:edgekit:vulnerable'])
    assert.equal(p.targets.length, 4, 'two twins x two modes')
    assert.ok(cases.length > 0 && cases.every((c) => c.targetId.includes('edgekit')), 'grading sees only the pinned targets')
    const env = buildRunPlan({ suite: 'mechanism-kit' }, { KOVO_BENCH_TARGETS: 'edgekit:clean' }, allRuntimes).plan
    assert.deepEqual(env.targets.map((t) => t.targetId), ['mkit:dev:edgekit:clean'])
  })

  test('--target is repeatable / comma-separated and the flag wins over KOVO_BENCH_TARGETS', () => {
    const flags = parseFlags(['--suite', 'mechanism-kit', '--target', 'edgekit', '--target', 'railforge:clean'])
    assert.equal(flags.target, 'edgekit,railforge:clean')
    assert.deepEqual(targetFilters(flags, { KOVO_BENCH_TARGETS: 'laradesk' }), ['edgekit', 'railforge:clean'])
    assert.deepEqual(targetFilters({}, { KOVO_BENCH_TARGETS: ' , ' }), undefined)
    const ids = buildRunPlan(flags, ENV, allRuntimes).plan.targets.map((t) => t.targetId).sort()
    assert.deepEqual(ids, ['mkit:dev:edgekit:clean', 'mkit:dev:edgekit:vulnerable', 'mkit:dev:railforge:clean'])
  })

  test('an unknown target (alone or beside a valid one) fails fast with usage exit 2', async () => {
    assert.throws(() => buildRunPlan({ suite: 'mechanism-kit', target: 'nopekit' }, ENV, allRuntimes), /--target nopekit matches no dev mechanism-kit target \(known: .*edgekit/)
    assert.throws(() => buildRunPlan({ suite: 'mechanism-kit', target: 'edgekit,raiforge' }, ENV, allRuntimes), /--target raiforge matches no/)
    const r = await cli(['run', '--suite', 'mechanism-kit', '--target', 'nopekit', '--dry-run'])
    assert.equal(r.code, 2)
    assert.ok(r.stderr.includes('--target nopekit matches no'), r.stderr)
  })

  test('--record-cassettes / --playback-cassettes pin one tape per agentic cell; env vars are the fallback', () => {
    const rec = agentic({ target: 'edgekit', 'record-cassettes': 'tapes' })
    for (const t of rec.targets) {
      assert.deepEqual(t.cassette, { mode: 'record', path: join(resolve('tapes'), `${t.targetId.replace(/:/g, '_')}.jsonl`) })
    }
    assert.ok(rec.targets.some((t) => t.cassette?.path.endsWith('/mkit_dev_edgekit_vulnerable.jsonl')))
    const both = buildRunPlan({ suite: 'mechanism-kit', mode: 'both', target: 'edgekit' }, { KOVO_BENCH_CASSETTE_PLAYBACK_DIR: '/srv/tapes' }, allRuntimes).plan
    for (const t of both.targets) assert.equal(t.cassette?.mode, t.mode === 'agentic' ? 'playback' : undefined, `${t.targetId}/${t.mode}`)
    assert.ok(!both.targets.some((t) => t.scanArgv.some((a) => a.includes('tapes'))), 'cassettes travel by env, never argv')
    assert.deepEqual(cassetteSelection({ 'record-cassettes': '/a' }, { KOVO_BENCH_CASSETTE_RECORD_DIR: '/b' }), { mode: 'record', dir: '/a' })
    assert.equal(cassetteSelection({}, {}), undefined)
  })

  test('record + playback together, or cassettes without agentic cells, are usage errors', () => {
    assert.throws(() => agentic({ 'record-cassettes': '/a', 'playback-cassettes': '/b' }), /mutually exclusive/)
    assert.throws(() => agentic({ 'record-cassettes': '/a' }, { KOVO_BENCH_CASSETTE_PLAYBACK_DIR: '/b' }), /mutually exclusive/)
    assert.throws(() => buildRunPlan({ suite: 'mechanism-kit', 'playback-cassettes': '/b' }, ENV, allRuntimes), /agentic cells only/)
  })

  test('scanChildEnv forwards only the cell cassette and strips operator-shell cassette vars', () => {
    const base = { PATH: '/bin', KOVO_LLM_CASSETTE_PLAYBACK: '/stale.jsonl', KOVO_LLM_CASSETTE_RECORD: '/stale2.jsonl' }
    const plain = scanChildEnv(base)
    assert.equal(plain.KOVO_LLM_CASSETTE_PLAYBACK, undefined)
    assert.equal(plain.KOVO_LLM_CASSETTE_RECORD, undefined)
    const rec = scanChildEnv(base, { credentialsDir: '/c' }, { mode: 'record', path: '/t/a.jsonl' })
    assert.equal(rec.KOVO_LLM_CASSETTE_RECORD, '/t/a.jsonl')
    assert.equal(rec.KOVO_LLM_CASSETTE_PLAYBACK, undefined)
    const play = scanChildEnv(base, { credentialsDir: '/c' }, { mode: 'playback', path: '/t/b.jsonl' })
    assert.equal(play.KOVO_LLM_CASSETTE_PLAYBACK, '/t/b.jsonl')
    assert.equal(play.KOVO_LLM_CASSETTE_RECORD, undefined)
  })

  test('a missing playback cassette fails the preflight (exit 3) before any boot; record replaces a stale tape', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kb-cassette-'))
    try {
      const src = join(root, 'src')
      mkdirSync(src)
      writeFileSync(join(src, 'kovo.sqlite'), '')
      const tapes = join(root, 'tapes')
      const p = agentic({ target: 'edgekit', 'data-dir': src, 'playback-cassettes': tapes })
      const miss = agenticPreflight(p.targets, allRuntimes)
      assert.ok(miss?.includes('2 agentic cell(s) have no playback cassette') && miss.includes('mkit_dev_edgekit_clean.jsonl'), miss ?? '')
      mkdirSync(tapes)
      for (const t of p.targets) writeFileSync(t.cassette!.path, '')
      assert.equal(agenticPreflight(p.targets, allRuntimes), null)
      rmSync(p.targets[0].cassette!.path)
      assert.throws(() => prepareCellCassette(p.targets[0]), /playback_cassette_missing/)

      const r = await cli(['run', '--suite', 'mechanism-kit', '--mode', 'agentic', '--target', 'edgekit', '--data-dir', src, '--playback-cassettes', join(root, 'none'), '--out-dir', join(root, 'out')])
      assert.equal(r.code, 3, r.stderr)
      assert.ok(r.stderr.includes('no playback cassette'), r.stderr)

      const recTarget = { targetId: 'mkit:dev:edgekit:clean', cassette: { mode: 'record' as const, path: join(root, 'rec', 'sub', 'x.jsonl') } }
      prepareCellCassette(recTarget)
      assert.ok(statSync(join(root, 'rec', 'sub')).isDirectory())
      writeFileSync(recTarget.cassette.path, '{"stale":true}\n')
      prepareCellCassette(recTarget)
      assert.throws(() => statSync(recTarget.cassette.path), /ENOENT/, 'stale tape removed before re-recording')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('verifyRejectCode keeps enum codes only; free text, URLs, and hex digests collapse to unclassified', () => {
    assert.equal(verifyRejectCode({ failedStage: 'kernel_verdict_rejected' }), 'kernel_verdict_rejected')
    assert.equal(verifyRejectCode({ failedStage: 'preflight_scope', errorCode: 'origin_not_in_scope' }), 'preflight_scope:origin_not_in_scope')
    assert.equal(verifyRejectCode({ rejectedBy: 'trace_compiler' }), 'trace_compiler')
    assert.equal(verifyRejectCode({ reason: 'oracle_failed: body mismatch' }), 'oracle_failed')
    assert.equal(verifyRejectCode({ reason: 'http://127.0.0.1:1234/x?token=abc' }), 'unclassified')
    assert.equal(verifyRejectCode({ failedStage: 'deadbeefdeadbeefdeadbeef_x' }), 'unclassified')
    // Composite rejections keep the exact CompositeFailureStage; an unresolvable one stays the bare composite code.
    assert.equal(verifyRejectCode({ failedStage: 'composite_stage_rejected', rejectedBy: 'composite_receipt',
      reason: "CompositeProofReceipt rejected at stage 'edge_binding': free text" }), 'composite_stage_rejected:edge_binding')
    assert.equal(verifyRejectCode({ failedStage: 'composite_stage_rejected', compositeFailedStage: 'schema' }), 'composite_stage_rejected:schema')
    assert.equal(verifyRejectCode({ failedStage: 'composite_stage_rejected', reason: "rejected at stage 'not_a_stage'" }), 'composite_stage_rejected')
  })

  test('cellFunnelSummary + formatCellFunnelLine: counts and top-3 reject codes, zero raw bodies or secrets', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kb-funnel-'))
    const secret = 'sk-or-v1-NOTAREALKEY0123456789'
    try {
      const run = { findings: [{ confirmed: true }, { confirmed: false }] as BenchRun['findings'], costUsd: 0.01234 }
      assert.equal(formatCellFunnelLine('mkit:dev:edgekit:vulnerable', 'agentic', cellFunnelSummary(dir, run)),
        '[kovo-bench] funnel mkit:dev:edgekit:vulnerable agentic: confirmed=1 costUsd=0.0123 store=absent')

      mkdirSync(join(dir, 'data'))
      const db = new DatabaseSync(join(dir, 'data', 'kovo.sqlite'))
      db.exec('create table events (id integer primary key autoincrement, run_id text, kind text, message text, detail text)')
      db.exec('create table facts (id text, run_id text, data text)')
      const ev = db.prepare('insert into events (run_id, kind, message, detail) values (?, ?, ?, ?)')
      const verify = (runId: string, d: Record<string, unknown>): void => void ev.run(runId, 'v9.option7.verify_result', `body=${secret}`, JSON.stringify(d))
      verify('old-run', { failedStage: 'stale_stage_code' })
      for (let i = 0; i < 3; i++) verify('r1', { failedStage: 'kernel_verdict_rejected', reason: `leaked ${secret}` })
      for (let i = 0; i < 2; i++) verify('r1', { failedStage: 'trace_compile_failed' })
      verify('r1', { rejectedBy: 'host_preflight' })
      verify('r1', { reason: `Authorization: Bearer ${secret}` })
      verify('r1', { verified: true })
      ev.run('r1', 'v9.option7.submit_verify_script', 'x', JSON.stringify({ confirmed: true }))
      ev.run('r1', 'v10.matrix_sweep.completed', 'note', JSON.stringify({ sweepId: 'sw1', slotsPlanned: 14, slotsExecuted: 12, anomaliesFound: 3, confirmedPersisted: 0 }))
      ev.run('r1', 'v10.matrix_sweep.confirmed', `Matrix sweep confirmed on GET /secret-path ${secret}`, '{}')
      const fact = db.prepare('insert into facts (id, run_id, data) values (?, ?, ?)')
      fact.run('f1', 'r1', JSON.stringify({ event: 'v10.matrix_sweep.completed', sweepId: 'sw1', slotsPlanned: 99 }))
      fact.run('f2', 'r1', JSON.stringify({ event: 'v10.matrix_sweep.completed', sweepId: 'sw2', slotsPlanned: 6, slotsExecuted: 6, anomaliesFound: 1, confirmedCount: 0 }))
      ev.run('r1', 'run.completed', 'done', '{}')
      db.close()

      const s = cellFunnelSummary(dir, run)
      assert.deepEqual(s.verify, { confirmed: 2, rejected: 7 })
      assert.deepEqual(s.matrixSweep, { sweeps: 2, slotsPlanned: 20, slotsExecuted: 18, anomalies: 4, confirmed: 1 })
      assert.deepEqual(s.topRejects, [['kernel_verdict_rejected', 3], ['trace_compile_failed', 2], ['host_preflight', 1]])
      const line = formatCellFunnelLine('mkit:dev:edgekit:vulnerable', 'agentic', s)
      assert.equal(line, '[kovo-bench] funnel mkit:dev:edgekit:vulnerable agentic: confirmed=1 costUsd=0.0123 verify=2ok/7rej '
        + 'matrix_sweep=slots:18/20,anomalies:4,confirmed:1 rejects=kernel_verdict_rejected:3,trace_compile_failed:2,host_preflight:1')
      for (const leak of [secret, 'Bearer', 'secret-path', 'stale_stage_code', '127.0.0.1']) assert.ok(!line.includes(leak), `line leaked ${leak}`)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('mechanism-kit backtest plan', () => {
  test('--baseline 013448f3 --candidate HEAD --suite mechanism-kit plans every twin cell', async () => {
    const r = await cli(['backtest', '--baseline', '013448f3', '--candidate', 'HEAD', '--suite', 'mechanism-kit', '--dry-run', '--json'])
    assert.equal(r.code, 0, r.stderr)
    const p = JSON.parse(r.stdout) as ReturnType<typeof buildBacktestPlan>
    assert.equal(p.schema, 'kovo-bench-backtest-plan/v1')
    assert.deepEqual(p.legs.map((l) => [l.role, l.ref, l.productCli]), [['baseline', '013448f3', FRONT_DOOR_CLI], ['candidate', 'HEAD', FRONT_DOOR_CLI]])
    const [s] = p.suites
    assert.equal(s.suite, 'mechanism-kit')
    assert.equal(s.runnable, true)
    assert.equal(s.blocked, undefined)
    assert.deepEqual(s.targets.map((t) => t.targetId), KIT_APPS.flatMap((a) => [`mkit:dev:${a}:vulnerable`, `mkit:dev:${a}:clean`]))
    assert.ok(s.targets.every((t) => t.mode === 'no_llm' && t.caseCount > 0 && !t.blocked))
    // Shallow clones may lack the baseline commit; that is the only acceptable plan-level blocker here.
    assert.ok(p.blocked.every((b) => b === 'baseline_ref_unresolved:013448f3'), JSON.stringify(p.blocked))
    assert.deepEqual(p.acceptance, { recall: 'candidate>=baseline', candidateFp: 0, candidateCleanTwinFp: 0, candidateUnmeasuredCleanTwinRuns: 0 })
  })

  test('--mode both plans the agentic increment over the --no-llm floor', () => {
    const p = buildBacktestPlan({ baseline: 'HEAD', candidate: 'HEAD', suite: 'mechanism-kit', mode: 'both' })
    assert.deepEqual(p.modes, ['no_llm', 'agentic'])
    assert.equal(p.suites[0].targets.length, KIT_APPS.length * 2 * 2)
  })
})

describe('tier2-nightly gate spec', () => {
  const spec = loadSpec('tier2-nightly')

  test('is schema-valid and carries the mechanism-kit G1/G4 thresholds', () => {
    assert.deepEqual(validateGateSpec(spec), [])
    assert.ok(spec.suites.includes('mechanism-kit'))
    assert.ok(spec.suites.includes('multihop-v2'))
    assert.equal(spec.tier, SUITE_TIER['mechanism-kit'])
    assert.equal(spec.gates.G1?.enabled, true)
    assert.equal(spec.gates.G1?.baselineRef, '013448f3')
    const g4 = spec.gates.G4
    assert.equal(g4.fpCount, 0)
    assert.equal(g4.cleanTwinFpCount, 0)
    assert.equal(g4.unmeasuredCleanTwinRuns, 0)
    assert.ok(g4.minNonTsShare >= 0.4)
    assert.equal(g4.requireDualMode, true)
    assert.deepEqual(g4.requireSplits, ['dev', 'frozen_heldout'])
  })

  test('a clean dual-mode dev + held-out mechanism-kit report clears G4; a clean-twin FP fails it', () => {
    const cases = loadSuiteCases('mechanism-kit')
    const base = gradeBench(cases, emptyRuns(cases))
    assert.ok(base.minSplitNonTsShare >= 0.4, `nonTsShare ${base.minSplitNonTsShare}`)
    const report: BenchReport = {
      ...base,
      backtest: { baselineRef: '013448f3', recall: 0 },
      ablation: { durationSec: 1, costUsd: 0, canaries: spec.gates.G2!.canaries.map((id) => ({ id, tripped: true, recallDropPp: 20 })) },
    }
    const g4 = evaluateGate(spec, report).rules.find((r) => r.rule === 'G4')!
    assert.equal(g4.status, 'pass', JSON.stringify(g4.reasons))

    const twin = cases.find((c) => c.isCleanTwin && c.split === 'dev')!
    const runs = emptyRuns(cases).map((r) => (r.targetId === twin.targetId && r.mode === 'no_llm'
      ? { ...r, findings: [{ method: 'GET', normalizedPath: '/', confirmed: true }] }
      : r))
    const fpReport: BenchReport = { ...gradeBench(cases, runs), backtest: report.backtest, ablation: report.ablation }
    const out = evaluateGate(spec, fpReport)
    assert.equal(out.verdict, 'FAIL')
    assert.ok(out.rules.find((r) => r.rule === 'G4')!.reasons.some((x) => x.startsWith('clean_twin_fp_nonzero:')))
  })
})

describe('front-door law', () => {
  test('kovo-bench.ts imports nothing from src/server and its closure is violation-free', () => {
    const src = readFileSync(join(REPO_ROOT, 'scripts/kovo-bench.ts'), 'utf8')
    const specifiers = [...src.matchAll(/^\s*(?:import|export)\b[^'"]*?\bfrom\s+['"]([^'"]+)['"]/gm)].map((m) => m[1])
    assert.ok(specifiers.length > 0)
    assert.deepEqual(specifiers.filter((s) => /(^|\/)src\/server\//.test(s)), [])
    const fd = checkFrontDoorLaw()
    assert.deepEqual(fd.violations, [])
    assert.ok(fd.closure.includes('scripts/kovo-bench.ts'))
    assert.ok(fd.closure.every((f) => !f.startsWith('src/server/')))
  })
})
