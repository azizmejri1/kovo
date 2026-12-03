/**
 * Benchmarks v2 G1 CLI wiring: the `mechanism-kit` suite through the `kovo-bench` front door — `parseSuite` /
 * `BENCH_SUITES`, `buildRunPlan` (dev + salted held-out, vulnerable + clean twin cells, live boot vs. white-box-only
 * `kovo scan`), the implicit `run` verb, the `backtest --suite mechanism-kit` plan, the `tier2-nightly` gate spec,
 * and the front-door law (zero `src/server/*` imports). Hermetic: plans only — no scan, no boot, no LLM, no Docker;
 * the runtime probe is injected so plans never depend on host interpreters.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { checkFrontDoorLaw } from '../scripts/check-bench-contamination.ts'
import { FRONT_DOOR_CLI, GATES_DIR, buildBacktestPlan, buildRunPlan, main, parseSuite, type RunPlan, type TargetPlan } from '../scripts/kovo-bench.ts'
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
