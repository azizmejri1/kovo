/**
 * Benchmarks v2 G1 backtest gate — `kovo-bench backtest` plan, G1 acceptance scoring, ephemeral worktree
 * lifecycle (cleanup on return / throw), and the front-door + sprawl guards. Hermetic: zero network, zero LLM,
 * zero Docker, zero scans; worktree lifecycle runs against a throwaway git repo, never this checkout.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { checkBenchSprawl } from '../scripts/check-bench-sprawl.ts'
import { checkFrontDoorLaw, runBenchContaminationChecks } from '../scripts/check-bench-contamination.ts'
import { main } from '../scripts/kovo-bench.ts'
import {
  DEFAULT_BACKTEST_BASELINE_REF,
  buildBacktestResult,
  buildScorecard,
  compareBacktestScorecards,
  formatBacktestMarkdown,
  parseBacktestSuites,
  suiteScoreFromReport,
  withBacktestWorktrees,
  type BacktestPlan,
  type BacktestScorecard,
  type BacktestSuiteScore,
} from '../scripts/lib/bench-backtest.ts'
import { REPO_ROOT, discoverMultihopV2Cases, gradeBench, type BenchRun } from '../scripts/lib/kovo-bench-grader.ts'

const scratch = mkdtempSync(join(tmpdir(), 'bench-g1-backtest-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const git = (cwd: string, ...args: string[]): string => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()

/** Runs the CLI in-process, capturing stdout/stderr lines. */
async function cli(argv: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  const out: string[] = []
  const err: string[] = []
  const log = console.log
  const error = console.error
  console.log = (...a: unknown[]) => void out.push(a.join(' '))
  console.error = (...a: unknown[]) => void err.push(a.join(' '))
  try {
    const code = await main(argv)
    return { code, stdout: out.join('\n'), stderr: err.join('\n') }
  } finally {
    console.log = log
    console.error = error
  }
}

async function dryRunPlan(extra: string[]): Promise<BacktestPlan> {
  const r = await cli(['backtest', '--dry-run', '--json', ...extra])
  assert.equal(r.code, 0, r.stderr)
  return JSON.parse(r.stdout) as BacktestPlan
}

function suiteScore(over: Partial<BacktestSuiteScore> = {}): BacktestSuiteScore {
  return { suite: 'mechanism-kit', positives: 10, hits: 5, recall: 0.5, fpCount: 0, cleanTwinFpCount: 0, unmeasuredCleanTwinRuns: 0, failedRunCount: 0, missingRunCount: 0, ...over }
}

function card(role: 'baseline' | 'candidate', over: Partial<BacktestSuiteScore> = {}, error?: string): BacktestScorecard {
  const s = suiteScore(over)
  return buildScorecard({ role, ref: role === 'baseline' ? DEFAULT_BACKTEST_BASELINE_REF : 'HEAD', sha: role === 'baseline' ? 'a'.repeat(40) : 'b'.repeat(40) }, error ? [] : [s], 12.34, error)
}

// ---------------------------------------------------------------------------------------------------------------

describe('kovo-bench backtest --dry-run plan', () => {
  test('emits the exact structured execution plan', async () => {
    const outDir = join(scratch, 'plan-out')
    const head = git(REPO_ROOT, 'rev-parse', 'HEAD')
    const plan = await dryRunPlan(['--baseline', 'HEAD', '--candidate', 'HEAD', '--suite', 'mechanism-kit', '--out-dir', outDir])
    assert.deepEqual(plan, {
      schema: 'kovo-bench-backtest-plan/v1',
      suites: [{
        suite: 'mechanism-kit', tier: 2, runnable: true,
        targets: ['edgekit', 'railforge', 'laradesk'].flatMap((app) => [
          { targetId: `mkit:dev:${app}:vulnerable`, mode: 'no_llm', caseCount: 4, cleanTarget: false },
          { targetId: `mkit:dev:${app}:clean`, mode: 'no_llm', caseCount: 4, cleanTarget: true },
        ]),
      }],
      modes: ['no_llm'],
      split: 'dev',
      harness: 'candidate-tree',
      worktreeRoot: '<ephemeral:mkdtemp>',
      sharedDepDirs: ['node_modules', 'worker/node_modules'],
      legs: [
        { role: 'baseline', ref: 'HEAD', sha: head, worktreeDir: '<ephemeral:mkdtemp>/baseline', productCli: 'scripts/cli.ts', outDir: join(outDir, 'baseline') },
        { role: 'candidate', ref: 'HEAD', sha: head, worktreeDir: '<ephemeral:mkdtemp>/candidate', productCli: 'scripts/cli.ts', outDir: join(outDir, 'candidate') },
      ],
      cleanup: 'unconditional',
      acceptance: { recall: 'candidate>=baseline', candidateFp: 0, candidateCleanTwinFp: 0, candidateUnmeasuredCleanTwinRuns: 0 },
      blocked: [],
    })
  })

  test('defaults: baseline 013448f3, candidate HEAD, suite mechanism-kit, no-llm floor', async () => {
    const plan = await dryRunPlan([])
    assert.deepEqual(plan.legs.map((l) => l.ref), [DEFAULT_BACKTEST_BASELINE_REF, 'HEAD'])
    assert.equal(DEFAULT_BACKTEST_BASELINE_REF, '013448f3')
    assert.deepEqual(plan.suites.map((s) => s.suite), ['mechanism-kit'])
    assert.deepEqual(plan.modes, ['no_llm'])
    const baseline = plan.legs[0]
    if (baseline.sha) assert.ok(baseline.sha.startsWith('013448f3'))
    else assert.ok(plan.blocked.includes('baseline_ref_unresolved:013448f3'), 'shallow clones must surface the unresolved baseline')
  })

  test('runnable suites plan every target through the unified run planner', async () => {
    const plan = await dryRunPlan(['--baseline', 'HEAD', '--suite', 'multihop-v2,advisory-replay', '--mode', 'both'])
    const [mh, adv] = plan.suites
    assert.equal(mh.suite, 'multihop-v2')
    assert.equal(mh.runnable, true)
    assert.equal(mh.tier, 2)
    assert.ok(mh.targets.length > 0)
    assert.ok(mh.targets.some((t) => t.mode === 'agentic') && mh.targets.some((t) => t.mode === 'no_llm'))
    assert.ok(mh.targets.every((t) => !t.blocked))
    assert.equal(adv.suite, 'advisory-replay')
    assert.equal(adv.tier, 3)
    // Tier 3 targets carry their pin/checkout blockers up to the plan level (a real run then refuses, exit 3).
    assert.ok(adv.targets.every((t) => typeof t.blocked === 'string'))
    assert.ok(plan.blocked.length > 0 && plan.blocked.every((b) => b.startsWith('advisory-replay:')))
  })

  test('blocked plans refuse to execute (exit 3) and never create a worktree', async () => {
    const before = git(REPO_ROOT, 'worktree', 'list', '--porcelain')
    const r = await cli(['backtest', '--baseline', 'no-such-ref-g1-backtest', '--candidate', 'HEAD', '--suite', 'multihop-v2', '--out-dir', join(scratch, 'blocked')])
    assert.equal(r.code, 3)
    assert.match(r.stderr, /baseline_ref_unresolved:no-such-ref-g1-backtest/)
    assert.equal(git(REPO_ROOT, 'worktree', 'list', '--porcelain'), before)
    assert.equal(existsSync(join(scratch, 'blocked')), false)
  })

  test('unknown suites are usage errors', async () => {
    assert.equal((await cli(['backtest', '--dry-run', '--suite', 'xben-25'])).code, 2)
    assert.throws(() => parseBacktestSuites('mechanism-kit,nope'), /not a backtest suite/)
    assert.deepEqual(parseBacktestSuites('advisory-replay, advisory-replay ,mechanism-kit'), ['advisory-replay', 'mechanism-kit'])
  })
})

describe('compareBacktestScorecards (G1 acceptance)', () => {
  test('passes on recall non-regression with zero candidate FP', () => {
    const d = compareBacktestScorecards(card('baseline', { hits: 2, recall: 0.2 }), card('candidate', { hits: 6, recall: 0.6 }))
    assert.deepEqual(d, { recallDelta: 0.4, fpDelta: 0, elapsedDeltaSec: 0, passedG1: true, reasons: [] })
    assert.equal(compareBacktestScorecards(card('baseline'), card('candidate')).passedG1, true, 'equal recall is non-regression')
  })

  test('rejects any recall regression', () => {
    const d = compareBacktestScorecards(card('baseline', { hits: 6, recall: 0.6 }), card('candidate', { hits: 5, recall: 0.5 }))
    assert.equal(d.passedG1, false)
    assert.equal(d.recallDelta, -0.1)
    assert.deepEqual(d.reasons, ['recall_regression:0.5<0.6'])
  })

  test('rejects any candidate FP (positive-target, clean-twin, or unmeasured twin)', () => {
    const base = card('baseline')
    assert.deepEqual(compareBacktestScorecards(base, card('candidate', { fpCount: 1 })).reasons, ['candidate_fp:1'])
    assert.deepEqual(compareBacktestScorecards(base, card('candidate', { cleanTwinFpCount: 2 })).reasons, ['candidate_clean_twin_fp:2'])
    assert.deepEqual(compareBacktestScorecards(base, card('candidate', { unmeasuredCleanTwinRuns: 1 })).reasons, ['candidate_unmeasured_clean_twin_runs:1'])
    const d = compareBacktestScorecards(base, card('candidate', { hits: 10, recall: 1, fpCount: 1 }))
    assert.equal(d.passedG1, false, 'higher recall never buys an FP')
    assert.equal(d.fpDelta, 1)
  })

  test('baseline FPs are reported, never blocking', () => {
    const d = compareBacktestScorecards(card('baseline', { fpCount: 3 }), card('candidate'))
    assert.equal(d.passedG1, true)
    assert.equal(d.fpDelta, -3)
  })

  test('fails closed on unmeasured legs', () => {
    const errored = compareBacktestScorecards(card('baseline', {}, 'product_cli_missing'), card('candidate'))
    assert.equal(errored.passedG1, false)
    assert.ok(errored.reasons.includes('baseline_leg_error:product_cli_missing'))
    assert.ok(errored.reasons.includes('recall_unmeasured'))
    assert.deepEqual(compareBacktestScorecards(card('baseline'), card('candidate', { failedRunCount: 1 })).reasons, ['candidate_failed_runs:1'])
    assert.deepEqual(compareBacktestScorecards(card('baseline', { missingRunCount: 2 }), card('candidate')).reasons, ['baseline_missing_runs:2'])
    assert.deepEqual(compareBacktestScorecards(card('baseline', { positives: 0, hits: 0, recall: null }), card('candidate')).reasons, ['recall_unmeasured'])
  })
})

describe('backtest scorecard + result', () => {
  test('suite scores come from the unified grader report', () => {
    const cases = discoverMultihopV2Cases('dev')
    const targets = [...new Set(cases.map((c) => c.targetId))]
    const positive = cases.find((c) => !c.isCleanTwin && c.expected.chainId)!
    const clean = cases.find((c) => c.isCleanTwin)!
    const runs: BenchRun[] = targets.map((targetId) => ({
      targetId,
      mode: 'no_llm',
      status: 'completed',
      findings: targetId === positive.targetId ? [{ confirmed: true, chainId: positive.expected.chainId }] : targetId === clean.targetId ? [{ confirmed: true }] : [],
    }))
    const report = gradeBench(cases, runs, { modes: ['no_llm'] })
    const s = suiteScoreFromReport('multihop-v2', report)
    assert.equal(s.hits, 1)
    assert.equal(s.positives, report.overall.positives)
    assert.equal(s.recall, report.overall.recall)
    assert.equal(s.cleanTwinFpCount, 1)
    const c = buildScorecard({ role: 'candidate', ref: 'HEAD', sha: null }, [s], 1)
    assert.equal(c.fp, 1)
    assert.equal(compareBacktestScorecards(card('baseline', { hits: 0, recall: 0 }), c).reasons.includes('candidate_clean_twin_fp:1'), true)
  })

  test('result carries per-suite deltas, gate evidence, and a markdown scorecard', () => {
    const r = buildBacktestResult(card('baseline', { hits: 1, recall: 0.1 }), card('candidate', { hits: 4, recall: 0.4 }))
    assert.equal(r.schema, 'kovo-bench-backtest/v1')
    assert.deepEqual(r.suites, [{ suite: 'mechanism-kit', baselineRecall: 0.1, candidateRecall: 0.4, recallDelta: 0.3, baselineFp: 0, candidateFp: 0, fpDelta: 0 }])
    assert.deepEqual(r.evidence, { backtest: { baselineRef: '013448f3', recall: 0.1 } })
    const md = formatBacktestMarkdown(r)
    assert.match(md, /G1 backtest: PASS/)
    assert.match(md, /recallDelta=\+30\.0pp/)
    assert.doesNotMatch(md, /undefined|null|NaN/)
    const failed = buildBacktestResult(card('baseline', {}, 'product_cli_missing'), card('candidate'))
    assert.equal(failed.evidence.backtest, null, 'no G1 evidence from an unmeasured baseline')
    assert.match(formatBacktestMarkdown(failed), /G1 backtest: FAIL[\s\S]*reasons: baseline_leg_error/)
  })
})

describe('ephemeral worktree lifecycle', () => {
  function fixtureRepo(): { repo: string; first: string; second: string } {
    const repo = join(scratch, `repo-${Math.random().toString(36).slice(2)}`)
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    mkdirSync(join(repo, 'node_modules', 'dep'), { recursive: true })
    writeFileSync(join(repo, '.gitignore'), 'node_modules\n')
    writeFileSync(join(repo, 'scripts', 'cli.ts'), 'export const v = 1\n')
    const env = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null']
    git(repo, 'init', '-q')
    git(repo, 'add', '.')
    git(repo, ...env, 'commit', '-q', '-m', 'one')
    const first = git(repo, 'rev-parse', 'HEAD')
    writeFileSync(join(repo, 'scripts', 'cli.ts'), 'export const v = 2\n')
    git(repo, ...env, 'commit', '-q', '-am', 'two')
    return { repo, first, second: git(repo, 'rev-parse', 'HEAD') }
  }

  test('checks out each ref detached with shared deps, then removes everything', async () => {
    const { repo, first, second } = fixtureRepo()
    const root = join(scratch, 'wt-ok')
    const legs = [
      { role: 'baseline' as const, sha: first, worktreeDir: join(root, 'baseline') },
      { role: 'candidate' as const, sha: second, worktreeDir: join(root, 'candidate') },
    ]
    const seen = await withBacktestWorktrees(repo, root, legs, async () =>
      legs.map((l) => ({
        cli: readFileSync(join(l.worktreeDir, 'scripts', 'cli.ts'), 'utf8').trim(),
        head: git(l.worktreeDir, 'rev-parse', 'HEAD'),
        depsLinked: lstatSync(join(l.worktreeDir, 'node_modules')).isSymbolicLink(),
      })),
    )
    assert.deepEqual(seen, [
      { cli: 'export const v = 1', head: first, depsLinked: true },
      { cli: 'export const v = 2', head: second, depsLinked: true },
    ])
    assert.equal(existsSync(root), false)
    assert.equal(git(repo, 'worktree', 'list', '--porcelain').split('\n').filter((l) => l.startsWith('worktree ')).length, 1)
    assert.ok(existsSync(join(repo, 'node_modules', 'dep')), 'shared deps survive cleanup')
  })

  test('cleans up unconditionally when the body throws', async () => {
    const { repo, first, second } = fixtureRepo()
    const root = join(scratch, 'wt-throw')
    const legs = [
      { role: 'baseline' as const, sha: first, worktreeDir: join(root, 'baseline') },
      { role: 'candidate' as const, sha: second, worktreeDir: join(root, 'candidate') },
    ]
    const sigintListeners = process.listenerCount('SIGINT')
    await assert.rejects(
      withBacktestWorktrees(repo, root, legs, async () => {
        assert.ok(existsSync(join(root, 'candidate', 'scripts', 'cli.ts')))
        throw new Error('leg exploded')
      }),
      /leg exploded/,
    )
    assert.equal(existsSync(root), false)
    assert.equal(git(repo, 'worktree', 'list', '--porcelain').split('\n').filter((l) => l.startsWith('worktree ')).length, 1)
    assert.equal(process.listenerCount('SIGINT'), sigintListeners, 'signal handlers are removed after cleanup')
  })

  test('an unresolved leg aborts before any checkout and leaves nothing behind', async () => {
    const { repo, first } = fixtureRepo()
    const root = join(scratch, 'wt-unresolved')
    const legs = [
      { role: 'baseline' as const, sha: first, worktreeDir: join(root, 'baseline') },
      { role: 'candidate' as const, sha: null, worktreeDir: join(root, 'candidate') },
    ]
    await assert.rejects(withBacktestWorktrees(repo, root, legs, async () => 'unreachable'), /candidate ref is unresolved/)
    assert.equal(existsSync(root), false)
  })
})

describe('front-door + sprawl guards', () => {
  test('bench-contamination passes and the backtest helper is inside the front-door closure', () => {
    const r = runBenchContaminationChecks()
    assert.deepEqual(r.frontDoor.violations, [])
    assert.equal(r.ok, true)
    assert.ok(checkFrontDoorLaw(REPO_ROOT).closure.includes('scripts/lib/bench-backtest.ts'))
  })

  test('bench-sprawl passes (no new scripts/benchmark-* runner)', () => {
    const r = checkBenchSprawl()
    assert.deepEqual(r.violations, [])
    assert.equal(r.ok, true)
  })
})
