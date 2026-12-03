/**
 * G1 backtest helpers for `kovo-bench backtest` (Benchmarks v2 G1 adoption gate).
 *
 * Semantics: the HARNESS (cases, app launchers, unified grader) always comes from the tree running `kovo-bench`
 * (the candidate checkout), while the PRODUCT under test (`scripts/cli.ts` → `kovo scan`) comes from an ephemeral
 * detached `git worktree` per ref. That is what makes a backtest meaningful: the old baseline (`013448f3`) has no
 * mechanism kit and no `kovo-bench`, but it does have the `kovo scan` front door.
 *
 * Pure planning + scoring + a small git-worktree lifecycle. Zero `src/server/*` imports (front-door law, enforced
 * by `scripts/check-bench-contamination.ts` over `kovo-bench.ts`'s import closure).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, lstatSync, mkdirSync, readdirSync, realpathSync, rmSync, symlinkSync, unlinkSync } from 'node:fs'
import { join, resolve } from 'node:path'

import { BENCH_SUITES, SUITE_TIER, type BenchMode, type BenchReport, type BenchSplit, type BenchSuite, type BenchTier } from './kovo-bench-grader.ts'

// ---------------------------------------------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------------------------------------------

/** Suites a backtest may target. `mechanism-kit` is the G1 axis set; it runs once the grader adapter lands. */
export type BacktestSuite = BenchSuite | 'mechanism-kit'
export const BACKTEST_SUITES: readonly BacktestSuite[] = ['mechanism-kit', 'advisory-replay', 'multihop-v2']
/** The pre-v2 product baseline G1 is anchored on (`benchmarks/gates/tier2-nightly.json` `gates.G1.baselineRef`). */
export const DEFAULT_BACKTEST_BASELINE_REF = '013448f3'
export const DEFAULT_BACKTEST_CANDIDATE_REF = 'HEAD'
export const DEFAULT_BACKTEST_SUITE: BacktestSuite = 'mechanism-kit'
/** Placeholder for the `mkdtemp` worktree root (only materialized at execution time). */
export const EPHEMERAL_WORKTREE_ROOT = '<ephemeral:mkdtemp>'
/** Dependency dirs symlinked (never copied) from the harness tree into each worktree so `kovo scan` can start. */
export const SHARED_DEP_DIRS: readonly string[] = ['node_modules', 'worker/node_modules']

export type BacktestRole = 'baseline' | 'candidate'

export const isBacktestSuite = (s: string): s is BacktestSuite => (BACKTEST_SUITES as readonly string[]).includes(s)
/** True when `kovo-bench run` + the unified grader can execute the suite today. */
export const isRunnableSuite = (s: BacktestSuite): s is BenchSuite => (BENCH_SUITES as readonly string[]).includes(s)
/** Mechanism kit is a Tier 2 polyglot synthetic suite (it evolves `multihop-v2`). */
export const backtestSuiteTier = (s: BacktestSuite): BenchTier => (isRunnableSuite(s) ? SUITE_TIER[s] : 2)

export interface BacktestLegPlan {
  role: BacktestRole
  ref: string
  /** Resolved commit; null when the ref does not resolve in this clone (the plan is then blocked). */
  sha: string | null
  /** Ephemeral detached worktree holding the product under test. */
  worktreeDir: string
  /** The product front door invoked inside `worktreeDir`. */
  productCli: string
  /** Persistent per-leg output dir (`findings.json`, `report.json`, per-target scan dirs). */
  outDir: string
}

export interface BacktestSuitePlan {
  suite: BacktestSuite
  tier: BenchTier
  runnable: boolean
  /** Targets `kovo-bench run` would execute per leg (empty when the suite is not wired). */
  targets: Array<{ targetId: string; mode: BenchMode; caseCount: number; cleanTarget: boolean; blocked?: string }>
  blocked?: string
}

export interface BacktestPlan {
  schema: 'kovo-bench-backtest-plan/v1'
  suites: BacktestSuitePlan[]
  modes: BenchMode[]
  split: BenchSplit
  harness: 'candidate-tree'
  worktreeRoot: string
  sharedDepDirs: readonly string[]
  legs: [BacktestLegPlan, BacktestLegPlan]
  cleanup: 'unconditional'
  acceptance: { recall: 'candidate>=baseline'; candidateFp: 0; candidateCleanTwinFp: 0; candidateUnmeasuredCleanTwinRuns: 0 }
  /** Plan-level prerequisites missing; a non-dry run refuses to start (exit 3) while any are present. */
  blocked: string[]
}

export function parseBacktestSuites(raw: string | undefined): BacktestSuite[] {
  const list = (raw ?? DEFAULT_BACKTEST_SUITE).split(',').map((s) => s.trim()).filter(Boolean)
  if (list.length === 0) throw new Error(`--suite must name one of: ${BACKTEST_SUITES.join(', ')}`)
  const out: BacktestSuite[] = []
  for (const s of list) {
    if (!isBacktestSuite(s)) throw new Error(`--suite ${s} is not a backtest suite (${BACKTEST_SUITES.join(', ')})`)
    if (!out.includes(s)) out.push(s)
  }
  return out
}

export function legPlan(role: BacktestRole, ref: string, sha: string | null, worktreeRoot: string, outRoot: string, productCli: string): BacktestLegPlan {
  return { role, ref, sha, worktreeDir: join(worktreeRoot, role), productCli, outDir: join(outRoot, role) }
}

/** Plan-level blockers: unresolved refs, unwired suites, and blocked targets (deduplicated, stable order). */
export function planBlockers(legs: readonly BacktestLegPlan[], suites: readonly BacktestSuitePlan[]): string[] {
  const out: string[] = []
  for (const l of legs) if (!l.sha) out.push(`${l.role}_ref_unresolved:${l.ref}`)
  for (const s of suites) {
    if (s.blocked) out.push(`${s.suite}:${s.blocked}`)
    for (const reason of new Set(s.targets.map((t) => t.blocked).filter((b): b is string => !!b))) out.push(`${s.suite}:${reason}`)
  }
  return out
}

// ---------------------------------------------------------------------------------------------------------------
// Scorecards + G1 comparison
// ---------------------------------------------------------------------------------------------------------------

export type BacktestLegStatus = 'completed' | 'error'

export interface BacktestSuiteScore {
  suite: BacktestSuite
  positives: number
  hits: number
  recall: number | null
  fpCount: number
  cleanTwinFpCount: number
  unmeasuredCleanTwinRuns: number
  failedRunCount: number
  missingRunCount: number
}

export interface BacktestScorecard {
  role: BacktestRole
  ref: string
  sha: string | null
  status: BacktestLegStatus
  /** Short machine reason when `status: 'error'` (never raw logs). */
  error?: string
  positives: number
  hits: number
  /** Headline recall over every suite (agentic when graded, else the `--no-llm` floor); null without positives. */
  recall: number | null
  /** Strict FP total: positive-target FPs + clean-twin FPs. */
  fp: number
  fpCount: number
  cleanTwinFpCount: number
  unmeasuredCleanTwinRuns: number
  failedRunCount: number
  missingRunCount: number
  elapsedSec: number
  suites: BacktestSuiteScore[]
}

const round2 = (n: number): number => Math.round(n * 100) / 100
const round1 = (n: number): number => Math.round(n * 10) / 10

/** One suite's score from a unified-grader report (headline mode = agentic when graded, else no_llm). */
export function suiteScoreFromReport(suite: BacktestSuite, r: BenchReport): BacktestSuiteScore {
  const hits = r.modes.includes('agentic') ? r.overall.agenticHits : r.overall.noLlmHits
  return {
    suite,
    positives: r.overall.positives,
    hits,
    recall: r.overall.recall,
    fpCount: r.fpCount,
    cleanTwinFpCount: r.cleanTwinFpCount,
    unmeasuredCleanTwinRuns: r.unmeasuredCleanTwinRuns,
    failedRunCount: r.failedRunCount,
    missingRunCount: r.missingRunCount,
  }
}

export function buildScorecard(
  leg: Pick<BacktestLegPlan, 'role' | 'ref' | 'sha'>,
  suites: readonly BacktestSuiteScore[],
  elapsedSec: number,
  error?: string,
): BacktestScorecard {
  const sum = (k: keyof Omit<BacktestSuiteScore, 'suite' | 'recall'>): number => suites.reduce((n, s) => n + s[k], 0)
  const positives = sum('positives')
  const hits = sum('hits')
  const fpCount = sum('fpCount')
  const cleanTwinFpCount = sum('cleanTwinFpCount')
  return {
    role: leg.role,
    ref: leg.ref,
    sha: leg.sha,
    status: error ? 'error' : 'completed',
    ...(error ? { error } : {}),
    positives,
    hits,
    recall: positives > 0 ? round2(hits / positives) : null,
    fp: fpCount + cleanTwinFpCount,
    fpCount,
    cleanTwinFpCount,
    unmeasuredCleanTwinRuns: sum('unmeasuredCleanTwinRuns'),
    failedRunCount: sum('failedRunCount'),
    missingRunCount: sum('missingRunCount'),
    elapsedSec: round1(elapsedSec),
    suites: [...suites],
  }
}

export interface BacktestDelta {
  recallDelta: number | null
  fpDelta: number
  elapsedDeltaSec: number
  passedG1: boolean
  /** Every failed acceptance check (empty iff `passedG1`). */
  reasons: string[]
}

/**
 * G1 acceptance (fail closed): both legs measured, candidate recall >= baseline recall, and the candidate holds the
 * strict zero-FP invariant (no positive-target FP, no clean-twin FP, no unmeasured clean twin, no failed run).
 * Baseline FPs are reported but never block: the baseline is the old product being measured, not shipped.
 */
export function compareBacktestScorecards(baseline: BacktestScorecard, candidate: BacktestScorecard): BacktestDelta {
  const reasons: string[] = []
  for (const leg of [baseline, candidate]) {
    if (leg.status !== 'completed') reasons.push(`${leg.role}_leg_error:${leg.error ?? 'unknown'}`)
    if (leg.failedRunCount > 0) reasons.push(`${leg.role}_failed_runs:${leg.failedRunCount}`)
    if (leg.missingRunCount > 0) reasons.push(`${leg.role}_missing_runs:${leg.missingRunCount}`)
  }
  if (candidate.fpCount > 0) reasons.push(`candidate_fp:${candidate.fpCount}`)
  if (candidate.cleanTwinFpCount > 0) reasons.push(`candidate_clean_twin_fp:${candidate.cleanTwinFpCount}`)
  if (candidate.unmeasuredCleanTwinRuns > 0) reasons.push(`candidate_unmeasured_clean_twin_runs:${candidate.unmeasuredCleanTwinRuns}`)
  let recallDelta: number | null = null
  if (baseline.recall === null || candidate.recall === null) reasons.push('recall_unmeasured')
  else {
    recallDelta = round2(candidate.recall - baseline.recall)
    if (candidate.recall < baseline.recall) reasons.push(`recall_regression:${candidate.recall}<${baseline.recall}`)
  }
  return {
    recallDelta,
    fpDelta: candidate.fp - baseline.fp,
    elapsedDeltaSec: round1(candidate.elapsedSec - baseline.elapsedSec),
    passedG1: reasons.length === 0,
    reasons,
  }
}

export interface BacktestSuiteDelta {
  suite: BacktestSuite
  baselineRecall: number | null
  candidateRecall: number | null
  recallDelta: number | null
  baselineFp: number
  candidateFp: number
  fpDelta: number
}

export interface BacktestResult {
  schema: 'kovo-bench-backtest/v1'
  baseline: BacktestScorecard
  candidate: BacktestScorecard
  delta: BacktestDelta
  suites: BacktestSuiteDelta[]
  /** Drop-in `kovo-bench gate --evidence` payload (G1 ceiling is enforced by the declarative gate spec). */
  evidence: { backtest: { baselineRef: string; recall: number } | null }
}

export function buildBacktestResult(baseline: BacktestScorecard, candidate: BacktestScorecard): BacktestResult {
  const byName = (card: BacktestScorecard, suite: BacktestSuite): BacktestSuiteScore | undefined => card.suites.find((s) => s.suite === suite)
  const names = [...new Set([...baseline.suites, ...candidate.suites].map((s) => s.suite))]
  const suites = names.map((suite): BacktestSuiteDelta => {
    const b = byName(baseline, suite)
    const c = byName(candidate, suite)
    const bFp = (b?.fpCount ?? 0) + (b?.cleanTwinFpCount ?? 0)
    const cFp = (c?.fpCount ?? 0) + (c?.cleanTwinFpCount ?? 0)
    const bR = b?.recall ?? null
    const cR = c?.recall ?? null
    return { suite, baselineRecall: bR, candidateRecall: cR, recallDelta: bR !== null && cR !== null ? round2(cR - bR) : null, baselineFp: bFp, candidateFp: cFp, fpDelta: cFp - bFp }
  })
  return {
    schema: 'kovo-bench-backtest/v1',
    baseline,
    candidate,
    delta: compareBacktestScorecards(baseline, candidate),
    suites,
    evidence: { backtest: baseline.status === 'completed' && baseline.recall !== null ? { baselineRef: baseline.ref, recall: baseline.recall } : null },
  }
}

const pct = (v: number | null): string => (v === null ? 'n/a' : `${(v * 100).toFixed(1)}%`)
const signedPp = (v: number | null): string => (v === null ? 'n/a' : `${v >= 0 ? '+' : ''}${(v * 100).toFixed(1)}pp`)
const shortSha = (s: string | null): string => (s ? s.slice(0, 8) : 'unresolved')

/** Markdown delta scorecard (structured metrics only: no findings, selectors, or logs). */
export function formatBacktestMarkdown(r: BacktestResult): string {
  const leg = (c: BacktestScorecard): string =>
    `| ${c.role} | \`${c.ref}\` (${shortSha(c.sha)}) | ${c.status} | ${c.hits}/${c.positives} | ${pct(c.recall)} | ${c.fp} | ${c.unmeasuredCleanTwinRuns} | ${c.elapsedSec}s |`
  const lines = [
    `## kovo-bench G1 backtest: ${r.delta.passedG1 ? 'PASS' : 'FAIL'}`,
    '',
    '| leg | ref | status | hits | recall | fp | unmeasured twins | elapsed |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
    leg(r.baseline),
    leg(r.candidate),
    '',
    `recallDelta=${signedPp(r.delta.recallDelta)} fpDelta=${r.delta.fpDelta >= 0 ? '+' : ''}${r.delta.fpDelta} elapsedDelta=${r.delta.elapsedDeltaSec}s`,
  ]
  if (r.suites.length > 0) {
    lines.push('', '| suite | baseline recall | candidate recall | Δ recall | baseline fp | candidate fp |', '| --- | --- | --- | --- | --- | --- |')
    for (const s of r.suites) lines.push(`| ${s.suite} | ${pct(s.baselineRecall)} | ${pct(s.candidateRecall)} | ${signedPp(s.recallDelta)} | ${s.baselineFp} | ${s.candidateFp} |`)
  }
  if (r.delta.reasons.length > 0) lines.push('', `reasons: ${r.delta.reasons.join(', ')}`)
  return lines.join('\n')
}

// ---------------------------------------------------------------------------------------------------------------
// Ephemeral git worktrees
// ---------------------------------------------------------------------------------------------------------------

const GIT_REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/@{}^~+-]{0,199}$/

/** Resolves a ref to a full commit SHA, or null when it does not exist in this clone. Never throws on bad refs. */
export function resolveCommit(ref: string, repoRoot: string): string | null {
  if (!GIT_REF_RE.test(ref)) return null
  try {
    return execFileSync('git', ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() || null
  } catch {
    return null
  }
}

/** Detached checkout of `sha` at `dir`, with dependency dirs symlinked from `depsRoot`. */
export function addBacktestWorktree(repoRoot: string, sha: string, dir: string, depsRoot: string = repoRoot): void {
  execFileSync('git', ['worktree', 'add', '--detach', '--force', dir, sha], { cwd: repoRoot, stdio: ['ignore', 'ignore', 'pipe'] })
  for (const rel of SHARED_DEP_DIRS) {
    const src = join(depsRoot, rel)
    const dst = join(dir, rel)
    if (!existsSync(src) || existsSync(dst)) continue
    mkdirSync(resolve(dst, '..'), { recursive: true })
    symlinkSync(realpathSync(src), dst, 'dir')
  }
}

/**
 * Best-effort, never-throwing removal: unlink dependency symlinks first (so nothing can recurse into the shared
 * `node_modules`), `git worktree remove --force --force`, then rm + prune as a fallback. Returns leftover problems.
 */
export function removeBacktestWorktree(repoRoot: string, dir: string): string[] {
  const problems: string[] = []
  for (const rel of SHARED_DEP_DIRS) {
    const p = join(dir, rel)
    try {
      if (lstatSync(p).isSymbolicLink()) unlinkSync(p)
    } catch {
      // absent: nothing to unlink
    }
  }
  try {
    execFileSync('git', ['worktree', 'remove', '--force', '--force', dir], { cwd: repoRoot, stdio: 'ignore' })
  } catch {
    problems.push(`worktree_remove_failed:${dir}`)
  }
  try {
    if (existsSync(dir)) rmSync(dir, { recursive: true, force: true })
    execFileSync('git', ['worktree', 'prune'], { cwd: repoRoot, stdio: 'ignore' })
  } catch {
    problems.push(`worktree_prune_failed:${dir}`)
  }
  return existsSync(dir) ? [...problems, `worktree_left_behind:${dir}`] : []
}

/**
 * Runs `body` with one detached worktree per leg and removes them all unconditionally: on return, on throw, and
 * on SIGINT/SIGTERM (`onSignal` terminates in-flight children first, then synchronous cleanup and exit 130/143).
 * `worktreeRoot` itself is removed when empty.
 */
export async function withBacktestWorktrees<T>(
  repoRoot: string,
  worktreeRoot: string,
  legs: ReadonlyArray<Pick<BacktestLegPlan, 'role' | 'sha' | 'worktreeDir'>>,
  body: () => Promise<T>,
  opts: { depsRoot?: string; onSignal?: () => void; onCleanupProblem?: (p: string) => void } = {},
): Promise<T> {
  const created: string[] = []
  let cleaned = false
  const cleanup = (): void => {
    if (cleaned) return
    cleaned = true
    for (const dir of created.reverse()) for (const p of removeBacktestWorktree(repoRoot, dir)) opts.onCleanupProblem?.(p)
    try {
      if (existsSync(worktreeRoot) && readdirSync(worktreeRoot).length === 0) rmSync(worktreeRoot, { recursive: true, force: true })
    } catch {
      opts.onCleanupProblem?.(`worktree_root_left_behind:${worktreeRoot}`)
    }
  }
  const onSignal = (sig: NodeJS.Signals): void => {
    try {
      opts.onSignal?.()
    } catch {
      // teardown is best-effort; worktree cleanup must still run
    }
    cleanup()
    process.exit(sig === 'SIGINT' ? 130 : 143)
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  try {
    mkdirSync(worktreeRoot, { recursive: true, mode: 0o700 })
    for (const leg of legs) {
      if (!leg.sha) throw new Error(`${leg.role} ref is unresolved`)
      created.push(leg.worktreeDir)
      addBacktestWorktree(repoRoot, leg.sha, leg.worktreeDir, opts.depsRoot ?? repoRoot)
    }
    return await body()
  } finally {
    process.removeListener('SIGINT', onSignal)
    process.removeListener('SIGTERM', onSignal)
    cleanup()
  }
}
