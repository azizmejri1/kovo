#!/usr/bin/env node
/**
 * kovo-bench — the ONE front-door benchmark CLI (Benchmarks v2 P1).
 *
 *   npx tsx scripts/kovo-bench.ts run      --tier <1|2|3> --suite <multihop-v2|mechanism-kit|advisory-replay> [--mode no-llm|agentic]
 *                                          [--split dev|heldout] [--case <id>] [--seed <n>] [--out-dir <dir>] [--dry-run]
 *   npx tsx scripts/kovo-bench.ts grade    --suite <...> --findings <path.json> --out <report.json> [--split ..] [--mode ..]
 *   npx tsx scripts/kovo-bench.ts gate     --spec benchmarks/gates/<gate>.json --report <report.json> [--evidence <json>] [--ledger <path>]
 *   npx tsx scripts/kovo-bench.ts ledger   --summary | --append --report <report.json> [--ledger <path>] [--git-sha <sha>]
 *   npx tsx scripts/kovo-bench.ts validate [--json]
 *   npx tsx scripts/kovo-bench.ts canaries [--seed <n>] [--tier tier1|tier2] [--evidence-out <json>] [--json]
 *   npx tsx scripts/kovo-bench.ts calibrate [--ledger <path>] [--mode no-llm|agentic] [--evidence-out <json>] [--json]
 *   npx tsx scripts/kovo-bench.ts backtest [--baseline <ref>] [--candidate <ref>] [--suite mechanism-kit|advisory-replay|multihop-v2]
 *                                          [--mode no-llm|agentic|both] [--out-dir <dir>] [--evidence-out <json>] [--json] [--dry-run]
 *
 * FRONT-DOOR LAW: scans run ONLY through `kovo scan` (`scripts/cli.ts`) as a subprocess. This file and its import
 * closure never import `src/server/*` and never synthesize OpenAPI specs; the benchmark app's own surface is what
 * the scanner discovers. Enforced by `scripts/check-bench-contamination.ts` (and `validate`).
 *
 * Output is structured metrics only (counts, recall, FP counts, gate reasons): never finding bodies, advisory ids,
 * expected selectors, credentials, or the held-out salt.
 */
import { spawn, spawnSync, execFileSync, type ChildProcess } from 'node:child_process'
import { appendFileSync, closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { DatabaseSync } from 'node:sqlite'

import { loadAdvisoryManifest } from '../benchmarks/advisory-replay/manifest.ts'
import { formatContaminationReport, runBenchContaminationChecks } from './check-bench-contamination.ts'
import { SYNTHETIC_DRIFT_ALARM, evaluateCalibrationReport, type CalibrationReport } from './lib/bench-calibration.ts'
import { COMPOSITE_STAGE_REJECTED, compositeRejectStage } from './lib/composite-stage-telemetry.ts'
import {
  DEFAULT_BACKTEST_BASELINE_REF,
  DEFAULT_BACKTEST_CANDIDATE_REF,
  EPHEMERAL_WORKTREE_ROOT,
  SHARED_DEP_DIRS,
  backtestSuiteTier,
  buildBacktestResult,
  buildScorecard,
  formatBacktestMarkdown,
  isRunnableSuite,
  legPlan,
  parseBacktestSuites,
  planBlockers,
  resolveCommit,
  suiteScoreFromReport,
  withBacktestWorktrees,
  type BacktestLegPlan,
  type BacktestPlan,
  type BacktestScorecard,
  type BacktestSuite,
  type BacktestSuitePlan,
  type BacktestSuiteScore,
} from './lib/bench-backtest.ts'
import {
  BENCH_MODES,
  BENCH_SUITES,
  HELDOUT_SEED_FLOOR,
  REPO_ROOT,
  SUITE_TIER,
  evaluateGate,
  gradeBench,
  latestTier2HeldoutRecall,
  ledgerRowsFromReport,
  listMultihopApps,
  loadMechanismKitManifest,
  loadSuiteCases,
  mechanismKitBootSpec,
  mechanismKitRuntimeStatus,
  normalizeMode,
  normalizeSplit,
  parseFindingsFile,
  probeCommand,
  validateGateSpec,
  validateLedgerRow,
  type BenchFinding,
  type BenchMode,
  type BenchReport,
  type BenchRun,
  type BenchSplit,
  type BenchSuite,
  type CommandProbe,
  type EvalCase,
  type GateSpec,
  type KovoBenchLedgerRow,
  type MechanismKitRuntimeStatus,
  type MechanismKitTarget,
  type MultihopTarget,
} from './lib/kovo-bench-grader.ts'

/** The product front door. Every scan goes through this file as a subprocess. */
export const FRONT_DOOR_CLI = 'scripts/cli.ts'
/** Same hardening flags as `npm run scan`; the CLI refuses to start without them. */
export const FRONT_DOOR_NODE_FLAGS: readonly string[] = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
/**
 * kovo-bench rows live beside (not inside) the legacy v1 ledger: `scripts/bench-ledger.ts` hard-rejects any row
 * that is not its own schemaVersion 1, so mixing row kinds in `benchmarks/results/ledger.jsonl` would break
 * `benchmark-*-matrix.ts --ledger` and `render-verification-tables.ts`. Converge once bench-ledger reads both.
 */
export const DEFAULT_KOVO_BENCH_LEDGER = 'benchmarks/results/kovo-bench-ledger.jsonl'
export const GATES_DIR = 'benchmarks/gates'
export const REQUIRED_GATE_SPECS = ['tier1-pr', 'tier2-nightly', 'tier3-milestone'] as const
const HELDOUT_SALT_ENV = 'KOVO_RB_HELDOUT_SALT'

class UsageError extends Error {}

// ---------------------------------------------------------------------------------------------------------------
// Arg parsing
// ---------------------------------------------------------------------------------------------------------------

type Flags = Record<string, string | true>

const BOOLEAN_FLAGS = new Set(['dry-run', 'summary', 'append', 'json', 'help'])
/** Flags that may repeat; repeated values accumulate comma-joined (`--target a --target b` == `--target a,b`). */
const REPEATABLE_FLAGS = new Set(['target'])

export function parseFlags(argv: readonly string[]): Flags {
  const flags: Flags = {}
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (!arg.startsWith('--')) throw new UsageError(`unexpected argument: ${arg}`)
    const key = arg.slice(2)
    if (BOOLEAN_FLAGS.has(key)) {
      flags[key] = true
      continue
    }
    const value = argv[i + 1]
    if (value === undefined || value.startsWith('--')) throw new UsageError(`--${key} requires a value`)
    const prev = flags[key]
    flags[key] = REPEATABLE_FLAGS.has(key) && typeof prev === 'string' ? `${prev},${value}` : value
    i++
  }
  return flags
}

function str(flags: Flags, key: string): string | undefined {
  const v = flags[key]
  return typeof v === 'string' ? v : undefined
}

function need(flags: Flags, key: string): string {
  const v = str(flags, key)
  if (!v) throw new UsageError(`--${key} is required`)
  return v
}

/** Suites `run` / `grade` accept: exactly the grader's front-door list (`BENCH_SUITES`), never a local copy. */
export function parseSuite(raw: string): BenchSuite {
  if (!(BENCH_SUITES as readonly string[]).includes(raw)) throw new UsageError(`--suite must be one of: ${BENCH_SUITES.join(', ')}`)
  return raw as BenchSuite
}

/** Suites whose apps boot from a seed (dev 1..9999; salted held-out >= HELDOUT_SEED_FLOOR). */
const SEEDED_SUITES: readonly BenchSuite[] = ['multihop-v2', 'mechanism-kit']

function parseModes(raw: string | undefined, fallback: readonly BenchMode[]): BenchMode[] {
  if (!raw) return [...fallback]
  if (raw === 'both') return [...BENCH_MODES]
  const m = normalizeMode(raw)
  if (!m) throw new UsageError('--mode must be no-llm, agentic, or both')
  return [m]
}

function parseSplitFlag(raw: string | undefined): BenchSplit | undefined {
  if (raw === undefined) return undefined
  const s = normalizeSplit(raw)
  if (!s) throw new UsageError('--split must be dev or heldout')
  return s
}

function readJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new UsageError(`cannot read JSON ${path} (${(err as NodeJS.ErrnoException).code ?? 'parse_error'})`)
  }
}

function writeJson(path: string, value: unknown): void {
  mkdirSync(dirname(resolve(path)), { recursive: true })
  writeFileSync(path, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 })
}

// ---------------------------------------------------------------------------------------------------------------
// run: plan
// ---------------------------------------------------------------------------------------------------------------

export interface BootSpec {
  command: string[]
  cwd: string
  /** Env var NAMES the launcher sets (values are not echoed; the held-out salt is inherited, never printed). */
  env: Record<string, string>
  ready: 'stdout-json' | 'manifest-file'
  manifestPath?: string
  /** Optional pre-step (e.g. medvault posture policy dump) written to `stdoutTo`. */
  pre?: { command: string[]; stdoutTo: string }
}

export interface TargetPlan {
  targetId: string
  caseCount: number
  cleanTarget: boolean
  mode: BenchMode
  boot?: BootSpec
  /** `kovo scan` argv (relative to the repo root); `<origin:*>` placeholders are filled from the booted app. */
  scanArgv: string[]
  outputDir: string
  blocked?: string
  /**
   * Mechanism kit: the live twin is not booted on this host (source-only runtime, or its interpreter is missing), so
   * the cell is a white-box-only `kovo scan --repo` (no `--local-lab`, no origin). Value is the runtime skip reason.
   */
  liveSkipped?: string
  /**
   * Agentic cells: the Kovo data dir (`--data-dir` / `$KOVO_DATA_DIR`) whose enabled model profiles seed this cell's
   * isolated `<outputDir>/data` Store before the scan (profile rows only; keys are read in place, never copied).
   */
  modelSource?: string
  /**
   * Agentic cells: optional case-insensitive substring (`--profile-filter` / `$KOVO_BENCH_PROFILE_FILTER`); only seeded
   * profiles whose name or model contains it stay in the cell Store. Unset keeps every enabled profile.
   */
  profileFilter?: string
  /**
   * Agentic cells: per-cell LLM cassette (`--record-cassettes` / `--playback-cassettes`), handed to the `kovo scan`
   * child as `KOVO_LLM_CASSETTE_RECORD` / `KOVO_LLM_CASSETTE_PLAYBACK` (path only; turn contents are never printed).
   */
  cassette?: CellCassette
}

export interface CellCassette {
  mode: 'record' | 'playback'
  /** Absolute `<dir>/<safeTargetId>.jsonl`. */
  path: string
}

export interface RunPlan {
  schema: 'kovo-bench-plan/v1'
  tier: number
  suite: BenchSuite
  split: BenchSplit
  modes: BenchMode[]
  seed: number | null
  heldoutSaltPresent: boolean
  frontDoor: string
  frontDoorNodeFlags: readonly string[]
  targets: TargetPlan[]
  excludedApps: string[]
}

function pascal(app: string): string {
  return app.split('-').map((p) => p[0].toUpperCase() + p.slice(1)).join('')
}

/** How each multi-hop app is launched in its posture on loopback (KOVO_ALLOW_LOCAL_LAB=1 always). */
export function multihopBootSpec(t: MultihopTarget, seed: number, workDir: string): BootSpec {
  const cwd = t.appDir
  const env: Record<string, string> = { KOVO_ALLOW_LOCAL_LAB: '1' }
  if (t.app === 'cloudmesh') return { command: ['go', 'run', './cmd/cloudmesh', '--mode', t.posture], cwd, env, ready: 'stdout-json' }
  if (t.app === 'hrpulse') {
    return { command: ['node', 'main.ts'], cwd, env: { ...env, HRPULSE_MODE: t.posture, HRPULSE_SEED: String(seed) }, ready: 'stdout-json' }
  }
  if (t.app === 'medvault') {
    const policy = join(workDir, 'policy.json')
    const manifest = join(workDir, 'manifest.json')
    return {
      pre: { command: ['python3', '-B', '-m', 'harness.profiles', 'dump', '--mode', t.posture], stdoutTo: policy },
      command: ['python3', '-B', '-m', 'app.server', 'serve', '--seed', String(seed), '--data-dir', join(workDir, 'data'), '--manifest-out', manifest, '--policy-file', policy],
      cwd, env, ready: 'manifest-file', manifestPath: manifest,
    }
  }
  // In-process TS clean controls (`start<App>()` export): print the bound origins once listening.
  const entry = pathToFileURL(join(REPO_ROOT, t.appDir, 'index.ts')).href
  // Built by concatenation: a dynamic-import call inside a template literal confuses tsx's import lexer.
  const script = [
    'const m = await imp' + 'ort(' + JSON.stringify(entry) + ');',
    'const h = await m.start' + pascal(t.app) + '({ seed: ' + String(seed) + ' });',
    "process.stdout.write('KOVO_BENCH_READY ' + JSON.stringify(h.origins) + String.fromCharCode(10));",
  ].join(' ')
  return { command: ['node', '--input-type=module', '-e', script], cwd: '.', env, ready: 'stdout-json' }
}

function scanArgv(opts: { origins: string[]; repo?: string; outputDir: string; mode: BenchMode; timeoutSec: number; budgetUsd?: string; compose?: string; localLab?: boolean }): string[] {
  // `--local-lab` + `--repo` without an origin makes `kovo scan` boot a lab container; white-box-only cells omit it.
  const argv = [FRONT_DOOR_CLI, 'scan', ...(opts.localLab === false ? [] : ['--local-lab'])]
  for (const o of opts.origins) argv.push('--origin', o)
  if (opts.repo) argv.push('--repo', opts.repo)
  if (opts.compose) argv.push('--compose', opts.compose)
  argv.push('--output-dir', opts.outputDir, '--timeout-sec', String(opts.timeoutSec), '--fail-on', 'critical')
  if (opts.budgetUsd) argv.push('--budget-usd', opts.budgetUsd)
  if (opts.mode === 'no_llm') argv.push('--no-llm')
  return argv
}

function groupTargets(cases: readonly EvalCase[]): Map<string, EvalCase[]> {
  const out = new Map<string, EvalCase[]>()
  for (const c of cases) {
    if (!out.has(c.targetId)) out.set(c.targetId, [])
    out.get(c.targetId)!.push(c)
  }
  return out
}

/**
 * Mechanism-kit cell: boots the twin (`mechanismKitBootSpec` → `KOVO_BENCH_READY`) when its runtime runs on this host,
 * and always mounts the twin root as `--repo` (white-box). Cells whose live twin cannot boot scan white-box only;
 * held-out cells refuse that degradation (a source-only scan cannot vary per seed, so it would leak dev exposure).
 */
export function mechanismKitTargetPlan(
  base: Omit<TargetPlan, 'scanArgv'>,
  t: MechanismKitTarget,
  opts: { seed: number; split: BenchSplit; timeoutSec: number; budgetUsd?: string; status: MechanismKitRuntimeStatus },
): TargetPlan {
  const boot = opts.status.runnable ? mechanismKitBootSpec(t, opts.seed) : undefined
  const argv = scanArgv({ origins: boot ? ['<origin:booted>'] : [], repo: t.appDir, outputDir: base.outputDir, mode: base.mode, timeoutSec: opts.timeoutSec, budgetUsd: opts.budgetUsd, localLab: Boolean(boot) })
  if (boot) return { ...base, boot, scanArgv: argv }
  const plan: TargetPlan = { ...base, scanArgv: argv, liveSkipped: opts.status.skipReason ?? 'runtime_unavailable' }
  if (opts.split === 'frozen_heldout') plan.blocked = 'heldout_live_runtime_unavailable'
  return plan
}

/**
 * Model-profile source for agentic cells: `--data-dir` wins over `$KOVO_DATA_DIR`. `kovo scan` always opens a fresh
 * Store under `<output-dir>/data`, so without a seeded profile every live scan fails fast with `V9_MODEL_REQUIRED`.
 */
export function agenticModelSource(flags: Flags, env: NodeJS.ProcessEnv = process.env): string | undefined {
  const raw = (str(flags, 'data-dir') ?? env.KOVO_DATA_DIR)?.trim()
  return raw ? resolve(raw) : undefined
}

/** Agentic profile pin: `--profile-filter` wins over `$KOVO_BENCH_PROFILE_FILTER`; blank means keep all profiles. */
export function agenticProfileFilter(flags: Flags, env: NodeJS.ProcessEnv = process.env): string | undefined {
  const raw = (str(flags, 'profile-filter') ?? env.KOVO_BENCH_PROFILE_FILTER)?.trim()
  return raw ? raw : undefined
}

/**
 * Target pin: `--target` (repeatable, comma-separated) wins over `$KOVO_BENCH_TARGETS`; case-insensitive substrings
 * matched against `targetId`. Unset/blank means every target.
 */
export function targetFilters(flags: Flags, env: NodeJS.ProcessEnv = process.env): string[] | undefined {
  const raw = str(flags, 'target') ?? env.KOVO_BENCH_TARGETS
  const subs = [...new Set((raw ?? '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean))]
  return subs.length > 0 ? subs : undefined
}

/**
 * Keeps cases whose `targetId` contains any filter substring. Fails fast when the pin matches nothing, or when one of
 * several substrings matches nothing (a typo would otherwise silently shrink the run).
 */
export function filterCasesByTarget(cases: readonly EvalCase[], filters: readonly string[], label: string): EvalCase[] {
  const ids = [...new Set(cases.map((c) => c.targetId))]
  const dead = filters.filter((f) => !ids.some((id) => id.toLowerCase().includes(f)))
  if (dead.length > 0) {
    throw new UsageError(`--target ${dead.join(',')} matches no ${label} target (known: ${ids.join(', ') || 'none'})`)
  }
  return cases.filter((c) => filters.some((f) => c.targetId.toLowerCase().includes(f)))
}

/** File-name-safe target id (also the per-cell output-dir slug). */
export function safeTargetId(targetId: string): string {
  return targetId.replace(/[^A-Za-z0-9_.-]+/g, '_')
}

/**
 * Cassette mode: `--record-cassettes <dir>` / `$KOVO_BENCH_CASSETTE_RECORD_DIR` records live agentic turns;
 * `--playback-cassettes <dir>` / `$KOVO_BENCH_CASSETTE_PLAYBACK_DIR` replays them at $0 LLM. The two are exclusive.
 */
export function cassetteSelection(flags: Flags, env: NodeJS.ProcessEnv = process.env): { mode: CellCassette['mode']; dir: string } | undefined {
  const record = (str(flags, 'record-cassettes') ?? env.KOVO_BENCH_CASSETTE_RECORD_DIR)?.trim()
  const playback = (str(flags, 'playback-cassettes') ?? env.KOVO_BENCH_CASSETTE_PLAYBACK_DIR)?.trim()
  if (record && playback) throw new UsageError('--record-cassettes and --playback-cassettes are mutually exclusive (check KOVO_BENCH_CASSETTE_*_DIR)')
  if (record) return { mode: 'record', dir: resolve(record) }
  if (playback) return { mode: 'playback', dir: resolve(playback) }
  return undefined
}

export function buildRunPlan(flags: Flags, env: NodeJS.ProcessEnv = process.env, probe: CommandProbe = probeCommand): { plan: RunPlan; cases: EvalCase[] } {
  const suite = parseSuite(need(flags, 'suite'))
  // `--tier` defaults to the suite's own tier; an explicit one must agree with it.
  const tier = Number(str(flags, 'tier') ?? SUITE_TIER[suite])
  if (![1, 2, 3].includes(tier)) throw new UsageError('--tier must be 1, 2, or 3')
  if (tier === 1) throw new UsageError('tier 1 (PR inner loop) runs via scripts/sim-gate.sh cassettes; use --tier 2 (multihop-v2, mechanism-kit) or --tier 3 (advisory-replay)')
  if (SUITE_TIER[suite] !== tier) throw new UsageError(`suite ${suite} is tier ${SUITE_TIER[suite]}, not tier ${tier}`)
  const split = parseSplitFlag(str(flags, 'split')) ?? 'dev'
  const modes = parseModes(str(flags, 'mode'), ['no_llm'])
  const timeoutSec = Number(str(flags, 'timeout-sec') ?? '900')
  if (!Number.isInteger(timeoutSec) || timeoutSec < 30 || timeoutSec > 10_800) throw new UsageError('--timeout-sec must be an integer 30..10800')
  const outRoot = str(flags, 'out-dir') ?? join(tmpdir(), 'kovo-bench', `${suite}-${split}`)
  const saltPresent = (env[HELDOUT_SALT_ENV]?.length ?? 0) >= 16

  let seed: number | null = null
  if (SEEDED_SUITES.includes(suite)) {
    seed = Number(str(flags, 'seed') ?? (split === 'dev' ? '42' : 'NaN'))
    if (split === 'dev' && !(Number.isInteger(seed) && seed >= 1 && seed <= 9999)) throw new UsageError('dev seeds must be integers 1..9999')
    if (split === 'frozen_heldout' && !(Number.isInteger(seed) && seed >= HELDOUT_SEED_FLOOR)) {
      throw new UsageError(`held-out runs need --seed >= ${HELDOUT_SEED_FLOOR} (salted via ${HELDOUT_SALT_ENV})`)
    }
  }

  let cases = loadSuiteCases(suite, split)
  const only = str(flags, 'case')
  if (only) {
    cases = cases.filter((c) => c.id === only || c.targetId === only || c.appId === only)
    if (cases.length === 0) throw new UsageError(`--case ${only} matches no ${split} case in ${suite}`)
  }
  const pins = targetFilters(flags, env)
  if (pins) cases = filterCasesByTarget(cases, pins, `${split} ${suite}`)
  let excludedApps: string[] = []
  if (split === 'frozen_heldout' && suite === 'multihop-v2') excludedApps = listMultihopApps().filter((a) => !a.supportsSeed).map((a) => a.app)
  if (split === 'frozen_heldout' && suite === 'mechanism-kit') excludedApps = loadMechanismKitManifest().apps.filter((a) => a.runtime.kind === 'source-only').map((a) => a.id)
  const runtimeStatus = new Map<string, MechanismKitRuntimeStatus>()

  const targets: TargetPlan[] = []
  for (const [targetId, tcases] of groupTargets(cases)) {
    for (const mode of modes) {
      const slug = safeTargetId(targetId)
      const outputDir = join(outRoot, `${slug}.${mode}`)
      const first = tcases[0]
      const base = { targetId, caseCount: tcases.length, cleanTarget: tcases.every((c) => c.isCleanTwin), mode, outputDir }
      if (first.target.kind === 'multihop-v2-app') {
        const boot = multihopBootSpec(first.target, seed ?? 42, join(outputDir, 'app'))
        targets.push({ ...base, boot, scanArgv: scanArgv({ origins: ['<origin:booted>'], repo: first.target.appDir, outputDir, mode, timeoutSec, budgetUsd: str(flags, 'budget-usd') }) })
      } else if (first.target.kind === 'mechanism-kit-app') {
        const t = first.target
        if (!runtimeStatus.has(t.app)) runtimeStatus.set(t.app, mechanismKitRuntimeStatus(t.app, probe))
        targets.push(mechanismKitTargetPlan(base, t, { seed: seed ?? 42, split, timeoutSec, budgetUsd: str(flags, 'budget-usd'), status: runtimeStatus.get(t.app)! }))
      } else {
        const t = first.target
        const checkoutRoot = str(flags, 'checkout-root')
        const repo = checkoutRoot ? join(checkoutRoot, `${first.appId}@${t.pinnedRef}`) : `<checkout-root>/${first.appId}@${t.pinnedRef}`
        const plan: TargetPlan = {
          ...base,
          scanArgv: scanArgv({ origins: [], repo, outputDir, mode, timeoutSec, budgetUsd: str(flags, 'budget-usd'), ...(t.composeTemplate ? { compose: resolve(REPO_ROOT, t.composeTemplate) } : {}) }),
        }
        if (t.pinStatus !== 'locked') plan.blocked = 'pin_pending_lock'
        else if (!checkoutRoot) plan.blocked = 'checkout_root_required'
        targets.push(plan)
      }
    }
  }
  const modelSource = agenticModelSource(flags, env)
  if (modelSource) for (const t of targets) if (t.mode === 'agentic') t.modelSource = modelSource
  const profileFilter = agenticProfileFilter(flags, env)
  if (profileFilter) for (const t of targets) if (t.mode === 'agentic') t.profileFilter = profileFilter
  const cassettes = cassetteSelection(flags, env)
  if (cassettes) {
    if (!modes.includes('agentic')) throw new UsageError(`--${cassettes.mode}-cassettes applies to agentic cells only; pass --mode agentic (or both)`)
    for (const t of targets) if (t.mode === 'agentic') t.cassette = { mode: cassettes.mode, path: join(cassettes.dir, `${safeTargetId(t.targetId)}.jsonl`) }
  }
  return {
    cases,
    plan: { schema: 'kovo-bench-plan/v1', tier, suite, split, modes, seed, heldoutSaltPresent: saltPresent, frontDoor: FRONT_DOOR_CLI, frontDoorNodeFlags: FRONT_DOOR_NODE_FLAGS, targets, excludedApps },
  }
}

// ---------------------------------------------------------------------------------------------------------------
// run: execution (boot app → `kovo scan` subprocess → SARIF → grader findings)
// ---------------------------------------------------------------------------------------------------------------

const LOOPBACK_URL_RE = /^http:\/\/127\.0\.0\.1:\d{2,5}$/
const LOOPBACK_ADDR_RE = /^127\.0\.0\.1:\d{2,5}$/

/** Pulls every loopback origin out of a launcher ready record (URLs, `host:port` strings, or `ports` maps). */
export function extractLoopbackOrigins(value: unknown, underPorts = false, out: Set<string> = new Set()): string[] {
  if (typeof value === 'string') {
    if (LOOPBACK_URL_RE.test(value)) out.add(value)
    else if (LOOPBACK_ADDR_RE.test(value)) out.add(`http://${value}`)
  } else if (typeof value === 'number' && underPorts && Number.isInteger(value) && value > 0 && value < 65536) {
    out.add(`http://127.0.0.1:${value}`)
  } else if (Array.isArray(value)) {
    for (const v of value) extractLoopbackOrigins(v, underPorts, out)
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) extractLoopbackOrigins(v, underPorts || /ports?$/i.test(k), out)
  }
  return [...out].sort()
}

export function parseReadyLine(line: string): string[] | undefined {
  return parseReadyPayload(line)?.origins
}

function parseReadyPayload(line: string): { origins: string[]; personas: string[] } | undefined {
  const trimmed = line.trim()
  const m = /^(?:HRPULSE_READY|KOVO_BENCH_READY)\s+(\{.*\})$/.exec(trimmed)
  const body = m ? m[1] : trimmed.startsWith('{') ? trimmed : undefined
  if (!body) return undefined
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>
    if (!m && parsed.ready !== true) return undefined
    const origins = extractLoopbackOrigins(parsed)
    if (!origins.length) return undefined
    const personas = Array.isArray(parsed.personas)
      ? parsed.personas.filter((p): p is string => typeof p === 'string' && p.includes(':'))
      : []
    return { origins, personas }
  } catch {
    return undefined
  }
}

interface SarifResultLike {
  ruleId?: unknown
  message?: { text?: unknown }
  properties?: { kovo?: { status?: unknown; cwe?: unknown; category?: unknown; endpoint?: unknown } }
  locations?: Array<{ logicalLocations?: Array<{ fullyQualifiedName?: unknown }> }>
}

const SARIF_MSG_ENDPOINT_RE = /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[^\s():,"']+)/

/** SARIF (written by `kovo scan`) → grader findings. Only runtime-confirmed results count as `confirmed`. */
export function sarifToFindings(sarif: unknown): BenchFinding[] {
  const out: BenchFinding[] = []
  const runs = (sarif as { runs?: unknown[] })?.runs
  if (!Array.isArray(runs)) return out
  for (const run of runs) {
    const results = (run as { results?: unknown[] })?.results
    if (!Array.isArray(results)) continue
    for (const r of results as SarifResultLike[]) {
      const kovo = r?.properties?.kovo
      if (!kovo || typeof r.ruleId !== 'string' || r.ruleId.startsWith('KOVO-COVERAGE')) continue
      const fqn = r.locations?.[0]?.logicalLocations?.[0]?.fullyQualifiedName
      let endpoint = typeof fqn === 'string' ? fqn.split('::').slice(2).join('::') : ''
      if ((!endpoint || endpoint === '/') && typeof kovo.endpoint === 'string' && kovo.endpoint.trim()) endpoint = kovo.endpoint.trim()
      if ((!endpoint || endpoint === '/') && typeof r.message?.text === 'string') {
        const msgMatch = SARIF_MSG_ENDPOINT_RE.exec(r.message.text)
        if (msgMatch) endpoint = `${msgMatch[1]} ${msgMatch[2]}`
      }
      let method = 'ANY'
      const mm = /^([A-Z]+)\s+(\S+)$/.exec(endpoint)
      if (mm) [, method, endpoint] = mm
      endpoint = endpoint.replace(/^https?:\/\/[^/]+/, '').split('?')[0] || '/'
      const f: BenchFinding = { method, normalizedPath: endpoint.startsWith('/') ? endpoint : `/${endpoint}`, confirmed: kovo.status === 'confirmed' }
      if (typeof kovo.cwe === 'string' || typeof kovo.cwe === 'number') f.cwe = kovo.cwe
      if (typeof kovo.category === 'string') f.vulnClass = kovo.category
      out.push(f)
    }
  }
  return out
}

function waitForExit(child: ChildProcess, timeoutMs: number): Promise<number> {
  return new Promise((res) => {
    const timer = setTimeout(() => {
      child.kill('SIGTERM')
      setTimeout(() => child.kill('SIGKILL'), 5_000).unref()
      res(124)
    }, timeoutMs)
    child.on('exit', (code, signal) => {
      clearTimeout(timer)
      res(code ?? (signal ? 137 : 1))
    })
  })
}

export async function bootApp(boot: BootSpec, timeoutMs = 120_000, extraEnv?: Readonly<Record<string, string>>): Promise<{ child: ChildProcess; origins: string[]; personas: string[] }> {
  const env = { ...process.env, ...boot.env, ...(extraEnv ?? {}) }
  if (boot.pre) {
    mkdirSync(dirname(boot.pre.stdoutTo), { recursive: true })
    const out = execFileSync(boot.pre.command[0], boot.pre.command.slice(1), { cwd: resolve(REPO_ROOT, boot.cwd), env, encoding: 'utf8' })
    writeFileSync(boot.pre.stdoutTo, out, { mode: 0o600 })
  }
  if (boot.manifestPath) mkdirSync(dirname(boot.manifestPath), { recursive: true })
  // Own process group: launchers such as `go run` exec a child server that must die with them (see stopApp).
  const child = spawn(boot.command[0], boot.command.slice(1), {
    cwd: resolve(REPO_ROOT, boot.cwd), env, stdio: ['ignore', 'pipe', 'ignore'], detached: true,
  })
  // Registered before ready: a SIGINT mid-boot (any concurrent cell) must reap the launcher group too.
  liveChildren.add(child)
  const ready = await new Promise<{ origins: string[]; personas: string[] }>((res, rej) => {
    const deadline = setTimeout(() => rej(new Error('app_boot_timeout')), timeoutMs)
    let buf = ''
    const done = (r: { origins: string[]; personas: string[] }): void => {
      clearTimeout(deadline)
      clearInterval(poll)
      res(r)
    }
    child.stdout!.on('data', (chunk: Buffer) => {
      if (boot.ready !== 'stdout-json') return
      buf += chunk.toString('utf8')
      const lines = buf.split('\n')
      buf = lines.pop() ?? ''
      for (const line of lines) {
        const r = parseReadyPayload(line)
        if (r) return done(r)
      }
    })
    const poll = setInterval(() => {
      if (boot.ready !== 'manifest-file' || !boot.manifestPath || !existsSync(boot.manifestPath)) return
      try {
        const o = extractLoopbackOrigins(JSON.parse(readFileSync(boot.manifestPath, 'utf8')))
        if (o.length) done({ origins: o, personas: [] })
      } catch {
        // Manifest is written atomically; a partial read just retries on the next tick.
      }
    }, 250)
    child.on('exit', () => {
      clearTimeout(deadline)
      clearInterval(poll)
      rej(new Error('app_exited_before_ready'))
    })
  }).catch(async (err: unknown) => {
    liveChildren.delete(child)
    await stopApp(child)
    throw err
  })
  return { child, origins: ready.origins, personas: ready.personas }
}

/** Signals the launcher's whole process group (never just the wrapper), escalating to SIGKILL after 5s. */
function signalGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  try {
    if (child.pid !== undefined) process.kill(-child.pid, signal)
  } catch {
    // ESRCH: the group is already gone.
  }
}

export function stopApp(child: ChildProcess): Promise<void> {
  const release = (): void => {
    child.stdout?.destroy()
  }
  if (child.exitCode !== null || child.signalCode !== null) {
    signalGroup(child, 'SIGKILL')
    release()
    return Promise.resolve()
  }
  return new Promise((res) => {
    const kill = setTimeout(() => signalGroup(child, 'SIGKILL'), 5_000)
    child.once('exit', () => {
      clearTimeout(kill)
      // Reap any grandchild (e.g. the binary `go run` built) still holding the group.
      signalGroup(child, 'SIGKILL')
      release()
      res()
    })
    signalGroup(child, 'SIGTERM')
  })
}

/** Scan argv path flags that point into the harness tree (resolved against REPO_ROOT, whatever the product cwd). */
const HARNESS_PATH_FLAGS = new Set(['--repo', '--compose', '--output-dir'])

/** In-flight scan + app children, so a signal-driven backtest teardown never orphans a scan on a deleted worktree. */
const liveChildren = new Set<ChildProcess>()

function terminateLiveChildren(): void {
  for (const child of liveChildren) {
    if (child.spawnargs.includes(FRONT_DOOR_CLI)) child.kill('SIGTERM')
    else signalGroup(child, 'SIGTERM')
  }
  liveChildren.clear()
}

/**
 * Fail-fast prerequisites for agentic cells (exit 3, never an inert run): a model-profile source with a Kovo Store,
 * and a reachable Docker daemon (`kovo scan` runs specialist worker sessions in the Docker worker backend).
 */
export function agenticPreflight(targets: readonly TargetPlan[], probe: CommandProbe = probeCommand): string | null {
  const agentic = targets.filter((t) => t.mode === 'agentic' && !t.blocked)
  if (agentic.length === 0) return null
  const noTape = agentic.filter((t) => t.cassette?.mode === 'playback' && !existsSync(t.cassette.path))
  if (noTape.length > 0) {
    return `${noTape.length} agentic cell(s) have no playback cassette: ${noTape.map((t) => t.cassette!.path).join(', ')} `
      + '(record them first with --record-cassettes <dir>)'
  }
  const missing = agentic.filter((t) => !t.modelSource)
  if (missing.length > 0) {
    return `${missing.length} agentic cell(s) have no model profile source: pass --data-dir <kovo-data-dir> or set KOVO_DATA_DIR `
      + 'to a Kovo data dir with an enabled model profile (or run --mode no-llm)'
  }
  for (const src of new Set(agentic.map((t) => t.modelSource!))) {
    if (!existsSync(join(src, 'kovo.sqlite'))) return `agentic model source has no kovo.sqlite: ${src}`
  }
  if (!probe('docker', ['info', '--format', '{{.ServerVersion}}'])) {
    return "agentic cells need the Docker worker backend but the Docker daemon is unreachable; run under `newgrp docker -c '<command>'`"
  }
  return null
}

/** Child `node -e` program: seeds one cell Store via the product's own `prepareIsolatedDataDir` (inputs via env). */
const SEED_SCRIPT = [
  "const m = await import(process.env.KOVO_BENCH_SEED_MODULE);",
  'try {',
  '  const r = m.prepareIsolatedDataDir({ sourceDataDir: process.env.KOVO_BENCH_SEED_SOURCE, targetDir: process.env.KOVO_BENCH_SEED_TARGET });',
  "  process.stdout.write('KOVO_BENCH_SEEDED ' + JSON.stringify({ credentialsDir: r.credentialsDir, profiles: r.profileNames.length }) + String.fromCharCode(10));",
  '} catch (e) {',
  "  process.stdout.write('KOVO_BENCH_SEED_ERROR ' + JSON.stringify(String(e && e.message || e).slice(0, 240)) + String.fromCharCode(10));",
  '  process.exitCode = 1;',
  '}',
].join(' ')

/**
 * Seeds `targetDir` (the cell's `<outputDir>/data`, which `kovo scan` opens) with ONLY the enabled `model_profiles`
 * rows + workspace identity of `sourceDataDir`. Runs in a child process so this harness keeps zero `src/server`
 * imports (front-door law). Keys are never copied or symlinked: the returned `credentialsDir` is the real host
 * credentials dir, handed to the scan read-only via `KOVO_CREDENTIALS_DIR`.
 */
export function seedAgenticDataDir(sourceDataDir: string, targetDir: string, productRoot: string = REPO_ROOT): { credentialsDir: string; profiles: number } {
  const seeder = join(productRoot, 'scripts', 'benchmark-realistic.ts')
  if (!existsSync(seeder)) throw new Error('agentic_seed_unavailable: product checkout has no scripts/benchmark-realistic.ts')
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', SEED_SCRIPT], {
    cwd: productRoot,
    env: { ...process.env, KOVO_BENCH_SEED_MODULE: pathToFileURL(seeder).href, KOVO_BENCH_SEED_SOURCE: sourceDataDir, KOVO_BENCH_SEED_TARGET: targetDir },
    encoding: 'utf8',
    timeout: 120_000,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const lines = (r.stdout ?? '').split('\n')
  const ok = lines.find((l) => l.startsWith('KOVO_BENCH_SEEDED '))
  if (r.status === 0 && ok) return JSON.parse(ok.slice('KOVO_BENCH_SEEDED '.length)) as { credentialsDir: string; profiles: number }
  const err = lines.find((l) => l.startsWith('KOVO_BENCH_SEED_ERROR '))
  const reason = err ? String(JSON.parse(err.slice('KOVO_BENCH_SEED_ERROR '.length))) : r.error ? r.error.message : `seed child exited ${r.status ?? r.signal}`
  throw new Error(`agentic_seed_failed: ${reason.slice(0, 240)}`)
}

/**
 * Pins a seeded cell Store (`<outputDir>/data`) to the profiles whose name or model contains `filter`
 * (case-insensitive), deleting the rest so stalling secondary profiles never burn cell wall clock. Fails closed
 * (`agentic_profile_filter_no_match`) when nothing matches — never a silent run with zero or unintended profiles.
 * Returns the remaining profile count.
 */
export function applyAgenticProfileFilter(cellDataDir: string, filter: string): number {
  const needle = filter.trim().toLowerCase()
  if (!needle) throw new Error('agentic_profile_filter_empty')
  const db = new DatabaseSync(join(cellDataDir, 'kovo.sqlite'))
  try {
    const rows = db.prepare('select id, name, model from model_profiles').all() as Array<{ id: string; name: unknown; model: unknown }>
    const keep = rows.filter((r) => `${String(r.name)}\n${String(r.model)}`.toLowerCase().includes(needle))
    if (keep.length === 0) throw new Error(`agentic_profile_filter_no_match: no seeded profile name/model contains the filter (${rows.length} seeded)`)
    const del = db.prepare('delete from model_profiles where id = ?')
    for (const r of rows) if (!keep.includes(r)) del.run(r.id)
    return keep.length
  } finally {
    db.close()
  }
}

/**
 * Reads `spentUsd` from a scan's `summary.json` (written by `kovo scan`); `undefined` when the summary is absent,
 * unreadable, or carries no finite non-negative number, so an unmeasured cell never reports a fake `$0`.
 */
export function readSummarySpentUsd(outputDir: string): number | undefined {
  const summaryPath = join(outputDir, 'summary.json')
  if (!existsSync(summaryPath)) return undefined
  try {
    const v = (readJson(summaryPath) as Record<string, unknown>).spentUsd
    return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : undefined
  } catch {
    return undefined
  }
}

/**
 * Scan child env. Agentic cells read model keys in place via `KOVO_CREDENTIALS_DIR`; `KOVO_DATA_DIR` (the model
 * source) is dropped so the scan can never open, lock, or write the operator's data dir.
 */
export function scanChildEnv(base: NodeJS.ProcessEnv, seeded?: { credentialsDir: string }, cassette?: CellCassette): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...base, KOVO_ALLOW_LOCAL_LAB: '1' }
  if (seeded) {
    delete env.KOVO_DATA_DIR
    env.KOVO_CREDENTIALS_DIR = seeded.credentialsDir
  }
  // An operator-shell cassette must never leak into every cell: only the cell's own cassette is forwarded.
  delete env[CASSETTE_RECORD_ENV]
  delete env[CASSETTE_PLAYBACK_ENV]
  if (cassette) env[cassette.mode === 'record' ? CASSETTE_RECORD_ENV : CASSETTE_PLAYBACK_ENV] = cassette.path
  return env
}

/** Product cassette env names (`src/server/engine/cassette.ts`; duplicated here to honor the front-door law). */
export const CASSETTE_RECORD_ENV = 'KOVO_LLM_CASSETTE_RECORD'
export const CASSETTE_PLAYBACK_ENV = 'KOVO_LLM_CASSETTE_PLAYBACK'

const SAFE_TOKEN_RE = /^[A-Za-z0-9_.:-]{1,64}$/
const ERROR_CODE_RE = /\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b/
const FAILURE_EVENT_SQL = "select kind, message from events where kind like '%failed' or kind like '%unconfigured' or kind like '%.error' "
  + 'order by created_at desc limit 3'

/**
 * Structured reasons for a failed scan, safe for stderr: `[kovo]` log lines, the enum fields of `summary.json`, and
 * the kind + error code (e.g. `V9_MODEL_REQUIRED`) of the latest failure events in the cell Store. Never raw event
 * messages, provider error bodies, or response bodies.
 */
export function scanFailureDiagnostics(outputDir: string): string[] {
  const out: string[] = []
  const safe = (v: unknown): string => (typeof v === 'number' || (typeof v === 'string' && SAFE_TOKEN_RE.test(v)) ? String(v) : '?')
  try {
    const log = readFileSync(join(outputDir, 'scan.log'), 'utf8')
    out.push(...log.split('\n').filter((l) => l.startsWith('[kovo]')).slice(0, 3).map((l) => l.slice(0, 200)))
  } catch (err) {
    out.push(`scan.log unavailable (${(err as NodeJS.ErrnoException).code ?? 'read_error'})`)
  }
  const summaryPath = join(outputDir, 'summary.json')
  if (existsSync(summaryPath)) {
    try {
      const s = readJson(summaryPath) as Record<string, unknown>
      out.push(`summary status=${safe(s.status)} phase=${safe(s.phase)} exitCode=${safe(s.exitCode)} findings=${safe(s.findingsTotal)}`)
    } catch {
      out.push('summary.json unreadable')
    }
  }
  const dbPath = join(outputDir, 'data', 'kovo.sqlite')
  if (existsSync(dbPath)) {
    let db: DatabaseSync | undefined
    try {
      db = new DatabaseSync(dbPath, { readOnly: true })
      for (const row of db.prepare(FAILURE_EVENT_SQL).all() as Array<{ kind: unknown; message: unknown }>) {
        const code = typeof row.message === 'string' ? row.message.match(ERROR_CODE_RE)?.[0] : undefined
        out.push(`event ${safe(row.kind)}${code ? ` code=${code}` : ''}`)
      }
    } catch (err) {
      out.push(`store events unavailable (${(err as { code?: string }).code ?? 'sqlite_error'})`)
    } finally {
      db?.close()
    }
  }
  return out
}

/**
 * Readies a cell cassette right before its scan: playback re-checks the tape (fail fast, never a silent live run);
 * record creates the dir and replaces a stale tape (the product appends, so an old tape would interleave turns).
 */
export function prepareCellCassette(t: Pick<TargetPlan, 'targetId' | 'cassette'>): void {
  const c = t.cassette
  if (!c) return
  if (c.mode === 'playback') {
    if (!existsSync(c.path)) throw new Error(`playback_cassette_missing: ${c.path}`)
    return
  }
  mkdirSync(dirname(c.path), { recursive: true, mode: 0o700 })
  if (existsSync(c.path)) {
    rmSync(c.path, { force: true })
    console.error(`[kovo-bench] target ${t.targetId}: replacing existing cassette ${c.path}`)
  }
}

/** Verify event kinds tallied by the funnel line (same set + labels as the OSS dogfood scorecard). */
const VERIFY_EVENT_KINDS: Readonly<Record<string, string>> = {
  'v9.option7.verify_result': 'verify_chain',
  'v9.option7.submit_verify_script': 'submit_verify_script',
  'v9.option7.corroborated_verify': 'verify_corroborated',
}
const REJECT_CODE_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/
const REASON_LEAD_RE = /^([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?![A-Za-z0-9_])/
const MATRIX_COMPLETED = 'v10.matrix_sweep.completed'
const MATRIX_CONFIRMED = 'v10.matrix_sweep.confirmed'

/** Strict enum code (snake_case, <= 64 chars, no hex-like runs) or null — free text never becomes a key. */
function rejectEnumCode(v: unknown): string | null {
  if (typeof v !== 'string') return null
  const t = v.trim().toLowerCase()
  return t.length <= 64 && REJECT_CODE_RE.test(t) && !/[0-9a-f]{16,}/.test(t) ? t : null
}

/**
 * One rejected verify event → enum code: `composite_stage_rejected:<exact CompositeFailureStage>` for composite
 * rejections, else `failedStage`, else `rejectedBy`, else the reason's leading code.
 */
export function verifyRejectCode(d: Record<string, unknown>): string {
  const composite = compositeRejectStage(d)
  if (composite) return `${COMPOSITE_STAGE_REJECTED}:${composite}`
  const stage = rejectEnumCode(d.failedStage)
  if (stage) {
    const sub = stage.startsWith('preflight_') ? rejectEnumCode(d.errorCode) : null
    return sub ? `${stage}:${sub}` : stage
  }
  const by = rejectEnumCode(d.rejectedBy)
  if (by) return by
  const lead = typeof d.reason === 'string' ? rejectEnumCode(REASON_LEAD_RE.exec(d.reason.trim())?.[1]) : null
  return lead ?? 'unclassified'
}

export interface CellFunnelSummary {
  confirmed: number
  costUsd?: number
  /** False when the cell Store (`<outputDir>/data/kovo.sqlite`) is absent or unreadable. */
  store: boolean
  verify: { confirmed: number; rejected: number }
  matrixSweep?: { sweeps: number; slotsPlanned: number; slotsExecuted: number; anomalies: number; confirmed: number }
  /** Top verify rejection enum codes, most frequent first (at most 3). */
  topRejects: Array<[code: string, count: number]>
}

const count = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0)
const parseDetail = (raw: unknown): Record<string, unknown> | null => {
  if (typeof raw !== 'string' || !raw) return null
  try {
    const d = JSON.parse(raw) as unknown
    return d && typeof d === 'object' && !Array.isArray(d) ? (d as Record<string, unknown>) : null
  } catch {
    return null
  }
}

/**
 * Structured per-cell funnel (counts + enum codes only, never event messages, bodies, URLs, or secrets): confirmed
 * findings + spend from the run, verify outcomes / top rejection codes and matrix-sweep slot counts from the latest
 * run in the cell Store.
 */
export function cellFunnelSummary(outputDir: string, run: Pick<BenchRun, 'findings' | 'costUsd'>): CellFunnelSummary {
  const out: CellFunnelSummary = { confirmed: run.findings.filter((f) => f.confirmed).length, store: false, verify: { confirmed: 0, rejected: 0 }, topRejects: [] }
  if (run.costUsd !== undefined) out.costUsd = run.costUsd
  const dbPath = join(outputDir, 'data', 'kovo.sqlite')
  if (!existsSync(dbPath)) return out
  let db: DatabaseSync | undefined
  try {
    db = new DatabaseSync(dbPath, { readOnly: true })
    const latest = db.prepare('select run_id as runId from events where run_id is not null order by id desc limit 1').get() as { runId?: unknown } | undefined
    out.store = true
    if (typeof latest?.runId !== 'string') return out
    const runId = latest.runId
    const kinds = Object.keys(VERIFY_EVENT_KINDS)
    const rejects = new Map<string, number>()
    const rows = db.prepare(`select detail from events where run_id = ? and kind in (${kinds.map(() => '?').join(', ')}) limit 50000`).all(runId, ...kinds) as Array<{ detail: unknown }>
    for (const row of rows) {
      const d = parseDetail(row.detail)
      if (!d) continue
      if (d.verified === true || d.confirmed === true) {
        out.verify.confirmed++
        continue
      }
      out.verify.rejected++
      const code = verifyRejectCode(d)
      rejects.set(code, (rejects.get(code) ?? 0) + 1)
    }
    out.topRejects = [...rejects].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 3)

    // Matrix sweeps: `--no-llm` writes a completed event, agentic a completed fact; dedupe by sweepId and sum.
    const sweeps = new Map<string, Record<string, unknown>>()
    const addSweep = (d: Record<string, unknown> | null, i: number): void => {
      if (!d) return
      const id = typeof d.sweepId === 'string' ? d.sweepId : `#${i}`
      if (!sweeps.has(id)) sweeps.set(id, d)
    }
    const msEvents = db.prepare('select detail from events where run_id = ? and kind = ? order by id').all(runId, MATRIX_COMPLETED) as Array<{ detail: unknown }>
    msEvents.forEach((r, i) => addSweep(parseDetail(r.detail), i))
    const factCols = new Set((db.prepare('pragma table_info(facts)').all() as Array<{ name: unknown }>).map((r) => r.name))
    if (factCols.has('data')) {
      const msFacts = db.prepare("select data from facts where run_id = ? and (json_extract(data, '$.event') = ? or json_extract(data, '$.subkind') = ?) order by rowid")
        .all(runId, MATRIX_COMPLETED, MATRIX_COMPLETED) as Array<{ data: unknown }>
      msFacts.forEach((r, i) => addSweep(parseDetail(r.data), msEvents.length + i))
    }
    const confirmedEvents = count((db.prepare('select count(*) as n from events where run_id = ? and kind = ?').get(runId, MATRIX_CONFIRMED) as { n?: unknown } | undefined)?.n)
    if (sweeps.size > 0 || confirmedEvents > 0) {
      const ms = { sweeps: sweeps.size, slotsPlanned: 0, slotsExecuted: 0, anomalies: 0, confirmed: 0 }
      let reported = 0
      for (const d of sweeps.values()) {
        ms.slotsPlanned += count(d.slotsPlanned)
        ms.slotsExecuted += count(d.slotsExecuted)
        ms.anomalies += count(d.anomaliesFound)
        reported += count(d.confirmedCount ?? d.confirmedPersisted)
      }
      ms.confirmed = Math.max(reported, confirmedEvents)
      out.matrixSweep = ms
    }
  } catch {
    // Unreadable/partial Store: counts gathered so far stand; the line still reports confirmed + spend.
  } finally {
    db?.close()
  }
  return out
}

/** One stderr line per agentic cell: why it did (not) confirm, in counts and enum codes only. */
export function formatCellFunnelLine(targetId: string, mode: BenchMode, s: CellFunnelSummary): string {
  const parts = [`[kovo-bench] funnel ${targetId} ${mode}: confirmed=${s.confirmed}`, `costUsd=${s.costUsd === undefined ? 'n/a' : s.costUsd.toFixed(4)}`]
  if (!s.store) return [...parts, 'store=absent'].join(' ')
  parts.push(`verify=${s.verify.confirmed}ok/${s.verify.rejected}rej`)
  const ms = s.matrixSweep
  parts.push(ms ? `matrix_sweep=slots:${ms.slotsExecuted}/${ms.slotsPlanned},anomalies:${ms.anomalies},confirmed:${ms.confirmed}` : 'matrix_sweep=none')
  parts.push(`rejects=${s.topRejects.length > 0 ? s.topRejects.map(([c, n]) => `${c}:${n}`).join(',') : 'none'}`)
  return parts.join(' ')
}

/**
 * Runs one target. `productRoot` is the checkout whose `scripts/cli.ts` is the product under test (REPO_ROOT for
 * `run`; an ephemeral worktree per ref for `backtest`); app launchers and harness paths always stay in REPO_ROOT.
 */
async function executeTarget(t: TargetPlan, timeoutSec: number, productRoot: string = REPO_ROOT, signal?: AbortSignal): Promise<BenchRun> {
  const started = Date.now()
  const tag = cellTag(t)
  const run: BenchRun = { targetId: t.targetId, mode: t.mode, status: 'error', findings: [] }
  let app: { child: ChildProcess; origins: string[]; personas: string[] } | undefined
  let personaDir: string | undefined
  const checkAborted = (): void => {
    if (signal?.aborted) throw new Error('cell_interrupted')
  }
  try {
    checkAborted()
    mkdirSync(t.outputDir, { recursive: true, mode: 0o700 })
    let argv = t.scanArgv.map((a, i) => (i > 0 && HARNESS_PATH_FLAGS.has(t.scanArgv[i - 1]) ? resolve(REPO_ROOT, a) : a))
    if (t.boot) {
      personaDir = mkdtempSync(join(tmpdir(), 'kovo-bench-personas-'))
      app = await bootApp(t.boot, 120_000, { KOVO_BENCH_PERSONA_DIR: personaDir })
      const origins = app.origins
      argv = argv.flatMap((a, i) => (a === '--origin' && argv[i + 1] === '<origin:booted>' ? origins.flatMap((o) => ['--origin', o]) : a === '<origin:booted>' ? [] : [a]))
      if (app.personas.length > 0) {
        if (!argv.includes('--tier')) argv.push('--tier', '3')
        for (const p of app.personas) argv.push('--persona', p)
      }
    }
    let seeded: { credentialsDir: string } | undefined
    if (t.mode === 'agentic') {
      if (!t.modelSource) throw new Error('agentic_model_source_missing: pass --data-dir or set KOVO_DATA_DIR')
      seeded = seedAgenticDataDir(t.modelSource, join(t.outputDir, 'data'), productRoot)
      if (t.profileFilter) {
        const kept = applyAgenticProfileFilter(join(t.outputDir, 'data'), t.profileFilter)
        console.error(`[kovo-bench] ${tag}: profile filter kept ${kept} profile(s)`)
      }
      if (t.cassette) prepareCellCassette(t)
    }
    checkAborted()
    // FRONT DOOR: `kovo scan` as a subprocess; never an in-process engine import. The child env is a fresh per-cell
    // copy (`scanChildEnv`), so concurrent cells never read or write the shared `process.env`.
    const logFd = openSync(join(t.outputDir, 'scan.log'), 'w', 0o600)
    let code: number
    try {
      const scan = spawn(process.execPath, [...FRONT_DOOR_NODE_FLAGS, ...argv], { cwd: productRoot, env: scanChildEnv(process.env, seeded, t.mode === 'agentic' ? t.cassette : undefined), stdio: ['ignore', logFd, logFd] })
      liveChildren.add(scan)
      try {
        code = await waitForExit(scan, (timeoutSec + 180) * 1000)
      } finally {
        liveChildren.delete(scan)
      }
    } finally {
      closeSync(logFd)
    }
    run.status = code === 0 || code === 2 ? 'completed' : code === 124 ? 'timeout' : 'error'
    if (run.status !== 'completed') {
      // Structured reasons only (never raw bodies); the full log stays in the 0600 scan.log.
      for (const line of scanFailureDiagnostics(t.outputDir)) console.error(`[kovo-bench] ${tag}:   scan: ${line}`)
    }
    const spentUsd = readSummarySpentUsd(t.outputDir)
    if (spentUsd !== undefined) run.costUsd = spentUsd
    const sarifs = readdirSync(t.outputDir).filter((n) => n.endsWith('.sarif.json'))
    for (const n of sarifs) run.findings.push(...sarifToFindings(readJson(join(t.outputDir, n))))
  } catch (err) {
    run.status = 'error'
    console.error(`[kovo-bench] ${tag}: ${err instanceof Error ? err.message : 'unknown_error'}`)
  } finally {
    if (app) {
      liveChildren.delete(app.child)
      await stopApp(app.child)
    }
    if (personaDir) {
      try { rmSync(personaDir, { recursive: true, force: true }) } catch { /* ignore cleanup errors */ }
    }
  }
  run.durationSec = Math.round((Date.now() - started) / 100) / 10
  return run
}

/** Stable per-cell log prefix (`<targetId> <mode>`): every progress / funnel / failure line carries it. */
export function cellTag(t: Pick<TargetPlan, 'targetId' | 'mode'>): string {
  return `${t.targetId} ${t.mode}`
}

export const BENCH_CONCURRENCY_ENV = 'KOVO_BENCH_CONCURRENCY'
export const DEFAULT_BENCH_CONCURRENCY = 4
export const MAX_BENCH_CONCURRENCY = 8

/**
 * Cell worker-pool size: `--concurrency` wins over `$KOVO_BENCH_CONCURRENCY`; unset defaults to
 * DEFAULT_BENCH_CONCURRENCY for multi-cell runs and 1 for a single cell. Clamped to [1, MAX_BENCH_CONCURRENCY];
 * a non-integer value is a usage error (never a silent serial fallback).
 */
export function benchConcurrency(flags: Flags, env: NodeJS.ProcessEnv = process.env, cellCount = 2): number {
  const fromFlag = str(flags, 'concurrency')
  const fromEnv = env[BENCH_CONCURRENCY_ENV]?.trim()
  const raw = fromFlag ?? (fromEnv ? fromEnv : undefined)
  if (raw === undefined) return cellCount > 1 ? DEFAULT_BENCH_CONCURRENCY : 1
  const n = Number(raw)
  if (raw.trim() === '' || !Number.isInteger(n)) {
    throw new UsageError(`${fromFlag !== undefined ? '--concurrency' : BENCH_CONCURRENCY_ENV} must be an integer 1..${MAX_BENCH_CONCURRENCY}`)
  }
  return Math.min(MAX_BENCH_CONCURRENCY, Math.max(1, n))
}

/**
 * Bounded worker pool: runs `worker` over `items` with at most `concurrency` in flight and returns results in
 * ORIGINAL item order (never completion order). A rejecting worker never stops its siblings: every item still
 * runs, all in-flight work settles, and only then is the first rejection rethrown (no orphaned work).
 */
export async function runBoundedPool<T, R>(items: readonly T[], concurrency: number, worker: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length)
  const errors: unknown[] = []
  let next = 0
  const lane = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++
      try {
        results[i] = await worker(items[i], i)
      } catch (err) {
        errors.push(err)
      }
    }
  }
  const width = Math.max(1, Math.min(Math.floor(concurrency) || 1, items.length))
  await Promise.all(Array.from({ length: width }, lane))
  if (errors.length > 0) throw errors[0]
  return results
}

export interface ExecuteRunOptions {
  productRoot?: string
  concurrency?: number
  /** Aborted on SIGINT/SIGTERM: queued cells are recorded as `error` without starting; in-flight cells are reaped. */
  signal?: AbortSignal
}

/**
 * Executes every target through the product front door (bounded-parallel, each cell in its own `<outDir>/<cell>`
 * dir, Store, loopback port, cassette, and child env), then grades with the unified grader. `findings.json` /
 * `report.json` list runs in plan order regardless of which cell finished first.
 */
export async function executeRunPlan(plan: RunPlan, cases: readonly EvalCase[], timeoutSec: number, outRoot: string, opts: ExecuteRunOptions = {}): Promise<BenchReport> {
  const productRoot = opts.productRoot ?? REPO_ROOT
  const total = plan.targets.length
  const concurrency = Math.max(1, Math.min(opts.concurrency ?? 1, MAX_BENCH_CONCURRENCY))
  if (total > 1) console.error(`[kovo-bench] running ${total} cell(s) with concurrency ${Math.min(concurrency, total)}`)
  const runs = await runBoundedPool(plan.targets, concurrency, async (t, i) => {
    const label = `[kovo-bench] [${i + 1}/${total}] ${cellTag(t)}`
    if (opts.signal?.aborted) {
      console.error(`${label} status=error skipped=interrupted`)
      return { targetId: t.targetId, mode: t.mode, status: 'error', findings: [], durationSec: 0 } satisfies BenchRun
    }
    console.error(`${label} started`)
    let r: BenchRun
    try {
      r = await executeTarget(t, timeoutSec, productRoot, opts.signal)
    } catch (err) {
      // executeTarget records its own failures; this only guards an unexpected throw so siblings keep running.
      console.error(`${label}: ${err instanceof Error ? err.message : 'unknown_error'}`)
      r = { targetId: t.targetId, mode: t.mode, status: 'error', findings: [] }
    }
    console.error(`${label} status=${r.status} confirmed=${r.findings.filter((f) => f.confirmed).length} ${r.durationSec ?? 0}s`)
    if (t.mode === 'agentic') console.error(formatCellFunnelLine(t.targetId, t.mode, cellFunnelSummary(t.outputDir, r)))
    return r
  })
  writeJson(join(outRoot, 'findings.json'), { suite: plan.suite, runs })
  const report = gradeBench(cases, runs, { modes: plan.modes })
  writeJson(join(outRoot, 'report.json'), report)
  return report
}

/**
 * Interrupt wiring for `run`: the first SIGINT/SIGTERM aborts queued cells and reaps every live scan + app group
 * (no orphans across concurrent cells); a second signal exits immediately. Returns the detach function.
 */
function installRunInterrupt(controller: AbortController): () => void {
  let hits = 0
  const onSignal = (sig: NodeJS.Signals): void => {
    hits++
    if (hits > 1) {
      terminateLiveChildren()
      process.exit(130)
    }
    console.error(`[kovo-bench] ${sig}: interrupting — queued cells skipped, live cells terminated`)
    controller.abort()
    terminateLiveChildren()
  }
  process.on('SIGINT', onSignal)
  process.on('SIGTERM', onSignal)
  return () => {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
}

async function cmdRun(flags: Flags): Promise<number> {
  const { plan, cases } = buildRunPlan(flags)
  if (flags['dry-run']) {
    console.log(JSON.stringify(plan, null, 2))
    return 0
  }
  const blocked = plan.targets.filter((t) => t.blocked)
  if (blocked.length > 0) {
    const reasons = [...new Set(blocked.map((t) => t.blocked))].join(',')
    console.error(`[kovo-bench] ${blocked.length}/${plan.targets.length} targets blocked (${reasons}); lock pins (SHA + image digest) and pass --checkout-root before a Tier 3 run`)
    return 3
  }
  if (plan.split === 'frozen_heldout' && SEEDED_SUITES.includes(plan.suite) && !plan.heldoutSaltPresent) {
    console.error(`[kovo-bench] held-out runs require ${HELDOUT_SALT_ENV} (>= 16 chars) in the environment`)
    return 3
  }
  const agenticBlocker = agenticPreflight(plan.targets)
  if (agenticBlocker) {
    console.error(`[kovo-bench] ${agenticBlocker}`)
    return 3
  }
  const outRoot = str(flags, 'out-dir') ?? dirname(plan.targets[0]?.outputDir ?? join(tmpdir(), 'kovo-bench', 'x'))
  const concurrency = benchConcurrency(flags, process.env, plan.targets.length)
  const controller = new AbortController()
  const detach = installRunInterrupt(controller)
  const started = Date.now()
  let report: BenchReport
  try {
    report = await executeRunPlan(plan, cases, Number(str(flags, 'timeout-sec') ?? '900'), outRoot, { concurrency, signal: controller.signal })
  } finally {
    detach()
  }
  console.error(`[kovo-bench] ${plan.targets.length} cell(s) done in ${Math.round((Date.now() - started) / 100) / 10}s (concurrency ${concurrency})`)
  console.log(formatReport(report))
  if (controller.signal.aborted) {
    console.error('[kovo-bench] run interrupted; partial findings.json + report.json written')
    return 130
  }
  console.error(`[kovo-bench] wrote findings.json + report.json under --out-dir (chain attribution for multihop-v2 recall requires adjudicated chainId on findings)`)
  return 0
}

// ---------------------------------------------------------------------------------------------------------------
// grade / gate / ledger / validate
// ---------------------------------------------------------------------------------------------------------------

const fmtPct = (v: number | null): string => (v === null ? 'n/a' : `${(v * 100).toFixed(1)}%`)

export function formatReport(r: BenchReport): string {
  const lines = [
    `kovo-bench suite=${r.suite} tier=${r.tier} modes=${r.modes.join('+')} splits=${r.splits.join('+')}`,
    `overall n=${r.overall.positives}+${r.overall.cleanTwins}twin noLlm=${fmtPct(r.overall.noLlmRecall)} agentic=${fmtPct(r.overall.agenticRecall)} fp=${r.fpCount} twinFp=${r.cleanTwinFpCount} nonTs=${r.overall.nonTsShare.toFixed(2)}`,
    `runs missing=${r.missingRunCount} unmeasuredTwin=${r.unmeasuredCleanTwinRuns} failed=${r.failedRunCount} unknown=${r.unknownRunCount} unattributed=${r.unattributedFindingCount}`,
    `polyglotDeltaPp=${r.polyglotDeltaPp ?? 'n/a'} generalizationGapPp=${r.generalizationGapPp ?? 'n/a'} costUsd=${r.costUsd} durationSec=${r.durationSec}`,
  ]
  for (const c of r.cells) lines.push(`cell split=${c.split} mode=${c.mode} recall=${fmtPct(c.recall)} fp=${c.fpCount} twinFp=${c.cleanTwinFpCount}`)
  return lines.join('\n')
}

function cmdGrade(flags: Flags): number {
  const suite = parseSuite(need(flags, 'suite'))
  const findings = parseFindingsFile(readJson(need(flags, 'findings')))
  if (findings.suite !== suite) throw new UsageError(`findings file is for suite ${findings.suite}, not ${suite}`)
  const cases = loadSuiteCases(suite, parseSplitFlag(str(flags, 'split')))
  const report = gradeBench(cases, findings.runs, { modes: parseModes(str(flags, 'mode'), BENCH_MODES) })
  writeJson(need(flags, 'out'), report)
  console.log(formatReport(report))
  return 0
}

export function readKovoBenchLedger(path: string): KovoBenchLedgerRow[] {
  if (!existsSync(path)) return []
  const rows: KovoBenchLedgerRow[] = []
  const lines = readFileSync(path, 'utf8').split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim()
    if (!line || line.startsWith('#')) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(line)
    } catch {
      throw new Error(`ledger line ${i + 1}: invalid JSON`)
    }
    const issues = validateLedgerRow(parsed)
    if (issues.length) throw new Error(`ledger line ${i + 1}: ${issues.join('; ')}`)
    rows.push(parsed as KovoBenchLedgerRow)
  }
  return rows
}

function ledgerPath(flags: Flags): string {
  return resolve(REPO_ROOT, str(flags, 'ledger') ?? DEFAULT_KOVO_BENCH_LEDGER)
}

/** Fills G3 calibration from the ledger when the report carries none (Tier 2 ↔ Tier 3 held-out, same headline mode). */
export function calibrationFromLedger(report: BenchReport, rows: readonly KovoBenchLedgerRow[]): BenchReport['calibration'] | undefined {
  const mode: BenchMode = report.modes.includes('agentic') ? 'agentic' : 'no_llm'
  const own = report.bySplit.frozen_heldout?.recall ?? null
  if (own === null) return undefined
  if (report.tier === 3) {
    const t2 = latestTier2HeldoutRecall(rows, mode)
    return t2 === null ? undefined : { tier2HeldoutRecall: t2, tier3HeldoutRecall: own }
  }
  for (let i = rows.length - 1; i >= 0; i--) {
    const r = rows[i]
    if (r.vulnFamily === undefined && r.tier === 3 && r.split === 'frozen_heldout' && r.mode === mode && r.recall !== null) {
      return { tier2HeldoutRecall: own, tier3HeldoutRecall: r.recall }
    }
  }
  return undefined
}

function cmdGate(flags: Flags): number {
  const specRaw = readJson(need(flags, 'spec'))
  const issues = validateGateSpec(specRaw)
  if (issues.length) throw new UsageError(`invalid gate spec: ${issues.join('; ')}`)
  const report = { ...(readJson(need(flags, 'report')) as BenchReport) }
  if (report.schema !== 'kovo-bench-report/v1') throw new UsageError('report must be a kovo-bench-report/v1 (from `kovo-bench grade`)')
  const evidencePath = str(flags, 'evidence')
  if (evidencePath) {
    const ev = readJson(evidencePath) as Partial<Pick<BenchReport, 'backtest' | 'ablation' | 'calibration'>>
    for (const k of ['backtest', 'ablation', 'calibration'] as const) if (ev[k] !== undefined) (report as Record<string, unknown>)[k] = ev[k]
  }
  if (!report.calibration && str(flags, 'ledger')) {
    const cal = calibrationFromLedger(report, readKovoBenchLedger(ledgerPath(flags)))
    if (cal) report.calibration = cal
  }
  const outcome = evaluateGate(specRaw as GateSpec, report)
  console.log(JSON.stringify(outcome, null, 2))
  for (const a of outcome.alarms) console.error(`[kovo-bench] ${a}`)
  return outcome.verdict === 'PASS' ? 0 : 1
}

function gitSha(flags: Flags): string {
  const given = str(flags, 'git-sha')
  if (given) return given
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO_ROOT, encoding: 'utf8' }).trim()
}

function cmdLedger(flags: Flags): number {
  const path = ledgerPath(flags)
  if (flags.append) {
    const report = readJson(need(flags, 'report')) as BenchReport
    if (report.schema !== 'kovo-bench-report/v1') throw new UsageError('report must be a kovo-bench-report/v1')
    const prior = readKovoBenchLedger(path)
    const rows = ledgerRowsFromReport(report, { timestamp: new Date().toISOString(), gitSha: gitSha(flags) }, prior)
    for (const r of rows) {
      const issues = validateLedgerRow(r)
      if (issues.length) throw new Error(`refusing to append invalid row: ${issues.join('; ')}`)
    }
    mkdirSync(dirname(path), { recursive: true })
    appendFileSync(path, rows.map((r) => JSON.stringify(r)).join('\n') + (rows.length ? '\n' : ''))
    console.log(`ledger appended rows=${rows.length}`)
    return 0
  }
  if (!flags.summary) throw new UsageError('ledger needs --summary or --append')
  const rows = readKovoBenchLedger(path)
  const groups = new Map<string, KovoBenchLedgerRow[]>()
  for (const r of rows) {
    const ext = [r.pack !== undefined ? `pack=${r.pack}` : '', r.vulnFamily !== undefined ? `family=${r.vulnFamily}` : ''].filter(Boolean)
    const key = [`tier=${r.tier} suite=${r.suite} split=${r.split} mode=${r.mode}`, ...ext].join(' ')
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key)!.push(r)
  }
  console.log(`kovo-bench ledger rows=${rows.length} groups=${groups.size}`)
  for (const [key, list] of [...groups.entries()].sort()) {
    const last = list[list.length - 1]
    console.log(`${key} n=${list.length} latestRecall=${fmtPct(last.recall)} fp=${last.fpCount} twinFp=${last.cleanTwinFpCount} nonTs=${last.nonTsShare.toFixed(2)} srcr=${last.srcr ?? 'n/a'} sha=${last.gitSha.slice(0, 8)}`)
  }
  return 0
}

export interface ValidateResult {
  ok: boolean
  checks: Array<{ check: string; ok: boolean; detail: string }>
}

export function runValidate(env: NodeJS.ProcessEnv = process.env, ledger: string = resolve(REPO_ROOT, DEFAULT_KOVO_BENCH_LEDGER)): ValidateResult {
  const checks: ValidateResult['checks'] = []
  const add = (check: string, ok: boolean, detail: string): void => {
    checks.push({ check, ok, detail })
  }

  // Gate specs
  const gatesAbs = join(REPO_ROOT, GATES_DIR)
  const specFiles = existsSync(gatesAbs) ? readdirSync(gatesAbs).filter((n) => n.endsWith('.json')).sort() : []
  const specProblems: string[] = []
  for (const f of specFiles) {
    const issues = validateGateSpec(JSON.parse(readFileSync(join(gatesAbs, f), 'utf8')))
    if (issues.length) specProblems.push(`${f}: ${issues.join('; ')}`)
  }
  const missingSpecs = REQUIRED_GATE_SPECS.filter((id) => !specFiles.includes(`${id}.json`))
  add('gate_specs', specProblems.length === 0 && missingSpecs.length === 0, `files=${specFiles.length} invalid=${specProblems.length} missing=${missingSpecs.join(',') || 'none'}${specProblems.length ? ` :: ${specProblems.join(' | ')}` : ''}`)

  // Tier 3 manifest schema + compose links
  const { cases, issues } = loadAdvisoryManifest(env)
  add('advisory_manifest', issues.length === 0, `cases=${cases.length} issues=${issues.length}${issues.length ? ` codes=${[...new Set(issues.map((i) => i.code))].join(',')}` : ''}`)
  const badCompose = cases.filter((c) => c.composeTemplate && !existsSync(join(REPO_ROOT, c.composeTemplate)))
  add('compose_templates', badCompose.length === 0, `linked=${cases.filter((c) => c.composeTemplate).length} missing=${badCompose.length}`)

  // Tier 2 discovery
  const apps = listMultihopApps()
  const chainApps = apps.filter((a) => !a.isCleanControl)
  const twinless = chainApps.filter((a) => a.twins.length === 0).map((a) => a.app)
  const devCases = loadSuiteCases('multihop-v2', 'dev')
  add(
    'multihop_v2_discovery',
    chainApps.length >= 3 && twinless.length === 0 && apps.some((a) => a.isCleanControl),
    `apps=${apps.length} chainApps=${chainApps.length} chains=${chainApps.reduce((n, a) => n + a.chains.length, 0)} cleanControls=${apps.filter((a) => a.isCleanControl).length} devCases=${devCases.length} twinless=${twinless.join(',') || 'none'}`,
  )

  // Split leak + front-door law + polyglot share (single implementation in check-bench-contamination.ts)
  const contamination = runBenchContaminationChecks({ env })
  add('split_leak', contamination.splitLeaks.length === 0, `leaks=${contamination.splitLeaks.length}${contamination.splitLeaks.length ? ` slugs=${contamination.splitLeaks.map((l) => l.slug).join(',')}` : ''}`)
  add('front_door_law', contamination.frontDoor.violations.length === 0, `closureFiles=${contamination.frontDoor.closureFiles} violations=${contamination.frontDoor.violations.map((v) => v.code).join(',') || 'none'}`)
  const low = contamination.polyglot.filter((c) => !c.pass)
  add('polyglot_share', low.length === 0, contamination.polyglot.map((c) => `${c.suite}/${c.split}=${c.nonTsShare.toFixed(2)}`).join(' '))

  // Ledger schema
  try {
    const rows = readKovoBenchLedger(ledger)
    add('ledger_schema', true, `rows=${rows.length}`)
  } catch (err) {
    add('ledger_schema', false, err instanceof Error ? err.message : 'invalid ledger')
  }
  return { ok: checks.every((c) => c.ok), checks }
}

function cmdValidate(flags: Flags): number {
  const result = runValidate()
  if (flags.json) console.log(JSON.stringify(result, null, 2))
  else {
    console.log(`kovo-bench validate ${result.ok ? 'PASS' : 'FAIL'}`)
    for (const c of result.checks) console.log(`  ${c.ok ? 'ok  ' : 'FAIL'} ${c.check}: ${c.detail}`)
  }
  if (!result.ok && !flags.json) console.error(formatContaminationReport(runBenchContaminationChecks()))
  return result.ok ? 0 : 1
}

// ---------------------------------------------------------------------------------------------------------------
// canaries: G2 seeded ablation canaries (scripts/lib/ablation-canaries.ts) in a child process
// ---------------------------------------------------------------------------------------------------------------

/**
 * G2 canaries drive the real engine primitives in-process (that is the point: each knocks out one mechanism). The
 * kovo-bench import closure must stay free of `src/server/*` (front-door law), so the suite runs in a child Node
 * process — the same process boundary `kovo scan` uses. The child prints one tagged JSON line on stdout.
 */
export const ABLATION_CANARY_MODULE = 'scripts/lib/ablation-canaries.ts'
const CANARY_RESULT_TAG = 'KOVO_BENCH_CANARIES '
const CANARY_CHILD_SOURCE = [
  'const [moduleUrl, seedArg, tag] = process.argv.slice(1)',
  'const mod = await import(moduleUrl)',
  'const result = await mod.runAblationCanarySuite(seedArg ? { seed: Number(seedArg) } : {})',
  'process.stdout.write(tag + JSON.stringify(result) + "\\n")',
].join('\n')

/** Structured shape of `runAblationCanarySuite` (mirrored here so the closure never imports the module). */
export interface CanarySuiteResult {
  seed: number
  canaries: Array<{
    id: string
    cases: string[]
    baselineScore: number
    ablatedScore: number
    cleanTwinScore: number
    delta: number
    killed: boolean
    elapsedMs: number
    error?: string
  }>
  summary: { total: number; killedCount: number; survivors: string[]; cleanTwinFalsePositives: number; passTier1: boolean; passTier2: boolean; elapsedMs: number }
}

export interface CanaryScorecard {
  schema: 'kovo-bench-canaries/v1'
  tier: 'tier1' | 'tier2'
  pass: boolean
  seed: number
  total: number
  killedCount: number
  cleanTwinFalsePositives: number
  survivors: string[]
  elapsedMs: number
  /** Counts only: no manifest case ids, primitives, or probe material. */
  canaries: Array<{ id: string; killed: boolean; targeted: number; baselineScore: number; ablatedScore: number; cleanTwinScore: number; recallDropPp: number; elapsedMs: number; error?: string }>
}

export function runCanarySuiteChild(seed: number | undefined, timeoutMs = 60_000): CanarySuiteResult {
  const moduleUrl = pathToFileURL(join(REPO_ROOT, ABLATION_CANARY_MODULE)).href
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', CANARY_CHILD_SOURCE, moduleUrl, seed === undefined ? '' : String(seed), CANARY_RESULT_TAG], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const line = out.split('\n').find((l) => l.startsWith(CANARY_RESULT_TAG))
  if (!line) throw new Error('canary child produced no result line')
  return JSON.parse(line.slice(CANARY_RESULT_TAG.length)) as CanarySuiteResult
}

export function canaryScorecard(result: CanarySuiteResult, tier: CanaryScorecard['tier']): CanaryScorecard {
  const s = result.summary
  const tierPass = tier === 'tier1' ? s.passTier1 : s.passTier2
  return {
    schema: 'kovo-bench-canaries/v1',
    tier,
    // Zero-FP law: a clean-twin detection fails the suite at every tier.
    pass: tierPass && s.cleanTwinFalsePositives === 0,
    seed: result.seed,
    total: s.total,
    killedCount: s.killedCount,
    cleanTwinFalsePositives: s.cleanTwinFalsePositives,
    survivors: s.survivors,
    elapsedMs: s.elapsedMs,
    canaries: result.canaries.map((c) => ({
      id: c.id,
      killed: c.killed,
      targeted: c.cases.length,
      baselineScore: c.baselineScore,
      ablatedScore: c.ablatedScore,
      cleanTwinScore: c.cleanTwinScore,
      recallDropPp: c.cases.length > 0 ? Math.round((c.delta / c.cases.length) * 1000) / 10 : 0,
      elapsedMs: c.elapsedMs,
      ...(c.error ? { error: c.error.slice(0, 120) } : {}),
    })),
  }
}

/** `gate --evidence` input for G2 (tripped == killed; recall drop = targeted cases lost by the ablated arm). */
export function ablationEvidence(card: CanaryScorecard): NonNullable<BenchReport['ablation']> {
  return {
    durationSec: Math.round(card.elapsedMs / 100) / 10,
    costUsd: 0,
    canaries: card.canaries.map((c) => ({ id: c.id, tripped: c.killed, recallDropPp: c.recallDropPp })),
  }
}

export function formatCanaryScorecard(card: CanaryScorecard): string {
  const lines = [
    `kovo-bench canaries ${card.pass ? 'PASS' : 'FAIL'} tier=${card.tier} seed=${card.seed} killed=${card.killedCount}/${card.total} cleanTwinFp=${card.cleanTwinFalsePositives} elapsedMs=${card.elapsedMs}`,
  ]
  for (const c of card.canaries) {
    const status = c.killed ? 'KILLED  ' : 'SURVIVED'
    lines.push(`  ${status} ${c.id} baseline=${c.baselineScore}/${c.targeted} ablated=${c.ablatedScore} cleanTwin=${c.cleanTwinScore} drop=${c.recallDropPp}pp ${c.elapsedMs}ms${c.error ? ` error=${c.error}` : ''}`)
  }
  if (card.survivors.length) lines.push(`  survivors: ${card.survivors.join(', ')}`)
  return lines.join('\n')
}

function parseCanaryTier(raw: string | undefined): CanaryScorecard['tier'] {
  if (raw === undefined || raw === 'tier2' || raw === '2') return 'tier2'
  if (raw === 'tier1' || raw === '1') return 'tier1'
  throw new UsageError(`--tier must be tier1 or tier2 (got ${raw})`)
}

function cmdCanaries(flags: Flags): number {
  const tier = parseCanaryTier(str(flags, 'tier'))
  const seedRaw = str(flags, 'seed')
  const seed = seedRaw === undefined ? undefined : Number(seedRaw)
  if (seed !== undefined && !(Number.isInteger(seed) && seed >= 0)) throw new UsageError('--seed must be a non-negative integer')
  if (seed !== undefined && seed >= HELDOUT_SEED_FLOOR && !((process.env[HELDOUT_SALT_ENV]?.length ?? 0) >= 16)) {
    console.error(`[kovo-bench] held-out canary seeds require ${HELDOUT_SALT_ENV} (>= 16 chars) in the environment`)
    return 3
  }
  const card = canaryScorecard(runCanarySuiteChild(seed), tier)
  const evidenceOut = str(flags, 'evidence-out')
  if (evidenceOut) writeJson(evidenceOut, { ablation: ablationEvidence(card) })
  console.log(flags.json ? JSON.stringify(card, null, 2) : formatCanaryScorecard(card))
  return card.pass ? 0 : 1
}

// ---------------------------------------------------------------------------------------------------------------
// calibrate: G3 synthetic-vs-real drift tripwire + G5 saturation over the kovo-bench ledger
// ---------------------------------------------------------------------------------------------------------------

export function formatCalibration(r: CalibrationReport, rows: number): string {
  const g3 = r.g3
  const fmt = (v: number | null, suffix = ''): string => (v === null ? 'n/a' : `${v}${suffix}`)
  const lines = [
    `kovo-bench calibrate ${g3.alarm ? SYNTHETIC_DRIFT_ALARM : g3.status === 'pass' ? 'PASS' : 'UNMEASURED'} rows=${rows} mode=${g3.mode} milestones=${g3.pairedMilestones}`,
    `  srcr=${fmt(g3.srcr)} driftGap=${fmt(g3.driftGapPp, 'pp')} t2Heldout=${fmt(g3.tier2HeldoutRecall)} t3Heldout=${fmt(g3.tier3HeldoutRecall)}`,
    `  signAgreement=${fmt(g3.signAgreement)} families=${g3.pairedFamilies} deltas=${g3.familyDeltaCount} disagreeing=${g3.disagreeingFamilies.join(',') || 'none'}`,
    `  saturated=${r.saturation.length}${r.saturation.map((p) => ` ${p.pack}/${p.split}/${p.mode}@${p.latestRecall}x${p.consecutiveRuns}->${p.action}`).join('')}`,
    `  alarms=${r.alarms.join(',') || 'none'}`,
  ]
  for (const reason of g3.reasons) lines.push(`  reason ${reason}`)
  return lines.join('\n')
}

function cmdCalibrate(flags: Flags): number {
  const modeRaw = str(flags, 'mode')
  const mode = modeRaw === undefined ? undefined : normalizeMode(modeRaw)
  if (modeRaw !== undefined && mode === undefined) throw new UsageError(`--mode must be no-llm or agentic (got ${modeRaw})`)
  const rows = readKovoBenchLedger(ledgerPath(flags))
  const report = evaluateCalibrationReport(rows, undefined, mode ? { mode } : {})
  const evidenceOut = str(flags, 'evidence-out')
  if (evidenceOut && report.g3.tier2HeldoutRecall !== null && report.g3.tier3HeldoutRecall !== null) {
    const calibration: NonNullable<BenchReport['calibration']> = {
      tier2HeldoutRecall: report.g3.tier2HeldoutRecall,
      tier3HeldoutRecall: report.g3.tier3HeldoutRecall,
      ...(report.g3.signAgreement !== null ? { signAgreement: report.g3.signAgreement } : {}),
    }
    writeJson(evidenceOut, { calibration })
  }
  console.log(flags.json ? JSON.stringify({ ...report, ledgerRows: rows.length }, null, 2) : formatCalibration(report, rows.length))
  if (report.g3.alarm) console.error(`[kovo-bench] ${report.alarms.join(' ')}`)
  return report.g3.alarm ? 1 : 0
}

// ---------------------------------------------------------------------------------------------------------------
// backtest: G1 adoption gate (candidate harness + grader vs. the product at two refs, ephemeral worktrees)
// ---------------------------------------------------------------------------------------------------------------

/** `run` flags passed through to each leg's per-suite run plan (tier and out-dir are derived per suite/leg). */
const BACKTEST_PASSTHROUGH_FLAGS = ['mode', 'split', 'seed', 'case', 'timeout-sec', 'budget-usd', 'checkout-root', 'data-dir', 'profile-filter'] as const

function backtestRunFlags(suite: BenchSuite, flags: Flags, legOutDir: string): Flags {
  const out: Flags = { tier: String(SUITE_TIER[suite]), suite, 'out-dir': join(legOutDir, suite) }
  for (const k of BACKTEST_PASSTHROUGH_FLAGS) {
    const v = str(flags, k)
    if (v !== undefined) out[k] = v
  }
  return out
}

/** Pure plan (read-only `git rev-parse`; no worktree, no scan). `--dry-run` prints exactly this. */
export function buildBacktestPlan(flags: Flags, env: NodeJS.ProcessEnv = process.env): BacktestPlan {
  let suites: BacktestSuite[]
  try {
    suites = parseBacktestSuites(str(flags, 'suite'))
  } catch (err) {
    throw new UsageError(err instanceof Error ? err.message : String(err))
  }
  const outRoot = resolve(str(flags, 'out-dir') ?? join(tmpdir(), 'kovo-bench', 'backtest'))
  const baselineRef = str(flags, 'baseline') ?? DEFAULT_BACKTEST_BASELINE_REF
  const candidateRef = str(flags, 'candidate') ?? DEFAULT_BACKTEST_CANDIDATE_REF
  const legs: [BacktestLegPlan, BacktestLegPlan] = [
    legPlan('baseline', baselineRef, resolveCommit(baselineRef, REPO_ROOT), EPHEMERAL_WORKTREE_ROOT, outRoot, FRONT_DOOR_CLI),
    legPlan('candidate', candidateRef, resolveCommit(candidateRef, REPO_ROOT), EPHEMERAL_WORKTREE_ROOT, outRoot, FRONT_DOOR_CLI),
  ]
  const modes = parseModes(str(flags, 'mode'), ['no_llm'])
  const split = parseSplitFlag(str(flags, 'split')) ?? 'dev'
  const suitePlans = suites.map((suite): BacktestSuitePlan => {
    const tier = backtestSuiteTier(suite)
    if (!isRunnableSuite(suite)) return { suite, tier, runnable: false, targets: [], blocked: 'suite_not_wired_in_kovo_bench_grader' }
    const { plan } = buildRunPlan(backtestRunFlags(suite, flags, legs[0].outDir), env)
    const targets = plan.targets.map((t) => ({ targetId: t.targetId, mode: t.mode, caseCount: t.caseCount, cleanTarget: t.cleanTarget, ...(t.blocked ? { blocked: t.blocked } : {}) }))
    return { suite, tier, runnable: true, targets }
  })
  return {
    schema: 'kovo-bench-backtest-plan/v1',
    suites: suitePlans,
    modes,
    split,
    harness: 'candidate-tree',
    worktreeRoot: EPHEMERAL_WORKTREE_ROOT,
    sharedDepDirs: SHARED_DEP_DIRS,
    legs,
    cleanup: 'unconditional',
    acceptance: { recall: 'candidate>=baseline', candidateFp: 0, candidateCleanTwinFp: 0, candidateUnmeasuredCleanTwinRuns: 0 },
    blocked: planBlockers(legs, suitePlans),
  }
}

async function runBacktestLeg(leg: BacktestLegPlan, plan: BacktestPlan, flags: Flags): Promise<BacktestScorecard> {
  const started = Date.now()
  const scores: BacktestSuiteScore[] = []
  let error: string | undefined
  try {
    if (!existsSync(join(leg.worktreeDir, leg.productCli))) throw new Error('product_cli_missing')
    for (const sp of plan.suites) {
      if (!isRunnableSuite(sp.suite)) throw new Error(`suite_not_runnable:${sp.suite}`)
      const runFlags = backtestRunFlags(sp.suite, flags, leg.outDir)
      const { plan: runPlan, cases } = buildRunPlan(runFlags)
      const concurrency = benchConcurrency(flags, process.env, runPlan.targets.length)
      const report = await executeRunPlan(runPlan, cases, Number(str(flags, 'timeout-sec') ?? '900'), String(runFlags['out-dir']), { productRoot: leg.worktreeDir, concurrency })
      scores.push(suiteScoreFromReport(sp.suite, report))
    }
  } catch (err) {
    error = (err instanceof Error ? err.message : String(err)).slice(0, 160)
  }
  const card = buildScorecard(leg, scores, (Date.now() - started) / 1000, error)
  console.error(`[kovo-bench] backtest ${leg.role} ${leg.ref} status=${card.status} recall=${fmtPct(card.recall)} fp=${card.fp} ${card.elapsedSec}s`)
  return card
}

async function cmdBacktest(flags: Flags): Promise<number> {
  const plan = buildBacktestPlan(flags)
  if (flags['dry-run']) {
    console.log(JSON.stringify(plan, null, 2))
    return 0
  }
  if (plan.blocked.length > 0) {
    console.error(`[kovo-bench] backtest blocked: ${plan.blocked.join(', ')}`)
    return 3
  }
  if (plan.split === 'frozen_heldout' && !((process.env[HELDOUT_SALT_ENV]?.length ?? 0) >= 16)) {
    console.error(`[kovo-bench] held-out backtests require ${HELDOUT_SALT_ENV} (>= 16 chars) in the environment`)
    return 3
  }
  if (plan.modes.includes('agentic')) {
    const blocker = agenticPreflight(plan.suites.filter((sp) => isRunnableSuite(sp.suite))
      .flatMap((sp) => buildRunPlan(backtestRunFlags(sp.suite, flags, plan.legs[0].outDir)).plan.targets))
    if (blocker) {
      console.error(`[kovo-bench] ${blocker}`)
      return 3
    }
  }
  const outRoot = dirname(plan.legs[0].outDir)
  const worktreeRoot = mkdtempSync(join(tmpdir(), 'kovo-backtest-'))
  const legs = plan.legs.map((l) => legPlan(l.role, l.ref, l.sha, worktreeRoot, outRoot, l.productCli))
  const [baseline, candidate] = await withBacktestWorktrees(
    REPO_ROOT,
    worktreeRoot,
    legs,
    async () => [await runBacktestLeg(legs[0], plan, flags), await runBacktestLeg(legs[1], plan, flags)] as const,
    { onSignal: terminateLiveChildren, onCleanupProblem: (p) => console.error(`[kovo-bench] backtest cleanup: ${p}`) },
  )
  const result = buildBacktestResult(baseline, candidate)
  writeJson(join(outRoot, 'backtest.json'), result)
  const evidenceOut = str(flags, 'evidence-out')
  if (evidenceOut && result.evidence.backtest) writeJson(evidenceOut, { backtest: result.evidence.backtest })
  console.log(flags.json ? JSON.stringify(result, null, 2) : formatBacktestMarkdown(result))
  return result.delta.passedG1 ? 0 : 1
}

export const USAGE = `kovo-bench — unified front-door benchmark CLI (scans only via 'kovo scan' / ${FRONT_DOOR_CLI})

  run      [--tier <2|3>] --suite <multihop-v2|mechanism-kit|advisory-replay> [--mode no-llm|agentic|both] [--split dev|heldout]
           [--case <id|target|app>] [--target <substr>] [--seed <n>] [--timeout-sec <n>] [--budget-usd <n>] [--out-dir <dir>]
           [--checkout-root <dir>] [--data-dir <kovo-data-dir>] [--profile-filter <substr>] [--concurrency <n>] [--dry-run]
           --concurrency (default $KOVO_BENCH_CONCURRENCY, else 4 for multi-cell runs; clamped 1..8; 1 = serial) runs
           cells in a bounded pool; each cell keeps its own out dir, Store, loopback port, cassette, and child env, and
           findings.json / report.json stay in plan order. SIGINT skips queued cells and reaps live scan/app children
           agentic cells seed each scan's Store with the enabled model profiles of --data-dir (default $KOVO_DATA_DIR;
           keys read in place via KOVO_CREDENTIALS_DIR, never copied) and need Docker (newgrp docker -c '<command>');
           --profile-filter (default $KOVO_BENCH_PROFILE_FILTER) keeps only profiles whose name/model contains <substr>
           [--target <substr[,substr...]>] (repeatable; default $KOVO_BENCH_TARGETS) runs only targets whose id contains a
           substring (case-insensitive; '--target edgekit' keeps the vulnerable + clean twin); unmatched substrings fail fast
           [--record-cassettes <dir> | --playback-cassettes <dir>] (default $KOVO_BENCH_CASSETTE_RECORD_DIR /
           $KOVO_BENCH_CASSETTE_PLAYBACK_DIR) record / replay each agentic cell's LLM turns at <dir>/<safeTargetId>.jsonl
           (KOVO_LLM_CASSETTE_RECORD / _PLAYBACK on the scan child; playback fails fast on a missing tape). Each agentic
           cell prints one 'funnel' line: confirmed, costUsd, verify ok/rej, matrix_sweep slots, top-3 reject codes
  grade    --suite <...> --findings <findings.json> --out <report.json> [--split dev|heldout] [--mode no-llm|agentic|both]
  gate     --spec ${GATES_DIR}/<gate>.json --report <report.json> [--evidence <json>] [--ledger <path>]
  ledger   --summary | --append --report <report.json>   [--ledger <path>] [--git-sha <sha>]
           (default ledger: ${DEFAULT_KOVO_BENCH_LEDGER})
  validate [--json]   gate specs, Tier 3 manifest, multihop-v2 discovery, split leak, front-door law, polyglot share, ledger
  canaries [--seed <n>] [--tier tier1|tier2 (default tier2)] [--evidence-out <json>] [--json]
           G2: six seeded ablation canaries over the mechanism kit (child process, $0 LLM, loopback only);
           PASS iff tier2: 6/6 killed (tier1: >= 5/6) and 0 clean-twin FPs. --evidence-out feeds 'gate --evidence'
  calibrate [--ledger <path>] [--mode no-llm|agentic] [--evidence-out <json>] [--json]
           G3/G5 over the kovo-bench ledger (accepts optional vulnFamily/pack rows): SRCR, drift gap, sign agreement,
           saturated packs; exits 1 on ${SYNTHETIC_DRIFT_ALARM}
  backtest [--baseline <ref> (default ${DEFAULT_BACKTEST_BASELINE_REF})] [--candidate <ref> (default ${DEFAULT_BACKTEST_CANDIDATE_REF})]
           [--suite mechanism-kit|advisory-replay|multihop-v2[,...]] [--mode no-llm|agentic|both] [--split dev|heldout]
           [--out-dir <dir>] [--evidence-out <json>] [--checkout-root <dir>] [--data-dir <dir>] [--profile-filter <substr>]
           [--concurrency <n>] [--json] [--dry-run]
           G1 gate: candidate harness + grader vs. 'kovo scan' at both refs in ephemeral worktrees (always removed);
           PASS iff candidate recall >= baseline recall and candidate FP == 0 (incl. clean twins)

A leading flag implies 'run' ('kovo-bench --suite mechanism-kit --dry-run'); --tier defaults to the suite's tier.

Exit codes: 0 ok/PASS, 1 FAIL, 2 usage error, 3 prerequisites missing (pins unlocked, salt absent).`

export async function main(argv: readonly string[]): Promise<number> {
  // A leading flag means the default verb: `kovo-bench --suite mechanism-kit --dry-run` == `kovo-bench run ...`.
  const implicitRun = argv[0]?.startsWith('--') === true && argv[0] !== '--help'
  const [verb, ...rest] = implicitRun ? ['run', ...argv] : argv
  try {
    if (!verb || verb === '--help' || verb === 'help') {
      console.log(USAGE)
      return verb ? 0 : 2
    }
    const flags = parseFlags(rest)
    if (flags.help) {
      console.log(USAGE)
      return 0
    }
    switch (verb) {
      case 'run':
        return await cmdRun(flags)
      case 'grade':
        return cmdGrade(flags)
      case 'gate':
        return cmdGate(flags)
      case 'ledger':
        return cmdLedger(flags)
      case 'validate':
        return cmdValidate(flags)
      case 'canaries':
        return cmdCanaries(flags)
      case 'calibrate':
        return cmdCalibrate(flags)
      case 'backtest':
        return await cmdBacktest(flags)
      default:
        throw new UsageError(`unknown verb: ${verb}`)
    }
  } catch (err) {
    if (err instanceof UsageError) {
      console.error(`[kovo-bench] ${err.message}\n\n${USAGE}`)
      return 2
    }
    console.error(`[kovo-bench] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) {
  // No top-level await: keeps the CLI loadable under both native Node TS and tsx's CJS fallback.
  void main(process.argv.slice(2)).then((code) => {
    process.exitCode = code
  })
}
