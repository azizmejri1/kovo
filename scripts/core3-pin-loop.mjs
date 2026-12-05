#!/usr/bin/env node
/**
 * core3-pin-loop: fast (~2-3 min) single-target surgical inner loop (AGENTS.md *Fast inner loop*).
 * Usage: see `USAGE`. Per target (repeatable / comma-separated `name[:clean|:vuln][=url]`): warm or
 * reset it via the warm OSS farm (`KOVO_WARM_FARM`; skipped for `=url` targets), run
 * `kovo-bench run --suite mechanism-kit --mode agentic` (`KOVO_PIN_LOOP_BENCH` overrides the command)
 * with per-target cassette dirs, then read reject tuples via `scripts/kovo-why.ts --json` from the
 * run's kept `kovo.sqlite`. Duration (+60s grace) and budget are enforced host-side.
 * Prints a secret-free scorecard per target: `{ target, variant, confirmed, leads, verifyRejected,
 * turnsUsed, durableTranscriptTurns, costUsd, elapsedSec, topRejectTuples, status, failures }`.
 * Exit 0 iff every target ran cleanly and every clean twin reports `confirmed === 0` (unknown counts
 * fail closed); 1 gate failure; 2 usage error.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const SCHEMA = 'kovo.core3-pin-loop/v1'
export const USAGE_EXIT_CODE = 2
export const GATE_FAIL_EXIT_CODE = 1
export const DEFAULT_DURATION_MIN = 3
export const DEFAULT_BUDGET_USD = 1.5
export const GRACE_SEC = 60
export const TOP_TUPLES = 5
const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
export const DEFAULT_FARM = join(REPO_ROOT, 'foundry/scripts/warm-oss-farm.sh')
export const USAGE = `Usage: node scripts/core3-pin-loop.mjs --target <name[:clean|:vuln][=url]>...
  [--duration-min ${DEFAULT_DURATION_MIN}] [--budget-usd ${DEFAULT_BUDGET_USD}] [--record-cassettes <dir>]
  [--playback-cassettes <dir>] [--reset] [--out <json>] [--dry-run]`
const METRICS = ['confirmed', 'leads', 'verifyRejected', 'turnsUsed', 'durableTranscriptTurns']
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
const CODE_RE = /^[A-Za-z0-9_.:{}/ -]{1,120}$/
const URLISH_RE = /\/\/|@|\.(?:com|net|org|io|dev|app|test|local)\b/i
const VARIANTS = { vuln: 'vulnerable', vulnerable: 'vulnerable', clean: 'clean', twin: 'clean' }

export class PinLoopUsageError extends Error {
  constructor(message) {
    super(message)
    this.name = 'PinLoopUsageError'
  }
}

/** `name[:variant][=url]` -> `{ name, variant, url }` (variant defaults to `vulnerable`). */
export function parseTargetSpec(raw) {
  const eq = raw.indexOf('=')
  const head = eq >= 0 ? raw.slice(0, eq) : raw
  const url = eq >= 0 ? raw.slice(eq + 1) : null
  const [name = '', variantRaw = 'vuln', extra] = head.split(':')
  const variant = Object.hasOwn(VARIANTS, variantRaw) ? VARIANTS[variantRaw] : undefined
  if (!NAME_RE.test(name) || !variant || extra !== undefined) {
    throw new PinLoopUsageError(`bad --target "${head}" (want name[:clean|:vuln][=url])`)
  }
  if (url !== null && !/^https?:\/\/[^\s]+$/.test(url)) {
    throw new PinLoopUsageError(`bad target url for "${name}"`)
  }
  return { name, variant, url }
}

function positiveNumber(flag, raw) {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0)
    throw new PinLoopUsageError(`${flag} must be a positive number`)
  return n
}

export function parseArgs(argv) {
  const opts = { targets: [], durationMin: DEFAULT_DURATION_MIN, budgetUsd: DEFAULT_BUDGET_USD }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const value = () => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--'))
        throw new PinLoopUsageError(`${a} requires a value`)
      return v
    }
    if (a === '-h' || a === '--help') opts.help = true
    else if (a === '--dry-run') opts.dryRun = true
    else if (a === '--reset') opts.reset = true
    else if (a === '--target') {
      for (const part of value().split(',').filter(Boolean))
        opts.targets.push(parseTargetSpec(part))
    } else if (a === '--duration-min') opts.durationMin = positiveNumber(a, value())
    else if (a === '--budget-usd') opts.budgetUsd = positiveNumber(a, value())
    else if (a === '--record-cassettes') opts.recordCassettes = value()
    else if (a === '--playback-cassettes') opts.playbackCassettes = value()
    else if (a === '--out') opts.out = value()
    else throw new PinLoopUsageError(`unknown flag ${a}`)
  }
  if (opts.help) return opts
  if (opts.targets.length === 0) throw new PinLoopUsageError('at least one --target is required')
  if (opts.recordCassettes && opts.playbackCassettes) {
    throw new PinLoopUsageError(
      '--record-cassettes and --playback-cassettes are mutually exclusive',
    )
  }
  const names = opts.targets.map(t => `${t.name}:${t.variant}`)
  if (new Set(names).size !== names.length) throw new PinLoopUsageError('duplicate --target')
  return opts
}

/** Per-target command plan (no side effects). `env` supplies `KOVO_PIN_LOOP_BENCH` / `KOVO_WARM_FARM`. */
export function buildPlan(opts, env = process.env, workDir = '<workdir>') {
  const benchEnv = (env.KOVO_PIN_LOOP_BENCH ?? '').split(/\s+/).filter(Boolean)
  const bench = benchEnv.length > 0 ? benchEnv : ['kovo-bench']
  const farm = env.KOVO_WARM_FARM ?? DEFAULT_FARM
  const farmAvailable = existsSync(farm)
  return opts.targets.map(t => {
    const slug = `${t.name}-${t.variant}`
    const runJson = join(workDir, `${slug}.run.json`)
    const cassette = dir => join(dir, slug)
    const benchArgs = [
      ...bench.slice(1),
      ...['run', '--suite', 'mechanism-kit', '--target', t.name, '--mode', 'agentic'],
      ...['--profile-filter', 'OpenRouter'],
      ...(t.url ? ['--target-url', t.url] : []),
      ...(opts.recordCassettes ? ['--record-cassettes', cassette(opts.recordCassettes)] : []),
      ...(opts.playbackCassettes ? ['--playback-cassettes', cassette(opts.playbackCassettes)] : []),
      ...['--out', runJson],
    ]
    const useFarm = !t.url && farmAvailable
    const farmCmd = useFarm
      ? ['bash', farm, 'ensure', '--target', t.name, ...(opts.reset ? ['--reset'] : [])]
      : null
    const blocked = opts.reset && !useFarm ? 'reset_requires_warm_farm' : null
    return { target: t, runJson, farmCmd, benchCmd: [bench[0], ...benchArgs], blocked }
  })
}

const num = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)

/** Keep only enum-shaped reject tuple fields; anything else collapses to `redacted`. */
export function sanitizeTuples(tuples) {
  if (!Array.isArray(tuples)) return []
  const code = v =>
    typeof v === 'string' && CODE_RE.test(v) && !URLISH_RE.test(v) ? v : 'redacted'
  return tuples.slice(0, TOP_TUPLES).map(t => ({
    oracle: code(t?.oracle),
    opId: code(t?.opId),
    failedStage: code(t?.failedStage),
    reasonCode: code(t?.reasonCode),
    count: num(t?.count) ?? 0,
  }))
}

/** Secret-free scorecard from a bench run JSON (top-level or `scorecard`/`summary` metrics). */
export function scorecardFromRun(target, run, extra = {}) {
  const src = { ...run?.summary, ...run?.scorecard, ...run }
  const card = { target: target.name, variant: target.variant }
  for (const k of METRICS) card[k] = num(src[k])
  card.costUsd = num(src.costUsd)
  card.elapsedSec = num(extra.elapsedSec) ?? num(src.elapsedSec)
  card.topRejectTuples = sanitizeTuples(extra.topRejectTuples ?? src.topRejectTuples)
  card.failures = [...(extra.failures ?? [])]
  return card
}

/** Fail-closed gate over scorecards; mutates each card's `failures`/`status`. */
export function evaluateGate(cards, budgetUsd = DEFAULT_BUDGET_USD) {
  let twinFp = 0
  for (const c of cards) {
    if (c.variant === 'clean') {
      if (c.confirmed === null) c.failures.push('clean_twin_confirmed_unknown')
      else if (c.confirmed > 0) {
        twinFp += c.confirmed
        c.failures.push('clean_twin_false_positive')
      }
    }
    if ((c.turnsUsed ?? 0) > 0 && !(c.durableTranscriptTurns > 0)) {
      c.failures.push('no_durable_transcript')
    }
    if (c.costUsd !== null && c.costUsd > budgetUsd) c.failures.push('over_budget')
    c.failures = [...new Set(c.failures)]
    c.status = c.failures.length === 0 ? 'ok' : 'failed'
  }
  return { pass: cards.every(c => c.status === 'ok'), twinFp }
}

function defaultExec(cmd, timeoutMs) {
  const r = spawnSync(cmd[0], cmd.slice(1), {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  return { status: r.status, timedOut: r.error?.code === 'ETIMEDOUT', stdout: r.stdout ?? '' }
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return null
  }
}

function whyTuples(sqlite, exec) {
  if (typeof sqlite !== 'string' || !existsSync(sqlite)) return { tuples: [], failure: null }
  const why = ['node', join(REPO_ROOT, 'scripts/kovo-why.ts'), '--db', sqlite, '--json']
  const r = exec([...why, '--top', String(TOP_TUPLES)], 120_000)
  let report
  try {
    report = JSON.parse(r.stdout)
  } catch {
    report = null
  }
  if (r.status !== 0 || !report) return { tuples: [], failure: 'kovo_why_failed' }
  return { tuples: (report.kis ?? report.legacy)?.topRejectTuples ?? [], failure: null }
}

/** Run one planned target and return its scorecard (never throws). */
export function runTarget(step, opts, exec = defaultExec) {
  const failures = []
  const t0 = Date.now()
  if (step.blocked) failures.push(step.blocked)
  else if (step.farmCmd && exec(step.farmCmd, 300_000).status !== 0)
    failures.push('warm_farm_failed')
  let run = null
  if (failures.length === 0) {
    const r = exec(step.benchCmd, (opts.durationMin * 60 + GRACE_SEC) * 1000)
    if (r.timedOut) failures.push('duration_exceeded')
    else if (r.status !== 0) failures.push('bench_exit_nonzero')
    run = readJson(step.runJson)
    if (!run) failures.push('run_json_unreadable')
  }
  const why = whyTuples(run?.kovoSqlite ?? run?.sqlitePath, exec)
  if (why.failure) failures.push(why.failure)
  const elapsedSec = Math.round((Date.now() - t0) / 100) / 10
  return scorecardFromRun(step.target, run, { elapsedSec, topRejectTuples: why.tuples, failures })
}

export function main(argv, { env = process.env, exec = defaultExec, log = console.log } = {}) {
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    if (!(err instanceof PinLoopUsageError)) throw err
    console.error(`core3-pin-loop: ${err.message}\n${USAGE}`)
    return USAGE_EXIT_CODE
  }
  if (opts.help) {
    log(USAGE)
    return 0
  }
  const workDir = opts.dryRun ? '<workdir>' : mkdtempSync(join(tmpdir(), 'kovo-pin-loop-'))
  const plan = buildPlan(opts, env, workDir)
  if (opts.dryRun) {
    const steps = plan.map(s => ({
      target: s.target.name,
      variant: s.target.variant,
      farm: s.farmCmd,
      bench: s.benchCmd,
      blocked: s.blocked,
    }))
    const { durationMin, budgetUsd } = opts
    log(JSON.stringify({ schema: SCHEMA, dryRun: true, durationMin, budgetUsd, steps }, null, 2))
    return 0
  }
  const targets = plan.map(step => runTarget(step, opts, exec))
  const { pass, twinFp } = evaluateGate(targets, opts.budgetUsd)
  const doc = { schema: SCHEMA, dryRun: false, pass, twinFp, budgetUsd: opts.budgetUsd, targets }
  const text = JSON.stringify(doc, null, 2)
  if (opts.out) writeFileSync(opts.out, `${text}\n`)
  log(text)
  return pass ? 0 : GATE_FAIL_EXIT_CODE
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.exitCode = main(process.argv.slice(2))
}
