#!/usr/bin/env node
/**
 * velocity-gate.mjs — `$0` 5-tripwire developer-velocity gate (zero LLM, zero network unless gh is used).
 *
 * Reads ONLY structured local telemetry over a trailing window and never prints raw log bodies:
 *   1. merge_median_sec      median `elapsed=<n>s` of recent `merge-stream:` status lines (>= 3 samples, > 75s)
 *   2. merge_bounce_rate     GATE_FAILED|BASE_MOVED|CONFLICT / (those + PASS) (>= 4 samples, > 0.20)
 *   3. red_lock_stall_min    minutes main-red.lock has been held (+ GHA timed_out minutes unless --skip-gh) (> 10)
 *   4. pool_saturation_rate  worker logs showing POOL_WAIT|POOL_FLOOR / worker logs (>= 4 samples, > 0.30)
 *   5. slow_fast_test_sec    max per-file seconds in fast-test-timings.json, minus `// @isolated` files,
 *                            the always-isolated `tests/ui/` tier, and any `allowSlow` list (> 15)
 * Missing dirs/files yield `sampleCount: 0` (green); the gate never crashes on absent telemetry.
 * Usage: node scripts/velocity-gate.mjs --json [--window-hours 6] [--merge-logs-dir <dir>]
 *          [--worker-logs-dir <dir>] [--timings-file <path>] [--red-lock <path>] [--skip-gh]
 * Output: { action: "GREEN"|"TRIPPED", windowHours, tripped: [{ id, value, threshold, detail }], metrics }
 * Always exits 0 (callers branch on `action`); exits 2 only on a malformed CLI flag. */
import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'

export const THRESHOLDS = Object.freeze({
  merge_median_sec: 75,
  merge_bounce_rate: 0.2,
  red_lock_stall_min: 10,
  pool_saturation_rate: 0.3,
  slow_fast_test_sec: 15,
})
const MIN_SAMPLES = Object.freeze({
  merge_median_sec: 3,
  merge_bounce_rate: 4,
  pool_saturation_rate: 4,
})
const BOUNCE_STATUSES = new Set(['GATE_FAILED', 'BASE_MOVED', 'CONFLICT'])
const STATUS_RE = /^merge-stream: ([A-Z_]+)\b.*\belapsed=(\d+)s/
const POOL_RE = /\bPOOL_(?:WAIT|FLOOR)\b/
const ISOLATED_RE = /^\s*\/\/\s*@isolated\b/m

const stateDir = env =>
  env.KOVO_STATE_DIR || env.KOVO_GATE_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo')

/** Files in `dir` modified at/after `since` (ms). Missing/unreadable dir → []. */
function recentFiles(dir, since) {
  if (!dir || !existsSync(dir)) return []
  let names
  try {
    names = readdirSync(dir).map(name => join(dir, name))
  } catch {
    return []
  }
  return names.filter(path => {
    try {
      const st = statSync(path)
      return st.isFile() && st.mtimeMs >= since
    } catch {
      return false // raced with log GC
    }
  })
}

function readText(path) {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return ''
  }
}

function median(values) {
  const s = [...values].sort((a, b) => a - b)
  const mid = Math.floor(s.length / 2)
  return !s.length ? 0 : s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2
}

const round = (n, d = 3) => Number(n.toFixed(d))

/** Last `merge-stream: STATUS (... elapsed=Ns)` line per merge log (only structured fields). */
function mergeSamples(dir, since) {
  const samples = []
  for (const file of recentFiles(dir, since)) {
    const lines = readText(file).split('\n')
    const m = lines.map(l => STATUS_RE.exec(l.trim())).findLast(Boolean)
    if (m) samples.push({ status: m[1], elapsedSec: Number(m[2]) })
  }
  return samples
}

function ghTimeoutStallMin(since) {
  try {
    const raw = execFileSync(
      'gh',
      ['run', 'list', '--limit', '30', '--json', 'conclusion,createdAt,updatedAt'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10_000 },
    )
    let minutes = 0
    let runs = 0
    for (const r of JSON.parse(raw)) {
      const start = Date.parse(r.createdAt)
      if (r.conclusion !== 'timed_out' || !(start >= since)) continue
      runs++
      minutes += Math.max(0, (Date.parse(r.updatedAt) - start) / 60_000)
    }
    return { available: true, timedOutRuns: runs, minutes: round(minutes, 1) }
  } catch {
    return { available: false, timedOutRuns: 0, minutes: 0 }
  }
}

function slowTests(timingsFile, repoRoot) {
  if (!timingsFile || !existsSync(timingsFile))
    return { sampleCount: 0, maxSec: 0, top: [], excluded: 0, stale: 0 }
  let parsed
  try {
    parsed = JSON.parse(readText(timingsFile))
  } catch {
    return {
      sampleCount: 0,
      maxSec: 0,
      top: [],
      excluded: 0,
      stale: 0,
      error: 'unparseable timings file',
    }
  }
  const files = parsed && typeof parsed.files === 'object' && parsed.files ? parsed.files : {}
  const allow = new Set(Array.isArray(parsed?.allowSlow) ? parsed.allowSlow : [])
  const rows = []
  let excluded = 0
  let stale = 0
  for (const [file, ms] of Object.entries(files)) {
    if (typeof ms !== 'number' || !Number.isFinite(ms)) continue
    // A timing entry for a deleted test file is stale data, not a slow test.
    if (!existsSync(resolve(repoRoot, file))) {
      stale++
      continue
    }
    const sec = ms / 1000
    if (sec > THRESHOLDS.slow_fast_test_sec) {
      const head = readText(resolve(repoRoot, file)).slice(0, 2048)
      if (allow.has(file) || file.startsWith('tests/ui/') || ISOLATED_RE.test(head)) {
        excluded++
        continue
      }
    }
    rows.push({ file, sec: round(sec, 1) })
  }
  rows.sort((a, b) => b.sec - a.sec)
  return {
    sampleCount: rows.length,
    maxSec: rows[0]?.sec ?? 0,
    top: rows.filter(r => r.sec > THRESHOLDS.slow_fast_test_sec).slice(0, 3),
    excluded,
    stale,
  }
}

/** Pure-ish core: computes all 5 metrics + verdict. `now` is injectable for tests. */
export function computeVelocity(opts = {}) {
  const env = opts.env || process.env
  const now = opts.now ?? Date.now()
  const windowHours = opts.windowHours ?? 6
  const since = now - windowHours * 3_600_000
  const state = stateDir(env)
  const repoRoot = opts.repoRoot || process.cwd()
  const mergeDir = opts.mergeLogsDir || env.KOVO_MERGE_LOG_DIR || join(state, 'merge-logs')
  const workerDir = opts.workerLogsDir || join(state, 'worker-logs')
  const timingsFile = opts.timingsFile || join(repoRoot, 'scripts', 'fast-test-timings.json')
  const redLock = opts.redLock || join(env.KOVO_GATE_STATE_DIR || state, 'main-red.lock')

  const merges = mergeSamples(mergeDir, since)
  const elapsed = merges.map(s => s.elapsedSec)
  const decided = merges.filter(s => s.status === 'PASS' || BOUNCE_STATUSES.has(s.status))
  const bounces = decided.filter(s => BOUNCE_STATUSES.has(s.status)).length

  let lockMin = 0
  let lockHeld = false
  try {
    if (existsSync(redLock)) {
      lockHeld = true
      lockMin = Math.max(0, (now - statSync(redLock).mtimeMs) / 60_000)
    }
  } catch {} // unreadable lock → treat as absent
  const gh = opts.skipGh
    ? { available: false, skipped: true, timedOutRuns: 0, minutes: 0 }
    : ghTimeoutStallMin(since)

  const workerLogs = recentFiles(workerDir, since)
  const saturated = workerLogs.filter(f => POOL_RE.test(readText(f))).length
  const tests = slowTests(timingsFile, repoRoot)

  const metrics = {
    merge_median_sec: { value: median(elapsed), sampleCount: elapsed.length },
    merge_bounce_rate: {
      value: decided.length ? round(bounces / decided.length) : 0,
      sampleCount: decided.length,
      bounces,
    },
    red_lock_stall_min: {
      value: round(lockMin + gh.minutes, 1),
      sampleCount: (lockHeld ? 1 : 0) + gh.timedOutRuns,
      lockHeld,
      lockMin: round(lockMin, 1),
      gh,
    },
    pool_saturation_rate: {
      value: workerLogs.length ? round(saturated / workerLogs.length) : 0,
      sampleCount: workerLogs.length,
      saturated,
    },
    slow_fast_test_sec: { value: tests.maxSec, ...tests },
  }

  const details = {
    merge_median_sec: () => `median merge elapsed over ${elapsed.length} merges`,
    merge_bounce_rate: () => `${bounces}/${decided.length} merges bounced`,
    red_lock_stall_min: () =>
      `main-red.lock held ${round(lockMin, 1)}m; GHA timed_out ${gh.minutes}m`,
    pool_saturation_rate: () => `${saturated}/${workerLogs.length} worker logs hit POOL_WAIT/FLOOR`,
    slow_fast_test_sec: () => `slowest: ${tests.top.map(t => `${t.file}=${t.sec}s`).join(', ')}`,
  }
  const tripped = Object.keys(THRESHOLDS)
    .filter(id => metrics[id].sampleCount >= (MIN_SAMPLES[id] ?? 1))
    .filter(id => metrics[id].value > THRESHOLDS[id])
    .map(id => ({ id, value: metrics[id].value, threshold: THRESHOLDS[id], detail: details[id]() }))
  return { action: tripped.length ? 'TRIPPED' : 'GREEN', windowHours, tripped, metrics }
}

function main(argv) {
  let values
  try {
    ;({ values } = parseArgs({
      args: argv,
      options: {
        json: { type: 'boolean', default: false },
        'window-hours': { type: 'string', default: '6' },
        'merge-logs-dir': { type: 'string' },
        'worker-logs-dir': { type: 'string' },
        'timings-file': { type: 'string' },
        'red-lock': { type: 'string' },
        'skip-gh': { type: 'boolean', default: false },
      },
    }))
  } catch (err) {
    process.stderr.write(`velocity-gate: ${err.message}\n`)
    return 2
  }
  const windowHours = Number(values['window-hours'])
  if (!(windowHours > 0)) {
    process.stderr.write('velocity-gate: --window-hours must be a positive number\n')
    return 2
  }
  const result = computeVelocity({
    windowHours,
    mergeLogsDir: values['merge-logs-dir'],
    workerLogsDir: values['worker-logs-dir'],
    timingsFile: values['timings-file'],
    redLock: values['red-lock'],
    skipGh: values['skip-gh'],
  })
  const lines = values.json
    ? [JSON.stringify(result)]
    : [`velocity-gate: ${result.action} (window=${windowHours}h)`].concat(
        result.tripped.map(t => `  TRIPPED ${t.id}=${t.value} > ${t.threshold} — ${t.detail}`),
      )
  process.stdout.write(`${lines.join('\n')}\n`)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname)) {
  process.exitCode = main(process.argv.slice(2))
}
