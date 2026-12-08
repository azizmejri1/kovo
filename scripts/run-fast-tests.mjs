#!/usr/bin/env node
/**
 * Fast-test slow-case timing-budget guard (ACCEL-V2).
 *
 * Local hosts are faster than 4-vCPU GitHub runners, where `node --test --test-timeout=25000` kills a
 * case outright. This module makes creeping tests visible before they reach that cliff:
 *
 *   - `SLOW_TEST_BUDGET_WARN`: top 5 files/cases over 12000ms, printed at the end of a run;
 *   - changed-test budget: a single case > 18000ms in a test file added/modified in the current diff
 *     (`KOVO_CHANGED_TESTS` list, or `git diff --name-only $BASE_SHA -- tests`) without a
 *     `// @slow-budget-ok` marker gets an actionable diagnostic: a warning by default, exit 1 only
 *     with `--strict-slow-budget`, so unrelated runs never break.
 *
 * Pure helpers are exported for `scripts/run-fast-tests.sh` and tests. CLI (post-run analysis):
 *
 *   node scripts/run-fast-tests.mjs --report <fast-tests.json> [--tap <test-file>=<tap-path>]...
 *        [--strict-slow-budget] [--warn-ms 12000] [--fail-ms 18000] [--root <dir>]
 *
 * Contention-flake isolated retry (CI-FLAKE-RESILIENCE): `runIsolatedFlakeRetries` re-runs each file
 * that failed while it overlapped another in-flight unit (`concurrency > 1`) exactly once, serially,
 * after the parallel pool drains (zero concurrent neighbours). A second failure stays a hard FAIL; an
 * isolated pass is reported as `FLAKY_PASS` and appended to `flake-ledger.jsonl` (never silent).
 * Opt out with `run-fast-tests.sh --no-flake-retry` / `KOVO_NO_FLAKE_RETRY=1`.
 *
 * `--report` accepts the `run-fast-tests.sh --json` shape (`files[].file`, `files[].ms`, optional
 * `files[].cases[] = { name, ms }`); `--tap` attaches per-case `duration_ms` from a node TAP file.
 */

import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs'
import { availableParallelism, cpus, homedir, loadavg, totalmem } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const SLOW_WARN_MS = 12_000
export const SLOW_FAIL_MS = 18_000
export const CI_TEST_TIMEOUT_MS = 25_000
export const SLOW_TOP_N = 5
export const SLOW_BUDGET_OK_MARKER = '// @slow-budget-ok'
const MAX_NAME_CHARS = 120
const SLOW_BUDGET_OK_RE = /^\s*\/\/ @slow-budget-ok\b/m

const clip = (s, n = MAX_NAME_CHARS) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)
const normFile = f =>
  String(f ?? '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')

/**
 * Leaf test-case durations from node `--test-reporter=tap` output. Suites and parent tests with
 * subtests are skipped so a slow case is attributed once. Pure.
 */
export function parseTapCaseDurations(tapText) {
  const lines = String(tapText ?? '').split(/\r?\n/)
  const stack = []
  const out = []
  for (let i = 0; i < lines.length; i += 1) {
    const sub = /^((?: {4})*)# Subtest: (.*)$/.exec(lines[i])
    if (sub) {
      const depth = sub[1].length / 4
      while (stack.length > depth) stack.pop()
      if (stack.length > 0) stack[stack.length - 1].hadChildren = true
      stack.push({ name: sub[2].replace(/\\#/g, '#'), hadChildren: false })
      continue
    }
    const res = /^((?: {4})*)(?:ok|not ok) \d+(?: - (.*))?$/.exec(lines[i])
    if (!res) continue
    const depth = res[1].length / 4
    while (stack.length > depth + 1) stack.pop()
    const top = stack.length === depth + 1 ? stack.pop() : null
    const leaf = top ? top.name : String(res[2] ?? '').replace(/\s+#\s*(?:SKIP|TODO)\b.*$/i, '')
    const name = [...stack.map(s => s.name), leaf].join(' > ')
    let ms = null
    let type = 'test'
    const yaml = /^(\s+)---$/.exec(lines[i + 1] ?? '')
    if (yaml) {
      i += 2
      for (; i < lines.length && lines[i] !== `${yaml[1]}...`; i += 1) {
        const body = lines[i].slice(yaml[1].length)
        const d = /^duration_ms:\s*([\d.]+)/.exec(body)
        if (d) ms = Number(d[1])
        const t = /^type:\s*'?([^']+)'?$/.exec(body)
        if (t) type = t[1].trim()
      }
    }
    if (type === 'suite' || top?.hadChildren || ms === null || !Number.isFinite(ms)) continue
    out.push({ name, ms: Math.round(ms) })
  }
  return out
}

/** Parse `KOVO_CHANGED_TESTS` (comma/space/newline separated) into normalized test paths. Pure. */
export function parseChangedTestsList(value) {
  return String(value ?? '')
    .split(/[\s,]+/)
    .map(normFile)
    .filter(f => /^tests\/.+\.test\.[cm]?[jt]sx?$/.test(f))
}

/**
 * Test files added/modified in the current diff: `KOVO_CHANGED_TESTS` wins, else
 * `git diff --name-only --diff-filter=AMR $BASE_SHA -- tests` (committed + working tree).
 */
export function resolveChangedTests({
  env = process.env,
  root = REPO_ROOT,
  exec = spawnSync,
} = {}) {
  if (typeof env.KOVO_CHANGED_TESTS === 'string' && env.KOVO_CHANGED_TESTS.trim()) {
    return {
      source: 'KOVO_CHANGED_TESTS',
      files: new Set(parseChangedTestsList(env.KOVO_CHANGED_TESTS)),
    }
  }
  const base = String(env.BASE_SHA ?? '').trim()
  if (!base) return { source: 'none', files: new Set() }
  if (!/^[\w./~^-]+$/.test(base) || base.startsWith('-'))
    return { source: 'invalid_base_sha', files: new Set() }
  const r = exec(
    'git',
    ['-C', root, 'diff', '--name-only', '--diff-filter=AMR', base, '--', 'tests'],
    { encoding: 'utf8' },
  )
  if ((r.status ?? 1) !== 0) return { source: 'git_diff_failed', files: new Set() }
  return { source: 'BASE_SHA', files: new Set(parseChangedTestsList(r.stdout)) }
}

/** Flatten per-file results into slow file/case entries above `warnMs`, slowest first. Pure. */
export function collectSlowEntries(results, { warnMs = SLOW_WARN_MS } = {}) {
  const entries = []
  for (const r of Array.isArray(results) ? results : []) {
    const file = normFile(r?.file)
    if (!file) continue
    const cases = (Array.isArray(r.cases) ? r.cases : []).filter(
      c => Number.isFinite(c?.ms) && c.ms > warnMs,
    )
    for (const c of cases)
      entries.push({ kind: 'case', file, name: clip(String(c.name ?? '')), ms: Math.round(c.ms) })
    // A slow file is only listed on its own when no single case explains it.
    if (cases.length === 0 && Number.isFinite(r.ms) && r.ms > warnMs)
      entries.push({ kind: 'file', file, name: '', ms: Math.round(r.ms) })
  }
  return entries.sort(
    (a, b) => b.ms - a.ms || a.file.localeCompare(b.file) || a.name.localeCompare(b.name),
  )
}

/** Render the concise `SLOW_TEST_BUDGET_WARN` block (empty array when nothing exceeds the budget). Pure. */
export function formatSlowTestBudgetSummary(
  entries,
  { warnMs = SLOW_WARN_MS, topN = SLOW_TOP_N } = {},
) {
  if (!Array.isArray(entries) || entries.length === 0) return []
  const shown = entries.slice(0, topN)
  const lines = [
    `SLOW_TEST_BUDGET_WARN: ${entries.length} file(s)/case(s) > ${warnMs}ms locally ` +
      `(GHA 4-vCPU kills a case at ${CI_TEST_TIMEOUT_MS}ms); top ${shown.length}:`,
  ]
  for (const e of shown)
    lines.push(
      `  ${String(e.ms).padStart(6)}ms  ${e.kind === 'case' ? `${e.file} :: ${e.name}` : `${e.file} (whole file)`}`,
    )
  return lines
}

/**
 * Full budget verdict for one fast-test run. `readFile(file)` returns the test source (for the
 * `// @slow-budget-ok` opt-out). Returns structured `slow` / `violations`, printable `lines`, and
 * `exitCode` (1 only when `strict` and a changed test has a > failMs case). Pure given readFile.
 */
export function evaluateSlowTestBudget({
  results,
  changedTests = new Set(),
  readFile = f => readFileSync(resolve(REPO_ROOT, f), 'utf8'),
  strict = false,
  warnMs = SLOW_WARN_MS,
  failMs = SLOW_FAIL_MS,
  topN = SLOW_TOP_N,
} = {}) {
  const slow = collectSlowEntries(results, { warnMs })
  const changed = new Set([...changedTests].map(normFile))
  const optOut = new Map()
  const hasOptOut = file => {
    if (!optOut.has(file)) {
      let src = ''
      try {
        src = String(readFile(file) ?? '')
      } catch {
        src = ''
      }
      optOut.set(file, SLOW_BUDGET_OK_RE.test(src))
    }
    return optOut.get(file)
  }
  const violations = slow.filter(
    e => e.kind === 'case' && e.ms > failMs && changed.has(e.file) && !hasOptOut(e.file),
  )
  const lines = formatSlowTestBudgetSummary(slow, { warnMs, topN })
  for (const v of violations) {
    lines.push(
      `${strict ? 'SLOW_TEST_BUDGET_FAIL' : 'SLOW_TEST_BUDGET_WARN'}: changed test ${v.file} :: ${v.name} took ${v.ms}ms ` +
        `(> ${failMs}ms budget; CI timeout ${CI_TEST_TIMEOUT_MS}ms). Split or speed up the case (shrink fixtures, ` +
        `inject clocks, drop real sleeps), or add \`${SLOW_BUDGET_OK_MARKER}\` to the file with a justification.`,
    )
  }
  return { slow, violations, lines, exitCode: strict && violations.length > 0 ? 1 : 0 }
}

/**
 * Load-aware default test concurrency for a shared host. `envConcurrency` (KOVO_TEST_CONCURRENCY) wins
 * unchanged. Otherwise the base is 55% of cores clamped to [4, 16] (never 24/32 jobs on a shared box),
 * and when load1 already exceeds half the cores the default shrinks to 60% of the cores still free
 * (min 4), so two concurrent gates on a 32-core host cannot spike load1 into timing flakes. CI runners
 * are dedicated (their own load is the suite), so `isCi` keeps the base default. `totalMemBytes`
 * bounds the result at ~1.5 GiB RAM per job (floor 4), so small-RAM hosts never OOM.
 */
export const MEM_BYTES_PER_JOB = 1.5 * 1024 ** 3

export function computeAdaptiveConcurrency({
  nproc,
  load1 = 0,
  envConcurrency,
  isCi = false,
  totalMemBytes,
} = {}) {
  const explicit = typeof envConcurrency === 'string' ? envConcurrency.trim() : envConcurrency
  if (explicit !== undefined && explicit !== null && explicit !== '') {
    const n = Number(explicit)
    if (Number.isInteger(n) && n >= 1) return n
  }
  const cores = Number.isFinite(nproc) && nproc > 0 ? Math.floor(nproc) : 4
  const base = Math.min(16, Math.max(4, Math.floor(cores * 0.55)))
  const load = Number.isFinite(load1) && load1 > 0 ? load1 : 0
  const cpuJobs =
    isCi || load <= cores * 0.5
      ? base
      : Math.min(base, Math.max(4, Math.floor(Math.max(4, cores - load) * 0.6)))
  if (!Number.isFinite(totalMemBytes) || totalMemBytes <= 0) return cpuJobs
  return Math.max(4, Math.min(cpuJobs, Math.floor(totalMemBytes / MEM_BYTES_PER_JOB)))
}

/** computeAdaptiveConcurrency for this host and environment. */
export function hostAdaptiveConcurrency(env = process.env) {
  return computeAdaptiveConcurrency({
    nproc: typeof availableParallelism === 'function' ? availableParallelism() : cpus().length,
    load1: loadavg()[0],
    envConcurrency: env.KOVO_TEST_CONCURRENCY,
    isCi: /^(1|true)$/i.test(String(env.CI ?? '')),
    totalMemBytes: totalmem(),
  })
}

/** True when contention-flake retries are disabled (`--no-flake-retry` or `KOVO_NO_FLAKE_RETRY=1`). Pure. */
export function flakeRetryDisabled({ argv = [], env = process.env } = {}) {
  if (Array.isArray(argv) && argv.includes('--no-flake-retry')) return true
  return /^(1|true|yes)$/i.test(String(env?.KOVO_NO_FLAKE_RETRY ?? '').trim())
}

/**
 * Which failing results get one isolated retry. Only files that failed while overlapping another
 * in-flight unit (`overlapped === true`) under `concurrency > 1` qualify: a serial-run failure had no
 * neighbours to blame. More overlapped failures than worker slots is a real break, not contention, so
 * nothing is retried (`skipped: 'mass_failure'`) and the run fails fast. Pure.
 */
export function planFlakeRetries(results, { concurrency, enabled = true } = {}) {
  const failed = (Array.isArray(results) ? results : []).filter(r => r && r.ok === false)
  if (failed.length === 0) return { candidates: [], skipped: null }
  if (!enabled) return { candidates: [], skipped: 'disabled' }
  if (!(Number.isInteger(concurrency) && concurrency > 1))
    return { candidates: [], skipped: 'serial_run' }
  const candidates = failed.filter(r => r.overlapped === true)
  if (candidates.length === 0) return { candidates: [], skipped: 'no_overlap' }
  if (candidates.length > concurrency) return { candidates: [], skipped: 'mass_failure' }
  return { candidates, skipped: null }
}

/**
 * Re-run every planned candidate once via `rerun(file)`, strictly one at a time (the caller invokes
 * this only after its parallel pool has drained). Returns `flaky` (isolated retry passed) and
 * `failedAgain` (still failing: the caller keeps the hard FAIL). A rerun that throws counts as a
 * failure. Never mutates `results`.
 */
export async function runIsolatedFlakeRetries(
  results,
  { concurrency, enabled = true, rerun } = {},
) {
  const plan = planFlakeRetries(results, { concurrency, enabled })
  const flaky = []
  const failedAgain = []
  for (const first of plan.candidates) {
    let retry = null
    let retryError = null
    try {
      retry = await rerun(first.file)
    } catch (err) {
      retryError = String(err?.message ?? err)
    }
    const entry = { file: first.file, reason: String(first.reason ?? ''), first, retry, retryError }
    if (retry && retry.ok === true) flaky.push(entry)
    else failedAgain.push(entry)
  }
  return {
    concurrency,
    skipped: plan.skipped,
    candidates: plan.candidates.length,
    flaky,
    failedAgain,
  }
}

export const FLAKE_LEDGER_FILE = 'flake-ledger.jsonl'

/** `${KOVO_STATE_DIR:-$HOME/.config/kovo}/flake-ledger.jsonl`. Pure given env. */
export function flakeLedgerPath(env = process.env) {
  const stateDir = String(env?.KOVO_STATE_DIR ?? '').trim()
  return join(
    stateDir || join(String(env?.HOME ?? '').trim() || homedir(), '.config', 'kovo'),
    FLAKE_LEDGER_FILE,
  )
}

/** Commit under test: `git rev-parse HEAD`, else `GITHUB_SHA`, else `'unknown'`. */
export function resolveHeadSha({ root = REPO_ROOT, env = process.env, exec = spawnSync } = {}) {
  const r = exec('git', ['-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' })
  const sha = (r.status ?? 1) === 0 ? String(r.stdout ?? '').trim() : ''
  if (/^[0-9a-f]{7,64}$/i.test(sha)) return sha
  const gh = String(env?.GITHUB_SHA ?? '').trim()
  return /^[0-9a-f]{7,64}$/i.test(gh) ? gh : 'unknown'
}

/** Structured `{ ts, sha, file, reason }` ledger rows for isolated-retry passes. Pure. */
export function flakeLedgerEntries(flaky, { sha, now = () => new Date() } = {}) {
  const ts = now().toISOString()
  return (Array.isArray(flaky) ? flaky : []).map(f => ({
    ts,
    sha: String(sha ?? 'unknown'),
    file: normFile(f.file),
    reason: clip(
      `contention_fail_isolated_pass: ${String(f.reason ?? '')
        .replace(/\s+/g, ' ')
        .trim()}`,
      240,
    ),
  }))
}

/**
 * Append ledger rows as JSONL. An unwritable state dir never fails the run: the outcome is returned
 * (`error` set, `written: 0`) so the caller prints a visible WARN instead.
 */
export function appendFlakeLedger(
  entries,
  { path, append = appendFileSync, mkdir = mkdirSync } = {},
) {
  const rows = Array.isArray(entries) ? entries : []
  if (rows.length === 0) return { path, written: 0, error: null }
  try {
    mkdir(dirname(path), { recursive: true })
    append(path, rows.map(e => `${JSON.stringify(e)}\n`).join(''))
    return { path, written: rows.length, error: null }
  } catch (err) {
    return { path, written: 0, error: String(err?.code ?? err?.message ?? err) }
  }
}

/** Human summary lines for the isolated-retry pass (`FLAKY_PASS` / `FLAKE_RETRY_FAIL` / skip / ledger). Pure. */
export function formatFlakeRetrySummary(outcome, ledger = null) {
  if (!outcome) return []
  const lines = []
  const n = outcome.concurrency
  for (const f of outcome.flaky)
    lines.push(
      `FLAKY_PASS: ${f.file} — failed under concurrency=${n}, passed its isolated retry (first run: ${clip(f.reason, 160)})`,
    )
  for (const f of outcome.failedAgain)
    lines.push(`FLAKE_RETRY_FAIL: ${f.file} — failed again in isolation (hard FAIL)`)
  if (outcome.skipped === 'mass_failure')
    lines.push(
      `FLAKE_RETRY_SKIPPED: more overlapped failures than concurrency=${n} (a real break, not contention); no retries`,
    )
  if (ledger?.written > 0)
    lines.push(`flake-ledger: appended ${ledger.written} row(s) to ${ledger.path}`)
  if (ledger?.error) lines.push(`WARN: flake-ledger not written (${ledger.error}): ${ledger.path}`)
  return lines
}

export const USAGE = `Usage: node scripts/run-fast-tests.mjs --report <fast-tests.json> [--tap <test-file>=<tap-path>]...
       [--strict-slow-budget] [--warn-ms <n>] [--fail-ms <n>] [--root <dir>]
       node scripts/run-fast-tests.mjs --print-adaptive-concurrency
Env: KOVO_CHANGED_TESTS (comma/space list of changed test files) or BASE_SHA (git diff base).
`

export function parseCliArgs(argv) {
  const o = {
    report: null,
    taps: [],
    strict: false,
    warnMs: SLOW_WARN_MS,
    failMs: SLOW_FAIL_MS,
    root: REPO_ROOT,
    help: false,
    printConcurrency: false,
  }
  const num = (flag, v) => {
    const n = Number(v)
    if (!Number.isInteger(n) || n < 1) throw new Error(`${flag} must be a positive integer`)
    return n
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    const val = () => {
      const v = argv[++i]
      if (v === undefined || v === '') throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '-h' || a === '--help') o.help = true
    else if (a === '--strict-slow-budget') o.strict = true
    else if (a === '--print-adaptive-concurrency') o.printConcurrency = true
    else if (a === '--report') o.report = val()
    else if (a === '--root') o.root = resolve(val())
    else if (a === '--warn-ms') o.warnMs = num(a, val())
    else if (a === '--fail-ms') o.failMs = num(a, val())
    else if (a === '--tap') {
      const v = val()
      const eq = v.indexOf('=')
      if (eq <= 0) throw new Error('--tap expects <test-file>=<tap-path>')
      o.taps.push({ file: normFile(v.slice(0, eq)), tapPath: v.slice(eq + 1) })
    } else throw new Error(`unknown argument '${a}'`)
  }
  return o
}

export function main(
  argv = process.argv.slice(2),
  {
    env = process.env,
    stdout = s => process.stdout.write(s),
    stderr = s => process.stderr.write(s),
  } = {},
) {
  let o
  try {
    o = parseCliArgs(argv)
  } catch (err) {
    stderr(`${err.message}\n${USAGE}`)
    return 64
  }
  if (o.help) {
    stdout(USAGE)
    return 0
  }
  if (o.printConcurrency) {
    stdout(`${hostAdaptiveConcurrency(env)}\n`)
    return 0
  }
  const byFile = new Map()
  if (o.report) {
    const report = JSON.parse(readFileSync(o.report, 'utf8'))
    for (const f of Array.isArray(report?.files) ? report.files : [])
      byFile.set(normFile(f.file), { ...f, file: normFile(f.file) })
  }
  for (const t of o.taps) {
    const entry = byFile.get(t.file) ?? { file: t.file, ms: null }
    entry.cases = parseTapCaseDurations(readFileSync(t.tapPath, 'utf8'))
    byFile.set(t.file, entry)
  }
  const { files: changedTests } = resolveChangedTests({ env, root: o.root })
  const verdict = evaluateSlowTestBudget({
    results: [...byFile.values()],
    changedTests,
    readFile: f => readFileSync(resolve(o.root, f), 'utf8'),
    strict: o.strict,
    warnMs: o.warnMs,
    failMs: o.failMs,
  })
  if (verdict.lines.length > 0) stdout(`${verdict.lines.join('\n')}\n`)
  return verdict.exitCode
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main()
