/**
 * kovo-dispatch post-job results (extracted from scripts/kovo-dispatch.mjs; never imports it back):
 *   - worker-exec log markers (RESULT / RESCUE / DONE), true-exit resolution and the summary table;
 *   - the run-level `job-done` hook (writes --out, re-creates rescued remote handoffs, auto-merges);
 *   - repo-wide mkdir-atomic merge lock (stale-owner reclaim) serializing merges across jobs AND runs;
 *   - `merge-stream.sh` / `merge-batch.mjs` runners + merge-batch `--json` verdict parsing;
 *   - `extractMergeErrorSummary()`: concise (<= 60 lines), secret-redacted failure excerpt of a merge log;
 *   - `classifyMergeFailure()`: mechanical (auto-repairable) bounces vs. hard stops (red main, R3-05);
 *   - `runPreGateOxfmtAll()`: the ONE PRE_GATE_OXFMT implementation (job-done default, worker-exec, scratch
 *     worktree) — formats + commits every oxfmt-drifted changed file before the merge gate, even alongside
 *     unfixable legacy >140-char line failures.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { dirname, join } from 'node:path'
import { HANDOFF_EXIT_CODE, HANDOFF_FILENAME } from '../dispatch-worker.mjs'
import { parseHandoffRecord } from './dispatch-outcome.mjs'
import { POOL_UNAVAILABLE_EXIT_CODE, TIMEOUT_EXIT_CODE } from '../run-batch.mjs'
import { runKernelReviewChain } from './kovo-dispatch-kernel-review.mjs'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  extractOpusFindings,
  parseOpusFindingsText,
  salvageSummaryHandoff,
} from './kovo-dispatch-velocity.mjs'
import { saveOpusFindings } from './kovo-dispatch-velocity.mjs'

export const OOM_EXIT_CODE = 137
export const ABORT_EXIT_CODE = 130
export const RESULT_MARKER = '[kovo-dispatch] RESULT b64='
export const RESCUE_MARKER = '[kovo-dispatch] RESCUE '
export const DONE_PREFIX = '[kovo-dispatch] DONE'
export class KovoDispatchUsageError extends Error {}

export function defaultGit(cwd, args) {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}

export const readOr = (path, fallback) => {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return fallback
  }
}

export const MERGE_LOCK_NAME = 'kovo-dispatch-merge.lock'
export const MERGE_LOCK_POLL_MS = 2000
export const MERGE_LOCK_TIMEOUT_MS = 6 * 3600 * 1000
/** Stale lock without a readable owner file (crash between mkdir and write) is reclaimed after this. */
export const MERGE_LOCK_ORPHAN_MS = 60_000
export const MERGE_REMOTE_GATE = 'auto'
export const MERGE_BATCH_SCRIPT = 'scripts/merge-batch.mjs'
/** merge-batch.mjs per-branch statuses that count as landed. */
export const MERGE_BATCH_OK = Object.freeze(['MERGED', 'WOULD_MERGE', 'NOOP'])
export const MAX_SUMMARY_LINES = 60
const MAX_SUMMARY_LINE_CHARS = 240

export function buildMergeCommand(branch) {
  return ['bash', 'scripts/merge-stream.sh', branch, '--remote-gate', MERGE_REMOTE_GATE]
}

export function buildMergeBatchCommand(branches) {
  return ['node', MERGE_BATCH_SCRIPT, ...branches, '--remote-gate', MERGE_REMOTE_GATE, '--json']
}

function pidAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code === 'EPERM'
  }
}

const sleepMs = ms => new Promise(r => setTimeout(r, ms))

function lockIsStale(lockDir, ownerFile, isAlive, now) {
  try {
    const owner = JSON.parse(readFileSync(ownerFile, 'utf8'))
    return owner.host === hostname() && Number.isInteger(owner.pid) && !isAlive(owner.pid)
  } catch {
    try {
      return now() - statSync(lockDir).mtimeMs > MERGE_LOCK_ORPHAN_MS
    } catch {
      return false // vanished between mkdir and stat: just retry
    }
  }
}

export async function withMergeLock(lockDir, fn, deps = {}) {
  const { pollMs = MERGE_LOCK_POLL_MS, timeoutMs = MERGE_LOCK_TIMEOUT_MS } = deps
  const { isAlive = pidAlive, sleep = sleepMs, now = Date.now, onWait } = deps
  const ownerFile = join(lockDir, 'owner.json')
  const startedAt = now()
  let waited = false
  for (;;) {
    try {
      mkdirSync(lockDir)
      const owner = { pid: process.pid, host: hostname(), at: new Date(now()).toISOString() }
      writeFileSync(ownerFile, JSON.stringify(owner))
      break
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
    }
    if (lockIsStale(lockDir, ownerFile, isAlive, now)) {
      rmSync(lockDir, { recursive: true, force: true })
      continue
    }
    if (now() - startedAt > timeoutMs) {
      throw new Error(`merge lock ${lockDir} still held after ${Math.round(timeoutMs / 1000)}s`)
    }
    if (!waited) onWait?.()
    waited = true
    await sleep(pollMs)
  }
  try {
    return await fn()
  } finally {
    rmSync(lockDir, { recursive: true, force: true })
  }
}

const mergeText = r => `${r.stdout ?? ''}\n${r.stderr ?? ''}`

/** Last `<prefix>` line (else the last non-empty line) of a merge command's combined output, clipped. */
function mergeStatusLine(r, prefix) {
  const text = mergeText(r)
  const line =
    text
      .split('\n')
      .filter(l => l.startsWith(prefix))
      .pop() ??
    text.trim().split('\n').pop() ??
    ''
  return line.slice(0, 400)
}

const SECRET_RES = [
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{12,}/g,
  /\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{12,}/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{12,}/g,
  /\b(Bearer|token|apikey|api_key|password|secret)([=:\s]+)\S+/gi,
  /\b[A-Za-z0-9+/_-]{48,}={0,2}/g,
]
const SIGNAL_RE =
  /merge-stream:|merge-batch:|first-failing-test|^\s*\|\s|error TS\d+|not ok|✖|FAIL|fail(?:ed|ure)?\b|CONFLICT|conflict|oxfmt|check-[a-z-]+|BLOCKED_|KERNEL_REVIEW|Reviewed-by|R3-05|error:/i

/** Concise, secret-free failure excerpt of a merge run's output (signal lines first, else the tail). */
export function extractMergeErrorSummary(text, maxLines = MAX_SUMMARY_LINES) {
  const lines = String(text ?? '')
    .split('\n')
    .map(l => l.replace(/\s+$/, ''))
    .filter(l => l.trim())
  const picked = lines.filter(l => SIGNAL_RE.test(l))
  const seen = new Set()
  const out = []
  for (const raw of (picked.length ? picked : lines).slice(-4 * maxLines)) {
    let l = raw
    for (const re of SECRET_RES)
      l = l.replace(re, (m, k, sep) => (sep ? `${k}${sep}<redacted>` : '<redacted>'))
    l = l.length > MAX_SUMMARY_LINE_CHARS ? `${l.slice(0, MAX_SUMMARY_LINE_CHARS - 1)}…` : l
    if (seen.has(l)) continue
    seen.add(l)
    out.push(l)
  }
  return out.slice(-maxLines).join('\n')
}

/** Hard stops first (never auto-repaired), then mechanical gate / rebase bounces in priority order. */
const HARD_STOPS = [
  ['red-main', /BLOCKED_RED_MAIN|LOCKED_RED|locked red/],
  [
    'kernel-review',
    /BLOCKED_KERNEL_REVIEW|KERNEL_REVIEW_FAILED|check-kernel-review|Reviewed-by|R3-05|kernel review lane/i,
  ],
  ['opus-review', /BLOCKED_OPUS_REVIEW/],
]
const MECHANICAL = [
  [
    'conflict',
    /merge-stream: CONFLICT|TRAIN_EJECT_CONFLICT|CONFLICT_DEFERRED|merge conflict|CONFLICT \(/,
  ],
  ['base-moved', /BASE_MOVED/],
  ['oxfmt', /oxfmt/i],
  ['unwired', /check-unwired/],
  ['architecture-ratchets', /check-architecture-ratchets/],
  ['function-growth', /check-function-growth/],
  ['tsc', /error TS\d+|\btsc\b/],
  ['fast-test', /first-failing-test|not ok \d+|✖|tests\/\S+\.test\.(?:ts|mjs|js)/],
]

/** -> { repairable, reason }: only mechanical gate/rebase failures are hot-resumed by --auto-repair. */
export function classifyMergeFailure(text) {
  const s = String(text ?? '')
  for (const [reason, re] of HARD_STOPS) if (re.test(s)) return { repairable: false, reason }
  for (const [reason, re] of MECHANICAL) if (re.test(s)) return { repairable: true, reason }
  return { repairable: false, reason: 'unknown' }
}

function mergeOutcome(r, prefix) {
  const exit = r.status ?? 1
  const line = mergeStatusLine(r, prefix)
  return exit === 0
    ? { exit, line }
    : { exit, line, summary: extractMergeErrorSummary(mergeText(r)) }
}

/**
 * Merge-failure `detail` of a job row: a red-main block is reported distinctly (`blocked-red-main`) so
 * `--dag` can wait for `main-red.lock` to clear and re-merge instead of skipping every dependent.
 */
export const MERGE_FAILED = 'merge-failed'
export const BLOCKED_RED_MAIN = 'blocked-red-main'
export function mergeFailureDetail(merge) {
  const text = `${merge?.line ?? ''}\n${merge?.summary ?? ''}`
  return classifyMergeFailure(text).reason === 'red-main' ? BLOCKED_RED_MAIN : MERGE_FAILED
}

/**
 * One `merge-stream.sh <branch>` run. NEVER wrap it in `withMergeLock`: merge-stream.sh runs its
 * speculative pre-gate outside the repo-wide merge lock and takes that lock itself only to land
 * (an ancestor-held lock would be inherited and serialize the whole gate).
 */
export function runMergeStream(
  branch,
  { repoRoot, env, spawnSync = nodeSpawnSync, say = () => {}, label },
) {
  const cmd = buildMergeCommand(branch)
  say(`[kovo-dispatch] MERGE_START ${label ?? `branch=${branch}`} cmd=${cmd.join(' ')}`)
  const r = spawnSync(cmd[0], cmd.slice(1), {
    cwd: repoRoot,
    env: ensureKovoTmpEnv(env),
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  const out = mergeOutcome(r, 'merge-stream:')
  const findings = out.exit !== 0 ? parseOpusFindingsText(mergeText(r), branch) : []
  return findings.length
    ? withSavedFindings({ [branch]: { ...out, opusFindings: findings } }, { env, say })[branch]
    : out
}

/** Persist each failed row's structured opus findings (compact JSON under the Kovo tmp dir) + log it. */
function withSavedFindings(out, { env, say }) {
  for (const [branch, m] of Object.entries(out)) {
    if (!m.opusFindings?.length) continue
    const path = saveOpusFindings(branch, m.opusFindings, { env, say })
    if (path) m.opusFindingsPath = path
    say(
      `[kovo-dispatch] OPUS_FINDINGS branch=${branch} count=${m.opusFindings.length} path=${path ?? '-'}`,
    )
  }
  return out
}

/**
 * Map one merge-batch.mjs `--json` run to `{ [branch]: { exit, status, line, logPath?, summary? } }`
 * (unparseable -> every branch fails). Failed rows carry a secret-free `summary` (status line + the
 * gate log excerpt from the row's `logPath`) so `--auto-repair` can classify the bounce.
 */
export function parseMergeBatchResult(
  r,
  branches,
  { readFile = p => readFileSync(p, 'utf8') } = {},
) {
  let summary = null
  try {
    summary = JSON.parse(
      String(r.stdout ?? '')
        .trim()
        .split('\n')
        .pop() || 'null',
    )
  } catch {
    summary = null
  }
  const out = {}
  for (const b of branches) {
    const rows = Array.isArray(summary?.results) ? summary.results : []
    const row = rows.find(x => x?.branch === b)
    if (!row) {
      const why = `no verdict for ${b} (exit ${r.status ?? 'signal'}) ${mergeStatusLine(r, 'merge-batch:')}`
      const line = `merge-batch: ${why}`.slice(0, 400)
      const summary = extractMergeErrorSummary(`${line}\n${mergeText(r)}`)
      out[b] = { exit: r.status || 1, status: 'UNKNOWN', line, summary }
      continue
    }
    const ok = MERGE_BATCH_OK.includes(row.status)
    const sha = row.sha ? ` ${String(row.sha).slice(0, 8)}` : ''
    const line = `merge-batch: ${row.status} ${b}${sha}${row.note ? ` — ${row.note}` : ''}`.slice(
      0,
      400,
    )
    out[b] = { exit: ok ? 0 : 1, status: row.status, line }
    if (row.logPath) out[b].logPath = String(row.logPath)
    const findings = row.status === 'BLOCKED_OPUS_REVIEW' ? extractOpusFindings(summary, b) : []
    if (findings.length) out[b].opusFindings = findings
    if (!ok) {
      let logText = ''
      try {
        logText = row.logPath ? readFile(String(row.logPath)) : ''
      } catch {
        logText = '' // log rotated / unreadable: the status line alone still classifies
      }
      out[b].summary = extractMergeErrorSummary(`${line}\n${logText}`)
    }
  }
  return out
}

/**
 * Land the green branches of a deferred --batch --auto-merge run: >= 2 -> ONE merge-batch.mjs under the
 * repo-wide merge lock (one gate + O(log N) bisect); 1 -> merge-stream.sh WITHOUT the outer lock (it
 * pre-gates speculatively and locks only to land). When the repo has no
 * merge-batch.mjs yet, falls back to serial merge-stream.sh calls with an explicit MERGE_BATCH_UNAVAILABLE.
 * `requireBatch` (opus-review repairs) forces merge-batch.mjs even for 1 branch and fails closed without it.
 * Returns `{ [branch]: { exit, line, status?, summary? } }`.
 */
export async function runDeferredMerges(branches, deps = {}) {
  const {
    repoRoot,
    lockDir,
    env = process.env,
    spawnSync = nodeSpawnSync,
    exists = existsSync,
  } = deps
  const { say = () => {}, lockDeps, requireBatch = false } = deps
  if (branches.length === 0) return {}
  const spawn = (cmd, args, o) => spawnSync(cmd === 'node' ? process.execPath : cmd, args, o)
  const serial = () =>
    Object.fromEntries(
      branches.map(b => [b, runMergeStream(b, { repoRoot, env, spawnSync: spawn, say })]),
    )
  const onWait = () => say(`[kovo-dispatch] MERGE_WAIT batch=${branches.length} lock=${lockDir}`)
  if (branches.length < 2 && !requireBatch) return serial()
  if (!exists(join(repoRoot, MERGE_BATCH_SCRIPT))) {
    if (requireBatch) {
      // The 8-Rule Opus seam gate lives only in merge-batch.mjs: never fall back to merge-stream.sh here.
      const line = `merge-batch: UNAVAILABLE ${MERGE_BATCH_SCRIPT} missing (seam review required)`
      say(
        `[kovo-dispatch] MERGE_BATCH_REQUIRED_UNAVAILABLE ${MERGE_BATCH_SCRIPT} missing in ${repoRoot}`,
      )
      return Object.fromEntries(branches.map(b => [b, { exit: 1, line, summary: line }]))
    }
    say(
      `[kovo-dispatch] MERGE_BATCH_UNAVAILABLE ${MERGE_BATCH_SCRIPT} missing in ${repoRoot}; ` +
        `falling back to ${branches.length} serial merge-stream.sh runs`,
    )
    return serial()
  }
  return withMergeLock(
    lockDir,
    () => {
      const cmd = buildMergeBatchCommand(branches)
      say(`[kovo-dispatch] MERGE_BATCH_START branches=${branches.length} cmd=${cmd.join(' ')}`)
      const r = spawn(cmd[0], cmd.slice(1), {
        cwd: repoRoot,
        env: ensureKovoTmpEnv(env),
        encoding: 'utf8',
        maxBuffer: 64 << 20,
      })
      const out = withSavedFindings(parseMergeBatchResult(r, branches), { env, say })
      const landed = Object.values(out).filter(m => m.exit === 0).length
      say(
        `[kovo-dispatch] MERGE_BATCH_DONE exit=${r.status ?? 'signal'} landed=${landed}/${branches.length}`,
      )
      return out
    },
    { ...lockDeps, onWait },
  )
}

/** Final `result` text of a claude stream-json log (last `type:"result"` frame with a string result). */
export function extractFinalResult(text) {
  let result = null
  for (const line of String(text ?? '').split('\n')) {
    const t = line.trim()
    if (!t.startsWith('{')) continue
    try {
      const frame = JSON.parse(t)
      if (frame && frame.type === 'result' && typeof frame.result === 'string')
        result = frame.result
    } catch {
      // not a JSON frame (interleaved stderr / progress note)
    }
  }
  return result
}

const decodeB64 = s => (s && s !== '-' ? Buffer.from(s, 'base64').toString('utf8') : null)

/** Parse the kovo-dispatch markers a worker-exec job leaves in its run-batch log. */
export function parseJobLog(text) {
  const out = { resultText: null, rescue: null, done: null }
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith(RESULT_MARKER))
      out.resultText = decodeB64(line.slice(RESULT_MARKER.length).trim())
    else if (line.startsWith(RESCUE_MARKER)) {
      const kv = Object.fromEntries(
        line
          .slice(RESCUE_MARKER.length)
          .trim()
          .split(/\s+/)
          .map(p => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]),
      )
      const exitCode = Number(kv.exit)
      if (Number.isInteger(exitCode)) {
        let handoff = null
        try {
          handoff = kv.handoff_b64 ? JSON.parse(decodeB64(kv.handoff_b64) ?? 'null') : null
        } catch {
          handoff = null
        }
        out.rescue = { exitCode, committed: kv.committed === '1', handoff }
      }
    } else if (line.startsWith(DONE_PREFIX)) out.done = line
  }
  return out
}

export function statusForExit(exit) {
  if (exit === 0) return 'clean'
  if (exit === HANDOFF_EXIT_CODE) return 'handoff'
  if (exit === TIMEOUT_EXIT_CODE) return 'timeout'
  if (exit === OOM_EXIT_CODE) return 'oom'
  if (exit === POOL_UNAVAILABLE_EXIT_CODE) return 'pool-unavailable'
  if (exit === ABORT_EXIT_CODE) return 'aborted'
  return 'failed'
}

/** True exit of a job: a remote RESCUE (transport exit 0) carries the worker's real exit code. */
export function resolveJobExit(transportExit, markers) {
  if (transportExit === 0 && markers?.rescue) return markers.rescue.exitCode
  return transportExit
}

/** Batch exit: 0 all clean; 42 if every failure is a handoff; else the first failure (completion order). */
export function finalExitCode(exits) {
  const bad = exits.filter(e => e !== 0)
  if (bad.length === 0) return 0
  if (bad.every(e => e === HANDOFF_EXIT_CODE)) return HANDOFF_EXIT_CODE
  return bad.find(e => e !== HANDOFF_EXIT_CODE)
}

export const PRE_GATE_OXFMT_MSG = 'style: auto-oxfmt before merge gate'
const OXFMT_CHECK_SCRIPT = 'scripts/check-oxfmt-changed.mjs'
const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'

/**
 * Confirmation-kernel file set of a worktree (R3-05: never auto-format these). Fails CLOSED: returns
 * `null` when the manifest is missing, unparseable, or has no `files` array, so callers refuse to format.
 */
export function readKernelFiles(wt, read = p => readFileSync(p, 'utf8')) {
  try {
    const files = JSON.parse(read(join(wt, KERNEL_MANIFEST)))?.files
    return Array.isArray(files) ? new Set(files) : null
  } catch {
    return null
  }
}

/** Diff base for check-oxfmt-changed: explicit `deps.base`, else the job's integration branch, else `main`. */
export function oxfmtBase(job, base) {
  return base || job.targetBranch || job.targetMerge?.into || 'main'
}

/**
 * Drifted (oxfmt-fixable) paths in a check-oxfmt-changed `--json` report: failures without a `line`
 * (canonical-tier format misses), deduped, minus confirmation-kernel files. Legacy line-length
 * failures are counted in `legacy` (oxfmt never reformats legacy files; they need a manual wrap).
 */
export function planOxfmtFix(report, kernelFiles = new Set()) {
  const failures = Array.isArray(report?.failures) ? report.failures : []
  const drifted = new Set()
  let legacy = 0
  let kernel = 0
  for (const f of failures) {
    if (!f || typeof f.path !== 'string') continue
    if (f.line) legacy++
    else if (kernelFiles.has(f.path)) kernel++
    else drifted.add(f.path)
  }
  return { drifted: [...drifted].sort(), legacy, kernel }
}

/**
 * Zero-LLM pre-gate on a CLEAN implement worktree checked out on `job.branch`: if check-oxfmt-changed
 * (diffed against `oxfmtBase(job, deps.base)`) reports ANY oxfmt drift, run `--write` on ONLY the drifted
 * files (never non-drifted, never kernel files), re-check them, and commit `style: auto-oxfmt before merge
 * gate`. An unreadable kernel manifest fails closed before anything runs. Any failure after the write
 * hard-resets to the starting HEAD and verifies the rollback (`<reason>+rollback-failed` if it did not
 * restore a clean tree at that HEAD). Unfixable legacy line failures are reported as `legacy=<n>` for the
 * merge gate. Never throws and never fails the job. Returns `{ fixed, reason, files, legacy }`.
 */
export function runPreGateOxfmtAll(job, deps = {}) {
  const { env = process.env, say = () => {}, spawnSync = nodeSpawnSync, git = defaultGit } = deps
  const exists = deps.exists ?? existsSync
  const wt = job.localWorktree
  let files = []
  let legacy = 0
  const done = (fixed, reason) => {
    const tail = `${fixed ? ` files=${files.length}` : ''}${reason ? ` reason=${reason}` : ''}${legacy ? ` legacy=${legacy}` : ''}`
    say(`[kovo-dispatch] PRE_GATE_OXFMT job=${job.stream} fixed=${fixed ? 1 : 0}${tail}`)
    return { fixed, reason, files, legacy }
  }
  if (job.mode !== 'implement' || !job.branch || !wt || !exists(wt))
    return done(false, 'no-worktree')
  if (git(wt, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout !== job.branch)
    return done(false, 'not-on-branch')
  const head = git(wt, ['rev-parse', 'HEAD'])
  if (head.code !== 0 || !head.stdout) return done(false, 'no-head')
  if (git(wt, ['diff', '--quiet', 'HEAD']).code !== 0) return done(false, 'dirty')
  const kernelFiles = deps.kernelFiles ?? readKernelFiles(wt)
  if (!kernelFiles) return done(false, 'kernel-manifest-unreadable')
  const base = oxfmtBase(job, deps.base)
  const check = extra => {
    const r = spawnSync(process.execPath, [OXFMT_CHECK_SCRIPT, '--base', base, ...extra], {
      cwd: wt,
      env: ensureKovoTmpEnv(env),
      encoding: 'utf8',
      maxBuffer: 16 << 20,
    })
    let json = null
    try {
      json = JSON.parse(r.stdout ?? '')
    } catch {
      json = null
    }
    return { code: r.status ?? 1, json }
  }
  const first = check(['--json'])
  if (first.code === 0) return done(false, 'clean')
  if (first.code !== 1 || !Array.isArray(first.json?.failures)) return done(false, 'check-error')
  const plan = planOxfmtFix(first.json, kernelFiles)
  legacy = plan.legacy
  if (plan.drifted.length === 0)
    return done(false, plan.kernel ? 'kernel-only' : 'legacy-lines-only')
  const only = ['--files', plan.drifted.join(',')]
  // Single rollback path: hard-reset index + tracked files to the starting HEAD, then verify it held.
  const restore = reason => {
    git(wt, ['reset', '-q', '--hard', head.stdout])
    const back =
      git(wt, ['rev-parse', 'HEAD']).stdout === head.stdout &&
      git(wt, ['diff', '--quiet', 'HEAD']).code === 0
    return done(false, back ? reason : `${reason}+rollback-failed`)
  }
  check([...only, '--write'])
  const diff = git(wt, ['diff', '--name-only'])
  if (diff.code !== 0) return restore('diff-failed')
  const changed = diff.stdout.split('\n').filter(Boolean)
  if (changed.length === 0) return done(false, 'write-noop')
  if (changed.some(p => !plan.drifted.includes(p))) return restore('touched-non-drifted')
  if (check(only).code !== 0) return restore('still-failing')
  const ident = git(wt, ['config', 'user.email']).stdout
    ? []
    : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
  if (git(wt, ['add', '--', ...changed]).code !== 0) return restore('add-failed')
  if (git(wt, [...ident, 'commit', '--no-verify', '-q', '-m', PRE_GATE_OXFMT_MSG]).code !== 0)
    return restore('commit-failed')
  files = changed
  return done(true, null)
}

export async function runJobDone(argv, deps = {}) {
  const env = deps.env ?? process.env
  const stderr = deps.stderr ?? process.stderr
  const i = argv.indexOf('--ctx')
  if (i < 0 || !argv[i + 1]) throw new KovoDispatchUsageError('job-done needs --ctx <file>')
  const ctx = JSON.parse(readFileSync(argv[i + 1], 'utf8'))
  const job = ctx.jobs?.[env.JOB_NAME]
  if (!job) return 0
  const node = env.JOB_NODE || 'local'
  let logText = ''
  try {
    logText = env.JOB_LOG ? readFileSync(env.JOB_LOG, 'utf8') : ''
  } catch {
    logText = ''
  }
  const markers = parseJobLog(logText)
  const result = {
    stream: job.stream,
    node,
    exit: resolveJobExit(Number(env.JOB_EXIT), markers),
    detail: null,
    out: null,
    merge: null,
    worktree: null,
    handoffPath: null,
  }
  const say = line => stderr.write(`${line}\n`)

  if (result.exit === 0 && job.out) {
    if (markers.resultText) {
      mkdirSync(dirname(job.out), { recursive: true })
      writeFileSync(
        job.out,
        markers.resultText.endsWith('\n') ? markers.resultText : `${markers.resultText}\n`,
      )
      result.out = job.out
    } else {
      result.exit = 1
      result.detail = 'no-result-text'
    }
  }

  if (markers.rescue && Number(env.JOB_EXIT) === 0) {
    // Remote implement failure: commits are already on agents/<stream>; re-create the preserved worktree here.
    const setup = nodeSpawnSync(
      'bash',
      ['scripts/wt-new.sh', '--reuse', job.branch, job.localWorktree, job.baseSha],
      { cwd: ctx.repoRoot, env, encoding: 'utf8' },
    )
    if (setup.status === 0) {
      result.worktree = job.localWorktree
      if (markers.rescue.handoff) {
        const record = {
          ...markers.rescue.handoff,
          worktree: job.localWorktree,
          remote: { node, worktree: markers.rescue.handoff.worktree ?? null },
        }
        result.handoffPath = join(job.localWorktree, HANDOFF_FILENAME)
        writeFileSync(result.handoffPath, `${JSON.stringify(record, null, 2)}\n`)
      }
    } else {
      result.detail = `local worktree re-create failed: ${(setup.stderr || '').trim().split('\n').pop()}`
    }
    if (result.exit === HANDOFF_EXIT_CODE) {
      const stop = parseHandoffRecord(markers.rescue.handoff) // fail closed: legacy/corrupt -> stop=<why>
      const head = `HANDOFF_IMMEDIATE job=${job.stream} exit=${HANDOFF_EXIT_CODE} node=${node}`
      const where = `worktree=${result.worktree ?? '-'} handoff=${result.handoffPath ?? '-'}`
      say(
        `[kovo-dispatch] ${head} stop=${stop.stopKind ?? stop.why} ${where} log=${env.JOB_LOG ?? '-'}`,
      )
    } else {
      say(
        `[kovo-dispatch] REMOTE_FAILED_PRESERVED job=${job.stream} exit=${result.exit} node=${node} worktree=${result.worktree ?? '-'} log=${env.JOB_LOG ?? '-'}`,
      )
    }
  }

  // Summary-time exit 42 on an already-committed, tsc + sim-gate green branch: salvage it into the normal
  // pre-merge gates below (R3-05, oxfmt, merge). Any doubt keeps the 42 handoff (fail closed). The
  // SALVAGED_CLEAN_COMMIT line supersedes the HANDOFF_IMMEDIATE already printed for this job.
  if (result.exit === HANDOFF_EXIT_CODE && job.mode === 'implement' && job.branch) {
    const salvageDeps = {
      repoRoot: ctx.repoRoot,
      handoffPath: result.handoffPath,
      env,
      say,
      git: deps.git,
      spawnSync: deps.salvageSpawnSync,
    }
    const salvage = (deps.salvageHandoff ?? salvageSummaryHandoff)(job, salvageDeps)
    if (salvage.salvaged) {
      if (job.localWorktree) rmSync(join(job.localWorktree, HANDOFF_FILENAME), { force: true })
      Object.assign(result, { exit: 0, detail: null, handoffPath: null, salvaged: salvage.sha })
    }
  }

  // Remote implement with zero new commits pulls nothing back: report it instead of merging a missing branch.
  const branchMissing =
    job.mode === 'implement' &&
    result.exit === 0 &&
    job.branch &&
    (deps.git ?? defaultGit)(ctx.repoRoot, [
      'show-ref',
      '--verify',
      '--quiet',
      `refs/heads/${job.branch}`,
    ]).code !== 0
  if (branchMissing) result.detail = 'no-commits'

  // Pre-merge gates on a clean exit-0 implement branch: R3-05 kernel review (fail closed), then oxfmt.
  if (result.exit === 0 && job.mode === 'implement' && job.branch && !branchMissing) {
    const gateDeps = {
      repoRoot: ctx.repoRoot,
      env,
      say,
      spawnSync: deps.spawnSync,
      exists: deps.exists,
    }
    const review = job.kernelReview
      ? (deps.runKernelReview ?? runKernelReviewChain)(job, gateDeps)
      : null
    if (review && !review.ok) {
      result.exit = 1
      result.detail = review.detail
    } else if (job.autoMerge) {
      ;(deps.preGateOxfmt ?? runPreGateOxfmtAll)(job, { ...gateDeps, git: deps.git ?? defaultGit })
    }
  }

  if (result.exit === 0 && job.autoMerge && !branchMissing && job.deferMerge) {
    result.mergePending = true
    say(
      `[kovo-dispatch] MERGE_DEFERRED job=${job.stream} branch=${job.branch} (lands with the batch via ${MERGE_BATCH_SCRIPT})`,
    )
  } else if (result.exit === 0 && job.autoMerge && !branchMissing) {
    // No outer withMergeLock: merge-stream.sh takes the repo-wide lock itself only to land (BH7-06).
    const merged = runMergeStream(job.branch, {
      repoRoot: ctx.repoRoot,
      env,
      spawnSync: deps.spawnSync,
      say,
      label: `job=${job.stream}`,
    })
    result.merge = merged
    say(`[kovo-dispatch] MERGE_DONE job=${job.stream} exit=${merged.exit} ${merged.line}`)
    if (merged.exit !== 0) {
      result.exit = merged.exit
      result.detail = mergeFailureDetail(merged)
    }
  }
  writeFileSync(join(ctx.resultsDir, `${job.stream}.json`), JSON.stringify(result))
  return 0
}

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

export function formatSummary(rows, exitCode) {
  const ok = rows.filter(r => r.exit === 0).length
  const handoff = rows.filter(r => r.exit === HANDOFF_EXIT_CODE).length
  const merged = rows.filter(r => r.merge?.exit === 0).length
  const lines = [
    `[kovo-dispatch] DONE exit=${exitCode} jobs=${rows.length} ok=${ok} handoff=${handoff} failed=${rows.length - ok - handoff} merged=${merged}`,
  ]
  lines.push('STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG')
  for (const r of rows) {
    const status = [
      r.detail ?? statusForExit(r.exit),
      r.merge ? `merge=${r.merge.exit}` : '',
      r.repaired ? `repaired=${r.repaired}` : '',
      r.out ? `out=${r.out}` : '',
      r.worktree ? `worktree=${r.worktree}` : '',
    ]
      .filter(Boolean)
      .join(' ')
    lines.push(
      `${r.stream} | ${r.mode} | ${r.model} | ${r.node ?? '-'} | ${r.exit} | ${clip(status, 240)} | ${r.log ?? '-'}`,
    )
    if (r.exit !== 0 && r.tail) {
      const tail = r.tail
        .split('\n')
        .filter(l => l.trim() && !l.startsWith(RESULT_MARKER) && !l.startsWith(RESCUE_MARKER))
        .slice(-8)
      for (const t of tail) lines.push(`    ${clip(t, 300)}`)
    }
  }
  return `${lines.join('\n')}\n`
}
