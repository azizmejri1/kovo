#!/usr/bin/env node
/**
 * shadow-ci-sentinel: pull-based shadow CI for `main` (Velocity S5). Polls the `main` tip of a checkout
 * kept current by `sync-remote-main.mjs`; tests the NEWEST tip in a detached worktree. Lanes run in
 * order, one at a time, each with a hard timeout + process-group kill:
 *   1. cassettes  `bash scripts/sim-gate.sh` ($0 LLM replay; refuses to run with KOVO_LLM_CASSETTE_RECORD set)
 *   2. layer1     `bash scripts/verify-flip-gates.sh --layer1 --artifacts <dir> --out <f>` (kovo.flip-gates.v1)
 *   3. layer2     `... --layer2` (exit 3 = Docker prerequisites missing -> SKIPPED, never FAIL)
 * A red attempt on a green (or untested) lane is re-run ONCE: red twice -> `regression` (alert, exit 1);
 * red then green -> `flake` (alerted + counted, exit 2; never hidden); already red -> `still_red` (no
 * retry, no new alert). Commits skipped since the last green are recorded for bisecting. State dir:
 * `state.json`, `runs.jsonl`, `sentinel.lock` (pid + process start time: a recycled PID is never a live
 * holder), `worktrees/` + `artifacts/` (last `--keep`). Never pushes, never writes or clears
 * `main-red.lock`, never moves refs; all commands go through the injectable `exec` (hermetic tests).
 * Exit: 0 green / idle / skipped / dry-run, 1 regression, 2 flake, 3 deferred / infra / busy, 64 usage.
 */
import { spawn } from 'node:child_process'
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readFileSync } from 'node:fs'
import { readdirSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync } from 'node:fs'
import { writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const SELF = fileURLToPath(import.meta.url)
export const REPO_ROOT = resolve(dirname(SELF), '..')
export const SCHEMA = 'kovo.shadow-ci.v1'
export const EXIT = Object.freeze({ OK: 0, REGRESSION: 1, FLAKE: 2, INFRA: 3, USAGE: 64 })
export const DEFAULT_INTERVAL_SEC = 120
export const DEFAULT_KEEP = 3
export const MAX_SKIPPED_SHAS = 50
export const KILL_GRACE_MS = 10_000
export const GIT_TIMEOUT_MS = 120_000
export const LOCK_FILES = Object.freeze(['package-lock.json', 'worker/package-lock.json'])
export const LANES = Object.freeze([
  { id: 'cassettes', timeoutSec: 600 },
  { id: 'layer1', timeoutSec: 2400 },
  { id: 'layer2', timeoutSec: 3600 },
])
const LANE_IDS = LANES.map(l => l.id)
const SHA_RE = /^[0-9a-f]{7,40}$/
const FORBIDDEN_ARG_RE = /main-red\.lock|--clear-red-lock/
const OUTCOME_RANK = ['regression', 'flake', 'still_red']
const CODE_BY_OUTCOME = { regression: EXIT.REGRESSION, flake: EXIT.FLAKE }
const SCRUB_ENV = ['KOVO_LLM_CASSETTE_RECORD', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']
const tryOr = (fn, onErr) => {
  try {
    return fn()
  } catch (e) {
    return typeof onErr === 'function' ? onErr(e) : onErr
  }
}
const readJson = path => tryOr(() => JSON.parse(readFileSync(path, 'utf8')), null)
const isEperm = e => e.code === 'EPERM'
const isFlag = ([, v]) => v === null || typeof v === 'boolean'

export const USAGE = `Usage: node scripts/shadow-ci-sentinel.mjs [--once | --daemon [--interval <sec>]] [options]
  --once | --daemon     Test the main tip once (default) | poll forever every --interval s (${DEFAULT_INTERVAL_SEC}).
  --sha <sha>           Test this commit instead of the tip (once; re-tests even if already seen).
  --dry-run             Print the plan; run no lane, create no worktree, write no state.
  --json                One JSON record per cycle on stdout.
  --repo <path>         Checkout to poll ($KOVO_SENTINEL_REPO, ~/guardian-lab/repo, else this repo).
  --branch <name>       Branch to poll (default main).
  --state-dir <path>    Default $KOVO_STATE_DIR/shadow-ci or ~/.config/kovo/shadow-ci.
  --lanes <a,b>         Subset of ${LANE_IDS.join(',')} (order is always fixed).
  --timeout <lane>=<s>  Override one lane's hard timeout (repeatable).
  --keep <n>            Worktrees / artifact dirs to keep (default ${DEFAULT_KEEP}).`

export class UsageError extends Error {}

export function parseArgs(argv, env = process.env) {
  const o = { mode: 'once', interval: DEFAULT_INTERVAL_SEC, sha: null, dryRun: false, json: false }
  Object.assign(o, { repo: null, branch: 'main', stateDir: null, lanes: [...LANE_IDS] })
  const timeouts = Object.fromEntries(LANES.map(l => [l.id, l.timeoutSec]))
  Object.assign(o, { keep: DEFAULT_KEEP, timeouts })
  const val = i => {
    if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) return argv[i + 1]
    throw new UsageError(`${argv[i]} needs a value`)
  }
  const posInt = (flag, raw) => {
    if (/^[1-9]\d{0,6}$/.test(raw)) return Number(raw)
    throw new UsageError(`invalid ${flag} '${raw}'`)
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--once' || a === '--daemon') o.mode = a.slice(2)
    else if (a === '--dry-run') o.dryRun = true
    else if (a === '--json') o.json = true
    else if (a === '-h' || a === '--help') o.help = true
    else if (a === '--interval' || a === '--keep') o[a.slice(2)] = posInt(a, val(i++))
    else if (a === '--sha') o.sha = val(i++).toLowerCase()
    else if (a === '--repo') o.repo = resolve(val(i++))
    else if (a === '--branch') o.branch = val(i++)
    else if (a === '--state-dir') o.stateDir = resolve(val(i++))
    else if (a === '--lanes') {
      const want = val(i++).split(',').filter(Boolean)
      if (!want.length || want.some(l => !LANE_IDS.includes(l)))
        throw new UsageError(`invalid --lanes '${argv[i]}'`)
      o.lanes = LANE_IDS.filter(l => want.includes(l))
    } else if (a === '--timeout') {
      const m = /^([a-z0-9]+)=([1-9]\d{0,5})$/.exec(val(i++))
      if (!m || !LANE_IDS.includes(m[1])) throw new UsageError(`invalid --timeout '${argv[i]}'`)
      o.timeouts[m[1]] = Number(m[2])
    } else throw new UsageError(`unknown argument '${a}'`)
  }
  if (o.sha !== null && !SHA_RE.test(o.sha)) throw new UsageError(`invalid --sha '${o.sha}'`)
  if (o.sha !== null && o.mode === 'daemon') throw new UsageError('--sha cannot run with --daemon')
  if (!/^[\w./-]+$/.test(o.branch) || o.branch.startsWith('-'))
    throw new UsageError(`invalid --branch '${o.branch}'`)
  const lab = join(homedir(), 'guardian-lab', 'repo')
  const repoEnv = env.KOVO_SENTINEL_REPO
  o.repo ??= repoEnv ? resolve(repoEnv) : existsSync(lab) ? lab : REPO_ROOT
  const stateRoot = env.KOVO_STATE_DIR || join(homedir(), '.config', 'kovo')
  o.stateDir ??= join(stateRoot, 'shadow-ci')
  return o
}

const ACTIVE_GROUPS = new Set()

/** Signal every live lane process group (daemon shutdown); the aborted cycle records nothing. */
export function killActiveGroups(sig = 'SIGTERM') {
  for (const pid of ACTIVE_GROUPS) tryOr(() => process.kill(-pid, sig), null)
}

/**
 * Default exec: spawns `cmd` as its own process-group leader so a timeout kills the whole tree
 * (SIGTERM, then SIGKILL after KILL_GRACE_MS). Output goes to `logFile` when given (lane logs stay on
 * disk, never in state), else is captured (bounded) for short git queries.
 */
export function defaultExec(cmd, args, opts = {}) {
  return new Promise(done => {
    const started = Date.now()
    const fd = opts.logFile ? openSync(opts.logFile, 'a') : null
    const stdio = ['ignore', fd ?? 'pipe', fd ?? 'pipe']
    const spawnOpts = { cwd: opts.cwd, env: opts.env, stdio, detached: true }
    const child = tryOr(() => spawn(cmd, args, spawnOpts), null)
    let stdout = ''
    let timedOut = false
    let killer = null
    const killGroup = sig => tryOr(() => process.kill(-child.pid, sig), null)
    const timer = opts.timeoutMs
      ? setTimeout(() => {
          timedOut = true
          killGroup('SIGTERM')
          killer = setTimeout(() => killGroup('SIGKILL'), opts.killGraceMs ?? KILL_GRACE_MS)
        }, opts.timeoutMs)
      : null
    const finish = (code, signal, error) => {
      ACTIVE_GROUPS.delete(child?.pid)
      clearTimeout(timer)
      clearTimeout(killer)
      if (timedOut) killGroup('SIGKILL') // reap stragglers that ignored SIGTERM
      if (fd !== null) closeSync(fd)
      done({ code, signal, timedOut, durationMs: Date.now() - started, stdout, error })
    }
    if (!child) return finish(127, null, 'spawn_failed')
    if (child.pid) ACTIVE_GROUPS.add(child.pid)
    child.stdout?.on('data', c => {
      if (stdout.length < 1 << 20) stdout += c
    })
    child.stderr?.resume()
    child.on('error', e => finish(127, null, e.code))
    child.on('close', (code, signal) => finish(code ?? 1, signal))
  })
}

/** Linux process start time (clock ticks since boot, /proc/<pid>/stat field 22); null if unknown. */
export function procStartTime(pid) {
  return tryOr(() => {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8')
    return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19] ?? null
  }, null)
}

const pidAlive = pid => tryOr(() => process.kill(pid, 0), isEperm) !== false

/** Exclusive `{ pid, startTime }` lock; a dead pid or a recycled pid (start time differs) is stale. */
export function acquireLock(lockFile, deps = {}) {
  const pid = deps.pid ?? process.pid
  const startOf = deps.procStartTime ?? procStartTime
  const alive = deps.pidAlive ?? pidAlive
  const body = `${JSON.stringify({ pid, startTime: startOf(pid) })}\n`
  const release = () => readJson(lockFile)?.pid === pid && tryOr(() => unlinkSync(lockFile), null)
  mkdirSync(dirname(lockFile), { recursive: true })
  for (let attempt = 0; attempt < 2; attempt += 1) {
    if (tryOr(() => (writeFileSync(lockFile, body, { flag: 'wx' }), true), false))
      return { ok: true, release }
    const held = readJson(lockFile) // a torn / garbage lock is stale
    const live = held && held.pid > 0 && alive(held.pid)
    if (live && (held.startTime === null || startOf(held.pid) === held.startTime))
      return { ok: false, holder: held }
    tryOr(() => unlinkSync(lockFile), null)
  }
  return { ok: false, holder: null }
}

export function loadState(stateFile) {
  const s = readJson(stateFile)
  if (s && s.schema === SCHEMA && s.lanes && typeof s.lanes === 'object') return s
  return { schema: SCHEMA, lastTestedSha: null, lastRunAt: null, lanes: {} }
}

function writeJsonAtomic(path, value) {
  const tmp = `${path}.tmp.${process.pid}`
  writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`)
  renameSync(tmp, path)
}

/** Lane argv; every lane runs in the per-commit worktree. */
export function laneCommand(lane, artifactsDir) {
  if (lane === 'cassettes') return ['bash', ['scripts/sim-gate.sh']]
  const out = join(artifactsDir, `${lane}-flip-gates.json`)
  const art = join(artifactsDir, `${lane}-flip-gates`)
  return ['bash', ['scripts/verify-flip-gates.sh', `--${lane}`, '--artifacts', art, '--out', out]]
}

/** PASS / FAIL / SKIPPED / TIMEOUT / ERROR for one attempt. */
export function classifyAttempt(lane, r) {
  if (r.timedOut) return 'TIMEOUT'
  if (r.code === 0) return 'PASS'
  if (lane === 'layer2' && r.code === 3) return 'SKIPPED'
  if (lane === 'cassettes') return r.code === 127 ? 'ERROR' : 'FAIL'
  return r.code === 1 ? 'FAIL' : 'ERROR'
}

/** Structured booleans only from a kovo.flip-gates.v1 verdict (never raw TAP / bodies). */
export function summarizeFlipGates(path, lane) {
  const j = readJson(path)
  if (j?.schema !== 'kovo.flip-gates.v1') return null
  const flags = Object.entries(j[lane] ?? {}).filter(isFlag)
  const kr = j.kernelPostReview ?? {}
  const kernelPostReview = { passed: kr.passed ?? null, openCount: kr.openCount ?? null }
  return { [lane]: Object.fromEntries(flags), kernelPostReview }
}

const isRed = s => s === 'FAIL' || s === 'TIMEOUT' || s === 'ERROR'

/** Lane verdict from its attempt statuses + previous lane status. Pure. */
export function laneVerdict(prevStatus, attempts) {
  const [first, second] = attempts
  if (first === 'SKIPPED') return 'skipped'
  if (!isRed(first)) return 'green'
  if (second === undefined) return prevStatus === 'red' ? 'still_red' : 'regression'
  return isRed(second) ? 'regression' : 'flake'
}

async function git(exec, repo, args) {
  const r = await exec('git', ['-C', repo, ...args], { timeoutMs: GIT_TIMEOUT_MS })
  return r.code === 0 ? String(r.stdout ?? '').trim() : null
}

export function assertSafe(cmd, args) {
  if ((cmd === 'git' && args.includes('push')) || args.some(a => FORBIDDEN_ARG_RE.test(String(a))))
    throw new Error(`shadow-ci-sentinel refuses side-effecting command: ${cmd} ${args.join(' ')}`)
}

/**
 * Worktree with node_modules symlinked from `repo` when its installed deps match `sha`'s lockfiles
 * (sync-remote-main's `<git-dir>/kovo-sync-deps` stamp, else the checkout's lockfiles); else a defer
 * reason, so a pending `npm ci` is retried next poll instead of reported as a test failure.
 */
async function prepareWorkspace(exec, o, sha, wt) {
  const gitDir = (await git(exec, o.repo, ['rev-parse', '--absolute-git-dir'])) ?? ''
  const stampText = tryOr(() => readFileSync(join(gitDir, 'kovo-sync-deps'), 'utf8'), '')
  const stamp = stampText.trim().split(',')
  for (const [i, lock] of LOCK_FILES.entries()) {
    const want = await git(exec, o.repo, ['rev-parse', `${sha}:${lock}`])
    const have = stamp[i] || (await git(exec, o.repo, ['hash-object', '--', lock]))
    if (want !== have) return `deps_drift:${lock}`
    if (!existsSync(join(o.repo, dirname(lock), 'node_modules'))) return `deps_missing:${lock}`
  }
  if (!existsSync(wt)) {
    mkdirSync(dirname(wt), { recursive: true })
    const add = ['-C', o.repo, 'worktree', 'add', '--detach', '--force', wt, sha]
    if ((await exec('git', add, { timeoutMs: GIT_TIMEOUT_MS })).code !== 0)
      return 'worktree_add_failed'
  }
  for (const lock of LOCK_FILES) {
    const link = join(wt, dirname(lock), 'node_modules')
    if (!existsSync(link)) symlinkSync(join(o.repo, dirname(lock), 'node_modules'), link)
  }
  return null
}

async function pruneOld(exec, o, dir, keepName, isWorktree) {
  if (!existsSync(dir)) return
  const old = readdirSync(dir)
    .filter(n => n !== keepName)
    .map(n => ({ path: join(dir, n), t: statSync(join(dir, n)).mtimeMs }))
    .sort((a, b) => b.t - a.t)
    .slice(Math.max(0, o.keep - 1))
  for (const { path } of old) {
    if (isWorktree) await exec('git', ['-C', o.repo, 'worktree', 'remove', '--force', path], {})
    rmSync(path, { recursive: true, force: true })
  }
  if (isWorktree && old.length) await exec('git', ['-C', o.repo, 'worktree', 'prune'], {})
}

/** Run one lane (at most 2 attempts) and fold its verdict into `state`. Null when aborted. */
async function runLane(exec, deps, o, ctx, lane) {
  const prev = ctx.state.lanes[lane] ?? {}
  const attempts = []
  for (let n = 1; n <= 2; n += 1) {
    const [cmd, args] = laneCommand(lane, ctx.artifacts)
    const logFile = join(ctx.artifacts, `${lane}-${n}.log`)
    const opts = { cwd: ctx.wt, env: ctx.env, timeoutMs: o.timeouts[lane] * 1000, logFile }
    const r = await exec(cmd, args, opts)
    if (deps.aborted?.()) return null
    const status = classifyAttempt(lane, r)
    const gatesPath = join(ctx.artifacts, `${lane}-flip-gates.json`)
    const gates = lane === 'cassettes' ? null : summarizeFlipGates(gatesPath, lane)
    const { code, timedOut, durationMs } = r
    attempts.push({ status, code, timedOut, durationMs, ...(gates ? { gates } : {}) })
    if (!isRed(status) || prev.status === 'red') break
  }
  const statuses = attempts.map(a => a.status)
  const verdict = laneVerdict(prev.status, statuses)
  const next = { ...prev, lastTestedSha: ctx.sha, lastVerdict: verdict, at: ctx.at }
  if (verdict === 'green' || verdict === 'flake')
    Object.assign(next, { status: 'green', lastGreenSha: ctx.sha })
  else if (verdict !== 'skipped') next.status = 'red'
  if (verdict === 'regression') next.redSince = ctx.sha
  if (verdict === 'flake') next.flakes = (prev.flakes ?? 0) + 1
  ctx.state.lanes[lane] = next
  return { lane, status: attempts.at(-1).status, verdict, attempts }
}

/** One poll + test cycle. Returns `{ code, record }`. */
export async function runCycle(o, deps = {}) {
  const rawExec = deps.exec ?? defaultExec
  const exec = (cmd, args, opts) => (assertSafe(cmd, args), rawExec(cmd, args, opts))
  const env = deps.env ?? process.env
  const paths = { state: join(o.stateDir, 'state.json'), runs: join(o.stateDir, 'runs.jsonl') }
  const state = loadState(paths.state)
  const at = (deps.now ?? (() => new Date().toISOString()))()
  const base = { schema: SCHEMA, at, branch: o.branch, dryRun: o.dryRun }
  const fail = (code, outcome, reason) => ({ code, record: { ...base, outcome, reason } })
  if (env.KOVO_LLM_CASSETTE_RECORD) return fail(EXIT.INFRA, 'error', 'cassette_record_env_set')
  const tip = o.sha ?? (await git(exec, o.repo, ['rev-parse', '--verify', `${o.branch}^{commit}`]))
  const sha = tip && (await git(exec, o.repo, ['rev-parse', '--verify', `${tip}^{commit}`]))
  if (!sha) return fail(EXIT.INFRA, 'error', 'unresolved_sha')
  const record = { ...base, sha, prevSha: state.lastTestedSha }
  if (!o.sha && sha === state.lastTestedSha)
    return { code: EXIT.OK, record: { ...record, outcome: 'idle' } }
  const since = o.lanes.map(l => state.lanes[l]?.lastGreenSha).find(Boolean) ?? state.lastTestedSha
  if (since && since !== sha) {
    const list = await git(exec, o.repo, ['rev-list', '--first-parent', `${since}..${sha}`])
    const shas = (list ?? '').split('\n').filter(Boolean).slice(1)
    record.skipped = { since, count: shas.length, shas: shas.slice(0, MAX_SKIPPED_SHAS) }
  }
  const wt = join(o.stateDir, 'worktrees', sha)
  const artifacts = join(o.stateDir, 'artifacts', sha)
  const laneEnv = { ...env }
  for (const k of SCRUB_ENV) delete laneEnv[k]
  if (o.dryRun) {
    const plan = o.lanes.map(lane => {
      const [cmd, args] = laneCommand(lane, artifacts)
      return { lane, cwd: wt, argv: [cmd, ...args], timeoutSec: o.timeouts[lane] }
    })
    return { code: EXIT.OK, record: { ...record, outcome: 'planned', plan } }
  }
  const deferred = await prepareWorkspace(exec, o, sha, wt)
  if (deferred) {
    const out = { ...record, outcome: 'deferred', reason: deferred }
    appendFileSync(paths.runs, `${JSON.stringify(out)}\n`)
    return { code: EXIT.INFRA, record: out }
  }
  mkdirSync(artifacts, { recursive: true })
  const ctx = { state, sha, at, wt, artifacts, env: laneEnv }
  record.lanes = []
  for (const lane of o.lanes) {
    const result = await runLane(exec, deps, o, ctx, lane)
    if (!result) return { code: EXIT.INFRA, record: { ...record, outcome: 'aborted' } }
    record.lanes.push(result)
  }
  const verdicts = record.lanes.map(l => l.verdict)
  record.outcome = OUTCOME_RANK.find(v => verdicts.includes(v)) ?? 'green'
  const lastGreen = lane => state.lanes[lane].lastGreenSha ?? null
  record.alerts = record.lanes
    .filter(l => l.verdict === 'regression' || l.verdict === 'flake')
    .map(({ lane, verdict }) => ({ lane, kind: verdict, sha, lastGreenSha: lastGreen(lane) }))
  Object.assign(state, { lastTestedSha: sha, lastRunAt: at })
  writeJsonAtomic(paths.state, state)
  appendFileSync(paths.runs, `${JSON.stringify(record)}\n`)
  await pruneOld(exec, o, join(o.stateDir, 'worktrees'), sha, true)
  await pruneOld(exec, o, join(o.stateDir, 'artifacts'), sha, false)
  return { code: CODE_BY_OUTCOME[record.outcome] ?? EXIT.OK, record }
}

function report(o, record, out, err) {
  const lanes = (record.lanes ?? []).map(l => `${l.lane}=${l.verdict}`).join(' ')
  const text = `shadow-ci ${record.outcome} ${record.sha ?? ''} ${lanes || record.reason || ''}`
  out(o.json ? JSON.stringify(record) : text.trim())
  for (const a of record.alerts ?? []) err(`SHADOW_CI_ALERT ${JSON.stringify(a)}`)
}

/** Entry: `deps` = { exec, env, now, sleep, out, err, signals, stopSignal, lock }. Returns the exit code. */
export async function main(argv, deps = {}) {
  const out = deps.out ?? (s => process.stdout.write(`${s}\n`))
  const err = deps.err ?? (s => process.stderr.write(`${s}\n`))
  const o = tryOr(
    () => parseArgs(argv, deps.env ?? process.env),
    e => {
      if (!(e instanceof UsageError)) throw e
      return (err(`shadow-ci-sentinel: ${e.message}\n${USAGE}`), null)
    },
  )
  if (!o) return EXIT.USAGE
  if (o.help) return (out(USAGE), EXIT.OK)
  // --dry-run is read-only: no lock, no state dir, exactly one cycle.
  const noLock = { ok: true, release: () => {} }
  const lock = o.dryRun ? noLock : acquireLock(join(o.stateDir, 'sentinel.lock'), deps.lock)
  if (!lock.ok) {
    const reason = `locked_by_pid_${lock.holder?.pid ?? 'unknown'}`
    return (report(o, { schema: SCHEMA, outcome: 'busy', reason }, out, err), EXIT.INFRA)
  }
  let stop = false
  let wake = () => {}
  const onSignal = () => {
    stop = true
    killActiveGroups('SIGTERM')
    wake()
  }
  const sleep =
    deps.sleep ??
    (ms =>
      new Promise(r => {
        const t = setTimeout(r, ms)
        wake = () => (clearTimeout(t), r())
      }))
  if (deps.signals !== false) for (const s of ['SIGTERM', 'SIGINT']) process.once(s, onSignal)
  deps.stopSignal?.addEventListener('abort', onSignal, { once: true }) // AbortSignal (embedders, tests)
  try {
    for (;;) {
      const { code, record } = await runCycle(o, { ...deps, aborted: () => stop })
      report(o, record, out, err)
      if (o.mode !== 'daemon' || o.dryRun || stop) return code
      await sleep(o.interval * 1000)
      if (stop) return code
    }
  } finally {
    for (const s of ['SIGTERM', 'SIGINT']) process.off(s, onSignal)
    lock.release()
  }
}

if (process.argv[1] && resolve(process.argv[1]) === SELF) {
  process.exitCode = await main(process.argv.slice(2))
}
