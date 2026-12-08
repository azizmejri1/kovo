#!/usr/bin/env node
/**
 * run-batch: run N shell jobs in parallel and exit ONCE with ONE compact summary table.
 *
 * Built for token-frugal coordinators: a background task wakes its coordinator with the task's
 * stdout, so one wakeup per worker (and every worker's raw output) is expensive. run-batch runs
 * the whole batch as a single task: each job's stdout+stderr goes to its own log file (outside the
 * repo), and the only stdout is a table of name / exit / duration / status line / log path, plus
 * the last <= 10 log lines of each failed job.
 *
 * Status line = the job's last `[<tool>] DONE ...` line (dispatch-worker summary) or
 * `merge-stream: <STATUS> ...` line when present, else its last non-empty output line.
 *
 * Streaming (observers never wait for the slowest sibling):
 *  - `--on-job-done <cmd>` runs `sh -c <cmd>` the moment EACH job finishes (env JOB_NAME, JOB_EXIT,
 *    JOB_LOG, JOB_DUR_SEC), concurrently with the still-running jobs; its output goes to stderr.
 *  - A job exiting 42 (dispatch-worker safety-stop handoff) immediately prints
 *    `[run-batch] HANDOFF_IMMEDIATE job=<name> exit=42 dur=<dur> log=<log>` to stderr.
 *  - `--job-timeout-sec <n>` kills a wedged job's process group (SIGTERM, then SIGKILL) -> exit 124.
 *
 * Load-aware pacing (`--pool auto|local|remote`, default `auto` unless `--max-parallel`, CI, or KOVO_POOL_OFF=1):
 * instead of a blind static cap, each launch asks `scripts/pool-scheduler.mjs` (`selectNode`) for the
 * node with the most live + predicted headroom; when every eligible node is saturated the batch
 * waits (admission backpressure) and re-probes every `--pool-poll-sec`. A batch with nothing running
 * always starts its next job (progress floor). Jobs run with KOVO_POOL_NODE / KOVO_POOL_HOST /
 * KOVO_POOL_REMOTE / KOVO_POOL_JOB_KIND in their env. Remote placement uses either a job's explicit
 * `remoteCmd`, or secret-free git-bundle SSH dispatch via `scripts/pool-scheduler.mjs remote-exec`
 * (pulling back resulting branch commits via git bundle on exit 0) when a remote bundle target is
 * configured (`--remote-bundle`, `--remote-repo-dir`, or per-job `remoteBundle`/`remoteBranch`/`remoteRepoDir`).
 * Jobs without `remoteCmd` or a remote bundle target cleanly stay local.
 *
 * Zero dependencies. Exit code: 0 when every job exited 0; otherwise the first failing job's exit
 * code (in completion order); 42 when the only non-zero exits are 42 (dispatch-worker handoffs).
 */

import { spawn } from 'node:child_process'
import { closeSync, mkdirSync, openSync, readFileSync, readSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { timeoutKillGraceMs } from './lib/kovo-dispatch-timeout-rescue.mjs'
import {
  CAPACITY_WAIT_REASONS,
  DEFAULT_JOB_KIND,
  DEFAULT_REMOTE_REPO_DIR,
  JOB_PROFILES,
  PoolConfigError,
  REMOTE_UNREACHABLE_EXIT_CODE,
  inflightLoad,
  loadPoolConfig,
  probePool,
  selectNode,
  validateBranchName,
  validateRemoteRepoDir,
} from './pool-scheduler.mjs'

const POOL_SCHEDULER_SCRIPT = fileURLToPath(new URL('./pool-scheduler.mjs', import.meta.url))

export const HANDOFF_EXIT_CODE = 42
export const USAGE_EXIT_CODE = 2
export const FAILED_TAIL_LINES = 10
export const KILL_GRACE_MS = 3000
export const TIMEOUT_EXIT_CODE = 124
export const MAX_JOB_TIMEOUT_SEC = 7 * 24 * 3600
/** At batch end, wait at most this long for still-running --on-job-done hooks before exiting. */
export const HOOK_DRAIN_MS = 30_000
export const POOL_MODES = Object.freeze(['auto', 'local', 'remote', 'off'])
export const DEFAULT_POOL_POLL_SEC = 5
/** Reuse one pool probe for launches within this window (inflight accounting covers new jobs). */
export const POOL_PROBE_TTL_MS = 2000
/** Exit code of a job no pool node can ever run (capability missing / every node offline). */
export const POOL_UNAVAILABLE_EXIT_CODE = 69
const STATUS_LINE_RE = /^(?:\[[\w.-]+\] DONE\b|merge-stream: [A-Z_]+\b)/

export const USAGE = `Usage: node scripts/run-batch.mjs [options] --job '<name>=<shell command>' [--job ...] [--jobs-file <json>]

Run jobs in parallel; print ONE summary table when all are done (one coordinator wakeup per batch).

Options:
  --job '<name>=<cmd>'   A job (bash -c <cmd>, cwd = current dir). Repeatable.
  --jobs-file <path>     JSON array of {"name", "cmd", "cwd"?, "kind"?, "remoteCmd"?, "remoteBundle"?,
                         "remoteBranch"?, "remoteBaseRef"?, "remoteRepoDir"?, "repoDir"?}.
                         remoteCmd (run locally with KOVO_POOL_HOST set) takes precedence on remote nodes;
                         otherwise a remote bundle target dispatches via git bundle over SSH and pulls back
                         resulting branch commits via git bundle on exit 0.
  --remote-bundle        Enable git-bundle SSH dispatch for jobs without remoteCmd (uses KOVO_REMOTE_REPO_DIR
                         or ${DEFAULT_REMOTE_REPO_DIR}).
  --remote-repo-dir <d>  Remote repo dir for git-bundle SSH dispatch (implies --remote-bundle).
  --max-parallel <n>     Hard cap on concurrently running jobs. Passing it alone keeps the legacy
                         static mode (--pool off); combine with --pool auto to keep it as a ceiling.
  --pool <mode>          auto | local | remote | off. Default: auto when --max-parallel is omitted,
                         off under CI (CI=true|1) or KOVO_POOL_OFF=1 (an explicit --pool always wins).
                         Launch pacing follows live + predicted headroom from scripts/pool-scheduler.mjs:
                         a job starts on the node with the highest headroom, and the batch waits while
                         every eligible node is saturated (<15%). A batch with nothing running always
                         starts its next job. local = this host only; remote = remote nodes only (every
                         job needs remoteCmd); auto = local, plus remote nodes for jobs with remoteCmd.
  --job-kind <kind>      Predicted cost profile for jobs without their own "kind" (default: ${DEFAULT_JOB_KIND}):
                         ${Object.keys(JOB_PROFILES).join(' | ')}.
  --pool-poll-sec <n>    Re-probe interval while the pool is saturated (default: ${DEFAULT_POOL_POLL_SEC}).
  --fail-fast            On the first failing job (exit != 0 and != ${HANDOFF_EXIT_CODE}), print the table now,
                         kill the other running jobs (process groups), skip pending ones, exit non-zero.
  --keep-running         With --fail-fast: leave the other running jobs running (detached) instead.
  --on-job-done <cmd>    Run \`sh -c <cmd>\` as soon as EACH job finishes (non-blocking; env JOB_NAME,
                         JOB_EXIT, JOB_LOG, JOB_DUR_SEC). Hook output goes to stderr; hook failures never
                         change the batch exit code. The batch waits <= ${HOOK_DRAIN_MS / 1000}s for hooks at the end.
                         Jobs killed by --fail-fast or a signal get no hook (they appear in the table).
  --job-timeout-sec <n>  Kill a job still running after n seconds (process group SIGTERM, then SIGKILL
                         after ${KILL_GRACE_MS / 1000}s+, longer to rescue/checkpoint workers); exits ${TIMEOUT_EXIT_CODE}. Default: none.
  --log-dir <dir>        Per-job log dir (default: $KOVO_DISPATCH_LOG_DIR or
                         \${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs).
  -h, --help             Show this help.

Output: table NAME | EXIT | DUR | LAST (status line or last non-empty output line) | LOG,
then the last <= ${FAILED_TAIL_LINES} log lines of each failed job. A job exiting ${HANDOFF_EXIT_CODE} prints
[run-batch] HANDOFF_IMMEDIATE job=<name> exit=${HANDOFF_EXIT_CODE} dur=<dur> log=<log> to stderr right away.
Pool env per job: KOVO_POOL_NODE, KOVO_POOL_HOST (empty locally), KOVO_POOL_REMOTE (0|1), KOVO_POOL_JOB_KIND.
A job no pool node can run exits ${POOL_UNAVAILABLE_EXIT_CODE}. Pool config: KOVO_COMPUTE_POOL or ~/.config/kovo/compute-pool.json.
Exit: 0 all ok; else first failing exit code; ${HANDOFF_EXIT_CODE} if the only non-zero exits are ${HANDOFF_EXIT_CODE}; ${USAGE_EXIT_CODE} usage error.
SIGTERM/SIGINT kill every job's process group.
`

export class BatchUsageError extends Error {}

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

function addJob(jobs, job) {
  if (!job || typeof job.name !== 'string' || !NAME_RE.test(job.name)) {
    throw new BatchUsageError(`invalid job name ${JSON.stringify(job?.name)} (use [A-Za-z0-9._-], max 64)`)
  }
  if (typeof job.cmd !== 'string' || !job.cmd.trim()) throw new BatchUsageError(`job "${job.name}" has an empty command`)
  if (job.cwd !== undefined && (typeof job.cwd !== 'string' || !job.cwd.trim())) throw new BatchUsageError(`job "${job.name}" has an invalid cwd`)
  if (jobs.some((j) => j.name === job.name)) throw new BatchUsageError(`duplicate job name "${job.name}"`)
  if (job.kind !== undefined && !Object.hasOwn(JOB_PROFILES, job.kind)) throw new BatchUsageError(`job "${job.name}" has an unknown kind ${JSON.stringify(job.kind)}`)
  if (job.remoteCmd !== undefined && (typeof job.remoteCmd !== 'string' || !job.remoteCmd.trim())) throw new BatchUsageError(`job "${job.name}" has an empty remoteCmd`)
  if (job.remoteBundle !== undefined && typeof job.remoteBundle !== 'boolean') throw new BatchUsageError(`job "${job.name}" has a non-boolean remoteBundle`)
  if (job.remoteBranch !== undefined) {
    try {
      validateBranchName(job.remoteBranch)
    } catch (err) {
      throw new BatchUsageError(`job "${job.name}": ${err?.message ?? err}`)
    }
  }
  if (job.remoteBaseRef !== undefined && (typeof job.remoteBaseRef !== 'string' || !job.remoteBaseRef.trim())) {
    throw new BatchUsageError(`job "${job.name}" has an invalid remoteBaseRef`)
  }
  if (job.remoteRepoDir !== undefined) {
    try {
      validateRemoteRepoDir(job.remoteRepoDir)
    } catch (err) {
      throw new BatchUsageError(`job "${job.name}": ${err?.message ?? err}`)
    }
  }
  if (job.repoDir !== undefined && (typeof job.repoDir !== 'string' || !job.repoDir.trim())) {
    throw new BatchUsageError(`job "${job.name}" has an invalid repoDir`)
  }
  jobs.push({
    name: job.name,
    cmd: job.cmd,
    ...(job.cwd ? { cwd: resolve(job.cwd) } : {}),
    ...(job.kind ? { kind: job.kind } : {}),
    ...(job.remoteCmd ? { remoteCmd: job.remoteCmd } : {}),
    ...(job.remoteBundle !== undefined ? { remoteBundle: job.remoteBundle } : {}),
    ...(job.remoteBranch ? { remoteBranch: job.remoteBranch } : {}),
    ...(job.remoteBaseRef ? { remoteBaseRef: job.remoteBaseRef } : {}),
    ...(job.remoteRepoDir ? { remoteRepoDir: job.remoteRepoDir } : {}),
    ...(job.repoDir ? { repoDir: resolve(job.repoDir) } : {}),
  })
}

/**
 * Resolve git-bundle SSH dispatch configuration for a job. Returns null when `remoteCmd` owns
 * transport or no remote bundle target is configured (job stays local).
 */
export function resolveRemoteBundleConfig(job, opts = {}, env = process.env) {
  if (job.remoteCmd) return null
  if (job.remoteBundle === false) return null
  const configured = Boolean(job.remoteBundle || job.remoteBranch || job.remoteRepoDir || opts.remoteBundle || opts.remoteRepoDir)
  if (!configured) return null
  return {
    remoteRepoDir: job.remoteRepoDir ?? opts.remoteRepoDir ?? env.KOVO_REMOTE_REPO_DIR ?? DEFAULT_REMOTE_REPO_DIR,
    ...(job.remoteBranch ? { branch: job.remoteBranch } : {}),
    baseRef: job.remoteBaseRef ?? 'HEAD',
    ...(job.repoDir || job.cwd ? { repoDir: job.repoDir ?? job.cwd } : {}),
  }
}

/** Build argv for `node scripts/pool-scheduler.mjs remote-exec ...` for one remote-bundle job. */
export function buildRemoteExecArgs(job, node, bundleCfg) {
  const remoteRepoDir = bundleCfg.remoteRepoDir || node.repoDir || DEFAULT_REMOTE_REPO_DIR
  return [
    POOL_SCHEDULER_SCRIPT,
    'remote-exec',
    '--host', node.host ?? node.name,
    '--repo', bundleCfg.repoDir ?? process.cwd(),
    '--remote-repo', remoteRepoDir,
    '--base-ref', bundleCfg.baseRef ?? 'HEAD',
    '--job-name', job.name,
    '--job-kind', job.kind ?? DEFAULT_JOB_KIND,
    '--node-name', node.name,
    ...(bundleCfg.branch ? ['--branch', bundleCfg.branch] : []),
    '--cmd', job.cmd,
  ]
}

/**
 * Unless `--pool` is explicit, CI runners and `KOVO_POOL_OFF=1` default to `--pool off`: an unreachable
 * remote pool node would otherwise cost every batch an SSH ConnectTimeout before the first launch.
 */
export function poolOffByEnv(env) {
  return /^(?:1|true)$/i.test(env.CI ?? '') || env.KOVO_POOL_OFF === '1'
}

/**
 * Parse argv (without node/script). `readFile` and `env` are injectable; `env` defaults to `{}` so
 * parsing stays pure (main() passes process.env).
 */
export function parseArgs(argv, { readFile = (p) => readFileSync(p, 'utf8'), env = {} } = {}) {
  const opts = { jobs: [], maxParallel: Infinity, failFast: false, keepRunning: false, logDir: undefined, onJobDone: undefined, jobTimeoutSec: undefined, help: false }
  let maxParallelGiven = false
  const value = (i, flag) => {
    if (i + 1 >= argv.length) throw new BatchUsageError(`${flag} requires a value`)
    return argv[i + 1]
  }
  for (let i = 0; i < argv.length; i++) {
    let raw = argv[i]
    let inline
    if (raw.startsWith('--') && raw.includes('=') && !raw.startsWith('--job=')) {
      inline = raw.slice(raw.indexOf('=') + 1)
      raw = raw.slice(0, raw.indexOf('='))
    } else if (raw.startsWith('--job=')) {
      inline = raw.slice('--job='.length)
      raw = '--job'
    }
    const take = () => (inline !== undefined ? inline : value(i++, raw))
    switch (raw) {
      case '-h':
      case '--help':
        opts.help = true
        break
      case '--fail-fast':
        opts.failFast = true
        break
      case '--keep-running':
        opts.keepRunning = true
        break
      case '--max-parallel': {
        const v = take()
        if (!/^[1-9]\d{0,3}$/.test(v)) throw new BatchUsageError(`--max-parallel must be a positive integer (got "${v}")`)
        opts.maxParallel = Number(v)
        maxParallelGiven = true
        break
      }
      case '--pool': {
        const v = take()
        if (!POOL_MODES.includes(v)) throw new BatchUsageError(`--pool must be one of ${POOL_MODES.join('|')} (got "${v}")`)
        opts.pool = v
        break
      }
      case '--job-kind': {
        const v = take()
        if (!Object.hasOwn(JOB_PROFILES, v)) throw new BatchUsageError(`--job-kind must be one of ${Object.keys(JOB_PROFILES).join('|')} (got "${v}")`)
        opts.jobKind = v
        break
      }
      case '--pool-poll-sec': {
        const v = take()
        if (!/^[1-9]\d{0,3}$/.test(v)) throw new BatchUsageError(`--pool-poll-sec must be an integer 1..9999 (got "${v}")`)
        opts.poolPollSec = Number(v)
        break
      }
      case '--remote-bundle':
        opts.remoteBundle = true
        break
      case '--remote-repo-dir': {
        const v = take()
        try {
          validateRemoteRepoDir(v)
        } catch (err) {
          throw new BatchUsageError(`--remote-repo-dir: ${err?.message ?? err}`)
        }
        opts.remoteRepoDir = v
        break
      }
      case '--log-dir':
        opts.logDir = take()
        break
      case '--on-job-done': {
        const v = take()
        if (!v.trim()) throw new BatchUsageError('--on-job-done requires a non-empty command')
        opts.onJobDone = v
        break
      }
      case '--job-timeout-sec': {
        const v = take()
        if (!/^[1-9]\d{0,6}$/.test(v) || Number(v) > MAX_JOB_TIMEOUT_SEC) {
          throw new BatchUsageError(`--job-timeout-sec must be an integer 1..${MAX_JOB_TIMEOUT_SEC} (got "${v}")`)
        }
        opts.jobTimeoutSec = Number(v)
        break
      }
      case '--job': {
        const spec = take()
        const eq = spec.indexOf('=')
        if (eq <= 0) throw new BatchUsageError(`--job expects '<name>=<command>' (got "${spec}")`)
        addJob(opts.jobs, { name: spec.slice(0, eq), cmd: spec.slice(eq + 1) })
        break
      }
      case '--jobs-file': {
        const path = take()
        let list
        try {
          list = JSON.parse(readFile(resolve(path)))
        } catch (err) {
          throw new BatchUsageError(`cannot read --jobs-file ${path}: ${err?.message ?? err}`)
        }
        if (!Array.isArray(list)) throw new BatchUsageError(`--jobs-file ${path} must be a JSON array of {name, cmd, cwd?}`)
        for (const job of list) addJob(opts.jobs, job)
        break
      }
      default:
        throw new BatchUsageError(raw.startsWith('-') ? `unknown option ${raw}` : `unexpected argument "${raw}"`)
    }
  }
  if (!opts.help && opts.jobs.length === 0) throw new BatchUsageError('at least one --job or --jobs-file entry is required')
  if (opts.keepRunning && !opts.failFast) throw new BatchUsageError('--keep-running only applies with --fail-fast')
  opts.pool ??= maxParallelGiven || poolOffByEnv(env) ? 'off' : 'auto'
  if (opts.pool === 'remote') {
    const local = opts.jobs.filter((j) => !j.remoteCmd && !resolveRemoteBundleConfig(j, opts, env)).map((j) => j.name)
    if (local.length) {
      throw new BatchUsageError(
        `--pool remote needs a remoteCmd or remote bundle target (--remote-bundle / --remote-repo-dir / remoteBranch) for every job; missing: ${local.join(', ')}`,
      )
    }
  }
  return opts
}

export function resolveLogDir(opts, env = process.env) {
  if (opts.logDir) return resolve(opts.logDir)
  if (env.KOVO_DISPATCH_LOG_DIR?.trim()) return resolve(env.KOVO_DISPATCH_LOG_DIR.trim())
  return join(env.KOVO_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo'), 'worker-logs')
}

/** Batch exit code: first failing code; else 42 if any handoff; else 0. */
export function batchExitCode(jobs) {
  const done = jobs.filter((j) => j.state === 'done').sort((a, b) => a.endedAt - b.endedAt)
  const failed = done.find((j) => j.exit !== 0 && j.exit !== HANDOFF_EXIT_CODE)
  if (failed) return failed.exit
  if (done.some((j) => j.exit === HANDOFF_EXIT_CODE)) return HANDOFF_EXIT_CODE
  return 0
}

/** Read at most the last `maxBytes` of a file as UTF-8 (never loads huge logs whole). */
function readTail(path, maxBytes = 65536) {
  let fd
  try {
    const size = statSync(path).size
    const start = Math.max(0, size - maxBytes)
    const buf = Buffer.alloc(size - start)
    fd = openSync(path, 'r')
    readSync(fd, buf, 0, buf.length, start)
    return buf.toString('utf8')
  } catch {
    return ''
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

function nonEmptyLines(text) {
  return text.split(/\r?\n/).map((l) => l.trimEnd()).filter((l) => l.trim())
}

/** Status line of a log: last `[x] DONE …` / `merge-stream: STATUS …` line, else the last non-empty line. */
export function statusLine(text) {
  const lines = nonEmptyLines(text)
  for (let i = lines.length - 1; i >= 0; i--) if (STATUS_LINE_RE.test(lines[i])) return lines[i]
  return lines.at(-1) ?? ''
}

export function formatDuration(ms) {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`
}

function clip(s, n) {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s
}

/** Render the final summary (header line, aligned table, failed-job tails). */
export function formatTable(jobs, { exitCode, startedAt, now = Date.now(), logDir, reason, pool } = {}) {
  const count = (pred) => jobs.filter(pred).length
  const ok = count((j) => j.state === 'done' && j.exit === 0)
  const handoff = count((j) => j.state === 'done' && j.exit === HANDOFF_EXIT_CODE)
  const failed = count((j) => j.state === 'done' && j.exit !== 0 && j.exit !== HANDOFF_EXIT_CODE)
  const other = (state) => count((j) => j.state === state)
  const header = `[run-batch] ${reason ? `${reason} ` : ''}DONE jobs=${jobs.length} ok=${ok} failed=${failed} handoff=${handoff}` +
    `${other('killed') ? ` killed=${other('killed')}` : ''}${other('running') ? ` running=${other('running')}` : ''}` +
    `${other('pending') ? ` skipped=${other('pending')}` : ''} exit=${exitCode} dur=${formatDuration(now - startedAt)} logs=${logDir}` +
    (pool ? ` pool=${pool} nodes=${poolPlacementSummary(jobs) || '-'}` : '')
  const rows = jobs.map((j) => {
    const exit = j.state === 'done' ? String(j.exit) : j.state === 'pending' ? 'skipped' : j.state
    const dur = j.startedAt ? formatDuration((j.endedAt ?? now) - j.startedAt) : '-'
    return [j.name, exit, dur, clip(j.last || '-', 240), j.logPath ?? '-']
  })
  const head = ['NAME', 'EXIT', 'DUR', 'LAST', 'LOG']
  const widths = head.map((h, c) => (c >= 3 ? 0 : Math.max(h.length, ...rows.map((r) => r[c].length))))
  const fmt = (r) => r.map((cell, c) => (c >= 3 ? cell : cell.padEnd(widths[c]))).join('  ')
  const out = [header, fmt(head), ...rows.map(fmt)]
  for (const j of jobs) {
    if (j.state !== 'done' || j.exit === 0 || j.exit === HANDOFF_EXIT_CODE) continue
    out.push(`--- ${j.name} (exit ${j.exit}) last ${FAILED_TAIL_LINES} lines:`)
    for (const l of nonEmptyLines(j.tail ?? '').slice(-FAILED_TAIL_LINES)) out.push(`  ${clip(l, 240)}`)
  }
  return `${out.join('\n')}\n`
}

/** `local:3,kovo-worker-1:2` (jobs launched per node, pool order of first launch). */
export function poolPlacementSummary(jobs) {
  const counts = new Map()
  for (const j of jobs) if (j.node) counts.set(j.node, (counts.get(j.node) ?? 0) + 1)
  return [...counts].map(([n, c]) => `${n}:${c}`).join(',')
}

function clearJobTimers(job) {
  if (job.timeoutTimer) clearTimeout(job.timeoutTimer)
  if (job.killTimer) clearTimeout(job.killTimer)
  job.timeoutTimer = job.killTimer = undefined
}

function killGroup(job, signal) {
  if (!job.child?.pid) return
  try {
    process.kill(-job.child.pid, signal)
  } catch {
    try {
      job.child.kill(signal)
    } catch {
      // already gone
    }
  }
}

/** The immediate stderr line for a dispatch-worker handoff (exit 42). */
export function handoffLine(job) {
  return `[run-batch] HANDOFF_IMMEDIATE job=${job.name} exit=${job.exit} dur=${formatDuration((job.endedAt ?? Date.now()) - (job.startedAt ?? Date.now()))} log=${job.logPath}\n`
}

/** Env passed to the --on-job-done hook. */
export function jobDoneEnv(job, env = process.env) {
  const durMs = Math.max(0, (job.endedAt ?? Date.now()) - (job.startedAt ?? job.endedAt ?? Date.now()))
  return {
    ...env,
    JOB_NAME: job.name,
    JOB_EXIT: String(job.exit),
    JOB_LOG: job.logPath ?? '',
    JOB_DUR_SEC: String(Math.round(durMs / 1000)),
    ...(job.node ? { JOB_NODE: job.node } : {}),
  }
}

/** Env added to a pool-placed job. */
export function poolJobEnv(node, kind) {
  return { KOVO_POOL_NODE: node.name, KOVO_POOL_HOST: node.local ? '' : node.host ?? node.name, KOVO_POOL_REMOTE: node.local ? '0' : '1', KOVO_POOL_JOB_KIND: kind }
}

/**
 * Pool planner for one batch: which nodes each job may use, plus a TTL-cached probe of the union.
 * Jobs without remoteCmd or a remote bundle target only see the local node.
 */
export function createPoolPlanner(opts, mode, deps = {}) {
  const plannerEnv = deps.env ?? process.env
  const registry = deps.poolNodes ?? loadPoolConfig({ env: deps.env })
  const localNode = registry.find((n) => n.local) ?? { name: 'local', local: true, interactive: true }
  const remotes = registry.filter((n) => !n.local)
  const probe = deps.probePool ?? ((nodes) => probePool({ nodes, sshTimeoutMs: deps.sshTimeoutMs }))
  const remoteEligible = (job) => Boolean(job.remoteCmd || resolveRemoteBundleConfig(job, opts, plannerEnv))
  const nodesFor = (job) => {
    if (mode === 'local' || !remoteEligible(job)) return mode === 'remote' ? [] : [localNode]
    return mode === 'remote' ? remotes : [localNode, ...remotes]
  }
  let cache
  return {
    localNode,
    pollMs: deps.poolPollMs ?? (opts.poolPollSec ?? DEFAULT_POOL_POLL_SEC) * 1000,
    invalidate() {
      cache = undefined
    },
    async state(pendingJobs) {
      const needed = [...new Map(pendingJobs.flatMap(nodesFor).map((n) => [n.name, n])).values()]
      const fresh = cache && Date.now() - cache.at < POOL_PROBE_TTL_MS && needed.every((n) => cache.state.nodes.some((s) => s.name === n.name))
      if (!fresh) cache = { at: Date.now(), state: await probe(needed) }
      return cache.state
    },
    view(state, job) {
      const allowed = new Set(nodesFor(job).map((n) => n.name))
      return state.nodes.filter((n) => allowed.has(n.name))
    },
  }
}

/**
 * Cross-batch inflight ledger. Concurrent `runBatch` calls (e.g. the eager ready nodes of a
 * `kovo-dispatch --dag`) share ONE ledger so placement counts every sibling batch's running jobs, the
 * POOL_FLOOR progress token is granted only when the WHOLE ledger is idle (one token, not one per batch),
 * and POOL_WAIT backpressure holds across batches. A release wakes every waiting batch immediately.
 */
export function createInflightLedger() {
  const live = new Set()
  const waiters = new Set()
  return {
    add(job) {
      live.add(job)
    },
    remove(job) {
      if (!live.delete(job)) return
      for (const w of [...waiters]) w()
    },
    entries() {
      return [...live]
    },
    get size() {
      return live.size
    },
    onRelease(fn) {
      waiters.add(fn)
      return () => waiters.delete(fn)
    },
  }
}

/**
 * Run the batch. deps: { env, stdout, stderr, now, signalTarget, killGraceMs, hookDrainMs } (signalTarget:
 * EventEmitter receiving 'SIGTERM'/'SIGINT'; defaults to `process`). Resolves `{ exitCode, jobs, table }`.
 * Pool mode (opts.pool auto|local|remote) also takes deps { poolNodes, probePool(nodes), poolPollMs,
 * sshTimeoutMs } (defaults: loadPoolConfig(), pool-scheduler probePool, --pool-poll-sec) and an optional
 * shared `inflightLedger` (createInflightLedger) for concurrent batches.
 */
export function runBatch(opts, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const killGraceMs = deps.killGraceMs ?? KILL_GRACE_MS
  const hooks = new Set()
  const signalTarget = deps.signalTarget ?? process
  const logDir = resolveLogDir(opts, env)
  mkdirSync(logDir, { recursive: true, mode: 0o700 })
  const startedAt = Date.now()
  const stamp = new Date(startedAt).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
  const jobs = opts.jobs.map((j) => ({ ...j, state: 'pending', exit: null, last: '', logPath: join(logDir, `batch-${stamp}-${process.pid}-${j.name}.log`) }))
  const poolMode = opts.pool && opts.pool !== 'off' ? opts.pool : undefined
  const pool = poolMode ? createPoolPlanner(opts, poolMode, { ...deps, env }) : undefined
  const ledger = pool ? deps.inflightLedger : undefined

  return new Promise((resolveBatch) => {
    let finished = false
    const finish = async (reason, { killOthers = true } = {}) => {
      if (finished) return
      finished = true
      signalTarget.off?.('SIGTERM', onSigterm)
      signalTarget.off?.('SIGINT', onSigint)
      offLedger?.()
      for (const j of jobs) clearJobTimers(j)
      if (waitTimer) clearTimeout(waitTimer)
      const running = jobs.filter((j) => j.state === 'running')
      if (killOthers && running.length > 0) {
        for (const j of running) {
          j.killing = true
          killGroup(j, 'SIGTERM')
        }
        await Promise.race([
          Promise.all(running.map((j) => j.closed)),
          new Promise((r) => setTimeout(r, killGraceMs).unref?.()),
        ])
        for (const j of running) {
          if (j.state === 'running') killGroup(j, 'SIGKILL')
          ledger?.remove(j)
          j.state = 'killed'
          j.endedAt ??= Date.now()
          j.last = statusLine(readTail(j.logPath)) || j.last
        }
      } else {
        for (const j of running) {
          ledger?.remove(j)
          j.child?.unref?.()
        }
      }
      if (hooks.size > 0) {
        // Signals only get a short grace for in-flight hooks; a normal end waits up to HOOK_DRAIN_MS.
        const drainMs = reason === 'SIGTERM' || reason === 'SIGINT' ? killGraceMs : deps.hookDrainMs ?? HOOK_DRAIN_MS
        await Promise.race([Promise.all([...hooks]), new Promise((r) => setTimeout(r, drainMs).unref?.())])
      }
      let exitCode = batchExitCode(jobs)
      if (reason === 'POOL-ERROR' && exitCode === 0) exitCode = 1
      if (reason === 'SIGTERM') exitCode = 143
      else if (reason === 'SIGINT') exitCode = 130
      const table = formatTable(jobs, { exitCode, startedAt, logDir, pool: poolMode, reason: reason === 'all' ? '' : reason === 'fail-fast' ? 'FAIL-FAST' : reason })
      stdout.write(table)
      resolveBatch({ exitCode, jobs, table, logDir })
    }
    const onSigterm = () => finish('SIGTERM')
    const onSigint = () => finish('SIGINT')
    signalTarget.on?.('SIGTERM', onSigterm)
    signalTarget.on?.('SIGINT', onSigint)

    // ---- pool mode: load-aware placement with admission backpressure ----
    let waitTimer
    let scheduling = false
    let again = false
    let waiting = false
    const running = () => jobs.filter((j) => j.state === 'running')
    /** Running jobs of OTHER batches sharing the ledger (counted for load + the single floor token). */
    const siblings = () => (ledger ? ledger.entries().filter((j) => !jobs.includes(j)) : [])
    const offLedger = ledger?.onRelease(() => {
      if (!waiting || finished) return
      if (waitTimer) clearTimeout(waitTimer)
      waitTimer = undefined
      pool.invalidate()
      schedulePool()
    })
    const failUnplaceable = (job, decision) => {
      job.state = 'done'
      job.exit = POOL_UNAVAILABLE_EXIT_CODE
      job.startedAt = job.endedAt = Date.now()
      const why = decision.rejected?.map((r) => `${r.node}=${r.reason}`).join(',') || decision.reason
      job.last = `[run-batch] POOL no eligible node for kind=${job.kind} (${why})`
      job.tail = job.last
      job.closed = Promise.resolve()
      onJobDone(job)
    }
    const placePending = async () => {
      const pending = jobs.filter((j) => j.state === 'pending')
      if (pending.length === 0) {
        if (running().length === 0) finish('all')
        return
      }
      if (running().length >= opts.maxParallel) return
      const state = await pool.state(pending)
      if (finished) return
      for (const job of pending) {
        if (finished || job.state !== 'pending') continue
        const live = running()
        if (live.length >= opts.maxParallel) return
        job.kind ??= opts.jobKind ?? DEFAULT_JOB_KIND
        const view = pool.view(state, job)
        const others = siblings()
        const load = [...live, ...others].map((j) => ({ node: j.node, kind: j.kind, startedAt: j.startedAt }))
        const decision = selectNode(view, job.kind, inflightLoad(load))
        let node = decision.action === 'place' ? decision.node : undefined
        if (!node && live.length === 0 && !CAPACITY_WAIT_REASONS.includes(decision.reason)) {
          failUnplaceable(job, decision)
          continue
        }
        if (!node && live.length === 0 && others.length === 0) {
          node = decision.bestNode // progress floor: an idle pool (every ledger batch) runs exactly one job
          stderr.write(`[run-batch] POOL_FLOOR job=${job.name} node=${node} headroom=${Math.round(decision.bestHeadroom * 100)}% (pool saturated; batch idle)\n`)
        }
        if (!node) {
          if (!waiting) {
            const best = decision.bestNode ? ` best=${decision.bestNode}:${Math.round(decision.bestHeadroom * 100)}%` : ''
            const pendingN = jobs.filter((j) => j.state === 'pending').length
            const counts = `running=${live.length + others.length} pending=${pendingN} retry=${pool.pollMs / 1000}s`
            stderr.write(`[run-batch] POOL_WAIT reason=${decision.reason}${best} ${counts}\n`)
          }
          waiting = true
          if (!waitTimer) {
            waitTimer = setTimeout(() => {
              waitTimer = undefined
              pool.invalidate()
              schedulePool()
            }, pool.pollMs)
          }
          return
        }
        waiting = false
        const target = view.find((n) => n.name === node)
        start(job, { node: target })
      }
    }
    const schedulePool = async () => {
      if (finished) return
      if (scheduling) {
        again = true
        return
      }
      scheduling = true
      try {
        do {
          again = false
          await placePending()
        } while (again && !finished)
      } catch (err) {
        stderr.write(`[run-batch] POOL-ERROR scheduling failed: ${err?.message ?? err}\n`)
        finish('POOL-ERROR')
      } finally {
        scheduling = false
      }
    }

    const startNext = () => {
      if (finished) return
      if (pool) {
        schedulePool()
        return
      }
      const runningCount = jobs.filter((j) => j.state === 'running').length
      if (runningCount >= opts.maxParallel) return
      const next = jobs.find((j) => j.state === 'pending')
      if (!next) {
        if (runningCount === 0) finish('all')
        return
      }
      start(next)
      startNext()
    }

    const start = (job, { node } = {}) => {
      job.state = 'running'
      job.startedAt ??= Date.now()
      let spawnCmd = 'bash'
      let spawnArgs = ['-c', job.cmd]
      let jobEnv = env
      job.remoteBundleDispatch = false
      if (node) {
        job.node = node.name
        ledger?.add(job) // synchronous with placement: a sibling batch's next decision already sees it
        jobEnv = { ...env, ...poolJobEnv(node, job.kind) }
        if (!node.local) {
          if (job.remoteCmd) {
            spawnArgs = ['-c', job.remoteCmd]
          } else {
            const bundleCfg = resolveRemoteBundleConfig(job, opts, env)
            if (bundleCfg) {
              spawnCmd = process.execPath
              spawnArgs = buildRemoteExecArgs(job, node, bundleCfg)
              job.remoteBundleDispatch = true
            }
          }
        }
      }
      let fd
      try {
        fd = openSync(job.logPath, 'a', 0o600)
      } catch (err) {
        job.state = 'done'
        job.exit = 1
        job.endedAt = Date.now()
        job.last = `cannot open log: ${err?.code ?? err?.message}`
        job.tail = job.last
        job.closed = Promise.resolve()
        onJobDone(job)
        return
      }
      let resolveClosed
      job.closed = new Promise((r) => {
        resolveClosed = r
      })
      try {
        job.child = spawn(spawnCmd, spawnArgs, { cwd: job.cwd ?? process.cwd(), env: jobEnv, detached: true, stdio: ['ignore', fd, fd] })
      } catch (err) {
        closeSync(fd)
        job.state = 'done'
        job.exit = 127
        job.endedAt = Date.now()
        job.last = `spawn failed: ${err?.code ?? err?.message}`
        job.tail = job.last
        resolveClosed()
        onJobDone(job)
        return
      }
      closeSync(fd) // the child holds its own copy
      if (opts.jobTimeoutSec) {
        job.timeoutTimer = setTimeout(() => {
          if (job.state !== 'running' || finished) return
          job.timedOut = true
          killGroup(job, 'SIGTERM') // remote-exec rescues + pulls back a moved HEAD; local workers checkpoint
          job.killTimer = setTimeout(() => {
            if (job.state === 'running') killGroup(job, 'SIGKILL')
          }, timeoutKillGraceMs(job, killGraceMs))
          job.killTimer.unref?.()
        }, opts.jobTimeoutSec * 1000)
        job.timeoutTimer.unref?.()
      }
      job.child.on('error', (err) => {
        job.spawnError = `spawn failed: ${err?.code ?? err?.message}`
      })
      job.child.on('close', (code, sig) => {
        clearJobTimers(job)
        resolveClosed()
        if (job.state !== 'running') return // killed/detached after finish
        if (finished) return
        if (!job.timedOut && job.remoteBundleDispatch && poolMode === 'auto' && code === REMOTE_UNREACHABLE_EXIT_CODE && !job.fellBackLocal && pool) {
          job.fellBackLocal = true
          stderr.write(`[run-batch] REMOTE_FALLBACK_LOCAL job=${job.name} host=${node?.host ?? node?.name ?? 'remote'} (ssh unreachable)\n`)
          start(job, { node: pool.localNode })
          return
        }
        job.state = 'done'
        job.endedAt = Date.now()
        job.tail = readTail(job.logPath, 16384)
        if (job.timedOut) {
          job.exit = TIMEOUT_EXIT_CODE
          job.last = `[run-batch] TIMEOUT after ${opts.jobTimeoutSec}s (killed)`
          job.tail = `${job.tail}\n${job.last}\n`
        } else {
          job.exit = typeof code === 'number' ? code : 128 + (sig === 'SIGKILL' ? 9 : sig === 'SIGINT' ? 2 : 15)
          job.last = statusLine(job.tail) || job.spawnError || ''
        }
        onJobDone(job)
      })
    }

    const runHook = (job) => {
      let hook
      try {
        hook = spawn('sh', ['-c', opts.onJobDone], { cwd: process.cwd(), env: jobDoneEnv(job, env), stdio: ['ignore', 'pipe', 'pipe'] })
      } catch (err) {
        stderr.write(`[run-batch] on-job-done hook for ${job.name} failed to start: ${err?.code ?? err?.message}\n`)
        return
      }
      const forward = (chunk) => stderr.write(chunk)
      hook.stdout?.on('data', forward)
      hook.stderr?.on('data', forward)
      const done = new Promise((r) => {
        hook.on('error', (err) => {
          stderr.write(`[run-batch] on-job-done hook for ${job.name} failed to start: ${err?.code ?? err?.message}\n`)
          r()
        })
        hook.on('close', (code, sig) => {
          if (code !== 0) stderr.write(`[run-batch] on-job-done hook for ${job.name} exited ${code ?? sig}\n`)
          r()
        })
      })
      hooks.add(done)
      done.then(() => hooks.delete(done))
    }

    const onJobDone = (job) => {
      ledger?.remove(job)
      if (job.exit === HANDOFF_EXIT_CODE) stderr.write(handoffLine(job))
      if (opts.onJobDone) runHook(job)
      if (opts.failFast && job.exit !== 0 && job.exit !== HANDOFF_EXIT_CODE) {
        finish('fail-fast', { killOthers: !opts.keepRunning })
        return
      }
      startNext()
    }

    startNext()
  })
}

async function main() {
  let opts
  try {
    opts = parseArgs(process.argv.slice(2), { env: process.env })
  } catch (err) {
    if (err instanceof BatchUsageError) {
      process.stderr.write(`[run-batch] error: ${err.message}\n\n${USAGE}`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
    throw err
  }
  if (opts.help) {
    process.stdout.write(USAGE)
    return
  }
  if (opts.pool !== 'off') {
    try {
      loadPoolConfig() // fail fast on a malformed KOVO_COMPUTE_POOL / compute-pool.json
    } catch (err) {
      if (!(err instanceof PoolConfigError)) throw err
      process.stderr.write(`[run-batch] error: ${err.message}\n`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
  }
  const { exitCode } = await runBatch(opts)
  process.exitCode = exitCode
  // --keep-running leaves detached jobs; do not wait on their handles.
  if (opts.keepRunning) setImmediate(() => process.exit(exitCode))
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[run-batch] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
