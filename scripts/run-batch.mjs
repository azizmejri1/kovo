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
 * Zero dependencies. Exit code: 0 when every job exited 0; otherwise the first failing job's exit
 * code (in completion order); 42 when the only non-zero exits are 42 (dispatch-worker handoffs).
 */

import { spawn } from 'node:child_process'
import { closeSync, mkdirSync, openSync, readFileSync, readSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export const HANDOFF_EXIT_CODE = 42
export const USAGE_EXIT_CODE = 2
export const FAILED_TAIL_LINES = 10
export const KILL_GRACE_MS = 3000
export const TIMEOUT_EXIT_CODE = 124
export const MAX_JOB_TIMEOUT_SEC = 7 * 24 * 3600
/** At batch end, wait at most this long for still-running --on-job-done hooks before exiting. */
export const HOOK_DRAIN_MS = 30_000
const STATUS_LINE_RE = /^(?:\[[\w.-]+\] DONE\b|merge-stream: [A-Z_]+\b)/

export const USAGE = `Usage: node scripts/run-batch.mjs [options] --job '<name>=<shell command>' [--job ...] [--jobs-file <json>]

Run jobs in parallel; print ONE summary table when all are done (one coordinator wakeup per batch).

Options:
  --job '<name>=<cmd>'   A job (bash -c <cmd>, cwd = current dir). Repeatable.
  --jobs-file <path>     JSON array of {"name": "...", "cmd": "...", "cwd"?: "..."}.
  --max-parallel <n>     Max concurrently running jobs (default: all).
  --fail-fast            On the first failing job (exit != 0 and != ${HANDOFF_EXIT_CODE}), print the table now,
                         kill the other running jobs (process groups), skip pending ones, exit non-zero.
  --keep-running         With --fail-fast: leave the other running jobs running (detached) instead.
  --on-job-done <cmd>    Run \`sh -c <cmd>\` as soon as EACH job finishes (non-blocking; env JOB_NAME,
                         JOB_EXIT, JOB_LOG, JOB_DUR_SEC). Hook output goes to stderr; hook failures never
                         change the batch exit code. The batch waits <= ${HOOK_DRAIN_MS / 1000}s for hooks at the end.
                         Jobs killed by --fail-fast or a signal get no hook (they appear in the table).
  --job-timeout-sec <n>  Kill a job still running after n seconds (process group SIGTERM, then SIGKILL
                         after ${KILL_GRACE_MS / 1000}s); it exits ${TIMEOUT_EXIT_CODE} (a failure). Default: no timeout.
  --log-dir <dir>        Per-job log dir (default: $KOVO_DISPATCH_LOG_DIR or
                         \${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs).
  -h, --help             Show this help.

Output: table NAME | EXIT | DUR | LAST (status line or last non-empty output line) | LOG,
then the last <= ${FAILED_TAIL_LINES} log lines of each failed job. A job exiting ${HANDOFF_EXIT_CODE} prints
[run-batch] HANDOFF_IMMEDIATE job=<name> exit=${HANDOFF_EXIT_CODE} dur=<dur> log=<log> to stderr right away.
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
  jobs.push({ name: job.name, cmd: job.cmd, ...(job.cwd ? { cwd: resolve(job.cwd) } : {}) })
}

/** Parse argv (without node/script). `readFile` is injectable for tests. */
export function parseArgs(argv, { readFile = (p) => readFileSync(p, 'utf8') } = {}) {
  const opts = { jobs: [], maxParallel: Infinity, failFast: false, keepRunning: false, logDir: undefined, onJobDone: undefined, jobTimeoutSec: undefined, help: false }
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
export function formatTable(jobs, { exitCode, startedAt, now = Date.now(), logDir, reason } = {}) {
  const count = (pred) => jobs.filter(pred).length
  const ok = count((j) => j.state === 'done' && j.exit === 0)
  const handoff = count((j) => j.state === 'done' && j.exit === HANDOFF_EXIT_CODE)
  const failed = count((j) => j.state === 'done' && j.exit !== 0 && j.exit !== HANDOFF_EXIT_CODE)
  const other = (state) => count((j) => j.state === state)
  const header = `[run-batch] ${reason ? `${reason} ` : ''}DONE jobs=${jobs.length} ok=${ok} failed=${failed} handoff=${handoff}` +
    `${other('killed') ? ` killed=${other('killed')}` : ''}${other('running') ? ` running=${other('running')}` : ''}` +
    `${other('pending') ? ` skipped=${other('pending')}` : ''} exit=${exitCode} dur=${formatDuration(now - startedAt)} logs=${logDir}`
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
  return { ...env, JOB_NAME: job.name, JOB_EXIT: String(job.exit), JOB_LOG: job.logPath ?? '', JOB_DUR_SEC: String(Math.round(durMs / 1000)) }
}

/**
 * Run the batch. deps: { env, stdout, stderr, now, signalTarget, killGraceMs, hookDrainMs } (signalTarget:
 * EventEmitter receiving 'SIGTERM'/'SIGINT'; defaults to `process`). Resolves `{ exitCode, jobs, table }`.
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

  return new Promise((resolveBatch) => {
    let finished = false
    const finish = async (reason, { killOthers = true } = {}) => {
      if (finished) return
      finished = true
      signalTarget.off?.('SIGTERM', onSigterm)
      signalTarget.off?.('SIGINT', onSigint)
      for (const j of jobs) clearJobTimers(j)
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
          j.state = 'killed'
          j.endedAt ??= Date.now()
          j.last = statusLine(readTail(j.logPath)) || j.last
        }
      } else {
        for (const j of running) j.child?.unref?.()
      }
      if (hooks.size > 0) {
        // Signals only get a short grace for in-flight hooks; a normal end waits up to HOOK_DRAIN_MS.
        const drainMs = reason === 'SIGTERM' || reason === 'SIGINT' ? killGraceMs : deps.hookDrainMs ?? HOOK_DRAIN_MS
        await Promise.race([Promise.all([...hooks]), new Promise((r) => setTimeout(r, drainMs).unref?.())])
      }
      let exitCode = batchExitCode(jobs)
      if (reason === 'SIGTERM') exitCode = 143
      else if (reason === 'SIGINT') exitCode = 130
      const table = formatTable(jobs, { exitCode, startedAt, logDir, reason: reason === 'all' ? '' : reason === 'fail-fast' ? 'FAIL-FAST' : reason })
      stdout.write(table)
      resolveBatch({ exitCode, jobs, table, logDir })
    }
    const onSigterm = () => finish('SIGTERM')
    const onSigint = () => finish('SIGINT')
    signalTarget.on?.('SIGTERM', onSigterm)
    signalTarget.on?.('SIGINT', onSigint)

    const startNext = () => {
      if (finished) return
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

    const start = (job) => {
      job.state = 'running'
      job.startedAt = Date.now()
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
        job.child = spawn('bash', ['-c', job.cmd], { cwd: job.cwd ?? process.cwd(), env, detached: true, stdio: ['ignore', fd, fd] })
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
          killGroup(job, 'SIGTERM')
          job.killTimer = setTimeout(() => {
            if (job.state === 'running') killGroup(job, 'SIGKILL')
          }, killGraceMs)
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
    opts = parseArgs(process.argv.slice(2))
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
