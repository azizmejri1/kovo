/**
 * C29-LATENCY S1: timed-out dispatch runs never lose completed work (extracted helper; no imports back
 * from the dispatch scripts, which all import this module):
 *   - remote SIGTERM rescue (`pool-scheduler remote-exec`): forward SIGTERM to the remote job's process
 *     group (CMD_PID, recorded in `$REMOTE_TMP/cmd.pid`), grant REMOTE_RESCUE_GRACE_MS for the worker to
 *     checkpoint, and pull `out.bundle` back whenever HEAD moved — regardless of the exit code;
 *   - run-batch timeout kill grace sized for that rescue (remote-bundle) or a local worker checkpoint;
 *   - ONE worktree checkpoint primitive (`checkpointWorktree`) for timeout / failure rescue and for the
 *     dirty resume worktree auto-checkpoint that runs BEFORE `localPinReason` placement;
 *   - live `[dispatch-worker] PROGRESS` heartbeats (emitted by dispatch-worker, passed through unbuffered
 *     by worker-exec) and the `handoff-postcommit` tag for exit-42 stops after a commit on a clean tree.
 */

import { JOB_PROFILES } from './pool-profiles.mjs'

/** Remote rescue window after a SIGTERM: the remote worker checkpoints and the job script bundles HEAD. */
export const REMOTE_RESCUE_GRACE_MS = 90_000
/** Extra run-batch kill grace on top of the rescue window for the scp + `git fetch` bundle pull-back. */
const REMOTE_RESCUE_PULL_MARGIN_MS = 60_000
/** run-batch kill grace for a timed-out local Claude worker: abort the session, then commit the checkpoint. */
const LOCAL_CHECKPOINT_GRACE_MS = 15_000
/** dispatch-worker heartbeat cadence while a worker session runs. */
const PROGRESS_HEARTBEAT_MS = 60_000
export const PROGRESS_PREFIX = '[dispatch-worker] PROGRESS'
export const HANDOFF_POSTCOMMIT_STATUS = 'handoff-postcommit'
const REMOTE_CMD_PID_FILE = 'cmd.pid'
const REMOTE_TMP_PATH_RE = /^\/[A-Za-z0-9._/@+-]+$/
const PID_WAIT_TRIES = 20
/** Upper bound of the rescue signal script's pid-file wait (0.5s polls) plus slack for the kill itself. */
export const REMOTE_SIGNAL_PID_WAIT_MS = PID_WAIT_TRIES * 500 + 5000

export const timeoutCheckpointSubject = stream => `wip(${stream}): timeout-checkpoint`
const resumeCheckpointSubject = stream => `wip(${stream}): resume-checkpoint before placement`

// ---------------------------------------------------------------------------------------------
// Remote SIGTERM rescue (pool-scheduler remote-exec)
// ---------------------------------------------------------------------------------------------

/** Remote job-script line recording the job's process-group leader for the SIGTERM rescue. */
export const REMOTE_CMD_PID_LINE = `printf '%s\\n' "$CMD_PID" > "$REMOTE_TMP/${REMOTE_CMD_PID_FILE}"`

/** POSIX sh run over a second ssh: SIGTERM the remote job's process group (waits briefly for the pid file). */
export function buildRemoteCmdSignalScript(remoteTmp) {
  if (
    typeof remoteTmp !== 'string' ||
    !REMOTE_TMP_PATH_RE.test(remoteTmp) ||
    remoteTmp.includes('..')
  ) {
    throw new TypeError(`invalid remote tmp dir ${JSON.stringify(remoteTmp)}`)
  }
  const pidFile = `${remoteTmp}/${REMOTE_CMD_PID_FILE}`
  return [
    `i=0; while [ ! -s "${pidFile}" ] && [ "$i" -lt ${PID_WAIT_TRIES} ]; do sleep 0.5; i=$((i + 1)); done`,
    `P=$(cat "${pidFile}" 2>/dev/null || true)`,
    'if [ -z "$P" ]; then echo "kovo-rescue: no remote CMD_PID" >&2; exit 3; fi',
    'kill -TERM -- "-$P" 2>/dev/null || kill -TERM "$P"',
  ].join('\n')
}

function defaultKillGroup(child, say) {
  try {
    process.kill(-child.pid, 'SIGTERM')
  } catch (groupErr) {
    try {
      child.kill('SIGTERM')
    } catch (err) {
      say(
        `[pool-scheduler] REMOTE_RESCUE_KILL_FAILED pid=${child.pid} group=${groupErr?.code} child=${err?.code ?? err?.message}`,
      )
    }
  }
}

/**
 * Local half of the remote SIGTERM rescue. `listen(target)` handles SIGTERM / SIGINT on `target` (the CLI
 * passes `process`); the first signal forwards SIGTERM to the remote CMD_PID via `signalRemote(remoteTmp)`
 * and arms a `graceMs` timer that terminates the (detached) ssh stream child; a second signal kills it now.
 * The caller keeps reading the stream, so the job script's OUT_SHA marker still arrives and the bundle is
 * pulled back. `settle()` disarms the timer once the stream closed.
 */
export function createRemoteRescue({
  signalRemote,
  graceMs = REMOTE_RESCUE_GRACE_MS,
  say = () => {},
  deps = {},
} = {}) {
  const timers = deps.timers ?? globalThis
  const killGroup = deps.killGroup ?? (child => defaultKillGroup(child, say))
  let child = null
  let remoteTmp = null
  let signal = null
  let timer = null
  const killChild = why => {
    if (!child) return
    say(`[pool-scheduler] REMOTE_RESCUE_KILL_STREAM why=${why} pid=${child.pid}`)
    killGroup(child)
  }
  const forward = () => {
    say(
      `[pool-scheduler] REMOTE_RESCUE signal=${signal} grace=${Math.round(graceMs / 1000)}s: SIGTERM -> remote CMD_PID`,
    )
    Promise.resolve()
      .then(() => signalRemote(remoteTmp))
      .then(
        r => {
          if (r && r.code !== 0)
            say(
              `[pool-scheduler] REMOTE_RESCUE_SIGNAL_FAILED code=${r.code} ${String(r.stderr ?? r.error ?? '').trim()}`,
            )
        },
        err => say(`[pool-scheduler] REMOTE_RESCUE_SIGNAL_FAILED error=${err?.message ?? err}`),
      )
    timer = timers.setTimeout(() => {
      timer = null
      killChild('grace-expired')
    }, graceMs)
    timer?.unref?.()
  }
  const trigger = sig => {
    if (signal) return killChild('second-signal')
    signal = sig
    if (child) return forward()
    say(`[pool-scheduler] REMOTE_RESCUE signal=${sig} stage=no-remote-job (nothing to rescue)`)
  }
  return {
    get signal() {
      return signal
    },
    attach(c, tmp) {
      child = c
      remoteTmp = tmp
    },
    settle() {
      if (timer) timers.clearTimeout(timer)
      timer = null
      child = null
    },
    listen(target) {
      if (typeof target?.on !== 'function') return () => {}
      const handlers = { SIGTERM: () => trigger('SIGTERM'), SIGINT: () => trigger('SIGINT') }
      for (const [k, h] of Object.entries(handlers)) target.on(k, h)
      return () => {
        for (const [k, h] of Object.entries(handlers)) target.off?.(k, h)
      }
    },
  }
}

/** remote-exec exit for a job stream: a rescued (signalled) run never reports success. */
export function remoteJobExitCode(code, signal, unreachableCode) {
  if (code && code !== unreachableCode) return code
  if (signal) return signal === 'SIGINT' ? 130 : 143
  return code === 0 ? 0 : 1
}

/** run-batch SIGTERM->SIGKILL grace for a timed-out job: room for the remote rescue or a local checkpoint. */
export function timeoutKillGraceMs(job, killGraceMs) {
  if (job?.remoteBundleDispatch)
    return Math.max(killGraceMs, REMOTE_RESCUE_GRACE_MS + REMOTE_RESCUE_PULL_MARGIN_MS)
  if (JOB_PROFILES[job?.kind]?.requiresClaude)
    return Math.max(killGraceMs, LOCAL_CHECKPOINT_GRACE_MS)
  return killGraceMs
}

// ---------------------------------------------------------------------------------------------
// Worktree checkpoints (one primitive: timeout / failure rescue + dirty resume auto-checkpoint)
// ---------------------------------------------------------------------------------------------

/**
 * Stage everything except `excludes` and commit it as `subject` (`--no-verify`, fallback identity).
 * `git(cwd, args) -> { code, stdout }`. -> `{ committed, error }` (error null when nothing to commit).
 */
export function checkpointWorktree(wt, { subject, git, excludes = [] }) {
  const add = git(wt, ['add', '-A', '--', '.', ...excludes.map(p => `:(exclude)${p}`)])
  if (add.code !== 0) return { committed: false, error: 'git-add-failed' }
  if (git(wt, ['diff', '--cached', '--quiet']).code === 0) return { committed: false, error: null }
  const ident = git(wt, ['config', 'user.email']).stdout
    ? []
    : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
  const c = git(wt, [...ident, 'commit', '--no-verify', '-q', '-m', subject])
  return c.code === 0
    ? { committed: true, error: null }
    : { committed: false, error: 'git-commit-failed' }
}

/**
 * Auto-checkpoint every dirty, checked-out `<branchPrefix><stream>` resume worktree BEFORE placement, so a
 * retry on a dirty worktree is not pinned local by `localPinReason`. Never for `--pool local` / dry runs.
 */
export function checkpointDirtyResumes(opts, ctx, { branchPrefix, git, excludes, say = () => {} }) {
  if (opts.dryRun || opts.pool === 'local') return []
  const done = []
  for (const job of opts.jobs ?? []) {
    if (job.mode !== 'implement' || job.targetMirror) continue
    const wt = ctx.worktreeByBranch.get(`${branchPrefix}${job.stream}`)
    if (wt === undefined || !ctx.worktreeDirty(wt)) continue
    const r = checkpointWorktree(wt, {
      subject: resumeCheckpointSubject(job.stream),
      git,
      excludes,
    })
    say(
      `[kovo-dispatch] RESUME_AUTO_CHECKPOINT job=${job.stream} worktree=${wt} committed=${r.committed ? 1 : 0}${r.error ? ` reason=${r.error}` : ''}`,
    )
    done.push({ stream: job.stream, worktree: wt, ...r })
  }
  return done
}

// ---------------------------------------------------------------------------------------------
// Progress heartbeats + post-commit handoff tag (dispatch-worker) and live passthrough (worker-exec)
// ---------------------------------------------------------------------------------------------

function formatElapsed(ms) {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`
}

/**
 * HEAD / commits-since-start / dirtiness of a worker worktree. `gitOut(cwd, args) -> string | null`,
 * `dirtyLines(wt) -> string[] | null` (null = unreadable -> `dirty: null`, never tagged clean).
 */
export function worktreeProgressFacts({ worktree, startHead, gitOut, dirtyLines }) {
  const head = gitOut(worktree, ['rev-parse', 'HEAD'])
  const moved = Boolean(startHead && head && head !== startHead)
  const count = moved ? Number(gitOut(worktree, ['rev-list', '--count', `${startHead}..HEAD`])) : 0
  const dirty = dirtyLines(worktree)
  return {
    head,
    commits: Number.isInteger(count) ? count : null,
    dirty: dirty === null ? null : dirty.length > 0,
  }
}

export function formatProgressLine({ elapsedMs, head, commits, dirty }) {
  const d = dirty === null || dirty === undefined ? '-' : dirty ? 1 : 0
  return `${PROGRESS_PREFIX} elapsed=${formatElapsed(elapsedMs)} head=${head ? head.slice(0, 8) : '-'} commits=${commits ?? '-'} dirty=${d}\n`
}

/** Periodic PROGRESS heartbeat (unref'd interval; `stop()` disposes it). */
export function startProgressHeartbeat({
  write,
  probe,
  startedAt,
  intervalMs = PROGRESS_HEARTBEAT_MS,
  now = Date.now,
  timers = globalThis,
}) {
  if (!(intervalMs > 0)) return { stop() {} }
  const timer = timers.setInterval(() => {
    write(formatProgressLine({ elapsedMs: now() - startedAt, ...probe() }))
  }, intervalMs)
  timer?.unref?.()
  return { stop: () => timers.clearInterval(timer) }
}

/** `{ startHead, head, commits }` when an exit-42 stop came after >= 1 commit on a clean tree, else null. */
export function postCommitStop({ startHead, facts }) {
  if (!startHead || !facts?.head || facts.head === startHead || facts.dirty !== false) return null
  return { startHead, head: facts.head, commits: facts.commits }
}

/**
 * Stdout sink for worker-exec: `[dispatch-worker] PROGRESS` lines go to `live` immediately (so run-batch
 * logs and the remote ssh stream see them while the worker runs); everything else is buffered for `text()`.
 */
export function createProgressPassthrough(live) {
  let buffered = ''
  let pending = ''
  return {
    write(chunk) {
      pending += String(chunk)
      let nl
      while ((nl = pending.indexOf('\n')) !== -1) {
        const line = pending.slice(0, nl + 1)
        pending = pending.slice(nl + 1)
        if (line.startsWith(PROGRESS_PREFIX)) live.write(line)
        else buffered += line
      }
      return true
    },
    text: () => buffered + pending,
  }
}
