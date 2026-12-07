#!/usr/bin/env node
/**
 * Single rolling merge-train queue (one consumer owns <base>; zero MERGE_DEFERRED / BASE_MOVED races).
 *
 * Producers (workers, dispatch, the merge-queue daemon's branch discovery) `enqueueBranch()` tickets into
 * `${KOVO_STATE_DIR:-$KOVO_GATE_STATE_DIR:-$HOME/.config/kovo}/merge-train-queue.json`. Every
 * read-modify-write runs under an exclusive `flock` on `<queue>.lock` (kernel-released on process death,
 * so a crashed producer never wedges the queue) and is published by tmp + rename (readers never see a
 * torn file). The ONE consumer (`merge-batch.mjs --from-queue`, driven by
 * `merge-queue-daemon.mjs --watch|--drain`) claims every ready ticket with `dequeueReadyBatch()`, gates
 * them as ONE merged tip, and settles each claim with `applyBatchResults()` / `markLanded()` /
 * `markFailed()`. Settlement is SHA-guarded: a branch re-enqueued at a new head while its old head was
 * in flight stays queued for the next rolling cycle instead of being marked landed/failed.
 *
 * Also hosts two merge-lane helpers that must stay fail-closed:
 *   - `verifyPremergeReview()`: a `refs/notes/premerge-opus-review` note lets merge-batch skip ONLY the
 *     redundant per-branch Opus seam review, and only when the note is a concrete PASS bound to the
 *     branch's exact tree SHA AND the exact base SHA being merged onto. Anything else -> full review.
 *     The merged-tree worker-gate and the R3-05 kernel review lane are never skipped.
 *   - `redLockFields()` / `describeRedLock()`: structured `failed_jobs=` / `failed_tests=` diagnostics for
 *     `main-red.lock` (from `gh run view --json jobs` + the failed-job log) so repair workers dispatch
 *     without manual triage.
 *
 * CLI:
 *   node scripts/lib/merge-train-queue.mjs enqueue --branch <b> [--sha <s>] [--stream <id>] [--repo <dir>]
 *                                                  [--preflight-verified] [--opus-review-sha <s>]
 *   node scripts/lib/merge-train-queue.mjs status
 *   node scripts/lib/merge-train-queue.mjs red-lock-fields --run <gh-run-id> [--gh <bin>]
 */
import { spawn, spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  watch,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const SCRIPT_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
export const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1'
export const PREMERGE_NOTES_REF = 'refs/notes/premerge-opus-review'
/** Claims per rolling cycle (the merged-tip gate + O(log N) bisect stay cheap at this width). */
export const MAX_BATCH = 12
/** Dequeues a ticket may spend on re-queue outcomes (conflict / base moved / gate unavailable). */
export const MAX_ATTEMPTS = 3
const LOCK_WAIT_SEC = 15
const GH_TIMEOUT_MS = 4000
const MAX_DIAG_ITEMS = 12
const SHA_RE = /^[0-9a-f]{40}$/
const LANDED = new Set(['MERGED', 'NOOP'])
const REQUEUE = new Set(['CONFLICT_DEFERRED', 'BASE_MOVED', 'GATE_UNAVAILABLE', 'UNRESOLVED'])
/** Outcomes that say nothing about the branch itself: re-queue without spending an attempt. */
const NEUTRAL = new Set(['BLOCKED_RED_MAIN', 'WOULD_MERGE'])
const PLACEHOLDER_REVIEWERS = new Set(['', 'self', 'tbd', 'none', 'claude', 'opus', 'unknown'])

function log(msg) {
  process.stderr.write(`merge-train-queue: ${msg}\n`)
}

export function queueStateDir(env = process.env) {
  return env.KOVO_STATE_DIR || env.KOVO_GATE_STATE_DIR || join(homedir(), '.config', 'kovo')
}

export function queuePath(env = process.env) {
  return join(queueStateDir(env), 'merge-train-queue.json')
}

// --------------------------------------------------------------------------------------------
// flock-serialized critical sections
// --------------------------------------------------------------------------------------------

/**
 * Acquire an exclusive `flock` on `lockPath`. The lock is taken by `flock(1)` on a file descriptor
 * this process owns (flock locks belong to the open file description, so it stays held after the
 * helper exits) and is released when the fd is closed or this process dies. Node opens files with
 * O_CLOEXEC, so spawned children never inherit (and never pin) the lock.
 * Returns `{ release }` or `null` when the lock is busy.
 */
export function acquireQueueLock(lockPath, waitSeconds = 0) {
  mkdirSync(dirname(lockPath), { recursive: true })
  const fd = openSync(lockPath, 'a')
  const args =
    waitSeconds > 0 ? ['-w', String(waitSeconds), '-E', '75', '3'] : ['-n', '-E', '75', '3']
  const r = spawnSync('flock', args, { stdio: ['ignore', 'ignore', 'pipe', fd], encoding: 'utf8' })
  if (r.error) {
    closeSync(fd)
    throw new Error(`flock(1) is required for the merge queue lock: ${r.error.message}`)
  }
  if (r.status === 75 || r.status === 1) {
    closeSync(fd)
    return null
  }
  if (r.status !== 0) {
    closeSync(fd)
    throw new Error(`flock on ${lockPath} failed (rc=${r.status}): ${(r.stderr || '').trim()}`)
  }
  try {
    writeFileSync(`${lockPath}.owner`, `pid=${process.pid}\nsince=${new Date().toISOString()}\n`)
  } catch (err) {
    log(`notice — could not write lock owner file: ${err.message}`)
  }
  let released = false
  return {
    release() {
      if (released) return
      released = true
      try {
        unlinkSync(`${lockPath}.owner`)
      } catch (err) {
        if (err.code !== 'ENOENT') log(`notice — could not remove lock owner file: ${err.message}`)
      }
      closeSync(fd)
    },
  }
}

function emptyQueue() {
  return { schema: QUEUE_SCHEMA, updatedAt: null, entries: [] }
}

/** Read the queue (no lock). Missing -> empty; a corrupt file is a hard error (never silently reset). */
export function readQueue(file = queuePath()) {
  if (!existsSync(file)) return emptyQueue()
  const data = JSON.parse(readFileSync(file, 'utf8'))
  if (!data || data.schema !== QUEUE_SCHEMA || !Array.isArray(data.entries)) {
    throw new Error(`merge-train queue ${file} has an unexpected schema; refusing to overwrite it`)
  }
  return data
}

/** Run `mutate(queue)` under the queue flock and atomically publish any change. Returns mutate's value. */
export function withQueue(file, mutate) {
  const lock = acquireQueueLock(`${file}.lock`, LOCK_WAIT_SEC)
  if (!lock) throw new Error(`merge-train queue lock ${file}.lock busy for ${LOCK_WAIT_SEC}s`)
  try {
    const q = readQueue(file)
    const before = JSON.stringify(q)
    const out = mutate(q)
    if (JSON.stringify(q) === before) return out // no-op: never touch the file (watchers would spin)
    q.updatedAt = new Date().toISOString()
    const tmp = `${file}.tmp.${process.pid}`
    writeFileSync(tmp, `${JSON.stringify(q, null, 2)}\n`)
    renameSync(tmp, file)
    return out
  } finally {
    lock.release()
  }
}

// --------------------------------------------------------------------------------------------
// Producer / consumer API
// --------------------------------------------------------------------------------------------

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err.code === 'EPERM'
  }
}

/**
 * Upsert a ticket. Same branch + same SHA is idempotent (a `failed` ticket stays failed until the branch
 * moves, so a deterministic failure is never re-gated in a loop); a new SHA re-arms the ticket as `queued`.
 */
export function enqueueBranch(
  ticket,
  { file = queuePath(), now = () => new Date().toISOString() } = {},
) {
  const { branch, sha } = ticket
  if (!branch || typeof branch !== 'string') throw new Error('enqueueBranch: branch is required')
  if (!SHA_RE.test(String(sha || '')))
    throw new Error(`enqueueBranch: ${branch} needs a 40-hex sha`)
  return withQueue(file, q => {
    const at = now()
    const fields = {
      stream: ticket.stream || branch.replace(/^agents\//, ''),
      preflightVerified: ticket.preflightVerified === true,
      opusReviewSha: SHA_RE.test(String(ticket.opusReviewSha || '')) ? ticket.opusReviewSha : null,
    }
    const cur = q.entries.find(e => e.branch === branch)
    if (cur && cur.sha === sha) {
      // Same head: only ever ADD facts (a bare discovery re-enqueue never erases a worker's attestation).
      cur.stream = ticket.stream || cur.stream
      cur.preflightVerified = cur.preflightVerified || fields.preflightVerified
      cur.opusReviewSha = fields.opusReviewSha || cur.opusReviewSha
      return { ...cur, enqueued: false }
    }
    const entry = {
      branch,
      sha,
      ...fields,
      state: 'queued',
      attempts: 0,
      enqueuedAt: at,
      updatedAt: at,
      status: null,
      reason: '',
    }
    if (cur) Object.assign(cur, entry, { claimedBy: null, claimedAt: null })
    else q.entries.push(entry)
    return { ...entry, enqueued: true }
  })
}

/**
 * Atomically claim up to `max` queued tickets (oldest first) for ONE rolling cycle. In-flight claims held
 * by a dead consumer are reclaimed first. Returns the claimed tickets (copies).
 */
export function dequeueReadyBatch({
  file = queuePath(),
  max = MAX_BATCH,
  claimant = process.pid,
} = {}) {
  return withQueue(file, q => {
    const at = new Date().toISOString()
    for (const e of q.entries) {
      if (e.state === 'in_flight' && !pidAlive(e.claimedBy))
        Object.assign(e, { state: 'queued', claimedBy: null, updatedAt: at })
    }
    const ready = q.entries
      .filter(e => e.state === 'queued')
      .sort((a, b) => String(a.enqueuedAt).localeCompare(String(b.enqueuedAt)))
      .slice(0, max)
    for (const e of ready) {
      Object.assign(e, {
        state: 'in_flight',
        claimedBy: claimant,
        claimedAt: at,
        updatedAt: at,
        attempts: (e.attempts || 0) + 1,
      })
    }
    return ready.map(e => ({ ...e }))
  })
}

function settle(q, branch, sha, patch) {
  const e = q.entries.find(x => x.branch === branch)
  if (!e || e.sha !== sha) return false // re-enqueued at a newer head while in flight: leave it queued
  Object.assign(e, patch, { claimedBy: null, updatedAt: new Date().toISOString() })
  return true
}

export function markLanded(branch, sha, { file = queuePath(), landedSha = '' } = {}) {
  const reason = landedSha ? `landed ${landedSha}` : ''
  return withQueue(file, q => settle(q, branch, sha, { state: 'landed', status: 'MERGED', reason }))
}

export function markFailed(
  branch,
  sha,
  { file = queuePath(), status = 'FAILED', reason = '' } = {},
) {
  return withQueue(file, q => settle(q, branch, sha, { state: 'failed', status, reason }))
}

function verdictPatch(r, attempts) {
  const base = { status: r.status, reason: r.note || '' }
  if (LANDED.has(r.status)) return [{ ...base, state: 'landed' }, 'landed']
  if (NEUTRAL.has(r.status))
    return [{ ...base, state: 'queued', attempts: Math.max(0, attempts - 1) }, 'requeued']
  if (!REQUEUE.has(r.status)) return [{ ...base, state: 'failed' }, 'failed']
  if (attempts < MAX_ATTEMPTS) return [{ ...base, state: 'queued' }, 'requeued']
  return [
    {
      ...base,
      state: 'failed',
      reason: `re-queue budget exhausted after ${attempts} attempt(s): ${base.reason}`,
    },
    'failed',
  ]
}

/**
 * Settle every claimed ticket from a merge-batch summary `results` array in ONE locked write.
 * MERGED/NOOP -> landed; conflict / base-moved / gate-unavailable -> re-queued (until MAX_ATTEMPTS);
 * red-main / dry-run -> re-queued without spending an attempt; everything else -> failed.
 */
export function applyBatchResults(claimed, results, { file = queuePath() } = {}) {
  const byBranch = new Map((results || []).map(r => [r.branch, r]))
  return withQueue(file, q => {
    const out = { landed: [], requeued: [], failed: [], stale: [] }
    for (const c of claimed) {
      const r = byBranch.get(c.branch) || { status: 'UNRESOLVED', note: 'no merge-batch verdict' }
      const cur = q.entries.find(x => x.branch === c.branch)
      const attempts = cur ? cur.attempts || 0 : 0
      const [patch, bucket] = verdictPatch(r, attempts)
      if (settle(q, c.branch, c.sha, patch)) out[bucket].push(c.branch)
      else out.stale.push(c.branch)
    }
    return out
  })
}

/** Put claims back (consumer crashed before producing verdicts). */
export function releaseClaims(claimed, { file = queuePath() } = {}) {
  return withQueue(file, q => {
    for (const c of claimed) {
      const e = q.entries.find(x => x.branch === c.branch)
      if (!e || e.sha !== c.sha || e.state !== 'in_flight') continue
      settle(q, c.branch, c.sha, { state: 'queued', attempts: Math.max(0, (e.attempts || 1) - 1) })
    }
    return true
  })
}

// --------------------------------------------------------------------------------------------
// Tree-SHA-bound premerge Opus review note
// --------------------------------------------------------------------------------------------

function gitOut(repo, args) {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', maxBuffer: 16 << 20 })
  return { ok: r.status === 0, out: (r.stdout || '').trim() }
}

export function formatPremergeReviewNote({ verdict = 'PASS', tree, base, reviewer }) {
  return `premerge-opus-review/v1\nverdict=${verdict}\ntree=${tree}\nbase=${base}\nreviewer=${reviewer}\n`
}

export function parsePremergeReviewNote(text) {
  const out = {}
  for (const line of String(text || '').split('\n')) {
    const i = line.indexOf('=')
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim()
  }
  return out
}

/**
 * May merge-batch skip the per-branch Opus seam review for `branchSha` merged onto `baseSha`? Fail-closed:
 * only a concrete PASS note whose `tree=` is exactly `branchSha^{tree}` and whose `base=` is exactly
 * `baseSha` (and, when the queue ticket names one, whose commit equals `opusReviewSha`) qualifies.
 */
export function verifyPremergeReview({ repo, branchSha, baseSha, opusReviewSha = null }) {
  if (!SHA_RE.test(String(branchSha || '')) || !SHA_RE.test(String(baseSha || '')))
    return { ok: false, reason: 'non-sha input' }
  if (opusReviewSha && opusReviewSha !== branchSha)
    return { ok: false, reason: `ticket reviewed ${opusReviewSha.slice(0, 8)}, head moved` }
  const note = gitOut(repo, ['notes', `--ref=${PREMERGE_NOTES_REF}`, 'show', branchSha])
  if (!note.ok || !note.out) return { ok: false, reason: 'no premerge review note' }
  const n = parsePremergeReviewNote(note.out)
  if (n.verdict !== 'PASS') return { ok: false, reason: `note verdict ${n.verdict || 'missing'}` }
  const reviewer = String(n.reviewer || '').toLowerCase()
  if (PLACEHOLDER_REVIEWERS.has(reviewer) || /[<>\s]/.test(reviewer))
    return { ok: false, reason: 'placeholder reviewer id' }
  const tree = gitOut(repo, ['rev-parse', '--verify', '--quiet', `${branchSha}^{tree}`]).out
  if (!SHA_RE.test(tree) || n.tree !== tree)
    return { ok: false, reason: 'note tree SHA does not match branch tree' }
  if (n.base !== baseSha) return { ok: false, reason: 'note base SHA does not match merge base' }
  return { ok: true, reason: `premerge review ${n.reviewer}` }
}

// --------------------------------------------------------------------------------------------
// main-red.lock diagnostics
// --------------------------------------------------------------------------------------------

const clean = s =>
  String(s)
    .replace(/[\r\n,=]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 160)
const uniq = xs => [...new Set(xs.map(clean).filter(Boolean))].slice(0, MAX_DIAG_ITEMS)
const BAD_CONCLUSIONS = new Set(['failure', 'timed_out', 'startup_failure'])
const TAP_NOT_OK_RE = /^\s*not ok \d+ - (.+?)\s*(?:#.*)?$/
const SPEC_CROSS_RE = /^\s*✖ (.+?)(?: \(\d[\d.]*m?s\))?$/
const TEST_FILE_RE = /\btests\/[\w./-]+\.test\.[cm]?[jt]s\b/g
// `gh run view --log-failed` prefixes: "<job>\t<step>\t<ISO timestamp> <text>".
const GH_LOG_PREFIX_RE = /^[^\t]*\t[^\t]*\t\d{4}-\d\d-\d\dT[\d:.]+Z ?/

/** Failing test names / files from a failed-job log (node:test TAP + spec reporters). */
export function failedTestsFromLog(text) {
  const names = []
  const files = []
  for (const raw of String(text || '').split('\n')) {
    const line = raw.replace(GH_LOG_PREFIX_RE, '')
    const m = TAP_NOT_OK_RE.exec(line) || SPEC_CROSS_RE.exec(line)
    if (m) names.push(m[1])
    for (const f of line.match(TEST_FILE_RE) || []) files.push(f)
  }
  return uniq([...files, ...names])
}

/** `{ failedJobs, failedTests, error }` for a GitHub Actions run (each gh call bounded by GH_TIMEOUT_MS). */
export function diagnoseCiRun({ runId, ghBin = 'gh', run = spawnSync }) {
  if (!/^\d+$/.test(String(runId || '')))
    return { failedJobs: [], failedTests: [], error: 'no numeric run id' }
  const call = args =>
    run(ghBin, args, { encoding: 'utf8', timeout: GH_TIMEOUT_MS, maxBuffer: 32 << 20 })
  const jobsR = call(['run', 'view', String(runId), '--json', 'jobs'])
  if (jobsR.status !== 0)
    return {
      failedJobs: [],
      failedTests: [],
      error: `gh run view --json jobs rc=${jobsR.status ?? 'timeout'}`,
    }
  let jobs = []
  try {
    jobs = JSON.parse(jobsR.stdout || '{}').jobs || []
  } catch (err) {
    return { failedJobs: [], failedTests: [], error: `gh jobs json unparsable: ${err.message}` }
  }
  const failed = jobs.filter(j => BAD_CONCLUSIONS.has(j && j.conclusion))
  const steps = j =>
    (j.steps || []).filter(s => BAD_CONCLUSIONS.has(s && s.conclusion)).map(s => s.name)
  const failedJobs = uniq(
    failed.map(j => (steps(j).length ? `${j.name} > ${steps(j)[0]}` : j.name)),
  )
  const logR = call(['run', 'view', String(runId), '--log-failed'])
  const failedTests = logR.status === 0 ? failedTestsFromLog(logR.stdout) : []
  return {
    failedJobs,
    failedTests,
    error: logR.status === 0 ? '' : `gh run view --log-failed rc=${logR.status ?? 'timeout'}`,
  }
}

/** `key=value` lines appended to `main-red.lock` (values comma-joined; `none` when the list is empty). */
export function redLockFields(diag) {
  const lines = [
    `failed_jobs=${diag.failedJobs.length ? diag.failedJobs.join(',') : 'none'}`,
    `failed_tests=${diag.failedTests.length ? diag.failedTests.join(',') : 'none'}`,
  ]
  if (diag.error) lines.push(`diagnostics_error=${clean(diag.error)}`)
  return `${lines.join('\n')}\n`
}

export function parseRedLock(text) {
  const out = parsePremergeReviewNote(text)
  const list = v =>
    v && v !== 'none'
      ? v
          .split(',')
          .map(s => s.trim())
          .filter(Boolean)
      : []
  return { ...out, failedJobs: list(out.failed_jobs), failedTests: list(out.failed_tests) }
}

/** One-line human summary of `main-red.lock` (reason + structured failing jobs/tests). */
export function describeRedLock(lockFile) {
  let text = ''
  try {
    text = readFileSync(lockFile, 'utf8')
  } catch (err) {
    return err.code === 'ENOENT' ? 'lock vanished' : `lock unreadable: ${err.code || err.message}`
  }
  const l = parseRedLock(text)
  const parts = [l.reason || text.trim().split('\n')[0] || 'no reason recorded']
  if (l.failedJobs.length) parts.push(`failed_jobs=${l.failedJobs.join(',')}`)
  if (l.failedTests.length) parts.push(`failed_tests=${l.failedTests.join(',')}`)
  return parts.join('; ').slice(0, 600)
}

// --------------------------------------------------------------------------------------------
// Rolling drain (merge-queue-daemon.mjs --drain | --watch)
// --------------------------------------------------------------------------------------------

/** One rolling cycle: `merge-batch.mjs --from-queue --json --remote-gate auto` (one merged-tip gate). */
export function spawnMergeBatchCycle(opts) {
  const args = [
    join(SCRIPT_DIR, 'merge-batch.mjs'),
    '--from-queue',
    '--json',
    '--remote-gate',
    'auto',
    '--base',
    opts.base,
  ]
  if (opts.push) args.push('--push')
  return new Promise(resolveP => {
    const child = spawn(process.execPath, args, {
      cwd: opts.repo,
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    const chunks = []
    child.stdout.on('data', c => chunks.push(c))
    child.on('error', err => resolveP({ code: 127, error: `spawn merge-batch: ${err.message}` }))
    child.on('close', code => {
      const last = Buffer.concat(chunks).toString('utf8').trim().split('\n').pop() || ''
      try {
        const s = JSON.parse(last)
        const queue = s.queue || null
        resolveP({
          code,
          dequeued: queue ? queue.dequeued : 0,
          merged: s.merged || [],
          results: s.results || [],
          queue,
        })
      } catch (err) {
        resolveP({
          code,
          error: `merge-batch emitted no JSON summary (rc=${code}): ${err.message}`,
        })
      }
    })
  })
}

/**
 * Sweep cycles until the queue has nothing claimable: each cycle claims EVERY ready ticket into one
 * merge-batch pass; tickets that arrived while the gate ran are picked up by the very next cycle.
 */
export async function drainRollingTrain(opts, deps) {
  const cycles = []
  for (;;) {
    if (deps.stopped()) return { status: 'STOPPED', cycles }
    if (existsSync(deps.redLock))
      return { status: 'BLOCKED_RED_LOCK', redLock: describeRedLock(deps.redLock), cycles }
    for (const e of deps.discover ? deps.discover() : [])
      enqueueBranch({ branch: e.branch, sha: e.head }, { file: deps.file })
    const lock = (deps.acquireLock || acquireQueueLock)(deps.lockPath, opts.lockWait || 0)
    if (!lock) return { status: 'LOCK_BUSY', cycles }
    let r
    try {
      r = await deps.runCycle(opts)
    } finally {
      lock.release()
    }
    if (r.error) return { status: 'CYCLE_FAILED', error: r.error, cycles }
    if (!r.dequeued) return { status: cycles.length ? 'DRAINED' : 'IDLE', cycles }
    cycles.push({
      dequeued: r.dequeued,
      merged: r.merged,
      settled: r.queue ? r.queue.settled : null,
    })
    deps.onCycle?.(cycles.at(-1))
  }
}

/** `--drain` (sweep then exit) or `--watch` (sweep, sleep until the queue/refs change or interval). */
export async function runRollingTrain(opts, deps) {
  const file = deps.file || queuePath()
  let stopping = false
  let wake = () => {}
  const onSignal = () => {
    stopping = true
    wake()
  }
  process.on('SIGINT', onSignal)
  process.on('SIGTERM', onSignal)
  mkdirSync(dirname(file), { recursive: true })
  const watcher =
    opts.mode === 'watch'
      ? watch(dirname(file), (_ev, name) => name === 'merge-train-queue.json' && wake())
      : null
  const full = { runCycle: spawnMergeBatchCycle, ...deps, file, stopped: () => stopping }
  const print = r =>
    process.stdout.write(
      opts.json ? `${JSON.stringify(r)}\n` : `merge-train: ${r.status} cycles=${r.cycles.length}\n`,
    )
  try {
    let last = await drainRollingTrain(opts, full)
    print(last)
    while (opts.mode === 'watch' && !stopping) {
      await new Promise(r => {
        const t = setTimeout(r, opts.interval * 1000)
        wake = () => (clearTimeout(t), r())
      })
      if (!stopping) print((last = await drainRollingTrain(opts, full)))
    }
    return ['CYCLE_FAILED', 'LOCK_BUSY'].includes(last.status) && opts.mode === 'drain' ? 1 : 0
  } finally {
    watcher?.close()
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
}

// --------------------------------------------------------------------------------------------
// CLI
// --------------------------------------------------------------------------------------------

function cliArgs(argv) {
  const o = { _: [] }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--preflight-verified') o.preflightVerified = true
    else if (a.startsWith('--')) o[a.slice(2)] = argv[++i]
    else o._.push(a)
  }
  return o
}

export function cli(argv) {
  const o = cliArgs(argv)
  const cmd = o._[0]
  if (cmd === 'red-lock-fields') {
    process.stdout.write(redLockFields(diagnoseCiRun({ runId: o.run, ghBin: o.gh || 'gh' })))
    return 0
  }
  if (cmd === 'status') {
    process.stdout.write(`${JSON.stringify(readQueue())}\n`)
    return 0
  }
  if (cmd === 'enqueue') {
    const repo = resolve(o.repo || process.cwd())
    const sha =
      o.sha ||
      gitOut(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${o.branch}^{commit}`]).out
    const ticket = {
      branch: o.branch,
      sha,
      stream: o.stream,
      preflightVerified: o.preflightVerified,
      opusReviewSha: o['opus-review-sha'],
    }
    const r = enqueueBranch(ticket)
    process.stdout.write(`${JSON.stringify(r)}\n`)
    return 0
  }
  process.stderr.write(
    'usage: merge-train-queue.mjs enqueue --branch <b> [--sha s] | status | red-lock-fields --run <id> [--gh bin]\n',
  )
  return 2
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = cli(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`merge-train-queue: ${err.message}\n`)
    process.exitCode = 1
  }
}
