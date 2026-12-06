#!/usr/bin/env node
/**
 * Lease-aware continuous cluster saturation feeder (replaces `kovo-dispatch --batch` wave barriers).
 *
 * Persistent queue: `~/.config/kovo/recall-queue.json` (`--queue` / `KOVO_RECALL_QUEUE_PATH`). Each
 * `tick` (a) reaps finished jobs (wrapper sidecar `<log>.exit.json`, else pid liveness) so their file
 * leases release at once, (b) reads live headroom from `pool-scheduler.mjs status --json`, and
 * (c) spawns the highest-priority queued jobs whose lease is 100% disjoint from every lease-holding
 * (`running` / `ready_to_merge`) and already-selected job as detached `kovo-dispatch.mjs --pool auto`
 * runs. `research` items hold no write lease; `implement` items yield while `main-red.lock` exists.
 *
 * Admission (Dynamic AIMD, scripts/lib/recall-aimd-controller.mjs): per-node physical health (free
 * RAM, load1 vs. cores, local `/proc/pressure/{memory,cpu}` PSI, gate shield from the repo merge lock
 * / local `pool-scheduler.mjs remote-gate --host <h>` processes) blocks ONLY the hot node, and a
 * global congestion window persisted as `aimdState` in the queue file halves (+60s cooldown) on >= 2
 * provider rate-limit events (429 / 529 / `<synthetic>` handoff, read from reaped worker logs) in 5m,
 * ramping +2 per clean 60s back to `--hard-cap` (default + ceiling 32; `--max-concurrent` alias).
 * Each tick spawns at most `SPAWN_BURST_PER_NODE` jobs per eligible node.
 *
 * Merge modes for `implement`: inline (default; `kovo-dispatch --auto-merge --auto-repair 2`, explicit
 * `--auto-merge`) or `--decoupled-merge` (no `--auto-merge`: workers commit on `agents/<stream>` and
 * exit; a clean exit becomes `ready_to_merge`, which KEEPS its file lease until the merge sweeper
 * lands it and marks it `merged`).
 *
 * Usage (every command accepts `--queue <path>`):
 *   add --stream <s> --prompt-file <p> --files <csv> [--priority 50] [--mode implement|research]
 *       [--model opus|fable] [--kernel-review] [--timeout-sec 1800]
 *   cancel --stream <s> | status [--json] | tick [--hard-cap 32] [--decoupled-merge|--auto-merge]
 *   [--dry-run] [--json] | run [--interval-sec 15] [--hard-cap 32] [--decoupled-merge|--auto-merge]
 *   [--stop-when-empty]
 *
 * Exit codes: 0 ok, 1 bad input, 2 duplicate active stream / corrupt queue / lock timeout.
 */
import { spawn, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import fs from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs as utilParseArgs } from 'node:util'
import { MERGE_LOCK_NAME } from './lib/kovo-dispatch-results.mjs'
import {
  HARD_MAX_CONCURRENT,
  computeDynamicSlotBudget,
  createInitialAimdState,
  evaluateNodeHealth,
  isRateLimitEvent,
  parseLinuxPsi,
  updateAimdState,
} from './lib/recall-aimd-controller.mjs'

const SELF = fileURLToPath(import.meta.url)
const REPO_ROOT = resolve(dirname(SELF), '..')
const CONFIG_DIR = join(homedir(), '.config', 'kovo')
export const QUEUE_VERSION = 1
export const MODES = ['implement', 'research']
export const MODELS = ['opus', 'fable']
export const STATUSES = [
  'queued',
  'running',
  'ready_to_merge',
  'merged',
  'done',
  'failed',
  'handoff',
]
const ACTIVE = new Set(['queued', 'running', 'ready_to_merge'])
/** Statuses whose write lease stays reserved (`ready_to_merge` until the sweeper lands the branch). */
const LEASE_HOLDING = new Set(['running', 'ready_to_merge'])
const HANDOFF_EXIT = 42
/** Max new spawns per eligible node per tick (the next tick re-probes, so placements feed back). */
export const SPAWN_BURST_PER_NODE = 2
const LOG_TAIL_BYTES = 64 * 1024
const KB_PER_GB = 1024 * 1024
const DEFAULTS = { priority: 50, mode: 'implement', model: 'opus', timeoutSec: 1800 }
Object.assign(DEFAULTS, { hardCap: HARD_MAX_CONCURRENT, intervalSec: 15 })
const STREAM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/
const LOCK_STALE_MS = 30_000
const LOCK_RETRY_MS = 50
const LOCK_WAIT_MS = 10_000

const fail = (message, exitCode = 1) => Object.assign(new Error(message), { exitCode })
const log = line => process.stdout.write(`[recall-feeder] ${line}\n`)
const writeJson = obj => process.stdout.write(`${JSON.stringify(obj)}\n`)

export const defaultQueuePath = (env = process.env) =>
  env.KOVO_RECALL_QUEUE_PATH?.trim() || join(CONFIG_DIR, 'recall-queue.json')
export const defaultRedLockPath = (env = process.env) =>
  join(env.KOVO_GATE_STATE_DIR || CONFIG_DIR, 'main-red.lock')
export const defaultLogDir = () => join(CONFIG_DIR, 'worker-logs')

/** Repo-wide merge lock dir shared with kovo-dispatch / merge-stream (`<git-common-dir>/<name>`). */
export function defaultMergeLockPath() {
  const r = spawnSync('git', ['rev-parse', '--git-common-dir'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  })
  if (r.status !== 0) throw fail(`git rev-parse --git-common-dir failed (exit ${r.status})`, 2)
  return join(resolve(REPO_ROOT, r.stdout.trim()), MERGE_LOCK_NAME)
}

// ---------------------------------------------------------------- file leases

const normPath = f => `${f}`.trim().replace(/^(\.\/)+/, '')

/** Strip leading `./` and whitespace; drop empties. Directory leases keep their trailing `/`. */
export const normalizeFiles = files => [...new Set((files ?? []).map(normPath).filter(Boolean))]

const overlaps = (a, b) =>
  a === b || (a.endsWith('/') && b.startsWith(a)) || (b.endsWith('/') && a.startsWith(b))

/** True when any path in `a` equals, contains (dir ending in `/`), or sits inside any path in `b`. */
export function hasLeaseConflict(a, b) {
  const nb = normalizeFiles(b)
  return normalizeFiles(a).some(x => nb.some(y => overlaps(x, y)))
}

/** Write lease of an item: `research` never holds one. */
export const leaseOf = item => (item.mode === 'research' ? [] : normalizeFiles(item.files))

const byPriority = (x, y) =>
  y.priority - x.priority || String(x.createdAt).localeCompare(String(y.createdAt))

/**
 * Pick queued items to dispatch (priority DESC, createdAt ASC). `implement` items need a lease
 * disjoint from every running and already-selected item and yield while `redLock`; `research`
 * items only need a slot.
 * @returns {{ selected: object[], blocked: { id: string, stream: string, reason: string }[] }}
 */
export function selectDispatchableItems(items, { slots, redLock = false }) {
  const held = items.filter(i => LEASE_HOLDING.has(i.status)).flatMap(leaseOf)
  const queued = items.filter(i => i.status === 'queued').sort(byPriority)
  const selected = []
  const blocked = []
  for (const item of queued) {
    const block = reason => blocked.push({ id: item.id, stream: item.stream, reason })
    if (selected.length >= slots) block('no_slot')
    else if (item.mode === 'research') selected.push(item)
    else if (redLock) block('red_main')
    else if (hasLeaseConflict(item.files, held)) block('lease_conflict')
    else {
      selected.push(item)
      held.push(...leaseOf(item))
    }
  }
  return { selected, blocked }
}

// ---------------------------------------------------------------- queue store

export function readQueue(path) {
  if (!fs.existsSync(path)) return { version: QUEUE_VERSION, items: [] }
  let q
  try {
    q = JSON.parse(fs.readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`queue ${path} is not valid JSON: ${err.message}`, 2)
  }
  const aimdOk =
    q?.aimdState == null || (typeof q.aimdState === 'object' && !Array.isArray(q.aimdState))
  const ok = q?.version === QUEUE_VERSION && Array.isArray(q.items) && aimdOk
  if (!ok) throw fail(`queue ${path} has unsupported schema`, 2)
  return q
}

/** Temp file in the queue's own directory + rename, so readers never see a torn write. */
export function writeQueueAtomic(path, queue) {
  fs.mkdirSync(dirname(path), { recursive: true })
  const tag = `${Date.now()}-${process.pid}-${randomUUID().slice(0, 8)}`
  const tmp = join(dirname(path), `.${tag}.recall-queue.tmp`)
  fs.writeFileSync(tmp, `${JSON.stringify(queue, null, 2)}\n`)
  fs.renameSync(tmp, path)
}

const sleepMs = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)

/** Parsed owner record `{ pid, token, acquiredAt }`, or null when the lock is missing/unreadable/corrupt. */
export function readQueueLockOwner(lock) {
  try {
    const o = JSON.parse(fs.readFileSync(lock, 'utf8'))
    return Number.isInteger(o?.pid) && typeof o?.token === 'string' && o.token ? o : null
  } catch {
    return null
  }
}

/**
 * Stale only when the recorded owner pid is dead, or the record is unreadable/corrupt AND older
 * than LOCK_STALE_MS (a writer may still be mid-create). A live owner's lock is NEVER stale.
 */
export function isQueueLockStale(owner, mtimeMs, { nowMs = Date.now(), isAlive = pidAlive } = {}) {
  if (owner) return !isAlive(owner.pid)
  return nowMs - mtimeMs > LOCK_STALE_MS
}

/** Create the lock with its owner record atomically: write a private temp file, then hard-link it. */
function tryCreateLock(lock, owner) {
  const tmp = `${lock}.${owner.token}.tmp`
  fs.writeFileSync(tmp, `${JSON.stringify(owner)}\n`, { flag: 'wx', mode: 0o600 })
  try {
    fs.linkSync(tmp, lock)
    return true
  } catch (err) {
    if (err.code === 'EEXIST') return false
    throw err
  } finally {
    fs.rmSync(tmp, { force: true })
  }
}

/**
 * Reclaim a stale lock without racing another reclaimer: rename it to a private tombstone, then
 * confirm the tombstone is the record judged stale. If a fresh lock was grabbed instead, put it back.
 */
function reclaimStaleLock(lock, seen) {
  const tomb = `${lock}.stale-${randomUUID()}`
  try {
    fs.renameSync(lock, tomb)
  } catch (err) {
    if (err.code === 'ENOENT') return
    throw err
  }
  const got = readQueueLockOwner(tomb)
  if ((got?.token ?? null) !== (seen?.token ?? null)) {
    try {
      fs.linkSync(tomb, lock)
    } catch (err) {
      if (err.code !== 'EEXIST') throw err
    }
  }
  fs.rmSync(tomb, { force: true })
}

/**
 * ONE authoritative queue lock (`<queue>.lock`) shared by recall-feeder and recall-merge-sweeper.
 * Owner record `{ pid, token, acquiredAt }`; reclaimed only per `isQueueLockStale`; released only
 * while its token is still ours. Keep `fn` a short read-modify-write: never hold it across slow
 * external commands (pool probes, merge-batch).
 */
export function withQueueLock(path, fn, deps = {}) {
  const isAlive = deps.isAlive ?? pidAlive
  const waitMs = deps.waitMs ?? LOCK_WAIT_MS
  fs.mkdirSync(dirname(path), { recursive: true })
  const lock = `${path}.lock`
  const owner = { pid: process.pid, token: randomUUID(), acquiredAt: new Date().toISOString() }
  const deadline = Date.now() + waitMs
  while (!tryCreateLock(lock, owner)) {
    const st = fs.statSync(lock, { throwIfNoEntry: false })
    if (!st) continue // lock vanished between create and stat: retry immediately
    const seen = readQueueLockOwner(lock)
    if (isQueueLockStale(seen, st.mtimeMs, { isAlive })) reclaimStaleLock(lock, seen)
    else if (Date.now() > deadline) {
      const by = seen ? ` by live pid ${seen.pid}` : ''
      throw fail(`queue lock ${lock} held${by} > ${waitMs}ms`, 2)
    } else sleepMs(LOCK_RETRY_MS)
  }
  try {
    return fn()
  } finally {
    if (readQueueLockOwner(lock)?.token === owner.token) fs.rmSync(lock, { force: true })
  }
}

export function updateQueue(path, mutate) {
  return withQueueLock(path, () => {
    const q = readQueue(path)
    const result = mutate(q)
    writeQueueAtomic(path, q)
    return result
  })
}

export function addItem(queue, input, now = new Date()) {
  const stream = String(input.stream ?? '').trim()
  const { mode = DEFAULTS.mode, model = DEFAULTS.model } = input
  if (!STREAM_RE.test(stream)) throw fail(`--stream must match ${STREAM_RE}`)
  if (!input.promptFile) throw fail('--prompt-file is required')
  if (!MODES.includes(mode)) throw fail(`--mode must be one of ${MODES.join('|')}`)
  if (!MODELS.includes(model)) throw fail(`--model must be one of ${MODELS.join('|')}`)
  const files = normalizeFiles(input.files)
  if (mode === 'implement' && !files.length) throw fail('implement items need a --files lease')
  if (queue.items.some(i => i.stream === stream && ACTIVE.has(i.status))) {
    throw fail(`stream ${stream} already active`, 2)
  }
  const { promptFile, priority = DEFAULTS.priority, timeoutSec = DEFAULTS.timeoutSec } = input
  const id = `${stream}-${randomUUID().slice(0, 8)}`
  const item = { id, stream, promptFile, files, priority, mode, model }
  Object.assign(item, { kernelReview: Boolean(input.kernelReview), timeoutSec, status: 'queued' })
  item.createdAt = now.toISOString()
  queue.items.push(item)
  return item
}

export function cancelItem(queue, stream, now = new Date()) {
  const item = queue.items.find(i => i.stream === stream && i.status === 'queued')
  if (!item) throw fail(`no queued item for stream ${stream}`)
  Object.assign(item, { status: 'failed', note: 'cancelled', finishedAt: now.toISOString() })
  return item
}

export function countByStatus(items) {
  const counts = Object.fromEntries(STATUSES.map(s => [s, 0]))
  for (const i of items) counts[i.status] = (counts[i.status] ?? 0) + 1
  return counts
}

// ---------------------------------------------------------------- pool + process probes

/** `pool-scheduler.mjs status --json`; any failure degrades to a zero-slot pool with `error`. */
export function readPoolStatus() {
  const args = [join(REPO_ROOT, 'scripts/pool-scheduler.mjs'), 'status', '--json']
  const r = spawnSync(process.execPath, args, { cwd: REPO_ROOT, encoding: 'utf8' })
  if (r.status !== 0) return { nodes: [], error: `pool-scheduler exit ${r.status ?? r.signal}` }
  try {
    return JSON.parse(r.stdout)
  } catch {
    return { nodes: [], error: 'pool-scheduler emitted non-JSON' }
  }
}

const headroomPct = n =>
  n.online && n.headroom ? Math.round(n.headroom.effectiveFreeRatio * 100) : null

const finite = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)

/** Hosts with a live local `pool-scheduler.mjs remote-gate --host <h>` (from `ps -eo args=`). */
export function parseRemoteGateHosts(psText) {
  const hosts = new Set()
  for (const line of String(psText ?? '').split('\n')) {
    if (!/pool-scheduler\.mjs\s+remote-gate(?:\s|$)/.test(line)) continue
    const m = /\s--host(?:=|\s+)(\S+)/.exec(line)
    if (m) hosts.add(m[1])
  }
  return [...hosts]
}

/** PSI read: kernels without `/proc/pressure` (ENOENT/EACCES) skip that health check (null). */
function readPsi(readFile, path) {
  try {
    return parseLinuxPsi(readFile(path))
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'EACCES' || err?.code === 'EOPNOTSUPP') return null
    throw err
  }
}

/** Local-only pressure + gate signals. Every dependency is injectable for tests. */
export function readLocalSignals(deps = {}) {
  const readFile = deps.readFile ?? (p => fs.readFileSync(p, 'utf8'))
  const exists = deps.exists ?? fs.existsSync
  const ps = deps.ps ?? (() => spawnSync('ps', ['-eo', 'args='], { encoding: 'utf8' }).stdout)
  return {
    psiMem: readPsi(readFile, '/proc/pressure/memory'),
    psiCpu: readPsi(readFile, '/proc/pressure/cpu'),
    mergeLockHeld: Boolean(exists(deps.mergeLockPath ?? defaultMergeLockPath())),
    remoteGateHosts: parseRemoteGateHosts(ps()),
  }
}

/**
 * Map `pool-scheduler status --json` nodes + local signals onto `evaluateNodeHealth` metrics.
 * PSI is local-only; the gate shield covers each remote-gate host, else the local node while the
 * repo merge lock is held.
 */
export function buildNodeMetrics(pool, local = {}) {
  const gateHosts = new Set(local.remoteGateHosts ?? [])
  return (pool?.nodes ?? []).map(n => {
    const isLocal = n.local === true || n.name === 'local'
    const remoteGate = gateHosts.has(n.name) || (n.host !== undefined && gateHosts.has(n.host))
    const localGate = isLocal && local.mergeLockHeld === true && gateHosts.size === 0
    const memAvailKb = finite(n.memAvailKb)
    return {
      name: n.name,
      reachable: n.online === true,
      freeRamGB: memAvailKb === null ? null : memAvailKb / KB_PER_GB,
      load1: finite(n.load1),
      cores: finite(n.nproc),
      psiMemSomeAvg10: isLocal ? finite(local.psiMem) : null,
      psiCpuSomeAvg10: isLocal ? finite(local.psiCpu) : null,
      activeGate: remoteGate || localGate,
    }
  })
}

const RATE_LIMIT_LOG_RE =
  /model-mismatch:assistant:<synthetic>|\b(?:API Error|status(?:Code)?|HTTP\/[\d.]+)["':=\s]+(429|529)\b|\b(rate_limit_error|overloaded_error)\b/

/**
 * Provider congestion label for a reaped worker (null when none): any non-zero / lost exit whose
 * log tail shows a 429 / 529 status, `rate_limit_error` / `overloaded_error`, or a `<synthetic>`
 * model-mismatch handoff. Clean exits never count.
 */
export function detectRateLimitEvent(exitCode, logTail) {
  if (exitCode === 0) return null
  const m = RATE_LIMIT_LOG_RE.exec(String(logTail ?? ''))
  if (!m) return null
  const label = m[1] ?? (m[2] === 'overloaded_error' ? '529' : m[2] ? '429' : m[0])
  return isRateLimitEvent(label) ? label : null
}

export function readLogTail(logPath, bytes = LOG_TAIL_BYTES) {
  let fd
  try {
    fd = fs.openSync(logPath, 'r')
  } catch (err) {
    if (err.code === 'ENOENT') return ''
    throw err
  }
  try {
    const size = fs.fstatSync(fd).size
    const len = Math.min(size, bytes)
    const buf = Buffer.alloc(len)
    fs.readSync(fd, buf, 0, len, size - len)
    return buf.toString('utf8')
  } finally {
    fs.closeSync(fd)
  }
}

export function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err.code === 'EPERM'
  }
}

export function readExitSidecar(logPath) {
  try {
    return JSON.parse(fs.readFileSync(`${logPath}.exit.json`, 'utf8'))
  } catch {
    return null
  }
}

export function dispatchArgs(item) {
  const args = ['scripts/kovo-dispatch.mjs', '--stream', item.stream]
  args.push('--prompt-file', item.promptFile, '--model', item.model, '--mode', item.mode)
  args.push('--pool', 'auto')
  // Decoupled merge: the worker only commits on agents/<stream>; the merge sweeper lands it later.
  if (item.mode === 'implement' && item.mergeMode !== 'decoupled')
    args.push('--auto-merge', '--auto-repair', '2')
  if (item.kernelReview) args.push('--kernel-review')
  args.push('--timeout-sec', String(item.timeoutSec))
  return args
}

/** Detached `__wrap` process owns the dispatch child and writes `<log>.exit.json` when it exits. */
export function spawnDispatch(item, { logDir = defaultLogDir(), now = new Date() } = {}) {
  fs.mkdirSync(logDir, { recursive: true })
  const ts = now.toISOString().replace(/[:.]/g, '-')
  const logPath = join(logDir, `feeder-${item.stream}-${ts}.log`)
  const args = [SELF, '__wrap', logPath, '--', process.execPath, ...dispatchArgs(item)]
  const child = spawn(process.execPath, args, { cwd: REPO_ROOT, detached: true, stdio: 'ignore' })
  child.unref()
  return { pid: child.pid, log: logPath }
}

function runWrapper(logPath, cmd, args) {
  const fd = fs.openSync(logPath, 'a')
  const finish = (exitCode, signal = null) => {
    const sidecar = `${logPath}.exit.json`
    const body = { exitCode, signal, finishedAt: new Date().toISOString() }
    fs.writeFileSync(`${sidecar}.tmp`, `${JSON.stringify(body)}\n`)
    fs.renameSync(`${sidecar}.tmp`, sidecar)
  }
  const child = spawn(cmd, args, { cwd: REPO_ROOT, stdio: ['ignore', fd, fd] })
  child.on('error', err => {
    fs.writeFileSync(fd, `[recall-feeder] spawn error: ${err.code ?? err.message}\n`)
    finish(127)
  })
  child.on('exit', (code, signal) => finish(code ?? 128, signal))
}

// ---------------------------------------------------------------- tick

const statusForExit = (code, item) => {
  if (code === HANDOFF_EXIT) return 'handoff'
  if (code !== 0) return 'failed'
  return item.mode === 'implement' && item.mergeMode === 'decoupled' ? 'ready_to_merge' : 'done'
}
const pick = (o, keys) => Object.fromEntries(keys.map(k => [k, o[k]]))
const REAP_KEYS = ['id', 'stream', 'status', 'exitCode']
const DISPATCH_KEYS = ['id', 'stream', 'mode', 'mergeMode', 'priority', 'pid', 'log']

const TICK_DEFAULTS = {
  hardCap: DEFAULTS.hardCap,
  spawnBurstPerNode: SPAWN_BURST_PER_NODE,
  decoupledMerge: false,
  healthThresholds: {},
  dryRun: false,
  getPoolStatus: () => readPoolStatus(),
  readLocalSignals: () => readLocalSignals(),
  readLogTail: logPath => readLogTail(logPath),
  isAlive: pid => pidAlive(pid),
  readExit: logPath => readExitSidecar(logPath),
  spawnJob: (item, extra) => spawnDispatch(item, extra),
  redLockExists: () => fs.existsSync(defaultRedLockPath()),
  now: () => new Date(),
}

function reapFinished(q, o, nowMs) {
  const events = []
  const rateLimits = []
  for (const item of q.items.filter(i => i.status === 'running')) {
    const exit = item.log ? o.readExit(item.log) : null
    if (!exit && o.isAlive(item.pid)) continue
    const exitCode = Number.isInteger(exit?.exitCode) ? exit.exitCode : null
    const status = exitCode === null ? 'failed' : statusForExit(exitCode, item)
    Object.assign(item, { status, exitCode, finishedAt: o.now().toISOString() })
    if (exitCode === null) item.note = 'process_lost'
    const rateLimit =
      exitCode === 0 || !item.log ? null : detectRateLimitEvent(exitCode, o.readLogTail(item.log))
    if (rateLimit) {
      item.rateLimit = rateLimit
      rateLimits.push({ status: rateLimit, atMs: nowMs })
    }
    const released = LEASE_HOLDING.has(status) ? [] : leaseOf(item)
    events.push({ event: 'REAP', ...pick(item, REAP_KEYS), released, rateLimit })
  }
  return { events, rateLimits }
}

const AIMD_KEYS = ['effectiveLimit', 'allowedNewSpawns', 'eligibleNodes', 'blockedNodes']

/**
 * One feeder pass. Side effects are injectable: `getPoolStatus`, `readLocalSignals`, `readLogTail`,
 * `isAlive`, `readExit`, `spawnJob`, `redLockExists`, `now`. `dryRun` leaves the queue file (and its
 * persisted `aimdState`) untouched and spawns nothing. Pool/local/red-lock probes run outside the
 * queue lock; only reap + admission + detached (non-blocking) spawns run inside it.
 */
export function runTick(opts = {}) {
  const given = Object.entries(opts).filter(([, v]) => v !== undefined)
  const o = { ...TICK_DEFAULTS, queuePath: defaultQueuePath(), ...Object.fromEntries(given) }
  if (!Number.isInteger(o.hardCap) || o.hardCap < 1 || o.hardCap > HARD_MAX_CONCURRENT)
    throw fail(`hardCap must be an int in [1, ${HARD_MAX_CONCURRENT}] (got ${o.hardCap})`)
  const aimdOpts = { hardCap: o.hardCap }
  // Slow probes (pool-scheduler SSH, ps, git) run BEFORE the queue lock: the locked section below is
  // a short read-modify-write, so the merge sweeper's patches never wait on (or clobber) a probe.
  const pool = o.getPoolStatus()
  const localSignals = o.readLocalSignals()
  const redLock = Boolean(o.redLockExists())
  const body = q => {
    const nowMs = o.now().getTime()
    const { events, rateLimits } = reapFinished(q, o, nowMs)
    const prevAimd = q.aimdState ?? createInitialAimdState(nowMs, aimdOpts)
    q.aimdState = updateAimdState(prevAimd, rateLimits, nowMs, aimdOpts)
    if (q.aimdState.cwnd < prevAimd.cwnd) {
      const { cwnd, cooldownUntilMs } = q.aimdState
      events.push({ event: 'AIMD_BACKOFF', from: prevAimd.cwnd, cwnd, cooldownUntilMs })
    }
    const nodes = buildNodeMetrics(pool, localSignals)
    const running = q.items.filter(i => i.status === 'running').length
    const opts = { ...o.healthThresholds, ...aimdOpts }
    const budget = computeDynamicSlotBudget({
      nodes,
      runningCount: running,
      aimdState: q.aimdState,
      nowMs,
      opts,
    })
    const burst = budget.eligibleNodes.length * o.spawnBurstPerNode
    const slots = Math.max(0, Math.min(budget.allowedNewSpawns, burst))
    const { selected, blocked } = selectDispatchableItems(q.items, { slots, redLock })
    for (const item of selected) {
      if (item.mode === 'implement') item.mergeMode = o.decoupledMerge ? 'decoupled' : 'inline'
      const startedAt = o.now().toISOString()
      const spawned = o.dryRun ? { pid: null, log: null } : o.spawnJob(item, { now: o.now() })
      Object.assign(item, { status: 'running', startedAt, pid: spawned.pid, log: spawned.log })
      events.push({ event: 'DISPATCH', ...pick(item, DISPATCH_KEYS) })
    }
    const result = { events, blocked, slots, running: running + selected.length, redLock }
    const yieldRedMain = blocked.some(b => b.reason === 'red_main')
    const counts = countByStatus(q.items)
    const { cwnd, cooldownUntilMs } = q.aimdState
    const aimd = { cwnd, cooldownUntilMs, ...pick(budget, AIMD_KEYS) }
    Object.assign(aimd, { backoffActive: budget.backoffActive, reason: budget.reason })
    return { ...result, yieldRedMain, poolError: pool?.error ?? null, counts, aimd }
  }
  if (o.dryRun) return { ...body(structuredClone(readQueue(o.queuePath))), dryRun: true }
  return updateQueue(o.queuePath, body)
}

// ---------------------------------------------------------------- CLI

const STRING_FLAGS = ['stream', 'prompt-file', 'files', 'priority', 'mode', 'model', 'queue']
STRING_FLAGS.push('timeout-sec', 'hard-cap', 'max-concurrent', 'interval-sec')
const BOOL_FLAGS = ['kernel-review', 'dry-run', 'json', 'stop-when-empty', 'decoupled-merge']
BOOL_FLAGS.push('auto-merge')
const INT_FLAGS = { priority: [-1e9, 1e9], timeoutSec: [1, 7 * 24 * 3600] }
const CAP_RANGE = [1, HARD_MAX_CONCURRENT]
Object.assign(INT_FLAGS, { hardCap: CAP_RANGE, maxConcurrent: CAP_RANGE, intervalSec: [1, 86400] })
const camel = k => k.replace(/-(\w)/g, (_, c) => c.toUpperCase())

export function parseArgs(argv) {
  const options = Object.fromEntries([
    ...STRING_FLAGS.map(k => [k, { type: 'string' }]),
    ...BOOL_FLAGS.map(k => [k, { type: 'boolean' }]),
  ])
  let parsed
  try {
    parsed = utilParseArgs({ args: argv, options, allowPositionals: true, strict: true })
  } catch (err) {
    throw fail(err.message)
  }
  const o = { cmd: parsed.positionals[0] }
  for (const [k, v] of Object.entries(parsed.values)) o[camel(k)] = v
  for (const [k, [lo, hi]] of Object.entries(INT_FLAGS)) {
    if (o[k] === undefined) continue
    const n = Number(o[k])
    if (!Number.isInteger(n) || n < lo || n > hi)
      throw fail(`${k} must be an int in [${lo}, ${hi}]`)
    o[k] = n
  }
  if (o.files !== undefined) o.files = o.files.split(',')
  return o
}

/** Resolve tick admission/merge flags: `--max-concurrent` aliases `--hard-cap`; merge modes exclusive. */
export function resolveTickFlags(o) {
  if (o.hardCap !== undefined && o.maxConcurrent !== undefined && o.hardCap !== o.maxConcurrent)
    throw fail('--hard-cap and --max-concurrent (alias) disagree')
  if (o.decoupledMerge && o.autoMerge)
    throw fail('--decoupled-merge and --auto-merge are exclusive')
  return {
    hardCap: o.hardCap ?? o.maxConcurrent ?? DEFAULTS.hardCap,
    decoupledMerge: Boolean(o.decoupledMerge),
  }
}

const fmtEvent = e => {
  if (e.event === 'AIMD_BACKOFF')
    return `AIMD_BACKOFF cwnd=${e.from}->${e.cwnd} cooldownUntil=${e.cooldownUntilMs}`
  if (e.event === 'REAP') {
    const rl = e.rateLimit ? ` rateLimit=${e.rateLimit}` : ''
    return `REAP id=${e.id} stream=${e.stream} status=${e.status} exit=${e.exitCode} released=${e.released.length}${rl}`
  }
  const merge = e.mergeMode ? ` merge=${e.mergeMode}` : ''
  return `DISPATCH id=${e.id} stream=${e.stream} mode=${e.mode}${merge} priority=${e.priority} pid=${e.pid} log=${e.log}`
}

function printTick(r, { json, state }) {
  if (json) return writeJson(r)
  for (const e of r.events) log(fmtEvent(e))
  if (r.yieldRedMain && !state.redLogged) log('YIELD_RED_MAIN main-red.lock present')
  state.redLogged = r.yieldRedMain
  if (r.poolError && r.poolError !== state.poolError) log(`POOL_UNAVAILABLE ${r.poolError}`)
  state.poolError = r.poolError
  const hot = r.aimd.blockedNodes.map(b => `${b.name}:${b.reasons.join('+')}`).join(',')
  const aimdLine = `AIMD cwnd=${r.aimd.cwnd} reason=${r.aimd.reason} blocked=${hot || '-'}`
  if (aimdLine !== state.aimdLine) log(aimdLine)
  state.aimdLine = aimdLine
}

function printStatus(queuePath, json) {
  const { items, aimdState = null } = readQueue(queuePath)
  const pool = readPoolStatus()
  const metrics = buildNodeMetrics(pool, readLocalSignals())
  const counts = countByStatus(items)
  const holding = items.filter(i => LEASE_HOLDING.has(i.status))
  const activeLeases = holding.map(i => ({ stream: i.stream, status: i.status, files: leaseOf(i) }))
  const node = n => ({ name: n.name, online: Boolean(n.online), headroomPct: headroomPct(n) })
  const nodes = (pool?.nodes ?? []).map((n, i) => ({
    ...node(n),
    health: evaluateNodeHealth(metrics[i]),
  }))
  const poolError = pool?.error ?? null
  if (json)
    return writeJson({ queue: queuePath, counts, activeLeases, aimdState, pool: nodes, poolError })
  log(STATUSES.map(st => `${st}=${counts[st]}`).join(' '))
  for (const l of activeLeases)
    log(`LEASE ${l.stream} (${l.status}): ${l.files.join(',') || '(research)'}`)
  const nodeLine = n => {
    const state = n.health.eligible ? 'ok' : n.health.reasons.join('+')
    return `${n.name}=${n.online ? `${n.headroomPct}%` : 'offline'}/${state}`
  }
  const line = nodes.map(nodeLine).join(' ')
  log(`pool ${line || '(none)'}${poolError ? ` error=${poolError}` : ''}`)
  log(
    `aimd cwnd=${aimdState?.cwnd ?? DEFAULTS.hardCap} cooldownUntil=${aimdState?.cooldownUntilMs ?? 0}`,
  )
}

function runLoop(o, tickOpts) {
  const state = {}
  let timer
  let stopped = false
  const stop = () => {
    stopped = true
    clearTimeout(timer)
  }
  process.once('SIGINT', stop)
  process.once('SIGTERM', stop)
  const loop = () => {
    if (stopped) return
    const r = runTick(tickOpts)
    printTick(r, { json: o.json, state })
    if (o.stopWhenEmpty && r.counts.queued === 0 && r.counts.running === 0) return stop()
    timer = setTimeout(loop, (o.intervalSec ?? DEFAULTS.intervalSec) * 1000)
  }
  loop()
}

export function main(argv = process.argv.slice(2)) {
  if (argv[0] === '__wrap') return runWrapper(argv[1], argv[3], argv.slice(4))
  const o = parseArgs(argv)
  const queuePath = resolve(o.queue ?? defaultQueuePath())
  const tickOpts = { queuePath, ...resolveTickFlags(o), dryRun: o.dryRun }
  if (o.cmd === 'add') {
    if (o.promptFile && !fs.existsSync(o.promptFile)) throw fail(`${o.promptFile} does not exist`)
    const input = { ...o, promptFile: o.promptFile && resolve(o.promptFile) }
    const it = updateQueue(queuePath, q => addItem(q, input))
    log(`ADD id=${it.id} stream=${it.stream} mode=${it.mode} priority=${it.priority}`)
  } else if (o.cmd === 'cancel') {
    const item = updateQueue(queuePath, q => cancelItem(q, o.stream))
    log(`CANCEL id=${item.id} stream=${item.stream}`)
  } else if (o.cmd === 'status') printStatus(queuePath, o.json)
  else if (o.cmd === 'tick') printTick(runTick(tickOpts), { json: o.json, state: {} })
  else if (o.cmd === 'run') runLoop(o, tickOpts)
  else throw fail('expected a command: add | cancel | status | tick | run')
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    main()
  } catch (err) {
    process.stderr.write(`[recall-feeder] ${err.exitCode ? err.message : (err.stack ?? err)}\n`)
    process.exitCode = err.exitCode ?? 1
  }
}
