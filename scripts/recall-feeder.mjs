#!/usr/bin/env node
/**
 * Lease-aware continuous cluster saturation feeder (replaces `kovo-dispatch --batch` wave barriers).
 *
 * Persistent queue: `~/.config/kovo/recall-queue.json` (`--queue` / `KOVO_RECALL_QUEUE_PATH`). Each
 * `tick` (a) reaps finished jobs (wrapper sidecar `<log>.exit.json`, else pid liveness) so their file
 * leases release at once, (b) reads live headroom from `pool-scheduler.mjs status --json`, and
 * (c) spawns the highest-priority queued jobs whose lease is 100% disjoint from every running and
 * already-selected job as detached `kovo-dispatch.mjs --pool auto` runs. `research` items hold no
 * write lease; `implement` items yield while `main-red.lock` exists.
 *
 * Admission: one slot per online node whose `effectiveFreeRatio` >= `--min-headroom` percent, per
 * tick (the next tick re-probes, so placement leases of dispatched jobs feed back into headroom),
 * bounded by `--max-concurrent` running jobs.
 *
 * Usage (every command accepts `--queue <path>`):
 *   add --stream <s> --prompt-file <p> --files <csv> [--priority 50] [--mode implement|research]
 *       [--model opus|fable] [--kernel-review] [--timeout-sec 1800]
 *   cancel --stream <s> | status [--json] | tick [--min-headroom 25] [--max-concurrent 16]
 *   [--dry-run] [--json] | run [--interval-sec 15] [--min-headroom 25] [--max-concurrent 16]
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

const SELF = fileURLToPath(import.meta.url)
const REPO_ROOT = resolve(dirname(SELF), '..')
const CONFIG_DIR = join(homedir(), '.config', 'kovo')
export const QUEUE_VERSION = 1
export const MODES = ['implement', 'research']
export const MODELS = ['opus', 'fable']
export const STATUSES = ['queued', 'running', 'done', 'failed', 'handoff']
const ACTIVE = new Set(['queued', 'running'])
const HANDOFF_EXIT = 42
const DEFAULTS = { priority: 50, mode: 'implement', model: 'opus', timeoutSec: 1800 }
Object.assign(DEFAULTS, { minHeadroom: 25, maxConcurrent: 16, intervalSec: 15 })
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
  const held = items.filter(i => i.status === 'running').flatMap(leaseOf)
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
  const ok = q?.version === QUEUE_VERSION && Array.isArray(q.items)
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

/** Serialize read-modify-write across feeder processes (`add` during `run`) via an O_EXCL lock. */
export function withQueueLock(path, fn) {
  fs.mkdirSync(dirname(path), { recursive: true })
  const lock = `${path}.lock`
  const deadline = Date.now() + LOCK_WAIT_MS
  let fd
  for (;;) {
    try {
      fd = fs.openSync(lock, 'wx')
      break
    } catch (err) {
      if (err.code !== 'EEXIST') throw err
      const st = fs.statSync(lock, { throwIfNoEntry: false })
      if (!st) continue // lock vanished between open and stat: retry immediately
      if (Date.now() - st.mtimeMs > LOCK_STALE_MS) fs.rmSync(lock, { force: true })
      else if (Date.now() > deadline) throw fail(`queue lock ${lock} held > ${LOCK_WAIT_MS}ms`, 2)
      else Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, LOCK_RETRY_MS)
    }
  }
  try {
    return fn()
  } finally {
    fs.closeSync(fd)
    fs.rmSync(lock, { force: true })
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

export function countEligibleSlots(pool, { minHeadroom, maxConcurrent, running }) {
  const nodes = (pool?.nodes ?? []).filter(n => (headroomPct(n) ?? -1) >= minHeadroom)
  return Math.max(0, Math.min(nodes.length, maxConcurrent - running))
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
  if (item.mode === 'implement') args.push('--auto-merge', '--auto-repair', '2')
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

const statusForExit = code => (code === 0 ? 'done' : code === HANDOFF_EXIT ? 'handoff' : 'failed')
const pick = (o, keys) => Object.fromEntries(keys.map(k => [k, o[k]]))
const REAP_KEYS = ['id', 'stream', 'status', 'exitCode']
const DISPATCH_KEYS = ['id', 'stream', 'mode', 'priority', 'pid', 'log']

const TICK_DEFAULTS = {
  minHeadroom: DEFAULTS.minHeadroom,
  maxConcurrent: DEFAULTS.maxConcurrent,
  dryRun: false,
  getPoolStatus: () => readPoolStatus(),
  isAlive: pid => pidAlive(pid),
  readExit: logPath => readExitSidecar(logPath),
  spawnJob: (item, extra) => spawnDispatch(item, extra),
  redLockExists: () => fs.existsSync(defaultRedLockPath()),
  now: () => new Date(),
}

function reapFinished(q, o) {
  const events = []
  for (const item of q.items.filter(i => i.status === 'running')) {
    const exit = item.log ? o.readExit(item.log) : null
    if (!exit && o.isAlive(item.pid)) continue
    const exitCode = Number.isInteger(exit?.exitCode) ? exit.exitCode : null
    const status = exitCode === null ? 'failed' : statusForExit(exitCode)
    Object.assign(item, { status, exitCode, finishedAt: o.now().toISOString() })
    if (exitCode === null) item.note = 'process_lost'
    events.push({ event: 'REAP', ...pick(item, REAP_KEYS), released: leaseOf(item) })
  }
  return events
}

/**
 * One feeder pass. Side effects are injectable: `getPoolStatus`, `isAlive`, `readExit`,
 * `spawnJob`, `redLockExists`, `now`. `dryRun` leaves the queue file untouched and spawns nothing.
 */
export function runTick(opts = {}) {
  const given = Object.entries(opts).filter(([, v]) => v !== undefined)
  const o = { ...TICK_DEFAULTS, queuePath: defaultQueuePath(), ...Object.fromEntries(given) }
  const body = q => {
    const events = reapFinished(q, o)
    const pool = o.getPoolStatus()
    const running = q.items.filter(i => i.status === 'running').length
    const slots = countEligibleSlots(pool, { ...o, running })
    const redLock = Boolean(o.redLockExists())
    const { selected, blocked } = selectDispatchableItems(q.items, { slots, redLock })
    for (const item of selected) {
      const startedAt = o.now().toISOString()
      const spawned = o.dryRun ? { pid: null, log: null } : o.spawnJob(item, { now: o.now() })
      Object.assign(item, { status: 'running', startedAt, pid: spawned.pid, log: spawned.log })
      events.push({ event: 'DISPATCH', ...pick(item, DISPATCH_KEYS) })
    }
    const result = { events, blocked, slots, running: running + selected.length, redLock }
    const yieldRedMain = blocked.some(b => b.reason === 'red_main')
    const counts = countByStatus(q.items)
    return { ...result, yieldRedMain, poolError: pool?.error ?? null, counts }
  }
  if (o.dryRun) return { ...body(structuredClone(readQueue(o.queuePath))), dryRun: true }
  return updateQueue(o.queuePath, body)
}

// ---------------------------------------------------------------- CLI

const STRING_FLAGS = ['stream', 'prompt-file', 'files', 'priority', 'mode', 'model', 'queue']
STRING_FLAGS.push('timeout-sec', 'min-headroom', 'max-concurrent', 'interval-sec')
const BOOL_FLAGS = ['kernel-review', 'dry-run', 'json', 'stop-when-empty']
const INT_FLAGS = { priority: [-1e9, 1e9], timeoutSec: [1, 7 * 24 * 3600], minHeadroom: [0, 100] }
Object.assign(INT_FLAGS, { maxConcurrent: [1, 1e6], intervalSec: [1, 86400] })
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

const fmtEvent = e =>
  e.event === 'REAP'
    ? `REAP id=${e.id} stream=${e.stream} status=${e.status} exit=${e.exitCode} released=${e.released.length}`
    : `DISPATCH id=${e.id} stream=${e.stream} mode=${e.mode} priority=${e.priority} pid=${e.pid} log=${e.log}`

function printTick(r, { json, state }) {
  if (json) return writeJson(r)
  for (const e of r.events) log(fmtEvent(e))
  if (r.yieldRedMain && !state.redLogged) log('YIELD_RED_MAIN main-red.lock present')
  state.redLogged = r.yieldRedMain
  if (r.poolError && r.poolError !== state.poolError) log(`POOL_UNAVAILABLE ${r.poolError}`)
  state.poolError = r.poolError
}

function printStatus(queuePath, json) {
  const items = readQueue(queuePath).items
  const pool = readPoolStatus()
  const counts = countByStatus(items)
  const running = items.filter(i => i.status === 'running')
  const activeLeases = running.map(i => ({ stream: i.stream, files: leaseOf(i) }))
  const node = n => ({ name: n.name, online: Boolean(n.online), headroomPct: headroomPct(n) })
  const nodes = (pool?.nodes ?? []).map(node)
  const poolError = pool?.error ?? null
  if (json) return writeJson({ queue: queuePath, counts, activeLeases, pool: nodes, poolError })
  log(STATUSES.map(st => `${st}=${counts[st]}`).join(' '))
  for (const l of activeLeases) log(`LEASE ${l.stream}: ${l.files.join(',') || '(research)'}`)
  const line = nodes.map(n => `${n.name}=${n.online ? `${n.headroomPct}%` : 'offline'}`).join(' ')
  log(`pool ${line || '(none)'}${poolError ? ` error=${poolError}` : ''}`)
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
  const { minHeadroom, maxConcurrent, dryRun } = o
  const tickOpts = { queuePath, minHeadroom, maxConcurrent, dryRun }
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
