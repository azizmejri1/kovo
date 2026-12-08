/**
 * pool-leases: THE canonical cross-process placement lease ledger (v2) for the compute pool.
 *
 * Every placement path records a lease here: `pool-scheduler.mjs pick`, the `pool-daemon.mjs` HTTP
 * front end (stateless; its old in-process Map is gone), `pool-exec.mjs` (daemon or direct), and
 * `run-batch.mjs` (via scripts/lib/run-batch-leases.mjs). The next placement folds every live lease
 * into `inflightByNode` (+ pending container reservations) inside ONE locked transaction, so
 * concurrent callers in different processes never double-book a slot.
 *
 * File: `KOVO_POOL_LEASES_PATH`, else `${KOVO_STATE_DIR:-~/.config/kovo}/pool-leases.json`.
 * Disable: `KOVO_POOL_LEASES_OFF=1`; also off under the `node --test` runner unless
 * KOVO_POOL_LEASES_PATH (or an explicit `path`) points at a test ledger. Callers that must never place
 * lease-less (pool-daemon, run-batch) then pass `store: createMemoryLeaseStore()`: the SAME
 * transaction / prune / renew code over a process-local ledger instead of the file.
 *
 * Schema v2: { version: 2, lastPlacedAt: { [node]: epochMs }, leases: [{ id, pid, pidStart, pgid,
 *   caller, node, host?, local?, jobKind, cores, ramGb, containers, startedAt, renewedAt, ttlMs,
 *   expiresAt }] }. v1 files are upgraded on read (containers 0, ttlMs = expiresAt - startedAt).
 *
 * Concurrency: every access (reads included) runs under an owner-checked `<file>.lock` (O_EXCL create
 * holding `pid:pidStart:nonce`). A lock whose holder PID is dead, or older than LOCK_STALE_MS, is
 * reclaimed by atomic rename (only one reclaimer wins; a lock re-created meanwhile is put back), and
 * release only unlinks a lock still holding our own token. Writes go through temp-file + rename.
 * Liveness (pruned on every read): `expiresAt > now` AND the owner tree is alive: the owner PID with a
 * matching /proc start time (PID reuse cannot resurrect a lease), or any live member of the lease's
 * process group `pgid` (detached job trees outlive the wrapper that placed them). Long jobs renew via
 * `renewPlacementLease` (heartbeat), so a >15m job never expires while its owner still heartbeats.
 * Lock/IO errors propagate to the caller.
 *
 * Telemetry: every placement decision (`place` / `wait`) and every effective release is journaled to
 * `pool-events.jsonl` (scripts/lib/pool-events.mjs) after the lock is dropped; the journal never blocks.
 *
 * Zero dependencies.
 */

import { randomBytes } from 'node:crypto'
import {
  closeSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { appendPoolEvent } from './pool-events.mjs'
import { INFLIGHT_RAMP_MS, leaseInflight } from './pool-headroom.mjs'
import { JOB_PROFILES } from './pool-profiles.mjs'

const LEASES_VERSION = 2
const LOCK_STALE_MS = 10_000
const LOCK_TIMEOUT_MS = 5_000
const LOCK_RETRY_MS = 5

function leasesPath(env = process.env) {
  if (env.KOVO_POOL_LEASES_PATH) return env.KOVO_POOL_LEASES_PATH
  return join(
    env.KOVO_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo'),
    'pool-leases.json',
  )
}

/**
 * Off when KOVO_POOL_LEASES_OFF=1, or under the `node --test` runner without an explicit
 * KOVO_POOL_LEASES_PATH, so tests never touch the operator's real ledger. The runner is detected by
 * NODE_TEST_CONTEXT (per-file child processes) or, for this process's own env, a `--test` execArgv
 * (`--test-isolation=none` batches set no NODE_TEST_CONTEXT).
 */
export function leasesDisabled(
  env = process.env,
  execArgv = env === process.env ? process.execArgv : [],
) {
  if (/^(1|true|yes)$/i.test(String(env.KOVO_POOL_LEASES_OFF ?? ''))) return true
  if (env.KOVO_POOL_LEASES_PATH) return false
  return !!env.NODE_TEST_CONTEXT || execArgv.some(a => a === '--test' || a.startsWith('--test='))
}

const emptyLedger = () => ({ version: LEASES_VERSION, leases: [], lastPlacedAt: {} })

/** Process-local ledger with the file ledger's exact semantics (used only when the file is disabled). */
export function createMemoryLeaseStore() {
  return { kind: 'memory', ledger: emptyLedger() }
}

/** `process.kill(pid|-pgid, 0)` succeeds or reports EPERM (alive, owned by someone else). */
function signalable(target) {
  try {
    process.kill(target, 0)
    return true
  } catch (err) {
    return err?.code !== 'ESRCH'
  }
}

/** Linux /proc start time (clock ticks since boot) of `pid`, or null when unavailable. */
function pidStartTime(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return null
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8')
    const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
    return fields[19] ?? null // field 22 overall; fields[0] is field 3 (state)
  } catch {
    return null // no /proc (macOS) or the PID just exited: the kill(0) probe decides
  }
}

/** Owner tree alive: PID alive with the recorded start time, or any live member of its process group. */
function ownerAlive(lease) {
  const pid = Number(lease.pid)
  if (Number.isInteger(pid) && pid > 0 && signalable(pid)) {
    const recorded = lease.pidStart ?? null
    if (recorded === null) return true
    const current = pidStartTime(pid)
    if (current === null || current === recorded) return true
  }
  const pgid = Number(lease.pgid)
  return Number.isInteger(pgid) && pgid > 1 && signalable(-pgid)
}

/** Keep only `{ [node]: finite epochMs }` entries so a hand-edited ledger cannot poison LRP ordering. */
function parseLastPlacedAt(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {}
  return Object.fromEntries(
    Object.entries(raw).filter(([, ts]) => typeof ts === 'number' && Number.isFinite(ts)),
  )
}

const num = (v, d = 0) => (Number.isFinite(Number(v)) ? Number(v) : d)

/** Normalise one v1/v2 lease record to the v2 shape (null = unusable). */
function upgradeLease(l) {
  if (!l || typeof l !== 'object' || typeof l.node !== 'string' || typeof l.id !== 'string')
    return null
  const startedAt = num(l.startedAt)
  const expiresAt = num(l.expiresAt)
  return {
    ...l,
    pidStart: l.pidStart ?? null,
    pgid: Number.isInteger(l.pgid) ? l.pgid : null,
    caller: typeof l.caller === 'string' ? l.caller : null,
    jobKind: l.jobKind ?? 'generic',
    cores: num(l.cores),
    ramGb: num(l.ramGb),
    containers: num(l.containers),
    startedAt,
    renewedAt: num(l.renewedAt, startedAt),
    ttlMs: num(l.ttlMs, Math.max(0, expiresAt - startedAt)),
    expiresAt,
  }
}

function parseLedger(text) {
  try {
    const raw = JSON.parse(text)
    if (!raw || typeof raw !== 'object') return emptyLedger()
    return {
      version: LEASES_VERSION,
      leases: Array.isArray(raw.leases) ? raw.leases.map(upgradeLease).filter(Boolean) : [],
      lastPlacedAt: parseLastPlacedAt(raw.lastPlacedAt),
    }
  } catch (err) {
    // Corrupt / partial legacy file: start a fresh ledger (leases are advisory, TTL-bounded), but
    // never silently: surface the reset so a recurring writer bug stays visible.
    const reason = err instanceof Error ? err.name : 'Error'
    process.stderr.write(
      `[pool-leases] corrupt ledger (${reason}, ${String(text ?? '').length} bytes); resetting to an empty ledger\n`,
    )
    return emptyLedger()
  }
}

function readLedgerFile(path) {
  try {
    return parseLedger(readFileSync(path, 'utf8'))
  } catch (err) {
    if (err?.code === 'ENOENT') return emptyLedger()
    throw err
  }
}

function writeLedgerFile(path, ledger) {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  writeFileSync(tmp, `${JSON.stringify(ledger)}\n`, { mode: 0o600 })
  renameSync(tmp, path)
}

const sleepSync = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)

function readLock(lock) {
  try {
    return { text: readFileSync(lock, 'utf8'), mtimeMs: statSync(lock).mtimeMs }
  } catch {
    return null // vanished between EEXIST and read: retry the O_EXCL create
  }
}

/** Reclaim a stale lock (dead holder PID, or older than LOCK_STALE_MS) by atomic rename. */
function reclaimStaleLock(lock) {
  const seen = readLock(lock)
  if (!seen) return
  const holder = Number.parseInt(seen.text.split(':')[0], 10)
  const deadHolder = seen.text !== '' && !(holder > 0 && signalable(holder))
  if (!deadHolder && Date.now() - seen.mtimeMs <= LOCK_STALE_MS) return
  const tomb = `${lock}.${process.pid}.${randomBytes(4).toString('hex')}.stale`
  try {
    renameSync(lock, tomb)
  } catch {
    return // another reclaimer won the rename
  }
  try {
    // Raced a fresh holder that re-created the lock after our read: put its lock back.
    if (readFileSync(tomb, 'utf8') !== seen.text) linkSync(tomb, lock)
  } catch (err) {
    if (err?.code !== 'EEXIST') throw err
  } finally {
    rmSync(tomb, { force: true })
  }
}

/** Run `fn()` while holding the ledger's owner-checked exclusive lock file. */
function withLeaseLock(path, fn) {
  const lock = `${path}.lock`
  mkdirSync(dirname(path), { recursive: true })
  const token = `${process.pid}:${pidStartTime(process.pid) ?? 0}:${randomBytes(6).toString('hex')}`
  const deadline = Date.now() + LOCK_TIMEOUT_MS
  for (;;) {
    let fd
    try {
      fd = openSync(lock, 'wx', 0o600)
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      reclaimStaleLock(lock)
      if (Date.now() > deadline)
        throw new Error(`pool-leases: lock busy for ${LOCK_TIMEOUT_MS}ms (${lock})`)
      sleepSync(LOCK_RETRY_MS)
      continue
    }
    try {
      writeFileSync(fd, token)
    } finally {
      closeSync(fd)
    }
    break
  }
  try {
    return fn()
  } finally {
    if (readLock(lock)?.text === token) rmSync(lock, { force: true })
  }
}

function pruneLeases(leases, now) {
  return leases.filter(l => l.expiresAt > now && ownerAlive(l))
}

function resolveOpts(o = {}) {
  const env = o.env ?? process.env
  const store = o.store ?? null
  return {
    env,
    store,
    path: o.path ?? leasesPath(env),
    now: o.now ?? Date.now(),
    off: store
      ? false
      : o.path
        ? leasesDisabled({ ...env, KOVO_POOL_LEASES_PATH: o.path })
        : leasesDisabled(env),
  }
}

/** Lock, load, prune (expired + dead owner trees), run `mutate(ledger)`, persist when changed. */
function transact(o, mutate) {
  const run = (ledger, persist) => {
    const before = ledger.leases.length
    ledger.leases = pruneLeases(ledger.leases, o.now)
    const res = mutate(ledger)
    if (res?.dirty || ledger.leases.length !== before) persist(ledger)
    return res?.value
  }
  if (o.store) return run(o.store.ledger, () => {})
  return withLeaseLock(o.path, () =>
    run(readLedgerFile(o.path), ledger => writeLedgerFile(o.path, ledger)),
  )
}

/**
 * One locked, consistent snapshot: live leases (pruned on read; the pruned ledger is persisted) plus
 * the `lastPlacedAt` map ({ [node]: epochMs }) for least-recently-placed tie-breaks.
 */
export function readLeaseSnapshot(opts = {}) {
  const o = resolveOpts(opts)
  if (o.off) return { leases: [], lastPlacedAt: {} }
  return transact(o, ledger => ({
    value: { leases: ledger.leases.map(l => ({ ...l })), lastPlacedAt: { ...ledger.lastPlacedAt } },
  }))
}

/**
 * Fold leases into pool-scheduler's inflightByNode shape ({ [node]: { cores, ramGb, jobs } }) with THE shared
 * turbo model (pool-headroom `leaseInflight`: 45s decay-only CPU launch reservation, RAM ramp residual, I/O-bound
 * 0.5 core / 2 GiB `claude` billing), so pool-daemon, run-batch, warm-farm-placement and `pick` agree on headroom.
 * The pre-turbo per-caller `weight` override is retired: extra arguments are ignored.
 */
export function leasesToInflight(leases, now = Date.now()) {
  return leaseInflight(leases, now)
}

/**
 * Probed nodes with the containers of leases still inside the start-up ramp (placed, containers not
 * yet visible to the cgroup probe) added to `activeContainers` AND, when the probe reports it,
 * `activeEphemeralContainers` (pool-disk-quota `dockerAdmission` counts that one first), so
 * pool-scheduler's Docker admission (`containers_saturated`) counts reservations, not just running containers.
 */
export function withContainerReservations(nodes, leases, now = Date.now()) {
  const reserved = {}
  for (const l of leases ?? []) {
    if (!(l?.containers > 0) || now - Number(l.startedAt) >= INFLIGHT_RAMP_MS) continue
    reserved[l.node] = (reserved[l.node] ?? 0) + l.containers
  }
  return (nodes ?? []).map(n => {
    const add = reserved[n.name]
    if (!add || !Number.isFinite(n.activeContainers)) return n
    const ephemeral = Number.isFinite(n.activeEphemeralContainers)
      ? { activeEphemeralContainers: n.activeEphemeralContainers + add }
      : {}
    return {
      ...n,
      activeContainers: n.activeContainers + add,
      ...ephemeral,
      reservedContainers: add,
    }
  })
}

function newLease(ledger, decision, spec, now) {
  const { node } = decision
  if (!node || typeof node !== 'string') throw new Error('pool-leases: node is required')
  const ttlMs = Number(spec.ttlMs)
  if (!(ttlMs > 0)) throw new Error('pool-leases: ttlMs must be > 0')
  const jobKind = spec.jobKind ?? 'generic'
  const pid = Number.isInteger(spec.pid) && spec.pid > 0 ? spec.pid : process.pid
  const lease = {
    id: `pl-${now.toString(36)}-${randomBytes(6).toString('hex')}`,
    pid,
    pidStart: pidStartTime(pid),
    pgid: Number.isInteger(spec.pgid) && spec.pgid > 1 ? spec.pgid : null,
    caller: typeof spec.caller === 'string' ? spec.caller.slice(0, 128) : null,
    node,
    ...(decision.host ? { host: decision.host } : {}),
    ...(decision.local !== undefined ? { local: !!decision.local } : {}),
    jobKind,
    cores: num(spec.cores),
    ramGb: num(spec.ramGb),
    containers: num(spec.containers, JOB_PROFILES[jobKind]?.containers ?? 0),
    startedAt: now,
    renewedAt: now,
    ttlMs,
    expiresAt: now + ttlMs,
  }
  ledger.leases.push(lease)
  ledger.lastPlacedAt[node] = now
  return lease
}

/** Drop one lease by id. Returns true when it existed (journaled as a `release` event). */
export function releasePlacementLease(id, opts = {}) {
  const o = resolveOpts(opts)
  if (o.off || !id) return false
  const dropped = transact(o, ledger => {
    const hit = ledger.leases.find(l => l.id === id) ?? null
    if (hit) ledger.leases = ledger.leases.filter(l => l.id !== id)
    return { dirty: !!hit, value: hit }
  })
  if (!dropped) return false
  const ev = { type: 'release', node: dropped.node, jobKind: dropped.jobKind, leaseId: id }
  appendPoolEvent({ ...ev, ts: o.now }, { env: o.env })
  return true
}

/**
 * First `wait` decision per job kind in THIS process, cleared on that kind's next placement: the queue
 * wait a polling placer (oss-fleet-split, warm-farm placement) paid. Bounded by the job-kind catalog.
 */
const waitingSince = new Map()
const MAX_WAITING_KINDS = 64

function journalPlacement({ decision, rec, jobKind, now, env }) {
  const kind = rec?.jobKind ?? jobKind
  const key = kind ?? 'generic'
  if (decision?.action === 'wait') {
    if (!waitingSince.has(key) && waitingSince.size < MAX_WAITING_KINDS) waitingSince.set(key, now)
    appendPoolEvent({ type: 'wait', ts: now, jobKind: kind }, { env })
    return
  }
  if (decision?.action !== 'place') return
  const since = waitingSince.get(key) ?? now
  waitingSince.delete(key)
  const ev = { type: 'place', ts: now, node: decision.node, jobKind: kind, leased: !!rec }
  appendPoolEvent({ ...ev, leaseId: rec?.id, queueWaitMs: Math.max(0, now - since) }, { env })
}

/**
 * Heartbeat: extend a live lease to `now + ttlMs` (default: its recorded ttlMs) and optionally bind
 * the process group `pgid` of the job it covers. Returns the renewed lease, or null when it is gone
 * (expired / owner dead / released): the caller must then re-place, never run lease-less.
 */
export function renewPlacementLease(id, { ttlMs, pgid, ...opts } = {}) {
  const o = resolveOpts(opts)
  if (o.off || !id) return null
  return transact(o, ledger => {
    const lease = ledger.leases.find(l => l.id === id)
    if (!lease) return { value: null }
    if (ttlMs !== undefined) {
      if (!(Number(ttlMs) > 0)) throw new Error('pool-leases: ttlMs must be > 0')
      lease.ttlMs = Number(ttlMs)
    }
    if (Number.isInteger(pgid) && pgid > 1) lease.pgid = pgid
    lease.renewedAt = o.now
    lease.expiresAt = o.now + lease.ttlMs
    return { dirty: true, value: { ...lease } }
  })
}

/**
 * Read + select + record as ONE locked transaction, so N concurrent picks serialize and each sees the
 * leases of the picks before it (no stampede onto the same idle worker).
 * `select({ inflightByNode, lastPlacedAt, leases })` returns a selectNode() decision;
 * `lease(decision)` returns { jobKind, pid, pgid?, caller?, ttlMs, cores, ramGb, containers? } to
 * record, or null to skip. The decision is journaled (`place` with `leased`/`queueWaitMs`, or
 * `wait`) unless `journal: false` (a dry run that places nothing); `jobKind` labels `wait` events, which record no lease.
 * `inflightByNode` is always the shared turbo fold (`leaseInflight`); a legacy `weight` option is ignored.
 */
export function transactPlacement({ select, lease, jobKind, journal = true, ...opts }) {
  const o = resolveOpts(opts)
  const res = o.off
    ? {
        decision: select({ inflightByNode: {}, lastPlacedAt: {}, leases: [] }),
        lease: null,
        activeLeases: 0,
      }
    : selectAndRecord(o, { select, lease })
  if (journal)
    journalPlacement({ decision: res.decision, rec: res.lease, jobKind, now: o.now, env: o.env })
  return res
}

function selectAndRecord(o, { select, lease }) {
  return transact(o, ledger => {
    const leases = ledger.leases.map(l => ({ ...l }))
    const decision = select({
      inflightByNode: leaseInflight(leases, o.now),
      lastPlacedAt: { ...ledger.lastPlacedAt },
      leases,
    })
    const spec = decision?.action === 'place' && lease ? lease(decision) : null
    const rec = spec ? newLease(ledger, decision, spec, o.now) : null
    return { dirty: !!rec, value: { decision, lease: rec, activeLeases: leases.length } }
  })
}
