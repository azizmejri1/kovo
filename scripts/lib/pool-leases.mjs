/**
 * pool-leases: cross-process placement lease ledger for scripts/pool-scheduler.mjs.
 *
 * Concurrent `pick` callers (kovo-dispatch, run-batch, merge-stream, merge-batch) each probe the pool
 * independently. Without a shared ledger, two picks in the same second see the same idle worker and
 * both land on it. Every placement therefore records a lease here; the next pick folds every live
 * lease into `inflightByNode` before `selectNode()`.
 *
 * File: `KOVO_POOL_LEASES_PATH`, else `${KOVO_STATE_DIR:-~/.config/kovo}/pool-leases.json`.
 * Disable: `KOVO_POOL_LEASES_OFF=1` (reads return [], records are skipped); also off under the
 * `node --test` runner unless KOVO_POOL_LEASES_PATH (or an explicit `path`) points at a test ledger.
 * Schema: { version: 1, leases: [{ id, pid, node, jobKind, cores, ramGb, startedAt, expiresAt }],
 *           lastPlacedAt: { [node]: epochMs } }
 *
 * Concurrency: every read-modify-write runs under an exclusive `<file>.lock` (O_EXCL create; a lock
 * older than LOCK_STALE_MS is broken) and writes go through temp-file + rename, so a reader never
 * sees a torn file. Reads prune expired leases (`expiresAt <= now`) and dead-PID leases (ESRCH).
 *
 * Zero dependencies.
 */

import { randomBytes } from 'node:crypto'
import {
  closeSync,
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

export const LEASES_VERSION = 1
export const LOCK_STALE_MS = 10_000
export const LOCK_TIMEOUT_MS = 5_000
const LOCK_RETRY_MS = 5
/** Ramp/residual defaults mirror pool-scheduler's INFLIGHT_RAMP_MS / INFLIGHT_RESIDUAL. */
const RAMP_MS = 60_000
const RESIDUAL = 0.5

export function leasesPath(env = process.env) {
  if (env.KOVO_POOL_LEASES_PATH) return env.KOVO_POOL_LEASES_PATH
  return join(
    env.KOVO_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo'),
    'pool-leases.json',
  )
}

/**
 * Off when KOVO_POOL_LEASES_OFF=1, or under the `node --test` runner (NODE_TEST_CONTEXT) without an
 * explicit KOVO_POOL_LEASES_PATH, so tests that spawn `pick` never touch the operator's real ledger.
 */
export function leasesDisabled(env = process.env) {
  if (/^(1|true|yes)$/i.test(String(env.KOVO_POOL_LEASES_OFF ?? ''))) return true
  return !!env.NODE_TEST_CONTEXT && !env.KOVO_POOL_LEASES_PATH
}

/** true unless `process.kill(pid, 0)` reports ESRCH (EPERM = alive, owned by someone else). */
export function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code !== 'ESRCH'
  }
}

const emptyLedger = () => ({ version: LEASES_VERSION, leases: [], lastPlacedAt: {} })

function parseLedger(text) {
  try {
    const raw = JSON.parse(text)
    if (!raw || typeof raw !== 'object') return emptyLedger()
    return {
      version: LEASES_VERSION,
      leases: Array.isArray(raw.leases)
        ? raw.leases.filter(l => l && typeof l === 'object' && typeof l.node === 'string')
        : [],
      lastPlacedAt:
        raw.lastPlacedAt && typeof raw.lastPlacedAt === 'object' ? { ...raw.lastPlacedAt } : {},
    }
  } catch {
    // Corrupt / partial legacy file: start a fresh ledger (leases are advisory, TTL-bounded).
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

/** Run `fn()` while holding the ledger's exclusive lock file. */
export function withLeaseLock(
  path,
  fn,
  { timeoutMs = LOCK_TIMEOUT_MS, staleMs = LOCK_STALE_MS } = {},
) {
  const lock = `${path}.lock`
  mkdirSync(dirname(path), { recursive: true })
  const deadline = Date.now() + timeoutMs
  let fd
  for (;;) {
    try {
      fd = openSync(lock, 'wx', 0o600)
      break
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      try {
        if (Date.now() - statSync(lock).mtimeMs > staleMs) rmSync(lock, { force: true })
      } catch {
        // lock vanished between open and stat: retry immediately
      }
      if (Date.now() > deadline)
        throw new Error(`pool-leases: lock busy for ${timeoutMs}ms (${lock})`)
      sleepSync(LOCK_RETRY_MS)
    }
  }
  try {
    writeFileSync(fd, String(process.pid))
    return fn()
  } finally {
    closeSync(fd)
    rmSync(lock, { force: true })
  }
}

function pruneLeases(leases, now, isAlive) {
  return leases.filter(l => Number(l.expiresAt) > now && isAlive(Number(l.pid)))
}

function resolveOpts(o = {}) {
  const env = o.env ?? process.env
  return {
    env,
    path: o.path ?? leasesPath(env),
    now: o.now ?? Date.now(),
    isAlive: o.isAlive ?? pidAlive,
    off:
      o.off ??
      (o.path ? leasesDisabled({ ...env, KOVO_POOL_LEASES_PATH: o.path }) : leasesDisabled(env)),
  }
}

/** Lock, load, prune (expired + dead PIDs), run `mutate(ledger)`, persist when changed. */
function transact(o, mutate) {
  return withLeaseLock(o.path, () => {
    const ledger = readLedgerFile(o.path)
    const before = ledger.leases.length
    ledger.leases = pruneLeases(ledger.leases, o.now, o.isAlive)
    const res = mutate(ledger)
    if (res?.dirty || ledger.leases.length !== before) writeLedgerFile(o.path, ledger)
    return res?.value
  })
}

/** Live leases (pruned on read; the pruned ledger is persisted). */
export function readActiveLeases(opts = {}) {
  const o = resolveOpts(opts)
  if (o.off) return []
  return transact(o, ledger => ({ value: ledger.leases.map(l => ({ ...l })) }))
}

/** `lastPlacedAt` map ({ [node]: epochMs }) for least-recently-placed tie-breaks. */
export function readLastPlacedAt(opts = {}) {
  const o = resolveOpts(opts)
  if (o.off) return {}
  try {
    return readLedgerFile(o.path).lastPlacedAt
  } catch {
    return {}
  }
}

/** Default ramp weight: full cost for RAMP_MS, then fades to RESIDUAL (same curve as pool-scheduler). */
function rampWeight(ageMs) {
  if (!(ageMs > 0)) return 1
  return Math.max(RESIDUAL, 1 - (ageMs / RAMP_MS) * (1 - RESIDUAL))
}

/** Fold leases into pool-scheduler's inflightByNode shape: { [node]: { cores, ramGb, jobs } }. */
export function leasesToInflight(leases, now = Date.now(), { weight = rampWeight } = {}) {
  const out = {}
  for (const l of leases ?? []) {
    if (!l?.node) continue
    const w = l.startedAt ? weight(now - Number(l.startedAt)) : 1
    const acc = (out[l.node] ??= { cores: 0, ramGb: 0, jobs: 0 })
    acc.cores += (Number(l.cores) || 0) * w
    acc.ramGb += (Number(l.ramGb) || 0) * w
    acc.jobs++
  }
  return out
}

/** Merge two inflightByNode maps (caller-tracked + cross-process leases). */
export function mergeInflight(a = {}, b = {}) {
  const out = {}
  for (const src of [a, b]) {
    for (const [node, v] of Object.entries(src ?? {})) {
      const acc = (out[node] ??= { cores: 0, ramGb: 0, jobs: 0 })
      acc.cores += v?.cores ?? 0
      acc.ramGb += v?.ramGb ?? 0
      acc.jobs += v?.jobs ?? 0
    }
  }
  return out
}

function newLease(ledger, { node, jobKind, pid, ttlMs, cores = 0, ramGb = 0 }, now) {
  if (!node || typeof node !== 'string') throw new Error('pool-leases: node is required')
  if (!(ttlMs > 0)) throw new Error('pool-leases: ttlMs must be > 0')
  const lease = {
    id: `pl-${now.toString(36)}-${randomBytes(6).toString('hex')}`,
    pid: Number.isInteger(pid) && pid > 0 ? pid : process.pid,
    node,
    jobKind: jobKind ?? 'generic',
    cores,
    ramGb,
    startedAt: now,
    expiresAt: now + ttlMs,
  }
  ledger.leases.push(lease)
  ledger.lastPlacedAt[node] = now
  return lease
}

/** Atomically record one placement lease (and bump lastPlacedAt[node]). Returns the lease, or null when off. */
export function recordPlacementLease({ node, jobKind, pid, ttlMs, cores, ramGb, ...opts } = {}) {
  const o = resolveOpts(opts)
  if (o.off) return null
  return transact(o, ledger => ({
    dirty: true,
    value: newLease(ledger, { node, jobKind, pid, ttlMs, cores, ramGb }, o.now),
  }))
}

/** Drop one lease by id. Returns true when it existed. */
export function releasePlacementLease(id, opts = {}) {
  const o = resolveOpts(opts)
  if (o.off || !id) return false
  return transact(o, ledger => {
    const n = ledger.leases.length
    ledger.leases = ledger.leases.filter(l => l.id !== id)
    return { dirty: ledger.leases.length !== n, value: ledger.leases.length !== n }
  })
}

/**
 * Read + select + record as ONE locked transaction, so N concurrent picks serialize and each sees the
 * leases of the picks before it (no stampede onto the same idle worker).
 * `select({ inflightByNode, lastPlacedAt, leases })` returns a selectNode() decision;
 * `lease(decision)` returns { jobKind, pid, ttlMs, cores, ramGb } to record, or null to skip.
 */
export function transactPlacement({ select, lease, weight, ...opts }) {
  const o = resolveOpts(opts)
  if (o.off)
    return {
      decision: select({ inflightByNode: {}, lastPlacedAt: {}, leases: [] }),
      lease: null,
      activeLeases: 0,
    }
  return transact(o, ledger => {
    const leases = ledger.leases.map(l => ({ ...l }))
    const decision = select({
      inflightByNode: leasesToInflight(leases, o.now, weight ? { weight } : {}),
      lastPlacedAt: { ...ledger.lastPlacedAt },
      leases,
    })
    const spec = decision?.action === 'place' && lease ? lease(decision) : null
    const rec = spec ? newLease(ledger, { node: decision.node, ...spec }, o.now) : null
    return { dirty: !!rec, value: { decision, lease: rec, activeLeases: leases.length } }
  })
}
