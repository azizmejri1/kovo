#!/usr/bin/env node
/**
 * pool-daemon: lightweight cross-room HTTP JSON front end on 127.0.0.1:4199 (KOVO_POOL_DAEMON_PORT)
 * over THE canonical placement ledger, scripts/lib/pool-leases.mjs (`pool-leases.json` v2).
 *
 * The daemon keeps NO lease state of its own: every POST /lease is one locked pool-leases transaction
 * (live + container-reserved leases of every process folded in, least-recently-placed tie-break), so
 * daemon callers, `pool-scheduler.mjs pick`, and `run-batch` never double-book a slot. What the daemon
 * adds is a shared, deduplicated probe cache (concurrent `fresh` probes join one in-flight probe).
 * When the daemon is unreachable, `acquireLease` places through the same ledger directly; there is no
 * lease-less placement path. With the file ledger disabled (KOVO_POOL_LEASES_OFF / node --test) the
 * daemon and direct callers use a process-local pool-leases memory store with identical semantics.
 *
 * Endpoints:
 *   GET  /health               -> liveness probe ({ ok, pid, port, startedAt })
 *   GET  /status               -> live pool headroom + active leases (all callers) + LRP map
 *   POST /lease                -> { caller, jobKind, cores?, ramGb?, ttlSec?, node?, fresh?, pid? }
 *                                 returns { ok: true, action: 'place', leaseId, node, ... }
 *                                 or      { ok: false, action: 'wait', reason, bestHeadroom, ... }
 *   DELETE /lease/:id          -> release lease immediately
 *   POST /lease/:id/heartbeat  -> renew lease TTL ({ ttlSec? }; default: the lease's recorded TTL)
 *
 * Zero dependencies.
 */

import { spawn } from 'node:child_process'
import { createServer } from 'node:http'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  createMemoryLeaseStore,
  leasesDisabled,
  leasesToInflight,
  readLeaseSnapshot,
  releasePlacementLease,
  renewPlacementLease,
  transactPlacement,
  withContainerReservations,
} from './lib/pool-leases.mjs'
import { leaseTtlMs } from './lib/pool-profiles.mjs'
import {
  DEFAULT_JOB_KIND,
  DEFAULT_SSH_TIMEOUT_MS,
  MIN_HEADROOM,
  PoolConfigError,
  computeHeadroom,
  inflightWeight,
  loadPoolConfig,
  probePool,
  resolveProfile,
  selectNode,
} from './pool-scheduler.mjs'

export const DEFAULT_DAEMON_HOST = '127.0.0.1'
export const DEFAULT_DAEMON_PORT = 4199
export const DEFAULT_LEASE_TTL_SEC = 180
export const MIN_LEASE_TTL_SEC = 1
export const MAX_LEASE_TTL_SEC = 3600
export const DEFAULT_PROBE_CACHE_MS = 2500
const MAX_BODY_BYTES = 64 * 1024
const DAEMON_SCRIPT_PATH = fileURLToPath(import.meta.url)

export function resolveDaemonPort(env = process.env) {
  const raw = String(env?.KOVO_POOL_DAEMON_PORT ?? '').trim()
  if (!raw) return DEFAULT_DAEMON_PORT
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    throw new PoolConfigError(`invalid KOVO_POOL_DAEMON_PORT ${JSON.stringify(raw)}`)
  }
  return n
}

export function daemonBaseUrl({ host = DEFAULT_DAEMON_HOST, port, env = process.env } = {}) {
  const p = port ?? resolveDaemonPort(env)
  return `http://${host}:${p}`
}

let directStore = null
/**
 * pool-leases options for one ledger: an explicit store/path wins; else the file ledger, or (file ledger
 * disabled) a process-local memory store, so a placement is NEVER recorded nowhere.
 */
function ledgerOptionsFor(env = process.env, { store, path } = {}) {
  if (store) return { store }
  if (path) return { path, env }
  // This process writes the ledger: its `--test` execArgv counts even for a caller-copied env.
  if (!leasesDisabled(env, process.execArgv)) return { env }
  directStore ??= createMemoryLeaseStore()
  return { store: directStore }
}

/** HTTP view of one ledger lease. */
function leaseView(l) {
  return {
    leaseId: l.id,
    caller: l.caller,
    jobKind: l.jobKind,
    node: l.node,
    local: Boolean(l.local),
    ...(l.host ? { host: l.host } : {}),
    pid: l.pid,
    cores: l.cores,
    ramGb: l.ramGb,
    containers: l.containers,
    ttlSec: l.ttlMs / 1000,
    createdAt: l.startedAt,
    lastHeartbeatAt: l.renewedAt,
    expiresAt: l.expiresAt,
  }
}

/**
 * Select + record one placement as a single pool-leases transaction over `state` (a probePool result).
 * Returns the HTTP-shaped decision: { ok: true, action: 'place', leaseId, ... } | { ok: false, action: 'wait', ... }.
 */
function placeOnLedger({
  state, prof, jobKind, requestedNode, caller, pid, ttlSec, minHeadroom = MIN_HEADROOM, ledger, now = Date.now(),
}) {
  const candidates = requestedNode
    ? state.nodes.filter((n) => n.name === requestedNode || n.host === requestedNode)
    : state.nodes
  const { decision, lease } = transactPlacement({
    ...ledger,
    now,
    weight: inflightWeight,
    select: ({ inflightByNode, lastPlacedAt, leases }) =>
      selectNode({ nodes: withContainerReservations(candidates, leases, now) }, prof, inflightByNode, { minHeadroom, lastPlacedAt }),
    lease: () => ({
      jobKind, caller, pid, ttlMs: Math.round(ttlSec * 1000), cores: prof.cores, ramGb: prof.ramGb, containers: prof.containers,
    }),
  })
  if (decision.action !== 'place') {
    const { reason, bestHeadroom, bestNode, rejected } = decision
    return { ok: false, action: 'wait', reason, bestHeadroom, bestNode, rejected }
  }
  return {
    ok: true,
    action: 'place',
    leaseId: lease.id,
    node: lease.node,
    local: Boolean(decision.local),
    ...(decision.host ? { host: decision.host } : {}),
    effectiveFreeRatio: decision.effectiveFreeRatio,
    headroom: decision.headroom,
    expiresAt: lease.expiresAt,
    ttlSec,
  }
}

/** Clamped TTL seconds; `fallback` (may be undefined) when absent; null when invalid. */
function clampTtlSec(raw, fallback) {
  const absent = raw === undefined || raw === null || raw === ''
  if (absent && fallback === undefined) return undefined
  const n = Number(absent ? fallback : raw)
  if (!Number.isFinite(n) || n <= 0) return null
  return Math.max(MIN_LEASE_TTL_SEC, Math.min(MAX_LEASE_TTL_SEC, n))
}

function readJsonBody(req) {
  return new Promise((resolveBody, rejectBody) => {
    const chunks = []
    let total = 0
    req.on('data', (chunk) => {
      total += chunk.length
      if (total > MAX_BODY_BYTES) {
        rejectBody(Object.assign(new Error('request body too large'), { statusCode: 413 }))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim()
      if (!raw) {
        resolveBody({})
        return
      }
      try {
        const parsed = JSON.parse(raw)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          rejectBody(Object.assign(new Error('JSON body must be an object'), { statusCode: 400 }))
          return
        }
        resolveBody(parsed)
      } catch (err) {
        rejectBody(Object.assign(new Error(`invalid JSON: ${err?.message ?? err}`), { statusCode: 400 }))
      }
    })
    req.on('error', (err) => rejectBody(err))
  })
}

function sendJson(res, statusCode, payload) {
  const body = `${JSON.stringify(payload)}\n`
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  })
  res.end(body)
}

function resolveEffectiveProfile(jobKind, coresOverride, ramOverride) {
  const base = resolveProfile(jobKind || DEFAULT_JOB_KIND)
  const cores = coresOverride !== undefined && coresOverride !== null ? Number(coresOverride) : base.cores
  const ramGb = ramOverride !== undefined && ramOverride !== null ? Number(ramOverride) : base.ramGb
  if (!Number.isFinite(cores) || cores < 0 || !Number.isFinite(ramGb) || ramGb < 0) {
    throw new PoolConfigError('cores and ramGb must be non-negative finite numbers')
  }
  return { ...base, cores, ramGb }
}

/** Positive integer PID from a request body (the caller's own process), else null. */
function bodyPid(raw) {
  const n = Number(raw)
  return Number.isInteger(n) && n > 1 ? n : null
}

/**
 * Create a cross-room pool lease HTTP server over the pool-leases ledger (`ledger`: pool-leases options;
 * default ledgerOptionsFor(env), with a server-private memory store when the file ledger is disabled).
 * Supports dependency injection (`probe`, `loadConfig`, `now`, `port: 0`) for hermetic tests.
 */
export function createPoolDaemonServer({
  host = DEFAULT_DAEMON_HOST,
  port = DEFAULT_DAEMON_PORT,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  probeCacheMs = DEFAULT_PROBE_CACHE_MS,
  defaultTtlSec,
  minHeadroom = MIN_HEADROOM,
  env = process.env,
  ledger = ledgerOptionsFor(env, {
    store: leasesDisabled(env, process.execArgv) ? createMemoryLeaseStore() : undefined,
  }),
  now = () => Date.now(),
  loadConfig = () => loadPoolConfig({ env }),
  probe = (nodes) => probePool({ nodes, sshTimeoutMs }),
} = {}) {
  const startedAt = now()
  let cachedProbe = null
  let probeInflight = null
  let actualPort = port

  const snapshot = () => readLeaseSnapshot({ ...ledger, now: now() })
  const getActiveLeases = () => snapshot().leases.map(leaseView)

  /** Cached probe; concurrent callers (fresh or not) join the one in-flight probe instead of re-probing. */
  async function getPoolState({ fresh = false } = {}) {
    const t = now()
    if (!fresh && cachedProbe && probeCacheMs > 0 && t - cachedProbe.fetchedAt < probeCacheMs) {
      return cachedProbe.state
    }
    if (probeInflight) return probeInflight
    const run = (async () => {
      const nodes = loadConfig()
      const state = await probe(nodes)
      cachedProbe = { state, fetchedAt: now() }
      return state
    })()
    probeInflight = run
    try {
      return await run
    } finally {
      if (probeInflight === run) probeInflight = null
    }
  }

  async function handleRequest(req, res) {
    const url = new URL(req.url || '/', `http://${host}:${actualPort || 1}`)
    const method = req.method || 'GET'
    const path = url.pathname

    if (method === 'GET' && path === '/health') {
      sendJson(res, 200, { ok: true, pid: process.pid, port: actualPort, startedAt })
      return
    }

    if (method === 'GET' && path === '/status') {
      const state = await getPoolState({ fresh: url.searchParams.get('fresh') === '1' })
      const t = now()
      const { leases, lastPlacedAt } = readLeaseSnapshot({ ...ledger, now: t })
      const inflight = leasesToInflight(leases, t, { weight: inflightWeight })
      const nodesOut = withContainerReservations(state.nodes, leases, t).map((n) =>
        n.online ? { ...n, headroom: computeHeadroom(n, inflight[n.name]) } : n,
      )
      sendJson(res, 200, {
        ok: true,
        pid: process.pid,
        startedAt,
        port: actualPort,
        probedAt: state.probedAt,
        minHeadroom,
        nodes: nodesOut,
        leases: leases.map(leaseView),
        inflightByNode: inflight,
        lastPlacedAt,
      })
      return
    }

    if (method === 'POST' && path === '/lease') {
      const body = await readJsonBody(req)
      const jobKind = typeof body.jobKind === 'string' && body.jobKind.trim() ? body.jobKind.trim() : DEFAULT_JOB_KIND
      const caller = typeof body.caller === 'string' && body.caller.trim() ? body.caller.trim().slice(0, 128) : 'anonymous'
      const ttlSec = clampTtlSec(body.ttlSec, defaultTtlSec ?? leaseTtlMs(jobKind) / 1000)
      if (ttlSec === null) {
        sendJson(res, 400, { ok: false, error: 'invalid_ttl_sec' })
        return
      }
      let prof
      try {
        prof = resolveEffectiveProfile(jobKind, body.cores, body.ramGb)
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err?.message ?? 'invalid_profile' })
        return
      }
      const requestedNode = typeof body.node === 'string' && body.node.trim() && body.node.trim() !== 'auto'
        ? body.node.trim()
        : null
      const state = await getPoolState({ fresh: body.fresh === true })
      // Owner = the caller's PID when it sent one (crashed callers are pruned at once), else this daemon
      // (the lease then lives until its TTL unless heartbeated).
      const pid = bodyPid(body.pid) ?? process.pid
      sendJson(res, 200, placeOnLedger({ state, prof, jobKind, requestedNode, caller, pid, ttlSec, minHeadroom, ledger, now: now() }))
      return
    }

    const heartbeatMatch = /^\/lease\/([^/]+)\/heartbeat$/.exec(path)
    if (method === 'POST' && heartbeatMatch) {
      const leaseId = decodeURIComponent(heartbeatMatch[1])
      const body = await readJsonBody(req)
      const nextTtl = clampTtlSec(body.ttlSec, undefined)
      if (nextTtl === null) {
        sendJson(res, 400, { ok: false, error: 'invalid_ttl_sec' })
        return
      }
      const ttl = nextTtl !== undefined ? { ttlMs: Math.round(nextTtl * 1000) } : {}
      const lease = renewPlacementLease(leaseId, { ...ledger, now: now(), ...ttl })
      if (!lease) {
        sendJson(res, 404, { ok: false, error: 'lease_not_found', leaseId })
        return
      }
      sendJson(res, 200, { ok: true, leaseId, node: lease.node, expiresAt: lease.expiresAt, ttlSec: lease.ttlMs / 1000 })
      return
    }

    const releaseMatch = /^\/lease\/([^/]+)$/.exec(path)
    if (method === 'DELETE' && releaseMatch) {
      const leaseId = decodeURIComponent(releaseMatch[1])
      const existed = releasePlacementLease(leaseId, { ...ledger, now: now() })
      sendJson(res, existed ? 200 : 404, {
        ok: existed,
        released: existed,
        leaseId,
        ...(existed ? {} : { error: 'lease_not_found' }),
      })
      return
    }

    sendJson(res, 404, { ok: false, error: 'not_found' })
  }

  const server = createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      const code = typeof err?.statusCode === 'number' ? err.statusCode : 500
      if (!res.headersSent) {
        sendJson(res, code, { ok: false, error: err?.message ?? 'internal_error' })
      } else {
        res.end()
      }
    })
  })

  async function start() {
    await new Promise((res, rej) => {
      const onErr = (err) => rej(err)
      server.once('error', onErr)
      server.listen(port, host, () => {
        server.off('error', onErr)
        const addr = server.address()
        if (addr && typeof addr === 'object') actualPort = addr.port
        res()
      })
    })
    return { host, port: actualPort, baseUrl: `http://${host}:${actualPort}` }
  }

  async function stop() {
    await new Promise((res) => {
      if (!server.listening) {
        res()
        return
      }
      server.close(() => res())
      server.closeAllConnections?.()
    })
  }

  return {
    server,
    start,
    stop,
    getActiveLeases,
    port: () => actualPort,
    baseUrl: () => `http://${host}:${actualPort}`,
  }
}

// ---------------------------------------------------------------------------------------------
// Client helpers + auto-start; daemon-unreachable callers place through the same ledger directly
// ---------------------------------------------------------------------------------------------

async function fetchJson(url, { method = 'GET', body, timeoutMs = 4000, fetchImpl = globalThis.fetch } = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  timer.unref?.()
  try {
    const res = await fetchImpl(url, {
      method,
      headers: body !== undefined ? { 'content-type': 'application/json' } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    })
    const data = await res.json().catch(() => null)
    return { ok: res.ok, status: res.status, data }
  } catch (err) {
    return { ok: false, status: 0, error: err?.name === 'AbortError' ? 'timeout' : String(err?.code ?? err?.message ?? err) }
  } finally {
    clearTimeout(timer)
  }
}

async function checkDaemonHealth(baseUrl, { timeoutMs = 400, fetchImpl } = {}) {
  const res = await fetchJson(`${baseUrl}/health`, { timeoutMs, fetchImpl })
  return Boolean(res.ok && res.data?.ok)
}

/**
 * Ensure the local pool-daemon is reachable on 127.0.0.1:<port>, auto-starting a detached
 * background server if needed. Never throws; returns { ok: false } if unavailable.
 */
export async function ensurePoolDaemon({
  host = DEFAULT_DAEMON_HOST,
  port,
  env = process.env,
  autoStart = true,
  startTimeoutMs = 2000,
  fetchImpl,
  spawnImpl = spawn,
} = {}) {
  const resolvedPort = port ?? resolveDaemonPort(env)
  const baseUrl = `http://${host}:${resolvedPort}`
  if (await checkDaemonHealth(baseUrl, { fetchImpl })) {
    return { ok: true, baseUrl, port: resolvedPort, started: false }
  }
  const disabled = env?.KOVO_POOL_DAEMON === '0' || env?.KOVO_POOL_DAEMON === 'off'
  if (!autoStart || disabled || resolvedPort === 0) {
    return { ok: false, baseUrl, port: resolvedPort, started: false, reason: disabled ? 'disabled' : 'not_running' }
  }
  try {
    const child = spawnImpl(
      process.execPath,
      [DAEMON_SCRIPT_PATH, 'serve', '--host', host, '--port', String(resolvedPort)],
      { detached: true, stdio: 'ignore', env },
    )
    child.unref?.()
  } catch (err) {
    return { ok: false, baseUrl, port: resolvedPort, started: false, reason: err?.code ?? 'spawn_failed' }
  }
  const deadline = Date.now() + startTimeoutMs
  while (Date.now() < deadline) {
    if (await checkDaemonHealth(baseUrl, { timeoutMs: 250, fetchImpl })) {
      return { ok: true, baseUrl, port: resolvedPort, started: true }
    }
    await new Promise((r) => setTimeout(r, 75))
  }
  return { ok: false, baseUrl, port: resolvedPort, started: false, reason: 'start_timeout' }
}

/**
 * Acquire a placement lease: through pool-daemon (shared probe cache) when `useDaemon` and reachable,
 * else directly through the pool-leases ledger (`via: 'ledger'`, `fallback: true`). Every `place`
 * carries a real `leaseId`; release/heartbeat it with the returned `via`.
 */
export async function acquireLease({
  caller = 'pool-client',
  jobKind = DEFAULT_JOB_KIND,
  cores,
  ramGb,
  ttlSec = DEFAULT_LEASE_TTL_SEC,
  node,
  fresh = false,
  pid = process.pid,
  useDaemon = true,
  host = DEFAULT_DAEMON_HOST,
  port,
  env = process.env,
  autoStart = true,
  timeoutMs = 8000,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  fetchImpl,
  fallbackProbe,
  ledger,
} = {}) {
  if (useDaemon) {
    const ensured = await ensurePoolDaemon({ host, port, env, autoStart, fetchImpl })
    if (ensured.ok) {
      const res = await fetchJson(`${ensured.baseUrl}/lease`, {
        method: 'POST',
        body: { caller, jobKind, cores, ramGb, ttlSec, node, fresh, pid },
        timeoutMs,
        fetchImpl,
      })
      if (res.data && typeof res.data === 'object' && ('ok' in res.data || 'action' in res.data)) {
        return { ...res.data, fallback: false, via: 'daemon' }
      }
    }
  }
  const prof = resolveEffectiveProfile(jobKind, cores, ramGb)
  const nodes = loadPoolConfig({ env })
  const state = fallbackProbe ? await fallbackProbe(nodes) : await probePool({ nodes, sshTimeoutMs })
  const requestedNode = node && node !== 'auto' ? node : null
  const placed = placeOnLedger({
    state,
    prof,
    jobKind,
    requestedNode,
    caller,
    pid,
    ttlSec: clampTtlSec(ttlSec, DEFAULT_LEASE_TTL_SEC),
    ledger: ledger ?? ledgerOptionsFor(env),
  })
  return { ...placed, ...(placed.ok ? {} : { leaseId: null }), fallback: true, via: 'ledger' }
}

/** Release a lease acquired by acquireLease (`via: 'ledger'` releases in-process, else over HTTP). */
export async function releaseLease(
  leaseId,
  { via, ledger, host = DEFAULT_DAEMON_HOST, port, env = process.env, timeoutMs = 2000, fetchImpl } = {},
) {
  if (!leaseId) return { ok: true, released: false, skipped: true }
  if (via === 'ledger') {
    const released = releasePlacementLease(leaseId, ledger ?? ledgerOptionsFor(env))
    return { ok: released, released, leaseId }
  }
  const url = `${daemonBaseUrl({ host, port, env })}/lease/${encodeURIComponent(leaseId)}`
  const res = await fetchJson(url, { method: 'DELETE', timeoutMs, fetchImpl })
  return res.data ?? { ok: false, released: false, error: res.error ?? `http_${res.status}` }
}

/** Renew a lease acquired by acquireLease (`via: 'ledger'` renews in-process, else over HTTP). */
export async function heartbeatLease(
  leaseId,
  { ttlSec, via, ledger, host = DEFAULT_DAEMON_HOST, port, env = process.env, timeoutMs = 2000, fetchImpl } = {},
) {
  if (!leaseId) return { ok: true, skipped: true }
  if (via === 'ledger') {
    const ttl = clampTtlSec(ttlSec, undefined)
    const lease = renewPlacementLease(leaseId, { ...(ledger ?? ledgerOptionsFor(env)), ...(ttl ? { ttlMs: Math.round(ttl * 1000) } : {}) })
    return lease
      ? { ok: true, leaseId, node: lease.node, expiresAt: lease.expiresAt, ttlSec: lease.ttlMs / 1000 }
      : { ok: false, error: 'lease_not_found', leaseId }
  }
  const url = `${daemonBaseUrl({ host, port, env })}/lease/${encodeURIComponent(leaseId)}/heartbeat`
  const res = await fetchJson(url, { method: 'POST', body: ttlSec !== undefined ? { ttlSec } : {}, timeoutMs, fetchImpl })
  return res.data ?? { ok: false, error: res.error ?? `http_${res.status}` }
}

export async function getDaemonStatus({ host = DEFAULT_DAEMON_HOST, port, env = process.env, fresh = false, timeoutMs = 6000, fetchImpl } = {}) {
  const qs = fresh ? '?fresh=1' : ''
  const url = `${daemonBaseUrl({ host, port, env })}/status${qs}`
  const res = await fetchJson(url, { timeoutMs, fetchImpl })
  return res.ok && res.data?.ok ? res.data : null
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

async function main() {
  const args = process.argv.slice(2)
  const cmd = args[0] && !args[0].startsWith('-') ? args[0] : 'serve'
  let host = DEFAULT_DAEMON_HOST
  let port = resolveDaemonPort()
  let fresh = false
  for (let i = cmd === args[0] ? 1 : 0; i < args.length; i++) {
    const a = args[i]
    if (a === '--host' && args[i + 1]) host = args[++i]
    else if (a === '--port' && args[i + 1]) port = Number(args[++i])
    else if (a === '--fresh') fresh = true
    else if (a === '-h' || a === '--help') {
      process.stdout.write(
        'Usage: node scripts/pool-daemon.mjs [serve|status|ensure] [--host 127.0.0.1] [--port 4199] [--fresh]\n',
      )
      return
    }
  }
  if (cmd === 'ensure') {
    const res = await ensurePoolDaemon({ host, port })
    process.stdout.write(`${JSON.stringify(res)}\n`)
    if (!res.ok) process.exitCode = 1
    return
  }
  if (cmd === 'status') {
    await ensurePoolDaemon({ host, port })
    const status = await getDaemonStatus({ host, port, fresh })
    if (!status) {
      process.stderr.write(`[pool-daemon] unavailable on ${host}:${port}\n`)
      process.exitCode = 1
      return
    }
    process.stdout.write(`${JSON.stringify(status, null, 2)}\n`)
    return
  }
  const daemon = createPoolDaemonServer({ host, port })
  try {
    const info = await daemon.start()
    const shutdown = () => {
      daemon.stop().finally(() => process.exit(0))
    }
    process.once('SIGINT', shutdown)
    process.once('SIGTERM', shutdown)
    process.stderr.write(`[pool-daemon] listening on ${info.baseUrl} (pid=${process.pid})\n`)
  } catch (err) {
    if (err?.code === 'EADDRINUSE' && (await checkDaemonHealth(`http://${host}:${port}`))) {
      // Another room won the auto-start race; exit cleanly.
      return
    }
    process.stderr.write(`[pool-daemon] failed to bind ${host}:${port}: ${err?.message ?? err}\n`)
    process.exitCode = 1
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[pool-daemon] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
