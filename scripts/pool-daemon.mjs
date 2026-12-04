#!/usr/bin/env node
/**
 * pool-daemon: lightweight cross-room HTTP JSON lease daemon on 127.0.0.1:4199
 * (configurable via KOVO_POOL_DAEMON_PORT).
 *
 * Coordinates live + leased compute capacity across all local rooms and callers on
 * {local, kovo-worker-1, ...} using TTL-based auto-expiring leases so crashed callers
 * never leak slots.
 *
 * Endpoints:
 *   GET  /health               -> liveness probe ({ ok, pid, port, startedAt })
 *   GET  /status               -> live pool headroom + active cross-room leases
 *   POST /lease                -> { caller, jobKind, cores?, ramGb?, ttlSec?, node?, fresh? }
 *                                 returns { ok: true, action: 'place', leaseId, node, ... }
 *                                 or      { ok: false, action: 'wait', reason, bestHeadroom, ... }
 *   DELETE /lease/:id          -> release lease immediately
 *   POST /lease/:id/heartbeat  -> extend lease TTL ({ ttlSec? })
 *
 * Zero dependencies.
 */

import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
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
export const DEFAULT_SWEEP_INTERVAL_MS = 5000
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

/** Sum active lease costs per node using pool-scheduler's ramp/residual weight curve. */
export function computeLeaseInflight(leases, now = Date.now()) {
  const out = {}
  for (const l of leases) {
    if (!l?.node || l.expiresAt <= now) continue
    const w = l.createdAt ? inflightWeight(now - l.createdAt) : 1
    const acc = (out[l.node] ??= { cores: 0, ramGb: 0, jobs: 0 })
    acc.cores += l.cores * w
    acc.ramGb += l.ramGb * w
    acc.jobs += 1
  }
  return out
}

function clampTtlSec(raw, fallback = DEFAULT_LEASE_TTL_SEC) {
  if (raw === undefined || raw === null || raw === '') return fallback
  const n = Number(raw)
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

/**
 * Create a cross-room pool lease HTTP server.
 * Supports dependency injection (`probePool`, `loadPoolConfig`, `now`, `port: 0`) for hermetic tests.
 */
export function createPoolDaemonServer({
  host = DEFAULT_DAEMON_HOST,
  port = DEFAULT_DAEMON_PORT,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  probeCacheMs = DEFAULT_PROBE_CACHE_MS,
  sweepIntervalMs = DEFAULT_SWEEP_INTERVAL_MS,
  defaultTtlSec = DEFAULT_LEASE_TTL_SEC,
  minHeadroom = MIN_HEADROOM,
  env = process.env,
  now = () => Date.now(),
  loadConfig = () => loadPoolConfig({ env }),
  probe = (nodes) => probePool({ nodes, sshTimeoutMs }),
} = {}) {
  const startedAt = now()
  const leases = new Map()
  let cachedProbe = null
  let probeInflight = null
  let actualPort = port
  let sweepTimer = null

  function sweepExpired() {
    const t = now()
    let removed = 0
    for (const [id, lease] of leases) {
      if (lease.expiresAt <= t) {
        leases.delete(id)
        removed += 1
      }
    }
    return removed
  }

  function getActiveLeases() {
    sweepExpired()
    return [...leases.values()].map((l) => ({ ...l }))
  }

  async function getPoolState({ fresh = false } = {}) {
    const t = now()
    if (!fresh && cachedProbe && probeCacheMs > 0 && t - cachedProbe.fetchedAt < probeCacheMs) {
      return cachedProbe.state
    }
    if (!fresh && probeInflight) return probeInflight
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
      const fresh = url.searchParams.get('fresh') === '1'
      const active = getActiveLeases()
      const state = await getPoolState({ fresh })
      const inflight = computeLeaseInflight(active, now())
      const nodesOut = state.nodes.map((n) =>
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
        leases: active,
        inflightByNode: inflight,
      })
      return
    }

    if (method === 'POST' && path === '/lease') {
      const body = await readJsonBody(req)
      const jobKind = typeof body.jobKind === 'string' && body.jobKind.trim() ? body.jobKind.trim() : DEFAULT_JOB_KIND
      const caller = typeof body.caller === 'string' && body.caller.trim() ? body.caller.trim().slice(0, 128) : 'anonymous'
      const ttlSec = clampTtlSec(body.ttlSec, defaultTtlSec)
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
      const active = getActiveLeases()
      const inflight = computeLeaseInflight(active, now())
      const candidateNodes = requestedNode
        ? state.nodes.filter((n) => n.name === requestedNode || n.host === requestedNode)
        : state.nodes
      const decision = selectNode({ nodes: candidateNodes }, prof, inflight, { minHeadroom })
      if (decision.action !== 'place') {
        sendJson(res, 200, {
          ok: false,
          action: 'wait',
          reason: decision.reason,
          bestHeadroom: decision.bestHeadroom,
          bestNode: decision.bestNode,
          rejected: decision.rejected,
        })
        return
      }
      const t = now()
      const leaseId = `lease-${t.toString(36)}-${randomBytes(4).toString('hex')}`
      const lease = {
        leaseId,
        caller,
        jobKind,
        node: decision.node,
        local: Boolean(decision.local),
        ...(decision.host ? { host: decision.host } : {}),
        cores: prof.cores,
        ramGb: prof.ramGb,
        ttlSec,
        createdAt: t,
        lastHeartbeatAt: t,
        expiresAt: t + Math.round(ttlSec * 1000),
      }
      leases.set(leaseId, lease)
      sendJson(res, 200, {
        ok: true,
        action: 'place',
        leaseId,
        node: lease.node,
        local: lease.local,
        ...(lease.host ? { host: lease.host } : {}),
        effectiveFreeRatio: decision.effectiveFreeRatio,
        headroom: decision.headroom,
        expiresAt: lease.expiresAt,
        ttlSec,
      })
      return
    }

    const heartbeatMatch = /^\/lease\/([^/]+)\/heartbeat$/.exec(path)
    if (method === 'POST' && heartbeatMatch) {
      const leaseId = decodeURIComponent(heartbeatMatch[1])
      sweepExpired()
      const lease = leases.get(leaseId)
      if (!lease) {
        sendJson(res, 404, { ok: false, error: 'lease_not_found', leaseId })
        return
      }
      const body = await readJsonBody(req)
      const nextTtl = clampTtlSec(body.ttlSec, lease.ttlSec)
      if (nextTtl === null) {
        sendJson(res, 400, { ok: false, error: 'invalid_ttl_sec' })
        return
      }
      const t = now()
      lease.ttlSec = nextTtl
      lease.lastHeartbeatAt = t
      lease.expiresAt = t + Math.round(nextTtl * 1000)
      sendJson(res, 200, { ok: true, leaseId, node: lease.node, expiresAt: lease.expiresAt, ttlSec: nextTtl })
      return
    }

    const releaseMatch = /^\/lease\/([^/]+)$/.exec(path)
    if (method === 'DELETE' && releaseMatch) {
      const leaseId = decodeURIComponent(releaseMatch[1])
      sweepExpired()
      const existed = leases.delete(leaseId)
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
    if (sweepIntervalMs > 0) {
      sweepTimer = setInterval(sweepExpired, sweepIntervalMs)
      sweepTimer.unref?.()
    }
    return { host, port: actualPort, baseUrl: `http://${host}:${actualPort}` }
  }

  async function stop() {
    if (sweepTimer) {
      clearInterval(sweepTimer)
      sweepTimer = null
    }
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
    sweepExpired,
    getActiveLeases,
    port: () => actualPort,
    baseUrl: () => `http://${host}:${actualPort}`,
  }
}

// ---------------------------------------------------------------------------------------------
// Client helpers + auto-start with graceful fallback to pool-scheduler.mjs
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
 * Acquire a placement lease from pool-daemon, gracefully falling back to direct
 * pool-scheduler.mjs probePool() + selectNode() if the daemon is unavailable.
 */
export async function acquireLease({
  caller = 'pool-client',
  jobKind = DEFAULT_JOB_KIND,
  cores,
  ramGb,
  ttlSec = DEFAULT_LEASE_TTL_SEC,
  node,
  fresh = false,
  host = DEFAULT_DAEMON_HOST,
  port,
  env = process.env,
  autoStart = true,
  timeoutMs = 8000,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  fetchImpl,
  fallbackProbe,
} = {}) {
  const ensured = await ensurePoolDaemon({ host, port, env, autoStart, fetchImpl })
  if (ensured.ok) {
    const res = await fetchJson(`${ensured.baseUrl}/lease`, {
      method: 'POST',
      body: { caller, jobKind, cores, ramGb, ttlSec, node, fresh },
      timeoutMs,
      fetchImpl,
    })
    if (res.data && typeof res.data === 'object' && ('ok' in res.data || 'action' in res.data)) {
      return { ...res.data, fallback: false }
    }
  }
  // Graceful fallback to direct pool-scheduler.mjs
  const prof = resolveEffectiveProfile(jobKind, cores, ramGb)
  const nodes = loadPoolConfig({ env })
  const state = fallbackProbe ? await fallbackProbe(nodes) : await probePool({ nodes, sshTimeoutMs })
  const requestedNode = node && node !== 'auto' ? node : null
  const candidates = requestedNode
    ? state.nodes.filter((n) => n.name === requestedNode || n.host === requestedNode)
    : state.nodes
  const decision = selectNode({ nodes: candidates }, prof)
  if (decision.action !== 'place') {
    return {
      ok: false,
      action: 'wait',
      leaseId: null,
      fallback: true,
      reason: decision.reason,
      bestHeadroom: decision.bestHeadroom,
      bestNode: decision.bestNode,
      rejected: decision.rejected,
    }
  }
  return {
    ok: true,
    action: 'place',
    leaseId: null,
    fallback: true,
    node: decision.node,
    local: Boolean(decision.local),
    ...(decision.host ? { host: decision.host } : {}),
    effectiveFreeRatio: decision.effectiveFreeRatio,
    headroom: decision.headroom,
  }
}

export async function releaseLease(leaseId, { host = DEFAULT_DAEMON_HOST, port, env = process.env, timeoutMs = 2000, fetchImpl } = {}) {
  if (!leaseId) return { ok: true, released: false, skipped: true }
  const url = `${daemonBaseUrl({ host, port, env })}/lease/${encodeURIComponent(leaseId)}`
  const res = await fetchJson(url, { method: 'DELETE', timeoutMs, fetchImpl })
  return res.data ?? { ok: false, released: false, error: res.error ?? `http_${res.status}` }
}

export async function heartbeatLease(leaseId, { ttlSec, host = DEFAULT_DAEMON_HOST, port, env = process.env, timeoutMs = 2000, fetchImpl } = {}) {
  if (!leaseId) return { ok: true, skipped: true }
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
