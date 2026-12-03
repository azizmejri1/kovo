/**
 * V9 live-adapter hardening (behavioral):
 *   1. `HostTimeoutBreaker` + `buildV9LiveSeam().v9Transport` against a REAL hanging TCP server
 *      (`tarpit.test`): 2 consecutive per-request timeouts quarantine the origin, emit ONE
 *      `host.quarantined` event, and the next 10 probes fail fast with zero network. A healthy
 *      origin (`app.test`) resets its counter and is never quarantined. The v9 worker is `running`
 *      during the sweep and finalize records honest per-origin coverage.
 *   2. `buildV9Grant().audit` preserves the broker's 4th `cleanMeta` argument on `broker.denied`.
 *   3. Public Tier-3 state change: autonomous (`yolo`) allows in scope; supervised (`auto_review`)
 *      denies with an explicit `state_change_requires_approval` reason unless an approved lease exists.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer as createHttpServer, type Server as HttpServer } from 'node:http'
import { createServer as createNetServer, type Server as NetServer, type Socket } from 'node:net'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { HostTimeoutBreaker, isTimeoutError, normalizeBreakerOrigin } from '../src/server/v9/host-timeout-breaker.ts'
import { buildV9Grant, buildV9LiveSeam, type V9LiveSeamHost } from '../src/server/v9/live-adapters.ts'
import type { Option7RunResult } from '../src/server/v9/option7-coordinator.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const TARPIT = 'https://tarpit.test'
const APP = 'https://app.test'

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => { for (const [k, v] of prev) { if (v === undefined) delete process.env[k]; else process.env[k] = v } }
}

function events(storage: Store, runId: string, kind: string): Array<{ message: string; detail: Record<string, unknown> }> {
  const rows = storage.client.prepare('SELECT message, detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id ASC').all(runId, kind) as Array<{ message: string; detail: string | null }>
  return rows.map(r => ({ message: r.message, detail: r.detail ? JSON.parse(r.detail) as Record<string, unknown> : {} }))
}

async function withPublicRun<T>(tier: 2 | 3, fn: (ctx: { storage: Store; runId: string; host: (overrides?: Partial<V9LiveSeamHost>) => V9LiveSeamHost }) => Promise<T>): Promise<T> {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-breaker-'))
  const restoreEnv = applyEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: undefined, KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'V9-Breaker-Inert', endpoint: 'http://127.0.0.1:9/v1', model: 'kovo-v9-inert', protocol: 'responses',
      key: `sk-v9-breaker-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    const setup = await setupApprovedRun(storage, { environment: 'public', seeds: [APP, TARPIT], tier, budgetRequests: 500 })
    const profiles = privateModelProfiles(storage)
    const ac = new AbortController()
    const host = (overrides: Partial<V9LiveSeamHost> = {}): V9LiveSeamHost => ({
      storage, broker: {} as never, canaryBroker: {} as never, maxDurationMs: 600_000, profiles, signal: ac.signal, permitted: () => true,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      ...overrides,
    })
    return await fn({ storage, runId: setup.runId, host })
  } finally {
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
}

test('1: HostTimeoutBreaker quarantines a real hanging origin after 2 timeouts, fails fast with zero network, and never quarantines a healthy origin', async () => {
  // Real tarpit: accepts TCP and never answers. Real healthy HTTP app.
  const sockets = new Set<Socket>()
  const tarpit: NetServer = createNetServer(sock => { sockets.add(sock); sock.on('error', () => undefined) })
  const app: HttpServer = createHttpServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok') })
  await new Promise<void>(r => tarpit.listen(0, '127.0.0.1', r))
  await new Promise<void>(r => app.listen(0, '127.0.0.1', r))
  const wire = new Map([[TARPIT, `http://127.0.0.1:${(tarpit.address() as AddressInfo).port}`], [APP, `http://127.0.0.1:${(app.address() as AddressInfo).port}`]])
  const wireCalls = new Map<string, number>()
  const timeoutsSeen: number[] = []
  // Minimal broker: real loopback fetch bounded by the per-request `timeoutMs` the v9 transport sets.
  const broker = {
    executeHttp: async (req: BrokerHttpRequest, _grant: unknown, signal: AbortSignal) => {
      wireCalls.set(req.origin, (wireCalls.get(req.origin) ?? 0) + 1)
      timeoutsSeen.push(req.timeoutMs ?? -1)
      const started = Date.now()
      const res = await fetch(`${wire.get(req.origin)}${req.pathAndQuery}`, { method: req.method, signal: AbortSignal.any([signal, AbortSignal.timeout(req.timeoutMs ?? 30_000)]) })
      const body = await res.text()
      return {
        origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery, personaHandle: null,
        status: res.status, mediaType: 'text/plain', reqHeaders: {}, respHeaders: { 'content-type': 'text/plain' }, body, durationMs: Date.now() - started,
      }
    },
  }
  try {
    await withPublicRun(2, async ({ storage, runId, host }) => {
      // Without a live-owner hook the worker stays queued (an unowned running row would be reaped as orphaned).
      buildV9LiveSeam(host(), storage.run(runId))
      assert.equal(storage.runDetail(runId).assignments.find(a => a.title === 'Option 7 v9 Engine')?.status, 'queued')
      const claims: string[] = [], releases: string[] = []
      const seam = buildV9LiveSeam(host({
        broker: broker as never, hostTimeouts: { requestTimeoutMs: 1_000, maxConsecutiveTimeouts: 2 },
        claimLiveAssignment: a => { claims.push(a.id); return () => { releases.push(a.id) } },
      }), storage.run(runId))
      assert.ok(seam.v9Transport, 'expected live v9Transport')
      const engineWorker = storage.runDetail(runId).assignments.find(a => a.title === 'Option 7 v9 Engine' && a.id === claims[0])
      assert.equal(engineWorker?.status, 'running', 'live-owned v9 worker must be running for the whole sweep, not stuck queued')
      const send = (origin: string) => seam.v9Transport!({ origin, method: 'GET', path: '/', headers: {} })

      // Healthy origin: success resets the counter; never quarantined.
      assert.equal((await send(APP)).status, 200)
      for (let i = 0; i < 2; i += 1) await assert.rejects(send(TARPIT), err => isTimeoutError(err), 'tarpit probe must fail with a timeout error')
      assert.ok(timeoutsSeen.every(ms => ms === 1_000), `every live probe must carry the bounded per-request timeout, got ${timeoutsSeen.join(',')}`)

      const quarantined = events(storage, runId, 'host.quarantined')
      assert.equal(quarantined.length, 1, 'exactly one host.quarantined event')
      assert.equal(quarantined[0]?.detail.origin, TARPIT)
      assert.equal(quarantined[0]?.detail.consecutiveTimeouts, 2)
      assert.equal(typeof quarantined[0]?.detail.reason, 'string')

      const t0 = performance.now()
      for (let i = 0; i < 10; i += 1) {
        await assert.rejects(send(TARPIT), (err: Error) => err.name === 'BrokerCircuitOpen' && err.message === `Host quarantined after consecutive timeouts: ${TARPIT}`)
      }
      const fastMs = performance.now() - t0
      assert.ok(fastMs < 250, `10 quarantined probes must fail fast (<250ms total, well under one 1000ms request timeout), took ${fastMs.toFixed(1)}ms`)
      assert.equal(wireCalls.get(TARPIT), 2, 'quarantined origin must never touch the network again')
      assert.equal(events(storage, runId, 'host.quarantined').length, 1, 'no duplicate quarantine events')
      assert.equal((await send(APP)).status, 200, 'healthy origin keeps working')

      // Finalize: honest per-origin coverage for BOTH approved origins.
      seam.onComplete?.({ turnsExecuted: 1, confirmedFindings: [], notes: [] } as unknown as Option7RunResult)
      const detail = storage.runDetail(runId)
      const byOrigin = (origin: string) => detail.facts.filter(f => f.origin === origin && f.summary.startsWith('v9 origin coverage'))
      assert.match(byOrigin(APP)[0]?.summary ?? '', /Probed \(2 requests\)/)
      assert.match(byOrigin(TARPIT)[0]?.summary ?? '', /Quarantined \(timed out\)/)
      const tarpitAsset = detail.run.candidates.find(c => c.origin === TARPIT)
      const tarpitWorker = detail.assignments.find(a => a.assetId === tarpitAsset?.id)
      assert.equal(tarpitWorker?.status, 'failed', 'a quarantined origin is never reported as analyzed')
      assert.match(tarpitWorker?.outcome ?? '', /Quarantined \(timed out\)/)
      assert.equal(storage.runDetail(runId).assignments.find(a => a.id === engineWorker?.id)?.status, 'complete')
      assert.deepEqual(releases, claims, 'live-owner claim is released at finalize')
      assert.equal(events(storage, runId, 'lifecycle.transition_warning').length, 0)
    })
  } finally {
    for (const s of sockets) s.destroy()
    await new Promise<void>(r => tarpit.close(() => r()))
    await new Promise<void>(r => app.close(() => r()))
  }
})

test('1b: breaker counters reset on success, keys normalize to origin, and only transport hangs count as timeouts', () => {
  const breaker = new HostTimeoutBreaker({ maxConsecutiveTimeouts: 2, requestTimeoutMs: 5_000 }, {})
  assert.equal(breaker.requestTimeoutMs, 5_000)
  assert.equal(new HostTimeoutBreaker({}, {}).requestTimeoutMs, 12_000, 'default 12s per probe')
  assert.equal(new HostTimeoutBreaker({}, { KOVO_V9_HTTP_TIMEOUT_MS: '3000' }).requestTimeoutMs, 3_000, 'env-configurable')
  for (let i = 0; i < 5; i += 1) {
    assert.equal(breaker.recordTimeout('https://APP.test/a').newlyQuarantined, false)
    breaker.recordSuccess('https://app.test/b?x=1')
  }
  assert.equal(breaker.check('https://app.test').quarantined, false)
  assert.equal(breaker.recordTimeout('https://tarpit.test/x').newlyQuarantined, false)
  const trip = breaker.recordTimeout('https://TARPIT.test/y', 'The operation was aborted due to timeout')
  assert.deepEqual([trip.newlyQuarantined, trip.count], [true, 2])
  assert.equal(breaker.recordTimeout('https://tarpit.test').newlyQuarantined, false, 'trip is reported once')
  assert.equal(breaker.check('https://tarpit.test/anything').quarantined, true)
  assert.deepEqual(breaker.quarantinedOrigins(), ['https://tarpit.test'])
  assert.equal(normalizeBreakerOrigin('HTTPS://Blog.Example.com/path'), 'https://blog.example.com')

  const coded = (code: string) => Object.assign(new Error('fetch failed'), { code })
  assert.ok(isTimeoutError(new DOMException('signal timed out', 'TimeoutError')))
  assert.ok(isTimeoutError(Object.assign(new TypeError('fetch failed'), { cause: coded('UND_ERR_HEADERS_TIMEOUT') })))
  for (const code of ['ETIMEDOUT', 'ECONNABORTED', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_BODY_TIMEOUT']) assert.ok(isTimeoutError(coded(code)), code)
  assert.equal(isTimeoutError(coded('ECONNREFUSED')), false, 'refused is not a hang')
  assert.equal(isTimeoutError(Object.assign(new Error('approval timeout policy'), { name: 'BrokerDenied' })), false, 'policy denials never count')
})

test('2: buildV9Grant audit preserves the broker cleanMeta (reason/method/path/persona) on broker.denied', async () => {
  await withPublicRun(2, async ({ storage, runId, host }) => {
    const run = storage.run(runId)
    const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'grant-test', 'grant-test')
    const grant = buildV9Grant(host(), run, worker.id, new Map(), [])
    grant.audit('denied', APP, undefined, { reason: 'out_of_scope', method: 'POST', path: '/api/pay', persona: 'alice' })
    const denied = events(storage, runId, 'broker.denied')
    assert.equal(denied.length, 1)
    assert.equal(denied[0]?.detail.reason, 'out_of_scope')
    assert.equal(denied[0]?.detail.method, 'POST')
    assert.equal(denied[0]?.detail.path, '/api/pay')
    assert.equal(denied[0]?.detail.persona, 'alice')
    assert.equal(denied[0]?.detail.origin, APP)
    assert.match(denied[0]?.message ?? '', /POST \/api\/pay/)
    grant.audit('denied', APP, undefined, { reason: `Tier 3 operator approval required for POST ${APP}/api/pay` })
    assert.equal(events(storage, runId, 'broker.denied')[1]?.detail.code, 'state_change_requires_approval')
  })
})

test('3: public Tier-3 state change: autonomous allows in scope; supervised denies with explicit reason unless an approved lease exists', async () => {
  await withPublicRun(3, async ({ storage, runId, host }) => {
    storage.updateRun(runId, { capabilityTier: 3, approvalPolicy: 'yolo', status: 'running' })
    let run = storage.run(runId)
    const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'grant-test', 'grant-test')
    const ctx = { personaHandle: null, body: '{"amount":1}', headers: { 'content-type': 'application/json' }, effectiveMethod: 'POST' }
    const autonomous = buildV9Grant(host(), run, worker.id, new Map(), [])
    assert.equal(autonomous.isStateChangeApproved?.(APP, 'POST', '/api/pay', ctx), true, 'autonomous public run allows in-scope state change')
    assert.equal(autonomous.isStateChangeApproved?.('https://evil.test', 'POST', '/api/pay', ctx), false, 'never out of scope')
    assert.equal(autonomous.isStateChangeApproved?.(APP, 'POST', '/api/pay', { ...ctx, isRaceBurst: true }), false, 'non-overridable shapes still need a human')
    storage.updateRun(runId, { environmentMode: 'prod_readonly' })
    assert.equal(autonomous.isStateChangeApproved?.(APP, 'POST', '/api/pay', ctx), false, 'prod_readonly never permits state changes, even autonomous')
    assert.equal(events(storage, runId, 'v9.state_change_denied').at(-1)?.detail.detail, 'prod_readonly environment never permits state changes')
    storage.updateRun(runId, { environmentMode: 'staging_isolated' })

    storage.updateRun(runId, { approvalPolicy: 'auto_review' })
    run = storage.run(runId)
    const supervised = buildV9Grant(host(), run, worker.id, new Map(), [])
    assert.equal(supervised.isStateChangeApproved?.(APP, 'POST', '/api/pay', ctx), false)
    const denial = events(storage, runId, 'v9.state_change_denied').at(-1)
    assert.equal(denial?.detail.reason, 'state_change_requires_approval')
    assert.equal(denial?.detail.method, 'POST')
    assert.equal(denial?.detail.path, '/api/pay')

    storage.grantApprovalLease(run, { origin: APP, method: 'POST', pathAndQuery: '/api/pay' })
    assert.equal(supervised.isStateChangeApproved?.(APP, 'POST', '/api/pay', ctx), true, 'approved lease authorizes the supervised route')
    assert.equal(supervised.isStateChangeApproved?.(APP, 'POST', '/api/refund', ctx), false, 'lease never widens to other routes')
  })
})
