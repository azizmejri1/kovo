/**
 * CA-W2-B: broker admission vs. wire deadline, route-breaker isolation (method + Server Action selector),
 * route/origin `BrokerCircuitOpen.scope`, `Location`-less action 303s, host-breaker half-open recovery,
 * Phase-0 deferred JS drain for nav-discovered pages, and H2/proxy `egressIp` custody from the real socket.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer as createH2cServer } from 'node:http2'
import { createServer as createTcpServer, type AddressInfo, type Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import {
  BrokerCircuitOpen,
  BrokerThrottled,
  RequestBroker,
  type Grant,
  type PublicAddress,
  type RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { createHttpTransport } from '../src/server/boundary/transport/transport.ts'
import { egressHttp2 } from '../src/server/boundary/egress/gateway.ts'
import { createH2Transport } from '../src/server/boundary/transport/transports/h2.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import {
  HostTimeoutBreaker,
  hostCoverageOutcome,
  isThrottleError,
  isTimeoutError,
  sendThroughHostBreaker,
} from '../src/server/v9/host-timeout-breaker.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
const ACTION_A = 'a1'.repeat(20)
const ACTION_B = 'b2'.repeat(20)

function grantFor(origin: string): Grant {
  return { origin, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50, canRead: o => o === origin, audit: () => {}, isStateChangeApproved: () => true }
}

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))

test('429 Retry-After wait runs before the wire clock: a 1s rate-limit sleep + 900ms response never trips a 1.5s timeout', async () => {
  // The admission budget is the request timeoutMs: 1.5s leaves a 500ms margin over the 1s Retry-After sleep for
  // timer jitter on loaded 2-core CI runners, while sleep + wire (1.9s) still exceeds the timeout if the
  // admission wait ever consumed the wire clock. The 900ms wire response alone stays 600ms under it.
  const timeoutMs = 1_500
  const origin = 'https://ratelimit.w2b.example'
  let calls = 0
  const broker = new RequestBroker({
    resolve: async () => [publicAddr],
    transport: async (): Promise<RawHttpResponse> => {
      calls += 1
      if (calls === 1) return { status: 429, headers: { 'retry-after': '1' }, body: 'slow down' }
      await sleep(900)
      return { status: 200, headers: {}, body: 'ok' }
    },
  })
  const grant = grantFor(origin)
  const first = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/api/items', timeoutMs }, grant, AbortSignal.timeout(10_000))
  assert.equal(first.status, 429)
  const started = Date.now()
  const second = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/api/items', timeoutMs }, grant, AbortSignal.timeout(10_000))
  assert.equal(second.status, 200, 'admission sleep must not consume the per-request network timeout')
  assert.ok(Date.now() - started >= 1_600, 'the request really waited for Retry-After before the wire')
  assert.equal(broker.isCircuitOpen(origin), false)
})

test('Retry-After beyond the admission budget fails fast as BrokerThrottled; the host breaker never quarantines it', async () => {
  const origin = 'https://throttled.w2b.example'
  let wire = 0
  const broker = new RequestBroker({
    resolve: async () => [publicAddr],
    transport: async (): Promise<RawHttpResponse> => {
      wire += 1
      return wire === 1 ? { status: 429, headers: { 'retry-after': '300' }, body: '' } : { status: 200, headers: {}, body: 'ok' }
    },
  })
  const grant = grantFor(origin)
  const breaker = new HostTimeoutBreaker({ maxConsecutiveTimeouts: 2, requestTimeoutMs: 12_000 })
  const emitted: string[] = []
  const send = () => sendThroughHostBreaker(breaker, origin, { aborted: () => false, emitQuarantined: m => { emitted.push(m) } },
    () => broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/upload-image', timeoutMs: 12_000 }, grant, AbortSignal.timeout(5_000)))
  assert.equal((await send()).status, 429)
  for (let i = 0; i < 3; i += 1) {
    const started = Date.now()
    await assert.rejects(send(), (err: unknown) => {
      assert.ok(err instanceof BrokerThrottled, `expected BrokerThrottled, got ${String(err)}`)
      assert.ok(err.retryAfterMs > 250_000)
      assert.equal(isThrottleError(err), true)
      assert.equal(isTimeoutError(err), false, 'a rate-limit deferral is never a transport timeout')
      return true
    })
    assert.ok(Date.now() - started < 1_000, 'fails fast instead of sleeping on the 12s request deadline')
  }
  assert.equal(wire, 1, 'deferred probes never reach the wire')
  assert.equal(breaker.check(origin).quarantined, false)
  assert.deepEqual(emitted, [])
  const stats = breaker.originStats().find(s => s.origin === origin)!
  assert.equal(stats.throttled, 3)
  assert.equal(stats.timeouts, 0)
  assert.match(hostCoverageOutcome(stats), /Rate-limited \(deferred by Retry-After\) 3 time/)
})

test('host breaker: bounded half-open cooldown re-admits a recovered host; a failed probe doubles the cooldown', async () => {
  let now = 1_000_000
  const breaker = new HostTimeoutBreaker({ maxConsecutiveTimeouts: 2, quarantineCooldownMs: 1_000, now: () => now })
  const origin = 'https://slow.w2b.example'
  breaker.recordTimeout(origin)
  assert.equal(breaker.recordTimeout(origin).newlyQuarantined, true)
  assert.equal(breaker.check(origin).quarantined, true)
  now += 1_000
  assert.deepEqual(breaker.admit(origin), { quarantined: false, halfOpenProbe: true })
  assert.equal(breaker.admit(origin).quarantined, true, 'only ONE half-open probe at a time')
  const fail = breaker.recordTimeout(origin, 'probe timed out')
  assert.equal(fail.newlyQuarantined, false, 'a failed half-open probe re-quarantines without a duplicate trip event')
  now += 1_000
  assert.equal(breaker.check(origin).quarantined, true, 'second cooldown is doubled (2s)')
  now += 1_000
  assert.equal(breaker.admit(origin).halfOpenProbe, true)
  breaker.recordSuccess(origin)
  assert.equal(breaker.check(origin).quarantined, false)
  assert.deepEqual(breaker.quarantinedOrigins(), [])
  const stats = breaker.originStats()[0]!
  assert.equal(stats.recoveries, 1)
  assert.match(hostCoverageOutcome(stats), /Recovered from quarantine 1 time/)

  // sendThroughHostBreaker releases a claimed probe slot on non-timeout failures (no verdict, no stuck slot).
  breaker.recordTimeout(origin); breaker.recordTimeout(origin)
  now += 1_000
  await assert.rejects(sendThroughHostBreaker(breaker, origin, { aborted: () => false, emitQuarantined: () => {} }, async () => { throw new Error('denied') }))
  assert.equal(breaker.admit(origin).halfOpenProbe, true, 'probe slot released after a non-timeout failure')
})

test('route breaker isolates POST / Next-Action A from GET / and POST / Next-Action B; BrokerCircuitOpen carries scope', async () => {
  const origin = 'https://next.w2b.example'
  const broker = new RequestBroker({
    circuit5xxThreshold: 2,
    resolve: async () => [publicAddr],
    transport: async (_url, _addr, _signal, options): Promise<RawHttpResponse> => {
      const action = Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'next-action')?.[1]
      return action === ACTION_A ? { status: 507, headers: {}, body: 'action A storage error' } : { status: 200, headers: { 'content-type': 'text/html' }, body: '<html></html>' }
    },
  })
  const grant = grantFor(origin)
  const sig = AbortSignal.timeout(5_000)
  const postAction = (id: string) => broker.executeHttp({ origin, method: 'POST', pathAndQuery: '/', headers: { 'Next-Action': id, 'content-type': 'text/plain;charset=UTF-8' }, body: '[]' }, grant, sig)
  assert.equal((await postAction(ACTION_A)).status, 507)
  await assert.rejects(postAction(ACTION_A), (err: unknown) => {
    assert.ok(err instanceof BrokerCircuitOpen)
    assert.equal(err.scope, 'route')
    assert.equal(err.routeTemplate, '/')
    return true
  })
  await assert.rejects(postAction(ACTION_A), (err: unknown) => err instanceof BrokerCircuitOpen && err.scope === 'route')
  assert.equal((await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/' }, grant, sig)).status, 200, 'GET / is a separate breaker')
  assert.equal((await postAction(ACTION_B)).status, 200, 'another Server Action on / is a separate breaker')
  assert.equal(broker.isCircuitOpen(origin), false)
  assert.equal(broker.getRouteCircuitState(origin, { template: '/', method: 'POST', selector: ACTION_A }).open, true)
  assert.equal(broker.getRouteCircuitState(origin, { template: '/', method: 'POST', selector: ACTION_B }).open, false)
  assert.equal(broker.getRouteCircuitState(origin, '/').open, false)
})

test('origin breaker: scattered wire failures separated by healthy responses never accumulate into an origin trip', async () => {
  const origin = 'https://flaky.w2b.example'
  const broker = new RequestBroker({
    circuit5xxThreshold: 3,
    resolve: async () => [publicAddr],
    transport: async (url): Promise<RawHttpResponse> => {
      if (url.pathname.startsWith('/slow')) throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
      return { status: 200, headers: {}, body: 'ok' }
    },
  })
  const grant = grantFor(origin)
  const sig = AbortSignal.timeout(5_000)
  for (let i = 0; i < 6; i += 1) {
    await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: `/slow/${i}` }, grant, sig), (err: unknown) => !(err instanceof BrokerCircuitOpen))
    assert.equal((await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/healthy' }, grant, sig)).status, 200)
  }
  assert.equal(broker.isCircuitOpen(origin), false)
  // Consecutive failures with no success in between still trip the origin circuit (scope 'origin').
  await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/slow/a' }, grant, sig))
  await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/slow/b' }, grant, sig))
  await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/slow/c' }, grant, sig),
    (err: unknown) => err instanceof BrokerCircuitOpen && err.scope === 'origin')
})

test('Server Action 303 without Location is returned as the final exchange, not a tool/transport error', async () => {
  const origin = 'https://action303.w2b.example'
  const broker = new RequestBroker({
    resolve: async () => [publicAddr],
    transport: async (): Promise<RawHttpResponse> => ({ status: 303, headers: { 'x-action-redirect': '/login;push', 'content-type': 'text/x-component' }, body: '' }),
  })
  const res = await broker.executeHttp({ origin, method: 'POST', pathAndQuery: '/subscription', headers: { 'Next-Action': ACTION_A }, body: '[]' }, grantFor(origin), AbortSignal.timeout(5_000))
  assert.equal(res.status, 303)
  assert.equal(res.respHeaders['x-action-redirect'], '/login;push')
  assert.deepEqual(res.redirectPaths, [])
})

test('Phase-0 extracts Server Action ids from a page discovered only by the navigation crawl (deferred JS drain)', async t => {
  const chunkPath = '/_next/static/chunks/app/beta-tester-checkout/page-w2b.js'
  const chunk = `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[7],{1:(e,t,n)=>{var a=n(3);let r=(0,a.createServerReference)("${ACTION_B}",a.callServer,void 0,a.findSourceMapURL,"joinBetaAction");}}]);`
  const fx = await startHttpFixture(t, (req, _body, res) => {
    const url = (req.url ?? '/').split('?')[0]
    if (url === chunkPath) { res.setHeader('Content-Type', 'application/javascript'); res.end(chunk); return }
    if (url === '/beta-tester-checkout') { res.setHeader('Content-Type', 'text/html'); res.end(`<!doctype html><html><head><script src="${chunkPath}" async></script></head><body>beta</body></html>`); return }
    if (url === '/') { res.setHeader('Content-Type', 'text/html'); res.end('<!doctype html><html><body><a href="/beta-tester-checkout">Join the beta</a></body></html>'); return }
    res.statusCode = 404; res.setHeader('Content-Type', 'text/plain'); res.end('not found')
  })
  const { storage } = makeStore(t, 'kovo-w2b-late-drain-')
  const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 300 })
  const run = storage.run(setup.runId)
  const asset = run.candidates.find(c => c.origin === fx.origin) ?? run.candidates[0]!
  const worker = storage.makeWorker(run, 'threat_model', asset, 'Phase-0', 'W2-B late drain', { sourceOrigins: [fx.origin] })
  const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
    storage, runId: setup.runId, scopeRevision: setup.run.scopeRevision, tier: 3, origins: [fx.origin], budgetRequests: 300,
    broker: new RequestBroker({ rejectUnauthorized: false }), grant: makeLabGrant(fx.origin, { tier: 3 }),
    signal: AbortSignal.timeout(30_000), assignmentId: worker.id,
  }))
  assert.ok(fx.requests.some(r => r.url?.startsWith(chunkPath)), 'nav-discovered page chunk was fetched')
  const actions = result.runtimeServerActions ?? []
  assert.deepEqual(actions.map(a => [a.actionId, a.exportName, a.pageRoute]), [[ACTION_B, 'joinBetaAction', '/beta-tester-checkout']])
  assert.ok(!(result.truncations ?? []).some(tr => tr.category === 'js_chunk_fetches'), 'no false js_chunk_fetches truncation')
})

async function startH2c(t: TestContext): Promise<string> {
  const server = createH2cServer((_req, res) => { res.setHeader('content-type', 'text/plain'); res.end('h2 ok') })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

test('egressHttp2 + h2 transport adapter + transport.ts sendH2 carry egressIp from the real socket', async t => {
  const origin = await startH2c(t)
  const url = new URL('/probe', origin)
  const direct = await egressHttp2(url, { method: 'GET' }, { allowLocalLab: true, allowHttp: true, allowedOrigins: [origin] })
  assert.equal(direct.status, 200)
  assert.equal(direct.egressIp, '127.0.0.1')

  const adapter = createH2Transport({
    wire: async () => { throw new Error('wire transport must not run') },
    http2: (u, init, policy) => egressHttp2(u, init, { ...policy, allowHttp: true }),
    useWireTransport: () => false,
  })
  const addr = { address: '127.0.0.1', family: 4 as const }
  const ctx = { request: { grant: { audit: () => {} } }, deps: { killSwitch: { assertAllowed: () => {} } }, hop: { wire: { protocol: 'h2', url, address: addr, addresses: [addr], deadline: AbortSignal.timeout(5_000), auditOrigin: origin, allowLocalLab: true, timeoutMs: 5_000, maxResponseBytes: 65_536, options: { method: 'GET', headers: {} } } } } as never
  await adapter.send(ctx)
  assert.equal((ctx as { response: { raw: RawHttpResponse } }).response.raw.egressIp, '127.0.0.1')

  const transport = createHttpTransport({ http2: true }, async () => { throw new Error('h1 fallback must not run') })
  t.after(() => transport.close())
  const viaPool = await transport(url, addr, AbortSignal.timeout(5_000), { method: 'GET', readBody: true })
  assert.equal(viaPool.status, 200)
  assert.equal(viaPool.body, 'h2 ok')
  assert.equal(viaPool.egressIp, '127.0.0.1')
})

test('transport.ts proxyHttp1 carries egressIp from the real proxy socket (no hardcoded fallback)', async t => {
  const sockets = new Set<Socket>()
  const proxy = createTcpServer(socket => {
    sockets.add(socket)
    socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'))
  })
  proxy.listen(0, '127.0.0.1')
  await once(proxy, 'listening')
  t.after(() => { for (const s of sockets) s.destroy(); proxy.close() })
  const transport = createHttpTransport({ http2: false, proxy: { protocol: 'http:', host: '127.0.0.1', port: (proxy.address() as AddressInfo).port } },
    async () => { throw new Error('direct fallback must not run') })
  t.after(() => transport.close())
  const url = new URL('http://target.w2b.example/probe')
  for (const readBody of [false, true]) {
    const res = await transport(url, publicAddr, AbortSignal.timeout(5_000), { method: 'GET', readBody })
    assert.equal(res.status, 200)
    assert.equal(res.egressIp, '127.0.0.1')
  }
})
