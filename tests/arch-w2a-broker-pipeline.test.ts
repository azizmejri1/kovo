/**
 * W2-A: Section 3.2 transport & broker pipeline (`src/server/boundary/transport/**`).
 *
 * Hermetic (stub transports + loopback HTTP/2 fixture; zero external network):
 *   1. HOP_PIPELINE / EXCHANGE_PIPELINE / PROJECTORS structure, ordering and per-protocol tables.
 *   2. Unified executor: EXCHANGE -> HOP -> Transport -> PROJECTORS order, traces, error propagation,
 *      kill-switch scope policy, binding contract, hop limit, short-circuit.
 *   3. RequestBroker implements BrokerPort and runs H1 / H2 / WS through the live pipeline.
 *   4. Pure `export *` shim parity for the six moved modules.
 *   5. Scoped W2-A `scripts/path-moves.json` ledger validation.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer as createH2Server } from 'node:http2'
import type { ServerHttp2Session, ServerHttp2Stream } from 'node:http2'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { inspectReexportShim, loadRepoMoveLedger, validateLedgerEntries } from '../scripts/lib/path-aliases.ts'
import {
  BrokerApprovalRequired,
  BrokerCircuitOpen,
  BrokerDenied,
  RedactionCapacityError,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type { BrokerWebsocketFrame, Grant, PublicAddress, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import {
  assertStageBindings,
  createExchangeCtx,
  createTransportRegistry,
  filterByProtocol,
  runExchangePipeline,
} from '../src/server/boundary/transport/pipeline.ts'
import {
  EXCHANGE_PIPELINE,
  HOP_PIPELINE,
  KILL_SWITCH_SCOPE_POLICY,
  PROJECTORS,
  PROTOCOLS,
} from '../src/server/boundary/transport/spi.ts'
import type {
  BoundStageName,
  BrokerPort,
  ExchangeCtx,
  ExchangeHooks,
  PipelineTrace,
  Protocol,
  StageHook,
  StageName,
  Transport,
} from '../src/server/boundary/transport/spi.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
const INTRINSIC: ReadonlySet<StageName> = new Set<StageName>([
  'kill-switch-guard',
  'kill-switch-scope',
  'wire',
  'websocket-exchange-normalization',
])
const ALL_STAGES = [...EXCHANGE_PIPELINE, ...HOP_PIPELINE, ...PROJECTORS]
const MOVED = ['broker', 'request-admission', 'approval-judge', 'exec-brokered-transport', 'canary-broker', 'transport'] as const

const names = (stages: readonly { name: string }[]): string[] => stages.map(s => s.name)

function labGrant(origin: string, overrides: Partial<Grant> = {}): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: candidate => candidate === origin,
    audit: () => {},
    ...overrides,
  }
}

// ---------------------------------------------------------------------------------------------
// Synthetic harness over the real executor + real tables
// ---------------------------------------------------------------------------------------------

interface Harness {
  ctx: ExchangeCtx
  log: string[]
  ks: GlobalKillSwitch
  wireErrors: unknown[]
}

function stageWire(ctx: ExchangeCtx, log: string[]): void {
  const url = new URL('https://app.w2a.example/path')
  const deadline = AbortSignal.timeout(5_000)
  ctx.hop.release = () => log.push('lease:release')
  const base = { url, address: publicAddr, deadline, auditOrigin: url.origin }
  if (ctx.protocol === 'ws') {
    ctx.hop.wire = {
      ...base,
      protocol: 'ws',
      session: null,
      options: { headers: {}, sendMessages: [], maxFrames: 1, maxBytes: 1024, timeoutMs: 500, rejectUnauthorized: true },
    }
  } else if (ctx.protocol === 'h2') {
    ctx.hop.wire = {
      ...base,
      protocol: 'h2',
      addresses: [publicAddr],
      allowLocalLab: false,
      timeoutMs: 500,
      maxResponseBytes: 1024,
      options: { method: 'GET' },
    }
  } else {
    ctx.hop.wire = { ...base, protocol: 'h1', options: { method: 'GET' } }
  }
}

function fakeTransport(protocol: Protocol, log: string[], send?: (ctx: ExchangeCtx) => Promise<void>): Transport {
  return {
    protocol,
    async send(ctx) {
      log.push(`transport:${protocol}`)
      if (send) return send(ctx)
      if (protocol === 'ws') {
        ctx.response = {
          protocol: 'ws',
          raw: { connected: true, upgradeStatus: 101, upgradeHeaders: {}, subprotocol: null, frames: [], closeCode: null, closeReason: null, error: null },
        }
      } else {
        ctx.response = { protocol, raw: { status: 200, headers: {}, body: 'ok' } }
      }
    },
  }
}

function harness(
  protocol: Protocol,
  options: {
    overrides?: Partial<Record<BoundStageName, StageHook>>
    send?: (ctx: ExchangeCtx) => Promise<void>
    hopLimit?: number
    onHopLimit?: ExchangeHooks['onHopLimit']
  } = {},
): Harness {
  const log: string[] = []
  const wireErrors: unknown[] = []
  const ks = new GlobalKillSwitch()
  const stages: Partial<Record<BoundStageName, StageHook>> = {}
  for (const stage of ALL_STAGES) {
    if (INTRINSIC.has(stage.name) || !stage.appliesTo.includes(protocol)) continue
    const name = stage.name as BoundStageName
    stages[name] = async ctx => {
      log.push(`stage:${name}`)
      if (name === 'rate-limit-lease') stageWire(ctx, log)
      if (name === 'redaction-projection') {
        if (protocol === 'ws') {
          ctx.websocketResult = {
            origin: 'https://app.w2a.example', pathAndQuery: '/path', personaHandle: null, originHeader: null,
            connected: true, upgradeStatus: 101, upgradeHeaders: {}, subprotocol: null, sentFrames: 0,
            receivedFrames: 0, totalBytes: 0, frames: [], closeCode: null, closeReason: null, error: null, durationMs: 1,
          }
        } else {
          ctx.result = { status: 200 } as ExchangeCtx['result']
        }
      }
      await options.overrides?.[name]?.(ctx)
    }
  }
  const grant = labGrant('https://app.w2a.example')
  const request = protocol === 'ws'
    ? { protocol, websocket: { origin: 'wss://app.w2a.example', pathAndQuery: '/path' }, grant, signal: new AbortController().signal } as const
    : { protocol, http: { origin: 'https://app.w2a.example', method: 'GET', pathAndQuery: '/path' }, grant, signal: new AbortController().signal } as const
  const transports = createTransportRegistry(PROTOCOLS.map(p => fakeTransport(p, log, p === protocol ? options.send : undefined)))
  const ctx = createExchangeCtx({
    request,
    deps: { killSwitch: ks, transports },
    hooks: {
      stages,
      onWireError: protocol === 'ws' ? null : (_ctx, err) => { wireErrors.push(err) },
      onHopLimit: options.onHopLimit ?? null,
    },
    hopLimit: options.hopLimit ?? 0,
  })
  return { ctx, log, ks, wireErrors }
}

// ---------------------------------------------------------------------------------------------
// 1. Table structure & per-protocol applicability
// ---------------------------------------------------------------------------------------------

test('W2-A tables: frozen, non-empty, uniquely named, valid appliesTo', () => {
  for (const [label, table] of [['EXCHANGE_PIPELINE', EXCHANGE_PIPELINE], ['HOP_PIPELINE', HOP_PIPELINE], ['PROJECTORS', PROJECTORS]] as const) {
    assert.ok(Object.isFrozen(table), `${label} is frozen`)
    assert.ok(table.length > 0, `${label} is non-empty`)
    assert.equal(new Set(names(table)).size, table.length, `${label} stage names are unique`)
    for (const stage of table) {
      assert.ok(Object.isFrozen(stage), `${label}.${stage.name} is frozen`)
      assert.ok(Object.isFrozen(stage.appliesTo), `${label}.${stage.name}.appliesTo is frozen`)
      assert.ok(stage.appliesTo.length > 0, `${label}.${stage.name} applies to at least one protocol`)
      assert.equal(new Set(stage.appliesTo).size, stage.appliesTo.length, `${label}.${stage.name} appliesTo has no duplicates`)
      for (const protocol of stage.appliesTo) assert.ok(PROTOCOLS.includes(protocol), `${label}.${stage.name}: ${protocol} is a protocol`)
      assert.ok(stage.summary.length > 20, `${label}.${stage.name} documents its behavior`)
    }
  }
  assert.ok(Object.isFrozen(PROTOCOLS))
  assert.deepEqual([...PROTOCOLS], ['h1', 'h2', 'ws'])
  assert.ok(Object.isFrozen(KILL_SWITCH_SCOPE_POLICY))
  assert.deepEqual(KILL_SWITCH_SCOPE_POLICY.ws, { reassertWhenActive: false, releaseAfterWire: true })
  assert.deepEqual(KILL_SWITCH_SCOPE_POLICY.h1, { reassertWhenActive: true, releaseAfterWire: false })
  assert.deepEqual(KILL_SWITCH_SCOPE_POLICY.h2, KILL_SWITCH_SCOPE_POLICY.h1)
})

test('W2-A tables: filterByProtocol yields today\'s exact H1 / H2 / WS stage lists in table order', () => {
  const expected: Record<Protocol, { exchange: string[]; hop: string[]; projectors: string[] }> = {
    h1: {
      exchange: ['kill-switch-guard', 'request-admission', 'kill-switch-scope', 'auth-mutation', 'session-binding'],
      hop: ['hop-preflight', 'dns-pin', 'credential-injection', 'csrf-binding', 'rate-limit-lease', 'wire', 'response-capture', 'session-refresh', 'cookie-jar-capture', 'redirect-follow'],
      projectors: ['second-order-canary-scan', 'redaction-projection'],
    },
    h2: {
      exchange: ['kill-switch-guard', 'request-admission', 'kill-switch-scope', 'auth-mutation', 'session-binding'],
      hop: ['hop-preflight', 'dns-pin', 'credential-injection', 'rate-limit-lease', 'wire', 'response-capture', 'session-refresh', 'cookie-jar-capture'],
      projectors: ['second-order-canary-scan', 'redaction-projection'],
    },
    ws: {
      exchange: ['request-admission', 'kill-switch-scope'],
      hop: ['dns-pin', 'credential-injection', 'rate-limit-lease', 'wire', 'response-capture'],
      projectors: ['redaction-projection', 'websocket-exchange-normalization'],
    },
  }
  for (const protocol of PROTOCOLS) {
    assert.deepEqual(names(filterByProtocol(EXCHANGE_PIPELINE, protocol)), expected[protocol].exchange, `${protocol} exchange stages`)
    assert.deepEqual(names(filterByProtocol(HOP_PIPELINE, protocol)), expected[protocol].hop, `${protocol} hop stages`)
    assert.deepEqual(names(filterByProtocol(PROJECTORS, protocol)), expected[protocol].projectors, `${protocol} projectors`)
  }
})

// ---------------------------------------------------------------------------------------------
// 2. Unified executor
// ---------------------------------------------------------------------------------------------

test('W2-A pipeline: every protocol runs EXCHANGE -> HOP -> Transport -> PROJECTORS in strict order with a full trace', async () => {
  for (const protocol of PROTOCOLS) {
    const h = harness(protocol)
    const bound = (table: readonly { name: StageName; appliesTo: readonly Protocol[] }[]) =>
      filterByProtocol(table, protocol).filter(s => !INTRINSIC.has(s.name)).map(s => `stage:${s.name}`)
    const hopBound = bound(HOP_PIPELINE)
    const leaseIdx = hopBound.indexOf('stage:rate-limit-lease')
    const expectedLog = [
      ...bound(EXCHANGE_PIPELINE),
      ...hopBound.slice(0, leaseIdx + 1),
      `transport:${protocol}`,
      'lease:release',
      ...hopBound.slice(leaseIdx + 1),
      ...bound(PROJECTORS),
    ]
    await runExchangePipeline(h.ctx)
    assert.deepEqual(h.log, expectedLog, `${protocol} execution order`)
    assert.deepEqual(h.ctx.meta.executedExchangeInterceptors, names(filterByProtocol(EXCHANGE_PIPELINE, protocol)))
    assert.deepEqual(h.ctx.meta.executedHopInterceptors, names(filterByProtocol(HOP_PIPELINE, protocol)))
    assert.deepEqual(h.ctx.meta.executedProjectors, names(filterByProtocol(PROJECTORS, protocol)))
    const skipped = h.ctx.meta.skipped.map(s => s.name).sort()
    assert.deepEqual(skipped, names(ALL_STAGES.filter(s => !s.appliesTo.includes(protocol))).sort(), `${protocol} skipped stages`)
    assert.ok(h.ctx.meta.skipped.every(s => s.protocol === protocol && s.reason === `not-applicable:${protocol}`))
    assert.equal(h.ctx.killSwitch?.active, false, `${protocol} kill-switch scope released`)
    assert.equal(h.ks.activeControllerCount(), 0, `${protocol} kill-switch binding unregistered`)
    assert.deepEqual(h.ctx.hop.origins, ['https://app.w2a.example'])
    assert.equal(h.ctx.hop.release, null)
    assert.ok(h.ctx.result, `${protocol} projected a result`)
  }
  const ws = harness('ws')
  await runExchangePipeline(ws.ctx)
  assert.equal(ws.ctx.result?.method, 'WS', 'websocket-exchange-normalization projects a WS BrokerExchangeResult')
})

test('W2-A pipeline: broker errors propagate as the same instance; wire errors are accounted and the lease released', async () => {
  const cases: Array<{ protocol: Protocol; stage: BoundStageName; error: Error }> = [
    { protocol: 'h1', stage: 'request-admission', error: new BrokerDenied('scope denied') },
    { protocol: 'h1', stage: 'redirect-follow', error: new BrokerApprovalRequired('https://app.w2a.example', 'POST', '/next') },
    { protocol: 'h2', stage: 'rate-limit-lease', error: new BrokerCircuitOpen('https://app.w2a.example', 'open') },
    { protocol: 'h2', stage: 'redaction-projection', error: new RedactionCapacityError('run-1', 1, 2) },
    { protocol: 'ws', stage: 'dns-pin', error: new BrokerDenied('ws denied') },
  ]
  for (const { protocol, stage, error } of cases) {
    const h = harness(protocol, { overrides: { [stage]: () => { throw error } } })
    await assert.rejects(runExchangePipeline(h.ctx), err => err === error, `${protocol}/${stage} propagates unchanged`)
    assert.equal(h.ks.activeControllerCount(), 0, `${protocol}/${stage}: kill-switch binding released`)
  }
  for (const protocol of PROTOCOLS) {
    const abort = new DOMException('The operation was aborted.', 'AbortError')
    const h = harness(protocol, { send: async () => { throw abort } })
    await assert.rejects(runExchangePipeline(h.ctx), err => err === abort)
    assert.ok(h.log.includes('lease:release'), `${protocol}: lease released on wire failure`)
    assert.deepEqual(h.wireErrors, protocol === 'ws' ? [] : [abort], `${protocol}: wire failure accounting`)
    assert.equal(h.ctx.meta.executedHopInterceptors.includes('wire'), false)
    assert.equal(h.ctx.meta.executedProjectors.length, 0)
  }
})

test('W2-A pipeline: kill-switch scope translates trips while bound; WS scope closes when the wire call returns', async () => {
  for (const protocol of PROTOCOLS) {
    let h!: Harness
    h = harness(protocol, {
      send: async () => {
        h.ks.trip({ reason: 'operator stop' })
        throw new Error('socket closed')
      },
    })
    await assert.rejects(runExchangePipeline(h.ctx), KillSwitchTrippedError, `${protocol}: trip during wire surfaces the trip reason`)
  }
  const late = new Error('post-wire failure')
  for (const protocol of PROTOCOLS) {
    let h!: Harness
    h = harness(protocol, {
      overrides: {
        'response-capture': ctx => {
          assert.equal(ctx.killSwitch?.active, !KILL_SWITCH_SCOPE_POLICY[protocol].releaseAfterWire)
          h.ks.trip({ reason: 'operator stop' })
          throw late
        },
      },
    })
    if (protocol === 'ws') {
      await assert.rejects(runExchangePipeline(h.ctx), err => err === late, 'ws: errors after the wire call are never translated')
    } else {
      await assert.rejects(runExchangePipeline(h.ctx), KillSwitchTrippedError, `${protocol}: whole-exchange scope translates`)
    }
  }
  const guarded = harness('h1')
  guarded.ks.trip({ reason: 'operator stop' })
  await assert.rejects(runExchangePipeline(guarded.ctx), KillSwitchTrippedError)
  assert.deepEqual(guarded.log, [], 'kill-switch-guard fails before admission runs')
  assert.deepEqual(guarded.ctx.meta.executedExchangeInterceptors, [])
})

test('W2-A pipeline: binding contract and transport registry fail closed', () => {
  const missing = harness('h1')
  const stages = { ...missing.ctx.hooks.stages }
  delete stages['csrf-binding']
  const ctxMissing = createExchangeCtx({ request: missing.ctx.request, deps: missing.ctx.deps, hooks: { ...missing.ctx.hooks, stages }, hopLimit: 0 })
  assert.throws(() => assertStageBindings(ctxMissing), /missing hook for csrf-binding/)

  const extra = harness('ws')
  const ctxExtra = createExchangeCtx({
    request: extra.ctx.request,
    deps: extra.ctx.deps,
    hooks: { ...extra.ctx.hooks, stages: { ...extra.ctx.hooks.stages, 'csrf-binding': () => {} } },
    hopLimit: 0,
  })
  assert.throws(() => assertStageBindings(ctxExtra), /csrf-binding, which does not apply to ws/)

  const log: string[] = []
  assert.throws(() => createTransportRegistry([fakeTransport('h1', log), fakeTransport('h2', log)]), /no transport registered for ws/)
  assert.throws(
    () => createTransportRegistry([fakeTransport('h1', log), fakeTransport('h1', log), fakeTransport('h2', log), fakeTransport('ws', log)]),
    /duplicate transport for h1/,
  )
})

test('W2-A pipeline: redirect hops repeat HOP_PIPELINE up to the limit; short-circuit skips the rest', async () => {
  const limitError = new BrokerDenied('The response exceeded the redirect limit.')
  const redirecting = harness('h1', {
    hopLimit: 2,
    onHopLimit: () => { throw limitError },
    overrides: { 'redirect-follow': ctx => { ctx.hop.next = 'redirect' } },
  })
  await assert.rejects(runExchangePipeline(redirecting.ctx), err => err === limitError)
  assert.equal(redirecting.ctx.meta.executedHopInterceptors.filter(n => n === 'wire').length, 3, 'hops 0..limit all dialed')
  assert.equal(redirecting.ctx.hop.index, 2)

  const shortCircuited = harness('h2', {
    overrides: {
      'session-refresh': ctx => {
        ctx.result = { status: 204 } as ExchangeCtx['result']
        ctx.meta.shortCircuit = { by: 'session-refresh', reason: 'retried' }
      },
    },
  })
  await runExchangePipeline(shortCircuited.ctx)
  assert.equal(shortCircuited.ctx.result?.status, 204)
  const skipped = shortCircuited.ctx.meta.skipped.filter(s => s.reason === 'short-circuit:session-refresh').map(s => s.name)
  assert.deepEqual(skipped, ['cookie-jar-capture', 'second-order-canary-scan', 'redaction-projection'])
  assert.equal(shortCircuited.log.includes('stage:redaction-projection'), false)
})

// ---------------------------------------------------------------------------------------------
// 3. RequestBroker implements BrokerPort and runs every protocol through the live pipeline
// ---------------------------------------------------------------------------------------------

function traceRecorder(): { traces: Array<{ protocol: Protocol; trace: PipelineTrace }>; onExchangeTrace: (p: Protocol, t: Readonly<PipelineTrace>) => void } {
  const traces: Array<{ protocol: Protocol; trace: PipelineTrace }> = []
  return { traces, onExchangeTrace: (protocol, trace) => { traces.push({ protocol, trace: trace as PipelineTrace }) } }
}

test('W2-A RequestBroker H1: redirect hops, audit and result projection run through the pipeline', async () => {
  const origin = 'https://app.w2a.example'
  const audits: string[] = []
  const recorder = traceRecorder()
  const broker = new RequestBroker({
    resolve: async () => [publicAddr],
    killSwitch: new GlobalKillSwitch(),
    onExchangeTrace: recorder.onExchangeTrace,
    transport: async (url): Promise<RawHttpResponse> => url.pathname === '/start'
      ? { status: 302, headers: { location: '/final' }, body: '' }
      : { status: 200, headers: { 'content-type': 'text/plain' }, body: 'final body' },
  })
  const port: BrokerPort = broker
  assert.equal(typeof port.executeHttp, 'function')
  const grant = labGrant(origin, { audit: (outcome, o, status) => { audits.push(`${outcome}:${o}:${status ?? ''}`) } })
  const result = await port.executeHttp({ origin, method: 'GET', pathAndQuery: '/start' }, grant, AbortSignal.timeout(5_000))
  assert.equal(result.status, 200)
  assert.equal(result.body, 'final body')
  assert.equal(result.finalPathAndQuery, '/final')
  assert.deepEqual(result.redirectPaths, ['/final'])
  assert.deepEqual(audits.filter(a => a.startsWith('allowed')), [`allowed:${origin}:`, `allowed:${origin}:`])
  assert.equal(recorder.traces.length, 1)
  const { protocol, trace } = recorder.traces[0]!
  assert.equal(protocol, 'h1')
  assert.deepEqual(trace.executedExchangeInterceptors, names(filterByProtocol(EXCHANGE_PIPELINE, 'h1')))
  assert.equal(trace.executedHopInterceptors.filter(n => n === 'hop-preflight').length, 2, 'one hop per redirect')
  assert.deepEqual(trace.executedProjectors, ['second-order-canary-scan', 'redaction-projection'])
  assert.equal(broker.getOriginInFlight(origin), 0, 'every hop lease released')
})

test('W2-A RequestBroker H1: denial, wire failure and cleanup requests stay on the pipeline contract', async () => {
  const origin = 'https://app.w2a.example'
  const wireError = Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
  const recorder = traceRecorder()
  const broker = new RequestBroker({
    resolve: async () => [publicAddr],
    killSwitch: new GlobalKillSwitch(),
    onExchangeTrace: recorder.onExchangeTrace,
    transport: async url => {
      if (url.pathname === '/boom') throw wireError
      return { status: 200, headers: {}, body: 'ok' }
    },
  })
  const grant = labGrant(origin)
  await assert.rejects(
    broker.executeHttp({ origin: 'https://other.w2a.example', method: 'GET', pathAndQuery: '/' }, grant, AbortSignal.timeout(5_000)),
    BrokerDenied,
  )
  assert.deepEqual(recorder.traces.at(-1)?.trace.executedExchangeInterceptors, ['kill-switch-guard'], 'admission denied before binding')

  await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/boom' }, grant, AbortSignal.timeout(5_000)), err => err === wireError)
  assert.equal(broker.getOriginInFlight(origin), 0)
  assert.equal(recorder.traces.at(-1)?.trace.executedHopInterceptors.includes('wire'), false)

  const cleanup = await broker.executeCleanupHttp({ origin, method: 'GET', pathAndQuery: '/restore' }, grant)
  assert.equal(cleanup.status, 200)
  assert.equal(recorder.traces.at(-1)?.protocol, 'h1')
})

test('W2-A RequestBroker WS: probeWebsocket runs the ws pipeline with redaction + normalization', async () => {
  const origin = 'https://app.w2a.example'
  const recorder = traceRecorder()
  const frames: BrokerWebsocketFrame[] = [
    { direction: 'sent', opcode: 'text', data: 'hello', bytes: 5, timestamp: 1 },
    { direction: 'received', opcode: 'text', data: 'token=canary-secret-value', bytes: 25, timestamp: 2 },
  ]
  const seen: Array<{ url: string; headers: Record<string, string> }> = []
  const broker = new RequestBroker({
    resolve: async () => [publicAddr],
    killSwitch: new GlobalKillSwitch(),
    onExchangeTrace: recorder.onExchangeTrace,
    wsTransport: async (url, _address, _signal, options) => {
      seen.push({ url: url.href, headers: options.headers })
      return { connected: true, upgradeStatus: 101, upgradeHeaders: {}, subprotocol: null, frames, closeCode: 1000, closeReason: null, error: null }
    },
  })
  const result = await broker.probeWebsocket(
    { origin: 'wss://app.w2a.example', pathAndQuery: '/socket', sendMessages: ['hello'], secrets: [{ value: 'canary-secret-value', placeholder: '[canary]' }] },
    labGrant(origin),
    AbortSignal.timeout(5_000),
  )
  assert.equal(result.connected, true)
  assert.equal(result.sentFrames, 1)
  assert.equal(result.receivedFrames, 1)
  assert.equal(result.frames[1]?.data.includes('canary-secret-value'), false, 'frames are redacted')
  assert.equal(seen.length, 1)
  assert.equal(seen[0]?.headers.origin, origin)
  const { protocol, trace } = recorder.traces[0]!
  assert.equal(protocol, 'ws')
  assert.deepEqual(trace.executedExchangeInterceptors, ['request-admission', 'kill-switch-scope'])
  assert.deepEqual(trace.executedHopInterceptors, names(filterByProtocol(HOP_PIPELINE, 'ws')))
  assert.deepEqual(trace.executedProjectors, ['redaction-projection', 'websocket-exchange-normalization'])
  assert.equal(broker.getOriginInFlight(origin), 0)
})

test('W2-A RequestBroker H2: executeHttp2Exchange dials the pinned loopback HTTP/2 fixture through the h2 transport', async t => {
  const previousLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (previousLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = previousLocalLab
  })
  const sessions = new Set<ServerHttp2Session>()
  const server = createH2Server()
  server.on('session', s => { sessions.add(s); s.once('close', () => sessions.delete(s)) })
  server.on('stream', (stream: ServerHttp2Stream, headers) => {
    stream.respond({ ':status': 200, 'content-type': 'application/json' })
    stream.end(JSON.stringify({ path: headers[':path'] }))
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  t.after(async () => {
    for (const s of sessions) s.destroy()
    await new Promise<void>(done => server.close(() => done()))
  })
  const recorder = traceRecorder()
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    killSwitch: new GlobalKillSwitch(),
    onExchangeTrace: recorder.onExchangeTrace,
  })
  t.after(() => broker.closeTransport())
  const grant = labGrant(origin, {
    allowLocalLab: true,
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
  })
  const result = await broker.executeHttp2Exchange({ origin, method: 'GET', pathAndQuery: '/h2-ok' }, grant, AbortSignal.timeout(5_000))
  assert.equal(result.status, 200)
  assert.ok(result.body.includes('/h2-ok'))
  const { protocol, trace } = recorder.traces[0]!
  assert.equal(protocol, 'h2')
  assert.deepEqual(trace.executedHopInterceptors, names(filterByProtocol(HOP_PIPELINE, 'h2')))
  assert.deepEqual(trace.executedProjectors, ['second-order-canary-scan', 'redaction-projection'])
  assert.equal(broker.getOriginInFlight(origin), 0)
})

// ---------------------------------------------------------------------------------------------
// 4. Shim parity & 5. scoped ledger validation
// ---------------------------------------------------------------------------------------------

test('W2-A shims: the six flat modules re-export identical runtime bindings to their canonical modules', async () => {
  for (const name of MOVED) {
    const flat = await import(`../src/server/${name}.ts`) as Record<string, unknown>
    const canonical = await import(`../src/server/boundary/transport/${name}.ts`) as Record<string, unknown>
    assert.deepEqual(Object.keys(flat).sort(), Object.keys(canonical).sort(), `${name}: identical runtime keys`)
    assert.ok(Object.keys(canonical).length > 0, `${name}: exports runtime bindings`)
    for (const key of Object.keys(canonical)) assert.equal(flat[key], canonical[key], `${name}.${key}: same binding`)
  }
})

test('W2-A ledger: the six boundary/transport moves are recorded, valid, and backed by pure shims', () => {
  const ledger = loadRepoMoveLedger(REPO_ROOT)
  const mine = ledger.moves.filter(m => m.wave === 'W2' && m.to.startsWith('src/server/boundary/transport/'))
  assert.deepEqual(
    mine.map(m => m.from).sort(),
    MOVED.map(n => `src/server/${n}.ts`).sort(),
  )
  for (const move of mine) {
    const name = move.from.slice('src/server/'.length)
    assert.equal(move.to, `src/server/boundary/transport/${name}`)
    assert.equal(move.kind, 'move')
    assert.equal(move.shimExpiresWave, 'W4-D')
    const shim = inspectReexportShim(join(REPO_ROOT, move.from))
    assert.ok(shim.ok, `${move.from}: ${shim.reason}`)
    assert.deepEqual([...shim.specifiers], [`./boundary/transport/${name}`])
  }
  const errors = validateLedgerEntries(REPO_ROOT, { version: 1, moves: mine }).errors
  assert.equal(errors.length, 0, errors.join('\n'))
})

test('W2-A confinement: new transport SPI/pipeline/adapter files never dial or touch EgressGateway', () => {
  const files = ['spi.ts', 'pipeline.ts', 'wire-helpers.ts', 'index.ts', 'transports/h1.ts', 'transports/h2.ts', 'transports/ws.ts']
  for (const file of files) {
    const raw = readFileSync(join(REPO_ROOT, 'src/server/boundary/transport', file), 'utf8')
    const src = raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
    for (const banned of ['EgressGateway', 'fetch(', 'http.request(', 'https.request(', 'http2.connect(', 'undici', 'new RegExp', "from 'node:http", "from 'node:net", "from 'node:tls"]) {
      assert.equal(src.includes(banned), false, `${file} must not contain ${banned}`)
    }
    assert.ok(raw.split('\n').length <= 800, `${file} stays within the 800-line cap`)
  }
})
