/**
 * Bughunt batch-01 regression guards (zero-LLM, deterministic, loopback-only) for the v9 Option 7 engine:
 *
 *   - s02-v9-triage-views-tools-01 / x03-silent-failures-swallowed-errors-01 (P0): `race_burst` must never dial
 *     raw sockets; every burst request is admitted by a host egress seam (live: broker `executeRaceBurst`) and
 *     fails closed (wireSent:false, zero connections) when the broker denies it.
 *   - s02-v9-triage-views-tools-05 (P1): `race_burst` carries the principal's minted capability credentials and
 *     records only real 2xx exchanges (true status, full path+query, sent headers) — no fabricated 200s.
 *   - s06-v9-live-adapters-exec-02 / x06-secret-hygiene-leakage-03 (P0/P1): the live v9 transport returns only the
 *     broker-redacted body/headers; the raw capture is host-private (minting only) and never model-visible.
 *   - s01-v9-coord-fork-bus-05 (P1): minted capabilities keep their real source (JSON path / response header),
 *     so the minting hop extracts from `$.<field>` instead of the consumption binding `Authorization`.
 *
 * Every credential value below is a synthetic, non-functional canary.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { BrokerExchangeResult, BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { redact } from '../src/server/redact.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { compileCausalReplayDraft, type CausalChainCompileInput, type CompiledReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import { buildV9LiveSeam, runOption7V9Engine } from '../src/server/v9/index.ts'
import type {
  ContextMessage, EngineHttpRequest, EngineHttpResponse, EngineRaceBurstRequest, InvestigatorAction, Option7EngineDeps,
  Option7HttpTransport, Option7RaceTransport,
} from '../src/server/v9/index.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import { extractVariables } from '../src/server/verify/floor/floor-recipe-engine.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const SESSION_TOKEN = 'tok_abcdefghijkl'
// Benign JWT-shaped canary: header {"alg":"HS256"}, payload {"sub":"1"}, signature "signature".
const CANARY_JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl'
const CANARY_API_SECRET = ['sk', 'live', 'FAKECANARY0123456789abcdef'].join('_')
const PRINCIPALS: GridPrincipal[] = [{ id: 'p1', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }]

type ToolResult = { readonly tool: string; readonly out: Record<string, unknown> }

/** Pair each tool message with the tool name of its assistant call (by callId). */
function toolResults(messages: readonly ContextMessage[]): ToolResult[] {
  const toolByCall = new Map<string, string>()
  const out: ToolResult[] = []
  for (const m of messages) {
    if (m.name === undefined) continue
    try {
      const parsed = JSON.parse(m.content) as Record<string, unknown>
      if (m.role === 'assistant') toolByCall.set(m.name, String(parsed.tool))
      else if (m.role === 'tool') out.push({ tool: toolByCall.get(m.name) ?? 'unknown', out: parsed })
    } catch { /* non-JSON content is not a tool result */ }
  }
  return out
}

async function runScripted(opts: {
  origin: string; routes: GridRoute[]; transport: Option7HttpTransport; turns: InvestigatorAction[][]
  raceTransport?: Option7RaceTransport; extra?: Partial<Option7EngineDeps>
}): Promise<{ results: ToolResult[]; raceBurstsExecuted: number }> {
  let seen: readonly ContextMessage[] = []
  const result = await runOption7V9Engine({
    runId: `run_bh01_${randomUUID().slice(0, 8)}`, allowedOrigins: [opts.origin], routes: opts.routes,
    principals: PRINCIPALS, principalScopePolicy: ['p1'], transport: opts.transport,
    ...(opts.raceTransport ? { raceTransport: opts.raceTransport } : {}),
    verifier: async () => ({ verified: false, reason: 'capture only' }),
    maxAssets: 1, assetConcurrency: 1, maxTurnsPerBranch: opts.turns.length + 1,
    turnDriver: async req => { seen = req.messages; return opts.turns[req.turn - 1] ?? [{ tool: 'complete', summary: 'done' }] },
    ...(opts.extra ?? {}),
  })
  return { results: toolResults(seen), raceBurstsExecuted: result.raceBurstsExecuted }
}

const route = (origin: string, method: string, pathTemplate: string, authSchemes: string[] = ['bearer']): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes,
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})

async function startRawConnectionCounter(): Promise<{ origin: string; connections(): number; close(): Promise<void> }> {
  let accepted = 0
  const sockets = new Set<net.Socket>()
  const server = net.createServer(socket => {
    accepted += 1
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    socket.on('error', () => { /* ignore */ })
    socket.on('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as net.AddressInfo).port
  return {
    origin: `http://127.0.0.1:${port}`,
    connections: () => accepted,
    close: async () => { for (const s of sockets) s.destroy(); await new Promise<void>(resolve => server.close(() => resolve())) },
  }
}

// --- s02-01 / x03-01: race_burst never bypasses the broker ---------------------------------------------

test('s02-01/x03-01: race_burst is admitted per-request by the scoped transport seam and fails closed on broker denial (zero raw sockets)', async () => {
  const target = await startRawConnectionCounter()
  try {
    const transportCalls: EngineHttpRequest[] = []
    const { results } = await runScripted({
      origin: target.origin, routes: [route(target.origin, 'POST', '/v1/redeem')],
      transport: async req => {
        transportCalls.push(req)
        const err = new Error('broker denied: state change not approved for this run tier')
        err.name = 'BrokerDenied'
        throw err
      },
      turns: [[{ tool: 'race_burst', principalId: 'p1', url: `${target.origin}/v1/redeem?code=A`, method: 'POST', count: 3, headers: { 'content-type': 'application/json' }, body: '{}' }]],
    })
    const race = results.find(r => r.tool === 'race_burst')?.out
    assert.equal(target.connections(), 0, 'race_burst must never open raw TCP connections to the target')
    assert.equal(transportCalls.length, 3, 'every burst request must be admitted through the broker-backed transport seam')
    assert.ok(transportCalls.every(r => r.method === 'POST' && r.path === '/v1/redeem?code=A' && r.principalId === 'p1'), JSON.stringify(transportCalls))
    assert.equal(race?.errorCode, 'BROKER_DENIED', JSON.stringify(race))
    assert.equal(race?.wireSent, false)
  } finally {
    await target.close()
  }
})

test('s02-01/s02-05: an injected race seam gets ONE scoped burst with capability credentials; only real 2xx exchanges are recorded', async () => {
  const origin = 'http://127.0.0.1:49970'
  const raceCalls: EngineRaceBurstRequest[] = []
  const compiledInputs: CausalChainCompileInput[] = []
  const statusesByPath: Record<string, number[]> = { '/api/payouts/1/settle': [200, 409], '/api/payouts/2/settle': [409, 409] }
  const { results, raceBurstsExecuted } = await runScripted({
    origin, routes: [route(origin, 'POST', '/login', []), route(origin, 'POST', '/api/payouts/{id}/settle')],
    transport: async req => (req.path === '/login'
      ? { status: 200, exchangeId: 'w_login', headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify({ token: SESSION_TOKEN }) }
      : { status: 404, exchangeId: 'w_other' }),
    raceTransport: async req => {
      raceCalls.push(req)
      return (statusesByPath[req.path.split('?')[0]!] ?? []).map((status, i) => ({ status, exchangeId: `race_${raceCalls.length}_${i}`, durationMs: 5 + i }))
    },
    turns: [
      [{ tool: 'http_send', principalId: 'p1', origin, method: 'POST', path: '/login', body: '{}' }],
      [
        { tool: 'race_burst', principalId: 'p1', url: `${origin}/api/payouts/1/settle?mode=fast`, method: 'POST', count: 2, capabilityId: 'cap1', headers: { Authorization: 'Bearer stale-caller-value' } },
        { tool: 'race_burst', principalId: 'p1', url: `${origin}/api/payouts/2/settle`, method: 'POST', count: 2, capabilityId: 'cap1' },
        { tool: 'race_burst', principalId: 'p1', url: `${origin}/api/payouts/3/settle`, method: 'POST', count: 2, capabilityId: 'cap99' },
      ],
      [{ tool: 'verify_chain' }],
    ],
    extra: {
      raceTimeoutMs: 1234,
      draftCompiler: (input, options) => { compiledInputs.push(structuredClone(input)); return compileCausalReplayDraft(input, options) },
    },
  })

  assert.equal(raceCalls.length, 2, 'valid bursts call the race seam exactly once each; the unknown capability never reaches it')
  const first = raceCalls[0]!
  assert.equal(first.count, 2)
  assert.equal(first.timeoutMs, 1234)
  assert.equal(first.capabilityId, 'cap1')
  assert.equal(first.principalId, 'p1')
  assert.equal(first.path, '/api/payouts/1/settle?mode=fast', 'full path+query is preserved')
  const authHeaders = Object.entries(first.headers).filter(([k]) => k.toLowerCase() === 'authorization')
  assert.deepEqual(authHeaders.map(([, v]) => v), [`Bearer ${SESSION_TOKEN}`], 'capability credentials replace caller auth case-insensitively (no duplicates)')

  const races = results.filter(r => r.tool === 'race_burst').map(r => r.out)
  assert.equal(raceBurstsExecuted, 2)
  assert.deepEqual(races[0]?.statusCounts, { 200: 1, 409: 1 })
  assert.equal(races[0]?.successCount, 1)
  assert.equal(races[0]?.wireSent, true)
  assert.equal(races[0]?.anomalyDetected, false)
  assert.equal((races[0]?.exchangeIds as unknown[] | undefined)?.length, 1)
  assert.equal(races[1]?.successCount, 0)
  assert.equal(races[1]?.exchangeIds, undefined, 'no exchange may be recorded when no real 2xx exists')
  assert.equal(races[2]?.errorCode, 'UNKNOWN_CAPABILITY')
  assert.equal(races[2]?.wireSent, false)

  assert.equal(compiledInputs.length, 1, 'verify_chain compiled the recorded ledger')
  const raceExchanges = compiledInputs[0]!.brokerExchanges.filter(ex => ex.path === '/api/payouts/1/settle?mode=fast' || ex.path === '/api/payouts/2/settle')
  assert.equal(raceExchanges.length, 1, `only the single real 2xx burst response is recorded: ${JSON.stringify(raceExchanges)}`)
  assert.equal(raceExchanges[0]!.status, 200)
  assert.equal(raceExchanges[0]!.path, '/api/payouts/1/settle?mode=fast')
  assert.deepEqual(raceExchanges[0]!.consumedCapabilities, ['cap:cap1'])
  assert.equal(raceExchanges[0]!.headers?.authorization, `Bearer ${SESSION_TOKEN}`)
})

test('s02-05: default race path against a session-protected loopback route carries the minted capability (no anonymous burst)', async () => {
  const seen: Array<{ path: string; authorization: string | null; viaTransport: boolean }> = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const path = (req.url ?? '/').split('?')[0]!
      const authorization = typeof req.headers.authorization === 'string' ? req.headers.authorization : null
      seen.push({ path, authorization, viaTransport: req.headers['x-bh01-channel'] === 'transport' })
      const ok = path === '/login' || authorization === `Bearer ${SESSION_TOKEN}`
      res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json', connection: 'close' })
      res.end(path === '/login' ? JSON.stringify({ token: SESSION_TOKEN }) : JSON.stringify({ ok }))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`
  try {
    let seq = 0
    const transport: Option7HttpTransport = async (req): Promise<EngineHttpResponse> => {
      const res = await fetch(new URL(req.path, req.origin), { method: req.method, headers: { ...req.headers, 'x-bh01-channel': 'transport' }, ...(req.body !== undefined ? { body: req.body } : {}) })
      const headers: Record<string, string> = {}
      res.headers.forEach((v, k) => { headers[k] = v })
      return { status: res.status, exchangeId: `wire_${++seq}`, headers, bodyText: await res.text() }
    }
    const { results } = await runScripted({
      origin, routes: [route(origin, 'POST', '/login', []), route(origin, 'POST', '/api/payouts/{id}/settle')], transport,
      turns: [
        [{ tool: 'http_send', principalId: 'p1', origin, method: 'POST', path: '/login', body: '{}' }],
        [{ tool: 'race_burst', principalId: 'p1', url: `${origin}/api/payouts/1/settle`, method: 'POST', count: 2, capabilityId: 'cap1' }],
      ],
    })
    const burst = seen.filter(s => s.path === '/api/payouts/1/settle')
    assert.equal(burst.length, 2)
    assert.ok(burst.every(s => s.authorization === `Bearer ${SESSION_TOKEN}` && s.viaTransport), `burst must carry the minted credential through the scoped transport: ${JSON.stringify(burst)}`)
    const race = results.find(r => r.tool === 'race_burst')?.out
    assert.deepEqual(race?.statusCounts, { 200: 2 })
    assert.equal(race?.anomalyDetected, true, 'two concurrent 2xx on a mutating route is a race anomaly')
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
})

test('class guard: v9 engine egress modules never dial raw sockets or bypass the host transport seams', () => {
  for (const file of ['option7-tools.ts', 'option7-coordinator.ts', 'live-adapters.ts', 'index.ts']) {
    // Comments are prose (they may legitimately say "zero raw fetch()"); only code is checked.
    const src = readFileSync(new URL(`../src/server/v9/${file}`, import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
    for (const banned of ['executeSynchronizedRaceBurst', "'node:net'", "'node:tls'", "'node:http'", "'node:https'", "'undici'", 'fetch(']) {
      assert.ok(!src.includes(banned), `${file} must not reference ${banned} (all egress goes through transport/raceTransport seams)`)
    }
  }
})

// --- s06-02 / x06-03: model-visible responses are broker-redacted ---------------------------------------

function fakeExchange(req: BrokerHttpRequest, raw: string, status = 200): BrokerExchangeResult {
  const safeBody = redact(raw, req.secrets ?? [])
  return {
    origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery,
    personaHandle: req.persona ?? null, status, mediaType: 'application/json', reqHeaders: { ...(req.headers ?? {}) },
    respHeaders: { 'content-type': 'application/json' }, setCookies: [], bodyPreview: safeBody.slice(0, 512), body: safeBody,
    bodySha256: createHash('sha256').update(safeBody).digest('hex'), bodyBytes: safeBody.length, bodyTruncated: false, durationMs: 3,
    observation: {} as never,
  } as BrokerExchangeResult
}

/** Fake broker honoring the real contract: raw bytes only via `onRawResponse`; result `body` is `redact(raw, secrets)`. */
function makeRedactingBroker(rawFor: (req: BrokerHttpRequest) => string) {
  const httpCalls: BrokerHttpRequest[] = []
  const raceCalls: BrokerHttpRequest[][] = []
  const respond = (req: BrokerHttpRequest, i = 0): BrokerExchangeResult => {
    const raw = rawFor(req)
    req.onRawResponse?.({ body: raw, headers: { 'content-type': 'application/json' } })
    return fakeExchange(req, raw, req.pathAndQuery.startsWith('/v1/redeem') && i > 0 ? 409 : 200)
  }
  const broker = {
    async executeHttp(req: BrokerHttpRequest) { httpCalls.push(req); return respond(req) },
    async executeRaceBurst(reqs: readonly BrokerHttpRequest[]) {
      raceCalls.push([...reqs])
      const results = reqs.map((r, i) => respond(r, i))
      return { results, summary: { total: results.length, statuses: results.map(r => r.status), statusCounts: {}, distinctBodies: 1, minDurationMs: 3, maxDurationMs: 3, spreadMs: 0 } }
    },
  }
  return { broker, httpCalls, raceCalls }
}

async function withLiveSeam(
  opts: { origin: string; budgetRequests: number; rawFor: (req: BrokerHttpRequest) => string },
  fn: (ctx: { seam: ReturnType<typeof buildV9LiveSeam>; fake: ReturnType<typeof makeRedactingBroker>; storage: Store; runId: string }) => Promise<void>,
): Promise<void> {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-bh01-'))
  const keys = ['KOVO_DATA_DIR', 'KOVO_ALLOW_LOCAL_LAB', 'KOVO_ALLOW_LOCAL_MODEL', 'KOVO_V9_ENGINE', 'KOVO_OFFLINE', 'KOVO_NETWORK_FIXTURE'] as const
  const prev = new Map(keys.map(k => [k, process.env[k]] as const))
  Object.assign(process.env, { KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_V9_ENGINE: '1' })
  delete process.env.KOVO_OFFLINE
  delete process.env.KOVO_NETWORK_FIXTURE
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'BH01-Mock', endpoint: 'http://127.0.0.1:49969/v1', model: 'kovo-bh01-mock', protocol: 'responses',
      key: `sk-bh01-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [opts.origin], tier: 2, budgetUsd: 2, budgetRequests: opts.budgetRequests })
    const fake = makeRedactingBroker(opts.rawFor)
    const seam = buildV9LiveSeam({
      storage, broker: fake.broker as never,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      canaryBroker: {} as never, maxDurationMs: 600_000, profiles: privateModelProfiles(storage), signal: new AbortController().signal, permitted: () => true,
    }, storage.run(setup.runId))
    await fn({ seam, fake, storage, runId: setup.runId })
  } finally {
    try { storage.close() } catch { /* ignore */ }
    for (const [k, v] of prev) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
    rmSync(dataDir, { recursive: true, force: true })
  }
}

test('s06-02/x06-03: live v9 transport hands the engine only broker-redacted bodies; raw capture feeds minting and never reaches the model', async () => {
  const origin = 'http://127.0.0.1:49982'
  const loginRaw = JSON.stringify({ user: { id: '1', accessToken: CANARY_JWT, jwt: CANARY_JWT }, secret_key: CANARY_API_SECRET })
  await withLiveSeam({ origin, budgetRequests: 50, rawFor: req => (req.pathAndQuery === '/login' ? loginRaw : JSON.stringify({ ok: true })) }, async ({ seam, fake, runId }) => {
    assert.ok(seam.v9Transport, 'live seam must provide the broker-backed transport')
    const direct = await seam.v9Transport!({ origin, method: 'POST', path: '/login', headers: {}, principalId: 'anonymous' })
    assert.equal(fake.httpCalls.length, 1)
    assert.equal(direct.bodyText, redact(loginRaw, fake.httpCalls[0]!.secrets ?? []), 'bodyText is the broker-redacted body')
    assert.ok(!JSON.stringify(direct).includes(CANARY_JWT) && !JSON.stringify(direct).includes(CANARY_API_SECRET), `serialized engine response leaked a raw secret: ${JSON.stringify(direct)}`)
    assert.equal(typeof seam.v9RaceTransport, 'function', 'live seam must also provide the broker-backed race seam')

    let seen: readonly ContextMessage[] = []
    await runOption7V9Engine({
      runId, routes: seam.routes!, allowedOrigins: seam.allowedOrigins!, principals: seam.principals!, principalScopePolicy: seam.principalScopePolicy!,
      transport: seam.v9Transport!, verifier: async () => ({ verified: false, reason: 'capture only' }), maxAssets: 1, assetConcurrency: 1, maxTurnsPerBranch: 3,
      turnDriver: async req => {
        seen = req.messages
        if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anonymous', origin, method: 'POST', path: '/login', body: '{}' }]
        if (req.turn === 2) return [{ tool: 'http_send', principalId: 'anonymous', origin, method: 'GET', path: '/me', capabilityId: 'cap1' }]
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
    const transcript = JSON.stringify(seen)
    assert.ok(!transcript.includes(CANARY_JWT) && !transcript.includes(CANARY_API_SECRET), 'no raw target secret may reach the investigator transcript')
    const login = toolResults(seen).find(r => r.tool === 'http_send')?.out
    assert.ok(Array.isArray(login?.mintedCapabilities) && (login.mintedCapabilities as string[]).includes('cap1'), `minting must still see the raw token: ${JSON.stringify(login)}`)
    const meCall = fake.httpCalls.find(c => c.pathAndQuery === '/me')
    assert.equal(meCall?.headers?.authorization, `Bearer ${CANARY_JWT}`, 'the host-private raw capture is what gets replayed as the capability')
  })
})

test('s06-02/x06-03: engine preview always applies heuristic redaction, even when a transport returns raw secrets', async () => {
  const origin = 'http://127.0.0.1:49971'
  const { results } = await runScripted({
    origin, routes: [route(origin, 'GET', '/v1/profile', [])],
    transport: async () => ({ status: 200, exchangeId: 'w1', bodyText: JSON.stringify({ data: { user: 'alice', jwt: CANARY_JWT }, secret_key: CANARY_API_SECRET, note: 'x'.repeat(590) }) }),
    turns: [[{ tool: 'http_send', principalId: 'p1', origin, method: 'GET', path: '/v1/profile' }]],
  })
  const preview = String(results.find(r => r.tool === 'http_send')?.out.bodyPreview ?? '')
  assert.ok(preview.includes('alice'), 'non-secret content stays visible')
  assert.ok(!preview.includes('eyJhbGci') && !preview.includes('sk_live_'), `bodyPreview leaked a credential: ${preview}`)
})

test('s02-01/x03-01: live v9RaceTransport goes through broker.executeRaceBurst with run context, budget pre-charge and redacted results', async () => {
  const origin = 'http://127.0.0.1:49983'
  await withLiveSeam({ origin, budgetRequests: 5, rawFor: () => JSON.stringify({ ok: true, voucher: { token: CANARY_JWT } }) }, async ({ seam, fake, runId }) => {
    const race = seam.v9RaceTransport!
    const res = await race({ origin, method: 'POST', path: '/v1/redeem', query: { code: 'A' }, headers: { 'content-type': 'application/json' }, body: '{}', principalId: 'anonymous', count: 3, timeoutMs: 900 })
    assert.equal(fake.raceCalls.length, 1, 'one synchronized broker burst')
    assert.equal(fake.httpCalls.length, 0, 'never falls back to per-request sends')
    const sent = fake.raceCalls[0]!
    assert.equal(sent.length, 3)
    assert.ok(sent.every(r => r.runId === runId && r.method === 'POST' && r.pathAndQuery === '/v1/redeem?code=A' && r.timeoutMs === 900 && Array.isArray(r.secrets) && typeof r.onRawResponse === 'function'), 'each burst request carries run scope, secrets and the host-only raw hook')
    assert.deepEqual(res.map(r => r.status), [200, 409, 409], 'one engine response per real broker result')
    assert.ok(!JSON.stringify(res).includes(CANARY_JWT), 'race results are broker-redacted')
    assert.equal(seam.getMetrics!().probesSent, 3, 'each sent burst request is counted')
    await assert.rejects(
      race({ origin, method: 'POST', path: '/v1/redeem', headers: {}, principalId: 'anonymous', count: 6 }),
      (err: Error) => err.name === 'BrokerDenied' && err.message.includes('request budget'),
    )
    assert.equal(fake.raceCalls.length, 1, 'over-budget burst is denied before any broker egress')
  })
})

// --- s01-05: minted capabilities keep their real source ----------------------------------------------------

async function runLoginChain(loginResponse: Pick<EngineHttpResponse, 'headers' | 'bodyText'>): Promise<{
  drafts: CompiledReplayDraft[]; inputs: CausalChainCompileInput[]; wire: EngineHttpRequest[]; results: ToolResult[]
}> {
  const origin = 'https://api.bh01-bus05.example'
  const drafts: CompiledReplayDraft[] = [], inputs: CausalChainCompileInput[] = [], wire: EngineHttpRequest[] = []
  let seen: readonly ContextMessage[] = []
  await runOption7V9Engine({
    runId: `run_bh01_bus05_${randomUUID().slice(0, 8)}`,
    routes: [route(origin, 'POST', '/login', []), route(origin, 'POST', '/admin/users/promote')],
    principals: PRINCIPALS, maxAssets: 1, assetConcurrency: 1,
    transport: async req => {
      wire.push(req)
      return req.path === '/login' ? { status: 200, exchangeId: 'wire_login', ...loginResponse } : { status: 200, exchangeId: `wire_${req.path}`, bodyText: '{}', stateMutated: true }
    },
    draftCompiler: (input, options) => { inputs.push(structuredClone(input)); return compileCausalReplayDraft(input, options) },
    verifier: async ({ draft }) => { drafts.push(draft); return { verified: false, reason: 'capture only' } },
    turnDriver: async req => {
      seen = req.messages
      if (req.turn === 1) return [{ tool: 'http_send', principalId: 'p1', origin, method: 'POST', path: '/login', body: '{}' }]
      if (req.turn === 2) return [{ tool: 'http_send', principalId: 'p1', origin, method: 'POST', path: '/admin/users/promote', body: '{"userId":"u2"}', capabilityId: 'cap1' }]
      if (req.turn === 3) return [{ tool: 'verify_chain' }]
      return [{ tool: 'complete', summary: 'done' }]
    },
  })
  return { drafts, inputs, wire, results: toolResults(seen) }
}

type DraftStep = { request: { method: string; pathAndQuery: string; headers?: Record<string, string> }; extract?: Array<{ varName: string; from: string; selector: string }> }
const stepFor = (draft: CompiledReplayDraft, path: string): DraftStep | undefined =>
  (draft.replaySpec.steps as Array<DraftStep & { role: string }>).find(s => s.role !== 'control' && s.request.method === 'POST' && s.request.pathAndQuery === path)

for (const { label, body, selector } of [
  { label: 'top-level access_token', body: { access_token: 'access_token_value_abcdef123456' }, selector: '$.access_token' },
  { label: 'nested camelCase accessToken', body: { data: { session: { accessToken: 'access_token_value_abcdef123456' } } }, selector: '$.data.session.accessToken' },
  { label: 'array-held token', body: { sessions: [{ token: 'access_token_value_abcdef123456' }] }, selector: '$.sessions[0].token' },
]) {
  test(`s01-05: JSON-minted bearer (${label}) is extracted from its JSON source and resolves on replay`, async () => {
    const bodyText = JSON.stringify(body)
    const { drafts, inputs } = await runLoginChain({ headers: { 'content-type': 'application/json' }, bodyText })
    assert.ok(drafts.length >= 1, 'verify_chain must compile a draft through the real engine path')
    const draft = drafts[0]!
    const login = stepFor(draft, '/login')
    assert.ok(login, 'login hop must be part of the compiled chain')
    const extract = login.extract ?? []
    assert.equal(extract.length, 1, JSON.stringify(extract))
    assert.deepEqual({ from: extract[0]!.from, selector: extract[0]!.selector }, { from: 'json', selector })
    const vars: Record<string, string> = {}
    extractVariables(login as never, { status: 200, respHeaders: { 'content-type': 'application/json' }, body: bodyText } as never, vars)
    assert.equal(vars[extract[0]!.varName], 'access_token_value_abcdef123456', 'replay must resolve the {{var}} from the login response')
    assert.equal(stepFor(draft, '/admin/users/promote')?.request.headers?.Authorization, `Bearer {{${extract[0]!.varName}}}`)
    const node = inputs[0]?.capabilityNodes.find(n => n.capabilityId === 'cap1')
    assert.deepEqual({ binding: node?.bindingLocation, source: node?.sourceSelector }, { binding: 'Authorization', source: selector }, 'consumption binding and extraction source are distinct')
  })
}

test('s01-05: Set-Cookie session keeps cookie transport + Set-Cookie source (never replayed as Bearer); autocompiler keeps legacy bindingLocation fallback', async () => {
  const { inputs, wire, results, drafts } = await runLoginChain({ headers: { 'set-cookie': 'sid=session_cookie_value_123456; Path=/; HttpOnly' }, bodyText: '{}' })
  assert.deepEqual(results.find(r => r.tool === 'http_send')?.out.mintedTransports, { cap1: 'cookie' })
  const promoteWire = wire.find(r => r.path === '/admin/users/promote' && r.capabilityId === 'cap1')
  assert.equal(promoteWire?.headers.cookie, 'sid=session_cookie_value_123456', 'cookie capability is sent as a Cookie header')
  assert.equal(Object.keys(promoteWire?.headers ?? {}).some(k => k.toLowerCase() === 'authorization'), false, 'cookie capability must not be replayed as Bearer')
  const node = inputs[0]?.capabilityNodes.find(n => n.capabilityId === 'cap1')
  assert.deepEqual({ binding: node?.bindingLocation, source: node?.sourceSelector }, { binding: 'Cookie', source: 'header:set-cookie' })
  for (const d of drafts) assert.ok(!JSON.stringify(d.replaySpec).includes('Bearer {{'), 'no compiled step may bind a cookie session as Bearer')

  const origin = 'https://legacy.bh01.example'
  const compile = (sourceSelector?: string) => compileCausalReplayDraft({
    brokerExchanges: [
      { exchangeId: 'ex_1', seq: 1, origin, method: 'POST', path: '/session', status: 200, personaId: 'p1', mintedCapabilities: ['cap:s1'] },
      { exchangeId: 'ex_2', seq: 2, origin, method: 'POST', path: '/admin/promote', status: 200, personaId: 'p1', consumedCapabilities: ['cap:s1'] },
    ],
    capabilityNodes: [{ capabilityId: 's1', handle: 'cap:s1', mintedByExchangeId: 'ex_1', bindingLocation: 'Authorization', ...(sourceSelector ? { sourceSelector } : {}) }],
  })
  const extractOf = (d: CompiledReplayDraft) => (d.replaySpec.steps as DraftStep[]).find(s => s.request.pathAndQuery === '/session')?.extract?.map(e => ({ from: e.from, selector: e.selector }))
  assert.deepEqual(extractOf(compile('header:x-session-token')), [{ from: 'header', selector: 'x-session-token' }], 'header source selects the minting response header')
  assert.deepEqual(extractOf(compile()), [{ from: 'header', selector: 'Authorization' }], 'callers without sourceSelector keep the legacy bindingLocation behaviour')
})
