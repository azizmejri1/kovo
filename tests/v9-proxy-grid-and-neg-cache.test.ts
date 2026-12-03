/**
 * V9-A1 — Proxy Grid, Negative-Knowledge Cache & Capability-Matrix Prober (defensive QA suite).
 *
 * Deterministic loopback-only fixture: three real HTTP origins (`api`, `idp`, `cdn`) bound to
 * `127.0.0.1:0`, closed cleanly in `after`. Covers: (a) negative-cache short-circuit + epoch
 * invalidation semantics, (b) the zero-LLM capability sweep across all three origins with
 * auth-infra/ghost exclusion, concurrency + max-probe bounds, revoked-principal detection, and
 * negative-cache skip on re-runs, (c) fail-closed broker-boundary principal allowlists,
 * (d) one-way deterministic bounded `renderCompactSummary`, (e) run-scoped disposal.
 */
import assert from 'node:assert/strict'
import { createServer, request } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { runOption7V9Engine } from '../src/server/v9/index.ts'
import { NegativeKnowledgeCache, normalizePathTemplate } from '../src/server/v9/negative-knowledge.ts'
import { isAuthInfraRoute, probeNewCapabilityAgainstGrid } from '../src/server/v9/capability-matrix-prober.ts'
import type { BrokerSendFn, CapabilityProbeStats } from '../src/server/v9/capability-matrix-prober.ts'
import { PrincipalScopeDeniedError, ProxyGrid, assertPrincipalAllowed } from '../src/server/v9/proxy-grid.ts'
import type { GridCapability, GridPrincipal, GridRoute, PrincipalScopePolicy } from '../src/server/v9/proxy-grid.ts'

type OriginName = 'api' | 'idp' | 'cdn'

interface OriginFixture {
  readonly name: OriginName
  readonly origin: string
  readonly server: ReturnType<typeof createServer>
  readonly hits: Map<string, number>
}

function originHandler(name: OriginName, hits: Map<string, number>): (req: IncomingMessage, res: ServerResponse) => void {
  return (req, res) => {
    const method = req.method ?? 'GET'
    const path = (req.url ?? '/').split('?')[0]!
    const hitKey = `${method} ${path}`
    hits.set(hitKey, (hits.get(hitKey) ?? 0) + 1)
    const authorization = typeof req.headers.authorization === 'string' ? req.headers.authorization : ''
    const fileKey = typeof req.headers['x-file-key'] === 'string' ? (req.headers['x-file-key'] as string) : ''
    const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : ''
    const reply = (status: number, payload: Record<string, unknown>): void => {
      res.statusCode = status
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify(payload))
    }
    if (name === 'api') {
      if (method === 'GET' && path === '/api/orders') {
        reply(authorization === 'Bearer tok_bearer_123' ? 200 : 401, { orders: [{ id: 'o-1' }] })
      } else if (method === 'GET' && path === '/api/reports') {
        reply(authorization === 'Bearer tok_upgraded_456' ? 200 : 403, { reports: [{ id: 'r-1' }] })
      } else if (method === 'GET' && path === '/api/me') {
        reply(cookie.includes('sid=revoked_stale_sid') ? 200 : 401, { profile: { tenant: 'org_r' } })
      } else if (method === 'GET' && path.startsWith('/api/fll')) {
        reply(401, { error: 'not granted to this capability' })
      } else {
        reply(404, { error: 'no such route' })
      }
      return
    }
    if (name === 'idp') {
      if (method === 'POST' && (path === '/token' || path === '/oauth/token' || path === '/login' || path === '/invites/redeem')) {
        reply(200, { ok: true })
      } else if (method === 'GET' && path === '/health') {
        reply(200, { status: 'ok' })
      } else if (method === 'GET' && path === '/idp/ghost') {
        reply(404, { error: 'no such route' })
      } else if (method === 'GET' && path.startsWith('/idp/')) {
        reply(401, { error: 'not granted to this capability' })
      } else {
        reply(404, { error: 'no such route' })
      }
      return
    }
    if (method === 'GET' && path === '/files/report') {
      reply(fileKey === 'file_key_789' ? 200 : 403, { report: { rows: 1 } })
    } else if (method === 'GET' && path.startsWith('/files/')) {
      reply(403, { error: 'forbidden' })
    } else {
      reply(404, { error: 'no such route' })
    }
  }
}

const startOrigin = (name: OriginName): Promise<OriginFixture> =>
  new Promise((resolve, reject) => {
    const hits = new Map<string, number>()
    const server = createServer(originHandler(name, hits))
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo
      resolve({ name, origin: `http://127.0.0.1:${port}`, server, hits })
    })
  })

const closeOrigin = (fixture: OriginFixture): Promise<void> =>
  new Promise((resolve, reject) => {
    fixture.server.closeAllConnections()
    fixture.server.close(err => (err ? reject(err) : resolve()))
  })

const loopbackJson = (origin: string, pathAndQuery: string, method: string, headers: Record<string, string>): Promise<{ status: number; body: string }> =>
  new Promise((resolve, reject) => {
    const outbound = request(new URL(pathAndQuery, origin), { method, headers }, res => {
      let body = ''
      res.setEncoding('utf8')
      res.on('data', (chunk: string) => { body += chunk })
      res.on('end', () => { resolve({ status: res.statusCode ?? 0, body }) })
    })
    outbound.once('error', reject)
    outbound.end()
  })

let api: OriginFixture
let idp: OriginFixture
let cdn: OriginFixture

before(async () => {
  api = await startOrigin('api')
  idp = await startOrigin('idp')
  cdn = await startOrigin('cdn')
})

after(async () => {
  await Promise.all([api, idp, cdn].map(closeOrigin))
})

const mkRoute = (
  origin: string,
  method: string,
  pathTemplate: string,
  authSchemes: string[],
  opts: { isAuthInfra?: boolean; authoritative?: boolean; isMutation?: boolean } = {},
): GridRoute => ({
  routeKey: `${origin}|${method}|${pathTemplate}`,
  origin,
  method,
  pathTemplate,
  authSchemes,
  isMutation: opts.isMutation === true,
  isAuthInfra: opts.isAuthInfra === true,
  authoritative: opts.authoritative !== false,
})

const mkPrincipal = (id: string, tier: GridPrincipal['privilegeTier'], authState: GridPrincipal['authState'] = 'active'): GridPrincipal => ({
  id,
  tenantId: `org_${id}`,
  role: 'member',
  privilegeTier: tier,
  authState,
  multiTenant: true,
})

/** Loopback broker: sends the prober-built request verbatim; injects a stale revoked-session cookie by credential key. */
let exchangeSeq = 0
// Wall-clock ceiling for in-memory / loopback-only sweeps. Under 10-worker merge-gate load (load avg 40-60)
// event-loop + loopback roundtrips routinely take 120-250ms; 750ms still catches a serialized or timeout-bound
// sweep. Correctness is pinned separately by exact probe/skip counts and the broker in-flight bound.
const CONTENTION_SAFE_WALLCLOCK_MS = 750
let brokerInFlight = 0
let brokerMaxInFlight = 0
const sendFn: BrokerSendFn = async probeReq => {
  brokerInFlight += 1
  if (brokerInFlight > brokerMaxInFlight) brokerMaxInFlight = brokerInFlight
  try {
    const headers: Record<string, string> = { ...probeReq.headers }
    if (probeReq.credentialKey === 'cred_revoked_1') headers.cookie = 'sid=revoked_stale_sid'
    const search = new URLSearchParams(probeReq.query).toString()
    const res = await loopbackJson(
      probeReq.origin,
      search.length > 0 ? `${probeReq.path}?${search}` : probeReq.path,
      probeReq.method,
      headers,
    )
    exchangeSeq += 1
    return { status: res.status, exchangeId: `ex-${exchangeSeq}`, observedAt: Date.now() }
  } finally {
    brokerInFlight -= 1
  }
}

const snapshotGrid = (grid: ProxyGrid) => ({
  routes: grid.getRoutes().map(route => route.routeKey),
  observations: grid.getObservations().map(observation => observation.exchangeId),
  transitions: grid.getUnlockedTransitions().map(transition => transition.exchangeId),
  epoch: grid.getStateEpoch(),
  negativeEntries: grid.negativeCache.size(),
})

test('path-shape normalization and generic auth-infra classification are benchmark-agnostic', () => {
  assert.equal(normalizePathTemplate('/api/orders/123?x=1'), '/api/orders/:id')
  assert.equal(normalizePathTemplate('//api//orders/'), '/api/orders')
  assert.equal(normalizePathTemplate('/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301/roles'), '/u/:id/roles')
  assert.equal(normalizePathTemplate('/files/abcdef0123456789'), '/files/:id')
  assert.equal(normalizePathTemplate('/files/short'), '/files/short')
  assert.equal(normalizePathTemplate('/'), '/')
  assert.equal(normalizePathTemplate(''), '/')
  assert.equal(normalizePathTemplate('/orders#frag'), '/orders')
  const route = (method: string, pathTemplate: string, isAuthInfra = false): GridRoute => ({
    routeKey: `k|${method}|${pathTemplate}`,
    origin: 'https://unit.invalid',
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: false,
    isAuthInfra,
    authoritative: true,
  })
  for (const infra of ['/token', '/oauth/token', '/login', '/logout', '/signin', '/signup', '/health', '/healthz', '/ready', '/readyz', '/metrics', '/.well-known/jwks.json', '/jwks', '/invites/redeem', '/invitations/accept']) {
    assert.ok(isAuthInfraRoute(route('POST', infra)), infra)
  }
  assert.ok(isAuthInfraRoute(route('GET', '/anything', true)))
  for (const ordinary of ['/api/orders', '/api/orders/:id', '/files/report', '/api/me', '/api/invites']) {
    assert.ok(!isAuthInfraRoute(route('GET', ordinary)), ordinary)
  }
})

test('(a) negative-knowledge cache short-circuits proven denials and re-opens after epoch bump', async () => {
  const grid = new ProxyGrid()
  const reportsRoute = mkRoute(api.origin, 'GET', '/api/reports', ['bearer'])
  grid.upsertRoute(reportsRoute)
  const first = await loopbackJson(api.origin, '/api/reports', 'GET', { authorization: 'Bearer tok_anon_low' })
  assert.equal(first.status, 403)
  grid.recordObservation({ routeKey: reportsRoute.routeKey, credentialKey: 'anon_low', status: 403, stateEpoch: 0, exchangeId: 'ex-a-1', observedAt: 10 })
  assert.equal(api.hits.get('GET /api/reports') ?? 0, 1)

  const shortCircuitStart = Date.now()
  const second = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports', credentialKey: 'anon_low' }, 0)
  const third = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports/', credentialKey: 'anon_low' }, 0)
  assert.ok(Date.now() - shortCircuitStart < CONTENTION_SAFE_WALLCLOCK_MS)
  assert.ok(second.hit)
  assert.equal(second.cachedStatus, 403)
  assert.equal(second.hint, 'Already proven 403 at epoch 0 — pivot or retry only with a new capability or after state mutation')
  assert.equal(second.hitCount, 1)
  assert.ok(third.hit)
  assert.equal(third.hitCount, 2)
  assert.equal(third.proof.firstExchangeId, 'ex-a-1')
  assert.equal(api.hits.get('GET /api/reports') ?? 0, 1)

  const freshKey = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports', credentialKey: 'member_new' }, 0)
  assert.equal(freshKey.hit, false)
  const reached = await loopbackJson(api.origin, '/api/reports', 'GET', { authorization: 'Bearer tok_member_new' })
  assert.equal(reached.status, 403)
  assert.equal(api.hits.get('GET /api/reports') ?? 0, 2)

  const itemsRoute = mkRoute(api.origin, 'GET', '/api/items/:id', [])
  grid.upsertRoute(itemsRoute)
  grid.recordObservation({ routeKey: itemsRoute.routeKey, credentialKey: 'anon_low', status: 404, stateEpoch: 0, exchangeId: 'ex-a-3', observedAt: 20 })
  const itemsCheck = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/items/999', credentialKey: 'anon_low' }, 0)
  assert.ok(itemsCheck.hit)
  const draftsRoute = mkRoute(api.origin, 'GET', '/api/drafts/:id', [], { authoritative: false })
  grid.upsertRoute(draftsRoute)
  grid.recordObservation({ routeKey: draftsRoute.routeKey, credentialKey: 'anon_low', status: 404, stateEpoch: 0, exchangeId: 'ex-a-4', observedAt: 30 })
  const draftsCheck = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/drafts/1', credentialKey: 'anon_low' }, 0)
  assert.equal(draftsCheck.hit, false)
  assert.equal(grid.negativeCache.recordNegative({ origin: api.origin, method: 'GET', pathTemplate: '/api/x', credentialKey: 'anon_low', status: 404, stateEpoch: 0, exchangeId: 'ex-a-5' }), null)
  assert.equal(grid.negativeCache.recordNegative({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports', credentialKey: 'anon_low', status: 403, stateEpoch: 0, exchangeId: 'ex-a-6', stateChanged: true }), null)

  const tiny = new NegativeKnowledgeCache({ maxEntries: 2 })
  assert.ok(tiny.recordNegative({ origin: 'https://a.invalid', method: 'get', pathTemplate: '/x/alpha', credentialKey: 'c1', status: 401, stateEpoch: 0, exchangeId: 'e1' }))
  assert.ok(tiny.recordNegative({ origin: 'https://a.invalid', method: 'GET', pathTemplate: '/x/beta', credentialKey: 'c1', status: 403, stateEpoch: 0, exchangeId: 'e2' }))
  assert.ok(tiny.recordNegative({ origin: 'https://a.invalid', method: 'GET', pathTemplate: '/x/gamma', credentialKey: 'c1', status: 403, stateEpoch: 0, exchangeId: 'e3' }))
  assert.equal(tiny.size(), 2)
  assert.equal(tiny.checkNegativeCache({ origin: 'https://a.invalid', method: 'GET', pathTemplate: '/x/alpha', credentialKey: 'c1' }, 0).hit, false)
  assert.ok(tiny.checkNegativeCache({ origin: 'https://a.invalid', method: 'GET', pathTemplate: '/x/gamma', credentialKey: 'c1' }, 0).hit)
  tiny.clear()
  assert.equal(tiny.size(), 0)
  assert.equal(tiny.listEntries().length, 0)

  const epochCache = new NegativeKnowledgeCache()
  assert.ok(epochCache.recordNegative({ origin: 'https://b.invalid', method: 'GET', pathTemplate: '/y', credentialKey: 'c1', status: 401, stateEpoch: 0, exchangeId: 'e1' }))
  assert.ok(epochCache.recordNegative({ origin: 'https://b.invalid', method: 'GET', pathTemplate: '/y', credentialKey: 'c1', status: 401, stateEpoch: 1, exchangeId: 'e2' }))
  assert.equal(epochCache.invalidateBeforeEpoch(1), 1)
  assert.equal(epochCache.checkNegativeCache({ origin: 'https://b.invalid', method: 'GET', pathTemplate: '/y', credentialKey: 'c1' }, 0).hit, false)
  assert.ok(epochCache.checkNegativeCache({ origin: 'https://b.invalid', method: 'GET', pathTemplate: '/y', credentialKey: 'c1' }, 1).hit)

  const newEpoch = grid.bumpStateEpoch('role_promoted')
  assert.equal(newEpoch, 1)
  assert.equal(grid.getEpochHistory()[0]?.invalidatedNegativeEntries, 2)
  const stale = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports', credentialKey: 'anon_low' }, grid.getStateEpoch())
  assert.equal(stale.hit, false)
  const upgraded = await loopbackJson(api.origin, '/api/reports', 'GET', { authorization: 'Bearer tok_upgraded_456' })
  assert.equal(upgraded.status, 200)
  grid.recordObservation({ routeKey: reportsRoute.routeKey, credentialKey: 'member_promoted', status: 200, stateEpoch: 1, exchangeId: 'ex-a-7', observedAt: 40 })
  assert.equal(grid.getUnlockedTransitions().at(-1)?.diffFromControl, 'opened_2xx')
  grid.registerPrincipal(mkPrincipal('member_r2', 'low', 'revoked'))
  grid.recordObservation({ routeKey: itemsRoute.routeKey, credentialKey: 'member_r2', status: 200, stateEpoch: 1, exchangeId: 'ex-a-8', observedAt: 50 })
  assert.ok(grid.getUnlockedTransitions().some(transition => transition.diffFromControl === 'revoked_accepted'))
})

test('(b) capability-matrix prober sweeps three origins, skips auth-infra, respects bounds', async () => {
  const grid = new ProxyGrid()
  grid.upsertRoute(mkRoute(api.origin, 'GET', '/api/orders', ['bearer', 'jwt']))
  for (let i = 0; i < 10; i += 1) grid.upsertRoute(mkRoute(api.origin, 'GET', `/api/fll${String(i).padStart(2, '0')}`, []))
  grid.upsertRoute(mkRoute(api.origin, 'GET', '/api/me', ['cookie', 'session']))
  grid.upsertRoute(mkRoute(idp.origin, 'POST', '/token', [], { isAuthInfra: true }))
  grid.upsertRoute(mkRoute(idp.origin, 'POST', '/oauth/token', []))
  grid.upsertRoute(mkRoute(idp.origin, 'POST', '/login', []))
  grid.upsertRoute(mkRoute(idp.origin, 'GET', '/health', []))
  grid.upsertRoute(mkRoute(idp.origin, 'POST', '/invites/redeem', []))
  grid.upsertRoute(mkRoute(idp.origin, 'GET', '/idp/ghost', [], { authoritative: false }))
  grid.upsertRoute(mkRoute(idp.origin, 'GET', '/idp/fll00', []))
  grid.upsertRoute(mkRoute(idp.origin, 'GET', '/idp/fll01', []))
  grid.upsertRoute(mkRoute(cdn.origin, 'GET', '/files/report', ['header', 'api_key']))
  for (let i = 0; i < 4; i += 1) grid.upsertRoute(mkRoute(cdn.origin, 'GET', `/files/f${String(i).padStart(2, '0')}`, []))
  grid.registerPrincipal(mkPrincipal('anon', 'anon'))
  grid.registerPrincipal(mkPrincipal('member_a', 'mid'))
  grid.registerPrincipal(mkPrincipal('member_a2', 'mid'))
  const ordersRouteKey = `${api.origin}|GET|/api/orders`
  const reportRouteKey = `${cdn.origin}|GET|/files/report`
  grid.recordObservation({ routeKey: ordersRouteKey, credentialKey: 'anon', status: 401, stateEpoch: 0, exchangeId: 'ex-seed-orders', observedAt: 1 })
  grid.recordObservation({ routeKey: reportRouteKey, credentialKey: 'anon', status: 403, stateEpoch: 0, exchangeId: 'ex-seed-report', observedAt: 2 })
  grid.recordObservation({ routeKey: `${idp.origin}|GET|/idp/ghost`, credentialKey: 'anon', status: 404, stateEpoch: 0, exchangeId: 'ex-seed-ghost', observedAt: 3 })
  const headerCap: GridCapability = {
    id: 'cap_header_1', kind: 'api_key', transport: { kind: 'header', headerName: 'x-file-key' },
    mintedOrigin: idp.origin, mintedByExchangeId: 'ex-mint-header', parentExchangeIds: [],
    ownerTenant: 'org_a', ownerPrincipalId: 'member_a2', valueDigest: 'vd_header_digest_0000000000000002', revoked: false,
  }
  const bearerCap: GridCapability = {
    id: 'cap_bearer_1', kind: 'scoped_token', transport: { kind: 'bearer' },
    mintedOrigin: idp.origin, mintedByExchangeId: 'ex-mint-bearer', parentExchangeIds: [],
    ownerTenant: 'org_a', ownerPrincipalId: 'member_a', valueDigest: 'vd_bearer_digest_0000000000000001', revoked: false,
  }
  grid.recordCapability(headerCap)
  grid.recordCapability(bearerCap)

  const run1Stats: CapabilityProbeStats[] = []
  brokerMaxInFlight = 0
  const run1Start = Date.now()
  const headerUnlocks = await probeNewCapabilityAgainstGrid(
    grid,
    { kind: 'capability', capability: headerCap, transportValue: 'file_key_789' },
    sendFn,
    { onStats: stats => run1Stats.push(stats) },
  )
  assert.ok(Date.now() - run1Start < CONTENTION_SAFE_WALLCLOCK_MS, `cross-origin discovery should complete in <${CONTENTION_SAFE_WALLCLOCK_MS}ms`)
  assert.ok(brokerMaxInFlight <= 4)
  const stats1 = run1Stats[run1Stats.length - 1]
  assert.ok(stats1)
  assert.equal(stats1.candidatesConsidered, 19)
  assert.equal(stats1.probesExecuted, 12)
  assert.equal(stats1.skippedByNegativeCache, 0)
  assert.equal(stats1.skippedAuthInfra, 5)
  assert.equal(stats1.skippedUnauthoritative, 1)
  assert.equal(stats1.unlocksFound, 1)
  assert.equal(headerUnlocks.length, 1)
  const cdnUnlock = headerUnlocks[0]
  assert.ok(cdnUnlock)
  assert.equal(cdnUnlock.pathTemplate, '/files/report')
  assert.equal(cdnUnlock.diffFromControl, 'opened_2xx')
  assert.equal(cdnUnlock.previousStatus, 403)
  assert.equal(cdnUnlock.previousCredentialKey, 'anon')
  assert.equal(cdnUnlock.unlockedStatus, 200)
  assert.equal(cdnUnlock.capabilityId, 'cap_header_1')
  assert.equal(cdnUnlock.crossOrigin, true)
  assert.equal(cdnUnlock.origin, cdn.origin)

  // Even when `member_a` itself has a proven 403 on `/api/orders` at epoch 0, a freshly minted
  // capability owned by `member_a` keys by `cap:<id>` so the negative cache NEVER blocks it.
  grid.recordObservation({ routeKey: ordersRouteKey, credentialKey: 'member_a', status: 403, stateEpoch: 0, exchangeId: 'ex-seed-member-a-403', observedAt: 4 })
  brokerMaxInFlight = 0
  const bearerUnlocks = await grid.probeCapability({ kind: 'capability', capability: bearerCap, transportValue: 'tok_bearer_123' }, sendFn)
  assert.ok(brokerMaxInFlight <= 4)
  assert.equal(bearerUnlocks.length, 1)
  const apiUnlock = bearerUnlocks[0]
  assert.ok(apiUnlock)
  assert.equal(apiUnlock.pathTemplate, '/api/orders')
  assert.equal(apiUnlock.diffFromControl, 'opened_2xx')
  assert.equal(apiUnlock.previousStatus, 403)
  assert.equal(apiUnlock.previousCredentialKey, 'member_a')
  assert.equal(apiUnlock.credentialKey, 'cap:cap_bearer_1')
  assert.equal(apiUnlock.unlockedStatus, 200)
  assert.equal(apiUnlock.capabilityId, 'cap_bearer_1')
  assert.equal(apiUnlock.principalId, 'member_a')
  assert.equal(apiUnlock.crossOrigin, true)

  const revokedGrid = new ProxyGrid()
  revokedGrid.upsertRoute(mkRoute(api.origin, 'GET', '/api/me', ['cookie', 'session']))
  revokedGrid.upsertRoute(mkRoute(api.origin, 'GET', '/api/fllA', []))
  revokedGrid.upsertRoute(mkRoute(api.origin, 'GET', '/api/fllB', []))
  const revokedPrincipal: GridPrincipal = { id: 'member_r', tenantId: 'org_r', role: 'member', privilegeTier: 'low', authState: 'revoked', multiTenant: false }
  const revokedUnlocks = await probeNewCapabilityAgainstGrid(
    revokedGrid,
    { kind: 'revoked_principal', principal: revokedPrincipal, credentialKey: 'cred_revoked_1' },
    sendFn,
  )
  assert.equal(revokedUnlocks.length, 1)
  const revokedUnlock = revokedUnlocks[0]
  assert.ok(revokedUnlock)
  assert.equal(revokedUnlock.pathTemplate, '/api/me')
  assert.equal(revokedUnlock.diffFromControl, 'revoked_accepted')
  assert.equal(revokedUnlock.unlockedStatus, 200)
  assert.equal(revokedUnlock.principalId, 'member_r')
  assert.equal(revokedUnlock.previousStatus, null)
  assert.equal(revokedUnlock.credentialKey, 'cred_revoked_1')

  const run4Stats: CapabilityProbeStats[] = []
  brokerMaxInFlight = 0
  const reUnlocks = await probeNewCapabilityAgainstGrid(
    grid,
    { kind: 'capability', capability: bearerCap, transportValue: 'tok_bearer_123' },
    sendFn,
    { concurrency: 1, onStats: stats => run4Stats.push(stats) },
  )
  assert.equal(brokerMaxInFlight, 1)
  const stats4 = run4Stats[run4Stats.length - 1]
  assert.ok(stats4)
  assert.equal(stats4.probesExecuted, 1)
  assert.equal(stats4.skippedByNegativeCache, 11)
  assert.equal(stats4.unlocksFound, 1)
  assert.equal(reUnlocks.length, 1)
  assert.equal(reUnlocks[0]?.pathTemplate, '/api/orders')

  const revokedCapEcho = await probeNewCapabilityAgainstGrid(grid, { ...headerCap, revoked: true }, sendFn)
  assert.equal(revokedCapEcho.length, 0)
  for (const hitKey of ['POST /token', 'POST /oauth/token', 'POST /login', 'GET /health', 'POST /invites/redeem', 'GET /idp/ghost']) {
    assert.equal(idp.hits.get(hitKey) ?? 0, 0, hitKey)
  }
})

test('(c) broker-boundary principal scope enforcement fails closed', async () => {
  const allowlist = [' anon ', 'member_a']
  assert.doesNotThrow(() => assertPrincipalAllowed('anon', allowlist))
  assert.doesNotThrow(() => assertPrincipalAllowed(' member_a ', ['anon', 'member_a']))
  const expectDenial = (principalId: string | null | undefined, policy: PrincipalScopePolicy | readonly string[]): PrincipalScopeDeniedError => {
    try {
      assertPrincipalAllowed(principalId, policy)
    } catch (err) {
      assert.ok(err instanceof PrincipalScopeDeniedError, `expected denial for ${String(principalId)}`)
      return err
    }
    assert.fail(`expected PrincipalScopeDeniedError for ${String(principalId)}`)
  }
  for (const deniedId of ['member_b', 'dual_member', '', '   ']) {
    const err = expectDenial(deniedId, allowlist)
    assert.equal(err.code, 'PRINCIPAL_SCOPE_DENIED')
    assert.deepEqual(err.allowedPrincipalIds, ['anon', 'member_a'])
  }
  expectDenial(null, allowlist)
  expectDenial(undefined, allowlist)
  assert.equal(expectDenial('anon', []).allowedPrincipalIds.length, 0)
  const policyErr = expectDenial('member_b', { allowedPrincipalIds: ['anon', 'member_a'], policyName: 'hop1_allowlist', stage: 'broker_boundary' })
  assert.equal(policyErr.policyName, 'hop1_allowlist')
  assert.equal(policyErr.stage, 'broker_boundary')

  const grid = new ProxyGrid()
  grid.registerPrincipal(mkPrincipal('member_a', 'mid'))
  assert.doesNotThrow(() => grid.assertPrincipalAllowed('member_a', ['anon', 'member_a'], { origin: api.origin, routeKey: 'k1' }))
  const gridDenial = expectDenial('member_b', ['anon', 'member_a'])
  assert.ok(gridDenial instanceof PrincipalScopeDeniedError)

  const guardedGrid = new ProxyGrid()
  guardedGrid.upsertRoute(mkRoute(api.origin, 'GET', '/api/fllC', []))
  guardedGrid.registerPrincipal(mkPrincipal('member_b', 'mid'))
  const deniedCapability: GridCapability = {
    id: 'cap_denied_1', kind: 'scoped_token', transport: { kind: 'bearer' },
    mintedOrigin: idp.origin, mintedByExchangeId: 'ex-mint-denied', parentExchangeIds: [],
    ownerTenant: 'org_b', ownerPrincipalId: 'member_b', valueDigest: 'vd_denied_digest_0000000000000003', revoked: false,
  }
  const hitsBefore = api.hits.get('GET /api/fllC') ?? 0
  await assert.rejects(
    probeNewCapabilityAgainstGrid(guardedGrid, { kind: 'capability', capability: deniedCapability, transportValue: 'tok_denied' }, sendFn, { principalScopePolicy: { allowedPrincipalIds: ['member_a'], policyName: 'hop1_allowlist' } }),
    (err: unknown) => err instanceof PrincipalScopeDeniedError && err.code === 'PRINCIPAL_SCOPE_DENIED' && err.policyName === 'hop1_allowlist',
  )
  assert.equal(api.hits.get('GET /api/fllC') ?? 0, hitsBefore)
})

test('(d) renderCompactSummary is deterministic, insertion-order independent, read-only, budget-bounded', () => {
  const routes = [mkRoute('https://r1.invalid', 'GET', '/api/orders', ['bearer']), mkRoute('https://r2.invalid', 'GET', '/files/report', ['header'])]
  const principals = [mkPrincipal('pA', 'mid'), { ...mkPrincipal('pB', 'low'), authState: 'revoked' as const }]
  const mkCap = (id: string, transportKind: GridCapability['transport']['kind']): GridCapability => ({
    id, kind: 'scoped_token', transport: { kind: transportKind }, mintedOrigin: 'https://idp.invalid',
    mintedByExchangeId: `ex-mint-${id}`, parentExchangeIds: [], ownerTenant: 'org_a', ownerPrincipalId: 'pA',
    valueDigest: `vd_${id}_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, revoked: false,
  })
  const capabilities = [mkCap('capA', 'bearer'), mkCap('capB', 'header')]
  const fillGrid = (grid: ProxyGrid, reverse: boolean): void => {
    const order = <T,>(items: readonly T[]): readonly T[] => (reverse ? [...items].reverse() : items)
    for (const route of order(routes)) grid.upsertRoute(route)
    for (const principal of order(principals)) grid.registerPrincipal(principal)
    for (const capability of order(capabilities)) grid.recordCapability(capability)
    grid.recordObservation({ routeKey: routes[0].routeKey, credentialKey: 'anon', status: 401, stateEpoch: 0, exchangeId: 'ex-d-1', observedAt: 1 })
    grid.recordObservation({ routeKey: routes[0].routeKey, credentialKey: 'pA', status: 200, stateEpoch: 0, exchangeId: 'ex-d-2', observedAt: 2 })
  }
  const grid1 = new ProxyGrid()
  fillGrid(grid1, false)
  const grid2 = new ProxyGrid()
  fillGrid(grid2, true)
  const summary1 = grid1.renderCompactSummary(2000)
  assert.equal(summary1, grid1.renderCompactSummary(2000))
  assert.equal(summary1, grid2.renderCompactSummary(2000))
  assert.ok(summary1.includes('epoch=0'))
  assert.ok(summary1.includes('digest='))
  assert.ok(!summary1.includes(capabilities[0].valueDigest))
  for (const budget of [2000, 250, 60, 0]) {
    const bounded = grid1.renderCompactSummary(budget)
    assert.ok(bounded.length <= budget, `budget ${budget} exceeded with length ${bounded.length}`)
  }
  const before = snapshotGrid(grid1)
  grid1.renderCompactSummary(2000)
  grid1.renderCompactSummary(60)
  assert.deepEqual(snapshotGrid(grid1), before)
})

test('(e) run-scoped disposal drains the v9 proxy grid with zero leaks', () => {
  const runId = 'v9-a1-run-1'
  const grid = new ProxyGrid({ runId })
  grid.upsertRoute(mkRoute(api.origin, 'GET', '/api/orders', ['bearer']))
  grid.registerPrincipal(mkPrincipal('member_z', 'mid'))
  grid.recordObservation({ routeKey: `${api.origin}|GET|/api/orders`, credentialKey: 'anon', status: 401, stateEpoch: 0, exchangeId: 'ex-e-1', observedAt: 1 })
  assert.ok(grid.negativeCache.size() >= 1)
  const replacement = new ProxyGrid({ runId })
  assert.ok(grid.isDisposed())
  assert.equal(replacement.getRoutes().length, 0)
  const drained = runAllRunDisposers(runId)
  assert.equal(drained.errors.length, 0)
  assert.ok(drained.invoked >= 1)
  assert.ok(replacement.isDisposed())
  assert.equal(replacement.getRoutes().length, 0)
  assert.equal(replacement.getCapabilities().length, 0)
  assert.equal(replacement.getObservations().length, 0)
  assert.equal(replacement.negativeCache.size(), 0)
  assert.throws(() => replacement.upsertRoute(mkRoute(api.origin, 'GET', '/api/late', [])), /disposed/)
  const drainedAgain = runAllRunDisposers(runId)
  assert.equal(drainedAgain.errors.length, 0)
  const after = new ProxyGrid({ runId })
  assert.ok(!after.isDisposed())
  after.dispose()
  assert.ok(after.isDisposed())
  after.dispose()
})

test('(f) header-variant isolation: a header-less 401/403 control never suppresses a header-switched probe', () => {
  const origin = 'https://saas.invalid'
  const cache = new NegativeKnowledgeCache()
  const rec = (requestHeaders?: Record<string, string>, exchangeId = 'ex-f-ctrl') =>
    cache.recordNegative({ origin, method: 'GET', pathTemplate: '/api/projects/2002/secret-notes', credentialKey: 'member_a', status: 403, stateEpoch: 0, exchangeId, ...(requestHeaders ? { requestHeaders } : {}) })
  const hit = (requestHeaders?: Record<string, string>) =>
    cache.checkNegativeCache({ origin, method: 'GET', pathTemplate: '/api/projects/2003/secret-notes', credentialKey: 'member_a', ...(requestHeaders ? { requestHeaders } : {}) }, 0).hit

  const control = rec()
  assert.ok(control)
  assert.equal(control.headerDigest, '')
  assert.equal(hit(), true, 'identical header-less control dedups')
  const variants: Array<Record<string, string>> = [{ 'x-acme-tenant': 'tenant-b' }, { Origin: 'https://evil.test' }, { 'Next-Action': 'abc' }, { 'X-Org-Id': 'org_2' }, { 'X-Original-URL': '/admin' }, { 'X-HTTP-Method-Override': 'DELETE' }, { Referer: 'https://saas.invalid/admin' }, { 'Content-Type': 'application/json' }]
  for (const variant of variants) {
    assert.equal(hit(variant), false, `${Object.keys(variant)[0]} variant reaches the wire`)
  }
  const volatiles: Array<Record<string, string>> = [{ 'X-Request-Id': 'req-1' }, { 'User-Agent': 'kovo-probe/1' }, { traceparent: '00-abc-def-01', Accept: 'application/json', 'Accept-Language': 'en' }, { Cookie: 'sid=1', Authorization: 'Bearer t' }]
  for (const volatile of volatiles) {
    assert.equal(hit(volatile), true, `volatile-only ${Object.keys(volatile).join('+')} does not bust the cache`)
  }

  const tenantB = rec({ 'X-Acme-Tenant': 'tenant-b', 'X-Request-Id': 'req-1' }, 'ex-f-b')
  assert.ok(tenantB)
  assert.match(tenantB.headerDigest, /^[0-9a-f]{16}$/)
  assert.ok(!tenantB.key.includes('tenant-b'), 'header values never enter the key in clear')
  assert.equal(hit({ 'x-acme-tenant': ' tenant-b ', 'x-request-id': 'req-2', 'user-agent': 'other' }), true, 'identical variant (case / whitespace / volatile noise) dedups')
  assert.equal(hit({ 'x-acme-tenant': 'tenant-c' }), false, 'a fresh tenant value is a new probe')
  assert.equal(hit({ 'x-acme-tenant': 'tenant-b', origin: 'https://evil.test' }), false, 'an extra security-relevant header is a new probe')
  assert.equal(cache.size(), 2)

  const many: Record<string, string> = {}
  for (let i = 0; i < 200; i += 1) many[`x-custom-${i}`] = 'v'.repeat(512)
  const big = rec(many, 'ex-f-big')
  assert.ok(big && big.key.length === tenantB.key.length, 'key size is O(1) regardless of header count / size')
  const reordered = Object.fromEntries(Object.entries(many).reverse())
  assert.equal(hit(reordered), true, 'header order never changes the digest')
})

test('(g) ProxyGrid: requestHeaders on recordObservation + checkNegativeCache key the grid entry by header variant', () => {
  const grid = new ProxyGrid()
  const route = mkRoute('https://saas.invalid', 'GET', '/api/projects/:id/secret-notes', ['cookie'])
  grid.upsertRoute(route)
  grid.recordObservation({ routeKey: route.routeKey, credentialKey: 'member_a', status: 403, stateEpoch: 0, exchangeId: 'ex-g-1', observedAt: 1 })
  const check = (requestHeaders?: Record<string, string>) =>
    grid.negativeCache.checkNegativeCache({ origin: route.origin, method: 'GET', pathTemplate: '/api/projects/2002/secret-notes', credentialKey: 'member_a', ...(requestHeaders ? { requestHeaders } : {}) }, 0).hit
  assert.equal(check(), true)
  assert.equal(check({ 'X-Request-Id': 'r-9' }), true)
  assert.equal(check({ 'x-acme-tenant': 'tenant-b' }), false)
  grid.recordObservation({ routeKey: route.routeKey, credentialKey: 'member_a', status: 403, stateEpoch: 0, exchangeId: 'ex-g-2', observedAt: 2, requestHeaders: { 'x-acme-tenant': 'tenant-b' } })
  assert.equal(check({ 'X-Acme-Tenant': 'tenant-b' }), true, 'proven variant denial dedups on identical retry')
  assert.equal(check({ 'x-acme-tenant': 'tenant-c' }), false)
})

test('(h) live http_send: a header-less 403 control never negative-caches the x-acme-tenant variant on the same route', async () => {
  const ORIGIN = 'http://127.0.0.1:43291'
  const anon: GridPrincipal = { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }
  const wireHeaders: Array<Record<string, string>> = []
  const outputs: Array<{ wireSent?: boolean; negativeCacheHit?: boolean }> = []
  const prior = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  try {
    const send = (headers?: Record<string, string>) => [{ tool: 'http_send' as const, principalId: 'anon', origin: ORIGIN, method: 'GET', path: '/api/projects/2002/secret-notes', ...(headers ? { headers } : {}) }]
    await runOption7V9Engine({
      runId: 'run_neg_cache_header_variants',
      allowedOrigins: [ORIGIN],
      routes: [mkRoute(ORIGIN, 'GET', '/api/projects/:id/secret-notes', [])],
      principals: [anon],
      maxTurnsPerBranch: 8,
      assetConcurrency: 1,
      transport: async req => {
        wireHeaders.push({ ...(req.headers ?? {}) })
        return { status: 403, exchangeId: `w_${wireHeaders.length}`, bodyText: '{"error":"forbidden"}' }
      },
      verifier: async () => ({ verified: false, reason: 'unused' }),
      turnDriver: async req => {
        const last = req.messages[req.messages.length - 1]
        if (last?.role === 'tool') outputs.push(JSON.parse(last.content))
        if (req.turn === 1) return send()
        if (req.turn === 2) return send({ 'X-Request-Id': 'req-2' })
        if (req.turn === 3) return send({ 'x-acme-tenant': 'tenant-b' })
        if (req.turn === 4) return send({ Origin: 'https://evil.test' })
        if (req.turn === 5) return send({ 'x-acme-tenant': 'tenant-b' })
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
  } finally {
    if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prior
  }
  assert.equal(wireHeaders.length, 3, 'control + tenant variant + origin variant reach the wire; volatile-only and identical retries dedup')
  assert.deepEqual(outputs.slice(0, 5).map(o => o.wireSent), [true, false, true, true, false])
  assert.equal(outputs[1]?.negativeCacheHit, true, 'volatile x-request-id alone does not bust the control proof')
  assert.equal(outputs[4]?.negativeCacheHit, true, 'identical tenant-variant retry dedups')
  assert.equal(wireHeaders[1]?.['x-acme-tenant'], 'tenant-b')
})
