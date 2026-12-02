import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { buildBrokeredTransportHandlers, type ExecBrokeredTransportHost } from '../src/server/boundary/transport/exec-brokered-transport.ts'
import { buildOriginRouteHint, createOriginRouteHintResolver } from '../src/server/boundary/transport/origin-route-hint.ts'
import { sanitizeProofDraft } from '../src/server/capability-ledger.ts'
import { extractDeclaredOperations } from '../src/server/discovery/graph/world-graph.ts'
import { classifyRouteArchetypes } from '../src/server/orchestration/planner/greybox-fanout-archetypes.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN_APP = 'https://app.example.test'
const ORIGIN_API = 'https://api.example.test'
const ORIGIN_AUTH = 'https://auth.example.test'

// ---------------------------------------------------------------------------
// 1. Cross-Origin 404 Route-Mismatch Hint (`originHint`)
// ---------------------------------------------------------------------------

test('1a: buildOriginRouteHint flags sibling-origin routes and same-origin path casing mismatches on 404', () => {
  const routes = [
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/api/v1/orders/:id' },
    { origin: ORIGIN_API, method: 'PATCH', pathTemplate: '/api/v1/billing/settings' },
    { origin: ORIGIN_APP, method: 'GET', pathTemplate: '/api/v1/userProfiles/:id' },
  ]

  const siblingHint = buildOriginRouteHint({
    status: 404, origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/api/v1/orders/991?expand=items', routes,
  })
  assert.equal(
    siblingHint,
    `404 on ${ORIGIN_APP}; discovered matching route GET ${ORIGIN_API}/api/v1/orders/:id`,
  )

  const casingHint = buildOriginRouteHint({
    status: 404, origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/api/v1/userprofiles/42', routes,
  })
  assert.equal(
    casingHint,
    `404 on ${ORIGIN_APP}; discovered matching route GET ${ORIGIN_APP}/api/v1/userProfiles/:id (case-sensitive path)`,
  )

  const methodFallback = buildOriginRouteHint({
    status: 404, origin: ORIGIN_APP, method: 'POST', pathAndQuery: '/api/v1/orders/991', routes,
  })
  assert.equal(
    methodFallback,
    `404 on ${ORIGIN_APP}; discovered matching route GET ${ORIGIN_API}/api/v1/orders/:id (requested POST)`,
  )

  // Non-404 and exact same-origin exact-casing hits never produce a routing hint.
  assert.equal(buildOriginRouteHint({ status: 200, origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/api/v1/orders/991', routes }), undefined)
  assert.equal(buildOriginRouteHint({ status: 404, origin: ORIGIN_API, method: 'GET', pathAndQuery: '/api/v1/orders/991', routes }), undefined)
  assert.equal(buildOriginRouteHint({ status: 404, origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/api/v1/nonexistent', routes }), undefined)
})

test('1b: createOriginRouteHintResolver caches route lookups lazily on 404 only', () => {
  let calls = 0
  let clock = 1000
  const resolve = createOriginRouteHintResolver(
    () => {
      calls += 1
      return [{ origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/invoices/:id' }]
    },
    { ttlMs: 5000, now: () => clock },
  )

  assert.deepEqual(resolve({ status: 200, origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/v1/invoices/1' }), {})
  assert.equal(calls, 0, 'non-404 responses do not trigger discovered-route lookups')

  const first = resolve({ status: 404, origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/v1/invoices/1' })
  assert.ok(first.originHint?.includes(`GET ${ORIGIN_API}/v1/invoices/:id`))
  assert.equal(calls, 1)

  clock += 2000
  const cached = resolve({ status: 404, origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/v1/invoices/2' })
  assert.ok(cached.originHint?.includes(`GET ${ORIGIN_API}/v1/invoices/:id`))
  assert.equal(calls, 1, 'within TTL reuses cached discovered routes')

  clock += 6000
  resolve({ status: 404, origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/v1/invoices/3' })
  assert.equal(calls, 2, 'after TTL refreshes discovered routes')
})

test('1c: buildBrokeredTransportHandlers attaches originHint on 404 for request_http, batch, and race', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_APP, ORIGIN_API], tier: 2 })
  const asset = run.candidates[0]!
  const step = storage.addChainStep(run, {
    title: 'Multi-origin API test', hypothesis: 'Probe orders route', category: 'broken-access-control',
    priority: 80, targetAssetIds: [asset.id], sourceOrigins: [ORIGIN_APP, ORIGIN_API], skills: [],
  })
  const worker = storage.makeWorker(run, 'investigation', asset, step.title, step.hypothesis, { stepId: step.id, sourceOrigins: [ORIGIN_APP, ORIGIN_API] })
  const makeRes = (origin: string, method: string, pathAndQuery: string, status: number) => ({
    origin, finalOrigin: origin, redirectOrigins: [], method, pathAndQuery,
    personaHandle: null, status, mediaType: 'application/json', reqHeaders: {}, respHeaders: {}, setCookies: [],
    body: status === 404 ? '{"error":"not found"}' : '{"ok":true}',
    bodyBytes: 18, bodySha256: 'abc123', bodyPreview: status === 404 ? '{"error":"not found"}' : '{"ok":true}',
    durationMs: 12,
  })
  const host = {
    storage,
    broker: {
      executeHttp: async (req: { origin: string; method: string; pathAndQuery: string }) =>
        makeRes(req.origin, req.method, req.pathAndQuery, req.origin === ORIGIN_APP ? 404 : 200),
      executeBatch: async (reqs: Array<{ origin: string; method: string; pathAndQuery: string }>) =>
        reqs.map(r => makeRes(r.origin, r.method, r.pathAndQuery, r.origin === ORIGIN_APP ? 404 : 200)),
      executeRaceBurst: async (reqs: Array<{ origin: string; method: string; pathAndQuery: string }>) => ({
        results: reqs.map(r => makeRes(r.origin, r.method, r.pathAndQuery, r.origin === ORIGIN_APP ? 404 : 200)),
        summary: { count: reqs.length },
      }),
    },
    canaryBroker: {},
    boardManager: { noteEvidence: () => {} },
    check: () => run,
    approvedOriginsSet: () => new Set([ORIGIN_APP, ORIGIN_API]),
    parseOriginForRun: (_r: unknown, raw: string) => new URL(raw).origin,
    markEndpointCoverage: () => {},
    discoveredRoutes: () => [{ origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/orders/:id' }],
    scanSecondOrderExchange: () => {},
    postCanaryLead: () => {},
    stagingTagAgentRequest: ({ body }: { body?: string }) => ({ body, tagged: false }),
    stageAgentRaceBurst: (_runId: unknown, _grant: unknown, _mode: unknown, _tag: unknown, reqs: unknown) => reqs,
    resolveAgentRacePolicy: () => ({ mode: 'idempotent' as const, allowed: true, reason: 'ok' }),
    executeApprovedRequest: async (_job: unknown, _req: unknown, _grant: unknown, _signal: unknown, opts: { execute: () => Promise<unknown> }) => opts.execute(),
    executeApprovedBatch: async (_job: unknown, _reqs: unknown, _grant: unknown, _signal: unknown, opts: { execute: () => Promise<unknown> }) => opts.execute(),
    executeApprovedRaceBurst: async (_job: unknown, _reqs: unknown, _grant: unknown, _signal: unknown, opts: { execute: () => Promise<unknown> }) => opts.execute(),
  } as unknown as ExecBrokeredTransportHost
  const handlers = buildBrokeredTransportHandlers(host, {
    job: { run, assignment: worker } as never,
    step,
    grant: { runId: run.id, approvedOrigins: [ORIGIN_APP, ORIGIN_API] } as never,
    session: { stage: async () => '/evidence/mock.json' } as never,
    boardTools: { noteEvidence: () => {} } as never,
    currentSecrets: () => [],
    trackPersonaResources: () => {},
  } as never)

  const ac = new AbortController()
  const miss = await handlers.request_http!({ origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/v1/orders/77' }, ac.signal) as { status: number; originHint?: string }
  assert.equal(miss.status, 404)
  assert.equal(miss.originHint, `404 on ${ORIGIN_APP}; discovered matching route GET ${ORIGIN_API}/v1/orders/:id`)

  const hit = await handlers.request_http!({ origin: ORIGIN_API, method: 'GET', pathAndQuery: '/v1/orders/77' }, ac.signal) as { status: number; originHint?: string }
  assert.equal(hit.status, 200)
  assert.equal(hit.originHint, undefined)

  const batch = await handlers.request_http_batch!({
    requests: [
      { origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/v1/orders/88' },
      { origin: ORIGIN_API, method: 'GET', pathAndQuery: '/v1/orders/88' },
    ],
  }, ac.signal) as { results: Array<{ status: number; originHint?: string }> }
  assert.ok(batch.results[0]!.originHint?.includes(`GET ${ORIGIN_API}/v1/orders/:id`))
  assert.equal(batch.results[1]!.originHint, undefined)

  const race = await handlers.request_http_race!({
    requests: [
      { origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/v1/orders/99' },
      { origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/v1/orders/99' },
    ],
  }, ac.signal) as { results: Array<{ status: number; originHint?: string }> }
  assert.ok(race.results[0]!.originHint?.includes(`GET ${ORIGIN_API}/v1/orders/:id`))
})

test('3b: classifyRouteArchetypes covers SSE, OAuth redirect, numeric state-transition, and search/facet', () => {
  const ops = extractDeclaredOperations({
    approvedOrigins: [ORIGIN_APP, ORIGIN_API, ORIGIN_AUTH],
    specs: [{
      name: 'multi.json',
      kind: 'openapi',
      origin: ORIGIN_API,
      content: JSON.stringify({
        openapi: '3.0.3',
        components: { securitySchemes: { jwt: { type: 'http', scheme: 'bearer' } } },
        paths: {
          '/v1/notifications/stream': {
            get: { security: [{ jwt: [] }], responses: { '200': { description: 'stream', content: { 'text/event-stream': {} } } } },
          },
          '/v1/orders': {
            post: {
              security: [{ jwt: [] }],
              requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { amount: { type: 'number' }, quantity: { type: 'integer' } } } } } },
            },
          },
          '/v1/search/facets': {
            get: {
              security: [{ jwt: [] }],
              parameters: [{ name: 'q', in: 'query' }, { name: 'facets', in: 'query' }],
            },
          },
        },
      }),
    }, {
      name: 'auth.json',
      kind: 'openapi',
      origin: ORIGIN_AUTH,
      content: JSON.stringify({
        openapi: '3.0.3',
        paths: {
          '/oauth/authorize': {
            get: { parameters: [{ name: 'redirect_uri', in: 'query' }, { name: 'next', in: 'query' }] },
          },
        },
      }),
    }],
  })

  const sseOp = ops.find(o => o.pathTemplate === '/v1/notifications/stream')!
  const authOp = ops.find(o => o.pathTemplate === '/oauth/authorize')!
  const orderOp = ops.find(o => o.pathTemplate === '/v1/orders')!
  const searchOp = ops.find(o => o.pathTemplate === '/v1/search/facets')!
  assert.ok(classifyRouteArchetypes(sseOp).includes('event_stream'))
  assert.ok(classifyRouteArchetypes(authOp).includes('auth_redirect'))
  assert.ok(classifyRouteArchetypes(orderOp).includes('state_transition'))
  assert.ok(classifyRouteArchetypes(searchOp).includes('search_facet'))
})

// ---------------------------------------------------------------------------
// 4. Sanitize Continuation Proof-Draft Persona Carryover
// ---------------------------------------------------------------------------

test('4a: sanitizeProofDraft neutralizes cross-peer persona bindings', () => {
  const preExisting = sanitizeProofDraft({
    rejectedBy: 'oracle',
    scriptSkeleton: 'await ctx.http.get("/api/v1/search", { as: "other_tenant_user", arm: "control" })',
  })
  assert.ok(preExisting?.scriptSkeleton)
  assert.equal(preExisting.scriptSkeleton.includes('other_tenant_user'), false)
})
