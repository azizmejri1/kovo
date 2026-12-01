import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { buildBrokeredTransportHandlers, type ExecBrokeredTransportHost } from '../src/server/boundary/transport/exec-brokered-transport.ts'
import { buildOriginRouteHint, createOriginRouteHintResolver } from '../src/server/boundary/transport/origin-route-hint.ts'
import { boundSurfacePath, formatBoundRoute, resolveDeclaredAuthScheme } from '../src/server/boundary/transport/route-binding.ts'
import {
  buildNearMissProofDraft,
  isSearchDiscoveryContinuation,
  renderHopContinuationRepairContext,
  sanitizeProofDraft,
} from '../src/server/capability-ledger.ts'
import { buildWorldGraphSnapshot, extractDeclaredOperations } from '../src/server/discovery/graph/world-graph.ts'
import { buildDeterministicFallbackPlan, plannerMessages } from '../src/server/llm-planner.ts'
import { maintainGreyBoxDispatchQueue } from '../src/server/orchestration/planner/greybox-coverage.ts'
import {
  buildCapabilityDualTerminalFanoutProposals,
  buildGenericRouteArchetypeProposals,
  classifyRouteArchetypes,
  classifyTerminalFamily,
  selectDualTerminalFanout,
} from '../src/server/orchestration/planner/greybox-fanout-archetypes.ts'
import { buildGreyBoxThreatModelContext } from '../src/server/orchestration/planner/greybox-multihop.ts'
import { ExecReconPlanner, type ExecReconPlannerHost } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { buildAgenticPromptContext, chainPlannerPrompt } from '../src/server/runtime/agent/agent-prompts.ts'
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

// ---------------------------------------------------------------------------
// 2. Full Origin + Auth-Scheme Binding in World-Graph & Planner Prompts
// ---------------------------------------------------------------------------

test('2: world-graph, llm-planner, agent-prompts, and greybox-multihop bind full origin + auth scheme in multi-origin runs', () => {
  assert.equal(
    resolveDeclaredAuthScheme('jwtAuth|svcKey', {
      jwtAuth: { type: 'http', scheme: 'bearer' },
      svcKey: { type: 'apiKey', in: 'header', name: 'X-Key' },
    }),
    'bearer|apiKey',
  )
  assert.equal(
    resolveDeclaredAuthScheme('sidCookie|mtlsAuth', {
      sidCookie: { type: 'apiKey', in: 'cookie', name: 'sid' },
      mtlsAuth: { type: 'mutualTLS' },
    }),
    'cookie|service',
  )
  assert.equal(formatBoundRoute({ origin: ORIGIN_API, method: 'PATCH', pathTemplate: '/v1/billing/settings', authScheme: 'bearerAuth' }), `PATCH ${ORIGIN_API}/v1/billing/settings [auth=bearer]`)
  assert.equal(boundSurfacePath({ origin: ORIGIN_API, path: '/v1/exports', authScheme: 'apiKeyHeader' }), `${ORIGIN_API}/v1/exports [auth=apiKey]`)

  const apiSpec = {
    name: 'api-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_API,
    content: JSON.stringify({
      openapi: '3.0.3',
      components: {
        securitySchemes: {
          jwtAuth: { type: 'http', scheme: 'bearer' },
          keyAuth: { type: 'apiKey', in: 'header', name: 'X-Api-Key' },
        },
      },
      paths: {
        '/v1/billing/settings': { patch: { security: [{ jwtAuth: [] }] } },
        '/v1/events/stream': {
          get: {
            security: [{ keyAuth: [] }],
            responses: { '200': { description: 'SSE', content: { 'text/event-stream': {} } } },
          },
        },
      },
    }),
  }
  const appSpec = {
    name: 'app-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_APP,
    content: JSON.stringify({
      openapi: '3.0.3',
      components: { securitySchemes: { sessionCookie: { type: 'apiKey', in: 'cookie', name: 'session' } } },
      paths: { '/app/profile': { get: { security: [{ sessionCookie: [] }] } } },
    }),
  }

  const multiSnap = buildWorldGraphSnapshot({
    runId: 'run-multi',
    approvedOrigins: [ORIGIN_APP, ORIGIN_API],
    endpoints: [
      { origin: ORIGIN_APP, method: 'GET', pathTemplate: '/app/profile', authRequirement: 'cookie' },
      { origin: ORIGIN_API, method: 'PATCH', pathTemplate: '/v1/billing/settings', authRequirement: 'bearer' },
    ],
    exchanges: [
      { origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/app/profile', personaHandle: 'member_t1', status: 200 },
      { origin: ORIGIN_APP, method: 'GET', pathAndQuery: '/app/profile', personaHandle: null, status: 401 },
    ],
    apiDependencies: [],
    ledgerEdges: [],
    facts: [],
    specs: [apiSpec, appSpec],
  })

  assert.ok(multiSnap.boundRoutes && multiSnap.boundRoutes.length >= 3, 'multi-origin snapshot populates boundRoutes')
  assert.ok(multiSnap.boundRoutes.some(r => r.includes(`PATCH ${ORIGIN_API}/v1/billing/settings [auth=bearer]`)))
  assert.ok(multiSnap.boundRoutes.some(r => r.includes(`GET ${ORIGIN_API}/v1/events/stream [auth=apiKey]`)))
  assert.ok(multiSnap.boundRoutes.some(r => r.includes(`GET ${ORIGIN_APP}/app/profile [auth=cookie]`)))

  const singleSnap = buildWorldGraphSnapshot({
    runId: 'run-single',
    approvedOrigins: [ORIGIN_API],
    endpoints: [{ origin: ORIGIN_API, method: 'PATCH', pathTemplate: '/v1/billing/settings', authRequirement: 'bearer' }],
    exchanges: [],
    apiDependencies: [],
    ledgerEdges: [],
    facts: [],
    specs: [apiSpec],
  })
  assert.equal(singleSnap.boundRoutes, undefined, 'single-origin snapshot omits boundRoutes')

  // llm-planner prompt + deterministic fallback bind full origins + auth scheme
  const msgs = plannerMessages({
    goal: 'verify multi-origin api authorization boundaries',
    roundNo: 1,
    snapshot: multiSnap,
    approvedOrigins: [ORIGIN_APP, ORIGIN_API],
    existingSteps: [],
    remainingStepCap: 10,
  } as never, JSON.stringify(multiSnap), 6)
  const promptText = `${msgs.systemPrompt}\n${msgs.user}`
  assert.ok(promptText.includes('boundRoutes'), 'plannerMessages includes multi-origin origin+auth binding guidance')
  assert.ok(promptText.includes('Dual-terminal capability fan-out'), 'plannerMessages includes dual-terminal capability fan-out guidance')

  const fallbackSteps = buildDeterministicFallbackPlan({
    snapshot: multiSnap,
    approvedOrigins: [ORIGIN_APP, ORIGIN_API],
    remainingStepCap: 6,
  })
  assert.ok(fallbackSteps.some(s => s.hypothesis.includes(`${ORIGIN_APP}/app/profile`)))

  // agent-prompts binds origin + auth scheme in unconfirmedHardSurface & chainPlannerPrompt
  const agenticCtx = buildAgenticPromptContext({
    unconfirmedHardSurface: [{ origin: ORIGIN_API, method: 'PATCH', path: '/v1/billing/settings', authScheme: 'bearer' }],
  }) as { unconfirmedHardSurface?: { items: Array<{ path: string }> } }
  assert.equal(agenticCtx.unconfirmedHardSurface?.items[0]!.path, `${ORIGIN_API}/v1/billing/settings [auth=bearer]`)

  const chainPrompt = JSON.parse(chainPlannerPrompt({
    goal: 'verify multi-origin api',
    roundNo: 1,
    capabilityTier: 2,
    approvedOrigins: [ORIGIN_APP, ORIGIN_API],
    activeFacts: [],
    coldDigests: [],
    chainSteps: [],
    uncoveredEndpoints: [{
      id: 'ep-1', origin: ORIGIN_API, method: 'PATCH', pathTemplate: '/v1/billing/settings',
      authRequirement: 'bearer', riskScore: 85, coveragePct: 0, testedClasses: [],
    }],
  })) as { agenticContext: { unconfirmedHardSurface: { items: Array<{ path: string }> } } }
  assert.equal(chainPrompt.agenticContext.unconfirmedHardSurface.items[0]!.path, `${ORIGIN_API}/v1/billing/settings [auth=bearer]`)

  // greybox-multihop threat model includes full origin + resolved auth scheme + SSE + archetype summary
  const gbCtx = buildGreyBoxThreatModelContext({
    sourceMounted: false,
    capabilityTier: 2,
    profilesCount: 1,
    approvedOrigins: [ORIGIN_APP, ORIGIN_API],
    specs: [apiSpec, appSpec],
    endpoints: [],
    endpointParams: [],
    apiDependencies: [],
    personas: [{ handle: 'member_t1', roleLabel: 'member (tenant_1)', tenantRef: 'tenant_1', privilege: 'member' }],
  })
  assert.ok(gbCtx)
  const apiPreview = gbCtx.specs.find(s => s.origin === ORIGIN_API)?.preview ?? ''
  assert.ok(apiPreview.includes(`${ORIGIN_API} PATCH /v1/billing/settings (auth=bearer)`))
  assert.ok(apiPreview.includes(`${ORIGIN_API} GET /v1/events/stream (auth=apiKey stream=text/event-stream)`))
  assert.ok(String(gbCtx.observation.directive ?? '').includes('event_stream='))
})

// ---------------------------------------------------------------------------
// 3. Dual-Terminal Capability Fan-Out + Generic Route Archetype Hypotheses
// ---------------------------------------------------------------------------

test('3a: capability fan-out covers BOTH privileged state-mutation and read/export terminals on matching origin', () => {
  const ops = [
    { origin: ORIGIN_API, method: 'PATCH', pathTemplate: '/v1/billing/settings', authScheme: 'bearer' },
    { origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/payouts/:id/approve', authScheme: 'bearer' },
    { origin: ORIGIN_API, method: 'PUT', pathTemplate: '/v1/users/:id/roles', authScheme: 'bearer' },
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/exports/:id', authScheme: 'bearer' },
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/invoices/:id', authScheme: 'bearer' },
    { origin: ORIGIN_APP, method: 'GET', pathTemplate: '/v1/reports/monthly', authScheme: 'cookie' },
  ]

  assert.equal(classifyTerminalFamily(ops[0]!), 'mutation')
  assert.equal(classifyTerminalFamily(ops[3]!), 'read_export')

  const selected = selectDualTerminalFanout(ops, { origin: ORIGIN_API, limit: 4 })
  const families = selected.map(classifyTerminalFamily)
  assert.deepEqual(families, ['mutation', 'read_export', 'mutation', 'read_export'], 'interleaves mutation and read/export terminals')
  assert.ok(selected.every(op => op.origin === ORIGIN_API), 'prefers terminals on the capability matching origin')

  const caps = [
    { capId: 'cap:sess:1', kind: 'identity_session', serviceOrigin: ORIGIN_API, provenance: 'runtime_observed' },
    { capId: 'cap:seed:0', kind: 'identity_session', serviceOrigin: ORIGIN_API, provenance: 'attacker_seed' },
  ]
  const proposals = buildCapabilityDualTerminalFanoutProposals({
    capabilities: caps, declaredOperations: ops, approvedOrigins: [ORIGIN_APP, ORIGIN_API], maxSteps: 2,
  })
  assert.equal(proposals.length, 2, 'emits both mutation and read/export fan-out proposals')
  assert.deepEqual(proposals.map(p => p.terminalFamily), ['mutation', 'read_export'])
  assert.ok(proposals[0]!.hypothesis.includes(`PATCH ${ORIGIN_API}/v1/billing/settings [auth=bearer]`))
  assert.ok(proposals[1]!.hypothesis.includes(`GET ${ORIGIN_API}/v1/exports/:id [auth=bearer]`))

  // Bounded maxSteps=1 combines BOTH families into one dual-terminal proposal rather than dropping one.
  const singleSlot = buildCapabilityDualTerminalFanoutProposals({
    capabilities: caps, declaredOperations: ops, approvedOrigins: [ORIGIN_APP, ORIGIN_API], maxSteps: 1,
  })
  assert.equal(singleSlot.length, 1)
  assert.equal(singleSlot[0]!.terminalFamily, 'dual')
  assert.ok(singleSlot[0]!.hypothesis.includes('/v1/billing/settings'))
  assert.ok(singleSlot[0]!.hypothesis.includes('/v1/exports/:id'))

  // Idempotent when proposals are already present.
  const rerun = buildCapabilityDualTerminalFanoutProposals({
    capabilities: caps, declaredOperations: ops, approvedOrigins: [ORIGIN_APP, ORIGIN_API], existingSteps: proposals, maxSteps: 2,
  })
  assert.equal(rerun.length, 0)
})

test('3b: generic route-shape archetype hypotheses cover SSE, OAuth redirect, numeric state-transition, and single-tenant search/facet', () => {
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

  const personas = [
    { handle: 'admin_t1', roleLabel: 'admin (tenant_1)', tenantRef: 'tenant_1', privilege: 'admin' },
    { handle: 'dual_member', roleLabel: 'member (tenant_1, tenant_2)', tenantRef: 'tenant_1,tenant_2', privilege: 'member' },
    { handle: 'revoked_user', roleLabel: 'revoked former member', tenantRef: 'tenant_1', privilege: 'revoked' },
    { handle: 'member_t1', roleLabel: 'member (tenant_1)', tenantRef: 'tenant_1', privilege: 'member' },
  ]
  const proposals = buildGenericRouteArchetypeProposals({
    declaredOperations: ops, approvedOrigins: [ORIGIN_APP, ORIGIN_API, ORIGIN_AUTH], personas, maxSteps: 4,
  })
  assert.deepEqual(proposals.map(p => p.archetype), ['event_stream', 'auth_redirect', 'state_transition', 'search_facet'])
  assert.ok(proposals[0]!.hypothesis.includes(`GET ${ORIGIN_API}/v1/notifications/stream [auth=bearer]`))
  assert.ok(proposals[0]!.hypothesis.includes('revoked_user'))
  assert.ok(proposals[1]!.hypothesis.includes(`GET ${ORIGIN_AUTH}/oauth/authorize`))
  assert.ok(proposals[1]!.hypothesis.includes('redirect_uri'))
  assert.ok(proposals[2]!.hypothesis.includes(`POST ${ORIGIN_API}/v1/orders [auth=bearer]`))
  assert.ok(proposals[2]!.hypothesis.includes('duplicate-key JSON'))
  assert.ok(proposals[3]!.hypothesis.includes(`GET ${ORIGIN_API}/v1/search/facets [auth=bearer]`))
  assert.ok(proposals[3]!.hypothesis.includes('"member_t1"'), 'search/facet selects single-tenant low-priv persona')
  assert.equal(proposals[3]!.hypothesis.includes('dual_member'), false, 'search/facet excludes multi-tenant persona')
  assert.equal(proposals[3]!.hypothesis.includes('admin_t1'), false, 'search/facet excludes elevated persona')
})

test('3c: maintainGreyBoxDispatchQueue enqueues dual-terminal fan-out + route archetypes in grey-box LLM mode only', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_AUTH], tier: 2 })
  storage.upsertProjectSpecRaw(run.projectId, {
    name: 'api.json',
    kind: 'openapi',
    origin: ORIGIN_API,
    content: JSON.stringify({
      openapi: '3.0.3',
      components: { securitySchemes: { jwt: { type: 'http', scheme: 'bearer' } } },
      paths: {
        '/v1/billing/settings': { patch: { security: [{ jwt: [] }] } },
        '/v1/exports/audit': { get: { security: [{ jwt: [] }] } },
        '/v1/events': { get: { security: [{ jwt: [] }], responses: { '200': { content: { 'text/event-stream': {} } } } } },
      },
    }),
  })
  const ledger = storage.capabilityLedger(run.id)
  ledger.addCapability({
    capId: 'cap:hop_1:tok1', kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_API,
    tenantScope: 'tenant_1', actorPersona: 'member_t1', artifactDigest: 'a'.repeat(64), provenance: 'derived_hop',
  })

  // Strictly 0% effect under --no-llm, tier 0, or white-box.
  assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 0, noLlm: true, hasLlmProfile: true }), [])
  assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 0, capabilityTier: 0, hasLlmProfile: true }), [])
  assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 0, sourceMounted: true, hasLlmProfile: true }), [])

  const enqueued = maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 0, sourceMounted: false, hasLlmProfile: true })
  assert.ok(enqueued.some(s => s.hypothesis.includes(':mutation]')), 'enqueues mutation fan-out step')
  assert.ok(enqueued.some(s => s.hypothesis.includes(':read_export]')), 'enqueues read/export fan-out step')
  assert.ok(enqueued.some(s => s.hypothesis.includes('[gb_archetype:event_stream:')), 'enqueues event-stream archetype step')

  // Idempotent on subsequent tick.
  const again = maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 0, sourceMounted: false, hasLlmProfile: true })
  assert.equal(again.length, 0)
})

// ---------------------------------------------------------------------------
// 4. Sanitize Continuation Proof-Draft Persona Carryover
// ---------------------------------------------------------------------------

test('4a: buildNearMissProofDraft, sanitizeProofDraft, and renderHopContinuationRepairContext neutralize cross-peer persona bindings', () => {
  const script = [
    'const ctrl = await ctx.http.get("/api/v1/search?q=all", { as: "peer_t2_member", arm: "control" })',
    'const anon = await ctx.http.get("/api/v1/public", { as: "unauthenticated" })',
    'const probe = await ctx.http.get("/api/v1/search?q=*", { persona: "victim_tenant_admin" })',
    'return ctx.prove_composite({ hops: [ctrl, probe] })',
  ].join('\n')

  const draft = buildNearMissProofDraft({
    script,
    rejectedBy: 'composite_receipt',
    failedStage: 'terminal_oracle',
    reason: 'control used { as: "peer_t2_member", arm: "control" }',
    transcript: [{ seq: 1, method: 'GET', pathAndQuery: '/api/v1/search?q=all', status: 200 }],
  })
  assert.ok(draft)
  const serialized = JSON.stringify(draft)
  assert.equal(serialized.includes('peer_t2_member'), false, 'buildNearMissProofDraft strips concrete peer persona handle')
  assert.equal(serialized.includes('victim_tenant_admin'), false, 'buildNearMissProofDraft strips persona field handle')
  assert.ok(serialized.includes('unauthenticated'), 'preserves anonymous placeholder')
  assert.ok(serialized.includes('ctx.prove_composite'), 'preserves structural verification outline')

  // sanitizeProofDraft scrubs manually passed drafts too.
  const preExisting = sanitizeProofDraft({
    rejectedBy: 'oracle',
    scriptSkeleton: 'await ctx.http.get("/api/v1/search", { as: "other_tenant_user", arm: "control" })',
  })
  assert.ok(preExisting?.scriptSkeleton)
  assert.equal(preExisting.scriptSkeleton.includes('other_tenant_user'), false)

  // Search/discovery repair context strips inline { as: ..., arm: "control" } completely.
  assert.equal(isSearchDiscoveryContinuation('Search facet isolation', 'Verify /api/v1/search', '/api/v1/search'), true)
  const searchRepair = renderHopContinuationRepairContext({
    partialComposite: false,
    confirmedCompositeHopCount: 0,
    declaredHopCount: 2,
    nextHop: { hopIndex: 1, endpoint: '/api/v1/search', method: 'GET', verified: false },
    proofDraft: {
      rejectedBy: 'composite_receipt',
      scriptSkeleton: 'await ctx.http.get("/api/v1/search", { as: "peer_t2_member", arm: "control" })',
    },
  })
  assert.equal(searchRepair.includes('peer_t2_member'), false)
  assert.equal(searchRepair.includes('arm: "control"'), false, 'search continuation strips control-arm persona binding')
})

test('4b: ExecReconPlanner.enqueueHopContinuationOnRotation never injects cross-peer persona bindings into search continuations', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  const asset = run.candidates[0]!
  const step = storage.addChainStep(run, {
    title: 'Search cross-tenant isolation',
    hypothesis: 'Verify GET /api/v1/search does not leak peer tenant records.',
    category: 'broken-access-control',
    priority: 85,
    targetAssetIds: [asset.id],
    sourceOrigins: [ORIGIN_API],
    skills: ['multihop-chains'],
  })
  const worker = storage.makeWorker(run, 'investigation', asset, step.title, step.hypothesis, { stepId: step.id, sourceOrigins: [ORIGIN_API] })
  const plannerHost = {
    storage,
    broker: {},
    canaryBroker: {},
    running: new Map(),
    check: () => run,
    approvedOriginsSet: () => new Set([ORIGIN_API]),
    endpointGraphCatalog: () => ({ endpoints: [], endpointParams: [], apiDependencies: [] }),
    parseOriginForRun: (_r: unknown, raw: string) => new URL(raw).origin,
    runProfiles: () => [],
    personaMetaForRun: () => [],
    recordRunEvent: () => {},
  } as unknown as ExecReconPlannerHost
  const planner = new ExecReconPlanner(plannerHost)

  const res = planner.enqueueHopContinuationOnRotation({
    run,
    step,
    assignment: worker,
    targetOrigins: [ORIGIN_API],
    confirmed: false,
    partialSummary: '[partial] search near-miss',
    recordedFacts: [],
    recordedExchanges: [{ id: 'ex-s1', origin: ORIGIN_API, method: 'GET', pathAndQuery: '/api/v1/search?q=test', status: 200 }],
    sealedCapHandles: [],
    trigger: 'wall_clock_rotated',
    proofDraft: {
      rejectedBy: 'composite_receipt:terminal_oracle',
      missingEvidence: ['tried { as: "peer_t2_member", arm: "control" }'],
      orderedHops: ['GET /api/v1/search'],
      scriptSkeleton: 'await ctx.http.get("/api/v1/search?q=test", { as: "peer_t2_member", arm: "control" })',
    },
  })
  assert.ok(res.enqueued && res.continuationStep, `expected enqueue, got ${res.reason}`)
  assert.equal(res.continuationStep.hypothesis.includes('peer_t2_member'), false, 'rotated search continuation never carries peer persona handle')
  assert.equal(res.continuationStep.hypothesis.includes('arm: "control"'), false, 'rotated search continuation strips cross-peer control-arm binding')
})
