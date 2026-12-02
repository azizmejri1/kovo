/**
 * Stream G2/G3 — grey-box route archetype + terminal-family classification, state-mutation
 * terminal elevation, and search Hop-1 persona discipline.
 *
 *  2. `classifyRouteArchetypes` recognizes all 4 generic archetypes from standard route shapes.
 *  3. `normalizeSearchHop1StepPersona` rewrites secondary/peer-tenant persona references on search
 *     discovery Hop-1 steps while leaving object-ID differential steps untouched.
 *  4. Worker guardrails carry highest-impact state-mutation elevation guidance.
 *  5. `classifyTerminalFamily` domain coverage and search Hop-1 persona exclusion.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { WorldGraphDeclaredOperation } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { classifyRouteArchetypes, isSearchDiscoveryHop1Route, normalizeSearchHop1PlannedSteps, normalizeSearchHop1StepPersona } from '../src/server/orchestration/planner/greybox-fanout-archetypes.ts'
import { STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE, workerInvestigationPrompt } from '../src/server/runtime/agent/agent-prompts.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN_API = 'https://api.service.example.invalid'

const op = (origin: string, method: string, pathTemplate: string, extra: Partial<WorldGraphDeclaredOperation> = {}): WorldGraphDeclaredOperation =>
  ({ origin, method, pathTemplate, authScheme: 'bearer', ...extra })

test('2: classifyRouteArchetypes detects all 4 generic archetypes without auth/login false positives', () => {
  const O = ORIGIN_API
  const has = (o: WorldGraphDeclaredOperation, a: string) => classifyRouteArchetypes(o).includes(a as never)
  // event_stream
  assert.ok(has(op(O, 'GET', '/v1/events'), 'event_stream'))
  assert.ok(has(op(O, 'GET', '/api/stream'), 'event_stream'))
  assert.ok(has(op(O, 'GET', '/v2/sse'), 'event_stream'))
  assert.ok(has(op(O, 'GET', '/v1/feed', { eventStream: true }), 'event_stream'))
  assert.equal(has(op(O, 'POST', '/v1/events'), 'event_stream'), false)
  // auth_redirect
  assert.ok(has(op(O, 'GET', '/oauth/authorize'), 'auth_redirect'))
  assert.ok(has(op(O, 'GET', '/sso/start', { params: ['return_to'] }), 'auth_redirect'))
  assert.ok(has(op(O, 'GET', '/login', { params: ['next'] }), 'auth_redirect'))
  assert.ok(has(op(O, 'GET', '/auth/callback'), 'auth_redirect'))
  assert.ok(has(op(O, 'GET', '/oauth2/start', { params: ['redirect_uri'] }), 'auth_redirect'))
  assert.equal(has(op(O, 'GET', '/login'), 'auth_redirect'), false, 'login without redirect params is not a redirect archetype')
  // state_transition
  for (const [m, p] of [['POST', '/v1/orders'], ['PATCH', '/v1/billing/plan'], ['POST', '/v1/automations/:id/run'], ['PUT', '/v1/deployments/:id'],
    ['POST', '/v1/quotas/:id'], ['POST', '/v1/requests/:id/approve'], ['PATCH', '/v1/workflows/:id/transition'], ['POST', '/v1/releases'], ['PATCH', '/v1/ledgers/:id']] as const) {
    assert.ok(has(op(O, m, p), 'state_transition'), `${m} ${p} is a state transition`)
  }
  assert.ok(has(op(O, 'PATCH', '/v1/tickets/:id', { bodyKeys: ['status'] }), 'state_transition'))
  assert.equal(has(op(O, 'POST', '/login', { bodyKeys: ['state'] }), 'state_transition'), false, 'auth/login is never a state transition')
  assert.equal(has(op(O, 'POST', '/oauth/token', { bodyKeys: ['amount'] }), 'state_transition'), false)
  assert.equal(has(op(O, 'GET', '/v1/orders'), 'state_transition'), false)
  // search_facet
  assert.ok(has(op(O, 'GET', '/v1/search'), 'search_facet'))
  assert.ok(has(op(O, 'GET', '/v1/search/tickets'), 'search_facet'))
  assert.ok(has(op(O, 'GET', '/api/facets'), 'search_facet'))
  assert.ok(has(op(O, 'POST', '/v1/docs/query'), 'search_facet'))
  assert.ok(has(op(O, 'GET', '/v1/docs', { params: ['q'] }), 'search_facet'))
})

test('3: search Hop-1 persona normalization rewrites peer/multi-tenant actors on GET /search discovery and leaves object-ID differentials untouched', async (t: TestContext) => {
  const personas = [
    { handle: 'admin_a', roleLabel: 'admin (tenant_a)', tenantRef: 'tenant_a', privilege: 'admin' },
    { handle: 'member_a', roleLabel: 'member (tenant_a)', tenantRef: 'tenant_a', privilege: 'member' },
    { handle: 'member_b', roleLabel: 'member (tenant_b)', tenantRef: 'tenant_b', privilege: 'member' },
    { handle: 'dual_member', roleLabel: 'member (tenant_a, tenant_b)', tenantRef: 'tenant_a,tenant_b', privilege: 'member' },
  ]
  assert.ok(isSearchDiscoveryHop1Route('GET', '/v1/search'))
  assert.ok(isSearchDiscoveryHop1Route('GET', '/v1/search/tickets?q=x'))
  assert.ok(isSearchDiscoveryHop1Route('GET', '/api/search/docs'))
  assert.ok(isSearchDiscoveryHop1Route('GET', '/v2/facets'))
  assert.equal(isSearchDiscoveryHop1Route('GET', '/v1/tenants/{id}/search'), false)
  assert.equal(isSearchDiscoveryHop1Route('GET', '/v1/search/items/foreign-id-123'), false)
  assert.equal(isSearchDiscoveryHop1Route('GET', '/v1/search/3f2b9c1e-8a7d-4c2b-9e1f-0a1b2c3d4e5f'), false)
  assert.equal(isSearchDiscoveryHop1Route('POST', '/v1/search'), false)

  const peerStep = { title: 'Search discovery as member_b · GET /v1/search/tickets', hypothesis: 'Hop 1: member_b calls GET /v1/search/tickets?q=* to enumerate ticket IDs, then pivot.', category: 'broken-access-control' }
  const fixed = normalizeSearchHop1StepPersona(peerStep, personas)
  assert.notEqual(fixed, peerStep)
  assert.equal(fixed.title.includes('member_b'), false)
  assert.equal(fixed.hypothesis.includes('member_b'), false)
  assert.ok(fixed.title.includes('member_a') && fixed.hypothesis.includes('member_a'))
  assert.ok(fixed.hypothesis.includes('[search_hop1_persona=member_a]') && fixed.hypothesis.includes('single-tenant low-privilege'))
  assert.equal(fixed.category, 'broken-access-control', 'preserves extra step fields')
  assert.equal(normalizeSearchHop1StepPersona(fixed, personas), fixed, 'idempotent on already-normalized steps')

  const structured = { title: 'Search pivot', hypothesis: 'Enumerate via search then export.', chainHops: [{ hop: 1, method: 'GET', endpoint: '/v1/search', role: 'dual_member' }, { hop: 2, method: 'GET', endpoint: '/v1/exports/:id', role: 'dual_member' }] }
  const structuredFixed = normalizeSearchHop1StepPersona(structured, personas)
  assert.ok(structuredFixed.chainHops!.every(h => h.role === 'member_a'), 'multi-tenant hop roles rewritten to primary persona')

  const objectLevel = { title: 'Cross-tenant object read as member_b · GET /v1/search/items/foreign-id-123', hypothesis: 'member_b requests GET /v1/search/items/foreign-id-123 (object-level differential).' }
  assert.equal(normalizeSearchHop1StepPersona(objectLevel, personas), objectLevel, 'object-ID differential untouched')
  const tenantScoped = { title: 'Tenant search', hypothesis: 'member_b calls GET /v1/tenants/{id}/search for an object-level differential.' }
  assert.equal(normalizeSearchHop1StepPersona(tenantScoped, personas), tenantScoped)
  const nonSearch = { title: 'Order read as member_b', hypothesis: 'member_b GET /v1/orders/:id' }
  assert.equal(normalizeSearchHop1StepPersona(nonSearch, personas), nonSearch)
  const ownTenant = { title: 'Search as member_a', hypothesis: 'member_a GET /v1/search?q=x' }
  assert.equal(normalizeSearchHop1StepPersona(ownTenant, personas), ownTenant, 'primary persona steps unchanged')

  // Store-backed wrapper used on the live LLM planner ingestion path.
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, {
    seeds: [ORIGIN_API], tier: 2,
    personas: [
      { handle: 'member_a', roleLabel: 'member (tenant_a)', authKind: 'bearer', secret: 'test-token-member-a-0001' },
      { handle: 'member_b', roleLabel: 'member (tenant_b)', authKind: 'bearer', secret: 'test-token-member-b-0002' },
    ],
  })
  const [live] = normalizeSearchHop1PlannedSteps(storage, run, [peerStep])
  assert.equal(live!.hypothesis.includes('member_b'), false)
  assert.ok(live!.hypothesis.includes('[search_hop1_persona=member_a]'))
})

test('4: worker guardrails elevate to the highest-impact state-mutation terminal with readback', () => {
  for (const needle of ['highest-impact state-mutation chain', 'post-mutation readback', 'kovo_verify', 'intermediate GET', '200']) {
    assert.ok(STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE.includes(needle), `guidance mentions ${needle}`)
  }
  const prompt = JSON.parse(workerInvestigationPrompt({
    goal: 'Verify minted-capability authorization boundaries',
    step: { id: 'step-elev-1', title: 'Capability fan-out', hypothesis: 'Verify capability boundary', category: 'broken-access-control', skills: ['multihop-chains'] },
    origins: [ORIGIN_API], capabilityTier: 2, maxTurns: 10,
  })) as { explorationGuardrails?: { stateMutationTerminalElevation?: string } }
  assert.equal(prompt.explorationGuardrails?.stateMutationTerminalElevation, STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE)
})

test('5g: search Hop-1 normalization excludes sparse dual, secondary-tenant, privileged, bot, and revoked personas', () => {
  const personas = [
    { handle: 'dual_member', roleLabel: 'member', tenantRef: null, privilege: 'member' },
    { handle: 'admin_a', roleLabel: 'admin (tenant_a)', tenantRef: 'tenant_a', privilege: 'admin' },
    { handle: 'owner_a', roleLabel: 'owner (tenant_a)', tenantRef: 'tenant_a', privilege: 'owner' },
    { handle: 'bot_a', roleLabel: 'automation (tenant_a)', tenantRef: 'tenant_a', privilege: 'member' },
    { handle: 'revoked_a', roleLabel: 'member (tenant_a)', tenantRef: 'tenant_a', privilege: 'member' },
    { handle: 'member_b', roleLabel: 'member (tenant_b)', tenantRef: 'tenant_b', privilege: 'member' },
    { handle: 'member_a', roleLabel: 'member (tenant_a)', tenantRef: 'tenant_a', privilege: 'member' },
    { handle: 'viewer_a', roleLabel: 'viewer (tenant_a)', tenantRef: 'tenant_a', privilege: 'viewer' },
  ]
  const step = {
    title: 'Search discovery as dual_member and member_b · GET /v1/search',
    hypothesis: 'Hop 1: dual_member calls GET /v1/search?q=* ; member_b compares; admin_a and bot_a confirm.',
    chainHops: [{ hop: 1, method: 'GET', endpoint: '/v1/search', role: 'dual_member' }, { hop: 2, method: 'GET', endpoint: '/v1/exports/:id', role: 'member_b' }],
  }
  const fixed = normalizeSearchHop1StepPersona(step, personas)
  for (const h of ['dual_member', 'member_b', 'admin_a', 'bot_a']) {
    assert.equal(`${fixed.title} ${fixed.hypothesis} ${fixed.chainHops!.map(x => x.role).join(' ')}`.includes(h), false, `${h} rewritten`)
  }
  assert.ok(fixed.chainHops!.every(h => h.role === 'member_a'))
  assert.ok(fixed.hypothesis.includes('[search_hop1_persona=member_a]'))

  // Sparse metadata: no structured tenants anywhere — dual + `_b` handles still excluded.
  const sparse = [
    { handle: 'dual_member', roleLabel: 'member', tenantRef: null, privilege: 'member' },
    { handle: 'member_b', roleLabel: 'member', tenantRef: null, privilege: 'member' },
    { handle: 'viewer_a', roleLabel: 'viewer', tenantRef: null, privilege: 'viewer' },
  ]
  const sparseFixed = normalizeSearchHop1StepPersona(step, sparse)
  assert.ok(sparseFixed.chainHops!.every(h => h.role === 'viewer_a'))
  assert.equal(/dual_member|member_b/.test(`${sparseFixed.title} ${sparseFixed.hypothesis}`), false)
})
