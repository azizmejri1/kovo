/**
 * Stream G2 — un-starved grey-box archetypes + dual-terminal capability fan-out, state-mutation
 * terminal elevation, and search Hop-1 persona discipline.
 *
 *  1. `maintainGreyBoxDispatchQueue` seeds route archetypes (priority 92) and capability fan-out
 *     (priority 94) every tick regardless of ready-queue depth / free slots / escalation, under
 *     idempotent per-run budgets (<= 6 archetype steps, <= 8 fan-out steps, 0 duplicate re-enqueues).
 *  2. `classifyRouteArchetypes` recognizes all 4 generic archetypes from standard route shapes.
 *  3. `normalizeSearchHop1StepPersona` rewrites secondary/peer-tenant persona references on search
 *     discovery Hop-1 steps while leaving object-ID differential steps untouched.
 *  4. Worker guardrails + fan-out hypotheses carry highest-impact state-mutation elevation guidance.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { WorldGraphDeclaredOperation } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { maintainGreyBoxDispatchQueue } from '../src/server/orchestration/planner/greybox-coverage.ts'
import {
  buildCapabilityDualTerminalFanoutProposals,
  classifyRouteArchetypes,
  GREYBOX_ARCHETYPE_PRIORITY,
  GREYBOX_CAPABILITY_FANOUT_PRIORITY,
  isSearchDiscoveryHop1Route,
  MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN,
  MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN,
  normalizeSearchHop1PlannedSteps,
  normalizeSearchHop1StepPersona,
} from '../src/server/orchestration/planner/greybox-fanout-archetypes.ts'
import { STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE, workerInvestigationPrompt } from '../src/server/runtime/agent/agent-prompts.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN_API = 'https://api.service.example.invalid'
const ORIGIN_ID = 'https://id.service.example.invalid'
const ARCHETYPE_TAG_RE = /\[gb_archetype:/
const FANOUT_TAG_RE = /\[cap_fanout:/

const op = (origin: string, method: string, pathTemplate: string, extra: Partial<WorldGraphDeclaredOperation> = {}): WorldGraphDeclaredOperation =>
  ({ origin, method, pathTemplate, authScheme: 'bearer', ...extra })

function seedSpecs(storage: ReturnType<typeof makeStore>['storage'], projectId: string) {
  const stream = { get: { security: [{ jwt: [] }], responses: { '200': { description: 'sse', content: { 'text/event-stream': {} } } } } }
  const redirect = { get: { parameters: [{ name: 'redirect_uri', in: 'query' }, { name: 'next', in: 'query' }] } }
  const search = { get: { security: [{ jwt: [] }], parameters: [{ name: 'q', in: 'query' }] } }
  const body = (props: Record<string, unknown>) => ({ security: [{ jwt: [] }], requestBody: { content: { 'application/json': { schema: { type: 'object', properties: props } } } } })
  for (const origin of [ORIGIN_API, ORIGIN_ID]) {
    storage.upsertProjectSpecRaw(projectId, {
      name: `${new URL(origin).hostname}.json`, kind: 'openapi', origin,
      content: JSON.stringify({
        openapi: '3.0.3',
        components: { securitySchemes: { jwt: { type: 'http', scheme: 'bearer' } } },
        paths: {
          '/v1/events': stream,
          '/oauth/authorize': redirect,
          '/v1/orders': { post: body({ quantity: { type: 'integer' } }) },
          '/v1/search': search,
          '/v1/payouts/{id}/approve': { post: body({ approved: { type: 'boolean' } }) },
          '/v1/exports/{id}': { get: { security: [{ jwt: [] }] } },
          '/v1/invoices': { get: { security: [{ jwt: [] }] } },
          '/v1/invites/resolve': { post: { security: [] } },
        },
      }),
    })
  }
}

/** Confirmed read-only minted-capability finding so the tick's priority-95 escalation fires (escalated.length > 0). */
function seedReadOnlyMintedFinding(storage: ReturnType<typeof makeStore>['storage'], run: Parameters<typeof maintainGreyBoxDispatchQueue>[1]) {
  const asset = run.candidates.find(c => run.approved.includes(c.id) && c.origin === ORIGIN_API)!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Grey-box worker', 'Verify invite chain')
  const composite = {
    chainId: 'chain-ro-unstarve', terminalVulnClass: 'cross_tenant_data_exposure', replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'hop-1', surface: 'http', target: { origin: ORIGIN_API, method: 'POST', pathAndQuery: '/v1/invites/resolve' }, exchangeIds: ['ex-1'], claimedDelta: 'Minted bearer', producedCapabilities: ['cap:hop_1:minted'], consumedCapabilities: [] },
      { hopId: 'hop-2', surface: 'http', target: { origin: ORIGIN_API, method: 'GET', pathAndQuery: '/v1/invoices' }, exchangeIds: ['ex-2'], claimedDelta: 'Read invoices', producedCapabilities: [], consumedCapabilities: ['cap:hop_1:minted'] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop-1', toHopId: 'hop-2', capabilityHandle: 'cap:hop_1:minted' }],
    terminalImpact: { terminalHopId: 'hop-2', claimedImpact: 'Unauthorized read', preChainControlExchangeIds: ['ex-ctrl'], postChainReadbackExchangeIds: ['ex-2'] },
  }
  const findingId = 'finding-ro-unstarve'
  const spec = storage.createReplaySpec(
    run, worker, findingId,
    {
      version: 1, origin: ORIGIN_API, title: 'replay-ro', category: 'broken-access-control', cwe: 'CWE-863', severity: 'high',
      severityRationale: 'Minted token crosses tenant boundary.', impact: 'Unauthorized tenant access.', remediation: 'Enforce scope checks.',
      class: 'access_control_differential', steps: [{ id: 's1', method: 'GET', url: `${ORIGIN_API}/v1/invoices` }], expect: { status: [200] },
    } as unknown as Parameters<typeof storage.createReplaySpec>[3],
    [ORIGIN_API],
    { verifiedInline: true, lastVerificationDiff: { verdict: 'confirmed', summary: 'Confirmed', expected: { status: 403 }, observed: { status: 200 }, stepDiffs: [] } as unknown as NonNullable<Parameters<typeof storage.createReplaySpec>[5]>['lastVerificationDiff'] },
  )
  storage.setReplaySpecProof(run.id, spec.id, {
    replaySpecId: spec.id, findingId, verdict: 'confirmed', runtime: 'ts', scriptSha256: 'd'.repeat(64), artifactId: 'art-unstarve', createdAt: Date.now(), compositeReceipt: composite,
  } as unknown as Parameters<typeof storage.setReplaySpecProof>[2])
  storage.upsertChainFinding(
    run, asset.id,
    {
      id: findingId, checkId: 'chain', caseId: 'ro-unstarve-1', origin: ORIGIN_API, category: 'broken-access-control', severity: 'high', status: 'confirmed',
      title: 'Invite resolve mints token reading invoices', summary: '2-hop read-only proof.', reason: 'Confirmed read-only composite proof.',
      remediation: 'Restrict invite scope.', cwe: 'CWE-863', evidenceIds: [], scopeRevision: run.scopeRevision, evidence: { compositeReceipt: composite },
    } as unknown as Parameters<typeof storage.upsertChainFinding>[2],
    spec.id, [ORIGIN_API], { verificationClass: 'runtime_confirmed' },
  )
}

test('1: archetypes (92) + capability fan-out (94) enqueue with a full ready queue and active escalation, bounded by idempotent per-run caps', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_ID], tier: 2 })
  seedSpecs(storage, run.projectId)
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  for (let i = 0; i < 15; i += 1) {
    storage.addChainStep(run, {
      title: `Queued exploratory step #${i}`, hypothesis: `Explore queued surface ${i}`, category: 'broken-access-control',
      priority: 60, targetAssetIds: [asset.id], skills: ['multihop-chains'], sourceOrigins: [asset.origin],
    })
  }
  seedReadOnlyMintedFinding(storage, run)
  const ledger = storage.capabilityLedger(run.id)
  const kinds = ['identity_session', 'scoped_token', 'signing_material', 'identity_session', 'scoped_token'] as const
  kinds.forEach((kind, i) => ledger.addCapability({
    capId: `cap:hop_1:minted_${i}`, kind, surface: 'http', serviceOrigin: ORIGIN_API, tenantScope: 'tenant_a',
    actorPersona: 'member_a', artifactDigest: String(i).repeat(64).slice(0, 64), provenance: 'derived_hop',
  }))
  // Ineligible: attacker seed + static analysis never fan out.
  ledger.addCapability({ capId: 'cap:hop_0:seed', kind: 'identity_session', surface: 'http', serviceOrigin: ORIGIN_API, tenantScope: 'tenant_a', actorPersona: 'member_a', artifactDigest: 'e'.repeat(64), provenance: 'attacker_seed' })
  ledger.addCapability({ capId: 'cap:hop_0:static', kind: 'signing_material', surface: 'http', serviceOrigin: ORIGIN_API, tenantScope: 'tenant_a', actorPersona: 'member_a', artifactDigest: 'f'.repeat(64), provenance: 'static_analysis' })

  const readyBefore = storage.listChainSteps(run.id, run.goalRevision).filter(s => s.status === 'ready').length
  assert.equal(readyBefore, 15, 'ready queue is full (freeSlots = 6 - 0 - 15 <= 0)')

  // 0% effect under --no-llm / tier 0 / white-box.
  for (const opts of [{ noLlm: true }, { capabilityTier: 0 }, { sourceMounted: true }]) {
    assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { ...opts, hasLlmProfile: true, concurrency: 6, activeAssignments: 0 }), [])
  }

  const created = maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 0, sourceMounted: false, hasLlmProfile: true })
  const escalated = created.filter(s => s.hypothesis.includes('[mint_escalation:'))
  const archetypes = created.filter(s => ARCHETYPE_TAG_RE.test(s.hypothesis))
  const fanout = created.filter(s => FANOUT_TAG_RE.test(s.hypothesis))
  assert.ok(escalated.length > 0, 'priority-95 escalation still fires on the same tick')
  assert.equal(archetypes.length, MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN, '8 archetype×origin groups capped at 6')
  assert.equal(fanout.length, MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN, '5 eligible caps × 2 terminals capped at 8')
  assert.ok(archetypes.every(s => s.priority === GREYBOX_ARCHETYPE_PRIORITY && s.priority === 92))
  assert.ok(fanout.every(s => s.priority === GREYBOX_CAPABILITY_FANOUT_PRIORITY && s.priority === 94))
  assert.equal(new Set(archetypes.map(s => /\[gb_archetype:([a-z_]+):/.exec(s.hypothesis)![1])).size, 4, 'round-robin covers all 4 archetypes before a second origin')
  assert.ok(fanout.some(s => s.hypothesis.includes(':mutation]')) && fanout.some(s => s.hypothesis.includes(':read_export]')))
  assert.equal(fanout.some(s => /cap:hop_0:(?:seed|static)/.test(s.hypothesis)), false, 'seed / static-analysis capabilities never fan out')
  assert.ok(fanout.every(s => s.hypothesis.includes(STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE)), 'fan-out hypotheses carry state-mutation elevation guidance')

  // Idempotent: subsequent ticks enqueue 0 duplicates, even after steps are canceled/completed or a new capability arrives.
  assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 0, sourceMounted: false, hasLlmProfile: true }), [])
  storage.updateChainStep(archetypes[0]!.id, { status: 'canceled' })
  storage.updateChainStep(fanout[0]!.id, { status: 'complete' })
  ledger.addCapability({ capId: 'cap:hop_2:late', kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_API, tenantScope: 'tenant_a', actorPersona: 'member_a', artifactDigest: '9'.repeat(64), provenance: 'derived_hop' })
  assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 0, sourceMounted: false, hasLlmProfile: true }), [])
  const all = storage.listChainSteps(run.id, run.goalRevision)
  assert.equal(all.filter(s => ARCHETYPE_TAG_RE.test(s.hypothesis)).length, MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN)
  assert.equal(all.filter(s => FANOUT_TAG_RE.test(s.hypothesis)).length, MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN)
})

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

test('4: worker guardrails + capability fan-out hypotheses elevate to the highest-impact state-mutation terminal with readback', () => {
  for (const needle of ['highest-impact state-mutation chain', 'post-mutation readback', 'kovo_verify', 'intermediate GET', '200']) {
    assert.ok(STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE.includes(needle), `guidance mentions ${needle}`)
  }
  const prompt = JSON.parse(workerInvestigationPrompt({
    goal: 'Verify minted-capability authorization boundaries',
    step: { id: 'step-elev-1', title: 'Capability fan-out', hypothesis: 'Verify capability boundary', category: 'broken-access-control', skills: ['multihop-chains'] },
    origins: [ORIGIN_API], capabilityTier: 2, maxTurns: 10,
  })) as { explorationGuardrails?: { stateMutationTerminalElevation?: string } }
  assert.equal(prompt.explorationGuardrails?.stateMutationTerminalElevation, STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE)

  const ops = [op(ORIGIN_API, 'POST', '/v1/payouts/:id/approve'), op(ORIGIN_API, 'GET', '/v1/exports/:id'), op(ORIGIN_API, 'PATCH', '/v1/users/:id/roles'), op(ORIGIN_API, 'GET', '/v1/invoices/:id')]
  const caps = [{ capId: 'cap:hop_1:delegation', kind: 'signing_material', serviceOrigin: ORIGIN_API, provenance: 'derived_hop' }]
  for (const maxSteps of [1, 2]) {
    const proposals = buildCapabilityDualTerminalFanoutProposals({ capabilities: caps, declaredOperations: ops, approvedOrigins: [ORIGIN_API], maxSteps })
    assert.ok(proposals.length >= 1)
    for (const p of proposals) {
      assert.equal(p.priority, 94)
      assert.ok(p.hypothesis.length <= 1200 && p.hypothesis.includes(STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE), 'elevation guidance survives the 1200-char hypothesis cap')
    }
  }
  const revoked = buildCapabilityDualTerminalFanoutProposals({ capabilities: [{ ...caps[0]!, temporalState: 'revoked' }], declaredOperations: ops, approvedOrigins: [ORIGIN_API], maxSteps: 2 })
  assert.equal(revoked.length, 0, 'revoked capabilities never fan out')
})
