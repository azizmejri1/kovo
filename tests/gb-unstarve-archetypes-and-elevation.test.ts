/**
 * Stream G2 — un-starved grey-box archetypes + dual-terminal capability fan-out, state-mutation
 * terminal elevation, and search Hop-1 persona discipline.
 *
 *  1. `maintainGreyBoxDispatchQueue` seeds route archetypes (priority 86) and capability fan-out
 *     (priority 88) every tick regardless of ready-queue depth / free slots / escalation, under
 *     idempotent per-run budgets (<= 4 archetype steps, <= 4 fan-out steps, 0 duplicate re-enqueues).
 *  2. `classifyRouteArchetypes` recognizes all 4 generic archetypes from standard route shapes.
 *  3. `normalizeSearchHop1StepPersona` rewrites secondary/peer-tenant persona references on search
 *     discovery Hop-1 steps while leaving object-ID differential steps untouched.
 *  4. Worker guardrails + fan-out hypotheses carry highest-impact state-mutation elevation guidance.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { WorldGraphDeclaredOperation } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { capGreyBoxRevokedStaleSteps, isRevokedStaleStep, maintainGreyBoxDispatchQueue } from '../src/server/orchestration/planner/greybox-coverage.ts'
import {
  buildCapabilityDualTerminalFanoutProposals,
  buildGenericRouteArchetypeProposals,
  classifyRouteArchetypes,
  classifyTerminalFamily,
  type FanoutDeclaredOperation,
  GREYBOX_ARCHETYPE_PRIORITY,
  GREYBOX_CAPABILITY_FANOUT_PRIORITY,
  isAuthoritativeFanoutOrArchetypeOp,
  isIdpOrAuthOrigin,
  enqueueGreyBoxCapabilityFanoutAndArchetypes,
  isSearchDiscoveryHop1Route,
  MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN,
  MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN,
  normalizeSearchHop1PlannedSteps,
  normalizeSearchHop1StepPersona,
  selectDualTerminalFanout,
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

test('1: archetypes (86) + capability fan-out (88) enqueue with a full ready queue and active escalation, bounded by idempotent per-run caps', async (t: TestContext) => {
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
  assert.equal(archetypes.length, MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN, '5 deduplicated archetype paths (4 archetype×origin groups) capped at 4')
  assert.equal(fanout.length, MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN, 'route-deduplicated fan-out across 5 eligible caps capped at 4')
  assert.ok(archetypes.every(s => s.priority === GREYBOX_ARCHETYPE_PRIORITY && s.priority === 86))
  assert.ok(fanout.every(s => s.priority === GREYBOX_CAPABILITY_FANOUT_PRIORITY && s.priority === 88))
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
      assert.equal(p.priority, 88)
      assert.ok(p.hypothesis.length <= 1200 && p.hypothesis.includes(STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE), 'elevation guidance survives the 1200-char hypothesis cap')
    }
  }
  const revoked = buildCapabilityDualTerminalFanoutProposals({ capabilities: [{ ...caps[0]!, temporalState: 'revoked' }], declaredOperations: ops, approvedOrigins: [ORIGIN_API], maxSteps: 2 })
  assert.equal(revoked.length, 0, 'revoked capabilities never fan out')
})

// ---------------------------------------------------------------------------
// Stream G3 — fan-out route dedup + domain terminals, archetype provenance/dedup,
// revoked-cap exemption, and search Hop-1 persona exclusion.
// ---------------------------------------------------------------------------

const ORIGIN_EDGE = 'https://edge.service.example.invalid'
const spec = (origin: string, method: string, pathTemplate: string, extra: Partial<FanoutDeclaredOperation> = {}): FanoutDeclaredOperation =>
  ({ ...op(origin, method, pathTemplate), specBacked: true, discoverySource: 'openapi', ...extra })
const ghost = (origin: string, method: string, pathTemplate: string, extra: Partial<FanoutDeclaredOperation> = {}): FanoutDeclaredOperation =>
  ({ ...op(origin, method, pathTemplate), specBacked: false, discoverySource: 'surface_probe', ...extra })
/** `(origin|METHOD|path)` keys of every bound route rendered into a proposal hypothesis. */
const routeKeysOf = (text: string) => [...text.matchAll(/\b(GET|HEAD|POST|PUT|PATCH|DELETE)\s+(https?:\/\/[^\s/]+)(\/[^\s,;)\]]*)/g)].map(m => `${m[2]}|${m[1]}|${m[3]}`)

test('5a: classifyTerminalFamily excludes auth/session/health infrastructure and covers business-domain mutations + document reads', () => {
  for (const [m, p] of [['POST', '/token'], ['POST', '/oauth/token'], ['POST', '/oauth2/token'], ['POST', '/v1/auth/refresh'], ['POST', '/login'],
    ['POST', '/sessions'], ['GET', '/health'], ['GET', '/.well-known/openid-configuration'], ['DELETE', '/v1/sessions/:id'], ['POST', '/v1/tokens']] as const) {
    assert.equal(classifyTerminalFamily(op(ORIGIN_ID, m, p)), null, `${m} ${p} is auth infrastructure`)
  }
  for (const p of ['/v1/orders', '/v1/transfers', '/v1/automations/:id/run', '/v1/workflows/:id', '/v1/runners', '/v1/users/:id/roles']) {
    assert.equal(classifyTerminalFamily(op(ORIGIN_API, 'POST', p)), 'mutation', `POST ${p} is a privileged mutation terminal`)
  }
  for (const p of ['/v1/documents/:id', '/v1/files/:id', '/v1/artifacts/:id', '/v1/contents/:id', '/v1/audit-logs']) {
    assert.equal(classifyTerminalFamily(op(ORIGIN_API, 'GET', p)), 'read_export', `GET ${p} is a read/export terminal`)
  }
})

test('5b: generic audit-log reads are only a fallback behind concrete export/download/secret/vault/document terminals', () => {
  const concrete = [op(ORIGIN_API, 'GET', '/v1/audit'), op(ORIGIN_API, 'GET', '/v1/audit-logs'), op(ORIGIN_API, 'GET', '/v1/vault/:id'), op(ORIGIN_API, 'GET', '/v1/documents/:id'), op(ORIGIN_API, 'GET', '/v1/downloads/:id')]
  const picked = selectDualTerminalFanout(concrete, { origin: ORIGIN_API, limit: 6 }).map(o => o.pathTemplate)
  assert.deepEqual(picked, ['/v1/documents/:id', '/v1/downloads/:id', '/v1/vault/:id'])
  const auditOnly = selectDualTerminalFanout([op(ORIGIN_API, 'GET', '/v1/audit'), op(ORIGIN_API, 'POST', '/v1/orders')], { origin: ORIGIN_API, limit: 4 })
  assert.deepEqual(auditOnly.map(o => o.pathTemplate), ['/v1/orders', '/v1/audit'], 'audit stays eligible when no concrete export exists')
})

test('5c: provenance gate keeps OpenAPI-backed / live routes and drops 404-only and unconfirmed probe routes', () => {
  assert.equal(isAuthoritativeFanoutOrArchetypeOp(op(ORIGIN_API, 'POST', '/v1/orders')), true, 'bare operation without provenance stays eligible')
  assert.equal(isAuthoritativeFanoutOrArchetypeOp(spec(ORIGIN_API, 'POST', '/v1/orders')), true)
  assert.equal(isAuthoritativeFanoutOrArchetypeOp(ghost(ORIGIN_API, 'POST', '/v1/orders')), false)
  assert.equal(isAuthoritativeFanoutOrArchetypeOp(ghost(ORIGIN_API, 'POST', '/v1/orders', { observedStatuses: [403] })), true, 'live non-404 response confirms a probe route')
  assert.equal(isAuthoritativeFanoutOrArchetypeOp(spec(ORIGIN_API, 'POST', '/v1/orders', { observedStatuses: [404, 404] })), false, '404-only routes are skipped even when declared')
  assert.equal(isAuthoritativeFanoutOrArchetypeOp(op(ORIGIN_API, 'GET', '/v1/x', { discoverySource: 'spa_crawl' } as Partial<FanoutDeclaredOperation>)), false)
  assert.equal(isIdpOrAuthOrigin(ORIGIN_ID, []), true, 'IdP-style hostname')
  const authOnly = 'https://gateway.service.example.invalid'
  const graph = [op(authOnly, 'POST', '/oauth/token'), op(authOnly, 'GET', '/oauth/authorize'), op(ORIGIN_API, 'POST', '/v1/orders')]
  assert.equal(isIdpOrAuthOrigin(authOnly, graph), true, 'auth-only origin beside a domain origin')
  assert.equal(isIdpOrAuthOrigin(ORIGIN_API, graph), false)
})

test('5d: IdP-minted capability fans out to domain API terminals, skips ghost routes, and never repeats a route across capabilities or ticks', () => {
  const ops: FanoutDeclaredOperation[] = [
    spec(ORIGIN_ID, 'POST', '/oauth/token'), spec(ORIGIN_ID, 'POST', '/v1/users/:id/roles'), spec(ORIGIN_ID, 'GET', '/v1/audit'),
    spec(ORIGIN_API, 'POST', '/v1/orders'), spec(ORIGIN_API, 'POST', '/v1/transfers'), spec(ORIGIN_API, 'PATCH', '/v1/billing/settings'),
    spec(ORIGIN_API, 'POST', '/v1/automations/:id/run'), ghost(ORIGIN_API, 'POST', '/v1/payouts'), spec(ORIGIN_API, 'POST', '/v1/refunds/:id/approve', { observedStatuses: [404] }),
    spec(ORIGIN_API, 'GET', '/v1/exports/:id'), spec(ORIGIN_API, 'GET', '/v1/documents/:id'), spec(ORIGIN_API, 'GET', '/v1/invoices'),
    ghost(ORIGIN_API, 'GET', '/v1/files/:id', { observedStatuses: [200] }), spec(ORIGIN_API, 'GET', '/v1/reports'), ghost(ORIGIN_API, 'GET', '/v1/vaults'),
  ]
  const first = selectDualTerminalFanout(ops, { origin: ORIGIN_ID, limit: 6 })
  assert.ok(first.slice(0, 2).every(o => o.origin === ORIGIN_API), 'IdP-minted capability targets domain API terminals first')
  assert.equal(first.some(o => /\/(?:payouts|refunds|vaults|oauth)/.test(o.pathTemplate)), false, 'ghost / 404-only / auth routes never selected')
  // Domain-minted capability keeps its own origin first.
  assert.equal(selectDualTerminalFanout(ops, { origin: ORIGIN_API, limit: 2 })[0]!.origin, ORIGIN_API)

  const caps = ['a', 'b', 'c'].map(id => ({ capId: `cap:hop_1:${id}`, kind: 'identity_session', serviceOrigin: ORIGIN_ID, provenance: 'derived_hop' }))
  const tick1 = buildCapabilityDualTerminalFanoutProposals({ capabilities: caps, declaredOperations: ops, approvedOrigins: [ORIGIN_ID, ORIGIN_API], maxSteps: MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN })
  assert.equal(MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN, 4)
  assert.equal(GREYBOX_CAPABILITY_FANOUT_PRIORITY, 88)
  assert.equal(tick1.length, 4)
  assert.ok(tick1.every(p => p.priority === 88))
  const keys1 = tick1.flatMap(p => routeKeysOf(p.hypothesis))
  assert.equal(new Set(keys1).size, keys1.length, 'no two fan-out steps target the same (origin, method, path)')
  assert.ok(tick1.slice(0, 2).every(p => p.title.includes(new URL(ORIGIN_API).host) && p.origins[0] === ORIGIN_API), 'title + origins lead with the domain API terminal origin')
  assert.ok(tick1.every(p => p.origins.includes(ORIGIN_ID)), 'minting origin stays in scope for the capability hop')
  assert.equal(keys1.some(k => /payouts|refunds|vaults|oauth/.test(k)), false)

  // Next tick: a late capability plus a new route — only the unclaimed route is planned.
  const tick2 = buildCapabilityDualTerminalFanoutProposals({
    capabilities: [...caps, { capId: 'cap:hop_2:d', kind: 'scoped_token', serviceOrigin: ORIGIN_ID, provenance: 'derived_hop' }],
    declaredOperations: [...ops, spec(ORIGIN_API, 'POST', '/v1/workflows/:id')], approvedOrigins: [ORIGIN_ID, ORIGIN_API], existingSteps: tick1, maxSteps: 4,
  })
  const keys2 = tick2.flatMap(p => routeKeysOf(p.hypothesis))
  assert.equal(keys2.some(k => keys1.includes(k)), false, 'routes claimed by earlier ticks are never re-planned')
  assert.ok(keys2.includes(`${ORIGIN_API}|POST|/v1/workflows/:id`))
})

test('5e: route archetypes skip ghost / 404-only routes, exclude invite onboarding, dedupe paths across origins, and cap at 4 (priority 86)', () => {
  for (const p of ['/invites/redeem', '/v1/invites/redeem', '/invites/resolve', '/v1/invites/resolve']) {
    assert.equal(classifyRouteArchetypes(op(ORIGIN_API, 'POST', p, { bodyKeys: ['quantity'] })).includes('state_transition'), false, `POST ${p} is invite onboarding`)
  }
  const ops: FanoutDeclaredOperation[] = [
    spec(ORIGIN_ID, 'GET', '/v1/events', { eventStream: true }), spec(ORIGIN_API, 'GET', '/v1/events', { eventStream: true, observedStatuses: [200] }),
    spec(ORIGIN_EDGE, 'GET', '/v2/stream'),
    spec(ORIGIN_API, 'GET', '/oauth/authorize', { params: ['redirect_uri'] }), spec(ORIGIN_ID, 'GET', '/oauth/authorize', { params: ['redirect_uri'] }),
    spec(ORIGIN_ID, 'POST', '/v1/orders', { bodyKeys: ['quantity'] }), spec(ORIGIN_API, 'POST', '/v1/orders', { bodyKeys: ['quantity'] }),
    spec(ORIGIN_API, 'POST', '/v1/invites/redeem'), ghost(ORIGIN_API, 'POST', '/v1/transfers'), spec(ORIGIN_API, 'POST', '/v1/refunds', { observedStatuses: [404] }),
    ghost(ORIGIN_API, 'GET', '/v1/search'), spec(ORIGIN_ID, 'GET', '/v1/search', { observedStatuses: [404] }), spec(ORIGIN_API, 'GET', '/v1/catalog/search'),
  ]
  const approvedOrigins = [ORIGIN_API, ORIGIN_ID, ORIGIN_EDGE]
  assert.equal(MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN, 4)
  assert.equal(GREYBOX_ARCHETYPE_PRIORITY, 86)
  const proposals = buildGenericRouteArchetypeProposals({ declaredOperations: ops, approvedOrigins })
  assert.equal(proposals.length, 4, '5 deduplicated (archetype, origin) groups capped at 4')
  assert.deepEqual(proposals.map(p => p.archetype), ['event_stream', 'auth_redirect', 'state_transition', 'search_facet'])
  assert.ok(proposals.every(p => p.priority === 86))
  const byArch = Object.fromEntries(proposals.map(p => [p.archetype!, p]))
  assert.deepEqual(byArch.event_stream!.origins, [ORIGIN_API], 'event stream planned on the live domain origin')
  assert.deepEqual(byArch.auth_redirect!.origins, [ORIGIN_ID], 'auth redirect planned on the IdP origin')
  assert.deepEqual(byArch.state_transition!.origins, [ORIGIN_API], 'state transition planned on the domain origin')
  assert.deepEqual(routeKeysOf(byArch.state_transition!.hypothesis), [`${ORIGIN_API}|POST|/v1/orders`], 'no invite / ghost / 404-only routes')
  assert.deepEqual(routeKeysOf(byArch.search_facet!.hypothesis), [`${ORIGIN_API}|GET|/v1/catalog/search`])
  const paths = proposals.flatMap(p => routeKeysOf(p.hypothesis).map(k => `${p.archetype}|${k.split('|')[2]}`))
  assert.equal(new Set(paths).size, paths.length, 'each (archetype, path) planned once across origins')

  // Idempotent across ticks: the remaining edge event-stream group is planned; already-planned paths never repeat.
  const tick2 = buildGenericRouteArchetypeProposals({ declaredOperations: ops, approvedOrigins, existingSteps: proposals })
  assert.equal(tick2.length, 1)
  assert.deepEqual(routeKeysOf(tick2[0]!.hypothesis), [`${ORIGIN_EDGE}|GET|/v2/stream`])
  const existingOtherOrigin = [{ title: 'x', hypothesis: `[gb_archetype:state_transition:${new URL(ORIGIN_ID).host}] Discovered route(s): POST ${ORIGIN_ID}/v1/orders [auth=bearer].` }]
  const skip = buildGenericRouteArchetypeProposals({ declaredOperations: ops, approvedOrigins, existingSteps: existingOtherOrigin })
  assert.equal(skip.some(p => p.archetype === 'state_transition'), false, 'path already planned on another origin is not re-planned')
})

test('5f: capGreyBoxRevokedStaleSteps never cancels archetype / capability fan-out steps even with a full revoked cap', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const add = (title: string, hypothesis: string, priority: number) => storage.addChainStep(run, {
    title, hypothesis, category: 'broken-access-control', priority, targetAssetIds: [asset.id], skills: ['multihop-chains'], sourceOrigins: [asset.origin],
  })
  const plain = [0, 1, 2].map(i => add(`Revoked stale credential check #${i}`, `Test revoked_a stale token reuse on GET /v1/items/${i}.`, 70 + i))
  const archetype = add('Grey-box event-stream session lifecycle', `[gb_archetype:event_stream:${new URL(ORIGIN_API).host}] Compare active vs revoked token and stale session subscriptions.`, 50)
  const fanout = add('Capability fan-out (read/export)', '[cap_fanout:cap:hop_1:x:read_export] Replay the revoked token and expired session against the export terminal.', 50)
  assert.equal(isRevokedStaleStep(archetype), false)
  assert.equal(isRevokedStaleStep(fanout), false)
  const res = capGreyBoxRevokedStaleSteps(storage, run, { maxRevokedSteps: 1, hasLlmProfile: true, sourceMounted: false })
  assert.equal(res.canceledStepIds.length, 2, 'excess plain revoked/stale steps are still capped')
  assert.equal(res.canceledStepIds.some(id => id === archetype.id || id === fanout.id), false)
  const all = storage.listChainSteps(run.id, run.goalRevision)
  assert.ok([archetype.id, fanout.id].every(id => all.find(s => s.id === id)!.status !== 'canceled'))
  assert.ok(plain.some(s => all.find(x => x.id === s.id)!.status !== 'canceled'))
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

test('5h: store-backed enqueue enriches provenance — probe routes need a live non-404 exchange before they become fan-out targets', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_ID], tier: 2 })
  storage.upsertProjectSpecRaw(run.projectId, {
    name: 'api.json', kind: 'openapi', origin: ORIGIN_API,
    content: JSON.stringify({ openapi: '3.0.3', components: { securitySchemes: { jwt: { type: 'http', scheme: 'bearer' } } }, paths: { '/v1/orders': { post: { security: [{ jwt: [] }] } } } }),
  })
  for (const [method, pathTemplate] of [['POST', '/v1/transfers'], ['GET', '/v1/exports/{id}'], ['POST', '/v1/payouts']] as const) {
    storage.upsertEndpoint({ runId: run.id, scopeRevision: run.scopeRevision, origin: ORIGIN_API, method, pathTemplate, source: 'surface_probe', riskScore: 80 })
  }
  const asset = run.candidates.find(c => run.approved.includes(c.id) && c.origin === ORIGIN_API)!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Grey-box worker', 'Route provenance')
  const exBase = { runId: run.id, assignmentId: worker.id, scopeRevision: run.scopeRevision, origin: ORIGIN_API, finalOrigin: ORIGIN_API, redirectOrigins: [] as string[], mediaType: 'application/json', reqHeaders: {}, respHeaders: {}, durationMs: 5, body: '{}' }
  storage.recordExchange({ ...exBase, method: 'GET', pathAndQuery: '/v1/exports/42?format=csv', status: 200 })
  storage.recordExchange({ ...exBase, method: 'POST', pathAndQuery: '/v1/payouts', status: 404 })
  storage.capabilityLedger(run.id).addCapability({
    capId: 'cap:hop_1:idp', kind: 'identity_session', surface: 'http', serviceOrigin: ORIGIN_ID, tenantScope: 'tenant_a', actorPersona: 'member_a', artifactDigest: 'c'.repeat(64), provenance: 'derived_hop',
  })
  const created = enqueueGreyBoxCapabilityFanoutAndArchetypes(storage, run)
  const fanout = created.filter(s => FANOUT_TAG_RE.test(s.hypothesis))
  const text = fanout.map(s => s.hypothesis).join('\n')
  assert.ok(text.includes(`POST ${ORIGIN_API}/v1/orders`), 'OpenAPI-backed domain mutation targeted from an IdP-minted capability')
  assert.ok(/GET https:\/\/api\.service\.example\.invalid\/v1\/exports\//.test(text), 'probe route with a live 200 exchange targeted')
  assert.equal(/\/v1\/(?:transfers|payouts)/.test(text), false, 'unconfirmed / 404-only probe routes never targeted')
  assert.ok(fanout.every(s => s.sourceOrigins[0] === ORIGIN_API), 'worker targets the domain API origin first')
})
