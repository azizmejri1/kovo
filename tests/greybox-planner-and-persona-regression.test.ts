/**
 * Grey-box planner, World Graph, and persona-selection regression suite.
 *
 * Consolidates the former per-fix grey-box files (search-persona pinning, bearer/HMAC dossier
 * guidance, dynamic step budgets and BOLA filtering, multi-hop chain hypotheses, per-origin quota
 * fairness, recall personas and preflight, World Graph planner serialization and replanning) and the
 * persona privilege ladder spine. Each former file lives in its own `describe` block with its original
 * cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { validateCallerHeaders } from '../src/server/boundary/transport/request-admission.ts'
import { CapabilityLedger } from '../src/server/capability-ledger.ts'
import type { AddCapabilityInput } from '../src/server/capability-ledger.ts'
import { personaPicks } from '../src/server/discovery/detectors/deterministic-engine.ts'
import type { EnginePersona } from '../src/server/discovery/detectors/deterministic-engine.ts'
import {
  declaredOperationResourcePrefix,
  selectBalancedDeclaredOperations,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import {
  buildWorldGraphSnapshot,
  collectOpenChainHypotheses,
  GREY_BOX_WORLD_GRAPH_BYTE_BUDGET,
  groupPrefix,
  rankCapabilitiesForPlanner,
  serializeWorldGraph,
} from '../src/server/discovery/graph/world-graph.ts'
import type {
  WorldGraphCapability,
  WorldGraphDeclaredOperation,
  WorldGraphExchangeInput,
  WorldGraphSnapshot,
} from '../src/server/discovery/graph/world-graph.ts'
import {
  collectGreyBoxBehavioralDossier,
  compactBehavioralDossierForPrompt,
} from '../src/server/discovery/providers/greybox-behavioral-dossier.ts'
import type { GreyBoxBehavioralDossier } from '../src/server/discovery/providers/greybox-behavioral-dossier.ts'
import { scoreEndpointRisk } from '../src/server/discovery/providers/phase0-recon.ts'
import {
  extractSiblingVerbCandidates,
  probeSiblingVerbCandidates,
} from '../src/server/discovery/providers/phase0-sibling-verbs.ts'
import { computeDynamicStepBudget } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { sortPersonasLowPrivFirst } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import {
  buildGreyBoxOperationPersonaCoverage,
  MODE_A_COMPOSITE_PROOF_DIRECTIVE,
} from '../src/server/orchestration/planner/greybox-coverage.ts'
import {
  buildGreyBoxMultiHopProofObligation,
  formatCanonicalChainHops,
  hasAlnumBoundaryToken,
  PURE_DISCOVERY_COLLECTION_RE,
  selectGreyBoxChainPersonas,
} from '../src/server/orchestration/planner/greybox-multihop.ts'
import { derivePersonaTenancy, isMultiTenantTenancy } from '../src/server/orchestration/planner/persona-tenancy.ts'
import {
  classifyPersonaMetadata,
  isDefaultLowPrivPersona,
  rankPersonasLowestPrivFirst,
  sortPersonasLowestPrivFirst,
} from '../src/server/persona-privilege.ts'
import type { Fact } from '../src/server/store.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

// Consolidated from tests/fix-gb-28ms-cancel-and-search-persona.test.ts.
describe('grey-box search-persona pinning and 28ms cancel', () => {
  const PERSONAS = [
    { handle: 'member_a', roleLabel: 'member (org_a)', tenantRef: 'org_a', privilege: 'member' },
    { handle: 'viewer_a', roleLabel: 'viewer (org_a)', tenantRef: 'org_a', privilege: 'viewer' },
    { handle: 'member_b', roleLabel: 'member (org_b)', tenantRef: 'org_b', privilege: 'member' },
    { handle: 'viewer_b', roleLabel: 'viewer (org_b)', tenantRef: 'org_b', privilege: 'viewer' },
    { handle: 'dual_member', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null },
  ]
  const ATTACKER_SIDE = new Set(['member_a', 'viewer_a'])
  const LEAKY = new Set(['member_b', 'viewer_b', 'dual_member'])
  const SEARCH_TERMINAL = 'The terminal is cross-tenant webhook delivery leakage of delivery secrets for a project owned by member_b.'

  function chainFact(endpoint: string): Fact {
    return { id: 'fact-chain', kind: 'note', summary: 'Chain hypothesis', data: { subkind: 'chain_hypothesis', chainHops: [{ hop: 1, method: 'GET', endpoint }, { hop: 2, method: 'GET', endpoint: '/v1/projects/:id/webhooks/deliveries' }] } } as unknown as Fact
  }

  function assertAttackerSide(sel: { controlPersona?: { handle: string }; variantPersona?: { handle: string } }, label: string, allowUndefinedVariant = true) {
    assert.ok(sel.controlPersona && ATTACKER_SIDE.has(sel.controlPersona.handle), `${label}: control attacker-side (got ${sel.controlPersona?.handle})`)
    if (sel.variantPersona) assert.ok(ATTACKER_SIDE.has(sel.variantPersona.handle), `${label}: variant attacker-side (got ${sel.variantPersona.handle})`)
    else assert.ok(allowUndefinedVariant, `${label}: variant expected`)
    for (const p of [sel.controlPersona, sel.variantPersona]) assert.equal(Boolean(p && LEAKY.has(p.handle)), false, `${label}: never peer/multi-tenant`)
  }

  test('Fix 2a: search/index Hop 1 cross-tenant chains stay on attacker-side primary-tenant personas (no member_b/viewer_b/dual_member leak)', () => {
    const cases = [
      { label: 'search slash', title: 'Search-index project harvest to webhook delivery secret exposure', hypothesis: `A primary standard member uses Hop 1 (GET /v1/search/projects) to harvest project IDs -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL} ${MODE_A_COMPOSITE_PROOF_DIRECTIVE}` },
      { label: 'index slash', title: 'Project index harvest to webhook delivery exposure', hypothesis: `Hop 1 (GET /v1/index/projects) -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL}` },
      { label: 'search-index prose', title: 'Search-index project harvest to webhook delivery secret exposure', hypothesis: `A primary standard member uses project search as the first hop to harvest project IDs and webhook templates. ${SEARCH_TERMINAL}` },
    ]
    for (const c of cases) {
      for (const variantHints of [undefined, ['member_b', 'dual_member'], ['viewer_b']]) {
        const sel = selectGreyBoxChainPersonas({ personas: PERSONAS, step: { title: c.title, hypothesis: c.hypothesis, category: 'broken-access-control', skills: ['multihop-chains'] }, variantHints, capabilityTier: 2 })
        assertAttackerSide(sel, `${c.label} hints=${variantHints?.join(',') ?? 'none'}`, false)
      }
    }
    // Structured chainHops[0].endpoint via the parent chain_hypothesis fact.
    const factSel = selectGreyBoxChainPersonas({
      personas: PERSONAS,
      step: { title: 'Project harvest to webhook delivery exposure', hypothesis: `Harvest project IDs then read deliveries. ${SEARCH_TERMINAL}`, category: 'broken-access-control', skills: ['multihop-chains', 'bola-idor-race'] },
      parentFacts: [chainFact('/v1/search/projects')], variantHints: ['member_b'], capabilityTier: 2,
    })
    assertAttackerSide(factSel, 'chainHops fact', false)
  })

  test('Fix 2b: search Hop 1 with only one primary-tenant persona returns an undefined variant instead of a peer-tenant/multi-tenant leak', () => {
    // org_a (member_a + dual_member) ties org_b (member_b + dual_member); first-configured org_a stays primary.
    const personas = PERSONAS.filter(p => p.handle !== 'viewer_a' && p.handle !== 'viewer_b')
    const sel = selectGreyBoxChainPersonas({
      personas,
      step: { title: 'Search-index project harvest to webhook delivery secret exposure', hypothesis: `Hop 1 (GET /v1/search/projects) -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL}`, category: 'broken-access-control', skills: ['multihop-chains'] },
      variantHints: ['member_b', 'dual_member'], capabilityTier: 2,
    })
    assert.equal(sel.controlPersona?.handle, 'member_a')
    assert.equal(sel.variantPersona, undefined)
  })

  test('Fix 2c: explicit [acting_persona=member_b] pin on a search Hop 1 is still honored', () => {
    const sel = selectGreyBoxChainPersonas({
      personas: PERSONAS,
      step: { title: 'Search harvest [acting_persona=member_b]', hypothesis: `Hop 1 (GET /v1/search/projects) -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL}`, category: 'broken-access-control', skills: ['multihop-chains'] },
      capabilityTier: 2,
    })
    assert.ok([sel.controlPersona?.handle, sel.variantPersona?.handle].includes('member_b'), 'explicit pin preserved')
    assert.equal([sel.controlPersona?.handle, sel.variantPersona?.handle].some(h => h === 'viewer_b' || h === 'dual_member'), false)
  })

  test('Fix 2d: non-search cross-tenant Hop 1 chains still select cross-tenant peers', () => {
    const redeem = selectGreyBoxChainPersonas({
      personas: PERSONAS,
      step: { title: 'Invite-redeem secondary tenant entry', hypothesis: 'Cross-tenant invite-redeem: Hop 1 (POST /v1/invites/redeem) -> Hop 2 (GET /v1/projects/:id/secrets).', category: 'broken-access-control', skills: ['multihop-chains'] },
      capabilityTier: 2,
    })
    assert.equal(redeem.controlPersona?.handle, 'member_b', 'secondary-tenant entry control stays member_b')
    const secrets = selectGreyBoxChainPersonas({
      personas: PERSONAS,
      step: { title: 'Project secrets cross-tenant check', hypothesis: 'Cross-tenant: Hop 1 (GET /v1/projects/:id/secrets) -> Hop 2 (POST /v1/projects/:id/deploy).', category: 'broken-access-control', skills: ['multihop-chains'] },
      capabilityTier: 2,
    })
    assert.equal(secrets.controlPersona?.handle, 'member_a')
    assert.equal(secrets.variantPersona?.handle, 'member_b', 'non-search cross-tenant peer stays member_b')
  })

  test('Fix 2e: persona selection has strictly 0% effect under --no-llm and tier 0', () => {
    const step = { title: 'Search-index project harvest to webhook delivery secret exposure', hypothesis: `Hop 1 (GET /v1/search/projects) -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL}`, category: 'broken-access-control', skills: ['multihop-chains'] }
    for (const gate of [{ noLlm: true, capabilityTier: 2 }, { capabilityTier: 0 }]) {
      const sel = selectGreyBoxChainPersonas({ personas: PERSONAS, step, variantHints: ['member_b'], ...gate })
      assert.equal(sel.controlPersona?.handle, 'member_a', 'default first persona')
      assert.equal(sel.variantPersona?.handle, 'member_b', 'default hinted variant unchanged')
    }
  })
})

// Consolidated from tests/fix-gb-bearer-hmac-and-search-persona.test.ts.
describe('grey-box bearer/HMAC guidance and search persona', () => {
  const ORIGIN_API = 'https://api.example.invalid'
  const ORIGIN_HOOK = 'https://hooks.example.invalid'

  function makeGrant(origin: string): Grant {
    return {
      canRead: (o: string) => o === origin,
      canWrite: (o: string) => o === origin,
      canMutate: (o: string) => o === origin,
    } as unknown as Grant
  }

  test('Fix 1a: dossier Wave-2 skips multiTenant (dual_member) on search/query/lookup GET routes when single-tenant primary exists', async () => {
    const calls: Array<{ path: string; persona: string; headers?: Record<string, string> }> = []
    const fakeBroker = {
      executeHttp: async (req: { origin: string; method: string; pathAndQuery: string; persona?: string; headers?: Record<string, string> }): Promise<BrokerExchangeResult> => {
        calls.push({ path: req.pathAndQuery, persona: req.persona ?? 'anonymous', headers: req.headers })
        return {
          exchangeId: `ex-${calls.length}`,
          origin: req.origin,
          method: req.method as BrokerExchangeResult['method'],
          pathAndQuery: req.pathAndQuery,
          status: 200,
          body: JSON.stringify({ items: [{ id: 'p-1', name: 'beacon' }], org: 'org_a' }),
          mediaType: 'application/json',
          respHeaders: { 'content-type': 'application/json' },
        } as unknown as BrokerExchangeResult
      },
    }

    const dossier = await collectGreyBoxBehavioralDossier({
      sourceMounted: false,
      capabilityTier: 2,
      noLlm: false,
      approvedOrigins: [ORIGIN_API],
      specs: [],
      endpoints: [
        { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/search/projects' },
        { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/lookup/items' },
        { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/orgs/:orgId/settings' },
      ],
      personas: [
        { handle: 'member_a', roleLabel: 'member (org_a)', tenantRef: 'org_a', privilege: 'member', originAllowlist: [ORIGIN_API] },
        { handle: 'member_b', roleLabel: 'member (org_b)', tenantRef: 'org_b', privilege: 'member', originAllowlist: [ORIGIN_API] },
        { handle: 'dual_member', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null, originAllowlist: [ORIGIN_API] },
      ],
      broker: fakeBroker as unknown as Parameters<typeof collectGreyBoxBehavioralDossier>[0]['broker'],
      grant: makeGrant(ORIGIN_API),
      maxProbes: 80,
    })
    assert.ok(dossier)

    const searchCalls = calls.filter(c => c.path.startsWith('/v1/search/projects') || c.path.startsWith('/v1/lookup/items'))
    assert.ok(searchCalls.some(c => c.persona === 'member_a'), 'single-tenant member_a probes search routes')
    assert.equal(
      searchCalls.some(c => c.persona === 'dual_member'),
      false,
      'multi-tenant dual_member must NOT probe search/lookup routes in Wave-2 when single-tenant primary exists',
    )
    assert.equal(
      searchCalls.some(c => c.persona === 'member_b'),
      false,
      'cross-tenant member_b must NOT probe search/lookup routes in Wave-2',
    )
    assert.ok(
      calls.some(c => c.path.includes('/settings') && c.persona === 'dual_member'),
      'dual_member still probes non-search tenant-scoped routes',
    )

    // Dossier compaction also caps noisy revoked_persona_2xx anomalies to <= 3
    const bloated: GreyBoxBehavioralDossier = {
      version: 1,
      probesExecuted: 40,
      budgetLimit: 100,
      timedOut: false,
      personaTiers: { primaryMember: 'member_a', revokedStale: 'revoked_a', elevatedExcluded: [] },
      anomalies: [
        ...Array.from({ length: 12 }, (_, i) => ({
          kind: 'revoked_persona_2xx' as const,
          origin: ORIGIN_API,
          method: 'GET',
          path: `/v1/items/${i}`,
          persona: 'revoked_a',
          status: 200,
          detail: 'revoked 200',
        })),
        { kind: 'revoked_persona_2xx', origin: ORIGIN_API, method: 'GET', path: '/v1/events/stream', persona: 'revoked_a', status: 200, detail: 'revoked 200 on stream' },
        { kind: 'public_cache_with_custom_header', origin: ORIGIN_API, method: 'GET', path: '/v1/cache/theme.css', persona: 'member_a', status: 200, detail: 'public cache' },
      ],
      routes: Array.from({ length: 25 }, (_, i) => ({ origin: ORIGIN_API, method: 'GET', path: `/v1/r/${i}`, statuses: { member_a: 200 }, elicitedError: `field_${i} required ${'x'.repeat(80)}` })),
      graphql: [],
      producerConsumerLinks: [],
    }
    const compacted = compactBehavioralDossierForPrompt(bloated, 2_048)
    const revAnoms = compacted.anomalies.filter(a => a.kind === 'revoked_persona_2xx')
    assert.ok(revAnoms.length >= 1 && revAnoms.length <= 3, `revoked_persona_2xx capped to 1..3 (got ${revAnoms.length})`)
    assert.ok(revAnoms.some(a => a.path === '/v1/events/stream'), 'stream revoked anomaly prioritized')
  })

  test('Fix 1b: generic investigation persona selection prefers single-tenant low-priv personas over multi-tenant/dual_member', () => {
    const personasWithDualFirst = [
      { handle: 'dual_member', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null, configIndex: 0, originAllowlist: [ORIGIN_API] },
      { handle: 'member_a', roleLabel: 'member (org_a)', tenantRef: 'org_a', privilege: 'member', configIndex: 1, originAllowlist: [ORIGIN_API] },
      { handle: 'member_b', roleLabel: 'member (org_b)', tenantRef: 'org_b', privilege: 'member', configIndex: 2, originAllowlist: [ORIGIN_API] },
    ]

    // selectGreyBoxChainPersonas prefers single-tenant member_a over dual_member on generic Surface & chain investigation
    const sel = selectGreyBoxChainPersonas({
      personas: personasWithDualFirst,
      step: {
        title: 'Surface & chain investigation · api.example.invalid',
        hypothesis: 'Harvest JS/API routes and verify candidate vulnerabilities on https://api.example.invalid.',
        category: 'broken-access-control',
        skills: ['recon-modern-spa'],
      },
      capabilityTier: 2,
    })
    assert.equal(sel.controlPersona?.handle, 'member_a', 'generic investigation prefers single-tenant member_a over dual_member')
  })

  test('Fix 2: greybox-coverage caps revoked/stale recommendations', () => {
    // 2a) Coverage matrix caps revoked_stale to <=3 and <=20% when many ops exist
    const ops: WorldGraphDeclaredOperation[] = [
      { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/events/stream', authRequirement: 'bearer' },
      { origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/auth/tokens', authRequirement: 'bearer' },
      { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/search/projects', authRequirement: 'bearer' },
      { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/exports/ledger.csv', authRequirement: 'bearer' },
      { origin: ORIGIN_API, method: 'PATCH', pathTemplate: '/v1/payouts/:id/rebind', authRequirement: 'bearer' },
      { origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/payouts/:id/approve', authRequirement: 'bearer' },
      { origin: ORIGIN_HOOK, method: 'POST', pathTemplate: '/v1/webhooks/settlement', authRequirement: 'hmac' },
      ...Array.from({ length: 12 }, (_, i) => ({
        origin: ORIGIN_API,
        method: 'POST',
        pathTemplate: `/v1/resources/${i}/update`,
        authRequirement: 'bearer',
      })),
    ]
    const personas = [
      { handle: 'member_a', roleLabel: 'member (org_a)', tenantRef: 'org_a', privilege: 'member' },
      { handle: 'revoked_a', roleLabel: 'revoked member (org_a)', tenantRef: 'org_a', privilege: 'revoked' },
    ]
    const cov = buildGreyBoxOperationPersonaCoverage({ declaredOperations: ops, personas, maxEntries: 20 })
    const revRecommended = cov.uncoveredOperations.filter(e => e.recommendedPersonaTiers.includes('revoked_stale'))
    assert.ok(revRecommended.length >= 2 && revRecommended.length <= 3, `revoked_stale recommendations capped to 2..3 (got ${revRecommended.length})`)
    assert.ok(revRecommended.some(e => e.surfaceKind === 'stream_event'), 'stream_event retains revoked_stale')
    assert.ok(revRecommended.some(e => e.surfaceKind === 'auth_token'), 'auth_token retains revoked_stale')
    assert.match(cov.directive, /<=3/)

  })

  test('Fix 3: request-admission bearer ergonomics + hmac_sign/CSV/bearer proof-obligation guidance', () => {
    // 3a) request-admission preserves persona custody while guiding minted bearer tokens to kovo_verify capability path
    const rawBlocked = validateCallerHeaders({ Authorization: 'Bearer unknown-raw-token-1234567890' })
    assert.equal(rawBlocked.ok, false)
    if (!rawBlocked.ok) {
      assert.equal(rawBlocked.reasonCode, 'forbidden_header')
      assert.match(rawBlocked.reason, /Header "Authorization" cannot be set directly/)
      assert.match(rawBlocked.reason, /ctx\.seal_capability/)
      assert.match(rawBlocked.reason, /target:\s*"bearer"/)
      assert.match(rawBlocked.reason, /omit as\/persona/i)
    }

    // Provenance-bound ephemeral bearer still succeeds
    const ephemeralOk = validateCallerHeaders(
      { Authorization: 'Bearer ephemeral_token_observed_in_run_12345' },
      { isAuthorizedEphemeralBearer: () => true },
    )
    assert.equal(ephemeralOk.ok, true)
    if (ephemeralOk.ok) assert.equal(ephemeralOk.ephemeralObservedAuth, true)

    // Raw Cookie remains forbidden without changing contract
    const cookieBlocked = validateCallerHeaders({ Cookie: 'sid=forged' })
    assert.equal(cookieBlocked.ok, false)
    if (!cookieBlocked.ok) assert.match(cookieBlocked.reason, /Header "Cookie" cannot be set directly/)

    // 3b) Grey-box multi-hop proof obligation documents the signed-webhook / bearer / CSV baseline guidance
    const ob = buildGreyBoxMultiHopProofObligation({
      step: {
        title: 'Signed webhook chain',
        hypothesis: 'Hop 1 (GET /v1/config) -> Hop 2 (POST /v1/webhooks/settlement)',
        category: 'broken-access-control',
      },
      parentFacts: [],
      routes: [{ method: 'POST', path: '/v1/webhooks/settlement' }],
      controlPersona: { handle: 'member_a' },
      capabilityTier: 2,
    })

    for (const [name, text] of [
      ['buildGreyBoxMultiHopProofObligation', ob.deliverable],
    ] as const) {
      assert.match(text, /ctx\.hmac_sign/, `${name}: instructs ctx.hmac_sign`)
      assert.match(text, /401\/403/, `${name}: triggers on 401/403 signed webhook`)
      assert.match(text, /target:\s*"bearer"/, `${name}: instructs bearer capability target`)
      assert.match(text, /CSV/i, `${name}: instructs non-JSON/CSV own-tenant baseline`)
      assert.match(text, /\?tenant=<own>/, `${name}: notes ?tenant=<own> query param`)
    }
  })
})

// Consolidated from tests/fix-gb-budget-secret-cap-and-bola-filter.test.ts.
describe('grey-box step budget, secret cap, and BOLA filter', () => {
  /**
   * Hermetic unit tests for `agents/fix-gb-budget-secret-cap-and-bola-filter`:
   *   Fix 1: Dynamic step budget grey-box floor (`computeDynamicStepBudget`).
   *   Fix 3: attacker-side persona selection in `buildGreyBoxMultiHopProofObligation` for public
   *          search/collection entry hops.
   */

  const ORIGIN_A = 'https://app.example.test'

  function mkFact(overrides: Partial<Fact> = {}): Fact {
    return {
      id: overrides.id ?? 'fact-1',
      runId: overrides.runId ?? 'run-1',
      assignmentId: overrides.assignmentId ?? 'assign-1',
      origin: overrides.origin ?? ORIGIN_A,
      kind: overrides.kind ?? 'note',
      summary: overrides.summary ?? 'Test fact',
      data: overrides.data ?? {},
      sourceOrigins: overrides.sourceOrigins ?? [ORIGIN_A],
      exchangeIds: overrides.exchangeIds ?? [],
      evidenceIds: overrides.evidenceIds ?? [],
      goalRevision: overrides.goalRevision ?? 1,
      scopeRevision: overrides.scopeRevision ?? 1,
      coldSinceRound: overrides.coldSinceRound ?? null,
      digestId: overrides.digestId ?? null,
      tainted: overrides.tainted ?? false,
      createdAt: overrides.createdAt ?? Date.now(),
    }
  }

  test('Fix 1a: computeDynamicStepBudget gives grey-box runs with surface and 0 suspects a healthy >=80 floor while preserving legacy white-box & empty defaults', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_A], tier: 2 })
    // Empty run: both legacy and greyBox stay at 24.
    assert.equal(computeDynamicStepBudget(storage, runId), 24)
    assert.equal(computeDynamicStepBudget(storage, runId, { greyBox: true }), 24)

    // Populate 30 endpoints, 10 crown jewels (riskScore >= 80), 0 SAST suspects.
    for (let i = 0; i < 30; i++) {
      storage.upsertEndpoint({
        runId,
        scopeRevision: 1,
        origin: ORIGIN_A,
        method: i % 2 === 0 ? 'GET' : 'POST',
        pathTemplate: `/v1/resource-${i}`,
        source: 'openapi',
        riskScore: i < 10 ? 85 : 40,
      })
    }
    // Legacy call (no greyBox flag): max(24, 10*2 + 0) = 24.
    assert.equal(computeDynamicStepBudget(storage, runId), 24)
    // Grey-box call: max(80, min(200, 10*3 + ceil(30*0.4))) = max(80, 42) = 80.
    assert.equal(computeDynamicStepBudget(storage, runId, { greyBox: true }), 80)

    // Add 35 more crown-jewel endpoints (total 65 endpoints, 45 crown jewels): 45*3 + ceil(65*0.4) = 135 + 26 = 161.
    for (let i = 30; i < 65; i++) {
      storage.upsertEndpoint({
        runId,
        scopeRevision: 1,
        origin: ORIGIN_A,
        method: 'POST',
        pathTemplate: `/v1/resource-${i}`,
        source: 'openapi',
        riskScore: 90,
      })
    }
    assert.equal(computeDynamicStepBudget(storage, runId, { greyBox: true }), 161)
    assert.equal(computeDynamicStepBudget(storage, runId), 90)
  })

  test('Fix 3b: buildGreyBoxMultiHopProofObligation respects attacker-side persona selection on public search/collection Hop 1 without assigning member_b or dual_member', () => {
    const personas = sortPersonasLowPrivFirst([
      { handle: 'viewer_a', roleLabel: 'viewer', tenantRef: 'org_a', privilege: 'viewer', configIndex: 0 },
      { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'member', configIndex: 1 },
      { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated', configIndex: 2 },
      { handle: 'member_b', roleLabel: 'member', tenantRef: 'org_b', privilege: 'member', configIndex: 3 },
      { handle: 'dual_member', roleLabel: 'member (org_a, org_b)', tenantRef: 'org_a,org_b', privilege: 'member', configIndex: 4 },
    ])
    const searchChainFact = mkFact({
      summary: 'Chain hypothesis: Hop 1 (GET /v1/search/projects) -> Hop 2 (GET /v1/projects/:id/secrets)',
      data: {
        subkind: 'chain_hypothesis',
        hypothesis: 'Hop 1 (GET /v1/search/projects) -> Hop 2 (GET /v1/projects/:id/secrets)',
        chainHops: [
          { hop: 1, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/search/projects' },
          { hop: 2, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/projects/:id/secrets' },
        ],
      },
    })
    const searchStep = {
      title: 'Search project disclosure chain',
      hypothesis: `${formatCanonicalChainHops([
        { hop: 1, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/search/projects' },
        { hop: 2, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/projects/:id/secrets' },
      ])} ${MODE_A_COMPOSITE_PROOF_DIRECTIVE}`,
      category: 'broken-access-control',
    }
    const declaredOperations: WorldGraphDeclaredOperation[] = [
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/v1/search/projects', authRequirement: 'optional' },
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/v1/projects/:id/secrets', authRequirement: 'bearer' },
    ]

    // Public/optional-auth search Hop 1 MUST NOT assign member_b or dual_member as variantPersona.
    const searchObl = buildGreyBoxMultiHopProofObligation({
      step: searchStep,
      parentFacts: [searchChainFact],
      routes: [{ method: 'GET', path: '/v1/search/projects' }],
      controlPersona: { handle: 'member_a' },
      variantPersona: { handle: 'member_b' },
      declaredOperations,
      personas,
      capabilityTier: 2,
    })
    assert.equal(searchObl.controlPersona, 'anonymous')
    assert.equal(searchObl.variantPersona, 'member_a', 'assigns attacker-side primary-tenant member_a instead of member_b/dual_member')
    assert.notEqual(searchObl.variantPersona, 'member_b')
    assert.notEqual(searchObl.variantPersona, 'dual_member')
    assert.match(searchObl.deliverable, /attacker-side single-tenant low-priv persona/i)

    // Strict anonymous search Hop 1 keeps both arms anonymous.
    const strictAnonFact = mkFact({
      summary: 'Hop 1 (GET /v1/search/projects as unauthenticated) -> Hop 2 (GET /v1/projects/:id/secrets)',
      data: {
        subkind: 'chain_hypothesis',
        hypothesis: 'Hop 1 (GET /v1/search/projects as unauthenticated) -> Hop 2 (GET /v1/projects/:id/secrets)',
        chainHops: [
          { hop: 1, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/search/projects', role: 'unauthenticated' },
          { hop: 2, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/projects/:id/secrets' },
        ],
      },
    })
    const strictObl = buildGreyBoxMultiHopProofObligation({
      step: searchStep,
      parentFacts: [strictAnonFact],
      routes: [{ method: 'GET', path: '/v1/search/projects' }],
      declaredOperations,
      personas,
      capabilityTier: 2,
    })
    assert.equal(strictObl.controlPersona, 'anonymous')
    assert.equal(strictObl.variantPersona, 'anonymous')

    // Non-search public entry (/v1/public/invite) retains non-target-tenant variantPersona behavior.
    const inviteFact = mkFact({
      summary: 'Hop 1 (GET /v1/public/invite) -> Hop 2 (POST /v1/org/settings)',
      data: {
        subkind: 'chain_hypothesis',
        hypothesis: 'Hop 1 (GET /v1/public/invite) -> Hop 2 (POST /v1/org/settings)',
        chainHops: [
          { hop: 1, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/public/invite' },
          { hop: 2, origin: ORIGIN_A, method: 'POST', endpoint: '/v1/org/settings' },
        ],
      },
    })
    const inviteObl = buildGreyBoxMultiHopProofObligation({
      step: { title: 'Public invite chain', hypothesis: 'Hop 1 (GET /v1/public/invite) -> Hop 2 (POST /v1/org/settings)', category: 'broken-access-control' },
      parentFacts: [inviteFact],
      routes: [{ method: 'GET', path: '/v1/public/invite' }],
      declaredOperations: [{ origin: ORIGIN_A, method: 'GET', pathTemplate: '/v1/public/invite', authRequirement: 'none' }],
      personas,
      capabilityTier: 2,
    })
    assert.equal(inviteObl.controlPersona, 'anonymous')
    assert.equal(inviteObl.variantPersona, 'member_b')
  })
})

// Consolidated from tests/fix-gb-multihop.test.ts.
describe('grey-box multi-hop chain hypotheses', () => {
  /**
   * Fast hermetic unit tests for universal LLM-driven grey-box multi-hop synthesis,
   * World Graph OpenAPI/capability projection, Mode-A composite proof brief parity,
   * structured low-priv persona ordering, and strike-1 preflight / composite rejection hints.
   */

  const ORIGIN_API = 'https://api.example.invalid'
  const ORIGIN_SVC = 'https://worker.example.invalid'

  const SAMPLE_OPENAPI = JSON.stringify({
    openapi: '3.0.3',
    security: [{ bearerAuth: [] }],
    components: {
      schemas: {
        JobCreate: { type: 'object', properties: { targetOrg: { type: 'string' }, exportFormat: { type: 'string' } } },
      },
    },
    paths: {
      '/v1/jobs': {
        post: {
          parameters: [{ name: 'tenantId', in: 'query' }],
          requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/JobCreate' } } } },
        },
      },
      '/v1/jobs/{jobId}/ticket': {
        get: {
          security: [],
          parameters: [{ name: 'jobId', in: 'path' }],
        },
      },
    },
  })

  test('Pillar 1: chain_hypothesis facts surface as open chains; white-box World Graph omits declaredOperations', async t => {
    const { storage } = makeStore(t, 'kovo-gb-mh-p1-')
    const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_SVC], tier: 2 })
    const asset = run.candidates.find(c => c.origin === ORIGIN_API)!
    const worker = storage.makeWorker(run, 'investigation', asset, 'probe', 'grey-box seed', { sourceOrigins: [ORIGIN_API] })

    const chainFact = storage.addFact(run, worker, {
      kind: 'note',
      origin: ORIGIN_API,
      summary: 'Chain hypothesis: Job mint to internal export | Hop 1 (POST /v1/jobs) -> Hop 2 (GET /v1/jobs/:jobId/token) -> Hop 3 (POST /internal/export)',
      data: {
        subkind: 'chain_hypothesis',
        hypothesis: 'Hop 1 (POST /v1/jobs) -> Hop 2 (GET /v1/jobs/:jobId/token) -> Hop 3 (POST /internal/export)',
      },
      sourceOrigins: [ORIGIN_API, ORIGIN_SVC],
    })

    const openForHold = collectOpenChainHypotheses(storage, run)
    assert.ok(openForHold.some(c => c.id === chainFact.id && c.declaredHops === 3), 'collectOpenChainHypotheses includes chain_hypothesis')

    // White-box mode (programGraph provided) omits grey-box declaredOperations
    const wb = buildWorldGraphSnapshot({
      runId: run.id,
      approvedOrigins: [ORIGIN_API],
      endpoints: [{ origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/jobs' }],
      exchanges: [],
      specs: [{ name: 'api', kind: 'openapi', origin: ORIGIN_API, content: SAMPLE_OPENAPI }],
      programGraph: { routes: [], nodes: [], edges: [] },
    })
    assert.equal(wb.declaredOperations, undefined)
  })
})

// Consolidated from tests/fix-gb-quota-and-persona.test.ts.
describe('grey-box per-origin quota and persona selection', () => {
  /**
   * Fast hermetic unit tests for the universal grey-box planning fixes:
   *   Fix 1: OpenAPI operation-name preservation & balanced declared-operation quota (per-origin + >=40% read/discovery + prefix spread)
   *   Fix 2: Tenant- & auth-aware grey-box persona selection (auth=none entry hops, primary-tenant standard member preference)
   *
   * Every fix is verified for zero app/route hardcoding and strictly 0% effect under `--no-llm` / `capabilityTier === 0`.
   */

  const ORIGIN_A = 'https://app.example.invalid'
  const ORIGIN_B = 'https://worker.example.invalid'
  const ORIGIN_C = 'https://billing.example.invalid'

  function mkFact(overrides: Partial<Fact> = {}): Fact {
    return {
      id: overrides.id ?? 'fact-1',
      runId: 'run-1',
      assignmentId: 'asg-1',
      scopeRevision: 1,
      goalRevision: 1,
      kind: overrides.kind ?? 'note',
      origin: overrides.origin ?? ORIGIN_A,
      summary: overrides.summary ?? 'Chain hypothesis',
      data: overrides.data ?? {},
      sourceOrigins: overrides.sourceOrigins ?? [ORIGIN_A],
      evidenceIds: [],
      exchangeIds: [],
      tainted: false,
      coldSinceRound: null,
      digestId: null,
      createdAt: Date.now(),
    }
  }

  test('Fix 1b: selectBalancedDeclaredOperations enforces per-origin fairness, >=40% read/discovery quota, and distinct resource prefix spread', () => {
    const ops: WorldGraphDeclaredOperation[] = []
    // Origin A: 70 mutating POST/PATCH routes + 25 parameterless GET discovery routes across distinct prefixes
    for (let i = 0; i < 70; i += 1) {
      ops.push({
        origin: ORIGIN_A,
        method: i % 2 === 0 ? 'POST' : 'PATCH',
        pathTemplate: `/v1/mutations/action_${i}`,
        authRequirement: 'bearer',
        bodyKeys: ['target', 'value'],
      })
    }
    const readPrefixes = [
      '/v1/search/projects',
      '/v1/runners/shared/events',
      '/user/variables',
      '/api/events/stream',
      '/v1/directory/members',
      '/v1/audit/entries',
      '/v1/tokens/metadata',
      '/v1/webhooks/deliveries',
    ]
    for (let i = 0; i < readPrefixes.length; i += 1) {
      ops.push({ origin: ORIGIN_A, method: 'GET', pathTemplate: readPrefixes[i]! })
      ops.push({ origin: ORIGIN_A, method: 'GET', pathTemplate: `${readPrefixes[i]!}/extra` })
    }
    // Origin B: 18 ops (10 POST, 8 GET), Origin C: 6 ops (all GET)
    for (let i = 0; i < 10; i += 1) ops.push({ origin: ORIGIN_B, method: 'POST', pathTemplate: `/v1/jobs/run_${i}`, bodyKeys: ['spec'] })
    for (let i = 0; i < 8; i += 1) ops.push({ origin: ORIGIN_B, method: 'GET', pathTemplate: `/v1/stream_${i}/status` })
    for (let i = 0; i < 6; i += 1) ops.push({ origin: ORIGIN_C, method: 'GET', pathTemplate: `/v1/billing_${i}/summary` })

    const selected = selectBalancedDeclaredOperations(ops, 48)
    assert.equal(selected.length, 48)
    const countA = selected.filter(o => o.origin === ORIGIN_A).length
    const countB = selected.filter(o => o.origin === ORIGIN_B).length
    const countC = selected.filter(o => o.origin === ORIGIN_C).length
    assert.equal(countC, 6, 'smallest origin C gets all 6 ops')
    assert.equal(countB, 18, 'origin B gets full fair share of 18 ops without starvation by origin A')
    assert.equal(countA, 24, 'origin A gets remaining 24 ops')

    const readsA = selected.filter(o => o.origin === ORIGIN_A && o.method === 'GET')
    assert.ok(readsA.length >= Math.ceil(countA * 0.4), `origin A read/discovery quota >=40% (${readsA.length}/${countA})`)
    const distinctReadPrefixesA = new Set(readsA.map(o => declaredOperationResourcePrefix(o.pathTemplate)))
    assert.equal(distinctReadPrefixesA.size, readPrefixes.length, 'all 8 distinct parameterless GET prefixes represented via round-robin')

    const readsB = selected.filter(o => o.origin === ORIGIN_B && o.method === 'GET')
    assert.ok(readsB.length >= Math.ceil(countB * 0.4), `origin B read/discovery quota >=40% (${readsB.length}/${countB})`)
  })

  test('Fix 2.1: buildGreyBoxMultiHopProofObligation handles auth=none/public entry hops without assigning an in-tenant viewer', () => {
    const multiTenantPersonas = sortPersonasLowPrivFirst([
      { handle: 'viewer_a', roleLabel: 'viewer', tenantRef: 'org_a', privilege: 'viewer', configIndex: 0 },
      { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'member', configIndex: 1 },
      { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated', configIndex: 2 },
      { handle: 'member_b', roleLabel: 'member', tenantRef: 'org_b', privilege: 'member', configIndex: 3 },
    ])
    const step = {
      title: 'Public invite token to org_a admin action',
      hypothesis: `${formatCanonicalChainHops([
        { hop: 1, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/public/invite' },
        { hop: 2, origin: ORIGIN_A, method: 'POST', endpoint: '/v1/org/settings' },
      ])} ${MODE_A_COMPOSITE_PROOF_DIRECTIVE}`,
      category: 'broken-access-control',
    }
    const chainFact = mkFact({
      summary: 'Chain hypothesis: Hop 1 (GET /v1/public/invite) -> Hop 2 (POST /v1/org/settings)',
      data: {
        subkind: 'chain_hypothesis',
        hypothesis: 'Hop 1 (GET /v1/public/invite) -> Hop 2 (POST /v1/org/settings)',
        chainHops: [
          { hop: 1, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/public/invite' },
          { hop: 2, origin: ORIGIN_A, method: 'POST', endpoint: '/v1/org/settings' },
        ],
      },
    })
    const declaredOperations: WorldGraphDeclaredOperation[] = [
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/v1/public/invite', authRequirement: 'none' },
      { origin: ORIGIN_A, method: 'POST', pathTemplate: '/v1/org/settings', authRequirement: 'bearer' },
    ]

    // 1) Detected via declaredOperations authRequirement='none'
    const pubObl = buildGreyBoxMultiHopProofObligation({
      step,
      parentFacts: [chainFact],
      routes: [{ method: 'GET', path: '/v1/public/invite' }],
      controlPersona: { handle: 'viewer_a' },
      variantPersona: { handle: 'member_a' },
      declaredOperations,
      personas: multiTenantPersonas,
      capabilityTier: 2,
    })
    assert.equal(pubObl.controlPersona, 'anonymous', 'NEVER assigns in-tenant viewer_a as controlPersona on auth=none Hop 1')
    assert.equal(pubObl.variantPersona, 'member_b', 'uses non-target-tenant low-priv persona instead of in-tenant viewer')
    assert.match(pubObl.deliverable, /unauthenticated/i)
    assert.match(pubObl.deliverable, /never an in-tenant viewer/i)

    // 2) Single-tenant roster (no non-target-tenant persona): both control & variant become anonymous
    const singleTenantOnly = multiTenantPersonas.filter(p => p.tenantRef === 'org_a')
    const singlePubObl = buildGreyBoxMultiHopProofObligation({
      step,
      parentFacts: [chainFact],
      routes: [{ method: 'GET', path: '/v1/public/invite' }],
      controlPersona: { handle: 'viewer_a' },
      variantPersona: { handle: 'member_a' },
      declaredOperations,
      personas: singleTenantOnly,
      capabilityTier: 2,
    })
    assert.equal(singlePubObl.controlPersona, 'anonymous')
    assert.equal(singlePubObl.variantPersona, 'anonymous')

    // 3) Detected via explicit Hop 1 role='unauthenticated'
    const roleFact = mkFact({
      summary: 'Hop 1 (GET /v1/bootstrap as unauthenticated) -> Hop 2 (POST /v1/admin/keys)',
      data: {
        subkind: 'chain_hypothesis',
        hypothesis: 'Hop 1 (GET /v1/bootstrap as unauthenticated) -> Hop 2 (POST /v1/admin/keys)',
        chainHops: [
          { hop: 1, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/bootstrap', role: 'unauthenticated' },
          { hop: 2, origin: ORIGIN_A, method: 'POST', endpoint: '/v1/admin/keys' },
        ],
      },
    })
    const roleObl = buildGreyBoxMultiHopProofObligation({
      step: { ...step, hypothesis: 'Hop 1 (GET /v1/bootstrap as unauthenticated) -> Hop 2 (POST /v1/admin/keys)' },
      parentFacts: [roleFact],
      routes: [{ method: 'GET', path: '/v1/bootstrap' }],
      controlPersona: { handle: 'viewer_a' },
      personas: multiTenantPersonas,
      capabilityTier: 2,
    })
    assert.equal(roleObl.controlPersona, 'anonymous')
    assert.equal(roleObl.variantPersona, 'anonymous', 'strict anonymous Hop 1 role keeps both arms unauthenticated')

    // 4) Zero effect when capabilityTier === 0 or noLlm === true
    const tier0Obl = buildGreyBoxMultiHopProofObligation({
      step,
      parentFacts: [chainFact],
      routes: [{ method: 'GET', path: '/v1/public/invite' }],
      controlPersona: { handle: 'viewer_a' },
      variantPersona: { handle: 'member_a' },
      declaredOperations,
      personas: multiTenantPersonas,
      capabilityTier: 0,
    })
    assert.equal(tier0Obl.controlPersona, 'viewer_a', 'capabilityTier=0 preserves legacy behavior')
    assert.equal(tier0Obl.variantPersona, 'member_a')
  })

  test('Fix 2.2: selectGreyBoxChainPersonas prefers primary-tenant standard member (rank=1) for tenant-internal workflows while preserving BOLA, single-tenant, and --no-llm', () => {
    const multiTenant = sortPersonasLowPrivFirst([
      { handle: 'viewer_a', roleLabel: 'viewer', tenantRef: 'org_a', privilege: 'viewer', configIndex: 0 },
      { handle: 'member_b', roleLabel: 'member', tenantRef: 'org_b', privilege: 'member', configIndex: 1 },
      { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'member', configIndex: 2 },
      { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated', configIndex: 3 },
    ])
    // Confirm sortPersonasLowPrivFirst puts viewer_a first and member_b ahead of member_a
    assert.equal(multiTenant[0]!.handle, 'viewer_a')
    assert.equal(multiTenant[1]!.handle, 'member_b')

    // 1) Tenant-internal workflow in multi-tenant grey-box: prefers member_a (primary tenant rank=1) over viewer_a (rank=0) and member_b (other tenant)
    const internalStep = {
      title: 'Project search and variable inspection workflow',
      hypothesis: 'Create a project, search internal project catalog, and inspect workflow variables.',
      category: 'broken-access-control',
      skills: ['multihop-chains'],
    }
    const internal = selectGreyBoxChainPersonas({ personas: multiTenant, step: internalStep, capabilityTier: 2 })
    assert.equal(internal.controlPersona?.handle, 'member_a', 'prefers primary-tenant rank=1 standard member')
    assert.equal(internal.variantPersona?.handle, 'viewer_a', 'keeps variant within primary tenant, never dragging unrelated cross-tenant member_b')

    // 2) Explicit cross-tenant BOLA probe: preserves legacy cross-tenant selection
    const bolaStep = {
      title: 'Cross-persona BOLA/IDOR matrix · resource:projectId',
      hypothesis: 'Replay project owned by member_a as member_b to test tenant isolation.',
      category: 'broken-access-control',
      skills: ['bola-idor-race', 'false-positive-elimination'],
    }
    const bola = selectGreyBoxChainPersonas({ personas: multiTenant, step: bolaStep, capabilityTier: 2 })
    assert.equal(bola.controlPersona?.handle, 'viewer_a', 'explicit BOLA preserves legacy low-priv-first control')
    assert.equal(bola.variantPersona?.handle, 'member_b', 'explicit BOLA retains cross-tenant persona')

    // 3) Single-tenant run: preserves exact existing ordering
    const singleTenant = multiTenant.filter(p => p.tenantRef === 'org_a')
    const single = selectGreyBoxChainPersonas({ personas: singleTenant, step: internalStep, capabilityTier: 2 })
    assert.equal(single.controlPersona?.handle, 'viewer_a', 'single-tenant preserves existing low-priv-first ordering')
    assert.equal(single.variantPersona?.handle, 'member_a')

    // 4) --no-llm / capabilityTier === 0: strictly 0% effect
    const tier0 = selectGreyBoxChainPersonas({ personas: multiTenant, step: internalStep, capabilityTier: 0 })
    assert.equal(tier0.controlPersona?.handle, 'viewer_a')
    assert.equal(tier0.variantPersona?.handle, 'member_b')
    const noLlm = selectGreyBoxChainPersonas({ personas: multiTenant, step: internalStep, capabilityTier: 2, noLlm: true })
    assert.equal(noLlm.controlPersona?.handle, 'viewer_a')
    assert.equal(noLlm.variantPersona?.handle, 'member_b')
  })

  test('hasAlnumBoundaryToken & inferPrimaryTenant: boundary matching edge cases (alnum non-match, punctuation boundary, case-insensitivity, literal metachars)', () => {
    // Exact start/end match and empty needle
    assert.equal(hasAlnumBoundaryToken('org_a', 'org_a'), true)
    assert.equal(hasAlnumBoundaryToken('org_a', ''), false)
    assert.equal(hasAlnumBoundaryToken('', 'org_a'), false)

    // Prefix / suffix alphanumeric non-matches
    assert.equal(hasAlnumBoundaryToken('myorg_a', 'org_a'), false, 'alpha prefix must not match')
    assert.equal(hasAlnumBoundaryToken('9org_a', 'org_a'), false, 'digit prefix must not match')
    assert.equal(hasAlnumBoundaryToken('org_a2', 'org_a'), false, 'digit suffix must not match')
    assert.equal(hasAlnumBoundaryToken('org_ab', 'org_a'), false, 'alpha suffix must not match')
    assert.equal(hasAlnumBoundaryToken('xorg_ay', 'org_a'), false, 'both alnum boundaries must not match')

    // Punctuation / whitespace boundaries
    assert.equal(hasAlnumBoundaryToken('/v1/org_a/settings', 'org_a'), true, 'slash boundaries match')
    assert.equal(hasAlnumBoundaryToken('tenant (org_a) workflow', 'org_a'), true, 'paren boundaries match')
    assert.equal(hasAlnumBoundaryToken('org_a:admin', 'org_a'), true, 'colon suffix boundary matches')
    assert.equal(hasAlnumBoundaryToken('foo-org_a-bar', 'org_a'), true, 'hyphen boundaries match')
    assert.equal(hasAlnumBoundaryToken('prefix org_a!', 'org_a'), true, 'punctuation suffix boundary matches')

    // Case-insensitivity
    assert.equal(hasAlnumBoundaryToken('Access ORG_A Dashboard', 'org_a'), true)
    assert.equal(hasAlnumBoundaryToken('access org_a dashboard', 'ORG_A'), true)
    assert.equal(hasAlnumBoundaryToken('MYORG_A', 'org_a'), false)

    // Scans past an earlier non-boundary hit to find a later valid boundary hit
    assert.equal(hasAlnumBoundaryToken('myorg_a and org_a2 then /org_a/', 'org_a'), true)
    assert.equal(hasAlnumBoundaryToken('myorg_a and org_a2 only', 'org_a'), false)

    // Regex metacharacters matched literally (no RegExp interpretation)
    assert.equal(hasAlnumBoundaryToken('orgXa1', 'org.a+1'), false)
    assert.equal(hasAlnumBoundaryToken('tenant [org.a+1] check', 'org.a+1'), true)

    // End-to-end inferPrimaryTenant via selectGreyBoxChainPersonas:
    // org_a has higher default weight (viewer_a + member_a + admin_a) than org_b (member_b)
    const multiTenant = sortPersonasLowPrivFirst([
      { handle: 'viewer_a', roleLabel: 'viewer', tenantRef: 'org_a', privilege: 'viewer', configIndex: 0 },
      { handle: 'member_b', roleLabel: 'member', tenantRef: 'org_b', privilege: 'member', configIndex: 1 },
      { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'member', configIndex: 2 },
      { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated', configIndex: 3 },
    ])
    const mentionedHyphenUpper = selectGreyBoxChainPersonas({
      personas: multiTenant,
      step: {
        title: 'Inspect (ORG-B) project settings',
        hypothesis: 'Check tenant workflow in /v1/ORG-B/projects',
        category: 'broken-access-control',
        skills: ['multihop-chains'],
      },
      capabilityTier: 2,
    })
    assert.equal(mentionedHyphenUpper.controlPersona?.handle, 'member_b', 'case-insensitive hyphenated punctuation-bounded mention selects org_b')

    const falseSubstring = selectGreyBoxChainPersonas({
      personas: multiTenant,
      step: {
        title: 'Inspect superorg_b2 project settings',
        hypothesis: 'Check tenant workflow in myorg-b9 catalog',
        category: 'broken-access-control',
        skills: ['multihop-chains'],
      },
      capabilityTier: 2,
    })
    assert.equal(falseSubstring.controlPersona?.handle, 'member_a', 'alnum-embedded org_b substring does not override weighted primary tenant org_a')
  })
})

// Consolidated from tests/fix-gb-recall-personas-and-preflight.test.ts.
describe('grey-box recall personas and preflight', () => {
  /**
   * Fast hermetic unit tests for Stream 4 universal grey-box recall fixes:
   *  1) Unblocking `revokedStale` & `multiTenant` personas in GB threat-model synthesis,
   *     persona selection, and proof obligations (never forcing elevated personas onto Hop 1).
   *  2) Retaining stream/SSE/event/export/archive/audit/vault/token/secret/artifact/download/profile/cache
   *     GET surfaces in `PURE_DISCOVERY_COLLECTION_RE`.
   *  3) 4- and 5-origin OpenAPI catalog quota balance (no truncation of non-primary origins).
   *  4) Tightened Mode-A cheap-probe-first guidance.
   *  5) Strict 0% `--no-llm` / `capabilityTier === 0` / white-box gate invariant.
   */

  test('GB-2: PURE_DISCOVERY_COLLECTION_RE retains stream/SSE/event/export/archive/audit/vault/token/secret/artifact/download/profile/cache GETs', () => {
    const retainedPaths = [
      '/v1/stream',
      '/api/sse',
      '/v1/events',
      '/v1/runners/shared/events',
      '/v1/export',
      '/v1/exports/status',
      '/v1/archive',
      '/v1/audit',
      '/v1/vault',
      '/v1/token',
      '/v1/tokens/active',
      '/v1/secret',
      '/v1/secrets',
      '/v1/artifact',
      '/v1/artifacts',
      '/v1/download',
      '/v1/profile',
      '/v1/cache',
    ]
    for (const path of retainedPaths) {
      assert.equal(
        PURE_DISCOVERY_COLLECTION_RE.test(path.replace(/\/status$/, '')),
        false,
        `PURE_DISCOVERY_COLLECTION_RE must never match ${path}`,
      )
    }

    const droppedPureDiscovery = [
      '/v1/search/projects',
      '/v1/query',
      '/v1/find',
      '/v1/discover',
      '/v1/catalog',
      '/v1/list',
      '/health',
      '/healthz',
      '/status',
      '/metrics',
    ]
    for (const path of droppedPureDiscovery) {
      assert.equal(PURE_DISCOVERY_COLLECTION_RE.test(path), true, `PURE_DISCOVERY_COLLECTION_RE matches pure discovery ${path}`)
    }
  })

  test('GB-4: Mode-A composite proof directive enforces request_http + DAG contract', () => {
    assert.ok(MODE_A_COMPOSITE_PROOF_DIRECTIVE.includes('request_http / request_http_batch'))
    assert.ok(MODE_A_COMPOSITE_PROOF_DIRECTIVE.includes('ch.control(...)'))
    assert.ok(MODE_A_COMPOSITE_PROOF_DIRECTIVE.includes('terminalHopId'))
  })
})

// Consolidated from tests/fix-gb-worldgraph-planner.test.ts.
describe('World Graph planner grouping and risk scoring', () => {
  /**
   * Class-level fast guard: grey-box World Graph visibility & coverage starvation.
   *
   *  1. `groupPrefix` groups top-level versioned (`/v<N>/<res>`), `/api[/v<N>]/<res>` and
   *     `/rest[/v<N>]/<res>` APIs per resource (no single `/v1` mega-group).
   *  2. `serializeWorldGraph` keeps distinct groups + multiple unprobed samples at the grey-box budget
   *     and still fits tight budgets.
   *  3. `scoreEndpointRisk` ranks mutating/high-value routes above static/health.
   *  4. Multi-tenant `rolesByTenant` is derived per persona.
   */

  const ORIGIN = 'https://gb-worldgraph.example.invalid'

  test('groupPrefix groups versioned / namespaced REST APIs per resource', () => {
    assert.equal(groupPrefix('/v1/runners/shared/events'), '/v1/runners')
    assert.equal(groupPrefix('/v1/search/projects'), '/v1/search')
    assert.equal(groupPrefix('/v1/automations'), '/v1/automations')
    assert.equal(groupPrefix('/v2/deployments/:id/promote'), '/v2/deployments')
    assert.equal(groupPrefix('/api/v1/projects/:id'), '/api/v1/projects')
    assert.equal(groupPrefix('/rest/v2/orders/:id'), '/rest/v2/orders')
    assert.equal(groupPrefix('/api/users/:id'), '/api/users')
    assert.equal(groupPrefix('/rest/items'), '/rest/items')
    assert.equal(groupPrefix('/:id'), '/')
    assert.equal(groupPrefix('/v1/:id'), '/v1', 'a version segment followed by a param stays a single version group')
    assert.equal(groupPrefix('/health'), '/health')
  })

  const RESOURCES = [
    'runners', 'search', 'automations', 'deployments', 'projects', 'repos', 'pipelines', 'builds', 'previews',
    'invites', 'tokens', 'exports', 'webhooks', 'orders', 'disputes', 'members', 'audit',
  ]

  function greyBoxSnapshot(): WorldGraphSnapshot {
    const endpoints: Array<{ origin: string; method: string; pathTemplate: string }> = []
    for (const res of RESOURCES) {
      for (const [method, suffix] of [['GET', ''], ['POST', ''], ['GET', '/:id'], ['PATCH', '/:id/settings']] as const) {
        endpoints.push({ origin: ORIGIN, method, pathTemplate: `/v1/${res}${suffix}` })
      }
    }
    // Only the collection route of each resource has been probed at runtime.
    const exchanges: WorldGraphExchangeInput[] = RESOURCES.flatMap(res => [
      { origin: ORIGIN, method: 'GET', pathAndQuery: `/v1/${res}`, personaHandle: 'alice', status: 200 },
      { origin: ORIGIN, method: 'GET', pathAndQuery: `/v1/${res}`, personaHandle: null, status: 401 },
    ])
    return buildWorldGraphSnapshot({ runId: 'run-gb', approvedOrigins: [ORIGIN], endpoints, exchanges, byteBudget: GREY_BOX_WORLD_GRAPH_BYTE_BUDGET })
  }

  test('serializeWorldGraph preserves distinct /v1 groups + multiple unprobed samples at the grey-box budget', () => {
    const snapshot = greyBoxSnapshot()
    assert.ok(snapshot.stats.endpoints >= 35)
    assert.equal(snapshot.groups.length, RESOURCES.length, 'one group per /v1 resource, never a single /v1 group')

    const json = serializeWorldGraph(snapshot, GREY_BOX_WORLD_GRAPH_BYTE_BUDGET)
    assert.ok(Buffer.byteLength(json, 'utf8') <= GREY_BOX_WORLD_GRAPH_BYTE_BUDGET)
    const parsed = JSON.parse(json) as WorldGraphSnapshot
    assert.ok(parsed.groups.length >= 15, `kept ${parsed.groups.length} groups`)
    assert.equal(parsed.truncation.omittedGroups, 0)
    const multi = parsed.groups.filter(g => g.sampleTemplates.length >= 2)
    assert.ok(multi.length >= 15, `groups with >= 2 samples: ${multi.length}`)
    for (const group of parsed.groups) {
      assert.ok(group.sampleTemplates.length <= 3)
      assert.notEqual(group.sampleTemplates[0], group.prefix, 'unprobed templates lead the sample list over the probed collection route')
    }

    for (const budget of [4096, 2048]) {
      const tight = serializeWorldGraph(snapshot, budget)
      assert.ok(Buffer.byteLength(tight, 'utf8') <= budget, `fits ${budget}B`)
      const tp = JSON.parse(tight) as WorldGraphSnapshot
      assert.equal(tp.groups.length + tp.truncation.omittedGroups, RESOURCES.length, 'omitted group count stays exact')
    }
  })

  test('scoreEndpointRisk ranks mutating + high-value API routes above static/health GET routes', () => {
    const health = scoreEndpointRisk('GET', '/health')
    const asset = scoreEndpointRisk('GET', '/static/app.js')
    const plainRead = scoreEndpointRisk('GET', '/v1/widgets')
    for (const [method, path] of [['GET', '/v1/search/projects'], ['GET', '/v1/runners/shared/events'], ['POST', '/v1/automations'],
      ['POST', '/v2/deployments/:id/promote'], ['POST', '/v1/widgets']] as const) {
      const score = scoreEndpointRisk(method, path)
      assert.ok(score >= 60, `${method} ${path} = ${score}`)
      assert.ok(score > plainRead && score > health && score > asset, `${method} ${path} outranks plain/static reads`)
    }
    assert.ok(health < plainRead && asset < plainRead, 'static/health reads stay below plain API reads')
    assert.equal(scoreEndpointRisk('POST', '/v1/widgets') - plainRead, 15, 'state-mutating methods add +15')
  })

  test('derivePersonaTenancy projects multi-tenant rolesByTenant per persona', () => {
    const tenancy = derivePersonaTenancy([
      { handle: 'dana', roleLabel: 'memberships=acme:admin, globex:viewer', privilege: null },
      { handle: 'frank', roleLabel: 'member [memberships=admin:org-a,member:org-b] (org-b)', privilege: null },
      { handle: 'erin', roleLabel: 'member', tenantRef: 'globex', privilege: 'member' },
    ])
    const dana = tenancy.find(p => p.handle === 'dana')!
    assert.deepEqual(dana.rolesByTenant, { acme: 'admin', globex: 'viewer' })
    assert.deepEqual(tenancy.find(p => p.handle === 'frank')!.rolesByTenant, { org_a: 'admin', org_b: 'member' })
    assert.deepEqual(tenancy.find(p => p.handle === 'erin')!.rolesByTenant, { globex: 'member' })
    assert.equal(isMultiTenantTenancy(tenancy), true)
  })
})

// Consolidated from tests/fix-gb-worldgraph-replan-and-earlyexit.test.ts.
describe('World Graph replan and early exit', () => {
  /**
   * Stream A — grey-box world-graph crowding and default persona isolation. Hermetic: in-memory/temp
   * SQLite, synthetic fixtures with no app/route/tenant literals from any benchmark.
   *
   *  1. CapabilityLedger collapses re-sealed `opaque_object_ref` rows onto one canonical node, and the
   *     planner capability ranking keeps every non-opaque capability strictly ahead of opaque refs.
   *  2. Generic grey-box steps in multi-tenant runs never default a peer/secondary-tenant or multi-tenant
   *     persona onto control/variant; explicit cross-tenant steps keep them.
   */

  const ORIGIN_A = 'https://api.service.example.invalid'
  const ORIGIN_B = 'https://edge.service.example.invalid'
  const digest = (seed: number) => seed.toString(16).padStart(64, '0')

  function capInput(overrides: Partial<AddCapabilityInput> & Pick<AddCapabilityInput, 'capId' | 'kind'>): AddCapabilityInput {
    return {
      provenance: 'runtime_discovery', tenantScope: 'tenant_one', actorPersona: 'attacker_low', serviceOrigin: ORIGIN_A,
      surface: 'http', artifactDigest: digest(1), artifactSummary: 'synthetic sealed handle', createdAtMs: 1_000,
      ...overrides,
    }
  }

  // ---------------------------------------------------------------------------
  // Fix 1 — capability_nodes dedup + non-opaque-first world-graph ranking
  // ---------------------------------------------------------------------------

  test('Fix 1: re-sealed opaque_object_ref collapses onto one canonical node; distinct tuples and non-opaque lineage rows are kept', () => {
    const ledger = new CapabilityLedger(':memory:', { runId: 'run-dedup' })
    try {
      const first = ledger.addCapability(capInput({ capId: 'cap:hop_r1:ref', kind: 'opaque_object_ref', createdAtMs: 1_000 }))
      for (let i = 2; i <= 90; i += 1) {
        const again = ledger.addCapability(capInput({ capId: `cap:hop_r${i}:ref`, kind: 'opaque_object_ref', createdAtMs: 1_000 + i }))
        assert.equal(again.capId, first.capId, 'duplicate canonical tuple returns the canonical node')
      }
      assert.equal(ledger.listCapabilities({ kind: 'opaque_object_ref' }).length, 1, '90 re-seals of one artifact persist exactly one row')
      assert.equal(ledger.getCapability('cap:hop_r2:ref'), null, 'duplicate capId is never inserted')

      // A different tenant / actor / origin / artifact is a different capability.
      ledger.addCapability(capInput({ capId: 'cap:hop_t2:ref', kind: 'opaque_object_ref', tenantScope: 'tenant_two' }))
      ledger.addCapability(capInput({ capId: 'cap:hop_p2:ref', kind: 'opaque_object_ref', actorPersona: 'attacker_other' }))
      ledger.addCapability(capInput({ capId: 'cap:hop_o2:ref', kind: 'opaque_object_ref', serviceOrigin: ORIGIN_B }))
      ledger.addCapability(capInput({ capId: 'cap:hop_d2:ref', kind: 'opaque_object_ref', artifactDigest: digest(2) }))
      assert.equal(ledger.listCapabilities({ kind: 'opaque_object_ref' }).length, 5)

      // Non-opaque kinds keep per-hop rows: their capIds anchor derived/value-binding causal lineage.
      ledger.addCapability(capInput({ capId: 'cap:hop_s1:session', kind: 'identity_session', artifactDigest: digest(9) }))
      ledger.addCapability(capInput({ capId: 'cap:hop_s2:session', kind: 'identity_session', artifactDigest: digest(9), createdAtMs: 2_000 }))
      assert.equal(ledger.listCapabilities({ kind: 'identity_session' }).length, 2)

      // Same capId is still a hard duplicate error (unchanged contract).
      assert.throws(() => ledger.addCapability(capInput({ capId: 'cap:hop_r1:ref', kind: 'opaque_object_ref' })), /already exists/)
    } finally {
      ledger.close()
    }
  })

  test('Fix 1: rankCapabilitiesForPlanner keeps signing_material / identity_session / scoped_token ahead of heavy opaque volume', () => {
    const opaque: WorldGraphCapability[] = Array.from({ length: 3177 }, (_, i) => ({
      capId: `cap:hop_o${i}:ref`, kind: 'opaque_object_ref', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one',
    }))
    const highValue: WorldGraphCapability[] = [
      { capId: 'cap:hop_k:key', kind: 'signing_material', surface: 'http', serviceOrigin: ORIGIN_B, tenantScope: 'tenant_one' },
      { capId: 'cap:hop_s:session', kind: 'identity_session', surface: 'idp', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one' },
      { capId: 'cap:hop_t:tok', kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_B, tenantScope: 'tenant_one' },
      { capId: 'cap:hop_h:state', kind: 'state_handle', surface: 'async_job', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one' },
    ]
    const ranked = rankCapabilitiesForPlanner([...opaque.slice(0, 1500), ...highValue, ...opaque.slice(1500)], { limit: 16 })
    assert.deepEqual(ranked.slice(0, 4).map(c => c.kind), ['signing_material', 'identity_session', 'scoped_token', 'state_handle'])
    assert.ok(ranked.filter(c => c.kind === 'opaque_object_ref').length <= 4, 'opaque refs are capped')
    assert.ok(ranked.length <= 16)
    assert.deepEqual(rankCapabilitiesForPlanner(opaque, { opaqueCap: 0 }), [], 'opaqueCap=0 drops all opaque refs')
  })

  // ---------------------------------------------------------------------------
  // Fix 4 — generic grey-box steps never default peer/secondary-tenant personas
  // ---------------------------------------------------------------------------

  const ROSTER = [
    { handle: 'member_b', roleLabel: 'member', tenantRef: 'org_b', privilege: 'member', configIndex: 0 },
    { handle: 'viewer_b', roleLabel: 'viewer', tenantRef: 'org_b', privilege: 'viewer', configIndex: 1 },
    { handle: 'dual_member', roleLabel: 'member [memberships=org_a:member,org_b:member]', tenantRef: null, privilege: 'member', configIndex: 2 },
    { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'member', configIndex: 3 },
    { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated', configIndex: 4 },
  ]
  const PEER_OR_MULTI = new Set(['member_b', 'viewer_b', 'dual_member'])

  test('Fix 4: generic grey-box investigation in a multi-tenant run defaults to attacker-side primary-tenant personas only', () => {
    const generic = {
      title: 'Project listing and search inspection for org_a',
      hypothesis: 'Inspect the org_a project listing and search endpoints for an access boundary gap.',
      category: 'broken-access-control',
    }
    const sel = selectGreyBoxChainPersonas({ personas: ROSTER, step: generic, capabilityTier: 2 })
    assert.equal(sel.controlPersona?.handle, 'member_a')
    assert.ok(!sel.variantPersona || !PEER_OR_MULTI.has(sel.variantPersona.handle), `variant ${sel.variantPersona?.handle} must not be a peer/secondary-tenant persona`)
    assert.notEqual(sel.variantPersona?.handle, 'admin_a', 'variant stays non-elevated')

    // Explicitly-named persona and explicit cross-tenant / BOLA steps keep peer personas.
    const named = selectGreyBoxChainPersonas({ personas: ROSTER, step: { ...generic, hypothesis: `${generic.hypothesis} [acting_persona=viewer_b]` }, capabilityTier: 2 })
    assert.equal(named.variantPersona?.handle, 'viewer_b', 'explicit acting_persona tag is honoured')
    const crossTenant = selectGreyBoxChainPersonas({
      personas: ROSTER, capabilityTier: 2,
      step: { title: 'Cross-tenant BOLA on project items', hypothesis: 'Replay org_a project items as another tenant member to test tenant isolation.', category: 'broken-access-control', skills: ['bola-idor-race'] },
    })
    assert.ok(crossTenant.variantPersona && PEER_OR_MULTI.has(crossTenant.variantPersona.handle), 'explicit cross-tenant step keeps a peer-tenant variant')
  })

  test('Fix 4: --no-llm / tier 0 and single-tenant runs are unchanged', () => {
    const step = { title: 'Generic listing probe', hypothesis: 'Inspect listing endpoints.', category: 'broken-access-control' }
    const tier0 = selectGreyBoxChainPersonas({ personas: ROSTER, step, capabilityTier: 0 })
    assert.equal(tier0.controlPersona?.handle, 'member_b', 'tier 0 keeps legacy first-configured selection')
    const noLlm = selectGreyBoxChainPersonas({ personas: ROSTER, step, capabilityTier: 2, noLlm: true })
    assert.equal(noLlm.controlPersona?.handle, 'member_b')
    const singleTenant = ROSTER.filter(p => p.tenantRef === 'org_a')
    const single = selectGreyBoxChainPersonas({ personas: singleTenant, step, capabilityTier: 2 })
    assert.equal(single.controlPersona?.handle, 'member_a')
  })
})

// Consolidated from tests/fix-persona-spine.test.ts.
describe('persona privilege ladder spine', () => {
  /**
   * fix-persona-spine: universal Lowest-Privilege Persona Ranking Spine.
   *
   *   1. `classifyPersonaMetadata` ladder: lowest tier (anon / outsider / non-member / guest / viewer / external)
   *      rank 0 < standard member/user rank 1 < multi_tenant 2 < revoked_stale 3 < elevated 4-5.
   *   2. `resolveRunPersonas` preserves `approvedPersonaIds` order; `publicPersonasFromGrant` and the PTC exploiter
   *      persona descriptors keep structured `privilege` / `tenantRef` / `configIndex`.
   *   3. Phase-0 / sibling-verb / floor-lane / deterministic-engine persona choice goes through the one spine
   *      (`rankPersonasLowestPrivFirst`): never alphabetical, elevated / revoked / multi-tenant never default.
   */

  describe('classifyPersonaMetadata universal rank ladder', () => {
    test('lowest-tier role labels rank 0, strictly below standard member/user/standard (rank 1)', () => {
      for (const role of ['outsider', 'anon', 'anonymous', 'guest', 'viewer', 'non_member', 'non-member', 'external', 'read-only', 'unauthenticated']) {
        const cls = classifyPersonaMetadata({ handle: `p_${role}`, roleLabel: role })
        assert.equal(cls.rank, 0, `${role} must be rank 0`)
        assert.equal(cls.tier, 'low', `${role} must be tier low`)
        assert.equal(isDefaultLowPrivPersona(cls), true)
      }
      for (const role of ['member', 'user', 'standard', 'customer', 'employee']) {
        const cls = classifyPersonaMetadata({ handle: `p_${role}`, roleLabel: role })
        assert.equal(cls.rank, 1, `${role} must be rank 1`)
        assert.equal(cls.tier, 'standard', `${role} must be tier standard`)
        assert.equal(isDefaultLowPrivPersona(cls), true)
      }
      // Handle-only fallback follows the same ladder (outsider no longer inverted behind member_b).
      assert.equal(classifyPersonaMetadata({ handle: 'outsider' }).rank, 0)
      assert.equal(classifyPersonaMetadata({ handle: 'member_b' }).rank, 1)
    })

    test('explicit privilege: viewer/low -> 0, member -> 1, member + lowest-tier roleLabel -> 0', () => {
      assert.equal(classifyPersonaMetadata({ handle: 'v', privilege: 'viewer', tenantRef: 'org_a' }).rank, 0)
      assert.equal(classifyPersonaMetadata({ handle: 'g', privilege: 'guest' }).rank, 0)
      assert.equal(classifyPersonaMetadata({ handle: 'l', privilege: 'low' }).rank, 0)
      const member = classifyPersonaMetadata({ handle: 'member_b', privilege: 'member', roleLabel: 'member (org_b)', tenantRef: 'org_b' })
      assert.equal(member.rank, 1)
      assert.equal(member.tier, 'standard')
      const outsider = classifyPersonaMetadata({ handle: 'outsider', privilege: 'member', roleLabel: 'outsider (no org membership)' })
      assert.equal(outsider.rank, 0)
      assert.equal(outsider.tier, 'low')
      const nonMember = classifyPersonaMetadata({ handle: 'nm', privilege: 'member', roleLabel: 'non_member' })
      assert.equal(nonMember.rank, 0)
    })

    test('full ladder: low 0 < standard 1 < multi_tenant 2 < revoked_stale 3 < elevated 4-5', () => {
      const ranks = {
        low: classifyPersonaMetadata({ handle: 'x', roleLabel: 'outsider' }),
        standard: classifyPersonaMetadata({ handle: 'x', privilege: 'member', tenantRef: 'org_a' }),
        multi: classifyPersonaMetadata({ handle: 'x', privilege: 'member', tenants: ['org_a', 'org_b'] }),
        revoked: classifyPersonaMetadata({ handle: 'x', privilege: 'member', roleLabel: 'revoked member' }),
        mod: classifyPersonaMetadata({ handle: 'x', roleLabel: 'moderator' }),
        admin: classifyPersonaMetadata({ handle: 'x', privilege: 'admin', tenantRef: 'org_a' }),
      }
      assert.deepEqual(
        Object.values(ranks).map(c => [c.tier, c.rank]),
        [['low', 0], ['standard', 1], ['multi_tenant', 2], ['revoked_stale', 3], ['elevated', 4], ['elevated', 5]],
      )
      // A revoked role label wins over a non-elevated privilege enum (the enum cannot express revocation).
      assert.equal(ranks.revoked.revokedStale, true)
      assert.equal(isDefaultLowPrivPersona(ranks.multi), false)
      assert.equal(isDefaultLowPrivPersona(ranks.revoked), false)
      assert.equal(isDefaultLowPrivPersona(ranks.admin), false)
    })
  })

  describe('lowest-privilege ordering spine', () => {
    const personas = [
      { handle: 'admin_a', roleLabel: 'admin (org_a)', privilege: 'admin', tenantRef: 'org_a' },
      { handle: 'member_b', roleLabel: 'member (org_b)', privilege: 'member', tenantRef: 'org_b' },
      { handle: 'revoked_x', roleLabel: 'revoked member', privilege: 'member', tenantRef: 'org_a' },
      { handle: 'dual_m', roleLabel: 'member', privilege: 'member', tenants: ['org_a', 'org_b'] },
      { handle: 'outsider', roleLabel: 'outsider (no org membership)', privilege: 'member', tenantRef: null },
      { handle: 'member_a', roleLabel: 'member (org_a)', privilege: 'member', tenantRef: 'org_a' },
    ]

    test('outsider beats member_b (never alphabetical); configured order breaks rank ties', () => {
      assert.ok('member_b' < 'outsider', 'alphabetical order would wrongly put member_b first')
      assert.deepEqual(
        sortPersonasLowestPrivFirst(personas).map(p => p.handle),
        ['outsider', 'member_b', 'member_a', 'dual_m', 'revoked_x', 'admin_a'],
      )
      const withIndex = [{ handle: 'member_a', configIndex: 5 }, { handle: 'member_c', configIndex: 1 }]
      assert.deepEqual(sortPersonasLowestPrivFirst(withIndex).map(p => p.handle), ['member_c', 'member_a'])
    })

    test('elevated / revoked_stale / multi_tenant are excluded from default low-priv origin personas', () => {
      const ranked = rankPersonasLowestPrivFirst(personas.map(p => p.handle), h => personas.find(p => p.handle === h)!)
      const lowPriv = ranked.filter(entry => isDefaultLowPrivPersona(entry.cls)).map(entry => entry.item)
      assert.deepEqual(lowPriv, ['outsider', 'member_b', 'member_a'])
      const nonDefault = rankPersonasLowestPrivFirst([personas[0]!, personas[2]!, personas[3]!], p => p)
      assert.equal(nonDefault.some(entry => isDefaultLowPrivPersona(entry.cls)), false)
    })
  })

  describe('approved order and structured metadata survive end-to-end', () => {
    test('resolveRunPersonas preserves approvedPersonaIds order regardless of SQLite row order', (t: TestContext) => {
      const { storage } = makeStore(t, 'kovo-fix-persona-spine-vault-')
      const origin = 'https://app.persona-spine.example'
      const project = storage.createProject({ requestId: randomUUID(), name: 'Persona spine', seeds: [origin], environment: 'local-lab' })
      const make = (handle: string, privilege: 'admin' | 'member', tenantRef: string | null) => createProjectPersona(storage, {
        requestId: randomUUID(), projectId: project.id, handle, roleLabel: handle, privilege, tenantRef,
        originAllowlist: [origin], authKind: 'bearer', secret: `${handle}-secret-value`, canaryMarkers: [],
      })
      const admin = make('admin_a', 'admin', 'org_a')
      const memberB = make('member_b', 'member', 'org_b')
      const outsider = make('outsider', 'member', null)
      const resolved = resolveRunPersonas(storage, project.id, [outsider.id, admin.id, memberB.id])
      assert.deepEqual([...resolved.keys()], ['outsider', 'admin_a', 'member_b'])
      assert.equal(resolved.get('member_b')?.tenantRef, 'org_b')
      assert.equal(resolved.get('admin_a')?.privilege, 'admin')
      const reversed = resolveRunPersonas(storage, project.id, [memberB.id, outsider.id])
      assert.deepEqual([...reversed.keys()], ['member_b', 'outsider'])
    })

  })

  describe('deterministic-engine personaPicks', () => {
    const engine = (handle: string, roleLabel: string, privilege: EnginePersona['privilege'], tenant?: string): EnginePersona =>
      ({ handle, roleLabel, privilege, ...(tenant ? { tenant } : {}) })

    test('lowestPriv is the lowest-rank default persona while owner/crossTenant BOLA pairs stay stable', () => {
      // Low-priv-first input order (as produced by the floor lane): outsider carries privilege=member but no tenant.
      const personas = [
        engine('outsider', 'outsider (no org membership)', 'member'),
        engine('member_a', 'member (org_a)', 'member', 'org_a'),
        engine('member_b', 'member (org_b)', 'member', 'org_b'),
        engine('admin_a', 'admin (org_a)', 'admin', 'org_a'),
      ]
      const picks = personaPicks(personas)
      assert.equal(picks.lowestPriv?.handle, 'outsider')
      assert.equal(picks.owner?.handle, 'member_a', 'a tenant-less outsider never becomes the BOLA owner')
      assert.equal(picks.crossTenant?.handle, 'member_b')
      assert.equal(picks.admin?.handle, 'admin_a')
      // The outsider shares no tenant with the owner, so passive owner-slot reads stay with the owner.
      assert.equal(picks.passiveReader?.handle, 'member_a')
    })

    test('same-tenant lowest-privilege persona becomes the passive reader; elevated never does', () => {
      const personas = [
        engine('viewer_a', 'viewer (org_a)', 'viewer', 'org_a'),
        engine('owner_a', 'owner (org_a)', 'owner', 'org_a'),
        engine('member_b', 'member (org_b)', 'member', 'org_b'),
      ]
      const picks = personaPicks(personas)
      assert.equal(picks.lowestPriv?.handle, 'viewer_a')
      assert.equal(picks.passiveReader?.handle, 'viewer_a')
      assert.equal(picks.owner?.handle, 'owner_a')
      assert.equal(picks.crossTenant?.handle, 'member_b')
      assert.equal(picks.lower?.handle, 'viewer_a')
      const elevatedOnly = personaPicks([engine('admin_a', 'admin', 'admin', 'org_a'), engine('owner_x', 'owner', 'owner', 'org_a')])
      assert.equal(elevatedOnly.lowestPriv, undefined)
      assert.equal(elevatedOnly.passiveReader?.handle, elevatedOnly.owner?.handle)
    })
  })

  describe('phase0-sibling-verbs low-privilege persona selection', () => {
    test('structured outsider (privilege=member) beats member_b and a preferred member_b persona', async (t: TestContext) => {
      const authHeaders: Array<string | undefined> = []
      const fx = await startHttpFixture(t, (req, _body, res) => {
        authHeaders.push(typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined)
        res.statusCode = 404
        res.end()
      })
      const { storage } = makeStore(t, 'kovo-fix-persona-spine-sv-')
      const { runId, run } = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 200 })
      const persona = (handle: string, roleLabel: string, privilege: 'admin' | 'member', tenantRef: string | null): [string, ResolvedPersona] => [handle, {
        id: `p-${handle}`, handle, roleLabel, privilege, tenantRef, originAllowlist: [fx.origin],
        authKind: 'bearer', headerName: null, secret: `${handle}-token`, canaryMarkers: [],
      }]
      const grant: Grant = {
        ...makeLabGrant(fx.origin),
        personas: new Map([
          persona('admin_a', 'admin', 'admin', 'org_a'),
          persona('member_b', 'member', 'member', 'org_b'),
          persona('outsider', 'outsider (no org membership)', 'member', null),
        ]),
      }
      const candidates = extractSiblingVerbCandidates({
        endpoints: [
          { origin: fx.origin, method: 'PATCH', path: '/api/orders/123/rebind' },
          { origin: fx.origin, method: 'POST', path: '/api/payouts/456/approve' },
        ],
      })
      assert.ok(candidates.length > 0)
      await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => probeSiblingVerbCandidates({
        storage, runId, scopeRevision: run.scopeRevision, broker: new RequestBroker({ rejectUnauthorized: false }), grant,
        signal: AbortSignal.timeout(10_000), candidates, personas: ['admin_a', 'member_b', 'outsider'],
        originStates: new Map([[fx.origin, { requestsUsed: 0, perOriginCap: 50, persona: 'member_b' }]]),
      }))
      assert.ok(authHeaders.length > 0)
      assert.ok(authHeaders.every(h => h === 'Bearer outsider-token'), `expected outsider token only, got: ${authHeaders.join(', ') || '(none)'}`)
    })
  })
})
