/**
 * Hermetic unit tests for `agents/fix-gb-budget-secret-cap-and-bola-filter`:
 *   Fix 1: Dynamic step budget grey-box floor (`computeDynamicStepBudget`).
 *   Fix 3: attacker-side persona selection in `buildGreyBoxMultiHopProofObligation` for public
 *          search/collection entry hops.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { computeDynamicStepBudget } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  buildGreyBoxMultiHopProofObligation,
  formatCanonicalChainHops,
  MODE_A_COMPOSITE_PROOF_DIRECTIVE,
} from '../src/server/orchestration/planner/greybox-multihop.ts'
import { sortPersonasLowPrivFirst } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { WorldGraphDeclaredOperation } from '../src/server/discovery/graph/world-graph.ts'
import type { Fact } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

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
