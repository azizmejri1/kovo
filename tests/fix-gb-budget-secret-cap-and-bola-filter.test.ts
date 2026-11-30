/**
 * Hermetic unit tests for `agents/fix-gb-budget-secret-cap-and-bola-filter`:
 *   Fix 1: Dynamic step budget grey-box floor, active-only step counting (excluding canceled/continuations),
 *          suppressed/cap-starved empty-round guard, and in-flight worker guard on `diminishing_returns`.
 *   Fix 2: 2xx `broker_exchanges.secretMatches` promotion into quarantined `capability_only` CapabilityLedger
 *          nodes (`signing_material` / `scoped_token`) with dedup, zero raw secrets, and EVIDENCE WAKE bump.
 *   Fix 3: `filterBolaQueueForCollectionDiscovery` on worker `bolaTestQueue` injection and attacker-side
 *          persona selection in `buildGreyBoxMultiHopProofObligation` for public search/collection entry hops.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildBolaTestQueue,
  computeDynamicStepBudget,
  coordinatorSchedulerDecision,
  hardChainStepsCeiling,
  isBudgetConsumingChainStep,
  nextPlannerEmptyRounds,
  remainingChainStepBudget,
  selectAssignmentBolaQueueItems,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  classifySecretMatchCapabilityKind,
  promoteExchangeSecretCapabilities,
} from '../src/server/orchestration/exec-exchange.ts'
import {
  buildGreyBoxMultiHopProofObligation,
  filterBolaQueueForCollectionDiscovery,
  formatCanonicalChainHops,
  MODE_A_COMPOSITE_PROOF_DIRECTIVE,
} from '../src/server/orchestration/planner/greybox-multihop.ts'
import { sortPersonasLowPrivFirst } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { CapabilityLedger } from '../src/server/capability-ledger.ts'
import { observePlannerEvidence } from '../src/server/llm-planner.ts'
import type { WorldGraphDeclaredOperation, WorldGraphSnapshot } from '../src/server/discovery/graph/world-graph.ts'
import type { ChainStep, Fact } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN_A = 'https://app.example.test'

function mkStep(overrides: Partial<Pick<ChainStep, 'status' | 'title' | 'skills'>> = {}): Pick<ChainStep, 'status' | 'title' | 'skills'> {
  return {
    status: overrides.status ?? 'ready',
    title: overrides.title ?? 'Investigate endpoint workflow',
    skills: overrides.skills ?? ['multihop-chains'],
  }
}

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

test('Fix 1b: isBudgetConsumingChainStep & remainingChainStepBudget exclude canceled, continuation, and retry rows while honoring hardChainStepsCeiling', () => {
  assert.equal(isBudgetConsumingChainStep(mkStep({ status: 'ready' })), true)
  assert.equal(isBudgetConsumingChainStep(mkStep({ status: 'complete' })), true)
  assert.equal(isBudgetConsumingChainStep(mkStep({ status: 'canceled' })), false)
  assert.equal(isBudgetConsumingChainStep(mkStep({ title: 'Chain step [continuation #1]' })), false)
  assert.equal(isBudgetConsumingChainStep(mkStep({ title: 'Chain step [retry #2]' })), false)
  assert.equal(isBudgetConsumingChainStep(mkStep({ skills: ['chain_continuation:step-1'] })), false)
  assert.equal(isBudgetConsumingChainStep(mkStep({ skills: ['cq5:retry:step-1'] })), false)

  // Mirror the Dev GB failure mode: 20 top-level steps + 42 canceled + 22 continuations = 84 total rows.
  const steps = [
    ...Array.from({ length: 20 }, (_, i) => mkStep({ status: i < 15 ? 'complete' : 'running', title: `Top-level #${i}` })),
    ...Array.from({ length: 42 }, (_, i) => mkStep({ status: 'canceled', title: `Canceled #${i}` })),
    ...Array.from({ length: 22 }, (_, i) => mkStep({ status: 'complete', title: `Work [continuation #${i + 1}]`, skills: ['chain_continuation:x'] })),
  ]
  // With budget 80, only 20 active top-level steps count -> 60 remaining headroom (not 0!).
  assert.equal(remainingChainStepBudget(80, steps), 60)

  // Hard ceiling (300 total rows) still bounds remaining headroom even if most rows are canceled.
  const nearCeiling = Array.from({ length: hardChainStepsCeiling - 3 }, () => mkStep({ status: 'canceled' }))
  assert.equal(remainingChainStepBudget(80, nearCeiling), 3)
})

test('Fix 1c: nextPlannerEmptyRounds & coordinatorSchedulerDecision stop suppressed/cap-starved rounds and active workers from tripping diminishing_returns', () => {
  // Suppressed LLM round (0 provider calls) holds previous streak.
  assert.equal(nextPlannerEmptyRounds({ previous: 1, addedCount: 0, llmRound: true, suppressed: true, remainingStepCap: 40 }), 1)
  // Cap-starved LLM round (remainingStepCap=0) holds previous streak.
  assert.equal(nextPlannerEmptyRounds({ previous: 1, addedCount: 0, llmRound: true, suppressed: false, remainingStepCap: 0 }), 1)
  // Real LLM round with headroom returning 0 steps increments streak.
  assert.equal(nextPlannerEmptyRounds({ previous: 1, addedCount: 0, llmRound: true, suppressed: false, remainingStepCap: 10 }), 2)
  // Adding any step resets streak.
  assert.equal(nextPlannerEmptyRounds({ previous: 2, addedCount: 1, llmRound: true, suppressed: false, remainingStepCap: 10 }), 0)
  // Deterministic (--no-llm) rounds retain legacy increment behavior.
  assert.equal(nextPlannerEmptyRounds({ previous: 1, addedCount: 0, llmRound: false, suppressed: false, remainingStepCap: 0 }), 2)

  // coordinatorSchedulerDecision continues while workers are actively executing high-priority work.
  const baseScheduler = {
    budgetExhausted: false,
    budgetRequests: 5000,
    spentRequests: 100,
    startedAt: Date.now() - 60_000,
    maxDurationMs: 1_800_000,
    coordinatorDone: false,
  }
  const activeDecision = coordinatorSchedulerDecision({
    ...baseScheduler,
    emptyRounds: 2,
    highPriorityQueueEmpty: false,
    inFlightInvestigations: 3,
  })
  assert.equal(activeDecision.decision, 'continue')

  // When no investigation workers are in flight (or high-priority queue is empty), diminishing_returns still stops.
  const idleDecision = coordinatorSchedulerDecision({
    ...baseScheduler,
    emptyRounds: 2,
    highPriorityQueueEmpty: false,
    inFlightInvestigations: 0,
  })
  assert.equal(idleDecision.decision, 'stop')
  assert.equal(idleDecision.reason, 'diminishing_returns')

  const emptyQueueDecision = coordinatorSchedulerDecision({
    ...baseScheduler,
    emptyRounds: 2,
    highPriorityQueueEmpty: true,
    inFlightInvestigations: 2,
  })
  assert.equal(emptyQueueDecision.decision, 'stop')
  assert.equal(emptyQueueDecision.reason, 'diminishing_returns')
})

test('Fix 2: promoteExchangeSecretCapabilities promotes 2xx secretMatches into quarantined capability_nodes (signing_material/scoped_token), deduplicates, never stores raw secrets, and triggers EVIDENCE WAKE', () => {
  // Classification checks (metadata only, zero raw values).
  assert.equal(classifySecretMatchCapabilityKind({ kind: 'key_value', fieldPath: 'body.webhookSigningSalt' }), 'signing_material')
  assert.equal(classifySecretMatchCapabilityKind({ kind: 'key_value', fieldPath: 'body.hmacSecret' }), 'signing_material')
  assert.equal(classifySecretMatchCapabilityKind({ kind: 'key_value', fieldPath: 'body.secret' }), 'signing_material')
  assert.equal(classifySecretMatchCapabilityKind({ kind: 'private_key', fieldPath: 'body' }), 'signing_material')
  assert.equal(classifySecretMatchCapabilityKind({ kind: 'key_value', fieldPath: 'body' }, '/v1/webhooks/config'), 'signing_material')
  assert.equal(classifySecretMatchCapabilityKind({ kind: 'bearer', fieldPath: 'body.scimToken' }), 'scoped_token')
  assert.equal(classifySecretMatchCapabilityKind({ kind: 'key_value', fieldPath: 'body.apiKey' }), 'scoped_token')
  assert.equal(classifySecretMatchCapabilityKind({ kind: 'key_value', fieldPath: 'body.delegationKey' }), 'scoped_token')
  assert.equal(classifySecretMatchCapabilityKind({ kind: 'jwt', fieldPath: 'body.pat' }), 'scoped_token')

  const ledger = new CapabilityLedger(':memory:', { runId: 'run-fix2' })
  try {
    // Non-2xx response must NOT promote.
    const denied = promoteExchangeSecretCapabilities(ledger, {
      runId: 'run-fix2',
      origin: ORIGIN_A,
      method: 'GET',
      pathAndQuery: '/v1/jobs/job-42/trace',
      status: 403,
      personaHandle: 'member_a',
      secretMatches: [{ kind: 'key_value', sha256Prefix: 'abcdef012345', fieldPath: 'body.webhookSigningSalt', count: 1 }],
    })
    assert.equal(denied.promoted.length, 0)
    assert.equal(ledger.listCapabilities().length, 0)

    // 2xx response promotes signing_material and scoped_token, while skipping named_secret and Set-Cookie.
    const first = promoteExchangeSecretCapabilities(ledger, {
      runId: 'run-fix2',
      origin: ORIGIN_A,
      method: 'GET',
      pathAndQuery: '/v1/jobs/job-42/trace?verbose=1',
      status: 200,
      personaHandle: 'member_a',
      exchangeId: 'ex-101',
      secretMatches: [
        { kind: 'key_value', sha256Prefix: 'abcdef012345', fieldPath: 'body.webhookSigningSalt', count: 1 },
        { kind: 'bearer', sha256Prefix: '9876543210fe', fieldPath: 'body.scimToken', count: 1 },
        { kind: 'named_secret', sha256Prefix: '111111111111', fieldPath: 'body.echo', count: 1 },
        { kind: 'credential_header', sha256Prefix: '222222222222', fieldPath: 'headers.set-cookie', count: 1 },
      ],
    })
    assert.equal(first.rejected, 0)
    assert.equal(first.promoted.length, 2)
    const nodes = ledger.listCapabilities()
    assert.equal(nodes.length, 2)
    const signing = nodes.find(n => n.kind === 'signing_material')
    const token = nodes.find(n => n.kind === 'scoped_token')
    assert.ok(signing, 'webhookSigningSalt promoted as signing_material')
    assert.ok(token, 'scimToken promoted as scoped_token')
    assert.equal(signing.promotionStatus, 'capability_only')
    assert.equal(signing.terminalImpactOracleVerified, false)
    assert.equal(signing.metadata.sha256Prefix, 'abcdef012345')
    assert.equal(signing.metadata.field, 'body.webhookSigningSalt')
    assert.equal(signing.metadata.endpoint, '/v1/jobs/:id/trace')
    assert.equal(signing.metadata.actor, 'member_a')
    assert.equal(token.promotionStatus, 'capability_only')

    // Deduplication: hitting another job ID on the same route template with the same sha256Prefix & actor adds 0 rows.
    const dup = promoteExchangeSecretCapabilities(ledger, {
      runId: 'run-fix2',
      origin: ORIGIN_A,
      method: 'GET',
      pathAndQuery: '/v1/jobs/job-99/trace',
      status: 200,
      personaHandle: 'member_a',
      exchangeId: 'ex-102',
      secretMatches: [{ kind: 'key_value', sha256Prefix: 'abcdef012345', fieldPath: 'body.webhookSigningSalt', count: 1 }],
    })
    assert.equal(dup.promoted.length, 0)
    assert.equal(ledger.listCapabilities().length, 2)

    // EVIDENCE WAKE integration: observePlannerEvidence wakes when promoted signing_material enters World Graph.
    const baseSnapshot: WorldGraphSnapshot = {
      version: 1,
      runId: 'run-fix2-wake',
      principals: ['member_a'],
      groups: [],
      edges: [],
      capabilities: [],
      facts: [],
      codeRoutes: [],
      openChains: [],
      declaredOperations: [],
      stats: { endpoints: 0, exchangesSampled: 0, apiDependencies: 0, ledgerEdges: 0, factsSeen: 0 },
      truncation: { omittedGroups: 0, omittedEdges: 0, omittedFacts: 0, omittedCodeRoutes: 0, omittedOpenChains: 0, byteBudget: 32_768 },
    }
    const r0 = observePlannerEvidence('run-fix2-wake', baseSnapshot)
    assert.equal(r0.wake, false)
    const r1 = observePlannerEvidence('run-fix2-wake', {
      ...baseSnapshot,
      capabilities: nodes.map(n => ({
        capId: n.capId,
        kind: n.kind,
        surface: n.surface,
        serviceOrigin: n.serviceOrigin,
        tenantScope: n.tenantScope,
        endpoint: typeof n.metadata.endpoint === 'string' ? n.metadata.endpoint : undefined,
      })),
    })
    assert.equal(r1.wake, true)
    assert.equal(r1.revision, 1)
    assert.ok(r1.delta?.newCapabilities.some(c => c.kind === 'signing_material'), 'EVIDENCE WAKE surfaces new signing_material')
  } finally {
    ledger.close()
  }
})

test('Fix 3a: filterBolaQueueForCollectionDiscovery + selectAssignmentBolaQueueItems never injects search/collection GETs with peer/victim personas in grey-box', () => {
  const personas = sortPersonasLowPrivFirst([
    { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'member', originAllowlist: [ORIGIN_A], configIndex: 0 },
    { handle: 'member_b', roleLabel: 'member', tenantRef: 'org_b', privilege: 'member', originAllowlist: [ORIGIN_A], configIndex: 1 },
    { handle: 'dual_member', roleLabel: 'member (org_a, org_b)', tenantRef: 'org_a,org_b', privilege: 'member', originAllowlist: [ORIGIN_A], configIndex: 2 },
  ])
  const facts: Fact[] = [
    mkFact({
      id: 'f-search',
      kind: 'note',
      summary: 'Observed project search result',
      data: { subkind: 'persona_resource', ownerPersona: 'member_a', resourceId: 'proj-1', endpoint: '/v1/search/projects', method: 'GET', field: 'projectId', status: 200 },
    }),
    mkFact({
      id: 'f-item',
      kind: 'note',
      summary: 'Observed project detail',
      data: { subkind: 'persona_resource', ownerPersona: 'member_a', resourceId: 'proj-1', endpoint: '/v1/projects/proj-1', method: 'GET', field: 'projectId', status: 200 },
    }),
    mkFact({
      id: 'f-audit',
      kind: 'note',
      summary: 'Observed audit log',
      data: { subkind: 'persona_resource', ownerPersona: 'member_a', resourceId: 'aud-1', endpoint: '/v1/audit', method: 'GET', field: 'auditId', status: 200 },
    }),
  ]
  const rawQueue = buildBolaTestQueue(facts, personas, new Set([ORIGIN_A]))
  assert.ok(rawQueue.some(q => q.endpoint === '/v1/search/projects'), 'raw queue contains search collection route before filtering')

  // Grey-box worker path (sourceMounted=false, capabilityTier=2) filters out /v1/search/projects before selection.
  const gbSelected = selectAssignmentBolaQueueItems({
    queue: filterBolaQueueForCollectionDiscovery(rawQueue, { sourceMounted: false, capabilityTier: 2 }),
    targetOrigins: [ORIGIN_A],
    step: {
      title: 'BOLA check across projects and audit',
      hypothesis: 'Test cross-persona access on /v1/search/projects, /v1/projects/proj-1, and /v1/audit',
      category: 'broken-access-control',
      skills: ['bola-idor-race'],
      specialistProfile: 'bola-bfla-specialist',
    },
  })
  assert.equal(gbSelected.some(item => item.endpoint.includes('/v1/search/projects')), false, 'search collection GET stripped from worker bolaTestQueue')
  assert.ok(gbSelected.some(item => item.endpoint === '/v1/projects/proj-1'), 'genuine item BOLA route preserved')
  assert.ok(gbSelected.some(item => item.endpoint === '/v1/audit'), 'high-value audit GET preserved')

  // White-box / tier-0 pass-through preserved.
  assert.equal(filterBolaQueueForCollectionDiscovery(rawQueue, { sourceMounted: true, capabilityTier: 2 }).length, rawQueue.length)
  assert.equal(filterBolaQueueForCollectionDiscovery(rawQueue, { sourceMounted: false, capabilityTier: 0 }).length, rawQueue.length)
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
