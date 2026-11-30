/**
 * Fast hermetic unit tests for universal LLM-driven grey-box multi-hop synthesis,
 * World Graph OpenAPI/capability projection, Mode-A composite proof brief parity,
 * structured low-priv persona ordering, and strike-1 preflight / composite rejection hints.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'
import {
  buildWorldGraphSnapshot,
  collectOpenChainHypotheses,
  collectWorldGraphFromStore,
  GREY_BOX_WORLD_GRAPH_BYTE_BUDGET,
  serializeWorldGraph,
  type WorldGraphSnapshot,
} from '../src/server/discovery/graph/world-graph.ts'
import {
  derivePersonaTenancy,
  isMultiTenantTenancy,
  plannerMessages,
} from '../src/server/llm-planner.ts'
import {
  buildBolaTestQueue,
  FrontierDispatcher,
  isMultiHopChainStep,
  plannerResponseSchema,
  threatModelResponseSchema,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  buildAssignmentBrief,
  renderSettlementSpecDirective,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import {
  settlementSpecDirective,
  summarizeKovoVerifyOutcome,
} from '../src/server/runtime/agent/agent-prompts.ts'
import {
  ExecReconPlanner,
  sortPersonasLowPrivFirst,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import {
  applyCompositeRejectionRepairHint,
  buildGreyBoxMultiHopProofObligation,
  buildGreyBoxThreatModelContext,
  formatCanonicalChainHops,
  MODE_A_COMPOSITE_PROOF_DIRECTIVE,
  preflightSealOnlyKovoVerifyScript,
  prepareMultiHopChainStepForPersistence,
  structuredPersonasFromGrant,
} from '../src/server/orchestration/planner/greybox-multihop.ts'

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

test('Pillar 1: grey-box World Graph projects OpenAPI declaredOperations, non-secret capabilities, and chain_hypothesis openChains', async t => {
  const { storage } = makeStore(t, 'kovo-gb-mh-p1-')
  const { projectId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_SVC], tier: 2 })
  storage.importProjectSpec({
    requestId: 'spec-1',
    projectId,
    name: 'api-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_API,
    content: SAMPLE_OPENAPI,
  })
  const asset = run.candidates.find(c => c.origin === ORIGIN_API)!
  const worker = storage.makeWorker(run, 'investigation', asset, 'probe', 'grey-box seed', { sourceOrigins: [ORIGIN_API] })

  storage.upsertEndpoint({ runId: run.id, scopeRevision: run.scopeRevision, origin: ORIGIN_SVC, method: 'POST', pathTemplate: '/internal/export', source: 'openapi', riskScore: 90 })
  const ledger = storage.capabilityLedger(run.id)
  ledger.addCapability({
    capId: 'cap:hop_1:job_tok',
    kind: 'scoped_token',
    provenance: 'derived_hop',
    tenantScope: 'org_b',
    actorPersona: 'member_a',
    serviceOrigin: ORIGIN_API,
    surface: 'http',
    artifactDigest: 'a'.repeat(64),
    metadata: { endpoint: '/v1/jobs/:jobId/token', secretValueShouldNotProject: 'never' },
  })
  ledger.addCapability({
    capId: 'cap:hop_seed_static:ignored',
    kind: 'scoped_token',
    provenance: 'static_analysis',
    tenantScope: 'org_b',
    actorPersona: 'member_a',
    serviceOrigin: ORIGIN_API,
    surface: 'http',
    artifactDigest: 'b'.repeat(64),
    metadata: { endpoint: '/v1/static' },
  })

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

  const snap = collectWorldGraphFromStore(storage, run, {
    approvedOrigins: [ORIGIN_API, ORIGIN_SVC],
    programGraph: null,
    byteBudget: GREY_BOX_WORLD_GRAPH_BYTE_BUDGET,
  })

  assert.ok(snap.declaredOperations && snap.declaredOperations.length >= 3, 'declaredOperations projected in grey-box')
  const jobPost = snap.declaredOperations!.find(op => op.method === 'POST' && op.pathTemplate === '/v1/jobs')
  assert.ok(jobPost, 'OpenAPI POST /v1/jobs operation extracted')
  assert.equal(jobPost!.authRequirement, 'bearerAuth')
  assert.deepEqual(jobPost!.params, ['tenantId'])
  assert.deepEqual(jobPost!.bodyKeys, ['targetOrg', 'exportFormat'])
  const tokGet = snap.declaredOperations!.find(op => op.method === 'GET' && op.pathTemplate.includes('/ticket'))
  assert.equal(tokGet?.authRequirement, 'none')

  assert.equal(snap.capabilities?.length, 1, 'only non-static derived capabilities projected')
  assert.deepEqual(snap.capabilities![0], {
    capId: 'cap:hop_1:job_tok',
    kind: 'scoped_token',
    surface: 'http',
    serviceOrigin: ORIGIN_API,
    tenantScope: 'org_b',
    endpoint: '/v1/jobs/:id/token',
  })

  assert.ok(snap.openChains.some(c => c.id === chainFact.id && c.declaredHops === 3), 'chain_hypothesis lights up openChains')
  const openForHold = collectOpenChainHypotheses(storage, run)
  assert.ok(openForHold.some(c => c.id === chainFact.id && c.declaredHops === 3), 'collectOpenChainHypotheses includes chain_hypothesis')

  const serialized = serializeWorldGraph(snap, 2048)
  assert.ok(Buffer.byteLength(serialized, 'utf8') <= 2048, 'serializer strictly respects byte budget')
  const parsed = JSON.parse(serialized) as WorldGraphSnapshot
  assert.equal(
    (parsed.declaredOperations?.length ?? 0) + (parsed.truncation.omittedDeclaredOperations ?? 0),
    snap.declaredOperations!.length + (snap.truncation.omittedDeclaredOperations ?? 0),
    'omittedDeclaredOperations accounting stays exact',
  )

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

test('Pillar 2: schemas, grey-box LLM-only threat-model context, plannerMessages, derivePersonaTenancy, and chain_hypothesis persistence', async t => {
  // 2a) Zod schemas accept structured multi-hop fields on both initialSteps and newSteps
  const tmValid = threatModelResponseSchema.safeParse({
    summary: 'Grey-box threat model',
    entries: [{ origin: ORIGIN_API, riskTier: 'high', rationale: 'api host' }],
    initialSteps: [{
      title: 'Cross-service export chain',
      hypothesis: 'Multi-hop chain',
      origins: [ORIGIN_API, ORIGIN_SVC],
      stepKind: 'multi_hop_chain',
      chainHops: [
        { hop: 1, origin: ORIGIN_API, method: 'POST', endpoint: '/v1/jobs', role: 'member_a' },
        { hop: 2, origin: ORIGIN_SVC, method: 'POST', endpoint: '/internal/export', role: 'member_a' },
      ],
      terminalVulnClass: 'cross_tenant_export',
    }],
  })
  assert.equal(tmValid.success, true)
  const planValid = plannerResponseSchema.safeParse({
    summary: 'Consolidate hops',
    newSteps: [{
      title: 'End-to-end consolidation',
      hypothesis: 'Combine observed hops',
      origins: [ORIGIN_API, ORIGIN_SVC],
      stepKind: 'multi_hop_chain',
      chainHops: [
        { hop: 1, method: 'POST', endpoint: '/v1/jobs' },
        { hop: 2, method: 'GET', endpoint: '/v1/jobs/:id/token' },
        { hop: 3, origin: ORIGIN_SVC, method: 'POST', endpoint: '/internal/export' },
      ],
      terminalVulnClass: 'cross_tenant_export',
    }],
  })
  assert.equal(planValid.success, true)
  const tooManyHops = plannerResponseSchema.safeParse({
    newSteps: [{
      title: 'Too many hops',
      hypothesis: 'h',
      origins: [ORIGIN_API],
      chainHops: Array.from({ length: 9 }, (_, i) => ({ hop: i + 1, endpoint: `/h${i + 1}` })),
    }],
  })
  assert.equal(tooManyHops.success, false, 'chainHops enforces max(8)')

  // 2b) Strictly 0% execution when --no-llm / capabilityTier === 0 / sourceMounted
  const baseGbInput = {
    sourceMounted: false,
    capabilityTier: 2,
    profilesCount: 1,
    approvedOrigins: [ORIGIN_API, ORIGIN_SVC],
    specs: [{ name: 'spec.json', kind: 'openapi', origin: ORIGIN_API, content: SAMPLE_OPENAPI }],
    endpoints: [{ origin: ORIGIN_SVC, method: 'POST', pathTemplate: '/internal/export' }],
    endpointParams: [{ origin: ORIGIN_SVC, method: 'POST', pathTemplate: '/internal/export', name: 'bundleToken' }],
    apiDependencies: [{ resourceKey: 'jobId' }],
    personas: [
      { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated' },
      { handle: 'outsider', roleLabel: 'external', tenantRef: null, privilege: null },
      { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'low' },
    ],
  }
  assert.equal(buildGreyBoxThreatModelContext({ ...baseGbInput, capabilityTier: 0 }), null, 'no-llm tier 0 returns null')
  assert.equal(buildGreyBoxThreatModelContext({ ...baseGbInput, profilesCount: 0 }), null, 'no-llm 0 profiles returns null')
  assert.equal(buildGreyBoxThreatModelContext({ ...baseGbInput, sourceMounted: true }), null, 'white-box returns null')
  const gbCtx = buildGreyBoxThreatModelContext(baseGbInput)
  assert.ok(gbCtx, 'grey-box LLM-enabled builds compact OpenAPI catalog context')
  assert.ok(gbCtx!.specs.some(s => s.origin === ORIGIN_API && s.preview.includes('POST /v1/jobs') && s.preview.includes('targetOrg')))
  assert.ok(gbCtx!.specs.some(s => s.origin === ORIGIN_SVC && s.preview.includes('POST /internal/export') && s.preview.includes('bundleToken')))
  assert.equal(gbCtx!.observation.kind, 'greybox_multihop_synthesis')

  // 2c) derivePersonaTenancy retains tenantless personas + low-priv order + outsider/anon tokens
  const tenancy = derivePersonaTenancy([
    { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated' },
    { handle: 'outsider', roleLabel: 'external', tenantRef: null, privilege: null },
    { handle: 'anon_guest', roleLabel: 'unauthenticated', tenantRef: null, privilege: null },
    { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'low' },
  ])
  assert.deepEqual(tenancy.find(t => t.handle === 'outsider')?.rolesByTenant, { _none: 'external' })
  assert.deepEqual(tenancy.find(t => t.handle === 'anon_guest')?.rolesByTenant, { _none: 'unauthenticated' })
  assert.ok(tenancy.findIndex(t => t.handle === 'member_a') < tenancy.findIndex(t => t.handle === 'admin_a'), 'low-priv ordered before elevated')
  assert.equal(isMultiTenantTenancy(tenancy), false, '_none does not falsely trigger multi-tenant')

  // 2d) plannerMessages includes grey-box multi-hop synthesis & consolidation guidance when codeRoutes is empty
  const gbSnap = buildWorldGraphSnapshot({
    runId: 'run-1',
    approvedOrigins: [ORIGIN_API],
    endpoints: [{ origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/jobs' }],
    exchanges: [],
    specs: [{ name: 's', kind: 'openapi', origin: ORIGIN_API, content: SAMPLE_OPENAPI }],
  })
  const msg = plannerMessages({
    runId: 'run-1', goal: 'verify chains', roundNo: 2, snapshot: gbSnap,
    approvedOrigins: [ORIGIN_API], profiles: [], remainingStepCap: 4,
  }, '{}', 4)
  assert.ok(msg.systemPrompt.includes('declaredOperations') && msg.systemPrompt.includes('multi_hop_chain') && msg.systemPrompt.includes('ctx.prove_composite'))
  assert.ok(msg.user.includes('stepKind') && msg.user.includes('chainHops') && msg.user.includes('terminalVulnClass'))

  // 2e) prepareMultiHopChainStepForPersistence creates chain_hypothesis fact, skills, dependsOnFactIds, directive, lane/budgetClass
  const { storage } = makeStore(t, 'kovo-gb-mh-p2-')
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_SVC], tier: 2 })
  const asset = run.candidates.find(c => c.origin === ORIGIN_API)!
  const worker = storage.makeWorker(run, 'investigation', asset, 'tm', 'threat model anchor', { sourceOrigins: [ORIGIN_API] })
  const prep = prepareMultiHopChainStepForPersistence({
    storage,
    run,
    anchorWorker: worker,
    step: {
      title: 'Job token to export',
      hypothesis: 'Follow minted job token across services',
      category: 'broken-access-control',
      skills: ['access-control-bola-bfla'],
      stepKind: 'multi_hop_chain',
      chainHops: [
        { hop: 1, origin: ORIGIN_API, method: 'POST', endpoint: '/v1/jobs', role: 'member_a' },
        { hop: 2, origin: ORIGIN_SVC, method: 'POST', endpoint: '/internal/export', role: 'member_a' },
      ],
      terminalVulnClass: 'cross_tenant_export',
    },
    validOrigins: [ORIGIN_API, ORIGIN_SVC],
  })
  assert.equal(prep.isMultiHop, true)
  assert.ok(prep.chainFactId, 'chain_hypothesis fact persisted')
  assert.ok(prep.skills.includes('multihop-chains') && prep.skills.includes('chain-primitives'))
  assert.ok(prep.dependsOnFactIds.includes(prep.chainFactId!))
  assert.ok(prep.hypothesis.includes('Hop 1 (POST /v1/jobs as member_a) -> Hop 2 (POST /internal/export on https://worker.example.invalid as member_a)'))
  assert.ok(prep.hypothesis.includes(MODE_A_COMPOSITE_PROOF_DIRECTIVE))

  const storedChainFacts = storage.listFacts(run.id, { kind: 'chain_hypothesis' })
  assert.equal(storedChainFacts.length, 1)
  assert.equal(storedChainFacts[0]!.id, prep.chainFactId)

  const dispatcher = new FrontierDispatcher()
  dispatcher.registerStepMeta('step-1', { lane: 'chain', budgetClass: 'multi_hop_chain', multiHop: true, hopDepth: prep.hopDepth })
  assert.equal(dispatcher.getStepMeta('step-1')?.lane, 'chain')
  assert.equal(dispatcher.getStepMeta('step-1')?.budgetClass, 'multi_hop_chain')
})

test('Pillar 3: missionKindForStep, grey-box proofObligation + Mode-A recipe, settlement directives, and structured low-priv persona sorting', () => {
  const stepBase = {
    id: 'step-mh',
    runId: 'run-1',
    goalRevision: 1,
    scopeRevision: 1,
    seq: 1,
    title: 'Multi-hop job export chain',
    hypothesis: `${formatCanonicalChainHops([
      { hop: 1, method: 'POST', endpoint: '/v1/jobs' },
      { hop: 2, method: 'POST', endpoint: '/internal/export' },
    ])} ${MODE_A_COMPOSITE_PROOF_DIRECTIVE}`,
    category: 'broken-access-control',
    priority: 90,
    status: 'ready' as const,
    assignedWorkerId: null,
    targetAssetIds: ['a1'],
    skills: ['multihop-chains', 'chain-primitives'],
    dependsOnFactIds: ['fact-1'],
    dependsOnStepIds: [],
    sourceOrigins: [ORIGIN_API],
    specialistProfile: null,
    trialGroupId: null,
    trialIndex: 0,
    createdAt: Date.now(),
    updatedAt: Date.now(),
  }
  assert.equal(isMultiHopChainStep(stepBase), true)
  const missionKind = ExecReconPlanner.prototype.missionKindForStep(stepBase, false)
  assert.equal(missionKind, 'multihop_chain')
  assert.equal(ExecReconPlanner.prototype.missionKindForStep({ ...stepBase, dependsOnStepIds: ['prev'] }, false), 'chain_step_2')
  assert.equal(ExecReconPlanner.prototype.missionKindForStep({ ...stepBase, title: 'Second-order stored check' }, false), 'second_order')

  const obligation = buildGreyBoxMultiHopProofObligation({
    step: stepBase,
    parentFacts: [{
      id: 'fact-1', runId: 'run-1', assignmentId: 'a1', scopeRevision: 1, goalRevision: 1,
      kind: 'note', origin: ORIGIN_API,
      summary: 'Chain hypothesis: Hop 1 (POST /v1/jobs) -> Hop 2 (POST /internal/export)',
      data: { subkind: 'chain_hypothesis', hypothesis: 'Hop 1 (POST /v1/jobs) -> Hop 2 (POST /internal/export)' },
      sourceOrigins: [ORIGIN_API], evidenceIds: [], exchangeIds: [], tainted: false, coldSinceRound: null, digestId: null, createdAt: Date.now(),
    }],
    routes: [{ method: 'POST', path: '/v1/jobs' }],
    controlPersona: { handle: 'member_a' },
    variantPersona: { handle: 'member_b' },
  })
  assert.equal(obligation.route, 'POST /internal/export')
  assert.ok(obligation.deliverable.includes('ctx.chain(...).prove()') && obligation.deliverable.includes('ctx.prove_composite'))

  // Explicit multihop_chain mission keeps multiHopProofContract (Mode-A recipe) even under tight cap
  const briefJson = buildAssignmentBrief({
    missionKind: 'multihop_chain',
    origin: ORIGIN_API,
    routes: [{ method: 'POST', path: '/v1/jobs' }, { method: 'POST', path: '/internal/export' }],
    proofObligation: obligation,
  })
  assert.ok(briefJson.includes('multiHopProofContract') && briefJson.includes('prove_composite'))

  // Settlement directives point multi-hop assignments to ctx.chain(...).prove() / ctx.prove_composite(...)
  const mhSettlement = renderSettlementSpecDirective({ method: 'POST', path: '/internal/export', origin: ORIGIN_API }, 'shape', ['no_spec_shape'], { multiHop: true })
  assert.ok(mhSettlement.includes('ctx.chain(...).prove()') && mhSettlement.includes('ctx.prove_composite'))
  const mhPromptSettlement = settlementSpecDirective({ method: 'POST', path: '/internal/export', params: [], origin: ORIGIN_API }, { multiHop: true })
  assert.ok(mhPromptSettlement.includes('ctx.chain(...).prove()') && mhPromptSettlement.includes('ctx.prove_composite'))

  // Structured persona ordering (privilege + tenantRef + configIndex, never alphabetical)
  const grantPersonas = structuredPersonasFromGrant({
    personas: new Map([
      ['alpha_admin', { handle: 'alpha_admin', roleLabel: 'ops', originAllowlist: [ORIGIN_API], tenantRef: 'org_a', privilege: 'elevated' }],
      ['zeta_low', { handle: 'zeta_low', roleLabel: 'ops', originAllowlist: [ORIGIN_API], tenantRef: 'org_a', privilege: 'low' }],
      ['mid_dual', { handle: 'mid_dual', roleLabel: 'memberships=org_a:member,org_b:member', originAllowlist: [ORIGIN_API], tenantRef: null, privilege: null }],
    ]),
  })
  const sorted = sortPersonasLowPrivFirst(grantPersonas)
  assert.deepEqual(sorted.map(p => p.handle), ['zeta_low', 'mid_dual', 'alpha_admin'])

  // testPersonasForOwner via buildBolaTestQueue excludes elevated/revokedStale and puts anonymous/rank-0 ahead of higher-rank personas
  const bola = buildBolaTestQueue(
    [],
    [
      { handle: 'owner_a', roleLabel: 'member', privilege: 'low', originAllowlist: [ORIGIN_API] },
      { handle: 'admin_x', roleLabel: 'admin', privilege: 'elevated', originAllowlist: [ORIGIN_API] },
      { handle: 'former_x', roleLabel: 'former staff', privilege: 'revoked', originAllowlist: [ORIGIN_API] },
      { handle: 'dual_b', roleLabel: 'memberships=org_a:member,org_b:member', originAllowlist: [ORIGIN_API] },
      { handle: 'editor_b', roleLabel: 'editor', originAllowlist: [ORIGIN_API] },
    ],
    new Set([ORIGIN_API]),
    [{
      id: 's1', runId: 'run-1', origin: ORIGIN_API, method: 'GET', endpoint: '/v1/docs',
      resourceKey: 'docId', resourceId: 'doc_1', ownerPersona: 'owner_a', authenticated: true,
      mediaType: 'application/json', createdAt: Date.now(), updatedAt: Date.now(),
    }],
  )
  assert.equal(bola.length, 1)
  assert.deepEqual(bola[0]!.testAsPersonas, ['anonymous', 'editor_b', 'dual_b'])
})

test('Pillar 4: strike-1 kovo_verify preflight rejects seal-only scripts and composite rejections return Mode-A repair hint', () => {
  const sealOnly = `
    const r = await ctx.http_send('/v1/jobs', { as: 'member_a', role: 'probe' })
    await ctx.seal_capability({ exchange: r, hopReceiptId: '1', slot: 'tok', jsonPath: '$.token' })
    // ctx.prove_composite({ fake: true }) -- commented out must not bypass preflight
    return ctx.result({ title: 'checkpoint' })
  `
  const blocked = preflightSealOnlyKovoVerifyScript(sealOnly)
  assert.ok(blocked, 'seal-only script rejected on strike 1 before container launch')
  assert.equal(blocked!.confirmed, false)
  assert.equal(blocked!.blocked, true)
  assert.equal(blocked!.reason, 'checkpoint_only_preflight')

  for (const validScript of [
    `await ctx.chain('c1').prove()`,
    `await ctx.prove_composite({ chainId: 'c1' })`,
    `await ctx.prove_access_boundary({ url: '/v1/docs/1' })`,
  ]) {
    assert.equal(preflightSealOnlyKovoVerifyScript(validScript), null, `proof script allowed: ${validScript}`)
  }

  for (const code of ['terminal_impact_unproven', 'derived_credential_requires_composite'] as const) {
    const base = summarizeKovoVerifyOutcome({ confirmed: false, reason: code, rejectedBy: code, detail: 'rejected' })
    const repaired = applyCompositeRejectionRepairHint(base, code)
    assert.ok(repaired.usageHint?.includes('ctx.chain(...).prove()') && repaired.usageHint?.includes('ctx.prove_composite'))
    assert.ok(repaired.usageHint?.includes('arm: "control"'))
  }
  const unrelated = summarizeKovoVerifyOutcome({ confirmed: false, reason: 'http_timeout', rejectedBy: 'http_timeout', detail: 'timed out' })
  assert.equal(applyCompositeRejectionRepairHint(unrelated, 'http_timeout').detail, 'timed out')
})
