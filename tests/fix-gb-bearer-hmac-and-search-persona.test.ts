import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { validateCallerHeaders } from '../src/server/boundary/transport/request-admission.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  collectGreyBoxBehavioralDossier,
  compactBehavioralDossierForPrompt,
  type GreyBoxBehavioralDossier,
} from '../src/server/discovery/providers/greybox-behavioral-dossier.ts'
import type { WorldGraphDeclaredOperation } from '../src/server/discovery/graph/world-graph.ts'
import { buildBolaTestQueue } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  buildGreyBoxOperationPersonaCoverage,
  capGreyBoxRevokedStaleSteps,
  isRevokedStaleStep,
  maintainGreyBoxDispatchQueue,
} from '../src/server/orchestration/planner/greybox-coverage.ts'
import {
  buildGreyBoxMultiHopProofObligation,
  selectGreyBoxChainPersonas,
} from '../src/server/orchestration/planner/greybox-multihop.ts'
import { buildProofWriterSystemPrompt } from '../src/server/proof-writer-specialist.ts'
import {
  KOVO_VERIFY_HELPER_GUIDANCE_MAX_BYTES,
  KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN,
  kovoVerifyHelperGuidance,
  workerInvestigationPrompt,
} from '../src/server/runtime/agent/agent-prompts.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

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

test('Fix 1b: generic investigation dispatch & prompt prefer single-tenant low-priv personas over multi-tenant/dual_member', () => {
  const personasWithDualFirst = [
    { handle: 'dual_member', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null, configIndex: 0, originAllowlist: [ORIGIN_API] },
    { handle: 'member_a', roleLabel: 'member (org_a)', tenantRef: 'org_a', privilege: 'member', configIndex: 1, originAllowlist: [ORIGIN_API] },
    { handle: 'member_b', roleLabel: 'member (org_b)', tenantRef: 'org_b', privilege: 'member', configIndex: 2, originAllowlist: [ORIGIN_API] },
  ]

  // 1) buildBolaTestQueue excludes dual_member on GET search routes and orders single-tenant before multi-tenant elsewhere
  const queue = buildBolaTestQueue(
    [],
    personasWithDualFirst,
    new Set([ORIGIN_API]),
    [
      {
        id: 's1',
        runId: 'r1',
        origin: ORIGIN_API,
        method: 'GET',
        endpoint: '/v1/search/projects',
        resourceKey: 'projectId',
        resourceId: 'proj-1',
        ownerPersona: 'member_a',
        authenticated: true,
        exchangeId: 'ex-1',
        createdAt: 1,
      } as unknown as NonNullable<Parameters<typeof buildBolaTestQueue>[3]>[number],
      {
        id: 's2',
        runId: 'r1',
        origin: ORIGIN_API,
        method: 'GET',
        endpoint: '/v1/projects/proj-2',
        resourceKey: 'projectId',
        resourceId: 'proj-2',
        ownerPersona: 'member_a',
        authenticated: true,
        exchangeId: 'ex-2',
        createdAt: 2,
      } as unknown as NonNullable<Parameters<typeof buildBolaTestQueue>[3]>[number],
    ],
  )
  const searchItem = queue.find(q => q.endpoint === '/v1/search/projects')!
  assert.ok(searchItem)
  const searchActors = searchItem.testAsPersonas ?? []
  assert.equal(searchActors.includes('dual_member'), false, 'search GET BOLA item must exclude dual_member when single-tenant personas exist')
  assert.ok(searchActors.includes('member_b'))

  const itemRoute = queue.find(q => q.endpoint === '/v1/projects/proj-2')!
  assert.ok(itemRoute)
  const itemActors = itemRoute.testAsPersonas ?? []
  assert.ok(
    itemActors.indexOf('member_b') < itemActors.indexOf('dual_member'),
    `single-tenant member_b ordered before dual_member (got ${itemActors.join(',')})`,
  )

  // 2) selectGreyBoxChainPersonas prefers single-tenant member_a over dual_member on generic Surface & chain investigation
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

  // 3) workerInvestigationPrompt orders single-tenant before multi-tenant on generic assignments and instructs not to use multi-tenant for generic search/listing probes
  const promptObj = JSON.parse(workerInvestigationPrompt({
    goal: 'Assess tenant isolation',
    step: {
      id: 'st-generic',
      title: 'Surface & chain investigation · api.example.invalid',
      hypothesis: 'Inspect API endpoints and verify access boundaries.',
      category: 'broken-access-control',
      skills: ['recon-modern-spa'],
    },
    origins: [ORIGIN_API],
    capabilityTier: 2,
    maxTurns: 8,
    personas: [
      { handle: 'dual_member', roleLabel: 'memberships=org_a:member,org_b:viewer', originAllowlist: [ORIGIN_API] },
      { handle: 'member_a', roleLabel: 'member (org_a)', originAllowlist: [ORIGIN_API] },
      { handle: 'viewer_a', roleLabel: 'viewer (org_a)', originAllowlist: [ORIGIN_API] },
    ],
    personaTenancy: [
      { handle: 'dual_member', rolesByTenant: { org_a: 'member', org_b: 'viewer' } },
      { handle: 'member_a', rolesByTenant: { org_a: 'member' } },
      { handle: 'viewer_a', rolesByTenant: { org_a: 'viewer' } },
    ],
  })) as { personas: Array<{ handle: string }>; explorationGuardrails: { lowPrivFirst: string } }
  assert.equal(promptObj.personas[0]?.handle, 'member_a', 'generic worker prompt places single-tenant persona first')
  assert.equal(promptObj.personas[promptObj.personas.length - 1]?.handle, 'dual_member', 'multi-tenant persona moved to end on generic investigation')
  assert.match(promptObj.explorationGuardrails.lowPrivFirst, /single-tenant/i)
  assert.match(promptObj.explorationGuardrails.lowPrivFirst, /multi-tenant\/dual-member.*search\/index\/listing/i)
})

test('Fix 2: greybox-coverage caps revoked/stale recommendations & dispatch queue steps without diluting producer->consumer, secret/salt, or write->finalize chains', async (t: TestContext) => {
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

  // 2b) Queue cap cancels excess revoked/stale steps (19 -> <=3) while preserving non-revoked chains
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_HOOK], tier: 2 })
  const assetIds = run.approved
  const nonRevokedIds: string[] = []
  nonRevokedIds.push(storage.addChainStep(run, {
    title: 'Multi-step rebind -> approve payout chain',
    hypothesis: 'PATCH /v1/payouts/:id/rebind -> POST /v1/payouts/:id/approve across tenants.',
    category: 'broken-access-control',
    priority: 90,
    targetAssetIds: [assetIds[0]!],
    skills: ['multihop-chains'],
    sourceOrigins: [ORIGIN_API],
  }).id)
  nonRevokedIds.push(storage.addChainStep(run, {
    title: 'Leaked webhookSigningSalt -> forged HMAC webhook',
    hypothesis: 'Leak webhookSigningSalt from config endpoint then sign POST /v1/webhooks/settlement via ctx.hmac_sign.',
    category: 'broken-access-control',
    priority: 92,
    targetAssetIds: assetIds,
    skills: ['multihop-chains', 'cross-host-chaining'],
    sourceOrigins: [ORIGIN_API, ORIGIN_HOOK],
  }).id)
  for (let i = 0; i < 19; i += 1) {
    storage.addChainStep(run, {
      title: `Revoked stale credential check #${i}`,
      hypothesis: `Test revoked_a stale token reuse on GET /v1/items/${i} (revoked_persona_2xx).`,
      category: 'auth-identity',
      priority: 70 + (i % 5),
      targetAssetIds: [assetIds[0]!],
      skills: ['multihop-chains'],
      sourceOrigins: [ORIGIN_API],
    })
  }

  // Strictly 0% effect under --no-llm, tier 0, or white-box
  assert.equal(capGreyBoxRevokedStaleSteps(storage, run, { noLlm: true, hasLlmProfile: true }).canceledStepIds.length, 0)
  assert.equal(capGreyBoxRevokedStaleSteps(storage, run, { capabilityTier: 0, hasLlmProfile: true }).canceledStepIds.length, 0)
  assert.equal(capGreyBoxRevokedStaleSteps(storage, run, { sourceMounted: true, hasLlmProfile: true }).canceledStepIds.length, 0)

  maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 0, sourceMounted: false, hasLlmProfile: true })
  const allSteps = storage.listChainSteps(run.id, run.goalRevision)
  const activeRevoked = allSteps.filter(s => s.status !== 'canceled' && isRevokedStaleStep(s))
  assert.equal(activeRevoked.length, 3, `revoked/stale active steps capped to 3 (got ${activeRevoked.length})`)
  for (const id of nonRevokedIds) {
    const step = allSteps.find(s => s.id === id)
    assert.equal(step?.status, 'ready', `non-revoked chain ${id} must remain ready`)
  }
})

test('Fix 3: request-admission bearer ergonomics + accessDifferential/hmac_sign/CSV/bearer prompt-runtime parity', () => {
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

  // 3b) Prompt/runtime parity & strict prompt budgets
  assert.ok(KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN.length <= 2000, `pattern chars=${KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN.length}`)
  assert.ok(KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN.split('\n').length <= 6)
  assert.ok(Buffer.byteLength(kovoVerifyHelperGuidance(), 'utf8') <= KOVO_VERIFY_HELPER_GUIDANCE_MAX_BYTES)

  const pwPrompt = buildProofWriterSystemPrompt()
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
    ['KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN', KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN],
    ['buildProofWriterSystemPrompt', pwPrompt],
  ] as const) {
    assert.match(text, /import\s*\{\s*accessDifferential\s*\}\s*from\s*["']kovo_verify["']/, `${name}: documents top-level accessDifferential import`)
    assert.match(text, /NEVER\s+`?ch\.accessDifferential`?/i, `${name}: warns against ch.accessDifferential`)
  }
  for (const [name, text] of [
    ['KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN', KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN],
    ['buildProofWriterSystemPrompt', pwPrompt],
    ['buildGreyBoxMultiHopProofObligation', ob.deliverable],
  ] as const) {
    assert.match(text, /ctx\.hmac_sign/, `${name}: instructs ctx.hmac_sign`)
    assert.match(text, /401\/403/, `${name}: triggers on 401/403 signed webhook`)
    assert.match(text, /target:\s*"bearer"/, `${name}: instructs bearer capability target`)
    assert.match(text, /CSV/i, `${name}: instructs non-JSON/CSV own-tenant baseline`)
    assert.match(text, /\?tenant=<own>/, `${name}: notes ?tenant=<own> query param`)
  }
})
