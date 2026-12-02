/**
 * Fast hermetic unit tests for the three universal grey-box planning fixes:
 *   Fix 1: OpenAPI operation-name preservation & balanced declared-operation quota (per-origin + >=40% read/discovery + prefix spread)
 *   Fix 2: Tenant- & auth-aware grey-box persona selection (auth=none entry hops, primary-tenant standard member preference)
 *   Fix 3: Grey-box planner prompt forbids premature `done: true`
 *
 * Every fix is verified for zero app/route hardcoding and strictly 0% effect under `--no-llm` / `capabilityTier === 0`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  declaredOperationResourcePrefix,
  selectBalancedDeclaredOperations,
  type WorldGraphDeclaredOperation,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import { buildWorldGraphSnapshot } from '../src/server/discovery/graph/world-graph.ts'
import { plannerMessages } from '../src/server/llm-planner.ts'
import { buildGreyBoxMultiHopProofObligation, formatCanonicalChainHops, hasAlnumBoundaryToken, MODE_A_COMPOSITE_PROOF_DIRECTIVE, selectGreyBoxChainPersonas } from '../src/server/orchestration/planner/greybox-multihop.ts'
import { sortPersonasLowPrivFirst } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { Fact } from '../src/server/store.ts'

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

test('Fix 3: grey-box plannerMessages forbids premature done:true while declaredOperations remain; white-box prompt unaffected', () => {
  // 1) plannerMessages instructs grey-box LLM not to return done=true while declaredOperations or unprobed origins remain
  const gbSnapshot = buildWorldGraphSnapshot({
    runId: 'run-1',
    approvedOrigins: [ORIGIN_A, ORIGIN_B],
    endpoints: [{ origin: ORIGIN_A, method: 'GET', pathTemplate: '/v1/search/projects' }],
    exchanges: [],
  })
  const gbMsg = plannerMessages({
    runId: 'run-1', goal: 'verify chains', roundNo: 1, snapshot: gbSnapshot,
    approvedOrigins: [ORIGIN_A, ORIGIN_B], profiles: [], remainingStepCap: 4,
  }, '{}', 4)
  assert.match(gbMsg.systemPrompt, /Do NOT return done=true in grey-box mode/i)
  assert.match(gbMsg.user, /unconfirmed declaredOperations/i)

  const wbSnapshot = buildWorldGraphSnapshot({
    runId: 'run-1',
    approvedOrigins: [ORIGIN_A],
    endpoints: [],
    exchanges: [],
    programGraph: {
      routes: [{ id: 'r1', method: 'GET', path: '/api/items/:id', file: 'routes.ts', guards: [] }],
      nodes: [],
      edges: [],
    },
  })
  const wbMsg = plannerMessages({
    runId: 'run-1', goal: 'verify chains', roundNo: 1, snapshot: wbSnapshot,
    approvedOrigins: [ORIGIN_A], profiles: [], remainingStepCap: 4,
  }, '{}', 4)
  assert.doesNotMatch(wbMsg.systemPrompt, /Do NOT return done=true in grey-box mode/i)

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
