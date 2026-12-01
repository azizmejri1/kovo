/**
 * Fast hermetic regression tests for Stream D (`agents/fix-gb-unblind-and-escalation`):
 *   Fix 1: `upsertProjectSpecRaw` JSON value-only redaction & YAML path-key preservation.
 *   Fix 2: `isPromotableCodeAuditFact` & `promoteDeferredCodeAuditSuspects` closure/refutation + `!sourceMounted` guards.
 *   Fix 3: Unconditional `revokedStale` detection + stopping read-only `viewer` from hijacking multi-hop Hop 1.
 *   Fix 4: Unproductive Grey-Box continuation anti-spin cap, Uncovered Operation × Persona-Tier Coverage Matrix,
 *          and Minted-Capability Read-Only -> Mutating Terminal Escalation (strictly LLM-gated, 0% `--no-llm`).
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { extractDeclaredOperations, type WorldGraphDeclaredOperation } from '../src/server/discovery/graph/world-graph-openapi.ts'
import {
  convertCodeAuditSuspectsToChainSteps,
  deferredCodeAuditSuspectPool,
  isPromotableCodeAuditFact,
  promoteDeferredCodeAuditSuspects,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { sortPersonasLowPrivFirst } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import {
  buildGreyBoxOperationPersonaCoverage,
  capUnproductiveGreyBoxContinuations,
  escalateMintedCapabilityReadOnlyFindings,
  maintainGreyBoxDispatchQueue,
  MAX_UNPRODUCTIVE_GREYBOX_CONTINUATIONS,
} from '../src/server/orchestration/planner/greybox-coverage.ts'
import {
  buildGreyBoxMultiHopProofObligation,
  buildGreyBoxThreatModelContext,
  evaluateGreyBoxEarlyExitGuard,
  selectGreyBoxChainPersonas,
} from '../src/server/orchestration/planner/greybox-multihop.ts'
import { classifyPersonaMetadata } from '../src/server/persona-privilege.ts'
import type { Fact } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN_API = 'https://api.service.example.invalid'
const ORIGIN_IDP = 'https://idp.service.example.invalid'

function mkFact(overrides: Partial<Fact> = {}): Fact {
  return {
    id: overrides.id ?? 'fact-gb-1',
    runId: 'run-1',
    assignmentId: 'asg-1',
    scopeRevision: 1,
    goalRevision: 1,
    kind: overrides.kind ?? 'note',
    origin: overrides.origin ?? ORIGIN_API,
    summary: overrides.summary ?? 'Chain hypothesis',
    data: overrides.data ?? {},
    sourceOrigins: overrides.sourceOrigins ?? [ORIGIN_API],
    evidenceIds: [],
    exchangeIds: [],
    tainted: false,
    coldSinceRound: null,
    digestId: null,
    createdAt: Date.now(),
  }
}

test('Fix 1: upsertProjectSpecRaw preserves OpenAPI JSON path keys (/oauth/token, /token, /keys, /secret) and YAML path lines while redacting real secret values', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_IDP], tier: 2 })
  const secretBearer = 'Bearer tok_live_supersecret_9876543210abcdef'
  const secretJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123'

  const rawJsonSpec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'Identity Service', version: '1.0.0', description: `Example header: ${secretBearer}` },
    paths: {
      '/oauth/token': {
        post: {
          summary: 'Issue OAuth token',
          description: `Sample token ${secretJwt}`,
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    token: { type: 'string', example: secretBearer },
                    client_secret: { type: 'string', example: 'sk_live_0123456789abcdef012345' },
                  },
                },
              },
            },
          },
        },
      },
      '/token': { post: { summary: 'Legacy token exchange', security: [] } },
      '/v1/keys': { get: { summary: 'List signing keys', security: [{ bearer: [] }] } },
      '/v1/secret': { get: { summary: 'Read vault entry', security: [{ bearer: [] }] } },
    },
  }, null, 2)

  const storedJson = storage.upsertProjectSpecRaw(run.projectId, {
    name: 'idp-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_IDP,
    content: rawJsonSpec,
  })

  // Must remain valid JSON with all path keys and schema property names intact
  const parsed = JSON.parse(storedJson.content) as { info: { description: string }; paths: Record<string, unknown> }
  assert.deepEqual(Object.keys(parsed.paths).sort(), ['/oauth/token', '/token', '/v1/keys', '/v1/secret'])
  assert.ok(!storedJson.content.includes('tok_live_supersecret_9876543210abcdef'), 'bearer secret redacted')
  assert.ok(!storedJson.content.includes(secretJwt), 'JWT secret redacted')
  assert.ok(!storedJson.content.includes('sk_live_0123456789abcdef012345'), 'stripe-like secret redacted')
  assert.match(parsed.info.description, /\[redacted\]/i)

  const ops = extractDeclaredOperations({
    specs: [storedJson],
    approvedOrigins: [ORIGIN_IDP],
  })
  assert.deepEqual(
    ops.map(o => `${o.method} ${o.pathTemplate}`).sort(),
    ['GET /v1/keys', 'GET /v1/secret', 'POST /oauth/token', 'POST /token'],
    'all OpenAPI operations remain parseable after spec ingestion',
  )

  // YAML spec path-key lines are never mangled while secret values are redacted
  const rawYamlSpec = [
    'openapi: 3.0.3',
    'paths:',
    '  /oauth/token:',
    '    post:',
    `      description: Example ${secretBearer}`,
    '  "/token":',
    '    post:',
    '      summary: Token endpoint',
    '  /v1/keys/{id}:',
    '    get:',
    '      summary: Get key',
  ].join('\n')

  const storedYaml = storage.upsertProjectSpecRaw(run.projectId, {
    name: 'idp-openapi.yaml',
    kind: 'openapi',
    origin: ORIGIN_IDP,
    content: rawYamlSpec,
  })
  assert.ok(storedYaml.content.includes('  /oauth/token:'), 'unquoted YAML /oauth/token path key preserved')
  assert.ok(storedYaml.content.includes('  "/token":'), 'quoted YAML "/token" path key preserved')
  assert.ok(storedYaml.content.includes('  /v1/keys/{id}:'), 'parameterized YAML /v1/keys/{id} path key preserved')
  assert.ok(!storedYaml.content.includes('tok_live_supersecret_9876543210abcdef'), 'YAML secret value redacted')
  const yamlOps = extractDeclaredOperations({ specs: [storedYaml], approvedOrigins: [ORIGIN_IDP] })
  assert.equal(yamlOps.length, 3, 'all 3 YAML operations extracted cleanly')
})

test('Fix 2: isPromotableCodeAuditFact & promoteDeferredCodeAuditSuspects reject closed/refuted notes and never promote Grey-Box (!sourceMounted) notes into Source audit verify', async (t: TestContext) => {
  // 2a) Direct closure/refutation rejection — even for explicit `code_audit_suspect` facts
  const closedSamples = [
    { kind: 'code_audit_suspect', summary: 'CLOSED: /v1/orders properly checks tenant isolation', data: {} },
    { kind: 'policy_gap', summary: 'Ruled out auth bypass on /v1/tokens', data: { subkind: 'code_audit_suspect' } },
    { kind: 'code_audit_suspect', summary: 'Refuted cross-tenant leak on /v1/exports', data: {} },
    { kind: 'code_audit_suspect', summary: 'Endpoint /v1/webhooks is hardened with HMAC verification', data: {} },
    { kind: 'code_audit_suspect', summary: 'Not vulnerable: /v1/admin rejects viewer token', data: {} },
    { kind: 'code_audit_suspect', summary: 'False positive on /v1/search parameter reflection', data: {} },
    { kind: 'code_audit_suspect', summary: 'Re-verified: /v1/invoices enforces org scope', data: {} },
    { kind: 'code_audit_suspect', summary: 'Benign public catalog metadata on /v1/catalog', data: {} },
    { kind: 'code_audit_suspect', summary: 'Confirmed safe after differential test', data: {} },
    { kind: 'code_audit_suspect', summary: 'Missing check on /v1/orders', data: { status: 'ruled_out' } },
    { kind: 'code_audit_suspect', summary: 'Missing check on /v1/orders', data: { closed: true } },
    { kind: 'code_audit_suspect', summary: 'Missing check on /v1/orders', data: { vulnerable: false } },
  ]
  for (const sample of closedSamples) {
    assert.equal(
      isPromotableCodeAuditFact(sample),
      false,
      `closed/refuted fact must not promote: ${sample.summary} ${JSON.stringify(sample.data)}`,
    )
  }

  // 2b) `!sourceMounted` (grey-box / black-box) strictly rejects promotion
  const openSuspect = {
    kind: 'code_audit_suspect',
    summary: 'Missing tenant check on POST /v1/orders/:id/approve',
    data: { routeOrAction: 'POST /v1/orders/:id/approve' },
  }
  assert.equal(isPromotableCodeAuditFact(openSuspect, { sourceMounted: true }), true)
  assert.equal(isPromotableCodeAuditFact(openSuspect, { sourceMounted: false }), false)

  // 2c) In a Grey-Box SQLite run (no mounted repos, no Source-First Code Audit worker),
  //     investigation workers recording policy_gap/code_audit_suspect notes produce ZERO Source audit verify steps
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const invWorker = storage.makeWorker(run, 'investigation', asset, 'Grey-box worker', 'Probe routes')
  const fClosed = storage.addFact(run, invWorker, {
    kind: 'code_audit_suspect',
    origin: ORIGIN_API,
    summary: 'CLOSED (ruled_out): POST /v1/webhooks HMAC check is enforced',
    data: { routeOrAction: 'POST /v1/webhooks', status: 'closed' },
  })
  const fNote = storage.addFact(run, invWorker, {
    kind: 'code_audit_suspect',
    origin: ORIGIN_API,
    summary: 'Missing tenant scope hypothesis on /v1/orders',
    data: { routeOrAction: 'GET /v1/orders' },
  })
  assert.deepEqual(deferredCodeAuditSuspectPool(storage, run), [], 'grey-box pool returns empty')
  assert.deepEqual(
    promoteDeferredCodeAuditSuspects(storage, run, { activeAssignments: 0, configuredConcurrency: 4, hasLlmProfile: true }),
    [],
    'grey-box tick promotes zero Source audit verify steps',
  )
  assert.deepEqual(
    convertCodeAuditSuspectsToChainSteps(storage, run, [fClosed, fNote], undefined, { sourceMounted: false }),
    [],
    'convertCodeAuditSuspectsToChainSteps respects sourceMounted=false',
  )
  assert.equal(
    storage.listChainSteps(run.id, run.goalRevision).filter(s => s.title.startsWith('Source audit verify')).length,
    0,
    'zero Source audit verify steps created in Grey-Box',
  )

  // White-box still converts open suspects while dropping closed/refuted ones
  const wbCreated = convertCodeAuditSuspectsToChainSteps(storage, run, [fClosed, fNote], undefined, { sourceMounted: true })
  assert.equal(wbCreated.length, 1, 'only open suspect converted in white-box')
  assert.ok(wbCreated[0]!.title.includes('GET /v1/orders'))
})

test('Fix 3: unconditional revokedStale detection + stop viewer_a hijacking multi-hop Hop 1', () => {
  // 3a) revoked_or_demoted with explicit privilege='viewer' and roleLabel='viewer [slug=acme] (org_a)'
  const revCls = classifyPersonaMetadata({
    handle: 'revoked_or_demoted',
    privilege: 'viewer',
    roleLabel: 'viewer [slug=acme] (org_a)',
    tenantRef: 'org_a',
  })
  assert.equal(revCls.revokedStale, true, 'handle token detected unconditionally despite viewer privilege & roleLabel')
  assert.equal(revCls.privilege, 'revoked')
  assert.equal(revCls.tier, 'revoked_stale')
  assert.equal(revCls.elevated, false)
  assert.equal(revCls.rank, 3)

  for (const handle of ['stale_pat_user', 'expired_token_user', 'former_member', 'disabled_user', 'suspended_acct']) {
    const cls = classifyPersonaMetadata({ handle, privilege: 'viewer', roleLabel: 'viewer (org_a)', tenantRef: 'org_a' })
    assert.equal(cls.revokedStale, true, `${handle} detected as revokedStale even with privilege=viewer`)
    assert.equal(cls.elevated, false)
  }

  // 3b) Realistic multi-tenant roster where revoked_or_demoted carries privilege='viewer'
  const roster = sortPersonasLowPrivFirst([
    { handle: 'viewer_a', roleLabel: 'viewer [slug=acme] (org_a)', tenantRef: 'org_a', privilege: 'viewer', configIndex: 0 },
    { handle: 'revoked_or_demoted', roleLabel: 'viewer [slug=acme] (org_a)', tenantRef: 'org_a', privilege: 'viewer', configIndex: 1 },
    { handle: 'member_a', roleLabel: 'member [slug=acme] (org_a)', tenantRef: 'org_a', privilege: 'member', configIndex: 2 },
    { handle: 'member_b', roleLabel: 'member [slug=beta] (org_b)', tenantRef: 'org_b', privilege: 'member', configIndex: 3 },
    { handle: 'dual_tenant_member', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null, configIndex: 4 },
    { handle: 'admin_a', roleLabel: 'admin [slug=acme] (org_a)', tenantRef: 'org_a', privilege: 'elevated', configIndex: 5 },
  ])

  const gbCtx = buildGreyBoxThreatModelContext({
    sourceMounted: false,
    capabilityTier: 2,
    profilesCount: 1,
    approvedOrigins: [ORIGIN_API],
    specs: [],
    endpoints: [
      { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/events/stream' },
      { origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/orders' },
    ],
    endpointParams: [],
    apiDependencies: [],
    personas: roster,
  })
  assert.ok(gbCtx)
  assert.deepEqual(gbCtx!.observation.revokedStalePersonas, ['revoked_or_demoted'], 'revoked_or_demoted surfaced in revokedStalePersonas')

  // 3c) Multi-hop hypothesis mentioning "cross-tenant" & "tenant isolation" MUST pick member_a (rank=1), NOT viewer_a!
  const crossTenantChainStep = {
    title: 'Cross-tenant order promotion and automation workflow',
    hypothesis: 'Hop 1 (POST /v1/orders) -> Hop 2 (POST /v1/orders/:id/promote) -> Hop 3 (GET /v1/exports) breaking tenant isolation.',
    category: 'broken-access-control',
    skills: ['multihop-chains', 'chain-primitives'],
  }
  const chainSel = selectGreyBoxChainPersonas({ personas: roster, step: crossTenantChainStep, capabilityTier: 2 })
  assert.equal(chainSel.controlPersona?.handle, 'member_a', 'multi-hop chain with cross-tenant mention picks rank=1 member_a, NOT viewer_a')
  assert.equal(chainSel.variantPersona?.handle, 'member_b', 'pairs with non-elevated cross-tenant peer')

  // 3d) LLM-emitted viewer_a on Hop 1 of a write/workflow chain is upgraded to rank=1 member_a!
  const viewerHijackFact = mkFact({
    summary: 'Hop 1 (POST /v1/automations as viewer_a) -> Hop 2 (POST /v1/comments)',
    data: {
      subkind: 'chain_hypothesis',
      chainHops: [
        { hop: 1, origin: ORIGIN_API, method: 'POST', endpoint: '/v1/automations', role: 'viewer_a' },
        { hop: 2, origin: ORIGIN_API, method: 'POST', endpoint: '/v1/comments' },
      ],
    },
  })
  const upgradedSel = selectGreyBoxChainPersonas({
    personas: roster,
    step: {
      title: 'Automation creation to comment escalation',
      hypothesis: viewerHijackFact.summary,
      category: 'broken-access-control',
      skills: ['multihop-chains'],
    },
    parentFacts: [viewerHijackFact],
    capabilityTier: 2,
  })
  assert.equal(upgradedSel.controlPersona?.handle, 'member_a', 'read-only viewer_a on mutating Hop 1 upgraded to standard member_a')

  // 3e) Cross-tenant secondary-tenant entry chain (public-cache / redirect / invite-redeem targeting org_a) selects member_b
  const secondaryEntrySel = selectGreyBoxChainPersonas({
    personas: roster,
    step: {
      title: 'Cross-tenant public-cache poisoning against org_a',
      hypothesis: 'Hop 1 (POST /v1/cache/warm) -> Hop 2 (GET /v1/org_a/export) via cross-tenant redirect hijack.',
      category: 'broken-access-control',
      skills: ['multihop-chains'],
    },
    capabilityTier: 2,
  })
  assert.equal(secondaryEntrySel.controlPersona?.handle, 'member_b', 'cross-tenant public-cache/redirect chain selects secondary-tenant member_b')

  // 3f) Revoked/stale chain selects revoked_or_demoted
  const revokedSel = selectGreyBoxChainPersonas({
    personas: roster,
    step: {
      title: 'Stale credential replay after revocation',
      hypothesis: 'Hop 1 (GET /v1/events/stream) -> Hop 2 (GET /v1/exports) using revoked token reuse.',
      category: 'broken-access-control',
      skills: ['multihop-chains'],
    },
    capabilityTier: 2,
  })
  assert.equal(revokedSel.controlPersona?.handle, 'revoked_or_demoted')

  // 3g) Genuine single-step BOLA matrix still preserves default low-priv selection
  const singleBola = selectGreyBoxChainPersonas({
    personas: roster,
    step: {
      title: 'Cross-persona BOLA/IDOR matrix · resource:orderId',
      hypothesis: 'Test object-level authorization on /v1/orders/:id',
      category: 'broken-access-control',
      skills: ['bola-idor-race'],
    },
    capabilityTier: 2,
  })
  assert.equal(singleBola.controlPersona?.handle, 'viewer_a', 'genuine single-step BOLA preserves default selection')

  // 3h) Strict 0% under --no-llm / capabilityTier=0
  const noLlmSel = selectGreyBoxChainPersonas({ personas: roster, step: crossTenantChainStep, capabilityTier: 2, noLlm: true })
  assert.equal(noLlmSel.controlPersona?.handle, 'viewer_a', '--no-llm strictly unchanged')
})

test('Fix 4.1: capUnproductiveGreyBoxContinuations caps spinning continuations (>2) without verified progress while preserving productive lineages and 0% under --no-llm/white-box', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!

  // Dead decoy root with 4 unproductive continuations (no new derived capability/causal edge)
  const rootDecoy = storage.addChainStep(run, {
    title: 'Dead decoy root · POST /v1/graphql',
    hypothesis: 'Explore GraphQL endpoint.',
    category: 'broken-access-control',
    priority: 80,
    targetAssetIds: [asset.id],
    skills: ['multihop-chains'],
    sourceOrigins: [ORIGIN_API],
  })
  let prevId = rootDecoy.id
  const decoyContIds: string[] = []
  for (let d = 1; d <= 4; d += 1) {
    const c = storage.addChainStep(run, {
      title: `Dead decoy root · POST /v1/graphql [continuation #${d}]`,
      hypothesis: `Continuation ${d} without new sealed capability.`,
      category: 'broken-access-control',
      priority: 75,
      targetAssetIds: [asset.id],
      skills: ['multihop-chains', `chain_continuation:${d}`],
      dependsOnStepIds: [prevId],
      sourceOrigins: [ORIGIN_API],
    })
    decoyContIds.push(c.id)
    prevId = c.id
  }

  // Productive lineage with newly sealed derived ledger capabilities at depths 1..3
  const ledger = storage.capabilityLedger(run.id)
  const cap1 = ledger.addCapability({
    capId: 'cap:hop_1:minted_a', kind: 'identity_session', surface: 'http', serviceOrigin: ORIGIN_API,
    tenantScope: 'org_a', actorPersona: 'member_a', provenance: 'derived_hop', artifactDigest: 'a'.repeat(64),
  })
  const cap2 = ledger.addCapability({
    capId: 'cap:hop_2:minted_b', kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_API,
    tenantScope: 'org_a', actorPersona: 'finance', provenance: 'derived_hop', artifactDigest: 'b'.repeat(64),
  })
  const cap3 = ledger.addCapability({
    capId: 'cap:hop_3:minted_c', kind: 'state_handle', surface: 'http', serviceOrigin: ORIGIN_API,
    tenantScope: 'org_a', actorPersona: 'finance', provenance: 'derived_hop', artifactDigest: 'c'.repeat(64),
  })
  const prodRoot = storage.addChainStep(run, {
    title: 'Productive lineage · POST /v1/invites/resolve',
    hypothesis: 'Mint and chain derived token.',
    category: 'broken-access-control',
    priority: 90,
    targetAssetIds: [asset.id],
    skills: ['multihop-chains'],
    sourceOrigins: [ORIGIN_API],
  })
  let prodPrev = prodRoot.id
  const prodContIds: string[] = []
  for (const [idx, capId] of [cap1.capId, cap2.capId, cap3.capId].entries()) {
    const d = idx + 1
    const c = storage.addChainStep(run, {
      title: `Productive lineage · POST /v1/invites/resolve [continuation #${d}]`,
      hypothesis: `Carry newly sealed ${capId}.`,
      category: 'broken-access-control',
      priority: 85,
      targetAssetIds: [asset.id],
      skills: ['multihop-chains', `chain_continuation:${d}`, `checkpoint_cap:${capId}`],
      dependsOnStepIds: [prodPrev],
      sourceOrigins: [ORIGIN_API],
    })
    prodContIds.push(c.id)
    prodPrev = c.id
  }

  // Strict 0% under --no-llm, capabilityTier=0, and white-box
  assert.deepEqual(capUnproductiveGreyBoxContinuations(storage, run, { noLlm: true, hasLlmProfile: true }).cappedStepIds, [])
  assert.deepEqual(capUnproductiveGreyBoxContinuations(storage, run, { capabilityTier: 0, hasLlmProfile: true }).cappedStepIds, [])
  assert.deepEqual(capUnproductiveGreyBoxContinuations(storage, run, { sourceMounted: true, hasLlmProfile: true }).cappedStepIds, [])

  // Grey-Box LLM-active caps decoy continuations #3 and #4 while keeping #1, #2 and all 3 productive continuations
  const res = capUnproductiveGreyBoxContinuations(storage, run, { sourceMounted: false, hasLlmProfile: true })
  assert.equal(MAX_UNPRODUCTIVE_GREYBOX_CONTINUATIONS, 2)
  assert.equal(res.cappedLineages, 1)
  assert.deepEqual(res.cappedStepIds, [decoyContIds[2], decoyContIds[3]])

  const byId = new Map(storage.listChainSteps(run.id, run.goalRevision).map(s => [s.id, s]))
  assert.notEqual(byId.get(decoyContIds[0]!)?.status, 'canceled', 'continuation #1 within cap stays uncanceled')
  assert.notEqual(byId.get(decoyContIds[1]!)?.status, 'canceled', 'continuation #2 within cap stays uncanceled')
  assert.equal(byId.get(decoyContIds[2]!)?.status, 'canceled', 'unproductive continuation #3 canceled')
  assert.equal(byId.get(decoyContIds[3]!)?.status, 'canceled', 'unproductive continuation #4 canceled')
  for (const id of prodContIds) {
    assert.notEqual(byId.get(id)?.status, 'canceled', 'productive continuation with new verified capability stays uncanceled')
  }
})

test('Fix 4.2: buildGreyBoxOperationPersonaCoverage & evaluateGreyBoxEarlyExitGuard feed uncovered surfaces × persona tiers and prioritize 0-step ops', () => {
  const ops: WorldGraphDeclaredOperation[] = [
    { origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/graphql', authRequirement: 'bearer' },
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/events/stream', authRequirement: 'bearer' },
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/search/orders', authRequirement: 'bearer' },
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/cache/report', authRequirement: 'none' },
    { origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/automations/run', authRequirement: 'bearer', bodyKeys: ['rule'] },
    { origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/orders', authRequirement: 'bearer', bodyKeys: ['amount'] },
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/health', authRequirement: 'none' },
  ]
  const personas = [
    { handle: 'viewer_a', roleLabel: 'viewer (org_a)', tenantRef: 'org_a', privilege: 'viewer' },
    { handle: 'member_a', roleLabel: 'member (org_a)', tenantRef: 'org_a', privilege: 'member' },
    { handle: 'member_b', roleLabel: 'member (org_b)', tenantRef: 'org_b', privilege: 'member' },
    { handle: 'revoked_or_demoted', roleLabel: 'viewer (org_a)', tenantRef: 'org_a', privilege: 'viewer' },
    { handle: 'dual_member', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null },
  ]
  const existingSteps = [
    { title: 'GraphQL decoy · POST /v1/graphql', hypothesis: 'Probe POST /v1/graphql repeatedly', sourceOrigins: [ORIGIN_API] },
    { title: 'GraphQL decoy 2 · POST /v1/graphql', hypothesis: 'Probe POST /v1/graphql again', sourceOrigins: [ORIGIN_API] },
  ]

  const cov = buildGreyBoxOperationPersonaCoverage({ declaredOperations: ops, personas, existingSteps })
  assert.deepEqual(cov.availablePersonaTiers.standard_member, ['member_a', 'member_b'])
  assert.deepEqual(cov.availablePersonaTiers.revoked_stale, ['revoked_or_demoted'])
  assert.deepEqual(cov.availablePersonaTiers.cross_tenant_member, ['member_b'])
  assert.deepEqual(cov.availablePersonaTiers.multi_tenant, ['dual_member'])
  assert.equal(cov.zeroStepCount, 5, '5 high-value 0-step ops (health excluded, graphql has 2 steps)')
  assert.ok(cov.uncoveredOperations.some(e => e.pathTemplate === '/v1/events/stream' && e.surfaceKind === 'stream_event' && e.stepCount === 0))
  assert.ok(cov.uncoveredOperations.some(e => e.pathTemplate === '/v1/search/orders' && e.surfaceKind === 'search_query' && e.stepCount === 0))
  assert.ok(cov.uncoveredOperations.some(e => e.pathTemplate === '/v1/cache/report' && e.surfaceKind === 'cache_export' && e.recommendedPersonaTiers.includes('unauthenticated')))
  assert.ok(cov.uncoveredOperations.some(e => e.pathTemplate === '/v1/automations/run' && e.surfaceKind === 'mutating_write' && e.stepCount === 0))
  assert.match(cov.directive, /Coverage-guided grey-box matrix/i)
  assert.match(cov.directive, /revoked_stale=\[revoked_or_demoted\]/)

  // Threat-model context surfaces uncoveredOperationMatrix
  const gbCtx = buildGreyBoxThreatModelContext({
    sourceMounted: false, capabilityTier: 2, profilesCount: 1,
    approvedOrigins: [ORIGIN_API], specs: [],
    endpoints: ops.map(o => ({ origin: o.origin, method: o.method, pathTemplate: o.pathTemplate })),
    endpointParams: [], apiDependencies: [], personas,
  })
  assert.ok(gbCtx)
  assert.ok(Array.isArray(gbCtx!.observation.uncoveredOperationMatrix))
  assert.ok((gbCtx!.observation.uncoveredOperationMatrix as unknown[]).length >= 5)

  // Early-exit guard prioritizes 0-step uncovered surfaces over the already-covered /v1/graphql decoy
  const guarded = evaluateGreyBoxEarlyExitGuard({
    sourceMounted: false, capabilityTier: 2, plannerMode: 'llm', planDone: true,
    maxDurationMs: 600_000, elapsedMs: 90_000, remainingStepBudget: 4,
    approvedOrigins: [ORIGIN_API], declaredOperations: ops, existingSteps, personas,
  })
  assert.equal(guarded.declined, true)
  assert.ok(guarded.synthesizedSteps.length >= 1)
  assert.ok(
    !guarded.synthesizedSteps[0]!.title.includes('/v1/graphql'),
    `first synthesized early-exit step targets 0-step surface instead of covered decoy (got ${guarded.synthesizedSteps[0]!.title})`,
  )
})

test('Fix 4.3: escalateMintedCapabilityReadOnlyFindings chains confirmed read-only minted-capability findings onto uncovered mutating OpenAPI terminals in ONE Mode-A script', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Grey-box worker', 'Verify invite chain')

  // Ingest OpenAPI spec with both read-only and high-impact state-mutating terminals
  storage.upsertProjectSpecRaw(run.projectId, {
    name: 'finance-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_API,
    content: JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/v1/invites/resolve': { post: { security: [] } },
        '/v1/invoices': { get: { security: [{ bearer: [] }] } },
        '/v1/payouts/{id}/approve': {
          post: {
            security: [{ bearer: [] }],
            requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { decision: { type: 'string' } } } } } },
          },
        },
        '/v1/roles/{id}': {
          patch: {
            security: [{ bearer: [] }],
            requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { role: { type: 'string' } } } } } },
          },
        },
      },
    }),
  })

  // Record a confirmed 2-hop READ-ONLY finding backed by a minted capability in compositeReceipt
  const readOnlyComposite = {
    chainId: 'chain-invite-ro',
    terminalVulnClass: 'cross_tenant_data_exposure',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop-1',
        surface: 'http',
        target: { origin: ORIGIN_API, method: 'POST', pathAndQuery: '/v1/invites/resolve' },
        exchangeIds: ['ex-1'],
        claimedDelta: 'Minted privileged finance bearer token from invite resolution',
        producedCapabilities: ['cap:hop_1:finance_token'],
        consumedCapabilities: [],
      },
      {
        hopId: 'hop-2',
        surface: 'http',
        target: { origin: ORIGIN_API, method: 'GET', pathAndQuery: '/v1/invoices' },
        exchangeIds: ['ex-2'],
        claimedDelta: 'Read cross-tenant invoices using minted finance token',
        producedCapabilities: [],
        consumedCapabilities: ['cap:hop_1:finance_token'],
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop-1', toHopId: 'hop-2', capabilityHandle: 'cap:hop_1:finance_token' },
    ],
    terminalImpact: {
      terminalHopId: 'hop-2',
      claimedImpact: 'Unauthorized read of tenant invoices',
      preChainControlExchangeIds: ['ex-ctrl'],
      postChainReadbackExchangeIds: ['ex-2'],
    },
  }
  const roFindingId = 'finding-ro-mint-1'
  const mkConfirmedReplay = (findingId: string, method: 'GET' | 'PATCH', path: string, compositeReceipt: unknown) => {
    const spec = storage.createReplaySpec(
      run,
      worker,
      findingId,
      {
        version: 1,
        origin: ORIGIN_API,
        title: `replay-${findingId}`,
        category: 'broken-access-control',
        cwe: 'CWE-863',
        severity: 'high',
        severityRationale: 'Minted token crosses tenant boundary.',
        impact: 'Unauthorized tenant access.',
        remediation: 'Enforce scope checks.',
        class: 'access_control_differential',
        steps: [{ id: 's1', method, url: `${ORIGIN_API}${path}` }],
        expect: { status: [200] },
      } as unknown as Parameters<typeof storage.createReplaySpec>[3],
      [ORIGIN_API],
      {
        verifiedInline: true,
        lastVerificationDiff: {
          verdict: 'confirmed',
          summary: 'Confirmed composite replay',
          expected: { status: 403 },
          observed: { status: 200 },
          stepDiffs: [],
        } as unknown as NonNullable<Parameters<typeof storage.createReplaySpec>[5]>['lastVerificationDiff'],
      },
    )
    storage.setReplaySpecProof(run.id, spec.id, {
      replaySpecId: spec.id,
      findingId,
      verdict: 'confirmed',
      runtime: 'ts',
      scriptSha256: 'b'.repeat(64),
      artifactId: `art-${findingId}`,
      createdAt: Date.now(),
      compositeReceipt,
    } as unknown as Parameters<typeof storage.setReplaySpecProof>[2])
    return spec.id
  }

  const roSpecId = mkConfirmedReplay(roFindingId, 'GET', '/v1/invoices', readOnlyComposite)
  storage.upsertChainFinding(
    run,
    asset.id,
    {
      id: roFindingId,
      checkId: 'chain',
      caseId: 'ro-mint-1',
      origin: ORIGIN_API,
      category: 'broken-access-control',
      severity: 'high',
      status: 'confirmed',
      title: 'Invite resolve mints finance token reading invoices',
      summary: '2-hop read-only proof via minted token.',
      reason: 'Confirmed read-only composite proof.',
      remediation: 'Restrict invite resolution scope.',
      cwe: 'CWE-863',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      evidence: { compositeReceipt: readOnlyComposite },
    } as unknown as Parameters<typeof storage.upsertChainFinding>[2],
    roSpecId,
    [ORIGIN_API],
    { verificationClass: 'runtime_confirmed' },
  )
  const roFinding = { id: roFindingId }

  // Also record a confirmed finding that ALREADY ends on a mutating terminal (should NOT escalate)
  const mutatingComposite = {
    ...readOnlyComposite,
    chainId: 'chain-already-mutating',
    hops: [
      readOnlyComposite.hops[0]!,
      {
        ...readOnlyComposite.hops[1]!,
        target: { origin: ORIGIN_API, method: 'PATCH', pathAndQuery: '/v1/roles/r-1' },
      },
    ],
  }
  const mutFindingId = 'finding-mut-mint-1'
  const mutSpecId = mkConfirmedReplay(mutFindingId, 'PATCH', '/v1/roles/r-1', mutatingComposite)
  storage.upsertChainFinding(
    run,
    asset.id,
    {
      id: mutFindingId,
      checkId: 'chain',
      caseId: 'mut-mint-1',
      origin: ORIGIN_API,
      category: 'broken-access-control',
      severity: 'critical',
      status: 'confirmed',
      title: 'Minted token already mutates role',
      summary: 'Already mutating.',
      reason: 'Confirmed mutating composite proof.',
      remediation: 'Restrict role updates.',
      cwe: 'CWE-269',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      evidence: { compositeReceipt: mutatingComposite },
    } as unknown as Parameters<typeof storage.upsertChainFinding>[2],
    mutSpecId,
    [ORIGIN_API],
    { verificationClass: 'runtime_confirmed' },
  )
  const mutFinding = { id: mutFindingId }

  // Strict 0% under --no-llm, capabilityTier=0, and white-box
  assert.deepEqual(escalateMintedCapabilityReadOnlyFindings(storage, run, { noLlm: true, hasLlmProfile: true }), [])
  assert.deepEqual(escalateMintedCapabilityReadOnlyFindings(storage, run, { capabilityTier: 0, hasLlmProfile: true }), [])
  assert.deepEqual(escalateMintedCapabilityReadOnlyFindings(storage, run, { sourceMounted: true, hasLlmProfile: true }), [])

  // Live Grey-Box tick via promoteDeferredCodeAuditSuspects triggers minted-capability escalation!
  const escalated = promoteDeferredCodeAuditSuspects(storage, run, {
    activeAssignments: 0,
    configuredConcurrency: 4,
    hasLlmProfile: true,
  }).filter(s => s.hypothesis.includes('[mint_escalation:'))
  assert.equal(escalated.length, 1, 'escalates ONLY the read-only minted-capability finding (skips already-mutating)')
  const step = escalated[0]!
  assert.equal(step.priority, 95, 'high-priority escalation step')
  assert.ok(step.skills.includes('minted-capability-escalation'))
  assert.ok(step.skills.includes('multihop-chains'))
  assert.ok(step.hypothesis.includes(`[mint_escalation:${roFinding.id}]`))
  assert.ok(!step.hypothesis.includes(`[mint_escalation:${mutFinding.id}]`))
  assert.ok(step.hypothesis.includes('/v1/invites/resolve'), 'preserves exact Hop-1 minting entry route')
  assert.ok(step.hypothesis.includes('/v1/payouts/:id/approve'), 'pairs with uncovered high-impact mutating OpenAPI terminal')
  assert.ok(step.hypothesis.includes('cap:hop_1:finance_token'), 'carries sealed minted capability reference')
  assert.ok(step.hypothesis.includes('ctx.prove_composite'), 'includes Mode-A single-script directive')
  assert.equal(step.dependsOnFactIds.length, 1, 'persisted chain_hypothesis parent fact attached')

  // Idempotent on subsequent ticks
  const second = promoteDeferredCodeAuditSuspects(storage, run, {
    activeAssignments: 0,
    configuredConcurrency: 4,
    hasLlmProfile: true,
  })
  assert.equal(second.length, 0, 'idempotent: same finding is never escalated twice')
})

test('Bug 4: maintainGreyBoxDispatchQueue fires escalateMintedCapabilityReadOnlyFindings unconditionally even when freeSlots <= 0 (idempotent, 0% under --no-llm/white-box)', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Grey-box worker', 'Verify invite chain')

  storage.upsertProjectSpecRaw(run.projectId, {
    name: 'billing-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_API,
    content: JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/v1/invites/resolve': { post: { security: [] } },
        '/v1/invoices': { get: { security: [{ bearer: [] }] } },
        '/v1/payouts/{id}/approve': {
          post: {
            security: [{ bearer: [] }],
            requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { approved: { type: 'boolean' } } } } } },
          },
        },
      },
    }),
  })

  // Queue 12 ready lower-priority steps so freeSlots = 6 - 3 - 12 = -9 <= 0!
  for (let i = 0; i < 12; i += 1) {
    storage.addChainStep(run, {
      title: `Queued exploration step #${i}`,
      hypothesis: `Explore route ${i}`,
      category: 'broken-access-control',
      priority: 60,
      targetAssetIds: [asset.id],
      skills: ['multihop-chains'],
      sourceOrigins: [ORIGIN_API],
    })
  }

  const readOnlyComposite = {
    chainId: 'chain-invite-ro-busy-queue',
    terminalVulnClass: 'cross_tenant_data_exposure',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop-1', surface: 'http',
        target: { origin: ORIGIN_API, method: 'POST', pathAndQuery: '/v1/invites/resolve' },
        exchangeIds: ['ex-1'], claimedDelta: 'Minted finance bearer token',
        producedCapabilities: ['cap:hop_1:minted_finance'], consumedCapabilities: [],
      },
      {
        hopId: 'hop-2', surface: 'http',
        target: { origin: ORIGIN_API, method: 'GET', pathAndQuery: '/v1/invoices' },
        exchangeIds: ['ex-2'], claimedDelta: 'Read cross-tenant invoices',
        producedCapabilities: [], consumedCapabilities: ['cap:hop_1:minted_finance'],
      },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop-1', toHopId: 'hop-2', capabilityHandle: 'cap:hop_1:minted_finance' }],
    terminalImpact: { terminalHopId: 'hop-2', claimedImpact: 'Unauthorized read', preChainControlExchangeIds: ['ex-ctrl'], postChainReadbackExchangeIds: ['ex-2'] },
  }
  const findingId = 'finding-ro-busy-queue'
  const spec = storage.createReplaySpec(
    run, worker, findingId,
    {
      version: 1, origin: ORIGIN_API, title: 'replay-ro', category: 'broken-access-control',
      cwe: 'CWE-863', severity: 'high', severityRationale: 'Minted token crosses tenant boundary.',
      impact: 'Unauthorized tenant access.', remediation: 'Enforce scope checks.',
      class: 'access_control_differential', steps: [{ id: 's1', method: 'GET', url: `${ORIGIN_API}/v1/invoices` }], expect: { status: [200] },
    } as unknown as Parameters<typeof storage.createReplaySpec>[3],
    [ORIGIN_API],
    { verifiedInline: true, lastVerificationDiff: { verdict: 'confirmed', summary: 'Confirmed', expected: { status: 403 }, observed: { status: 200 }, stepDiffs: [] } as unknown as NonNullable<Parameters<typeof storage.createReplaySpec>[5]>['lastVerificationDiff'] },
  )
  storage.setReplaySpecProof(run.id, spec.id, {
    replaySpecId: spec.id, findingId, verdict: 'confirmed', runtime: 'ts',
    scriptSha256: 'c'.repeat(64), artifactId: 'art-busy', createdAt: Date.now(), compositeReceipt: readOnlyComposite,
  } as unknown as Parameters<typeof storage.setReplaySpecProof>[2])
  storage.upsertChainFinding(
    run, asset.id,
    {
      id: findingId, checkId: 'chain', caseId: 'ro-busy-1', origin: ORIGIN_API,
      category: 'broken-access-control', severity: 'high', status: 'confirmed',
      title: 'Invite resolve mints token reading invoices', summary: '2-hop read-only proof.',
      reason: 'Confirmed read-only composite proof.', remediation: 'Restrict invite scope.',
      cwe: 'CWE-863', evidenceIds: [], scopeRevision: run.scopeRevision,
      evidence: { compositeReceipt: readOnlyComposite },
    } as unknown as Parameters<typeof storage.upsertChainFinding>[2],
    spec.id, [ORIGIN_API], { verificationClass: 'runtime_confirmed' },
  )

  // Strict 0% under --no-llm, tier 0, and white-box
  assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 3, noLlm: true, hasLlmProfile: true }), [])
  assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 3, capabilityTier: 0, hasLlmProfile: true }), [])
  assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 3, sourceMounted: true, hasLlmProfile: true }), [])

  // Grey-Box LLM-active with freeSlots = 6 - 3 - 12 = -9 <= 0 MUST still fire priority-95 escalation!
  const escalated = maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 3, sourceMounted: false, hasLlmProfile: true })
    .filter(s => s.hypothesis.includes('[mint_escalation:'))
  assert.equal(escalated.length, 1, 'fires minted-capability escalation even when freeSlots <= 0')
  assert.equal(escalated[0]!.priority, 95, 'queues priority-95 preemption step')
  assert.ok(escalated[0]!.hypothesis.includes(`[mint_escalation:${findingId}]`))
  assert.ok(escalated[0]!.hypothesis.includes('/v1/payouts/:id/approve'))

  // Idempotent on subsequent busy-queue ticks
  const again = maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 3, sourceMounted: false, hasLlmProfile: true })
  assert.equal(again.length, 0, 'idempotent on subsequent ticks with freeSlots <= 0')
})

test('Stream J Fix 2: impact-tier ranking prefers finalize/privileged actions over rebind/revoke/update AND escalates setup/rebind mutations to sibling finalization POST', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Grey-box worker', 'Verify minted escalations')

  storage.upsertProjectSpecRaw(run.projectId, {
    name: 'ops-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_API,
    content: JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/v1/invites/resolve': { post: { security: [] } },
        '/v1/tokens/mint': { post: { security: [{ bearer: [] }] } },
        '/v1/invoices': { get: { security: [{ bearer: [] }] } },
        '/v1/accounts/{id}/update': { patch: { security: [{ bearer: [] }] } },
        '/v1/sessions/{id}/revoke': { post: { security: [{ bearer: [] }] } },
        '/v1/payouts/{id}/rebind': { patch: { security: [{ bearer: [] }] } },
        '/v1/payouts/{id}/approve': { post: { security: [{ bearer: [] }] } },
        '/v1/deployments/{id}/promote': { post: { security: [{ bearer: [] }] } },
        '/v1/deployments/{id}/release': { post: { security: [{ bearer: [] }] } },
      },
    }),
  })

  const recordFinding = (id: string, entryPath: string, termMethod: 'GET' | 'PATCH' | 'POST', termPath: string, cap: string) => {
    const receipt = {
      chainId: `chain-${id}`, terminalVulnClass: 'privilege_escalation', replayMode: 'fresh_clean_replay',
      hops: [
        { hopId: 'h1', surface: 'http', target: { origin: ORIGIN_API, method: 'POST', pathAndQuery: entryPath }, exchangeIds: [`${id}-1`], claimedDelta: 'minted token', producedCapabilities: [cap], consumedCapabilities: [] },
        { hopId: 'h2', surface: 'http', target: { origin: ORIGIN_API, method: termMethod, pathAndQuery: termPath }, exchangeIds: [`${id}-2`], claimedDelta: 'terminal effect', producedCapabilities: [], consumedCapabilities: [cap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: cap }],
      terminalImpact: { terminalHopId: 'h2', claimedImpact: 'Confirmed', preChainControlExchangeIds: ['ctrl'], postChainReadbackExchangeIds: [`${id}-2`] },
    }
    const spec = storage.createReplaySpec(run, worker, id, {
      version: 1, origin: ORIGIN_API, title: `replay-${id}`, category: 'broken-access-control', cwe: 'CWE-863', severity: 'high',
      severityRationale: 'mint', impact: 'impact', remediation: 'fix', class: 'access_control_differential',
      steps: [{ id: 's1', method: termMethod, url: `${ORIGIN_API}${termPath}` }], expect: { status: [200] },
    } as unknown as Parameters<typeof storage.createReplaySpec>[3], [ORIGIN_API], {
      verifiedInline: true,
      lastVerificationDiff: { verdict: 'confirmed', summary: 'ok', expected: { status: 403 }, observed: { status: 200 }, stepDiffs: [] } as unknown as NonNullable<Parameters<typeof storage.createReplaySpec>[5]>['lastVerificationDiff'],
    })
    storage.setReplaySpecProof(run.id, spec.id, {
      replaySpecId: spec.id, findingId: id, verdict: 'confirmed', runtime: 'ts', scriptSha256: 'd'.repeat(64), artifactId: `art-${id}`, createdAt: Date.now(), compositeReceipt: receipt,
    } as unknown as Parameters<typeof storage.setReplaySpecProof>[2])
    storage.upsertChainFinding(run, asset.id, {
      id, checkId: 'chain', caseId: id, origin: ORIGIN_API, category: 'broken-access-control', severity: 'high', status: 'confirmed',
      title: `Finding ${id}`, summary: 'ok', reason: 'ok', remediation: 'fix', cwe: 'CWE-863', evidenceIds: [], scopeRevision: run.scopeRevision,
      evidence: { compositeReceipt: receipt },
    } as unknown as Parameters<typeof storage.upsertChainFinding>[2], spec.id, [ORIGIN_API], { verificationClass: 'runtime_confirmed' })
  }

  // 1) Read-only minted finding should rank POST /v1/payouts/:id/approve (or release) ahead of generic update/revoke/rebind
  recordFinding('f-ro-rank', '/v1/invites/resolve', 'GET', '/v1/invoices', 'cap:h1:fin_tok')
  // 2) Setup PATCH /v1/payouts/p-1/rebind should escalate through rebind to sibling POST /v1/payouts/:id/approve
  recordFinding('f-rebind', '/v1/invites/resolve', 'PATCH', '/v1/payouts/p-1/rebind', 'cap:h1:payout_tok')
  // 3) Intermediate POST /v1/deployments/d-1/promote should escalate through promote to sibling POST /v1/deployments/:id/release
  recordFinding('f-promote', '/v1/tokens/mint', 'POST', '/v1/deployments/d-1/promote', 'cap:h1:deploy_tok')

  // Strict 0% under --no-llm, tier 0, white-box
  assert.deepEqual(escalateMintedCapabilityReadOnlyFindings(storage, run, { noLlm: true, hasLlmProfile: true, maxSteps: 4 }), [])
  assert.deepEqual(escalateMintedCapabilityReadOnlyFindings(storage, run, { capabilityTier: 0, hasLlmProfile: true, maxSteps: 4 }), [])
  assert.deepEqual(escalateMintedCapabilityReadOnlyFindings(storage, run, { sourceMounted: true, hasLlmProfile: true, maxSteps: 4 }), [])

  const escalated = escalateMintedCapabilityReadOnlyFindings(storage, run, { sourceMounted: false, hasLlmProfile: true, maxSteps: 4 })
  assert.equal(escalated.length, 3, 'escalates read-only finding + both intermediate setup/promote findings')

  const roStep = escalated.find(s => s.hypothesis.includes('[mint_escalation:f-ro-rank]'))!
  assert.ok(roStep, 'read-only finding escalated')
  assert.equal(roStep.priority, 95)
  assert.ok(
    roStep.title.includes('/v1/payouts/:id/approve') || roStep.title.includes('/v1/deployments/:id/release'),
    `impact-tier ranking selects finalize action ahead of update/revoke/rebind (got ${roStep.title})`,
  )

  const rebindStep = escalated.find(s => s.hypothesis.includes('[mint_escalation:f-rebind]'))!
  assert.ok(rebindStep, 'PATCH rebind escalated to sibling POST approve')
  assert.equal(rebindStep.priority, 95)
  assert.ok(rebindStep.hypothesis.includes('Hop 1 (POST /v1/invites/resolve) -> Hop 2 (PATCH /v1/payouts/:id/rebind) -> Hop 3 (POST /v1/payouts/:id/approve)'))
  assert.ok(rebindStep.hypothesis.includes('ONE Mode-A kovo_verify script'))

  const promoteStep = escalated.find(s => s.hypothesis.includes('[mint_escalation:f-promote]'))!
  assert.ok(promoteStep, 'POST promote escalated to sibling POST release')
  assert.equal(promoteStep.priority, 95)
  assert.ok(promoteStep.hypothesis.includes('Hop 1 (POST /v1/tokens/mint) -> Hop 2 (POST /v1/deployments/:id/promote) -> Hop 3 (POST /v1/deployments/:id/release)'))

  // Confirmed finalization terminal (POST /v1/deployments/d-2/release) must NOT escalate backwards to promote
  recordFinding('f-already-released', '/v1/tokens/mint', 'POST', '/v1/deployments/d-2/release', 'cap:h1:rel_tok')
  const nextTick = escalateMintedCapabilityReadOnlyFindings(storage, run, { sourceMounted: false, hasLlmProfile: true, maxSteps: 4 })
  assert.equal(nextTick.length, 0, 'idempotent and never escalates backwards from finalization terminal')
})

test('Stream J Fix 3: search-route Hop-1 guard blocks multiTenant/crossTenantMember and Grey-Box directives carry universal credential-form & entity-binding hygiene', () => {
  const ops: WorldGraphDeclaredOperation[] = [
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/search/orders', authRequirement: 'bearer' },
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/search/facets', authRequirement: 'bearer' },
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/filter/items', authRequirement: 'bearer' },
    { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/events/stream', authRequirement: 'bearer' },
  ]
  const roster = sortPersonasLowPrivFirst([
    { handle: 'viewer_a', roleLabel: 'viewer (org_a)', tenantRef: 'org_a', privilege: 'viewer', configIndex: 0 },
    { handle: 'member_a', roleLabel: 'member (org_a)', tenantRef: 'org_a', privilege: 'member', configIndex: 1 },
    { handle: 'member_b', roleLabel: 'member (org_b)', tenantRef: 'org_b', privilege: 'member', configIndex: 2 },
    { handle: 'revoked_or_demoted', roleLabel: 'viewer (org_a)', tenantRef: 'org_a', privilege: 'viewer', configIndex: 3 },
    { handle: 'dual_member', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null, configIndex: 4 },
  ])

  // 1) Coverage matrix NEVER recommends cross_tenant_member or multi_tenant on search/query/filter routes
  const cov = buildGreyBoxOperationPersonaCoverage({ declaredOperations: ops, personas: roster })
  for (const path of ['/v1/search/orders', '/v1/search/facets', '/v1/filter/items']) {
    const entry = cov.uncoveredOperations.find(e => e.pathTemplate === path)!
    assert.ok(entry, `coverage entry present for ${path}`)
    assert.equal(entry.surfaceKind, 'search_query')
    assert.ok(!entry.recommendedPersonaTiers.includes('cross_tenant_member'), `${path} excludes cross_tenant_member`)
    assert.ok(!entry.recommendedPersonaTiers.includes('multi_tenant'), `${path} excludes multi_tenant`)
    assert.ok(entry.recommendedPersonaTiers.includes('standard_member'), `${path} recommends standard_member`)
    assert.ok(entry.recommendedPersonaTiers.includes('revoked_stale'), `${path} recommends revoked_stale`)
  }
  const streamEntry = cov.uncoveredOperations.find(e => e.pathTemplate === '/v1/events/stream')!
  assert.ok(streamEntry.recommendedPersonaTiers.includes('cross_tenant_member'), 'non-search stream route retains cross_tenant_member')

  // 2) selectGreyBoxChainPersonas NEVER picks dual_member or member_b on search/query/filter Hop 1 (even if explicitly requested)
  const searchDualFact = mkFact({
    summary: 'Hop 1 (GET /v1/search/facets as dual_member) -> Hop 2 (GET /v1/exports)',
    data: { subkind: 'chain_hypothesis', chainHops: [{ hop: 1, origin: ORIGIN_API, method: 'GET', endpoint: '/v1/search/facets', role: 'dual_member' }, { hop: 2, origin: ORIGIN_API, method: 'GET', endpoint: '/v1/exports' }] },
  })
  const selDual = selectGreyBoxChainPersonas({
    personas: roster,
    step: { title: 'Cross-tenant pivot via search facets with dual_member', hypothesis: searchDualFact.summary, category: 'broken-access-control', skills: ['multihop-chains'] },
    parentFacts: [searchDualFact],
    capabilityTier: 2,
  })
  assert.equal(selDual.controlPersona?.handle, 'member_a', 'search Hop 1 overrides dual_member to primaryMember member_a')

  const searchCrossFact = mkFact({
    summary: 'Hop 1 (GET /v1/filter/items as member_b) -> Hop 2 (GET /v1/exports)',
    data: { subkind: 'chain_hypothesis', chainHops: [{ hop: 1, origin: ORIGIN_API, method: 'GET', endpoint: '/v1/filter/items', role: 'member_b' }, { hop: 2, origin: ORIGIN_API, method: 'GET', endpoint: '/v1/exports' }] },
  })
  const selCross = selectGreyBoxChainPersonas({
    personas: roster,
    step: { title: 'Cross-tenant redirect search filter as member_b', hypothesis: searchCrossFact.summary, category: 'broken-access-control', skills: ['multihop-chains'] },
    parentFacts: [searchCrossFact],
    capabilityTier: 2,
  })
  assert.equal(selCross.controlPersona?.handle, 'member_a', 'search Hop 1 overrides crossTenantMember member_b to primaryMember member_a')

  // Revoked/stale persona IS still allowed on search Hop 1
  const selRevoked = selectGreyBoxChainPersonas({
    personas: roster,
    step: { title: 'Stale token reuse on search facets', hypothesis: 'Hop 1 (GET /v1/search/facets) -> Hop 2 (GET /v1/exports) using revoked token reuse.', category: 'broken-access-control', skills: ['multihop-chains'] },
    capabilityTier: 2,
  })
  assert.equal(selRevoked.controlPersona?.handle, 'revoked_or_demoted', 'revokedStale remains allowed on search Hop 1')

  // 3) Universal Grey-Box threat-model directive and Mode-A proofObligation carry credential-form, entity-harvesting, and OAuth subpath guidance
  const gbCtx = buildGreyBoxThreatModelContext({
    sourceMounted: false, capabilityTier: 2, profilesCount: 1,
    approvedOrigins: [ORIGIN_API], specs: [],
    endpoints: ops.map(o => ({ origin: o.origin, method: o.method, pathTemplate: o.pathTemplate })),
    endpointParams: [], apiDependencies: [], personas: roster,
  })
  assert.ok(gbCtx)
  const directive = String(gbCtx!.observation.directive)
  assert.match(directive, /harvest concrete entity IDs/i)
  assert.match(directive, /never fabricate placeholder IDs/i)
  assert.match(directive, /exact credential form/i)
  assert.match(directive, /redirect_uri/i)
  assert.match(directive, /next,\s*state,\s*return_to/i)

  const obl = buildGreyBoxMultiHopProofObligation({
    step: { title: 'OAuth redirect chain', hypothesis: 'Hop 1 (GET /oauth/authorize) -> Hop 2 (POST /v1/payouts/:id/approve)', category: 'broken-access-control' },
    parentFacts: [],
    routes: [{ method: 'GET', path: '/oauth/authorize' }, { method: 'POST', path: '/v1/payouts/:id/approve' }],
    controlPersona: { handle: 'member_a' },
    variantPersona: { handle: 'member_b' },
    personas: roster,
    capabilityTier: 2,
  })
  assert.match(obl.deliverable, /harvest concrete entity IDs/i)
  assert.match(obl.deliverable, /exact credential form/i)
  assert.match(obl.deliverable, /redirect_uri/i)
})
