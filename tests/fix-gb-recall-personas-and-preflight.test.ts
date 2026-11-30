/**
 * Fast hermetic unit tests for Stream 4 universal grey-box recall fixes:
 *  1) Unblocking `revokedStale` & `multiTenant` personas in GB threat-model synthesis,
 *     persona selection, and proof obligations (never forcing elevated personas onto Hop 1).
 *  2) Retaining stream/SSE/event/export/archive/audit/vault/token/secret/artifact/download/profile/cache
 *     GET surfaces in `PURE_DISCOVERY_COLLECTION_RE` & `filterBolaQueueForCollectionDiscovery`.
 *  3) 4- and 5-origin OpenAPI catalog quota balance (no truncation of non-primary origins).
 *  4) Cross-origin 2-5 hop early-exit synthesis & tightened Mode-A cheap-probe-first guidance.
 *  5) Strict 0% `--no-llm` / `capabilityTier === 0` / white-box gate invariant.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  extractDeclaredOperations,
  type WorldGraphDeclaredOperation,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import { plannerResponseSchema } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { sortPersonasLowPrivFirst } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import {
  buildGreyBoxMultiHopProofObligation,
  buildGreyBoxThreatModelContext,
  evaluateGreyBoxEarlyExitGuard,
  filterBolaQueueForCollectionDiscovery,
  MODE_A_COMPOSITE_PROOF_DIRECTIVE,
  preflightSealOnlyKovoVerifyScript,
  PURE_DISCOVERY_COLLECTION_RE,
  selectGreyBoxChainPersonas,
  type GreyBoxPersonaProfile,
} from '../src/server/orchestration/planner/greybox-multihop.ts'
import type { Fact } from '../src/server/store.ts'

const ORIGIN_1 = 'https://gateway.example.invalid'
const ORIGIN_2 = 'https://events.example.invalid'
const ORIGIN_3 = 'https://exports.example.invalid'
const ORIGIN_4 = 'https://admin-svc.example.invalid'
const ORIGIN_5 = 'https://vault.example.invalid'

function mkFact(overrides: Partial<Fact> = {}): Fact {
  return {
    id: overrides.id ?? 'fact-1',
    runId: 'run-1',
    assignmentId: 'asg-1',
    scopeRevision: 1,
    goalRevision: 1,
    kind: overrides.kind ?? 'note',
    origin: overrides.origin ?? ORIGIN_1,
    summary: overrides.summary ?? 'Chain hypothesis',
    data: overrides.data ?? {},
    sourceOrigins: overrides.sourceOrigins ?? [ORIGIN_1],
    evidenceIds: [],
    exchangeIds: [],
    tainted: false,
    coldSinceRound: null,
    digestId: null,
    createdAt: Date.now(),
  }
}

test('GB-1: revokedStale & multiTenant personas are exposed to LLM synthesis and selectable for revoked/pivot chains while refusing elevated Hop 1', () => {
  const roster = sortPersonasLowPrivFirst([
    { handle: 'viewer_a', roleLabel: 'viewer', tenantRef: 'org_a', privilege: 'viewer', configIndex: 0 },
    { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'member', configIndex: 1 },
    { handle: 'member_b', roleLabel: 'member', tenantRef: 'org_b', privilege: 'member', configIndex: 2 },
    { handle: 'dual_pivot', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null, configIndex: 3 },
    { handle: 'stale_pat_user', roleLabel: 'stale PAT holder (org_a)', tenantRef: 'org_a', privilege: 'stale', configIndex: 4 },
    { handle: 'former_member', roleLabel: 'demoted former member (org_a)', tenantRef: 'org_a', privilege: 'revoked', configIndex: 5 },
    { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated', configIndex: 6 },
  ])

  // 1a) Threat-model context exposes all personas cleanly without hiding revokedStale or multiTenant
  const gbCtx = buildGreyBoxThreatModelContext({
    sourceMounted: false,
    capabilityTier: 2,
    profilesCount: 1,
    approvedOrigins: [ORIGIN_1, ORIGIN_2],
    specs: [],
    endpoints: [
      { origin: ORIGIN_1, method: 'GET', pathTemplate: '/v1/events/stream' },
      { origin: ORIGIN_2, method: 'POST', pathTemplate: '/v1/exports/archive' },
    ],
    endpointParams: [],
    apiDependencies: [],
    personas: roster,
  })
  assert.ok(gbCtx)
  const profiles = gbCtx!.observation.personaProfiles as GreyBoxPersonaProfile[]
  assert.equal(profiles.length, roster.length, 'no persona hidden from LLM synthesis context')
  assert.deepEqual(
    (gbCtx!.observation.revokedStalePersonas as string[]).sort(),
    ['former_member', 'stale_pat_user'],
    'both revoked and stale personas surfaced generically from metadata',
  )
  assert.deepEqual(gbCtx!.observation.multiTenantPersonas, ['dual_pivot'], 'multi-tenant persona surfaced')
  assert.deepEqual(gbCtx!.observation.disallowedHop1Personas, ['admin_a'], 'elevated persona marked disallowed for Hop 1')
  assert.equal(profiles.find(p => p.handle === 'admin_a')?.allowedAsHop1Entry, false)
  assert.equal(profiles.find(p => p.handle === 'stale_pat_user')?.allowedAsHop1Entry, true)
  assert.equal(profiles.find(p => p.handle === 'dual_pivot')?.allowedAsHop1Entry, true)
  const directive = String(gbCtx!.observation.directive)
  assert.match(directive, /Never assign an elevated persona onto Hop 1/i)
  assert.match(directive, /Revoked\/stale personas available/i)
  assert.match(directive, /Multi-tenant personas available/i)
  assert.match(directive, /request_http \/ request_http_batch/i)

  // 1b) Revoked / stale credential hypothesis selects revokedStale persona (multi-tenant & single-tenant)
  const revokedStep = {
    title: 'Revoked PAT reuse on export pipeline',
    hypothesis: 'Test whether stale token reuse still mints an active export artifact.',
    category: 'broken-access-control',
    skills: ['multihop-chains'],
  }
  const revSel = selectGreyBoxChainPersonas({ personas: roster, step: revokedStep, capabilityTier: 2 })
  assert.ok(
    revSel.controlPersona?.handle === 'stale_pat_user' || revSel.controlPersona?.handle === 'former_member',
    `selects revokedStale persona (got ${revSel.controlPersona?.handle})`,
  )
  assert.notEqual(revSel.variantPersona?.handle, 'admin_a', 'peer variant is non-elevated')

  // Explicit single-tenant revoked persona selection
  const singleTenantWithRevoked = roster.filter(p => p.handle === 'member_a' || p.handle === 'former_member' || p.handle === 'admin_a')
  const singleRevSel = selectGreyBoxChainPersonas({
    personas: singleTenantWithRevoked,
    step: {
      title: 'Former member session replay',
      hypothesis: 'Hop 1 (GET /v1/tokens as former_member) -> Hop 2 (GET /v1/exports)',
      category: 'broken-access-control',
    },
    capabilityTier: 2,
  })
  assert.equal(singleRevSel.controlPersona?.handle, 'former_member', 'single-tenant revoked hypothesis selects former_member')
  assert.equal(singleRevSel.variantPersona?.handle, 'member_a')

  // 1c) Multi-tenant pivot hypothesis selects multiTenant persona (`memberships >= 2`)
  const pivotStep = {
    title: 'Cross-tenant pivot via dual membership session switch',
    hypothesis: 'Switch tenant context to leak org_b export capability from org_a session.',
    category: 'broken-access-control',
    skills: ['multihop-chains'],
  }
  const pivotSel = selectGreyBoxChainPersonas({ personas: roster, step: pivotStep, capabilityTier: 2 })
  assert.equal(pivotSel.controlPersona?.handle, 'dual_pivot', 'selects multiTenant persona for cross-tenant pivot')
  assert.equal(pivotSel.variantPersona?.handle, 'member_b', 'pairs with non-elevated cross-tenant peer')

  // 1d) Standard tenant-internal step still prefers primary-tenant standard member (rank=1)
  const internalStep = {
    title: 'Project workflow state transition',
    hypothesis: 'Create a project and verify internal workflow access.',
    category: 'broken-access-control',
    skills: ['multihop-chains'],
  }
  const internalSel = selectGreyBoxChainPersonas({ personas: roster, step: internalStep, capabilityTier: 2 })
  assert.equal(internalSel.controlPersona?.handle, 'member_a', 'generic tenant-internal workflow still prefers standard member')

  // 1e) Explicit elevated Hop-1 role is REFUSED (never forces admin_a onto Hop 1)
  const elevatedHopFact = mkFact({
    summary: 'Hop 1 (POST /v1/keys as admin_a) -> Hop 2 (GET /v1/vault/secrets)',
    data: {
      subkind: 'chain_hypothesis',
      chainHops: [
        { hop: 1, origin: ORIGIN_1, method: 'POST', endpoint: '/v1/keys', role: 'admin_a' },
        { hop: 2, origin: ORIGIN_4, method: 'GET', endpoint: '/v1/vault/secrets' },
      ],
    },
  })
  const noShortcutSel = selectGreyBoxChainPersonas({
    personas: roster,
    step: { title: 'Key mint to vault', hypothesis: elevatedHopFact.summary, category: 'broken-access-control' },
    parentFacts: [elevatedHopFact],
    capabilityTier: 2,
  })
  assert.notEqual(noShortcutSel.controlPersona?.handle, 'admin_a', 'selectGreyBoxChainPersonas refuses elevated Hop-1 persona')

  // buildGreyBoxMultiHopProofObligation ALSO downgrades an elevated controlPersona when non-elevated personas exist
  const obl = buildGreyBoxMultiHopProofObligation({
    step: { title: 'Key mint to vault', hypothesis: elevatedHopFact.summary, category: 'broken-access-control' },
    parentFacts: [elevatedHopFact],
    routes: [{ method: 'POST', path: '/v1/keys' }],
    controlPersona: { handle: 'admin_a' },
    variantPersona: { handle: 'member_a' },
    personas: roster,
    capabilityTier: 2,
  })
  assert.notEqual(obl.controlPersona, 'admin_a', 'proofObligation never forces elevated persona onto Hop 1')
  assert.match(obl.deliverable, /request_http \/ request_http_batch/)
  assert.match(obl.deliverable, /ch\.control\(\.\.\.\)/)
  assert.match(obl.deliverable, /terminalHopId/)
})

test('GB-2: PURE_DISCOVERY_COLLECTION_RE and filterBolaQueueForCollectionDiscovery retain stream/SSE/event/export/archive/audit/vault/token/secret/artifact/download/profile/cache GETs', () => {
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

  const queue = [
    ...retainedPaths.map(endpoint => ({ origin: ORIGIN_1, method: 'GET', endpoint })),
    ...droppedPureDiscovery.map(endpoint => ({ origin: ORIGIN_1, method: 'GET', endpoint })),
    { origin: ORIGIN_1, method: 'GET', endpoint: '/api/orders/42' },
    { origin: ORIGIN_1, method: 'POST', endpoint: '/v1/search/projects' },
  ]
  const filtered = filterBolaQueueForCollectionDiscovery(queue, { sourceMounted: false, capabilityTier: 2 })
  const keptEndpoints = new Set(filtered.map(item => `${item.method} ${item.endpoint}`))

  for (const path of retainedPaths) {
    assert.ok(keptEndpoints.has(`GET ${path}`), `high-value GET retained: ${path}`)
  }
  assert.ok(keptEndpoints.has('GET /api/orders/42'), 'item GET retained')
  assert.ok(keptEndpoints.has('POST /v1/search/projects'), 'mutating POST retained')
  for (const path of droppedPureDiscovery) {
    assert.ok(!keptEndpoints.has(`GET ${path}`), `pure discovery GET dropped: ${path}`)
  }
})

test('GB-3: 4-origin and 5-origin OpenAPI catalog budgets avoid truncating non-primary origins and prioritize stream/export GETs over health probes', () => {
  const mkSpec = (origin: string, paths: Record<string, unknown>) => ({
    name: `spec:${origin}`,
    kind: 'openapi',
    origin,
    content: JSON.stringify({ openapi: '3.0.3', paths }),
  })
  const segA = ['alpha', 'beta', 'gamma', 'delta', 'epsilon', 'zeta', 'eta', 'theta', 'iota', 'kappa']
  const segB = ['projects', 'pipelines', 'runners', 'artifacts', 'webhooks', 'members', 'tokens', 'policies', 'deployments']

  // Primary origin has 90 ops (60 POST + 30 GET); 3 sibling microservice origins have 30, 28, and 26 ops (total 174 ops across 4 origins).
  const p1: Record<string, unknown> = {}
  let p1Count = 0
  for (const a of segA) {
    for (const b of segB) {
      p1[`/v1/${a}/${b}`] = p1Count < 60
        ? { post: { security: [{ bearer: [] }] } }
        : { get: { security: [{ bearer: [] }] } }
      p1Count += 1
    }
  }
  assert.equal(p1Count, 90)

  const mkOriginPaths = (prefix: string, count: number) => {
    const out: Record<string, unknown> = {
      [`/v1/${prefix}/events`]: { get: { security: [{ bearer: [] }] } },
      [`/v1/${prefix}/export`]: { get: { security: [{ bearer: [] }] } },
      [`/v1/${prefix}/health`]: { get: { security: [] } },
    }
    let added = 3
    for (const a of segA) {
      for (const b of segB) {
        if (added >= count) break
        out[`/v1/${prefix}/${a}/${b}`] = added % 2 === 0
          ? { post: { security: [{ bearer: [] }], requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { target: { type: 'string' } } } } } } } }
          : { get: { security: [{ bearer: [] }] } }
        added += 1
      }
      if (added >= count) break
    }
    return out
  }

  const specs4 = [
    mkSpec(ORIGIN_1, p1),
    mkSpec(ORIGIN_2, mkOriginPaths('eventsvc', 30)),
    mkSpec(ORIGIN_3, mkOriginPaths('exportsvc', 28)),
    mkSpec(ORIGIN_4, mkOriginPaths('adminsvc', 26)),
  ]
  const ops4 = extractDeclaredOperations({
    specs: specs4,
    approvedOrigins: [ORIGIN_1, ORIGIN_2, ORIGIN_3, ORIGIN_4],
  })
  assert.equal(ops4.length, 174, 'default 4-origin cap (>=200) retains all 174 operations without truncating sibling origins')
  assert.equal(ops4.filter(o => o.origin === ORIGIN_2).length, 30, 'origin 2 zero truncation')
  assert.equal(ops4.filter(o => o.origin === ORIGIN_3).length, 28, 'origin 3 zero truncation')
  assert.equal(ops4.filter(o => o.origin === ORIGIN_4).length, 26, 'origin 4 zero truncation')

  // Under a tight cap, stream/export GETs outrank /health in the same prefix bucket
  const tightOps = extractDeclaredOperations({
    specs: [mkSpec(ORIGIN_2, {
      '/v1/svc/health': { get: { security: [{ bearer: [] }] } },
      '/v1/svc/events': { get: { security: [{ bearer: [] }] } },
      '/v1/svc/export': { get: { security: [{ bearer: [] }] } },
    })],
    approvedOrigins: [ORIGIN_2],
    maxOperations: 2,
  })
  assert.deepEqual(
    tightOps.map(o => o.pathTemplate).sort(),
    ['/v1/svc/events', '/v1/svc/export'],
    'high-value event/export GETs outrank /health within the same prefix bucket',
  )

  // 5-origin scaling: 5 origins * 48 ops/origin = 240 auto cap
  const specs5 = [
    ...specs4,
    mkSpec(ORIGIN_5, mkOriginPaths('vaultsvc', 40)),
  ]
  const ops5 = extractDeclaredOperations({
    specs: specs5,
    approvedOrigins: [ORIGIN_1, ORIGIN_2, ORIGIN_3, ORIGIN_4, ORIGIN_5],
  })
  assert.equal(ops5.length, 214, '5-origin auto cap (240) retains all 214 operations across 5 microservices')
  assert.equal(ops5.filter(o => o.origin === ORIGIN_5).length, 40, 'origin 5 zero truncation')

  // buildGreyBoxThreatModelContext exposes all 4 origins in specs & observation without dropping sibling origins
  const gbCtx4 = buildGreyBoxThreatModelContext({
    sourceMounted: false,
    capabilityTier: 2,
    profilesCount: 1,
    approvedOrigins: [ORIGIN_1, ORIGIN_2, ORIGIN_3, ORIGIN_4],
    specs: specs4,
    endpoints: [],
    endpointParams: [],
    apiDependencies: [],
    personas: [{ handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'low' }],
  })
  assert.ok(gbCtx4)
  assert.equal(gbCtx4!.specs.length, 4, 'all 4 origin catalogs emitted')
  const obsOps = gbCtx4!.observation.declaredOperations as WorldGraphDeclaredOperation[]
  for (const origin of [ORIGIN_1, ORIGIN_2, ORIGIN_3, ORIGIN_4]) {
    assert.ok(obsOps.some(o => o.origin === origin), `observation.declaredOperations includes ${origin}`)
  }
})

test('GB-4: cross-origin 3-hop early-exit synthesis avoids noise/stub terminals and preflight directive enforces request_http + DAG contract', () => {
  const declaredOperations: WorldGraphDeclaredOperation[] = [
    { origin: ORIGIN_1, method: 'GET', pathTemplate: '/health', authRequirement: 'none' },
    { origin: ORIGIN_1, method: 'GET', pathTemplate: '/v1/events/stream', authRequirement: 'none' },
    { origin: ORIGIN_2, method: 'POST', pathTemplate: '/v1/tokens/mint', authRequirement: 'bearer', bodyKeys: ['scope'] },
    { origin: ORIGIN_3, method: 'GET', pathTemplate: '/v1/exports/archive', authRequirement: 'bearer' },
    { origin: ORIGIN_4, method: 'POST', pathTemplate: '/internal/admin/roles', authRequirement: 'bearer', bodyKeys: ['role'] },
  ]
  const res = evaluateGreyBoxEarlyExitGuard({
    sourceMounted: false,
    capabilityTier: 2,
    plannerMode: 'llm',
    planDone: true,
    maxDurationMs: 600_000,
    elapsedMs: 100_000,
    remainingStepBudget: 5,
    approvedOrigins: [ORIGIN_1, ORIGIN_2, ORIGIN_3, ORIGIN_4],
    declaredOperations,
    confirmedRefs: [],
    existingSteps: [],
    probedOrigins: [ORIGIN_1],
    plannedNewSteps: [],
  })
  assert.equal(res.declined, true)
  assert.equal(res.done, false)
  assert.equal(res.synthesizedSteps.length, 3)

  // Every synthesized step is a valid cross-origin 3-hop chain ending on a high-impact terminal (never /health)
  for (const step of res.synthesizedSteps) {
    assert.equal(step.stepKind, 'multi_hop_chain')
    assert.ok((step.chainHops?.length ?? 0) >= 3, `expected >= 3 hops (got ${step.chainHops?.length})`)
    const lastHop = step.chainHops![step.chainHops!.length - 1]!
    assert.notEqual(lastHop.endpoint, '/health', 'never ends on noise /health endpoint')
    assert.ok(new Set(step.chainHops!.map(h => h.origin)).size >= 2, 'spans multiple origins')
    assert.ok(step.hypothesis.includes('ctx.prove_composite'), 'Mode-A ctx.prove_composite preserved under 1200-char cap')
    assert.ok(step.hypothesis.includes('request_http / request_http_batch'), 'cheap-probe-first guidance present')
  }
  const parsed = plannerResponseSchema.safeParse({
    summary: 'cross-origin 3-hop wave',
    newSteps: res.synthesizedSteps,
    cancelStepIds: [],
    done: res.done,
  })
  assert.equal(parsed.success, true, '3-hop cross-origin steps conform strictly to plannerResponseSchema')

  // Preflight directive uses exact tool names request_http / request_http_batch and DAG terminal contract
  const blocked = preflightSealOnlyKovoVerifyScript('const r = await ctx.http_send("/v1/events/stream"); return ctx.result({ title: "x" })')
  assert.ok(blocked)
  assert.match(blocked!.usageHint ?? '', /request_http \/ request_http_batch/)
  assert.match(blocked!.usageHint ?? '', /ch\.control\(\.\.\.\)/)
  assert.match(blocked!.usageHint ?? '', /terminalHopId/)
  assert.ok(MODE_A_COMPOSITE_PROOF_DIRECTIVE.includes('request_http / request_http_batch'))
  assert.ok(MODE_A_COMPOSITE_PROOF_DIRECTIVE.includes('ch.control(...)'))
  assert.ok(MODE_A_COMPOSITE_PROOF_DIRECTIVE.includes('terminalHopId'))
})

test('GB-5: strict 0% --no-llm / capabilityTier === 0 / white-box gate invariant across all helpers', () => {
  const roster = [
    { handle: 'viewer_a', roleLabel: 'viewer', tenantRef: 'org_a', privilege: 'viewer', configIndex: 0 },
    { handle: 'stale_pat', roleLabel: 'revoked PAT', tenantRef: 'org_a', privilege: 'revoked', configIndex: 1 },
    { handle: 'dual_user', roleLabel: 'memberships=org_a:member,org_b:member', tenantRef: null, privilege: null, configIndex: 2 },
  ]
  const revStep = { title: 'Revoked PAT reuse', hypothesis: 'Replay revoked token on /v1/exports', category: 'broken-access-control' }

  // 1) buildGreyBoxThreatModelContext returns null under --no-llm / tier 0 / white-box
  const tmBase = {
    sourceMounted: false, capabilityTier: 2, profilesCount: 1, approvedOrigins: [ORIGIN_1],
    specs: [], endpoints: [{ origin: ORIGIN_1, method: 'GET', pathTemplate: '/v1/events/stream' }],
    endpointParams: [], apiDependencies: [], personas: roster,
  }
  assert.equal(buildGreyBoxThreatModelContext({ ...tmBase, profilesCount: 0 }), null)
  assert.equal(buildGreyBoxThreatModelContext({ ...tmBase, capabilityTier: 0 }), null)
  assert.equal(buildGreyBoxThreatModelContext({ ...tmBase, sourceMounted: true }), null)

  // 2) selectGreyBoxChainPersonas falls back cleanly to default ordering under --no-llm / tier 0
  assert.equal(selectGreyBoxChainPersonas({ personas: roster, step: revStep, capabilityTier: 0 }).controlPersona?.handle, 'viewer_a')
  assert.equal(selectGreyBoxChainPersonas({ personas: roster, step: revStep, capabilityTier: 2, noLlm: true }).controlPersona?.handle, 'viewer_a')

  // 3) filterBolaQueueForCollectionDiscovery is a pass-through under tier 0 / white-box
  const rawItems = [{ origin: ORIGIN_1, method: 'GET', endpoint: '/v1/search/projects' }]
  assert.equal(filterBolaQueueForCollectionDiscovery(rawItems, { sourceMounted: false, capabilityTier: 0 }).length, 1)
  assert.equal(filterBolaQueueForCollectionDiscovery(rawItems, { sourceMounted: true, capabilityTier: 2 }).length, 1)

  // 4) evaluateGreyBoxEarlyExitGuard returns no synthesized steps under --no-llm / tier 0 / white-box
  const guardBase = {
    sourceMounted: false, capabilityTier: 2, plannerMode: 'llm' as const, planDone: true,
    maxDurationMs: 600_000, elapsedMs: 60_000, remainingStepBudget: 4,
    approvedOrigins: [ORIGIN_1, ORIGIN_2],
    declaredOperations: [
      { origin: ORIGIN_1, method: 'GET', pathTemplate: '/v1/events/stream' },
      { origin: ORIGIN_2, method: 'POST', pathTemplate: '/v1/exports/archive' },
    ],
  }
  assert.equal(evaluateGreyBoxEarlyExitGuard({ ...guardBase, plannerMode: 'deterministic-fallback' }).synthesizedSteps.length, 0)
  assert.equal(evaluateGreyBoxEarlyExitGuard({ ...guardBase, capabilityTier: 0 }).synthesizedSteps.length, 0)
  assert.equal(evaluateGreyBoxEarlyExitGuard({ ...guardBase, sourceMounted: true }).synthesizedSteps.length, 0)
})
