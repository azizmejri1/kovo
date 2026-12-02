/**
 * M2 R5 Planner Origin Affinity, Confirmed-Step Dedup, Flat Stem Balance, and Wave-1 Floor Tests.
 *
 * Covers (100% generic synthetic fixtures — zero app/route/persona hardcoding):
 *  1. Single-monorepo & partial-mount multi-origin route affinity (`resolveRepoOriginAffinity`
 *     Pass 2 + `promoteInvariantHypothesesToWave1ChainSteps` route-level matching ahead of
 *     whole-repo binding + cross-service sibling active origin preservation).
 *  2. Authz-alias planner dedupe family canonicalization (`canonicalPlannerDedupeFamily`).
 *  3. Flat `src/<service>*` service-stem bucket splitting (`selectBalancedRepoSourceCandidates`),
 *     route-verified per-origin Wave-1 coverage floor at `>= whiteBoxCapPriority` that is NOT
 *     satisfied merely by listing an origin without probing routes on it, and per-origin grey-box
 *     fallback seeding with recorded API dependencies (`buildWave1UncoveredOriginFallbackSteps`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { classifyHostTier } from '../src/server/runtime/agent/agent-session.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  WHITEBOX_BLACKBOX_CAP_PRIORITY,
  computeHostTiers,
  confirmedCategoryFamily,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  buildWave1UncoveredOriginFallbackSteps,
  canonicalPlannerDedupeFamily,
  selectBalancedRepoSourceCandidates,
} from '../src/server/orchestration/planner/exec-recon-multiorigin.ts'
import {
  plannerDedupeTupleKey,
  resolveRepoOriginAffinity,
  type ExecReconPlanner,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { Execution } from '../src/server/execution.ts'
import type { InvariantHypothesis, SynthesizeInvariantsResult } from '../src/server/invariant-synthesizer.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const API_ORIGIN = 'https://core-api.synth.invalid'
const EDGE_ORIGIN = 'https://edge-gw.synth.invalid'
const PORTAL_ORIGIN = 'https://portal-ui.synth.invalid'
const AUTH_ORIGIN = 'https://idp-auth.synth.invalid'

function stubBackend(): WorkerBackend {
  return {
    name: 'stub-m2-r5-planner-dedup',
    async run() {
      return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} }
    },
  } as unknown as WorkerBackend
}

function makeBroker(): RequestBroker {
  return new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }),
  })
}

function plannerOf(execution: Execution): ExecReconPlanner {
  return (execution as unknown as { reconPlanner: ExecReconPlanner }).reconPlanner
}

function makeHyp(overrides: Partial<InvariantHypothesis> & { id: string }): InvariantHypothesis {
  return {
    kind: 'policy_asymmetry',
    capabilityKind: 'policy_asymmetry',
    promotionStatus: 'capability_only',
    mode: 'white-box',
    entity: 'resource',
    surface: 'http',
    severity: 'high',
    score: 0.88,
    summary: `Differential authorization check on ${overrides.targetRoute ?? '/api/v1/items'}`,
    preconditions: ['two tenants'],
    verificationHint: 'Compare control vs variant responses',
    evidence: [],
    ...overrides,
  }
}

describe('1. Multi-origin single-monorepo route affinity & cross-service sibling preservation', () => {
  test('resolveRepoOriginAffinity Pass 2 does NOT bind a single monorepo serving N origins to the highest-overlap origin', () => {
    const origins = [API_ORIGIN, EDGE_ORIGIN, PORTAL_ORIGIN]
    const singleMono = resolveRepoOriginAffinity({
      approvedOrigins: origins,
      repos: [{
        repo: '/repos/unified-monorepo',
        declaredRoutes: [
          '/api/v1/orders/:id',
          '/api/v1/billing/:id',
          '/api/v1/workspaces/:id',
          '/edge/webhooks/deliver',
          '/portal/dashboard',
        ],
      }],
      liveEndpoints: [
        { origin: API_ORIGIN, pathTemplate: '/api/v1/orders/1', status: 200 },
        { origin: API_ORIGIN, pathTemplate: '/api/v1/billing/2', status: 200 },
        { origin: API_ORIGIN, pathTemplate: '/api/v1/workspaces/3', status: 200 },
        { origin: EDGE_ORIGIN, pathTemplate: '/edge/webhooks/deliver', status: 200 },
      ],
    })
    assert.equal(singleMono.length, 1)
    assert.equal(singleMono[0]!.confidence, 'unmapped', 'single monorepo serving 3 origins must not whole-repo bind to 1 origin in Pass 2')
    assert.equal(singleMono[0]!.origin, undefined)

    // Partial mount (2 repos < 3 origins): repo spanning 2 live origins stays unmapped while single-origin repo still binds.
    const partialMount = resolveRepoOriginAffinity({
      approvedOrigins: origins,
      repos: [
        {
          repo: 'multi-svc-bundle',
          declaredRoutes: ['/api/v1/orders/:id', '/api/v1/billing/:id', '/edge/webhooks/deliver'],
        },
        {
          repo: 'portal-only-svc',
          declaredRoutes: ['/portal/dashboard', '/portal/profile'],
        },
      ],
      liveEndpoints: [
        { origin: API_ORIGIN, pathTemplate: '/api/v1/orders/1', status: 200 },
        { origin: API_ORIGIN, pathTemplate: '/api/v1/billing/2', status: 200 },
        { origin: EDGE_ORIGIN, pathTemplate: '/edge/webhooks/deliver', status: 200 },
        { origin: PORTAL_ORIGIN, pathTemplate: '/portal/dashboard', status: 200 },
      ],
    })
    const byRepo = new Map(partialMount.map(m => [m.repo, m]))
    assert.equal(byRepo.get('multi-svc-bundle')?.confidence, 'unmapped', 'partial-mount repo matching >=2 live origins must stay unmapped')
    assert.equal(byRepo.get('portal-only-svc')?.origin, PORTAL_ORIGIN, 'single-origin-only repo in partial mount still binds cleanly')
  })

  test('promoteInvariantHypothesesToWave1ChainSteps routes single-monorepo hypotheses by live route/fuzzy prefix without starving sibling origins and preserves siblings on cross-service chains', async (t) => {
    const origins = [API_ORIGIN, EDGE_ORIGIN, PORTAL_ORIGIN]
    const { storage } = makeStore(t, 'kovo-m2-r5-monorepo-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: origins, tier: 2 })
    const exec = new Execution(storage, { broker: makeBroker(), backend: stubBackend(), deterministicSweep: false })
    t.after(() => exec.stop())
    const planner = plannerOf(exec)

    // API origin has many live routes; edge & portal each have distinct routes.
    for (const [origin, method, path, risk] of [
      [API_ORIGIN, 'GET', '/api/v1/orders/:id', 92],
      [API_ORIGIN, 'POST', '/api/v1/invoices/:id/approve', 90],
      [API_ORIGIN, 'GET', '/api/v1/tenants/:id/members', 88],
      [EDGE_ORIGIN, 'POST', '/edge/webhooks/deliver', 94],
      [EDGE_ORIGIN, 'GET', '/edge/downloads/:id', 86],
      [PORTAL_ORIGIN, 'POST', '/portal/exports/:id/trigger', 84],
    ] as const) {
      storage.upsertEndpoint({
        runId,
        scopeRevision: run.scopeRevision,
        origin,
        method,
        pathTemplate: path,
        riskScore: risk,
        source: 'spa_crawl',
      })
    }

    const synthesis: SynthesizeInvariantsResult = {
      mode: 'white-box',
      hypotheses: [
        makeHyp({
          id: 'hyp_edge_live',
          entity: 'webhook',
          targetRoute: 'POST /edge/webhooks/deliver',
          location: { file: 'unified-monorepo/src/edge-service.ts', line: 24 },
          summary: 'Webhook delivery endpoint skips signature verification',
        }),
        makeHyp({
          id: 'hyp_portal_fuzzy',
          entity: 'export',
          targetRoute: 'POST /portal/exports',
          location: { file: 'unified-monorepo/src/portal-service.ts', line: 41 },
          summary: 'Portal export route lacks tenant ownership check',
        }),
        makeHyp({
          id: 'hyp_api_live',
          entity: 'order',
          targetRoute: 'GET /api/v1/orders/:id',
          location: { file: 'unified-monorepo/src/api-service.ts', line: 18 },
          summary: 'Order fetch allows cross-tenant object read',
        }),
        makeHyp({
          id: 'hyp_cross_service',
          kind: 'trust_boundary_mismatch',
          entity: 'boundary',
          targetRoute: 'POST /edge/webhooks/deliver',
          location: { file: 'unified-monorepo/src/edge-service.ts', line: 70 },
          summary: 'Forwarded service token trusted across boundary without audience validation',
        }),
      ],
      capabilitySeeds: [],
    }

    // Even if a coarse precomputed whole-repo mapping points the monorepo at API_ORIGIN,
    // route-level liveOriginsByRoute + shared-monorepo guard must still bind edge & portal cleanly.
    const createdIds = planner.promoteInvariantHypothesesToWave1ChainSteps(storage.run(runId), synthesis, {
      mountedRepos: ['/repos/unified-monorepo'],
      repoOriginMappings: [{
        repo: '/repos/unified-monorepo',
        root: 'unified-monorepo',
        origin: API_ORIGIN,
        confidence: 'live_route',
        score: 98,
        evidence: ['coarse whole-repo live_route binding to api'],
      }],
      maxSteps: 6,
    })

    assert.equal(createdIds.length, 4, 'all 4 monorepo hypotheses must be promoted')
    const steps = storage.listChainSteps(runId, storage.run(runId).goalRevision)
    const edgeStep = steps.find(s => s.hypothesis.includes('hyp_edge_live'))!
    const portalStep = steps.find(s => s.hypothesis.includes('hyp_portal_fuzzy'))!
    const apiStep = steps.find(s => s.hypothesis.includes('hyp_api_live'))!
    const crossStep = steps.find(s => s.hypothesis.includes('hyp_cross_service'))!

    assert.deepEqual(edgeStep.sourceOrigins, [EDGE_ORIGIN], 'edge route must bind to EDGE_ORIGIN, not API_ORIGIN')
    assert.deepEqual(portalStep.sourceOrigins, [PORTAL_ORIGIN], 'portal fuzzy route must bind to PORTAL_ORIGIN, not API_ORIGIN')
    assert.deepEqual(apiStep.sourceOrigins, [API_ORIGIN], 'api route must bind to API_ORIGIN')
    assert.equal(crossStep.sourceOrigins[0], EDGE_ORIGIN, 'cross-service chain keeps matched route origin primary')
    assert.deepEqual(
      new Set(crossStep.sourceOrigins),
      new Set(origins),
      'cross-service trust_boundary_mismatch must preserve all sibling active origins',
    )
  })
})

describe('2. Multi-origin / multi-hop / authz-alias confirmed-step dedup suppression', () => {
  test('canonicalPlannerDedupeFamily unifies all authz aliases without colliding with non-authz classes', () => {
    const authzAliases = [
      'bola',
      'bfla',
      'idor',
      'broken-access-control',
      'broken_access_control',
      'dual_tenant_abac',
      'cross_tenant_read',
      'cross_tenant_write',
      'cross_tenant_chain',
      'rbac_bypass',
      'privilege_escalation',
      'auth_bypass',
    ]
    for (const alias of authzAliases) {
      assert.equal(
        canonicalPlannerDedupeFamily(alias, confirmedCategoryFamily),
        'authz',
        `authz alias "${alias}" must normalize to "authz"`,
      )
      assert.equal(
        plannerDedupeTupleKey(API_ORIGIN, '/api/v1/vault/obj_42', alias),
        `${API_ORIGIN}\u0000/api/v1/vault/:id\u0000authz`,
      )
    }

    for (const nonAuthz of ['injection-input', 'sqli_boolean', 'cors-client-side', 'stored_xss', 'ssrf', 'misconfig-exposure', 'auth-identity']) {
      assert.notEqual(
        canonicalPlannerDedupeFamily(nonAuthz, confirmedCategoryFamily),
        'authz',
        `non-authz class "${nonAuthz}" must remain distinct from "authz"`,
      )
    }
  })
})

describe('3. Flat src/<service>* branch splitting, route-verified Wave-1 floor & per-origin grey-box fallback', () => {
  test('selectBalancedRepoSourceCandidates splits flat src/<stem>.ts files by service stem while keeping nested service subdirs grouped', () => {
    const candidates: Array<{ full: string; relPath: string; depth: number }> = []
    // 30 flat files under src/service-a* (would starve service-b & service-c if collapsed to "src")
    candidates.push({ full: '/r/src/service-a.ts', relPath: 'src/service-a.ts', depth: 1 })
    candidates.push({ full: '/r/src/service-a-routes.ts', relPath: 'src/service-a-routes.ts', depth: 1 })
    candidates.push({ full: '/r/src/service-a-handlers.ts', relPath: 'src/service-a-handlers.ts', depth: 1 })
    for (let i = 1; i <= 25; i += 1) {
      const name = `src/service-a_${String(i).padStart(2, '0')}.ts`
      candidates.push({ full: `/r/${name}`, relPath: name, depth: 1 })
    }
    // Flat sibling services
    candidates.push({ full: '/r/src/service-b.ts', relPath: 'src/service-b.ts', depth: 1 })
    candidates.push({ full: '/r/src/service-b-routes.ts', relPath: 'src/service-b-routes.ts', depth: 1 })
    candidates.push({ full: '/r/src/service-c.ts', relPath: 'src/service-c.ts', depth: 1 })
    // Nested service subdirs
    candidates.push({ full: '/r/src/billing/routes.ts', relPath: 'src/billing/routes.ts', depth: 2 })
    candidates.push({ full: '/r/src/billing/handlers.ts', relPath: 'src/billing/handlers.ts', depth: 2 })

    const picked = selectBalancedRepoSourceCandidates(candidates, 8)
    assert.equal(picked.length, 8)
    const rels = new Set(picked.map(p => p.relPath))
    const serviceACount = [...rels].filter(r => r.startsWith('src/service-a')).length
    assert.ok(serviceACount >= 2 && serviceACount <= 3, `service-a bucket must get fair share (2-3), got ${serviceACount}`)
    assert.ok(rels.has('src/service-b.ts') || rels.has('src/service-b-routes.ts'), 'flat src/service-b* must NOT be starved by src/service-a*')
    assert.ok(rels.has('src/service-c.ts'), 'flat src/service-c.ts must NOT be starved by src/service-a*')
    assert.ok(rels.has('src/billing/routes.ts'), 'nested src/billing/* must remain grouped as a distinct branch')
  })

  test('buildWave1UncoveredOriginFallbackSteps enforces route-verified coverage floor at >= whiteBoxCapPriority', () => {
    const entries = [
      { origin: API_ORIGIN, riskTier: 'high' as const, surfaceTags: ['api'], rationale: 'core api' },
      { origin: EDGE_ORIGIN, riskTier: 'high' as const, surfaceTags: ['upload'], rationale: 'edge gw' },
      { origin: PORTAL_ORIGIN, riskTier: 'medium' as const, surfaceTags: ['auth'], rationale: 'portal' },
    ]
    const hostTiers = computeHostTiers([API_ORIGIN, EDGE_ORIGIN, PORTAL_ORIGIN], entries)
    const discoveredEndpoints = [
      { origin: API_ORIGIN, method: 'GET', pathTemplate: '/api/v1/orders/:id', riskScore: 92 },
      { origin: EDGE_ORIGIN, method: 'POST', pathTemplate: '/edge/webhooks/deliver', riskScore: 94 },
      { origin: EDGE_ORIGIN, method: 'GET', pathTemplate: '/edge/files/:id', riskScore: 86 },
      { origin: PORTAL_ORIGIN, method: 'POST', pathTemplate: '/portal/invites/accept', riskScore: 88 },
    ]

    // Existing step lists EDGE_ORIGIN & PORTAL_ORIGIN as origins, BUT only probes API_ORIGIN's route!
    const resUncovered = buildWave1UncoveredOriginFallbackSteps({
      reachableFinalEntries: entries,
      seededSteps: [],
      existingSteps: [{
        status: 'ready',
        sourceOrigins: [EDGE_ORIGIN, API_ORIGIN, PORTAL_ORIGIN],
        title: 'Source audit on orders',
        hypothesis: 'Probe cross-tenant read on GET /api/v1/orders/:id across services.',
      }],
      discoveredEndpointOrigins: new Set([API_ORIGIN, EDGE_ORIGIN, PORTAL_ORIGIN]),
      discoveredEndpoints,
      finalHostTiers: hostTiers,
      sourceMounted: true,
      codeAuditStepsCreated: 3,
      capabilityTier: 2,
      whiteBoxCapPriority: WHITEBOX_BLACKBOX_CAP_PRIORITY,
      classifyTier: classifyHostTier,
    })

    assert.equal(resUncovered.uncoveredAddedCount, 2, 'EDGE_ORIGIN and PORTAL_ORIGIN must NOT be marked covered by a step that only probes API routes')
    const edgeFloor = resUncovered.seededSteps.find(s => s.origins[0] === EDGE_ORIGIN)
    const portalFloor = resUncovered.seededSteps.find(s => s.origins[0] === PORTAL_ORIGIN)
    const apiFloor = resUncovered.seededSteps.find(s => s.origins[0] === API_ORIGIN)
    assert.ok(edgeFloor, 'EDGE_ORIGIN must receive a Wave-1 route-verified coverage floor step')
    assert.ok(portalFloor, 'PORTAL_ORIGIN must receive a Wave-1 route-verified coverage floor step')
    assert.equal(apiFloor, undefined, 'API_ORIGIN already has a route-verified step probing /api/v1/orders/:id')
    assert.ok(
      edgeFloor.priority >= WHITEBOX_BLACKBOX_CAP_PRIORITY,
      `route-verified floor priority (${edgeFloor.priority}) must NOT drop below whiteBoxCapPriority (${WHITEBOX_BLACKBOX_CAP_PRIORITY})`,
    )
    assert.ok(
      portalFloor.priority >= WHITEBOX_BLACKBOX_CAP_PRIORITY,
      `route-verified floor priority (${portalFloor.priority}) must NOT drop below whiteBoxCapPriority (${WHITEBOX_BLACKBOX_CAP_PRIORITY})`,
    )
    assert.ok(edgeFloor.hypothesis.includes('/edge/webhooks/deliver'), 'floor step must cite concrete discovered routes on EDGE_ORIGIN')

    // Once a step actually probes routes on EDGE_ORIGIN, EDGE_ORIGIN IS satisfied.
    const resCovered = buildWave1UncoveredOriginFallbackSteps({
      reachableFinalEntries: entries,
      seededSteps: [],
      existingSteps: [
        {
          status: 'ready',
          sourceOrigins: [API_ORIGIN],
          title: 'Orders audit',
          hypothesis: 'Probe GET /api/v1/orders/:id.',
        },
        {
          status: 'ready',
          sourceOrigins: [EDGE_ORIGIN],
          title: 'Edge webhook audit',
          hypothesis: 'Probe POST /edge/webhooks/deliver.',
        },
        {
          status: 'ready',
          sourceOrigins: [PORTAL_ORIGIN],
          title: 'Portal invite audit',
          hypothesis: 'Probe POST /portal/invites/accept.',
        },
      ],
      discoveredEndpointOrigins: new Set([API_ORIGIN, EDGE_ORIGIN, PORTAL_ORIGIN]),
      discoveredEndpoints,
      finalHostTiers: hostTiers,
      sourceMounted: true,
      codeAuditStepsCreated: 3,
      capabilityTier: 2,
      whiteBoxCapPriority: WHITEBOX_BLACKBOX_CAP_PRIORITY,
      classifyTier: classifyHostTier,
    })
    assert.equal(resCovered.uncoveredAddedCount, 0, 'all 3 origins have route-verified coverage so no extra fallback steps should be added')
  })

  test('store-backed grey-box runs with recorded API dependencies (0 live 2xx exchanges) still seed per-origin uncovered fallback steps', async (t) => {
    const origins = [AUTH_ORIGIN, API_ORIGIN, EDGE_ORIGIN]
    const { storage } = makeStore(t, 'kovo-m2-r5-prefloor-gb-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: origins, tier: 2 })

    // Seed spec-only endpoints + apiDependencies across 3 origins with ZERO broker_exchanges (pre-floor state).
    const ep1 = storage.upsertEndpoint({
      runId, scopeRevision: run.scopeRevision, origin: AUTH_ORIGIN, method: 'POST',
      pathTemplate: '/oauth/token', riskScore: 92, source: 'openapi',
    })
    const ep2 = storage.upsertEndpoint({
      runId, scopeRevision: run.scopeRevision, origin: API_ORIGIN, method: 'POST',
      pathTemplate: '/api/v1/exports/create', riskScore: 95, source: 'openapi',
    })
    const ep3 = storage.upsertEndpoint({
      runId, scopeRevision: run.scopeRevision, origin: EDGE_ORIGIN, method: 'GET',
      pathTemplate: '/edge/downloads/:id', riskScore: 90, source: 'openapi',
    })
    const ep4 = storage.upsertEndpoint({
      runId, scopeRevision: run.scopeRevision, origin: API_ORIGIN, method: 'POST',
      pathTemplate: '/api/v1/invites/send', riskScore: 88, source: 'openapi',
    })
    const ep5 = storage.upsertEndpoint({
      runId, scopeRevision: run.scopeRevision, origin: AUTH_ORIGIN, method: 'POST',
      pathTemplate: '/oauth/invite/accept', riskScore: 87, source: 'openapi',
    })
    const ep6 = storage.upsertEndpoint({
      runId, scopeRevision: run.scopeRevision, origin: EDGE_ORIGIN, method: 'POST',
      pathTemplate: '/edge/files/upload', riskScore: 86, source: 'openapi',
    })
    storage.recordApiDependency({
      runId, producerEndpointId: ep1.id, consumerEndpointId: ep2.id, resourceKey: 'access_token',
    })
    storage.recordApiDependency({
      runId, producerEndpointId: ep2.id, consumerEndpointId: ep3.id, resourceKey: 'download_url',
    })
    storage.recordApiDependency({
      runId, producerEndpointId: ep4.id, consumerEndpointId: ep5.id, resourceKey: 'invite_token',
    })
    storage.recordApiDependency({
      runId, producerEndpointId: ep5.id, consumerEndpointId: ep6.id, resourceKey: 'session_token',
    })

    const entries = [
      { origin: AUTH_ORIGIN, riskTier: 'high' as const, surfaceTags: ['auth'], rationale: 'auth' },
      { origin: API_ORIGIN, riskTier: 'high' as const, surfaceTags: ['api'], rationale: 'api' },
      { origin: EDGE_ORIGIN, riskTier: 'high' as const, surfaceTags: ['upload'], rationale: 'edge' },
    ]
    const hostTiers = computeHostTiers(origins, entries)
    const res = buildWave1UncoveredOriginFallbackSteps({
      reachableFinalEntries: entries,
      seededSteps: [],
      existingSteps: [],
      discoveredEndpointOrigins: new Set(origins),
      finalHostTiers: hostTiers,
      sourceMounted: false,
      codeAuditStepsCreated: 0,
      capabilityTier: 2,
      whiteBoxCapPriority: WHITEBOX_BLACKBOX_CAP_PRIORITY,
      classifyTier: classifyHostTier,
      storage,
      run: storage.run(runId),
    })

    const originFallbackSteps = res.seededSteps.filter(s => s.title.startsWith('Surface & chain investigation'))
    assert.deepEqual(
      new Set(originFallbackSteps.map(s => s.origins[0])),
      new Set(origins),
      'store-backed producer/consumer dependencies must NOT suppress per-origin uncovered fallback steps for any active origin',
    )
    for (const step of originFallbackSteps) {
      assert.ok(
        step.priority >= WHITEBOX_BLACKBOX_CAP_PRIORITY,
        `per-origin route-verified fallback priority (${step.priority}) must stay >= whiteBoxCapPriority`,
      )
    }
  })
})
