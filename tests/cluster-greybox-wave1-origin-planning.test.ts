
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import {
  extractSiblingVerbCandidates,
  probeSiblingVerbCandidates,
} from '../src/server/discovery/providers/phase0-sibling-verbs.ts'
import { Execution } from '../src/server/execution.ts'
import type { InvariantHypothesis, SynthesizeInvariantsResult } from '../src/server/invariant-synthesizer.ts'
import {
  ASSIGNMENT_BRIEF_MAX_BYTES,
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  buildAssignmentBriefPacket,
  buildMultiHopProofContract,
  MULTIHOP_ATTACKER_ORIGIN_RULE,
  selectBriefRoutes,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import { confirmedCategoryFamily } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { canonicalPlannerDedupeFamily, classifyRepoDirTier, resolveWave1MultiOriginFallback, selectBalancedRepoSourceCandidates } from '../src/server/orchestration/planner/exec-recon-multiorigin.ts'
import {
  plannerDedupeTupleKey,
  resolveRepoOriginAffinity,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { classifyHostTier } from '../src/server/runtime/agent/agent-session.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

// Consolidated from tests/m2-planner-origin-dedup.test.ts.
describe('planner origin affinity, confirmed-step dedup, and stem balance', () => {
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

  const API_ORIGIN = 'https://core-api.synth.invalid'
  const EDGE_ORIGIN = 'https://edge-gw.synth.invalid'
  const PORTAL_ORIGIN = 'https://portal-ui.synth.invalid'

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
  })
})

// Consolidated from tests/m2-wave1-multiorigin.test.ts.
describe('multi-origin Wave-1 planning and source walk', () => {
  /**
   * Multi-Origin Wave-1 Planning & Source-Walk Unit Tests (`m2-wave1-multiorigin`):
   *
   * Verifies the 3 generic multi-origin Wave-1 fixes (zero app/route/persona hardcoding):
   *  1. Multi-origin Grey-Box & single-monorepo invariant hypothesis preservation:
   *     fuzzy path-prefix matching against all discovered endpoints across approved origins,
   *     and highest-risk + sibling-origin fallback instead of silently dropping unmapped GB hypotheses
   *     (while keeping explicitly unmapped sidecar repos in multi-repo WB mounts isolated).
   *  2. Service-balanced BFS + round-robin repo source walk (`collectBoundedRepoSourceFiles` /
   *     `selectBalancedRepoSourceCandidates`): prioritizes runtime dirs (`src/`, `server/`, `api/`,
   *     `routes/`, `handlers/`, `services/`, `controllers/`) ahead of `docs/`/`tests/`/`fixtures/`/
   *     `migrations/` and gives every service in a multi-service monorepo fair coverage within `maxFiles`.
   *  3. Per-origin Wave-1 coverage guarantee: every reachable approved origin with discovered endpoints
   *     gets a Wave-1 step (with sibling reachable origins and distinct `.host` titles for multi-port
   *     local origins) even when `codeAuditStepsCreated > 0` or LLM threat model only covered a subset.
   */

  function stubBackend(): WorkerBackend {
    return {
      name: 'stub-m2-multiorigin',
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

  function getPlanner(execution: Execution): ExecReconPlanner {
    return (execution as unknown as { reconPlanner: ExecReconPlanner }).reconPlanner
  }

  function makeHyp(overrides: Partial<InvariantHypothesis> & { id: string }): InvariantHypothesis {
    return {
      kind: 'policy_asymmetry',
      capabilityKind: 'policy_asymmetry',
      promotionStatus: 'capability_only',
      mode: 'grey-box',
      entity: 'order',
      surface: 'http',
      severity: 'high',
      score: 0.86,
      summary: `Differential guard asymmetry on ${overrides.targetRoute ?? '/api/orders'}`,
      preconditions: ['two tenants'],
      verificationHint: 'Compare control vs variant access',
      evidence: [],
      ...overrides,
    }
  }

  describe('1. Multi-origin Grey-Box & monorepo Wave-1 hypothesis preservation', () => {
    test('Grey-Box multi-origin hypotheses resolve via fuzzy path-prefix match and highest-risk multi-origin fallback without silent drops', async (t) => {
      const portalOrigin = 'https://portal.synth.example'
      const apiOrigin = 'https://api.synth.example'
      const idpOrigin = 'https://auth.synth.example'
      const origins = [portalOrigin, apiOrigin, idpOrigin]

      const { storage } = makeStore(t, 'kovo-m2-gb-wave1-')
      const { runId, run } = await setupApprovedRun(storage, { seeds: origins, tier: 2 })
      const exec = new Execution(storage, { broker: makeBroker(), backend: stubBackend(), deterministicSweep: false })
      t.after(() => exec.stop())
      const planner = getPlanner(exec)

      // Seed discovered endpoints across all 3 origins; apiOrigin has highest risk score (96).
      storage.upsertEndpoint({
        runId, scopeRevision: run.scopeRevision, origin: portalOrigin, method: 'GET',
        pathTemplate: '/console/settings', riskScore: 60, source: 'spa_crawl',
      })
      storage.upsertEndpoint({
        runId, scopeRevision: run.scopeRevision, origin: apiOrigin, method: 'POST',
        pathTemplate: '/api/v1/ledger/transfers/:id/release', riskScore: 96, source: 'openapi',
      })
      storage.upsertEndpoint({
        runId, scopeRevision: run.scopeRevision, origin: idpOrigin, method: 'POST',
        pathTemplate: '/oauth2/federation/callback', riskScore: 84, source: 'spa_crawl',
      })

      const synthesis: SynthesizeInvariantsResult = {
        mode: 'grey-box',
        hypotheses: [
          // Fuzzy path-prefix match: `/ledger/transfers` matches `/api/v1/ledger/transfers/:id/release` on apiOrigin
          makeHyp({
            id: 'hyp_gb_prefix_api',
            entity: 'transfer',
            targetRoute: 'POST /ledger/transfers',
            summary: 'Batch release skips tenant ownership guard',
          }),
          // Fuzzy path-prefix match: `/oauth2/federation` matches `/oauth2/federation/callback` on idpOrigin
          makeHyp({
            id: 'hyp_gb_prefix_idp',
            entity: 'federation',
            targetRoute: 'POST /oauth2/federation',
            summary: 'Token exchange accepts unverified state parameter',
          }),
          // Completely ambiguous GB hypothesis (no serviceOrigin, no host mention, no matching route prefix)
          makeHyp({
            id: 'hyp_gb_ambiguous',
            kind: 'trust_boundary_mismatch',
            entity: 'boundary',
            summary: 'Downstream webhook consumer accepts unsigned replay across services',
            targetRoute: undefined,
          }),
        ],
        capabilitySeeds: [],
      }

      const createdIds = planner.promoteInvariantHypothesesToWave1ChainSteps(storage.run(runId), synthesis, {
        maxSteps: 6,
      })

      assert.equal(createdIds.length, 3, 'ALL 3 Grey-Box multi-origin hypotheses must be promoted (zero silent drops)')
      const steps = storage.listChainSteps(runId, storage.run(runId).goalRevision)
      const prefixApi = steps.find(s => s.hypothesis.includes('hyp_gb_prefix_api'))!
      const prefixIdp = steps.find(s => s.hypothesis.includes('hyp_gb_prefix_idp'))!
      const ambiguous = steps.find(s => s.hypothesis.includes('hyp_gb_ambiguous'))!

      assert.deepEqual(prefixApi.sourceOrigins, [apiOrigin], 'fuzzy prefix must bind transfer hypothesis to apiOrigin')
      assert.deepEqual(prefixIdp.sourceOrigins, [idpOrigin], 'fuzzy prefix must bind federation hypothesis to idpOrigin')
      assert.equal(ambiguous.sourceOrigins[0], apiOrigin, 'ambiguous GB hypothesis must pick highest-risk origin first')
      assert.deepEqual(
        new Set(ambiguous.sourceOrigins),
        new Set(origins),
        'ambiguous GB hypothesis must bind all active approved origins so publicOrigins covers every service',
      )

      const skippedEvents = storage.eventsAfter(runId, 0, 50).filter(e => e.kind === 'invariants.unmapped_origin_skipped')
      assert.equal(skippedEvents.length, 0, 'zero unmapped_origin_skipped telemetry should be emitted when all GB hypotheses are preserved')
    })

    test('resolveWave1MultiOriginFallback keeps empty approvedList unmapped and isolates explicitly unmapped multi-repo mounts', () => {
      const emptyRes = resolveWave1MultiOriginFallback({
        hypEntity: 'invoice',
        candidateRouteRefs: ['/api/invoices'],
        approvedList: [],
        activeOrigins: new Set(),
        storedEndpoints: [],
        staticOnlySources: new Set(['repo_ast']),
        explicitlyUnmappedMountedRepo: false,
        normalizeRoute: r => r,
        classifyTier: classifyHostTier,
      })
      assert.deepEqual(emptyRes, { origins: [], unmapped: true })

      const unmappedMultiRepo = resolveWave1MultiOriginFallback({
        hypEntity: 'cronjob',
        candidateRouteRefs: ['/internal/cron/sync'],
        approvedList: ['https://a.example', 'https://b.example'],
        activeOrigins: new Set(['https://a.example', 'https://b.example']),
        storedEndpoints: [],
        staticOnlySources: new Set(['repo_ast']),
        explicitlyUnmappedMountedRepo: true,
        normalizeRoute: r => r,
        classifyTier: classifyHostTier,
      })
      assert.deepEqual(unmappedMultiRepo, { origins: [], unmapped: true })

      // Single-monorepo (explicitlyUnmappedMountedRepo=false) with a quarantined origin excludes the quarantined host
      const monorepoRes = resolveWave1MultiOriginFallback({
        hypEntity: 'boundary',
        candidateRouteRefs: [],
        approvedList: ['https://gated.example', 'https://api.example', 'https://portal.example'],
        activeOrigins: new Set(['https://api.example', 'https://portal.example']),
        storedEndpoints: [
          { origin: 'https://portal.example', pathTemplate: '/home', riskScore: 40, source: 'spa_crawl' },
          { origin: 'https://api.example', pathTemplate: '/api/admin/roles', riskScore: 95, source: 'spa_crawl' },
        ],
        staticOnlySources: new Set(['repo_ast']),
        explicitlyUnmappedMountedRepo: false,
        normalizeRoute: r => r,
        classifyTier: classifyHostTier,
      })
      assert.equal(monorepoRes.unmapped, false)
      assert.deepEqual(monorepoRes.origins, ['https://api.example', 'https://portal.example'])
    })
  })

  describe('2. Service-balanced BFS & round-robin repo source walk', () => {
    test('selectBalancedRepoSourceCandidates prioritizes runtime source dirs over docs/tests/fixtures/migrations and balances across sibling services', () => {
      assert.equal(classifyRepoDirTier('src', 1), 0)
      assert.equal(classifyRepoDirTier('handlers', 1), 0)
      assert.equal(classifyRepoDirTier('docs', 0), 2)
      assert.equal(classifyRepoDirTier('__tests__', 0), 2)
      assert.equal(classifyRepoDirTier('fixtures', 0), 2)
      assert.equal(classifyRepoDirTier('migrations', 0), 2)
      assert.equal(classifyRepoDirTier('src', 2), 2, 'deprioritized subtree must stay deprioritized')

      const candidates: Array<{ full: string; relPath: string; depth: number }> = []
      // Pollute early directories with 60 docs/tests/fixtures/migrations files
      for (let i = 0; i < 20; i += 1) {
        candidates.push({ full: `/r/docs/doc_${i}.ts`, relPath: `docs/doc_${i}.ts`, depth: 1 })
        candidates.push({ full: `/r/__tests__/spec_${i}.ts`, relPath: `__tests__/spec_${i}.ts`, depth: 1 })
        candidates.push({ full: `/r/fixtures/fix_${i}.ts`, relPath: `fixtures/fix_${i}.ts`, depth: 1 })
        candidates.push({ full: `/r/migrations/mig_${i}.ts`, relPath: `migrations/mig_${i}.ts`, depth: 1 })
      }
      // Four sibling services where alpha alone has 60 files (would starve beta/gamma/delta under DFS)
      for (const svc of ['alpha', 'beta', 'gamma', 'delta']) {
        const count = svc === 'alpha' ? 60 : 12
        for (let i = 0; i < count; i += 1) {
          const relPath = `services/${svc}/src/routes/route_${String(i).padStart(2, '0')}.ts`
          candidates.push({ full: `/r/${relPath}`, relPath, depth: 4 })
        }
      }

      const picked = selectBalancedRepoSourceCandidates(candidates, 24)
      assert.equal(picked.length, 24)

      const counts = new Map<string, number>()
      for (const p of picked) {
        const top = p.relPath.startsWith('services/') ? p.relPath.split('/').slice(0, 2).join('/') : p.relPath.split('/')[0]!
        counts.set(top, (counts.get(top) ?? 0) + 1)
      }
      assert.equal(counts.get('docs') ?? 0, 0, 'docs must receive 0 slots while runtime services have files')
      assert.equal(counts.get('__tests__') ?? 0, 0, '__tests__ must receive 0 slots while runtime services have files')
      assert.equal(counts.get('fixtures') ?? 0, 0, 'fixtures must receive 0 slots while runtime services have files')
      assert.equal(counts.get('migrations') ?? 0, 0, 'migrations must receive 0 slots while runtime services have files')
      assert.equal(counts.get('services/alpha'), 6)
      assert.equal(counts.get('services/beta'), 6)
      assert.equal(counts.get('services/gamma'), 6)
      assert.equal(counts.get('services/delta'), 6)
    })

    test('end-to-end async collectBoundedRepoSourceFiles (via seedCapabilityLedgerInvariants) covers all services in an oversized monorepo', async (t) => {
      const tmpRepoBase = mkdtempSync(join(tmpdir(), 'kovo-m2-bfs-walk-'))
      t.after(() => rmSync(tmpRepoBase, { recursive: true, force: true }))

      const monoRoot = join(tmpRepoBase, 'monorepo')
      // Create 100 docs + 100 fixtures + 140 files in early services/a-first + 4 files in services/z-last (well over maxFiles=160)
      mkdirSync(join(monoRoot, 'docs'), { recursive: true })
      mkdirSync(join(monoRoot, 'fixtures'), { recursive: true })
      mkdirSync(join(monoRoot, 'services/a-first/src/routes'), { recursive: true })
      mkdirSync(join(monoRoot, 'services/m-middle/src/handlers'), { recursive: true })
      mkdirSync(join(monoRoot, 'services/z-last/src/routes'), { recursive: true })

      for (let i = 0; i < 90; i += 1) {
        writeFileSync(join(monoRoot, 'docs', `guide_${i}.ts`), `export const guide${i} = ${i}\n`)
        writeFileSync(join(monoRoot, 'fixtures', `seed_${i}.ts`), `export const seed${i} = ${i}\n`)
      }
      for (let i = 0; i < 140; i += 1) {
        writeFileSync(
          join(monoRoot, 'services/a-first/src/routes', `r_${String(i).padStart(3, '0')}.ts`),
          `import express from 'express'\nconst r = express.Router()\nr.get('/api/a/item_${i}', requireAuth, (_req, res) => res.json({ ok: true }))\n`,
        )
      }
      // Distinctive policy-asymmetry pair in m-middle (protected GET vs unguarded POST batch)
      writeFileSync(
        join(monoRoot, 'services/m-middle/src/handlers/shipments.ts'),
        [
          "import express from 'express'",
          'const router = express.Router()',
          "router.get('/api/shipments/:id', requireAuth, requireRole('admin'), (req, res) => res.json({ id: req.params.id }))",
          "router.post('/api/shipments/export', (req, res) => res.json({ exported: true }))",
          'export default router',
        ].join('\n'),
      )
      // Distinctive policy-asymmetry pair in z-last
      writeFileSync(
        join(monoRoot, 'services/z-last/src/routes/invoices.ts'),
        [
          "import express from 'express'",
          'const router = express.Router()',
          "router.get('/api/invoices/:id', requireAuth, requireRole('admin'), (req, res) => res.json({ id: req.params.id }))",
          "router.post('/api/invoices/export', (req, res) => res.json({ exported: true }))",
          'export default router',
        ].join('\n'),
      )

      const { storage } = makeStore(t, 'kovo-m2-mono-walk-')
      const origins = ['https://alpha.synth.example', 'https://middle.synth.example', 'https://last.synth.example']
      const { runId } = await setupApprovedRun(storage, { seeds: origins, tier: 2 })
      const exec = new Execution(storage, { broker: makeBroker(), backend: stubBackend(), deterministicSweep: false })
      t.after(() => exec.stop())
      const planner = getPlanner(exec)

      const seeded = await planner.seedCapabilityLedgerInvariants(storage.run(runId), {
        reposDir: tmpRepoBase,
        mountedRepos: ['/repos/monorepo'],
        approvedOrigins: new Set(origins),
        promoteWave1Chains: true,
      })

      const allLocations = seeded.synthesis.hypotheses.map(h => h.location?.file ?? '')
      const allText = seeded.synthesis.hypotheses.map(h => `${h.location?.file ?? ''} ${h.targetRoute ?? ''} ${h.summary}`).join('\n')
      assert.ok(
        allLocations.some(f => f.includes('m-middle')) || allText.includes('shipments'),
        `expected balanced BFS walk to reach services/m-middle despite 180 docs/fixtures + 140 a-first files; saw files: ${allLocations.join(', ')}`,
      )
      assert.ok(
        allLocations.some(f => f.includes('z-last')) || allText.includes('invoices'),
        `expected balanced BFS walk to reach services/z-last despite 180 docs/fixtures + 140 a-first files; saw files: ${allLocations.join(', ')}`,
      )
    })
  })
})

// Consolidated from tests/m2-r6-sibling-verbs.test.ts.
describe('sibling-verb transfer', () => {
  describe('m2-r6 sibling-verb transfer: extractSiblingVerbCandidates', () => {
    test('returns empty when no :id/<verb> routes exist (proves zero hardcoded wordlists)', () => {
      const origin = 'https://target.example.test'
      const candidates = extractSiblingVerbCandidates({
        endpoints: [
          { origin, method: 'GET', path: '/api/orders' },
          { origin, method: 'GET', path: '/api/orders/123' },
          { origin, method: 'GET', path: '/api/payouts' },
          { origin, method: 'GET', path: '/api/payouts/456' },
          { origin, method: 'GET', path: '/v1/users/:id' },
          { origin, method: 'GET', path: '/api/orders/123/Report.json' },
          { origin, method: 'GET', path: '/api/orders/123/UPPERCASE' },
        ],
        idsByOrigin: {
          [origin]: {
            '/api/orders': ['123'],
            '/api/payouts': ['456'],
            '/v1/users': ['usr_1'],
          },
        },
      })
      assert.deepEqual(candidates, [])
    })

    test('transfers observed verbs across sibling concrete and templated families paired with harvested IDs', () => {
      const origin = 'https://api.example.test'
      const candidates = extractSiblingVerbCandidates({
        endpoints: [
          { origin, method: 'PATCH', path: '/api/orders/123/rebind' },
          { origin, method: 'POST', path: '/api/payouts/456/approve' },
          { origin, method: 'GET', path: '/api/invoices/:invoiceId' },
          { origin, method: 'GET', path: '/api/refunds/:id' },
        ],
        idsByOrigin: {
          [origin]: {
            '/api/invoices': ['inv_789'],
            // /api/refunds intentionally has NO concrete ID -> must never emit literal :id
          },
        },
      })

      const paths = candidates.map(c => c.concretePath)
      assert.ok(paths.includes('/api/payouts/456/rebind'), `expected payouts rebind: ${paths.join(', ')}`)
      assert.ok(paths.includes('/api/orders/123/approve'), `expected orders approve: ${paths.join(', ')}`)
      assert.ok(paths.includes('/api/invoices/inv_789/rebind'), `expected invoices rebind: ${paths.join(', ')}`)
      assert.ok(paths.includes('/api/invoices/inv_789/approve'), `expected invoices approve: ${paths.join(', ')}`)
      assert.ok(!paths.includes('/api/orders/123/rebind'), 'must not re-emit already known verb on orders')
      assert.ok(!paths.includes('/api/payouts/456/approve'), 'must not re-emit already known verb on payouts')
      assert.ok(!paths.some(p => p.includes('/refunds/') || p.includes(':id')), 'must never emit routes without concrete IDs')

      const payoutRebind = candidates.find(c => c.concretePath === '/api/payouts/456/rebind')
      assert.ok(payoutRebind)
      assert.equal(payoutRebind.templatePath, '/api/payouts/:id/rebind')
      assert.equal(payoutRebind.sourceScope, 'same_origin')
      assert.deepEqual(payoutRebind.observedMethods, ['PATCH'])
    })

    test('recovers concrete IDs from observedConcretePathsByOrigin when stored endpoints are normalized', () => {
      const origin = 'https://normalized.example.test'
      const candidates = extractSiblingVerbCandidates({
        endpoints: [
          { origin, method: 'PATCH', path: '/v1/orders/:id/rebind' },
          { origin, method: 'POST', path: '/v1/payouts/:id/approve' },
        ],
        observedConcretePathsByOrigin: {
          [origin]: ['/v1/orders/ord_11/rebind', '/v1/payouts/pay_22/approve'],
        },
      })
      assert.deepEqual(
        candidates.map(c => c.concretePath).sort(),
        ['/v1/orders/ord_11/approve', '/v1/payouts/pay_22/rebind'],
      )
    })

    test('prioritizes same-origin verbs before sibling-origin shared-prefix verbs and enforces caps', () => {
      const originA = 'https://orders.example.test'
      const originB = 'https://payouts.example.test'
      const outOfScope = 'https://outsider.example.test'

      const candidates = extractSiblingVerbCandidates({
        endpoints: [
          { origin: originA, method: 'POST', path: '/v1/orders/101/rebind' },
          { origin: originA, method: 'POST', path: '/v1/invoices/102/archive' },
          { origin: originB, method: 'POST', path: '/v1/payouts/201/approve' },
          { origin: originB, method: 'POST', path: '/v1/ledgers/202/settle' },
          { origin: outOfScope, method: 'POST', path: '/v1/secrets/999/exfil' },
        ],
        approvedOrigins: [originA, originB],
        maxCandidatesPerOrigin: 3,
        maxTotalCandidates: 5,
      })

      assert.equal(candidates.length, 5)
      assert.ok(candidates.every(c => c.origin !== outOfScope && c.verb !== 'exfil'), 'out-of-scope origin excluded')

      const countA = candidates.filter(c => c.origin === originA).length
      const countB = candidates.filter(c => c.origin === originB).length
      assert.ok(countA <= 3 && countB <= 3, `per-origin cap respected (${countA}, ${countB})`)

      const firstSiblingIdx = candidates.findIndex(c => c.sourceScope === 'sibling_origin')
      const lastSameIdx = candidates.map(c => c.sourceScope).lastIndexOf('same_origin')
      assert.ok(firstSiblingIdx > lastSameIdx, 'all same-origin candidates precede sibling-origin candidates')
      assert.ok(candidates.some(c => c.sourceScope === 'sibling_origin'), 'sibling-origin transfer included under shared /v1 prefix')
    })
  })

  describe('m2-r6 sibling-verb transfer: probeSiblingVerbCandidates e2e', () => {
    test('discovers sibling verbs via OPTIONS Allow & GET 405, ignores 404s, stays strictly read-only, skips out-of-scope, and never uses elevated personas', async (t: TestContext) => {
      const received: Array<{ method: string; url: string; auth: string | undefined }> = []
      const fx = await startHttpFixture(t, (req, _body, res) => {
        const method = req.method ?? 'GET'
        const url = req.url ?? '/'
        const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined
        received.push({ method, url, auth })

        // Discovered via OPTIONS with Allow header
        if (url === '/api/payouts/456/rebind') {
          if (method === 'OPTIONS') {
            res.statusCode = 204
            res.setHeader('Allow', 'PATCH, GET, OPTIONS')
            res.end()
            return
          }
          res.statusCode = 405
          res.setHeader('Allow', 'PATCH, GET')
          res.end()
          return
        }

        // Discovered via OPTIONS 404 -> GET 405 with Allow header
        if (url === '/api/invoices/789/rebind') {
          if (method === 'OPTIONS') {
            res.statusCode = 404
            res.end('not found')
            return
          }
          if (method === 'GET') {
            res.statusCode = 405
            res.setHeader('Allow', 'POST')
            res.end('method not allowed')
            return
          }
        }

        // Discovered via OPTIONS 501 -> GET 405 without Allow (infers observed PATCH/POST)
        if (url === '/api/invoices/789/approve') {
          if (method === 'OPTIONS') {
            res.statusCode = 501
            res.end('not implemented')
            return
          }
          if (method === 'GET') {
            res.statusCode = 405
            res.end('method not allowed')
            return
          }
        }

        // CORS-style OPTIONS 204 (no Allow) + GET 404 -> MUST be rejected (not registered)
        if (url === '/api/orders/123/corsghost') {
          if (method === 'OPTIONS') {
            res.statusCode = 204
            res.end()
            return
          }
          res.statusCode = 404
          res.end('not found')
          return
        }

        // True 404 on both OPTIONS and GET
        res.statusCode = 404
        res.end('not found')
      })

      let outOfScopeHits = 0
      const outOfScopeFx = await startHttpFixture(t, (_req, _body, res) => {
        outOfScopeHits += 1
        res.statusCode = 200
        res.setHeader('Allow', 'POST')
        res.end('ok')
      })

      const { storage } = makeStore(t, 'kovo-m2-r6-probe-')
      const { runId, run } = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 400 })
      const broker = new RequestBroker({ rejectUnauthorized: false })
      const baseGrant = makeLabGrant(fx.origin)
      const personasMap = new Map([
        ['admin', {
          id: 'p-admin',
          handle: 'admin',
          roleLabel: 'admin',
          privilege: 'admin' as const,
          originAllowlist: [fx.origin],
          authKind: 'bearer' as const,
          headerName: null,
          secret: 'admin-secret-token',
          canaryMarkers: [],
        }],
        ['member', {
          id: 'p-member',
          handle: 'member',
          roleLabel: 'user',
          privilege: 'member' as const,
          originAllowlist: [fx.origin],
          authKind: 'bearer' as const,
          headerName: null,
          secret: 'low-priv-member-token',
          canaryMarkers: [],
        }],
      ])
      const grant: Grant = {
        ...baseGrant,
        personas: personasMap,
      }

      const candidates = [
        ...extractSiblingVerbCandidates({
          endpoints: [
            { origin: fx.origin, method: 'PATCH', path: '/api/orders/123/rebind' },
            { origin: fx.origin, method: 'POST', path: '/api/payouts/456/approve' },
            { origin: fx.origin, method: 'GET', path: '/api/invoices/789' },
            { origin: fx.origin, method: 'GET', path: '/api/payouts/456/corsghost' },
          ],
        }),
        {
          origin: outOfScopeFx.origin,
          prefix: '/api',
          resource: 'payouts',
          concreteId: '456',
          verb: 'rebind',
          concretePath: '/api/payouts/456/rebind',
          templatePath: '/api/payouts/:id/rebind',
          sourceScope: 'sibling_origin' as const,
          observedMethods: ['PATCH'],
        },
      ]

      const res = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => probeSiblingVerbCandidates({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        broker,
        grant,
        signal: AbortSignal.timeout(10_000),
        candidates,
        personas: ['admin', 'member'],
      }))

      // Strictly read-only HTTP methods only
      assert.ok(received.length > 0)
      assert.ok(
        received.every(r => r.method === 'OPTIONS' || r.method === 'GET'),
        `mutating HTTP method sent during sibling-verb discovery: ${received.map(r => `${r.method} ${r.url}`).join(', ')}`,
      )
      // Low-privilege persona only (NEVER admin)
      assert.ok(
        received.every(r => r.auth === 'Bearer low-priv-member-token'),
        `expected only low-priv persona auth, got: ${received.map(r => r.auth).join(', ')}`,
      )
      // Out-of-scope origin completely skipped
      assert.equal(outOfScopeHits, 0)
      assert.equal(res.skippedOutOfScope, 1)

      const endpoints = storage.listEndpoints(runId, { origin: fx.origin })
      const routeKeys = new Set(endpoints.map(e => `${e.method} ${e.pathTemplate}`))

      assert.ok(routeKeys.has('PATCH /api/payouts/:id/rebind'), 'discovered PATCH via OPTIONS Allow')
      assert.ok(routeKeys.has('GET /api/payouts/:id/rebind'), 'discovered GET via OPTIONS Allow')
      assert.ok(routeKeys.has('POST /api/invoices/:id/rebind'), 'discovered POST via OPTIONS 404 -> GET 405 Allow')
      assert.ok(routeKeys.has('POST /api/invoices/:id/approve'), 'discovered POST via OPTIONS 501 -> GET 405 inferred')
      assert.ok(!routeKeys.has('GET /api/orders/:id/approve'), '404 route must not be registered')
      assert.ok(!routeKeys.has('POST /api/orders/:id/approve'), '404 route must not be registered')
      assert.ok(!routeKeys.has('GET /api/orders/:id/corsghost'), 'CORS Allow-less OPTIONS 204 + GET 404 must not be registered')

      // Zero conventional endpoints counted
      const conventionalRow = storage.client.prepare(
        `SELECT COUNT(*) AS cnt FROM endpoints WHERE run_id = ? AND source = 'conventional'`,
      ).get(runId) as { cnt: number }
      assert.equal(conventionalRow.cnt, 0)

      // Path param :id recorded for discovered endpoint
      const payoutRebindEp = endpoints.find(e => e.method === 'PATCH' && e.pathTemplate === '/api/payouts/:id/rebind')
      assert.ok(payoutRebindEp)
      const params = storage.listEndpointParams(runId, payoutRebindEp.id)
      assert.ok(params.some(p => p.name === 'id' && p.location === 'path' && p.isObjectId))
    })

    test('never falls back to an admin/owner persona when no low-privilege persona exists', async (t: TestContext) => {
      const authHeadersSeen: Array<string | undefined> = []
      const fx = await startHttpFixture(t, (req, _body, res) => {
        authHeadersSeen.push(typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined)
        if (req.url === '/api/payouts/456/rebind' && req.method === 'OPTIONS') {
          res.statusCode = 204
          res.setHeader('Allow', 'PATCH')
          res.end()
          return
        }
        res.statusCode = 404
        res.end()
      })

      const { storage } = makeStore(t, 'kovo-m2-r6-priv-')
      const { runId, run } = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 200 })
      const broker = new RequestBroker({ rejectUnauthorized: false })
      const grant: Grant = {
        ...makeLabGrant(fx.origin),
        personas: new Map([
          ['admin', {
            id: 'p-admin-only',
            handle: 'admin',
            roleLabel: 'administrator',
            privilege: 'admin' as const,
            originAllowlist: [fx.origin],
            authKind: 'bearer' as const,
            headerName: null,
            secret: 'admin-only-token',
            canaryMarkers: [],
          }],
        ]),
      }

      const candidates = extractSiblingVerbCandidates({
        endpoints: [
          { origin: fx.origin, method: 'PATCH', path: '/api/orders/123/rebind' },
          { origin: fx.origin, method: 'POST', path: '/api/payouts/456/approve' },
        ],
      })

      await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => probeSiblingVerbCandidates({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        broker,
        grant,
        signal: AbortSignal.timeout(10_000),
        candidates,
        personas: ['admin'],
      }))

      assert.ok(authHeadersSeen.length > 0)
      assert.ok(authHeadersSeen.every(h => h === undefined), `admin token must never be used: ${authHeadersSeen.join(', ')}`)
    })
  })

  describe('m2-r6 sibling-verb transfer: runPhase0Recon grey-box integration', () => {
    test('automatically transfers observed route-map verb to sibling collection family during Phase-0 recon', async (t: TestContext) => {
      const seenMethodsForHidden: string[] = []
      const routeMap = {
        apiPrefix: '/v1',
        routes: {
          ordersList: { method: 'GET', path: '/v1/orders' },
          orderRebind: { method: 'PATCH', path: '/v1/orders/:id/rebind' },
          payoutsList: { method: 'GET', path: '/v1/payouts' },
          payoutApprove: { method: 'POST', path: '/v1/payouts/:id/approve' },
        },
      }

      const fx = await startHttpFixture(t, (req, _body, res) => {
        const method = req.method ?? 'GET'
        const url = req.url ?? '/'

        if (url === '/') {
          res.setHeader('Content-Type', 'text/html')
          res.end('<html><body><a href="/v1/orders">Orders</a><a href="/v1/payouts">Payouts</a><script src="/app.js"></script></body></html>')
          return
        }
        if (url === '/app.js') {
          res.setHeader('Content-Type', 'application/javascript')
          res.end(`fetch('/config.json'); fetch('/v1/orders'); fetch('/v1/payouts');`)
          return
        }
        if (url === '/config.json') {
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify(routeMap))
          return
        }
        if (url === '/v1/orders' && method === 'GET') {
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify({ items: [{ id: 'ord_101' }] }))
          return
        }
        if (url === '/v1/payouts' && method === 'GET') {
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify({ items: [{ id: 'pay_202' }] }))
          return
        }
        // Hidden sibling verb route on payouts (NOT in /config.json or /app.js!)
        if (url === '/v1/payouts/pay_202/rebind') {
          seenMethodsForHidden.push(method)
          if (method === 'OPTIONS') {
            res.statusCode = 200
            res.setHeader('Allow', 'PATCH, GET')
            res.end('PATCH,GET')
            return
          }
          if (method === 'GET') {
            res.statusCode = 405
            res.setHeader('Allow', 'PATCH')
            res.end()
            return
          }
        }
        res.statusCode = 404
        res.end('not found')
      })

      const { storage } = makeStore(t, 'kovo-m2-r6-phase0-')
      const { runId, run } = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 600 })
      const broker = new RequestBroker({ rejectUnauthorized: false })

      const recon = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        tier: 1,
        origins: [fx.origin],
        broker,
        grant: makeLabGrant(fx.origin, { tier: 1 }),
        signal: AbortSignal.timeout(15_000),
        perOriginCap: 80,
      }))

      assert.ok(recon.endpointsDiscovered > 0)
      assert.ok(seenMethodsForHidden.length > 0, 'Phase-0 should have probed hidden sibling verb /v1/payouts/pay_202/rebind')
      assert.ok(
        seenMethodsForHidden.every(m => m === 'OPTIONS' || m === 'GET'),
        `only read-only methods allowed, got: ${seenMethodsForHidden.join(', ')}`,
      )

      const endpoints = storage.listEndpoints(runId, { origin: fx.origin })
      const hiddenPatch = endpoints.find(e => e.method === 'PATCH' && e.pathTemplate === '/v1/payouts/:id/rebind')
      assert.ok(hiddenPatch, 'PATCH /v1/payouts/:id/rebind should be discovered and persisted in storage')
      assert.equal(hiddenPatch.source, 'surface_probe')

      // Producer -> consumer API dependency edge recorded for /v1/payouts -> /v1/payouts/:id/rebind
      const deps = storage.listApiDependencies(runId)
      const payoutsProducer = endpoints.find(e => e.pathTemplate === '/v1/payouts')
      assert.ok(payoutsProducer)
      assert.ok(
        deps.some(d => d.producerEndpointId === payoutsProducer.id && d.consumerEndpointId === hiddenPatch.id),
        'expected api_dependencies edge linking /v1/payouts producer to discovered sibling verb consumer',
      )

      // Verify conventionalEndpointsProbed stays 0
      const conventionalRow = storage.client.prepare(
        `SELECT COUNT(*) AS cnt FROM endpoints WHERE run_id = ? AND source = 'conventional'`,
      ).get(runId) as { cnt: number }
      assert.equal(conventionalRow.cnt, 0)
    })
  })
})

// Consolidated from tests/r10-gb-floor-ranking.test.ts.
describe('floor wall-clock ceiling and grey-box Wave-1 route ranking', () => {
  /**
   * R10 Move 1 — Agentic Phase-A floor wall-clock ceiling + `harvestSurface` time/SSE guard,
   * plus generic GB Wave-1 fallback & `selectBriefRoutes` endpoint ranking.
   */

  const ORIGIN_A = 'https://svc-a.example.test'
  const ORIGIN_B = 'https://svc-b.example.test'

  test('selectBriefRoutes balances mutating + parameterized + read routes up to 6/origin across single & multi-origin', () => {
    const makeOriginPool = (origin: string) => [
      // 8 noisy plain GET listings with higher raw riskScore than mutating routes
      ...Array.from({ length: 8 }, (_, i) => ({
        origin,
        method: 'GET',
        pathTemplate: `/api/list-${i}`,
        riskScore: 62,
      })),
      { origin, method: 'POST', pathTemplate: '/api/items/:id/promote', riskScore: 55 },
      { origin, method: 'PATCH', pathTemplate: '/api/accounts/:id/rebind', riskScore: 55 },
      { origin, method: 'POST', pathTemplate: '/api/exports', riskScore: 52 },
      { origin, method: 'DELETE', pathTemplate: '/api/tokens/:id', riskScore: 50 },
      { origin, method: 'GET', pathTemplate: '/api/orders/:id', riskScore: 54 },
      { origin, method: 'GET', pathTemplate: '/api/scim/users/:id', riskScore: 54 },
    ]

    // Single-origin: 6 balanced routes (3 mutating + 2 param reads + 1 plain read)
    const single = selectBriefRoutes(makeOriginPool(ORIGIN_A), {
      publicOrigins: [ORIGIN_A],
      targetOrigins: [ORIGIN_A],
      confirmedPaths: new Set(),
      confirmedOriginPaths: new Set(),
      normalizePath: p => p,
    })
    assert.equal(single.length, 6)
    const singleMutating = single.filter(r => ['POST', 'PATCH', 'PUT', 'DELETE'].includes(r.method))
    const singleParamReads = single.filter(r => r.method === 'GET' && r.path.includes(':id'))
    const singlePlainReads = single.filter(r => r.method === 'GET' && !r.path.includes(':id'))
    assert.equal(singleMutating.length, 3, `expected 3 mutating routes, got ${JSON.stringify(single)}`)
    assert.equal(singleParamReads.length, 2, `expected 2 parameterized reads, got ${JSON.stringify(single)}`)
    assert.equal(singlePlainReads.length, 1, `expected 1 plain read, got ${JSON.stringify(single)}`)

    // Multi-origin: preserves <= 4 routes per origin (2 mutating + 1 param read + 1 read), interleaved
    const multi = selectBriefRoutes([...makeOriginPool(ORIGIN_A), ...makeOriginPool(ORIGIN_B)], {
      publicOrigins: [ORIGIN_A, ORIGIN_B],
      targetOrigins: [ORIGIN_A, ORIGIN_B],
      confirmedPaths: new Set(),
      confirmedOriginPaths: new Set(),
      normalizePath: p => p,
    })
    assert.equal(multi.length, 8, `expected 4 balanced routes/origin x 2 origins = 8, got ${multi.length}`)
    const fromA = multi.filter(r => r.origin === ORIGIN_A)
    const fromB = multi.filter(r => r.origin === ORIGIN_B)
    assert.equal(fromA.length, 4)
    assert.equal(fromB.length, 4)
    assert.equal(fromA.filter(r => ['POST', 'PATCH', 'PUT', 'DELETE'].includes(r.method)).length, 2)
    assert.equal(fromB.filter(r => ['POST', 'PATCH', 'PUT', 'DELETE'].includes(r.method)).length, 2)
    assert.ok(fromA.some(r => r.method === 'POST' && r.path === '/api/items/:id/promote'))
    assert.ok(fromB.some(r => r.method === 'PATCH' && r.path === '/api/accounts/:id/rebind'))
    assert.ok(fromA.some(r => r.method === 'GET' && r.path.includes(':id')))
    assert.ok(fromB.some(r => r.method === 'GET' && !r.path.includes(':id')))
  })

  test('cross-tenant guidance instructs choosing an outsider persona from another tenant within brief caps', () => {
    assert.match(MULTIHOP_ATTACKER_ORIGIN_RULE, /outsider persona/i)
    assert.match(MULTIHOP_ATTACKER_ORIGIN_RULE, /tenant differs|different tenant|another tenant/i)
    assert.match(MULTIHOP_ATTACKER_ORIGIN_RULE, /invite|resolution|rebind/i)

    const compact = buildMultiHopProofContract(true, {
      missionKind: 'class_scan',
      origin: ORIGIN_A,
      routes: [{ method: 'POST', path: '/api/invites/accept', riskScore: 80 }],
    })
    assert.match(compact.attackerOriginRule, /outsider persona/i)

    // Brief stays strictly inside byte caps for both compact (1536 B) and multi-origin (4096 B).
    const singlePacket = buildAssignmentBriefPacket({
      missionKind: 'class_scan',
      origin: ORIGIN_A,
      routes: [{ method: 'POST', path: '/api/invites/accept', riskScore: 80 }],
    })
    assert.ok(singlePacket.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES)

    const multiPacket = buildAssignmentBriefPacket({
      missionKind: 'multihop_chain',
      origin: ORIGIN_A,
      publicOrigins: [ORIGIN_A, ORIGIN_B],
      routes: [
        { origin: ORIGIN_A, method: 'POST', path: '/api/invites/accept', riskScore: 85 },
        { origin: ORIGIN_B, method: 'PATCH', path: '/api/identities/:id/rebind', riskScore: 85 },
      ],
    })
    assert.ok(multiPacket.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE)
  })
})
