/**
 * v8 planner dedupe — zero-recall-loss redundant planner suppression tests.
 *
 * Covers every positive suppression AND every negative zero-recall-loss invariant across:
 *   1. `alreadyConfirmedRefs` exposure of host-verified `CompositeProofReceipt` hop/terminal routes;
 *   2. `plannerDedupeTupleKey` normalization of concrete IDs and category families.
 *
 * All fixtures are 100% synthetic (no benchmark/app/route/seed literals).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { Execution } from '../src/server/execution.ts'
import {
  normalizeConfirmedRouteTemplate,
  plannerDedupeTupleKey,
  type ExecReconPlanner,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { ReplayProofReceiptRow } from '../src/server/storage/schema.ts'
import type { Assignment, Run, Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN_A = 'https://alpha.example.invalid'
const ORIGIN_B = 'https://beta.example.invalid'

function plannerOf(execution: Execution): ExecReconPlanner {
  return (execution as unknown as { reconPlanner: ExecReconPlanner }).reconPlanner
}

function makeWorker(storage: Store, run: Run, origin = ORIGIN_A): Assignment {
  const asset = run.candidates.find(c => c.origin === origin) ?? run.candidates[0]!
  const worker = storage.makeWorker(run, 'investigation', asset, 'planner-dedupe-test', 'test worker', {
    sourceOrigins: [origin],
  })
  return storage.updateWorker(worker.id, { status: 'running', lease: randomUUID() })!
}

function addConfirmedFindingWithSpec(input: {
  storage: Store
  run: Run
  worker: Assignment
  origin: string
  endpoint: string
  method?: string
  category: Finding['category']
  cwe?: string
  title?: string
  proofReceipt?: Record<string, unknown> | null
}): string {
  const findingId = `fnd-${randomUUID().slice(0, 8)}`
  const method = input.method ?? 'GET'
  const asset = input.run.candidates.find(c => c.origin === input.origin) ?? input.run.candidates[0]!
  const spec = {
    kind: 'http_chain',
    title: input.title ?? `Confirmed ${input.category} on ${input.endpoint}`,
    category: input.category,
    cwe: input.cwe ?? 'CWE-639',
    severity: 'high',
    severityRationale: 'Verified differential proof.',
    impact: 'Unauthorized cross-tenant access.',
    remediation: 'Enforce strict tenant authorization checks.',
    recheckInstructions: 'Replay the control vs. probe differential.',
    assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
    expectedImpactEvents: ['invariant_violation'],
    steps: [{
      id: 'probe',
      role: 'probe',
      description: 'Probe step',
      expectedStatus: 200,
      request: { origin: input.origin, method, pathAndQuery: input.endpoint, followRedirects: false },
    }],
  } as unknown as DeclarativeReplaySpec
  const specRow = input.storage.createReplaySpec(
    input.run,
    input.worker,
    findingId,
    spec,
    [input.origin],
    {
      initialAttemptCount: 1,
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        controlPassed: true,
        assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
        stepStatuses: [{ id: 'probe', role: 'probe', status: 200, bodyLen: 42 }],
        retriesRemaining: 0,
      },
      ...(input.proofReceipt
        ? {
            proof: {
              replaySpecId: '',
              findingId,
              verdict: 'confirmed',
              runtime: 'ts',
              scriptSha256: 'a'.repeat(64),
              artifactId: `art-${randomUUID().slice(0, 8)}`,
              receipt: input.proofReceipt as unknown as ReplayProofReceiptRow,
              createdAt: Date.now(),
            },
          }
        : {}),
    },
  )
  const finding: Finding = {
    id: findingId,
    title: input.title ?? `Confirmed ${input.category} on ${input.endpoint}`,
    severity: 'high',
    category: input.category,
    cwe: input.cwe ?? 'CWE-639',
    origin: input.origin,
    status: 'confirmed',
    reason: `Verified finding at ${method} ${input.endpoint}`,
    remediation: 'Enforce strict tenant authorization checks.',
    evidenceIds: [],
    replaySpecId: specRow.id,
    scopeRevision: input.run.scopeRevision,
    confidence: 'high',
    verification: 'Zero-LLM http_chain inline replay verdict: confirmed',
    verificationTier: 'runtime_confirmed',
    findingKind: 'multi_step_chain',
  }
  const saved = input.storage.upsertChainFinding(input.run, asset.id, finding, specRow.id, [input.origin])
  assert.equal(saved.status, 'confirmed', 'fixture finding must persist as confirmed')
  return findingId
}

function makeCompositeProofReceipt(input: {
  origin: string
  hops: Array<{ hopId: string; origin?: string; method?: string; pathAndQuery: string; param?: string }>
  terminalHopId?: string
  terminalVulnClass?: string
  terminalEndpoint?: string
  verifiedMode?: 'confirmed_true' | 'ok_true' | 'confirmed_false' | 'ok_false'
}): Record<string, unknown> {
  const terminalHopId = input.terminalHopId ?? input.hops[input.hops.length - 1]!.hopId
  const terminalHop = input.hops.find(h => h.hopId === terminalHopId) ?? input.hops[input.hops.length - 1]!
  const mode = input.verifiedMode ?? 'confirmed_true'
  const verified = mode === 'confirmed_true' || mode === 'ok_true'
  const verification = mode === 'ok_true' || mode === 'ok_false'
    ? { ok: verified, vulnClass: input.terminalVulnClass ?? 'cross_tenant_chain' }
    : {
        confirmed: verified,
        vulnClass: input.terminalVulnClass ?? 'cross_tenant_chain',
        rule: 'composite:fresh_clean_replay',
        reason: verified ? 'verified' : 'rejected',
        observed: '2-hop composite',
        expected: 'verified composite',
      }
  return {
    receipt: {
      vulnClass: input.terminalVulnClass ?? 'cross_tenant_chain',
      target: {
        origin: terminalHop.origin ?? input.origin,
        method: terminalHop.method ?? 'GET',
        pathAndQuery: terminalHop.pathAndQuery,
      },
      exchangeIds: ['ex-1', 'ex-2'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Multi-hop chain proven.',
    },
    verification,
    compositeReceipt: {
      chainId: `chain-${randomUUID().slice(0, 8)}`,
      terminalVulnClass: input.terminalVulnClass ?? 'cross_tenant_chain',
      hops: input.hops.map(h => ({
        hopId: h.hopId,
        surface: 'http',
        target: {
          origin: h.origin ?? input.origin,
          ...(h.method ? { method: h.method } : {}),
          pathAndQuery: h.pathAndQuery,
          ...(h.param ? { param: h.param } : {}),
        },
        exchangeIds: ['ex-1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `Hop ${h.hopId}`,
        producedCapabilities: [],
        consumedCapabilities: [],
      })),
      causalEdges: [],
      terminalImpact: {
        terminalHopId,
        claimedImpact: 'Cross-tenant impact proven.',
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    },
    ...(mode === 'confirmed_true' || mode === 'confirmed_false'
      ? {
          compositeVerification: {
            confirmed: verified,
            chainId: 'chain-1',
            terminalVulnClass: input.terminalVulnClass ?? 'cross_tenant_chain',
            replayMode: 'fresh_clean_replay',
            modeBVerified: verified,
            hopCount: input.hops.length,
            verifiedEdges: [],
            reason: verified ? 'ok' : 'failed',
            ...(input.terminalEndpoint ? { terminalEndpoint: input.terminalEndpoint } : {}),
          },
        }
      : {}),
  }
}

// ============================================================================
// 1. alreadyConfirmedRefs exposes verified CompositeProofReceipt hop/terminal routes
// ============================================================================

test('alreadyConfirmedRefs exposes verified CompositeProofReceipt hop & terminal endpoints with hasCompositeReceipt=true', async (t) => {
  const { storage } = makeStore(t, 'kovo-v8-dedupe-comp-')
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_A, ORIGIN_B], tier: 2 })
  const run = storage.run(runId)
  const worker = makeWorker(storage, run, ORIGIN_A)

  // 1a. Verified composite receipt (compositeVerification.confirmed === true) with 2 hops + terminalEndpoint
  addConfirmedFindingWithSpec({
    storage,
    run,
    worker,
    origin: ORIGIN_A,
    endpoint: '/api/v1/exports/exp_101',
    method: 'GET',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    proofReceipt: makeCompositeProofReceipt({
      origin: ORIGIN_A,
      hops: [
        { hopId: 'hop_1', origin: ORIGIN_A, method: 'POST', pathAndQuery: '/api/v1/notes/note_42', param: 'body' },
        { hopId: 'hop_2', origin: ORIGIN_B, method: 'GET', pathAndQuery: '/api/v1/render/rpt_77?view=full' },
      ],
      terminalHopId: 'hop_2',
      terminalEndpoint: 'GET /api/v1/downloads/dl_88',
      verifiedMode: 'confirmed_true',
    }),
  })

  // 1b. Verified composite receipt via `verification.ok === true`
  addConfirmedFindingWithSpec({
    storage,
    run,
    worker,
    origin: ORIGIN_A,
    endpoint: '/api/v1/webhooks/wh_55',
    method: 'POST',
    category: 'cors-client-side',
    cwe: 'CWE-79',
    proofReceipt: makeCompositeProofReceipt({
      origin: ORIGIN_A,
      hops: [
        { hopId: 'hop_a', origin: ORIGIN_A, method: 'POST', pathAndQuery: '/api/v1/comments/cmt_12' },
        { hopId: 'hop_b', origin: ORIGIN_A, method: 'GET', pathAndQuery: '/api/v1/preview/prv_19' },
      ],
      verifiedMode: 'ok_true',
    }),
  })

  // 1c. Unverified composite receipt (confirmed === false) -> MUST NOT set hasCompositeReceipt or leak hops
  addConfirmedFindingWithSpec({
    storage,
    run,
    worker,
    origin: ORIGIN_A,
    endpoint: '/api/v1/unverified/uv_1',
    method: 'GET',
    category: 'broken-access-control',
    proofReceipt: makeCompositeProofReceipt({
      origin: ORIGIN_A,
      hops: [
        { hopId: 'hop_u1', origin: ORIGIN_A, method: 'POST', pathAndQuery: '/api/v1/unverified-hop/uh_9' },
      ],
      verifiedMode: 'confirmed_false',
    }),
  })

  // 1d. Plain single-hop finding -> MUST NOT set hasCompositeReceipt
  addConfirmedFindingWithSpec({
    storage,
    run,
    worker,
    origin: ORIGIN_A,
    endpoint: '/api/v1/single/s_100',
    method: 'GET',
    category: 'broken-access-control',
    proofReceipt: null,
  })

  const execution = new Execution(storage)
  t.after(() => execution.stop())
  const refs = plannerOf(execution).alreadyConfirmedRefs(storage.run(runId), 100)

  const compRoutes = new Set(refs
    .filter(r => r.hasCompositeReceipt)
    .map(r => `${r.origin}\u0000${normalizeConfirmedRouteTemplate(r.path)}`))
  assert.ok(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/notes/:id`), 'hop 1 normalized route must be exposed as composite')
  assert.ok(compRoutes.has(`${ORIGIN_B}\u0000/api/v1/render/:id`), 'cross-origin hop 2 normalized route must be exposed as composite')
  assert.ok(compRoutes.has(`${ORIGIN_B}\u0000/api/v1/downloads/:id`), 'terminalEndpoint must be exposed as composite')
  assert.ok(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/comments/:id`), 'verification.ok===true hop must be exposed as composite')
  assert.ok(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/preview/:id`), 'verification.ok===true terminal hop must be exposed as composite')

  assert.equal(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/unverified/:id`), false, 'unverified composite must NOT mark route as composite')
  assert.equal(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/unverified-hop/:id`), false, 'unverified composite hops must NOT leak')
  assert.equal(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/single/:id`), false, 'single-hop finding must NOT set hasCompositeReceipt')

  const singleRef = refs.find(r => normalizeConfirmedRouteTemplate(r.path) === '/api/v1/single/:id')
  assert.ok(singleRef, 'single-hop finding is still exposed in alreadyConfirmedRefs')
  assert.equal(singleRef.hasCompositeReceipt, undefined)
})

// ============================================================================
// 2. Pure key normalization sanity check
// ============================================================================

test('plannerDedupeTupleKey normalizes concrete IDs and category families cleanly', () => {
  assert.equal(
    plannerDedupeTupleKey(ORIGIN_A, '/api/v1/orders/ord_123?expand=items', 'broken-access-control'),
    `${ORIGIN_A}\u0000/api/v1/orders/:id\u0000authz`,
  )
  assert.equal(
    plannerDedupeTupleKey(ORIGIN_A, '/api/v1/orders/ord_456', 'bola'),
    `${ORIGIN_A}\u0000/api/v1/orders/:id\u0000authz`,
  )
  assert.notEqual(
    plannerDedupeTupleKey(ORIGIN_A, '/api/v1/orders/ord_123', 'broken-access-control'),
    plannerDedupeTupleKey(ORIGIN_A, '/api/v1/orders/ord_123', 'injection-input'),
  )
  assert.equal(plannerDedupeTupleKey(ORIGIN_A, '/', 'broken-access-control'), null)
})
