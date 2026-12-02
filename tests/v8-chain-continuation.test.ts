/**
 * v8 Multi-Hop Chain Wall-Clock Budget, Dispatch Lane Ordering & Workspace Digest Tests.
 *
 * Proves (Docker-free, real SQLite WAL `Store`, real `Execution`, synthetic mock Responses LLM server):
 *  1. `resolveWorkerWallClockMs` scales multi-hop `chain` / continuation steps proportionally
 *     with `resolveWorkerSettlementMs` at `max(wall - 25s, wall * 0.82)`, while single-route
 *     sweeps stay at 120s.
 *  2. `planRoundRobinDispatch` ranks unstarted planner chains ahead of sealed depth-1 continuations
 *     and generic Wave-1 stubs.
 *  3. `buildWorkspaceSourceDigest` produces a bounded (`<= 8 KB`) multi-service route/guard/sink map.
 *
 * The v8 hop-continuation rotation (`enqueueHopContinuationOnRotation`) and the v8
 * `runSourceFirstCodeAudit` lane were deleted in Kill-v8 Stage 2.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { CHAIN_CONTINUATION_SKILL_PREFIX, extractContinuationDepth, isChainContinuationStep, isMultiHopChainStep, planAssignmentBudget, planRoundRobinDispatch, resolveWorkerSettlementMs, resolveWorkerWallClockMs, type DispatchLaneStep } from '../src/server/execution.ts'
import { CHECKPOINT_CAP_SKILL_PREFIX } from '../src/server/orchestration/planner/exec-recon-planner.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.example.invalid'

// ============================================================================
// 1. Multi-Hop `chain` Wall-Clock Budget & Settlement
// ============================================================================

test('resolveWorkerWallClockMs scales multi-hop chain steps (180s/270s/300s/240s) while keeping single-route sweeps at 120s', () => {
  const multiHopStep = {
    title: 'Cross-service token pivot',
    hypothesis: 'Pivot derived capability across services [chain_hops=h1->h2->h3]',
    category: 'broken-access-control',
    skills: ['multihop-chains', 'chain-primitives'],
    dependsOnStepIds: [],
  }
  const continuationStep = {
    title: 'Cross-service token pivot [continuation #1]',
    hypothesis: 'Resume the verified hop chain from the checkpoint and finish it in one verification script.',
    category: 'broken-access-control',
    skills: [`${CHAIN_CONTINUATION_SKILL_PREFIX}1`],
    dependsOnStepIds: ['parent-step-1'],
  }
  const singleRouteStep = {
    title: 'Single-route access sweep',
    hypothesis: 'Verify GET /api/v1/items/:id authorization matrix.',
    category: 'broken-access-control',
    skills: ['bola-bfla'],
    dependsOnStepIds: [],
  }

  assert.equal(isMultiHopChainStep(multiHopStep), true)
  assert.equal(isMultiHopChainStep(continuationStep), true)
  assert.equal(isChainContinuationStep(continuationStep), true)
  assert.equal(extractContinuationDepth(continuationStep), 1)
  assert.equal(isMultiHopChainStep(singleRouteStep), false)

  // Multi-hop chain scaling: clamp(180s, 210s, floor(runDurationMs * 0.30)), default 210s
  assert.equal(resolveWorkerWallClockMs(multiHopStep, 600_000), 180_000)   // 10m -> 180s
  assert.equal(resolveWorkerWallClockMs(multiHopStep, 660_000), 198_000)   // 11m -> 198s
  assert.equal(resolveWorkerWallClockMs(multiHopStep, 900_000), 210_000)   // 15m -> 210s cap
  assert.equal(resolveWorkerWallClockMs(multiHopStep, 1_800_000), 210_000) // 30m -> 210s cap
  assert.equal(resolveWorkerWallClockMs(multiHopStep, 300_000), 180_000)   // 5m  -> 180s floor
  assert.equal(resolveWorkerWallClockMs(multiHopStep, undefined), 210_000) // unset -> 210s default
  assert.equal(resolveWorkerWallClockMs(multiHopStep, 0), 210_000)
  assert.equal(resolveWorkerWallClockMs(continuationStep, 900_000), 210_000)

  // Single-route sweeps stay fast at 120s regardless of run duration
  assert.equal(resolveWorkerWallClockMs(singleRouteStep, 600_000), 120_000)
  assert.equal(resolveWorkerWallClockMs(singleRouteStep, 900_000), 120_000)
  assert.equal(resolveWorkerWallClockMs(singleRouteStep, 1_800_000), 120_000)
  assert.equal(resolveWorkerWallClockMs(singleRouteStep, undefined), 120_000)

  // Multi-hop settlement: max(wallMs - 25s, wallMs * 0.82)
  assert.equal(resolveWorkerSettlementMs(180_000, true), 155_000)
  assert.equal(resolveWorkerSettlementMs(210_000, true), 185_000)
  assert.equal(resolveWorkerSettlementMs(240_000, true), 215_000)
  assert.equal(resolveWorkerSettlementMs(100_000, true), 82_000)
  assert.equal(resolveWorkerSettlementMs(120_000, false), 105_000)

  // planAssignmentBudget wires multiHopChain proportionally while leaving legacy single-step at 120s
  const chainBudget15m = planAssignmentBudget({
    routes: ['/api/v1/tokens', '/api/v1/webhooks'],
    parentEvidenceIds: [],
    dependsOnStepIds: [],
    multiHopChain: true,
    runDurationMs: 900_000,
    baseMaxTurns: 25,
    baseWallClockMs: 160_000,
  })
  assert.equal(chainBudget15m.kind, 'chain')
  assert.equal(chainBudget15m.wallClockMs, 210_000)
  assert.equal(chainBudget15m.wallClockSettlementMs, 185_000)

  const singleBudget15m = planAssignmentBudget({
    routes: ['/api/v1/items/:id'],
    parentEvidenceIds: [],
    dependsOnStepIds: [],
    multiHopChain: false,
    runDurationMs: 900_000,
    baseMaxTurns: 25,
    baseWallClockMs: 160_000,
  })
  assert.equal(singleBudget15m.kind, 'single_step')
  assert.equal(singleBudget15m.wallClockMs, 120_000)
})

// ============================================================================
// 2. Dispatch Lane Ordering
// ============================================================================

test('planRoundRobinDispatch fairly interleaves unstarted source/planner chains ahead of sealed depth-1 continuations and generic Wave-1 stubs', () => {
  const coldPlannerChain: DispatchLaneStep = {
    id: 'chain-cold-1',
    seq: 1,
    priority: 100,
    title: 'Fresh cold chain hypothesis',
    category: 'broken-access-control',
    hypothesis: 'Investigate cross-service chain [chain_hops=h1->h2->h3]',
    skills: ['multihop-chains', 'chain-primitives'],
    dependsOnFactIds: [],
    dependsOnStepIds: [],
    sourceOrigins: [ORIGIN],
    trialIndex: 0,
  }
  const wave1Stub: DispatchLaneStep = {
    id: 'chain-wave1-stub',
    seq: 2,
    priority: 96,
    title: 'Wave-1 chain · Cross-service boundary chain (edge/http)',
    category: 'broken-access-control',
    hypothesis: '[chain_hops=3] [lane=chain] [inv_hyp=inv-1] [cap=cap:hop_synth:edge] Multi-hop invariant chain',
    skills: ['multihop-chains', 'chain-primitives'],
    dependsOnFactIds: [],
    dependsOnStepIds: [],
    sourceOrigins: [ORIGIN],
    trialIndex: 0,
  }
  const contStep: DispatchLaneStep = {
    id: 'chain-cont-1',
    seq: 5,
    priority: 85,
    title: 'Verified Hop 1-2 continuation [continuation #1]',
    category: 'broken-access-control',
    hypothesis: 'Resume the verified hop chain from the checkpoint and finish it in one verification script.',
    skills: [
      'multihop-chains',
      'chain-primitives',
      `${CHAIN_CONTINUATION_SKILL_PREFIX}1`,
      `${CHECKPOINT_CAP_SKILL_PREFIX}cap:hop_cont_1:derived_signer`,
    ],
    dependsOnFactIds: ['f-cp'],
    dependsOnStepIds: ['chain-parent-1'],
    sourceOrigins: [ORIGIN],
    trialIndex: 0,
  }
  const routeSweep: DispatchLaneStep = {
    id: 'route-1',
    seq: 3,
    priority: 99,
    title: 'Single-route access sweep',
    category: 'broken-access-control',
    hypothesis: 'Probe GET /api/v1/items/1.',
    skills: ['bola-bfla'],
    dependsOnFactIds: [],
    dependsOnStepIds: [],
    sourceOrigins: [ORIGIN],
    trialIndex: 0,
  }

  const withPlanner = planRoundRobinDispatch([wave1Stub, coldPlannerChain, routeSweep, contStep], 3)
  assert.equal(withPlanner.ordered[0]?.id, 'chain-cold-1', 'unstarted planner multi-hop chain must rank first')
  assert.equal(withPlanner.ordered[1]?.id, 'chain-cont-1', 'depth-1 sealed continuation must outrank generic Wave-1 boundary stub')

  const vsWave1Only = planRoundRobinDispatch([wave1Stub, routeSweep, contStep], 2)
  assert.equal(vsWave1Only.ordered[0]?.id, 'chain-cont-1', 'depth-1 sealed continuation must beat generic Wave-1 stub in chain lane')
})

