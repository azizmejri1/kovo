/**
 * v8 Queue #31 Multi-Hop Step Detection Regression Tests.
 *
 * Verifies (Docker-free, zero benchmark contamination):
 *  1. `isMultiHopChainStep` (`src/server/exec-dispatch.ts`) shares the `matchesMultiHopStepSignal`
 *     rule (`src/server/agent-prompts.ts`) and detects late-wave planner multi-stage steps:
 *     - "Clean-session chain · ..."
 *     - "Compose verified intermediates into one Mode-A causal proof..."
 *     - "Final confirm: ..."
 *     - "Close open proof gap ..."
 *     - "composite chain" / "composite proof" / "causal proof"
 *     - explicit multi-stage arrow sequences (`->` / `→` linking 2+ stages/routes/services)
 *     - multi-fact steps (`dependsOnFactIds.length >= 2`)
 *     granting them the scaled multi-hop wall-clock window.
 *  2. Genuine standalone single-route sweeps (0–1 parent facts, no chain/compose/arrow signals,
 *     including bare HTTP status arrows like `200 -> 403` and HTML comments `-->`) stay at the
 *     fast 120s rotation window.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { matchesMultiHopStepSignal } from '../src/server/runtime/agent/agent-prompts.ts'
import {
  classifyDispatchLane,
  isMultiHopChainStep,
  resolveWorkerSettlementMs,
  resolveWorkerWallClockMs,
  type DispatchLaneStep,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'

const ORIGIN = 'https://multihop.example.invalid'

function makeStep(overrides: Partial<DispatchLaneStep> & { title: string; hypothesis: string }): DispatchLaneStep {
  return {
    id: 'step-q31',
    seq: 1,
    priority: 90,
    category: 'broken-access-control',
    skills: ['bola-idor-race'],
    dependsOnStepIds: [],
    dependsOnFactIds: [],
    sourceOrigins: [ORIGIN],
    ...overrides,
  }
}

test('Q31.1: late-wave planner multi-stage steps match isMultiHopChainStep and get the multi-hop wall-clock window', () => {
  const plannerCases: Array<{ label: string; step: DispatchLaneStep }> = [
    {
      label: 'Clean-session chain title',
      step: makeStep({
        title: 'Clean-session chain · Cross-tenant webhook relay approval',
        hypothesis: 'Replay all stages from a single low-privilege session.',
      }),
    },
    {
      label: 'Compose verified intermediates into Mode-A causal proof',
      step: makeStep({
        title: 'Compose verified intermediates into one Mode-A causal proof for export service',
        hypothesis: 'Combine previously confirmed token disclosure and export readback.',
      }),
    },
    {
      label: 'Final confirm title',
      step: makeStep({
        title: 'Final confirm: cross-org ledger state mutation',
        hypothesis: 'Run full clean-session end-to-end confirmation.',
      }),
    },
    {
      label: 'Close open proof gap title',
      step: makeStep({
        title: 'Close open proof gap on internal signing relay',
        hypothesis: 'Link leaked signing secret to downstream privileged mutation.',
      }),
    },
    {
      label: 'Composite chain / composite proof in hypothesis',
      step: makeStep({
        title: 'Verify billing service escalation',
        hypothesis: 'Build a composite proof binding cache prime and async download.',
      }),
    },
    {
      label: 'Composite chain title',
      step: makeStep({
        title: 'Composite chain verification for invite pivot',
        hypothesis: 'Execute cross-service verification script.',
      }),
    },
    {
      label: 'Causal proof in hypothesis',
      step: makeStep({
        title: 'Verify cross-service session forgery',
        hypothesis: 'Emit a Mode-A causal proof covering token extraction and admin read.',
      }),
    },
    {
      label: 'ASCII arrow linking routes',
      step: makeStep({
        title: 'Cross-route escalation verification',
        hypothesis: 'Pivot GET /api/v1/cache/prime -> POST /api/v1/exports -> GET /api/v1/downloads/latest.',
      }),
    },
    {
      label: 'Unicode arrow linking stages/services',
      step: makeStep({
        title: 'Cache prime → Async export download',
        hypothesis: 'Verify cross-tenant readback across services.',
      }),
    },
    {
      label: 'ASCII arrow linking named services',
      step: makeStep({
        title: 'Verify gateway to settlement flow',
        hypothesis: 'edge proxy -> internal signer -> settlement worker',
      }),
    },
    {
      label: 'dependsOnFactIds.length >= 2',
      step: makeStep({
        title: 'Verify linked findings across services',
        hypothesis: 'Correlate upstream findings into one verification script.',
        dependsOnFactIds: ['fact-1', 'fact-2'],
      }),
    },
  ]

  for (const { label, step } of plannerCases) {
    assert.equal(matchesMultiHopStepSignal(step), true, `${label}: matchesMultiHopStepSignal must be true`)
    assert.equal(isMultiHopChainStep(step), true, `${label}: isMultiHopChainStep must be true`)
    assert.equal(classifyDispatchLane(step), 'chain', `${label}: must route to chain lane`)
    assert.equal(resolveWorkerWallClockMs(step, 900_000), 210_000, `${label}: 15m run must get 210s wall-clock cap`)
    assert.equal(resolveWorkerWallClockMs(step, 1_800_000), 210_000, `${label}: 30m run must get 210s wall-clock cap`)
    assert.equal(resolveWorkerSettlementMs(180_000, true), 155_000)
    assert.equal(resolveWorkerSettlementMs(210_000, true), 185_000)
  }
})

test('Q31.3: genuine standalone single-route sweeps stay at 120s rotation window', () => {
  const singleRouteCases: Array<{ label: string; step: DispatchLaneStep; expectedWallClockMs?: number }> = [
    {
      label: 'Single-route access sweep',
      step: makeStep({
        title: 'Single-route access sweep',
        hypothesis: 'Verify GET /api/v1/items/:id authorization matrix.',
        skills: ['bola-bfla'],
      }),
    },
    {
      label: 'Single-endpoint header check',
      step: makeStep({
        title: 'Single-endpoint header check',
        hypothesis: 'Check response policy on /api/v1/health.',
        category: 'misconfig-exposure',
        skills: ['false-positive-elimination'],
      }),
    },
    {
      label: 'Single-route SQLi differential',
      step: makeStep({
        title: 'SQLi check on /api/v1/search',
        hypothesis: 'Verify boolean differential on query parameter.',
        category: 'injection-input',
        skills: ['injection-sqli-nosqli'],
        dependsOnFactIds: ['fact-only-one'],
      }),
      // Citing 1 upstream fact classifies as multi_step (20 turns, not multi_hop_chain);
      // R2-19 (2399101) scales multi_step rotation to 20 * ceil(120s / 18) = 133_340ms
      // to keep seconds-per-turn non-decreasing without escalating to the 270s-300s chain window.
      expectedWallClockMs: 133_340,
    },
    {
      label: 'Bare HTTP status code arrow (200 -> 403)',
      step: makeStep({
        title: 'Verify access control on /api/v1/orders',
        hypothesis: 'Confirm unauthenticated caller gets HTTP 200 -> 403 rejection.',
        skills: ['bola-bfla'],
      }),
    },
    {
      label: 'HTML comment arrow (-->)',
      step: makeStep({
        title: 'Inspect template reflection on /profile',
        hypothesis: 'Check whether <!-- marker --> is stripped from HTML output.',
        category: 'client-side',
        skills: ['xss-csrf-cors'],
      }),
    },
  ]

  for (const { label, step, expectedWallClockMs = 120_000 } of singleRouteCases) {
    assert.equal(matchesMultiHopStepSignal(step), false, `${label}: matchesMultiHopStepSignal must be false`)
    assert.equal(isMultiHopChainStep(step), false, `${label}: isMultiHopChainStep must be false`)
    assert.equal(resolveWorkerWallClockMs(step, 900_000), expectedWallClockMs, `${label}: 15m run must stay at ${expectedWallClockMs}ms`)
    assert.equal(resolveWorkerWallClockMs(step, 1_800_000), expectedWallClockMs, `${label}: 30m run must stay at ${expectedWallClockMs}ms`)
    assert.equal(resolveWorkerWallClockMs(step, undefined), expectedWallClockMs, `${label}: default run must stay at ${expectedWallClockMs}ms`)
  }
})
