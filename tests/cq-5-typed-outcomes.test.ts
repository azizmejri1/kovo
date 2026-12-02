/**
 * CQ-5 (`typed-terminal-outcomes-and-loss-accounting`) + Tier-2 Q6
 * (`FrontierWaveController` dead-end branch suppression) tests.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  classifyExtendedFailure,
  classifyFailure,
  classifyProductAttribution,
  extractProductSignalsForTarget,
  productAttributionBuckets,
  type ProductEventRecord,
} from '../benchmarks/realistic-bench/grader/attribution.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  FLOOR_INTENT_PRIORITY,
  UNIFIED_FLOOR_CLASS_QUOTAS,
  computeFloorClassQuotas,
  runDeterministicEngine,
  type EngineEndpoint,
} from '../src/server/discovery/detectors/deterministic-engine.ts'
import {
  classifyWorkerErrorToStepStatus,
  dispatchableReadySteps,
  isTerminalChainStepStatus,
  permanentlyBlockedStepIds,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { ExecFloorLane } from '../src/server/orchestration/assignments/exec-floor-lane.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { Execution } from '../src/server/execution.ts'
import {
  chainStepRetryableStatuses,
  chainStepTerminalStatuses,
} from '../src/server/storage/schema.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = 'https://cq5-app.example.invalid'

function stubBackend(): WorkerBackend {
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async verifyStaticAst(_aid, req) {
      return {
        verified: false, engine: req.engine, repo: req.repo, file: req.file,
        startLine: req.startLine, endLine: req.endLine, matchedLines: [],
        codeExcerpt: '', matchCount: 0, durationMs: 1,
      }
    },
    async openSession(): Promise<WorkerSession> {
      return {
        stage: async name => `/evidence/${name}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async req => ({
          verified: false, engine: req.engine, repo: req.repo, file: req.file,
          startLine: req.startLine, endLine: req.endLine, matchedLines: [],
          codeExcerpt: '', matchCount: 0, durationMs: 1,
        }),
        close: async () => undefined,
      }
    },
  }
}

function internals(engine: Execution) {
  return engine as unknown as {
    reconPlanner: ExecReconPlanner
    floorLane: ExecFloorLane
  }
}

// ============================================================================
// 1. Typed terminal chain-step statuses & worker-runner mapping
// ============================================================================

test('CQ-5.1: typed terminal statuses are defined, mapped accurately, and treated as terminal by scheduler', () => {
  for (const status of ['infra_failed', 'turn_capped', 'nudged_out', 'rotated_partial', 'model_failure', 'complete'] as const) {
    assert.ok((chainStepTerminalStatuses as readonly string[]).includes(status), `missing terminal status ${status}`)
    assert.equal(isTerminalChainStepStatus(status), true, `${status} must be terminal`)
  }
  assert.deepEqual([...chainStepRetryableStatuses].sort(), ['nudged_out', 'turn_capped'])

  assert.equal(classifyWorkerErrorToStepStatus(new Error('OpenRouter 429 rate limit exceeded')), 'model_failure')
  assert.equal(classifyWorkerErrorToStepStatus(new Error('Provider stream stalled (no token)')), 'model_failure')
  assert.equal(classifyWorkerErrorToStepStatus(new Error('Docker daemon container start ECONNREFUSED')), 'infra_failed')

  const steps = [
    { id: 's-ready', status: 'ready', dependsOnStepIds: [] },
    { id: 's-infra', status: 'infra_failed', dependsOnStepIds: [] },
    { id: 's-model', status: 'model_failure', dependsOnStepIds: [] },
    { id: 's-cap', status: 'turn_capped', dependsOnStepIds: [] },
    { id: 's-nudge', status: 'nudged_out', dependsOnStepIds: [] },
    { id: 's-rot', status: 'rotated_partial', dependsOnStepIds: [] },
    { id: 's-dep-infra', status: 'pending', dependsOnStepIds: ['s-infra'] },
    { id: 's-dep-model', status: 'pending', dependsOnStepIds: ['s-model'] },
  ]
  const blocked = permanentlyBlockedStepIds(steps)
  assert.deepEqual(blocked.sort(), ['s-dep-infra', 's-dep-model'])
  const ready = dispatchableReadySteps(steps)
  assert.deepEqual(ready.map(s => s.id), ['s-ready'], 'only non-terminal ready work is dispatchable')
})

// ============================================================================
// 5. Q6: FrontierWaveController branch admission
// ============================================================================

test('Q6: FrontierWaveController suppresses pruned Wave-1 branches', async t => {
  const { storage } = makeStore(t, 'kovo-cq5-q6-frontier-')
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
  const engine = new Execution(storage, { backend: stubBackend(), maxDurationMs: 600_000 })
  t.after(() => engine.stop())
  const { reconPlanner } = internals(engine)

  // Dead-end negative edge synced from CapabilityLedger suppresses Wave-1 runtime composite admission
  const ledger = storage.capabilityLedger(runId)
  const controller = reconPlanner.frontierControllerFor(runId)
  ledger.recordNegativeEdge({
    preconditionCapIds: ['cap:seed_pruned'],
    targetSurfaceKey: `${ORIGIN}|http|/api/v1/deadend`,
    hypothesisClass: 'broken-access-control',
    falsifiedByExchangeIds: ['ex-1', 'ex-2'],
    reason: 'control_blocked_cleanly',
    forcePrune: true,
    notes: 'Pruned dead-end branch',
  })
  const suppressed = controller.admitStepBranch({
    branchKey: 'wave1:deadend',
    depth: 1,
    origin: ORIGIN,
    endpoint: '/api/v1/deadend',
    method: 'GET',
    hypothesisClass: 'broken-access-control',
    goalSummary: 'Should be suppressed',
    preconditionCapIds: ['cap:seed_pruned'],
  })
  assert.equal(suppressed.admitted, false, 'FrontierWaveController must suppress dead-end negative-edge branches')
})

// ============================================================================
// 6. Unified floor quota table, sqli-last ordering, byClassUnprobed & det_lead tail
// ============================================================================

test('CQ-5.4: floor quotas use single unified table (sqli last), emit byClassUnprobed + cappedOut, and persist det_lead tail', async t => {
  // Verify SQLi stays strictly last for 5xx circuit-breaker safety
  const sqliPriority = FLOOR_INTENT_PRIORITY.sqli
  assert.ok(typeof sqliPriority === 'number')
  for (const [cls, prio] of Object.entries(FLOOR_INTENT_PRIORITY)) {
    if (cls === 'sqli') continue
    assert.ok(prio > sqliPriority, `class ${cls} (${prio}) must outrank sqli (${sqliPriority}) for 5xx breaker safety`)
  }

  // Verify unified quota table has no split between formation and runtime execution
  const deep = computeFloorClassQuotas({ maxRequests: 1000, maxHypotheses: 90, breadthFirst: false })
  assert.ok(deep.quotas.xxe >= UNIFIED_FLOOR_CLASS_QUOTAS.xxe)
  assert.ok(deep.quotas.race >= UNIFIED_FLOOR_CLASS_QUOTAS.race)
  assert.ok(deep.quotas.ssrf >= UNIFIED_FLOOR_CLASS_QUOTAS.ssrf)
  assert.ok(deep.quotas.auth_protocol >= UNIFIED_FLOOR_CLASS_QUOTAS.auth_protocol)

  // Run deterministic engine with a tiny request budget so remaining hypotheses hit budget/cap tail
  const endpoints: EngineEndpoint[] = [
    {
      id: 'ep-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/v1/search',
      params: [{ name: 'q', location: 'query' }, { name: 'sort', location: 'query' }],
      riskScore: 85, source: 'crawl',
    },
    {
      id: 'ep-2', origin: ORIGIN, method: 'GET', pathTemplate: '/api/v1/redirect',
      params: [{ name: 'next', location: 'query' }],
      riskScore: 80, source: 'crawl',
    },
    {
      id: 'ep-3', origin: ORIGIN, method: 'GET', pathTemplate: '/api/v1/files',
      params: [{ name: 'file', location: 'query' }],
      riskScore: 80, source: 'crawl',
    },
  ]
  const broker = new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"items":[]}' }),
  })
  const grant = makeLabGrant(ORIGIN, { tier: 2 })
  const report = await runDeterministicEngine({
    runId: 'run-tail-test',
    assignmentId: 'asgn-tail-test',
    signal: new AbortController().signal,
    endpoints,
    personas: [],
    broker,
    grant,
    backend: stubBackend(),
    tier: 2,
    maxRequests: 14,
    maxDurationMs: 10_000,
    maxHypotheses: 30,
    onConfirmed: () => null,
  })

  assert.equal(report.stoppedReason, 'budget')
  assert.ok(report.unprobedTail.length > 0, 'unprobedTail must capture remaining hypotheses when floor stops early')
  assert.ok(Object.keys(report.byClassUnprobed).length > 0, 'byClassUnprobed must report per-class unprobed counts')
  assert.ok(
    report.cappedOut.some(rec => rec.stage === 'budget' && rec.dropped > 0),
    'cappedOut must emit structured { cap, stage, class, kept, dropped } records',
  )

  // Persist unprobed tail into Store as det_lead facts via ExecFloorLane
  const { storage } = makeStore(t, 'kovo-cq5-tail-leads-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Floor', 'Floor pass', { sourceOrigins: [ORIGIN] })
  const engine = new Execution(storage, { backend: stubBackend() })
  t.after(() => engine.stop())
  const { floorLane } = internals(engine)

  const persisted = floorLane.persistUnprobedTailLeads({
    run,
    assignment: worker,
    unprobedTail: report.unprobedTail,
    secrets: [],
  })
  assert.ok(persisted > 0, 'persistUnprobedTailLeads must persist det_lead facts')
  const tailFacts = storage.listFacts(runId, { includeTainted: false, limit: 100 })
    .filter(f => f.data?.subkind === 'deterministic_engine_unprobed_tail' && f.data?.kind === 'det_lead')
  assert.equal(tailFacts.length, persisted)
})

// ============================================================================
// 7. Attribution funnel buckets (never_dispatched, route_hit_no_verify, verify_rejected, capped_out)
// ============================================================================

test('CQ-5.5: attribution.ts classifies product events into never_dispatched, route_hit_no_verify, verify_rejected, capped_out, and typed terminals', () => {
  assert.ok(productAttributionBuckets.includes('never_dispatched'))
  assert.ok(productAttributionBuckets.includes('route_hit_no_verify'))
  assert.ok(productAttributionBuckets.includes('verify_rejected'))
  assert.ok(productAttributionBuckets.includes('capped_out'))

  const target = { vulnClass: 'sqli', endpoints: [{ method: 'GET', path: '/api/v1/products/search' }] }

  // 1. Proved
  assert.equal(classifyProductAttribution({ confirmed: true, routeHit: true, target }), 'proved')

  // 2. Capped out from deterministic_engine.summary
  const cappedEvents: ProductEventRecord[] = [
    { kind: 'deterministic_engine.summary', detail: { byClassUnprobed: { sqli: 4 }, cappedOut: [{ cap: 10, stage: 'deadline', class: 'sqli', kept: 2, dropped: 4 }] } },
  ]
  assert.equal(classifyProductAttribution({ confirmed: false, routeHit: false, target, events: cappedEvents }), 'capped_out')

  // 3. Never dispatched
  assert.equal(classifyProductAttribution({ confirmed: false, routeHit: false, target, events: [] }), 'never_dispatched')

  // 4. Route hit, no verify
  assert.equal(classifyProductAttribution({ confirmed: false, routeHit: true, target, events: [] }), 'route_hit_no_verify')

  // 5. Verify rejected
  const rejectedEvents: ProductEventRecord[] = [
    { kind: 'agent.script_proof_rejected', detail: { endpoint: '/api/v1/products/search', vulnClass: 'sqli' } },
  ]
  assert.equal(classifyProductAttribution({ confirmed: false, routeHit: true, target, events: rejectedEvents }), 'verify_rejected')

  // 6. Gap coded & typed terminal step statuses from worker.step_terminal
  const gapEvents: ProductEventRecord[] = [
    {
      kind: 'worker.step_terminal',
      detail: {
        stepStatus: 'complete', gapCoded: true,
        targets: [{ origin: ORIGIN, method: 'GET', route: '/api/v1/products/search', vulnClass: 'sqli' }],
      },
    },
  ]
  assert.equal(classifyProductAttribution({ confirmed: false, routeHit: true, target, events: gapEvents }), 'gap_coded')

  const turnCappedEvents: ProductEventRecord[] = [
    {
      kind: 'worker.step_terminal',
      detail: {
        stepStatus: 'turn_capped', gapCoded: false,
        targets: [{ origin: ORIGIN, method: 'GET', route: '/api/v1/products/search', vulnClass: 'sqli' }],
      },
    },
  ]
  assert.equal(extractProductSignalsForTarget(turnCappedEvents, target).terminalStepStatus, 'turn_capped')
  assert.equal(classifyProductAttribution({ confirmed: false, routeHit: true, target, events: turnCappedEvents }), 'turn_capped')

  // 7. classifyExtendedFailure avoids blind replay_spec_miss fallthrough while classifyFailure stays backwards-compatible
  const baseCtx = {
    surfaceDiscovered: true,
    hypothesisFormed: true,
    signalObserved: true,
    hasMatchingFinding: false,
    confirmed: false,
    telemetryExhausted: false,
    tierBlocked: false,
    csrfBlocked: false,
    formEncodingMissing: false,
    contextReset: false,
    triggerMiss: false,
    assertionFailure: false,
  }
  assert.equal(classifyFailure(baseCtx), 'replay_spec_miss')
  assert.equal(classifyExtendedFailure({ ...baseCtx, routeHit: true, verifyAttempted: false }), 'route_hit_no_verify')
  assert.equal(classifyExtendedFailure({ ...baseCtx, verifyRejected: true }), 'verify_rejected')
  assert.equal(classifyExtendedFailure({ ...baseCtx, surfaceDiscovered: false, dispatched: false }), 'never_dispatched')
  assert.equal(classifyExtendedFailure({ ...baseCtx, cappedOut: true, dispatched: false, verifyAttempted: false }), 'capped_out')
})
