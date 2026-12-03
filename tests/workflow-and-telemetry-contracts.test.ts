/**
 * Run workflow scheduling, budget, and provenance-telemetry contract suite.
 *
 * Consolidates former per-ticket v6 Phase-B files (dispatch policy, cell vs worker concurrency, assignment
 * latency telemetry, Phase-A/Phase-B budget split) and the provenance/advisory report contract. Each
 * former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { eq } from 'drizzle-orm'
import {
  DEFAULT_AGENTIC_WORKER_CONCURRENCY,
  DEFAULT_NO_LLM_WORKER_CONCURRENCY,
  defaultWorkerConcurrency,
  MAX_RUN_WORKER_CONCURRENCY,
  resolveWorkerConcurrency,
} from '../scripts/benchmark-env.ts'
import {
  cellKeys,
  concurrencyMeta,
  DEFAULT_AGENT_REQUEST_BUDGET,
  DEFAULT_FLOOR_REQUEST_BUDGET,
  DEFAULT_MAX_RPS,
  defaultRequestBudgets,
  parseRealisticArgs,
  runWorkerConcurrency,
  shouldIsolateDataDir,
  summarizeLeadFunnel,
  summarizeRequestBudgets,
} from '../scripts/benchmark-realistic.ts'
import type { Finding, ReportBody } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import {
  CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS,
  CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS,
  classifyDispatchLane,
  DET_LEAD_CONCURRENT_CAP,
  Execution,
  isDetLeadDispatchStep,
  percentile,
  planAssignmentBudget,
  planRoundRobinDispatch,
  PROVIDER_STALL_TURN_MS,
  resolvePhaseRequestBudgets,
  SINGLE_STEP_ASSIGNMENT_MAX_TURNS,
  SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS,
  summarizeTurnLatencies,
} from '../src/server/execution.ts'
import type { DispatchLaneStep } from '../src/server/execution.ts'
import {
  assertAssignmentBriefSize,
  ASSIGNMENT_BRIEF_MAX_BYTES,
  buildAssignmentBriefPacket,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import { WarmWorkerPool } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { DockerRunner } from '../src/server/runtime/sandbox/worker-backend.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store, STORE_SCHEMA_VERSION, verificationClassForFinding } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/v6-phaseb-dispatch.test.ts.
describe('Phase-B dispatch policy', () => {
  /**
   * v6 Phase B F2 — dispatch policy tests.
   *
   * The Phase-B diagnosis found that four det_lead upgrade steps (priority 88) consumed 80% of the
   * agentic wall clock while 8/11 unconfirmed target classes never ran. These tests pin the two
   * independent fixes:
   *
   *  1. leads are contract-detected and capped (`DET_LEAD_CONCURRENT_CAP`);
   *  2. the scheduler fills slots round-robin with a hard concurrent-lead cap, so no category starves.
   *
   * All fixtures are generic/synthetic: no benchmark/app/route/seed literals.
   */

    const origin = 'https://app.example.invalid'

  function step(overrides: Partial<DispatchLaneStep> & Pick<DispatchLaneStep, 'id'>): DispatchLaneStep {
    return {
      seq: Number(overrides.id.replace(/\D/g, '')) || 1,
      priority: 70,
      title: `Investigate ${overrides.id}`,
      category: 'broken-access-control',
      hypothesis: 'Probe the named route for a differential.',
      skills: [],
      dependsOnFactIds: [],
      dependsOnStepIds: [],
      sourceOrigins: [origin],
      ...overrides,
    }
  }

  function lead(id: string, priority = 96): DispatchLaneStep {
    return step({
      id,
      priority,
      title: `det_lead upgrade · authz_matrix DELETE /api/items/:id (${id})`,
      hypothesis: 'The deterministic floor observed an unproven authz_matrix signal at DELETE /api/items/:id.',
    })
  }

  // ============================================================================
  // 1. Lead priority + lead detection
  // ============================================================================

  test('concurrent lead cap is two', () => {
    assert.equal(DET_LEAD_CONCURRENT_CAP, 2)
  })

  test('lead detection is contract-based, not priority-based', () => {
    assert.equal(isDetLeadDispatchStep(lead('step-1')), true)
    assert.equal(isDetLeadDispatchStep(step({ id: 'step-2', title: 'Cross-persona BOLA/IDOR matrix' })), false)
    assert.equal(classifyDispatchLane(lead('step-1')), 'lead')
  })

  // ============================================================================
  // 2. Round-robin dispatch
  // ============================================================================

  test('4 leads and 6 slots: at most 2 leads, at least 4 class/route assignments', () => {
    const steps = [
      lead('lead-1'), lead('lead-2'), lead('lead-3'), lead('lead-4'),
      step({ id: 'route-1', priority: 92 }),
      step({ id: 'route-2', priority: 88 }),
      step({ id: 'wf-1', title: 'Checkout workflow state transition bypass', category: 'business-logic' }),
      step({ id: 'biz-1', title: 'Seat quantity invariant on billing', category: 'business-logic' }),
      step({ id: 'race-1', title: 'Race the credit redemption endpoint', category: 'business-logic' }),
      step({ id: 'chain-1', title: 'Chain stored canary into admin render', dependsOnStepIds: ['route-1'] }),
    ]
    const plan = planRoundRobinDispatch(steps, 6, { leadCap: DET_LEAD_CONCURRENT_CAP })
    assert.equal(plan.ordered.length, 6)
    assert.ok(plan.selectedByLane.lead <= DET_LEAD_CONCURRENT_CAP)
    const nonLead = plan.ordered.filter(candidate => !isDetLeadDispatchStep(candidate)).length
    assert.ok(nonLead >= 4, `expected at least 4 class/route assignments, got ${nonLead}`)
    assert.ok(plan.deferredLeads >= 2)
  })

  test('active leads consume the cap before new leads are scheduled', () => {
    const steps = [
      lead('lead-1'), lead('lead-2'), lead('lead-3'),
      step({ id: 'route-1' }), step({ id: 'route-2' }), step({ id: 'route-3' }), step({ id: 'route-4' }),
    ]
    const plan = planRoundRobinDispatch(steps, 4, { leadCap: DET_LEAD_CONCURRENT_CAP, activeLeadCount: 1 })
    assert.equal(plan.selectedByLane.lead, 1)
    assert.equal(plan.ordered.filter(candidate => !isDetLeadDispatchStep(candidate)).length, 3)
  })

  test('no ready class/route step starves while a lead beyond the cap is deferred', () => {
    const steps = [lead('lead-1'), lead('lead-2'), lead('lead-3'), lead('lead-4'), step({ id: 'route-1', priority: 99 }), step({ id: 'race-1', title: 'Concurrent refund race' })]
    const plan = planRoundRobinDispatch(steps, 4, { leadCap: DET_LEAD_CONCURRENT_CAP })
    assert.equal(plan.selectedByLane.lead, 2)
    assert.deepEqual(plan.ordered.filter(candidate => candidate.id.startsWith('route') || candidate.id.startsWith('race')).map(candidate => candidate.id).sort(), ['race-1', 'route-1'])
    assert.equal(plan.deferredLeads, 2)
  })

  test('leads may overflow only when no non-lead ready step remains', () => {
    const steps = [lead('lead-1'), lead('lead-2'), lead('lead-3'), step({ id: 'route-1' })]
    const plan = planRoundRobinDispatch(steps, 4, { leadCap: DET_LEAD_CONCURRENT_CAP })
    assert.equal(plan.selectedByLane.lead, 3)
    assert.equal(plan.selectedByLane.route, 1)
    assert.equal(plan.deferredLeads, 0)
  })

  test('round-robin is deterministic and input-order independent', () => {
    const steps = [
      lead('lead-1'), lead('lead-2'), lead('lead-3'), lead('lead-4'),
      step({ id: 'route-1', priority: 80 }), step({ id: 'route-2', priority: 80 }),
      step({ id: 'wf-1', title: 'Workflow transition skip' }),
      step({ id: 'biz-1', title: 'Business invariant on quantity' }),
      step({ id: 'race-1', title: 'Race condition on credits' }),
      step({ id: 'chain-1', title: 'Chain second-order canary', dependsOnStepIds: ['route-1'] }),
    ]
    const forward = planRoundRobinDispatch(steps, 6, { leadCap: 2 })
    const reversed = planRoundRobinDispatch([...steps].reverse(), 6, { leadCap: 2 })
    assert.deepEqual(forward.ordered.map(candidate => candidate.id), reversed.ordered.map(candidate => candidate.id))
    assert.deepEqual(forward.selectedByLane, reversed.selectedByLane)
  })

  test('semantic classes are classified and each lane gets a turn', () => {
    const lanes = [
      ['route', step({ id: 'r', title: 'Cross-persona read on invoices' })],
      ['workflow', step({ id: 'w', title: 'Workflow approval bypass' })],
      ['business_logic', step({ id: 'b', title: 'Seat quantity invariant' })],
      ['race', step({ id: 'c', title: 'Double-spend race on credits' })],
      ['chain', step({ id: 'ch', title: 'Chain the canary into admin render', dependsOnStepIds: ['x'] })],
    ] as const
    for (const [lane, candidate] of lanes) assert.equal(classifyDispatchLane(candidate), lane)
    const plan = planRoundRobinDispatch(lanes.map(([, candidate]) => candidate), 5, { leadCap: 2 })
    assert.deepEqual(plan.ordered.map(candidate => candidate.id).sort(), ['b', 'c', 'ch', 'r', 'w'])
  })

  // ============================================================================
  // 3. Assignment brief size assertion
  // ============================================================================

  test('brief size cap holds and the assertion fires on oversize text', () => {
    const packet = buildAssignmentBriefPacket({
      missionKind: 'class_scan',
      origin,
      routes: Array.from({ length: 40 }, (_, index) => ({
        method: 'GET',
        path: `/api/resource/${index}/${'x'.repeat(40)}`,
        params: ['id', 'owner', 'tenant'],
        riskScore: index,
      })),
      personas: Array.from({ length: 8 }, (_, index) => ({
        handle: `persona_${index}`,
        harvestedIds: [`res-${index}`],
      })),
    })
    assert.ok(packet.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES)
    assert.doesNotThrow(() => assertAssignmentBriefSize(packet.text))
    assert.throws(() => assertAssignmentBriefSize(packet.text, 32), RangeError)
  })
})

// Consolidated from tests/v6-phaseb-concurrency.test.ts.
describe('benchmark cell vs in-run worker concurrency', () => {
  /**
   * Phase-B F1: separate benchmark *cell* concurrency from *in-run worker* concurrency.
   *
   * The harness used to pass `--concurrency` (parallel app/seed cells, default 1) into
   * `runs.worker_concurrency`, so an agentic cell ran 26 ready steps through a single worker slot.
   * These tests pin:
   *  - defaults (agentic 6, deterministic 1) and explicit `--worker-concurrency` overrides;
   *  - cell scheduling is unchanged by the worker flag;
   *  - cell meta records both values;
   *  - the det_lead funnel counts a verdict, not a queue event.
   */

    // ---------------------------------------------------------------------------------------------
  // Parsing and defaults
  // ---------------------------------------------------------------------------------------------

  test('concurrency: agentic default is 6 workers, deterministic default is 1', () => {
    assert.equal(DEFAULT_AGENTIC_WORKER_CONCURRENCY, 6)
    assert.equal(DEFAULT_NO_LLM_WORKER_CONCURRENCY, 1)
    assert.equal(defaultWorkerConcurrency(false), 6)
    assert.equal(defaultWorkerConcurrency(true), 1)

    const agentic = parseRealisticArgs([], {})
    assert.equal(agentic.concurrency, 1, 'cell concurrency keeps its historical default')
    assert.equal(agentic.workerConcurrency, 6)

    const deterministic = parseRealisticArgs(['--no-llm'], {})
    assert.equal(deterministic.concurrency, 1)
    assert.equal(deterministic.workerConcurrency, 1)
  })

  test('concurrency: cell --concurrency never sets the in-run worker count', () => {
    const parallel = parseRealisticArgs(['--concurrency', '3'], {})
    assert.equal(parallel.concurrency, 3)
    assert.equal(parallel.workerConcurrency, 6, 'three cells x one worker each is the old bug')

    const parallelFloor = parseRealisticArgs(['--concurrency', '4', '--no-llm'], {})
    assert.equal(parallelFloor.concurrency, 4)
    assert.equal(parallelFloor.workerConcurrency, 1)
  })

  test('concurrency: explicit --worker-concurrency overrides both modes', () => {
    const agentic = parseRealisticArgs(['--worker-concurrency', '4'], {})
    assert.equal(agentic.workerConcurrency, 4)
    assert.equal(agentic.concurrency, 1)

    const deterministic = parseRealisticArgs(['--no-llm', '--worker-concurrency', '3'], {})
    assert.equal(deterministic.workerConcurrency, 3)

    const single = parseRealisticArgs(['--worker-concurrency', '1'], {})
    assert.equal(single.workerConcurrency, 1, 'an explicit 1 is preserved for control runs')
  })

  test('concurrency: --worker-concurrency is bounded by the engine ceiling', () => {
    assert.throws(() => parseRealisticArgs(['--worker-concurrency', '0'], {}), /--worker-concurrency/)
    assert.throws(() => parseRealisticArgs(['--worker-concurrency', '-2'], {}), /--worker-concurrency/)
    assert.throws(() => parseRealisticArgs(['--worker-concurrency', '1.5'], {}), /--worker-concurrency/)
    assert.throws(
      () => parseRealisticArgs(['--worker-concurrency', String(MAX_RUN_WORKER_CONCURRENCY + 1)], {}),
      new RegExp(`between 1 and ${MAX_RUN_WORKER_CONCURRENCY}`),
    )
    assert.equal(
      parseRealisticArgs(['--worker-concurrency', String(MAX_RUN_WORKER_CONCURRENCY)], {}).workerConcurrency,
      MAX_RUN_WORKER_CONCURRENCY,
    )
  })

  test('concurrency: resolveWorkerConcurrency clamps without ever returning 0', () => {
    assert.equal(resolveWorkerConcurrency(undefined), 6)
    assert.equal(resolveWorkerConcurrency(undefined, { noLlm: true }), 1)
    assert.equal(resolveWorkerConcurrency(0), 1)
    assert.equal(resolveWorkerConcurrency(99), MAX_RUN_WORKER_CONCURRENCY)
    assert.equal(resolveWorkerConcurrency(4.9), 4)
    assert.equal(runWorkerConcurrency({ workerConcurrency: 5, noLlm: false }), 5)
  })

  // ---------------------------------------------------------------------------------------------
  // Cell scheduling is untouched
  // ---------------------------------------------------------------------------------------------

  test('concurrency: worker slots do not change cell keys, cell parallelism or isolation', () => {
    const base = parseRealisticArgs(['--app', 'all', '--seeds', '1,2'], {})
    const workers = parseRealisticArgs(['--app', 'all', '--seeds', '1,2', '--worker-concurrency', '8'], {})
    assert.deepEqual(cellKeys(base), cellKeys(workers))
    assert.equal(cellKeys(workers).length, 6)
    assert.equal(base.concurrency, workers.concurrency)
    assert.equal(workers.concurrency, 1)

    // Data-dir isolation follows cell concurrency, not worker concurrency.
    assert.equal(shouldIsolateDataDir({ ...base, dataDir: '/tmp/data', concurrency: 1 }), false)
    assert.equal(shouldIsolateDataDir({ ...base, dataDir: '/tmp/data', concurrency: 2 }), true)
    assert.equal(shouldIsolateDataDir({ ...workers, dataDir: '/tmp/data', concurrency: 1 }), false)
  })

  test('concurrency: cell meta records both values independently', () => {
    const args = parseRealisticArgs(['--concurrency', '2', '--worker-concurrency', '6'], {})
    const meta = concurrencyMeta(args)
    assert.deepEqual(meta, { cellConcurrency: 2, workerConcurrency: 6 })

    const floor = concurrencyMeta(parseRealisticArgs(['--concurrency', '4', '--no-llm'], {}))
    assert.deepEqual(floor, { cellConcurrency: 4, workerConcurrency: 1 })
  })

  // ---------------------------------------------------------------------------------------------
  // Corrected det_lead funnel
  // ---------------------------------------------------------------------------------------------

  test('lead funnel: investigated counts verdicts, not queue events', () => {
    const funnel = summarizeLeadFunnel({
      events: [
        { kind: 'deterministic_engine.lead', detail: { probeClass: 'authz_matrix' } },
        { kind: 'deterministic_engine.lead', detail: { probeClass: 'authz_matrix' } },
        { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-a', stepId: 'step-a' } },
        { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-b', stepId: 'step-b' } },
      ],
      assignments: [
        { stepId: 'step-a', status: 'complete' },
        // Killed assignment: dispatched but no verdict, so it must not count as investigated.
        { stepId: 'step-b', status: 'canceled' },
      ],
    })
    assert.deepEqual(funnel, {
      emitted: 2,
      queued: 2,
      dispatched: 2,
      investigated: 1,
      source: 'events',
    })
  })

  test('lead funnel: queued-but-never-dispatched leads report zero investigation', () => {
    const funnel = summarizeLeadFunnel({
      events: [
        { kind: 'deterministic_engine.lead', detail: {} },
        { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-only', stepId: 'step-ready' } },
      ],
      assignments: [],
    })
    assert.equal(funnel.emitted, 1)
    assert.equal(funnel.queued, 1)
    assert.equal(funnel.dispatched, 0)
    assert.equal(funnel.investigated, 0, 'a queued lead is not evidence of work')
  })

  test('lead funnel: repeated queue events for one fact are counted once', () => {
    const funnel = summarizeLeadFunnel({
      events: [
        { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-a', stepId: 'step-a' } },
        { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-a', stepId: 'step-a' } },
      ],
      assignments: [{ stepId: 'step-a', status: 'complete' }],
    })
    assert.equal(funnel.queued, 1)
    assert.equal(funnel.investigated, 1)
  })

  test('lead funnel: a re-queued multi-trial upgrade step still counts its verdict', () => {
    const funnel = summarizeLeadFunnel({
      events: [
        { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-invoice', stepId: 'step-original' } },
      ],
      assignments: [
        { stepId: 'step-original', status: 'canceled' },
        { stepId: 'step-trial2', status: 'complete' },
      ],
      steps: [
        { id: 'step-original', title: 'det_lead upgrade · authz_matrix DELETE /api/invoices', dependsOnFactIds: ['fact-invoice'] },
        { id: 'step-trial2', title: 'det_lead upgrade · authz_matrix DELETE /api/invoices [trial 2]', dependsOnFactIds: ['fact-invoice'] },
      ],
    })
    assert.equal(funnel.queued, 1)
    assert.equal(funnel.dispatched, 1)
    assert.equal(funnel.investigated, 1, 'the completed trial is the verdict for the same lead fact')
  })

  test('lead funnel: broad planner steps bound to a lead fact do not fake a verdict', () => {
    const funnel = summarizeLeadFunnel({
      events: [
        { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-invoice', stepId: 'step-original' } },
      ],
      assignments: [{ stepId: 'step-broad', status: 'complete' }],
      steps: [
        { id: 'step-original', title: 'det_lead upgrade · authz_matrix DELETE /api/invoices', dependsOnFactIds: ['fact-invoice'] },
        { id: 'step-broad', title: 'Cross-persona BOLA matrix', dependsOnFactIds: ['fact-invoice'] },
      ],
    })
    assert.equal(funnel.investigated, 0)
  })
})

// Consolidated from tests/v6-phaseb-latency.test.ts.
describe('Phase-B assignment latency telemetry', () => {
  /**
   * Phase-B throughput (check-in #8 follow-up): assignment wall p50/p90, not just recall.
   *
   * The measurement at K=6 was 16 assignments, 10 complete / 6 paused, Phase B 310 s, median
   * assignment ~150 s. These tests pin the contract that turns a slot over faster without weakening
   * the funnel:
   *
   *  1. a standalone step gets a short wall cap and a tight turn budget;
   *  2. only a chain that cites upstream evidence keeps the long cap;
   *  3. the settlement nudge still fires at N-2 for every budget;
   *  4. a clean session is returned to the warm pool and reused (one container launch, three
   *     assignments), and `/tmp` is reset between assignments;
   *  5. provider-stall turns are counted (p50/p90).
   *
   * Fixtures are generic/synthetic: no benchmark/app/route/seed literals.
   */

    const origin = 'https://app.example.invalid'

  // ============================================================================
  // 1. Assignment budget: single-step cap, chain exemption
  // ============================================================================

  test('budget: a standalone step gets a 90–120 s cap and a tight turn budget', () => {
    const budget = planAssignmentBudget({
      routes: ['/api/items/:id'],
      parentEvidenceIds: [],
      dependsOnStepIds: [],
      baseMaxTurns: 25,
      baseWallClockMs: 160_000,
    })
    assert.equal(budget.kind, 'single_step')
    assert.equal(budget.maxTurns, SINGLE_STEP_ASSIGNMENT_MAX_TURNS)
    assert.ok(budget.maxTurns <= 18, `single-step turns must stay bounded (got ${budget.maxTurns})`)
    assert.equal(budget.wallClockMs, SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS)
    assert.ok(budget.wallClockMs >= 90_000, 'cap must leave room for a real proof attempt')
    assert.ok(budget.wallClockMs <= 120_000, 'cap must turn the slot over inside ~120 s')
    assert.ok(PROVIDER_STALL_TURN_MS < budget.wallClockMs)
  })

  test('budget: breadth without parent evidence is still a standalone step', () => {
    const wide = planAssignmentBudget({
      routes: ['/a', '/b', '/c', '/d', '/e'],
      parentEvidenceIds: [],
      dependsOnStepIds: [],
      baseMaxTurns: 30,
      baseWallClockMs: 160_000,
    })
    assert.equal(wide.kind, 'single_step')
    assert.equal(wide.maxTurns, SINGLE_STEP_ASSIGNMENT_MAX_TURNS)
    assert.equal(wide.wallClockMs, SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS)
  })

  test('budget: a chain with parent evidence keeps the long cap', () => {
    const chain = planAssignmentBudget({
      routes: ['/api/items/:id', '/api/items/:id/history'],
      parentEvidenceIds: ['fact-upstream'],
      dependsOnStepIds: [],
      baseMaxTurns: 25,
      baseWallClockMs: 160_000,
    })
    assert.equal(chain.kind, 'chain')
    assert.ok(chain.maxTurns >= 18, `chain turns must stay generous (got ${chain.maxTurns})`)
    assert.ok(chain.wallClockMs >= CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS)
    assert.ok(chain.wallClockMs <= CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS)
    assert.ok(chain.wallClockMs > SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS + 20_000)
    assert.ok(chain.maxTurns > SINGLE_STEP_ASSIGNMENT_MAX_TURNS)
  })

  test('budget: a step dependency also exempts a chain', () => {
    const chain = planAssignmentBudget({
      routes: [],
      parentEvidenceIds: [],
      dependsOnStepIds: ['step-parent'],
      baseMaxTurns: 25,
      baseWallClockMs: 140_000,
    })
    assert.equal(chain.kind, 'chain')
  })

  test('budget: the settlement nudge still fires at N-2 for every budget', () => {
    for (const budget of [
      planAssignmentBudget({ routes: ['/a'], parentEvidenceIds: [], dependsOnStepIds: [], baseMaxTurns: 25, baseWallClockMs: 160_000 }),
      planAssignmentBudget({ routes: ['/a'], parentEvidenceIds: ['fact-1'], dependsOnStepIds: [], baseMaxTurns: 30, baseWallClockMs: 160_000 }),
      planAssignmentBudget({ routes: ['/a'], parentEvidenceIds: [], dependsOnStepIds: [], baseMaxTurns: 8, baseWallClockMs: 60_000 }),
    ]) {
      assert.ok(budget.maxTurns >= 4)
      assert.equal(budget.settlementTurn, budget.maxTurns - 2)
    }
  })

  // ============================================================================
  // 2. Provider-stall accounting
  // ============================================================================

  test('stall: per-turn latencies expose p50/p90 and count turns over the flag threshold', () => {
    const summary = summarizeTurnLatencies([3_000, 5_000, 12_000, 45_000, 2_400])
    assert.equal(summary.samples, 5)
    assert.equal(summary.p50, 5_000)
    assert.equal(summary.p90, 45_000)
    assert.equal(summary.stallTurns, 2, 'only turns over the 10 s flag threshold are stalls')
    assert.equal(summary.stallMs, PROVIDER_STALL_TURN_MS)
    assert.deepEqual(summarizeTurnLatencies([]), { samples: 0, p50: 0, p90: 0, stallTurns: 0, stallMs: PROVIDER_STALL_TURN_MS })
  })

  test('stall: nearest-rank percentile clamps without inventing samples', () => {
    assert.equal(percentile([], 50), 0)
    assert.equal(percentile([10], 90), 10)
    assert.equal(percentile([10, 20, 30, 40], 50), 20)
    assert.equal(percentile([10, 20, 30, 40], 90), 40)
  })

  // ============================================================================
  // 3. Warm container reuse
  // ============================================================================

  function stubPoolDocker() {
    const calls: string[][] = []
    const runner: DockerRunner = async (args) => {
      calls.push(args)
      if (args[0] === 'container' && args[1] === 'create') return 'created'
      if (args[0] === 'container' && args[1] === 'inspect') return 'exited'
      return ''
    }
    const creates = () => calls.filter(call => call[0] === 'container' && call[1] === 'create').length
    return { calls, runner, creates }
  }

  test('warm pool: three assignments reuse one container (one launch, two reuses)', async () => {
    const { runner, creates } = stubPoolDocker()
    const pool = new WarmWorkerPool({
      cell: 'cell-a',
      image: 'kovo-worker:v4',
      dockerRunner: runner,
      runLabel: 'run-a',
      capacity: 1,
    })
    const signal = new AbortController().signal
    const names: string[] = []
    for (let i = 0; i < 3; i += 1) {
      const name = await pool.take(signal)
      assert.ok(name, `assignment ${i + 1} must get a container`)
      names.push(name!)
      assert.equal(await pool.release(name!), true, 'a cleanly stopped container returns to the pool')
    }
    assert.equal(creates(), 1, 'three assignments must never pay three cold creates')
    assert.equal(new Set(names).size, 1, 'the same container serves all three assignments')
    assert.equal(pool.stats.created, 1)
    assert.equal(pool.stats.reused, 2)
    assert.equal(pool.stats.returned, 3)
    await pool.close()
  })

  test('warm pool: a two-slot pool serves many assignments with two launches', async () => {
    const { runner, creates } = stubPoolDocker()
    const pool = new WarmWorkerPool({
      cell: 'cell-slots',
      image: 'kovo-worker:v4',
      dockerRunner: runner,
      runLabel: 'run-slots',
      capacity: 2,
    })
    const signal = new AbortController().signal
    for (let i = 0; i < 5; i += 1) {
      const name = await pool.take(signal)
      assert.ok(name)
      assert.equal(await pool.release(name!), true)
    }
    assert.equal(creates(), 2, 'launches must be bounded by slot count, not assignment count')
    assert.equal(pool.stats.created, 2)
    assert.equal(pool.stats.reused, 3)
    await pool.close()
  })

  test('warm pool: a container that is still running is removed, never parked', async () => {
    const calls: string[][] = []
    // Lifecycle model: the prewarmed container is `created` while idle (take() health-checks it with
    // `container inspect` before handing it out); once the session has started it, it is still
    // `running` when the assignment releases it.
    let started = false
    const runner: DockerRunner = async (args) => {
      calls.push(args)
      if (args[1] === 'create') return 'created'
      if (args[1] === 'inspect') return started ? 'running' : 'created'
      return ''
    }
    const pool = new WarmWorkerPool({ cell: 'cell-b', image: 'img', dockerRunner: runner, runLabel: 'run-b', capacity: 1 })
    const name = await pool.take(new AbortController().signal)
    assert.ok(name)
    assert.equal(calls.some(call => call[1] === 'rm'), false, 'a healthy idle container is handed out, not removed')
    started = true
    assert.equal(await pool.release(name!), false)
    assert.ok(calls.some(call => call[1] === 'rm' && call.includes(name!)), 'a non-stopped container is force-removed')
    assert.equal(pool.stats.idle, 0, 'a running container is never parked')
    assert.equal(pool.stats.returned, 0)
    await pool.close()
  })
})

// Consolidated from tests/v6-budget-split.test.ts.
describe('Phase-A / Phase-B request budget split', () => {
  /**
   * v6 Phase-B starvation fix: split the single shared request budget into a Phase-A (deterministic
   * floor) allowance and a Phase-B (agentic investigation) allowance.
   *
   * The measured failure: at K=6 the stale hardcoded 2,000-request run budget was spent by the floor
   * alone (~1,500-1,800), leaving ~10-25 requests per agentic assignment. These tests pin:
   *  - duration-scaled defaults (600 s → 6k/25k/31k, 45 min → 12k/100k/112k) and explicit overrides;
   *  - `--budget-requests` / `--max-rps` plumbing (the old 2,000 literal is gone);
   *  - phase accounting (no borrowing in either direction);
   *  - meta/summary ingestion of both budgets and their measured consumption;
   *  - the legacy single-budget path (no split options/env) is unchanged.
   */

    type PhaseInternals = {
    beginFloorRequestPhase: (run: Run) => { floorBudget: number; agentBudget: number } | null
    settleFloorRequestPhase: (runId: string, reason: string) => void
    phaseRequestRemaining: (run: Run) => number | null
    recordFloorMetrics: (runId: string, reason: string) => void
  }

  function internals(execution: Execution): PhaseInternals {
    return execution as unknown as PhaseInternals
  }

  function withSpend(storage: ReturnType<typeof makeStore>['storage'], runId: string, spentRequests: number): Run {
    storage.updateRun(runId, { spentRequests })
    return storage.run(runId)
  }

  // ---------------------------------------------------------------------------------------------
  // Duration-scaled defaults / flags / env
  // ---------------------------------------------------------------------------------------------

  test('budget split: defaults scale 600 s → 6k/25k/31k and 45 min → 12k/100k/112k', () => {
    assert.equal(DEFAULT_FLOOR_REQUEST_BUDGET, 6_000)
    assert.equal(DEFAULT_AGENT_REQUEST_BUDGET, 25_000)

    assert.deepEqual(defaultRequestBudgets(600_000), { floor: 6_000, agent: 25_000, total: 31_000 })
    assert.deepEqual(defaultRequestBudgets(2_700_000), { floor: 12_000, agent: 100_000, total: 112_000 })

    const short = parseRealisticArgs(['--max-duration-ms', '600000'], {})
    assert.equal(short.floorRequestBudget, 6_000)
    assert.equal(short.agentRequestBudget, 25_000)
    assert.equal(short.totalRequestBudget, 31_000)
    assert.equal(short.budgetUsd, 5, '600 s agentic default is $5')
    assert.equal(short.maxRps, 50, 'lab rate cap is 50 RPS by default')

    const long = parseRealisticArgs(['--max-duration-ms', '2700000'], {})
    assert.equal(long.floorRequestBudget, 12_000)
    assert.equal(long.agentRequestBudget, 100_000)
    assert.equal(long.totalRequestBudget, 112_000)
    assert.equal(long.budgetUsd, 10, '45 min default is $10')
  })

  test('budget split: explicit flags and env override the scaled defaults', () => {
    const flags = parseRealisticArgs([
      '--max-duration-ms', '600000',
      '--floor-request-budget', '900',
      '--agent-request-budget', '2400',
      '--budget-requests', '3300',
    ], {})
    assert.equal(flags.floorRequestBudget, 900)
    assert.equal(flags.agentRequestBudget, 2_400)
    assert.equal(flags.totalRequestBudget, 3_300)

    const alias = parseRealisticArgs([
      '--floor-request-budget', '900',
      '--agent-request-budget', '2400',
      '--total-request-budget', '5000',
    ], {})
    assert.equal(alias.totalRequestBudget, 5_000, '--total-request-budget stays as an alias')

    assert.throws(() => parseRealisticArgs([
      '--budget-requests', '5000', '--total-request-budget', '4000',
    ], {}), /either --budget-requests or --total-request-budget/)

    const env = parseRealisticArgs([], {
      KOVO_FLOOR_REQUEST_BUDGET: '700',
      KOVO_AGENT_REQUEST_BUDGET: '2100',
      KOVO_TOTAL_REQUEST_BUDGET: '3000',
    })
    assert.equal(env.floorRequestBudget, 700)
    assert.equal(env.agentRequestBudget, 2_100)
    assert.equal(env.totalRequestBudget, 3_000)

    const flagWins = parseRealisticArgs(['--agent-request-budget', '1500'], {
      KOVO_AGENT_REQUEST_BUDGET: '2100',
    })
    assert.equal(flagWins.agentRequestBudget, 1_500)
  })

  test('budget split: --max-rps plumbs a hard rate cap (flag > env > default)', () => {
    assert.equal(DEFAULT_MAX_RPS, 50)
    assert.equal(parseRealisticArgs([], {}).maxRps, 50)
    assert.equal(parseRealisticArgs(['--max-rps', '40'], {}).maxRps, 40)
    assert.equal(parseRealisticArgs([], { KOVO_MAX_RPS: '35' }).maxRps, 35)
    assert.equal(parseRealisticArgs(['--max-rps', '20'], { KOVO_MAX_RPS: '35' }).maxRps, 20)
    assert.throws(() => parseRealisticArgs(['--max-rps', '0'], {}), /--max-rps/)
    assert.throws(() => parseRealisticArgs(['--max-rps', '500'], {}), /--max-rps/)
  })

  test('budget split: the stale hardcoded 2,000 run budget is gone from the harness', () => {
    const source = readFileSync(new URL('../scripts/benchmark-realistic.ts', import.meta.url), 'utf8')
    assert.doesNotMatch(source, /budgetRequests:\s*2_?000\b/, 'no stale 2,000 request budget literal')
    const runBudgets = source.match(/budgetRequests:\s*args\.totalRequestBudget/g) ?? []
    assert.equal(runBudgets.length, 2, 'createRun and scope both use the configurable total')
  })

  test('budget split: invalid values fail fast', () => {
    assert.throws(() => parseRealisticArgs(['--floor-request-budget', '0'], {}), /--floor-request-budget/)
    assert.throws(() => parseRealisticArgs(['--agent-request-budget', '-1'], {}), /--agent-request-budget/)
    assert.throws(() => parseRealisticArgs(['--budget-requests', 'nope'], {}), /--budget-requests/)
    assert.throws(
      () => parseRealisticArgs([], { KOVO_TOTAL_REQUEST_BUDGET: 'nope' }),
      /--budget-requests/,
    )
  })

  test('budget split: engine resolver is opt-in (legacy path stays off without options/env)', () => {
    assert.equal(resolvePhaseRequestBudgets({}, {}), null)
    assert.deepEqual(
      resolvePhaseRequestBudgets({ floorRequestBudget: 10, agentRequestBudget: 20 }, {}),
      { floor: 10, agent: 20 },
    )
    assert.deepEqual(
      resolvePhaseRequestBudgets({}, { KOVO_AGENT_REQUEST_BUDGET: '25' }),
      { floor: DEFAULT_FLOOR_REQUEST_BUDGET, agent: 25 },
      'a single configured phase fills the other with its default',
    )
  })

  // ---------------------------------------------------------------------------------------------
  // Phase accounting: no borrowing in either direction
  // ---------------------------------------------------------------------------------------------

  test('budget split: floor exhaustion freezes Phase A and leaves Phase B its full allowance', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 31_000 })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const execution = new Execution(storage, { floorRequestBudget: 6_000, agentRequestBudget: 25_000 })
    t.after(() => execution.stop())
    const phase = internals(execution)

    phase.beginFloorRequestPhase(storage.run(runId))
    withSpend(storage, runId, 6_000)
    phase.settleFloorRequestPhase(runId, 'test')

    assert.equal(
      phase.phaseRequestRemaining(storage.run(runId)),
      25_000,
      'Phase B keeps its full allowance even though Phase A is fully exhausted',
    )
  })

  test('budget split: Phase B cannot borrow unused Phase-A allowance', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 31_000 })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const execution = new Execution(storage, { floorRequestBudget: 10_000, agentRequestBudget: 500 })
    t.after(() => execution.stop())
    const phase = internals(execution)

    phase.beginFloorRequestPhase(storage.run(runId))
    withSpend(storage, runId, 10) // floor used only 10 of its 10,000 requests
    phase.settleFloorRequestPhase(runId, 'test')
    assert.equal(phase.phaseRequestRemaining(storage.run(runId)), 500, 'agent allowance is not the leftover')

    withSpend(storage, runId, 510) // 500 agent requests are gone
    assert.equal(phase.phaseRequestRemaining(storage.run(runId)), 0)
  })

  // ---------------------------------------------------------------------------------------------
  // Legacy single-budget path
  // ---------------------------------------------------------------------------------------------

  test('budget split: legacy single-budget path reports one shared allowance', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 2_000 })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const execution = new Execution(storage)
    t.after(() => execution.stop())
    const phase = internals(execution)

    assert.equal(phase.beginFloorRequestPhase(storage.run(runId)), null, 'no split state in legacy mode')
    withSpend(storage, runId, 750)
    assert.equal(phase.phaseRequestRemaining(storage.run(runId)), 1_250, 'legacy is one shared remainder')

    phase.recordFloorMetrics(runId, 'test')
    const legacy = storage.eventsAfter(runId, 0, 500)
      .filter(event => event.kind === 'deterministic_floor.summary').at(-1)
    assert.ok(legacy)
    const detail = legacy!.detail as Record<string, unknown>
    assert.equal(detail.requestBudgetMode, 'single')
    assert.equal(detail.floorRequestBudget, null)
    assert.equal(detail.agentRequestBudget, null)
    assert.equal(detail.totalRequestBudget, 2_000)
  })

  // ---------------------------------------------------------------------------------------------
  // Ingested telemetry (meta / certify-facing shape)
  // ---------------------------------------------------------------------------------------------

  test('budget split: meta ingestion reports both budgets and measured consumption', () => {
    const events = [
      { kind: 'request_budget.phase_started', detail: { floorRequestBudget: 6_000, agentRequestBudget: 25_000 } },
      { kind: 'deterministic_engine.summary', detail: { requestsUsed: 1_500, confirmed: 9 } },
      { kind: 'request_budget.floor_settled', detail: { floorRequests: 1_640, floorBudgetExhausted: false } },
      { kind: 'request_budget.phase_ended', detail: { agentRequests: 24_995, agentBudgetExhausted: true } },
      { kind: 'request_budget.agent_exhausted', detail: { reason: 'agent_budget_exhausted', agentRequests: 25_000 } },
    ]
    const meta = summarizeRequestBudgets({
      events,
      spentRequests: 26_640,
      floorRequestBudget: 6_000,
      agentRequestBudget: 25_000,
      totalRequestBudget: 31_000,
    })
    assert.equal(meta.mode, 'split')
    assert.equal(meta.floorRequests, 1_640, 'settled measured delta wins over the engine-reported sum')
    assert.equal(meta.floorRequestBudget, 6_000)
    assert.equal(meta.agentRequests, 25_000)
    assert.equal(meta.agentRequestBudget, 25_000)
    assert.equal(meta.totalRequestBudget, 31_000)
    assert.equal(meta.totalRequests, 26_640)
    assert.equal(meta.agentBudgetExhausted, true)
    assert.equal(meta.terminationReason, 'agent_budget_exhausted')
  })

  test('budget split: wall-stopped Phase B ingests its spend from the floor settle event', () => {
    const meta = summarizeRequestBudgets({
      events: [
        { kind: 'request_budget.floor_settled', detail: { floorRequests: 1_242, spentRequestsAtSettle: 1_300 } },
      ],
      spentRequests: 2_396,
      floorRequestBudget: 6_000,
      agentRequestBudget: 25_000,
      totalRequestBudget: 31_000,
    })
    assert.equal(meta.mode, 'split')
    assert.equal(meta.floorRequests, 1_242)
    assert.equal(meta.agentRequests, 1_096, 'no phase_ended event yet, so the settle delta is used')
    assert.equal(meta.agentBudgetExhausted, false)
    assert.equal(meta.terminationReason, null)
  })

  test('budget split: legacy artifacts without phase events still ingest the engine-reported floor', () => {
    const meta = summarizeRequestBudgets({
      events: [{ kind: 'deterministic_engine.summary', detail: { requestsUsed: 1_161 } }],
      spentRequests: 1_900,
    })
    assert.equal(meta.mode, 'single')
    assert.equal(meta.floorRequests, 1_161)
    assert.equal(meta.agentRequests, null, 'legacy events cannot attribute Phase-B spend')
    assert.equal(meta.floorRequestBudget, null)
  })
})

// Consolidated from tests/v6-provenance.test.ts.
describe('provenance and advisory report contract', () => {
  /**
   * v6 provenance / advisory report contract.
   *
   * Pins the certification contract from plans/ROADMAP-v5.md check-ins #5/#6:
   *  - `findings.provenance` is one of floor | agent_only | chain_from_floor;
   *  - floor-confirmed rows are immutable and agent re-discovery is a suppressed no-op;
   *  - `confirmed` requires `verification_class = 'runtime_confirmed'` (CHECK + write assertion);
   *  - static/open-proof-gap proof persists as an advisory, never as a confirmed finding;
   *  - the product report exposes provenanceCounts and a separate advisories bucket;
   *  - legacy databases without the columns backfill defaults and remain readable.
   */

    function finding(origin: string, overrides: Partial<Finding> = {}): Finding {
    return {
      id: randomUUID(),
      origin,
      title: 'Differential proof on protected route',
      status: 'confirmed',
      severity: 'high',
      reason: 'Control vs variant differential proved an authorization boundary crossing.',
      remediation: 'Enforce ownership checks server-side.',
      evidenceIds: [randomUUID()],
      exchangeIds: [randomUUID()],
      scopeRevision: 1,
      fingerprintHash: overrides.fingerprintHash ?? randomUUID(),
      findingKind: 'multi_step_chain',
      ...overrides,
    }
  }

  /** Confirm-consistency fixture: a persisted replay spec whose diff verdict is `confirmed`. */
  function confirmingSpecId(
    storage: Store,
    run: ReturnType<Store['run']>,
    worker: ReturnType<Store['makeWorker']>,
    origin: string,
    findingId: string,
  ): string {
    return storage.createReplaySpec(run, worker, findingId, {
      version: 1, kind: 'http_chain', origin, title: 'Confirmation fixture',
    } as unknown as DeclarativeReplaySpec, [origin], {
      verifiedInline: true,
      lastVerificationDiff: { verdict: 'confirmed', controlPassed: true, stepStatuses: [], retriesRemaining: 0 },
    }).id
  }

  async function setup(t: Parameters<typeof makeStore>[0], label: string) {
    const { dir, storage } = makeStore(t, `kovo-v6-provenance-${label}-`)
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 500 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Provenance', 'Provenance test')
    const artifact = storage.addArtifact(run, worker, 'replay', 'Proof', '{}')
    return { dir, storage, runId, run, worker, asset, origin: asset.origin, artifact }
  }

  test('v6 provenance: schema columns exist with additive defaults', async t => {
    const { storage } = await setup(t, 'schema')
    const columns = storage.client.prepare('PRAGMA table_info(findings)').all() as Array<{ name: string; dflt_value: string | null; notnull: number }>
    const byName = new Map(columns.map(column => [column.name, column]))
    assert.equal(byName.get('provenance')?.dflt_value, "'agent_only'")
    assert.equal(byName.get('provenance')?.notnull, 1)
    assert.ok(byName.has('parent_finding_ids'))
    assert.equal(byName.get('verification_class')?.dflt_value, "'runtime_confirmed'")
    assert.equal(byName.get('verification_class')?.notnull, 1)
    assert.equal(
      (storage.client.prepare('PRAGMA user_version').get() as { user_version: number }).user_version,
      STORE_SCHEMA_VERSION,
    )
    assert.equal(verificationClassForFinding({ status: 'static_verified' }), 'static_advisory')
    assert.equal(verificationClassForFinding({ status: 'inconclusive' }), 'open_proof_gap')
    assert.throws(
      () => verificationClassForFinding({ status: 'confirmed', verificationTier: 'static_verified' }),
      /never as confirmed/,
    )
    assert.equal(
      verificationClassForFinding({ status: 'pending', runtimeProofGap: 'awaiting pending_oob callback' }),
      'pending_oob',
    )
  })

  test('v6 provenance: confirmed + static verification class is rejected by the store', async t => {
    const { storage, run, runId, worker, asset, origin, artifact } = await setup(t, 'reject')
    assert.throws(
      () => storage.upsertChainFinding(
        storage.run(runId),
        asset.id,
        finding(origin, { evidenceIds: [artifact.id] }),
        randomUUID(),
        [origin],
        { verificationClass: 'static_advisory' },
      ),
      /confirmed findings require verification_class='runtime_confirmed'/,
    )
    assert.equal(storage.runDetail(runId).findings.length, 0, 'rejected write must not persist')

    // The database CHECK constraint is the last line of defence for direct writers.
    const savedFinding = finding(origin, { evidenceIds: [artifact.id] })
    const saved = storage.upsertChainFinding(
      storage.run(runId), asset.id, savedFinding,
      confirmingSpecId(storage, run, worker, origin, savedFinding.id), [origin],
    )
    assert.throws(
      () => storage.client.prepare("UPDATE findings SET verification_class = 'static_advisory' WHERE id = ?").run(saved.id),
      /CHECK constraint failed/,
    )
  })

  test('v6 provenance: static proof persists as an advisory and never as confirmed', async t => {
    const { storage, runId, asset, origin, artifact } = await setup(t, 'advisory')
    const staticFinding = finding(origin, {
      title: 'Source-to-sink SSRF suspect',
      status: 'static_verified',
      severity: 'medium',
      evidenceIds: [artifact.id],
      verificationTier: 'static_verified',
    })
    storage.upsertChainFinding(storage.run(runId), asset.id, staticFinding, randomUUID(), [origin])

    const detail = storage.runDetail(runId)
    const stored = detail.findings.find(item => item.id === staticFinding.id) as (Finding & { verificationStatus?: string }) | undefined
    assert.equal(stored?.status, 'static_verified')
    assert.equal(stored?.verificationStatus, 'static_advisory')

    const reportId = storage.writeReport(storage.run(runId), true)
    const body = storage.runDetail(runId).reports.find(row => row.id === reportId)!.body as ReportBody & {
      provenanceCounts: { floor: number; agent_only: number; chain_from_floor: number }
      confirmedFindings: Finding[]
      advisories: Finding[]
    }
    assert.equal(body.confirmedFindings.length, 0)
    assert.ok(body.advisories.some(item => item.id === staticFinding.id), 'static item is in the advisory bucket')
    assert.equal(body.provenanceCounts.floor + body.provenanceCounts.agent_only + body.provenanceCounts.chain_from_floor, 0)
  })

  test('v6 provenance: floor, agent_only and chain_from_floor are counted separately', async t => {
    const { storage, runId, worker, asset, origin, artifact } = await setup(t, 'counts')
    const run = storage.run(runId)
    const specFor = (id: string) => confirmingSpecId(storage, run, worker, origin, id)

    const floorParent = finding(origin, { evidenceIds: [artifact.id], fingerprintHash: 'fp-floor' })
    storage.upsertChainFinding(
      run, asset.id, floorParent, specFor(floorParent.id), [origin],
      { provenance: 'floor', verificationClass: 'runtime_confirmed' },
    )

    const agentOnly = finding(origin, { evidenceIds: [artifact.id], fingerprintHash: 'fp-agent' })
    storage.upsertChainFinding(run, asset.id, agentOnly, specFor(agentOnly.id), [origin])

    const chain = finding(origin, {
      evidenceIds: [artifact.id],
      fingerprintHash: 'fp-chain',
      title: 'Privilege escalation from floor-confirmed primitive',
    })
    const chained = storage.upsertChainFinding(
      run, asset.id, chain, specFor(chain.id), [origin],
      { parentFindingIds: [floorParent.id] },
    )

    const counts = storage.runDetail(runId).provenanceCounts
    assert.deepEqual(
      { floor: counts.floor, agent_only: counts.agent_only, chain_from_floor: counts.chain_from_floor, incremental: counts.incremental },
      { floor: 1, agent_only: 1, chain_from_floor: 1, incremental: 2 },
    )
    assert.equal(counts.agentOnly, 1)
    assert.equal(counts.chainFromFloor, 1)
    const chainRow = storage.db.select().from(tables.findings)
      .where(eq(tables.findings.id, chained.id)).get()
    assert.equal(chainRow?.provenance, 'chain_from_floor')
    assert.deepEqual(chainRow?.parentFindingIds, [floorParent.id])
  })

  test('v6 provenance: a chain without a floor parent stays agent_only', async t => {
    const { storage, runId, worker, asset, origin, artifact } = await setup(t, 'chain-no-parent')
    const run = storage.run(runId)
    const specFor = (id: string) => confirmingSpecId(storage, run, worker, origin, id)
    const agentParent = finding(origin, { evidenceIds: [artifact.id], fingerprintHash: 'fp-agent-parent' })
    storage.upsertChainFinding(run, asset.id, agentParent, specFor(agentParent.id), [origin])

    const orphanChain = finding(origin, {
      evidenceIds: [artifact.id],
      fingerprintHash: 'fp-orphan-chain',
      title: 'Downstream chain without a floor primitive',
    })
    const saved = storage.upsertChainFinding(
      run, asset.id, orphanChain, specFor(orphanChain.id), [origin],
      { parentFindingIds: [agentParent.id] },
    )
    assert.equal((saved as Finding & { provenance?: string }).provenance, 'agent_only')

    const bogus = finding(origin, { evidenceIds: [artifact.id], fingerprintHash: 'fp-bogus', title: 'No parent exists' })
    const bogusSaved = storage.upsertChainFinding(
      run, asset.id, bogus, specFor(bogus.id), [origin],
      { parentFindingIds: [randomUUID()] },
    )
    assert.equal((bogusSaved as Finding & { provenance?: string }).provenance, 'agent_only')
  })

  test('v6 provenance: duplicate agent re-discovery of a floor finding is suppressed', async t => {
    const { storage, runId, worker, asset, origin, artifact } = await setup(t, 'floor-immutable')
    const run = storage.run(runId)
    const floorFinding = finding(origin, {
      evidenceIds: [artifact.id],
      fingerprintHash: 'fp-shared-floor',
      title: 'Floor-confirmed BOLA on invoices',
      severity: 'high',
    })
    const savedFloor = storage.upsertChainFinding(
      run, asset.id, floorFinding, confirmingSpecId(storage, run, worker, origin, floorFinding.id), [origin],
      { provenance: 'floor', verificationClass: 'runtime_confirmed' },
    )
    const before = storage.db.select().from(tables.findings).all()

    // Same canonical dedupe key, agent attribution, different id and a lower severity attempt.
    const rediscovery = finding(origin, {
      evidenceIds: [artifact.id],
      fingerprintHash: 'fp-shared-floor',
      title: 'Agent rediscovery of invoices BOLA',
      severity: 'low',
    })
    const returned = storage.upsertChainFinding(run, asset.id, rediscovery, randomUUID(), [origin])

    assert.equal(returned.id, savedFloor.id, 'returns the canonical floor row')
    const after = storage.db.select().from(tables.findings).all()
    assert.equal(after.length, before.length, 'no duplicate row is created')
    const stored = after.find(row => row.id === savedFloor.id)
    assert.equal(stored?.finding.title, 'Floor-confirmed BOLA on invoices')
    assert.equal(stored?.finding.severity, 'high')
    assert.equal(stored?.provenance, 'floor')

    // updateProposedFinding must also refuse to mutate a floor row.
    const patched = storage.updateProposedFinding(run, savedFloor.id, { finding: { status: 'dismissed' } })
    assert.equal(patched.status, 'confirmed')
    assert.equal(patched.severity, 'high')
  })

  test('v6 provenance: report counts are correct and advisories stay out of confirmed', async t => {
    const { storage, runId, worker, asset, origin, artifact } = await setup(t, 'report')
    const run = storage.run(runId)
    const specFor = (id: string) => confirmingSpecId(storage, run, worker, origin, id)
    const floor = finding(origin, { evidenceIds: [artifact.id], fingerprintHash: 'fp-r-floor' })
    storage.upsertChainFinding(run, asset.id, floor, specFor(floor.id), [origin], { provenance: 'floor' })
    const agent = finding(origin, { evidenceIds: [artifact.id], fingerprintHash: 'fp-r-agent' })
    storage.upsertChainFinding(run, asset.id, agent, specFor(agent.id), [origin])
    const chain = finding(origin, { evidenceIds: [artifact.id], fingerprintHash: 'fp-r-chain', title: 'Chained downstream impact' })
    storage.upsertChainFinding(run, asset.id, chain, specFor(chain.id), [origin], { parentFindingIds: [floor.id] })
    const advisory = finding(origin, {
      evidenceIds: [artifact.id], status: 'static_verified', verificationTier: 'static_verified', title: 'Static advisory', fingerprintHash: 'fp-r-static',
    })
    storage.upsertChainFinding(run, asset.id, advisory, randomUUID(), [origin])

    const reportId = storage.writeReport(storage.run(runId), true)
    const storedReport = storage.runDetail(runId).reports.find(row => row.id === reportId)!
    const body = storedReport.body as ReportBody & {
      provenanceCounts: { floor: number; agent_only: number; chain_from_floor: number; incremental: number }
      confirmedFindings: Finding[]
      advisories: Finding[]
    }
    assert.deepEqual(
      {
        floor: body.provenanceCounts.floor,
        agent_only: body.provenanceCounts.agent_only,
        chain_from_floor: body.provenanceCounts.chain_from_floor,
        incremental: body.provenanceCounts.incremental,
      },
      { floor: 1, agent_only: 1, chain_from_floor: 1, incremental: 2 },
    )
    assert.equal(body.confirmedFindings.length, 3)
    assert.ok(body.confirmedFindings.every(item => item.status === 'confirmed'))
    assert.ok(body.confirmedFindings.every(item => (item as Finding & { verificationStatus?: string }).verificationStatus === 'runtime_confirmed'))
    assert.equal(body.advisories.length, 1)
    assert.equal(body.advisories[0]!.id, advisory.id)
    assert.ok(!body.confirmedFindings.some(item => item.id === advisory.id), 'static advisory is excluded from confirmed')
  })

  test('v6 provenance: legacy database without provenance columns backfills and reads', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-provenance-legacy-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))

    const seeded = new Store(dir)
    const { runId } = await setupApprovedRun(seeded, { budgetRequests: 500 })
    const run = seeded.run(runId)
    const asset = run.candidates[0]!
    const origin = asset.origin
    const worker = seeded.makeWorker(run, 'investigation', asset, 'Legacy', 'Legacy')
    const artifact = seeded.addArtifact(run, worker, 'replay', 'Proof', '{}')

    const floor = finding(origin, { evidenceIds: [artifact.id], fingerprintHash: 'fp-legacy-floor' })
    const staticLegacy = finding(origin, {
      evidenceIds: [artifact.id], status: 'static_verified', verificationTier: 'static_verified',
      title: 'Legacy static', fingerprintHash: 'fp-legacy-static',
    })
    seeded.upsertChainFinding(run, asset.id, floor, confirmingSpecId(seeded, run, worker, origin, floor.id), [origin], { provenance: 'floor' })
    seeded.upsertChainFinding(run, asset.id, staticLegacy, randomUUID(), [origin])
    seeded.event(runId, 'deterministic_engine.confirmed', 'legacy floor marker', { findingId: floor.id })
    seeded.close()

    // Rebuild findings as a pre-v6 table (no provenance / verification_class columns).
    const raw = new DatabaseSync(join(dir, 'kovo.sqlite'))
    const rows = raw.prepare('SELECT * FROM findings').all() as Array<Record<string, unknown>>
    raw.exec(`
    DROP INDEX IF EXISTS findings_provenance;
    DROP INDEX IF EXISTS findings_check_case;
    DROP INDEX IF EXISTS findings_fingerprint;
    DROP TABLE findings;
    CREATE TABLE findings (
      id TEXT PRIMARY KEY NOT NULL,
      run_id TEXT NOT NULL REFERENCES runs(id),
      asset_id TEXT NOT NULL,
      goal_revision INTEGER NOT NULL,
      check_id TEXT NOT NULL DEFAULT 'hsts',
      case_id TEXT NOT NULL DEFAULT '',
      finding_kind TEXT NOT NULL DEFAULT 'baseline_check',
      replay_spec_id TEXT,
      source_origins TEXT NOT NULL,
      finding TEXT NOT NULL,
      verification_tier TEXT,
      fingerprint_hash TEXT,
      superseded_by_finding_id TEXT,
      counterevidence TEXT,
      confidence_rationale TEXT,
      severity_change_conditions TEXT,
      code_locations TEXT
    );
    PRAGMA user_version = 0;
  `)
    const insert = raw.prepare(`
    INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, replay_spec_id, source_origins, finding, verification_tier, fingerprint_hash)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `)
    const sqlValue = (value: unknown): string | number | null =>
      value === null || value === undefined ? null : (typeof value === 'number' ? value : String(value))
    for (const row of rows) {
      insert.run(
        sqlValue(row.id), sqlValue(row.run_id), sqlValue(row.asset_id), sqlValue(row.goal_revision),
        sqlValue(row.check_id), sqlValue(row.case_id), sqlValue(row.finding_kind),
        sqlValue(row.replay_spec_id), sqlValue(row.source_origins), sqlValue(row.finding),
        sqlValue(row.verification_tier), sqlValue(row.fingerprint_hash),
      )
    }
    raw.close()

    const reopened = new Store(dir)
    t.after(() => reopened.close())
    const columns = new Set((reopened.client.prepare('PRAGMA table_info(findings)').all() as Array<{ name: string }>)
      .map(row => row.name))
    assert.ok(columns.has('provenance'))
    assert.ok(columns.has('parent_finding_ids'))
    assert.ok(columns.has('verification_class'))

    const detail = reopened.runDetail(runId)
    const floorRow = detail.findings.find(item => item.id === floor.id) as (Finding & { provenance?: string }) | undefined
    const staticRow = detail.findings.find(item => item.id === staticLegacy.id) as (Finding & { verificationStatus?: string }) | undefined
    assert.equal(floorRow?.provenance, 'floor', 'legacy floor event backfills provenance')
    assert.equal(staticRow?.verificationStatus, 'static_advisory', 'legacy static rows become advisories')
    assert.equal(detail.provenanceCounts.floor, 1)
    assert.equal(detail.provenanceCounts.agent_only, 0)

    // New writes remain guarded after the additive backfill.
    assert.throws(
      () => reopened.upsertChainFinding(
        reopened.run(runId), asset.id, finding(origin, { evidenceIds: [artifact.id] }), randomUUID(), [origin],
        { verificationClass: 'static_advisory' },
      ),
      /confirmed findings require verification_class='runtime_confirmed'/,
    )
  })
})
