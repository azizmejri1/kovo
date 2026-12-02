/**
 * Move O3 + O5 Architectural Regression Tests:
 *  1. Unified pure `resolveAssignmentBudget(stepDescriptor, runPolicy)` (no silent clamp on multiStep).
 *  2. Unified typed `FrontierDispatcher` / `dispatchFrontierWave` (typed metadata, EVI wave priority,
 *     white-box priority without starving runtime/grey-box chains).
 *  4. `code_audit_suspect` conversion into Wave-1 steps & typed `ChainHop` ingestion (World Graph planner input).
 *  5. `RunOrchestrationStateStore` single-call atomic cleanup on `disposeRun` (unit + live `Execution`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS, CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS, DET_LEAD_CONCURRENT_CAP, FrontierDispatcher, FrontierWaveController, MULTI_HOP_CHAIN_DEFAULT_WALL_CLOCK_MS, MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS, MULTI_STEP_ASSIGNMENT_MAX_TURNS, MULTI_STEP_ASSIGNMENT_MIN_TURNS, RunOrchestrationStateStore, SINGLE_STEP_ASSIGNMENT_MAX_TURNS, SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS, classifyAssignmentBudgetClass, classifyDispatchLane, dispatchFrontierWave, resolveAssignmentBudget, resolveWorkerSettlementMs, type DispatchLaneStep } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { Execution } from '../src/server/execution.ts'
import type { FrontierBranch } from '../src/server/frontier-scheduler.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN_A = 'https://app-o3o5.example.invalid'
const ORIGIN_B = 'https://api-o3o5.example.invalid'

function stubBackend(): WorkerBackend {
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async verifyStaticAst(_aid, req) {
      return { verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
    },
    async openSession(): Promise<WorkerSession> {
      return {
        stage: async name => `/evidence/${name}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async req => ({ verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
        close: async () => undefined,
      }
    },
  }
}

function makeBroker(): RequestBroker {
  return new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }),
  })
}

// ============================================================================
// 1. Unified resolveAssignmentBudget (fixes live budget-override silent clamp)
// ============================================================================

test('resolveAssignmentBudget keeps full 120–180s wallClockMs for multiStep race/BOLA/cross-persona steps without silent clamp', () => {
  // Multi-step race assignment with 160s specialist wall-clock & 85s single-step cap must NOT clamp to 85s or 120s.
  const raceBudget = resolveAssignmentBudget(
    {
      title: 'Concurrent coupon redemption race burst · POST /api/v1/coupons/redeem',
      hypothesis: 'Send parallel burst requests to test double-spend conservation.',
      category: 'business-logic',
      skills: ['bola-idor-race'],
      dependsOnFactIds: [],
      dependsOnStepIds: [],
    },
    {
      baseMaxTurns: 25,
      baseWallClockMs: 160_000,
      runDurationMs: 900_000,
      singleStepWallClockMs: 85_000,
    },
  )
  assert.equal(raceBudget.budgetClass, 'multi_step')
  assert.equal(raceBudget.kind, 'chain')
  assert.equal(raceBudget.wallClockMs, 160_000, 'multiStep race budget must stay 160s, never clamped to 85s or 120s')
  assert.ok(raceBudget.wallClockMs >= CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS && raceBudget.wallClockMs <= CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS)
  assert.ok(raceBudget.maxTurns >= MULTI_STEP_ASSIGNMENT_MIN_TURNS && raceBudget.maxTurns <= MULTI_STEP_ASSIGNMENT_MAX_TURNS)
  assert.equal(raceBudget.wallClockSettlementMs, resolveWorkerSettlementMs(160_000, false))

  // Cross-persona BOLA matrix with oversized baseWallClockMs caps cleanly at CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS (240s).
  const bolaBudget = resolveAssignmentBudget(
    {
      title: 'Cross-persona BOLA/IDOR matrix · app.example · resource:invoiceId',
      hypothesis: 'Replay invoice resources across personas.',
      category: 'broken-access-control',
      skills: ['bola-idor-race', 'false-positive-elimination'],
    },
    {
      baseMaxTurns: 28,
      baseWallClockMs: CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS + 20_000,
      runDurationMs: 900_000,
      singleStepWallClockMs: 120_000,
    },
  )
  assert.equal(bolaBudget.budgetClass, 'multi_step')
  assert.equal(bolaBudget.wallClockMs, CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS)

  // Multi-hop chain scales proportionally (30% of runDurationMs, 180s..300s) with 25s / 0.82 settlement.
  const multiHopBudget = resolveAssignmentBudget(
    {
      title: 'Source audit composite chain · Outbound/SSRF -> Signing/Webhook -> Terminal Impact',
      hypothesis: '[chain_hops=4] [lane=chain] Composite workflow (4 stages)',
      skills: ['multihop-chains', 'chain-primitives'],
    },
    {
      baseMaxTurns: 30,
      baseWallClockMs: 160_000,
      runDurationMs: 1_200_000,
      singleStepWallClockMs: 85_000,
    },
  )
  assert.equal(multiHopBudget.budgetClass, 'multi_hop_chain')
  assert.equal(multiHopBudget.wallClockMs, MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS)
  assert.equal(multiHopBudget.wallClockSettlementMs, resolveWorkerSettlementMs(MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS, true))

  // Default runDurationMs yields 240s for multi_hop_chain.
  const defaultMultiHop = resolveAssignmentBudget(
    { budgetClass: 'multi_hop_chain' },
    { baseMaxTurns: 25, baseWallClockMs: 120_000 },
  )
  assert.equal(defaultMultiHop.wallClockMs, MULTI_HOP_CHAIN_DEFAULT_WALL_CLOCK_MS)

  // Standalone single-step & det_lead upgrade stay strictly capped at singleStepWallClockMs & 18 turns.
  const singleBudget = resolveAssignmentBudget(
    {
      title: 'det_lead upgrade · sqli_boolean POST /api/orders/:id',
      hypothesis: 'Reproduce and chain it into a higher-impact finding.',
      category: 'injection',
      skills: ['injection-sqli-nosqli'],
    },
    {
      baseMaxTurns: 25,
      baseWallClockMs: 160_000,
      singleStepWallClockMs: 90_000,
    },
  )
  assert.equal(classifyAssignmentBudgetClass({ title: 'det_lead upgrade · sqli_boolean POST /api/orders/:id' }), 'single_step')
  assert.equal(singleBudget.budgetClass, 'single_step')
  assert.equal(singleBudget.kind, 'single_step')
  assert.equal(singleBudget.maxTurns, SINGLE_STEP_ASSIGNMENT_MAX_TURNS)
  assert.equal(singleBudget.wallClockMs, 90_000)

  // Explicit run-level wallClockOverrideMs overrides cleanly without ad-hoc post-mutation.
  const overridden = resolveAssignmentBudget(
    { budgetClass: 'multi_step' },
    { baseMaxTurns: 25, baseWallClockMs: 160_000, wallClockOverrideMs: 42_000 },
  )
  assert.equal(overridden.wallClockMs, 42_000)
  assert.equal(overridden.wallClockSettlementMs, resolveWorkerSettlementMs(42_000, false))
  assert.equal(SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS, 120_000)
})

// ============================================================================
// 2. Unified Typed FrontierDispatcher (typed metadata, EVI, white-box + anti-starvation)
// ============================================================================

test('FrontierDispatcher honors typed routing metadata, ranks by live EVI, and prioritizes white-box without starving runtime chains', () => {
  // Typed lane bypasses regex-soup inversion (title mentions "race" and "chain", but stamped lane is business_logic).
  const typedBiz: DispatchLaneStep = {
    id: 'typed-biz',
    seq: 1,
    priority: 75,
    title: 'Investigate race chain wording on invoice quota',
    hypothesis: 'Check quantity invariant.',
    lane: 'business_logic',
    originSource: 'planner',
    sourceOrigins: [ORIGIN_A],
  }
  assert.equal(classifyDispatchLane(typedBiz), 'business_logic')

  // EVI wave ranking: FrontierWaveController branch EVI lifts high-EVI chain ahead of lower-EVI chain.
  const controller = new FrontierWaveController({ beamWidth: 8 })
  const makeBranch = (key: string, capId: string, endpoint: string, feasibilityProb: number, terminalImpactWeight: number): FrontierBranch => ({
    branchKey: key,
    depth: 3,
    verifiedHops: [{
      hopIndex: 1,
      hopReceiptId: `hr_${key}`,
      capabilityId: capId,
      kind: 'signing_material',
      surface: 'webhook',
      serviceOrigin: ORIGIN_A,
      tenantScope: 'org_a',
      actorPersona: 'member_b',
      endpoint,
      method: 'POST',
      summary: `Branch ${key}`,
    }],
    nextTarget: {
      targetSurfaceKey: `${ORIGIN_B}|http|${endpoint}`,
      surface: 'http',
      serviceOrigin: ORIGIN_B,
      endpoint,
      method: 'POST',
      hypothesisClass: 'broken-access-control',
      goalSummary: `Reach ${endpoint}`,
    },
    feasibilityProb,
    terminalImpactWeight,
    surfaceNovelty: 1.6,
    attemptsOnBranch: 0,
    consecutiveFailedAttempts: 0,
    lane: 'partial_chain',
    createdWave: 1,
    lastUpdatedWave: 1,
  })
  controller.admitBranches([
    makeBranch('low-evi', 'cap:hop_low:sig', '/api/v1/low-evi', 0.35, 5.0),
    makeBranch('high-evi', 'cap:hop_high:sig', '/api/v1/high-evi', 0.92, 9.8),
  ])

  const dispatcher = new FrontierDispatcher({ controller })
  const lowEviStep: DispatchLaneStep = {
    id: 'chain-low',
    seq: 1,
    priority: 95,
    title: 'Runtime composite chain · low branch',
    hypothesis: '[lane=chain] [cap=cap:hop_low:sig] Low EVI branch across origins',
    skills: ['multihop-chains', 'runtime-composite-chain'],
    sourceOrigins: [ORIGIN_A, ORIGIN_B],
  }
  const highEviStep: DispatchLaneStep = {
    id: 'chain-high',
    seq: 2,
    priority: 85,
    title: 'Runtime composite chain · high branch',
    hypothesis: '[lane=chain] [cap=cap:hop_high:sig] High EVI branch across origins',
    skills: ['multihop-chains', 'runtime-composite-chain'],
    sourceOrigins: [ORIGIN_A, ORIGIN_B],
  }
  const eviPlan = dispatcher.dispatch([lowEviStep, highEviStep], 2)
  assert.equal(eviPlan.ordered[0]!.id, 'chain-high', 'higher-EVI branch from FrontierWaveController must dispatch first')
  assert.equal(eviPlan.eviRankedCount, 2)
  assert.ok(eviPlan.waveSelection, 'FrontierDispatcher must invoke FrontierWaveController.selectNextWave')

  // White-box priority without starving runtime/grey-box chains when white-box steps saturate all slots.
  const wbSteps: DispatchLaneStep[] = [1, 2, 3, 4].map(i => ({
    id: `wb-${i}`,
    seq: i,
    priority: 94 - i,
    title: `Source audit verify · /v1/internal/op-${i}`,
    hypothesis: `Source-First Code Audit suspect at services/api/op-${i}.ts:${i * 10}`,
    skills: ['source-first-audit'],
    sourceOrigins: [ORIGIN_A],
    originSource: 'whitebox_code_audit',
  }))
  const runtimeChain: DispatchLaneStep = {
    id: 'rt-chain-1',
    seq: 5,
    priority: 90,
    title: 'Runtime composite chain · Producer -> Consumer -> Cross-Boundary Pivot',
    hypothesis: '[chain_hops=3] [lane=chain] [evi=7.40] api_dependency:sessionToken cross_origin_edge',
    skills: ['multihop-chains', 'runtime-composite-chain', 'api-dependency'],
    sourceOrigins: [ORIGIN_A, ORIGIN_B],
    lane: 'chain',
    originSource: 'runtime_chain',
    evi: 7.4,
    hopDepth: 3,
  }
  const genericBb: DispatchLaneStep = {
    id: 'bb-route',
    seq: 6,
    priority: 99,
    title: 'Surface investigation · /v1/generic',
    hypothesis: 'Generic black-box route probe',
    sourceOrigins: [ORIGIN_A],
  }

  const saturatedWbPlan = dispatchFrontierWave([...wbSteps, runtimeChain, genericBb], 3, {
    sourceMounted: true,
    leadCap: DET_LEAD_CONCURRENT_CAP,
  })
  assert.equal(saturatedWbPlan.ordered.length, 3)
  assert.equal(saturatedWbPlan.whiteBoxSelected, 2, 'top 2 white-box steps take priority slots')
  assert.equal(saturatedWbPlan.runtimeChainReserved, 1, '1 slot reserved so white-box backlog never starves ready runtime chain')
  assert.deepEqual(
    saturatedWbPlan.ordered.map(s => s.id),
    ['wb-1', 'wb-2', 'rt-chain-1'],
    'white-box steps lead while runtime chain avoids starvation and generic black-box waits',
  )
})

// ============================================================================
// 5. RunOrchestrationStateStore single-call cleanup (unit + live Execution)
// ============================================================================

test('RunOrchestrationStateStore.disposeRun atomically cancels timers/controllers and evicts all per-run state without touching sibling runs', async (t) => {
  const store = new RunOrchestrationStateStore()
  let timerACanceled = false
  let timerBCanceled = false
  let unsubACalled = false
  const authCtrlA = new AbortController()
  const authCtrlB = new AbortController()
  const laneCtrlA = new AbortController()

  const timersView = store.mapView('plannerTimerCancel')
  const dirtyView = store.setView('plannerDirty')
  const authView = store.mapView('runAuthInFlight')
  const laneView = store.mapView('agenticLaneJob')
  const stallTurnsView = store.mapView('providerStallTurns')
  const prePhaseView = store.prefixedMapView<boolean, 'prePhase0SeededSteps'>('prePhase0SeededSteps', ':')
  const leadsSeededView = store.prefixedSetView('programGraphLeadsSeeded', '\0')

  timersView.set('run-a', () => { timerACanceled = true })
  timersView.set('run-b', () => { timerBCanceled = true })
  dirtyView.add('run-a')
  dirtyView.add('run-b')
  authView.set('run-a', authCtrlA)
  authView.set('run-b', authCtrlB)
  laneView.set('run-a', { controller: laneCtrlA, promise: Promise.resolve(), key: 'run-a:1:1', assignmentId: 'a1' })
  stallTurnsView.set('run-a', 7)
  stallTurnsView.set('run-b', 3)
  prePhaseView.set('run-a:1:1', true)
  prePhaseView.set('run-b:1:1', true)
  leadsSeededView.add('run-a\0hyp-1')
  leadsSeededView.add('run-b\0hyp-2')
  store.ensure('run-a').runLifecycleUnsub = () => { unsubACalled = true }
  store.ensure('run-a').stepIds = new Set(['step-a1'])
  store.ensure('run-a').detLeadConsumedIds = new Set(['fact-a1'])

  const evictedSteps: string[] = []
  const evictedFacts: string[] = []
  const disposed = store.disposeRun('run-a', {
    onStepIds: ids => evictedSteps.push(...ids),
    onDetLeadConsumedIds: ids => evictedFacts.push(...ids),
  })

  assert.equal(disposed, true)
  assert.equal(timerACanceled, true, 'planner timer for run-a must be canceled')
  assert.equal(timerBCanceled, false, 'sibling run-b timer must stay untouched')
  assert.equal(authCtrlA.signal.aborted, true, 'in-flight auth controller for run-a must abort')
  assert.equal(authCtrlB.signal.aborted, false, 'sibling run-b auth controller must stay active')
  assert.equal(laneCtrlA.signal.aborted, true, 'active floor lane controller for run-a must abort')
  assert.equal(unsubACalled, true, 'run-a lifecycle unsubscribe must fire')
  assert.deepEqual(evictedSteps, ['step-a1'])
  assert.deepEqual(evictedFacts, ['fact-a1'])

  assert.equal(store.has('run-a'), false, 'run-a record must be completely deleted in one call')
  assert.equal(store.has('run-b'), true, 'sibling run-b record must remain intact')
  assert.equal(dirtyView.has('run-a'), false)
  assert.equal(stallTurnsView.get('run-a'), undefined)
  assert.equal(prePhaseView.has('run-a:1:1'), false)
  assert.equal(leadsSeededView.has('run-a\0hyp-1'), false)
  assert.equal(dirtyView.has('run-b'), true)
  assert.equal(stallTurnsView.get('run-b'), 3)
  assert.equal(prePhaseView.get('run-b:1:1'), true)
  assert.equal(leadsSeededView.has('run-b\0hyp-2'), true)

  // Live Execution.disposeRun single-call cleanup verification.
  const { storage } = makeStore(t, 'kovo-o3o5-dispose-')
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_A], tier: 2 })
  const exec = new Execution(storage, {
    broker: makeBroker(),
    backend: stubBackend(),
    deterministicSweep: false,
  })
  t.after(() => exec.stop())

  exec.runState.ensure(runId).providerStallTurns = 5
  exec.runState.ensure(runId).plannerDirty = true
  exec.frontierControllerFor(runId)
  assert.ok(exec.getRunOrchestrationState(runId), 'run orchestration state must exist while run is active')

  await exec.disposeRun(runId, { terminalState: 'canceled', reason: 'o3o5 test cleanup' })
  assert.equal(exec.getRunOrchestrationState(runId), undefined, 'Execution.disposeRun must evict RunOrchestrationState in one call')
  assert.equal(exec.runState.has(runId), false)
})
