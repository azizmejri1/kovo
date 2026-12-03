/**
 * Run orchestration and planner architecture suite.
 *
 * Consolidates former per-ticket architecture files covering the pure run FSM / effect interpreter /
 * supervisor cutover, the frontier port preview/commit planner integration, and unified assignment
 * budgets + frontier dispatch. Each former file lives in its own `describe` block with its original
 * cases and assertions unchanged.
 */

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  computeDeclarationsAstFingerprint,
  isPureReexportShim,
  loadRepoMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import type { FrontierBranch } from '../src/server/frontier-scheduler.ts'
import {
  CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS,
  CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS,
  classifyAssignmentBudgetClass,
  classifyDispatchLane,
  DET_LEAD_CONCURRENT_CAP,
  dispatchFrontierWave,
  FrontierDispatcher,
  FrontierWaveController,
  MULTI_HOP_CHAIN_DEFAULT_WALL_CLOCK_MS,
  MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS,
  MULTI_STEP_ASSIGNMENT_MAX_TURNS,
  MULTI_STEP_ASSIGNMENT_MIN_TURNS,
  resolveAssignmentBudget,
  resolveWorkerSettlementMs,
  RunOrchestrationStateStore,
  SINGLE_STEP_ASSIGNMENT_MAX_TURNS,
  SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { DispatchLaneStep } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { createAssignmentLedger, createAssignmentPipeline } from '../src/server/orchestration/assignments/index.ts'
import * as canonicalBoard from '../src/server/orchestration/frontier/exec-board.ts'
import { ExecBoardManager } from '../src/server/orchestration/frontier/exec-board.ts'
import type { ExecBoardHost } from '../src/server/orchestration/frontier/exec-board.ts'
import {
  createFrontierPort,
  DefaultFrontierPort,
  normalizeRootViolationEdgeKey,
} from '../src/server/orchestration/frontier/index.ts'
import type { FrontierRootEdgeClosureRecord } from '../src/server/orchestration/frontier/index.ts'
import * as canonicalProbePlan from '../src/server/orchestration/frontier/probe-plan.ts'
import {
  composePhaseDrivers,
  createEffectInterpreter,
  createInitialRunState,
  createRunScope,
  createRunShadowComparator,
  createRunSupervisor,
  isTerminalRunPhase,
  mapLegacyPhase,
  nextRunPhase,
  planAssignments,
  reduceRunState,
  RUN_PHASE_ORDER,
  RunSupervisorRegistry,
} from '../src/server/orchestration/index.ts'
import type {
  Effect,
  PhaseDriver,
  RunInput,
  RunState,
  ShadowDiffEvent,
  Transition,
} from '../src/server/orchestration/index.ts'
import * as canonicalMultiOrigin from '../src/server/orchestration/planner/exec-recon-multiorigin.ts'
import * as canonicalPlanner from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { StepProposal } from '../src/server/orchestration/spi.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { Run, Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/arch-w3a2-fsm-cutover.test.ts.
describe('run FSM, effect interpreter and supervisor cutover', () => {
  /**
   * W3-A2 — Wave 3 spine completion: pure FSM `reduceRunState`, `EffectInterpreter`,
   * `RunShadowComparator`, the `RunSupervisor` facade (+ shadow registry wired into `Execution`) and the
   * two D3=A ledger-tracked orchestration leaf moves. Hermetic: no Docker, network, or database.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  const MOVES = [
    { from: 'src/server/active-clock.ts', to: 'src/server/orchestration/scope/active-clock.ts', spec: './orchestration/scope/active-clock.ts' },
    { from: 'src/server/exec-exchange.ts', to: 'src/server/orchestration/exec-exchange.ts', spec: './orchestration/exec-exchange.ts' },
  ] as const

  function deepFreeze<T>(value: T): T {
    if (value && typeof value === 'object' && !Object.isFrozen(value)) {
      Object.freeze(value)
      for (const v of Object.values(value as Record<string, unknown>)) deepFreeze(v)
    } else if (value && typeof value === 'object') {
      for (const v of Object.values(value as Record<string, unknown>)) deepFreeze(v)
    }
    return value
  }

  function running(runId = 'run-1', budgets?: NonNullable<Parameters<typeof createInitialRunState>[1]>['budgets']): RunState {
    return createInitialRunState(runId, { status: 'running', ...(budgets ? { budgets } : {}) })
  }

  function fold(state: RunState, inputs: readonly RunInput[]): { state: RunState; effects: Effect[] } {
    const effects: Effect[] = []
    let s = state
    for (const input of inputs) {
      const t = reduceRunState(s, input)
      s = t.state
      effects.push(...t.effects)
    }
    return { state: s, effects }
  }

  function types(effects: readonly Effect[]): string[] {
    return effects.map(e => (e.type === 'emit' ? `emit:${e.kind}` : e.type))
  }

  function withAssignments(state: RunState, ids: readonly string[]): RunState {
    return planAssignments(state, ids.map(id => ({ id, runId: state.runId, kind: 'investigation' as const }))).state
  }

  describe('1. Shim retirement for the 2 W3-A2 moves (W4-D)', () => {
    for (const m of MOVES) {
      test(`${m.from} D3=A shim is retired and ${m.to} carries the runtime exports`, async () => {
        assert.equal(existsSync(join(REPO_ROOT, m.from)), false, `${m.from}: D3=A shim must be deleted after W4-D`)
        assert.notEqual(readFileSync(join(REPO_ROOT, m.to), 'utf8'), `export * from '${m.spec}'\n`)
        const canonical = await import(join(REPO_ROOT, m.to)) as Record<string, unknown>
        assert.ok(Object.keys(canonical).length > 0)
      })
    }
  })

  describe('2. Scoped W3-A2 move-ledger entries', () => {
    test('exactly the active-clock + exec-exchange W3 moves, fingerprinted, resolvable, shim-expiring at W4-D', () => {
      const ledger = loadRepoMoveLedger(REPO_ROOT)
      const targets = new Set<string>(MOVES.map(m => m.to))
      const mine = ledger.moves.filter(m => targets.has(m.to))
      assert.deepEqual(mine.map(m => `${m.from}->${m.to}`).sort(), MOVES.map(m => `${m.from}->${m.to}`).sort())
      for (const m of mine) {
        assert.equal(m.wave, 'W3')
        assert.equal(m.kind, 'move')
        assert.equal(m.shimExpiresWave, 'W4-D')
        assert.equal(resolveCanonicalPath(m.from, ledger), m.to)
        assert.equal(m.astFingerprint?.length, 64)
        assert.equal(computeDeclarationsAstFingerprint(join(REPO_ROOT, m.to), m.symbols), m.astFingerprint)
      }
      const validation = validateLedgerEntries(REPO_ROOT, { ...ledger, moves: mine })
      assert.equal(validation.errors.length, 0, validation.errors.join('\n'))
    })
  })

  describe('3. reduceRunState purity & determinism', () => {
    const script: RunInput[] = [
      { type: 'operator', command: { type: 'resume' } },
      { type: 'phase_complete', phase: 'recon' },
      { type: 'operator', command: { type: 'update_goal', goal: 'g2' } },
      { type: 'verdict', verdict: { candidateId: 'c1', confirmed: true, rootViolationKey: 'edge-a', findingId: 'f1' } },
      { type: 'tick', nowMs: 5 },
      { type: 'operator', command: { type: 'pause' } },
    ]

    test('same (state, input) yields deep-equal { state, effects } and never mutates a deep-frozen input', () => {
      let s = deepFreeze(withAssignments(running(), ['a1']))
      for (const input of [...script, { type: 'assignment_settled', assignmentId: 'a1', outcome: { assignmentId: 'a1', kind: 'investigation', status: 'completed' } } as RunInput]) {
        const snapshot = JSON.stringify(s)
        const a = reduceRunState(s, deepFreeze(input))
        const b = reduceRunState(s, input)
        assert.deepEqual(a, b)
        assert.equal(JSON.stringify(s), snapshot, `input state mutated by ${input.type}`)
        assert.ok(Object.isFrozen(a.state) && Object.isFrozen(a.effects))
        s = deepFreeze(a.state)
      }
    })

    test('refused inputs return the same state object and zero effects', () => {
      const s = running()
      const t = reduceRunState(s, { type: 'operator', command: { type: 'resume' } })
      assert.equal(t.state, s)
      assert.equal(t.effects.length, 0)
      assert.equal(reduceRunState(s, { type: 'phase_complete', phase: 'planning' }).state, s, 'out-of-order phase completion ignored')
    })

    test('phase table helpers', () => {
      assert.deepEqual([...RUN_PHASE_ORDER], ['recon', 'deterministic', 'planning', 'investigation', 'verification', 'reporting', 'completed'])
      assert.equal(nextRunPhase('reporting'), 'completed')
      assert.equal(nextRunPhase('completed'), null)
      assert.equal(nextRunPhase('failed'), null)
      assert.ok(isTerminalRunPhase('cancelled') && !isTerminalRunPhase('verification'))
    })
  })

  describe('4. Deterministic phase progression', () => {
    test('recon -> deterministic -> planning -> investigation -> verification -> reporting -> completed', () => {
      let s = running()
      const seen: string[] = [s.phase]
      const completionEffects: Effect[] = []
      while (!isTerminalRunPhase(s.phase)) {
        const t = reduceRunState(s, { type: 'phase_complete', phase: s.phase })
        assert.notEqual(t.state.phase, s.phase)
        s = t.state
        seen.push(s.phase)
        if (s.phase === 'completed') completionEffects.push(...t.effects)
        else assert.deepEqual(types(t.effects), ['persist', 'emit:phase.entered'])
      }
      assert.deepEqual(seen, [...RUN_PHASE_ORDER])
      assert.equal(s.status, 'complete')
      assert.deepEqual(types(completionEffects), ['persist', 'emit:run.completed', 'dispose'])
      assert.equal(reduceRunState(s, { type: 'phase_complete', phase: 'completed' }).state, s)
    })

    test('forward skips via nextPhase; backwards / stale completions are ignored; nextPhase failed terminates', () => {
      const s = running()
      const skipped = reduceRunState(s, { type: 'phase_complete', phase: 'recon', nextPhase: 'investigation' }).state
      assert.equal(skipped.phase, 'investigation')
      assert.equal(reduceRunState(skipped, { type: 'phase_complete', phase: 'investigation', nextPhase: 'planning' }).state, skipped)
      assert.equal(reduceRunState(skipped, { type: 'phase_complete', phase: 'recon' }).state, skipped)
      const failed = reduceRunState(skipped, { type: 'phase_complete', phase: 'investigation', nextPhase: 'failed' })
      assert.equal(failed.state.phase, 'failed')
      assert.equal(failed.state.status, 'failed')
      assert.deepEqual(types(failed.effects), ['persist', 'emit:run.failed', 'dispose'])
    })
  })

  describe('5. kill_switch and operator cancel', () => {
    for (const input of [
      { type: 'kill_switch', reason: 'tenant kill switch' },
      { type: 'operator', command: { type: 'cancel', reason: 'operator cancel' } },
    ] as RunInput[]) {
      test(`${input.type} -> terminal cancelled with dispose + emit, refusing later transitions`, () => {
        const s = withAssignments(running(), ['a1', 'a2'])
        assert.equal(s.frontier.inFlight, 2)
        const t = reduceRunState(s, input)
        assert.equal(t.state.phase, 'cancelled')
        assert.equal(t.state.status, 'stopped')
        assert.equal(t.state.frontier.inFlight, 0)
        assert.ok(Object.values(t.state.assignments).every(a => a.status === 'cancelled'))
        const dispose = t.effects.find(e => e.type === 'dispose')
        const emit = t.effects.find(e => e.type === 'emit')
        assert.ok(dispose && dispose.type === 'dispose' && dispose.reason.length > 0)
        assert.ok(emit && emit.type === 'emit' && emit.kind === (input.type === 'kill_switch' ? 'run.kill_switch' : 'run.cancelled'))
        assert.equal(t.effects.at(-1)?.type, 'dispose', 'dispose is the last effect')
        for (const later of [
          { type: 'operator', command: { type: 'resume' } },
          { type: 'phase_complete', phase: 'cancelled' },
          { type: 'tick', nowMs: 1 },
          { type: 'kill_switch', reason: 'again' },
          { type: 'assignment_settled', assignmentId: 'a1', outcome: { assignmentId: 'a1', kind: 'investigation', status: 'completed' } },
        ] as RunInput[]) {
          const r = reduceRunState(t.state, later)
          assert.equal(r.state, t.state)
          assert.equal(r.effects.length, 0)
        }
        assert.equal(planAssignments(t.state, [{ id: 'a3', runId: 'run-1', kind: 'investigation' }]).state, t.state)
      })
    }
  })

  describe('6. Budgets, wall-clock and stale revisions', () => {
    test('assignment settlement accrues budgets and pauses the run once a cap is hit', () => {
      const s = withAssignments(running('run-1', { maxRequests: 10 }), ['a1', 'a2'])
      const first = reduceRunState(s, { type: 'assignment_settled', assignmentId: 'a1', outcome: { assignmentId: 'a1', kind: 'investigation', status: 'completed', metrics: { requests: 4, costUsd: 0.5, turns: 2 } } })
      assert.equal(first.state.budgets.usedRequests, 4)
      assert.equal(first.state.budgets.spentUsd, 0.5)
      assert.equal(first.state.status, 'running')
      assert.equal(first.state.frontier.inFlight, 1)
      assert.equal(first.state.frontier.completed, 1)
      const second = reduceRunState(first.state, { type: 'assignment_settled', assignmentId: 'a2', outcome: { assignmentId: 'a2', kind: 'investigation', status: 'completed', metrics: { requests: 6 } } })
      assert.equal(second.state.budgets.exhausted, true)
      assert.equal(second.state.status, 'budget_paused')
      assert.ok(types(second.effects).includes('emit:run.budget_exhausted'))
      assert.equal(reduceRunState(second.state, { type: 'operator', command: { type: 'resume' } }).state, second.state, 'exhausted runs cannot resume')
      const raised = reduceRunState(second.state, { type: 'operator', command: { type: 'raise_budget', maxRequests: 100 } }).state
      assert.equal(raised.budgets.exhausted, false)
      assert.equal(reduceRunState(raised, { type: 'operator', command: { type: 'resume' } }).state.status, 'running')
    })

    test('tick: cap exhaustion pauses; reaching the wall-clock deadline completes + disposes', () => {
      const capped = running('run-1', { maxTurns: 3, usedTurns: 3 })
      const paused = reduceRunState(capped, { type: 'tick', nowMs: 0 })
      assert.equal(paused.state.status, 'budget_paused')
      assert.ok(types(paused.effects).includes('emit:run.budget_exhausted'))

      const s = running()
      const early = reduceRunState(s, { type: 'tick', nowMs: 1_000 }, { deadlineAtMs: 5_000 })
      assert.equal(early.state.budgets.remainingMs, 4_000)
      assert.equal(early.effects.length, 0)
      assert.equal(reduceRunState(early.state, { type: 'tick', nowMs: 1_000 }, { deadlineAtMs: 5_000 }).state, early.state)
      assert.equal(reduceRunState(s, { type: 'tick', nowMs: 1 }).state, s, 'no deadline: tick is a no-op')
      const late = reduceRunState(early.state, { type: 'tick', nowMs: 6_000 }, { deadlineAtMs: 5_000 })
      assert.equal(late.state.phase, 'completed')
      assert.equal(late.state.budgets.remainingMs, 0)
      assert.deepEqual(types(late.effects), ['persist', 'emit:run.wall_clock_exhausted', 'dispose'])
    })

    test('stale goal revision settles the assignment but drops its verify candidates; unknown ids are stale no-ops', () => {
      const s = withAssignments(running(), ['a1', 'a2'])
      const bumped = reduceRunState(s, { type: 'operator', command: { type: 'update_goal', goal: 'new goal' } }).state
      assert.equal(bumped.revision.goal, 1)
      const candidate = { id: 'c1', vulnClass: 'sqli_boolean', target: 'GET /x' }
      const stale = reduceRunState(bumped, { type: 'assignment_settled', assignmentId: 'a1', outcome: { assignmentId: 'a1', kind: 'investigation', status: 'completed', verifyCandidates: [candidate], metrics: { goalRevision: 0 } } })
      assert.equal(stale.state.assignments.a1?.status, 'completed')
      assert.ok(types(stale.effects).includes('emit:assignment.stale_revision'))
      assert.ok(!stale.effects.some(e => e.type === 'verify'))
      const fresh = reduceRunState(stale.state, { type: 'assignment_settled', assignmentId: 'a2', outcome: { assignmentId: 'a2', kind: 'investigation', status: 'completed', verifyCandidates: [candidate], metrics: { goalRevision: 1 } } })
      assert.deepEqual(fresh.effects.filter(e => e.type === 'verify'), [{ type: 'verify', candidate }])
      const unknown = reduceRunState(fresh.state, { type: 'assignment_settled', assignmentId: 'a1', outcome: { assignmentId: 'a1', kind: 'investigation', status: 'completed' } })
      assert.equal(unknown.state, fresh.state)
      assert.deepEqual(types(unknown.effects), ['emit:assignment.stale'])
    })

    test('confirmed verdicts close root-violation edges once (Primitive 2) and bump the frontier revision', () => {
      const { state, effects } = fold(running(), [
        { type: 'verdict', verdict: { candidateId: 'c1', confirmed: true, rootViolationKey: 'edge-a' } },
        { type: 'verdict', verdict: { candidateId: 'c2', confirmed: true, rootViolationKey: 'edge-a' } },
        { type: 'verdict', verdict: { candidateId: 'c3', confirmed: false, rootViolationKey: 'edge-b' } },
      ])
      assert.deepEqual([...state.frontier.closedRootEdges], ['edge-a'])
      assert.equal(state.frontier.revision, 1)
      assert.deepEqual(types(effects), ['persist', 'emit:verdict.confirmed', 'persist', 'emit:verdict.confirmed', 'persist', 'emit:verdict.rejected'])
    })
  })

  describe('7. composePhaseDrivers', () => {
    test('enter/on/next compose purely and auto-advance through driver-completed phases', () => {
      const marker = (kind: string): Effect => ({ type: 'emit', kind, message: kind })
      const drivers: PhaseDriver[] = [
        { phase: 'recon', enter: s => ({ state: s, effects: [marker('recon.enter')] }), on: s => ({ state: s, effects: [marker('recon.on')] }), next: () => 'planning' },
        { phase: 'planning', enter: s => ({ state: s, effects: [marker('planning.enter')] }), on: s => ({ state: s, effects: [] }), next: () => null },
      ]
      const reducer = composePhaseDrivers(drivers)
      const s = deepFreeze(running())
      const a = reducer(s, { type: 'tick', nowMs: 1 })
      const b = reducer(s, { type: 'tick', nowMs: 1 })
      assert.deepEqual(a, b)
      assert.equal(a.state.phase, 'planning')
      assert.deepEqual(types(a.effects), ['emit:recon.on', 'persist', 'emit:phase.entered', 'emit:planning.enter'])
    })
  })

  describe('8. EffectInterpreter', () => {
    function fakeTimers() {
      const armed = new Map<number, () => void>()
      let next = 0
      return {
        armed,
        setTimer: (fn: () => void) => { next += 1; armed.set(next, fn); return next },
        clearTimer: (h: unknown) => { armed.delete(h as number) },
      }
    }

    test('executes all 6 effect variants through injected ports, in order, isolating port failures', async () => {
      const scope = createRunScope('run-1')
      const calls: string[] = []
      const timers = fakeTimers()
      const errors: string[] = []
      const interpreter = createEffectInterpreter({
        scope,
        ...timers,
        onError: (_e, err) => errors.push(err),
        ports: {
          dispatch: plan => { calls.push(`dispatch:${plan.id}`) },
          verify: c => { calls.push(`verify:${c.id}`); return { candidateId: c.id, confirmed: true } },
          persist: entity => { calls.push(`persist:${entity}`); if (entity === 'boom') throw new Error('persist failed') },
          emit: kind => { calls.push(`emit:${kind}`) },
          onTimer: key => { calls.push(`timer:${key}`) },
          dispose: reason => { calls.push(`dispose:${reason}`) },
        },
      })
      const report = await interpreter.interpret([
        { type: 'dispatch', plan: { id: 'p1', runId: 'run-1', kind: 'investigation' } },
        { type: 'verify', candidate: { id: 'c1', vulnClass: 'xss_reflected', target: 'GET /' } },
        { type: 'persist', entity: 'run', payload: {} },
        { type: 'persist', entity: 'boom', payload: {} },
        { type: 'emit', kind: 'k', message: 'm' },
        { type: 'timer', key: 't1', delayMs: 10, action: 'set' },
        { type: 'timer', key: 't2', delayMs: 10, action: 'set' },
        { type: 'timer', key: 't2', delayMs: 0, action: 'cancel' },
      ])
      assert.deepEqual(calls, ['dispatch:p1', 'verify:c1', 'persist:run', 'persist:boom', 'emit:k'])
      assert.equal(report.executed, 7)
      assert.equal(report.failed, 1)
      assert.deepEqual(errors, ['persist failed'])
      assert.deepEqual(report.results[1]?.value, { candidateId: 'c1', confirmed: true })
      assert.deepEqual(interpreter.activeTimers(), ['t1'])
      for (const [handle, fn] of [...timers.armed]) { timers.armed.delete(handle); fn() }
      await new Promise(r => setImmediate(r))
      assert.ok(calls.includes('timer:t1'))
      assert.deepEqual(interpreter.activeTimers(), [])

      await interpreter.execute({ type: 'timer', key: 't3', delayMs: 10, action: 'set' })
      const disposed = await interpreter.execute({ type: 'dispose', reason: 'done' })
      assert.equal(disposed.status, 'executed')
      assert.equal(scope.disposed, true)
      assert.ok(calls.includes('dispose:done'))
      assert.deepEqual(interpreter.activeTimers(), [], 'scope disposal cancels armed timers')
      assert.equal(timers.armed.size, 0, 'no leaked timer handles')
    })

    test('after RunScope.dispose(): work effects are skipped, terminal emit/dispose still run', async () => {
      const scope = createRunScope('run-2')
      const calls: string[] = []
      const timers = fakeTimers()
      const interpreter = createEffectInterpreter({
        scope,
        ...timers,
        ports: { dispatch: () => { calls.push('dispatch') }, persist: () => { calls.push('persist') }, emit: k => { calls.push(`emit:${k}`) } },
      })
      await interpreter.execute({ type: 'timer', key: 'late', delayMs: 5, action: 'set' })
      await scope.dispose('kill')
      assert.equal(timers.armed.size, 0)
      const report = await interpreter.interpret([
        { type: 'dispatch', plan: { id: 'p', runId: 'run-2', kind: 'investigation' } },
        { type: 'persist', entity: 'run', payload: {} },
        { type: 'timer', key: 'again', delayMs: 5, action: 'set' },
        { type: 'emit', kind: 'run.cancelled', message: 'bye' },
        { type: 'dispose', reason: 'kill' },
      ])
      assert.deepEqual(report.results.map(r => r.status), ['skipped_disposed', 'skipped_disposed', 'skipped_disposed', 'executed', 'executed'])
      assert.deepEqual(calls, ['emit:run.cancelled'])
      assert.equal(timers.armed.size, 0)
      assert.equal(scope.lateWriteAfterDisposeCount, 0)
    })
  })

  describe('9. RunShadowComparator', () => {
    test('stays silent while legacy transitions align with the FSM', () => {
      const diffs: ShadowDiffEvent[] = []
      const cmp = createRunShadowComparator({ runId: 'r', onDiff: d => diffs.push(d) })
      const job = (id: string) => ({ assignment: { id, runId: 'r', phase: 'investigation' } })
      const other = { assignment: { id: 'x', runId: 'someone-else' } }
      cmp.observe({ phase: 'discovery', status: 'running' })
      cmp.observe({ phase: 'threat_model', status: 'running', active: [] })
      cmp.observe({ phase: 'investigation', status: 'running', active: [job('a1'), job('a2'), other] })
      cmp.observe({ phase: 'investigation', status: 'paused', active: [job('a2')] })
      cmp.observe({ phase: 'investigation', status: 'running', active: [] })
      cmp.verdict({ replaySpecId: 's1', status: 'confirmed', rootViolationKey: 'edge', findingId: null })
      cmp.observe({ phase: 'verification', status: 'running', active: [] })
      cmp.observe({ phase: 'complete', status: 'complete', active: [] })
      assert.deepEqual(diffs, [])
      assert.equal(cmp.getState().phase, 'completed')
      assert.equal(cmp.getState().frontier.completed, 2)
      assert.deepEqual([...cmp.getState().frontier.closedRootEdges], ['edge'])
      assert.equal(cmp.getStats().diffs, 0)
      assert.equal(mapLegacyPhase('consent'), 'recon')
      assert.equal(mapLegacyPhase('nonsense'), null)
    })

    test('detects phase, status and in-flight divergence as structured, de-duplicated shadow_diff events', () => {
      const diffs: ShadowDiffEvent[] = []
      const cmp = createRunShadowComparator({ runId: 'r', onDiff: d => diffs.push(d) })
      cmp.observe({ phase: 'verification', status: 'running' }, 'wake')
      const back = cmp.observe({ phase: 'investigation', status: 'running' }, 'wake')
      assert.equal(back.length, 1)
      assert.deepEqual({ ...back[0] }, { type: 'shadow_diff', runId: 'r', seq: 1, field: 'phase', legacy: 'investigation', shadow: 'verification', source: 'wake' })
      assert.equal(cmp.observe({ phase: 'investigation', status: 'running' }).length, 0, 'repeat divergence is suppressed')
      assert.equal(cmp.getStats().suppressedDuplicates, 1)
      cmp.observe({ phase: 'verification', status: 'running' })

      cmp.apply({ type: 'kill_switch', reason: 'tenant' })
      const after = cmp.observe({ phase: 'verification', status: 'running', active: [{ assignment: { id: 'zombie', runId: 'r' } }] }, 'terminal')
      assert.deepEqual(after.map(d => `${d.field}:${d.legacy}/${d.shadow}`).sort(), ['in_flight:1/0', 'phase:verification/cancelled', 'status:running/stopped'])
      assert.equal(diffs.length, 4)
      assert.equal(cmp.getDiffs().length, 4)
      assert.equal(cmp.getStats().diffs, 4)
    })

    test('never throws: callback, observer and reducer failures are counted, not propagated', () => {
      const cmp = createRunShadowComparator({
        runId: 'r',
        onDiff: () => { throw new Error('sink down') },
        onTransition: () => { throw new Error('observer down') },
      })
      cmp.observe({ phase: 'verification', status: 'running' })
      assert.doesNotThrow(() => cmp.observe({ phase: 'investigation', status: 'running' }))
      assert.equal(cmp.getStats().callbackErrors >= 2, true)
      const broken = createRunShadowComparator({ runId: 'r', reducer: () => { throw new Error('bug') } })
      assert.equal(broken.apply({ type: 'tick', nowMs: 1 }), null)
      assert.doesNotThrow(() => broken.observe({ phase: 'investigation', status: 'running' }))
      assert.ok(broken.getStats().reducerErrors >= 2)
    })
  })

  describe('10. RunSupervisor', () => {
    test('end-to-end recon -> completed coordinating FrontierPort + AssignmentPipeline, closing the confirmed root edge', async () => {
      const frontier = createFrontierPort()
      const ledger = createAssignmentLedger()
      const ran: string[] = []
      const pipeline = createAssignmentPipeline({
        ledger,
        runners: {
          investigation: {
            kind: 'investigation',
            async run(a) {
              ran.push(a.id)
              return { assignmentId: a.id, kind: 'investigation', status: 'completed', verifyCandidates: [{ id: `cand-${a.id}`, vulnClass: 'idor', target: a.plan.target ?? '', rootViolationKey: 'edge-1' }], metrics: { requests: 2 } }
            },
          },
        },
      })
      const verified: string[] = []
      const emitted: string[] = []
      const sup = createRunSupervisor({
        runId: 'run-e2e',
        frontier,
        pipeline,
        ports: {
          emit: kind => { emitted.push(kind) },
          verify: c => { verified.push(c.id); return { candidateId: c.id, confirmed: true, rootViolationKey: c.rootViolationKey, findingId: `f-${c.id}` } },
        },
      })
      const proposals = (ids: string[]): StepProposal[] => ids.map(id => ({ id, sourceId: 'test', kind: 'investigation', target: `/api/${id}`, priority: 1, rootViolationKey: 'edge-1' }))
      const final = await sup.runToCompletion(phase => (phase === 'investigation' ? proposals(['s1', 's2']) : []))
      assert.equal(final.phase, 'completed')
      assert.equal(final.status, 'complete')
      assert.deepEqual(ran.sort(), ['s1', 's2'])
      assert.deepEqual(verified.sort(), ['cand-s1', 'cand-s2'])
      assert.equal(final.frontier.inFlight, 0)
      assert.equal(final.frontier.completed, 2)
      assert.equal(final.budgets.usedRequests, 4)
      assert.deepEqual([...final.frontier.closedRootEdges], ['edge-1'])
      assert.equal(frontier.isRootViolationEdgeClosed('edge-1'), true)
      assert.equal(ledger.inFlight('run-e2e').length, 0)
      assert.ok(emitted.includes('run.completed'))
      assert.equal(sup.getScope().disposed, true, 'completion disposes the RunScope')
      const phases = sup.getSteps().map(s => s.transition.state.phase)
      assert.deepEqual([...new Set(phases)], ['recon', 'deterministic', 'planning', 'investigation', 'verification', 'reporting', 'completed'])
      const resubmit = await sup.submitProposals(proposals(['s3']))
      assert.equal(resubmit.committed.length, 0, 'terminal runs accept no new work')
    })

    test('early kill_switch tears down via RunScope.dispose() and refuses further transitions', async () => {
      const sup = createRunSupervisor({ runId: 'run-k' })
      await sup.dispatch({ type: 'operator', command: { type: 'resume' } })
      await sup.dispatch({ type: 'phase_complete', phase: 'recon' })
      const t: Transition = await sup.dispatch({ type: 'kill_switch', reason: 'operator kill switch' })
      assert.equal(t.state.phase, 'cancelled')
      assert.ok(t.effects.some(e => e.type === 'dispose'))
      assert.equal(sup.getScope().disposed, true)
      assert.equal(sup.getScope().signal.aborted, true)
      const before = sup.getState()
      await sup.dispatch({ type: 'phase_complete', phase: 'cancelled' })
      assert.equal(sup.getState(), before)
    })

    test('RunSupervisorRegistry (Execution shadow host) mirrors legacy runs, never throws, and disposes per run', async () => {
      const diffs: ShadowDiffEvent[] = []
      const reg = new RunSupervisorRegistry({ onDiff: d => diffs.push(d), maxRuns: 2 })
      reg.observe({ id: 'r1', phase: 'investigation', status: 'running' }, [{ assignment: { id: 'a', runId: 'r1' } }])
      reg.verdict('r1', { replaySpecId: 'spec', status: 'confirmed', rootViolationKey: 'k' })
      assert.equal(reg.get('r1')?.getState().frontier.inFlight, 1)
      assert.equal(reg.get('r1')?.mode, 'shadow')
      reg.terminate('r1', 'canceled', 'kill switch tripped')
      assert.equal(reg.get('r1')?.getState().phase, 'cancelled')
      reg.observe({ id: 'r1', phase: 'investigation', status: 'running' }, [])
      assert.deepEqual(diffs.map(d => d.field).sort(), ['phase', 'status'])
      const scope = reg.get('r1')!.getScope()
      await new Promise(r => setImmediate(r))
      assert.equal(scope.disposed, true, 'terminal shadow transition disposes the shadow scope')
      reg.dispose('r1')
      assert.equal(reg.get('r1'), undefined)
      reg.observe({ id: 'r2', phase: 'review', status: 'waiting' })
      reg.observe({ id: 'r3', phase: 'review', status: 'waiting' })
      reg.observe({ id: 'r4', phase: 'review', status: 'waiting' })
      assert.equal(reg.size, 2, 'bounded by maxRuns')
      const throwing = new RunSupervisorRegistry({ onDiff: () => { throw new Error('trace down') } })
      throwing.observe({ id: 'z', phase: 'verification', status: 'running' })
      assert.doesNotThrow(() => throwing.observe({ id: 'z', phase: 'investigation', status: 'running' }))
      assert.equal(reg.failureCount, 0)
    })
  })
})

// Consolidated from tests/arch-w3b-planner-frontier.test.ts.
describe('frontier port preview/commit and planner frontier', () => {
  /**
   * W3-B — `FrontierPort` preview/commit with
   * Universal Precision Primitive 2 (root-violation edge closure), the `ExecBoardManager` frontier
   * integration, and ledger/shim parity for the four W3-B moves.
   *
   * Hermetic: no store, no network, no Docker, no model calls.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const LEDGER = loadRepoMoveLedger(REPO_ROOT)

  const W3B_MOVES: ReadonlyArray<readonly [from: string, to: string]> = [
    ['src/server/exec-recon-planner.ts', 'src/server/orchestration/planner/exec-recon-planner.ts'],
    ['src/server/exec-recon-multiorigin.ts', 'src/server/orchestration/planner/exec-recon-multiorigin.ts'],
    ['src/server/exec-board.ts', 'src/server/orchestration/frontier/exec-board.ts'],
    ['src/server/probe-plan.ts', 'src/server/orchestration/frontier/probe-plan.ts'],
  ]

  function proposal(id: string, extra: Partial<StepProposal> = {}): StepProposal {
    return { id, sourceId: 'test', kind: 'investigation', target: `/t/${id}`, priority: 1, ...extra }
  }

  // ---------------------------------------------------------------------------------------------
  // 1. Move ledger + D3=A shims
  // ---------------------------------------------------------------------------------------------

  test('W3-B move ledger: four W3 planner/frontier moves with valid fingerprints, validated against the tree', () => {
    const entries = LEDGER.moves.filter(m => m.wave === 'W3'
      && (m.to.startsWith('src/server/orchestration/planner/') || m.to.startsWith('src/server/orchestration/frontier/')))
    assert.deepEqual(entries.map(e => [e.from, e.to]), W3B_MOVES.map(([f, t]) => [f, t]))
    for (const e of entries) {
      assert.equal(e.kind, 'move')
      assert.equal(e.shimExpiresWave, 'W4-D')
      assert.ok(typeof e.astFingerprint === 'string' && /^[0-9a-f]{64}$/.test(e.astFingerprint), e.from)
      assert.equal(e.astFingerprint, computeDeclarationsAstFingerprint(join(REPO_ROOT, e.to)), `fingerprint drift for ${e.to}`)
      assert.equal(resolveCanonicalPath(e.from, LEDGER), e.to)
    }
    const result = validateLedgerEntries(REPO_ROOT, LEDGER, { currentWave: 'W3' })
    assert.deepEqual(result.errors, [])
    assert.equal(result.ok, true)
  })

  test('W3-B legacy D3=A shims are retired (W4-D); canonical modules carry the runtime bindings', () => {
    for (const [from, to] of W3B_MOVES) {
      assert.equal(existsSync(join(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
      assert.equal(isPureReexportShim(join(REPO_ROOT, to)), false, `${to} must be the real module`)
    }
    for (const canonical of [canonicalPlanner, canonicalMultiOrigin, canonicalBoard, canonicalProbePlan] as ReadonlyArray<Record<string, unknown>>) {
      assert.ok(Object.keys(canonical).length > 0)
    }
  })

  // ---------------------------------------------------------------------------------------------
  // 2. FrontierPort.preview() purity, dedupe, in-flight, caps
  // ---------------------------------------------------------------------------------------------

  test('FrontierPort.preview is pure: identical inputs give deep-equal previews with zero state mutation', () => {
    const port = createFrontierPort({ inFlightIds: ['busy'], maxAccepted: 2 })
    port.closeRootViolationEdge('edge:root', 'finding-1')
    const revision = port.getRevision()
    const closedBefore = port.getClosedRootViolationEdges()
    const batch = [proposal('a'), proposal('busy'), proposal('b', { rootViolationKey: 'edge:root' }), proposal('c'), proposal('d')]
    const first = port.preview(batch)
    const second = port.preview(batch)
    assert.deepEqual(first, second)
    assert.notEqual(first, second)
    assert.equal(port.getRevision(), revision)
    assert.deepEqual(port.getClosedRootViolationEdges(), closedBefore)
    assert.equal(port.isCommitted('a'), false)
    assert.ok(Object.isFrozen(first) && Object.isFrozen(first.accepted) && Object.isFrozen(first.rejected) && Object.isFrozen(first.counts))
    assert.equal(first.revision, revision)
  })

  test('FrontierPort.preview dedupes within-batch, already-committed and in-flight proposals deterministically', () => {
    const inFlight = new Set(['host-busy'])
    const port = createFrontierPort({ getInFlightIds: () => inFlight })
    const committedPreview = port.preview([proposal('done')])
    assert.deepEqual(port.commit(committedPreview, committedPreview.revision), { committed: ['done'], stale: false })
    port.markInFlight('local-busy')

    const preview = port.preview([
      proposal('x'), proposal('x'), proposal('done'), proposal('host-busy'), proposal('local-busy'), proposal('y'),
    ])
    assert.deepEqual(preview.accepted.map(p => p.id), ['x', 'y'])
    assert.deepEqual(preview.rejected, [
      { proposalId: 'x', reason: 'duplicate' },
      { proposalId: 'done', reason: 'duplicate' },
      { proposalId: 'host-busy', reason: 'in_flight' },
      { proposalId: 'local-busy', reason: 'in_flight' },
    ])
    assert.deepEqual(preview.counts, { proposed: 6, accepted: 2, rejected: 4, closedByRootEdge: 0 })

    port.clearInFlight('local-busy')
    inFlight.delete('host-busy')
    assert.deepEqual(port.preview([proposal('host-busy'), proposal('local-busy')]).accepted.map(p => p.id), ['host-busy', 'local-busy'])
  })

  test('FrontierPort.preview enforces maxAccepted as budget_cap without mutating state', () => {
    const port = new DefaultFrontierPort({ maxAccepted: 2, initialRevision: 7 })
    const preview = port.preview([proposal('p1'), proposal('p2'), proposal('p3'), proposal('p1'), proposal('p4')])
    assert.equal(preview.revision, 7)
    assert.deepEqual(preview.accepted.map(p => p.id), ['p1', 'p2'])
    assert.deepEqual(preview.rejected.map(r => [r.proposalId, r.reason]), [['p3', 'budget_cap'], ['p1', 'duplicate'], ['p4', 'budget_cap']])
    assert.equal(preview.counts.proposed, preview.counts.accepted + preview.counts.rejected)
    assert.equal(port.getRevision(), 7)
    assert.deepEqual(createFrontierPort({ maxAccepted: 0 }).preview([proposal('z')]).rejected, [{ proposalId: 'z', reason: 'budget_cap' }])
  })

  // ---------------------------------------------------------------------------------------------
  // 3. FrontierPort.commit() optimistic revision check
  // ---------------------------------------------------------------------------------------------

  test('FrontierPort.commit refuses stale revisions without mutating, commits + bumps revision on match', () => {
    const port = createFrontierPort()
    const preview = port.preview([proposal('a'), proposal('b')])
    assert.deepEqual(port.commit(preview, preview.revision + 1), { committed: [], stale: true })
    assert.equal(port.getRevision(), 0)
    assert.equal(port.isCommitted('a'), false)

    assert.deepEqual(port.commit(preview, 0), { committed: ['a', 'b'], stale: false })
    assert.equal(port.getRevision(), 1)
    assert.deepEqual(port.commit(preview, 0), { committed: [], stale: true }, 'replaying the same preview is stale')
    assert.deepEqual(port.commit(preview, 1), { committed: [], stale: true }, 'preview revision must also match')

    const next = port.preview([proposal('a'), proposal('c')])
    assert.deepEqual(next.rejected, [{ proposalId: 'a', reason: 'duplicate' }])
    assert.deepEqual(port.commit(next, next.revision), { committed: ['c'], stale: false })
    assert.equal(port.getRevision(), 2)
  })

  test('closing a root-violation edge invalidates pre-closure previews (optimistic concurrency)', () => {
    const port = createFrontierPort()
    const before = port.preview([proposal('v1', { rootViolationKey: 'edge:sqli:/api/items' })])
    assert.equal(before.accepted.length, 1)
    port.closeRootViolationEdge('edge:sqli:/api/items', 'finding-primary')
    assert.equal(port.getRevision(), before.revision + 1)
    assert.deepEqual(port.commit(before, before.revision), { committed: [], stale: true })
    assert.equal(port.isCommitted('v1'), false)

    port.closeRootViolationEdge('  EDGE:sqli:/api/items ', 'finding-other')
    assert.equal(port.getRevision(), before.revision + 1, 're-closing an edge is idempotent and does not bump the revision')
    assert.deepEqual(port.getClosedRootViolationEdges(), [['edge:sqli:/api/items', 'finding-primary']], 'first primary finding wins')
    port.closeRootViolationEdge('   ', 'finding-blank')
    assert.equal(port.getClosedRootViolationEdges().length, 1, 'blank edge keys are ignored')
  })

  // ---------------------------------------------------------------------------------------------
  // 4. Primitive 2 frontier closure
  // ---------------------------------------------------------------------------------------------

  test('Primitive 2: a closed root edge blocks lateral-spray variants v2–v5; other edges and keyless proposals pass', () => {
    const port = createFrontierPort()
    const root = 'orders:/api/orders/:id:bola'
    const v1 = port.preview([proposal('v1', { rootViolationKey: root })])
    port.commit(v1, v1.revision)
    port.closeRootViolationEdge(root, 'finding-v1')

    const spray = ['v2', 'v3', 'v4', 'v5'].map(id => proposal(id, { rootViolationKey: id === 'v4' ? `  ORDERS:/api/orders/:id:BOLA ` : root }))
    const preview = port.preview([
      ...spray,
      proposal('other-edge', { rootViolationKey: 'users:/api/users/:id:bola' }),
      proposal('keyless'),
    ])
    assert.deepEqual(preview.accepted.map(p => p.id), ['other-edge', 'keyless'])
    const expectedClosures: FrontierRootEdgeClosureRecord[] = spray.map(p => ({
      proposalId: p.id,
      rootViolationKey: p.rootViolationKey!,
      reason: 'root_violation_edge_closed',
      primaryFindingId: 'finding-v1',
    }))
    assert.deepEqual(preview.closedByRootEdge, expectedClosures)
    assert.deepEqual(preview.rejected, spray.map(p => ({ proposalId: p.id, reason: 'closed_root_edge', rootViolationKey: p.rootViolationKey })))
    assert.deepEqual(preview.counts, { proposed: 6, accepted: 2, rejected: 4, closedByRootEdge: 4 })
    assert.equal(port.isRootViolationEdgeClosed('ORDERS:/api/orders/:id:bola'), true)
  })

  test('normalizeRootViolationEdgeKey trims, collapses whitespace and lowercases; blank keys normalize to empty', () => {
    assert.equal(normalizeRootViolationEdgeKey('  Edge:A \t  B\n'), 'edge:a b')
    assert.equal(normalizeRootViolationEdgeKey('edge:a b'), normalizeRootViolationEdgeKey('EDGE:A   B'))
    assert.equal(normalizeRootViolationEdgeKey('   '), '')
    assert.equal(normalizeRootViolationEdgeKey(undefined as unknown as string), '')
  })

  test('FrontierPort instances have fully isolated state (no shared module singleton)', () => {
    const a = createFrontierPort()
    const b = createFrontierPort()
    a.closeRootViolationEdge('edge:shared', 'finding-a')
    a.markInFlight('step-1')
    const pa = a.preview([proposal('c1')])
    a.commit(pa, pa.revision)
    const preview = b.preview([proposal('c1'), proposal('step-1'), proposal('s', { rootViolationKey: 'edge:shared' })])
    assert.deepEqual(preview.accepted.map(p => p.id), ['c1', 'step-1', 's'])
    assert.equal(b.getRevision(), 0)
    assert.equal(a.getRevision(), 2)
    assert.deepEqual(b.getClosedRootViolationEdges(), [])
  })

  // ---------------------------------------------------------------------------------------------
  // 6. ExecBoardManager integration
  // ---------------------------------------------------------------------------------------------

  function boardFixture(): { board: ExecBoardManager; evicted: string[] } {
    const evicted: string[] = []
    const host = {
      storage: { boardMember: () => null, listChainSteps: () => [], updateChainStep: () => undefined, event: () => undefined } as unknown as Store,
      warm: { evictRun: (runId: string) => { evicted.push(runId) } },
      boardHandleByAssignment: new Map<string, string>(),
      approvedOriginsSet: () => new Set<string>(),
      scheduleWake: () => {},
    } as unknown as ExecBoardHost
    return { board: new ExecBoardManager(host), evicted }
  }

  test('ExecBoardManager owns one isolated FrontierPort per run and evicts it on cleanupRun', () => {
    const { board, evicted } = boardFixture()
    const port = board.frontierPortFor('run-1')
    assert.ok(port instanceof DefaultFrontierPort)
    assert.equal(board.frontierPortFor('run-1'), port)
    assert.notEqual(board.frontierPortFor('run-2'), port)

    const preview = board.frontierPortFor('run-1').preview([proposal('a'), proposal('a')])
    assert.deepEqual(preview.counts, { proposed: 2, accepted: 1, rejected: 1, closedByRootEdge: 0 })
    assert.deepEqual(board.frontierPortFor('run-1').commit(preview, preview.revision), { committed: ['a'], stale: false })
    assert.deepEqual(board.frontierPortFor('run-1').commit(preview, preview.revision), { committed: [], stale: true })
    board.closeRootViolationEdge('run-1', 'edge:x', 'finding-x')
    assert.equal(board.frontierPortFor('run-1').preview([proposal('b', { rootViolationKey: 'edge:x' })]).counts.closedByRootEdge, 1)
    assert.equal(board.frontierPortFor('run-2').preview([proposal('b', { rootViolationKey: 'edge:x' })]).counts.accepted, 1)

    board.cleanupRun('run-1')
    assert.deepEqual(evicted, ['run-1'])
    assert.notEqual(board.frontierPortFor('run-1'), port, 'a fresh port after cleanup')
    assert.equal(board.frontierPortFor('run-1').getRevision(), 0)
  })

  test('ExecBoardManager.postVerificationVerdict closes a root edge only for confirmed verdicts carrying a key + finding', () => {
    const { board } = boardFixture()
    const run = { id: 'run-v' } as Run
    const base = { replaySpecId: 'spec-1', title: 'IDOR on invoices', rootViolationKey: 'edge:invoices' }
    assert.equal(board.postVerificationVerdict(run, { ...base, status: 'dismissed', findingId: 'f-1' }), null)
    assert.equal(board.frontierPortFor('run-v').isRootViolationEdgeClosed('edge:invoices'), false)
    assert.equal(board.postVerificationVerdict(run, { ...base, status: 'confirmed', findingId: null }), null)
    assert.equal(board.frontierPortFor('run-v').isRootViolationEdgeClosed('edge:invoices'), false)
    assert.equal(board.postVerificationVerdict(run, { replaySpecId: 'spec-2', title: 'no key', status: 'confirmed', findingId: 'f-2' }), null)
    assert.deepEqual(board.frontierPortFor('run-v').getClosedRootViolationEdges(), [])

    assert.equal(board.postVerificationVerdict(run, { ...base, status: 'confirmed', findingId: 'f-1' }), null)
    assert.deepEqual(board.frontierPortFor('run-v').getClosedRootViolationEdges(), [['edge:invoices', 'f-1']])
    // Re-posting the same verdict is deduped by the board yet the closure stays idempotent.
    board.postVerificationVerdict(run, { ...base, status: 'confirmed', findingId: 'f-1' })
    assert.equal(board.frontierPortFor('run-v').getRevision(), 1)
  })
})

// Consolidated from tests/arch-o3o5-dispatch.test.ts.
describe('assignment budgets and frontier dispatch', () => {
  /**
   * Move O3 + O5 Architectural Regression Tests:
   *  1. Unified pure `resolveAssignmentBudget(stepDescriptor, runPolicy)` (no silent clamp on multiStep).
   *  2. Unified typed `FrontierDispatcher` / `dispatchFrontierWave` (typed metadata, EVI wave priority,
   *     white-box priority without starving runtime/grey-box chains).
   *  4. `code_audit_suspect` conversion into Wave-1 steps & typed `ChainHop` ingestion (World Graph planner input).
   *  5. `RunOrchestrationStateStore` single-call atomic cleanup on `disposeRun` (unit + live `Execution`).
   */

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
})
