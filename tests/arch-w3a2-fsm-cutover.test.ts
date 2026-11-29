/**
 * W3-A2 — Wave 3 spine completion: pure FSM `reduceRunState`, `EffectInterpreter`,
 * `RunShadowComparator`, the `RunSupervisor` facade (+ shadow registry wired into `Execution`) and the
 * two D3=A ledger-tracked orchestration leaf moves. Hermetic: no Docker, network, or database.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  computeDeclarationsAstFingerprint,
  loadRepoMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import { createAssignmentLedger, createAssignmentPipeline } from '../src/server/orchestration/assignments/index.ts'
import { createFrontierPort } from '../src/server/orchestration/frontier/index.ts'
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
  type Effect,
  type PhaseDriver,
  type RunInput,
  type RunState,
  type ShadowDiffEvent,
  type StepProposal,
  type Transition,
} from '../src/server/orchestration/index.ts'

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

describe('1. Shim parity for the 2 W3-A2 moves', () => {
  for (const m of MOVES) {
    test(`${m.from} is a pure export * shim with identity-equal exports`, async () => {
      assert.equal(readFileSync(join(REPO_ROOT, m.from), 'utf8'), `export * from '${m.spec}'\n`)
      const shim = await import(join(REPO_ROOT, m.from)) as Record<string, unknown>
      const canonical = await import(join(REPO_ROOT, m.to)) as Record<string, unknown>
      assert.deepEqual(Object.keys(shim).sort(), Object.keys(canonical).sort())
      assert.ok(Object.keys(canonical).length > 0)
      for (const key of Object.keys(canonical)) assert.equal(shim[key], canonical[key], `${m.from}::${key}`)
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
