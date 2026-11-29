/**
 * W3-A1 — Orchestration SPI, pure FSM state contracts and `RunScope` (LIFO disposal, idempotent
 * drain, 1-wave tombstone telemetry) plus the narrow `RunActor` bridge.
 *
 * Hermetic: no store, no network, no Docker.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  createInitialRunState,
  createRunScope,
  RunScopeRegistry,
  RunTombstonedError,
  type Assignment,
  type AssignmentLedger,
  type AssignmentOutcome,
  type AssignmentPlan,
  type Effect,
  type FrontierPort,
  type FrontierPreview,
  type FrontierRejection,
  type LateWriteAfterDisposeEvent,
  type Lease,
  type PhaseDriver,
  type PlannerView,
  type Reducer,
  type RunInput,
  type RunScope,
  type RunState,
  type StepProposal,
  type StepSource,
} from '../src/server/orchestration/index.ts'
import * as spi from '../src/server/orchestration/spi.ts'
import { isOrphanedRunAbortError, RunActor } from '../src/server/run-actor.ts'
import { RunContext } from '../src/server/run-context.ts'

const tick = (ms = 0): Promise<void> => new Promise(resolve => setTimeout(resolve, ms))

// ---------------------------------------------------------------------------
// RunScope: LIFO + idempotency + error isolation + signal
// ---------------------------------------------------------------------------

test('RunScope.own + registerDisposer drain in strict LIFO order, sequentially for async disposers', async () => {
  const scope = createRunScope('run-lifo')
  const events: string[] = []
  const a = scope.own('a', () => ({ name: 'a' }), async v => {
    events.push(`start:${v.name}`)
    await tick(5)
    events.push(`end:${v.name}`)
  })
  assert.equal(a.name, 'a')
  scope.registerDisposer('b', async () => {
    events.push('start:b')
    await tick(10)
    events.push('end:b')
  })
  scope.registerDisposer('c', () => {
    events.push('start:c')
    events.push('end:c')
  })
  assert.equal(scope.disposed, false)
  assert.equal(scope.assertAlive('probe'), true)

  const report = await scope.dispose('test-done')
  assert.deepEqual(events, ['start:c', 'end:c', 'start:b', 'end:b', 'start:a', 'end:a'])
  assert.deepEqual(report.disposedKeys, ['c', 'b', 'a'])
  assert.deepEqual(report.errors, [])
  assert.equal(report.runId, 'run-lifo')
  assert.equal(report.reason, 'test-done')
  assert.equal(report.alreadyDisposed, false)
  assert.ok(report.durationMs >= 0)
  assert.equal(scope.disposed, true)
  assert.equal(scope.lateWriteAfterDisposeCount, 0)
})

test('RunScope.dispose is idempotent: concurrent callers share one drain, disposers run exactly once', async () => {
  const scope = createRunScope('run-idem')
  let calls = 0
  scope.registerDisposer('slow', async () => {
    calls += 1
    await tick(10)
  })
  const first = scope.dispose('first')
  const second = scope.dispose('second')
  assert.equal(scope.disposed, true)
  const [r1, r2] = await Promise.all([first, second])
  assert.equal(calls, 1)
  assert.equal(r1.alreadyDisposed, false)
  assert.equal(r2.alreadyDisposed, true)
  assert.deepEqual(r2.disposedKeys, ['slow'])
  assert.equal(r2.reason, 'first')
  const r3 = await scope.dispose('third')
  assert.equal(calls, 1)
  assert.equal(r3.alreadyDisposed, true)
  // Re-disposing does not count as a late write.
  assert.equal(scope.lateWriteAfterDisposeCount, 0)
})

test('RunScope.dispose isolates sync throws and async rejections; the rest still drain in LIFO order', async () => {
  const scope = createRunScope('run-errors')
  const ran: string[] = []
  scope.registerDisposer('first', () => { ran.push('first') })
  scope.registerDisposer('async-reject', async () => {
    ran.push('async-reject')
    throw new Error('async boom')
  })
  scope.registerDisposer('middle', () => { ran.push('middle') })
  scope.registerDisposer('sync-throw', () => {
    ran.push('sync-throw')
    throw new Error('sync boom')
  })
  scope.registerDisposer('last', () => { ran.push('last') })

  const report = await scope.dispose('errors')
  assert.deepEqual(ran, ['last', 'sync-throw', 'middle', 'async-reject', 'first'])
  assert.deepEqual(report.disposedKeys, ['last', 'middle', 'first'])
  assert.deepEqual(report.errors, [
    { key: 'sync-throw', error: 'sync boom' },
    { key: 'async-reject', error: 'async boom' },
  ])
})

test('RunScope.signal aborts before the first disposer runs; parentSignal abort propagates', async () => {
  const scope = createRunScope('run-signal')
  let abortedWhenDisposerRan: boolean | null = null
  scope.registerDisposer('check', () => {
    abortedWhenDisposerRan = scope.signal.aborted
  })
  assert.equal(scope.signal.aborted, false)
  const pending = scope.dispose('signal-test')
  assert.equal(scope.signal.aborted, true)
  assert.ok(scope.signal.reason instanceof RunTombstonedError)
  await pending
  assert.equal(abortedWhenDisposerRan, true)

  const parent = new AbortController()
  const child = createRunScope('run-child', { parentSignal: parent.signal })
  assert.equal(child.signal.aborted, false)
  parent.abort(new Error('parent gone'))
  assert.equal(child.signal.aborted, true)
  assert.equal(child.disposed, false, 'parent abort aborts the signal but does not dispose the scope')
  await child.dispose('after-parent')

  const preAborted = new AbortController()
  preAborted.abort()
  assert.equal(createRunScope('run-pre', { parentSignal: preAborted.signal }).signal.aborted, true)

  // Listener is detached on dispose: aborting the parent later is a no-op on the child.
  const parent2 = new AbortController()
  const child2 = createRunScope('run-child2', { parentSignal: parent2.signal })
  await child2.dispose('detach')
  const reasonAfterDispose = child2.signal.reason
  parent2.abort(new Error('late parent'))
  assert.equal(child2.signal.reason, reasonAfterDispose)
})

// ---------------------------------------------------------------------------
// Tombstones
// ---------------------------------------------------------------------------

test('tombstone warn mode (default): late writes counted, telemetry emitted, late resources best-effort disposed', async () => {
  const events: LateWriteAfterDisposeEvent[] = []
  const scope = createRunScope('run-warn', { onLateWriteAfterDispose: e => events.push(e) })
  await scope.dispose('stopped')

  let lateOwnDisposed = 0
  const value = scope.own('late-own', () => 42, v => {
    assert.equal(v, 42)
    lateOwnDisposed += 1
  })
  assert.equal(value, 42)

  let lateDisposerRan = 0
  scope.registerDisposer('late-disposer', () => {
    lateDisposerRan += 1
  })
  // A rejecting late disposer must not surface as an unhandled rejection.
  scope.registerDisposer('late-reject', async () => {
    throw new Error('ignored')
  })
  assert.equal(scope.assertAlive('late-op'), false)

  assert.equal(scope.lateWriteAfterDisposeCount, 4)
  assert.deepEqual(events, [
    { runId: 'run-warn', key: 'late-own', disposeReason: 'stopped', count: 1 },
    { runId: 'run-warn', key: 'late-disposer', disposeReason: 'stopped', count: 2 },
    { runId: 'run-warn', key: 'late-reject', disposeReason: 'stopped', count: 3 },
    { runId: 'run-warn', key: 'late-op', disposeReason: 'stopped', count: 4 },
  ])
  await tick()
  assert.equal(lateOwnDisposed, 1)
  assert.equal(lateDisposerRan, 1)
})

test('tombstone warn mode: a throwing telemetry observer never breaks the late caller', async () => {
  const scope = createRunScope('run-observer', {
    onLateWriteAfterDispose: () => {
      throw new Error('observer failure')
    },
  })
  await scope.dispose('done')
  assert.equal(scope.assertAlive('late'), false)
  assert.equal(scope.lateWriteAfterDisposeCount, 1)
})

test('tombstone warn mode: writes that arrive while the drain is in progress are late writes', async () => {
  const scope = createRunScope('run-mid-drain')
  let lateDisposed = false
  scope.registerDisposer('slow', async () => {
    await tick(5)
  })
  const pending = scope.dispose('draining')
  scope.registerDisposer('mid', () => {
    lateDisposed = true
  })
  const report = await pending
  assert.deepEqual(report.disposedKeys, ['slow'])
  assert.equal(scope.lateWriteAfterDisposeCount, 1)
  await tick()
  assert.equal(lateDisposed, true)
})

test('tombstone throw mode: late own/registerDisposer/assertAlive count, emit telemetry and throw RunTombstonedError', async () => {
  const events: LateWriteAfterDisposeEvent[] = []
  const scope = createRunScope('run-throw', {
    tombstoneMode: 'throw',
    onLateWriteAfterDispose: e => events.push(e),
  })
  await scope.dispose('killed')

  let created = false
  const expectTombstone = (key: string) => (err: unknown): boolean => {
    assert.ok(err instanceof RunTombstonedError)
    assert.equal(err.code, 'RUN_TOMBSTONED')
    assert.equal(err.name, 'RunTombstonedError')
    assert.equal(err.runId, 'run-throw')
    assert.equal(err.key, key)
    assert.equal(err.disposeReason, 'killed')
    return true
  }
  assert.throws(() => scope.own('o', () => { created = true; return 1 }, () => undefined), expectTombstone('o'))
  assert.equal(created, false, 'throw mode never creates the late resource')
  assert.throws(() => scope.registerDisposer('d', () => undefined), expectTombstone('d'))
  assert.throws(() => scope.assertAlive('op'), expectTombstone('op'))
  assert.equal(scope.lateWriteAfterDisposeCount, 3)
  assert.deepEqual(events.map(e => [e.key, e.count]), [['o', 1], ['d', 2], ['op', 3]])
})

// ---------------------------------------------------------------------------
// RunScopeRegistry
// ---------------------------------------------------------------------------

test('RunScopeRegistry isolates runs and supports getOrCreate/dispose/disposeAll/activeRunIds/size/clear', async () => {
  const lateEvents: LateWriteAfterDisposeEvent[] = []
  const registry = new RunScopeRegistry({ onLateWriteAfterDispose: e => lateEvents.push(e) })
  const other = new RunScopeRegistry()
  const a = registry.create('run-a')
  const b = registry.getOrCreate('run-b')
  assert.equal(registry.getOrCreate('run-a'), a)
  assert.throws(() => registry.create('run-a'), /already exists/)
  assert.equal(registry.size, 2)
  assert.equal(other.size, 0)
  assert.deepEqual([...registry.activeRunIds()].sort(), ['run-a', 'run-b'])
  assert.equal(registry.has('run-a'), true)
  assert.equal(other.has('run-a'), false)

  const drained: string[] = []
  a.registerDisposer('a1', () => { drained.push('a1') })
  b.registerDisposer('b1', () => { drained.push('b1') })

  const reportA = await registry.dispose('run-a', 'a-done')
  assert.equal(reportA?.runId, 'run-a')
  assert.deepEqual(drained, ['a1'])
  assert.equal(b.disposed, false, 'disposing run-a never touches run-b')
  assert.equal(registry.has('run-a'), false)
  assert.equal(registry.get('run-a'), undefined)
  assert.equal(await registry.dispose('run-a', 'again'), null)

  // Registry defaults flow into created scopes.
  a.assertAlive('late')
  assert.deepEqual(lateEvents, [{ runId: 'run-a', key: 'late', disposeReason: 'a-done', count: 1 }])

  registry.create('run-c', { tombstoneMode: 'throw' })
  const reports = await registry.disposeAll('shutdown')
  assert.deepEqual(reports.map(r => r.runId).sort(), ['run-b', 'run-c'])
  assert.deepEqual(drained, ['a1', 'b1'])
  assert.equal(registry.size, 0)
  assert.deepEqual(registry.activeRunIds(), [])

  const keep = registry.create('run-d')
  registry.clear()
  assert.equal(registry.size, 0)
  assert.equal(keep.disposed, false, 'clear() forgets without disposing')
  await keep.dispose('manual')
})

// ---------------------------------------------------------------------------
// Pure state + SPI contracts
// ---------------------------------------------------------------------------

test('createInitialRunState returns a canonical deeply frozen snapshot with overrides', () => {
  const s = createInitialRunState('run-state')
  assert.deepEqual(s, {
    runId: 'run-state',
    phase: 'recon',
    status: 'waiting',
    revision: { goal: 0, scope: 0 },
    frontier: { pending: 0, inFlight: 0, completed: 0, closedRootEdges: [], revision: 0 },
    assignments: {},
    budgets: {
      maxUsd: 0, spentUsd: 0, maxRequests: 0, maxTurns: 0, usedRequests: 0, usedTurns: 0, exhausted: false,
    },
  })
  for (const part of [s, s.revision, s.frontier, s.frontier.closedRootEdges, s.assignments, s.budgets]) {
    assert.ok(Object.isFrozen(part))
  }
  const edges = ['edge-1']
  const custom = createInitialRunState('run-custom', {
    phase: 'investigation',
    status: 'running',
    revision: { goal: 2 },
    budgets: { maxUsd: 5, remainingMs: 1000 },
    frontier: { pending: 3, closedRootEdges: edges },
  })
  edges.push('mutated')
  assert.equal(custom.phase, 'investigation')
  assert.equal(custom.status, 'running')
  assert.deepEqual(custom.revision, { goal: 2, scope: 0 })
  assert.equal(custom.budgets.maxUsd, 5)
  assert.equal(custom.budgets.remainingMs, 1000)
  assert.equal(custom.frontier.pending, 3)
  assert.deepEqual(custom.frontier.closedRootEdges, ['edge-1'], 'input arrays are copied')
})

test('pure Reducer + PhaseDriver contracts compose without mutating input state', () => {
  const reducer: Reducer = (state, input) => {
    switch (input.type) {
      case 'assignment_settled': {
        const prev = state.assignments[input.assignmentId]
        if (!prev) return { state, effects: [] }
        const effects: Effect[] = (input.outcome.verifyCandidates ?? []).map(candidate => ({ type: 'verify', candidate }))
        return {
          state: {
            ...state,
            assignments: { ...state.assignments, [prev.id]: { ...prev, status: input.outcome.status } },
          },
          effects,
        }
      }
      case 'verdict': {
        const key = input.verdict.rootViolationKey
        if (!input.verdict.confirmed || !key) return { state, effects: [] }
        return {
          state: { ...state, frontier: { ...state.frontier, closedRootEdges: [...state.frontier.closedRootEdges, key] } },
          effects: [{ type: 'persist', entity: 'frontier', payload: { closedRootEdge: key } }],
        }
      }
      case 'operator':
        return input.command.type === 'pause'
          ? { state: { ...state, status: 'paused' }, effects: [{ type: 'emit', kind: 'run.paused', message: 'paused' }] }
          : { state, effects: [] }
      case 'kill_switch':
        return { state: { ...state, phase: 'cancelled', status: 'stopped' }, effects: [{ type: 'dispose', reason: input.reason }] }
      case 'tick':
        return { state, effects: [{ type: 'timer', key: 'heartbeat', delayMs: 1000, action: 'set' }] }
      case 'phase_complete':
        return { state: { ...state, phase: input.nextPhase ?? state.phase }, effects: [] }
    }
  }

  const base = createInitialRunState('run-reducer', { status: 'running' })
  const seeded: RunState = {
    ...base,
    assignments: { a1: { id: 'a1', kind: 'investigation', status: 'running', target: '/api' } },
  }
  const settled = reducer(seeded, {
    type: 'assignment_settled',
    assignmentId: 'a1',
    outcome: {
      assignmentId: 'a1',
      kind: 'investigation',
      status: 'completed',
      verifyCandidates: [{ id: 'c1', vulnClass: 'idor', target: '/api', rootViolationKey: 'edge:api' }],
    },
  })
  assert.equal(settled.state.assignments.a1?.status, 'completed')
  assert.equal(seeded.assignments.a1?.status, 'running', 'input state untouched')
  assert.deepEqual(settled.effects.map(e => e.type), ['verify'])

  const verdict = reducer(settled.state, {
    type: 'verdict',
    verdict: { candidateId: 'c1', confirmed: true, findingId: 'f1', rootViolationKey: 'edge:api' },
  })
  assert.deepEqual(verdict.state.frontier.closedRootEdges, ['edge:api'])
  assert.equal(reducer(verdict.state, { type: 'operator', command: { type: 'pause' } }).state.status, 'paused')
  assert.equal(reducer(verdict.state, { type: 'kill_switch', reason: 'operator kill' }).effects[0]?.type, 'dispose')

  const driver: PhaseDriver<'verification'> = {
    phase: 'verification',
    enter: s => ({ state: { ...s, phase: 'verification' }, effects: [] }),
    on: (s, i: RunInput) => reducer(s, i),
    next: s => (Object.values(s.assignments).every(a => a.status !== 'running') ? 'reporting' : null),
  }
  const entered = driver.enter(seeded)
  assert.equal(entered.state.phase, 'verification')
  assert.equal(driver.next(entered.state), null)
  assert.equal(driver.next(driver.on(entered.state, {
    type: 'assignment_settled',
    assignmentId: 'a1',
    outcome: { assignmentId: 'a1', kind: 'investigation', status: 'failed', error: 'timeout' },
  }).state), 'reporting')
})

test('StepSource + FrontierPort contracts carry Primitive 2 root-violation edge closure', async () => {
  const closed = new Map<string, string>()
  const committed = new Set<string>()
  let revision = 0
  const frontier: FrontierPort = {
    preview(proposals) {
      const accepted: StepProposal[] = []
      const rejected: FrontierRejection[] = []
      const closedByRootEdge: FrontierPreview['closedByRootEdge'][number][] = []
      for (const p of proposals) {
        if (p.rootViolationKey && closed.has(p.rootViolationKey)) {
          rejected.push({ proposalId: p.id, reason: 'closed_root_edge', rootViolationKey: p.rootViolationKey })
          closedByRootEdge.push({ proposalId: p.id, rootViolationKey: p.rootViolationKey, reason: `primary ${closed.get(p.rootViolationKey)}` })
        } else if (committed.has(p.id) || accepted.some(a => a.id === p.id)) {
          rejected.push({ proposalId: p.id, reason: 'duplicate' })
        } else {
          accepted.push(p)
        }
      }
      return {
        revision,
        accepted,
        rejected,
        closedByRootEdge,
        counts: { proposed: proposals.length, accepted: accepted.length, rejected: rejected.length, closedByRootEdge: closedByRootEdge.length },
      }
    },
    commit(preview, expectedRevision) {
      if (expectedRevision !== revision) return { committed: [], stale: true }
      for (const p of preview.accepted) committed.add(p.id)
      revision += 1
      return { committed: preview.accepted.map(p => p.id), stale: false }
    },
    closeRootViolationEdge(edgeKey, primaryFindingId) {
      closed.set(edgeKey, primaryFindingId)
    },
  }

  const source: StepSource = {
    id: 'src-1',
    async propose(view: PlannerView, budget, signal) {
      assert.equal(signal.aborted, false)
      const all: StepProposal[] = [
        { id: 'p1', sourceId: 'src-1', kind: 'investigation', target: '/a', priority: 2, rootViolationKey: 'edge:a' },
        { id: 'p2', sourceId: 'src-1', kind: 'investigation', target: '/b', priority: 1, rootViolationKey: 'edge:b' },
        { id: 'p1', sourceId: 'src-1', kind: 'investigation', target: '/a', priority: 2 },
      ]
      return all.filter(p => !view.closedRootViolationEdges.includes(p.rootViolationKey ?? '')).slice(0, budget.maxProposals)
    },
  }

  const state = createInitialRunState('run-frontier')
  const view: PlannerView = {
    runId: state.runId,
    phase: state.phase,
    revision: state.revision,
    frontier: state.frontier,
    budgets: state.budgets,
    inFlightIds: [],
    closedRootViolationEdges: state.frontier.closedRootEdges,
  }
  frontier.closeRootViolationEdge?.('edge:b', 'finding-1')
  const proposals = await source.propose(view, { maxProposals: 10 }, new AbortController().signal)
  const preview = frontier.preview(proposals)
  assert.deepEqual(preview.counts, { proposed: 3, accepted: 1, rejected: 2, closedByRootEdge: 1 })
  assert.deepEqual(preview.rejected.map(r => r.reason), ['closed_root_edge', 'duplicate'])
  assert.deepEqual(preview.closedByRootEdge, [{ proposalId: 'p2', rootViolationKey: 'edge:b', reason: 'primary finding-1' }])
  assert.equal(committed.size, 0, 'preview performs no writes')
  assert.deepEqual(frontier.commit(preview, preview.revision), { committed: ['p1'], stale: false })
  assert.deepEqual(frontier.commit(preview, preview.revision), { committed: [], stale: true })
})

test('AssignmentLedger + AssignmentRunner contracts run inside a RunScope', async () => {
  const inFlight = new Map<string, Lease>()
  const settled = new Map<string, AssignmentOutcome>()
  const ledger: AssignmentLedger = {
    lease(p) {
      if (inFlight.has(p.id) || settled.has(p.id)) return null
      const lease: Lease = { leaseId: `lease-${p.id}`, assignmentId: p.id, runId: p.runId, acquiredAt: Date.now() }
      inFlight.set(p.id, lease)
      return lease
    },
    settle(id, o) {
      inFlight.delete(id)
      settled.set(id, o)
    },
    inFlight: runId => [...inFlight.values()].filter(l => l.runId === runId).map(l => l.assignmentId),
  }
  const runner: spi.AssignmentRunner<'recon'> = {
    kind: 'recon',
    async run(a: Assignment<'recon'>, scope: RunScope) {
      const handle = scope.own(`handle:${a.id}`, () => ({ open: true }), h => { h.open = false })
      assert.equal(scope.assertAlive('run'), true)
      assert.equal(handle.open, true)
      return { assignmentId: a.id, kind: a.kind, status: 'completed', metrics: { requests: 3 } }
    },
  }

  const plan: AssignmentPlan = { id: 'as-1', runId: 'run-ledger', kind: 'recon', target: 'https://lab.local' }
  const lease = ledger.lease(plan)
  assert.ok(lease)
  assert.equal(ledger.lease(plan), null, 'double lease refused')
  assert.deepEqual(ledger.inFlight('run-ledger'), ['as-1'])
  assert.deepEqual(ledger.inFlight('run-other'), [])

  const scope = createRunScope('run-ledger')
  const outcome = await runner.run({ id: plan.id, runId: plan.runId, kind: 'recon', plan, leaseId: lease.leaseId }, scope)
  ledger.settle(outcome.assignmentId, outcome)
  assert.deepEqual(ledger.inFlight('run-ledger'), [])
  assert.equal(settled.get('as-1')?.status, 'completed')
  const report = await scope.dispose('assignment settled')
  assert.deepEqual(report.disposedKeys, ['handle:as-1'])
})

test('spi.ts re-exports the RunScope value exports from the scope module', () => {
  assert.equal(spi.createRunScope, createRunScope)
  assert.equal(spi.RunScopeRegistry, RunScopeRegistry)
  assert.equal(spi.RunTombstonedError, RunTombstonedError)
})

// ---------------------------------------------------------------------------
// RunActor bridge
// ---------------------------------------------------------------------------

test('RunActor bridge: scope wired to the context signal and disposed during drainAndDispose()', async () => {
  const ctx = new RunContext({ runId: 'run-actor-bridge' })
  const actor = new RunActor({ context: ctx, initialState: 'queued' })
  assert.equal(actor.scope.runId, 'run-actor-bridge')
  assert.equal(actor.scope.disposed, false)
  assert.equal(actor.initialRunState().status, 'waiting')
  assert.equal(actor.initialRunState().runId, 'run-actor-bridge')
  assert.ok(Object.isFrozen(actor.initialRunState()))

  // Existing FSM transitions are unaffected.
  actor.transition('initializing', 'boot')
  actor.transition('investigating', 'go')
  assert.equal(actor.initialRunState().status, 'running')
  actor.transition('paused', 'operator')
  assert.equal(actor.initialRunState().status, 'paused')
  actor.transition('investigating', 'resume')

  const order: string[] = []
  actor.scope.registerDisposer('first', () => { order.push('first') })
  actor.scope.registerDisposer('second', async () => {
    order.push(`second:aborted=${actor.scope.signal.aborted}`)
  })

  const report = await actor.drainAndDispose({ terminalState: 'canceled', reason: 'bridge test' })
  assert.equal(report.runId, 'run-actor-bridge')
  assert.equal(report.alreadyDisposed, false)
  assert.equal(actor.state, 'canceled')
  assert.equal(actor.initialRunState().status, 'stopped')
  assert.deepEqual(order, ['second:aborted=true', 'first'])
  assert.equal(actor.scope.disposed, true)
  assert.equal(actor.scope.assertAlive('late'), false)
  assert.equal(actor.scope.lateWriteAfterDisposeCount, 1)
  assert.equal((await actor.drainAndDispose()).alreadyDisposed, true)
  assert.deepEqual(order, ['second:aborted=true', 'first'], 'scope disposers never run twice')
})

test('RunActor bridge: parent context abort propagates to actor.scope.signal; registry factory is instance-owned', async () => {
  const ctx = new RunContext({ runId: 'run-actor-abort' })
  const actor = new RunActor({ context: ctx, initialState: 'investigating' })
  ctx.abort(new Error('external abort'))
  assert.equal(actor.scope.signal.aborted, true)
  await actor.drainAndDispose({ terminalState: 'failed' })
  assert.equal(actor.scope.disposed, true)

  const r1 = RunActor.createScopeRegistry()
  const r2 = RunActor.createScopeRegistry({ tombstoneMode: 'throw' })
  assert.ok(r1 instanceof RunScopeRegistry)
  assert.notEqual(r1, r2)
  const x = r2.create('x')
  assert.equal(r1.has('x'), false)
  await r2.disposeAll('cleanup')
  assert.throws(() => x.assertAlive('late'), RunTombstonedError)
  assert.equal(r2.size, 0)
})

test('isOrphanedRunAbortError treats RunTombstonedError as an orphaned run abort', () => {
  assert.equal(isOrphanedRunAbortError(new RunTombstonedError('run-x', 'late-key', 'stopped')), true)
  assert.equal(isOrphanedRunAbortError(new Error('unrelated failure')), false)
})
