/**
 * Orchestration SPI and root-violation dedup architecture suite.
 *
 * Consolidates former per-ticket arch files (W3-A1 orchestration SPI / RunScope / RunActor bridge,
 * W2-P2 unified origin equivalence and RootViolationEdge quotient with blast-radius rollup).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import {
  type Assignment,
  type AssignmentLedger,
  type AssignmentOutcome,
  type AssignmentPlan,
  createInitialRunState,
  createRunScope,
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
  RunScopeRegistry,
  type RunState,
  RunTombstonedError,
  type StepProposal,
  type StepSource,
} from '../src/server/orchestration/index.ts'
import * as spi from '../src/server/orchestration/spi.ts'
import { isOrphanedRunAbortError, RunActor } from '../src/server/run-actor.ts'
import { RunContext } from '../src/server/run-context.ts'
import type { Finding } from '../src/domain.ts'
import {
  compositeChainOriginsEquivalent,
  extractCompositeChainDedupSignature,
  matchesSameClassCompositeDuplicateRow,
  mergeChainFindingWithCompositeUpgrade,
  resolveCompositeSupersessionMatch,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
import {
  type DedupeCandidate,
  evaluateSubmissionDedupe,
  type ExistingFindingRef,
  findNearbyFindings,
  sameFindingPredicate,
} from '../src/server/core/dedup/dedupe.ts'
import * as dedupIndex from '../src/server/core/dedup/index.ts'
import {
  createOriginPolicy,
  DEFAULT_ORIGIN_POLICY,
  defaultOriginPolicy,
  originsEquivalent,
  originsEquivalentForAgentProofDedupe,
} from '../src/server/core/dedup/origin-policy.ts'
import {
  type BlastRadiusImpact,
  blastRadiusImpactsEquivalent,
  compareImpactDepth,
  computeSubjectImpactRank,
  extractRootViolationEdge,
  rollupBlastRadius,
  type RootViolationEdge,
  rootViolationEdgesEquivalent,
  toBlastRadiusImpact,
} from '../src/server/core/dedup/root-violation-edge.ts'
import {
  DEDUP_RULES,
  dedupe,
  type DedupPolicy,
  type DedupSubject,
  DEFAULT_DEDUP_POLICY,
  rootViolationQuotient,
} from '../src/server/core/dedup/spi.ts'

// Consolidated from tests/arch-w3a1-orchestration-spi.test.ts.
/**
 * W3-A1 — Orchestration SPI, pure FSM state contracts and `RunScope` (LIFO disposal, idempotent
 * drain, 1-wave tombstone telemetry) plus the narrow `RunActor` bridge.
 *
 * Hermetic: no store, no network, no Docker.
 */
describe('W3-A1 orchestration SPI, RunScope, and RunActor bridge', () => {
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
})

// Consolidated from tests/arch-w2p2-root-violation-dedup.test.ts.
/**
 * W2-P2 (`agents/arch-w2p2-dedup-root-edge`): D2=B unified `originsEquivalent` lock + Universal Precision
 * Primitive 2 (`RootViolationEdge` quotient + blast-radius rollup). Hermetic, pure, structural fixtures only.
 */
describe('W2-P2 root-violation edge dedup and blast-radius rollup', () => {
  const ORIGIN = 'https://app.example.test'
  // ---------------------------------------------------------------------------------------------
  // Structural fixtures
  // ---------------------------------------------------------------------------------------------
  interface Terminal {
    id: string
    method: string
    path: string
    severity?: DedupSubject['severity']
    oracle?: string
    impactTier?: DedupSubject['impactTier']
  }
  interface RootSpec {
    method?: string
    path?: string
    entityId?: string
    caps?: string[]
    rootBoundary?: Record<string, unknown>
  }
  function chainReceipt(root: RootSpec, terminal: { method: string; path: string }, opts: { vulnClass?: string; origin?: string; extraHops?: number } = {}) {
    const hops: Array<Record<string, unknown>> = [{
      hopId: 'h1',
      ...(root.entityId ? { entityId: root.entityId } : {}),
      target: { method: root.method ?? 'POST', pathAndQuery: root.path ?? '/v1/grants', ...(opts.origin ? { origin: opts.origin } : {}) },
      ...(root.rootBoundary ? {} : { producedCapabilities: root.caps ?? ['grant_handle'] }),
    }]
    for (let i = 0; i < (opts.extraHops ?? 0); i += 1) hops.push({ hopId: `m${i}`, target: { method: 'GET', pathAndQuery: `/v1/catalog/step-${i}` } })
    hops.push({ hopId: 'ht', target: { method: terminal.method, pathAndQuery: terminal.path } })
    return {
      chainId: `chain-${terminal.method}-${terminal.path}`,
      hops,
      causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'ht', capabilityHandle: 'grant_handle' }],
      terminalImpact: { terminalHopId: 'ht' },
      terminalVulnClass: opts.vulnClass ?? 'bola',
    }
  }
  /** Credential-lineage roots are supplied through the typed `rootViolationEdge` channel (never a receipt hop hint). */
  function explicitRootEdge(root: RootSpec, origin: string): RootViolationEdge | null {
    const b = root.rootBoundary
    if (!b) return null
    const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)
    return {
      origin, rootStepMethod: root.method ?? 'POST', rootStepRouteTemplate: root.path ?? '/v1/grants',
      boundaryClass: b.boundaryClass as RootViolationEdge['boundaryClass'], sourcePrincipal: str(b.sourcePrincipal), targetAuthority: null,
      acquiredCapabilityKind: null, vulnFamily: null, identityEvidenceKey: str(b.identityEvidenceKey),
    }
  }
  function subjectOf(t: Terminal, root: RootSpec, opts: { vulnClass?: string; origin?: string } = {}): DedupSubject {
    const rootViolationEdge = explicitRootEdge(root, opts.origin ?? ORIGIN)
    return {
      ...(rootViolationEdge ? { rootViolationEdge } : {}),
      origin: opts.origin ?? ORIGIN,
      findingId: t.id,
      method: t.method,
      endpoint: t.path,
      severity: t.severity ?? 'medium',
      terminalOracleFamily: t.oracle ?? null,
      impactTier: t.impactTier ?? null,
      vulnClass: opts.vulnClass ?? 'bola',
      compositeReceipt: chainReceipt(root, t, opts),
    }
  }
  interface Collapsed { primary: DedupSubject; blastRadius: readonly BlastRadiusImpact[] }
  /** Minimal store simulation: route every arrival through `dedupe` and fold lateral effects into the primary. */
  function collapseAll(subjects: readonly DedupSubject[], policy: DedupPolicy = DEFAULT_DEDUP_POLICY): Collapsed[] {
    const out: Collapsed[] = []
    for (const s of subjects) {
      const hit = out.find(f => dedupe(s, f.primary, policy).duplicate)
      if (!hit) {
        out.push({ primary: s, blastRadius: Object.freeze([]) })
        continue
      }
      const d = dedupe(s, hit.primary, policy)
      if (d.reason !== 'root_violation_quotient') continue
      if (d.shouldPromoteCandidate) {
        hit.blastRadius = rollupBlastRadius(hit.blastRadius, toBlastRadiusImpact(hit.primary), policy)
        hit.primary = s
      } else if (d.blastRadiusEntry) {
        hit.blastRadius = rollupBlastRadius(hit.blastRadius, d.blastRadiusEntry, policy)
      }
    }
    return out
  }
  function permutations<T>(items: readonly T[]): T[][] {
    if (items.length <= 1) return [[...items]]
    return items.flatMap((item, i) => permutations([...items.slice(0, i), ...items.slice(i + 1)]).map(rest => [item, ...rest]))
  }
  const ids = (br: readonly BlastRadiusImpact[]): string[] => br.map(e => e.findingId ?? '?').sort()
  // ---------------------------------------------------------------------------------------------
  // D2=B unified origin policy
  // ---------------------------------------------------------------------------------------------
  test('D2=B: distinct loopback ports never collapse without a declared alias, across every entry point', () => {
    const distinctPairs: Array<[string, string]> = [
      ['http://localhost:3000', 'http://localhost:3001'],
      ['http://127.0.0.1:4201', 'http://localhost:4202'],
    ]
    for (const [a, b] of distinctPairs) {
      assert.equal(createOriginPolicy().equivalent(a, b), false, `createOriginPolicy ${a} ${b}`)
      assert.equal(createOriginPolicy(new Map()).equivalent(a, b), false, `Map policy ${a} ${b}`)
      assert.equal(DEFAULT_ORIGIN_POLICY.equivalent(a, b), false)
      assert.equal(defaultOriginPolicy.equivalent(a, b), false)
      assert.equal(originsEquivalent(a, b), false)
      assert.equal(originsEquivalentForAgentProofDedupe(a, b, '/v1/orders/:id'), false, 'non-root routes no longer widen equivalence')
      assert.equal(originsEquivalentForAgentProofDedupe(a, b), false)
      assert.equal(compositeChainOriginsEquivalent(a, b), false)
      assert.deepEqual(dedupe({ origin: a }, { origin: b }), { duplicate: false, rejectedBy: 'origin' })
    }
    assert.strictEqual(defaultOriginPolicy, DEFAULT_ORIGIN_POLICY)
    assert.strictEqual(DEFAULT_DEDUP_POLICY.origin, DEFAULT_ORIGIN_POLICY)
    assert.strictEqual(dedupIndex.originsEquivalent, originsEquivalent)
  })
  test('D2=B: loopback spellings alias only on the same scheme + effective port; scheme/port mismatches stay strict', () => {
    const same = ['http://localhost:3000', 'http://127.0.0.1:3000', 'http://[::1]:3000']
    for (const a of same) for (const b of same) {
      assert.equal(originsEquivalent(a, b), true, `${a} ~ ${b}`)
      assert.equal(originsEquivalentForAgentProofDedupe(a, b, '/'), true)
      assert.equal(compositeChainOriginsEquivalent(a, b), true)
      assert.equal(dedupe({ origin: a }, { origin: b }).duplicate, true)
    }
    assert.equal(originsEquivalent('http://localhost:3000', 'https://localhost:3000'), false, 'scheme mismatch')
    assert.equal(originsEquivalent('http://app.example.test:80', 'http://app.example.test:8080'), false, 'port mismatch')
    assert.equal(originsEquivalent('http://app.example.test', 'http://app.example.test:80'), true, 'implicit :80 == explicit :80')
    assert.equal(originsEquivalent('https://app.example.test', 'https://app.example.test:443'), true, 'implicit :443 == explicit :443')
    assert.equal(originsEquivalent('https://app.example.test', 'http://app.example.test:443'), false)
    assert.equal(originsEquivalent('http://localhost', 'http://127.0.0.1:80'), true)
    assert.equal(originsEquivalent(null, 'http://localhost:3000'), false)
  })
  test('D2=B: declared topology aliases collapse via OriginAliasRule[] and via Map declarations', () => {
    const ruleDeclared = createOriginPolicy([{ origins: ['http://127.0.0.1:4201', 'http://127.0.0.1:4202'], reason: 'proxy -> upstream' }])
    const mapDeclared = createOriginPolicy(new Map<string, string | readonly string[]>([
      ['http://127.0.0.1:4201', 'http://127.0.0.1:4202'],
      ['https://edge.example.test', ['http://localhost:9000', 'http://localhost:9001']],
    ]))
    for (const policy of [ruleDeclared, mapDeclared]) {
      assert.equal(policy.equivalent('http://localhost:4201', 'http://localhost:4202'), true)
      assert.equal(originsEquivalent('http://127.0.0.1:4201', 'http://[::1]:4202', policy), true)
      assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://localhost:4202', '/', policy), true)
      assert.equal(compositeChainOriginsEquivalent('http://127.0.0.1:4201', 'http://127.0.0.1:4202', policy), true)
      assert.equal(dedupe({ origin: 'http://127.0.0.1:4201' }, { origin: 'http://127.0.0.1:4202' }, { origin: policy }).duplicate, true)
      assert.equal(policy.equivalent('http://127.0.0.1:4201', 'http://127.0.0.1:4203'), false, 'undeclared port stays distinct')
    }
    assert.equal(mapDeclared.equivalent('https://edge.example.test', 'http://127.0.0.1:9001'), true)
    assert.equal(mapDeclared.equivalent('http://localhost:9000', 'http://localhost:9001'), true, 'one map entry is one alias group')
    assert.equal(mapDeclared.declaredAliases.length, 2)
    assert.ok(Object.isFrozen(mapDeclared.declaredAliases))
    assert.throws(() => createOriginPolicy(new Map([['https://a.example.test', 'https://b.example.test/path']])), /invalid http\(s\) origin/)
    assert.throws(() => createOriginPolicy(new Map([['https://a.example.test', [] as string[]]])), /at least two origins/)
  })
  test('D2=B: dedupe.ts surface predicates use the unified policy (same-port alias merges, distinct ports never)', () => {
    const base = { cwe: 'CWE-639', endpoint: '/v1/orders/:id', method: 'GET' }
    assert.equal(sameFindingPredicate({ ...base, origin: 'http://localhost:3000' }, { ...base, origin: 'http://127.0.0.1:3000' }), true)
    assert.equal(sameFindingPredicate({ ...base, origin: 'http://localhost:3000' }, { ...base, origin: 'http://localhost:3001' }), false)
    const declared = createOriginPolicy(new Map([['http://localhost:3000', 'http://localhost:3001']]))
    assert.equal(sameFindingPredicate({ ...base, origin: 'http://localhost:3000' }, { ...base, origin: 'http://localhost:3001' }, declared), true)
    const cand: DedupeCandidate = { origin: 'http://localhost:3000', title: 'a', severity: 'high', cwe: 'CWE-639' }
    const rows: ExistingFindingRef[] = [
      { id: 'alias', origin: 'http://127.0.0.1:3000', title: 'b', status: 'confirmed', severity: 'high', cwe: 'CWE-639' },
      { id: 'twin', origin: 'http://127.0.0.1:3001', title: 'c', status: 'confirmed', severity: 'high', cwe: 'CWE-639' },
    ]
    assert.deepEqual(findNearbyFindings(cand, rows).map(r => r.id), ['alias'])
    assert.deepEqual(findNearbyFindings(cand, rows, undefined, declared).map(r => r.id).sort(), ['alias', 'twin'])
  })
  // ---------------------------------------------------------------------------------------------
  // RootViolationEdge extraction + equivalence
  // ---------------------------------------------------------------------------------------------
  test('extractRootViolationEdge: last non-generic capability-mint hop becomes the normalized root edge', () => {
    const s = subjectOf({ id: 'a', method: 'GET', path: '/v1/projects/7/settings' }, { entityId: 'Grant-1' }, { vulnClass: 'idor' })
    assert.deepEqual(extractRootViolationEdge(s), {
      origin: ORIGIN,
      rootStepMethod: 'POST',
      rootStepRouteTemplate: '/v1/grants',
      boundaryClass: 'acquired_capability_lineage',
      sourcePrincipal: null,
      targetAuthority: 'grant-1',
      acquiredCapabilityKind: 'grant_handle',
      vulnFamily: null,
      identityEvidenceKey: null,
    }, 'terminal-independent: the family is the ROOT hop\'s own verified class (wildcard when absent)')
    // A concrete root entity id in the path is the root authority when no entityId is declared.
    const pathAuthority = extractRootViolationEdge(subjectOf({ id: 'b', method: 'GET', path: '/v1/x' }, { path: '/v1/teams/42/grants' }))
    assert.equal(pathAuthority?.rootStepRouteTemplate, '/v1/teams/:id/grants')
    assert.equal(pathAuthority?.targetAuthority, 'path:/v1/teams/42/grants')
    // Explicit edges are normalized (origin, upper-case method, template, canonical family).
    const explicit: RootViolationEdge = {
      origin: 'HTTPS://APP.example.test/', rootStepMethod: 'post', rootStepRouteTemplate: '/V1/Grants/', boundaryClass: 'authz_boundary',
      sourcePrincipal: ' user-1 ', targetAuthority: null, acquiredCapabilityKind: null, vulnFamily: 'bola',
    }
    assert.deepEqual(extractRootViolationEdge({ origin: ORIGIN, rootViolationEdge: explicit }), {
      origin: ORIGIN, rootStepMethod: 'POST', rootStepRouteTemplate: '/v1/grants', boundaryClass: 'authz_boundary',
      sourcePrincipal: 'user-1', targetAuthority: null, acquiredCapabilityKind: null, vulnFamily: 'authorization', identityEvidenceKey: null,
    })
    assert.ok(Object.isFrozen(extractRootViolationEdge(s)))
  })
  test('extractRootViolationEdge: null for plain single-hop findings, missing family, and generic auth-only roots', () => {
    assert.equal(extractRootViolationEdge({ origin: ORIGIN, method: 'GET', endpoint: '/v1/a' }), null)
    assert.equal(extractRootViolationEdge({ origin: ORIGIN, vulnClass: 'bola', compositeReceipt: { hops: [{ hopId: 'h', target: { method: 'GET', pathAndQuery: '/v1/a' }, producedCapabilities: ['x'] }] } }), null)
    const noFamily = subjectOf({ id: 'a', method: 'GET', path: '/v1/a' }, {})
    assert.equal(extractRootViolationEdge({ ...noFamily, vulnClass: null, compositeReceipt: { ...(noFamily.compositeReceipt as object), terminalVulnClass: undefined } })?.vulnFamily, null, 'a missing terminal family no longer erases the root')
    for (const path of ['/login', '/api/session', '/oauth/token', '/auth/refresh', '/healthz', '/me']) {
      assert.equal(extractRootViolationEdge(subjectOf({ id: 'g', method: 'GET', path: '/v1/a' }, { path })), null, path)
    }
    // A generic route is a root ONLY with credential-lineage class + concrete identity evidence.
    const revokedNoIdentity = { boundaryClass: 'revoked_credential_reuse', sourcePrincipal: 'user-7' }
    assert.equal(extractRootViolationEdge(subjectOf({ id: 'r', method: 'GET', path: '/v1/a' }, { path: '/oauth/token', rootBoundary: revokedNoIdentity })), null)
    const authzOnGeneric = { boundaryClass: 'authz_boundary', identityEvidenceKey: 'credential:k-1' }
    assert.equal(extractRootViolationEdge(subjectOf({ id: 'r', method: 'GET', path: '/v1/a' }, { path: '/login', rootBoundary: authzOnGeneric })), null)
    const revoked = { boundaryClass: 'revoked_credential_reuse', identityEvidenceKey: 'credential:k-1' }
    assert.equal(extractRootViolationEdge(subjectOf({ id: 'r', method: 'GET', path: '/v1/a' }, { path: '/oauth/token', rootBoundary: revoked }))?.boundaryClass, 'revoked_credential_reuse')
    // An unknown boundary class is ignored (falls back to capability lineage only when the hop mints).
    assert.equal(extractRootViolationEdge({ origin: ORIGIN, rootViolationEdge: { ...extractRootViolationEdge(subjectOf({ id: 'z', method: 'GET', path: '/v1/a' }, {}))!, boundaryClass: 'other' as never } }), null)
  })
  test('rootViolationEdgesEquivalent: strict origin/family/class/route and no conflicting identity anchors', () => {
    const edge = extractRootViolationEdge(subjectOf({ id: 'a', method: 'GET', path: '/v1/a' }, { entityId: 'grant-1' }))!
    const p = DEFAULT_DEDUP_POLICY
    assert.equal(rootViolationEdgesEquivalent(edge, { ...edge }, p), true)
    assert.equal(rootViolationEdgesEquivalent(edge, { ...edge, origin: 'https://other.example.test' }, p), false)
    assert.equal(rootViolationEdgesEquivalent({ ...edge, vulnFamily: 'bola' }, { ...edge, vulnFamily: 'sqli' }, p), false)
    assert.equal(rootViolationEdgesEquivalent(edge, { ...edge, vulnFamily: 'sqli' }, p), true, 'an absent root-hop family is a wildcard')
    assert.equal(rootViolationEdgesEquivalent(edge, { ...edge, boundaryClass: 'cross_tenant_mint' }, p), false)
    assert.equal(rootViolationEdgesEquivalent(edge, { ...edge, rootStepRouteTemplate: '/v1/invites' }, p), false)
    assert.equal(rootViolationEdgesEquivalent(edge, { ...edge, rootStepMethod: 'PUT' }, p), false)
    assert.equal(rootViolationEdgesEquivalent(edge, { ...edge, rootStepMethod: null }, p), true)
    for (const field of ['targetAuthority', 'acquiredCapabilityKind', 'identityEvidenceKey'] as const) {
      assert.equal(rootViolationEdgesEquivalent({ ...edge, [field]: 'x-1' }, { ...edge, [field]: 'x-2' }, p), false, `${field} conflict`)
      assert.equal(rootViolationEdgesEquivalent({ ...edge, [field]: 'x-1' }, { ...edge, [field]: null }, p), true, `${field} one-sided`)
    }
    // Distinct authenticated callers on a host-anchored mint route share the broken mint root; non-mint boundaries stay strict.
    assert.equal(rootViolationEdgesEquivalent({ ...edge, sourcePrincipal: 'x-1' }, { ...edge, sourcePrincipal: 'x-2' }, p), true, 'anchored mint sourcePrincipal equivalence')
    const nonMintEdge: RootViolationEdge = { ...edge, boundaryClass: 'authz_boundary' }
    assert.equal(rootViolationEdgesEquivalent({ ...nonMintEdge, sourcePrincipal: 'x-1' }, { ...nonMintEdge, sourcePrincipal: 'x-2' }, p), false, 'non-mint sourcePrincipal conflict')
    assert.equal(rootViolationEdgesEquivalent({ ...nonMintEdge, sourcePrincipal: 'x-1' }, { ...nonMintEdge, sourcePrincipal: null }, p), true, 'non-mint sourcePrincipal one-sided')
  })
  // ---------------------------------------------------------------------------------------------
  // Quotient collapse + highest-impact promotion
  // ---------------------------------------------------------------------------------------------
  test('quotient: 4 lateral effects of 1 broken capability edge collapse to 1 primary + 3 blast-radius entries in every arrival order', () => {
    const root: RootSpec = { entityId: 'grant-1' }
    const lateral = [
      subjectOf({ id: 'meta', method: 'GET', path: '/v1/projects/7/settings', severity: 'low' }, root),
      subjectOf({ id: 'secret', method: 'GET', path: '/v1/projects/7/secrets', severity: 'high', oracle: 'secret_disclosure' }, root),
      subjectOf({ id: 'data', method: 'GET', path: '/v1/members/3', severity: 'medium', impactTier: 'data_read' }, root),
      subjectOf({ id: 'mutate', method: 'DELETE', path: '/v1/projects/7', severity: 'critical' }, root),
    ]
    let reference: readonly BlastRadiusImpact[] | null = null
    for (const order of permutations(lateral)) {
      const out = collapseAll(order)
      assert.equal(out.length, 1, order.map(s => s.findingId).join(','))
      assert.equal(out[0]!.primary.findingId, 'mutate')
      assert.deepEqual(ids(out[0]!.blastRadius), ['data', 'meta', 'secret'])
      reference ??= out[0]!.blastRadius
      assert.deepEqual(out[0]!.blastRadius, reference, 'deterministic blast radius')
    }
    assert.deepEqual(reference!.map(e => e.findingId), ['secret', 'data', 'meta'], 'sorted by descending impact')
    const d = dedupe(lateral[0]!, lateral[3]!)
    assert.deepEqual(
      { ...d, blastRadiusEntry: d.blastRadiusEntry?.findingId },
      { duplicate: true, rejectedBy: null, reason: 'root_violation_quotient', shouldPromoteCandidate: false, blastRadiusEntry: 'meta' },
    )
    assert.equal(dedupe(lateral[3]!, lateral[0]!).shouldPromoteCandidate, true)
  })
  test('quotient: 6 downstream calls on 1 revoked credential collapse to 1 primary + 5 deduplicated lateral effects', () => {
    const root: RootSpec = {
      path: '/oauth/token',
      rootBoundary: { boundaryClass: 'revoked_credential_reuse', identityEvidenceKey: 'credential:rk-1', sourcePrincipal: 'user-7' },
    }
    const calls: Terminal[] = [
      { id: 'c1', method: 'GET', path: '/v1/profile/settings', severity: 'low' },
      { id: 'c2', method: 'GET', path: '/v1/invoices/11', severity: 'medium', impactTier: 'data_read' },
      { id: 'c3', method: 'GET', path: '/v1/keys', severity: 'high', impactTier: 'secret_read' },
      { id: 'c4', method: 'POST', path: '/v1/admin/users', severity: 'critical', oracle: 'privilege_escalation' },
      { id: 'c5', method: 'GET', path: '/v1/reports/2', severity: 'medium' },
      { id: 'c6', method: 'GET', path: '/v1/audit-log', severity: 'low' },
    ]
    const subjects = calls.map(c => subjectOf(c, root, { vulnClass: 'temporal_revocation' }))
    const replay = subjectOf({ id: 'c2-replay', method: 'GET', path: '/v1/invoices/99', severity: 'medium', impactTier: 'data_read' }, root, { vulnClass: 'temporal_revocation' })
    for (const order of [subjects, [...subjects].reverse(), [...subjects.slice(3), replay, ...subjects.slice(0, 3)]]) {
      const out = collapseAll(order)
      assert.equal(out.length, 1)
      assert.equal(out[0]!.primary.findingId, 'c4')
      assert.equal(out[0]!.blastRadius.length, 5, 'the replayed call is the same lateral effect')
      assert.deepEqual(ids(out[0]!.blastRadius).map(id => id.replace('-replay', '')), ['c1', 'c2', 'c3', 'c5', 'c6'])
    }
  })
  test('quotient: genuinely distinct root violations on one origin stay separate findings', () => {
    const t1: Terminal = { id: 'x', method: 'GET', path: '/v1/projects/7/settings' }
    const t2: Terminal = { id: 'y', method: 'DELETE', path: '/v1/projects/7' }
    const pairs: Array<[string, DedupSubject, DedupSubject]> = [
      ['distinct root routes', subjectOf(t1, { entityId: 'g-1' }), subjectOf(t2, { entityId: 'g-1', path: '/v1/invites' })],
      ['distinct root entities', subjectOf(t1, { entityId: 'g-1' }), subjectOf(t2, { entityId: 'g-2' })],
      ['distinct capability kinds', subjectOf(t1, { entityId: 'g-1', caps: ['a'] }), subjectOf(t2, { entityId: 'g-1', caps: ['b'] })],
      ['injection terminal vs authz terminal', subjectOf(t1, { entityId: 'g-1' }, { vulnClass: 'sqli' }), subjectOf(t2, { entityId: 'g-1' }, { vulnClass: 'bola' })],
      ['injection vs economic', subjectOf(t1, { entityId: 'g-1' }, { vulnClass: 'command_injection' }), subjectOf(t2, { entityId: 'g-1' }, { vulnClass: 'race_condition' })],
      ['unanchored shared mint', subjectOf(t1, {}), subjectOf(t2, {})],
      ['generic login-only shared hop', subjectOf(t1, { path: '/login' }), subjectOf(t2, { path: '/login' })],
      ['distinct revoked credentials', ...(['rk-1', 'rk-2'].map((k, i) => subjectOf(i ? t2 : t1, {
        path: '/oauth/token', rootBoundary: { boundaryClass: 'revoked_credential_reuse', identityEvidenceKey: `credential:${k}` },
      }, { vulnClass: 'temporal_revocation' })) as [DedupSubject, DedupSubject])],
      ['distinct forged principals', ...(['p-1', 'p-2'].map((k, i) => subjectOf(i ? t2 : t1, {
        path: '/v1/sessions/exchange', rootBoundary: { boundaryClass: 'forged_principal', sourcePrincipal: k },
      }, { vulnClass: 'jwt_forgery' })) as [DedupSubject, DedupSubject])],
      ['plain single-hop findings', { origin: ORIGIN, method: 'GET', endpoint: '/v1/a', vulnClass: 'bola' }, { origin: ORIGIN, method: 'GET', endpoint: '/v1/b', vulnClass: 'bola' }],
    ]
    for (const [label, a, b] of pairs) {
      assert.equal(collapseAll([a, b]).length, 2, label)
      assert.equal(rootViolationQuotient.matches(a, b, DEFAULT_DEDUP_POLICY), false, label)
      assert.equal(dedupe(a, b).duplicate, false, label)
      assert.equal(dedupe(a, b).reason, undefined, label)
    }
    // Same terminal but distinct roots: constraints match, yet distinct root edges reject.
    assert.deepEqual(dedupe(subjectOf(t1, { entityId: 'g-1' }), subjectOf(t1, { entityId: 'g-2' })), { duplicate: false, rejectedBy: 'root_violation_quotient' })
    assert.deepEqual(dedupe(subjectOf(t1, { entityId: 'g-1' }), subjectOf(t1, { entityId: 'g-1' })), { duplicate: true, rejectedBy: null })
    // Quotient-only table.
    assert.deepEqual(dedupe(pairs[0]![1], pairs[0]![2], DEFAULT_DEDUP_POLICY, [rootViolationQuotient]), { duplicate: false, rejectedBy: 'root_violation_quotient' })
    assert.equal(dedupe(subjectOf(t1, { entityId: 'g-1' }), subjectOf(t2, { entityId: 'g-1' }), DEFAULT_DEDUP_POLICY, [rootViolationQuotient]).reason, 'root_violation_quotient')
    assert.deepEqual(DEDUP_RULES.map(r => r.id), ['origin', 'method', 'endpoint', 'root_violation_quotient'])
  })
  test('quotient: twin services on distinct ports stay distinct unless a topology alias is declared', () => {
    const root: RootSpec = { entityId: 'g-1' }
    const a = subjectOf({ id: 'a', method: 'GET', path: '/v1/projects/7/settings' }, root, { origin: 'http://127.0.0.1:4301' })
    const b = subjectOf({ id: 'b', method: 'DELETE', path: '/v1/projects/7' }, root, { origin: 'http://127.0.0.1:4302' })
    assert.equal(collapseAll([a, b]).length, 2)
    assert.deepEqual(dedupe(a, b), { duplicate: false, rejectedBy: 'origin' })
    const alias: DedupPolicy = { origin: createOriginPolicy(new Map([['http://127.0.0.1:4301', 'http://127.0.0.1:4302']])) }
    const out = collapseAll([a, b], alias)
    assert.equal(out.length, 1)
    assert.equal(out[0]!.primary.findingId, 'b')
    assert.deepEqual(ids(out[0]!.blastRadius), ['a'])
    const sameHostAlias = subjectOf({ id: 'c', method: 'GET', path: '/v1/members/3' }, root, { origin: 'http://localhost:4301' })
    assert.equal(collapseAll([a, sameHostAlias]).length, 1, 'same-port loopback alias shares the root')
  })
  // ---------------------------------------------------------------------------------------------
  // Impact ranking + blast-radius rollup
  // ---------------------------------------------------------------------------------------------
  test('computeSubjectImpactRank / compareImpactDepth: tier, then depth, verified edges, oracle presence, severity', () => {
    // A family label with no impact semantics, so the tier comes from method / oracle / explicit tier only.
    const at = (t: Partial<Terminal>, opts: { extraHops?: number } = {}): DedupSubject => ({
      ...subjectOf({ id: 'i', method: 'GET', path: '/v1/a', ...t }, {}, { vulnClass: 'open_redirect' }),
      compositeReceipt: chainReceipt({}, { method: t.method ?? 'GET', path: t.path ?? '/v1/a' }, { ...opts, vulnClass: 'open_redirect' }),
    })
    assert.equal(computeSubjectImpactRank(at({ method: 'DELETE' })), 4)
    assert.equal(computeSubjectImpactRank(at({ oracle: 'admin_takeover' })), 4)
    assert.equal(computeSubjectImpactRank(at({ oracle: 'credential_disclosure' })), 3)
    assert.equal(computeSubjectImpactRank(at({ impactTier: 'data_read' })), 2)
    assert.equal(computeSubjectImpactRank({ origin: ORIGIN, method: 'GET' }), 1)
    assert.equal(computeSubjectImpactRank({ origin: ORIGIN }), 0)
    const ladder = [at({ method: 'PATCH' }), at({ oracle: 'secret_read' }), at({ impactTier: 'data_read' }), at({})]
    for (let i = 0; i < ladder.length; i += 1) for (let j = 0; j < ladder.length; j += 1) {
      assert.equal(Math.sign(compareImpactDepth(ladder[i]!, ladder[j]!)), Math.sign(j - i), `${i} vs ${j}`)
    }
    assert.ok(compareImpactDepth(at({}, { extraHops: 2 }), at({})) > 0, 'deeper chain outranks on a tier tie')
    assert.ok(compareImpactDepth(at({ severity: 'critical' }), at({ severity: 'low' })) > 0, 'severity breaks the final tie')
    assert.equal(compareImpactDepth(at({}), at({})), 0)
  })
  test('rollupBlastRadius: dedupes equivalent effects, keeps higher rank + findingId, sorts deterministically, bounds, stays immutable', () => {
    const p = DEFAULT_DEDUP_POLICY
    const e = (o: Partial<BlastRadiusImpact>): BlastRadiusImpact => ({ origin: ORIGIN, method: 'GET', routeTemplate: '/v1/a', impactRank: 10, ...o })
    const seed = Object.freeze([e({ findingId: 'f-low', impactRank: 10 })])
    const merged = rollupBlastRadius(seed, e({ routeTemplate: '/v1/A/', method: 'get', impactRank: 30 }), p)
    assert.deepEqual(merged, [{ origin: ORIGIN, method: 'GET', routeTemplate: '/v1/a', terminalOracleFamily: null, impactRank: 30, findingId: 'f-low' }])
    assert.equal(seed[0]!.impactRank, 10, 'input never mutated')
    assert.ok(Object.isFrozen(merged) && Object.isFrozen(merged[0]))
    // Loopback same-port spelling collapses; distinct oracle family / method / port do not.
    assert.equal(rollupBlastRadius([e({ origin: 'http://localhost:3000' })], e({ origin: 'http://127.0.0.1:3000' }), p).length, 1)
    assert.equal(rollupBlastRadius([e({})], e({ terminalOracleFamily: 'secret_read' }), p).length, 2)
    assert.equal(rollupBlastRadius([e({})], e({ method: 'POST' }), p).length, 2)
    assert.equal(rollupBlastRadius([e({ origin: 'http://localhost:3000' })], e({ origin: 'http://localhost:3001' }), p).length, 2)
    assert.equal(blastRadiusImpactsEquivalent(e({ origin: 'http://localhost:3000' }), e({ origin: 'http://[::1]:3000' }), p), true)
    // Deterministic sort: rank desc, then origin, route, method.
    const many = [e({ routeTemplate: '/v1/b' }), e({ routeTemplate: '/v1/a', method: 'POST' }), e({ impactRank: 40, routeTemplate: '/v1/z' }), e({ origin: 'https://a.example.test' })]
    const folded = many.reduce<readonly BlastRadiusImpact[]>((acc, x) => rollupBlastRadius(acc, x, p), [])
    const reversed = [...many].reverse().reduce<readonly BlastRadiusImpact[]>((acc, x) => rollupBlastRadius(acc, x, p), [])
    assert.deepEqual(folded, reversed)
    assert.deepEqual(folded.map(x => `${x.impactRank} ${x.origin} ${x.routeTemplate} ${x.method}`), [
      `40 ${ORIGIN} /v1/z GET`,
      '10 https://a.example.test /v1/a GET',
      `10 ${ORIGIN} /v1/a POST`,
      `10 ${ORIGIN} /v1/b GET`,
    ])
    // Bounded.
    const wide = Array.from({ length: 40 }, (_, i) => e({ routeTemplate: `/v1/r${i}`, impactRank: i }))
    const bounded = wide.reduce<readonly BlastRadiusImpact[]>((acc, x) => rollupBlastRadius(acc, x, p), [])
    assert.equal(bounded.length, 16)
    assert.equal(bounded[0]!.impactRank, 39)
    assert.equal(rollupBlastRadius(wide, e({}), p, 3).length, 3)
    assert.equal(rollupBlastRadius(wide, e({}), p, 0).length, 0)
    assert.equal(rollupBlastRadius(wide, e({}), p, Number.NaN).length, 16)
  })
  // ---------------------------------------------------------------------------------------------
  // Wiring: composite-chain dedup + submission dedup
  // ---------------------------------------------------------------------------------------------
  function chainFinding(id: string, t: Terminal, root: RootSpec, severity: Finding['severity']): Finding {
    return {
      id, origin: ORIGIN, title: `chain ${id}`, status: 'confirmed', severity, reason: `${id}-reason`, remediation: 'r', evidenceIds: [id],
      scopeRevision: 1, findingKind: 'multi_step_chain',
      evidence: { compositeReceipt: chainReceipt(root, t), terminalOracleFamily: t.oracle },
    } as Finding
  }
  test('mergeChainFindingWithCompositeUpgrade: shared root promotes the higher-impact terminal and rolls the other into evidence.blastRadius', () => {
    const read = chainFinding('read', { id: 'read', method: 'GET', path: '/v1/projects/7/settings' }, { entityId: 'g-1' }, 'medium')
    const write = chainFinding('write', { id: 'write', method: 'PUT', path: '/v1/projects/7/owner' }, { entityId: 'g-1' }, 'high')
    for (const [existing, incoming] of [[read, write], [write, read]] as const) {
      const merged = mergeChainFindingWithCompositeUpgrade(existing, incoming) as Finding & { evidence?: Record<string, unknown> }
      assert.equal(merged.reason, 'write-reason', 'higher-impact terminal is the primary')
      const br = merged.evidence?.blastRadius as BlastRadiusImpact[]
      assert.deepEqual(br.map(x => [x.method, x.routeTemplate, x.findingId]), [['GET', '/v1/projects/:id/settings', 'read']])
    }
    const otherRoot = chainFinding('other', { id: 'other', method: 'PUT', path: '/v1/projects/7/owner' }, { entityId: 'g-2' }, 'high')
    const plain = mergeChainFindingWithCompositeUpgrade(read, otherRoot) as Finding & { evidence?: Record<string, unknown> }
    assert.equal(plain.evidence?.blastRadius, undefined, 'distinct roots never gain a blast radius')
  })
  test('resolveCompositeSupersessionMatch: anchored shared-root quotient is the final fallback; unanchored roots never collapse', () => {
    const exact = (a: { origin: string; method: string | null; normalizedEndpoint: string }, b: typeof a) =>
      a.origin === b.origin && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint
    const base = { incomingOrigin: ORIGIN, earlierOrigin: ORIGIN, endpointsMatchExact: exact, incomingUpstreamNonGeneric: [], earlierEndpoints: [] }
    const settings = chainReceipt({ entityId: 'g-1' }, { method: 'GET', path: '/v1/projects/7/settings' })
    const secrets = chainReceipt({ entityId: 'g-1' }, { method: 'GET', path: '/v1/members/3/keys' })
    const fwd = resolveCompositeSupersessionMatch({ ...base, incomingReceipt: secrets, incomingOracleFamily: 'secret_read', earlierCompReceipt: settings })
    assert.deepEqual(fwd, {
      direction: 'incoming_supersedes_earlier',
      matched: [{ origin: ORIGIN, method: 'GET', normalizedEndpoint: '/v1/projects/:id/settings' }],
      rootViolationQuotient: true,
    })
    const rev = resolveCompositeSupersessionMatch({ ...base, incomingReceipt: settings, earlierCompReceipt: secrets, earlierOracleFamily: 'secret_read' })
    assert.equal(rev.direction, 'earlier_supersedes_incoming')
    const unanchoredA = chainReceipt({}, { method: 'GET', path: '/v1/projects/7/settings' })
    const unanchoredB = chainReceipt({}, { method: 'GET', path: '/v1/members/3/keys' })
    assert.deepEqual(resolveCompositeSupersessionMatch({ ...base, incomingReceipt: unanchoredA, earlierCompReceipt: unanchoredB }), { direction: 'none', matched: [] })
    const otherEntity = chainReceipt({ entityId: 'g-2' }, { method: 'GET', path: '/v1/members/3/keys' })
    assert.deepEqual(resolveCompositeSupersessionMatch({ ...base, incomingReceipt: otherEntity, earlierCompReceipt: settings }), { direction: 'none', matched: [] })
    const twinPort = resolveCompositeSupersessionMatch({ ...base, earlierOrigin: 'http://127.0.0.1:4401', incomingOrigin: 'http://127.0.0.1:4402', incomingReceipt: secrets, earlierCompReceipt: settings })
    assert.equal(twinPort.direction, 'none')
  })
  test('matchesSameClassCompositeDuplicateRow honors a declared origin policy', () => {
    const r = chainReceipt({}, { method: 'POST', path: '/v1/checkout' })
    const sig = extractCompositeChainDedupSignature({ origin: 'http://127.0.0.1:4501', compositeReceipt: r })
    const row = { finding: { ...chainFinding('row', { id: 'row', method: 'POST', path: '/v1/checkout' }, {}, 'high'), origin: 'http://127.0.0.1:4502' } }
    assert.equal(matchesSameClassCompositeDuplicateRow('http://127.0.0.1:4501', sig, row).matched, false)
    const declared = createOriginPolicy([{ origins: ['http://127.0.0.1:4501', 'http://127.0.0.1:4502'] }])
    assert.equal(matchesSameClassCompositeDuplicateRow('http://127.0.0.1:4501', sig, row, declared).matched, true)
  })
  test('evaluateSubmissionDedupe: shared-root lateral submissions collapse through the quotient; plain submissions are unaffected', async () => {
    const root: RootSpec = { entityId: 'g-1' }
    const existing: ExistingFindingRef = {
      id: 'primary', origin: ORIGIN, title: 'Project settings exposure', status: 'confirmed', severity: 'medium', cwe: 'CWE-639', category: 'bola',
      method: 'GET', endpoint: '/v1/projects/7/settings', vulnClass: 'bola',
      compositeReceipt: chainReceipt(root, { method: 'GET', path: '/v1/projects/7/settings' }),
    }
    const lateralWrite: DedupeCandidate = {
      origin: ORIGIN, title: 'Project ownership transfer', severity: 'high', cwe: 'CWE-639', category: 'bola',
      method: 'PUT', endpoint: '/v1/projects/7/owner', vulnClass: 'bola',
      compositeReceipt: chainReceipt(root, { method: 'PUT', path: '/v1/projects/7/owner' }),
    }
    const up = await evaluateSubmissionDedupe({ candidate: lateralWrite, existingFindings: [existing] })
    assert.deepEqual([up.action, up.duplicateOfId, up.reason, up.shouldUpgrade], ['upgrade_existing', 'primary', 'root_violation_quotient', true])
    const lateralRead = { ...lateralWrite, severity: 'low' as const, method: 'GET', endpoint: '/v1/members/3', compositeReceipt: chainReceipt(root, { method: 'GET', path: '/v1/members/3' }) }
    const rej = await evaluateSubmissionDedupe({ candidate: lateralRead, existingFindings: [existing] })
    assert.deepEqual([rej.action, rej.reason], ['reject_duplicate', 'root_violation_quotient'])
    const distinctRoot = { ...lateralWrite, compositeReceipt: chainReceipt({ entityId: 'g-2' }, { method: 'PUT', path: '/v1/projects/7/owner' }) }
    const acc = await evaluateSubmissionDedupe({ candidate: distinctRoot, existingFindings: [existing] })
    assert.deepEqual([acc.action, acc.reason], ['accept', undefined])
    const { compositeReceipt: _drop, ...plain } = lateralWrite
    assert.equal((await evaluateSubmissionDedupe({ candidate: plain, existingFindings: [existing] })).action, 'accept')
  })
})
