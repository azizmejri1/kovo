/**
 * W3-C — Assignments pipeline: `AssignmentLedger`, `AssignmentPipeline`, typed
 * `AssignmentRunner<K>` lanes over `RunScope`, plus the 5 D3=A ledger-tracked moves into
 * `src/server/orchestration/assignments/`. Hermetic: no Docker, network, or database.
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
import {
  ASSIGNMENT_LANE_TO_KIND,
  createAssignmentLedger,
  createAssignmentPipeline,
  createLaneAssignmentPlan,
  type AssignmentPipelineEvent,
  type AssignmentRunnerRegistry,
} from '../src/server/orchestration/assignments/index.ts'
import { createRunScope } from '../src/server/orchestration/spi.ts'
import type { Assignment, AssignmentRunner } from '../src/server/orchestration/spi.ts'
import type { AssignmentKind, AssignmentOutcome, AssignmentPlan } from '../src/server/orchestration/state/types.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const MOVED = ['exec-dispatch', 'exec-worker-runner', 'exec-floor-lane', 'assignment-brief', 'oob-drain'] as const

function plan(id: string, runId = 'run-a', kind: AssignmentKind = 'investigation'): AssignmentPlan {
  return { id, runId, kind }
}

function outcome(id: string, status: AssignmentOutcome['status'] = 'completed', kind: AssignmentKind = 'investigation'): AssignmentOutcome {
  return { assignmentId: id, kind, status }
}

function runner<K extends AssignmentKind>(
  kind: K,
  calls: Assignment[],
  impl?: (a: Assignment<K>) => Promise<AssignmentOutcome<K>>,
): AssignmentRunner<K> {
  return {
    kind,
    async run(a) {
      calls.push(a)
      return impl ? impl(a) : { assignmentId: a.id, kind, status: 'completed', summary: `${kind}:${a.id}` }
    },
  }
}

describe('1. Shim parity for the 5 moved assignment modules', () => {
  for (const name of MOVED) {
    test(`src/server/${name}.ts is a pure export * shim with identity-equal exports`, async () => {
      const shimText = readFileSync(join(REPO_ROOT, 'src/server', `${name}.ts`), 'utf8')
      assert.equal(shimText, `export * from './orchestration/assignments/${name}.ts'\n`)
      const shim = await import(`../src/server/${name}.ts`) as Record<string, unknown>
      const canonical = await import(`../src/server/orchestration/assignments/${name}.ts`) as Record<string, unknown>
      assert.deepEqual(Object.keys(shim).sort(), Object.keys(canonical).sort())
      assert.ok(Object.keys(canonical).length > 0)
      for (const key of Object.keys(canonical)) assert.equal(shim[key], canonical[key], `${name}.${key}`)
    })
  }
})

describe('2. Scoped W3-C move-ledger entries', () => {
  test('exactly the 5 orchestration/assignments W3 moves, fingerprinted, resolvable, shim-expiring at W4-D', () => {
    const ledger = loadRepoMoveLedger(REPO_ROOT)
    const mine = ledger.moves.filter(m => m.wave === 'W3' && m.to.startsWith('src/server/orchestration/assignments/'))
    assert.deepEqual(
      mine.map(m => `${m.from}->${m.to}`).sort(),
      MOVED.map(name => `src/server/${name}.ts->src/server/orchestration/assignments/${name}.ts`).sort(),
    )
    for (const m of mine) {
      assert.equal(m.kind, 'move')
      assert.equal(m.shimExpiresWave, 'W4-D')
      assert.equal(resolveCanonicalPath(m.from, ledger), m.to)
      assert.equal(typeof m.astFingerprint, 'string')
      assert.equal(m.astFingerprint!.length, 64)
      assert.equal(computeDeclarationsAstFingerprint(join(REPO_ROOT, m.to), m.symbols), m.astFingerprint)
    }
    const validation = validateLedgerEntries(REPO_ROOT, { ...ledger, moves: mine })
    assert.equal(validation.errors.length, 0, validation.errors.join('\n'))
  })
})

describe('3. AssignmentLedger', () => {
  test('lease acquires unique leases, stamps clock/ttl, and tracks inFlight(runId)', () => {
    let now = 1000
    const ledger = createAssignmentLedger({ clock: () => now, leaseTtlMs: 50 })
    const a = ledger.lease(plan('a1'))
    now = 2000
    const b = ledger.lease(plan('a2'))
    assert.ok(a && b)
    assert.notEqual(a.leaseId, b.leaseId)
    assert.equal(a.assignmentId, 'a1')
    assert.equal(a.runId, 'run-a')
    assert.equal(a.acquiredAt, 1000)
    assert.equal(a.expiresAt, 1050)
    assert.equal(b.expiresAt, 2050)
    assert.deepEqual([...ledger.inFlight('run-a')].sort(), ['a1', 'a2'])
    assert.ok(Object.isFrozen(ledger.inFlight('run-a')))
    const noTtl = createAssignmentLedger().lease(plan('x'))
    assert.ok(noTtl)
    assert.equal(noTtl.expiresAt, undefined)
  })

  test('duplicate active id and already-settled id are both rejected', () => {
    const ledger = createAssignmentLedger()
    assert.ok(ledger.lease(plan('a1')))
    assert.equal(ledger.lease(plan('a1')), null)
    ledger.settle('a1', outcome('a1'))
    assert.equal(ledger.lease(plan('a1')), null)
    assert.deepEqual(ledger.inFlight('run-a'), [])
  })

  test('maxConcurrentPerRun caps active leases; settle or release frees a slot', () => {
    const ledger = createAssignmentLedger({ maxConcurrentPerRun: 2 })
    const l1 = ledger.lease(plan('a1'))
    const l2 = ledger.lease(plan('a2'))
    assert.ok(l1 && l2)
    assert.equal(ledger.lease(plan('a3')), null)
    assert.ok(ledger.lease(plan('b1', 'run-b')), 'cap is per run')
    ledger.settle('a1', outcome('a1'))
    const l3 = ledger.lease(plan('a3'))
    assert.ok(l3)
    assert.equal(ledger.lease(plan('a4')), null)
    l2.release()
    assert.ok(ledger.lease(plan('a4')))
    const closed = createAssignmentLedger({ maxConcurrentPerRun: 0 })
    assert.equal(closed.lease(plan('z')), null)
  })

  test('lease.release() is idempotent and never clobbers a settled outcome', () => {
    const ledger = createAssignmentLedger()
    const lease = ledger.lease(plan('a1'))
    assert.ok(lease)
    ledger.settle('a1', outcome('a1', 'failed'))
    lease.release()
    lease.release()
    const snap = ledger.snapshot('run-a')
    assert.equal(snap.settled.a1?.status, 'failed')
    assert.equal(snap.activeCount, 0)
    const other = ledger.lease(plan('a2'))
    assert.ok(other)
    other.release()
    other.release()
    assert.deepEqual(ledger.inFlight('run-a'), [])
    assert.ok(ledger.lease(plan('a2')), 'released (unsettled) id can be leased again')
  })

  test('stale lease handle cannot release a newer lease of the same id', () => {
    const ledger = createAssignmentLedger()
    const first = ledger.lease(plan('a1'))
    assert.ok(first)
    first.release()
    const second = ledger.lease(plan('a1'))
    assert.ok(second)
    first.release()
    assert.deepEqual(ledger.inFlight('run-a'), ['a1'])
  })

  test('settle() is idempotent (first terminal outcome wins) and updates snapshot(runId)', () => {
    const ledger = createAssignmentLedger()
    ledger.lease(plan('a1'))
    ledger.lease(plan('a2'))
    ledger.settle('a1', outcome('a1', 'completed'))
    ledger.settle('a1', outcome('a1', 'failed'))
    const snap = ledger.snapshot('run-a')
    assert.equal(snap.runId, 'run-a')
    assert.deepEqual(snap.inFlight, ['a2'])
    assert.equal(snap.activeCount, 1)
    assert.equal(snap.settledCount, 1)
    assert.equal(snap.settled.a1?.status, 'completed')
  })

  test('inFlight(runId) is strictly isolated across concurrent runs', () => {
    const ledger = createAssignmentLedger()
    ledger.lease(plan('a1', 'run-a'))
    ledger.lease(plan('b1', 'run-b'))
    ledger.lease(plan('b2', 'run-b'))
    assert.deepEqual(ledger.inFlight('run-a'), ['a1'])
    assert.deepEqual([...ledger.inFlight('run-b')].sort(), ['b1', 'b2'])
    assert.deepEqual(ledger.inFlight('run-c'), [])
    ledger.settle('b1', outcome('b1'))
    assert.equal(ledger.snapshot('run-a').settledCount, 0)
    assert.equal(ledger.snapshot('run-b').settledCount, 1)
  })

  test('releaseRun(runId) releases only that run and returns the exact released count', () => {
    const ledger = createAssignmentLedger({ maxConcurrentPerRun: 3 })
    ledger.lease(plan('a1', 'run-a'))
    ledger.lease(plan('a2', 'run-a'))
    ledger.lease(plan('a3', 'run-a'))
    ledger.settle('a3', outcome('a3'))
    ledger.lease(plan('b1', 'run-b'))
    assert.equal(ledger.releaseRun('run-a'), 2)
    assert.deepEqual(ledger.inFlight('run-a'), [])
    assert.equal(ledger.snapshot('run-a').settledCount, 0)
    assert.deepEqual(ledger.inFlight('run-b'), ['b1'])
    assert.equal(ledger.releaseRun('run-a'), 0)
    assert.equal(ledger.releaseRun('missing'), 0)
  })

  test('bindRunScope(scope) releases the run when the scope disposes (immediately if already disposed)', async () => {
    const ledger = createAssignmentLedger()
    const scope = createRunScope('run-a')
    ledger.bindRunScope(scope)
    ledger.bindRunScope(scope)
    ledger.lease(plan('a1', 'run-a'))
    ledger.lease(plan('a2', 'run-a'))
    ledger.lease(plan('b1', 'run-b'))
    const report = await scope.dispose('test teardown')
    assert.equal(report.errors.length, 0)
    assert.deepEqual(ledger.inFlight('run-a'), [])
    assert.deepEqual(ledger.inFlight('run-b'), ['b1'])
    ledger.lease(plan('a3', 'run-a'))
    ledger.bindRunScope(scope)
    assert.deepEqual(ledger.inFlight('run-a'), [])
  })
})

describe('4. AssignmentPipeline & typed AssignmentRunner<K> lanes', () => {
  test('lane -> kind table and createLaneAssignmentPlan attach canonical kind + metadata.lane', () => {
    assert.deepEqual(ASSIGNMENT_LANE_TO_KIND, { investigation: 'investigation', floor: 'deterministic', verify_followup: 'verification' })
    assert.ok(Object.isFrozen(ASSIGNMENT_LANE_TO_KIND))
    const p = createLaneAssignmentPlan('floor', { id: 'f1', runId: 'run-a', metadata: { origin: 'x' } })
    assert.equal(p.kind, 'deterministic')
    assert.deepEqual(p.metadata, { origin: 'x', lane: 'floor' })
  })

  test('typed dispatch across investigation / floor / verify_followup lanes and canonical recon / reporting kinds', async () => {
    const calls: Assignment[] = []
    const kindCalls: Assignment[] = []
    const runners: AssignmentRunnerRegistry = {
      investigation: runner('investigation', calls),
      floor: runner('deterministic', calls),
      verify_followup: runner('verification', calls),
      deterministic: runner('deterministic', kindCalls),
      recon: runner('recon', calls),
      reporting: runner('reporting', calls),
    }
    const ledger = createAssignmentLedger()
    const pipeline = createAssignmentPipeline({ ledger, runners })
    const scope = createRunScope('run-a')
    const inv = await pipeline.executeLane('investigation', { id: 'i1', runId: 'run-a' }, scope)
    const floor = await pipeline.executeLane('floor', { id: 'f1', runId: 'run-a' }, scope)
    const vf = await pipeline.executeLane('verify_followup', { id: 'v1', runId: 'run-a' }, scope)
    const recon = await pipeline.execute(plan('r1', 'run-a', 'recon'), scope)
    const rep = await pipeline.execute(plan('p1', 'run-a', 'reporting'), scope)
    const det = await pipeline.execute(plan('d1', 'run-a', 'deterministic'), scope)
    for (const r of [inv, floor, vf, recon, rep, det]) assert.equal(r.status, 'settled')
    assert.equal(floor.kind, 'deterministic')
    assert.equal(vf.kind, 'verification')
    assert.deepEqual(calls.map(c => `${c.id}:${c.kind}`), ['i1:investigation', 'f1:deterministic', 'v1:verification', 'r1:recon', 'p1:reporting'])
    assert.deepEqual(kindCalls.map(c => c.id), ['d1'], 'plain deterministic plan prefers the kind runner')
    assert.ok(calls.every(c => c.leaseId.length > 0 && c.plan.id === c.id))
    assert.equal(ledger.snapshot('run-a').settledCount, 6)
    assert.deepEqual(ledger.inFlight('run-a'), [])
  })

  test('kind plans fall back to floor / verify_followup lane runners', async () => {
    const calls: Assignment[] = []
    const pipeline = createAssignmentPipeline({
      ledger: createAssignmentLedger(),
      runners: { floor: runner('deterministic', calls), verify_followup: runner('verification', calls) },
    })
    const scope = createRunScope('run-a')
    const d = await pipeline.execute(plan('d1', 'run-a', 'deterministic'), scope)
    const v = await pipeline.execute(plan('v1', 'run-a', 'verification'), scope)
    assert.equal(d.status, 'settled')
    assert.equal(v.status, 'settled')
    assert.deepEqual(calls.map(c => c.id), ['d1', 'v1'])
  })

  test('saturated or duplicate lease is rejected as lease_unavailable without calling the runner', async () => {
    const calls: Assignment[] = []
    const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
    const held = ledger.lease(plan('held'))
    assert.ok(held)
    const pipeline = createAssignmentPipeline({ ledger, runners: { investigation: runner('investigation', calls) } })
    const scope = createRunScope('run-a')
    const saturated = await pipeline.execute(plan('a1'), scope)
    assert.deepEqual(saturated, { status: 'rejected', reason: 'lease_unavailable', assignmentId: 'a1', runId: 'run-a', kind: 'investigation' })
    held.release()
    ledger.settle('done', outcome('done'))
    const duplicate = await pipeline.execute(plan('done'), scope)
    assert.equal(duplicate.status, 'rejected')
    assert.equal(duplicate.status === 'rejected' && duplicate.reason, 'lease_unavailable')
    assert.equal(calls.length, 0)
  })

  test('pre-disposed or pre-aborted RunScope never leases or launches the assignment', async () => {
    const calls: Assignment[] = []
    const events: AssignmentPipelineEvent[] = []
    const ledger = createAssignmentLedger()
    const pipeline = createAssignmentPipeline({ ledger, runners: { investigation: runner('investigation', calls) }, onEvent: e => events.push(e) })
    const disposed = createRunScope('run-a')
    await disposed.dispose('stopped')
    const r1 = await pipeline.execute(plan('a1'), disposed)
    const parent = new AbortController()
    parent.abort()
    const aborted = createRunScope('run-a', { parentSignal: parent.signal })
    const r2 = await pipeline.execute(plan('a2'), aborted)
    for (const r of [r1, r2]) assert.equal(r.status === 'rejected' && r.reason, 'scope_disposed')
    assert.equal(calls.length, 0)
    assert.deepEqual(ledger.inFlight('run-a'), [])
    assert.ok(ledger.lease(plan('a1')), 'no settlement recorded for a never-leased plan')
    assert.deepEqual(events.map(e => e.type), ['rejected', 'rejected'])
  })

  test('runner throw settles failed with the error message and frees the slot in finally', async () => {
    const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
    const pipeline = createAssignmentPipeline({
      ledger,
      runners: { investigation: runner('investigation', [], async () => { throw new Error('worker crashed') }) },
    })
    const res = await pipeline.execute(plan('a1'), createRunScope('run-a'))
    assert.equal(res.status, 'settled')
    assert.equal(res.status === 'settled' && res.outcome.status, 'failed')
    assert.equal(res.status === 'settled' && res.outcome.error, 'worker crashed')
    assert.equal(ledger.snapshot('run-a').settled.a1?.status, 'failed')
    assert.deepEqual(ledger.inFlight('run-a'), [])
    assert.ok(ledger.lease(plan('a2')), 'slot is free again')
  })

  test('disposing the RunScope mid-flight settles cancelled and frees the slot', async () => {
    const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
    const scope = createRunScope('run-a')
    let started!: () => void
    const startedP = new Promise<void>(r => { started = r })
    const pipeline = createAssignmentPipeline({
      ledger,
      runners: {
        investigation: runner('investigation', [], (a) => new Promise((_res, rej) => {
          void a
          scope.signal.addEventListener('abort', () => rej(new Error('aborted by run scope')), { once: true })
          started()
        })),
      },
    })
    const pending = pipeline.execute(plan('a1'), scope)
    await startedP
    assert.deepEqual(ledger.inFlight('run-a'), ['a1'])
    await scope.dispose('operator stop')
    const res = await pending
    assert.equal(res.status === 'settled' && res.outcome.status, 'cancelled')
    assert.equal(ledger.snapshot('run-a').settled.a1?.status, 'cancelled')
    assert.deepEqual(ledger.inFlight('run-a'), [])
  })

  test('runner outcome returned after abort is preserved as settled', async () => {
    const ledger = createAssignmentLedger()
    const scope = createRunScope('run-a')
    const pipeline = createAssignmentPipeline({
      ledger,
      runners: {
        investigation: runner('investigation', [], async a => {
          await scope.dispose('late stop')
          return { assignmentId: a.id, kind: 'investigation', status: 'completed', summary: 'finished before abort observed' }
        }),
      },
    })
    const res = await pipeline.execute(plan('a1'), scope)
    assert.equal(res.status === 'settled' && res.outcome.status, 'completed')
    assert.deepEqual(ledger.inFlight('run-a'), [])
  })

  test('missing runner settles failed, releases the lease, and reports missing_runner', async () => {
    const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
    const pipeline = createAssignmentPipeline({ ledger, runners: {} })
    const res = await pipeline.execute(plan('a1', 'run-a', 'recon'), createRunScope('run-a'))
    assert.deepEqual(res, { status: 'rejected', reason: 'missing_runner', assignmentId: 'a1', runId: 'run-a', kind: 'recon' })
    assert.equal(ledger.snapshot('run-a').settled.a1?.status, 'failed')
    assert.deepEqual(ledger.inFlight('run-a'), [])
    assert.ok(ledger.lease(plan('a2')))
  })

  test('onEvent receives lifecycle events; a throwing observer never breaks settlement or cleanup', async () => {
    const events: AssignmentPipelineEvent[] = []
    const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
    const pipeline = createAssignmentPipeline({
      ledger,
      runners: { investigation: runner('investigation', []) },
      onEvent: e => {
        events.push(e)
        throw new Error('observer exploded')
      },
    })
    const res = await pipeline.executeLane('investigation', { id: 'a1', runId: 'run-a' }, createRunScope('run-a'))
    assert.equal(res.status, 'settled')
    assert.deepEqual(events.map(e => e.type), ['leased', 'started', 'settled'])
    const started = events[1]
    assert.equal(started?.type === 'started' && started.lane, 'investigation')
    assert.equal(ledger.snapshot('run-a').settled.a1?.status, 'completed')
    assert.deepEqual(ledger.inFlight('run-a'), [])
  })
})
