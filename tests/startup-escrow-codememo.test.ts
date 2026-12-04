/**
 * Council 12 Wave 1A primitives: 2-lane startup (`startup-lanes.ts`), zero-penalty World Escrow
 * (`world-escrow.ts`) and the shared run-scoped CodeMemo + 2 hunter lenses (`code-memo.ts`). Runs in well under 2s.
 */
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { test } from 'node:test'

import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  CodeMemo,
  getOrCreateCodeMemo,
  HUNTER_LENS_DESCRIPTORS,
  HUNTER_LENSES,
} from '../src/server/engine/code-memo.ts'
import { startStartupLanes } from '../src/server/engine/startup-lanes.ts'
import { getOrCreateWorldEscrow, WorldEscrow, WORLD_ESCROW_MAX_TIMEOUT_MS } from '../src/server/engine/world-escrow.ts'

const fastLaneA = {
  reachability: async () => ({ reachable: true }),
  primaryAuth: async () => ({ persona: 'primary' }),
  seedOps: async () => ['op-1', 'op-2'],
}

test('Lane A resolves immediately while Lane B keeps materializing in the background', async () => {
  const runId = 'run-startup-fast'
  const events: string[] = []
  const t0 = Date.now()
  const handle = startStartupLanes({
    runId,
    laneA: fastLaneA,
    laneB: async ctx => {
      await delay(200, undefined, { signal: ctx.signal })
      ctx.publish({ kind: 'tenant', id: 'org-b' }, { tenantId: 'org-b' })
      return 'world-built'
    },
    onEvent: event => events.push(event.kind),
  })
  const laneA = await handle.laneA
  const laneAWall = Date.now() - t0
  assert.ok(laneAWall < 50, `Lane A must resolve within 50ms (took ${laneAWall}ms)`)
  assert.deepEqual(laneA.seedOps, ['op-1', 'op-2'])
  assert.equal(laneA.metrics.laneBStatus, 'running')
  assert.equal(laneA.metrics.laneBMs, null)
  assert.ok(laneA.metrics.timeToFirstTurnReadyMs !== null && laneA.metrics.timeToFirstTurnReadyMs < 50)
  assert.ok(laneA.metrics.laneAStepMs.reachability !== null && laneA.metrics.laneAStepMs.primaryAuth !== null)

  const outcome = await handle.laneB
  assert.equal(outcome.status, 'completed')
  assert.equal(outcome.value, 'world-built')
  assert.ok(outcome.laneBMs >= 190, `Lane B ran async for ~200ms (got ${outcome.laneBMs}ms)`)
  const metrics = handle.metrics()
  assert.equal(metrics.laneBStatus, 'completed')
  assert.ok(metrics.laneBMs !== null && metrics.laneAMs !== null && metrics.laneBMs > metrics.laneAMs)
  assert.deepEqual(events, ['startup.lane_a_ready', 'startup.lane_b_settled'])
  assert.equal(handle.escrow.state, 'settled')
  assert.deepEqual(Object.keys(handle.hunterLenses), ['authz-tenancy', 'non-authz-sinks'])
  runAllRunDisposers(runId)
})

test('a tool call parked in WorldEscrow resolves when Lane B publishes, with zero turn penalty', async () => {
  const runId = 'run-escrow-park'
  const handle = startStartupLanes({
    runId,
    laneA: fastLaneA,
    laneB: async ctx => {
      await delay(120, undefined, { signal: ctx.signal })
      ctx.publish({ kind: 'persona', id: 'victim' }, { personaId: 'victim' })
      await delay(40, undefined, { signal: ctx.signal })
    },
  })
  await handle.laneA
  const parked = handle.escrow.awaitOrEscrow({ kind: 'persona', id: 'victim' }, 1_000)
  assert.equal(handle.escrow.stats().parked, 1)
  const outcome = await parked
  assert.equal(outcome.ready, true)
  assert.equal(outcome.escrowed, true)
  assert.equal(outcome.penaltyTurns, 0)
  assert.ok(outcome.waitedMs >= 80, `waited for Lane B (got ${outcome.waitedMs}ms)`)
  assert.deepEqual(outcome.ready && outcome.value, { personaId: 'victim' })

  // Already materialized: no escrow, no wait.
  const immediate = await handle.escrow.awaitOrEscrow({ kind: 'persona', id: ' victim ' })
  assert.deepEqual([immediate.ready, immediate.escrowed, immediate.waitedMs, immediate.penaltyTurns], [true, false, 0, 0])

  // Never materialized by Lane B: released as typed not-ready the moment Lane B settles (not after the timeout).
  const missing = await handle.escrow.awaitOrEscrow({ kind: 'handle', id: 'never' }, 5_000)
  await handle.laneB
  assert.equal(missing.ready, false)
  assert.equal(!missing.ready && missing.code, 'world_not_ready_timeout')
  assert.equal(missing.penaltyTurns, 0)
  runAllRunDisposers(runId)
})

test('parked waiters time out cleanly, and release at once when Lane B fails or aborts', async () => {
  const timeoutEscrow = new WorldEscrow('run-escrow-timeout')
  const timedOut = await timeoutEscrow.awaitOrEscrow({ kind: 'tenant', id: 'org-z' }, 30)
  assert.deepEqual(timedOut, { ready: false, escrowed: true, waitedMs: timedOut.waitedMs, penaltyTurns: 0, key: 'tenant:org-z', code: 'world_not_ready_timeout', cause: 'timeout' })
  assert.equal(timeoutEscrow.stats().parked, 0)
  assert.throws(() => timeoutEscrow.awaitOrEscrow({ kind: 'tenant', id: 'x' }, Number.NaN), /finite/)
  assert.ok(WORLD_ESCROW_MAX_TIMEOUT_MS > 0)

  // Lane B throws -> parked waiter released with cause lane_b_failed, well before its 5s budget.
  const failing = startStartupLanes({
    runId: 'run-escrow-fail',
    laneA: fastLaneA,
    laneB: async () => {
      await delay(60)
      throw new Error('world builder crashed')
    },
  })
  await failing.laneA
  const t0 = Date.now()
  const failedWait = await failing.escrow.awaitOrEscrow({ kind: 'tenant', id: 'org-b' }, 5_000)
  assert.ok(Date.now() - t0 < 1_000)
  assert.equal(!failedWait.ready && failedWait.cause, 'lane_b_failed')
  assert.equal(failedWait.penaltyTurns, 0)
  const failedOutcome = await failing.laneB
  assert.equal(failedOutcome.status, 'failed')
  assert.match(failedOutcome.errorMessage ?? '', /world builder crashed/)

  // Parent abort tears down Lane B and releases waiters with cause aborted.
  const parent = new AbortController()
  const aborting = startStartupLanes({
    runId: 'run-escrow-abort',
    signal: parent.signal,
    laneA: fastLaneA,
    laneB: ctx => delay(10_000, undefined, { signal: ctx.signal }),
  })
  await aborting.laneA
  const abortWait = aborting.escrow.awaitOrEscrow({ kind: 'handle', id: 'h1' }, 5_000)
  setTimeout(() => parent.abort(), 20)
  const abortedWait = await abortWait
  assert.equal(!abortedWait.ready && abortedWait.cause, 'aborted')
  assert.equal((await aborting.laneB).status, 'aborted')
  assert.equal(aborting.signal.aborted, true)

  // Lane A failure rejects laneA and aborts Lane B.
  const laneAFail = startStartupLanes({
    runId: 'run-lane-a-fail',
    laneA: { ...fastLaneA, reachability: async () => { throw new Error('target unreachable') } },
    laneB: ctx => delay(10_000, undefined, { signal: ctx.signal }),
  })
  await assert.rejects(laneAFail.laneA, /target unreachable/)
  assert.equal((await laneAFail.laneB).status, 'aborted')
  for (const runId of ['run-escrow-fail', 'run-escrow-abort', 'run-lane-a-fail']) runAllRunDisposers(runId)
})

test('run disposal releases parked waiters and aborts running lanes', async () => {
  const runId = 'run-dispose-lanes'
  const handle = startStartupLanes({ runId, laneA: fastLaneA, laneB: ctx => delay(10_000, undefined, { signal: ctx.signal }) })
  await handle.laneA
  assert.equal(getOrCreateWorldEscrow(runId), handle.escrow)
  const parked = handle.escrow.awaitOrEscrow({ kind: 'persona', id: 'admin' }, 5_000)
  runAllRunDisposers(runId)
  const outcome = await parked
  assert.equal(outcome.ready, false)
  assert.equal(outcome.penaltyTurns, 0)
  assert.equal((await handle.laneB).status, 'aborted')
  assert.equal(handle.escrow.state, 'disposed')
  assert.notEqual(getOrCreateWorldEscrow(runId), handle.escrow, 'a fresh escrow replaces the disposed one')
  runAllRunDisposers(runId)
})

test('CodeMemo dedupes (file, symbol) lookups across both hunter lenses with byte-bounded LRU eviction', async () => {
  assert.deepEqual([...HUNTER_LENSES], ['authz-tenancy', 'non-authz-sinks'])
  const [authz, sinks] = HUNTER_LENSES.map(lens => HUNTER_LENS_DESCRIPTORS[lens])
  assert.equal(authz.id, 'authz-tenancy')
  assert.equal(sinks.id, 'non-authz-sinks')
  assert.equal(authz.foldsLegacyLenses.filter(id => sinks.foldsLegacyLenses.includes(id)).length, 0, 'lenses are orthogonal')

  const memo = new CodeMemo('run-memo-unit')
  let reads = 0
  const readSlice = async () => {
    reads += 1
    await delay(10)
    return { kind: 'auth-guard' as const, summary: 'requireAdmin: checks session.role === admin; no tenant scoping.' }
  }
  const key = { filePath: './src/middleware/auth.ts', symbolOrRange: 'requireAdmin' }
  const [a, b] = await Promise.all([memo.getOrCompute(key, 'authz-tenancy', readSlice), memo.getOrCompute(key, 'non-authz-sinks', readSlice)])
  assert.equal(reads, 1, 'concurrent lookups across lenses coalesce into one source read')
  assert.equal(a, b)
  const again = await memo.getOrCompute({ filePath: 'src/middleware/auth.ts', symbolOrRange: ' requireAdmin ' }, 'non-authz-sinks', readSlice)
  assert.equal(reads, 1, 'normalized key hits the memo')
  assert.equal(again?.producedBy, 'authz-tenancy')
  assert.equal(memo.stats().crossLensHits, 1)
  assert.equal(memo.stats().coalescedInFlight, 1)

  const put = memo.put(key, { kind: 'handler', summary: 'overwrite attempt', lens: 'non-authz-sinks' })
  assert.equal(put.stored, false)
  assert.equal(!put.stored && put.reason, 'immutable_exists')
  assert.throws(() => memo.get({ filePath: '', symbolOrRange: 'x' }, 'authz-tenancy'), /non-empty/)

  // Byte-bounded LRU: a small budget evicts the least recently used entry and counts it.
  const small = new CodeMemo('run-memo-lru', { budgetBytes: 300 })
  const summary = 'x'.repeat(80)
  small.put({ filePath: 'a.ts', symbolOrRange: 'A' }, { kind: 'handler', summary, lens: 'non-authz-sinks' })
  small.put({ filePath: 'b.ts', symbolOrRange: 'B' }, { kind: 'handler', summary, lens: 'non-authz-sinks' })
  small.put({ filePath: 'c.ts', symbolOrRange: 'C' }, { kind: 'handler', summary, lens: 'non-authz-sinks' })
  assert.ok(small.get({ filePath: 'a.ts', symbolOrRange: 'A' }, 'authz-tenancy'), 'touch A so B becomes LRU')
  small.put({ filePath: 'd.ts', symbolOrRange: 'D' }, { kind: 'handler', summary, lens: 'authz-tenancy' })
  assert.equal(small.get({ filePath: 'b.ts', symbolOrRange: 'B' }, 'authz-tenancy'), undefined, 'B evicted')
  assert.ok(small.get({ filePath: 'a.ts', symbolOrRange: 'A' }, 'authz-tenancy'))
  const stats = small.stats()
  assert.equal(stats.evictions, 1)
  assert.ok(stats.bytes <= stats.budgetBytes)
  const oversize = small.put({ filePath: 'e.ts', symbolOrRange: 'E' }, { kind: 'other', summary: 'y'.repeat(400), lens: 'authz-tenancy' })
  assert.equal(!oversize.stored && oversize.reason, 'summary_too_large')
  assert.equal(small.stats().rejectedOversize, 1)
})

test('run disposal clears the shared CodeMemo', () => {
  const runId = 'run-memo-dispose'
  const memo = getOrCreateCodeMemo(runId)
  assert.equal(getOrCreateCodeMemo(runId), memo)
  memo.put({ filePath: 'src/a.ts', symbolOrRange: 'L1-L20' }, { kind: 'middleware', summary: 'tenant scope from header', lens: 'authz-tenancy' })
  assert.equal(memo.stats().entries, 1)
  runAllRunDisposers(runId)
  assert.equal(memo.isDisposed, true)
  assert.equal(memo.stats().entries, 0)
  const refused = memo.put({ filePath: 'src/a.ts', symbolOrRange: 'L1-L20' }, { kind: 'middleware', summary: 'late', lens: 'authz-tenancy' })
  assert.equal(!refused.stored && refused.reason, 'disposed')
  assert.notEqual(getOrCreateCodeMemo(runId), memo)
  runAllRunDisposers(runId)
})
