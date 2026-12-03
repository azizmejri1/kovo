/**
 * fx-2 — per-run native `RunScope` lifecycle behind `registerRunDisposer` / `Execution.cleanupRunState`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { Execution } from '../src/server/execution.ts'
import { disposeRunScope, getOrCreateRunScope, registerRunDisposer } from '../src/server/run-disposers.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

let seq = 0
const nextRunId = () => `fx2-run-${process.pid}-${++seq}`

test('disposeRunScope tears down acquire + child scopes LIFO, then drains registerRunDisposer last', async () => {
  const runId = nextRunId()
  const order: string[] = []
  const unregister = registerRunDisposer(`fx2-test:${runId}`, id => { if (id === runId) order.push('registry') })
  try {
    const scope = getOrCreateRunScope(runId)
    assert.equal(getOrCreateRunScope(runId), scope, 'one RunScope per active runId')
    scope.defer(() => { order.push('defer-1') })
    await scope.acquire(() => 'res-a', res => { order.push(`close:${res}`) })
    const child = scope.child()
    child.defer(() => { order.push('child-1') })
    await child.acquire(() => 'res-b', async res => { await Promise.resolve(); order.push(`child-close:${res}`) })
    scope.defer(() => { order.push('defer-2') })

    const result = await disposeRunScope(runId)
    assert.deepEqual(order, ['defer-2', 'child-close:res-b', 'child-1', 'close:res-a', 'defer-1', 'registry'])
    assert.equal(result.scopeDisposed, true)
    assert.equal(result.runId, runId)
    assert.deepEqual(result.errors, [])
    assert.equal(child.signal.aborted, true, 'child scope aborts with its parent')
  } finally {
    unregister()
  }
})

test('scope.signal is aborted before any disposer callback runs', async () => {
  const runId = nextRunId()
  const seen: boolean[] = []
  const unregister = registerRunDisposer(`fx2-signal:${runId}`, id => { if (id === runId) seen.push(scope.signal.aborted) })
  const scope = getOrCreateRunScope(runId)
  try {
    scope.defer(() => { seen.push(scope.signal.aborted) })
    await scope.acquire(() => 1, () => { seen.push(scope.signal.aborted) })
    assert.equal(scope.signal.aborted, false)
    await disposeRunScope(runId)
    assert.deepEqual(seen, [true, true, true])
  } finally {
    unregister()
  }
})

test('disposeRunScope is idempotent, never double-disposes, and retains no map entry', async () => {
  const runId = nextRunId()
  const scope = getOrCreateRunScope(runId)
  let closes = 0
  scope.defer(async () => { await new Promise(r => setTimeout(r, 5)); closes += 1 })

  const first = disposeRunScope(runId)
  const concurrent = disposeRunScope(runId)
  assert.equal(concurrent, first, 'concurrent calls share one in-flight disposal')
  assert.equal(getOrCreateRunScope(runId), scope, 'late lookups during disposal get the disposing scope')
  assert.throws(() => scope.defer(() => {}), /scope was disposed/, 'late registration fails closed')
  await first
  const second = await disposeRunScope(runId)
  assert.equal(closes, 1)
  assert.equal(second.scopeDisposed, false)

  const fresh = getOrCreateRunScope(runId)
  assert.notEqual(fresh, scope, 'the disposed scope was evicted from the registry')
  assert.equal(fresh.disposed, false)
  assert.equal(fresh.signal.aborted, false)
  await disposeRunScope(runId)
})

test('a parent signal (run actor) aborts the run scope without disposing it', async () => {
  const runId = nextRunId()
  const parent = new AbortController()
  const scope = getOrCreateRunScope(runId, parent.signal)
  let disposed = 0
  scope.defer(() => { disposed += 1 })
  parent.abort(new Error('execution stopped'))
  assert.equal(scope.signal.aborted, true)
  assert.equal(disposed, 0)
  await disposeRunScope(runId)
  assert.equal(disposed, 1)
})

test('disposal errors are aggregated and reported, never thrown, and every cleanup still runs', async () => {
  const runId = nextRunId()
  const ran: string[] = []
  const reported: Array<{ kind: string; detail?: Record<string, unknown> }> = []
  const unregister = registerRunDisposer(`fx2-errors:${runId}`, id => { if (id === runId) { ran.push('registry'); throw new Error('registry boom') } })
  try {
    const scope = getOrCreateRunScope(runId)
    scope.defer(() => { ran.push('first') })
    scope.defer(() => { ran.push('a'); throw new Error('cleanup a boom') })
    scope.defer(() => { ran.push('b'); throw new Error('cleanup b boom') })
    const result = await disposeRunScope(runId, (_id, kind, _msg, detail) => { reported.push({ kind, detail }) })
    assert.deepEqual(ran, ['b', 'a', 'first', 'registry'])
    const scopeErrors = result.errors.filter(e => e.name === 'run-scope').map(e => e.error).sort()
    assert.deepEqual(scopeErrors, ['cleanup a boom', 'cleanup b boom'])
    assert.ok(result.errors.some(e => e.name === `fx2-errors:${runId}` && e.error === 'registry boom'))
    assert.equal(reported.length, 3)
    assert.ok(reported.every(r => r.kind === 'lifecycle.settlement_failed'))
  } finally {
    unregister()
  }
})

test('no scope: registerRunDisposer drain stays synchronous (pre-RunScope behavior)', () => {
  const runId = nextRunId()
  let drained = false
  const unregister = registerRunDisposer(`fx2-sync:${runId}`, id => { if (id === runId) drained = true })
  try {
    void disposeRunScope(runId)
    assert.equal(drained, true)
  } finally {
    unregister()
  }
})

function makeStore(t: { after: (fn: () => void) => void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fx2-scope-'))
  const storage = new Store(dir)
  t.after(() => {
    try { storage.close() } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

const stubBackend = () => ({
  openSession: async () => ({ close: async () => undefined }),
}) as unknown as WorkerBackend

type ActorHost = { ensureRunActor(runId: string): { signal: AbortSignal } }

test('Execution.disposeRun disposes the run actor\'s RunScope LIFO with signal aborted first', async (t) => {
  const storage = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { budgetRequests: 50 })
  const engine = new Execution(storage, { backend: stubBackend(), deterministicSweep: false })
  t.after(() => stopExecution(engine as never))

  const actor = (engine as unknown as ActorHost).ensureRunActor(runId)
  const scope = getOrCreateRunScope(runId)
  const order: string[] = []
  scope.defer(() => { order.push(`first:${scope.signal.aborted}`) })
  await scope.acquire(() => 'timer', () => { order.push(`second:${scope.signal.aborted}`) })

  await engine.disposeRun(runId, { terminalState: 'completed', reason: 'fx-2 test' })
  assert.equal(actor.signal.aborted, true)
  assert.equal(scope.disposed, true)
  assert.deepEqual(order, ['second:true', 'first:true'])
  const fresh = getOrCreateRunScope(runId)
  assert.notEqual(fresh, scope, 'no stale RunScope retained after Execution disposal')
  await disposeRunScope(runId)
})

test('Execution.stop() aborts and disposes every active run scope', async (t) => {
  const storage = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { budgetRequests: 50 })
  const engine = new Execution(storage, { backend: stubBackend(), deterministicSweep: false })

  ;(engine as unknown as ActorHost).ensureRunActor(runId)
  const scope = getOrCreateRunScope(runId)
  let abortedBeforeCleanup: boolean | null = null
  scope.defer(() => { abortedBeforeCleanup = scope.signal.aborted })

  await stopExecution(engine as never)
  assert.equal(scope.signal.aborted, true)
  assert.equal(scope.disposed, true)
  assert.equal(abortedBeforeCleanup, true)
  assert.notEqual(getOrCreateRunScope(runId), scope)
  await disposeRunScope(runId)
})
