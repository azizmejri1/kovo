/**
 * fx-4 — one authoritative per-run teardown engine.
 *
 *  - The orchestration `RunScope` (`createRunScope`) is a keyed adapter over the native Effect-Lite
 *    `core/fx` `RunScope` (`AsyncDisposableStack`); `scope.native` joins the same LIFO stack.
 *  - Live per-run pools join the run's fx scope: `repo_bash` worker pools via `liveRunScope` and
 *    `ScopedBrowser` run contexts via `deferRunCleanup`, LIFO-disposed on completion, abort, or throw.
 *  - Broker admission returns a typed `Result<void, BrokerRejection>` (`evaluateRequestBudget`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { evaluateRequestBudget, isErr, isOk, RunScope as NativeRunScope, unwrapOrThrow } from '../src/server/core/fx/index.ts'
import { Execution } from '../src/server/execution.ts'
import { createRunScope, RunTombstonedError } from '../src/server/orchestration/scope/run-scope.ts'
import { deferRunCleanup, disposeRunScope, getOrCreateRunScope, liveRunScope } from '../src/server/run-disposers.ts'
import { LinuxWorkerBackend, type WorkerBackend, type WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import { buildV9LiveRepoBashAndBrowserSeam } from '../src/server/engine/repo-bash.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

let seq = 0
const nextRunId = () => `fx4-run-${process.pid}-${++seq}`
const tick = () => new Promise<void>(resolve => setImmediate(resolve))

/** `LinuxWorkerBackend`-branded fake (passes `isRepoBashSupportedBackend`) whose sessions record lifecycle. */
function fakeRepoBashBackend(order: string[]): WorkerBackend {
  let n = 0
  const backend = Object.create(LinuxWorkerBackend.prototype) as WorkerBackend
  Object.assign(backend, {
    openSession: async (): Promise<WorkerSession> => {
      const id = ++n
      order.push(`open:${id}`)
      return {
        exec: async () => ({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} }),
        close: async () => { order.push(`repo_bash:close:${id}`) },
      } as unknown as WorkerSession
    },
  })
  return backend
}

// ---------------------------------------------------------------------------
// Unified engine: orchestration RunScope over the native core/fx RunScope
// ---------------------------------------------------------------------------

test('orchestration RunScope is backed by the native core/fx RunScope: keyed + native resources share one LIFO stack', async () => {
  const scope = createRunScope('fx4-unified')
  assert.ok(scope.native instanceof NativeRunScope)
  assert.equal(scope.signal, scope.native.signal, 'one cancellation signal for both views')
  const order: string[] = []
  scope.registerDisposer('keyed-1', () => { order.push('keyed-1') })
  scope.native.use({ [Symbol.asyncDispose]: async () => { order.push('native-use') } })
  await scope.native.acquire(() => 'pool', res => { order.push(`native-acquire:${res}`) })
  scope.own('keyed-2', () => 'v', v => { order.push(`keyed-2:${v}`) })

  const report = await scope.dispose('completed')
  assert.deepEqual(order, ['keyed-2:v', 'native-acquire:pool', 'native-use', 'keyed-1'])
  assert.deepEqual(report.disposedKeys, ['keyed-2', 'keyed-1'])
  assert.deepEqual(report.errors, [])
  assert.equal(scope.native.disposed, true)
  assert.ok(scope.signal.reason instanceof RunTombstonedError, 'tombstone reason flows through the native abort')
})

test('native resource failures surface in the drain report without skipping keyed disposers', async () => {
  const scope = createRunScope('fx4-native-throw')
  const order: string[] = []
  scope.registerDisposer('after', () => { order.push('after') })
  scope.native.defer(() => { throw new Error('native boom') })
  scope.registerDisposer('before', () => { order.push('before'); throw new Error('keyed boom') })
  const report = await scope.dispose('throw')
  assert.deepEqual(order, ['before', 'after'])
  assert.deepEqual(report.disposedKeys, ['after'])
  assert.deepEqual(report.errors, [{ key: 'before', error: 'keyed boom' }, { key: 'native', error: 'native boom' }])
})

test('core RunScope.dispose(abortReason) sets signal.reason on the first call only', async () => {
  const scope = new NativeRunScope()
  const reason = new Error('custom')
  await scope.dispose(reason)
  await scope.dispose(new Error('ignored'))
  assert.equal(scope.signal.reason, reason)
  const defaulted = new NativeRunScope()
  await defaulted.dispose()
  assert.equal((defaulted.signal.reason as { code?: string }).code, 'scope_disposed')
})

// ---------------------------------------------------------------------------
// liveRunScope / deferRunCleanup
// ---------------------------------------------------------------------------

test('deferRunCleanup adopts once per key and runs LIFO before the run disposer registry', async () => {
  const runId = nextRunId()
  const order: string[] = []
  assert.equal(deferRunCleanup(runId, 'browser', () => { order.push('browser') }), true)
  assert.equal(deferRunCleanup(runId, 'browser', () => { order.push('browser-dup') }), true, 'same key is a no-op')
  assert.equal(deferRunCleanup(runId, 'other', () => { order.push('other') }), true)
  await disposeRunScope(runId)
  assert.deepEqual(order, ['other', 'browser'])
})

test('during teardown liveRunScope is undefined and late cleanups run after the disposal settles', async () => {
  const runId = nextRunId()
  const order: string[] = []
  let release!: () => void
  const gate = new Promise<void>(resolve => { release = resolve })
  getOrCreateRunScope(runId).defer(async () => { await gate; order.push('slow') })
  const disposing = disposeRunScope(runId)
  assert.equal(liveRunScope(runId), undefined, 'no adoption into a disposing scope')
  assert.equal(deferRunCleanup(runId, 'late', () => { order.push('late') }), false)
  await tick()
  assert.deepEqual(order, [], 'late cleanup waits for the in-flight disposal')
  release()
  await disposing
  await tick()
  assert.deepEqual(order, ['slow', 'late'])
  assert.notEqual(liveRunScope(runId), undefined, 'a fresh scope is available after teardown settles')
  await disposeRunScope(runId)
})

test('late cleanup failures are reported, never thrown into the caller', async () => {
  const runId = nextRunId()
  const reported: string[] = []
  getOrCreateRunScope(runId)
  const disposing = disposeRunScope(runId)
  deferRunCleanup(runId, 'late-boom', () => { throw new Error('late boom') }, { report: (_id, kind, msg) => { reported.push(`${kind}:${msg}`) } })
  await disposing
  await tick()
  assert.equal(reported.length, 1)
  assert.match(reported[0]!, /lifecycle\.settlement_failed:.*run_scope\.late_cleanup:late-boom.*late boom/)
})

// ---------------------------------------------------------------------------
// Live repo_bash pool + ScopedBrowser release on the run's scope
// ---------------------------------------------------------------------------

function liveRunPools(runId: string, order: string[], signal?: AbortSignal) {
  // Execution adopts the browser release at actor start (base of the stack) ...
  deferRunCleanup(runId, 'scoped-browser:release', () => { order.push('browser:release') }, signal ? { parentSignal: signal } : {})
  // ... and the v9 live seam adopts the repo_bash pool later (closer to the top).
  const scope = liveRunScope(runId, signal)
  assert.ok(scope)
  const seam = buildV9LiveRepoBashAndBrowserSeam({
    backend: fakeRepoBashBackend(order), repoDir: '/tmp/fx4-repos', runId, scope, allowedOrigins: [], browserDiscovery: false, env: {},
  })
  assert.ok(seam.repoBash && seam.closeRepoBash, 'repo_bash is built for a supported backend')
  return { scope, seam }
}

test('run completion: repo_bash sessions close before the ScopedBrowser release (LIFO), each exactly once', async () => {
  const runId = nextRunId()
  const order: string[] = []
  const { seam } = liveRunPools(runId, order)
  assert.equal((await seam.repoBash!({ command: 'ls' })).ok, true)
  const result = await disposeRunScope(runId)
  assert.deepEqual(result.errors, [])
  assert.deepEqual(order, ['open:1', 'repo_bash:close:1', 'browser:release'])
  await seam.closeRepoBash!() // the seam owner's own close stays idempotent
  assert.equal(order.filter(e => e.startsWith('repo_bash:close')).length, 1)
})

test('run abort: the linked run signal closes the repo_bash pool immediately; teardown still releases the browser', async () => {
  const runId = nextRunId()
  const order: string[] = []
  const run = new AbortController()
  const { scope, seam } = liveRunPools(runId, order, run.signal)
  await seam.repoBash!({ command: 'ls' })
  run.abort(new Error('operator cancel'))
  assert.equal(scope.signal.aborted, true)
  await tick()
  assert.deepEqual(order, ['open:1', 'repo_bash:close:1'], 'abort closes worker sessions without waiting for teardown')
  assert.equal((await seam.repoBash!({ command: 'ls' })).exitCode, 130)
  await disposeRunScope(runId)
  assert.deepEqual(order, ['open:1', 'repo_bash:close:1', 'browser:release'])
})

test('run throw: a failing cleanup is reported while the pool and browser still dispose', async () => {
  const runId = nextRunId()
  const order: string[] = []
  const reported: string[] = []
  const { scope, seam } = liveRunPools(runId, order)
  await seam.repoBash!({ command: 'ls' })
  scope.defer(() => { order.push('engine:boom'); throw new Error('engine crashed') })
  const result = await disposeRunScope(runId, (_id, kind) => { reported.push(kind) })
  assert.deepEqual(order, ['open:1', 'engine:boom', 'repo_bash:close:1', 'browser:release'])
  assert.deepEqual(result.errors.map(e => e.error), ['engine crashed'])
  assert.deepEqual(reported, ['lifecycle.settlement_failed'])
})

function makeStore(t: { after: (fn: () => void) => void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fx4-scope-'))
  const storage = new Store(dir)
  t.after(() => {
    try { storage.close() } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

test('Execution.disposeRun releases the run\'s ScopedBrowser contexts inside the awaited LIFO drain, never closing the shared pool', async (t) => {
  const storage = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { budgetRequests: 50 })
  const order: string[] = []
  const browser = { releaseRun: async (id: string) => { order.push(`release:${id === runId}`); return 0 }, close: async () => { order.push('close') } }
  const stub = { openSession: async () => ({ close: async () => undefined }) } as unknown as WorkerBackend
  const engine = new Execution(storage, { backend: stub, deterministicSweep: false, browser: browser as never })
  t.after(() => stopExecution(engine as never))
  ;(engine as unknown as { ensureRunActor(runId: string): unknown }).ensureRunActor(runId)
  getOrCreateRunScope(runId).defer(() => { order.push('pool') })
  await engine.disposeRun(runId, { terminalState: 'completed', reason: 'fx-4 test' })
  // Resolved before disposeRun settles (awaited, not fire-and-forget), after the later-registered pool.
  // `disposeRun`'s post-actor `cleanupRunState` re-runs the idempotent release (same as pre-fx-4).
  assert.deepEqual(order.slice(0, 2), ['pool', 'release:true'])
  assert.ok(order.slice(2).every(e => e === 'release:true'), 'only idempotent re-releases; shared pool never closed')
})

// ---------------------------------------------------------------------------
// Result<T, BrokerRejection> at the broker admission seam
// ---------------------------------------------------------------------------

test('evaluateRequestBudget returns typed Ok / Err(budget_exhausted) instead of throwing', () => {
  assert.ok(isOk(evaluateRequestBudget({ label: 'race_burst', count: 5, spentRequests: 10, budgetRequests: 0 })), 'unlimited budget')
  assert.ok(isOk(evaluateRequestBudget({ label: 'race_burst', count: 5, spentRequests: 45, budgetRequests: 50 })), 'exactly at budget')
  const over = evaluateRequestBudget({ label: 'race_burst', count: 6, spentRequests: 45, budgetRequests: 50 })
  assert.ok(isErr(over))
  assert.equal(over.error.kind, 'budget_exhausted')
  assert.equal(over.error.message, 'race_burst of 6 request(s) would exceed the run request budget (45/50).')
  assert.deepEqual(over.error.meta, { count: 6, spentRequests: 45, budgetRequests: 50 })
})

test('unwrapOrThrow preserves the throwing public signature at the seam', () => {
  class Denied extends Error {}
  assert.equal(unwrapOrThrow(evaluateRequestBudget({ label: 'x', count: 1, spentRequests: 0, budgetRequests: 1 }), () => new Denied('no')), undefined)
  assert.throws(
    () => unwrapOrThrow(evaluateRequestBudget({ label: 'race_burst', count: 2, spentRequests: 1, budgetRequests: 2 }), r => new Denied(r.message)),
    (e: unknown) => e instanceof Denied && e.message === 'race_burst of 2 request(s) would exceed the run request budget (1/2).',
  )
})
