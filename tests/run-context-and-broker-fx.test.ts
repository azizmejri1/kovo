/**
 * fx-5 — Effect-Lite Wave 1c.
 *
 *  - `RunContext` teardown runs on the native `core/fx` `RunScope`: resources dispose in strict LIFO
 *    order (failures isolated into `resourceErrors`), `scope.signal` follows the run's abort, native
 *    `scope.use()` joins the same stack, and double-dispose is idempotent.
 *  - `TaskSupervisor` per-task abort links are scope-owned and detached when the task settles.
 *  - `RequestBroker` exposes typed `Result<T, BrokerRejection>` admission / grant-scope seams while
 *    the throwing paths keep their exact `BrokerDenied` / `BrokerApprovalRequired` messages.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerApprovalRequired, BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { AdmissionDecision } from '../src/server/boundary/transport/request-admission.ts'
import { isErr, isOk, RunScope as NativeRunScope } from '../src/server/core/fx/index.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { TaskSupervisor } from '../src/server/run-actor.ts'
import { RunContext } from '../src/server/run-context.ts'

const tick = () => new Promise<void>(resolve => setImmediate(resolve))

// ---------------------------------------------------------------------------
// RunContext on the native RunScope
// ---------------------------------------------------------------------------

test('RunContext owns a native RunScope and disposes resources in strict LIFO order', async () => {
  const ctx = new RunContext({ runId: 'fx5-lifo' })
  assert.ok(ctx.scope instanceof NativeRunScope)
  const order: string[] = []
  ctx.registerResource('first', () => { order.push('first') })
  ctx.registerResource('second', async () => {
    await new Promise<void>(resolve => setTimeout(resolve, 5))
    order.push('second')
  })
  ctx.scope.use({ [Symbol.asyncDispose]: async () => { order.push('native') } })
  ctx.registerResource('third', { dispose: () => { order.push(`third:aborted=${ctx.signal.aborted}`) } })

  const report = await ctx.drainAndDispose(10)
  assert.deepEqual(order, ['third:aborted=true', 'native', 'second', 'first'])
  assert.equal(report.resourcesTotal, 3)
  assert.equal(report.resourcesDisposed, 3)
  assert.deepEqual(report.resourceErrors, [])
  assert.equal(report.aborted, true)
  assert.equal(ctx.isDisposed, true)
  assert.equal(ctx.scope.disposed, true)
})

test('RunContext LIFO teardown isolates sync + async failures and skips unregistered resources', async () => {
  const ctx = new RunContext({ runId: 'fx5-errors' })
  const order: string[] = []
  ctx.registerResource('a', () => { order.push('a') })
  const unregister = ctx.registerResource('gone', () => { order.push('gone') })
  ctx.registerResource('sync-throw', () => { order.push('sync-throw'); throw new Error('sync boom') })
  ctx.registerResource('async-throw', async () => { order.push('async-throw'); throw new Error('async boom') })
  ctx.registerResource('z', () => { order.push('z') })
  unregister()
  assert.equal(ctx.resourceCount, 4)

  const report = await ctx.drainAndDispose(0)
  assert.deepEqual(order, ['z', 'async-throw', 'sync-throw', 'a'])
  assert.equal(report.resourcesTotal, 4)
  assert.equal(report.resourcesDisposed, 2)
  assert.deepEqual(report.resourceErrors, [
    { name: 'async-throw', error: 'async boom' },
    { name: 'sync-throw', error: 'sync boom' },
  ])
  assert.equal(ctx.resourceCount, 0)
})

test('RunContext double-dispose is idempotent: concurrent + repeated calls share one teardown', async () => {
  const ctx = new RunContext({ runId: 'fx5-idempotent' })
  let disposals = 0
  ctx.registerResource('once', async () => { disposals += 1 })
  const [a, b] = await Promise.all([ctx.drainAndDispose(0), ctx.dispose(0)])
  assert.equal(a.alreadyDisposed, false)
  assert.equal(b.alreadyDisposed, true)
  const c = await ctx.drainAndDispose(0)
  assert.equal(c.alreadyDisposed, true)
  assert.equal(c.resourcesDisposed, 1)
  assert.equal(disposals, 1)

  // A late registration after disposal is disposed immediately (best effort) and never throws.
  let late = false
  assert.doesNotThrow(() => ctx.registerResource('late', () => { late = true }))
  assert.equal(late, true)
})

test('RunContext abort propagates through the RunScope: parent signal, kill switch, and scope.signal', async () => {
  const parent = new AbortController()
  const ctx = new RunContext({ runId: 'fx5-parent', parentSignal: parent.signal })
  assert.equal(ctx.scope.signal.aborted, false)
  const reason = new Error('operator stop')
  parent.abort(reason)
  assert.equal(ctx.isAborted, true)
  assert.equal(ctx.signal.reason, reason)
  assert.equal(ctx.scope.signal.aborted, true, 'scope.signal follows the run signal')
  assert.equal(ctx.scope.signal.reason, reason)
  assert.throws(() => ctx.throwIfAborted(), /operator stop/)
  await ctx.drainAndDispose(0)

  const preAborted = new AbortController()
  preAborted.abort(new Error('already gone'))
  const ctx2 = new RunContext({ runId: 'fx5-preaborted', parentSignal: preAborted.signal })
  assert.equal(ctx2.scope.signal.aborted, true)
  await ctx2.drainAndDispose(0)

  const killSwitch = new GlobalKillSwitch()
  const ctx3 = new RunContext({ runId: 'fx5-ks', killSwitch })
  killSwitch.trigger('kill switch drill')
  assert.equal(ctx3.isAborted, true)
  assert.equal(ctx3.scope.signal.aborted, true)
  await ctx3.drainAndDispose(0)
})

test('RunContext detaches signal links at the base of the LIFO stack (after every resource)', async () => {
  const killSwitch = new GlobalKillSwitch()
  const ctx = new RunContext({ runId: 'fx5-detach', killSwitch })
  const seen: number[] = []
  ctx.registerResource('probe', () => { seen.push(killSwitch.activeControllerCount()) })
  assert.equal(killSwitch.activeControllerCount(), 1)
  await ctx.drainAndDispose(0)
  assert.deepEqual(seen, [1], 'the kill-switch link is still attached while resources dispose')
  assert.equal(killSwitch.activeControllerCount(), 0, 'the kill-switch link is released by the scope teardown')
})

test('RunContext drains tracked tasks before running the LIFO resource stack', async () => {
  const ctx = new RunContext({ runId: 'fx5-tasks' })
  const order: string[] = []
  ctx.registerResource('resource', () => { order.push('resource') })
  void ctx.trackTask('task', new Promise<void>(resolve => {
    ctx.signal.addEventListener('abort', () => setTimeout(() => { order.push('task'); resolve() }, 5), { once: true })
  }))
  const report = await ctx.drainAndDispose(500)
  assert.deepEqual(order, ['task', 'resource'])
  assert.equal(report.tasksDrained, 1)
  assert.equal(report.tasksTimedOut, 0)
})

// ---------------------------------------------------------------------------
// TaskSupervisor per-task abort links
// ---------------------------------------------------------------------------

test('TaskSupervisor scope-owned abort links: run + extra signal abort the task; settled tasks stay unaborted', async () => {
  const ctx = new RunContext({ runId: 'fx5-supervisor' })
  const supervisor = new TaskSupervisor(ctx)

  const extra = new AbortController()
  const viaExtra = supervisor.spawn('extra', signal => new Promise<string>(resolve => {
    signal.addEventListener('abort', () => resolve(String((signal.reason as Error).message)), { once: true })
  }), { signal: extra.signal })
  extra.abort(new Error('extra abort'))
  assert.equal(await viaExtra.promise, 'extra abort')

  const done = supervisor.spawn('done', async () => 'ok')
  assert.equal(await done.promise, 'ok')
  await tick()
  ctx.abort(new Error('run stop'))
  assert.equal(done.signal.aborted, false, 'a settled task is detached from the run signal')

  const preAborted = new AbortController()
  preAborted.abort(new Error('pre'))
  const ctx2 = new RunContext({ runId: 'fx5-supervisor-2' })
  const sup2 = new TaskSupervisor(ctx2)
  const pre = sup2.spawn('pre', async signal => signal.aborted, { signal: preAborted.signal })
  assert.equal(await pre.promise, true)
  const viaRun = sup2.spawn('run', signal => new Promise<boolean>(resolve => {
    signal.addEventListener('abort', () => resolve(true), { once: true })
  }))
  await ctx2.drainAndDispose(200)
  assert.equal(await viaRun.promise, true)
  assert.equal(sup2.activeCount, 0)
  await ctx.drainAndDispose(0)
})

// ---------------------------------------------------------------------------
// RequestBroker typed Result<T, BrokerRejection> seams
// ---------------------------------------------------------------------------

const ORIGIN = 'https://app.example.test'

function makeGrant(overrides: Partial<Grant> = {}): Grant & { audits: string[] } {
  const audits: string[] = []
  return {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 10,
    canRead: o => o === ORIGIN,
    audit: (kind: string) => { audits.push(kind) },
    audits,
    ...overrides,
  } as Grant & { audits: string[] }
}

function decision(overrides: Partial<AdmissionDecision>): AdmissionDecision {
  return {
    outcome: 'deny',
    allowed: false,
    reason: 'denied for test',
    reasonCode: 'out_of_scope',
    matchedRule: null,
    effectiveTier: 'supervised',
    capabilityTier: 2,
    normalizedMethod: 'GET',
    normalizedOrigin: ORIGIN,
    normalizedPath: '/x',
    ...overrides,
  } as AdmissionDecision
}

type BrokerSeams = {
  enforceAdmission(d: AdmissionDecision, req: { pathAndQuery: string }, grant: Grant): void
}

test('broker tryValidateRequestAdmission: allow -> Ok, deny -> Err(denied) with audit, approval -> Err(approval_required)', () => {
  const broker = new RequestBroker()
  const grant = makeGrant()

  const allowed = decision({ outcome: 'allow', allowed: true, parsedUrl: new URL(`${ORIGIN}/x`) })
  const okResult = broker.tryValidateRequestAdmission(allowed, { pathAndQuery: '/x' }, grant)
  assert.ok(isOk(okResult))
  assert.equal(okResult.value, allowed)
  assert.deepEqual(grant.audits, [])

  const denied = broker.tryValidateRequestAdmission(decision({}), { pathAndQuery: '/x' }, grant)
  assert.ok(isErr(denied))
  assert.equal(denied.error.kind, 'denied')
  assert.equal(denied.error.message, 'denied for test')
  assert.equal(denied.error.meta?.reasonCode, 'out_of_scope')
  assert.deepEqual(grant.audits, ['denied'])

  // tier_offline denials are not audited (unchanged policy).
  const offline = broker.tryValidateRequestAdmission(decision({ reasonCode: 'tier_offline' }), { pathAndQuery: '/x' }, grant)
  assert.ok(isErr(offline))
  assert.deepEqual(grant.audits, ['denied'])

  const approval = broker.tryValidateRequestAdmission(
    decision({ outcome: 'require_approval', reason: 'needs operator', normalizedMethod: 'POST' }),
    { pathAndQuery: '/admin' },
    grant,
  )
  assert.ok(isErr(approval))
  assert.equal(approval.error.kind, 'approval_required')
  assert.equal(approval.error.meta?.method, 'POST')
  assert.deepEqual(grant.audits, ['denied'], 'plain approval-required is not audited as a denial')
})

test('broker enforceAdmission keeps its public error types and messages over the Result seam', () => {
  const broker = new RequestBroker() as unknown as BrokerSeams
  const grant = makeGrant()
  assert.throws(
    () => broker.enforceAdmission(decision({ reason: 'exact deny message' }), { pathAndQuery: '/x' }, grant),
    (error: unknown) => error instanceof BrokerDenied && error.message === 'exact deny message',
  )
  assert.throws(
    () => broker.enforceAdmission(decision({ outcome: 'require_approval', normalizedMethod: 'DELETE' }), { pathAndQuery: '/items/1' }, grant),
    (error: unknown) => error instanceof BrokerApprovalRequired
      && error.message === `Tier 3 operator approval required for DELETE ${ORIGIN}/items/1`
      && error.origin === ORIGIN && error.pathAndQuery === '/items/1',
  )
  assert.doesNotThrow(() => broker.enforceAdmission(decision({ outcome: 'allow', allowed: true }), { pathAndQuery: '/x' }, grant))
})

test('broker tryCheckGrantScope: tier 0, session handle shape, and stale scope revision are typed denials', () => {
  const broker = new RequestBroker()

  const tier0 = broker.tryCheckGrantScope({ runId: 'fx5-run' }, makeGrant({ tier: 0 }))
  assert.ok(isErr(tier0))
  assert.equal(tier0.error.kind, 'denied')
  assert.equal(tier0.error.message, 'Live HTTP requests are disabled in Tier 0 (offline prepared mode).')

  const badSession = broker.tryCheckGrantScope({ runId: 'fx5-run', session: 'Bad Session!' }, makeGrant())
  assert.ok(isErr(badSession))
  assert.equal(badSession.error.message, 'Invalid session handle; expected /^[a-z0-9_-]{1,32}$/.')

  const plain = broker.tryCheckGrantScope({ runId: 'fx5-run', session: 'ok_handle' }, makeGrant())
  assert.ok(isOk(plain))
  assert.deepEqual(plain.value, { scopeRunId: 'fx5-run' })

  const advance = broker.tryCheckGrantScope({ runId: 'fx5-run', scopeRevision: 3 }, makeGrant())
  assert.ok(isOk(advance))
  assert.deepEqual(advance.value, { scopeRunId: 'fx5-run', advanceToRevision: 3 })
  assert.equal(broker.getRunStateCounts('fx5-run').hasScopeRevision, false, 'the seam itself never mutates broker state')

  broker.revokeScope('fx5-run', 3)
  const stale = broker.tryCheckGrantScope({ runId: 'fx5-run', scopeRevision: 2 }, makeGrant())
  assert.ok(isErr(stale))
  assert.equal(stale.error.message, 'Request scopeRevision is stale relative to the current scope revision.')
  assert.deepEqual(stale.error.meta, { requested: 2, latest: 3 })

  const current = broker.tryCheckGrantScope({ runId: 'fx5-run' }, makeGrant({ scopeRevision: 3 }))
  assert.ok(isOk(current))
  assert.deepEqual(current.value, { scopeRunId: 'fx5-run' })
})

test('broker executeHttp still throws the exact BrokerDenied messages from the grant-scope seam', async () => {
  const broker = new RequestBroker()
  broker.revokeScope('fx5-exec', 5)
  await assert.rejects(
    broker.executeHttp({ runId: 'fx5-exec', origin: ORIGIN, method: 'GET', pathAndQuery: '/', scopeRevision: 4 } as never, makeGrant(), new AbortController().signal),
    (error: unknown) => error instanceof BrokerDenied && error.message === 'Request scopeRevision is stale relative to the current scope revision.',
  )
  await assert.rejects(
    broker.executeHttp({ runId: 'fx5-exec', origin: ORIGIN, method: 'GET', pathAndQuery: '/' } as never, makeGrant({ tier: 0 }), new AbortController().signal),
    (error: unknown) => error instanceof BrokerDenied && /Tier 0/.test(error.message),
  )
})
