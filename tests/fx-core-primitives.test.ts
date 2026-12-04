import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  boundaryError,
  defaultRuntimeEnv,
  err,
  flatMapResult,
  isErr,
  isOk,
  mapResult,
  ok,
  RunScope,
  tryResult,
  tryResultAsync,
  unwrapOr,
  type KovoBoundaryError,
  type Result,
} from '../src/server/core/fx/index.ts'
import { WireTemplateCatalog, getRunWireCatalog, registerRunWireCatalog, unregisterRunWireCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { createTestRuntimeEnv, withEnv, withFakeClock } from './helpers/with-env.ts'

describe('fx Result<T, E>', () => {
  it('constructs and narrows Ok / Err', () => {
    const a: Result<number, string> = ok(1)
    const b: Result<number, string> = err('nope')
    assert.equal(isOk(a), true)
    assert.equal(isErr(a), false)
    assert.equal(isOk(b), false)
    assert.equal(isErr(b), true)
    assert.deepEqual(a, { ok: true, value: 1 })
    assert.deepEqual(b, { ok: false, error: 'nope' })
  })

  it('mapResult / flatMapResult transform Ok and short-circuit Err', () => {
    const doubled = mapResult(ok(2), n => n * 2)
    assert.deepEqual(doubled, ok(4))
    const failed: Result<number, string> = err('bad')
    let called = false
    assert.equal(mapResult(failed, n => { called = true; return n }), failed)
    assert.equal(flatMapResult(failed, n => { called = true; return ok(n) }), failed)
    assert.equal(called, false)
    assert.deepEqual(flatMapResult(ok(3), n => (n > 2 ? err('too big') : ok(n))), err('too big'))
    assert.deepEqual(flatMapResult(ok(1), n => ok(String(n))), ok('1'))
  })

  it('unwrapOr returns the value or the fallback', () => {
    assert.equal(unwrapOr(ok('v'), 'd'), 'v')
    assert.equal(unwrapOr(err('e') as Result<string, string>, 'd'), 'd')
    assert.equal(unwrapOr(err('e') as Result<string, string>, undefined), undefined)
  })

  it('tryResult / tryResultAsync capture throws and rejections', async () => {
    assert.deepEqual(tryResult(() => 7, () => 'x'), ok(7))
    assert.deepEqual(tryResult(() => { throw new Error('boom') }, cause => (cause as Error).message), err('boom'))
    assert.deepEqual(await tryResultAsync(async () => 8, () => 'x'), ok(8))
    assert.deepEqual(await tryResultAsync(async () => { throw new Error('later') }, c => (c as Error).message), err('later'))
    assert.deepEqual(await tryResultAsync(() => { throw new Error('sync') }, c => (c as Error).message), err('sync'))
  })

  it('boundaryError builds a tagged error and omits absent optionals', () => {
    const plain: KovoBoundaryError = boundaryError('budget_exhausted', 'out of probes')
    assert.deepEqual(plain, { code: 'budget_exhausted', message: 'out of probes' })
    assert.equal('cause' in plain, false)
    const cause = new Error('root')
    const rich = boundaryError('transport_timeout', 't/o', { cause, meta: { attempt: 2 } })
    assert.equal(rich.cause, cause)
    assert.deepEqual(rich.meta, { attempt: 2 })
  })
})

describe('fx RunScope', () => {
  it('disposes in LIFO order and is idempotent', async () => {
    const order: string[] = []
    const scope = new RunScope()
    scope.defer(() => { order.push('a') })
    scope.defer(async () => { order.push('b') })
    scope.use({ [Symbol.dispose]: () => { order.push('c') } })
    const res = await scope.acquire(async () => ({ id: 'd' }), r => { order.push(r.id) })
    assert.deepEqual(res, { id: 'd' })
    assert.equal(scope.disposed, false)
    const p1 = scope.dispose()
    const p2 = scope[Symbol.asyncDispose]()
    assert.equal(p1, p2)
    await p1
    assert.deepEqual(order, ['d', 'c', 'b', 'a'])
    assert.equal(scope.disposed, true)
    assert.equal(scope.signal.aborted, true)
    await scope.dispose()
    assert.deepEqual(order, ['d', 'c', 'b', 'a'])
  })

  it('runs every cleanup and aggregates multiple failures as SuppressedError', async () => {
    const ran: string[] = []
    const scope = new RunScope()
    scope.defer(() => { ran.push('first'); throw new Error('e1') })
    scope.defer(() => { ran.push('middle') })
    scope.defer(() => { ran.push('last'); throw new Error('e2') })
    await assert.rejects(scope.dispose(), (error: unknown) => {
      assert.ok(error instanceof SuppressedError)
      assert.equal((error.error as Error).message, 'e1')
      assert.equal((error.suppressed as Error).message, 'e2')
      return true
    })
    assert.deepEqual(ran, ['last', 'middle', 'first'])
  })

  it('fails closed with scope_disposed after disposal', async () => {
    const scope = new RunScope()
    await scope.dispose()
    assert.throws(() => scope.defer(() => {}), (e: unknown) => (e as KovoBoundaryError).code === 'scope_disposed')
    assert.throws(() => scope.use({ [Symbol.dispose]: () => {} }), /disposed/)
    assert.throws(() => scope.child(), /disposed/)
    let opened = false
    await assert.rejects(scope.acquire(() => { opened = true; return 1 }, () => {}), /disposed/)
    assert.equal(opened, false)
  })

  it('closes a resource that finishes opening after disposal started', async () => {
    const scope = new RunScope()
    let release!: () => void
    const gate = new Promise<void>(resolve => { release = resolve })
    const closed: number[] = []
    const pending = scope.acquire(async () => { await gate; return 42 }, r => { closed.push(r) })
    const disposal = scope.dispose()
    release()
    await assert.rejects(pending, (e: unknown) => (e as KovoBoundaryError).code === 'scope_disposed')
    await disposal
    assert.deepEqual(closed, [42])
  })

  it('child scopes inherit abort and are disposed with the parent', async () => {
    const parent = new RunScope()
    const child = parent.child()
    const grandchild = child.child()
    const order: string[] = []
    parent.defer(() => { order.push('parent') })
    child.defer(() => { order.push('child') })
    grandchild.defer(() => { order.push('grandchild') })
    assert.equal(child.signal.aborted, false)
    await parent.dispose()
    assert.equal(child.signal.aborted, true)
    assert.equal(grandchild.signal.aborted, true)
    assert.equal(child.disposed, true)
    // LIFO within each scope: the grandchild was registered on `child` before its 'child' defer.
    assert.deepEqual(order, ['parent', 'child', 'grandchild'])
  })

  it('propagates an external parent AbortSignal (already aborted or later)', async () => {
    const ac = new AbortController()
    const scope = new RunScope(ac.signal)
    assert.equal(scope.signal.aborted, false)
    ac.abort('stop')
    assert.equal(scope.signal.aborted, true)
    assert.equal(scope.signal.reason, 'stop')
    await scope.dispose()

    const pre = new AbortController()
    pre.abort('early')
    const scope2 = new RunScope(pre.signal)
    assert.equal(scope2.signal.reason, 'early')
    await scope2.dispose()
  })

  it('await using cleans up on throw, and RunScope.run disposes on return/throw', async () => {
    const order: string[] = []
    await assert.rejects(async () => {
      await using scope = new RunScope()
      scope.defer(() => { order.push('cleanup') })
      throw new Error('body failed')
    }, /body failed/)
    assert.deepEqual(order, ['cleanup'])

    let captured: RunScope | null = null
    const value = await RunScope.run(async scope => { captured = scope; return 'done' })
    assert.equal(value, 'done')
    assert.equal(captured!.disposed, true)

    const seen: string[] = []
    await assert.rejects(RunScope.run(async scope => { scope.defer(() => { seen.push('x') }); throw new Error('nope') }), /nope/)
    assert.deepEqual(seen, ['x'])
  })
})

describe('fx RuntimeEnv + test helpers', () => {
  it('defaultRuntimeEnv reads live process.env and Date.now', () => {
    const rt = defaultRuntimeEnv()
    using _env = withEnv({ KOVO_FX_TEST_LIVE: 'yes' })
    assert.equal(rt.env.KOVO_FX_TEST_LIVE, 'yes')
    using clock = withFakeClock(5_000)
    assert.equal(rt.now(), 5_000)
    clock.advance(10)
    assert.equal(rt.now(), 5_010)
    const r = rt.random()
    assert.ok(r >= 0 && r < 1)
  })

  it('createTestRuntimeEnv is deterministic', () => {
    const rt = createTestRuntimeEnv({ env: { A: '1' }, nowMs: 100, advanceBy: 5, random: () => 0.25 })
    assert.equal(rt.env.A, '1')
    assert.equal(rt.now(), 100)
    assert.equal(rt.now(), 105)
    rt.advanceMs(1000)
    assert.equal(rt.now(), 1110)
    rt.setNow(7)
    assert.equal(rt.now(), 7)
    assert.equal(rt.random(), 0.25)
    assert.equal(createTestRuntimeEnv().random(), 0.5)
  })

  it('withEnv restores exact prior state on normal exit (incl. undefined deletion)', () => {
    process.env.KOVO_FX_EXISTING = 'orig'
    delete process.env.KOVO_FX_NEW
    try {
      {
        using _env = withEnv({ KOVO_FX_EXISTING: undefined, KOVO_FX_NEW: 'added' })
        assert.equal(Object.hasOwn(process.env, 'KOVO_FX_EXISTING'), false)
        assert.equal(process.env.KOVO_FX_NEW, 'added')
      }
      assert.equal(process.env.KOVO_FX_EXISTING, 'orig')
      assert.equal(Object.hasOwn(process.env, 'KOVO_FX_NEW'), false)
    } finally {
      delete process.env.KOVO_FX_EXISTING
    }
  })

  it('withEnv restores on throw (disposable and callback forms) and after async settle', async () => {
    delete process.env.KOVO_FX_THROW
    assert.throws(() => {
      using _env = withEnv({ KOVO_FX_THROW: '1' })
      throw new Error('inside')
    }, /inside/)
    assert.equal(Object.hasOwn(process.env, 'KOVO_FX_THROW'), false)

    assert.throws(() => withEnv({ KOVO_FX_THROW: '2' }, () => { throw new Error('cb') }), /cb/)
    assert.equal(Object.hasOwn(process.env, 'KOVO_FX_THROW'), false)

    assert.equal(withEnv({ KOVO_FX_THROW: '3' }, () => process.env.KOVO_FX_THROW), '3')
    assert.equal(Object.hasOwn(process.env, 'KOVO_FX_THROW'), false)

    const pending = withEnv({ KOVO_FX_THROW: '4' }, async () => {
      await new Promise(resolve => setImmediate(resolve))
      return process.env.KOVO_FX_THROW
    })
    assert.equal(process.env.KOVO_FX_THROW, '4')
    assert.equal(await pending, '4')
    assert.equal(Object.hasOwn(process.env, 'KOVO_FX_THROW'), false)
  })

  it('withFakeClock advances deterministically and restores Date.now', () => {
    const original = Date.now
    {
      using clock = withFakeClock(1_000)
      assert.equal(Date.now(), 1_000)
      clock.advance(250)
      assert.equal(Date.now(), 1_250)
      assert.equal(clock.now(), 1_250)
    }
    assert.equal(Date.now, original)
  })
})

describe('fx wiring in WireTemplateCatalog', () => {
  const capture = { origin: 'https://app.example', method: 'GET', path: '/api/items/1', responseStatus: 200 }

  it('stamps captures with the injected RuntimeEnv clock and tolerates malformed JSON', () => {
    const runtime = createTestRuntimeEnv({ nowMs: 42 })
    const catalog = new WireTemplateCatalog({ runtime })
    assert.equal(catalog.lastRecordedAtMs, null)
    const bad = catalog.record({ ...capture, responseBody: '{not json' })
    assert.ok(bad)
    assert.deepEqual(bad.extractedEntityIds, [])
    assert.equal(catalog.lastRecordedAtMs, 42)
    runtime.advanceMs(8)
    catalog.record({ ...capture, path: '/api/other', responseBody: 'plain text' })
    assert.equal(catalog.lastRecordedAtMs, 50)
  })

  it('dispose clears listeners and fails closed on new captures', async () => {
    const catalog = new WireTemplateCatalog()
    let fired = 0
    catalog.onRecord(() => { fired += 1 })
    assert.ok(catalog.record(capture))
    assert.equal(fired, 1)
    await catalog.dispose()
    assert.equal(catalog.disposed, true)
    assert.equal(catalog.record({ ...capture, path: '/api/new' }), null)
    catalog.onRecord(() => { fired += 1 })
    assert.equal(fired, 1)
    assert.equal(catalog.size, 1)
    assert.equal(catalog.snapshot().length, 1)
  })

  it('unregisterRunWireCatalog disposes the run catalog', async () => {
    const catalog = new WireTemplateCatalog()
    registerRunWireCatalog('fx-run-1', catalog)
    assert.equal(getRunWireCatalog('fx-run-1'), catalog)
    unregisterRunWireCatalog('fx-run-1')
    assert.equal(getRunWireCatalog('fx-run-1'), undefined)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(catalog.disposed, true)
  })
})
