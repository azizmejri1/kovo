/**
 * v9 `verify_chain` per-origin FIFO queue (Cycle 4 dogfood: 2/8 verify runs hit the broker's per-origin
 * synchronized-burst lock because two concurrent v9 workers verified against the same origin).
 *   1. Same-origin verifies serialize strictly (never overlap in flight), FIFO.
 *   2. Different-origin verifies run in parallel.
 *   3. Multi-origin chains (A,B) and (B,A) acquire in sorted order and never deadlock.
 *   4. Rejection or abort releases the queue for the next waiter; an aborted waiter never runs.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CompiledReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import type { Option7Verifier, Option7VerifyRequest } from '../src/server/v9/option7-coordinator.ts'
import {
  DEFAULT_ORIGIN_QUEUE_KEY, OriginFifoQueue, serializeVerifierByOrigin, verifyDraftOriginKeys,
} from '../src/server/v9/verify-origin-queue.ts'

const draftFor = (origins: readonly string[]): CompiledReplayDraft => ({
  hops: origins.map((origin, i) => ({ hopId: `h${i}`, exchangeId: `ex${i}`, seq: i, origin, method: 'GET', path: '/x', status: 200, consumedCapabilities: [], mintedCapabilities: [], derivations: [] })),
  terminal: { origin: origins[origins.length - 1] ?? '', readbacks: {} },
  control: { request: { origin: origins[0] ?? '' } },
} as unknown as CompiledReplayDraft)

const requestFor = (origins: readonly string[]): Option7VerifyRequest => ({ draft: draftFor(origins) } as unknown as Option7VerifyRequest)

const tick = (ms = 5): Promise<void> => new Promise(resolve => setTimeout(resolve, ms))

/** Fake verifier that records in-flight overlap per origin and global ordering. */
function recordingVerifier(opts: { holdMs?: number; failOn?: string } = {}) {
  const inFlight = new Map<string, number>()
  const overlaps: string[] = []
  const order: string[] = []
  let maxConcurrent = 0, concurrent = 0
  const verifier: Option7Verifier = async ({ draft }) => {
    const origins = verifyDraftOriginKeys(draft)
    const tag = origins.join('|')
    order.push(`start:${tag}`)
    concurrent += 1; maxConcurrent = Math.max(maxConcurrent, concurrent)
    for (const o of origins) { const n = (inFlight.get(o) ?? 0) + 1; inFlight.set(o, n); if (n > 1) overlaps.push(o) }
    try {
      await tick(opts.holdMs ?? 20)
      if (opts.failOn !== undefined && origins.includes(opts.failOn)) throw new Error('BrokerDenied: simulated failure')
      return { verified: false, reason: 'fake' }
    } finally {
      for (const o of origins) inFlight.set(o, (inFlight.get(o) ?? 1) - 1)
      concurrent -= 1
      order.push(`end:${tag}`)
    }
  }
  return { verifier, overlaps, order, get maxConcurrent() { return maxConcurrent } }
}

test('origin keys: normalized, sorted, unique, with __default__ fallback', () => {
  assert.deepEqual(verifyDraftOriginKeys(draftFor(['HTTP://B.example:8080/a', 'http://a.example/x', 'http://b.example:8080'])), ['http://a.example', 'http://b.example:8080'])
  assert.deepEqual(verifyDraftOriginKeys(draftFor(['not a url', ''])), [DEFAULT_ORIGIN_QUEUE_KEY])
})

test('same-origin verify_chain calls serialize strictly in FIFO order', async () => {
  const queue = new OriginFifoQueue()
  const rec = recordingVerifier()
  const wrapped = serializeVerifierByOrigin(rec.verifier, { queue })
  await Promise.all([1, 2, 3].map(() => wrapped(requestFor(['http://a.example']))))
  assert.deepEqual(rec.overlaps, [])
  assert.equal(rec.maxConcurrent, 1)
  assert.deepEqual(rec.order, ['start:http://a.example', 'end:http://a.example', 'start:http://a.example', 'end:http://a.example', 'start:http://a.example', 'end:http://a.example'])
  assert.equal(queue.heldCount, 0)
})

test('different-origin verify_chain calls run in parallel', async () => {
  const queue = new OriginFifoQueue()
  const rec = recordingVerifier({ holdMs: 40 })
  const queued: string[][] = []
  const wrapped = serializeVerifierByOrigin(rec.verifier, { queue, onQueued: d => queued.push([...d.origins]) })
  await Promise.all([wrapped(requestFor(['http://a.example'])), wrapped(requestFor(['http://b.example']))])
  assert.equal(rec.maxConcurrent, 2)
  assert.deepEqual(rec.overlaps, [])
  assert.deepEqual(queued, [], 'non-overlapping origins must not report queueing')
})

test('multi-origin chains (A,B) and (B,A) acquire in sorted order without deadlock', async () => {
  const queue = new OriginFifoQueue()
  const rec = recordingVerifier({ holdMs: 10 })
  const queued: string[][] = []
  const wrapped = serializeVerifierByOrigin(rec.verifier, { queue, onQueued: d => queued.push([...d.origins]) })
  const calls: Promise<unknown>[] = []
  for (let i = 0; i < 6; i += 1) {
    calls.push(wrapped(requestFor(['http://a.example', 'http://b.example'])))
    calls.push(wrapped(requestFor(['http://b.example', 'http://a.example'])))
  }
  const timeout = new Promise((_, reject) => setTimeout(() => reject(new Error('deadlock: multi-origin verifies never drained')), 2_000))
  await Promise.race([Promise.all(calls), timeout])
  assert.deepEqual(rec.overlaps, [])
  assert.equal(rec.maxConcurrent, 1)
  assert.equal(queued.length, 11)
  assert.equal(queue.heldCount, 0)
})

test('a rejected verify releases the queue for the next waiter', async () => {
  const queue = new OriginFifoQueue()
  const rec = recordingVerifier({ failOn: 'http://a.example' })
  const wrapped = serializeVerifierByOrigin(rec.verifier, { queue })
  const results = await Promise.allSettled([wrapped(requestFor(['http://a.example'])), wrapped(requestFor(['http://a.example']))])
  assert.equal(results[0]!.status, 'rejected')
  assert.equal(results[1]!.status, 'rejected')
  assert.equal(rec.order.length, 4, 'second waiter must still run after the first rejected')
  assert.deepEqual(rec.overlaps, [])
  assert.equal(queue.heldCount, 0)
})

test('an aborted waiter leaves the queue without running and does not block later waiters', async () => {
  const queue = new OriginFifoQueue()
  const rec = recordingVerifier({ holdMs: 30 })
  const controller = new AbortController()
  const plain = serializeVerifierByOrigin(rec.verifier, { queue })
  const abortable = serializeVerifierByOrigin(rec.verifier, { queue, signal: controller.signal })
  // first holds b; the abortable (a,b) chain grabs a then waits on b; third waits on a behind it.
  const first = plain(requestFor(['http://b.example']))
  const aborted = abortable(requestFor(['http://a.example', 'http://b.example']))
  const third = plain(requestFor(['http://a.example']))
  await tick(5)
  controller.abort(new Error('run canceled'))
  await assert.rejects(aborted, /run canceled/)
  await Promise.all([first, third])
  assert.equal(rec.order.length, 4, 'aborted waiter must never reach the verifier')
  assert.ok(!rec.order.some(e => e.includes('http://a.example|http://b.example')))
  assert.deepEqual(rec.order.filter(e => e.startsWith('start:')), ['start:http://b.example', 'start:http://a.example'])
  assert.equal(queue.heldCount, 0, 'aborted multi-origin waiter must release the key it already held (a)')
  await assert.rejects(abortable(requestFor(['http://c.example'])), /run canceled/, 'already-aborted signal fails fast')
})

test('abort while the held verifier is running releases the lock via finally', async () => {
  const queue = new OriginFifoQueue()
  const controller = new AbortController()
  const slow: Option7Verifier = () => new Promise((_, reject) => controller.signal.addEventListener('abort', () => reject(new Error('timeout')), { once: true }))
  const wrapped = serializeVerifierByOrigin(slow, { queue, signal: controller.signal })
  const pending = wrapped(requestFor(['http://a.example']))
  await tick(2)
  assert.equal(queue.heldCount, 1)
  controller.abort()
  await assert.rejects(pending, /timeout/)
  assert.equal(queue.heldCount, 0)
})
