/**
 * V9-A5: sticky-session adaptive provider circuit-breaker router.
 *
 * Unit coverage drives `ProviderCircuitBreakerRouter` with an injected deterministic clock (zero
 * sleeps); the integration case wires a shared router into two-plus `providerPool` instances over
 * real loopback (`127.0.0.1:0`) upstreams and observes which server each turn actually hit.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/v9/provider-circuit-breaker.ts'
import type { ProviderCircuitFailureInput } from '../src/server/v9/provider-circuit-breaker.ts'

const T0 = 1_000_000

function clockedRouter(extra: ConstructorParameters<typeof ProviderCircuitBreakerRouter>[0] = {}) {
  const clock = { t: T0 }
  const router = new ProviderCircuitBreakerRouter({ now: () => clock.t, ...extra })
  return { clock, router }
}

const rateLimited: ProviderCircuitFailureInput = { kind: 'rate_limited', status: 429 }
const server503: ProviderCircuitFailureInput = { kind: 'server', status: 503 }
const stall: ProviderCircuitFailureInput = { kind: 'stall', stallDurationMs: 5_000 }

function tripOpen(router: ProviderCircuitBreakerRouter, id: string): void {
  for (let i = 0; i < 3; i++) router.recordFailure(id, rateLimited)
  assert.equal(router.getProviderState(id), 'OPEN')
}

describe('V9-A5 sticky session affinity', () => {
  test('50 consecutive turns stay pinned to the same healthy provider (sessionId and investigatorId)', () => {
    const { router } = clockedRouter()
    router.recordSuccess('prov-a', { sessionId: 'sess-1' })
    router.recordSuccess('prov-c', { investigatorId: 'inv-1', sessionId: 'ignored-session' })
    for (let i = 0; i < 50; i++) {
      const bySession = router.select(['prov-b', 'prov-a', 'prov-c'], { sessionId: 'sess-1' })
      assert.equal(bySession.providerId, 'prov-a')
      assert.equal(bySession.sticky, true)
      router.recordSuccess(bySession.providerId!, { sessionId: 'sess-1' })
      const byInvestigator = router.select(['prov-b', 'prov-a', 'prov-c'], { investigatorId: 'inv-1' })
      assert.equal(byInvestigator.providerId, 'prov-c')
      router.recordSuccess(byInvestigator.providerId!, byInvestigator.sessionKey)
    }
    const { totals } = router.getSnapshot()
    assert.equal(totals.stickyHits, 100)
    assert.equal(totals.stickyFailovers, 0)
    assert.equal(totals.avoidedRetries, 0)
    assert.equal(totals.activeStickySessions, 2)
    assert.equal(router.resolveSessionKey({ investigatorId: 'inv-1', sessionId: 'x' }), 'inv-1')
    assert.equal(router.resolveSessionKey({ sessionId: 'x' }), 'x')
    assert.equal(router.resolveSessionKey(undefined), null)
  })

  test('independent investigators pin independently; clearSession unpins; sticky map is bounded', () => {
    const { router } = clockedRouter({ maxStickySessions: 2 })
    router.recordSuccess('prov-a', { investigatorId: 'investigator-A' })
    router.recordSuccess('prov-b', { investigatorId: 'investigator-B' })
    assert.equal(router.select(['prov-a', 'prov-b'], { investigatorId: 'investigator-A' }).providerId, 'prov-a')
    assert.equal(router.select(['prov-a', 'prov-b'], { investigatorId: 'investigator-B' }).providerId, 'prov-b')
    assert.equal(router.getStickyProvider({ investigatorId: 'investigator-A' }), 'prov-a')

    router.clearSession('investigator-A')
    assert.equal(router.getStickyProvider({ investigatorId: 'investigator-A' }), null)
    const unpinned = router.select(['prov-b', 'prov-a'], { investigatorId: 'investigator-A' })
    assert.equal(unpinned.providerId, 'prov-b')
    assert.equal(unpinned.sticky, false)

    router.recordSuccess('prov-a', 'investigator-C')
    router.recordSuccess('prov-a', 'investigator-D')
    assert.equal(router.getSnapshot().totals.activeStickySessions, 2)
    assert.equal(router.getStickyProvider('investigator-B'), null, 'oldest pin evicted beyond maxStickySessions')
    assert.equal(router.getStickyProvider('investigator-D'), 'prov-a')

    router.reset()
    assert.deepEqual(router.getSnapshot().totals, {
      trips: 0, stickyHits: 0, stickyFailovers: 0, avoidedRetries: 0, allOpenFallbacks: 0, activeStickySessions: 0,
    })
  })
})

describe('V9-A5 adaptive circuit breaker', () => {
  test('3 consecutive 429 / 5xx / stall errors within 60s trip OPEN; stale errors outside the window do not', () => {
    for (const failure of [rateLimited, server503, stall]) {
      const { clock, router } = clockedRouter()
      router.recordFailure('p', failure)
      clock.t += 1_000
      router.recordFailure('p', failure)
      assert.equal(router.getProviderState('p'), 'CLOSED', `${failure.kind}: 2 errors stay CLOSED`)
      clock.t += 1_000
      router.recordFailure('p', failure)
      assert.equal(router.getProviderState('p'), 'OPEN', `${failure.kind}: 3rd error trips OPEN`)
      assert.equal(router.getSnapshot().providers.p.trips, 1)
      assert.equal(router.getSnapshot().totals.trips, 1)
    }

    const { clock, router } = clockedRouter()
    router.recordFailure('p', rateLimited)
    clock.t += 1_000
    router.recordFailure('p', rateLimited)
    clock.t += 60_001
    router.recordFailure('p', rateLimited)
    const snap = router.getSnapshot().providers.p
    assert.equal(snap.state, 'CLOSED')
    assert.equal(snap.consecutiveFailures, 1)
    assert.equal(snap.windowCalls, 1)
    assert.equal(snap.windowErrors, 1)
    assert.equal(snap.trips, 0)
  })

  test('sliding-window error rate >= 40% over >= 6 calls trips OPEN without 3 consecutive failures', () => {
    const { router } = clockedRouter()
    for (const ok of [true, false, true, false, true]) {
      if (ok) router.recordSuccess('p')
      else router.recordFailure('p', server503)
    }
    assert.equal(router.getProviderState('p'), 'CLOSED', '< 6 calls never trips on error rate')
    router.recordFailure('p', server503)
    const snap = router.getSnapshot().providers.p
    assert.equal(snap.state, 'OPEN')
    assert.equal(snap.windowCalls, 6)
    assert.equal(snap.windowErrors, 3)
    assert.equal(snap.errorRate, 0.5)

    const low = clockedRouter().router
    for (const ok of [true, true, false, true, true, false, true, true, false]) {
      if (ok) low.recordSuccess('p')
      else low.recordFailure('p', rateLimited)
    }
    const lowSnap = low.getSnapshot().providers.p
    assert.equal(lowSnap.state, 'CLOSED', '33% < 40% stays CLOSED')
    assert.equal(lowSnap.windowCalls, 9)
  })

  test('stall timeout trips OPEN immediately', () => {
    const cases: ProviderCircuitFailureInput[] = [
      { kind: 'stall_timeout' },
      { kind: 'stall', isStallTimeout: true },
      { kind: 'stall', stallDurationMs: 30_000 },
    ]
    for (const failure of cases) {
      const { router } = clockedRouter()
      router.recordFailure('p', failure)
      assert.equal(router.getProviderState('p'), 'OPEN', JSON.stringify(failure))
    }
    const { router } = clockedRouter()
    router.recordFailure('p', { kind: 'stall', stallDurationMs: 29_999 })
    assert.equal(router.getProviderState('p'), 'CLOSED', 'a single short stall only counts toward the streak')
    assert.equal(router.getSnapshot().providers.p.consecutiveFailures, 1)
  })

  test('a single quota/auth failure does NOT trip OPEN (providerPool per-turn failover parity)', () => {
    const { router } = clockedRouter()
    router.recordFailure('q', { kind: 'quota', status: 402, retryAfterMs: 90_000, hard: true })
    router.recordFailure('a', { kind: 'auth', status: 401, hard: true })
    for (const id of ['q', 'a']) {
      assert.equal(router.getProviderState(id), 'CLOSED', id)
      assert.equal(router.getSnapshot().providers[id].consecutiveFailures, 1, id)
      assert.equal(router.getSnapshot().providers[id].cooldownUntilMs, null, id)
    }
    assert.equal(router.select(['q', 'a', 'b']).providerId, 'q', 'a once-failed provider stays routable next turn')
    assert.equal(router.getSnapshot().totals.trips, 0)
  })

  test('3 consecutive quota/auth/429 failures trip OPEN; Retry-After extends the cooldown (capped at maxCooldownMs)', () => {
    const { router } = clockedRouter()
    router.recordFailure('q', { kind: 'quota', status: 402 })
    router.recordFailure('q', { kind: 'quota', status: 402 })
    assert.equal(router.getProviderState('q'), 'CLOSED')
    router.recordFailure('q', { kind: 'quota', status: 429, retryAfterMs: 90_000 })
    assert.equal(router.getProviderState('q'), 'OPEN')
    assert.equal(router.getSnapshot().providers.q.cooldownUntilMs, T0 + 90_000)

    router.recordFailure('a', { kind: 'auth', status: 401 })
    router.recordFailure('a', { kind: 'auth', status: 401 })
    router.recordFailure('a', { kind: 'auth', status: 401, retryAfterMs: 10 * 60_000 })
    assert.equal(router.getProviderState('a'), 'OPEN')
    assert.equal(router.getSnapshot().providers.a.cooldownUntilMs, T0 + 120_000, 'Retry-After capped at maxCooldownMs')

    router.recordFailure('r', { kind: 'rate_limited', status: 429 })
    router.recordFailure('r', { kind: 'rate_limited', status: 429 })
    router.recordFailure('r', { kind: 'rate_limited', status: 429, retryAfterMs: 45_000 })
    assert.equal(router.getProviderState('r'), 'OPEN')
    assert.equal(router.getSnapshot().providers.r.cooldownUntilMs, T0 + 45_000, 'Retry-After beyond base cooldown is honored')
    assert.equal(router.getSnapshot().totals.trips, 3)
  })

  test('pinned primary OPEN -> immediate failover to healthy backup, avoided retries counted, affinity re-pins', () => {
    const { router } = clockedRouter()
    const session = { investigatorId: 'inv-failover' }
    router.recordSuccess('primary', session)
    assert.equal(router.select(['primary', 'backup'], session).providerId, 'primary')
    tripOpen(router, 'primary')

    const failover = router.select(['primary', 'backup'], session)
    assert.equal(failover.providerId, 'backup')
    assert.equal(failover.stickyFailover, true)
    assert.equal(failover.allOpenFallback, false)
    let { totals } = router.getSnapshot()
    assert.equal(totals.stickyFailovers, 1)
    assert.equal(totals.avoidedRetries, 1)

    router.recordSuccess('backup', session)
    assert.equal(router.getStickyProvider(session), 'backup')
    const next = router.orderCandidates([{ id: 'primary', n: 1 }, { id: 'backup', n: 2 }], session)
    assert.deepEqual(next.ordered.map(c => c.n), [2], 'OPEN candidate objects are filtered out of the pool order')
    totals = router.getSnapshot().totals
    assert.equal(totals.stickyHits, 2)
    assert.equal(totals.stickyFailovers, 1)
    assert.equal(totals.avoidedRetries, 2)
  })

  test('HALF_OPEN after cooldown admits exactly one probe; success closes, failure re-opens with capped backoff', () => {
    const { clock, router } = clockedRouter()
    tripOpen(router, 'p')
    const openedAt = clock.t
    assert.equal(router.getSnapshot().providers.p.cooldownUntilMs, openedAt + 30_000)
    clock.t = openedAt + 29_999
    assert.equal(router.getProviderState('p'), 'OPEN')
    clock.t = openedAt + 30_000
    assert.equal(router.getProviderState('p'), 'HALF_OPEN')

    const probe = router.select(['p', 'backup'], 'probe-session')
    assert.equal(probe.providerId, 'p')
    assert.equal(probe.probe, true)
    assert.equal(router.getSnapshot().providers.p.halfOpenProbeInFlight, true)
    const concurrent = router.select(['p', 'backup'], 'other-session')
    assert.equal(concurrent.providerId, 'backup', 'probe-busy HALF_OPEN provider is shed to the backup')

    router.recordSuccess('p', 'probe-session')
    let snap = router.getSnapshot().providers.p
    assert.equal(snap.state, 'CLOSED')
    assert.equal(snap.consecutiveFailures, 0)
    assert.equal(snap.consecutiveOpens, 0)
    assert.equal(snap.halfOpenProbeInFlight, false)
    assert.equal(snap.windowErrors, 0)

    // Failed probes back off exponentially: 30s -> 60s -> 120s -> 120s (capped).
    tripOpen(router, 'p')
    const expected = [30_000, 60_000, 120_000, 120_000, 120_000]
    for (let i = 0; i < expected.length; i++) {
      snap = router.getSnapshot().providers.p
      assert.equal(snap.cooldownUntilMs! - clock.t, expected[i], `open #${i + 1}`)
      assert.equal(snap.consecutiveOpens, i + 1)
      clock.t = snap.cooldownUntilMs!
      assert.equal(router.select(['p', 'backup']).probe, true)
      if (i < expected.length - 1) router.recordFailure('p', server503)
    }
    router.recordSuccess('p')
    assert.equal(router.getSnapshot().providers.p.consecutiveOpens, 0, 'recovery resets backoff')
    tripOpen(router, 'p')
    assert.equal(router.getSnapshot().providers.p.cooldownUntilMs! - clock.t, 30_000)
  })

  test('an unreported HALF_OPEN probe slot is reclaimed after the probe lease', () => {
    const { clock, router } = clockedRouter({ probeLeaseMs: 10_000 })
    tripOpen(router, 'p')
    clock.t += 30_000
    assert.equal(router.select(['p', 'b']).providerId, 'p')
    assert.equal(router.select(['p', 'b']).providerId, 'b')
    clock.t += 10_000
    assert.equal(router.select(['p', 'b']).providerId, 'p', 'stale probe lease reclaimed')
  })

  test('all candidates OPEN -> fail-available earliest-cooldown fallback, never empty, never throws', () => {
    const { clock, router } = clockedRouter()
    tripOpen(router, 'a')
    clock.t += 1_000
    tripOpen(router, 'b')
    const decision = router.select(['b', 'a'], 'sess')
    assert.equal(decision.providerId, 'a')
    assert.equal(decision.allOpenFallback, true)
    const ordered = router.orderCandidates([{ id: 'b' }, { id: 'a' }])
    assert.deepEqual(ordered.ordered.map(c => c.id), ['a', 'b'])
    assert.equal(ordered.allOpenFallback, true)
    const { totals } = router.getSnapshot()
    assert.equal(totals.allOpenFallbacks, 2)
    assert.equal(totals.avoidedRetries, 0, 'nothing is avoided when every candidate is shed')
    assert.deepEqual(router.orderCandidates([]).ordered, [])
    assert.equal(router.select([]).providerId, null)
  })

  test('non-provider errors (context_overflow) never penalize provider health', () => {
    const { clock, router } = clockedRouter()
    for (let i = 0; i < 10; i++) router.recordFailure('p', { kind: 'context_overflow', status: 400 })
    let snap = router.getSnapshot().providers.p
    assert.equal(snap.state, 'CLOSED')
    assert.equal(snap.windowCalls, 0)
    assert.equal(snap.consecutiveFailures, 0)

    tripOpen(router, 'p')
    clock.t += 30_000
    assert.equal(router.select(['p']).probe, true)
    router.recordFailure('p', { kind: 'context_overflow' })
    snap = router.getSnapshot().providers.p
    assert.equal(snap.state, 'HALF_OPEN', 'context overflow releases the probe slot without a verdict')
    assert.equal(snap.halfOpenProbeInFlight, false)
  })
})

// ---------------------------------------------------------------------------------------------
// Loopback `providerPool` integration
// ---------------------------------------------------------------------------------------------

function okSse(text: string): string {
  const events: Record<string, unknown>[] = [
    { type: 'response.created', response: { id: 'resp_v9', status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'msg_v9', role: 'assistant', content: [], status: 'in_progress' } },
    { type: 'response.output_text.delta', output_index: 0, delta: text },
    {
      type: 'response.completed',
      response: {
        id: 'resp_v9',
        status: 'completed',
        output: [{ type: 'message', id: 'msg_v9', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text }] }],
        usage: { input_tokens: 100, input_tokens_details: { cached_tokens: 0 }, output_tokens: 5 },
      },
    },
  ]
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

function makeProfile(id: string, port: number, priority: number): ResolvedModelProfile {
  return {
    id,
    name: `Circuit ${id}`,
    endpoint: `http://127.0.0.1:${port}/v1`,
    model: 'circuit-model',
    protocol: 'responses',
    key: `circuit-key-${id}-123456`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 4_096,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 1,
    cachedInputCostPerMtok: 0.25,
    outputCostPerMtok: 4,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

async function startUpstream(name: string, mode: { rateLimited: boolean }) {
  const state = { hits: 0 }
  const server = createServer((req, res) => {
    req.resume()
    state.hits++
    if (mode.rateLimited) {
      res.writeHead(429, { 'content-type': 'application/json' }).end(JSON.stringify({ error: { message: 'Rate limit reached, slow down.' } }))
      return
    }
    res.writeHead(200, { 'content-type': 'text/event-stream' }).end(okSse(`from-${name}`))
  }).listen(0, '127.0.0.1')
  await once(server, 'listening')
  const close = async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
  return { state, port: (server.address() as AddressInfo).port, close }
}

describe('V9-A5 providerPool integration (loopback)', () => {
  test('shared router pins sessions across turns, trips OPEN on a 429 burst, and fails over to the backup', async t => {
    const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    const primaryMode = { rateLimited: false }
    const primary = await startUpstream('primary', primaryMode)
    const backup = await startUpstream('backup', { rateLimited: false })
    t.after(async () => {
      await Promise.all([primary.close(), backup.close()])
      if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
      else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
    })
    const profiles = [makeProfile('lb-primary', primary.port, 300), makeProfile('lb-backup', backup.port, 100)]
    const { clock, router } = clockedRouter()

    const investigator = (investigatorId: string) => {
      const { models, model } = providerPool(profiles, 'v9-circuit', { circuitBreaker: router, investigatorId, transportRetryBaseMs: 1 })
      return async (label: string) => {
        const before = { primary: primary.state.hits, backup: backup.state.hits }
        const s = models.stream(model, { systemPrompt: 'Circuit test.', messages: [{ role: 'user', content: label, timestamp: Date.now() }], tools: [] })
        for await (const _ev of s) { /* drain */ }
        const res = await s.result()
        assert.equal(res.stopReason, 'stop', `${investigatorId} ${label} must succeed`)
        return { primary: primary.state.hits - before.primary, backup: backup.state.hits - before.backup }
      }
    }
    const invA = investigator('inv-A')
    const invB = investigator('inv-B')
    const invC = investigator('inv-C')

    // Healthy: every investigator pins the high-priority primary and stays there across turns.
    for (const turn of [invA, invB, invC]) assert.deepEqual(await turn('t1'), { primary: 1, backup: 0 })
    assert.deepEqual(await invA('t2'), { primary: 1, backup: 0 })
    assert.deepEqual(await invA('t3'), { primary: 1, backup: 0 })
    assert.equal(router.getSnapshot().totals.stickyHits, 2)

    // 429 burst: A's warm same-provider retry hits 2 x 429 (still CLOSED), then fails over to the backup.
    primaryMode.rateLimited = true
    assert.deepEqual(await invA('t4'), { primary: 2, backup: 1 })
    assert.equal(router.getProviderState('lb-primary'), 'CLOSED')
    assert.equal(router.getSnapshot().providers['lb-primary'].consecutiveFailures, 2)
    assert.equal(router.getStickyProvider('inv-A'), 'lb-backup')

    // B's first 429 is the 3rd consecutive within the window -> the shared circuit trips OPEN.
    const bTurn = await invB('t2')
    assert.equal(bTurn.backup, 1)
    assert.ok(bTurn.primary >= 1)
    assert.equal(router.getProviderState('lb-primary'), 'OPEN')
    assert.equal(router.getSnapshot().providers['lb-primary'].trips, 1)

    // C is still pinned to primary in its own ModelPool, but the shared router sheds it: zero primary hits.
    assert.deepEqual(await invC('t2'), { primary: 0, backup: 1 })
    assert.deepEqual(await invC('t3'), { primary: 0, backup: 1 })
    let snap = router.getSnapshot()
    assert.equal(snap.totals.stickyFailovers, 1)
    assert.ok(snap.totals.avoidedRetries >= 1)
    assert.equal(snap.totals.allOpenFallbacks, 0)
    assert.equal(router.getStickyProvider('inv-C'), 'lb-backup')

    // Cooldown elapses on the injected clock and the primary recovers: one probe closes the circuit.
    primaryMode.rateLimited = false
    clock.t += 30_000
    assert.equal(router.getProviderState('lb-primary'), 'HALF_OPEN')
    const invD = investigator('inv-D')
    assert.deepEqual(await invD('t1'), { primary: 1, backup: 0 })
    snap = router.getSnapshot()
    assert.equal(snap.providers['lb-primary'].state, 'CLOSED')
    assert.equal(snap.providers['lb-primary'].consecutiveOpens, 0)
    assert.equal(snap.totals.trips, 1)
    assert.equal(snap.totals.activeStickySessions, 4)
  })
})
