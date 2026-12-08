/**
 * Run-scoped provider cooldown (shared circuit) across parallel v9 hunters / assets.
 *
 * Forensic class (`mechanism-kit` railforge agentic): one stalling provider burned 67 independent 40-90s
 * `stall_timeout`s because every parallel hunter/asset waited on it separately. Guards:
 *   - router policy: one stall cools a profile 120s (escalating across intermittent successes), one 429
 *     cools 30s, two 5xx trip, and a stale success (attempt started before the trip) cannot re-close it;
 *   - live driver: parallel assets share the run circuit, a stall trip preempts silent in-flight siblings,
 *     later turns skip the stalled profile in 0 requests, mid-turn hops re-route around profiles a sibling
 *     cooled, and an all-cooling pool still routes (fail-available) to the earliest-expiring profile;
 *   - lifecycle: the per-run circuit is dropped by the run disposer.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { setTimeout as delay } from 'node:timers/promises'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import type { Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/engine/provider-circuit-breaker.ts'
import { MAX_TRACKED_RUN_PROVIDER_CIRCUITS, runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { createMockResponsesServer, type MockReply } from './sim/mock-provider.ts'
import { withEnv } from './helpers/with-env.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-run-provider-cooldown-'))
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
const env = withEnv({ KOVO_DATA_DIR: dataDir, KOVO_OFFLINE: undefined })
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

// ---------------------------------------------------------------------------------------------
// Router policy (injected clock)
// ---------------------------------------------------------------------------------------------

function sharedRouter() {
  const clock = { t: 1_000_000 }
  const router = new ProviderCircuitBreakerRouter({ ...ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY, now: () => clock.t })
  return { clock, router }
}

test('run-shared policy: one stall cools 120s, escalates across an intermittent success, and decays after a quiet period', () => {
  const { clock, router } = sharedRouter()
  router.recordFailure('p', { kind: 'stall_timeout', isStallTimeout: true })
  assert.equal(router.getProviderState('p'), 'OPEN')
  assert.equal(router.cooldownRemainingMs('p'), 120_000)
  const startedAfterTrip = clock.t + 1
  clock.t += 120_001
  assert.equal(router.getProviderState('p'), 'HALF_OPEN')
  router.recordSuccess('p', undefined, { startedAtMs: startedAfterTrip + 120_000 })
  assert.equal(router.getProviderState('p'), 'CLOSED')
  clock.t += 5_000
  router.recordFailure('p', { kind: 'stall_timeout', isStallTimeout: true })
  assert.equal(router.cooldownRemainingMs('p'), 240_000, 'a flaky provider that stalls again escalates instead of resetting to 120s')
  clock.t += 240_001
  router.recordSuccess('p', undefined, { startedAtMs: clock.t })
  clock.t += 600_001
  router.recordFailure('p', { kind: 'stall_timeout', isStallTimeout: true })
  assert.equal(router.cooldownRemainingMs('p'), 120_000, 'strikes decay after stallStrikeDecayMs of quiet')
})

test('run-shared policy: stall escalation is bounded by maxStallCooldownMs', () => {
  const { clock, router } = sharedRouter()
  for (let i = 0; i < 8; i += 1) {
    router.recordFailure('p', { kind: 'stall_timeout', isStallTimeout: true })
    clock.t += router.cooldownRemainingMs('p') + 1
  }
  router.recordFailure('p', { kind: 'stall_timeout', isStallTimeout: true })
  assert.equal(router.cooldownRemainingMs('p'), 600_000)
})

test('run-shared policy: a single 429 cools 30s (Retry-After honored), two consecutive 5xx trip, one does not', () => {
  const { router } = sharedRouter()
  router.recordFailure('rl', { kind: 'rate_limited', status: 429 })
  assert.equal(router.getProviderState('rl'), 'OPEN')
  assert.equal(router.cooldownRemainingMs('rl'), 30_000)
  router.recordFailure('rl2', { kind: 'rate_limited', status: 429, retryAfterMs: 45_000 })
  assert.equal(router.cooldownRemainingMs('rl2'), 45_000)

  router.recordFailure('s', { kind: 'server', status: 502 })
  assert.equal(router.getProviderState('s'), 'CLOSED', 'one 5xx is noise')
  router.recordFailure('s', { kind: 'server', status: 503 })
  assert.equal(router.getProviderState('s'), 'OPEN', 'repeated 5xx trips')

  router.recordFailure('mix', { kind: 'server', status: 502 })
  router.recordSuccess('mix')
  router.recordFailure('mix', { kind: 'server', status: 502 })
  assert.equal(router.getProviderState('mix'), 'CLOSED', 'a success breaks the 5xx streak')
})

test('default router keeps the legacy curve (no run-shared policy): single 429 never trips, stall cools 30s', () => {
  const clock = { t: 5_000 }
  const router = new ProviderCircuitBreakerRouter({ now: () => clock.t })
  router.recordFailure('p', { kind: 'rate_limited', status: 429 })
  router.recordFailure('p', { kind: 'rate_limited', status: 429 })
  assert.equal(router.getProviderState('p'), 'CLOSED')
  router.recordFailure('q', { kind: 'stall_timeout', isStallTimeout: true })
  assert.equal(router.cooldownRemainingMs('q'), 30_000)
  clock.t += 30_001
  router.recordSuccess('q')
  router.recordFailure('q', { kind: 'stall_timeout', isStallTimeout: true })
  assert.equal(router.cooldownRemainingMs('q'), 30_000, 'legacy: success resets the backoff')
})

test('a stale success (attempt started before the trip) cannot re-close an OPEN circuit', () => {
  const { clock, router } = sharedRouter()
  const inFlightSince = clock.t
  clock.t += 10_000
  router.recordFailure('p', { kind: 'stall_timeout', isStallTimeout: true })
  clock.t += 2_000
  router.recordSuccess('p', 'session-a', { startedAtMs: inFlightSince })
  assert.equal(router.getProviderState('p'), 'OPEN', 'late success from a pre-trip attempt is stale evidence')
  assert.equal(router.getStickyProvider('session-a'), 'p', 'session affinity is still recorded')
  router.recordSuccess('p')
  assert.equal(router.getProviderState('p'), 'CLOSED', 'callers without startedAtMs keep the legacy close-on-success')
})

test('all profiles cooling: ordering stays fail-available, earliest cooldown first', () => {
  const { clock, router } = sharedRouter()
  router.recordFailure('a', { kind: 'stall_timeout', isStallTimeout: true }) // 120s
  clock.t += 1_000
  router.recordFailure('b', { kind: 'rate_limited', status: 429 }) // 30s -> expires first
  const res = router.orderCandidates([{ id: 'a' }, { id: 'b' }])
  assert.equal(res.allOpenFallback, true)
  assert.deepEqual(res.ordered.map(c => c.id), ['b', 'a'])
})

test('runProviderCircuit: one shared router per run, isolated across runs, dropped by the run disposer', () => {
  const runA = `run-cooldown-${randomUUID()}`
  const runB = `run-cooldown-${randomUUID()}`
  const a1 = runProviderCircuit(runA)
  assert.equal(runProviderCircuit(runA), a1, 'siblings of one run share a single circuit')
  assert.notEqual(runProviderCircuit(runB), a1, 'runs never share provider health')
  a1.recordFailure('p', { kind: 'stall_timeout', isStallTimeout: true })
  assert.equal(runProviderCircuit(runA).getProviderState('p'), 'OPEN')
  runAllRunDisposers(runA)
  const a2 = runProviderCircuit(runA)
  assert.notEqual(a2, a1, 'disposer drops the run entry')
  assert.equal(a2.getProviderState('p'), 'CLOSED')
  runAllRunDisposers(runB)
  assert.ok(MAX_TRACKED_RUN_PROVIDER_CIRCUITS >= 16)
  runAllRunDisposers(runA)
})

// ---------------------------------------------------------------------------------------------
// Live driver (loopback providers)
// ---------------------------------------------------------------------------------------------

/**
 * Resolves once `server` has received at least `n` requests (counted by `calls`) — an event-driven
 * replacement for "sleep and hope the request is in flight". Rejects instead of hanging after 5s.
 */
interface ProviderFixture {
  baseUrl: string
  calls: () => number
  reached: (n: number) => Promise<void>
  close: () => Promise<void>
}

function requestsReached(server: Server, calls: () => number, n: number): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      server.off('request', check)
      reject(new Error(`provider fixture saw ${calls()}/${n} requests after 5s`))
    }, 5_000)
    function check() {
      if (calls() < n) return
      clearTimeout(timer)
      server.off('request', check)
      resolve()
    }
    // Registered after the fixture's own handler, so `calls()` already counts the new request.
    server.on('request', check)
    check()
  })
}

/** A provider that accepts the request and never sends a byte (pure first-event stall). */
async function startSilentStallServer(): Promise<ProviderFixture> {
  let calls = 0
  const open = new Set<ServerResponse>()
  const server = createServer((req, res) => {
    calls += 1
    open.add(res)
    res.on('close', () => open.delete(res))
    req.resume()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    calls: () => calls,
    reached: n => requestsReached(server, () => calls, n),
    close: async () => {
      for (const r of open) { try { r.destroy() } catch { /* ignore */ } }
      server.closeAllConnections?.()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

/** A provider that fails every request with HTTP 500 after `delayMs`. */
async function startDelayedErrorServer(delayMs: number): Promise<ProviderFixture> {
  let calls = 0
  const server = createServer((req, res) => {
    calls += 1
    req.resume()
    setTimeout(() => {
      res.writeHead(500, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: { message: 'upstream exploded' } }))
    }, delayMs)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    calls: () => calls,
    reached: n => requestsReached(server, () => calls, n),
    close: async () => { server.closeAllConnections?.(); await new Promise<void>(resolve => server.close(() => resolve())) },
  }
}

async function startHealthy() {
  let calls = 0
  const server = await createMockResponsesServer({
    strategy: (): MockReply => { calls += 1; return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: `ok ${calls}` } }] } },
  })
  return { baseUrl: server.baseUrl, calls: () => calls, close: () => server.close() }
}

function profile(id: string, endpoint: string, priority: number): ResolvedModelProfile {
  return {
    id, name: id, endpoint, model: `${id}-model`, protocol: 'responses', key: `sk-${id}-${randomUUID().replace(/-/g, '')}`,
    enabled: true, priority, contextWindow: 128_000, maxTokens: 2048, thinkingLevel: 'off', roleAffinity: 'any',
    inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0, healthState: 'closed', cooldownUntil: null, lastError: null,
  }
}

type RecordedEvent = { kind: string; detail: Record<string, unknown> | undefined }

function makeDriver(runId: string, pool: readonly ResolvedModelProfile[], events: RecordedEvent[]) {
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail?: Record<string, unknown>) => { events.push({ kind, detail }) },
    recordLlmSpend: () => undefined,
  }
  return createV9TurnDriver({
    storage: storage as never,
    signal: new AbortController().signal,
    run: { id: runId, projectId: 'project-cooldown', budgetUsd: 5, candidates: [], approved: [] } as never,
    pool, secrets: [], metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    deadlineMs: Date.now() + 30_000,
    turnTimeouts: { firstEventTimeoutMs: 400, idleTimeoutMs: 400, totalTimeoutMs: 2_000 },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
}

function req(assetId: string, turn = 1): Option7TurnRequest {
  return {
    asset: { assetId, title: assetId, score: 50, routes: [], invariants: [], signals: [] } as never,
    branchId: `b_${assetId}`, turn, toolNames: ['http_send', 'complete'],
    messages: [{ role: 'system', content: 'Verify.' }, { role: 'user', content: 'Go.' }],
  } as Option7TurnRequest
}

test('parallel assets share the run cooldown: a stall preempts silent siblings and later turns skip the stalled profile in 0 requests', async () => {
  const stall = await startSilentStallServer()
  const healthy = await startHealthy()
  const runId = `run-cooldown-${randomUUID()}`
  const events: RecordedEvent[] = []
  try {
    const stalled = profile('openscale-fixture', stall.baseUrl, 400)
    const backup = profile('morph-fixture', healthy.baseUrl, 300)
    const driver = makeDriver(runId, [stalled, backup], events)

    // Wave 1: asset A starts; asset B starts once A's request is in flight (A is still silently waiting
    // on the same profile, well inside its 400ms stall timer). B is staggered 150ms behind A so its own
    // stall timer would fire ~150ms after A's trip: the elapsed comparison below keeps a real margin under
    // loaded-gate event-loop jitter instead of racing two near-simultaneous timers.
    const a = driver(req('asset_hunter_authz'))
    await stall.reached(1)
    await delay(150)
    const b = driver(req('asset_hunter_sinks'))
    const [aActions, bActions] = await Promise.all([a, b])
    assert.equal(aActions[0]?.tool, 'complete')
    assert.equal(bActions[0]?.tool, 'complete')
    assert.equal(stall.calls(), 2, 'both wave-1 turns hit the stalled profile before any stall was observable')

    const failovers = events.filter(e => e.kind === 'v9.option7.provider_failover')
    assert.equal(failovers.length, 2)
    const fromA = failovers.find(e => e.detail?.assetId === 'asset_hunter_authz')
    const fromB = failovers.find(e => e.detail?.assetId === 'asset_hunter_sinks')
    assert.equal(fromA?.detail?.failureKind, 'stall_timeout')
    assert.equal(fromA?.detail?.siblingsPreempted, 1, 'the stall trip preempts the silent sibling on the same profile')
    assert.equal(fromB?.detail?.preemptedBySiblingStall, true)
    assert.ok(Number(fromA?.detail?.attemptElapsedMs) >= 400, 'A paid its own stall timer')
    assert.ok(Number(fromB?.detail?.attemptElapsedMs) < Number(fromA?.detail?.attemptElapsedMs),
      `preempted sibling fails over at A's trip instead of waiting out its own stall timer (A=${String(fromA?.detail?.attemptElapsedMs)}ms, B=${String(fromB?.detail?.attemptElapsedMs)}ms)`)

    const circuit = runProviderCircuit(runId)
    assert.equal(circuit.getProviderState(stalled.id), 'OPEN')
    assert.equal(circuit.getSnapshot().providers[stalled.id]?.trips, 1, 'a preempted sibling is never double-counted as a second stall')
    assert.ok(circuit.cooldownRemainingMs(stalled.id) > 100_000, 'run-shared stall cooldown (~120s)')

    // Wave 2: three more parallel assets route straight to the healthy profile (0 requests to the stalled one).
    const before = healthy.calls()
    const wave2 = await Promise.all([driver(req('asset_lead_1')), driver(req('asset_lead_2')), driver(req('asset_lead_3'))])
    assert.ok(wave2.every(actions => actions[0]?.tool === 'complete'))
    assert.equal(stall.calls(), 2, 'cooled profile is skipped by every sibling')
    assert.equal(healthy.calls() - before, 3)
    assert.equal(events.filter(e => e.kind === 'v9.option7.provider_failover').length, 2, 'no new failovers in wave 2')
  } finally {
    runAllRunDisposers(runId)
    await stall.close()
    await healthy.close()
  }
})

test('mid-turn failover re-routes around a profile a sibling cooled while the previous hop was in flight', async () => {
  const flaky = await startDelayedErrorServer(250)
  const stall = await startSilentStallServer()
  const healthy = await startHealthy()
  const runId = `run-cooldown-${randomUUID()}`
  const events: RecordedEvent[] = []
  try {
    const first = profile('azure-fixture', flaky.baseUrl, 500)
    const second = profile('openscale-fixture', stall.baseUrl, 400)
    const third = profile('openrouter-fixture', healthy.baseUrl, 300)
    const driver = makeDriver(runId, [first, second, third], events)
    const turn = driver(req('asset_lead_reroute'))
    // The first hop is in flight once the flaky provider has the request (it errors only after 250ms).
    await flaky.reached(1)
    // A sibling (same run) observes `second` stalling while this turn's first hop is still in flight.
    runProviderCircuit(runId).recordFailure(second.id, { kind: 'stall_timeout', isStallTimeout: true })
    const actions = await turn
    assert.equal(actions[0]?.tool, 'complete')
    assert.equal(flaky.calls(), 1)
    assert.equal(stall.calls(), 0, 'the cooled profile is skipped in 0ms instead of burning a stall timer')
    assert.equal(healthy.calls(), 1)
    const skip = events.find(e => e.kind === 'v9.option7.provider_cooldown_skip')
    assert.deepEqual(skip?.detail?.skippedProfileIds, [second.id])
    assert.equal(skip?.detail?.allCooling, false)
  } finally {
    runAllRunDisposers(runId)
    await flaky.close()
    await stall.close()
    await healthy.close()
  }
})

test('every profile cooling: the turn still routes (fail-available) to the earliest-expiring profile', async () => {
  const h1 = await startHealthy()
  const h2 = await startHealthy()
  const runId = `run-cooldown-${randomUUID()}`
  const events: RecordedEvent[] = []
  try {
    const p1 = profile('primary-fixture', h1.baseUrl, 400)
    const p2 = profile('secondary-fixture', h2.baseUrl, 300)
    const circuit = runProviderCircuit(runId)
    circuit.recordFailure(p1.id, { kind: 'stall_timeout', isStallTimeout: true }) // 120s
    circuit.recordFailure(p2.id, { kind: 'rate_limited', status: 429 }) // 30s -> earliest expiry
    const driver = makeDriver(runId, [p1, p2], events)
    const actions = await driver(req('asset_lead_all_cooling'))
    assert.equal(actions[0]?.tool, 'complete', 'an all-cooling pool never starves the run')
    assert.equal(h2.calls(), 1, 'earliest-expiring profile is tried first')
    assert.equal(h1.calls(), 0)
    const allOpen = events.find(e => e.kind === 'v9.option7.provider_cooldown_all_open')
    assert.deepEqual(allOpen?.detail?.profileIds, [p2.id, p1.id])
    assert.equal(circuit.getProviderState(p2.id), 'CLOSED', 'a fresh (post-trip) success closes the profile again')
  } finally {
    runAllRunDisposers(runId)
    await h1.close()
    await h2.close()
  }
})

test('a stage-scoped request signal (Stage 0.5 wall-clock cap) cancels the in-flight call: [] fast, no failover, no circuit trip', async () => {
  const stall = await startSilentStallServer()
  const runId = `run-cooldown-${randomUUID()}`
  const events: RecordedEvent[] = []
  try {
    const stalled = profile('openscale-fixture', stall.baseUrl, 400)
    const driver = makeDriver(runId, [stalled], events)
    const stage = new AbortController()
    const startedAt = Date.now()
    const pending = driver({ ...req('asset_world_seeder'), signal: stage.signal })
    await stall.reached(1)
    stage.abort()
    assert.deepEqual(await pending, [], 'an aborted stage turn resolves empty instead of waiting out the provider stall timer')
    assert.ok(Date.now() - startedAt < 400, `cancelled before the 400ms stall timer (${Date.now() - startedAt}ms)`)
    assert.equal(stall.calls(), 1, 'no retry hop after a stage abort')
    assert.equal(events.filter(e => e.kind === 'v9.option7.provider_failover').length, 0)
    assert.notEqual(runProviderCircuit(runId).getProviderState(stalled.id), 'OPEN', 'a stage abort is never recorded as a provider failure')
    assert.deepEqual(await driver({ ...req('asset_world_seeder', 2), signal: stage.signal }), [], 'an already-aborted stage signal sends nothing')
    assert.equal(stall.calls(), 1)
  } finally {
    runAllRunDisposers(runId)
    await stall.close()
  }
})
