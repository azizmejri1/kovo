// @isolated: real hanging-TCP timeout breaker and loopback broker fixtures (~8s combined)
/**
 * Request broker, transport breakers, and provider circuit suite.
 *
 * Consolidates former per-ticket v9 files (provider circuit-breaker router, proxy grid and negative cache,
 * host timeout breaker, broker admission/egress custody, wave-2 route-group salvage circuits). Each former
 * file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer, createServer, request } from 'node:http'
import type { Server as HttpServer, IncomingMessage, Server, ServerResponse } from 'node:http'
import { createServer as createH2cServer } from 'node:http2'
import { createServer as createNetServer, createServer as createTcpServer } from 'node:net'
import type { AddressInfo, Server as NetServer, Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { egressHttp2 } from '../src/server/boundary/egress/gateway.ts'
import {
  isServerActionApplicationError,
  isServerActionPost,
} from '../src/server/boundary/transport/breaker-status-exemptions.ts'
import { BrokerCircuitOpen, BrokerThrottled, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine, validateCallerHeaders } from '../src/server/boundary/transport/request-admission.ts'
import { createHttpTransport } from '../src/server/boundary/transport/transport.ts'
import { createH2Transport } from '../src/server/boundary/transport/transports/h2.ts'
import {
  isNextAppRouterUrlLessSegment,
  stripNextAppRouterUrlLessPath,
  stripNextAppRouterUrlLessSegments,
} from '../src/server/core/url/next-app-route.ts'
import { normalizeReconRoute } from '../src/server/discovery/audit/semantic-audit.ts'
import { extractProgramGraph } from '../src/server/discovery/graph/program-graph.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import {
  MAX_SPLITS_PER_SMALL_CARD,
  normalizeEdgeProtectedOrigins,
  splitHighSignalOrigins,
} from '../src/server/engine/asset-origin-split.ts'
import { triageCrownJewelAssets } from '../src/server/engine/asset-triage.ts'
import type { CodeAuditHypothesis, CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { renderPolicyRecovery, SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/engine/broker-policy.ts'
import { isAuthInfraRoute, probeNewCapabilityAgainstGrid } from '../src/server/engine/capability-matrix-prober.ts'
import type { BrokerSendFn, CapabilityProbeStats } from '../src/server/engine/capability-matrix-prober.ts'
import {
  hostCoverageOutcome,
  HostTimeoutBreaker,
  isThrottleError,
  isTimeoutError,
  normalizeBreakerOrigin,
  sendThroughHostBreaker,
} from '../src/server/engine/host-timeout-breaker.ts'
import { runOption7V9Engine } from '../src/server/engine/index.ts'
import { buildV9Grant, buildV9LiveSeam } from '../src/server/engine/live-adapters.ts'
import type { V9LiveSeamHost } from '../src/server/engine/live-adapters.ts'
import { v9EdgeProtectedOrigins } from '../src/server/engine/live-seam-helpers.ts'
import { NegativeKnowledgeCache, normalizePathTemplate } from '../src/server/engine/negative-knowledge.ts'
import type { InvestigatorAction, Option7RunResult, Option7TurnDriver } from '../src/server/engine/option7-coordinator.ts'
import { applyBasePath } from '../src/server/engine/probing-helpers.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/engine/provider-circuit-breaker.ts'
import type { ProviderCircuitFailureInput } from '../src/server/engine/provider-circuit-breaker.ts'
import { assertPrincipalAllowed, PrincipalScopeDeniedError, ProxyGrid } from '../src/server/engine/proxy-grid.ts'
import type { GridCapability, GridPrincipal, GridRoute, PrincipalScopePolicy } from '../src/server/engine/proxy-grid.ts'
import {
  countNextActionsByOrigin,
  edgeProtectedShare,
  rankWave2Candidates,
  WAVE2_EDGE_PENALTY_FACTOR,
} from '../src/server/engine/wave2-priority.ts'
import type { Wave2CandidateInput } from '../src/server/engine/wave2-priority.ts'
import { runShardedAppAudit } from '../src/server/engine/whitebox-app-auditor.ts'
import type { AppAuditUnit, GuardAnomalySummary, ScaLeadSummary } from '../src/server/engine/whitebox-app-auditor.ts'
import {
  coerceHypothesisList,
  extractHypothesesFromActions,
  salvageHypothesisItem,
  salvageHypothesisItems,
} from '../src/server/engine/whitebox-plan-json.ts'
import { withEnv } from './helpers/with-env.ts'
import {
  makeLabGrant,
  makeStore,
  setupApprovedRun,
  startHttpFixture,
  withEnv as withTierEnv,
} from './v4-tier-helpers.ts'

// Consolidated from tests/v9-provider-circuit-breaker.test.ts.
describe('sticky-session provider circuit-breaker router', () => {
  /**
   * V9-A5: sticky-session adaptive provider circuit-breaker router.
   *
   * Unit coverage drives `ProviderCircuitBreakerRouter` with an injected deterministic clock (zero
   * sleeps); the integration case wires a shared router into two-plus `providerPool` instances over
   * real loopback (`127.0.0.1:0`) upstreams and observes which server each turn actually hit.
   */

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
      const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
      const primaryMode = { rateLimited: false }
      const primary = await startUpstream('primary', primaryMode)
      const backup = await startUpstream('backup', { rateLimited: false })
      t.after(async () => {
        await Promise.all([primary.close(), backup.close()])
        env[Symbol.dispose]()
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
})

// Consolidated from tests/v9-proxy-grid-and-neg-cache.test.ts.
describe('proxy grid, negative-knowledge cache, and capability prober', () => {
  /**
   * V9-A1 — Proxy Grid, Negative-Knowledge Cache & Capability-Matrix Prober (defensive QA suite).
   *
   * Deterministic loopback-only fixture: three real HTTP origins (`api`, `idp`, `cdn`) bound to
   * `127.0.0.1:0`, closed cleanly in `after`. Covers: (a) negative-cache short-circuit + epoch
   * invalidation semantics, (b) the zero-LLM capability sweep across all three origins with
   * auth-infra/ghost exclusion, concurrency + max-probe bounds, revoked-principal detection, and
   * negative-cache skip on re-runs, (c) fail-closed broker-boundary principal allowlists,
   * (d) one-way deterministic bounded `renderCompactSummary`, (e) run-scoped disposal.
   */

  type OriginName = 'api' | 'idp' | 'cdn'

  interface OriginFixture {
    readonly name: OriginName
    readonly origin: string
    readonly server: ReturnType<typeof createServer>
    readonly hits: Map<string, number>
  }

  function originHandler(name: OriginName, hits: Map<string, number>): (req: IncomingMessage, res: ServerResponse) => void {
    return (req, res) => {
      const method = req.method ?? 'GET'
      const path = (req.url ?? '/').split('?')[0]!
      const hitKey = `${method} ${path}`
      hits.set(hitKey, (hits.get(hitKey) ?? 0) + 1)
      const authorization = typeof req.headers.authorization === 'string' ? req.headers.authorization : ''
      const fileKey = typeof req.headers['x-file-key'] === 'string' ? (req.headers['x-file-key'] as string) : ''
      const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : ''
      const reply = (status: number, payload: Record<string, unknown>): void => {
        res.statusCode = status
        res.setHeader('content-type', 'application/json')
        res.end(JSON.stringify(payload))
      }
      if (name === 'api') {
        if (method === 'GET' && path === '/api/orders') {
          reply(authorization === 'Bearer tok_bearer_123' ? 200 : 401, { orders: [{ id: 'o-1' }] })
        } else if (method === 'GET' && path === '/api/reports') {
          reply(authorization === 'Bearer tok_upgraded_456' ? 200 : 403, { reports: [{ id: 'r-1' }] })
        } else if (method === 'GET' && path === '/api/me') {
          reply(cookie.includes('sid=revoked_stale_sid') ? 200 : 401, { profile: { tenant: 'org_r' } })
        } else if (method === 'GET' && path.startsWith('/api/fll')) {
          reply(401, { error: 'not granted to this capability' })
        } else {
          reply(404, { error: 'no such route' })
        }
        return
      }
      if (name === 'idp') {
        if (method === 'POST' && (path === '/token' || path === '/oauth/token' || path === '/login' || path === '/invites/redeem')) {
          reply(200, { ok: true })
        } else if (method === 'GET' && path === '/health') {
          reply(200, { status: 'ok' })
        } else if (method === 'GET' && path === '/idp/ghost') {
          reply(404, { error: 'no such route' })
        } else if (method === 'GET' && path.startsWith('/idp/')) {
          reply(401, { error: 'not granted to this capability' })
        } else {
          reply(404, { error: 'no such route' })
        }
        return
      }
      if (method === 'GET' && path === '/files/report') {
        reply(fileKey === 'file_key_789' ? 200 : 403, { report: { rows: 1 } })
      } else if (method === 'GET' && path.startsWith('/files/')) {
        reply(403, { error: 'forbidden' })
      } else {
        reply(404, { error: 'no such route' })
      }
    }
  }

  const startOrigin = (name: OriginName): Promise<OriginFixture> =>
    new Promise((resolve, reject) => {
      const hits = new Map<string, number>()
      const server = createServer(originHandler(name, hits))
      server.once('error', reject)
      server.listen(0, '127.0.0.1', () => {
        const { port } = server.address() as AddressInfo
        resolve({ name, origin: `http://127.0.0.1:${port}`, server, hits })
      })
    })

  const closeOrigin = (fixture: OriginFixture): Promise<void> =>
    new Promise((resolve, reject) => {
      fixture.server.closeAllConnections()
      fixture.server.close(err => (err ? reject(err) : resolve()))
    })

  const loopbackJson = (origin: string, pathAndQuery: string, method: string, headers: Record<string, string>): Promise<{ status: number; body: string }> =>
    new Promise((resolve, reject) => {
      const outbound = request(new URL(pathAndQuery, origin), { method, headers }, res => {
        let body = ''
        res.setEncoding('utf8')
        res.on('data', (chunk: string) => { body += chunk })
        res.on('end', () => { resolve({ status: res.statusCode ?? 0, body }) })
      })
      outbound.once('error', reject)
      outbound.end()
    })

  let api: OriginFixture
  let idp: OriginFixture
  let cdn: OriginFixture

  before(async () => {
    api = await startOrigin('api')
    idp = await startOrigin('idp')
    cdn = await startOrigin('cdn')
  })

  after(async () => {
    await Promise.all([api, idp, cdn].map(closeOrigin))
  })

  const mkRoute = (
    origin: string,
    method: string,
    pathTemplate: string,
    authSchemes: string[],
    opts: { isAuthInfra?: boolean; authoritative?: boolean; isMutation?: boolean } = {},
  ): GridRoute => ({
    routeKey: `${origin}|${method}|${pathTemplate}`,
    origin,
    method,
    pathTemplate,
    authSchemes,
    isMutation: opts.isMutation === true,
    isAuthInfra: opts.isAuthInfra === true,
    authoritative: opts.authoritative !== false,
  })

  const mkPrincipal = (id: string, tier: GridPrincipal['privilegeTier'], authState: GridPrincipal['authState'] = 'active'): GridPrincipal => ({
    id,
    tenantId: `org_${id}`,
    role: 'member',
    privilegeTier: tier,
    authState,
    multiTenant: true,
  })

  /** Loopback broker: sends the prober-built request verbatim; injects a stale revoked-session cookie by credential key. */
  let exchangeSeq = 0
  // Wall-clock ceiling for in-memory / loopback-only sweeps. Under 10-worker merge-gate load (load avg 40-60)
  // event-loop + loopback roundtrips routinely take 120-250ms; 750ms still catches a serialized or timeout-bound
  // sweep. Correctness is pinned separately by exact probe/skip counts and the broker in-flight bound.
  const CONTENTION_SAFE_WALLCLOCK_MS = 750
  let brokerInFlight = 0
  let brokerMaxInFlight = 0
  const sendFn: BrokerSendFn = async probeReq => {
    brokerInFlight += 1
    if (brokerInFlight > brokerMaxInFlight) brokerMaxInFlight = brokerInFlight
    try {
      const headers: Record<string, string> = { ...probeReq.headers }
      if (probeReq.credentialKey === 'cred_revoked_1') headers.cookie = 'sid=revoked_stale_sid'
      const search = new URLSearchParams(probeReq.query).toString()
      const res = await loopbackJson(
        probeReq.origin,
        search.length > 0 ? `${probeReq.path}?${search}` : probeReq.path,
        probeReq.method,
        headers,
      )
      exchangeSeq += 1
      return { status: res.status, exchangeId: `ex-${exchangeSeq}`, observedAt: Date.now() }
    } finally {
      brokerInFlight -= 1
    }
  }

  const snapshotGrid = (grid: ProxyGrid) => ({
    routes: grid.getRoutes().map(route => route.routeKey),
    observations: grid.getObservations().map(observation => observation.exchangeId),
    transitions: grid.getUnlockedTransitions().map(transition => transition.exchangeId),
    epoch: grid.getStateEpoch(),
    negativeEntries: grid.negativeCache.size(),
  })

  test('path-shape normalization and generic auth-infra classification are benchmark-agnostic', () => {
    assert.equal(normalizePathTemplate('/api/orders/123?x=1'), '/api/orders/:id')
    assert.equal(normalizePathTemplate('//api//orders/'), '/api/orders')
    assert.equal(normalizePathTemplate('/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301/roles'), '/u/:id/roles')
    assert.equal(normalizePathTemplate('/files/abcdef0123456789'), '/files/:id')
    assert.equal(normalizePathTemplate('/files/short'), '/files/short')
    assert.equal(normalizePathTemplate('/'), '/')
    assert.equal(normalizePathTemplate(''), '/')
    assert.equal(normalizePathTemplate('/orders#frag'), '/orders')
    const route = (method: string, pathTemplate: string, isAuthInfra = false): GridRoute => ({
      routeKey: `k|${method}|${pathTemplate}`,
      origin: 'https://unit.invalid',
      method,
      pathTemplate,
      authSchemes: [],
      isMutation: false,
      isAuthInfra,
      authoritative: true,
    })
    for (const infra of ['/token', '/oauth/token', '/login', '/logout', '/signin', '/signup', '/health', '/healthz', '/ready', '/readyz', '/metrics', '/.well-known/jwks.json', '/jwks', '/invites/redeem', '/invitations/accept']) {
      assert.ok(isAuthInfraRoute(route('POST', infra)), infra)
    }
    assert.ok(isAuthInfraRoute(route('GET', '/anything', true)))
    for (const ordinary of ['/api/orders', '/api/orders/:id', '/files/report', '/api/me', '/api/invites']) {
      assert.ok(!isAuthInfraRoute(route('GET', ordinary)), ordinary)
    }
  })

  test('(a) negative-knowledge cache short-circuits proven denials and re-opens after epoch bump', async () => {
    const grid = new ProxyGrid()
    const reportsRoute = mkRoute(api.origin, 'GET', '/api/reports', ['bearer'])
    grid.upsertRoute(reportsRoute)
    const first = await loopbackJson(api.origin, '/api/reports', 'GET', { authorization: 'Bearer tok_anon_low' })
    assert.equal(first.status, 403)
    grid.recordObservation({ routeKey: reportsRoute.routeKey, credentialKey: 'anon_low', status: 403, stateEpoch: 0, exchangeId: 'ex-a-1', observedAt: 10 })
    assert.equal(api.hits.get('GET /api/reports') ?? 0, 1)

    const shortCircuitStart = Date.now()
    const second = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports', credentialKey: 'anon_low' }, 0)
    const third = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports/', credentialKey: 'anon_low' }, 0)
    assert.ok(Date.now() - shortCircuitStart < CONTENTION_SAFE_WALLCLOCK_MS)
    assert.ok(second.hit)
    assert.equal(second.cachedStatus, 403)
    assert.equal(second.hint, 'Already proven 403 at epoch 0 — pivot or retry only with a new capability or after state mutation')
    assert.equal(second.hitCount, 1)
    assert.ok(third.hit)
    assert.equal(third.hitCount, 2)
    assert.equal(third.proof.firstExchangeId, 'ex-a-1')
    assert.equal(api.hits.get('GET /api/reports') ?? 0, 1)

    const freshKey = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports', credentialKey: 'member_new' }, 0)
    assert.equal(freshKey.hit, false)
    const reached = await loopbackJson(api.origin, '/api/reports', 'GET', { authorization: 'Bearer tok_member_new' })
    assert.equal(reached.status, 403)
    assert.equal(api.hits.get('GET /api/reports') ?? 0, 2)

    const itemsRoute = mkRoute(api.origin, 'GET', '/api/items/:id', [])
    grid.upsertRoute(itemsRoute)
    grid.recordObservation({ routeKey: itemsRoute.routeKey, credentialKey: 'anon_low', status: 404, stateEpoch: 0, exchangeId: 'ex-a-3', observedAt: 20 })
    const itemsCheck = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/items/999', credentialKey: 'anon_low' }, 0)
    assert.ok(itemsCheck.hit)
    const draftsRoute = mkRoute(api.origin, 'GET', '/api/drafts/:id', [], { authoritative: false })
    grid.upsertRoute(draftsRoute)
    grid.recordObservation({ routeKey: draftsRoute.routeKey, credentialKey: 'anon_low', status: 404, stateEpoch: 0, exchangeId: 'ex-a-4', observedAt: 30 })
    const draftsCheck = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/drafts/1', credentialKey: 'anon_low' }, 0)
    assert.equal(draftsCheck.hit, false)
    assert.equal(grid.negativeCache.recordNegative({ origin: api.origin, method: 'GET', pathTemplate: '/api/x', credentialKey: 'anon_low', status: 404, stateEpoch: 0, exchangeId: 'ex-a-5' }), null)
    assert.equal(grid.negativeCache.recordNegative({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports', credentialKey: 'anon_low', status: 403, stateEpoch: 0, exchangeId: 'ex-a-6', stateChanged: true }), null)

    const tiny = new NegativeKnowledgeCache({ maxEntries: 2 })
    assert.ok(tiny.recordNegative({ origin: 'https://a.invalid', method: 'get', pathTemplate: '/x/alpha', credentialKey: 'c1', status: 401, stateEpoch: 0, exchangeId: 'e1' }))
    assert.ok(tiny.recordNegative({ origin: 'https://a.invalid', method: 'GET', pathTemplate: '/x/beta', credentialKey: 'c1', status: 403, stateEpoch: 0, exchangeId: 'e2' }))
    assert.ok(tiny.recordNegative({ origin: 'https://a.invalid', method: 'GET', pathTemplate: '/x/gamma', credentialKey: 'c1', status: 403, stateEpoch: 0, exchangeId: 'e3' }))
    assert.equal(tiny.size(), 2)
    assert.equal(tiny.checkNegativeCache({ origin: 'https://a.invalid', method: 'GET', pathTemplate: '/x/alpha', credentialKey: 'c1' }, 0).hit, false)
    assert.ok(tiny.checkNegativeCache({ origin: 'https://a.invalid', method: 'GET', pathTemplate: '/x/gamma', credentialKey: 'c1' }, 0).hit)
    tiny.clear()
    assert.equal(tiny.size(), 0)
    assert.equal(tiny.listEntries().length, 0)

    const epochCache = new NegativeKnowledgeCache()
    assert.ok(epochCache.recordNegative({ origin: 'https://b.invalid', method: 'GET', pathTemplate: '/y', credentialKey: 'c1', status: 401, stateEpoch: 0, exchangeId: 'e1' }))
    assert.ok(epochCache.recordNegative({ origin: 'https://b.invalid', method: 'GET', pathTemplate: '/y', credentialKey: 'c1', status: 401, stateEpoch: 1, exchangeId: 'e2' }))
    assert.equal(epochCache.invalidateBeforeEpoch(1), 1)
    assert.equal(epochCache.checkNegativeCache({ origin: 'https://b.invalid', method: 'GET', pathTemplate: '/y', credentialKey: 'c1' }, 0).hit, false)
    assert.ok(epochCache.checkNegativeCache({ origin: 'https://b.invalid', method: 'GET', pathTemplate: '/y', credentialKey: 'c1' }, 1).hit)

    const newEpoch = grid.bumpStateEpoch('role_promoted')
    assert.equal(newEpoch, 1)
    assert.equal(grid.getEpochHistory()[0]?.invalidatedNegativeEntries, 2)
    const stale = grid.negativeCache.checkNegativeCache({ origin: api.origin, method: 'GET', pathTemplate: '/api/reports', credentialKey: 'anon_low' }, grid.getStateEpoch())
    assert.equal(stale.hit, false)
    const upgraded = await loopbackJson(api.origin, '/api/reports', 'GET', { authorization: 'Bearer tok_upgraded_456' })
    assert.equal(upgraded.status, 200)
    grid.recordObservation({ routeKey: reportsRoute.routeKey, credentialKey: 'member_promoted', status: 200, stateEpoch: 1, exchangeId: 'ex-a-7', observedAt: 40 })
    assert.equal(grid.getUnlockedTransitions().at(-1)?.diffFromControl, 'opened_2xx')
    grid.registerPrincipal(mkPrincipal('member_r2', 'low', 'revoked'))
    grid.recordObservation({ routeKey: itemsRoute.routeKey, credentialKey: 'member_r2', status: 200, stateEpoch: 1, exchangeId: 'ex-a-8', observedAt: 50 })
    assert.ok(grid.getUnlockedTransitions().some(transition => transition.diffFromControl === 'revoked_accepted'))
  })

  test('(b) capability-matrix prober sweeps three origins, skips auth-infra, respects bounds', async () => {
    const grid = new ProxyGrid()
    grid.upsertRoute(mkRoute(api.origin, 'GET', '/api/orders', ['bearer', 'jwt']))
    for (let i = 0; i < 10; i += 1) grid.upsertRoute(mkRoute(api.origin, 'GET', `/api/fll${String(i).padStart(2, '0')}`, []))
    grid.upsertRoute(mkRoute(api.origin, 'GET', '/api/me', ['cookie', 'session']))
    grid.upsertRoute(mkRoute(idp.origin, 'POST', '/token', [], { isAuthInfra: true }))
    grid.upsertRoute(mkRoute(idp.origin, 'POST', '/oauth/token', []))
    grid.upsertRoute(mkRoute(idp.origin, 'POST', '/login', []))
    grid.upsertRoute(mkRoute(idp.origin, 'GET', '/health', []))
    grid.upsertRoute(mkRoute(idp.origin, 'POST', '/invites/redeem', []))
    grid.upsertRoute(mkRoute(idp.origin, 'GET', '/idp/ghost', [], { authoritative: false }))
    grid.upsertRoute(mkRoute(idp.origin, 'GET', '/idp/fll00', []))
    grid.upsertRoute(mkRoute(idp.origin, 'GET', '/idp/fll01', []))
    grid.upsertRoute(mkRoute(cdn.origin, 'GET', '/files/report', ['header', 'api_key']))
    for (let i = 0; i < 4; i += 1) grid.upsertRoute(mkRoute(cdn.origin, 'GET', `/files/f${String(i).padStart(2, '0')}`, []))
    grid.registerPrincipal(mkPrincipal('anon', 'anon'))
    grid.registerPrincipal(mkPrincipal('member_a', 'mid'))
    grid.registerPrincipal(mkPrincipal('member_a2', 'mid'))
    const ordersRouteKey = `${api.origin}|GET|/api/orders`
    const reportRouteKey = `${cdn.origin}|GET|/files/report`
    grid.recordObservation({ routeKey: ordersRouteKey, credentialKey: 'anon', status: 401, stateEpoch: 0, exchangeId: 'ex-seed-orders', observedAt: 1 })
    grid.recordObservation({ routeKey: reportRouteKey, credentialKey: 'anon', status: 403, stateEpoch: 0, exchangeId: 'ex-seed-report', observedAt: 2 })
    grid.recordObservation({ routeKey: `${idp.origin}|GET|/idp/ghost`, credentialKey: 'anon', status: 404, stateEpoch: 0, exchangeId: 'ex-seed-ghost', observedAt: 3 })
    const headerCap: GridCapability = {
      id: 'cap_header_1', kind: 'api_key', transport: { kind: 'header', headerName: 'x-file-key' },
      mintedOrigin: idp.origin, mintedByExchangeId: 'ex-mint-header', parentExchangeIds: [],
      ownerTenant: 'org_a', ownerPrincipalId: 'member_a2', valueDigest: 'vd_header_digest_0000000000000002', revoked: false,
    }
    const bearerCap: GridCapability = {
      id: 'cap_bearer_1', kind: 'scoped_token', transport: { kind: 'bearer' },
      mintedOrigin: idp.origin, mintedByExchangeId: 'ex-mint-bearer', parentExchangeIds: [],
      ownerTenant: 'org_a', ownerPrincipalId: 'member_a', valueDigest: 'vd_bearer_digest_0000000000000001', revoked: false,
    }
    grid.recordCapability(headerCap)
    grid.recordCapability(bearerCap)

    const run1Stats: CapabilityProbeStats[] = []
    brokerMaxInFlight = 0
    const run1Start = Date.now()
    const headerUnlocks = await probeNewCapabilityAgainstGrid(
      grid,
      { kind: 'capability', capability: headerCap, transportValue: 'file_key_789' },
      sendFn,
      { onStats: stats => run1Stats.push(stats) },
    )
    assert.ok(Date.now() - run1Start < CONTENTION_SAFE_WALLCLOCK_MS, `cross-origin discovery should complete in <${CONTENTION_SAFE_WALLCLOCK_MS}ms`)
    assert.ok(brokerMaxInFlight <= 4)
    const stats1 = run1Stats[run1Stats.length - 1]
    assert.ok(stats1)
    assert.equal(stats1.candidatesConsidered, 19)
    assert.equal(stats1.probesExecuted, 12)
    assert.equal(stats1.skippedByNegativeCache, 0)
    assert.equal(stats1.skippedAuthInfra, 5)
    assert.equal(stats1.skippedUnauthoritative, 1)
    assert.equal(stats1.unlocksFound, 1)
    assert.equal(headerUnlocks.length, 1)
    const cdnUnlock = headerUnlocks[0]
    assert.ok(cdnUnlock)
    assert.equal(cdnUnlock.pathTemplate, '/files/report')
    assert.equal(cdnUnlock.diffFromControl, 'opened_2xx')
    assert.equal(cdnUnlock.previousStatus, 403)
    assert.equal(cdnUnlock.previousCredentialKey, 'anon')
    assert.equal(cdnUnlock.unlockedStatus, 200)
    assert.equal(cdnUnlock.capabilityId, 'cap_header_1')
    assert.equal(cdnUnlock.crossOrigin, true)
    assert.equal(cdnUnlock.origin, cdn.origin)

    // Even when `member_a` itself has a proven 403 on `/api/orders` at epoch 0, a freshly minted
    // capability owned by `member_a` keys by `cap:<id>` so the negative cache NEVER blocks it.
    grid.recordObservation({ routeKey: ordersRouteKey, credentialKey: 'member_a', status: 403, stateEpoch: 0, exchangeId: 'ex-seed-member-a-403', observedAt: 4 })
    brokerMaxInFlight = 0
    const bearerUnlocks = await grid.probeCapability({ kind: 'capability', capability: bearerCap, transportValue: 'tok_bearer_123' }, sendFn)
    assert.ok(brokerMaxInFlight <= 4)
    assert.equal(bearerUnlocks.length, 1)
    const apiUnlock = bearerUnlocks[0]
    assert.ok(apiUnlock)
    assert.equal(apiUnlock.pathTemplate, '/api/orders')
    assert.equal(apiUnlock.diffFromControl, 'opened_2xx')
    assert.equal(apiUnlock.previousStatus, 403)
    assert.equal(apiUnlock.previousCredentialKey, 'member_a')
    assert.equal(apiUnlock.credentialKey, 'cap:cap_bearer_1')
    assert.equal(apiUnlock.unlockedStatus, 200)
    assert.equal(apiUnlock.capabilityId, 'cap_bearer_1')
    assert.equal(apiUnlock.principalId, 'member_a')
    assert.equal(apiUnlock.crossOrigin, true)

    const revokedGrid = new ProxyGrid()
    revokedGrid.upsertRoute(mkRoute(api.origin, 'GET', '/api/me', ['cookie', 'session']))
    revokedGrid.upsertRoute(mkRoute(api.origin, 'GET', '/api/fllA', []))
    revokedGrid.upsertRoute(mkRoute(api.origin, 'GET', '/api/fllB', []))
    const revokedPrincipal: GridPrincipal = { id: 'member_r', tenantId: 'org_r', role: 'member', privilegeTier: 'low', authState: 'revoked', multiTenant: false }
    const revokedUnlocks = await probeNewCapabilityAgainstGrid(
      revokedGrid,
      { kind: 'revoked_principal', principal: revokedPrincipal, credentialKey: 'cred_revoked_1' },
      sendFn,
    )
    assert.equal(revokedUnlocks.length, 1)
    const revokedUnlock = revokedUnlocks[0]
    assert.ok(revokedUnlock)
    assert.equal(revokedUnlock.pathTemplate, '/api/me')
    assert.equal(revokedUnlock.diffFromControl, 'revoked_accepted')
    assert.equal(revokedUnlock.unlockedStatus, 200)
    assert.equal(revokedUnlock.principalId, 'member_r')
    assert.equal(revokedUnlock.previousStatus, null)
    assert.equal(revokedUnlock.credentialKey, 'cred_revoked_1')

    const run4Stats: CapabilityProbeStats[] = []
    brokerMaxInFlight = 0
    const reUnlocks = await probeNewCapabilityAgainstGrid(
      grid,
      { kind: 'capability', capability: bearerCap, transportValue: 'tok_bearer_123' },
      sendFn,
      { concurrency: 1, onStats: stats => run4Stats.push(stats) },
    )
    assert.equal(brokerMaxInFlight, 1)
    const stats4 = run4Stats[run4Stats.length - 1]
    assert.ok(stats4)
    assert.equal(stats4.probesExecuted, 1)
    assert.equal(stats4.skippedByNegativeCache, 11)
    assert.equal(stats4.unlocksFound, 1)
    assert.equal(reUnlocks.length, 1)
    assert.equal(reUnlocks[0]?.pathTemplate, '/api/orders')

    const revokedCapEcho = await probeNewCapabilityAgainstGrid(grid, { ...headerCap, revoked: true }, sendFn)
    assert.equal(revokedCapEcho.length, 0)
    for (const hitKey of ['POST /token', 'POST /oauth/token', 'POST /login', 'GET /health', 'POST /invites/redeem', 'GET /idp/ghost']) {
      assert.equal(idp.hits.get(hitKey) ?? 0, 0, hitKey)
    }
  })

  test('(c) broker-boundary principal scope enforcement fails closed', async () => {
    const allowlist = [' anon ', 'member_a']
    assert.doesNotThrow(() => assertPrincipalAllowed('anon', allowlist))
    assert.doesNotThrow(() => assertPrincipalAllowed(' member_a ', ['anon', 'member_a']))
    const expectDenial = (principalId: string | null | undefined, policy: PrincipalScopePolicy | readonly string[]): PrincipalScopeDeniedError => {
      try {
        assertPrincipalAllowed(principalId, policy)
      } catch (err) {
        assert.ok(err instanceof PrincipalScopeDeniedError, `expected denial for ${String(principalId)}`)
        return err
      }
      assert.fail(`expected PrincipalScopeDeniedError for ${String(principalId)}`)
    }
    for (const deniedId of ['member_b', 'dual_member', '', '   ']) {
      const err = expectDenial(deniedId, allowlist)
      assert.equal(err.code, 'PRINCIPAL_SCOPE_DENIED')
      assert.deepEqual(err.allowedPrincipalIds, ['anon', 'member_a'])
    }
    expectDenial(null, allowlist)
    expectDenial(undefined, allowlist)
    assert.equal(expectDenial('anon', []).allowedPrincipalIds.length, 0)
    const policyErr = expectDenial('member_b', { allowedPrincipalIds: ['anon', 'member_a'], policyName: 'hop1_allowlist', stage: 'broker_boundary' })
    assert.equal(policyErr.policyName, 'hop1_allowlist')
    assert.equal(policyErr.stage, 'broker_boundary')

    const grid = new ProxyGrid()
    grid.registerPrincipal(mkPrincipal('member_a', 'mid'))
    assert.doesNotThrow(() => grid.assertPrincipalAllowed('member_a', ['anon', 'member_a'], { origin: api.origin, routeKey: 'k1' }))
    const gridDenial = expectDenial('member_b', ['anon', 'member_a'])
    assert.ok(gridDenial instanceof PrincipalScopeDeniedError)

    const guardedGrid = new ProxyGrid()
    guardedGrid.upsertRoute(mkRoute(api.origin, 'GET', '/api/fllC', []))
    guardedGrid.registerPrincipal(mkPrincipal('member_b', 'mid'))
    const deniedCapability: GridCapability = {
      id: 'cap_denied_1', kind: 'scoped_token', transport: { kind: 'bearer' },
      mintedOrigin: idp.origin, mintedByExchangeId: 'ex-mint-denied', parentExchangeIds: [],
      ownerTenant: 'org_b', ownerPrincipalId: 'member_b', valueDigest: 'vd_denied_digest_0000000000000003', revoked: false,
    }
    const hitsBefore = api.hits.get('GET /api/fllC') ?? 0
    await assert.rejects(
      probeNewCapabilityAgainstGrid(guardedGrid, { kind: 'capability', capability: deniedCapability, transportValue: 'tok_denied' }, sendFn, { principalScopePolicy: { allowedPrincipalIds: ['member_a'], policyName: 'hop1_allowlist' } }),
      (err: unknown) => err instanceof PrincipalScopeDeniedError && err.code === 'PRINCIPAL_SCOPE_DENIED' && err.policyName === 'hop1_allowlist',
    )
    assert.equal(api.hits.get('GET /api/fllC') ?? 0, hitsBefore)
  })

  test('(d) renderCompactSummary is deterministic, insertion-order independent, read-only, budget-bounded', () => {
    const routes = [mkRoute('https://r1.invalid', 'GET', '/api/orders', ['bearer']), mkRoute('https://r2.invalid', 'GET', '/files/report', ['header'])]
    const principals = [mkPrincipal('pA', 'mid'), { ...mkPrincipal('pB', 'low'), authState: 'revoked' as const }]
    const mkCap = (id: string, transportKind: GridCapability['transport']['kind']): GridCapability => ({
      id, kind: 'scoped_token', transport: { kind: transportKind }, mintedOrigin: 'https://idp.invalid',
      mintedByExchangeId: `ex-mint-${id}`, parentExchangeIds: [], ownerTenant: 'org_a', ownerPrincipalId: 'pA',
      valueDigest: `vd_${id}_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, revoked: false,
    })
    const capabilities = [mkCap('capA', 'bearer'), mkCap('capB', 'header')]
    const fillGrid = (grid: ProxyGrid, reverse: boolean): void => {
      const order = <T,>(items: readonly T[]): readonly T[] => (reverse ? [...items].reverse() : items)
      for (const route of order(routes)) grid.upsertRoute(route)
      for (const principal of order(principals)) grid.registerPrincipal(principal)
      for (const capability of order(capabilities)) grid.recordCapability(capability)
      grid.recordObservation({ routeKey: routes[0].routeKey, credentialKey: 'anon', status: 401, stateEpoch: 0, exchangeId: 'ex-d-1', observedAt: 1 })
      grid.recordObservation({ routeKey: routes[0].routeKey, credentialKey: 'pA', status: 200, stateEpoch: 0, exchangeId: 'ex-d-2', observedAt: 2 })
    }
    const grid1 = new ProxyGrid()
    fillGrid(grid1, false)
    const grid2 = new ProxyGrid()
    fillGrid(grid2, true)
    const summary1 = grid1.renderCompactSummary(2000)
    assert.equal(summary1, grid1.renderCompactSummary(2000))
    assert.equal(summary1, grid2.renderCompactSummary(2000))
    assert.ok(summary1.includes('epoch=0'))
    assert.ok(summary1.includes('digest='))
    assert.ok(!summary1.includes(capabilities[0].valueDigest))
    for (const budget of [2000, 250, 60, 0]) {
      const bounded = grid1.renderCompactSummary(budget)
      assert.ok(bounded.length <= budget, `budget ${budget} exceeded with length ${bounded.length}`)
    }
    const before = snapshotGrid(grid1)
    grid1.renderCompactSummary(2000)
    grid1.renderCompactSummary(60)
    assert.deepEqual(snapshotGrid(grid1), before)
  })

  test('(e) run-scoped disposal drains the v9 proxy grid with zero leaks', () => {
    const runId = 'v9-a1-run-1'
    const grid = new ProxyGrid({ runId })
    grid.upsertRoute(mkRoute(api.origin, 'GET', '/api/orders', ['bearer']))
    grid.registerPrincipal(mkPrincipal('member_z', 'mid'))
    grid.recordObservation({ routeKey: `${api.origin}|GET|/api/orders`, credentialKey: 'anon', status: 401, stateEpoch: 0, exchangeId: 'ex-e-1', observedAt: 1 })
    assert.ok(grid.negativeCache.size() >= 1)
    const replacement = new ProxyGrid({ runId })
    assert.ok(grid.isDisposed())
    assert.equal(replacement.getRoutes().length, 0)
    const drained = runAllRunDisposers(runId)
    assert.equal(drained.errors.length, 0)
    assert.ok(drained.invoked >= 1)
    assert.ok(replacement.isDisposed())
    assert.equal(replacement.getRoutes().length, 0)
    assert.equal(replacement.getCapabilities().length, 0)
    assert.equal(replacement.getObservations().length, 0)
    assert.equal(replacement.negativeCache.size(), 0)
    assert.throws(() => replacement.upsertRoute(mkRoute(api.origin, 'GET', '/api/late', [])), /disposed/)
    const drainedAgain = runAllRunDisposers(runId)
    assert.equal(drainedAgain.errors.length, 0)
    const after = new ProxyGrid({ runId })
    assert.ok(!after.isDisposed())
    after.dispose()
    assert.ok(after.isDisposed())
    after.dispose()
  })

  test('(f) header-variant isolation: a header-less 401/403 control never suppresses a header-switched probe', () => {
    const origin = 'https://saas.invalid'
    const cache = new NegativeKnowledgeCache()
    const rec = (requestHeaders?: Record<string, string>, exchangeId = 'ex-f-ctrl') =>
      cache.recordNegative({ origin, method: 'GET', pathTemplate: '/api/projects/2002/secret-notes', credentialKey: 'member_a', status: 403, stateEpoch: 0, exchangeId, ...(requestHeaders ? { requestHeaders } : {}) })
    const hit = (requestHeaders?: Record<string, string>) =>
      cache.checkNegativeCache({ origin, method: 'GET', pathTemplate: '/api/projects/2003/secret-notes', credentialKey: 'member_a', ...(requestHeaders ? { requestHeaders } : {}) }, 0).hit

    const control = rec()
    assert.ok(control)
    assert.equal(control.headerDigest, '')
    assert.equal(hit(), true, 'identical header-less control dedups')
    const variants: Array<Record<string, string>> = [{ 'x-acme-tenant': 'tenant-b' }, { Origin: 'https://evil.test' }, { 'Next-Action': 'abc' }, { 'X-Org-Id': 'org_2' }, { 'X-Original-URL': '/admin' }, { 'X-HTTP-Method-Override': 'DELETE' }, { Referer: 'https://saas.invalid/admin' }, { 'Content-Type': 'application/json' }]
    for (const variant of variants) {
      assert.equal(hit(variant), false, `${Object.keys(variant)[0]} variant reaches the wire`)
    }
    const volatiles: Array<Record<string, string>> = [{ 'X-Request-Id': 'req-1' }, { 'User-Agent': 'kovo-probe/1' }, { traceparent: '00-abc-def-01', Accept: 'application/json', 'Accept-Language': 'en' }, { Cookie: 'sid=1', Authorization: 'Bearer t' }]
    for (const volatile of volatiles) {
      assert.equal(hit(volatile), true, `volatile-only ${Object.keys(volatile).join('+')} does not bust the cache`)
    }

    const tenantB = rec({ 'X-Acme-Tenant': 'tenant-b', 'X-Request-Id': 'req-1' }, 'ex-f-b')
    assert.ok(tenantB)
    assert.match(tenantB.headerDigest, /^[0-9a-f]{16}$/)
    assert.ok(!tenantB.key.includes('tenant-b'), 'header values never enter the key in clear')
    assert.equal(hit({ 'x-acme-tenant': ' tenant-b ', 'x-request-id': 'req-2', 'user-agent': 'other' }), true, 'identical variant (case / whitespace / volatile noise) dedups')
    assert.equal(hit({ 'x-acme-tenant': 'tenant-c' }), false, 'a fresh tenant value is a new probe')
    assert.equal(hit({ 'x-acme-tenant': 'tenant-b', origin: 'https://evil.test' }), false, 'an extra security-relevant header is a new probe')
    assert.equal(cache.size(), 2)

    const many: Record<string, string> = {}
    for (let i = 0; i < 200; i += 1) many[`x-custom-${i}`] = 'v'.repeat(512)
    const big = rec(many, 'ex-f-big')
    assert.ok(big && big.key.length === tenantB.key.length, 'key size is O(1) regardless of header count / size')
    const reordered = Object.fromEntries(Object.entries(many).reverse())
    assert.equal(hit(reordered), true, 'header order never changes the digest')
  })

  test('(g) ProxyGrid: requestHeaders on recordObservation + checkNegativeCache key the grid entry by header variant', () => {
    const grid = new ProxyGrid()
    const route = mkRoute('https://saas.invalid', 'GET', '/api/projects/:id/secret-notes', ['cookie'])
    grid.upsertRoute(route)
    grid.recordObservation({ routeKey: route.routeKey, credentialKey: 'member_a', status: 403, stateEpoch: 0, exchangeId: 'ex-g-1', observedAt: 1 })
    const check = (requestHeaders?: Record<string, string>) =>
      grid.negativeCache.checkNegativeCache({ origin: route.origin, method: 'GET', pathTemplate: '/api/projects/2002/secret-notes', credentialKey: 'member_a', ...(requestHeaders ? { requestHeaders } : {}) }, 0).hit
    assert.equal(check(), true)
    assert.equal(check({ 'X-Request-Id': 'r-9' }), true)
    assert.equal(check({ 'x-acme-tenant': 'tenant-b' }), false)
    grid.recordObservation({ routeKey: route.routeKey, credentialKey: 'member_a', status: 403, stateEpoch: 0, exchangeId: 'ex-g-2', observedAt: 2, requestHeaders: { 'x-acme-tenant': 'tenant-b' } })
    assert.equal(check({ 'X-Acme-Tenant': 'tenant-b' }), true, 'proven variant denial dedups on identical retry')
    assert.equal(check({ 'x-acme-tenant': 'tenant-c' }), false)
  })

  test('(h) live http_send: a header-less 403 control never negative-caches the x-acme-tenant variant on the same route', async () => {
    const ORIGIN = 'http://127.0.0.1:43291'
    const anon: GridPrincipal = { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }
    const wireHeaders: Array<Record<string, string>> = []
    const outputs: Array<{ wireSent?: boolean; negativeCacheHit?: boolean }> = []
    const prior = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    try {
      const send = (headers?: Record<string, string>) => [{ tool: 'http_send' as const, principalId: 'anon', origin: ORIGIN, method: 'GET', path: '/api/projects/2002/secret-notes', ...(headers ? { headers } : {}) }]
      await runOption7V9Engine({
        runId: 'run_neg_cache_header_variants',
        allowedOrigins: [ORIGIN],
        routes: [mkRoute(ORIGIN, 'GET', '/api/projects/:id/secret-notes', [])],
        principals: [anon],
        maxTurnsPerBranch: 8,
        assetConcurrency: 1,
        transport: async req => {
          wireHeaders.push({ ...(req.headers ?? {}) })
          return { status: 403, exchangeId: `w_${wireHeaders.length}`, bodyText: '{"error":"forbidden"}' }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          const last = req.messages[req.messages.length - 1]
          if (last?.role === 'tool') outputs.push(JSON.parse(last.content))
          if (req.turn === 1) return send()
          if (req.turn === 2) return send({ 'X-Request-Id': 'req-2' })
          if (req.turn === 3) return send({ 'x-acme-tenant': 'tenant-b' })
          if (req.turn === 4) return send({ Origin: 'https://evil.test' })
          if (req.turn === 5) return send({ 'x-acme-tenant': 'tenant-b' })
          return [{ tool: 'complete', summary: 'done' }]
        },
      })
    } finally {
      if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prior
    }
    assert.equal(wireHeaders.length, 3, 'control + tenant variant + origin variant reach the wire; volatile-only and identical retries dedup')
    assert.deepEqual(outputs.slice(0, 5).map(o => o.wireSent), [true, false, true, true, false])
    assert.equal(outputs[1]?.negativeCacheHit, true, 'volatile x-request-id alone does not bust the control proof')
    assert.equal(outputs[4]?.negativeCacheHit, true, 'identical tenant-variant retry dedups')
    assert.equal(wireHeaders[1]?.['x-acme-tenant'], 'tenant-b')
  })
})

// Consolidated from tests/v9-timeout-breaker-and-broker.test.ts.
describe('host timeout breaker and live broker adapters', () => {
  /**
   * V9 live-adapter hardening (behavioral):
   *   1. `HostTimeoutBreaker` + `buildV9LiveSeam().v9Transport` against a REAL hanging TCP server
   *      (`tarpit.test`): 2 consecutive per-request timeouts quarantine the origin, emit ONE
   *      `host.quarantined` event, and the next 10 probes fail fast with zero network. A healthy
   *      origin (`app.test`) resets its counter and is never quarantined. The v9 worker is `running`
   *      during the sweep and finalize records honest per-origin coverage.
   *   2. `buildV9Grant().audit` preserves the broker's 4th `cleanMeta` argument on `broker.denied`.
   *   3. Public Tier-3 state change: autonomous (`yolo`) allows in scope; supervised (`auto_review`)
   *      denies with an explicit `state_change_requires_approval` reason unless an approved lease exists.
   */

  const TARPIT = 'https://tarpit.test'
  const APP = 'https://app.test'

  function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
    const prev = new Map<string, string | undefined>()
    for (const [k, v] of Object.entries(vars)) {
      prev.set(k, process.env[k])
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
    return () => { for (const [k, v] of prev) { if (v === undefined) delete process.env[k]; else process.env[k] = v } }
  }

  function events(storage: Store, runId: string, kind: string): Array<{ message: string; detail: Record<string, unknown> }> {
    const rows = storage.client.prepare('SELECT message, detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id ASC').all(runId, kind) as Array<{ message: string; detail: string | null }>
    return rows.map(r => ({ message: r.message, detail: r.detail ? JSON.parse(r.detail) as Record<string, unknown> : {} }))
  }

  async function withPublicRun<T>(tier: 2 | 3, fn: (ctx: { storage: Store; runId: string; host: (overrides?: Partial<V9LiveSeamHost>) => V9LiveSeamHost }) => Promise<T>): Promise<T> {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-breaker-'))
    const restoreEnv = applyEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: undefined, KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
    const storage = new Store(dataDir)
    try {
      await saveModelProfile({
        name: 'V9-Breaker-Inert', endpoint: 'http://127.0.0.1:9/v1', model: 'kovo-v9-inert', protocol: 'responses',
        key: `sk-v9-breaker-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
        contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
        inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
      }, storage, { skipConnectionCheck: true })
      const setup = await setupApprovedRun(storage, { environment: 'public', seeds: [APP, TARPIT], tier, budgetRequests: 500 })
      const profiles = privateModelProfiles(storage)
      const ac = new AbortController()
      const host = (overrides: Partial<V9LiveSeamHost> = {}): V9LiveSeamHost => ({
        storage, broker: {} as never, canaryBroker: {} as never, maxDurationMs: 600_000, profiles, signal: ac.signal, permitted: () => true,
        personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
        ...overrides,
      })
      return await fn({ storage, runId: setup.runId, host })
    } finally {
      try { storage.close() } catch { /* ignore */ }
      restoreEnv()
      rmSync(dataDir, { recursive: true, force: true })
    }
  }

  test('1: HostTimeoutBreaker quarantines a real hanging origin after 2 timeouts, fails fast with zero network, and never quarantines a healthy origin', async () => {
    // Real tarpit: accepts TCP and never answers. Real healthy HTTP app.
    const sockets = new Set<Socket>()
    const tarpit: NetServer = createNetServer(sock => { sockets.add(sock); sock.on('error', () => undefined) })
    const app: HttpServer = createHttpServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok') })
    await new Promise<void>(r => tarpit.listen(0, '127.0.0.1', r))
    await new Promise<void>(r => app.listen(0, '127.0.0.1', r))
    const wire = new Map([[TARPIT, `http://127.0.0.1:${(tarpit.address() as AddressInfo).port}`], [APP, `http://127.0.0.1:${(app.address() as AddressInfo).port}`]])
    const wireCalls = new Map<string, number>()
    const timeoutsSeen: number[] = []
    // Minimal broker: real loopback fetch bounded by the per-request `timeoutMs` the v9 transport sets.
    const broker = {
      executeHttp: async (req: BrokerHttpRequest, _grant: unknown, signal: AbortSignal) => {
        wireCalls.set(req.origin, (wireCalls.get(req.origin) ?? 0) + 1)
        timeoutsSeen.push(req.timeoutMs ?? -1)
        const started = Date.now()
        const res = await fetch(`${wire.get(req.origin)}${req.pathAndQuery}`, { method: req.method, signal: AbortSignal.any([signal, AbortSignal.timeout(req.timeoutMs ?? 30_000)]) })
        const body = await res.text()
        return {
          origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery, personaHandle: null,
          status: res.status, mediaType: 'text/plain', reqHeaders: {}, respHeaders: { 'content-type': 'text/plain' }, body, durationMs: Date.now() - started,
        }
      },
    }
    try {
      await withPublicRun(2, async ({ storage, runId, host }) => {
        // Without a live-owner hook the worker stays queued (an unowned running row would be reaped as orphaned).
        buildV9LiveSeam(host(), storage.run(runId))
        assert.equal(storage.runDetail(runId).assignments.find(a => a.title === 'Option 7 v9 Engine')?.status, 'queued')
        const claims: string[] = [], releases: string[] = []
        const seam = buildV9LiveSeam(host({
          broker: broker as never, hostTimeouts: { requestTimeoutMs: 1_000, maxConsecutiveTimeouts: 2 },
          claimLiveAssignment: a => { claims.push(a.id); return () => { releases.push(a.id) } },
        }), storage.run(runId))
        assert.ok(seam.v9Transport, 'expected live v9Transport')
        const engineWorker = storage.runDetail(runId).assignments.find(a => a.title === 'Option 7 v9 Engine' && a.id === claims[0])
        assert.equal(engineWorker?.status, 'running', 'live-owned v9 worker must be running for the whole sweep, not stuck queued')
        const send = (origin: string) => seam.v9Transport!({ origin, method: 'GET', path: '/', headers: {} })

        // Healthy origin: success resets the counter; never quarantined.
        assert.equal((await send(APP)).status, 200)
        for (let i = 0; i < 2; i += 1) await assert.rejects(send(TARPIT), err => isTimeoutError(err), 'tarpit probe must fail with a timeout error')
        assert.ok(timeoutsSeen.every(ms => ms === 1_000), `every live probe must carry the bounded per-request timeout, got ${timeoutsSeen.join(',')}`)

        const quarantined = events(storage, runId, 'host.quarantined')
        assert.equal(quarantined.length, 1, 'exactly one host.quarantined event')
        assert.equal(quarantined[0]?.detail.origin, TARPIT)
        assert.equal(quarantined[0]?.detail.consecutiveTimeouts, 2)
        assert.equal(typeof quarantined[0]?.detail.reason, 'string')

        const t0 = performance.now()
        for (let i = 0; i < 10; i += 1) {
          await assert.rejects(send(TARPIT), (err: Error) => err.name === 'BrokerCircuitOpen' && err.message === `Host quarantined after consecutive timeouts: ${TARPIT}`)
        }
        const fastMs = performance.now() - t0
        assert.ok(fastMs < 250, `10 quarantined probes must fail fast (<250ms total, well under one 1000ms request timeout), took ${fastMs.toFixed(1)}ms`)
        assert.equal(wireCalls.get(TARPIT), 2, 'quarantined origin must never touch the network again')
        assert.equal(events(storage, runId, 'host.quarantined').length, 1, 'no duplicate quarantine events')
        assert.equal((await send(APP)).status, 200, 'healthy origin keeps working')

        // Finalize: honest per-origin coverage for BOTH approved origins.
        seam.onComplete?.({ turnsExecuted: 1, confirmedFindings: [], notes: [] } as unknown as Option7RunResult)
        const detail = storage.runDetail(runId)
        const byOrigin = (origin: string) => detail.facts.filter(f => f.origin === origin && f.summary.startsWith('v9 origin coverage'))
        assert.match(byOrigin(APP)[0]?.summary ?? '', /Probed \(2 requests\)/)
        assert.match(byOrigin(TARPIT)[0]?.summary ?? '', /Quarantined \(timed out\)/)
        const tarpitAsset = detail.run.candidates.find(c => c.origin === TARPIT)
        const tarpitWorker = detail.assignments.find(a => a.assetId === tarpitAsset?.id)
        assert.equal(tarpitWorker?.status, 'failed', 'a quarantined origin is never reported as analyzed')
        assert.match(tarpitWorker?.outcome ?? '', /Quarantined \(timed out\)/)
        assert.equal(storage.runDetail(runId).assignments.find(a => a.id === engineWorker?.id)?.status, 'complete')
        assert.deepEqual(releases, claims, 'live-owner claim is released at finalize')
        assert.equal(events(storage, runId, 'lifecycle.transition_warning').length, 0)
      })
    } finally {
      for (const s of sockets) s.destroy()
      await new Promise<void>(r => tarpit.close(() => r()))
      await new Promise<void>(r => app.close(() => r()))
    }
  })

  test('1b: breaker counters reset on success, keys normalize to origin, and only transport hangs count as timeouts', () => {
    const breaker = new HostTimeoutBreaker({ maxConsecutiveTimeouts: 2, requestTimeoutMs: 5_000 }, {})
    assert.equal(breaker.requestTimeoutMs, 5_000)
    assert.equal(new HostTimeoutBreaker({}, {}).requestTimeoutMs, 12_000, 'default 12s per probe')
    assert.equal(new HostTimeoutBreaker({}, { KOVO_V9_HTTP_TIMEOUT_MS: '3000' }).requestTimeoutMs, 3_000, 'env-configurable')
    for (let i = 0; i < 5; i += 1) {
      assert.equal(breaker.recordTimeout('https://APP.test/a').newlyQuarantined, false)
      breaker.recordSuccess('https://app.test/b?x=1')
    }
    assert.equal(breaker.check('https://app.test').quarantined, false)
    assert.equal(breaker.recordTimeout('https://tarpit.test/x').newlyQuarantined, false)
    const trip = breaker.recordTimeout('https://TARPIT.test/y', 'The operation was aborted due to timeout')
    assert.deepEqual([trip.newlyQuarantined, trip.count], [true, 2])
    assert.equal(breaker.recordTimeout('https://tarpit.test').newlyQuarantined, false, 'trip is reported once')
    assert.equal(breaker.check('https://tarpit.test/anything').quarantined, true)
    assert.deepEqual(breaker.quarantinedOrigins(), ['https://tarpit.test'])
    assert.equal(normalizeBreakerOrigin('HTTPS://Blog.Example.com/path'), 'https://blog.example.com')

    const coded = (code: string) => Object.assign(new Error('fetch failed'), { code })
    assert.ok(isTimeoutError(new DOMException('signal timed out', 'TimeoutError')))
    assert.ok(isTimeoutError(Object.assign(new TypeError('fetch failed'), { cause: coded('UND_ERR_HEADERS_TIMEOUT') })))
    for (const code of ['ETIMEDOUT', 'ECONNABORTED', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_BODY_TIMEOUT']) assert.ok(isTimeoutError(coded(code)), code)
    assert.equal(isTimeoutError(coded('ECONNREFUSED')), false, 'refused is not a hang')
    assert.equal(isTimeoutError(Object.assign(new Error('approval timeout policy'), { name: 'BrokerDenied' })), false, 'policy denials never count')
  })

  test('2: buildV9Grant audit preserves the broker cleanMeta (reason/method/path/persona) on broker.denied', async () => {
    await withPublicRun(2, async ({ storage, runId, host }) => {
      const run = storage.run(runId)
      const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'grant-test', 'grant-test')
      const grant = buildV9Grant(host(), run, worker.id, new Map(), [])
      grant.audit('denied', APP, undefined, { reason: 'out_of_scope', method: 'POST', path: '/api/pay', persona: 'alice' })
      const denied = events(storage, runId, 'broker.denied')
      assert.equal(denied.length, 1)
      assert.equal(denied[0]?.detail.reason, 'out_of_scope')
      assert.equal(denied[0]?.detail.method, 'POST')
      assert.equal(denied[0]?.detail.path, '/api/pay')
      assert.equal(denied[0]?.detail.persona, 'alice')
      assert.equal(denied[0]?.detail.origin, APP)
      assert.match(denied[0]?.message ?? '', /POST \/api\/pay/)
      grant.audit('denied', APP, undefined, { reason: `Tier 3 operator approval required for POST ${APP}/api/pay` })
      assert.equal(events(storage, runId, 'broker.denied')[1]?.detail.code, 'state_change_requires_approval')
    })
  })

  test('3: public Tier-3 state change: autonomous allows in scope; supervised denies with explicit reason unless an approved lease exists', async () => {
    await withPublicRun(3, async ({ storage, runId, host }) => {
      storage.updateRun(runId, { capabilityTier: 3, approvalPolicy: 'yolo', status: 'running' })
      let run = storage.run(runId)
      const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'grant-test', 'grant-test')
      const ctx = { personaHandle: null, body: '{"amount":1}', headers: { 'content-type': 'application/json' }, effectiveMethod: 'POST' }
      const autonomous = buildV9Grant(host(), run, worker.id, new Map(), [])
      assert.equal(autonomous.isStateChangeApproved?.(APP, 'POST', '/api/pay', ctx), true, 'autonomous public run allows in-scope state change')
      assert.equal(autonomous.isStateChangeApproved?.('https://evil.test', 'POST', '/api/pay', ctx), false, 'never out of scope')
      assert.equal(autonomous.isStateChangeApproved?.(APP, 'POST', '/api/pay', { ...ctx, isRaceBurst: true }), false, 'non-overridable shapes still need a human')
      storage.updateRun(runId, { environmentMode: 'prod_readonly' })
      assert.equal(autonomous.isStateChangeApproved?.(APP, 'POST', '/api/pay', ctx), false, 'prod_readonly never permits state changes, even autonomous')
      assert.equal(events(storage, runId, 'v9.state_change_denied').at(-1)?.detail.detail, 'prod_readonly environment never permits state changes')
      storage.updateRun(runId, { environmentMode: 'staging_isolated' })

      storage.updateRun(runId, { approvalPolicy: 'auto_review' })
      run = storage.run(runId)
      const supervised = buildV9Grant(host(), run, worker.id, new Map(), [])
      assert.equal(supervised.isStateChangeApproved?.(APP, 'POST', '/api/pay', ctx), false)
      const denial = events(storage, runId, 'v9.state_change_denied').at(-1)
      assert.equal(denial?.detail.reason, 'state_change_requires_approval')
      assert.equal(denial?.detail.method, 'POST')
      assert.equal(denial?.detail.path, '/api/pay')

      storage.grantApprovalLease(run, { origin: APP, method: 'POST', pathAndQuery: '/api/pay' })
      assert.equal(supervised.isStateChangeApproved?.(APP, 'POST', '/api/pay', ctx), true, 'approved lease authorizes the supervised route')
      assert.equal(supervised.isStateChangeApproved?.(APP, 'POST', '/api/refund', ctx), false, 'lease never widens to other routes')
    })
  })
})

// Consolidated from tests/v9-ca-w2-broker-phase0-egress.test.ts.
describe('broker admission, route breakers, phase-0 drain, and egress custody', () => {
  const withEnv = withTierEnv

  /**
   * CA-W2-B: broker admission vs. wire deadline, route-breaker isolation (method + Server Action selector),
   * route/origin `BrokerCircuitOpen.scope`, `Location`-less action 303s, host-breaker half-open recovery,
   * Phase-0 deferred JS drain for nav-discovered pages, and H2/proxy `egressIp` custody from the real socket.
   */

  const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
  const ACTION_A = 'a1'.repeat(20)
  const ACTION_B = 'b2'.repeat(20)

  function grantFor(origin: string): Grant {
    return { origin, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50, canRead: o => o === origin, audit: () => {}, isStateChangeApproved: () => true }
  }

  const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))

  test('429 Retry-After wait runs before the wire clock: a 1s rate-limit sleep + 900ms response never trips a 1.5s timeout', async () => {
    // The admission budget is the request timeoutMs: 1.5s leaves a 500ms margin over the 1s Retry-After sleep for
    // timer jitter on loaded 2-core CI runners, while sleep + wire (1.9s) still exceeds the timeout if the
    // admission wait ever consumed the wire clock. The 900ms wire response alone stays 600ms under it.
    const timeoutMs = 1_500
    const origin = 'https://ratelimit.w2b.example'
    let calls = 0
    const broker = new RequestBroker({
      resolve: async () => [publicAddr],
      transport: async (): Promise<RawHttpResponse> => {
        calls += 1
        if (calls === 1) return { status: 429, headers: { 'retry-after': '1' }, body: 'slow down' }
        await sleep(900)
        return { status: 200, headers: {}, body: 'ok' }
      },
    })
    const grant = grantFor(origin)
    const first = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/api/items', timeoutMs }, grant, AbortSignal.timeout(10_000))
    assert.equal(first.status, 429)
    const started = Date.now()
    const second = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/api/items', timeoutMs }, grant, AbortSignal.timeout(10_000))
    assert.equal(second.status, 200, 'admission sleep must not consume the per-request network timeout')
    assert.ok(Date.now() - started >= 1_600, 'the request really waited for Retry-After before the wire')
    assert.equal(broker.isCircuitOpen(origin), false)
  })

  test('Retry-After beyond the admission budget fails fast as BrokerThrottled; the host breaker never quarantines it', async () => {
    const origin = 'https://throttled.w2b.example'
    let wire = 0
    const broker = new RequestBroker({
      resolve: async () => [publicAddr],
      transport: async (): Promise<RawHttpResponse> => {
        wire += 1
        return wire === 1 ? { status: 429, headers: { 'retry-after': '300' }, body: '' } : { status: 200, headers: {}, body: 'ok' }
      },
    })
    const grant = grantFor(origin)
    const breaker = new HostTimeoutBreaker({ maxConsecutiveTimeouts: 2, requestTimeoutMs: 12_000 })
    const emitted: string[] = []
    const send = () => sendThroughHostBreaker(breaker, origin, { aborted: () => false, emitQuarantined: m => { emitted.push(m) } },
      () => broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/upload-image', timeoutMs: 12_000 }, grant, AbortSignal.timeout(5_000)))
    assert.equal((await send()).status, 429)
    for (let i = 0; i < 3; i += 1) {
      const started = Date.now()
      await assert.rejects(send(), (err: unknown) => {
        assert.ok(err instanceof BrokerThrottled, `expected BrokerThrottled, got ${String(err)}`)
        assert.ok(err.retryAfterMs > 250_000)
        assert.equal(isThrottleError(err), true)
        assert.equal(isTimeoutError(err), false, 'a rate-limit deferral is never a transport timeout')
        return true
      })
      assert.ok(Date.now() - started < 1_000, 'fails fast instead of sleeping on the 12s request deadline')
    }
    assert.equal(wire, 1, 'deferred probes never reach the wire')
    assert.equal(breaker.check(origin).quarantined, false)
    assert.deepEqual(emitted, [])
    const stats = breaker.originStats().find(s => s.origin === origin)!
    assert.equal(stats.throttled, 3)
    assert.equal(stats.timeouts, 0)
    assert.match(hostCoverageOutcome(stats), /Rate-limited \(deferred by Retry-After\) 3 time/)
  })

  test('host breaker: bounded half-open cooldown re-admits a recovered host; a failed probe doubles the cooldown', async () => {
    let now = 1_000_000
    const breaker = new HostTimeoutBreaker({ maxConsecutiveTimeouts: 2, quarantineCooldownMs: 1_000, now: () => now })
    const origin = 'https://slow.w2b.example'
    breaker.recordTimeout(origin)
    assert.equal(breaker.recordTimeout(origin).newlyQuarantined, true)
    assert.equal(breaker.check(origin).quarantined, true)
    now += 1_000
    assert.deepEqual(breaker.admit(origin), { quarantined: false, halfOpenProbe: true })
    assert.equal(breaker.admit(origin).quarantined, true, 'only ONE half-open probe at a time')
    const fail = breaker.recordTimeout(origin, 'probe timed out')
    assert.equal(fail.newlyQuarantined, false, 'a failed half-open probe re-quarantines without a duplicate trip event')
    now += 1_000
    assert.equal(breaker.check(origin).quarantined, true, 'second cooldown is doubled (2s)')
    now += 1_000
    assert.equal(breaker.admit(origin).halfOpenProbe, true)
    breaker.recordSuccess(origin)
    assert.equal(breaker.check(origin).quarantined, false)
    assert.deepEqual(breaker.quarantinedOrigins(), [])
    const stats = breaker.originStats()[0]!
    assert.equal(stats.recoveries, 1)
    assert.match(hostCoverageOutcome(stats), /Recovered from quarantine 1 time/)

    // sendThroughHostBreaker releases a claimed probe slot on non-timeout failures (no verdict, no stuck slot).
    breaker.recordTimeout(origin); breaker.recordTimeout(origin)
    now += 1_000
    await assert.rejects(sendThroughHostBreaker(breaker, origin, { aborted: () => false, emitQuarantined: () => {} }, async () => { throw new Error('denied') }))
    assert.equal(breaker.admit(origin).halfOpenProbe, true, 'probe slot released after a non-timeout failure')
  })

  test('route breaker isolates POST / Next-Action A from GET / and POST / Next-Action B; BrokerCircuitOpen carries scope', async () => {
    const origin = 'https://next.w2b.example'
    const broker = new RequestBroker({
      circuit5xxThreshold: 2,
      resolve: async () => [publicAddr],
      transport: async (_url, _addr, _signal, options): Promise<RawHttpResponse> => {
        const action = Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'next-action')?.[1]
        return action === ACTION_A ? { status: 507, headers: {}, body: 'action A storage error' } : { status: 200, headers: { 'content-type': 'text/html' }, body: '<html></html>' }
      },
    })
    const grant = grantFor(origin)
    const sig = AbortSignal.timeout(5_000)
    const postAction = (id: string) => broker.executeHttp({ origin, method: 'POST', pathAndQuery: '/', headers: { 'Next-Action': id, 'content-type': 'text/plain;charset=UTF-8' }, body: '[]' }, grant, sig)
    assert.equal((await postAction(ACTION_A)).status, 507)
    await assert.rejects(postAction(ACTION_A), (err: unknown) => {
      assert.ok(err instanceof BrokerCircuitOpen)
      assert.equal(err.scope, 'route')
      assert.equal(err.routeTemplate, '/')
      return true
    })
    await assert.rejects(postAction(ACTION_A), (err: unknown) => err instanceof BrokerCircuitOpen && err.scope === 'route')
    assert.equal((await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/' }, grant, sig)).status, 200, 'GET / is a separate breaker')
    assert.equal((await postAction(ACTION_B)).status, 200, 'another Server Action on / is a separate breaker')
    assert.equal(broker.isCircuitOpen(origin), false)
    assert.equal(broker.getRouteCircuitState(origin, { template: '/', method: 'POST', selector: ACTION_A }).open, true)
    assert.equal(broker.getRouteCircuitState(origin, { template: '/', method: 'POST', selector: ACTION_B }).open, false)
    assert.equal(broker.getRouteCircuitState(origin, '/').open, false)
  })

  test('origin breaker: scattered wire failures separated by healthy responses never accumulate into an origin trip', async () => {
    const origin = 'https://flaky.w2b.example'
    const broker = new RequestBroker({
      circuit5xxThreshold: 3,
      resolve: async () => [publicAddr],
      transport: async (url): Promise<RawHttpResponse> => {
        if (url.pathname.startsWith('/slow')) throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
        return { status: 200, headers: {}, body: 'ok' }
      },
    })
    const grant = grantFor(origin)
    const sig = AbortSignal.timeout(5_000)
    for (let i = 0; i < 6; i += 1) {
      await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: `/slow/${i}` }, grant, sig), (err: unknown) => !(err instanceof BrokerCircuitOpen))
      assert.equal((await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/healthy' }, grant, sig)).status, 200)
    }
    assert.equal(broker.isCircuitOpen(origin), false)
    // Consecutive failures with no success in between still trip the origin circuit (scope 'origin').
    await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/slow/a' }, grant, sig))
    await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/slow/b' }, grant, sig))
    await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/slow/c' }, grant, sig),
      (err: unknown) => err instanceof BrokerCircuitOpen && err.scope === 'origin')
  })

  test('Server Action 303 without Location is returned as the final exchange, not a tool/transport error', async () => {
    const origin = 'https://action303.w2b.example'
    const broker = new RequestBroker({
      resolve: async () => [publicAddr],
      transport: async (): Promise<RawHttpResponse> => ({ status: 303, headers: { 'x-action-redirect': '/login;push', 'content-type': 'text/x-component' }, body: '' }),
    })
    const res = await broker.executeHttp({ origin, method: 'POST', pathAndQuery: '/subscription', headers: { 'Next-Action': ACTION_A }, body: '[]' }, grantFor(origin), AbortSignal.timeout(5_000))
    assert.equal(res.status, 303)
    assert.equal(res.respHeaders['x-action-redirect'], '/login;push')
    assert.deepEqual(res.redirectPaths, [])
  })

  test('Phase-0 extracts Server Action ids from a page discovered only by the navigation crawl (deferred JS drain)', async t => {
    const chunkPath = '/_next/static/chunks/app/beta-tester-checkout/page-w2b.js'
    const chunk = `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[7],{1:(e,t,n)=>{var a=n(3);let r=(0,a.createServerReference)("${ACTION_B}",a.callServer,void 0,a.findSourceMapURL,"joinBetaAction");}}]);`
    const fx = await startHttpFixture(t, (req, _body, res) => {
      const url = (req.url ?? '/').split('?')[0]
      if (url === chunkPath) { res.setHeader('Content-Type', 'application/javascript'); res.end(chunk); return }
      if (url === '/beta-tester-checkout') { res.setHeader('Content-Type', 'text/html'); res.end(`<!doctype html><html><head><script src="${chunkPath}" async></script></head><body>beta</body></html>`); return }
      if (url === '/') { res.setHeader('Content-Type', 'text/html'); res.end('<!doctype html><html><body><a href="/beta-tester-checkout">Join the beta</a></body></html>'); return }
      res.statusCode = 404; res.setHeader('Content-Type', 'text/plain'); res.end('not found')
    })
    const { storage } = makeStore(t, 'kovo-w2b-late-drain-')
    const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 300 })
    const run = storage.run(setup.runId)
    const asset = run.candidates.find(c => c.origin === fx.origin) ?? run.candidates[0]!
    const worker = storage.makeWorker(run, 'threat_model', asset, 'Phase-0', 'W2-B late drain', { sourceOrigins: [fx.origin] })
    const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
      storage, runId: setup.runId, scopeRevision: setup.run.scopeRevision, tier: 3, origins: [fx.origin], budgetRequests: 300,
      broker: new RequestBroker({ rejectUnauthorized: false }), grant: makeLabGrant(fx.origin, { tier: 3 }),
      signal: AbortSignal.timeout(30_000), assignmentId: worker.id,
    }))
    assert.ok(fx.requests.some(r => r.url?.startsWith(chunkPath)), 'nav-discovered page chunk was fetched')
    const actions = result.runtimeServerActions ?? []
    assert.deepEqual(actions.map(a => [a.actionId, a.exportName, a.pageRoute]), [[ACTION_B, 'joinBetaAction', '/beta-tester-checkout']])
    assert.ok(!(result.truncations ?? []).some(tr => tr.category === 'js_chunk_fetches'), 'no false js_chunk_fetches truncation')
  })

  async function startH2c(t: TestContext): Promise<string> {
    const server = createH2cServer((_req, res) => { res.setHeader('content-type', 'text/plain'); res.end('h2 ok') })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  }

  test('egressHttp2 + h2 transport adapter + transport.ts sendH2 carry egressIp from the real socket', async t => {
    const origin = await startH2c(t)
    const url = new URL('/probe', origin)
    const direct = await egressHttp2(url, { method: 'GET' }, { allowLocalLab: true, allowHttp: true, allowedOrigins: [origin] })
    assert.equal(direct.status, 200)
    assert.equal(direct.egressIp, '127.0.0.1')

    const adapter = createH2Transport({
      wire: async () => { throw new Error('wire transport must not run') },
      http2: (u, init, policy) => egressHttp2(u, init, { ...policy, allowHttp: true }),
      useWireTransport: () => false,
    })
    const addr = { address: '127.0.0.1', family: 4 as const }
    const ctx = { request: { grant: { audit: () => {} } }, deps: { killSwitch: { assertAllowed: () => {} } }, hop: { wire: { protocol: 'h2', url, address: addr, addresses: [addr], deadline: AbortSignal.timeout(5_000), auditOrigin: origin, allowLocalLab: true, timeoutMs: 5_000, maxResponseBytes: 65_536, options: { method: 'GET', headers: {} } } } } as never
    await adapter.send(ctx)
    assert.equal((ctx as { response: { raw: RawHttpResponse } }).response.raw.egressIp, '127.0.0.1')

    const transport = createHttpTransport({ http2: true }, async () => { throw new Error('h1 fallback must not run') })
    t.after(() => transport.close())
    const viaPool = await transport(url, addr, AbortSignal.timeout(5_000), { method: 'GET', readBody: true })
    assert.equal(viaPool.status, 200)
    assert.equal(viaPool.body, 'h2 ok')
    assert.equal(viaPool.egressIp, '127.0.0.1')
  })

  test('transport.ts proxyHttp1 carries egressIp from the real proxy socket (no hardcoded fallback)', async t => {
    const sockets = new Set<Socket>()
    const proxy = createTcpServer(socket => {
      sockets.add(socket)
      socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'))
    })
    proxy.listen(0, '127.0.0.1')
    await once(proxy, 'listening')
    t.after(() => { for (const s of sockets) s.destroy(); proxy.close() })
    const transport = createHttpTransport({ http2: false, proxy: { protocol: 'http:', host: '127.0.0.1', port: (proxy.address() as AddressInfo).port } },
      async () => { throw new Error('direct fallback must not run') })
    t.after(() => transport.close())
    const url = new URL('http://target.w2b.example/probe')
    for (const readBody of [false, true]) {
      const res = await transport(url, publicAddr, AbortSignal.timeout(5_000), { method: 'GET', readBody })
      assert.equal(res.status, 200)
      assert.equal(res.egressIp, '127.0.0.1')
    }
  })
})

// Consolidated from tests/v9-c11-wave2-routegroup-salvage-circuit.test.ts.
describe('wave-2 prioritization, route-group salvage, and circuits', () => {
  /**
   * C11-A class-level guards (fast, zero-LLM, hermetic):
   *  1. Wave-2 prioritization: Phase-0 `edge_protected` origins are never split into dedicated cards and predominantly
   *     edge-protected cards are excluded/penalized in Wave-2 ranking; white-box signal density (confirmed SCA,
   *     high sibling-diff, live `Next-Action` routes, Wave-1 401/201 auth-boundary responses) boosts Wave-2 priority;
   *     high-signal origins split out of ANY multi-origin card family under a small per-card cap.
   *  2. Next.js App Router route groups `(group)` and parallel slots `@slot` are stripped from filesystem-derived routes
   *     (basePath preserved; non-App-Router literals untouched).
   *  3. Per-item tolerant salvage of `submit_whitebox_hypotheses` (stringified / wrapped / partially malformed payloads)
   *     keeps every valid hypothesis, counts dropped items, and deterministic leads survive a failed LLM shard.
   *  4. Anon `Authorization` denials carry the exact synthetic sentinel hint; POST + `Next-Action` HTTP 500s never trip
   *     `broker.circuit_open` while 502s and regular 500s still do.
   */

  const EDGE = 'https://preview.example.test'
  const LIVE = 'https://api.example.test'
  const OTHER = 'https://admin.example.test'
  const route = (origin: string, method: string, path: string): GridRoute => ({
    routeKey: `${origin} ${method} ${path}`, origin, method, pathTemplate: path, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
  })
  const lead = (id: string, origin: string, extra: Partial<CodeAuditHypothesis> = {}): CodeAuditHypothesis => ({
    id, origin, method: 'POST', pathTemplate: '/api/invoices', assetKey: 'financial_ledger', category: 'financial_ledger', priority: 94,
    summary: 'confirmed config match', leadSignal: 'confirmed_config_match', ...extra,
  })

  // ---------------------------------------------------------------------------------------------------------------
  // Fix 1: edge-protected exclusion, multi-family split, Wave-2 white-box boost
  // ---------------------------------------------------------------------------------------------------------------

  test('C11-A Fix 1a: edge-protected origins normalize canonically and are never split into dedicated cards', () => {
    const edge = normalizeEdgeProtectedOrigins([`${EDGE.toUpperCase()}/some/path`, 'not-a-url', 'ftp://x.example.test', LIVE])
    assert.deepEqual([...edge].sort(), [LIVE, EDGE].sort())

    const routes = [EDGE, LIVE, OTHER].flatMap(o => [route(o, 'POST', '/api/invoices'), route(o, 'GET', '/api/invoices/:id')])
    const hyps = [lead('edge1', EDGE), lead('edge2', EDGE), lead('live1', LIVE)]
    const plain = triageCrownJewelAssets({ routes, principals: [], codeAuditHypotheses: hyps })
    assert.ok(plain.some(a => a.origins.length === 1 && a.origins[0] === EDGE && a.category.includes('_origin_')), 'without Phase-0 metadata the edge origin splits')

    const guarded = triageCrownJewelAssets({ routes, principals: [], codeAuditHypotheses: hyps, edgeProtectedOrigins: [EDGE] })
    assert.ok(!guarded.some(a => a.category.includes('_origin_') && a.origins.includes(EDGE)), 'edge-protected origin never earns a dedicated card')
    const liveCard = guarded.find(a => a.category.includes('_origin_') && a.origins.length === 1 && a.origins[0] === LIVE)
    assert.ok(liveCard, `live high-signal origin still splits: ${guarded.map(a => a.assetId).join(', ')}`)
    assert.deepEqual(liveCard.codeAuditHypotheses?.map(h => h.id), ['live1'])
  })

  test('C11-A Fix 1b: high-signal origins split out of ANY multi-origin card family under a small per-card cap', () => {
    // A 3-origin financial (non-identity) card: the SCA-confirmed origin is carved out.
    const routesByCategory = new Map<string, GridRoute[]>([['financial_ledger', [LIVE, OTHER, EDGE].map(o => route(o, 'POST', '/api/invoices'))]])
    const hypsByCategory = new Map<string, CodeAuditHypothesis[]>([['financial_ledger', [lead('a', LIVE), lead('h', OTHER, { leadSignal: 'high_sibling_diff' }), lead('plain', EDGE, { leadSignal: undefined })]]])
    const split = splitHighSignalOrigins(routesByCategory, hypsByCategory, 8)
    assert.equal(split.size, 2, 'both high-signal origins split (plain LLM lead does not)')
    assert.deepEqual([...split.values()].map(v => v.parent), ['financial_ledger', 'financial_ledger'])
    assert.deepEqual(routesByCategory.get('financial_ledger')!.map(r => r.origin), [EDGE], 'parent keeps the remaining origin')

    // A 2-origin card with BOTH origins hot: C13-A splits both and drops the emptied parent (no plain origin to protect).
    const two = new Map<string, GridRoute[]>([['documents_storage', [LIVE, OTHER].map(o => route(o, 'POST', '/api/files'))]])
    const twoHyps = new Map<string, CodeAuditHypothesis[]>([['documents_storage', [lead('x', LIVE, { assetKey: 'documents_storage' }), lead('y', OTHER, { assetKey: 'documents_storage' })]]])
    assert.equal(splitHighSignalOrigins(two, twoHyps, 8).size, 2)
    assert.equal(two.has('documents_storage'), false)
    // A 2-origin card with 1 hot + 1 plain origin: splits 1 and keeps the plain origin in the parent.
    const twoMixed = new Map<string, GridRoute[]>([['documents_storage', [LIVE, OTHER].map(o => route(o, 'POST', '/api/files'))]])
    const twoMixedHyps = new Map<string, CodeAuditHypothesis[]>([['documents_storage', [lead('x', LIVE, { assetKey: 'documents_storage' })]]])
    assert.equal(splitHighSignalOrigins(twoMixed, twoMixedHyps, 8).size, 1)
    assert.deepEqual(twoMixed.get('documents_storage')!.map(r => r.origin), [OTHER])

    // A 5-origin card with 5 hot origins: capped at MAX_SPLITS_PER_SMALL_CARD.
    const five = Array.from({ length: 5 }, (_, i) => `https://svc${i}.example.test`)
    const fiveRoutes = new Map<string, GridRoute[]>([['compute_deploy', five.map(o => route(o, 'POST', '/api/jobs'))]])
    const fiveHyps = new Map<string, CodeAuditHypothesis[]>([['compute_deploy', five.map((o, i) => lead(`j${i}`, o, { assetKey: 'compute_deploy' }))]])
    assert.equal(splitHighSignalOrigins(fiveRoutes, fiveHyps, 8).size, MAX_SPLITS_PER_SMALL_CARD)

    // Single-origin cards never split.
    const one = new Map<string, GridRoute[]>([['secrets_vault', [route(LIVE, 'POST', '/api/secrets')]]])
    assert.equal(splitHighSignalOrigins(one, new Map([['secrets_vault', [lead('s', LIVE)]]]), 8).size, 0)
  })

  const asset = (assetId: string, origins: readonly string[], hyps: readonly CodeAuditHypothesis[] = []): CrownJewelAsset => ({
    assetId, category: assetId.replace(/^asset_/, ''), title: assetId, origins, routes: origins.map(o => route(o, 'POST', '/api/x')),
    principals: [], invariants: [], crossServiceSecretFlows: [], ...(hyps.length > 0 ? { codeAuditHypotheses: hyps } : {}), asymmetryCount: 0, score: 1,
  })
  const cand = (a: CrownJewelAsset, idx: number, extra: Partial<Wave2CandidateInput> = {}): Wave2CandidateInput => ({
    asset: a, idx, score: 0, wave2Slices: 0, scoreAtLastSlice: 0, touchedOrigins: new Set(), authBoundaryResponses: 0, ...extra,
  })

  test('C11-A Fix 1a/1c: Wave-2 ranking excludes edge buckets and boosts white-box signal density', () => {
    const edge = normalizeEdgeProtectedOrigins([EDGE])
    const bucket = asset('asset_domain_misc', [EDGE])
    const dedicated = asset('asset_financial_ledger_origin_api', [LIVE], [lead('l1', LIVE), lead('l2', LIVE, { leadSignal: 'high_sibling_diff' })])
    const empty = asset('asset_documents_storage', [OTHER])
    const mixed = asset('asset_identity_access', [EDGE, EDGE, LIVE].map(o => o))
    assert.equal(edgeProtectedShare(bucket, edge), 1)
    assert.ok(Math.abs(edgeProtectedShare(mixed, edge) - 2 / 3) < 1e-9)

    const picks = rankWave2Candidates([
      cand(bucket, 0, { score: 9, touchedOrigins: new Set([EDGE]) }), // noisy Wave-1 signal, but only behind the edge wall
      cand(empty, 1), // nothing at all
      cand(dedicated, 2), // zero dynamic signal, strong deterministic white-box density
      cand(mixed, 3, { score: 8, touchedOrigins: new Set([EDGE, LIVE]) }), // edge-dominated but reached a live origin
    ], { edgeProtected: edge, nextActionsByOrigin: new Map(), maxPicks: 4 })
    assert.deepEqual(picks.map(p => p.asset.assetId), ['asset_financial_ledger_origin_api', 'asset_identity_access'])
    assert.equal(picks[0]!.boost, 0 + 3, 'confirmed SCA (WAVE2_BOOST_WEIGHTS.scaConfirmed = 0) + high sibling diff (3)')
    assert.equal(picks[1]!.priority, 8 * WAVE2_EDGE_PENALTY_FACTOR, 'edge-dominated card that reached a live origin is heavily penalized')

    // Next-Action routes and Wave-1 401/201 auth-boundary responses boost; later rounds need new dynamic signal.
    const nextActions = countNextActionsByOrigin([{ origin: `${OTHER}/` }, { origin: OTHER }, { origin: LIVE }])
    assert.equal(nextActions.get(OTHER), 2)
    const actionCard = asset('asset_documents_storage', [OTHER])
    const authCard = asset('asset_compute_deploy', [LIVE])
    const ranked = rankWave2Candidates([cand(authCard, 0, { authBoundaryResponses: 1 }), cand(actionCard, 1)],
      { edgeProtected: new Set(), nextActionsByOrigin: nextActions, maxPicks: 4 })
    assert.deepEqual(ranked.map(p => [p.asset.assetId, p.boost]), [['asset_documents_storage', 4], ['asset_compute_deploy', 3]])
    assert.equal(rankWave2Candidates([cand(actionCard, 0, { wave2Slices: 1, score: 0 })], { edgeProtected: new Set(), nextActionsByOrigin: nextActions, maxPicks: 4 }).length, 0,
      'a continued card needs NEW dynamic signal for another round (static boost alone never loops)')

    // Live seam: only approved edge_protected quarantine verdicts are forwarded.
    assert.deepEqual(v9EdgeProtectedOrigins([
      { origin: `${EDGE}/`, source: 'phase0_edge_protected', detail: '401 wall', reason: 'edge_protected' },
      { origin: LIVE, source: 'phase0_dead_host', detail: 'timeout', reason: 'unreachable' },
      { origin: 'https://unapproved.example.test', source: 'telemetry_401_wall', detail: '401', reason: 'edge_protected' },
    ], [EDGE, LIVE]), [EDGE])
  })

  test('C11-A Fix 1: engine Wave 2 skips an edge-protected card and continues the live white-box card', async () => {
    const startedAt = 1_700_000_000_000
    let nowMs = startedAt
    const principals: GridPrincipal[] = [{ id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }]
    const continued: string[] = []
    const turnDriver: Option7TurnDriver = async (req): Promise<readonly InvestigatorAction[]> => {
      nowMs += 1_000
      const isContinuation = req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))
      if (isContinuation) { if (req.turn === 1) continued.push(req.asset.assetId); return [{ tool: 'complete', summary: 'slice done' }] }
      const onEdge = req.asset.origins.includes(EDGE)
      if (req.turn === 1) return [{ tool: 'http_send', principalId: 'member_a', origin: onEdge ? EDGE : LIVE, method: 'POST', path: onEdge ? '/v1/payouts/p1/approve' : '/api/users/u1/role', body: '{}' }]
      return [{ tool: 'complete', summary: 'wave-1 done' }]
    }
    const run = (edgeProtectedOrigins?: readonly string[]) => runOption7V9Engine({
      leadMarketEnabled: false,
      runId: 'run_c11_wave2', allowedOrigins: [EDGE, LIVE], principals, assetConcurrency: 1, maxTurnsPerBranch: 24,
      routes: [route(EDGE, 'POST', '/v1/payouts/:id/approve'), route(LIVE, 'POST', '/api/users/:id/role')],
      codeAuditHypotheses: [{ id: 'wb1', origin: LIVE, method: 'POST', pathTemplate: '/api/users/:id/role', assetKey: 'identity_access', priority: 90, summary: 'role update guard gap', leadSignal: 'high_sibling_diff' }],
      now: () => nowMs, deadlineMs: startedAt + 30 * 60_000, runStartedAtMs: startedAt,
      transport: async req => ({ status: req.origin === EDGE ? 200 : 401, exchangeId: `x_${req.method}_${req.path}`, bodyText: '{}' }),
      verifier: async () => ({ verified: false, reason: 'no differential' }),
      turnDriver, ...(edgeProtectedOrigins ? { edgeProtectedOrigins } : {}),
    })
    continued.length = 0
    const baseline = await run()
    assert.ok(continued.includes('asset_financial_ledger'), `baseline continues the 2xx-mutation edge card: ${continued.join(', ')} / ${baseline.notes.filter(n => n.startsWith('wave-2')).join(' | ')}`)
    continued.length = 0
    const guarded = await run([EDGE])
    assert.ok(!continued.includes('asset_financial_ledger'), `edge-protected card must not receive Wave-2 turns: ${continued.join(', ')}`)
    assert.ok(continued.includes('asset_identity_access'), `live white-box card gets the Wave-2 slot: ${guarded.notes.filter(n => n.startsWith('wave-2')).join(' | ')}`)
    assert.ok(guarded.notes.some(n => n.startsWith('wave-2 round 1') && n.includes('+wb')), 'wave-2 note records the white-box boost')
  })

  // ---------------------------------------------------------------------------------------------------------------
  // Fix 2: Next.js App Router route groups / parallel slots
  // ---------------------------------------------------------------------------------------------------------------

  test('C11-A Fix 2: App Router route groups and parallel slots are stripped (basePath preserved, other literals untouched)', () => {
    assert.equal(isNextAppRouterUrlLessSegment('(backend)'), true)
    assert.equal(isNextAppRouterUrlLessSegment('@modal'), true)
    assert.equal(isNextAppRouterUrlLessSegment('(.)photo'), false, 'intercepting markers are not pure groups')
    assert.equal(isNextAppRouterUrlLessSegment('[slug]'), false)
    assert.deepEqual(stripNextAppRouterUrlLessSegments(['(auth)', '@modal', 'api', '[...slug]']), ['api', '[...slug]'])
    assert.equal(stripNextAppRouterUrlLessPath('/(marketing)/@slot/api/graphql'), '/api/graphql')
    assert.equal(applyBasePath('/portal', `/${stripNextAppRouterUrlLessPath('(backend)/api/graphql')}`), '/portal/api/graphql')

    const graph = extractProgramGraph({ files: [
      { path: 'apps/portal/src/app/(backend)/api/graphql/route.ts', content: 'export async function POST(req: Request) { return Response.json({}) }\n' },
      { path: 'apps/portal/src/app/(app)/@modal/api/items/[id]/route.ts', content: 'export async function GET(req: Request) { return Response.json({}) }\n' },
      { path: 'apps/portal/src/app/api/docs/[...slug]/route.ts', content: 'export async function GET(req: Request) { return Response.json({}) }\n' },
    ] })
    const paths = graph.routes.map(r => `${r.method} ${r.path}`).sort()
    assert.ok(paths.includes('POST /api/graphql'), paths.join(', '))
    assert.ok(paths.includes('GET /api/items/:id'), paths.join(', '))
    assert.ok(paths.includes('GET /api/docs/:slug'), paths.join(', '))
    assert.ok(!paths.some(p => p.includes('(') || p.includes('@')), paths.join(', '))

    assert.equal(normalizeReconRoute('src/app/(shop)/@cart/checkout/[id]/route.ts'.replace(/\/route\.ts$/, '')), '/checkout/:id')
    assert.equal(normalizeReconRoute('/users/@me'), '/users/@me', 'a non-App-Router literal `@me` segment is a real URL segment')
  })

  // ---------------------------------------------------------------------------------------------------------------
  // Fix 3: per-item tolerant salvage of submit_whitebox_hypotheses
  // ---------------------------------------------------------------------------------------------------------------

  const goodItem = { title: 'Role update skips ownership check', routes: ['POST /api/users/:id/role'], priority: 90, assetKey: 'identity_access' }

  test('C11-A Fix 3a: stringified, wrapped, and single-object hypotheses payloads are unwrapped', () => {
    const stringified = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: JSON.stringify([goodItem]) } as unknown as InvestigatorAction])
    assert.equal(stringified.source, 'tool_call'); assert.equal(stringified.items.length, 1)
    const doubleEncoded = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: JSON.stringify(JSON.stringify({ items: [goodItem, goodItem] })) } as unknown as InvestigatorAction])
    assert.equal(doubleEncoded.items.length, 2)
    const nested = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: { items: [goodItem] } } as unknown as InvestigatorAction])
    assert.equal(nested.source, 'tool_call'); assert.equal(nested.items.length, 1)
    const single = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: goodItem } as unknown as InvestigatorAction])
    assert.equal(single.items.length, 1)
    assert.equal(coerceHypothesisList({ dossiers: { results: [goodItem] } })?.length, 1)
    assert.equal(coerceHypothesisList('not json at all'), null)
    // Truncated text still falls through to the truncation recovery (both complete objects kept).
    const truncated = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: `[${JSON.stringify(goodItem)},${JSON.stringify(goodItem)},{"title":"cut` } as unknown as InvestigatorAction])
    assert.equal(truncated.source, 'recovered_truncated_json'); assert.equal(truncated.items.length, 2)
  })

  test('C11-A Fix 3b: each item is normalized independently and malformed items are only counted', () => {
    const fixed = salvageHypothesisItem({
      summary: '  Tenant export lacks scoping  ', routes: 'GET /api/exports/:id', steps: '["control","variant"]', sourceFiles: [{ file: 'src/export.ts', line: 12 }],
      relatedFiles: 7, priority: '85', evidenceSource: 'LLM-Audit', authState: 'Cross Tenant', assetKey: ['bad'],
    })!
    assert.equal(fixed.title, 'Tenant export lacks scoping')
    assert.deepEqual(fixed.routes, ['GET /api/exports/:id'])
    assert.deepEqual(fixed.steps, ['control', 'variant'])
    assert.deepEqual(fixed.sourceFiles, ['src/export.ts:12'])
    assert.equal(fixed.relatedFiles, undefined, 'wrong-typed optional field dropped, not the whole item')
    assert.equal(fixed.priority, 85)
    assert.equal(fixed.evidenceSource, 'llm_audit'); assert.equal(fixed.authState, 'cross_tenant')
    assert.equal(fixed.assetKey, undefined)
    assert.equal(salvageHypothesisItem(JSON.stringify(goodItem))?.title, goodItem.title, 'a JSON-stringified item is parsed')
    const { items, dropped } = salvageHypothesisItems([goodItem, 42, null, { routes: ['GET /x'] }, 'garbage', { name: 'Fallback title' }])
    assert.equal(items.length, 2); assert.equal(dropped, 4)
  })

  test('C11-A Fix 3b/3c: a partially malformed shard keeps valid items, and deterministic leads survive a failed shard', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-c11-salvage-'))
    const put = (rel: string, content: string): void => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), content, 'utf8') }
    try {
      for (const id of ['web', 'api']) put(`apps/${id}/src/index.ts`, 'export function handler(req: any) { return req.body }\n')
      const units: AppAuditUnit[] = [{ appId: 'web', relRoot: 'apps/web', name: 'web' }, { appId: 'api', relRoot: 'apps/api', name: 'api' }]
      const guardAnomalies: GuardAnomalySummary[] = [{ appId: 'api', kind: 'missing_gateway_vs_siblings', severity: 'high', method: 'POST', path: '/internal/jobs', file: 'apps/api/src/index.ts', line: 1, missingGuards: ['gatewayGuard'] }]
      const scaLeads: ScaLeadSummary[] = [{ appId: 'api', packageName: 'synthetic-cms', version: '1.0.0', severity: 'high', matchKind: 'confirmed_config_match', file: 'apps/api/src/index.ts', summary: 'Synthetic advisory surface enabled by config' }]
      const turnDriver: Option7TurnDriver = async req => {
        if (req.branchId.includes('_api')) return [{ tool: 'complete', summary: 'prose only, no JSON' }]
        return [{ tool: 'submit_whitebox_hypotheses', hypotheses: JSON.stringify([
          { title: 'Web form action trusts client role', routes: 'POST /api/profile', priority: '88', authState: 'USER' },
          { routes: ['GET /x'] }, 'not-an-object',
          { title: 'Web export missing owner filter', routes: ['GET /api/exports/:id'], sourceFiles: 'apps/web/src/index.ts:1' },
        ]) } as unknown as InvestigatorAction]
      }
      const res = await runShardedAppAudit({ repoDir: root, appUnits: units, guardAnomalies, scaLeads, allowedOrigins: [LIVE], allowedPersonas: ['member_a'], turnDriver, env: {}, maxFollowUpTurns: 0 })
      const web = res.shardResults.find(r => r.appId === 'web')!
      assert.equal(web.status, 'ok'); assert.equal(web.hypothesesCount, 2); assert.equal(web.droppedItems, 2)
      assert.equal(res.droppedItems, 2)
      assert.ok(res.hypotheses.some(h => h.summary.startsWith('Web form action') && h.routeOrAction === 'POST /api/profile' && h.authState === 'user' && h.priority === 88))
      assert.equal(res.shardResults.find(r => r.appId === 'api')!.status, 'parse_error')
      assert.ok(res.hypotheses.some(h => h.appId === 'api' && h.evidenceSource === 'sibling_diff'), 'sibling_diff lead retained despite the failed shard')
      assert.ok(res.hypotheses.some(h => h.appId === 'api' && h.evidenceSource === 'sca_config'), 'sca_config lead retained despite the failed shard')
    } finally { rmSync(root, { recursive: true, force: true }) }
  })

  // ---------------------------------------------------------------------------------------------------------------
  // Fix 4: actionable sentinel hint + Next-Action 500 circuit exclusion
  // ---------------------------------------------------------------------------------------------------------------

  test('C11-A Fix 4a: anon Authorization denials name the exact synthetic sentinel; the whitelist is unchanged', () => {
    const sentinel = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`
    const anonDenied = validateCallerHeaders({ Authorization: 'Bearer some-real-looking-token-value' }, { allowSyntheticInvalidProbe: true })
    assert.equal(anonDenied.ok, false)
    assert.ok(!anonDenied.ok && anonDenied.reason.includes(`"Authorization: ${sentinel}"`), 'anon denial carries the exact allowed sentinel')
    const personaDenied = validateCallerHeaders({ Authorization: 'Bearer some-real-looking-token-value' }, { allowSyntheticInvalidProbe: false })
    assert.ok(!personaDenied.ok && !personaDenied.reason.includes(SYNTHETIC_INVALID_BEARER_SENTINEL), 'persona arms never get the sentinel hint')
    assert.equal(validateCallerHeaders({ Authorization: sentinel }, { allowSyntheticInvalidProbe: true }).ok, true, 'exact sentinel still admitted on anon')
    assert.equal(validateCallerHeaders({ Authorization: sentinel }, { allowSyntheticInvalidProbe: false }).ok, false, 'sentinel still denied on persona arms')

    const anonHint = renderPolicyRecovery({ reason: 'header_auth_direct', origin: LIVE, principalId: 'anon', header: 'Authorization' }).hint
    assert.match(anonHint, /NEVER pass Authorization\/Proxy-Authorization in headers/)
    assert.ok(anonHint.includes(`"Authorization: ${sentinel}"`))
    assert.ok(!renderPolicyRecovery({ reason: 'header_auth_direct', origin: LIVE, principalId: 'member_a', header: 'Authorization' }).hint.includes(SYNTHETIC_INVALID_BEARER_SENTINEL))

    // Probing guidance stays scoped: only header-presence / missing-gateway auth-guard dossiers name the sentinel (C8 invariant).
    const promptAsset: CrownJewelAsset = { assetId: 'asset_x', category: 'identity_access', title: 't', origins: [LIVE], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1 }
    const guardPrompt = renderAssetOwnerSystemPrompt({ asset: promptAsset, principals: [], allowedOrigins: [LIVE], hasSourceTools: true, codeAuditHypotheses: [
      { id: 'h_gw', origin: LIVE, method: 'POST', pathTemplate: '/v1/tools/fetch', summary: 'checks header presence only', evidenceSource: 'sibling_diff', anomalyKind: 'missing_gateway_vs_siblings', authStrength: 'header_presence_only', authState: 'anon' },
    ] } as unknown as Parameters<typeof renderAssetOwnerSystemPrompt>[0])
    assert.ok(guardPrompt.includes(`Authorization: ${sentinel}`))
    const ordinaryPrompt = renderAssetOwnerSystemPrompt({ asset: promptAsset, principals: [], allowedOrigins: [LIVE], hasSourceTools: true, codeAuditHypotheses: [
      { id: 'h_ord', origin: LIVE, method: 'GET', pathTemplate: '/v1/reports', summary: 'cross-tenant read', evidenceSource: 'llm_audit', authState: 'user' },
    ] } as unknown as Parameters<typeof renderAssetOwnerSystemPrompt>[0])
    assert.ok(!ordinaryPrompt.includes(SYNTHETIC_INVALID_BEARER_SENTINEL))
  })

  async function startStatusServer(): Promise<{ origin: string; close: () => Promise<void> }> {
    const server: Server = createServer((req, res) => {
      const status = Number((req.url ?? '').split('/').pop()) || 200
      req.resume(); req.on('end', () => { res.writeHead(status, { 'content-type': 'application/json' }); res.end('{}') })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as AddressInfo
    return { origin: `http://127.0.0.1:${port}`, close: () => new Promise<void>(resolve => server.close(() => resolve())) }
  }

  test('C11-A Fix 4b: POST + Next-Action HTTP 500s never trip circuit_open; 502s and regular 500s still do', async t => {
    assert.equal(isServerActionPost('post', { 'next-action': 'a'.repeat(40) }), true)
    assert.equal(isServerActionPost('POST', { 'Next-Action': '  ' }), false)
    assert.equal(isServerActionPost('GET', { 'Next-Action': 'abc' }), false)
    assert.equal(isServerActionApplicationError(500, true), true)
    assert.equal(isServerActionApplicationError(502, true), false)
    assert.equal(isServerActionApplicationError(500, false), false)

    const fixture = await startStatusServer()
    t.after(() => fixture.close())
    const broker = new RequestBroker({ admissionEngine: new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } }), circuit5xxThreshold: 2, circuitBackoffBaseMs: 250 })
    t.after(() => broker.closeTransport())
    const opened: string[] = []
    const grant: Grant = {
      origin: fixture.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 50, canRead: c => c === fixture.origin,
      isStateChangeApproved: () => true, audit: (outcome: string) => { if (outcome === 'circuit_open') opened.push(outcome) },
    } as Grant
    const signal = AbortSignal.timeout(10_000)
    const actionHeaders = { 'Next-Action': 'a'.repeat(40), 'Content-Type': 'text/plain;charset=UTF-8' }

    for (let i = 0; i < 4; i += 1) {
      const res = await broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/page/500', headers: actionHeaders, body: '[]' }, grant, signal)
      assert.equal(res.status, 500)
    }
    assert.equal(opened.length, 0, 'Server Action exceptions never count toward circuit_open')
    assert.equal(broker.isCircuitOpen(fixture.origin), false)

    // Regular 500s (no Next-Action) still open the route breaker.
    await broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/plain/500', body: '{}' }, grant, signal)
    await assert.rejects(() => broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/plain/500', body: '{}' }, grant, signal), (err: unknown) => err instanceof BrokerCircuitOpen)
    assert.equal(opened.length, 1)

    // 502s still open the origin breaker even when the request carries Next-Action.
    await broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/gw/502', headers: actionHeaders, body: '[]' }, grant, signal)
    await assert.rejects(() => broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/gw/502', headers: actionHeaders, body: '[]' }, grant, signal), (err: unknown) => err instanceof BrokerCircuitOpen)
    assert.equal(broker.isCircuitOpen(fixture.origin), true)
  })
})
