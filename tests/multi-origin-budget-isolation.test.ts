import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { BrokerCircuitOpen, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerLoadEvent, Grant, Transport } from '../src/server/boundary/transport/broker.ts'
import {
  computeCredentialFingerprint,
  isWireTimeout,
  OriginBudgetBreaker,
  resolveRunOriginBudgetBreaker,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { OriginBudgetBreakerConfig } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'

function grantFor(origins: readonly string[]): Grant {
  const allowed = new Set(origins)
  return { origin: origins[0]!, tier: 1, allowLocalLab: false, canRead: o => allowed.has(o), audit: () => undefined, maxRpsPerOrigin: 100 }
}

function brokerWith(transport: Transport, originBudgetBreaker: OriginBudgetBreakerConfig, events: BrokerLoadEvent[]): RequestBroker {
  return new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport,
    targetClassOverride: 'loopback',
    circuit5xxThreshold: 1_000, // prove the tarpit quarantine, not the legacy 5xx/reset breaker
    originBudgetBreaker,
    onLoadEvent: e => { events.push(e) },
  })
}

const ok = async () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' })
const wireTimeout = () => Object.assign(new Error('wire deadline elapsed'), { name: 'TimeoutError' })

describe('multi-origin pre-dial wire budget isolation', () => {
  it('a 50-XHR burst under cap 60 dials at most 60 times, then halts pre-dial with budget_exhausted', async () => {
    const runId = 'run-budget-burst'
    const origin = 'https://app.lab'
    let dials = 0
    const events: BrokerLoadEvent[] = []
    const broker = brokerWith(async () => { dials += 1; return ok() }, { wireBurstRequests: 60 }, events)
    const burst = () => Promise.allSettled(Array.from({ length: 50 }, (_, i) =>
      broker.executeHttp({ origin, method: 'GET', pathAndQuery: `/api/xhr/${i}`, runId }, grantFor([origin]), AbortSignal.timeout(5_000))))

    const first = await burst()
    assert.equal(first.filter(r => r.status === 'fulfilled').length, 50)
    assert.equal(dials, 50)

    const second = await burst()
    const rejected = second.filter((r): r is PromiseRejectedResult => r.status === 'rejected')
    assert.equal(dials, 60, 'strict broker permits never exceed the cap')
    assert.equal(second.length - rejected.length, 10)
    assert.equal(rejected.length, 40)
    for (const r of rejected) {
      assert.ok(r.reason instanceof BrokerCircuitOpen)
      assert.match(r.reason.reason, /budget_exhausted/)
    }
    assert.equal(resolveRunOriginBudgetBreaker(runId)?.remaining(origin), 0)
    assert.deepEqual(events.filter(e => e.kind === 'broker.wire_budget_exhausted').map(e => [e.origin, e.runId]), [[origin, runId]])

    runAllRunDisposers(runId)
    assert.equal(resolveRunOriginBudgetBreaker(runId), undefined, 'run disposer drops the run-scoped breaker')
  })

  it('quarantines tarpit.lab after consecutive wire timeouts while api.lab completes 100% of its calls', async () => {
    const runId = 'run-budget-tarpit'
    const tarpit = 'https://tarpit.lab'
    const api = 'https://api.lab'
    const dials = { tarpit: 0, api: 0 }
    const events: BrokerLoadEvent[] = []
    const broker = brokerWith(async url => {
      if (url.hostname === 'tarpit.lab') {
        dials.tarpit += 1
        throw wireTimeout()
      }
      dials.api += 1
      return ok()
    }, { tarpitConsecutiveTimeouts: 3 }, events)
    const grant = grantFor([tarpit, api])
    const call = (origin: string, i: number) =>
      broker.executeHttp({ origin, method: 'GET', pathAndQuery: `/v1/items/${i}`, runId }, grant, AbortSignal.timeout(5_000))

    const tarpitOutcomes: string[] = []
    const tarpitSequence = (async () => {
      for (let i = 0; i < 10; i += 1) {
        try { await call(tarpit, i); tarpitOutcomes.push('ok') } catch (err) {
          tarpitOutcomes.push(err instanceof BrokerCircuitOpen ? err.reason : isWireTimeout(err) ? 'timeout' : 'other')
        }
      }
    })()
    const apiResults = await Promise.allSettled(Array.from({ length: 30 }, (_, i) => call(api, i)))
    await tarpitSequence

    assert.deepEqual(tarpitOutcomes.slice(0, 3), ['timeout', 'timeout', 'timeout'])
    assert.ok(tarpitOutcomes.slice(3).every(o => /origin_quarantined/.test(o)), JSON.stringify(tarpitOutcomes))
    assert.equal(dials.tarpit, 3, 'quarantined origin is never dialed again')
    assert.equal(apiResults.filter(r => r.status === 'fulfilled' && r.value.status === 200).length, 30)
    assert.equal(dials.api, 30)
    const breaker = resolveRunOriginBudgetBreaker(runId)
    assert.equal(breaker?.isQuarantined(tarpit), true)
    assert.equal(breaker?.isQuarantined(api), false)
    assert.equal(breaker?.remaining(tarpit), 0)
    assert.deepEqual(events.filter(e => e.kind === 'broker.origin_quarantined').map(e => e.origin), [tarpit])
    runAllRunDisposers(runId)
  })

  it('quarantines on a sustained latency EWMA and a fast completion resets the timeout streak', () => {
    let t = 0
    const breaker = new OriginBudgetBreaker({ tarpitThresholdMs: 1_000, tarpitConsecutiveTimeouts: 3, now: () => t })
    const slow = 'https://slow.lab', fast = 'https://fast.lab'
    for (let i = 0; i < 2; i += 1) assert.equal(breaker.recordLatency(slow, 5_000).newlyQuarantined, false)
    assert.equal(breaker.recordLatency(slow, 5_000).newlyQuarantined, true)
    assert.deepEqual(breaker.tryAcquireWirePermit(slow), { ok: false, reason: 'origin_quarantined', firstDenial: false })

    breaker.recordTimeout(fast); breaker.recordTimeout(fast)
    t += 100
    breaker.recordLatency(fast, 20) // completed after the last timeout -> streak resets
    assert.equal(breaker.recordTimeout(fast).newlyQuarantined, false)
    t += 5
    assert.equal(breaker.recordLatency(fast, 50).consecutiveTimeouts, 1, 'a dial whose own timeout landed in-flight never resets the streak')
    assert.equal(breaker.isQuarantined(fast), false)
    assert.ok(breaker.tryAcquireWirePermit(fast).ok)
    assert.equal(breaker.tryAcquireWirePermit(fast, 0).ok, true, 'non-positive cost still debits one permit')
  })
})

describe('principal credentialFingerprint (alias-invariant, secret-free)', () => {
  const apiKey = 'kovo-synthetic-api-key-alpha-01'
  const sessionId = 'sess_7HqX2mPz9KcVt4WbN8rLy3Ja'

  it('hashes two aliases sharing one session / API key identically and distinct principals differently', () => {
    const aliasA = computeCredentialFingerprint({ Authorization: `Bearer ${apiKey}`, 'x-kovo-persona': 'alice', 'user-agent': 'a' })
    const aliasB = computeCredentialFingerprint({ authorization: `bearer ${apiKey}`, 'x-kovo-persona': 'alice-admin-alias', accept: 'json' })
    assert.equal(aliasA, aliasB)
    assert.match(aliasA, /^[0-9a-f]{32}$/)

    const cookieA = computeCredentialFingerprint({}, `sid=${sessionId}; theme=dark; XSRF-TOKEN=rotating-token-0001`)
    const cookieB = computeCredentialFingerprint({ cookie: `XSRF-TOKEN=rotating-token-0002; sid=${sessionId}`, 'x-csrf-token': 'per-request-0002' })
    assert.equal(cookieA, cookieB, 'rotating CSRF material and trivial cookies never split one principal')

    assert.notEqual(computeCredentialFingerprint({ 'x-api-key': apiKey }), computeCredentialFingerprint({ 'x-api-key': `${apiKey}x` }))
    assert.notEqual(computeCredentialFingerprint({}, `sid=${sessionId}`), computeCredentialFingerprint({}, `sid=${sessionId.toLowerCase()}`))
    assert.notEqual(computeCredentialFingerprint({ 'x-api-key': apiKey }), computeCredentialFingerprint({ 'x-auth-token': apiKey }), 'header slot is bound')
  })

  it("returns 'anon' for unauthenticated requests and never contains raw secret substrings", () => {
    assert.equal(computeCredentialFingerprint({}), 'anon')
    assert.equal(computeCredentialFingerprint({ accept: 'text/html', 'x-csrf-token': 'abc123abc123' }, 'theme=dark; lang=en'), 'anon')
    const fps = [
      computeCredentialFingerprint({ authorization: `Bearer ${apiKey}` }),
      computeCredentialFingerprint({ 'x-tenant-auth': sessionId }, `sid=${sessionId}`),
    ]
    for (const fp of fps) {
      for (const secret of [apiKey, sessionId]) {
        for (let i = 0; i + 6 <= secret.length; i += 1) assert.ok(!fp.includes(secret.slice(i, i + 6)), 'no 6-char secret window leaks')
      }
    }
  })

  it('the broker stamps principalCredentialFingerprint on exchanges and syncs observed CSRF tokens into the jar', async () => {
    const runId = 'run-budget-fingerprint'
    const origin = 'https://api.lab'
    const seen: Array<Record<string, string>> = []
    const broker = brokerWith(async (_url, _addr, _signal, options) => { seen.push({ ...(options?.headers ?? {}) }); return ok() }, {}, [])
    const grant = grantFor([origin])
    const base = { origin, method: 'GET', runId, session: 's1' } as const
    const anon = await broker.executeHttp({ ...base, pathAndQuery: '/me' }, grant, AbortSignal.timeout(5_000))
    assert.equal(anon.principalCredentialFingerprint, 'anon')
    const keyed = await broker.executeHttp({ ...base, pathAndQuery: '/me', headers: { 'x-api-key': apiKey } }, grant, AbortSignal.timeout(5_000))
    assert.equal(keyed.principalCredentialFingerprint, computeCredentialFingerprint({ 'x-api-key': apiKey }))
    assert.match(keyed.credentialFingerprint ?? '', /^[0-9a-f]{64}$/, 'kernel-consumed session fingerprint is unchanged')

    const scope = { runId, session: 's1' }
    assert.equal(broker.syncObservedCsrfToken(origin, { runId, session: 'no-such-jar' }, 'tok-observed-1', 'meta'), null)
    const g1 = broker.syncObservedCsrfToken(origin, scope, 'tok-observed-1', 'meta')
    const g2 = broker.syncObservedCsrfToken(`${origin}/settings/index`, scope, 'tok-observed-2', 'hidden_input')
    assert.ok(typeof g1 === 'number' && typeof g2 === 'number' && g2 > g1, 'generation stamps are monotonic')
    await broker.executeHttp({ ...base, pathAndQuery: '/settings/profile', csrfBind: true }, grant, AbortSignal.timeout(5_000))
    assert.equal(seen.at(-1)?.['x-csrf-token'], 'tok-observed-2')
    await broker.executeHttp({ ...base, pathAndQuery: '/other', csrfBind: true }, grant, AbortSignal.timeout(5_000))
    assert.equal(seen.at(-1)?.['x-csrf-token'], 'tok-observed-1')
    runAllRunDisposers(runId)
  })
})
