/**
 * `storage/oob-relay.ts` is a facade over cohesive `oob-relay-*.ts` sub-modules: public types,
 * IP helpers / per-IP limiter, row decoding, and the `OobRelay` class chain
 * (state -> ingest -> correlate). This suite locks the facade's runtime surface, the chain shape
 * (one definition per method, facade adds only the option-resolving constructor), and smoke-checks
 * benign-canary ingest + correlation across the layer seams so the split stays behavior-preserving.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'

import * as facade from '../src/server/storage/oob-relay.ts'
import { OobRelayCorrelator } from '../src/server/storage/oob-relay-correlate.ts'
import { OobRelayIngest } from '../src/server/storage/oob-relay-ingest.ts'
import * as ipModule from '../src/server/storage/oob-relay-ip.ts'
import { OobRelayState } from '../src/server/storage/oob-relay-state.ts'

const FACADE_RUNTIME_EXPORTS = [
  'DEFAULT_CLAIMED_CALLBACK_TTL_MS',
  'DEFAULT_UNCLAIMED_CALLBACK_TTL_MS',
  'MAX_STORED_CLAIMED_OOB_CALLBACKS',
  'MAX_STORED_OOB_REJECTIONS',
  'MAX_STORED_UNCLAIMED_OOB_CALLBACKS',
  'OobProfileError',
  'OobRelay',
  'assertPublicProfileStartable',
  'defaultOobWindowMs',
  'ipInAllowlist',
  'resolveOobRelayProfile',
  'summarizeOobRelayStatus',
]

const CHAIN = [OobRelayState, OobRelayIngest, OobRelayCorrelator, facade.OobRelay]

const ownMethods = (c: { prototype: object }): string[] =>
  Object.getOwnPropertyNames(c.prototype).filter(name => name !== 'constructor')

const canaryToken = (): string => `kovo-canary-${randomBytes(12).toString('hex')}`

describe('oob-relay module split', () => {
  test('facade exposes exactly the pre-split runtime surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
    assert.strictEqual(facade.ipInAllowlist, ipModule.ipInAllowlist)
  })

  test('OobRelay is the leaf of a single state -> ingest -> correlate chain', () => {
    for (let i = 1; i < CHAIN.length; i += 1) {
      assert.strictEqual(Object.getPrototypeOf(CHAIN[i]), CHAIN[i - 1])
    }
    assert.deepEqual(ownMethods(facade.OobRelay), [], 'facade only adds the constructor')
    const seen = new Map<string, string>()
    for (const layer of CHAIN) {
      for (const name of ownMethods(layer)) {
        assert.ok(!seen.has(name), `${name} defined in both ${seen.get(name)} and ${layer.name}`)
        seen.set(name, layer.name)
      }
    }
    for (const name of ['recordCallback', 'subscribe', 'correlate', 'promoteLate', 'status']) {
      assert.ok(seen.has(name), `${name} lives on the chain`)
    }
  })

  test('facade resolves defaults and budgets into the state layer', () => {
    const relay = new facade.OobRelay({ env: {} })
    try {
      assert.ok(relay instanceof OobRelayState)
      const status = relay.status()
      assert.equal(status.mode, 'loopback')
      assert.equal(status.immediateMs, 3_000)
      assert.equal(status.windowMs, facade.defaultOobWindowMs)
      assert.equal(relay.directory, null)
      assert.equal(facade.summarizeOobRelayStatus(status).quotaDropped, 0)
    } finally {
      relay.close()
    }
  })

  test('benign canary ingest, per-IP limiting and immediate correlation cross the seams', async () => {
    let now = 1_000_000
    const relay = new facade.OobRelay({
      env: {},
      now: () => now,
      immediateMs: 0,
      maxCallbacksPerIpWindow: 1,
    })
    try {
      const runId = randomUUID()
      const token = canaryToken()
      relay.registerCanary({ token, canaryId: 'canary-1', runId })
      assert.equal(
        relay.recordCallback({ token: canaryToken(), sourceIp: '10.0.0.9' }).accepted,
        false,
      )
      const first = relay.recordCallback({
        token,
        sourceIp: '10.0.0.1',
        path: '/benign-canary',
        artifact: 'exchange-1',
      })
      assert.equal(first.accepted, true)
      const limited = relay.recordCallback({ token, sourceIp: '10.0.0.1', path: '/second' })
      assert.equal(limited.accepted, false)
      if (!limited.accepted) assert.equal(limited.rejection.reason, 'ip_rate_limited')
      assert.equal(relay.quotaTelemetry().droppedPerIp, 1)

      now += 5
      const result = await relay.correlate({
        runId,
        assignmentId: 'a1',
        canaryId: 'canary-1',
        token,
        artifact: 'exchange-1',
      })
      assert.equal(result.matched, true)
      assert.equal(result.stage, 'immediate')
      assert.equal(relay.subscription(result.subscription.id).status, 'promoted')
      assert.equal(
        relay.rejections().some(r => r.reason === 'unknown_token'),
        true,
      )

      assert.deepEqual(relay.unsubscribeRun(runId), {
        runId,
        expiredSubscriptions: 0,
        removedBindings: 1,
      })
    } finally {
      relay.close()
    }
    assert.throws(
      () =>
        relay.subscribe({
          runId: 'r',
          assignmentId: 'a',
          canaryId: 'c',
          token: canaryToken(),
          artifact: 'x',
        }),
      /closed/,
    )
  })
})
