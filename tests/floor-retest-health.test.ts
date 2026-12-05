/**
 * LENS-C-02: a persisted `oob_callback` recipe retest carries no live OOB channel, so a benign control canary
 * passes vacuously and only `delivered_callback` fails. That absence of a callback is never evidence of a fix:
 * both `retestPersistedRecipe` and `classifyRetestHealth` must report `inconclusive`, never `fixed`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  classifyRetestHealth,
  retestPersistedRecipe,
} from '../src/server/verify/floor/floor-recipe-engine.ts'

import { isUnconfirmedOobRetest } from '../src/server/retest-health.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4498'

test('LENS-C-02: oob_callback retest with a controlToken against a 2xx target is inconclusive, never fixed', async () => {
  const broker = new RequestBroker({
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"queued":true}',
    }),
  })
  const res = await retestPersistedRecipe({
    envelope: {
      recipeId: 'oob_callback',
      args: {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/fetch',
        vulnClass: 'ssrf',
        token: 'kovo-canary-0123456789abcdef01234567',
        controlToken: 'kovo-canary-fedcba9876543210fedcba98',
      },
    },
    specKind: 'http_chain',
    vulnClass: 'ssrf',
    endpoint: '/api/fetch',
    origin: ORIGIN,
    broker,
    grant: makeLabGrant(ORIGIN, { tier: 3 }),
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(res.verdict, 'inconclusive')
  assert.notEqual(res.verdict, 'fixed')
  assert.equal(res.replay.outcome.confirmed, false)
  const execution = res.execution
  assert.ok(execution, 'the recipe executed (both control and probe arms were sent)')
  assert.ok(execution.result.steps.some(step => step.arm === 'control'))
  assert.ok(execution.failure?.missingRoles?.includes('delivered_callback'))
  const health = classifyRetestHealth(execution)
  assert.equal(health.healthy, false)
  assert.notEqual(health.failureReason, 'claim_not_reproduced')
})

test('LENS-C-02: isUnconfirmedOobRetest flags oob_callback and any missing delivered_callback role', () => {
  assert.equal(isUnconfirmedOobRetest('oob_callback', []), true)
  assert.equal(isUnconfirmedOobRetest('xxe_blind', ['delivered_callback']), true)
  assert.equal(isUnconfirmedOobRetest('access_boundary', ['denied_control']), false)
})
