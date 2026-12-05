/**
 * Bug-hunt iter 8 (P1 zero-FP): the `jwt_oauth` trace adapter must never default to `unverified_signature` when no
 * forged compact JWT was presented. Legitimate per-persona exchanges (non-JWT sessions or each persona's own genuine
 * token) differ in credential fingerprint and status, but are never a forged-credential bypass.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, test } from 'node:test'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import {
  buildNonAuthzCustodyFromFactLog,
  observeJwtTamper,
  verifyNonAuthzFinding,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'

const ORIGIN = 'http://127.0.0.1:4599'
const SECRET = 'bh8-loopback-jwt-secret'
const ACCOUNT = JSON.stringify({ id: 7, email: 'owner@example.test', plan: 'pro' })
const DENIED = JSON.stringify({ error: 'unauthorized' })

const seg = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const signed = (claims: object, header: object = { alg: 'HS256', typ: 'JWT' }) => {
  const hp = `${seg(header)}.${seg(claims)}`
  return `${hp}.${createHmac('sha256', SECRET).update(hp).digest('base64url')}`
}

function arm(
  id: string,
  actor: string | null,
  status: number,
  headers: Record<string, string>,
): HostExchangeFactInput {
  return {
    exchangeId: id,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/account',
    status,
    actor,
    requestHeaders: headers,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: status === 200 ? ACCOUNT : DENIED,
  }
}

async function verify(arms: readonly HostExchangeFactInput[]) {
  const log = new HostFactLog()
  for (const a of arms) log.recordExchange(a)
  const facts = log.orderedExchanges(arms.map(a => a.exchangeId))
  const adjudicated = dispatchNonAuthzCustody(buildNonAuthzCustodyFromFactLog('jwt_oauth', facts))
  const settled = await verifyNonAuthzFinding({
    oracle: 'jwt_oauth',
    factLog: log,
    exchangeIds: arms.map(a => a.exchangeId),
  })
  return { facts, adjudicated, settled }
}

describe('jwt_oauth trace adapter fails closed without a witnessed forged JWT', () => {
  test('FP pin: three legitimate non-JWT persona exchanges (200 / 403 / 200 same shape) are rejected', async () => {
    const { facts, adjudicated, settled } = await verify([
      arm('ex-a', 'alice', 200, { cookie: 'sid=alice-session-0001' }),
      arm('ex-b', 'bob', 403, { cookie: 'sid=bob-session-0002' }),
      arm('ex-c', 'carol', 200, { cookie: 'sid=carol-session-0003' }),
    ])
    assert.deepEqual(observeJwtTamper(facts[0], facts[2]), {
      ok: false,
      code: 'missing_tampered_jwt',
    })
    assert.equal(settled.verified, false)
    assert.ok(
      !settled.verified && settled.failureCode === 'missing_tampered_jwt',
      JSON.stringify(settled),
    )
    assert.equal(adjudicated.confirmed, false)
    assert.match(adjudicated.reasonCode, /unknown_tamper_kind$/)
  })

  test('FP pin: different authenticated personas presenting their own genuine tokens are rejected', async () => {
    const { facts, adjudicated, settled } = await verify([
      arm('ex-a', 'alice', 200, { authorization: `Bearer ${signed({ sub: 'alice' })}` }),
      arm('ex-b', null, 401, { authorization: 'Bearer expired-session-0000' }),
      arm('ex-c', 'carol', 200, { authorization: `Bearer ${signed({ sub: 'carol' })}` }),
    ])
    assert.deepEqual(observeJwtTamper(facts[0], facts[2]), {
      ok: false,
      code: 'jwt_tamper_not_observed',
    })
    assert.ok(
      !settled.verified && settled.failureCode === 'jwt_tamper_not_observed',
      JSON.stringify(settled),
    )
    assert.equal(adjudicated.confirmed, false)
  })

  test('FP pin: an anonymous probe replaying a persona genuine token is not a forgery', async () => {
    const carol = signed({ sub: 'carol' })
    const log = new HostFactLog()
    for (const a of [
      arm('ex-x', 'carol', 200, { authorization: `Bearer ${carol}` }),
      arm('ex-a', 'alice', 200, { authorization: `Bearer ${signed({ sub: 'alice' })}` }),
      arm('ex-b', null, 401, { authorization: 'Bearer expired-session-0000' }),
      arm('ex-c', null, 200, { authorization: `Bearer ${carol}` }),
    ])
      log.recordExchange(a)
    const replay = await verifyNonAuthzFinding({
      oracle: 'jwt_oauth',
      factLog: log,
      exchangeIds: ['ex-a', 'ex-b', 'ex-c'],
    })
    assert.ok(
      !replay.verified && replay.failureCode === 'jwt_tamper_not_observed',
      JSON.stringify(replay),
    )
  })

  test('TP: alg-none and corrupted-signature forgeries on a 401-enforcing route still confirm', async () => {
    const genuine = signed({ sub: 'alice' })
    const [h, p, sig] = genuine.split('.') as [string, string, string]
    const corrupted = `${h}.${p}.${sig.slice(0, -4)}AAAA`
    const forgedClaim = `${h}.${seg({ sub: 'alice', role: 'admin' })}.${sig}`
    const cases = [
      [`${seg({ alg: 'none', typ: 'JWT' })}.${p}.`, 'alg_none'],
      [corrupted, 'unverified_signature'],
      [forgedClaim, 'tampered_claim'],
    ] as const
    for (const [forged, kind] of cases) {
      const { facts, settled } = await verify([
        arm('ex-a', 'alice', 200, { authorization: `Bearer ${genuine}` }),
        arm('ex-b', null, 401, { authorization: 'Bearer expired-session-0000' }),
        arm('ex-c', 'alice', 200, { authorization: `Bearer ${forged}` }),
      ])
      assert.deepEqual(observeJwtTamper(facts[0], facts[2]), { ok: true, kind })
      assert.equal(settled.verified, true, `${kind}: ${JSON.stringify(settled)}`)
      assert.ok(settled.verified && settled.oracleId === 'jwt_oauth_bypass')
    }
  })
})
