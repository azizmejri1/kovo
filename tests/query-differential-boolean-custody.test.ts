/**
 * BH14-02: the direct `verify_finding({ oracle: 'sqli_boolean' | 'sqli_error' | 'nosqli', exchangeIds })` path must
 * enforce the same host-minted boolean custody as `proof-receipt.ts` (R3-05): worker-cited exchange ids only name
 * host-stamped `hostBooleanPair` rounds; unstamped, padded, transplanted, foreign-run, or cherry-picked citations
 * are rejected fail-closed with zero persisted findings.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const ROUTE = '/items'
const ROWS = '{"items":[{"name":"alpha"},{"name":"beta"}]}'
const EMPTY = '{"items":[]}'
const BINDING = { origin: ORIGIN, method: 'GET', route: ROUTE, param: 'id' } as const

type BoolArm = 'baseline' | 'true' | 'false'

interface TwinOpts {
  runId?: string
  /** Host runId the pair was minted under (default: the log runId). */
  mintRunId?: string
  rounds?: number
  /** Clean twin: the false arm returns the same rows as the true arm. */
  hardened?: boolean
}

/** Host-stamped `ctx.prove.booleanDiff` rounds: one baseline + N true/false rounds on one minted pair. */
function stampedTwin(opts: TwinOpts = {}) {
  const runId = opts.runId ?? 'run-qd-custody'
  const log = new HostFactLog({ runId })
  const pair = defaultHostMintedOracle.mintBooleanPair('10', {
    style: 'numeric',
    binding: { runId: opts.mintRunId ?? runId, ...BINDING },
  })
  const record = (exchangeId: string, arm: BoolArm, body: string) => {
    const stamp = defaultHostMintedOracle.stampBooleanPairArm(pair, arm, { ...BINDING, exchangeId })
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `${ROUTE}?id=${encodeURIComponent(stamp.mintedValue)}`,
      status: 200,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: 'user-a',
      hostBooleanPair: stamp,
    })
    return stamp
  }
  record('b', 'baseline', ROWS)
  const ids = ['b']
  for (let r = 1; r <= (opts.rounds ?? 2); r += 1) {
    record(`t${r}`, 'true', ROWS)
    record(`f${r}`, 'false', opts.hardened ? ROWS : EMPTY)
    ids.push(`t${r}`, `f${r}`)
  }
  return { log, ids, runId, pair }
}

/** Five ordinary worker-chosen filter requests (no host-minted stamps): the BH14-02 bypass shape. */
function unstampedFilterLog() {
  const log = new HostFactLog({ runId: 'run-qd-unstamped' })
  const rec = (exchangeId: string, pathAndQuery: string, body: string) =>
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
      status: 200,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: 'user-a',
    })
  rec('u_b', `${ROUTE}?id=10`, ROWS)
  rec('u_t1', `${ROUTE}?id=10&ignored=a`, ROWS)
  rec('u_f1', `${ROUTE}?id=10&filter=`, EMPTY)
  rec('u_t2', `${ROUTE}?id=10&ignored=b`, ROWS)
  rec('u_f2', `${ROUTE}?id=10&filter=%20`, EMPTY)
  return { log, ids: ['u_b', 'u_t1', 'u_f1', 'u_t2', 'u_f2'] }
}

async function verify(
  oracle: 'sqli_boolean' | 'sqli_error' | 'nosqli',
  log: HostFactLog,
  exchangeIds: readonly string[],
) {
  const persisted: unknown[] = []
  const sink = {
    confirm(outcome: unknown) {
      persisted.push(outcome)
      return { findingId: 'f-qd', created: true }
    },
  } as unknown as FindingSink
  const res = await verifyNonAuthzFinding({ oracle, factLog: log, exchangeIds, sink })
  return { res, persisted }
}

describe('query_differential exchangeIds path enforces host-minted boolean custody', () => {
  test('host-stamped baseline + two true/false rounds confirms (true positive twin)', async () => {
    const twin = stampedTwin()
    const { res, persisted } = await verify('sqli_boolean', twin.log, twin.ids)
    assert.equal(res.verified, true, JSON.stringify(res))
    assert.equal(persisted.length, 1)
  })

  test('hardened clean twin with genuine stamps is rejected (0 FP)', async () => {
    const twin = stampedTwin({ hardened: true })
    const { res, persisted } = await verify('sqli_boolean', twin.log, twin.ids)
    assert.equal(res.verified, false)
    assert.equal(persisted.length, 0)
  })

  for (const oracle of ['sqli_boolean', 'sqli_error', 'nosqli'] as const) {
    test(`${oracle}: five unstamped worker filter exchanges are rejected fail-closed`, async () => {
      const { log, ids } = unstampedFilterLog()
      const { res, persisted } = await verify(oracle, log, ids)
      assert.equal(res.verified, false)
      assert.equal(!res.verified && res.failureCode, 'host_boolean_pair_custody_missing')
      assert.equal(!res.verified && res.rejectedBy, 'verify_finding_custody')
      assert.equal(persisted.length, 0)
    })
  }

  test('an unstamped exchange padded into stamped host rounds is rejected', async () => {
    const twin = stampedTwin()
    twin.log.recordExchange({
      exchangeId: 'pad',
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `${ROUTE}?id=10&filter=`,
      status: 200,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: EMPTY,
      actor: 'user-a',
    })
    const ids = ['b', 't1', 'f1', 't2', 'pad']
    const { res, persisted } = await verify('sqli_boolean', twin.log, ids)
    assert.equal(!res.verified && res.failureCode, 'host_boolean_pair_custody_missing')
    assert.equal(persisted.length, 0)
  })

  test('citing a cherry-picked subset of host rounds is rejected (C-7)', async () => {
    const twin = stampedTwin({ rounds: 3 })
    const { res, persisted } = await verify('sqli_boolean', twin.log, twin.ids.slice(0, 5))
    assert.equal(!res.verified && res.failureCode, 'uncited_boolean_pair_round')
    assert.equal(persisted.length, 0)
  })

  test('a stamp minted under a foreign run fails host verification', async () => {
    const twin = stampedTwin({ runId: 'run-qd-victim', mintRunId: 'run-qd-attacker' })
    const { res, persisted } = await verify('sqli_boolean', twin.log, twin.ids)
    assert.equal(!res.verified && res.failureCode, 'host_boolean_pair_custody_rejected')
    assert.equal(persisted.length, 0)
  })

  test('a stamp transplanted onto a worker-chosen exchange fails host verification', async () => {
    const twin = stampedTwin()
    const log = new HostFactLog({ runId: twin.runId })
    for (const f of twin.log.orderedExchanges()) {
      // Re-record f2 under a new id with an empty filter request but the original exchange's stamp.
      const forged = f.exchangeId === 'f2'
      log.recordExchange({
        exchangeId: forged ? 'forged' : f.exchangeId,
        origin: f.origin,
        method: f.method,
        pathAndQuery: f.pathAndQuery,
        status: f.status ?? 200,
        requestHeaders: {},
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: f.rawResponseBody ?? '',
        actor: 'user-a',
        ...(f.hostBooleanPair ? { hostBooleanPair: f.hostBooleanPair } : {}),
      })
    }
    const ids = ['b', 't1', 'f1', 't2', 'forged']
    const { res, persisted } = await verify('sqli_boolean', log, ids)
    assert.equal(!res.verified && res.failureCode, 'host_boolean_pair_custody_rejected')
    assert.equal(persisted.length, 0)
  })
})
