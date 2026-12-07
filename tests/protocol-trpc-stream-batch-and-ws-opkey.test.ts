/**
 * BH31-02 / BH31-03 protocol identity pins (defensive QA, pure in-process, no network).
 *
 * - tRPC v10 `httpBatchStreamLink` replies (`{"0":..,"1":..}`) must feed the public-route veto exactly like array
 *   batch replies, so an anonymous control that already reads the operation vetoes the same-operation variant.
 * - GraphQL-over-WS opIds must stay `PROTOCOL_OP_ID_RE`-shaped so `mintOperationKey` / `splitOperationSuffix`
 *   round-trip them losslessly and distinct subscriptions never collapse to a bare `WS /graphql` identity.
 * - R3-05 review: the `|` separator is outside the WS frame-type grammar, so a plain frame whose type spells the
 *   subscription opId tail (decoy frame-type alias) never shares the subscription's kernel operationKey.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  decodeProtocolRequest,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { mintOperationKey, splitOperationSuffix } from '../src/server/protocol/operation-key.ts'
import {
  buildEvidenceFactGraph,
  verifyControlBeforeProbe,
} from '../src/server/kernel/fact-graph/index.ts'

interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestJson?: unknown
  readonly status: number
  readonly body: string
  readonly responseHeaders?: Record<string, string>
}
interface Pin {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly exchanges: readonly PinExchange[]
}
const corpus = join(import.meta.dirname, 'parity', 'corpus')
const loadPin = (id: string): Pin =>
  JSON.parse(readFileSync(join(corpus, `${id}.json`), 'utf8')) as Pin
const exOf = (pin: Pin, id: string): PinExchange => pin.exchanges.find(e => e.id === id)!
const reqOf = (e: PinExchange): ProtocolRequestInput => ({
  method: e.method,
  path: e.pathAndQuery,
  body: e.requestJson,
})
const resOf = (e: PinExchange) => ({ status: e.status, body: e.body, headers: e.responseHeaders })

const trpcBatch = (procs: string): ProtocolRequestInput => ({
  method: 'GET',
  path: `/api/trpc/${procs}?batch=1&input=${encodeURIComponent(JSON.stringify({ 0: { json: { id: 'rec_7' } } }))}`,
})
const ok = (json: unknown) => ({ result: { data: { json } } })
const denied = {
  error: {
    json: { message: 'denied', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403 } },
  },
}
const record = { id: 'rec_7', owner_id: 'user_a', title: 'Quarterly filing' }
const viewer = { id: 'usr_b', tenant_id: 'tenant-b' }

describe('BH31-02 tRPC streaming-batch replies feed the public-route veto', () => {
  const probeReq = trpcBatch('viewer.me,record.get')
  const probeRes = { status: 200, json: [ok(viewer), ok(record)] }

  test('anonymous numeric-keyed streaming reply serving the target op vetoes the variant', () => {
    const anonRes = { status: 200, json: { 0: denied, 1: ok(record) } }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(probeReq, anonRes, probeReq, probeRes),
      true,
    )
  })

  test('streaming and array anon replies are credited identically', () => {
    const arrayRes = { status: 200, json: [denied, ok(record)] }
    const streamRes = { status: 200, json: { 0: denied, 1: ok(record) } }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(probeReq, streamRes, probeReq, probeRes),
      protocolOperationsOverlapForPublicVeto(probeReq, arrayRes, probeReq, probeRes),
    )
  })

  test('anonymous streaming reply denying every op does not veto', () => {
    const anonRes = { status: 200, json: { 0: denied, 1: denied } }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(probeReq, anonRes, probeReq, probeRes),
      false,
    )
  })

  test('streaming probe reply narrows the probe to its data-bearing sub-operations', () => {
    const anonReq = trpcBatch('viewer.me')
    const anonRes = { status: 200, json: { 0: ok(viewer) } }
    const streamProbe = { status: 200, json: { 0: denied, 1: ok(record) } }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(anonReq, anonRes, probeReq, streamProbe),
      false,
    )
  })

  test('non-canonical or mixed anon streaming keys fail closed (veto)', () => {
    for (const json of [
      { 0: denied, '01': ok(record) },
      { 0: denied, 1: denied, extra: ok(record) },
    ]) {
      assert.equal(
        protocolOperationsOverlapForPublicVeto(probeReq, { status: 200, json }, probeReq, probeRes),
        true,
      )
    }
  })
})

describe('BH31-03 GraphQL-over-WS opIds round-trip through the canonical operation key', () => {
  const wsGql = (query: string, type = 'subscribe'): ProtocolRequestInput => ({
    method: 'WS',
    path: '/graphql',
    headers: {},
    body: JSON.stringify({ id: '1', type, payload: { query, variables: { room: 'r1' } } }),
  })
  const added = decodeProtocolRequest(wsGql('subscription { messageAdded { id } }'))
  const joined = decodeProtocolRequest(wsGql('subscription { memberJoined { id } }'))

  test('opId carries no fragment separator and keeps the GraphQL operation', () => {
    assert.equal(added.transport, 'ws')
    assert.match(added.opId, /^msg:subscribe\|gql:/)
    assert.ok(!added.opId.includes('#'))
  })

  test('mintOperationKey round-trips losslessly through splitOperationSuffix', () => {
    for (const d of [
      added,
      joined,
      decodeProtocolRequest(wsGql('mutation { postMessage(text: "x") { id } }', 'start')),
    ]) {
      const minted = mintOperationKey(d)
      assert.equal(minted, d.operationKey)
      const endpoint = minted.slice('WS '.length)
      assert.deepEqual(splitOperationSuffix(endpoint), { path: '/graphql', opId: d.opId })
      assert.equal(mintOperationKey({ method: 'WS', endpoint }), minted)
    }
  })

  test('distinct subscriptions stay disjoint (no bare WS /graphql collapse)', () => {
    assert.notEqual(mintOperationKey(added), mintOperationKey(joined))
    assert.notEqual(mintOperationKey(added), 'WS /graphql')
    const res = {
      status: 101,
      json: { type: 'next', id: '1', payload: { data: { memberJoined: { id: 'm1' } } } },
    }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        wsGql('subscription { messageAdded { id } }'),
        res,
        wsGql('subscription { memberJoined { id } }'),
        res,
      ),
      false,
    )
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        wsGql('subscription { memberJoined { id } }'),
        res,
        wsGql('subscription { memberJoined { id } }'),
        res,
      ),
      true,
    )
  })
})

describe('BH31 rejecting FP parity pins are bound to the codec identity fixes', () => {
  test('tRPC streaming-batch pin: the anon object reply vetoes the attacker probe as a public route', () => {
    const pin = loadPin('r305-bh31-trpc-stream-batch-public-veto-fp')
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    const ctl = exOf(pin, 'hop2_ctl'),
      prb = exOf(pin, 'hop2_prb')
    assert.equal(
      protocolOperationsOverlapForPublicVeto(reqOf(ctl), resOf(ctl), reqOf(prb), resOf(prb)),
      true,
    )
  })

  test('GraphQL-over-WS pin: the public subscription never aliases the attacker subscription', () => {
    const pin = loadPin('r305-bh31-ws-graphql-distinct-subscription-fp')
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    const pub = exOf(pin, 'anon_public'),
      anonTwin = exOf(pin, 'anon_admin'),
      prb = exOf(pin, 'hop2_prb')
    const [pubKey, twinKey, prbKey] = [pub, anonTwin, prb].map(e =>
      mintOperationKey(decodeProtocolRequest(reqOf(e))),
    )
    assert.notEqual(pubKey, prbKey)
    assert.equal(twinKey, prbKey)
    assert.match(prbKey, /^WS \/graphql#msg:subscribe\|gql:/)
    assert.equal(
      protocolOperationsOverlapForPublicVeto(reqOf(pub), resOf(pub), reqOf(prb), resOf(prb)),
      false,
    )
  })
})

describe('R3-05 review: a decoy frame type never aliases a GraphQL-over-WS subscription', () => {
  const pin = loadPin('r305-bh31-ws-decoy-frame-type-opkey-alias-fp')
  const decoy = exOf(pin, 'anon_decoy'),
    prb = exOf(pin, 'hop2_prb')

  test('the pin is a rejecting FP case', () => {
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
  })

  test('decoy frame and real subscription decode to distinct kernel operation keys', () => {
    const [d, p] = [decoy, prb].map(e => decodeProtocolRequest(reqOf(e)))
    assert.equal(d!.transport, 'ws')
    assert.ok(p!.opId.startsWith('msg:subscribe|gql:subscription:'))
    assert.notEqual(d!.operationKey, p!.operationKey)
    assert.notEqual(mintOperationKey(d!), mintOperationKey(p!))
    for (const type of [
      'subscribe:gql:subscription:documentEdited',
      'subscribe|gql:subscription:documentEdited',
    ]) {
      const forged = decodeProtocolRequest({
        method: 'WS',
        path: '/graphql',
        body: { id: '9', type },
      })
      assert.notEqual(forged.operationKey, p!.operationKey, type)
    }
  })

  test('verifyControlBeforeProbe rejects the decoy denial as an operation mismatch', () => {
    const raw = (e: PinExchange, seq: number, arm: 'control' | 'probe', actorPersona: string) => ({
      exchangeId: e.id,
      seq,
      arm,
      actorPersona,
      origin: 'https://app.example.test',
      cleanSession: true,
      method: e.method,
      pathAndQuery: e.pathAndQuery,
      requestJson: e.requestJson,
      status: e.status,
      responseHeaders: e.responseHeaders ?? {},
      responseBody: e.body,
    })
    const graph = buildEvidenceFactGraph({
      exchanges: [raw(decoy, 1, 'control', 'anonymous'), raw(prb, 2, 'probe', 'user_b')],
    })
    const res = verifyControlBeforeProbe(graph, {
      controlExchangeId: 'anon_decoy',
      probeExchangeId: 'hop2_prb',
    })
    assert.equal(res.ok, false)
    if (!res.ok) assert.equal(res.rejectedBy, 'control_operation_mismatch')
  })
})
