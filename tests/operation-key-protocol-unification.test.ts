/**
 * C31-K1 canonical operation-key unification (defensive QA, pure in-process, no network).
 *
 * - `formatOperationKey` (Operation IR) and `mintOperationKey` (dedup / fingerprint / trace-proof leaf) share ONE
 *   serializer, so `mintOperationKey(decoded) === decoded.operationKey` holds for every transport: REST, GraphQL,
 *   tRPC, Next.js Server Actions, JSON-RPC, WebSocket (incl. GraphQL-over-WS), Socket.IO, and `oversized_body`.
 * - Socket.IO opIds join intra-opId segments with `|`, so the `#<opId>` delimiter is never ambiguous and distinct
 *   namespaces / events never collapse onto one bare `/socket.io` identity when minted from raw parts.
 * - Rejecting FP parity pin: a denial on one Socket.IO event never binds as the same-operation control of another.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  buildEvidenceFactGraph,
  verifyControlBeforeProbe,
} from '../src/server/kernel/fact-graph/index.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  formatOperationKey,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import {
  mintOperationKey,
  protocolOpIdOf,
  splitOperationSuffix,
} from '../src/server/protocol/operation-key.ts'

const SIO = '/socket.io/?EIO=4&transport=websocket'
const sio = (frame: string, path = SIO): ProtocolRequestInput => ({
  method: 'WS',
  path,
  body: frame,
})
const wsGql = (query: string): ProtocolRequestInput => ({
  method: 'WS',
  path: '/graphql',
  body: JSON.stringify({ id: '1', type: 'subscribe', payload: { query } }),
})

const CASES: ReadonlyArray<readonly [string, string, ProtocolRequestInput]> = [
  ['rest', 'rest', { method: 'GET', path: '/api/projects/42/members' }],
  ['rest-write', 'rest', { method: 'delete', path: '/api/projects/42' }],
  [
    'graphql',
    'graphql',
    {
      method: 'POST',
      path: '/graphql',
      body: { query: 'mutation { deleteProject(id: "p1") { id } }' },
    },
  ],
  [
    'trpc',
    'trpc',
    {
      method: 'GET',
      path: `/api/trpc/project.get?input=${encodeURIComponent(JSON.stringify({ json: { id: 'p1' } }))}`,
    },
  ],
  [
    'next-action',
    'next-action',
    {
      method: 'POST',
      path: '/settings',
      headers: { 'next-action': '7f3c91ab2d84e0', 'content-type': 'text/plain;charset=UTF-8' },
      body: '["p1"]',
    },
  ],
  [
    'jsonrpc',
    'jsonrpc',
    {
      method: 'POST',
      path: '/rpc',
      body: { jsonrpc: '2.0', method: 'project.remove', params: { id: 'p1' }, id: 1 },
    },
  ],
  [
    'ws-frame',
    'ws',
    { method: 'WS', path: '/ws', body: { type: 'project.remove', payload: { id: 'p1' } } },
  ],
  ['ws-gql', 'ws', wsGql('subscription { projectUpdated { id } }')],
  [
    'ws-socketio-frame-hash-namespace',
    'ws',
    { method: 'WS', path: '/ws', body: '42/a#b,["evt",1]' },
  ],
  ['socketio-event-admin', 'socketio', sio('42/admin,1["listUsers"]')],
  ['socketio-event-admin-2', 'socketio', sio('42/admin,2["deleteUser",{"id":"u1"}]')],
  ['socketio-event-root', 'socketio', sio('42["deleteUser",{"id":"u1"}]')],
  ['socketio-event-encoded', 'socketio', sio('42/admin,["evt #x?y|z"]')],
  ['socketio-connect', 'socketio', sio('40/admin,')],
  ['socketio-ack', 'socketio', sio('433["ok"]')],
  [
    'socketio-batch',
    'socketio',
    {
      method: 'POST',
      path: '/socket.io/?EIO=4&transport=polling&sid=s1',
      body: '42/admin,["listUsers"]\x1e42/billing,["refund"]',
    },
  ],
  [
    'socketio-handshake',
    'socketio',
    { method: 'GET', path: '/socket.io/?EIO=4&transport=polling' },
  ],
  ['socketio-malformed', 'socketio', sio('42/admin,["listUsers"')],
  [
    'oversized-body',
    'rest',
    { method: 'POST', path: '/api/import', body: `{"rows":[${'0,'.repeat(140_000)}0]}` },
  ],
]

describe('C31-K1 mintOperationKey(decode(r)) === decode(r).operationKey across all transports', () => {
  const seen = new Set<string>()
  for (const [name, transport, req] of CASES) {
    test(name, () => {
      const d = decodeProtocolRequest(req)
      assert.equal(d.transport, transport)
      assert.equal(mintOperationKey(d), d.operationKey)
      assert.equal(mintOperationKey(d.key), d.operationKey)
      assert.equal(formatOperationKey(d.key), d.operationKey)
      assert.ok(!seen.has(d.operationKey), `${name} collapsed onto ${d.operationKey}`)
      seen.add(d.operationKey)
    })
  }

  test('oversized bodies keep their explicit #oversized_body identity', () => {
    const d = decodeProtocolRequest(CASES.find(c => c[0] === 'oversized-body')![2])
    assert.equal(d.operationKey, 'POST /api/import#oversized_body')
    assert.equal(
      mintOperationKey({ method: 'POST', endpoint: '/api/import', opId: d.opId }),
      d.operationKey,
    )
  })

  test('REST and path-encoded tRPC keys carry no suffix (legacy byte form)', () => {
    assert.equal(decodeProtocolRequest(CASES[0]![2]).operationKey, 'GET /api/projects/:id/members')
    assert.equal(decodeProtocolRequest(CASES[3]![2]).operationKey, 'GET /api/trpc/project.get')
  })
})

describe('C31-K1 Socket.IO opIds round-trip unambiguously through raw parts', () => {
  const socketCases = CASES.filter(c => c[1] === 'socketio').map(c => decodeProtocolRequest(c[2]))

  test('Socket.IO opIds carry no # and are protocol shaped', () => {
    for (const d of socketCases) {
      assert.ok(!d.opId.includes('#'), d.opId)
      assert.equal(protocolOpIdOf(d.opId), d.opId)
      assert.ok(d.operationKey.startsWith('socketio:'), d.operationKey)
    }
  })

  test('raw-parts and suffixed-endpoint minting preserve socketio: prefix and opId', () => {
    for (const d of socketCases) {
      const fromParts = mintOperationKey({
        method: d.key.method,
        endpoint: d.key.pathTemplate,
        opId: d.opId,
      })
      assert.equal(fromParts, d.operationKey)
      const endpoint = `${d.key.pathTemplate}#${d.opId}`
      assert.deepEqual(splitOperationSuffix(endpoint), { path: d.key.pathTemplate, opId: d.opId })
      assert.equal(mintOperationKey({ method: d.key.method, endpoint }), d.operationKey)
    }
  })

  test('distinct events in one namespace and one event across namespaces stay disjoint', () => {
    const list = decodeProtocolRequest(sio('42/admin,["listUsers"]'))
    const del = decodeProtocolRequest(sio('42/admin,["deleteUser"]'))
    const rootDel = decodeProtocolRequest(sio('42["deleteUser"]'))
    assert.equal(del.operationKey, 'socketio:EVENT /socket.io#ns:/admin|event:deleteUser')
    assert.notEqual(list.operationKey, del.operationKey)
    assert.notEqual(rootDel.operationKey, del.operationKey)
    assert.notEqual(mintOperationKey(list), mintOperationKey(del))
    assert.notEqual(mintOperationKey(list), 'EVENT /socket.io')
  })

  test('a namespace spelling a forged |event: segment fails closed as malformed', () => {
    const forged = decodeProtocolRequest(sio('42/admin|event:deleteUser,["x"]'))
    assert.equal(forged.opId, 'engineio:malformed')
    const encoded = decodeProtocolRequest(sio('42/admin,["x|event:deleteUser"]'))
    assert.notEqual(encoded.operationKey, 'socketio:EVENT /socket.io#ns:/admin|event:deleteUser')
  })

  test('legacy #-joined Socket.IO suffixes are not misread as a truncated opId', () => {
    assert.deepEqual(splitOperationSuffix('/socket.io/#ns:/admin#event:x'), {
      path: '/socket.io/',
      opId: '',
    })
  })
})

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

describe('C31-K1 rejecting FP pin: Socket.IO event denial never binds a distinct event', () => {
  const pin = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'r305-c31-socketio-ns-opkey-collapse-fp.json'),
      'utf8',
    ),
  ) as Pin
  const ex = (id: string): PinExchange => pin.exchanges.find(e => e.id === id)!
  const reqOf = (e: PinExchange): ProtocolRequestInput => ({
    method: e.method,
    path: e.pathAndQuery,
    body: e.requestJson,
  })
  const ctl = ex('anon_list'),
    prb = ex('hop2_prb')

  test('the pin is a rejecting FP case', () => {
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
  })

  test('control and probe decode and mint to distinct Socket.IO operations', () => {
    const [c, p] = [ctl, prb].map(e => decodeProtocolRequest(reqOf(e)))
    assert.equal(c!.operationKey, 'socketio:EVENT /socket.io#ns:/admin|event:listUsers')
    assert.equal(p!.operationKey, 'socketio:EVENT /socket.io#ns:/admin|event:deleteUser')
    assert.notEqual(mintOperationKey(c!), mintOperationKey(p!))
    const res = decodeProtocolResponse(c!, { status: ctl.status, body: ctl.body })
    assert.equal(res.outcome, 'denied')
  })

  test('verifyControlBeforeProbe rejects the distinct-event denial as an operation mismatch', () => {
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
      exchanges: [raw(ctl, 1, 'control', 'anonymous'), raw(prb, 2, 'probe', 'user_b')],
    })
    const res = verifyControlBeforeProbe(graph, {
      controlExchangeId: 'anon_list',
      probeExchangeId: 'hop2_prb',
    })
    assert.equal(res.ok, false)
    if (!res.ok) assert.equal(res.rejectedBy, 'control_operation_mismatch')
  })
})
