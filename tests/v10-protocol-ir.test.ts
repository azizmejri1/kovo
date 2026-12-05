/**
 * V10-P1 — Universal Operation IR & ProtocolEnvelopeCodec (defensive QA suite).
 *
 * Fast, hermetic, zero-network: pure codec decodes for REST / GraphQL / tRPC / Next-Action / JSON-RPC / WS,
 * the mandatory class-level guard proving zero `NegativeKnowledgeCache` false collisions across distinct
 * logical operations multiplexed on one URL (and that `invalid` never poisons the cache), ProxyGrid
 * semantic-outcome threading, the `verify_chain` terminal gate, and one engine-level `http_send` pass over a
 * synthetic in-process transport. Benign synthetic fixtures only (control vs. variant envelopes).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  decodeProtocolRequest, decodeProtocolResponse, describeSemanticOutcome, formatOperationKey, isProtocolReadOperation, isSemanticDenial, isSemanticSuccess,
  semanticHttpStatus,
} from '../src/server/protocol/index.ts'
import { runOption7V9Engine } from '../src/server/engine/index.ts'
import { NegativeKnowledgeCache } from '../src/server/engine/negative-knowledge.ts'
import { checkVerifyChainTerminalStatus } from '../src/server/engine/probing-helpers.ts'
import { ProxyGrid, type GridPrincipal } from '../src/server/engine/proxy-grid.ts'

const ORIGIN = 'http://127.0.0.1:43311'
const ACTION_A = 'a'.repeat(40)
const ACTION_B = 'b'.repeat(40)
const gqlBody = (query: string, variables?: Record<string, unknown>, operationName?: string): string =>
  JSON.stringify({ query, ...(variables ? { variables } : {}), ...(operationName ? { operationName } : {}) })
const gqlReq = (query: string, variables?: Record<string, unknown>) => ({ origin: ORIGIN, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body: gqlBody(query, variables) })
const FORBIDDEN_ENVELOPE = { data: { secretReport: null }, errors: [{ message: 'denied', path: ['secretReport'], extensions: { code: 'FORBIDDEN' } }] }

describe('GraphQL codec', () => {
  test('canonical opId from sorted root fields, aliases resolved, variables as body arg slots', () => {
    const d = decodeProtocolRequest(gqlReq('query Search($q: String!) { zeta: search(q: $q) { id } me { id } }', { q: 'x' }))
    assert.equal(d.transport, 'graphql')
    assert.equal(d.opId, 'gql:query:me,search')
    assert.equal(d.operationKey, 'POST /graphql#gql:query:me,search')
    assert.equal(isProtocolReadOperation(d), true)
    assert.deepEqual(d.argSlots, [{ name: 'q', location: 'body', valueType: 'string' }])
    const m = decodeProtocolRequest(gqlReq('mutation { updateProfile(input: {}) { id } }'))
    assert.equal(m.operationKey, 'POST /graphql#gql:mutation:updateProfile')
    assert.equal(m.isReadOperation, false)
  })

  test('operationName selects among multiple documents; fragments are skipped', () => {
    const q = 'fragment F on User { id } query A { alpha { ...F } } query B { beta }'
    const d = decodeProtocolRequest({ method: 'POST', path: '/api/graphql', body: gqlBody(q, undefined, 'B') })
    assert.equal(d.opId, 'gql:query:beta')
  })

  test('200 + FORBIDDEN is denied (never ok); 200 + data is ok; BAD_USER_INPUT invalid; NOT_FOUND not_found', () => {
    const req = decodeProtocolRequest(gqlReq('{ secretReport { id } }'))
    const denied = decodeProtocolResponse(req, { status: 200, json: FORBIDDEN_ENVELOPE })
    assert.equal(denied.outcome, 'denied')
    assert.equal(isSemanticDenial(denied), true)
    assert.equal(isSemanticSuccess(denied), false)
    assert.equal(denied.denialReason, 'FORBIDDEN')
    const ok = decodeProtocolResponse(req, { status: 200, body: JSON.stringify({ data: { secretReport: { id: 'r1' } } }) })
    assert.equal(ok.outcome, 'ok')
    assert.equal(ok.hasSubstantiveData, true)
    const invalid = decodeProtocolResponse(req, { status: 200, json: { errors: [{ message: 'x', extensions: { code: 'BAD_USER_INPUT' } }] } })
    assert.equal(invalid.outcome, 'invalid')
    const nf = decodeProtocolResponse(req, { status: 200, json: { data: { secretReport: null }, errors: [{ message: 'x', extensions: { code: 'NOT_FOUND' } }] } })
    assert.equal(nf.outcome, 'not_found')
    assert.equal(decodeProtocolResponse(req, { status: 200, body: '<html>oops</html>' }).outcome, 'error', 'unparseable 2xx fails closed')
  })

  test('message-only denials count only when the targeted root field is null/absent', () => {
    const req = decodeProtocolRequest(gqlReq('{ me { id } adminStats { total } }'))
    const nullTarget = decodeProtocolResponse(req, { status: 200, json: { data: { me: null, adminStats: null }, errors: [{ message: 'Not authorized', path: ['adminStats'] }] } })
    assert.equal(nullTarget.outcome, 'denied')
    const leaked = decodeProtocolResponse(req, { status: 200, json: { data: { me: { id: 'u' }, adminStats: { total: 3 } }, errors: [{ message: 'Not authorized', path: ['adminStats'] }] } })
    assert.equal(leaked.outcome, 'ok', 'populated target data means the message did not deny the read')
  })

  test('batched operations: sub-operations listed, worst outcome wins, batch key preserves slot order (B1)', () => {
    const a = decodeProtocolRequest({ method: 'POST', path: '/graphql', body: [{ query: '{ a { id } }' }, { query: 'mutation { b(id: 1) { id } }' }] })
    const b = decodeProtocolRequest({ method: 'POST', path: '/graphql', body: [{ query: 'mutation { b(id: 2) { id } }' }, { query: '{ a { id } }' }] })
    assert.equal(a.isBatch, true)
    assert.deepEqual(a.subOperations, ['gql:query:a', 'gql:mutation:b'])
    assert.equal(a.operationKey, 'POST /graphql#gql:batch:[gql:query:a|gql:mutation:b]')
    assert.notEqual(a.operationKey, b.operationKey, 'swapped batch slots must never collide on operationKey')
    assert.equal(a.isReadOperation, false)
    const res = decodeProtocolResponse(a, { status: 200, json: [{ data: { a: { id: 1 } } }, { data: { b: null }, errors: [{ message: 'x', extensions: { code: 'UNAUTHENTICATED' } }] }] })
    assert.equal(res.outcome, 'denied')
    assert.equal(semanticHttpStatus(200, res), 401)
  })

  test('GET GraphQL is decoded from query params; a non-GraphQL `?query=` search stays REST', () => {
    const d = decodeProtocolRequest({ method: 'GET', path: `/graphql?query=${encodeURIComponent('{ catalog { id } }')}` })
    assert.equal(d.operationKey, 'GET /graphql#gql:query:catalog')
    assert.equal(decodeProtocolRequest({ method: 'GET', path: '/search?query=blue+shoes' }).transport, 'rest')
    assert.equal(decodeProtocolRequest({ method: 'POST', path: '/api/search', body: '{"query":"blue shoes"}' }).transport, 'rest')
  })
})

describe('tRPC codec', () => {
  test('single procedure GET is a read keyed by the procedure path; SuperJSON input unwrapped', () => {
    const input = encodeURIComponent(JSON.stringify({ json: { recipientId: 'r1' } }))
    const d = decodeProtocolRequest({ method: 'GET', path: `/api/trpc/recipient.suggestions.find?input=${input}` })
    assert.equal(d.transport, 'trpc')
    assert.equal(d.operationKey, 'GET /api/trpc/recipient.suggestions.find')
    assert.equal(d.isReadOperation, true)
    assert.deepEqual(d.argSlots, [{ name: 'recipientId', location: 'query', valueType: 'string' }])
    const res = decodeProtocolResponse(d, { status: 401, json: { error: { json: { message: 'x', code: -32001, data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } } })
    assert.equal(res.outcome, 'denied')
    const ok = decodeProtocolResponse(d, { status: 200, json: { result: { data: { json: [{ id: 1 }] } } } })
    assert.equal(ok.outcome, 'ok')
    assert.equal(ok.hasSubstantiveData, true)
  })

  test('batched SuperJSON: position-preserving key, sub-operations, 207 with a FORBIDDEN item is denied', () => {
    const input = encodeURIComponent(JSON.stringify({ 0: { json: { id: 'p1' } }, 1: { json: null } }))
    const d = decodeProtocolRequest({ method: 'GET', path: `/api/trpc/post.byId,account.list?batch=1&input=${input}` })
    assert.equal(d.operationKey, 'GET /api/trpc/post.byId,account.list')
    assert.deepEqual(d.subOperations, ['trpc:post.byId', 'trpc:account.list'])
    assert.equal(d.argSlots[0]?.name, '0.id')
    const res = decodeProtocolResponse(d, { status: 207, json: [{ result: { data: { json: { id: 'p1' } } } }, { error: { json: { message: 'x', code: -32003, data: { code: 'FORBIDDEN' } } } }] })
    assert.equal(res.outcome, 'denied')
    const allOk = decodeProtocolResponse(d, { status: 207, json: [{ result: { data: { json: { id: 'p1' } } } }, { result: { data: { json: [] } } }] })
    assert.equal(allOk.outcome, 'ok')
    const badReq = decodeProtocolResponse(d, { status: 400, json: [{ error: { message: 'x', code: -32600, data: { code: 'BAD_REQUEST' } } }] })
    assert.equal(badReq.outcome, 'invalid')
  })

  test('POST procedure is a mutation (not a read)', () => {
    const d = decodeProtocolRequest({ method: 'POST', path: '/api/trpc/settings.update', body: { json: { theme: 'dark' } } })
    assert.equal(d.isReadOperation, false)
    assert.equal(d.opId, 'trpc:settings.update')
  })
})

describe('Next-Action codec', () => {
  test('Next-Action header keys the operation per action id on the same page', () => {
    const a = decodeProtocolRequest({ method: 'POST', path: '/settings', headers: { 'Next-Action': ACTION_A.toUpperCase() }, body: '["v1"]' })
    assert.equal(a.transport, 'next-action')
    assert.equal(a.operationKey, `POST /settings#next-action:${ACTION_A}`)
    assert.deepEqual(a.argSlots, [{ name: '$0', location: 'body', valueType: 'string' }])
    const b = decodeProtocolRequest({ method: 'POST', path: '/settings', headers: { 'next-action': ACTION_B } })
    assert.notEqual(a.operationKey, b.operationKey)
  })

  test('Flight auth denial is denied; unrecognized 2xx and stale action ids fail closed', () => {
    const req = { method: 'POST', path: '/settings', headers: { 'Next-Action': ACTION_A } }
    const flight = { 'content-type': 'text/x-component' }
    assert.equal(decodeProtocolResponse(req, { status: 200, headers: flight, body: '0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}' }).outcome, 'denied')
    assert.equal(decodeProtocolResponse(req, { status: 303, headers: { 'x-action-redirect': '/login;push' }, body: '' }).outcome, 'denied')
    assert.equal(decodeProtocolResponse(req, { status: 200, headers: { 'content-type': 'text/html' }, body: '<html></html>' }).outcome, 'error')
    assert.equal(decodeProtocolResponse(req, { status: 404, headers: { 'x-nextjs-action-not-found': '1' }, body: '' }).outcome, 'invalid')
    const decoded = decodeProtocolRequest(req)
    assert.equal(decodeProtocolResponse(decoded, { status: 200, headers: flight, body: '0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;401"}' }).outcome, 'denied', 'decoded request re-synthesizes the action header')
  })
})

describe('JSON-RPC 2.0 + WebSocket codec', () => {
  test('JSON-RPC methods key distinct operations on one dispatcher URL', () => {
    const d = decodeProtocolRequest({ method: 'POST', path: '/rpc', body: { jsonrpc: '2.0', method: 'accounts.getBalance', params: { account: 'a1' }, id: 1 } })
    assert.equal(d.operationKey, 'POST /rpc#jsonrpc:accounts.getBalance')
    assert.equal(d.isReadOperation, true)
    const w = decodeProtocolRequest({ method: 'POST', path: '/rpc', body: { jsonrpc: '2.0', method: 'accounts.transfer', params: [1, 2], id: 2 } })
    assert.equal(w.isReadOperation, false)
    assert.deepEqual(w.argSlots.map(s => s.name), ['0', '1'])
    assert.equal(decodeProtocolResponse(d, { status: 200, json: { jsonrpc: '2.0', error: { code: -32000, message: 'Permission denied' }, id: 1 } }).outcome, 'denied')
    assert.equal(decodeProtocolResponse(d, { status: 200, json: { jsonrpc: '2.0', error: { code: -32602, message: 'Invalid params' }, id: 1 } }).outcome, 'invalid')
    assert.equal(decodeProtocolResponse(d, { status: 200, json: { jsonrpc: '2.0', result: { balance: 3 }, id: 1 } }).outcome, 'ok')
    assert.equal(decodeProtocolResponse(d, { status: 200, json: { jsonrpc: '2.0', id: 1 } }).outcome, 'error', 'no result fails closed')
    const batch = decodeProtocolRequest({ method: 'POST', path: '/rpc', body: [{ jsonrpc: '2.0', method: 'b', id: 1 }, { jsonrpc: '2.0', method: 'a', id: 2 }] })
    assert.equal(batch.opId, 'jsonrpc:batch:b,a')
  })

  test('WS frames key on type/event/action; error frames classify by code', () => {
    const d = decodeProtocolRequest({ method: 'WS', path: '/ws', body: { type: 'subscribe', payload: { channel: 'c1' } } })
    assert.equal(d.operationKey, 'WS /ws#msg:subscribe')
    assert.deepEqual(d.argSlots, [{ name: 'channel', location: 'body', valueType: 'string' }])
    const up = decodeProtocolRequest({ method: 'GET', path: '/socket', headers: { Upgrade: 'websocket' }, body: { event: 'join' } })
    assert.equal(up.operationKey, 'WS /socket#msg:join')
    assert.equal(decodeProtocolResponse(d, { status: 101, json: { type: 'error', payload: { code: 'FORBIDDEN' } } }).outcome, 'denied')
    assert.equal(decodeProtocolResponse(d, { status: 101, json: { type: 'unauthorized' } }).outcome, 'denied')
    assert.equal(decodeProtocolResponse(d, { status: 101, json: { type: 'data', payload: { n: 1 } } }).outcome, 'ok')
    assert.equal(decodeProtocolResponse(d, { status: 403, body: '' }).outcome, 'denied')
  })
})

describe('REST codec (fallback)', () => {
  test('METHOD /normalized/path key with id folding; status mapping', () => {
    const d = decodeProtocolRequest({ origin: `${ORIGIN}/`, method: 'get', path: '/api/orders/123?expand=1' })
    assert.equal(d.operationKey, 'GET /api/orders/:id')
    assert.equal(formatOperationKey(d.key), d.operationKey)
    assert.equal(d.key.origin, ORIGIN)
    assert.deepEqual(d.argSlots.map(s => `${s.location}:${s.name}`), ['path:path[2]', 'query:expand'])
    const map: Array<[number, string]> = [[401, 'denied'], [403, 'denied'], [404, 'not_found'], [410, 'not_found'], [400, 'invalid'], [422, 'invalid'], [500, 'error'], [204, 'ok']]
    for (const [status, outcome] of map) assert.equal(decodeProtocolResponse(d, { status, body: '' }).outcome, outcome, `HTTP ${status}`)
  })

  test('2xx denial-shaped envelopes fail closed; auth redirects are denials', () => {
    const d = decodeProtocolRequest({ method: 'GET', path: '/api/me' })
    assert.equal(decodeProtocolResponse(d, { status: 200, json: { success: false, error: 'Unauthorized' } }).outcome, 'denied')
    assert.equal(decodeProtocolResponse(d, { status: 200, json: { status: 403, message: 'Forbidden' } }).outcome, 'denied')
    assert.equal(decodeProtocolResponse(d, { status: 200, json: { ok: false, error: 'validation failed: name' } }).outcome, 'invalid')
    assert.equal(decodeProtocolResponse(d, { status: 302, headers: { Location: '/login?next=/api/me' } }).outcome, 'denied')
    assert.equal(decodeProtocolResponse(d, { status: 200, json: { id: 'u1', error: null } }).outcome, 'ok')
  })

  test('semanticHttpStatus + describeSemanticOutcome surface 2xx contradictions to investigators', () => {
    const req = decodeProtocolRequest(gqlReq('{ secretReport { id } }'))
    const res = decodeProtocolResponse(req, { status: 200, json: FORBIDDEN_ENVELOPE })
    assert.equal(semanticHttpStatus(200, res), 403)
    assert.equal(semanticHttpStatus(500, res), 500)
    const view = describeSemanticOutcome(req, res, 200)
    assert.equal(view.operation, 'POST /graphql#gql:query:secretReport')
    assert.equal(view.semanticOutcome, 'denied')
    assert.match(view.semanticHint ?? '', /NOT a succeeding operation/)
    const rest = decodeProtocolRequest({ method: 'GET', path: '/x' })
    assert.deepEqual(describeSemanticOutcome(rest, decodeProtocolResponse(rest, { status: 200, json: { a: 1 } }), 200), {})
  })
})

describe('class-level guard: NegativeKnowledgeCache never collides across multiplexed operations', () => {
  const families: Array<{ name: string; reqs: Array<Parameters<typeof decodeProtocolRequest>[0]> }> = [
    { name: 'graphql', reqs: Array.from({ length: 12 }, (_, i) => gqlReq(`{ field${i} { id } }`)) },
    { name: 'trpc', reqs: Array.from({ length: 12 }, (_, i) => ({ method: 'GET', path: `/api/trpc/router${i}.get` })) },
    { name: 'next-action', reqs: Array.from({ length: 12 }, (_, i) => ({ method: 'POST', path: '/settings', headers: { 'Next-Action': `${i.toString(16).padStart(2, '0')}${'c'.repeat(38)}` } })) },
    { name: 'jsonrpc', reqs: Array.from({ length: 12 }, (_, i) => ({ method: 'POST', path: '/rpc', body: { jsonrpc: '2.0', method: `svc.op${i}`, id: i } })) },
  ]
  for (const fam of families) {
    test(`${fam.name}: 0 false collisions across 12 distinct operations on one URL`, () => {
      const cache = new NegativeKnowledgeCache()
      const decoded = fam.reqs.map(r => decodeProtocolRequest({ origin: ORIGIN, ...r }))
      assert.equal(new Set(decoded.map(d => d.operationKey)).size, decoded.length, 'operation keys are distinct')
      decoded.forEach((d, i) => {
        if (i % 2 === 0) cache.recordNegative({ origin: ORIGIN, method: d.key.method, pathTemplate: d.key.pathTemplate, operationKey: d.operationKey, credentialKey: 'alice', status: 200, semanticOutcome: 'denied', stateEpoch: 0, exchangeId: `ex_${i}` })
      })
      let falseCollisions = 0
      let trueHits = 0
      decoded.forEach((d, i) => {
        const hit = cache.checkNegativeCache({ origin: ORIGIN, method: d.key.method, pathTemplate: d.key.pathTemplate, operationKey: d.operationKey, credentialKey: 'alice' }, 0).hit
        if (i % 2 === 1 && hit) falseCollisions += 1
        if (i % 2 === 0 && hit) trueHits += 1
      })
      assert.equal(falseCollisions, 0)
      assert.equal(trueHits, 6)
      const urlOnly = cache.checkNegativeCache({ origin: ORIGIN, method: decoded[1]!.key.method, pathTemplate: decoded[1]!.key.pathTemplate, credentialKey: 'alice' }, 0)
      assert.equal(urlOnly.hit, false, 'a bare URL lookup never inherits a sibling operation-scoped denial')
    })
  }

  test("'invalid' (400/422 and 2xx validation envelopes) and 'error' never poison the cache", () => {
    const cache = new NegativeKnowledgeCache()
    const d = decodeProtocolRequest(gqlReq('{ secretReport { id } }'))
    const base = { origin: ORIGIN, method: 'POST', pathTemplate: '/graphql', operationKey: d.operationKey, credentialKey: 'alice', stateEpoch: 0, confirmedRoute: true }
    assert.equal(cache.recordNegative({ ...base, status: 400, exchangeId: 'e1' }), null)
    assert.equal(cache.recordNegative({ ...base, status: 422, exchangeId: 'e2' }), null)
    assert.equal(cache.recordNegative({ ...base, status: 200, semanticOutcome: 'invalid', exchangeId: 'e3' }), null)
    assert.equal(cache.recordNegative({ ...base, status: 403, semanticOutcome: 'invalid', exchangeId: 'e4' }), null)
    assert.equal(cache.recordNegative({ ...base, status: 200, semanticOutcome: 'error', exchangeId: 'e5' }), null)
    assert.equal(cache.recordNegative({ ...base, status: 200, semanticOutcome: 'ok', exchangeId: 'e6' }), null)
    assert.equal(cache.size(), 0)
    assert.equal(cache.checkNegativeCache(base, 0).hit, false)
  })

  test('REST callers with and without an operation key share entries (backward compatible)', () => {
    const cache = new NegativeKnowledgeCache()
    cache.recordNegative({ origin: ORIGIN, method: 'get', pathTemplate: '/api/orders/42', credentialKey: 'bob', status: 403, stateEpoch: 0, exchangeId: 'e1' })
    const d = decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: '/api/orders/77' })
    const hit = cache.checkNegativeCache({ origin: ORIGIN, method: 'GET', pathTemplate: '/api/orders/77', operationKey: d.operationKey, credentialKey: 'bob' }, 0)
    assert.equal(hit.hit, true)
    if (hit.hit) assert.equal(hit.proof.operationKey, 'GET /api/orders/:id')
  })
})

describe('ProxyGrid threads operationKey + semanticOutcome', () => {
  test('200 + denied caches per operation and is never an opened_2xx; a genuine 2xx after it is', () => {
    const grid = new ProxyGrid()
    const a = decodeProtocolRequest(gqlReq('{ secretReport { id } }'))
    const b = decodeProtocolRequest(gqlReq('{ publicFeed { id } }'))
    for (const d of [a, b]) {
      grid.upsertRoute({ routeKey: `${ORIGIN} ${d.operationKey}`, origin: ORIGIN, method: 'POST', pathTemplate: '/graphql', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true, operationKey: d.operationKey })
    }
    const keyA = `${ORIGIN} ${a.operationKey}`
    const denied = grid.recordObservation({ routeKey: keyA, credentialKey: 'bob', status: 200, semanticOutcome: 'denied', denialReason: 'FORBIDDEN', stateEpoch: 0, exchangeId: 'x1', observedAt: 1 })
    assert.equal(denied.diffFromControl, 'none')
    assert.equal(denied.operationKey, a.operationKey)
    const look = (d: typeof a) => grid.negativeCache.checkNegativeCache({ origin: ORIGIN, method: 'POST', pathTemplate: '/graphql', operationKey: d.operationKey, credentialKey: 'bob' }, 0)
    const hitA = look(a)
    assert.equal(hitA.hit, true)
    if (hitA.hit) { assert.equal(hitA.cachedStatus, 403); assert.match(hitA.proof.reason, /^semantic_denied:FORBIDDEN@http_200$/) }
    assert.equal(look(b).hit, false, 'sibling GraphQL operation on the same URL stays probe-able')
    const stillDenied = grid.recordObservation({ routeKey: keyA, credentialKey: 'carol', status: 200, semanticOutcome: 'denied', stateEpoch: 0, exchangeId: 'x2', observedAt: 2 })
    assert.equal(stillDenied.diffFromControl, 'none', '200 + errors[] is not an unlock')
    const opened = grid.recordObservation({ routeKey: keyA, credentialKey: 'mallory', status: 200, semanticOutcome: 'ok', stateEpoch: 0, exchangeId: 'x3', observedAt: 3 })
    assert.equal(opened.diffFromControl, 'opened_2xx')
    assert.equal(grid.getUnlockedTransitions()[0]?.fromStatus, 200)
    grid.dispose()
  })
})

describe('verify_chain terminal gate rejects 2xx semantic denials', () => {
  test('a 200 GraphQL FORBIDDEN terminal is rejected; sibling must match the same operation', () => {
    const body = gqlBody('{ secretReport { id } }')
    const otherOp = gqlBody('{ publicFeed { id } }')
    const exchanges = [
      { exchangeId: 'ok_other', origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, body: otherOp, responseJson: { data: { publicFeed: [{ id: 1 }] } } },
      { exchangeId: 'ok_same', origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, body, responseJson: { data: { secretReport: { id: 'r' } } } },
      { exchangeId: 'term', origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, body, responseJson: FORBIDDEN_ENVELOPE },
    ]
    const rej = checkVerifyChainTerminalStatus(exchanges, 'term')
    assert.ok(rej)
    assert.match(rej.message, /graphql envelope decoded as 'denied'/)
    assert.equal(rej.sibling2xxExchangeId, 'ok_same')
    assert.equal(checkVerifyChainTerminalStatus(exchanges.slice(0, 1).concat([{ ...exchanges[2]! }]), 'term')?.sibling2xxExchangeId, undefined, 'a different GraphQL operation is never a sibling')
    assert.equal(checkVerifyChainTerminalStatus(exchanges, 'ok_same'), null)
    assert.equal(checkVerifyChainTerminalStatus([{ ...exchanges[2]!, responseJson: undefined }], 'term'), null, 'no captured evidence -> defer to the kernel')
  })
})

describe('engine-level http_send over a synthetic multiplexed GraphQL endpoint', () => {
  const ANON: GridPrincipal = { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }
  test('denied op is reported + negative-cached per operation; sibling op still reaches the wire; reads dedup', async () => {
    const prev = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    const outputs: Array<Record<string, unknown>> = []
    let wire = 0
    const denyBody = gqlBody('{ secretReport { id } }')
    const feedBody = gqlBody('{ publicFeed { id } }')
    const send = (body: string) => ({ tool: 'http_send' as const, principalId: 'anon', origin: ORIGIN, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body })
    try {
      await runOption7V9Engine({
        leadMarketEnabled: false,
        runId: 'run_v10_protocol_ir', allowedOrigins: [ORIGIN], principals: [ANON], maxTurnsPerBranch: 6, assetConcurrency: 1,
        routes: [{ routeKey: `${ORIGIN} POST /graphql`, origin: ORIGIN, method: 'POST', pathTemplate: '/graphql', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }],
        transport: async req => {
          wire += 1
          const isDenied = typeof req.body === 'string' && req.body.includes('secretReport')
          return { status: 200, exchangeId: `w_${wire}`, headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify(isDenied ? FORBIDDEN_ENVELOPE : { data: { publicFeed: [{ id: 1 }] } }) }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          const last = req.messages[req.messages.length - 1]
          if (last?.role === 'tool') outputs.push(JSON.parse(last.content) as Record<string, unknown>)
          if (req.turn === 1 || req.turn === 2) return [send(denyBody)]
          if (req.turn === 3 || req.turn === 4) return [send(feedBody)]
          return [{ tool: 'complete', summary: 'done' }]
        },
      })
    } finally {
      if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prev
    }
    assert.equal(outputs.length, 4)
    assert.equal(outputs[0]?.status, 200)
    assert.equal(outputs[0]?.semanticOutcome, 'denied')
    assert.equal(outputs[0]?.operation, 'POST /graphql#gql:query:secretReport')
    assert.equal(outputs[0]?.verifyHint, undefined, 'a semantic denial never earns a verify_chain nudge')
    assert.equal(outputs[1]?.negativeCacheHit, true, 'same denied operation is flagged (C17: advisory, still on the wire)')
    assert.equal(outputs[2]?.wireSent, true, 'sibling operation on the same URL is not poisoned')
    assert.equal(outputs[2]?.semanticOutcome, 'ok')
    assert.equal(outputs[2]?.negativeCacheHit, undefined, 'sibling operation never inherits the denied op NK identity')
    assert.equal(outputs[3]?.previouslySeenStatus, 200, 'identical POST GraphQL read carries the read-dedup advisory')
    assert.equal(wire, 4)
  })
})
