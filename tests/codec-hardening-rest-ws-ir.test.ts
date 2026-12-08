/**
 * Wire-envelope codec hardening (REST, JSON-RPC 2.0 / WebSocket, Next.js Server Action, Operation IR).
 *
 * Defensive QA framing: every case pins one decode / classification defect from the codec audit so a
 * control vs. variant differential never mislabels a domain record, an oversized envelope, or a
 * multiplexed sub-operation. Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  decodeRequestArgsMeta,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import {
  classifyErrorObject,
  classifyErrorText,
  isAuthRedirect,
  isSubstantive,
  parseJsonLoose,
} from '../src/server/protocol/codecs/rest.ts'

const REST_GET: ProtocolRequestInput = { method: 'GET', path: '/api/requests/9' }
const restOutcome = (json: unknown) =>
  decodeProtocolResponse(REST_GET, { status: 200, json }).outcome
const gqlReq = (query: string): ProtocolRequestInput => ({
  method: 'POST',
  path: '/graphql',
  headers: { 'content-type': 'application/json' },
  body: { query },
})
const wsReq = (body: string, headers: Record<string, string> = {}): ProtocolRequestInput => ({
  method: 'WS',
  path: '/ws',
  headers,
  body,
})
const wsOutcome = (json: unknown, status = 200) =>
  decodeProtocolResponse(wsReq('{"type":"ping"}'), { status, json })
const HEX_A = 'a'.repeat(40)
const HEX_B = 'b'.repeat(40)

describe('REST codec: error-envelope classification (RJ-04, RJ-10, WD-15, GQL-14)', () => {
  test('domain records carrying a status / errors field stay ok', () => {
    assert.equal(restOutcome({ id: 'req_9', owner: 'alice', status: 'denied' }), 'ok')
    assert.equal(restOutcome({ id: 1, status: 'failed' }), 'ok')
    assert.equal(restOutcome({ id: 'imp_1', status: 'completed', errors: ['row 3 skipped'] }), 'ok')
    assert.equal(
      decodeProtocolResponse(REST_GET, { status: 200, json: { id: 1, status: 'failed' } })
        .hasSubstantiveData,
      true,
    )
  })

  test('bare envelopes still fail closed', () => {
    assert.equal(restOutcome({ status: 'error', message: 'boom' }), 'error')
    assert.equal(restOutcome({ status: 403, message: 'Forbidden' }), 'denied')
    assert.equal(
      restOutcome({ id: 1, errors: [{ message: 'Forbidden' }] }),
      'denied',
      'a classified error on a domain record is still a denial',
    )
  })

  test('error: 0 / "0" is success, not an error envelope', () => {
    assert.equal(restOutcome({ error: 0, data: { id: 1 } }), 'ok')
    assert.equal(restOutcome({ error: '0', data: { id: 1 } }), 'ok')
    assert.equal(restOutcome({ error: 1, data: null }), 'error')
  })

  test('code / message denial envelopes without data are denied', () => {
    assert.equal(restOutcome({ code: 403, message: 'Forbidden' }), 'denied')
    assert.equal(restOutcome({ data: null, message: 'Unauthorized' }), 'denied')
    assert.equal(restOutcome({ code: 0, message: 'success', data: { id: 1 } }), 'ok')
  })

  test('extensions.classification (Spring GraphQL / graphql-java) is a structured code', () => {
    assert.equal(
      classifyErrorObject({ message: 'x', extensions: { classification: 'FORBIDDEN' } })?.outcome,
      'denied',
    )
    assert.equal(
      classifyErrorObject({ message: 'x', extensions: { classification: 'ValidationError' } })
        ?.outcome,
      'invalid',
    )
    const res = decodeProtocolResponse(gqlReq('{ report { id } }'), {
      status: 200,
      json: {
        data: { report: null },
        errors: [
          { message: 'boom', path: ['report'], extensions: { classification: 'UNAUTHORIZED' } },
        ],
      },
    })
    assert.equal(res.outcome, 'denied')
  })
})

describe('REST codec: auth redirects (RJ-05, WD-19)', () => {
  const yes = [
    '/login;jsessionid=ABC123',
    '/login.php?next=/x',
    '/#/login',
    'https://app.example/#!/signin?r=1',
    '//idp.example/login',
    'https://idp.example/realms/acme/protocol/openid-connect/auth?client_id=x',
    '/account/login',
    '/en/login',
    '/users/sign_in',
    'https://accounts.example/o/oauth2/v2/auth',
    '/dashboard/login',
    '/en/account/login',
    '/products/sso',
  ]
  const no = ['//login.example/products', '/dashboard', '', '/blog/auth-guide']
  test('login / SSO / IdP targets are auth redirects', () => {
    for (const l of yes) assert.equal(isAuthRedirect(l), true, l)
  })
  test('non-auth and host-only lookalikes are not', () => {
    for (const l of no) assert.equal(isAuthRedirect(l), false, l)
  })
  test('3xx decode uses the hardened matcher', () => {
    assert.equal(
      decodeProtocolResponse(REST_GET, {
        status: 302,
        headers: { Location: '/login;jsessionid=1' },
      }).outcome,
      'denied',
    )
    assert.equal(
      decodeProtocolResponse(REST_GET, { status: 302, headers: { Location: '/dashboard' } })
        .outcome,
      'ok',
    )
  })
})

describe('REST codec: request args (RJ-06, RJ-07)', () => {
  test('__proto__ keys never mutate the args prototype', () => {
    const d = decodeProtocolRequest({
      method: 'POST',
      path: '/api/items?__proto__=q',
      body: '{"__proto__":{"polluted":1},"a":1}',
    })
    assert.equal(Object.getPrototypeOf(d.args), Object.prototype)
    assert.equal((d.args as { polluted?: unknown }).polluted, undefined)
    assert.ok(Object.hasOwn(d.args, '__proto__'))
    assert.equal(d.args.a, 1)
    const rpc = decodeProtocolRequest({
      method: 'POST',
      path: '/rpc',
      body: '{"jsonrpc":"2.0","id":1,"method":"svc.op","params":{"__proto__":{"x":1}}}',
    })
    assert.equal(Object.getPrototypeOf(rpc.args), Object.prototype)
    const ws = decodeProtocolRequest(wsReq('{"type":"join","payload":{"__proto__":{"x":1}}}'))
    assert.equal(Object.getPrototypeOf(ws.args), Object.prototype)
    assert.equal(({} as { polluted?: unknown; x?: unknown }).polluted, undefined)
  })

  test('form content type matches case-insensitively', () => {
    const d = decodeProtocolRequest({
      method: 'POST',
      path: '/f',
      headers: { 'Content-Type': 'Application/X-WWW-Form-Urlencoded; charset=UTF-8' },
      body: 'a=1&b=2',
    })
    assert.deepEqual({ ...d.args }, { a: '1', b: '2' })
  })

  test('duplicate form keys and query shadowing keep every value and flag the decode', () => {
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    const dupReq = { method: 'POST', path: '/f', headers: form, body: 'a=1&a=2' }
    const dup = decodeProtocolRequest(dupReq)
    assert.deepEqual(dup.args.a, ['1', '2'])
    assert.equal(decodeRequestArgsMeta(dupReq, dup).decodeSucceeded, false)
    const shadowReq = { method: 'POST', path: '/f?role=viewer', headers: form, body: 'role=owner' }
    const shadow = decodeProtocolRequest(shadowReq)
    assert.deepEqual(shadow.args.role, ['viewer', 'owner'])
    assert.equal(decodeRequestArgsMeta(shadowReq, shadow).decodeSucceeded, false)
    const okReq = { method: 'POST', path: '/f?x=1', headers: form, body: 'y=2' }
    assert.equal(decodeRequestArgsMeta(okReq, decodeProtocolRequest(okReq)).decodeSucceeded, true)
  })
})

describe('REST codec: JSON scalars, substantive data, oversized and nested envelopes (RJ-08, WD-07, RJ-09, RJ-11)', () => {
  test('JSON scalar literals parse and are not substantive at top level', () => {
    assert.equal(parseJsonLoose('null'), null)
    assert.equal(parseJsonLoose(' false '), false)
    assert.equal(parseJsonLoose('0'), 0)
    assert.equal(parseJsonLoose('not json'), undefined)
    for (const body of ['null', 'false', '0']) {
      const res = decodeProtocolResponse(REST_GET, { status: 200, body })
      assert.equal(res.hasSubstantiveData, false, body)
    }
    assert.equal(
      decodeProtocolResponse(REST_GET, { status: 200, body: 'true' }).hasSubstantiveData,
      true,
    )
  })

  test('isSubstantive is recursive and depth-bounded', () => {
    assert.equal(isSubstantive({ users: { edges: [], pageInfo: {} } }), false)
    assert.equal(isSubstantive({ user: { active: false } }), true)
    assert.equal(isSubstantive([[], {}, null]), false)
    let deep: unknown = { leaf: 'x' }
    for (let i = 0; i < 5000; i += 1) deep = { n: deep }
    assert.equal(isSubstantive(deep), true)
  })

  test('oversized 2xx JSON response fails closed to error', () => {
    const body = JSON.stringify({ items: 'x'.repeat(300_000) })
    const res = decodeProtocolResponse(REST_GET, { status: 200, body })
    assert.equal(res.outcome, 'error')
    assert.equal(res.hasSubstantiveData, false)
  })

  test('nested json wrappers are depth-capped and never throw', () => {
    let deep: Record<string, unknown> = { code: 'FORBIDDEN' }
    for (let i = 0; i < 20_000; i += 1) deep = { json: deep }
    assert.doesNotThrow(() => classifyErrorObject(deep))
    assert.equal(classifyErrorObject(deep), null)
    assert.equal(classifyErrorObject({ json: { json: { code: 'FORBIDDEN' } } })?.outcome, 'denied')
  })

  test('not allowed / not permitted phrasing stays a denial for every verb (fail-closed)', () => {
    assert.equal(classifyErrorText('Not allowed'), 'denied')
    assert.equal(classifyErrorText('You are not allowed to access this resource'), 'denied')
    assert.equal(classifyErrorText('You are not permitted to delete this project'), 'denied')
    assert.equal(restOutcome({ message: 'You are not allowed to export this invoice' }), 'denied')
  })

  test('payload-free non-envelope keys keep a denial envelope bare', () => {
    assert.equal(restOutcome({ code: 403, message: 'Forbidden', result: null }), 'denied')
    assert.equal(restOutcome({ message: 'Unauthorized', items: [] }), 'denied')
    assert.equal(restOutcome({ id: 'inv_1', message: 'Forbidden' }), 'ok')
  })
})

describe('JSON-RPC 2.0 codec (RJ-01, WD-04, RJ-13, RJ-14, RJ-15)', () => {
  const batch = (n: number) =>
    Array.from({ length: n }, (_, i) => ({ jsonrpc: '2.0', id: i, method: 'users.get' }))

  test('a batch over 32 calls fails closed instead of silently truncating', () => {
    const d = decodeProtocolRequest({ method: 'POST', path: '/rpc', body: batch(40) })
    assert.equal(d.transport, 'jsonrpc')
    assert.equal(d.isReadOperation, false)
    assert.match(d.opId, /\+overflow:40$/)
    assert.equal(d.subOperations?.length, 32)
    const okItems = Array.from({ length: 40 }, (_, i) => ({
      jsonrpc: '2.0',
      id: i,
      result: { id: i },
    }))
    assert.equal(decodeProtocolResponse(d, { status: 200, json: okItems }).outcome, 'error')
    assert.equal(
      decodeProtocolResponse(d, { status: 200, json: okItems.slice(0, 2) }).outcome,
      'error',
    )
    const small = decodeProtocolRequest({ method: 'POST', path: '/rpc', body: batch(2) })
    assert.equal(small.isReadOperation, true)
    assert.equal(
      decodeProtocolResponse(small, { status: 200, json: okItems.slice(0, 2) }).outcome,
      'ok',
    )
  })

  test('3xx auth redirects are denials', () => {
    const d = decodeProtocolRequest({
      method: 'POST',
      path: '/rpc',
      body: { jsonrpc: '2.0', id: 1, method: 'users.get' },
    })
    const res = decodeProtocolResponse(d, {
      status: 302,
      headers: { Location: '/login?next=/rpc' },
    })
    assert.equal(res.outcome, 'denied')
    assert.equal(res.denialReason, 'auth_redirect')
    assert.equal(
      decodeProtocolResponse(d, { status: 302, headers: { Location: '/home' } }).outcome,
      'error',
    )
  })

  test('204 / empty body is ok only when every call was a notification', () => {
    const note = decodeProtocolRequest({
      method: 'POST',
      path: '/rpc',
      body: { jsonrpc: '2.0', method: 'events.track', params: [] },
    })
    assert.equal(decodeProtocolResponse(note, { status: 204 }).outcome, 'ok')
    assert.equal(decodeProtocolResponse(note, { status: 200, body: '' }).outcome, 'ok')
    const call = decodeProtocolRequest({
      method: 'POST',
      path: '/rpc',
      body: { jsonrpc: '2.0', id: 1, method: 'events.track' },
    })
    assert.equal(decodeProtocolResponse(call, { status: 204 }).outcome, 'error')
  })

  test('batch responses correlate by id, skipping notifications', () => {
    const anonReq = {
      method: 'POST',
      path: '/rpc',
      body: [
        { jsonrpc: '2.0', id: 1, method: 'records.get' },
        { jsonrpc: '2.0', id: 2, method: 'catalog.list' },
      ],
    }
    const anonRes = {
      status: 200,
      json: [
        { jsonrpc: '2.0', id: 2, result: [{ sku: 's1' }] },
        { jsonrpc: '2.0', id: 1, error: { code: -32001, message: 'Forbidden' } },
      ],
    }
    const probeReq = {
      method: 'POST',
      path: '/rpc',
      body: { jsonrpc: '2.0', id: 9, method: 'records.get' },
    }
    const probeRes = { status: 200, json: { jsonrpc: '2.0', id: 9, result: { id: 'r1' } } }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(anonReq, anonRes, probeReq, probeRes),
      false,
      'out-of-order reply is not misattributed',
    )
    const noteReq = {
      method: 'POST',
      path: '/rpc',
      body: [
        { jsonrpc: '2.0', method: 'records.get' },
        { jsonrpc: '2.0', id: 1, method: 'catalog.list' },
      ],
    }
    const noteRes = { status: 200, json: [{ jsonrpc: '2.0', id: 1, result: [{ sku: 's1' }] }] }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(noteReq, noteRes, probeReq, probeRes),
      false,
      'notification gets no reply slot',
    )
    const inOrderRes = {
      status: 200,
      json: [
        { jsonrpc: '2.0', id: 1, result: { id: 'r1' } },
        { jsonrpc: '2.0', id: 2, result: [] },
      ],
    }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(anonReq, inOrderRes, probeReq, probeRes),
      true,
    )
    const singleReq = {
      method: 'POST',
      path: '/rpc',
      body: { jsonrpc: '2.0', id: 1, method: 'records.get' },
    }
    const singleRes = { status: 200, json: { jsonrpc: '2.0', id: '1', result: { id: 'r1' } } }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(singleReq, singleRes, probeReq, probeRes),
      true,
      'a single (non-batch) reply needs no id correlation, so the anon veto is not weakened',
    )
    const dupRes = {
      status: 200,
      json: [
        { jsonrpc: '2.0', id: 1, result: { id: 'r1' } },
        { jsonrpc: '2.0', id: 1, error: { code: -32001, message: 'Forbidden' } },
      ],
    }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(anonReq, dupRes, probeReq, probeRes),
      true,
      'an id repeated in the anon reply is ambiguous: every candidate is credited (fail-closed veto)',
    )
    const dupReq = {
      ...anonReq,
      body: [
        { jsonrpc: '2.0', id: 1, method: 'catalog.list' },
        { jsonrpc: '2.0', id: 1, method: 'records.get' },
      ],
    }
    const dupReqRes = { status: 200, json: [{ jsonrpc: '2.0', id: 1, result: { id: 'r1' } }] }
    assert.equal(
      protocolOperationsOverlapForPublicVeto(dupReq, dupReqRes, probeReq, probeRes),
      true,
      'an id repeated in the anon request is ambiguous: every sharing call is credited (fail-closed veto)',
    )
  })
})

describe('WebSocket codec (RJ-02, RJ-12, WD-05, RJ-03, WD-13, RJ-13, RJ-14)', () => {
  test('camelCase denial frame types are recognized', () => {
    assert.equal(wsOutcome({ type: 'accessDenied' }).outcome, 'denied')
    assert.notEqual(wsOutcome({ type: 'authError' }).outcome, 'ok')
  })

  test('GraphQL errors on next/data frames and array error payloads classify', () => {
    const forbidden = [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }]
    assert.equal(
      wsOutcome({ type: 'next', id: '1', payload: { data: null, errors: forbidden } }).outcome,
      'denied',
    )
    assert.equal(
      wsOutcome({ type: 'data', id: '1', payload: { data: null, errors: forbidden } }).outcome,
      'denied',
    )
    assert.equal(
      wsOutcome({ type: 'error', id: '1', payload: [{ message: 'Unauthorized' }] }).outcome,
      'denied',
    )
    assert.equal(
      wsOutcome({ type: 'result', payload: { success: false, error: 'Forbidden' } }).outcome,
      'denied',
    )
    assert.equal(
      wsOutcome({ type: 'next', id: '1', payload: { data: { messageAdded: { id: 'm1' } } } })
        .outcome,
      'ok',
    )
  })

  test('sub-operations are distinct per JSON-RPC method, GraphQL operation, and Socket.IO event', () => {
    const rpcA = decodeProtocolRequest(
      wsReq('{"jsonrpc":"2.0","id":1,"method":"chat.send","params":{"room":"r1"}}'),
    )
    const rpcB = decodeProtocolRequest(
      wsReq('{"jsonrpc":"2.0","id":2,"method":"chat.delete","params":{"room":"r1"}}'),
    )
    assert.equal(rpcA.opId, 'msg:jsonrpc:chat.send')
    assert.notEqual(rpcA.operationKey, rpcB.operationKey)
    assert.equal(rpcA.args.room, 'r1')
    const sub = (q: string) =>
      decodeProtocolRequest(
        wsReq(
          JSON.stringify({
            id: '1',
            type: 'subscribe',
            payload: { query: q, variables: { room: 'r1' } },
          }),
        ),
      )
    const s1 = sub('subscription { messageAdded { id } }')
    const s2 = sub('subscription { memberJoined { id } }')
    assert.match(s1.opId, /^msg:subscribe\|gql:/)
    assert.notEqual(s1.operationKey, s2.operationKey)
    assert.equal(s1.args.room, 'r1')
    assert.equal(s1.isReadOperation, false)
    const sio = decodeProtocolRequest(wsReq('42["chat:join",{"room":"r1"}]'))
    assert.equal(sio.opId, 'msg:chat:join')
    assert.equal(sio.args.room, 'r1')
    assert.equal(decodeProtocolRequest(wsReq('42/ops,7["evt",1]')).opId, 'msg:/ops:evt')
    assert.notEqual(
      decodeProtocolRequest(wsReq('42["chat:leave",{}]')).operationKey,
      sio.operationKey,
    )
  })

  test('3xx auth redirect on the handshake is a denial; empty upgrade body is the handshake', () => {
    assert.equal(wsOutcome(undefined, 302).outcome, 'error')
    const res = decodeProtocolResponse(wsReq(''), { status: 302, headers: { location: '/signin' } })
    assert.equal(res.outcome, 'denied')
    const hs = decodeProtocolRequest({
      method: 'GET',
      path: '/ws',
      headers: { Upgrade: 'websocket' },
      body: '',
    })
    assert.equal(hs.opId, 'msg:handshake')
  })
})

describe('Operation IR + Next-Action codec (GQL-01, WD-03, WD-17, NF-11, NF-12, WD-28, WD-06)', () => {
  test('application/graphql body is recognized by exact media type only', () => {
    const exact = {
      method: 'POST',
      path: '/graphql',
      headers: { 'Content-Type': 'Application/GraphQL; charset=utf-8' },
      body: '{ me { id } }',
    }
    assert.equal(decodeRequestArgsMeta(exact, decodeProtocolRequest(exact)).decodeSucceeded, true)
    const lookalike = {
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/graphql+json' },
      body: '{ me { id } }',
    }
    assert.equal(
      decodeRequestArgsMeta(lookalike, decodeProtocolRequest(lookalike)).decodeSucceeded,
      false,
    )
  })

  test('conflicting case-variant Next-Action headers never decode as a Server Action', () => {
    const conflicting = decodeProtocolRequest({
      method: 'POST',
      path: '/settings',
      headers: { 'Next-Action': HEX_A, 'next-action': HEX_B },
      body: '[]',
    })
    assert.notEqual(conflicting.transport, 'next-action')
    const same = decodeProtocolRequest({
      method: 'POST',
      path: '/settings',
      headers: { 'Next-Action': HEX_A, 'next-action': HEX_A },
      body: '[]',
    })
    assert.equal(same.opId, `next-action:${HEX_A}`)
  })

  test('Next-Action id format is validated', () => {
    assert.notEqual(
      decodeProtocolRequest({
        method: 'POST',
        path: '/s',
        headers: { 'Next-Action': 'abc def' },
        body: '[]',
      }).transport,
      'next-action',
    )
    assert.notEqual(
      decodeProtocolRequest({
        method: 'POST',
        path: '/s',
        headers: { 'Next-Action': '"quoted"' },
        body: '[]',
      }).transport,
      'next-action',
    )
    assert.equal(
      decodeProtocolRequest({
        method: 'POST',
        path: '/s',
        headers: { 'Next-Action': 'act_get_invoice' },
        body: '[]',
      }).transport,
      'next-action',
    )
  })

  test('no-JS multipart $ACTION_ID_ form posts decode as Server Actions with field args', () => {
    const boundary = '----kovoBoundary7'
    const part = (name: string, value: string) =>
      `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`
    const body = `${part(`$ACTION_ID_${HEX_A}`, '')}${part('displayName', 'Alice')}${part('orgId', 'org_1')}--${boundary}--\r\n`
    const req = {
      method: 'POST',
      path: '/settings',
      headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
      body,
    }
    const d = decodeProtocolRequest(req)
    assert.equal(d.transport, 'next-action')
    assert.equal(d.opId, `next-action:${HEX_A}`)
    assert.equal(d.args.displayName, 'Alice')
    assert.equal(d.args.orgId, 'org_1')
    assert.equal(decodeRequestArgsMeta(req, d).decodeSucceeded, true)
    const redirect = decodeProtocolResponse(req, {
      status: 303,
      headers: { 'x-action-redirect': '/login;push' },
      body: '',
    })
    assert.equal(redirect.outcome, 'denied')
    const plain = { ...req, body: `${part('displayName', 'Alice')}--${boundary}--\r\n` }
    assert.equal(decodeProtocolRequest(plain).transport, 'rest')
    const filler = Array.from({ length: 80 }, (_, i) => part(`f${i}`, 'x')).join('')
    const twoIds = {
      ...req,
      body: `${part(`$ACTION_ID_${HEX_A}`, '')}${filler}${part(`$ACTION_ID_${HEX_B}`, '')}--${boundary}--\r\n`,
    }
    assert.notEqual(
      decodeProtocolRequest(twoIds).transport,
      'next-action',
      'a second action id past any part count is still seen',
    )
    const many = decodeProtocolRequest({
      ...req,
      body: `${part(`$ACTION_ID_${HEX_A}`, '')}${filler}--${boundary}--\r\n`,
    })
    assert.equal(many.args.f79, 'x', 'no silent field-count truncation')
  })

  test('oversized JSON request bodies decode as an explicit oversized operation', () => {
    const big = {
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: `{ me { id } } #${'x'.repeat(300_000)}` }),
    }
    const d = decodeProtocolRequest(big)
    assert.equal(d.operationKey, 'POST /graphql#oversized_body')
    assert.equal(d.isReadOperation, false)
    assert.equal(decodeRequestArgsMeta(big, d).decodeSucceeded, false)
    assert.equal(decodeProtocolRequest(gqlReq('{ me { id } }')).transport, 'graphql')
  })
})
