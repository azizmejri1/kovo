/**
 * Socket.IO / Engine.IO protocol codec (`src/server/protocol/codecs/socketio.ts`) through the Operation IR:
 *   - Engine.IO v3 (`<len>:`) and v4 (`\x1e`) polling framing, WebSocket single-packet frames, every Engine.IO and
 *     Socket.IO packet type, canonical `socketio:<KIND> <path>#ns:<ns>#...` operation keys and structured args;
 *   - fail-closed response classification (`44` CONNECT_ERROR inside HTTP 200, error ACKs, reserved error events);
 *   - public-veto overlap that never aliases distinct namespaces / events, plus the two R3-05 rejecting parity pins;
 *   - a real loopback Engine.IO v4 long-polling server driven through the host `RequestBroker` (persona session
 *     cookies injected by the broker on the handshake and every polling request, never leaked into the recorded
 *     transcript), with a vulnerable twin (cross-tenant permission change accepted) and a clean twin (error ACK) whose
 *     replies fold through the kernel fact graph / typed outcome: the clean twin never yields a succeeding mutation.
 * Defensive QA framing: benign canary permission values only, loopback only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  RequestBroker,
  type BrokerExchangeResult,
} from '../src/server/boundary/transport/broker.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldOutcome } from '../src/server/kernel/support/typed-outcome.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  decodeRequestArgsMeta,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { makeLabGrant, startHttpFixture } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RS = '\x1e'
const POLL4 = '/socket.io/?EIO=4&transport=polling&sid=sidA1'
const POLL3 = '/socket.io/?EIO=3&transport=polling&sid=sidA1'
const WS4 = '/socket.io/?EIO=4&transport=websocket'
const v3 = (...packets: string[]): string => packets.map(p => `${p.length}:${p}`).join('')
const post = (body: unknown, path = POLL4): ProtocolRequestInput => ({
  origin: 'http://127.0.0.1:1',
  method: 'POST',
  path,
  body,
})
const key = (body: unknown, path = POLL4): string =>
  decodeProtocolRequest(post(body, path)).operationKey
const reply = (reqBody: string, body: string, status = 200) =>
  decodeProtocolResponse(post(reqBody), { status, body })

describe('socket.io codec: request framing and canonical operation keys', () => {
  test('EVENT / CONNECT keys carry namespace and event; default namespace is "/"', () => {
    assert.equal(
      key('42["change_permission",{"docId":"d1"}]'),
      'socketio:EVENT /socket.io#ns:/|event:change_permission',
    )
    assert.equal(key('42/admin,7["update",1]'), 'socketio:EVENT /socket.io#ns:/admin|event:update')
    assert.equal(key('40'), 'socketio:CONNECT /socket.io#ns:/|connect')
    assert.equal(
      key('40/admin,{"token":"opaque"}'),
      'socketio:CONNECT /socket.io#ns:/admin|connect',
    )
    assert.equal(key('40/admin?legacy=1,'), 'socketio:CONNECT /socket.io#ns:/admin|connect')
    assert.equal(key('41/admin,'), 'socketio:DISCONNECT /socket.io#ns:/admin|disconnect')
    assert.equal(key('433["ok"]'), 'socketio:ACK /socket.io#ns:/|ack')
    assert.equal(
      key('451-["upload",{"_placeholder":true,"num":0}]'),
      'socketio:EVENT /socket.io#ns:/|event:upload',
    )
    assert.equal(
      key('461-/files,9[{"_placeholder":true,"num":0}]'),
      'socketio:ACK /socket.io#ns:/files|ack',
    )
    const names = [
      '42/a,["x"]',
      '42/b,["x"]',
      '42/a,["y"]',
      '42["x"]',
      '42["x y"]',
      '42["x%20y"]',
      '42["x#event:y"]',
    ].map(b => key(b))
    assert.equal(new Set(names).size, names.length, 'distinct namespaces / events never collide')
  })

  test('engine-level traffic: handshake / poll reads, control packets, upgrade, sid excluded from the key', () => {
    const get = (path: string) => decodeProtocolRequest({ method: 'GET', path })
    assert.equal(
      get('/socket.io/?EIO=4&transport=polling&t=abc').operationKey,
      'socketio:ENGINE /socket.io#engineio:handshake',
    )
    assert.equal(get(POLL4).operationKey, 'socketio:ENGINE /socket.io#engineio:poll')
    assert.equal(get(POLL4).isReadOperation, true)
    assert.equal(key('2'), 'socketio:ENGINE /socket.io#engineio:control')
    assert.equal(key(`3${RS}6`), 'socketio:ENGINE /socket.io#engineio:control')
    assert.equal(key('bAQID'), 'socketio:ENGINE /socket.io#engineio:binary')
    assert.equal(
      decodeProtocolRequest({ method: 'WS', path: WS4, body: '' }).opId,
      'engineio:upgrade',
    )
    assert.equal(key('42["x"]', '/socket.io/?EIO=4&transport=polling&sid=other'), key('42["x"]'))
    assert.equal(decodeProtocolRequest(post('42["x"]')).isReadOperation, false)
  })

  test('v4 record-separated and v3 length-prefixed payloads decode as position-preserving batches', () => {
    const v4 = decodeProtocolRequest(post(`42["a",{"k":1}]${RS}2${RS}42/x,["b",2]`))
    assert.equal(v4.operationKey, 'socketio:BATCH /socket.io#batch:ns:/|event:a,ns:/x|event:b')
    assert.deepEqual(v4.subOperations, ['ns:/|event:a', 'ns:/x|event:b'])
    assert.deepEqual(v4.args, { '0.k': 1, '1.$0': 2 })
    const legacy = decodeProtocolRequest(post(v3('42["a",{"k":1}]', '40'), POLL3))
    assert.deepEqual(legacy.subOperations, ['ns:/|event:a', 'ns:/|connect'])
    assert.equal(
      key(v3('42["a"]'), POLL4),
      'socketio:ENGINE /socket.io#engineio:malformed',
      'v3 framing under EIO=4 fails closed',
    )
    assert.equal(
      key('42["a"]', POLL3),
      'socketio:ENGINE /socket.io#engineio:malformed',
      'unframed v3 polling body fails closed',
    )
    const v3ws = decodeProtocolRequest({
      method: 'WS',
      path: '/socket.io/?EIO=3&transport=websocket',
      body: '42["a"]',
    })
    assert.equal(
      v3ws.operationKey,
      'socketio:EVENT /socket.io#ns:/|event:a',
      'v3 WebSocket frames are one packet',
    )
  })

  test('structured args: single record arg spreads, positional args index, ack ids feed response correlation', () => {
    const d = decodeProtocolRequest(
      post('425["change_permission",{"docId":"doc_a1","userId":"u_b","permission":"editor"}]'),
    )
    assert.deepEqual(d.args, { docId: 'doc_a1', userId: 'u_b', permission: 'editor' })
    assert.deepEqual(
      d.argSlots.map(s => `${s.name}:${s.location}:${s.valueType}`),
      ['docId:body:string', 'userId:body:string', 'permission:body:string'],
    )
    assert.deepEqual(d.rpcIds, ['5'])
    assert.deepEqual(decodeProtocolRequest(post('42["move",3,"x",null]')).args, {
      $0: 3,
      $1: 'x',
      $2: null,
    })
    const meta = decodeRequestArgsMeta(
      post('42["move",{"docId":"d"}]'),
      decodeProtocolRequest(post('42["move",{"docId":"d"}]')),
    )
    assert.equal(meta.decodeSucceeded, true)
  })

  test('malformed, oversized and pre-parsed bodies fail closed or round-trip exactly', () => {
    for (const bad of [
      'garbage',
      '42["a"',
      '42[1,2]',
      '42{"a":1}',
      '7',
      '4x',
      '42/bad ns,["a"]',
      '4512345["a"]',
      '43',
    ]) {
      const d = decodeProtocolRequest(post(bad))
      assert.equal(d.opId, 'engineio:malformed', `${JSON.stringify(bad)} must not decode`)
      assert.equal(decodeRequestArgsMeta(post(bad), d).decodeSucceeded, false)
    }
    assert.equal(
      key(`42["a","${'x'.repeat(300_000)}"]`),
      'socketio:ENGINE /socket.io#engineio:oversized',
    )
    assert.equal(
      key(`42["\uD800"]`),
      'socketio:ENGINE /socket.io#engineio:malformed',
      'lone surrogate event names fail closed',
    )
    const many = Array.from({ length: 40 }, (_, i) => `42["e${i}"]`).join(RS)
    assert.match(key(many), /,\+overflow$/)
    const wideArgs = JSON.stringify(['wide', ...Array.from({ length: 40 }, (_, k) => k)])
    assert.equal(
      Object.keys(decodeProtocolRequest(post(`42${wideArgs}`)).args).length,
      40,
      'args are never count-truncated',
    )
    assert.equal(
      key(40),
      'socketio:CONNECT /socket.io#ns:/|connect',
      'a JSON-number body (`40`) round-trips',
    )
    assert.equal(
      key(JSON.stringify('42["a"]')),
      'socketio:EVENT /socket.io#ns:/|event:a',
      'a JSON-string-encoded body round-trips',
    )
  })

  test('non-Engine.IO exchanges are untouched: /ws Socket.IO frames, socket.io.js asset, unknown EIO / transport', () => {
    assert.equal(
      decodeProtocolRequest({ method: 'WS', path: '/ws', body: '42["x"]' }).operationKey,
      'WS /ws#msg:x',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: '/socket.io/socket.io.js' }).transport,
      'rest',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: '/socket.io/?EIO=9&transport=polling' })
        .transport,
      'rest',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: '/socket.io/?EIO=4&transport=sse' }).transport,
      'rest',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'WS', path: '/socket.io/', body: '42["x"]' }).transport,
      'socketio',
    )
  })
})

describe('socket.io codec: fail-closed response classification', () => {
  test('CONNECT_ERROR is a denial inside HTTP 200 (v4 object, v3 string, namespaced)', () => {
    for (const body of [
      '44{"message":"namespace refused"}',
      '44/admin,{"message":"x"}',
      v3('44"Not authorized"'),
      `40{"sid":"s"}${RS}44/a,{}`,
    ]) {
      const d = reply('42["x"]', body)
      assert.equal(d.outcome, 'denied', body)
      assert.equal(d.hasSubstantiveData, false)
    }
    assert.equal(reply('40', '44{"message":"Unauthorized"}').denialReason, 'message')
  })

  test('error ACKs, error envelopes and reserved error events are never ok', () => {
    assert.equal(reply('421["x"]', '431[{"error":"FORBIDDEN"}]').outcome, 'denied')
    assert.equal(reply('421["x"]', '431[{"ok":false}]').outcome, 'error')
    assert.equal(
      reply('421["x"]', '431[{"success":false,"message":"Forbidden"}]').outcome,
      'denied',
    )
    assert.equal(reply('42["x"]', '42["error",{"message":"Forbidden"}]').outcome, 'denied')
    assert.equal(reply('42["x"]', '42["connect_error",{"code":"x"}]').outcome, 'error')
    assert.equal(
      reply('42["x"]', '42["exception",{"status":"error","message":"Forbidden resource"}]').outcome,
      'denied',
    )
    assert.equal(
      reply('42["x"]', '41').outcome,
      'error',
      'server-side namespace disconnect is not a success',
    )
    assert.equal(reply('42["x"]', '1').outcome, 'error', 'Engine.IO close is not a success')
    assert.equal(reply('42["x"]', '42["a"').outcome, 'error', 'malformed reply fails closed')
    assert.equal(
      reply('42["x"]', '{"code":1,"message":"Session ID unknown"}', 400).outcome,
      'invalid',
    )
    assert.equal(reply('42["x"]', '', 403).outcome, 'denied')
    const redirect = decodeProtocolResponse(post('42["x"]'), {
      status: 302,
      headers: { location: '/login' },
    })
    assert.equal(redirect.denialReason, 'auth_redirect')
  })

  test('non-error EVENT / ACK payloads project structured JSON; transport acks are not substantive', () => {
    const ack = reply('421["x"]', '431[{"ok":true,"permission":"editor"}]')
    assert.deepEqual(
      [ack.outcome, ack.hasSubstantiveData, ack.dataPayload],
      ['ok', true, { ok: true, permission: 'editor' }],
    )
    const evt = reply('42["x"]', `42/docs,["acl",{"userId":"u_b"}]${RS}2`)
    assert.deepEqual(evt.dataPayload, { event: 'acl', namespace: '/docs', data: { userId: 'u_b' } })
    assert.equal(reply('42["x"]', 'ok').hasSubstantiveData, false)
    assert.equal(
      reply(
        '42["x"]',
        '0{"sid":"a","upgrades":["websocket"],"pingInterval":25000,"pingTimeout":20000}',
      ).hasSubstantiveData,
      false,
    )
    assert.equal(reply('42["x"]', '40{"sid":"a"}').hasSubstantiveData, false)
    const ws = decodeProtocolResponse(
      { method: 'WS', path: WS4, body: '421["x"]' },
      { status: 101, body: '431[{"n":1}]' },
    )
    assert.equal(ws.outcome, 'ok')
  })

  test('R3-05 review: a JSON body that is no Engine.IO payload keeps REST envelope semantics (EIO query on any route)', () => {
    const envelope = {
      error: 'FORBIDDEN',
      message: 'Forbidden',
      data: { id: 'inv_1', owner_id: 'owner_a' },
    }
    for (const path of ['/api/invoices/inv_1?EIO=4&transport=polling', POLL4]) {
      const req: ProtocolRequestInput = { method: 'GET', path }
      assert.equal(decodeProtocolRequest(req).transport, 'socketio', path)
      for (const res of [
        { status: 200, body: JSON.stringify(envelope) },
        { status: 200, json: envelope },
      ]) {
        const d = decodeProtocolResponse(req, res)
        assert.deepEqual(
          [d.outcome, d.denialReason, d.hasSubstantiveData],
          ['denied', 'FORBIDDEN', false],
          `${path} ${Object.keys(res)}`,
        )
      }
      const typed = foldOutcome({
        status: 200,
        method: 'GET',
        pathAndQuery: path,
        responseJson: envelope,
      })
      assert.equal(typed.kind, 'forbidden', 'a JSON-only record is never an empty ok poll')
    }
    const pin = JSON.parse(
      readFileSync(
        join(
          dirname(fileURLToPath(import.meta.url)),
          'parity',
          'corpus',
          'r305-socketio-eio-query-rest-envelope-diversion-fp.json',
        ),
        'utf8',
      ),
    ) as { side: string; expected: { confirmed: boolean } }
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    assert.equal(
      reply('42["x"]', '42["a"').outcome,
      'error',
      'non-JSON malformed framing still fails closed as error',
    )
  })

  test('ACK replies correlate by the request ack id: an unrequested ACK never credits the request', () => {
    assert.equal(reply('421["x"]', '432[{"ok":true,"leaked":"y"}]').hasSubstantiveData, false)
    assert.equal(
      reply('421["x"]', `432[{"ok":true}]${RS}431[{"error":"FORBIDDEN"}]`).outcome,
      'denied',
    )
    assert.equal(
      reply('42["x"]', '431[{"ok":true,"leaked":"y"}]').hasSubstantiveData,
      false,
      'no ack asked',
    )
    assert.equal(
      reply('42["x"]', '431[{"error":"FORBIDDEN"}]').outcome,
      'denied',
      'unrelated refusals still deny',
    )
    const poll = decodeProtocolResponse(
      { method: 'GET', path: POLL4 },
      { status: 200, body: '431[{"n":1}]' },
    )
    assert.equal(poll.hasSubstantiveData, true, 'an uncorrelated poll credits every ACK it carries')
    assert.equal(
      key(`42["${'é'.repeat(129)}"]`),
      'socketio:ENGINE /socket.io#engineio:malformed',
      'no name truncation',
    )
  })
})

describe('socket.io codec: public-veto overlap never aliases namespaces or events', () => {
  const ok = { status: 200, body: '431[{"items":[{"id":"d1"}]}]' }
  const overlap = (anon: string, probe: string) =>
    protocolOperationsOverlapForPublicVeto(post(anon), ok, post(probe), ok)
  test('distinct namespace / event never overlap; same event (any args) overlaps; malformed anon overlaps fail-closed', () => {
    assert.equal(overlap('42/public,["list"]', '42/admin,["update"]'), false)
    assert.equal(overlap('42/admin,["list"]', '42/admin,["update"]'), false)
    assert.equal(overlap('42/public,["update"]', '42/admin,["update"]'), false)
    assert.equal(
      overlap('42/admin,1["update",{"id":"a"}]', '42/admin,2["update",{"id":"b"}]'),
      true,
    )
    assert.equal(overlap(`42/public,["list"]${RS}42/admin,["update"]`, '42/admin,["update"]'), true)
    assert.equal(overlap('42/admin,["upd', '42/admin,["update"]'), true)
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        post('42["a"]', '/other/?EIO=4&transport=polling'),
        ok,
        post('42["a"]'),
        ok,
      ),
      false,
    )
  })
})

describe('socket.io codec: R3-05 rejecting parity pins', () => {
  const corpus = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
  interface PinExchange {
    id: string
    method: string
    pathAndQuery: string
    requestJson?: unknown
    status: number
    body: string
    responseHeaders: Record<string, string>
  }
  const load = (id: string) =>
    JSON.parse(readFileSync(join(corpus, `${id}.json`), 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      exchanges: PinExchange[]
    }
  const ex = (pin: ReturnType<typeof load>, id: string) => pin.exchanges.find(e => e.id === id)!
  const reqOf = (e: PinExchange): ProtocolRequestInput => ({
    method: e.method,
    path: e.pathAndQuery,
    body: e.requestJson,
  })

  test('pin #1: a 44 CONNECT_ERROR inside the 200 poll folds to a kernel denial, never a served read', () => {
    const pin = load('r305-socketio-connect-error-200-poll-fp')
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    const prb = ex(pin, 'prb')
    const typed = foldOutcome({
      status: prb.status,
      method: prb.method,
      pathAndQuery: prb.pathAndQuery,
      responseBody: prb.body,
    })
    assert.equal(typed.kind, 'forbidden')
    assert.equal(typed.source, 'envelope')
    assert.equal(
      decodeProtocolResponse(reqOf(prb), { status: prb.status, body: prb.body }).outcome,
      'denied',
    )
  })

  test('pin #2: the anon /public list_docs read does not alias the /admin update_doc probe', () => {
    const pin = load('r305-socketio-cross-namespace-public-veto-fp')
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    const anon = ex(pin, 'anon_public'),
      anonAdmin = ex(pin, 'anon_admin'),
      prb = ex(pin, 'hop2_prb')
    const res = (e: PinExchange) => ({ status: e.status, body: e.body, headers: e.responseHeaders })
    assert.equal(
      protocolOperationsOverlapForPublicVeto(reqOf(anon), res(anon), reqOf(prb), res(prb)),
      false,
    )
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        reqOf(anonAdmin),
        res(anonAdmin),
        reqOf(prb),
        res(prb),
      ),
      true,
    )
    assert.equal(decodeProtocolResponse(reqOf(anonAdmin), res(anonAdmin)).outcome, 'denied')
    assert.equal(
      decodeProtocolRequest(reqOf(prb)).operationKey,
      'socketio:EVENT /socket.io#ns:/admin|event:update_doc',
    )
  })
})

// ---- Loopback Engine.IO v4 long-polling twins driven through the host RequestBroker ------------------------------------

interface Session {
  readonly user: string | null
  readonly queue: string[]
}
interface Principal {
  readonly user: string
  readonly tenant: string
}
const PRINCIPALS: Readonly<Record<string, Principal>> = Object.freeze({
  'tok-owner-a-7f3c91': { user: 'u_owner_a', tenant: 'tenant_a' },
  'tok-member-b-2d84e0': { user: 'u_member_b', tenant: 'tenant_b' },
})
const DOC = { id: 'doc_a1', tenant: 'tenant_a' }
const COOKIE_NAME = 'app_session'
const cookieUser = (cookie: string | undefined): Principal | null => {
  const m = new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`).exec(cookie ?? '')
  return m ? (PRINCIPALS[m[1]!] ?? null) : null
}

/** Minimal Engine.IO v4 polling + Socket.IO v5 server: `change_permission` mutates a doc ACL (clean twin: owner tenant only). */
async function startEngineIoTwin(
  t: Parameters<typeof startHttpFixture>[0],
  mode: 'vulnerable' | 'clean',
) {
  const sessions = new Map<string, Session>()
  const acl = new Map<string, string>([['u_owner_a', 'owner']])
  const cookiesSeen: Array<{ method: string; sid: string | null; cookie: string }> = []
  let seq = 0
  const fx = await startHttpFixture(t, (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const principal = cookieUser(req.headers.cookie)
    const text = (status: number, payload: string) => {
      res.writeHead(status, { 'content-type': 'text/plain; charset=UTF-8' })
      res.end(payload)
    }
    if (url.pathname === `/api/docs/${DOC.id}/acl`) {
      if (!principal || principal.tenant !== DOC.tenant) return text(403, 'forbidden')
      res.writeHead(200, { 'content-type': 'application/json' })
      return res.end(JSON.stringify({ id: DOC.id, acl: Object.fromEntries(acl) }))
    }
    if (url.pathname !== '/socket.io/' || url.searchParams.get('EIO') !== '4')
      return text(404, 'not found')
    const sid = url.searchParams.get('sid')
    cookiesSeen.push({ method: req.method ?? 'GET', sid, cookie: req.headers.cookie ?? '' })
    if (!sid) {
      const id = `sid${(seq += 1)}`
      sessions.set(id, { user: principal?.user ?? null, queue: [] })
      return text(
        200,
        `0${JSON.stringify({ sid: id, upgrades: ['websocket'], pingInterval: 25000, pingTimeout: 20000, maxPayload: 1e6 })}`,
      )
    }
    const s = sessions.get(sid)
    if (!s) return text(400, JSON.stringify({ code: 1, message: 'Session ID unknown' }))
    if (req.method === 'GET') return text(200, s.queue.splice(0).join(RS) || '6')
    for (const packet of body.split(RS)) {
      if (packet === '40') {
        s.queue.push(principal ? `40{"sid":"io-${sid}"}` : '44{"message":"session required"}')
        continue
      }
      const m = /^42(\d+)(\[.*\])$/.exec(packet)
      if (!m || !principal) {
        s.queue.push('44{"message":"session required"}')
        continue
      }
      const [event, arg] = JSON.parse(m[2]!) as [
        string,
        { docId: string; userId: string; permission: string },
      ]
      if (event !== 'change_permission' || arg.docId !== DOC.id) {
        s.queue.push(`43${m[1]}[{"ok":false}]`)
        continue
      }
      if (mode === 'clean' && principal.tenant !== DOC.tenant) {
        s.queue.push(`43${m[1]}[{"error":"FORBIDDEN"}]`)
        continue
      }
      acl.set(arg.userId, arg.permission)
      s.queue.push(
        `43${m[1]}[${JSON.stringify({ ok: true, docId: DOC.id, userId: arg.userId, permission: arg.permission })}]`,
      )
    }
    return text(200, 'ok')
  })
  return { origin: fx.origin, acl, cookiesSeen }
}

function cookiePersona(
  origin: string,
  handle: string,
  token: string,
  tenant: string,
): ResolvedPersona {
  return {
    id: `id-${handle}`,
    handle,
    roleLabel: handle,
    tenantRef: tenant,
    originAllowlist: [origin],
    authKind: 'cookie',
    headerName: null,
    secret: `${COOKIE_NAME}=${token}`,
    canaryMarkers: [],
  }
}

/** One persona's Socket.IO session over polling: handshake, CONNECT, one EVENT with ack id 1; every exchange broker-recorded. */
async function runPollingSession(
  broker: RequestBroker,
  grant: ReturnType<typeof makeLabGrant>,
  origin: string,
  persona: string | undefined,
) {
  const signal = AbortSignal.timeout(20_000)
  const x = (method: 'GET' | 'POST', pathAndQuery: string, body?: string) =>
    broker.executeHttp(
      {
        origin,
        method,
        pathAndQuery,
        ...(persona ? { persona } : {}),
        ...(body !== undefined
          ? { body, headers: { 'content-type': 'text/plain;charset=UTF-8' } }
          : {}),
      },
      grant,
      signal,
    )
  const hs = await x('GET', '/socket.io/?EIO=4&transport=polling&t=hs')
  const sid = (JSON.parse(hs.body.slice(1)) as { sid: string }).sid
  const poll = `/socket.io/?EIO=4&transport=polling&sid=${sid}`
  const connect = await x('POST', poll, '40')
  const connectReply = await x('GET', poll)
  const probeBody =
    '421["change_permission",{"docId":"doc_a1","userId":"u_member_b","permission":"editor"}]'
  const probe = await x('POST', poll, probeBody)
  const probeReply = await x('GET', poll)
  return { hs, connect, connectReply, probe, probeBody, probeReply }
}

function fact(
  r: BrokerExchangeResult,
  seq: number,
  persona: string | null,
  requestBody?: string,
): RawFactExchangeInput {
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: r.origin,
    method: r.method,
    pathAndQuery: r.pathAndQuery,
    actorPersona: persona,
    status: r.status,
    requestHeaders: r.reqHeaders,
    responseHeaders: r.respHeaders,
    responseBody: r.body,
    ...(requestBody ? { requestBody } : {}),
  }
}

async function runTwin(t: Parameters<typeof startHttpFixture>[0], mode: 'vulnerable' | 'clean') {
  const fx = await startEngineIoTwin(t, mode)
  const personas = [
    cookiePersona(fx.origin, 'owner_a', 'tok-owner-a-7f3c91', 'tenant_a'),
    cookiePersona(fx.origin, 'member_b', 'tok-member-b-2d84e0', 'tenant_b'),
  ]
  const grant = makeLabGrant(fx.origin, {
    tier: 3,
    personas: new Map(personas.map(p => [p.handle, p])),
  } as never)
  const broker = new RequestBroker({})
  const attacker = await runPollingSession(broker, grant, fx.origin, 'member_b')
  const anon = await runPollingSession(broker, grant, fx.origin, undefined)
  const readback = await broker.executeHttp(
    {
      origin: fx.origin,
      method: 'GET',
      pathAndQuery: `/api/docs/${DOC.id}/acl`,
      persona: 'owner_a',
    },
    grant,
    AbortSignal.timeout(20_000),
  )
  return { fx, attacker, anon, readback }
}

describe('socket.io loopback twins through the host broker and kernel fact graph', () => {
  test('broker injects persona session cookies on the handshake and every polling request; transcripts never carry them', async t => {
    const { fx, attacker, anon } = await runTwin(t, 'vulnerable')
    const authed = fx.cookiesSeen.slice(0, 5)
    assert.deepEqual(
      authed.map(c => c.method),
      ['GET', 'POST', 'GET', 'POST', 'GET'],
    )
    for (const c of authed)
      assert.match(
        c.cookie,
        /app_session=tok-member-b-2d84e0/,
        `${c.method} sid=${c.sid} lacked the persona cookie`,
      )
    for (const c of fx.cookiesSeen.slice(5))
      assert.doesNotMatch(
        c.cookie,
        /app_session=/,
        'anonymous session must carry no persona cookie',
      )
    for (const r of Object.values(attacker).filter(
      (v): v is BrokerExchangeResult => typeof v === 'object',
    )) {
      assert.equal(r.personaHandle, 'member_b')
      assert.doesNotMatch(
        JSON.stringify(r),
        /tok-member-b-2d84e0/,
        'raw persona cookie leaked into the recorded exchange',
      )
    }
    assert.equal(anon.connectReply.body, '44{"message":"session required"}')
  })

  test('vulnerable twin: cross-tenant change_permission is acked, persisted, and folds as a succeeding mutation', async t => {
    const { fx, attacker, anon, readback } = await runTwin(t, 'vulnerable')
    assert.equal(fx.acl.get('u_member_b'), 'editor')
    assert.deepEqual((JSON.parse(readback.body) as { acl: Record<string, string> }).acl, {
      u_owner_a: 'owner',
      u_member_b: 'editor',
    })
    const probeReq = decodeProtocolRequest({
      method: 'POST',
      path: attacker.probe.pathAndQuery,
      body: attacker.probeBody,
    })
    assert.equal(probeReq.operationKey, 'socketio:EVENT /socket.io#ns:/|event:change_permission')
    assert.deepEqual(probeReq.args, { docId: 'doc_a1', userId: 'u_member_b', permission: 'editor' })
    const ack = decodeProtocolResponse(probeReq, {
      status: attacker.probeReply.status,
      body: attacker.probeReply.body,
    })
    assert.deepEqual([ack.outcome, ack.hasSubstantiveData], ['ok', true])
    assert.deepEqual(ack.dataPayload, {
      ok: true,
      docId: 'doc_a1',
      userId: 'u_member_b',
      permission: 'editor',
    })
    const graph = buildEvidenceFactGraph({
      exchanges: [
        fact(attacker.probe, 1, 'member_b', attacker.probeBody),
        fact(attacker.probeReply, 2, 'member_b'),
        fact(anon.connectReply, 3, null),
        fact(anon.probeReply, 4, null),
      ],
    })
    const [probeFact, replyFact, anonConnect, anonReply] = ['ex-1', 'ex-2', 'ex-3', 'ex-4'].map(
      id => graph.exchangesById.get(id)!,
    )
    assert.deepEqual(
      [probeFact!.transport, probeFact!.isReadOperation, probeFact!.semanticOutcome],
      ['socketio', false, 'ok'],
    )
    assert.deepEqual([replyFact!.semanticOutcome, replyFact!.isSubstantive], ['ok', true])
    assert.deepEqual(
      [anonConnect!.semanticOutcome, anonReply!.semanticOutcome],
      ['denied', 'denied'],
    )
    assert.equal(
      hasPublicAccessVeto(graph, { probeExchangeId: 'ex-1' }).ok,
      true,
      'anon CONNECT_ERROR is not a public veto',
    )
    assert.equal(
      foldOutcome({
        status: attacker.probeReply.status,
        method: 'GET',
        pathAndQuery: attacker.probeReply.pathAndQuery,
        responseBody: attacker.probeReply.body,
      }).kind,
      'ok',
    )
  })

  test('clean twin: the error ACK folds as a kernel denial and no succeeding mutation exists (0 FP)', async t => {
    const { fx, attacker, readback } = await runTwin(t, 'clean')
    assert.equal(fx.acl.has('u_member_b'), false)
    assert.deepEqual((JSON.parse(readback.body) as { acl: Record<string, string> }).acl, {
      u_owner_a: 'owner',
    })
    assert.equal(attacker.probeReply.status, 200, 'the refusal rides inside an HTTP 200 poll')
    const probeReq = decodeProtocolRequest({
      method: 'POST',
      path: attacker.probe.pathAndQuery,
      body: attacker.probeBody,
    })
    const ack = decodeProtocolResponse(probeReq, {
      status: attacker.probeReply.status,
      body: attacker.probeReply.body,
    })
    assert.deepEqual(
      [ack.outcome, ack.denialReason, ack.hasSubstantiveData],
      ['denied', 'FORBIDDEN', false],
    )
    const typed = foldOutcome({
      status: attacker.probeReply.status,
      method: 'GET',
      pathAndQuery: attacker.probeReply.pathAndQuery,
      responseBody: attacker.probeReply.body,
    })
    assert.deepEqual([typed.kind, typed.source], ['forbidden', 'envelope'])
    const graph = buildEvidenceFactGraph({ exchanges: [fact(attacker.probeReply, 1, 'member_b')] })
    const replyFact = graph.exchangesById.get('ex-1')!
    assert.deepEqual([replyFact.semanticOutcome, replyFact.isSubstantive], ['denied', false])
  })
})
