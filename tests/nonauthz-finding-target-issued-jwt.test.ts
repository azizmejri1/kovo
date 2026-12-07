/**
 * BH17 Lens C evidence-integrity guards (hermetic loopback, 0 FP):
 *   - choreographed `csrf` / `mass_assignment` / `prototype_pollution` findings bind to the mutating arm, never the
 *     trailing after-readback GET the choreography ends on;
 *   - a genuine compact JWT the server issued in a login/signup response body or `Set-Cookie` is never a forgery.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import {
  genuinePersonaJwts,
  observeJwtTamper,
  verifyNonAuthzFinding,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'

// R3-05: host-verified readOnly premises on the restricted field (premise gate).
const MA_PREMISES = readOnlyPremises('PATCH', '/users/me', ['role'])

const COOKIE = 'sid=victim-session-01'

function capturingSink(): { sink: FindingSink; confirmed: ConfirmedOutcome[] } {
  const confirmed: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm(o) {
      confirmed.push(o)
      return { findingId: `f-${confirmed.length}`, created: true }
    },
    adoptPersisted() {},
    get confirmedPersisted() {
      return confirmed.length
    },
  }
  return { sink, confirmed }
}

describe('choreographed non-AuthZ findings bind to the mutating arm, not the readback GET', () => {
  let server: ReturnType<typeof createServer>
  let origin = ''
  let seq = 0
  const acct = { name: 'Victim', role: 'user', bio: 'initial' }
  const polluted: Record<string, unknown> = { title: 'Roadmap' }

  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const readJson = async (req: IncomingMessage): Promise<Record<string, unknown>> => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const raw = Buffer.concat(chunks).toString('utf8')
    return raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
  }
  const transport: LiveChoreographTransport = async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId && req.principalId !== 'anon') headers.cookie = COOKIE
    const resp = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const resHeaders: Record<string, string> = {}
    resp.headers.forEach((v, k) => {
      resHeaders[k] = v
    })
    seq += 1
    return {
      exchangeId: `bh17-ex-${seq}`,
      status: resp.status,
      headers: resHeaders,
      bodyText: await resp.text(),
    }
  }

  before(async () => {
    server = createServer(async (req, res) => {
      if (req.headers.cookie !== COOKIE) return send(res, 401, { error: 'unauthenticated' })
      const path = new URL(req.url ?? '/', 'http://x').pathname
      if (req.method === 'GET')
        return send(res, 200, path === '/board' ? { ...polluted } : { ...acct })
      const body = await readJson(req)
      if (path === '/settings' && typeof body.bio === 'string') acct.bio = body.bio
      if (path === '/users/me') {
        if (typeof body.name === 'string') acct.name = body.name
        if (typeof body.role === 'string') acct.role = body.role
      }
      if (path === '/board') {
        const proto = Object.getOwnPropertyDescriptor(body, '__proto__')?.value as unknown
        if (proto && typeof proto === 'object') Object.assign(polluted, proto)
        if (typeof body.title === 'string') polluted.title = body.title
        return send(res, 200, { ...polluted })
      }
      return send(res, 200, { ...acct })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  type Case = {
    oracle: 'csrf' | 'mass_assignment' | 'prototype_pollution'
    method: string
    path: string
  }
  const cases: (Case & { body: string; resp: Record<string, string> })[] = [
    {
      oracle: 'csrf',
      method: 'POST',
      path: '/settings',
      body: JSON.stringify({ bio: 'hi' }),
      resp: {
        'content-type': 'application/json',
        'set-cookie': `${COOKIE}; Path=/; SameSite=None; Secure`,
      },
    },
    {
      oracle: 'mass_assignment',
      method: 'PATCH',
      path: '/users/me',
      body: JSON.stringify({ name: 'Mallory', role: 'admin' }),
      resp: { 'content-type': 'application/json' },
    },
    {
      oracle: 'prototype_pollution',
      method: 'POST',
      path: '/board',
      body: '{"title":"Roadmap","__proto__":{"isAdmin":"yes"}}',
      resp: { 'content-type': 'application/json' },
    },
  ]
  for (const c of cases) {
    test(`${c.oracle}: persisted finding targets ${c.method} ${c.path}, never the trailing readback GET`, async () => {
      const log = new HostFactLog()
      log.recordExchange({
        exchangeId: `ex-${c.oracle}`,
        origin,
        method: c.method,
        pathAndQuery: c.path,
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: COOKIE },
        responseHeaders: c.resp,
        rawRequestBody: c.body,
        rawResponseBody: JSON.stringify({ ...acct }),
        actor: 'victim',
        ...(c.oracle === 'csrf' ? { ambientAuth: 'cookie' as const } : {}),
      })
      const { sink, confirmed } = capturingSink()
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: c.oracle,
        factLog: log,
        exchangeIds: [`ex-${c.oracle}`],
        transport,
        sink,
      })
      assert.ok(verdict.verified, JSON.stringify(verdict))
      assert.equal(confirmed.length, 1)
      const o = confirmed[0]!
      assert.equal(o.method, c.method)
      assert.equal(o.path, c.path)
      assert.deepEqual(o.receipt.receipt.target, { origin, method: c.method, pathAndQuery: c.path })
      // All 5 arms (ending on the readback GET) stay cited as custody evidence; only the target moved.
      assert.equal(verdict.exchangeIds.length, 5)
      assert.deepEqual(o.receipt.receipt.exchangeIds, verdict.exchangeIds)
    })
  }
})

describe('JWTs issued in login/signup responses are genuine, never forgeries', () => {
  const ORIGIN = 'http://127.0.0.1:4601'
  const SECRET = 'bh17-loopback-jwt-secret'
  const seg = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
  const signed = (claims: object) => {
    const hp = `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg(claims)}`
    return `${hp}.${createHmac('sha256', SECRET).update(hp).digest('base64url')}`
  }
  const arm = (
    id: string,
    actor: string | null,
    status: number,
    headers: Record<string, string>,
    extra: Partial<HostExchangeFactInput> = {},
  ): HostExchangeFactInput => ({
    exchangeId: id,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/account',
    status,
    actor,
    requestHeaders: headers,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: status === 200 ? '{"id":7,"plan":"pro"}' : '{"error":"unauthorized"}',
    ...extra,
  })
  const issued = (id: string, where: 'body' | 'cookie', token: string) =>
    arm(
      id,
      null,
      200,
      { 'content-type': 'application/json' },
      {
        method: 'POST',
        pathAndQuery: where === 'body' ? '/api/signup' : '/api/login',
        responseHeaders: {
          'content-type': 'application/json',
          ...(where === 'cookie' ? { 'Set-Cookie': `session=${token}; Path=/; HttpOnly` } : {}),
        },
        rawResponseBody:
          where === 'body' ? JSON.stringify({ ok: true, accessToken: token }) : '{"ok":true}',
      },
    )

  async function settle(arms: readonly HostExchangeFactInput[], cited: readonly string[]) {
    const log = new HostFactLog()
    for (const a of arms) log.recordExchange(a)
    return {
      log,
      settled: await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'jwt_oauth',
        factLog: log,
        exchangeIds: cited,
      }),
    }
  }

  for (const where of ['body', 'cookie'] as const) {
    const issuedIn = where === 'body' ? 'signup response body' : 'login Set-Cookie'
    test(`FP pin: anonymous probe replaying a JWT issued in the ${issuedIn} is rejected`, async () => {
      const carol = signed({ sub: 'carol' })
      const { log, settled } = await settle(
        [
          issued('ex-issue', where, carol),
          arm('ex-a', 'alice', 200, { authorization: `Bearer ${signed({ sub: 'alice' })}` }),
          arm('ex-b', null, 401, { authorization: 'Bearer expired-session-0000' }),
          arm('ex-c', null, 200, { authorization: `Bearer ${carol}` }),
        ],
        ['ex-a', 'ex-b', 'ex-c'],
      )
      const all = log.orderedExchanges()
      const probe = log.getExchange('ex-c')
      assert.ok(genuinePersonaJwts(all, probe).has(carol))
      assert.deepEqual(
        observeJwtTamper(log.getExchange('ex-a'), probe, genuinePersonaJwts(all, probe)),
        {
          ok: false,
          code: 'jwt_tamper_not_observed',
        },
      )
      assert.ok(
        !settled.verified && settled.failureCode === 'jwt_tamper_not_observed',
        JSON.stringify(settled),
      )
    })
  }

  test('probe response echoing its own token never launders a forgery into the genuine set', () => {
    const forged = `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg({ sub: 'root' })}.Zm9yZ2Vk`
    const probe = arm(
      'ex-c',
      null,
      200,
      { authorization: `Bearer ${forged}` },
      {
        rawResponseBody: JSON.stringify({ token: forged }),
      },
    )
    const log = new HostFactLog()
    log.recordExchange(probe)
    assert.equal(
      genuinePersonaJwts(log.orderedExchanges(), log.getExchange('ex-c')).has(forged),
      false,
    )
  })

  test('TP: structural forgeries still confirm alongside an issued login token', async () => {
    const genuine = signed({ sub: 'alice' })
    const [h, p, sig] = genuine.split('.') as [string, string, string]
    const cases = [
      [`${seg({ alg: 'none', typ: 'JWT' })}.${p}.`, 'alg_none'],
      [`${h}.${p}.`, 'unverified_signature'],
      [`${h}.${p}.${sig.slice(0, -4)}AAAA`, 'unverified_signature'],
      [`${h}.${seg({ sub: 'alice', role: 'admin' })}.${sig}`, 'tampered_claim'],
    ] as const
    for (const [forged, kind] of cases) {
      const { log, settled } = await settle(
        [
          issued('ex-issue', 'body', genuine),
          arm('ex-a', 'alice', 200, { authorization: `Bearer ${genuine}` }),
          arm('ex-b', null, 401, { authorization: 'Bearer expired-session-0000' }),
          arm('ex-c', 'alice', 200, { authorization: `Bearer ${forged}` }),
        ],
        ['ex-a', 'ex-b', 'ex-c'],
      )
      const probe = log.getExchange('ex-c')
      assert.deepEqual(
        observeJwtTamper(
          log.getExchange('ex-a'),
          probe,
          genuinePersonaJwts(log.orderedExchanges(), probe),
        ),
        { ok: true, kind },
      )
      assert.ok(
        settled.verified && settled.oracleId === 'jwt_oauth_bypass',
        `${kind}: ${JSON.stringify(settled)}`,
      )
    }
  })
})
