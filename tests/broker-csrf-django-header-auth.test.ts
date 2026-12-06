/**
 * Django/DRF passive-session CSRF on header-credential personas.
 *
 * Live class (DRF + `SessionMiddleware`): a token-header persona (`Authorization: Token <key>`) receives
 * `Set-Cookie: sessionid=...; csrftoken=...` on earlier requests. The run-scoped persona jar replays both cookies on
 * later mutations, the framework then CSRF-checks the request, and every replayed create answers `403 CSRF Failed`.
 *
 * These tests drive the production egress shaper (`toBrokerRequest`) over a REAL `RequestBroker` against a loopback
 * Django-shaped twin and prove:
 *   - a header persona's authenticated mutations bind the jar CSRF token and succeed (`201`) once the passive session
 *     cookies ride the request; the pre-fix shape (no `csrfBind`) is the failure class (`403`);
 *   - the header persona's request body is never rewritten by CSRF binding;
 *   - a jar `csrftoken` cookie maps to Django's `X-CSRFToken` header, `XSRF-TOKEN` still maps to `X-XSRF-TOKEN`;
 *   - a non-2xx `ownerExchangeId` setup create never binds the victim seed mint (`findVictimSeedExchange`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { toBrokerRequest, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord, TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { buildRecordedExchangesFromFactLog } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  evaluateLiveTenancyOrRbac,
  mintTenancyCanaryIntoLedger,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const API_TOKEN = 'Token kovo-drf-key-0001'
const SESSION_ID = 's1'
const CSRF_COOKIE = 'tok123'
const XSRF_COOKIE = 'xtok456'

interface Seen {
  method: string
  path: string
  cookie: string
  xCsrfToken: string | undefined
  xCsrfTokenHyphen: string | undefined
  xXsrfToken: string | undefined
  body: string
}

const cookieValue = (raw: string, name: string): string | undefined =>
  raw
    .split(';')
    .map(p => p.trim())
    .find(p => p.startsWith(`${name}=`))
    ?.slice(name.length + 1)

/** Django/DRF-shaped twin: `SessionMiddleware` mints `sessionid` + `csrftoken`; a session-bearing unsafe call needs `X-CSRFToken`. */
function startDjangoTwin(t: { after: (fn: () => void | Promise<void>) => void }) {
  const seen: Seen[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c as Buffer)))
    req.on('end', () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://twin.local')
      const cookie = String(req.headers.cookie ?? '')
      const header = (name: string): string | undefined => {
        const v = req.headers[name]
        return Array.isArray(v) ? v[0] : v
      }
      seen.push({
        method,
        path: url.pathname,
        cookie,
        xCsrfToken: header('x-csrftoken'),
        xCsrfTokenHyphen: header('x-csrf-token'),
        xXsrfToken: header('x-xsrf-token'),
        body: Buffer.concat(chunks).toString('utf8'),
      })
      const setCookies: string[] = []
      if (url.pathname === '/xsrf/') setCookies.push(`XSRF-TOKEN=${XSRF_COOKIE}; Path=/`)
      else if (!cookieValue(cookie, 'sessionid'))
        setCookies.push(
          `sessionid=${SESSION_ID}; Path=/; HttpOnly`,
          `csrftoken=${CSRF_COOKIE}; Path=/`,
        )
      const reply = (status: number, payload: unknown): void => {
        res.writeHead(status, {
          'content-type': 'application/json',
          ...(setCookies.length > 0 ? { 'set-cookie': setCookies } : {}),
        })
        res.end(JSON.stringify(payload))
      }
      if (method === 'GET') return reply(200, { ok: true })
      if (url.pathname === '/echo/') return reply(200, { ok: true })
      const tokenAuth = header('authorization') === API_TOKEN
      const sessionAuth = cookieValue(cookie, 'sessionid') === SESSION_ID
      if (!tokenAuth && !sessionAuth)
        return reply(401, { detail: 'Authentication credentials were not provided.' })
      // DRF `SessionAuthentication.enforce_csrf`: a session-bearing request must echo the csrftoken cookie.
      if (sessionAuth && header('x-csrftoken') !== cookieValue(cookie, 'csrftoken'))
        return reply(403, { id: randomUUID(), detail: 'CSRF Failed: CSRF token missing.' })
      return reply(201, { id: randomUUID() })
    })
  })
  server.listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  return new Promise<{ origin: string; seen: Seen[] }>(resolve => {
    server.once('listening', () => {
      const addr = server.address()
      resolve({
        origin: `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`,
        seen,
      })
    })
  })
}

function persona(origin: string, handle: string, extra: Partial<ResolvedPersona>): ResolvedPersona {
  return {
    id: `p_${handle}`,
    handle,
    roleLabel: handle,
    tenantRef: 'org-a',
    privilege: 'owner',
    originAllowlist: [origin],
    canaryMarkers: [],
    ...extra,
  } as unknown as ResolvedPersona
}

function egressFor(origin: string, personas: Map<string, ResolvedPersona>, runId: string) {
  const grant = makeLabGrant(origin, { tier: 3, personas })
  const e = {
    run: { id: runId, scopeRevision: 1 },
    assignmentId: `${runId}-a1`,
    grant,
    secrets: [],
  } as unknown as Pick<V9EgressCtx, 'run' | 'assignmentId' | 'grant' | 'secrets'>
  return { grant, e }
}

test('header persona: passive Django session cookies get the jar csrftoken bound as X-CSRFToken on every mutation', async t => {
  const twin = await startDjangoTwin(t)
  const personas = new Map([
    [
      'drf_token',
      persona(twin.origin, 'drf_token', {
        authKind: 'header',
        headerName: 'Authorization',
        secret: API_TOKEN,
      }),
    ],
  ])
  const runId = 'run-django-header-csrf'
  const { grant, e } = egressFor(twin.origin, personas, runId)
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal

  // Any earlier CSRF-bound persona request opens the run-scoped baseline jar, which records Django's passive session.
  const seed = await broker.executeHttp(
    {
      origin: twin.origin,
      method: 'GET',
      pathAndQuery: '/',
      headers: {},
      persona: 'drf_token',
      runId,
      assignmentId: `${runId}-a0`,
      scopeRevision: 1,
      csrfBind: true,
    },
    grant,
    signal,
  )
  assert.equal(seed.status, 200)

  const shape = (path: string, body: string, contentType: string) =>
    toBrokerRequest(
      e,
      {
        origin: twin.origin,
        method: 'POST',
        path,
        headers: { 'content-type': contentType },
        principalId: 'drf_token',
        body,
      },
      () => {},
    ).brokerReq
  const jsonBody = JSON.stringify({ title: 'kovo task' })
  const tasks = shape('/api/tasks/', jsonBody, 'application/json')
  assert.equal(
    tasks.csrfBind,
    true,
    'every authenticated mutation binds CSRF, header personas included',
  )

  // Failure class: the pre-fix shape (no csrfBind) replays the passive session without the token -> 403.
  const { csrfBind: _dropped, ...preFix } = tasks
  const denied = await broker.executeHttp(preFix as BrokerHttpRequest, grant, signal)
  assert.equal(denied.status, 403)

  for (const req of [tasks, shape('/api/projects/', jsonBody, 'application/json')]) {
    const res = await broker.executeHttp(req, grant, signal)
    assert.equal(res.status, 201, `header persona mutation ${req.pathAndQuery} must succeed`)
  }
  const formBody = 'title=kovo+form'
  const form = await broker.executeHttp(
    shape('/api/tasks/', formBody, 'application/x-www-form-urlencoded'),
    grant,
    signal,
  )
  assert.equal(form.status, 201)

  const posts = twin.seen.filter(s => s.method === 'POST')
  const bound = posts.filter(s => s.xCsrfToken !== undefined)
  assert.equal(bound.length, 3)
  for (const s of bound) {
    assert.equal(s.xCsrfToken, CSRF_COOKIE)
    assert.equal(s.xCsrfTokenHyphen, undefined, 'Django reads X-CSRFToken, never X-CSRF-Token')
    assert.ok(cookieValue(s.cookie, 'sessionid'), 'the passive session cookie rides the mutation')
  }
  assert.deepEqual(
    posts.filter(s => s.xCsrfToken !== undefined).map(s => s.body),
    [jsonBody, jsonBody, formBody],
    'CSRF binding never rewrites a header persona request body',
  )
})

test('cookie persona: jar csrftoken -> X-CSRFToken, XSRF-TOKEN -> X-XSRF-TOKEN', async t => {
  const twin = await startDjangoTwin(t)
  const personas = new Map([
    [
      'web_user',
      persona(twin.origin, 'web_user', {
        authKind: 'cookie',
        headerName: 'Cookie',
        secret: 'appsession=c1',
      }),
    ],
  ])
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  const send = async (runId: string, method: 'GET' | 'POST', path: string) => {
    const grant = makeLabGrant(twin.origin, { tier: 3, personas })
    const res = await broker.executeHttp(
      {
        origin: twin.origin,
        method,
        pathAndQuery: path,
        headers: {},
        persona: 'web_user',
        runId,
        assignmentId: `${runId}-a1`,
        csrfBind: true,
        ...(method === 'POST' ? { body: '{}' } : {}),
      } as BrokerHttpRequest,
      grant,
      signal,
    )
    return res.status
  }

  assert.equal(await send('run-cookie-django', 'GET', '/'), 200)
  assert.equal(await send('run-cookie-django', 'POST', '/echo/'), 200)
  const django = twin.seen.at(-1)!
  assert.equal(django.xCsrfToken, CSRF_COOKIE)
  assert.equal(django.xCsrfTokenHyphen, undefined)
  assert.equal(django.xXsrfToken, undefined)

  assert.equal(await send('run-cookie-xsrf', 'GET', '/xsrf/'), 200)
  assert.equal(await send('run-cookie-xsrf', 'POST', '/echo/'), 200)
  const angular = twin.seen.at(-1)!
  assert.equal(angular.xXsrfToken, XSRF_COOKIE)
  assert.equal(angular.xCsrfToken, undefined)
  assert.equal(angular.xCsrfTokenHyphen, undefined)
})

test('findVictimSeedExchange: a non-2xx ownerExchangeId setup create never binds the victim seed mint', () => {
  const tenancyPersonas = new Map<string, ResolvedPersona>([
    ['org_a_owner', persona('https://app.test', 'org_a_owner', { tenantRef: 'org-a' })],
    ['org_b_owner', persona('https://app.test', 'org_b_owner', { tenantRef: 'org-b' })],
  ])
  const ledger: HostCanaryMintRecord[] = []
  const victim = mintTenancyCanaryIntoLedger(
    { purpose: 'victim_seed', persona: 'org_a_owner' },
    tenancyPersonas,
    ledger,
  )
  assert.ok(victim)
  const boundMintFor = (setupStatus: number) => {
    const log = new HostFactLog()
    const base = {
      origin: 'https://app.test',
      requestHeaders: { 'content-type': 'application/json' },
      responseHeaders: {},
    }
    log.recordExchange({
      ...base,
      exchangeId: 'ex_setup',
      method: 'POST',
      pathAndQuery: '/api/tasks/',
      status: setupStatus,
      rawRequestBody: JSON.stringify({ title: victim.token }),
      rawResponseBody: JSON.stringify(
        setupStatus < 300 ? { id: 'task_a_1', title: victim.token } : { detail: 'CSRF Failed' },
      ),
      actor: 'org_a_owner',
      arm: 'setup',
    })
    log.recordExchange({
      ...base,
      exchangeId: 'ex_list',
      method: 'GET',
      pathAndQuery: '/api/tasks/?page=1',
      status: 200,
      rawRequestBody: null,
      rawResponseBody: JSON.stringify({ results: [{ id: 'task_a_0', title: victim.token }] }),
      actor: 'org_a_owner',
      arm: 'setup',
    })
    log.recordExchange({
      ...base,
      exchangeId: 'ex_probe',
      method: 'GET',
      pathAndQuery: '/api/tasks/task_a_1/',
      status: 200,
      rawRequestBody: null,
      rawResponseBody: JSON.stringify({ id: 'task_a_1', title: victim.token }),
      actor: 'org_b_owner',
      arm: 'probe',
    })
    let kernelInput: TenancyCanaryInput | undefined
    evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      mode: 'read',
      recordedExchanges: buildRecordedExchangesFromFactLog(log),
      personas: tenancyPersonas,
      hostMintLedger: ledger,
      ownerExchangeId: 'ex_setup',
      terminalExchangeId: 'ex_probe',
      onTenancyCanaryEvaluated: input => {
        kernelInput = input
      },
    })
    assert.ok(kernelInput, 'the tenancy kernel was evaluated')
    return kernelInput.hostMintLedger?.find(m => m.canary === victim.token)?.mintedInExchangeId
  }

  assert.equal(boundMintFor(201), 'ex_setup', 'a 2xx owner create binds the victim seed')
  assert.equal(
    boundMintFor(403),
    'ex_list',
    'a non-2xx owner create never binds; a prior 2xx victim read does',
  )
})
