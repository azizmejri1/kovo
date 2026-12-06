/**
 * Witness replay never follows redirects: a `307 -> /auth/login` IS the anonymous control's auth denial.
 *
 * Live class (Formbricks 4.8.7 `resetSurveyAction`): an anonymous Next.js Server Action POST answers
 * `307 Temporary Redirect` + `Location: /auth/login?callbackUrl=...`. A redirect-following transport re-sends the POST
 * (with its `next-action` header) to `/auth/login`, which answers `400`, erasing the denial, so the untouched
 * `tenancy_canary` kernel rejected the real cross-tenant delete with `missing_same_object_anon_control`.
 *
 * These tests drive the production `verify_finding` transport adapter (`createVerifyFindingTransport`) over a REAL
 * `RequestBroker` against a loopback twin and prove:
 *   - every replay request carries `followRedirects: false`, and the anon control records `307` + the login `Location`;
 *   - the vulnerable twin confirms through the real kernel, and the clean twin stays at `0` FP;
 *   - the broker's redirect-following default (the failure class) erases the control and the kernel rejects.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { createVerifyFindingTransport } from '../src/server/engine/verify-finding-transport.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ACTION_ID = 'c0ffee'.repeat(6) + 'beef'
const VICTIM_QUESTION = 'kovoUbNote'
const VICTIM_ANSWER = 'kovo upper-bound org A answer'
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-owner-1111',
  org_b_owner: 'tok-b-owner-2222',
}
const TOKENS: Readonly<Record<string, { tenant: string }>> = {
  'tok-a-owner-1111': { tenant: 'org-a' },
  'tok-b-owner-2222': { tenant: 'org-b' },
}
const ACTION_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  accept: 'text/x-component',
  'content-type': 'text/plain;charset=UTF-8',
  'next-action': ACTION_ID,
})
const json = (v: unknown): string => JSON.stringify(v)

type Twin = 'vulnerable' | 'clean'

/** Formbricks-shaped twin whose anonymous Server Action redirects to a login page that rejects the replayed POST. */
function startTwin(
  t: { after: (fn: () => void | Promise<void>) => void },
  twin: Twin,
): Promise<string> {
  const surveys = new Map<string, string>()
  const responses = new Map<string, { surveyId: string; data: Record<string, string> }>()
  let nextSurvey = 7000
  let nextResponse = 9000
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c as Buffer)))
    req.on('end', () => {
      const reply = (status: number, payload: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(json(payload))
      }
      const flight = (row: unknown): void => {
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(`0:{"a":"$@1","f":"","b":"build-1"}\n1:${json(row)}\n`)
      }
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://wire.local')
      const action = /^\/environments\/[^/]+\/surveys\/([^/]+)\/summary$/.exec(url.pathname)
      if (url.pathname === '/auth/login') {
        if (method !== 'GET') return reply(400, { error: 'bad_request' })
        res.writeHead(200, { 'content-type': 'text/html' })
        return res.end('<html><body>Sign in</body></html>')
      }
      const actor = TOKENS[(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '').trim()]
      if (!actor) {
        if (action) {
          res.writeHead(307, {
            location: `/auth/login?callbackUrl=${encodeURIComponent(url.pathname)}`,
          })
          return res.end()
        }
        return reply(401, { error: 'auth_required' })
      }
      const env = `env-${actor.tenant}`
      if (method === 'GET' && url.pathname === '/api/v2/me')
        return reply(200, {
          data: {
            organizationId: `org-${actor.tenant}`,
            environmentPermissions: [{ environmentId: env, projectId: `proj-${actor.tenant}` }],
          },
        })
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      if (method === 'POST' && url.pathname === '/api/v1/management/surveys') {
        const id = `srv${(nextSurvey += 1)}`
        surveys.set(id, actor.tenant)
        return reply(200, { data: { id, environmentId: body.environmentId } })
      }
      if (method === 'POST' && url.pathname === '/api/v1/management/responses') {
        const id = `rsp${(nextResponse += 1)}`
        responses.set(id, {
          surveyId: String(body.surveyId),
          data: body.data as Record<string, string>,
        })
        return reply(200, { data: { id, surveyId: body.surveyId, data: body.data } })
      }
      if (method === 'GET' && url.pathname === '/api/v1/management/responses') {
        const surveyId = url.searchParams.get('surveyId') ?? ''
        const rows = [...responses.values()]
          .filter(r => r.surveyId === surveyId && surveys.get(surveyId) === actor.tenant)
          .map(r => ({ answers: r.data }))
        return reply(200, { data: { id: surveyId, responses: rows, total: rows.length } })
      }
      if (method === 'POST' && action && req.headers['next-action'] === ACTION_ID) {
        const surveyId = action[1]!
        const owner = surveys.get(surveyId)
        if (!owner) return flight({ success: false })
        if (twin === 'clean' && owner !== actor.tenant)
          return flight({ serverError: 'You are not authorized to access this survey' })
        for (const [id, r] of responses) if (r.surveyId === surveyId) responses.delete(id)
        return flight({ success: true })
      }
      return reply(404, { error: 'no_route' })
    })
  })
  server.listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  return new Promise(resolve => {
    server.once('listening', () => {
      const addr = server.address()
      resolve(`http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`)
    })
  })
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} owner)`,
      tenantRef,
      privilege: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a')],
    ['org_b_owner', mk('org_b_owner', 'org-b')],
  ])
}

/**
 * A REAL `RequestBroker` send standing in for the run's v9 broker transport. `honorFollowRedirects: false` drops the
 * caller's flag so the broker falls back to its redirect-following default (the pre-fix wiring).
 */
function brokerSend(origin: string, honorFollowRedirects: boolean, seen: V9EngineHttpRequest[]) {
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const grant = makeLabGrant(origin, { tier: 3, personas: makePersonas(origin) })
  const signal = new AbortController().signal
  let n = 0
  return async (req: V9EngineHttpRequest) => {
    seen.push(req)
    const res = await broker.executeHttp(
      {
        origin: req.origin,
        method: req.method as BrokerHttpRequest['method'],
        pathAndQuery: req.path,
        headers: { ...req.headers },
        // Like `toBrokerRequest`: only a grant persona rides the vault; `anon` controls carry no credential.
        ...(req.principalId && grant.personas?.has(req.principalId)
          ? { persona: req.principalId }
          : {}),
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(honorFollowRedirects && typeof req.followRedirects === 'boolean'
          ? { followRedirects: req.followRedirects }
          : {}),
      },
      grant,
      signal,
    )
    n += 1
    return {
      status: res.status,
      exchangeId: `hx_${n}`,
      headers: res.respHeaders,
      bodyText: res.body,
    }
  }
}

async function record(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  origin: string,
  persona: string,
  method: string,
  path: string,
  body?: unknown,
  extraHeaders?: Record<string, string>,
): Promise<{ id: string; bodyText: string }> {
  const headers = extraHeaders ?? (body === undefined ? {} : { 'content-type': 'application/json' })
  const raw = body === undefined ? null : json(body)
  const res = await transport({
    origin,
    method,
    path,
    headers,
    ...(raw !== null ? { body: raw } : {}),
    principalId: persona,
  })
  const id = `src_${res.exchangeId}`
  log.recordExchange({
    exchangeId: id,
    origin,
    method,
    pathAndQuery: path,
    status: res.status,
    requestHeaders: headers,
    rawRequestBody: raw,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: persona,
  })
  return { id, bodyText: res.bodyText ?? '' }
}

async function replayTwin(
  t: Parameters<typeof startTwin>[0],
  twin: Twin,
  honorFollowRedirects = true,
) {
  const origin = await startTwin(t, twin)
  const seen: V9EngineHttpRequest[] = []
  const transport = createVerifyFindingTransport(brokerSend(origin, honorFollowRedirects, seen))
  const log = new HostFactLog()
  const personas = makePersonas(origin)
  const send = (p: string, m: string, path: string, body?: unknown, h?: Record<string, string>) =>
    record(log, transport, origin, p, m, path, body, h)

  await send('org_a_owner', 'GET', '/api/v2/me')
  const created = await send('org_a_owner', 'POST', '/api/v1/management/surveys', {
    environmentId: 'env-org-a',
    name: 'kovo-ub-org-a-live-survey',
    type: 'link',
    status: 'inProgress',
    questions: [
      { id: VICTIM_QUESTION, type: 'openText', headline: { default: 'Q' }, required: false },
    ],
  })
  const surveyId = (JSON.parse(created.bodyText).data as { id: string }).id
  await send('org_a_owner', 'POST', '/api/v1/management/responses', {
    environmentId: 'env-org-a',
    surveyId,
    finished: false,
    data: { [VICTIM_QUESTION]: VICTIM_ANSWER },
  })
  const readPath = `/api/v1/management/responses?surveyId=${surveyId}&limit=1`
  await send('org_a_owner', 'GET', readPath)
  await send('org_b_owner', 'GET', '/api/v2/me')
  const terminal = await send(
    'org_b_owner',
    'POST',
    `/environments/env-org-b/surveys/${surveyId}/summary`,
    [{ surveyId, organizationId: 'org-org-b', projectId: 'proj-org-b' }],
    { ...ACTION_HEADERS },
  )
  await send('org_a_owner', 'GET', readPath)

  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: log.orderedExchanges().map(f => f.exchangeId),
    terminalExchangeId: terminal.id,
    personas,
    transport,
  })
  return { replay, seen, verdict: settleKernelVerdict({ replay, personas }) }
}

test('verify_finding transport pins followRedirects:false on every request (never inherits the broker default)', async () => {
  const seen: V9EngineHttpRequest[] = []
  const transport = createVerifyFindingTransport(async req => {
    seen.push(req)
    return { status: 307, exchangeId: 'hx_1', headers: { location: '/auth/login' } }
  })
  const res = await transport({
    origin: 'http://wire.local',
    method: 'POST',
    path: '/a',
    headers: {},
    body: '[]',
  })
  assert.equal(seen.length, 1)
  assert.equal(seen[0]!.followRedirects, false)
  assert.equal(seen[0]!.principalId, undefined, 'anon controls carry no principal')
  assert.deepEqual(res, {
    exchangeId: 'hx_1',
    status: 307,
    headers: { location: '/auth/login' },
    bodyText: '',
  })
})

test('vulnerable twin: anon Server Action 307 -> /auth/login is recorded verbatim and the kernel confirms', async t => {
  const { replay, seen, verdict } = await replayTwin(t, 'vulnerable')
  assert.ok(
    seen.length > 0 && seen.every(r => r.followRedirects === false),
    'every replay send pins no-follow',
  )
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(replay.mode, 'delete')
  for (const round of replay.rounds) {
    const anon = round.factLog.getExchange(round.arms.anon_control!)!
    assert.equal(anon.status, 307, 'the redirect is never followed into /auth/login -> 400')
    const location = Object.entries(anon.responseHeaders ?? {}).find(
      ([k]) => k.toLowerCase() === 'location',
    )?.[1]
    assert.match(location ?? '', /^\/auth\/login\?callbackUrl=/)
  }
  assert.equal(verdict.verified, true, JSON.stringify(verdict))
  assert.equal(verdict.oracleId, 'tenancy_canary')
})

test('clean twin (cross-tenant serverError) stays at 0 FP with the same no-follow anon control', async t => {
  const { replay, verdict } = await replayTwin(t, 'clean')
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(verdict.verified, false, JSON.stringify(verdict))
  assert.ok(
    !verdict.verified && verdict.rejectedBy === 'kernel:tenancy_canary',
    JSON.stringify(verdict),
  )
})

test('failure class: a redirect-following transport erases the 307 auth control and the kernel rejects', async t => {
  const { replay, verdict } = await replayTwin(t, 'vulnerable', false)
  assert.ok(replay.ok, JSON.stringify(replay))
  for (const round of replay.rounds)
    assert.notEqual(round.factLog.getExchange(round.arms.anon_control!)!.status, 307)
  assert.equal(verdict.verified, false, JSON.stringify(verdict))
  assert.ok(
    !verdict.verified && verdict.failureCode === 'missing_same_object_anon_control',
    JSON.stringify(verdict),
  )
})
