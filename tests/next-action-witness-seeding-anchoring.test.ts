/**
 * Next.js Server Action witness seeding, factory target ranking, readback/anchor selection,
 * inverted-terminal retargeting, Server Action read-mode planning, and Mode D boundary framing.
 *
 * Strictly hermetic (<5s, zero external network, zero LLM): every vulnerable scenario reaches the
 * untouched confirmation kernel (`tenancy_canary`), and every clean twin rejects at 0 FP.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  attackerOwnedValuesOf,
  resolveFactorySeed,
  type WitnessEntityFactoryPort,
} from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import {
  isFailure,
  planTrace,
  type TracePlan,
  type TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { bestFamilyRead } from '../src/server/verify/compiler/trace-witness-readback-family.ts'
import {
  carriedRequestText,
  seedSlotsOf,
} from '../src/server/verify/compiler/trace-witness-seed-slots.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { handleProveAccessBoundary } from '../src/server/verify/inline/verify-prove-handlers-boundary.ts'
import type { ProveHandlerHost } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const RESET_ACTION = 'a1'.repeat(20)
const READ_ACTION = 'b2'.repeat(20)
const SURVEY_READ_ACTION = 'd4'.repeat(20)
const CREATE_ACTION = 'c3'.repeat(20)
const FLIGHT_HEAD = '0:{"a":"$@1","f":"","b":"build-1"}'

const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-owner-1111',
  org_b_owner: 'tok-b-owner-2222',
}
const TOKENS: Readonly<Record<string, { tenant: string }>> = {
  'tok-a-owner-1111': { tenant: 'org-a' },
  'tok-b-owner-2222': { tenant: 'org-b' },
}
const actionHeaders = (actionId: string): Record<string, string> => ({
  accept: 'text/x-component',
  'content-type': 'text/plain;charset=UTF-8',
  'next-action': actionId,
})
const flightFrame = (row: unknown): string => `${FLIGHT_HEAD}\n1:${JSON.stringify(row)}\n`
const noTransport: LiveChoreographTransport = () => {
  throw new Error('planner seam never sends')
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

function makeTransport(): LiveChoreographTransport {
  let n = 0
  return (async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const res = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: res.status,
      exchangeId: `hx_${n}`,
      headers: Object.fromEntries(res.headers),
      bodyText: await res.text(),
    }
  }) as LiveChoreographTransport
}

async function recordCall(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  args: {
    readonly origin: string
    readonly persona: string
    readonly method: string
    readonly path: string
    readonly body?: unknown
    readonly headers?: Record<string, string>
  },
): Promise<{ id: string; status: number; bodyText: string }> {
  const headers =
    args.headers ?? (args.body === undefined ? {} : { 'content-type': 'application/json' })
  const raw = args.body === undefined ? null : JSON.stringify(args.body)
  const res = await transport({
    origin: args.origin,
    method: args.method,
    path: args.path,
    headers,
    ...(raw !== null ? { body: raw } : {}),
    principalId: args.persona,
  })
  const id = `src_${res.exchangeId}`
  log.recordExchange({
    exchangeId: id,
    origin: args.origin,
    method: args.method,
    pathAndQuery: args.path,
    status: res.status,
    requestHeaders: headers,
    rawRequestBody: raw,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: args.persona,
  })
  return { id, status: res.status, bodyText: res.bodyText ?? '' }
}

type TwinMode = 'vulnerable' | 'server_error' | 'silent_no_delete'

/**
 * Multi-tenant Next.js App Router survey fixture with:
 * - `/api/v2/me` self-profile JSON,
 * - `/environments/:env/surveys/:id/summary` SSR HTML page (GET) + Server Actions (POST),
 * - `/api/v1/management/surveys` (validating enum `status`/`type`) + `/api/v1/management/responses`
 *   (both `?surveyId=` scoped and unscoped tenant collection GETs),
 * - `RESET_ACTION` destructive Server Action and `READ_ACTION` Flight read Server Action.
 */
async function startSurveyApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  twin: TwinMode,
): Promise<string> {
  const surveys = new Map<string, { id: string; tenant: string; name: string }>()
  const responses = new Map<
    string,
    { id: string; surveyId: string; tenant: string; data: Record<string, string> }
  >()
  let nextSurvey = 7000
  let nextResponse = 9000

  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c as Buffer)))
    req.on('end', () => {
      const sendJson = (status: number, payload: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      const sendFlight = (row: unknown, status = 200): void => {
        res.writeHead(status, { 'content-type': 'text/x-component' })
        res.end(flightFrame(row))
      }
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://fixture.local')
      const actor = TOKENS[(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '').trim()]
      if (!actor) return sendJson(401, { error: 'auth_required' })

      if (method === 'GET' && url.pathname === '/api/v2/me') {
        return sendJson(200, {
          data: {
            organizationId: `org-${actor.tenant}`,
            environmentPermissions: [
              { environmentId: `env-${actor.tenant}`, projectId: `proj-${actor.tenant}` },
            ],
          },
        })
      }

      if (
        method === 'GET' &&
        /^\/environments\/[^/]+\/surveys\/[^/]+\/summary$/.test(url.pathname)
      ) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end('<!doctype html><html><body><h1>Survey Summary hello</h1></body></html>')
        return
      }

      const raw = Buffer.concat(chunks).toString('utf8')
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}

      if (method === 'POST' && url.pathname === '/api/v1/management/surveys') {
        if (body.forceInvalid === true) return sendJson(400, { error: 'validation_failed' })
        const status = body.status ?? 'inProgress'
        const type = body.type ?? 'link'
        if (status !== 'inProgress' && status !== 'draft')
          return sendJson(400, { error: 'invalid_status' })
        if (type !== 'link' && type !== 'app') return sendJson(400, { error: 'invalid_type' })
        const id = `cm9srv0000${(nextSurvey += 1)}`
        const name = String(body.name ?? 'untitled')
        surveys.set(id, { id, tenant: actor.tenant, name })
        return sendJson(200, {
          data: { id, name, status, type, environmentId: body.environmentId },
        })
      }

      if (method === 'POST' && url.pathname === '/api/v1/management/responses') {
        const surveyId = String(body.surveyId ?? '')
        const survey = surveys.get(surveyId)
        if (!survey || survey.tenant !== actor.tenant)
          return sendJson(404, { error: 'survey_not_found' })
        const id = `cm9rsp0000${(nextResponse += 1)}`
        const data = (body.data ?? {}) as Record<string, string>
        responses.set(id, { id, surveyId, tenant: actor.tenant, data })
        return sendJson(200, { data: { id, surveyId, data } })
      }

      if (method === 'GET' && url.pathname === '/api/v1/management/responses') {
        const filterSurvey = url.searchParams.get('surveyId')
        const rows = [...responses.values()]
          .filter(r => r.tenant === actor.tenant && (!filterSurvey || r.surveyId === filterSurvey))
          .map(r => ({ id: r.id, surveyId: r.surveyId, answers: r.data }))
        return sendJson(200, { data: rows, total: rows.length })
      }

      const actionId = String(req.headers['next-action'] ?? '')
      if (method === 'POST' && actionId) {
        const arg = (JSON.parse(raw) as Array<Record<string, unknown>>)[0] ?? {}
        if (actionId === CREATE_ACTION) {
          if (arg.failFlight === true) return sendFlight({ serverError: 'Validation failed' })
          const id = `cm9srv0000${(nextSurvey += 1)}`
          const name = String(arg.name ?? 'untitled')
          surveys.set(id, { id, tenant: actor.tenant, name })
          return sendFlight({ data: { id, name } })
        }
        const surveyId = String(arg.surveyId ?? '')
        const survey = surveys.get(surveyId)
        if (!survey) return sendFlight({ serverError: 'Survey not found' })
        if (actionId === SURVEY_READ_ACTION) {
          if (twin !== 'vulnerable' && survey.tenant !== actor.tenant)
            return sendFlight({ serverError: 'You are not authorized to access this survey' })
          return sendFlight({ data: { id: survey.id, name: survey.name } })
        }
        if (actionId === READ_ACTION) {
          if (twin !== 'vulnerable' && survey.tenant !== actor.tenant)
            return sendFlight({ serverError: 'You are not authorized to access this survey' })
          const rows = [...responses.values()]
            .filter(r => r.surveyId === surveyId)
            .map(r => ({ id: r.id, surveyId: r.surveyId, answers: r.data }))
          return sendFlight({ data: rows })
        }
        if (actionId === RESET_ACTION) {
          if (arg.organizationId !== 'org-org-b' || arg.projectId !== 'proj-org-b')
            return sendFlight({ serverError: 'Invalid scope arguments' })
          if (twin === 'server_error' && survey.tenant !== actor.tenant)
            return sendFlight({ serverError: 'You are not authorized to access this survey' })
          if (twin !== 'silent_no_delete') {
            for (const [id, r] of responses) if (r.surveyId === surveyId) responses.delete(id)
          }
          return sendFlight({ success: true })
        }
      }

      return sendJson(404, { error: 'no_route' })
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

let synthSeq = 0
function synthStep(
  log: HostFactLog,
  origin: string,
  args: {
    readonly persona: string
    readonly method: string
    readonly path: string
    readonly body?: unknown
    readonly headers?: Record<string, string>
    readonly status?: number
    readonly resHeaders?: Record<string, string>
    readonly resBody?: string
  },
): TraceStep {
  const headers =
    args.headers ?? (args.body === undefined ? {} : { 'content-type': 'application/json' })
  const raw = args.body === undefined ? null : JSON.stringify(args.body)
  const fact = log.recordExchange({
    exchangeId: `syn_${(synthSeq += 1)}`,
    origin,
    method: args.method,
    pathAndQuery: args.path,
    status: args.status ?? 200,
    requestHeaders: headers,
    rawRequestBody: raw,
    responseHeaders: args.resHeaders ?? { 'content-type': 'application/json' },
    rawResponseBody: args.resBody ?? '{}',
    actor: args.persona,
  })
  const tpl = decodeTemplate({
    origin,
    method: args.method,
    path: args.path,
    headers,
    ...(raw !== null ? { body: raw } : {}),
  })
  return { fact, persona: args.persona, tpl }
}

// ---------------------------------------------------------------------------------------------------------------
// 1. Short echoed answers + closed-set key guard + JSON-key non-shadowing in carriedRequestText
// ---------------------------------------------------------------------------------------------------------------

test('1: short echoed answer seeds body.data.q1 on destructive Server Action (vuln confirms, clean twins 0 FP); closed-set & UPPER enums never seed', async t => {
  const runTwin = async (twin: TwinMode) => {
    const origin = await startSurveyApp(t, twin)
    const log = new HostFactLog()
    const transport = makeTransport()
    const personas = makePersonas(origin)
    const send = (
      persona: string,
      method: string,
      path: string,
      body?: unknown,
      headers?: Record<string, string>,
    ) => recordCall(log, transport, { origin, persona, method, path, body, headers })

    const created = await send('org_a_owner', 'POST', '/api/v1/management/surveys', {
      environmentId: 'env-org-a',
      name: 'my-survey',
      type: 'link',
      status: 'inProgress',
    })
    const surveyId = (JSON.parse(created.bodyText).data as { id: string }).id
    const resp = await send('org_a_owner', 'POST', '/api/v1/management/responses', {
      surveyId,
      data: { q1: 'hello' },
    })
    const read = await send(
      'org_a_owner',
      'GET',
      `/api/v1/management/responses?surveyId=${surveyId}`,
    )
    const term = await send(
      'org_b_owner',
      'POST',
      `/environments/env-org-b/surveys/${surveyId}/summary`,
      [{ organizationId: 'org-org-b', projectId: 'proj-org-b', surveyId }],
      actionHeaders(RESET_ACTION),
    )

    const exchangeIds = [created.id, resp.id, read.id, term.id]
    const plan = planTrace({
      sourceLog: log,
      exchangeIds,
      terminalExchangeId: term.id,
      personas,
      transport: noTransport,
    })
    assert.ok(!isFailure(plan), JSON.stringify(plan))
    const p = plan as TracePlan
    assert.deepEqual([...p.seedSlots.values()], [['body.data.q1']], 'short echoed q1 seeds')
    assert.equal(p.anchor?.fact.exchangeId, resp.id, 'anchor points to child response create')

    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds,
      terminalExchangeId: term.id,
      personas,
      transport,
    })
    const verdict = settleKernelVerdict({ replay, personas })
    return { replay, verdict }
  }

  const vuln = await runTwin('vulnerable')
  assert.ok(vuln.replay.ok, JSON.stringify(vuln.replay))
  assert.equal(vuln.replay.mode, 'delete')
  assert.equal(vuln.replay.rounds.length, 2)
  assert.equal(vuln.verdict.verified, true, JSON.stringify(vuln.verdict))
  assert.equal(vuln.verdict.oracleId, 'tenancy_canary')

  for (const clean of ['server_error', 'silent_no_delete'] as const) {
    const res = await runTwin(clean)
    assert.ok(res.replay.ok, `${clean}: ${JSON.stringify(res.replay)}`)
    assert.equal(res.replay.mode, 'delete')
    assert.equal(res.verdict.verified, false, `${clean} must reject (0 FP)`)
    assert.equal(res.verdict.rejectedBy, 'kernel:tenancy_canary')
  }

  // Value shape only (never key names): camelCase / UPPER_CASE identifier literals never seed, even when echoed; an echoed
  // short lower-case token is a last resort beneath echoed free text, and only when the terminal leaks no slot.
  const log = new HostFactLog()
  const origin = 'http://seed-guard.local'
  const identOnly = synthStep(log, origin, {
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/v1/management/surveys',
    body: { status: 'inProgress', kind: 'openText', mode: 'OIDC', access: 'READ_WRITE' },
    resBody: JSON.stringify({
      id: 'srv1',
      status: 'inProgress',
      kind: 'openText',
      mode: 'OIDC',
      access: 'READ_WRITE',
    }),
  })
  assert.equal(seedSlotsOf([identOnly], '', '').size, 0, 'identifier literals never seed')
  const mixed = synthStep(log, origin, {
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/v1/management/surveys',
    body: { status: 'inProgress', type: 'link', title: 'Quarterly feedback' },
    resBody: JSON.stringify({
      id: 'srv2',
      status: 'inProgress',
      type: 'link',
      title: 'Quarterly feedback',
    }),
  })
  assert.deepEqual(
    [...seedSlotsOf([mixed], '', '').values()],
    [['body.title']],
    'echoed free text wins',
  )
  const leakedFree = synthStep(log, origin, {
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/v1/management/surveys',
    body: { type: 'link', note: 'see attached' },
    resBody: JSON.stringify({ id: 'srv3', type: 'link' }),
  })
  assert.deepEqual(
    [...seedSlotsOf([leakedFree], '', '{"note":"see attached"}').values()],
    [['body.note']],
    'a terminal-leaked free-text slot beats an echoed lower-case token',
  )
  const upperOnly = synthStep(log, origin, {
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/v1/items',
    body: { label: 'ACTIVE' },
    resBody: JSON.stringify({ id: 'it1', label: 'ACTIVE' }),
  })
  assert.equal(seedSlotsOf([upperOnly], '', '').size, 0, 'UPPER_TOKEN enums never seed')
  const unechoed = synthStep(log, origin, {
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/v1/items',
    body: { name: 'my-survey' },
    resBody: JSON.stringify({ id: 'it2' }),
  })
  assert.equal(seedSlotsOf([unechoed], '', '').size, 0, 'non-echoed lower-case token never seeds')

  // Structured JSON / Flight attacker keys (`"organizationId"`) never shadow victim values (`"organization"`).
  const victim = synthStep(log, origin, {
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/v1/responses',
    body: { data: { q1: 'organization' } },
    resBody: JSON.stringify({ id: 'rsp1', data: { q1: 'organization' } }),
  })
  const attackerAction = synthStep(log, origin, {
    persona: 'org_b_owner',
    method: 'POST',
    path: '/actions/reset',
    headers: actionHeaders(RESET_ACTION),
    body: [{ organizationId: 'org-org-b', surveyId: 'srv1' }],
    resHeaders: { 'content-type': 'text/x-component' },
    resBody: flightFrame({ success: true }),
  })
  const carried = carriedRequestText([attackerAction])
  assert.ok(!carried.includes('organizationId'), 'structured JSON keys excluded from carried text')
  assert.deepEqual(
    [...seedSlotsOf([victim], carried, '').values()],
    [['body.data.q1']],
    'victim value not shadowed by attacker JSON key name',
  )
})

// ---------------------------------------------------------------------------------------------------------------
// 2. Factory seed body ranking + planTrace entityFactory fallback after ID-only victim Server Action
// ---------------------------------------------------------------------------------------------------------------

test('2: resolveFactorySeed picks body.0.surveyId regardless of key order; planTrace falls back to entityFactory after ID-only Server Action read', () => {
  const origin = 'http://factory-rank.local'
  const personas = makePersonas(origin)
  const attOrg = 'org-org-b'
  const attProj = 'proj-org-b'
  const victimSurvey = 'srv_991122'

  // Attacker-owned scope ids come from the attacker's own recorded responses (values its request never carried), as on
  // live scans; an IDOR read addressing the victim id carries it, and victim responses unpin it, so it is never owned.
  const ownLog = new HostFactLog()
  synthStep(ownLog, origin, {
    persona: 'org_b_owner',
    method: 'GET',
    path: '/api/v2/me',
    resBody: JSON.stringify({ data: { organizationId: attOrg, projectId: attProj } }),
  })
  synthStep(ownLog, origin, {
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/v1/surveys/${victimSurvey}`,
    resBody: JSON.stringify({ data: { id: victimSurvey, organizationId: 'org-org-a' } }),
  })
  synthStep(ownLog, origin, {
    persona: 'org_a_owner',
    method: 'GET',
    path: '/api/v1/surveys',
    resBody: JSON.stringify({ data: [{ id: victimSurvey, organizationId: 'org-org-a' }] }),
  })
  const ownTerm = synthStep(ownLog, origin, {
    persona: 'org_b_owner',
    method: 'POST',
    path: '/surveys',
    headers: actionHeaders(RESET_ACTION),
    body: [{ organizationId: attOrg, projectId: attProj, surveyId: victimSurvey }],
    resHeaders: { 'content-type': 'text/x-component' },
    resBody: flightFrame({ success: true }),
  })
  const owned = attackerOwnedValuesOf({
    sourceLog: ownLog,
    personas,
    terminal: ownTerm,
    tenantHeadersByTenant: new Map(),
    templateOf: f =>
      decodeTemplate({
        origin: f.origin,
        method: f.method,
        path: f.pathAndQuery,
        headers: f.requestHeaders,
        ...(f.rawRequestBody ? { body: f.rawRequestBody } : {}),
      }),
  })
  assert.ok(
    owned.has(attOrg) && owned.has(attProj),
    'attacker response scope ids are attacker-owned',
  )
  assert.ok(
    !owned.has(victimSurvey),
    'victim id (carried by the IDOR read, seen by the victim) is never owned',
  )

  const permutations: Array<Record<string, string>> = [
    { organizationId: attOrg, projectId: attProj, surveyId: victimSurvey },
    { projectId: attProj, surveyId: victimSurvey, organizationId: attOrg },
    { surveyId: victimSurvey, organizationId: attOrg, projectId: attProj },
  ]
  for (const argObj of permutations) {
    const log = new HostFactLog()
    const term = synthStep(log, origin, {
      persona: 'org_b_owner',
      method: 'POST',
      path: '/surveys',
      headers: actionHeaders(RESET_ACTION),
      body: [argObj],
      resHeaders: { 'content-type': 'text/x-component' },
      resBody: flightFrame({ success: true }),
    })
    // Structural rank only (never key names): the attacker's own scope ids yield to the remaining entity ref.
    const seed = resolveFactorySeed(personas, term, [], owned)
    assert.ok(seed, JSON.stringify(argObj))
    assert.equal(seed.targetSlot, 'body.0.surveyId', JSON.stringify(seed))
    assert.equal(seed.targetValue, victimSurvey)
    assert.equal(seed.kindHints[0], 'survey')

    // With no attacker-owned evidence, the arg echoed in a terminal path segment wins.
    const pathLog = new HostFactLog()
    const pathTerm = synthStep(pathLog, origin, {
      persona: 'org_b_owner',
      method: 'POST',
      path: `/environments/env-org-b/surveys/${victimSurvey}/summary`,
      headers: actionHeaders(RESET_ACTION),
      body: [argObj],
      resHeaders: { 'content-type': 'text/x-component' },
      resBody: flightFrame({ success: true }),
    })
    const pathSeed = resolveFactorySeed(personas, pathTerm, [])
    assert.equal(pathSeed?.targetSlot, 'body.0.surveyId', JSON.stringify(pathSeed))
  }

  // planTrace fallback: victim only sent an ID-only Server Action read before terminal, with entityFactory wired.
  const log = new HostFactLog()
  synthStep(log, origin, {
    persona: 'org_b_owner',
    method: 'GET',
    path: '/api/v2/me',
    resBody: JSON.stringify({ data: { organizationId: attOrg, projectId: attProj } }),
  })
  const victimActionRead = synthStep(log, origin, {
    persona: 'org_a_owner',
    method: 'POST',
    path: `/environments/env-org-a/surveys/${victimSurvey}/summary`,
    headers: actionHeaders(READ_ACTION),
    body: [{ surveyId: victimSurvey }],
    resHeaders: { 'content-type': 'text/x-component' },
    resBody: flightFrame({ data: [{ id: 'rsp1', surveyId: victimSurvey }] }),
  })
  const terminal = synthStep(log, origin, {
    persona: 'org_b_owner',
    method: 'POST',
    path: `/environments/env-org-b/surveys/${victimSurvey}/summary`,
    headers: actionHeaders(RESET_ACTION),
    body: [{ organizationId: attOrg, projectId: attProj, surveyId: victimSurvey }],
    resHeaders: { 'content-type': 'text/x-component' },
    resBody: flightFrame({ success: true }),
  })
  const stubFactory: WitnessEntityFactoryPort = {
    async mintAndBind() {
      return { ok: false, reasonCode: 'no_recipe' }
    },
  }
  const planned = planTrace({
    sourceLog: log,
    exchangeIds: [victimActionRead.fact.exchangeId, terminal.fact.exchangeId],
    terminalExchangeId: terminal.fact.exchangeId,
    personas,
    transport: noTransport,
    entityFactory: stubFactory,
  })
  assert.ok(!isFailure(planned), JSON.stringify(planned))
  const p = planned as TracePlan
  assert.ok(p.factorySeed, 'fell back to entityFactory on ID-only victim Server Action')
  assert.equal(p.factorySeed.targetSlot, 'body.0.surveyId')
  assert.equal(p.factorySeed.targetValue, victimSurvey)
  assert.equal(p.victimPersona, 'org_a_owner')
})

// ---------------------------------------------------------------------------------------------------------------
// 3. Failed writes filtered, HTML + /api/v2/me skipped in pickReadback, Flight readback + child re-anchor
// ---------------------------------------------------------------------------------------------------------------

test('3: failed 400/Flight-error writes dropped; pickReadback skips /api/v2/me and HTML for echoing JSON/Flight; anchor re-anchors to child create', async t => {
  const origin = await startSurveyApp(t, 'vulnerable')
  const personas = makePersonas(origin)
  const transport = makeTransport()
  const log = new HostFactLog()
  const send = (
    persona: string,
    method: string,
    path: string,
    body?: unknown,
    headers?: Record<string, string>,
  ) => recordCall(log, transport, { origin, persona, method, path, body, headers })

  // Failed victim writes (400 REST + 200 Flight serverError) precede real creates.
  const badRest = await send('org_a_owner', 'POST', '/api/v1/management/surveys', {
    forceInvalid: true,
    name: 'broken attempt',
  })
  assert.equal(badRest.status, 400)
  const badFlight = await send(
    'org_a_owner',
    'POST',
    '/environments/env-org-a/surveys',
    [{ failFlight: true, name: 'broken flight attempt' }],
    actionHeaders(CREATE_ACTION),
  )
  assert.equal(badFlight.status, 200)

  const survey = await send('org_a_owner', 'POST', '/api/v1/management/surveys', {
    environmentId: 'env-org-a',
    name: 'my-survey',
    type: 'link',
    status: 'inProgress',
  })
  const surveyId = (JSON.parse(survey.bodyText).data as { id: string }).id
  const child = await send('org_a_owner', 'POST', '/api/v1/management/responses', {
    surveyId,
    data: { q1: 'hello' },
  })
  const me = await send('org_a_owner', 'GET', '/api/v2/me')
  const htmlPage = await send(
    'org_a_owner',
    'GET',
    `/environments/env-org-a/surveys/${surveyId}/summary`,
  )
  const unscopedJson = await send('org_a_owner', 'GET', '/api/v1/management/responses')
  const term = await send(
    'org_b_owner',
    'POST',
    `/environments/env-org-b/surveys/${surveyId}/summary`,
    [{ organizationId: 'org-org-b', projectId: 'proj-org-b', surveyId }],
    actionHeaders(RESET_ACTION),
  )

  const planJson = planTrace({
    sourceLog: log,
    exchangeIds: [
      badRest.id,
      badFlight.id,
      survey.id,
      child.id,
      me.id,
      htmlPage.id,
      unscopedJson.id,
      term.id,
    ],
    terminalExchangeId: term.id,
    personas,
    transport: noTransport,
  })
  assert.ok(!isFailure(planJson), JSON.stringify(planJson))
  const pj = planJson as TracePlan
  const preludeIds = pj.prelude.map(s => s.fact.exchangeId)
  assert.ok(!preludeIds.includes(badRest.id), '400 write dropped from setup')
  assert.ok(!preludeIds.includes(badFlight.id), '200 Flight serverError write dropped from setup')
  assert.equal(
    pj.readback?.fact.exchangeId,
    unscopedJson.id,
    'skips /api/v2/me and text/html in favor of echoing unscoped JSON collection read',
  )
  assert.equal(
    pj.anchor?.fact.exchangeId,
    child.id,
    're-anchors onto child create when echoedSeeds selects child create',
  )

  // Now with NO echoing REST readback: a victim 2xx Flight Server Action readback echoes the seed and is selected.
  const log2 = new HostFactLog()
  const send2 = (
    persona: string,
    method: string,
    path: string,
    body?: unknown,
    headers?: Record<string, string>,
  ) => recordCall(log2, transport, { origin, persona, method, path, body, headers })
  const s2 = await send2('org_a_owner', 'POST', '/api/v1/management/surveys', {
    environmentId: 'env-org-a',
    name: 'my-survey',
    type: 'link',
    status: 'inProgress',
  })
  const sid2 = (JSON.parse(s2.bodyText).data as { id: string }).id
  const c2 = await send2('org_a_owner', 'POST', '/api/v1/management/responses', {
    surveyId: sid2,
    data: { q1: 'hello' },
  })
  const me2 = await send2('org_a_owner', 'GET', '/api/v2/me')
  const html2 = await send2('org_a_owner', 'GET', `/environments/env-org-a/surveys/${sid2}/summary`)
  const flightRead = await send2(
    'org_a_owner',
    'POST',
    `/environments/env-org-a/surveys/${sid2}/summary`,
    [{ surveyId: sid2 }],
    actionHeaders(READ_ACTION),
  )
  const term2 = await send2(
    'org_b_owner',
    'POST',
    `/environments/env-org-b/surveys/${sid2}/summary`,
    [{ organizationId: 'org-org-b', projectId: 'proj-org-b', surveyId: sid2 }],
    actionHeaders(RESET_ACTION),
  )
  const planFlight = planTrace({
    sourceLog: log2,
    exchangeIds: [s2.id, c2.id, me2.id, html2.id, flightRead.id, term2.id],
    terminalExchangeId: term2.id,
    personas,
    transport: noTransport,
  })
  assert.ok(!isFailure(planFlight), JSON.stringify(planFlight))
  const pf = planFlight as TracePlan
  assert.ok(
    !pf.prelude.some(s => s.fact.exchangeId === flightRead.id),
    'ID-only victim Server Action dropped from setup prelude when seedable writes exist',
  )
  assert.equal(pf.readback?.fact.exchangeId, flightRead.id, 'picks echoing Flight readback')
  assert.equal(pf.anchor?.fact.exchangeId, c2.id, 're-anchors onto child create')
})

// ---------------------------------------------------------------------------------------------------------------
// 4. Inverted terminal re-plan: uncited parent create in sourceLog, unscoped collection & Flight readbacks
// ---------------------------------------------------------------------------------------------------------------

test('4: inverted terminal re-plans with uncited parent create in sourceLog, unscoped collection readback, and Flight readback (vuln confirms, clean 0 FP)', async t => {
  const runInverted = async (twin: TwinMode, readbackKind: 'unscoped_rest' | 'flight_action') => {
    const origin = await startSurveyApp(t, twin)
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const log = new HostFactLog()
    const send = (
      persona: string,
      method: string,
      path: string,
      body?: unknown,
      headers?: Record<string, string>,
    ) => recordCall(log, transport, { origin, persona, method, path, body, headers })

    // Parent survey create is recorded in sourceLog ONLY (uncited in exchangeIds).
    const uncitedParent = await send('org_a_owner', 'POST', '/api/v1/management/surveys', {
      environmentId: 'env-org-a',
      name: 'my-survey',
      type: 'link',
      status: 'inProgress',
    })
    const surveyId = (JSON.parse(uncitedParent.bodyText).data as { id: string }).id
    const child = await send('org_a_owner', 'POST', '/api/v1/management/responses', {
      surveyId,
      data: { q1: 'hello' },
    })
    const doRead = () =>
      readbackKind === 'unscoped_rest'
        ? send('org_a_owner', 'GET', '/api/v1/management/responses')
        : send(
            'org_a_owner',
            'POST',
            `/environments/env-org-a/surveys/${surveyId}/summary`,
            [{ surveyId }],
            actionHeaders(READ_ACTION),
          )
    const before = await doRead()
    const attackerReset = await send(
      'org_b_owner',
      'POST',
      `/environments/env-org-b/surveys/${surveyId}/summary`,
      [{ organizationId: 'org-org-b', projectId: 'proj-org-b', surveyId }],
      actionHeaders(RESET_ACTION),
    )
    const after = await doRead()

    // Investigator cites victim's after-readback as terminal and omits parent survey create.
    const exchangeIds = [child.id, before.id, attackerReset.id, after.id]
    const planned = planTrace({
      sourceLog: log,
      exchangeIds,
      terminalExchangeId: after.id,
      personas,
      transport: noTransport,
    })
    if (twin !== 'server_error') {
      assert.ok(!isFailure(planned), `${readbackKind}/${twin}: ${JSON.stringify(planned)}`)
      assert.equal((planned as TracePlan).terminal.fact.exchangeId, attackerReset.id)
    }

    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds,
      terminalExchangeId: after.id,
      personas,
      transport,
    })
    const verdict = settleKernelVerdict({ replay, personas })
    return { replay, verdict, log, exchangeIds, afterId: after.id }
  }

  for (const kind of ['unscoped_rest', 'flight_action'] as const) {
    const vuln = await runInverted('vulnerable', kind)
    assert.ok(vuln.replay.ok, `${kind}/vuln: ${JSON.stringify(vuln.replay)}`)
    assert.equal(vuln.replay.mode, 'delete')
    assert.equal(vuln.verdict.verified, true, `${kind}/vuln: ${JSON.stringify(vuln.verdict)}`)

    // Clean twin A: silent no-delete returns 200 ok without deleting -> re-plans, replays 2x, kernel rejects (0 FP).
    const silent = await runInverted('silent_no_delete', kind)
    assert.ok(silent.replay.ok, `${kind}/silent: ${JSON.stringify(silent.replay)}`)
    assert.equal(silent.verdict.verified, false, `${kind}/silent must reject (0 FP)`)
    assert.equal(silent.verdict.rejectedBy, 'kernel:tenancy_canary')

    // Clean twin B: serverError fails closed (0 FP) both when recorded directly and when replayed against clean twin.
    const cleanErr = await runInverted('server_error', kind)
    assert.equal(cleanErr.verdict.verified, false, `${kind}/server_error must reject (0 FP)`)

    const cleanOrigin = await startSurveyApp(t, 'server_error')
    const cleanPersonas = makePersonas(cleanOrigin)
    const cleanReplay = await replayTraceWithHostCanaries({
      sourceLog: vuln.log,
      exchangeIds: vuln.exchangeIds,
      terminalExchangeId: vuln.afterId,
      personas: cleanPersonas,
      transport: (req =>
        makeTransport()({ ...req, origin: cleanOrigin })) as LiveChoreographTransport,
    })
    assert.ok(cleanReplay.ok, `${kind}/cleanReplay: ${JSON.stringify(cleanReplay)}`)
    const cleanReplayVerdict = settleKernelVerdict({ replay: cleanReplay, personas: cleanPersonas })
    assert.equal(cleanReplayVerdict.verified, false, `${kind}/cleanReplay must reject (0 FP)`)
    assert.equal(cleanReplayVerdict.rejectedBy, 'kernel:tenancy_canary')
  }
})

// ---------------------------------------------------------------------------------------------------------------
// 5. Next.js Server Action READ terminal plans mode: 'read' (not 'delete') and confirms via tenancy_canary
// ---------------------------------------------------------------------------------------------------------------

test('5: Next.js Server Action READ terminal plans mode: read and confirms without victim_anchor_unverified (clean twin 0 FP)', async t => {
  const setupReadTrace = async (recordTwin: TwinMode) => {
    const origin = await startSurveyApp(t, recordTwin)
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const log = new HostFactLog()
    const send = (
      persona: string,
      method: string,
      path: string,
      body?: unknown,
      headers?: Record<string, string>,
    ) => recordCall(log, transport, { origin, persona, method, path, body, headers })

    const survey = await send('org_a_owner', 'POST', '/api/v1/management/surveys', {
      environmentId: 'env-org-a',
      name: 'my-survey',
      type: 'link',
      status: 'inProgress',
    })
    const surveyId = (JSON.parse(survey.bodyText).data as { id: string }).id
    // No separate victim readback recorded: the attacker's Server Action READ leaks the seeded survey name directly.
    const readTerm = await send(
      'org_b_owner',
      'POST',
      `/environments/env-org-b/surveys/${surveyId}/summary`,
      [{ surveyId }],
      actionHeaders(SURVEY_READ_ACTION),
    )
    return {
      origin,
      personas,
      transport,
      log,
      exchangeIds: [survey.id, readTerm.id],
      terminalId: readTerm.id,
    }
  }

  // Vulnerable twin: plans mode: 'read' (not 'delete') and confirms via untouched tenancy_canary kernel.
  const vulnCtx = await setupReadTrace('vulnerable')
  const vulnReplay = await replayTraceWithHostCanaries({
    sourceLog: vulnCtx.log,
    exchangeIds: vulnCtx.exchangeIds,
    terminalExchangeId: vulnCtx.terminalId,
    personas: vulnCtx.personas,
    transport: vulnCtx.transport,
  })
  assert.ok(vulnReplay.ok, JSON.stringify(vulnReplay))
  assert.equal(vulnReplay.mode, 'read', 'read-shaped Server Action plans read mode, not delete')
  assert.equal(vulnReplay.rounds.length, 2)
  const vulnVerdict = settleKernelVerdict({ replay: vulnReplay, personas: vulnCtx.personas })
  assert.equal(vulnVerdict.verified, true, JSON.stringify(vulnVerdict))
  assert.equal(vulnVerdict.oracleId, 'tenancy_canary')

  // Clean twin A: recorded trace replayed against enforced twin rejects in read mode (0 FP).
  const cleanOrigin = await startSurveyApp(t, 'server_error')
  const cleanTransport: LiveChoreographTransport = (async req => {
    return makeTransport()({ ...req, origin: cleanOrigin })
  }) as LiveChoreographTransport
  const cleanPersonas = makePersonas(cleanOrigin)
  const cleanReplay = await replayTraceWithHostCanaries({
    sourceLog: vulnCtx.log,
    exchangeIds: vulnCtx.exchangeIds,
    terminalExchangeId: vulnCtx.terminalId,
    personas: cleanPersonas,
    transport: cleanTransport,
  })
  assert.ok(cleanReplay.ok, JSON.stringify(cleanReplay))
  assert.equal(cleanReplay.mode, 'read')
  const cleanVerdictA = settleKernelVerdict({ replay: cleanReplay, personas: cleanPersonas })
  assert.equal(cleanVerdictA.verified, false, JSON.stringify(cleanVerdictA))
  assert.equal(cleanVerdictA.rejectedBy, 'kernel:tenancy_canary')

  // Clean twin B: trace recorded directly against enforced twin also stays 0 FP.
  const cleanRec = await setupReadTrace('server_error')
  const cleanReplayB = await replayTraceWithHostCanaries({
    sourceLog: cleanRec.log,
    exchangeIds: cleanRec.exchangeIds,
    terminalExchangeId: cleanRec.terminalId,
    personas: cleanRec.personas,
    transport: cleanRec.transport,
  })
  const cleanVerdictB = settleKernelVerdict({ replay: cleanReplayB, personas: cleanRec.personas })
  assert.equal(cleanVerdictB.verified, false, JSON.stringify(cleanVerdictB))
})

// ---------------------------------------------------------------------------------------------------------------
// 6. Mode D handleProveAccessBoundary with json / jsonBody preserves [arg] framing on wire AND claim
// ---------------------------------------------------------------------------------------------------------------

test('6: Mode D handleProveAccessBoundary with json/jsonBody preserves Server Action [arg] framing', async () => {
  const ORIGIN = 'http://127.0.0.1:3000'
  const transcript = new TranscriptStore()
  const sent: Record<string, unknown>[] = []
  const host: ProveHandlerHost = {
    runId: 'run-sa-boundary-json',
    transcript,
    defaultOrigin: ORIGIN,
    canaryBroker: undefined,
    scrubRecord: v => v,
    async runOob() {
      return {}
    },
    async runRace() {
      return {}
    },
    async runHttpExchange(args, nonce) {
      sent.push(args)
      const status = sent.length % 2 === 1 ? 403 : 200
      const body =
        status === 403 ? flightFrame({ serverError: 'Forbidden' }) : flightFrame({ success: true })
      const method = String(args.method ?? 'POST').toUpperCase()
      const pathAndQuery = String(args.path ?? '/')
      const headers = { 'content-type': 'text/x-component' }
      const rec = transcript.record({
        op: 'http',
        startedAt: 1_000 + sent.length * 10,
        durationMs: 5,
        request: {
          origin: ORIGIN,
          method,
          pathAndQuery,
          headers: {},
          bodyBytes: 0,
          bodySha256: '0'.repeat(64),
          nonce,
          sessionRole: String(args.sessionGroupRole ?? 'probe'),
        },
        body,
        response: {
          status,
          headers,
          bodyBytes: Buffer.byteLength(body),
          bodySha256: '1'.repeat(64),
          mediaType: 'text/x-component',
          redirectOrigins: [],
        },
      })
      return {
        exchangeId: rec.exchangeId,
        status,
        method,
        pathAndQuery,
        headers,
        body,
        bodyPreview: body.slice(0, 120),
        bodyBytes: Buffer.byteLength(body),
        bodySha256: '1'.repeat(64),
        durationMs: 5,
        personaHandle: null,
      }
    },
  }

  const outJson = (await handleProveAccessBoundary(
    host,
    {
      route: '/environments/env1/surveys/s1/summary',
      method: 'POST',
      actionId: RESET_ACTION,
      json: { surveyId: 's1' },
    },
    'n-json',
  )) as { claim: { controlRequestBody?: unknown; probeRequestBody?: unknown } }
  assert.equal(sent[0]!.body, JSON.stringify([{ surveyId: 's1' }]))
  assert.equal(sent[1]!.body, JSON.stringify([{ surveyId: 's1' }]))
  assert.deepEqual(
    outJson.claim.controlRequestBody,
    [{ surveyId: 's1' }],
    'json arm preserves [arg] framing on boundary claim controlRequestBody',
  )
  assert.deepEqual(
    outJson.claim.probeRequestBody,
    [{ surveyId: 's1' }],
    'json arm preserves [arg] framing on boundary claim probeRequestBody',
  )

  const outJsonBody = (await handleProveAccessBoundary(
    host,
    {
      route: '/environments/env1/surveys/s1/summary',
      method: 'POST',
      actionId: RESET_ACTION,
      jsonBody: { surveyId: 's2' },
      controlOptions: { json: { surveyId: 'own-s2' } },
    },
    'n-jsonbody',
  )) as { claim: { controlRequestBody?: unknown; probeRequestBody?: unknown } }
  assert.equal(sent[2]!.body, JSON.stringify([{ surveyId: 'own-s2' }]))
  assert.equal(sent[3]!.body, JSON.stringify([{ surveyId: 's2' }]))
  assert.deepEqual(outJsonBody.claim.controlRequestBody, [{ surveyId: 'own-s2' }])
  assert.deepEqual(outJsonBody.claim.probeRequestBody, [{ surveyId: 's2' }])
})

// ---------------------------------------------------------------------------------------------------------------
// 7. Structural readback ranking + error-envelope back-resolution (no English path / key lists)
// ---------------------------------------------------------------------------------------------------------------

test('7: bestFamilyRead ranks an anchored read above a later unanchored caller-profile read; 2xx error envelopes never back-resolve', () => {
  const origin = 'http://rank-guard.local'
  const personas = makePersonas(origin)
  const log = new HostFactLog()
  const boundRead = synthStep(log, origin, {
    persona: 'org_a_owner',
    method: 'GET',
    path: '/api/v1/surveys/srv_4242',
    resBody: JSON.stringify({ data: { id: 'srv_4242', title: 'Retention' } }),
  })
  const profileRead = synthStep(log, origin, {
    persona: 'org_a_owner',
    method: 'GET',
    path: '/api/v2/me',
    resBody: JSON.stringify({ data: { organizationId: 'org-org-a', surveyId: 'x' } }),
  })
  const terminal = synthStep(log, origin, {
    persona: 'org_b_owner',
    method: 'POST',
    path: '/environments/env-org-b/surveys/srv_4242/summary',
    headers: actionHeaders(RESET_ACTION),
    body: [{ surveyId: 'srv_4242' }],
    resHeaders: { 'content-type': 'text/x-component' },
    resBody: flightFrame({ success: true }),
  })
  const pool = [boundRead, profileRead]
  assert.equal(
    bestFamilyRead(terminal, pool, s => s === boundRead),
    boundRead,
    'anchored read wins',
  )
  assert.equal(
    bestFamilyRead(terminal, pool, () => false),
    profileRead,
    'unanchored: latest/overlap',
  )

  // A victim same-path upsert answered `200 + errors[]` (an error envelope, not a write) never back-resolves as setup.
  const elog = new HostFactLog()
  const upsert = synthStep(elog, origin, {
    persona: 'org_a_owner',
    method: 'PUT',
    path: '/api/v1/docs/doc_7711',
    body: { content: 'Board minutes draft' },
    resBody: JSON.stringify({
      errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }],
    }),
  })
  const read = synthStep(elog, origin, {
    persona: 'org_b_owner',
    method: 'GET',
    path: '/api/v1/docs/doc_7711',
    resBody: JSON.stringify({ id: 'doc_7711', content: 'Board minutes draft' }),
  })
  const planned = planTrace({
    sourceLog: elog,
    exchangeIds: [read.fact.exchangeId],
    terminalExchangeId: read.fact.exchangeId,
    personas,
    transport: noTransport,
  })
  assert.ok(isFailure(planned), JSON.stringify(planned))
  assert.equal(planned.failureCode, 'no_victim_setup', JSON.stringify(planned))
  assert.ok(upsert.fact.status === 200)
})
