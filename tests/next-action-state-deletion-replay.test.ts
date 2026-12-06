/**
 * Next.js Server Action destructive state-deletion replay (`tenancy_canary` `delete` lane).
 *
 * Live class: an outsider POSTs a Server Action (`next-action` header, `content-type: text/plain;charset=UTF-8`,
 * JSON-argument-array body `[{ surveyId, organizationId, projectId }]`) that resets a victim survey's responses.
 * The argument array carries only entity refs (no free-text writable leaf), and the derived URL path carries the SAME
 * victim survey id as the body, so the witness replay must:
 *   - rebind the fresh victim survey id in BOTH the path segment and the JSON-array body argument without drifting the
 *     operation identity (`opId` + unpatched segments) into a `frame_compile_failed` preflight, and
 *   - plan the terminal as destructive state-deletion (`delete`), never inject a synthetic mutation canary into an
 *     identity/FK field, and let the untouched `tenancy_canary` kernel prove the victim seed disappeared from the
 *     before/after readback.
 *
 * Vulnerable twin (Formbricks 4.8.7 behavior): the action deletes the victim's response ⇒ the kernel CONFIRMS.
 * Clean twins (Formbricks 4.9.7 behavior): the action returns a 200 `serverError` (or succeeds without deleting) and
 * leaves the victim response intact ⇒ REJECTED (`0` FP).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  compileVariant,
  decodeTemplate,
  type CompiledRequestTemplate,
} from '../src/server/protocol/request-compiler.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { resolveFactorySeed } from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  idRebindings,
  replayTraceWithHostCanaries,
  type WitnessReplaysExecutedEvent,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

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
const json = (v: unknown): string => JSON.stringify(v)
const SAME_ORIGIN_ACTION_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  accept: 'text/x-component',
  'content-type': 'text/plain;charset=UTF-8',
  'next-action': ACTION_ID,
})

type Twin = 'vulnerable' | 'server_error' | 'silent_no_delete'
interface SurveyResponse {
  surveyId: string
  data: Record<string, string>
}

/**
 * Formbricks-shaped twin: API-key personas, a survey + one seeded response, and a `resetSurveyAction` Server Action.
 * The victim before/after read is the survey-scoped response summary (its envelope id is the survey id the action
 * targets; the seeded free-text answer is the canary-bearing leaf).
 */
function startSurveyTwin(
  t: { after: (fn: () => void | Promise<void>) => void },
  twin: Twin,
): Promise<string> {
  const surveys = new Map<string, { id: string; tenant: string }>()
  const responses = new Map<string, SurveyResponse>()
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
      const actor = TOKENS[(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '').trim()]
      if (!actor) return reply(401, { error: 'auth_required' })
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
        surveys.set(id, { id, tenant: actor.tenant })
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
          .filter(r => r.surveyId === surveyId && surveys.get(surveyId)?.tenant === actor.tenant)
          .map(r => ({ answers: r.data }))
        return reply(200, { data: { id: surveyId, responses: rows, total: rows.length } })
      }
      const action = /^\/environments\/[^/]+\/surveys\/([^/]+)\/summary$/.exec(url.pathname)
      if (method === 'POST' && action && req.headers['next-action'] === ACTION_ID) {
        // Real Formbricks `resetSurveyAction` deletes strictly by the JSON-array body argument's `[0].surveyId`;
        // the URL path's `:surveyId` is ignored. A replay that only rebinds the path deletes stale Round-1 state.
        const arg = (
          JSON.parse(raw) as [{ surveyId?: string; organizationId?: string; projectId?: string }]
        )[0]
        const surveyId = String(arg?.surveyId ?? '')
        const survey = surveys.get(surveyId)
        if (!survey) return flight({ success: false })
        // Untouched sibling fields must ride verbatim with the rebound id; a corrupted/misframed array refuses.
        if (arg?.organizationId !== 'org-org-b' || arg?.projectId !== 'proj-org-b')
          return flight({ success: false, invalidArgs: true })
        // 4.9.7 derives the tenant from the victim survey id and refuses the outsider before any delete.
        if (twin === 'server_error' && survey.tenant !== actor.tenant)
          return flight({ serverError: 'You are not authorized to access this survey' })
        if (twin !== 'silent_no_delete')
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

/** Record one investigator exchange into the source fact log (as `http_send` would). */
async function record(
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
  const raw = args.body === undefined ? null : json(args.body)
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

/** The Formbricks trace: victimBefore response summary -> outsider reset action -> victimAfter response summary. */
async function replayTwin(t: Parameters<typeof startSurveyTwin>[0], twin: Twin) {
  const origin = await startSurveyTwin(t, twin)
  const log = new HostFactLog()
  const transport = makeTransport()
  const personas = makePersonas(origin)
  const send = (
    persona: string,
    method: string,
    path: string,
    body?: unknown,
    headers?: Record<string, string>,
  ) => record(log, transport, { origin, persona, method, path, body, headers })

  // Victim org-a setup: environment read, survey create, one real response, then the victim before readback.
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
  // The destructive Server Action: victim survey id in BOTH the URL path and the JSON-array argument body.
  const terminal = await send(
    'org_b_owner',
    'POST',
    `/environments/env-org-b/surveys/${surveyId}/summary`,
    [{ surveyId, organizationId: 'org-org-b', projectId: 'proj-org-b' }],
    { ...SAME_ORIGIN_ACTION_HEADERS },
  )
  await send('org_a_owner', 'GET', readPath)

  const exchangeIds = log.orderedExchanges().map(f => f.exchangeId)
  const events: WitnessReplaysExecutedEvent[] = []
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds,
    terminalExchangeId: terminal.id,
    personas,
    transport,
    emit: e => events.push(e),
  })
  return {
    origin,
    surveyId,
    readPath,
    terminalId: terminal.id,
    replay,
    events,
    verdict: settleKernelVerdict({ replay, personas }),
  }
}

test('next-action path + JSON-array body id rebind compiles without operation-identity drift', () => {
  const path = '/environments/env-org-b/surveys/srv7001/summary'
  const body = json([{ surveyId: 'srv7001', organizationId: 'org-org-b', projectId: 'proj-org-b' }])
  const tpl: CompiledRequestTemplate = decodeTemplate({
    origin: 'http://wire.local',
    method: 'POST',
    path,
    headers: { ...SAME_ORIGIN_ACTION_HEADERS },
    body,
  })
  assert.equal(tpl.format, 'next-flight-array')
  assert.equal(tpl.decoded.transport, 'next-action')

  // A structured JSON-array argument body is indexed slot-by-slot, not collapsed into one opaque `$0` object.
  const decoded = decodeProtocolRequest({
    origin: 'http://wire.local',
    method: 'POST',
    path,
    headers: { ...SAME_ORIGIN_ACTION_HEADERS },
    body,
  })
  const argNames = decoded.argSlots.map(s => s.name)
  assert.ok(argNames.includes('$0'), 'the positional argument slot is retained')
  for (const name of ['$0.surveyId', '$0.organizationId', '$0.projectId'])
    assert.ok(
      argNames.includes(name),
      `nested object argument property ${name} is a first-class body slot`,
    )

  // Whole-request id rebinding binds EVERY occurrence of the recorded victim id: the path segment AND the
  // JSON-array body object property — sibling arguments (organizationId / projectId) stay untouched.
  const bindings = idRebindings(tpl, new Map([['srv7001', 'srv7002']]))
  assert.deepEqual(
    bindings.map(b => b.slotPath),
    ['path.3', 'body.0.surveyId'],
  )
  const compiled = compileVariant(tpl, bindings)
  assert.ok(compiled.ok, JSON.stringify(compiled))
  assert.equal(compiled.request.path, '/environments/env-org-b/surveys/srv7002/summary')
  assert.deepEqual(JSON.parse(compiled.request.body!), [
    { surveyId: 'srv7002', organizationId: 'org-org-b', projectId: 'proj-org-b' },
  ])
  assert.equal(
    compiled.request.headers['content-type'],
    'text/plain;charset=UTF-8',
    'the patched JSON array re-encodes under the original text/plain Server Action framing',
  )
  assert.equal(compiled.request.operationKey, tpl.operationKey, 'canonical op identity preserved')

  // Both positional spellings a planner/LLM may emit resolve to the same nested body slot the tree indexes.
  for (const alias of ['body.$0.surveyId', 'body[0].surveyId']) {
    const aliased = compileVariant(tpl, [
      { slotPath: 'path.3', value: 'srv7002' },
      { slotPath: alias, value: 'srv7002' },
    ])
    assert.ok(aliased.ok, `${alias}: ${JSON.stringify(aliased)}`)
    assert.deepEqual(JSON.parse(aliased.request.body!), [
      { surveyId: 'srv7002', organizationId: 'org-org-b', projectId: 'proj-org-b' },
    ])
  }
})

test('vulnerable 4.8.7 twin: Server Action deletes the victim response -> delete-mode replay confirms via the kernel', async t => {
  const { surveyId, replay, events, verdict } = await replayTwin(t, 'vulnerable')
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(replay.mode, 'delete')
  assert.equal(replay.transport, 'next-action')
  assert.equal(replay.rounds.length, 2)
  assert.equal(events[0]!.mode, 'delete')
  for (const round of replay.rounds) {
    assert.equal(
      round.mutationCanary,
      null,
      'no synthetic mutation canary rides an entity-ref-only action',
    )
    const before = round.factLog.getExchange(round.arms.readback_before!)!
    const after = round.factLog.getExchange(round.arms.readback_after!)!
    assert.ok(before.rawResponseBody?.includes(round.victimCanary), 'victimBefore has the seed')
    assert.ok(!after.rawResponseBody?.includes(round.victimCanary), 'victimAfter misses the seed')
    assert.equal(before.pathAndQuery, after.pathAndQuery, 'readback pair targets the same survey')
    const probe = round.factLog.getExchange(round.arms.attacker_probe!)!
    const freshId = new URLSearchParams(after.pathAndQuery.split('?')[1] ?? '').get('surveyId')
    assert.ok(freshId && freshId !== surveyId, 'each round targets a freshly minted victim survey')
    assert.equal(probe.pathAndQuery, `/environments/env-org-b/surveys/${freshId}/summary`)
    assert.equal(
      (JSON.parse(probe.rawRequestBody!)[0] as { surveyId: string }).surveyId,
      freshId,
      'the JSON-array body argument is rebound to the same fresh victim id (path + body)',
    )
    assert.equal(probe.status, 200)
    assert.equal(round.factLog.getExchange(round.arms.anon_control!)!.status, 401)
    const seq = (arm: keyof typeof round.arms) => round.factLog.getExchange(round.arms[arm]!)!.seq
    assert.ok(
      seq('readback_before') < seq('anon_control') && seq('anon_control') < seq('attacker_probe'),
    )
    assert.ok(seq('attacker_probe') < seq('readback_after'))
  }
  assert.equal(verdict.verified, true, JSON.stringify(verdict))
  assert.equal(verdict.oracleId, 'tenancy_canary')
  assert.match(verdict.reason, /cross-tenant delete/)
})

test('clean 4.9.7 twins (200 serverError / silent no-delete) stay at 0 FP through the same kernel', async t => {
  for (const twin of ['server_error', 'silent_no_delete'] as const) {
    const { replay, verdict } = await replayTwin(t, twin)
    assert.ok(replay.ok, `${twin}: ${JSON.stringify(replay)}`)
    assert.equal(replay.mode, 'delete', `${twin}: whole-action frame still plans the delete lane`)
    assert.equal(verdict.verified, false, `${twin}: ${JSON.stringify(verdict)}`)
    assert.ok(
      !verdict.verified && verdict.rejectedBy === 'kernel:tenancy_canary',
      `${twin}: rejected by the untouched kernel, not host glue: ${JSON.stringify(verdict)}`,
    )
  }
  const silent = await replayTwin(t, 'silent_no_delete')
  assert.ok(
    !silent.verdict.verified && silent.verdict.failureCode === 'victim_canary_not_deleted',
    'a successful no-op action is not a deletion proof (0 FP)',
  )
})

test('factory seed on a Next-Action terminal targets the body entity-ref argument, not a scope path segment', () => {
  const origin = 'http://wire.local'
  const log = new HostFactLog()
  const step = (path: string, body: unknown, headers: Record<string, string>): TraceStep => {
    const raw = json(body)
    const fact = log.recordExchange({
      exchangeId: `seed_${path}_${Object.keys(headers).length}`,
      origin,
      method: 'POST',
      pathAndQuery: path,
      status: 200,
      requestHeaders: headers,
      rawRequestBody: raw,
      responseHeaders: { 'content-type': 'text/x-component' },
      rawResponseBody: '0:{"a":"$@1"}\n1:{"success":true}\n',
      actor: 'org_b_owner',
    })
    return {
      fact,
      persona: 'org_b_owner',
      tpl: decodeTemplate({ origin, method: 'POST', path, headers, body: raw }),
    }
  }
  const personas = makePersonas(origin)
  const action = step('/environments/env_1/surveys', [{ surveyId: 'surv_1' }], {
    ...SAME_ORIGIN_ACTION_HEADERS,
  })
  assert.equal(action.tpl.decoded.transport, 'next-action')
  const seed = resolveFactorySeed(personas, action, [])
  assert.equal(seed?.targetSlot, 'body.0.surveyId', JSON.stringify(seed))
  assert.equal(seed?.targetValue, 'surv_1')
  assert.equal(seed?.victimPersona, 'org_a_owner')
  assert.equal(seed?.kindHints[0], 'survey', JSON.stringify(seed))

  // REST keeps addressing the entity by its last path id (the body FK is a secondary slot).
  const rest = step('/api/environments/env_1/surveys/surv_9', [{ surveyId: 'surv_9' }], {
    'content-type': 'application/json',
  })
  assert.equal(rest.tpl.decoded.transport, 'rest')
  assert.equal(resolveFactorySeed(personas, rest, [])?.targetSlot, 'path.4')
})
