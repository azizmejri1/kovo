/**
 * C25 W0-C — `RunEntityFactory` Plane-1 vault / static-recipe ingestion feeding witness victim auto-seeding.
 *
 * An attacker-only trace (no victim write cited or in the session log) used to fail closed with `no_victim_setup`. With
 * the run entity factory wired in, each isolated round mints a fresh benign victim entity from a learned create recipe
 * (REST integer-PK, tRPC, GraphQL, Next.js Server Action positional `[{ surveyId }]` args), rebinds the terminal's target
 * slot, and the untouched kernel decides: vulnerable twins confirm, 403 / 404 clean twins and share/grant-poisoned tenant
 * pairs reject (0 FP). Plus the Mode 2 planner fixes: low-cardinality list args and tenant container path rebinding.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { getRunCanaryRegistry, type RunEntityFactory } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  isUnscopedListRead,
  planBaselineReadArms,
  planSecondaryFkWriteArms,
  type ModePlanContext,
} from '../src/server/verify/compiler/trace-witness-modes.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS: Readonly<Record<string, { tenant: string }>> = {
  'tok-a-owner-1111': { tenant: 'org-a' },
  'tok-b-owner-2222': { tenant: 'org-b' },
}
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-owner-1111',
  org_b_owner: 'tok-b-owner-2222',
}
const LEAKY_ACTION = 'a'.repeat(40)
const SECURE_ACTION = 'b'.repeat(40)
const CREATE_ACTION = 'c'.repeat(40)
const FLIGHT_HEAD = '0:{"a":"$@1","f":"","b":"dev"}'

interface Doc {
  id: number
  tenant: string
  title: string
  note: string
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

function sendFlight(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'text/x-component')
  res.end(`${FLIGHT_HEAD}\n1:${JSON.stringify(body)}\n`)
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** Multi-protocol, multi-tenant fixture app: each read/write has a leaky twin and a tenant-checked clean twin. */
async function startApp(t: { after: (fn: () => void | Promise<void>) => void }): Promise<string> {
  const docs = new Map<string, Doc>()
  let next = 5000
  const create = (tenant: string, title: unknown): Doc => {
    const doc: Doc = { id: (next += 7), tenant, title: String(title ?? ''), note: '' }
    docs.set(String(doc.id), doc)
    return doc
  }
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://fixture.local')
      const parts = url.pathname.split('/').filter(Boolean)
      const auth = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      const actor = TOKENS[auth] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const action = String(req.headers['next-action'] ?? '')
      if (action) {
        if (!actor) return sendFlight(res, 401, { error: 'auth_required' })
        const [arg] = JSON.parse(raw) as Array<Record<string, unknown>>
        if (action === CREATE_ACTION) return sendFlight(res, 200, create(actor.tenant, arg?.title))
        const doc = docs.get(String(arg?.surveyId ?? ''))
        if (!doc) return sendFlight(res, 404, { error: 'not_found' })
        if (action === SECURE_ACTION && doc.tenant !== actor.tenant)
          return sendFlight(res, 403, { error: 'forbidden' })
        doc.note = String(arg?.note ?? '')
        return sendFlight(res, 200, { ok: true })
      }
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      const path = parts.join('/')
      if (method === 'POST' && (path === 'api/docs' || path === 'api/surveys')) {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        return sendJson(res, 201, create(actor.tenant, body.title))
      }
      if (method === 'POST' && path === 'api/shares') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        return sendJson(res, 200, { shared: true })
      }
      if (method === 'GET' && parts[0] === 'api' && parts[1] === 'surveys' && parts.length === 3) {
        const doc = docs.get(parts[2]!)
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (!doc || doc.tenant !== actor.tenant) return sendJson(res, 404, { error: 'not_found' })
        return sendJson(res, 200, doc)
      }
      if (parts[0] === 'api' && parts[2] === 'docs' && parts.length === 4 && method === 'GET') {
        const doc = docs.get(parts[3]!)
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (!doc) return sendJson(res, 404, { error: 'not_found' })
        if (parts[1] === 'secure' && doc.tenant !== actor.tenant)
          return sendJson(res, 403, { error: 'forbidden' })
        if (parts[1] === 'hidden' && doc.tenant !== actor.tenant)
          return sendJson(res, 404, { error: 'not_found' })
        return sendJson(res, 200, doc)
      }
      if (parts[0] === 'api' && parts[1] === 'trpc') {
        const proc = parts[2] ?? ''
        const deny = (status: number, message: string) =>
          sendJson(res, status, {
            error: { json: { message, code: -32001, data: { httpStatus: status } } },
          })
        if (!actor) return deny(401, 'UNAUTHORIZED')
        if (proc === 'doc.create' && method === 'POST') {
          const input = (body.json ?? {}) as Record<string, unknown>
          return sendJson(res, 200, {
            result: { data: { json: create(actor.tenant, input.title) } },
          })
        }
        const input = JSON.parse(url.searchParams.get('input') ?? '{}') as {
          json?: { id?: unknown }
        }
        const doc = docs.get(String(input.json?.id ?? ''))
        if (!doc) return deny(404, 'NOT_FOUND')
        if (proc === 'doc.secureById' && doc.tenant !== actor.tenant) return deny(403, 'FORBIDDEN')
        return sendJson(res, 200, { result: { data: { json: doc } } })
      }
      if (method === 'POST' && path === 'graphql') {
        if (!actor)
          return sendJson(res, 200, { data: null, errors: [{ message: 'unauthenticated' }] })
        const query = String(body.query ?? '')
        const vars = (body.variables ?? {}) as Record<string, unknown>
        if (query.includes('createDoc'))
          return sendJson(res, 200, { data: { createDoc: create(actor.tenant, vars.title) } })
        const doc = docs.get(String(vars.id ?? ''))
        if (!doc || (query.includes('secureDoc') && doc.tenant !== actor.tenant))
          return sendJson(res, 200, { data: { doc: null }, errors: [{ message: 'forbidden' }] })
        return sendJson(res, 200, { data: { doc } })
      }
      return sendJson(res, 404, { error: 'no_route' })
    })().catch(() => sendJson(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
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

/** Broker stand-in: injects the persona bearer (never from the frame) and returns a host exchange id. */
function makeTransport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

interface WireCall {
  readonly persona: string
  readonly method: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}

let runSeq = 0

/** Harness: one app, one transport, one Plane-1 vault, one run entity factory. */
function harness(origin: string) {
  const transport = makeTransport()
  const personas = makePersonas(origin)
  const vault = new CapturedWireVault()
  const ledger = new PersonaObjectLedger()
  const factory: RunEntityFactory = getRunCanaryRegistry(`c25-seed-${(runSeq += 1)}`).createFactory(
    {
      ledger,
      allowedOrigins: [origin],
      transport: req => transport(req),
    },
  )
  const call = (c: WireCall) =>
    transport({
      origin,
      method: c.method,
      path: c.path,
      headers: c.headers ?? {},
      ...(c.body ? { body: c.body } : {}),
      principalId: c.persona,
    })
  /** A real working create captured into the Plane-1 vault only (never cited in the trace / source log). */
  const capture = async (c: WireCall) => {
    const res = await call(c)
    vault.record({
      origin,
      method: c.method,
      path: c.path,
      requestHeaders: c.headers ?? {},
      ...(c.body ? { requestBody: c.body } : {}),
      responseStatus: res.status,
      responseHeaders: res.headers ?? {},
      responseBody: res.bodyText ?? '',
      personaLabel: c.persona,
    })
    return res
  }
  /** Out-of-band victim entity the attacker trace targets (not recorded anywhere the planner can see). */
  const victimEntity = async (c: WireCall): Promise<number> => {
    const res = await call(c)
    const text = res.bodyText ?? ''
    const json = text.startsWith('0:') ? text.split('\n')[1]!.slice(2) : text
    const parsed = JSON.parse(json) as {
      id?: number
      result?: { data?: { json?: { id: number } } }
      data?: { createDoc?: { id: number } }
    }
    return parsed.id ?? parsed.result?.data?.json?.id ?? parsed.data!.createDoc!.id
  }
  const log = new HostFactLog()
  const recordInLog = async (c: WireCall): Promise<string> => {
    const res = await call(c)
    const id = `src_${res.exchangeId}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: c.method,
      pathAndQuery: c.path,
      status: res.status,
      requestHeaders: c.headers ?? {},
      rawRequestBody: c.body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: c.persona,
    })
    return id
  }
  const replay = async (exchangeIds: readonly string[], withFactory = true) => {
    const replayed = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds,
      personas,
      transport,
      ...(withFactory ? { entityFactory: factory } : {}),
    })
    return { replay: replayed, verdict: settleKernelVerdict({ replay: replayed, personas }) }
  }
  return { factory, vault, ledger, capture, victimEntity, recordInLog, replay }
}

const JSON_CT = { 'content-type': 'application/json' }
const restCreate = (title: string): WireCall => ({
  persona: 'org_a_owner',
  method: 'POST',
  path: '/api/docs',
  headers: JSON_CT,
  body: JSON.stringify({ title }),
})
const trpcRead = (proc: string, id: number): WireCall => ({
  persona: 'org_b_owner',
  method: 'GET',
  path: `/api/trpc/${proc}?input=${encodeURIComponent(JSON.stringify({ json: { id } }))}`,
})
const gqlCreate = (title: string): WireCall => ({
  persona: 'org_a_owner',
  method: 'POST',
  path: '/graphql',
  headers: JSON_CT,
  body: JSON.stringify({
    query: 'mutation CreateDoc($title: String!) { createDoc(title: $title) { id title } }',
    variables: { title },
  }),
})
const gqlRead = (field: string, id: number): WireCall => ({
  persona: 'org_b_owner',
  method: 'POST',
  path: '/graphql',
  headers: JSON_CT,
  body: JSON.stringify({
    query: `query Doc($id: ID!) { ${field}(id: $id) { id title } }`,
    variables: { id: String(id) },
  }),
})
const actionWrite = (actionId: string, surveyId: number): WireCall => ({
  persona: 'org_b_owner',
  method: 'POST',
  path: '/surveys',
  headers: { 'next-action': actionId, 'content-type': 'text/plain;charset=UTF-8' },
  body: JSON.stringify([{ surveyId, note: 'Reviewed by the analytics team' }]),
})

test('REST integer-PK read: factory-seeded victim confirms on the leaky twin; 403 and 404 twins reject (0 FP)', async t => {
  const origin = await startApp(t)
  const h = harness(origin)
  await h.capture(restCreate('Quarterly board notes'))
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  assert.equal(h.factory.snapshotCounters()['fixture.recipes_learned'], 1)
  const victimId = await h.victimEntity(restCreate('Acquisition shortlist'))

  const leakyId = await h.recordInLog({
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/leaky/docs/${victimId}`,
  })
  const leaky = await h.replay([leakyId])
  assert.ok(leaky.replay.ok, JSON.stringify(leaky.replay))
  assert.equal(leaky.replay.witnessMode, 'victim_seed')
  const [r0, r1] = leaky.replay.rounds
  assert.match(r0!.victimCanary, /^kovo_tc_[0-9a-f]{32}$/)
  assert.notEqual(r0!.victimCanary, r1!.victimCanary, 'fresh canary per round')
  const setup0 = r0!.factLog.getExchange(r0!.arms.victim_setup!)!
  assert.equal(setup0.actor, 'org_a_owner', 'the factory create runs as the victim persona')
  assert.ok(
    setup0.rawRequestBody?.includes(r0!.victimCanary),
    'setup create carries the round canary',
  )
  const probe0 = r0!.factLog.getExchange(r0!.arms.attacker_probe!)!
  const probe1 = r1!.factLog.getExchange(r1!.arms.attacker_probe!)!
  assert.notEqual(
    probe0.pathAndQuery,
    `/api/leaky/docs/${victimId}`,
    'target slot rebound to the minted entity',
  )
  assert.notEqual(
    probe0.pathAndQuery,
    probe1.pathAndQuery,
    'each round mints its own victim entity',
  )
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  assert.equal(h.factory.snapshotCounters()['fixture.mints_ok'], 2)

  for (const twin of ['secure', 'hidden']) {
    const id = await h.recordInLog({
      persona: 'org_b_owner',
      method: 'GET',
      path: `/api/${twin}/docs/${victimId}`,
    })
    const res = await h.replay([id])
    assert.ok(res.replay.ok, JSON.stringify(res.replay))
    assert.equal(
      res.verdict.verified,
      false,
      `${twin} twin must reject: ${JSON.stringify(res.verdict)}`,
    )
  }
})

test('without an entity factory the attacker-only trace still fails closed with no_victim_setup', async t => {
  const origin = await startApp(t)
  const h = harness(origin)
  const victimId = await h.victimEntity(restCreate('Acquisition shortlist'))
  const id = await h.recordInLog({
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/leaky/docs/${victimId}`,
  })
  const res = await h.replay([id], false)
  assert.ok(
    !res.replay.ok && res.replay.failureCode === 'no_victim_setup',
    JSON.stringify(res.replay),
  )
  assert.equal(res.verdict.verified, false)
})

test('factory without a matching recipe fails closed (no_victim_setup) and sends zero setup requests', async t => {
  const origin = await startApp(t)
  const h = harness(origin)
  const victimId = await h.victimEntity(restCreate('Acquisition shortlist'))
  const id = await h.recordInLog({
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/leaky/docs/${victimId}`,
  })
  const res = await h.replay([id])
  assert.ok(
    !res.replay.ok && res.replay.failureCode === 'no_victim_setup',
    JSON.stringify(res.replay),
  )
  assert.equal(
    h.factory.snapshotCounters()['fixture.mints_failed'],
    0,
    'no_recipe never counts as a failed mint',
  )
})

test('share/grant-poisoned tenant pair rejects even with a factory-seeded victim (0 FP)', async t => {
  const origin = await startApp(t)
  const h = harness(origin)
  await h.capture(restCreate('Quarterly board notes'))
  h.factory.learnFromVault(h.vault)
  const victimId = await h.victimEntity(restCreate('Acquisition shortlist'))
  await h.recordInLog({
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/shares',
    headers: JSON_CT,
    body: JSON.stringify({ invitee: 'org_b_owner', docId: victimId }),
  })
  const id = await h.recordInLog({
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/leaky/docs/${victimId}`,
  })
  const res = await h.replay([id])
  assert.ok(
    !res.replay.ok && res.replay.failureCode === 'tenant_isolation_poisoned_by_prior_invite',
    JSON.stringify(res.replay),
  )
  assert.equal(res.verdict.verified, false)
})

test('tRPC query-JSON integer id: vault-learned tRPC mutation seeds the victim; secure twin rejects', async t => {
  const origin = await startApp(t)
  const h = harness(origin)
  await h.capture({
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/trpc/doc.create',
    headers: JSON_CT,
    body: JSON.stringify({ json: { title: 'Quarterly board notes' } }),
  })
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  const victimId = await h.victimEntity({
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/trpc/doc.create',
    headers: JSON_CT,
    body: JSON.stringify({ json: { title: 'Acquisition shortlist' } }),
  })
  const leaky = await h.replay([await h.recordInLog(trpcRead('doc.leakyById', victimId))])
  assert.ok(leaky.replay.ok, JSON.stringify(leaky.replay))
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  const secure = await h.replay([await h.recordInLog(trpcRead('doc.secureById', victimId))])
  assert.equal(secure.verdict.verified, false, JSON.stringify(secure.verdict))
})

test('GraphQL variables id: vault-learned createDoc mutation seeds the victim; guarded twin rejects', async t => {
  const origin = await startApp(t)
  const h = harness(origin)
  await h.capture(gqlCreate('Quarterly board notes'))
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  const victimId = await h.victimEntity(gqlCreate('Acquisition shortlist'))
  const leaky = await h.replay([await h.recordInLog(gqlRead('doc', victimId))])
  assert.ok(leaky.replay.ok, JSON.stringify(leaky.replay))
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  const secure = await h.replay([await h.recordInLog(gqlRead('secureDoc', victimId))])
  assert.equal(secure.verdict.verified, false, JSON.stringify(secure.verdict))
})

test('Next.js Server Action [{ surveyId }] write: static create recipe seeds the victim; tenant-checked action rejects', async t => {
  const origin = await startApp(t)
  const h = harness(origin)
  const learned = h.factory.learnFromVault(null, [
    {
      origin,
      method: 'POST',
      path: '/api/surveys',
      body: JSON.stringify({ title: 'Customer pulse survey' }),
      contentType: 'application/json',
    },
  ])
  assert.equal(learned, 1)
  const run = async (actionId: string) => {
    const victimId = await h.victimEntity({
      ...restCreate('Retention survey'),
      path: '/api/surveys',
    })
    const read = await h.recordInLog({
      persona: 'org_a_owner',
      method: 'GET',
      path: `/api/surveys/${victimId}`,
    })
    return {
      victimId,
      ...(await h.replay([read, await h.recordInLog(actionWrite(actionId, victimId))])),
    }
  }
  const leaky = await run(LEAKY_ACTION)
  assert.ok(leaky.replay.ok, JSON.stringify(leaky.replay))
  assert.equal(leaky.replay.mode, 'write')
  assert.equal(leaky.replay.witnessMode, 'victim_seed')
  const r0 = leaky.replay.rounds[0]!
  const probe = r0.factLog.getExchange(r0.arms.attacker_probe!)!
  const sent = JSON.parse(probe.rawRequestBody ?? '[]') as Array<{ surveyId: number; note: string }>
  assert.notEqual(
    sent[0]!.surveyId,
    leaky.victimId,
    'positional surveyId rebound to the minted survey',
  )
  assert.equal(sent[0]!.note, r0.mutationCanary, 'mutation canary rides the positional write arg')
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  const secure = await run(SECURE_ACTION)
  assert.equal(secure.verdict.verified, false, JSON.stringify(secure.verdict))
})

test('Next.js Server Action create frame (Flight response) is learned from the vault and mints', async t => {
  const origin = await startApp(t)
  const h = harness(origin)
  const headers = { 'next-action': CREATE_ACTION, 'content-type': 'text/plain;charset=UTF-8' }
  await h.capture({
    persona: 'org_a_owner',
    method: 'POST',
    path: '/surveys/new',
    headers,
    body: JSON.stringify([{ title: 'Pulse' }]),
  })
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  const recipe = h.factory.recipeFor('survey')
  assert.ok(recipe, 'Server Action create learned under its page entity kind')
  const out = await h.factory.mintAndBind('org_a_owner', 'survey', 'victim_seed', 'plan-flight')
  assert.ok(out.ok, JSON.stringify(out))
  assert.match(out.handle.canary, /^kovo_tc_/)
  assert.match(out.handle.entityId, /^\d+$/)
})

// ---- Mode 2 planner (pure) ---------------------------------------------------------------------------------------------

const ORIGIN = 'http://planner.local'
let seq = 0
function step(
  log: HostFactLog,
  persona: string,
  method: string,
  path: string,
  opts: { body?: string; res?: unknown; status?: number } = {},
): TraceStep {
  const headers: Record<string, string> = opts.body ? { 'content-type': 'application/json' } : {}
  const fact = log.recordExchange({
    exchangeId: `ex_${(seq += 1)}`,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status: opts.status ?? 200,
    requestHeaders: headers,
    rawRequestBody: opts.body ?? null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(opts.res ?? {}),
    actor: persona,
  })
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method,
    path,
    headers,
    ...(opts.body ? { body: opts.body } : {}),
  })
  return { fact, persona, tpl }
}

function planCtx(
  log: HostFactLog,
  terminal: TraceStep,
  extra: Partial<ModePlanContext> = {},
): ModePlanContext {
  const personas = makePersonas(ORIGIN)
  return {
    sourceLog: log,
    personas,
    steps: [terminal],
    terminal,
    hops: [],
    hasVictimSeedSetup: false,
    hasSetupFreeRbac: false,
    allowedTenantHeaders: new Set(),
    tenantHeadersByTenant: new Map(),
    templateOf: f =>
      decodeTemplate({
        origin: f.origin,
        method: f.method,
        path: f.pathAndQuery,
        headers: f.requestHeaders,
      }),
    ...extra,
  }
}

test('isUnscopedListRead keeps ?media=json / type:"DOCUMENT" / page list reads shared with the terminal', () => {
  const log = new HostFactLog()
  const target = 'conv_9f3c2a7b1d'
  const terminal = step(log, 'org_b_owner', 'GET', `/api/v1/items/${target}?media=json&page=2`)
  const carried = new Set([target])
  const list = step(log, 'org_a_owner', 'GET', '/api/v1/items?media=json&page=2&perPage=20')
  assert.equal(
    isUnscopedListRead(list, carried),
    true,
    'format / pagination args never scope the listing',
  )
  const gqlBody = (vars: Record<string, unknown>) =>
    JSON.stringify({
      query: 'query Docs($type: String) { docs(type: $type) { id } }',
      variables: vars,
    })
  const gqlList = step(log, 'org_a_owner', 'POST', '/graphql', {
    body: gqlBody({ type: 'DOCUMENT' }),
  })
  assert.equal(
    isUnscopedListRead(gqlList, carried),
    true,
    'enum filter args keep the listing eligible',
  )
  const scoped = step(log, 'org_a_owner', 'GET', `/api/v1/items?parentId=${target}`)
  assert.equal(
    isUnscopedListRead(scoped, carried),
    false,
    'a list read carrying the target id is scoped',
  )
  const scopedInt = step(log, 'org_a_owner', 'GET', '/api/v1/items?parent=5007')
  assert.equal(
    isUnscopedListRead(scopedInt, new Set(['5007'])),
    false,
    'integer target id carried => scoped',
  )

  // End-to-end through the planner: the terminal's shared `media` / `page` args no longer disqualify the anchor.
  const log2 = new HostFactLog()
  const victimList = step(log2, 'org_a_owner', 'GET', '/api/v1/items?media=json&page=2', {
    res: { items: [{ id: target, title: 'Board notes' }] },
  })
  const term2 = step(log2, 'org_b_owner', 'GET', `/api/v1/items/${target}?media=json&page=2`, {
    res: { id: target },
  })
  const plan = planBaselineReadArms(planCtx(log2, term2, { steps: [victimList, term2] }))
  assert.ok(plan, 'Mode 2 baseline plan resolves')
  assert.equal(plan.victimBaseline.fact.exchangeId, victimList.fact.exchangeId)
  assert.equal(plan.baselineId, target)
})

test('attBaseSetup rebinds numeric / slug tenant container path segments to the attacker tenant', () => {
  // Numeric account container learned from the attacker's own recorded exchange on the same route shape.
  const log = new HostFactLog()
  const convId = 'conv_7e1d4b9a22'
  const victimList = step(log, 'org_a_owner', 'GET', '/api/v1/accounts/1/conversations', {
    res: { payload: [{ id: convId }] },
  })
  step(log, 'org_b_owner', 'GET', '/api/v1/accounts/2/conversations/conv_owned_b1', {
    res: { id: 'conv_owned_b1' },
  })
  const terminal = step(log, 'org_b_owner', 'GET', `/api/v1/accounts/1/conversations/${convId}`, {
    res: { id: convId },
  })
  const plan = planBaselineReadArms(planCtx(log, terminal, { steps: [victimList, terminal] }))
  assert.ok(plan && plan.attackerBaseline === null, JSON.stringify(plan?.attBindings))
  assert.deepEqual(plan.attBindings, [{ slotPath: 'path.3', value: '2' }])

  // Same shape, container resolved from the persona ledger (no attacker exchange on the route).
  const log2 = new HostFactLog()
  const vList2 = step(log2, 'org_a_owner', 'GET', '/api/v1/accounts/1/conversations', {
    res: { payload: [{ id: convId }] },
  })
  const term2 = step(log2, 'org_b_owner', 'GET', `/api/v1/accounts/1/conversations/${convId}`, {
    res: { id: convId },
  })
  const tenantEntities = [
    { resourceId: '1', entityKind: 'account', tenant: 'org-a' },
    { resourceId: '2', entityKind: 'account', tenant: 'org-b' },
  ]
  const plan2 = planBaselineReadArms(
    planCtx(log2, term2, { steps: [vList2, term2], tenantEntities }),
  )
  assert.deepEqual(plan2?.attBindings, [{ slotPath: 'path.3', value: '2' }])

  // Slug container (`/spaces/OrgA/pages`) matching the victim tenant ref, rebound to the attacker's own space slug.
  const log3 = new HostFactLog()
  const pageId = 'page_5c2e8f1a90'
  const vList3 = step(log3, 'org_a_owner', 'GET', '/xwiki/rest/wikis/xwiki/spaces/OrgA/pages', {
    res: { pages: [{ id: pageId }] },
  })
  step(log3, 'org_b_owner', 'GET', '/xwiki/rest/wikis/xwiki/spaces/OrgB/pages/page_b_home01', {
    res: { id: 'page_b_home01' },
  })
  const term3 = step(
    log3,
    'org_b_owner',
    'GET',
    `/xwiki/rest/wikis/xwiki/spaces/OrgA/pages/${pageId}`,
    { res: { id: pageId } },
  )
  const plan3 = planBaselineReadArms(planCtx(log3, term3, { steps: [vList3, term3] }))
  assert.deepEqual(plan3?.attBindings, [{ slotPath: 'path.5', value: 'OrgB' }])

  // Shared literals are never rebound: no attacker counterpart => no binding (fail closed, never a guessed value).
  const log4 = new HostFactLog()
  const vList4 = step(log4, 'org_a_owner', 'GET', '/api/v1/accounts/1/conversations', {
    res: { payload: [{ id: convId }] },
  })
  const term4 = step(log4, 'org_b_owner', 'GET', `/api/v1/accounts/1/conversations/${convId}`, {
    res: { id: convId },
  })
  assert.deepEqual(
    planBaselineReadArms(planCtx(log4, term4, { steps: [vList4, term4] }))?.attBindings,
    [],
  )
})

test('read-semantics Server Action carrying only id args is not routed into secondary_fk_write', () => {
  const log = new HostFactLog()
  const surveyId = '3f2a9c1e-1111-4222-8333-944445555666'
  const vList = step(log, 'org_a_owner', 'GET', '/api/surveys', {
    res: { surveys: [{ id: surveyId }] },
  })
  const mk = (args: Record<string, unknown>) => {
    const body = JSON.stringify([args])
    const headers = { 'next-action': LEAKY_ACTION, 'content-type': 'text/plain;charset=UTF-8' }
    const fact = log.recordExchange({
      exchangeId: `ex_${(seq += 1)}`,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/surveys',
      status: 200,
      requestHeaders: headers,
      rawRequestBody: body,
      responseHeaders: { 'content-type': 'text/x-component' },
      rawResponseBody: `${FLIGHT_HEAD}\n1:{"ok":true}\n`,
      actor: 'org_b_owner',
    })
    return {
      fact,
      persona: 'org_b_owner',
      tpl: decodeTemplate({ origin: ORIGIN, method: 'POST', path: '/surveys', headers, body }),
    }
  }
  const readAction = mk({ surveyId })
  assert.equal(
    planSecondaryFkWriteArms(planCtx(log, readAction, { steps: [vList, readAction] })),
    null,
  )
  const writeAction = mk({ surveyId, comment: 'Escalate to the regional lead' })
  const fk = planSecondaryFkWriteArms(planCtx(log, writeAction, { steps: [vList, writeAction] }))
  assert.ok(fk, 'a positional [{ surveyId, comment }] write keeps its secondary-FK plan')
  assert.equal(fk.ownFkSlotPath, 'body.0.surveyId')
  assert.equal(fk.victimFkId, surveyId)
})
