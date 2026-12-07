/**
 * Secondary-FK readback binding (`missing_before_readback` class), pure units + hermetic loopback twins:
 *   1. Mode 3 readback ranking prefers an own post-terminal structured read echoing the recorded mutation-slot value
 *      AND the victim FK over a newer unrelated read that merely names the FK;
 *   2. `anchorKind` records whether the victim FK is a baseline row's own id or a child-listing FK-ref value;
 *   3. Priority-3 executed readback pair: a poisoned `before` is handed to the untouched kernel instead of erased;
 *   4. a Next.js Server Action whose only readback is the action page (`text/html`) is re-read as `RSC: 1` Flight; the
 *      untouched kernel confirms the vulnerable twin on flattened RSC props; deny / strip twins reject (0 FP) and the
 *      strip twin never masks its verdict as `missing_before_readback`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord, TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import {
  settleKernelVerdict,
  type VerifyTelemetryCounterEvent,
} from '../src/server/verify/compiler/trace-to-kernel.ts'
import { isFailure, planTrace } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { resolveSecondaryFkWritePlan } from '../src/server/verify/inline/live-tenancy-secondary-fk-plan.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Twin = 'vuln' | 'deny' | 'strip'
const TOKENS: Readonly<Record<string, string>> = { 'tok-a-3141': 'org-a', 'tok-b-2718': 'org-b' }
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-3141',
  org_b_owner: 'tok-b-2718',
}
const SCOPES: Readonly<Record<string, readonly string[]>> = {
  'org-a': ['scp_a_7f3k2m9q', 'scp_a_2n8v5b1h'],
  'org-b': ['scp_b_4d8p1x6z'],
}
const ACTION_ID = '9a8b7c6d5e4f3a2b1c0d'
const ACTION_PATH = '/projects/items'

function personasFor(origin: string): Map<string, ResolvedPersona> {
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

function reply(res: ServerResponse, status: number, ctype: string, body: string): void {
  res.statusCode = status
  res.setHeader('content-type', ctype)
  res.end(body)
}
const replyJson = (res: ServerResponse, status: number, body: unknown) =>
  reply(res, status, 'application/json', JSON.stringify(body))
const replyFlight = (res: ServerResponse, data: unknown) =>
  reply(res, 200, 'text/x-component', `0:{"a":"$@1","f":"","b":"dev"}\n1:${JSON.stringify(data)}\n`)

/** App Router RSC page payload: the item list props sit 12 React elements deep inside the layout tree. */
function rscPage(items: readonly Rec[]): string {
  let node: unknown = ['$', 'section', null, { heading: 'Items', items }]
  for (let i = 0; i < 10; i += 1) node = ['$', 'div', null, { className: `l${i}`, children: node }]
  const tree = [
    '$',
    'html',
    null,
    { lang: 'en', children: ['$', 'body', null, { children: node }] },
  ]
  return `0:${JSON.stringify(tree)}\n`
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** Items app: a Server Action creates an item under a scope; the page lists items (HTML, or Flight on `RSC: 1`). */
async function startItemsApp(t: { after: (fn: () => void | Promise<void>) => void }, twin: Twin) {
  const items: (Rec & { tenant: string })[] = []
  let n = 0
  const server = createServer((req, res) => {
    void (async () => {
      const raw = await readBody(req)
      const tenant = TOKENS[String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '')]
      if (!tenant) return replyJson(res, 401, { error: 'unauthenticated' })
      const url = new URL(req.url ?? '/', 'http://x')
      if (req.method === 'GET' && url.pathname === '/api/scopes')
        return replyJson(res, 200, {
          data: SCOPES[tenant]!.map((id, i) => ({ id, name: `Scope ${i}` })),
        })
      if (req.method === 'GET' && url.pathname === ACTION_PATH) {
        const mine = items.filter(i => i.tenant === tenant).map(({ tenant: _t, ...i }) => i)
        if (req.headers.rsc === '1') return reply(res, 200, 'text/x-component', rscPage(mine))
        return reply(
          res,
          200,
          'text/html',
          '<!doctype html><html><body><main>Items</main></body></html>',
        )
      }
      if (req.method === 'POST' && req.headers['next-action'] === ACTION_ID) {
        const [arg] = JSON.parse(raw) as [Rec]
        const foreign = !SCOPES[tenant]!.includes(String(arg?.scopeId))
        if (foreign && twin === 'deny') return replyFlight(res, { serverError: 'invalid scope' })
        n += 1
        const item = {
          id: `itm_${tenant.slice(-1)}_${String(n).padStart(4, '0')}x`,
          label: arg?.label,
          scopeId: foreign && twin === 'strip' ? null : arg?.scopeId,
        }
        items.push({ ...item, tenant })
        return replyFlight(res, { data: item })
      }
      return replyJson(res, 404, { error: 'no_route' })
    })().catch(() => replyJson(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return {
    origin: `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`,
    reset: () => void items.splice(0),
  }
}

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

async function record(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  step: {
    origin: string
    persona: string
    method: string
    path: string
    headers?: Record<string, string>
    body?: string
  },
): Promise<string> {
  const headers = { ...(step.headers ?? {}) }
  const res = await transport({
    origin: step.origin,
    method: step.method,
    path: step.path,
    headers,
    ...(step.body !== undefined ? { body: step.body } : {}),
    principalId: step.persona,
  })
  const exchangeId = `src_${res.exchangeId}`
  log.recordExchange({
    exchangeId,
    origin: step.origin,
    method: step.method,
    pathAndQuery: step.path,
    status: res.status,
    requestHeaders: headers,
    rawRequestBody: step.body ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: step.persona,
  })
  return exchangeId
}

test('Server Action secondary-FK write re-reads its HTML page as RSC Flight; vuln confirms, deny/strip reject (0 FP)', async t => {
  for (const twin of ['vuln', 'deny', 'strip'] as const) {
    const { origin, reset } = await startItemsApp(t, twin)
    const transport = makeTransport()
    const log = new HostFactLog()
    const personas = personasFor(origin)
    const victimList = await record(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/api/scopes',
    })
    const probe = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: ACTION_PATH,
      headers: { 'next-action': ACTION_ID, 'content-type': 'text/plain;charset=UTF-8' },
      body: JSON.stringify([
        { scopeId: SCOPES['org-a']![0], label: 'Release readiness checklist' },
      ]),
    })
    const page = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'GET',
      path: ACTION_PATH,
    })
    reset()
    const counters: VerifyTelemetryCounterEvent[] = []
    const emitTelemetryCounter = (e: VerifyTelemetryCounterEvent) => void counters.push(e)
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [victimList, probe, page],
      terminalExchangeId: probe,
      oracle: 'tenancy_secondary_fk',
      personas,
      transport,
      emitTelemetryCounter,
    })
    assert.ok(replay.ok, `${twin}: ${JSON.stringify(replay)}`)
    assert.equal(replay.witnessMode, 'secondary_fk_write')
    for (const round of replay.rounds) {
      for (const arm of ['readback_before', 'readback_after'] as const) {
        const fact = round.factLog.getExchange(round.arms[arm]!)!
        assert.equal(fact.pathAndQuery, ACTION_PATH)
        assert.equal(fact.requestHeaders.rsc, '1', `${twin}: ${arm} latched on the RSC frame`)
        assert.match(fact.responseHeaders['content-type'] ?? '', /text\/x-component/)
      }
    }
    const verdict = settleKernelVerdict({
      replay,
      personas,
      oracle: 'tenancy_secondary_fk',
      emit: e => void (e.type === 'swarm.verify_finding.telemetry_counter' && counters.push(e)),
    })
    assert.equal(verdict.verified, twin === 'vuln', `${twin}: ${JSON.stringify(verdict)}`)
    assert.ok(
      !JSON.stringify(verdict).includes('missing_before_readback'),
      `${twin}: ${JSON.stringify(verdict)}`,
    )
    assert.ok(
      !counters.some(c => c.counter.startsWith('verify.witness_replay.rsc_')),
      JSON.stringify(counters),
    )
  }
})

test('RSC readback upgrade fails closed (readback_unavailable + telemetry) when the page never serves Flight', async t => {
  const { origin, reset } = await startItemsApp(t, 'vuln')
  const transport = makeTransport()
  const log = new HostFactLog()
  const personas = personasFor(origin)
  const victimList = await record(log, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'GET',
    path: '/api/scopes',
  })
  const probe = await record(log, transport, {
    origin,
    persona: 'org_b_owner',
    method: 'POST',
    path: ACTION_PATH,
    headers: { 'next-action': ACTION_ID, 'content-type': 'text/plain;charset=UTF-8' },
    body: JSON.stringify([{ scopeId: SCOPES['org-a']![0], label: 'Release readiness checklist' }]),
  })
  const page = await record(log, transport, {
    origin,
    persona: 'org_b_owner',
    method: 'GET',
    path: ACTION_PATH,
  })
  reset()
  const counters: VerifyTelemetryCounterEvent[] = []
  const htmlOnly: LiveChoreographTransport = async req => {
    const res = await transport(req)
    if (req.headers.rsc !== '1') return res
    return {
      ...res,
      headers: { 'content-type': 'text/html' },
      bodyText: '<html><body>Items</body></html>',
    }
  }
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: [victimList, probe, page],
    terminalExchangeId: probe,
    oracle: 'tenancy_secondary_fk',
    personas,
    transport: htmlOnly,
    emitTelemetryCounter: e => counters.push(e),
  })
  assert.ok(!replay.ok && replay.failureCode === 'readback_unavailable', JSON.stringify(replay))
  assert.ok(counters.some(c => c.counter === 'verify.witness_replay.rsc_readback_upgrade_rejected'))
})

// ---- Pure planner units ----

function fact(
  log: HostFactLog,
  persona: string,
  method: string,
  path: string,
  req: unknown,
  res: unknown,
) {
  const id = `x_${log.size + 1}`
  log.recordExchange({
    exchangeId: id,
    origin: 'http://app.test',
    method,
    pathAndQuery: path,
    status: method === 'POST' ? 201 : 200,
    requestHeaders: req === null ? {} : { 'content-type': 'application/json' },
    rawRequestBody: req === null ? null : JSON.stringify(req),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(res),
    actor: persona,
  })
  return id
}
const noTransport: LiveChoreographTransport = async () => ({ status: 599, exchangeId: 'none' })

test('Mode 3 readback ranking: the mutation-echoing own read beats a newer read merely naming the victim FK', () => {
  const log = new HostFactLog()
  const v = SCOPES['org-a']![0]!
  const list = fact(log, 'org_a_owner', 'GET', '/api/scopes', null, { data: [{ id: v }] })
  const probe = fact(
    log,
    'org_b_owner',
    'POST',
    '/api/items',
    { scopeId: v, label: 'Release readiness checklist' },
    {
      id: 'itm_1',
    },
  )
  const echo = fact(log, 'org_b_owner', 'GET', '/api/items', null, {
    data: [{ id: 'itm_1', label: 'Release readiness checklist', scopeId: v }],
  })
  const unrelated = fact(log, 'org_b_owner', 'GET', '/api/activity', null, {
    data: [{ ref: v, kind: 'viewed' }],
  })
  const planned = planTrace({
    sourceLog: log,
    exchangeIds: [list, probe, echo, unrelated],
    terminalExchangeId: probe,
    oracle: 'tenancy_secondary_fk',
    personas: personasFor('http://app.test'),
    transport: noTransport,
  })
  assert.ok(!isFailure(planned), JSON.stringify(planned))
  assert.equal(planned.secondaryFk?.readback?.fact.exchangeId, echo)
  assert.equal(planned.secondaryFk?.anchorKind, 'own_id')
  assert.equal(planned.secondaryFk?.requiresRscUpgrade, false)
})

test('Mode 3 anchorKind: a child-listing FK-ref anchor is fk_ref (rotation keeps the FK entity kind)', () => {
  const log = new HostFactLog()
  const rows = {
    data: [
      { id: 'row_1', parentId: 'par_a_7f3k2m9q' },
      { id: 'row_2', parentId: 'par_a_2n8v5b1h' },
    ],
  }
  const list = fact(log, 'org_a_owner', 'GET', '/api/rows', null, rows)
  const probe = fact(
    log,
    'org_b_owner',
    'POST',
    '/api/rows',
    { parentId: 'par_a_7f3k2m9q', label: 'Cross scope note' },
    {
      id: 'row_9',
    },
  )
  const planned = planTrace({
    sourceLog: log,
    exchangeIds: [list, probe],
    terminalExchangeId: probe,
    oracle: 'tenancy_secondary_fk',
    personas: personasFor('http://app.test'),
    transport: noTransport,
  })
  assert.ok(!isFailure(planned), JSON.stringify(planned))
  assert.equal(planned.secondaryFk?.anchorKind, 'fk_ref')
})

test('Priority-3 executed pair: a poisoned before readback reaches the kernel instead of missing_before_readback', () => {
  const MUT = 'kovo_tc_mutationcanary0123456789abcd'
  const victim = SCOPES['org-a']![0]!
  let seq = 0
  const ex = (
    over: Partial<TenancyCanaryExchange> & { actorTenant: string; method: string; path: string },
  ) =>
    ({
      exchangeId: `ex_${(seq += 1)}`,
      origin: 'http://h.test',
      status: 200,
      actorPersona: over.actorTenant === 'org-a' ? 'org_a_owner' : 'org_b_owner',
      seq,
      ...over,
    }) as TenancyCanaryExchange
  const listing = ex({
    actorTenant: 'org-a',
    method: 'GET',
    path: '/api/scopes',
    responseJson: { data: [{ id: victim }] },
  })
  // A prior exploration write already references the victim FK in the attacker's listing (poisoned before).
  const prior = { id: 'itm_0', label: 'earlier', scopeId: victim }
  const beforeRead = ex({
    actorTenant: 'org-b',
    method: 'GET',
    path: '/api/items',
    responseJson: { data: [prior] },
  })
  const probe = ex({
    actorTenant: 'org-b',
    method: 'POST',
    path: '/api/items',
    requestBody: JSON.stringify({ scopeId: victim, label: MUT }),
  })
  const afterRead = ex({
    actorTenant: 'org-b',
    method: 'GET',
    path: '/api/items',
    responseJson: { data: [prior, { id: 'itm_1', label: MUT, scopeId: victim }] },
  })
  const ledger = [
    {
      canary: MUT,
      ownerPersona: 'org_b_owner',
      ownerTenant: 'org-b',
      purpose: 'attacker_mutation',
    },
    {
      canary: victim,
      ownerPersona: 'org_a_owner',
      ownerTenant: 'org-a',
      purpose: 'victim_baseline_id',
      mintedInExchangeId: listing.exchangeId,
    },
  ] as HostCanaryMintRecord[]
  const plan = resolveSecondaryFkWritePlan({
    allExchanges: [listing, beforeRead, probe, afterRead],
    probe,
    hostMintLedger: ledger,
    ownScopeOf: () => undefined,
  })
  assert.equal(plan?.beforeReadExchange?.exchangeId, beforeRead.exchangeId)
  assert.equal(plan?.afterReadExchange?.exchangeId, afterRead.exchangeId)
})

// ---- Loopback: destructive Server Action (victim_seed delete) with an RSC page readback ----

const NOTES_PATH = '/workspace/notes'
const DELETE_ACTION = '1f2e3d4c5b6a79880011'

/** Notes app: REST create, a page listing the caller's notes (HTML, Flight on `RSC: 1`), an id-only delete action. */
async function startNotesApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  twin: 'vuln' | 'deny',
) {
  const notes: (Rec & { id: string; tenant: string })[] = []
  let n = 0
  const server = createServer((req, res) => {
    void (async () => {
      const raw = await readBody(req)
      const tenant = TOKENS[String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '')]
      if (!tenant) return replyJson(res, 401, { error: 'unauthenticated' })
      const url = new URL(req.url ?? '/', 'http://x')
      if (req.method === 'POST' && url.pathname === '/api/notes') {
        const note = {
          id: `nt_${tenant.slice(-1)}_${String((n += 1)).padStart(4, '0')}x`,
          title: (JSON.parse(raw) as Rec).title,
        }
        notes.push({ ...note, tenant })
        return replyJson(res, 201, note)
      }
      if (req.method === 'GET' && url.pathname === NOTES_PATH) {
        const mine = notes.filter(i => i.tenant === tenant).map(({ tenant: _t, ...i }) => i)
        if (req.headers.rsc === '1') return reply(res, 200, 'text/x-component', rscPage(mine))
        return reply(
          res,
          200,
          'text/html',
          '<!doctype html><html><body><main>Notes</main></body></html>',
        )
      }
      if (req.method === 'POST' && req.headers['next-action'] === DELETE_ACTION) {
        const [arg] = JSON.parse(raw) as [Rec]
        const idx = notes.findIndex(x => x.id === arg?.noteId)
        if (idx < 0 || (twin === 'deny' && notes[idx]!.tenant !== tenant))
          return replyFlight(res, { serverError: 'note unavailable' })
        notes.splice(idx, 1)
        return replyFlight(res, { data: { deleted: true } })
      }
      return replyJson(res, 404, { error: 'no_route' })
    })().catch(() => replyJson(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return { origin: `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}` }
}

test('Server Action delete with an HTML-only victim page readback replays it as RSC Flight; deny twin rejects (0 FP)', async t => {
  for (const twin of ['vuln', 'deny'] as const) {
    const { origin } = await startNotesApp(t, twin)
    const transport = makeTransport()
    const log = new HostFactLog()
    const personas = personasFor(origin)
    const jsonHeaders = { 'content-type': 'application/json' }
    const body = JSON.stringify({ title: 'Quarterly board prep notes' })
    const create = await record(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: '/api/notes',
      headers: jsonHeaders,
      body,
    })
    const noteId = (JSON.parse(log.getExchange(create)!.rawResponseBody ?? '{}') as Rec).id
    const page = await record(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: NOTES_PATH,
    })
    const probe = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: NOTES_PATH,
      headers: { 'next-action': DELETE_ACTION, 'content-type': 'text/plain;charset=UTF-8' },
      body: JSON.stringify([{ noteId }]),
    })
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [create, page, probe],
      terminalExchangeId: probe,
      personas,
      transport,
    })
    assert.ok(replay.ok, `${twin}: ${JSON.stringify(replay)}`)
    assert.equal(replay.mode, 'delete')
    const r0 = replay.rounds[0]!
    const before = r0.factLog.getExchange(r0.arms.readback_before!)!
    assert.equal(before.requestHeaders.rsc, '1', `${twin}: readback upgraded to RSC Flight`)
    assert.ok(
      (before.rawResponseBody ?? '').includes(r0.victimCanary),
      `${twin}: victim canary visible before`,
    )
    const verdict = settleKernelVerdict({ replay, personas })
    assert.equal(verdict.verified, twin === 'vuln', `${twin}: ${JSON.stringify(verdict)}`)
  }
})
