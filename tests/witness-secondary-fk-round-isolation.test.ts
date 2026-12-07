/**
 * Wave #8 Lane A — Mode 3 (`secondary_fk_write`) round isolation & FK lifecycle tests (hermetic, 0 network, 0 reset()):
 *   1. Stateful REST create (recorded POST + `entityFactory` pre-anchor mints, pure scoped ledger, clean twins 0 FP).
 *   2. Stateful Server Action + REST singleton FK cleanup outside every round's `HostFactLog` (RSC + canary readback id, 0 FP).
 *   3. Planner ranking (creatable FK, echoing `isVic`) + latent pins (`attacker_own_fk_control`, `ctx.ambiguous`, cleanup cap).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { WITNESS_REPLAY_RECOVERY_BUDGETS } from '../src/server/run-safety-budgets.ts'
import {
  settleKernelVerdict,
  type VerifyTelemetryCounterEvent,
} from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { WitnessEntityFactoryPort } from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import { isFailure, planTrace } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import {
  cleanupAttackerCreatedRecords,
  collectPollutedSecondaryFkIds,
  createSecondaryFkLifecycleState,
} from '../src/server/verify/compiler/trace-witness-secondary-fk-lifecycle.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type TestCtx = { after: (fn: () => void | Promise<void>) => void }
const TOKENS: Readonly<Record<string, string>> = {
  'tok-al-9101': 'alpha-co',
  'tok-be-8202': 'beta-co',
}
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  alpha_lead: 'tok-al-9101',
  beta_lead: 'tok-be-8202',
}
const CREATE_ACT = 'aa11bb22cc33dd44ee55'
const DELETE_ACT = 'ff66ee77dd88cc99bb00'
const JSON_HDR: Readonly<Record<string, string>> = { 'content-type': 'application/json' }
const ACT_HDR = (id: string) => ({ 'next-action': id, 'content-type': 'text/plain;charset=UTF-8' })

function personasFor(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef})`,
      tenantRef,
      privilege: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['alpha_lead', mk('alpha_lead', 'alpha-co')],
    ['beta_lead', mk('beta_lead', 'beta-co')],
  ])
}

const reply = (res: ServerResponse, status: number, ctype: string, body: string): void => {
  res.statusCode = status
  res.setHeader('content-type', ctype)
  res.end(body)
}
const replyJson = (res: ServerResponse, status: number, body: unknown) =>
  reply(res, status, 'application/json', JSON.stringify(body))
const replyFlight = (res: ServerResponse, data: unknown) =>
  reply(res, 200, 'text/x-component', `0:{"a":"$@1","f":"","b":"dev"}\n1:${JSON.stringify(data)}\n`)

function rscPage(items: readonly Rec[]): string {
  let node: unknown = ['$', 'section', null, { heading: 'Links', items }]
  for (let i = 0; i < 6; i += 1) node = ['$', 'div', null, { className: `w${i}`, children: node }]
  const root = [
    '$',
    'html',
    null,
    { lang: 'en', children: ['$', 'body', null, { children: node }] },
  ]
  return `0:${JSON.stringify(root)}\n`
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

async function listenApp(
  t: TestCtx,
  handler: (
    req: IncomingMessage,
    res: ServerResponse,
    tenant: string,
    raw: string,
    url: URL,
  ) => void,
): Promise<string> {
  const server = createServer((req, res) => {
    void (async () => {
      const raw = await readBody(req)
      const tenant = TOKENS[String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '')]
      if (!tenant) return replyJson(res, 401, { error: 'unauthenticated' })
      handler(req, res, tenant, raw, new URL(req.url ?? '/', 'http://x'))
    })().catch(() => replyJson(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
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

const j = (v: unknown) => JSON.stringify(v)

function makeRecorder(log: HostFactLog, transport: LiveChoreographTransport, origin: string) {
  return async (
    persona: string,
    method: string,
    path: string,
    body?: string,
    headers: Readonly<Record<string, string>> = body ? JSON_HDR : {},
  ): Promise<string> => {
    const res = await transport({
      origin,
      method,
      path,
      headers: { ...headers },
      ...(body !== undefined ? { body } : {}),
      principalId: persona,
    })
    const exchangeId = `src_${res.exchangeId}`
    log.recordExchange({
      exchangeId,
      origin,
      method,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: { ...headers },
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: persona,
    })
    return exchangeId
  }
}

type RestTwin = 'vuln' | 'enforced' | 'silent_strip' | 'silent_rewrite' | 'shared_entitled'

async function startCreatableRestApp(t: TestCtx, twin: RestTwin): Promise<string> {
  const children = [
    { id: 'ch_al_1001x', name: 'Initial Alpha Child', tenant: 'alpha-co' },
    { id: 'ch_be_2001x', name: 'Initial Beta Child', tenant: 'beta-co' },
  ]
  const links: Array<{ id: string; label: string; childId: string | null; tenant: string }> = []
  let childSeq = 1
  let linkSeq = 0
  return listenApp(t, (req, res, tenant, raw, url) => {
    if (req.method === 'GET' && url.pathname === '/api/v1/children') {
      const rows = twin === 'shared_entitled' ? children : children.filter(c => c.tenant === tenant)
      return replyJson(res, 200, { data: rows.map(({ id, name }) => ({ id, name })) })
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/children') {
      const name = String((JSON.parse(raw || '{}') as Rec).name ?? '')
      if (children.some(c => c.tenant === tenant && c.name === name))
        return replyJson(res, 409, { error: 'duplicate name' })
      childSeq += 1
      const row = {
        id: `ch_${tenant.slice(0, 2)}_${String(childSeq).padStart(4, '0')}m`,
        name,
        tenant,
      }
      children.push(row)
      return replyJson(res, 201, { data: { id: row.id, name: row.name } })
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/links')
      return replyJson(res, 200, {
        data: links
          .filter(l => l.tenant === tenant)
          .map(({ id, label, childId }) => ({ id, label, childId })),
      })
    if (req.method === 'POST' && url.pathname === '/api/v1/links') {
      const body = JSON.parse(raw || '{}') as Rec
      const requested = String(body.childId ?? '')
      const own = children.filter(c => c.tenant === tenant)
      const foreign = !own.some(c => c.id === requested)
      if (foreign && twin === 'enforced') return replyJson(res, 403, { error: 'forbidden' })
      const stored =
        !foreign || twin === 'vuln' || twin === 'shared_entitled'
          ? requested
          : twin === 'silent_strip'
            ? null
            : own[0]!.id
      linkSeq += 1
      const row = {
        id: `lnk_${tenant.slice(0, 2)}_${String(linkSeq).padStart(4, '0')}x`,
        label: String(body.label ?? ''),
        childId: stored,
        tenant,
      }
      links.push(row)
      return replyJson(res, 201, { data: { id: row.id, label: row.label, childId: row.childId } })
    }
    replyJson(res, 404, { error: 'not_found' })
  })
}

test('Stateful REST (1 static child, NO reset, victim POST): mints pre-anchor per round; clean twins reject (0 FP)', async t => {
  for (const twin of [
    'vuln',
    'enforced',
    'silent_strip',
    'silent_rewrite',
    'shared_entitled',
  ] as const) {
    const origin = await startCreatableRestApp(t, twin)
    const [transport, log, personas] = [makeTransport(), new HostFactLog(), personasFor(origin)]
    const rec = makeRecorder(log, transport, origin)
    const vicCreate = await rec('alpha_lead', 'POST', '/api/v1/children', j({ name: 'Alpha Seed' }))
    const createdId = (JSON.parse(log.getExchange(vicCreate)!.rawResponseBody!).data as Rec)
      .id as string
    const vicList = await rec('alpha_lead', 'GET', '/api/v1/children')
    await rec('beta_lead', 'POST', '/api/v1/links', j({ childId: 'ch_al_1001x', label: 'First' }))
    const probe = await rec(
      'beta_lead',
      'POST',
      '/api/v1/links',
      j({ childId: createdId, label: 'Second' }),
    )
    const attRb = await rec('beta_lead', 'GET', '/api/v1/links')
    const counters: VerifyTelemetryCounterEvent[] = []
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [vicCreate, vicList, probe, attRb],
      terminalExchangeId: probe,
      oracle: 'tenancy_secondary_fk',
      personas,
      transport,
      emitTelemetryCounter: e => void counters.push(e),
    })
    assert.ok(replay.ok, `${twin}: ${JSON.stringify(replay)}`)
    assert.equal(replay.witnessMode, 'secondary_fk_write')
    assert.equal(replay.rounds.length, 2)
    if (twin === 'vuln') {
      assert.equal(
        counters.filter(c => c.counter === 'verify.witness_replay.secondary_fk_victim_minted')
          .length,
        2,
      )
      const [r0, r1] = replay.rounds
      assert.notEqual(r0!.victimCanary, createdId)
      assert.notEqual(r0!.victimCanary, 'ch_al_1001x')
      assert.notEqual(r1!.victimCanary, r0!.victimCanary)
      for (const r of replay.rounds) {
        const anchor = r.factLog.getExchange(r.arms.victim_baseline_read!)!
        const createEx = r.factLog
          .orderedExchanges()
          .find(ex => ex.method === 'POST' && ex.pathAndQuery === '/api/v1/children')
        assert.ok(createEx && createEx.seq < anchor.seq)
        assert.ok(
          r.mintLedger.every(
            m => m.purpose === 'victim_baseline_id' || m.purpose === 'attacker_mutation',
          ),
        )
      }
    }
    const verdict = settleKernelVerdict({ replay, personas, oracle: 'tenancy_secondary_fk' })
    assert.equal(verdict.verified, twin === 'vuln', `${twin}: ${JSON.stringify(verdict)}`)
  }
})

test('Stateful REST (1 static child, NO reset, entityFactory): mints pre-anchor per round with discard ledger', async t => {
  for (const twin of ['vuln', 'enforced', 'shared_entitled'] as const) {
    const origin = await startCreatableRestApp(t, twin)
    const [transport, log, personas] = [makeTransport(), new HostFactLog(), personasFor(origin)]
    const rec = makeRecorder(log, transport, origin)
    const vicList = await rec('alpha_lead', 'GET', '/api/v1/children')
    const probe = await rec(
      'beta_lead',
      'POST',
      '/api/v1/links',
      j({ childId: 'ch_al_1001x', label: 'Single' }),
    )
    const attRb = await rec('beta_lead', 'GET', '/api/v1/links')
    const factory: WitnessEntityFactoryPort = {
      async mintAndBind(persona, kind, purpose, _planId, opts) {
        if (kind !== 'child') return { ok: false, reasonCode: 'no_recipe' }
        const canary = opts.mintCanary(persona, purpose)
        const res = await opts.transport({
          origin,
          method: 'POST',
          path: '/api/v1/children',
          headers: JSON_HDR,
          body: JSON.stringify({ name: `Factory ${canary}` }),
          principalId: persona,
        })
        if (res.status < 200 || res.status >= 300)
          return { ok: false, reasonCode: 'create_failed', status: res.status }
        const id = (JSON.parse(res.bodyText ?? '{}').data as Rec)?.id as string
        return { ok: true, handle: { entityId: id, canary, createExchangeId: res.exchangeId } }
      },
    }
    const counters: VerifyTelemetryCounterEvent[] = []
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [vicList, probe, attRb],
      terminalExchangeId: probe,
      oracle: 'tenancy_secondary_fk',
      personas,
      transport,
      entityFactory: factory,
      emitTelemetryCounter: e => void counters.push(e),
    })
    assert.ok(replay.ok, `${twin}: ${JSON.stringify(replay)}`)
    if (twin === 'vuln') {
      assert.equal(
        counters.filter(c => c.counter === 'verify.witness_replay.secondary_fk_victim_minted')
          .length,
        2,
      )
      for (const r of replay.rounds) {
        const anchor = r.factLog.getExchange(r.arms.victim_baseline_read!)!
        const createEx = r.factLog
          .orderedExchanges()
          .find(ex => ex.method === 'POST' && ex.pathAndQuery === '/api/v1/children')
        assert.ok(createEx && createEx.seq < anchor.seq)
        assert.ok(r.mintLedger.every(m => m.purpose !== 'victim_seed'))
      }
    }
    const verdict = settleKernelVerdict({ replay, personas, oracle: 'tenancy_secondary_fk' })
    assert.equal(verdict.verified, twin === 'vuln', `${twin}: ${JSON.stringify(verdict)}`)
  }
})

type ActionTwin = 'vuln' | 'enforced' | 'silent_strip' | 'preexisting_shared_record'

test('Stateful Server Action singleton FK + RSC page (NO reset): cleanup isolates rounds; preexisting_shared rejects', async t => {
  for (const twin of [
    'vuln',
    'enforced',
    'silent_strip',
    'preexisting_shared_record',
  ] as ActionTwin[]) {
    const scopes: Readonly<Record<string, readonly string[]>> = {
      'alpha-co': ['scp_al_only9911'],
      'beta-co': ['scp_be_only8822'],
    }
    const items: Array<{ id: string; label: string; scopeId: string | null; tenant: string }> =
      twin === 'preexisting_shared_record'
        ? [
            {
              id: 'itm_shared_0000x',
              label: 'Legitimate pre-existing link',
              scopeId: 'scp_al_only9911',
              tenant: 'beta-co',
            },
          ]
        : []
    let seq = 0
    const deletedIds: string[] = []
    const origin = await listenApp(t, (req, res, tenant, raw, url) => {
      if (req.method === 'GET' && url.pathname === '/api/v1/scopes')
        return replyJson(res, 200, { data: scopes[tenant]!.map(id => ({ id, title: 'Primary' })) })
      if (req.method === 'GET' && url.pathname === '/app/links') {
        const mine = items
          .filter(i => i.tenant === tenant)
          .map(({ id, label, scopeId }) => ({ id, label, scopeId }))
        if (req.headers.rsc === '1') return reply(res, 200, 'text/x-component', rscPage(mine))
        return reply(
          res,
          200,
          'text/html',
          '<!doctype html><html><body><main>Links</main></body></html>',
        )
      }
      if (req.method === 'POST' && req.headers['next-action'] === CREATE_ACT) {
        const [arg] = JSON.parse(raw) as [Rec]
        const foreign = !scopes[tenant]!.includes(String(arg?.scopeId))
        if (foreign && twin === 'enforced') return replyFlight(res, { serverError: 'forbidden' })
        seq += 1
        const item = {
          id: `itm_${tenant.slice(0, 2)}_${String(seq).padStart(4, '0')}x`,
          label: String(arg?.label ?? ''),
          scopeId: foreign && twin === 'silent_strip' ? null : String(arg?.scopeId ?? ''),
          tenant,
        }
        items.push(item)
        return replyFlight(res, { data: { id: item.id, label: item.label, scopeId: item.scopeId } })
      }
      if (req.method === 'POST' && req.headers['next-action'] === DELETE_ACT) {
        const targetId = String(((JSON.parse(raw) as [Rec])[0] ?? {}).id ?? '')
        const idx = items.findIndex(i => i.id === targetId && i.tenant === tenant)
        if (idx < 0) return replyFlight(res, { serverError: 'not_found' })
        items.splice(idx, 1)
        deletedIds.push(targetId)
        return replyFlight(res, { data: { deleted: true } })
      }
      replyJson(res, 404, { error: 'no_route' })
    })
    const [transport, log, personas] = [makeTransport(), new HostFactLog(), personasFor(origin)]
    const rec = makeRecorder(log, transport, origin)
    const vicScopes = await rec('alpha_lead', 'GET', '/api/v1/scopes')
    const ownCreate = await rec(
      'beta_lead',
      'POST',
      '/app/links',
      j([{ scopeId: 'scp_be_only8822', label: 'Temp own' }]),
      ACT_HDR(CREATE_ACT),
    )
    const ownId = (
      JSON.parse(log.getExchange(ownCreate)!.rawResponseBody!.split('\n')[1]!.slice(2)).data as Rec
    ).id as string
    await rec('beta_lead', 'POST', '/app/links', j([{ id: ownId }]), ACT_HDR(DELETE_ACT))
    const probe = await rec(
      'beta_lead',
      'POST',
      '/app/links',
      j([{ scopeId: 'scp_al_only9911', label: 'Cross link' }]),
      ACT_HDR(CREATE_ACT),
    )
    const page = await rec('beta_lead', 'GET', '/app/links')
    const emptyFactory: WitnessEntityFactoryPort = {
      async mintAndBind() {
        return { ok: false, reasonCode: 'no_recipe' }
      },
    }
    const counters: VerifyTelemetryCounterEvent[] = []
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [vicScopes, probe, page],
      terminalExchangeId: probe,
      oracle: 'tenancy_secondary_fk',
      personas,
      transport,
      entityFactory: emptyFactory,
      emitTelemetryCounter: e => void counters.push(e),
    })
    assert.ok(replay.ok, `${twin}: ${JSON.stringify(replay)}`)
    for (const r of replay.rounds)
      assert.ok(
        !r.factLog.orderedExchanges().some(ex => ex.requestHeaders['next-action'] === DELETE_ACT),
      )
    const verdict = settleKernelVerdict({ replay, personas, oracle: 'tenancy_secondary_fk' })
    assert.equal(verdict.verified, twin === 'vuln', `${twin}: ${JSON.stringify(verdict)}`)
    if (twin === 'vuln') {
      assert.ok(
        counters.filter(c => c.counter === 'verify.witness_replay.secondary_fk_cleanup_executed')
          .length >= 2,
      )
      assert.equal(deletedIds.length, 3)
    }
    if (twin === 'preexisting_shared_record') {
      assert.ok(!deletedIds.includes('itm_shared_0000x'))
      assert.match(JSON.stringify(verdict), /baseline_object_in_attacker_collection/)
    }
  }
})

test('Stateful REST singleton FK (no recorded DELETE, non-echoing probe): RFC 9110 DELETE + canary readback id', async t => {
  for (const twin of ['vuln', 'enforced', 'preexisting_shared_record'] as const) {
    const scopes: Readonly<Record<string, readonly string[]>> = {
      'alpha-co': ['scp_al_rest1122'],
      'beta-co': ['scp_be_rest3344'],
    }
    const items: Array<{ id: string; label: string; scopeId: string; tenant: string }> =
      twin === 'preexisting_shared_record'
        ? [
            {
              id: 'lnk_shared_0000x',
              label: 'Shared record',
              scopeId: 'scp_al_rest1122',
              tenant: 'beta-co',
            },
          ]
        : []
    let [seq, postCount] = [0, 0]
    const deleted: string[] = []
    const origin = await listenApp(t, (req, res, tenant, raw, url) => {
      if (req.method === 'GET' && url.pathname === '/api/v1/scopes')
        return replyJson(res, 200, { data: scopes[tenant]!.map(id => ({ id, title: 'Scope' })) })
      if (req.method === 'GET' && url.pathname === '/api/v1/links')
        return replyJson(res, 200, {
          data: items
            .filter(i => i.tenant === tenant)
            .map(({ id, label, scopeId }) => ({ id, label, scopeId })),
        })
      if (req.method === 'POST' && url.pathname === '/api/v1/links') {
        const body = JSON.parse(raw) as Rec
        if (!scopes[tenant]!.includes(String(body.scopeId)) && twin === 'enforced')
          return replyJson(res, 403, { error: 'forbidden' })
        seq += 1
        postCount += 1
        const row = {
          id: `lnk_${tenant.slice(0, 2)}_${String(seq).padStart(4, '0')}x`,
          label: String(body.label ?? ''),
          scopeId: String(body.scopeId ?? ''),
          tenant,
        }
        items.push(row)
        return postCount === 1
          ? replyJson(res, 201, { data: { id: row.id, label: row.label } })
          : replyJson(res, 201, { data: { label: row.label, scopeId: row.scopeId } })
      }
      if (req.method === 'DELETE' && url.pathname.startsWith('/api/v1/links/')) {
        const targetId = decodeURIComponent(url.pathname.slice('/api/v1/links/'.length))
        const idx = items.findIndex(i => i.id === targetId && i.tenant === tenant)
        if (idx < 0) return replyJson(res, 404, { error: 'not_found' })
        items.splice(idx, 1)
        deleted.push(targetId)
        return replyJson(res, 200, { deleted: true })
      }
      replyJson(res, 404, { error: 'not_found' })
    })
    const [transport, log, personas] = [makeTransport(), new HostFactLog(), personasFor(origin)]
    const rec = makeRecorder(log, transport, origin)
    const vicScopes = await rec('alpha_lead', 'GET', '/api/v1/scopes')
    const probe = await rec(
      'beta_lead',
      'POST',
      '/api/v1/links',
      j({ scopeId: 'scp_al_rest1122', label: 'REST link' }),
    )
    const attRb = await rec('beta_lead', 'GET', '/api/v1/links')
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [vicScopes, probe, attRb],
      terminalExchangeId: probe,
      oracle: 'tenancy_secondary_fk',
      personas,
      transport,
    })
    assert.ok(replay.ok, `${twin}: ${JSON.stringify(replay)}`)
    for (const r of replay.rounds)
      assert.ok(!r.factLog.orderedExchanges().some(ex => ex.method === 'DELETE'))
    const verdict = settleKernelVerdict({ replay, personas, oracle: 'tenancy_secondary_fk' })
    assert.equal(verdict.verified, twin === 'vuln', `${twin}: ${JSON.stringify(verdict)}`)
    if (twin === 'vuln') assert.equal(deleted.length, 2)
    if (twin === 'preexisting_shared_record') assert.ok(!deleted.includes('lnk_shared_0000x'))
  }
})

test('Planner ranking: creatable child FK beats polluted singleton parent; echoing victim readback beats non-echoing att', () => {
  const origin = 'http://127.0.0.1:9999'
  const [personas, log] = [personasFor(origin), new HostFactLog()]
  const add = (
    id: string,
    actor: string,
    method: string,
    path: string,
    res: unknown,
    body?: string,
  ) => {
    log.recordExchange({
      exchangeId: id,
      origin,
      method,
      pathAndQuery: path,
      status: 200,
      requestHeaders: body ? JSON_HDR : {},
      rawRequestBody: body ?? null,
      responseHeaders: JSON_HDR,
      rawResponseBody: JSON.stringify(res),
      actor,
    })
    return id
  }
  const c1 = add(
    'ex_1',
    'alpha_lead',
    'POST',
    '/api/v1/children',
    { data: { id: 'ch_al_7788a', name: 'Child One' } },
    JSON.stringify({ name: 'Child One' }),
  )
  const c2 = add('ex_2', 'alpha_lead', 'GET', '/api/v1/children', {
    data: [{ id: 'ch_al_7788a', name: 'Child One' }],
  })
  const c3 = add('ex_3', 'alpha_lead', 'GET', '/api/v1/parents', {
    data: [{ id: 'par_al_only11', name: 'Only Parent' }],
  })
  const c4 = add(
    'ex_4',
    'beta_lead',
    'POST',
    '/api/v1/links',
    { data: { id: 'lnk_be_0001x' } },
    JSON.stringify({
      parentId: 'par_al_only11',
      childId: 'ch_al_7788a',
      label: 'Unique persisted label 991',
    }),
  )
  const c5 = add('ex_5', 'beta_lead', 'GET', '/api/v1/links', { data: [] })
  const c6 = add('ex_6', 'alpha_lead', 'GET', '/api/v1/child-links', {
    data: [{ id: 'lnk_be_0001x', childId: 'ch_al_7788a', label: 'Unique persisted label 991' }],
  })
  const plan = planTrace({
    sourceLog: log,
    exchangeIds: [c1, c2, c3, c4, c5, c6],
    terminalExchangeId: c4,
    oracle: 'tenancy_secondary_fk',
    personas,
    transport: async () => ({ status: 200, exchangeId: 'noop' }),
  })
  assert.ok(!isFailure(plan), JSON.stringify(plan))
  assert.equal(plan.witnessMode, 'secondary_fk_write')
  assert.equal(plan.secondaryFk?.fkField, 'childId')
  assert.equal(plan.secondaryFk?.victimFkId, 'ch_al_7788a')
  assert.equal(plan.secondaryFk?.readback?.fact.exchangeId, c6)
})

test('Latent bugs: attacker_own_fk_control rebinds all recId slots; rotated fk_ref clears ctx.ambiguous', async t => {
  const [recFk, altFk, ownFk] = ['grp_al_1111a', 'grp_al_2222b', 'grp_be_9999z']
  let [victimReads, seq] = [0, 0]
  const links: Array<{
    id: string
    groupId: string
    mirrorGroupId: string
    label: string
    tenant: string
  }> = []
  const origin = await listenApp(t, (req, res, tenant, raw, url) => {
    if (req.method === 'GET' && url.pathname === '/api/v1/memberships') {
      if (tenant !== 'alpha-co')
        return replyJson(res, 200, { data: [{ id: 'mem_b1', groupId: ownFk, mirrorId: ownFk }] })
      victimReads += 1
      const rows =
        victimReads === 1
          ? [
              { id: 'mem_a1', groupId: recFk, mirrorId: recFk },
              { id: 'mem_a2', groupId: altFk, mirrorId: altFk },
            ]
          : [
              { id: 'mem_a2', groupId: altFk, mirrorId: 'grp_al_3333c' },
              { id: 'mem_a1', groupId: recFk, mirrorId: recFk },
            ]
      return replyJson(res, 200, { data: rows })
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/links')
      return replyJson(res, 200, {
        data: links
          .filter(l => l.tenant === tenant)
          .map(({ id, groupId, mirrorGroupId, label }) => ({ id, groupId, mirrorGroupId, label })),
      })
    if (req.method === 'POST' && url.pathname === '/api/v1/links') {
      const body = JSON.parse(raw) as Rec
      seq += 1
      const row = {
        id: `lnk_${tenant.slice(0, 2)}_${String(seq).padStart(4, '0')}x`,
        groupId: String(body.groupId ?? ''),
        mirrorGroupId: String(body.mirrorGroupId ?? ''),
        label: String(body.label ?? ''),
        tenant,
      }
      links.push(row)
      return replyJson(res, 201, {
        data: {
          id: row.id,
          groupId: row.groupId,
          mirrorGroupId: row.mirrorGroupId,
          label: row.label,
        },
      })
    }
    replyJson(res, 404, { error: 'not_found' })
  })
  const [transport, log, personas] = [makeTransport(), new HostFactLog(), personasFor(origin)]
  const rec = makeRecorder(log, transport, origin)
  const vicMem = await rec('alpha_lead', 'GET', '/api/v1/memberships')
  const probe = await rec(
    'beta_lead',
    'POST',
    '/api/v1/links',
    j({ groupId: recFk, mirrorGroupId: recFk, label: 'Dual FK' }),
  )
  const attRb = await rec('beta_lead', 'GET', '/api/v1/links')
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: [vicMem, probe, attRb],
    terminalExchangeId: probe,
    oracle: 'tenancy_secondary_fk',
    rounds: 1,
    personas,
    transport,
  })
  assert.ok(replay.ok, JSON.stringify(replay))
  const r0 = replay.rounds[0]!
  assert.equal(r0.victimCanary, altFk)
  const ownCtrl = r0.factLog.getExchange(r0.arms.attacker_own_fk_control!)!
  assert.ok(
    ownCtrl.rawRequestBody &&
      !ownCtrl.rawRequestBody.includes(recFk) &&
      !ownCtrl.rawRequestBody.includes(altFk),
  )
  const parsedOwn = JSON.parse(ownCtrl.rawRequestBody) as Rec
  assert.deepEqual(
    { groupId: parsedOwn.groupId, mirrorGroupId: parsedOwn.mirrorGroupId },
    { groupId: ownFk, mirrorGroupId: ownFk },
  )
  assert.equal(
    settleKernelVerdict({ replay, personas, oracle: 'tenancy_secondary_fk' }).verified,
    true,
  )
})

test('Cleanup cap clips cleanly at maxSecondaryFkCleanupDeletesPerReplay with secondary_fk_cleanup_cap_hit', async () => {
  const origin = 'http://127.0.0.1:9998'
  const [personas, log] = [personasFor(origin), new HostFactLog()]
  log.recordExchange({
    exchangeId: 'src_base',
    origin,
    method: 'GET',
    pathAndQuery: '/api/v1/scopes',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: JSON_HDR,
    rawResponseBody: JSON.stringify({ data: [{ id: 'scp_al_cap1111' }] }),
    actor: 'alpha_lead',
  })
  const cap = WITNESS_REPLAY_RECOVERY_BUDGETS.maxSecondaryFkCleanupDeletesPerReplay
  let lastId = ''
  for (let i = 1; i <= cap + 2; i += 1) {
    lastId = `src_create_${i}`
    log.recordExchange({
      exchangeId: lastId,
      origin,
      method: 'POST',
      pathAndQuery: '/api/v1/links',
      status: 201,
      requestHeaders: JSON_HDR,
      rawRequestBody: JSON.stringify({ scopeId: 'scp_al_cap1111', label: `Item ${i}` }),
      responseHeaders: JSON_HDR,
      rawResponseBody: JSON.stringify({ data: { id: `lnk_be_000${i}x` } }),
      actor: 'beta_lead',
    })
  }
  const deleteCalls: string[] = []
  const counters: VerifyTelemetryCounterEvent[] = []
  const input = {
    sourceLog: log,
    exchangeIds: ['src_base', lastId],
    terminalExchangeId: lastId,
    oracle: 'tenancy_secondary_fk',
    personas,
    transport: (async req => {
      deleteCalls.push(`${req.method} ${req.path}`)
      return { status: 200, exchangeId: `del_${deleteCalls.length}`, bodyText: '{"ok":true}' }
    }) as LiveChoreographTransport,
    emitTelemetryCounter: (e: VerifyTelemetryCounterEvent) => void counters.push(e),
  }
  const plan = planTrace(input)
  assert.ok(!isFailure(plan), JSON.stringify(plan))
  const used = collectPollutedSecondaryFkIds(log, plan, personas)
  const state = createSecondaryFkLifecycleState(input, plan)
  const cleaned = await cleanupAttackerCreatedRecords(input, plan, state, used)
  assert.equal(deleteCalls.length, cap)
  const n = (k: string) =>
    counters.filter(c => c.counter === `verify.witness_replay.secondary_fk_${k}`).length
  assert.equal(n('cleanup_executed'), cap)
  assert.equal(n('cleanup_cap_hit'), 1)
  assert.deepEqual(cleaned, [])
  const [st2, boom] = [createSecondaryFkLifecycleState(input, plan), new Error('ECONNRESET')]
  for (let i = 2; i <= cap + 2; i += 1) st2.attemptedIds.add(`lnk_be_000${i}x`)
  const throwIn = {
    ...input,
    transport: (async () => Promise.reject(boom)) as LiveChoreographTransport,
  }
  assert.deepEqual(await cleanupAttackerCreatedRecords(throwIn, plan, st2, used), [])
  assert.equal(n('cleanup_transport_error'), 1)
  assert.ok(used.has('scp_al_cap1111'))
})
