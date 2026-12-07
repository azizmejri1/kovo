/**
 * Next.js Server Action witness target alignment & readback binding (non-kernel input selection feeding the untouched
 * `tenancy_canary` kernel).
 *
 * - Seed alignment: a composite victim entity whose nested child object carries its own id must seed the ROOT entity's
 *   free-text field, so the kernel's innermost-canary walk binds the entity the attacker probe addresses.
 * - `hasFreeTextBodySlot`: camelCase / timestamp / closed-set filter arguments never make a read or destructive action
 *   look like a free-text write.
 * - Factory target ranking: a static-path action carrying `[{ scopeId, entityId }]` targets the victim-observed entity.
 * - Write mode pairs a victim Flight Server Action readback (opaque `isReadOperation: false`) around the probe.
 * - Readback canonicalization rebinds a stale same-kind entity id, never a scope id.
 *
 * Loopback twins: the vulnerable action confirms; enforced and silent no-op twins reject (0 FP).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { WorldSetupRequest, WorldSetupResponse } from '../src/server/engine/engine-types.ts'
import { RunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  attackerOwnedValuesOf,
  resolveFactorySeed,
  victimObservedValuesOf,
} from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import {
  hasFreeTextBodySlot,
  seedSlotsOf,
} from '../src/server/verify/compiler/trace-witness-seed-slots.ts'
import {
  canonicalizeReadbackTemplate,
  isNestedUnderOwnIdObject,
  samePathShape,
  seedLeafAlignmentRank,
} from '../src/server/verify/compiler/trace-witness-target-alignment.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import {
  pickTenancyReadbackPair,
  sameConcreteReadbackTarget,
} from '../src/server/verify/inline/live-tenancy-write-readback.ts'

const ORIGIN = 'http://wire.local'
const READ_ACTION = 'a1'.repeat(20) + 'beef'
const WRITE_ACTION = 'b2'.repeat(20) + 'cafe'
const ACTION_HEADERS = (id: string): Record<string, string> => ({
  accept: 'text/x-component',
  'content-type': 'text/plain;charset=UTF-8',
  'next-action': id,
})
const json = (v: unknown): string => JSON.stringify(v)
const flightBody = (row: unknown): string => `0:{"a":"$@1","f":"","b":"build-1"}\n1:${json(row)}\n`
const ROOT_LABEL = 'Quarterly planning board'
const CHILD_PROSE = 'Much longer whitespace prompt string for the nested child question'
const SCOPE_A = 'clq4scopea0000vic7k2m9x1p'
const SCOPE_B = 'clq4scopeb0000att7k2m9x1p'

let seq = 0
function step(args: {
  persona: string
  method: string
  path: string
  body?: unknown
  headers?: Record<string, string>
  status?: number
  resHeaders?: Record<string, string>
  resBody?: string
}): TraceStep {
  seq += 1
  const headers =
    args.headers ?? (args.body !== undefined ? { 'content-type': 'application/json' } : {})
  const rawRequestBody = args.body === undefined ? null : json(args.body)
  const fact: HostExchangeFact = {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method: args.method,
    pathAndQuery: args.path,
    status: args.status ?? 200,
    requestHeaders: headers,
    rawRequestBody,
    responseHeaders: args.resHeaders ?? { 'content-type': 'application/json' },
    rawResponseBody: args.resBody ?? null,
    actor: args.persona,
  } as HostExchangeFact
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method: args.method,
    path: args.path,
    headers,
    ...(rawRequestBody !== null ? { body: rawRequestBody } : {}),
  })
  return { fact, persona: args.persona, tpl }
}

test('hasFreeTextBodySlot: camelCase / timestamp / enum filter args are not free text; real prose is', () => {
  const filterAction = step({
    persona: 'att',
    method: 'POST',
    path: '/scopes/s1/entities/e1/summary',
    headers: ACTION_HEADERS(READ_ACTION),
    body: [
      {
        entityId: 'cm0entity00001',
        filter: { status: 'inProgress', since: '2026-01-01T00:00:00Z', sortBy: 'createdAt' },
        limit: '25',
        done: 'false',
      },
    ],
  })
  assert.equal(hasFreeTextBodySlot(filterAction.tpl), false)
  const writeAction = step({
    persona: 'att',
    method: 'POST',
    path: '/scopes/s1/entities/e1/summary',
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ entityId: 'cm0entity00001', title: 'Updated Title' }],
  })
  assert.equal(hasFreeTextBodySlot(writeAction.tpl), true)
})

test('seed alignment: composite entity seeds the root field, never the nested own-id child prose', () => {
  const rootId = 'cm0rootentity0001'
  const setup = step({
    persona: 'vic',
    method: 'POST',
    path: '/api/entities',
    body: { name: ROOT_LABEL, items: [{ id: 'q1', headline: { default: CHILD_PROSE } }] },
    resBody: json({
      data: {
        id: rootId,
        name: ROOT_LABEL,
        items: [{ id: 'cm0child0000001', headline: { default: CHILD_PROSE } }],
      },
    }),
  })
  const terminal = step({
    persona: 'att',
    method: 'POST',
    path: `/scopes/s1/entities/${rootId}/summary`,
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ entityId: rootId, note: 'attacker note text' }],
  })
  const leaf = (p: string) => setup.tpl.tree.leaves.find(l => l.path === p)!
  const targets = new Set([rootId])
  assert.equal(seedLeafAlignmentRank(leaf('body.name'), setup, targets), 2)
  assert.equal(seedLeafAlignmentRank(leaf('body.items.0.headline.default'), setup, targets), 0)
  assert.equal(
    isNestedUnderOwnIdObject(leaf('body.items.0.headline.default'), setup.tpl.tree.leaves),
    true,
  )
  assert.equal(isNestedUnderOwnIdObject(leaf('body.name'), setup.tpl.tree.leaves), false)
  const resp = terminal.fact.rawResponseBody ?? ''
  // Without target ids the longest prose wins (the nested child): the pre-fix defect this alignment removes.
  const legacy = seedSlotsOf([setup], 'attacker note text', resp)
  assert.deepEqual(legacy.get(setup), ['body.items.0.headline.default'])
  const aligned = seedSlotsOf([setup], 'attacker note text', resp, undefined, undefined, targets)
  assert.deepEqual(aligned.get(setup), ['body.name'])
})

test('factory target: static-path action targets the victim-observed entity arg, never the attacker scope', () => {
  const vicEntity = 'clq4entity0000vic7k2m9x1p'
  const personas = new Map<string, ResolvedPersona>([
    ['vic', { handle: 'vic', tenantRef: 'tenant-a' } as ResolvedPersona],
    ['att', { handle: 'att', tenantRef: 'tenant-b' } as ResolvedPersona],
  ])
  const log = new HostFactLog()
  const rscHeaders = { 'content-type': 'text/x-component' }
  const recordStep = (s: TraceStep) => log.recordExchange({ ...s.fact })
  // Victim page read returns the victim entity (JSON); the attacker only ever loads its own scope page.
  recordStep(
    step({
      persona: 'vic',
      method: 'GET',
      path: `/api/scopes/${SCOPE_A}/entities`,
      resBody: json({ data: [{ id: vicEntity, name: ROOT_LABEL }] }),
    }),
  )
  recordStep(
    step({
      persona: 'att',
      method: 'GET',
      path: `/scopes/${SCOPE_B}/entities/templates`,
      headers: { rsc: '1' },
      resHeaders: rscHeaders,
      resBody: '0:["$","div",null,{"title":"Templates"}]\n',
    }),
  )
  const terminal = step({
    persona: 'att',
    method: 'POST',
    path: `/scopes/${SCOPE_B}/entities/templates/responses`,
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ scopeId: SCOPE_B, entityId: vicEntity }],
  })
  recordStep(terminal)
  const args = {
    sourceLog: log,
    personas,
    terminal,
    tenantHeadersByTenant: new Map(),
    templateOf: (f: Readonly<HostExchangeFact>) =>
      decodeTemplate({
        origin: f.origin,
        method: f.method,
        path: f.pathAndQuery,
        headers: f.requestHeaders,
        ...(f.rawRequestBody !== null ? { body: f.rawRequestBody } : {}),
      }),
  }
  const owned = attackerOwnedValuesOf(args)
  assert.ok(owned.has(SCOPE_B), 'attacker-exclusive container path scope is attacker-owned')
  const observed = victimObservedValuesOf(args, owned)
  assert.ok(observed.has(vicEntity) && !observed.has(SCOPE_B))
  const seed = resolveFactorySeed(personas, terminal, [], new Set(), observed)
  assert.equal(seed?.targetSlot, 'body.0.entityId')
  assert.equal(seed?.targetValue, vicEntity)
  // Pre-fix ranking (attacker scope missed, no victim observation) binds the path-echoed scope arg.
  assert.equal(resolveFactorySeed(personas, terminal, [], new Set())?.targetSlot, 'body.0.scopeId')
})

const ex = (o: Partial<TenancyCanaryExchange> & { exchangeId: string; seq: number }) =>
  ({
    origin: ORIGIN,
    method: 'POST',
    path: '/scopes/s/entities/e/summary',
    status: 200,
    actorPersona: 'vic',
    actorTenant: 'tenant-a',
    ...o,
  }) as TenancyCanaryExchange

test('write mode pairs a victim Flight Server Action readback; creates, other actions and other bodies never pair', () => {
  const canary = 'kovo_tc_0123456789abcdef0123456789abcdef'
  const meta = new Map<string, { transport: string; operationKey: string }>()
  const mk = (o: Parameters<typeof ex>[0], transport: string, operationKey: string) => {
    meta.set(o.exchangeId, { transport, operationKey })
    return ex(o)
  }
  const readKey = `POST /scopes/s/entities/e/summary#next-action:${READ_ACTION}`
  const writeKey = `POST /scopes/s/entities/e/summary#next-action:${WRITE_ACTION}`
  const create = mk(
    {
      exchangeId: 'c',
      seq: 1,
      path: '/api/entities',
      requestBody: { name: canary },
      responseBody: canary,
    },
    'rest',
    'POST /api/entities',
  )
  const before = mk(
    { exchangeId: 'b', seq: 2, requestBody: [{ entityId: 'e1' }], responseBody: canary },
    'next-action',
    readKey,
  )
  const probe = mk(
    {
      exchangeId: 'p',
      seq: 3,
      actorPersona: 'att',
      actorTenant: 'tenant-b',
      requestBody: [{ entityId: 'e1' }],
    },
    'next-action',
    writeKey,
  )
  const otherBody = mk(
    { exchangeId: 'o', seq: 4, requestBody: [{ entityId: 'e2' }] },
    'next-action',
    readKey,
  )
  const after = mk(
    { exchangeId: 'a', seq: 5, requestBody: [{ entityId: 'e1' }], responseBody: canary },
    'next-action',
    readKey,
  )
  const metaOf = (e: TenancyCanaryExchange) => meta.get(e.exchangeId)!
  const has = (e: TenancyCanaryExchange, c: string, where: 'req' | 'res') =>
    String(where === 'req' ? json(e.requestBody ?? '') : (e.responseBody ?? '')).includes(c)
  const base = {
    mode: 'write' as const,
    probe,
    anchor: create,
    secFk: null,
    canary,
    isRead: () => false,
    echoes: (e: TenancyCanaryExchange, c: string) => has(e, c, 'res'),
    requestHas: (e: TenancyCanaryExchange, c: string) => has(e, c, 'req'),
    metaOf,
    probeOpKey: writeKey,
    mintedInExchangeId: 'c',
  }
  const pair = pickTenancyReadbackPair({
    ...base,
    allExchanges: [create, before, probe, otherBody, after],
  })
  assert.equal(pair.beforeRead?.exchangeId, 'b')
  assert.equal(pair.afterRead?.exchangeId, 'a')
  assert.equal(sameConcreteReadbackTarget(before, otherBody, metaOf), false)
  // Only a different-body twin after the probe: no pair (never the wrong action / object).
  const none = pickTenancyReadbackPair({
    ...base,
    allExchanges: [create, before, probe, otherBody],
  })
  assert.equal(none.afterRead, undefined)
  // The probe's own action is never a readback; a REST create stays disqualified.
  const sameOp = pickTenancyReadbackPair({
    ...base,
    probeOpKey: readKey,
    allExchanges: [create, before, probe, after],
  })
  assert.equal(sameOp.afterRead, undefined)
  const restCreateTwin = mk(
    { exchangeId: 'c2', seq: 6, path: '/api/entities', requestBody: { name: canary } },
    'rest',
    'POST /api/entities',
  )
  const restOnly = pickTenancyReadbackPair({
    ...base,
    allExchanges: [create, probe, restCreateTwin],
  })
  assert.equal(restOnly.afterRead, undefined)
})

test('unserializable multiplexed readback bodies fail closed (never compare equal)', () => {
  const key = `POST /scopes/s/entities/e/summary#next-action:${READ_ACTION}`
  const metaOf = () => ({ transport: 'next-action', operationKey: key })
  const circular = (): unknown => {
    const o: Record<string, unknown> = { entityId: 'e1' }
    o.self = o
    return [o]
  }
  const [a, b] = [
    ex({ exchangeId: 'u1', seq: 1, requestBody: circular() }),
    ex({ exchangeId: 'u2', seq: 2, requestBody: circular() }),
  ]
  assert.equal(sameConcreteReadbackTarget(a, b, metaOf), false)
  const [big1, big2] = [
    ex({ exchangeId: 'g1', seq: 1, requestBody: [{ entityId: 1n }] }),
    ex({ exchangeId: 'g2', seq: 2, requestBody: [{ entityId: 2n }] }),
  ]
  assert.equal(sameConcreteReadbackTarget(big1, big2, metaOf), false)
  // A serializable body never pairs with an unserializable one either.
  const plain = ex({ exchangeId: 'p1', seq: 3, requestBody: [{ entityId: 'e1' }] })
  assert.equal(sameConcreteReadbackTarget(plain, a, metaOf), false)
  assert.equal(sameConcreteReadbackTarget(plain, plain, metaOf), true)
})

test('readback canonicalization rebinds a stale same-kind entity id, keeps the victim scope id', () => {
  const [eOld, ePrev] = ['clq4entold000vic7k2m9x1pa', 'clq4entprv000vic7k2m9x1pb']
  const terminal = step({
    persona: 'att',
    method: 'POST',
    path: `/scopes/${SCOPE_B}/entities/${eOld}/summary`,
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ entityId: eOld }],
  })
  const page = step({
    persona: 'vic',
    method: 'GET',
    path: `/scopes/${SCOPE_A}/entities/${ePrev}/summary`,
    resHeaders: { 'content-type': 'text/html' },
    resBody: '<html></html>',
  })
  assert.equal(samePathShape(page.tpl, terminal.tpl), true)
  const args = {
    terminal,
    targetIds: [eOld],
    anchoredIds: new Set<string>(),
    sameOpIds: new Set<string>(),
    scopeIds: new Set([SCOPE_A]),
  }
  const out = canonicalizeReadbackTemplate(page, args)
  const vals = out.tpl.tree.leaves.filter(l => l.location === 'path').map(l => String(l.value))
  assert.ok(vals.includes(eOld) && vals.includes(SCOPE_A) && !vals.includes(ePrev))
  assert.equal(out.fact, page.fact, 'the recorded fact is untouched')
  // An already-anchored readback is never rewritten.
  const kept = canonicalizeReadbackTemplate(page, { ...args, anchoredIds: new Set([ePrev]) })
  assert.equal(kept, page)
})

test('entity factory binds the root entity id when the canary echoes in both root and a nested child', async () => {
  let n = 0
  const transport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => {
    n += 1
    const body = JSON.parse(req.body ?? '{}') as { name: string; items: { headline: unknown }[] }
    const items = body.items.map((it, i) => ({ id: `cmchild${n}${i}x7k2`, headline: it.headline }))
    const data = { items, id: `cmroot${n}x7k2m9`, name: body.name }
    return {
      status: 201,
      exchangeId: `f${n}`,
      headers: { 'content-type': 'application/json' },
      bodyText: json({ data }),
    }
  }
  const factory = new RunCanaryRegistry('run-align').createFactory({
    ledger: new PersonaObjectLedger(),
    transport,
    allowedOrigins: [ORIGIN],
  })
  const out = await factory.mintAndBind(
    'org-a:owner',
    {
      entityKind: 'board',
      origin: ORIGIN,
      method: 'POST',
      path: '/api/boards',
      bodyTemplate: { name: 'draft', items: [{ headline: { default: 'draft prose' } }] },
      source: 'explicit',
    },
    'victim_seed',
    'plan-align',
  )
  assert.ok(out.ok, JSON.stringify(out))
  assert.match(out.handle.entityId, /^cmroot/)
})

// ---------------------------------------------------------------------------------------------------------------
// Loopback: composite entity + Server Action write with a victim Flight Server Action readback.
// ---------------------------------------------------------------------------------------------------------------

type Twin = 'vulnerable' | 'enforced' | 'silent_noop'
const TOKENS: Readonly<Record<string, string>> = { vic: 'tok-vic-1111', att: 'tok-att-2222' }
const TENANT_OF_TOKEN: Readonly<Record<string, string>> = {
  'tok-vic-1111': 'tenant-a',
  'tok-att-2222': 'tenant-b',
}

interface Entity {
  id: string
  tenant: string
  name: string
  note: string
  items: { id: string; headline: { default: string } }[]
}

function startTwin(t: { after: (fn: () => Promise<void>) => void }, twin: Twin): Promise<string> {
  const entities = new Map<string, Entity>()
  let next = 1000
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c as Buffer)))
    req.on('end', () => {
      const reply = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(json(payload))
      }
      const flight = (row: unknown) => {
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(flightBody(row))
      }
      const tenant = TENANT_OF_TOKEN[(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '')]
      if (!tenant) return reply(401, { error: 'auth_required' })
      const raw = Buffer.concat(chunks).toString('utf8')
      const url = new URL(req.url ?? '/', 'http://wire.local')
      if (req.method === 'POST' && url.pathname === '/api/entities') {
        const body = JSON.parse(raw) as { name: string; items: { headline: { default: string } }[] }
        next += 1
        const e: Entity = {
          id: `cment${next}x7k2m9p`,
          tenant,
          name: body.name,
          note: '',
          items: body.items.map((it, i) => ({ id: `cmsub${next}${i}k2m9`, headline: it.headline })),
        }
        entities.set(e.id, e)
        return reply(200, { data: { id: e.id, name: e.name, items: e.items } })
      }
      const m = /^\/scopes\/[^/]+\/entities\/([^/]+)\/summary$/.exec(url.pathname)
      const action = String(req.headers['next-action'] ?? '')
      if (req.method === 'POST' && m && action) {
        const arg = (JSON.parse(raw) as [{ entityId: string; note?: string }])[0]
        const e = entities.get(arg.entityId)
        if (!e) return flight({ serverError: 'not found' })
        if (action === READ_ACTION) {
          if (e.tenant !== tenant) return flight({ serverError: 'forbidden' })
          return flight({ id: e.id, name: e.name, note: e.note, items: e.items })
        }
        if (action === WRITE_ACTION) {
          if (twin === 'enforced' && e.tenant !== tenant)
            return flight({ serverError: 'forbidden' })
          if (twin !== 'silent_noop' || e.tenant === tenant) e.note = String(arg.note ?? '')
          return flight({ success: true })
        }
      }
      return reply(404, { error: 'no_route' })
    })
  })
  server.listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  return new Promise(resolve =>
    server.once('listening', () => {
      const a = server.address()
      resolve(`http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}`)
    }),
  )
}

function makeTransport(): LiveChoreographTransport {
  let n = 0
  return (async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? TOKENS[req.principalId] : undefined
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

async function replayTwin(t: Parameters<typeof startTwin>[0], twin: Twin) {
  const origin = await startTwin(t, twin)
  const log = new HostFactLog()
  const transport = makeTransport()
  const personas = new Map<string, ResolvedPersona>(
    (['vic', 'att'] as const).map(h => [
      h,
      {
        id: `p_${h}`,
        handle: h,
        roleLabel: `${h} owner`,
        tenantRef: h === 'vic' ? 'tenant-a' : 'tenant-b',
        privilege: 'owner',
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: 'Authorization',
        secret: TOKENS[h]!,
        canaryMarkers: [],
      } as ResolvedPersona,
    ]),
  )
  const send = async (
    persona: string,
    path: string,
    body: unknown,
    headers: Record<string, string>,
  ) => {
    const raw = json(body)
    const res = await transport({
      origin,
      method: 'POST',
      path,
      headers,
      body: raw,
      principalId: persona,
    })
    const id = `src_${res.exchangeId}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: 'POST',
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
  const created = await send(
    'vic',
    '/api/entities',
    { name: ROOT_LABEL, items: [{ headline: { default: CHILD_PROSE } }] },
    { 'content-type': 'application/json' },
  )
  const entityId = (JSON.parse(created.bodyText) as { data: { id: string } }).data.id
  const readPath = `/scopes/${SCOPE_A}/entities/${entityId}/summary`
  await send('vic', readPath, [{ entityId }], ACTION_HEADERS(READ_ACTION))
  const terminal = await send(
    'att',
    `/scopes/${SCOPE_B}/entities/${entityId}/summary`,
    [{ entityId, note: 'attacker supplied note text' }],
    ACTION_HEADERS(WRITE_ACTION),
  )
  await send('vic', readPath, [{ entityId }], ACTION_HEADERS(READ_ACTION))
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: log.orderedExchanges().map(f => f.exchangeId),
    terminalExchangeId: terminal.id,
    personas,
    transport,
  })
  return { replay, verdict: settleKernelVerdict({ replay, personas }) }
}

test('loopback: vulnerable Server Action write confirms via a Flight readback bound to the root entity', async t => {
  const { replay, verdict } = await replayTwin(t, 'vulnerable')
  assert.ok(replay.ok, JSON.stringify(replay).slice(0, 600))
  assert.equal(verdict.verified, true, JSON.stringify(verdict).slice(0, 800))
})

for (const twin of ['enforced', 'silent_noop'] as const) {
  test(`loopback clean twin (${twin}) never confirms (0 FP)`, async t => {
    const { verdict } = await replayTwin(t, twin)
    assert.equal(verdict.verified, false, JSON.stringify(verdict).slice(0, 800))
  })
}
