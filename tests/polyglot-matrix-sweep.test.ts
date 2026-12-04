// Polyglot matrix sweep: GraphQL (code-first `#gql:` / `#<opName>` route suffixes, no SDL), tRPC SuperJSON `<router>Id`
// inputs and REST secondary-FK collection writes must each confirm through the untouched kernel on a vulnerable twin
// and stay at 0 FP on the clean twin. Every scenario drives the shared `runOption7MatrixSweepPipeline` end to end.
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { runOption7MatrixSweepPipeline } from '../src/server/engine/matrix-sweep-confirm.ts'
import { MAX_SUFFIX_GRAPHQL_OPERATIONS, deriveSuffixGraphqlOperations, parseGraphqlOperationSuffix, withSuffixGraphqlOperations } from '../src/server/engine/matrix-sweep-graphql-ops.ts'
import { buildMatrixSweepPlan, personasFromGridPrincipals } from '../src/server/engine/matrix-sweep.ts'
import type { MatrixSweepHttpRequest, MatrixSweepHttpResponse, MatrixSweepTransport } from '../src/server/engine/matrix-sweep.ts'
import { PersonaObjectLedger, type PersonaObjectEntry } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', role: 'owner', tenantId: 'org-a', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_a_member', role: 'member', tenantId: 'org-a', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', role: 'owner', tenantId: 'org-b', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'anon', role: 'anon', tenantId: 'public', privilegeTier: 'anon', authState: 'unverified', multiTenant: false },
]
type Actor = { readonly id: string; readonly tenant: string; readonly anon: boolean }
type Handler = (req: IncomingMessage, res: ServerResponse, actor: Actor, url: URL, body: string) => void
interface SweepRun { readonly confirmed: Array<{ oracleId: string; vulnClass: string; method: string; path: string }>; readonly sent: readonly string[]; readonly slotsPlanned: number; readonly anomalies: number }

const route = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: ['cookie'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const sendJson = (res: ServerResponse, status: number, body: unknown): void => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)) }
function actorOf(req: IncomingMessage): Actor {
  const p = String(req.headers['x-test-principal'] ?? 'anon')
  if (p === 'org_a_owner' || p === 'org_a_member') return { id: p, tenant: 'org-a', anon: false }
  if (p === 'org_b_owner') return { id: p, tenant: 'org-b', anon: false }
  return { id: 'anon', tenant: 'public', anon: true }
}
/** WorldSeed victim/attacker objects the sweep substitutes into GraphQL `variables`, tRPC `input.json` and FK fields. */
function seededLedger(entries: ReadonlyArray<Pick<PersonaObjectEntry, 'resourceId' | 'entityKind' | 'ownerPersona' | 'tenant'> & { fieldName?: string }>): PersonaObjectLedger {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  for (const e of entries) ledger.record({ ...e, role: 'owner', fieldName: e.fieldName ?? 'id', mintSource: 'resource_harvest' })
  return ledger
}

async function runSweep(handler: Handler, routesFor: (origin: string) => GridRoute[], ledger: PersonaObjectLedger): Promise<SweepRun> {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []; for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c))
    try { handler(req, res, actorOf(req), new URL(req.url ?? '/', 'http://127.0.0.1'), Buffer.concat(chunks).toString('utf8')) } catch { sendJson(res, 400, { error: 'bad_request' }) }
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`, sent: string[] = []
  let n = 0
  const transport: MatrixSweepTransport = async (req: MatrixSweepHttpRequest): Promise<MatrixSweepHttpResponse> => {
    sent.push(`${req.principalId ?? 'anon'} ${req.method} ${req.path}${req.body ? ` ${req.body}` : ''}`)
    const resp = await fetch(`${origin}${req.path}`, { method: req.method, headers: { ...req.headers, 'x-test-principal': req.principalId ?? 'anon' }, ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}) })
    const headers: Record<string, string> = {}; resp.headers.forEach((v, k) => { headers[k] = v })
    return { status: resp.status, exchangeId: `ex_${++n}`, headers, bodyText: await resp.text() }
  }
  try {
    const confirmed: SweepRun['confirmed'] = []
    const { result } = await runOption7MatrixSweepPipeline({
      allowedOrigins: [origin], routes: routesFor(origin), principals: PRINCIPALS, transport, wireCatalog: new WireTemplateCatalog(), personaLedger: ledger,
      onConfirmed: o => { confirmed.push({ oracleId: o.oracleId, vulnClass: o.vulnClass, method: o.method, path: o.path }) },
    })
    return { confirmed, sent, slotsPlanned: result.slotsPlanned, anomalies: result.anomaliesFound }
  } finally { await new Promise<void>(r => server.close(() => r())) }
}

// (a) Code-first GraphQL (NestJS-style): operations only reach the sweep as `#gql:<kind>:<field>` / `#<opName>` route suffixes.
function graphqlApp(vulnerable: boolean): { handler: Handler; deletedTfa: string[] } {
  const companies = new Map<string, { id: string; name: string; workspaceId: string }>([
    ['3f1c2a9e-0b7d-4c55-9a51-a1a1a1a1a1a1', { id: '3f1c2a9e-0b7d-4c55-9a51-a1a1a1a1a1a1', name: 'Alpha Confidential Account', workspaceId: 'org-a' }],
    ['7b2d4e6f-1c3a-4d8e-8f90-b2b2b2b2b2b2', { id: '7b2d4e6f-1c3a-4d8e-8f90-b2b2b2b2b2b2', name: 'Beta Account', workspaceId: 'org-b' }],
  ])
  const tfa = new Map<string, string>([['9c8b7a65-4321-4fed-8cba-c3c3c3c3c3c3', 'org-a'], ['5a4b3c2d-1e0f-4a9b-8c7d-d4d4d4d4d4d4', 'org-b']])
  const deletedTfa: string[] = []
  let seq = 0
  const handler: Handler = (req, res, actor, url, raw) => {
    if (req.method !== 'POST' || (url.pathname !== '/graphql' && url.pathname !== '/metadata')) return sendJson(res, 404, { error: 'not_found' })
    if (actor.anon) return sendJson(res, 200, { data: null, errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }] })
    const body = JSON.parse(raw) as { query?: string; variables?: Record<string, unknown> }, q = String(body.query ?? '')
    const forbidden = (field: string): void => sendJson(res, 200, { data: { [field]: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] })
    if (url.pathname === '/metadata') {
      if (!/\bdeleteTwoFactorAuthenticationMethod\s*\(/.test(q)) return sendJson(res, 200, { errors: [{ message: 'Unknown operation' }] })
      const id = String(body.variables?.twoFactorAuthenticationMethodId ?? body.variables?.id ?? ''), owner = tfa.get(id)
      if (!owner) return forbidden('deleteTwoFactorAuthenticationMethod')
      if (!vulnerable && owner !== actor.tenant) return forbidden('deleteTwoFactorAuthenticationMethod')
      tfa.delete(id); deletedTfa.push(`${actor.id}:${id}`)
      return sendJson(res, 200, { data: { deleteTwoFactorAuthenticationMethod: { success: true } } })
    }
    const create = /\bcreateCompany\s*\(\s*(?:data|input)\s*:\s*\{\s*name\s*:\s*"([^"]+)"/.exec(q)
    if (create) {
      const rec = { id: `0000c0de-0000-4000-8000-${String(++seq).padStart(12, '0')}`, name: create[1]!, workspaceId: actor.tenant }
      companies.set(rec.id, rec); return sendJson(res, 200, { data: { createCompany: { id: rec.id, name: rec.name } } })
    }
    if (/\bcompanies\b/.test(q)) return sendJson(res, 200, { data: { companies: [...companies.values()].filter(c => c.workspaceId === actor.tenant) } })
    if (/\bcompany\s*\(/.test(q)) {
      const c = companies.get(String(body.variables?.id ?? ''))
      if (!c) return sendJson(res, 200, { data: { company: null }, errors: [{ message: 'Not found', extensions: { code: 'NOT_FOUND' } }] })
      if (!vulnerable && c.workspaceId !== actor.tenant) return forbidden('company')
      return sendJson(res, 200, { data: { company: c } })
    }
    return sendJson(res, 200, { errors: [{ message: 'Unknown operation' }] })
  }
  return { handler, deletedTfa }
}
const graphqlRoutes = (o: string): GridRoute[] => [
  route(o, 'POST', '/graphql#gql:query:company'), route(o, 'POST', '/graphql#gql:query:companies'),
  route(o, 'POST', '/graphql#gql:mutation:createCompany'), route(o, 'POST', '/metadata#deleteTwoFactorAuthenticationMethod'),
]
const graphqlLedger = (): PersonaObjectLedger => seededLedger([
  { resourceId: '3f1c2a9e-0b7d-4c55-9a51-a1a1a1a1a1a1', entityKind: 'company', ownerPersona: 'org_a_owner', tenant: 'org-a' },
  { resourceId: '7b2d4e6f-1c3a-4d8e-8f90-b2b2b2b2b2b2', entityKind: 'company', ownerPersona: 'org_b_owner', tenant: 'org-b' },
  { resourceId: '9c8b7a65-4321-4fed-8cba-c3c3c3c3c3c3', entityKind: 'twoFactorAuthenticationMethod', ownerPersona: 'org_a_owner', tenant: 'org-a' },
])

// (b) tRPC SuperJSON by-id read keyed by `<router>Id` (`envelope.get` takes `{ envelopeId }`).
function trpcApp(vulnerable: boolean): Handler {
  const envelopes = new Map<string, { id: string; title: string; teamId: string }>([
    ['envelope_qx7k2m9a', { id: 'envelope_qx7k2m9a', title: 'Alpha NDA Draft', teamId: 'org-a' }],
    ['envelope_zp4w8n3c', { id: 'envelope_zp4w8n3c', title: 'Beta Contract', teamId: 'org-b' }],
  ])
  const err = (res: ServerResponse, status: number, code: string): void => sendJson(res, status, { error: { json: { message: code, code: -32000, data: { code, httpStatus: status } } } })
  return (req, res, actor, url) => {
    if (actor.anon) return err(res, 401, 'UNAUTHORIZED')
    if (req.method === 'GET' && url.pathname === '/api/trpc/envelope.find') {
      const data = [...envelopes.values()].filter(e => e.teamId === actor.tenant) // paginated `find` envelope, as served by the real procedure
      return sendJson(res, 200, { result: { data: { json: { data, count: data.length, currentPage: 1, perPage: 10, totalPages: 1 } } } })
    }
    if (req.method === 'GET' && url.pathname === '/api/trpc/envelope.get') {
      const input = JSON.parse(url.searchParams.get('input') ?? '{}') as { json?: { envelopeId?: unknown } }
      const id = input.json?.envelopeId
      if (typeof id !== 'string') return err(res, 400, 'BAD_REQUEST')
      const env = envelopes.get(id)
      if (!env) return err(res, 404, 'NOT_FOUND')
      if (!vulnerable && env.teamId !== actor.tenant) return err(res, 404, 'NOT_FOUND')
      return sendJson(res, 200, { result: { data: { json: env } } })
    }
    return err(res, 404, 'NOT_FOUND')
  }
}
const trpcRoutes = (o: string): GridRoute[] => [route(o, 'GET', '/api/trpc/envelope.get'), route(o, 'GET', '/api/trpc/envelope.find')]
const trpcLedger = (): PersonaObjectLedger => seededLedger([
  { resourceId: 'envelope_qx7k2m9a', entityKind: 'envelope', ownerPersona: 'org_a_owner', tenant: 'org-a' },
  { resourceId: 'envelope_zp4w8n3c', entityKind: 'envelope', ownerPersona: 'org_b_owner', tenant: 'org-b' },
])

// (c) REST collection create with a secondary FK (`team_id`) + victim list readback (`GET /tasks`).
function secondaryFkApp(vulnerable: boolean): Handler {
  const teams = new Map<string, string>([['team_a_51c0', 'org-a'], ['team_b_83f2', 'org-b']])
  const tasks: Array<{ id: string; title: string; team_id: string }> = [{ id: 'task_a_0001', title: 'Alpha kickoff', team_id: 'team_a_51c0' }]
  let seq = 1
  return (req, res, actor, url, raw) => {
    if (actor.anon) return sendJson(res, 401, { error: 'unauthorized' })
    if (url.pathname === '/teams' && req.method === 'GET') return sendJson(res, 200, [...teams].filter(([, t]) => t === actor.tenant).map(([id]) => ({ id, name: `Team ${id.slice(5, 6).toUpperCase()}` })))
    if (url.pathname !== '/tasks') return sendJson(res, 404, { error: 'not_found' })
    if (req.method === 'GET') return sendJson(res, 200, tasks.filter(t => teams.get(t.team_id) === actor.tenant))
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' })
    const body = JSON.parse(raw) as { title?: unknown; team_id?: unknown }
    if (typeof body.team_id !== 'string' || !teams.has(body.team_id)) return sendJson(res, 422, { error: 'team_id required' })
    if (!vulnerable && teams.get(body.team_id) !== actor.tenant) return sendJson(res, 403, { error: 'forbidden' })
    const t = { id: `task_${String(++seq).padStart(4, '0')}`, title: String(body.title ?? 'untitled'), team_id: body.team_id }
    tasks.push(t); return sendJson(res, 201, t)
  }
}
const secondaryFkRoutes = (o: string): GridRoute[] => [route(o, 'GET', '/tasks'), route(o, 'POST', '/tasks'), route(o, 'GET', '/teams')]
const secondaryFkLedger = (): PersonaObjectLedger => seededLedger([
  { resourceId: 'team_a_51c0', entityKind: 'team', ownerPersona: 'org_a_owner', tenant: 'org-a' },
  { resourceId: 'team_b_83f2', entityKind: 'team', ownerPersona: 'org_b_owner', tenant: 'org-b' },
])

const VICTIM_TFA = '9c8b7a65-4321-4fed-8cba-c3c3c3c3c3c3'
const SCENARIOS = [
  {
    name: 'GraphQL code-first BOLA (POST /graphql#company, /metadata#deleteTwoFactorAuthenticationMethod)', app: (v: boolean) => graphqlApp(v).handler,
    routes: graphqlRoutes, ledger: graphqlLedger, expect: { method: 'POST', path: '/graphql', vulnClass: 'cross_tenant_data_access' },
    wire: (sent: readonly string[]): void => {
      assert.equal(sent.some(l => l.split(' ')[2]?.includes('#')), false, 'operation suffixes must never reach the wire')
      // The metadata-endpoint op is swept on `/metadata` (not `/graphql`) with the WorldSeed victim id in GraphQL `variables`.
      const meta = sent.filter(l => / POST \/metadata \{/.test(l) && l.includes('deleteTwoFactorAuthenticationMethod'))
      assert.ok(meta.some(l => l.startsWith('org_a_member ') && l.includes(`"variables":{"id":"${VICTIM_TFA}"}`)), 'member-arm metadata mutation carries the victim id')
      assert.ok(meta.some(l => l.startsWith('anon ')), 'anon control arm swept')
    },
  },
  {
    name: 'tRPC SuperJSON BOLA (GET /api/trpc/envelope.get { envelopeId })', app: trpcApp, routes: trpcRoutes, ledger: trpcLedger,
    expect: { method: 'GET', path: '/api/trpc/envelope.get', vulnClass: 'cross_tenant_data_access' },
    wire: (sent: readonly string[]): void => {
      const probes = sent.filter(l => l.startsWith('org_b_owner GET /api/trpc/envelope.get?')).map(l => decodeURIComponent(l.split('input=')[1] ?? ''))
      assert.ok(probes.some(p => p.includes('"envelopeId":"envelope_qx7k2m9a"')), 'SuperJSON input carries the <router>Id key with the victim id')
      assert.equal(sent.some(l => /envelope\.find\?input=[^ ]*envelope_/.test(decodeURIComponent(l))), false, 'bare `find` is a list procedure, never a by-id probe')
    },
  },
  {
    name: 'secondary-FK cross-tenant write (POST /tasks team_id + GET /tasks)', app: secondaryFkApp, routes: secondaryFkRoutes, ledger: secondaryFkLedger,
    expect: { method: 'POST', path: '/tasks', vulnClass: 'cross_tenant_write' },
    wire: (sent: readonly string[]): void => {
      assert.ok(sent.filter(l => l.startsWith('org_a_owner GET /tasks?team_id=team_a_51c0')).length >= 2, 'victim FK-scoped before/after readback pair')
      assert.ok(sent.some(l => l.startsWith('anon POST /tasks ')), 'anon denied control arm')
    },
  },
] as const

test('polyglot matrix sweep: 3/3 vulnerable twins confirm through the kernel, 0/3 clean twins FP', async t => {
  const tally = { tp: 0, fp: 0 }
  for (const s of SCENARIOS) {
    const vuln = await runSweep(s.app(true), s.routes, s.ledger())
    const hit = vuln.confirmed.find(c => c.oracleId === 'tenancy_canary' && c.method === s.expect.method && (c.path.split('?')[0] ?? '') === s.expect.path && c.vulnClass === s.expect.vulnClass)
    if (hit) tally.tp += 1
    else t.diagnostic(`[${s.name}] slots=${vuln.slotsPlanned} anomalies=${vuln.anomalies} confirmed=${JSON.stringify(vuln.confirmed)} sent=${vuln.sent.map(l => l.split(' ').slice(0, 3).join(' ')).join(' | ')}`)
    s.wire(vuln.sent)
    const clean = await runSweep(s.app(false), s.routes, s.ledger())
    if (clean.confirmed.length > 0) t.diagnostic(`[${s.name}] clean-twin FP: ${JSON.stringify(clean.confirmed)}`)
    tally.fp += clean.confirmed.length
  }
  assert.deepEqual(tally, { tp: 3, fp: 0 })
})

test('code-first GraphQL suffix parsing: `#gql:<kind>:<fields>` + bare `#<opName>` on GraphQL transports only', () => {
  assert.deepEqual(parseGraphqlOperationSuffix('/graphql#gql:query:company,companies'), { transportPath: '/graphql', ops: [{ type: 'Query', field: 'company' }, { type: 'Query', field: 'companies' }] })
  assert.deepEqual(parseGraphqlOperationSuffix('/metadata#deleteTwoFactorAuthenticationMethod'), { transportPath: '/metadata', ops: [{ type: 'Mutation', field: 'deleteTwoFactorAuthenticationMethod' }] })
  assert.deepEqual(parseGraphqlOperationSuffix('/api/graphql#currentWorkspace')?.ops, [{ type: 'Query', field: 'currentWorkspace' }])
  assert.deepEqual(parseGraphqlOperationSuffix('/graphql#settings')?.ops, [{ type: 'Query', field: 'settings' }], 'a verb prefix must end at a word boundary')
  for (const raw of ['/settings#next-action:abc', '/api/items#anchor', '/graphql#gql:subscription:onX', '/graphql#__schema', '/graphql#', '/graphql', '#gql:query:x', '/graphql#gql:query:bad-name'])
    assert.equal(parseGraphqlOperationSuffix(raw), null, raw)
})

test('withSuffixGraphqlOperations: SDL wins dedup, routes collapse to one transport row, lead hints count, idempotent + bounded', () => {
  const o = 'http://127.0.0.1:9'
  const routes = [route(o, 'POST', '/graphql#gql:query:company'), route(o, 'POST', '/graphql#gql:mutation:createCompany'), route(o, 'POST', '/metadata#deleteFoo'), route(o, 'GET', '/api/items')]
  const leads = [{ routeHint: 'POST /metadata#gql:mutation:updateWorkspaceMember' }] as unknown as NonNullable<Parameters<typeof withSuffixGraphqlOperations>[0]['policyLeads']>
  const sdl = [{ type: 'Query' as const, field: 'company', file: 'schema.graphql', line: 7 }]
  const once = withSuffixGraphqlOperations({ routes, sdlOperations: sdl, policyLeads: leads })
  assert.deepEqual(once.routes!.map(r => `${r.method} ${r.pathTemplate}`), ['POST /graphql', 'POST /metadata', 'GET /api/items'])
  assert.deepEqual(once.sdlOperations!.map(op => `${op.type}:${op.field}@${op.file}`), ['Query:company@schema.graphql', 'Mutation:createCompany@/graphql', 'Mutation:deleteFoo@/metadata', 'Mutation:updateWorkspaceMember@/metadata'])
  const twice = withSuffixGraphqlOperations(once)
  assert.equal(twice, once, 'second pass is a no-op (every sweep stage may wrap its own deps)')
  const plain = { routes: [route(o, 'GET', '/api/items')] }
  assert.equal(withSuffixGraphqlOperations(plain), plain, 'REST-only deps pass through untouched')
  const huge = Array.from({ length: MAX_SUFFIX_GRAPHQL_OPERATIONS + 40 }, (_, i) => route(o, 'POST', `/graphql#gql:query:field${i}`))
  assert.equal(deriveSuffixGraphqlOperations(huge).length, MAX_SUFFIX_GRAPHQL_OPERATIONS)
  assert.equal(withSuffixGraphqlOperations({ routes: huge }).routes!.length, 1)
})

test('planner: suffix-only GraphQL ops plan victim-id read slots on the right endpoint; tRPC by-id reads carry `<router>Id`', () => {
  const o = 'http://127.0.0.1:9'
  const gql = buildMatrixSweepPlan({ ledger: graphqlLedger(), routes: graphqlRoutes(o), personas: personasFromGridPrincipals(PRINCIPALS) })
  const companyRead = gql.slots.find(sl => sl.kind === 'cross_tenant_primary_id' && sl.request.body?.includes('company(id: $id)'))
  assert.ok(companyRead, 'company read slot planned from `#gql:query:company` alone')
  assert.equal(companyRead.request.path, '/graphql')
  assert.equal(companyRead.attackerPersona, 'org_b_owner')
  assert.deepEqual(JSON.parse(companyRead.request.body!).variables, { id: '3f1c2a9e-0b7d-4c55-9a51-a1a1a1a1a1a1' })
  const tfa = gql.slots.find(sl => sl.request.body?.includes('deleteTwoFactorAuthenticationMethod'))
  assert.equal(tfa?.request.path, '/metadata', 'metadata-endpoint op is routed to /metadata')
  assert.equal(gql.slots.some(sl => sl.request.path.includes('#')), false)
  const trpc = buildMatrixSweepPlan({ ledger: trpcLedger(), routes: trpcRoutes(o), personas: personasFromGridPrincipals(PRINCIPALS) })
  const get = trpc.slots.find(sl => sl.kind === 'cross_tenant_primary_id' && sl.request.path.startsWith('/api/trpc/envelope.get?'))
  assert.ok(get)
  assert.deepEqual(JSON.parse(new URLSearchParams(get.request.path.split('?')[1]).get('input')!), { json: { id: 'envelope_qx7k2m9a', envelopeId: 'envelope_qx7k2m9a' } })
  assert.equal(trpc.slots.some(sl => sl.request.path.startsWith('/api/trpc/envelope.find?') && decodeURIComponent(sl.request.path).includes('envelope_')), false, 'bare `find` stays a collection slot')
})
