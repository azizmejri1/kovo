/**
 * v11 Host Canary Seeding & Binding — automatic victim seed canary registration (defensive control-vs-variant QA).
 *
 * Proves against a real loopback multi-tenant app (REST + GraphQL + tRPC/superjson, vulnerable and clean twins) that:
 *   1. Host seeders mint `kovo_tc_` canaries via `mintHostTenancyCanary(<victim principal>)`; the live egress hook
 *      (`registerBaselineIdsFromExchange`, same call shape as `recordV9Exchange`) binds each one to the run mint ledger
 *      with the exact create `mintedInExchangeId` / `mintedSeq` + victim principal/tenant — over REST `POST`, GraphQL
 *      create mutations, and tRPC mutations — so a cross-tenant read confirms with ZERO `missing_victim_seed_canary` /
 *      `victim_mint_unbound`.
 *   2. Stage 0.5 World Builder canary DAG nodes and matrix-sweep GraphQL create seeding bind through the same hook.
 *   3. 0 FP: clean (tenant-scoped) twins never confirm, attacker-echoed / attacker-copied canaries never confirm or
 *      re-attribute the binding, and unregistered (model-invented) tokens, read operations, and failed creates never bind.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { DataAccessObligation, GraphqlSdlOperation } from '../src/server/discovery/audit/data-access-obligations.ts'
import { materializeDomainState, type WorldSetupTransport } from '../src/server/engine/domain-state-materializer.ts'
import { confirmMatrixSweepAnomalies } from '../src/server/engine/matrix-sweep-confirm.ts'
import type { MatrixSweepTransport } from '../src/server/engine/matrix-sweep.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { mintHostTenancyCanary, registerBaselineIdsFromExchange } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { evaluateLiveTenancyOrRbac, type HostCanaryMintRecord } from '../src/server/verify/inline/live-tenancy-verifier.ts'

const TOKENS = { org_a_owner: 'tok-a-owner-5151', org_b_owner: 'tok-b-owner-7272' } as const
type PersonaKey = keyof typeof TOKENS
const TENANT: Readonly<Record<PersonaKey, string>> = { org_a_owner: 'org-a', org_b_owner: 'org-b' }
const SEED_REJECTS = new Set(['missing_victim_seed_canary', 'victim_mint_unbound'])

interface Obj { id: string; tenant: string; name?: string; title?: string; description?: string }
type Mode = 'vulnerable' | 'clean'

const readBody = async (req: IncomingMessage): Promise<string> => { const chunks: Buffer[] = []; for await (const c of req) chunks.push(c as Buffer); return Buffer.concat(chunks).toString('utf8') }
const tryJson = (s: string | undefined): unknown => { if (!s) return undefined; try { return JSON.parse(s) } catch { return undefined } }
const send = (res: ServerResponse, status: number, body: unknown): void => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)) }

async function startApp(t: { after: (fn: () => void | Promise<void>) => void }, mode: Mode): Promise<string> {
  const objs = new Map<string, Obj>(); let n = 0
  const mkId = (p: string) => `${p}_${(++n).toString(36)}x${Math.random().toString(36).slice(2, 10)}`
  const visible = (o: Obj | undefined, tenant: string): o is Obj => Boolean(o && (mode === 'vulnerable' || o.tenant === tenant))
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://x'), method = req.method ?? 'GET', raw = await readBody(req)
    const tok = (req.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    const persona = (Object.keys(TOKENS) as PersonaKey[]).find(k => TOKENS[k] === tok)
    if (!persona) return send(res, 401, { error: 'unauthenticated' })
    const tenant = TENANT[persona], body = tryJson(raw) as Record<string, unknown> | undefined
    if (url.pathname === '/api/me' && method === 'GET') return send(res, 200, { id: `usr_${persona}`, role: 'owner', tenantId: tenant })
    // REST create echoes the created object; `/api/notes-idonly` returns ONLY the id (kernel anchor cannot bind -> fail closed).
    if ((url.pathname === '/api/notes' || url.pathname === '/api/notes-idonly') && method === 'POST') {
      if (!body || typeof body.name !== 'string') return send(res, 422, { error: 'name required' })
      const o: Obj = { id: mkId('note'), tenant, name: body.name, ...(typeof body.title === 'string' ? { title: body.title } : {}) }
      objs.set(o.id, o); return send(res, 201, url.pathname === '/api/notes' ? o : { id: o.id })
    }
    const noteM = /^\/api\/notes\/([^/]+)$/.exec(url.pathname)
    if (noteM && method === 'GET') { const o = objs.get(decodeURIComponent(noteM[1]!)); return visible(o, tenant) ? send(res, 200, o) : send(res, 404, { error: 'not found' }) }
    if (url.pathname === '/api/search' && method === 'GET') return send(res, 200, { query: url.searchParams.get('q') ?? '', results: [] })
    if (url.pathname === '/graphql' && method === 'POST') {
      const q = typeof body?.query === 'string' ? body.query : '', vars = (body?.variables ?? {}) as Record<string, unknown>
      const create = /createCompany\((data|input): \{ (name|title): "([^"]+)" \}\)/.exec(q)
      if (create) {
        if (create[1] !== 'data' || create[2] !== 'name') return send(res, 200, { errors: [{ message: 'Unknown argument on field Mutation.createCompany' }] })
        const o: Obj = { id: mkId('cmp'), tenant, name: create[3]! }; objs.set(o.id, o)
        return send(res, 200, { data: { createCompany: { id: o.id, name: o.name } } })
      }
      if (/node\(id: \$id\)/.test(q)) {
        const o = objs.get(String(vars.id ?? ''))
        return send(res, 200, { data: { node: visible(o, tenant) ? { __typename: 'Company', id: o.id, name: o.name, title: o.title } : null } })
      }
      return send(res, 200, { errors: [{ message: 'unsupported operation' }] })
    }
    // tRPC with a superjson transformer: raw (non-`{json}`) input is a 400 BAD_REQUEST.
    if (url.pathname === '/api/trpc/document.create' && method === 'POST') {
      const input = body?.json as Record<string, unknown> | undefined
      if (!input || typeof input.title !== 'string') return send(res, 400, { error: { json: { message: 'BAD_REQUEST', data: { code: 'BAD_REQUEST', httpStatus: 400 } } } })
      const o: Obj = { id: mkId('doc'), tenant, title: input.title }; objs.set(o.id, o)
      return send(res, 200, { result: { data: { json: { id: o.id, title: o.title } } } })
    }
    if (url.pathname === '/api/trpc/document.get' && method === 'GET') {
      const input = (tryJson(url.searchParams.get('input') ?? '') as { json?: { id?: string } } | undefined)?.json
      const o = objs.get(String(input?.id ?? ''))
      return visible(o, tenant) ? send(res, 200, { result: { data: { json: o } } })
        : send(res, 404, { error: { json: { message: 'NOT_FOUND', data: { code: 'NOT_FOUND', httpStatus: 404 } } } })
    }
    return send(res, 404, { error: 'no route' })
  })
  server.listen(0, '127.0.0.1'); await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address(); if (!addr || typeof addr === 'string') throw new Error('no address')
  return `http://127.0.0.1:${addr.port}`
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${handle} (${TENANT[handle]} owner)`, tenantRef: TENANT[handle], privilege: 'owner',
    originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle], canaryMarkers: [],
  })
  return new Map<string, ResolvedPersona>([['org_a_owner', mk('org_a_owner')], ['org_b_owner', mk('org_b_owner')]])
}

/** Hermetic stand-in for the live egress: record every exchange and feed the SAME ledger hook `recordV9Exchange` calls. */
function makeEgress(origin: string) {
  const recorded: RecordedRequestExchange[] = [], ledger: HostCanaryMintRecord[] = []
  let n = 0
  const sendAs = async (principal: string | undefined, method: string, pathAndQuery: string, body?: string): Promise<{ exchangeId: string; seq: number; status: number; text: string; json: unknown; headers: Record<string, string> }> => {
    const persona = principal && principal in TOKENS ? principal as PersonaKey : null
    const requestHeaders: Record<string, string> = { accept: 'application/json', ...(body !== undefined ? { 'content-type': 'application/json' } : {}) }
    const res = await fetch(`${origin}${pathAndQuery}`, { method, headers: { ...requestHeaders, ...(persona ? { authorization: `Bearer ${TOKENS[persona]}` } : {}) }, ...(body !== undefined ? { body } : {}) })
    const text = await res.text(), json = tryJson(text), exchangeId = `ex_${++n}`
    const headers: Record<string, string> = {}; res.headers.forEach((v, k) => { headers[k] = v })
    recorded.push({
      exchangeId, origin, method, pathAndQuery, ...(persona ? { persona } : {}), requestHeaders, ...(body !== undefined ? { requestBody: body } : {}),
      ...(body !== undefined && tryJson(body) !== undefined ? { requestJson: tryJson(body) } : {}),
      status: res.status, responseHeaders: headers, responseBody: text, ...(json !== undefined ? { responseJson: json } : {}), timestampMs: Date.now(),
    })
    if (res.status >= 200 && res.status < 300) {
      registerBaselineIdsFromExchange(ledger, {
        exchangeId, seq: recorded.length, method, status: res.status, pathAndQuery, requestHeaders, ...(body !== undefined ? { requestBody: body } : {}),
        ...(json !== undefined ? { responseJson: json } : {}), actorPersona: persona ?? 'anon', actorTenant: persona ? TENANT[persona] : null,
      })
    }
    return { exchangeId, seq: recorded.length, status: res.status, text, json, headers }
  }
  const worldTransport: WorldSetupTransport = async req => {
    const r = await sendAs(req.principalId, req.method, req.path, req.body)
    return { status: r.status, exchangeId: r.exchangeId, bodyText: r.text, headers: r.headers }
  }
  const sweepTransport: MatrixSweepTransport = async req => {
    const qs = req.query && Object.keys(req.query).length > 0 ? `?${new URLSearchParams(req.query as Record<string, string>).toString()}` : ''
    const r = await sendAs(req.principalId, req.method, `${req.path}${qs}`, req.body)
    return { status: r.status, exchangeId: r.exchangeId, bodyText: r.text, headers: r.headers }
  }
  return { recorded, ledger, sendAs, worldTransport, sweepTransport }
}

const verifyRead = (origin: string, eg: ReturnType<typeof makeEgress>, terminalExchangeId: string) => evaluateLiveTenancyOrRbac({
  oracle: 'tenancy_canary', recordedExchanges: eg.recorded, personas: makePersonas(origin), terminalExchangeId, hostMintLedger: eg.ledger,
})

interface ProtocolCase {
  readonly name: string
  readonly create: (canary: string) => { method: string; path: string; body: string }
  readonly idOf: (json: unknown) => string
  readonly read: (id: string) => { method: string; path: string; body?: string }
}
const PROTOCOLS: readonly ProtocolCase[] = [
  {
    name: 'REST POST', create: c => ({ method: 'POST', path: '/api/notes', body: JSON.stringify({ name: c, title: c }) }),
    idOf: j => String((j as { id: string }).id), read: id => ({ method: 'GET', path: `/api/notes/${encodeURIComponent(id)}` }),
  },
  {
    name: 'GraphQL create mutation',
    create: c => ({ method: 'POST', path: '/graphql', body: JSON.stringify({ query: `mutation KovoSeed { createCompany(data: { name: "${c}" }) { id name } }`, operationName: 'KovoSeed', variables: {} }) }),
    idOf: j => String((j as { data: { createCompany: { id: string } } }).data.createCompany.id),
    read: id => ({ method: 'POST', path: '/graphql', body: JSON.stringify({ query: 'query Lookup($id: ID!) { node(id: $id) { __typename id ... on Company { name } } }', variables: { id } }) }),
  },
  {
    name: 'tRPC mutation (superjson)', create: c => ({ method: 'POST', path: '/api/trpc/document.create', body: JSON.stringify({ json: { title: c } }) }),
    idOf: j => String((j as { result: { data: { json: { id: string } } } }).result.data.json.id),
    read: id => ({ method: 'GET', path: `/api/trpc/document.get?input=${encodeURIComponent(JSON.stringify({ json: { id } }))}` }),
  },
]

for (const mode of ['vulnerable', 'clean'] as const) {
  test(`live egress binds host-minted victim seed canaries over REST / GraphQL / tRPC (${mode} twin)`, async t => {
    const origin = await startApp(t, mode)
    for (const pc of PROTOCOLS) {
      const eg = makeEgress(origin), canary = mintHostTenancyCanary('org_a_owner')
      assert.match(canary, /^kovo_tc_[0-9a-f]{32}$/)
      const c = pc.create(canary), created = await eg.sendAs('org_a_owner', c.method, c.path, c.body)
      assert.ok(created.status >= 200 && created.status < 300, `${pc.name}: create succeeded`)
      const mint = eg.ledger.find(m => m.canary === canary)
      assert.deepEqual(mint, { canary, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: created.exchangeId, mintedSeq: created.seq }, `${pc.name}: exact mint binding`)
      const r = pc.read(pc.idOf(created.json))
      await eg.sendAs('org_a_owner', r.method, r.path, r.body) // victim's own readback never re-anchors
      const probe = await eg.sendAs('org_b_owner', r.method, r.path, r.body)
      await eg.sendAs(undefined, r.method, r.path, r.body) // anon same-target denial control
      await eg.sendAs('org_a_owner', r.method, r.path, r.body) // later victim re-read never re-anchors
      const out = verifyRead(origin, eg, probe.exchangeId)
      assert.ok(!SEED_REJECTS.has(out.rejectedBy ?? ''), `${pc.name}: never ${out.rejectedBy}`)
      // Attacker reads (vulnerable leak) and later victim re-reads never re-attribute the verified binding.
      assert.deepEqual(eg.ledger.find(m => m.canary === canary), mint, `${pc.name}: binding is stable`)
      if (mode === 'vulnerable') assert.equal(out.confirmed, true, `${pc.name}: cross-tenant read confirms (${out.rejectedBy}: ${out.reason})`)
      else assert.equal(out.confirmed, false, `${pc.name}: clean twin never confirms (0 FP)`)
    }
  })
}

test('0 FP: attacker-echoed / attacker-copied canaries, model-invented tokens, read ops, and failed creates never bind or confirm', async t => {
  const origin = await startApp(t, 'vulnerable'), eg = makeEgress(origin)
  // Unregistered (model-invented) token in a successful victim create never enters the ledger.
  const invented = 'kovo_tc_00112233445566778899aabbccddeeff'
  await eg.sendAs('org_a_owner', 'POST', '/api/notes', JSON.stringify({ name: invented }))
  assert.equal(eg.ledger.some(m => m.canary === invented), false)
  const canary = mintHostTenancyCanary('org_a_owner')
  // Read op carrying the canary (search) and a failed (422) create never bind.
  await eg.sendAs('org_a_owner', 'GET', `/api/search?q=${canary}`)
  await eg.sendAs('org_a_owner', 'POST', '/api/notes', JSON.stringify({ title: canary }))
  assert.equal(eg.ledger.some(m => m.canary === canary), false, 'read ops / failed creates never bind')
  // Attacker sends the victim-registered token first: foreign principal -> never attributed.
  const copied = await eg.sendAs('org_b_owner', 'POST', '/api/notes', JSON.stringify({ name: canary }))
  assert.equal(eg.ledger.some(m => m.canary === canary), false, 'foreign principal never binds a victim-registered token')
  const created = await eg.sendAs('org_a_owner', 'POST', '/api/notes', JSON.stringify({ name: canary }))
  assert.equal(eg.ledger.find(m => m.canary === canary)?.mintedInExchangeId, created.exchangeId)
  const copiedPath = `/api/notes/${encodeURIComponent(String((copied.json as { id: string }).id))}`
  await eg.sendAs('org_a_owner', 'GET', `/api/notes/${encodeURIComponent(String((created.json as { id: string }).id))}`)
  const mint = eg.ledger.find(m => m.canary === canary)
  assert.equal(mint?.mintedInExchangeId, created.exchangeId)
  assert.equal(mint?.mintedSeq, created.seq)
  assert.equal(mint?.ownerPersona, 'org_a_owner')

  // Attacker-echoed canary: the probe request carries the canary and the response reflects it.
  const echo = await eg.sendAs('org_b_owner', 'GET', `/api/search?q=${canary}`)
  await eg.sendAs(undefined, 'GET', `/api/search?q=${canary}`)
  const echoOut = verifyRead(origin, eg, echo.exchangeId)
  assert.equal(echoOut.confirmed, false, 'attacker-echoed canary never confirms')
  assert.equal(echoOut.rejectedBy, 'canary_reflected_from_request')

  // Attacker reads its OWN object into which it copied the victim token (no cross-tenant access): never confirms.
  const ownRead = await eg.sendAs('org_b_owner', 'GET', copiedPath)
  await eg.sendAs(undefined, 'GET', copiedPath)
  assert.equal(verifyRead(origin, eg, ownRead.exchangeId).confirmed, false, 'attacker-copied canary never confirms')
  assert.equal(eg.ledger.find(m => m.canary === canary)?.mintedInExchangeId, created.exchangeId, 'binding never re-attributed')

  // Id-only create (no `{ id, ..canary.. }` echo): bound, but the kernel anchor cannot bind the object -> fail closed.
  const idOnlyCanary = mintHostTenancyCanary('org_a_owner')
  const idOnly = await eg.sendAs('org_a_owner', 'POST', '/api/notes-idonly', JSON.stringify({ name: idOnlyCanary }))
  assert.equal(eg.ledger.find(m => m.canary === idOnlyCanary)?.mintedInExchangeId, idOnly.exchangeId)
  const idOnlyPath = `/api/notes/${encodeURIComponent(String((idOnly.json as { id: string }).id))}`
  const leak = await eg.sendAs('org_b_owner', 'GET', idOnlyPath)
  await eg.sendAs(undefined, 'GET', idOnlyPath)
  const idOnlyOut = verifyRead(origin, eg, leak.exchangeId)
  assert.equal(idOnlyOut.confirmed, false)
  assert.equal(idOnlyOut.rejectedBy, 'victim_object_binding_missing')
})

test('agent mint_canary ledger record (unattributed) binds to the first consistent 2xx mutating exchange only', async t => {
  const origin = await startApp(t, 'vulnerable'), eg = makeEgress(origin)
  const token = 'kovo_tc_9f8e7d6c5b4a39281706f5e4d3c2b1a0'
  eg.ledger.push({ canary: token, ownerPersona: '', ownerTenant: '', purpose: 'victim_seed' })
  await eg.sendAs('org_a_owner', 'GET', `/api/search?q=${token}`)
  assert.equal(eg.ledger[0]!.mintedInExchangeId, undefined, 'read ops never bind')
  const created = await eg.sendAs('org_a_owner', 'POST', '/api/notes', JSON.stringify({ name: token }))
  assert.deepEqual(eg.ledger[0], { canary: token, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: created.exchangeId, mintedSeq: created.seq })
  await eg.sendAs('org_b_owner', 'POST', '/api/notes', JSON.stringify({ name: token }))
  assert.equal(eg.ledger[0]!.mintedInExchangeId, created.exchangeId, 'first binding wins; attacker never re-attributes')
  assert.equal(eg.ledger.length, 1)
})

const PRINCIPALS: GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]
const route = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: ['bearer'], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})

for (const mode of ['vulnerable', 'clean'] as const) {
  test(`Stage 0.5 World Builder canary DAG nodes bind into the live mint ledger (${mode} twin)`, async t => {
    const origin = await startApp(t, mode), eg = makeEgress(origin)
    const world = await materializeDomainState({
      manifest: { roles: ['owner'], authFactors: [], entities: [{ name: 'notes' }], derivedCredentialEndpoints: [], source: 'deterministic' },
      routes: [route(origin, 'GET', '/api/me'), route(origin, 'POST', '/api/notes'), route(origin, 'GET', '/api/notes/:id')],
      principals: PRINCIPALS, allowedOrigins: [origin], transport: eg.worldTransport,
    })
    assert.equal(world.canaryDag.length, 2, 'one attested node per test tenant')
    for (const node of world.canaryDag) {
      assert.ok(node.canary.startsWith('kovo-wb-') && node.tenancyCanary && node.canary.includes(node.tenancyCanary))
      const mint = eg.ledger.find(m => m.canary === node.tenancyCanary)
      assert.equal(mint?.purpose, 'victim_seed'); assert.equal(mint?.ownerPersona, node.ownerPrincipalId)
      assert.equal(mint?.ownerTenant, node.tenantId)
      assert.equal(mint?.mintedInExchangeId, node.createdExchangeId)
    }
    const victimNode = world.canaryDag.find(n => n.tenantId === 'org-a')!
    const path = `/api/notes/${encodeURIComponent(victimNode.resourceId)}`
    const probe = await eg.sendAs('org_b_owner', 'GET', path)
    await eg.sendAs(undefined, 'GET', path)
    const out = verifyRead(origin, eg, probe.exchangeId)
    assert.ok(!SEED_REJECTS.has(out.rejectedBy ?? ''), `never ${out.rejectedBy}`)
    assert.equal(out.confirmed, mode === 'vulnerable', `${mode}: ${out.rejectedBy}: ${out.reason}`)
  })

  test(`matrix sweep seeds a GraphQL create mutation and binds it in both ledgers (${mode} twin)`, async t => {
    const origin = await startApp(t, mode), eg = makeEgress(origin)
    const obligations: DataAccessObligation[] = [{
      id: 'obl_gql_unscoped', language: 'typescript', kind: 'unscoped_entity_lookup', model: 'Company', file: 'server/graphql.ts', line: 7,
      enclosingSymbol: 'resolveNode', missingPredicates: ['workspaceId'], secondaryFkFields: [], severityHint: 'high', summary: 'Unscoped node lookup',
    }]
    const sdlOperations: GraphqlSdlOperation[] = [
      { type: 'Query', field: 'node', file: 'server/graphql.ts', line: 3 },
      { type: 'Mutation', field: 'createCompany', file: 'server/graphql.ts', line: 5 },
    ]
    const conf = await confirmMatrixSweepAnomalies({
      anomalies: [], transport: eg.sweepTransport, principals: PRINCIPALS, allowedOrigins: [origin], routes: [route(origin, 'POST', '/graphql')], obligations, sdlOperations,
    })
    const seeds = eg.ledger.filter(m => m.purpose === 'victim_seed')
    assert.equal(seeds.length, 1, 'exactly one GraphQL seed bound in the live ledger')
    const createEx = eg.recorded.find(ex => ex.exchangeId === seeds[0]!.mintedInExchangeId)
    assert.ok(createEx && createEx.persona === 'org_a_owner' && (createEx.requestBody ?? '').includes('createCompany') && (createEx.requestBody ?? '').includes(seeds[0]!.canary))
    assert.equal(seeds[0]!.ownerTenant, 'org-a')
    assert.ok(!conf.rejectedReasons.some(r => SEED_REJECTS.has(r.split(':')[1] ?? '')), `no seed rejects: ${conf.rejectedReasons.join(',')}`)
    if (mode === 'vulnerable') assert.ok(conf.confirmed.some(c => c.oracleId === 'tenancy_canary' && c.path === '/graphql'), `confirmed: ${conf.rejectedReasons.join(',')}`)
    else assert.equal(conf.confirmed.length, 0, 'clean twin: 0 FP')
  })

  test(`matrix sweep tRPC seeding retries the superjson envelope and binds the create (${mode} twin)`, async t => {
    const origin = await startApp(t, mode), eg = makeEgress(origin)
    const obligations: DataAccessObligation[] = [{
      id: 'obl_gql_unscoped_doc', language: 'typescript', kind: 'unscoped_entity_lookup', model: 'Document', file: 'server/graphql.ts', line: 9,
      enclosingSymbol: 'resolveNode', missingPredicates: ['teamId'], secondaryFkFields: [], severityHint: 'high', summary: 'Unscoped node lookup',
    }]
    const conf = await confirmMatrixSweepAnomalies({
      anomalies: [], transport: eg.sweepTransport, principals: PRINCIPALS, allowedOrigins: [origin], obligations,
      routes: [route(origin, 'POST', '/graphql'), route(origin, 'POST', '/api/trpc/document.create')], sdlOperations: [{ type: 'Query', field: 'node', file: 'server/graphql.ts', line: 3 }],
    })
    const creates = eg.recorded.filter(ex => ex.pathAndQuery === '/api/trpc/document.create')
    assert.deepEqual(creates.map(ex => ex.status), [400, 200], 'raw input rejected, superjson envelope accepted')
    const seed = eg.ledger.find(m => m.purpose === 'victim_seed')
    assert.equal(seed?.mintedInExchangeId, creates[1]!.exchangeId, 'bound to the successful create only')
    assert.equal(seed?.ownerPersona, 'org_a_owner')
    assert.ok(!conf.rejectedReasons.some(r => SEED_REJECTS.has(r.split(':')[1] ?? '')), `no seed rejects: ${conf.rejectedReasons.join(',')}`)
    assert.equal(conf.confirmed.length, mode === 'vulnerable' ? 1 : 0, `${mode}: ${conf.rejectedReasons.join(',')}`)
  })
}
