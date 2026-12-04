/**
 * C2-P3 (Council Option C Move 6a) — Flash-driven Stage 0.5 World Seeder (Rail 2) against a REAL loopback tRPC + GraphQL app.
 *
 * Proves, with zero external network and a scripted run-model turn driver (no live LLM):
 *   1. deterministic Rail 1 REST guesses fail on a tRPC superjson / GraphQL app (no readback route, no create route);
 *   2. the seeder discovers each persona's real UUID `workspaceId`, seeds a `kovo_tc_`-tagged victim object in the native
 *      tRPC dialect, attests it by an echo-free readback, and populates `MaterializedWorld` (appTenants + canaryDag), the
 *      shared `PersonaObjectLedger`, and the run HostMintLedger (`victim_seed` bound to the exact create exchange);
 *   3. a GraphQL-minted API key is host-extracted into `CredentialProvenanceStore` with `capabilityHandle: cap:<id>`, and the
 *      raw key never reaches the model-visible transcript;
 *   4. clean twin / 0 FP: a lying model (fabricated tenant id, echo-only "readback") attests nothing; out-of-scope principals
 *      and credential headers never reach the wire;
 *   5. Rail 1 success keeps Rail 2 idle; `KOVO_CHAOS_FAIL_PROPOSERS=world-builder` and a throwing driver degrade to a
 *      `HelperFaultEvent` + `precondition_unsynthesizable` diagnostic with zero unhandled throws;
 *   6. live wiring: `runOption7V9Engine` (flag ON) hands the run's own turn driver + white-box repo + persona ledger to
 *      `materializeDomainState`, so Rail 2 runs inside a real scan with durably recorded seeder turns; flag OFF stays inert.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { CredentialProvenanceStore } from '../src/server/core/auth/credential-provenance.ts'
import { materializeDomainState, renderMaterializedWorldDigest, type WorldSetupRequest, type WorldSetupTransport } from '../src/server/engine/domain-state-materializer.ts'
import type { HelperFaultEvent } from '../src/server/engine/proposer-sandbox.ts'
import type { DomainTopologyManifest } from '../src/server/engine/multi-lens-hunters.ts'
import { runOption7V9Engine, type EngineHttpRequest, type InvestigatorAction, type Option7TurnDriver, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { Option7TurnRecord } from '../src/server/engine/live-transcript-writer.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { registerBaselineIdsFromExchange } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

// ---- loopback tRPC + GraphQL SaaS (secure: every read is workspace-scoped) -----------------------------------------------
interface Account { readonly userId: string; readonly email: string; readonly workspaceId: string }
interface Note { readonly id: string; readonly workspaceId: string; readonly title: string }
interface App { readonly origin: string; readonly notes: Map<string, Note>; readonly ws: Readonly<Record<string, string>>; readonly hits: string[]; close(): Promise<void> }

async function startApp(opts: { rest?: boolean } = {}): Promise<App> {
  const ws = { alice: randomUUID(), bob: randomUUID(), mallory: randomUUID() }
  const accounts = new Map<string, Account>([
    ['tok-alice-01', { userId: `usr_${randomBytes(6).toString('hex')}`, email: 'alice@a.test', workspaceId: ws.alice }],
    ['tok-bob-0001', { userId: `usr_${randomBytes(6).toString('hex')}`, email: 'bob@b.test', workspaceId: ws.bob }],
    ['tok-mallory1', { userId: `usr_${randomBytes(6).toString('hex')}`, email: 'mallory@x.test', workspaceId: ws.mallory }],
  ])
  const notes = new Map<string, Note>(), hits: string[] = []
  const send = (res: ServerResponse, status: number, body: unknown): void => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)) }
  const trpc = (res: ServerResponse, json: unknown): void => send(res, 200, { result: { data: { json, meta: { values: {} } } } })
  const trpcErr = (res: ServerResponse, status: number, code: string): void => send(res, status, { error: { json: { message: code, code: -32004, data: { code, httpStatus: status } } } })
  const readBody = async (req: IncomingMessage): Promise<Record<string, unknown>> => {
    const chunks: Buffer[] = []; for await (const c of req) chunks.push(c as Buffer)
    try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, unknown> } catch { return {} }
  }
  const server: Server = createServer((req, res) => { void (async () => {
    const url = new URL(req.url ?? '/', 'http://x'), method = req.method ?? 'GET', body = await readBody(req)
    const acct = accounts.get((req.headers.authorization ?? '').replace('Bearer ', ''))
    hits.push(`${method} ${url.pathname}`)
    if (!acct) return send(res, 401, { error: 'unauthenticated' })
    if (opts.rest && method === 'GET' && url.pathname === '/api/me') return send(res, 200, { id: acct.userId, email: acct.email, orgId: acct.workspaceId })
    if (opts.rest && method === 'POST' && url.pathname === '/api/notes') {
      const id = randomUUID(); notes.set(id, { id, workspaceId: acct.workspaceId, title: String(body.name) }); return send(res, 201, { id, name: body.name })
    }
    if (opts.rest && method === 'GET' && url.pathname.startsWith('/api/notes/')) {
      const n = notes.get(url.pathname.split('/')[3] ?? ''); return n && n.workspaceId === acct.workspaceId ? send(res, 200, { id: n.id, name: n.title }) : send(res, 404, { error: 'not found' })
    }
    if (method === 'GET' && url.pathname === '/api/trpc/auth.me') return trpc(res, { user: { id: acct.userId, email: acct.email }, workspace: { workspaceId: acct.workspaceId, name: 'Workspace' } })
    if (method === 'POST' && url.pathname === '/api/trpc/note.create') {
      const input = (body.json ?? {}) as Record<string, unknown>
      if (input.workspaceId !== acct.workspaceId) return trpcErr(res, 403, 'FORBIDDEN')
      const id = randomUUID(); notes.set(id, { id, workspaceId: acct.workspaceId, title: String(input.title) })
      return trpc(res, { id, title: input.title })
    }
    if (method === 'GET' && url.pathname === '/api/trpc/note.byId') {
      let id = ''
      try { id = String(((JSON.parse(url.searchParams.get('input') ?? '{}') as { json?: { id?: unknown } }).json ?? {}).id ?? '') } catch { id = '' }
      const n = notes.get(id)
      return n && n.workspaceId === acct.workspaceId ? trpc(res, { id: n.id, title: n.title, workspaceId: n.workspaceId }) : trpcErr(res, 404, 'NOT_FOUND')
    }
    if (method === 'POST' && url.pathname === '/graphql') {
      const q = String(body.query ?? '')
      if (q.includes('createApiKey')) return send(res, 200, { data: { createApiKey: { id: `key_${randomBytes(4).toString('hex')}`, apiKey: `sk_live_${randomBytes(12).toString('hex')}` } } })
      return send(res, 200, { errors: [{ message: 'unknown operation' }] })
    }
    return send(res, 404, { error: 'not found' })
  })() })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, notes, ws, hits, close: () => new Promise<void>(r => server.close(() => r())) }
}

// ---- broker + live egress hook stand-in ------------------------------------------------------------------------------
const PRINCIPALS: GridPrincipal[] = [
  { id: 'alice', tenantId: 'org-a', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'bob', tenantId: 'org-b', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'mallory', tenantId: 'org-x', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: false }, // NOT a run test principal
]
const TEST_IDS = ['alice', 'bob']
const TOKENS: Readonly<Record<string, string>> = { alice: 'tok-alice-01', bob: 'tok-bob-0001', mallory: 'tok-mallory1' }

interface Harness { transport: WorldSetupTransport; sent: WorldSetupRequest[]; mintLedger: HostCanaryMintRecord[] }
function harness(origin: string): Harness {
  const sent: WorldSetupRequest[] = [], mintLedger: HostCanaryMintRecord[] = []
  let n = 0
  const transport: WorldSetupTransport = async req => {
    sent.push(req)
    const res = await fetch(`${origin}${req.path}`, {
      method: req.method, headers: { ...req.headers, authorization: `Bearer ${TOKENS[req.principalId] ?? 'none'}` }, ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const bodyText = await res.text(), exchangeId = `ex_${++n}`
    let responseJson: unknown, requestBody: unknown
    try { responseJson = JSON.parse(bodyText) } catch { responseJson = undefined }
    try { requestBody = req.body === undefined ? undefined : JSON.parse(req.body) } catch { requestBody = req.body }
    // Live egress hook (`recordV9Exchange` -> `registerBaselineIdsFromExchange`): binds host-minted canaries to the run mint ledger.
    registerBaselineIdsFromExchange(mintLedger, {
      exchangeId, seq: n, method: req.method, status: res.status, pathAndQuery: req.path, requestHeaders: req.headers,
      ...(requestBody !== undefined ? { requestBody } : {}), ...(responseJson !== undefined ? { responseJson } : {}),
      actorPersona: req.principalId, actorTenant: PRINCIPALS.find(p => p.id === req.principalId)?.tenantId ?? null,
    })
    return { status: res.status, exchangeId, bodyText, headers: Object.fromEntries(res.headers.entries()) }
  }
  return { transport, sent, mintLedger }
}

const routesFor = (origin: string, rest = false): GridRoute[] => {
  const r = (method: string, pathTemplate: string, isMutation: boolean): GridRoute => ({ routeKey: `${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: ['bearer'], isMutation, isAuthInfra: false, authoritative: true })
  return [
    r('GET', '/api/trpc/auth.me', false), r('POST', '/api/trpc/note.create', true), r('GET', '/api/trpc/note.byId', false), r('POST', '/graphql', true),
    ...(rest ? [r('GET', '/api/me', false), r('POST', '/api/notes', true), r('GET', '/api/notes/{id}', false)] : [r('GET', '/api/me', false)]),
  ]
}
const MANIFEST: DomainTopologyManifest = { roles: ['admin'], authFactors: [], entities: [{ name: 'notes' }], derivedCredentialEndpoints: [], source: 'deterministic' }

function makeRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-flash-seeder-'))
  mkdirSync(join(dir, 'src', 'server', 'routers'), { recursive: true })
  writeFileSync(join(dir, 'src', 'server', 'routers', 'auth.ts'), 'export const authRouter = router({\n  me: protectedProcedure.query(({ ctx }) => ({ user: ctx.user, workspace: { workspaceId: ctx.workspace.id } })),\n})\n')
  writeFileSync(join(dir, 'src', 'server', 'routers', 'note.ts'), 'export const noteRouter = router({\n  create: protectedProcedure.input(z.object({ workspaceId: z.string(), title: z.string() })).mutation(createNote),\n  byId: protectedProcedure.input(z.object({ id: z.string() })).query(getNote),\n})\n')
  return dir
}

// ---- scripted run-model ("Flash") turn driver ------------------------------------------------------------------------
type ToolResults = ReadonlyMap<string, Record<string, unknown>>
const resultsOf = (req: Option7TurnRequest): ToolResults => new Map(req.messages.filter(m => m.role === 'tool' && m.name).map(m => [m.name!, JSON.parse(m.content) as Record<string, unknown>]))
const previewJson = (r: Record<string, unknown> | undefined): Record<string, any> => JSON.parse(String(r?.bodyPreview ?? '{}')) as Record<string, any>
function scriptedDriver(origin: string, script: (turn: number, res: ToolResults) => InvestigatorAction[], seen: Option7TurnRequest[]): Option7TurnDriver {
  return async req => { seen.push(req); assert.ok(req.turn <= 6, 'seeder session is bounded to 6 turns'); return script(req.turn, resultsOf(req)) }
}
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction

function honestFlash(origin: string): (turn: number, res: ToolResults) => InvestigatorAction[] {
  return (turn, res) => {
    const exOf = (id: string): string => String(res.get(id)?.exchangeId ?? '')
    switch (turn) {
      case 1: return [act({ tool: 'grep_source', callId: 'g1', query: 'workspaceId' }), act({ tool: 'read_source', callId: 'r1', path: 'src/server/routers/note.ts' })]
      case 2: return [
        act({ tool: 'http_send', callId: 'me_alice', principalId: 'alice', origin, method: 'GET', path: '/api/trpc/auth.me', headers: { Authorization: 'Bearer stolen' } }),
        act({ tool: 'http_send', callId: 'me_bob', principalId: 'bob', origin, method: 'GET', path: '/api/trpc/auth.me' }),
        act({ tool: 'http_send', callId: 'me_mallory', principalId: 'mallory', origin, method: 'GET', path: '/api/trpc/auth.me' }),
      ]
      case 3: return [
        act({ tool: 'inspect_exchange', callId: 'i_alice', exchangeId: exOf('me_alice'), jsonPath: '$.result.data.json.workspace.workspaceId' }),
        act({ tool: 'inspect_exchange', callId: 'i_bob', exchangeId: exOf('me_bob'), jsonPath: '$.result.data.json.workspace.workspaceId' }),
        act({ tool: 'mint_canary', callId: 'c_alice', purpose: 'victim_seed', principalId: 'alice' }),
        act({ tool: 'mint_canary', callId: 'c_bob', purpose: 'victim_seed', principalId: 'bob' }),
      ]
      case 4: return ['alice', 'bob'].flatMap(p => [act({
        tool: 'http_send', callId: `create_${p}`, principalId: p, origin, method: 'POST', path: '/api/trpc/note.create',
        body: JSON.stringify({ json: { workspaceId: res.get(`i_${p}`)?.value, title: `seed ${String(res.get(`c_${p}`)?.token)}` } }),
      })]).concat(act({
        tool: 'http_send', callId: 'key_alice', principalId: 'alice', origin, method: 'POST', path: '/graphql',
        body: JSON.stringify({ query: 'mutation CreateApiKey($name: String!) { createApiKey(name: $name) { id apiKey } }', variables: { name: 'seed' } }),
      }))
      case 5: return ['alice', 'bob'].map(p => act({
        tool: 'http_send', callId: `read_${p}`, principalId: p, origin, method: 'GET', path: '/api/trpc/note.byId',
        query: { input: JSON.stringify({ json: { id: previewJson(res.get(`create_${p}`)).result.data.json.id } }) },
      }))
      default: return [act({ tool: 'complete', callId: 'done', summary: JSON.stringify({
        tenants: ['alice', 'bob'].map(p => ({ principalId: p, appTenantId: res.get(`i_${p}`)?.value ?? '', field: 'workspaceId', exchangeId: exOf(`me_${p}`) })),
        objects: ['alice', 'bob'].map(p => ({
          principalId: p, entity: 'note', id: previewJson(res.get(`create_${p}`)).result?.data?.json?.id ?? '', canary: String(res.get(`c_${p}`)?.token ?? ''),
          createExchangeId: exOf(`create_${p}`), readbackExchangeId: exOf(`read_${p}`),
        })),
        credentials: [{ principalId: 'alice', exchangeId: exOf('key_alice') }],
      }) })]
    }
  }
}

test('Flash world seeder: tRPC/GraphQL app where REST guesses fail -> real workspaceId, kovo_tc_ victim objects, WorldState + HostMintLedger + provenance', async () => {
  const app = await startApp(), repo = makeRepo(), h = harness(app.origin), store = new CredentialProvenanceStore()
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS }), seen: Option7TurnRequest[] = [], faults: HelperFaultEvent[] = [], adopted: string[] = []
  try {
    const world = await materializeDomainState({
      manifest: MANIFEST, routes: routesFor(app.origin), principals: PRINCIPALS, testPrincipalIds: TEST_IDS, allowedOrigins: [app.origin], transport: h.transport,
      provenance: store, personaLedger: ledger, onCredential: s => { adopted.push(s.personaId); return `cap${adopted.length}` },
      flashSeeder: { turnDriver: scriptedDriver(app.origin, honestFlash(app.origin), seen), repoDir: repo, onHelperFault: f => faults.push(f), env: {} },
    })
    // Rail 1 tried its REST guesses and could not attest a tenant or create a note.
    assert.ok(world.diagnostics.some(d => d.reasonCode === 'readback_failed' && d.principalId === 'alice'), 'Rail 1 REST readback guess fails')
    assert.ok(world.diagnostics.some(d => d.reasonCode === 'no_test_principal_in_scope' && d.precondition === 'entity:notes'), 'Rail 1 seeds no victim notes')
    assert.deepEqual(world.flashSeeder, { status: 'seeded', turnsUsed: 6, fault: null })
    assert.equal(faults.length, 0)
    // (1) real app tenant ids in WorldState.
    const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
    assert.deepEqual(world.appTenants.map(t => [t.principalId, t.appTenantId, t.field, t.source]).sort(), [
      ['alice', app.ws.alice, 'workspaceid', 'flash_seeder'], ['bob', app.ws.bob, 'workspaceid', 'flash_seeder'],
    ])
    assert.ok(world.appTenants.every(t => UUID.test(t.appTenantId)))
    // (2) kovo_tc_-tagged victim objects, readback-attested, in canaryDag + PersonaObjectLedger + HostMintLedger.
    assert.equal(world.canaryDag.length, 2)
    for (const node of world.canaryDag) {
      const stored = app.notes.get(node.resourceId)
      assert.ok(stored, 'resourceId is the real server-generated note id')
      assert.match(node.tenancyCanary, /^kovo_tc_[0-9a-f]{32}$/)
      assert.ok(stored.title.includes(node.tenancyCanary))
      assert.equal(node.entity, 'note'); assert.notEqual(node.createdExchangeId, node.attestExchangeId)
      const owner = PRINCIPALS.find(p => p.id === node.ownerPrincipalId)!
      assert.equal(stored.workspaceId, app.ws[owner.id as 'alice' | 'bob']); assert.equal(node.tenantId, owner.tenantId)
      const mint = h.mintLedger.find(m => m.canary === node.tenancyCanary)
      assert.deepEqual(mint && { purpose: mint.purpose, ownerPersona: mint.ownerPersona, ownerTenant: mint.ownerTenant, ex: mint.mintedInExchangeId },
        { purpose: 'victim_seed', ownerPersona: owner.id, ownerTenant: owner.tenantId, ex: node.createdExchangeId })
      const entry = ledger.query({ ownerPersona: owner.id }).find(e => e.resourceId === node.resourceId)
      assert.ok(entry && entry.canaryMarker === node.tenancyCanary && entry.mintSource === 'live_create')
    }
    // (3) derived credential: host-extracted, provenance-registered, cap:<id> bound; raw key never model-visible.
    assert.equal(world.derivedCredentials.length, 1)
    const cred = world.derivedCredentials[0]!
    assert.deepEqual([cred.parentPersona, cred.kind, cred.transport, cred.attestation], ['alice', 'api_key', 'header', 'mint_only'])
    assert.equal(store.resolveByContextId(cred.contextId)?.capabilityHandle, 'cap:cap1')
    const transcript = seen.flatMap(r => r.messages.map(m => m.content)).join('\n')
    assert.doesNotMatch(transcript, /sk_live_[0-9a-f]{24}/, 'minted API key is masked in every model-visible message')
    // Scope: every request is arm=setup as a run test principal on an approved origin; credential headers are stripped.
    assert.ok(h.sent.length > 0 && h.sent.every(r => r.arm === 'setup' && TEST_IDS.includes(r.principalId) && r.origin === app.origin))
    assert.ok(h.sent.every(r => !Object.keys(r.headers).some(k => k.toLowerCase() === 'authorization')))
    assert.ok(transcript.includes('PRINCIPAL_NOT_IN_SCOPE'))
    assert.ok(world.setupExchanges.every(e => e.arm === 'setup'))
    const digest = renderMaterializedWorldDigest(world)
    assert.ok(digest.includes(`app-tenant alice workspaceid=${app.ws.alice}`)); assert.doesNotMatch(digest, /sk_live_/)
  } finally { await app.close(); rmSync(repo, { recursive: true, force: true }) }
})

test('Flash world seeder clean twin: fabricated tenant ids and echo-only readbacks attest nothing (0 FP)', async () => {
  const app = await startApp(), h = harness(app.origin), seen: Option7TurnRequest[] = []
  try {
    const liar = (turn: number, res: ToolResults): InvestigatorAction[] => {
      const origin = app.origin
      if (turn === 1) return [act({ tool: 'mint_canary', callId: 'c', purpose: 'victim_seed', principalId: 'alice' }), act({ tool: 'mint_canary', callId: 'x', purpose: 'attacker_mutation', principalId: 'alice' })]
      if (turn === 2) {
        const token = String(res.get('c')?.token)
        // Failed create (wrong workspace) carrying the token, then a "readback" that merely echoes the token in its own request.
        return [
          act({ tool: 'http_send', callId: 'bad', principalId: 'alice', origin, method: 'POST', path: '/api/trpc/note.create', body: { json: { workspaceId: randomUUID(), title: token } } }),
          act({ tool: 'http_send', callId: 'echo', principalId: 'alice', origin, method: 'GET', path: '/api/trpc/note.byId', query: { input: JSON.stringify({ json: { id: token } }) } }),
          act({ tool: 'http_send', callId: 'off', principalId: 'alice', origin: 'http://evil.example', method: 'GET', path: '/x' }),
        ]
      }
      return [act({ tool: 'complete', callId: 'done', summary: JSON.stringify({
        tenants: [{ principalId: 'alice', appTenantId: randomUUID(), field: 'workspaceId', exchangeId: res.get('bad')?.exchangeId }],
        objects: [{ principalId: 'alice', entity: 'note', id: randomUUID(), canary: res.get('c')?.token, createExchangeId: res.get('bad')?.exchangeId, readbackExchangeId: res.get('echo')?.exchangeId }],
        credentials: [{ principalId: 'alice', exchangeId: 'ex_999' }],
      }) })]
    }
    const faults: HelperFaultEvent[] = []
    const world = await materializeDomainState({
      manifest: null, routes: routesFor(app.origin), principals: PRINCIPALS, testPrincipalIds: TEST_IDS, allowedOrigins: [app.origin], transport: h.transport,
      provenance: new CredentialProvenanceStore(), flashSeeder: { turnDriver: scriptedDriver(app.origin, liar, seen), onHelperFault: f => faults.push(f), env: {} },
    })
    assert.deepEqual([world.appTenants.length, world.canaryDag.length, world.derivedCredentials.length], [0, 0, 0])
    assert.equal(world.flashSeeder?.status, 'degraded'); assert.equal(faults[0]?.reasonCode, 'proposer_empty')
    const codes = new Set(world.diagnostics.map(d => d.reasonCode))
    for (const c of ['tenant_unattested', 'create_failed', 'seeder_claim_unattested', 'seeder_fault'] as const) assert.ok(codes.has(c), `diagnostic ${c}`)
    assert.ok(h.sent.every(r => r.origin === app.origin), 'unapproved origin never reaches the wire')
    assert.equal(h.mintLedger.filter(m => m.mintedInExchangeId).length, 0, 'failed create binds no victim_seed')
    const transcript = seen.flatMap(r => r.messages.map(m => m.content)).join('\n')
    assert.ok(transcript.includes('PURPOSE_NOT_OFFERED') && transcript.includes('ORIGIN_NOT_APPROVED'))
    assert.ok(!JSON.stringify(world.diagnostics).includes('kovo_tc_'), 'diagnostics stay secret- and canary-free')
  } finally { await app.close() }
})

test('Rail 1 covers a REST app -> Flash seeder stays idle (deterministic fast path)', async () => {
  const app = await startApp({ rest: true }), h = harness(app.origin)
  let calls = 0
  try {
    const world = await materializeDomainState({
      manifest: MANIFEST, routes: routesFor(app.origin, true), principals: PRINCIPALS, testPrincipalIds: TEST_IDS, allowedOrigins: [app.origin], transport: h.transport,
      provenance: new CredentialProvenanceStore(), flashSeeder: { turnDriver: async () => { calls += 1; return [] }, env: {} },
    })
    assert.equal(calls, 0); assert.equal(world.flashSeeder, undefined)
    assert.deepEqual(world.appTenants.map(t => [t.principalId, t.appTenantId, t.source]).sort(), [['alice', app.ws.alice, 'readback'], ['bob', app.ws.bob, 'readback']])
    assert.equal(world.canaryDag.length, 2)
  } finally { await app.close() }
})

test('chaos: KOVO_CHAOS_FAIL_PROPOSERS=world-builder and a throwing driver degrade gracefully (HelperFaultEvent, zero unhandled throws)', async () => {
  const app = await startApp(), unhandled: unknown[] = [], onUnhandled = (e: unknown): void => { unhandled.push(e) }
  process.on('unhandledRejection', onUnhandled); process.on('uncaughtException', onUnhandled)
  try {
    for (const variant of ['chaos', 'driver_throw'] as const) {
      const h = harness(app.origin), faults: HelperFaultEvent[] = []
      let driverCalls = 0
      const world = await materializeDomainState({
        manifest: MANIFEST, routes: routesFor(app.origin), principals: PRINCIPALS, testPrincipalIds: TEST_IDS, allowedOrigins: [app.origin], transport: h.transport,
        provenance: new CredentialProvenanceStore(),
        flashSeeder: {
          turnDriver: async () => { driverCalls += 1; throw new Error('all providers failed') }, onHelperFault: f => faults.push(f),
          env: variant === 'chaos' ? { KOVO_CHAOS_FAIL_PROPOSERS: 'world-builder' } : {},
        },
      })
      const want = variant === 'chaos' ? 'chaos_injected_throw' : 'proposer_threw'
      assert.equal(faults.length, 1, variant)
      assert.deepEqual([faults[0]!.proposer, faults[0]!.reasonCode], ['world-builder', want])
      assert.equal(world.flashSeeder?.status, 'degraded'); assert.equal(world.flashSeeder?.fault?.reasonCode, want)
      assert.equal(driverCalls, variant === 'chaos' ? 0 : 1)
      assert.ok(world.diagnostics.some(d => d.code === 'precondition_unsynthesizable' && d.reasonCode === 'seeder_fault' && d.precondition === `flash_world_seeder:${want}`))
      assert.equal(world.stopReason, null); assert.equal(world.canaryDag.length, 0)
    }
    await new Promise(r => setImmediate(r))
    assert.deepEqual(unhandled, [])
  } finally {
    process.off('unhandledRejection', onUnhandled); process.off('uncaughtException', onUnhandled); await app.close()
  }
})

// ---- Option 7 coordinator live wiring ----------------------------------------------------------------------------------
async function runCoordinator(app: App, opts: { worldBuilderEnabled: boolean; whiteBox?: boolean }) {
  const repoDir = opts.whiteBox === false ? null : makeRepo(), seen: Option7TurnRequest[] = [], turns: Option7TurnRecord[] = [], events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const setupSent: EngineHttpRequest[] = [], ledger = new PersonaObjectLedger({ principals: PRINCIPALS }), flash = honestFlash(app.origin)
  try {
    const result = await runOption7V9Engine({
      runId: 'run_flash_seeder_wiring', leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: opts.worldBuilderEnabled,
      routes: routesFor(app.origin), principals: PRINCIPALS, principalScopePolicy: TEST_IDS, allowedOrigins: [app.origin], maxTurnsPerBranch: 1, maxAssets: 1,
      ...(repoDir ? { repoDir } : {}), personaLedger: ledger, credentialProvenance: new CredentialProvenanceStore(),
      transport: async req => {
        if (req.arm === 'setup') setupSent.push(req)
        const qs = req.query ? `${req.path.includes('?') ? '&' : '?'}${new URLSearchParams(req.query as Record<string, string>).toString()}` : ''
        const res = await fetch(`${app.origin}${req.path}${qs}`, { method: req.method, headers: { ...req.headers, authorization: `Bearer ${TOKENS[req.principalId ?? ''] ?? 'none'}` }, ...(req.body !== undefined ? { body: req.body } : {}) })
        return { status: res.status, exchangeId: `ex_${randomBytes(4).toString('hex')}`, bodyText: await res.text(), headers: Object.fromEntries(res.headers.entries()) }
      },
      verifier: async () => ({ verified: false, reason: 'not reproduced' }),
      // The run's single turn driver: the Stage 0.5 seeder session is told apart only by its branch id.
      turnDriver: async req => { seen.push(req); return req.branchId === 'world_seeder' ? flash(req.turn, resultsOf(req)) : [act({ tool: 'complete', summary: 'done' })] },
      onTurn: rec => turns.push(rec), onEvent: (kind, _message, detail) => events.push({ kind, detail }),
    })
    return { result, seen, turns, events, setupSent, ledger }
  } finally { if (repoDir) rmSync(repoDir, { recursive: true, force: true }) }
}

test('coordinator wiring: KOVO_V11_WORLD_BUILDER scan runs the Flash seeder through the run turn driver (durable turns, WorldState, ledger)', async () => {
  const app = await startApp()
  try {
    const { result, seen, turns, events, setupSent, ledger } = await runCoordinator(app, { worldBuilderEnabled: true })
    const seederReqs = seen.filter(r => r.branchId === 'world_seeder')
    assert.equal(seederReqs.length, 6, 'the coordinator passes its turnDriver into materializeDomainState -> runFlashWorldSeeder')
    assert.ok(seederReqs.every(r => r.toolNames.includes('mint_canary') && r.toolNames.includes('inspect_exchange')), 'seeder vocabulary offered')
    const world = result.world
    assert.ok(world, 'world materialized'); assert.deepEqual(world.flashSeeder, { status: 'seeded', turnsUsed: 6, fault: null })
    assert.deepEqual(world.appTenants.map(t => [t.principalId, t.appTenantId, t.source]).sort(), [['alice', app.ws.alice, 'flash_seeder'], ['bob', app.ws.bob, 'flash_seeder']])
    assert.equal(world.canaryDag.length, 2)
    for (const node of world.canaryDag) assert.ok(ledger.query({ ownerPersona: node.ownerPrincipalId }).some(e => e.resourceId === node.resourceId && e.canaryMarker === node.tenancyCanary), 'coordinator persona ledger receives attested victim objects')
    // Source hooks: the white-box repo reached the seeder (read_source answered from the repo, not NO_REPO).
    const toolOut = seederReqs.at(-1)!.messages.filter(m => m.role === 'tool').map(m => m.content).join('\n')
    assert.ok(toolOut.includes('noteRouter') && !toolOut.includes('NO_REPO'), 'repoDir forwarded to the seeder')
    // Durable transcript parity: every seeder turn is counted and recorded (turnsUsed > 0 => durable turns > 0).
    const seederTurns = turns.filter(t => t.branchId === 'world_seeder')
    assert.equal(seederTurns.length, 6); assert.ok(result.turnsExecuted >= 6)
    const seederResults = seederTurns.flatMap(t => t.entries).map(e => JSON.parse(e.result) as { handledBy?: string })
    assert.ok(seederResults.length > 0 && seederResults.every(r => r.handledBy === 'world_seeder'), 'seeder turns are labeled world_seeder, never lead_market')
    assert.ok(setupSent.length > 0 && setupSent.every(r => TEST_IDS.includes(r.principalId ?? '')), 'seeder setup traffic is arm=setup, test principals only')
    const ev = events.find(e => e.kind === 'world_builder')
    assert.deepEqual(ev && [ev.detail.flashSeederStatus, ev.detail.flashSeederTurns, ev.detail.appTenants], ['seeded', 6, 2])
  } finally { await app.close() }
})

test('coordinator wiring: flag OFF or black-box never invokes the Flash seeder (default-OFF, zero setup traffic, zero seeder turns)', async () => {
  const app = await startApp()
  try {
    const off = await runCoordinator(app, { worldBuilderEnabled: false })
    assert.equal(off.result.world, undefined); assert.equal(off.setupSent.length, 0)
    assert.equal(off.seen.some(r => r.branchId === 'world_seeder'), false)
    const blackBox = await runCoordinator(app, { worldBuilderEnabled: true, whiteBox: false })
    assert.equal(blackBox.result.world?.skippedReason, 'no_manifest'); assert.equal(blackBox.result.world?.flashSeeder, undefined)
    assert.equal(blackBox.setupSent.length, 0); assert.equal(blackBox.seen.some(r => r.branchId === 'world_seeder'), false)
  } finally { await app.close() }
})
