/**
 * v11 Move 5 — Stage 0.5 World Builder (Dynamic Domain State Materializer) against a REAL loopback HTTP server.
 *
 * Proves, with zero external network and zero LLM:
 *   1. custom/intermediate-role + `pre_mfa` + dual-org persona synthesis, each attested by identity readback;
 *   2. parent -> child -> grandchild canary DAG minting per test tenant (readback echoes each host-minted canary);
 *   3. derived API-key minting + `CredentialProvenanceStore` registration (`parentPersona -> derivedCredential`);
 *   4. unreachable preconditions surface typed, secret-free `precondition_unsynthesizable` diagnostics;
 *   5. black-box / absent-manifest no-op degradation, default-ON engine flag (explicit `0` opt-out), and clean-twin safety (the non-test
 *      tenant is never read or mutated; every request is `arm: 'setup'` as a run test principal).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { CredentialProvenanceStore } from '../src/server/core/auth/credential-provenance.ts'
import {
  isV11WorldBuilderEnabled, materializeDomainState, type MaterializedWorld, type WorldCredentialSecret, type WorldSetupRequest, type WorldSetupTransport,
} from '../src/server/engine/domain-state-materializer.ts'
import { buildDomainTopologyManifest, type DomainTopologyManifest } from '../src/server/engine/multi-lens-hunters.ts'
import { runOption7V9Engine, type EngineHttpRequest, type InvestigatorAction, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'

// ---- loopback SaaS (secure app: every object read is tenant-scoped) ------------------------------------------------
interface User { id: string; email: string; role: string; orgs: string[]; password: string; mfa: boolean }
interface Obj { id: string; kind: string; parentId: string; orgId: string; name: string }
interface App { server: Server; origin: string; objects: Map<string, Obj>; foreignSnapshot: () => string; close: () => Promise<void> }

const hex = (): string => randomBytes(12).toString('hex')

async function startApp(): Promise<App> {
  const users = new Map<string, User>([
    ['u-alice', { id: 'u-alice', email: 'alice@a.test', role: 'admin', orgs: ['org-a'], password: 'pw-alice', mfa: true }],
    ['u-bob', { id: 'u-bob', email: 'bob@b.test', role: 'admin', orgs: ['org-b'], password: 'pw-bob', mfa: false }],
    ['u-carol', { id: 'u-carol', email: 'carol@a.test', role: 'member', orgs: ['org-a'], password: 'pw-carol', mfa: false }],
    ['u-mallory', { id: 'u-mallory', email: 'mallory@x.test', role: 'admin', orgs: ['org-x'], password: 'pw-mallory', mfa: false }],
  ])
  const tokens = new Map<string, { userId: string; pending: boolean }>([
    ['tok-alice-0001', { userId: 'u-alice', pending: false }], ['tok-bob-00001', { userId: 'u-bob', pending: false }],
    ['tok-carol-0001', { userId: 'u-carol', pending: false }], ['tok-mallory-01', { userId: 'u-mallory', pending: false }],
  ])
  const apiKeys = new Map<string, string>()
  const objects = new Map<string, Obj>([['p-x1', { id: 'p-x1', kind: 'projects', parentId: 'org-x', orgId: 'org-x', name: 'foreign-secret-project' }]])
  let seq = 0
  const send = (res: ServerResponse, status: number, body: unknown): void => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)) }
  const readBody = async (req: IncomingMessage): Promise<Record<string, unknown>> => {
    const chunks: Buffer[] = []; for await (const c of req) chunks.push(c as Buffer)
    try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, unknown> } catch { return {} }
  }
  const server = createServer((req, res) => { void (async () => {
    const url = new URL(req.url ?? '/', 'http://x'), segs = url.pathname.split('/').filter(Boolean).slice(1), method = req.method ?? 'GET', body = await readBody(req)
    const bearer = (req.headers.authorization ?? '').replace('Bearer ', ''), apiKey = req.headers['x-api-key']
    const session = typeof apiKey === 'string' ? (apiKeys.has(apiKey) ? { userId: apiKeys.get(apiKey)!, pending: false } : undefined) : tokens.get(bearer)
    if (method === 'POST' && segs[0] === 'login') {
      const u = [...users.values()].find(x => x.email === body.username && x.password === body.password)
      if (!u) return send(res, 401, { error: 'bad credentials' })
      const token = `tok-${hex()}`; tokens.set(token, { userId: u.id, pending: u.mfa })
      return send(res, 200, u.mfa ? { mfaRequired: true, token } : { token })
    }
    const user = session ? users.get(session.userId) : undefined
    if (!user || !session) return send(res, 401, { error: 'unauthenticated' })
    if (segs[0] === 'me' && method === 'GET') return send(res, 200, { id: user.id, email: user.email, role: user.role, orgId: user.orgs[0], orgs: user.orgs, ...(session.pending ? { mfaPending: true } : {}) })
    if (session.pending) return send(res, 403, { error: 'mfa required' })
    const own = (orgId: string): boolean => user.orgs.includes(orgId)
    if (segs[0] === 'orgs' && segs.length === 3 && method === 'POST') {
      const orgId = segs[1]!; if (!own(orgId)) return send(res, 404, { error: 'not found' })
      if (segs[2] === 'members') {
        if (user.role !== 'admin') return send(res, 403, { error: 'forbidden' })
        if (typeof body.userId === 'string' && users.has(body.userId)) { users.get(body.userId)!.orgs.push(orgId); return send(res, 201, { id: body.userId }) }
        const id = `u-${hex()}`, accessToken = `tok-${hex()}`
        users.set(id, { id, email: String(body.email), role: String(body.role), orgs: [orgId], password: hex(), mfa: false }); tokens.set(accessToken, { userId: id, pending: false })
        return send(res, 201, { id, accessToken })
      }
      if (segs[2] === 'api-keys') { if (user.role !== 'admin') return send(res, 403, { error: 'forbidden' }); const k = `ak_${hex()}`; apiKeys.set(k, user.id); return send(res, 201, { apiKey: k }) }
      if (segs[2] === 'projects') { const id = `p-${++seq}`; objects.set(id, { id, kind: 'projects', parentId: orgId, orgId, name: String(body.name) }); return send(res, 201, { id, name: body.name }) }
    }
    const nest: Record<string, string> = { projects: 'tasks', tasks: 'comments' }
    if (segs.length === 3 && method === 'POST' && nest[segs[0]!] === segs[2]) {
      const parent = objects.get(segs[1]!); if (!parent || parent.kind !== segs[0] || !own(parent.orgId)) return send(res, 404, { error: 'not found' })
      const id = `${segs[2]!.slice(0, 1)}-${++seq}`; objects.set(id, { id, kind: segs[2]!, parentId: parent.id, orgId: parent.orgId, name: String(body.name) })
      return send(res, 201, { data: { id } })
    }
    if (segs.length === 4 && method === 'GET') {
      const obj = objects.get(segs[3]!)
      if (!obj || obj.kind !== segs[2] || obj.parentId !== segs[1] || !own(obj.orgId)) return send(res, 404, { error: 'not found' })
      return send(res, 200, obj)
    }
    return send(res, 404, { error: 'no route' })
  })() })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    server, origin, objects, foreignSnapshot: () => JSON.stringify([...objects.values()].filter(o => o.orgId === 'org-x')),
    close: () => new Promise<void>(r => server.close(() => r())),
  }
}

const PRINCIPALS: GridPrincipal[] = [
  { id: 'alice', tenantId: 'org-a', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'bob', tenantId: 'org-b', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'carol', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'anon', tenantId: 'none', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]
const CREDS: Record<string, { token: string; username: string; password: string }> = {
  alice: { token: 'tok-alice-0001', username: 'alice@a.test', password: 'pw-alice' },
  bob: { token: 'tok-bob-00001', username: 'bob@b.test', password: 'pw-bob' },
  carol: { token: 'tok-carol-0001', username: 'carol@a.test', password: 'pw-carol' },
}
const ROUTE_SPECS: ReadonlyArray<readonly [string, string]> = [
  ['GET', '/api/me'], ['POST', '/api/login'], ['POST', '/api/2fa/verify'], ['POST', '/api/orgs/{orgId}/members'],
  ['POST', '/api/orgs/{orgId}/projects'], ['GET', '/api/orgs/{orgId}/projects/{projectId}'],
  ['POST', '/api/projects/{projectId}/tasks'], ['GET', '/api/projects/{projectId}/tasks/{taskId}'],
  ['POST', '/api/tasks/{taskId}/comments'], ['GET', '/api/tasks/{taskId}/comments/{commentId}'],
  ['GET', '/api/orgs/{orgId}/invoices/{invoiceId}'], ['POST', '/api/orgs/{orgId}/api-keys'],
]
const routesFor = (origin: string, specs = ROUTE_SPECS): GridRoute[] => specs.map(([method, pathTemplate]) => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: ['bearer'], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
}))

/** Broker emulation: inject the persona's session unless a capability header is present; replay the persona first factor on login. */
async function brokerSend(origin: string, req: { method: string; path: string; headers: Readonly<Record<string, string>>; body?: string; principalId?: string }): Promise<{ status: number; bodyText: string; headers: Record<string, string> }> {
  const persona = CREDS[req.principalId ?? ''], headers: Record<string, string> = { ...req.headers }
  let body = req.body
  if (req.path.endsWith('/login') && persona) body = JSON.stringify({ ...(JSON.parse(body ?? '{}') as object), username: persona.username, password: persona.password })
  else if (persona && !headers.authorization && !headers['x-api-key']) headers.authorization = `Bearer ${persona.token}`
  const res = await fetch(`${origin}${req.path}`, { method: req.method, headers: { ...headers, ...(body ? { 'content-type': 'application/json' } : {}) }, ...(body ? { body } : {}) })
  return { status: res.status, bodyText: await res.text(), headers: Object.fromEntries(res.headers.entries()) }
}
function recordingTransport(origin: string): { transport: WorldSetupTransport; sent: WorldSetupRequest[] } {
  const sent: WorldSetupRequest[] = []
  return { sent, transport: async req => { sent.push(req); return { exchangeId: `hx_${sent.length}`, ...(await brokerSend(origin, req)) } } }
}
const manifestFor = (routes: GridRoute[], extraRoles: string[] = []): DomainTopologyManifest => {
  const m = buildDomainTopologyManifest({ routes, principals: PRINCIPALS })
  return { ...m, roles: [...m.roles, ...extraRoles], source: 'deterministic+model' }
}

async function materializeFull(app: App): Promise<{ world: MaterializedWorld; sent: WorldSetupRequest[]; store: CredentialProvenanceStore; secrets: WorldCredentialSecret[] }> {
  const routes = routesFor(app.origin), store = new CredentialProvenanceStore(), secrets: WorldCredentialSecret[] = []
  const { transport, sent } = recordingTransport(app.origin)
  const world = await materializeDomainState({
    manifest: manifestFor(routes, ['billing_auditor']), routes, principals: PRINCIPALS, allowedOrigins: [app.origin], transport, provenance: store,
    onCredential: s => secrets.push(s),
  })
  return { world, sent, store, secrets }
}

test('manifest shape: hunters topology exposes the 3-level entity DAG, totp factor, and API-key minting endpoint', () => {
  const m = buildDomainTopologyManifest({ routes: routesFor('http://127.0.0.1:1'), principals: PRINCIPALS })
  assert.deepEqual(m.entities.find(e => e.name === 'comments'), { name: 'comments', parent: 'tasks' })
  assert.deepEqual(m.entities.find(e => e.name === 'tasks'), { name: 'tasks', parent: 'projects' })
  assert.ok(m.authFactors.includes('totp_2fa') && m.authFactors.includes('password'))
  assert.deepEqual(m.derivedCredentialEndpoints, ['POST /api/orgs/{orgId}/api-keys'])
})

test('personas: custom role + pre_mfa + dual-org synthesized and attested via identity readback', async () => {
  const app = await startApp()
  try {
    const { world, secrets } = await materializeFull(app)
    assert.equal(world.empty, false); assert.equal(world.stopReason, null)
    const byId = new Map(world.personas.map(p => [p.personaId, p]))
    for (const id of ['alice', 'bob', 'carol']) assert.equal(byId.get(id)?.kind, 'base', `base persona ${id} attested`)
    assert.equal(byId.has('anon'), false, 'anon is never a setup actor')
    for (const tenant of ['org-a', 'org-b']) {
      const custom = byId.get(`wb:billing_auditor@${tenant}`)
      assert.ok(custom, `custom role persona for ${tenant}`); assert.equal(custom.kind, 'custom_role'); assert.equal(custom.vector.role, 'billing_auditor')
      assert.ok(custom.derivedContextId && custom.attestExchangeId)
    }
    const pre = byId.get('alice#pre_mfa')
    assert.ok(pre, 'alice (MFA-enabled) yields a pre_mfa persona'); assert.equal(pre.vector.authState, 'pre_mfa')
    assert.ok(world.diagnostics.some(d => d.precondition === 'pre_mfa:bob' && d.reasonCode === 'pre_mfa_unattested'), 'non-MFA login never attests as pre_mfa')
    const dual = byId.get('carol#dual_org')
    assert.ok(dual, 'multi-tenant carol becomes a dual-org persona'); assert.deepEqual([...dual.vector.orgs].sort(), ['org-a', 'org-b'])
    assert.ok(secrets.some(s => s.personaId === 'alice#pre_mfa') && secrets.some(s => s.personaId === 'wb:billing_auditor@org-a'), 'credentials handed off host-privately')
  } finally { await app.close() }
})

test('canary DAG: parent -> child -> grandchild minted per test tenant with readback-attested canaries', async () => {
  const app = await startApp()
  try {
    const { world } = await materializeFull(app)
    for (const tenant of ['org-a', 'org-b']) {
      const nodes = world.canaryDag.filter(n => n.tenantId === tenant)
      const project = nodes.find(n => n.entity === 'projects'), task = nodes.find(n => n.entity === 'tasks'), comment = nodes.find(n => n.entity === 'comments')
      assert.ok(project && task && comment, `full 3-level DAG for ${tenant}`)
      assert.deepEqual([project.depth, task.depth, comment.depth], [0, 1, 2])
      assert.equal(task.parentNodeId, project.nodeId); assert.equal(comment.parentNodeId, task.nodeId)
      for (const n of [project, task, comment]) {
        const live = app.objects.get(n.resourceId)
        assert.ok(live, 'node exists live'); assert.equal(live.name, n.canary); assert.equal(live.orgId, tenant)
        assert.ok(n.canary.startsWith('kovo-wb-'))
      }
      assert.equal(app.objects.get(comment.resourceId)?.parentId, task.resourceId)
    }
    assert.equal(new Set(world.canaryDag.map(n => n.canary)).size, world.canaryDag.length, 'canaries are unique')
  } finally { await app.close() }
})

test('derived credentials: tenant API key minted, attested, and registered parentPersona -> derivedCredential', async () => {
  const app = await startApp()
  try {
    const { world, store, secrets } = await materializeFull(app)
    assert.equal(world.derivedCredentials.length, 2)
    for (const [persona, tenant] of [['alice', 'org-a'], ['bob', 'org-b']] as const) {
      const cred = world.derivedCredentials.find(c => c.tenantId === tenant)
      assert.ok(cred); assert.equal(cred.parentPersona, persona); assert.equal(cred.kind, 'api_key'); assert.equal(cred.transport, 'header')
      assert.equal(cred.headerName, 'x-api-key'); assert.equal(cred.attestation, 'readback'); assert.match(cred.valueDigest, /^[0-9a-f]{64}$/)
      const lineage = store.resolveLineage(cred.contextId)
      assert.equal(lineage?.rootPersona, persona); assert.equal(lineage?.rootTenant, tenant); assert.deepEqual(lineage?.mintedExchangeIds, [cred.mintedExchangeId])
      const fact = store.resolveFactActorProvenance({ actorPersona: 'anon', derivedCredentialId: cred.contextId })
      assert.equal(fact.effectivePersona, persona, 'K1/K4 resolve the owning principal of a derived key')
      const secret = secrets.find(s => s.contextId === cred.contextId)
      assert.ok(secret && secret.value.startsWith('ak_'))
      assert.equal(JSON.stringify(world).includes(secret.value), false, 'raw key never appears in MaterializedWorld')
    }
  } finally { await app.close() }
})

test('unreachable preconditions produce typed, secret-free precondition_unsynthesizable diagnostics', async () => {
  const app = await startApp()
  try {
    const { world, secrets } = await materializeFull(app)
    for (const tenant of ['org-a', 'org-b']) {
      assert.ok(world.diagnostics.some(d => d.code === 'precondition_unsynthesizable' && d.kind === 'canary_dag' && d.precondition === 'entity:invoices' && d.reasonCode === 'no_create_route' && d.tenantId === tenant))
    }
    const serialized = JSON.stringify(world.diagnostics)
    for (const s of secrets) assert.equal(serialized.includes(s.value), false)
    for (const c of Object.values(CREDS)) assert.equal(serialized.includes(c.token) || serialized.includes(c.password), false)

    // No provisioning / first-factor route => custom role + pre_mfa are unsynthesizable (typed), never guessed.
    const bare = routesFor(app.origin, ROUTE_SPECS.filter(([, p]) => !p.endsWith('/members') && !p.endsWith('/login')))
    const { transport } = recordingTransport(app.origin)
    const w2 = await materializeDomainState({ manifest: manifestFor(bare, ['ghost_role']), routes: bare, principals: PRINCIPALS, allowedOrigins: [app.origin], transport, provenance: new CredentialProvenanceStore() })
    assert.ok(w2.diagnostics.some(d => d.kind === 'persona' && d.precondition === 'role:ghost_role' && d.reasonCode === 'no_provisioning_route'))
    assert.ok(w2.diagnostics.some(d => d.precondition === 'pre_mfa:alice' && d.reasonCode === 'no_first_factor_route'))
    assert.equal(w2.personas.some(p => p.kind === 'custom_role' || p.kind === 'pre_mfa'), false)
  } finally { await app.close() }
})

test('clean twin: setup traffic stays in test tenants, uses arm=setup test principals only, and stops on operator budget', async () => {
  const app = await startApp()
  try {
    const before = app.foreignSnapshot()
    const { sent } = await materializeFull(app)
    assert.ok(sent.length > 0)
    assert.equal(app.foreignSnapshot(), before, 'non-test tenant objects untouched')
    for (const r of sent) {
      assert.equal(r.arm, 'setup'); assert.ok(['alice', 'bob', 'carol'].includes(r.principalId))
      assert.equal(r.path.includes('org-x') || r.path.includes('p-x1'), false, 'never addresses the non-test tenant')
    }
    const signatures = sent.map(r => `${r.principalId} ${r.method} ${r.path} ${r.body ?? ''} ${JSON.stringify(r.headers)}`)
    assert.ok(sent.filter(r => r.method !== 'GET').length === new Set(signatures.filter((_, i) => sent[i]!.method !== 'GET')).size, 'no identical mutation is ever re-sent')

    // Operator budget stop (no request cap): materializer halts with a stopReason after the budget trips.
    let budget = 3
    const routes = routesFor(app.origin), { transport, sent: sent2 } = recordingTransport(app.origin)
    const stopped = await materializeDomainState({ manifest: manifestFor(routes), routes, principals: PRINCIPALS, allowedOrigins: [app.origin], transport, provenance: new CredentialProvenanceStore(), shouldStop: () => (budget-- <= 0 ? 'budget_exhausted' : null) })
    assert.equal(stopped.stopReason, 'budget_exhausted'); assert.equal(sent2.length, 3)
    assert.ok(stopped.diagnostics.some(d => d.reasonCode === 'run_stopped'))
  } finally { await app.close() }
})

test('black-box degradation: absent / empty manifest or no transport is a zero-request no-op', async () => {
  const sent: unknown[] = []
  const transport: WorldSetupTransport = async req => { sent.push(req); return { status: 200, exchangeId: 'x' } }
  const base = { routes: routesFor('http://127.0.0.1:9'), principals: PRINCIPALS, allowedOrigins: ['http://127.0.0.1:9'] }
  const none = await materializeDomainState({ ...base, manifest: null, transport })
  assert.deepEqual({ empty: none.empty, skippedReason: none.skippedReason, personas: none.personas.length, diags: none.diagnostics.length }, { empty: true, skippedReason: 'no_manifest', personas: 0, diags: 0 })
  const empty = await materializeDomainState({ ...base, manifest: { roles: [], authFactors: [], entities: [], derivedCredentialEndpoints: [], source: 'deterministic' }, transport })
  assert.equal(empty.skippedReason, 'empty_manifest')
  const noTransport = await materializeDomainState({ ...base, manifest: manifestFor(base.routes), transport: null })
  assert.equal(noTransport.skippedReason, 'no_transport')
  assert.equal(sent.length, 0)
  assert.equal(isV11WorldBuilderEnabled({}), true, 'default-ON'); assert.equal(isV11WorldBuilderEnabled({ KOVO_V11_WORLD_BUILDER: '1' }), true)
  for (const v of ['0', 'false', 'off', 'no', ' OFF ']) assert.equal(isV11WorldBuilderEnabled({ KOVO_V11_WORLD_BUILDER: v }), false, `opt-out ${v}`)
})

// ---- Option 7 coordinator wiring ----------------------------------------------------------------------------------
async function runEngine(app: App, opts: { worldBuilderEnabled?: boolean; whiteBox: boolean }): Promise<{ world: MaterializedWorld | undefined; setupSent: EngineHttpRequest[]; prompts: string[]; store: CredentialProvenanceStore }> {
  const repoDir = opts.whiteBox ? mkdtempSync(join(tmpdir(), 'kovo-wb-')) : null, setupSent: EngineHttpRequest[] = [], prompts: string[] = [], store = new CredentialProvenanceStore()
  try {
    const result = await runOption7V9Engine({
      runId: 'run_v11_world_builder', leadMarketEnabled: false, matrixSweepEnabled: false, routes: routesFor(app.origin), principals: PRINCIPALS,
      allowedOrigins: [app.origin], maxTurnsPerBranch: 1, maxAssets: 1, credentialProvenance: store, ...(repoDir ? { repoDir } : {}),
      ...(opts.worldBuilderEnabled !== undefined ? { worldBuilderEnabled: opts.worldBuilderEnabled } : {}),
      transport: async req => { if (req.arm === 'setup') setupSent.push(req); return { exchangeId: `ex_${setupSent.length}`, ...(await brokerSend(app.origin, req)) } },
      verifier: async () => ({ verified: false, reason: 'not reproduced' }),
      turnDriver: async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
        prompts.push(req.messages.map(m => m.content).join('\n'))
        return [{ tool: 'complete', summary: 'done' } as unknown as InvestigatorAction]
      },
    })
    return { world: result.world, setupSent, prompts, store }
  } finally { if (repoDir) rmSync(repoDir, { recursive: true, force: true }) }
}

test('coordinator: Stage 0.5 runs on white-box scans, adopts credentials, and renders a secret-free world digest', async () => {
  const app = await startApp()
  try {
    const { world, setupSent, prompts, store } = await runEngine(app, { worldBuilderEnabled: true, whiteBox: true })
    assert.ok(world && !world.empty, 'world materialized')
    assert.ok(world.canaryDag.some(n => n.entity === 'comments' && n.depth === 2))
    assert.ok(world.derivedCredentials.length >= 1 && store.size >= world.derivedCredentials.length, 'derived credentials land in the run provenance store')
    assert.equal(setupSent.length, world.setupExchanges.length, 'every Stage 0.5 request is tagged arm=setup')
    const prompt = prompts.join('\n')
    assert.ok(prompt.includes('## Materialized World (Stage 0.5'), 'materialized world reaches the execution context')
    assert.ok(/capability cap:cap\d+ -> persona alice#pre_mfa/.test(prompt), 'pre_mfa capability handle offered to the model')
    for (const c of world.derivedCredentials) assert.equal(prompt.includes(c.valueDigest), false)
    assert.equal(prompt.includes('ak_'), false, 'raw derived keys never model-visible')
  } finally { await app.close() }
})

test('coordinator: black-box scan degrades to no-op; flag OFF keeps the engine byte-identical (no world, no setup traffic)', async () => {
  const app = await startApp()
  try {
    const blackBox = await runEngine(app, { worldBuilderEnabled: true, whiteBox: false })
    assert.equal(blackBox.world?.skippedReason, 'no_manifest'); assert.equal(blackBox.setupSent.length, 0)
    assert.equal(blackBox.prompts.join('\n').includes('Materialized World'), false)
    const off = await runEngine(app, { worldBuilderEnabled: false, whiteBox: true })
    assert.equal(off.world, undefined); assert.equal(off.setupSent.length, 0)
  } finally { await app.close() }
})
