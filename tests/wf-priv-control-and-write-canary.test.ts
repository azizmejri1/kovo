/**
 * Regression & contract tests for the three live verification fixes:
 *   1. `prove_boundary` runs `victim_readback` BEFORE `attacker_probe` so BFLA / `field_scope_rls`
 *      satisfy `privileged_control.seq < probe.seq` on the same concrete target.
 *   2. `prove_boundary` mutating `cross_tenant_write` / `secondary_fk_bola` runs 5-step passes
 *      (mint -> before-readback -> attacker probe with host-minted `attacker_mutation` canary ->
 *      after-readback -> anon control), confirming via the untouched kernel with 0 FP on clean twins.
 *   3. Host privileged-control selectors (`live-tenancy-verifier.ts` & `verify-auto-choreograph.ts`)
 *      enforce multiplexed request-body equality (`sameConcreteTarget`), HTTP 2xx, `requiredRole`
 *      rank filtering, and highest-rank-before-recency tie-breaking on tRPC / GraphQL / REST.
 */
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { HostTimeoutBreaker } from '../src/server/engine/host-timeout-breaker.ts'
import { createV9BrokerTransport, createV9KernelVerifier, type V9EgressCtx, type V9LiveMetrics } from '../src/server/engine/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { runOption7V9Engine, type InvestigatorAction } from '../src/server/engine/option7-coordinator.ts'
import type { Option7OracleHandlers } from '../src/server/engine/oracle-tool-handlers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  evaluateLiveTenancyOrRbac, mintTenancyCanaryIntoLedger, type HostCanaryMintRecord,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { buildOpaqueRoleRbacClaim } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = {
  org_a_owner: 'tok-wf-owner-a-1111',
  org_a_admin: 'tok-wf-admin-a-2222',
  org_a_member: 'tok-wf-member-a-3333',
  org_b_owner: 'tok-wf-owner-b-4444',
} as const
type PersonaKey = keyof typeof TOKENS
type AppPolicy = 'vuln_bfla' | 'clean_bfla' | 'vuln_write' | 'clean_write_denied' | 'clean_write_noop' | 'clean_write_public' | 'vuln_sec_fk' | 'clean_sec_fk'
interface Note { id: string; tenant: string; canary: string; comments: Array<{ noteId: string; body: string }> }

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const c: Buffer[] = []
    req.on('data', d => c.push(Buffer.from(d)))
    req.on('end', () => resolve(Buffer.concat(c).toString('utf8')))
    req.on('error', reject)
  })
}
function send(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(payload))
}
const TRPC_ID_QUERY = (idToken: string): string => encodeURIComponent(JSON.stringify({ json: { id: '__ID__' } })).replace('__ID__', idToken)

async function startMultiDialectApp(t: { after: (fn: () => void | Promise<void>) => void }, policy: AppPolicy) {
  const notes = new Map<string, Note>()
  const wire: Array<{ method: string; path: string; auth: string | undefined; body: string }> = []
  const whoOf = (auth: string | undefined): { tenant: string; role: 'owner' | 'admin' | 'member' } | null => {
    const tok = (auth ?? '').replace(/^Bearer\s+/, '')
    if (tok === TOKENS.org_a_owner) return { tenant: 'org-a', role: 'owner' }
    if (tok === TOKENS.org_a_admin) return { tenant: 'org-a', role: 'admin' }
    if (tok === TOKENS.org_a_member) return { tenant: 'org-a', role: 'member' }
    if (tok === TOKENS.org_b_owner) return { tenant: 'org-b', role: 'owner' }
    return null
  }
  const createNote = (tenant: string, canary: string): Note => {
    const n: Note = { id: `note_${notes.size + 101}`, tenant, canary, comments: [] }
    notes.set(n.id, n)
    return n
  }
  const canRead = (who: ReturnType<typeof whoOf>, note: Note): boolean => {
    if (!who) return false
    if (who.tenant !== note.tenant) return false
    if (policy === 'clean_bfla' && who.role !== 'owner') return false
    return true
  }
  const writeNote = (who: ReturnType<typeof whoOf>, id: string, nextCanary: string): { status: number; body: unknown } => {
    const note = notes.get(id)
    if (!note) return { status: 404, body: { error: 'not_found' } }
    if (!who) {
      if (policy === 'clean_write_public') { note.canary = nextCanary; return { status: 200, body: note } }
      return { status: 401, body: { error: 'unauthorized' } }
    }
    if (who.tenant !== note.tenant) {
      if (policy === 'clean_write_denied') return { status: 403, body: { error: 'forbidden' } }
      if (policy === 'clean_write_noop') return { status: 200, body: { ok: true } }
      note.canary = nextCanary
      return { status: 200, body: note }
    }
    note.canary = nextCanary
    return { status: 200, body: note }
  }
  const addComment = (who: ReturnType<typeof whoOf>, noteId: string, text: string): { status: number; body: unknown } => {
    const note = notes.get(noteId)
    if (!note) return { status: 404, body: { error: 'not_found' } }
    if (!who) return { status: 401, body: { error: 'unauthorized' } }
    if (who.tenant !== note.tenant && policy === 'clean_sec_fk') return { status: 403, body: { error: 'forbidden' } }
    const comment = { noteId, body: text }
    note.comments.push(comment)
    return { status: 201, body: comment }
  }

  const server = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const raw = req.method === 'GET' ? '' : await readBody(req)
      wire.push({ method: req.method ?? 'GET', path: url.pathname, auth: req.headers.authorization, body: raw })
      const who = whoOf(req.headers.authorization)
      const body = raw ? JSON.parse(raw) as Record<string, unknown> : {}

      // REST
      if (url.pathname === '/api/notes' && req.method === 'POST') return who ? send(res, 201, createNote(who.tenant, String(body.canary ?? ''))) : send(res, 401, { error: 'auth' })
      if (url.pathname === '/api/comments' && req.method === 'POST') {
        const r = addComment(who, String(body.noteId ?? ''), String(body.body ?? body.canary ?? ''))
        return send(res, r.status, r.body)
      }
      const restNote = /^\/api\/notes\/([^/]+)$/.exec(url.pathname)
      if (restNote && req.method === 'GET') {
        const note = notes.get(restNote[1]!)
        if (!note) return send(res, 404, { error: 'not_found' })
        if (!who) return send(res, 401, { error: 'unauthorized' })
        return canRead(who, note) ? send(res, 200, note) : send(res, 403, { error: 'forbidden' })
      }
      if (restNote && req.method === 'PATCH') {
        const r = writeNote(who, restNote[1]!, String(body.canary ?? body.title ?? ''))
        return send(res, r.status, r.body)
      }

      // GraphQL
      if (url.pathname === '/graphql' && req.method === 'POST') {
        const q = String(body.query ?? ''), vars = (body.variables ?? {}) as Record<string, unknown>
        if (!who && !(policy === 'clean_write_public' && q.includes('updateNote'))) return send(res, 401, { errors: [{ message: 'UNAUTHENTICATED' }] })
        if (q.includes('createNote')) return send(res, 200, { data: { createNote: createNote(who!.tenant, String(vars.canary ?? '')) } })
        if (q.includes('adminNote(')) {
          const note = notes.get(String(vars.id ?? ''))
          return note && canRead(who, note) ? send(res, 200, { data: { adminNote: note } }) : send(res, 200, { data: { adminNote: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' } }] })
        }
        if (q.includes('note(')) {
          const note = notes.get(String(vars.id ?? ''))
          return note && canRead(who, note) ? send(res, 200, { data: { note } }) : send(res, 200, { data: { note: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' } }] })
        }
        if (q.includes('updateNote')) {
          const r = writeNote(who, String(vars.id ?? ''), String(vars.canary ?? vars.title ?? ''))
          return r.status === 200 ? send(res, 200, { data: { updateNote: r.body } }) : send(res, r.status, { data: { updateNote: null }, errors: [{ message: 'FORBIDDEN' }] })
        }
      }

      // tRPC
      if (url.pathname === '/api/trpc/note.create' && req.method === 'POST') {
        const input = (body.json ?? {}) as Record<string, unknown>
        return who ? send(res, 200, { result: { data: { json: createNote(who.tenant, String(input.canary ?? '')) } } }) : send(res, 401, { error: { json: { message: 'UNAUTHORIZED' } } })
      }
      if (url.pathname === '/api/trpc/note.byId' && req.method === 'GET') {
        const input = JSON.parse(url.searchParams.get('input') ?? '{}') as { json?: { id?: string } }
        const note = notes.get(String(input.json?.id ?? ''))
        if (!note) return send(res, 404, { error: { json: { message: 'NOT_FOUND' } } })
        if (!who) return send(res, 401, { error: { json: { message: 'UNAUTHORIZED' } } })
        return canRead(who, note) ? send(res, 200, { result: { data: { json: note } } }) : send(res, 403, { error: { json: { message: 'FORBIDDEN' } } })
      }
      if (url.pathname === '/api/trpc/note.update' && req.method === 'POST') {
        const input = (body.json ?? {}) as Record<string, unknown>
        const r = writeNote(who, String(input.id ?? ''), String(input.canary ?? input.title ?? ''))
        return r.status === 200
          ? send(res, 200, { result: { data: { json: r.body } } })
          : send(res, r.status, { error: { json: { message: 'FORBIDDEN', data: { code: r.status === 401 ? 'UNAUTHORIZED' : 'FORBIDDEN' } } } })
      }
      return send(res, 404, { error: 'not_found' })
    })()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) })
  return { origin: `http://127.0.0.1:${(server.address() as { port: number }).port}`, wire }
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey, tenantRef: string, privilege: 'owner' | 'admin' | 'member'): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${handle} (${tenantRef} ${privilege})`, tenantRef, privilege, originAllowlist: [origin],
    authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle], canaryMarkers: [],
  })
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_a_admin', mk('org_a_admin', 'org-a', 'admin')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

function makePrincipals(origin: string): GridPrincipal[] {
  return [
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [origin] },
    { id: 'org_a_admin', tenantId: 'org-a', role: 'admin', privilegeTier: 'mid', authState: 'active', multiTenant: true, originAllowlist: [origin] },
    { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true, originAllowlist: [origin] },
    { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [origin] },
  ]
}

function makeRoutes(origin: string): GridRoute[] {
  const r = (method: string, pathTemplate: string): GridRoute => ({
    routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
  })
  return [
    r('POST', '/api/notes'), r('GET', '/api/notes/:id'), r('PATCH', '/api/notes/:id'), r('POST', '/api/comments'),
    r('POST', '/graphql'), r('POST', '/api/trpc/note.create'), r('GET', '/api/trpc/note.byId'), r('POST', '/api/trpc/note.update'),
  ]
}

async function setupHarness(
  t: { after: (fn: () => void | Promise<void>) => void },
  origin: string,
  hostRolePremises: readonly IntraTenantRolePremise[] = [],
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wf-prove-priv-'))
  const storage = new Store(dir)
  t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }) })
  const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 3, budgetUsd: 5, budgetRequests: 500 })
  const run = storage.run(setup.runId)
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Option 7 v9', 'test')
  const personas = makePersonas(origin)
  const secrets = [...personas.values()].map(p => ({ value: p.secret, placeholder: `[SECRET:${p.handle}]` }))
  const grant: Grant = {
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined, allowLocalLab: true, maxRpsPerOrigin: 200, tier: 3, isStateChangeApproved: () => true, personas, secrets,
  }
  const ac = new AbortController()
  const host = composeRun({
    storage, broker: new RequestBroker(), personaAuth: new PersonaAuthManager(), canaryBroker: new CanaryBroker({ storage }),
    maxDurationMs: 60_000, profiles: [], signal: ac.signal, permitted: () => true,
  }, run)
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const recordedExchanges: RecordedRequestExchange[] = [], hostMintLedger: HostCanaryMintRecord[] = []
  const principals = makePrincipals(origin), routes = makeRoutes(origin)
  const egress: V9EgressCtx = {
    host, run, assignmentId: assignment.id, grant, secrets, metrics, recordedExchanges, exchangeMeta: new Map(), hostMintLedger,
    principalTiers: new Map(principals.map(p => [p.id, p.privilegeTier])), deadlineMs: Date.now() + 60_000, breaker: new HostTimeoutBreaker(),
  }
  const transport = createV9BrokerTransport(egress)
  let verifierCalls = 0
  const kernel = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges, createV9CoverageLedger(host, run, assignment.id), {
    hostMintLedger, hostRolePremises,
  })
  const verifier: typeof kernel = req => { verifierCalls += 1; return kernel(req) }
  const oracleHandlers: Option7OracleHandlers = {
    mintCanary: async args => mintTenancyCanaryIntoLedger(args as Parameters<typeof mintTenancyCanaryIntoLedger>[0], personas, hostMintLedger)
      ?? { token: '', httpUrl: '', url: '', dnsHost: '', listenerActive: false, dnsListenerActive: false, synthetic: true },
  }
  const runActions = async (actions: readonly InvestigatorAction[]) => {
    const outputs: Array<Record<string, unknown>> = []
    let idx = 0
    await runOption7V9Engine({
      runId: run.id, routes, principals, allowedOrigins: [origin],
      principalScopePolicy: { allowedPrincipalIds: ['anon', 'org_a_owner', 'org_a_admin', 'org_a_member', 'org_b_owner'], policyName: 'test-scope', stage: 'option7' },
      transport, verifier, oracleHandlers,
      onEvent: (kind, message, detail) => storage.event(run.id, kind, message, detail),
      onTurn: rec => { for (const e of rec.entries) if (e.tool === 'prove_boundary') outputs.push(JSON.parse(e.result) as Record<string, unknown>) },
      turnDriver: async () => { const next = actions[idx++]; return next ? [next] : [{ tool: 'complete', summary: 'done' }] },
      maxAssets: 1, maxTurnsPerBranch: actions.length + 2, leadMarketEnabled: false, matrixSweepEnabled: false,
    })
    return outputs
  }
  return { storage, run, metrics, hostMintLedger, recordedExchanges, runActions, verifierCalls: () => verifierCalls }
}

// =====================================================================================================================
// Fix 1: prove_boundary runs victim_readback BEFORE attacker_probe (BFLA privileged_control.seq < probe.seq)
// =====================================================================================================================

const BFLA_CASES: ReadonlyArray<{
  readonly dialect: 'rest' | 'graphql' | 'trpc'
  readonly premise: IntraTenantRolePremise
  readonly ops: Record<string, unknown>
}> = [
  {
    dialect: 'rest',
    premise: { kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/notes/:id', file: 'routes/notes.ts', line: 42, symbol: 'getNote', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' },
    ops: { victimMint: { method: 'POST', path: '/api/notes', body: '{"canary":"{{canary}}"}' }, targetOp: { method: 'GET', path: '/api/notes/{{entityId}}' } },
  },
  {
    dialect: 'graphql',
    premise: { kind: 'whitebox_guard', hostVerified: true, operationKey: 'POST /graphql#gql:query:adminNote', file: 'graphql/notes.ts', line: 18, symbol: 'adminNote', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' },
    ops: {
      victimMint: { method: 'POST', path: '/graphql', body: '{"query":"mutation($canary:String!){createNote(canary:$canary){id canary}}","variables":{"canary":"{{canary}}"}}' },
      targetOp: { method: 'POST', path: '/graphql', body: '{"query":"query($id:ID!){adminNote(id:$id){id canary}}","variables":{"id":"{{entityId}}"}}' },
    },
  },
  {
    dialect: 'trpc',
    premise: { kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/trpc/note.byId', file: 'trpc/note.ts', line: 29, symbol: 'note.byId', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' },
    ops: {
      victimMint: { method: 'POST', path: '/api/trpc/note.create', body: '{"json":{"canary":"{{canary}}"}}' },
      targetOp: { method: 'GET', path: `/api/trpc/note.byId?input=${TRPC_ID_QUERY('{{entityId}}')}` },
    },
  },
]

for (const c of BFLA_CASES) {
  test(`Fix 1 [${c.dialect}]: prove_boundary BFLA runs victim_readback BEFORE attacker_probe and confirms via untouched kernel`, async t => {
    const app = await startMultiDialectApp(t, 'vuln_bfla')
    const h = await setupHarness(t, app.origin, [c.premise])
    const [out] = await h.runActions([{
      tool: 'prove_boundary', dialect: c.dialect, vulnClass: 'bfla',
      victimPersona: 'org_a_owner', attackerPersona: 'org_a_member', origin: app.origin, ...c.ops,
    } as unknown as InvestigatorAction])
    assert.ok(out)
    assert.equal(out.reproduced, true, JSON.stringify(out.screen))
    assert.equal(out.verified, true, JSON.stringify(out.kernel))
    assert.deepEqual((out.screen as { pass2: string[] }).pass2.map(s => s.split(':')[0]), ['victim_mint', 'victim_readback', 'attacker_probe', 'anon_control'])
    assert.equal(h.storage.queryFindings(h.run.id).length, 1)
    assert.equal(h.storage.queryFindings(h.run.id)[0]!.status, 'confirmed')
  })
}

test('Fix 1 clean twin: prove_boundary BFLA against enforced 403 rejects at screen with 0 kernel calls and 0 FP', async t => {
  const app = await startMultiDialectApp(t, 'clean_bfla')
  const h = await setupHarness(t, app.origin, [BFLA_CASES[0]!.premise])
  const [out] = await h.runActions([{
    tool: 'prove_boundary', dialect: 'rest', vulnClass: 'bfla',
    victimPersona: 'org_a_owner', attackerPersona: 'org_a_member', origin: app.origin, ...BFLA_CASES[0]!.ops,
  } as unknown as InvestigatorAction])
  assert.equal(out!.reproduced, false)
  assert.equal(out!.verified, false)
  assert.equal((out!.screen as { reason: string }).reason, 'attacker_probe_denied')
  assert.equal(h.verifierCalls(), 0)
  assert.equal(h.storage.queryFindings(h.run.id).length, 0)
})

// =====================================================================================================================
// Fix 2: prove_boundary cross_tenant_write & secondary_fk_bola mint + inject attacker_mutation canary (5-step passes)
// =====================================================================================================================

const WRITE_CASES: ReadonlyArray<{
  readonly label: string
  readonly dialect: 'rest' | 'graphql' | 'trpc'
  readonly ops: Record<string, unknown>
}> = [
  {
    label: 'rest-explicit-placeholder',
    dialect: 'rest',
    ops: {
      victimMint: { method: 'POST', path: '/api/notes', body: '{"canary":"{{canary}}"}' },
      readbackOp: { method: 'GET', path: '/api/notes/{{entityId}}' },
      targetOp: { method: 'PATCH', path: '/api/notes/{{entityId}}', body: '{"canary":"{{mutationCanary}}"}' },
    },
  },
  {
    label: 'rest-auto-injected-slot',
    dialect: 'rest',
    ops: {
      victimMint: { method: 'POST', path: '/api/notes', body: '{"canary":"{{canary}}"}' },
      readbackOp: { method: 'GET', path: '/api/notes/{{entityId}}' },
      targetOp: { method: 'PATCH', path: '/api/notes/{{entityId}}', body: '{"canary":"attacker-edit"}' },
    },
  },
  {
    label: 'graphql-mutation',
    dialect: 'graphql',
    ops: {
      victimMint: { method: 'POST', path: '/graphql', body: '{"query":"mutation($canary:String!){createNote(canary:$canary){id canary}}","variables":{"canary":"{{canary}}"}}' },
      readbackOp: { method: 'POST', path: '/graphql', body: '{"query":"query($id:ID!){note(id:$id){id canary}}","variables":{"id":"{{entityId}}"}}' },
      targetOp: { method: 'POST', path: '/graphql', body: '{"query":"mutation($id:ID!,$canary:String!){updateNote(id:$id,canary:$canary){id canary}}","variables":{"id":"{{entityId}}","canary":"edit"}}' },
    },
  },
  {
    label: 'trpc-mutation',
    dialect: 'trpc',
    ops: {
      victimMint: { method: 'POST', path: '/api/trpc/note.create', body: '{"json":{"canary":"{{canary}}"}}' },
      readbackOp: { method: 'GET', path: `/api/trpc/note.byId?input=${TRPC_ID_QUERY('{{entityId}}')}` },
      targetOp: { method: 'POST', path: '/api/trpc/note.update', body: '{"json":{"id":"{{entityId}}","canary":"edit"}}' },
    },
  },
]

for (const c of WRITE_CASES) {
  test(`Fix 2 [${c.label}]: cross_tenant_write mints attacker_mutation canaries, runs 5-step passes, and confirms via kernel`, async t => {
    const app = await startMultiDialectApp(t, 'vuln_write')
    const h = await setupHarness(t, app.origin)
    const [out] = await h.runActions([{
      tool: 'prove_boundary', dialect: c.dialect, vulnClass: 'cross_tenant_write',
      victimPersona: 'org_a_owner', attackerPersona: 'org_b_owner', origin: app.origin, ...c.ops,
    } as unknown as InvestigatorAction])
    assert.ok(out)
    assert.equal(out.reproduced, true, JSON.stringify(out.screen))
    assert.equal(out.verified, true, JSON.stringify(out.kernel))
    assert.deepEqual(
      (out.screen as { pass2: string[] }).pass2.map(s => s.split(':')[0]),
      ['victim_mint', 'victim_readback', 'attacker_probe', 'victim_after_readback', 'anon_control'],
    )
    assert.equal(app.wire.length, 10, 'two 5-step passes = 10 wire exchanges')
    const mutMints = h.hostMintLedger.filter(m => m.purpose === 'attacker_mutation' && m.ownerPersona === 'org_b_owner')
    assert.equal(mutMints.length, 2, 'two per-pass attacker_mutation canaries minted into hostMintLedger')
    // Pass-2 anon_control sends the exact same body as pass-2 attacker_probe (required for multiplexed sameConcreteTarget)
    assert.equal(app.wire[9]!.body, app.wire[7]!.body)
    assert.ok(app.wire[7]!.body.includes(mutMints[1]!.canary))
    assert.equal(h.storage.queryFindings(h.run.id).length, 1)
    assert.equal(h.storage.queryFindings(h.run.id)[0]!.status, 'confirmed')
  })
}

for (const [policy, expectedReason] of [
  ['clean_write_denied', 'attacker_probe_denied'],
  ['clean_write_noop', 'victim_readback_missing'],
  ['clean_write_public', 'anon_parity'],
] as const) {
  test(`Fix 2 clean twin [${policy}]: cross_tenant_write rejects at screen (${expectedReason}) with 0 FP`, async t => {
    const app = await startMultiDialectApp(t, policy)
    const h = await setupHarness(t, app.origin)
    const [out] = await h.runActions([{
      tool: 'prove_boundary', dialect: 'rest', vulnClass: 'cross_tenant_write',
      victimPersona: 'org_a_owner', attackerPersona: 'org_b_owner', origin: app.origin, ...WRITE_CASES[0]!.ops,
    } as unknown as InvestigatorAction])
    assert.equal(out!.reproduced, false)
    assert.equal(out!.verified, false)
    assert.equal((out!.screen as { reason: string }).reason, expectedReason)
    assert.equal(h.verifierCalls(), 0)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
  })
}

test('Fix 2 [secondary_fk_bola]: mints attacker_mutation canaries, sanitizes anon control body, and rejects clean twin with 0 FP', async t => {
  const secOps = {
    victimMint: { method: 'POST', path: '/api/notes', body: '{"canary":"{{canary}}"}' },
    readbackOp: { method: 'GET', path: '/api/notes/{{entityId}}' },
    targetOp: { method: 'POST', path: '/api/comments', body: '{"noteId":"{{entityId}}","body":"attacker-note"}' },
  }
  const vulnApp = await startMultiDialectApp(t, 'vuln_sec_fk')
  const vulnH = await setupHarness(t, vulnApp.origin)
  const [vulnOut] = await vulnH.runActions([{
    tool: 'prove_boundary', dialect: 'rest', vulnClass: 'secondary_fk_bola',
    victimPersona: 'org_a_owner', attackerPersona: 'org_b_owner', origin: vulnApp.origin, ...secOps,
  } as unknown as InvestigatorAction])
  assert.equal(vulnOut!.reproduced, true, JSON.stringify(vulnOut!.screen))
  assert.equal(vulnApp.wire.length, 10)
  const mutMints = vulnH.hostMintLedger.filter(m => m.purpose === 'attacker_mutation' && m.ownerPersona === 'org_b_owner')
  assert.equal(mutMints.length, 2)
  assert.ok(vulnApp.wire[7]!.body.includes(mutMints[1]!.canary), 'attacker_probe injects attacker_mutation canary')
  assert.equal(vulnApp.wire[9]!.body.includes(mutMints[1]!.canary), false, 'secondary_fk_bola anon_control omits attacker_mutation canary to avoid provenance taint')

  const cleanApp = await startMultiDialectApp(t, 'clean_sec_fk')
  const cleanH = await setupHarness(t, cleanApp.origin)
  const [cleanOut] = await cleanH.runActions([{
    tool: 'prove_boundary', dialect: 'rest', vulnClass: 'secondary_fk_bola',
    victimPersona: 'org_a_owner', attackerPersona: 'org_b_owner', origin: cleanApp.origin, ...secOps,
  } as unknown as InvestigatorAction])
  assert.equal(cleanOut!.reproduced, false)
  assert.equal((cleanOut!.screen as { reason: string }).reason, 'attacker_probe_denied')
  assert.equal(cleanH.verifierCalls(), 0)
  assert.equal(cleanH.storage.queryFindings(cleanH.run.id).length, 0)
})

// =====================================================================================================================
// Fix 3: Host privileged-control selector (multiplexed body equality, 2xx, requiredRole rank, highest-rank-first)
// =====================================================================================================================

const ORIGIN = 'https://app.example.test'
function mkRecorded(partial: Partial<RecordedRequestExchange> & Pick<RecordedRequestExchange, 'exchangeId' | 'method' | 'pathAndQuery' | 'status'>): RecordedRequestExchange {
  return {
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000,
    requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    ...partial,
  }
}

test('Fix 3 [tRPC]: matching-body owner control beats later different-body owner exchange & poisoned ownerExchangeId', () => {
  const personas = makePersonas(ORIGIN)
  const targetBody = { json: { teamId: 'team_1', memberId: 'u_member', role: 'admin' } }
  const otherBody = { json: { teamId: 'team_2', memberId: 'u_other', role: 'viewer' } }
  const premise: IntraTenantRolePremise = {
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'POST /api/trpc/team.updateRole',
    file: 'trpc/team.ts', line: 12, symbol: 'team.updateRole', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
  }
  const recorded: RecordedRequestExchange[] = [
    mkRecorded({ exchangeId: 'ex_match', persona: 'org_a_owner', method: 'POST', pathAndQuery: '/api/trpc/team.updateRole', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 200, responseJson: { result: { data: { json: { id: 'u_member', role: 'admin' } } } } }),
    // Later 2xx owner call on the SAME tRPC path with a DIFFERENT JSON body — previously shadowed ex_match!
    mkRecorded({ exchangeId: 'ex_shadow', persona: 'org_a_owner', method: 'POST', pathAndQuery: '/api/trpc/team.updateRole', requestJson: otherBody, requestBody: JSON.stringify(otherBody), status: 200, responseJson: { result: { data: { json: { id: 'u_other', role: 'viewer' } } } } }),
    mkRecorded({ exchangeId: 'ex_before', persona: 'org_a_owner', method: 'GET', pathAndQuery: `/api/trpc/team.getMember?input=${TRPC_ID_QUERY('u_member')}`, status: 200, responseJson: { result: { data: { json: { id: 'u_member', role: 'member' } } } } }),
    mkRecorded({ exchangeId: 'ex_probe', persona: 'org_a_member', method: 'POST', pathAndQuery: '/api/trpc/team.updateRole', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 200, responseJson: { result: { data: { json: { id: 'u_member', role: 'admin' } } } } }),
    mkRecorded({ exchangeId: 'ex_after', persona: 'org_a_owner', method: 'GET', pathAndQuery: `/api/trpc/team.getMember?input=${TRPC_ID_QUERY('u_member')}`, status: 200, responseJson: { result: { data: { json: { id: 'u_member', role: 'admin' } } } } }),
    mkRecorded({ exchangeId: 'ex_anon', persona: 'anon', method: 'POST', pathAndQuery: '/api/trpc/team.updateRole', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 401, responseJson: { error: { json: { message: 'UNAUTHORIZED' } } } }),
  ]

  // Even when ownerExchangeId is explicitly poisoned with ex_shadow, host filters it out and selects ex_match.
  const out = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded, personas,
    terminalExchangeId: 'ex_probe', ownerExchangeId: 'ex_shadow', controlExchangeId: 'ex_anon', hostRolePremises: [premise],
  })
  assert.equal(out.confirmed, true, out.reason)
  assert.ok(out.exchangeIds.includes('ex_match'))
  assert.equal(out.exchangeIds.includes('ex_shadow'), false)

  // Clean twin: ONLY different-body privileged exchange exists -> fail closed (missing_privileged_control, 0 FP).
  const cleanOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded.filter(e => e.exchangeId !== 'ex_match'), personas,
    terminalExchangeId: 'ex_probe', controlExchangeId: 'ex_anon', hostRolePremises: [premise],
  })
  assert.equal(cleanOut.confirmed, false)
  assert.equal(cleanOut.rejectedBy, 'missing_privileged_control')
})

test('Fix 3 [GraphQL]: matching-body owner control beats later different-variables owner exchange (0 FP when absent)', () => {
  const personas = makePersonas(ORIGIN)
  const targetBody = { query: 'query($orgId:ID!){orgSecrets(orgId:$orgId){key}}', variables: { orgId: 'org-1' } }
  const otherBody = { query: 'query($orgId:ID!){orgSecrets(orgId:$orgId){key}}', variables: { orgId: 'org-2' } }
  const premise: IntraTenantRolePremise = {
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'POST /graphql#gql:query:orgSecrets',
    file: 'gql/org.ts', line: 50, symbol: 'orgSecrets', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
  }
  const recorded: RecordedRequestExchange[] = [
    mkRecorded({ exchangeId: 'gql_match', persona: 'org_a_owner', method: 'POST', pathAndQuery: '/graphql', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 200, responseJson: { data: { orgSecrets: { key: 'k1' } } } }),
    mkRecorded({ exchangeId: 'gql_shadow', persona: 'org_a_owner', method: 'POST', pathAndQuery: '/graphql', requestJson: otherBody, requestBody: JSON.stringify(otherBody), status: 200, responseJson: { data: { orgSecrets: { key: 'k2' } } } }),
    mkRecorded({ exchangeId: 'gql_probe', persona: 'org_a_member', method: 'POST', pathAndQuery: '/graphql', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 200, responseJson: { data: { orgSecrets: { key: 'k1' } } } }),
    mkRecorded({ exchangeId: 'gql_anon', persona: 'anon', method: 'POST', pathAndQuery: '/graphql', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 401, responseJson: { errors: [{ message: 'UNAUTHENTICATED' }] } }),
  ]

  const out = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded, personas,
    terminalExchangeId: 'gql_probe', controlExchangeId: 'gql_anon', hostRolePremises: [premise],
  })
  assert.equal(out.confirmed, true, out.reason)
  assert.ok(out.exchangeIds.includes('gql_match'))
  assert.equal(out.exchangeIds.includes('gql_shadow'), false)

  const cleanOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded.filter(e => e.exchangeId !== 'gql_match'), personas,
    terminalExchangeId: 'gql_probe', controlExchangeId: 'gql_anon', hostRolePremises: [premise],
  })
  assert.equal(cleanOut.confirmed, false)
  assert.equal(cleanOut.rejectedBy, 'missing_privileged_control')
})

test('Fix 3 [rank & 2xx]: resolves premise/requiredRole before selection, enforces rank >= requiredRole, breaks ties by highest rank', () => {
  const personas = makePersonas(ORIGIN)
  const ownerPremise: IntraTenantRolePremise = {
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/org/billing',
    file: 'routes/billing.ts', line: 10, symbol: 'getBilling', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
  }
  const adminPremise: IntraTenantRolePremise = { ...ownerPremise, guardPattern: 'requireRole("admin")', requiredRole: 'admin' }
  const recorded: RecordedRequestExchange[] = [
    mkRecorded({ exchangeId: 'ex_owner_ok', persona: 'org_a_owner', method: 'GET', pathAndQuery: '/api/org/billing', status: 200, responseJson: { plan: 'enterprise' } }),
    mkRecorded({ exchangeId: 'ex_owner_500', persona: 'org_a_owner', method: 'GET', pathAndQuery: '/api/org/billing', status: 500, responseJson: { error: 'boom' } }),
    // More recent admin 2xx exchange — previously beat ex_owner_ok by recency and caused invalid_privileged_control!
    mkRecorded({ exchangeId: 'ex_admin_recent', persona: 'org_a_admin', method: 'GET', pathAndQuery: '/api/org/billing', status: 200, responseJson: { plan: 'enterprise' } }),
    mkRecorded({ exchangeId: 'ex_member_probe', persona: 'org_a_member', method: 'GET', pathAndQuery: '/api/org/billing', status: 200, responseJson: { plan: 'enterprise' } }),
    mkRecorded({ exchangeId: 'ex_anon_401', persona: 'anon', method: 'GET', pathAndQuery: '/api/org/billing', status: 401, responseJson: { error: 'unauth' } }),
  ]

  // requiredRole = owner: admin (rank 3 < 4) and 500 owner are rejected; ex_owner_ok (rank 4, 200) wins -> CONFIRMED.
  const ownerOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded, personas,
    terminalExchangeId: 'ex_member_probe', ownerExchangeId: 'ex_admin_recent', controlExchangeId: 'ex_anon_401', hostRolePremises: [ownerPremise],
  })
  assert.equal(ownerOut.confirmed, true, ownerOut.reason)
  assert.ok(ownerOut.exchangeIds.includes('ex_owner_ok'))
  assert.equal(ownerOut.exchangeIds.includes('ex_admin_recent'), false)

  // requiredRole = admin: both owner (rank 4) and admin (rank 3) qualify; highest rank beats recency -> ex_owner_ok wins.
  const adminOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded, personas,
    terminalExchangeId: 'ex_member_probe', controlExchangeId: 'ex_anon_401', hostRolePremises: [adminPremise],
  })
  assert.equal(adminOut.confirmed, true, adminOut.reason)
  assert.ok(adminOut.exchangeIds.includes('ex_owner_ok'))

  // Clean twin: requiredRole = owner with NO 2xx owner exchange (only 500 owner + 200 admin) -> rejected (0 FP).
  const cleanOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded.filter(e => e.exchangeId !== 'ex_owner_ok'), personas,
    terminalExchangeId: 'ex_member_probe', controlExchangeId: 'ex_anon_401', hostRolePremises: [ownerPremise],
  })
  assert.equal(cleanOut.confirmed, false)
  assert.equal(cleanOut.rejectedBy, 'missing_privileged_control')
})

test('Fix 3 [verify-auto-choreograph]: buildOpaqueRoleRbacClaim enforces multiplexed body equality, 2xx ok, requiredRole rank & rank tie-break', () => {
  const personas = makePersonas(ORIGIN)
  personas.set('org_a_tier1', {
    id: 'p_tier1', handle: 'org_a_tier1', roleLabel: 'tier1_staff', tenantRef: 'org-a', privilege: 'tier1_staff' as unknown as ResolvedPersona['privilege'],
    originAllowlist: [ORIGIN], authKind: 'bearer', headerName: 'Authorization', secret: 'tok-tier1', canaryMarkers: [],
  })
  const factLog = new HostFactLog()
  const matchBody = JSON.stringify({ json: { teamId: 't1', flag: true } })
  const otherBody = JSON.stringify({ json: { teamId: 't2', flag: false } })
  const opKey = 'POST /api/trpc/team.audit'
  type FactRole = Parameters<HostFactLog['recordExchange']>[0]['actorRole']
  const addEx = (exchangeId: string, actor: string, actorRole: string, status: number, body: string, resBody: string) =>
    factLog.recordExchange({
      exchangeId, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/trpc/team.audit',
      actor, actorTenant: 'org-a', actorRole: actorRole as FactRole, status,
      requestHeaders: { 'content-type': 'application/json' }, responseHeaders: { 'content-type': 'application/json' },
      rawRequestBody: body, rawResponseBody: resBody,
    })

  addEx('op_owner_match', 'org_a_owner', 'owner', 200, matchBody, '{"result":{"data":{"json":{"ok":true}}}}')
  addEx('op_owner_shadow', 'org_a_owner', 'owner', 200, otherBody, '{"result":{"data":{"json":{"ok":true}}}}')
  addEx('op_admin_recent', 'org_a_admin', 'admin', 200, matchBody, '{"result":{"data":{"json":{"ok":true}}}}')
  addEx('op_owner_err', 'org_a_owner', 'owner', 200, matchBody, '{"error":{"json":{"message":"FORBIDDEN","data":{"code":"FORBIDDEN"}}}}')
  const termFact = addEx('op_probe', 'org_a_tier1', 'tier1_staff', 200, matchBody, '{"result":{"data":{"json":{"ok":true}}}}')

  const ownerPremise: IntraTenantRolePremise = {
    kind: 'whitebox_guard', hostVerified: true, operationKey: opKey,
    file: 'trpc/team.ts', line: 9, symbol: 'team.audit', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
  }
  const claim = buildOpaqueRoleRbacClaim({
    factLog, ordered: factLog.orderedExchanges(), termFact, operationKey: opKey, personas,
    ownerExchangeId: 'op_owner_shadow', hostRolePremises: [ownerPremise],
  })
  assert.ok(claim)
  assert.equal(claim.privilegedControlExchangeId, 'op_owner_match', 'must reject different-body shadow, lower-rank admin, and typed-error 200')

  // Clean twin: no matching-body 2xx exchange -> privilegedControlExchangeId is undefined (0 FP).
  const mismatchLog = new HostFactLog()
  mismatchLog.recordExchange({
    exchangeId: 'm_shadow', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/trpc/team.audit',
    actor: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner', status: 200,
    requestHeaders: { 'content-type': 'application/json' }, responseHeaders: { 'content-type': 'application/json' },
    rawRequestBody: otherBody, rawResponseBody: '{"result":{"data":{"json":{"ok":true}}}}',
  })
  const mTerm = mismatchLog.recordExchange({
    exchangeId: 'm_probe', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/trpc/team.audit',
    actor: 'org_a_tier1', actorTenant: 'org-a', actorRole: 'tier1_staff' as FactRole, status: 200,
    requestHeaders: { 'content-type': 'application/json' }, responseHeaders: { 'content-type': 'application/json' },
    rawRequestBody: matchBody, rawResponseBody: '{"result":{"data":{"json":{"ok":true}}}}',
  })
  const cleanClaim = buildOpaqueRoleRbacClaim({
    factLog: mismatchLog, ordered: mismatchLog.orderedExchanges(), termFact: mTerm, operationKey: opKey, personas,
    hostRolePremises: [ownerPremise],
  })
  assert.ok(cleanClaim)
  assert.equal(cleanClaim.privilegedControlExchangeId, undefined)
})
