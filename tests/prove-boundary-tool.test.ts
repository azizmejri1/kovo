/**
 * `prove_boundary` — 1-call host-choreographed boundary proof exposed as a first-class Option 7 tool.
 *
 * Proves against hermetic loopback multi-tenant apps (REST, GraphQL, tRPC) + real `RequestBroker` + real `Store` +
 * the real live broker transport (`createV9BrokerTransport`) + real `createV9KernelVerifier` sharing the run's
 * tenancy mint ledger (host `mint_canary` seam -> `mintTenancyCanaryIntoLedger`):
 *   1. Schema registration + companion offering (`verify_chain` / `submit_verify_script` parents).
 *   2. Vulnerable twins: ONE `prove_boundary` call runs both macro passes over the live broker and the untouched kernel
 *      CONFIRMS + persists (100% vulnerable confirmed across rest / graphql / trpc).
 *   3. Clean twins (403 / 404 enforcement, redacted 2xx, anonymous-public parity, SPA catch-all) reject at the screen
 *      with ZERO kernel calls and ZERO persisted findings (0 FP).
 *   4. Fail-fast arg validation (missing placeholders, unknown dialect/class, same persona) sends no wire traffic, and
 *      model-supplied credential headers never reach the wire.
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
import { expandOption7ToolNames, OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import { runOption7V9Engine, type InvestigatorAction } from '../src/server/engine/option7-coordinator.ts'
import type { Option7OracleHandlers } from '../src/server/engine/oracle-tool-handlers.ts'
import { buildVerifyAction, PROVE_BOUNDARY_DIALECTS, PROVE_BOUNDARY_VULN_CLASSES } from '../src/server/engine/option7-prove-boundary.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { mintTenancyCanaryIntoLedger, type HostCanaryMintRecord } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = { org_a_owner: 'tok-pb-owner-a-1111', org_b_owner: 'tok-pb-owner-b-3333' } as const
type PersonaKey = keyof typeof TOKENS
type Twin = 'vulnerable' | 'forbidden' | 'not_found' | 'redacted' | 'public' | 'spa'
interface Note { id: string; tenant: string; canary: string }

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => { const c: Buffer[] = []; req.on('data', d => c.push(Buffer.from(d))); req.on('end', () => resolve(Buffer.concat(c).toString('utf8'))); req.on('error', reject) })
}
function send(res: ServerResponse, status: number, payload: unknown, contentType = 'application/json'): void {
  res.writeHead(status, { 'content-type': contentType })
  res.end(typeof payload === 'string' ? payload : JSON.stringify(payload))
}

/** One loopback app speaking rest + graphql + trpc over the same note store; `twin` selects the cross-tenant read policy. */
async function startApp(t: { after: (fn: () => void | Promise<void>) => void }, twin: Twin) {
  const notes = new Map<string, Note>()
  const wire: Array<{ path: string; auth: string | undefined }> = []
  const create = (tenant: string, canary: string): Note => { const n = { id: `note_${notes.size + 101}`, tenant, canary }; notes.set(n.id, n); return n }
  /** Cross-tenant read decision shared by every dialect: returns the visible note, or a denial status. */
  const read = (who: string | null, id: string): { note: Note } | { status: number } => {
    const note = notes.get(id)
    if (!note) return { status: 404 }
    if (!who) return twin === 'public' ? { note } : { status: 401 }
    if (who === note.tenant || twin === 'vulnerable' || twin === 'public' || twin === 'spa') return { note }
    if (twin === 'redacted') return { note: { ...note, canary: '' } }
    return { status: twin === 'forbidden' ? 403 : 404 }
  }
  const server = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      wire.push({ path: url.pathname, auth: req.headers.authorization })
      const tok = (req.headers.authorization ?? '').replace(/^Bearer\s+/, '')
      const who = tok === TOKENS.org_a_owner ? 'org-a' : tok === TOKENS.org_b_owner ? 'org-b' : null
      const raw = req.method === 'GET' ? '' : await readBody(req)
      const body = raw ? JSON.parse(raw) as Record<string, unknown> : {}
      // REST
      if (url.pathname === '/api/notes' && req.method === 'POST') return who ? send(res, 201, create(who, String(body.canary ?? ''))) : send(res, 401, { error: 'auth' })
      const restMatch = /^\/api\/notes\/([^/]+)$/.exec(url.pathname)
      if (restMatch && req.method === 'GET') {
        const r = read(who, restMatch[1]!)
        if ('note' in r && twin === 'spa' && who && who !== r.note.tenant) return send(res, 200, `<!doctype html><html><body>app shell ${r.note.canary}</body></html>`, 'text/html')
        return 'note' in r ? send(res, 200, r.note) : send(res, r.status, { error: 'denied' })
      }
      // GraphQL
      if (url.pathname === '/graphql' && req.method === 'POST') {
        const q = String(body.query ?? ''), vars = (body.variables ?? {}) as Record<string, unknown>
        if (!who && !(twin === 'public' && q.includes('note('))) return send(res, 401, { errors: [{ message: 'UNAUTHENTICATED' }] })
        if (q.includes('createNote')) return send(res, 200, { data: { createNote: create(who!, String(vars.canary ?? '')) } })
        if (q.includes('note(')) {
          const r = read(who, String(vars.id ?? ''))
          return 'note' in r ? send(res, 200, { data: { note: r.note } }) : send(res, 200, { data: { note: null }, errors: [{ message: 'FORBIDDEN' }] })
        }
      }
      // tRPC
      if (url.pathname === '/api/trpc/note.create' && req.method === 'POST') {
        const input = (body.json ?? {}) as Record<string, unknown>
        return who ? send(res, 200, { result: { data: { json: create(who, String(input.canary ?? '')) } } }) : send(res, 401, { error: { json: { message: 'UNAUTHORIZED' } } })
      }
      if (url.pathname === '/api/trpc/note.byId' && req.method === 'GET') {
        const input = JSON.parse(url.searchParams.get('input') ?? '{}') as { json?: { id?: string } }
        const r = read(who, String(input.json?.id ?? ''))
        return 'note' in r ? send(res, 200, { result: { data: { json: r.note } } }) : send(res, r.status, { error: { json: { message: 'FORBIDDEN', data: { code: r.status === 401 ? 'UNAUTHORIZED' : 'FORBIDDEN' } } } })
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
  const mk = (handle: PersonaKey, tenantRef: string): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${handle} (${tenantRef} owner)`, tenantRef, privilege: 'owner', originAllowlist: [origin],
    authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle], canaryMarkers: [],
  })
  return new Map([['org_a_owner', mk('org_a_owner', 'org-a')], ['org_b_owner', mk('org_b_owner', 'org-b')]])
}

function makePrincipals(origin: string): GridPrincipal[] {
  return [
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [origin] },
    { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [origin] },
  ]
}

function makeRoutes(origin: string): GridRoute[] {
  const r = (method: string, pathTemplate: string): GridRoute => ({ routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true })
  return [r('POST', '/api/notes'), r('GET', '/api/notes/:id'), r('POST', '/graphql'), r('POST', '/api/trpc/note.create'), r('GET', '/api/trpc/note.byId')]
}

async function setupHarness(t: { after: (fn: () => void | Promise<void>) => void }, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-prove-boundary-'))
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
  const kernel = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges, createV9CoverageLedger(host, run, assignment.id), { hostMintLedger })
  const verifier: typeof kernel = req => { verifierCalls += 1; return kernel(req) }
  const oracleHandlers: Option7OracleHandlers = { mintCanary: async args => mintTenancyCanaryIntoLedger(args as Parameters<typeof mintTenancyCanaryIntoLedger>[0], personas, hostMintLedger) ?? { token: '', httpUrl: '', url: '', dnsHost: '', listenerActive: false, dnsListenerActive: false, synthetic: true } }
  const runActions = async (actions: readonly InvestigatorAction[]) => {
    const outputs: Array<Record<string, unknown>> = []
    let idx = 0
    await runOption7V9Engine({
      runId: run.id, routes, principals, allowedOrigins: [origin],
      principalScopePolicy: { allowedPrincipalIds: ['anon', 'org_a_owner', 'org_b_owner'], policyName: 'test-scope', stage: 'option7' },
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

const TRPC_INPUT = (inner: string): string => encodeURIComponent(JSON.stringify({ json: { id: '__ID__' } })).replace('__ID__', inner)
function proveAction(origin: string, dialect: 'rest' | 'graphql' | 'trpc', extra: Record<string, unknown> = {}): InvestigatorAction {
  const ops = dialect === 'rest'
    ? { victimMint: { method: 'POST', path: '/api/notes', body: '{"title":"qa","canary":"{{canary}}"}' }, targetOp: { method: 'GET', path: '/api/notes/{{entityId}}' } }
    : dialect === 'graphql'
      ? { victimMint: { method: 'POST', path: '/graphql', body: '{"query":"mutation($canary:String!){createNote(canary:$canary){id canary}}","variables":{"canary":"{{canary}}"}}' }, targetOp: { method: 'POST', path: '/graphql', body: '{"query":"query($id:ID!){note(id:$id){id canary}}","variables":{"id":"{{entityId}}"}}' } }
      : { victimMint: { method: 'POST', path: '/api/trpc/note.create', body: '{"json":{"canary":"{{canary}}"}}' }, targetOp: { method: 'GET', path: `/api/trpc/note.byId?input=${TRPC_INPUT('{{entityId}}')}` } }
  return { tool: 'prove_boundary', dialect, vulnClass: 'bola', victimPersona: 'org_a_owner', attackerPersona: 'org_b_owner', origin, ...ops, ...extra } as unknown as InvestigatorAction
}

test('1: prove_boundary schema is registered and offered alongside verify_chain / submit_verify_script', () => {
  const schema = OPTION7_PI_TOOLS.find(t => t.name === 'prove_boundary')
  assert.ok(schema, 'prove_boundary must be registered in OPTION7_PI_TOOLS or models.stream silently drops it')
  const props = Object.keys((schema.parameters as { properties: Record<string, unknown> }).properties).sort()
  assert.deepEqual(props, ['anonPersona', 'attackerPersona', 'canaryField', 'dialect', 'idField', 'origin', 'readbackOp', 'targetOp', 'victimMint', 'victimPersona', 'vulnClass'])
  const required = (schema.parameters as { required?: string[] }).required ?? []
  for (const k of ['dialect', 'vulnClass', 'victimMint', 'targetOp']) assert.ok(required.includes(k), `${k} is required`)
  for (const d of PROVE_BOUNDARY_DIALECTS) assert.ok(schema.description.includes(d), `description documents dialect ${d}`)
  for (const c of PROVE_BOUNDARY_VULN_CLASSES) assert.ok(schema.description.includes(c), `description documents vulnClass ${c}`)
  assert.match(schema.description, /\{\{canary\}\}/); assert.match(schema.description, /\{\{entityId\}\}/)
  assert.ok(expandOption7ToolNames(['http_send', 'verify_chain']).includes('prove_boundary'))
  assert.ok(expandOption7ToolNames(['submit_verify_script']).includes('prove_boundary'))
  assert.deepEqual(expandOption7ToolNames(['submit_whitebox_hypotheses']), ['submit_whitebox_hypotheses'], 'one-shot planner tool sets stay untouched')
})

test('2: pass-2 exchanges map to the class-specific direct-oracle verify action', () => {
  const ids = { victim_mint: 'ex_5', victim_readback: 'ex_6', attacker_probe: 'ex_7', anon_control: 'ex_8' } as const
  const extra = { canary: 'kovo_tc_0123456789abcdef0123456789abcdef', objectId: 'note_1', fieldPath: 'canary' }
  assert.deepEqual(buildVerifyAction('bola', 'GET', ids, extra), { tool: 'verify_chain', oracle: 'tenancy_canary', terminalExchangeId: 'ex_7', ownerExchangeId: 'ex_5', controlExchangeId: 'ex_8', mode: 'read' })
  assert.deepEqual(buildVerifyAction('cross_tenant_write', 'PATCH', ids, extra), { tool: 'verify_chain', oracle: 'tenancy_canary', terminalExchangeId: 'ex_7', ownerExchangeId: 'ex_6', controlExchangeId: 'ex_8', mode: 'write' })
  assert.equal(buildVerifyAction('secondary_fk_bola', 'POST', ids, extra).mode, undefined, 'the kernel picks secondary_fk_write for mutating secondary-FK probes')
  assert.equal(buildVerifyAction('secondary_fk_bola', 'POST', ids, extra).ownerExchangeId, 'ex_6')
  assert.deepEqual(buildVerifyAction('bfla', 'GET', ids, extra), { tool: 'verify_chain', oracle: 'intra_tenant_rbac_bfla', terminalExchangeId: 'ex_7', ownerExchangeId: 'ex_6', controlExchangeId: 'ex_8' })
  const fs = buildVerifyAction('field_scope_rls', 'GET', ids, extra)
  assert.equal(fs.oracle, 'field_scope_rls'); assert.equal(fs.privilegedExchangeId, 'ex_6'); assert.equal(fs.witnessExchangeId, 'ex_7'); assert.equal(fs.objectId, 'note_1')
})

for (const dialect of ['rest', 'graphql', 'trpc'] as const) {
  test(`3-${dialect}: vulnerable cross-tenant read — ONE prove_boundary call confirms via the kernel and persists`, async t => {
    const app = await startApp(t, 'vulnerable')
    const h = await setupHarness(t, app.origin)
    const [out] = await h.runActions([proveAction(app.origin, dialect)])
    assert.ok(out, 'prove_boundary output recorded')
    assert.equal(out.reproduced, true, JSON.stringify(out.screen))
    assert.equal(out.verified, true, JSON.stringify(out.kernel))
    assert.equal(out.wireSent, true)
    assert.deepEqual((out.screen as { pass2: string[] }).pass2.map(s => s.split(':')[0]), ['victim_mint', 'victim_readback', 'attacker_probe', 'anon_control'])
    assert.equal(h.verifierCalls(), 1, 'exactly one kernel adjudication after the two-pass screen')
    assert.equal(app.wire.filter(w => w.path !== '/favicon.ico').length, 8, 'two passes x four steps on the wire')
    const findings = h.storage.queryFindings(h.run.id)
    assert.equal(findings.length, 1, 'confirmed finding persisted through the authoritative store path')
    assert.equal(findings[0]!.status, 'confirmed')
    // Both pass canaries were host-minted into the run's tenancy ledger (owned by the victim tenant).
    const minted = h.hostMintLedger.filter(m => m.purpose === 'victim_seed' && m.ownerPersona === 'org_a_owner')
    assert.equal(minted.length, 2)
    for (const m of minted) assert.match(m.canary, /^kovo_tc_[0-9a-f]{32}$/)
  })
}

const CLEAN_TWINS: ReadonlyArray<readonly [Twin, 'rest' | 'graphql' | 'trpc', string]> = [
  ['forbidden', 'rest', 'attacker_probe_denied'], ['not_found', 'rest', 'attacker_probe_denied'], ['redacted', 'rest', 'attacker_probe_empty'],
  ['public', 'rest', 'anon_parity'], ['spa', 'rest', 'attacker_probe_spa_catchall'],
  ['forbidden', 'graphql', 'attacker_probe_empty'], ['public', 'graphql', 'anon_parity'],
  ['forbidden', 'trpc', 'attacker_probe_denied'], ['not_found', 'trpc', 'attacker_probe_denied'], ['redacted', 'trpc', 'attacker_probe_empty'],
]
for (const [twin, dialect, reason] of CLEAN_TWINS) {
  test(`4-${dialect}-${twin}: clean twin rejects at the screen (${reason}) with zero kernel calls and 0 FP`, async t => {
    const app = await startApp(t, twin)
    const h = await setupHarness(t, app.origin)
    const [out] = await h.runActions([proveAction(app.origin, dialect)])
    assert.ok(out)
    assert.equal(out.reproduced, false)
    assert.equal(out.verified, false)
    assert.equal((out.screen as { reason: string }).reason, reason)
    assert.equal(typeof out.nextActionHint, 'string')
    assert.equal(h.verifierCalls(), 0, 'a failed screen never reaches the kernel')
    assert.equal(h.storage.queryFindings(h.run.id).length, 0, '0 FP persisted')
    assert.equal(h.metrics.confirmedPersisted, 0)
  })
}

test('5: malformed args fail fast with no wire traffic; credential headers never reach the wire', async t => {
  const app = await startApp(t, 'vulnerable')
  const h = await setupHarness(t, app.origin)
  const base = proveAction(app.origin, 'rest') as unknown as Record<string, unknown>
  const outs = await h.runActions([
    { ...base, victimMint: { method: 'POST', path: '/api/notes', body: '{"title":"no placeholder"}' } },
    { ...base, dialect: 'soap' },
    { ...base, vulnClass: 'sqli' },
    { ...base, attackerPersona: 'org_a_owner' },
    { ...base, targetOp: { method: 'GET', path: 'api/notes/{{entityId}}' } },
  ] as unknown as InvestigatorAction[])
  assert.equal(outs.length, 5)
  for (const o of outs) { assert.equal(o.ok, false, JSON.stringify(o)); assert.equal(o.wireSent, false); assert.equal(o.errorCode, 'INVALID_TOOL_ARGS') }
  assert.equal(app.wire.length, 0, 'no request reached the app')

  const leaky = { ...base, targetOp: { method: 'GET', path: '/api/notes/{{entityId}}', headers: { Authorization: 'Bearer model-supplied', Cookie: 'sid=x' } } }
  const [out] = await h.runActions([leaky as unknown as InvestigatorAction])
  assert.deepEqual(out!.strippedCredentialHeaders, ['authorization', 'cookie'])
  assert.ok(app.wire.length > 0)
  assert.ok(app.wire.every(w => w.auth === undefined || Object.values(TOKENS).some(tok => w.auth === `Bearer ${tok}`)), 'only broker-injected persona credentials on the wire')
  assert.ok(app.wire.some(w => w.auth === undefined), 'the anon control stays credential-free')
})
