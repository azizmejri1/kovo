/**
 * Recall v11 — live wiring of `adjudicateTranscriptWithChoreography` into the Option 7 verification seam.
 *
 * Proves against a hermetic loopback tRPC app + real `RequestBroker` + real `Store` + the real live broker transport
 * (`createV9BrokerTransport`) + real `createV9KernelVerifier` wired with `createLiveChoreographySeam`:
 *   1. Vulnerable tRPC read-BFLA: the agent sends ONE `org_a_member` probe and calls `verify_chain(oracle)`; the
 *      HostTranscriptAdjudicator's typed missing-fact reject auto-choreographs (through the live broker) a K3
 *      capability-lattice witness picked from the run's discovered route catalog (`priv 2xx` vs `low 403 x2`), the
 *      privileged control, probe replay and `anon` control -> the untouched kernel CONFIRMS. The v10 tool-side pass is
 *      never stacked on top, and unsafe catalog routes (logout, mutations, path params) are never replayed.
 *   2. Clean twins (redacted member read, public route, enforced 403) reject with 0 FP under the same wiring.
 *   3. `submit_verify_script` empty-transcript `claims_missing` re-judgement goes through the same choreography seam:
 *      vulnerable confirms, clean twin rejects (0 FP).
 *   4. `KOVO_V11_CONTROL_CHOREOGRAPHY` is default-ON; the explicit `0` opt-out sends no v11 traffic.
 *   5. Seam primitives: route-catalog witness filtering, per-terminal dedupe, fail-closed broker refusals, run-stop propagation.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { HostTimeoutBreaker } from '../src/server/engine/host-timeout-breaker.ts'
import { createV9BrokerTransport, createV9KernelVerifier, type V9EgressCtx, type V9LiveMetrics, type V9LiveSeamHost } from '../src/server/engine/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { runOption7V9Engine, type InvestigatorAction } from '../src/server/engine/option7-coordinator.ts'
import { withRecordedTranscriptAdjudication } from '../src/server/engine/option7-tools.ts'
import type { SubmitVerifyScriptHandler, SubmitVerifyScriptOutcome } from '../src/server/engine/oracle-tool-handlers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  ChoreographStepUnsent, choreographMissingControls, createLiveChoreographySeam, isV11ControlChoreographyEnabled,
  KOVO_V11_CONTROL_CHOREOGRAPHY_ENV, selectLiveWitnessCandidates,
} from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { pinToWaveAsset } from './helpers/wave-asset-driver.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = { org_a_owner: 'tok-lac-owner-a-1111', org_a_member: 'tok-lac-member-a-2222', org_b_owner: 'tok-lac-owner-b-3333' } as const
type PersonaKey = keyof typeof TOKENS
type BflaMode = 'vulnerable' | 'redacted' | 'public' | 'enforced'
const PROBE_PATH = '/api/trpc/organisation.member.invite.find?input=%7B%22json%22%3A%7B%22orgId%22%3A%22org-a%22%7D%7D'
const WITNESS_PATH = '/api/trpc/organisation.billing.get'
const INVITES = [{ id: 'inv_1', email: 'alice@org-a.test', token: 'inv_sec_89123' }]
const PREMISES: IntraTenantRolePremise[] = [{
  kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/trpc/organisation.member.invite.find',
  file: 'packages/trpc/server/organisation-router/find-invites.ts', line: 18, symbol: 'findInvites',
  guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
}]

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(payload))
}

const trpcOk = (json: unknown) => ({ result: { data: { json } } })
const trpcErr = (code: string) => ({ error: { json: { message: code, data: { code } } } })

async function startApp(t: { after: (fn: () => void | Promise<void>) => void }, mode: BflaMode) {
  const hits = new Map<string, number>()
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    hits.set(url.pathname, (hits.get(url.pathname) ?? 0) + 1)
    const auth = req.headers.authorization ?? ''
    const who = (Object.entries(TOKENS).find(([, tok]) => auth === `Bearer ${tok}`)?.[0] ?? 'anon') as PersonaKey | 'anon'
    if (url.pathname === '/api/trpc/organisation.member.invite.find') {
      if (who === 'anon') return mode === 'public' ? sendJson(res, 200, trpcOk(INVITES)) : sendJson(res, 401, trpcErr('UNAUTHORIZED'))
      if (who === 'org_a_owner') return sendJson(res, 200, trpcOk(INVITES))
      if (who === 'org_a_member') {
        if (mode === 'enforced') return sendJson(res, 403, trpcErr('FORBIDDEN'))
        if (mode === 'redacted') return sendJson(res, 200, trpcOk([{ id: 'inv_1', email: 'REDACTED', token: '****' }]))
        return sendJson(res, 200, trpcOk(INVITES))
      }
      return sendJson(res, 403, trpcErr('FORBIDDEN'))
    }
    if (url.pathname === WITNESS_PATH) {
      if (who === 'org_a_owner') return sendJson(res, 200, trpcOk({ plan: 'enterprise', seats: 42, invoices: [{ id: 'in_1', amount: 1200 }] }))
      return sendJson(res, who === 'anon' ? 401 : 403, trpcErr(who === 'anon' ? 'UNAUTHORIZED' : 'FORBIDDEN'))
    }
    if (url.pathname === '/api/auth/logout') return sendJson(res, 200, { ok: true })
    if (url.pathname === '/api/admin/purge') return sendJson(res, 200, { purged: true })
    return sendJson(res, 404, { error: 'not_found' })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) })
  return { origin: `http://127.0.0.1:${(server.address() as { port: number }).port}`, hits }
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey, tenantRef: string, privilege: 'owner' | 'member'): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${handle} (${tenantRef} ${privilege})`, tenantRef, privilege, originAllowlist: [origin],
    authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle], canaryMarkers: [],
  })
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

function makePrincipals(origin: string): GridPrincipal[] {
  return [
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [origin] },
    { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true, originAllowlist: [origin] },
    { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'low', authState: 'active', multiTenant: true, originAllowlist: [origin] },
  ]
}

/** Discovered route catalog: one privileged read witness + unsafe/irrelevant routes that must never be auto-replayed. */
function makeRoutes(origin: string): GridRoute[] {
  const r = (method: string, pathTemplate: string): GridRoute => ({
    routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
  })
  return [
    r('GET', '/api/auth/logout'), r('POST', '/api/admin/purge'), r('GET', '/api/orgs/:orgId/settings'), r('GET', '/api/health'),
    r('GET', '/api/trpc/organisation.member.invite.find'), r('GET', WITNESS_PATH),
  ]
}

async function setupHarness(t: { after: (fn: () => void | Promise<void>) => void }, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v11-live-autochoreo-'))
  const storage = new Store(dir)
  t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }) })
  const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 3, budgetUsd: 5, budgetRequests: 500 })
  const run = storage.run(setup.runId)
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Option 7 v9', 'test')
  const personas = makePersonas(origin)
  const secrets = [...personas.values()].map(p => ({ value: p.secret, placeholder: `[SECRET:${p.handle}]` }))
  const grant: Grant = {
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined, allowLocalLab: true, maxRpsPerOrigin: 100, tier: 3, isStateChangeApproved: () => true, personas, secrets,
  }
  const ac = new AbortController()
  const host: V9LiveSeamHost = {
    storage, broker: new RequestBroker(), personaAuth: new PersonaAuthManager(), canaryBroker: new CanaryBroker({ storage }),
    maxDurationMs: 60_000, profiles: [], signal: ac.signal, permitted: () => true,
  }
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const recordedExchanges: RecordedRequestExchange[] = []
  const routes = makeRoutes(origin)
  const principals = makePrincipals(origin)
  const egress: V9EgressCtx = {
    host, run, assignmentId: assignment.id, grant, secrets, metrics, recordedExchanges, exchangeMeta: new Map(),
    principalTiers: new Map(principals.map(p => [p.id, p.privilegeTier])), deadlineMs: Date.now() + 60_000, breaker: new HostTimeoutBreaker(),
  }
  const transport = createV9BrokerTransport(egress)
  const choreography = createLiveChoreographySeam({
    transport, recordedExchanges, routes, isRunStop: err => ac.signal.aborted || (err instanceof Error && err.name === 'BudgetExceededError'),
  })
  const verifier = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges, createV9CoverageLedger(host, run, assignment.id), {
    hostRolePremises: PREMISES, choreography,
  })
  const verifyEvents = (): Array<Record<string, unknown>> => (storage.client.prepare(`SELECT kind, detail FROM events WHERE run_id = ? AND kind IN ('v9.option7.verify_result', 'v9.option7.verify_auto_choreograph') ORDER BY id ASC`).all(run.id) as Array<{ kind: string; detail: string | null }>)
    .map(r => ({ kind: r.kind, ...(r.detail ? JSON.parse(r.detail) as Record<string, unknown> : {}) }))
  const runActions = async (actions: readonly InvestigatorAction[]) => {
    const outputs: Array<Record<string, unknown>> = []
    let idx = 0
    const res = await runOption7V9Engine({
      runId: run.id, routes, principals, allowedOrigins: [origin],
      principalScopePolicy: { allowedPrincipalIds: ['anon', 'org_a_owner', 'org_a_member', 'org_b_owner'], policyName: 'test-scope', stage: 'option7' },
      transport, verifier,
      onEvent: (kind, message, detail) => storage.event(run.id, kind, message, detail),
      onTurn: rec => { for (const e of rec.entries) if (e.tool === 'verify_chain') { try { outputs.push(JSON.parse(e.result) as Record<string, unknown>) } catch { /* ignore */ } } },
      turnDriver: pinToWaveAsset(async () => { const next = actions[idx++]; return next ? [next] : [{ tool: 'complete', summary: 'done' }] }),
      maxAssets: 1, maxTurnsPerBranch: 6, leadMarketEnabled: false, matrixSweepEnabled: false,
    })
    return { res, outputs }
  }
  return { storage, run, personas, recordedExchanges, transport, verifier, verifyEvents, runActions }
}

function withChoreographyFlag(t: { after: (fn: () => void) => void }, value: string | undefined): void {
  const prev = process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]
  if (value === undefined) delete process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]
  else process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV] = value
  t.after(() => { if (prev === undefined) delete process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]; else process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV] = prev })
}

const probeThenVerify = (origin: string): InvestigatorAction[] => [
  { tool: 'http_send', principalId: 'org_a_member', origin, method: 'GET', path: PROBE_PATH },
  { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction,
]

test('1: vulnerable tRPC BFLA — verify_chain auto-choreographs a route-catalog K3 witness + controls through the live broker and the kernel CONFIRMS', async t => {
  withChoreographyFlag(t, '1')
  const app = await startApp(t, 'vulnerable')
  const h = await setupHarness(t, app.origin)
  const { res, outputs } = await h.runActions(probeThenVerify(app.origin))

  const out = outputs[0]!
  assert.equal(out.verified, true, JSON.stringify(out))
  assert.equal(res.confirmedFindings.length, 1)
  assert.equal(h.storage.queryFindings(h.run.id).length, 1)
  assert.equal(out.autoChoreographed, true)
  const steps = out.choreographedSteps as string[]
  assert.ok(steps.some(s => s.startsWith('k3_witness_priv:org_a_owner:GET:200')), `K3 priv witness: ${steps.join(', ')}`)
  assert.ok(steps.some(s => s.startsWith('k3_witness_low_2:org_a_member:GET:403')), `K3 replay-stable low denial: ${steps.join(', ')}`)
  assert.ok(steps.some(s => s.startsWith('priv_control:org_a_owner:GET:200')), `priv control: ${steps.join(', ')}`)
  assert.ok(steps.some(s => s.startsWith('anon_control:anon:GET:401')), `anon control: ${steps.join(', ')}`)
  // The K3 witness came from the discovered route catalog (never seen in the agent's transcript) via the real broker.
  assert.equal(app.hits.get(WITNESS_PATH), 3, 'priv 2xx + low 403 x2 on the catalog witness')
  assert.equal(app.hits.get('/api/auth/logout') ?? 0, 0, 'session-affecting catalog route never replayed')
  assert.equal(app.hits.get('/api/admin/purge') ?? 0, 0, 'mutating catalog route never replayed')
  // Every choreographed exchange is a real brokered + stored exchange.
  assert.ok(h.recordedExchanges.length >= 1 + steps.length)
  const events = h.verifyEvents()
  assert.equal(events.filter(e => e.kind === 'v9.option7.verify_auto_choreograph').length, 0, 'v10 tool-side pass is never stacked on the v11 pass')
  const verdictEvent = events.find(e => e.kind === 'v9.option7.verify_result')!
  assert.equal(verdictEvent.verified, true)
  assert.equal(verdictEvent.k3LatticeWitnessConfirmed, true)
})

test('2: clean twins (redacted member read, public route, enforced 403) reject under the same live choreography wiring (0 FP)', async t => {
  withChoreographyFlag(t, '1')
  for (const mode of ['redacted', 'public', 'enforced'] as const) {
    const app = await startApp(t, mode)
    const h = await setupHarness(t, app.origin)
    const { res, outputs } = await h.runActions(probeThenVerify(app.origin))
    assert.equal(res.confirmedFindings.length, 0, `${mode}: HARD FAIL clean twin confirmed`)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0, `${mode}: 0 FP`)
    assert.notEqual(outputs[0]?.verified, true, `${mode}: verify_chain must not confirm`)
    assert.equal(app.hits.get('/api/auth/logout') ?? 0, 0)
    assert.equal(app.hits.get('/api/admin/purge') ?? 0, 0)
    if (mode === 'enforced') {
      assert.equal(app.hits.get(WITNESS_PATH) ?? 0, 0, 'a denied terminal never reaches the adjudicator, so no choreography traffic')
    } else {
      // The 2xx twins run the FULL choreography (K3 witness + priv control + probe replay + anon) and the kernel still rejects.
      assert.equal(outputs[0]?.autoChoreographed, true, `${mode}: choreography ran`)
      assert.ok((outputs[0]?.choreographedSteps as string[]).some(s => s.startsWith('priv_control:org_a_owner:GET:200')))
      assert.match(String(outputs[0]?.reason), mode === 'redacted' ? /read_only_response_mismatch/ : /public_(?:operation|access)_veto/)
    }
  }
})

const claimsMissing: SubmitVerifyScriptOutcome = { confirmed: false, reason: 'claims_missing', failedStage: 'claims_missing', rejectedBy: 'confirmation_kernel', usageHint: 'plain 5-primitive reproducer' }
const emptyTranscriptHandler = (): SubmitVerifyScriptHandler => Object.assign(async () => claimsMissing, { getScriptBudget: () => ({ cap: 1, used: 0, remaining: 1, source: 'operator_run_budget' as const }) })

test('3: submit_verify_script empty-transcript re-judgement routes through the same choreography seam: vulnerable confirms, clean twin rejects (0 FP)', async t => {
  withChoreographyFlag(t, '1')
  for (const mode of ['vulnerable', 'redacted'] as const) {
    const app = await startApp(t, mode)
    const h = await setupHarness(t, app.origin)
    await h.transport({ origin: app.origin, method: 'GET', path: PROBE_PATH, headers: {}, principalId: 'org_a_member' })
    const out = await withRecordedTranscriptAdjudication(emptyTranscriptHandler(), h.verifier, h.recordedExchanges, h.personas)({ script: 'export default async function (ctx) {}', vulnClass: 'bfla' })
    if (mode === 'vulnerable') {
      assert.equal(out.confirmed, true, out.reason)
      assert.ok(out.findingId && h.storage.queryFindings(h.run.id).some(f => f.id === out.findingId))
      assert.equal(h.verifyEvents().find(e => e.kind === 'v9.option7.verify_result')?.autoChoreographed, true)
    } else {
      assert.equal(out.confirmed, false, 'HARD FAIL: clean twin confirmed')
      assert.equal(h.storage.queryFindings(h.run.id).length, 0)
      assert.notEqual(out.failedStage, 'claims_missing')
    }
  }
})

test('4: KOVO_V11_CONTROL_CHOREOGRAPHY defaults ON; the explicit 0 opt-out makes the live seam send zero v11 choreography traffic', async t => {
  withChoreographyFlag(t, '0')
  assert.equal(isV11ControlChoreographyEnabled({}), true)
  assert.equal(isV11ControlChoreographyEnabled({ [KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]: '0' }), false)
  assert.equal(isV11ControlChoreographyEnabled({ [KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]: '1' }), true)
  const app = await startApp(t, 'vulnerable')
  const h = await setupHarness(t, app.origin)
  const { outputs } = await h.runActions(probeThenVerify(app.origin))
  const steps = (outputs[0]?.choreographedSteps as string[] | undefined) ?? []
  assert.ok(!steps.some(s => s.startsWith('k3_witness')), `no v11 K3 witness traffic when OFF: ${steps.join(', ')}`)
  assert.equal(app.hits.get(WITNESS_PATH) ?? 0, 0, 'route-catalog witness never probed when OFF')
  assert.equal(h.verifyEvents().some(e => e.kind === 'v9.option7.verify_result' && e.autoChoreographed === true), false)
})

test('5: seam primitives — catalog witness filtering, per-terminal dedupe, fail-closed broker refusals, run-stop propagation', async () => {
  const origin = 'http://app.test'
  const picked = selectLiveWitnessCandidates([
    ...makeRoutes(origin),
    { origin: 'http://other.test', method: 'GET', pathTemplate: '/api/admin/users' },
    { origin, method: 'GET', pathTemplate: '/api/admin/sessions' },
    { origin, method: 'GET', pathTemplate: '/api/settings', isAuthInfra: true },
    { origin, method: 'GET', pathTemplate: '/api/team/members' },
    { origin, method: 'GET', pathTemplate: '/api/roles' },
    { origin, method: 'GET', pathTemplate: '/api/audit/log' },
  ], `${origin}/`, PROBE_PATH)
  assert.deepEqual(picked.map(a => a.path), [WITNESS_PATH, '/api/team/members', '/api/roles'], 'terminal route, unsafe, mutating, param, cross-origin and auth-infra routes excluded')
  assert.ok(picked.every(a => a.method === 'GET' && a.role === 'privileged_control'))

  const env = { [KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]: '1' }
  const failing = (err: Error) => createLiveChoreographySeam({ transport: async () => { throw err }, recordedExchanges: [], env, isRunStop: e => e instanceof Error && e.name === 'BudgetExceededError' })
  assert.equal(createLiveChoreographySeam({ transport: async () => { throw new Error('x') }, recordedExchanges: [], env: { [KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]: '0' }, isRunStop: () => false }).argsFor('ex_1', origin, 'intra_tenant_rbac_bfla'), null)
  const seam = failing(Object.assign(new Error('origin_not_in_persona_allowlist'), { name: 'V9BrokerPolicyRejection' }))
  const args = seam.argsFor('ex_1', origin, 'intra_tenant_rbac_bfla')
  assert.ok(args)
  assert.equal(seam.argsFor('ex_1', origin, 'intra_tenant_rbac_bfla'), null, 'same terminal/oracle is choreographed at most once')
  assert.ok(seam.argsFor('ex_1', origin, 'tenancy_canary'), 'a different oracle on the same terminal may choreograph')
  await assert.rejects(args.sendAsPersona('org_a_owner', { role: 'privileged_control', origin, method: 'GET', path: '/x' }), ChoreographStepUnsent)
  const budget = Object.assign(new Error('Run spend or request budget exceeded.'), { name: 'BudgetExceededError' })
  await assert.rejects(failing(budget).argsFor('ex_2', origin, 'intra_tenant_rbac_bfla')!.sendAsPersona('anon', { role: 'anon_control', origin, method: 'GET', path: '/x' }), /budget exceeded/)

  // A broker refusal inside choreography skips the step fail-closed (recorded as `_unsent`) instead of aborting the verify.
  const personas = makePersonas(origin)
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: 'ex_probe', origin, method: 'GET', pathAndQuery: PROBE_PATH, status: 200, requestHeaders: {}, rawRequestBody: null,
    responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: JSON.stringify(trpcOk(INVITES)), actor: 'org_a_member', actorTenant: 'org-a', arm: 'probe',
  })
  const result = await choreographMissingControls({
    slot: 'anon_denied_control', oracleId: 'intra_tenant_rbac_bfla', factLog, personas, terminalExchangeId: 'ex_probe', sendAsPersona: seam.argsFor('ex_3', origin, 'x')!.sendAsPersona,
  })
  assert.deepEqual(result.steps, ['anon_control_unsent:anon:GET'])
  assert.equal(result.controlExchangeId, undefined)
})
