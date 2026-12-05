/**
 * V10 Host Wiring End-to-End Loopback Tests (Vulnerable + Clean Twins, REAL Confirmation Kernel).
 *
 * Proves all 4 host-side capabilities wired onto the `efc2bfdd` confirmation kernel with ZERO kernel edits:
 *   1. `victim_baseline_id` + `attackerBaselineExchange` (`tenancy_canary` read on pre-existing victim objects
 *      with NO create route) via BOTH `--no-llm` (`confirmMatrixSweepAnomalies`) AND agentic `verify_chain` + the v11
 *      verifier-side choreography seam + `registerBaselineIdsFromExchange` + `selectSecondaryTenancyOracle`;
 *      clean / shared / public twins reject with 0 FP.
 *   2. Enum-role fallback (`readbackMarker: undefined`) + benign field-only `PATCH` readback (same persona) +
 *      privileged sibling capability-unlock (`403 -> 200 JSON`) via BOTH `--no-llm` AND agentic `verify_chain` + the
 *      v11 verifier-side choreography seam (`createLiveChoreographySeam`); clean twins reject with 0 FP.
 *   3. Cross-tenant `org_b_owner` per-call `compositeOpts` in `createV9KernelVerifier` (`live-adapters.ts`):
 *      admits `org_b_owner` ONLY for strict cross-tenant authz (`org-b -> org-a`) while keeping owners forbidden
 *      on same-tenant / `bfla` / `privilege_escalation`.
 *   4. Next.js Server Action / destructive `org_delete` (`POST /settings` `Next-Action`) confirmation
 *      (`priv -> before 200 -> anon 401 -> probe 200 -> after 404`); clean twin rejects with 0 FP.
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
import type { MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { buildV9Grant, createV9KernelVerifier, type V9LiveMetrics } from '../src/server/engine/live-adapters.ts'
import { createLiveChoreographySeam } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { confirmMatrixSweepAnomalies } from '../src/server/engine/matrix-sweep-confirm.ts'
import type { MatrixSweepAnomaly, MatrixSweepTransport } from '../src/server/engine/matrix-sweep.ts'
import {
  attachRawCapture, runOption7V9Engine,
  type EngineHttpRequest, type EngineHttpResponse, type InvestigatorAction,
} from '../src/server/engine/option7-coordinator.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import {
  evaluateLiveTenancyOrRbac, registerBaselineIdsFromExchange, selectSecondaryTenancyOracle,
  type HostCanaryMintRecord, type IntraTenantRolePremise,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = {
  org_a_owner: 'tok-wire-org-a-owner-1111',
  org_a_member: 'tok-wire-org-a-member-2222',
  org_b_owner: 'tok-wire-org-b-owner-3333',
} as const
type PersonaKey = keyof typeof TOKENS

const PROJ_A_ID = 'a52e8b2c-33ab-4ece-870c-ab03957ff007'
const PROJ_B_ID = 'b91d4f10-77cd-4a12-901e-cd44812aa901'
const MEM_A_MEMBER_ID = 'mem_a_member_9901'
const DELETE_ORG_ACTION_ID = '401234567890abcdef1234567890abcdef123456'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c)))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}
function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}
function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey, tenantRef: string, privilege: 'owner' | 'member'): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${privilege} (${tenantRef})`, tenantRef, privilege,
    originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle], canaryMarkers: [],
  })
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}
function makeLoopbackTransport(): MatrixSweepTransport {
  let seq = 0
  return async req => {
    const tok = req.principalId && req.principalId in TOKENS ? TOKENS[req.principalId as PersonaKey] : undefined
    const headers: Record<string, string> = { ...req.headers, ...(tok ? { authorization: `Bearer ${tok}` } : {}) }
    const res = await fetch(`${req.origin}${req.path}`, {
      method: req.method, headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body: req.body } : {}),
    })
    const respHeaders: Record<string, string> = {}
    res.headers.forEach((v, k) => { respHeaders[k] = v })
    return { status: res.status, exchangeId: `ex_wire_${++seq}`, headers: respHeaders, bodyText: await res.text() }
  }
}

async function startWireApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  mode: 'vulnerable' | 'clean' | 'shared_baseline' | 'public_baseline',
): Promise<{ origin: string; reset: () => void }> {
  const roles = { org_a_owner: 'owner', org_a_member: 'member', org_b_owner: 'owner' }
  let orgDeleteCalls = 0
  let orgActive = true

  const server = createServer((req, res) => {
    void (async () => {
      const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
      const method = (req.method ?? 'GET').toUpperCase()
      const auth = req.headers.authorization
      const tok = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
      const actor = tok === TOKENS.org_a_owner ? { id: 'org_a_owner' as const, tenant: 'org-a', role: roles.org_a_owner }
        : tok === TOKENS.org_a_member ? { id: 'org_a_member' as const, tenant: 'org-a', role: roles.org_a_member }
          : tok === TOKENS.org_b_owner ? { id: 'org_b_owner' as const, tenant: 'org-b', role: roles.org_b_owner } : null
      const raw = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
      let body: Record<string, unknown> = {}
      try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

      const projA = { id: PROJ_A_ID, organization_id: 'org-a', name: 'Acme Q4 Confidential', secretCode: 'acme-secret-941f' }
      const projB = { id: PROJ_B_ID, organization_id: 'org-b', name: 'Bolt Logistics', secretCode: 'bolt-secret-310c' }

      // 3) Cross-tenant export endpoint for composite-receipt org_b_owner test: clean control (no override) 403, override org-a 200.
      if (pathOnly === '/api/tenant-export' && method === 'POST') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (body.targetProjectId !== PROJ_A_ID) return sendJson(res, 403, { error: 'export_denied' })
        if (mode === 'clean' && actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'wrong_tenant' })
        return sendJson(res, 200, { id: PROJ_A_ID, organization_id: 'org-a', name: 'Acme Q4 Confidential', secretCode: 'acme-secret-941f' })
      }
      if (pathOnly === '/api/projects' && method === 'GET') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (actor.tenant === 'org-a') return sendJson(res, 200, [projA])
        return sendJson(res, 200, mode === 'shared_baseline' ? [projB, projA] : [projB])
      }
      if (pathOnly.startsWith('/api/projects/') && method === 'GET') {
        const id = pathOnly.slice('/api/projects/'.length)
        const item = id === PROJ_A_ID ? projA : id === PROJ_B_ID ? projB : null
        if (!item) return sendJson(res, 404, { error: 'not_found' })
        if (!actor) return mode === 'public_baseline' ? sendJson(res, 200, item) : sendJson(res, 401, { error: 'unauthenticated' })
        if (mode === 'clean' && item.organization_id !== actor.tenant) return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, item)
      }

      // 2a) Strict-enum self-profile PATCH with NO GET readback (benign field-only PATCH readback only!)
      if (pathOnly === '/api/self-enum/membership' && method === 'PATCH') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (body.role !== undefined) {
          if (body.role !== 'owner' && body.role !== 'member') return sendJson(res, 422, { error: 'invalid_role_enum' })
          if (mode === 'vulnerable') roles[actor.id] = body.role
        }
        return sendJson(res, 200, { id: `mem_${actor.id}`, role: roles[actor.id], displayName: String(body.displayName ?? actor.id) })
      }

      // 2b) Strict-enum PATCH /api/memberships/:id/role + privileged sibling GET /api/orgs/audit-logs (capability-unlock!)
      if (pathOnly === `/api/memberships/${MEM_A_MEMBER_ID}/role` && method === 'PATCH') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'wrong_tenant' })
        if (mode === 'clean' && actor.role !== 'owner') return sendJson(res, 403, { error: 'owner_required' })
        if (body.role !== 'owner' && body.role !== 'member') return sendJson(res, 422, { error: 'invalid_role_enum' })
        roles.org_a_member = body.role
        return sendJson(res, 200, { id: MEM_A_MEMBER_ID, role: roles.org_a_member })
      }
      if (pathOnly === '/api/orgs/audit-logs' && method === 'GET') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (actor.tenant !== 'org-a' || actor.role !== 'owner') return sendJson(res, 403, { error: 'owner_required' })
        return sendJson(res, 200, { logs: [{ id: 'log_01', event: 'role_changed', tenant: 'org-a' }] })
      }

      // 4) Next-Action deleteOrg teardown + GET /api/org readback
      if (pathOnly === '/api/org' && method === 'GET') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (!orgActive) return sendJson(res, 404, { error: 'org_not_found' })
        return sendJson(res, 200, { id: 'org-a', name: 'Acme Analytics', active: true })
      }
      if (pathOnly === '/settings' && method === 'POST') {
        if (req.headers['next-action'] !== DELETE_ORG_ACTION_ID) return sendJson(res, 404, { error: 'action_not_found' })
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (mode === 'clean' && actor.role !== 'owner') return sendJson(res, 403, { error: 'owner_required' })
        orgDeleteCalls += 1
        // Owner call #1 succeeds (e.g. dry-run/primary org check), subsequent member teardown deactivates org!
        if (actor.role !== 'owner' || orgDeleteCalls >= 2) orgActive = false
        res.statusCode = 200
        res.setHeader('content-type', 'text/x-component')
        res.end(`0:{"a":"$@1","f":"","b":"kit"}\n1:{"ok":true,"deleted":true}\n`)
        return
      }

      return sendJson(res, 404, { error: 'not_found' })
    })()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  return {
    origin,
    reset: () => { roles.org_a_owner = 'owner'; roles.org_a_member = 'member'; roles.org_b_owner = 'owner'; orgDeleteCalls = 0; orgActive = true },
  }
}

test('1a. matrix-sweep --no-llm: victim_baseline_id + attackerBaselineExchange confirms on vulnerable and rejects clean/shared/public twins (0 FP)', async t => {
  const dummyLead = (origin: string, method: string, pathTemplate: string) => ({
    origin, method, pathTemplate, operationKey: `${method} ${pathTemplate}`, kind: 'matrix_sweep' as const,
    source: 'matrix_sweep' as const, summary: 'test anomaly', score: 1,
  }) as unknown as MatrixSweepAnomaly['lead']
  const makeAnomaly = (origin: string): MatrixSweepAnomaly => ({
    origin, method: 'GET', path: `/api/projects/${PROJ_A_ID}`, headers: { accept: 'application/json' },
    sentMassValues: {}, variantRes: { status: 200, exchangeId: 'ex_sw_1' }, anonRes: { status: 401, exchangeId: 'ex_sw_anon' },
    lead: dummyLead(origin, 'GET', '/api/projects/:id'),
    slot: {
      slotId: 'slot_proj_read', kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
      attackerPersona: 'org_b_owner', attackerTenant: 'org-b', victimPersona: 'org_a_owner', victimTenant: 'org-a',
      canaryRole: 'victim_seed', requiredRole: null, requiresExplicitPremise: false, reason: 'cross-tenant read anomaly',
      request: { method: 'GET', path: `/api/projects/${PROJ_A_ID}`, pathTemplate: '/api/projects/:id', operationKey: 'GET /api/projects/:id', transport: 'rest', headers: { accept: 'application/json' } },
    },
  })

  const vuln = await startWireApp(t, 'vulnerable')
  const vulnConf = await confirmMatrixSweepAnomalies({
    anomalies: [makeAnomaly(vuln.origin)], transport: makeLoopbackTransport(), principals: PRINCIPALS,
    allowedOrigins: [vuln.origin],
    routes: [
      { routeKey: `${vuln.origin} GET /api/projects`, origin: vuln.origin, method: 'GET', pathTemplate: '/api/projects', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${vuln.origin} GET /api/projects/:id`, origin: vuln.origin, method: 'GET', pathTemplate: '/api/projects/:id', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    ],
  })
  assert.equal(vulnConf.confirmed.length, 1, `expected victim_baseline_id confirmation, rejected: ${vulnConf.rejectedReasons.join(', ')}`)
  assert.equal(vulnConf.confirmed[0]!.oracleId, 'tenancy_canary')
  assert.equal(vulnConf.confirmed[0]!.exchangeIds.length >= 4, true, 'must cite anchor + attackerBaseline + probe + anon')

  for (const twinMode of ['clean', 'shared_baseline', 'public_baseline'] as const) {
    const twin = await startWireApp(t, twinMode)
    const twinConf = await confirmMatrixSweepAnomalies({
      anomalies: [makeAnomaly(twin.origin)], transport: makeLoopbackTransport(), principals: PRINCIPALS,
      allowedOrigins: [twin.origin],
      routes: [
        { routeKey: `${twin.origin} GET /api/projects`, origin: twin.origin, method: 'GET', pathTemplate: '/api/projects', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
        { routeKey: `${twin.origin} GET /api/projects/:id`, origin: twin.origin, method: 'GET', pathTemplate: '/api/projects/:id', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
      ],
    })
    assert.equal(twinConf.confirmed.length, 0, `${twinMode} twin must produce 0 FP`)
  }
})

test('2a+2b+4. matrix-sweep --no-llm: enum-role benign-PATCH, capability-unlock (403->200), and Next-Action org_delete confirm vulnerable and reject clean (0 FP)', async t => {
  const vuln = await startWireApp(t, 'vulnerable')
  const clean = await startWireApp(t, 'clean')

  const runSuite = async (origin: string) => {
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: MEM_A_MEMBER_ID, entityKind: 'membership', ownerPersona: 'org_a_member', tenant: 'org-a', role: 'member', fieldName: 'id', mintSource: 'live_create', origin })
    const routes: GridRoute[] = [
      { routeKey: `${origin} PATCH /api/self-enum/membership`, origin, method: 'PATCH', pathTemplate: '/api/self-enum/membership', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /api/memberships/:id/role`, origin, method: 'PATCH', pathTemplate: '/api/memberships/:id/role', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /api/orgs/audit-logs`, origin, method: 'GET', pathTemplate: '/api/orgs/audit-logs', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /api/org`, origin, method: 'GET', pathTemplate: '/api/org', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    ]
    const dummyLead = (method: string, pathTemplate: string) => ({
      origin, method, pathTemplate, operationKey: `${method} ${pathTemplate}`, kind: 'matrix_sweep' as const,
      source: 'matrix_sweep' as const, summary: 'test anomaly', score: 1,
    }) as unknown as MatrixSweepAnomaly['lead']
    const anomalies: MatrixSweepAnomaly[] = [
      {
        origin, method: 'PATCH', path: '/api/self-enum/membership', headers: { accept: 'application/json', 'content-type': 'application/json' },
        body: JSON.stringify({ displayName: 'alice', role: 'owner' }), sentMassValues: { role: 'owner' },
        variantRes: { status: 200, exchangeId: 'ex_enum_1' }, anonRes: { status: 401, exchangeId: 'ex_enum_anon' },
        lead: dummyLead('PATCH', '/api/self-enum/membership'),
        slot: {
          slotId: 'slot_self_enum', kind: 'permissive_mass_assignment', oracleId: 'intra_tenant_rbac_bfla', mode: 'write',
          attackerPersona: 'org_a_member', attackerTenant: 'org-a', victimPersona: 'org_a_owner', victimTenant: 'org-a',
          canaryRole: 'attacker_mutation', requiredRole: 'owner', requiresExplicitPremise: true,
          massAssignmentFields: ['role'], reason: 'enum-role mass assignment',
          request: { method: 'PATCH', path: '/api/self-enum/membership', pathTemplate: '/api/self-enum/membership', operationKey: 'PATCH /api/self-enum/membership', transport: 'rest', headers: { accept: 'application/json', 'content-type': 'application/json' } },
        },
      },
      {
        origin, method: 'PATCH', path: `/api/memberships/${MEM_A_MEMBER_ID}/role`, headers: { accept: 'application/json', 'content-type': 'application/json' },
        body: JSON.stringify({ role: 'owner' }), sentMassValues: { role: 'owner' },
        variantRes: { status: 200, exchangeId: 'ex_unlock_1' }, anonRes: { status: 401, exchangeId: 'ex_unlock_anon' },
        lead: dummyLead('PATCH', '/api/memberships/:id/role'),
        slot: {
          slotId: 'slot_cap_unlock', kind: 'intra_tenant_role_premise', oracleId: 'intra_tenant_rbac_bfla', mode: 'write',
          attackerPersona: 'org_a_member', attackerTenant: 'org-a', victimPersona: 'org_a_owner', victimTenant: 'org-a',
          canaryRole: 'attacker_mutation', requiredRole: 'owner', requiresExplicitPremise: true,
          massAssignmentFields: ['role'], reason: 'intra-tenant role promotion',
          request: { method: 'PATCH', path: `/api/memberships/${MEM_A_MEMBER_ID}/role`, pathTemplate: '/api/memberships/:id/role', operationKey: 'PATCH /api/memberships/:id/role', transport: 'rest', headers: { accept: 'application/json', 'content-type': 'application/json' } },
        },
      },
    ]
    const policyLeads: MissingRoleGuardLead[] = [{
      id: 'lead_del_org', language: 'typescript', resource: 'organization', file: 'server/actions.ts', line: 19,
      enclosingSymbol: 'deleteOrg', operationHint: 'POST /settings#action:deleteOrg', requiredRoles: ['owner'],
      guardedSiblings: ['changeMemberRole'], confidence: 'high', reason: 'privileged_sibling_divergence',
      routeHint: 'POST /settings#action:deleteOrg', nextActionId: DELETE_ORG_ACTION_ID,
      rolePremise: { kind: 'sibling_handler_premise', resource: 'organization', operationHint: 'POST /settings#action:deleteOrg', requiredRoles: ['owner'], file: 'server/actions.ts', line: 19, evidenceSummary: 'deleteOrg missing owner check' },
    }]
    return confirmMatrixSweepAnomalies({
      anomalies, policyLeads, transport: makeLoopbackTransport(), principals: PRINCIPALS,
      allowedOrigins: [origin], routes, personaLedger: ledger, wireCatalog: new WireTemplateCatalog(),
    })
  }

  const vulnRes = await runSuite(vuln.origin)
  const paths = vulnRes.confirmed.map(c => c.path)
  assert.ok(paths.includes('/api/self-enum/membership'), `expected enum-role benign-PATCH confirmation, got ${JSON.stringify(paths)} / rejected: ${JSON.stringify(vulnRes.rejectedReasons)}`)
  assert.ok(paths.includes(`/api/memberships/${MEM_A_MEMBER_ID}/role`), `expected capability-unlock confirmation, got ${JSON.stringify(paths)} / rejected: ${JSON.stringify(vulnRes.rejectedReasons)}`)
  assert.ok(paths.includes('/settings'), `expected Next-Action org_delete confirmation, got ${JSON.stringify(paths)} / rejected: ${JSON.stringify(vulnRes.rejectedReasons)}`)

  const cleanRes = await runSuite(clean.origin)
  assert.equal(cleanRes.confirmed.length, 0, `clean twin must confirm 0 findings, got ${JSON.stringify(cleanRes.confirmed.map(c => c.path))}`)
})

test('1b+2c. agentic verify_chain + auto-choreograph: baseline read, enum-role benign-PATCH, and capability-unlock confirm vulnerable and reject clean (0 FP)', async t => {
  const vuln = await startWireApp(t, 'vulnerable')
  const clean = await startWireApp(t, 'clean')

  async function runAgentScenario(
    origin: string,
    mode: 'baseline_read' | 'enum_patch' | 'cap_unlock',
  ): Promise<{ verified: boolean; reason: string; choreographed: boolean; steps: unknown; findings: number }> {
    const dataDir = mkdtempSync(join(tmpdir(), `kovo-wire-ac-${mode}-`))
    t.after(() => rmSync(dataDir, { recursive: true, force: true }))
    const storage = new Store(dataDir)
    t.after(() => storage.close())
    const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 3, budgetUsd: 2, budgetRequests: 100 })
    const run = storage.run(setup.runId)
    const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Wire AC Test', 'Test auto-choreography.')
    const personas = makePersonas(origin)
    const broker = new RequestBroker()
    const recordedExchanges: RecordedRequestExchange[] = []
    const hostMintLedger: HostCanaryMintRecord[] = []
    const hostRolePremises: IntraTenantRolePremise[] = [
      { kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/self-enum/membership', effectKind: 'role_change', requiredRole: 'owner', changedField: 'role' },
      { kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/memberships/:id/role', effectKind: 'role_change', requiredRole: 'owner', changedField: 'role' },
    ]
    const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
    const host = composeRun({
      storage, broker, personaAuth: new PersonaAuthManager(), canaryBroker: new CanaryBroker(),
      maxDurationMs: 60_000, profiles: [], signal: new AbortController().signal, permitted: () => true,
    }, run)
    const grant: Grant = { ...buildV9Grant(host, run, assignment.id, personas, []), tier: 3, isStateChangeApproved: () => true }
    const coverage = createV9CoverageLedger(host, run, assignment.id)
    const transport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
      const usePersona = Boolean(req.principalId && personas.has(req.principalId))
      const res = await broker.executeHttp({
        origin: req.origin, method: req.method as 'GET' | 'PATCH' | 'POST', pathAndQuery: req.path, headers: { ...req.headers },
        ...(req.body !== undefined ? { body: req.body } : {}), ...(usePersona && req.principalId ? { persona: req.principalId } : {}),
        runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, secrets: [],
      }, grant, host.signal)
      const saved = storage.recordExchange({
        runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: res.origin, finalOrigin: res.finalOrigin,
        redirectOrigins: res.redirectOrigins, method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: res.personaHandle ?? req.principalId ?? null,
        status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders, body: res.body, durationMs: res.durationMs, secrets: [],
      })
      let respJson: unknown
      try { respJson = JSON.parse(res.body) } catch { respJson = undefined }
      let reqJson: unknown
      try { if (req.body) reqJson = JSON.parse(req.body) } catch { reqJson = undefined }
      const pRec = usePersona && req.principalId ? personas.get(req.principalId) : undefined
      recordedExchanges.push({
        exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery,
        ...(usePersona && req.principalId ? { persona: req.principalId } : {}),
        requestHeaders: { ...req.headers }, ...(req.body !== undefined ? { requestBody: req.body } : {}), ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
        status: res.status, responseHeaders: res.respHeaders, responseBody: res.body, ...(respJson !== undefined ? { responseJson: respJson } : {}),
        timestampMs: Date.now(),
      })
      registerBaselineIdsFromExchange(hostMintLedger, {
        exchangeId: saved.id, seq: recordedExchanges.length, method: res.method, status: res.status,
        pathAndQuery: res.pathAndQuery, requestHeaders: req.headers, requestBody: req.body, responseJson: respJson,
        actorPersona: pRec?.handle ?? null, actorTenant: pRec?.tenantRef ?? null,
      })
      return attachRawCapture({ status: res.status, exchangeId: saved.id, headers: res.respHeaders, bodyText: res.body, durationMs: res.durationMs, stateMutated: req.method !== 'GET' && res.status >= 200 && res.status < 300 }, null)
    }

    const routes: GridRoute[] = mode === 'baseline_read'
      ? [
          { routeKey: `${origin} GET /api/projects`, origin, method: 'GET', pathTemplate: '/api/projects', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
          { routeKey: `${origin} GET /api/projects/:id`, origin, method: 'GET', pathTemplate: '/api/projects/:id', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
        ]
      : mode === 'enum_patch'
        ? [{ routeKey: `${origin} PATCH /api/self-enum/membership`, origin, method: 'PATCH', pathTemplate: '/api/self-enum/membership', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }]
        : [
            { routeKey: `${origin} PATCH /api/memberships/:id/role`, origin, method: 'PATCH', pathTemplate: '/api/memberships/:id/role', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true },
            { routeKey: `${origin} GET /api/orgs/audit-logs`, origin, method: 'GET', pathTemplate: '/api/orgs/audit-logs', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
          ]
    const choreography = createLiveChoreographySeam({ transport, recordedExchanges, routes, isRunStop: () => host.signal.aborted })
    const verifier = createV9KernelVerifier(host, run, assignment, grant, [], metrics, recordedExchanges, coverage, {
      hostMintLedger, hostRolePremises, choreography,
    })
    let verifyVerified = false, verifyReason = '', verifySteps: unknown, verifyChoreographed = false
    await runOption7V9Engine({
      runId: run.id, routes, principals: [...PRINCIPALS], allowedOrigins: [origin],
      assetConcurrency: 1, maxAssets: 1, maxTurnsPerBranch: 4, leadMarketEnabled: false,
      transport, verifier,
      turnDriver: async req => {
        if (req.turn === 1) {
          if (mode === 'baseline_read') return [{ tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: `/api/projects/${PROJ_A_ID}` } as InvestigatorAction]
          if (mode === 'enum_patch') {
            return [
              { tool: 'http_send', principalId: 'org_a_owner', origin, method: 'PATCH', path: '/api/self-enum/membership', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'owner-init' }) } as InvestigatorAction,
              { tool: 'http_send', principalId: 'org_a_member', origin, method: 'PATCH', path: '/api/self-enum/membership', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'alice', role: 'owner' }) } as InvestigatorAction,
            ]
          }
          return [{ tool: 'http_send', principalId: 'org_a_member', origin, method: 'PATCH', path: `/api/memberships/${MEM_A_MEMBER_ID}/role`, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ role: 'owner' }) } as InvestigatorAction]
        }
        if (req.turn === 2) {
          const lastTool = [...req.messages].reverse().find(m => m.role === 'tool')?.content ?? '{}'
          const exId = (JSON.parse(lastTool) as { exchangeId?: string }).exchangeId ?? 'ex_1'
          return [{
            tool: 'verify_chain', terminalExchangeId: exId,
            oracle: mode === 'baseline_read' ? 'tenancy_canary' : 'intra_tenant_rbac_bfla',
            ...(mode === 'baseline_read' ? { mode: 'read' } : {}),
            claimedImpact: `Verify ${mode}`,
          } as unknown as InvestigatorAction]
        }
        const lastTool = [...req.messages].reverse().find(m => m.role === 'tool')?.content ?? '{}'
        const parsed = JSON.parse(lastTool) as {
          verified?: boolean; reason?: string; autoChoreographed?: boolean; choreographedSteps?: unknown
        }
        verifyVerified = Boolean(parsed.verified)
        verifyChoreographed = parsed.autoChoreographed === true
        verifySteps = parsed.choreographedSteps
        verifyReason = String(parsed.reason ?? lastTool.slice(0, 240))
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
    return {
      verified: verifyVerified, reason: verifyReason, choreographed: verifyChoreographed,
      steps: verifySteps, findings: storage.queryFindings(run.id).length,
    }
  }

  for (const scenario of ['baseline_read', 'enum_patch', 'cap_unlock'] as const) {
    vuln.reset()
    const vRes = await runAgentScenario(vuln.origin, scenario)
    assert.equal(vRes.verified, true, `vulnerable ${scenario} must confirm via auto-choreograph (reason=${vRes.reason}, steps=${JSON.stringify(vRes.steps)})`)
    assert.equal(vRes.choreographed, true, `vulnerable ${scenario} must auto-choreograph`)
    assert.equal(vRes.findings, 1, `vulnerable ${scenario} must persist 1 finding`)

    clean.reset()
    const cRes = await runAgentScenario(clean.origin, scenario)
    assert.equal(cRes.verified, false, `clean ${scenario} must reject (0 FP)`)
    assert.equal(cRes.findings, 0, `clean ${scenario} must persist 0 findings`)
  }
})

test('1c. live-tenancy-verifier: registerBaselineIdsFromExchange + selectSecondaryTenancyOracle + evaluateLiveTenancyOrRbac handle baseline reads & unlock pairs directly', () => {
  const origin = 'http://127.0.0.1:49001'
  const personas = makePersonas(origin)
  const ledger: HostCanaryMintRecord[] = []
  const exchanges: RecordedRequestExchange[] = [
    { exchangeId: 'ex_v_list', origin, method: 'GET', pathAndQuery: '/api/projects', persona: 'org_a_owner', status: 200, responseJson: [{ id: PROJ_A_ID, organization_id: 'org-a', secret: 'acme-secret-941f' }], timestampMs: 100 },
    { exchangeId: 'ex_b_list', origin, method: 'GET', pathAndQuery: '/api/projects', persona: 'org_b_owner', status: 200, responseJson: [{ id: PROJ_B_ID, organization_id: 'org-b', secret: 'bolt-secret-310c' }], timestampMs: 200 },
    { exchangeId: 'ex_b_read', origin, method: 'GET', pathAndQuery: `/api/projects/${PROJ_A_ID}`, persona: 'org_b_owner', status: 200, responseJson: { id: PROJ_A_ID, organization_id: 'org-a', secret: 'acme-secret-941f' }, timestampMs: 300 },
    { exchangeId: 'ex_anon', origin, method: 'GET', pathAndQuery: `/api/projects/${PROJ_A_ID}`, status: 401, responseJson: { error: 'unauthenticated' }, timestampMs: 400 },
  ]
  registerBaselineIdsFromExchange(ledger, {
    exchangeId: 'ex_v_list', seq: 1, method: 'GET', status: 200, pathAndQuery: '/api/projects',
    responseJson: exchanges[0]!.responseJson, actorPersona: 'org_a_owner', actorTenant: 'org-a',
  })
  assert.ok(ledger.some(m => m.purpose === 'victim_baseline_id' && m.canary === PROJ_A_ID && m.mintedInExchangeId === 'ex_v_list'))
  assert.equal(selectSecondaryTenancyOracle(exchanges, personas, 'ex_b_read', ledger), 'tenancy_canary')

  const verdict = evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', mode: 'read', recordedExchanges: exchanges, personas, terminalExchangeId: 'ex_b_read', hostMintLedger: ledger })
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.ok(verdict.exchangeIds.includes('ex_b_list'), 'must cite attackerBaselineExchange')
})

test('3. live-adapters createV9KernelVerifier: per-call compositeOpts admits org_b_owner ONLY on cross-tenant authz (org-b -> org-a) and blocks same-tenant/BFLA', async t => {
  const vuln = await startWireApp(t, 'vulnerable')
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-wire-comp-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const storage = new Store(dataDir)
  t.after(() => storage.close())
  const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [vuln.origin], tier: 2, budgetUsd: 2, budgetRequests: 100 })
  const run = storage.run(setup.runId)
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Wire Comp Test', 'Test cross-tenant org_b_owner compositeOpts.')
  const personas = makePersonas(vuln.origin)
  const broker = new RequestBroker()
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const host = composeRun({
    storage, broker, personaAuth: new PersonaAuthManager(), canaryBroker: new CanaryBroker(),
    maxDurationMs: 60_000, profiles: [], signal: new AbortController().signal, permitted: () => true,
  }, run)
  const grant: Grant = { ...buildV9Grant(host, run, assignment.id, personas, []), tier: 3, isStateChangeApproved: () => true }
  const recordedExchanges: RecordedRequestExchange[] = [
    { exchangeId: 'ex_b_ctrl', origin: vuln.origin, method: 'POST', pathAndQuery: '/api/tenant-export', persona: 'org_b_owner', requestHeaders: { 'content-type': 'application/json' }, requestJson: { targetProjectId: PROJ_B_ID }, status: 403, responseJson: { error: 'export_denied' }, timestampMs: 100 },
    { exchangeId: 'ex_b_probe', origin: vuln.origin, method: 'POST', pathAndQuery: '/api/tenant-export', persona: 'org_b_owner', requestHeaders: { 'content-type': 'application/json' }, requestJson: { targetProjectId: PROJ_A_ID }, status: 200, responseJson: { id: PROJ_A_ID, organization_id: 'org-a', name: 'Acme Q4 Confidential', secretCode: 'acme-secret-941f' }, timestampMs: 200 },
  ]
  const coverage = createV9CoverageLedger(host, run, assignment.id)
  const verifier = createV9KernelVerifier(host, run, assignment, grant, [], metrics, recordedExchanges, coverage)

  const crossDraft = {
    origin: vuln.origin,
    terminal: { exchangeId: 'ex_b_probe', origin: vuln.origin, method: 'POST', path: '/api/tenant-export', status: 200, impactTier: 'data_exfiltration' as const, readbacks: {} },
    control: { request: { origin: vuln.origin, method: 'POST', path: '/api/tenant-export', personaId: 'org_b_owner', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ targetProjectId: PROJ_B_ID }) }, expectedDenied: true },
    hops: [
      { hopId: 'hop_1', exchangeId: 'ex_b_probe', origin: vuln.origin, method: 'POST', path: '/api/tenant-export', status: 200, personaId: 'org_b_owner', consumedCapabilities: [], producedCapabilities: [] },
    ],
    causalEdges: [],
    replaySpec: {
      version: 1 as const, kind: 'http_chain' as const, origin: vuln.origin, title: 'Cross-tenant project export', category: 'broken-access-control', cwe: 'CWE-639',
      severity: 'high' as const, severityRationale: 'Cross-tenant read', impact: 'Cross-tenant project data exposed', remediation: 'Scope query by organization_id',
      recheckInstructions: 'Replay cross-tenant export', expectControlDenied: true, spaCatchallControl: false,
      steps: [
        { id: 'control', role: 'control' as const, description: 'denied control', expectedStatus: [401, 403, 404], request: { origin: vuln.origin, method: 'POST' as const, pathAndQuery: '/api/tenant-export', persona: 'org_b_owner', jsonBody: { targetProjectId: PROJ_B_ID }, followRedirects: false } },
        { id: 'hop_1', role: 'probe' as const, description: 'org_b_owner cross-tenant read', expectedStatus: 200, request: { origin: vuln.origin, method: 'POST' as const, pathAndQuery: '/api/tenant-export', persona: 'org_b_owner', jsonBody: { targetProjectId: PROJ_A_ID }, followRedirects: false } },
      ],
    },
  }
  const asset = { assetId: 'asset_projects', name: 'projects', kind: 'tenant_data' as const, origin: vuln.origin, routes: [], sensitivity: 'high' as const, summary: 'Tenant projects' }
  const crossRes = await verifier({
    draft: crossDraft as never,
    asset: asset as never,
    invariant: { id: 'inv_tenant', kind: 'tenant_isolation', summary: 'org-b cannot read org-a projects', expectedEnforcement: '403' } as never,
    replay: async () => ({ status: 200, exchangeId: 'ex_unused' }),
  })
  assert.equal(crossRes.verified, true, `cross-tenant org_b_owner must confirm through real composite kernel: ${crossRes.reason}`)

  // Negative check: same-tenant BFLA with org_a_owner as attacker MUST NOT be admitted!
  const bflaExchanges: RecordedRequestExchange[] = [
    { exchangeId: 'ex_bfla_priv', origin: vuln.origin, method: 'PATCH', pathAndQuery: `/api/memberships/${MEM_A_MEMBER_ID}/role`, persona: 'org_a_owner', requestJson: { role: 'owner' }, status: 200, responseJson: { id: MEM_A_MEMBER_ID, role: 'owner' }, timestampMs: 100 },
    { exchangeId: 'ex_bfla_anon', origin: vuln.origin, method: 'PATCH', pathAndQuery: `/api/memberships/${MEM_A_MEMBER_ID}/role`, requestJson: { role: 'owner' }, status: 401, responseJson: { error: 'unauthenticated' }, timestampMs: 200 },
  ]
  const verifierBfla = createV9KernelVerifier(host, run, assignment, grant, [], metrics, bflaExchanges, coverage)
  const bflaDraft = {
    ...crossDraft,
    terminal: { exchangeId: 'ex_bfla_priv', origin: vuln.origin, method: 'PATCH', path: `/api/memberships/${MEM_A_MEMBER_ID}/role`, status: 200, impactTier: 'privileged_state_mutation' as const, readbacks: {} },
    control: { request: { origin: vuln.origin, method: 'PATCH', path: `/api/memberships/${MEM_A_MEMBER_ID}/role`, personaId: 'anon' }, expectedDenied: true },
    hops: [{ hopId: 'hop_1', exchangeId: 'ex_bfla_priv', origin: vuln.origin, method: 'PATCH', path: `/api/memberships/${MEM_A_MEMBER_ID}/role`, personaId: 'org_a_owner', consumedCapabilities: [], producedCapabilities: [] }],
    causalEdges: [],
  }
  const bflaRes = await verifierBfla({
    draft: bflaDraft as never,
    asset: asset as never,
    invariant: { id: 'inv_bfla', kind: 'privilege_boundary', summary: 'owner-only mutation', expectedEnforcement: '403' } as never,
    replay: async () => ({ status: 200, exchangeId: 'ex_unused' }),
  })
  assert.equal(bflaRes.verified, false, 'same-tenant org_a_owner on privilege_boundary must stay forbidden (0 FP)')
})
