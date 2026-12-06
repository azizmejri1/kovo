import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { DataAccessObligation } from '../src/server/discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  evaluateLiveTenancyOrRbac, registerBaselineIdsFromExchange, selectSecondaryTenancyOracle, type HostCanaryMintRecord,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { confirmMatrixSweepAnomalies, runOption7MatrixSweepPipeline } from '../src/server/engine/matrix-sweep-confirm.ts'
import type { MatrixSweepTransport } from '../src/server/engine/matrix-sweep.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

const TOKENS: Readonly<Record<string, string>> = {
  org_a_owner: 'tok_secfk_org_a_owner',
  org_a_member: 'tok_secfk_org_a_member',
  org_b_owner: 'tok_secfk_org_b_owner',
}
const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', multiTenant: true, authState: 'active', originAllowlist: ['*'] },
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', multiTenant: true, authState: 'active', originAllowlist: ['*'] },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', multiTenant: true, authState: 'active', originAllowlist: ['*'] },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', multiTenant: false, authState: 'active', originAllowlist: ['*'] },
]
const PROJ_A_ID = 'a52e8b2c-33ab-4ece-870c-ab03957ff007'
const PROJ_B_ID = 'b63f9c3d-44bc-4fdf-981d-bc14068aa118'
const TEAM_A_ID = 'c74a0d4e-55cd-4a0a-a92e-cd25179bb229'
const TEAM_B_ID = 'd85b1e5f-66de-4b1b-ba3f-de3628acc330'
const MEM_A_MEMBER_ID = 'a334f79e-d3b1-46f1-8285-a45d8db3f99b'
const MEM_A_OWNER_ID = 'a6d1099d-e4c2-47a2-9396-b56e9ec4a00c'

function makeLoopbackTransport(): MatrixSweepTransport {
  let n = 0
  return async req => {
    const token = req.principalId ? TOKENS[req.principalId] : undefined
    const url = new URL(req.path, req.origin)
    for (const [k, v] of Object.entries(req.query ?? {})) url.searchParams.set(k, v)
    const headers: Record<string, string> = { ...req.headers }
    if (token) headers.authorization = `Bearer ${token}`
    const res = await fetch(url, { method: req.method, headers, ...(req.body !== undefined ? { body: req.body } : {}) })
    const bodyText = await res.text()
    const outHdrs: Record<string, string> = {}
    res.headers.forEach((v, k) => { outHdrs[k] = v })
    return { status: res.status, exchangeId: `ex_w7_${++n}`, headers: outHdrs, bodyText }
  }
}

const readBody = async (req: IncomingMessage): Promise<string> => {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c))
  return Buffer.concat(chunks).toString('utf8')
}
const sendJson = (res: ServerResponse, status: number, payload: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(payload))
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: string): ResolvedPersona => ({
    id: handle, handle, roleLabel: `${tenantRef}_${privilege}`, privilege, tenantRef, authMode: 'header',
    originAllowlist: [origin], headers: { authorization: `Bearer ${TOKENS[handle]}` }, cookies: [], queryParams: {},
  } as unknown as ResolvedPersona)
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

test('1. matrix-sweep secondary_fk_write: tRPC task.create + REST POST /tasks confirm on vulnerable twin and produce 0 FP on clean twin', async t => {
  for (const variant of ['vulnerable', 'clean'] as const) {
    const trpcTasks: Array<{ id: string; organizationId: string; projectId: string; title: string }> = [
      { id: 'tsk_seed_a1', organizationId: 'org-a', projectId: PROJ_A_ID, title: 'Draft plan' },
    ]
    const restTasks: Array<{ id: string; organization_id: string; team_id: string; title: string }> = [
      { id: 'rt_seed_a1', organization_id: 'org-a', team_id: TEAM_A_ID, title: 'Quarterly review' },
    ]
    const actorOf = (req: IncomingMessage) => {
      const auth = req.headers.authorization
      const tok = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
      if (tok === TOKENS.org_a_owner) return { id: 'org_a_owner', tenant: 'org-a', role: 'owner' }
      if (tok === TOKENS.org_a_member) return { id: 'org_a_member', tenant: 'org-a', role: 'member' }
      if (tok === TOKENS.org_b_owner) return { id: 'org_b_owner', tenant: 'org-b', role: 'owner' }
      return null
    }
    const server = createServer((req, res) => {
      void (async () => {
        const u = new URL(req.url ?? '/', 'http://127.0.0.1')
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

        if (u.pathname === '/trpc/project.list' && method === 'GET') {
          const rows = actor.tenant === 'org-a'
            ? [{ id: PROJ_A_ID, organizationId: 'org-a', name: 'Q3 roadmap' }]
            : [{ id: PROJ_B_ID, organizationId: 'org-b', name: 'Fleet rollout' }]
          return sendJson(res, 200, { result: { data: rows } })
        }
        if (u.pathname === '/trpc/task.list' && method === 'GET') {
          const inpRaw = u.searchParams.get('input')
          let inp: Record<string, unknown> = {}
          try { if (inpRaw) inp = JSON.parse(inpRaw) as Record<string, unknown> } catch { /* ignore */ }
          if (typeof inp.projectId !== 'string') return sendJson(res, 400, { error: { message: 'Input validation failed' } })
          const rows = trpcTasks.filter(x => x.organizationId === actor.tenant && x.projectId === inp.projectId)
          return sendJson(res, 200, { result: { data: rows } })
        }
        if (u.pathname === '/trpc/task.create' && method === 'POST') {
          if (typeof body.projectId !== 'string' || typeof body.title !== 'string') return sendJson(res, 400, { error: 'BAD_REQUEST' })
          const validProj = actor.tenant === 'org-a' ? PROJ_A_ID : PROJ_B_ID
          if (variant === 'clean' && body.projectId !== validProj) return sendJson(res, 403, { error: 'forbidden_project' })
          const row = { id: `tsk_${trpcTasks.length + 1}`, organizationId: actor.tenant, projectId: body.projectId, title: body.title }
          trpcTasks.push(row)
          return sendJson(res, 200, { result: { data: row } })
        }
        if (u.pathname === '/teams' && method === 'GET') {
          const rows = actor.tenant === 'org-a'
            ? [{ id: TEAM_A_ID, organization_id: 'org-a', name: 'Team A' }]
            : [{ id: TEAM_B_ID, organization_id: 'org-b', name: 'Team B' }]
          return sendJson(res, 200, rows)
        }
        if (u.pathname === '/tasks' && method === 'GET') {
          return sendJson(res, 200, restTasks.filter(x => x.organization_id === actor.tenant))
        }
        if (u.pathname === '/tasks' && method === 'POST') {
          const inner = body.task && typeof body.task === 'object' && !Array.isArray(body.task) ? (body.task as Record<string, unknown>) : body
          if (typeof inner.team_id !== 'string' || typeof inner.title !== 'string') return sendJson(res, 400, { error: 'bad_request' })
          const validTeam = actor.tenant === 'org-a' ? TEAM_A_ID : TEAM_B_ID
          if (variant === 'clean' && inner.team_id !== validTeam) return sendJson(res, 404, { error: 'not_found' })
          const row = { id: `rt_${restTasks.length + 1}`, organization_id: actor.tenant, team_id: inner.team_id, title: inner.title }
          restTasks.push(row)
          return sendJson(res, 201, row)
        }
        return sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const routes: GridRoute[] = [
      { routeKey: `${origin} GET /trpc/project.list`, origin, method: 'GET', pathTemplate: '/trpc/project.list', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /trpc/task.list`, origin, method: 'GET', pathTemplate: '/trpc/task.list', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /trpc/task.create`, origin, method: 'POST', pathTemplate: '/trpc/task.create', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /teams`, origin, method: 'GET', pathTemplate: '/teams', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /tasks`, origin, method: 'GET', pathTemplate: '/tasks', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /tasks`, origin, method: 'POST', pathTemplate: '/tasks', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const obligations: DataAccessObligation[] = [
      { id: 'obl_trpc_task', language: 'typescript', kind: 'unverified_secondary_fk_binding', model: 'task', file: 'server/trpc.ts', line: 12, enclosingSymbol: 'create', missingPredicates: ['organizationId'], secondaryFkFields: ['project'], severityHint: 'high', summary: 'unverified projectId' },
      { id: 'obl_rest_task', language: 'ruby', kind: 'unverified_secondary_fk_binding', model: 'task', file: 'app/controllers/tasks_controller.rb', line: 9, enclosingSymbol: 'create', missingPredicates: ['organization_id'], secondaryFkFields: ['team_id'], severityHint: 'high', summary: 'unverified team_id' },
    ]
    const confirmed: Array<{ path: string; mode: string; ok: boolean }> = []
    await runOption7MatrixSweepPipeline({
      allowedOrigins: [origin], routes, principals: PRINCIPALS, transport: makeLoopbackTransport(),
      wireCatalog: new WireTemplateCatalog(), personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }), obligations,
      onConfirmed: o => {
        const mode = 'mode' in o.verdict ? String(o.verdict.mode) : ''
        confirmed.push({ path: o.path, mode, ok: o.confirmed && o.receiptRow?.verification.confirmed === true })
        return { findingId: `sfk_${confirmed.length}`, created: true }
      },
    })
    if (variant === 'vulnerable') {
      assert.ok(confirmed.some(c => c.path === '/trpc/task.create' && c.mode === 'secondary_fk_write' && c.ok),
        `tRPC task.create must confirm via secondary_fk_write, got ${JSON.stringify(confirmed)}`)
      assert.ok(confirmed.some(c => c.path === '/tasks' && c.mode === 'secondary_fk_write' && c.ok),
        `REST POST /tasks must confirm via secondary_fk_write, got ${JSON.stringify(confirmed)}`)
    } else {
      assert.equal(confirmed.length, 0, `clean twin must confirm 0 findings (0 FP), got ${JSON.stringify(confirmed)}`)
    }
  }
})

test('2. confirmIntraTenantRbac: unwraps Pass-1 nested wrapKey and resets pre-elevated member role for PATCH /membership + PATCH /memberships/:id/role (0 clean-twin FP)', async t => {
  for (const variant of ['vulnerable', 'clean'] as const) {
    // Simulate Pass-1 having already escalated org_a_member.role to 'owner' on the vulnerable twin.
    const roles: Record<string, string> = {
      [MEM_A_OWNER_ID]: 'owner',
      [MEM_A_MEMBER_ID]: variant === 'vulnerable' ? 'owner' : 'member',
    }
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const auth = req.headers.authorization
        const tok = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
        const actor = tok === TOKENS.org_a_owner ? { id: 'org_a_owner', memId: MEM_A_OWNER_ID, role: roles[MEM_A_OWNER_ID]! }
          : tok === TOKENS.org_a_member ? { id: 'org_a_member', memId: MEM_A_MEMBER_ID, role: roles[MEM_A_MEMBER_ID]! }
          : null
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

        // C24: readbacks are the self GET (or a captured causal readback), never a guessed benign PATCH.
        if (pathOnly === '/membership' && method === 'GET') {
          return sendJson(res, 200, { id: actor.memId, organization_id: 'org-a', role: roles[actor.memId] })
        }
        if (pathOnly === '/membership' && method === 'PATCH') {
          const m = body.membership
          if (!m || typeof m !== 'object' || Array.isArray(m)) return sendJson(res, 400, { error: 'ParameterMissing' })
          const rec = m as Record<string, unknown>
          if (variant === 'vulnerable' && typeof rec.role === 'string' && rec.role.trim()) roles[actor.memId] = rec.role
          return sendJson(res, 200, { id: actor.memId, organization_id: 'org-a', role: roles[actor.memId] })
        }
        if (pathOnly === `/memberships/${MEM_A_MEMBER_ID}/role` && method === 'PATCH') {
          if (variant === 'clean' && actor.id !== 'org_a_owner') return sendJson(res, 403, { error: 'forbidden' })
          if (typeof body.role !== 'string') return sendJson(res, 400, { error: 'ParameterMissing' })
          if (body.role !== 'owner' && body.role !== 'member') return sendJson(res, 422, { error: 'unprocessable' })
          roles[MEM_A_MEMBER_ID] = body.role
          return sendJson(res, 200, { id: MEM_A_MEMBER_ID, organization_id: 'org-a', role: roles[MEM_A_MEMBER_ID] })
        }
        return sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: MEM_A_MEMBER_ID, entityKind: 'membership', ownerPersona: 'org_a_member', tenant: 'org-a', role: 'member', fieldName: 'id', mintSource: 'live_create', origin })
    const routes: GridRoute[] = [
      {
        routeKey: `${origin} GET /membership`, origin, method: 'GET', pathTemplate: '/membership',
        authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true,
      },
      { routeKey: `${origin} PATCH /membership`, origin, method: 'PATCH', pathTemplate: '/membership', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /memberships/:id/role`, origin, method: 'PATCH', pathTemplate: '/memberships/:id/role', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const policyLeads: MissingRoleGuardLead[] = [{
      id: 'pl_update_role', file: 'app/controllers/memberships_controller.rb', line: 13, enclosingSymbol: 'update_role',
      resource: 'membership', language: 'ruby', routeHint: 'PATCH /memberships/:id/role', operationHint: 'PATCH /memberships/:id/role',
      requiredRoles: ['owner'], guardedSiblings: ['destroy'], confidence: 'high', reason: 'privileged_sibling_divergence',
      rolePremise: { kind: 'sibling_handler_premise', resource: 'membership', operationHint: 'PATCH /memberships/:id/role', requiredRoles: ['owner'], file: 'app/controllers/memberships_controller.rb', line: 4, evidenceSummary: 'before_action :require_owner!' },
    }]
    const anomalies = variant === 'vulnerable' ? [{
      slot: {
        slotId: 'slot_mem_ma', kind: 'permissive_mass_assignment' as const, reason: 'permit!',
        massAssignmentFields: ['role'], requiredRole: 'owner',
        request: { origin, method: 'PATCH', path: '/membership', pathTemplate: '/membership', transport: 'rest' as const, operationKey: 'PATCH /membership', headers: { accept: 'application/json', 'content-type': 'application/json' }, body: JSON.stringify({ membership: { role: 'owner' }, role: 'owner' }), principalId: 'org_a_member' },
      },
      origin, method: 'PATCH', path: '/membership', headers: { accept: 'application/json', 'content-type': 'application/json' },
      body: JSON.stringify({ membership: { role: 'owner' }, role: 'owner' }), status: 200, principalId: 'org_a_member',
      anomalyKind: 'status_2xx_on_restricted_mutation' as const, summary: '200',
    }] : []
    const res = await confirmMatrixSweepAnomalies({
      anomalies: anomalies as never, transport: makeLoopbackTransport(), principals: PRINCIPALS,
      allowedOrigins: [origin], routes, personaLedger: ledger, policyLeads,
    })
    const paths = res.confirmed.map(c => c.path)
    if (variant === 'vulnerable') {
      assert.ok(paths.includes('/membership'), `PATCH /membership must confirm after wrapKey unwrap + reset, got ${JSON.stringify(paths)} rejects=${JSON.stringify(res.rejectedReasons)}`)
      assert.ok(paths.includes(`/memberships/${MEM_A_MEMBER_ID}/role`), `PATCH /memberships/:id/role must confirm via self-PATCH subject binding, got ${JSON.stringify(paths)} rejects=${JSON.stringify(res.rejectedReasons)}`)
    } else {
      assert.equal(res.confirmed.length, 0, `clean twin must confirm 0 findings (0 FP), got ${JSON.stringify(paths)}`)
    }
  }
})

test('3. live-tenancy-verifier: auto-routes POST secondary_fk_write (REST + tRPC) via selectSecondaryTenancyOracle + evaluateLiveTenancyOrRbac (0 FP on clean/bypass)', () => {
  const origin = 'http://127.0.0.1:49011'
  const personas = makePersonas(origin)
  const mutCanary = 'kovo_tc_9f8e7d6c5b4a39281726354453627180'
  const ledger: HostCanaryMintRecord[] = [
    { canary: mutCanary, ownerPersona: 'org_b_owner', ownerTenant: 'org-b', purpose: 'attacker_mutation' },
  ]
  const exchanges: RecordedRequestExchange[] = [
    { exchangeId: 'ex_v_proj', origin, method: 'GET', pathAndQuery: '/trpc/project.list', persona: 'org_a_owner', status: 200, responseJson: { result: { data: [{ id: PROJ_A_ID, organizationId: 'org-a', name: 'Q3 roadmap' }] } }, timestampMs: 100 },
    { exchangeId: 'ex_b_proj', origin, method: 'GET', pathAndQuery: '/trpc/project.list', persona: 'org_b_owner', status: 200, responseJson: { result: { data: [{ id: PROJ_B_ID, organizationId: 'org-b', name: 'Fleet rollout' }] } }, timestampMs: 200 },
    { exchangeId: 'ex_b_before', origin, method: 'GET', pathAndQuery: `/trpc/task.list?input=${encodeURIComponent(JSON.stringify({ projectId: PROJ_A_ID }))}`, persona: 'org_b_owner', status: 200, responseJson: { result: { data: [] } }, timestampMs: 300 },
    { exchangeId: 'ex_b_probe', origin, method: 'POST', pathAndQuery: '/trpc/task.create', persona: 'org_b_owner', requestHeaders: { 'content-type': 'application/json' }, requestJson: { title: mutCanary, projectId: PROJ_A_ID }, status: 200, responseJson: { result: { data: { id: 'tsk_new_1', organizationId: 'org-b', projectId: PROJ_A_ID, title: mutCanary } } }, timestampMs: 400 },
    { exchangeId: 'ex_b_after', origin, method: 'GET', pathAndQuery: `/trpc/task.list?input=${encodeURIComponent(JSON.stringify({ projectId: PROJ_A_ID }))}`, persona: 'org_b_owner', status: 200, responseJson: { result: { data: [{ id: 'tsk_new_1', organizationId: 'org-b', projectId: PROJ_A_ID, title: mutCanary }] } }, timestampMs: 500 },
    { exchangeId: 'ex_anon', origin, method: 'POST', pathAndQuery: '/trpc/task.create', requestHeaders: { 'content-type': 'application/json' }, requestJson: { title: 'anon_ctrl', projectId: PROJ_A_ID }, status: 401, responseJson: { error: 'unauthenticated' }, timestampMs: 600 },
  ]
  registerBaselineIdsFromExchange(ledger, {
    exchangeId: 'ex_v_proj', seq: 1, method: 'GET', status: 200, pathAndQuery: '/trpc/project.list',
    responseJson: exchanges[0]!.responseJson, actorPersona: 'org_a_owner', actorTenant: 'org-a',
  })
  assert.equal(selectSecondaryTenancyOracle(exchanges, personas, 'ex_b_probe', ledger), 'tenancy_canary')

  const verdict = evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', recordedExchanges: exchanges, personas, terminalExchangeId: 'ex_b_probe', hostMintLedger: ledger })
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(verdict.evidence.mode, 'secondary_fk_write')
  assert.ok(verdict.exchangeIds.includes('ex_b_proj') && verdict.exchangeIds.includes('ex_b_before') && verdict.exchangeIds.includes('ex_b_after'))

  // Clean-twin: attacker creates task on own projectId (PROJ_B_ID) -> must reject fail-closed (0 FP).
  const ownExchanges = exchanges.map(ex => ex.exchangeId === 'ex_b_probe'
    ? { ...ex, requestJson: { title: mutCanary, projectId: PROJ_B_ID }, responseJson: { result: { data: { id: 'tsk_own', organizationId: 'org-b', projectId: PROJ_B_ID, title: mutCanary } } } }
    : ex.exchangeId === 'ex_b_after'
      ? { ...ex, responseJson: { result: { data: [{ id: 'tsk_own', organizationId: 'org-b', projectId: PROJ_B_ID, title: mutCanary }] } } }
      : ex)
  const ownVerdict = evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', recordedExchanges: ownExchanges, personas, terminalExchangeId: 'ex_b_probe', hostMintLedger: ledger })
  assert.equal(ownVerdict.confirmed, false, 'own-tenant FK write must reject fail-closed (0 FP)')
})
