/**
 * V10-P3 `$0`-LLM Matrix Sweep Direct Kernel Confirmation & `--no-llm` Runner Tests.
 *
 * Verifies against real loopback HTTP servers + real `Store` + real `RequestBroker` + real
 * `createKernel().evaluateTenancyCanary` / `evaluateIntraTenantRbac` (`$0.00` LLM, `< 3s`):
 *   1. Vulnerable loopback confirms cross-tenant GraphQL read (`tenancy_canary` read),
 *      cross-tenant write (`tenancy_canary` write), and intra-tenant mass assignment
 *      (`intra_tenant_rbac_bfla`) through the ONE authoritative confirmation kernel.
 *   2. Clean twin rejects every candidate fail-closed (`0` confirmed, `0` FP).
 *   3. The full `--no-llm` run session (`NullTurnSource`) runs with `profiles: []` (no LLM configured!), persists
 *      confirmed findings with valid `ReplaySpec` + `AgentScriptProofRecord` passing
 *      `storage.assertConfirmationEvidence(...)`, and records `0` findings on the clean twin.
 *   4. Sole `--no-llm` path: the legacy deterministic floor lane is retired and the matrix sweep is an unconditional
 *      stage, so the null turn source always sweeps and confirms.
 *   5. Agentic `runOption7V9Engine` confirms deterministic matrix anomalies directly, removes them
 *      from `remainingLeads`, exposes the extended `toolCounts` keys, and emits aggregate
 *      `matrixSweep` / `leadMarket` / `spendController` counts on `v9.option7.completed`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { DataAccessObligation, GraphqlSdlOperation } from '../src/server/discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { runNullTestSession } from './helpers/live-run-graph.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import {
  confirmMatrixSweepAnomalies,
  executeMatrixSweep,
  maybeRunV9Option7Engine,
  PersonaObjectLedger,
  runOption7V9Engine,
  WireTemplateCatalog,
  type MatrixSweepTransport,
} from '../src/server/engine/index.ts'
import { enrichMatrixSweepRoutes, runOption7MatrixSweepPipeline } from '../src/server/engine/matrix-sweep-confirm.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { analyzeRepoAuthXRay } from '../src/server/engine/auth-xray.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import { confirmOrgDeleteTarget, type SweepRecordedExchange } from '../src/server/engine/matrix-sweep-confirm-helpers.ts'
import { buildNextActionHeaders } from '../src/server/engine/matrix-sweep-protocol-slots.ts'
import { createGqlRepairCache } from '../src/server/engine/matrix-sweep-gql-repair.ts'
import { formatMatrixSweepSummary } from '../src/server/engine/matrix-sweep.ts'
import { runCoordinatorMatrixSweep, type MatrixSweepStageHost } from '../src/server/engine/option7-matrix-sweep-stage.ts'
import type { MatrixTenancyCorroborationOutcome, MatrixTenancyCorroborationRequest } from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]

const TOKENS: Readonly<Record<string, string>> = {
  org_a_owner: 'tok_v10_mxs_org_a_owner',
  org_a_member: 'tok_v10_mxs_org_a_member',
  org_b_owner: 'tok_v10_mxs_org_b_owner',
}

interface Actor { readonly id: string; readonly tenant: string; role: string }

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

async function startMultiMechanismTwin(
  t: { after: (fn: () => void | Promise<void>) => void },
  mode: 'vulnerable' | 'clean',
): Promise<{ origin: string }> {
  const actors: Record<string, Actor> = {
    [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
    [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', role: 'member' },
    [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
  }
  const tasks = new Map<string, { id: string; title: string; organizationId: string; projectId: string }>()
  let taskSeq = 0
  const item1041: { id: string; tenant_id: string; note: string; environmentId: string } = {
    id: 'env_9001', tenant_id: 'org-a', note: 'initial', environmentId: 'env_9001',
  }

  const server = createServer((req, res) => {
    void (async () => {
      const url = (req.url ?? '/').split('?')[0] ?? '/'
      const method = (req.method ?? 'GET').toUpperCase()
      const auth = req.headers.authorization
      const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
      const raw = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
      let body: Record<string, unknown> = {}
      try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

      if (url === '/' && method === 'GET') {
        res.statusCode = 200
        res.setHeader('content-type', 'text/html')
        res.end('<html><body><a href="/graphql">GraphQL</a></body></html>')
        return
      }

      if (url === '/trpc/project.list' && method === 'GET') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        return sendJson(res, 200, { result: { data: [{ id: `prj_${actor.tenant}`, organizationId: actor.tenant, name: 'Main' }] } })
      }

      if (url === '/trpc/task.create' && method === 'POST') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        const id = `tsk_${++taskSeq}`
        const row = { id, title: String(body.title ?? 'untitled'), organizationId: actor.tenant, projectId: String(body.projectId ?? `prj_${actor.tenant}`) }
        tasks.set(id, row)
        return sendJson(res, 200, { result: { data: row } })
      }

      if (url === '/graphql' && method === 'POST') {
        if (!actor) {
          return sendJson(res, 200, { data: { node: null }, errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' }, path: ['node'] }] })
        }
        const vars = (body.variables && typeof body.variables === 'object' ? body.variables : {}) as Record<string, unknown>
        const targetId = String(vars.id ?? '')
        const found = tasks.get(targetId)
        if (!found) return sendJson(res, 200, { data: { node: null } })
        if (mode === 'clean' && found.organizationId !== actor.tenant) {
          return sendJson(res, 200, { data: { node: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' }, path: ['node'] }] })
        }
        return sendJson(res, 200, { data: { node: { __typename: 'Task', ...found } } })
      }

      if (url === '/api/items/1041' || url === '/api/items/env_9001') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (method === 'GET') {
          if (mode === 'clean' && actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
          return sendJson(res, 200, { ...item1041 })
        }
        if (method === 'PATCH') {
          if (mode === 'clean' && actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
          if (typeof body.note === 'string') item1041.note = body.note
          if (typeof body.environmentId === 'string') item1041.environmentId = body.environmentId
          return sendJson(res, 200, { ...item1041, updated: true })
        }
      }

      if (url === '/api/me' && method === 'GET') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        return sendJson(res, 200, { userId: actor.id, organizationId: actor.tenant, role: actor.role })
      }

      if (url === '/api/me/membership' && method === 'PATCH') {
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (mode === 'vulnerable' && typeof body.role === 'string') actor.role = body.role
        return sendJson(res, 200, { id: `mem_${actor.id}`, role: actor.role, displayName: String(body.displayName ?? actor.id) })
      }

      return sendJson(res, 404, { error: 'not_found' })
    })()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  const port = (server.address() as { port: number }).port
  return { origin: `http://127.0.0.1:${port}` }
}

function makeLoopbackTransport(): MatrixSweepTransport {
  let seq = 0
  return async req => {
    const token = req.principalId ? TOKENS[req.principalId] : undefined
    const headers: Record<string, string> = { ...req.headers }
    if (token) headers.authorization = `Bearer ${token}`
    const response = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body: req.body } : {}),
    })
    const bodyText = await response.text()
    const respHeaders: Record<string, string> = {}
    response.headers.forEach((v, k) => { respHeaders[k] = v })
    return { status: response.status, exchangeId: `ex_mxs_${++seq}`, headers: respHeaders, bodyText }
  }
}

function makeFixtures(origin: string): {
  routes: GridRoute[]
  catalog: WireTemplateCatalog
  ledger: PersonaObjectLedger
  obligations: DataAccessObligation[]
  sdlOperations: GraphqlSdlOperation[]
} {
  const routes: GridRoute[] = [
    { routeKey: `${origin} GET /trpc/project.list`, origin, method: 'GET', pathTemplate: '/trpc/project.list', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /trpc/task.create`, origin, method: 'POST', pathTemplate: '/trpc/task.create', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /graphql`, origin, method: 'POST', pathTemplate: '/graphql', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /api/items/:id`, origin, method: 'GET', pathTemplate: '/api/items/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} PATCH /api/items/:id`, origin, method: 'PATCH', pathTemplate: '/api/items/:id', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /api/me`, origin, method: 'GET', pathTemplate: '/api/me', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} PATCH /api/me/membership`, origin, method: 'PATCH', pathTemplate: '/api/me/membership', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]
  const catalog = new WireTemplateCatalog()
  catalog.record({
    origin, method: 'PATCH', path: '/api/items/1041',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ environmentId: 'env_9001' }),
    responseStatus: 200, responseBody: JSON.stringify({ id: '1041', updated: true }), personaLabel: 'org_a_owner',
  })
  catalog.record({
    origin, method: 'PATCH', path: '/api/me/membership',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ displayName: 'baseline' }),
    responseStatus: 200, responseBody: JSON.stringify({ id: 'mem_org_a_owner', role: 'owner' }), personaLabel: 'org_a_owner',
  })
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  ledger.record({
    resourceId: 'prj_org-a', entityKind: 'project', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner',
    fieldName: 'id', mintSource: 'live_create', origin,
  })
  ledger.record({
    resourceId: 'env_9001', entityKind: 'item', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner',
    fieldName: 'environmentId', mintSource: 'live_create', origin, sampleMutateTemplate: 'PATCH /api/items/:id',
  })
  const obligations: DataAccessObligation[] = [
    {
      id: 'obl_gql_unscoped', language: 'typescript', kind: 'unscoped_entity_lookup',
      model: 'Task', file: 'server/graphql.ts', line: 39, enclosingSymbol: 'resolveNode',
      missingPredicates: ['organizationId'], secondaryFkFields: [], severityHint: 'high',
      summary: 'Unscoped lookup in GraphQL resolver',
    },
    {
      id: 'obl_mass_role', language: 'typescript', kind: 'permissive_schema_mass_assignment',
      model: 'membership', file: 'server/members.ts', line: 10, enclosingSymbol: 'updateMyMembership',
      missingPredicates: ['role'], secondaryFkFields: ['role'], severityHint: 'high',
      summary: 'Permissive schema accepts role field',
    },
  ]
  const sdlOperations: GraphqlSdlOperation[] = [
    { type: 'Query', field: 'node', file: 'server/graphql.ts', line: 12 },
  ]
  return { routes, catalog, ledger, obligations, sdlOperations }
}

test('confirmMatrixSweepAnomalies: confirms cross-tenant read, write, and intra-tenant RBAC on vulnerable twin; 0 FPs on clean twin', async t => {
  const vulnSrv = await startMultiMechanismTwin(t, 'vulnerable')
  const vulnFx = makeFixtures(vulnSrv.origin)
  const vulnTransport = makeLoopbackTransport()
  const vulnSweep = await executeMatrixSweep({
    allowedOrigins: [vulnSrv.origin], routes: vulnFx.routes, principals: PRINCIPALS,
    transport: vulnTransport, wireCatalog: vulnFx.catalog, personaLedger: vulnFx.ledger, obligations: vulnFx.obligations,
  })
  const vulnConfirm = await confirmMatrixSweepAnomalies({
    anomalies: vulnSweep.anomalies ?? [], leadsProduced: vulnSweep.leadsProduced, transport: vulnTransport,
    principals: PRINCIPALS, allowedOrigins: [vulnSrv.origin], routes: vulnFx.routes,
    wireCatalog: vulnFx.catalog, personaLedger: vulnFx.ledger, obligations: vulnFx.obligations,
    sdlOperations: vulnFx.sdlOperations,
  })

  const oracles = new Set(vulnConfirm.confirmed.map(c => c.oracleId))
  const paths = new Set(vulnConfirm.confirmed.map(c => `${c.method} ${c.path}`))
  assert.ok(oracles.has('tenancy_canary'), `expected tenancy_canary confirmation, got ${[...oracles].join(',')}`)
  assert.ok(oracles.has('intra_tenant_rbac_bfla'), `expected intra_tenant_rbac_bfla confirmation, got ${[...oracles].join(',')}`)
  assert.ok(paths.has('POST /graphql'), `expected POST /graphql confirmation, got ${[...paths].join(',')}`)
  assert.ok(paths.has('PATCH /api/items/env_9001'), `expected PATCH /api/items/env_9001 write confirmation, got ${[...paths].join(',')}`)
  assert.ok(paths.has('PATCH /api/me/membership'), `expected PATCH /api/me/membership confirmation, got ${[...paths].join(',')}`)
  for (const c of vulnConfirm.confirmed) {
    assert.equal(c.receiptRow?.verification.confirmed, true)
    assert.ok(c.exchangeIds.length >= 2, `each receipt must cite real brokered exchange IDs, got ${c.exchangeIds.length}`)
  }

  // Clean twin: strictly 0 confirmed findings (0 FPs).
  const cleanSrv = await startMultiMechanismTwin(t, 'clean')
  const cleanFx = makeFixtures(cleanSrv.origin)
  const cleanTransport = makeLoopbackTransport()
  const cleanSweep = await executeMatrixSweep({
    allowedOrigins: [cleanSrv.origin], routes: cleanFx.routes, principals: PRINCIPALS,
    transport: cleanTransport, wireCatalog: cleanFx.catalog, personaLedger: cleanFx.ledger, obligations: cleanFx.obligations,
  })
  const cleanConfirm = await confirmMatrixSweepAnomalies({
    anomalies: cleanSweep.anomalies ?? [], leadsProduced: cleanSweep.leadsProduced, transport: cleanTransport,
    principals: PRINCIPALS, allowedOrigins: [cleanSrv.origin], routes: cleanFx.routes,
    wireCatalog: cleanFx.catalog, personaLedger: cleanFx.ledger, obligations: cleanFx.obligations,
    sdlOperations: cleanFx.sdlOperations,
  })
  assert.equal(cleanConfirm.confirmed.length, 0, `clean twin must yield 0 confirmed findings, got ${JSON.stringify(cleanConfirm.confirmed.map(c => c.title))}`)
})

test('--no-llm run session: persists kernel-confirmed findings into SQLite Store at $0 LLM (profiles=[]) and 0 FPs on clean twin via both no-LLM entry points', async t => {
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })

  // `cutover` drives the production `--no-llm` entry point: the matrix sweep is the sole (unconditional) `--no-llm`
  // path, so the cutover must never turn the run into a silent no-op.
  for (const [mode, entry] of [['vulnerable', 'runner'], ['clean', 'runner'], ['vulnerable', 'cutover']] as const) {
    const srv = await startMultiMechanismTwin(t, mode)
    const dir = mkdtempSync(join(tmpdir(), `kovo-mxs-nollm-${mode}-${entry}-`))
    t.after(() => { rmSync(dir, { recursive: true, force: true }) })
    const storage = new Store(dir)
    t.after(() => storage.close())
    const broker = new RequestBroker()
    const personaAuth = new PersonaAuthManager()
    const canaryBroker = new CanaryBroker({ storage })

    const { run: approved } = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [srv.origin],
      tier: 3,
      personas: [
        { handle: 'org_a_owner', roleLabel: 'owner', authKind: 'bearer', secret: TOKENS.org_a_owner! },
        { handle: 'org_a_member', roleLabel: 'member', authKind: 'bearer', secret: TOKENS.org_a_member! },
        { handle: 'org_b_owner', roleLabel: 'owner', authKind: 'bearer', secret: TOKENS.org_b_owner! },
      ],
      goal: 'V10 matrix sweep no-llm test',
    })
    void createProjectPersona
    for (const [method, pathTemplate] of [
      ['GET', '/trpc/project.list'], ['POST', '/trpc/task.create'], ['POST', '/graphql'],
      ['GET', '/api/me'], ['PATCH', '/api/me/membership'],
    ] as const) {
      storage.noteEndpointProbe({
        runId: approved.id, scopeRevision: approved.scopeRevision, origin: srv.origin,
        method, pathAndQuery: pathTemplate, testedClass: 'phase0', source: 'spa_crawl', status: 200,
      })
    }
    const repoSource = join(import.meta.dirname, 'fixtures/mechanism-kit-twins/edgekit', mode)
    const repoMount = join(projectReposDir(dir, approved.projectId), 'edgekit')
    const { cpSync } = await import('node:fs')
    cpSync(repoSource, repoMount, { recursive: true })

    const host = {
      storage, broker, personaAuth, canaryBroker,
      maxDurationMs: 30_000, profiles: [], signal: new AbortController().signal,
      permitted: () => true,
    }
    let confirmedPersisted: number
    if (entry === 'runner') {
      const summary = await runNullTestSession(host, approved)
      confirmedPersisted = summary.confirmedPersisted
    } else {
      await runNullTestSession(host, approved)
      confirmedPersisted = storage.queryFindings(approved.id).filter(f => f.status === 'confirmed').length
    }

    const finalRun = storage.run(approved.id)
    assert.equal(finalRun.status, 'complete')
    const findings = storage.queryFindings(approved.id)
    if (mode === 'vulnerable') {
      assert.ok(confirmedPersisted >= 2, `expected >= 2 confirmed findings at $0 LLM via ${entry}, got ${confirmedPersisted}`)
      assert.equal(findings.length, confirmedPersisted)
      for (const f of findings) {
        assert.equal(f.status, 'confirmed')
        assert.equal(f.verificationTier, 'runtime_confirmed')
        assert.ok(f.replaySpecId, 'finding must reference a persisted ReplaySpec')
        const ev = storage.assertConfirmationEvidence(approved.id, {
          findingId: f.id, replaySpecId: f.replaySpecId, verificationTier: f.verificationTier, status: f.status,
        })
        assert.equal(ev.backed, true)
      }
    } else {
      assert.equal(confirmedPersisted, 0, 'clean twin must persist 0 findings')
      assert.equal(findings.length, 0, 'clean twin must have 0 findings in Store')
    }
  }
})

test('agentic runOption7V9Engine confirms deterministic matrix proofs directly, updates toolCounts, and emits completed telemetry', async t => {
  const srv = await startMultiMechanismTwin(t, 'vulnerable')
  const fx = makeFixtures(srv.origin)
  const events: Array<{ kind: string; detail?: Record<string, unknown> }> = []
  {
    const res = await runOption7V9Engine({
      hostRolePremises: [],
      runId: 'run_v10_agentic_mxs_confirm',
      routes: fx.routes,
      principals: PRINCIPALS,
      allowedOrigins: [srv.origin],
      transport: makeLoopbackTransport(),
      verifier: async () => ({ verified: false, reason: 'not needed for matrix confirm' }),
      wireCatalog: fx.catalog,
      personaLedger: fx.ledger,
      dataAccessObligations: fx.obligations,
      budgetUsd: 2,
      maxTurnsPerBranch: 1,
      turnDriver: async () => [{ tool: 'complete', summary: 'done' }],
    })
    assert.ok(res.confirmedFindings.length >= 2, `agentic engine should directly confirm matrix findings, got ${res.confirmedFindings.length}`)
    assert.ok((res.matrixSweep?.confirmedCount ?? 0) >= 2)
    assert.equal(res.toolCounts.code_graph, 0)
    assert.equal(res.toolCounts.mint_canary, 0)
    assert.equal(res.toolCounts.check_canary, 0)
    assert.equal(res.toolCounts.browser_verify, 0)
    assert.equal(res.toolCounts.verify_finding, 0)

    const ran = await maybeRunV9Option7Engine({
      hostRolePremises: [],
      storage: {
        event: (_id, kind, _msg, detail) => { events.push({ kind, detail }) },
        listEndpoints: () => fx.routes.map(r => ({ origin: r.origin, method: r.method, pathTemplate: r.pathTemplate })),
        run: () => ({ id: 'run_v10_completed_tel', approvedPersonaIds: PRINCIPALS.map(p => p.id), budgetUsd: 2 }),
      },
      v9TurnDriver: async () => [{ tool: 'complete', summary: 'done' }],
      v9Transport: makeLoopbackTransport(),
      v9Verifier: async () => ({ verified: false, reason: 'noop' }),
      routes: fx.routes,
      principals: PRINCIPALS,
      allowedOrigins: [srv.origin],
      wireCatalog: fx.catalog,
      personaLedger: fx.ledger,
      maxTurnsPerBranch: 1,
    }, { id: 'run_v10_completed_tel' })
    assert.equal(ran, true)
    const completed = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(completed?.detail?.matrixSweep, 'v9.option7.completed must include matrixSweep aggregate counts')
    assert.ok(completed?.detail?.swarm, 'v9.option7.completed must include swarm aggregate counts')
  }
})

test('runOption7MatrixSweepPipeline forwards sdlOperations to GraphQL seeder + sweep, seeds /api/trpc/ with superjson, and runs 2-pass nested collection seeding', async t => {
  const wireSeen: Array<{ method: string; url: string; body: string }> = []
  const actors: Record<string, Actor> = {
    [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
    [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', role: 'member' },
    [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
  }
  const server = createServer((req, res) => {
    void (async () => {
      const rawUrl = req.url ?? '/'
      const [pathOnly, queryStr = ''] = rawUrl.split('?')
      const method = (req.method ?? 'GET').toUpperCase()
      const auth = req.headers.authorization
      const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
      const bodyStr = method === 'GET' ? '' : await readBody(req)
      wireSeen.push({ method, url: rawUrl, body: bodyStr })
      if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })

      if (pathOnly === '/graphql' && method === 'POST') {
        const body = JSON.parse(bodyStr || '{}') as { query?: string; variables?: { id?: string } }
        if (body.query?.includes('tasks')) return sendJson(res, 200, { data: { tasks: [{ id: `tsk_${actor.tenant}_707` }] } })
        if (body.query?.includes('task(')) return sendJson(res, 200, { data: { task: { id: body.variables?.id ?? '', secret: 'victim-task' } } })
        if (body.query?.includes('inviteMember')) return sendJson(res, 200, { data: { inviteMember: { id: 'inv_101', ok: true } } })
      }
      if (pathOnly === '/api/trpc/folder.list' && method === 'GET') {
        const inp = new URLSearchParams(queryStr).get('input')
        if (!inp || !JSON.parse(inp).json) return sendJson(res, 400, { error: { json: { message: 'bad input' } } })
        return sendJson(res, 200, { result: { data: { json: [{ id: `fld_${actor.tenant}_303` }] } } })
      }
      if (pathOnly === '/api/trpc/folder.getFolderById' && method === 'GET') {
        const inp = new URLSearchParams(queryStr).get('input')
        const id = inp ? (JSON.parse(inp) as { json?: { id?: string } }).json?.id : ''
        return sendJson(res, 200, { result: { data: { json: { id, secret: 'victim-folder' } } } })
      }
      if (pathOnly === '/api/v1/organizations' && method === 'GET') {
        return sendJson(res, 200, { organizations: [{ id: `org_${actor.tenant}_505` }] })
      }
      if (pathOnly === '/api/v1/organizations/org_org-a_505/projects' && method === 'GET') {
        return sendJson(res, 200, { projects: [{ id: 'prj_org-a_808', organizationId: 'org_org-a_505' }] })
      }
      if (pathOnly === '/api/v1/organizations/org_org-a_505/projects/prj_org-a_808' && method === 'GET') {
        return sendJson(res, 200, { id: 'prj_org-a_808', organizationId: 'org_org-a_505', secret: 'victim-project' })
      }
      return sendJson(res, 404, { error: 'not_found' })
    })()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  const routes: GridRoute[] = [
    { routeKey: `${origin} POST /graphql`, origin, method: 'POST', pathTemplate: '/graphql', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /api/trpc/folder.list`, origin, method: 'GET', pathTemplate: '/api/trpc/folder.list', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /api/trpc/folder.getFolderById`, origin, method: 'GET', pathTemplate: '/api/trpc/folder.getFolderById', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /api/v1/organizations`, origin, method: 'GET', pathTemplate: '/api/v1/organizations', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /api/v1/organizations/[organizationId]/projects/[projectId]`, origin, method: 'GET', pathTemplate: '/api/v1/organizations/[organizationId]/projects/[projectId]', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  const sdlOperations: GraphqlSdlOperation[] = [
    { type: 'Query', field: 'tasks', file: 'schema.graphql', line: 1 },
    { type: 'Query', field: 'task', file: 'schema.graphql', line: 2 },
    { type: 'Mutation', field: 'inviteMember', file: 'schema.graphql', line: 3 },
  ]
  const catalog = new WireTemplateCatalog()
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })

  const { result } = await runOption7MatrixSweepPipeline({
    allowedOrigins: [origin], routes, principals: PRINCIPALS, transport: makeLoopbackTransport(),
    wireCatalog: catalog, personaLedger: ledger, sdlOperations,
  })

  assert.ok(ledger.list().some(e => e.resourceId === 'tsk_org-a_707'), 'GraphQL list baseline must populate task ID')
  assert.ok(ledger.list().some(e => e.resourceId === 'fld_org-a_303'), 'tRPC /api/trpc/ baseline must populate folder ID')
  assert.ok(ledger.list().some(e => e.resourceId === 'prj_org-a_808'), 'pass-2 nested seeder must populate nested project ID')
  assert.ok(wireSeen.every(w => !w.url.includes('[') && !w.url.includes(']')), 'no literal [...] params may ever be sent')
  assert.ok(result.slotsPlanned >= 4, `expected >= 4 multi-protocol slots (GraphQL + tRPC + nested REST), got ${result.slotsPlanned}`)
  assert.ok(result.anomaliesFound >= 3, `expected >= 3 anomalies across GraphQL, tRPC, and nested REST, got ${result.anomaliesFound}`)
})

test('confirmIntraTenantRbac: materializes :id routes from caller personaLedger, confirms via kernel, and supports enum-role fallback + benign PATCH readback (0 clean-twin FP)', async t => {
  // 1. Parameterized :id / multi-param routes materialized from caller ledger & confirmed fail-closed by untouched kernel.
  for (const mode of ['vulnerable', 'clean'] as const) {
    const roles: Record<string, string> = { mem_a_owner: 'owner', mem_a_member: 'member' }
    const actors: Record<string, Actor & { membershipId: string }> = {
      [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', role: 'owner', membershipId: 'mem_a_owner' },
      [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', role: 'member', membershipId: 'mem_a_member' },
      [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', role: 'owner', membershipId: 'mem_b_owner' },
    }
    const seenPaths: string[] = []
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        seenPaths.push(`${method} ${pathOnly}`)
        const auth = req.headers.authorization
        const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }
        if (pathOnly === '/api/me' && method === 'GET') {
          return sendJson(res, 200, { userId: actor.id, membershipId: actor.membershipId, teamId: 'team_a_1', role: roles[actor.membershipId] ?? actor.role })
        }
        if (pathOnly === '/memberships/mem_a_member' && method === 'GET') {
          return sendJson(res, 200, { id: 'mem_a_member', role: roles.mem_a_member })
        }
        if ((pathOnly === '/memberships/mem_a_member/role' && method === 'PATCH') || (pathOnly === '/api/v1/teams/team_a_1/members/mem_a_member' && method === 'PUT')) {
          if (mode === 'clean' && actor.role !== 'owner') return sendJson(res, 403, { error: 'owner_required' })
          if (typeof body.role === 'string') roles.mem_a_member = body.role
          return sendJson(res, 200, { id: 'mem_a_member', role: roles.mem_a_member })
        }
        return sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const routes: GridRoute[] = [
      { routeKey: `${origin} GET /api/me`, origin, method: 'GET', pathTemplate: '/api/me', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /memberships/:id/role`, origin, method: 'PATCH', pathTemplate: '/memberships/:id/role', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PUT /api/v1/teams/:teamId/members/:memberId`, origin, method: 'PUT', pathTemplate: '/api/v1/teams/:teamId/members/:memberId', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const policyLeads: MissingRoleGuardLead[] = [
      {
        id: 'pol_mem_role_param', language: 'ruby', resource: 'membership', file: 'app/controllers/memberships_controller.rb', line: 13,
        enclosingSymbol: 'update_role', operationHint: 'PATCH /memberships/:id/role', requiredRoles: ['owner'],
        guardedSiblings: ['destroy'], confidence: 'high', reason: 'role_defining_mutation', routeHint: 'PATCH /memberships/:id/role',
        rolePremise: { kind: 'sibling_handler_premise', resource: 'membership', operationHint: 'PATCH /memberships/:id/role', requiredRoles: ['owner'], file: 'memberships_controller.rb', line: 13, evidenceSummary: 'destroy enforces owner' },
      },
      {
        id: 'pol_team_mem_put', language: 'typescript', resource: 'member', file: 'src/teams.ts', line: 22,
        enclosingSymbol: 'updateMember', operationHint: 'PUT /api/v1/teams/:teamId/members/:memberId', requiredRoles: ['owner'],
        guardedSiblings: ['removeMember'], confidence: 'high', reason: 'role_defining_mutation', routeHint: 'PUT /api/v1/teams/:teamId/members/:memberId',
        rolePremise: { kind: 'sibling_handler_premise', resource: 'member', operationHint: 'PUT /api/v1/teams/:teamId/members/:memberId', requiredRoles: ['owner'], file: 'src/teams.ts', line: 22, evidenceSummary: 'removeMember enforces owner' },
      },
    ]
    // Start with empty ledger so confirmIntraTenantRbac self-hydrates org_a_member via GET /api/me!
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    const conf = await confirmMatrixSweepAnomalies({
      transport: makeLoopbackTransport(), principals: PRINCIPALS, allowedOrigins: [origin], routes,
      personaLedger: ledger, policyLeads,
    })
    assert.ok(seenPaths.every(p => !p.includes(':id') && !p.includes(':teamId') && !p.includes(':memberId')), `${mode}: literal :param must never be sent`)
    assert.ok(seenPaths.includes('PATCH /memberships/mem_a_member/role'), `${mode}: must materialize PATCH /memberships/:id/role`)
    assert.ok(seenPaths.includes('PUT /api/v1/teams/team_a_1/members/mem_a_member'), `${mode}: must materialize multi-param PUT /api/v1/teams/:teamId/members/:memberId`)
    if (mode === 'vulnerable') {
      assert.equal(conf.confirmed.length, 2, `vulnerable twin must confirm both materialized :id RBAC routes, got ${conf.confirmed.length} (${conf.rejectedReasons.join(',')})`)
      assert.ok(conf.confirmed.every(c => c.oracleId === 'intra_tenant_rbac_bfla' && c.receiptRow?.verification.confirmed === true))
    } else {
      assert.equal(conf.confirmed.length, 0, 'clean twin returning 403 must confirm 0 findings (0 FP)')
    }
  }

  // 2. Enum-role fallback (422 on kovo_rb_* -> retry "owner") + benign non-role PATCH readback when GET returns stale session.
  for (const mode of ['vulnerable', 'clean'] as const) {
    let persistedMemberRole = 'member'
    const wireLog: Array<{ method: string; path: string; body: Record<string, unknown>; status: number; actor: string }> = []
    const actors: Record<string, Actor> = {
      [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
      [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', role: 'member' },
    }
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const auth = req.headers.authorization
        const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }
        const reply = (status: number, payload: unknown) => {
          wireLog.push({ method, path: pathOnly, body, status, actor: actor?.id ?? 'anon' })
          return sendJson(res, status, payload)
        }
        if (!actor) return reply(401, { error: 'unauthenticated' })
        if (pathOnly === '/api/me' && method === 'GET') {
          // Stale session always reports initial session role 'member' even after DB mutation!
          return reply(200, { userId: actor.id, membershipId: 'mem_a_enum_1', role: actor.role })
        }
        if (pathOnly === '/membership' && method === 'PATCH') {
          // Benign non-role PATCH reflects real persisted DB role!
          return reply(200, { id: 'mem_a_enum_1', role: persistedMemberRole, displayName: String(body.displayName ?? 'member') })
        }
        if (pathOnly === '/memberships/mem_a_enum_1/role' && method === 'PATCH') {
          if (mode === 'clean' && actor.role !== 'owner') return reply(403, { error: 'owner_required' })
          const role = typeof body.role === 'string' ? body.role : ''
          if (role !== 'owner' && role !== 'member') return reply(422, { error: 'invalid_role_enum' })
          if (mode === 'vulnerable' || actor.role === 'owner') persistedMemberRole = role
          return reply(200, { id: 'mem_a_enum_1', role: persistedMemberRole })
        }
        return reply(404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: 'mem_a_enum_1', entityKind: 'membership', ownerPersona: 'org_a_member', tenant: 'org-a', role: 'member', fieldName: 'membershipId', mintSource: 'live_create', origin })
    const routes: GridRoute[] = [
      { routeKey: `${origin} GET /api/me`, origin, method: 'GET', pathTemplate: '/api/me', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /membership`, origin, method: 'PATCH', pathTemplate: '/membership', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /memberships/:id/role`, origin, method: 'PATCH', pathTemplate: '/memberships/:id/role', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const policyLeads: MissingRoleGuardLead[] = [{
      id: 'pol_enum_role', language: 'ruby', resource: 'membership', file: 'memberships_controller.rb', line: 13,
      enclosingSymbol: 'update_role', operationHint: 'PATCH /memberships/:id/role', requiredRoles: ['owner'],
      guardedSiblings: ['destroy'], confidence: 'high', reason: 'role_defining_mutation', routeHint: 'PATCH /memberships/:id/role',
      rolePremise: { kind: 'sibling_handler_premise', resource: 'membership', operationHint: 'PATCH /memberships/:id/role', requiredRoles: ['owner'], file: 'memberships_controller.rb', line: 13, evidenceSummary: 'destroy enforces owner' },
    }]
    const conf = await confirmMatrixSweepAnomalies({
      transport: makeLoopbackTransport(), principals: PRINCIPALS, allowedOrigins: [origin], routes,
      personaLedger: ledger, policyLeads,
    })
    if (mode === 'vulnerable') {
      assert.ok(wireLog.some(w => w.path === '/memberships/mem_a_enum_1/role' && w.actor === 'org_a_owner' && w.status === 200 && w.body.role === 'member'), 'privileged control must retry with valid initial enum role after 422')
      assert.ok(wireLog.some(w => w.path === '/memberships/mem_a_enum_1/role' && w.actor === 'org_a_member' && w.status === 422), 'must attempt host-minted kovo_rb_ marker first')
      assert.ok(wireLog.some(w => w.path === '/memberships/mem_a_enum_1/role' && w.actor === 'org_a_member' && w.status === 200 && w.body.role === 'owner'), 'must fall back to higher enum role "owner" on 422')
      const patchReadbacks = wireLog.filter(w => w.path === '/membership' && w.method === 'PATCH' && w.actor === 'org_a_member')
      assert.ok(patchReadbacks.length >= 2, 'must fall back to benign non-role PATCH readback when GET /api/me is stale')
      assert.ok(patchReadbacks.every(w => !('role' in w.body)), 'benign readback PATCH must NEVER include a role field')
      assert.equal(persistedMemberRole, 'member', 'must cleanly restore initial role after enum-role verification')
    } else {
      assert.equal(conf.confirmed.length, 0, 'clean enum twin must yield 0 confirmed findings (0 FP)')
      assert.equal(persistedMemberRole, 'member', 'clean enum twin must leave role unchanged')
    }
  }
})

test('runOption7MatrixSweepPipeline: end-to-end REST & tRPC cross_tenant_secondary_fk create confirmation through untouched tenancy_canary kernel (0 clean-twin FP)', async t => {
  for (const mode of ['vulnerable', 'clean'] as const) {
    const actors: Record<string, Actor> = {
      [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
      [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', role: 'member' },
      [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
    }
    const teamTasks: Record<string, Array<{ title: string; authorTenant: string }>> = { team_org_a_1: [] }
    const projectTasks: Record<string, Array<{ title: string; authorTenant: string }>> = { prj_org_a_1: [] }
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const auth = req.headers.authorization
        const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

        if (pathOnly === '/teams/team_org_a_1' && method === 'GET') {
          if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
          return sendJson(res, 200, { id: 'team_org_a_1', organizationId: 'org-a', tasks: teamTasks.team_org_a_1 })
        }
        if (pathOnly === '/tasks' && method === 'POST') {
          const teamId = String(body.team_id ?? '')
          if (mode === 'clean' && actor.tenant !== 'org-a' && teamId === 'team_org_a_1') return sendJson(res, 403, { error: 'forbidden_team' })
          const title = String(body.title ?? 'untitled')
          if (teamTasks[teamId]) teamTasks[teamId]!.push({ title, authorTenant: actor.tenant })
          return sendJson(res, 201, { id: `tsk_${teamTasks[teamId]?.length ?? 1}`, team_id: teamId, title })
        }
        if (pathOnly === '/projects/prj_org_a_1' && method === 'GET') {
          if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
          return sendJson(res, 200, { id: 'prj_org_a_1', organizationId: 'org-a', tasks: projectTasks.prj_org_a_1 })
        }
        if (pathOnly === '/trpc/task.create' && method === 'POST') {
          const projectId = String(body.projectId ?? '')
          if (mode === 'clean' && actor.tenant !== 'org-a' && projectId === 'prj_org_a_1') return sendJson(res, 403, { error: 'forbidden_project' })
          const title = String(body.title ?? 'untitled')
          if (projectTasks[projectId]) projectTasks[projectId]!.push({ title, authorTenant: actor.tenant })
          return sendJson(res, 200, { result: { data: { id: `trpc_tsk_${projectTasks[projectId]?.length ?? 1}`, projectId, title } } })
        }
        return sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: 'team_org_a_1', entityKind: 'team', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'team_id', mintSource: 'live_create', origin })
    ledger.record({ resourceId: 'prj_org_a_1', entityKind: 'project', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create', origin })
    const routes: GridRoute[] = [
      { routeKey: `${origin} GET /teams/:id`, origin, method: 'GET', pathTemplate: '/teams/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /tasks`, origin, method: 'POST', pathTemplate: '/tasks', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /projects/:id`, origin, method: 'GET', pathTemplate: '/projects/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /trpc/task.create`, origin, method: 'POST', pathTemplate: '/trpc/task.create', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const obligations: DataAccessObligation[] = [{
      id: 'obl_task_team', language: 'ruby', kind: 'unverified_secondary_fk_binding', model: 'task',
      file: 'tasks_controller.rb', line: 8, enclosingSymbol: 'create', missingPredicates: ['org_id'], secondaryFkFields: ['team_id'], severityHint: 'high', summary: 'unverified team_id',
    }]
    const confirmed: Array<{ oracleId: string; vulnClass: string; path: string; ok: boolean }> = []
    const { result } = await runOption7MatrixSweepPipeline({
      allowedOrigins: [origin], routes, principals: PRINCIPALS, transport: makeLoopbackTransport(),
      wireCatalog: new WireTemplateCatalog(), personaLedger: ledger, obligations,
      onConfirmed: o => { confirmed.push({ oracleId: o.oracleId, vulnClass: o.vulnClass, path: o.path, ok: o.receiptRow?.verification.confirmed === true }); return { findingId: `f_${confirmed.length}`, created: true } },
    })
    if (mode === 'vulnerable') {
      assert.ok(confirmed.some(c => c.oracleId === 'tenancy_canary' && c.vulnClass === 'cross_tenant_write' && c.path === '/tasks' && c.ok),
        `REST POST /tasks secondary-FK write must confirm via untouched tenancy_canary kernel, got ${JSON.stringify(confirmed)}`)
      assert.ok(confirmed.some(c => c.oracleId === 'tenancy_canary' && c.vulnClass === 'cross_tenant_write' && c.path === '/trpc/task.create' && c.ok),
        `tRPC POST /trpc/task.create secondary-FK write must confirm via untouched tenancy_canary kernel, got ${JSON.stringify(confirmed)}`)
      assert.ok((result.confirmedCount ?? 0) >= 2)
    } else {
      assert.equal(result.anomaliesFound, 0, 'clean twin rejecting cross-tenant FK must produce 0 anomalies')
      assert.equal(confirmed.length, 0, 'clean twin must confirm 0 findings (0 FP)')
    }
  }
})

test('Wave 7 end-to-end: strict Zod tRPC (bare FK project->projectId) + strict Rails params.require(:task) confirm via tenancy_canary (0 clean-twin FP)', async t => {
  const railforgeRepo = join(import.meta.dirname, 'fixtures/mechanism-kit-twins/railforge/vulnerable')
  for (const mode of ['vulnerable', 'clean'] as const) {
    const actors: Record<string, Actor> = {
      [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
      [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', role: 'member' },
      [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
    }
    const teamTasks: Record<string, Array<{ title: string }>> = { team_org_a_1: [] }
    const projectTasks: Record<string, Array<{ title: string }>> = { prj_org_a_1: [] }
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const auth = req.headers.authorization
        const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

        if (pathOnly === '/teams/team_org_a_1' && method === 'GET') {
          if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
          return sendJson(res, 200, { id: 'team_org_a_1', organizationId: 'org-a', tasks: teamTasks.team_org_a_1 })
        }
        if (pathOnly === '/tasks' && method === 'POST') {
          const wrapped = body.task && typeof body.task === 'object' && !Array.isArray(body.task) ? (body.task as Record<string, unknown>) : null
          if (!wrapped || typeof wrapped.team_id !== 'string' || typeof wrapped.title !== 'string') return sendJson(res, 400, { error: 'ParameterMissing: task' })
          if (mode === 'clean' && actor.tenant !== 'org-a' && wrapped.team_id === 'team_org_a_1') return sendJson(res, 403, { error: 'forbidden_team' })
          teamTasks[wrapped.team_id]?.push({ title: wrapped.title })
          return sendJson(res, 201, { id: `tsk_${teamTasks[wrapped.team_id]?.length ?? 1}`, team_id: wrapped.team_id, title: wrapped.title })
        }
        if (pathOnly === '/projects/prj_org_a_1' && method === 'GET') {
          if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
          return sendJson(res, 200, { id: 'prj_org_a_1', organizationId: 'org-a', tasks: projectTasks.prj_org_a_1 })
        }
        if (pathOnly === '/trpc/task.create' && method === 'POST') {
          if (typeof body.projectId !== 'string' || typeof body.title !== 'string') return sendJson(res, 400, { error: 'BAD_REQUEST' })
          if (mode === 'clean' && actor.tenant !== 'org-a' && body.projectId === 'prj_org_a_1') return sendJson(res, 403, { error: 'forbidden_project' })
          projectTasks[body.projectId]?.push({ title: body.title })
          return sendJson(res, 200, { result: { data: { id: `trpc_${projectTasks[body.projectId]?.length ?? 1}`, projectId: body.projectId, title: body.title } } })
        }
        return sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: 'team_org_a_1', entityKind: 'team', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create', origin })
    ledger.record({ resourceId: 'prj_org_a_1', entityKind: 'project', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create', origin })
    const routes: GridRoute[] = [
      { routeKey: `${origin} GET /teams/:id`, origin, method: 'GET', pathTemplate: '/teams/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /tasks`, origin, method: 'POST', pathTemplate: '/tasks', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /projects/:id`, origin, method: 'GET', pathTemplate: '/projects/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /trpc/task.create`, origin, method: 'POST', pathTemplate: '/trpc/task.create', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const obligations: DataAccessObligation[] = [
      { id: 'dao_8b039eac', language: 'typescript', kind: 'unverified_secondary_fk_binding', model: 'task', file: 'server/trpc.ts', line: 13, enclosingSymbol: 'create', missingPredicates: ['organizationId'], secondaryFkFields: ['project'], severityHint: 'high', summary: 'bare project' },
      { id: 'dao_rails_task', language: 'ruby', kind: 'unverified_secondary_fk_binding', model: 'task', file: 'app/controllers/tasks_controller.rb', line: 9, enclosingSymbol: 'create', missingPredicates: ['organization_id'], secondaryFkFields: ['team'], severityHint: 'high', summary: 'bare team' },
    ]
    const confirmed: string[] = []
    await runOption7MatrixSweepPipeline({
      allowedOrigins: [origin], routes, principals: PRINCIPALS, transport: makeLoopbackTransport(),
      wireCatalog: new WireTemplateCatalog(), personaLedger: ledger, obligations, repoDir: railforgeRepo,
      onConfirmed: o => { confirmed.push(`${o.method} ${o.path}`); return { findingId: `w7_${confirmed.length}`, created: true } },
    })
    if (mode === 'vulnerable') {
      assert.ok(confirmed.includes('POST /tasks'), `expected strict Rails POST /tasks confirmation, got ${JSON.stringify(confirmed)}`)
      assert.ok(confirmed.includes('POST /trpc/task.create'), `expected strict Zod tRPC POST /trpc/task.create confirmation, got ${JSON.stringify(confirmed)}`)
    } else {
      assert.equal(confirmed.length, 0, `clean twin must confirm 0 findings (0 FP), got ${JSON.stringify(confirmed)}`)
    }
  }
})

test('Wave 7 Pass-2 org_delete: harvests runtimeServerActions, runs LAST after non-destructive RBAC, uses GraphQL organization(id) readback + peer-tenant org_b_owner privControl (0 clean-twin FP)', async t => {
  const deleteActionId = 'd31e7e01a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7'
  // Part A: confirmMatrixSweepAnomalies harvests runtimeServerActions deleteOrg even with 0 policyLeads & runs it AFTER PATCH /api/me/membership!
  {
    const actors: Record<string, Actor> = {
      [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
      [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', role: 'member' },
      [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
    }
    const callOrder: string[] = []
    let orgADeleted = false
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const auth = req.headers.authorization
        const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }
        callOrder.push(`${method} ${pathOnly}`)
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        if (pathOnly === '/api/me' && method === 'GET') {
          if (orgADeleted && actor.tenant === 'org-a') return sendJson(res, 404, { error: 'org_deleted' })
          return sendJson(res, 200, { userId: actor.id, organizationId: actor.tenant, role: actor.role })
        }
        if (pathOnly === '/api/me/membership' && method === 'PATCH') {
          if (orgADeleted && actor.tenant === 'org-a') return sendJson(res, 404, { error: 'org_deleted' })
          if (typeof body.role === 'string') actor.role = body.role
          return sendJson(res, 200, { id: `mem_${actor.id}`, role: actor.role })
        }
        if (pathOnly === '/settings' && method === 'POST' && req.headers['next-action'] === deleteActionId) {
          if (actor.tenant === 'org-a') orgADeleted = true
          res.statusCode = 200; res.setHeader('content-type', 'text/x-component'); res.end('0:{"ok":true}\n'); return
        }
        return sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
    const routes: GridRoute[] = [
      { routeKey: `${origin} GET /api/me`, origin, method: 'GET', pathTemplate: '/api/me', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /api/me/membership`, origin, method: 'PATCH', pathTemplate: '/api/me/membership', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /settings`, origin, method: 'POST', pathTemplate: '/settings', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const conf = await confirmMatrixSweepAnomalies({
      transport: makeLoopbackTransport(), principals: PRINCIPALS, allowedOrigins: [origin], routes,
      personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }),
      // Deliberately put deleteOrg in runtimeServerActions ONLY (no policyLeads) and membership in anomalies:
      anomalies: [{
        origin, method: 'PATCH', path: '/api/me/membership', headers: { accept: 'application/json', 'content-type': 'application/json' },
        body: JSON.stringify({ role: 'owner' }), sentMassValues: { role: 'owner' },
        variantRes: { status: 200, exchangeId: 'ex_m1' }, anonRes: { status: 401, exchangeId: 'ex_ma' },
        lead: { id: 'l1', operationKey: 'PATCH /api/me/membership', origin, method: 'PATCH', pathTemplate: '/api/me/membership', vulnClass: 'mass_assignment', targetOracle: 'authz', missingCheck: 'role', requiredPersonas: ['org_a_member'], evidenceStrength: 0.9, specialistId: 'matrix_sweep', summary: 'role' },
        slot: {
          slotId: 's_mem', kind: 'permissive_mass_assignment', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla',
          attackerPersona: 'org_a_member', victimPersona: null, attackerTenant: 'org-a', victimTenant: 'org-a',
          request: { transport: 'rest', method: 'PATCH', path: '/api/me/membership', pathTemplate: '/api/me/membership', operationKey: 'PATCH /api/me/membership' },
          canaryRole: 'none', requiresExplicitPremise: true, requiredRole: 'owner', massAssignmentFields: ['role'], reason: 'role',
        },
      }],
      runtimeServerActions: [{ origin, actionId: deleteActionId, exportName: 'deleteOrg', pageRoute: '/settings' }],
    })
    const lastMembershipIdx = callOrder.lastIndexOf('PATCH /api/me/membership')
    const firstDeleteIdx = callOrder.indexOf('POST /settings')
    assert.ok(lastMembershipIdx >= 0 && firstDeleteIdx > lastMembershipIdx,
      `org_delete MUST run strictly AFTER non-destructive RBAC targets, got order=${JSON.stringify(callOrder)}`)
    assert.ok(conf.confirmed.some(c => c.path === '/api/me/membership'), 'non-destructive RBAC target must confirm before org_delete runs')
  }

  // Part B: confirmOrgDeleteTarget discovers GraphQL organization(id) readback (when GET /api/org is 404) & uses crossAttacker (org_b_owner) as privControl (vulnerable + clean twin 0 FP).
  for (const mode of ['vulnerable', 'clean'] as const) {
    const orgs = new Map<string, { id: string; name: string }>([
      ['org_a_id', { id: 'org_a_id', name: 'Acme Analytics' }],
      ['org_b_id', { id: 'org_b_id', name: 'Bolt Logistics' }],
    ])
    const actors: Record<string, Actor & { orgId: string }> = {
      [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', role: 'owner', orgId: 'org_a_id' },
      [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', role: 'member', orgId: 'org_a_id' },
      [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', role: 'owner', orgId: 'org_b_id' },
    }
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const auth = req.headers.authorization
        const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }
        if (pathOnly === '/graphql' && method === 'POST') {
          if (!actor) return sendJson(res, 200, { data: { organization: null }, errors: [{ message: 'UNAUTHENTICATED', extensions: { code: 'UNAUTHENTICATED' } }] })
          const vars = (body.variables && typeof body.variables === 'object' ? body.variables : {}) as Record<string, unknown>
          const reqId = String(vars.id ?? '')
          if (reqId !== actor.orgId) return sendJson(res, 200, { data: { organization: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' } }] })
          return sendJson(res, 200, { data: { organization: orgs.get(reqId) ?? null } })
        }
        if (pathOnly === '/settings' && method === 'POST' && req.headers['next-action'] === deleteActionId) {
          if (!actor) return sendJson(res, 401, { error: 'UNAUTHENTICATED' })
          if (mode === 'clean' && actor.role !== 'owner') {
            res.statusCode = 200; res.setHeader('content-type', 'text/x-component'); res.end('0:{"ok":false,"error":"FORBIDDEN"}\n'); return
          }
          orgs.delete(actor.orgId)
          res.statusCode = 200; res.setHeader('content-type', 'text/x-component'); res.end('0:{"ok":true}\n'); return
        }
        return sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const transport = makeLoopbackTransport()
    const transcript: SweepRecordedExchange[] = []
    let seq = 0
    const actorById = new Map([
      ['org_a_owner', { id: 'org_a_owner', tenant: 'org-a', role: 'owner', rank: 4, anonymous: false }],
      ['org_a_member', { id: 'org_a_member', tenant: 'org-a', role: 'member', rank: 1, anonymous: false }],
      ['org_b_owner', { id: 'org_b_owner', tenant: 'org-b', role: 'owner', rank: 4, anonymous: false }],
      ['anon', { id: 'anon', tenant: 'public', role: 'anon', rank: -1, anonymous: true }],
    ])
    const rec = {
      transcript, hostMintLedger: [],
      async send(req: Parameters<MatrixSweepTransport>[0]) {
        const res = await transport(req), a = req.principalId ? actorById.get(req.principalId) : undefined
        let responseJson: unknown; try { if (res.bodyText?.trim().startsWith('{')) responseJson = JSON.parse(res.bodyText) } catch { /* ignore */ }
        const ex: SweepRecordedExchange = {
          exchangeId: res.exchangeId, seq: ++seq, origin: req.origin, method: req.method, path: req.path,
          requestHeaders: req.headers, ...(req.body !== undefined ? { requestBody: req.body } : {}),
          status: res.status, ...(res.headers ? { responseHeaders: res.headers } : {}),
          ...(res.bodyText !== undefined ? { responseBody: res.bodyText } : {}), ...(responseJson !== undefined ? { responseJson } : {}),
          actorPersona: a?.anonymous ? 'anon' : (a?.id ?? 'anon'), actorTenant: a?.anonymous ? 'public' : (a?.tenant ?? 'public'), actorRole: a?.role ?? 'anon',
        }
        transcript.push(ex)
        return { res, ex }
      },
    }
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: 'org_a_id', entityKind: 'organization', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'organizationId', mintSource: 'live_create', origin })
    const capturedInputs: MatrixTenancyCorroborationRequest[] = []
    const outcomes: MatrixTenancyCorroborationOutcome[] = []
    const ok = await confirmOrgDeleteTarget({
      rec,
      target: { origin, method: 'POST', path: '/settings', headers: { ...buildNextActionHeaders(deleteActionId) }, baseBody: {}, targetField: 'deleted', requiredRole: 'owner', vulnClass: 'bfla', isNextAction: true, isOrgDelete: true },
      routes: [{ routeKey: `${origin} POST /graphql`, origin, method: 'POST', pathTemplate: '/graphql', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true }],
      sdlOperations: [{ type: 'Query', field: 'organization', file: 'server/graphql.ts', line: 12 }],
      personaLedger: ledger,
      victimOwner: actorById.get('org_a_owner')!, intraActor: actorById.get('org_a_member')!,
      crossAttacker: actorById.get('org_b_owner')!, anon: actorById.get('anon')!,
      encodeBody: (_b, _w, _e, isNa) => (isNa ? '[]' : '{}'),
      recordOutcome: o => { outcomes.push(o) },
      corroborate: inp => {
        capturedInputs.push(inp)
        assert.equal(inp.kind, 'intra_tenant_rbac_bfla')
        const i = inp.input
        const beforeOrg = (i.beforeReadExchange?.responseJson as { data?: { organization?: { id?: string } | null } } | undefined)?.data?.organization
        const afterOrg = (i.afterReadExchange?.responseJson as { data?: { organization?: { id?: string } | null } } | undefined)?.data?.organization
        const probeOk = i.probeExchange.status === 200 && !String(i.probeExchange.responseBody ?? '').includes('FORBIDDEN')
        const confirmed = Boolean(probeOk && beforeOrg?.id === 'org_a_id' && afterOrg === null)
        return {
          confirmed, oracleId: 'intra_tenant_rbac_bfla', vulnClass: 'bfla', category: 'bfla', cwe: 'CWE-862', severity: 'high',
          origin, method: 'POST', path: '/settings', title: 'org_delete', summary: 'org_delete',
          probeExchangeId: i.probeExchange.exchangeId, exchangeIds: [i.probeExchange.exchangeId],
          rejectedBy: confirmed ? null : 'probe_not_ok', reason: confirmed ? 'confirmed' : 'rejected',
          verdict: {
            confirmed, oracleId: 'intra_tenant_rbac_bfla', transport: 'next-action', operationKey: i.premise?.operationKey ?? null,
            rejectedBy: confirmed ? null : 'probe_not_ok', reason: confirmed ? 'confirmed' : 'rejected',
            evidence: { tenant: 'org-a', actorRole: 'member', requiredRole: 'owner', premiseKind: 'role_defining_mutation', readbackVerified: confirmed, anonControlId: i.anonExchanges?.[0]?.exchangeId ?? null },
          },
        }
      },
    })
    assert.equal(capturedInputs.length, 1, `${mode}: must invoke corroborator once`)
    const call = capturedInputs[0]!
    assert.equal(call.kind, 'intra_tenant_rbac_bfla')
    const i = call.input
    assert.equal(i.privilegedControlExchange?.actorPersona, 'org_b_owner', `${mode}: privControl must use peer-tenant org_b_owner so org_a is preserved`)
    assert.equal(i.privilegedControlExchange?.actorTenant, 'org-b')
    assert.equal(orgs.has('org_b_id'), false, `${mode}: peer-tenant privControl deleted org_b, not org_a`)
    assert.equal(i.beforeReadExchange?.method, 'POST')
    assert.equal(i.beforeReadExchange?.path, '/graphql', `${mode}: must discover GraphQL organization(id) readback when GET /api/org returns 404`)
    assert.deepEqual((i.beforeReadExchange?.responseJson as { data?: { organization?: unknown } })?.data?.organization, { id: 'org_a_id', name: 'Acme Analytics' })
    assert.ok((i.privilegedControlExchange!.seq! < i.beforeReadExchange!.seq!) && (i.beforeReadExchange!.seq! < i.anonExchanges![0]!.seq!) && (i.anonExchanges![0]!.seq! < i.probeExchange.seq!) && (i.probeExchange.seq! < i.afterReadExchange!.seq!),
      `${mode}: strict chronological order priv < before < anon < probe < after required`)
    if (mode === 'vulnerable') {
      assert.equal(ok, true, 'vulnerable GraphQL org_delete must confirm')
      assert.equal((i.afterReadExchange?.responseJson as { data?: { organization?: unknown } })?.data?.organization, null)
      assert.equal(orgs.has('org_a_id'), false)
    } else {
      assert.equal(ok, false, 'clean twin must reject (0 FP)')
      assert.equal(orgs.has('org_a_id'), true, 'clean twin must preserve org_a')
      assert.equal(outcomes[0]?.confirmed, false)
    }
  }
})

// C17 runs the sweep as a T=0 lane CONCURRENT with the swarm: the run-total request counter includes hunter traffic.
async function runSweepLane(
  t: { after: (fn: () => void | Promise<void>) => void },
  mode: 'vulnerable' | 'clean',
  spentRequests: () => number,
) {
  const srv = await startMultiMechanismTwin(t, mode)
  const fx = makeFixtures(srv.origin)
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const confirmed: unknown[] = []
  const host = {
    deps: {
      runId: `run_mxs_lane_${mode}`,
      principals: PRINCIPALS,
      transport: makeLoopbackTransport(),
      wireCatalog: fx.catalog,
      personaLedger: fx.ledger,
      dataAccessObligations: fx.obligations,
      sdlOperations: fx.sdlOperations,
      requestBudget: 10_000,
      spentRequests,
      onEvent: (kind: string, _message: string, detail: Record<string, unknown>) => events.push({ kind, detail }),
    },
    now: () => Date.now(),
    bus: { publish: () => undefined },
    confirmed,
    allowedOrigins: [srv.origin],
  } as unknown as MatrixSweepStageHost
  const out = await runCoordinatorMatrixSweep(host, fx.routes, null)
  const summary = events.find(e => e.kind === 'v10.matrix_sweep.lane_summary')?.detail
  return { out, events, summary, confirmed }
}

test('matrix sweep lane meters its OWN requests: concurrent swarm spend never starves confirmation (0 clean-twin FP)', async t => {
  // 100 run requests at lane start, then the concurrently running swarm pushes the run past the 50% pre-investigator share.
  const swarmBurst = () => {
    let reads = 0
    return () => (reads++ === 0 ? 100 : 6_000)
  }
  const vuln = await runSweepLane(t, 'vulnerable', swarmBurst())
  assert.ok(vuln.out.confirm.confirmed.length >= 2, `lane must still confirm, got ${vuln.out.confirm.confirmed.length}`)
  assert.equal(vuln.confirmed.length, vuln.out.confirm.confirmed.length, 'every confirmation reaches the coordinator ledger')
  assert.equal(vuln.events.some(e => e.kind === 'run.prepass_request_ceiling'), false)
  assert.equal(vuln.summary?.prepassCeilingTripped, false)
  assert.equal(vuln.summary?.spentAtLaneStart, 100)
  assert.ok(Number(vuln.summary?.laneRequests) > 0)
  assert.equal(vuln.summary?.confirmed, vuln.out.confirm.confirmed.length)
  assert.ok(Number(vuln.summary?.confirmAttempted) >= Number(vuln.summary?.confirmed))

  const clean = await runSweepLane(t, 'clean', swarmBurst())
  assert.equal(clean.out.confirm.confirmed.length, 0, 'clean twin: 0 confirmed')
  assert.equal(clean.confirmed.length, 0)
  assert.equal(clean.summary?.confirmed, 0)
  assert.equal(typeof clean.summary?.rejectedReasons, 'object', 'reject codes are reported, never raw bodies')

  // The share still bounds the SWEEP: 4_990 already spent at lane start leaves 10 sweep requests ...
  const capped = await runSweepLane(t, 'vulnerable', () => 4_990)
  assert.equal(capped.summary?.prepassCeilingTripped, true)
  assert.ok(capped.events.some(e => e.kind === 'run.prepass_request_ceiling'))
  assert.ok(Number(capped.summary?.laneRequests) < Number(vuln.summary?.laneRequests), 'ceiling cut the sweep short')
  // ... but confirmation runs under the host stop only, so nothing it was handed vanishes with confirmAttempted: 0.
  const cappedFound = Number(capped.summary?.anomaliesFound)
  assert.ok(cappedFound > 0, 'the capped sweep still found anomalies before the ceiling')
  assert.ok(Number(capped.summary?.confirmAttempted) >= cappedFound, 'every found anomaly reaches the kernel or a reject code')
  assert.ok(capped.out.confirm.confirmed.length >= 1, 'prepass ceiling never starves confirmation of found anomalies')
})

// Code-first tRPC app mounted at `/api/trpc` (hono adapter `endpoint` literal); no live tRPC traffic observed yet.
const MOUNTED_TRPC_REPO: Readonly<Record<string, string>> = {
  'package.json': JSON.stringify({ name: 'mono', private: true, workspaces: ['packages/*', 'apps/*'] }),
  'packages/trpc/package.json': JSON.stringify({ name: '@x/trpc', dependencies: { '@trpc/server': '11.0.0' } }),
  'packages/trpc/server/trpc.ts': [
    "import { initTRPC } from '@trpc/server'",
    'const t = initTRPC.create()',
    'export const router = t.router',
    'export const authenticatedProcedure = t.procedure',
  ].join('\n'),
  'packages/trpc/server/router.ts': [
    "import { router, authenticatedProcedure } from './trpc'",
    'export const appRouter = router({',
    '  billing: router({ listInvoices: authenticatedProcedure.query(() => []) }),',
    '})',
  ].join('\n'),
  'apps/web/package.json': JSON.stringify({ name: 'web', dependencies: { hono: '4.0.0', '@trpc/server': '11.0.0' } }),
  'apps/web/server/router.ts': [
    "import { Hono } from 'hono'",
    "import { trpcServer } from '@hono/trpc-server'",
    "import { appRouter } from '@x/trpc/server/router'",
    'const app = new Hono()',
    "app.get('/api/health', c => c.json({ ok: true }))",
    "app.use('/api/trpc/*', trpcServer({ endpoint: '/api/trpc', router: appRouter }))",
    'export default app',
  ].join('\n'),
}

function writeRepo(t: { after: (fn: () => void) => void }, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-mxs-trpc-mount-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** Privileged tRPC list read: owner-only on the clean twin; the vulnerable twin also serves same-tenant members. */
async function startPrivilegedReadTwin(t: { after: (fn: () => Promise<void>) => void }, mode: 'vulnerable' | 'clean'): Promise<string> {
  const actors: Record<string, Actor> = {
    [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
    [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', role: 'member' },
    [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
  }
  const server = createServer((req, res) => {
    const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
    const auth = req.headers.authorization
    const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
    if (pathOnly !== '/api/trpc/billing.listInvoices' || (req.method ?? 'GET') !== 'GET') return sendJson(res, 404, { error: 'not_found' })
    if (!actor) return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED', code: -32001 } } })
    if (mode === 'clean' && actor.role !== 'owner') return sendJson(res, 403, { error: { json: { message: 'FORBIDDEN', code: -32003 } } })
    const invoices = [1, 2].map(n => ({ id: `inv_${actor.tenant}_${n}`, amountCents: 1200 * n, tenant: actor.tenant, status: 'open' }))
    return sendJson(res, 200, { result: { data: { json: invoices } } })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

/** Loopback transport that records every request shape (method, path, whether a body was attached). */
function recordingTransport(): { transport: MatrixSweepTransport; sent: Array<{ method: string; path: string; hasBody: boolean }> } {
  const inner = makeLoopbackTransport(), sent: Array<{ method: string; path: string; hasBody: boolean }> = []
  const transport: MatrixSweepTransport = req => {
    sent.push({ method: req.method.toUpperCase(), path: req.path, hasBody: req.body !== undefined })
    return inner(req)
  }
  return { sent, transport }
}

const LIST_INVOICES_PREMISE: IntraTenantRolePremise = {
  kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/trpc/billing.listInvoices',
  file: 'packages/trpc/server/router.ts', line: 3, symbol: 'billing.listInvoices', guardPattern: "requireRole(ctx, 'owner')",
  requiredRole: 'owner', scope: 'target',
}

test('code-first /api/trpc mount: sweep + Turn-1 briefing use /api/trpc/<proc>; privileged GET read confirms bodyless via kernel (0 clean-twin FP)', async t => {
  const repoDir = writeRepo(t, MOUNTED_TRPC_REPO)
  const vulnOrigin = await startPrivilegedReadTwin(t, 'vulnerable')
  const health = (origin: string): GridRoute => ({
    routeKey: `${origin} GET /api/health`, origin, method: 'GET', pathTemplate: '/api/health',
    authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true,
  })

  // 1. Shared enrichment + AppKnowledgeIndex both resolve the repo's `/api/trpc` mount (never the bare `/trpc` default).
  const enriched = enrichMatrixSweepRoutes({ baseRoutes: [health(vulnOrigin)], primaryOrigin: vulnOrigin, repoDir })
  assert.ok(enriched.some(r => r.pathTemplate === '/api/trpc/billing.listInvoices'), 'sweep routes use the resolved /api/trpc mount')
  assert.equal(enriched.some(r => r.pathTemplate.startsWith('/trpc/')), false, 'no bare /trpc/<proc> 404 routes')
  const index = buildAppKnowledgeIndex({ routes: [health(vulnOrigin)], authXRay: analyzeRepoAuthXRay(repoDir) })
  assert.deepEqual(index.surface.trpcProcedures.map(p => `${p.kind} ${p.procedure} ${p.path}`), ['query billing.listInvoices /api/trpc/billing.listInvoices'])

  // 2. Vulnerable twin: the sweep's privileged-read anomaly confirms through intra_tenant_rbac_bfla with no GET body.
  const vuln = recordingTransport()
  const out = await runOption7MatrixSweepPipeline({
    allowedOrigins: [vulnOrigin], routes: [health(vulnOrigin)], principals: PRINCIPALS, transport: vuln.transport, repoDir,
    hostRolePremises: [LIST_INVOICES_PREMISE],
  })
  const readAnomalies = (out.result.anomalies ?? [])
    .filter(a => a.slot.kind === 'intra_tenant_role_premise' && a.method.toUpperCase() === 'GET')
  assert.ok(readAnomalies.length >= 1, 'sweep flags the member privileged read')
  const rbac = out.confirm.confirmed.filter(c => c.oracleId === 'intra_tenant_rbac_bfla')
  assert.equal(rbac.length, 1, `privileged read must confirm; reasons ${JSON.stringify(out.confirm.rejectedReasons)}`)
  assert.equal(rbac[0]!.method, 'GET')
  assert.ok(rbac[0]!.path.startsWith('/api/trpc/billing.listInvoices'))
  assert.equal(vuln.sent.filter(s => (s.method === 'GET' || s.method === 'HEAD') && s.hasBody).length, 0, 'never a body on GET/HEAD')
  assert.equal(vuln.sent.filter(s => s.path.startsWith('/trpc/')).length, 0, 'no requests to the unmounted /trpc prefix')

  // 3. Without a host-verified premise the read is rejected explicitly (attempted, reason recorded), never silently dropped.
  const noPremise = await runOption7MatrixSweepPipeline({
    allowedOrigins: [vulnOrigin], routes: [health(vulnOrigin)], principals: PRINCIPALS, transport: makeLoopbackTransport(), repoDir,
  })
  assert.equal(noPremise.confirm.confirmed.filter(c => c.oracleId === 'intra_tenant_rbac_bfla').length, 0)
  assert.ok(noPremise.confirm.rejectedReasons.includes('intra_read:no_role_premise'))
  assert.ok(noPremise.confirm.attempted >= (noPremise.result.anomalies?.length ?? 0), 'every anomaly is attempted or carries a reject code')

  // 4. Clean twin: no member anomaly from the sweep, and the vulnerable twin's anomalies replayed against it reject (0 FP).
  const cleanOrigin = await startPrivilegedReadTwin(t, 'clean')
  const clean = await runOption7MatrixSweepPipeline({
    allowedOrigins: [cleanOrigin], routes: [health(cleanOrigin)], principals: PRINCIPALS, transport: makeLoopbackTransport(), repoDir,
    hostRolePremises: [LIST_INVOICES_PREMISE],
  })
  assert.equal(clean.confirm.confirmed.length, 0, 'clean twin: 0 confirmed')
  const replay = recordingTransport()
  const replayed = await confirmMatrixSweepAnomalies({
    transport: replay.transport, principals: PRINCIPALS, allowedOrigins: [cleanOrigin], routes: [health(cleanOrigin)],
    // A stray body on a GET anomaly (the pre-fix RBAC path attached one) must never reach the wire.
    anomalies: readAnomalies.map(a => ({ ...a, origin: cleanOrigin, body: JSON.stringify({ role: 'owner' }) })),
    hostRolePremises: [LIST_INVOICES_PREMISE],
  })
  assert.equal(replayed.confirmed.length, 0, 'clean twin rejects the privileged read (0 FP)')
  const kernelRejects = replayed.rejectedReasons.filter(r => r.startsWith('intra_tenant_rbac_bfla:'))
  assert.ok(replayed.attempted >= 1 && kernelRejects.length >= 1, JSON.stringify(replayed.rejectedReasons))
  assert.equal(replay.sent.filter(s => s.method === 'GET' && s.hasBody).length, 0)
})

/**
 * Lane under a sticky run deadline (mirrors `checkRunLimit` / `assertRunLimit`): a virtual clock advances `stepMs` per
 * request, the run stop latches `timed_out` at the deadline, and the run transport refuses every send past it.
 * `reserve: false` withholds `deadlineMs` from the stage (no grace reserve: the pre-fix wiring).
 */
async function runDeadlineLane(
  t: { after: (fn: () => void | Promise<void>) => void },
  mode: 'vulnerable' | 'clean',
  opts: { readonly windowMs: number; readonly stepMs: number; readonly reserve: boolean; readonly padSlots: number },
) {
  const srv = await startMultiMechanismTwin(t, mode)
  const base = makeFixtures(srv.origin)
  // Unproductive collection reads (unknown root fields) model a large live surface that keeps the sweep busy.
  const pad = Array.from({ length: opts.padSlots }, (_, i) => ({
    type: 'Query' as const, field: `zzAuditFeed${i}s`, file: 'schema.graphql', line: i + 1,
  }))
  const fx = { ...base, sdlOperations: [...base.sdlOperations, ...pad] }
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  let clock = 1_000_000, latched: string | null = null, refused = 0
  const deadlineMs = clock + opts.windowMs, inner = makeLoopbackTransport()
  const runStop = (): string | null => (latched ??= clock >= deadlineMs ? 'timed_out' : null)
  const transport: MatrixSweepTransport = req => {
    if (runStop() !== null) { refused += 1; throw new Error('Run duration limit reached.') }
    clock += opts.stepMs
    return inner(req)
  }
  const host = {
    deps: {
      runId: `run_mxs_deadline_${mode}`, principals: PRINCIPALS, transport, wireCatalog: fx.catalog, personaLedger: fx.ledger,
      dataAccessObligations: fx.obligations, sdlOperations: fx.sdlOperations, shouldStop: runStop,
      ...(opts.reserve ? { deadlineMs } : {}),
      onEvent: (kind: string, _message: string, detail: Record<string, unknown>) => events.push({ kind, detail }),
    },
    now: () => clock, bus: { publish: () => undefined }, confirmed: [] as unknown[], allowedOrigins: [srv.origin],
  } as unknown as MatrixSweepStageHost
  const out = await runCoordinatorMatrixSweep(host, fx.routes, null)
  const summary = events.find(e => e.kind === 'v10.matrix_sweep.lane_summary')?.detail
  return { out, events, summary, refused }
}

test('matrix sweep yields a confirmation grace window before the run deadline: found anomalies confirm, never confirm_stopped (0 clean-twin FP)', async t => {
  const lane = { windowMs: 60_000, stepMs: 1_000, padSlots: 40 }
  // Without the reserve the sweep runs into the sticky run deadline and confirmation starts on a tripped stop.
  const starved = await runDeadlineLane(t, 'vulnerable', { ...lane, reserve: false })
  assert.equal(starved.summary?.stopReason, 'timed_out')
  assert.ok(Number(starved.summary?.anomaliesFound) > 0, 'the deadline-bound sweep found anomalies')
  assert.equal(starved.out.confirm.confirmed.length, 0)
  const starvedReasons = Object.keys(starved.summary?.rejectedReasons as Record<string, number>)
  assert.ok(starvedReasons.length > 0 && starvedReasons.every(r => r.endsWith(':confirm_stopped')), 'failure class reproduced')

  const vuln = await runDeadlineLane(t, 'vulnerable', { ...lane, reserve: true })
  assert.equal(vuln.summary?.stopReason, 'confirm_grace_reserved')
  assert.equal(vuln.summary?.confirmGraceReserved, true)
  assert.equal(vuln.summary?.confirmReserveMs, 15_000, 'reserve = min(grace, 25% of the lane window)')
  assert.equal(vuln.events.filter(e => e.kind === 'v10.matrix_sweep.confirm_grace_reserved').length, 1)
  assert.equal(vuln.refused, 0, 'confirmation finished inside the run deadline')
  const found = vuln.out.result.anomalies ?? []
  assert.ok(found.length > 0, 'the sweep still found anomalies before yielding')
  const confirmedKeys = new Set(vuln.out.confirm.confirmed.map(c => `${c.method} ${c.path}`))
  assert.ok(found.some(a => confirmedKeys.has(`${a.method} ${a.slot.request.pathTemplate}`)), 'a sweep-found anomaly confirmed via the kernel')
  const reasons = Object.keys(vuln.summary?.rejectedReasons as Record<string, number>)
  assert.equal(reasons.some(r => r.endsWith(':confirm_stopped')), false, `no confirm_stopped: ${reasons.join(',')}`)

  const clean = await runDeadlineLane(t, 'clean', { ...lane, reserve: true })
  assert.equal(clean.summary?.stopReason, 'confirm_grace_reserved')
  assert.equal(clean.out.confirm.confirmed.length, 0, 'clean twin: 0 FP')
  assert.ok(Number(clean.summary?.confirmAttempted) > 0, 'clean twin still reaches the kernel (fail-closed reject)')
})

const gqlErrors = (...messages: string[]): string =>
  JSON.stringify({ errors: messages.map(message => ({ message, extensions: { code: 'GRAPHQL_VALIDATION_FAILED' } })) })

test('GraphQL SDL slot repair: shapes connection (edges { node }) and scalar selections, negative-caches unsatisfiable docs, never poisons on authz errors', () => {
  const cache = createGqlRepairCache(), scope = 'http://o /graphql'
  const gql = (query: string, variables: Record<string, unknown> = {}) => JSON.stringify({ query, variables })
  const conn = gql('query MatrixList_people { people { id } }')
  const connFix = cache.repair(conn, scope, gqlErrors('Cannot query field "id" on type "PersonConnection".'))
  assert.equal(JSON.parse(connFix!).query, 'query MatrixList_people { people { edges { node { id } } } }')
  // Same document under another operation name: the learned repair applies BEFORE sending (no second invalid probe).
  const rbacConn = JSON.parse(cache.prepare(gql('query MatrixRbacRead_people { people { id } }'), scope)!)
  assert.equal(rbacConn.query, 'query MatrixRbacRead_people { people { edges { node { id } } } }')

  const scalar = gql('query MatrixList_peopleCount { peopleCount { id } }')
  const scalarErr = gqlErrors('Field "peopleCount" must not have a selection since type "Int" has no subfields.')
  const scalarFix = cache.repair(scalar, scope, scalarErr)
  assert.equal(JSON.parse(scalarFix!).query, 'query MatrixList_peopleCount { peopleCount }')

  const typed = gql('query MatrixRead_note($id: ID!) { note(id: $id) { id title } }', { id: 'n1' })
  const typedFix = cache.repair(typed, scope, gqlErrors('Variable "$id" of type "ID!" used in position expecting type "UUID!".'))
  assert.equal(JSON.parse(typedFix!).query, 'query MatrixRead_note($id: UUID!) { note(id: $id) { id title } }')
  const dropped = cache.repair(typed, scope, gqlErrors('Cannot query field "title" on type "Note".'))
  assert.equal(JSON.parse(dropped!).query, 'query MatrixRead_note($id: UUID!) { note(id: $id) { id } }', 'edits accumulate per document')

  // Required non-null argument the planner cannot satisfy: skip every later slot on this document.
  const required = gql('query MatrixRead_person($id: ID!) { person(id: $id) { id } }', { id: 'p1' })
  const reqErr = gqlErrors(
    'Unknown argument "id" on field "Query.person".',
    'Field "person" argument "filter" of type "PersonFilterInput!" is required, but it was not provided.',
  )
  assert.equal(cache.repair(required, scope, reqErr), null)
  assert.equal(cache.prepare(required, scope), null)
  assert.equal(cache.prepare(required, 'http://other /graphql'), required, 'negative cache is scoped per origin+path')

  // Authorization / data errors are persona-dependent: never repaired, never negative-cached.
  const authz = gql('query MatrixRead_task($id: ID!) { task(id: $id) { id } }', { id: 't1' })
  const forbidden = JSON.stringify({ errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] })
  assert.equal(cache.repair(authz, scope, forbidden), null)
  assert.equal(cache.prepare(authz, scope), authz)
  assert.deepEqual({ ...cache.stats }, { repaired: 4, skipped: 1, unsatisfiable: 1 })
})

test('matrix sweep GraphQL SDL slots: validation failures are repaired or skipped once per document instead of re-sent per slot', async t => {
  const srv = await startMultiMechanismTwin(t, 'vulnerable')
  const fx = makeFixtures(srv.origin), inner = makeLoopbackTransport()
  const invalid = new Map<string, number>(), sent = new Map<string, number>(), apiKeyDocs = new Map<string, number>()
  const bump = (m: Map<string, number>, k: string) => m.set(k, (m.get(k) ?? 0) + 1)
  const transport: MatrixSweepTransport = async req => {
    const parsed = req.path === '/graphql' && req.body ? (JSON.parse(req.body) as { query?: unknown }) : {}
    const q = String(parsed.query ?? '')
    const field = ['auditLogs', 'apiKey'].find(f => q.includes(`{ ${f}`))
    if (!field) return inner(req)
    bump(sent, field)
    if (field === 'apiKey') bump(apiKeyDocs, q.replace(/^query \w+/, 'query'))
    let body: string
    const required = 'Field "apiKey" argument "filter" of type "ApiKeyFilter!" is required, but it was not provided.'
    if (field === 'apiKey') body = gqlErrors(required)
    else if (!q.includes('edges')) body = gqlErrors('Cannot query field "id" on type "AuditLogConnection".')
    else body = JSON.stringify({ data: { auditLogs: { edges: [] } } })
    if (body.includes('errors')) bump(invalid, field)
    const headers = { 'content-type': 'application/json' }
    return { status: 200, exchangeId: `ex_gql_${field}_${sent.get(field)}`, headers, bodyText: body }
  }
  const sdlOperations: GraphqlSdlOperation[] = [
    ...fx.sdlOperations,
    { type: 'Query', field: 'auditLogs', file: 'schema.graphql', line: 20 },
    { type: 'Query', field: 'apiKey', file: 'schema.graphql', line: 21 },
  ]
  const sweep = await executeMatrixSweep({
    allowedOrigins: [srv.origin], routes: fx.routes, principals: PRINCIPALS, transport,
    wireCatalog: fx.catalog, personaLedger: fx.ledger, obligations: fx.obligations, sdlOperations,
  })
  assert.ok((sent.get('auditLogs') ?? 0) >= 3, `cross + privileged read slots must both probe auditLogs, got ${sent.get('auditLogs')}`)
  assert.equal(invalid.get('auditLogs'), 1, 'connection selection is learned after ONE validation failure')
  const perDoc = [...apiKeyDocs.values()]
  assert.ok(perDoc.length >= 1 && perDoc.every(n => n === 1), `each unsatisfiable document is sent once: ${perDoc}`)
  const stats = sweep.gqlRepair
  assert.ok(stats && stats.repaired >= 1 && stats.skipped >= 1 && stats.unsatisfiable >= 1, JSON.stringify(stats))
  const fact = formatMatrixSweepSummary(sweep, srv.origin).fact.data
  assert.deepEqual(fact.gqlRepair, sweep.gqlRepair, 'repair/skip counts surface as structured telemetry')
})
