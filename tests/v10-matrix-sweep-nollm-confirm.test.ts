/**
 * V10-P3 `$0`-LLM Matrix Sweep Direct Kernel Confirmation & `--no-llm` Runner Tests.
 *
 * Verifies against real loopback HTTP servers + real `Store` + real `RequestBroker` + real
 * `createKernel().evaluateTenancyCanary` / `evaluateIntraTenantRbac` (`$0.00` LLM, `< 3s`):
 *   1. Vulnerable loopback confirms cross-tenant GraphQL read (`tenancy_canary` read),
 *      cross-tenant write (`tenancy_canary` write), and intra-tenant mass assignment
 *      (`intra_tenant_rbac_bfla`) through the ONE authoritative confirmation kernel.
 *   2. Clean twin rejects every candidate fail-closed (`0` confirmed, `0` FP).
 *   3. Full `runV10MatrixSweepNoLlm` runs with `profiles: []` (no LLM configured!), persists
 *      confirmed findings with valid `ReplaySpec` + `AgentScriptProofRecord` passing
 *      `storage.assertConfirmationEvidence(...)`, and records `0` findings on the clean twin.
 *   4. Default-OFF guard: `runV10MatrixNoLlmCutover` is a no-op when `KOVO_V10_MATRIX_SWEEP` is
 *      unset/`0`, and `runV10MatrixSweepNoLlm` fails closed when the flag is off.
 *   5. Agentic `runOption7V9Engine` confirms deterministic matrix anomalies directly, removes them
 *      from `remainingLeads`, exposes the extended `toolCounts` keys, and emits aggregate
 *      `matrixSweep` / `leadMarket` / `spendController` counts on `v9.option7.completed`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { DataAccessObligation, GraphqlSdlOperation } from '../src/server/discovery/audit/data-access-obligations.ts'
import { runV10MatrixNoLlmCutover, runV10MatrixSweepNoLlm } from '../src/server/orchestration/v9-cutover-helper.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import {
  confirmMatrixSweepAnomalies,
  executeMatrixSweep,
  KOVO_V10_MATRIX_SWEEP_ENV,
  maybeRunV9Option7Engine,
  PersonaObjectLedger,
  runOption7V9Engine,
  WireTemplateCatalog,
  type MatrixSweepTransport,
} from '../src/server/v9/index.ts'
import { runOption7MatrixSweepPipeline } from '../src/server/v9/matrix-sweep-confirm.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'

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
    enabled: true, allowedOrigins: [vulnSrv.origin], routes: vulnFx.routes, principals: PRINCIPALS,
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
    enabled: true, allowedOrigins: [cleanSrv.origin], routes: cleanFx.routes, principals: PRINCIPALS,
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

test('runV10MatrixSweepNoLlm: persists kernel-confirmed findings into SQLite Store at $0 LLM (profiles=[]) and 0 FPs on clean twin', async t => {
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })

  for (const mode of ['vulnerable', 'clean'] as const) {
    const srv = await startMultiMechanismTwin(t, mode)
    const dir = mkdtempSync(join(tmpdir(), `kovo-mxs-nollm-${mode}-`))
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
    const repoSource = join(import.meta.dirname, '..', 'benchmarks/mechanism-kit/apps/edgekit', mode)
    const repoMount = join(projectReposDir(dir, approved.projectId), 'edgekit')
    const { cpSync } = await import('node:fs')
    cpSync(repoSource, repoMount, { recursive: true })

    const summary = await runV10MatrixSweepNoLlm(
      {
        storage, broker, personaAuth, canaryBroker,
        maxDurationMs: 30_000, profiles: [], signal: new AbortController().signal,
        permitted: () => true,
      },
      approved,
      { [KOVO_V10_MATRIX_SWEEP_ENV]: '1', KOVO_V10_POLICY_LEADS: '1' },
    )

    const finalRun = storage.run(approved.id)
    assert.equal(finalRun.status, 'complete')
    const findings = storage.queryFindings(approved.id)
    if (mode === 'vulnerable') {
      assert.ok(summary.confirmedPersisted >= 2, `expected >= 2 confirmed findings at $0 LLM, got ${summary.confirmedPersisted}`)
      assert.equal(findings.length, summary.confirmedPersisted)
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
      assert.equal(summary.confirmedPersisted, 0, 'clean twin must persist 0 findings')
      assert.equal(findings.length, 0, 'clean twin must have 0 findings in Store')
    }
  }
})

test('default-OFF guard: runV10MatrixSweepNoLlm fails closed and runV10MatrixNoLlmCutover is a no-op when flag is unset/0', async () => {
  const prev = process.env[KOVO_V10_MATRIX_SWEEP_ENV]
  delete process.env[KOVO_V10_MATRIX_SWEEP_ENV]
  try {
    await assert.rejects(
      runV10MatrixSweepNoLlm({} as never, {} as never, {}),
      /KOVO_V10_MATRIX_SWEEP=1/,
    )
    await assert.rejects(
      runV10MatrixSweepNoLlm({} as never, {} as never, { [KOVO_V10_MATRIX_SWEEP_ENV]: '0' }),
      /KOVO_V10_MATRIX_SWEEP=1/,
    )
    // runV10MatrixNoLlmCutover must return immediately without touching host when flag is off.
    await runV10MatrixNoLlmCutover({} as never, {} as never)
  } finally {
    if (prev === undefined) delete process.env[KOVO_V10_MATRIX_SWEEP_ENV]
    else process.env[KOVO_V10_MATRIX_SWEEP_ENV] = prev
  }
})

test('agentic runOption7V9Engine confirms deterministic matrix proofs directly, updates toolCounts, and emits completed telemetry', async t => {
  const srv = await startMultiMechanismTwin(t, 'vulnerable')
  const fx = makeFixtures(srv.origin)
  const events: Array<{ kind: string; detail?: Record<string, unknown> }> = []
  const prev = process.env[KOVO_V10_MATRIX_SWEEP_ENV]
  process.env[KOVO_V10_MATRIX_SWEEP_ENV] = '1'
  try {
    const res = await runOption7V9Engine({
      runId: 'run_v10_agentic_mxs_confirm',
      routes: fx.routes,
      principals: PRINCIPALS,
      allowedOrigins: [srv.origin],
      transport: makeLoopbackTransport(),
      verifier: async () => ({ verified: false, reason: 'not needed for matrix confirm' }),
      wireCatalog: fx.catalog,
      personaLedger: fx.ledger,
      dataAccessObligations: fx.obligations,
      leadMarketEnabled: true,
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
    assert.equal(res.toolCounts.submit_verify_script, 0)
    assert.equal(res.toolCounts.verify_corroborated, 0)

    const ran = await maybeRunV9Option7Engine({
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
      leadMarketEnabled: true,
      maxTurnsPerBranch: 1,
    }, { id: 'run_v10_completed_tel' })
    assert.equal(ran, true)
    const completed = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(completed?.detail?.matrixSweep, 'v9.option7.completed must include matrixSweep aggregate counts')
    assert.ok(completed?.detail?.leadMarket, 'v9.option7.completed must include leadMarket aggregate counts')
    assert.ok(completed?.detail?.spendController, 'v9.option7.completed must include spendController aggregate counts')
  } finally {
    if (prev === undefined) delete process.env[KOVO_V10_MATRIX_SWEEP_ENV]
    else process.env[KOVO_V10_MATRIX_SWEEP_ENV] = prev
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
