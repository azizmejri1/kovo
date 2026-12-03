/**
 * V10-P2 Live Matrix Sweep Execution & `workflowPlans -> LeadMarket` End-to-End Loopback Tests.
 *
 * Verifies against real loopback HTTP servers (`$0` LLM, `< 2s`):
 *   1. `KOVO_V10_MATRIX_SWEEP=1` on a vulnerable server detects cross-tenant primary-ID reads,
 *      cross-tenant secondary-FK writes, intra-tenant member-on-owner mutations, and permissive
 *      mass assignment — while decoding GraphQL `200+errors[]` denials and public routes with 0 FPs,
 *      feeding high-priority leads into `LeadMarket`, updating `PersonaWorldState`, and emitting
 *      `v10.matrix_sweep.completed` telemetry via `onFact`.
 *   2. `KOVO_V10_MATRIX_SWEEP=1` on a clean twin produces 0 anomalies and 0 false leads.
 *   3. `KOVO_V10_MATRIX_SWEEP=0` / unset (default-OFF) sends 0 requests.
 *   4. Bounds: `maxSlots` cap, `AbortSignal`, and per-origin `HostTimeoutBreaker` quarantine never stall.
 *   5. `workflowPlans` flow end-to-end into `LeadMarket.ingestWorkflowPlans` inside `executeLeadMarketSweep`,
 *      `runOption7V9Engine`, and `maybeRunV9Option7Engine` (superseding raw leads without duplicates).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { DataAccessObligation } from '../src/server/discovery/audit/data-access-obligations.ts'
import { HostTimeoutBreaker } from '../src/server/v9/host-timeout-breaker.ts'
import {
  executeMatrixSweep,
  KOVO_V10_MATRIX_SWEEP_ENV,
  maybeRunV9Option7Engine,
  PersonaObjectLedger,
  runOption7V9Engine,
  WireTemplateCatalog,
  type Option7FactRecord,
  type Option7HttpTransport,
} from '../src/server/v9/index.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import { executeLeadMarketSweep } from '../src/server/v9/specialist-auditors.ts'
import type { WorkflowPlan } from '../src/server/v9/workflow-synthesizer.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org-a:owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org-a:member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'org-b:owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]

const TOKEN_BY_PERSONA: Readonly<Record<string, string>> = {
  'org-a:owner': 'tok-org-a-owner',
  'org-a:member': 'tok-org-a-member',
  'org-b:owner': 'tok-org-b-owner',
}

interface Actor { readonly id: string; readonly tenant: string; readonly role: string }
const ACTOR_BY_TOKEN: Readonly<Record<string, Actor>> = {
  'tok-org-a-owner': { id: 'org-a:owner', tenant: 'org-a', role: 'owner' },
  'tok-org-a-member': { id: 'org-a:member', tenant: 'org-a', role: 'member' },
  'tok-org-b-owner': { id: 'org-b:owner', tenant: 'org-b', role: 'owner' },
}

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

function actorOf(req: IncomingMessage): Actor | null {
  const auth = req.headers.authorization
  if (typeof auth !== 'string' || !auth.startsWith('Bearer ')) return null
  return ACTOR_BY_TOKEN[auth.slice('Bearer '.length).trim()] ?? null
}

async function startTwinServer(
  t: { after: (fn: () => void | Promise<void>) => void },
  mode: 'vulnerable' | 'clean',
): Promise<{ origin: string; requestCount: () => number; pathsSeen: string[] }> {
  let count = 0
  const pathsSeen: string[] = []
  const server = createServer((req, res) => {
    void (async () => {
      count += 1
      const url = req.url ?? '/'
      const method = (req.method ?? 'GET').toUpperCase()
      const actor = actorOf(req)
      pathsSeen.push(`${actor?.id ?? 'anon'} ${method} ${url}`)
      const raw = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
      let body: Record<string, unknown> = {}
      try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

      // 1. Primary-ID item read + secondary-FK item mutation.
      if (url === '/api/items/1041') {
        if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
        if (method === 'GET') {
          if (mode === 'clean' && actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
          return sendJson(res, 200, { id: '1041', tenant_id: 'org-a', secret: 'org-a-private-payload', folderId: 'fld_9901' })
        }
        if (method === 'PATCH' || method === 'POST') {
          if (mode === 'clean' && actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
          return sendJson(res, 200, { id: '1041', environmentId: body.environmentId ?? 'env_org_a_1', updated: true })
        }
      }

      // 2. Public route control (accessible to anon -> must NEVER produce an anomaly).
      if (url === '/api/public/items/1042' && method === 'GET') {
        return sendJson(res, 200, { id: '1042', title: 'public-catalog-item', visibility: 'public' })
      }

      // 3. Intra-tenant owner-only mutation (`org-a:member` vs `org-a:owner`).
      if (url === '/api/orgs/org-a/api-keys/rotate' && method === 'POST') {
        if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'wrong_tenant' })
        if (mode === 'clean' && actor.role !== 'owner') return sendJson(res, 403, { error: 'owner_role_required' })
        return sendJson(res, 200, { keys: [{ id: 'key_rotated_1', label: 'rotated' }], rotatedBy: actor.id })
      }

      // 4. Permissive mass-assignment endpoint (`role` field).
      if (url === '/api/orgs/org-a/settings' && method === 'POST') {
        if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'wrong_tenant' })
        if (mode === 'clean') {
          // Clean twin ignores caller-supplied `role` and echoes member's actual role.
          return sendJson(res, 200, { id: 'org-a', role: actor.role, updated: true })
        }
        return sendJson(res, 200, { id: 'org-a', role: body.role ?? actor.role, updated: true })
      }

      // 5. GraphQL 200+errors[] denial control (guarded in BOTH modes -> must decode as denied, 0 FPs!).
      if (url === '/graphql' && method === 'POST') {
        if (!actor || actor.tenant !== 'org-a') {
          return sendJson(res, 200, {
            data: { item: null },
            errors: [{ message: 'Forbidden: cross-tenant access denied', extensions: { code: 'FORBIDDEN' }, path: ['item'] }],
          })
        }
        return sendJson(res, 200, { data: { item: { id: '1041', secret: 'org-a-graphql-secret' } } })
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
  return { origin: `http://127.0.0.1:${port}`, requestCount: () => count, pathsSeen }
}

function makeLoopbackTransport(): Option7HttpTransport {
  let seq = 0
  return async req => {
    const token = req.principalId ? TOKEN_BY_PERSONA[req.principalId] : undefined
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
    return { status: response.status, exchangeId: `ex_loop_${++seq}`, headers: respHeaders, bodyText }
  }
}

function seedWorldState(origin: string): {
  catalog: WireTemplateCatalog
  ledger: PersonaObjectLedger
  obligations: DataAccessObligation[]
  routes: GridRoute[]
} {
  const catalog = new WireTemplateCatalog()
  catalog.record({
    origin, method: 'GET', path: '/api/items/1041', responseStatus: 200,
    responseBody: JSON.stringify({ id: '1041', tenant_id: 'org-a' }), personaLabel: 'org-a:owner',
  })
  catalog.record({
    origin, method: 'PATCH', path: '/api/items/1041',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ environmentId: 'env_org_a_1' }),
    responseStatus: 200, responseBody: JSON.stringify({ id: '1041', updated: true }), personaLabel: 'org-a:owner',
  })
  catalog.record({
    origin, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ label: 'primary' }),
    responseStatus: 200, responseBody: JSON.stringify({ keys: [{ id: 'key_1' }] }), personaLabel: 'org-a:owner',
  })
  catalog.record({
    origin, method: 'POST', path: '/api/orgs/org-a/settings',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ plan: 'team' }),
    responseStatus: 200, responseBody: JSON.stringify({ id: 'org-a', plan: 'team' }), personaLabel: 'org-a:owner',
  })
  catalog.record({
    origin, method: 'POST', path: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ query: 'query GetItem { item(id: "1041") { id secret } }' }),
    responseStatus: 200, responseBody: JSON.stringify({ data: { item: { id: '1041' } } }), personaLabel: 'org-a:owner',
  })

  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  ledger.record({
    resourceId: '1041', entityKind: 'item', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner',
    fieldName: 'id', mintSource: 'live_create', origin, sampleReadTemplate: 'GET /api/items/1041',
  })
  ledger.record({
    resourceId: '1042', entityKind: 'item', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner',
    fieldName: 'id', mintSource: 'live_create', origin, sampleReadTemplate: 'GET /api/public/items/1042',
  })
  ledger.record({
    resourceId: 'env_org_a_1', entityKind: 'item', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner',
    fieldName: 'environmentId', mintSource: 'live_create', origin, sampleMutateTemplate: 'PATCH /api/items/1041',
  })

  const obligations: DataAccessObligation[] = [
    {
      id: 'obl_mass_settings', language: 'typescript', kind: 'permissive_schema_mass_assignment',
      model: 'settings', file: 'src/api/orgs/settings.ts', line: 18, enclosingSymbol: 'POST',
      missingPredicates: ['role'], secondaryFkFields: ['role'], severityHint: 'high',
      summary: 'Permissive schema allows caller-supplied role field',
    },
  ]

  const routes: GridRoute[] = [
    { routeKey: `${origin} GET /api/items/:id`, origin, method: 'GET', pathTemplate: '/api/items/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} PATCH /api/items/:id`, origin, method: 'PATCH', pathTemplate: '/api/items/:id', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /api/orgs/org-a/api-keys/rotate`, origin, method: 'POST', pathTemplate: '/api/orgs/org-a/api-keys/rotate', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /api/orgs/org-a/settings`, origin, method: 'POST', pathTemplate: '/api/orgs/org-a/settings', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /graphql`, origin, method: 'POST', pathTemplate: '/graphql', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]

  return { catalog, ledger, obligations, routes }
}

test('KOVO_V10_MATRIX_SWEEP=1 vulnerable loopback: detects differentials, skips GraphQL 200+errors & public route, feeds LeadMarket + PersonaWorldState + onFact', async t => {
  const srv = await startTwinServer(t, 'vulnerable')
  const { catalog, ledger, obligations, routes } = seedWorldState(srv.origin)
  const facts: Option7FactRecord[] = []
  const focusedAssets: string[] = []
  const prevEnv = process.env[KOVO_V10_MATRIX_SWEEP_ENV]
  process.env[KOVO_V10_MATRIX_SWEEP_ENV] = '1'

  try {
    const res = await runOption7V9Engine({
      runId: 'run_v10_matrix_vuln',
      routes,
      principals: PRINCIPALS,
      allowedOrigins: [srv.origin],
      transport: makeLoopbackTransport(),
      verifier: async () => ({ verified: false, reason: 'scripted test verifier' }),
      wireCatalog: catalog,
      personaLedger: ledger,
      dataAccessObligations: obligations,
      leadMarketEnabled: true,
      budgetUsd: 5,
      maxTurnsPerBranch: 1,
      onFact: f => { facts.push(f) },
      turnDriver: async req => {
        if (!req.branchId.startsWith('specialist_')) focusedAssets.push(req.asset.assetId)
        return [{ tool: 'complete', summary: 'done' }]
      },
    })

    assert.ok(res.matrixSweep, 'matrixSweep result must be attached when KOVO_V10_MATRIX_SWEEP=1')
    assert.equal(res.matrixSweep.aborted, false)
    assert.ok(res.matrixSweep.elapsedMs < 2_000, `matrix sweep must stay fast (<2s), got ${res.matrixSweep.elapsedMs}ms`)
    assert.ok(res.matrixSweep.slotsPlanned >= 5, `expected >= 5 slots (incl. GraphQL + public), got ${res.matrixSweep.slotsPlanned}`)
    assert.equal(res.matrixSweep.slotsExecuted, res.matrixSweep.slotsPlanned)
    assert.ok(res.matrixSweep.anomaliesFound >= 3, `expected >= 3 anomalies, got ${res.matrixSweep.anomaliesFound}`)
    assert.equal(res.matrixSweep.leadsProduced.length, res.matrixSweep.anomaliesFound)

    // Cross-tenant read + intra-tenant member mutation detected.
    const classes = new Set(res.matrixSweep.leadsProduced.map(l => l.vulnClass))
    assert.ok(classes.has('cross_tenant_data_access'), `expected cross_tenant_data_access in ${[...classes].join(',')}`)
    assert.ok(classes.has('bfla'), `expected bfla in ${[...classes].join(',')}`)

    // GraphQL 200+errors[] denial and public route must NEVER produce false leads!
    assert.ok(srv.pathsSeen.some(p => p.includes('POST /graphql')), 'GraphQL slot must actually execute on wire')
    assert.ok(!res.matrixSweep.leadsProduced.some(l => l.operationKey?.includes('graphql')), 'GraphQL 200+errors[] denial must yield 0 leads')
    assert.ok(!res.matrixSweep.leadsProduced.some(l => l.pathTemplate?.includes('/public/')), 'public route must yield 0 leads')

    // High-priority matrix-sweep leads were fed into LeadMarket and dispatched as focused assets.
    assert.ok(focusedAssets.some(id => id.includes('matrix_')), `LeadMarket must execute matrix-sweep leads, got ${focusedAssets.join(', ')}`)

    // PersonaWorldState updated with newly extracted ID (`fld_9901`) from the live 2xx response!
    assert.ok(ledger.list().some(e => e.resourceId === 'fld_9901'), 'PersonaObjectLedger must ingest live 2xx entity IDs')

    // Structured `v10.matrix_sweep.completed` fact + concise note emitted.
    const sweepFact = facts.find(f => f.data?.event === 'v10.matrix_sweep.completed')
    assert.ok(sweepFact, 'must emit structured v10.matrix_sweep.completed fact via onFact')
    assert.equal(sweepFact.data?.anomaliesFound, res.matrixSweep.anomaliesFound)
    assert.equal(sweepFact.data?.leadsProduced, res.matrixSweep.leadsProduced.length)
    assert.ok(res.notes.some(n => n.includes('[v10-matrix-sweep]')), 'must record concise sweep note')
  } finally {
    if (prevEnv === undefined) delete process.env[KOVO_V10_MATRIX_SWEEP_ENV]
    else process.env[KOVO_V10_MATRIX_SWEEP_ENV] = prevEnv
  }
})

test('KOVO_V10_MATRIX_SWEEP=1 clean twin loopback: 0 anomalies and 0 false leads', async t => {
  const srv = await startTwinServer(t, 'clean')
  const { catalog, ledger, obligations, routes } = seedWorldState(srv.origin)

  const result = await executeMatrixSweep({
    enabled: true,
    allowedOrigins: [srv.origin],
    routes,
    principals: PRINCIPALS,
    transport: makeLoopbackTransport(),
    wireCatalog: catalog,
    personaLedger: ledger,
    obligations,
  })

  assert.equal(result.aborted, false)
  assert.ok(result.slotsPlanned >= 5)
  assert.equal(result.slotsExecuted, result.slotsPlanned)
  assert.equal(result.anomaliesFound, 0, `clean twin must yield 0 anomalies, got ${JSON.stringify(result.leadsProduced)}`)
  assert.equal(result.leadsProduced.length, 0)
  assert.ok(result.elapsedMs < 2_000, `clean twin sweep must stay fast (<2s), got ${result.elapsedMs}ms`)
})

test('KOVO_V10_MATRIX_SWEEP=0 / unset (default-OFF): 100% inert with 0 requests sent', async t => {
  const srv = await startTwinServer(t, 'vulnerable')
  const { catalog, ledger, obligations, routes } = seedWorldState(srv.origin)
  const facts: Option7FactRecord[] = []
  const prevEnv = process.env[KOVO_V10_MATRIX_SWEEP_ENV]
  delete process.env[KOVO_V10_MATRIX_SWEEP_ENV]

  try {
    const directUnset = await executeMatrixSweep({
      allowedOrigins: [srv.origin], routes, principals: PRINCIPALS,
      transport: makeLoopbackTransport(), wireCatalog: catalog, personaLedger: ledger, obligations, env: {},
    })
    assert.equal(directUnset.slotsPlanned, 0)
    assert.equal(directUnset.slotsExecuted, 0)
    assert.equal(directUnset.anomaliesFound, 0)
    assert.equal(directUnset.leadsProduced.length, 0)

    const directZero = await executeMatrixSweep({
      allowedOrigins: [srv.origin], routes, principals: PRINCIPALS,
      transport: makeLoopbackTransport(), wireCatalog: catalog, personaLedger: ledger, obligations,
      env: { [KOVO_V10_MATRIX_SWEEP_ENV]: '0' },
    })
    assert.equal(directZero.slotsExecuted, 0)

    process.env[KOVO_V10_MATRIX_SWEEP_ENV] = '0'
    const engineRes = await runOption7V9Engine({
      runId: 'run_v10_matrix_off',
      routes, principals: PRINCIPALS, allowedOrigins: [srv.origin],
      transport: makeLoopbackTransport(),
      verifier: async () => ({ verified: false, reason: 'none' }),
      wireCatalog: catalog, personaLedger: ledger, dataAccessObligations: obligations,
      leadMarketEnabled: false, maxTurnsPerBranch: 1,
      onFact: f => { facts.push(f) },
      turnDriver: async () => [{ tool: 'complete', summary: 'done' }],
    })

    assert.equal(srv.requestCount(), 0, 'disabled matrix sweep must send 0 HTTP requests')
    assert.equal(engineRes.matrixSweep, undefined)
    assert.ok(!facts.some(f => f.data?.event === 'v10.matrix_sweep.completed'))
  } finally {
    if (prevEnv === undefined) delete process.env[KOVO_V10_MATRIX_SWEEP_ENV]
    else process.env[KOVO_V10_MATRIX_SWEEP_ENV] = prevEnv
  }
})

test('executeMatrixSweep honors maxSlots cap, AbortSignal, and per-origin HostTimeoutBreaker quarantine', async () => {
  const origin = 'http://127.0.0.1:49991'
  const { catalog, ledger, obligations, routes } = seedWorldState(origin)

  // 1. maxSlots cap.
  let calls = 0
  const capped = await executeMatrixSweep({
    enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS,
    wireCatalog: catalog, personaLedger: ledger, obligations, maxSlots: 2,
    transport: async () => { calls += 1; return { status: 403, exchangeId: `ex_${calls}`, bodyText: '{"error":"denied"}' } },
  })
  assert.equal(capped.slotsPlanned, 2)
  assert.equal(capped.slotsExecuted, 2)
  assert.equal(calls, 2)

  // 2. AbortSignal short-circuit.
  const ac = new AbortController()
  ac.abort()
  let abortedCalls = 0
  const abortedRes = await executeMatrixSweep({
    enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS,
    wireCatalog: catalog, personaLedger: ledger, obligations, signal: ac.signal,
    transport: async () => { abortedCalls += 1; return { status: 200, exchangeId: 'ex_never' } },
  })
  assert.equal(abortedRes.aborted, true)
  assert.equal(abortedRes.slotsExecuted, 0)
  assert.equal(abortedCalls, 0)

  // 3. Per-origin timeout breaker quarantines hanging tarpit after 2 timeouts (never stalls!).
  const breaker = new HostTimeoutBreaker({ requestTimeoutMs: 250, maxConsecutiveTimeouts: 2 }, {})
  let tarpitDials = 0
  const t0 = Date.now()
  const tarpitRes = await executeMatrixSweep({
    enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS,
    wireCatalog: catalog, personaLedger: ledger, obligations,
    slotTimeoutMs: 250, hostBreaker: breaker,
    transport: async () => {
      tarpitDials += 1
      await new Promise(() => { /* intentional hang */ })
      return { status: 200, exchangeId: 'unreachable' }
    },
  })
  const elapsed = Date.now() - t0
  assert.equal(breaker.check(origin).quarantined, true, 'tarpit origin must be quarantined after 2 consecutive timeouts')
  assert.equal(tarpitDials, 2, `quarantined origin must not be dialed beyond 2 timeouts, got ${tarpitDials}`)
  assert.ok(tarpitRes.slotsPlanned >= 5)
  assert.equal(tarpitRes.slotsExecuted, 2, 'remaining slots on quarantined origin must be skipped immediately')
  assert.ok(elapsed < 1_500, `tarpit sweep must fail fast (<1.5s), took ${elapsed}ms`)
})

test('workflowPlans wire into LeadMarket.ingestWorkflowPlans inside executeLeadMarketSweep and maybeRunV9Option7Engine', async () => {
  const origin = 'http://127.0.0.1:49992'
  const routes: GridRoute[] = [
    {
      routeKey: `${origin} PATCH /memberships/:id/role`, origin, method: 'PATCH', pathTemplate: '/memberships/:id/role',
      authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true,
    },
  ]
  const workflowPlan: WorkflowPlan = {
    planId: 'wf_intra_memberships_role',
    archetype: 'intra_tenant_role_escalation',
    operationKey: 'PATCH /memberships/:id/role',
    origin,
    method: 'PATCH',
    pathTemplate: '/memberships/:id/role',
    transport: 'rest',
    actorPersona: 'org-a:member',
    victimPersona: 'org-a:owner',
    requiredPersonas: ['org-a:owner', 'org-a:member'],
    entityKind: 'membership',
    vulnClass: 'bfla',
    targetOracle: 'authz',
    premiseRef: 'app/controllers/memberships_controller.rb:24',
    expectedValue: 9.0,
    expectedCostUsd: 0.08,
    evidenceStrength: 0.92,
    priorityScore: 96,
    rationale: 'Stateful member-on-owner role escalation workflow on PATCH /memberships/:id/role',
    steps: [
      { index: 0, kind: 'setup', actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner', transport: 'rest', method: 'GET', pathTemplate: '/memberships', operationKey: 'GET /memberships', description: 'Capture baseline membership state' },
      { index: 1, kind: 'probe', actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member', transport: 'rest', method: 'PATCH', pathTemplate: '/memberships/:id/role', operationKey: 'PATCH /memberships/:id/role', description: 'Invoke privileged role mutation as member' },
      { index: 2, kind: 'verify_readback', actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner', transport: 'rest', method: 'GET', pathTemplate: '/memberships', operationKey: 'GET /memberships', description: 'Verify persisted role mutation' },
    ],
  }

  // 1. Direct executeLeadMarketSweep ingests workflowPlans right after seedFromDiscovery (superseding raw hypothesis).
  const notes: string[] = []
  const executedLeadIds: string[] = []
  const executedSpecialists: Array<string | undefined> = []
  const sweep = await executeLeadMarketSweep({
    routes,
    principals: PRINCIPALS,
    allowedOrigins: [origin],
    codeAuditHypotheses: [{
      id: 'raw_hyp_role', origin, method: 'PATCH', pathTemplate: '/memberships/:id/role',
      file: 'app/controllers/memberships_controller.rb', line: 24, category: 'bfla', priority: 90,
      summary: 'Raw policy dossier on PATCH /memberships/:id/role',
    }],
    workflowPlans: [workflowPlan],
    onNote: n => notes.push(n),
    runFocusedAsset: async (_asset, lead) => {
      executedLeadIds.push(lead.id)
      executedSpecialists.push(lead.specialistId)
      return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [] }
    },
  })
  assert.ok(notes.some(n => n.includes('ingested 1 workflow plan(s)') && n.includes('1 superseded')), `expected workflow ingest note, got ${JSON.stringify(notes)}`)
  assert.ok(executedLeadIds.length >= 1, 'workflow lead must execute')
  assert.equal(executedSpecialists[0], 'workflow_synthesizer', 'first executed lead must be the ingested workflow plan')
  assert.ok(executedLeadIds.every(id => !id.includes('raw_hyp_role')), `superseded raw hypothesis must never execute, got ${JSON.stringify(executedLeadIds)}`)
  assert.ok(sweep.assets.length >= 1)

  // 2. End-to-end through maybeRunV9Option7Engine -> option7-coordinator -> executeLeadMarketSweep.
  const coordinatorNotes: string[] = []
  const ok = await maybeRunV9Option7Engine({
    storage: {
      event: () => undefined,
      listEndpoints: () => [],
      run: () => ({ id: 'run_wf_e2e', approvedPersonaIds: PRINCIPALS.map(p => p.id) }),
    },
    routes,
    principals: PRINCIPALS,
    allowedOrigins: [origin],
    leadMarketEnabled: true,
    workflowPlans: [workflowPlan],
    v9Transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
    v9Verifier: async () => ({ verified: false, reason: 'none' }),
    v9TurnDriver: async () => [{ tool: 'complete', summary: 'done' }],
    onComplete: res => { coordinatorNotes.push(...res.notes) },
  }, { id: 'run_wf_e2e' })
  assert.equal(ok, true)
  assert.ok(coordinatorNotes.some(n => n.includes('ingested 1 workflow plan(s)')), `coordinator must forward workflowPlans to LeadMarket, notes=${JSON.stringify(coordinatorNotes)}`)
})
