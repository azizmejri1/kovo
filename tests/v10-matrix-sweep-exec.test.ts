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
 *   3. `KOVO_V10_MATRIX_SWEEP=0|false|off` (explicit opt-out of the default-ON sweep) sends 0 requests.
 *   4. Bounds: `maxSlots` cap, `AbortSignal`, and per-origin `HostTimeoutBreaker` quarantine never stall.
 *   5. `workflowPlans` flow end-to-end into `LeadMarket.ingestWorkflowPlans` inside `executeLeadMarketSweep`,
 *      `runOption7V9Engine`, and `maybeRunV9Option7Engine` (superseding raw leads without duplicates).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { DataAccessObligation, GraphqlSdlOperation } from '../src/server/discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { MatrixTenancyCorroborationOutcome } from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import { HostTimeoutBreaker } from '../src/server/engine/host-timeout-breaker.ts'
import {
  buildMatrixSweepPlan,
  executeMatrixSweep,
  KOVO_V10_MATRIX_SWEEP_ENV,
  maybeRunV9Option7Engine,
  PersonaObjectLedger,
  runOption7V9Engine,
  WireTemplateCatalog,
  type Option7FactRecord,
  type Option7HttpTransport,
} from '../src/server/engine/index.ts'
import { buildBrowserDiscoverySessionOptions, filterScopedBrowserCookies } from '../src/server/engine/browser-proxy-bridge.ts'
import { isV10MatrixSweepEnabled, personasFromGridPrincipals } from '../src/server/engine/matrix-sweep.ts'
import { buildPlausibleMutationBody, isPolicyBackedDomainMutationSlot, materializeMultiParamPath } from '../src/server/engine/matrix-sweep-protocol-slots.ts'
import { runOption7MatrixSweepPipeline, seedAuthenticatedBaselines } from '../src/server/engine/matrix-sweep-confirm.ts'
import { buildLiveOption7BrowserLaunch, buildV9LiveRepoBashAndBrowserSeam } from '../src/server/engine/repo-bash.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { executeLeadMarketSweep } from '../src/server/engine/specialist-auditors.ts'
import type { WorkflowPlan } from '../src/server/engine/workflow-synthesizer.ts'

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

test('KOVO_V10_MATRIX_SWEEP=0|false|off (explicit opt-out of default-ON): 100% inert with 0 requests sent', async t => {
  assert.equal(isV10MatrixSweepEnabled({}), true, 'unset env is default-ON')
  const srv = await startTwinServer(t, 'vulnerable')
  const { catalog, ledger, obligations, routes } = seedWorldState(srv.origin)
  const facts: Option7FactRecord[] = []
  const prevEnv = process.env[KOVO_V10_MATRIX_SWEEP_ENV]
  delete process.env[KOVO_V10_MATRIX_SWEEP_ENV]

  try {
    for (const optOut of ['false', 'off']) {
      const directOff = await executeMatrixSweep({
        allowedOrigins: [srv.origin], routes, principals: PRINCIPALS,
        transport: makeLoopbackTransport(), wireCatalog: catalog, personaLedger: ledger, obligations, env: { [KOVO_V10_MATRIX_SWEEP_ENV]: optOut },
      })
      assert.equal(directOff.slotsPlanned, 0)
      assert.equal(directOff.slotsExecuted, 0)
      assert.equal(directOff.anomaliesFound, 0)
      assert.equal(directOff.leadsProduced.length, 0)
    }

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

test('personasFromGridPrincipals & buildMatrixSweepPlan normalize free-text OSS role labels and plan fallback route/obligation slots with 0 exemplars', () => {
  const ossPrincipals: readonly GridPrincipal[] = [
    { id: 'org_a_owner', tenantId: 'org-a', role: 'org_a_owner (org-a owner)', privilegeTier: 'low', authState: 'active', multiTenant: true },
    { id: 'org_a_member', tenantId: 'org-a', role: 'org_a_member (org-a member)', privilegeTier: 'low', authState: 'active', multiTenant: true },
    { id: 'org_a_viewer', tenantId: 'org-a', role: 'org_a_viewer (non-admin viewer)', privilegeTier: 'low', authState: 'active', multiTenant: true },
    { id: 'org_b_owner', tenantId: 'org-b', role: 'org_b_owner (org-b owner)', privilegeTier: 'low', authState: 'active', multiTenant: true },
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  ]
  const parsed = personasFromGridPrincipals(ossPrincipals)
  assert.equal(parsed.find(p => p.persona === 'org_a_owner')?.role, 'owner')
  assert.equal(parsed.find(p => p.persona === 'org_a_member')?.role, 'member')
  assert.equal(parsed.find(p => p.persona === 'org_a_viewer')?.role, 'viewer')
  assert.equal(parsed.find(p => p.persona === 'org_b_owner')?.role, 'owner')
  assert.equal(parsed.find(p => p.persona === 'anon')?.anonymous, true)

  const origin = 'http://127.0.0.1:49995'
  const emptyCatalog = new WireTemplateCatalog()
  const ledger = new PersonaObjectLedger({ principals: ossPrincipals })
  ledger.record({
    resourceId: 'doc_org_a_7', entityKind: 'document', ownerPersona: 'org_a_owner',
    tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin,
  })
  const routes: GridRoute[] = [
    { routeKey: `${origin} GET /api/documents/:id`, origin, method: 'GET', pathTemplate: '/api/documents/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} PATCH /api/documents/:id`, origin, method: 'PATCH', pathTemplate: '/api/documents/:id', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} PATCH /api/me/membership`, origin, method: 'PATCH', pathTemplate: '/api/me/membership', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /api/orgs/api-keys/rotate`, origin, method: 'POST', pathTemplate: '/api/orgs/api-keys/rotate', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]
  const obligations: DataAccessObligation[] = [
    {
      id: 'obl_doc_read', language: 'typescript', kind: 'unscoped_entity_lookup',
      model: 'document', file: 'src/api/documents.ts', line: 12, enclosingSymbol: 'GET',
      missingPredicates: ['organizationId'], secondaryFkFields: [], severityHint: 'high', summary: 'unscoped doc read',
    },
    {
      id: 'obl_doc_fk', language: 'typescript', kind: 'unverified_secondary_fk_binding',
      model: 'document', file: 'src/api/documents.ts', line: 28, enclosingSymbol: 'PATCH',
      missingPredicates: ['organizationId'], secondaryFkFields: ['folderId'], severityHint: 'high', summary: 'unverified folderId',
    },
    {
      id: 'obl_mem_mass', language: 'typescript', kind: 'permissive_schema_mass_assignment',
      model: 'membership', file: 'src/api/membership.ts', line: 19, enclosingSymbol: 'PATCH',
      missingPredicates: ['role'], secondaryFkFields: ['role'], severityHint: 'high', summary: 'mass assignment role',
    },
  ]
  const policyLeads: MissingRoleGuardLead[] = [
    {
      id: 'pol_rotate_key', language: 'typescript', resource: 'api-keys', file: 'src/api/keys.ts', line: 44,
      enclosingSymbol: 'rotateApiKey', operationHint: 'rotateApiKey', requiredRoles: ['owner'],
      guardedSiblings: ['revokeApiKey'], confidence: 'high', reason: 'privileged_sibling_divergence',
      routeHint: 'POST /api/orgs/api-keys/rotate',
      rolePremise: { kind: 'sibling_handler_premise', resource: 'api-keys', operationHint: 'rotateApiKey', requiredRoles: ['owner'], file: 'src/api/keys.ts', line: 44, evidenceSummary: 'sibling requires owner' },
    },
  ]

  const plan = buildMatrixSweepPlan({ catalog: emptyCatalog, ledger, obligations, policyLeads, routes, personas: parsed })
  assert.ok(plan.counts.cross_tenant_primary_id >= 1, `expected cross_tenant_primary_id >= 1, got ${JSON.stringify(plan.counts)}`)
  assert.ok(plan.counts.cross_tenant_secondary_fk >= 1, `expected cross_tenant_secondary_fk >= 1, got ${JSON.stringify(plan.counts)}`)
  assert.ok(plan.counts.permissive_mass_assignment >= 1, `expected permissive_mass_assignment >= 1, got ${JSON.stringify(plan.counts)}`)
  assert.ok(plan.counts.intra_tenant_role_premise >= 1, `expected intra_tenant_role_premise >= 1, got ${JSON.stringify(plan.counts)}`)
  const intraSlots = plan.slots.filter(s => s.oracleId === 'intra_tenant_rbac_bfla')
  assert.ok(intraSlots.every(s => s.attackerPersona === 'org_a_member'), `expected org_a_member as intraActor, got ${JSON.stringify(intraSlots.map(s => s.attackerPersona))}`)
})

test('live Option7Engine with empty initial wireCatalog/personaLedger seeds org_a_owner baselines, achieves slotsPlanned>0 & slotsExecuted>0, and fires onMatrixConfirmed (0 FP on clean twin)', async t => {
  const ossPrincipals: readonly GridPrincipal[] = [
    { id: 'org_a_owner', tenantId: 'org-a', role: 'org_a_owner (org-a owner)', privilegeTier: 'low', authState: 'active', multiTenant: true },
    { id: 'org_a_member', tenantId: 'org-a', role: 'org_a_member (org-a member)', privilegeTier: 'low', authState: 'active', multiTenant: true },
    { id: 'org_b_owner', tenantId: 'org-b', role: 'org_b_owner (org-b owner)', privilegeTier: 'low', authState: 'active', multiTenant: true },
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  ]
  const tokMap: Readonly<Record<string, string>> = {
    org_a_owner: 'tok-cold-a-owner',
    org_a_member: 'tok-cold-a-member',
    org_b_owner: 'tok-cold-b-owner',
  }

  for (const mode of ['vulnerable', 'clean'] as const) {
    const actors: Record<string, { id: string; tenant: string; role: string }> = {
      'tok-cold-a-owner': { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
      'tok-cold-a-member': { id: 'org_a_member', tenant: 'org-a', role: 'member' },
      'tok-cold-b-owner': { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
    }
    const items = new Map<string, { id: string; title: string; organizationId: string }>([
      ['itm_9001', { id: 'itm_9001', title: 'org-a seeded item', organizationId: 'org-a' }],
    ])
    let seq = 1
    const server = createServer((req, res) => {
      void (async () => {
        const url = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const auth = req.headers.authorization
        const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
        const raw = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

        if (url === '/api/items' && method === 'GET') {
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          return sendJson(res, 200, { items: [...items.values()].filter(i => i.organizationId === actor.tenant) })
        }
        if (url === '/api/items' && method === 'POST') {
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          const id = `itm_new_${++seq}`
          const row = { id, title: String(body.title ?? 'untitled'), organizationId: actor.tenant }
          items.set(id, row)
          return sendJson(res, 201, row)
        }
        if (url.startsWith('/api/items/') && method === 'GET') {
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          const id = decodeURIComponent(url.slice('/api/items/'.length))
          const found = items.get(id)
          if (!found) return sendJson(res, 404, { error: 'not_found' })
          if (mode === 'clean' && found.organizationId !== actor.tenant) return sendJson(res, 403, { error: 'forbidden' })
          return sendJson(res, 200, found)
        }
        if (url === '/api/me' && method === 'GET') {
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          return sendJson(res, 200, { userId: actor.id, organizationId: actor.tenant, role: actor.role })
        }
        if (url === '/api/me/membership' && method === 'PATCH') {
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          if (mode === 'vulnerable' && typeof body.role === 'string') actor.role = body.role
          return sendJson(res, 200, { id: `mem_${actor.id}`, role: actor.role })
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

    let exSeq = 0
    const transport: Option7HttpTransport = async req => {
      const tok = req.principalId ? tokMap[req.principalId] : undefined
      const headers: Record<string, string> = { ...req.headers, ...(tok ? { authorization: `Bearer ${tok}` } : {}) }
      const response = await fetch(`${req.origin}${req.path}`, {
        method: req.method, headers,
        ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body: req.body } : {}),
      })
      const respHeaders: Record<string, string> = {}
      response.headers.forEach((v, k) => { respHeaders[k] = v })
      return { status: response.status, exchangeId: `ex_cold_${++exSeq}`, headers: respHeaders, bodyText: await response.text() }
    }

    const emptyCatalog = new WireTemplateCatalog()
    const emptyLedger = new PersonaObjectLedger({ principals: ossPrincipals })
    const routes: GridRoute[] = [
      { routeKey: `${origin} GET /api/items/:id`, origin, method: 'GET', pathTemplate: '/api/items/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /api/items`, origin, method: 'POST', pathTemplate: '/api/items', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /api/me`, origin, method: 'GET', pathTemplate: '/api/me', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /api/me/membership`, origin, method: 'PATCH', pathTemplate: '/api/me/membership', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const policyLeads: MissingRoleGuardLead[] = [
      {
        id: 'pol_mem_role', language: 'typescript', resource: 'membership', file: 'src/api/membership.ts', line: 12,
        enclosingSymbol: 'updateMembership', operationHint: 'updateMembership', requiredRoles: ['owner'],
        guardedSiblings: ['deleteMembership'], confidence: 'high', reason: 'role_defining_mutation',
        routeHint: 'PATCH /api/me/membership',
        rolePremise: { kind: 'whitebox_guard_premise', resource: 'membership', operationHint: 'updateMembership', requiredRoles: ['owner'], file: 'src/api/membership.ts', line: 12, evidenceSummary: 'role mutation requires owner' },
      },
    ]
    const sdlOperations: GraphqlSdlOperation[] = []
    const confirmedOutcomes: MatrixTenancyCorroborationOutcome[] = []

    const res = await runOption7V9Engine({
      runId: `run_cold_seed_${mode}`,
      routes,
      principals: ossPrincipals,
      allowedOrigins: [origin],
      transport,
      verifier: async () => ({ verified: false, reason: 'scripted noop' }),
      wireCatalog: emptyCatalog,
      personaLedger: emptyLedger,
      policyLeads,
      sdlOperations,
      runtimeServerActions: [],
      matrixSweepEnabled: true,
      leadMarketEnabled: true,
      budgetUsd: 2,
      maxTurnsPerBranch: 1,
      onMatrixConfirmed: outcome => {
        confirmedOutcomes.push(outcome)
        return { findingId: `persisted_${confirmedOutcomes.length}`, created: true }
      },
      turnDriver: async () => [{ tool: 'complete', summary: 'done' }],
    })

    assert.ok(res.matrixSweep, `${mode}: matrixSweep result must be present`)
    assert.ok(res.matrixSweep.slotsPlanned > 0, `${mode}: cold live run must seed baselines and achieve slotsPlanned > 0, got ${res.matrixSweep.slotsPlanned}`)
    assert.ok(res.matrixSweep.slotsExecuted > 0, `${mode}: cold live run must achieve slotsExecuted > 0, got ${res.matrixSweep.slotsExecuted}`)
    assert.ok(emptyLedger.list().some(e => e.resourceId === 'itm_9001' && e.ownerPersona === 'org_a_owner'), `${mode}: baseline seeder must harvest org_a_owner item ID`)
    assert.ok(emptyCatalog.list().some(e => e.personaLabel === 'org_a_owner'), `${mode}: baseline seeder must stamp wireCatalog exemplars with org_a_owner`)

    if (mode === 'vulnerable') {
      assert.ok(confirmedOutcomes.length >= 2, `expected >= 2 onMatrixConfirmed callbacks (read + rbac), got ${confirmedOutcomes.length}`)
      assert.ok(res.confirmedFindings.some(f => f.findingId === 'persisted_1'), 'onMatrixConfirmed findingId must propagate into engine confirmedFindings')
      assert.ok((res.matrixSweep.confirmedCount ?? 0) >= 2)
    } else {
      assert.equal(res.matrixSweep.anomaliesFound, 0, 'clean twin must produce 0 anomalies')
      assert.equal(confirmedOutcomes.length, 0, 'clean twin must fire onMatrixConfirmed 0 times')
      assert.equal(res.confirmedFindings.length, 0, 'clean twin must confirm 0 findings')
    }
  }
})

test('authenticated browser discovery stamps personaLabel=victimOwner.id, scopes cookies, gates credentials on tier>=2, and feeds wireCatalog/personaLedger without launching Chromium', async t => {
  const secretToken = 'tok_browser_secret_owner_999'
  const secretCookie = 'sid_browser_cookie_owner_888'
  const server = createServer((req, res) => {
    const url = (req.url ?? '/').split('?')[0] ?? '/'
    if (url === '/api/surveys/srv_browser_77') {
      if (!req.headers.authorization) return sendJson(res, 401, { error: 'unauthorized' })
      return sendJson(res, 200, { id: 'srv_browser_77', organizationId: 'org-a', secret: 'org-a-survey-data' })
    }
    return sendJson(res, 404, { error: 'not_found' })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

  const personas = new Map<string, ResolvedPersona>([
    ['org_a_owner', {
      id: 'p_owner', handle: 'org_a_owner', roleLabel: 'org_a_owner (org-a owner)', tenantRef: 'org-a',
      privilege: 'owner', originAllowlist: [origin], authKind: 'bearer', headerName: null,
      secret: secretToken, canaryMarkers: [],
    }],
  ])
  const ossPrincipals: readonly GridPrincipal[] = [
    { id: 'org_a_owner', tenantId: 'org-a', role: 'org_a_owner (org-a owner)', privilegeTier: 'high', authState: 'active', multiTenant: true },
    { id: 'org_b_owner', tenantId: 'org-b', role: 'org_b_owner (org-b owner)', privilegeTier: 'high', authState: 'active', multiTenant: true },
    { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  ]

  // 1. Tier 1 stays unauthenticated; Tier >= 2 attaches victimOwner credentials + personaLabel + secrets.
  const tier1Launch = buildLiveOption7BrowserLaunch({ enabled: true, allowedOrigins: [origin], tier: 1, personas, principals: ossPrincipals })
  assert.ok(tier1Launch)
  assert.equal(tier1Launch.personaLabel, undefined)
  assert.equal(tier1Launch.extraHTTPHeaders, undefined)

  const seamTier2 = buildV9LiveRepoBashAndBrowserSeam({
    repoDir: null, runId: 'run_auth_browser_seam', browserDiscovery: true, allowedOrigins: [origin],
    tier: 2, personas, principals: ossPrincipals,
  })
  assert.ok(seamTier2.browser)
  assert.equal(seamTier2.browser.personaLabel, 'org_a_owner')
  assert.equal(seamTier2.browser.extraHTTPHeaders?.Authorization, `Bearer ${secretToken}`)

  // 2. Cookie scope filter keeps allowed-origin cookies and drops out-of-scope cookies.
  const scopedCookies = filterScopedBrowserCookies([
    { name: 'sid', value: secretCookie, domain: '127.0.0.1', path: '/', httpOnly: true, secure: false },
    { name: 'other', value: 'off_scope_val', domain: 'evil.example.test', path: '/', httpOnly: true, secure: true },
  ], [origin])
  assert.equal(scopedCookies.length, 1)
  assert.equal(scopedCookies[0]?.name, 'sid')

  // 3. buildBrowserDiscoverySessionOptions infers victimOwner.id when auth headers/cookies are present, and stays undefined when unauthenticated.
  const catalog = new WireTemplateCatalog()
  const authSessionOpts = buildBrowserDiscoverySessionOptions({
    runId: 'run_auth_browser_opts', allowedOrigins: [origin],
    extraHTTPHeaders: { Authorization: `Bearer ${secretToken}` }, cookies: scopedCookies,
    wireCatalog: catalog, fallbackVictimOwnerId: 'org_a_owner',
  })
  assert.equal(authSessionOpts.personaLabel, 'org_a_owner', 'authenticated browser discovery must stamp personaLabel=victimOwner.id instead of "browser"')
  assert.equal(authSessionOpts.cookies?.length, 1)
  assert.equal(authSessionOpts.wireCatalog, catalog)

  const unauthSessionOpts = buildBrowserDiscoverySessionOptions({
    runId: 'run_unauth_browser_opts', allowedOrigins: [origin],
    extraHTTPHeaders: { 'X-Authorized-Scan': 'kovo-qa' }, fallbackVictimOwnerId: 'org_a_owner',
  })
  assert.equal(unauthSessionOpts.personaLabel, undefined, 'unauthenticated browser discovery must not falsely stamp victimOwner.id')

  // 4. Browser-stamped exemplar hydrates personaLedger with org_a_owner ID before matrix sweep and drives slotsPlanned > 0 & anomaliesFound >= 1.
  const ledger = new PersonaObjectLedger({ principals: ossPrincipals })
  const recorded = catalog.record({
    origin, method: 'GET', path: '/api/surveys',
    requestHeaders: { authorization: `Bearer ${secretToken}`, cookie: `sid=${secretCookie}` },
    responseStatus: 200, responseBody: JSON.stringify({ surveys: [{ id: 'srv_browser_77', organizationId: 'org-a', title: 'NPS' }] }),
    personaLabel: authSessionOpts.personaLabel!,
    secrets: [{ value: secretToken, placeholder: '[redacted:owner_tok]' }, { value: secretCookie, placeholder: '[redacted:owner_sid]' }],
  })
  assert.ok(recorded)
  assert.equal(recorded.personaLabel, 'org_a_owner')
  assert.ok(!JSON.stringify(catalog.snapshot()).includes(secretToken), 'raw bearer secret must never leak into WireTemplateCatalog')
  assert.ok(!JSON.stringify(catalog.snapshot()).includes(secretCookie), 'raw cookie secret must never leak into WireTemplateCatalog')
  ledger.hydrateFromWireExemplars(catalog.snapshot())
  assert.ok(ledger.list().some(e => e.resourceId === 'srv_browser_77' && e.ownerPersona === 'org_a_owner'))

  let exSeq = 0
  const transport: Option7HttpTransport = async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId === 'org_a_owner') headers.authorization = `Bearer ${secretToken}`
    else if (req.principalId === 'org_b_owner') headers.authorization = 'Bearer tok_org_b_owner'
    const response = await fetch(`${req.origin}${req.path}`, { method: req.method, headers })
    return { status: response.status, exchangeId: `ex_br_${++exSeq}`, bodyText: await response.text() }
  }

  const res = await runOption7V9Engine({
    runId: 'run_auth_browser_matrix',
    routes: [
      { routeKey: `${origin} GET /api/surveys/:id`, origin, method: 'GET', pathTemplate: '/api/surveys/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    ],
    principals: ossPrincipals,
    allowedOrigins: [origin],
    transport,
    verifier: async () => ({ verified: false, reason: 'noop' }),
    wireCatalog: catalog,
    personaLedger: ledger,
    matrixSweepEnabled: true,
    leadMarketEnabled: false,
    maxTurnsPerBranch: 1,
    turnDriver: async () => [{ tool: 'complete', summary: 'done' }],
  })

  assert.ok((res.matrixSweep?.slotsPlanned ?? 0) > 0, `browser-hydrated ID must yield slotsPlanned > 0, got ${res.matrixSweep?.slotsPlanned}`)
  assert.ok((res.matrixSweep?.slotsExecuted ?? 0) > 0, `browser-hydrated ID must yield slotsExecuted > 0, got ${res.matrixSweep?.slotsExecuted}`)
  assert.ok((res.matrixSweep?.anomaliesFound ?? 0) >= 1, 'matrix sweep must detect cross-tenant anomaly on browser-discovered survey ID')
})

test('Wave 4 GraphQL SDL slot planning + GraphQL list baseline seeding (incl. Relay connection retry & /metadata)', async t => {
  const sdlOperations: GraphqlSdlOperation[] = [
    { type: 'Query', field: 'currentUser', file: 'src/graphql/user.graphql', line: 2 },
    { type: 'Query', field: 'companies', file: 'src/graphql/company.graphql', line: 4 },
    { type: 'Query', field: 'company', file: 'src/graphql/company.graphql', line: 5 },
    { type: 'Query', field: 'findOneObject', file: 'src/metadata/object.graphql', line: 8 },
    { type: 'Mutation', field: 'deleteWorkspaceMember', file: 'src/graphql/member.graphql', line: 12 },
    { type: 'Mutation', field: 'updateWorkspaceSettings', file: 'src/graphql/settings.graphql', line: 18 },
  ]

  for (const mode of ['vulnerable', 'clean'] as const) {
    const seenGqlOps: Array<{ path: string; actor: string; opName?: string; vars?: Record<string, unknown> }> = []
    const server = createServer((req, res) => {
      void (async () => {
        const url = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

        if (url === '/rest/companies' && method === 'GET') {
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          return sendJson(res, 200, { companies: [{ id: `cmp_rest_${actor.tenant}_202`, name: 'Acme' }] })
        }

        if ((url === '/graphql' || url === '/metadata') && method === 'POST') {
          const query = typeof body.query === 'string' ? body.query : ''
          const opName = typeof body.operationName === 'string' ? body.operationName : undefined
          const vars = (body.variables && typeof body.variables === 'object' ? body.variables : {}) as Record<string, unknown>
          seenGqlOps.push({ path: url, actor: actor?.id ?? 'anon', ...(opName ? { opName } : {}), vars })
          if (!actor) return sendJson(res, 200, { data: null, errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }] })

          if (query.includes('currentUser')) {
            return sendJson(res, 200, { data: { currentUser: { id: `usr_${actor.tenant}_101` } } })
          }
          if (query.includes('companies')) {
            // Simulate Relay connection schema: flat `{ companies { id } }` errors, retry `{ edges { node { id } } }` succeeds.
            if (!query.includes('edges')) {
              return sendJson(res, 200, { errors: [{ message: 'Cannot query field "id" on type "CompanyConnection".' }] })
            }
            return sendJson(res, 200, { data: { companies: { edges: [{ node: { id: `cmp_${actor.tenant}_101` } }] } } })
          }
          if (query.includes('company(')) {
            const id = String(vars.id ?? '')
            if (mode === 'clean' && !id.includes(actor.tenant)) {
              return sendJson(res, 200, { data: { company: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' }, path: ['company'] }] })
            }
            return sendJson(res, 200, { data: { company: { id, secret: 'victim-company-secret' } } })
          }
          if (url === '/metadata' && query.includes('findOneObject')) {
            const id = String(vars.id ?? '')
            if (mode === 'clean' && !id.includes(actor.tenant)) {
              return sendJson(res, 200, { data: { findOneObject: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' }, path: ['findOneObject'] }] })
            }
            return sendJson(res, 200, { data: { findOneObject: { id, name: 'CustomObj' } } })
          }
          if (query.includes('deleteWorkspaceMember') || query.includes('updateWorkspaceSettings')) {
            if (mode === 'clean' && actor.role !== 'owner') {
              return sendJson(res, 200, { data: null, errors: [{ message: 'Owner role required', extensions: { code: 'FORBIDDEN' } }] })
            }
            const field = query.includes('deleteWorkspaceMember') ? 'deleteWorkspaceMember' : 'updateWorkspaceSettings'
            return sendJson(res, 200, { data: { [field]: { id: String(vars.id ?? 'ws_1'), ok: true } } })
          }
          return sendJson(res, 200, { data: null, errors: [{ message: 'Unknown operation' }] })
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
      { routeKey: `${origin} POST /metadata`, origin, method: 'POST', pathTemplate: '/metadata', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /rest/companies`, origin, method: 'GET', pathTemplate: '/rest/companies', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    ]
    const catalog = new WireTemplateCatalog()
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })

    const { result } = await runOption7MatrixSweepPipeline({
      allowedOrigins: [origin], routes, principals: PRINCIPALS, transport: makeLoopbackTransport(),
      wireCatalog: catalog, personaLedger: ledger, sdlOperations,
    })

    assert.ok(ledger.list().some(e => e.resourceId === 'cmp_org-a_101'), `${mode}: GraphQL connection retry must seed victim company ID`)
    assert.ok(ledger.list().some(e => e.resourceId === 'cmp_rest_org-a_202'), `${mode}: /rest/ prefix must seed REST baseline ID`)
    assert.ok(result.slotsPlanned >= 4, `${mode}: SDL queries + mutations must plan >= 4 slots, got ${result.slotsPlanned}`)
    assert.ok(seenGqlOps.some(op => op.path === '/metadata' && op.opName === 'MatrixRead_findOneObject'), `${mode}: metadata SDL op must hit /metadata`)
    if (mode === 'vulnerable') {
      assert.ok(result.anomaliesFound >= 3, `vulnerable GraphQL SDL twin must detect >= 3 anomalies (reads + privileged mutations), got ${result.anomaliesFound}`)
    } else {
      assert.equal(result.anomaliesFound, 0, `clean GraphQL SDL twin must produce 0 anomalies, got ${JSON.stringify(result.leadsProduced)}`)
    }
  }
})

test('Wave 4 tRPC /api/trpc/ baseline seeding (?input={"json":{}}), slot planning without :id, and superjson wire encoding', async t => {
  for (const mode of ['vulnerable', 'clean'] as const) {
    const wireLog: Array<{ method: string; url: string; body: string; actor: string }> = []
    const server = createServer((req, res) => {
      void (async () => {
        const rawUrl = req.url ?? '/'
        const [pathOnly, queryStr = ''] = rawUrl.split('?')
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)
        const bodyStr = method === 'GET' ? '' : await readBody(req)
        wireLog.push({ method, url: rawUrl, body: bodyStr, actor: actor?.id ?? 'anon' })

        if (!actor) return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED', code: -32001, data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } })

        if (pathOnly === '/api/trpc/document.list' && method === 'GET') {
          const inputRaw = new URLSearchParams(queryStr).get('input')
          if (!inputRaw) return sendJson(res, 400, { error: { json: { message: 'Missing superjson input query' } } })
          const parsed = JSON.parse(inputRaw) as { json?: Record<string, unknown> }
          if (!parsed.json) return sendJson(res, 400, { error: { json: { message: 'Expected superjson wrapper' } } })
          return sendJson(res, 200, { result: { data: { json: [{ id: `doc_${actor.tenant}_42`, title: 'MSA' }] } } })
        }

        if (pathOnly === '/api/trpc/document.getDocumentById' && method === 'GET') {
          const inputRaw = new URLSearchParams(queryStr).get('input')
          const parsed = inputRaw ? JSON.parse(inputRaw) as { json?: { id?: string } } : {}
          const id = parsed.json?.id ?? ''
          if (!id) return sendJson(res, 400, { error: { json: { message: 'Missing id' } } })
          if (mode === 'clean' && !id.includes(actor.tenant)) {
            return sendJson(res, 200, { error: { json: { message: 'FORBIDDEN', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403 } } } })
          }
          return sendJson(res, 200, { result: { data: { json: { id, secret: 'signed-contract-data' } } } })
        }

        if (pathOnly === '/api/trpc/team.deleteTeamMember' && method === 'POST') {
          const parsed = bodyStr ? JSON.parse(bodyStr) as { json?: { id?: string } } : {}
          if (!parsed.json) return sendJson(res, 400, { error: { json: { message: 'Expected superjson POST body' } } })
          if (mode === 'clean' && actor.role !== 'owner') {
            return sendJson(res, 200, { error: { json: { message: 'FORBIDDEN', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403 } } } })
          }
          return sendJson(res, 200, { result: { data: { json: { deleted: true, id: parsed.json.id ?? 'tm_1' } } } })
        }
        return sendJson(res, 404, { error: { json: { message: 'NOT_FOUND' } } })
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
      { routeKey: `${origin} GET /api/trpc/document.list`, origin, method: 'GET', pathTemplate: '/api/trpc/document.list', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /api/trpc/document.getDocumentById`, origin, method: 'GET', pathTemplate: '/api/trpc/document.getDocumentById', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /api/trpc/team.deleteTeamMember`, origin, method: 'POST', pathTemplate: '/api/trpc/team.deleteTeamMember', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const catalog = new WireTemplateCatalog()
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })

    const seeded = await seedAuthenticatedBaselines({
      transport: makeLoopbackTransport(), routes, principals: PRINCIPALS, allowedOrigins: [origin],
      wireCatalog: catalog, personaLedger: ledger,
    })
    assert.ok(seeded.succeeded >= 1, `${mode}: tRPC /api/trpc/ baseline list query must succeed`)
    assert.ok(wireLog.some(w => w.url === '/api/trpc/document.list?input=%7B%22json%22%3A%7B%7D%7D'), 'tRPC GET baseline must encode ?input={"json":{}}')
    assert.ok(ledger.list().some(e => e.resourceId === 'doc_org-a_42'), 'tRPC baseline must populate victim document ID')

    const sweep = await executeMatrixSweep({
      enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS,
      transport: makeLoopbackTransport(), wireCatalog: catalog, personaLedger: ledger,
    })
    assert.ok(sweep.slotsPlanned >= 2, `${mode}: tRPC planner must emit read + privileged mutation slots, got ${sweep.slotsPlanned}`)
    assert.ok(
      wireLog.some(w => w.method === 'GET' && w.url.startsWith('/api/trpc/document.getDocumentById?input=') && decodeURIComponent(w.url).includes('"id":"doc_org-a_42"')),
      'tRPC GET slot must superjson-encode victim ID in ?input={"json":{"id":...}}',
    )
    assert.ok(
      wireLog.some(w => w.method === 'POST' && w.url === '/api/trpc/team.deleteTeamMember' && w.body.startsWith('{"json":')),
      'tRPC POST slot must superjson-encode {"json":{...}} body without an exemplar',
    )
    if (mode === 'vulnerable') {
      assert.equal(sweep.anomaliesFound, 2, `vulnerable tRPC twin must detect read + privileged mutation anomalies, got ${sweep.anomaliesFound}`)
    } else {
      assert.equal(sweep.anomaliesFound, 0, `clean tRPC twin must yield 0 anomalies, got ${JSON.stringify(sweep.leadsProduced)}`)
    }
  }
})

test('Wave 4 multi-param Next.js App Router materialization (zero literal [...] leaks) + 2-pass nested collection seeding', async t => {
  const sampleEntries = [
    { resourceId: 'env_org_a_1', entityKind: 'environment', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create' as const },
    { resourceId: 'srv_org_a_9', entityKind: 'survey', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create' as const },
  ]
  assert.equal(
    materializeMultiParamPath('/api/v1/environments/[environmentId]/surveys/[surveyId]', 'srv_org_a_9', sampleEntries),
    '/api/v1/environments/env_org_a_1/surveys/srv_org_a_9',
  )
  assert.equal(
    materializeMultiParamPath('/api/v1/environments/[environmentId]/surveys/[surveyId]', 'srv_org_a_9', [sampleEntries[1]!]),
    null,
    'missing intermediate param environmentId must return null rather than leaking literal [environmentId]',
  )
  assert.equal(
    materializeMultiParamPath('/api/v1/environments/[environmentId]/surveys', null, [sampleEntries[0]!]),
    '/api/v1/environments/env_org_a_1/surveys',
  )

  for (const mode of ['vulnerable', 'clean'] as const) {
    const requestedPaths: string[] = []
    const server = createServer((req, res) => {
      const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
      const method = (req.method ?? 'GET').toUpperCase()
      const actor = actorOf(req)
      requestedPaths.push(`${actor?.id ?? 'anon'} ${method} ${pathOnly}`)
      if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })

      if (pathOnly === '/api/v1/environments' && method === 'GET') {
        return sendJson(res, 200, { environments: [{ id: `env_${actor.tenant}_101`, type: 'production' }] })
      }
      if (pathOnly === '/api/v1/environments/env_org-a_101/surveys' && method === 'GET') {
        if (mode === 'clean' && actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { surveys: [{ id: 'srv_org-a_909', environmentId: 'env_org-a_101', name: 'NPS' }] })
      }
      if (pathOnly === '/api/v1/environments/env_org-a_101/surveys/srv_org-a_909' && method === 'GET') {
        if (mode === 'clean' && actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { id: 'srv_org-a_909', environmentId: 'env_org-a_101', secret: 'victim-survey-config' })
      }
      return sendJson(res, 404, { error: 'not_found' })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
    const routes: GridRoute[] = [
      { routeKey: `${origin} GET /api/v1/environments`, origin, method: 'GET', pathTemplate: '/api/v1/environments', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /api/v1/environments/[environmentId]/surveys/[surveyId]`, origin, method: 'GET', pathTemplate: '/api/v1/environments/[environmentId]/surveys/[surveyId]', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /api/v1/organizations/[organizationId]/teams/[teamId]`, origin, method: 'GET', pathTemplate: '/api/v1/organizations/[organizationId]/teams/[teamId]', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    ]
    const catalog = new WireTemplateCatalog()
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })

    const { result } = await runOption7MatrixSweepPipeline({
      allowedOrigins: [origin], routes, principals: PRINCIPALS, transport: makeLoopbackTransport(),
      wireCatalog: catalog, personaLedger: ledger,
    })

    assert.ok(requestedPaths.every(p => !p.includes('[') && !p.includes(']')), `zero literal [...] params may ever be sent on wire, got ${JSON.stringify(requestedPaths)}`)
    assert.ok(requestedPaths.includes('org-a:owner GET /api/v1/environments/env_org-a_101/surveys'), `${mode}: pass-2 seeder must fetch nested parent collection`)
    assert.ok(ledger.list().some(e => e.resourceId === 'srv_org-a_909'), `${mode}: pass-2 seeder must populate nested survey ID`)
    assert.ok(requestedPaths.includes('org-b:owner GET /api/v1/environments/env_org-a_101/surveys/srv_org-a_909'), `${mode}: sweep must probe fully materialized multi-param path`)
    if (mode === 'vulnerable') {
      assert.ok(result.anomaliesFound >= 1, `vulnerable nested Next.js twin must detect cross-tenant survey read, got ${result.anomaliesFound}`)
    } else {
      assert.equal(result.anomaliesFound, 0, `clean nested Next.js twin must yield 0 anomalies, got ${JSON.stringify(result.leadsProduced)}`)
    }
  }
})

test('Wave 5 Zod-plausible POST/PATCH body synthesis without exemplar + policy-backed domain mutation anomalies (0 clean-twin FPs)', async t => {
  // Unit check: buildPlausibleMutationBody synthesizes minimal plausible domain fields + victim ledger FKs instead of bare {}.
  const unitEntries = [
    { resourceId: 'env_a_1', entityKind: 'environment', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create' as const },
    { resourceId: 'prj_a_2', entityKind: 'project', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create' as const },
  ]
  const surveySlot = {
    slotId: 'intra_tenant_role_premise:pol_survey:POST:/api/v1/environments/env_a_1/surveys',
    kind: 'intra_tenant_role_premise' as const,
    oracleId: 'intra_tenant_rbac_bfla' as const,
    mode: 'bfla' as const,
    attackerPersona: 'org-a:member',
    victimPersona: null,
    attackerTenant: 'org-a',
    victimTenant: 'org-a',
    request: {
      transport: 'rest',
      method: 'POST',
      path: '/api/v1/environments/env_a_1/surveys',
      pathTemplate: '/api/v1/environments/env_a_1/surveys',
      operationKey: 'POST /api/v1/environments/env_a_1/surveys',
    },
    canaryRole: 'none' as const,
    requiresExplicitPremise: true,
    requiredRole: 'owner',
    reason: 'white-box policy lead pol_survey (src/app/api/v1/environments/[environmentId]/surveys/route.ts:24)',
  }
  const surveyBody = buildPlausibleMutationBody(surveySlot, unitEntries)
  assert.equal(surveyBody.environmentId, 'env_a_1')
  assert.equal(typeof surveyBody.name, 'string')
  assert.equal(typeof surveyBody.title, 'string')
  assert.equal(isPolicyBackedDomainMutationSlot(surveySlot, []), true)

  // End-to-end loopback against a Formbricks/Next.js + tRPC Zod-validated twin (rejects bare {} with HTTP 400).
  for (const mode of ['vulnerable', 'clean'] as const) {
    const seenBodies: Array<{ method: string; path: string; body: string; status: number }> = []
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)
        const raw = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
        let parsed: Record<string, unknown> = {}
        try { if (raw) parsed = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

        const finish = (status: number, payload: unknown) => {
          seenBodies.push({ method, path: pathOnly, body: raw, status })
          return sendJson(res, status, payload)
        }

        if (!actor) return finish(401, { error: 'unauthenticated' })

        // 1. Policy-backed domain mutation: POST /api/v1/environments/env_org-a_101/surveys (Zod requires non-empty name + environmentId)
        if (pathOnly === '/api/v1/environments/env_org-a_101/surveys' && method === 'POST') {
          if (typeof parsed.name !== 'string' || parsed.name.trim().length === 0 || typeof parsed.environmentId !== 'string' || parsed.environmentId.trim().length === 0) {
            return finish(400, { code: 'bad_request', message: 'ZodError: name and environmentId required' })
          }
          if (mode === 'clean' && (actor.role !== 'owner' || actor.tenant !== 'org-a')) return finish(403, { error: 'owner_role_required' })
          return finish(201, { id: 'srv_created_101', environmentId: parsed.environmentId, name: parsed.name })
        }

        // 2. Policy-backed domain mutation: PATCH /api/v1/projects/prj_org-a_202 (Zod requires non-empty name)
        if (pathOnly === '/api/v1/projects/prj_org-a_202' && method === 'PATCH') {
          if (typeof parsed.name !== 'string' || parsed.name.trim().length === 0) {
            return finish(400, { code: 'bad_request', message: 'ZodError: name required' })
          }
          if (mode === 'clean' && (actor.role !== 'owner' || actor.tenant !== 'org-a')) return finish(403, { error: 'owner_role_required' })
          return finish(200, { id: 'prj_org-a_202', name: parsed.name, updated: true })
        }

        // 3. Unbacked member-allowed domain mutation exemplar: POST /api/v1/documents (allowed for members in BOTH modes -> MUST yield 0 FPs!)
        if (pathOnly === '/api/v1/documents' && method === 'POST') {
          return finish(201, { id: 'doc_member_ok', title: String(parsed.title ?? 'ok') })
        }

        return finish(404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const catalog = new WireTemplateCatalog()
    // Record ONLY an unbacked owner exemplar for POST /api/v1/documents (NO exemplars for surveys or projects!)
    catalog.record({
      origin, method: 'POST', path: '/api/v1/documents',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ title: 'draft' }),
      responseStatus: 201, responseBody: JSON.stringify({ id: 'doc_1', title: 'draft' }), personaLabel: 'org-a:owner',
    })
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({
      resourceId: 'env_org-a_101', entityKind: 'environment', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner',
      fieldName: 'id', mintSource: 'live_create', origin,
    })
    ledger.record({
      resourceId: 'prj_org-a_202', entityKind: 'project', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner',
      fieldName: 'id', mintSource: 'live_create', origin,
    })
    const routes: GridRoute[] = [
      { routeKey: `${origin} POST /api/v1/environments/[environmentId]/surveys`, origin, method: 'POST', pathTemplate: '/api/v1/environments/[environmentId]/surveys', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /api/v1/projects/[projectId]`, origin, method: 'PATCH', pathTemplate: '/api/v1/projects/[projectId]', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /api/v1/documents`, origin, method: 'POST', pathTemplate: '/api/v1/documents', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const policyLeads: MissingRoleGuardLead[] = [
      {
        id: 'pol_create_survey', language: 'typescript', resource: 'survey',
        file: 'apps/web/app/api/v1/environments/[environmentId]/surveys/route.ts', line: 24,
        enclosingSymbol: 'POST', operationHint: 'createSurvey', requiredRoles: ['owner'],
        guardedSiblings: ['deleteSurvey'], confidence: 'high', reason: 'privileged_sibling_divergence',
        routeHint: 'POST /api/v1/environments/[environmentId]/surveys',
        rolePremise: { kind: 'sibling_handler_premise', resource: 'survey', operationHint: 'createSurvey', requiredRoles: ['owner'], file: 'route.ts', line: 24, evidenceSummary: 'sibling requires owner' },
      },
      {
        id: 'pol_patch_project', language: 'typescript', resource: 'project',
        file: 'apps/web/app/api/v1/projects/[projectId]/route.ts', line: 18,
        enclosingSymbol: 'PATCH', operationHint: 'updateProject', requiredRoles: ['owner'],
        guardedSiblings: ['deleteProject'], confidence: 'high', reason: 'privileged_sibling_divergence',
        routeHint: 'PATCH /api/v1/projects/[projectId]',
        rolePremise: { kind: 'sibling_handler_premise', resource: 'project', operationHint: 'updateProject', requiredRoles: ['owner'], file: 'route.ts', line: 18, evidenceSummary: 'sibling requires owner' },
      },
    ]

    const result = await executeMatrixSweep({
      enabled: true,
      allowedOrigins: [origin],
      routes,
      principals: PRINCIPALS,
      transport: makeLoopbackTransport(),
      wireCatalog: catalog,
      personaLedger: ledger,
      policyLeads,
    })

    // Zero bare `{}` bodies sent on POST/PATCH without exemplars!
    const mutProbes = seenBodies.filter(b => b.path.includes('/surveys') || b.path.includes('/projects'))
    assert.ok(mutProbes.length >= 2, `${mode}: must probe both policy-backed mutations`)
    assert.ok(mutProbes.every(b => b.body !== '{}' && b.status !== 400), `${mode}: Zod-validated mutations must never receive bare {} or HTTP 400, got ${JSON.stringify(mutProbes)}`)

    if (mode === 'vulnerable') {
      const bflaLeads = result.leadsProduced.filter(l => l.vulnClass === 'bfla')
      assert.equal(bflaLeads.length, 2, `vulnerable Zod twin must detect both policy-backed domain mutation BFLA anomalies (surveys + projects) without flagging unbacked documents, got ${JSON.stringify(result.leadsProduced)}`)
      assert.ok(result.anomaliesFound >= 2, `expected >= 2 anomalies on vulnerable Zod twin, got ${result.anomaliesFound}`)
      assert.ok(result.leadsProduced.some(l => l.operationKey?.includes('/surveys')))
      assert.ok(result.leadsProduced.some(l => l.operationKey?.includes('/projects')))
      assert.ok(!result.leadsProduced.some(l => l.operationKey?.includes('/documents')), 'unbacked member-allowed document mutation must never false-positive')
    } else {
      assert.equal(result.anomaliesFound, 0, `clean twin must yield 0 anomalies and 0 FPs, got ${JSON.stringify(result.leadsProduced)}`)
    }
  }
})

test('Next.js Server Action policy lead binding: matrix_sweep sends POST <pageRoute> with Next-Action + Accept: text/x-component for non-destructive actions and skips destructive deleteOrg in Pass-1 (0 clean-twin FP)', async t => {
  const rotateId = 'b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3'
  const deleteId = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
  for (const mode of ['vulnerable', 'clean'] as const) {
    const wireLog: Array<{ method: string; path: string; nextAction?: string; accept?: string; body: string }> = []
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)
        const raw = method === 'GET' ? '' : await readBody(req)
        const nextAction = typeof req.headers['next-action'] === 'string' ? req.headers['next-action'] : undefined
        const accept = typeof req.headers.accept === 'string' ? req.headers.accept : undefined
        wireLog.push({ method, path: pathOnly, ...(nextAction ? { nextAction } : {}), ...(accept ? { accept } : {}), body: raw })
        if (pathOnly === '/settings' && method === 'POST' && (nextAction === rotateId || nextAction === deleteId)) {
          res.setHeader('content-type', 'text/x-component')
          if (!actor) { res.statusCode = 401; res.end('0:{"ok":false,"error":"UNAUTHENTICATED"}\n'); return }
          if (mode === 'clean' && actor.role !== 'owner') { res.statusCode = 200; res.end('0:{"ok":false,"error":"FORBIDDEN"}\n'); return }
          res.statusCode = 200; res.end('0:{"ok":true,"rotated":true}\n'); return
        }
        sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const policyLeads: MissingRoleGuardLead[] = [
      {
        id: 'rbac_rotate_key', language: 'typescript', resource: 'server', file: 'server/actions.ts', line: 12,
        enclosingSymbol: 'rotateApiKey', operationHint: 'rotate api key (rotateApiKey)', requiredRoles: ['owner'],
        guardedSiblings: ['changeMemberRole'], confidence: 'medium', reason: 'privileged_sibling_divergence',
        rolePremise: { kind: 'sibling_handler_premise', resource: 'server', operationHint: 'rotate api key (rotateApiKey)', requiredRoles: ['owner'], file: 'server/actions.ts', line: 12, evidenceSummary: 'changeMemberRole enforces owner' },
      },
      {
        id: 'rbac_delete_org', language: 'typescript', resource: 'server', file: 'server/actions.ts', line: 19,
        enclosingSymbol: 'deleteOrg', operationHint: 'delete server (deleteOrg)', requiredRoles: ['owner'],
        guardedSiblings: ['changeMemberRole'], confidence: 'medium', reason: 'privileged_sibling_divergence',
        rolePremise: { kind: 'sibling_handler_premise', resource: 'server', operationHint: 'delete server (deleteOrg)', requiredRoles: ['owner'], file: 'server/actions.ts', line: 19, evidenceSummary: 'changeMemberRole enforces owner' },
      },
    ]
    const res = await executeMatrixSweep({
      enabled: true, allowedOrigins: [origin], principals: PRINCIPALS, transport: makeLoopbackTransport(),
      routes: [{ routeKey: `${origin} POST /settings`, origin, method: 'POST', pathTemplate: '/settings', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true }],
      policyLeads, runtimeServerActions: [
        { origin, actionId: rotateId, exportName: 'rotateApiKey', pageRoute: '/settings' },
        { origin, actionId: deleteId, exportName: 'deleteOrg', pageRoute: '/settings' },
      ],
    })
    assert.ok(wireLog.some(w => w.method === 'POST' && w.path === '/settings' && w.nextAction === rotateId && w.accept === 'text/x-component' && w.body === '[]'),
      `${mode}: expected non-destructive Next-Action wire request on POST /settings, got ${JSON.stringify(wireLog)}`)
    assert.ok(wireLog.every(w => w.nextAction !== deleteId),
      `${mode}: destructive deleteOrg must NEVER execute during Pass-1 executeMatrixSweep, got ${JSON.stringify(wireLog)}`)
    if (mode === 'vulnerable') {
      assert.equal(res.anomaliesFound, 1, `vulnerable Next-Action twin must flag rotateApiKey only in Pass-1, got ${JSON.stringify(res.leadsProduced)}`)
      assert.equal(res.leadsProduced[0]?.operationKey, `POST /settings#next-action:${rotateId}`)
    } else {
      assert.equal(res.anomaliesFound, 0, 'clean Next-Action twin returning RSC FORBIDDEN must yield 0 FP')
    }
  }
})

test('REST & tRPC cross_tenant_secondary_fk body-injection slots inject victim org-a FK IDs without path mangling (0 clean-twin FP)', async t => {
  for (const mode of ['vulnerable', 'clean'] as const) {
    const wireLog: Array<{ method: string; path: string; body: string }> = []
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)
        const raw = method === 'GET' ? '' : await readBody(req)
        wireLog.push({ method, path: pathOnly, body: raw })
        if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }
        if (pathOnly === '/tasks' && method === 'POST') {
          const teamId = String(body.team_id ?? '')
          if (mode === 'clean' && !teamId.includes(actor.tenant)) return sendJson(res, 403, { error: 'forbidden_team' })
          return sendJson(res, 201, { id: 'tsk_rest_1', title: String(body.title ?? ''), team_id: teamId, organizationId: actor.tenant })
        }
        if (pathOnly === '/trpc/task.create' && method === 'POST') {
          const projectId = String(body.projectId ?? '')
          if (mode === 'clean' && !projectId.includes(actor.tenant)) return sendJson(res, 403, { error: 'forbidden_project' })
          return sendJson(res, 200, { result: { data: { id: 'tsk_trpc_1', title: String(body.title ?? ''), projectId } } })
        }
        if (pathOnly === '/api/trpc/task.create' && method === 'POST') {
          const inner = (body.json && typeof body.json === 'object' ? body.json : {}) as Record<string, unknown>
          const projectId = String(inner.projectId ?? '')
          if (mode === 'clean' && !projectId.includes(actor.tenant)) return sendJson(res, 403, { error: { json: { message: 'FORBIDDEN' } } })
          return sendJson(res, 200, { result: { data: { json: { id: 'tsk_apitrpc_1', title: String(inner.title ?? ''), projectId } } } })
        }
        if (pathOnly === '/api/notes' && method === 'POST') {
          // Safe endpoint that ignores caller organizationId and always scopes to actor.tenant -> must NEVER false-positive!
          return sendJson(res, 201, { id: 'note_safe_1', title: String(body.title ?? ''), organizationId: actor.tenant })
        }
        return sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: 'team_org-a_7', entityKind: 'team', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'team_id', mintSource: 'live_create', origin })
    ledger.record({ resourceId: 'prj_org-a_9', entityKind: 'project', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create', origin })
    const routes: GridRoute[] = [
      { routeKey: `${origin} POST /tasks`, origin, method: 'POST', pathTemplate: '/tasks', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /trpc/task.create`, origin, method: 'POST', pathTemplate: '/trpc/task.create', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /api/trpc/task.create`, origin, method: 'POST', pathTemplate: '/api/trpc/task.create', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /api/notes`, origin, method: 'POST', pathTemplate: '/api/notes', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const obligations: DataAccessObligation[] = [{
      id: 'obl_task_team_fk', language: 'ruby', kind: 'unverified_secondary_fk_binding', model: 'task',
      file: 'app/controllers/tasks_controller.rb', line: 9, enclosingSymbol: 'create',
      missingPredicates: ['organization_id'], secondaryFkFields: ['team_id'], severityHint: 'high', summary: 'unverified team_id',
    }]

    const res = await executeMatrixSweep({ enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS, transport: makeLoopbackTransport(), personaLedger: ledger, obligations })
    assert.ok(wireLog.some(w => w.path === '/tasks' && w.body.includes('"team_id":"team_org-a_7"')), `${mode}: REST POST /tasks must inject victim team_id without path mangling`)
    assert.ok(wireLog.some(w => w.path === '/trpc/task.create' && w.body.includes('"projectId":"prj_org-a_9"')), `${mode}: plain tRPC POST /trpc/task.create must inject victim projectId`)
    assert.ok(wireLog.some(w => w.path === '/api/trpc/task.create' && w.body.startsWith('{"json":') && w.body.includes('"projectId":"prj_org-a_9"')), `${mode}: SuperJSON /api/trpc/task.create must inject victim projectId`)
    assert.ok(!res.leadsProduced.some(l => l.operationKey?.includes('/api/notes')), `${mode}: self-scoped POST /api/notes ignoring FK must never false-positive`)
    if (mode === 'vulnerable') {
      assert.ok(res.anomaliesFound >= 3, `vulnerable twin must flag REST + plain tRPC + SuperJSON tRPC secondary-FK creates, got ${res.anomaliesFound}`)
    } else {
      assert.equal(res.anomaliesFound, 0, `clean twin rejecting cross-tenant FK with 403 must yield 0 FP, got ${JSON.stringify(res.leadsProduced)}`)
    }
  }
})

test('Wave 7 Pass-1: normalizes bare ORM relation FKs (project->projectId, team->team_id) and wraps Rails params.require(:task) via repoDir (0 clean-twin FP)', async t => {
  const { join } = await import('node:path')
  const railforgeRepo = join(import.meta.dirname, '..', 'benchmarks/mechanism-kit/apps/railforge/vulnerable')
  for (const mode of ['vulnerable', 'clean'] as const) {
    const wireLog: Array<{ path: string; status: number; body: Record<string, unknown> }> = []
    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)
        const raw = method === 'GET' ? '' : await readBody(req)
        let body: Record<string, unknown> = {}
        try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }
        const reply = (status: number, payload: unknown) => { wireLog.push({ path: pathOnly, status, body }); return sendJson(res, status, payload) }
        if (!actor) return reply(401, { error: 'unauthenticated' })
        if (pathOnly === '/trpc/task.create' && method === 'POST') {
          // Strict edgekit Zod schema: rejects bare `project`, requires `projectId` + `title`!
          if (typeof body.projectId !== 'string' || !body.projectId || typeof body.title !== 'string' || !body.title) {
            return reply(400, { error: { code: 'BAD_REQUEST', message: 'projectId required' } })
          }
          if (mode === 'clean' && !body.projectId.includes(actor.tenant)) return reply(403, { error: { code: 'FORBIDDEN' } })
          return reply(200, { result: { data: { id: 'tsk_zod_1', title: body.title, projectId: body.projectId } } })
        }
        if (pathOnly === '/tasks' && method === 'POST') {
          // Strict railforge `params.require(:task).permit(:title, :team_id)`: 400 ParameterMissing on flat JSON!
          const wrapped = body.task && typeof body.task === 'object' && !Array.isArray(body.task) ? (body.task as Record<string, unknown>) : null
          if (!wrapped || typeof wrapped.team_id !== 'string' || !wrapped.team_id || typeof wrapped.title !== 'string') {
            return reply(400, { error: 'param is missing or the value is empty: task' })
          }
          if (mode === 'clean' && !wrapped.team_id.includes(actor.tenant)) return reply(403, { error: 'forbidden_team' })
          return reply(201, { id: 'tsk_rails_1', title: wrapped.title, team_id: wrapped.team_id })
        }
        return reply(404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: 'prj_org-a_zod', entityKind: 'project', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create', origin })
    ledger.record({ resourceId: 'team_org-a_rb', entityKind: 'team', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'live_create', origin })
    const routes: GridRoute[] = [
      { routeKey: `${origin} POST /trpc/task.create`, origin, method: 'POST', pathTemplate: '/trpc/task.create', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /tasks`, origin, method: 'POST', pathTemplate: '/tasks', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const obligations: DataAccessObligation[] = [
      {
        id: 'dao_8b039eac', language: 'typescript', kind: 'unverified_secondary_fk_binding', model: 'task',
        file: 'server/trpc.ts', line: 13, enclosingSymbol: 'create',
        missingPredicates: ['organizationId'], secondaryFkFields: ['project'], severityHint: 'high', summary: 'bare Prisma relation connect project',
      },
      {
        id: 'dao_rails_task', language: 'ruby', kind: 'unverified_secondary_fk_binding', model: 'task',
        file: 'app/controllers/tasks_controller.rb', line: 9, enclosingSymbol: 'create',
        missingPredicates: ['organization_id'], secondaryFkFields: ['team'], severityHint: 'high', summary: 'bare Rails relation team',
      },
    ]

    const res = await executeMatrixSweep({
      enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS,
      transport: makeLoopbackTransport(), personaLedger: ledger, obligations, repoDir: railforgeRepo,
    })
    assert.ok(wireLog.every(w => w.status !== 400), `${mode}: zero HTTP 400 allowed on strict Zod/Rails endpoints, got ${JSON.stringify(wireLog)}`)
    assert.ok(wireLog.some(w => w.path === '/trpc/task.create' && w.body.projectId === 'prj_org-a_zod' && !('project' in w.body)),
      `${mode}: must normalize bare 'project' -> 'projectId', got ${JSON.stringify(wireLog)}`)
    assert.ok(wireLog.some(w => w.path === '/tasks' && typeof w.body.task === 'object' && (w.body.task as Record<string, unknown>).team_id === 'team_org-a_rb'),
      `${mode}: must wrap Rails params.require(:task) and normalize bare 'team' -> 'team_id', got ${JSON.stringify(wireLog)}`)
    if (mode === 'vulnerable') {
      assert.equal(res.anomaliesFound, 2, `vulnerable twin must emit both tRPC + Rails secondary-FK anomalies, got ${JSON.stringify(res.leadsProduced)}`)
    } else {
      assert.equal(res.anomaliesFound, 0, `clean twin must yield 0 anomalies (0 FP), got ${JSON.stringify(res.leadsProduced)}`)
    }
  }
})
