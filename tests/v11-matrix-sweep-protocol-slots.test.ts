/**
 * V11 Protocol-Agnostic Matrix Sweep Slot Expansion Loopback Tests.
 *
 * Proves that `buildMatrixSweepPlan` + `executeMatrixSweep`:
 *   1. Removes artificial micro-caps (60/24/16/12/8) across large multi-protocol surfaces
 *      (tRPC + GraphQL SDL + parameterized/catch-all REST + Next.js Server Actions),
 *      prioritizing white-box leads and parameterized victim-ID reads ahead of collections & DELETEs,
 *      while governing execution by run request (`maxRequests`) + wall-clock (`maxDurationMs`) budgets.
 *   2. Plans & executes tRPC procedures (both non-batch SuperJSON and automatic `?batch=1` negotiation),
 *      GraphQL SDL queries (by-ID + Relay connection collections + discovered scalar field-scope reads),
 *      and parameterized/query-bound REST routes across the 4-persona matrix
 *      (`org_a_owner`, `org_a_member`, `org_b_owner`, `anon`).
 *   3. Detects real cross-tenant & intra-tenant anomalies on vulnerable twins while producing
 *      `0` anomalies / `0` FP on clean twins (including self-scoped collections and field-redacted reads).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { DataAccessObligation, GraphqlSdlOperation } from '../src/server/discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { buildMatrixSweepPlan, executeMatrixSweep, type MatrixSweepTransport } from '../src/server/engine/matrix-sweep.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]

interface Actor { readonly id: string; readonly tenant: string; readonly role: string }
const TOKEN_BY_PERSONA: Readonly<Record<string, string>> = {
  org_a_owner: 'tok_v11_a_owner',
  org_a_member: 'tok_v11_a_member',
  org_b_owner: 'tok_v11_b_owner',
}
const ACTOR_BY_TOKEN: Readonly<Record<string, Actor>> = {
  tok_v11_a_owner: { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
  tok_v11_a_member: { id: 'org_a_member', tenant: 'org-a', role: 'member' },
  tok_v11_b_owner: { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
}

const makeRoute = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method.toUpperCase()} ${pathTemplate}`,
  origin,
  method: method.toUpperCase(),
  pathTemplate,
  authSchemes: ['bearer'],
  isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase()),
  isAuthInfra: false,
  authoritative: true,
})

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

function makeLoopbackTransport(): MatrixSweepTransport {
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
    const respHeaders: Record<string, string> = {}
    response.headers.forEach((v, k) => { respHeaders[k] = v })
    return { status: response.status, exchangeId: `ex_v11_${++seq}`, headers: respHeaders, bodyText: await response.text() }
  }
}

test('1: removes slot micro-caps across large tRPC + GraphQL + REST + Next-Action surface, prioritizes signal, and enforces maxRequests budget', async () => {
  const origin = 'http://127.0.0.1:4410'
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  ledger.record({ resourceId: 'prj_org_a_101', entityKind: 'project', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'projectId', mintSource: 'resource_harvest', origin })
  ledger.record({ resourceId: 'tm_org_a_202', entityKind: 'team', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'teamId', mintSource: 'resource_harvest', origin })
  ledger.record({ resourceId: 'org_org_a_303', entityKind: 'organization', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'orgId', mintSource: 'resource_harvest', origin })
  ledger.record({ resourceId: 'doc_org_a_404', entityKind: 'document', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin })

  const catalog = new WireTemplateCatalog()
  catalog.record({
    origin, method: 'POST', path: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ query: 'query GetWorkspaceSettings { workspaceSettings { id plan billingSecret } }' }),
    responseStatus: 200, responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ data: { workspaceSettings: { id: 'ws_a_1', plan: 'enterprise', billingSecret: 'sec_org_a' } } }),
    personaLabel: 'org_a_owner',
  })

  const routes: GridRoute[] = [
    makeRoute(origin, 'POST', '/graphql'),
    // 40 tRPC procedures (reads, lists, updates, privileged mutations)
    ...Array.from({ length: 18 }, (_, i) => makeRoute(origin, 'GET', `/api/trpc/document.getItem${i}`)),
    ...Array.from({ length: 12 }, (_, i) => makeRoute(origin, 'GET', `/api/trpc/folder.listGroup${i}`)),
    ...Array.from({ length: 10 }, (_, i) => makeRoute(origin, 'POST', `/api/trpc/webhook.rotateHook${i}`)),
    // 45 REST routes (parameterized :id, :projectId, :teamId, :orgId, [id], [...slug], [[...slug]], DELETE, API collections)
    ...Array.from({ length: 16 }, (_, i) => makeRoute(origin, 'GET', `/api/v1/projects/:projectId/items${i}/[id]`)),
    ...Array.from({ length: 10 }, (_, i) => makeRoute(origin, 'GET', `/api/v1/teams/:teamId/docs${i}/[...slug]`)),
    makeRoute(origin, 'GET', '/api/v1/orgs/:orgId/archive/[[...slug]]'),
    ...Array.from({ length: 10 }, (_, i) => makeRoute(origin, 'GET', `/api/v1/collections/batch${i}`)),
    ...Array.from({ length: 8 }, (_, i) => makeRoute(origin, 'DELETE', `/api/v1/projects/:projectId/records${i}/:id`)),
  ]
  const sdlOperations: GraphqlSdlOperation[] = [
    { type: 'Query', field: 'workspaceSettings', file: 'src/gql/settings.graphql', line: 5 },
    ...Array.from({ length: 16 }, (_, i) => ({ type: 'Query' as const, field: `record${i}`, file: 'src/gql/records.graphql', line: 10 + i })),
    ...Array.from({ length: 10 }, (_, i) => ({ type: 'Query' as const, field: `collections${i}s`, file: 'src/gql/lists.graphql', line: 10 + i })),
    ...Array.from({ length: 10 }, (_, i) => ({ type: 'Mutation' as const, field: `rotateSecret${i}`, file: 'src/gql/secrets.graphql', line: 10 + i })),
  ]
  const runtimeServerActions: RuntimeServerAction[] = Array.from({ length: 20 }, (_, i) => ({
    actionId: `${String(i + 10).padStart(2, '0')}aabbccddeeff0011223344556677889900aabbcc`,
    exportName: `rotateBillingKey${i}`,
    pageRoute: '/settings',
    origin,
  }))
  const policyLeads: MissingRoleGuardLead[] = [{
    id: 'pol_priority_billing', language: 'typescript', resource: 'billing', file: 'src/api/billing.ts', line: 22,
    enclosingSymbol: 'updateBillingPlan', operationHint: 'updateBillingPlan', requiredRoles: ['owner'],
    guardedSiblings: ['deleteBilling'], confidence: 'high', reason: 'privileged_sibling_divergence',
    routeHint: 'PATCH /api/v1/orgs/:orgId/billing',
    rolePremise: { kind: 'sibling_handler_premise', resource: 'billing', operationHint: 'updateBillingPlan', requiredRoles: ['owner'], file: 'src/api/billing.ts', line: 22, evidenceSummary: 'sibling requires owner' },
  }]
  const obligations: DataAccessObligation[] = [{
    id: 'obl_doc_unscoped', language: 'typescript', kind: 'unscoped_entity_lookup', model: 'document',
    file: 'src/api/docs.ts', line: 14, enclosingSymbol: 'GET', missingPredicates: ['orgId'], secondaryFkFields: [],
    severityHint: 'high', summary: 'unscoped document lookup',
  }]

  const plan = buildMatrixSweepPlan({ catalog, ledger, routes, sdlOperations, runtimeServerActions, policyLeads, obligations })

  // Must exceed old 60-slot micro-cap and cover all 4 transports with zero silent dropping.
  assert.ok(plan.slots.length > 130, `expected > 130 planned slots without micro-cap, got ${plan.slots.length}`)
  const transports = new Set(plan.slots.map(s => s.request.transport))
  assert.ok(transports.has('trpc'), 'plan must include tRPC slots')
  assert.ok(transports.has('graphql'), 'plan must include GraphQL slots')
  assert.ok(transports.has('rest'), 'plan must include REST slots')
  assert.ok(transports.has('next-action'), 'plan must include Next-Action slots')

  // Verify sub-caps are removed across all transports.
  assert.ok(plan.slots.filter(s => s.request.transport === 'trpc').length >= 38, 'tRPC slots must not be capped at 12+8')
  assert.ok(plan.slots.filter(s => s.request.transport === 'graphql').length >= 34, 'GraphQL slots must not be capped at 12+8')
  assert.ok(plan.slots.filter(s => s.request.transport === 'rest').length >= 40, 'REST slots must not be capped at 24+16')
  assert.ok(plan.slots.filter(s => s.request.transport === 'next-action').length >= 20, 'Next-Action slots must not be capped at 16')

  // Verify catch-all [...slug] and [[...slug]] materialized without literal bracket/colon tokens.
  const restPaths = plan.slots.filter(s => s.request.transport === 'rest').map(s => s.request.path)
  assert.ok(restPaths.some(p => p.includes('/api/v1/teams/tm_org_a_202/docs0/doc_org_a_404')), 'must materialize :teamId + [...slug]')
  assert.ok(restPaths.some(p => p.includes('/api/v1/orgs/org_org_a_303/archive/doc_org_a_404')), 'must materialize :orgId + [[...slug]]')
  assert.ok(restPaths.every(p => !/[:[\]{}]/.test(p.split('?')[0] ?? p)), 'no unresolved template params may leak into REST paths')

  // Verify discovered GraphQL scalar selection set (`id plan billingSecret`) preserved.
  const wsSlot = plan.slots.find(s => s.kind === 'intra_tenant_role_premise' && s.request.operationKey.includes('workspaceSettings'))
  assert.ok(wsSlot?.request.body?.includes('billingSecret'), `expected discovered scalar billingSecret in GraphQL slot body, got ${wsSlot?.request.body}`)

  // Verify smart prioritization: policy lead / obligation first, DELETE slots last.
  assert.ok(plan.slots[0]!.reason.startsWith('white-box policy lead ') || plan.slots[0]!.reason.startsWith('unscoped '),
    `highest-signal white-box slot must execute first, got: ${plan.slots[0]!.reason}`)
  const firstDeleteIdx = plan.slots.findIndex(s => s.request.method === 'DELETE')
  const lastCollectionIdx = plan.slots.map((s, i) => s.reason.includes('[collection]') ? i : -1).reduce((a, b) => Math.max(a, b), -1)
  assert.ok(firstDeleteIdx > lastCollectionIdx, `DELETE slots (${firstDeleteIdx}) must run after non-destructive collection slots (${lastCollectionIdx})`)

  // Verify execution is governed by run request budget (`maxRequests`).
  let reqCount = 0
  const budgeted = await executeMatrixSweep({
    enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS,
    wireCatalog: catalog, personaLedger: ledger, sdlOperations, runtimeServerActions, policyLeads, obligations,
    maxRequests: 12,
    transport: async () => { reqCount += 1; return { status: 403, exchangeId: `ex_b_${reqCount}`, bodyText: '{"error":"forbidden"}' } },
  })
  assert.equal(budgeted.aborted, true, 'sweep must stop cleanly when maxRequests budget is exhausted')
  assert.equal(reqCount, 12, `sweep must enforce exact maxRequests=12 ceiling, sent ${reqCount}`)
})

test('2: loopback tRPC (batch ?batch=1 + non-batch SuperJSON) across 4 personas — vulnerable detects all 4 classes, clean twin = 0 FP', async t => {
  for (const mode of ['vulnerable', 'clean'] as const) {
    const actorsSeen = new Set<string>()
    let sawBatchRetry = false
    const server = createServer((req, res) => {
      void (async () => {
        const rawUrl = req.url ?? '/'
        const [pathOnly = '/', qs = ''] = rawUrl.split('?')
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)
        actorsSeen.add(actor?.id ?? 'anon')
        const params = new URLSearchParams(qs)
        const isBatch = params.get('batch') === '1'
        const rawBody = method === 'GET' ? '' : await readBody(req)

        const replyTrpc = (status: number, envelope: unknown) => sendJson(res, status, isBatch ? [envelope] : envelope)
        if (!actor) return replyTrpc(401, { error: { json: { message: 'UNAUTHORIZED', code: -32001, data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } })

        // 1. Batch-only tRPC collection procedure (`document.find`) — rejects non-batch with 400.
        if (pathOnly === '/api/trpc/document.find' && method === 'GET') {
          if (!isBatch) return sendJson(res, 400, { error: { json: { message: 'Batch mode required (?batch=1)' } } })
          sawBatchRetry = true
          const items = mode === 'vulnerable'
            ? [{ id: 'doc_a_101', title: 'Confidential Org A Deal' }, { id: 'doc_b_202', title: 'Org B Deal' }]
            : [{ id: actor.tenant === 'org-a' ? 'doc_a_101' : 'doc_b_202', title: `${actor.tenant} Deal` }]
          return replyTrpc(200, { result: { data: { json: { items } } } })
        }

        // 2. Parameterized tRPC by-ID read (`document.getById`).
        if (pathOnly === '/api/trpc/document.getById' && method === 'GET') {
          const parsed = JSON.parse(params.get('input') ?? '{}') as { json?: { id?: string } }
          const id = parsed.json?.id ?? ''
          if (mode === 'clean' && !id.includes(actor.tenant.replace('-', '_'))) {
            return replyTrpc(200, { error: { json: { message: 'FORBIDDEN', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403 } } } })
          }
          return replyTrpc(200, { result: { data: { json: { id, content: 'org-a-signed-nda' } } } })
        }

        // 3. Intra-tenant privileged read procedure (`apiToken.getTokens`: org_a_member vs org_a_owner).
        if (pathOnly === '/api/trpc/apiToken.getTokens' && method === 'GET') {
          if (mode === 'clean' && actor.role !== 'owner') {
            return replyTrpc(200, { error: { json: { message: 'FORBIDDEN', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403 } } } })
          }
          const tokens = actor.tenant === 'org-a' ? [{ id: 'tok_a_901', prefix: 'kv_live_a' }] : [{ id: 'tok_b_902', prefix: 'kv_live_b' }]
          return replyTrpc(200, { result: { data: { json: { tokens } } } })
        }

        // 4. Parameterized cross-tenant tRPC mutation (`document.update`).
        if (pathOnly === '/api/trpc/document.update' && method === 'POST') {
          const parsed = rawBody ? JSON.parse(rawBody) as { json?: { id?: string; title?: string } } : {}
          const id = parsed.json?.id ?? ''
          if (mode === 'clean' && !id.includes(actor.tenant.replace('-', '_'))) {
            return replyTrpc(200, { error: { json: { message: 'FORBIDDEN', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403 } } } })
          }
          return replyTrpc(200, { result: { data: { json: { id, updated: true, title: parsed.json?.title ?? 'ok' } } } })
        }

        return replyTrpc(404, { error: { json: { message: 'NOT_FOUND' } } })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: 'doc_a_101', entityKind: 'document', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin })
    const routes: GridRoute[] = [
      makeRoute(origin, 'GET', '/api/trpc/document.find'),
      makeRoute(origin, 'GET', '/api/trpc/document.getById'),
      makeRoute(origin, 'GET', '/api/trpc/apiToken.getTokens'),
      makeRoute(origin, 'POST', '/api/trpc/document.update'),
    ]

    const res = await executeMatrixSweep({
      enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS,
      transport: makeLoopbackTransport(), personaLedger: ledger,
    })

    assert.equal(sawBatchRetry, true, `${mode}: must automatically negotiate ?batch=1 on batch-only tRPC procedure`)
    for (const p of ['org_a_owner', 'org_a_member', 'org_b_owner', 'anon']) {
      assert.ok(actorsSeen.has(p), `${mode}: expected persona ${p} to execute against tRPC server, saw ${[...actorsSeen].join(',')}`)
    }
    if (mode === 'vulnerable') {
      assert.ok(res.anomaliesFound >= 4, `vulnerable tRPC app must flag collection leak + by-id read + intra-tenant read-BFLA + update, got ${res.anomaliesFound}: ${JSON.stringify(res.leadsProduced.map(l => l.operationKey))}`)
      assert.ok(res.leadsProduced.some(l => l.operationKey?.includes('document.find')), 'must flag vulnerable tRPC collection leak')
      assert.ok(res.leadsProduced.some(l => l.operationKey?.includes('document.getById')), 'must flag vulnerable tRPC by-ID read')
      assert.ok(res.leadsProduced.some(l => l.operationKey?.includes('apiToken.getTokens') && l.vulnClass === 'bfla'), 'must flag vulnerable tRPC intra-tenant read-BFLA')
      assert.ok(res.leadsProduced.some(l => l.operationKey?.includes('document.update')), 'must flag vulnerable tRPC cross-tenant update')
    } else {
      assert.equal(res.anomaliesFound, 0, `clean tRPC twin must produce 0 anomalies (0 FP), got ${JSON.stringify(res.leadsProduced)}`)
    }
  }
})

test('3: loopback GraphQL SDL (by-ID + Relay collection + field-scope/read-BFLA) across 4 personas — vulnerable detects all, clean twin = 0 FP', async t => {
  for (const mode of ['vulnerable', 'clean'] as const) {
    const actorsSeen = new Set<string>()
    const server = createServer((req, res) => {
      void (async () => {
        const actor = actorOf(req)
        actorsSeen.add(actor?.id ?? 'anon')
        const raw = await readBody(req)
        const body = raw ? JSON.parse(raw) as { query?: string; variables?: Record<string, unknown> } : {}
        const query = body.query ?? ''
        const vars = body.variables ?? {}

        if (!actor) return sendJson(res, 200, { data: null, errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }] })

        // 1. Relay connection collection query (`companies`) — errors on flat `{ id }`, succeeds on `{ edges { node { id } } }`.
        if (/\bcompanies\b/.test(query)) {
          if (!query.includes('edges')) {
            return sendJson(res, 200, { errors: [{ message: 'Cannot query field "id" on type "CompanyConnection".' }] })
          }
          const nodes = mode === 'vulnerable'
            ? [{ node: { id: 'cmp_org_a_501' } }, { node: { id: 'cmp_org_b_602' } }]
            : [{ node: { id: actor.tenant === 'org-a' ? 'cmp_org_a_501' : 'cmp_org_b_602' } }]
          return sendJson(res, 200, { data: { companies: { edges: nodes } } })
        }

        // 2. By-ID query (`company(id: $id)`).
        if (/\bcompany\s*\(/.test(query)) {
          const id = String(vars.id ?? '')
          if (mode === 'clean' && !id.includes(actor.tenant.replace('-', '_'))) {
            return sendJson(res, 200, { data: { company: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' }, path: ['company'] }] })
          }
          return sendJson(res, 200, { data: { company: { id, name: 'Org A Private Corp' } } })
        }

        // 3. Intra-tenant field-scope differential (`workspaceSettings` with discovered scalars `id plan billingSecret`).
        if (/\bworkspaceSettings\b/.test(query)) {
          const isOwner = actor.role === 'owner'
          const wsId = actor.tenant === 'org-a' ? 'ws_a_1' : 'ws_b_2'
          const secretVal = mode === 'clean' && !isOwner ? null : `sk_live_${actor.tenant}`
          return sendJson(res, 200, { data: { workspaceSettings: { id: wsId, plan: 'enterprise', billingSecret: secretVal } } })
        }

        // 4. Intra-tenant read-BFLA (`apiKeys`: owner-only in clean twin).
        if (/\bapiKeys\b/.test(query)) {
          if (mode === 'clean' && actor.role !== 'owner') {
            return sendJson(res, 200, { data: { apiKeys: null }, errors: [{ message: 'Owner role required', extensions: { code: 'FORBIDDEN' }, path: ['apiKeys'] }] })
          }
          const keyId = actor.tenant === 'org-a' ? 'key_a_701' : 'key_b_702'
          return sendJson(res, 200, { data: { apiKeys: [{ id: keyId }] } })
        }

        return sendJson(res, 200, { data: null, errors: [{ message: 'Unknown operation' }] })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    assert.equal(
      ledger.record({ resourceId: 'cmp_org_a_501', entityKind: 'company', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin }),
      true,
    )
    const catalog = new WireTemplateCatalog()
    catalog.record({
      origin, method: 'POST', path: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ query: 'query GetWs { workspaceSettings { id plan billingSecret } }' }),
      responseStatus: 200, responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ data: { workspaceSettings: { id: 'ws_a_1', plan: 'enterprise', billingSecret: 'sk_live_org-a' } } }),
      personaLabel: 'org_a_owner',
    })
    const sdlOperations: GraphqlSdlOperation[] = [
      { type: 'Query', field: 'companies', file: 'src/gql/company.graphql', line: 2 },
      { type: 'Query', field: 'company', file: 'src/gql/company.graphql', line: 3 },
      { type: 'Query', field: 'workspaceSettings', file: 'src/gql/settings.graphql', line: 4 },
      { type: 'Query', field: 'apiKeys', file: 'src/gql/keys.graphql', line: 5 },
    ]
    const routes: GridRoute[] = [makeRoute(origin, 'POST', '/graphql')]

    const res = await executeMatrixSweep({
      enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS,
      transport: makeLoopbackTransport(), wireCatalog: catalog, personaLedger: ledger, sdlOperations,
    })

    for (const p of ['org_a_owner', 'org_a_member', 'org_b_owner', 'anon']) {
      assert.ok(actorsSeen.has(p), `${mode}: expected persona ${p} to execute against GraphQL server`)
    }
    if (mode === 'vulnerable') {
      assert.ok(res.anomaliesFound >= 4, `vulnerable GraphQL app must detect Relay collection + by-ID + field-scope + read-BFLA, got ${res.anomaliesFound}: ${JSON.stringify(res.leadsProduced.map(l => `${l.vulnClass}:${l.operationKey}`))}`)
      assert.ok(res.leadsProduced.some(l => l.operationKey?.includes('query:companies')), 'must flag vulnerable GraphQL Relay collection leak')
      assert.ok(res.leadsProduced.some(l => l.operationKey?.includes('query:company')), 'must flag vulnerable GraphQL by-ID read')
      assert.ok(res.leadsProduced.some(l => l.operationKey?.includes('query:workspaceSettings') && l.vulnClass === 'bfla'), 'must flag intra-tenant field-scope differential')
      assert.ok(res.leadsProduced.some(l => l.operationKey?.includes('query:apiKeys') && l.vulnClass === 'bfla'), 'must flag intra-tenant read-BFLA')
    } else {
      assert.equal(res.anomaliesFound, 0, `clean GraphQL twin (incl. field-scope redaction & self-scoped Relay list) must yield 0 anomalies (0 FP), got ${JSON.stringify(res.leadsProduced)}`)
    }
  }
})

test('4: unified 3-transport loopback (tRPC + GraphQL + parameterized/query-bound REST) covers all 3 transports with 0 clean-twin FP', async t => {
  for (const mode of ['vulnerable', 'clean'] as const) {
    const transportsHit = new Set<string>()
    const server = createServer((req, res) => {
      void (async () => {
        const rawUrl = req.url ?? '/'
        const [pathOnly = '/', qs = ''] = rawUrl.split('?')
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)

        if (pathOnly.startsWith('/api/trpc/')) {
          transportsHit.add('trpc')
          if (!actor) return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED', code: -32001 } } })
          const parsed = JSON.parse(new URLSearchParams(qs).get('input') ?? '{}') as { json?: { id?: string } }
          const id = parsed.json?.id ?? ''
          if (mode === 'clean' && !id.includes(actor.tenant.replace('-', '_'))) {
            return sendJson(res, 200, { error: { json: { message: 'FORBIDDEN', code: -32003 } } })
          }
          return sendJson(res, 200, { result: { data: { json: { id, secret: 'trpc-project-secret' } } } })
        }

        if (pathOnly === '/graphql' && method === 'POST') {
          transportsHit.add('graphql')
          const raw = await readBody(req)
          const body = raw ? JSON.parse(raw) as { variables?: { id?: string } } : {}
          if (!actor) return sendJson(res, 200, { data: null, errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }] })
          const id = String(body.variables?.id ?? '')
          if (mode === 'clean' && !id.includes(actor.tenant.replace('-', '_'))) {
            return sendJson(res, 200, { data: { project: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' }, path: ['project'] }] })
          }
          return sendJson(res, 200, { data: { project: { id, secret: 'gql-project-secret' } } })
        }

        if (pathOnly.startsWith('/api/v1/')) {
          transportsHit.add('rest')
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          if (pathOnly.startsWith('/api/v1/projects/')) {
            if (mode === 'clean' && !pathOnly.includes(actor.tenant.replace('-', '_'))) return sendJson(res, 403, { error: 'forbidden' })
            return sendJson(res, 200, { id: 'itm_org_a_99', projectId: 'prj_org_a_88', secret: 'rest-item-secret' })
          }
          if (pathOnly === '/api/v1/responses') {
            const qProj = new URLSearchParams(qs).get('projectId') ?? ''
            if (mode === 'clean') {
              return sendJson(res, 200, { responses: [{ id: actor.tenant === 'org-a' ? 'rsp_org_a_1' : 'rsp_org_b_2' }] })
            }
            const target = qProj === 'prj_org_a_88' ? 'rsp_org_a_1' : 'rsp_org_b_2'
            return sendJson(res, 200, { responses: [{ id: target, projectId: qProj }] })
          }
        }
        return sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    ledger.record({ resourceId: 'prj_org_a_88', entityKind: 'project', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'projectId', mintSource: 'resource_harvest', origin })
    ledger.record({ resourceId: 'itm_org_a_99', entityKind: 'item', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin })
    const routes: GridRoute[] = [
      makeRoute(origin, 'GET', '/api/trpc/project.getById'),
      makeRoute(origin, 'POST', '/graphql'),
      makeRoute(origin, 'GET', '/api/v1/projects/:projectId/items/[...slug]'),
      makeRoute(origin, 'GET', '/api/v1/responses'),
    ]
    const sdlOperations: GraphqlSdlOperation[] = [{ type: 'Query', field: 'project', file: 'src/gql/project.graphql', line: 1 }]

    const res = await executeMatrixSweep({
      enabled: true, allowedOrigins: [origin], routes, principals: PRINCIPALS,
      transport: makeLoopbackTransport(), personaLedger: ledger, sdlOperations,
    })

    assert.ok(res.slotsPlanned >= 4, `${mode}: must plan slots across all 3 transports, got ${res.slotsPlanned}`)
    assert.deepEqual([...transportsHit].sort(), ['graphql', 'rest', 'trpc'], `${mode}: must execute all 3 transports over the wire`)
    if (mode === 'vulnerable') {
      assert.ok(res.anomaliesFound >= 4, `vulnerable 3-transport app must flag tRPC + GraphQL + parameterized REST + query-bound REST, got ${res.anomaliesFound}`)
    } else {
      assert.equal(res.anomaliesFound, 0, `clean 3-transport twin must produce 0 anomalies (0 FP), got ${JSON.stringify(res.leadsProduced)}`)
    }
  }
})
