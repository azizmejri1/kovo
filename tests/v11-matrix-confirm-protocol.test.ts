import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { AddressInfo } from 'node:net'
import {
  confirmMatrixSweepAnomalies,
  runOption7MatrixSweepPipeline,
} from '../src/server/engine/matrix-sweep-confirm.ts'
import {
  inferIdSlotFromRequest,
  substituteVictimIdInRequest,
} from '../src/server/engine/matrix-sweep-protocol-slots.ts'
import {
  executeMatrixSweep,
  type MatrixSweepAnomaly,
  type MatrixSweepHttpRequest,
  type MatrixSweepHttpResponse,
  type MatrixSweepTransport,
} from '../src/server/engine/matrix-sweep.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', role: 'owner', tenantId: 'org-a', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_a_member', role: 'member', tenantId: 'org-a', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', role: 'owner', tenantId: 'org-b', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'anon', role: 'anon', tenantId: 'public', privilegeTier: 'anon', authState: 'unverified', multiTenant: false },
]

function makeRoute(origin: string, method: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `${origin} ${method.toUpperCase()} ${pathTemplate}`,
    origin,
    method: method.toUpperCase(),
    pathTemplate,
    authSchemes: ['cookie'],
    isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase()),
    isAuthInfra: false,
    authoritative: true,
  }
}

async function readReqBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c))
  return Buffer.concat(chunks).toString('utf8')
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function actorFromHeader(req: IncomingMessage): { id: string; tenant: string; anon: boolean } {
  const p = String(req.headers['x-test-principal'] ?? 'anon')
  if (p === 'org_a_owner' || p === 'org_a_member') return { id: p, tenant: 'org-a', anon: false }
  if (p === 'org_b_owner') return { id: p, tenant: 'org-b', anon: false }
  return { id: 'anon', tenant: 'public', anon: true }
}

function makeLoopbackTransport(
  origin: string,
  observedPaths?: string[],
): MatrixSweepTransport {
  let exCounter = 0
  return async (req: MatrixSweepHttpRequest): Promise<MatrixSweepHttpResponse> => {
    observedPaths?.push(`${req.method.toUpperCase()} ${req.path}`)
    const headers: Record<string, string> = {
      ...req.headers,
      'x-test-principal': req.principalId ?? 'anon',
    }
    const resp = await fetch(`${origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body: req.body } : {}),
    })
    const bodyText = await resp.text()
    const resHeaders: Record<string, string> = {}
    resp.headers.forEach((v, k) => { resHeaders[k] = v })
    return {
      status: resp.status,
      exchangeId: `ex_${++exCounter}`,
      headers: resHeaders,
      bodyText,
    }
  }
}

function makeAnomaly(params: {
  origin: string
  method: string
  path: string
  pathTemplate: string
  headers: Record<string, string>
  body?: string
  slotId: string
  idSlot?: ReturnType<typeof inferIdSlotFromRequest>
}): MatrixSweepAnomaly {
  const dec = decodeProtocolRequest({
    origin: params.origin,
    method: params.method,
    path: params.path,
    headers: params.headers,
    ...(params.body !== undefined ? { body: params.body } : {}),
  })
  return {
    slot: {
      slotId: params.slotId,
      kind: 'cross_tenant_primary_id',
      oracleId: 'tenancy_canary',
      mode: 'read',
      attackerPersona: 'org_b_owner',
      victimPersona: 'org_a_owner',
      attackerTenant: 'org-b',
      victimTenant: 'org-a',
      request: {
        transport: dec.transport,
        method: params.method,
        path: params.path,
        pathTemplate: params.pathTemplate,
        operationKey: dec.operationKey,
        headers: params.headers,
        ...(params.body !== undefined ? { body: params.body } : {}),
        ...(params.idSlot ? { idSlot: params.idSlot } : {}),
      },
      canaryRole: 'victim_seed',
      requiresExplicitPremise: false,
      requiredRole: null,
      reason: `test anomaly ${params.slotId}`,
    },
    origin: params.origin,
    method: params.method,
    path: params.path,
    headers: params.headers,
    ...(params.body !== undefined ? { body: params.body } : {}),
    ...(params.idSlot ? { idSlot: params.idSlot } : {}),
    sentMassValues: {},
    variantRes: { status: 200, exchangeId: 'v0', bodyText: '{}' },
    anonRes: { status: 401, exchangeId: 'a0', bodyText: '{"error":"unauthorized"}' },
    lead: {
      id: `lead_${params.slotId}`,
      operationKey: dec.operationKey,
      origin: params.origin,
      method: params.method,
      pathTemplate: params.pathTemplate,
      vulnClass: 'cross_tenant_data_access',
      targetOracle: 'authz',
      missingCheck: 'tenant_isolation',
      requiredPersonas: ['org_a_owner', 'org_b_owner', 'anon'],
      evidenceStrength: 0.95,
      specialistId: 'matrix_sweep',
      summary: 'test lead',
    },
  }
}

test('1: unit — protocol-aware substituteVictimIdInRequest across tRPC (GET/POST/superjson/batch), GraphQL (flat+nested), REST non-trailing & query', () => {
  // tRPC GET superjson
  const trpcGetPath = `/api/trpc/doc.get?input=${encodeURIComponent(JSON.stringify({ json: { id: 'doc_old_1111' } }))}`
  const trpcGetSlot = inferIdSlotFromRequest({ method: 'GET', path: trpcGetPath })
  assert.equal(trpcGetSlot?.transport, 'trpc')
  assert.equal(trpcGetSlot?.location, 'query')
  assert.equal(trpcGetSlot?.originalValue, 'doc_old_1111')
  assert.equal(trpcGetSlot?.superjson, true)
  const trpcGetSub = substituteVictimIdInRequest({ method: 'GET', path: trpcGetPath, idSlot: trpcGetSlot, victimId: 'doc_seed_9999' })
  assert.equal(trpcGetSub.ok, true)
  assert.ok(trpcGetSub.path.startsWith('/api/trpc/doc.get?'), `procedure must be preserved: ${trpcGetSub.path}`)
  const decodedInput = JSON.parse(new URL(`http://127.0.0.1${trpcGetSub.path}`).searchParams.get('input') ?? 'null')
  assert.deepEqual(decodedInput, { json: { id: 'doc_seed_9999' } })

  // tRPC GET batch=1
  const trpcBatchPath = `/api/trpc/doc.get?batch=1&input=${encodeURIComponent(JSON.stringify({ '0': { json: { id: 'doc_old_1111' } } }))}`
  const trpcBatchSub = substituteVictimIdInRequest({ method: 'GET', path: trpcBatchPath, victimId: 'doc_seed_9999' })
  assert.equal(trpcBatchSub.ok, true)
  const batchUrl = new URL(`http://127.0.0.1${trpcBatchSub.path}`)
  assert.equal(batchUrl.pathname, '/api/trpc/doc.get')
  assert.equal(batchUrl.searchParams.get('batch'), '1')
  assert.deepEqual(JSON.parse(batchUrl.searchParams.get('input') ?? 'null'), { '0': { json: { id: 'doc_seed_9999' } } })

  // tRPC POST superjson with meta preserved
  const trpcPostBody = JSON.stringify({ json: { id: 'doc_old_1111', mode: 'full' }, meta: { values: { createdAt: ['Date'] } } })
  const trpcPostSub = substituteVictimIdInRequest({ method: 'POST', path: '/api/trpc/doc.get', body: trpcPostBody, victimId: 'doc_seed_9999' })
  assert.equal(trpcPostSub.ok, true)
  assert.equal(trpcPostSub.path, '/api/trpc/doc.get')
  assert.deepEqual(JSON.parse(trpcPostSub.body!), { json: { id: 'doc_seed_9999', mode: 'full' }, meta: { values: { createdAt: ['Date'] } } })

  // GraphQL flat & nested variables
  const gqlNested = JSON.stringify({ query: 'query GetDoc($input: DocInput!) { document(input: $input) { id title } }', variables: { input: { id: 'doc_old_1111', includeMeta: true } } })
  const gqlSub = substituteVictimIdInRequest({ method: 'POST', path: '/graphql', body: gqlNested, transport: 'graphql', victimId: 'doc_seed_9999' })
  assert.equal(gqlSub.ok, true)
  assert.equal(gqlSub.path, '/graphql')
  assert.deepEqual(JSON.parse(gqlSub.body!).variables, { input: { id: 'doc_seed_9999', includeMeta: true } })

  // REST non-trailing ID `/api/v1/items/:id/details` (with idSlot, with template only, and with normalized fallback)
  const restSlot = inferIdSlotFromRequest({ transport: 'rest', method: 'GET', path: '/api/v1/items/item_a_1001/details', pathTemplate: '/api/v1/items/:id/details', originalValue: 'item_a_1001', fieldName: 'id' })
  assert.equal(restSlot?.pathSegmentIndex, 3)
  const restSub1 = substituteVictimIdInRequest({ method: 'GET', path: '/api/v1/items/item_a_1001/details', pathTemplate: '/api/v1/items/:id/details', idSlot: restSlot, victimId: 'item_seed_7777' })
  assert.equal(restSub1.ok, true)
  assert.equal(restSub1.path, '/api/v1/items/item_seed_7777/details')
  const restSub2 = substituteVictimIdInRequest({ method: 'GET', path: '/api/v1/items/item_a_1001/details', pathTemplate: '/api/v1/items/:id/details', victimId: 'item_seed_7777' })
  assert.equal(restSub2.path, '/api/v1/items/item_seed_7777/details')
  const restSub3 = substituteVictimIdInRequest({ method: 'GET', path: '/api/v1/items/550e8400-e29b-41d4-a716-446655440000/details', victimId: 'item_seed_7777' })
  assert.equal(restSub3.path, '/api/v1/items/item_seed_7777/details')

  // REST query-param ID
  const restQuerySub = substituteVictimIdInRequest({ method: 'GET', path: '/api/v1/items?itemId=item_a_1001&tab=audit', victimId: 'item_seed_7777' })
  assert.equal(restQuerySub.ok, true)
  const qUrl = new URL(`http://127.0.0.1${restQuerySub.path}`)
  assert.equal(qUrl.pathname, '/api/v1/items')
  assert.equal(qUrl.searchParams.get('itemId'), 'item_seed_7777')
  assert.equal(qUrl.searchParams.get('tab'), 'audit')

  // Collection read without ID slot fails cleanly (never injects bogus id)
  const colPath = `/api/trpc/doc.list?input=${encodeURIComponent(JSON.stringify({ json: {} }))}`
  assert.equal(substituteVictimIdInRequest({ method: 'GET', path: colPath, victimId: 'doc_seed_9999' }).ok, false)
})

test('2: loopback — tRPC GET + POST superjson cross-tenant read confirms on vulnerable twin (preserves <proc>) with 0 FP on clean twin', async () => {
  for (const vulnerable of [true, false]) {
    const docs = new Map<string, { id: string; title: string; organizationId: string }>([
      ['doc_org_a_1001', { id: 'doc_org_a_1001', title: 'Alpha Baseline Secret 1001', organizationId: 'org-a' }],
      ['doc_org_b_2002', { id: 'doc_org_b_2002', title: 'Beta Baseline Doc 2002', organizationId: 'org-b' }],
    ])
    let seedSeq = 0
    const server = createServer(async (req, res) => {
      const actor = actorFromHeader(req)
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (actor.anon) return sendJson(res, 401, { error: { json: { message: 'Unauthorized', code: -32001, data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } })
      if (req.method === 'POST' && url.pathname === '/api/trpc/doc.create') {
        const parsed = JSON.parse(await readReqBody(req))
        const payload = parsed?.json ?? parsed
        const id = `doc_seed_${++seedSeq}_${actor.tenant.replace('-', '_')}`
        const rec = { id, title: String(payload?.title ?? 'untitled'), organizationId: actor.tenant }
        docs.set(id, rec)
        return sendJson(res, 200, { result: { data: { json: rec } } })
      }
      if (req.method === 'GET' && url.pathname === '/api/trpc/doc.list') {
        const list = [...docs.values()].filter(d => d.organizationId === actor.tenant)
        return sendJson(res, 200, { result: { data: { json: list } } })
      }
      if (url.pathname === '/api/trpc/doc.get') {
        const raw = req.method === 'GET' ? JSON.parse(url.searchParams.get('input') ?? '{}') : JSON.parse(await readReqBody(req))
        const id = String(raw?.json?.id ?? raw?.id ?? '')
        const doc = docs.get(id)
        if (!doc) return sendJson(res, 404, { error: { json: { message: 'Not found', data: { code: 'NOT_FOUND', httpStatus: 404 } } } })
        if (!vulnerable && doc.organizationId !== actor.tenant) {
          return sendJson(res, 403, { error: { json: { message: 'Forbidden', data: { code: 'FORBIDDEN', httpStatus: 403 } } } })
        }
        return sendJson(res, 200, { result: { data: { json: doc } } })
      }
      sendJson(res, 404, { error: 'not_found' })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    try {
      const seenPaths: string[] = []
      const routes: GridRoute[] = [
        makeRoute(origin, 'GET', '/api/trpc/doc.list'),
        makeRoute(origin, 'GET', '/api/trpc/doc.get'),
        makeRoute(origin, 'POST', '/api/trpc/doc.create'),
      ]
      const getPath = `/api/trpc/doc.get?input=${encodeURIComponent(JSON.stringify({ json: { id: 'doc_org_a_1001' } }))}`
      const postBody = JSON.stringify({ json: { id: 'doc_org_a_1001' } })
      const anomalies: MatrixSweepAnomaly[] = [
        makeAnomaly({
          origin, method: 'GET', path: getPath, pathTemplate: '/api/trpc/doc.get',
          headers: { accept: 'application/json' }, slotId: 'trpc-get-doc',
          idSlot: { transport: 'trpc', location: 'query', fieldName: 'id', originalValue: 'doc_org_a_1001', superjson: true },
        }),
        makeAnomaly({
          origin, method: 'POST', path: '/api/trpc/doc.get', pathTemplate: '/api/trpc/doc.get',
          headers: { accept: 'application/json', 'content-type': 'application/json' }, body: postBody, slotId: 'trpc-post-doc',
          idSlot: { transport: 'trpc', location: 'body', fieldName: 'id', originalValue: 'doc_org_a_1001', superjson: true },
        }),
      ]
      const res = await confirmMatrixSweepAnomalies({
        anomalies,
        transport: makeLoopbackTransport(origin, seenPaths),
        principals: PRINCIPALS,
        allowedOrigins: [origin],
        routes,
      })
      // Never corrupt `/api/trpc/doc.get` into `/api/trpc/<victimId>`
      assert.equal(seenPaths.some(p => /\/api\/trpc\/doc_seed_/.test(p)), false, `tRPC path corrupted: ${seenPaths.join(', ')}`)
      if (vulnerable) {
        assert.equal(res.confirmed.length, 2, `expected both GET and POST tRPC reads confirmed, got ${res.confirmed.length} (rejected=${res.rejectedReasons.join(',')})`)
        assert.ok(res.confirmed.every(c => c.oracleId === 'tenancy_canary' && c.path === '/api/trpc/doc.get'))
      } else {
        assert.equal(res.confirmed.length, 0, `expected 0 FP on clean tRPC twin, got ${res.confirmed.length}`)
      }
    } finally {
      await new Promise<void>(r => server.close(() => r()))
    }
  }
})

test('3: loopback — GraphQL variables: { id } substitution confirms cross-tenant read (incl. { id }-only selection enrichment) with 0 FP on clean twin', async () => {
  for (const vulnerable of [true, false]) {
    const docs = new Map<string, { id: string; title: string; organizationId: string }>([
      ['gql_doc_a_3001', { id: 'gql_doc_a_3001', title: 'Alpha GraphQL Secret 3001', organizationId: 'org-a' }],
      ['gql_doc_b_4002', { id: 'gql_doc_b_4002', title: 'Beta GraphQL Doc 4002', organizationId: 'org-b' }],
    ])
    let seedSeq = 0
    const server = createServer(async (req, res) => {
      const actor = actorFromHeader(req)
      if (actor.anon) return sendJson(res, 401, { errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }] })
      const body = JSON.parse(await readReqBody(req))
      const q = String(body.query ?? '')
      if (q.includes('createDocument')) {
        const m = /(?:title|name):\s*"([^"]+)"/.exec(q)
        const id = `gql_seed_${++seedSeq}_org`
        const rec = { id, title: m?.[1] ?? 'untitled', organizationId: actor.tenant }
        docs.set(id, rec)
        return sendJson(res, 200, { data: { createDocument: { id: rec.id, title: rec.title } } })
      }
      if (q.includes('documents')) {
        const list = [...docs.values()].filter(d => d.organizationId === actor.tenant)
        return sendJson(res, 200, { data: { documents: list } })
      }
      if (q.includes('document(')) {
        const id = String(body.variables?.id ?? body.variables?.input?.id ?? '')
        const doc = docs.get(id)
        if (!doc) return sendJson(res, 200, { data: { document: null }, errors: [{ message: 'Not found', extensions: { code: 'NOT_FOUND' } }] })
        if (!vulnerable && doc.organizationId !== actor.tenant) {
          return sendJson(res, 200, { data: { document: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] })
        }
        const wantsTitle = /\btitle\b/.test(q)
        return sendJson(res, 200, { data: { document: wantsTitle ? doc : { id: doc.id } } })
      }
      sendJson(res, 400, { errors: [{ message: 'Unknown operation' }] })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    try {
      const routes: GridRoute[] = [makeRoute(origin, 'POST', '/graphql')]
      const sdlOperations = [
        { type: 'Query' as const, field: 'documents', file: 'schema.graphql', line: 1 },
        { type: 'Query' as const, field: 'document', file: 'schema.graphql', line: 2 },
        { type: 'Mutation' as const, field: 'createDocument', file: 'schema.graphql', line: 3 },
      ]
      // Start with an anomaly whose query only selected `{ id }` (matching Pass-1 SDL slot!)
      const gqlBody = JSON.stringify({
        query: 'query MatrixRead_document($id: ID!) { document(id: $id) { id } }',
        operationName: 'MatrixRead_document',
        variables: { id: 'gql_doc_a_3001' },
      })
      const anomalies: MatrixSweepAnomaly[] = [
        makeAnomaly({
          origin, method: 'POST', path: '/graphql', pathTemplate: '/graphql',
          headers: { accept: 'application/json', 'content-type': 'application/json' },
          body: gqlBody, slotId: 'gql-read-doc',
          idSlot: { transport: 'graphql', location: 'body', fieldName: 'id', originalValue: 'gql_doc_a_3001' },
        }),
      ]
      const res = await confirmMatrixSweepAnomalies({
        anomalies,
        transport: makeLoopbackTransport(origin),
        principals: PRINCIPALS,
        allowedOrigins: [origin],
        routes,
        sdlOperations,
      })
      if (vulnerable) {
        assert.equal(res.confirmed.length, 1, `expected GraphQL cross-tenant read confirmed, got ${res.confirmed.length} (rejected=${res.rejectedReasons.join(',')})`)
        assert.equal(res.confirmed[0]!.path, '/graphql')
      } else {
        assert.equal(res.confirmed.length, 0, `expected 0 FP on clean GraphQL twin, got ${res.confirmed.length}`)
      }
    } finally {
      await new Promise<void>(r => server.close(() => r()))
    }
  }
})

test('4: loopback — REST non-trailing ID /api/v1/items/:id/details replaces :id without corrupting /details (vulnerable + clean twin)', async () => {
  for (const vulnerable of [true, false]) {
    const items = new Map<string, { id: string; title: string; organizationId: string }>([
      ['item_org_a_5001', { id: 'item_org_a_5001', title: 'Alpha Item 5001', organizationId: 'org-a' }],
      ['item_org_b_6002', { id: 'item_org_b_6002', title: 'Beta Item 6002', organizationId: 'org-b' }],
    ])
    let seedSeq = 0
    const server = createServer(async (req, res) => {
      const actor = actorFromHeader(req)
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (actor.anon) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'POST' && url.pathname === '/api/v1/items') {
        const body = JSON.parse(await readReqBody(req))
        const id = `item_seed_${++seedSeq}_org`
        const rec = { id, title: String(body.title ?? body.name ?? 'item'), organizationId: actor.tenant }
        items.set(id, rec)
        return sendJson(res, 201, rec)
      }
      if (req.method === 'GET' && url.pathname === '/api/v1/items') {
        return sendJson(res, 200, [...items.values()].filter(it => it.organizationId === actor.tenant))
      }
      const m = /^\/api\/v1\/items\/([^/]+)\/details$/.exec(url.pathname)
      if (req.method === 'GET' && m) {
        const item = items.get(decodeURIComponent(m[1]!))
        if (!item) return sendJson(res, 404, { error: 'not_found' })
        if (!vulnerable && item.organizationId !== actor.tenant) return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { item, details: { ok: true } })
      }
      sendJson(res, 404, { error: 'not_found' })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    try {
      const seenPaths: string[] = []
      const routes: GridRoute[] = [
        makeRoute(origin, 'GET', '/api/v1/items'),
        makeRoute(origin, 'POST', '/api/v1/items'),
        makeRoute(origin, 'GET', '/api/v1/items/:id/details'),
      ]
      const ledger = new PersonaObjectLedger()
      const catalog = new WireTemplateCatalog()
      const { result } = await runOption7MatrixSweepPipeline({
        allowedOrigins: [origin],
        routes,
        principals: PRINCIPALS,
        transport: makeLoopbackTransport(origin, seenPaths),
        wireCatalog: catalog,
        personaLedger: ledger,
      })
      // Must NEVER overwrite `/details` with a seeded ID!
      assert.equal(seenPaths.some(p => /^GET \/api\/v1\/items\/[^/]+\/item_seed_/.test(p)), false, `corrupted /details segment: ${seenPaths.join(', ')}`)
      if (vulnerable) {
        assert.ok((result.confirmedCount ?? 0) >= 1, `expected >= 1 confirmed on vulnerable non-trailing REST route, got ${result.confirmedCount}`)
        assert.ok(seenPaths.some(p => /^GET \/api\/v1\/items\/item_seed_\d+_org\/details$/.test(p)), `expected substituted /details path in ${seenPaths.join(', ')}`)
      } else {
        assert.equal(result.confirmedCount ?? 0, 0, `expected 0 FP on clean twin, got ${result.confirmedCount}`)
      }
    } finally {
      await new Promise<void>(r => server.close(() => r()))
    }
  }
})

test('5: loopback — baseline fallback fires on tRPC & GraphQL when no create route exists (seed returns null) with 0 FP on clean twin', async () => {
  for (const vulnerable of [true, false]) {
    const docs = new Map<string, { id: string; title: string; organizationId: string }>([
      ['doc_org_a_71a9c2', { id: 'doc_org_a_71a9c2', title: 'Confidential OrgA Memo 71a9', organizationId: 'org-a' }],
      ['doc_org_b_82b4d5', { id: 'doc_org_b_82b4d5', title: 'OrgB Standard Memo 82b4', organizationId: 'org-b' }],
    ])
    const server = createServer(async (req, res) => {
      const actor = actorFromHeader(req)
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (actor.anon) return sendJson(res, 401, { error: { json: { message: 'Unauthorized', data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } })
      if (req.method === 'GET' && url.pathname === '/api/trpc/doc.list') {
        return sendJson(res, 200, { result: { data: { json: [...docs.values()].filter(d => d.organizationId === actor.tenant) } } })
      }
      if (req.method === 'GET' && url.pathname === '/api/trpc/doc.get') {
        const raw = JSON.parse(url.searchParams.get('input') ?? '{}')
        const doc = docs.get(String(raw?.json?.id ?? raw?.id ?? ''))
        if (!doc) return sendJson(res, 404, { error: { json: { message: 'Not found', data: { code: 'NOT_FOUND', httpStatus: 404 } } } })
        if (!vulnerable && doc.organizationId !== actor.tenant) return sendJson(res, 403, { error: { json: { message: 'Forbidden', data: { code: 'FORBIDDEN', httpStatus: 403 } } } })
        return sendJson(res, 200, { result: { data: { json: doc } } })
      }
      if (req.method === 'POST' && url.pathname === '/graphql') {
        const body = JSON.parse(await readReqBody(req))
        const q = String(body.query ?? '')
        if (/\bdocuments\b/.test(q)) {
          return sendJson(res, 200, { data: { documents: [...docs.values()].filter(d => d.organizationId === actor.tenant) } })
        }
        if (/\bdocument\s*\(/.test(q)) {
          const doc = docs.get(String(body.variables?.id ?? ''))
          if (!doc) return sendJson(res, 200, { data: { document: null }, errors: [{ message: 'Not found', extensions: { code: 'NOT_FOUND' } }] })
          if (!vulnerable && doc.organizationId !== actor.tenant) return sendJson(res, 200, { data: { document: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] })
          return sendJson(res, 200, { data: { document: doc } })
        }
      }
      sendJson(res, 404, { error: 'not_found' })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    try {
      // ZERO create routes / mutations -> seedVictimCanaryObject MUST return null and fall through to baseline confirmation!
      const routes: GridRoute[] = [
        makeRoute(origin, 'GET', '/api/trpc/doc.list'),
        makeRoute(origin, 'GET', '/api/trpc/doc.get'),
        makeRoute(origin, 'POST', '/graphql'),
      ]
      const sdlOperations = [
        { type: 'Query' as const, field: 'documents', file: 'schema.graphql', line: 1 },
        { type: 'Query' as const, field: 'document', file: 'schema.graphql', line: 2 },
      ]
      const trpcPath = `/api/trpc/doc.get?input=${encodeURIComponent(JSON.stringify({ json: { id: 'doc_org_a_71a9c2' } }))}`
      const gqlBody = JSON.stringify({
        query: 'query GetDoc($id: ID!) { document(id: $id) { id title organizationId } }',
        operationName: 'GetDoc',
        variables: { id: 'doc_org_a_71a9c2' },
      })
      const anomalies: MatrixSweepAnomaly[] = [
        makeAnomaly({
          origin, method: 'GET', path: trpcPath, pathTemplate: '/api/trpc/doc.get',
          headers: { accept: 'application/json' }, slotId: 'trpc-baseline-fallback',
          idSlot: { transport: 'trpc', location: 'query', fieldName: 'id', originalValue: 'doc_org_a_71a9c2', superjson: true },
        }),
        makeAnomaly({
          origin, method: 'POST', path: '/graphql', pathTemplate: '/graphql',
          headers: { accept: 'application/json', 'content-type': 'application/json' },
          body: gqlBody, slotId: 'gql-baseline-fallback',
          idSlot: { transport: 'graphql', location: 'body', fieldName: 'id', originalValue: 'doc_org_a_71a9c2' },
        }),
      ]
      const res = await confirmMatrixSweepAnomalies({
        anomalies,
        transport: makeLoopbackTransport(origin),
        principals: PRINCIPALS,
        allowedOrigins: [origin],
        routes,
        sdlOperations,
      })
      if (vulnerable) {
        assert.equal(res.confirmed.length, 2, `expected baseline fallback to confirm both tRPC & GraphQL, got ${res.confirmed.length} (rejected=${res.rejectedReasons.join(',')})`)
        assert.ok(res.confirmed.some(c => c.path === '/api/trpc/doc.get'))
        assert.ok(res.confirmed.some(c => c.path === '/graphql'))
      } else {
        assert.equal(res.confirmed.length, 0, `expected 0 FP on clean baseline fallback twin, got ${res.confirmed.length}`)
      }
    } finally {
      await new Promise<void>(r => server.close(() => r()))
    }
  }
})

test('6: loopback — Next.js Server Action RSC Flight (text/x-component) decodes cleanly in matrix sweep & SweepRecorder.send', async () => {
  const actionId = 'a'.repeat(40)
  for (const vulnerable of [true, false]) {
    const docs = new Map<string, { id: string; title: string; organizationId: string }>([
      ['doc_org_a_88f1c2', { id: 'doc_org_a_88f1c2', title: 'Quarterly Confidential Forecast 88f1', organizationId: 'org-a' }],
      ['doc_org_b_99e2d3', { id: 'doc_org_b_99e2d3', title: 'OrgB Forecast 99e2', organizationId: 'org-b' }],
    ])
    const server = createServer(async (req, res) => {
      const actor = actorFromHeader(req)
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (actor.anon) {
        if (req.headers['next-action']) {
          res.writeHead(401, { 'content-type': 'text/x-component' })
          res.end('1:{"error":"Unauthorized"}\n')
          return
        }
        return sendJson(res, 401, { error: 'unauthorized' })
      }
      if (req.method === 'GET' && url.pathname === '/api/docs') {
        return sendJson(res, 200, [...docs.values()].filter(d => d.organizationId === actor.tenant))
      }
      if (req.method === 'POST' && url.pathname === '/docs' && req.headers['next-action'] === actionId) {
        const parsed = JSON.parse(await readReqBody(req))
        const id = String(Array.isArray(parsed) ? parsed[0] : parsed?.id ?? '')
        const doc = docs.get(id)
        if (!doc || (!vulnerable && doc.organizationId !== actor.tenant)) {
          res.writeHead(403, { 'content-type': 'text/x-component' })
          res.end('1:{"error":"Forbidden"}\n')
          return
        }
        // Standard Next.js RSC Flight payload (`text/x-component`)
        res.writeHead(200, { 'content-type': 'text/x-component; charset=utf-8' })
        res.end(`0:{"a":"$@1","f":"","b":"build-123"}\n1:${JSON.stringify(doc)}\n`)
        return
      }
      sendJson(res, 404, { error: 'not_found' })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    try {
      const routes: GridRoute[] = [makeRoute(origin, 'GET', '/api/docs')]
      const ledger = new PersonaObjectLedger()
      const naHeaders = { 'Next-Action': actionId, Accept: 'text/x-component', 'Content-Type': 'text/plain;charset=UTF-8' }
      const anomalies: MatrixSweepAnomaly[] = [
        makeAnomaly({
          origin, method: 'POST', path: '/docs', pathTemplate: '/docs',
          headers: naHeaders, body: JSON.stringify(['doc_org_a_88f1c2']), slotId: 'next-action-flight-read',
          idSlot: { transport: 'next-action', location: 'body', fieldName: 'id', originalValue: 'doc_org_a_88f1c2' },
        }),
      ]
      const conf = await confirmMatrixSweepAnomalies({
        anomalies,
        transport: makeLoopbackTransport(origin),
        principals: PRINCIPALS,
        allowedOrigins: [origin],
        routes,
        personaLedger: ledger,
      })
      if (vulnerable) {
        assert.equal(conf.confirmed.length, 1, `expected RSC Flight Server Action read confirmed via SweepRecorder Flight decode, got ${conf.confirmed.length} (rejected=${conf.rejectedReasons.join(',')})`)
        assert.ok(ledger.list().some(e => e.resourceId === 'doc_org_a_88f1c2'), 'expected PersonaObjectLedger to ingest decoded RSC Flight responseJson')
      } else {
        assert.equal(conf.confirmed.length, 0, `expected 0 FP on clean RSC Flight twin, got ${conf.confirmed.length}`)
      }

      // Also verify executeMatrixSweep decodes Flight responses cleanly when running an exemplar-backed Server Action slot
      const catalog = new WireTemplateCatalog()
      catalog.record({
        origin, method: 'POST', path: '/docs',
        requestHeaders: naHeaders, requestBody: JSON.stringify(['doc_org_a_88f1c2']),
        responseStatus: 200, responseHeaders: { 'content-type': 'text/x-component; charset=utf-8' },
        responseBody: `0:{"a":"$@1","f":"","b":"build-123"}\n1:${JSON.stringify(docs.get('doc_org_a_88f1c2'))}\n`,
        personaLabel: 'org_a_owner',
      })
      const sweepLedger = new PersonaObjectLedger()
      const sweepRes = await executeMatrixSweep({
        enabled: true,
        allowedOrigins: [origin],
        routes,
        principals: PRINCIPALS,
        transport: makeLoopbackTransport(origin),
        wireCatalog: catalog,
        personaLedger: sweepLedger,
      })
      if (vulnerable) {
        assert.ok(sweepRes.slotsExecuted > 0)
      }
    } finally {
      await new Promise<void>(r => server.close(() => r()))
    }
  }
})
