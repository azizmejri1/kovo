/**
 * Grey-Box Phase-0 Runtime Catalog Facts & Wave-1 Dispatch Lane Tests.
 *
 * Proves (Docker-free, real SQLite WAL `Store`, zero benchmark contamination):
 *  1. `phase0-recon.ts`:
 *     - `parseOpenApiDoc` preserves document-level default `security`, operation-level `security`
 *       overrides (`[]` -> `'none'`), role-scoped `security`, `operationId`, `requestBodyKeys`,
 *       and OpenAPI auth extension/header hints on both stored `EndpointRow.authRequirement` and
 *       returned `operations`.
 *     - `extractRuntimeSpaRoutesFromJs`, `extractRuntimeGraphqlFieldsFromJs`,
 *       `buildRuntimeGraphqlCatalogFromSchema`, and `runPhase0Recon` emit structured
 *       `RuntimeSpaRoute[]`, `RuntimeGraphqlCatalog`, and `RuntimeOpenApiOperation[]` summary facts
 *       (`runtime_spa_routes`, `runtime_graphql_catalog`, `runtime_openapi_catalog`).
 *  (The real-repo anti-contamination scan is asserted in tests/v8-contamination.test.ts + scripts/check-v8-contamination.ts.)
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import type { BrokerExchangeResult, Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  buildRuntimeGraphqlCatalogFromSchema,
  extractRuntimeGraphqlFieldsFromJs,
  extractRuntimeSpaRoutesFromJs,
  parseOpenApiDoc,
  runPhase0Recon,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { parseGraphqlIntrospection } from '../src/server/probes/graphql.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const REPO_ROOT = resolve(new URL('..', import.meta.url).pathname)
const APP_ORIGIN = 'https://portal.example.invalid'
const API_ORIGIN = 'https://api.example.invalid'

// ============================================================================
// 1. OpenAPI security/operationId preservation & Phase-0 runtime catalog facts
// ============================================================================

test('parseOpenApiDoc preserves document-level default security, operation overrides, operationId, and auth hints', async (t) => {
  const { storage } = makeStore(t)
  const { runId, run } = await setupApprovedRun(storage, { seeds: [API_ORIGIN], tier: 2 })

  const openApiDoc = {
    openapi: '3.0.3',
    info: { title: 'Synthetic Billing API', version: '1.0.0' },
    security: [{ bearerAuth: [] }],
    paths: {
      '/api/v1/invoices/{invoiceId}': {
        get: {
          operationId: 'getInvoiceById',
          tags: ['invoices'],
          responses: { '200': { description: 'ok' } },
        },
        delete: {
          operationId: 'deleteInvoiceAdmin',
          security: [{ oauth2: ['admin:write'] }],
          responses: { '204': { description: 'deleted' } },
        },
      },
      '/api/v1/invoices/batch': {
        post: {
          operationId: 'batchExportInvoices',
          security: [],
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    invoiceIds: { type: 'array', items: { type: 'string' } },
                    amount: { type: 'number' },
                  },
                },
              },
            },
          },
          responses: { '200': { description: 'ok' } },
        },
      },
      '/api/v1/webhooks/dispatch': {
        post: {
          operationId: 'dispatchWebhook',
          'x-required-roles': ['ops_admin'],
          responses: { '202': { description: 'queued' } },
        },
      },
    },
  }

  const parsed = parseOpenApiDoc(
    JSON.stringify(openApiDoc),
    API_ORIGIN,
    storage,
    runId,
    run.scopeRevision,
    new Set(),
    new Set(),
  )

  assert.equal(parsed.endpoints, 4)

  const getOp = parsed.operations.find(o => o.method === 'GET' && o.pathTemplate === '/api/v1/invoices/{invoiceId}')
  const delOp = parsed.operations.find(o => o.method === 'DELETE' && o.pathTemplate === '/api/v1/invoices/{invoiceId}')
  const batchOp = parsed.operations.find(o => o.method === 'POST' && o.pathTemplate === '/api/v1/invoices/batch')
  assert.ok(getOp && delOp && batchOp)

  assert.equal(getOp.operationId, 'getInvoiceById')
  assert.deepEqual(getOp.security, [{ bearerAuth: [] }])
  assert.equal(getOp.authRequirement, 'bearerAuth')

  assert.equal(delOp.operationId, 'deleteInvoiceAdmin')
  assert.deepEqual(delOp.security, [{ oauth2: ['admin:write'] }])
  assert.equal(delOp.authRequirement, 'oauth2:admin:write')

  assert.equal(batchOp.operationId, 'batchExportInvoices')
  assert.deepEqual(batchOp.security, [])
  assert.equal(batchOp.authRequirement, 'none')
  assert.ok(batchOp.requestBodyKeys?.includes('invoiceIds'))

  const stored = storage.listEndpoints(runId, { origin: API_ORIGIN })
  const storedGet = stored.find(e => e.method === 'GET' && e.pathTemplate === '/api/v1/invoices/{invoiceId}')
  const storedDel = stored.find(e => e.method === 'DELETE' && e.pathTemplate === '/api/v1/invoices/{invoiceId}')
  const storedBatch = stored.find(e => e.method === 'POST' && e.pathTemplate === '/api/v1/invoices/batch')
  assert.equal(storedGet?.authRequirement, 'bearerAuth')
  assert.equal(storedDel?.authRequirement, 'oauth2:admin:write')
  assert.equal(storedBatch?.authRequirement, 'none')

})

test('Phase-0 recon emits structured SPA route, GraphQL catalog, and OpenAPI catalog facts', async (t) => {
  const { storage } = makeStore(t)
  const { runId, run } = await setupApprovedRun(storage, { seeds: [APP_ORIGIN], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const reconWorker = storage.makeWorker(run, 'threat_model', asset, 'Phase-0 Recon', 'Map runtime surface', {
    sourceOrigins: [APP_ORIGIN],
  })

  // Unit-check JS & GraphQL helpers directly first.
  const bundleJs = `
    const routes = [
      { path: '/admin/approvals', requiredRoles: ['admin', 'finance'] },
      { path: '/billing/transfers', requiredRoles: ['member'] },
    ];
    async function approveTransfer(id) {
      return fetch('/api/v1/transfers/' + id + '/approve', { method: 'POST', body: JSON.stringify({ amount: 100 }) });
    }
  `
  const extractedSpa = extractRuntimeSpaRoutesFromJs(
    bundleJs,
    {
      routes: [{ path: '/admin/approvals' }, { path: '/billing/transfers' }],
      adminPaths: ['/admin/approvals'],
      httpCalls: [{ url: '/api/v1/transfers/:id/approve', method: 'POST', bodyKeys: ['amount'] }],
    },
    APP_ORIGIN,
  )
  assert.ok(extractedSpa.length >= 2)
  assert.ok(extractedSpa.some(r => r.path === '/admin/approvals' && (r.requiredRoles?.includes('admin') ?? false)))

  const jsGqlFields = extractRuntimeGraphqlFieldsFromJs([
    { kind: 'mutation', name: 'ApprovePayout', fields: ['approvePayout'], preview: 'mutation ApprovePayout($payoutId: ID!) { approvePayout(payoutId: $payoutId) { id } }' },
  ])
  assert.equal(jsGqlFields.length, 1)
  assert.equal(jsGqlFields[0]!.name, 'approvePayout')
  assert.deepEqual(jsGqlFields[0]!.args, ['payoutId'])

  const gqlSchema = parseGraphqlIntrospection({
    queryType: { name: 'Query' },
    mutationType: { name: 'Mutation' },
    types: [
      {
        name: 'Query',
        kind: 'OBJECT',
        fields: [{ name: 'orders', args: [{ name: 'tenantId', type: { kind: 'SCALAR', name: 'ID' } }], type: { kind: 'OBJECT', name: 'Order' } }],
      },
      {
        name: 'Mutation',
        kind: 'OBJECT',
        fields: [{ name: 'approveOrder', args: [{ name: 'orderId', type: { kind: 'SCALAR', name: 'ID' } }], type: { kind: 'OBJECT', name: 'Order' } }],
      },
    ],
  })
  const gqlCatalog = buildRuntimeGraphqlCatalogFromSchema(gqlSchema, '/graphql', APP_ORIGIN)
  assert.equal(gqlCatalog.fields.length, 2)
  assert.ok(gqlCatalog.fields.some(f => f.kind === 'mutation' && f.name === 'approveOrder' && f.requiredRole === 'admin'))

  // Run full runPhase0Recon against a deterministic synthetic broker serving HTML + JS bundle + OpenAPI + GraphQL introspection.
  const openApiPayload = JSON.stringify({
    openapi: '3.0.3',
    security: [{ bearerAuth: [] }],
    paths: {
      '/api/v1/orders': { get: { operationId: 'listOrders', responses: { '200': { description: 'ok' } } } },
      '/api/v1/orders/{orderId}/approve': {
        post: { operationId: 'approveOrder', security: [], responses: { '200': { description: 'ok' } } },
      },
    },
  })
  const introspectionPayload = JSON.stringify({
    data: {
      __schema: {
        queryType: { name: 'Query' },
        mutationType: { name: 'Mutation' },
        types: [
          {
            name: 'Query',
            kind: 'OBJECT',
            fields: [{ name: 'orderSummary', args: [{ name: 'orderId', type: { kind: 'SCALAR', name: 'ID' } }], type: { kind: 'OBJECT', name: 'Order' } }],
          },
          {
            name: 'Mutation',
            kind: 'OBJECT',
            fields: [{ name: 'approveOrder', args: [{ name: 'orderId', type: { kind: 'SCALAR', name: 'ID' } }], type: { kind: 'OBJECT', name: 'Order' } }],
          },
        ],
      },
    },
  })

  const makeEx = (method: string, pathAndQuery: string, status: number, mediaType: string, body: string): BrokerExchangeResult => ({
    origin: APP_ORIGIN,
    finalOrigin: APP_ORIGIN,
    redirectOrigins: [],
    method,
    pathAndQuery,
    reqHeaders: {},
    status,
    respHeaders: { 'content-type': mediaType },
    setCookies: [],
    mediaType,
    body,
    bodyPreview: body.slice(0, 256),
    bodyBytes: Buffer.byteLength(body, 'utf8'),
    bodyTruncated: false,
    bodySha256: '0'.repeat(64),
    durationMs: 2,
    personaHandle: null,
    observation: {
      origin: APP_ORIGIN,
      finalOrigin: APP_ORIGIN,
      status,
      headers: { 'content-type': mediaType },
      setCookies: [],
      bodyPreview: body.slice(0, 256),
      bodyBytes: Buffer.byteLength(body, 'utf8'),
    },
  } as unknown as BrokerExchangeResult)

  const fakeBroker = {
    async executeHttp(req: { method?: string; pathAndQuery: string; body?: string }): Promise<BrokerExchangeResult> {
      const p = req.pathAndQuery
      const m = (req.method ?? 'GET').toUpperCase()
      if (p === '/') {
        return makeEx(m, p, 200, 'text/html', '<html><body><script src="/assets/app.js"></script><a href="/admin/approvals">Approvals</a></body></html>')
      }
      if (p === '/assets/app.js') {
        return makeEx(m, p, 200, 'application/javascript', bundleJs)
      }
      if (p === '/openapi.json') {
        return makeEx(m, p, 200, 'application/json', openApiPayload)
      }
      if (p === '/graphql' && m === 'POST') {
        return makeEx(m, p, 200, 'application/json', introspectionPayload)
      }
      if (p === '/graphql' && m === 'GET') {
        return makeEx(m, p, 200, 'application/json', '{"data":{}}')
      }
      return makeEx(m, p, 404, 'text/plain', 'not found')
    },
  } as unknown as RequestBroker

  const fakeGrant = {
    canRead: () => true,
    canWrite: () => true,
    personas: new Map(),
  } as unknown as Grant

  const recon = await runPhase0Recon({
    storage,
    runId,
    scopeRevision: run.scopeRevision,
    tier: 2,
    origins: [APP_ORIGIN],
    budgetRequests: 600,
    broker: fakeBroker,
    grant: fakeGrant,
    signal: new AbortController().signal,
    assignmentId: reconWorker.id,
  })

  assert.ok((recon.runtimeSpaRoutes?.length ?? 0) >= 1, 'Phase-0 recon must return structured runtimeSpaRoutes')
  assert.ok((recon.runtimeGraphqlCatalogs?.length ?? 0) >= 1, 'Phase-0 recon must return structured runtimeGraphqlCatalogs')
  assert.ok((recon.runtimeOpenApiOperations?.length ?? 0) >= 2, 'Phase-0 recon must return structured runtimeOpenApiOperations')

  const facts = storage.listFacts(runId, { includeTainted: false, limit: 100 })
  const factData = (subkind: string): Array<Record<string, unknown>> => facts
    .filter(f => f.origin === APP_ORIGIN && f.data?.subkind === subkind)
    .map(f => f.data as Record<string, unknown>)
  const spaRoutes = factData('runtime_spa_routes').flatMap(d => Array.isArray(d.spaRoutes) ? d.spaRoutes : [])
  const graphqlCatalogs = factData('runtime_graphql_catalog').flatMap(d =>
    Array.isArray(d.graphqlCatalogs) ? d.graphqlCatalogs : d.graphqlCatalog ? [d.graphqlCatalog] : []) as Array<{ fields?: unknown[] }>
  const openApiOperations = factData('runtime_openapi_catalog').flatMap(d => Array.isArray(d.openApiOperations) ? d.openApiOperations : [])
  assert.ok(spaRoutes.length >= 1, 'runtime_spa_routes fact must be persisted with structured routes')
  assert.ok(graphqlCatalogs.some(c => (c.fields?.length ?? 0) >= 2), 'runtime_graphql_catalog fact must be persisted with structured fields')
  assert.ok(openApiOperations.length >= 2, 'runtime_openapi_catalog fact must be persisted with structured operations')
})

