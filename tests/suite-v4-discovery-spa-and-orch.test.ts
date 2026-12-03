/**
 * v4 M7 discovery suite: generic Phase-0 parameter extraction, held-out route-map discovery,
 * and SPA/API artifact expansion (route maps, JS router tables, OpenAPI depth, XHR shapes,
 * soft-404 calibration, authenticated recon).
 *
 * Consolidates the former tests/v4-m7-discovery, tests/v4-m7-heldout2 and tests/v4-m7-spa files.
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 * (tests/v4-m7-orch stays standalone: it is pinned in scripts/test-tiers.ts CORE_GATE_INVARIANT_TESTS.)
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { normalizeEndpointTemplate } from '../src/server/core/dedup/dedupe.ts'
import {
  bodyStructuralSignature,
  crawlStateGraph,
  extractAssetReferences,
  extractHtmlLinksAndScripts,
  extractJsModuleImports,
  extractJsonFieldNames,
  extractJsonLinkTargets,
  extractJsonRecordIds,
  extractXmlHintTags,
  harvestConfigParamBindings,
  harvestJsRequestParams,
  harvestJsRouteTable,
  harvestRouteMapDocument,
  harvestRouteMapParamHints,
  harvestTrpcProcedures,
  inferXhrRequestShape,
  isSoftNotFound,
  normalizeDiscoveryTemplate,
  parseJsonOrYaml,
  parseOpenApiDoc,
  parseRouteMapDoc,
  runPhase0Recon,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { Store } from '../src/server/store.ts'
import { makeLabGrant, makeStore, makeTempDir, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/v4-m7-discovery.test.ts.
describe('v4-m7 discovery: generic parameter extraction', () => {
  /**
   * M7 discovery stream: generic parameter extraction (OpenAPI / HTML / JS / XML shape probes)
   * in the live Phase-0 recon provider. (The route-semantics -> hypothesis mapping cases covered the
   * procedural harness deleted in Benchmarks v2 Phase 1a.)
   *
   * These tests use synthetic fixtures only; no benchmark challenge identifiers or endpoint
   * literals from any manifest appear in engine-facing assertions.
   */

  function makeRunStore(t: TestContext): { storage: Store; runId: string; origin: string; scopeRevision: number } {
    const dir = makeTempDir(t, 'kovo-m7-discovery-')
    const storage = new Store(dir)
    t.after(() => {
      try { storage.close() } catch { /* already closed */ }
    })
    const origin = 'https://app.fixture.test'
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(), name: 'M7 discovery fixtures', environment: 'local-lab', seeds: [origin],
    } as unknown as Parameters<Store['createProject']>[0])
    const { id: runId } = storage.createRun({
      requestId: randomUUID(), projectId, goal: 'M7 discovery unit fixtures', sourceMode: 'prepared',
      capabilityTier: 3, budgetUsd: 1, budgetRequests: 500, maxRpsPerOrigin: 10, workerConcurrency: 2, workerMaxTurns: 20,
    } as unknown as Parameters<Store['createRun']>[0])
    storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const assetIds = storage.runDetail(runId).run.candidates.map(c => c.id)
    storage.command({ requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0, assetIds, consent: true } as unknown as Parameters<Store['command']>[0])
    return { storage, runId, origin, scopeRevision: storage.runDetail(runId).run.scopeRevision }
  }

  describe('M7 discovery: HTML form/control/link extraction', () => {
    test('records link query parameters, form enctype, and standalone controls', () => {
      const html = `<!doctype html><html><body>
      <a href="/greet?name=guest&lang=en">Greeting</a>
      <a href="/assets/app.css">asset</a>
      <form method="POST" action="/account/search" enctype="multipart/form-data">
        <input type="hidden" name="_csrf" value="tok">
        <input type="text" name="q" value="invoices">
        <select name="scope"><option>all</option></select>
      </form>
      <section>
        <input id="display-name" name="display-name" type="text">
        <button id="continue" type="button">Continue</button>
      </section>
    </body></html>`
      const parsed = extractHtmlLinksAndScripts(html, 'https://app.fixture.test')
      assert.deepEqual(parsed.links, ['/greet?name=guest&lang=en'])
      assert.equal(parsed.forms.length, 1)
      assert.equal(parsed.forms[0].action, '/account/search')
      assert.equal(parsed.forms[0].method, 'POST')
      assert.equal(parsed.forms[0].enctype, 'multipart/form-data')
      assert.deepEqual(parsed.forms[0].inputs, ['_csrf', 'q', 'scope'])
      const names = parsed.inputs.map(i => i.name)
      assert.ok(names.includes('display-name'), 'standalone named control must be recorded')
      assert.ok(names.includes('q'), 'in-form controls must also appear in the control inventory')
      const display = parsed.inputs.find(i => i.name === 'display-name')
      assert.equal(display?.id, 'display-name')
      assert.equal(display?.type, 'text')
    })
  })

  describe('M7 discovery: JavaScript request-literal scanner', () => {
    const bundle = `
    async function search(term) {
      return fetch('/api/search', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ term: term }) })
    }
    async function postComment(text) {
      return fetch('/api/comments', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ body: text }) })
    }
    async function xmlLookup(n) {
      return fetch('/api/xml/lookup', { method: 'POST', headers: { 'Content-Type': 'application/xml' }, body: '<lookup><name>' + n + '</name></lookup>' })
    }
    axios.post('/api/reports', { title: title, filter: filter })
    const xhr = new XMLHttpRequest(); xhr.open('POST', '/api/xhr'); xhr.send(JSON.stringify({ alpha: 1, beta: 2 }))
    fetch('/api/items?page=2&limit=10')
  `
    test('derives HTTP methods and JSON/form/XML/query parameter names', () => {
      const specs = harvestJsRequestParams(bundle)
      const byPath = new Map(specs.map(s => [s.path, s]))
      assert.equal(byPath.get('/api/search')?.method, 'POST')
      assert.deepEqual(byPath.get('/api/search')?.params, [{ name: 'term', location: 'json' }])
      assert.deepEqual(byPath.get('/api/comments')?.params, [{ name: 'body', location: 'json' }])
      assert.equal(byPath.get('/api/xml/lookup')?.method, 'POST')
      assert.deepEqual(byPath.get('/api/xml/lookup')?.params, [{ name: 'name', location: 'xml' }])
      assert.deepEqual(byPath.get('/api/reports')?.params.map(p => p.name).sort(), ['filter', 'title'])
      assert.deepEqual(byPath.get('/api/xhr')?.params.map(p => p.name).sort(), ['alpha', 'beta'])
      assert.deepEqual(byPath.get('/api/items')?.params.map(p => p.name).sort(), ['limit', 'page'])
      for (const spec of specs) assert.ok(spec.path.startsWith('/'), 'only same-origin paths are emitted')
    })

    test('does not leak an XML content-type from a later call into unrelated requests', () => {
      const specs = harvestJsRequestParams(bundle)
      const jsonSpecs = specs.filter(s => s.path === '/api/search' || s.path === '/api/comments')
      for (const spec of jsonSpecs) {
        assert.ok(spec.params.every(p => p.location !== 'xml'), `${spec.path} must not inherit XML element params`)
      }
    })
  })

  describe('M7 discovery: OpenAPI parameter extraction', () => {
    test('extracts query/header params and JSON, XML and urlencoded body properties', t => {
      const { storage, runId, origin, scopeRevision } = makeRunStore(t)
      const doc = {
        openapi: '3.0.3',
        paths: {
          '/api/search': {
            post: {
              parameters: [
                { name: 'trace', in: 'header', schema: { type: 'string' } },
                { name: 'ref', in: 'query', schema: { type: 'string' } },
              ],
              requestBody: {
                content: {
                  'application/json': { schema: { properties: { term: { type: 'string' }, filter: { type: 'string' } } } },
                  'application/xml': { schema: { properties: { criteria: { type: 'string', xml: { name: 'query' } } } } },
                  'application/x-www-form-urlencoded': { schema: { properties: { page: { type: 'integer' } } } },
                },
              },
            },
          },
          '/api/legacy': {
            post: {
              parameters: [{ in: 'body', name: 'payload', schema: { properties: { title: { type: 'string' } } } }],
            },
          },
        },
      }
      const dynamicPaths = new Set<string>()
      const dynamicParams = new Set<string>()
      const res = parseOpenApiDoc(JSON.stringify(doc), origin, storage, runId, scopeRevision, dynamicPaths, dynamicParams)
      assert.equal(res.endpoints, 2)
      assert.ok(dynamicPaths.has('/api/search') && dynamicPaths.has('/api/legacy'))

      const endpoints = storage.listEndpoints(runId, { origin })
      const search = endpoints.find(e => e.pathTemplate === '/api/search' && e.method === 'POST')
      assert.ok(search)
      const params = storage.listEndpointParams(runId).filter(p => p.endpointId === search.id)
      const seen = params.map(p => `${p.name}@${p.location}`).sort()
      assert.deepEqual(seen, [
        'filter@json', 'page@form', 'query@xml', 'ref@query', 'term@json', 'trace@header',
      ].sort())
      const legacy = endpoints.find(e => e.pathTemplate === '/api/legacy')
      assert.ok(legacy)
      assert.ok(storage.listEndpointParams(runId).some(p => p.endpointId === legacy.id && p.name === 'title' && p.location === 'json'))
    })
  })

  describe('M7 discovery: XML shape inference', () => {
    test('learns element names from a parse-error hint and ignores wrapper tags', () => {
      const tags = extractXmlHintTags('<?xml version="1.0"?><error>expected &lt;lookup&gt;&lt;name&gt; element</error>')
      assert.equal(tags[tags.length - 1], 'name')
      assert.ok(!tags.includes('error'))
      assert.deepEqual(extractXmlHintTags('<error>missing parameter</error>'), [])
    })
  })
})

// Consolidated from tests/v4-m7-heldout2.test.ts.
describe('v4-m7 held-out2: route-map discovery and path normalization', () => {
  /**
   * M7 held-out climb (second stream): route-map discovery and request-path normalization.
   *
   * Covers the generic product additions:
   *  - SPA config/route-map expansion and JS router-table harvesting (endpoints + params)
   *  - case-preserving request path normalization (Next.js server actions)
   *  - nested JSON request-field extraction (dotted parameter names)
   *
   * The procedural spec-synthesis / patch-attribution cases were removed with the frozen
   * harness (`benchmark-specs*` / `benchmark-live`) in Benchmarks v2 Phase 1a.
   */

  describe('M7 held-out2: route-map discovery', () => {
    test('expands path-keyed method tables, operation arrays and route lists', () => {
      const doc = {
        api: {
          '/v1/orders': { get: { parameters: [{ name: 'status', in: 'query' }] }, post: { body: { sku: 'string' } } },
          '/v1/orders/{id}': { get: { parameters: [{ name: 'id', in: 'path' }] } },
        },
        routes: ['/dashboard', '/settings/profile'],
        endpoints: [
          { path: '/v1/reports/{id}/export', method: 'POST', params: ['format'] },
          { route: '/v1/whoami', verb: 'GET' },
        ],
      }
      const entries = harvestRouteMapDocument(doc)
      const keys = entries.map(e => `${e.method} ${e.path}`)
      assert.ok(keys.includes('GET /v1/orders'))
      assert.ok(keys.includes('POST /v1/orders'))
      assert.ok(keys.includes('GET /v1/orders/{id}'))
      assert.ok(keys.includes('GET /dashboard'))
      assert.ok(keys.includes('GET /settings/profile'))
      assert.ok(keys.includes('POST /v1/reports/{id}/export'))
      assert.ok(keys.includes('GET /v1/whoami'))

      const ordersGet = entries.find(e => e.method === 'GET' && e.path === '/v1/orders')
      assert.deepEqual(ordersGet?.params, [{ name: 'status', location: 'query' }])
      const ordersPost = entries.find(e => e.method === 'POST' && e.path === '/v1/orders')
      assert.deepEqual(ordersPost?.params, [{ name: 'sku', location: 'json' }])
      const detail = entries.find(e => e.path === '/v1/orders/{id}')
      assert.deepEqual(detail?.params, [{ name: 'id', location: 'path' }])
    })

    test('ignores non-route JSON and bounds output', () => {
      assert.deepEqual(harvestRouteMapDocument({ keys: [{ kty: 'RSA', kid: 'x' }], issuer: 'https://x' }), [])
      const big = { routes: Array.from({ length: 500 }, (_, i) => `/r/${i}`) }
      assert.ok(harvestRouteMapDocument(big, 50).length <= 50)
    })

    test('harvests client router tables and navigation literals from bundles', () => {
      const js = `
      const routes = {
        '/dashboard': { component: Dashboard },
        "/settings/:id": { component: Settings },
      }
      const next = [{ path: '/reports/:id', component: Report }]
      router.push('/admin/users')
      navigate("/onboarding")
      const notRoute = '/static/logo.svg'
    `
      const paths = harvestJsRouteTable(js)
      for (const p of ['/dashboard', '/settings/:id', '/reports/:id', '/admin/users', '/onboarding']) {
        assert.ok(paths.includes(p), `expected ${p} in ${paths.join(',')}`)
      }
    })

    test('extracts nested dotted JSON body parameters', () => {
      const specs = harvestJsRequestParams(`
      export function track(name) {
        return fetch('/api/analytics/query', { method: 'POST', body: JSON.stringify({ filter: { name }, page: 1 }) })
      }
    `)
      assert.equal(specs.length, 1)
      const names = specs[0].params.map(p => p.name)
      assert.ok(names.includes('filter.name'))
      assert.ok(names.includes('page'))
      assert.ok(!names.includes('name'), 'bare nested leaf should not be probed at top level')
    })

    test('preserves case for request paths but lowercases fingerprints', () => {
      assert.equal(normalizeEndpointTemplate('/_actions/updateOrgPlan', { preserveCase: true }), '/_actions/updateOrgPlan')
      assert.equal(normalizeEndpointTemplate('/_actions/updateOrgPlan'), '/_actions/updateorgplan')
    })
  })
})

// Consolidated from tests/v4-m7-spa.test.ts.
describe('v4-m7 SPA/API discovery', () => {
  /**
   * M7/v5-M2 SPA/API discovery stream: structural route-map/config artifact expansion, JS router
   * tables and module/manifest recursion, deep OpenAPI (YAML + `$ref`/composition + servers),
   * intercepted XHR request shapes, authenticated recon, and soft-404 calibration.
   *
   * Fixtures are synthetic; no benchmark challenge literals appear in engine-facing assertions.
   */

  function makeRunStore(t: TestContext): { storage: Store; runId: string; origin: string; scopeRevision: number } {
    const { storage } = makeStore(t, 'kovo-m7-spa-')
    const origin = 'https://spa.fixture.test'
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(), name: 'M7 SPA fixtures', environment: 'local-lab', seeds: [origin],
    } as unknown as Parameters<Store['createProject']>[0])
    const { id: runId } = storage.createRun({
      requestId: randomUUID(), projectId, goal: 'M7 SPA discovery unit fixtures', sourceMode: 'prepared',
      capabilityTier: 3, budgetUsd: 1, budgetRequests: 900, maxRpsPerOrigin: 10, workerConcurrency: 2, workerMaxTurns: 20,
    } as unknown as Parameters<Store['createRun']>[0])
    storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const assetIds = storage.runDetail(runId).run.candidates.map(c => c.id)
    storage.command({ requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0, assetIds, consent: true } as unknown as Parameters<Store['command']>[0])
    return { storage, runId, origin, scopeRevision: storage.runDetail(runId).run.scopeRevision }
  }

  const routeMapDoc = {
    apiPrefix: '/api/v3',
    idFormat: 'prefixed',
    routes: {
      me: { method: 'GET', path: '/api/v3/me' },
      listTickets: { method: 'GET', path: '/api/v3/tickets' },
      getTicket: { method: 'GET', path: '/api/v3/tickets/:ticketId' },
      ticketView: { method: 'GET', path: '/api/v3/tickets/:ticketId/view' },
      createTicket: { method: 'POST', path: '/api/v3/tickets' },
      ticketNoteCreate: { method: 'POST', path: '/api/v3/tickets/:ticketId/notes' },
      reportRender: { method: 'POST', path: '/api/v3/reports/render' },
    },
    params: {
      templateSrc: 'template',
      noteBody: 'note',
    },
  }

  describe('M7 SPA: route-map/config artifact expansion', () => {
    test('harvests keyed {method, path} config tables and logical parameter dictionaries', () => {
      const entries = harvestRouteMapDocument(routeMapDoc)
      const byPath = new Map(entries.map(entry => [`${entry.method} ${entry.path}`, entry]))
      assert.ok(byPath.has('GET /api/v3/tickets/:ticketId'))
      assert.equal(byPath.get('POST /api/v3/tickets/:ticketId/notes')?.key, 'ticketNoteCreate')
      const hints = harvestRouteMapParamHints(routeMapDoc)
      assert.equal(hints.paramMap.templateSrc, 'template')
      assert.ok(hints.paramHints.includes('note'))
    })

    test('expands a config artifact into endpoints with preserved named params and bindings', t => {
      const { storage, runId, origin, scopeRevision } = makeRunStore(t)
      const dynamicPaths = new Set<string>()
      const dynamicParams = new Set<string>()
      const bindings = new Map([['reportRender', [{ routeKey: 'reportRender', name: 'templateSrc', location: 'json' as const }]]])
      const res = parseRouteMapDoc(JSON.stringify(routeMapDoc), origin, storage, runId, scopeRevision, dynamicPaths, dynamicParams, { bindings })
      assert.equal(res.endpoints, 7)

      const endpoints = storage.listEndpoints(runId, { origin })
      const detail = endpoints.find(e => e.method === 'GET' && e.pathTemplate === '/api/v3/tickets/:ticketId')
      assert.ok(detail, 'named path parameter is preserved by normalizeDiscoveryTemplate')
      assert.ok(storage.listEndpointParams(runId).some(p => p.endpointId === detail.id && p.name === 'ticketId' && p.location === 'path'))

      const note = endpoints.find(e => e.method === 'POST' && e.pathTemplate === '/api/v3/tickets/:ticketId/notes')
      assert.ok(note)
      assert.ok(storage.listEndpointParams(runId).some(p => p.endpointId === note.id && p.name === 'note' && p.location === 'json'), 'logical->actual body hint linked by name token')

      const render = endpoints.find(e => e.method === 'POST' && e.pathTemplate === '/api/v3/reports/render')
      assert.ok(render)
      assert.ok(storage.listEndpointParams(runId).some(p => p.endpointId === render.id && p.name === 'template' && p.location === 'json'), 'bundle binding resolved through params map')

      // Re-expanding must dedupe against the store.
      parseRouteMapDoc(JSON.stringify(routeMapDoc), origin, storage, runId, scopeRevision, dynamicPaths, dynamicParams, { bindings })
      assert.equal(storage.listEndpoints(runId, { origin }).length, 7)
    })

    test('does not treat OpenAPI documents as generic route maps', t => {
      const { storage, runId, origin, scopeRevision } = makeRunStore(t)
      const res = parseRouteMapDoc(JSON.stringify({ openapi: '3.0.3', paths: { '/x': { get: {} } } }), origin, storage, runId, scopeRevision, new Set(), new Set())
      assert.deepEqual(res, { endpoints: 0, params: 0 })
    })

    test('harvests runtime parameter bindings from the bundle', () => {
      const bundle = `
      async function render() {
        const field = (config.params && config.params.templateSrc) || 'template'
        const body = {}
        body[field] = document.getElementById('layout').value
        await api('reportRender', {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
        })
      }
    `
      assert.deepEqual(harvestConfigParamBindings(bundle), [{ routeKey: 'reportRender', name: 'templateSrc', location: 'json' }])
    })
  })

  describe('M7 SPA: JS router tables, manifests and tRPC', () => {
    test('extracts router table path literals', () => {
      const code = `
      const routes = [
        { path: '/reports', component: ReportView },
        { path: '/api/tickets/:ticketId/notes', method: 'POST' },
      ]
      router.get('/api/tickets', list)
      router.push('/dashboard')
      fetch('/api/search?term=x')
    `
      const paths = harvestJsRouteTable(code)
      assert.ok(paths.includes('/reports'))
      assert.ok(paths.includes('/api/tickets/:ticketId/notes'))
      assert.ok(paths.includes('/api/tickets'))
      assert.ok(paths.includes('/dashboard'))
      const literals = harvestJsRequestParams(code)
      assert.deepEqual(literals.find(s => s.path === '/api/search')?.params, [{ name: 'term', location: 'query' }])
    })

    test('follows module imports, manifests and build chunk references', () => {
      const code = `
      import { loadConfig } from '/api.js'
      export { call } from './client.ts'
      import('/lazy/chunk.js')
      import 'https://cdn.example.invalid/lib.js'
      self.__BUILD_MANIFEST = { "/dashboard": ["static/pages/dashboard-abc.js"] }
    `
      assert.deepEqual(extractJsModuleImports(code), ['/api.js', './client.ts', '/lazy/chunk.js'])
      const assets = extractAssetReferences(code)
      assert.ok(assets.includes('static/pages/dashboard-abc.js') === false, 'relative chunk paths are resolved by the caller, not emitted bare')
      assert.ok(extractAssetReferences(`const m = { "/app.js": "/assets/app-123.js", "/app.css": "/assets/app.css" }`).includes('/assets/app-123.js'))
    })

    test('extracts tRPC procedure references', () => {
      const code = `
      const a = trpc.user.byId.useQuery({ id })
      const b = trpc['invoice']['list'].useMutation()
      fetch('/trpc/report.render?input=%7B%7D')
    `
      const procs = harvestTrpcProcedures(code).map(p => `${p.router}.${p.procedure}`).sort()
      assert.deepEqual(procs, ['invoice.list', 'report.render', 'user.byId'])
    })
  })

  describe('M7 SPA: discovery template normalization', () => {
    test('preserves named parameters and casing, normalizing only token shapes', () => {
      assert.equal(normalizeDiscoveryTemplate('/api/orgs/:orgId/invoices/:invoiceId'), '/api/orgs/:orgId/invoices/:invoiceId')
      assert.equal(normalizeDiscoveryTemplate('/api/getInvoice'), '/api/getInvoice')
      assert.equal(normalizeDiscoveryTemplate('/trpc/user.getById'), '/trpc/user.getById')
      assert.equal(normalizeDiscoveryTemplate('/api/items/[id]'), '/api/items/:id')
      assert.equal(normalizeDiscoveryTemplate('/api/items/{id}'), '/api/items/:id')
      assert.equal(normalizeDiscoveryTemplate('/api/items/<int:id>/view/'), '/api/items/:id/view')
    })
  })

  describe('M7 SPA: OpenAPI depth (YAML, $ref, composition, servers)', () => {
    test('resolves nested local $ref and prefixes the servers base path', t => {
      const { storage, runId, origin, scopeRevision } = makeRunStore(t)
      const yaml = `openapi: 3.0.3
servers:
  - url: https://api.example.test/v2
paths:
  /profiles/{profileId}:
    parameters:
      - $ref: "#/components/parameters/ProfileId"
    patch:
      requestBody:
        $ref: "#/components/requestBodies/ProfileBody"
components:
  parameters:
    ProfileId:
      name: profileId
      in: path
      schema:
        type: string
  requestBodies:
    ProfileBody:
      content:
        application/json:
          schema:
            $ref: "#/components/schemas/Profile"
  schemas:
    Profile:
      allOf:
        - properties:
            displayName:
              type: string
        - properties:
            address:
              $ref: "#/components/schemas/Address"
    Address:
      properties:
        city:
          type: string
`
      const res = parseOpenApiDoc(yaml, origin, storage, runId, scopeRevision, new Set(), new Set())
      assert.equal(res.endpoints, 1)
      const ep = storage.listEndpoints(runId, { origin })[0]
      assert.ok(ep)
      assert.equal(ep.pathTemplate, '/v2/profiles/{profileId}', 'servers base path is prefixed; {param} preserved')
      const params = storage.listEndpointParams(runId).map(p => `${p.name}@${p.location}`)
      for (const expected of ['profileId@path', 'displayName@json', 'address.city@json']) {
        assert.ok(params.includes(expected), `missing ${expected} in ${params.join(',')}`)
      }
    })

    test('extracts Swagger 2 body and formData parameters through definitions', t => {
      const { storage, runId, origin, scopeRevision } = makeRunStore(t)
      const doc = {
        swagger: '2.0',
        paths: {
          '/api/items': {
            post: {
              parameters: [
                { in: 'body', name: 'payload', schema: { $ref: '#/definitions/Item' } },
                { in: 'formData', name: 'attachment', type: 'file' },
              ],
            },
          },
        },
        definitions: { Item: { properties: { title: { type: 'string' }, price: { type: 'number' } } } },
      }
      parseOpenApiDoc(JSON.stringify(doc), origin, storage, runId, scopeRevision, new Set(), new Set())
      const ep = storage.listEndpoints(runId, { origin }).find(e => e.method === 'POST')
      assert.ok(ep)
      const params = storage.listEndpointParams(runId).filter(p => p.endpointId === ep.id).map(p => `${p.name}@${p.location}`)
      assert.ok(params.includes('title@json'))
      assert.ok(params.includes('price@json'))
      assert.ok(params.includes('attachment@form'))
    })

    test('parses YAML mappings/sequences without a YAML dependency', () => {
      const parsed = parseJsonOrYaml('a:\n  - b: 1\n    c: two\n  - plain\nd:\n  - "quoted # not a comment"\n')
      assert.deepEqual(parsed, { a: [{ b: 1, c: 'two' }, 'plain'], d: ['quoted # not a comment'] })
    })
  })

  describe('M7 SPA: JSON navigation, XHR shapes and soft-404 calibration', () => {
    test('infers XHR body and query parameters from an intercepted call', () => {
      const shape = inferXhrRequestShape({
        url: '/api/orders?page=2&sort=asc',
        method: 'POST',
        body: JSON.stringify({ sku: 'A-1', quantity: 2, address: { city: 'Oslo' } }),
        contentType: 'application/json',
      })
      assert.ok(shape)
      const names = shape.params.map(p => `${p.name}@${p.location}`).sort()
      assert.deepEqual(names, ['address.city@json', 'page@query', 'quantity@json', 'sku@json', 'sort@query'])
      const form = inferXhrRequestShape({ url: '/api/notes', method: 'POST', body: 'title=Hi&body=There' })
      assert.deepEqual(form?.params.map(p => p.name).sort(), ['body', 'title'])
    })

    test('collects HATEOAS links, record ids and response field names', () => {
      const body = JSON.stringify({
        items: [
          { ext_id: 'TK-7', subject: 'Printer', status: 'open', _links: { self: { href: '/api/tickets/TK-7' } } },
        ],
        next: '/api/tickets?page=2',
      })
      const links = extractJsonLinkTargets(body, 'https://spa.fixture.test')
      assert.ok(links.includes('/api/tickets/TK-7'))
      assert.ok(links.includes('/api/tickets?page=2'))
      assert.deepEqual(extractJsonRecordIds(body), ['TK-7'])
      const fields = extractJsonFieldNames(body)
      assert.ok(fields.includes('subject'))
      assert.ok(fields.includes('status'))
    })

    test('soft-404 calibration rejects structurally identical catch-all responses only', () => {
      const shell = '<html><body><div id="app">Loading…</div><script src="/app.js"></script></body></html>'
      const calibration = {
        statuses: [200, 200],
        mediaTypes: ['text/html', 'text/html'],
        lengths: [shell.length, shell.length],
        signatures: [bodyStructuralSignature(shell), bodyStructuralSignature(shell)],
      }
      assert.ok(isSoftNotFound(calibration, { status: 200, mediaType: 'text/html', body: shell }))
      assert.ok(!isSoftNotFound(calibration, { status: 200, mediaType: 'application/json', body: '{"items":[]}' }))
      assert.ok(!isSoftNotFound(calibration, { status: 404, mediaType: 'text/html', body: shell }))
    })

    test('crawlStateGraph records intercepted request bodies and query params', async t => {
      const { storage } = makeStore(t, 'kovo-m7-spa-crawl-')
      const { runId, run } = await setupApprovedRun(storage, { seeds: ['https://spa.fixture.test'], budgetRequests: 900 })
      const origin = 'https://spa.fixture.test'
      const xhr = {
        method: 'POST',
        url: `${origin}/api/orders?page=1`,
        origin,
        resourceType: 'fetch',
        status: 200,
        body: JSON.stringify({ sku: 'A-1', quantity: 2 }),
      }
      const browser = {
        visitPage: async () => ({
          origin,
          finalUrl: `${origin}/`,
          title: 'fixture',
          status: 200,
          domSnippet: '',
          links: [],
          forms: [],
          xhrRequests: [xhr],
          allRequests: [xhr],
          blockedOrigins: [],
          consoleMessages: [],
          postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false },
          cookieNames: [],
          localStorageKeys: [],
          sessionStorageKeys: [],
          canaryCheck: { token: null, triggered: false, detail: null },
          domSinkTraces: [],
          exchangeIds: [],
          exchanges: [],
          durationMs: 1,
        }),
      } as unknown as ScopedBrowser

      await crawlStateGraph({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        origin,
        maxPages: 3,
        maxDepth: 1,
        browser,
        grant: makeLabGrant(origin),
        signal: AbortSignal.timeout(10_000),
      })

      const ep = storage.listEndpoints(runId, { origin }).find(e => e.pathTemplate === '/api/orders')
      assert.ok(ep, 'intercepted fetch becomes an endpoint')
      assert.equal(ep.method, 'POST')
      const params = storage.listEndpointParams(runId).filter(p => p.endpointId === ep.id).map(p => `${p.name}@${p.location}`)
      assert.ok(params.includes('page@query'))
      assert.ok(params.includes('sku@json'))
      assert.ok(params.includes('quantity@json'))
    })
  })

  describe('M7 SPA: authenticated recon with config artifact expansion', () => {
    test('fetches config/route-map and API listings with the approved persona session', async t => {
      const SESSION = 'sid=m7-fixture-session'
      const shell = '<html><body><div id="app">Loading…</div><script type="module" src="/app.js"></script></body></html>'
      const authorized = (headers: Record<string, string | string[] | undefined>): boolean => {
        const cookie = headers.cookie
        const raw = Array.isArray(cookie) ? cookie.join('; ') : (cookie ?? '')
        return raw.includes('sid=m7-fixture-session')
      }
      const routes = {
        apiPrefix: '/api',
        routes: {
          me: { method: 'GET', path: '/api/me' },
          listTickets: { method: 'GET', path: '/api/tickets' },
          getTicket: { method: 'GET', path: '/api/tickets/:ticketId' },
          createTicket: { method: 'POST', path: '/api/tickets' },
          reportRender: { method: 'POST', path: '/api/reports/render' },
        },
        params: { templateSrc: 'template' },
      }
      // The entry bundle only imports the API client; the config fetch literal lives in /api.js.
      const appBundle = `
      import { loadConfig } from '/api.js'
      async function boot() { loadConfig(); await fetch('/api/me') }
      async function render() {
        const field = (config.params && config.params.templateSrc) || 'template'
        const body = {}
        body[field] = document.getElementById('layout').value
        await api('reportRender', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
      }
      function api(key, init) { return fetch('/api/' + key, init) }
    `
      const apiClient = `
      export async function loadConfig() {
        const res = await fetch('/app-config.json')
        return res.json()
      }
    `
      const fx = await startHttpFixture(t, (req, _body, res) => {
        const url = req.url ?? '/'
        if (url === '/') {
          res.setHeader('Content-Type', 'text/html')
          res.end(`${shell.replace('</body>', '<a href="/ghost-page">Ghost</a></body>')}`)
          return
        }
        if (url === '/app.js' || url === '/api.js') {
          res.setHeader('Content-Type', 'application/javascript')
          res.end(url === '/app.js' ? appBundle : apiClient)
          return
        }
        if (url === '/app-config.json' || url.startsWith('/api/')) {
          if (!authorized(req.headers)) {
            res.statusCode = 401
            res.setHeader('Content-Type', 'application/json')
            res.end('{"error":"auth_required"}')
            return
          }
          res.setHeader('Content-Type', 'application/json')
          if (url === '/app-config.json') { res.end(JSON.stringify(routes)); return }
          if (url === '/api/me') { res.end('{"authenticated":true}'); return }
          if (url === '/api/tickets') {
            res.end(JSON.stringify({ items: [{ ext_id: 'TK-1', subject: 'First ticket', status: 'open' }] }))
            return
          }
          if (url === '/api/tickets/TK-1') {
            res.end(JSON.stringify({ ext_id: 'TK-1', subject: 'First ticket', status: 'open' }))
            return
          }
          if (url === '/api/reports/render') { res.end('{"rendered":true}'); return }
          res.statusCode = 404
          res.end('{"error":"not_found"}')
          return
        }
        // SPA catch-all: unknown navigation routes render the same shell with HTTP 200.
        res.setHeader('Content-Type', 'text/html')
        res.end(shell)
      })

      const { storage } = makeStore(t, 'kovo-m7-spa-auth-')
      const setup = await setupApprovedRun(storage, {
        seeds: [fx.origin],
        budgetRequests: 900,
        personas: [{ handle: 'owner', roleLabel: 'owner', authKind: 'cookie', secret: SESSION }],
      })
      const grant: Grant = makeLabGrant(fx.origin, { tier: 3, personas: setup.personaMap })

      const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 3,
        origins: [fx.origin],
        budgetRequests: 900,
        personas: ['owner'],
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant,
        signal: AbortSignal.timeout(30_000),
      }))

      const configReq = fx.requests.find(r => r.url === '/app-config.json')
      assert.ok(configReq, 'config artifact was discovered from the imported API client and fetched')
      assert.ok(authorized(configReq.headers), 'config fetch carried the persona session cookie')
      assert.ok((result.authRequests ?? 0) > 0)
      assert.ok((result.routeMapEndpoints ?? 0) >= 5)

      const endpoints = storage.listEndpoints(setup.runId, { origin: fx.origin })
      const render = endpoints.find(e => e.method === 'POST' && e.pathTemplate === '/api/reports/render')
      assert.ok(render, 'route-map write route discovered')
      const renderParams = storage.listEndpointParams(setup.runId).filter(p => p.endpointId === render.id)
      assert.ok(renderParams.some(p => p.name === 'template' && p.location === 'json'), 'bundle binding attached the body field')

      const create = endpoints.find(e => e.method === 'POST' && e.pathTemplate === '/api/tickets')
      assert.ok(create)
      const createParams = storage.listEndpointParams(setup.runId).filter(p => p.endpointId === create.id)
      assert.ok(createParams.some(p => p.name === 'subject' && p.location === 'json'), 'observed listing fields seed sibling write params')

      const detailReq = fx.requests.find(r => r.url === '/api/tickets/TK-1')
      assert.ok(detailReq, 'collection ids were walked into the sibling detail route')
      assert.ok(authorized(detailReq.headers), 'detail walk stayed authenticated')

      assert.ok(!endpoints.some(e => e.pathTemplate === '/ghost-page'), 'soft-404 catch-all navigation route was rejected')
      assert.ok((result.soft404Rejected ?? 0) > 0)
    })
  })
})
