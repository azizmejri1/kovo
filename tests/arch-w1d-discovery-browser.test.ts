/**
 * W1-D discovery SPI + browser port: GraphView, ScopedHttpClient, BrowserPort, the moved
 * route-template / passive-dns primitives, and shim/ledger parity for all six W1-D moves.
 * Hermetic: no network, no DNS, no Chromium launch.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import type { BrowserHandle, BrowserScope, OpenedBrowser } from '../src/server/boundary/browser/port.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { RequestBroker } from '../src/server/broker.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { normalizeRouteTemplate as legacyNormalizeRouteTemplate } from '../src/server/route-template.ts'
import { createGraphView } from '../src/server/discovery/graph/view.ts'
import type { ProgramGraph, ProgramRoute } from '../src/server/discovery/graph/program-graph.ts'
import { createScopedHttpClient } from '../src/server/discovery/surface/http.ts'
import type { DiscoveryExchange, DiscoveryRequest } from '../src/server/discovery/spi.ts'
import { parseDnsInventory } from '../src/shared/passive-dns.ts'
import { parseDnsInventory as legacyParseDnsInventory } from '../src/passive-dns.ts'
import { loadRepoMoveLedger, validateLedgerEntries } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'https://app.fixture.test'

// ---------------------------------------------------------------------------------------------
// GraphView
// ---------------------------------------------------------------------------------------------

function route(id: string, method: string, path: string, file: string, line: number, extra: Partial<ProgramRoute> = {}): ProgramRoute {
  return {
    id, framework: 'express', method, path, file, line, handler: `${id}Handler`,
    input: { params: [], query: [], body: [], schemas: [] },
    middleware: [], guards: [], mountedFrom: [], extraction: 'ast', ...extra,
  }
}

function fixtureGraph(): ProgramGraph {
  const routes = [
    route('r_order', 'GET', '/api/orders/:orderId', 'src/routes/orders.ts', 10, { handlerFile: 'src/controllers/orders.ts', handlerLine: 40 }),
    route('r_order_del', 'DELETE', '/api/orders/:orderId', 'src/routes/orders.ts', 12),
    route('r_users', 'GET', '/users', 'src/routes/users.ts', 5),
  ]
  return {
    filesScanned: 4, frameworks: ['express'], routes, globalMiddleware: [], warnings: [],
    nodes: [
      ...routes.map(r => ({ id: r.id, kind: 'route' as const, symbol: r.handler, file: r.file, line: r.line, guards: [], calls: [] })),
      { id: 'fn_get', kind: 'function', symbol: 'getOrder', file: 'src/controllers/orders.ts', line: 40, endLine: 60, guards: [], calls: [] },
      { id: 'sink_db', kind: 'sink', symbol: 'db.query', file: 'src/controllers/orders.ts', line: 55, sinkKind: 'db_query', guards: [], calls: [] },
      { id: 'sink_tpl', kind: 'sink', symbol: 'render', file: 'src/controllers/orders.ts', line: 58, sinkKind: 'template', guards: [], calls: [] },
      { id: 'sink_del', kind: 'sink', symbol: 'db.delete', file: 'src/routes/orders.ts', line: 13, sinkKind: 'db_query', guards: [], calls: [] },
    ],
    edges: [
      { fromId: 'r_order', toId: 'fn_get', file: 'src/routes/orders.ts', line: 10, kind: 'route_handler' },
      { fromId: 'fn_get', toId: 'sink_tpl', file: 'src/controllers/orders.ts', line: 58, kind: 'sink' },
      { fromId: 'fn_get', toId: 'sink_db', file: 'src/controllers/orders.ts', line: 55, kind: 'sink' },
      { fromId: 'r_order_del', toId: 'sink_del', file: 'src/routes/orders.ts', line: 13, kind: 'sink' },
    ],
  }
}

test('GraphView.routeSinks matches concrete and parameterized templates deterministically', () => {
  const view = createGraphView(fixtureGraph())
  const concrete = view.routeSinks('/api/orders/123')
  assert.deepEqual(concrete.map(p => `${p.routeId}->${p.sinkId}`), ['r_order->sink_db', 'r_order->sink_tpl', 'r_order_del->sink_del'])
  assert.deepEqual(view.routeSinks('/api/orders/{id}').map(p => p.sinkId), concrete.map(p => p.sinkId))
  assert.deepEqual(view.routeSinks('https://app.fixture.test/api/orders/9?x=1').map(p => p.sinkId), concrete.map(p => p.sinkId))
  assert.deepEqual(view.routeSinks('GET /api/orders/7').map(p => p.sinkId), ['sink_db', 'sink_tpl'])
  assert.deepEqual(view.routeSinks('delete /api/orders/:id').map(p => p.sinkId), ['sink_del'])
  assert.deepEqual(view.routeSinks('/users'), [])
  assert.deepEqual(view.routeSinks('/nope'), [])
  assert.ok(Object.isFrozen(concrete))
  assert.equal(concrete[0]!.chain.at(-1)!.line, 55)
})

test('GraphView.routeFor resolves declarations, enclosing handlers, and normalized paths', () => {
  const view = createGraphView(fixtureGraph())
  assert.equal(view.routeFor('src/routes/orders.ts', 10)?.id, 'r_order')
  assert.equal(view.routeFor('src/routes/orders.ts', 12)?.id, 'r_order_del')
  assert.equal(view.routeFor('./src/controllers/orders.ts', 40)?.id, 'r_order', 'handler declaration line')
  assert.equal(view.routeFor('src\\controllers\\orders.ts', 50)?.id, 'r_order', 'line inside the enclosing handler span')
  assert.equal(view.routeFor('/abs/checkout/src/controllers/orders.ts', 55)?.id, 'r_order', 'unique suffix match')
  assert.equal(view.routeFor('src/routes/users.ts', 7)?.id, 'r_users', 'nearest preceding route fallback')
  assert.equal(view.routeFor('src/unknown.ts', 10), null)
  assert.equal(view.routeFor('src/routes/users.ts', 2), null, 'no route before the first declaration')
  assert.equal(view.routeFor('src/routes/orders.ts', 0), null)
  assert.equal(view.routeFor('src/routes/orders.ts', 1.5), null)
})

test('GraphView exposes the same graph read-only and is itself frozen', () => {
  const graph = fixtureGraph()
  const view = createGraphView(graph)
  assert.equal(view.graph, graph)
  assert.deepEqual(view.graph, fixtureGraph())
  assert.ok(Object.isFrozen(view))
})

// ---------------------------------------------------------------------------------------------
// ScopedHttpClient
// ---------------------------------------------------------------------------------------------

function recordingSend(status = 200, body = 'ok') {
  const sent: DiscoveryRequest[] = []
  const send = async (req: DiscoveryRequest): Promise<DiscoveryExchange> => {
    sent.push(req)
    return { request: req, status, headers: { 'content-type': 'text/html' }, body }
  }
  return { sent, send }
}

test('ScopedHttpClient skips out-of-scope requests without sending or spending budget', async () => {
  const { sent, send } = recordingSend()
  const http = createScopedHttpClient({ send, scope: { allowedOrigins: [ORIGIN] }, maxRequests: 1 })
  assert.deepEqual(await http.request({ origin: 'https://evil.fixture.test', method: 'GET', path: '/' }), { skipped: 'scope' })
  assert.deepEqual(await http.request({ origin: ORIGIN, method: 'GET', path: 'https://evil.fixture.test/x' }), { skipped: 'scope' })
  assert.deepEqual(await http.request({ origin: ORIGIN, method: 'GET', path: '//evil.fixture.test/x' }), { skipped: 'scope' })
  assert.deepEqual(await http.request({ origin: ORIGIN, method: 'GET', path: 'relative' }), { skipped: 'scope' })
  assert.deepEqual(await http.request({ origin: 'not a url', method: 'GET', path: '/' }), { skipped: 'scope' })
  assert.deepEqual(await http.request({ origin: ORIGIN, method: 'G E T', path: '/' }), { skipped: 'scope' })
  assert.equal(sent.length, 0)
  const ok = await http.request({ origin: 'HTTPS://APP.fixture.test:443', method: 'get', path: '/a' })
  assert.ok('status' in ok)
  assert.deepEqual(sent.map(r => `${r.method} ${r.origin}${r.path}`), [`GET ${ORIGIN}/a`])

  const policy = createScopedHttpClient({ send, scope: { isInScope: (o, p) => o === ORIGIN && !p.startsWith('/admin') }, maxRequests: 5 })
  assert.deepEqual(await policy.request({ origin: ORIGIN, method: 'GET', path: '/admin/x' }), { skipped: 'scope' })
})

test('ScopedHttpClient dedupes on (origin, method, route template) and honors allowDuplicate', async () => {
  const { sent, send } = recordingSend()
  const http = createScopedHttpClient({ send, scope: { allowedOrigins: [ORIGIN] }, maxRequests: 10 })
  assert.ok('status' in await http.request({ origin: ORIGIN, method: 'GET', path: '/users/1' }))
  assert.deepEqual(await http.request({ origin: ORIGIN, method: 'get', path: '/users/2' }), { skipped: 'duplicate' })
  assert.deepEqual(await http.request({ origin: `${ORIGIN}/`, method: 'GET', path: '/users/3?page=2' }), { skipped: 'duplicate' })
  assert.ok('status' in await http.request({ origin: ORIGIN, method: 'POST', path: '/users/2' }), 'different method is a new key')
  assert.ok('status' in await http.request({ origin: ORIGIN, method: 'GET', path: '/users/2', allowDuplicate: true }))
  assert.equal(sent.length, 3)
})

test('ScopedHttpClient enforces the request budget without sending', async () => {
  const { sent, send } = recordingSend()
  const http = createScopedHttpClient({ send, scope: { allowedOrigins: [ORIGIN] }, maxRequests: 2 })
  assert.ok('status' in await http.request({ origin: ORIGIN, method: 'GET', path: '/a' }))
  assert.ok('status' in await http.request({ origin: ORIGIN, method: 'GET', path: '/b' }))
  assert.deepEqual(await http.request({ origin: ORIGIN, method: 'GET', path: '/c' }), { skipped: 'budget' })
  assert.deepEqual(await http.request({ origin: ORIGIN, method: 'GET', path: '/a' }), { skipped: 'duplicate' }, 'dedupe precedes budget')
  assert.equal(sent.length, 2)
  const none = createScopedHttpClient({ send, scope: { allowedOrigins: [ORIGIN] }, maxRequests: 0 })
  assert.deepEqual(await none.request({ origin: ORIGIN, method: 'GET', path: '/z' }), { skipped: 'budget' })
  assert.throws(() => createScopedHttpClient({ send, scope: { allowedOrigins: [ORIGIN] }, maxRequests: Number.POSITIVE_INFINITY }), TypeError)
  assert.throws(() => createScopedHttpClient({ send, scope: { allowedOrigins: ['ftp://x.test'] }, maxRequests: 1 }), TypeError)
})

test('ScopedHttpClient tags soft-404s and delegates successful exchanges', async () => {
  const { send } = recordingSend(200, 'Page not found')
  const http = createScopedHttpClient({
    send, scope: { allowedOrigins: [ORIGIN] }, maxRequests: 5,
    isSoft404: ex => ex.status === 200 && ex.body.includes('not found'),
  })
  const res = await http.request({ origin: ORIGIN, method: 'GET', path: '/missing', providerId: 'p1' })
  assert.ok('status' in res)
  assert.equal(res.soft404, true)
  assert.equal(res.request.providerId, 'p1')
  const plain = createScopedHttpClient({ send, scope: { allowedOrigins: [ORIGIN] }, maxRequests: 5 })
  const raw = await plain.request({ origin: ORIGIN, method: 'GET', path: '/missing' })
  assert.ok('status' in raw)
  assert.equal(raw.soft404, undefined)
})

test('ScopedHttpClient rejects with the abort reason and never sends once aborted', async () => {
  const { sent, send } = recordingSend()
  const controller = new AbortController()
  const http = createScopedHttpClient({ send, scope: { allowedOrigins: [ORIGIN] }, maxRequests: 5, signal: controller.signal })
  controller.abort(new Error('run cancelled'))
  await assert.rejects(http.request({ origin: ORIGIN, method: 'GET', path: '/a' }), /run cancelled/)
  assert.equal(sent.length, 0)

  const late = new AbortController()
  const slow = createScopedHttpClient({
    send: async req => {
      late.abort(new Error('aborted mid-flight'))
      return { request: req, status: 200, headers: {}, body: '' }
    },
    scope: { allowedOrigins: [ORIGIN] }, maxRequests: 5, signal: late.signal,
  })
  await assert.rejects(slow.request({ origin: ORIGIN, method: 'GET', path: '/b' }), /aborted mid-flight/)
})

// ---------------------------------------------------------------------------------------------
// BrowserPort
// ---------------------------------------------------------------------------------------------

const SCOPE: BrowserScope = { allowedOrigins: [ORIGIN], scopePolicy: undefined, runId: 'run-1' }

function mockFactory() {
  const state = { opened: 0, closed: 0, scopes: [] as BrowserScope[] }
  const openBrowser = async (scope: BrowserScope): Promise<OpenedBrowser> => {
    state.opened += 1
    state.scopes.push(scope)
    return { browser: {} as BrowserHandle, close: async () => { state.closed += 1 } }
  }
  return { state, openBrowser }
}

test('BrowserPort leases a scoped browser with idempotent close and async dispose', async () => {
  const { state, openBrowser } = mockFactory()
  const port = createBrowserPort({ openBrowser })
  const lease = await port.open(SCOPE)
  assert.equal(state.opened, 1)
  assert.deepEqual(lease.scope, SCOPE)
  assert.ok(Object.isFrozen(lease.scope) && Object.isFrozen(lease.scope.allowedOrigins))
  assert.equal(lease.closed, false)
  assert.equal(lease.signal.aborted, false)
  await Promise.all([lease.close(), lease.close()])
  await lease.close()
  assert.equal(state.closed, 1)
  assert.equal(lease.closed, true)
  assert.equal(lease.signal.aborted, true)

  const disposable = await port.open(SCOPE)
  await disposable[Symbol.asyncDispose]()
  await disposable.close()
  assert.equal(state.closed, 2)
})

test('BrowserPort closes the lease when the open signal aborts', async () => {
  const { state, openBrowser } = mockFactory()
  const port = createBrowserPort({ openBrowser })
  const controller = new AbortController()
  const lease = await port.open(SCOPE, controller.signal)
  controller.abort(new Error('run stopped'))
  await lease.close()
  assert.equal(state.closed, 1)
  assert.equal(lease.signal.aborted, true)
  assert.match(String((lease.signal.reason as Error).message), /run stopped/)
})

test('BrowserPort rejects pre-aborted signals and invalid scopes without opening a browser', async () => {
  const { state, openBrowser } = mockFactory()
  const port = createBrowserPort({ openBrowser })
  const controller = new AbortController()
  controller.abort(new Error('already gone'))
  await assert.rejects(port.open(SCOPE, controller.signal), /already gone/)
  await assert.rejects(port.open({ allowedOrigins: [], scopePolicy: undefined }), TypeError)
  await assert.rejects(port.open({ allowedOrigins: [`${ORIGIN}/path`], scopePolicy: undefined }), TypeError)
  await assert.rejects(port.open({ allowedOrigins: ['file:///etc'], scopePolicy: undefined }), TypeError)
  await assert.rejects(port.open({ allowedOrigins: [ORIGIN] } as unknown as BrowserScope), /scopePolicy must be set explicitly/)
  assert.equal(state.opened, 0)
})

test('BrowserPort closes a browser opened while the signal aborted', async () => {
  let closed = 0
  const controller = new AbortController()
  const port = createBrowserPort({
    openBrowser: async () => {
      controller.abort(new Error('aborted during open'))
      return { browser: {} as BrowserHandle, close: async () => { closed += 1 } }
    },
  })
  await assert.rejects(port.open(SCOPE, controller.signal), /aborted during open/)
  assert.equal(closed, 1)
})

test('BrowserPort default factory wraps ScopedBrowser without launching Chromium', async () => {
  assert.throws(() => createBrowserPort({ broker: undefined as unknown as RequestBroker }), /broker is required/)
  const port = createBrowserPort({ broker: {} as RequestBroker, browserOptions: { launchBrowser: async () => { throw new Error('must not launch') } } })
  const lease = await port.open(SCOPE)
  assert.ok(lease.browser instanceof ScopedBrowser)
  await lease.close()
})

// ---------------------------------------------------------------------------------------------
// Moved primitives + shim / ledger parity
// ---------------------------------------------------------------------------------------------

test('route-template normalization is identical through the canonical path and the legacy shim', () => {
  assert.equal(normalizeRouteTemplate, legacyNormalizeRouteTemplate)
  assert.equal(normalizeRouteTemplate('/api/orders/123'), '/api/orders/:id')
  assert.equal(normalizeRouteTemplate('/api/orders/{orderId}/items'), '/api/orders/:id/items')
  assert.equal(normalizeRouteTemplate('https://x.test/a//b/?q=1'), '/a/b')
})

test('passive-dns parsing is identical through src/shared and the legacy shim', () => {
  assert.equal(parseDnsInventory, legacyParseDnsInventory)
  const doc = ['$ORIGIN example.com.', 'www 300 IN A 192.0.2.1', 'api IN CNAME edge.cdn.test.', 'mail IN MX 10 mx.example.com.'].join('\n')
  const parsed = parseDnsInventory('example.com', doc)
  assert.equal(parsed.zone, 'example.com')
  assert.deepEqual(parsed.candidates.map(c => [c.origin, c.thirdParty]), [['https://api.example.com', true], ['https://www.example.com', false]])
})

const W1D_MOVES = [
  ['src/server/program-graph.ts', 'src/server/discovery/graph/program-graph.ts'],
  ['src/server/world-graph.ts', 'src/server/discovery/graph/world-graph.ts'],
  ['src/server/subdomain-discovery.ts', 'src/server/discovery/surface/subdomain-discovery.ts'],
  ['src/server/scoped-browser.ts', 'src/server/boundary/browser/scoped-browser.ts'],
  ['src/server/route-template.ts', 'src/server/core/url/route-template.ts'],
  ['src/passive-dns.ts', 'src/shared/passive-dns.ts'],
] as const

test('every W1-D shim re-exports exactly the runtime surface of its target', async () => {
  for (const [from, to] of W1D_MOVES) {
    const legacy = await import(`../${from}`) as Record<string, unknown>
    const canonical = await import(`../${to}`) as Record<string, unknown>
    assert.deepEqual(Object.keys(legacy).sort(), Object.keys(canonical).sort(), `${from} export names`)
    for (const name of Object.keys(canonical)) assert.equal(legacy[name], canonical[name], `${from}::${name} identity`)
  }
})

test('scripts/path-moves.json records all W1-D moves and validates against the tree', () => {
  const ledger = loadRepoMoveLedger(REPO_ROOT)
  for (const [from, to] of W1D_MOVES) {
    const entry = ledger.moves.find(m => m.from === from)
    assert.ok(entry, `ledger entry for ${from}`)
    assert.equal(entry.to, to)
    assert.equal(entry.kind, 'move')
    assert.equal(entry.wave, 'W1')
    assert.equal(entry.shimExpiresWave, 'W4-D')
    assert.match(entry.astFingerprint ?? '', /^[0-9a-f]{64}$/)
  }
  const result = validateLedgerEntries(REPO_ROOT, ledger)
  assert.deepEqual(result.errors, [])
  assert.equal(result.ok, true)
})
