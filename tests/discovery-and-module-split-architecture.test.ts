/**
 * Discovery and module-split architecture suite.
 *
 * Consolidates former per-ticket architecture files covering the discovery SPI + browser port, the
 * discovery engine providers/detectors, the lab-runner / github-connector module split, and the
 * verify-rpc decomposition (LOC ceilings, acyclic verify module graph, export parity). Each former file
 * lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, posix, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  isPureReexportShim,
  loadRepoMoveLedger,
  parseMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import type { BrowserHandle, BrowserScope, OpenedBrowser } from '../src/server/boundary/browser/port.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { DETECTORS, planDetectorHypotheses } from '../src/server/discovery/detectors/index.ts'
import type { ProgramGraph, ProgramRoute } from '../src/server/discovery/graph/program-graph.ts'
import { createGraphView } from '../src/server/discovery/graph/view.ts'
import { createDiscoveryEnv, DiscoveryArtifactParserUnavailableError } from '../src/server/discovery/providers/env.ts'
import {
  DISCOVERY_PROVIDERS,
  mergeSurfaceDeltas,
  runDiscoveryProviders,
  runPhase0DiscoverySpi,
} from '../src/server/discovery/providers/index.ts'
import type {
  DiscoveredParamCandidate,
  DiscoveryEnv,
  DiscoveryExchange,
  DiscoveryProvider,
  DiscoveryRequest,
  DiscoveryTarget,
  EndpointObservation,
  SurfaceDelta,
  SurfaceView,
} from '../src/server/discovery/spi.ts'
import { createScopedHttpClient } from '../src/server/discovery/surface/http.ts'
import * as githubAuth from '../src/server/github-auth.ts'
import * as labProxy from '../src/server/lab-proxy.ts'
import * as labRunner from '../src/server/lab-runner.ts'
import type { DockerRunner, LabContainerStore } from '../src/server/lab-runner.ts'
import * as labTelemetry from '../src/server/lab-telemetry.ts'
import type { DifferentialResult } from '../src/server/probes/context.ts'
import { ownedProbeClasses } from '../src/server/probes/registry.ts'
import * as githubConnector from '../src/server/remediation/github-connector.ts'
import * as githubRepoSync from '../src/server/remediation/github-repo-sync.ts'
import type { Store } from '../src/server/store.ts'
import * as verifyClaims from '../src/server/verify-claims.ts'
import * as verifyProveHandlers from '../src/server/verify-prove-handlers.ts'
import * as verifyRpc from '../src/server/verify/rpc/verify-rpc.ts'
import * as verifyRunner from '../src/server/verify/script/verify-runner.ts'
import { parseDnsInventory } from '../src/shared/passive-dns.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/arch-w1d-discovery-browser.test.ts.
describe('discovery SPI and browser port', () => {
  /**
   * W1-D discovery SPI + browser port: GraphView, ScopedHttpClient, BrowserPort, the moved
   * route-template / passive-dns primitives, and shim/ledger parity for all six W1-D moves.
   * Hermetic: no network, no DNS, no Chromium launch.
   */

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
  // Moved primitives + W4-D shim retirement / ledger parity
  // ---------------------------------------------------------------------------------------------

  test('route-template normalization through the canonical core/url path', () => {
    assert.equal(normalizeRouteTemplate('/api/orders/123'), '/api/orders/:id')
    assert.equal(normalizeRouteTemplate('/api/orders/{orderId}/items'), '/api/orders/:id/items')
    assert.equal(normalizeRouteTemplate('https://x.test/a//b/?q=1'), '/a/b')
  })

  test('passive-dns parsing through the canonical src/shared path', () => {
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

  test('every W1-D shim is retired (W4-D) and its canonical target carries the runtime surface', async () => {
    for (const [from, to] of W1D_MOVES) {
      assert.equal(existsSync(resolve(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
      const canonical = await import(`../${to}`) as Record<string, unknown>
      assert.ok(Object.keys(canonical).length > 0, `${to} must export its runtime surface`)
    }
  })

  test('scripts/path-moves.json records all W1-D moves with fingerprints', () => {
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
    // The full validateLedgerEntries(REPO_ROOT, ledger) pass is asserted (strict superset, W5 mode) by tests/arch-w4d-closeout.test.ts.
  })
})

// Consolidated from tests/arch-w2b-discovery-engine.test.ts.
describe('discovery engine providers and detectors', () => {
  /**
   * W2-B discovery engine: `DISCOVERY_PROVIDERS` + `mergeSurfaceDeltas`, the declarative `DETECTORS`
   * table, `createDiscoveryEnv` wiring of the W1-D SPI factories (`createGraphView`,
   * `createScopedHttpClient`, `createBrowserPort`), the Phase-0 SPI pass, and shim/ledger parity
   * for the W2-B moves. Hermetic: fake broker/browser ports, no network, no DNS, no Chromium.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const ORIGIN = 'https://app.fixture.test'
  const OTHER = 'https://api.fixture.test'

  // ---------------------------------------------------------------------------------------------
  // Fixtures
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
      route('r_search', 'GET', '/api/search', 'src/routes/search.ts', 4, { input: { params: [], query: ['term'], body: [], schemas: [] } }),
      route('r_order', 'GET', '/api/orders/:orderId', 'src/routes/orders.ts', 10, { handlerFile: 'src/controllers/orders.ts', handlerLine: 40, input: { params: ['orderId'], query: [], body: [], schemas: [] } }),
      route('r_order_upd', 'PATCH', '/api/orders/:orderId', 'src/routes/orders.ts', 12, { extraction: 'regex', input: { params: ['orderId'], query: [], body: ['note'], schemas: [] } }),
    ]
    return {
      filesScanned: 3, frameworks: ['express'], routes, globalMiddleware: [], warnings: [],
      nodes: [
        ...routes.map(r => ({ id: r.id, kind: 'route' as const, symbol: r.handler, file: r.file, line: r.line, guards: [], calls: [] })),
        { id: 'fn_search', kind: 'function', symbol: 'search', file: 'src/controllers/search.ts', line: 7, endLine: 20, guards: [], calls: [] },
        { id: 'sink_search_db', kind: 'sink', symbol: 'db.query', file: 'src/controllers/search.ts', line: 15, sinkKind: 'db_query', guards: [], calls: [] },
        { id: 'sink_order_db', kind: 'sink', symbol: 'db.query', file: 'src/controllers/orders.ts', line: 55, sinkKind: 'db_query', guards: [], calls: [] },
      ],
      edges: [
        { fromId: 'r_search', toId: 'fn_search', file: 'src/routes/search.ts', line: 4, kind: 'route_handler' },
        { fromId: 'fn_search', toId: 'sink_search_db', file: 'src/controllers/search.ts', line: 15, kind: 'sink' },
        { fromId: 'r_order', toId: 'sink_order_db', file: 'src/controllers/orders.ts', line: 55, kind: 'sink' },
      ],
    }
  }

  function endpoint(method: string, routeTemplate: string, extra: Partial<EndpointObservation> = {}): EndpointObservation {
    return { origin: ORIGIN, method, path: routeTemplate, routeTemplate, source: 'fixture', ...extra }
  }

  function param(method: string, routeTemplate: string, name: string, location: DiscoveredParamCandidate['location'], confidence = 0.8): DiscoveredParamCandidate {
    return { origin: ORIGIN, method, routeTemplate, name, location, source: 'fixture', confidence }
  }

  function delta(providerId: string, extra: Partial<SurfaceDelta> = {}): SurfaceDelta {
    return { providerId, endpoints: [], params: [], schemas: [], origins: [], graphPatch: null, truncations: [], ...extra }
  }

  interface FakeBroker { broker: RequestBroker; calls: BrokerHttpRequest[] }

  function fakeBroker(): FakeBroker {
    const calls: BrokerHttpRequest[] = []
    const broker = {
      async executeHttp(req: BrokerHttpRequest): Promise<BrokerExchangeResult> {
        calls.push(req)
        return { status: 200, respHeaders: { 'content-type': 'text/plain' }, body: 'ok', bodyTruncated: false } as unknown as BrokerExchangeResult
      },
    } as unknown as RequestBroker
    return { broker, calls }
  }

  function grantFor(...readable: string[]): Grant {
    return { canRead: (origin: string) => readable.includes(origin) } as unknown as Grant
  }

  function fakeBrowser(): { browser: BrowserHandle; closed: () => boolean } {
    let closed = false
    const browser = {
      visitPage: async () => { throw new Error('not driven in this test') },
      visitPages: async () => [],
      runBrowserSession: async () => { throw new Error('not driven in this test') },
      close: async () => { closed = true },
    } as unknown as BrowserHandle
    return { browser, closed: () => closed }
  }

  function envWith(graph: ProgramGraph, extra: Partial<DiscoveryEnv> = {}): DiscoveryEnv {
    const { broker } = fakeBroker()
    return { ...createDiscoveryEnv({ broker, grant: grantFor(ORIGIN), origins: [ORIGIN], maxRequests: 0, signal: new AbortController().signal, graph }), ...extra }
  }

  // ---------------------------------------------------------------------------------------------
  // DISCOVERY_PROVIDERS + mergeSurfaceDeltas
  // ---------------------------------------------------------------------------------------------

  test('DISCOVERY_PROVIDERS is a frozen registry of uniquely-identified SPI providers', () => {
    assert.ok(Object.isFrozen(DISCOVERY_PROVIDERS))
    assert.ok(DISCOVERY_PROVIDERS.length >= 1)
    const ids = DISCOVERY_PROVIDERS.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'provider ids are unique')
    assert.ok(ids.includes('program-graph'))
    for (const provider of DISCOVERY_PROVIDERS) {
      assert.ok(['static', 'passive', 'active', 'crawl'].includes(provider.stage), provider.id)
      for (const req of provider.requires) assert.ok(['repo', 'browser', 'personas'].includes(req), `${provider.id} requires ${req}`)
      assert.equal(typeof provider.discover, 'function')
    }
  })

  test('mergeSurfaceDeltas dedupes endpoints/params/schemas/origins deterministically', () => {
    const merged = mergeSurfaceDeltas([
      delta('a', {
        endpoints: [endpoint('GET', '/api/items/:id'), endpoint('POST', '/api/items')],
        params: [param('GET', '/api/search', 'term', 'query', 0.4)],
        schemas: [{ kind: 'openapi', origin: ORIGIN, path: '/openapi.json' }],
        origins: ['https://APP.fixture.test/ignored-path', 'not a url'],
        truncations: [{ providerId: 'a', budget: 'maxRequests', limit: 1, dropped: 2 }],
      }),
      delta('b', {
        endpoints: [endpoint('get', '/api/items/:id', { status: 200, soft404: false, code: { file: 'src/a.ts', line: 3 } })],
        params: [param('GET', '/api/search', 'term', 'query', 0.9), param('GET', '/api/search', 'term', 'json', 0.1)],
        schemas: [{ kind: 'openapi', origin: ORIGIN, path: '/openapi.json' }],
        origins: [OTHER],
        graphPatch: { routes: [], nodes: [], edges: [], warnings: ['w1'] },
        truncations: [{ providerId: 'b', budget: 'maxPages', limit: 3, dropped: 1 }],
      }),
    ])
    assert.equal(merged.providerId, 'a+b')
    assert.deepEqual(merged.endpoints.map(e => `${e.method} ${e.routeTemplate}`), ['GET /api/items/:id', 'POST /api/items'])
    const item = merged.endpoints.find(e => e.method === 'GET')!
    assert.equal(item.source, 'fixture', 'first observation wins')
    assert.equal(item.status, 200, 'later observation fills a missing optional field')
    assert.deepEqual(item.code, { file: 'src/a.ts', line: 3 })
    assert.equal(merged.params.length, 2)
    assert.equal(merged.params.find(p => p.location === 'query')!.confidence, 0.9, 'highest confidence kept')
    assert.equal(merged.schemas.length, 1)
    assert.deepEqual(merged.origins, [OTHER, ORIGIN])
    assert.deepEqual(merged.truncations.map(t => t.providerId), ['a', 'b'])
    assert.deepEqual(merged.graphPatch?.warnings, ['w1'])
    assert.equal(mergeSurfaceDeltas([delta('x')]).graphPatch, null)
  })

  test('runDiscoveryProviders orders by stage, skips unmet requirements, and reports failures', async () => {
    const order: string[] = []
    const mk = (id: string, stage: DiscoveryProvider['stage'], requires: DiscoveryProvider['requires'], fail = false): DiscoveryProvider => ({
      id, stage, requires,
      async discover() {
        order.push(id)
        if (fail) throw new Error('fixture provider failure')
        return delta(id, { endpoints: [endpoint('GET', `/${id}`)] })
      },
    })
    const target: DiscoveryTarget = { runId: 'run-1', origins: [ORIGIN] }
    const res = await runDiscoveryProviders(target, envWith(fixtureGraph()), [
      mk('crawl-z', 'crawl', ['browser']),
      mk('active-a', 'active', []),
      mk('static-b', 'static', ['repo']),
      mk('passive-c', 'passive', ['personas']),
      mk('active-boom', 'active', [], true),
    ])
    assert.deepEqual(order, ['static-b', 'active-a', 'active-boom'])
    assert.deepEqual(res.ran, ['static-b', 'active-a'])
    assert.deepEqual(res.skipped, [{ providerId: 'passive-c', missing: ['personas'] }, { providerId: 'crawl-z', missing: ['browser'] }])
    assert.equal(res.failed.length, 1)
    assert.equal(res.failed[0]!.providerId, 'active-boom')
    assert.ok(res.failed[0]!.error.includes('fixture provider failure'))
    assert.equal(res.delta.endpoints.length, 2)

    const aborted = new AbortController()
    aborted.abort(new Error('stop'))
    await assert.rejects(runDiscoveryProviders(target, envWith(fixtureGraph(), { signal: aborted.signal })), /stop/)
  })

  test('program-graph provider projects routes for a single origin and reports multi-origin attribution', async () => {
    const provider = DISCOVERY_PROVIDERS.find(p => p.id === 'program-graph')!
    const env = envWith(fixtureGraph())
    const single = await provider.discover({ runId: 'r', origins: [`${ORIGIN}/`] }, env)
    assert.deepEqual(single.endpoints.map(e => `${e.method} ${e.routeTemplate}`), ['GET /api/search', 'GET /api/orders/:id', 'PATCH /api/orders/:id'])
    assert.deepEqual(single.endpoints[1]!.code, { file: 'src/controllers/orders.ts', line: 40 }, 'handler location is the code anchor')
    assert.ok(single.params.some(p => p.name === 'term' && p.location === 'query'))
    assert.ok(single.params.some(p => p.name === 'orderId' && p.location === 'path'))
    const note = single.params.find(p => p.name === 'note')!
    assert.equal(note.location, 'json')
    assert.ok(note.confidence < single.params.find(p => p.name === 'term')!.confidence, 'regex extraction ranks below AST')
    assert.equal(single.truncations.length, 0)

    const multi = await provider.discover({ runId: 'r', origins: [ORIGIN, OTHER] }, env)
    assert.equal(multi.endpoints.length, 0, 'never misattributed to the first origin')
    assert.equal(multi.truncations[0]!.budget, 'originAttribution')
    assert.equal(multi.truncations[0]!.dropped, 3)
  })

  // ---------------------------------------------------------------------------------------------
  // DETECTORS
  // ---------------------------------------------------------------------------------------------

  test('DETECTORS has exactly one SPI-conformant detector per registry-owned probe class', () => {
    assert.ok(Object.isFrozen(DETECTORS))
    assert.deepEqual(DETECTORS.map(d => d.probeClass), [...ownedProbeClasses()].sort())
    assert.equal(new Set(DETECTORS.map(d => d.id)).size, DETECTORS.length)
    for (const detector of DETECTORS) {
      assert.ok(detector.id.endsWith(`:${detector.probeClass}`), detector.id)
      assert.ok(!detector.id.startsWith('unowned:'), detector.id)
      for (const fn of [detector.hypotheses, detector.plan, detector.triage]) assert.equal(typeof fn, 'function')
    }
  })

  function fixtureSurface(): SurfaceView {
    return {
      origins: [ORIGIN],
      endpoints: [
        endpoint('GET', '/api/search'), endpoint('GET', '/api/orders/:id'), endpoint('PATCH', '/api/orders/:id'),
        endpoint('POST', '/webhooks/billing'), endpoint('GET', '/missing', { soft404: true }),
      ],
      params: [param('GET', '/api/search', 'term', 'query'), param('GET', '/api/fetch', 'callbackUrl', 'query')],
      schemas: [],
    }
  }

  test('detector hypotheses gate on method/location/route and score name shape + sink reachability', () => {
    const view = createGraphView(fixtureGraph())
    const surface = fixtureSurface()
    const byClass = (cls: string) => DETECTORS.find(d => d.probeClass === cls)!
    const sqli = byClass('sqli_boolean').hypotheses(view, surface)
    const term = sqli.find(h => h.param?.name === 'term')!
    const url = sqli.find(h => h.param?.name === 'callbackUrl')!
    assert.deepEqual(term.code, { file: 'src/controllers/search.ts', line: 15, sinkKind: 'db_query' })
    assert.ok(term.confidence > url.confidence, 'text param reaching a db sink outranks an unrelated url param')
    const ssrf = byClass('ssrf_canary').hypotheses(view, surface)
    assert.ok(ssrf.find(h => h.param?.name === 'callbackUrl')!.confidence > ssrf.find(h => h.param?.name === 'term')!.confidence)

    const authz = byClass('authz_matrix').hypotheses(view, surface)
    assert.deepEqual(authz.map(h => `${h.method} ${h.routeTemplate}`).sort(), ['GET /api/orders/:id', 'PATCH /api/orders/:id'])
    assert.deepEqual(byClass('webhook_signature_bypass').hypotheses(view, surface).map(h => h.routeTemplate), ['/webhooks/billing'])
    assert.ok(byClass('cache_poison_deception').hypotheses(view, surface).every(h => h.routeTemplate !== '/missing'), 'soft-404 endpoints are skipped')
    assert.equal(byClass('graphql_audit').hypotheses(view, surface).length, 0)
  })

  test('detector plan builds a benign differential request and triage only promotes signal verdicts', () => {
    const view = createGraphView(fixtureGraph())
    const authz = DETECTORS.find(d => d.probeClass === 'authz_matrix')!
    const h = authz.hypotheses(view, fixtureSurface()).find(x => x.method === 'GET')!
    const plan = authz.plan(h)
    assert.equal(plan.hypothesisId, h.id)
    assert.equal(plan.request.probeClass, 'authz_matrix')
    assert.equal(plan.request.pathAndQuery, '/api/orders/{{id}}')
    assert.equal(plan.request.method, 'GET')
    assert.ok(plan.maxRequests > 0 && Number.isFinite(plan.maxRequests))

    const result = (verdict: DifferentialResult['verdict']): DifferentialResult => ({
      probeClass: 'authz_matrix', origin: ORIGIN, pathAndQuery: '/api/orders/7', verdict, summary: 'cross-persona read differs from control',
      anomalies: [{ kind: 'status_split' }, { kind: 'status_split' }, { kind: 42 }], details: {}, requestsSent: 4,
      exchangeIds: ['ex-1', 'ex-2'], stoppedReason: null, notes: [], durationMs: 5,
    })
    const lead = authz.triage(h, { hypothesisId: h.id, result: result('signal') })
    assert.ok(lead)
    assert.equal(lead.detectorId, authz.id)
    assert.deepEqual(lead.anomalyKinds, ['status_split'])
    assert.deepEqual(lead.exchangeIds, ['ex-1', 'ex-2'])
    assert.ok(lead.confidence > h.confidence && lead.confidence <= 1)
    assert.equal(authz.triage(h, { hypothesisId: h.id, result: result('no_signal') }), null)
    assert.equal(authz.triage(h, { hypothesisId: h.id, result: result('inconclusive') }), null)
    assert.equal(authz.triage(h, { hypothesisId: 'other', result: result('signal') }), null)
  })

  test('planDetectorHypotheses bounds each detector and reports overflow', () => {
    const view = createGraphView(fixtureGraph())
    const surface: SurfaceView = { ...fixtureSurface(), params: Array.from({ length: 5 }, (_, i) => param('GET', '/api/search', `q${i}`, 'query')) }
    const plan = planDetectorHypotheses(view, surface, DETECTORS.filter(d => d.probeClass === 'sqli_boolean'), 2)
    assert.equal(plan.hypotheses.length, 2)
    assert.deepEqual(plan.byProbeClass, { sqli_boolean: 2 })
    assert.deepEqual(plan.truncations.map(t => [t.budget, t.limit, t.dropped]), [['maxHypothesesPerDetector', 2, 3]])
  })

  // ---------------------------------------------------------------------------------------------
  // createDiscoveryEnv wiring (createScopedHttpClient / createBrowserPort / createGraphView)
  // ---------------------------------------------------------------------------------------------

  test('createDiscoveryEnv routes provider HTTP through the scoped, budgeted broker port', async () => {
    const { broker, calls } = fakeBroker()
    const env = createDiscoveryEnv({
      broker, grant: grantFor(ORIGIN), origins: [ORIGIN, OTHER], maxRequests: 1, signal: new AbortController().signal,
      runId: 'run-1', persona: 'alice', requestTimeoutMs: 1234,
    })
    assert.deepEqual(await env.http.request({ origin: 'https://evil.fixture.test', method: 'GET', path: '/' }), { skipped: 'scope' })
    assert.deepEqual(await env.http.request({ origin: OTHER, method: 'GET', path: '/' }), { skipped: 'scope' }, 'grant.canRead is enforced too')
    const ex = await env.http.request({ origin: ORIGIN, method: 'GET', path: '/api/items?page=1' })
    assert.ok(!('skipped' in ex))
    assert.equal(ex.status, 200)
    assert.equal(calls.length, 1)
    assert.equal(calls[0]!.pathAndQuery, '/api/items?page=1')
    assert.equal(calls[0]!.persona, 'alice')
    assert.equal(calls[0]!.followRedirects, false)
    assert.equal(calls[0]!.timeoutMs, 1234)
    assert.equal(calls[0]!.runId, 'run-1')
    assert.deepEqual(await env.http.request({ origin: ORIGIN, method: 'GET', path: '/other' }), { skipped: 'budget' })
    assert.equal(calls.length, 1)
    assert.throws(() => createDiscoveryEnv({ broker, grant: grantFor(ORIGIN), origins: ['ftp://x.test'], maxRequests: 0, signal: new AbortController().signal }), /http\(s\)/)
  })

  test('createDiscoveryEnv exposes a GraphView, leases the run browser without closing it, and fails fast on artifacts', async () => {
    const { broker } = fakeBroker()
    const run = fakeBrowser()
    const env = createDiscoveryEnv({ broker, grant: grantFor(ORIGIN), origins: [ORIGIN], maxRequests: 0, signal: new AbortController().signal, graph: fixtureGraph(), browser: run.browser })
    assert.equal(env.graph.routeSinks('GET /api/search')[0]!.sinkId, 'sink_search_db')
    assert.ok(env.browser)
    const lease = await env.browser.open({ allowedOrigins: [ORIGIN], scopePolicy: undefined })
    assert.equal(lease.browser, run.browser)
    await lease.close()
    assert.equal(lease.closed, true)
    assert.equal(run.closed(), false, 'lease close never closes the run-owned browser')
    await assert.rejects(env.artifacts.parse('robots_txt', 'art-1', env.signal), (err: unknown) => err instanceof DiscoveryArtifactParserUnavailableError && err.kind === 'robots_txt')

    const bare = createDiscoveryEnv({ broker, grant: grantFor(ORIGIN), origins: [ORIGIN], maxRequests: 0, signal: new AbortController().signal })
    assert.equal(bare.browser, undefined)
    assert.equal(bare.graph.graph.routes.length, 0)
  })

  test('runPhase0DiscoverySpi summarizes providers + detectors with zero network traffic', async () => {
    const { broker, calls } = fakeBroker()
    const summary = await runPhase0DiscoverySpi({
      runId: 'run-1', origins: [ORIGIN, 'chrome://ignored'], broker, grant: grantFor(ORIGIN), signal: new AbortController().signal,
      maxRequests: 50, graph: fixtureGraph(), browser: fakeBrowser().browser,
    })
    assert.equal(calls.length, 0, 'the Phase-0 SPI pass issues no requests')
    assert.deepEqual(summary.providers.ran, ['program-graph'])
    assert.deepEqual(summary.providers.failed, [])
    assert.equal(summary.surface.endpoints, 3)
    assert.ok(summary.hypotheses.total > 0)
    assert.ok((summary.hypotheses.byProbeClass.authz_matrix ?? 0) >= 2)

    const noRepo = await runPhase0DiscoverySpi({ runId: 'run-2', origins: [ORIGIN], broker, grant: grantFor(ORIGIN), signal: new AbortController().signal, maxRequests: 0 })
    assert.deepEqual(noRepo.providers.skipped, [{ providerId: 'program-graph', missing: ['repo'] }])
    assert.equal(noRepo.hypotheses.total, 0)
  })

  // ---------------------------------------------------------------------------------------------
  // Shim + ledger parity (scoped to W2-B discovery moves so sibling W2 streams never collide)
  // ---------------------------------------------------------------------------------------------

  const W2B_MOVES: ReadonlyArray<readonly [string, string]> = [
    ['src/server/phase0-recon.ts', 'src/server/discovery/providers/phase0-recon.ts'],
    ['src/server/phase0-sibling-verbs.ts', 'src/server/discovery/providers/phase0-sibling-verbs.ts'],
    ['src/server/deterministic-engine.ts', 'src/server/discovery/detectors/deterministic-engine.ts'],
    ['src/server/semantic-audit.ts', 'src/server/discovery/audit/semantic-audit.ts'],
    ['src/server/coverage-gaps.ts', 'src/server/discovery/audit/coverage-gaps.ts'],
  ]

  function w2bLedgerEntries() {
    return loadRepoMoveLedger(REPO_ROOT).moves.filter(m => m.wave === 'W2' && m.to.startsWith('src/server/discovery/'))
  }

  test('every W2-B shim is retired (W4-D) and its canonical target carries the runtime surface', async () => {
    for (const [from, to] of W2B_MOVES) {
      assert.equal(existsSync(resolve(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
      assert.equal(isPureReexportShim(resolve(REPO_ROOT, to)), false, `${to} must be the real module`)
      const canonical = await import(resolve(REPO_ROOT, to)) as Record<string, unknown>
      assert.ok(Object.keys(canonical).length > 0, `${to} must export its runtime surface`)
    }
  })

  test('scripts/path-moves.json records the W2-B discovery moves and they validate against the tree', () => {
    const entries = w2bLedgerEntries()
    for (const [from, to] of W2B_MOVES) {
      const entry = entries.find(m => m.from === from)
      assert.ok(entry, `ledger entry for ${from}`)
      assert.equal(entry.to, to)
      assert.equal(entry.kind, 'move')
      assert.equal(entry.shimExpiresWave, 'W4-D')
    }
    const result = validateLedgerEntries(REPO_ROOT, parseMoveLedger({ version: 1, moves: entries }, 'w2b-scoped-ledger'))
    assert.deepEqual(result.errors, [])
  })
})

// Consolidated from tests/arch-c3-split.test.ts.
describe('lab-runner and github-connector module split', () => {
  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const MOVE_LEDGER = loadRepoMoveLedger(REPO_ROOT)

  // W2-D: read each module at its canonical location (`scripts/path-moves.json`), never its D3=A shim.
  function canonicalServerFile(fileName: string): string {
    return join(REPO_ROOT, resolveCanonicalPath(`src/server/${fileName}`, MOVE_LEDGER))
  }

  function lineCount(fileName: string): number {
    const text = readFileSync(canonicalServerFile(fileName), 'utf8')
    return text.split('\n').length
  }

  function readSource(fileName: string): string {
    return readFileSync(canonicalServerFile(fileName), 'utf8')
  }

  test('arch-c3 line budgets: lab-runner <= 1,800 LOC and github-connector <= 150 LOC barrel', () => {
    const labRunnerLines = lineCount('lab-runner.ts')
    const labTelemetryLines = lineCount('lab-telemetry.ts')
    const labProxyLines = lineCount('lab-proxy.ts')
    const githubConnectorLines = lineCount('github-connector.ts')
    const githubAuthLines = lineCount('github-auth.ts')
    const githubRepoSyncLines = lineCount('github-repo-sync.ts')

    assert.ok(labRunnerLines <= 1800, `Expected lab-runner.ts <= 1800 LOC, got ${labRunnerLines}`)
    assert.ok(githubConnectorLines <= 150, `Expected github-connector.ts <= 150 LOC barrel, got ${githubConnectorLines}`)
    assert.ok(labTelemetryLines > 100, `Expected lab-telemetry.ts to hold extracted telemetry logic, got ${labTelemetryLines}`)
    assert.ok(labProxyLines > 300, `Expected lab-proxy.ts to hold extracted proxy/network logic, got ${labProxyLines}`)
    assert.ok(githubAuthLines > 400, `Expected github-auth.ts to hold extracted auth/discovery logic, got ${githubAuthLines}`)
    assert.ok(githubRepoSyncLines > 400, `Expected github-repo-sync.ts to hold extracted clone/sync logic, got ${githubRepoSyncLines}`)
  })

  test('arch-c3 module boundaries: strictly acyclic imports and pure github-connector barrel', () => {
    const labProxySrc = readSource('lab-proxy.ts')
    const labTelemetrySrc = readSource('lab-telemetry.ts')
    const githubAuthSrc = readSource('github-auth.ts')
    const githubRepoSyncSrc = readSource('github-repo-sync.ts')
    const githubConnectorSrc = readSource('github-connector.ts')

    assert.equal(/from\s+['"]\.\/lab-(?:runner|telemetry)\.ts['"]/.test(labProxySrc), false, 'lab-proxy.ts must not depend on lab-runner.ts or lab-telemetry.ts')
    assert.equal(/from\s+['"]\.\/lab-runner\.ts['"]/.test(labTelemetrySrc), false, 'lab-telemetry.ts must not depend on lab-runner.ts')
    assert.equal(/from\s+['"]\.\/github-(?:connector|repo-sync)\.ts['"]/.test(githubAuthSrc), false, 'github-auth.ts must not depend on github-connector.ts or github-repo-sync.ts')
    assert.equal(/from\s+['"]\.\/github-connector\.ts['"]/.test(githubRepoSyncSrc), false, 'github-repo-sync.ts must not depend on github-connector.ts')

    // github-connector.ts must remain a pure re-export facade with no local runtime declarations.
    assert.equal(/^\s*(?:export\s+)?(?:async\s+)?(?:function|class|const|let|var)\s+/m.test(githubConnectorSrc), false, 'github-connector.ts must be a pure barrel facade')
    assert.match(githubConnectorSrc, /from\s+['"]\.{1,2}\/github-auth\.ts['"]/)
    assert.match(githubConnectorSrc, /from\s+['"]\.\/github-repo-sync\.ts['"]/)
  })

  test('arch-c3 export parity: lab-runner facade preserves 100% of public runtime exports', () => {
    const expectedLabExports = [
      'ContainerSupervisor',
      'DEFAULT_LAB_CPUS',
      'DEFAULT_LAB_MEMORY_LIMIT',
      'DEFAULT_LAB_PIDS_LIMIT',
      'LAB_CONTAINER_USER_ENV',
      'LAB_DB_VOLUMES_ENV',
      'LAB_LABELS',
      'LAB_OWNER_PID_LABEL',
      'LAB_PATHS',
      'LAB_PROXY_IMAGE_DEFAULT',
      'LAB_PROXY_IMAGE_ENV',
      'LAB_PROXY_SCRIPT',
      'LAB_STATE_DIR_ENV',
      'LabRunner',
      'MAX_IAST_TELEMETRY_RUN_DIRS',
      'MAX_IAST_TELEMETRY_TOTAL_BYTES',
      'MAX_LAB_CPUS',
      'MAX_LAB_MEMORY_LIMIT_MB',
      'MAX_LAB_PIDS_LIMIT',
      'applyUnifiedDiffToDirectory',
      'assertIastTelemetryDirWritable',
      'assertLocalLabAllowed',
      'bindLabSignalHooks',
      'buildIastTelemetryMountArgs',
      'buildLabContainerRunArgs',
      'buildLabNetworkCreateArgs',
      'buildLabProxyRunArgs',
      'buildWritableDataOverlay',
      'createLabProxyDir',
      'createLoopbackSocketForwarder',
      'createPerRunIastTelemetryDir',
      'defaultLabDatabasePort',
      'deriveHealthPathFromHealthcheck',
      'detectLabDatabaseKind',
      'getSharedContainerSupervisor',
      'getSharedLabRunner',
      'ingestLabTelemetry',
      'labDataVolumeName',
      'labProxySocketMode',
      'labRunRecordPath',
      'labStateDir',
      'normalizeImageRepository',
      'parseAndSanitizeComposeYaml',
      'peekSharedLabRunner',
      'prepareIastTelemetryDir',
      'pruneLabTelemetryDirs',
      'readLabRunRecord',
      'removeLabRunRecord',
      'resolveLabContainerUser',
      'resolveLabServiceResourceLimits',
      'rewriteSqliteDatabaseUrl',
      'safeRemoveLabTempDir',
      'safeResolveUnderRoot',
      'validateLabRunId',
      'waitForLabProxySocket',
      'writeLabProxyTarget',
      'writeLabRunRecord',
    ].sort()

    const actualLabExports = Object.keys(labRunner).sort()
    assert.deepEqual(actualLabExports, expectedLabExports)

    // Verify identity parity between facade and extracted modules.
    const telemetrySymbols = [
      'MAX_IAST_TELEMETRY_RUN_DIRS',
      'MAX_IAST_TELEMETRY_TOTAL_BYTES',
      'assertIastTelemetryDirWritable',
      'buildIastTelemetryMountArgs',
      'createPerRunIastTelemetryDir',
      'ingestLabTelemetry',
      'prepareIastTelemetryDir',
      'pruneLabTelemetryDirs',
    ] as const
    for (const sym of telemetrySymbols) {
      assert.strictEqual(labRunner[sym], labTelemetry[sym], `lab-runner.${sym} must re-export lab-telemetry.${sym}`)
    }

    const proxySymbols = [
      'LAB_CONTAINER_USER_ENV',
      'LAB_DB_VOLUMES_ENV',
      'LAB_LABELS',
      'LAB_PATHS',
      'LAB_PROXY_IMAGE_DEFAULT',
      'LAB_PROXY_IMAGE_ENV',
      'LAB_PROXY_SCRIPT',
      'LAB_STATE_DIR_ENV',
      'buildLabContainerRunArgs',
      'buildLabNetworkCreateArgs',
      'buildLabProxyRunArgs',
      'buildWritableDataOverlay',
      'createLabProxyDir',
      'createLoopbackSocketForwarder',
      'defaultLabDatabasePort',
      'deriveHealthPathFromHealthcheck',
      'detectLabDatabaseKind',
      'labDataVolumeName',
      'labProxySocketMode',
      'normalizeImageRepository',
      'parseAndSanitizeComposeYaml',
      'resolveLabContainerUser',
      'rewriteSqliteDatabaseUrl',
      'safeRemoveLabTempDir',
      'validateLabRunId',
      'waitForLabProxySocket',
      'writeLabProxyTarget',
    ] as const
    for (const sym of proxySymbols) {
      assert.strictEqual(labRunner[sym], labProxy[sym], `lab-runner.${sym} must re-export lab-proxy.${sym}`)
    }
  })

  test('arch-c3 export parity: github-connector barrel preserves 100% of public runtime exports', () => {
    const expectedGithubExports = [
      'DEFAULT_GITHUB_API_BASE_URL',
      'DEFAULT_GITHUB_BASE_URL',
      'DEFAULT_GITHUB_MAX_AUTO_SELECT',
      'DEFAULT_GITHUB_PAT_PATH',
      'cancelGithubDeviceFlow',
      'classifyGithubPatKind',
      'clearGithubPat',
      'cloneGithubRepos',
      'defaultSelectedRepoNames',
      'getGithubAuthStatus',
      'getGithubPatStatus',
      'githubAppInstallUrl',
      'hasGithubPat',
      'listAccessibleGithubRepos',
      'listMountedRepos',
      'parseDependenciesFromFile',
      'pollGithubDeviceFlow',
      'projectReposDir',
      'readGithubVaultCredential',
      'readRepoCommitDiffs',
      'resolveGithubAppSlug',
      'resolveGithubClientId',
      'resolveGithubPatPath',
      'saveGithubClientId',
      'saveGithubPat',
      'saveGithubVaultCredential',
      'startGithubDeviceFlow',
      'syncGithubRepos',
    ].sort()

    const actualGithubExports = Object.keys(githubConnector).sort()
    assert.deepEqual(actualGithubExports, expectedGithubExports)

    const authSymbols = [
      'DEFAULT_GITHUB_API_BASE_URL',
      'DEFAULT_GITHUB_BASE_URL',
      'DEFAULT_GITHUB_MAX_AUTO_SELECT',
      'DEFAULT_GITHUB_PAT_PATH',
      'cancelGithubDeviceFlow',
      'classifyGithubPatKind',
      'clearGithubPat',
      'defaultSelectedRepoNames',
      'getGithubAuthStatus',
      'getGithubPatStatus',
      'githubAppInstallUrl',
      'hasGithubPat',
      'listAccessibleGithubRepos',
      'pollGithubDeviceFlow',
      'readGithubVaultCredential',
      'resolveGithubAppSlug',
      'resolveGithubClientId',
      'resolveGithubPatPath',
      'saveGithubClientId',
      'saveGithubPat',
      'saveGithubVaultCredential',
      'startGithubDeviceFlow',
    ] as const
    for (const sym of authSymbols) {
      assert.strictEqual(githubConnector[sym], githubAuth[sym], `github-connector.${sym} must re-export github-auth.${sym}`)
    }

    const syncSymbols = [
      'cloneGithubRepos',
      'listMountedRepos',
      'parseDependenciesFromFile',
      'projectReposDir',
      'readRepoCommitDiffs',
      'syncGithubRepos',
    ] as const
    for (const sym of syncSymbols) {
      assert.strictEqual(githubConnector[sym], githubRepoSync[sym], `github-connector.${sym} must re-export github-repo-sync.${sym}`)
    }
  })

  test('arch-c3 crash-recovery consolidation: skips duplicate tmpdir JSON record when SQLite store is attached', async t => {
    const workspace = mkdtempSync(join(tmpdir(), 'kovo-arch-c3-state-'))
    t.after(() => rmSync(workspace, { recursive: true, force: true }))
    const repoDir = join(workspace, 'repo')
    const stateDir = join(workspace, 'state')
    mkdirSync(repoDir, { recursive: true })
    writeFileSync(join(repoDir, 'server.js'), "require('http').createServer((_q, r) => r.end('ok')).listen(8080)\n")

    const rows = new Map<string, { runId: string; containerName: string; status: string }>()
    const store: LabContainerStore = {
      recordLabContainer(input) {
        rows.set(`${input.runId}/${input.containerName}`, {
          runId: input.runId,
          containerName: input.containerName,
          status: input.status ?? 'running',
        })
      },
      markLabContainerOrphaned(runId, containerName) {
        const row = rows.get(`${runId}/${containerName}`)
        if (row) row.status = 'orphaned'
      },
      listLabContainers(runId) {
        return [...rows.values()].filter(r => r.runId === runId)
      },
    }

    const live = new Map<string, string>()
    const servers: Array<{ close: (cb: () => void) => void }> = []
    let seq = 0
    const docker: DockerRunner = async args => {
      if (args[0] === 'network' || args[0] === 'volume' || args[0] === 'build' || args[0] === 'exec' || args[0] === 'ps') return ''
      if (args[0] === 'run') {
        const name = args[args.indexOf('--name') + 1]
        if (name.includes('-proxy-')) {
          const mountArg = args.find(arg => arg.startsWith('type=bind,source=')) ?? ''
          const dir = mountArg.slice('type=bind,source='.length, mountArg.indexOf(',target='))
          const server = createServer(socket => {
            socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'))
            socket.on('error', () => undefined)
          })
          await new Promise<void>(resolvePromise => server.listen(join(dir, 'proxy.sock'), resolvePromise))
          servers.push(server)
        }
        seq += 1
        live.set(name, `a${String(seq).padStart(11, '0')}`)
        return ''
      }
      if (args[0] === 'inspect') {
        const name = args[args.length - 1]
        const format = args[2] ?? ''
        if (!live.has(name)) throw new Error(`No such container: ${name}`)
        if (format === '{{.Id}}') return live.get(name)!
        if (format.includes('NetworkSettings')) return '172.18.0.5'
        return 'running exit=0'
      }
      if (args[0] === 'container' && args[1] === 'rm') {
        live.delete(args[args.length - 1])
        return ''
      }
      return ''
    }
    t.after(async () => {
      await Promise.all(servers.map(s => new Promise<void>(r => s.close(() => r()))))
    })

    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    try {
      const runner = new labRunner.LabRunner({ docker, stateDir })
      await runner.startLabTarget({
        runId: 'run-store-backed',
        environment: 'local-lab',
        repoDir,
        storage: store as unknown as Store,
        labConfig: {
          enabled: true,
          image: 'node:24-bookworm-slim',
          startCommand: 'node /app/server.js',
          internalPort: 8080,
          healthPath: '/health',
          healthTimeoutMs: 5_000,
        },
        signal: AbortSignal.timeout(15_000),
      })

      assert.equal(store.listLabContainers('run-store-backed').length, 2, 'SQLite store holds both containers')
      assert.equal(existsSync(labRunner.labRunRecordPath(stateDir, 'run-store-backed')), false, 'no duplicate tmpdir JSON record written when SQLite store is attached')
      await runner.stopLabTarget('run-store-backed')

      // Standalone (without storage) still writes the JSON crash-recovery record.
      await runner.startLabTarget({
        runId: 'run-standalone',
        environment: 'local-lab',
        repoDir,
        labConfig: {
          enabled: true,
          image: 'node:24-bookworm-slim',
          startCommand: 'node /app/server.js',
          internalPort: 8080,
          healthPath: '/health',
          healthTimeoutMs: 5_000,
        },
        signal: AbortSignal.timeout(15_000),
      })
      assert.equal(existsSync(labRunner.labRunRecordPath(stateDir, 'run-standalone')), true, 'standalone caller writes JSON recovery record')
      await runner.stopLabTarget('run-standalone')
      assert.deepEqual(existsSync(stateDir) ? readdirSync(stateDir) : [], [], 'stopLabTarget cleans up standalone record')
    } finally {
      env[Symbol.dispose]()
    }
  })
})

// Consolidated from tests/arch-p1-verify-rpc-split.test.ts.
describe('verify-rpc module decomposition', () => {
  /**
   * Architectural regression test for P1 #2 (`verify-rpc.ts` decomposition):
   *
   *  1. LOC ceilings: `verify-rpc.ts` and every extracted `verify-*.ts` module stay <= 2,300 LOC.
   *  2. Strictly acyclic import graph across all `src/server/verify-*.ts` modules (including
   *     type-only imports and re-exports) with the intended downward layering:
   *       verify-claims.ts (leaf) <- verify-prove-handlers.ts / verify-runner.ts <- verify-rpc.ts
   *  3. 100% public runtime export parity from `src/server/verify-rpc.ts` with identity
   *     preservation to the canonical definitions in `verify-claims.ts` and `verify-runner.ts`.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const SERVER_DIR = join(REPO_ROOT, 'src/server')
  const LOC_CEILING = 2300

  const SPLIT_MODULES = [
    'verify-rpc.ts',
    'verify-claims.ts',
    'verify-prove-handlers.ts',
    'verify-runner.ts',
  ] as const

  const MOVE_LEDGER = loadRepoMoveLedger(REPO_ROOT)
  /** Repo-relative canonical path of a `src/server/verify-*.ts` module (W4-A3 moved some behind D3=A shims). */
  const canonicalVerifyModule = (mod: string): string => resolveCanonicalPath(`src/server/${mod}`, MOVE_LEDGER)

  function countLoc(filePath: string): number {
    return readFileSync(filePath, 'utf8').trimEnd().split('\n').length
  }

  function parseVerifyImports(mod: string, verifyFiles: readonly string[]): string[] {
    const canonical = canonicalVerifyModule(mod)
    const src = readFileSync(join(REPO_ROOT, canonical), 'utf8')
    const byPath = new Map<string, string>()
    for (const name of verifyFiles) {
      byPath.set(`src/server/${name}`, name)
      byPath.set(canonicalVerifyModule(name), name)
    }
    const deps = new Set<string>()
    // Matches static `import ... from '<rel>'`, `export ... from '<rel>'`, and dynamic `import('<rel>')`,
    // resolved from the module's canonical location and mapped back to its `verify-*.ts` module name.
    const re = /(?:from\s+|import\s*\(\s*)['"](\.\.?\/[^'"]+\.ts)['"]/g
    let match: RegExpExecArray | null
    while ((match = re.exec(src)) !== null) {
      const dep = byPath.get(posix.normalize(posix.join(posix.dirname(canonical), match[1]!)))
      if (dep && dep !== mod) deps.add(dep)
    }
    return [...deps]
  }

  test('verify-rpc.ts and every extracted sibling module stay <= 2,300 LOC', () => {
    for (const mod of SPLIT_MODULES) {
      const loc = countLoc(join(REPO_ROOT, canonicalVerifyModule(mod)))
      assert.ok(loc <= LOC_CEILING, `${mod} is ${loc} LOC (ceiling is <= ${LOC_CEILING} LOC)`)
      assert.ok(loc > 0, `${mod} must be non-empty`)
    }
  })

  test('import graph across src/server/verify-*.ts is strictly acyclic and respects downward layering', () => {
    // W4-D retired the flat D3=A shims: ledger-moved `verify-*.ts` modules keep their module name and are
    // read from their canonical location via `canonicalVerifyModule`.
    const movedVerifyModules = MOVE_LEDGER.moves
      .map(m => m.from)
      .filter(from => /^src\/server\/verify-[^/]+\.ts$/.test(from))
      .map(from => from.slice('src/server/'.length))
    const verifyFiles = [...new Set([...readdirSync(SERVER_DIR).filter(name => /^verify-.*\.ts$/.test(name)), ...movedVerifyModules])]
      .sort()
    for (const mod of SPLIT_MODULES) {
      assert.ok(verifyFiles.includes(mod), `expected split module ${mod} in src/server/`)
    }

    const graph = new Map<string, string[]>()
    for (const file of verifyFiles) {
      graph.set(file, parseVerifyImports(file, verifyFiles))
    }

    // 3-color DFS cycle check across ALL verify-*.ts files (value + type imports + re-exports).
    const state = new Map<string, 'visiting' | 'visited'>()
    const stack: string[] = []
    function dfs(node: string): void {
      state.set(node, 'visiting')
      stack.push(node)
      for (const dep of graph.get(node) ?? []) {
        const depState = state.get(dep)
        if (depState === 'visiting') {
          const cycleStart = stack.indexOf(dep)
          assert.fail(`Circular import detected in verify-*.ts: ${[...stack.slice(cycleStart), dep].join(' -> ')}`)
        }
        if (!depState) dfs(dep)
      }
      stack.pop()
      state.set(node, 'visited')
    }
    for (const file of verifyFiles) {
      if (!state.has(file)) dfs(file)
    }

    // Layering invariants:
    const claimsDeps = graph.get('verify-claims.ts') ?? []
    assert.deepEqual(
      claimsDeps.filter(d => d !== 'verify-support.ts'),
      [],
      `verify-claims.ts must be the leaf (only verify-support.ts allowed), got: ${claimsDeps.join(', ')}`,
    )

    const proveDeps = graph.get('verify-prove-handlers.ts') ?? []
    assert.ok(proveDeps.includes('verify-claims.ts'), 'verify-prove-handlers.ts must depend on verify-claims.ts')
    assert.equal(proveDeps.includes('verify-rpc.ts'), false, 'verify-prove-handlers.ts must not import verify-rpc.ts')
    assert.equal(proveDeps.includes('verify-runner.ts'), false, 'verify-prove-handlers.ts must not import verify-runner.ts')

    const runnerDeps = graph.get('verify-runner.ts') ?? []
    assert.ok(runnerDeps.includes('verify-claims.ts'), 'verify-runner.ts must depend on verify-claims.ts')
    assert.equal(runnerDeps.includes('verify-rpc.ts'), false, 'verify-runner.ts must not import verify-rpc.ts')
    assert.equal(runnerDeps.includes('verify-prove-handlers.ts'), false, 'verify-runner.ts must not import verify-prove-handlers.ts')

    const rpcDeps = graph.get('verify-rpc.ts') ?? []
    assert.ok(rpcDeps.includes('verify-claims.ts'), 'verify-rpc.ts must wire verify-claims.ts')
    assert.ok(rpcDeps.includes('verify-prove-handlers.ts'), 'verify-rpc.ts must wire verify-prove-handlers.ts')
    assert.ok(rpcDeps.includes('verify-runner.ts'), 'verify-rpc.ts must wire verify-runner.ts')
  })

  test('verify-rpc.ts preserves 100% public runtime export parity with canonical sibling modules', () => {
    const expectedRuntimeExports: Record<string, string> = {
      VERIFY_RPC_CONTAINER_DIR: 'string',
      VERIFY_RPC_SOCKET_NAME: 'string',
      VERIFY_RPC_TOKEN_NAME: 'string',
      VERIFY_RPC_CONTEXT_NAME: 'string',
      VERIFY_RPC_SOCKET_ENV: 'string',
      VERIFY_RPC_TOKEN_ENV: 'string',
      VERIFY_RPC_CONTEXT_ENV: 'string',
      VERIFY_NONCE_ENV: 'string',
      VERIFY_RESULT_ENV: 'string',
      VERIFY_RPC_HEADER: 'string',
      VERIFY_NONCE_HEADER: 'string',
      VERIFY_RPC_SDK_VERSION: 'string',
      VERIFY_SDK_HEADER: 'string',
      VERIFY_RESULT_MARKER: 'string',
      TranscriptStore: 'function',
      normalizeDynamic: 'function',
      parseVerifyScriptResult: 'function',
      mannWhitneyU: 'function',
      describeMissingEvidence: 'function',
      causalFingerprints: 'function',
      VerifyRpcServer: 'function',
      KOVO_VERIFY_STDERR_PREVIEW_MAX_CHARS: 'number',
      KOVO_VERIFY_USAGE_HINT: 'string',
      redactStderrPreview: 'function',
      prepareVerifyScript: 'function',
      verifyScript: 'function',
      createLocalAttemptFactory: 'function',
      runCandidateLocally: 'function',
    }

    const actualKeys = Object.keys(verifyRpc).sort()
    const expectedKeys = Object.keys(expectedRuntimeExports).sort()
    assert.deepEqual(actualKeys, expectedKeys, 'verify-rpc.ts runtime export set must match pre-split public surface')

    const rpcRecord = verifyRpc as Record<string, unknown>
    for (const [name, expectedType] of Object.entries(expectedRuntimeExports)) {
      assert.equal(typeof rpcRecord[name], expectedType, `verify-rpc.ts export ${name} must have typeof ${expectedType}`)
    }

    // Identity parity: re-exported symbols are exact references to the extracted modules (no duplication).
    const claimsSymbols = [
      'VERIFY_RPC_CONTAINER_DIR',
      'VERIFY_RPC_SOCKET_NAME',
      'VERIFY_RPC_TOKEN_NAME',
      'VERIFY_RPC_CONTEXT_NAME',
      'VERIFY_RPC_SOCKET_ENV',
      'VERIFY_RPC_TOKEN_ENV',
      'VERIFY_RPC_CONTEXT_ENV',
      'VERIFY_NONCE_ENV',
      'VERIFY_RESULT_ENV',
      'VERIFY_RPC_HEADER',
      'VERIFY_NONCE_HEADER',
      'VERIFY_RESULT_MARKER',
      'TranscriptStore',
      'normalizeDynamic',
      'parseVerifyScriptResult',
      'mannWhitneyU',
      'describeMissingEvidence',
      'causalFingerprints',
    ] as const
    for (const name of claimsSymbols) {
      assert.strictEqual(rpcRecord[name], (verifyClaims as Record<string, unknown>)[name], `${name} must re-export verify-claims.ts`)
    }

    const runnerSymbols = [
      'KOVO_VERIFY_STDERR_PREVIEW_MAX_CHARS',
      'KOVO_VERIFY_USAGE_HINT',
      'redactStderrPreview',
      'prepareVerifyScript',
      'verifyScript',
      'runCandidateLocally',
    ] as const
    for (const name of runnerSymbols) {
      assert.strictEqual(rpcRecord[name], (verifyRunner as Record<string, unknown>)[name], `${name} must re-export verify-runner.ts`)
    }

    // All 6 host `prove.*` executors live in verify-prove-handlers.ts.
    for (const handler of [
      'handleProveAccessBoundary',
      'handleProvePersistedMutation',
      'handleProveDifferential',
      'handleProveOob',
      'handleProveRace',
      'handleProveInjection',
    ] as const) {
      assert.equal(typeof (verifyProveHandlers as Record<string, unknown>)[handler], 'function', `verify-prove-handlers.ts must export ${handler}`)
    }
  })
})
