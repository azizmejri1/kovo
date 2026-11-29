/**
 * W2-B discovery engine: `DISCOVERY_PROVIDERS` + `mergeSurfaceDeltas`, the declarative `DETECTORS`
 * table, `createDiscoveryEnv` wiring of the W1-D SPI factories (`createGraphView`,
 * `createScopedHttpClient`, `createBrowserPort`), the Phase-0 SPI pass, and shim/ledger parity
 * for the W2-B moves. Hermetic: fake broker/browser ports, no network, no DNS, no Chromium.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import type { BrowserHandle } from '../src/server/boundary/browser/port.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant, RequestBroker } from '../src/server/broker.ts'
import { DETECTORS, planDetectorHypotheses } from '../src/server/discovery/detectors/index.ts'
import { createGraphView } from '../src/server/discovery/graph/view.ts'
import type { ProgramGraph, ProgramRoute } from '../src/server/discovery/graph/program-graph.ts'
import { DiscoveryArtifactParserUnavailableError, createDiscoveryEnv } from '../src/server/discovery/providers/env.ts'
import { DISCOVERY_PROVIDERS, mergeSurfaceDeltas, runDiscoveryProviders, runPhase0DiscoverySpi } from '../src/server/discovery/providers/index.ts'
import type { DifferentialResult } from '../src/server/probes/context.ts'
import { ownedProbeClasses } from '../src/server/probes/registry.ts'
import type {
  DiscoveredParamCandidate,
  DiscoveryEnv,
  DiscoveryProvider,
  DiscoveryTarget,
  EndpointObservation,
  SurfaceDelta,
  SurfaceView,
} from '../src/server/discovery/spi.ts'
import { isPureReexportShim, loadRepoMoveLedger, parseMoveLedger, validateLedgerEntries } from '../scripts/lib/path-aliases.ts'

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

test('every W2-B shim re-exports exactly the runtime surface of its target', async () => {
  for (const [from, to] of W2B_MOVES) {
    assert.ok(isPureReexportShim(resolve(REPO_ROOT, from)), `${from} is a pure re-export shim`)
    const legacy = await import(resolve(REPO_ROOT, from)) as Record<string, unknown>
    const canonical = await import(resolve(REPO_ROOT, to)) as Record<string, unknown>
    assert.deepEqual(Object.keys(legacy).sort(), Object.keys(canonical).sort(), `${from} export names`)
    for (const key of Object.keys(canonical)) assert.equal(legacy[key], canonical[key], `${from}::${key} is the same binding`)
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
