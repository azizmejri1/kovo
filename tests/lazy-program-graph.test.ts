/**
 * Lazy Program Graph & lossless Phase-0 hydration (Council 7, c7-lazy-program-graph).
 *
 * Proves the eager truncation cliffs are gone:
 *  - ProgramGraph call edges are never cut at a fixed edge count (formerly 8,000).
 *  - `iterateRouteSinkPaths` is a lazy, shortest-first, cycle-guarded per-route generator; the eager
 *    `resolveRouteSinkPaths` wrapper returns every (route, sink) pair (formerly a silent 500-path cliff)
 *    and keeps the exact pair set of the legacy backward walk.
 *  - Phase-0 slices every route-bound hypothesis (formerly 200), and the runtime SPA / OpenAPI / API
 *    dependency facts keep >40 / >120 rows and resolve endpoints past the first 500-row page.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { BrokerExchangeResult, Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  extractProgramGraph,
  iterateRouteSinkPaths,
  programGraphIndex,
  resolveRouteSinkPaths,
  type CodeToRuntimeHypothesis,
  type ProgramEdge,
  type ProgramGraph,
  type ProgramNode,
  type ProgramRoute,
} from '../src/server/discovery/graph/program-graph.ts'
import {
  attachCodeSlicesToPhase0Hypotheses,
  runPhase0Recon,
  sliceRouteOnDemand,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

/** `routeCount` routes, each `route -> handler -> svc_1 .. svc_depth -> sink`, plus a shared cycle. */
function syntheticLayeredGraph(routeCount: number, depth: number): ProgramGraph {
  const routes: ProgramRoute[] = []
  const nodes: ProgramNode[] = []
  const edges: ProgramEdge[] = []
  const fn = (id: string, file: string, line: number): ProgramNode => ({ id, kind: 'function', symbol: id, file, line, guards: [], calls: [] })
  for (let i = 0; i < routeCount; i += 1) {
    const file = `services/api/src/mod${Math.floor(i / 100)}/r${i}.ts`
    const route: ProgramRoute = {
      id: `route:${i}`, framework: 'express', method: 'POST', path: `/api/r${i}/:id`, file, line: 1, handler: `h${i}`,
      input: { params: ['id'], query: [], body: [], schemas: [] }, middleware: [], guards: [], mountedFrom: [], extraction: 'ast',
    }
    routes.push(route)
    nodes.push({ id: route.id, kind: 'route', symbol: `POST ${route.path}`, file, line: 1, guards: [], calls: [] })
    const chain = [`h${i}`, ...Array.from({ length: depth }, (_, d) => `svc${i}_${d}`)]
    chain.forEach((name, d) => nodes.push(fn(name, file, 10 + d)))
    edges.push({ fromId: route.id, toId: chain[0]!, file, line: 1, kind: 'route_handler' })
    for (let d = 1; d < chain.length; d += 1) edges.push({ fromId: chain[d - 1]!, toId: chain[d]!, file, line: 10 + d, kind: 'call' })
    // Cycle back to the handler: the visited-set guard must terminate the walk.
    edges.push({ fromId: chain[chain.length - 1]!, toId: chain[0]!, file, line: 99, kind: 'call' })
    const sink: ProgramNode = { id: `sink:${i}`, kind: 'sink', symbol: `repo${i}:db_query`, file, line: 50, sinkKind: 'db_query', guards: [], calls: [] }
    nodes.push(sink)
    edges.push({ fromId: chain[chain.length - 1]!, toId: sink.id, file, line: 50, kind: 'sink' })
  }
  return { filesScanned: routeCount, frameworks: ['express'], routes, nodes, edges, globalMiddleware: [], warnings: [] }
}

/** Reference oracle: the legacy backward sink -> route DFS (pair set only, no path budget). */
function legacyRouteSinkPairs(graph: ProgramGraph, maxDepth: number): Set<string> {
  const nodeById = new Map(graph.nodes.map(n => [n.id, n]))
  const incoming = new Map<string, ProgramEdge[]>()
  for (const edge of graph.edges) incoming.set(edge.toId, [...(incoming.get(edge.toId) ?? []), edge])
  const routeIds = new Set(graph.routes.map(r => r.id))
  const pairs = new Set<string>()
  for (const sink of graph.nodes.filter(n => n.kind === 'sink')) {
    const walk = (current: ProgramNode, length: number, visited: Set<string>) => {
      const isRoute = current.kind === 'route'
      if (isRoute && routeIds.has(current.id)) pairs.add(`${current.id}|${sink.id}`)
      if (length > maxDepth + 1) return
      for (const edge of incoming.get(current.id) ?? []) {
        if (isRoute && edge.kind !== 'client_call' && edge.kind !== 'async_dispatch') continue
        const caller = nodeById.get(edge.fromId)
        if (!caller || visited.has(caller.id)) continue
        visited.add(caller.id)
        walk(caller, length + 1, visited)
        visited.delete(caller.id)
      }
    }
    walk(sink, 1, new Set([sink.id]))
  }
  return pairs
}

describe('lazy program graph: no edge-count or path-count cliffs', () => {
  test('source extraction keeps every resolved call edge (>8,000; formerly truncated)', () => {
    const files: Array<{ path: string; content: string }> = []
    let expectedCalls = 0
    // 4,000 routes (under the warned 5,000 mounted-route DoS bound) x 3 resolved calls = 12,000 call edges.
    for (let f = 0; f < 40; f += 1) {
      const lines = ["import express from 'express'", 'const app = express()']
      for (let r = 0; r < 100; r += 1) {
        const i = f * 100 + r
        lines.push(
          `export async function handler${i}(req: any, res: any) {`, `  return res.json(await service${i}(req.params.id))`, '}',
          `export async function service${i}(id: string) {`, `  return policy${i}(id)`, '}',
          `export async function policy${i}(id: string) {`, `  return repository${i}(id)`, '}',
          `export async function repository${i}(id: string) {`, `  return db.query("SELECT * FROM t${i} WHERE id = " + id)`, '}',
          `app.get('/api/r${i}/:id', handler${i})`,
        )
        expectedCalls += 3
      }
      files.push({ path: `services/api/src/routes/mod${f}.ts`, content: lines.join('\n') })
    }
    const graph = extractProgramGraph({ files })
    const callEdges = graph.edges.filter(edge => edge.kind === 'call').length
    assert.equal(callEdges, expectedCalls, `0 dropped call edges (expected ${expectedCalls}, got ${callEdges})`)
    assert.ok(callEdges > 10_000)
    const last = graph.routes.find(route => route.path === '/api/r3999/:id')
    assert.ok(last, 'last route extracted')
    const [path] = [...iterateRouteSinkPaths(graph, last.id)]
    assert.equal(path?.sinkKind, 'db_query', 'late route still reaches its sink past the old 8,000-edge cliff')
    assert.deepEqual(path?.chain.map(hop => hop.symbol).slice(1, 5), ['handler3999', 'service3999', 'policy3999', 'repository3999'])
  })

  test('route #9,500 of a >10,000-edge graph resolves its sink path in <50 ms with 0 dropped edges', () => {
    const graph = syntheticLayeredGraph(10_000, 4)
    const callEdges = graph.edges.filter(edge => edge.kind === 'call').length
    assert.ok(callEdges > 10_000, `call edges=${callEdges}`)
    // One-time O(E) lazy index build (first on-demand walk) stays linear; per-route resolution is then cheap.
    const coldStarted = performance.now()
    assert.equal([...iterateRouteSinkPaths(graph, 'route:0', { maxDepth: 8 })].length, 1)
    const coldMs = performance.now() - coldStarted
    assert.ok(coldMs < 1_000, `first walk incl. index build took ${coldMs.toFixed(1)} ms`)
    const started = performance.now()
    const paths = [...iterateRouteSinkPaths(graph, 'route:9500', { maxDepth: 8 })]
    const elapsedMs = performance.now() - started
    assert.ok(elapsedMs < 50, `route #9,500 sink walk took ${elapsedMs.toFixed(1)} ms`)
    assert.equal(paths.length, 1)
    assert.equal(paths[0]!.sinkId, 'sink:9500')
    assert.equal(paths[0]!.hops, 6, 'route -> handler -> 4 services -> sink (shortest, cycle ignored)')
    // The lazy index sees exactly the materialized edges.
    const index = programGraphIndex(graph)
    let indexed = 0
    for (const node of graph.nodes) indexed += index.calleesOf(node.id).length
    assert.equal(indexed, graph.edges.length, 'index drops 0 edges')
    assert.equal(index.callersOf('sink:9500').length, 1)
  })

  test('eager wrapper returns every pair (no 500-path cliff) and honors only explicit budgets', () => {
    const graph = syntheticLayeredGraph(1_200, 2)
    assert.equal(resolveRouteSinkPaths(graph).length, 1_200)
    assert.equal(resolveRouteSinkPaths(graph, { maxPaths: 7 }).length, 7)
    // Lazy: pulling the first path does not walk every route.
    const iterator = iterateRouteSinkPaths(graph)
    assert.equal(iterator.next().value?.routeId, 'route:0')
  })

  test('shortest-first walk matches the legacy backward walk pair set (depth + cross-service edges)', () => {
    const graph = extractProgramGraph({
      files: [
        {
          path: 'services/gateway/routes.ts',
          content: [
            "import express from 'express'",
            'const app = express()',
            'export async function createOrder(req: any, res: any) {',
            '  await fetch("http://billing:8080/internal/charge", { method: "POST", body: JSON.stringify(req.body) })',
            '  await orderQueue.add("order.settled", { id: req.body.id })',
            '  return res.json(await loadOrder(req.body.id))',
            '}',
            'async function loadOrder(id: string) { return readOrder(id) }',
            'async function readOrder(id: string) { return db.query("SELECT * FROM orders WHERE id = " + id) }',
            "app.post('/api/orders', requireAuth, createOrder)",
          ].join('\n'),
        },
        {
          path: 'services/billing/routes.ts',
          content: [
            "import express from 'express'",
            'const billingApp = express()',
            'export async function chargeAccount(req: any, res: any) {',
            '  const rows = await db.query("SELECT * FROM accounts WHERE id = " + req.body.id)',
            '  return res.json(rows)',
            '}',
            "billingApp.post('/internal/charge', chargeAccount)",
          ].join('\n'),
        },
        {
          path: 'services/worker/consumer.ts',
          content: [
            'export function handleOrderSettled(job: any) {',
            '  return execSync(job.cmd)',
            '}',
            'orderQueue.process("order.settled", handleOrderSettled)',
          ].join('\n'),
        },
      ],
    })
    for (const maxDepth of [1, 2, 3, 7]) {
      const lazy = new Set(resolveRouteSinkPaths(graph, { maxDepth }).map(path => `${path.routeId}|${path.sinkId}`))
      assert.deepEqual([...lazy].sort(), [...legacyRouteSinkPairs(graph, maxDepth)].sort(), `pair parity at maxDepth=${maxDepth}`)
    }
    const synthetic = syntheticLayeredGraph(50, 5)
    for (const maxDepth of [2, 5, 6, 8]) {
      const lazy = new Set(resolveRouteSinkPaths(synthetic, { maxDepth }).map(path => `${path.routeId}|${path.sinkId}`))
      assert.deepEqual([...lazy].sort(), [...legacyRouteSinkPairs(synthetic, maxDepth)].sort(), `synthetic pair parity at maxDepth=${maxDepth}`)
    }
  })
})

describe('Phase-0 lossless route hydration', () => {
  test('every one of 450 route-bound hypotheses is sliced (no 200 cap); on-demand slicing reaches any route', () => {
    const graph = syntheticLayeredGraph(450, 2)
    const hypotheses: CodeToRuntimeHypothesis[] = graph.routes.map(route => ({
      id: `hyp:sink:${route.id}`, kind: 'unauthenticated_sink', severity: 'critical', confidence: 0.62, framework: 'express',
      method: route.method, path: route.path, file: route.file, line: route.line, routeId: route.id,
      rationale: 'synthetic', evidence: [], probeClass: 'injection',
    }))
    const attached = attachCodeSlicesToPhase0Hypotheses({ graph, hypotheses })
    assert.equal(attached.summary.attached, 450)
    assert.equal(attached.summary.capped, 0)
    assert.equal(attached.summary.maxSlices, null)
    const late = attached.hypotheses[449]!
    assert.ok(late.codeSlice?.hops?.length, 'route #450 carries a slice with hops')
    assert.deepEqual(sliceRouteOnDemand(graph, 'route:449'), late.codeSlice)
  })

  test('runtime SPA/OpenAPI facts keep >200 rows and API dependencies resolve endpoints past row 500', async (t) => {
    const ORIGIN = 'https://portal.example.invalid'
    const SPA_ROUTES = 220
    const OPS = 220
    const { storage } = makeStore(t)
    const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
    const asset = run.candidates.find(c => run.approved.includes(c.id))!
    const worker = storage.makeWorker(run, 'threat_model', asset, 'Phase-0 Recon', 'Map runtime surface', { sourceOrigins: [ORIGIN] })

    // 620 stored endpoints; the dependency endpoints have the lowest risk, so they sort past the first 500-row page.
    for (let i = 0; i < 618; i += 1) {
      storage.upsertEndpoint({ runId, origin: ORIGIN, method: 'GET', pathTemplate: `/seed/e${i}`, source: 'spa_crawl', riskScore: 90 })
    }
    const producer = storage.upsertEndpoint({ runId, origin: ORIGIN, method: 'POST', pathTemplate: '/zz/producer', source: 'spa_crawl', riskScore: 0 })
    const consumer = storage.upsertEndpoint({ runId, origin: ORIGIN, method: 'GET', pathTemplate: '/zz/consumer/:id', source: 'spa_crawl', riskScore: 0 })
    storage.recordApiDependency({ runId, producerEndpointId: producer.id, consumerEndpointId: consumer.id, resourceKey: 'itemId' })

    // 10 bundle chunks x 22 router-table routes: >200 runtime SPA routes merged across chunks.
    const CHUNKS = 10
    const chunkJs = (k: number) => [
      'const routes = [',
      ...Array.from({ length: SPA_ROUTES / CHUNKS }, (_, i) => `  { path: '/section${k * 100 + i}/view', requiredRoles: ['member'] },`),
      '];',
      "async function loadItem(id) { return fetch('/api/v1/items/' + id, { method: 'GET' }) }",
    ].join('\n')
    const openApi = JSON.stringify({
      openapi: '3.0.3',
      security: [{ bearerAuth: [] }],
      paths: Object.fromEntries(Array.from({ length: OPS }, (_, i) => [`/api/v1/items${i}`, { get: { operationId: `listItems${i}`, responses: { 200: { description: 'ok' } } } }])),
    })
    const exchange = (method: string, pathAndQuery: string, status: number, mediaType: string, body: string): BrokerExchangeResult => ({
      origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method, pathAndQuery, reqHeaders: {}, status,
      respHeaders: { 'content-type': mediaType }, setCookies: [], mediaType, body, bodyPreview: body.slice(0, 256),
      bodyBytes: Buffer.byteLength(body, 'utf8'), bodyTruncated: false, bodySha256: '0'.repeat(64), durationMs: 1, personaHandle: null,
      observation: { origin: ORIGIN, finalOrigin: ORIGIN, status, headers: { 'content-type': mediaType }, setCookies: [], bodyPreview: body.slice(0, 256), bodyBytes: Buffer.byteLength(body, 'utf8') },
    } as unknown as BrokerExchangeResult)
    const broker = {
      async executeHttp(req: { method?: string; pathAndQuery: string }): Promise<BrokerExchangeResult> {
        const method = (req.method ?? 'GET').toUpperCase()
        if (req.pathAndQuery === '/') return exchange(method, '/', 200, 'text/html', `<html><body>${Array.from({ length: CHUNKS }, (_, k) => `<script src="/assets/chunk${k}.js"></script>`).join('')}<a href="/section0/view">Home</a></body></html>`)
        const chunk = /^\/assets\/chunk(\d+)\.js$/.exec(req.pathAndQuery)
        if (chunk) return exchange(method, req.pathAndQuery, 200, 'application/javascript', chunkJs(Number(chunk[1])))
        if (req.pathAndQuery === '/openapi.json') return exchange(method, req.pathAndQuery, 200, 'application/json', openApi)
        return exchange(method, req.pathAndQuery, 404, 'text/plain', 'not found')
      },
    } as unknown as RequestBroker
    const grant = { canRead: () => true, canWrite: () => true, personas: new Map() } as unknown as Grant

    const recon = await runPhase0Recon({
      storage, runId, scopeRevision: run.scopeRevision, tier: 2, origins: [ORIGIN], budgetRequests: 600,
      broker, grant, signal: new AbortController().signal, assignmentId: worker.id,
    })
    assert.ok((recon.runtimeSpaRoutes?.length ?? 0) > 200, `runtime SPA routes=${recon.runtimeSpaRoutes?.length}`)
    assert.ok((recon.runtimeOpenApiOperations?.length ?? 0) >= OPS, `runtime OpenAPI ops=${recon.runtimeOpenApiOperations?.length}`)

    const facts = storage.listFacts(runId, { includeTainted: false, limit: 1000 })
    const factData = (subkind: string) => facts.filter(f => f.data?.subkind === subkind).map(f => f.data as Record<string, unknown>)
    const spaRows = factData('runtime_spa_routes').flatMap(d => (Array.isArray(d.spaRoutes) ? d.spaRoutes : []))
    const opRows = factData('runtime_openapi_catalog').flatMap(d => (Array.isArray(d.openApiOperations) ? d.openApiOperations : []))
    assert.equal(spaRows.length, recon.runtimeSpaRoutes!.length, 'SPA fact keeps every runtime route (no 40 cap)')
    assert.ok(spaRows.length > 200)
    assert.ok(opRows.length >= OPS, `OpenAPI fact keeps every operation (no 120 cap): ${opRows.length}`)
    const deps = factData('runtime_api_dependencies').flatMap(d => (Array.isArray(d.apiDependencies) ? d.apiDependencies : [])) as Array<{ producer?: string }>
    assert.ok(deps.some(dep => dep.producer === 'POST /zz/producer'), 'dependency endpoints past the first 500 rows are resolved')
  })
})
