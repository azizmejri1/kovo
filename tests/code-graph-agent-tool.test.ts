/**
 * `code_graph` agent tool: bounded, zero-shell CodeGraphPort queries dispatched through `executeOracleToolAction`.
 * Covers all five actions on the mechanism-kit apps (Ruby `railforge`, PHP `laradesk`, TS `edgekit`), fail-closed
 * root/arg handling, result + byte caps, path-jail sanitization of adapter output, and per-run disposal.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { CodeGraphPort } from '../src/server/discovery/graph/code-graph-port.ts'
import type { Assignment, Run } from '../src/server/store.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { createCodeGraphToolSession, type CodeGraphToolSession } from '../src/server/engine/code-graph-tool.ts'
import type { V9LiveMetrics, V9LiveSeamHost } from '../src/server/engine/live-adapters.ts'
import { createV9LiveOracleHandlers, executeOracleToolAction, isOracleToolAction } from '../src/server/engine/oracle-tool-handlers.ts'

const KIT = resolve(import.meta.dirname, 'fixtures/mechanism-kit-twins')
const ORIGIN = 'http://127.0.0.1:4810'
const asset = { assetId: 'a1', origins: [ORIGIN], routes: [], invariants: [] } as unknown as CrownJewelAsset

type Json = Record<string, any>

async function call(session: CodeGraphToolSession | null, args: Record<string, unknown>): Promise<Json> {
  const ctx = { allowedOrigins: [ORIGIN], oracleHandlers: session ? { codeGraph: session } : null, confirmed: [], notes: [] }
  const out = await executeOracleToolAction(ctx, asset, { tool: 'code_graph', ...args } as never)
  return JSON.parse(out) as Json
}

const kit = (app: string) => createCodeGraphToolSession({ repoRoot: resolve(KIT, app) })

test('code_graph is recognised as an oracle tool action', () => {
  assert.equal(isOracleToolAction({ tool: 'code_graph' }), true)
  assert.equal(isOracleToolAction({ tool: 'repo_bash' }), false)
})

test('Ruby railforge: route_handler, middleware_chain, definitions and callers', async () => {
  const s = kit('railforge/vulnerable')
  const route = await call(s, { action: 'route_handler', routeHint: 'DELETE /memberships/12' })
  assert.equal(route.ok, true)
  assert.equal(route.wireSent, false)
  assert.equal(route.results[0].handler, 'MembershipsController#destroy')
  assert.equal(route.results[0].handlerFile, 'app/controllers/memberships_controller.rb')
  assert.deepEqual(route.results[0].middleware, ['authenticate!', 'require_owner!'])

  const chain = await call(s, { action: 'middleware_chain', file: 'app/controllers/memberships_controller.rb', symbol: 'update_role' })
  assert.deepEqual(chain.results.map((r: Json) => [r.name, r.scope, r.file]), [['authenticate!', 'class', 'app/controllers/application_controller.rb']])

  const defs = await call(s, { action: 'definitions', symbol: 'current_org', language: 'ruby' })
  assert.deepEqual(defs.results.map((d: Json) => [d.file, d.container]), [['app/controllers/application_controller.rb', 'ApplicationController']])

  const callers = await call(s, { action: 'callers', symbol: 'current_org', maxResults: 25 })
  const sites = callers.results.map((c: Json) => `${c.file}:${c.caller}`)
  assert.ok(sites.includes('app/controllers/memberships_controller.rb:update_role'), sites.join(','))
  for (const r of callers.results as Json[]) assert.ok(!r.file.startsWith('/') && !r.file.includes('..'), r.file)
})

test('PHP laradesk: Laravel group middleware and Controller@action handlers', async () => {
  const s = kit('laradesk/vulnerable')
  const [promote] = (await call(s, { action: 'route_handler', routeHint: 'POST /members/5/promote' })).results as Json[]
  assert.equal(promote?.framework, 'laravel')
  assert.equal(promote?.handlerFile, 'app/Http/Controllers/MemberController.php')
  assert.deepEqual(promote?.middleware, ['auth:sanctum'])
  const defs = await call(s, { action: 'definitions', symbol: 'TicketController.move', language: 'php' })
  assert.equal(defs.results[0].file, 'app/Http/Controllers/TicketController.php')
  assert.equal((await call(s, { action: 'definitions', symbol: 'TicketController.move', language: 'ruby' })).total, 0)
})

test('TS edgekit: tRPC/server-action routes and stats', async () => {
  const s = kit('edgekit/vulnerable')
  const [create] = (await call(s, { action: 'route_handler', routeHint: '/trpc/task.create' })).results as Json[]
  assert.deepEqual([create?.framework, create?.method, create?.handlerFile], ['trpc', 'POST', 'server/trpc.ts'])
  const [act] = (await call(s, { action: 'route_handler', routeHint: 'changeMemberRole' })).results as Json[]
  assert.deepEqual([act?.framework, act?.handlerFile], ['next-action', 'server/actions.ts'])
  const stats = await call(s, { action: 'stats' })
  assert.equal(stats.ok, true)
  assert.equal(stats.stats.truncated, false)
  assert.deepEqual(stats.stats.languages, ['typescript'])
  assert.ok(stats.stats.filesIndexed >= 4 && stats.stats.symbolsIndexed > 0)
  assert.equal(JSON.stringify(stats).includes(KIT), false, 'absolute repo root never leaks into output')
})

test('missing / relative / non-directory repo roots fail closed', async () => {
  for (const repoRoot of [undefined, null, '', 'tests/fixtures/mechanism-kit-twins', resolve(KIT, 'does-not-exist'), resolve(KIT, 'edgekit/vulnerable/server/trpc.ts')]) {
    const out = await call(createCodeGraphToolSession({ repoRoot }), { action: 'stats' })
    assert.deepEqual([out.ok, out.errorCode, out.wireSent], [false, 'REPO_ROOT_UNAVAILABLE', false], String(repoRoot))
  }
  const unconfigured = await call(null, { action: 'stats' })
  assert.deepEqual([unconfigured.ok, unconfigured.errorCode], [false, 'CODE_GRAPH_UNAVAILABLE'])
})

test('invalid actions and arguments are rejected before the index is built', async () => {
  let builds = 0
  const s = createCodeGraphToolSession({ repoRoot: KIT, build: () => { builds++; throw new Error('must not build') } })
  const bad: Array<Record<string, unknown>> = [
    {}, { action: 'grep' }, { action: 'definitions' }, { action: 'definitions', symbol: 'a b' }, { action: 'callers', symbol: 42 },
    { action: 'definitions', symbol: 'x', language: 'cobol' }, { action: 'definitions', symbol: 'x', maxResults: 'all' },
    { action: 'route_handler' }, { action: 'middleware_chain', symbol: 'x' }, { action: 'middleware_chain', symbol: 'x', file: '/etc/passwd' },
    { action: 'middleware_chain', symbol: 'x', file: '../../secrets.rb' }, { action: 'middleware_chain', symbol: 'x', file: 'a/../../b.rb' },
    { action: 'definitions', symbol: 'x'.repeat(201) },
  ]
  for (const args of bad) {
    const out = await call(s, args)
    assert.deepEqual([out.ok, out.errorCode], [false, 'INVALID_TOOL_ARGS'], JSON.stringify(args).slice(0, 80))
  }
  assert.equal(builds, 0)
})

test('result count cap (<= 25) and 16 KB output cap are enforced', async () => {
  const s = createCodeGraphToolSession({ repoRoot: KIT })
  const three = await call(s, { action: 'callers', symbol: 'current_org', maxResults: 3 })
  assert.deepEqual([three.results.length, three.resultCap, three.truncatedResults, three.total], [3, 3, true, 4])
  const clamped = await call(s, { action: 'callers', symbol: 'current_org', maxResults: 500 })
  assert.equal(clamped.resultCap, 25)
  assert.equal(clamped.truncatedResults, false)
  assert.ok(clamped.results.length > 3 && clamped.results.length <= 25)

  const many = Array.from({ length: 40 }, (_, i) => ({ callee: 'f', caller: 'g', language: 'typescript', file: `src/f${i}.ts`, line: i + 1 }))
  const wide = createCodeGraphToolSession({ repoRoot: KIT, build: () => fakePort({ findCallers: () => many as never }) })
  const capped = await call(wide, { action: 'callers', symbol: 'f', maxResults: 25 })
  assert.deepEqual([capped.results.length, capped.truncatedResults], [25, true])
  assert.equal((await call(wide, { action: 'callers', symbol: 'f' })).results.length, 10)

  // Per-field clipping (300 chars) alone cannot bound route rows with long middleware lists: the byte cap must kick in.
  const mw = Array.from({ length: 30 }, (_, i) => `${i}-${'m'.repeat(5_000)}`)
  const routes = Array.from({ length: 40 }, (_, i) => ({ framework: 'express', method: 'GET', path: `/r/${i}`, handler: 'h', file: `src/r${i}.ts`,
    line: i + 1, language: 'typescript', middleware: mw }))
  const fat = createCodeGraphToolSession({ repoRoot: KIT, build: () => fakePort({ resolveRouteHandler: () => routes as never }) })
  const out = await call(fat, { action: 'route_handler', routeHint: '/r/1', maxResults: 25 })
  assert.ok(Buffer.byteLength(JSON.stringify(out)) <= 16 * 1024)
  assert.ok(out.results.length > 0 && out.results.length < 25, String(out.results.length))
  assert.equal(out.truncatedResults, true)
  assert.ok(out.results.every((r: Json) => r.middleware.length === 25 && r.middleware.every((m: string) => m.length <= 301)))
})

test('adapter rows outside the repo root are dropped; in-root absolute paths are re-rooted', async () => {
  const rows = [
    { symbol: 'x', kind: 'function', language: 'go', file: '/etc/shadow', line: 1 },
    { symbol: 'x', kind: 'function', language: 'go', file: '../outside/x.go', line: 2 },
    { symbol: 'x', kind: 'function', language: 'go', file: `${KIT}/edgekit/runtime.ts`, line: 3 },
    { symbol: 'x', kind: 'function', language: 'go', file: 'cmd/./x.go', line: 4 },
  ]
  const s = createCodeGraphToolSession({ repoRoot: KIT, build: () => fakePort({ findDefinitions: () => rows as never }) })
  const out = await call(s, { action: 'definitions', symbol: 'x' })
  assert.deepEqual(out.results.map((r: Json) => r.file), ['edgekit/runtime.ts', 'cmd/x.go'])
  assert.equal(out.droppedUnsafePaths, 2)
})

test('index is built once per session, released on dispose, and isolated across runs', async () => {
  let builds = 0
  const mk = () => createCodeGraphToolSession({ repoRoot: KIT, build: () => { builds++; return fakePort({}) } })
  const runA = mk()
  assert.equal(runA.cached, false)
  await call(runA, { action: 'stats' })
  await call(runA, { action: 'definitions', symbol: 'x' })
  assert.deepEqual([builds, runA.cached], [1, true])
  runA.dispose(); runA.dispose()
  assert.deepEqual([runA.cached, runA.disposed], [false, true])
  assert.equal((await call(runA, { action: 'stats' })).errorCode, 'CODE_GRAPH_DISPOSED')
  const runB = mk()
  assert.equal((await call(runB, { action: 'stats' })).ok, true)
  assert.equal(builds, 2)
})

test('index failures fail closed without leaking error text', async () => {
  const s = createCodeGraphToolSession({ repoRoot: KIT, build: () => { throw new Error(`boom at ${KIT}`) } })
  const out = await call(s, { action: 'stats' })
  assert.deepEqual([out.ok, out.errorCode], [false, 'CODE_GRAPH_ERROR'])
  assert.equal(JSON.stringify(out).includes(KIT), false)
})

test('live oracle handlers carry a run-scoped code_graph session bound to the run repo root', async () => {
  const deps = {
    host: { storage: { event: () => {} }, broker: {}, canaryBroker: {}, signal: new AbortController().signal } as unknown as V9LiveSeamHost,
    run: { id: 'run-code-graph' } as Run, assignment: { id: 'asg-1' } as Assignment,
    grant: { canRead: () => true, secrets: [] } as unknown as Grant, secrets: [],
    metrics: { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: 0, terminationReason: 'completed' } as V9LiveMetrics,
    approvedOrigins: [ORIGIN], verifyBackend: null,
  }
  const live = createV9LiveOracleHandlers({ ...deps, repoRoot: resolve(KIT, 'railforge/vulnerable') })
  assert.ok(live.codeGraph)
  assert.equal((await call(live.codeGraph, { action: 'stats' })).stats.languages.includes('ruby'), true)
  live.codeGraph.dispose()
  const blackBox = createV9LiveOracleHandlers(deps)
  assert.equal((await call(blackBox.codeGraph!, { action: 'stats' })).errorCode, 'REPO_ROOT_UNAVAILABLE')
})

function fakePort(over: Partial<CodeGraphPort>): CodeGraphPort {
  return {
    findDefinitions: () => [], findCallers: () => [], resolveRouteHandler: () => [], traceMiddlewareChain: () => [],
    stats: () => ({ filesIndexed: 1, symbolsIndexed: 1, languages: ['typescript'], truncated: false }),
    ...over,
  }
}
