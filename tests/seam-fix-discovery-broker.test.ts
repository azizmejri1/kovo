/**
 * Discovery / broker seam wiring: RouteGuardIR (`code-routes`) surface persisted before Phase-0 completes,
 * repo-relative `codeLocation`s, the production `OriginBudgetBreaker`, `OperationLedger` -> endpoints fold,
 * and the worker TS-AST `apiSurface` (tRPC link bases + read-only APQ hashes) reaching Phase-0.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { decodeOperationIntent, operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import { RequestBroker, type BrokerHttpRequest, type Grant } from '../src/server/boundary/transport/broker.ts'
import { resolveRunOriginBudgetBreaker } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { codeRoutesProviders, repoQualifiedPath, repoRelativeCodeLocation } from '../src/server/discovery/providers/code-routes.ts'
import { foldOperationLedgerIntoSurface, runPhase0DiscoverySpi, type Phase0SurfaceClassifier } from '../src/server/discovery/providers/index.ts'
import { crawlStateGraph, runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { createBroker } from '../src/server/execution.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, makeTempDir, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://app.seam.test'
const MOUNT = 'local/c433edf3b24fc1f6'

const GIN_MAIN = `
package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	api := r.Group("/api", RequestID())
	{
		v1 := api.Group("/v1")
		v1.GET("/users/:id", handlers.GetUser)
		v1.POST("/users", handlers.CreateUser)
	}
	r.Run(":8080")
}
`

const EXPRESS_APP = `import express from 'express'
const app = express()
app.get('/api/health', (req, res) => res.json({ ok: true }))
app.delete('/api/orders/:orderId', (req, res) => res.json({ deleted: req.params.orderId }))
export default app
`

const GQL_QUERY = 'query SeamMe { me { id } }'
const BUNDLE = `
import { createTRPCProxyClient, httpBatchLink } from '@trpc/client'
const client = createTRPCProxyClient({ links: [httpBatchLink({ url: '/api/trpc' })] })
export const load = () => trpc.account.profile.useQuery({})
export const ME = ${JSON.stringify(GQL_QUERY)}
`

function grantFor(origins: readonly string[]): Grant {
  const allowed = new Set(origins)
  return {
    runId: 'seam-fix', scopeRevision: 1, tier: 1, allowLocalLab: true, origin: origins[0], maxRpsPerOrigin: 1000,
    canRead: (origin: string) => allowed.has(origin), canWrite: () => false, canUseAuth: () => false, audit: () => undefined,
  } as unknown as Grant
}

const CLASSIFY: Phase0SurfaceClassifier = { riskOf: () => 50, isCsrf: () => false, isObjectId: n => /id$/i.test(n), isUseful: n => n.length > 0 }

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(root, rel, '..'), { recursive: true })
    writeFileSync(join(root, rel), content, 'utf8')
  }
}

function withEnv(t: TestContext, key: string, value: string): void {
  const prior = process.env[key]
  process.env[key] = value
  t.after(() => { if (prior === undefined) delete process.env[key]; else process.env[key] = prior })
}

function recordLedger(runId: string, url: string, method: string, disposition: 'sent' | 'denied_policy' | 'failed_network', body: string | null = null, contentType = 'application/json'): void {
  const intent = decodeOperationIntent({ url: new URL(url), method, headers: body ? { 'content-type': contentType } : {}, body, secrets: [] })
  operationLedgerForRun(runId).record(intent, { persona: null, stateId: 'state0', disposition, source: 'wire', ...(disposition === 'denied_policy' ? { denyReason: 'write_tier' } : {}) })
}

describe('discovery/broker seam wiring', () => {
  test('KOVO_ROUTE_IR_V2 accepts 1/true/on/yes and repo-relative code locations never double the mount prefix', () => {
    for (const on of ['1', 'true', 'TRUE', 'on', 'yes', ' Yes ']) assert.equal(codeRoutesProviders({ root: '/r' }, { KOVO_ROUTE_IR_V2: on }).length, 1, on)
    for (const off of ['0', 'off', 'no', '', 'enabled']) assert.equal(codeRoutesProviders({ root: '/r' }, { KOVO_ROUTE_IR_V2: off }).length, 0, off)
    assert.equal(codeRoutesProviders({}, { KOVO_ROUTE_IR_V2: '1' }).length, 0, 'no repository source -> no provider')

    const loc = repoRelativeCodeLocation(`${MOUNT}/apps/web/app/api/route.ts`, ['acme/api', MOUNT])
    assert.deepEqual(loc, { repo: MOUNT, file: 'apps/web/app/api/route.ts' })
    assert.equal(repoQualifiedPath(loc), `${MOUNT}/apps/web/app/api/route.ts`)
    const unmounted = repoRelativeCodeLocation('packages/server/main.ts', [MOUNT])
    assert.deepEqual(unmounted, { repo: 'packages', file: 'packages/server/main.ts' })
    assert.equal(repoQualifiedPath(unmounted), 'packages/server/main.ts')
  })

  test('in-memory sourceFiles satisfy the repo requirement and the SPI returns its merged delta', async t => {
    withEnv(t, 'KOVO_ROUTE_IR_V2', 'true')
    const summary = await runPhase0DiscoverySpi({
      runId: 'seam-spi', origins: [ORIGIN], broker: new RequestBroker({ resolve: async () => [] }), grant: grantFor([ORIGIN]),
      signal: new AbortController().signal, maxRequests: 0, sourceFiles: new Map([[`${MOUNT}/cmd/server/main.go`, GIN_MAIN]]),
    })
    assert.ok(summary.providers.ran.includes('code-routes'), JSON.stringify(summary.providers))
    const ep = summary.delta.endpoints.find(e => e.method === 'GET' && e.routeTemplate === '/api/v1/users/:id')
    assert.ok(ep, 'RouteGuardIR record projected onto the delta')
    assert.ok(summary.delta.params.some(p => p.routeTemplate === '/api/v1/users/:id' && p.name === 'id' && p.location === 'path'))
  })

  test('operation-ledger fold: sent + denied rows land at their true origin; failed / out-of-scope rows never do', t => {
    const runId = 'seam-ledger-run'
    t.after(() => runAllRunDisposers(runId))
    const API = 'http://api.seam.test'
    recordLedger(runId, `${API}/v2/invoices/42?expand=lines`, 'GET', 'sent')
    recordLedger(runId, `${ORIGIN}/api/admin/users`, 'POST', 'denied_policy', JSON.stringify({ email: 'x', roleId: 1 }))
    recordLedger(runId, `${ORIGIN}/api/flaky`, 'GET', 'failed_network')
    recordLedger(runId, 'http://evil.example/collect', 'POST', 'sent', JSON.stringify({ a: 1 }))
    recordLedger(runId, `${ORIGIN}/graphql`, 'POST', 'sent', JSON.stringify({ query: 'query Q($v: ID!) { node(id: $v) { id } }', variables: { v: '1' } }))
    const endpoints: string[] = []
    const params: string[] = []
    const storage = {
      upsertEndpoint: (input: { origin: string; method: string; pathTemplate: string; source: string }) => {
        endpoints.push(`${input.origin} ${input.method} ${input.pathTemplate} ${input.source}`)
        return { id: `ep-${endpoints.length}` }
      },
      upsertEndpointParam: (input: { location: string; name: string; source: string; isObjectId?: boolean }) => { params.push(`${input.location}:${input.name}:${input.source}:${String(input.isObjectId)}`) },
      event: () => undefined,
    } as unknown as Pick<Store, 'upsertEndpoint' | 'upsertEndpointParam' | 'event'>
    const fold = foldOperationLedgerIntoSurface({
      storage, runId, origins: [ORIGIN, API], broker: new RequestBroker({ resolve: async () => [] }), grant: grantFor([ORIGIN, API]),
      signal: new AbortController().signal, maxRequests: 0, classify: CLASSIFY,
    })
    assert.deepEqual(endpoints.sort(), [
      `${API} GET /v2/invoices/:id spa_crawl`,
      `${ORIGIN} POST /api/admin/users spa_crawl`,
      `${ORIGIN} POST /graphql spa_crawl`,
    ])
    assert.deepEqual(params.sort(), ['json:email:operation_ledger:false', 'json:roleId:operation_ledger:true', 'query:expand:operation_ledger:false'], 'GraphQL variables never become top-level params')
    assert.deepEqual(fold, { rows: 5, endpoints: 3, params: 3, truncated: false })
  })

  test('Phase-0 persists RouteGuardIR + ledger surface BEFORE completion, repo-relative codeLocations, AST tRPC bases + APQ hashes', async t => {
    withEnv(t, 'KOVO_ROUTE_IR_V2', 'on')
    const reposDir = makeTempDir(t, 'seam-repos-')
    writeTree(reposDir, {
      [`${MOUNT}/cmd/server/main.go`]: GIN_MAIN,
      [`${MOUNT}/apps/api/src/app.ts`]: EXPRESS_APP,
      [`${MOUNT}/package.json`]: JSON.stringify({ name: 'seam', dependencies: { express: '^4' } }),
    })
    const staticSnapshot = buildStaticWorkspaceSnapshot(reposDir, { maxFiles: 50 })
    const { storage } = makeStore(t, 'seam-phase0-db-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 1 })
    t.after(() => runAllRunDisposers(setup.runId))
    recordLedger(setup.runId, `${ORIGIN}/api/ledger-only/7`, 'PATCH', 'denied_policy', JSON.stringify({ status: 'x' }))

    const order: string[] = []
    const traced = new Proxy(storage, {
      get: (target, prop, recv) => {
        const value = Reflect.get(target, prop, recv)
        if (prop === 'updateRunPhase0Completed') return (...args: unknown[]) => { order.push('phase0_completed'); return (value as (...a: unknown[]) => unknown).apply(target, args) }
        if (prop === 'upsertEndpointParam') return (input: { source: string }) => { if (input.source === 'code-routes') order.push('code_routes_param'); return (value as (i: unknown) => unknown).call(target, input) }
        return typeof value === 'function' ? value.bind(target) : value
      },
    }) as Store

    let seq = 0
    const respond = (req: BrokerHttpRequest, status: number, mediaType: string, body: string) => ({
      id: `ex-${++seq}`, origin: req.origin, method: req.method, pathAndQuery: req.pathAndQuery, status, mediaType, respHeaders: { 'content-type': mediaType },
      reqHeaders: req.headers ?? {}, body, bodyPreview: body.slice(0, 512), bodySha256: '0'.repeat(64), truncated: false, elapsedMs: 1,
      redirectPaths: [], redirectOrigins: [req.origin], finalOrigin: req.origin, finalPathAndQuery: req.pathAndQuery, personaHandle: null,
    })
    const broker = {
      executeHttp: async (req: BrokerHttpRequest) => req.pathAndQuery === '/' ? respond(req, 200, 'text/html', '<html><body><script src="/app.js"></script></body></html>')
        : req.pathAndQuery === '/app.js' ? respond(req, 200, 'application/javascript', BUNDLE)
          : respond(req, 404, 'text/plain', 'nope'),
    } as unknown as RequestBroker
    const visits: Array<Record<string, unknown>> = []
    const browser = {
      visitPage: async (req: Record<string, unknown>) => { visits.push(req); throw new Error('fake browser: no page') },
    }
    const res = await runPhase0Recon({
      storage: traced, runId: setup.runId, scopeRevision: setup.run.scopeRevision, tier: 1, origins: [ORIGIN], reposDir, staticSnapshot,
      broker,
      browser: browser as never, grant: grantFor([ORIGIN]), signal: AbortSignal.timeout(30_000), perOriginCap: 200, budgetRequests: 400,
    })

    // (1) RouteGuardIR surface is persisted before Phase-0 is marked complete.
    const completedAt = order.indexOf('phase0_completed')
    assert.ok(completedAt > 0 && order.slice(0, completedAt).includes('code_routes_param'), order.join(','))
    assert.ok((res.discoverySpi?.persisted.spi.endpoints ?? 0) > 0, JSON.stringify(res.discoverySpi?.persisted))
    const endpoints = storage.listEndpoints(setup.runId, { limit: 500 })
    const ginUser = endpoints.find(ep => ep.method === 'GET' && ep.pathTemplate === '/api/v1/users/:id')
    assert.ok(ginUser, 'code-routes endpoint persisted')
    assert.deepEqual({ repo: ginUser.codeLocation?.repo, file: ginUser.codeLocation?.file }, { repo: MOUNT, file: 'cmd/server/main.go' })
    assert.ok(storage.listEndpointParams(setup.runId).some(p => p.endpointId === ginUser.id && p.name === 'id' && p.location === 'path'))

    // (2) Every recorded codeLocation is repo-relative (AST + regex + code-routes), never `local/<hash>/...`.
    const located = endpoints.filter(ep => ep.codeLocation)
    assert.ok(located.some(ep => ep.pathTemplate === '/api/orders/:orderId'), 'AST route persisted')
    for (const ep of located) {
      assert.equal(ep.codeLocation!.repo, MOUNT, `${ep.method} ${ep.pathTemplate}`)
      assert.ok(!ep.codeLocation!.file.startsWith('local/'), `${ep.method} ${ep.pathTemplate}: ${ep.codeLocation!.file}`)
    }

    // (4) The operation ledger folds into endpoints (true origin, denied intent included).
    assert.ok(endpoints.some(ep => ep.method === 'PATCH' && ep.pathTemplate === '/api/ledger-only/:id' && ep.source === 'spa_crawl'))
    assert.ok((res.discoverySpi?.persisted.ledger.endpoints ?? 0) >= 1)

    // (5) AST tRPC link base suppresses the legacy `/trpc/<router>.<proc>` guess; read-only APQ hashes reach the crawl.
    const paths = endpoints.map(ep => ep.pathTemplate)
    assert.ok(!paths.includes('/trpc/account.profile'), `legacy tRPC guess must be skipped: ${paths.join(' ')}`)
    assert.ok(paths.includes('/api/trpc/account.profile'), 'AST-bound tRPC call kept')
    assert.ok(visits.length > 0, 'Phase-0 browser crawl ran')
    const hashes = visits[0]!.apqVerifiedReadOnlyHashes as ReadonlySet<string> | undefined
    assert.ok(hashes?.has(createHash('sha256').update(GQL_QUERY).digest('hex')), 'bundle-verified read-only APQ hash forwarded to the browser visit')
  })

  test('crawlStateGraph forwards bundle-verified APQ hashes on every visit request', async t => {
    const { storage } = makeStore(t, 'seam-crawl-db-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 1 })
    const visits: Array<Record<string, unknown>> = []
    const hashes = new Set(['a'.repeat(64)])
    await crawlStateGraph({
      storage, runId: setup.runId, scopeRevision: 1, origin: ORIGIN, maxPages: 1, grant: grantFor([ORIGIN]), signal: AbortSignal.timeout(5_000),
      browser: { visitPage: async (req: Record<string, unknown>) => { visits.push(req); throw new Error('fake browser') } } as never,
      apqVerifiedReadOnlyHashes: hashes,
    })
    assert.ok(visits.length >= 1)
    assert.equal(visits[0]!.apqVerifiedReadOnlyHashes, hashes)
  })

  test('production createBroker constructs the run-scoped OriginBudgetBreaker (pre-dial wire budget + tarpit)', async t => {
    const server = createServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok') })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => server.close())
    withEnv(t, 'KOVO_NETWORK_FIXTURE', `http://127.0.0.1:${(server.address() as AddressInfo).port}`)
    const { storage } = makeStore(t, 'seam-broker-db-')
    const broker = createBroker({ storage, canaryBroker: new CanaryBroker({ storage }) })
    const runId = 'seam-broker-run'
    t.after(() => runAllRunDisposers(runId))
    assert.equal(resolveRunOriginBudgetBreaker(runId), undefined)
    const origin = 'https://app.example.com'
    const out = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/', runId }, grantFor([origin]), AbortSignal.timeout(5_000))
    assert.equal(out.status, 200)
    const breaker = resolveRunOriginBudgetBreaker(runId)
    assert.ok(breaker, 'a real production dial registers the run-scoped breaker')
    assert.ok(breaker.remaining(origin) < 5_000, 'the dial was debited from the per-origin wire budget')
  })
})
