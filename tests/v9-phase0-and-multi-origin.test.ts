/**
 * v9 live black-box regressions (StatusGator public scan):
 * 1. `triageCrownJewelAssets` partitions stemless `domain_misc` routes (bare `GET /`) per approved HTTP
 *    origin instead of collapsing N hosts into one `asset_domain_misc`; single-origin behavior unchanged.
 * 2. Mixed Phase-0 route tables across several origins give every origin asset coverage, even when
 *    `maxAssets` is tight.
 * 3. `ExecReconPlanner.runPhase0IfNeeded` (run before v9 Option 7 on unseeded black-box scans) persists
 *    `phase0CompletedAt` and is a request-free no-op on the v9 -> v8 fallback re-entry.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import { RequestBroker, type BrokerExchangeResult, type BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { triageCrownJewelAssets } from '../src/server/v9/asset-triage.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PRINCIPALS: GridPrincipal[] = [
  { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]

function route(origin: string, method: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `${origin} ${method} ${pathTemplate}`,
    origin,
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: method !== 'GET',
    isAuthInfra: false,
    authoritative: true,
  }
}

const STATUS_ORIGINS = [
  'https://statusgator.com',
  'https://archive.statusgator.com',
  'https://assets.statusgator.com',
  'https://blog.statusgator.com',
  'https://staging.statusgator.com',
  'https://staging2.blog1.statusgator.com',
  'https://static-dev.statusgator.com',
  'https://vendr-production.statusgator.com',
  'https://zoominfo-dashboard.statusgator.com',
]

function coveredOrigins(assets: ReturnType<typeof triageCrownJewelAssets>): Set<string> {
  return new Set(assets.flatMap(asset => asset.origins))
}

describe('triageCrownJewelAssets per-origin domain_misc partition', () => {
  test('9 approved origins with bare GET / produce 9 distinct per-origin assets, not one asset_domain_misc', () => {
    const assets = triageCrownJewelAssets({
      routes: STATUS_ORIGINS.map(origin => route(origin, 'GET', '/')),
      principals: PRINCIPALS,
      maxAssets: 16,
    })
    assert.equal(assets.length, 9)
    assert.ok(!assets.some(asset => asset.assetId === 'asset_domain_misc'))
    assert.equal(new Set(assets.map(asset => asset.assetId)).size, 9)
    for (const asset of assets) {
      assert.equal(asset.origins.length, 1, `${asset.assetId} must cover exactly one origin`)
      assert.ok(asset.assetId.startsWith('asset_domain_misc_'), asset.assetId)
      assert.equal(asset.assetId, `asset_${asset.category}`)
    }
    assert.deepEqual([...coveredOrigins(assets)].sort(), [...STATUS_ORIGINS].sort())
    const byOrigin = new Map(assets.map(asset => [asset.origins[0], asset.assetId]))
    assert.equal(byOrigin.get('https://staging2.blog1.statusgator.com'), 'asset_domain_misc_staging2_blog1_statusgator_com')
    assert.equal(byOrigin.get('https://statusgator.com'), 'asset_domain_misc_statusgator_com')
  })

  test('default asset budget still picks distinct per-origin assets (bounded by maxAssets)', () => {
    const assets = triageCrownJewelAssets({ routes: STATUS_ORIGINS.map(origin => route(origin, 'GET', '/')), principals: PRINCIPALS })
    assert.equal(assets.length, 8)
    assert.equal(coveredOrigins(assets).size, 8)
    const tight = triageCrownJewelAssets({ routes: STATUS_ORIGINS.map(origin => route(origin, 'GET', '/')), principals: PRINCIPALS, maxAssets: 3 })
    assert.equal(tight.length, 3)
    assert.equal(coveredOrigins(tight).size, 3)
  })

  test('partition is deterministic regardless of route order', () => {
    const forward = triageCrownJewelAssets({ routes: STATUS_ORIGINS.map(origin => route(origin, 'GET', '/')), principals: PRINCIPALS, maxAssets: 16 })
    const reversed = triageCrownJewelAssets({ routes: [...STATUS_ORIGINS].reverse().map(origin => route(origin, 'GET', '/')), principals: PRINCIPALS, maxAssets: 16 })
    assert.deepEqual(forward.map(asset => asset.assetId), reversed.map(asset => asset.assetId))
  })

  test('single-origin bare GET / (even with several stemless routes) keeps asset_domain_misc', () => {
    const assets = triageCrownJewelAssets({
      routes: [route('https://statusgator.com', 'GET', '/'), route('https://statusgator.com', 'HEAD', '/')],
      principals: PRINCIPALS,
    })
    assert.deepEqual(assets.map(asset => asset.assetId), ['asset_domain_misc'])
    assert.deepEqual(assets[0]!.origins, ['https://statusgator.com'])
    assert.equal(assets[0]!.routes.length, 2)
  })

  test('mixed Phase-0 routes across 4 origins give every origin asset coverage, even under a tight budget', () => {
    const routes = [
      route('https://app.test', 'GET', '/login'),
      route('https://app.test', 'GET', '/api/v1/items'),
      route('https://waf.test', 'GET', '/'),
      route('https://tarpit.test', 'GET', '/'),
      route('https://api.test', 'GET', '/api/v1/orders'),
    ]
    const all = ['https://api.test', 'https://app.test', 'https://tarpit.test', 'https://waf.test']
    const assets = triageCrownJewelAssets({ routes, principals: PRINCIPALS })
    assert.deepEqual([...coveredOrigins(assets)].sort(), all)
    const misc = assets.filter(asset => asset.category.startsWith('domain_misc'))
    assert.deepEqual(misc.map(asset => asset.assetId).sort(), ['asset_domain_misc_tarpit_test', 'asset_domain_misc_waf_test'])
    const tight = triageCrownJewelAssets({ routes, principals: PRINCIPALS, maxAssets: 4 })
    assert.equal(tight.length, 4)
    assert.deepEqual([...coveredOrigins(tight)].sort(), all)
  })
})

function stubBackend(): WorkerBackend {
  return { name: 'stub-v9-phase0', async run() { throw new Error('stub backend must not be invoked') } } as unknown as WorkerBackend
}

function htmlExchange(req: BrokerHttpRequest): BrokerExchangeResult {
  const isRoot = req.pathAndQuery === '/'
  const body = isRoot ? '<html><body><a href="/about">About</a><form action="/search"><input name="q"></form></body></html>' : 'not found'
  return {
    origin: req.origin,
    finalOrigin: req.origin,
    redirectOrigins: [],
    method: req.method,
    pathAndQuery: req.pathAndQuery,
    personaHandle: null,
    status: isRoot ? 200 : 404,
    mediaType: 'text/html',
    reqHeaders: {},
    respHeaders: { 'content-type': 'text/html' },
    setCookies: [],
    bodyPreview: body,
    body,
    bodySha256: createHash('sha256').update(body).digest('hex'),
    bodyBytes: Buffer.byteLength(body),
    bodyTruncated: false,
    durationMs: 1,
    secretMatches: [],
    observation: { origin: req.origin, finalOrigin: req.origin, status: isRoot ? 200 : 404, mediaType: 'text/html', source: 'public response' },
  } as unknown as BrokerExchangeResult
}

type WorkerRow = { title: string; status: string }
function listRunWorkers(storage: ReturnType<typeof makeStore>['storage'], runId: string): WorkerRow[] {
  return storage.client.prepare('SELECT title, status FROM assignments WHERE run_id = ?').all(runId) as WorkerRow[]
}

describe('ExecReconPlanner.runPhase0IfNeeded (pre-v9 Phase-0)', () => {
  test('unseeded black-box run maps the surface once; the v8 fallback re-entry is a request-free no-op', async t => {
    const { storage } = makeStore(t)
    const origin = 'http://127.0.0.1:9'
    const { run } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 1 })
    let requests = 0
    const broker = new RequestBroker()
    broker.executeHttp = async (req: BrokerHttpRequest) => {
      requests += 1
      return htmlExchange(req)
    }
    const execution = new Execution(storage, { broker, backend: stubBackend() })
    t.after(() => { try { (execution as unknown as { close?: () => void }).close?.() } catch { /* best-effort */ } })
    const planner = (execution as unknown as { reconPlanner: ExecReconPlanner }).reconPlanner
    const fresh = storage.run(run.id)
    assert.equal(fresh.phase, 'threat_model')
    assert.equal(fresh.phase0CompletedAt ?? null, null)
    assert.equal(planner.needsPhase0BeforeV9(fresh), true, 'unseeded local-lab black-box run must map its surface before v9')

    const task = { controller: new AbortController(), goalRevision: fresh.goalRevision, scopeRevision: fresh.scopeRevision }
    await planner.runPhase0IfNeeded(fresh, task)
    const after = storage.run(run.id)
    assert.ok(after.phase0CompletedAt, 'Phase-0 must persist phase0CompletedAt')
    assert.ok(requests > 0, 'Phase-0 must actually probe the approved origin')
    const phase0Workers = listRunWorkers(storage, run.id).filter(w => w.title === 'Phase-0 Surface Discovery')
    assert.equal(phase0Workers.length, 1)
    assert.equal(phase0Workers[0]!.status, 'complete')
    assert.equal(planner.needsPhase0BeforeV9(after), false)

    const requestsAfterFirst = requests
    const workersAfterFirst = listRunWorkers(storage, run.id).length
    const started = Date.now()
    await planner.runPhase0IfNeeded(storage.run(run.id), task)
    assert.equal(requests, requestsAfterFirst, 'second Phase-0 call must not re-probe')
    assert.equal(listRunWorkers(storage, run.id).length, workersAfterFirst, 'second Phase-0 call must not claim a worker')
    assert.equal(storage.run(run.id).phase0CompletedAt, after.phase0CompletedAt)
    assert.ok(Date.now() - started < 250, 'second Phase-0 call must be a fast no-op')
  })

  test('tier-0 runs never take the pre-v9 Phase-0 path', async t => {
    const { storage } = makeStore(t)
    const { run } = await setupApprovedRun(storage, { seeds: ['http://127.0.0.1:9'], environment: 'local-lab', tier: 0 })
    const execution = new Execution(storage, { broker: new RequestBroker(), backend: stubBackend() })
    const planner = (execution as unknown as { reconPlanner: ExecReconPlanner }).reconPlanner
    assert.equal(planner.needsPhase0BeforeV9(storage.run(run.id)), false)
  })
})
