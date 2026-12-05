/**
 * v9 live black-box Phase-0 regressions (StatusGator public scan + dyad.sh dogfood), kept through the C17 swarm cutover
 * (the retired crown-jewel asset-triage partition cases left with `asset-triage`; the swarm covers every origin by
 * planning one work unit per origin/module):
 * 1. `ExecReconPlanner.runPhase0IfNeeded` (run before the engine on unseeded black-box scans) persists
 *    `phase0CompletedAt` and is a request-free no-op on the fallback re-entry.
 * 2. Live dyad.sh dogfood (run 8de9d638): linked GitHub repos / JSON OpenAPI specs must NOT skip the pre-engine
 *    Phase-0 crawl (white-box + authenticated scans still need the live/browser surface), persona-allowlisted
 *    origins are crawled first, and a pre-seeded declared surface only skips Phase-0 when it covers them.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { RequestBroker, type BrokerExchangeResult, type BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import { prioritizePhase0Origins, type ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { BrowserVisitResult, ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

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

type ExecutionInternals = { reconPlanner: ExecReconPlanner; projectReposMount(projectId: string): { mountedRepos: string[] } }

type BrowserVisit = { origin: string; persona: string | null }

/** Hermetic tier-2 Phase-0 seam: stubbed broker + fake scoped browser (no Chromium, no network). */
function plannerWithBroker(t: Parameters<typeof makeStore>[0], storage: ReturnType<typeof makeStore>['storage'], onRequest: (req: BrokerHttpRequest) => void = () => {}) {
  const broker = new RequestBroker()
  broker.executeHttp = async (req: BrokerHttpRequest) => {
    onRequest(req)
    return htmlExchange(req)
  }
  const browserVisits: BrowserVisit[] = []
  const browser = {
    async visitPage(req: { origin: string; pathAndQuery: string; persona?: string | null }): Promise<BrowserVisitResult> {
      browserVisits.push({ origin: req.origin, persona: req.persona ?? null })
      return {
        origin: req.origin, pathAndQuery: req.pathAndQuery, finalUrl: `${req.origin}${req.pathAndQuery}`, title: 'App',
        links: [], forms: [], xhrRequests: [], allRequests: [], exchanges: [], localStorageKeys: [], sessionStorageKeys: [],
        postMessageListeners: { count: 0, hasOnMessage: false }, domSnippet: '<html><body>App</body></html>',
      } as unknown as BrowserVisitResult
    },
  } as unknown as ScopedBrowser
  const execution = new Execution(storage, { broker, browser, backend: stubBackend() })
  t.after(() => { try { (execution as unknown as { close?: () => void }).close?.() } catch { /* best-effort */ } })
  const internals = execution as unknown as ExecutionInternals
  return { planner: internals.reconPlanner, internals, browserVisits }
}

function setPersonaAllowlist(storage: ReturnType<typeof makeStore>['storage'], personaId: string, origins: string[]): void {
  storage.client.prepare('UPDATE personas SET origin_allowlist = ? WHERE id = ?').run(JSON.stringify(origins), personaId)
}

const BEARER_PERSONA = { handle: 'user-a', roleLabel: 'member', authKind: 'bearer' as const, secret: 'test-bearer-token-user-a' }

describe('needsPhase0BeforeV9 on white-box + authenticated scans (dyad.sh 8de9d638)', () => {
  test('mounted GitHub repos AND a JSON OpenAPI spec still run Phase-0 before v9, exactly once', async t => {
    const { storage } = makeStore(t)
    const origin = 'http://127.0.0.1:9'
    const { run, projectId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 2, personas: [BEARER_PERSONA] })
    mkdirSync(join(storage.directory, 'repos', projectId, 'dyad-sh', 'dyad'), { recursive: true })
    storage.upsertProjectSpecRaw(projectId, {
      name: 'api.json',
      kind: 'openapi',
      content: JSON.stringify({ openapi: '3.0.0', paths: { '/api/apps': { get: {} } } }),
    })
    let requests = 0
    const { planner, internals } = plannerWithBroker(t, storage, () => { requests += 1 })
    assert.ok(internals.projectReposMount(projectId).mountedRepos.length > 0, 'fixture must mount a linked repo')
    assert.ok(storage.listProjectSpecsFull(projectId).length > 0, 'fixture must carry a project spec')
    assert.equal(planner.needsPhase0BeforeV9(storage.run(run.id)), true, 'linked repos/specs must not skip the live Phase-0 crawl')

    const task = { controller: new AbortController(), goalRevision: run.goalRevision, scopeRevision: run.scopeRevision }
    const prepared = await planner.prepareRunForV9(storage.run(run.id), task)
    assert.ok(prepared.phase0CompletedAt, 'white-box Phase-0 must persist phase0CompletedAt')
    assert.ok(requests > 0, 'white-box Phase-0 must probe the live origin')

    const requestsAfterFirst = requests
    assert.equal(planner.needsPhase0BeforeV9(prepared), false, 'Phase-0 must not re-run once phase0CompletedAt is set')
    const again = await planner.prepareRunForV9(prepared, task)
    assert.equal(requests, requestsAfterFirst, 'second prepareRunForV9 must not re-probe')
    assert.equal(again.phase0CompletedAt, prepared.phase0CompletedAt)
  })

  test('a pre-seeded declared surface skips Phase-0 only when it covers every approved persona-allowlisted origin', async t => {
    const { storage } = makeStore(t)
    const app = 'http://127.0.0.1:9', academy = 'http://127.0.0.1:10'
    const { run, personaIds } = await setupApprovedRun(storage, { seeds: [app, academy], environment: 'local-lab', tier: 2, personas: [BEARER_PERSONA] })
    setPersonaAllowlist(storage, personaIds[0]!, [academy])
    const { planner } = plannerWithBroker(t, storage)

    // Incidental `surface_probe` rows (e.g. recorded pre-Phase-0 exchanges) are not a mapped surface.
    storage.upsertEndpoint({ runId: run.id, origin: academy, method: 'GET', pathTemplate: '/', source: 'surface_probe' })
    assert.equal(planner.needsPhase0BeforeV9(storage.run(run.id)), true)

    // Benchmark-style seeded endpoints on the seed origin only: the persona origin is still unmapped.
    storage.upsertEndpoint({ runId: run.id, origin: app, method: 'GET', pathTemplate: '/api/apps', source: 'openapi' })
    assert.equal(planner.needsPhase0BeforeV9(storage.run(run.id)), true, 'unmapped persona-allowlisted origin must trigger Phase-0')

    // Once the persona origin is covered too, the pre-seeded surface is authoritative (fast harness path).
    storage.upsertEndpoint({ runId: run.id, origin: academy, method: 'GET', pathTemplate: '/courses', source: 'openapi' })
    assert.equal(planner.needsPhase0BeforeV9(storage.run(run.id)), false)
  })

  test('persona-allowlisted origins are crawled first, then seeds, then the rest', async t => {
    assert.deepEqual(
      prioritizePhase0Origins(['https://a.x', 'https://upload-logs.x', 'https://seed.x', 'https://academy.x', 'https://b.x'], ['https://academy.x'], ['https://seed.x']),
      ['https://academy.x', 'https://seed.x', 'https://a.x', 'https://upload-logs.x', 'https://b.x'],
    )

    const { storage } = makeStore(t)
    const origins = ['http://127.0.0.1:9', 'http://127.0.0.1:10', 'http://127.0.0.1:11']
    const { run, personaIds } = await setupApprovedRun(storage, { seeds: origins, environment: 'local-lab', tier: 2, personas: [BEARER_PERSONA] })
    const personaOrigin = origins[2]!
    setPersonaAllowlist(storage, personaIds[0]!, [personaOrigin])
    const order: string[] = []
    const { planner, browserVisits } = plannerWithBroker(t, storage, req => { if (!order.includes(req.origin)) order.push(req.origin) })
    const env = withEnv({ KOVO_PHASE0_ORIGIN_CONCURRENCY: '1' })
    t.after(() => env[Symbol.dispose]())
    const task = { controller: new AbortController(), goalRevision: run.goalRevision, scopeRevision: run.scopeRevision }
    const prepared = await planner.prepareRunForV9(storage.run(run.id), task)
    assert.ok(prepared.phase0CompletedAt)
    assert.equal(order[0], personaOrigin, 'persona-allowlisted origin must be crawled first within the Phase-0 pool')
    assert.deepEqual(new Set(order), new Set(origins), 'every approved origin is still crawled')
    assert.ok(browserVisits.some(v => v.origin === personaOrigin), 'tier-2 Phase-0 must browser-crawl the persona-allowlisted origin')
  })
})
