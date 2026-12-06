// @isolated: swaps the process-wide compute pool port (registerComputePoolPort) with no restore hook
/**
 * Phase-0 browser crawl wall clock: a crawl-bounded abort that lands while an untrusted worker parse is queued or
 * running must stop the crawl cleanly and keep every page already harvested (ledger fold, persona visibility,
 * wall-clock telemetry); unexpected harvest failures surface as a structured, secret-free event.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { BrowserVisitResult } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { affordanceFingerprint } from '../src/server/boundary/browser/wire-tap.ts'
import {
  decodeOperationIntent,
  operationLedgerForRun,
} from '../src/server/boundary/ledger/operation-ledger.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import {
  registerComputePoolPort,
  UntrustedComputeAbortedError,
} from '../src/server/core/ports/runtime-discovery.ts'
import { crawlStateGraph, runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import type { Store } from '../src/server/store.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const APP = 'https://app.wallclock.test'
const API = 'https://api.wallclock.test'
const ORIGIN = 'https://live.wallclock.test'

interface CapturedEvent {
  kind: string
  detail: Record<string, unknown>
}

/** Record every run event and optionally make one event kind throw (an unexpected in-crawl failure). */
function captureEvents(storage: Store, throwOn?: string): CapturedEvent[] {
  const events: CapturedEvent[] = []
  const original = storage.event.bind(storage)
  storage.event = ((
    runId: string | null,
    kind: string,
    message: string,
    detail: Record<string, unknown> = {},
  ) => {
    events.push({ kind, detail })
    if (kind === throwOn) throw new TypeError('injected event sink failure')
    return original(runId, kind, message, detail)
  }) as Store['event']
  return events
}

function recordApiCall(
  runId: string,
  path: string,
  persona: string | undefined,
  pagePath: string,
): void {
  const intent = decodeOperationIntent({
    url: new URL(`${API}${path}`),
    method: 'GET',
    headers: { accept: 'application/json' },
    body: null,
    secrets: [],
  })
  operationLedgerForRun(runId).record(intent, {
    persona: persona ?? null,
    stateId: affordanceFingerprint([persona ?? '', APP, pagePath, '']),
    disposition: 'sent',
    source: 'wire',
  })
}

interface PageSpec {
  apiCall: string
  /** The crawl wall clock fires while this page's worker parse is queued. */
  wallClockFires?: boolean
  links?: string[]
  domSnippet?: string
  xhrJson?: { path: string; body: string }
}

function crawlBrowser(
  runId: string,
  pages: (path: string, persona: string | undefined) => PageSpec,
  visits: string[],
  wallClock?: AbortController,
): ScopedBrowser {
  const visitPage = async (req: { pathAndQuery: string; persona?: string }) => {
    const path = req.pathAndQuery
    visits.push(`${req.persona ?? 'anonymous'} ${path}`)
    const spec = pages(path, req.persona)
    recordApiCall(runId, spec.apiCall, req.persona, path)
    if (spec.wallClockFires) wallClock?.abort()
    return {
      origin: APP,
      finalUrl: `${APP}${path}`,
      title: 'fixture',
      status: 200,
      domSnippet: spec.domSnippet ?? '',
      links: spec.links ?? [],
      forms: [],
      xhrRequests: spec.xhrJson
        ? [
            {
              origin: APP,
              url: `${APP}${spec.xhrJson.path}`,
              method: 'GET',
              resourceType: 'xhr',
              mediaType: 'application/json',
              bodyPreview: spec.xhrJson.body,
            },
          ]
        : [],
      allRequests: [],
      blockedOrigins: [],
      consoleMessages: [],
      postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0 },
      cookieNames: [],
      localStorageKeys: [],
      sessionStorageKeys: [],
      domSinkTraces: [],
      exchangeIds: [],
      exchanges: [],
      durationMs: 1,
    }
  }
  return { visitPage } as unknown as ScopedBrowser
}

async function crawlUntilWallClock(
  t: Parameters<typeof makeStore>[0],
  personas: string[],
  pages: (path: string, persona: string | undefined) => PageSpec,
) {
  const { storage } = makeStore(t, 'kovo-phase0-wallclock-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [APP, API], budgetRequests: 900 })
  const wallClock = new AbortController()
  const runSignal = AbortSignal.timeout(10_000)
  const visits: string[] = []
  const res = await crawlStateGraph({
    storage,
    runId,
    scopeRevision: run.scopeRevision,
    origin: APP,
    personas,
    maxPages: 8,
    maxDepth: 2,
    browser: crawlBrowser(runId, pages, visits, wallClock),
    grant: makeLabGrant(APP, { canRead: o => o === APP || o === API }),
    signal: AbortSignal.any([runSignal, wallClock.signal]),
  })
  assert.equal(runSignal.aborted, false, 'only the crawl wall clock fired')
  return { res, storage, runId, visits }
}

describe('crawlStateGraph wall clock during untrusted worker parsing', () => {
  test('HTML form parse aborted by the wall clock keeps earlier pages, ledger fold and persona visibility', async t => {
    const { res, storage, runId, visits } = await crawlUntilWallClock(
      t,
      ['admin'],
      (path, persona) =>
        persona
          ? {
              apiCall: '/v1/admin-stats',
              wallClockFires: true,
              links: ['/settings'],
              domSnippet:
                '<html><body><form action="/admin/invite" method="post"></form></body></html>',
            }
          : { apiCall: '/v1/records' },
    )
    assert.deepEqual(visits, ['anonymous /', 'admin /'], 'the crawl stops at the aborted parse')
    assert.equal(res.stoppedReason, 'aborted')
    assert.equal(res.pagesVisited, 2)
    assert.deepEqual(res.personasCrawled, ['anonymous', 'admin'])
    assert.deepEqual(res.visibleToPersonas?.['GET /'], ['admin', 'anonymous'])
    const apiRoutes = storage.listEndpoints(runId, { origin: API }).map(e => e.pathTemplate)
    assert.ok(
      apiRoutes.includes('/v1/records'),
      'ledger fold of the earlier anonymous page is persisted',
    )
    assert.ok(apiRoutes.includes('/v1/admin-stats'), 'ledger fold of the aborted page is persisted')
    assert.ok(res.spaExplorer, 'explorer telemetry is still reported')
  })

  test('JSON XHR preview parse aborted by the wall clock keeps the visited pages and their XHR surface', async t => {
    const { res, storage, runId, visits } = await crawlUntilWallClock(t, [], path =>
      path === '/'
        ? { apiCall: '/v1/home', links: ['/dash'] }
        : {
            apiCall: '/v1/dash',
            wallClockFires: true,
            links: ['/never'],
            xhrJson: { path: '/api/routes', body: '{"routes":[{"path":"/api/items"}]}' },
          },
    )
    assert.deepEqual(visits, ['anonymous /', 'anonymous /dash'])
    assert.equal(res.stoppedReason, 'aborted')
    assert.deepEqual(res.visibleToPersonas?.['GET /api/routes'], ['anonymous'])
    assert.deepEqual(res.visibleToPersonas?.['GET /dash'], ['anonymous'])
    const apiRoutes = storage.listEndpoints(runId, { origin: API }).map(e => e.pathTemplate)
    assert.ok(apiRoutes.includes('/v1/home') && apiRoutes.includes('/v1/dash'))
  })
})

function liveGrant(): Grant {
  const personas = new Map([
    [
      'org_owner',
      {
        id: 'org_owner',
        handle: 'org_owner',
        privilege: 'owner',
        tenantRef: 'org-a',
        originAllowlist: [ORIGIN],
      },
    ],
  ])
  return {
    runId: 'test-run',
    scopeRevision: 1,
    tier: 2,
    allowLocalLab: true,
    personas,
    canRead: (origin: string) => origin.startsWith(ORIGIN),
    canWrite: (origin: string) => origin.startsWith(ORIGIN),
    canUseAuth: () => true,
    audit() {},
  } as unknown as Grant
}

function liveExchange(
  req: BrokerHttpRequest,
  status: number,
  mediaType: string,
  body: string,
): BrokerExchangeResult {
  return {
    id: `ex-${Math.random().toString(36).slice(2)}`,
    origin: req.origin,
    method: req.method,
    pathAndQuery: req.pathAndQuery,
    status,
    mediaType,
    respHeaders: { 'content-type': mediaType },
    reqHeaders: {},
    body,
    bodyPreview: body.slice(0, 256),
    bodySha256: '0'.repeat(64),
    truncated: false,
    elapsedMs: 1,
    redirectPaths: [],
    redirectOrigins: [req.origin],
    finalOrigin: req.origin,
    finalPathAndQuery: req.pathAndQuery,
    personaHandle: req.persona ?? null,
    createdAt: Date.now(),
  } as unknown as BrokerExchangeResult
}

async function runLivePhase0(t: Parameters<typeof makeStore>[0], throwOn?: string) {
  const broker = {
    async executeHttp(req: BrokerHttpRequest) {
      if (req.pathAndQuery === '/')
        return liveExchange(
          req,
          200,
          'text/html',
          '<html><body><a href="/next">next</a></body></html>',
        )
      return liveExchange(req, 404, 'text/plain', 'not found')
    },
  } as unknown as RequestBroker
  const visits: string[] = []
  const browser = {
    async visitPage(
      req: { origin: string; pathAndQuery: string; persona?: string },
      _g: Grant,
      sig: AbortSignal,
    ) {
      visits.push(req.pathAndQuery)
      if (req.pathAndQuery !== '/') {
        // The page never settles: only the browser harvest wall clock ends the visit.
        await new Promise<void>(resolve => {
          if (sig.aborted) return resolve()
          sig.addEventListener('abort', () => resolve(), { once: true })
        })
        throw new Error('visit aborted')
      }
      return {
        origin: req.origin,
        pathAndQuery: req.pathAndQuery,
        finalUrl: `${req.origin}${req.pathAndQuery}`,
        title: 'app',
        links: ['/next'],
        forms: [],
        xhrRequests: [{ url: `${ORIGIN}/api/owner-records`, method: 'GET', resourceType: 'xhr' }],
        allRequests: [],
        exchanges: [],
        localStorageKeys: [],
        sessionStorageKeys: [],
        postMessageListeners: { count: 0, hasOnMessage: false },
        domSnippet: '<html><body>app</body></html>',
      } as unknown as BrowserVisitResult
    },
  } as unknown as ScopedBrowser
  const { storage } = makeStore(t, 'kovo-phase0-wallclock-live-')
  const events = captureEvents(storage, throwOn)
  const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
  const result = await runPhase0Recon({
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 2,
    origins: [ORIGIN],
    perOriginCap: 12,
    requestTimeoutMs: 250,
    personas: ['org_owner'],
    broker,
    browser,
    grant: liveGrant(),
    signal: AbortSignal.timeout(20_000),
  })
  return { result, storage, runId: setup.runId, events, visits }
}

describe('phase0OriginCrawl browser harvest wall clock (live Autorize path)', () => {
  test('wall clock mid-visit keeps the harvested page and emits phase0.browser_harvest_wall_clock', async t => {
    const { result, storage, runId, events, visits } = await runLivePhase0(t)
    assert.deepEqual(visits.slice(0, 2), ['/', '/next'])
    const harvest = events.find(e => e.kind === 'phase0.autorize_harvest')
    assert.equal(harvest?.detail.stoppedReason, 'aborted')
    const wallClock = events.find(e => e.kind === 'phase0.browser_harvest_wall_clock')
    assert.ok(wallClock, 'wall-clock telemetry is emitted')
    assert.equal(wallClock.detail.origin, ORIGIN)
    assert.ok(Number(wallClock.detail.pagesVisited) >= 1)
    assert.ok(
      storage
        .listEndpoints(runId, { origin: ORIGIN })
        .some(e => e.pathTemplate === '/api/owner-records'),
      'the page harvested before the wall clock is persisted',
    )
    assert.equal(
      events.some(e => e.kind === 'phase0.browser_harvest_failed'),
      false,
    )
    assert.notEqual(
      result.stoppedReason,
      'aborted',
      'a crawl wall clock never marks the whole run aborted',
    )
  })

  test('an unexpected in-crawl failure emits a secret-free phase0.browser_harvest_failed event', async t => {
    const { events, visits } = await runLivePhase0(t, 'phase0.browser_harvest_plan')
    assert.deepEqual(visits, [], 'the injected failure fires before any page visit')
    const failed = events.find(e => e.kind === 'phase0.browser_harvest_failed')
    assert.ok(failed, 'the failure is not swallowed silently')
    assert.deepEqual(failed.detail, { origin: ORIGIN, errorName: 'TypeError' })
  })
})

// Declared last: node:test runs a file's suites in order, and this swaps the process-wide compute pool port.
describe('crawlStateGraph worker failures outside the wall clock', () => {
  test('a worker failure without any abort still propagates (no silent empty parse)', async t => {
    const { storage } = makeStore(t, 'kovo-phase0-wallclock-')
    const { runId, run } = await setupApprovedRun(storage, {
      seeds: [APP, API],
      budgetRequests: 900,
    })
    registerComputePoolPort({
      run: () => Promise.reject(new UntrustedComputeAbortedError('pool shut down')),
    })
    await assert.rejects(
      crawlStateGraph({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        origin: APP,
        maxPages: 4,
        browser: crawlBrowser(
          runId,
          () => ({ apiCall: '/v1/x', domSnippet: '<form action="/a"></form>' }),
          [],
        ),
        grant: makeLabGrant(APP, { canRead: o => o === APP || o === API }),
        signal: AbortSignal.timeout(10_000),
      }),
      UntrustedComputeAbortedError,
    )
  })
})
