/**
 * Phase-0 browser harvest wall clock (live Autorize path): a harvest-bounded abort that lands mid-visit must stop the
 * crawl cleanly and keep every page already harvested (wall-clock telemetry); unexpected harvest failures surface as a
 * structured, secret-free event.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { BrowserVisitResult } from '../src/server/boundary/browser/scoped-browser-types.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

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
    assert.equal(
      harvest?.detail.stoppedReason,
      'budget',
      'a wall-clock slice expiry ends the pass with budget, never a whole-harvest abort',
    )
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
