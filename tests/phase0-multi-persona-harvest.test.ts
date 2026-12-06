/**
 * Phase-0 stratified multi-persona browser crawl, reserved browser harvest slice, and in-stream Next.js chunk pairing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type {
  BrowserVisitResult,
  ScopedBrowser,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  runAutorizeHarvest,
  type AutorizeHarvestPorts,
} from '../src/server/discovery/explorer/autorize-harvester.ts'
import { NextServerActionLedger } from '../src/server/discovery/nextjs-server-actions.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import type {
  Phase0OriginCtx,
  Phase0RunCtx,
} from '../src/server/discovery/providers/phase0/context.ts'
import { fetchPageSeedAsPrimaryOwner } from '../src/server/discovery/providers/phase0/stages/origin-seed.ts'
import { selectStratifiedCrawlPersonas } from '../src/server/discovery/providers/phase0/stages/origin-setup.ts'
import {
  browserHarvestSlice,
  phase0CrawlSeedPaths,
  phase0ReserveBrowserSlice,
  releaseBrowserSlice,
} from '../src/server/discovery/providers/phase0/stages/origin-surface.ts'
import { resolveSpaCrawlMaxPages } from '../src/server/discovery/providers/phase0/origin-runtime.ts'
import { rankPersonasLowestPrivFirst } from '../src/server/persona-privilege.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app.example.test'
const ACTION_ID = 'ab'.repeat(20)

interface PersonaMeta {
  handle: string
  privilege?: string
  tenantRef?: string
}

const PERSONAS: readonly PersonaMeta[] = [
  { handle: 'org_a_member', privilege: 'member', tenantRef: 'org-a' },
  { handle: 'org_a_owner', privilege: 'owner', tenantRef: 'org-a' },
  { handle: 'org_b_owner', privilege: 'owner', tenantRef: 'org-b' },
]

function rank(personas: readonly PersonaMeta[]) {
  return rankPersonasLowestPrivFirst(
    personas.map(p => p.handle),
    handle => {
      const p = personas.find(entry => entry.handle === handle)!
      return { handle, privilege: p.privilege, tenantRef: p.tenantRef }
    },
  )
}

const chunkBody = (exportName: string): string =>
  `let r=(0,a.createServerReference)("${ACTION_ID}",a.callServer,void 0,a.findSourceMapURL,"${exportName}");`

describe('selectStratifiedCrawlPersonas', () => {
  test('keeps the primary owner, a same-tenant member, and a peer-tenant owner when a member exists', () => {
    assert.deepEqual(selectStratifiedCrawlPersonas(rank(PERSONAS)), [
      'org_a_owner',
      'org_a_member',
      'org_b_owner',
    ])
  })

  test('preserves the low-privilege fallback without elevated personas and anonymous-only without personas', () => {
    const members: PersonaMeta[] = [
      { handle: 'viewer_one', privilege: 'viewer', tenantRef: 'org-a' },
      { handle: 'member_two', privilege: 'member', tenantRef: 'org-a' },
    ]
    assert.deepEqual(selectStratifiedCrawlPersonas(rank(members)), ['viewer_one', 'member_two'])
    assert.deepEqual(selectStratifiedCrawlPersonas(rank([])), [])
    assert.deepEqual(selectStratifiedCrawlPersonas(rank([PERSONAS[1]!])), ['org_a_owner'])
  })

  test('drops unusable and revoked personas and never pairs a same-tenant admin as the peer owner', () => {
    const personas: PersonaMeta[] = [
      ...PERSONAS,
      { handle: 'org_a_admin', privilege: 'admin', tenantRef: 'org-a' },
      { handle: 'org_c_owner_revoked', privilege: 'revoked', tenantRef: 'org-c' },
    ]
    const picked = selectStratifiedCrawlPersonas(rank(personas), handle => handle !== 'org_b_owner')
    assert.equal(picked.includes('org_b_owner'), false)
    assert.equal(picked.includes('org_c_owner_revoked'), false)
    assert.equal(picked.length, 2)
    assert.ok(picked.includes('org_a_member'))
    // The remaining elevated personas share org-a: one is primary, the other is never the peer-tenant slot.
    assert.equal(picked.filter(h => h === 'org_a_owner' || h === 'org_a_admin').length, 1)
  })
})

describe('reserved browser harvest slice', () => {
  function fakeRun(perOriginCap: number, events: string[]): Phase0RunCtx {
    return {
      params: { browser: {} },
      perOriginCap,
      signal: new AbortController().signal,
      grant: { canRead: () => true },
      runId: 'run-slice',
      storage: { event: (_runId: string, kind: string) => void events.push(kind) },
    } as unknown as Phase0RunCtx
  }

  test('survives a JS-chunk stage that drains the whole visible cap', () => {
    const events: string[] = []
    const run = fakeRun(40, events)
    const oc = {
      origin: ORIGIN,
      originUsed: 3,
      originHalted: false,
      htmlResponsesObserved: 1,
    } as Phase0OriginCtx
    phase0ReserveBrowserSlice(run, oc)
    assert.equal(browserHarvestSlice(40), 14)
    assert.deepEqual(events, ['phase0.browser_slice_reserved'])
    // 300 queued chunks: the pre-crawl stage fetches until it sees the cap exhausted.
    let fetched = 0
    for (let i = 0; i < 300 && oc.originUsed < run.perOriginCap; i += 1) {
      oc.originUsed += 1
      fetched += 1
    }
    assert.equal(fetched, 40 - 3 - 14)
    assert.equal(releaseBrowserSlice(oc), 14)
    const crawlBudget = run.perOriginCap - oc.originUsed
    assert.equal(crawlBudget, 14)
    assert.ok(resolveSpaCrawlMaxPages(crawlBudget, 1) > 0)
    assert.equal(releaseBrowserSlice(oc), 0, 'a slice is credited back once')
  })

  test('reserves nothing on non-HTML origins, browserless runs, or caps too small to visit a page', () => {
    const run = fakeRun(40, [])
    const json = {
      origin: ORIGIN,
      originUsed: 1,
      originHalted: false,
      htmlResponsesObserved: 0,
    } as Phase0OriginCtx
    phase0ReserveBrowserSlice(run, json)
    assert.equal(json.originUsed, 1)
    const browserless = { ...fakeRun(40, []), params: {} } as unknown as Phase0RunCtx
    const html = {
      origin: ORIGIN,
      originUsed: 1,
      originHalted: false,
      htmlResponsesObserved: 1,
    } as Phase0OriginCtx
    phase0ReserveBrowserSlice(browserless, html)
    assert.equal(html.originUsed, 1)
    assert.equal(browserHarvestSlice(4), 0)
  })
})

describe('NextServerActionLedger.ingestChunkBody', () => {
  test('pairs a dynamically loaded chunk action with the live authenticated page route', () => {
    const ledger = new NextServerActionLedger()
    const hints = ledger.ingestChunkBody(
      `${ORIGIN}/_next/static/chunks/8812-0f3a.js`,
      chunkBody('rotateApiKeyAction'),
      '/settings/keys?tab=active',
    )
    assert.equal(hints.length, 1)
    assert.equal(hints[0]!.actionId, ACTION_ID)
    assert.equal(hints[0]!.exportName, 'rotateApiKeyAction')
    assert.equal(hints[0]!.pageRoute, '/settings/keys')
    assert.equal(hints[0]!.origin, ORIGIN)
    assert.deepEqual(ledger.harvestCounts(), { 'autorize.harvest.next_actions_paired': 1 })
    // Repeat (chunk, page) pairs and non-client-chunk URLs are ignored.
    assert.equal(
      ledger.ingestChunkBody(
        `${ORIGIN}/_next/static/chunks/8812-0f3a.js`,
        chunkBody('x'),
        '/settings/keys',
      ).length,
      0,
    )
    assert.equal(
      ledger.ingestChunkBody(
        `${ORIGIN}/assets/app.js`,
        chunkBody('rotateApiKeyAction'),
        '/settings',
      ).length,
      0,
    )
    assert.equal(
      ledger.ingestChunkBody('not a url', chunkBody('rotateApiKeyAction'), '/settings').length,
      0,
    )
  })
})

describe('authenticated page-seed fetch', () => {
  test('uses the primary owner persona first and falls back to the discovery persona when refused', async () => {
    const calls: Array<string | undefined> = []
    const status = new Map<string | undefined, number>([
      ['org_a_owner', 403],
      [undefined, 200],
    ])
    const oc = {
      discoveryPersona: 'org_a_member',
      safeGet: async (_path: string, opts?: { persona?: string }) => {
        calls.push(opts?.persona)
        return { status: status.get(opts?.persona) ?? 200 } as BrokerExchangeResult
      },
    } as unknown as Phase0OriginCtx
    const ex = await fetchPageSeedAsPrimaryOwner(oc, 'org_a_owner', '/settings')
    assert.deepEqual(calls, ['org_a_owner', undefined])
    assert.equal(ex?.status, 200)
    calls.length = 0
    await fetchPageSeedAsPrimaryOwner(oc, undefined, '/settings')
    assert.deepEqual(calls, [undefined])
  })
})

function makeGrant(): Grant {
  const personas = new Map(
    PERSONAS.map(p => [
      p.handle,
      {
        id: p.handle,
        handle: p.handle,
        privilege: p.privilege,
        tenantRef: p.tenantRef,
        originAllowlist: [ORIGIN],
      },
    ]),
  )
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

function exchange(
  req: Pick<BrokerHttpRequest, 'origin' | 'method' | 'pathAndQuery' | 'persona'>,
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

describe('Phase-0 multi-persona browser harvest end to end', () => {
  test('heavy chunk origins still crawl owner, member and peer owner, seed page routes, and pair chunks in-stream', async t => {
    const chunkScripts = Array.from(
      { length: 160 },
      (_, i) => `<script src="/_next/static/chunks/c${i}-aa.js"></script>`,
    )
    const links = Array.from({ length: 40 }, (_, i) => `<a href="/section-${i}">s</a>`)
    const rootHtml = `<html><head>${chunkScripts.join('')}</head><body>${links.join('')}<a href="/settings">settings</a></body></html>`
    const pageSeedPersonas: Array<string | undefined> = []
    const broker = {
      async executeHttp(req: BrokerHttpRequest) {
        if (req.pathAndQuery === '/') return exchange(req, 200, 'text/html', rootHtml)
        if (req.pathAndQuery === '/settings') {
          pageSeedPersonas.push(req.persona)
          return exchange(req, 200, 'text/html', '<html><body>settings</body></html>')
        }
        if (req.pathAndQuery.includes('/_next/static/chunks/'))
          return exchange(req, 200, 'application/javascript', 'self.x=1;')
        return exchange(req, 404, 'text/plain', 'not found')
      },
    } as unknown as RequestBroker

    const visits: Array<{ path: string; persona: string | undefined }> = []
    const browser = {
      async visitPage(req: {
        origin: string
        pathAndQuery: string
        persona?: string
      }): Promise<BrowserVisitResult> {
        visits.push({ path: req.pathAndQuery, persona: req.persona })
        const exchanges =
          req.pathAndQuery === '/settings' && req.persona === 'org_a_owner'
            ? [
                exchange(
                  {
                    origin: ORIGIN,
                    method: 'GET',
                    pathAndQuery: '/_next/static/chunks/owner-billing-1f.js',
                    persona: req.persona,
                  },
                  200,
                  'application/javascript',
                  chunkBody('updateBillingOwnerAction'),
                ),
              ]
            : []
        return {
          origin: req.origin,
          pathAndQuery: req.pathAndQuery,
          finalUrl: `${req.origin}${req.pathAndQuery}`,
          title: 'app',
          links: [],
          forms: [],
          xhrRequests: [],
          allRequests: [],
          exchanges,
          localStorageKeys: [],
          sessionStorageKeys: [],
          postMessageListeners: { count: 0, hasOnMessage: false },
          domSnippet: '<html><body>app</body></html>',
        } as unknown as BrowserVisitResult
      },
    } as unknown as ScopedBrowser

    const { storage } = makeStore(t, 'kovo-phase0-multi-persona-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
    const result = await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 2,
      origins: [ORIGIN],
      perOriginCap: 40,
      personas: PERSONAS.map(p => p.handle),
      broker,
      browser,
      grant: makeGrant(),
      signal: AbortSignal.timeout(20_000),
    })

    assert.ok(visits.length > 0, 'the reserved slice keeps the browser crawl above 0 pages')
    const crawled = new Set(visits.map(v => v.persona))
    for (const handle of ['org_a_owner', 'org_a_member', 'org_b_owner']) {
      assert.ok(crawled.has(handle), `${handle} must be crawled`)
    }
    assert.equal(
      pageSeedPersonas[0],
      'org_a_owner',
      'App Router page seeds are fetched as the primary owner',
    )
    assert.ok(
      visits.some(v => v.path === '/settings' && v.persona === 'org_a_owner'),
      'visited App Router page seeds join the authenticated browser frontier',
    )
    const actions =
      (
        result as {
          runtimeServerActions?: Array<{
            actionId: string
            pageRoute?: string
            exportName?: string
          }>
        }
      ).runtimeServerActions ?? []
    const paired = actions.find(a => a.actionId === ACTION_ID)
    assert.equal(paired?.pageRoute, '/settings')
    assert.equal(paired?.exportName, 'updateBillingOwnerAction')
  })
})

describe('authenticated harvest seed priority', () => {
  const AUTH_SEEDS = [
    '/auth/login',
    '/auth/signup',
    '/auth/forgot-password',
    '/auth/verify',
    '/auth/verify-email',
    '/signin',
    '/logout',
  ]
  const APP_ROOT = '/environments/env1/surveys'

  /** `/` redirects into the authenticated app; relative links resolve against the post-redirect page. */
  function harvestBrowser(visits: Array<{ path: string; persona: string | undefined }>) {
    const visitPages: AutorizeHarvestPorts['visitPages'] = async requests =>
      requests.map(req => {
        visits.push({ path: req.pathAndQuery, persona: req.persona })
        const redirected = req.pathAndQuery === '/' && req.persona !== undefined
        const finalPath = redirected ? APP_ROOT : req.pathAndQuery
        const links =
          finalPath === APP_ROOT
            ? ['settings/general', 'responses', '/auth/login', `${ORIGIN}/auth/signup`]
            : [`${finalPath}/detail`]
        return {
          origin: req.origin,
          pathAndQuery: req.pathAndQuery,
          finalUrl: `${ORIGIN}${finalPath}`,
          status: 200,
          title: 'app',
          links,
          forms: [],
          xhrRequests: [],
          allRequests: [],
          exchanges: [],
          localStorageKeys: [],
          sessionStorageKeys: [],
          postMessageListeners: { count: 0, hasOnMessage: false },
          domSnippet: '<html></html>',
        } as unknown as BrowserVisitResult
      })
    return { visitPages }
  }

  test('authenticated personas skip auth-flow seeds and explore / plus post-redirect app routes first', async () => {
    const visits: Array<{ path: string; persona: string | undefined }> = []
    const result = await runAutorizeHarvest(
      {
        origin: ORIGIN,
        runId: 'run-seed-priority',
        grant: makeGrant(),
        personas: [
          { persona: 'org_a_owner', stratum: 'primary' },
          { persona: 'org_b_owner', stratum: 'peer_tenant' },
          { persona: undefined, stratum: 'anonymous' },
        ],
        seedPaths: [...AUTH_SEEDS, '/dashboard'],
        pageBudget: { primary: 6, bootstrap: 20 },
        signal: AbortSignal.timeout(10_000),
      },
      harvestBrowser(visits),
    )
    const owner = visits.filter(v => v.persona === 'org_a_owner').map(v => v.path)
    assert.equal(owner[0], '/', 'the authenticated frontier always starts at /')
    assert.deepEqual(owner.slice(1, 4), [
      '/dashboard',
      '/environments/env1/settings/general',
      '/environments/env1/responses',
    ])
    for (const persona of ['org_a_owner', 'org_b_owner']) {
      const authVisits = visits.filter(
        v => v.persona === persona && /^\/(?:auth|signin|logout)/.test(v.path),
      )
      assert.deepEqual(authVisits, [], `${persona} must never crawl auth-flow pages`)
    }
    const anon = visits.filter(v => v.persona === undefined).map(v => v.path)
    assert.ok(anon.includes('/auth/login'), 'the anonymous stratum may still visit auth-flow pages')
    assert.equal(result.starvedPersonas, 0)
    assert.equal(result.counters['autorize.harvest.forms_submitted'], 0)
  })

  test('phase0CrawlSeedPaths queues auth-flow pages after app pages so they never consume the cap', () => {
    const routes = [...AUTH_SEEDS, '/surveys', '/settings', '/billing']
    const run = {
      host: { STATIC_ASSET_RE: /\.(?:js|css)$/i },
      nextActionLedger: { crawlSeedRoutes: () => routes },
      runtimeSpaMap: new Map(),
    } as unknown as Phase0RunCtx
    const oc = { origin: ORIGIN } as unknown as Phase0OriginCtx
    assert.deepEqual(phase0CrawlSeedPaths(run, oc, 4), [
      '/surveys',
      '/settings',
      '/billing',
      '/auth/login',
    ])
    assert.deepEqual(phase0CrawlSeedPaths(run, oc, 2), ['/surveys', '/settings'])
  })
})
