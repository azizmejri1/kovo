/**
 * C14 Wave 2B: pure per-origin OperationLedger fold, broker redirect-truth access classes, paired-differential
 * `role_restricted`, and the novelty-driven SPA state explorer (unit + `crawlStateGraph` wiring behind
 * `KOVO_V12_SPA_EXPLORER`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { affordanceFingerprint } from '../src/server/boundary/browser/wire-tap.ts'
import { decodeOperationIntent, OperationLedger, operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import type { OperationLedgerRow } from '../src/server/core/discovery/operation-ledger-types.ts'
import { classifyAccess, PairedAccessLedger, privilegeReasons } from '../src/server/discovery/explorer/access-verdict.ts'
import type { AccessExchange } from '../src/server/discovery/explorer/access-verdict.ts'
import { foldOperationLedger, persistLedgerFold } from '../src/server/discovery/explorer/ledger-fold.ts'
import { SPA_EXPLORER_ENV, SpaStateExplorer, spaExplorerEnabled } from '../src/server/discovery/explorer/spa-state-explorer.ts'
import type { ExplorerVisit } from '../src/server/discovery/explorer/spa-state-explorer.ts'
import { crawlStateGraph } from '../src/server/discovery/providers/phase0-recon.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const APP = 'https://app.fixture.test'
const API = 'https://api.fixture.test'
const CDN = 'https://cdn.fixture.test'

function stateIdOf(persona: string | undefined, pageUrl: string): string {
  const url = new URL(pageUrl)
  return affordanceFingerprint([persona ?? '', url.origin, url.pathname, url.hash.split('?')[0] ?? ''])
}

function recordCall(ledger: OperationLedger, url: string, persona: string | undefined, pageUrl: string, method = 'GET'): void {
  const intent = decodeOperationIntent({ url: new URL(url), method, headers: { accept: 'application/json' }, body: null, secrets: [] })
  ledger.record(intent, { persona: persona ?? null, stateId: stateIdOf(persona, pageUrl), disposition: 'sent', source: 'wire' })
}

type FixtureExchange = AccessExchange & { personaHandle: string | null }

function exchange(over: Partial<FixtureExchange> & Pick<AccessExchange, 'pathAndQuery' | 'status'>): FixtureExchange {
  return {
    origin: APP,
    method: 'GET',
    mediaType: 'text/html',
    body: '<!doctype html><html><body><main>Dashboard</main></body></html>',
    respHeaders: { 'content-type': 'text/html' },
    reqHeaders: {},
    personaHandle: null,
    ...over,
  }
}

describe('ledger fold: strict true-origin buckets', () => {
  test('3 origins x 50 interleaved exchanges fold with zero cross-origin bleed', () => {
    const ledger = new OperationLedger('fold-run')
    const routes: Record<string, string> = { [APP]: '/app/items', [API]: '/v1/records', [CDN]: '/cdn/manifest' }
    const origins = [APP, API, CDN]
    for (let i = 0; i < 150; i += 1) {
      const origin = origins[i % 3]!
      recordCall(ledger, `${origin}${routes[origin]}?f${Math.floor(i / 3)}=1`, 'admin', `${APP}/dashboard`)
    }
    const fold = foldOperationLedger(ledger.snapshot().rows)
    assert.deepEqual([...fold.keys()].sort(), [...origins].sort())
    for (const origin of origins) {
      const bucket = fold.get(origin)!
      assert.equal(bucket.rowCount, 50)
      const templates = [...bucket.operations.values()].map(op => op.routeTemplate)
      assert.deepEqual([...new Set(templates)], [routes[origin]], `${origin} holds only its own operations`)
      assert.equal([...bucket.operations.values()].reduce((n, op) => n + op.argSlots.size, 0), 50)
    }

    const writes: Array<{ origin: string; pathTemplate: string }> = []
    const storage = {
      upsertEndpoint: (input: { origin: string; pathTemplate: string }) => { writes.push(input); return { id: `ep-${writes.length}` } },
      upsertEndpointParam: () => ({}),
    } as unknown as Parameters<typeof persistLedgerFold>[1]['storage']
    const res = persistLedgerFold(fold, { storage, runId: 'fold-run', scopeRevision: 1, source: 'spa_crawl', canRead: o => o !== CDN, riskScore: () => 50 })
    assert.equal(res.endpoints, 2)
    assert.equal(writes.filter(w => w.origin === APP && w.pathTemplate === '/v1/records').length, 0, 'api exchange creates 0 rows on the app origin')
    assert.ok(writes.some(w => w.origin === API && w.pathTemplate === '/v1/records'), 'api exchange lands on the api origin')
    assert.equal(writes.filter(w => w.origin === CDN).length, 0, 'out-of-grant bucket is never written')
  })
})

describe('access classes from broker redirect truth', () => {
  test('broker-followed 302 -> /login returning 200 HTML is login_shell, never authorized', () => {
    const ex = exchange({ pathAndQuery: '/admin', status: 200, redirectPaths: ['/login?next=%2Fadmin'], finalPathAndQuery: '/login?next=%2Fadmin' })
    assert.equal(classifyAccess({ origin: APP, requestedPathAndQuery: '/admin', exchange: ex }), 'login_shell')
    const onlyFinal = exchange({ pathAndQuery: '/admin', status: 200, finalPathAndQuery: '/signin' })
    assert.equal(classifyAccess({ origin: APP, requestedPathAndQuery: '/admin', exchange: onlyFinal }), 'login_shell')
    assert.equal(classifyAccess({ origin: APP, requestedPathAndQuery: '/admin', exchange: exchange({ pathAndQuery: '/admin', status: 200 }) }), 'authorized')
    assert.equal(classifyAccess({ origin: APP, requestedPathAndQuery: '/admin', status: 200, finalUrl: `${APP}/login` }), 'login_shell', 'client-router login redirect')
    assert.equal(classifyAccess({ origin: APP, requestedPathAndQuery: '/login', exchange: exchange({ pathAndQuery: '/login', status: 200 }) }), 'authorized', 'the login page itself')
  })

  test('status, shell and calibration classes', () => {
    const at = (status: number, over: Partial<AccessExchange> = {}) => classifyAccess({ origin: APP, requestedPathAndQuery: '/api/x', exchange: exchange({ pathAndQuery: '/api/x', status, ...over }) })
    assert.equal(at(403), 'forbidden')
    assert.equal(at(401), 'forbidden')
    assert.equal(at(404), 'soft404')
    assert.equal(at(502), 'error')
    assert.equal(at(200, { body: '<html><body><form><input type="password" name="p"></form></body></html>', reqHeaders: { accept: 'application/json' } }), 'login_shell')
    const soft = classifyAccess({ origin: APP, requestedPathAndQuery: '/nope', exchange: exchange({ pathAndQuery: '/nope', status: 200 }) }, { isSoftNotFound: () => true })
    assert.equal(soft, 'soft404')
  })
})

describe('paired-differential role_restricted', () => {
  test('anon budget exhaustion (no anon observation) yields 0 role_restricted', () => {
    const ledger = new PairedAccessLedger()
    ledger.note(APP, 'GET /admin', 'admin', 'authorized')
    assert.equal(ledger.roleRestrictedKeys(APP).size, 0)
    const paired = privilegeReasons({ key: 'GET /admin', personas: ['admin'], privilegedPath: false, minPersonas: 1, paired: ledger.roleRestrictedKeys(APP) })
    assert.deepEqual(paired, [])
    const legacy = privilegeReasons({ key: 'GET /admin', personas: ['admin'], privilegedPath: false, minPersonas: 1, paired: null })
    assert.deepEqual(legacy, ['role_restricted'], 'legacy persona-union heuristic (flag OFF) is unchanged')
  })

  test('paired admin authorized + anon login_shell on the exact (origin, key) -> role_restricted', () => {
    const ledger = new PairedAccessLedger()
    ledger.note(APP, 'GET /admin', 'admin', 'authorized')
    ledger.note(APP, 'GET /admin', 'anonymous', 'login_shell')
    ledger.note(API, 'GET /admin', 'anonymous', 'forbidden')
    assert.deepEqual([...ledger.roleRestrictedKeys(APP)], ['GET /admin'])
    assert.equal(ledger.roleRestrictedKeys(API).size, 0, 'a denial on another origin is not a pair')
    ledger.note(APP, 'GET /public', 'admin', 'authorized')
    ledger.note(APP, 'GET /public', 'anonymous', 'authorized')
    ledger.note(APP, 'GET /public', 'member', 'forbidden')
    assert.ok(!ledger.roleRestrictedKeys(APP).has('GET /public'), 'anonymously reachable routes are never role_restricted')
  })
})

describe('novelty-driven SPA state explorer', () => {
  const visit = (over: Partial<ExplorerVisit> = {}): ExplorerVisit => ({ links: ['/', '/about'], forms: [], exchanges: [], status: 200, ...over })
  const clean = (raw: string) => { try { const u = new URL(raw, APP); return u.origin === APP ? `${u.pathname}${u.search}${u.hash}` : null } catch { return null } }
  const word = (n: number) => { let s = ''; let k = n + 1; while (k > 0) { s += String.fromCharCode(97 + (k % 26)); k = Math.floor(k / 26) } return s }

  test('flag is default-OFF', () => {
    assert.equal(spaExplorerEnabled({}), false)
    assert.equal(spaExplorerEnabled({ [SPA_EXPLORER_ENV]: '1' }), true)
  })

  test('10k-state tarpit halts via novelty starvation within budget', () => {
    const started = Date.now()
    const ledger = new OperationLedger('tarpit-run')
    const explorer = new SpaStateExplorer({ origin: APP, enabled: true, maxDepth: 4, clean, ledgerRows: () => ledger.snapshot().rows })
    explorer.beginPersona(undefined)
    const tarpit = Array.from({ length: 10_000 }, (_, i) => `/w/${word(i)}`)
    let visits = 0
    for (let item = explorer.next(); item && visits < 10_000; item = explorer.next()) {
      visits += 1
      recordCall(ledger, `${APP}/api/feed`, undefined, `${APP}${item.pathAndQuery}`)
      const page = item.pathAndQuery === '/' ? visit({ links: tarpit }) : visit({ interactiveTraversal: { visitedUrls: [`/w/${word(visits + 20_000)}#/cal/${visits}`] } })
      if (explorer.observe(item, page)) for (const link of page.links) explorer.enqueue(link, item.depth + 1)
    }
    assert.ok(visits >= 9 && visits <= 12, `tarpit explored ${visits} states`)
    assert.equal(explorer.summary().starvedPersonas, 1)
    assert.ok(Date.now() - started < 2_000)
  })

  test('ledger novelty keeps productive states expanding; template caps at 3 affordance variants', () => {
    const ledger = new OperationLedger('novel-run')
    const explorer = new SpaStateExplorer({ origin: APP, enabled: true, maxDepth: 4, clean, ledgerRows: () => ledger.snapshot().rows })
    explorer.beginPersona('admin')
    const pages = ['/', '/reports', '/billing', '/team', '/audit']
    const seen: string[] = []
    for (let item = explorer.next(); item; item = explorer.next()) {
      seen.push(item.pathAndQuery)
      recordCall(ledger, `${API}/v1${item.pathAndQuery === '/' ? '/home' : item.pathAndQuery}`, 'admin', `${APP}${item.pathAndQuery}`)
      const isItem = item.pathAndQuery.startsWith('/items/')
      const page = visit({
        links: item.pathAndQuery === '/' ? [...pages, ...Array.from({ length: 6 }, (_, i) => `/items/${1000 + i}`)] : ['/'],
        forms: isItem ? [{ action: '/x', method: 'POST', inputNames: [`variant${item.pathAndQuery}`] }] : [],
      })
      if (explorer.observe(item, page)) for (const link of page.links) explorer.enqueue(link, item.depth + 1)
    }
    for (const p of pages) assert.ok(seen.includes(p), `${p} visited`)
    assert.equal(seen.filter(p => p.startsWith('/items/')).length, 3, 'SPA_STATE_EXPLOSION_GUARD: 3 affordance variants per route template')
    const fold = explorer.ledgerFold()!
    assert.ok(fold.get(API)!.operations.size >= pages.length)
    assert.equal(fold.has(APP), false)
  })

  test('legacy frontier (flag OFF) keeps exact-URL dedupe + 2 visits per template', () => {
    const explorer = new SpaStateExplorer({ origin: APP, enabled: false, maxDepth: 3, clean })
    explorer.beginPersona(undefined)
    const seen: string[] = []
    for (let item = explorer.next(); item; item = explorer.next()) {
      seen.push(item.pathAndQuery)
      assert.equal(explorer.observe(item, visit()), true)
      if (item.pathAndQuery === '/') for (const id of [1001, 1002, 1003, 1001]) explorer.enqueue(`/items/${id}`, 1)
    }
    assert.deepEqual(seen, ['/', '/items/1001', '/items/1002'])
    assert.equal(explorer.ledgerFold(), null)
    assert.equal(explorer.roleRestrictedKeys(), null)
  })
})

describe('crawlStateGraph wiring (KOVO_V12_SPA_EXPLORER)', () => {
  function fakeBrowser(runId: string, anonSeesAdmin: boolean): ScopedBrowser {
    const visitPage = async (req: { pathAndQuery: string; persona?: string }) => {
      const persona = req.persona
      const path = req.pathAndQuery
      const anonAdmin = !persona && path === '/admin'
      const nav = exchange({
        pathAndQuery: path,
        status: 200,
        personaHandle: persona ?? null,
        ...(anonAdmin ? { redirectPaths: ['/login'], finalPathAndQuery: '/login' } : {}),
      })
      if (!anonAdmin) recordCall(operationLedgerForRun(runId), `${API}/v1/records?scope=team`, persona, `${APP}${path}`)
      return {
        origin: APP, finalUrl: `${APP}${path}`, title: 'fixture', status: 200, domSnippet: '',
        links: path === '/' && (persona || anonSeesAdmin) ? ['/admin'] : [],
        forms: [], xhrRequests: [], allRequests: [], blockedOrigins: [], consoleMessages: [],
        postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false },
        cookieNames: [], localStorageKeys: [], sessionStorageKeys: [], canaryCheck: { token: null, triggered: false, detail: null },
        domSinkTraces: [], exchangeIds: [], exchanges: [nav], durationMs: 1,
      }
    }
    return { visitPage } as unknown as ScopedBrowser
  }

  async function crawl(t: Parameters<typeof makeStore>[0], flag: string | undefined, anonSeesAdmin: boolean) {
    const { storage } = makeStore(t, 'kovo-c14-explorer-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [APP, API], budgetRequests: 900 })
    const prev = process.env[SPA_EXPLORER_ENV]
    if (flag === undefined) delete process.env[SPA_EXPLORER_ENV]
    else process.env[SPA_EXPLORER_ENV] = flag
    try {
      const res = await crawlStateGraph({
        storage, runId, scopeRevision: run.scopeRevision, origin: APP, personas: ['admin'], maxPages: 8, maxDepth: 2,
        browser: fakeBrowser(runId, anonSeesAdmin), grant: makeLabGrant(APP, { canRead: o => o === APP || o === API }), signal: AbortSignal.timeout(10_000),
      })
      return { res, storage, runId }
    } finally {
      if (prev === undefined) delete process.env[SPA_EXPLORER_ENV]
      else process.env[SPA_EXPLORER_ENV] = prev
    }
  }

  test('paired admin + anon login_shell -> role_restricted; API-origin ops fold onto the API origin only', async t => {
    const { res, storage, runId } = await crawl(t, '1', true)
    assert.ok(res.roleRestrictedKeys?.includes('GET /admin'))
    assert.match(res.privilegedEndpoints?.find(e => e.pathTemplate === '/admin')?.reason ?? '', /role_restricted/)
    assert.ok(storage.listEndpoints(runId, { origin: API }).some(e => e.pathTemplate === '/v1/records'))
    assert.equal(storage.listEndpoints(runId, { origin: APP }).some(e => e.pathTemplate === '/v1/records'), false)
  })

  test('anon never reaching /admin (budget-exhausted) -> no role_restricted with the flag ON', async t => {
    const on = await crawl(t, '1', false)
    assert.equal(on.res.roleRestrictedKeys?.length, 0)
    assert.ok(!(on.res.privilegedEndpoints ?? []).some(e => e.reason.includes('role_restricted')))
    const off = await crawl(t, undefined, false)
    assert.equal(off.res.roleRestrictedKeys, undefined, 'flag OFF keeps the legacy result shape')
    assert.ok((off.res.privilegedEndpoints ?? []).some(e => e.pathTemplate === '/admin' && e.reason.includes('role_restricted')), 'legacy unpaired heuristic still fires (the class the flag retires)')
  })
})
