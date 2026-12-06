/**
 * Post-harvest App Router page materialization + page-referenced client chunk harvest (Next.js Server Actions).
 *
 * Locks the general mechanisms against a hermetic loopback Next.js-shaped app (no app-specific names in product code):
 *   - a concrete authenticated URL (root redirect target / harvested document) binds `[param]` page templates
 *     positionally, so every sibling template under the same scope is materialized and fetched;
 *   - each fetched page's `<script src>` client chunks AND inline flight chunk literals are fetched once per run
 *     (deduped across pages, concurrent) and their Server Actions pair 100% with export names + the referencing page;
 *   - a chunk already parsed on another lane is never re-fetched; its unrouted actions bind to the referencing page;
 *   - a later pass on the same ledger never revisits routes an earlier pass visited;
 *   - App Router page chunk paths seed templates when no repo is mounted (black-box).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import {
  extractNextPageChunkRefs,
  liveAppRouterPageSeeds,
  NextPageChunkHarvester,
} from '../src/server/discovery/next-page-chunk-harvest.ts'
import { NextServerActionLedger } from '../src/server/discovery/nextjs-server-actions.ts'
import {
  bindRouteParamCandidates,
  extractRouteParamCandidates,
  isOpaqueRouteParamValue,
} from '../src/server/discovery/next-route-param-bodies.ts'
import type {
  Phase0OriginCtx,
  Phase0RunCtx,
} from '../src/server/discovery/providers/phase0/context.ts'
import { phase0OriginSafeGet } from '../src/server/discovery/providers/phase0/stages/origin-fetch.ts'
import { phase0PostHarvestNextPages } from '../src/server/discovery/providers/phase0/stages/origin-next-pages.ts'
import {
  NEXT_POST_HARVEST_PAGE_LANE,
  resolveNextPostHarvestPageLaneRequests,
} from '../src/server/run-safety-budgets.ts'

const hex42 = (n: number): string => n.toString(16).padStart(42, 'a')
const action = (n: number, name: string): string =>
  `(0,t.createServerReference)("${hex42(n)}",t.callServer,void 0,t.findSourceMapURL,"${name}")`
const SCOPE = '/environments/env_123'

const CHUNKS: Record<string, string> = {
  '/_next/static/chunks/main.js': 'self.__next_main=1;',
  '/_next/static/chunks/shared-0a1b.js': `var s=${action(1, 'deleteSurveyAction')};`,
  '/_next/static/chunks/webhooks-2c3d.js': `var w=${action(2, 'createWebhookAction')};`,
  '/_next/static/chunks/settings-4e5f.js': `var p=${action(3, 'updateSettingsAction')};`,
}
const page = (body: string): string =>
  `<!doctype html><html><head><script src="/_next/static/chunks/main.js" async></script>${body}</head><body></body></html>`
const PAGES: Record<string, string> = {
  '/': page(''),
  [`${SCOPE}/surveys`]: page(
    '<script src="/_next/static/chunks/shared-0a1b.js" async=""></script>',
  ),
  [`${SCOPE}/webhooks`]: page(
    '<script async src="/_next/static/chunks/webhooks-2c3d.js?dpl=b1"></script><script src="/_next/static/chunks/shared-0a1b.js"></script>',
  ),
  // Turbopack/RSC: the page's client chunk is only named inside the inline flight payload (escaped literal).
  [`${SCOPE}/settings`]: page(
    '<script>self.__next_f.push([1,"3:I[\\"1\\",[\\"/_next/static/chunks/settings-4e5f.js\\"],\\"default\\"]"])</script>' +
      '<script src="/_next/static/chunks/shared-0a1b.js"></script>',
  ),
}
const REPO: Record<string, string> = {
  'apps/web/app/environments/[environmentId]/surveys/page.tsx':
    'export default function P() { return null }',
  'apps/web/app/environments/[environmentId]/webhooks/page.tsx':
    "'use server'\nexport default function P() { return <form /> }",
  'apps/web/app/environments/[environmentId]/settings/page.tsx':
    "'use server'\nexport default function P() { return <form /> }",
}

let server: Server
let origin = ''
const hits = new Map<string, number>()

before(async () => {
  server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://x').pathname
    hits.set(path, (hits.get(path) ?? 0) + 1)
    if (path === '/') {
      // Authenticated landing: the session's tenant scope arrives only through the redirect target.
      res.writeHead(307, { location: `${SCOPE}/surveys` })
      res.end()
      return
    }
    const html = PAGES[path],
      js = CHUNKS[path]
    if (html !== undefined)
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(html)
    else if (js !== undefined)
      res.writeHead(200, { 'content-type': 'application/javascript' }).end(js)
    else res.writeHead(404).end()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => server.close())

const withRepo = async (fn: (root: string) => Promise<void>): Promise<void> => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-next-html-chunks-'))
  try {
    for (const [rel, src] of Object.entries(REPO)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), src)
    }
    await fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const fetchText = async (url: string): Promise<{ body: string; finalPath: string } | undefined> => {
  const res = await fetch(url)
  if (!res.ok) return undefined
  const u = new URL(res.url)
  return { body: await res.text(), finalPath: `${u.pathname}${u.search}` }
}

/** Mirrors the product pass: fetch the page (following the authenticated redirect), harvest its referenced chunks. */
const runPass = async (
  ledger: NextServerActionLedger,
  harvester: NextPageChunkHarvester,
  opts: {
    reposDir?: string
    concreteUrls?: string[]
    extraSeeds?: ReturnType<typeof liveAppRouterPageSeeds>
  },
): Promise<string[]> => {
  const visited: string[] = []
  await ledger.visitPageSeeds({
    origin,
    origins: [origin],
    ...(opts.reposDir ? { reposDir: opts.reposDir } : {}),
    scripts: ['/_next/static/chunks/main.js'],
    links: [],
    ...(opts.concreteUrls ? { concreteUrls: opts.concreteUrls } : {}),
    ...(opts.extraSeeds ? { extraSeeds: opts.extraSeeds } : {}),
    shouldStop: () => false,
    visit: async route => {
      visited.push(route)
      const got = await fetchText(`${origin}${route}`)
      if (!got) return []
      await harvester.harvestPage(`${origin}${got.finalPath}`, got.body)
      return got.finalPath === route ? [] : [got.finalPath]
    },
  })
  return visited
}

const newHarvester = (ledger: NextServerActionLedger): NextPageChunkHarvester =>
  new NextPageChunkHarvester(ledger, {
    concurrency: 3,
    shouldStop: () => false,
    fetchChunk: async url => (await fetchText(url))?.body,
  })

describe('page-referenced Next.js chunk extraction', () => {
  it('reads <script src> chunks (query kept) and escaped flight chunk literals, skipping non-chunk scripts', () => {
    const refs = extractNextPageChunkRefs(
      PAGES[`${SCOPE}/webhooks`]! +
        PAGES[`${SCOPE}/settings`]! +
        '<script src="/vendor/analytics.js"></script>',
    )
    assert.ok(refs.includes('/_next/static/chunks/webhooks-2c3d.js?dpl=b1'))
    assert.ok(refs.includes('/_next/static/chunks/settings-4e5f.js'))
    assert.ok(refs.includes('/_next/static/chunks/shared-0a1b.js'))
    assert.ok(!refs.some(r => r.includes('/vendor/')))
  })

  it('App Router page chunk paths and :param action routes become black-box page templates', () => {
    const seeds = liveAppRouterPageSeeds(
      [
        '/_next/static/chunks/app/(app)/environments/[environmentId]/webhooks/page-9f.js',
        '/_next/static/chunks/main.js',
      ],
      [
        {
          origin: 'http://h',
          actionId: hex42(9),
          pageRoute: '/environments/:environmentId/settings',
          headerHint: 'Next-Action',
        },
      ],
    )
    assert.deepEqual(seeds.map(s => s.route).sort(), [
      '/environments/:environmentId/settings',
      '/environments/:environmentId/webhooks',
    ])
  })
})

describe('post-harvest App Router page materialization + chunk ingestion (loopback)', () => {
  it('root redirect binds environmentId structurally; every sibling page + chunk is fetched once and 100% paired', async () => {
    hits.clear()
    await withRepo(async root => {
      const ledger = new NextServerActionLedger()
      const harvester = newHarvester(ledger)
      const visited = await runPass(ledger, harvester, { reposDir: root })
      assert.equal(
        visited[0],
        '/',
        'all templates unbound: the authenticated landing is probed first',
      )
      assert.deepEqual(
        visited.slice(1).sort(),
        [`${SCOPE}/settings`, `${SCOPE}/webhooks`],
        'the redirect target binds environmentId; the landed page itself is never re-selected',
      )
      for (const path of [`${SCOPE}/surveys`, `${SCOPE}/webhooks`, `${SCOPE}/settings`])
        assert.equal(hits.get(path), 1, path)
      for (const chunk of Object.keys(CHUNKS))
        assert.equal(hits.get(chunk), 1, `${chunk} fetched exactly once`)

      const byName = new Map(ledger.hints().map(h => [h.exportName, h]))
      assert.equal(ledger.hints().length, 3)
      assert.equal(byName.get('createWebhookAction')?.pageRoute, `${SCOPE}/webhooks`)
      assert.equal(byName.get('updateSettingsAction')?.pageRoute, `${SCOPE}/settings`)
      assert.equal(byName.get('deleteSurveyAction')?.pageRoute, `${SCOPE}/surveys`)
      assert.ok(
        ledger.hints().every(h => h.exportName && h.pageRoute),
        '100% named + paired',
      )
      assert.equal(harvester.stats.chunksFetched, Object.keys(CHUNKS).length)
      assert.equal(harvester.stats.actionsPaired, 3)

      // A later pass on the same ledger (e.g. seed pass then post-harvest pass) never revisits earlier routes.
      const again = await runPass(ledger, harvester, {
        reposDir: root,
        concreteUrls: [`${SCOPE}/surveys`],
      })
      assert.deepEqual(again, [])
    })
  })

  it('a harvested document binds templates without a root probe; an already-parsed chunk is never re-fetched', async () => {
    hits.clear()
    await withRepo(async root => {
      const ledger = new NextServerActionLedger()
      // The JS lane already parsed the shared chunk with no page binding.
      ledger.add({
        origin,
        chunkPath: '/_next/static/chunks/shared-0a1b.js',
        code: CHUNKS['/_next/static/chunks/shared-0a1b.js']!,
      })
      assert.equal(ledger.hints()[0]?.pageRoute, undefined)
      const harvester = newHarvester(ledger)
      const visited = await runPass(ledger, harvester, {
        reposDir: root,
        concreteUrls: [`${SCOPE}/surveys?tab=all`],
      })
      assert.deepEqual(visited.sort(), [`${SCOPE}/settings`, `${SCOPE}/webhooks`])
      assert.equal(hits.get('/'), undefined)
      assert.equal(
        hits.get('/_next/static/chunks/shared-0a1b.js'),
        undefined,
        'parsed chunk never re-fetched',
      )
      assert.equal(harvester.stats.chunksAlreadyParsed, 2)
      const shared = ledger.hints().find(h => h.exportName === 'deleteSurveyAction')
      assert.ok(
        shared?.pageRoute?.startsWith(`${SCOPE}/`),
        'unrouted action bound to a referencing page',
      )
      assert.ok(ledger.hints().every(h => h.exportName && h.pageRoute))
    })
  })

  it('black-box: live page-chunk templates materialize without a mounted repo', async () => {
    hits.clear()
    const ledger = new NextServerActionLedger()
    const harvester = newHarvester(ledger)
    const extraSeeds = liveAppRouterPageSeeds(
      ['/_next/static/chunks/app/environments/[environmentId]/webhooks/page-77.js'],
      [],
    )
    const visited = await runPass(ledger, harvester, {
      concreteUrls: [`${SCOPE}/surveys`],
      extraSeeds,
    })
    assert.deepEqual(visited, [`${SCOPE}/webhooks`])
    assert.equal(
      ledger.hints().find(h => h.exportName === 'createWebhookAction')?.pageRoute,
      `${SCOPE}/webhooks`,
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Product pass: `phase0PostHarvestNextPages` driven through the real Phase-0 `safeGet` against a loopback app whose
// authenticated root carries the session's entity id ONLY inside an escaped RSC flight payload (no redirect).
// ---------------------------------------------------------------------------------------------------------------
const ENV = 'env_abc123'
const SRV = 'srv_xyz789'
const PASS1_CHUNK = '/_next/static/chunks/0_~wr7ze4j84r.js'
const PASS2_CHUNK = '/_next/static/chunks/0.cvqlxt1ixwp.js'
const flight = (payload: string): string =>
  `<script>self.__next_f.push([1,"${payload.replaceAll('"', '\\"')}"])</script>`
const PRODUCT_PAGES = (rootFlight: string): Record<string, string> => ({
  '/': page(flight(`0:{"user":{"name":"u"},"userEnvironments":[{"id":"${rootFlight}"}]}`)),
  [`/environments/${ENV}/surveys`]: page(
    `<script src="${PASS1_CHUNK}" async=""></script>` +
      flight(`5:{"surveys":[{"name":"s","id":"${SRV}","status":"draft"}]}`),
  ),
  [`/environments/${ENV}/surveys/${SRV}/responses`]: page(
    flight(`3:I["9",["static/chunks/0.cvqlxt1ixwp.js"],"default"]`),
  ),
})
const PRODUCT_CHUNKS: Record<string, string> = {
  '/_next/static/chunks/main.js': 'self.__next_main=1;',
  [PASS1_CHUNK]: `var a=${action(11, 'copySurveyToOtherEnvironmentAction')};`,
  [PASS2_CHUNK]: `var b=${action(12, 'deleteResponseAction')},c=${action(13, 'updateResponseNoteAction')};`,
}
const PRODUCT_REPO: Record<string, string> = {
  'apps/web/app/environments/[environmentId]/surveys/page.tsx':
    'export default function P() { return null }',
  'apps/web/app/environments/[environmentId]/surveys/[surveyId]/responses/page.tsx':
    "'use server'\nexport default function P() { return <form /> }",
}

async function withProductApp(
  rootEnvId: string | undefined,
  fn: (o: string, hits: Map<string, number>) => Promise<void>,
): Promise<void> {
  const productHits = new Map<string, number>()
  const pages = PRODUCT_PAGES(rootEnvId ?? '')
  if (!rootEnvId) pages['/'] = page(flight('0:{"user":{"name":"u"}}'))
  const srv = createServer((req, res) => {
    const path = decodeURIComponent(new URL(req.url ?? '/', 'http://x').pathname)
    productHits.set(path, (productHits.get(path) ?? 0) + 1)
    const html = pages[path],
      js = PRODUCT_CHUNKS[path]
    if (html !== undefined)
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(html)
    else if (js !== undefined)
      res.writeHead(200, { 'content-type': 'application/javascript' }).end(js)
    else res.writeHead(404).end()
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  try {
    await fn(`http://127.0.0.1:${(srv.address() as AddressInfo).port}`, productHits)
  } finally {
    srv.close()
  }
}

/** Minimal Phase-0 run/origin contexts wired to the real `phase0OriginSafeGet` over a loopback fetch broker. */
function productCtx(o: string, reposDir: string) {
  const events: Array<{ kind: string; data: Record<string, unknown> }> = []
  const truncations: string[] = []
  const ledger = new NextServerActionLedger()
  const run = {
    host: { classifyEdgeProtectionWallResponse: () => null },
    signal: new AbortController().signal,
    perOriginCap: 250,
    navOverflow: 16,
    prepassCeiling: Number.MAX_SAFE_INTEGER,
    requestsUsed: 0,
    authRequests: 0,
    grant: { canRead: () => true },
    broker: {
      executeHttp: async (req: { origin: string; method: string; pathAndQuery: string }) => {
        const res = await fetch(`${req.origin}${req.pathAndQuery}`)
        const u = new URL(res.url)
        const finalPathAndQuery = `${u.pathname}${u.search}`
        return {
          origin: req.origin,
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          status: res.status,
          mediaType: res.headers.get('content-type') ?? '',
          body: await res.text(),
          personaHandle: null,
          ...(finalPathAndQuery !== req.pathAndQuery ? { finalPathAndQuery } : {}),
        }
      },
    },
    runId: 'run_1',
    params: { reposDir },
    requestTimeoutMs: 5_000,
    scopeRevision: 1,
    storage: {
      trackExchangeResources: () => [],
      event: (_runId: string, kind: string, _msg: string, data: Record<string, unknown>) =>
        events.push({ kind, data }),
    },
    nextActionLedger: ledger,
    normalizedOrigins: [o],
    noteTruncation: (category: string) => truncations.push(category),
  } as unknown as Phase0RunCtx
  const oc = {
    origin: o,
    originUsed: 0,
    originHalted: false,
    probedPaths: new Set<string>(),
    edgeWallDistinctPaths: new Set<string>(),
    edgeWallMatch: null,
    nonEdgeWallResponses: 0,
    healthyResponses: 0,
    consecutiveDeadResponses: 0,
    htmlResponsesObserved: 0,
    rejectedPersonas: new Set<string>(),
    discoveryPersona: undefined,
    noteDiscoveryResponse: () => {},
    isPersonaWideAuthInvalidation: () => false,
    nextUsablePersona: () => undefined,
    personaForOrigin: () => undefined,
    jsQueue: ['/_next/static/chunks/main.js'],
    navVisited: new Set<string>(),
    idsByCollection: new Map<string, string[]>(),
    softNotFoundResponse: () => false,
    recordEndpoint: () => ({}),
  } as unknown as Phase0OriginCtx
  phase0OriginSafeGet(run, oc)
  return { run, oc, ledger, events, truncations }
}

/** The Phase-0 seed pass (`origin-seed.ts`): repo templates + ledger root probe through the shared `safeGet`. */
async function seedPass(
  ledger: NextServerActionLedger,
  oc: Phase0OriginCtx,
  reposDir: string,
): Promise<string[]> {
  const visited: string[] = []
  await ledger.visitPageSeeds({
    origin: oc.origin,
    origins: [oc.origin],
    reposDir,
    scripts: ['/_next/static/chunks/main.js'],
    links: [],
    shouldStop: () => false,
    visit: async route => {
      visited.push(route)
      await oc.safeGet(route)
      return []
    },
  })
  return visited
}

describe('phase0PostHarvestNextPages: dedicated lane + structural RSC/JSON param binding + nested 2-pass expansion', () => {
  it('runs past an exhausted origin cap, binds environmentId from the escaped flight payload, then surveyId from pass 1', async () => {
    await withProductApp(ENV, async (o, productHits) => {
      const root = mkdtempSync(join(tmpdir(), 'kovo-next-post-harvest-'))
      try {
        for (const [rel, src] of Object.entries(PRODUCT_REPO)) {
          mkdirSync(dirname(join(root, rel)), { recursive: true })
          writeFileSync(join(root, rel), src)
        }
        const { run, oc, ledger, events } = productCtx(o, root)
        // The Phase-0 seed pass probed the authenticated root (200 HTML, NO redirect): every template stayed unbound.
        assert.deepEqual(await seedPass(ledger, oc, root), ['/'])
        // Browser harvest + late JS lane already drained the origin cap and the sanctioned overflow.
        oc.originUsed = run.perOriginCap + run.navOverflow + 38
        const bound: string[] = []
        await phase0PostHarvestNextPages(run, oc, [], hints =>
          bound.push(...hints.map(h => h.actionId)),
        )

        assert.equal(
          productHits.get(`/environments/${ENV}/surveys`),
          1,
          'pass 1 page fetched under the dedicated lane',
        )
        assert.equal(
          productHits.get(`/environments/${ENV}/surveys/${SRV}/responses`),
          1,
          'pass 2 nested page fetched',
        )
        assert.equal(productHits.get(PASS1_CHUNK), 1, 'turbopack chunk with `~` / `_` fetched once')
        assert.equal(
          productHits.get(PASS2_CHUNK),
          1,
          'escaped flight `static/chunks/` literal with dots fetched once',
        )
        assert.equal(productHits.get('/'), 1, 'the root is never re-fetched')

        const hints = ledger.hints()
        assert.equal(hints.length, 3)
        const byName = new Map(hints.map(h => [h.exportName, h.pageRoute]))
        assert.equal(
          byName.get('copySurveyToOtherEnvironmentAction'),
          `/environments/${ENV}/surveys`,
        )
        assert.equal(
          byName.get('deleteResponseAction'),
          `/environments/${ENV}/surveys/${SRV}/responses`,
        )
        assert.equal(
          byName.get('updateResponseNoteAction'),
          `/environments/${ENV}/surveys/${SRV}/responses`,
        )
        assert.ok(
          hints.every(h => h.exportName && h.pageRoute),
          '100% named + paired',
        )
        assert.equal(new Set(bound).size, 3)

        const ev = events.find(e => e.kind === 'phase0.next_page_seed_post_harvest')?.data
        assert.ok(ev, 'structured post-harvest telemetry emitted')
        assert.equal(ev.pagesVisited, 2)
        assert.equal(ev.pagesVisitedPass1, 1)
        assert.equal(ev.pagesVisitedPass2, 1)
        assert.equal(ev.boundParams, 2)
        assert.equal(ev.actionsAdded, 3)
        assert.equal(ev.chunksFetched, 3, 'main + pass-1 + pass-2 chunks, each once')
        assert.equal(productHits.get('/_next/static/chunks/main.js'), 1)
        assert.ok(Number(ev.laneUsed) <= Number(ev.laneCeiling))
        assert.equal(ev.laneCeiling, resolveNextPostHarvestPageLaneRequests(2))
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })
  })

  it('clean twin: a root without entity ids binds nothing and never guesses a page (0 fetches past the root)', async () => {
    await withProductApp(undefined, async (o, productHits) => {
      const root = mkdtempSync(join(tmpdir(), 'kovo-next-post-harvest-clean-'))
      try {
        for (const [rel, src] of Object.entries(PRODUCT_REPO)) {
          mkdirSync(dirname(join(root, rel)), { recursive: true })
          writeFileSync(join(root, rel), src)
        }
        const { run, oc, ledger, events } = productCtx(o, root)
        await seedPass(ledger, oc, root)
        oc.originUsed = run.perOriginCap + run.navOverflow + 38
        await phase0PostHarvestNextPages(run, oc, [], () => {})
        assert.deepEqual([...productHits.keys()], ['/'])
        assert.equal(ledger.hints().length, 0)
        assert.equal(events.length, 0)
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })
  })
})

describe('structural route-param candidates (pure)', () => {
  it('rejects human-readable i18n labels and keeps opaque ids (numeric, uuid, cuid, prefixed)', () => {
    for (const v of ['Organisations-ID', 'Umfrage-ID', 'Survey', 'new', 'Survey ID', '{id}'])
      assert.equal(isOpaqueRouteParamValue(v), false, v)
    for (const v of [
      '42',
      '3f1c9e2a-0b7d-4c1e-9a55-2d1f0c8b7a61',
      'c5221eeedc8043d12f0d2477b',
      'prj_77',
    ])
      assert.equal(isOpaqueRouteParamValue(v), true, v)
    const body =
      '{"organizationId":"Organisations-ID","surveyId":"Umfrage-ID","teams":[{"id":"Team-ID"}],' +
      '"orgSlug":"Acme Corp","projectSlug":"acme-web"}'
    const ids = bindRouteParamCandidates(extractRouteParamCandidates(body), [
      '/organizations/:organizationId',
      '/surveys/:surveyId',
      '/teams/:teamId',
      '/orgs/:orgSlug',
      '/projects/:projectSlug',
    ])
    assert.deepEqual(
      ids.map(i => [i.fieldName, i.resourceId]),
      [['projectSlug', 'acme-web']],
      'only the lower-case kebab URL slug survives',
    )
  })

  it('binds every opaque element of raw and escaped string-array containers', () => {
    const raw = '{"userEnvironments":["c5221eeedc8043d12f0d2477b","cm2abc9xyz", "Production"]}'
    const escaped = `self.__next_f.push([1,"0:{\\"userEnvironments\\":[\\"c5221eeedc8043d12f0d2477b\\"]}"])`
    const tpl = ['/environments/[environmentId]/surveys']
    assert.deepEqual(
      bindRouteParamCandidates(extractRouteParamCandidates(raw), tpl).map(i => i.resourceId),
      ['c5221eeedc8043d12f0d2477b', 'cm2abc9xyz'],
    )
    assert.deepEqual(
      bindRouteParamCandidates(extractRouteParamCandidates(escaped), tpl).map(i => i.resourceId),
      ['c5221eeedc8043d12f0d2477b'],
    )
  })

  it('binds by exact key, parent path segment, and `<prefix><stem>s?` container using only the param name', () => {
    const body =
      '{"environmentId":"cl0envaaaa1","x":{"projects":[{"name":"p","id":"prj_77"}]}}' +
      '<a href="/workspaces/ws_42/settings">s</a><a href="/workspaces/new">n</a>'
    const cands = extractRouteParamCandidates(body)
    const ids = bindRouteParamCandidates(cands, [
      '/environments/:environmentId/x',
      '/projects/[projectId]',
      '/workspaces/:workspaceId/settings',
      '/teams/:teamId',
    ])
    const byParam = new Map(ids.map(i => [i.fieldName, i.resourceId]))
    assert.equal(byParam.get('environmentId'), 'cl0envaaaa1')
    assert.equal(byParam.get('projectId'), 'prj_77')
    assert.equal(byParam.get('workspaceId'), 'ws_42', 'digit-free static slug `new` never binds')
    assert.equal(byParam.has('teamId'), false, 'unrelated params stay unbound (fail-closed)')
  })

  it('the lane ceiling scales with page templates and is finite', () => {
    assert.ok(
      resolveNextPostHarvestPageLaneRequests(10) > resolveNextPostHarvestPageLaneRequests(1),
    )
    assert.equal(
      resolveNextPostHarvestPageLaneRequests(Number.POSITIVE_INFINITY),
      NEXT_POST_HARVEST_PAGE_LANE.hardCeilingRequests,
    )
    assert.equal(
      resolveNextPostHarvestPageLaneRequests(Number.NaN),
      NEXT_POST_HARVEST_PAGE_LANE.baseRequests,
    )
  })
})

describe('route-param body indexing skips static assets and binds RSC string arrays (loopback)', () => {
  const ENV_ID = 'c5221eeedc8043d12f0d2477b'
  const I18N = '{"organizationId":"Organisations-ID","surveyId":"Umfrage-ID"}'
  const SOURCEMAP =
    '{"version":3,"sourcesContent":["const t={\\"organizationId\\":\\"org9a8b7c6d5e\\",' +
    '\\"surveyId\\":\\"Umfrage-ID\\"}"]}'
  const REPO_FILES: Record<string, string> = {
    'apps/web/app/environments/[environmentId]/surveys/page.tsx':
      'export default function P() { return null }',
    'apps/web/app/organizations/[organizationId]/settings/page.tsx':
      'export default function P() { return null }',
    'apps/web/app/environments/[environmentId]/surveys/[surveyId]/summary/page.tsx':
      'export default function P() { return null }',
  }

  it('ignores `.js.map` / `.js` / i18n bodies and materializes `/environments/<id>/*` from the escaped array', async () => {
    const seen = new Map<string, number>()
    const srv = createServer((req, res) => {
      const path = decodeURIComponent(new URL(req.url ?? '/', 'http://x').pathname)
      seen.set(path, (seen.get(path) ?? 0) + 1)
      if (path === '/')
        res
          .writeHead(200, { 'content-type': 'text/html' })
          .end(page(flight(`0:{"user":{"name":"u"},"userEnvironments":["${ENV_ID}"]}`)))
      else if (path === `/environments/${ENV_ID}/surveys`)
        res.writeHead(200, { 'content-type': 'text/html' }).end(page(''))
      else if (path === '/_next/static/chunks/app.js.map')
        res.writeHead(200, { 'content-type': 'application/json' }).end(SOURCEMAP)
      else if (path === '/_next/static/chunks/i18n.js')
        res.writeHead(200, { 'content-type': 'application/json' }).end(I18N)
      else if (path === '/api/i18n')
        res.writeHead(200, { 'content-type': 'application/json' }).end(I18N)
      else if (path === '/_next/static/chunks/main.js')
        res.writeHead(200, { 'content-type': 'application/javascript' }).end('self.m=1;')
      else res.writeHead(404).end()
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    const o = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
    const root = mkdtempSync(join(tmpdir(), 'kovo-next-param-assets-'))
    try {
      for (const [rel, src] of Object.entries(REPO_FILES)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), src)
      }
      const { run, oc, ledger, events } = productCtx(o, root)
      for (const p of [
        '/_next/static/chunks/app.js.map',
        '/_next/static/chunks/i18n.js',
        '/api/i18n',
      ])
        await oc.safeGet(p)
      await seedPass(ledger, oc, root)
      oc.originUsed = run.perOriginCap + run.navOverflow + 38
      await phase0PostHarvestNextPages(run, oc, [], () => {})

      assert.equal(seen.get(`/environments/${ENV_ID}/surveys`), 1, 'string-array id bound')
      const bogus = [...seen.keys()].filter(
        p => p.startsWith('/organizations/') || /Organisations|Umfrage|org9a8b7c6d5e/.test(p),
      )
      assert.deepEqual(bogus, [], 'asset / i18n dictionary strings never become route ids')
      const ev = events.find(e => e.kind === 'phase0.next_page_seed_post_harvest')?.data
      assert.ok(ev)
      assert.equal(ev.boundParams, 1)
    } finally {
      rmSync(root, { recursive: true, force: true })
      srv.close()
    }
  })
})
