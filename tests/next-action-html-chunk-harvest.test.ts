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
