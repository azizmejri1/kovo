/**
 * Page-referenced Next.js client chunk harvest: an authenticated App Router page document names the client chunks
 * that carry its `createServerReference` Server Actions (`<script src="/_next/static/chunks/*.js">` tags plus the
 * escaped chunk literals of the inline RSC flight payload / build manifest). Every unseen same-origin chunk is fetched
 * once per run (concurrently, deduped by URL across pages) and fed to the ledger bound to the page that referenced it;
 * a chunk the ledger already parsed on any lane only binds its still-unrouted actions to that page (no re-fetch).
 */
import {
  extractNextChunkMapUrls,
  inferAppRouterPageRoute,
  isNextClientChunkPath,
  type AppRouterPageSeed,
  type ChunkMapTruncationSink,
  type NextServerActionHint,
  type NextServerActionLedger,
} from './nextjs-server-actions.ts'

const SCRIPT_TAG_RE = /<script\b[^>]*>/gi
const SRC_ATTR_RE = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i

/** Raw chunk specifiers a page document references: `<script src>` Next client chunks, then inline flight literals. */
export function extractNextPageChunkRefs(
  html: string,
  onTruncate?: ChunkMapTruncationSink,
): string[] {
  const out = new Set<string>()
  for (const tag of html.matchAll(SCRIPT_TAG_RE)) {
    const m = SRC_ATTR_RE.exec(tag[0])
    const src = (m?.[1] ?? m?.[2] ?? m?.[3] ?? '').trim().replaceAll('&amp;', '&')
    if (src && isNextClientChunkPath(src)) out.add(src)
  }
  for (const ref of extractNextChunkMapUrls(html, onTruncate)) out.add(ref)
  return [...out]
}

/**
 * Parameterized App Router page templates observed live: App Router page chunk paths (`.../app/<route>/[param]/page-*.js`)
 * and ledger action routes still carrying a `:param`. They seed page materialization when no repo is mounted.
 */
export function liveAppRouterPageSeeds(
  chunkPaths: readonly string[],
  hints: readonly NextServerActionHint[],
): AppRouterPageSeed[] {
  const routes = new Set<string>()
  for (const path of chunkPaths) {
    const route = inferAppRouterPageRoute(path)
    if (route?.includes('/:')) routes.add(route)
  }
  for (const hint of hints) if (hint.pageRoute?.includes('/:')) routes.add(hint.pageRoute)
  return [...routes].map(route => ({ appName: '', route, score: 1 }))
}

export interface NextPageChunkHarvestStats {
  pages: number
  chunksReferenced: number
  chunksFetched: number
  chunksAlreadyParsed: number
  chunksFailed: number
  actionsPaired: number
}

export interface NextPageChunkHarvesterOptions {
  /** Fetch one absolute same-origin chunk URL through the caller's budgeted transport; `undefined` = refused / failed. */
  readonly fetchChunk: (chunkUrl: string) => Promise<string | undefined>
  /** Concurrent chunk fetches per page (the caller's physical concurrency guard). */
  readonly concurrency: number
  readonly shouldStop: () => boolean
  readonly onTruncate?: ChunkMapTruncationSink
}

/** Run-scoped harvester: one fetch attempt per chunk URL across every page it is handed. */
export class NextPageChunkHarvester {
  readonly stats: NextPageChunkHarvestStats = {
    pages: 0,
    chunksReferenced: 0,
    chunksFetched: 0,
    chunksAlreadyParsed: 0,
    chunksFailed: 0,
    actionsPaired: 0,
  }
  private readonly ledger: NextServerActionLedger
  private readonly opts: NextPageChunkHarvesterOptions
  /** Chunk identity (`origin + pathname`) -> its single fetch+ingest attempt (never deleted: also the failure memo). */
  private readonly attempts = new Map<string, Promise<void>>()

  constructor(ledger: NextServerActionLedger, opts: NextPageChunkHarvesterOptions) {
    this.ledger = ledger
    this.opts = opts
  }

  /** Harvest the chunks one page document references; returns the action hints bound by this page. */
  async harvestPage(pageUrl: string, html: string): Promise<NextServerActionHint[]> {
    let page: URL
    try {
      page = new URL(pageUrl)
    } catch {
      return []
    }
    const pageRoute = page.pathname || '/'
    const chunks = new Map<string, string>()
    for (const ref of extractNextPageChunkRefs(html, this.opts.onTruncate)) {
      let url: URL
      try {
        url = new URL(ref, page)
      } catch {
        continue
      }
      if (url.origin !== page.origin || !isNextClientChunkPath(url.pathname)) continue
      const key = `${url.origin}${url.pathname}`
      if (!chunks.has(key)) chunks.set(key, `${url.origin}${url.pathname}${url.search}`)
    }
    this.stats.pages += 1
    this.stats.chunksReferenced += chunks.size
    const out: NextServerActionHint[] = []
    const harvestChunk = async ([key, chunkUrl]: [string, string]): Promise<void> => {
      const seen = this.attempts.has(key)
        ? undefined
        : this.ledger.pairSeenChunk(chunkUrl, pageRoute)
      if (seen) {
        this.stats.chunksAlreadyParsed += 1
        out.push(...seen)
        return
      }
      const pending = this.attempts.get(key)
      if (pending) {
        await pending
        out.push(...(this.ledger.pairSeenChunk(chunkUrl, pageRoute) ?? []))
        return
      }
      if (this.opts.shouldStop()) return
      const attempt = this.opts.fetchChunk(chunkUrl).then(
        body => {
          if (!body) {
            this.stats.chunksFailed += 1
            return
          }
          this.stats.chunksFetched += 1
          out.push(...this.ledger.ingestChunkBody(chunkUrl, body, pageRoute))
        },
        () => {
          this.stats.chunksFailed += 1
        },
      )
      this.attempts.set(key, attempt)
      await attempt
    }
    const queue = [...chunks]
    const lanes = Math.max(1, Math.min(this.opts.concurrency, queue.length))
    let next = 0
    await Promise.all(
      Array.from({ length: lanes }, async () => {
        while (next < queue.length && !this.opts.shouldStop()) await harvestChunk(queue[next++]!)
      }),
    )
    const paired = out.filter(hint => hint.pageRoute)
    this.stats.actionsPaired += paired.length
    return out
  }
}
