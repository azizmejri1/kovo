/**
 * On-demand `Next-Action` pairer: a blueprint that targets a source-only `'use server'` export (`exportName` + `page`,
 * no live `actionId`) is paired with its live action hash BEFORE hunter enqueue, so the hunter never spends turns
 * rediscovering it. Cost is bounded: exactly one `GET` of the page document, then the page's referenced client
 * chunks — served from the run's chunk cache when an earlier pairing already fetched them, otherwise fetched within
 * `maxChunkFetches` / `maxChunkBytes` and cached (bounded by `CODE_AUDITOR_PAIR_CHUNK_CACHE`). Chunk parsing reuses the discovery primitives
 * (`extractNextPageChunkRefs`, `extractNextServerActionRefs`); nothing here invents action ids.
 */
import {
  CODE_AUDITOR_PAIR_CHUNK_CACHE,
  NEXT_ACTION_ON_DEMAND_BOUNDS,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import { extractNextPageChunkRefs } from '../discovery/next-page-chunk-harvest.ts'
import { extractNextServerActionRefs } from '../discovery/nextjs-server-actions.ts'

export interface OnDemandActionTarget {
  readonly origin: string
  /** Page route the export is bound to (`/settings/team`). */
  readonly page: string
  readonly exportName: string
  readonly actionId?: string
}

/** Bounded text fetch port (the run broker's egress; same-origin enforced by the caller's scope). */
export type OnDemandFetchText = (
  url: string,
  limits: { readonly maxBytes: number; readonly timeoutMs: number },
) => Promise<{ readonly status: number; readonly text: string } | undefined>

/**
 * Run-scoped chunk-body cache shared by every on-demand pairing of one CAM run (owned by the run's blueprint admission
 * and cleared when the run ends; never process-global). Bounded by `CODE_AUDITOR_PAIR_CHUNK_CACHE`.
 */
export interface PairChunkCache {
  /** Fetched chunk bodies by absolute URL. */
  readonly bodies: Map<string, string>
  /** Sum of cached body lengths (chars). */
  bytes: number
}
export const newPairChunkCache = (): PairChunkCache => ({ bodies: new Map(), bytes: 0 })

/** Cache a fetched chunk body; `false` when the cache bounds refuse it (counted as truncation by the caller). */
function cacheChunk(cache: PairChunkCache, url: string, body: string): boolean {
  const cap = CODE_AUDITOR_PAIR_CHUNK_CACHE
  if (cache.bodies.size >= cap.maxEntries || cache.bytes + body.length > cap.maxBytes) return false
  cache.bodies.set(url, body)
  cache.bytes += body.length
  return true
}

export interface NextActionPairerDeps {
  readonly fetchText: OnDemandFetchText
  /** The run's chunk cache: read before fetching, populated after every successful chunk fetch. */
  readonly chunkCache?: PairChunkCache
}

export type NextActionPairResult =
  | {
      readonly paired: true
      readonly actionId: string
      readonly chunkUrl: string
      readonly fetches: number
      /** Fetched chunks the run cache bounds refused to keep (truncation; omitted when zero). */
      readonly cacheRefused?: number
      /** A fetched page or chunk body reached its byte bound (truncation; omitted when none did). */
      readonly truncatedBytes?: boolean
    }
  | {
      readonly paired: false
      /** `chunk_budget_exhausted`: `maxChunkFetches` cut the search (truncation, never reported as absent). */
      readonly reason:
        | 'already_paired'
        | 'page_unreachable'
        | 'no_chunk_refs'
        | 'export_not_found'
        | 'chunk_budget_exhausted'
      readonly fetches: number
      /** Fetches that failed (transport error or HTTP >= 400); counted, never silently dropped. */
      readonly failedFetches: number
      /** Uncached chunks left unsearched by the fetch budget. */
      readonly unsearchedChunks: number
      readonly cacheRefused?: number
      readonly truncatedBytes?: boolean
    }

/** Same-origin absolute URL of a chunk ref; `undefined` for cross-origin refs. */
function chunkUrlOf(origin: string, pageUrl: string, ref: string): string | undefined {
  try {
    const url = new URL(ref, pageUrl)
    return url.origin === new URL(origin).origin ? url.toString() : undefined
  } catch {
    return undefined
  }
}

/** Fetch failure (transport error -> `undefined`, or HTTP >= 400) is counted by the caller, never thrown. */
const failed = (res: { readonly status: number } | undefined): boolean => !res || res.status >= 400

/** A body that reached its fetch byte bound may be clipped: reported as `truncatedBytes`, never silent. */
const atByteBound = (body: string | undefined, maxBytes: number): boolean =>
  body !== undefined && (body.length >= maxBytes || Buffer.byteLength(body, 'utf8') >= maxBytes)

/** Pair one source-only export with its live `Next-Action` hash (never throws). */
export async function pairNextActionOnDemand(
  target: OnDemandActionTarget,
  deps: NextActionPairerDeps,
): Promise<NextActionPairResult> {
  let fetches = 0,
    failedFetches = 0,
    cacheRefused = 0,
    truncatedBytes = false
  const truncation = () => ({
    ...(cacheRefused > 0 ? { cacheRefused } : {}),
    ...(truncatedBytes ? { truncatedBytes } : {}),
  })
  const miss = (
    reason: Extract<NextActionPairResult, { paired: false }>['reason'],
    unsearched = 0,
  ) =>
    ({
      paired: false,
      reason,
      fetches,
      failedFetches,
      unsearchedChunks: unsearched,
      ...truncation(),
    }) as const
  if (target.actionId) return miss('already_paired')
  const b = NEXT_ACTION_ON_DEMAND_BOUNDS
  let pageUrl: string
  try {
    pageUrl = new URL(target.page, target.origin).toString()
  } catch {
    return miss('page_unreachable') // malformed page route: nothing was fetched
  }
  const page = await deps
    .fetchText(pageUrl, { maxBytes: b.maxPageBytes, timeoutMs: b.timeoutMs })
    .catch(() => undefined)
  fetches += 1
  if (failed(page)) failedFetches += 1
  if (atByteBound(page?.text, b.maxPageBytes)) truncatedBytes = true
  if (failed(page) || !page?.text) return miss('page_unreachable')
  const urls = [
    ...new Set(
      extractNextPageChunkRefs(page.text)
        .map(ref => chunkUrlOf(target.origin, pageUrl, ref))
        .filter((u): u is string => Boolean(u)),
    ),
  ]
  if (urls.length === 0) return miss('no_chunk_refs')
  // Cached chunks first: a pairing that costs zero extra requests wins.
  const cache = deps.chunkCache
  const isCached = (u: string): number => Number(cache?.bodies.has(u) === true)
  const ordered = [...urls].sort((x, y) => isCached(y) - isCached(x))
  let chunkFetches = 0,
    unsearched = 0
  for (const url of ordered) {
    let code = cache?.bodies.get(url)
    if (code === undefined) {
      if (chunkFetches >= b.maxChunkFetches) {
        unsearched += 1
        continue
      }
      chunkFetches += 1
      fetches += 1
      const res = await deps
        .fetchText(url, { maxBytes: b.maxChunkBytes, timeoutMs: b.timeoutMs })
        .catch(() => undefined)
      if (failed(res)) {
        failedFetches += 1
        continue
      }
      code = res!.text
      if (atByteBound(code, b.maxChunkBytes)) truncatedBytes = true
      if (cache && !cacheChunk(cache, url, code)) cacheRefused += 1
    }
    const hit = extractNextServerActionRefs(code).find(r => r.exportName === target.exportName)
    if (hit)
      return { paired: true, actionId: hit.actionId, chunkUrl: url, fetches, ...truncation() }
  }
  return unsearched > 0 ? miss('chunk_budget_exhausted', unsearched) : miss('export_not_found')
}
