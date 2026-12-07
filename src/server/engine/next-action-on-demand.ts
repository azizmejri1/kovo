/**
 * On-demand `Next-Action` pairer: a blueprint that targets a source-only `'use server'` export (`exportName` + `page`,
 * no live `actionId`) is paired with its live action hash BEFORE hunter enqueue, so the hunter never spends turns
 * rediscovering it. Cost is bounded: exactly one `GET` of the page document, then the page's referenced client
 * chunks — served from the run's chunk cache when already harvested, otherwise fetched within
 * `maxChunkFetches` / `maxChunkBytes`. Chunk parsing reuses the discovery primitives
 * (`extractNextPageChunkRefs`, `extractNextServerActionRefs`); nothing here invents action ids.
 */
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

export interface NextActionPairerDeps {
  readonly fetchText: OnDemandFetchText
  /** Already-harvested chunk bodies by absolute URL (no re-fetch). */
  readonly chunkCache?: (url: string) => string | undefined
}

export type NextActionPairResult =
  | {
      readonly paired: true
      readonly actionId: string
      readonly chunkUrl: string
      readonly fetches: number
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
    }

const NEXT_ACTION_ON_DEMAND_BOUNDS = Object.freeze({
  maxPageBytes: 512 * 1024,
  maxChunkBytes: 2 * 1024 * 1024,
  maxChunkFetches: 12, // kovo-cap: physical:NEXT_ACTION_ON_DEMAND_REQUESTS
  timeoutMs: 8_000,
})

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

/** Pair one source-only export with its live `Next-Action` hash (never throws). */
export async function pairNextActionOnDemand(
  target: OnDemandActionTarget,
  deps: NextActionPairerDeps,
): Promise<NextActionPairResult> {
  let fetches = 0,
    failedFetches = 0
  const miss = (
    reason: Extract<NextActionPairResult, { paired: false }>['reason'],
    unsearched = 0,
  ) => ({ paired: false, reason, fetches, failedFetches, unsearchedChunks: unsearched }) as const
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
  const ordered = [...urls].sort(
    (x, y) => Number(Boolean(deps.chunkCache?.(y))) - Number(Boolean(deps.chunkCache?.(x))),
  )
  let chunkFetches = 0,
    unsearched = 0
  for (const url of ordered) {
    let code = deps.chunkCache?.(url)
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
    }
    const hit = extractNextServerActionRefs(code).find(r => r.exportName === target.exportName)
    if (hit) return { paired: true, actionId: hit.actionId, chunkUrl: url, fetches }
  }
  return unsearched > 0 ? miss('chunk_budget_exhausted', unsearched) : miss('export_not_found')
}
