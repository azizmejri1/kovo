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
      readonly reason: 'already_paired' | 'page_unreachable' | 'no_chunk_refs' | 'export_not_found'
      readonly fetches: number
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

/** Pair one source-only export with its live `Next-Action` hash (never throws). */
export async function pairNextActionOnDemand(
  target: OnDemandActionTarget,
  deps: NextActionPairerDeps,
): Promise<NextActionPairResult> {
  if (target.actionId) return { paired: false, reason: 'already_paired', fetches: 0 }
  const b = NEXT_ACTION_ON_DEMAND_BOUNDS
  let fetches = 0
  let pageUrl: string
  try {
    pageUrl = new URL(target.page, target.origin).toString()
  } catch {
    return { paired: false, reason: 'page_unreachable', fetches }
  }
  const page = await deps
    .fetchText(pageUrl, { maxBytes: b.maxPageBytes, timeoutMs: b.timeoutMs })
    .catch(() => undefined)
  fetches += 1
  if (!page || page.status >= 400 || !page.text)
    return { paired: false, reason: 'page_unreachable', fetches }
  const urls = [
    ...new Set(
      extractNextPageChunkRefs(page.text)
        .map(ref => chunkUrlOf(target.origin, pageUrl, ref))
        .filter((u): u is string => Boolean(u)),
    ),
  ]
  if (urls.length === 0) return { paired: false, reason: 'no_chunk_refs', fetches }
  // Cached chunks first: a pairing that costs zero extra requests wins.
  const ordered = [...urls].sort(
    (x, y) => Number(Boolean(deps.chunkCache?.(y))) - Number(Boolean(deps.chunkCache?.(x))),
  )
  let chunkFetches = 0
  for (const url of ordered) {
    let code = deps.chunkCache?.(url)
    if (code === undefined) {
      if (chunkFetches >= b.maxChunkFetches) break
      chunkFetches += 1
      fetches += 1
      const res = await deps
        .fetchText(url, { maxBytes: b.maxChunkBytes, timeoutMs: b.timeoutMs })
        .catch(() => undefined)
      if (!res || res.status >= 400) continue
      code = res.text
    }
    const hit = extractNextServerActionRefs(code).find(r => r.exportName === target.exportName)
    if (hit) return { paired: true, actionId: hit.actionId, chunkUrl: url, fetches }
  }
  return { paired: false, reason: 'export_not_found', fetches }
}
