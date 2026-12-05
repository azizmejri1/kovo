export const PHASE0_INNER_CONCURRENCY = 3

export const PHASE0_DEAD_HOST_THRESHOLD = 3

export const PHASE0_EDGE_WALL_THRESHOLD = 3

export const PHASE0_ORIGIN_DOWN_STATUSES = new Set([520, 521, 522, 523, 524, 525, 526])

export const VERCEL_WALL_BODY_RE =
  /vercel\s+(?:authentication|deployment\s+protection|sso)|_vercel_sso_nonce|authentication\s+required[\s\S]{0,240}vercel|vercel\.com\/sso/i

export const VERCEL_WALL_LOCATION_RE = /(?:vercel\.com\/sso|\/_vercel\/sso)/i

export const CF_ACCESS_HOST_RE = /\.cloudflareaccess\.com(?:\/|$)/i

export const CF_ACCESS_PATH_RE = /\/cdn-cgi\/access\/login/i

export const CF_ACCESS_BODY_RE =
  /cloudflare\s+access|cdn-cgi\/access\/login|cf_authorization|access\s+denied[\s\S]{0,160}cloudflare/i

export interface AdaptivePhase0CapInput {
  hostCount: number
  runBudget?: number
  explicitCap?: number
}

/**
 * Adaptive per-origin request cap for multi-host Phase-0 recon:
 * - 1–5 hosts: full depth (150 at default 1,000 budget, up to 250 when runBudget is large)
 * - 6–15 hosts: smooth taper from 120 down to 100 reqs/origin
 * - 16+ hosts: smooth taper from 80 down to 65 reqs/origin
 * Always honors an explicit positive caller override when provided.
 */
export function computeAdaptivePhase0PerOriginCap(input: AdaptivePhase0CapInput): number {
  if (
    typeof input.explicitCap === 'number' &&
    Number.isFinite(input.explicitCap) &&
    input.explicitCap > 0
  ) {
    return Math.max(1, Math.floor(input.explicitCap))
  }
  const budget =
    typeof input.runBudget === 'number' && Number.isFinite(input.runBudget) && input.runBudget > 0
      ? input.runBudget
      : 1000
  const hosts = Math.max(1, Math.floor(Number.isFinite(input.hostCount) ? input.hostCount : 1))
  const baseCap = Math.max(1, Math.min(Math.floor(budget * 0.15), 250))
  if (hosts <= 5) return baseCap
  if (hosts <= 15) {
    const ceiling = Math.round(120 - ((hosts - 6) / 9) * 20)
    return Math.max(1, Math.min(baseCap, ceiling))
  }
  const ceiling = Math.round(80 - Math.min(1, (hosts - 16) / 24) * 15)
  return Math.max(1, Math.min(baseCap, ceiling))
}

export function isHtmlLikeResponse(status: number, mediaType: string, body: string): boolean {
  if (status >= 400) return false
  if (/html|xhtml/i.test(mediaType)) return true
  const head = body.slice(0, 1024)
  return /<!doctype\s+html\b|<html\b|<head\b|<body\b|<script\b|<form\b/i.test(head)
}

/**
 * Bounded lane pool over a JS-chunk queue that may keep growing (chunks queue imports). Re-runnable: a later call
 * resumes at `cursor.i`, so scripts queued after the first pass (nav crawl, persona shells) are drained too.
 */
export async function drainJsChunkQueue(
  queue: string[],
  cursor: { i: number },
  lanes: number,
  stop: () => boolean,
  fetchChunk: (path: string) => Promise<void>,
): Promise<void> {
  let inFlight = 0
  const waiters: Array<() => void> = []
  const lane = async (): Promise<void> => {
    while (!stop()) {
      if (cursor.i >= queue.length) {
        if (inFlight === 0) return
        await new Promise<void>(resolve => waiters.push(resolve))
        continue
      }
      const path = queue[cursor.i++]
      if (!path) continue
      inFlight += 1
      try {
        await fetchChunk(path)
      } finally {
        inFlight -= 1
        while (waiters.length > 0) waiters.shift()?.()
      }
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, lanes) }, () => lane()))
}

/**
 * Per-origin page ceiling for the authenticated SPA crawl (shared by anon + every low-priv persona): generous on
 * single-origin / small-org runs so each persona reaches its authenticated screens + XHR/GraphQL/tRPC wire calls,
 * tighter on wide multi-origin runs; always bounded by half the origin's remaining request budget.
 */
export function resolveSpaCrawlMaxPages(crawlBudget: number, hostsTotal: number): number {
  const ceiling = hostsTotal <= 3 ? 24 : hostsTotal <= 8 ? 16 : 10
  return Math.min(ceiling, Math.max(1, Math.floor(crawlBudget / 2)))
}

/** The URL origin of `origin`, or the raw value unchanged when it does not parse as a URL. */
export function originOrRaw(origin: string): string {
  try {
    return new URL(origin).origin
  } catch {
    return origin
  }
}
