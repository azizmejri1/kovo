/**
 * Authenticated App Router page fetches for the Next.js Server Action ledger: the owner-first page-seed transport, and
 * the post-harvest pass that materializes `[param]` page templates from the concrete authenticated URLs the browser
 * harvest reached (`/environments/<id>/surveys` binds every `/environments/:environmentId/*` template) and harvests
 * each fetched page's referenced client chunks into the ledger before the Server Action fact is flushed.
 */
import { appRouterCanonicalPaths } from '../../../next-flight-canonical.ts'
import { NextPageChunkHarvester, liveAppRouterPageSeeds } from '../../../next-page-chunk-harvest.ts'
import {
  routeParamIdsFromCollections,
  type NextServerActionHint,
} from '../../../nextjs-server-actions.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import { safeExtractHtmlInWorker } from '../declared-surface.ts'
import { PHASE0_INNER_CONCURRENCY } from '../origin-runtime.ts'
import { stratifiedPrimaryOwnerFor } from './origin-setup.ts'

/**
 * Authenticated App Router page-seed fetch: the stratified primary owner/admin persona first (owner-only pages and
 * their privileged chunk manifests), then the default discovery persona when the owner view is refused.
 */
export async function fetchPageSeedAsPrimaryOwner(
  oc: Pick<Phase0OriginCtx, 'safeGet' | 'discoveryPersona'>,
  owner: string | undefined,
  path: string,
  opts?: { readonly exceedCap?: boolean },
): ReturnType<Phase0OriginCtx['safeGet']> {
  const lane = opts?.exceedCap ? { exceedCap: true } : undefined
  if (!owner || owner === oc.discoveryPersona) return oc.safeGet(path, lane)
  const asOwner = await oc.safeGet(path, { persona: owner, ...lane })
  if (asOwner && asOwner.status < 400) return asOwner
  return (await oc.safeGet(path, lane)) ?? asOwner
}

/** Same-origin `pathname + search` of a concrete URL (absolute or root-relative); `undefined` when foreign / unparsable. */
function sameOriginPath(raw: string, origin: string): string | undefined {
  try {
    const u = new URL(raw, origin)
    return u.origin === origin ? `${u.pathname}${u.search}` : undefined
  } catch {
    return undefined
  }
}

/**
 * Post-harvest App Router page pass (runs after the post-crawl JS drain, before origin close / ledger flush): the
 * Phase-0 seed pass ran before the session's tenant / entity ids were known, so `[param]` page templates stayed
 * unbound. The concrete documents the browser harvest reached now bind them positionally; each newly materialized
 * page is fetched as the primary owner and every chunk it references is harvested into the ledger bound to that page.
 * Budget: the origin request cap plus the sanctioned late overflow lane (the same physical ceiling as the late JS lane).
 */
export async function phase0PostHarvestNextPages(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
  harvestedDocuments: readonly string[],
  /** Records the action endpoints of hints this pass bound (the caller's single action-endpoint recorder). */
  onHints: (hints: readonly NextServerActionHint[]) => void,
): Promise<void> {
  const { nextActionLedger, signal, perOriginCap, navOverflow, storage, runId, params } = run
  const { origin, jsQueue } = oc
  if (oc.originHalted || signal.aborted) return
  const nextScripts = jsQueue.filter(path => path.includes('/_next/'))
  if (nextScripts.length === 0) return
  const shouldStop = (): boolean =>
    oc.originHalted || signal.aborted || oc.originUsed >= perOriginCap + navOverflow
  const concreteUrls = [
    ...new Set(
      [...harvestedDocuments, ...oc.navVisited]
        .map(raw => sameOriginPath(raw, origin))
        .filter((path): path is string => Boolean(path)),
    ),
  ]
  const harvester = new NextPageChunkHarvester(nextActionLedger, {
    concurrency: PHASE0_INNER_CONCURRENCY,
    shouldStop,
    onTruncate: (category, cap, observed) => run.noteTruncation(category, cap, observed, origin),
    fetchChunk: async chunkUrl => {
      const path = sameOriginPath(chunkUrl, origin)
      const ex = path ? await oc.safeGet(path, { exceedCap: true }) : undefined
      return ex && ex.status < 400 && ex.body ? ex.body : undefined
    },
  })
  const owner = stratifiedPrimaryOwnerFor(oc)
  const visited = await nextActionLedger.visitPageSeeds({
    origin,
    origins: run.normalizedOrigins,
    ...(params.reposDir ? { reposDir: params.reposDir } : {}),
    scripts: nextScripts,
    links: [],
    concreteUrls,
    extraSeeds: liveAppRouterPageSeeds(jsQueue, nextActionLedger.hints()),
    ids: () => routeParamIdsFromCollections(oc.idsByCollection),
    shouldStop,
    visit: async route => {
      const ex = await fetchPageSeedAsPrimaryOwner(oc, owner, route, { exceedCap: true })
      if (!ex || ex.status >= 400 || oc.softNotFoundResponse(ex) || !/html/i.test(ex.mediaType))
        return []
      const landed = [
        ...(ex.redirectPaths ?? []),
        ...(ex.finalPathAndQuery ? [ex.finalPathAndQuery] : []),
        ...appRouterCanonicalPaths(ex.body),
      ]
      const finalPage = (ex.finalPathAndQuery ?? route).split(/[?#]/, 1)[0] || route
      // A page redirected onto a credential form (structural `type=password` input) is a sign-in wall: its chunks
      // belong to that wall, not to this route's actions.
      if (finalPage !== route) {
        const surface = await safeExtractHtmlInWorker(ex.body, origin, signal)
        if (surface.inputs.some(i => i.type?.trim().toLowerCase() === 'password')) return landed
      }
      oc.recordEndpoint('GET', finalPage, 'surface_probe')
      onHints(await harvester.harvestPage(`${origin}${finalPage}`, ex.body))
      return landed
    },
  })
  if (visited === 0 && harvester.stats.pages === 0) return
  storage.event(
    runId,
    'phase0.next_page_seed_post_harvest',
    `Post-harvest App Router page pass on ${origin}.`,
    { origin, concreteUrls: concreteUrls.length, pagesVisited: visited, ...harvester.stats },
  )
}
