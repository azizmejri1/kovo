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
  type RouteParamIdSource,
} from '../../../nextjs-server-actions.ts'
import {
  bindRouteParamCandidates,
  routeParamCandidatesFor,
} from '../../../next-route-param-bodies.ts'
import {
  NEXT_POST_HARVEST_PAGE_LANE,
  resolveNextPostHarvestPageLaneRequests,
} from '../../../../run-safety-budgets.ts'
import type { Phase0OriginCtx, Phase0RequestLane, Phase0RunCtx } from '../context.ts'
import { safeExtractHtmlInWorker } from '../declared-surface.ts'
import { PHASE0_INNER_CONCURRENCY } from '../origin-runtime.ts'
import { stratifiedPrimaryOwnerFor } from './origin-setup.ts'
import { browserObservedNextChunk } from './origin-browser-next-signals.ts'

/** Placeholder Next.js script marker for origins proven Next.js only by browser-observed Server Action invocations. */
const OBSERVED_NEXT_SCRIPT = '/_next/static/chunks/observed.js'

/**
 * Authenticated App Router page-seed fetch: the stratified primary owner/admin persona first (owner-only pages and
 * their privileged chunk manifests), then the default discovery persona when the owner view is refused.
 */
export async function fetchPageSeedAsPrimaryOwner(
  oc: Pick<Phase0OriginCtx, 'safeGet' | 'discoveryPersona'>,
  owner: string | undefined,
  path: string,
  opts?: { readonly exceedCap?: boolean; readonly lane?: Phase0RequestLane },
): ReturnType<Phase0OriginCtx['safeGet']> {
  const lane = opts?.lane ? { lane: opts.lane } : opts?.exceedCap ? { exceedCap: true } : undefined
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
 * unbound. They now bind from (a) the concrete documents the browser harvest reached (positionally) and (b) structural
 * id candidates indexed from every 2xx HTML / RSC flight / JSON body Phase-0 observed, including the pages this pass
 * fetches (`next-route-param-bodies.ts`), so a visited `/<scope>/<id>/<list>` page unlocks its nested
 * `/<scope>/:a/<list>/:b/*` templates on the next ledger pass. Each materialized page is fetched as the primary owner
 * and every chunk it references is harvested into the ledger bound to that page.
 * Budget: a dedicated request lane scaled by the distinct page templates (`resolveNextPostHarvestPageLaneRequests`),
 * never the leftover per-origin cap (which the browser harvest routinely exhausts before this pass starts).
 */
export async function phase0PostHarvestNextPages(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
  harvestedDocuments: readonly string[],
  /** Records the action endpoints of hints this pass bound (the caller's single action-endpoint recorder). */
  onHints: (hints: readonly NextServerActionHint[]) => void,
): Promise<void> {
  const { nextActionLedger, signal, storage, runId, params } = run
  const { origin, jsQueue } = oc
  if (oc.originHalted || signal.aborted) return
  const nextScripts = jsQueue.filter(path => path.includes('/_next/'))
  // The broker JS queue misses Next.js when `/` redirected and the browser rendered the app: a browser-loaded client
  // chunk or a live `Next-Action` invocation on this origin still proves it (the `[param]` page pass must not skip).
  if (nextScripts.length === 0) {
    const observedChunk = browserObservedNextChunk(oc)
    if (observedChunk) nextScripts.push(observedChunk)
    else if (nextActionLedger.hints().some(h => h.origin === origin))
      nextScripts.push(OBSERVED_NEXT_SCRIPT)
  }
  if (nextScripts.length === 0) return
  const extraSeeds = liveAppRouterPageSeeds(jsQueue, nextActionLedger.hints())
  const templates = [
    ...new Set(
      [...nextActionLedger.appRouterPageSeeds(params.reposDir), ...extraSeeds].map(
        seed => seed.route,
      ),
    ),
  ]
  const lane: Phase0RequestLane = {
    ceiling: resolveNextPostHarvestPageLaneRequests(templates.length),
    used: 0,
  }
  const shouldStop = (): boolean => oc.originHalted || signal.aborted || lane.used >= lane.ceiling
  const concreteUrls = [
    ...new Set(
      [...harvestedDocuments, ...oc.navVisited]
        .map(raw => sameOriginPath(raw, origin))
        .filter((path): path is string => Boolean(path)),
    ),
  ]
  const boundParams = new Set<string>()
  const bodyIds = (): RouteParamIdSource[] => {
    const ids = bindRouteParamCandidates(routeParamCandidatesFor(oc).candidates, templates)
    for (const id of ids) boundParams.add(id.fieldName)
    return ids
  }
  const harvester = new NextPageChunkHarvester(nextActionLedger, {
    concurrency: PHASE0_INNER_CONCURRENCY,
    shouldStop,
    onTruncate: (category, cap, observed) => run.noteTruncation(category, cap, observed, origin),
    fetchChunk: async chunkUrl => {
      const path = sameOriginPath(chunkUrl, origin)
      const ex = path ? await oc.safeGet(path, { lane }) : undefined
      return ex && ex.status < 400 && ex.body ? ex.body : undefined
    },
  })
  const owner = stratifiedPrimaryOwnerFor(oc)
  // Pass index per visited page: 1 = bound by URLs / ids known when the pass started, 2+ = unlocked by bodies it fetched.
  const idsAtStart = bodyIds().length
  let pagesVisitedPass1 = 0,
    pagesVisitedPass2 = 0,
    actionsAdded = 0
  const actionsBefore = nextActionLedger.hints().length
  const visited = await nextActionLedger.visitPageSeeds({
    origin,
    origins: run.normalizedOrigins,
    ...(params.reposDir ? { reposDir: params.reposDir } : {}),
    scripts: nextScripts,
    links: [],
    concreteUrls,
    extraSeeds,
    ids: () => [...routeParamIdsFromCollections(oc.idsByCollection), ...bodyIds()],
    shouldStop,
    visit: async route => {
      if (bodyIds().length > idsAtStart) pagesVisitedPass2 += 1
      else pagesVisitedPass1 += 1
      const ex = await fetchPageSeedAsPrimaryOwner(oc, owner, route, { lane })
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
  actionsAdded = Math.max(0, nextActionLedger.hints().length - actionsBefore)
  // Header-observed / harvester-only ids carry no export name: a mounted build manifest names them (no request).
  const { named: manifestNamed, manifest } = nextActionLedger.nameFromBuildManifest(
    params.reposDir,
    (category, cap, observed) => run.noteTruncation(category, cap, observed, origin),
  )
  const { clipped } = routeParamCandidatesFor(oc)
  if (clipped > 0)
    run.noteTruncation(
      'next_route_param_candidates',
      NEXT_POST_HARVEST_PAGE_LANE.paramCandidatesPerOrigin,
      NEXT_POST_HARVEST_PAGE_LANE.paramCandidatesPerOrigin + clipped,
      origin,
    )
  if (lane.used >= lane.ceiling)
    run.noteTruncation('next_post_harvest_page_lane', lane.ceiling, lane.used, origin)
  if (
    visited === 0 &&
    harvester.stats.pages === 0 &&
    manifestNamed === 0 &&
    manifest.warnings.length === 0
  )
    return
  storage.event(
    runId,
    'phase0.next_page_seed_post_harvest',
    `Post-harvest App Router page pass on ${origin}.`,
    {
      origin,
      concreteUrls: concreteUrls.length,
      pagesVisited: visited,
      pagesVisitedPass1,
      pagesVisitedPass2,
      boundParams: boundParams.size,
      laneCeiling: lane.ceiling,
      laneUsed: lane.used,
      actionsAdded,
      manifestNamed,
      manifestDropped: manifest.dropped,
      // Secret-free (kind + errno / error name): an unreadable or corrupt build manifest is visible, never a silent no-op.
      manifestWarnings: manifest.warnings.map(w => `${w.kind}:${w.code}`),
      ...harvester.stats,
    },
  )
}
