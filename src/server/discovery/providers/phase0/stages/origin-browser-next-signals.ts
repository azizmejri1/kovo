/**
 * Browser-observed Next.js App Router signals for the Phase-0 Server Action ledger and post-harvest page pass.
 *
 * The broker-side JS pass only sees chunks / bodies Phase-0 fetched itself. An authenticated SPA often renders its
 * dashboard entirely in the browser: the root redirected (no `/_next/` script on the seed document), the page's RSC /
 * XHR bodies carry the session's entity ids, and a Server Action is invoked as `POST <page>` + `Next-Action: <id>`
 * without any fetched chunk carrying the id. These hooks feed those three browser signals into the same structures the
 * broker path uses: route-param candidates (`next-route-param-bodies.ts`), the action ledger (`addObserved`), and a
 * per-origin "Next.js observed" marker so the post-harvest `[param]` page pass runs.
 */
import type { BrokerExchangeResult } from '../../../../boundary/transport/broker.ts'
import { RESOURCE_STATIC_ASSET_RE } from '../../../../resource-harvest.ts'
import { noteRouteParamBody } from '../../../next-route-param-bodies.ts'
import { isNextClientChunkPath, type NextServerActionHint } from '../../../nextjs-server-actions.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'

/** First browser-observed Next.js client chunk per origin (same-origin pathname, else the absolute URL). */
const observedNextChunk = new WeakMap<object, string>()
/** `actionId|pageRoute` pairs already recorded per origin (frames repeat on every invocation). */
const recordedFrameActions = new WeakMap<object, Set<string>>()

const isStaticAssetPath = (pathAndQuery: string): boolean =>
  pathAndQuery.startsWith('/_next/static/') || RESOURCE_STATIC_ASSET_RE.test(pathAndQuery)

/**
 * Index a same-origin 2xx HTML / JSON / RSC (`text/x-component`) browser exchange body as App Router `[param]`
 * candidates, mirroring the broker fetch path; static bundles / sourcemaps never carry session ids.
 */
export function noteBrowserExchangeRouteParams(
  oc: Pick<Phase0OriginCtx, 'origin'>,
  ex: Pick<
    BrokerExchangeResult,
    'origin' | 'status' | 'mediaType' | 'pathAndQuery' | 'finalPathAndQuery' | 'body'
  >,
): void {
  if (ex.origin !== oc.origin || ex.status < 200 || ex.status >= 300) return
  if (!/html|json|x-component/i.test(ex.mediaType ?? '')) return
  if (isStaticAssetPath(ex.finalPathAndQuery ?? ex.pathAndQuery)) return
  noteRouteParamBody(oc, ex.body)
}

/**
 * A captured same-origin browser `POST` carrying a valid `Next-Action` header (names are matched case-insensitively):
 * record the action id bound to the page route it was POSTed to. Returns the hint only the first time an
 * `(actionId, pageRoute)` pair is seen on this origin (the caller records its endpoints once).
 */
export function noteBrowserNextActionFrame(
  run: Pick<Phase0RunCtx, 'nextActionLedger'>,
  oc: Pick<Phase0OriginCtx, 'origin'>,
  frame: {
    readonly method: string
    readonly url: string
    readonly origin: string
    readonly requestHeaders: Readonly<Record<string, string>>
  },
): NextServerActionHint | null {
  if (frame.origin !== oc.origin || frame.method.toUpperCase() !== 'POST') return null
  const header = Object.entries(frame.requestHeaders ?? {}).find(
    ([name]) => name.toLowerCase() === 'next-action',
  )
  if (!header) return null
  let pageRoute: string
  try {
    const u = new URL(frame.url, frame.origin)
    if (u.origin !== oc.origin) return null
    pageRoute = u.pathname || '/'
  } catch {
    return null
  }
  const hint = run.nextActionLedger.addObserved({
    origin: oc.origin,
    actionId: header[1],
    pageRoute,
  })
  if (!hint) return null
  const seen = recordedFrameActions.get(oc) ?? new Set<string>()
  recordedFrameActions.set(oc, seen)
  const key = `${hint.actionId}|${hint.pageRoute ?? ''}`
  if (seen.has(key)) return null
  seen.add(key)
  return hint
}

/** A Next.js client chunk the browser loaded for this origin: Next.js is present even when `/` redirected. */
export function noteBrowserNextChunk(oc: Pick<Phase0OriginCtx, 'origin'>, chunkUrl: string): void {
  if (observedNextChunk.has(oc)) return
  let url: URL
  try {
    url = new URL(chunkUrl, oc.origin)
  } catch {
    return
  }
  if (!isNextClientChunkPath(url.pathname)) return
  observedNextChunk.set(oc, url.origin === oc.origin ? url.pathname : url.href)
}

/** The first browser-observed Next.js client chunk on this origin, if any. */
export function browserObservedNextChunk(oc: Pick<Phase0OriginCtx, 'origin'>): string | undefined {
  return observedNextChunk.get(oc)
}
