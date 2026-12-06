/**
 * Structural route classes shared by the browser harvest (discovery) and the Autorize replay (engine):
 *
 *   - auth-flow pages (login / signup / password reset / logout): public by construction, so an authenticated
 *     persona gains no authorization signal from crawling or replaying them;
 *   - static assets (bundles, styles, fonts, media): identical across personas, so replaying them only burns
 *     arms. Classified by BOTH path shape and response media type.
 *
 * Pure helpers (no I/O); every caller routes through these so the harvest and the replay can never drift.
 */

/** Root-anchored auth-flow page prefixes (`/auth/*`, `/login`, `/signup`, `/forgot-password`, `/logout`, ...). */
const AUTH_FLOW_ROUTE_RE =
  /^\/(?:auth|login|signin|sign-in|signup|sign-up|register|forgot-password|reset-password|verify-email|verify|logout|signout)(?:\/|$)/i

/** File extensions that identify a static (persona-invariant) asset. */
export const STATIC_ASSET_EXTENSIONS: ReadonlySet<string> = new Set([
  'js',
  'mjs',
  'cjs',
  'css',
  'map',
  'woff',
  'woff2',
  'ttf',
  'otf',
  'eot',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'ico',
  'webp',
  'avif',
  'wasm',
  'mp4',
  'webm',
  'mp3',
])

/** Path segments under which frameworks serve build output (`/_next/static/`, `/static/chunks/`, ...). */
const STATIC_ASSET_DIR_MARKERS: readonly string[] = Object.freeze([
  '/_next/static/',
  '/static/chunks/',
  '/assets/',
  '/fonts/',
])

/** Response media types of static assets (`font/*`, `image/*`, `audio/*`, `video/*`, styles, scripts). */
const STATIC_MEDIA_PREFIXES: readonly string[] = Object.freeze([
  'font/',
  'image/',
  'audio/',
  'video/',
  'application/font-',
  'application/x-font-',
])
const STATIC_MEDIA_TYPES: ReadonlySet<string> = new Set([
  'text/css',
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'application/ecmascript',
  'application/wasm',
  'application/vnd.ms-fontobject',
])

/** Structured response media types that always stay replayable even under an asset-looking directory. */
function isStructuredMediaType(mediaType: string): boolean {
  return (
    mediaType === 'application/json' || mediaType.endsWith('+json') || mediaType.includes('graphql')
  )
}

function pathOnly(pathAndQuery: string): string {
  return (pathAndQuery.split(/[?#]/, 1)[0] ?? '').toLowerCase()
}

function normalizedMediaType(raw: string | null | undefined): string {
  return (raw ?? '').split(';', 1)[0]!.trim().toLowerCase()
}

/** True for a root-anchored auth-flow page (`/auth/login`, `/signup`, `/forgot-password`, `/logout`, ...). */
export function isAuthFlowPath(pathAndQuery: string): boolean {
  return AUTH_FLOW_ROUTE_RE.test(pathOnly(pathAndQuery))
}

/** True when the path's last segment carries a static-asset extension. */
export function hasStaticAssetExtension(pathAndQuery: string): boolean {
  const last = pathOnly(pathAndQuery).split('/').pop() ?? ''
  const dot = last.lastIndexOf('.')
  return dot > 0 && STATIC_ASSET_EXTENSIONS.has(last.substring(dot + 1))
}

/** True when the response media type identifies a static asset. */
export function isStaticAssetMediaType(mediaType: string | null | undefined): boolean {
  const mt = normalizedMediaType(mediaType)
  if (!mt) return false
  return STATIC_MEDIA_TYPES.has(mt) || STATIC_MEDIA_PREFIXES.some(p => mt.startsWith(p))
}

export type NonApplicationRouteClass = 'static_asset' | 'auth_flow'

/**
 * Classify a captured request as non-application traffic (never worth cross-persona replay), or `null` when it
 * is a real application operation. A framework asset directory alone does not exclude a JSON / GraphQL response.
 */
export function nonApplicationRouteClass(frame: {
  readonly pathAndQuery: string
  readonly responseMediaType?: string | null
}): NonApplicationRouteClass | null {
  const mediaType = normalizedMediaType(frame.responseMediaType)
  if (hasStaticAssetExtension(frame.pathAndQuery) || isStaticAssetMediaType(mediaType)) {
    return 'static_asset'
  }
  const path = pathOnly(frame.pathAndQuery)
  if (!isStructuredMediaType(mediaType) && STATIC_ASSET_DIR_MARKERS.some(m => path.includes(m))) {
    return 'static_asset'
  }
  if (isAuthFlowPath(path)) return 'auth_flow'
  return null
}
