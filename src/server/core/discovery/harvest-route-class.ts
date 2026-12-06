/**
 * Structural static-asset classifier shared by the browser harvest (discovery) and the Autorize replay (engine).
 * Static assets (bundles, styles, fonts, media) are identical across personas, so crawling or replaying them only
 * burns budget. Classified purely structurally — by file extension or response media type — never by path
 * substrings or semantic path wordlists (an `/assets/123` application endpoint stays replayable).
 *
 * Pure helpers (no I/O); every caller routes through these so the harvest and the replay can never drift.
 */

/** File extensions that identify a static (persona-invariant) asset. */
const STATIC_ASSET_EXTENSIONS: ReadonlySet<string> = new Set([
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

function pathOnly(pathAndQuery: string): string {
  return (pathAndQuery.split(/[?#]/, 1)[0] ?? '').toLowerCase()
}

function normalizedMediaType(raw: string | null | undefined): string {
  return (raw ?? '').split(';', 1)[0]!.trim().toLowerCase()
}

/** True when the path's last segment carries a static-asset extension. */
export function hasStaticAssetExtension(pathAndQuery: string): boolean {
  const last = pathOnly(pathAndQuery).split('/').pop() ?? ''
  const dot = last.lastIndexOf('.')
  return dot > 0 && STATIC_ASSET_EXTENSIONS.has(last.substring(dot + 1))
}

/** True when the response media type identifies a static asset. */
function isStaticAssetMediaType(mediaType: string | null | undefined): boolean {
  const mt = normalizedMediaType(mediaType)
  if (!mt) return false
  return STATIC_MEDIA_TYPES.has(mt) || STATIC_MEDIA_PREFIXES.some(p => mt.startsWith(p))
}

/**
 * True when a captured request is a static asset (never worth cross-persona replay); `false` for a real
 * application operation. Strictly structural: static file extension OR static response media type.
 */
export function isStaticAssetFrame(frame: {
  readonly pathAndQuery: string
  readonly responseMediaType?: string | null
}): boolean {
  return (
    hasStaticAssetExtension(frame.pathAndQuery) || isStaticAssetMediaType(frame.responseMediaType)
  )
}
