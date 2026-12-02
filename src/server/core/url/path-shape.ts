/**
 * Route SHAPE normalizer (pure leaf, zero `src/server/*` imports): strips query / fragment, collapses repeated slashes,
 * drops the trailing slash, and folds concrete dynamic id segments (UUID / pure-numeric / long-hex token) to `:id`.
 * Shared by the v9 negative-knowledge cache, verify dedup keys, and the core app -> origin matcher.
 */

/** Canonical `:id` shape markers: UUIDs, pure-numeric IDs, and long hex/token-like IDs (>= 16 hex chars). */
const UUID_SEGMENT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const NUMERIC_SEGMENT_RE = /^[0-9]+$/
const LONG_HEX_SEGMENT_RE = /^[0-9a-f]{16,}$/i
const REPEATED_SLASH_RE = /\/{2,}/g

function isDynamicIdSegment(segment: string): boolean {
  return (
    UUID_SEGMENT_RE.test(segment)
    || NUMERIC_SEGMENT_RE.test(segment)
    || LONG_HEX_SEGMENT_RE.test(segment)
  )
}

/**
 * Normalize a raw request path into a route shape: strip query string & fragment, collapse
 * repeated slashes, drop the trailing slash (root `'/'` stays), and fold dynamic ID segments
 * (UUID / pure-numeric / long-hex token) into the canonical `':id'` marker.
 */
export function normalizePathTemplate(rawPath: string): string {
  const withoutQuery = rawPath.split('?')[0]!.split('#')[0]!
  const collapsed = withoutQuery.replace(REPEATED_SLASH_RE, '/')
  const segments = collapsed.split('/').filter(Boolean)
  if (segments.length === 0) return '/'
  const shaped = segments.map(segment => (isDynamicIdSegment(segment) ? ':id' : segment))
  return `/${shaped.join('/')}`
}
