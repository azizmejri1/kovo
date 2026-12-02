/**
 * Static route literal classifier (C9-A). A plain endpoint route such as `/hub/api/graphql`,
 * `hub/api/graphql`, or `https://app.example/api/v2/user-profile` is public application structure,
 * never a capability or secret. Capability custody (seal eligibility + vault scrubbing) must never
 * treat it as one: sealing it lets the vault scrub rewrite every later literal occurrence of the
 * route (including a hop's own signed target) into `[redacted:cap:...]`.
 *
 * Conservative by construction: any query/fragment, whitespace, digits outside a short version
 * token (`v1`), or a segment that is not word-shaped (lowercase / camelCase / PascalCase words joined
 * by `-` `_` `.`) keeps the value classified as potentially secret-bearing.
 * Pure leaf module with zero `src/server/*` imports.
 */

const MAX_ROUTE_LITERAL_LENGTH = 256
const MAX_ROUTE_SEGMENTS = 12
const MAX_SEGMENT_LENGTH = 40
/** One word chunk: lowercase word, camelCase / PascalCase word run, or a short version token. */
const WORD_CHUNK_RE = /^(?:[a-z]{1,20}(?:[A-Z][a-z]{1,20}){0,4}|[A-Z][a-z]{1,20}(?:[A-Z][a-z]{1,20}){0,3}|v\d{1,3})$/
const ORIGIN_PREFIX_RE = /^https?:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?(?=\/|$)/i

function isStaticSegment(seg: string): boolean {
  if (seg.length > MAX_SEGMENT_LENGTH) return false
  const core = seg.startsWith('_') || seg.startsWith('.') ? seg.slice(1) : seg
  if (!core) return false
  const chunks = core.split(/[-_.]/)
  return chunks.length <= 6 && chunks.every(c => WORD_CHUNK_RE.test(c))
}

/**
 * True when `raw` is a bare static route path (optionally origin-qualified) carrying no
 * capability material. Requires route shape: a leading `/`, an `http(s)://` origin prefix, or at
 * least two `/` separators (so single words and ordinary passwords are never classified here).
 */
export function isStaticRouteLiteral(raw: string | null | undefined): boolean {
  if (typeof raw !== 'string') return false
  const t = raw.trim()
  if (!t || t.length > MAX_ROUTE_LITERAL_LENGTH || /[\s?#%;=&@\\]/.test(t) || t.startsWith('//')) return false
  const originMatch = ORIGIN_PREFIX_RE.exec(t)
  const path = originMatch ? t.slice(originMatch[0].length) : t
  if (!originMatch && !path.startsWith('/') && (path.match(/\//g)?.length ?? 0) < 2) return false
  if (/\/{2,}/.test(path)) return false
  const segs = path.split('/').filter(Boolean)
  if (segs.length === 0) return Boolean(originMatch) || path === '/'
  return segs.length <= MAX_ROUTE_SEGMENTS && segs.every(isStaticSegment)
}
