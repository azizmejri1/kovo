/**
 * C21 Unlock-1: concrete App Router URL paths from a rendered page's initial RSC flight payload.
 *
 * Every App Router HTML document embeds its initial flight data (`self.__next_f.push([1,"..."])`), whose root row
 * carries the canonical URL as path segments: `"c":["","<seg>","<seg>",...]` (escaped as `\"c\":[\"\",...]` inside the
 * HTML script string). When an authenticated landing (`/` -> `/<tenant>/<scope>/...`) is reached through a redirect the
 * caller did not see, these segments are the session's concrete tenant/scope ids that materialize `[param]` page
 * templates. Structural, bounded scan only (no flight decoding, no dynamic RegExp).
 */

const CANONICAL_KEYS: readonly string[] = ['\\"c\\":[', '"c":[']
const SEGMENT_RE = /^[A-Za-z0-9._~%-]{1,128}$/
/** Chars of one canonical-segment array scanned (a URL path; far below any real flight row). */
const CANONICAL_ARRAY_CHARS = 2_048
/** Distinct canonical paths returned per document (one root row per render; extra rows are nested layouts). */
const CANONICAL_PATHS_PER_DOCUMENT = 4

/** Concrete `/seg/seg` paths named by the document's flight canonical-URL rows (deduped; `[]` when absent). */
export function appRouterCanonicalPaths(html: string): string[] {
  if (typeof html !== 'string' || !CANONICAL_KEYS.some(key => html.includes(key))) return []
  const out: string[] = []
  for (const key of CANONICAL_KEYS) {
    for (
      let at = html.indexOf(key);
      at >= 0 && out.length < CANONICAL_PATHS_PER_DOCUMENT;
      at = html.indexOf(key, at + key.length)
    ) {
      const start = at + key.length
      const end = html.indexOf(']', start)
      if (end < 0 || end - start > CANONICAL_ARRAY_CHARS) continue
      const raw = html.slice(start, end).replaceAll('\\"', '"')
      const segs = raw.split(',').map(s => s.trim())
      if (segs.length < 2 || segs[0] !== '""') continue
      const parts: string[] = []
      let ok = true
      for (const seg of segs.slice(1)) {
        const value =
          seg.length >= 2 && seg.startsWith('"') && seg.endsWith('"') ? seg.slice(1, -1) : undefined
        if (!value || !SEGMENT_RE.test(value)) {
          ok = false
          break
        }
        parts.push(value)
      }
      const path = `/${parts.join('/')}`
      if (ok && !out.includes(path)) out.push(path)
    }
  }
  return out
}
