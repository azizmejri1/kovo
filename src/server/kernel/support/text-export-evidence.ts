/**
 * Pure R3-05 confirmation-kernel evidence primitive for structured-text (CSV / TSV / key-value / XML)
 * terminal exports whose request path names a foreign tenant.
 *
 * A non-JSON terminal body can only count a foreign tenant marker taken from the request path when the
 * body carries substantive record values that the request itself never supplied. Values that appear
 * anywhere in the request (path, query, headers, body) are treated as reflected and never counted, and
 * HTML documents, error envelopes and noise-only key/value bodies fail closed.
 *
 * A structured-text body alone never proves the data belongs to the foreign tenant: a server that ignores
 * the path tenant and echoes the slug into an own-tenant export looks identical. Foreign-path admission
 * therefore also requires an own-tenant baseline differential: an attacker-arm 2xx export on the SAME
 * route whose only path difference swaps each foreign tenant segment for an own-tenant segment, and
 * whose record values differ from the terminal export's non-reflected, non-volatile record values.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */

/** Minimal structural view of a recorded exchange (matches `ImpactStep` fields). */
export interface TextExportExchangeView {
  method?: string
  pathAndQuery?: string
  route?: string
  status?: number | null
  json?: unknown
  body?: string
  requestJson?: unknown
  requestBody?: string
  requestHeaders?: Readonly<Record<string, string>> | null
  responseHeaders?: Readonly<Record<string, string>> | null
}

/** Minimum distinct non-reflected record values a structured-text body must carry. */
const MIN_NON_REFLECTED_TEXT_RECORD_VALUES = 2
const MAX_TEXT_RECORD_LINES = 128
const HTML_DOC_RE = /<!doctype|<html[\s>]|<body[\s>]|<head[\s>]/i
const TEXT_ERROR_RE = /\b(?:errors?|exception|invalid|denied|forbidden|unauthori[sz]ed|not[\s_-]?found|traceback|failed|failure)\b/i
const NOISE_KEY_RE = /^(?:path|url|uri|route|method|status|code|message|msg|detail|echo|request(?:[_-]?id)?|trace(?:[_-]?id)?|correlation(?:[_-]?id)?|timestamp|time|date|server|version)$/i
const KV_LINE_RE = /^([A-Za-z_][A-Za-z0-9_.-]{0,63})\s*[:=]\s*(.+)$/
const XML_FIELD_RE = /<([A-Za-z_][\w.-]{0,63})(?:\s[^>]{0,256})?>([^<]{1,256})<\/\1>/g
const CELL_SPLIT_RE = /[,\t;|]/
/** Per-request volatile values (timestamps, epochs, UUIDs, long hex ids) never count as differential record data. */
const VOLATILE_VALUE_RE = /^(?:\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:z|[+-]\d{2}:?\d{2})?)?|\d{10,13}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})$/

const contentTypeOf = (x: TextExportExchangeView): string =>
  (Object.entries(x.responseHeaders ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? '').split(';', 1)[0]!.trim().toLowerCase()

const normCell = (v: string): string => v.trim().replace(/^["']|["']$/g, '').trim().toLowerCase()

function requestHaystack(x: TextExportExchangeView): string {
  const parts = [x.pathAndQuery ?? '', x.route ?? '', x.requestBody ?? '', ...Object.values(x.requestHeaders ?? {})]
  if (x.requestJson !== undefined) { try { parts.push(JSON.stringify(x.requestJson)) } catch { parts.push('') } }
  const joined = parts.join('\n')
  let decoded = joined
  try { decoded = decodeURIComponent(joined.replace(/\+/g, ' ')) } catch { /* keep raw */ }
  return `${joined}\n${decoded}`.toLowerCase()
}

/** Record values of a structured-text body: tabular data cells (header row excluded), key/value values, XML leaf text. */
function extractStructuredTextRecordValues(body: string | undefined): string[] | null {
  if (typeof body !== 'string' || !body.trim()) return null
  if (HTML_DOC_RE.test(body.slice(0, 4096))) return null
  const lines = body.split(/\r?\n/).map(l => l.trim()).filter(Boolean).slice(0, MAX_TEXT_RECORD_LINES)
  if (lines.some(l => TEXT_ERROR_RE.test(l))) return null
  const out: string[] = []
  const xml = [...body.slice(0, 65_536).matchAll(XML_FIELD_RE)]
  if (xml.length > 0) {
    for (const m of xml) if (!NOISE_KEY_RE.test(m[1]!)) out.push(normCell(m[2]!))
    return out.filter(Boolean)
  }
  const cellsOf = (l: string): string[] => l.split(CELL_SPLIT_RE).map(normCell)
  const headerCols = cellsOf(lines[0]!).length
  const tabular = headerCols >= 2 && lines.length >= 2 && lines.slice(1).every(l => cellsOf(l).length === headerCols)
  if (tabular) {
    for (const l of lines.slice(1)) out.push(...cellsOf(l))
    return out.filter(Boolean)
  }
  for (const l of lines) {
    const m = KV_LINE_RE.exec(l)
    if (m && !NOISE_KEY_RE.test(m[1]!)) out.push(normCell(m[2]!))
  }
  return out.filter(Boolean)
}

/** Distinct non-reflected, non-volatile record values of a 2xx non-JSON, non-HTML structured-text body (null when ineligible). */
function nonReflectedTextRecordValues(x: TextExportExchangeView): Set<string> | null {
  if (x.json !== undefined || typeof x.status !== 'number' || x.status < 200 || x.status > 299) return null
  if (contentTypeOf(x).includes('html')) return null
  const vals = extractStructuredTextRecordValues(x.body)
  if (!vals) return null
  const hay = requestHaystack(x)
  return new Set(vals.filter(v => v.length >= 2 && !VOLATILE_VALUE_RE.test(v) && !hay.includes(v)))
}

/** True when `x` carries at least `MIN_NON_REFLECTED_TEXT_RECORD_VALUES` distinct non-reflected record values. */
function hasSubstantiveNonReflectedTextRecords(x: TextExportExchangeView): boolean {
  return (nonReflectedTextRecordValues(x)?.size ?? 0) >= MIN_NON_REFLECTED_TEXT_RECORD_VALUES
}

function pathSegmentsOf(x: TextExportExchangeView, canon: (t: string) => string): string[] {
  const path = (x.pathAndQuery ?? x.route ?? '').split(/[?#]/, 1)[0]!
  return path.split('/').filter(Boolean).map(seg => {
    let d = seg
    try { d = decodeURIComponent(seg) } catch { /* keep raw */ }
    return canon(d.trim().toLowerCase())
  })
}

/**
 * Own-tenant baseline differential for a structured-text terminal export whose path names a foreign tenant.
 * Requires a baseline with the same method and path shape where every differing segment swaps a
 * `foreignMarkers` segment (terminal) for an `ownTenants` segment (baseline), at least one swap, both
 * bodies substantive, and at least `MIN_NON_REFLECTED_TEXT_RECORD_VALUES` terminal record values absent
 * from the baseline export.
 */
export function hasOwnTenantTextBaselineDifferential(
  term: TextExportExchangeView,
  baselines: readonly TextExportExchangeView[],
  foreignMarkers: ReadonlySet<string>,
  ownTenants: ReadonlySet<string>,
  canon: (t: string) => string = t => t,
): boolean {
  if (foreignMarkers.size === 0 || ownTenants.size === 0) return false
  const termVals = nonReflectedTextRecordValues(term)
  if (!termVals || termVals.size < MIN_NON_REFLECTED_TEXT_RECORD_VALUES) return false
  const tSegs = pathSegmentsOf(term, canon), method = (term.method ?? '').toUpperCase()
  return baselines.some(b => {
    if (b === term || (b.method ?? '').toUpperCase() !== method || !hasSubstantiveNonReflectedTextRecords(b)) return false
    const bSegs = pathSegmentsOf(b, canon)
    if (bSegs.length !== tSegs.length) return false
    let swaps = 0
    for (let i = 0; i < tSegs.length; i++) {
      if (tSegs[i] === bSegs[i]) continue
      if (!foreignMarkers.has(tSegs[i]!) || !ownTenants.has(bSegs[i]!)) return false
      swaps += 1
    }
    if (swaps === 0) return false
    const baseVals = new Set(extractStructuredTextRecordValues(b.body) ?? [])
    return [...termVals].filter(v => !baseVals.has(v)).length >= MIN_NON_REFLECTED_TEXT_RECORD_VALUES
  })
}
