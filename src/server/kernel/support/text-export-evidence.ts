/**
 * Pure R3-05 confirmation-kernel evidence primitive for structured-text (CSV / TSV / key-value / XML)
 * terminal exports whose request path names a foreign tenant.
 *
 * A non-JSON terminal body can only count a foreign tenant marker taken from the request path when the
 * body carries substantive record values that the request itself never supplied. Values that appear
 * anywhere in the request (path, query, headers, body), volatile metadata (timestamps, epochs, UUIDs,
 * ULIDs, ETags, request/trace IDs, durations, volatile response-header echoes), HTML documents or
 * fragments, JSON masquerading as text, error envelopes, and noise columns/keys all fail closed.
 *
 * A structured-text body alone never proves the data belongs to the foreign tenant: a server that ignores
 * the path tenant and echoes the slug into an own-tenant export looks identical. Foreign-path admission
 * therefore also requires an own-tenant baseline differential: an attacker-arm 2xx export on the SAME
 * origin, HTTP method, non-auth query parameters, request body, non-auth request headers, actor/auth
 * context, and structured-text format whose ONLY path difference swaps foreign tenant segment(s) for
 * own-tenant segment(s), and whose non-reflected, non-volatile, non-slug-echo record values differ from
 * the baseline by at least `MIN_NON_REFLECTED_TEXT_RECORD_VALUES` distinct values.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { normalizeRole, resolvePersonaIdentity } from '../../oracle-invariants.ts'
import { originsAgree } from '../../v8-oracle-families.ts'
import { canonicalNonAuthQuery, cleanExactPath, hasAuthorityInTenant } from '../../v8-oracle-hydrate.ts'

export interface TextExportActorView {
  handle?: string | null
  role?: string | null
  tenant?: string | null
  auth?: string | null
}

/** Minimal structural view of a recorded exchange (matches `ImpactStep` plus optional `HostTranscriptEntry` metadata). */
export interface TextExportExchangeView {
  arm?: string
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
  actor?: TextExportActorView | null
  origin?: string | null | undefined
  cleanSession?: boolean | undefined
  actorPersona?: string | null | undefined
  actorRoleLabel?: string | null | undefined
  actorTenant?: string | null | undefined
  actorPrivilege?: string | null | undefined
  wireCredentialProvenance?: {
    readonly personaHandle?: string | null
    readonly authenticated?: boolean
    readonly session?: string | null
  } | null | undefined
}

/** Host-transcript entry projection carrying both outer host metadata and inner `ImpactStep`. */
export interface TextExportEntryLike {
  readonly origin?: string | null
  readonly cleanSession?: boolean
  readonly actorPersona?: string | null
  readonly actorRoleLabel?: string | null
  readonly actorTenant?: string | null
  readonly actorPrivilege?: string | null
  readonly wireCredentialProvenance?: {
    readonly personaHandle?: string | null
    readonly authenticated?: boolean
    readonly session?: string | null
  } | null
  readonly step: TextExportExchangeView
}

/** Project a `HostTranscriptEntry`-shaped object into a full `TextExportExchangeView`. */
export function toTextExportView(entry: TextExportEntryLike): TextExportExchangeView {
  return {
    ...entry.step,
    origin: entry.origin,
    cleanSession: entry.cleanSession,
    actorPersona: entry.actorPersona,
    actorRoleLabel: entry.actorRoleLabel,
    actorTenant: entry.actorTenant,
    actorPrivilege: entry.actorPrivilege,
    wireCredentialProvenance: entry.wireCredentialProvenance,
  }
}

/** Minimum distinct non-reflected record values a structured-text body must carry. */
const MIN_NON_REFLECTED_TEXT_RECORD_VALUES = 2
const MAX_TEXT_RECORD_LINES = 128

const DISALLOWED_CT_RE = /(?:html|json|svg|javascript|ecmascript|css|pdf|octet-stream|^(?:image|audio|video|font)\/)/i
const HTML_DOC_RE = /<(?:!doctype|html|head|body|div|span|p|a|h[1-6]|ul|ol|li|table|thead|tbody|tfoot|tr|td|th|form|input|button|script|style|iframe|svg|nav|meta|link|br|hr|img)[\s/>]/i
const TEXT_ERROR_RE = /\b(?:errors?|exception|invalid|denied|forbidden|unauthori[sz]ed|not[\s_-]?found|traceback|failed|failure|bad[\s_-]?request|access[\s_-]?restricted|permission[\s_-]?required|missing[\s_-]?signature|rate[\s_-]?limit(?:ed)?)\b/i
const NOISE_KEY_RE = /^(?:path|url|uri|route|method|status|status[_-]?code|code|message|msg|detail|details|note|notes|warning|hint|echo|request(?:[_-]?(?:id|uuid))?|req[_-]?id|x[_-]?request[_-]?id|trace(?:[_-]?id)?|span(?:[_-]?id)?|correlation(?:[_-]?id)?|timestamp|time|date|ts|epoch|(?:generated|exported|created|updated|fetched|served|rendered|issued|expires?)[_-]?at|etag|e[_-]?tag|nonce|checksum|digest|hash|sig|signature|token|csrf|session[_-]?id|job[_-]?id|run[_-]?id|export[_-]?id|build[_-]?id|instance[_-]?id|pod|host|hostname|node|worker|region|server|version|duration(?:[_-]?ms)?|latency(?:[_-]?ms)?|elapsed(?:[_-]?ms)?|runtime(?:[_-]?ms)?)$/i
const KV_LINE_RE = /^([A-Za-z_][A-Za-z0-9_.-]{0,63})\s*[:=]\s*(.+)$/
const XML_FIELD_RE = /<([A-Za-z_][\w.-]{0,63})(?:\s[^>]{0,256})?>([^<]{1,256})<\/\1>/g
const TABULAR_DELIMS = [',', '\t', ';', '|'] as const
const PATH_TRICK_RE = /(?:^|\/)\.\.?(?:\/|$)|;|%2e|%2f|%5c/i
const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|public|none|null|unknown)$/i
const AUTH_HEADER_RE = /^(?:authorization|cookie|x-api-key|x-auth-token)$/i
const IGNORED_REQ_HEADER_RE = /^(?:authorization|cookie|x-api-key|x-auth-token|host|user-agent|accept-encoding|accept-language|connection|keep-alive|content-length|transfer-encoding|referer|origin|cache-control|pragma|date|x-kovo-.*|x-request-id|x-trace-id|x-correlation-id|traceparent|tracestate|x-sig|x-signature|x-hmac-signature|x-nonce|x-timestamp)$/i
const VOLATILE_RESP_HEADER_RE = /^(?:etag|date|last-modified|age|x-request-id|x-trace-id|x-correlation-id|x-amzn-requestid|x-amz-request-id|x-amz-id-2|cf-ray|x-nonce|x-runtime|x-response-time|server-timing|x-served-by|x-cache-hits|x-timer)$/i

const VOLATILE_ISO_DATE_RE = /^\d{4}[-/]\d{2}[-/]\d{2}(?:[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:\s*(?:z|utc|gmt|[+-]\d{2}:?\d{2}))?)?$/
const VOLATILE_TIME_RE = /^\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:\s*(?:z|utc|gmt|[+-]\d{2}:?\d{2}))?$/
const VOLATILE_HTTP_DATE_RE = /^(?:(?:mon|tue|wed|thu|fri|sat|sun),?\s+)?\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\s+\d{4}(?:\s+\d{2}:\d{2}(?::\d{2})?(?:\s+(?:gmt|utc|[+-]\d{4}))?)?$/
const VOLATILE_EPOCH_RE = /^\d{10,19}(?:\.\d{1,9})?$/
const VOLATILE_UUID_RE = /^(?:urn:uuid:)?\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/
const VOLATILE_HEX_RE = /^(?:0x|sha(?:1|256|384|512):|md5:)?[0-9a-f]{16,}$/
const VOLATILE_ETAG_RE = /^(?:w\/["'][^"']+["']|etag[_:-][a-z0-9._-]{3,})$/
const VOLATILE_REQ_ID_RE = /^(?:req|request|trace|span|corr|correlation|nonce|rid|xid|txn|tx|run|attempt|csrf|cfray)[_:-][a-z0-9._-]{6,}$/
const VOLATILE_ULID_RE = /^[0-7][0-9a-hjkmnp-tv-z]{25}$/
const VOLATILE_JWT_RE = /^[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}$/
const VOLATILE_DURATION_RE = /^\d+(?:\.\d+)?\s*(?:ns|us|µs|ms|s|sec|secs)$/

type StructuredTextFormat = 'xml' | 'tabular' | 'kv'

const contentTypeOf = (x: TextExportExchangeView): string =>
  (Object.entries(x.responseHeaders ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? '').split(';', 1)[0]!.trim().toLowerCase()

const normCell = (v: string): string => v.trim().replace(/^["']|["']$/g, '').replace(/""/g, '"').trim().toLowerCase()

function safeDecode(s: string): string {
  const plusAsSpace = s.replace(/\+/g, ' ')
  try { return decodeURIComponent(plusAsSpace) } catch {
    return plusAsSpace.replace(/%[0-9a-fA-F]{2}/g, m => { try { return decodeURIComponent(m) } catch { return m } })
  }
}

function isVolatileValue(v: string): boolean {
  return VOLATILE_ISO_DATE_RE.test(v)
    || VOLATILE_TIME_RE.test(v)
    || VOLATILE_HTTP_DATE_RE.test(v)
    || VOLATILE_EPOCH_RE.test(v)
    || VOLATILE_UUID_RE.test(v)
    || VOLATILE_HEX_RE.test(v)
    || VOLATILE_ETAG_RE.test(v)
    || VOLATILE_REQ_ID_RE.test(v)
    || VOLATILE_ULID_RE.test(v)
    || VOLATILE_JWT_RE.test(v)
    || VOLATILE_DURATION_RE.test(v)
}

function volatileResponseHeaderTokens(x: TextExportExchangeView): string[] {
  const out: string[] = []
  for (const [k, raw] of Object.entries(x.responseHeaders ?? {})) {
    if (!VOLATILE_RESP_HEADER_RE.test(k.trim())) continue
    const low = raw.trim().toLowerCase()
    if (!low) continue
    out.push(low)
    const stripped = low.replace(/^w\//, '').replace(/^["']|["']$/g, '').trim()
    if (stripped && stripped !== low) out.push(stripped)
  }
  return out
}

function matchesVolatileResponseHeader(v: string, hdrTokens: readonly string[]): boolean {
  for (const t of hdrTokens) {
    if (v === t || (v.length >= 4 && t.includes(v)) || (t.length >= 4 && v.includes(t))) return true
  }
  return false
}

function buildHaystack(parts: readonly string[]): string {
  const chunks: string[] = []
  for (const p of parts) {
    if (!p) continue
    chunks.push(p)
    const dec = safeDecode(p)
    if (dec !== p) chunks.push(dec)
  }
  return chunks.join('\n').toLowerCase()
}

function requestHaystack(x: TextExportExchangeView): string {
  const parts = [x.pathAndQuery ?? '', x.route ?? '', x.requestBody ?? '', ...Object.values(x.requestHeaders ?? {})]
  if (x.requestJson !== undefined) { try { parts.push(JSON.stringify(x.requestJson)) } catch { /* ignore */ } }
  return buildHaystack(parts)
}

function nonPathRequestHaystack(x: TextExportExchangeView): string {
  const raw = x.pathAndQuery ?? ''
  const qIdx = raw.indexOf('?')
  const query = qIdx >= 0 ? raw.slice(qIdx + 1) : ''
  const parts = [query, x.requestBody ?? '', ...Object.values(x.requestHeaders ?? {})]
  if (x.requestJson !== undefined) { try { parts.push(JSON.stringify(x.requestJson)) } catch { /* ignore */ } }
  return buildHaystack(parts)
}

function splitDelimitedLine(line: string, delim: string): string[] {
  const cells: string[] = []
  let cur = '', inQuotes = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') { cur += '"'; i += 1 }
      else inQuotes = !inQuotes
      continue
    }
    if (ch === delim && !inQuotes) { cells.push(normCell(cur)); cur = ''; continue }
    cur += ch
  }
  cells.push(normCell(cur))
  return cells
}

/** Record values of a structured-text body: tabular data cells (header & noise columns excluded), key/value values, XML leaf text. */
function extractStructuredTextRecords(body: string | undefined): { format: StructuredTextFormat; values: string[] } | null {
  if (typeof body !== 'string') return null
  const trimmed = body.trim()
  if (!trimmed || /^[\[{]/.test(trimmed)) return null
  if (HTML_DOC_RE.test(body.slice(0, 8192))) return null
  const lines = body.split(/\r?\n/).map(l => l.trim()).filter(Boolean).slice(0, MAX_TEXT_RECORD_LINES)
  if (lines.length === 0 || lines.some(l => TEXT_ERROR_RE.test(l))) return null
  const out: string[] = []
  const xml = [...body.slice(0, 65_536).matchAll(XML_FIELD_RE)]
  if (xml.length > 0) {
    for (const m of xml) if (!NOISE_KEY_RE.test(m[1]!)) out.push(normCell(m[2]!))
    return { format: 'xml', values: out.filter(Boolean) }
  }
  if (lines.length >= 2) {
    for (const delim of TABULAR_DELIMS) {
      const hdr = splitDelimitedLine(lines[0]!, delim)
      if (hdr.length < 2) continue
      const dataRows = lines.slice(1).map(l => splitDelimitedLine(l, delim))
      if (!dataRows.every(r => r.length === hdr.length)) continue
      const keepCols = hdr.map((h, i) => (NOISE_KEY_RE.test(h) ? -1 : i)).filter(i => i >= 0)
      for (const row of dataRows) for (const idx of keepCols) out.push(row[idx]!)
      return { format: 'tabular', values: out.filter(Boolean) }
    }
  }
  for (const l of lines) {
    const m = KV_LINE_RE.exec(l)
    if (m && !NOISE_KEY_RE.test(m[1]!)) out.push(normCell(m[2]!))
  }
  return out.length > 0 ? { format: 'kv', values: out.filter(Boolean) } : null
}

/** Distinct non-reflected, non-volatile record values of a 2xx non-JSON, non-HTML structured-text body (null when ineligible). */
function nonReflectedTextRecords(x: TextExportExchangeView): { format: StructuredTextFormat; values: Set<string>; allValues: Set<string> } | null {
  if (x.json !== undefined || typeof x.status !== 'number' || x.status < 200 || x.status > 299) return null
  const ct = contentTypeOf(x)
  if (ct && DISALLOWED_CT_RE.test(ct)) return null
  const extracted = extractStructuredTextRecords(x.body)
  if (!extracted) return null
  const hay = requestHaystack(x)
  const respVol = volatileResponseHeaderTokens(x)
  const filtered = new Set(
    extracted.values.filter(v => v.length >= 2 && !isVolatileValue(v) && !hay.includes(v) && !matchesVolatileResponseHeader(v, respVol)),
  )
  return { format: extracted.format, values: filtered, allValues: new Set(extracted.values) }
}

function pathSegmentsOf(x: TextExportExchangeView, canon: (t: string) => string): string[] | null {
  const raw = (x.pathAndQuery ?? x.route ?? '').trim()
  if (!raw) return null
  let path = raw.split(/[?#]/, 1)[0]!
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try { path = new URL(raw).pathname } catch { return null }
  }
  if (PATH_TRICK_RE.test(path)) return null
  const segs: string[] = []
  for (const seg of path.split('/').filter(Boolean)) {
    let d = seg
    try { d = decodeURIComponent(seg) } catch { /* keep raw */ }
    if (d === '.' || d === '..' || d.includes('/') || d.includes('\\') || d.includes(';')) return null
    segs.push(canon(d.trim().toLowerCase()))
  }
  return segs.length > 0 ? segs : null
}

function canonicalJsonValue(v: unknown, depth = 0): unknown {
  if (depth > 8 || v === null || typeof v !== 'object') return v
  if (Array.isArray(v)) return v.map(x => canonicalJsonValue(x, depth + 1))
  const sorted: Record<string, unknown> = {}
  for (const k of Object.keys(v as Record<string, unknown>).sort()) {
    sorted[k] = canonicalJsonValue((v as Record<string, unknown>)[k], depth + 1)
  }
  return sorted
}

function canonicalRequestPayload(x: TextExportExchangeView): string {
  if (x.requestJson !== undefined) {
    try { return `json:${JSON.stringify(canonicalJsonValue(x.requestJson))}` } catch { return 'json:[unserializable]' }
  }
  const raw = typeof x.requestBody === 'string' ? x.requestBody.trim() : ''
  if (!raw) return ''
  if (/^[\[{]/.test(raw)) {
    try { return `json:${JSON.stringify(canonicalJsonValue(JSON.parse(raw)))}` } catch { /* fall through */ }
  }
  return `raw:${raw}`
}

function canonicalNonAuthRequestHeaders(x: TextExportExchangeView): string {
  const pairs: [string, string][] = []
  for (const [k, v] of Object.entries(x.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!lk || IGNORED_REQ_HEADER_RE.test(lk)) continue
    pairs.push([lk, v.trim().toLowerCase()])
  }
  return pairs.sort(([a, av], [b, bv]) => (a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0)).map(([k, v]) => `${k}:${v}`).join('\n')
}

interface ActorProfile {
  authenticated: boolean
  hasAuthHeader: boolean
  handle: string
  wireHandle: string
  role: string
  roleLabel: string
  tenant: string
}

function extractActorProfile(x: TextExportExchangeView, canon: (t: string) => string): ActorProfile {
  const rawHandle = (x.actorPersona !== undefined ? x.actorPersona : x.actor?.handle) ?? ''
  const normHandle = rawHandle.trim().toLowerCase()
  const handle = !normHandle || ANON_ACTOR_RE.test(normHandle) ? '' : normHandle
  const wireRaw = (x.wireCredentialProvenance?.personaHandle ?? '').trim().toLowerCase()
  const wireHandle = !wireRaw || ANON_ACTOR_RE.test(wireRaw) ? '' : wireRaw
  const authKind = (x.actor?.auth ?? '').trim().toLowerCase()
  const hasAuthHeader = Object.entries(x.requestHeaders ?? {}).some(([k, v]) => AUTH_HEADER_RE.test(k.trim()) && v.trim().length > 0)
  const wireAuth = x.wireCredentialProvenance?.authenticated === true || Boolean(wireHandle)
  const explicitAnon = authKind === 'none' && !hasAuthHeader && !wireAuth
  const authenticated = !explicitAnon && (Boolean(handle) || hasAuthHeader || wireAuth || (authKind !== '' && authKind !== 'unknown' && authKind !== 'none'))
  const idn = resolvePersonaIdentity({
    roleLabel: x.actorRoleLabel ?? null,
    tenantRef: x.actorTenant ?? x.actor?.tenant ?? null,
    privilege: x.actorPrivilege ?? x.actor?.role ?? null,
    handle: handle || null,
  })
  const rawRole = (x.actorPrivilege ?? x.actor?.role ?? idn.role ?? '').trim().toLowerCase()
  const role = rawRole ? (normalizeRole(rawRole) ?? rawRole) : ''
  const roleLabel = (x.actorRoleLabel ?? '').trim().toLowerCase()
  const rawTenant = (x.actorTenant ?? x.actor?.tenant ?? idn.tenant ?? '').trim().toLowerCase()
  const tenant = rawTenant ? canon(rawTenant) : ''
  return { authenticated, hasAuthHeader, handle, wireHandle, role, roleLabel, tenant }
}

function sameBaselineActorContext(
  term: TextExportExchangeView,
  base: TextExportExchangeView,
  ownTenants: ReadonlySet<string>,
  swappedForeign: ReadonlySet<string>,
  canon: (t: string) => string,
): boolean {
  const tp = extractActorProfile(term, canon)
  const bp = extractActorProfile(base, canon)
  if (tp.authenticated !== bp.authenticated) return false
  if (term.requestHeaders && base.requestHeaders && tp.hasAuthHeader !== bp.hasAuthHeader) return false
  if (!tp.authenticated) return true
  if (tp.handle !== bp.handle) return false
  if ((tp.wireHandle || bp.wireHandle) && tp.wireHandle !== bp.wireHandle) return false
  if ((tp.role || bp.role) && tp.role !== bp.role) return false
  if ((tp.roleLabel || bp.roleLabel) && tp.roleLabel !== bp.roleLabel) return false
  if ((tp.tenant || bp.tenant) && tp.tenant !== bp.tenant) return false
  if (bp.tenant && !ownTenants.has(bp.tenant)) return false
  const basePrincipal = { actor: bp.handle || null, role: bp.role || null, roleLabel: bp.roleLabel || null }
  for (const fm of swappedForeign) {
    if (hasAuthorityInTenant(basePrincipal, fm).authorized) return false
  }
  return true
}

function isSlugSubstitutionEcho(
  value: string,
  swappedForeign: ReadonlySet<string>,
  ownTenants: ReadonlySet<string>,
  baseAllVals: ReadonlySet<string>,
  baseHaystack: string,
): boolean {
  for (const fm of swappedForeign) {
    if (fm.length < 2) continue
    const variants = new Set([fm, fm.replace(/-/g, '_'), fm.replace(/_/g, '-')])
    for (const fVar of variants) {
      if (fVar.length < 2 || !value.includes(fVar)) continue
      if (value === fVar) return true
      for (const ot of ownTenants) {
        if (ot.length < 2) continue
        for (const oVar of new Set([ot, ot.replace(/-/g, '_'), ot.replace(/_/g, '-')])) {
          if (oVar.length < 2) continue
          const substituted = value.split(fVar).join(oVar)
          if (baseAllVals.has(substituted) || baseHaystack.includes(substituted)) return true
        }
      }
    }
  }
  return false
}

/**
 * Strict clean-denied-control check required before admitting a structured-text foreign-path export:
 * must be HTTP 401 or 403, not marked dirty-session, on the exact same origin, HTTP method, canonical
 * path, and non-auth query parameters as `term`.
 */
export function isCleanDeniedExactTextTerminalControl(
  ctrl: TextExportEntryLike | undefined,
  term: TextExportEntryLike | undefined,
): boolean {
  if (!ctrl || !term) return false
  if (ctrl.step.status !== 401 && ctrl.step.status !== 403) return false
  if (ctrl.cleanSession === false) return false
  if (!originsAgree(ctrl, term)) return false
  const cMethod = (ctrl.step.method ?? '').trim().toUpperCase()
  const tMethod = (term.step.method ?? '').trim().toUpperCase()
  if (!cMethod || cMethod !== tMethod) return false
  const cRaw = ctrl.step.pathAndQuery ?? ctrl.step.route ?? ''
  const tRaw = term.step.pathAndQuery ?? term.step.route ?? ''
  const cPath = cleanExactPath(cRaw)
  if (!cPath || cPath !== cleanExactPath(tRaw)) return false
  return canonicalNonAuthQuery(cRaw) === canonicalNonAuthQuery(tRaw)
}

/**
 * Own-tenant baseline differential for a structured-text terminal export whose path names a foreign tenant.
 * Requires a clean, same-origin, same-method, same-query, same-payload, same-header, same-actor,
 * same-format 2xx own-tenant baseline where every differing path segment swaps a `foreignMarkers` segment
 * (terminal, absent from non-path request inputs) for an `ownTenants` segment (baseline), at least one swap,
 * both bodies substantive, and at least `MIN_NON_REFLECTED_TEXT_RECORD_VALUES` terminal record values
 * absent from the baseline (excluding volatile metadata and slug-substitution echoes).
 */
export function hasOwnTenantTextBaselineDifferential(
  term: TextExportExchangeView,
  baselines: readonly TextExportExchangeView[],
  foreignMarkers: ReadonlySet<string>,
  ownTenants: ReadonlySet<string>,
  canon: (t: string) => string = t => t,
): boolean {
  if (foreignMarkers.size === 0 || ownTenants.size === 0) return false
  if (term.cleanSession === false || term.arm === 'control' || term.arm === 'cleanup') return false
  const termRecs = nonReflectedTextRecords(term)
  if (!termRecs || termRecs.values.size < MIN_NON_REFLECTED_TEXT_RECORD_VALUES) return false
  const tSegs = pathSegmentsOf(term, canon)
  const method = (term.method ?? '').trim().toUpperCase()
  if (!tSegs || !method) return false
  const termQuery = canonicalNonAuthQuery(term.pathAndQuery ?? term.route ?? '')
  const termPayload = canonicalRequestPayload(term)
  const termHeaders = canonicalNonAuthRequestHeaders(term)
  const termNonPathHay = nonPathRequestHaystack(term)

  return baselines.some(b => {
    if (b === term || b.cleanSession === false || b.arm === 'control' || b.arm === 'cleanup') return false
    if ((b.method ?? '').trim().toUpperCase() !== method) return false
    if (!originsAgree(b, term)) return false
    if (canonicalNonAuthQuery(b.pathAndQuery ?? b.route ?? '') !== termQuery) return false
    if (canonicalRequestPayload(b) !== termPayload) return false
    if (canonicalNonAuthRequestHeaders(b) !== termHeaders) return false
    const bSegs = pathSegmentsOf(b, canon)
    if (!bSegs || bSegs.length !== tSegs.length) return false
    const swappedForeign = new Set<string>()
    for (let i = 0; i < tSegs.length; i++) {
      if (tSegs[i] === bSegs[i]) continue
      const tSeg = tSegs[i]!, bSeg = bSegs[i]!
      if (!foreignMarkers.has(tSeg) || !ownTenants.has(bSeg) || termNonPathHay.includes(tSeg)) return false
      swappedForeign.add(tSeg)
    }
    if (swappedForeign.size === 0) return false
    if (!sameBaselineActorContext(term, b, ownTenants, swappedForeign, canon)) return false
    const baseRecs = nonReflectedTextRecords(b)
    if (!baseRecs || baseRecs.format !== termRecs.format || baseRecs.values.size < MIN_NON_REFLECTED_TEXT_RECORD_VALUES) return false
    const baseHay = requestHaystack(b)
    const novelCount = [...termRecs.values].filter(
      v => !baseRecs.allValues.has(v) && !isSlugSubstitutionEcho(v, swappedForeign, ownTenants, baseRecs.allValues, baseHay),
    ).length
    return novelCount >= MIN_NON_REFLECTED_TEXT_RECORD_VALUES
  })
}
