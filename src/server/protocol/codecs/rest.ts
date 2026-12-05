/**
 * V10-P1 REST codec (fallback transport) + the shared, pure classification primitives every other
 * protocol codec builds on: case-insensitive header reads, bounded JSON parsing, error-code / error-text
 * semantic mapping, substantive-data detection, and worst-outcome batch aggregation.
 *
 * Defensive QA framing: a decoded outcome is an investigator-facing triage label for a control vs.
 * variant differential, never a verdict. Fail-closed: a 2xx denial-shaped JSON envelope is `denied`
 * (or `invalid` / `not_found` / `error`), never `ok`. Pure, synchronous, zero I/O, zero dependencies,
 * static regex literals only (WS-20).
 */
import type { ArgSlot, CodecRequestMatch, CodecResponseDecode, ProtocolRequestView, ProtocolResponseView, SemanticOutcome } from '../operation-ir.ts'

const MAX_JSON_PARSE_CHARS = 262_144
const MAX_ARG_SLOTS = 64
const MAX_SUBSTANTIVE_DEPTH = 8
const MAX_ERROR_JSON_DEPTH = 4
const HTTP_UNAUTHORIZED = 401
const HTTP_FORBIDDEN = 403
const isAuthDeniedStatus = (status: number): boolean => status === HTTP_UNAUTHORIZED || status === HTTP_FORBIDDEN
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])

export const DENIAL_CODES: ReadonlySet<string> = new Set([
  'UNAUTHENTICATED', 'UNAUTHORIZED', 'UNAUTHORISED', 'FORBIDDEN', 'ACCESS_DENIED', 'PERMISSION_DENIED', 'NOT_AUTHORIZED',
  'NOT_AUTHENTICATED', 'AUTH_REQUIRED', 'AUTHENTICATION_REQUIRED', 'LOGIN_REQUIRED', 'INSUFFICIENT_PERMISSIONS', 'SESSION_EXPIRED',
])
const NOT_FOUND_CODES: ReadonlySet<string> = new Set(['NOT_FOUND', 'RESOURCE_NOT_FOUND', 'NOTFOUND'])
const INVALID_CODES: ReadonlySet<string> = new Set([
  'BAD_USER_INPUT', 'GRAPHQL_VALIDATION_FAILED', 'GRAPHQL_PARSE_FAILED', 'BAD_REQUEST', 'PARSE_ERROR', 'VALIDATION_ERROR',
  'VALIDATION_FAILED', 'INVALID_ARGUMENT', 'INVALID_INPUT', 'UNPROCESSABLE_CONTENT', 'UNPROCESSABLE_ENTITY', 'PERSISTED_QUERY_NOT_FOUND',
])
const DENIAL_TEXT_RE =
  /\b(?:unauthori[sz]ed|forbidden|unauthenticated|not\s+(?:authori[sz]ed|authenticated|allowed|permitted)|access\s+denied|permission\s+denied|insufficient\s+(?:permissions?|privileges?|scopes?)|(?:authentication|login|sign[\s-]?in)\s+required|must\s+be\s+(?:logged|signed)\s+in|session\s+(?:expired|invalid))\b/i
const NOT_FOUND_TEXT_RE = /\b(?:not\s+found|does\s+not\s+exist|no\s+such\s+(?:record|resource|user|item))\b/i
const INVALID_TEXT_RE = /\b(?:validation|invalid\s+(?:input|argument|request|params?|payload)|bad\s+request|required\s+field|malformed|cannot\s+parse|syntax\s+error)\b/i
const AUTH_REDIRECT_SEG_RE = /^(?:login|log-in|signin|sign-in|sso|oauth2?|auth|authorize|unauthorized|forbidden|session-expired)$/i
const ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  'status', 'statusCode', 'code', 'message', 'msg', 'error', 'errors', 'error_description', 'detail', 'details', 'reason', 'title',
  'type', 'instance', 'success', 'ok', 'data', 'timestamp', 'path', 'requestId', 'traceId',
])
const FALSY_ERROR_VALUES: readonly unknown[] = [undefined, null, false, '', 0, '0', 'false']
const MULTIPART_BOUNDARY_RE = /;\s*boundary\s*=\s*(?:"([^"]{1,200})"|([^\s;]{1,200}))/i
const MULTIPART_NAME_RE = /\bname\s*=\s*"([^"]{0,256})"/i

/** Case-insensitive header read over a lowercased or raw header bag (`''` when absent). */
export function headerCI(headers: Readonly<Record<string, string>> | undefined, name: string): string {
  if (!headers) return ''
  const want = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) if (k.trim().toLowerCase() === want && typeof v === 'string') return v.trim()
  return ''
}

/** Bounded JSON parse (scalars too): `undefined` for blank, oversized, or malformed text (never throws). */
export function parseJsonLoose(text: string | undefined): unknown {
  if (typeof text !== 'string') return undefined
  const t = text.trim()
  if (t.length === 0 || t.length > MAX_JSON_PARSE_CHARS) return undefined
  try { return JSON.parse(t) as unknown } catch { return undefined }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** True for a JSON-looking body text too large for {@link parseJsonLoose} (callers fail closed instead of degrading). */
export function isOversizedJsonText(text: string | undefined): boolean {
  if (typeof text !== 'string' || text.length <= MAX_JSON_PARSE_CHARS) return false
  const t = text.trim()
  return t.length > MAX_JSON_PARSE_CHARS && (t.startsWith('{') || t.startsWith('['))
}

/** Own-data-property write: a `__proto__` / `constructor` key never mutates the target's prototype. */
export function setArg(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true })
}

export function assignArgs(target: Record<string, unknown>, src: Readonly<Record<string, unknown>>): void {
  for (const [k, v] of Object.entries(src)) setArg(target, k, v)
}

function substantiveAt(value: unknown, depth: number): boolean {
  if (value === null || value === undefined) return false
  if (typeof value === 'string') return value.trim().length > 0
  // A bare top-level `false` / `0` body is no payload; nested scalars are real field values.
  if (typeof value !== 'object') return depth > 0 || (value !== false && value !== 0)
  const vals = Array.isArray(value) ? value : Object.values(value)
  if (depth >= MAX_SUBSTANTIVE_DEPTH) return vals.length > 0
  return vals.some(v => substantiveAt(v, depth + 1))
}

/** True when `value` carries real payload, recursively (`{ users: { edges: [], pageInfo: {} } }` is empty; depth-bounded). */
export function isSubstantive(value: unknown): boolean {
  return substantiveAt(value, 0)
}

/** Map an HTTP status alone onto a semantic outcome (2xx/3xx -> `ok`). */
export function outcomeFromHttpStatus(status: number): SemanticOutcome {
  if (isAuthDeniedStatus(status)) return 'denied'
  if (status === 404 || status === 410) return 'not_found'
  if (status === 400 || status === 422) return 'invalid'
  if (status >= 400 || status < 100) return 'error'
  return 'ok'
}

/** Map a structured error code (string like `FORBIDDEN`, or numeric 401/403/404/400/422) onto an outcome; `null` if unknown. */
export function classifyErrorCode(code: unknown): SemanticOutcome | null {
  if (typeof code === 'number' && Number.isFinite(code)) {
    if (isAuthDeniedStatus(code)) return 'denied'
    if (code === 404 || code === 410) return 'not_found'
    if (code === 400 || code === 422) return 'invalid'
    return null
  }
  if (typeof code !== 'string') return null
  const norm = code.trim().replace(/([a-z\d])([A-Z])/g, '$1_$2').toUpperCase().replace(/[\s.-]+/g, '_')
  if (DENIAL_CODES.has(norm)) return 'denied'
  if (NOT_FOUND_CODES.has(norm)) return 'not_found'
  if (INVALID_CODES.has(norm)) return 'invalid'
  return null
}

/** Map an error message onto an outcome by explicit denial / not-found / validation phrasing; `null` if unknown. */
export function classifyErrorText(text: unknown): SemanticOutcome | null {
  if (typeof text !== 'string' || text.length === 0) return null
  const t = text.slice(0, 512)
  if (DENIAL_TEXT_RE.test(t)) return 'denied'
  if (NOT_FOUND_TEXT_RE.test(t)) return 'not_found'
  if (INVALID_TEXT_RE.test(t)) return 'invalid'
  return null
}

const OUTCOME_PRIORITY: readonly SemanticOutcome[] = ['denied', 'not_found', 'invalid', 'error']

/** Fail-closed batch aggregation: the worst sub-outcome wins (`denied` > `not_found` > `invalid` > `error` > `ok`). */
export function worstOutcome(outcomes: readonly SemanticOutcome[]): SemanticOutcome {
  if (outcomes.length === 0) return 'error'
  for (const o of OUTCOME_PRIORITY) if (outcomes.includes(o)) return o
  return 'ok'
}

/** Short human-readable value type for an argument slot. */
export function valueTypeOf(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  return typeof value
}

/** Top-level record keys as typed argument slots (bounded). */
export function slotsFromRecord(rec: Readonly<Record<string, unknown>>, location: ArgSlot['location'], prefix = ''): ArgSlot[] {
  return Object.entries(rec).slice(0, MAX_ARG_SLOTS).map(([name, v]) => ({ name: `${prefix}${name}`, location, valueType: valueTypeOf(v) }))
}

/**
 * Classify one structured error object (`{ code, message, extensions: { code }, data: { code, httpStatus } }`):
 * structured codes win over status hints, which win over message phrasing; `null` when nothing is recognized.
 */
export function classifyErrorObject(input: unknown): { outcome: SemanticOutcome; reason: string } | null {
  if (typeof input === 'string') { const o = classifyErrorText(input); return o ? { outcome: o, reason: 'message' } : null }
  let err = input
  // tRPC-style `{ json: ... }` wrappers unwrap at most MAX_ERROR_JSON_DEPTH levels (never a stack-overflow RangeError).
  for (let d = 0; isRecord(err) && isRecord(err.json); d += 1) { if (d >= MAX_ERROR_JSON_DEPTH) return null; err = err.json }
  if (!isRecord(err)) return null
  const ext = isRecord(err.extensions) ? err.extensions : undefined
  const data = isRecord(err.data) ? err.data : undefined
  for (const code of [ext?.code, ext?.classification, data?.code, err.code, err.type, err.error]) {
    const o = classifyErrorCode(code)
    if (o) return { outcome: o, reason: typeof code === 'string' ? code.trim().toUpperCase() : `code_${String(code)}` }
  }
  for (const st of [data?.httpStatus, ext?.status, isRecord(ext?.http) ? (ext!.http as Record<string, unknown>).status : undefined, err.status, err.statusCode]) {
    const o = classifyErrorCode(typeof st === 'string' && /^\d{3}$/.test(st) ? Number(st) : st)
    if (o) return { outcome: o, reason: `status_${String(st)}` }
  }
  const textOutcome = classifyErrorText(err.message) ?? classifyErrorText(err.error) ?? classifyErrorText(err.detail) ?? classifyErrorText(err.reason)
  return textOutcome ? { outcome: textOutcome, reason: 'message' } : null
}

/** True when a request's media type is exactly `type` (parameters and case ignored). */
export function hasMediaType(headers: Readonly<Record<string, string>>, type: string): boolean {
  return (headerCI(headers, 'content-type').split(';')[0] ?? '').trim().toLowerCase() === type
}

/** Bounded `multipart/form-data` text fields (`null` when the body is not multipart or has no boundary). */
export function parseMultipartFields(req: Pick<ProtocolRequestView, 'headers' | 'bodyText'>): Array<[string, string]> | null {
  const boundary = MULTIPART_BOUNDARY_RE.exec(headerCI(req.headers, 'content-type'))
  const body = req.bodyText
  if (!hasMediaType(req.headers, 'multipart/form-data') || !boundary || typeof body !== 'string' || body.length > MAX_JSON_PARSE_CHARS) return null
  const out: Array<[string, string]> = []
  // No part-count cap (the char bound is the bound): a dropped tail could hide a second `$ACTION_ID_` field.
  for (const part of body.split(`--${boundary[1] ?? boundary[2]}`).slice(1)) {
    const sep = part.includes('\r\n\r\n') ? '\r\n\r\n' : '\n\n'
    const at = part.indexOf(sep)
    const name = at >= 0 ? MULTIPART_NAME_RE.exec(part.slice(0, at)) : null
    if (name) out.push([name[1]!, part.slice(at + sep.length).replace(/\r?\n$/, '')])
  }
  return out
}

/** URL-encoded form fields; a key repeated in the form (or shadowing a query arg) is kept as a value list, never overwritten. */
export function decodeFormFields(text: string, query: Readonly<Record<string, string>> = {}): { fields: Record<string, unknown>; dup: boolean } {
  const fields: Record<string, unknown> = {}
  let dup = false
  for (const [k, v] of new URLSearchParams(text)) {
    const prev = Object.hasOwn(fields, k) ? fields[k] : Object.hasOwn(query, k) ? query[k] : undefined
    if (prev !== undefined) dup = true
    setArg(fields, k, prev === undefined ? v : [...(Array.isArray(prev) ? prev : [prev]), v])
  }
  return { fields, dup }
}

/** REST request: `METHOD /normalized/path`; args from query, path `:id` slots, and a JSON / form body. */
export function decodeRestRequest(req: ProtocolRequestView): CodecRequestMatch {
  const argSlots: ArgSlot[] = []
  const args: Record<string, unknown> = {}
  req.pathTemplate.split('/').filter(Boolean).forEach((seg, i) => {
    if (seg === ':id') argSlots.push({ name: `path[${i}]`, location: 'path', valueType: 'string' })
  })
  assignArgs(args, req.query)
  argSlots.push(...slotsFromRecord(req.query, 'query'))
  if (isRecord(req.bodyJson)) {
    assignArgs(args, req.bodyJson)
    argSlots.push(...slotsFromRecord(req.bodyJson, 'body'))
  } else if (typeof req.bodyText === 'string' && hasMediaType(req.headers, 'application/x-www-form-urlencoded')) {
    const { fields } = decodeFormFields(req.bodyText, req.query)
    assignArgs(args, fields)
    argSlots.push(...slotsFromRecord(fields, 'body'))
  }
  return { opId: `${req.method} ${req.pathTemplate}`, isReadOperation: READ_METHODS.has(req.method), args, argSlots: argSlots.slice(0, MAX_ARG_SLOTS) }
}

/** Any whole path segment (percent-decoded; `;matrix` params, `.php`-style extensions stripped; `_` read as `-`) is an auth page. */
function authPath(path: string): boolean {
  return path.split('/').some(raw => {
    let s = raw
    try { s = decodeURIComponent(raw) } catch { /* keep the raw segment */ }
    return AUTH_REDIRECT_SEG_RE.test((s.split(';')[0] ?? '').trim().replace(/\.[a-z0-9]{1,5}$/i, '').replace(/_/g, '-'))
  })
}

/** Login / SSO / IdP redirect target (scheme+host stripped, every segment and SPA `#/login` fragment checked; fail-closed). */
export function isAuthRedirect(location: string): boolean {
  const loc = location.trim()
  const noOrigin = loc.replace(/^(?:[a-z][a-z0-9+.-]*:)?\/\/[^/?#]*/i, '')
  const hashAt = noOrigin.indexOf('#')
  const frag = hashAt >= 0 ? noOrigin.slice(hashAt + 1).replace(/^!/, '') : ''
  const main = hashAt >= 0 ? noOrigin.slice(0, hashAt) : noOrigin
  return authPath(main.split('?')[0] ?? '') || (frag.startsWith('/') && authPath(frag.split('?')[0] ?? ''))
}

/**
 * True when a 2xx JSON object is an error envelope (`success:false`, `ok:false`, truthy `error` other than `0`/`"0"`, non-empty
 * `errors`). `status` / `code` / `message` markers count only on a bare envelope, so `{ id, owner, status: "denied" }` stays ok.
 */
function isErrorEnvelope(json: Record<string, unknown>): boolean {
  if (json.success === false || json.ok === false) return true
  if (!FALSY_ERROR_VALUES.includes(json.error)) return true
  // A non-envelope key breaks bareness only when it carries payload (`{ code: 403, message, result: null }` stays bare).
  const bare = Object.entries(json).every(([k, v]) => ENVELOPE_KEYS.has(k) || !isSubstantive(v))
  if (Array.isArray(json.errors) && json.errors.length > 0) return bare || json.errors.some(e => classifyErrorObject(e) !== null)
  if (!bare) return false
  if ((typeof json.status === 'number' && json.status >= 400) || (typeof json.statusCode === 'number' && json.statusCode >= 400)) return true
  if (typeof json.status === 'string' && /^(?:error|fail(?:ed|ure)?|denied|unauthori[sz]ed|forbidden)$/i.test(json.status)) return true
  return !isSubstantive(json.data) && (classifyErrorCode(json.code) ?? classifyErrorText(json.message ?? json.msg)) !== null
}

/** Worst classification over error objects (`error` when none is recognized); shared by the REST and WebSocket codecs. */
export function worstErrorHit(errs: readonly unknown[]): { outcome: SemanticOutcome; reason?: string } {
  const hits = errs.map(e => classifyErrorObject(e)).filter((h): h is { outcome: SemanticOutcome; reason: string } => h !== null)
  if (hits.length === 0) return { outcome: 'error' }
  const outcome = worstOutcome(hits.map(h => h.outcome))
  return { outcome, reason: hits.find(h => h.outcome === outcome)!.reason }
}

/** Classify a 2xx JSON error envelope (`null` when `json` is not one). */
export function classifyErrorEnvelope(json: unknown): { outcome: SemanticOutcome; reason?: string } | null {
  return isRecord(json) && isErrorEnvelope(json) ? worstErrorHit([json, json.error, ...(Array.isArray(json.errors) ? json.errors : [])]) : null
}

/** REST response: status mapping, auth-redirect 3xx -> `denied`, and fail-closed 2xx denial-shaped envelopes. */
export function decodeRestResponse(res: ProtocolResponseView): CodecResponseDecode {
  const status = res.status
  if (status >= 300 && status < 400) {
    const loc = headerCI(res.headers, 'location')
    return loc && isAuthRedirect(loc) ? { outcome: 'denied', denialReason: 'auth_redirect', hasSubstantiveData: false } : { outcome: 'ok', hasSubstantiveData: false }
  }
  const json = res.json
  if (status < 200 || status >= 300) {
    const base = outcomeFromHttpStatus(status)
    return { outcome: base, ...(base === 'denied' ? { denialReason: `http_${status}` } : {}), hasSubstantiveData: false }
  }
  if (json === undefined && isOversizedJsonText(res.bodyText)) return { outcome: 'error', hasSubstantiveData: false }
  const env = classifyErrorEnvelope(json)
  if (env) return { outcome: env.outcome, ...(env.outcome === 'denied' ? { denialReason: env.reason ?? 'envelope' } : {}), hasSubstantiveData: false }
  const hasSubstantiveData = json !== undefined ? isSubstantive(json) : (res.bodyText ?? '').trim().length > 0
  return { outcome: 'ok', hasSubstantiveData, ...(json !== undefined ? { dataPayload: json } : {}) }
}
