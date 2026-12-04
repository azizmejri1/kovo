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

/** Case-insensitive header read over a lowercased or raw header bag (`''` when absent). */
export function headerCI(headers: Readonly<Record<string, string>> | undefined, name: string): string {
  if (!headers) return ''
  const want = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) if (k.trim().toLowerCase() === want && typeof v === 'string') return v.trim()
  return ''
}

/** Bounded JSON parse: `undefined` for blank, oversized, or malformed text (never throws). */
export function parseJsonLoose(text: string | undefined): unknown {
  if (typeof text !== 'string') return undefined
  const t = text.trim()
  if (t.length === 0 || t.length > MAX_JSON_PARSE_CHARS) return undefined
  const c = t.charCodeAt(0)
  if (c !== 123 && c !== 91 && c !== 34) return undefined
  try { return JSON.parse(t) as unknown } catch { return undefined }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** True when `value` carries real payload: non-null and not an empty string / array / object. */
export function isSubstantive(value: unknown): boolean {
  if (value === null || value === undefined) return false
  if (typeof value === 'string') return value.trim().length > 0
  if (Array.isArray(value)) return value.length > 0
  if (isRecord(value)) return Object.values(value).some(v => v !== null && v !== undefined)
  return true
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
  const norm = code.trim().toUpperCase().replace(/[\s-]+/g, '_')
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
export function classifyErrorObject(err: unknown): { outcome: SemanticOutcome; reason: string } | null {
  if (typeof err === 'string') { const o = classifyErrorText(err); return o ? { outcome: o, reason: 'message' } : null }
  if (!isRecord(err)) return null
  const ext = isRecord(err.extensions) ? err.extensions : undefined
  const data = isRecord(err.data) ? err.data : undefined
  const json = isRecord(err.json) ? err.json : undefined
  if (json) return classifyErrorObject(json)
  for (const code of [ext?.code, data?.code, err.code, err.type, err.error]) {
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

/** REST request: `METHOD /normalized/path`; args from query, path `:id` slots, and a JSON / form body. */
export function decodeRestRequest(req: ProtocolRequestView): CodecRequestMatch {
  const argSlots: ArgSlot[] = []
  const args: Record<string, unknown> = {}
  req.pathTemplate.split('/').filter(Boolean).forEach((seg, i) => {
    if (seg === ':id') argSlots.push({ name: `path[${i}]`, location: 'path', valueType: 'string' })
  })
  for (const [k, v] of Object.entries(req.query)) args[k] = v
  argSlots.push(...slotsFromRecord(req.query, 'query'))
  if (isRecord(req.bodyJson)) {
    Object.assign(args, req.bodyJson)
    argSlots.push(...slotsFromRecord(req.bodyJson, 'body'))
  } else if (typeof req.bodyText === 'string' && headerCI(req.headers, 'content-type').includes('application/x-www-form-urlencoded')) {
    const form: Record<string, string> = {}
    for (const [k, v] of new URLSearchParams(req.bodyText)) form[k] = v
    Object.assign(args, form)
    argSlots.push(...slotsFromRecord(form, 'body'))
  }
  return { opId: `${req.method} ${req.pathTemplate}`, isReadOperation: READ_METHODS.has(req.method), args, argSlots: argSlots.slice(0, MAX_ARG_SLOTS) }
}

function isAuthRedirect(location: string): boolean {
  const path = location.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, '').split(/[?#]/)[0] ?? ''
  const segs = path.split('/').filter(Boolean)
  return segs.length > 0 && segs.slice(0, 2).some(s => AUTH_REDIRECT_SEG_RE.test(s))
}

/** True when a 2xx JSON object is an error envelope (`success:false`, `ok:false`, truthy `error`, non-empty `errors`, `status:"error"`). */
function isErrorEnvelope(json: Record<string, unknown>): boolean {
  if (json.success === false || json.ok === false) return true
  if (json.error !== undefined && json.error !== null && json.error !== false && json.error !== '') return true
  if (Array.isArray(json.errors) && json.errors.length > 0) return true
  if ((typeof json.status === 'number' && json.status >= 400) || (typeof json.statusCode === 'number' && json.statusCode >= 400)) return true
  return typeof json.status === 'string' && /^(?:error|fail(?:ed|ure)?|denied|unauthori[sz]ed|forbidden)$/i.test(json.status)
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
  if (isRecord(json) && isErrorEnvelope(json)) {
    const errs = Array.isArray(json.errors) ? json.errors : []
    const hits = [json, json.error, ...errs].map(classifyErrorObject).filter((h): h is { outcome: SemanticOutcome; reason: string } => h !== null)
    const outcome = hits.length > 0 ? worstOutcome(hits.map(h => h.outcome)) : 'error'
    const reason = hits.find(h => h.outcome === outcome)?.reason
    return { outcome, ...(outcome === 'denied' ? { denialReason: reason ?? 'envelope' } : {}), hasSubstantiveData: false }
  }
  const hasSubstantiveData = json !== undefined ? isSubstantive(json) : (res.bodyText ?? '').trim().length > 0
  return { outcome: 'ok', hasSubstantiveData, ...(json !== undefined ? { dataPayload: json } : {}) }
}
