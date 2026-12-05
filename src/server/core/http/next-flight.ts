/**
 * Pure, zero-dependency Next.js App Router Flight / Server Action wire classifier.
 *
 * Strictly deterministic, bounded-scan, regex-literal-only (zero dynamic `RegExp`, zero Node/IO
 * imports, zero module-level mutable state). Designed for both confirmation-kernel enforcement
 * (K1/K2/K3) and non-kernel transport/compiler consumers.
 *
 * Fail-closed invariants:
 *  - Generic HTTP 200 HTML/JSON without `text/x-component` or `x-action-redirect` is NEVER
 *    classified as a Next.js Server Action denial (`not_next_action`).
 *  - HTTP 500 crashes without `Next-Action` + explicit structured auth-denial digest/message are
 *    NEVER classified as `rsc_auth_denial` (`rsc_error` or `not_next_action`).
 *  - `x-nextjs-action-not-found` and `NEXT_NOT_FOUND` are ALWAYS `rsc_error` (never an auth denial).
 *  - Duplicate/conflicting case-variant `Next-Action` headers or control-char values fail closed.
 *  - Cross-origin absolute `x-action-redirect` URLs and non-leading auth segments (e.g. `/products/sso`)
 *    never classify as `auth_redirect`.
 *  - Every Flight row (including bare string rows, `message`/`errorMessage`/`detail`/`reason`, string
 *    `status` `"error"|"401"|"403"`, and `redirect`/`redirectTo`/`location` auth paths) is checked so
 *    in-band error/denial probes never pass as `'success'`.
 */

export const NEXT_ACTION_HEADER = 'next-action'

export type NextActionResponseClass =
  | 'auth_redirect'
  | 'rsc_error'
  | 'rsc_auth_denial'
  | 'success'
  | 'not_next_action'

export interface NextActionResponseInput {
  status: number | null | undefined
  headers?: Readonly<Record<string, string>> | null
  body?: string | null
  json?: unknown
  requestHeaders?: Readonly<Record<string, string>> | null
  /** Optional request origin (e.g. `https://app.acme.test`) used to reject cross-origin `x-action-redirect` URLs. */
  requestOrigin?: string | null
}

interface NextActionHeaderState {
  readonly present: boolean
  readonly value: string | null
  readonly invalid: boolean
}

const MAX_FLIGHT_BODY_CHARS = 65_536
const MAX_FLIGHT_LINES = 128
const MAX_REQ_BODY_CHARS = 65_536
const MAX_CANON_JSON_DEPTH = 16
const MAX_CANON_JSON_TOKENS = 2048

const CONTROL_CHAR_RE = /[\r\n\0]/
const FLIGHT_ROW_RE = /^([0-9a-f]{1,8}):(.*)$/i
const ACTION_REDIRECT_MODE_SUFFIX_RE = /;(?:replace|push)\s*$/i
const LOCALE_SEG_RE = /^[a-z]{2}(?:-[a-z]{2})?$/
const REDIRECT_ELIGIBLE_STATUSES: ReadonlySet<number> = new Set([200, 301, 302, 303, 307, 308])
const AUTH_DENIAL_ELIGIBLE_STATUSES: ReadonlySet<number> = new Set([200, 201, 202, 203, 204, 206, 401, 403])
const IGNORED_DIFF_HEADERS: ReadonlySet<string> = new Set([
  'content-length', 'connection', 'accept-encoding', 'x-kovo-trace-id', 'x-request-id', 'x-correlation-id',
])
const REDIRECT_PAYLOAD_KEYS: readonly string[] = Object.freeze([
  'redirect', 'redirectTo', 'redirect_to', 'redirectUrl', 'redirect_url', 'location',
])
const HTTP_UNAUTHORIZED = 401
const HTTP_FORBIDDEN = 403
const isHttpAuthDeniedStatus = (status: number | null): boolean => status === HTTP_UNAUTHORIZED || status === HTTP_FORBIDDEN
const FLIGHT_AUTH_FALLBACK_DIGEST_RE = /^NEXT_HTTP_ERROR_FALLBACK;(?:401|403)(?:;|$)/
const FLIGHT_NOT_FOUND_DIGEST_RE = /^(?:NEXT_NOT_FOUND|NEXT_HTTP_ERROR_FALLBACK;404)(?:;|$)/
const AUTH_LOGIN_SEG_RE =
  /^(?:login|log-in|log_in|signin|sign-in|sign_in|sso|oauth|oauth2|oidc|saml|unauthorized|unauthenticated|forbidden|reauth|reauthenticate|session-expired|authenticate|authentication)$/
const AUTH_SUB_SEG_RE =
  /^(?:login|log-in|log_in|signin|sign-in|sign_in|sso|oauth|oauth2|oidc|saml|authorize|callback|error|session|unauthorized|unauthenticated|forbidden)$/
const AUTH_PREFIX_SEG_RE = /^(?:users?|accounts?|sessions?)$/
const NUMERIC_ERROR_STATUS_STR_RE = /^[45]\d{2}$/
const GENERIC_ERROR_STATUS_VAL_RE =
  /^(?:error|err|fail|failed|failure|denied|rejected|refused|blocked|disallowed|invalid|not[_-]?found|timeout|aborted|cancelled|canceled)$/i
const GENERIC_ERROR_TEXT_RE =
  /^(?:error|failed|failure|denied|rejected|refused|blocked|not\s+found|internal\s+server\s+error|bad\s+request|invalid\s+request|validation\s+(?:error|failed)|something\s+went\s+wrong|request\s+(?:failed|denied|rejected))(?:[:.!]\s*.*)?$/i
const CRASH_INDICATOR_RE =
  /\b(?:TypeError|SyntaxError|ReferenceError|RangeError|URIError|EvalError|Unexpected\s+token|Cannot\s+read\s+prop|is\s+not\s+a\s+function|ECONNREFUSED|SQLITE|Prisma|Server\s+action\s+not\s+found)\b/i
const EXPLICIT_AUTH_DENIAL_TEXT_RE =
  /^(?:unauthorized|unauthorised|forbidden|unauthenticated|not[\s_-]+authenticated|not[\s_-]+authorized|not[\s_-]+authorised|auth(?:entication)?[\s_-]+required|login[\s_-]+required|sign[\s_-]?in[\s_-]+required|access[\s_-]+denied|permission[\s_-]+denied|insufficient[\s_-]+permissions?|you\s+(?:must|need\s+to)\s+(?:be\s+)?(?:logged|signed)\s+in(?:\s+to\s+[\w\s-]{1,48})?|please\s+(?:log|sign)\s+in(?:\s+to\s+[\w\s-]{1,48})?|session[\s_-]+(?:expired|invalid|required)|invalid[\s_-]+(?:session|credentials?|auth(?:entication)?))(?:\s*[:.!]\s*(?:please\s+(?:log|sign)\s+in|authentication\s+required|login\s+required|access\s+denied|insufficient\s+permissions?|session\s+expired|not\s+authenticated|not\s+authorized)?)?[.!]?$/i
const EXPLICIT_AUTH_DENIAL_CODE_RE =
  /^(?:UNAUTHORIZED|UNAUTHORISED|FORBIDDEN|UNAUTHENTICATED|NOT_AUTHENTICATED|NOT_AUTHORIZED|AUTH_REQUIRED|AUTHENTICATION_REQUIRED|LOGIN_REQUIRED|ACCESS_DENIED|PERMISSION_DENIED|SESSION_EXPIRED|INVALID_SESSION)$/i

function inspectNextActionHeader(
  headers: Readonly<Record<string, string>> | null | undefined,
): NextActionHeaderState {
  if (!headers) return { present: false, value: null, invalid: false }
  let present = false
  let value: string | null = null
  for (const [k, raw] of Object.entries(headers)) {
    if (k.trim().toLowerCase() !== NEXT_ACTION_HEADER) continue
    present = true
    if (typeof raw !== 'string' || CONTROL_CHAR_RE.test(raw)) {
      return { present: true, value: null, invalid: true }
    }
    const trimmed = raw.trim()
    if (!trimmed) {
      return { present: true, value: null, invalid: true }
    }
    if (value !== null && value !== trimmed) {
      return { present: true, value: null, invalid: true }
    }
    value = trimmed
  }
  return { present, value, invalid: false }
}

/**
 * Extract the unambiguous trimmed `Next-Action` header value (case-insensitive header name).
 * Returns `null` when absent, empty, containing control characters, or duplicated with differing values.
 */
export function extractNextActionHeader(
  headers: Readonly<Record<string, string>> | null | undefined,
): string | null {
  const st = inspectNextActionHeader(headers)
  return st.invalid ? null : st.value
}

/**
 * K2: Strict `Next-Action` header equality across control and terminal exchanges.
 * - Neither carries `Next-Action` -> `true` (non-Server-Action route).
 * - Either carries an empty/invalid/conflicting-duplicate `Next-Action` -> `false` (fail-closed).
 * - Either carries `Next-Action` while the other omits it -> `false`.
 * - Both carry `Next-Action` -> `true` iff exact trimmed values are identical.
 */
export function nextActionHeadersAgree(
  aHeaders: Readonly<Record<string, string>> | null | undefined,
  bHeaders: Readonly<Record<string, string>> | null | undefined,
): boolean {
  const a = inspectNextActionHeader(aHeaders)
  const b = inspectNextActionHeader(bHeaders)
  if (a.invalid || b.invalid) return false
  if (!a.present && !b.present) return true
  if (!a.present || !b.present) return false
  return a.value !== null && a.value === b.value
}

function readHeaderCI(
  headers: Readonly<Record<string, string>> | null | undefined,
  lowerName: string,
): string {
  if (!headers) return ''
  for (const [k, v] of Object.entries(headers)) {
    if (k.trim().toLowerCase() === lowerName && typeof v === 'string') {
      return v.trim()
    }
  }
  return ''
}

function isFlightMediaType(headers: Readonly<Record<string, string>> | null | undefined): boolean {
  const ct = readHeaderCI(headers, 'content-type')
  if (!ct) return false
  return ct.split(';', 1)[0]!.trim().toLowerCase() === 'text/x-component'
}

function isExplicitAuthDenialText(raw: unknown): boolean {
  if (typeof raw !== 'string') return false
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 160 || CRASH_INDICATOR_RE.test(trimmed)) return false
  return EXPLICIT_AUTH_DENIAL_TEXT_RE.test(trimmed)
}

function isGenericErrorText(raw: unknown): boolean {
  if (typeof raw !== 'string') return false
  const trimmed = raw.trim()
  return trimmed.length > 0 && trimmed.length <= 200 && GENERIC_ERROR_TEXT_RE.test(trimmed)
}

function normalizeOriginStrict(rawOrigin: string | null | undefined): string | null {
  if (typeof rawOrigin !== 'string' || !rawOrigin.trim()) return null
  try {
    const u = new URL(rawOrigin.trim())
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
    return u.origin.toLowerCase()
  } catch {
    return null
  }
}

function isAuthRedirectTarget(
  rawTarget: string | null | undefined,
  requestOrigin?: string | null,
): boolean {
  if (typeof rawTarget !== 'string') return false
  const stripped = rawTarget.trim().replace(ACTION_REDIRECT_MODE_SUFFIX_RE, '').trim()
  if (!stripped || CONTROL_CHAR_RE.test(stripped) || stripped.startsWith('//')) return false
  let pathname = ''
  if (stripped.startsWith('/')) {
    pathname = (stripped.split('#', 1)[0] ?? '').split('?', 1)[0] ?? ''
  } else if (/^https?:\/\//i.test(stripped)) {
    const expectedOrigin = normalizeOriginStrict(requestOrigin)
    if (!expectedOrigin) return false
    try {
      const parsed = new URL(stripped)
      if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.origin.toLowerCase() !== expectedOrigin) {
        return false
      }
      pathname = parsed.pathname
    } catch {
      return false
    }
  } else {
    return false
  }
  const segs = pathname
    .split('/')
    .filter(Boolean)
    .map(s => {
      try {
        return decodeURIComponent(s).trim().toLowerCase()
      } catch {
        return s.trim().toLowerCase()
      }
    })
  if (segs.length === 0) return false
  const rest = segs.length >= 2 && LOCALE_SEG_RE.test(segs[0]!) ? segs.slice(1) : segs
  const s0 = rest[0]
  const s1 = rest[1]
  if (!s0) return false
  if (AUTH_LOGIN_SEG_RE.test(s0)) return true
  if (s0 === 'auth') return s1 === undefined || AUTH_SUB_SEG_RE.test(s1)
  if (s0 === 'api' && s1 === 'auth') return rest[2] === undefined || AUTH_SUB_SEG_RE.test(rest[2])
  if (AUTH_PREFIX_SEG_RE.test(s0) && s1 !== undefined && AUTH_LOGIN_SEG_RE.test(s1)) return true
  return false
}

function isFlightRootEnvelope(rowId: string, parsed: unknown): boolean {
  if (rowId !== '0') return false
  if (Array.isArray(parsed) && typeof parsed[0] === 'string' && parsed[0].startsWith('$@')) return true
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>
    if (typeof obj.a === 'string' && obj.a.startsWith('$@')) {
      const keys = Object.keys(obj)
      if (keys.length <= 4 && keys.every(k => k === 'a' || k === 'f' || k === 'b' || k === 's')) return true
    }
  }
  return false
}

function hasNonEmptyDataPayload(obj: Record<string, unknown>): boolean {
  if (obj.data === undefined || obj.data === null || obj.data === '') return false
  if (Array.isArray(obj.data)) return obj.data.length > 0
  if (typeof obj.data === 'object') return Object.keys(obj.data as Record<string, unknown>).length > 0
  return true
}

function parseHttpErrorStatusValue(raw: unknown): number | null {
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 400 && raw <= 599) return raw
  if (typeof raw === 'string' && NUMERIC_ERROR_STATUS_STR_RE.test(raw.trim())) return Number(raw.trim())
  return null
}

function classifyFlightObjectRow(
  obj: Record<string, unknown>,
  requestOrigin?: string | null,
): 'auth_redirect' | 'auth_denial' | 'error' | 'data' {
  for (const rk of REDIRECT_PAYLOAD_KEYS) {
    const rv = obj[rk]
    if (typeof rv === 'string' && isAuthRedirectTarget(rv, requestOrigin)) return 'auth_redirect'
  }

  const explicitlySucceeded = obj.ok === true || obj.success === true
  const explicitlyFailed =
    obj.ok === false || obj.success === false || obj.authenticated === false || obj.authorized === false
  const hasExplicitAuthFlag =
    obj.unauthorized === true || obj.unauthenticated === true || obj.forbidden === true
  const rawStatus = obj.status ?? obj.statusCode ?? obj.httpStatus
  const httpErrStatus = parseHttpErrorStatusValue(rawStatus)
  const isHttpAuthStatus = isHttpAuthDeniedStatus(httpErrStatus)
  const statusStr = typeof rawStatus === 'string' ? rawStatus.trim() : ''
  const isAuthStatusText = statusStr.length > 0 && isExplicitAuthDenialText(statusStr)
  const isGenericStatusErr =
    statusStr.length > 0 && GENERIC_ERROR_STATUS_VAL_RE.test(statusStr)
    || [obj.state, obj.result, obj.outcome].some(
      v => typeof v === 'string' && (GENERIC_ERROR_STATUS_VAL_RE.test(v.trim()) || isExplicitAuthDenialText(v)),
    )

  let hasAnyError =
    explicitlyFailed || hasExplicitAuthFlag || httpErrStatus !== null || isAuthStatusText || isGenericStatusErr
  let hasExplicitAuthSignal =
    hasExplicitAuthFlag
    || isHttpAuthStatus
    || isAuthStatusText
    || obj.authenticated === false
    || obj.authorized === false
    || [obj.state, obj.result, obj.outcome].some(v => isExplicitAuthDenialText(v))

  for (const codeVal of [obj.code, obj.errorCode, obj.error_code]) {
    if (typeof codeVal === 'string' && EXPLICIT_AUTH_DENIAL_CODE_RE.test(codeVal.trim())) {
      hasAnyError = true
      hasExplicitAuthSignal = true
    } else if (typeof codeVal === 'string' && GENERIC_ERROR_STATUS_VAL_RE.test(codeVal.trim())) {
      hasAnyError = true
    }
  }

  for (const errVal of [obj.error, obj.err, obj.errorMessage, obj.error_message]) {
    if (typeof errVal === 'string' && errVal.trim().length > 0) {
      hasAnyError = true
      if (isExplicitAuthDenialText(errVal)) hasExplicitAuthSignal = true
    } else if (errVal === true) {
      hasAnyError = true
    } else if (errVal && typeof errVal === 'object' && !Array.isArray(errVal)) {
      hasAnyError = true
      const errObj = errVal as Record<string, unknown>
      const errSt = parseHttpErrorStatusValue(errObj.status ?? errObj.statusCode)
      if (
        isHttpAuthDeniedStatus(errSt)
        || (typeof errObj.code === 'string' && EXPLICIT_AUTH_DENIAL_CODE_RE.test(errObj.code.trim()))
        || isExplicitAuthDenialText(errObj.message)
        || isExplicitAuthDenialText(errObj.error)
      ) {
        hasExplicitAuthSignal = true
      }
    }
  }

  // C20-M1: next-safe-action envelopes (HTTP 200) carry `serverError` / validation error maps in-band.
  const se = obj.serverError
  if ((typeof se === 'string' && se.trim().length > 0) || se === true || (se && typeof se === 'object')) {
    hasAnyError = true
    const seMsg = se && typeof se === 'object' ? (se as Record<string, unknown>).message : se
    if (isExplicitAuthDenialText(seMsg)) hasExplicitAuthSignal = true
  }
  for (const ve of [obj.validationErrors, obj.fieldErrors, obj.formErrors]) {
    if (Array.isArray(ve) ? ve.length > 0 : Boolean(ve && typeof ve === 'object' && Object.keys(ve).length > 0)) hasAnyError = true
  }

  if (Array.isArray(obj.errors) && obj.errors.length > 0) {
    hasAnyError = true
    const allAuth = obj.errors.every(item => {
      if (typeof item === 'string') return isExplicitAuthDenialText(item)
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const eo = item as Record<string, unknown>
        const eoSt = parseHttpErrorStatusValue(eo.status ?? eo.statusCode)
        return isHttpAuthDeniedStatus(eoSt) || isExplicitAuthDenialText(eo.message)
          || (typeof eo.code === 'string' && EXPLICIT_AUTH_DENIAL_CODE_RE.test(eo.code.trim()))
      }
      return false
    })
    if (allAuth) hasExplicitAuthSignal = true
  }

  for (const msgVal of [obj.message, obj.detail, obj.reason, obj.msg]) {
    if (isExplicitAuthDenialText(msgVal)) {
      hasAnyError = true
      hasExplicitAuthSignal = true
    } else if (!explicitlySucceeded && !hasNonEmptyDataPayload(obj) && isGenericErrorText(msgVal)) {
      hasAnyError = true
    }
  }

  if (!hasAnyError) return 'data'
  if (explicitlySucceeded || hasNonEmptyDataPayload(obj)) return 'error'
  return hasExplicitAuthSignal ? 'auth_denial' : 'error'
}

interface FlightScanResult {
  flightRowCount: number
  sawAuthRedirect: boolean
  sawRscAuthDenial: boolean
  sawStructuredAuthErrorFrame: boolean
  sawRscError: boolean
  sawDataRow: boolean
  sawExplicitSuccessRow: boolean
  firstDataValue: unknown
}

function scanFlightErrorFrame(payload: string, res: FlightScanResult, requestOrigin?: string | null): void {
  if (payload === 'E') {
    res.sawRscError = true
    return
  }
  try {
    const errParsed = JSON.parse(payload.slice(1)) as unknown
    if (errParsed && typeof errParsed === 'object' && !Array.isArray(errParsed)) {
      const eo = errParsed as Record<string, unknown>
      const digest = typeof eo.digest === 'string' ? eo.digest.trim() : ''
      if (digest.startsWith('NEXT_REDIRECT;')) {
        const target = digest.split(';')[2] ?? ''
        if (isAuthRedirectTarget(target, requestOrigin)) res.sawAuthRedirect = true
        else res.sawRscError = true
      } else if (FLIGHT_AUTH_FALLBACK_DIGEST_RE.test(digest)) {
        res.sawRscAuthDenial = true
        res.sawStructuredAuthErrorFrame = true
      } else if (FLIGHT_NOT_FOUND_DIGEST_RE.test(digest)) {
        res.sawRscError = true
      } else if (isExplicitAuthDenialText(eo.message)) {
        res.sawRscAuthDenial = true
        res.sawStructuredAuthErrorFrame = true
      } else {
        res.sawRscError = true
      }
    } else {
      res.sawRscError = true
    }
  } catch {
    res.sawRscError = true
  }
}

function scanFlightBody(rawBody: string | null | undefined, requestOrigin?: string | null): FlightScanResult {
  const res: FlightScanResult = {
    flightRowCount: 0,
    sawAuthRedirect: false,
    sawRscAuthDenial: false,
    sawStructuredAuthErrorFrame: false,
    sawRscError: false,
    sawDataRow: false,
    sawExplicitSuccessRow: false,
    firstDataValue: undefined,
  }
  if (typeof rawBody !== 'string' || rawBody.trim().length === 0) return res
  const bounded = rawBody.length > MAX_FLIGHT_BODY_CHARS ? rawBody.slice(0, MAX_FLIGHT_BODY_CHARS) : rawBody
  const lines = bounded.split('\n').slice(0, MAX_FLIGHT_LINES)

  for (const rawLine of lines) {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
    if (!line.trim()) continue
    const match = FLIGHT_ROW_RE.exec(line)
    if (!match) continue
    res.flightRowCount += 1
    const rowId = match[1]!.toLowerCase()
    const payload = match[2]!
    if (!payload) continue

    if (
      payload.startsWith('I[') || payload.startsWith('HL[') || payload.startsWith('HS[')
      || payload.startsWith('HI[') || payload.startsWith('H[') || payload.startsWith('D{')
      || payload.startsWith('W{') || payload.startsWith('T') || payload.startsWith(':N')
    ) {
      continue
    }

    if (payload === 'E' || payload.startsWith('E{')) {
      scanFlightErrorFrame(payload, res, requestOrigin)
      continue
    }

    const firstCh = payload[0]
    if (firstCh === '{' || firstCh === '[' || firstCh === '"' || firstCh === '-' || (firstCh! >= '0' && firstCh! <= '9') || payload === 'true' || payload === 'false' || payload === 'null') {
      try {
        const parsed = JSON.parse(payload) as unknown
        if (isFlightRootEnvelope(rowId, parsed)) continue
        if (typeof parsed === 'string') {
          if (isExplicitAuthDenialText(parsed)) {
            res.sawRscAuthDenial = true
          } else if (isGenericErrorText(parsed)) {
            res.sawRscError = true
          } else {
            res.sawDataRow = true
            if (res.firstDataValue === undefined) res.firstDataValue = parsed
          }
        } else if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const obj = parsed as Record<string, unknown>
          const rowCls = classifyFlightObjectRow(obj, requestOrigin)
          if (rowCls === 'auth_redirect') {
            res.sawAuthRedirect = true
          } else if (rowCls === 'auth_denial') {
            res.sawRscAuthDenial = true
          } else if (rowCls === 'error') {
            res.sawRscError = true
          } else {
            res.sawDataRow = true
            if (obj.ok === true || obj.success === true) res.sawExplicitSuccessRow = true
            if (res.firstDataValue === undefined) res.firstDataValue = parsed
          }
        } else {
          res.sawDataRow = true
          if (res.firstDataValue === undefined) res.firstDataValue = parsed
        }
      } catch {
        // Ignore unparseable non-error auxiliary Flight framing line.
      }
    }
  }
  return res
}

/**
 * Extract the first non-envelope parsed JSON data value from a clean `text/x-component` Flight
 * response (returns `undefined` if not Flight, or if any error/auth-denial/redirect frame is present).
 */
export function extractNextActionFlightData(
  headers: Readonly<Record<string, string>> | null | undefined,
  body: string | null | undefined,
  requestOrigin?: string | null,
): unknown {
  if (!isFlightMediaType(headers)) return undefined
  const scan = scanFlightBody(body, requestOrigin)
  if (scan.sawAuthRedirect || scan.sawRscAuthDenial || scan.sawRscError) return undefined
  return scan.firstDataValue
}

/** Deterministic canonical serialization of `requestJson` (sorted object keys; returns null on depth/size overflow). */
function canonicalizeNextActionJson(
  node: unknown,
  depth = 0,
  state: { count: number } = { count: 0 },
): string | null {
  if (node === undefined) return ''
  if (node === null || typeof node !== 'object') return JSON.stringify(node)
  if (depth > MAX_CANON_JSON_DEPTH || state.count >= MAX_CANON_JSON_TOKENS) return null
  if (Array.isArray(node)) {
    if (node.length > MAX_CANON_JSON_TOKENS) return null
    const items: string[] = []
    for (const x of node) {
      state.count += 1
      const c = canonicalizeNextActionJson(x, depth + 1, state)
      if (c === null) return null
      items.push(c)
    }
    return `[${items.join(',')}]`
  }
  const keys = Object.keys(node as Record<string, unknown>).sort()
  if (keys.length > MAX_CANON_JSON_TOKENS) return null
  const pairs: string[] = []
  for (const k of keys) {
    state.count += 1
    const v = (node as Record<string, unknown>)[k]
    if (v === undefined) continue
    const c = canonicalizeNextActionJson(v, depth + 1, state)
    if (c === null) return null
    pairs.push(`${JSON.stringify(k)}:${c}`)
  }
  return `{${pairs.join(',')}}`
}

/**
 * True when a control request body is malformed (unparseable JSON or non-array when the terminal
 * probe sent a Flight JSON array), preventing decode-error 500s or broken bodies from spoofing a
 * clean semantic denial.
 */
export function hasMalformedNextActionRequestBody(
  ctrlRequestJson: unknown,
  ctrlRequestBody: string | null | undefined,
  termRequestJson?: unknown,
  termRequestBody?: string | null,
): boolean {
  const parseIfJsonLike = (raw: string | null | undefined): { valid: boolean; parsed?: unknown } => {
    if (typeof raw !== 'string' || raw.trim().length === 0) return { valid: true }
    if (raw.length > MAX_REQ_BODY_CHARS) return { valid: false }
    const trimmed = raw.trim()
    if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
      try {
        return { valid: true, parsed: JSON.parse(trimmed) }
      } catch {
        return { valid: false }
      }
    }
    return { valid: true }
  }
  const ctrlParsed = parseIfJsonLike(ctrlRequestBody)
  if (!ctrlParsed.valid) return true
  const termParsed = parseIfJsonLike(termRequestBody)
  const termVal = termRequestJson !== undefined ? termRequestJson : termParsed.parsed
  const ctrlVal = ctrlRequestJson !== undefined ? ctrlRequestJson : ctrlParsed.parsed
  if (Array.isArray(termVal) && ctrlVal !== undefined && !Array.isArray(ctrlVal)) return true
  return false
}

/**
 * Strict canonical request-body equality between control and terminal Next.js Server Action
 * exchanges (fails closed on malformed JSON, depth/token cap overflow, or body divergence such
 * as `[{"orgId":"org_b"}]` control vs `[{"orgId":"org_a"}]` probe).
 */
export function nextActionRequestBodiesAgree(
  ctrlRequestJson: unknown,
  ctrlRequestBody: string | null | undefined,
  termRequestJson: unknown,
  termRequestBody: string | null | undefined,
): boolean {
  if (hasMalformedNextActionRequestBody(ctrlRequestJson, ctrlRequestBody, termRequestJson, termRequestBody)) {
    return false
  }
  const cJson = canonicalizeNextActionJson(ctrlRequestJson)
  const tJson = canonicalizeNextActionJson(termRequestJson)
  if (cJson === null || tJson === null || cJson !== tJson) return false
  return (ctrlRequestBody ?? '') === (termRequestBody ?? '')
}

function comparableRequestHeadersMap(headers: Readonly<Record<string, string>> | null | undefined): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!lk || IGNORED_DIFF_HEADERS.has(lk)) continue
    const val = lk === 'host' ? v.trim().toLowerCase() : v.trim()
    out.set(lk, out.has(lk) ? `${out.get(lk)}\0${val}` : val)
  }
  return out
}

/**
 * True when control and terminal requests carry an actual wire differential (path normalization
 * or non-hop-by-hop request header difference), preventing identical flaky requests from confirming.
 */
export function hasNextActionRequestDifferential(
  ctrlRawPath: string | null | undefined,
  ctrlHeaders: Readonly<Record<string, string>> | null | undefined,
  termRawPath: string | null | undefined,
  termHeaders: Readonly<Record<string, string>> | null | undefined,
): boolean {
  const cp = (ctrlRawPath ?? '').split('#', 1)[0] ?? ''
  const tp = (termRawPath ?? '').split('#', 1)[0] ?? ''
  if (cp !== tp) return true
  const ch = comparableRequestHeadersMap(ctrlHeaders)
  const th = comparableRequestHeadersMap(termHeaders)
  if (ch.size !== th.size) return true
  for (const [k, v] of ch.entries()) {
    if (th.get(k) !== v) return true
  }
  return false
}

/**
 * Strict, fail-closed Next.js Server Action response classifier.
 */
export function classifyNextActionResponse(input: NextActionResponseInput): NextActionResponseClass {
  const status = typeof input.status === 'number' ? input.status : null
  const reqAction = extractNextActionHeader(input.requestHeaders)
  const hasReqAction = reqAction !== null
  const flightCt = isFlightMediaType(input.headers)
  const actionRedirect = readHeaderCI(input.headers, 'x-action-redirect')
  const hasActionRedirect = actionRedirect.length > 0
  const hasActionNotFound = readHeaderCI(input.headers, 'x-nextjs-action-not-found').length > 0

  if (!hasReqAction && !flightCt && !hasActionRedirect && !hasActionNotFound) {
    return 'not_next_action'
  }
  if (hasActionNotFound) return 'rsc_error'

  if (hasActionRedirect) {
    if (status !== null && REDIRECT_ELIGIBLE_STATUSES.has(status) && isAuthRedirectTarget(actionRedirect, input.requestOrigin)) {
      return 'auth_redirect'
    }
    return 'rsc_error'
  }

  if (flightCt) {
    const scan = scanFlightBody(input.body, input.requestOrigin)
    if (scan.sawAuthRedirect) {
      return status !== null && REDIRECT_ELIGIBLE_STATUSES.has(status) ? 'auth_redirect' : 'rsc_error'
    }
    if (scan.sawRscAuthDenial) {
      if (scan.sawExplicitSuccessRow) return 'rsc_error'
      if (status !== null && AUTH_DENIAL_ELIGIBLE_STATUSES.has(status)) return 'rsc_auth_denial'
      if (status === 500 && hasReqAction && scan.sawStructuredAuthErrorFrame) return 'rsc_auth_denial'
      return 'rsc_error'
    }
    if (scan.sawRscError) return 'rsc_error'
    if (status !== null && status >= 200 && status < 300) {
      return scan.flightRowCount > 0 && scan.sawDataRow ? 'success' : 'rsc_error'
    }
    return 'rsc_error'
  }

  if (hasReqAction && status !== null && status >= 500) return 'rsc_error'
  return 'not_next_action'
}
