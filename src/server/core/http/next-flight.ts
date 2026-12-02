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
}

interface NextActionHeaderState {
  readonly present: boolean
  readonly value: string | null
  readonly invalid: boolean
}

const MAX_FLIGHT_BODY_CHARS = 65_536
const MAX_FLIGHT_LINES = 128
const MAX_REQ_BODY_CHARS = 65_536

const CONTROL_CHAR_RE = /[\r\n\0]/
const FLIGHT_ROW_RE = /^([0-9a-f]{1,8}):(.*)$/i
const ACTION_REDIRECT_MODE_SUFFIX_RE = /;(?:replace|push)\s*$/i
const REDIRECT_ELIGIBLE_STATUSES: ReadonlySet<number> = new Set([200, 301, 302, 303, 307, 308])
const AUTH_DENIAL_ELIGIBLE_STATUSES: ReadonlySet<number> = new Set([200, 201, 202, 203, 204, 206, 401, 403])
const FLIGHT_AUTH_FALLBACK_DIGEST_RE = /^NEXT_HTTP_ERROR_FALLBACK;(?:401|403)(?:;|$)/
const FLIGHT_NOT_FOUND_DIGEST_RE = /^(?:NEXT_NOT_FOUND|NEXT_HTTP_ERROR_FALLBACK;404)(?:;|$)/
const AUTH_LOGIN_SEG_RE =
  /^(?:login|log-in|log_in|signin|sign-in|sign_in|sso|oauth|oauth2|oidc|saml|unauthorized|unauthenticated|forbidden|reauth|reauthenticate|session-expired|authenticate|authentication)$/
const AUTH_SUB_SEG_RE =
  /^(?:login|log-in|log_in|signin|sign-in|sign_in|sso|oauth|oauth2|oidc|saml|authorize|callback|error|session|unauthorized|unauthenticated|forbidden)$/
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

function isAuthRedirectTarget(rawTarget: string | null | undefined): boolean {
  if (typeof rawTarget !== 'string') return false
  const stripped = rawTarget.trim().replace(ACTION_REDIRECT_MODE_SUFFIX_RE, '').trim()
  if (!stripped || CONTROL_CHAR_RE.test(stripped) || stripped.startsWith('//')) return false
  let pathname = ''
  if (stripped.startsWith('/')) {
    pathname = (stripped.split('#', 1)[0] ?? '').split('?', 1)[0] ?? ''
  } else if (/^https?:\/\//i.test(stripped)) {
    try {
      pathname = new URL(stripped).pathname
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
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i]!
    if (AUTH_LOGIN_SEG_RE.test(seg)) return true
    if (seg === 'auth') {
      const next = segs[i + 1]
      if (next === undefined || AUTH_SUB_SEG_RE.test(next)) return true
    }
  }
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

function classifyFlightObjectRow(obj: Record<string, unknown>): 'auth_denial' | 'error' | 'data' {
  const explicitlySucceeded = obj.ok === true || obj.success === true
  const explicitlyFailed =
    obj.ok === false || obj.success === false || obj.authenticated === false || obj.authorized === false
  const hasExplicitAuthFlag =
    obj.unauthorized === true || obj.unauthenticated === true || obj.forbidden === true
  const rawStatus = obj.status ?? obj.statusCode ?? obj.httpStatus
  const isHttpAuthStatus = rawStatus === 401 || rawStatus === 403
  const isHttpErrorStatus = typeof rawStatus === 'number' && rawStatus >= 400 && rawStatus <= 599
  const isAuthStatusText = typeof rawStatus === 'string' && isExplicitAuthDenialText(rawStatus)

  let hasAnyError = explicitlyFailed || hasExplicitAuthFlag || isHttpErrorStatus || isAuthStatusText
  let hasExplicitAuthSignal =
    hasExplicitAuthFlag
    || isHttpAuthStatus
    || isAuthStatusText
    || obj.authenticated === false
    || obj.authorized === false

  if (typeof obj.code === 'string' && EXPLICIT_AUTH_DENIAL_CODE_RE.test(obj.code.trim())) {
    hasAnyError = true
    hasExplicitAuthSignal = true
  }
  if (typeof obj.error === 'string' && obj.error.trim().length > 0) {
    hasAnyError = true
    if (isExplicitAuthDenialText(obj.error)) hasExplicitAuthSignal = true
  } else if (obj.error === true) {
    hasAnyError = true
  } else if (obj.error && typeof obj.error === 'object' && !Array.isArray(obj.error)) {
    hasAnyError = true
    const errObj = obj.error as Record<string, unknown>
    const errStatus = errObj.status ?? errObj.statusCode
    if (
      errStatus === 401
      || errStatus === 403
      || (typeof errObj.code === 'string' && EXPLICIT_AUTH_DENIAL_CODE_RE.test(errObj.code.trim()))
      || isExplicitAuthDenialText(errObj.message)
      || isExplicitAuthDenialText(errObj.error)
    ) {
      hasExplicitAuthSignal = true
    }
  }
  if (Array.isArray(obj.errors) && obj.errors.length > 0) {
    hasAnyError = true
    const allAuth = obj.errors.every(item => {
      if (typeof item === 'string') return isExplicitAuthDenialText(item)
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const eo = item as Record<string, unknown>
        return eo.status === 401 || eo.status === 403 || isExplicitAuthDenialText(eo.message)
          || (typeof eo.code === 'string' && EXPLICIT_AUTH_DENIAL_CODE_RE.test(eo.code.trim()))
      }
      return false
    })
    if (allAuth) hasExplicitAuthSignal = true
  }
  if (explicitlyFailed && (isExplicitAuthDenialText(obj.message) || isExplicitAuthDenialText(obj.reason))) {
    hasExplicitAuthSignal = true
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

function scanFlightBody(rawBody: string | null | undefined): FlightScanResult {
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

    // Flight module/hint/symbol/debug/text chunks: not result or error payloads.
    if (
      payload.startsWith('I[')
      || payload.startsWith('HL[')
      || payload.startsWith('HS[')
      || payload.startsWith('HI[')
      || payload.startsWith('H[')
      || payload.startsWith('D{')
      || payload.startsWith('W{')
      || payload.startsWith('T')
      || payload.startsWith(':N')
    ) {
      continue
    }

    if (payload === 'E' || payload.startsWith('E{')) {
      if (payload === 'E') {
        res.sawRscError = true
        continue
      }
      try {
        const errParsed = JSON.parse(payload.slice(1)) as unknown
        if (errParsed && typeof errParsed === 'object' && !Array.isArray(errParsed)) {
          const eo = errParsed as Record<string, unknown>
          const digest = typeof eo.digest === 'string' ? eo.digest.trim() : ''
          if (digest.startsWith('NEXT_REDIRECT;')) {
            const target = digest.split(';')[2] ?? ''
            if (isAuthRedirectTarget(target)) {
              res.sawAuthRedirect = true
            } else {
              res.sawRscError = true
            }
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
      continue
    }

    const firstCh = payload[0]
    if (firstCh === '{' || firstCh === '[' || firstCh === '"' || firstCh === '-' || (firstCh! >= '0' && firstCh! <= '9') || payload === 'true' || payload === 'false' || payload === 'null') {
      try {
        const parsed = JSON.parse(payload) as unknown
        if (isFlightRootEnvelope(rowId, parsed)) continue
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const obj = parsed as Record<string, unknown>
          const rowCls = classifyFlightObjectRow(obj)
          if (rowCls === 'auth_denial') {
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
): unknown {
  if (!isFlightMediaType(headers)) return undefined
  const scan = scanFlightBody(body)
  if (scan.sawAuthRedirect || scan.sawRscAuthDenial || scan.sawRscError) return undefined
  return scan.firstDataValue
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
 * Strict, fail-closed Next.js Server Action response classifier.
 *
 * Returns:
 *  - `'auth_redirect'`: `x-action-redirect` to an auth/login route on 200/3xx, OR Flight
 *    `E{"digest":"NEXT_REDIRECT;..."}` pointing to an auth/login route.
 *  - `'rsc_auth_denial'`: Flight `text/x-component` carrying an explicit structured auth-denial
 *    payload (`{"error":"Unauthorized"|"Forbidden"|...}`, `status: 401|403`, or
 *    `NEXT_HTTP_ERROR_FALLBACK;401|403`). On HTTP 500, requires `Next-Action` header + explicit
 *    structured auth-denial error frame (generic 500 crashes are NEVER auth denials).
 *  - `'rsc_error'`: Action-not-found, non-auth `x-action-redirect`, generic `E{...}` error frame,
 *    non-auth error row, empty/broken Flight stream, or 5xx on a `Next-Action` request.
 *  - `'success'`: Clean 2xx `text/x-component` Flight response with a data row and zero error /
 *    denial / redirect frames.
 *  - `'not_next_action'`: Generic HTTP response (e.g., `200 text/html` or `200 application/json`
 *    without `text/x-component`, `x-action-redirect`, or `x-nextjs-action-not-found`).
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
    if (status !== null && REDIRECT_ELIGIBLE_STATUSES.has(status) && isAuthRedirectTarget(actionRedirect)) {
      return 'auth_redirect'
    }
    return 'rsc_error'
  }

  if (flightCt) {
    const scan = scanFlightBody(input.body)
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

  // Non-Flight, non-redirect response: generic 200 HTML/JSON is NEVER a Next.js Server Action denial;
  // 5xx on a `Next-Action` request is a crash (`rsc_error`), never an auth denial.
  if (hasReqAction && status !== null && status >= 500) return 'rsc_error'
  return 'not_next_action'
}
