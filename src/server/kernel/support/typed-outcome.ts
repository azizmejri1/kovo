/**
 * C8-S1 (R3-05) — pure `TypedOutcome` ADT: the ONE authoritative fold from a raw recorded exchange to a typed
 * response outcome. Kernel oracles / receipts / floor recipes reason over outcome kinds through the predicates
 * below instead of raw HTTP status integers, ad-hoc status sets, or prose-regex reason heuristics.
 *
 *   ok{substantive} | unauthenticated | forbidden | not_found{gone} | refused{conflict|precondition|validation}
 *   | throttled | redirect{auth_sink|canonical|other} | error | ambiguous{informational|client|unknown}
 *
 * Trust boundary: {@link foldOutcome} ALWAYS re-folds from the raw wire fields of the exchange (status, response
 * headers/body/json and, for envelope decoding, the recorded request). It never reads a caller-supplied outcome tag
 * (e.g. a `FactExchange.semanticOutcome` or a decoded response handed in by the caller) — such fields are ignored.
 *
 * Every variant carries the raw wire `status` and a `source`: `wire` (status/headers alone decided the kind) or
 * `envelope` (a `2xx` whose protocol envelope — GraphQL `errors[]`, tRPC/JSON-RPC errors, REST error envelopes,
 * Server-Action auth denials — contradicts the wire status). Envelope refinement applies to `2xx` only, so wire
 * non-2xx kinds are never re-labelled.
 *
 * Defensive QA framing: outcomes are triage labels for control vs. variant differentials, never verdicts.
 * Pure, synchronous, zero I/O, zero clocks/randomness, zero module-level mutable state.
 */
import { decodeProtocolResponse, type DecodedRequest, type ProtocolRequestInput } from '../../protocol/operation-ir.ts'

export type RefusalKind = 'conflict' | 'precondition' | 'validation'
export type RedirectKind = 'auth_sink' | 'canonical' | 'other'
export type AmbiguousBand = 'informational' | 'client' | 'unknown'
export type OutcomeSource = 'wire' | 'envelope'

interface OutcomeBase {
  /** Integer wire status (`null` when absent / non-finite / fractional). Informational only — classify through the predicates. */
  readonly status: number | null
  readonly source: OutcomeSource
}

export type TypedOutcome =
  | (OutcomeBase & { readonly kind: 'ok'; readonly substantive: boolean })
  | (OutcomeBase & { readonly kind: 'unauthenticated' })
  | (OutcomeBase & { readonly kind: 'forbidden' })
  | (OutcomeBase & { readonly kind: 'not_found'; readonly gone: boolean })
  /** `wellFormed`: the request parsed but was refused on semantics/state (409/412/422), vs. a malformed request (400). */
  | (OutcomeBase & { readonly kind: 'refused'; readonly refusal: RefusalKind; readonly wellFormed: boolean })
  | (OutcomeBase & { readonly kind: 'throttled' })
  | (OutcomeBase & { readonly kind: 'redirect'; readonly redirect: RedirectKind })
  | (OutcomeBase & { readonly kind: 'error' })
  | (OutcomeBase & { readonly kind: 'ambiguous'; readonly band: AmbiguousBand })

export type TypedOutcomeKind = TypedOutcome['kind']

/**
 * Raw recorded exchange fields the fold reads. Structurally satisfied by a fact-graph `FactExchange`; extra fields
 * (including any pre-computed outcome tag) are ignored. Envelope decoding requires the recorded request `method`.
 */
export interface OutcomeExchange {
  readonly status: number | null | undefined
  readonly origin?: string | null
  readonly method?: string | null
  readonly pathAndQuery?: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly requestBody?: string | null
  readonly requestJson?: unknown
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly responseBody?: string | null
  readonly responseJson?: unknown
}

export interface FoldContext {
  /** `false` folds the wire status/headers only (no protocol-envelope refinement of `2xx`). Default `true`. */
  readonly envelope?: boolean
  /** Pre-decoded REQUEST (operation identity only — never an outcome) to skip re-decoding the request plane. */
  readonly decodedRequest?: DecodedRequest
}

const WIRE_ONLY: FoldContext = Object.freeze({ envelope: false })

/** Exact wire classes; every other status is banded by its hundreds digit. Status literals live ONLY in this module. */
type WireEntry =
  | { readonly kind: 'unauthenticated' } | { readonly kind: 'forbidden' } | { readonly kind: 'throttled' }
  | { readonly kind: 'not_found'; readonly gone: boolean }
  | { readonly kind: 'refused'; readonly refusal: RefusalKind; readonly wellFormed: boolean }
const WIRE_EXACT: ReadonlyMap<number, WireEntry> = new Map<number, WireEntry>([
  [400, { kind: 'refused', refusal: 'validation', wellFormed: false }],
  [401, { kind: 'unauthenticated' }],
  [403, { kind: 'forbidden' }],
  [404, { kind: 'not_found', gone: false }],
  [409, { kind: 'refused', refusal: 'conflict', wellFormed: true }],
  [410, { kind: 'not_found', gone: true }],
  [412, { kind: 'refused', refusal: 'precondition', wellFormed: true }],
  [422, { kind: 'refused', refusal: 'validation', wellFormed: true }],
  [429, { kind: 'throttled' }],
])

/**
 * Structured denial-reason tokens that mean "the caller is not authenticated" (vs. authenticated-but-forbidden).
 * Reasons are codec-produced codes (`UNAUTHENTICATED`, `http_401`, `status_401`, `auth_redirect`, ...); matching is
 * exact over `[A-Z0-9]` tokens — a unigram, an adjacent bigram, or a trailing `401` status token — never prose.
 */
const UNAUTH_TOKENS: ReadonlySet<string> = new Set(['UNAUTHENTICATED', 'UNAUTHORIZED', 'UNAUTHORISED', 'LOGIN'])
const UNAUTH_BIGRAMS: ReadonlySet<string> = new Set(['AUTH REQUIRED', 'AUTH REDIRECT'])
const UNAUTH_STATUS_TOKEN = '401'
const REASON_TOKEN_SPLIT_RE = /[^A-Z0-9]+/
const MAX_REASON_CHARS = 256
const REDIRECT_BASE = 'http://kernel.invalid'

/** True when a codec denial reason names an unauthenticated (rather than forbidden) denial. */
export function isUnauthenticatedDenialReason(reason: string | null | undefined): boolean {
  if (typeof reason !== 'string' || reason.length === 0) return false
  const tokens = reason.slice(0, MAX_REASON_CHARS).toUpperCase().split(REASON_TOKEN_SPLIT_RE).filter(t => t.length > 0)
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i]!
    if (UNAUTH_TOKENS.has(t)) return true
    if (i > 0 && (t === UNAUTH_STATUS_TOKEN || UNAUTH_BIGRAMS.has(`${tokens[i - 1]} ${t}`))) return true
  }
  return false
}

/** Only an integer status is an HTTP status; absent / non-finite / fractional values fold fail-closed to `ambiguous`. */
const wireStatus = (status: number | null | undefined): number | null => (typeof status === 'number' && Number.isInteger(status) ? status : null)

function headerValue(headers: Readonly<Record<string, string>> | null | undefined, name: string): string {
  if (!headers) return ''
  for (const [k, v] of Object.entries(headers)) if (k.trim().toLowerCase() === name && typeof v === 'string') return v.trim()
  return ''
}

const normRedirectPath = (p: string): string => { const t = p.toLowerCase().replace(/\/+$/, ''); return t.length > 0 ? t : '/' }

/**
 * Classify a `3xx` by its `Location`: a login/SSO sink (decided by the ONE protocol-codec auth-redirect classifier,
 * never a second wordlist), a canonicalization of the same path, or anything else.
 */
function classifyRedirect(status: number, headers: Readonly<Record<string, string>> | null | undefined, requestPath: string | null): RedirectKind {
  const location = headerValue(headers, 'location')
  if (!location) return 'other'
  if (decodeProtocolResponse({ method: 'GET', path: '/' }, { status, headers: { location } }).outcome === 'denied') return 'auth_sink'
  let target: URL
  try { target = new URL(location, REDIRECT_BASE) } catch { return 'other' }
  if (requestPath === null) return 'other'
  let source: URL
  try { source = new URL(requestPath, REDIRECT_BASE) } catch { return 'other' }
  return normRedirectPath(target.pathname) === normRedirectPath(source.pathname) ? 'canonical' : 'other'
}

function foldWire(status: number | null, ex: OutcomeExchange): TypedOutcome {
  if (status === null) return { kind: 'ambiguous', band: 'unknown', status, source: 'wire' }
  const exact = WIRE_EXACT.get(status)
  if (exact) return { ...exact, status, source: 'wire' }
  const band = Math.floor(status / 100)
  if (band === 2) return { kind: 'ok', substantive: false, status, source: 'wire' }
  if (band === 3) {
    const redirect = classifyRedirect(status, ex.responseHeaders, typeof ex.pathAndQuery === 'string' ? ex.pathAndQuery : null)
    return { kind: 'redirect', redirect, status, source: 'wire' }
  }
  if (band === 5) return { kind: 'error', status, source: 'wire' }
  return { kind: 'ambiguous', band: band === 4 ? 'client' : band === 1 ? 'informational' : 'unknown', status, source: 'wire' }
}

function toRequestInput(ex: OutcomeExchange): ProtocolRequestInput {
  return {
    ...(typeof ex.origin === 'string' ? { origin: ex.origin } : {}),
    method: ex.method ?? 'GET',
    path: typeof ex.pathAndQuery === 'string' && ex.pathAndQuery.length > 0 ? ex.pathAndQuery : '/',
    ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
    body: ex.requestJson !== undefined ? ex.requestJson : (ex.requestBody ?? undefined),
  }
}

/**
 * Fold one raw recorded exchange into its {@link TypedOutcome}. Non-2xx statuses fold from the wire (plus the
 * `Location` header for `3xx`); a `2xx` with a recorded request is refined by re-decoding the protocol envelope
 * from the raw response body/json. Pure and total: never throws, never trusts a caller-supplied outcome.
 */
export function foldOutcome(ex: OutcomeExchange, ctx: FoldContext = {}): TypedOutcome {
  const status = wireStatus(ex.status)
  const wire = foldWire(status, ex)
  if (wire.kind !== 'ok' || ctx.envelope === false || (typeof ex.method !== 'string' && !ctx.decodedRequest)) return wire
  const decoded = decodeProtocolResponse(ctx.decodedRequest ?? toRequestInput(ex), {
    status: status!, ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}), json: ex.responseJson,
  })
  switch (decoded.outcome) {
    case 'ok': return { kind: 'ok', substantive: decoded.hasSubstantiveData, status, source: 'wire' }
    case 'denied':
      return { kind: isUnauthenticatedDenialReason(decoded.denialReason) ? 'unauthenticated' : 'forbidden', status, source: 'envelope' }
    case 'not_found': return { kind: 'not_found', gone: false, status, source: 'envelope' }
    case 'invalid': return { kind: 'refused', refusal: 'validation', wellFormed: false, status, source: 'envelope' }
    default: return { kind: 'error', status, source: 'envelope' }
  }
}

/** Raw recorded step of a host / receipt transcript entry (structural: `{ origin, step: ImpactStep }`). */
export interface OutcomeTranscriptEntry {
  readonly origin?: string | null
  readonly step: {
    readonly status: number | null; readonly method: string; readonly pathAndQuery?: string; readonly route?: string
    readonly requestHeaders?: Readonly<Record<string, string>> | null; readonly requestJson?: unknown; readonly requestBody?: string
    readonly responseHeaders?: Readonly<Record<string, string>> | null; readonly body?: string; readonly json?: unknown
  }
}

/** Re-fold a transcript entry's RAW wire fields (only the request decode may be reused via `decodedRequest`). */
export function foldTranscriptEntryOutcome(e: OutcomeTranscriptEntry, decodedRequest?: DecodedRequest): TypedOutcome {
  const st = e.step
  return foldOutcome({
    status: st.status, origin: e.origin, method: st.method, pathAndQuery: st.pathAndQuery ?? st.route ?? '/', requestHeaders: st.requestHeaders,
    requestJson: st.requestJson, requestBody: st.requestBody, responseHeaders: st.responseHeaders,
    responseBody: typeof st.body === 'string' ? st.body : undefined, responseJson: st.json,
  }, decodedRequest ? { decodedRequest } : {})
}

/** Wire-only fold of a bare status (no headers, no envelope) — for status-only kernel call sites. */
export const foldStatus = (status: number | null | undefined): TypedOutcome => foldOutcome({ status }, WIRE_ONLY)

// ---- Outcome predicates (the kernel's only status vocabulary) -------------------------------------------------------

/** Succeeding exchange (`2xx` on the wire, not contradicted by its envelope when envelope-folded). */
export const outcomeIsOk = (o: TypedOutcome): boolean => o.kind === 'ok'
/** Authentication / authorization denial (401 / 403, or a typed `2xx` envelope denial). */
export const outcomeIsAuthDenial = (o: TypedOutcome): boolean => o.kind === 'unauthenticated' || o.kind === 'forbidden'
/** Not found, including `410 Gone`. */
export const outcomeIsNotFound = (o: TypedOutcome): boolean => o.kind === 'not_found'
/** Denied-control outcome: auth denial or a non-`gone` not-found (401 / 403 / 404). */
export const outcomeIsDeniedOrNotFound = (o: TypedOutcome): boolean => outcomeIsAuthDenial(o) || (o.kind === 'not_found' && !o.gone)
/** Redirect of any kind (login bounce, canonicalization, other). */
export const outcomeIsRedirect = (o: TypedOutcome): boolean => o.kind === 'redirect'
/** Any client-side rejection (the whole `4xx` band, typed or not). */
export const outcomeIsClientRejection = (o: TypedOutcome): boolean =>
  o.kind === 'unauthenticated' || o.kind === 'forbidden' || o.kind === 'not_found' || o.kind === 'refused' || o.kind === 'throttled'
  || (o.kind === 'ambiguous' && o.band === 'client')
/**
 * Business-logic refusal control (single-use / limit enforcement): forbidden, conflict, well-formed validation
 * refusal, or throttling — never an anonymous 401, a not-found, a malformed-request 400, or a precondition miss.
 */
export const outcomeIsRefusalControl = (o: TypedOutcome): boolean =>
  o.kind === 'forbidden' || o.kind === 'throttled' || (o.kind === 'refused' && (o.refusal === 'conflict' || (o.refusal === 'validation' && o.wellFormed)))
/** Malformed-request refusal (400): only a refusal control when the request body is identical to the transition. */
export const outcomeIsMalformedRefusal = (o: TypedOutcome): boolean => o.kind === 'refused' && o.refusal === 'validation' && !o.wellFormed
/** Ablation-control denial: denied control or a well-formed state refusal (conflict / precondition / validation). */
export const outcomeIsAblationDenial = (o: TypedOutcome): boolean =>
  outcomeIsDeniedOrNotFound(o) || (o.kind === 'refused' && o.wellFormed)

/**
 * HTTP-status equivalent of a typed outcome for status-keyed consumers (hints, negative cache, control views):
 * an envelope-refined `2xx` reads as 401 / 403 / 404 / 400 / 500; every wire outcome returns its wire status.
 */
export function outcomeHttpStatus(o: TypedOutcome): number | null {
  if (o.source !== 'envelope') return o.status
  switch (o.kind) {
    case 'unauthenticated': return 401
    case 'forbidden': return 403
    case 'not_found': return 404
    case 'refused': return 400
    case 'error': return 500
    default: return o.status
  }
}
