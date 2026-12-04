/**
 * C8-S2: Typed session-expiry classification + typed re-auth outcomes (helpers for `persona-auth.ts`).
 *
 * Session expiry is classified semantically, not from raw HTTP status alone. Beyond persona-auth's 401 / Clerk
 * `signed-out` / 3xx login redirect / session-expired 403 branches, this module adds:
 *   - GraphQL / tRPC `200` envelopes whose typed error code decodes (via the protocol operation IR) as an
 *     UNAUTHENTICATED-class denial with no substantive data — a FORBIDDEN envelope is RBAC, never expiry;
 *   - SPA soft-200 login shells: a `2xx` HTML document whose normalized fingerprint matches the caller-calibrated
 *     login shell, or (structurally) a login form answering a data request (API path / non-GET / JSON Accept).
 *
 * Re-auth attempts return a typed {@link ReauthOutcome} so a refresh failure is never erased into a bare `false`.
 */
import { createHash } from 'node:crypto'
import { decodeProtocolResponse, semanticHttpStatus, type DecodedResponse, type ProtocolRequestInput, type ProtocolResponseView } from '../../protocol/operation-ir.ts'
import { decodeGraphqlResponse } from '../../protocol/codecs/graphql.ts'
import { decodeTrpcResponse } from '../../protocol/codecs/trpc.ts'
import { isRecord, parseJsonLoose } from '../../protocol/codecs/rest.ts'

export interface SessionExpiryRequestContext {
  method?: string
  pathAndQuery: string
  headers?: Record<string, string>
  body?: unknown
}

export interface SessionExpiryResponseInput {
  status: number
  headers?: Record<string, string | string[] | undefined>
  body?: string
  requestOrigin?: string
  loginUrl?: string | null
  /** Request that produced the response; enables exact protocol decoding and structural SPA login-shell detection. */
  request?: SessionExpiryRequestContext | null
  /** Calibrated {@link fingerprintLoginShell} of the target's unauthenticated login shell document. */
  loginShellFingerprint?: string | null
}

export type SessionExpiryReason =
  | 'http_401'
  | 'http_403_session_expired'
  | 'login_redirect'
  | 'clerk_signed_out'
  | 'protocol_unauthenticated'
  | 'spa_login_shell'

export interface SessionExpirySignal {
  expired: boolean
  reason: SessionExpiryReason | null
  redirectTarget?: string
}

/** Typed result of one re-auth attempt; callers branch on `kind`, never on a swallowed boolean. */
export type ReauthOutcome =
  | { readonly kind: 'refreshed' }
  | { readonly kind: 'already_fresh' }
  | { readonly kind: 'skipped'; readonly reason: 'aborted' | 'kill_switch' | 'no_handler' | 'paced' | 'circuit_open' | 'logged_out' }
  | { readonly kind: 'failed'; readonly reason: 'refresh_failed' | 'handler_threw' | 'kill_switch_tripped'; readonly errorClass?: string }

/** True only when the caller may retry with a fresh credential. */
export function reauthSucceeded(outcome: ReauthOutcome): boolean {
  return outcome.kind === 'refreshed' || outcome.kind === 'already_fresh'
}

/** Map a session-pool refresh outcome onto the typed {@link ReauthOutcome} (`unknown` entry = no refresh handler). */
export function poolRefreshToReauthOutcome(outcome: 'refreshed' | 'already-fresh' | 'paced' | 'circuit-open' | 'failed' | 'logged-out' | 'unknown'): ReauthOutcome {
  switch (outcome) {
    case 'refreshed': return { kind: 'refreshed' }
    case 'already-fresh': return { kind: 'already_fresh' }
    case 'paced': return { kind: 'skipped', reason: 'paced' }
    case 'circuit-open': return { kind: 'skipped', reason: 'circuit_open' }
    case 'logged-out': return { kind: 'skipped', reason: 'logged_out' }
    case 'unknown': return { kind: 'skipped', reason: 'no_handler' }
    default: return { kind: 'failed', reason: 'refresh_failed' }
  }
}

/** Secret-free error class label (constructor name / typed `code`), never the message. */
export function reauthErrorClass(err: unknown): string {
  if (err && typeof err === 'object') {
    const code = (err as { code?: unknown }).code
    if (typeof code === 'string' && /^[A-Z0-9_]{2,64}$/.test(code)) return code
    const name = (err as { name?: unknown }).name
    if (typeof name === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(name)) return name
  }
  return 'unknown'
}

const HTML_DOC_RE = /^\s*(?:<!doctype\s+html|<html[\s>])/i
const PASSWORD_INPUT_RE = /<input\b[^>]*\btype\s*=\s*["']?password\b/i
const DATA_REQUEST_PATH_RE = /(?:^|\/)(?:api|graphql|trpc|rpc|v\d+)(?:\/|$|\?)/i
const MAX_SHELL_SAMPLE = 262_144

function flatHeaders(headers: Record<string, string | string[] | undefined> | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers ?? {})) {
    const first = typeof v === 'string' ? v : Array.isArray(v) && typeof v[0] === 'string' ? v[0] : null
    if (first !== null) out[k.toLowerCase()] = first
  }
  return out
}

/**
 * Stable fingerprint of an HTML document for SPA login-shell calibration: per-response nonces, CSRF/hidden
 * values, inline script bodies, and whitespace are normalized away. `null` for non-HTML bodies.
 */
export function fingerprintLoginShell(html: string | null | undefined): string | null {
  if (typeof html !== 'string' || !HTML_DOC_RE.test(html)) return null
  const normalized = html.slice(0, MAX_SHELL_SAMPLE).toLowerCase()
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, '<script>')
    .replace(/\s(?:nonce|integrity|value|content|data-[a-z0-9-]+)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/g, '')
    .replace(/\s+/g, ' ')
    .trim()
  return createHash('sha256').update(normalized).digest('hex').slice(0, 32)
}

function pathOf(pathAndQuery: string, base: string | undefined): string {
  try { return new URL(pathAndQuery, base ?? 'http://kovo.invalid').pathname.replace(/\/+$/, '') || '/' } catch { return pathAndQuery.split(/[?#]/)[0] ?? pathAndQuery }
}

function isLoginPageRequest(input: SessionExpiryResponseInput, isLoginPath: (pathAndQuery: string) => boolean): boolean {
  const req = input.request
  if (!req) return false
  const reqPath = pathOf(req.pathAndQuery, input.requestOrigin)
  if (input.loginUrl && reqPath === pathOf(input.loginUrl, undefined)) return true
  return isLoginPath(`${reqPath}/`)
}

function isDataRequest(req: SessionExpiryRequestContext): boolean {
  const method = (req.method ?? 'GET').toUpperCase()
  if (method !== 'GET' && method !== 'HEAD') return true
  const accept = Object.entries(req.headers ?? {}).find(([k]) => k.toLowerCase() === 'accept')?.[1] ?? ''
  if (/json/i.test(accept) && !/html/i.test(accept)) return true
  return DATA_REQUEST_PATH_RE.test(req.pathAndQuery)
}

/** A `2xx` HTML login shell served where an authenticated document/data response was expected. */
function isSpaLoginShell(input: SessionExpiryResponseInput, isLoginPath: (pathAndQuery: string) => boolean): boolean {
  const body = input.body ?? ''
  if (!HTML_DOC_RE.test(body) || isLoginPageRequest(input, isLoginPath)) return false
  if (input.loginShellFingerprint && fingerprintLoginShell(body) === input.loginShellFingerprint) return true
  return Boolean(input.request && isDataRequest(input.request) && PASSWORD_INPUT_RE.test(body.slice(0, MAX_SHELL_SAMPLE)))
}

/** Decode a `2xx` protocol envelope: exact via the request when known, else by the GraphQL / tRPC envelope shape. */
function decodeEnvelope(input: SessionExpiryResponseInput): Pick<DecodedResponse, 'outcome' | 'denialReason' | 'hasSubstantiveData'> | null {
  const headers = flatHeaders(input.headers)
  if (input.request) {
    const req: ProtocolRequestInput = { method: input.request.method ?? 'GET', path: input.request.pathAndQuery, ...(input.request.headers ? { headers: input.request.headers } : {}), ...(input.request.body !== undefined ? { body: input.request.body } : {}) }
    const decoded = decodeProtocolResponse(req, { status: input.status, headers, ...(input.body !== undefined ? { body: input.body } : {}) })
    return decoded.transport === 'rest' ? null : decoded
  }
  const json = parseJsonLoose(input.body)
  const items = Array.isArray(json) ? json : [json]
  if (!items.length || !items.every(isRecord)) return null
  const view: ProtocolResponseView = { status: input.status, headers, ...(input.body !== undefined ? { bodyText: input.body } : {}), json }
  if (items.every(it => Array.isArray(it.errors) && it.errors.length > 0)) return decodeGraphqlResponse(view)
  if (items.every(it => isRecord(it.error))) return decodeTrpcResponse(view, Array.isArray(json))
  return null
}

function isProtocolUnauthenticated(input: SessionExpiryResponseInput): boolean {
  const decoded = decodeEnvelope(input)
  return Boolean(decoded && decoded.outcome === 'denied' && !decoded.hasSubstantiveData && semanticHttpStatus(input.status, decoded) === 401)
}

/**
 * `2xx` session-expiry branch of `detectSessionExpiry` (persona-auth owns the status / redirect / 403 branches):
 * a GraphQL/tRPC UNAUTHENTICATED envelope, or a calibrated / structural SPA soft-200 login shell. `isLoginPath`
 * is persona-auth's login-path recognizer (a request FOR the login page is never expiry).
 */
export function detectSoft200SessionExpiry(input: SessionExpiryResponseInput, isLoginPath: (pathAndQuery: string) => boolean): SessionExpirySignal | null {
  if (input.status < 200 || input.status >= 300) return null
  if (isProtocolUnauthenticated(input)) return { expired: true, reason: 'protocol_unauthenticated' }
  if (isSpaLoginShell(input, isLoginPath)) return { expired: true, reason: 'spa_login_shell' }
  return null
}
