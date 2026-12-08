/**
 * Behavioral session liveness oracle + wire-truth credential precedence (Council 14, Wave 2A).
 *
 * 1. `verifySessionLiveness(probeFn, signature)`: a refreshed browser session is only "refreshed" when
 *    the verify probe PROVES it alive. A redirect to a login route, a 200 login shell, a 401/419/440,
 *    or a GraphQL `UNAUTHENTICATED` envelope is a typed `dead` verdict; MFA / CAPTCHA / lockout
 *    interstitials are a typed `blocked` verdict. Neither may silently downgrade to anonymous.
 * 2. `selectWireTruthCredential(wireCreds, storageCreds)`: per-origin precedence — a wire-observed
 *    bearer-class header (opaque OR JWT) > wire cookies/CSRF > storage tokens, where storage tokens
 *    rank access > unknown > `id_token`. A credential observed for one origin never binds to another.
 */
import { createHash } from 'node:crypto'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import { bindBearerToOrigin } from './persona-cookie-jar.ts'

/** Verify-probe signature calibrated at login (fingerprints from `fingerprintLivenessBody`). */
export interface AuthLivenessSignature {
  verifyMethod: string
  verifyPath: string
  /** Status the live session returned at calibration (`undefined` = uncalibrated); anonymous login-shell fingerprint. */
  expectedStatus?: number
  loginShellFp?: string
  /** Fingerprint of the SPA catch-all document (served for every route, so its 200 proves nothing). */
  spaCatchallFp?: string
}

export type SessionLivenessState =
  | { status: 'alive' }
  | { status: 'dead'; reason: 'redirect_login' | 'login_shell' | 'unauthorized_status' | 'graphql_unauthenticated' | 'revoked' }
  | { status: 'blocked'; reason: 'mfa' | 'captcha' | 'lockout' }
  | { status: 'inconclusive'; reason: 'server_error' | 'unexpected_status' }
type FailedLiveness = Exclude<SessionLivenessState, { status: 'alive' }>

export interface LivenessProbeResult {
  /** Final HTTP status (`undefined` when the transport exposed none). */
  status?: number | undefined
  /** Final URL after redirects / client-side routing; `location` = 3xx target for non-following probes. */
  finalUrl?: string | undefined
  location?: string | undefined
  headers?: Readonly<Record<string, string>> | undefined
  /** Raw response body (JSON / GraphQL envelopes) and rendered DOM (SPA shells render client-side). */
  body?: string | undefined
  renderedBody?: string | undefined
}

export type LivenessProbeFn = (method: string, path: string) => Promise<LivenessProbeResult>

/** Physical bound on probe bytes inspected / fingerprinted. */
export const LIVENESS_MAX_BODY_BYTES = 262_144

const LOGIN_PATH_RE = /\/(?:log[-_]?in|sign[-_]?in|signon|sso|authorize|oauth2?)(?:[/?#.]|$)/i
const MFA_PATH_RE = /\/(?:mfa|2fa|otp|totp|two[-_]?factor|second[-_]?factor|verify[-_]?(?:device|otp|code))(?:[/?#.]|$)/i
const CAPTCHA_PATH_RE = /\/(?:captcha|challenge|cdn-cgi\/challenge-platform)(?:[/?#.]|$)/i
const LOCKOUT_PATH_RE = /\/(?:locked|lockout|account[-_]?locked)(?:[/?#.]|$)/i
const MFA_BODY_RE = /needs_second_factor|mfa_required|totp_required|autocomplete=["']?one-time-code|enter (?:the |your )?(?:6-digit |verification |authentication |one-time |security )code/i
const CAPTCHA_BODY_RE = /verify (?:you are|you're|that you are) (?:a )?human|complete the (?:captcha|security check)|cf-chl-|cf_chl_opt|captcha_required/i
const LOCKOUT_BODY_RE = /account (?:has been |is )?(?:temporarily )?locked|too many (?:failed )?(?:login |sign-in )?attempts|account_locked/i
const REVOKED_RE = /\b(?:token|session|grant)[ _](?:has been |was )?revoked\b|token_revoked|session_revoked/i
const GRAPHQL_UNAUTH_CODE_RE = /^(?:UNAUTHENTICATED|NOT_AUTHENTICATED)$/i
const GRAPHQL_UNAUTH_MESSAGE_RE = /\b(?:unauthenticated|not authenticated|not logged in|must be (?:logged|signed) in|jwt expired|login required)\b/i
const PASSWORD_INPUT_RE = /<input\b[^>]*type\s*=\s*["']?password/gi
const SIGN_IN_TEXT_RE = /\b(?:sign|log)\s?in\b/i
const LOGOUT_TEXT_RE = /\b(?:sign|log)\s?out\b/i
/** Session-expired statuses: 401, 407 proxy auth, 419 (Laravel page expired), 440 (login time-out). */
const DEAD_STATUSES: ReadonlySet<number> = new Set([401, 407, 419, 440])
const PROBE_BASE = 'http://liveness.invalid'

const capBody = (text: string | undefined): string =>
  !text ? '' : text.length > LIVENESS_MAX_BODY_BYTES ? text.substring(0, LIVENESS_MAX_BODY_BYTES) : text
const pathnameOf = (raw: string | undefined, base: string): string | null =>
  raw && URL.canParse(raw, base) ? new URL(raw, base).pathname : null

/** Stable fingerprint of a document: whitespace collapsed, digits and nonce/token-like runs erased. */
export function fingerprintLivenessBody(body: string): string {
  const normalized = capBody(body).replace(/[A-Za-z0-9+/_=-]{24,}/g, '#').replace(/\d+/g, '0').replace(/\s+/g, ' ').trim()
  return createHash('sha256').update(normalized).digest('hex').substring(0, 32)
}

function isGraphqlUnauthenticated(body: string): boolean {
  if (!body.trimStart().startsWith('{')) return false
  let errors: unknown
  try {
    errors = (JSON.parse(body) as { errors?: unknown }).errors
  } catch {
    return false // not a JSON envelope: no GraphQL verdict either way
  }
  return Array.isArray(errors) && errors.some((entry: { extensions?: { code?: unknown }; message?: unknown } | null) =>
    (typeof entry?.extensions?.code === 'string' && GRAPHQL_UNAUTH_CODE_RE.test(entry.extensions.code))
    || (typeof entry?.message === 'string' && GRAPHQL_UNAUTH_MESSAGE_RE.test(entry.message)))
}

/** Exactly one password field, sign-in copy, and no sign-out affordance: an anonymous login form. */
function looksLikeLoginShell(html: string): boolean {
  return (html.match(PASSWORD_INPUT_RE)?.length ?? 0) === 1 && SIGN_IN_TEXT_RE.test(html) && !LOGOUT_TEXT_RE.test(html)
}

/** Pure classification of one verify-probe observation. */
export function classifyLivenessProbe(probe: LivenessProbeResult, signature: AuthLivenessSignature): SessionLivenessState {
  const verifyPathname = pathnameOf(signature.verifyPath, PROBE_BASE) ?? '/'
  const landed = pathnameOf(probe.location, probe.finalUrl ?? PROBE_BASE) ?? pathnameOf(probe.finalUrl, PROBE_BASE)
  const moved = landed !== null && landed !== verifyPathname
  const { status } = probe
  const body = capBody(probe.body)
  const rendered = capBody(probe.renderedBody) || body
  const text = `${body}\n${rendered}`

  if (status === 423) return { status: 'blocked', reason: 'lockout' }
  if (moved && MFA_PATH_RE.test(landed)) return { status: 'blocked', reason: 'mfa' }
  if (moved && CAPTCHA_PATH_RE.test(landed)) return { status: 'blocked', reason: 'captcha' }
  if (moved && LOCKOUT_PATH_RE.test(landed)) return { status: 'blocked', reason: 'lockout' }
  // Challenge copy counts only off the authenticated page (moved, error status, or no sign-out affordance).
  if (moved || (status ?? 200) >= 400 || !LOGOUT_TEXT_RE.test(rendered)) {
    if (CAPTCHA_BODY_RE.test(text)) return { status: 'blocked', reason: 'captcha' }
    if (MFA_BODY_RE.test(text)) return { status: 'blocked', reason: 'mfa' }
    if (LOCKOUT_BODY_RE.test(text)) return { status: 'blocked', reason: 'lockout' }
  }

  const wwwAuth = Object.entries(probe.headers ?? {}).find(([key]) => key.toLowerCase() === 'www-authenticate')?.[1] ?? ''
  if ((status === 401 || status === 403) && (REVOKED_RE.test(wwwAuth) || REVOKED_RE.test(body))) return { status: 'dead', reason: 'revoked' }
  const calibratedOk = signature.expectedStatus !== undefined && signature.expectedStatus < 400
  if (status !== undefined && (DEAD_STATUSES.has(status) || (status === 403 && calibratedOk))) {
    return { status: 'dead', reason: 'unauthorized_status' }
  }
  if (moved && LOGIN_PATH_RE.test(landed)) return { status: 'dead', reason: 'redirect_login' }
  if (body && isGraphqlUnauthenticated(body)) return { status: 'dead', reason: 'graphql_unauthenticated' }

  // A login shell identical to the SPA catch-all cannot discriminate; a login-route verify path never can.
  const shellFp = signature.loginShellFp && signature.loginShellFp !== signature.spaCatchallFp ? signature.loginShellFp : null
  if (rendered && shellFp && fingerprintLivenessBody(rendered) === shellFp) return { status: 'dead', reason: 'login_shell' }
  if (rendered && !LOGIN_PATH_RE.test(verifyPathname) && looksLikeLoginShell(rendered)) return { status: 'dead', reason: 'login_shell' }

  if (status !== undefined && status >= 500) return { status: 'inconclusive', reason: 'server_error' }
  if (status !== undefined && status >= 400 && signature.expectedStatus !== undefined && status !== signature.expectedStatus) {
    return { status: 'inconclusive', reason: 'unexpected_status' }
  }
  return { status: 'alive' }
}

/**
 * Probe the verify endpoint and classify the session. `isRevoked` (vault revocation epoch) is checked
 * before AND after the probe, so a revocation that lands mid-probe still fails closed.
 */
export async function verifySessionLiveness(
  probeFn: LivenessProbeFn,
  signature: AuthLivenessSignature,
  isRevoked?: () => boolean,
): Promise<SessionLivenessState> {
  if (isRevoked?.()) return { status: 'dead', reason: 'revoked' }
  const probe = await probeFn(signature.verifyMethod, signature.verifyPath)
  if (isRevoked?.()) return { status: 'dead', reason: 'revoked' }
  return classifyLivenessProbe(probe, signature)
}

export type SessionLivenessFailureCode = 'SESSION_DEAD' | 'SESSION_BLOCKED' | 'SESSION_INCONCLUSIVE'

/** Typed refusal: a refresh whose liveness probe was not `alive` never reports `refreshed`. */
export class SessionLivenessError extends Error {
  readonly verdict: FailedLiveness
  readonly code: SessionLivenessFailureCode
  constructor(verdict: FailedLiveness) {
    super(`Browser session refresh refused: liveness probe ${verdict.status} (${verdict.reason}).`)
    this.name = 'SessionLivenessError'
    this.verdict = verdict
    this.code = verdict.status === 'dead' ? 'SESSION_DEAD' : verdict.status === 'blocked' ? 'SESSION_BLOCKED' : 'SESSION_INCONCLUSIVE'
  }
}

/** Validate a refresh verify path (relative, `/`-rooted) and bound its length. */
export function normalizeVerifyPath(raw?: string): string {
  const trimmed = (raw ?? '/').trim()
  if (!trimmed) return '/'
  if (!trimmed.startsWith('/') || trimmed.startsWith('//')) throw new Error('verifyPath must be a relative path starting with "/".')
  return trimmed.substring(0, 512)
}

/**
 * Classify an already-settled refresh navigation (no second request) and throw `SessionLivenessError`
 * unless the session is provably alive. Unreadable bodies (redirect hops, detached frames) carry no
 * evidence; URL + status still apply.
 */
export async function assertBrowserSessionLive(params: {
  page: { url(): string; content?(): Promise<string> }
  navResponse: unknown
  verifyPath: string
  isRevoked?: (() => boolean) | undefined
  signature?: Partial<AuthLivenessSignature>
}): Promise<void> {
  const { page } = params
  const response = (params.navResponse && typeof params.navResponse === 'object' ? params.navResponse : {}) as {
    status?(): number
    headers?(): Record<string, string>
    text?(): Promise<string>
  }
  const probeFn: LivenessProbeFn = async () => ({
    status: typeof response.status === 'function' ? response.status() : undefined,
    finalUrl: page.url(),
    headers: typeof response.headers === 'function' ? response.headers() : undefined,
    body: typeof response.text === 'function' ? await response.text().catch(() => undefined) : undefined,
    renderedBody: typeof page.content === 'function' ? await page.content().catch(() => undefined) : undefined,
  })
  const signature: AuthLivenessSignature = { verifyMethod: 'GET', ...params.signature, verifyPath: params.verifyPath }
  const verdict = await verifySessionLiveness(probeFn, signature, params.isRevoked)
  if (verdict.status !== 'alive') throw new SessionLivenessError(verdict)
}

export type StorageTokenKind = 'access' | 'unknown' | 'id'
export interface StorageTokenCandidate { origin: string; keyPath: string; value: string; kind: StorageTokenKind }

export type WireTruthCredential =
  | { origin: string; source: 'wire_bearer'; headers: Record<string, string>; token: string; tokenShape: 'jwt' | 'opaque' }
  | { origin: string; source: 'wire_session'; headers: Record<string, string> }
  | { origin: string; source: 'storage_token'; headers: { Authorization: string }; token: string; kind: StorageTokenKind }

const WIRE_BEARER_HEADER_RE = /^(?:authorization|x-api-key|x-auth-token|x-access-token)$/i
const WIRE_SESSION_HEADER_RE = /^(?:cookie|x-csrf-token|x-xsrf-token)$/i
const JWT_SHAPE_RE = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/
const OPAQUE_TOKEN_RE = /^[A-Za-z0-9._~+/=-]{16,8192}$/
const KIND_RANK: Record<StorageTokenKind, number> = { access: 0, unknown: 1, id: 2 }
const byKindRank = (a: StorageTokenCandidate, b: StorageTokenCandidate) => KIND_RANK[a.kind] - KIND_RANK[b.kind]
/** JSON nesting walked inside one storage value. */
const MAX_STORAGE_SCAN_DEPTH = 3
/** Storage values larger than this are never parsed for tokens. */
const MAX_STORAGE_VALUE_BYTES = 65_536

const isJwtShaped = (value: string): boolean =>
  value.length > 40 && value.length < 8192 && value.startsWith('eyJ') && JWT_SHAPE_RE.test(value)
const bearerTokenOf = (value: string): string | null => /^Bearer\s+(\S+)$/i.exec(value.trim())?.[1] ?? null

function jwtClaims(token: string): Record<string, unknown> | null {
  try {
    const payload = JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as unknown
    return payload && typeof payload === 'object' ? payload as Record<string, unknown> : null
  } catch {
    return null // undecodable payload: classify by storage key only
  }
}

/** Claims (`token_use` / `typ`) beat key names; `scope`/`scp` marks access, `nonce` without scope marks ID. */
export function classifyStorageToken(keyPath: string, value: string): StorageTokenKind {
  const claims = isJwtShaped(value) ? jwtClaims(value) : null
  const use = String(claims?.token_use ?? claims?.typ ?? '').toLowerCase()
  if (use === 'id') return 'id'
  if (use === 'access' || use === 'at+jwt') return 'access'
  const segments = keyPath.split(/[^A-Za-z0-9_-]+/).filter(Boolean)
  const keyIs = (flat: string, camel: RegExp) => segments.some(seg => seg.replace(/[-_]/g, '').toLowerCase() === flat || camel.test(seg))
  if (keyIs('idtoken', /[a-z]IdToken$/)) return 'id'
  if (keyIs('accesstoken', /[a-z]AccessToken$/)) return 'access'
  if (claims && (claims.scope !== undefined || claims.scp !== undefined)) return 'access'
  return claims && claims.nonce !== undefined ? 'id' : 'unknown'
}

/** JWTs under any key, plus opaque values only under an explicit access-token key; best kind first. */
export function collectStorageTokenCandidates(origin: string, entries: Iterable<readonly [string, string]>): StorageTokenCandidate[] {
  const out = new Map<string, StorageTokenCandidate>()
  const push = (keyPath: string, value: string) => {
    const kind = classifyStorageToken(keyPath, value)
    const prior = out.get(value)
    if (!prior || KIND_RANK[kind] < KIND_RANK[prior.kind]) out.set(value, { origin, keyPath, value, kind })
  }
  const visit = (value: unknown, keyPath: string, depth: number): void => {
    if (depth > MAX_STORAGE_SCAN_DEPTH || value === null || value === undefined) return
    if (Array.isArray(value)) return value.forEach((item, index) => visit(item, `${keyPath}[${index}]`, depth + 1))
    if (typeof value === 'object') {
      for (const [key, nested] of Object.entries(value as Record<string, unknown>)) visit(nested, `${keyPath}.${key}`, depth + 1)
      return
    }
    if (typeof value !== 'string') return
    const trimmed = value.trim()
    if (isJwtShaped(trimmed)) return push(keyPath, trimmed)
    if (classifyStorageToken(keyPath, '') === 'access' && OPAQUE_TOKEN_RE.test(trimmed)) return push(keyPath, trimmed)
    if (/^[{["]/.test(trimmed) && trimmed.length <= MAX_STORAGE_VALUE_BYTES) {
      try { visit(JSON.parse(trimmed), keyPath, depth + 1) } catch { /* plain string, not JSON */ }
    }
  }
  for (const [key, value] of entries) {
    if (typeof value === 'string' && value.length <= MAX_STORAGE_VALUE_BYTES) visit(value, key, 0)
  }
  return [...out.values()].sort(byKindRank)
}

/** Storage token candidates of `storageState`, restricted to the given origins. */
export function storageStateTokenCandidates(storageState: PlaywrightStorageState, origins: ReadonlySet<string>): StorageTokenCandidate[] {
  return storageState.origins
    .filter(entry => origins.has(entry.origin))
    .flatMap(entry => collectStorageTokenCandidates(entry.origin, entry.localStorage.map(item => [item.name, item.value] as const)))
}

/** Per-origin precedence: wire bearer-class header > wire cookies/CSRF > best-ranked storage token. */
export function selectWireTruthCredential(
  wireCreds: Readonly<Record<string, Readonly<Record<string, string>>>>,
  storageCreds: readonly StorageTokenCandidate[],
): Map<string, WireTruthCredential> {
  const out = new Map<string, WireTruthCredential>()
  for (const [origin, raw] of Object.entries(wireCreds)) {
    const headers = Object.fromEntries(Object.entries(raw).filter(([, value]) => typeof value === 'string' && value.trim().length > 0))
    const bearer = Object.entries(headers).find(([name]) => WIRE_BEARER_HEADER_RE.test(name))
    if (bearer) {
      const token = bearerTokenOf(bearer[1]) ?? bearer[1].trim()
      out.set(origin, { origin, source: 'wire_bearer', headers, token, tokenShape: isJwtShaped(token) ? 'jwt' : 'opaque' })
    } else if (Object.keys(headers).some(name => WIRE_SESSION_HEADER_RE.test(name))) {
      out.set(origin, { origin, source: 'wire_session', headers })
    }
  }
  for (const { origin, value: token, kind } of [...storageCreds].sort(byKindRank)) {
    if (!out.has(origin)) out.set(origin, { origin, source: 'storage_token', headers: { Authorization: `Bearer ${token}` }, token, kind })
  }
  return out
}

/**
 * Refresh-time storage fallback for `targetOrigin`: `null` whenever a wire-observed bearer (fresh, or a
 * prior one that did not originate from storage) exists, so storage — least of all an `id_token` —
 * never overwrites wire truth. A prior bearer copied from storage is refreshed from fresh storage.
 */
export function wireTruthStorageBearer(params: {
  targetOrigin: string
  priorHeaders?: Readonly<Record<string, string>> | undefined
  freshHeaders: Readonly<Record<string, string>>
  priorStorage: PlaywrightStorageState
  freshStorage: PlaywrightStorageState
  origins: ReadonlySet<string>
}): string | null {
  const priorStorageTokens = new Set(storageStateTokenCandidates(params.priorStorage, params.origins).map(c => c.value))
  const priorBearer = Object.entries(params.priorHeaders ?? {}).find(([name]) => name.toLowerCase() === 'authorization')
  const priorFromStorage = Boolean(priorBearer && priorStorageTokens.has(bearerTokenOf(priorBearer[1]) ?? ''))
  const wire: Record<string, string> = priorFromStorage
    ? Object.fromEntries(Object.entries(params.freshHeaders).filter(([name]) => WIRE_BEARER_HEADER_RE.test(name)))
    : { ...params.priorHeaders, ...params.freshHeaders }
  const storage = storageStateTokenCandidates(params.freshStorage, new Set([params.targetOrigin]))
  const pick = selectWireTruthCredential({ [params.targetOrigin]: wire }, storage).get(params.targetOrigin)
  return pick?.source === 'storage_token' ? pick.token : null
}

/**
 * Login-time: record a wire `Authorization: Bearer` (opaque or JWT) per in-scope origin. Returns the
 * token (any origin) so callers can still scrub it; out-of-scope origins never contribute a credential.
 */
export function observeWireBearer(
  sink: Map<string, Record<string, string>>,
  reqUrl: string,
  headers: Record<string, string> | undefined,
  inScope: (origin: string) => boolean,
): string | null {
  const token = bearerTokenOf(headers?.authorization ?? headers?.Authorization ?? '')
  if (!token || !OPAQUE_TOKEN_RE.test(token)) return null
  const origin = URL.canParse(reqUrl) ? new URL(reqUrl).origin : null
  if (origin && inScope(origin)) sink.set(origin, { ...sink.get(origin), Authorization: `Bearer ${token}` })
  return token
}

/** Dump `localStorage` + `sessionStorage` of the current page as storage token candidates. */
export async function harvestStorageTokenCandidates(page: {
  url(): string
  evaluate<T>(fn: () => T | Promise<T>): Promise<T>
}): Promise<StorageTokenCandidate[]> {
  const pageUrl = page.url()
  if (!URL.canParse(pageUrl)) return [] // no page origin: storage tokens cannot be bound to any origin
  const entries = await page.evaluate(() => {
    const dump: Array<[string, string]> = []
    for (const read of [() => window.localStorage, () => window.sessionStorage]) {
      let store: Storage
      try { store = read() } catch { continue }
      for (let i = 0; i < store.length; i += 1) {
        const key = store.key(i)
        const value = key ? store.getItem(key) : null
        if (key && value && value.length <= 65_536) dump.push([key, value])
      }
    }
    return dump
  }).catch(() => [] as Array<[string, string]>) // storage blocked on opaque origins: cookie-only login stays valid
  return Array.isArray(entries) ? collectStorageTokenCandidates(new URL(pageUrl).origin, entries) : []
}

/**
 * Per-origin login bearers: each origin keeps its own wire-truth credential. `primary` (bearer-only
 * sessions) prefers the target origin's pick, then any wire bearer, then any storage token.
 */
export function selectLoginWireTruthBearers(
  targetOrigin: string,
  wireByOrigin: ReadonlyMap<string, Record<string, string>>,
  storage: readonly StorageTokenCandidate[],
): { primary: string | null; byOrigin: Map<string, string>; storageTokens: string[] } {
  const picks = [...selectWireTruthCredential(Object.fromEntries(wireByOrigin), storage).values()]
  const tokenPicks = picks.flatMap(pick => (pick.source === 'wire_session' ? [] : [pick]))
  const byOrigin = new Map(tokenPicks.map(pick => [pick.origin, pick.token] as const))
  const fallback = tokenPicks.find(pick => pick.source === 'wire_bearer') ?? tokenPicks[0]
  return { primary: byOrigin.get(targetOrigin) ?? fallback?.token ?? null, byOrigin, storageTokens: storage.map(c => c.value) }
}

/** Bind each origin's own login bearer to that origin's header bucket (never cross-origin). */
export function bindWireTruthBearers(
  headersByOrigin: Map<string, Record<string, string>>,
  byOrigin: ReadonlyMap<string, string>,
  inScope: (origin: string) => boolean,
): Map<string, Record<string, string>> {
  for (const [origin, token] of byOrigin) if (inScope(origin)) bindBearerToOrigin(headersByOrigin, origin, token)
  return headersByOrigin
}
