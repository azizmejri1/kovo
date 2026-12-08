/**
 * Shared request-broker types, constants, error classes, and pure helpers (route scope, exchange secret
 * matching, wire credential provenance).
 *
 * Split out of `broker.ts` (behavior-preserving); `broker.ts` re-exports every public symbol here.
 */
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import type { HttpMethod, PreparedObservation } from '../../../domain.ts'
import type { CsrfBind } from '../../../replay-spec.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import {
  isSafeMetadataPath,
  type NamedSecret,
  scanSecretHeaders,
  scanSecrets,
  type SecretMatch,
  sha256Prefix,
} from '../../redact.ts'
import {
  RUN_SAFETY_BUDGET_DEFAULTS,
  RUN_SAFETY_BUDGET_HARD_CEILINGS,
} from '../../run-safety-budgets.ts'
import {
  type AggregateBucketKind,
  TARGET_LOAD_POLICY_DEFAULTS,
  type TargetClass,
  type TargetLoadStatusClass,
} from '../../target-load-policy.ts'
import type { ScopeHook } from '../../core/scope/policy.ts'
import type { AdmissionDecision, BrokerAuthMutation } from './request-admission.ts'
import type { OriginBudgetEventKind } from './origin-budget-breaker.ts'
import type { BrokerRejection } from '../../core/fx/index.ts'

export interface PublicObservation extends PreparedObservation {
  origin: string
  finalOrigin: string
  source: 'public response' | 'fixture response' | 'supplied observation'
}

export interface TlsMetadata {
  protocol: string | null
  cipher: string | null
  authorized: boolean
  authorizationError: string | null
  subject: Record<string, string>
  issuer: Record<string, string>
  sans: string[]
  validFrom: string | null
  validTo: string | null
  fingerprint256: string | null
  serialNumber: string | null
  daysUntilExpiry: number | null
  expired: boolean
  hostnameMatchesSan: boolean
  weakProtocol: boolean
}

export interface SetCookieSummary {
  name: string
  secure: boolean
  httpOnly: boolean
  sameSite: string | null
}

/**
 * One multipart/form-data part. Exactly one payload field is required:
 *   - `content`       — UTF-8 text (unchanged legacy shape),
 *   - `contentBase64` — standard base64 of raw binary bytes (serialized as raw `Buffer` bytes on the wire,
 *                       never UTF-8 mangled; validated strictly before any byte leaves the process).
 */
export interface BrokerMultipartPart {
  name: string
  filename?: string
  contentType: string
  content?: string
  contentBase64?: string
}

export interface BrokerHttpRequest {
  origin: string
  method: HttpMethod
  pathAndQuery: string
  headers?: Record<string, string>
  body?: string
  multipartParts?: BrokerMultipartPart[]
  persona?: string
  personaHandle?: string
  personaHeaders?: Record<string, string>
  session?: string
  sessionGroupRole?: 'setup' | 'control' | 'probe' | 'cleanup'
  csrfBind?: CsrfBind
  authMutation?: BrokerAuthMutation
  /** Deliberate revocation testing only: lets a persona request reach a logout / signout path (default false). */
  allowSessionDestructive?: boolean
  /**
   * Opt out of session-expiry auto re-auth for this exchange (default false): an expired-session response is returned
   * as-is instead of triggering a persona re-login + retry (blind seed probes against unknown mounts).
   */
  disableAutoReauth?: boolean
  probeClass?: string
  cacheVerify?: boolean
  traceId?: string
  runId?: string
  assignmentId?: string
  scopeRevision?: number
  followRedirects?: boolean
  /** Host-only local-lab opt-in to preserve un-normalized path segments on the HTTP wire (`prove.fileBoundary`). */
  rawWirePath?: boolean
  /** v6: explicit staging setup/cleanup hook context (scope-policy). */
  scopeHook?: ScopeHook
  secrets?: readonly NamedSecret[]
  maxBodyBytes?: number
  timeoutMs?: number
  /** Host-only in-process hook delivering pre-redaction response body & headers strictly for host capability sealing. Never exposed on BrokerExchangeResult. */
  onRawResponse?: (raw: { body: string; headers: Record<string, string> }) => void
}

/** Caller bounds for one persona re-auth: the abort signal and the pool credential generation it observed. */
export interface BrokerReauthOptions {
  signal?: AbortSignal
  observedGeneration?: number
}

/**
 * Rate-limited persona re-authentication invoked by the broker on a persona-bound session expiry. `options` bounds it
 * by the caller's abort signal and dedups by observed generation. Returning true retries the request once.
 */
export type BrokerReauthHandler = (
  personaHandle: string,
  runId?: string,
  origin?: string,
  options?: BrokerReauthOptions,
) => Promise<boolean | void>

export type WireCredentialSource =
  | 'none'
  | 'persona_vault'
  | 'session_jar'
  | 'caller_self_minted'
  | 'ephemeral_observed'
  | 'persona_and_jar'

/**
 * H-14: Non-secret wire credential provenance emitted by `RequestBroker` so proof-kernel
 * callers can verify true wire authentication (header/cookie names & auth sources only,
 * NEVER secret values).
 */
export interface WireCredentialProvenance {
  /** Whether any authentication header or cookie was transmitted on the wire. */
  authenticated: boolean
  /** Primary auth source summary for the final hop. */
  source: WireCredentialSource
  /** Distinct contributing credential sources on the wire. */
  sources: Array<
    'persona_vault' | 'session_jar' | 'caller_self_minted' | 'ephemeral_observed' | 'csrf_bind'
  >
  /** Declared persona handle if persona credentials were transmitted on the final hop. */
  personaHandle: string | null
  /** Session jar label attached to this exchange, if any. */
  session: string | null
  /** Lowercased names of auth-bearing headers actually transmitted on the wire (never values). */
  headerNames: string[]
  /** Sorted names of cookies actually transmitted on the wire (names only, never values). */
  cookieNames: string[]
  /** Sorted names of cookies contributed by the Persona Vault (names only). */
  vaultCookieNames: string[]
  /** Sorted names of cookies contributed by the Session Jar (names only). */
  jarCookieNames: string[]
  /** Lowercased names of headers contributed by the Persona Vault (names only). */
  vaultHeaderNames: string[]
  /** Lowercased names of caller-supplied auth-bearing headers (e.g. self-minted alg:none Bearer). */
  callerAuthHeaderNames: string[]
  /** True when broker `authMutation` mutated the transmitted credential. */
  authMutated: boolean
}

export interface BrokerExchangeResult {
  origin: string
  finalOrigin: string
  redirectOrigins: string[]
  /** Path + query of the final hop actually requested (differs from `pathAndQuery` after redirects). */
  finalPathAndQuery?: string
  /** Every redirect target path + query followed during this exchange, in order. */
  redirectPaths?: string[]
  method: string
  pathAndQuery: string
  personaHandle: string | null
  status: number
  mediaType: string
  reqHeaders: Record<string, string>
  respHeaders: Record<string, string>
  setCookies: SetCookieSummary[]
  bodyPreview: string
  body: string
  bodySha256: string
  bodyBytes: number
  bodyTruncated: boolean
  durationMs: number
  /**
   * H-14: True wire credential provenance (header/cookie names & auth sources, never secret values).
   */
  wireCredentialProvenance?: WireCredentialProvenance
  credentialFingerprint?: string
  /** C10: alias-invariant principal fingerprint (16-byte hex or `'anon'`, `computeCredentialFingerprint`); persona-agnostic. */
  principalCredentialFingerprint?: string
  egressIp?: string | null
  /**
   * Redacted structural evidence that secret-shaped values were present in the raw response body
   * or headers before scrubbing. Fingerprints only (no raw values); see `SecretMatch` in
   * `redact.ts`. Probes should treat a non-empty list as "disclosure candidate" and correlate
   * `sha256Prefix` against a locally held secret to prove unauthorized disclosure.
   */
  secretMatches?: SecretMatch[]
  tls?: TlsMetadata
  observation: PublicObservation
}

const SAFE_SECRET_KEY_RE = /^[a-zA-Z0-9_.\-$]{1,64}$/
const SIGNING_KV_KEY_RE =
  /(?:(?:webhook|hmac|sign(?:ing)?|mac)[_-]?(?:salt|secret|key)|private[_-]?key|delegation[_-]?key)/i
const NON_SECRET_KEY_SUFFIX_RE =
  /(?:public|url|uri|id|alg(?:orithm)?|len(?:gth)?|count|mode|type|header|name|format|status|enabled)$/i
const SECRET_HEADER_NAME_RE =
  /^(?:x-[a-z0-9-]*(?:delegation|signing|hmac|webhook|secret|api|service|internal)[a-z0-9-]*(?:key|secret|salt|token)|x-(?:api|delegation|signing)-key)$/i
const TEXT_KV_SECRET_RE =
  /(?:"([a-zA-Z0-9_.\-$]{1,64})"|'([a-zA-Z0-9_.\-$]{1,64})'|(?<![a-zA-Z0-9_.\-$])([a-zA-Z0-9_.\-$]{1,64}))\s*[:=]\s*(?:"([^"\\]{6,4096})"|'([^']{6,4096})'|([^\s&,;}"']{6,4096}))/g

function sanitizeSecretKey(rawKey: string, secrets: readonly NamedSecret[]): string | null {
  const key = rawKey.trim()
  return SAFE_SECRET_KEY_RE.test(key) && isSafeMetadataPath(key, secrets) ? key : null
}

/**
 * Scan pre-redaction body + headers for `SecretMatch` fingerprints while preserving sanitized
 * structural key/field/header names (`body.<key>`, `header.<name>`) and never storing raw secrets.
 */
export function collectExchangeSecretMatches(
  rawBody: string,
  rawResponseHeaders: Record<string, string | string[] | undefined>,
  secrets: readonly NamedSecret[] = [],
): SecretMatch[] {
  const bodyMatches = scanSecrets(rawBody, { secrets })
  const headerMatches = scanSecretHeaders(rawResponseHeaders, { secrets })
  const needsAttr = new Set(
    bodyMatches.filter(m => !m.fieldPath || m.fieldPath === 'body').map(m => m.sha256Prefix),
  )
  const seenBodyFp = new Set(bodyMatches.map(m => m.sha256Prefix))
  const fpToPath = new Map<string, string>()
  const extraBody: SecretMatch[] = []
  const bounded = rawBody.length > 262_144 ? rawBody.slice(0, 262_144) : rawBody
  const trimmed = bounded.trim()
  const isLiteralVal = (v: string) =>
    v === '[redacted]' || /^(?:true|false|null|undefined)$/i.test(v)
  let parsedJson = false
  if (trimmed.length >= 2 && (trimmed[0] === '{' || trimmed[0] === '[')) {
    try {
      const root: unknown = JSON.parse(trimmed)
      parsedJson = true
      let nodes = 0
      const walk = (val: unknown, path: string, leafKey: string, depth: number): void => {
        if (nodes >= 4_000 || depth > 8 || path.length > 256) return
        nodes += 1
        if (typeof val === 'string') {
          if (val.length < 6 || !leafKey) return
          const isSigning =
            SIGNING_KV_KEY_RE.test(leafKey) &&
            !NON_SECRET_KEY_SUFFIX_RE.test(leafKey) &&
            !isLiteralVal(val)
          if (!needsAttr.size && !isSigning) return
          const fp = sha256Prefix(val)
          if (!isSafeMetadataPath(path, secrets)) return
          if (needsAttr.has(fp) && !fpToPath.has(fp)) fpToPath.set(fp, path)
          if (isSigning && !seenBodyFp.has(fp) && extraBody.length < 32) {
            seenBodyFp.add(fp)
            extraBody.push({ kind: 'key_value', sha256Prefix: fp, fieldPath: path, count: 1 })
          }
          return
        }
        if (Array.isArray(val)) {
          for (let i = 0; i < val.length && nodes < 4_000; i += 1)
            walk(val[i], path, leafKey, depth + 1)
          return
        }
        if (val && typeof val === 'object') {
          for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
            const safeSeg = sanitizeSecretKey(k, secrets)
            if (safeSeg) walk(child, `${path}.${safeSeg}`, safeSeg, depth + 1)
            if (nodes >= 4_000) return
          }
        }
      }
      walk(root, 'body', '', 0)
    } catch {
      /* fall through to text key-value attribution */
    }
  }
  if (needsAttr.size > fpToPath.size || !parsedJson) {
    for (const m of bounded.matchAll(TEXT_KV_SECRET_RE)) {
      const safeKey = sanitizeSecretKey(m[1] ?? m[2] ?? m[3] ?? '', secrets)
      const rawVal = m[4] ?? m[5] ?? m[6] ?? ''
      if (!safeKey || rawVal.length < 6) continue
      const fp = sha256Prefix(rawVal)
      const fieldPath = `body.${safeKey}`
      if (needsAttr.has(fp) && !fpToPath.has(fp)) fpToPath.set(fp, fieldPath)
      else if (
        !parsedJson &&
        !seenBodyFp.has(fp) &&
        extraBody.length < 32 &&
        (SIGNING_KV_KEY_RE.test(safeKey) || SECRET_HEADER_NAME_RE.test(safeKey.toLowerCase())) &&
        !NON_SECRET_KEY_SUFFIX_RE.test(safeKey) &&
        !isLiteralVal(rawVal)
      ) {
        seenBodyFp.add(fp)
        extraBody.push({ kind: 'key_value', sha256Prefix: fp, fieldPath, count: 1 })
      }
    }
  }
  const enrichedBody = bodyMatches.map(m =>
    (!m.fieldPath || m.fieldPath === 'body') && fpToPath.has(m.sha256Prefix)
      ? { ...m, fieldPath: fpToPath.get(m.sha256Prefix)! }
      : m,
  )
  const seenHdrFp = new Set(headerMatches.map(m => m.sha256Prefix))
  const seenHdrNames = new Set(
    headerMatches.map(m => (m.fieldPath ?? '').replace(/^headers?\./i, '').toLowerCase()),
  )
  const extraHeaders: SecretMatch[] = []
  for (const [name, rawVal] of Object.entries(rawResponseHeaders)) {
    if (rawVal === undefined || extraHeaders.length >= 16) continue
    const lower = name.trim().toLowerCase()
    const safeHdr = SECRET_HEADER_NAME_RE.test(lower) ? sanitizeSecretKey(lower, secrets) : null
    if (!safeHdr || seenHdrNames.has(safeHdr)) continue
    const val = (Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal)).trim().slice(0, 8_192)
    if (val.length < 6 || isLiteralVal(val)) continue
    const fp = sha256Prefix(val)
    if (seenHdrFp.has(fp)) continue
    seenHdrFp.add(fp)
    seenHdrNames.add(safeHdr)
    extraHeaders.push({
      kind: 'key_value',
      sha256Prefix: fp,
      fieldPath: `header.${safeHdr}`,
      count: 1,
    })
  }
  return [...enrichedBody, ...extraBody, ...headerMatches, ...extraHeaders]
}

export type RawHttpResponse = {
  status: number
  headers: IncomingHttpHeaders
  body?: string
  bodyBytes?: number
  bodyTruncated?: boolean
  tls?: TlsMetadata | undefined
  egressIp?: string | null
}

export type PublicAddress = { address: string; family: number }
export type Resolver = (host: string) => Promise<PublicAddress[]>

export interface BrokerAuditMeta {
  reason?: string
  method?: string
  path?: string
  persona?: string
}

export type BrokerLoadEventKind =
  | 'broker.target_throttled'
  | 'broker.origin_breaker_open'
  | 'broker.route_breaker_open'
  | 'broker.aggregate_cap_wait'
  | OriginBudgetEventKind

export interface BrokerLoadEvent {
  kind: BrokerLoadEventKind
  runId: string | null
  origin: string
  targetClass: TargetClass
  status?: number
  statusClass?: TargetLoadStatusClass
  retryAfterSec?: number
  adaptiveRps?: number
  configuredRps?: number
  consecutiveOpens?: number
  backoffMs?: number
  routeTemplate?: string
  bucketKind?: AggregateBucketKind
  bucketKey?: string
  waitMs?: number
  reason: string
  timestamp: number
}

export const maxRedirects = 8
export const defaultMaxBodyBytes = 1024 * 1024
export const hardMaxBodyBytes = 2 * 1024 * 1024

export const DEFAULT_MAX_REDACTED_SECRETS_PER_RUN =
  RUN_SAFETY_BUDGET_DEFAULTS.maxRedactedSecretsPerRun
export const HARD_MAX_REDACTED_SECRETS_PER_RUN =
  RUN_SAFETY_BUDGET_HARD_CEILINGS.maxRedactedSecretsPerRun

export function normalizeRunKey(runId?: string | null): string {
  const trimmed = typeof runId === 'string' ? runId.trim() : ''
  return trimmed || 'default'
}

export class BrokerDenied extends Error {
  /** Closed-enum admission reason (`malformed_path`, `out_of_scope`, ...) when the denial came from admission. */
  readonly reasonCode: string | undefined
  constructor(message: string, reasonCode?: string) {
    super(message)
    this.name = 'BrokerDenied'
    this.reasonCode = reasonCode
  }
}

/** Admission decision narrowed to an allowed request (normalized origin + parsed URL present). */
export type AllowedAdmissionDecision = AdmissionDecision & {
  outcome: 'allow'
  normalizedOrigin: string
  parsedUrl: URL
}
/** fx-5: grant-scope seam success — the run key plus a newer scope revision to advance to, if any. */
export interface GrantScopeCheck {
  readonly scopeRunId: string
  readonly advanceToRevision?: number
}
export const toBrokerDenied = (rejection: BrokerRejection): BrokerDenied =>
  new BrokerDenied(
    rejection.message,
    typeof rejection.meta?.reasonCode === 'string' ? rejection.meta.reasonCode : undefined,
  )

/** `scope: 'route'` = only that (origin, method, route[, Server Action]) is cooling down; siblings stay reachable. */
export class BrokerCircuitOpen extends Error {
  readonly origin: string
  readonly reason: string
  readonly scope: 'origin' | 'route'
  readonly routeTemplate?: string
  constructor(
    origin: string,
    reason: string,
    scope: 'origin' | 'route' = 'origin',
    routeTemplate?: string,
  ) {
    super(`Defensive circuit breaker opened for ${origin}: ${reason}`)
    this.name = 'BrokerCircuitOpen'
    this.origin = origin
    this.reason = reason
    this.scope = scope
    if (routeTemplate !== undefined) this.routeTemplate = routeTemplate
  }
}

/** Admission deferred by target rate limiting (Retry-After / queue wait over budget) — never a network timeout. */
export class BrokerThrottled extends BrokerCircuitOpen {
  readonly code = 'BROKER_THROTTLED'
  readonly retryAfterMs: number
  constructor(origin: string, retryAfterMs: number, detail: string) {
    super(origin, `rate-limited, deferred ${Math.ceil(retryAfterMs / 1000)}s (${detail}).`)
    this.retryAfterMs = retryAfterMs
  }
}

/** Route-breaker scope: a bare string is a GET template; objects add the method and Next.js Server Action selector. */
export type RouteScope =
  | string
  | { readonly template: string; readonly method: string; readonly selector?: string | null }
export const routeScopeTemplate = (r: RouteScope): string =>
  typeof r === 'string' ? r : r.template
/** `(origin, template, method[, selector])` key so `POST /` Server Actions never trip `GET /` or each other (HEAD shares GET). */
export function routeCircuitKey(origin: string, r: RouteScope): string {
  const m = typeof r === 'string' ? 'GET' : r.method.toUpperCase(),
    sel = typeof r === 'string' ? '' : (r.selector ?? '').slice(0, 96)
  return `${origin}\0${routeScopeTemplate(r)}\0${m === 'HEAD' ? 'GET' : m}${sel ? `\0${sel}` : ''}`
}
export const routeScopeLabel = (r: RouteScope): string =>
  typeof r === 'string'
    ? r
    : `${r.method.toUpperCase()} ${r.template}${r.selector ? ' (server action)' : ''}`
/** Hop route scope from the outbound method + headers (the `Next-Action` selector only on POST). */
export function routeScopeForHop(
  method: string,
  pathname: string,
  headers: Readonly<Record<string, string | undefined>>,
): RouteScope {
  const sel =
    method.toUpperCase() === 'POST'
      ? Object.entries(headers)
          .find(([k]) => k.toLowerCase() === 'next-action')?.[1]
          ?.trim()
      : undefined
  return { template: routeTemplateForPath(pathname), method, ...(sel ? { selector: sel } : {}) }
}

export class BrokerApprovalRequired extends Error {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  constructor(origin: string, method: string, pathAndQuery: string) {
    super(`Tier 3 operator approval required for ${method} ${origin}${pathAndQuery}`)
    this.name = 'BrokerApprovalRequired'
    this.origin = origin
    this.method = method
    this.pathAndQuery = pathAndQuery
  }
}

export class RedactionCapacityError extends Error {
  readonly runId: string
  readonly cap: number
  readonly activeCount: number
  constructor(runId: string, cap: number, activeCount: number) {
    super(
      `Redaction registry capacity (${cap}) exceeded for run "${runId}" (${activeCount} active secrets); failing closed instead of evicting live secrets.`,
    )
    this.name = 'RedactionCapacityError'
    this.runId = runId
    this.cap = cap
    this.activeCount = activeCount
  }
}

const routeUuidSegment = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const routeNumericSegment = /^\d+$/
const routeLongHexSegment = /^[0-9a-f]{16,}$/i
const routePrefixedIdSegment = /^[a-z]{2,10}_[a-zA-Z0-9]{8,}$/
const routeOpaqueSegment = /^(?=.*\d)(?=.*[a-zA-Z])[a-zA-Z0-9_-]{14,}$/

/** Stable `(origin, routeTemplate)` circuit key: dynamic path segments collapse to `*`. */
export function routeTemplateForPath(pathname: string): string {
  const segments = (pathname || '/').split('/')
  const templated = segments.map((seg, idx) => {
    if (idx === 0 || seg === '') return seg
    if (
      routeUuidSegment.test(seg) ||
      routeNumericSegment.test(seg) ||
      routeLongHexSegment.test(seg) ||
      routePrefixedIdSegment.test(seg) ||
      routeOpaqueSegment.test(seg)
    ) {
      return '*'
    }
    return seg.toLowerCase()
  })
  return templated.join('/') || '/'
}

export function parseRetryAfterSeconds(
  headers: IncomingHttpHeaders | undefined,
  nowMs: number = Date.now(),
): number | undefined {
  const raw = headers?.['retry-after']
  const value = Array.isArray(raw) ? raw[0] : raw
  if (!value) return undefined
  const trimmed = value.trim()
  if (!trimmed) return undefined
  const maxSec = TARGET_LOAD_POLICY_DEFAULTS.maxRetryAfterSeconds
  const asNumber = Number(trimmed)
  if (Number.isFinite(asNumber) && asNumber >= 0) return Math.min(asNumber, maxSec)
  const asDate = Date.parse(trimmed)
  if (Number.isFinite(asDate))
    return Math.min(Math.max(0, Math.ceil((asDate - nowMs) / 1000)), maxSec)
  return undefined
}

export function normalizeHeaders(
  headers: IncomingHttpHeaders | Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue
    out[k.toLowerCase()] = (Array.isArray(v) ? v.join(', ') : String(v)).slice(0, 2048)
  }
  return out
}

const WIRE_AUTH_HEADER_NAMES: ReadonlySet<string> = new Set([
  ...CREDENTIAL_HEADERS,
  'x-csrf-token',
  'x-xsrf-token',
])

const WIRE_CRED_FP_KEYS: readonly string[] = [
  'authorization',
  'cookie',
  'proxy-authorization',
  'x-api-key',
  'x-auth-token',
  'x-session-id',
  'x-session-token',
  'x-csrf-token',
  'x-xsrf-token',
  ...CREDENTIAL_HEADERS, // fingerprint-stable order above; any credential header missing from it is appended
].filter((k, i, all) => all.indexOf(k) === i)
export const computeWireCredentialFingerprint = (
  headers: Record<string, string>,
  persona: string | null,
  prov: WireCredentialProvenance,
): string => {
  const norm = normalizeHeaders(headers)
  return createHash('sha256')
    .update(
      JSON.stringify({
        persona: persona ?? 'anon',
        auth: prov.authenticated,
        sources: prov.sources,
        headers: WIRE_CRED_FP_KEYS.filter(k => k in norm).map(k => [k, norm[k]]),
      }),
    )
    .digest('hex')
}

export function buildWireCredentialProvenance(input: {
  outboundHeaders: Record<string, string>
  vaultHeaderNames: readonly string[]
  vaultCookieNames: readonly string[]
  jarCookieNames: readonly string[]
  mergedCookieNames: readonly string[]
  injectedCsrfHeaderName?: string | undefined
  personaHandle: string | null
  session: string | null
  authMutated: boolean
  ephemeralObservedAuth?: boolean
}): WireCredentialProvenance {
  const vaultHeaderSet = new Set(input.vaultHeaderNames.map(h => h.toLowerCase()))
  const vaultCookies = [...new Set(input.vaultCookieNames)].sort()
  const jarCookies = [...new Set(input.jarCookieNames)].sort()
  const cookieNames = [...new Set(input.mergedCookieNames)].sort()
  const csrfLower = input.injectedCsrfHeaderName?.toLowerCase()

  const headerNamesSet = new Set<string>()
  const callerAuthSet = new Set<string>()

  for (const key of Object.keys(input.outboundHeaders)) {
    const lower = key.toLowerCase()
    if (lower === 'cookie') {
      if (cookieNames.length > 0) headerNamesSet.add('cookie')
      continue
    }
    if (vaultHeaderSet.has(lower)) {
      headerNamesSet.add(lower)
      continue
    }
    if (csrfLower && lower === csrfLower) {
      headerNamesSet.add(lower)
      continue
    }
    if (WIRE_AUTH_HEADER_NAMES.has(lower)) {
      headerNamesSet.add(lower)
      callerAuthSet.add(lower)
    }
  }

  const vaultHeaders = [...vaultHeaderSet].sort()
  const callerAuthHeaders = [...callerAuthSet].sort()
  const headerNames = [...headerNamesSet].sort()

  const hasPersonaVault = vaultHeaders.length > 0 || vaultCookies.length > 0
  const hasSessionJar = jarCookies.length > 0
  const hasCallerAuth = callerAuthHeaders.length > 0
  const hasEphemeralObserved =
    hasCallerAuth && input.ephemeralObservedAuth === true && callerAuthSet.has('authorization')

  const sources: WireCredentialProvenance['sources'] = []
  if (hasPersonaVault) sources.push('persona_vault')
  if (hasSessionJar) sources.push('session_jar')
  if (hasEphemeralObserved) {
    sources.push('ephemeral_observed')
  } else if (hasCallerAuth) {
    sources.push('caller_self_minted')
  }
  if (csrfLower && headerNamesSet.has(csrfLower)) sources.push('csrf_bind')

  const source: WireCredentialSource =
    hasPersonaVault && hasSessionJar
      ? 'persona_and_jar'
      : hasPersonaVault
        ? 'persona_vault'
        : hasSessionJar
          ? 'session_jar'
          : hasEphemeralObserved
            ? 'ephemeral_observed'
            : hasCallerAuth
              ? 'caller_self_minted'
              : 'none'

  return {
    authenticated: hasPersonaVault || hasSessionJar || hasCallerAuth,
    source,
    sources,
    personaHandle: hasPersonaVault ? input.personaHandle : null,
    session: input.session,
    headerNames,
    cookieNames,
    vaultCookieNames: vaultCookies,
    jarCookieNames: jarCookies,
    vaultHeaderNames: vaultHeaders,
    callerAuthHeaderNames: callerAuthHeaders,
    authMutated: input.authMutated,
  }
}

export type AggregateRateBucket = {
  tokens: number
  lastRefill: number
  lastUsed: number
  inFlight: number
}

export type OriginHealth = {
  errors5xx: number[]
  errors429: number[]
  openReason?: string | undefined
  openUntil?: number | undefined
  /** Consecutive trips drive the per-origin exponential backoff. */
  consecutiveOpens: number
  /** Last computed backoff (exposed for tests/diagnostics). */
  backoffMs: number
  /** 5xx observations attributable to our own active injection/parser probes (never trips). */
  probeInduced5xx: number[]
  tokens: number
  lastRefill: number
  inFlight: number
  /** R2-H-19: Owner-scoped batch/race lock with TTL so a stalled burst can never leak permanently. */
  batchLock?: { owner: string; expiresAt: number } | undefined
  /** Adaptive rate cap after 429 pressure; recovers toward the configured cap on healthy responses. */
  adaptiveRps?: number | undefined
  retryAfterUntil?: number | undefined
}

export type RouteHealth = {
  failures: number[]
  openUntil?: number | undefined
  cooldownMs: number
  halfOpen: boolean
  consecutiveOpens: number
}
