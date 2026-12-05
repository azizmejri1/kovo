/**
 * Request broker: the single egress chokepoint for scanner HTTP / HTTP2 / WebSocket exchanges.
 *
 * `RequestBroker` is the concrete class; its behavior is layered across `broker-*.ts` base classes
 * (recording -> jar -> admission -> http -> race -> ws). This module also re-exports every public symbol
 * that moved into those modules, so existing `./broker.ts` imports keep working unchanged.
 */
import { createHash } from 'node:crypto'
import {
  type ApprovalPolicy, type ApprovedEndpointPattern, type CapabilityTier, defaultMaxRpsPerOrigin,
} from '../../../domain.ts'
import { EgressGateway } from '../egress/gateway.ts'
import { isLocalLabAutoApprovalOrigin, type StateChangeApprovalContext } from './approval-judge.ts'
import { type CanaryBroker, scanSecondOrderMarkers, type SecondOrderStore } from './canary-broker.ts'
import { scanJwtCandidatesLinear } from '../auth/persona-auth.ts'
import { personaSecrets, type ResolvedPersona } from '../custody/vault.ts'
import {
  injectPersonaHeadersOntoOutbound, type IsolatedPersonaSession, mergeJarAndVaultCookieMaps,
  type MintIsolatedSessionHandler, type MintIsolatedSessionInput, selectEligibleJarCookies,
} from '../../broker-session-isolation.ts'
import { type NamedSecret, redact, redactHeaders } from '../../redact.ts'
import {
  type AggregateBucketKind, classifyTargetClass, type EffectiveTargetLoadPolicy, EXTERNAL_APEX_MAX_RPS_CAP,
  EXTERNAL_ORIGIN_MAX_IN_FLIGHT, EXTERNAL_ORIGIN_MAX_RPS_CAP, isLoopbackOrigin, LOOPBACK_ORIGIN_MAX_IN_FLIGHT,
  LOOPBACK_ORIGIN_MAX_RPS_CAP, normalizeIpBucketKey, resolveBrokerPerOriginConcurrencyCap,
  resolveBrokerPerOriginRpsCap, resolveExternalApexBucketKey, resolveExternalApexRpsCap,
  resolveExternalIpConcurrencyCap, resolveExternalIpRpsCap, resolveTargetLoadPolicy, type TargetClass,
} from '../../target-load-policy.ts'
import { isServerActionApplicationError, isServerActionPost } from './breaker-status-exemptions.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { RequestAdmissionEngine } from './request-admission.ts'
import { type GlobalKillSwitch, KillSwitchTrippedError } from '../../kill-switch.ts'
import { extractTlsMetadata, RaceBarrier, type TransportConfig } from './transport.ts'
import { boundSignal, httpResponse, requireExchangeResult } from './pipeline.ts'
import type { BrokerPort, ExchangeCtx, ExchangeHooks, PipelineTrace, Protocol } from './spi.ts'
import { bodyPreviewLimit } from './wire-helpers.ts'
import { acquireOriginWirePermit, computeCredentialFingerprint, type OriginBudgetBreakerConfig } from './origin-budget-breaker.ts'
import { computeTokenWaitMs, refillTokenBucket, resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { crossOriginSensitiveHeaders, encodeMultipartParts, H2_HOP_BY_HOP_HEADERS, observed, parseSetCookies, stripRedirectHeaders } from './broker-helpers.ts'
import {
  cookieDomainMatches, cookiePathMatches, jarCookieSupersedesVault, normalizeCookiePath, parseCookieHeaderPairs,
  parseSetCookieHeaderEntries, personaVaultUpdatedAtMs, resolveJarKey, type SessionJar, type StoredCsrfToken,
} from './broker-jar.ts'
import type { DnsRecordResolver, TlsInspector } from './broker-race.ts'
import {
  type BrokerAuditMeta, BrokerCircuitOpen, BrokerDenied, type BrokerExchangeResult, type BrokerHttpRequest,
  type BrokerLoadEvent, BrokerThrottled, buildWireCredentialProvenance, collectExchangeSecretMatches,
  computeWireCredentialFingerprint, defaultMaxBodyBytes, hardMaxBodyBytes, maxRedirects, normalizeHeaders,
  normalizeRunKey, type PublicAddress, type PublicObservation, type RawHttpResponse, type Resolver, type RouteScope,
  routeScopeForHop, type WireCredentialProvenance,
} from './broker-types.ts'
import { BrokerWsBase, defaultWsTransport, type WebsocketTransport } from './broker-ws.ts'

// Public surface re-exported from the split broker modules (every symbol `broker.ts` exported before the split).
export {
  BrokerApprovalRequired, BrokerCircuitOpen, BrokerDenied, BrokerThrottled, collectExchangeSecretMatches,
  DEFAULT_MAX_REDACTED_SECRETS_PER_RUN, HARD_MAX_REDACTED_SECRETS_PER_RUN, RedactionCapacityError, routeCircuitKey,
  routeScopeForHop, routeTemplateForPath,
} from './broker-types.ts'
export type {
  AllowedAdmissionDecision, BrokerAuditMeta, BrokerExchangeResult, BrokerHttpRequest, BrokerLoadEvent,
  BrokerLoadEventKind, BrokerMultipartPart, GrantScopeCheck, PublicAddress, PublicObservation, RawHttpResponse,
  Resolver, RouteScope, SetCookieSummary, TlsMetadata, WireCredentialProvenance, WireCredentialSource,
} from './broker-types.ts'
export { resolveJarKey } from './broker-jar.ts'
export type { BrowserMirrorCookie, ResolvedJarKey } from './broker-jar.ts'
export type {
  BrokerRaceBurstResult, DnsDanglingHint, DnsInspectionResult, DnsRecordResolver, RaceBurstSummary,
  TlsInspectionResult, TlsInspector,
} from './broker-race.ts'
export type {
  BrokerWebsocketFrame, BrokerWebsocketRequest, BrokerWebsocketResult, BrokerWebsocketTurn, WebsocketTransport,
} from './broker-ws.ts'

export type { IsolatedPersonaSession, MintIsolatedSessionHandler, MintIsolatedSessionInput }
export { websocketResultToExchange } from './wire-helpers.ts'

export type Transport = (
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
  options?: {
    method?: string
    headers?: Record<string, string>
    body?: string
    maxBodyBytes?: number
    readBody?: boolean
    rejectUnauthorized?: boolean
    /** Present only for HTTP/2 race bursts; releases synchronized stream headers. */
    raceBarrier?: RaceBarrier
    /** H-2: Tenant namespace for per-tenant kill-switch checks. */
    tenantId?: string | null
    /** H-2: Optional kill-switch instance. */
    killSwitch?: GlobalKillSwitch
  },
) => Promise<RawHttpResponse>

export type Grant = {
  origin?: string
  tier?: CapabilityTier
  maxRpsPerOrigin?: number
  /** Optional live getter for dynamic mid-run RPS updates (survives `{ ...grant }` spreads). */
  getMaxRpsPerOrigin?: () => number
  allowLocalLab?: boolean
  /**
   * R2-16: Optional per-grant `TargetClass` override (`'external' | 'loopback' | 'local_lab'`)
   * forcing load-policy caps (e.g. external caps on loopback fixtures without toggling env-wide
   * `KOVO_ALLOW_LOCAL_LAB`). Takes precedence over `BrokerOptions.targetClassOverride`.
   */
  targetClassOverride?: TargetClass
  personas?: ReadonlyMap<string, ResolvedPersona>
  secrets?: readonly NamedSecret[]
  sandboxWriteAllowlist?: ApprovedEndpointPattern[]
  scopeRevision?: number
  /** Explicit operator-approved non-default target ports (e.g. 8080/8443) for authorized staging origins. */
  allowedPorts?: number[]
  /** H-3: Host-confirmed GraphQL endpoints for read-only GraphQL exceptions. */
  confirmedGraphqlEndpoints?: readonly string[]
  storage?: SecondOrderStore
  canaryBroker?: CanaryBroker
  mintCanary?: (purpose: string, origin?: string) => { httpUrl?: string; url?: string } | null
  canRead: (origin: string) => boolean
  /**
   * v6 Layer-1 three-tier scope + environment contract. When supplied, auth/asset origins are
   * reachable only through their narrow verbs and `prod_readonly`/`staging_isolated` decide
   * mutations without per-request approval. Omitted grants keep legacy v5 behavior exactly.
   */
  scopePolicy?: ScopePolicy
  /** Optional Tier-3 approval policy (`auto_review` | `yolo` | `strict`) when supplied directly. */
  approvalPolicy?: ApprovalPolicy
  /** v7 M4: optional tenant namespace used for tenant-scoped kill-switch checks. */
  tenantId?: string
  /**
   * Durable, route-scoped operator lease (Run approval_leases). A match authorizes the normalized
   * route across probe iterations and replays; it never widens origin scope.
   */
  approvalLeases?: (origin: string, method: string, pathAndQuery: string, personaHandle?: string | null) => boolean
  /**
   * Exact-fingerprint Tier-3 authorization. The optional context carries the bytes/flags of the
   * precise request so auto-approvals cannot be replayed against a different path, persona, body,
   * or multipart/race/rce shape. Callers must not return true without matching that fingerprint.
   */
  isStateChangeApproved?: (
    origin: string,
    method: string,
    pathAndQuery: string,
    context?: StateChangeApprovalContext,
  ) => boolean
  audit: (
    outcome: 'allowed' | 'denied' | 'observed' | 'circuit_open',
    origin: string,
    status?: number,
    meta?: BrokerAuditMeta,
  ) => void
}

export type BrokerOptions = {
  resolve?: Resolver
  transport?: Transport
  wsTransport?: WebsocketTransport
  dnsResolver?: DnsRecordResolver
  tlsInspector?: TlsInspector
  source?: PublicObservation['source']
  circuit5xxThreshold?: number
  circuit429Threshold?: number
  circuitWindowMs?: number
  /** Half-open route cooldown in ms (clamped to 15–30s). Defaults to 15s. */
  circuitCooldownMs?: number
  /**
   * Exponential per-origin backoff: first cooldown after a trip, doubled per consecutive trip.
   * `circuitCooldownMs` (the legacy any-trip cooldown) takes precedence for route circuits.
   */
  circuitBackoffBaseMs?: number
  /** Ceiling for the per-origin exponential backoff. Defaults to 30s. */
  circuitBackoffMaxMs?: number
  rejectUnauthorized?: boolean
  storage?: SecondOrderStore
  canaryBroker?: CanaryBroker
  maxJarsPerAssignment?: number
  maxCookiesPerJar?: number
  /** Per-run fail-closed cap on dynamically registered redaction secrets (defaults to `resolveRunSafetyBudgets().maxRedactedSecretsPerRun`). */
  maxRedactedSecretsPerRun?: number
  /** Optional planned assignment workload used to scale `RunSafetyBudgets` (including `maxRedactedSecretsPerRun`). */
  maxAssignments?: number
  /** Injectable clock (test-only) used by circuit-breaker accounting. */
  now?: () => number
  /**
   * Layer-1 transport configuration. Merged over `KOVO_HTTP2` / `KOVO_EGRESS_PROXY` /
   * `KOVO_MTLS_*` / `KOVO_USER_AGENT` / `KOVO_AUTHORIZED_HEADERS` (/`KOVO_UA_PROFILE`).
   * Invalid configuration fails closed at construction time.
   */
  transportConfig?: Partial<TransportConfig>
  /** Opt-in turn-aware WebSocket sessions; unset keeps the legacy single-shot probe path. */
  wsSessionEnabled?: boolean
  /** Diagnostics observer of every exchange's Section 3.2 stage trace (success or failure). */
  onExchangeTrace?: (protocol: Protocol, trace: Readonly<PipelineTrace>) => void
  /**
   * Rate-limited persona re-authentication invoked by the broker on a persona-bound 401.
   * Returning true retries the request once with freshly resolved persona headers.
   */
  reauth?: (personaHandle: string, runId?: string, origin?: string) => Promise<boolean | void>
  /** Mint an isolated, non-persisted persona session for control / isolated session requests. */
  mintIsolatedSession?: MintIsolatedSessionHandler
  /** v7 M4: optional kill-switch instance (defaults to process-wide `globalKillSwitch`). */
  killSwitch?: GlobalKillSwitch
  /** Canonical request admission engine (defaults to `defaultRequestAdmissionEngine`). */
  admissionEngine?: RequestAdmissionEngine
  /** R2-H-19: TTL in ms for per-origin batch/race burst owner locks (defaults to 60_000 ms). */
  batchLockTtlMs?: number
  /** Optional override for the shared external registrable-apex RPS safety ceiling (defaults to `KOVO_EXTERNAL_APEX_MAX_RPS` or `EXTERNAL_APEX_MAX_RPS_CAP`). */
  externalApexMaxRps?: number
  /** R2-16: Optional override for the shared external per-IP aggregate RPS ceiling (defaults to `KOVO_EXTERNAL_IP_MAX_RPS` or 45). */
  externalIpMaxRps?: number
  /** R2-16: Optional override for the shared external per-IP aggregate concurrent in-flight ceiling (defaults to `KOVO_EXTERNAL_IP_MAX_IN_FLIGHT` or 8). */
  externalIpMaxInFlight?: number
  /**
   * R2-16: Optional `TargetClass` override (`'external' | 'loopback' | 'local_lab'`) forcing
   * load-policy enforcement (e.g. external caps on loopback fixtures without toggling env-wide flags).
   */
  targetClassOverride?: TargetClass
  /** R2-16: Structured throttle / breaker / aggregate-cap telemetry callback. */
  onLoadEvent?: (event: BrokerLoadEvent) => void
  /** C14: opt-in run-scoped pre-dial wire budget + tarpit quarantine (`origin-budget-breaker.ts`); runless calls are exempt. */
  originBudgetBreaker?: OriginBudgetBreakerConfig
}

const csrfCookieNameRegex = /^(?:xsrf-token|csrf[_-]?token|_csrf|csrf)$/i
const csrfInputNameRegex = /^(?:_csrf|csrf[_-]?token|csrfmiddlewaretoken|__RequestVerificationToken|authenticity_token|_token)$/i

export interface JarKeyScope {
  runId?: string
  assignmentId?: string
  sessionGroupRole?: string
  persona?: string
  personaHandle?: string
  session?: string
  scopePolicy?: Pick<ScopePolicy, 'runId'>
}

/** URL-decode double-submit CSRF cookie values (e.g. `XSRF-TOKEN=abc%3D`) defensively. */
function decodeCsrfValue(raw: string): string {
  if (!raw.includes('%')) return raw
  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

function extractHtmlAttr(tag: string, attrName: string): string | null {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i')
  const m = re.exec(tag)
  if (!m) return null
  return (m[1] ?? m[2] ?? m[3] ?? '').trim()
}

function extractCsrfFromBody(mediaType: string, body: string): Omit<StoredCsrfToken, 'updatedAt'> | null {
  if (!body) return null
  const lowerMedia = mediaType.toLowerCase()
  const looksHtml = lowerMedia.includes('html') || /^\s*</.test(body)
  if (looksHtml) {
    const metaTags = body.match(/<meta\b[^>]*>/gi) ?? []
    for (const tag of metaTags) {
      const name = extractHtmlAttr(tag, 'name')
      if (name && /^(?:csrf-token|xsrf-token|_csrf|csrf_token)$/i.test(name)) {
        const content = extractHtmlAttr(tag, 'content')
        if (content) {
          return { value: content, sourceKind: 'meta', detectedName: name }
        }
      }
    }
    const inputTags = body.match(/<input\b[^>]*>/gi) ?? []
    for (const tag of inputTags) {
      const name = extractHtmlAttr(tag, 'name')
      const type = extractHtmlAttr(tag, 'type')?.toLowerCase()
      if (name && (csrfInputNameRegex.test(name) || (type === 'hidden' && /csrf|xsrf|token/i.test(name)))) {
        const value = extractHtmlAttr(tag, 'value')
        if (value) {
          return { value, sourceKind: 'hidden_input', detectedName: name }
        }
      }
    }
  }
  const looksJson = lowerMedia.includes('json') || /^\s*\{/.test(body)
  if (looksJson) {
    try {
      const parsed = JSON.parse(body) as unknown
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const rec = parsed as Record<string, unknown>
        const candidateKeys = ['csrfToken', 'csrf_token', 'xsrfToken', 'xsrf_token', '_csrf', 'csrf']
        for (const k of candidateKeys) {
          const v = rec[k]
          if (typeof v === 'string' && v.trim()) {
            return { value: v.trim(), sourceKind: 'json', detectedName: k }
          }
        }
        if (rec.data && typeof rec.data === 'object' && !Array.isArray(rec.data)) {
          const dataRec = rec.data as Record<string, unknown>
          for (const k of candidateKeys) {
            const v = dataRec[k]
            if (typeof v === 'string' && v.trim()) {
              return { value: v.trim(), sourceKind: 'json', detectedName: k }
            }
          }
        }
      }
    } catch {
      // Not valid JSON
    }
  }
  return null
}

const danglingCnameProviders: Array<{ provider: string; cname: RegExp }> = [
  { provider: 'GitHub Pages', cname: /\.github\.io\.?$/i },
  { provider: 'Vercel', cname: /\.(?:vercel-dns(?:-\d+)?\.com|now\.sh)\.?$/i },
  { provider: 'Netlify', cname: /\.netlify\.(?:app|com)\.?$/i },
  { provider: 'AWS S3', cname: /\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\.?$/i },
  { provider: 'AWS CloudFront', cname: /\.cloudfront\.net\.?$/i },
  { provider: 'Heroku', cname: /\.herokudns\.com\.?$|\.herokuapp\.com\.?$/i },
  { provider: 'Fastly', cname: /\.fastly\.net\.?$/i },
  { provider: 'Fly.io', cname: /\.fly\.dev\.?$/i },
  { provider: 'Cloudflare Pages', cname: /\.pages\.dev\.?$/i },
  { provider: 'Azure', cname: /\.(?:azurewebsites\.net|cloudapp\.net|blob\.core\.windows\.net)\.?$/i },
  { provider: 'Shopify', cname: /\.myshopify\.com\.?$/i },
  { provider: 'Ghost', cname: /\.ghost\.io\.?$/i },
  { provider: 'Surge', cname: /\.surge\.sh\.?$/i },
  { provider: 'Render', cname: /\.onrender\.com\.?$/i },
  { provider: 'Railway', cname: /\.up\.railway\.app\.?$/i },
  { provider: 'Webflow', cname: /\.webflow\.io\.?$|proxy-ssl\.webflow\.com\.?$/i },
]

export function isPublicAddress({ address }: PublicAddress): boolean {
  return EgressGateway.isPublicIpAddress(address)
}

function defaultTransport(
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
  options?: {
    method?: string
    headers?: Record<string, string>
    body?: string
    maxBodyBytes?: number
    readBody?: boolean
    rejectUnauthorized?: boolean
    tenantId?: string | null
    killSwitch?: GlobalKillSwitch
  },
): Promise<RawHttpResponse> {
  const headers: Record<string, string> = {
    Host: url.host,
    Accept: 'text/html, application/json;q=0.9, */*;q=0.1',
    'Accept-Encoding': 'gzip, deflate, br',
    'User-Agent': 'Kovo/2 defensive evidence review',
    ...(options?.headers ?? {}),
  }
  if (options?.body !== undefined && !headers['Content-Type'] && !headers['content-type']) {
    headers['Content-Type'] = 'application/json'
  }
  if (options?.body !== undefined) {
    headers['Content-Length'] = String(Buffer.byteLength(options.body))
  }
  return EgressGateway.egressRawHttp1(url, address, {
    method: options?.method ?? 'GET',
    headers,
    body: options?.body,
    maxBodyBytes: Math.min(options?.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes),
    readBody: options?.readBody ?? false,
    rejectUnauthorized: options?.rejectUnauthorized ?? true,
    signal,
    ...(options?.tenantId !== undefined ? { tenantId: options.tenantId } : {}),
    ...(options?.killSwitch ? { killSwitch: options.killSwitch } : {}),
    extractTls: extractTlsMetadata,
  })
}

function setHeaderCaseInsensitive(headers: Record<string, string>, key: string, value: string): void {
  const lower = key.toLowerCase()
  for (const existing of Object.keys(headers)) {
    if (existing.toLowerCase() === lower) delete headers[existing]
  }
  headers[key] = value
}

const PRIVILEGED_PERSONA_RE =
  /(?:^|[^a-z0-9])(?:admin|administrator|owner|root|superadmin|superuser|staff|operator|system|internal|service|moderator|privileged)(?:$|[^a-z0-9])/i
const EPHEMERAL_TOKEN_KEY_RE =
  /^(?:access_?token|auth_?token|id_?token|jwt|jwt_?token|bearer_?token|session_?token|api_?token|token)$/i
const EPHEMERAL_TOKEN_HEADERS = [
  'authorization',
  'x-auth-token',
  'x-access-token',
  'x-jwt-token',
  'x-session-token',
] as const
const MAX_EPHEMERAL_RUNS = 64
const MAX_EPHEMERAL_TOKENS_PER_RUN = 256
const MAX_EPHEMERAL_BODY_SCAN_BYTES = 256 * 1024
const MAX_EPHEMERAL_TEXT_SCAN_BYTES = 64 * 1024

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function isPrivilegedPersona(handle: string | undefined, roleLabel: string | undefined): boolean {
  if (handle && PRIVILEGED_PERSONA_RE.test(handle)) return true
  if (roleLabel && PRIVILEGED_PERSONA_RE.test(roleLabel)) return true
  return false
}

function isSignedJwtToken(value: string): boolean {
  if (value.length < 24 || value.length > 8192 || !value.startsWith('eyJ')) return false
  const parts = value.split('.')
  if (parts.length !== 3) return false
  return (
    parts[0]!.length >= 8 &&
    parts[1]!.length >= 8 &&
    parts[2]!.length >= 8 &&
    /^[A-Za-z0-9_-]+$/.test(parts[0]!) &&
    /^[A-Za-z0-9_-]+$/.test(parts[1]!) &&
    /^[A-Za-z0-9_-]+$/.test(parts[2]!)
  )
}

function extractCandidateEphemeralTokens(
  rawHeaders: Record<string, string>,
  rawBody: string,
  mediaType: string,
): string[] {
  const candidates = new Set<string>()
  const push = (raw: string) => {
    if (candidates.size >= 32) return
    const trimmed = raw.trim().replace(/^Bearer\s+/i, '').trim()
    if (trimmed.length < 16 || trimmed.length > 8192 || /[\s\r\n\0]/.test(trimmed)) return
    candidates.add(trimmed)
  }

  for (const name of EPHEMERAL_TOKEN_HEADERS) {
    const val = rawHeaders[name]
    if (val) push(val)
  }

  if (rawBody && rawBody.length <= MAX_EPHEMERAL_BODY_SCAN_BYTES) {
    const lowerMedia = mediaType.toLowerCase()
    const trimmedBody = rawBody.trimStart()
    if (lowerMedia.includes('json') || trimmedBody.startsWith('{') || trimmedBody.startsWith('[')) {
      try {
        const parsed = JSON.parse(rawBody) as unknown
        let visited = 0
        const walk = (node: unknown, depth: number) => {
          if (depth > 6 || visited >= 256 || candidates.size >= 32 || !node) return
          visited += 1
          if (Array.isArray(node)) {
            for (const item of node.slice(0, 64)) walk(item, depth + 1)
            return
          }
          if (typeof node === 'object') {
            for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
              if (candidates.size >= 32) break
              if (typeof v === 'string') {
                if (EPHEMERAL_TOKEN_KEY_RE.test(k) || isSignedJwtToken(v)) {
                  push(v)
                }
              } else if (v && typeof v === 'object') {
                walk(v, depth + 1)
              }
            }
          }
        }
        walk(parsed, 0)
      } catch {
        // Not valid JSON; fall through to linear JWT scan below.
      }
    }
  }

  if (rawBody && candidates.size < 32) {
    const sample = rawBody.length > MAX_EPHEMERAL_TEXT_SCAN_BYTES
      ? rawBody.slice(0, MAX_EPHEMERAL_TEXT_SCAN_BYTES)
      : rawBody
    for (const jwt of scanJwtCandidatesLinear(sample)) {
      if (isSignedJwtToken(jwt)) push(jwt)
      if (candidates.size >= 32) break
    }
  }

  return [...candidates]
}

function collectSecrets(req: BrokerHttpRequest, grant: Grant): NamedSecret[] {
  const all: NamedSecret[] = []
  if (grant.personas) all.push(...personaSecrets(grant.personas))
  if (grant.secrets) all.push(...grant.secrets)
  if (req.secrets) all.push(...req.secrets)
  return all
}

export {
  EXTERNAL_APEX_MAX_RPS_CAP,
  EXTERNAL_ORIGIN_MAX_IN_FLIGHT,
  EXTERNAL_ORIGIN_MAX_RPS_CAP,
  isLoopbackOrigin,
  LOOPBACK_ORIGIN_MAX_IN_FLIGHT,
  LOOPBACK_ORIGIN_MAX_RPS_CAP,
}

/**
 * Concrete request broker (the only subclass of the `broker-*.ts` layers). Members that stay here are the
 * HTTP/1 + HTTP/2 exchange hooks, slot acquisition, jar Set-Cookie / CSRF capture, ephemeral-token tracking,
 * and the process-level accessors (`process.env`, HTTP/2 egress, clone-baselined helpers) that the lower
 * layers reach through the constructor or `protected` methods.
 */
export class RequestBroker extends BrokerWsBase implements BrokerPort {
  constructor(options: BrokerOptions = {}) {
    super(options, {
      env: process.env,
      defaultTransport,
      defaultWsTransport,
      egressHttp2: (url, init, policy) => EgressGateway.egressHttp2(url, init, policy),
    })
  }

  protected resolveScopeRunKey(
    req?: Pick<BrokerHttpRequest, 'runId'> & { scopePolicy?: Pick<ScopePolicy, 'runId'> },
    grant?: Pick<Grant, 'scopePolicy'>,
  ): string {
    return normalizeRunKey(req?.runId ?? grant?.scopePolicy?.runId ?? req?.scopePolicy?.runId)
  }

  private storeJarCookiesAndCsrf(
    jar: SessionJar,
    url: URL,
    response: RawHttpResponse,
    mediaType: string,
    vaultCookiesAtRequest?: ReadonlyMap<string, string>,
    storage?: SecondOrderStore,
    wasMutating = false,
  ): { retiredSecrets: NamedSecret[]; transientSecrets: NamedSecret[] } {
    const retiredSecrets: NamedSecret[] = []
    const transientSecrets: NamedSecret[] = []
    const bindOpts = { storage, wasMutating, retiredSecrets, transientSecrets }
    const maxCookies = Math.max(1, Math.min(this.options.maxCookiesPerJar ?? 32, 64))
    const parsedEntries = parseSetCookieHeaderEntries(response.headers, url)
    const csrfPathPrefix = normalizeCookiePath(undefined, url.pathname)
    const csrfMapKey = `${url.origin}\0${csrfPathPrefix}`

    for (const item of parsedEntries) {
      const cookieSlot = `cookie:${item.entry.key}`
      if (item.action === 'delete') {
        this.releaseJarSecretSlot(jar, cookieSlot, retiredSecrets)
        jar.cookies.delete(item.entry.key)
        continue
      }
      const existing = jar.cookies.get(item.entry.key)
      if (!existing && jar.cookies.size >= maxCookies) {
        while (jar.cookies.size >= maxCookies) {
          const oldest = jar.cookies.keys().next().value
          if (oldest === undefined) break
          this.releaseJarSecretSlot(jar, `cookie:${oldest}`, retiredSecrets)
          jar.cookies.delete(oldest)
        }
      }
      // Register/replace secret BEFORE persisting cookie so a redaction-cap overflow fails closed.
      const bound = this.bindJarSecretSlot(
        jar,
        cookieSlot,
        `jar:${jar.session}:${item.entry.name}`,
        item.entry.value,
        bindOpts,
      )
      if (!bound) continue
      item.entry.writeCount = (existing?.writeCount ?? 0) + 1
      item.entry.rotatedFromResponse = true
      item.entry.vaultValueAtWrite = vaultCookiesAtRequest?.get(item.entry.name)
      if (existing) {
        jar.cookies.delete(item.entry.key)
      }
      jar.cookies.set(item.entry.key, item.entry)

      if (csrfCookieNameRegex.test(item.entry.name) && item.entry.value) {
        this.writeJarCsrfToken(jar, csrfMapKey, { value: decodeCsrfValue(item.entry.value), sourceKind: 'cookie', detectedName: item.entry.name }, bindOpts)
      }
    }

    // Response-header CSRF sources (double-submit / Next.js / XSRF variants).
    for (const headerName of ['x-csrf-token', 'x-xsrf-token', 'csrf-token', 'x-csrftoken']) {
      const raw = response.headers[headerName]
      const value = Array.isArray(raw) ? raw[0] : raw
      if (!value || !value.trim()) continue
      this.writeJarCsrfToken(jar, csrfMapKey, { value: decodeCsrfValue(value.trim()), sourceKind: 'header', detectedName: headerName }, bindOpts)
      break
    }

    const bodyCsrf = extractCsrfFromBody(mediaType, response.body ?? '')
    if (bodyCsrf) this.writeJarCsrfToken(jar, csrfMapKey, { ...bodyCsrf, value: decodeCsrfValue(bodyCsrf.value) }, bindOpts, bodyCsrf.value)

    return { retiredSecrets, transientSecrets }
  }

  /**
   * C14: sync a CSRF token observed off the broker wire (browser DOM / XHR header) into the persona's EXISTING jar for
   * `origin` (a page URL scopes it to that path prefix). Returns the stamped generation, or `null` when no jar exists.
   */
  syncObservedCsrfToken(origin: string, persona: JarKeyScope, token: string, source: StoredCsrfToken['sourceKind']): number | null {
    const jar = this.sessionJars.get(resolveJarKey(persona).jarKey), value = decodeCsrfValue(token.trim())
    const url = URL.canParse(origin) ? new URL(origin) : null
    if (!jar || !url || !value) return null
    const bindOpts = { wasMutating: false, retiredSecrets: [], transientSecrets: [] }
    return this.writeJarCsrfToken(jar, `${url.origin}\0${normalizeCookiePath(undefined, url.pathname)}`, { value, sourceKind: source, detectedName: `observed_${source}` }, bindOpts)?.generation ?? null
  }

  /**
   * R2-16: Resolve a read-only `EffectiveTargetLoadPolicy` snapshot for this broker and optional
   * grant/origin list (reflecting injected `targetClassOverride` and effective aggregate caps).
   */
  resolveEffectiveLoadPolicy(options: {
    origins?: readonly string[]
    grant?: Pick<Grant, 'allowLocalLab' | 'maxRpsPerOrigin' | 'getMaxRpsPerOrigin' | 'targetClassOverride'>
    env?: Readonly<Record<string, string | undefined>>
  } = {}): EffectiveTargetLoadPolicy {
    const grant = options.grant
    const requestedRps = grant
      ? (grant.getMaxRpsPerOrigin ? grant.getMaxRpsPerOrigin() : grant.maxRpsPerOrigin)
      : undefined
    return resolveTargetLoadPolicy({
      env: options.env ?? process.env,
      origins: options.origins,
      allowLocalLab: grant?.allowLocalLab,
      targetClassOverride: this.resolveTargetClassOverride(grant),
      requestedMaxRpsPerOrigin: requestedRps,
      externalApexMaxRps: this.options.externalApexMaxRps,
      externalIpMaxRps: this.options.externalIpMaxRps,
      externalIpMaxInFlight: this.options.externalIpMaxInFlight,
      circuit5xxThreshold: this.options.circuit5xxThreshold,
      circuit429Threshold: this.options.circuit429Threshold,
      circuitWindowMs: this.options.circuitWindowMs,
      circuitBackoffBaseMs: this.options.circuitBackoffBaseMs,
      circuitBackoffMaxMs: this.options.circuitBackoffMaxMs,
    })
  }

  protected async acquireSlot(
    origin: string,
    maxRps: number | (() => number),
    signal: AbortSignal,
    bypassConcurrency = false,
    routeTemplate?: RouteScope,
    localLab = false,
    runKey?: string,
    slotOptions?: {
      resolvedIp?: string
      targetClassOverride?: TargetClass
      storage?: SecondOrderStore
      /** Max admission wait: a Retry-After longer than this fails fast with `BrokerThrottled` instead of sleeping. */
      admissionBudgetMs?: number
    },
  ): Promise<() => void> {
    const targetClassOverride = slotOptions?.targetClassOverride ?? this.options.targetClassOverride
    const targetClass = classifyTargetClass(origin, {
      allowLocalLab: localLab,
      targetClassOverride,
    })
    const inFlightCap = resolveBrokerPerOriginConcurrencyCap(origin, localLab, process.env, targetClassOverride)
    const readConfiguredRps = () =>
      resolveBrokerPerOriginRpsCap(
        origin,
        typeof maxRps === 'function' ? maxRps() : maxRps,
        localLab,
        targetClassOverride,
      )
    const apexKey = resolveExternalApexBucketKey(origin, localLab, targetClassOverride)
    let fallbackHostIp: string | null = null
    if (!slotOptions?.resolvedIp && targetClass === 'external') {
      try {
        fallbackHostIp = new URL(origin).hostname
      } catch { /* ignore invalid origin */ }
    }
    const ipKey = targetClass === 'external'
      ? normalizeIpBucketKey(slotOptions?.resolvedIp ?? fallbackHostIp)
      : null
    const readApexRps = () => resolveExternalApexRpsCap(process.env, this.options.externalApexMaxRps)
    const readIpRps = () => resolveExternalIpRpsCap(process.env, this.options.externalIpMaxRps)
    const readIpInFlightCap = () => resolveExternalIpConcurrencyCap(process.env, this.options.externalIpMaxInFlight)
    const telemetryRunId = runKey && runKey !== 'default' ? runKey : null
    const state = this.health(origin, readConfiguredRps())
    if (state.openReason && (!state.openUntil || this.now() < state.openUntil)) {
      throw new BrokerCircuitOpen(origin, state.openReason)
    }
    if (!state.openReason) state.openUntil = undefined
    if (routeTemplate) this.assertRouteCircuit(origin, routeTemplate)

    for (;;) {
      signal.throwIfAborted()
      if (state.openReason && (!state.openUntil || this.now() < state.openUntil)) {
        throw new BrokerCircuitOpen(origin, state.openReason)
      }
      if (routeTemplate) this.assertRouteCircuit(origin, routeTemplate)
      const now = this.now()
      const configuredRps = readConfiguredRps()
      const rps = Math.max(1, Math.min(configuredRps, state.adaptiveRps ?? configuredRps))
      refillTokenBucket(state, rps, now)

      const apexRps = apexKey ? readApexRps() : 0
      const apexBucket = apexKey ? this.acquireAggregateBucket('apex', apexKey, apexRps, now, runKey) : undefined
      const ipRps = ipKey ? readIpRps() : 0
      const ipInFlightCap = ipKey ? readIpInFlightCap() : 0
      const ipBucket = ipKey ? this.acquireAggregateBucket('ip', ipKey, ipRps, now, runKey) : undefined

      const retryAfterWait = state.retryAfterUntil !== undefined ? state.retryAfterUntil - now : 0
      if (slotOptions?.admissionBudgetMs !== undefined && retryAfterWait > slotOptions.admissionBudgetMs) throw new BrokerThrottled(origin, retryAfterWait, 'Retry-After exceeds the admission budget')
      const concurrencyOk = bypassConcurrency || state.inFlight < inFlightCap
      const apexTokensOk = !apexBucket || apexBucket.tokens >= 1
      const ipTokensOk = !ipBucket || ipBucket.tokens >= 1
      const ipConcurrencyOk = bypassConcurrency || !ipBucket || ipBucket.inFlight < ipInFlightCap
      if (retryAfterWait <= 0 && concurrencyOk && state.tokens >= 1 && apexTokensOk && ipTokensOk && ipConcurrencyOk) {
        const wire = acquireOriginWirePermit(telemetryRunId, origin, this.options.originBudgetBreaker, this.originBudgetEmitter(origin, telemetryRunId, slotOptions?.storage, targetClass))
        if (!wire.ok) throw new BrokerCircuitOpen(origin, `pre-dial ${wire.reason}`)
        state.tokens -= 1
        if (apexBucket) apexBucket.tokens -= 1
        if (ipBucket) {
          ipBucket.tokens -= 1
          ipBucket.inFlight += 1
        }
        state.inFlight += 1
        let released = false
        return () => {
          if (released) return
          released = true
          state.inFlight = Math.max(0, state.inFlight - 1)
          if (ipBucket) ipBucket.inFlight = Math.max(0, ipBucket.inFlight - 1)
          wire.settle()
        }
      }

      let waitMs = 40
      let aggregateWaitKind: AggregateBucketKind | null = null
      let aggregateWaitKey: string | null = null
      if (retryAfterWait > 0) {
        waitMs = Math.min(1_000, Math.max(50, retryAfterWait))
      } else {
        const tokenWait = Math.max(
          computeTokenWaitMs(state.tokens, rps),
          apexBucket ? computeTokenWaitMs(apexBucket.tokens, apexRps) : 0,
          ipBucket ? computeTokenWaitMs(ipBucket.tokens, ipRps) : 0,
        )
        if (tokenWait > 0) waitMs = tokenWait
        if (ipBucket && (!ipTokensOk || !ipConcurrencyOk)) {
          aggregateWaitKind = 'ip'
          aggregateWaitKey = ipKey
        } else if (apexBucket && !apexTokensOk) {
          aggregateWaitKind = 'apex'
          aggregateWaitKey = apexKey
        }
      }
      if (aggregateWaitKind && aggregateWaitKey) {
        const dedupeKey = `${aggregateWaitKind}:${aggregateWaitKey}`
        const lastEmitted = this.lastAggregateWaitEventAt.get(dedupeKey) ?? -Infinity
        if (now - lastEmitted >= 500) {
          this.lastAggregateWaitEventAt.set(dedupeKey, now)
          this.emitLoadEvent(
            {
              kind: 'broker.aggregate_cap_wait',
              runId: telemetryRunId,
              origin,
              targetClass,
              bucketKind: aggregateWaitKind,
              bucketKey: aggregateWaitKey,
              waitMs,
              reason: `Pacing request for ${origin} against shared external ${aggregateWaitKind} bucket "${aggregateWaitKey}" (${waitMs}ms).`,
            },
            slotOptions?.storage,
          )
        }
      }
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          signal.removeEventListener('abort', onAbort)
          resolve()
        }, waitMs)
        const onAbort = () => {
          clearTimeout(timer)
          reject(signal.reason)
        }
        signal.addEventListener('abort', onAbort, { once: true })
      })
    }
  }

  private collectVaultSecretDigests(req: BrokerHttpRequest, grant: Grant): Set<string> {
    const digests = new Set<string>()
    const addSecret = (raw: string | undefined) => {
      if (!raw || raw.length < 8) return
      digests.add(sha256Hex(raw))
      const stripped = raw.replace(/^Bearer\s+/i, '').trim()
      if (stripped && stripped !== raw && stripped.length >= 8) {
        digests.add(sha256Hex(stripped))
      }
    }
    for (const s of collectSecrets(req, grant)) addSecret(s.value)
    for (const s of this.getRegisteredSecrets(this.resolveScopeRunKey(req, grant))) addSecret(s.value)
    return digests
  }

  private observeEphemeralResponseTokens(input: {
    req: BrokerHttpRequest
    grant: Grant
    url: URL
    status: number
    rawResponseHeaders: Record<string, string>
    rawBody: string
    mediaType: string
    includePersona: boolean
    personaHandle: string | undefined
    effectiveSecrets: readonly NamedSecret[]
  }): void {
    if (input.status < 200 || input.status >= 400) return
    if (input.includePersona && input.personaHandle) {
      const persona = input.grant.personas?.get(input.personaHandle)
      if (isPrivilegedPersona(input.personaHandle, persona?.roleLabel)) return
    }
    const candidates = extractCandidateEphemeralTokens(input.rawResponseHeaders, input.rawBody, input.mediaType)
    if (candidates.length === 0) return

    const vaultDigests = new Set<string>()
    for (const s of input.effectiveSecrets) {
      if (!s.value || s.value.length < 8) continue
      vaultDigests.add(sha256Hex(s.value))
      const stripped = s.value.replace(/^Bearer\s+/i, '').trim()
      if (stripped && stripped !== s.value && stripped.length >= 8) {
        vaultDigests.add(sha256Hex(stripped))
      }
    }

    const runKey = this.resolveScopeRunKey(input.req, input.grant)
    let runTokens = this.ephemeralTokenDigestsByRun.get(runKey)
    if (!runTokens) {
      while (this.ephemeralTokenDigestsByRun.size >= MAX_EPHEMERAL_RUNS) {
        const oldestRun = this.ephemeralTokenDigestsByRun.keys().next().value
        if (oldestRun === undefined) break
        this.ephemeralTokenDigestsByRun.delete(oldestRun)
      }
      runTokens = new Map()
      this.ephemeralTokenDigestsByRun.set(runKey, runTokens)
    } else {
      // Refresh run LRU order
      this.ephemeralTokenDigestsByRun.delete(runKey)
      this.ephemeralTokenDigestsByRun.set(runKey, runTokens)
    }

    const now = Date.now()
    for (const token of candidates) {
      const digest = sha256Hex(token)
      // H-8: Never allow a Vault/pre-seeded persona secret to enter the ephemeral caller channel.
      if (vaultDigests.has(digest)) continue
      if (runTokens.has(digest)) {
        runTokens.delete(digest)
      } else if (runTokens.size >= MAX_EPHEMERAL_TOKENS_PER_RUN) {
        const oldest = runTokens.keys().next().value
        if (oldest !== undefined) runTokens.delete(oldest)
      }
      runTokens.set(digest, { origin: input.url.origin, observedAt: now })
    }
  }

  protected isEphemeralTokenAuthorized(
    runKey: string,
    tokenDigestSha256: string,
    req: BrokerHttpRequest,
    grant: Grant,
  ): boolean {
    const runTokens = this.ephemeralTokenDigestsByRun.get(runKey)
    if (!runTokens || !runTokens.has(tokenDigestSha256)) return false
    // H-8 defense-in-depth: refuse even if a Vault secret was added/rotated after observation.
    const vaultDigests = this.collectVaultSecretDigests(req, grant)
    if (vaultDigests.has(tokenDigestSha256)) return false
    return true
  }

  protected async executePreparedHttp(
    prepared: ReturnType<RequestBroker['prepareHttpRequest']> | null,
    req: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
    options: {
      bypassConcurrency: boolean
      preResolvedAddresses?: PublicAddress[]
      reauthAttempted?: boolean
      refreshedPersonaHeaders?: Record<string, string>
      raceBurst?: boolean
      raceBarrier?: RaceBarrier
    },
  ): Promise<BrokerExchangeResult> {
    // W2-A: EXCHANGE_PIPELINE -> HOP_PIPELINE (once per redirect hop) -> h1 Transport -> PROJECTORS.
    const hooks = this.h1ExchangeHooks(prepared, req, grant, options)
    return requireExchangeResult(await this.runPipeline({ protocol: 'h1', http: req, grant, signal }, hooks, maxRedirects))
  }

  /**
   * H1 stage hooks (Section 3.2 `appliesTo` includes 'h1'): the brokered HTTP/1.1 exchange with
   * per-hop scope re-admission, CSRF binding, session re-auth retry and redirect following. A
   * `prepared` request (batch / race burst / re-auth retry) skips re-preparation.
   */
  private h1ExchangeHooks(
    preparedInput: ReturnType<RequestBroker['prepareHttpRequest']> | null,
    req: BrokerHttpRequest,
    grant: Grant,
    options: Parameters<RequestBroker['executePreparedHttp']>[4],
  ): ExchangeHooks {
    type Prepared = ReturnType<RequestBroker['prepareHttpRequest']>
    let prepared!: Prepared, initialOrigin!: string, localLab!: boolean, personaHandle!: Prepared['personaHandle']
    let cleanHeaders!: Prepared['cleanHeaders'], secrets!: Prepared['secrets'], followRedirects!: boolean, maxRps!: number
    let timeoutMs!: number, signal!: AbortSignal, ks!: GlobalKillSwitch, started!: number, deadline!: AbortSignal
    let effectivePersona!: Awaited<ReturnType<RequestBroker['resolveEffectivePersonaHeaders']>>
    let personaHeaders!: Prepared['resolvedPersonaHeaders'], url!: URL, jar!: SessionJar | undefined
    let redirectOrigins!: Set<string>, activeMethod!: BrokerHttpRequest['method'], activeBody!: Prepared['preparedBody']
    let activeHeaders!: Record<string, string>, includePersona = false, isCrossOriginHop = false
    let addresses!: PublicAddress[], outboundHeaders!: Record<string, string>, vaultCookies!: Map<string, string>
    let vaultHeaderNames!: ReturnType<typeof injectPersonaHeadersOntoOutbound>['vaultHeaderNames']
    let mergedCookies!: Map<string, string>, jarCookieNames!: string[], vaultCookieNames!: string[]
    let hopBody: string | undefined, injectedCsrfHeaderName: string | undefined, rawBody = ''
    let wireCredentialProvenance!: WireCredentialProvenance, hopRouteTemplate!: RouteScope, telemetryRunId!: string | null
    let hopTargetClass!: TargetClass, response!: RawHttpResponse, obs!: PublicObservation
    const exchangeExtraSecrets: NamedSecret[] = []
    const redirectPaths: string[] = []
    let stripSensitiveHeaders = false
    let stripEntityHeaders = false

    const defaultRps = (grant.tier ?? 1) === 3 ? 3 : defaultMaxRpsPerOrigin
    const deny: (message: string) => never = (message: string): never => {
      this.auditDenied(
        grant,
        url.origin,
        {
          reason: message,
          method: activeMethod,
          path: `${url.pathname}${url.search}`,
          ...(includePersona && personaHandle ? { persona: personaHandle } : {}),
        },
        req.secrets,
      )
      throw new BrokerDenied(message)
    }
    let redirect = 0
    const check = () => {
      ks.assertAllowed(grant.tenantId ?? null)
      deadline.throwIfAborted()
      const hop = this.admissionEngine.admitScopeHop(url, grant, {
        allowQuery: true,
        redirectHop: redirect > 0,
      })
      if (!hop.allowed) {
        this.purgeSessionJars(req.runId ?? grant.scopePolicy?.runId ?? undefined, url.origin)
        deny(hop.reason)
      }
    }
    /**
     * 307/308 preserve the method and body. A state-changing redirect therefore needs a fresh
     * exact-fingerprint authorization for the *target* (origin + method + path/query + body):
     * the approval that covered the first path must never be re-sent to a different one. GET/HEAD
     * redirects stay read-only and are followed without another approval.
     */
    const authorizeRedirectTarget = (target: URL, bodyForHop: string | undefined): void => {
      if (activeMethod === 'GET' || activeMethod === 'HEAD' ||
          (activeMethod === 'OPTIONS' && (activeBody === undefined || activeBody === ''))) return
      const targetPathAndQuery = `${target.pathname}${target.search}`
      const multipart = Array.isArray(req.multipartParts) && req.multipartParts.length > 0
      const hopDecision = this.admissionEngine.admit({
        kind: 'http',
        origin: target.origin,
        method: activeMethod,
        pathAndQuery: targetPathAndQuery,
        headers: activeHeaders,
        normalizedHeaders: activeHeaders,
        checkCallerHeaders: false,
        body: multipart ? undefined : bodyForHop,
        multipartParts: multipart ? req.multipartParts : undefined,
        personaHandle: includePersona ? (personaHandle ?? null) : null,
        scopeHook: req.scopeHook ?? null,
        redirectHop: true,
        isRaceBurst: options.raceBurst === true,
        runId: req.runId,
        assignmentId: req.assignmentId,
      }, grant)
      this.enforceAdmission(
        hopDecision,
        {
          pathAndQuery: targetPathAndQuery,
          ...(includePersona && personaHandle ? { persona: personaHandle } : {}),
          secrets: req.secrets,
          runId: req.runId,
        },
        grant,
      )
    }

    const stages: ExchangeHooks['stages'] = {
      'request-admission': () => {
        prepared = preparedInput ?? this.prepareHttpRequest(req, grant)
      },
      'auth-mutation': async ctx => {
        await this.applyAuthMutationIfNeeded(prepared, req, grant, boundSignal(ctx))
      },
      'session-binding': async ctx => {
        signal = boundSignal(ctx)
        ks = ctx.deps.killSwitch
        ;({ initialOrigin, localLab, personaHandle, cleanHeaders, secrets, followRedirects, maxRps, timeoutMs } = prepared)
        effectivePersona = await this.resolveEffectivePersonaHeaders(
          req, grant, initialOrigin, personaHandle, prepared.resolvedPersonaHeaders, options.refreshedPersonaHeaders, exchangeExtraSecrets, options.raceBurst,
        )
        personaHeaders = effectivePersona.personaHeaders
        url = new URL(prepared.url.href)
        jar = this.getOrCreateSessionJar(req, grant)

        started = Date.now()
        deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
        redirectOrigins = new Set<string>([url.origin])
        activeMethod = req.method
        activeBody = prepared.preparedBody
        activeHeaders = { ...cleanHeaders }
        includePersona = Boolean(personaHeaders && Object.keys(personaHeaders).length > 0)
      },
      'hop-preflight': ctx => {
        redirect = ctx.hop.index
        check()
        redirectOrigins.add(url.origin)
        isCrossOriginHop = url.origin !== initialOrigin
        // Hard invariant: NEVER forward persona credentials across cross-origin redirects.
        if (isCrossOriginHop) {
          includePersona = false
          stripSensitiveHeaders = true
        }
      },
      'dns-pin': async () => {
        addresses = redirect === 0 && options.preResolvedAddresses
          ? options.preResolvedAddresses
          : await this.resolveAndCheckAddresses(
            url.hostname,
            grant,
            deadline,
            url.origin,
            {
              method: activeMethod,
              path: `${url.pathname}${url.search}`,
              ...(includePersona && personaHandle ? { persona: personaHandle } : {}),
              secrets: req.secrets,
            },
            localLab,
          )
        check()
      },
      'credential-injection': () => {
        outboundHeaders = stripRedirectHeaders(activeHeaders, stripSensitiveHeaders, stripEntityHeaders)
        const injected = injectPersonaHeadersOntoOutbound({
          includePersona, personaHeaders, outboundHeaders, stripSensitiveHeaders, crossOriginSensitiveHeaders, setHeader: setHeaderCaseInsensitive,
        })
        const personaCookieRaw = injected.personaCookieRaw
        vaultHeaderNames = injected.vaultHeaderNames
        if (prepared.syntheticAuthHeader && !stripSensitiveHeaders) {
          setHeaderCaseInsensitive(
            outboundHeaders,
            prepared.syntheticAuthHeader.name,
            prepared.syntheticAuthHeader.value,
          )
        }

        if (localLab && req.traceId && !/[\r\n\0]/.test(req.traceId)) {
          outboundHeaders['x-kovo-trace-id'] = req.traceId.slice(0, 128)
        }

        // Merge session jar cookies with Persona Vault cookies.
        // Invariant: the Vault credential wins over a colliding jar cookie UNLESS the jar
        // observed a genuine rotation (2+ Set-Cookie writes for that name), in which case
        // the fresh rotated value supersedes the stale vault cookie.
        const jarCookieByName = selectEligibleJarCookies({
          cookies: jar?.cookies.values(), url, isCrossOriginHop, activeMethod, domainMatches: cookieDomainMatches, pathMatches: cookiePathMatches,
        })
        vaultCookies = personaCookieRaw ? parseCookieHeaderPairs(personaCookieRaw) : new Map<string, string>()
        // A session cookie is the server's handle on one identity. Two different personas presenting
        // the *same* login-minted session cookie are the same server session, so at most one of them
        // can be served its declared scope. Record it, withhold nothing (the credential is the
        // declared persona's own), and mark the exchange evidence-invalid.
        if (personaHandle && vaultCookies.size > 0 &&
          this.notePersonaSessionSharing({
            origin: url.origin,
            persona: personaHandle,
            cookies: vaultCookies,
            runId: this.resolveScopeRunKey(req, grant),
            ...(this.options.storage ?? grant.storage ? { storage: (this.options.storage ?? grant.storage)! } : {}),
          })) {
          // Fail closed: the request would be answered from another persona's session, so both the
          // bytes on the wire and any claim drawn from them belong to the wrong actor. Send nothing.
          deny(`Persona scope mismatch: the credential for "${personaHandle}" is the session of another persona; no request was sent. Re-mint this persona's login before scanning.`)
        }
        const personaUpdatedAtMs = Math.max(
          personaVaultUpdatedAtMs(personaHandle ? grant.personas?.get(personaHandle) : undefined),
          effectivePersona.isolatedMintedAt,
        )
        const jarVaultRefreshedAtMs = jar?.vaultRefreshedAt ?? 0
        ;({ mergedCookies, jarCookieNames, vaultCookieNames } = mergeJarAndVaultCookieMaps({
          jarCookieByName,
          vaultCookies,
          supersedes: (entry, vaultVal) => jarCookieSupersedesVault(entry, vaultVal, personaUpdatedAtMs, jarVaultRefreshedAtMs),
        }))
        if (mergedCookies.size > 0) {
          setHeaderCaseInsensitive(
            outboundHeaders,
            'Cookie',
            [...mergedCookies.entries()].map(([k, v]) => `${k}=${v}`).join('; '),
          )
        }
      },
      'csrf-binding': () => {
        // Automatic CSRF token binding (same-origin only)
        hopBody = activeBody
        let hopContentType: string | undefined
        injectedCsrfHeaderName = undefined
        if (jar && req.csrfBind && !isCrossOriginHop) {
          const cfg = req.csrfBind === true ? {} : req.csrfBind
          let csrfToken: StoredCsrfToken | undefined
          if (cfg.cookieName) {
            const nowTs = Date.now()
            for (const entry of jar.cookies.values()) {
              if (
                cookieDomainMatches(entry, url) &&
                entry.name === cfg.cookieName &&
                cookiePathMatches(url.pathname, entry.path) &&
                !(entry.secure && url.protocol !== 'https:') &&
                !(entry.expiresAt !== undefined && entry.expiresAt <= nowTs)
              ) {
                csrfToken = {
                  value: decodeCsrfValue(entry.value),
                  sourceKind: 'cookie',
                  detectedName: entry.name,
                  updatedAt: nowTs,
                }
                break
              }
            }
          }
          csrfToken ??= this.lookupCsrfToken(jar, url)
          if (!csrfToken) {
            // Fall back to a double-submit cookie supplied by the Persona Vault.
            for (const [name, value] of vaultCookies) {
              if (!csrfCookieNameRegex.test(name) || !value) continue
              csrfToken = {
                value: decodeCsrfValue(value),
                sourceKind: 'vault_cookie',
                detectedName: name,
                updatedAt: Date.now(),
              }
              break
            }
          }
          if (csrfToken) {
            this.registerSecret(
              jar.runId,
              `csrf:${jar.session}:${csrfToken.detectedName ?? 'token'}`,
              csrfToken.value,
              this.options.storage ?? grant.storage,
            )
            const headerName = cfg.headerName ?? (
              (csrfToken.sourceKind === 'cookie' || csrfToken.sourceKind === 'vault_cookie') &&
              csrfToken.detectedName?.toLowerCase() === 'xsrf-token'
                ? 'X-XSRF-TOKEN'
                : 'X-CSRF-Token'
            )
            const hasHeaderAlready = Object.keys(outboundHeaders).some(k => k.toLowerCase() === headerName.toLowerCase())
            if (!hasHeaderAlready && !/[\r\n\0]/.test(headerName)) {
              outboundHeaders[headerName.toLowerCase()] = csrfToken.value
              injectedCsrfHeaderName = headerName.toLowerCase()
            }
            if (activeMethod === 'POST' || activeMethod === 'PUT' || activeMethod === 'PATCH' || activeMethod === 'DELETE') {
              const ct = Object.entries(outboundHeaders)
                .find(([k]) => k.toLowerCase() === 'content-type')?.[1]?.toLowerCase() ?? ''
              if (ct.includes('application/x-www-form-urlencoded')) {
                const fieldName = cfg.fieldName ?? csrfToken.detectedName ?? '_csrf'
                const params = new URLSearchParams(hopBody ?? '')
                if (!params.has(fieldName)) {
                  params.set(fieldName, csrfToken.value)
                  hopBody = params.toString()
                }
              } else if (ct.includes('application/json') && (cfg.fieldName || csrfToken.sourceKind === 'json')) {
                const fieldName = cfg.fieldName ?? csrfToken.detectedName ?? 'csrfToken'
                try {
                  const parsed = hopBody ? JSON.parse(hopBody) as unknown : {}
                  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                    const rec = parsed as Record<string, unknown>
                    if (!(fieldName in rec)) {
                      rec[fieldName] = csrfToken.value
                      hopBody = JSON.stringify(rec)
                    }
                  }
                } catch {
                  // Leave malformed JSON body untouched
                }
              } else if (ct.includes('multipart/form-data') && req.multipartParts?.length) {
                // Multipart CSRF injection: re-encode with an extra field part (deterministic boundary).
                const fieldName = cfg.fieldName ?? csrfToken.detectedName ?? '_csrf'
                if (!req.multipartParts.some(part => part.name === fieldName)) {
                  const encoded = encodeMultipartParts([
                    ...req.multipartParts,
                    { name: fieldName, contentType: 'text/plain', content: csrfToken.value },
                  ])
                  hopBody = encoded.body
                  hopContentType = encoded.contentType
                }
              }
            }
          }
        }
        if (hopContentType) {
          for (const existingKey of Object.keys(outboundHeaders)) {
            if (existingKey.toLowerCase() === 'content-type') delete outboundHeaders[existingKey]
          }
          outboundHeaders['content-type'] = hopContentType
        }

        wireCredentialProvenance = buildWireCredentialProvenance({
          outboundHeaders,
          vaultHeaderNames,
          vaultCookieNames,
          jarCookieNames,
          mergedCookieNames: [...mergedCookies.keys()],
          injectedCsrfHeaderName,
          personaHandle: includePersona ? (personaHandle ?? null) : null,
          session: jar ? jar.session : null,
          authMutated: Boolean(req.authMutation),
          ephemeralObservedAuth: prepared.ephemeralObservedAuth,
        })
      },
      'rate-limit-lease': async ctx => {
        hopRouteTemplate = routeScopeForHop(activeMethod, url.pathname, outboundHeaders)
        const chosenAddress = addresses.find(a => a.family === 4) ?? addresses[0]
        const targetClassOverride = this.resolveTargetClassOverride(grant)
        hopTargetClass = classifyTargetClass(url.origin, {
          allowLocalLab: localLab,
          targetClassOverride,
        })
        const scopeRunKey = this.resolveScopeRunKey(req, grant)
        telemetryRunId = scopeRunKey === 'default' ? null : scopeRunKey
        ctx.hop.release = await this.admitWithinBudget(url.origin, signal, deadline, () => this.acquireSlot(url.origin, () => resolveGrantMaxRps(grant, maxRps || defaultRps),
          deadline, options.bypassConcurrency, hopRouteTemplate, localLab, scopeRunKey, { resolvedIp: chosenAddress?.address, targetClassOverride, storage: grant.storage, admissionBudgetMs: timeoutMs }))
        deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]) // wire clock starts after admission
        ctx.hop.method = activeMethod
        ctx.hop.wire = {
          protocol: 'h1',
          url,
          address: chosenAddress,
          deadline,
          auditOrigin: url.origin,
          options: {
            method: activeMethod,
            headers: outboundHeaders,
            body: hopBody,
            maxBodyBytes: Math.min(req.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes),
            readBody: true,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            tenantId: grant.tenantId ?? null,
            killSwitch: ks,
            ...(options.raceBarrier ? { raceBarrier: options.raceBarrier } : {}),
          },
        }
      },
      'response-capture': ctx => {
        response = httpResponse(ctx)
        check()
        grant.audit('observed', url.origin, response.status)
        if (!isServerActionApplicationError(response.status, isServerActionPost(ctx.hop.method, cleanHeaders))) this.recordStatus(url.origin, response.status, grant.audit, {
          routeTemplate: hopRouteTemplate,
          headers: response.headers,
          configuredRps: resolveGrantMaxRps(grant, maxRps || defaultRps),
          probeClass: req.probeClass,
          runId: telemetryRunId,
          targetClass: hopTargetClass,
          storage: grant.storage,
        })

        const requestOriginHeader = cleanHeaders.origin
        obs = observed(initialOrigin, url, response, this.options.source ?? 'public response', requestOriginHeader)
      },
      'session-refresh': async ctx => {
        // Session-expiry auto-refresh (401, pre-redirect 3xx login redirect, 403 session-expired, Clerk signed-out):
        // invoke the rate-limited persona re-auth callback once, then retry with fresh Vault credentials.
        if (
          includePersona &&
          personaHandle &&
          !req.authMutation &&
          !options.reauthAttempted &&
          (effectivePersona.isolatedKey ? this.mintIsolatedSessionHandler : this.reauthHandler) &&
          !deadline.aborted &&
          this.shouldAutoReauthOnResponse(response, url, personaHandle, grant)
        ) {
          const refreshed = await this.refreshPersonaHeadersForRetry({
            req, grant, initialOrigin, urlOrigin: url.origin, personaHandle, isolatedKey: effectivePersona.isolatedKey, jar,
          })
          if (refreshed.ok) {
            const refreshedPrepared = { ...prepared, secrets: collectSecrets(req, grant) }
            ctx.result = await this.executePreparedHttp(refreshedPrepared, req, grant, signal, {
              ...options,
              reauthAttempted: true,
              ...(refreshed.rebuilt ? { refreshedPersonaHeaders: refreshed.rebuilt } : {}),
            })
            ctx.meta.shortCircuit = { by: 'session-refresh', reason: 'persona re-authenticated; exchange retried once' }
          }
        }
      },
      'cookie-jar-capture': () => {
        if (jar) {
          const jarDelta = this.storeJarCookiesAndCsrf(
            jar,
            url,
            response,
            obs.mediaType,
            vaultCookies,
            this.options.storage ?? grant.storage,
            this.isMutatingMethod(activeMethod, hopBody ?? activeBody),
          )
          exchangeExtraSecrets.push(...jarDelta.retiredSecrets, ...jarDelta.transientSecrets)
        }
      },
      'redirect-follow': ctx => {
        // A 3xx without `Location` (e.g. a Next.js Server Action 303 + `x-action-redirect`) is not followable: it is the
        // final recorded exchange (an in-band denial/redirect signal), never a transport/tool error.
        if (followRedirects && [301, 302, 303, 307, 308].includes(response.status) && response.headers.location) {
          const location = response.headers.location
          if (redirect === maxRedirects) {
            return deny('The response could not be followed within the redirect limit.')
          }
          try {
            url = new URL(location, url)
          } catch {
            return deny('The redirect destination is invalid.')
          }
          // Local-lab containment: Tier-3 auto-approval is bound to the isolated lab origin, so a
          // redirect must never carry it to an external host — even if that host was (mis)scoped.
          if (localLab && !isLocalLabAutoApprovalOrigin(url.origin)) {
            return deny('Local-lab requests may not follow redirects outside the isolated lab network.')
          }
          const targetOrigin = url.origin
          const nextIsCrossOrigin = targetOrigin !== initialOrigin
          const nextIsPostToGet =
            (response.status === 301 || response.status === 302 || response.status === 303) &&
            activeMethod === 'POST'
          if (response.status === 301 || response.status === 302 || response.status === 303) {
            activeMethod = 'GET'
            activeBody = undefined
          } else {
            // 307/308 re-send the same method and body. Re-authorize the exact redirect target before
            // a single byte is sent there; fail closed with the target in BrokerApprovalRequired.
            authorizeRedirectTarget(url, hopBody ?? activeBody)
          }
          activeHeaders = stripRedirectHeaders(activeHeaders, nextIsCrossOrigin, nextIsPostToGet)
          stripSensitiveHeaders ||= nextIsCrossOrigin
          stripEntityHeaders ||= nextIsPostToGet
          redirectPaths.push(`${url.pathname}${url.search}`)
          ctx.hop.next = 'redirect'
        }
      },
      'second-order-canary-scan': () => {
        rawBody = response.body ?? ''
        const secondOrderStorage = this.options.storage ?? grant.storage
        if (secondOrderStorage && req.runId && rawBody) {
          scanSecondOrderMarkers({ text: rawBody, runId: req.runId, assignmentId: req.assignmentId, origin: url.origin, endpoint: url.pathname + url.search, persona: personaHandle ?? null, storage: secondOrderStorage })
        }
      },
      'redaction-projection': ctx => {
        const effectiveSecrets: NamedSecret[] = [
          ...secrets,
          ...this.getRegisteredSecrets(this.resolveScopeRunKey(req, grant)),
          ...exchangeExtraSecrets,
        ]
        // Structural evidence must be captured from the pre-redaction bytes: redaction is correct
        // for logs/LLMs but erases what a disclosure verifier needs. Only bounded fingerprints leave
        // this scope; raw values stay in memory for the duration of the scan.
        const rawResponseHeaders = normalizeHeaders(response.headers)
        this.observeEphemeralResponseTokens({ req, grant, url, status: response.status, rawResponseHeaders, rawBody, mediaType: obs.mediaType, includePersona, personaHandle, effectiveSecrets })
        if (req.onRawResponse) {
          try { req.onRawResponse({ body: rawBody, headers: { ...rawResponseHeaders } }) } catch { /* host hook must never abort exchange */ }
        }
        const secretMatches = collectExchangeSecretMatches(rawBody, rawResponseHeaders, effectiveSecrets)
        const safeBody = redact(rawBody, effectiveSecrets)
        const bodySha256 = createHash('sha256').update(safeBody).digest('hex')
        const scrubbedReqHeaders = redactHeaders(normalizeHeaders(outboundHeaders), effectiveSecrets)
        if (injectedCsrfHeaderName && injectedCsrfHeaderName in scrubbedReqHeaders) {
          scrubbedReqHeaders[injectedCsrfHeaderName] = '[redacted]'
        }
        ctx.result = {
          origin: initialOrigin, finalOrigin: url.origin, redirectOrigins: [...redirectOrigins],
          finalPathAndQuery: redact(`${url.pathname}${url.search}`, effectiveSecrets),
          redirectPaths: redirectPaths.map(p => redact(p, effectiveSecrets)),
          method: req.method, pathAndQuery: redact(req.pathAndQuery, effectiveSecrets),
          personaHandle: personaHandle ?? null, status: response.status, mediaType: obs.mediaType,
          reqHeaders: scrubbedReqHeaders, respHeaders: redactHeaders(rawResponseHeaders, effectiveSecrets),
          setCookies: parseSetCookies(response.headers), bodyPreview: safeBody.slice(0, bodyPreviewLimit),
          body: safeBody, bodySha256, bodyBytes: response.bodyBytes ?? Buffer.byteLength(rawBody),
          bodyTruncated: Boolean(response.bodyTruncated), durationMs: Date.now() - started,
          wireCredentialProvenance, credentialFingerprint: computeWireCredentialFingerprint(outboundHeaders, personaHandle ?? null, wireCredentialProvenance), principalCredentialFingerprint: computeCredentialFingerprint(outboundHeaders), ...(response.egressIp ? { egressIp: response.egressIp } : {}), secretMatches, ...(response.tls ? { tls: response.tls } : {}), observation: obs,
        }
      },
    }
    // Per-request timeouts abort `deadline` while the run/caller `signal` stays active; count them
    // as origin transport failures so unresponsive origins trip the breaker cleanly. Only skip
    // when the run/caller/kill-switch aborted or tripped.
    const onWireError = (_ctx: ExchangeCtx, err: unknown): void => {
      if (!signal.aborted && !(err instanceof KillSwitchTrippedError)) {
        this.recordTransportFailure(url.origin, grant.audit, {
          runId: telemetryRunId,
          targetClass: hopTargetClass,
          storage: grant.storage, err,
        })
      }
    }
    return { stages, onWireError, onHopLimit: () => deny('The response exceeded the redirect limit.') }
  }

  private async executeHttpInternal(
    req: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
    bypassConcurrency: boolean,
  ): Promise<BrokerExchangeResult> {
    return this.executePreparedHttp(null, req, grant, signal, { bypassConcurrency })
  }

  async executeHttp(req: BrokerHttpRequest, grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult> {
    return this.executeHttpInternal(req, grant, signal, false)
  }

  /**
   * R2-08: Execute a bounded state-restore/cleanup HTTP request with an independent short
   * timeout signal so an aborted or timed-out caller signal does not prevent target restoration.
   *
   * Target-safety invariant: routes through the exact same `prepareHttpRequest` +
   * `executePreparedHttp` pipeline (ScopePolicy, Tier-3 approval/lease gates, kill-switch,
   * SSRF/DNS pinning, persona allowlists, and audit logging) — NEVER bypasses scope or approval.
   */
  async executeCleanupHttp(
    req: BrokerHttpRequest,
    grant: Grant,
    options: { timeoutMs?: number; bypassConcurrency?: boolean } = {},
  ): Promise<BrokerExchangeResult> {
    const boundedTimeoutMs = Math.max(500, Math.min(options.timeoutMs ?? 5_000, 10_000))
    const cleanupSignal = AbortSignal.timeout(boundedTimeoutMs)
    const cleanupReq: BrokerHttpRequest = {
      ...req,
      sessionGroupRole: req.sessionGroupRole ?? 'cleanup',
      timeoutMs: boundedTimeoutMs,
    }
    return this.executeHttpInternal(cleanupReq, grant, cleanupSignal, options.bypassConcurrency ?? true)
  }

  /**
   * C-1: Canonical brokered HTTP/2 exchange enforcing kill-switch, RequestAdmissionEngine,
   * pinned DNS + SSRF checks, per-origin slot acquisition & concurrency/RPS caps, circuit breaker,
   * audit logging (`allowed` / `observed`), persona/jar credential binding + `wireCredentialProvenance`
   * (`H-14`), transport proxy/mTLS/UA header policy, and hop-by-hop header stripping.
   */
  async executeHttp2Exchange(
    req: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
    internalOptions: { reauthAttempted?: boolean; refreshedPersonaHeaders?: Record<string, string> } = {},
  ): Promise<BrokerExchangeResult> {
    // W2-A: EXCHANGE_PIPELINE -> HOP_PIPELINE (single hop) -> h2 Transport -> PROJECTORS.
    const hooks = this.h2ExchangeHooks(req, grant, internalOptions)
    return requireExchangeResult(await this.runPipeline({ protocol: 'h2', http: req, grant, signal }, hooks, 0))
  }

  /** H2 stage hooks (Section 3.2 `appliesTo` includes 'h2'): the single-hop C-1 HTTP/2 exchange. */
  private h2ExchangeHooks(
    req: BrokerHttpRequest,
    grant: Grant,
    internalOptions: { reauthAttempted?: boolean; refreshedPersonaHeaders?: Record<string, string> },
  ): ExchangeHooks {
    type Prepared = ReturnType<RequestBroker['prepareHttpRequest']>
    let prepared!: Prepared, initialOrigin!: string, localLab!: boolean, personaHandle!: Prepared['personaHandle']
    let cleanHeaders!: Prepared['cleanHeaders'], secrets!: Prepared['secrets'], maxRps!: number, timeoutMs!: number
    let ks!: GlobalKillSwitch, started!: number, deadline!: AbortSignal, url!: URL, jar!: SessionJar | undefined
    let effectivePersona!: Awaited<ReturnType<RequestBroker['resolveEffectivePersonaHeaders']>>
    let personaHeaders!: Prepared['resolvedPersonaHeaders'], includePersona = false
    let addresses!: PublicAddress[], outboundHeaders!: Record<string, string>, vaultCookies!: Map<string, string>
    let wireCredentialProvenance!: WireCredentialProvenance, hopRouteTemplate!: RouteScope, telemetryRunId!: string | null
    let hopTargetClass!: TargetClass, response!: RawHttpResponse, obs!: PublicObservation, rawBody = ''
    const h2ExtraSecrets: NamedSecret[] = []
    const defaultRps = (grant.tier ?? 1) === 3 ? 3 : defaultMaxRpsPerOrigin

    const deny: (message: string) => never = (message: string): never => {
      this.auditDenied(
        grant,
        url.origin,
        {
          reason: message,
          method: req.method,
          path: `${url.pathname}${url.search}`,
          ...(includePersona && personaHandle ? { persona: personaHandle } : {}),
        },
        req.secrets,
      )
      throw new BrokerDenied(message)
    }

    const stages: ExchangeHooks['stages'] = {
      'request-admission': () => {
        prepared = this.prepareHttpRequest(req, grant, { kind: 'http2' })
      },
      'auth-mutation': async ctx => {
        await this.applyAuthMutationIfNeeded(prepared, req, grant, boundSignal(ctx))
      },
      'session-binding': async ctx => {
        ks = ctx.deps.killSwitch
        ;({ initialOrigin, localLab, personaHandle, cleanHeaders, secrets, maxRps, timeoutMs } = prepared)
        url = new URL(prepared.url.href)
        effectivePersona = await this.resolveEffectivePersonaHeaders(
          req, grant, initialOrigin, personaHandle, prepared.resolvedPersonaHeaders, internalOptions.refreshedPersonaHeaders, h2ExtraSecrets,
        )
        personaHeaders = effectivePersona.personaHeaders
        includePersona = Boolean(personaHeaders && Object.keys(personaHeaders).length > 0)
        jar = this.getOrCreateSessionJar(req, grant)

        started = Date.now()
        deadline = AbortSignal.any([boundSignal(ctx), AbortSignal.timeout(timeoutMs)])
      },
      'hop-preflight': () => {
        ks.assertAllowed(grant.tenantId ?? null)
        deadline.throwIfAborted()
      },
      'dns-pin': async () => {
        addresses = await this.resolveAndCheckAddresses(
          url.hostname,
          grant,
          deadline,
          url.origin,
          {
            method: req.method,
            path: `${url.pathname}${url.search}`,
            ...(includePersona && personaHandle ? { persona: personaHandle } : {}),
            secrets: req.secrets,
          },
          localLab,
        )
      },
      'credential-injection': () => {
        // Build outbound HTTP/2 headers with transport UA/authorized profile & hop-by-hop stripping.
        outboundHeaders = {}
        const connectionListed = new Set<string>()
        for (const [k, v] of Object.entries(cleanHeaders)) {
          if (k.toLowerCase() === 'connection') {
            for (const token of v.split(',')) {
              const name = token.trim().toLowerCase()
              if (name) connectionListed.add(name)
            }
          }
        }
        for (const [k, v] of Object.entries(cleanHeaders)) {
          if (k.trimStart().startsWith(':')) continue
          const lower = k.toLowerCase()
          if (lower === 'host' || H2_HOP_BY_HOP_HEADERS.has(lower) || connectionListed.has(lower)) continue
          outboundHeaders[lower] = v
        }
        if (this.transportConfig.headerProfile?.userAgent && !('user-agent' in outboundHeaders)) {
          outboundHeaders['user-agent'] = this.transportConfig.headerProfile.userAgent
        }
        for (const [k, v] of Object.entries(this.transportConfig.headerProfile?.headers ?? {})) {
          const lower = k.toLowerCase()
          if (!(lower in outboundHeaders) && !H2_HOP_BY_HOP_HEADERS.has(lower)) {
            outboundHeaders[lower] = v
          }
        }
        if (!('user-agent' in outboundHeaders)) {
          outboundHeaders['user-agent'] = 'Kovo/2 defensive evidence review'
        }
        if (!('accept' in outboundHeaders)) {
          outboundHeaders.accept = 'text/html, application/json;q=0.9, */*;q=0.1'
        }
        if (!('accept-encoding' in outboundHeaders)) {
          outboundHeaders['accept-encoding'] = 'gzip, deflate, br'
        }
        if (prepared.preparedBody !== undefined && !('content-type' in outboundHeaders)) {
          outboundHeaders['content-type'] = 'application/json'
        }
        if (localLab && req.traceId && !/[\r\n\0]/.test(req.traceId)) {
          outboundHeaders['x-kovo-trace-id'] = req.traceId.slice(0, 128)
        }

        const { personaCookieRaw, vaultHeaderNames } = injectPersonaHeadersOntoOutbound({
          includePersona, personaHeaders, outboundHeaders, stripSensitiveHeaders: false, setHeader: setHeaderCaseInsensitive,
        })
        if (prepared.syntheticAuthHeader) {
          outboundHeaders[prepared.syntheticAuthHeader.name.toLowerCase()] = prepared.syntheticAuthHeader.value
        }

        const jarCookieByName = selectEligibleJarCookies({
          cookies: jar?.cookies.values(), url, isCrossOriginHop: false, activeMethod: req.method, domainMatches: cookieDomainMatches, pathMatches: cookiePathMatches,
        })
        vaultCookies = personaCookieRaw ? parseCookieHeaderPairs(personaCookieRaw) : new Map<string, string>()
        if (personaHandle && vaultCookies.size > 0 &&
          this.notePersonaSessionSharing({
            origin: url.origin,
            persona: personaHandle,
            cookies: vaultCookies,
            runId: this.resolveScopeRunKey(req, grant),
            ...(this.options.storage ?? grant.storage ? { storage: (this.options.storage ?? grant.storage)! } : {}),
          })) {
          deny(`Persona scope mismatch: the credential for "${personaHandle}" is the session of another persona; no request was sent. Re-mint this persona's login before scanning.`)
        }
        const personaUpdatedAtMs = Math.max(
          personaVaultUpdatedAtMs(personaHandle ? grant.personas?.get(personaHandle) : undefined),
          effectivePersona.isolatedMintedAt,
        )
        const jarVaultRefreshedAtMs = jar?.vaultRefreshedAt ?? 0
        const { mergedCookies, jarCookieNames, vaultCookieNames } = mergeJarAndVaultCookieMaps({
          jarCookieByName,
          vaultCookies,
          supersedes: (entry, vaultVal) => jarCookieSupersedesVault(entry, vaultVal, personaUpdatedAtMs, jarVaultRefreshedAtMs),
        })
        if (mergedCookies.size > 0) {
          setHeaderCaseInsensitive(
            outboundHeaders,
            'Cookie',
            [...mergedCookies.entries()].map(([k, v]) => `${k}=${v}`).join('; '),
          )
        }

        wireCredentialProvenance = buildWireCredentialProvenance({
          outboundHeaders,
          vaultHeaderNames,
          vaultCookieNames,
          jarCookieNames,
          mergedCookieNames: [...mergedCookies.keys()],
          personaHandle: includePersona ? (personaHandle ?? null) : null,
          session: jar ? jar.session : null,
          authMutated: Boolean(req.authMutation),
          ephemeralObservedAuth: prepared.ephemeralObservedAuth,
        })
      },
      'rate-limit-lease': async ctx => {
        hopRouteTemplate = routeScopeForHop(req.method, url.pathname, outboundHeaders)
        const chosenAddress = addresses.find(a => a.family === 4) ?? addresses[0]
        const targetClassOverride = this.resolveTargetClassOverride(grant)
        hopTargetClass = classifyTargetClass(url.origin, {
          allowLocalLab: localLab,
          targetClassOverride,
        })
        const scopeRunKey = this.resolveScopeRunKey(req, grant)
        telemetryRunId = scopeRunKey === 'default' ? null : scopeRunKey
        ctx.hop.release = await this.admitWithinBudget(url.origin, boundSignal(ctx), deadline, () => this.acquireSlot(url.origin, () => resolveGrantMaxRps(grant, maxRps || defaultRps),
          deadline, false, hopRouteTemplate, localLab, scopeRunKey, { resolvedIp: chosenAddress?.address, targetClassOverride, storage: grant.storage, admissionBudgetMs: timeoutMs }))
        deadline = AbortSignal.any([boundSignal(ctx), AbortSignal.timeout(timeoutMs)]) // wire clock starts after admission

        const maxResponseBytes = Math.min(req.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes)
        ctx.hop.method = req.method
        ctx.hop.wire = {
          protocol: 'h2',
          url,
          address: chosenAddress,
          addresses,
          deadline,
          auditOrigin: url.origin,
          allowLocalLab: localLab,
          timeoutMs,
          maxResponseBytes,
          options: {
            method: req.method,
            headers: outboundHeaders,
            body: prepared.preparedBody,
            maxBodyBytes: maxResponseBytes,
            readBody: true,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            tenantId: grant.tenantId ?? null,
            killSwitch: ks,
          },
        }
      },
      'response-capture': ctx => {
        response = httpResponse(ctx)
        ks.assertAllowed(grant.tenantId ?? null)
        deadline.throwIfAborted()
        grant.audit('observed', url.origin, response.status)
        if (!isServerActionApplicationError(response.status, isServerActionPost(ctx.hop.method, cleanHeaders))) this.recordStatus(url.origin, response.status, grant.audit, {
          routeTemplate: hopRouteTemplate,
          headers: response.headers,
          configuredRps: resolveGrantMaxRps(grant, maxRps || defaultRps),
          probeClass: req.probeClass,
          runId: telemetryRunId,
          targetClass: hopTargetClass,
          storage: grant.storage,
        })

        const requestOriginHeader = cleanHeaders.origin
        obs = observed(initialOrigin, url, response, this.options.source ?? 'public response', requestOriginHeader)
      },
      'session-refresh': async ctx => {
        // Session-expiry auto-refresh on HTTP/2: invoke rate-limited persona re-auth once, then retry.
        if (
          includePersona &&
          personaHandle &&
          !req.authMutation &&
          !internalOptions.reauthAttempted &&
          (effectivePersona.isolatedKey ? this.mintIsolatedSessionHandler : this.reauthHandler) &&
          !deadline.aborted &&
          this.shouldAutoReauthOnResponse(response, url, personaHandle, grant)
        ) {
          const refreshed = await this.refreshPersonaHeadersForRetry({
            req, grant, initialOrigin, urlOrigin: url.origin, personaHandle, isolatedKey: effectivePersona.isolatedKey, jar,
          })
          if (refreshed.ok) {
            ctx.result = await this.executeHttp2Exchange(req, grant, ctx.request.signal, {
              reauthAttempted: true,
              ...(refreshed.rebuilt ? { refreshedPersonaHeaders: refreshed.rebuilt } : {}),
            })
            ctx.meta.shortCircuit = { by: 'session-refresh', reason: 'persona re-authenticated; exchange retried once' }
          }
        }
      },
      'cookie-jar-capture': () => {
        if (jar) {
          const jarDelta = this.storeJarCookiesAndCsrf(
            jar,
            url,
            response,
            obs.mediaType,
            vaultCookies,
            this.options.storage ?? grant.storage,
            this.isMutatingMethod(req.method, prepared.preparedBody),
          )
          h2ExtraSecrets.push(...jarDelta.retiredSecrets, ...jarDelta.transientSecrets)
        }
      },
      'second-order-canary-scan': () => {
        rawBody = response.body ?? ''
        const secondOrderStorage = this.options.storage ?? grant.storage
        if (secondOrderStorage && req.runId && rawBody) {
          scanSecondOrderMarkers({ text: rawBody, runId: req.runId, assignmentId: req.assignmentId, origin: url.origin, endpoint: url.pathname + url.search, persona: personaHandle ?? null, storage: secondOrderStorage })
        }
      },
      'redaction-projection': ctx => {
        const effectiveSecrets: NamedSecret[] = [
          ...secrets,
          ...this.getRegisteredSecrets(this.resolveScopeRunKey(req, grant)),
          ...h2ExtraSecrets,
        ]
        const rawResponseHeaders = normalizeHeaders(response.headers)
        this.observeEphemeralResponseTokens({ req, grant, url, status: response.status, rawResponseHeaders, rawBody, mediaType: obs.mediaType, includePersona, personaHandle, effectiveSecrets })
        if (req.onRawResponse) {
          try { req.onRawResponse({ body: rawBody, headers: { ...rawResponseHeaders } }) } catch { /* host hook must never abort exchange */ }
        }
        const secretMatches = collectExchangeSecretMatches(rawBody, rawResponseHeaders, effectiveSecrets)
        const safeBody = redact(rawBody, effectiveSecrets)
        const bodySha256 = createHash('sha256').update(safeBody).digest('hex')
        const scrubbedReqHeaders = redactHeaders(normalizeHeaders(outboundHeaders), effectiveSecrets)

        ctx.result = {
          origin: initialOrigin, finalOrigin: url.origin, redirectOrigins: [url.origin],
          finalPathAndQuery: redact(`${url.pathname}${url.search}`, effectiveSecrets), redirectPaths: [],
          method: req.method, pathAndQuery: redact(req.pathAndQuery, effectiveSecrets),
          personaHandle: personaHandle ?? null, status: response.status, mediaType: obs.mediaType,
          reqHeaders: scrubbedReqHeaders, respHeaders: redactHeaders(rawResponseHeaders, effectiveSecrets),
          setCookies: parseSetCookies(response.headers), bodyPreview: safeBody.slice(0, bodyPreviewLimit),
          body: safeBody, bodySha256, bodyBytes: response.bodyBytes ?? Buffer.byteLength(rawBody),
          bodyTruncated: Boolean(response.bodyTruncated), durationMs: Date.now() - started,
          wireCredentialProvenance, credentialFingerprint: computeWireCredentialFingerprint(outboundHeaders, personaHandle ?? null, wireCredentialProvenance), principalCredentialFingerprint: computeCredentialFingerprint(outboundHeaders), ...(response.egressIp ? { egressIp: response.egressIp } : {}), secretMatches, ...(response.tls ? { tls: response.tls } : {}), observation: obs,
        }
      },
    }
    const onWireError = (ctx: ExchangeCtx, err: unknown): void => {
      if (!boundSignal(ctx).aborted && !(err instanceof KillSwitchTrippedError)) {
        this.recordTransportFailure(url.origin, grant.audit, {
          runId: telemetryRunId,
          targetClass: hopTargetClass,
          storage: grant.storage, err,
        })
      }
    }
    return { stages, onWireError, onHopLimit: null }
  }

  /** `KOVO_OFFLINE=1` gate shared by public-root discovery and DNS inspection (read at call time). */
  protected isOfflineMode(): boolean {
    return process.env.KOVO_OFFLINE === '1'
  }

  /** Persona, grant, and request secrets for one exchange (`collectSecrets`, kept here with its clone-baseline entry). */
  protected collectRequestSecrets(req: BrokerHttpRequest, grant: Grant): NamedSecret[] {
    return collectSecrets(req, grant)
  }

  /** Dangling-CNAME provider table read by `inspectDns` (the table itself stays in this module). */
  protected danglingCnameSignatures(): typeof danglingCnameProviders {
    return danglingCnameProviders
  }
}
