/**
 * Request broker: the single egress chokepoint for scanner HTTP / HTTP2 / WebSocket exchanges.
 *
 * `RequestBroker` is the concrete class; its behavior is layered across `broker-*.ts` base classes
 * (recording -> jar -> admission -> http -> race -> ws). This module also re-exports every public symbol
 * that moved into those modules, so existing `./broker.ts` imports keep working unchanged.
 */
import {
  type ApprovalPolicy, type ApprovedEndpointPattern, type CapabilityTier,
} from '../../../domain.ts'
import { EgressGateway } from '../egress/gateway.ts'
import { bindRawWirePath, rawWirePathOf } from '../egress/gateway-http1.ts'
import { type StateChangeApprovalContext } from './approval-judge.ts'
import { type CanaryBroker, type SecondOrderStore } from './canary-broker.ts'
import { personaSecrets, type ResolvedPersona } from '../custody/vault.ts'
import {
  type IsolatedPersonaSession, type MintIsolatedSessionHandler, type MintIsolatedSessionInput,
} from '../../broker-session-isolation.ts'
import { type NamedSecret } from '../../redact.ts'
import {
  type AggregateBucketKind, classifyTargetClass, type EffectiveTargetLoadPolicy, EXTERNAL_APEX_MAX_RPS_CAP,
  EXTERNAL_ORIGIN_MAX_IN_FLIGHT, EXTERNAL_ORIGIN_MAX_RPS_CAP, isLoopbackOrigin, LOOPBACK_ORIGIN_MAX_IN_FLIGHT,
  LOOPBACK_ORIGIN_MAX_RPS_CAP, normalizeIpBucketKey, resolveBrokerPerOriginConcurrencyCap,
  resolveBrokerPerOriginRpsCap, resolveExternalApexBucketKey, resolveExternalApexRpsCap,
  resolveExternalIpConcurrencyCap, resolveExternalIpRpsCap, resolveTargetLoadPolicy, type TargetClass,
} from '../../target-load-policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { RequestAdmissionEngine } from './request-admission.ts'
import { type GlobalKillSwitch } from '../../kill-switch.ts'
import { extractTlsMetadata, RaceBarrier, type TransportConfig } from './transport.ts'
import { requireExchangeResult } from './pipeline.ts'
import type { BrokerPort, PipelineTrace, Protocol } from './spi.ts'
import { acquireOriginWirePermit, type OriginBudgetBreakerConfig } from './origin-budget-breaker.ts'
import { computeTokenWaitMs, refillTokenBucket } from './broker-admission-helpers.ts'
import { resolveJarKey } from './broker-jar.ts'
import type { DnsRecordResolver, TlsInspector } from './broker-race.ts'
import {
  type BrokerAuditMeta, BrokerCircuitOpen, BrokerDenied, type BrokerExchangeResult, type BrokerHttpRequest,
  type BrokerLoadEvent, BrokerThrottled, defaultMaxBodyBytes, hardMaxBodyBytes, maxRedirects,
  normalizeRunKey, type PublicAddress, type PublicObservation, type RawHttpResponse, type Resolver, type RouteScope,
} from './broker-types.ts'
import { defaultWsTransport, type WebsocketTransport } from './broker-ws.ts'
import { extractCandidateEphemeralTokens, sha256Hex } from './broker-ephemeral-tokens.ts'
import { BrokerH1ExchangeBase } from './broker-exchange-h1.ts'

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
    /** Host-only local-lab raw wire request-target set strictly by admission (`prove.fileBoundary`). */
    rawPath?: string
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

export interface JarKeyScope {
  runId?: string | undefined
  assignmentId?: string | undefined
  sessionGroupRole?: string | undefined
  persona?: string | undefined
  personaHandle?: string | undefined
  session?: string | undefined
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
    body?: string | undefined
    maxBodyBytes?: number
    readBody?: boolean
    rejectUnauthorized?: boolean
    tenantId?: string | null
    killSwitch?: GlobalKillSwitch
    rawPath?: string
  },
): Promise<RawHttpResponse> {
  const wireUrl =
    options?.rawPath && !rawWirePathOf(url)
      ? bindRawWirePath(new URL(url.href), options.rawPath)
      : url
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
  return EgressGateway.egressRawHttp1(wireUrl, address, {
    method: options?.method ?? 'GET',
    headers,
    ...(options?.body !== undefined ? { body: options.body } : {}),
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
const MAX_EPHEMERAL_RUNS = 64
const MAX_EPHEMERAL_TOKENS_PER_RUN = 256
function isPrivilegedPersona(handle: string | undefined, roleLabel: string | undefined): boolean {
  if (handle && PRIVILEGED_PERSONA_RE.test(handle)) return true
  if (roleLabel && PRIVILEGED_PERSONA_RE.test(roleLabel)) return true
  return false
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
 * Concrete request broker (the only subclass of the `broker-*.ts` layers). Members that stay here are slot
 * acquisition, the H1 exchange entry points, ephemeral-token retention, and the process-level accessors
 * (`process.env`, HTTP/2 egress, clone-baselined / non-literal-RegExp helpers) that the lower layers reach
 * through the constructor or `protected` methods.
 */
export class RequestBroker extends BrokerH1ExchangeBase implements BrokerPort {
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
    const targetClassOverride = this.resolveTargetClassOverride(grant)
    const knobs = this.options
    return resolveTargetLoadPolicy({
      env: options.env ?? process.env,
      ...(options.origins !== undefined ? { origins: options.origins } : {}),
      ...(grant?.allowLocalLab !== undefined ? { allowLocalLab: grant.allowLocalLab } : {}),
      ...(targetClassOverride !== undefined ? { targetClassOverride } : {}),
      ...(requestedRps !== undefined ? { requestedMaxRpsPerOrigin: requestedRps } : {}),
      ...(knobs.externalApexMaxRps !== undefined ? { externalApexMaxRps: knobs.externalApexMaxRps } : {}),
      ...(knobs.externalIpMaxRps !== undefined ? { externalIpMaxRps: knobs.externalIpMaxRps } : {}),
      ...(knobs.externalIpMaxInFlight !== undefined ? { externalIpMaxInFlight: knobs.externalIpMaxInFlight } : {}),
      ...(knobs.circuit5xxThreshold !== undefined ? { circuit5xxThreshold: knobs.circuit5xxThreshold } : {}),
      ...(knobs.circuit429Threshold !== undefined ? { circuit429Threshold: knobs.circuit429Threshold } : {}),
      ...(knobs.circuitWindowMs !== undefined ? { circuitWindowMs: knobs.circuitWindowMs } : {}),
      ...(knobs.circuitBackoffBaseMs !== undefined ? { circuitBackoffBaseMs: knobs.circuitBackoffBaseMs } : {}),
      ...(knobs.circuitBackoffMaxMs !== undefined ? { circuitBackoffMaxMs: knobs.circuitBackoffMaxMs } : {}),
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
      resolvedIp?: string | undefined
      targetClassOverride?: TargetClass | undefined
      storage?: SecondOrderStore | undefined
      /** Max admission wait: a Retry-After longer than this fails fast with `BrokerThrottled` instead of sleeping. */
      admissionBudgetMs?: number
    },
  ): Promise<() => void> {
    const targetClassOverride = slotOptions?.targetClassOverride ?? this.options.targetClassOverride
    const targetClass = classifyTargetClass(origin, {
      allowLocalLab: localLab,
      ...(targetClassOverride !== undefined ? { targetClassOverride } : {}),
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

  protected observeEphemeralResponseTokens(input: {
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

  protected async executePreparedHttp(
    prepared: ReturnType<RequestBroker['prepareHttpRequest']> | null,
    req: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
    options: {
      bypassConcurrency: boolean
      preResolvedAddresses?: PublicAddress[] | undefined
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

  /** Double-submit CSRF value decoder (`decodeCsrfValue`, kept here with its clone-baseline entry). */
  protected decodeCsrfToken(raw: string): string {
    return decodeCsrfValue(raw)
  }

  /** HTML attribute reader for body CSRF extraction (its non-literal `RegExp` allowance stays in this module). */
  protected readHtmlAttr(tag: string, attrName: string): string | null {
    return extractHtmlAttr(tag, attrName)
  }

  /** Case-insensitive outbound header write (`setHeaderCaseInsensitive`, kept here with its clone-baseline entry). */
  protected setOutboundHeader(headers: Record<string, string>, key: string, value: string): void {
    setHeaderCaseInsensitive(headers, key, value)
  }

  /** Local-lab trace correlation header for H1/H2 hops (bounded header value). */
  protected applyLabTraceIdHeader(outboundHeaders: Record<string, string>, req: BrokerHttpRequest, localLab: boolean): void {
    if (localLab && req.traceId && !/[\r\n\0]/.test(req.traceId)) {
      outboundHeaders['x-kovo-trace-id'] = req.traceId.slice(0, 128)
    }
  }
}
