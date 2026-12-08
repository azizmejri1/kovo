/**
 * Request-broker exchange-stage layer: the mutable per-exchange hop state and the stage steps the
 * HTTP/1.1 and HTTP/2 exchange hooks share (persona/jar cookie binding, slot lease, response
 * observation, session refresh, jar + CSRF capture, second-order scan, redaction projection).
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { createHash } from 'node:crypto'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { scanSecondOrderMarkers, type SecondOrderStore } from './canary-broker.ts'
import {
  type injectPersonaHeadersOntoOutbound,
  mergeJarAndVaultCookieMaps,
  selectEligibleJarCookies,
} from '../../broker-session-isolation.ts'
import { type NamedSecret, redact, redactHeaders } from '../../redact.ts'
import { classifyTargetClass, type TargetClass } from '../../target-load-policy.ts'
import { isServerActionApplicationError, isServerActionPost } from './breaker-status-exemptions.ts'
import { detectSessionExpiry } from '../auth/persona-auth.ts'
import { PersonaSessionKeeper } from '../auth/session-expiry.ts'
import { type GlobalKillSwitch, KillSwitchTrippedError } from '../../kill-switch.ts'
import type { ExchangeCtx } from './spi.ts'
import { bodyPreviewLimit } from './wire-helpers.ts'
import { computeCredentialFingerprint } from './origin-budget-breaker.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { observed, parseSetCookies, preferredPinnedAddress } from './broker-helpers.ts'
import {
  cookieDomainMatches,
  cookiePathMatches,
  jarCookieSupersedesVault,
  normalizeCookiePath,
  parseCookieHeaderPairs,
  parseSetCookieHeaderEntries,
  personaVaultUpdatedAtMs,
  resolveJarKey,
  type SessionJar,
  type StoredCsrfToken,
} from './broker-jar.ts'
import {
  BrokerDenied,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  collectExchangeSecretMatches,
  computeWireCredentialFingerprint,
  normalizeHeaders,
  normalizeRunKey,
  type PublicAddress,
  type PublicObservation,
  type RawHttpResponse,
  routeCircuitKey,
  type RouteScope,
  routeScopeForHop,
  type WireCredentialProvenance,
} from './broker-types.ts'
import { sha256Hex } from './broker-ephemeral-tokens.ts'
import { BrokerWsBase } from './broker-ws.ts'
import type { Grant, JarKeyScope, RequestBroker } from './broker.ts'

/** Seam event of every request-context soft-200 RPC session-expiry detection (keeper decision attached). */
export const SOFT200_RPC_REAUTH_CHECKED_EVENT = 'broker.soft200_rpc_reauth_checked'
/** Next.js RPC redirect headers that gate the request-context soft-200 check (cheap pre-filter). */
const RPC_REDIRECT_HEADERS = ['x-action-redirect', 'x-nextjs-redirect'] as const

export const csrfCookieNameRegex = /^(?:xsrf-token|csrf[_-]?token|_csrf|csrf)$/i
const csrfInputNameRegex =
  /^(?:_csrf|csrf[_-]?token|csrfmiddlewaretoken|__RequestVerificationToken|authenticity_token|_token)$/i

type PreparedHttp = ReturnType<RequestBroker['prepareHttpRequest']>

/**
 * Mutable state of one brokered H1/H2 exchange, written stage by stage (`session-binding` binds
 * the prepared request, later stages fill the hop fields). One object per exchange.
 */
export interface ExchangeHopState {
  prepared: PreparedHttp
  initialOrigin: string
  localLab: boolean
  personaHandle: PreparedHttp['personaHandle']
  cleanHeaders: PreparedHttp['cleanHeaders']
  secrets: PreparedHttp['secrets']
  maxRps: number
  timeoutMs: number
  ks: GlobalKillSwitch
  started: number
  deadline: AbortSignal
  signal?: AbortSignal // caller-bound exchange signal (captured at slot lease); bounds persona re-auth
  effectivePersona: Awaited<ReturnType<RequestBroker['resolveEffectivePersonaHeaders']>>
  personaHeaders: PreparedHttp['resolvedPersonaHeaders']
  url: URL
  jar: SessionJar | undefined
  includePersona: boolean
  addresses: PublicAddress[]
  outboundHeaders: Record<string, string>
  vaultCookies: Map<string, string>
  wireCredentialProvenance: WireCredentialProvenance
  hopRouteTemplate: RouteScope
  telemetryRunId: string | null
  hopTargetClass: TargetClass
  response: RawHttpResponse
  obs: PublicObservation
  rawBody: string
  /** Secrets minted during this exchange (isolated re-mint, rotated/retired jar values) to redact too. */
  readonly extraSecrets: NamedSecret[]
  readonly defaultRps: number
}

/** Jar + vault cookie merge result for one hop (`Cookie` header already written). */
export interface HopCookieBinding {
  mergedCookies: Map<string, string>
  jarCookieNames: string[]
  vaultCookieNames: string[]
}

export type VaultHeaderNames = ReturnType<
  typeof injectPersonaHeadersOntoOutbound
>['vaultHeaderNames']

function extractCsrfFromBody(
  mediaType: string,
  body: string,
  extractHtmlAttr: (tag: string, attrName: string) => string | null,
): Omit<StoredCsrfToken, 'updatedAt'> | null {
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
      if (
        name &&
        (csrfInputNameRegex.test(name) || (type === 'hidden' && /csrf|xsrf|token/i.test(name)))
      ) {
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
        const candidateKeys = [
          'csrfToken',
          'csrf_token',
          'xsrfToken',
          'xsrf_token',
          '_csrf',
          'csrf',
        ]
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

/** Exchange-stage layer of `RequestBroker` (shared H1/H2 hop steps + jar/CSRF capture). */
export abstract class BrokerExchangeStagesBase extends BrokerWsBase {
  protected abstract decodeCsrfToken(
    ...args: Parameters<RequestBroker['decodeCsrfToken']>
  ): ReturnType<RequestBroker['decodeCsrfToken']>
  protected abstract readHtmlAttr(
    ...args: Parameters<RequestBroker['readHtmlAttr']>
  ): ReturnType<RequestBroker['readHtmlAttr']>
  protected abstract setOutboundHeader(
    ...args: Parameters<RequestBroker['setOutboundHeader']>
  ): ReturnType<RequestBroker['setOutboundHeader']>
  protected abstract observeEphemeralResponseTokens(
    ...args: Parameters<RequestBroker['observeEphemeralResponseTokens']>
  ): ReturnType<RequestBroker['observeEphemeralResponseTokens']>

  protected storeJarCookiesAndCsrf(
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
        this.writeJarCsrfToken(
          jar,
          csrfMapKey,
          {
            value: this.decodeCsrfToken(item.entry.value),
            sourceKind: 'cookie',
            detectedName: item.entry.name,
          },
          bindOpts,
        )
      }
    }

    // Response-header CSRF sources (double-submit / Next.js / XSRF variants).
    for (const headerName of ['x-csrf-token', 'x-xsrf-token', 'csrf-token', 'x-csrftoken']) {
      const raw = response.headers[headerName]
      const value = Array.isArray(raw) ? raw[0] : raw
      if (!value || !value.trim()) continue
      this.writeJarCsrfToken(
        jar,
        csrfMapKey,
        {
          value: this.decodeCsrfToken(value.trim()),
          sourceKind: 'header',
          detectedName: headerName,
        },
        bindOpts,
      )
      break
    }

    const bodyCsrf = extractCsrfFromBody(mediaType, response.body ?? '', (tag, attrName) =>
      this.readHtmlAttr(tag, attrName),
    )
    if (bodyCsrf)
      this.writeJarCsrfToken(
        jar,
        csrfMapKey,
        { ...bodyCsrf, value: this.decodeCsrfToken(bodyCsrf.value) },
        bindOpts,
        bodyCsrf.value,
      )

    return { retiredSecrets, transientSecrets }
  }

  /**
   * C14: sync a CSRF token observed off the broker wire (browser DOM / XHR header) into the persona's EXISTING jar for
   * `origin` (a page URL scopes it to that path prefix). Returns the stamped generation, or `null` when no jar exists.
   */
  syncObservedCsrfToken(
    origin: string,
    persona: JarKeyScope,
    token: string,
    source: StoredCsrfToken['sourceKind'],
  ): number | null {
    const jar = this.sessionJars.get(resolveJarKey(persona).jarKey),
      value = this.decodeCsrfToken(token.trim())
    const url = URL.canParse(origin) ? new URL(origin) : null
    if (!jar || !url || !value) return null
    const bindOpts = { wasMutating: false, retiredSecrets: [], transientSecrets: [] }
    return (
      this.writeJarCsrfToken(
        jar,
        `${url.origin}\0${normalizeCookiePath(undefined, url.pathname)}`,
        { value, sourceKind: source, detectedName: `observed_${source}` },
        bindOpts,
      )?.generation ?? null
    )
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
    for (const s of this.collectRequestSecrets(req, grant)) addSecret(s.value)
    for (const s of this.getRegisteredSecrets(this.resolveScopeRunKey(req, grant)))
      addSecret(s.value)
    return digests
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

  /** Audit + throw `BrokerDenied` for the exchange's current hop (`method` is the hop's active method). */
  protected denyExchangeHop(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    message: string,
  ): never {
    this.auditDenied(
      grant,
      s.url.origin,
      {
        reason: message,
        method,
        path: `${s.url.pathname}${s.url.search}`,
        ...(s.includePersona && s.personaHandle ? { persona: s.personaHandle } : {}),
      },
      req.secrets,
    )
    throw new BrokerDenied(message)
  }

  /**
   * Merge session jar cookies with Persona Vault cookies onto the hop's outbound `Cookie` header.
   * Invariant: the Vault credential wins over a colliding jar cookie UNLESS the jar observed a
   * genuine rotation (2+ Set-Cookie writes for that name), in which case the fresh rotated value
   * supersedes the stale vault cookie.
   */
  protected bindHopCookies(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hop: {
      personaCookieRaw: string | undefined
      isCrossOriginHop: boolean
      activeMethod: BrokerHttpRequest['method']
      deny: (message: string) => never
    },
  ): HopCookieBinding {
    const { url, jar, personaHandle } = s
    const jarCookieByName = selectEligibleJarCookies({
      cookies: jar?.cookies.values(),
      url,
      isCrossOriginHop: hop.isCrossOriginHop,
      activeMethod: hop.activeMethod,
      domainMatches: cookieDomainMatches,
      pathMatches: cookiePathMatches,
    })
    s.vaultCookies = hop.personaCookieRaw
      ? parseCookieHeaderPairs(hop.personaCookieRaw)
      : new Map<string, string>()
    // A session cookie is the server's handle on one identity. Two different personas presenting
    // the *same* login-minted session cookie are the same server session, so at most one of them
    // can be served its declared scope. Record it, withhold nothing (the credential is the
    // declared persona's own), and mark the exchange evidence-invalid.
    if (
      personaHandle &&
      s.vaultCookies.size > 0 &&
      this.notePersonaSessionSharing({
        origin: url.origin,
        persona: personaHandle,
        cookies: s.vaultCookies,
        runId: this.resolveScopeRunKey(req, grant),
        ...((this.options.storage ?? grant.storage)
          ? { storage: (this.options.storage ?? grant.storage)! }
          : {}),
      })
    ) {
      // Fail closed: the request would be answered from another persona's session, so both the
      // bytes on the wire and any claim drawn from them belong to the wrong actor. Send nothing.
      hop.deny(
        `Persona scope mismatch: the credential for "${personaHandle}" is the session of another persona; no request was sent. Re-mint this persona's login before scanning.`,
      )
    }
    const personaUpdatedAtMs = Math.max(
      personaVaultUpdatedAtMs(personaHandle ? grant.personas?.get(personaHandle) : undefined),
      s.effectivePersona.isolatedMintedAt,
    )
    const jarVaultRefreshedAtMs = jar?.vaultRefreshedAt ?? 0
    const binding = mergeJarAndVaultCookieMaps({
      jarCookieByName,
      vaultCookies: s.vaultCookies,
      supersedes: (entry, vaultVal) =>
        jarCookieSupersedesVault(entry, vaultVal, personaUpdatedAtMs, jarVaultRefreshedAtMs),
    })
    if (binding.mergedCookies.size > 0) {
      this.setOutboundHeader(
        s.outboundHeaders,
        'Cookie',
        [...binding.mergedCookies.entries()].map(([k, v]) => `${k}=${v}`).join('; '),
      )
    }
    return binding
  }

  /**
   * Route-scope, target-class and run telemetry for the hop, then the admission-bounded slot lease
   * (`ctx.hop.release`). The wire deadline restarts after admission. Returns the pinned address.
   */
  protected async leaseExchangeSlot(
    s: ExchangeHopState,
    ctx: ExchangeCtx,
    req: BrokerHttpRequest,
    grant: Grant,
    lease: {
      method: BrokerHttpRequest['method']
      signal: AbortSignal
      /** The caller's `executePreparedHttp` concurrency option (H2 never bypasses). */
      slot: Pick<Parameters<RequestBroker['executePreparedHttp']>[4], 'bypassConcurrency'>
    },
  ): Promise<PublicAddress> {
    s.hopRouteTemplate = routeScopeForHop(lease.method, s.url.pathname, s.outboundHeaders)
    const chosenAddress = preferredPinnedAddress(s.addresses)
    const targetClassOverride = this.resolveTargetClassOverride(grant)
    s.hopTargetClass = classifyTargetClass(s.url.origin, {
      allowLocalLab: s.localLab,
      ...(targetClassOverride !== undefined ? { targetClassOverride } : {}),
    })
    const scopeRunKey = this.resolveScopeRunKey(req, grant)
    s.telemetryRunId = scopeRunKey === 'default' ? null : scopeRunKey
    ctx.hop.release = await this.admitWithinBudget(s.url.origin, lease.signal, s.deadline, () =>
      this.acquireSlot(
        s.url.origin,
        () => resolveGrantMaxRps(grant, s.maxRps || s.defaultRps),
        s.deadline,
        lease.slot.bypassConcurrency,
        s.hopRouteTemplate,
        s.localLab,
        scopeRunKey,
        {
          resolvedIp: chosenAddress.address,
          targetClassOverride,
          storage: grant.storage,
          admissionBudgetMs: s.timeoutMs,
        },
      ),
    )
    s.signal ??= lease.signal
    s.deadline = AbortSignal.any([lease.signal, AbortSignal.timeout(s.timeoutMs)]) // wire clock starts after admission
    return chosenAddress
  }

  /** Audit the observed status, feed the origin/route breaker, and project the public observation. */
  protected observeExchangeResponse(
    s: ExchangeHopState,
    ctx: ExchangeCtx,
    req: BrokerHttpRequest,
    grant: Grant,
  ): void {
    grant.audit('observed', s.url.origin, s.response.status)
    if (
      !isServerActionApplicationError(
        s.response.status,
        isServerActionPost(ctx.hop.method, s.cleanHeaders),
      )
    )
      this.recordStatus(s.url.origin, s.response.status, grant.audit, {
        routeTemplate: s.hopRouteTemplate,
        headers: s.response.headers,
        configuredRps: resolveGrantMaxRps(grant, s.maxRps || s.defaultRps),
        probeClass: req.probeClass,
        runId: s.telemetryRunId,
        targetClass: s.hopTargetClass,
        storage: grant.storage,
      })

    const requestOriginHeader = s.cleanHeaders.origin
    s.obs = observed(
      s.initialOrigin,
      s.url,
      s.response,
      this.options.source ?? 'public response',
      requestOriginHeader,
    )
  }

  /** Run-wide persona session health + single-flight refresh (lazily created per broker). */
  private personaKeeper: PersonaSessionKeeper | undefined

  protected personaSessionKeeper(): PersonaSessionKeeper {
    this.personaKeeper ??= new PersonaSessionKeeper()
    return this.personaKeeper
  }

  /** Per-run cleanup also releases the run's persona-keeper entries (the broker outlives runs). */
  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.personaKeeper?.disposeRun(normalizeRunKey(runId))
  }

  /**
   * Request-context soft-200 RPC expiry (Next.js action / RSC redirect to login, structural SPA login shell on a data
   * request): only `2xx` answers that carry an RPC redirect header or an HTML body are decoded (cheap pre-filter).
   */
  private soft200RpcExpired(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    personaHandle: string,
  ): boolean {
    const { status, headers, body } = s.response
    if (status < 200 || status >= 300) return false
    const lower = new Set(Object.keys(headers ?? {}).map(k => k.toLowerCase()))
    const html = (body ?? '').trimStart().startsWith('<')
    if (!html && !RPC_REDIRECT_HEADERS.some(h => lower.has(h))) return false
    const persona = grant.personas?.get(personaHandle)
    return detectSessionExpiry({
      status,
      headers,
      ...(body !== undefined ? { body } : {}),
      requestOrigin: s.url.origin,
      loginUrl: persona?.loginConfig?.loginUrl ?? null,
      request: {
        method: req.method,
        pathAndQuery: `${s.url.pathname}${s.url.search}`,
        headers: s.cleanHeaders,
        ...(req.body !== undefined ? { body: req.body } : {}),
      },
    }).expired
  }

  /**
   * Session-expiry auto-refresh (unless `req.disableAutoReauth`): on an expired persona session (status / redirect / protocol
   * envelope, or a soft-200 RPC expiry the `PersonaSessionKeeper` judges unexpected), run the caller-signal-bounded
   * re-auth (or isolated re-mint) once, single-flighted per persona. `null` when no refresh applies. */
  protected async refreshExchangePersona(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    reauthAttempted: boolean | undefined,
  ): Promise<Awaited<ReturnType<RequestBroker['refreshPersonaHeadersForRetry']>> | null> {
    const { personaHandle } = s
    const handler = s.effectivePersona.isolatedKey
      ? this.mintIsolatedSessionHandler
      : this.reauthHandler
    if (
      req.disableAutoReauth === true ||
      !s.includePersona ||
      !personaHandle ||
      req.authMutation ||
      reauthAttempted ||
      !handler ||
      s.deadline.aborted
    )
      return null
    const keeper = this.personaSessionKeeper()
    const runKey = this.resolveScopeRunKey(req, grant)
    const personaKey = `${runKey}\0${personaHandle}`
    const template = routeCircuitKey(s.url.origin, s.hopRouteTemplate)
    const trigger = this.shouldAutoReauthOnResponse(s.response, s.url, personaHandle, grant)
      ? 'status'
      : this.soft200RpcExpired(s, req, grant, personaHandle)
        ? 'soft200'
        : null
    if (trigger === null) {
      if (s.response.status >= 200 && s.response.status < 300)
        keeper.noteSuccess(personaKey, template)
      return null
    }
    const decision = keeper.gate(personaKey, template, trigger)
    if (trigger === 'soft200') {
      const storage = this.options.storage ?? grant.storage
      storage?.event?.(
        runKey === 'default' ? null : runKey,
        SOFT200_RPC_REAUTH_CHECKED_EVENT,
        `Soft-200 RPC session expiry for persona "${personaHandle}" (${decision.reason}).`,
        { persona: personaHandle, status: s.response.status, ...decision, ...keeper.stats() },
      )
    }
    if (!decision.refresh) return null
    const { result, joined } = await keeper.refresh(personaKey, () =>
      this.refreshPersonaHeadersForRetry({
        req,
        grant,
        prepared: s.prepared, // request-time `personaServedGeneration` = the 401's re-auth dedup baseline
        urlOrigin: s.url.origin,
        personaHandle,
        isolatedKey: s.effectivePersona.isolatedKey,
        jar: s.jar,
        callerSignal: s.signal,
      }),
    )
    // A joiner's jar was not cleared by the shared refresh: drop its stale refreshed cookies too.
    if (joined && result.ok) this.clearRefreshedJarCookies(s.jar, result.rebuilt ?? null)
    return result
  }

  /** Capture response Set-Cookie / CSRF sources into the session jar (retired/transient values are redacted). */
  protected captureExchangeJar(
    s: ExchangeHopState,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    body: string | Buffer | undefined,
  ): void {
    if (s.jar) {
      const jarDelta = this.storeJarCookiesAndCsrf(
        s.jar,
        s.url,
        s.response,
        s.obs.mediaType,
        s.vaultCookies,
        this.options.storage ?? grant.storage,
        this.isMutatingMethod(method, typeof body === 'string' ? body : undefined),
      )
      s.extraSecrets.push(...jarDelta.retiredSecrets, ...jarDelta.transientSecrets)
    }
  }

  protected scanExchangeSecondOrder(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
  ): void {
    s.rawBody = s.response.body ?? ''
    const secondOrderStorage = this.options.storage ?? grant.storage
    if (secondOrderStorage && req.runId && s.rawBody) {
      scanSecondOrderMarkers({
        text: s.rawBody,
        runId: req.runId,
        assignmentId: req.assignmentId,
        origin: s.url.origin,
        endpoint: s.url.pathname + s.url.search,
        persona: s.personaHandle ?? null,
        storage: secondOrderStorage,
      })
    }
  }

  /**
   * Project the redacted `BrokerExchangeResult`. Structural evidence must be captured from the
   * pre-redaction bytes: redaction is correct for logs/LLMs but erases what a disclosure verifier
   * needs. Only bounded fingerprints leave this scope; raw values stay in memory for the scan.
   */
  protected projectExchangeResult(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hops: {
      redirectOrigins: string[]
      redirectPaths: readonly string[]
      injectedCsrfHeaderName?: string | undefined
    },
  ): BrokerExchangeResult {
    const { response, rawBody, url, personaHandle, outboundHeaders, obs } = s
    const effectiveSecrets: NamedSecret[] = [
      ...s.secrets,
      ...this.getRegisteredSecrets(this.resolveScopeRunKey(req, grant)),
      ...s.extraSecrets,
    ]
    const rawResponseHeaders = normalizeHeaders(response.headers)
    this.observeEphemeralResponseTokens({
      req,
      grant,
      url,
      status: response.status,
      rawResponseHeaders,
      rawBody,
      mediaType: obs.mediaType,
      includePersona: s.includePersona,
      personaHandle,
      effectiveSecrets,
    })
    if (req.onRawResponse) {
      try {
        req.onRawResponse({ body: rawBody, headers: { ...rawResponseHeaders } })
      } catch {
        /* host hook must never abort exchange */
      }
    }
    const secretMatches = collectExchangeSecretMatches(
      rawBody,
      rawResponseHeaders,
      effectiveSecrets,
    )
    const safeBody = redact(rawBody, effectiveSecrets)
    const bodySha256 = createHash('sha256').update(safeBody).digest('hex')
    const scrubbedReqHeaders = redactHeaders(normalizeHeaders(outboundHeaders), effectiveSecrets)
    if (hops.injectedCsrfHeaderName && hops.injectedCsrfHeaderName in scrubbedReqHeaders) {
      scrubbedReqHeaders[hops.injectedCsrfHeaderName] = '[redacted]'
    }
    return {
      origin: s.initialOrigin,
      finalOrigin: url.origin,
      redirectOrigins: hops.redirectOrigins,
      finalPathAndQuery: redact(`${url.pathname}${url.search}`, effectiveSecrets),
      redirectPaths: hops.redirectPaths.map(p => redact(p, effectiveSecrets)),
      method: req.method,
      pathAndQuery: redact(req.pathAndQuery, effectiveSecrets),
      personaHandle: personaHandle ?? null,
      status: response.status,
      mediaType: obs.mediaType,
      reqHeaders: scrubbedReqHeaders,
      respHeaders: redactHeaders(rawResponseHeaders, effectiveSecrets),
      setCookies: parseSetCookies(response.headers),
      bodyPreview: safeBody.slice(0, bodyPreviewLimit),
      body: safeBody,
      bodySha256,
      bodyBytes: response.bodyBytes ?? Buffer.byteLength(rawBody),
      bodyTruncated: Boolean(response.bodyTruncated),
      durationMs: Date.now() - s.started,
      wireCredentialProvenance: s.wireCredentialProvenance,
      credentialFingerprint: computeWireCredentialFingerprint(
        outboundHeaders,
        personaHandle ?? null,
        s.wireCredentialProvenance,
      ),
      principalCredentialFingerprint: computeCredentialFingerprint(outboundHeaders),
      ...(response.egressIp ? { egressIp: response.egressIp } : {}),
      secretMatches,
      ...(response.tls ? { tls: response.tls } : {}),
      observation: obs,
    }
  }

  /**
   * Per-request timeouts abort `deadline` while the run/caller signal stays active; count them as
   * origin transport failures so unresponsive origins trip the breaker cleanly. Only skip when the
   * run/caller/kill-switch aborted or tripped.
   */
  protected recordExchangeWireError(
    s: ExchangeHopState,
    grant: Grant,
    callerSignal: AbortSignal,
    err: unknown,
  ): void {
    if (!callerSignal.aborted && !(err instanceof KillSwitchTrippedError)) {
      this.recordTransportFailure(s.url.origin, grant.audit, {
        runId: s.telemetryRunId,
        targetClass: s.hopTargetClass,
        storage: grant.storage,
        err,
      })
    }
  }

  /** Fresh hop state for one exchange (`session-binding` fills the prepared fields). */
  protected newExchangeHopState(grant: Grant): Partial<ExchangeHopState> {
    return {
      includePersona: false,
      rawBody: '',
      extraSecrets: [],
      defaultRps: (grant.tier ?? 1) === 3 ? 3 : defaultMaxRpsPerOrigin,
    }
  }
}
