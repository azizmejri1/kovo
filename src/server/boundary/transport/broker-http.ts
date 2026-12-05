/**
 * Request-broker HTTP preparation layer: request preparation, cache-buster validation, persona header
 * resolution and refresh, synthetic auth mutations, and the exchange-pipeline runner.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { createHash, createHmac, createPublicKey, randomBytes } from 'node:crypto'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { EgressGateway } from '../egress/gateway.ts'
import { isIpLiteralHost } from '../../public-suffix.ts'
import { cacheBusterValueRegex, containsWebshellSignature } from '../../../replay-spec.ts'
import { detectSessionExpiry } from '../auth/persona-auth.ts'
import { buildPersonaHeader } from '../custody/vault.ts'
import { refreshBrokerPersonaHeadersForRetry, resolveEffectiveBrokerPersonaHeaders } from '../../broker-session-isolation.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  type AdmissionDecision, hasDestructiveContent, isSyntheticAuthMutation, resolveSyntheticApiKeyHeaderName,
  SYNTHETIC_INVALID_API_KEY_PREFIX, SYNTHETIC_INVALID_BEARER_PREFIX, validateCallerHeaders,
  type ValidateCallerHeadersOptions,
} from './request-admission.ts'
import { createExchangeCtx, runExchangePipeline } from './pipeline.ts'
import type { ExchangeCtx, ExchangeHooks, ExchangeRequest } from './spi.ts'
import { unwrapOrThrow } from '../../core/fx/index.ts'
import { BrokerAdmissionBase, resolveGrantMaxRps } from './broker-admission.ts'
import { parseCookieHeaderPairs, type SessionJar } from './broker-jar.ts'
import {
  BrokerDenied, type BrokerHttpRequest, type BrokerMultipartPart, type RawHttpResponse, toBrokerDenied,
} from './broker-types.ts'
import type { Grant, RequestBroker } from './broker.ts'

const maxMultipartBytes = 256 * 1024
const maxMultipartParts = 16

const defaultRequestTimeoutMs = 30_000

export const crossOriginSensitiveHeaders = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'x-auth-token', 'x-access-token', 'x-session-token',
])
const postToGetContentHeaders = new Set(['content-type', 'content-encoding', 'content-length'])
const canaryUrlRegex = /^\/c\/kovo-canary-[a-f0-9]{24}$/i

function decodeJwtSegmentJson(seg: string): Record<string, unknown> | null {
  try {
    const raw = Buffer.from(seg, 'base64url').toString('utf8')
    const parsed = JSON.parse(raw) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    return parsed as Record<string, unknown>
  } catch {
    return null
  }
}

function encodeJwtJson(obj: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url')
}

export function encodeMultipartParts(parts: readonly BrokerMultipartPart[]): { contentType: string; body: string } {
  if (parts.length === 0 || parts.length > maxMultipartParts) {
    throw new BrokerDenied(`multipartParts must contain between 1 and ${maxMultipartParts} parts.`)
  }
  let totalBytes = 0
  for (const part of parts) {
    if (!part.name || /[\r\n\0"]/.test(part.name) || part.name.length > 128) {
      throw new BrokerDenied('Invalid multipart part name.')
    }
    if (part.filename && (/[\r\n\0"]/.test(part.filename) || part.filename.length > 256)) {
      throw new BrokerDenied('Invalid multipart filename.')
    }
    if (!part.contentType || /[\r\n\0]/.test(part.contentType) || part.contentType.length > 128) {
      throw new BrokerDenied('Invalid multipart contentType.')
    }
    const serialized = `${part.name}\n${part.filename ?? ''}\n${part.contentType}\n${part.content}`
    if (hasDestructiveContent(serialized)) {
      throw new BrokerDenied('Multipart upload blocked by Kovo destructive-payload denylist.')
    }
    if (containsWebshellSignature(serialized)) {
      throw new BrokerDenied('Multipart upload blocked by Kovo webshell signature filter.')
    }
    totalBytes += Buffer.byteLength(part.content, 'utf8')
    if (totalBytes > maxMultipartBytes) {
      throw new BrokerDenied(`Multipart upload exceeds Kovo 256 KiB limit (${totalBytes} bytes).`)
    }
  }

  const boundary = `----KovoBoundary${randomBytes(12).toString('hex')}`
  const chunks: string[] = []
  for (const part of parts) {
    chunks.push(`--${boundary}\r\n`)
    const disposition = part.filename
      ? `Content-Disposition: form-data; name="${part.name}"; filename="${part.filename}"\r\n`
      : `Content-Disposition: form-data; name="${part.name}"\r\n`
    chunks.push(disposition)
    chunks.push(`Content-Type: ${part.contentType}\r\n\r\n`)
    chunks.push(part.content)
    chunks.push('\r\n')
  }
  chunks.push(`--${boundary}--\r\n`)
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: chunks.join(''),
  }
}

export function canonicalizeCallerHeaders(
  headers: Record<string, string> | undefined,
  options: ValidateCallerHeadersOptions = {},
): Record<string, string> {
  const checked = validateCallerHeaders(headers, options)
  if (!checked.ok) throw new BrokerDenied(checked.reason)
  return checked.headers
}

export function stripRedirectHeaders(
  headers: Record<string, string>,
  crossOrigin: boolean,
  postToGet: boolean,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase()
    if (crossOrigin && crossOriginSensitiveHeaders.has(lower)) continue
    if (postToGet && postToGetContentHeaders.has(lower)) continue
    out[lower] = value
  }
  return out
}

export const H2_HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

const LOGOUT_PATH_RE = /(?:^|\/)(?:log[-_]?out|sign[-_]?out)(?:\/|$)/i

/** HTTP preparation and auth-mutation layer of `RequestBroker`. */
export abstract class BrokerHttpBase extends BrokerAdmissionBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signatures are derived from it.
  abstract executeHttp(...args: Parameters<RequestBroker['executeHttp']>): ReturnType<RequestBroker['executeHttp']>
  protected abstract collectRequestSecrets(
    ...args: Parameters<RequestBroker['collectRequestSecrets']>
  ): ReturnType<RequestBroker['collectRequestSecrets']>

  protected shouldAutoReauthOnResponse(
    response: RawHttpResponse,
    url: URL,
    personaHandle: string,
    grant: Grant,
  ): boolean {
    const persona = grant.personas?.get(personaHandle)
    const signal = detectSessionExpiry({
      status: response.status,
      headers: response.headers,
      body: response.body,
      requestOrigin: url.origin,
      loginUrl: persona?.loginConfig?.loginUrl ?? null,
    })
    if (!signal.expired) return false
    // Do not auto-reauth an intentional logout/signout redirect back to /login.
    if (
      (signal.reason === 'login_redirect' || signal.reason === 'clerk_signed_out') &&
      LOGOUT_PATH_RE.test(url.pathname)
    ) {
      return false
    }
    return true
  }

  protected prepareHttpRequest(
    req: BrokerHttpRequest,
    grant: Grant,
    options: { raceBurst?: boolean; preAdmitted?: AdmissionDecision; kind?: 'http' | 'http2' } = {},
  ): {
    initialOrigin: string
    url: URL
    localLab: boolean
    personaHandle: string | undefined
    resolvedPersonaHeaders: Record<string, string> | undefined
    syntheticAuthHeader?: { name: string; value: string }
    cleanHeaders: Record<string, string>
    ephemeralObservedAuth: boolean
    preparedBody: string | undefined
    secrets: NamedSecret[]
    followRedirects: boolean
    hasCompressedBody: boolean
    maxRps: number
    timeoutMs: number
  } {
    const tier = grant.tier ?? 1
    const { scopeRunId, advanceToRevision } = unwrapOrThrow(this.tryCheckGrantScope(req, grant), toBrokerDenied)
    if (advanceToRevision !== undefined) this.revokeScope(scopeRunId, advanceToRevision)

    const personaHandle = req.persona ?? req.personaHandle
    const usesRedactionRegistry =
      req.session !== undefined ||
      (personaHandle !== undefined && req.csrfBind !== undefined) ||
      Boolean(req.authMutation)
    this.assertRedactionCapacityBeforeSend(scopeRunId, req, grant, usesRedactionRegistry)
    const syntheticAuth = isSyntheticAuthMutation(req.authMutation)
    const admissionReq = this.toAdmissionRequest(req, options, grant)
    const auditCtx = { pathAndQuery: req.pathAndQuery, persona: personaHandle, secrets: req.secrets, runId: req.runId }

    // Pre-flight static admission when persona or cache-buster checks must fail before consuming
    // single-use Tier-3 approval grants.
    let decision = options.preAdmitted
    if (!decision && ((personaHandle && !syntheticAuth) || req.probeClass === 'cache_poison_deception' || req.probeClass === 'cache_differential')) {
      const pre = this.admissionEngine.admit(admissionReq, grant, { evaluateConsumingHooks: false })
      this.enforceAdmission(pre, auditCtx, grant)
      const preOrigin = pre.normalizedOrigin
      const preUrl = pre.parsedUrl
      if (req.probeClass === 'cache_poison_deception' || req.probeClass === 'cache_differential') {
        this.validateCacheBuster(req, preUrl, preOrigin, personaHandle, grant)
      }
      if (personaHandle && !syntheticAuth) {
        this.resolvePersonaHeadersForRequest(req, grant, preOrigin, personaHandle)
      }
    }

    if (!decision) {
      decision = this.admissionEngine.admit(admissionReq, grant)
    }
    this.enforceAdmission(decision, auditCtx, grant)

    const initialOrigin = decision.normalizedOrigin
    const url = decision.parsedUrl
    const localLab = Boolean(decision.localLab)
    const hasCompressedBody = Boolean(decision.classification?.hasCompressedBody)

    if (options.preAdmitted && (req.probeClass === 'cache_poison_deception' || req.probeClass === 'cache_differential')) {
      this.validateCacheBuster(req, url, initialOrigin, personaHandle, grant)
    }
    const resolvedPersonaHeaders = personaHandle && !syntheticAuth
      ? this.resolvePersonaHeadersForRequest(req, grant, initialOrigin, personaHandle)
      : undefined

    const cleanHeaders = {
      ...(decision.normalizedHeaders ?? canonicalizeCallerHeaders(req.headers, {
        allowSelfMintedBearer: true, allowSyntheticInvalidProbe: !personaHandle,
        stripPseudoHeaders: options.kind === 'http2',
        ...(admissionReq.isAuthorizedEphemeralBearer
          ? { isAuthorizedEphemeralBearer: admissionReq.isAuthorizedEphemeralBearer }
          : {}),
      })),
    }
    const ephemeralObservedAuth = Boolean(decision.ephemeralObservedAuth)
    const hasMultipart = Array.isArray(req.multipartParts) && req.multipartParts.length > 0
    let preparedBody = req.body
    if (hasMultipart) {
      try {
        const encoded = encodeMultipartParts(req.multipartParts!)
        preparedBody = encoded.body
        for (const existingKey of Object.keys(cleanHeaders)) {
          if (existingKey.toLowerCase() === 'content-type') delete cleanHeaders[existingKey]
        }
        cleanHeaders['content-type'] = encoded.contentType
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err)
        this.auditDenied(
          grant,
          initialOrigin,
          {
            reason,
            method: req.method,
            path: req.pathAndQuery,
            ...(personaHandle ? { persona: personaHandle } : {}),
          },
          req.secrets,
        )
        throw err
      }
    }

    const timeoutMs = Math.max(1_000, Math.min(req.timeoutMs ?? defaultRequestTimeoutMs, 60_000))
    const secrets = this.collectRequestSecrets(req, grant)
    const followRedirects = req.followRedirects ?? true
    const defaultRps = tier === 3 ? 3 : defaultMaxRpsPerOrigin
    const maxRps = resolveGrantMaxRps(grant, defaultRps)

    return {
      initialOrigin,
      url,
      localLab,
      personaHandle,
      resolvedPersonaHeaders,
      cleanHeaders,
      ephemeralObservedAuth,
      preparedBody,
      secrets,
      followRedirects,
      hasCompressedBody,
      maxRps,
      timeoutMs,
    }
  }

  private validateCacheBuster(
    req: BrokerHttpRequest,
    url: URL,
    initialOrigin: string,
    personaHandle: string | undefined,
    grant: Grant,
  ): void {
    const deny: (reason: string) => never = (reason: string): never => {
      this.auditDenied(
        grant,
        initialOrigin,
        { reason, method: req.method, path: req.pathAndQuery, ...(personaHandle ? { persona: personaHandle } : {}) },
        req.secrets,
      )
      throw new BrokerDenied(reason)
    }
    const gcb = url.searchParams.get('_gcb')
    if (!gcb || !cacheBusterValueRegex.test(gcb)) {
      deny('Cache probes require a unique ?_gcb=<16-36 hex/uuid> cache-buster query parameter.')
    }
    const seen = this.seenGcbTokens.get(gcb.toLowerCase())
    if (seen) {
      if (req.probeClass === 'cache_differential' && req.cacheVerify === true && !seen.verifyUsed) {
        seen.verifyUsed = true
      } else {
        deny('Reusing an already-used _gcb cache-buster token is forbidden.')
      }
    } else {
      if (this.seenGcbTokens.size >= 10_000) {
        const oldest = this.seenGcbTokens.keys().next().value
        if (oldest !== undefined) this.seenGcbTokens.delete(oldest)
      }
      this.seenGcbTokens.set(gcb.toLowerCase(), { probeClass: req.probeClass!, verifyUsed: false })
    }
  }

  protected resolvePersonaHeadersForRequest(
    req: Pick<BrokerHttpRequest, 'method' | 'pathAndQuery' | 'personaHeaders' | 'secrets'>,
    grant: Grant,
    initialOrigin: string,
    personaHandle: string,
  ): Record<string, string> {
    const deny: (reason: string) => never = (reason: string): never => {
      this.auditDenied(
        grant,
        initialOrigin,
        { reason, method: req.method, path: req.pathAndQuery, persona: personaHandle },
        req.secrets,
      )
      throw new BrokerDenied(reason)
    }
    if (grant.personas) {
      const persona = grant.personas.get(personaHandle)
      if (!persona) deny(`Persona "${personaHandle}" is not approved for this run.`)
      const injected = buildPersonaHeader(persona, initialOrigin)
      if (!injected) {
        if (!persona.originAllowlist.includes(initialOrigin)) {
          deny(`Origin ${initialOrigin} is not in persona "${personaHandle}" originAllowlist.`)
        }
        deny(`Persona "${personaHandle}" does not have an active authenticated session yet.`)
      }
      return { ...injected }
    }
    if (req.personaHeaders && Object.keys(req.personaHeaders).length > 0) {
      // Persona headers are an approved credential source, not caller headers. They are still
      // canonicalized/validated before transport, but may intentionally carry Authorization/Cookie.
      return { ...req.personaHeaders }
    }
    deny(`Persona "${personaHandle}" could not be resolved from run grant.`)
  }

  protected resolveEffectivePersonaHeaders(
    req: BrokerHttpRequest, grant: Grant, initialOrigin: string, personaHandle: string | undefined,
    fallbackHeaders: Record<string, string> | undefined, refreshedHeaders: Record<string, string> | undefined,
    extraSecrets: NamedSecret[], raceBurst?: boolean,
  ) {
    return resolveEffectiveBrokerPersonaHeaders({
      req, runId: this.resolveScopeRunKey(req, grant), initialOrigin, personaHandle, fallbackHeaders, refreshedHeaders,
      extraSecrets, isolatedSessions: this.isolatedSessions, mintIsolatedSession: this.mintIsolatedSessionHandler, raceBurst,
    })
  }

  protected refreshPersonaHeadersForRetry(params: {
    req: BrokerHttpRequest; grant: Grant; initialOrigin: string; urlOrigin: string; personaHandle: string; isolatedKey: string | null; jar: SessionJar | undefined
  }) {
    const { req, grant, initialOrigin, urlOrigin, personaHandle, isolatedKey, jar } = params
    return refreshBrokerPersonaHeadersForRetry({
      runId: this.resolveScopeRunKey(req, grant), reauthRunId: req.runId ?? grant.scopePolicy?.runId ?? undefined,
      initialOrigin, urlOrigin, personaHandle, isolatedKey, isolatedSessions: this.isolatedSessions,
      mintIsolatedSession: this.mintIsolatedSessionHandler, reauthHandler: this.reauthHandler,
      rebuildSharedHeaders: () => { const p = grant.personas?.get(personaHandle); return p ? buildPersonaHeader(p, initialOrigin) : null },
      clearJarCookies: rebuilt => this.clearRefreshedJarCookies(jar, rebuilt),
    })
  }

  protected async applyAuthMutationIfNeeded(
    prepared: ReturnType<RequestBroker['prepareHttpRequest']>,
    req: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<void> {
    if (!req.authMutation) return
    const mutation = req.authMutation
    const deny: (reason: string) => never = (reason: string): never => {
      this.auditDenied(
        grant,
        prepared.initialOrigin,
        {
          reason,
          method: req.method,
          path: req.pathAndQuery,
          ...(prepared.personaHandle ? { persona: prepared.personaHandle } : {}),
        },
        req.secrets,
      )
      throw new BrokerDenied(reason)
    }

    if (isSyntheticAuthMutation(mutation)) {
      const authRunKey = this.resolveScopeRunKey(req, grant)
      const runNonce = createHash('sha256')
        .update(`kovo-synthetic-invalid-auth-probe:v1:${authRunKey}`)
        .digest('hex')
        .slice(0, 16)
      if (mutation.kind === 'synthetic_invalid_bearer') {
        prepared.syntheticAuthHeader = {
          name: 'Authorization',
          value: `Bearer ${SYNTHETIC_INVALID_BEARER_PREFIX}${runNonce}`,
        }
      } else {
        const headerName = resolveSyntheticApiKeyHeaderName(mutation.headerName)
        if (!headerName) {
          deny('synthetic_invalid_api_key headerName must be an allowlisted API-key header (X-API-Key, X-Auth-Token, X-Access-Token, or X-Session-Token).')
        }
        prepared.syntheticAuthHeader = {
          name: headerName,
          value: `${SYNTHETIC_INVALID_API_KEY_PREFIX}${runNonce}`,
        }
      }
      // Guarantee zero persona credential leakage and accurate `caller_self_minted` wire provenance.
      prepared.resolvedPersonaHeaders = undefined
      prepared.personaHandle = undefined
      prepared.ephemeralObservedAuth = false
      return
    }

    if (!prepared.resolvedPersonaHeaders) return
    const hdrs = prepared.resolvedPersonaHeaders

    // Locate JWT in Authorization: Bearer <jwt> or Cookie header value
    let jwtSource: { kind: 'header'; key: string } | { kind: 'cookie'; key: string; cookieName: string } | null = null
    let originalJwt = ''
    for (const [k, v] of Object.entries(hdrs)) {
      if (k.toLowerCase() === 'authorization') {
        const m = /^Bearer\s+(\S+)$/i.exec(v.trim())
        if (m && m[1].split('.').length === 3) {
          jwtSource = { kind: 'header', key: k }
          originalJwt = m[1]
          break
        }
      }
    }
    if (!jwtSource) {
      for (const [k, v] of Object.entries(hdrs)) {
        if (k.toLowerCase() === 'cookie') {
          for (const [cName, cVal] of parseCookieHeaderPairs(v).entries()) {
            if (cVal.split('.').length === 3 && cVal.startsWith('eyJ')) {
              jwtSource = { kind: 'cookie', key: k, cookieName: cName }
              originalJwt = cVal
              break
            }
          }
        }
        if (jwtSource) break
      }
    }
    if (!jwtSource || !originalJwt) {
      deny('authMutation requires a persona with a 3-segment JWT credential.')
    }

    const parts = originalJwt.split('.')
    if (parts.length !== 3) {
      deny('Persona credential is not a valid 3-part JWT.')
    }
    const [headerB64, payloadB64, sigB64] = parts
    const header = decodeJwtSegmentJson(headerB64)
    const payload = decodeJwtSegmentJson(payloadB64)
    if (!header || !payload) {
      deny('Persona JWT header or payload could not be decoded.')
    }

    const authRunKey = this.resolveScopeRunKey(req, grant)
    const authStorage = this.options.storage ?? grant.storage
    this.registerSecret(authRunKey, `jwt:original:${prepared.personaHandle ?? 'persona'}`, originalJwt, authStorage)
    this.registerSecret(authRunKey, `jwt:original_hp:${prepared.personaHandle ?? 'persona'}`, `${headerB64}.${payloadB64}`, authStorage)
    this.registerSecret(authRunKey, `jwt:original_payload:${prepared.personaHandle ?? 'persona'}`, payloadB64, authStorage)

    let mutatedJwt = originalJwt
    if (mutation.kind === 'alg_none') {
      const nextHeader = { ...header, alg: 'none' }
      mutatedJwt = `${encodeJwtJson(nextHeader)}.${payloadB64}.`
    } else if (mutation.kind === 'strip_signature') {
      mutatedJwt = `${headerB64}.${payloadB64}.`
    } else if (mutation.kind === 'expired_replay') {
      const nowSec = Math.floor(Date.now() / 1000)
      const skew = Math.max(1, Math.min(mutation.skewSeconds ?? 3600, 31_536_000))
      const curExp = typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : nowSec
      const nextPayload = { ...payload, exp: Math.min(curExp, nowSec) - skew }
      mutatedJwt = `${headerB64}.${encodeJwtJson(nextPayload)}.${sigB64}`
    } else if (mutation.kind === 'kid_inject') {
      if (/[\r\n\0]/.test(mutation.value) || hasDestructiveContent(mutation.value)) {
        deny('kid_inject value rejected.')
      }
      const nextHeader = { ...header, kid: mutation.value }
      mutatedJwt = `${encodeJwtJson(nextHeader)}.${payloadB64}.${sigB64}`
    } else if (mutation.kind === 'jku_x5u_canary') {
      const hdrField = mutation.header ?? 'jku'
      let canaryUrl = mutation.url ?? mutation.value
      const cb = this.options.canaryBroker ?? grant.canaryBroker
      if (canaryUrl) {
        if (/[\r\n\0]/.test(canaryUrl) || hasDestructiveContent(canaryUrl)) {
          deny('jku_x5u_canary URL rejected.')
        }
        let parsedCanary: URL
        try {
          parsedCanary = new URL(canaryUrl)
        } catch {
          deny('jku_x5u_canary URL is malformed.')
        }
        if (parsedCanary.protocol !== 'http:' && parsedCanary.protocol !== 'https:') {
          deny('jku_x5u_canary URL must use http: or https: protocol.')
        }
        if (parsedCanary.search || parsedCanary.hash || parsedCanary.username || parsedCanary.password) {
          deny('jku_x5u_canary URL must not contain query, fragment, or userinfo.')
        }
        if (!canaryUrlRegex.test(parsedCanary.pathname)) {
          deny('jku_x5u_canary URL must target a Kovo CanaryBroker endpoint.')
        }
        const canaryHost = parsedCanary.hostname.toLowerCase().replace(/^\[|\]$/g, '')
        const canaryAddrClass = EgressGateway.classifyDetailedAddress(canaryHost)
        if (
          canaryAddrClass === 'metadata_or_link_local' ||
          canaryHost === 'metadata.google.internal' ||
          canaryHost === 'metadata.goog'
        ) {
          deny('jku_x5u_canary URL cannot target cloud metadata or link-local endpoints.')
        }
        if (isIpLiteralHost(canaryHost)) {
          if (!prepared.localLab && canaryAddrClass !== 'public') {
            deny('jku_x5u_canary URL cannot target private or loopback IPs on public projects.')
          }
        } else if (
          !prepared.localLab &&
          (canaryHost === 'localhost' || canaryHost.endsWith('.localhost') || canaryHost.endsWith('.local') || canaryHost.endsWith('.internal'))
        ) {
          deny('jku_x5u_canary URL cannot target local/internal hostnames on public projects.')
        }
        if (cb) {
          const info = cb.listenerInfo()
          const allowedOrigins = new Set<string>()
          for (const base of [info.effectiveBaseUrl, info.localBaseUrl, info.publicBaseUrl]) {
            if (base) {
              try { allowedOrigins.add(new URL(base).origin) } catch { /* ignore */ }
            }
          }
          if (allowedOrigins.size > 0 && !allowedOrigins.has(parsedCanary.origin)) {
            deny('jku_x5u_canary URL origin does not match the active Kovo CanaryBroker.')
          }
        }
      } else {
        if (cb) {
          if (!cb.listenerInfo().running) await cb.startListener()
          const minted = cb.mintCanary(
            req.runId ?? 'auth-mutation',
            `jwt-${hdrField}-canary`,
            prepared.initialOrigin,
          )
          canaryUrl = minted.httpUrl
        } else if (grant.mintCanary) {
          const minted = grant.mintCanary(`jwt-${hdrField}-canary`, prepared.initialOrigin)
          canaryUrl = minted?.httpUrl ?? minted?.url
        }
        if (!canaryUrl) {
          deny('jku_x5u_canary requires an explicit CanaryBroker URL or active CanaryBroker.')
        }
      }
      const nextHeader = { ...header, [hdrField]: canaryUrl }
      mutatedJwt = `${encodeJwtJson(nextHeader)}.${payloadB64}.${sigB64}`
    } else if (mutation.kind === 'rs256_to_hs256_jwks') {
      const jwksTarget = mutation.jwksUrl ?? `${prepared.initialOrigin}/.well-known/jwks.json`
      let parsedJwks: URL
      try {
        parsedJwks = new URL(jwksTarget)
      } catch {
        deny('rs256_to_hs256_jwks jwksUrl is malformed.')
      }
      const jwksEx = await this.executeHttp({
        origin: parsedJwks.origin,
        method: 'GET',
        pathAndQuery: parsedJwks.pathname + parsedJwks.search,
        headers: { accept: 'application/json' },
        followRedirects: false,
        runId: req.runId,
        assignmentId: req.assignmentId,
        traceId: req.traceId,
      }, grant, signal)
      if (jwksEx.status < 200 || jwksEx.status >= 300) {
        deny(`Failed to fetch JWKS (${jwksEx.status}) for rs256_to_hs256_jwks.`)
      }
      let keys: Array<Record<string, unknown>> = []
      try {
        const parsed = JSON.parse(jwksEx.body) as { keys?: Array<Record<string, unknown>> }
        if (Array.isArray(parsed.keys)) keys = parsed.keys
      } catch {
        keys = []
      }
      const targetKid = typeof header.kid === 'string' ? header.kid : undefined
      const selectedJwk =
        (targetKid ? keys.find(k => k.kid === targetKid) : undefined) ??
        keys.find(k => k.kty === 'RSA') ??
        keys[0]
      if (!selectedJwk) {
        deny('No usable RSA key found in JWKS for rs256_to_hs256_jwks.')
      }
      let pem: string
      try {
        pem = createPublicKey({ key: selectedJwk as never, format: 'jwk' })
          .export({ type: 'spki', format: 'pem' })
          .toString()
      } catch {
        deny('JWKS key could not be exported as SPKI PEM.')
      }
      const nextHeader = { ...header, alg: 'HS256' }
      const signingInput = `${encodeJwtJson(nextHeader)}.${payloadB64}`
      const hmacSig = createHmac('sha256', pem).update(signingInput).digest('base64url')
      mutatedJwt = `${signingInput}.${hmacSig}`
    } else if (mutation.kind === 'claim_swap') {
      const isUnsigned = String(header.alg ?? '').toLowerCase() === 'none' || sigB64 === ''
      if (!prepared.localLab && !isUnsigned) {
        deny('claim_swap on signed tokens is restricted to local-lab or unsigned tokens.')
      }
      const nextPayload = { ...payload, ...mutation.claims }
      mutatedJwt = `${headerB64}.${encodeJwtJson(nextPayload)}.${sigB64}`
    }

    this.registerSecret(authRunKey, `jwt:mutated:${mutation.kind}`, mutatedJwt, authStorage)
    const mutatedParts = mutatedJwt.split('.')
    if (mutatedParts.length >= 2 && mutatedParts[0] && mutatedParts[1]) {
      this.registerSecret(authRunKey, `jwt:mutated_hp:${mutation.kind}`, `${mutatedParts[0]}.${mutatedParts[1]}`, authStorage)
      if (mutatedParts[1] !== payloadB64) {
        this.registerSecret(authRunKey, `jwt:mutated_payload:${mutation.kind}`, mutatedParts[1], authStorage)
      }
    }
    if (jwtSource.kind === 'header') {
      hdrs[jwtSource.key] = `Bearer ${mutatedJwt}`
    } else {
      const pairs = parseCookieHeaderPairs(hdrs[jwtSource.key] ?? '')
      pairs.set(jwtSource.cookieName, mutatedJwt)
      hdrs[jwtSource.key] = [...pairs.entries()].map(([k, v]) => `${k}=${v}`).join('; ')
    }
  }

  protected async runPipeline(request: ExchangeRequest, hooks: ExchangeHooks, hopLimit: number): Promise<ExchangeCtx> {
    const deps = { killSwitch: this.getKillSwitch(), transports: this.transports }
    const ctx = createExchangeCtx({ request, deps, hooks, hopLimit })
    try {
      return await runExchangePipeline(ctx)
    } finally {
      try { this.options.onExchangeTrace?.(ctx.protocol, ctx.meta) } catch { /* diagnostics observer must never alter an exchange */ }
    }
  }

  /**
   * R2-08: Emit a structured degradation event when a mutating floor-recipe state restore fails
   * or is denied. Best-effort telemetry: never throws.
   */
  emitRestoreDegradationEvent(input: {
    runId?: string
    grant?: Pick<Grant, 'scopePolicy' | 'storage'>
    detail: Record<string, unknown>
    message: string
  }): void {
    try {
      const runKey = this.resolveScopeRunKey({ runId: input.runId }, input.grant as Grant | undefined)
      const store = input.grant?.storage ?? this.options.storage
      store?.event?.(
        runKey === 'default' ? null : runKey,
        'floor_recipe.restore_degraded',
        input.message,
        {
          runId: runKey,
          degradation: 'floor_recipe_restore_failed',
          ...input.detail,
        },
      )
    } catch {
      // Telemetry is best-effort and must never mask primary execution results.
    }
  }
}
