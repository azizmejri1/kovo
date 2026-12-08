/**
 * Request-broker HTTP/1.1 layer: the brokered HTTP/1.1 exchange stage hooks with per-hop scope
 * re-admission, CSRF binding, session re-auth retry and redirect following.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { isLocalLabAutoApprovalOrigin } from './approval-judge.ts'
import { bindRawWirePath } from '../egress/gateway-http1.ts'
import { injectPersonaHeadersOntoOutbound } from '../../broker-session-isolation.ts'
import { boundSignal, httpResponse } from './pipeline.ts'
import type { ExchangeCtx, ExchangeHooks } from './spi.ts'
import {
  crossOriginSensitiveHeaders,
  encodeMultipartParts,
  stripRedirectHeaders,
} from './broker-helpers.ts'
import {
  type BrokerHttpRequest,
  buildWireCredentialProvenance,
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
  maxRedirects,
} from './broker-types.ts'
import {
  csrfCookieNameRegex,
  type ExchangeHopState,
  type HopCookieBinding,
  type VaultHeaderNames,
} from './broker-exchange-stages.ts'
import {
  cookieDomainMatches,
  cookiePathMatches,
  type SessionJar,
  type StoredCsrfToken,
} from './broker-jar.ts'
import { BrokerH2ExchangeBase } from './broker-exchange-h2.ts'
import type { Grant, RequestBroker } from './broker.ts'
import { shouldBlockSessionDestructiveLogout } from './session-destructive-path.ts'

type PreparedHttp = ReturnType<RequestBroker['prepareHttpRequest']>
type H1Options = Parameters<RequestBroker['executePreparedHttp']>[4]

/** H1 hop state: the shared exchange state plus the redirect-following hop fields. */
interface H1HopState extends ExchangeHopState {
  signal: AbortSignal
  followRedirects: boolean
  redirectOrigins: Set<string>
  activeMethod: BrokerHttpRequest['method']
  activeBody: PreparedHttp['preparedBody']
  activeHeaders: Record<string, string>
  isCrossOriginHop: boolean
  vaultHeaderNames: VaultHeaderNames
  cookies: HopCookieBinding
  hopBody: string | Buffer | undefined
  injectedCsrfHeaderName: string | undefined
  readonly redirectPaths: string[]
  stripSensitiveHeaders: boolean
  stripEntityHeaders: boolean
  redirect: number
}

/** HTTP/1.1 layer of `RequestBroker`. */
export abstract class BrokerH1ExchangeBase extends BrokerH2ExchangeBase {
  /**
   * H1 stage hooks (Section 3.2 `appliesTo` includes 'h1'): the brokered HTTP/1.1 exchange with
   * per-hop scope re-admission, CSRF binding, session re-auth retry and redirect following. A
   * `prepared` request (batch / race burst / re-auth retry) skips re-preparation.
   */
  protected h1ExchangeHooks(
    preparedInput: PreparedHttp | null,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): ExchangeHooks {
    const fresh: Partial<H1HopState> = {
      ...this.newExchangeHopState(grant),
      isCrossOriginHop: false,
      redirectPaths: [],
      stripSensitiveHeaders: false,
      stripEntityHeaders: false,
      redirect: 0,
    }
    const s = fresh as H1HopState
    const stages: ExchangeHooks['stages'] = {
      ...this.h1RequestStages(s, preparedInput, req, grant, options),
      ...this.h1ResponseStages(s, req, grant, options),
    }
    return {
      stages,
      onWireError: (_ctx, err) => this.recordExchangeWireError(s, grant, s.signal, err),
      onHopLimit: () => this.denyH1Hop(s, req, grant, 'The response exceeded the redirect limit.'),
    }
  }

  private denyH1Hop(s: H1HopState, req: BrokerHttpRequest, grant: Grant, message: string): never {
    return this.denyExchangeHop(s, req, grant, s.activeMethod, message)
  }

  /** Kill-switch + deadline + per-hop scope re-admission (a denied hop purges the run's jars for that origin). */
  private checkH1Hop(s: H1HopState, req: BrokerHttpRequest, grant: Grant): void {
    s.ks.assertAllowed(grant.tenantId ?? null)
    s.deadline.throwIfAborted()
    const hop = this.admissionEngine.admitScopeHop(s.url, grant, {
      allowQuery: true,
      redirectHop: s.redirect > 0,
      ...(s.redirect === 0 && s.prepared.rawPath !== undefined ? { rawWirePath: true } : {}),
    })
    if (!hop.allowed) {
      this.purgeSessionJars(req.runId ?? grant.scopePolicy?.runId ?? undefined, s.url.origin)
      this.denyH1Hop(s, req, grant, hop.reason)
    }
  }

  /**
   * 307/308 preserve the method and body. A state-changing redirect therefore needs a fresh
   * exact-fingerprint authorization for the *target* (origin + method + path/query + body):
   * the approval that covered the first path must never be re-sent to a different one. GET/HEAD
   * redirects stay read-only and are followed without another approval.
   */
  private authorizeH1RedirectTarget(
    s: H1HopState,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
    target: URL,
    bodyForHop: string | Buffer | undefined,
  ): void {
    const { activeMethod, activeBody, includePersona, personaHandle } = s
    if (
      activeMethod === 'GET' ||
      activeMethod === 'HEAD' ||
      (activeMethod === 'OPTIONS' && (activeBody === undefined || activeBody === ''))
    )
      return
    const targetPathAndQuery = `${target.pathname}${target.search}`
    const multipart = Array.isArray(req.multipartParts) && req.multipartParts.length > 0
    const hopDecision = this.admissionEngine.admit(
      {
        kind: 'http',
        origin: target.origin,
        method: activeMethod,
        pathAndQuery: targetPathAndQuery,
        headers: s.activeHeaders,
        normalizedHeaders: s.activeHeaders,
        checkCallerHeaders: false,
        body: multipart || typeof bodyForHop !== 'string' ? undefined : bodyForHop,
        multipartParts: multipart ? req.multipartParts : undefined,
        personaHandle: includePersona ? (personaHandle ?? null) : null,
        ...(req.allowSessionDestructive === true ? { allowSessionDestructive: true } : {}),
        scopeHook: req.scopeHook ?? null,
        redirectHop: true,
        isRaceBurst: options.raceBurst === true,
        runId: req.runId,
        assignmentId: req.assignmentId,
      },
      grant,
    )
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

  /** Stages up to the wire: admission, auth mutation, session binding, hop preflight, DNS pin, credentials, CSRF. */
  private h1RequestStages(
    s: H1HopState,
    preparedInput: PreparedHttp | null,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): ExchangeHooks['stages'] {
    const deny = (message: string): never => this.denyH1Hop(s, req, grant, message)
    return {
      'request-admission': () => {
        s.prepared = preparedInput ?? this.prepareHttpRequest(req, grant)
      },
      'auth-mutation': async ctx => {
        await this.applyAuthMutationIfNeeded(s.prepared, req, grant, boundSignal(ctx))
      },
      'session-binding': async ctx => {
        const { prepared } = s
        s.signal = boundSignal(ctx)
        s.ks = ctx.deps.killSwitch
        ;({
          initialOrigin: s.initialOrigin,
          localLab: s.localLab,
          personaHandle: s.personaHandle,
          cleanHeaders: s.cleanHeaders,
          secrets: s.secrets,
          followRedirects: s.followRedirects,
          maxRps: s.maxRps,
          timeoutMs: s.timeoutMs,
        } = prepared)
        s.effectivePersona = await this.resolveEffectivePersonaHeaders(
          req,
          grant,
          s.initialOrigin,
          s.personaHandle,
          prepared.resolvedPersonaHeaders,
          options.refreshedPersonaHeaders,
          s.extraSecrets,
          options.raceBurst,
        )
        s.personaHeaders = s.effectivePersona.personaHeaders
        s.url = new URL(prepared.url.href)
        s.jar = this.getOrCreateSessionJar(req, grant)

        s.started = Date.now()
        s.deadline = AbortSignal.any([s.signal, AbortSignal.timeout(s.timeoutMs)])
        s.redirectOrigins = new Set<string>([s.url.origin])
        s.activeMethod = req.method
        s.activeBody = prepared.preparedBody
        s.activeHeaders = { ...s.cleanHeaders }
        s.includePersona = Boolean(s.personaHeaders && Object.keys(s.personaHeaders).length > 0)
      },
      'hop-preflight': ctx => {
        s.redirect = ctx.hop.index
        this.checkH1Hop(s, req, grant)
        s.redirectOrigins.add(s.url.origin)
        s.isCrossOriginHop = s.url.origin !== s.initialOrigin
        // Hard invariant: NEVER forward persona credentials across cross-origin redirects.
        if (s.isCrossOriginHop) {
          s.includePersona = false
          s.stripSensitiveHeaders = true
        }
      },
      'dns-pin': async () => {
        s.addresses =
          s.redirect === 0 && options.preResolvedAddresses
            ? options.preResolvedAddresses
            : await this.resolveAndCheckAddresses(
                s.url.hostname,
                grant,
                s.deadline,
                s.url.origin,
                {
                  method: s.activeMethod,
                  path: `${s.url.pathname}${s.url.search}`,
                  ...(s.includePersona && s.personaHandle ? { persona: s.personaHandle } : {}),
                  secrets: req.secrets,
                },
                s.localLab,
              )
        this.checkH1Hop(s, req, grant)
      },
      'credential-injection': () => {
        const outboundHeaders = (s.outboundHeaders = stripRedirectHeaders(
          s.activeHeaders,
          s.stripSensitiveHeaders,
          s.stripEntityHeaders,
        ))
        const injected = injectPersonaHeadersOntoOutbound({
          includePersona: s.includePersona,
          personaHeaders: s.personaHeaders,
          outboundHeaders,
          stripSensitiveHeaders: s.stripSensitiveHeaders,
          crossOriginSensitiveHeaders,
          setHeader: (headers, key, value) => this.setOutboundHeader(headers, key, value),
        })
        const personaCookieRaw = injected.personaCookieRaw
        s.vaultHeaderNames = injected.vaultHeaderNames
        if (s.prepared.syntheticAuthHeader && !s.stripSensitiveHeaders) {
          this.setOutboundHeader(
            outboundHeaders,
            s.prepared.syntheticAuthHeader.name,
            s.prepared.syntheticAuthHeader.value,
          )
        }

        this.applyLabTraceIdHeader(outboundHeaders, req, s.localLab)

        s.cookies = this.bindHopCookies(s, req, grant, {
          personaCookieRaw,
          isCrossOriginHop: s.isCrossOriginHop,
          activeMethod: s.activeMethod,
          deny,
        })
      },
      'csrf-binding': () => {
        this.bindH1HopCsrf(s, req, grant)
      },
    }
  }

  /**
   * CSRF token to bind on a same-origin hop: the configured cookie, else the jar's stored token,
   * else a double-submit cookie supplied by the Persona Vault.
   */
  private resolveHopCsrfToken(
    jar: SessionJar,
    url: URL,
    cookieName: string | undefined,
    vaultCookies: ReadonlyMap<string, string>,
  ): StoredCsrfToken | undefined {
    let csrfToken: StoredCsrfToken | undefined
    if (cookieName) {
      const nowTs = Date.now()
      for (const entry of jar.cookies.values()) {
        if (
          cookieDomainMatches(entry, url) &&
          entry.name === cookieName &&
          cookiePathMatches(url.pathname, entry.path) &&
          !(entry.secure && url.protocol !== 'https:') &&
          !(entry.expiresAt !== undefined && entry.expiresAt <= nowTs)
        ) {
          csrfToken = {
            value: this.decodeCsrfToken(entry.value),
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
          value: this.decodeCsrfToken(value),
          sourceKind: 'vault_cookie',
          detectedName: name,
          updatedAt: Date.now(),
        }
        break
      }
    }
    return csrfToken
  }

  /** Automatic CSRF token binding (same-origin only) + the hop's wire credential provenance. */
  private bindH1HopCsrf(s: H1HopState, req: BrokerHttpRequest, grant: Grant): void {
    const { jar, url, outboundHeaders } = s
    s.hopBody = s.activeBody
    let hopContentType: string | undefined
    s.injectedCsrfHeaderName = undefined
    if (jar && req.csrfBind && !s.isCrossOriginHop) {
      const cfg = req.csrfBind === true ? {} : req.csrfBind
      const csrfToken = this.resolveHopCsrfToken(jar, url, cfg.cookieName, s.vaultCookies)
      if (csrfToken) {
        this.registerSecret(
          jar.runId,
          `csrf:${jar.session}:${csrfToken.detectedName ?? 'token'}`,
          csrfToken.value,
          this.options.storage ?? grant.storage,
        )
        const fromCookie =
          csrfToken.sourceKind === 'cookie' || csrfToken.sourceKind === 'vault_cookie'
        const detectedLower = fromCookie ? csrfToken.detectedName?.toLowerCase() : undefined
        // Each double-submit cookie convention reads its own header: Angular `XSRF-TOKEN` -> `X-XSRF-TOKEN`,
        // Django `csrftoken` -> `X-CSRFToken` (`HTTP_X_CSRFTOKEN`); everything else -> `X-CSRF-Token`.
        const headerName =
          cfg.headerName ??
          (detectedLower === 'xsrf-token'
            ? 'X-XSRF-TOKEN'
            : detectedLower === 'csrftoken'
              ? 'X-CSRFToken'
              : 'X-CSRF-Token')
        const hasHeaderAlready = Object.keys(outboundHeaders).some(
          k => k.toLowerCase() === headerName.toLowerCase(),
        )
        if (!hasHeaderAlready && !/[\r\n\0]/.test(headerName)) {
          outboundHeaders[headerName.toLowerCase()] = csrfToken.value
          s.injectedCsrfHeaderName = headerName.toLowerCase()
        }
        const method = s.activeMethod
        // A header-credential persona only needs the header to satisfy a passive jar session's CSRF check; never
        // rewrite its probe body (the body is the exchange's evidence).
        const headerOnlyHop = s.vaultCookies.size === 0 && s.vaultHeaderNames.length > 0
        const unsafe =
          method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE'
        if (unsafe && !headerOnlyHop) {
          const ct =
            Object.entries(outboundHeaders)
              .find(([k]) => k.toLowerCase() === 'content-type')?.[1]
              ?.toLowerCase() ?? ''
          if (ct.includes('application/x-www-form-urlencoded')) {
            const fieldName = cfg.fieldName ?? csrfToken.detectedName ?? '_csrf'
            const params = new URLSearchParams(typeof s.hopBody === 'string' ? s.hopBody : '')
            if (!params.has(fieldName)) {
              params.set(fieldName, csrfToken.value)
              s.hopBody = params.toString()
            }
          } else if (
            ct.includes('application/json') &&
            (cfg.fieldName || csrfToken.sourceKind === 'json')
          ) {
            const fieldName = cfg.fieldName ?? csrfToken.detectedName ?? 'csrfToken'
            try {
              const parsed =
                typeof s.hopBody === 'string' && s.hopBody ? (JSON.parse(s.hopBody) as unknown) : {}
              if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                const rec = parsed as Record<string, unknown>
                if (!(fieldName in rec)) {
                  rec[fieldName] = csrfToken.value
                  s.hopBody = JSON.stringify(rec)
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
              s.hopBody = encoded.body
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

    s.wireCredentialProvenance = buildWireCredentialProvenance({
      outboundHeaders,
      vaultHeaderNames: s.vaultHeaderNames,
      vaultCookieNames: s.cookies.vaultCookieNames,
      jarCookieNames: s.cookies.jarCookieNames,
      mergedCookieNames: [...s.cookies.mergedCookies.keys()],
      injectedCsrfHeaderName: s.injectedCsrfHeaderName,
      personaHandle: s.includePersona ? (s.personaHandle ?? null) : null,
      session: jar ? jar.session : null,
      authMutated: Boolean(req.authMutation),
      ephemeralObservedAuth: s.prepared.ephemeralObservedAuth,
    })
  }

  /**
   * Follow a `Location` redirect (3xx without `Location`, e.g. a Next.js Server Action 303 +
   * `x-action-redirect`, is not followable: it is the final recorded exchange, never a tool error).
   */
  private followH1Redirect(
    s: H1HopState,
    ctx: ExchangeCtx,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): void {
    const { response } = s
    if (
      s.followRedirects &&
      [301, 302, 303, 307, 308].includes(response.status) &&
      response.headers.location
    ) {
      const location = response.headers.location
      if (s.redirect === maxRedirects) {
        return this.denyH1Hop(
          s,
          req,
          grant,
          'The response could not be followed within the redirect limit.',
        )
      }
      let nextUrl: URL
      try {
        nextUrl = new URL(location, s.url)
      } catch {
        return this.denyH1Hop(s, req, grant, 'The redirect destination is invalid.')
      }
      // Never follow a persona-carrying same-origin hop into logout / signout: the 3xx stays the final
      // recorded exchange so the live persona session is not revoked by a redirect (shared admission predicate).
      const blockLogoutHop = shouldBlockSessionDestructiveLogout({
        hasPersona: s.includePersona && nextUrl.origin === s.initialOrigin,
        pathname: nextUrl.pathname,
        allowSessionDestructive: req.allowSessionDestructive === true,
        hasAuthMutation: Boolean(req.authMutation),
      })
      if (blockLogoutHop) return
      s.url = nextUrl
      // Local-lab containment: Tier-3 auto-approval is bound to the isolated lab origin, so a
      // redirect must never carry it to an external host — even if that host was (mis)scoped.
      if (s.localLab && !isLocalLabAutoApprovalOrigin(s.url.origin)) {
        return this.denyH1Hop(
          s,
          req,
          grant,
          'Local-lab requests may not follow redirects outside the isolated lab network.',
        )
      }
      const targetOrigin = s.url.origin
      const nextIsCrossOrigin = targetOrigin !== s.initialOrigin
      const nextIsPostToGet =
        (response.status === 301 || response.status === 302 || response.status === 303) &&
        s.activeMethod === 'POST'
      if (response.status === 301 || response.status === 302 || response.status === 303) {
        s.activeMethod = 'GET'
        s.activeBody = undefined
      } else {
        // 307/308 re-send the same method and body. Re-authorize the exact redirect target before
        // a single byte is sent there; fail closed with the target in BrokerApprovalRequired.
        this.authorizeH1RedirectTarget(s, req, grant, options, s.url, s.hopBody ?? s.activeBody)
      }
      s.activeHeaders = stripRedirectHeaders(s.activeHeaders, nextIsCrossOrigin, nextIsPostToGet)
      s.stripSensitiveHeaders ||= nextIsCrossOrigin
      s.stripEntityHeaders ||= nextIsPostToGet
      s.redirectPaths.push(`${s.url.pathname}${s.url.search}`)
      ctx.hop.next = 'redirect'
    }
  }

  /** Stages from the wire lease on: slot lease, response capture, session refresh, jar, redirect, scan, projection. */
  private h1ResponseStages(
    s: H1HopState,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): ExchangeHooks['stages'] {
    return {
      'rate-limit-lease': async ctx => {
        const chosenAddress = await this.leaseExchangeSlot(s, ctx, req, grant, {
          method: s.activeMethod,
          signal: s.signal,
          slot: options,
        })
        const hopRawPath = s.redirect === 0 ? s.prepared.rawPath : undefined
        const wireUrl = hopRawPath ? bindRawWirePath(new URL(s.url.href), hopRawPath) : s.url
        ctx.hop.method = s.activeMethod
        ctx.hop.wire = {
          protocol: 'h1',
          url: wireUrl,
          address: chosenAddress,
          deadline: s.deadline,
          auditOrigin: s.url.origin,
          options: {
            method: s.activeMethod,
            headers: s.outboundHeaders,
            // Binary multipart bodies are staged as a Buffer; the raw dialer writes a Buffer verbatim, while every
            // non-broker transport consumer keeps the shared string-typed wire contract (one documented bridge).
            ...(s.hopBody !== undefined ? { body: s.hopBody as string } : {}),
            maxBodyBytes: Math.min(req.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes),
            readBody: true,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            tenantId: grant.tenantId ?? null,
            killSwitch: s.ks,
            ...(hopRawPath ? { rawPath: hopRawPath } : {}),
            ...(options.raceBarrier ? { raceBarrier: options.raceBarrier } : {}),
          },
        }
      },
      'response-capture': ctx => {
        s.response = httpResponse(ctx)
        this.checkH1Hop(s, req, grant)
        this.observeExchangeResponse(s, ctx, req, grant)
      },
      'session-refresh': async ctx => {
        // Session-expiry auto-refresh (401, pre-redirect 3xx login redirect, 403 session-expired, Clerk signed-out):
        // invoke the rate-limited persona re-auth callback once, then retry with fresh Vault credentials.
        const refreshed = await this.refreshExchangePersona(s, req, grant, options.reauthAttempted)
        if (refreshed?.ok) {
          const refreshedPrepared = {
            ...s.prepared,
            secrets: this.collectRequestSecrets(req, grant),
          }
          ctx.result = await this.executePreparedHttp(refreshedPrepared, req, grant, s.signal, {
            ...options,
            reauthAttempted: true,
            ...(refreshed.rebuilt ? { refreshedPersonaHeaders: refreshed.rebuilt } : {}),
          })
          ctx.meta.shortCircuit = {
            by: 'session-refresh',
            reason: 'persona re-authenticated; exchange retried once',
          }
        }
      },
      'cookie-jar-capture': () => {
        this.captureExchangeJar(s, grant, s.activeMethod, s.hopBody ?? s.activeBody)
      },
      'redirect-follow': ctx => {
        this.followH1Redirect(s, ctx, req, grant, options)
      },
      'second-order-canary-scan': () => {
        this.scanExchangeSecondOrder(s, req, grant)
      },
      'redaction-projection': ctx => {
        ctx.result = this.projectExchangeResult(s, req, grant, {
          redirectOrigins: [...s.redirectOrigins],
          redirectPaths: s.redirectPaths,
          injectedCsrfHeaderName: s.injectedCsrfHeaderName,
        })
      },
    }
  }
}
