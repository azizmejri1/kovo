/**
 * Request-broker HTTP/2 layer: the C-1 brokered single-hop HTTP/2 exchange and its stage hooks.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { injectPersonaHeadersOntoOutbound } from '../../broker-session-isolation.ts'
import { boundSignal, httpResponse, requireExchangeResult } from './pipeline.ts'
import type { ExchangeHooks } from './spi.ts'
import { H2_HOP_BY_HOP_HEADERS } from './broker-helpers.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  buildWireCredentialProvenance,
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
} from './broker-types.ts'
import { BrokerExchangeStagesBase, type ExchangeHopState } from './broker-exchange-stages.ts'
import type { Grant, RequestBroker } from './broker.ts'

type H2InternalOptions = {
  reauthAttempted?: boolean
  refreshedPersonaHeaders?: Record<string, string>
}

/** HTTP/2 layer of `RequestBroker`. */
export abstract class BrokerH2ExchangeBase extends BrokerExchangeStagesBase {
  protected abstract applyLabTraceIdHeader(
    ...args: Parameters<RequestBroker['applyLabTraceIdHeader']>
  ): ReturnType<RequestBroker['applyLabTraceIdHeader']>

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
    internalOptions: H2InternalOptions = {},
  ): Promise<BrokerExchangeResult> {
    // W2-A: EXCHANGE_PIPELINE -> HOP_PIPELINE (single hop) -> h2 Transport -> PROJECTORS.
    const hooks = this.h2ExchangeHooks(req, grant, internalOptions)
    return requireExchangeResult(
      await this.runPipeline({ protocol: 'h2', http: req, grant, signal }, hooks, 0),
    )
  }

  /**
   * Outbound HTTP/2 request headers: caller headers minus pseudo/host/hop-by-hop (and any
   * `Connection`-listed) names, then the transport UA/header profile and protocol defaults.
   */
  private buildH2OutboundHeaders(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
  ): Record<string, string> {
    const { cleanHeaders, prepared } = s
    const outboundHeaders: Record<string, string> = {}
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
      if (lower === 'host' || H2_HOP_BY_HOP_HEADERS.has(lower) || connectionListed.has(lower))
        continue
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
    this.applyLabTraceIdHeader(outboundHeaders, req, s.localLab)
    return outboundHeaders
  }

  /** H2 stage hooks (Section 3.2 `appliesTo` includes 'h2'): the single-hop C-1 HTTP/2 exchange. */
  protected h2ExchangeHooks(
    req: BrokerHttpRequest,
    grant: Grant,
    internalOptions: H2InternalOptions,
  ): ExchangeHooks {
    const s = this.newExchangeHopState(grant) as ExchangeHopState
    const deny = (message: string): never =>
      this.denyExchangeHop(s, req, grant, req.method, message)

    const stages: ExchangeHooks['stages'] = {
      'request-admission': () => {
        s.prepared = this.prepareHttpRequest(req, grant, { kind: 'http2' })
      },
      'auth-mutation': async ctx => {
        await this.applyAuthMutationIfNeeded(s.prepared, req, grant, boundSignal(ctx))
      },
      'session-binding': async ctx => {
        const { prepared } = s
        s.ks = ctx.deps.killSwitch
        ;({
          initialOrigin: s.initialOrigin,
          localLab: s.localLab,
          personaHandle: s.personaHandle,
          cleanHeaders: s.cleanHeaders,
          secrets: s.secrets,
          maxRps: s.maxRps,
          timeoutMs: s.timeoutMs,
        } = prepared)
        s.url = new URL(prepared.url.href)
        s.effectivePersona = await this.resolveEffectivePersonaHeaders(
          req,
          grant,
          s.initialOrigin,
          s.personaHandle,
          prepared.resolvedPersonaHeaders,
          internalOptions.refreshedPersonaHeaders,
          s.extraSecrets,
        )
        s.personaHeaders = s.effectivePersona.personaHeaders
        s.includePersona = Boolean(s.personaHeaders && Object.keys(s.personaHeaders).length > 0)
        s.jar = this.getOrCreateSessionJar(req, grant)

        s.started = Date.now()
        s.deadline = AbortSignal.any([boundSignal(ctx), AbortSignal.timeout(s.timeoutMs)])
      },
      'hop-preflight': () => {
        s.ks.assertAllowed(grant.tenantId ?? null)
        s.deadline.throwIfAborted()
      },
      'dns-pin': async () => {
        s.addresses = await this.resolveAndCheckAddresses(
          s.url.hostname,
          grant,
          s.deadline,
          s.url.origin,
          {
            method: req.method,
            path: `${s.url.pathname}${s.url.search}`,
            ...(s.includePersona && s.personaHandle ? { persona: s.personaHandle } : {}),
            secrets: req.secrets,
          },
          s.localLab,
        )
      },
      'credential-injection': () => {
        // Build outbound HTTP/2 headers with transport UA/authorized profile & hop-by-hop stripping.
        const outboundHeaders = (s.outboundHeaders = this.buildH2OutboundHeaders(s, req))
        const { personaCookieRaw, vaultHeaderNames } = injectPersonaHeadersOntoOutbound({
          includePersona: s.includePersona,
          personaHeaders: s.personaHeaders,
          outboundHeaders,
          stripSensitiveHeaders: false,
          setHeader: (headers, key, value) => this.setOutboundHeader(headers, key, value),
        })
        if (s.prepared.syntheticAuthHeader) {
          outboundHeaders[s.prepared.syntheticAuthHeader.name.toLowerCase()] =
            s.prepared.syntheticAuthHeader.value
        }

        const { mergedCookies, jarCookieNames, vaultCookieNames } = this.bindHopCookies(
          s,
          req,
          grant,
          {
            personaCookieRaw,
            isCrossOriginHop: false,
            activeMethod: req.method,
            deny,
          },
        )

        s.wireCredentialProvenance = buildWireCredentialProvenance({
          outboundHeaders,
          vaultHeaderNames,
          vaultCookieNames,
          jarCookieNames,
          mergedCookieNames: [...mergedCookies.keys()],
          personaHandle: s.includePersona ? (s.personaHandle ?? null) : null,
          session: s.jar ? s.jar.session : null,
          authMutated: Boolean(req.authMutation),
          ephemeralObservedAuth: s.prepared.ephemeralObservedAuth,
        })
      },
      'rate-limit-lease': async ctx => {
        const chosenAddress = await this.leaseExchangeSlot(s, ctx, req, grant, {
          method: req.method,
          signal: boundSignal(ctx),
          slot: { bypassConcurrency: false },
        })

        const maxResponseBytes = Math.min(req.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes)
        ctx.hop.method = req.method
        ctx.hop.wire = {
          protocol: 'h2',
          url: s.url,
          address: chosenAddress,
          addresses: s.addresses,
          deadline: s.deadline,
          auditOrigin: s.url.origin,
          allowLocalLab: s.localLab,
          timeoutMs: s.timeoutMs,
          maxResponseBytes,
          options: {
            method: req.method,
            headers: s.outboundHeaders,
            // Same single bridge as H1: a Buffer binary multipart body is written verbatim by the dialer.
            ...(s.prepared.preparedBody !== undefined
              ? { body: s.prepared.preparedBody as string }
              : {}),
            maxBodyBytes: maxResponseBytes,
            readBody: true,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            tenantId: grant.tenantId ?? null,
            killSwitch: s.ks,
          },
        }
      },
      'response-capture': ctx => {
        s.response = httpResponse(ctx)
        s.ks.assertAllowed(grant.tenantId ?? null)
        s.deadline.throwIfAborted()
        this.observeExchangeResponse(s, ctx, req, grant)
      },
      'session-refresh': async ctx => {
        // Session-expiry auto-refresh on HTTP/2: invoke rate-limited persona re-auth once, then retry.
        const refreshed = await this.refreshExchangePersona(
          s,
          req,
          grant,
          internalOptions.reauthAttempted,
        )
        if (refreshed?.ok) {
          ctx.result = await this.executeHttp2Exchange(req, grant, ctx.request.signal, {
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
        this.captureExchangeJar(s, grant, req.method, s.prepared.preparedBody)
      },
      'second-order-canary-scan': () => {
        this.scanExchangeSecondOrder(s, req, grant)
      },
      'redaction-projection': ctx => {
        ctx.result = this.projectExchangeResult(s, req, grant, {
          redirectOrigins: [s.url.origin],
          redirectPaths: [],
        })
      },
    }
    return {
      stages,
      onWireError: (ctx, err) => this.recordExchangeWireError(s, grant, boundSignal(ctx), err),
      onHopLimit: null,
    }
  }
}
