/**
 * `RequestAdmissionEngine.admit` stages (split from the `request-admission.ts` facade).
 *
 * The single-request admission decision runs as an ordered, fail-closed pipeline; each stage either returns
 * the final {@link AdmissionDecision} or hands a widened context to the next stage, in exactly the
 * pre-split check order: grant / kill switch / Tier 0 / origin parsing, passive DNS-TLS-root inspection,
 * path + origin scope + explicit denylist, caller headers (+ WebSocket), payload screening, mutation
 * classification + budget hooks, ScopePolicy contract, and state-change approval. The facade keeps `admit`
 * itself and the clone/cap-pinned primitives, which reach these stages through {@link RequestAdmitHost}.
 */
import {
  canonicalPathAndQuery,
  hasUnsafeAdmissionPath,
  originRoleFor,
} from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { LeaseMatchContext } from '../../approval-pattern.ts'
import {
  computeHostApprovalRiskFloor,
  detectMultipartRequest,
  isLocalLabAutoApprovalOrigin,
} from './approval-judge.ts'
import type { AdmissionGrant } from './request-admission.ts'
import {
  admitRequestPayload,
  admitScopeContract,
  admitStateChange,
  isAdmissionDecision,
} from './request-admission-admit-stages.ts'
import type {
  AdmitCallerHeadersContext,
  AdmitClassifiedContext,
  AdmitInternalOptions,
  AdmitPayloadContext,
  AdmitTargetContext,
  AdmitUrlContext,
  RequestAdmitHost,
} from './request-admission-admit-stages.ts'
import { RequestAdmissionEngineBase } from './request-admission-engine-base.ts'
import { sessionDestructiveLogoutDenial } from './session-destructive-path.ts'
import { isValidWebsocketSubprotocol, validateCallerHeaders } from './request-admission-headers.ts'
import {
  admissionTierToCapabilityTier,
  capabilityTierToAdmissionTier,
  isDurableRouteLeaseEligible,
  isLocalLabEnabled,
  isOriginInGrantScope,
  isPortAllowed,
  resolveGrantApprovalContext,
} from './request-admission-scope.ts'
import type {
  AdmissionDecision,
  AdmissionOutcome,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
} from './request-admission-types.ts'

/** Matched rule + actionable reason of a `#fragment` URL denial (`url_fragment_forbidden`). */
const URL_FRAGMENT_RULE = 'admission.denied.url_fragment_forbidden'
const URL_FRAGMENT_REASON =
  'HTTP wire paths must not include a #fragment; pass protocol operations in headers/body.'

/** True only for single-hop, non-burst local-lab HTTP requests explicitly stamped with `rawWirePath`. */
function isRawWirePathEligible(
  request: AdmissionRequest,
  localLab: boolean,
  kind: AdmissionRequestKind,
): boolean {
  return (
    request.rawWirePath === true &&
    localLab &&
    kind === 'http' &&
    request.redirectHop !== true &&
    request.isRaceBurst !== true
  )
}

/**
 * Admission-pipeline layer of the engine chain (`RequestAdmissionEngineBase` -> this -> the facade's
 * `RequestAdmissionEngine`). Adds no instance state; every stage reads only its context argument.
 */
export abstract class RequestAdmissionAdmitBase extends RequestAdmissionEngineBase {
  /**
   * Canonical single-request admission decision (the facade's `admit` body).
   *
   * Set `evaluateConsumingHooks: false` internally (during batch pre-flight) to run all static
   * checks without consuming single-use approval grants or incrementing lease counters.
   */
  protected admitWith(
    host: RequestAdmitHost,
    request: AdmissionRequest,
    grantArg: AdmissionGrant | undefined,
    internalOptions: AdmitInternalOptions,
  ): AdmissionDecision {
    const prelude = this.admitPrelude(request, grantArg, internalOptions)
    if (isAdmissionDecision(prelude)) return prelude
    const inspection = this.admitInspectionKinds(prelude)
    if (inspection) return inspection
    const target = this.admitTargetUrl(host, prelude)
    if (isAdmissionDecision(target)) return target
    const headers = this.admitCallerHeaders(host, target)
    if (isAdmissionDecision(headers)) return headers
    const payload = admitRequestPayload(host, headers)
    if (isAdmissionDecision(payload)) return payload
    const allowRawWirePath = isRawWirePathEligible(request, prelude.localLab, prelude.kind)
    if (
      allowRawWirePath &&
      prelude.rawPath !== payload.canonical &&
      host.hasDestructiveContent(prelude.rawPath)
    ) {
      return prelude.build(
        'deny',
        'destructive_payload',
        'denylist:destructive_payload',
        'Request blocked by Kovo destructive-payload denylist.',
        {
          normalizedOrigin: prelude.initialOrigin,
          normalizedPath: prelude.normalizedPath,
          localLab: prelude.localLab,
          parsedUrl: prelude.url,
          normalizedHeaders: headers.normalizedHeaders,
        },
      )
    }
    const classified = this.admitClassification(host, payload)
    if (isAdmissionDecision(classified)) return classified
    const contract = admitScopeContract(classified)
    if (isAdmissionDecision(contract)) return contract
    const decision = admitStateChange(classified, contract)
    // The target-URL stage already denied raw wire paths outside the request-target range: never silently drop.
    if (decision.allowed && allowRawWirePath) {
      return { ...decision, rawPath: prelude.rawPath }
    }
    return decision
  }

  /** Grant, kill switch, Tier 0 offline gate, and origin/URL parsing (steps 0-2). */
  private admitPrelude(
    request: AdmissionRequest,
    grantArg: AdmissionGrant | undefined,
    internalOptions: AdmitInternalOptions,
  ): AdmissionDecision | AdmitTargetContext {
    const kind: AdmissionRequestKind = request.kind ?? 'http'
    const normalizedMethod = (
      request.method ??
      (kind === 'dns' ? 'DNS' : kind === 'tls' ? 'TLS' : kind === 'websocket' ? 'WS' : 'GET')
    ).toUpperCase()
    const rawPath = request.pathAndQuery ?? '/'
    const grant = grantArg ?? this.options.grantLookup?.(request)
    const capabilityTier = admissionTierToCapabilityTier(request.tierOverride ?? grant?.tier)
    const effectiveTier = capabilityTierToAdmissionTier(capabilityTier)

    const build = (
      outcome: AdmissionOutcome,
      reasonCode: AdmissionReasonCode,
      matchedRule: string | null,
      reason: string,
      extra: Partial<AdmissionDecision> = {},
    ): AdmissionDecision => ({
      outcome,
      allowed: outcome === 'allow',
      reason,
      reasonCode,
      matchedRule,
      effectiveTier,
      capabilityTier,
      normalizedMethod,
      normalizedOrigin: extra.normalizedOrigin ?? null,
      normalizedPath: extra.normalizedPath ?? rawPath,
      normalizedHeaders: extra.normalizedHeaders,
      ...extra,
    })

    if (!grant) {
      return build(
        'deny',
        'missing_grant',
        'grant_required',
        'No admission grant is configured for this request.',
      )
    }

    if (this.options.killSwitchCheck) {
      const ks = this.options.killSwitchCheck(grant.tenantId ?? null)
      if (ks.active) {
        return build(
          'deny',
          'kill_switch_active',
          'kill_switch',
          ks.reason ?? 'Global kill switch is active.',
        )
      }
    }

    // 1. Tier 0 offline gate
    if (capabilityTier === 0) {
      const offlineReason =
        kind === 'dns'
          ? 'Live DNS inspection is disabled in Tier 0 (offline prepared mode).'
          : kind === 'tls'
            ? 'Live TLS inspection is disabled in Tier 0 (offline prepared mode).'
            : kind === 'websocket'
              ? 'Live WebSocket probing is disabled in Tier 0 (offline prepared mode).'
              : 'Live HTTP requests are disabled in Tier 0 (offline prepared mode).'
      return build('deny', 'tier_offline', 'tier:offline', offlineReason)
    }

    const env = this.env()
    const localLab = isLocalLabEnabled(grant, env)

    // 2. Origin & URL parsing + normalization
    let initialOrigin: string
    let url: URL
    try {
      const originInput =
        kind === 'websocket'
          ? request.origin.replace(/^wss:\/\//i, 'https://').replace(/^ws:\/\//i, 'http://')
          : request.origin
      initialOrigin = new URL(originInput).origin
      url = new URL(rawPath, initialOrigin)
    } catch {
      return build(
        'deny',
        'malformed_origin',
        'origin_syntax',
        kind === 'websocket'
          ? 'WebSocket origin or path is malformed.'
          : 'Request origin or path is malformed.',
      )
    }

    const normalizedPath = `${url.pathname}${url.search}`
    const approvalMeta = resolveGrantApprovalContext(grant)
    const effectiveScopePolicy: ScopePolicy | undefined = grant.scopePolicy
      ? approvalMeta.liveEnvironmentMode &&
        approvalMeta.liveEnvironmentMode !== grant.scopePolicy.mode
        ? { ...grant.scopePolicy, mode: approvalMeta.liveEnvironmentMode }
        : grant.scopePolicy
      : undefined

    return {
      request,
      grant,
      internalOptions,
      kind,
      normalizedMethod,
      rawPath,
      capabilityTier,
      effectiveTier,
      build,
      env,
      localLab,
      initialOrigin,
      url,
      normalizedPath,
      approvalMeta,
      effectiveScopePolicy,
    }
  }

  /** Passive DNS / TLS / public_root inspection kinds (step 3); `undefined` for every other kind. */
  private admitInspectionKinds(ctx: AdmitTargetContext): AdmissionDecision | undefined {
    const {
      request,
      grant,
      kind,
      build,
      localLab,
      initialOrigin,
      url,
      normalizedPath,
      effectiveScopePolicy,
    } = ctx
    // 3. DNS / TLS / public_root specialized scope checks
    if (kind === 'dns') {
      if (effectiveScopePolicy && originRoleFor(effectiveScopePolicy, initialOrigin) !== 'target') {
        return build(
          'deny',
          'origin_role_restricted',
          'scope_policy:target_role_only',
          'Passive DNS/TLS inspection is only permitted for target origins.',
          { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url },
        )
      }
      const denied = this.checkExplicitDenylist(initialOrigin, '/')
      if (denied) {
        return build('deny', 'explicit_denylist', denied.matchedRule, denied.reason, {
          normalizedOrigin: initialOrigin,
          normalizedPath: '/',
          localLab,
          parsedUrl: url,
        })
      }
      if (!isOriginInGrantScope(grant, initialOrigin, effectiveScopePolicy)) {
        return build(
          'deny',
          'out_of_scope',
          'grant_scope',
          'Destination is outside the current assignment scope.',
          { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url },
        )
      }
      return build(
        'allow',
        'allowed_read_only',
        'dns_inspect',
        'DNS inspection permitted within scope.',
        { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url },
      )
    }

    if (kind === 'tls') {
      const denied = this.checkExplicitDenylist(initialOrigin, '/')
      if (denied) {
        return build('deny', 'explicit_denylist', denied.matchedRule, denied.reason, {
          normalizedOrigin: initialOrigin,
          normalizedPath: '/',
          localLab,
          parsedUrl: url,
        })
      }
      if (
        url.protocol !== 'https:' ||
        !isOriginInGrantScope(grant, initialOrigin, effectiveScopePolicy) ||
        (effectiveScopePolicy && originRoleFor(effectiveScopePolicy, initialOrigin) !== 'target')
      ) {
        return build(
          'deny',
          'out_of_scope',
          'tls_https_target_only',
          'TLS inspection requires an approved HTTPS origin.',
          { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url },
        )
      }
      return build(
        'allow',
        'allowed_read_only',
        'tls_inspect',
        'TLS inspection permitted within scope.',
        { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url },
      )
    }

    if (kind === 'public_root') {
      const hop = this.admitScopeHop(url, grant, {
        allowQuery: request.allowQuery ?? false,
        requireTargetRole: true,
      })
      if (!hop.allowed) return hop
      return build(
        'allow',
        'allowed_read_only',
        'public_root',
        'Passive root discovery permitted within scope.',
        {
          normalizedOrigin: initialOrigin,
          normalizedPath,
          localLab,
          parsedUrl: url,
          normalizedHeaders: hop.normalizedHeaders,
        },
      )
    }
    return undefined
  }

  /** Path & URL safety, origin scope, and explicit denylist (step 4). */
  private admitTargetUrl(
    host: RequestAdmitHost,
    ctx: AdmitTargetContext,
  ): AdmissionDecision | AdmitUrlContext {
    const { MAX_ADMISSION_PATH_LENGTH } = host
    const {
      request,
      grant,
      kind,
      rawPath,
      build,
      env,
      localLab,
      initialOrigin,
      url,
      normalizedPath,
      effectiveScopePolicy,
    } = ctx
    // 4. Path & URL safety + origin scope + explicit denylist
    const allowRawWirePath = isRawWirePathEligible(request, localLab, kind)
    const rawIsAbsolute = /^[a-z][a-z0-9+.-]*:\/\//i.test(rawPath)
    const rawHasUnsafePath = hasUnsafeAdmissionPath(rawPath)
    if (!allowRawWirePath && rawHasUnsafePath) {
      return build(
        'deny',
        'malformed_path',
        'path_syntax',
        'Request path contains ambiguous dot-segment, separator, or control syntax.',
        { normalizedOrigin: initialOrigin, normalizedPath: rawPath, localLab },
      )
    }
    if (
      ((allowRawWirePath || !rawIsAbsolute) && !rawPath.startsWith('/')) ||
      rawPath.startsWith('//') ||
      (allowRawWirePath && (rawPath.startsWith('/\\') || rawPath.includes('#'))) ||
      rawPath.length > MAX_ADMISSION_PATH_LENGTH ||
      // Raw wire targets fail closed outside Node's visible request-target range (space, controls, DEL, > 0xff).
      (allowRawWirePath ? /[^\u0021-\u007e\u0080-\u00ff]/ : /[\r\n\0]/).test(rawPath)
    ) {
      return build(
        'deny',
        'malformed_path',
        'path_syntax',
        kind === 'websocket'
          ? 'WebSocket path is invalid or exceeds Kovo 8 KiB limit.'
          : 'Request path is invalid or exceeds Kovo 8 KiB limit.',
        { normalizedOrigin: initialOrigin, normalizedPath: rawPath, localLab },
      )
    }
    const canonical = canonicalPathAndQuery(`${url.pathname}${url.search}`)
    if (url.origin !== initialOrigin) {
      return build(
        'deny',
        'origin_escape',
        'origin_boundary',
        'Request path escaped the requested origin.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
      )
    }
    if (
      !allowRawWirePath &&
      (canonical === null ||
        hasUnsafeAdmissionPath(canonical) ||
        canonical !== `${url.pathname}${url.search}`)
    ) {
      return build(
        'deny',
        'malformed_path',
        'path_syntax',
        'Request path could not be canonicalized safely.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
      )
    }
    const effectiveCanonical = canonical ?? normalizedPath

    const validProtocol = url.protocol === 'https:' || (localLab && url.protocol === 'http:')
    if (!validProtocol || url.username || url.password) {
      return build(
        'deny',
        'protocol_not_allowed',
        'url_protocol',
        kind === 'websocket'
          ? 'WebSocket destination is outside the current assignment scope.'
          : 'Destination is outside the current assignment scope.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
      )
    }
    if (!localLab && !isPortAllowed(url.port, url.protocol, grant.allowedPorts, env)) {
      return build(
        'deny',
        'port_not_allowed',
        'url_port',
        kind === 'websocket'
          ? 'WebSocket destination is outside the current assignment scope.'
          : 'Destination is outside the current assignment scope.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
      )
    }
    if (!isOriginInGrantScope(grant, initialOrigin, effectiveScopePolicy)) {
      return build(
        'deny',
        'out_of_scope',
        'grant_scope',
        kind === 'websocket'
          ? 'WebSocket destination is outside the current assignment scope.'
          : 'Destination is outside the current assignment scope.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
      )
    }
    // A `#fragment` never reaches the wire: an actionable syntax denial, never a misleading scope denial (real scope denials win).
    if (url.hash) {
      return build('deny', 'url_fragment_forbidden', URL_FRAGMENT_RULE, URL_FRAGMENT_REASON, {
        normalizedOrigin: initialOrigin,
        normalizedPath,
        localLab,
        parsedUrl: url,
      })
    }
    if (
      kind === 'websocket' &&
      effectiveScopePolicy &&
      originRoleFor(effectiveScopePolicy, initialOrigin) !== 'target'
    ) {
      return build(
        'deny',
        'origin_role_restricted',
        'scope_policy:target_role_only',
        'WebSocket sessions are only permitted for target origins.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
      )
    }
    if (request.redirectHop && localLab && !isLocalLabAutoApprovalOrigin(initialOrigin)) {
      return build(
        'deny',
        'local_lab_redirect_escape',
        'local_lab_containment',
        'Local-lab requests may not follow redirects outside the isolated lab network.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
      )
    }

    const explicitDenied = this.checkExplicitDenylist(initialOrigin, effectiveCanonical)
    if (explicitDenied) {
      return build('deny', 'explicit_denylist', explicitDenied.matchedRule, explicitDenied.reason, {
        normalizedOrigin: initialOrigin,
        normalizedPath,
        localLab,
        parsedUrl: url,
      })
    }
    const logoutDenied = sessionDestructiveLogoutDenial(request, url.pathname)
    if (logoutDenied) {
      const { matchedRule, reason } = logoutDenied
      const dctx = { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url }
      return build('deny', 'session_destructive_logout', matchedRule, reason, dctx)
    }
    return { ...ctx, canonical: effectiveCanonical }
  }

  /** Caller header validation, plus the complete WebSocket admission branch (step 5). */
  private admitCallerHeaders(
    host: RequestAdmitHost,
    ctx: AdmitUrlContext,
  ): AdmissionDecision | AdmitCallerHeadersContext {
    const { hasDestructiveContent } = host
    const {
      request,
      grant,
      internalOptions,
      kind,
      normalizedMethod,
      capabilityTier,
      effectiveTier,
      build,
      localLab,
      initialOrigin,
      url,
      normalizedPath,
      canonical,
    } = ctx
    // 5. Validate and canonicalize caller headers once. Every later check uses this map.
    let normalizedHeaders = request.normalizedHeaders ?? {}
    let ephemeralObservedAuth = false
    if (request.checkCallerHeaders !== false) {
      const hdrCheck = validateCallerHeaders(request.headers, {
        allowSelfMintedBearer: kind !== 'websocket',
        allowSyntheticInvalidProbe: kind !== 'websocket' && !request.personaHandle,
        stripPseudoHeaders: request.stripPseudoHeaders ?? kind === 'http2',
        ...(kind !== 'websocket' && request.isAuthorizedEphemeralBearer
          ? { isAuthorizedEphemeralBearer: request.isAuthorizedEphemeralBearer }
          : {}),
      })
      if (!hdrCheck.ok) {
        return build(
          'deny',
          hdrCheck.reasonCode,
          `header:${hdrCheck.reasonCode}`,
          kind === 'websocket' && hdrCheck.reasonCode === 'invalid_header'
            ? 'Invalid WebSocket request header.'
            : hdrCheck.reason,
          { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
        )
      }
      normalizedHeaders = hdrCheck.headers
      ephemeralObservedAuth = Boolean(hdrCheck.ephemeralObservedAuth)
    }
    const serializedHeaders = Object.entries(normalizedHeaders)
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n')
    const wsSubprotocols = request.wsSubprotocols ?? []
    if (kind === 'websocket') {
      if (wsSubprotocols.some(protocol => !isValidWebsocketSubprotocol(protocol))) {
        return build(
          'deny',
          'invalid_header',
          'header:invalid_websocket_subprotocol',
          'WebSocket subprotocols must be non-empty RFC token values without control characters.',
          {
            normalizedOrigin: initialOrigin,
            normalizedPath,
            localLab,
            parsedUrl: url,
            normalizedHeaders,
          },
        )
      }
      const wsMessages = [...(request.wsSendMessages ?? []), ...wsSubprotocols]
      const wsText = [
        canonical,
        request.wsOriginHeader ?? '',
        serializedHeaders,
        ...wsMessages,
      ].join('\n')
      if (hasDestructiveContent(wsText)) {
        return build(
          'deny',
          'destructive_payload',
          'denylist:destructive_payload',
          'WebSocket probe blocked by Kovo destructive-payload denylist.',
          {
            normalizedOrigin: initialOrigin,
            normalizedPath,
            localLab,
            parsedUrl: url,
            normalizedHeaders,
          },
        )
      }
      if (request.personaHandle && capabilityTier < 2) {
        return build(
          'deny',
          'tier_insufficient',
          'tier:persona_requires_supervised',
          'Persona-authenticated WebSocket probes require Tier 2 or higher.',
          {
            normalizedOrigin: initialOrigin,
            normalizedPath,
            localLab,
            parsedUrl: url,
            normalizedHeaders,
          },
        )
      }
      const hookDenial = this.evaluateBudgetAndRateHooks(
        request,
        grant,
        initialOrigin,
        normalizedMethod,
        canonical,
        effectiveTier,
        capabilityTier,
        kind,
        internalOptions.budgetWeight ?? 1,
      )
      if (hookDenial) return { ...hookDenial, normalizedHeaders, localLab, parsedUrl: url }
      return build(
        'allow',
        'allowed',
        'websocket_scope',
        'WebSocket probe permitted within scope.',
        {
          normalizedOrigin: initialOrigin,
          normalizedPath,
          localLab,
          parsedUrl: url,
          normalizedHeaders,
        },
      )
    }
    return { ...ctx, normalizedHeaders, ephemeralObservedAuth, serializedHeaders }
  }

  /** Strict method + GraphQL + JSON-RPC classification, budget hooks, and lease context (steps 7-9 setup). */
  private admitClassification(
    host: RequestAdmitHost,
    ctx: AdmitPayloadContext,
  ): AdmissionDecision | AdmitClassifiedContext {
    const { classifyRequestMutation } = host
    const {
      request,
      grant,
      internalOptions,
      kind,
      normalizedMethod,
      capabilityTier,
      effectiveTier,
      localLab,
      initialOrigin,
      url,
      effectiveScopePolicy,
      canonical,
      normalizedHeaders,
      hasMultipartParts,
    } = ctx
    // 7. Strict Method + GraphQL + JSON-RPC mutation classification
    const decisionHeaders = { ...normalizedHeaders }
    const confirmedGraphqlEndpoints =
      request.confirmedGraphqlEndpoints ??
      grant.confirmedGraphqlEndpoints ??
      effectiveScopePolicy?.confirmedGraphqlEndpoints
    const classification = classifyRequestMutation({
      origin: initialOrigin,
      method: normalizedMethod,
      pathAndQuery: canonical,
      body: request.body ?? null,
      headers: normalizedHeaders,
      multipartParts: request.multipartParts,
      ...(confirmedGraphqlEndpoints !== undefined ? { confirmedGraphqlEndpoints } : {}),
    })

    // 8. Budget / rate-limit admission hooks (before consuming any single-use approval grants)
    if (internalOptions.evaluateConsumingHooks !== false) {
      const hookDenial = this.evaluateBudgetAndRateHooks(
        request,
        grant,
        initialOrigin,
        normalizedMethod,
        canonical,
        effectiveTier,
        capabilityTier,
        kind,
        internalOptions.budgetWeight ?? 1,
      )
      if (hookDenial)
        return {
          ...hookDenial,
          classification,
          normalizedHeaders: decisionHeaders,
          localLab,
          parsedUrl: url,
        }
    }

    // 9. ScopePolicy + Tier + Approval Policy + Leases + SandboxWriteAllowlist + Exact Grant
    const evaluateConsuming = internalOptions.evaluateConsumingHooks !== false
    const multipartKind = detectMultipartRequest({
      headers: decisionHeaders,
      hasMultipart: classification.hasMultipart,
      bodyPreview: hasMultipartParts ? null : (request.body ?? null),
    })
    const hostFloor = computeHostApprovalRiskFloor({
      method: normalizedMethod,
      pathAndQuery: canonical,
      personaHandle: request.personaHandle ?? null,
      bodyPreview: hasMultipartParts ? null : (request.body ?? null),
      headers: decisionHeaders,
      hasMultipart: classification.hasMultipart,
      isRaceBurst: request.isRaceBurst === true,
      hasCompressedBody: classification.hasCompressedBody,
      hasMethodOverride: classification.hasMethodOverride,
      isStructuralMutation: classification.isStructuralMutation,
      mutationKind: classification.kind,
    })
    const leaseMatchContext: LeaseMatchContext = {
      origin: initialOrigin,
      body: hasMultipartParts ? null : (request.body ?? null),
      headers: decisionHeaders,
      hasMultipart: classification.hasMultipart,
      multipartKind,
      isRaceBurst: request.isRaceBurst === true,
      hasCompressedBody: classification.hasCompressedBody,
      hasMethodOverride: classification.hasMethodOverride,
      hasOverCapBody: classification.hasOverCapBody,
      overrideScanIncomplete: classification.overrideScanIncomplete,
      hasOverrideRisk: classification.hasOverrideRisk,
      isStructuralMutation: classification.isStructuralMutation,
      mutationKind: classification.kind,
      effectiveMethod: classification.effectiveMethod,
      hostFloor,
      environmentMode: effectiveScopePolicy?.mode ?? null,
      ...(confirmedGraphqlEndpoints !== undefined ? { confirmedGraphqlEndpoints } : {}),
    }
    const leaseEligibleForRequest = isDurableRouteLeaseEligible(classification, {
      isRaceBurst: request.isRaceBurst === true,
      scope: 'any',
      pathAndQuery: canonical,
      context: leaseMatchContext,
    })
    return {
      ...ctx,
      decisionHeaders,
      confirmedGraphqlEndpoints,
      classification,
      evaluateConsuming,
      multipartKind,
      hostFloor,
      leaseMatchContext,
      leaseEligibleForRequest,
    }
  }
}
