/**
 * Single Canonical RequestAdmissionEngine (Option 2 — Move 3).
 *
 * Pure, stateless (except optional pluggable grant/budget/rate-limit/kill-switch lookup interfaces)
 * admission authority shared by BOTH `RequestBroker` (`broker.ts`) and `VerifyRpcServer`
 * (`verify-rpc.ts`). Consolidates:
 *   a. Target origin/scope + explicit denylist + destructive payload / header checks;
 *   b. Method + GraphQL + JSON-RPC mutation/destructive classification (strict parser from H-3,
 *      never regex-only);
 *   c. Tier (`offline` / `passive` / `supervised` / `autonomous`) + approval policy + `Grant` /
 *      `sandboxWriteAllowlist` / durable lease matching (including H-4 per-target batch validation);
 *   d. Request budget & rate-limit admission hooks.
 */
import type { ApprovalPolicy, ApprovedEndpointPattern, CapabilityTier } from '../../../domain.ts'
import { containsDestructivePayload, containsWebshellSignature } from '../../../replay-spec.ts'
import { computeApprovalHeadersDigest } from '../../approval-pattern.ts'
import type { LeaseMatchContext } from '../../approval-pattern.ts'
import {
  canonicalPathAndQuery,
  evaluateScopeRequest,
  hasUnsafeAdmissionPath,
  originRoleFor,
} from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { RequestAdmissionEngineBase } from './request-admission-engine-base.ts'
import {
  isSyntheticAuthMutation,
  isValidWebsocketSubprotocol,
  resolveSyntheticApiKeyHeaderName,
  validateCallerHeaders,
} from './request-admission-headers.ts'
import {
  classifyRequestMutationWith,
  inspectJsonRpcPayloadWith,
} from './request-admission-mutation.ts'
import {
  admissionTierToCapabilityTier,
  capabilityTierToAdmissionTier,
  isDurableRouteLeaseEligible,
  isLocalLabEnabled,
  isOriginInGrantScope,
  isPortAllowed,
  matchesSandboxWriteAllowlist,
  resolveGrantApprovalContext,
} from './request-admission-scope.ts'
import type {
  AdmissionDecision,
  AdmissionOutcome,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionTier,
  JsonRpcInspection,
  RequestMutationClassification,
  RequestMutationHost,
} from './request-admission-types.ts'
import {
  computeHostApprovalRiskFloor,
  computeStateChangeBodyHash,
  detectMultipartRequest,
  isLocalLabAutoApprovalOrigin,
} from './approval-judge.ts'
import type { StateChangeApprovalContext } from './approval-judge.ts'

export type {
  AdmissionBudgetContext,
  AdmissionDecision,
  AdmissionExplicitDenylist,
  AdmissionHookResult,
  AdmissionOutcome,
  AdmissionRateLimitContext,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionScopeHopValidator,
  AdmissionTier,
  BatchAdmissionDecision,
  BrokerAuthMutation,
  GrantApprovalContext,
  GrantApprovalDegradation,
  JsonRpcInspection,
  RequestAdmissionEngineOptions,
  RequestMutationClassification,
  RequestMutationKind,
  SyntheticAuthMutation,
  ValidateCallerHeadersOptions,
} from './request-admission-types.ts'
export {
  FORBIDDEN_CALLER_HEADERS,
  SYNTHETIC_INVALID_API_KEY_PREFIX,
  SYNTHETIC_INVALID_BEARER_PREFIX,
  SYNTHETIC_INVALID_BEARER_SENTINEL,
  extractBearerTokenDigest,
  isSelfMintedBearer,
  isSyntheticAuthMutation,
  isSyntheticInvalidBearerHeader,
  isValidHttpToken,
  isValidWebsocketSubprotocol,
  resolveSyntheticApiKeyHeaderName,
  validateCallerHeaders,
} from './request-admission-headers.ts'
export {
  admissionTierToCapabilityTier,
  capabilityTierToAdmissionTier,
  isDurableRouteLeaseEligible,
  isLocalLabEnabled,
  isOriginInGrantScope,
  isPortAllowed,
  isSafeAdmissionUrl,
  matchesSandboxWriteAllowlist,
  operatorApprovedPorts,
  resolveGrantApprovalContext,
} from './request-admission-scope.ts'

// Facade-resident by design (path-keyed ratchets): `admit` (size baseline), `AdmissionGrant` (security-optional
// baseline), `hasDestructiveContent` / `validateStrictJsonValue` (clone baseline) and their DoS bounds. Sub-modules
// reach them only via `RequestMutationHost` and the abstract `RequestAdmissionEngineBase.hasDestructiveContent`.
export const MAX_ADMISSION_PATH_LENGTH = 8192
const MAX_JSONRPC_CLASSIFICATION_CHARS = 64 * 1024
const MAX_JSON_NESTING_DEPTH = 32

/** Structural subset of `Grant` required for pure admission evaluation (no circular imports). */
export interface AdmissionGrant {
  origin?: string
  tier?: CapabilityTier | AdmissionTier
  maxRpsPerOrigin?: number
  getMaxRpsPerOrigin?: () => number
  allowLocalLab?: boolean
  sandboxWriteAllowlist?: readonly ApprovedEndpointPattern[]
  allowedPorts?: readonly number[]
  /** H-3: Host-confirmed GraphQL endpoints for read-only GraphQL exceptions. */
  confirmedGraphqlEndpoints?: readonly string[]
  canRead: (origin: string) => boolean
  scopePolicy?: ScopePolicy
  approvalPolicy?: ApprovalPolicy
  tenantId?: string
  storage?: unknown
  approvalLeases?: (
    origin: string,
    method: string,
    pathAndQuery: string,
    personaHandle?: string | null,
    context?: LeaseMatchContext,
  ) => boolean
  isStateChangeApproved?: (
    origin: string,
    method: string,
    pathAndQuery: string,
    context?: StateChangeApprovalContext,
  ) => boolean
}

export function hasDestructiveContent(text: string): boolean {
  if (containsDestructivePayload(text)) return true
  try {
    const decoded = decodeURIComponent(text.replaceAll('+', ' '))
    if (decoded !== text && containsDestructivePayload(decoded)) return true
  } catch {
    const plusDecoded = text.replaceAll('+', ' ')
    if (plusDecoded !== text && containsDestructivePayload(plusDecoded)) return true
  }
  return false
}

// ---------------------------------------------------------------------------
// Strict RFC 8259 JSON-RPC & Mutation Classifier (H-3 parity, never regex-only)
// ---------------------------------------------------------------------------

/**
 * Strict RFC 8259 JSON validator for object or array payloads:
 *  - rejects duplicate keys at every object depth,
 *  - rejects case-insensitive duplicate keys and backslash-escaped keys at envelope depth,
 *  - enforces bounded nesting depth and rejects trailing bytes.
 */
function validateStrictJsonValue(raw: string): boolean {
  const text = raw.trim()
  if (!text || text.length > MAX_JSONRPC_CLASSIFICATION_CHARS) return false
  let i = 0
  const n = text.length

  const skipWs = () => {
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i += 1
      else break
    }
  }

  const parseString = (): { value: string; hasEscape: boolean } | undefined => {
    if (text[i] !== '"') return undefined
    const start = i
    i += 1
    let hasEscape = false
    while (i < n) {
      const ch = text[i]!
      const code = text.charCodeAt(i)
      if (code < 0x20) return undefined
      if (ch === '\\') {
        hasEscape = true
        i += 1
        if (i >= n) return undefined
        const esc = text[i]!
        if (esc === 'u') {
          if (i + 4 >= n) return undefined
          for (let k = 1; k <= 4; k += 1) {
            if (!/[0-9a-fA-F]/.test(text[i + k]!)) return undefined
          }
          i += 5
        } else if ('"\\/bfnrt'.includes(esc)) {
          i += 1
        } else {
          return undefined
        }
        continue
      }
      if (ch === '"') {
        i += 1
        try {
          const decoded = JSON.parse(text.slice(start, i)) as unknown
          if (typeof decoded !== 'string') return undefined
          return { value: decoded, hasEscape }
        } catch {
          return undefined
        }
      }
      i += 1
    }
    return undefined
  }

  const parseValue = (depth: number, envelopeDepth: boolean): boolean => {
    if (depth > MAX_JSON_NESTING_DEPTH) return false
    skipWs()
    if (i >= n) return false
    const ch = text[i]!
    if (ch === '{') return parseObject(depth, envelopeDepth)
    if (ch === '[') {
      i += 1
      skipWs()
      if (i < n && text[i] === ']') {
        i += 1
        return true
      }
      while (i < n) {
        if (!parseValue(depth + 1, depth === 0)) return false
        skipWs()
        if (i < n && text[i] === ',') {
          i += 1
          continue
        }
        if (i < n && text[i] === ']') {
          i += 1
          return true
        }
        return false
      }
      return false
    }
    if (ch === '"') return parseString() !== undefined
    if (text.startsWith('true', i)) { i += 4; return true }
    if (text.startsWith('false', i)) { i += 5; return true }
    if (text.startsWith('null', i)) { i += 4; return true }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(i))
    if (!numMatch) return false
    i += numMatch[0].length
    return true
  }

  const parseObject = (depth: number, envelopeDepth: boolean): boolean => {
    if (text[i] !== '{') return false
    i += 1
    skipWs()
    if (i < n && text[i] === '}') {
      i += 1
      return true
    }
    const seenExact = new Set<string>()
    const seenLower = envelopeDepth ? new Set<string>() : undefined
    while (i < n) {
      skipWs()
      const key = parseString()
      if (!key) return false
      if (envelopeDepth && key.hasEscape) return false
      if (seenExact.has(key.value)) return false
      seenExact.add(key.value)
      if (seenLower) {
        const lower = key.value.toLowerCase()
        if (seenLower.has(lower)) return false
        seenLower.add(lower)
      }
      skipWs()
      if (i >= n || text[i] !== ':') return false
      i += 1
      if (!parseValue(depth + 1, false)) return false
      skipWs()
      if (i < n && text[i] === ',') {
        i += 1
        continue
      }
      if (i < n && text[i] === '}') {
        i += 1
        return true
      }
      return false
    }
    return false
  }

  skipWs()
  if (i >= n || (text[i] !== '{' && text[i] !== '[')) return false
  if (!parseValue(0, text[i] === '{')) return false
  skipWs()
  return i === n
}

const REQUEST_MUTATION_HOST: RequestMutationHost = Object.freeze({ validateStrictJsonValue, inspectJsonRpcPayload })

/**
 * Strictly parses a JSON-RPC 2.0 single or batch payload without regex-only body sniffing.
 * Duplicate keys, escaped envelope keys, mixed batches, or malformed frames fail closed.
 */
export function inspectJsonRpcPayload(
  body: string | null | undefined,
  headers?: Record<string, string>,
): JsonRpcInspection {
  return inspectJsonRpcPayloadWith(REQUEST_MUTATION_HOST, body, headers)
}

export function classifyRequestMutation(
  input: Parameters<typeof classifyRequestMutationWith>[1],
): RequestMutationClassification {
  return classifyRequestMutationWith(REQUEST_MUTATION_HOST, input)
}

// ---------------------------------------------------------------------------
// RequestAdmissionEngine — sole outbound admission authority
// ---------------------------------------------------------------------------

export class RequestAdmissionEngine extends RequestAdmissionEngineBase {
  protected hasDestructiveContent(text: string): boolean {
    return hasDestructiveContent(text)
  }

  /**
   * Canonical single-request admission decision.
   *
   * Set `evaluateConsumingHooks: false` internally (during batch pre-flight) to run all static
   * checks without consuming single-use approval grants or incrementing lease counters.
   */
  admit(
    request: AdmissionRequest,
    grantArg?: AdmissionGrant,
    internalOptions: { evaluateConsumingHooks?: boolean; budgetWeight?: number } = {},
  ): AdmissionDecision {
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
      return build('deny', 'missing_grant', 'grant_required', 'No admission grant is configured for this request.')
    }

    if (this.options.killSwitchCheck) {
      const ks = this.options.killSwitchCheck(grant.tenantId ?? null)
      if (ks.active) {
        return build('deny', 'kill_switch_active', 'kill_switch', ks.reason ?? 'Global kill switch is active.')
      }
    }

    // 1. Tier 0 offline gate
    if (capabilityTier === 0) {
      const offlineReason =
        kind === 'dns' ? 'Live DNS inspection is disabled in Tier 0 (offline prepared mode).'
        : kind === 'tls' ? 'Live TLS inspection is disabled in Tier 0 (offline prepared mode).'
        : kind === 'websocket' ? 'Live WebSocket probing is disabled in Tier 0 (offline prepared mode).'
        : 'Live HTTP requests are disabled in Tier 0 (offline prepared mode).'
      return build('deny', 'tier_offline', 'tier:offline', offlineReason)
    }

    const env = this.env()
    const localLab = isLocalLabEnabled(grant, env)

    // 2. Origin & URL parsing + normalization
    let initialOrigin: string
    let url: URL
    try {
      const originInput = kind === 'websocket'
        ? request.origin.replace(/^wss:\/\//i, 'https://').replace(/^ws:\/\//i, 'http://')
        : request.origin
      initialOrigin = new URL(originInput).origin
      url = new URL(rawPath, initialOrigin)
    } catch {
      return build(
        'deny',
        'malformed_origin',
        'origin_syntax',
        kind === 'websocket' ? 'WebSocket origin or path is malformed.' : 'Request origin or path is malformed.',
      )
    }

    const normalizedPath = `${url.pathname}${url.search}`
    const approvalMeta = resolveGrantApprovalContext(grant)
    const effectiveScopePolicy: ScopePolicy | undefined = grant.scopePolicy
      ? (approvalMeta.liveEnvironmentMode && approvalMeta.liveEnvironmentMode !== grant.scopePolicy.mode
          ? { ...grant.scopePolicy, mode: approvalMeta.liveEnvironmentMode }
          : grant.scopePolicy)
      : undefined

    // 3. DNS / TLS / public_root specialized scope checks
    if (kind === 'dns') {
      if (effectiveScopePolicy && originRoleFor(effectiveScopePolicy, initialOrigin) !== 'target') {
        return build('deny', 'origin_role_restricted', 'scope_policy:target_role_only',
          'Passive DNS/TLS inspection is only permitted for target origins.',
          { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url })
      }
      const denied = this.checkExplicitDenylist(initialOrigin, '/')
      if (denied) {
        return build('deny', 'explicit_denylist', denied.matchedRule, denied.reason,
          { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url })
      }
      if (!isOriginInGrantScope(grant, initialOrigin, effectiveScopePolicy)) {
        return build('deny', 'out_of_scope', 'grant_scope', 'Destination is outside the current assignment scope.',
          { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url })
      }
      return build('allow', 'allowed_read_only', 'dns_inspect', 'DNS inspection permitted within scope.',
        { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url })
    }

    if (kind === 'tls') {
      const denied = this.checkExplicitDenylist(initialOrigin, '/')
      if (denied) {
        return build('deny', 'explicit_denylist', denied.matchedRule, denied.reason,
          { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url })
      }
      if (url.protocol !== 'https:' || !isOriginInGrantScope(grant, initialOrigin, effectiveScopePolicy) ||
          (effectiveScopePolicy && originRoleFor(effectiveScopePolicy, initialOrigin) !== 'target')) {
        return build('deny', 'out_of_scope', 'tls_https_target_only', 'TLS inspection requires an approved HTTPS origin.',
          { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url })
      }
      return build('allow', 'allowed_read_only', 'tls_inspect', 'TLS inspection permitted within scope.',
        { normalizedOrigin: initialOrigin, normalizedPath: '/', localLab, parsedUrl: url })
    }

    if (kind === 'public_root') {
      const hop = this.admitScopeHop(url, grant, { allowQuery: request.allowQuery ?? false, requireTargetRole: true })
      if (!hop.allowed) return hop
      return build('allow', 'allowed_read_only', 'public_root', 'Passive root discovery permitted within scope.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders: hop.normalizedHeaders })
    }

    // 4. Path & URL safety + origin scope + explicit denylist
    const rawIsAbsolute = /^[a-z][a-z0-9+.-]*:\/\//i.test(rawPath)
    if (hasUnsafeAdmissionPath(rawPath)) {
      return build(
        'deny',
        'malformed_path',
        'path_syntax',
        'Request path contains ambiguous dot-segment, separator, or control syntax.',
        { normalizedOrigin: initialOrigin, normalizedPath: rawPath, localLab },
      )
    }
    if (
      (!rawIsAbsolute && !rawPath.startsWith('/')) ||
      rawPath.startsWith('//') ||
      rawPath.length > MAX_ADMISSION_PATH_LENGTH ||
      /[\r\n\0]/.test(rawPath)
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
      return build('deny', 'origin_escape', 'origin_boundary', 'Request path escaped the requested origin.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
    }
    if (canonical === null || hasUnsafeAdmissionPath(canonical) || canonical !== `${url.pathname}${url.search}`) {
      return build('deny', 'malformed_path', 'path_syntax', 'Request path could not be canonicalized safely.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
    }

    const validProtocol = url.protocol === 'https:' || (localLab && url.protocol === 'http:')
    if (!validProtocol || url.username || url.password || url.hash) {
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
    if (kind === 'websocket' && effectiveScopePolicy && originRoleFor(effectiveScopePolicy, initialOrigin) !== 'target') {
      return build('deny', 'origin_role_restricted', 'scope_policy:target_role_only',
        'WebSocket sessions are only permitted for target origins.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
    }
    if (request.redirectHop && localLab && !isLocalLabAutoApprovalOrigin(initialOrigin)) {
      return build('deny', 'local_lab_redirect_escape', 'local_lab_containment',
        'Local-lab requests may not follow redirects outside the isolated lab network.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
    }

    const explicitDenied = this.checkExplicitDenylist(initialOrigin, canonical)
    if (explicitDenied) {
      return build('deny', 'explicit_denylist', explicitDenied.matchedRule, explicitDenied.reason,
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
    }

    // 5. Validate and canonicalize caller headers once. Every later check uses this map.
    let normalizedHeaders = request.normalizedHeaders ?? {}
    let ephemeralObservedAuth = false
    if (request.checkCallerHeaders !== false) {
      const hdrCheck = validateCallerHeaders(request.headers, {
        allowSelfMintedBearer: kind !== 'websocket', allowSyntheticInvalidProbe: kind !== 'websocket' && !request.personaHandle,
        stripPseudoHeaders: request.stripPseudoHeaders ?? kind === 'http2',
        ...(kind !== 'websocket' && request.isAuthorizedEphemeralBearer
          ? { isAuthorizedEphemeralBearer: request.isAuthorizedEphemeralBearer }
          : {}),
      })
      if (!hdrCheck.ok) {
        return build('deny', hdrCheck.reasonCode, `header:${hdrCheck.reasonCode}`,
          kind === 'websocket' && hdrCheck.reasonCode === 'invalid_header' ? 'Invalid WebSocket request header.' : hdrCheck.reason,
          { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
      }
      normalizedHeaders = hdrCheck.headers
      ephemeralObservedAuth = Boolean(hdrCheck.ephemeralObservedAuth)
    }
    const serializedHeaders = Object.entries(normalizedHeaders).map(([k, v]) => `${k}: ${v}`).join('\n')
    const wsSubprotocols = request.wsSubprotocols ?? []
    if (kind === 'websocket') {
      if (wsSubprotocols.some(protocol => !isValidWebsocketSubprotocol(protocol))) {
        return build('deny', 'invalid_header', 'header:invalid_websocket_subprotocol',
          'WebSocket subprotocols must be non-empty RFC token values without control characters.',
          { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
      }
      const wsMessages = [...(request.wsSendMessages ?? []), ...wsSubprotocols]
      const wsText = [canonical, request.wsOriginHeader ?? '', serializedHeaders, ...wsMessages].join('\n')
      if (hasDestructiveContent(wsText)) {
        return build('deny', 'destructive_payload', 'denylist:destructive_payload',
          'WebSocket probe blocked by Kovo destructive-payload denylist.',
          { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
      }
      if (request.personaHandle && capabilityTier < 2) {
        return build('deny', 'tier_insufficient', 'tier:persona_requires_supervised',
          'Persona-authenticated WebSocket probes require Tier 2 or higher.',
          { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
      }
      const hookDenial = this.evaluateBudgetAndRateHooks(request, grant, initialOrigin, normalizedMethod, canonical, effectiveTier, capabilityTier, kind, internalOptions.budgetWeight ?? 1)
      if (hookDenial) return { ...hookDenial, normalizedHeaders, localLab, parsedUrl: url }
      return build('allow', 'allowed', 'websocket_scope', 'WebSocket probe permitted within scope.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
    }

    if (
      hasDestructiveContent(canonical) ||
      hasDestructiveContent(serializedHeaders) ||
      (request.body !== undefined && hasDestructiveContent(request.body))
    ) {
      return build('deny', 'destructive_payload', 'denylist:destructive_payload',
        'Request blocked by Kovo destructive-payload denylist.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
    }
    if (request.authMutation?.kind === 'kid_inject' && hasDestructiveContent(request.authMutation.value)) {
      return build('deny', 'destructive_payload', 'denylist:auth_mutation_kid',
        'authMutation kid_inject blocked by Kovo destructive-payload denylist.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
    }
    if (request.authMutation?.kind === 'jku_x5u_canary') {
      const candidateUrl = request.authMutation.url ?? request.authMutation.value
      if (candidateUrl && (hasDestructiveContent(candidateUrl) || /[\r\n\0]/.test(candidateUrl))) {
        return build('deny', 'destructive_payload', 'denylist:auth_mutation_jku',
          'authMutation jku_x5u_canary blocked by Kovo destructive-payload denylist.',
          { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
      }
    }

    const hasMultipartParts = Array.isArray(request.multipartParts) && request.multipartParts.length > 0
    if (hasMultipartParts && request.body !== undefined) {
      return build('deny', 'conflicting_body_multipart', 'request:body_multipart_exclusive',
        'Specify either body or multipartParts, not both.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
    }
    if (hasMultipartParts) {
      for (const part of request.multipartParts!) {
        const serialized = `${part.name}\n${part.filename ?? ''}\n${part.contentType ?? ''}\n${part.content}`
        if (hasDestructiveContent(serialized)) {
          return build('deny', 'destructive_payload', 'denylist:multipart_destructive',
            'Multipart upload blocked by Kovo destructive-payload denylist.',
            { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
        }
        if (containsWebshellSignature(serialized)) {
          return build('deny', 'webshell_signature', 'denylist:multipart_webshell',
            'Multipart upload blocked by Kovo webshell signature filter.',
            { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, normalizedHeaders })
        }
      }
    }

    // 6. AuthMutation & Persona Tier gate
    if (request.authMutation) {
      if (capabilityTier < 2) {
        return build('deny', 'tier_insufficient', 'tier:auth_mutation_requires_supervised',
          'Broker authMutation primitives require Tier 2 or higher.',
          { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
      }
      if (isSyntheticAuthMutation(request.authMutation)) {
        if (request.authMutation.kind === 'synthetic_invalid_api_key') {
          const resolvedHeader = resolveSyntheticApiKeyHeaderName(request.authMutation.headerName)
          if (!resolvedHeader) {
            return build('deny', 'invalid_header', 'auth_mutation:invalid_synthetic_api_key_header',
              'synthetic_invalid_api_key headerName must be an allowlisted API-key header (X-API-Key, X-Auth-Token, X-Access-Token, or X-Session-Token).',
              { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
          }
        }
      } else if (!request.personaHandle) {
        return build('deny', 'persona_required', 'auth_mutation:persona_required',
          'authMutation requires an approved persona handle.',
          { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
      }
    }
    if (request.personaHandle && capabilityTier < 2) {
      return build('deny', 'tier_insufficient', 'tier:persona_requires_supervised',
        'Persona-authenticated requests require Tier 2 or higher.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url })
    }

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
        request, grant, initialOrigin, normalizedMethod, canonical, effectiveTier, capabilityTier, kind, internalOptions.budgetWeight ?? 1,
      )
      if (hookDenial) return { ...hookDenial, classification, normalizedHeaders: decisionHeaders, localLab, parsedUrl: url }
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

    let contractApproved = false
    let approvedReasonCode: AdmissionReasonCode = classification.isReadOnly
      ? 'allowed_read_only'
      : classification.isVerifiedGraphqlRead
        ? 'allowed_graphql_readonly'
        : 'allowed'
    let approvedRule = classification.isReadOnly
      ? 'method:read_only'
      : classification.isVerifiedGraphqlRead
        ? 'graphql:verified_readonly'
        : 'grant_scope'

    if (effectiveScopePolicy) {
      const derivedStaging = effectiveScopePolicy.mode === 'staging_isolated' && !approvalMeta.explicitEnvironmentMode
      const scopeDecision = evaluateScopeRequest(effectiveScopePolicy, {
        origin: initialOrigin,
        method: normalizedMethod,
        pathAndQuery: canonical,
        body: request.body ?? null,
        headers: normalizedHeaders,
        ...(confirmedGraphqlEndpoints !== undefined ? { confirmedGraphqlEndpoints } : {}),
        ...(derivedStaging ? { derivedEnvironmentMode: true } : {}),
        redirectHop: request.redirectHop,
        hook: request.scopeHook ?? null,
        surface: request.surface ?? (kind === 'browser' ? 'browser' : 'broker'),
      })
      const contractApplies = effectiveScopePolicy.mode !== 'ephemeral_lab'
      // R4-H-1: Single authoritative lease-eligibility predicate evaluated before calling
      // `grant.approvalLeases`; any deterministic high-risk, GraphQL, JSON-RPC, or body-destructive
      // classification is refused from lease bypass and routed to `isStateChangeApproved` / Judge.
      const checkLease = (): boolean =>
        leaseEligibleForRequest &&
        grant.approvalLeases?.(
          initialOrigin,
          classification.effectiveMethod,
          canonical,
          request.personaHandle ?? null,
          leaseMatchContext,
        ) === true

      const sandboxPostAllowed =
        !classification.hasMultipart &&
        !classification.hasCompressedBody &&
        !classification.hasOverrideRisk &&
        normalizedMethod === 'POST' &&
        capabilityTier === 2 &&
        grant.sandboxWriteAllowlist !== undefined &&
        matchesSandboxWriteAllowlist(initialOrigin, url.pathname, canonical, grant.sandboxWriteAllowlist)

      if (scopeDecision.allowed) {
        if (classification.isReadOnly || classification.isVerifiedGraphqlRead) {
          contractApproved = contractApplies
          approvedReasonCode = classification.isVerifiedGraphqlRead ? 'allowed_graphql_readonly' : 'allowed_read_only'
          approvedRule = classification.isVerifiedGraphqlRead ? 'scope_policy:graphql_readonly' : 'scope_policy:read_only'
        } else if (approvalMeta.explicitEnvironmentMode) {
          // R3-H-1(b): Even on explicit staging_isolated, method-override carriers, over-cap
          // (>64 KiB) bodies, and unscannable bodies MUST escalate through `isStateChangeApproved`
          // (matching `approval-judge.ts`), unless policy is explicitly `yolo`.
          const allowExplicitContract =
            contractApplies &&
            (!classification.hasOverrideRisk || approvalMeta.effectivePolicy === 'yolo')
          contractApproved = allowExplicitContract || (evaluateConsuming && checkLease())
          if (contractApproved) {
            approvedReasonCode = allowExplicitContract ? 'allowed_environment_contract' : 'allowed_approval_lease'
            approvedRule = allowExplicitContract ? `scope_policy:${effectiveScopePolicy.mode}` : 'approval_lease'
          }
        } else if (!contractApplies) {
          contractApproved = evaluateConsuming && checkLease()
          if (contractApproved) {
            approvedReasonCode = 'allowed_approval_lease'
            approvedRule = 'approval_lease'
          }
        } else if (approvalMeta.effectivePolicy === 'yolo') {
          contractApproved = true
          approvedReasonCode = 'allowed_environment_contract'
          approvedRule = 'approval_policy:yolo'
        } else if (approvalMeta.effectivePolicy === 'strict') {
          contractApproved = evaluateConsuming && checkLease()
          if (contractApproved) {
            approvedReasonCode = 'allowed_approval_lease'
            approvedRule = 'approval_lease'
          }
        } else {
          // R3-H-1(a): Derived (non-explicit) staging_isolated under `auto_review` NEVER
          // auto-approves writes via tenant tags (neither headers nor host-injected
          // `stagingProbeTag` / `tagStagingEntityBody` body fields) or hooks. Every non-read-only
          // mutation without an eligible durable operator lease routes through `isStateChangeApproved`.
          contractApproved = evaluateConsuming && checkLease()
          if (contractApproved) {
            approvedReasonCode = 'allowed_approval_lease'
            approvedRule = 'approval_lease'
          }
        }
      } else {
        // R4-H-1: Approval leases NEVER override `readonly_environment` (`prod_readonly`).
        const leaseEligible =
          contractApplies &&
          leaseEligibleForRequest &&
          scopeDecision.code !== 'readonly_environment' &&
          scopeDecision.code !== 'out_of_scope' &&
          scopeDecision.code !== 'staging_denylist' &&
          scopeDecision.code !== 'invalid_path' &&
          scopeDecision.code !== 'auth_origin_active_probe' &&
          scopeDecision.code !== 'asset_origin_active_probe'
        const leased = leaseEligible && evaluateConsuming && checkLease()
        if (leased) {
          contractApproved = true
          approvedReasonCode = 'allowed_approval_lease'
          approvedRule = 'approval_lease:override'
        } else if (scopeDecision.code === 'readonly_environment' && sandboxPostAllowed) {
          // Tier-2 project sandboxWriteAllowlist explicitly authorizes this non-multipart POST.
          contractApproved = false
        } else if (
          scopeDecision.code === 'staging_untagged_mutation' &&
          !approvalMeta.explicitEnvironmentMode &&
          capabilityTier >= 3
        ) {
          contractApproved = approvalMeta.effectivePolicy === 'yolo'
          if (contractApproved) {
            approvedReasonCode = 'allowed_environment_contract'
            approvedRule = 'approval_policy:yolo'
          }
        } else if (!evaluateConsuming && leaseEligible && typeof grant.approvalLeases === 'function') {
          // Defer lease evaluation to the consuming phase of admitBatch so static pre-flight
          // doesn't reject a route that an active durable lease authorizes.
          contractApproved = false
        } else {
          const mappedCode: AdmissionReasonCode =
            scopeDecision.code === 'out_of_scope' ? 'out_of_scope'
            : scopeDecision.code === 'auth_origin_active_probe' ? 'auth_origin_active_probe'
            : scopeDecision.code === 'asset_origin_active_probe' ? 'asset_origin_active_probe'
            : scopeDecision.code === 'readonly_environment' ? 'readonly_environment'
            : scopeDecision.code === 'staging_denylist' ? 'staging_denylist'
            : scopeDecision.code === 'staging_untagged_mutation' ? 'staging_untagged_mutation'
            : scopeDecision.code === 'invalid_path' ? 'malformed_path'
            : 'out_of_scope'
          return build('deny', mappedCode, `scope_policy:${scopeDecision.code}`, scopeDecision.reason,
            { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, classification })
        }
      }

      if (contractApproved && !classification.isReadOnly && !classification.isVerifiedGraphqlRead && capabilityTier < 3) {
        return build('deny', 'tier_insufficient', 'tier:mutation_requires_autonomous',
          `Method ${normalizedMethod} requires Tier 3 (approval-gated state validation).`,
          { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, classification })
      }
    }

    if (!contractApproved && (!classification.isReadOnly || classification.hasMultipart)) {
      const sandboxPostAllowed =
        !classification.hasMultipart &&
        !classification.hasCompressedBody &&
        !classification.hasOverrideRisk &&
        normalizedMethod === 'POST' &&
        capabilityTier === 2 &&
        (grant.sandboxWriteAllowlist !== undefined
          ? matchesSandboxWriteAllowlist(initialOrigin, url.pathname, canonical, grant.sandboxWriteAllowlist)
          : localLab)

      if (sandboxPostAllowed) {
        approvedReasonCode = grant.sandboxWriteAllowlist !== undefined ? 'allowed_sandbox_allowlist' : 'allowed_local_lab'
        approvedRule = grant.sandboxWriteAllowlist !== undefined ? 'sandbox_write_allowlist' : 'local_lab:tier2_post'
      } else {
        if (capabilityTier < 3) {
          return build(
            'deny',
            'tier_insufficient',
            classification.hasMultipart ? 'tier:multipart_requires_autonomous' : 'tier:mutation_requires_autonomous',
            classification.hasMultipart
              ? 'Multipart uploads require Tier 3 (approval-gated state validation).'
              : `Method ${classification.effectiveMethod} requires Tier 3 (approval-gated state validation).`,
            { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, classification },
          )
        }
        const approvalContext: StateChangeApprovalContext = {
          personaHandle: request.personaHandle ?? null,
          body: hasMultipartParts ? null : (request.body ?? null),
          bodyHash: computeStateChangeBodyHash(request.body, request.multipartParts),
          headers: decisionHeaders,
          headersDigest: computeApprovalHeadersDigest(decisionHeaders),
          hasMultipart: classification.hasMultipart,
          multipartKind,
          isRaceBurst: request.isRaceBurst === true,
          hasCompressedBody: classification.hasCompressedBody,
          hasMethodOverride: classification.hasMethodOverride,
          effectiveMethod: classification.effectiveMethod,
          hostFloor,
          ...(request.assignmentId ? { assignmentId: request.assignmentId } : {}),
        }
        if (evaluateConsuming) {
          const approved = grant.isStateChangeApproved
            ? grant.isStateChangeApproved(initialOrigin, normalizedMethod, canonical, approvalContext)
            : localLab
          if (!approved) {
            return build(
              'require_approval',
              'approval_required',
              request.redirectHop ? 'tier3_redirect_approval_required' : 'tier3_approval_required',
              request.redirectHop
                ? `Approval required for state-changing redirect ${classification.effectiveMethod} ${canonical}.`
                : `Tier 3 operator approval required for ${classification.effectiveMethod} ${initialOrigin}${canonical}`,
              { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url, classification, approvalContext },
            )
          }
          approvedReasonCode = grant.isStateChangeApproved ? 'allowed_state_change_approved' : 'allowed_local_lab'
          approvedRule = grant.isStateChangeApproved ? 'grant:is_state_change_approved' : 'local_lab:tier3_default'
        }
      }
    }

    return build('allow', approvedReasonCode, approvedRule, 'Request admitted.', {
      normalizedOrigin: initialOrigin,
      normalizedPath,
      localLab,
      parsedUrl: url,
      classification,
      normalizedHeaders: decisionHeaders,
      ...(ephemeralObservedAuth ? { ephemeralObservedAuth: true } : {}),
    })
  }
}

export const defaultRequestAdmissionEngine = new RequestAdmissionEngine()
