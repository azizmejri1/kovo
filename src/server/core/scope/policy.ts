import { createHmac, sign as cryptoSign } from 'node:crypto'
import { canonicalPathAndQuery, normalizeScopeOrigin, originRoleFor, tenantTagForRun } from './policy-origins.ts'
import type { OriginRole, ScopeDecision, ScopeDecisionCode, ScopePolicy, ScopeRequest, ScopeSurface } from './policy-origins.ts'
import { hasDuplicateHeader, headerValue, scanJsonNumberEnd } from './policy-text-scan.ts'
import { detectMethodOverride, isReadOnlyHttpMethod } from './policy-method-override.ts'
import {
  MAX_GRAPHQL_READONLY_BODY_CHARS,
  apqPersistedQuery,
  graphqlEnvelopeKeys,
  isDocumentBoundApqExtension,
  isGraphqlEndpointPath,
  isStrictReadOnlyGraphqlDocument,
  matchesConfirmedGraphqlEndpoint,
} from './policy-graphql.ts'
import type { ApqTier1Negotiation, VerifiedGraphqlOptions } from './policy-graphql.ts'
import { isAuthTokenExchangeRequest, isRouteDenylisted, requestCarriesTenantTag } from './policy-request-guards.ts'
import { manifestSigningBytes, verifyScopeManifest } from './policy-manifest.ts'
import type {
  ScopeManifestPayload,
  ScopeManifestSignOptions,
  ScopeManifestVerifyOptions,
  SignedScopeManifest,
} from './policy-manifest.ts'

/**
 * v6 Layer-1 origin scope + environment contract.
 *
 * This module is the single source of truth for:
 *  - the three origin roles (`targetOrigins`, `authOrigins`, `assetOrigins`),
 *  - environment modes (`prod_readonly`, `staging_isolated`, `ephemeral_lab`), and
 *  - provenance rules that treat auth/asset hops as benign infrastructure.
 *
 * The broker and the scoped browser both classify requests through
 * `evaluateScopeRequest()` so there is exactly one place where "may this request be
 * sent?" is answered. Pure functions only: no store or network imports.
 *
 * Facade: the implementation is split into cohesive pure `policy-*.ts` sub-modules (origins and
 * route canonicalization, method-override detection, GraphQL read-only classification, request
 * guards, signed manifests). Import from this module; it re-exports the public surface unchanged.
 */

export {
  environmentModes,
  originRoles,
  TENANT_TAG_PREFIX,
  normalizeScopeOrigin,
  hasUnsafeAdmissionPath,
  canonicalPathAndQuery,
  routePatternForPath,
  tenantTagForRun,
  originRoleFor,
  provenanceOriginsFor,
  isProvenanceOriginAllowed,
  defaultEnvironmentMode,
} from './policy-origins.ts'
export type {
  EnvironmentMode,
  OriginRole,
  ScopePolicy,
  ScopeSurface,
  ScopeHook,
  ScopeRequest,
  ScopeDecisionCode,
  ScopeDecision,
} from './policy-origins.ts'
export {
  isReadOnlyHttpMethod,
  METHOD_OVERRIDE_HEADERS,
  MAX_OVERRIDE_BODY_SCAN_CHARS,
  detectMethodOverride,
} from './policy-method-override.ts'
export type { MethodOverrideDetection } from './policy-method-override.ts'
export { matchesConfirmedGraphqlEndpoint } from './policy-graphql.ts'
export type {
  VerifiedGraphqlOptions,
  ApqTier1Negotiation,
} from './policy-graphql.ts'
export {
  HOST_INJECTED_TENANT_HEADERS,
  HOST_INJECTED_STAGING_BODY_FIELD_RE,
  evaluateReadOnlyPrivilegedGuard,
  isAuthTokenExchangeRequest,
  isRouteDenylisted,
  requestCarriesTenantTag,
} from './policy-request-guards.ts'
export type { ReadOnlyPrivilegedReason } from './policy-request-guards.ts'
export {
  canonicalJson,
  verifyScopeManifest,
} from './policy-manifest.ts'
export type {
  ScopeManifestAlgorithm,
  ScopeManifestPayload,
  SignedScopeManifest,
  ScopeManifestSignOptions,
  ScopeManifestVerifyOptions,
  ScopeManifestVerifyFailureCode,
  ScopeManifestVerification,
} from './policy-manifest.ts'

/** Auth/asset hops are benign infrastructure, never evidence-bearing targets. */
export function isBenignInfrastructureOrigin(policy: ScopePolicy, origin: string): boolean {
  const role = originRoleFor(policy, origin)
  return role === 'auth' || role === 'asset'
}

export function resolveEffectiveHttpMethod(input: {
  method: string
  pathAndQuery?: string
  headers?: Record<string, string | string[] | undefined>
  body?: string | null
}): string {
  return detectMethodOverride(input).effectiveMethod
}

const MAX_JSON_NESTING_DEPTH = 32

/**
 * Strict RFC 8259 JSON structure validator that rejects:
 *  - ANY backslash-escaped top-level key (e.g. `\u0071uery`),
 *  - ANY duplicate key at any object depth (after JSON decoding),
 *  - ANY case-insensitive duplicate top-level key (e.g. `"query"` + `"Query"`),
 *  - malformed tokens, excessive nesting, or trailing bytes.
 */
export function validateStrictJsonObject(raw: string): boolean {
  const text = raw.trim()
  if (!text.startsWith('{') || !text.endsWith('}')) return false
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

  const parseValue = (depth: number): boolean => {
    if (depth > MAX_JSON_NESTING_DEPTH) return false
    skipWs()
    if (i >= n) return false
    const ch = text[i]!
    if (ch === '{') return parseObject(depth)
    if (ch === '[') {
      i += 1
      skipWs()
      if (i < n && text[i] === ']') {
        i += 1
        return true
      }
      while (i < n) {
        if (!parseValue(depth + 1)) return false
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
    // JSON number
    const numEnd = scanJsonNumberEnd(text, i)
    if (numEnd < 0) return false
    i = numEnd
    return true
  }

  const parseObject = (depth: number): boolean => {
    if (text[i] !== '{') return false
    i += 1
    skipWs()
    if (i < n && text[i] === '}') {
      i += 1
      return true
    }
    const seenExact = new Set<string>()
    const seenLower = depth === 0 ? new Set<string>() : undefined
    while (i < n) {
      skipWs()
      const key = parseString()
      if (!key) return false
      if (depth === 0 && key.hasEscape) return false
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
      if (!parseValue(depth + 1)) return false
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

  if (!parseObject(0)) return false
  skipWs()
  return i === n
}

export function parseStrictJsonObject(raw: string): Record<string, unknown> | undefined {
  const trimmed = raw.trim()
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return undefined
  if (!validateStrictJsonObject(trimmed)) return undefined
  try {
    const parsed = JSON.parse(trimmed) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined
    return parsed as Record<string, unknown>
  } catch {
    return undefined
  }
}

const parseJsonObject = parseStrictJsonObject

/**
 * Verified read-only GraphQL (`H-3`):
 *  - MUST NOT carry any method-override header or `_method` parameter/field.
 *  - MUST target a host-confirmed GraphQL endpoint (or, when `confirmedEndpoints` is omitted in
 *    legacy callers, a canonical mount path — never an arbitrary REST route segment).
 *  - MUST NOT carry duplicate `content-type` / `content-encoding`, non-identity encoding,
 *    multipart, or loose non-GraphQL/non-JSON media types.
 *  - MUST carry either a strict, ambiguity-free JSON `query` envelope or a raw GraphQL `query`
 *    document whose parsed AST is strictly a single read-only `query` operation.
 */
export function isVerifiedReadOnlyGraphqlQuery(
  pathAndQuery: string,
  body: string | null | undefined,
  headers?: Record<string, string | string[] | undefined>,
  options?: VerifiedGraphqlOptions,
): boolean {
  const trimmed = (body ?? '').trim()
  if (!trimmed || trimmed.length > MAX_GRAPHQL_READONLY_BODY_CHARS) return false

  // H-3 / R3-H-1(b): deny method overrides or override-risk bodies on GraphQL reads.
  const override = detectMethodOverride({ method: options?.method ?? 'POST', pathAndQuery, headers, body })
  if (override.hasOverrideRisk) return false

  if (options?.confirmedEndpoints !== undefined) {
    if (!matchesConfirmedGraphqlEndpoint(pathAndQuery, options.confirmedEndpoints, options.origin)) return false
  } else if (options?.requireConfirmedEndpoint) {
    return false
  } else if (!isGraphqlEndpointPath(pathAndQuery)) {
    return false
  }

  // H-3: reject duplicate content-type or content-encoding headers.
  if (hasDuplicateHeader(headers, 'content-type') || hasDuplicateHeader(headers, 'content-encoding')) return false

  const contentEncoding = headerValue(headers, 'content-encoding').trim()
  if (contentEncoding && !/^identity$/i.test(contentEncoding)) return false

  const rawContentType = headerValue(headers, 'content-type').toLowerCase().trim()
  const mediaType = rawContentType.split(';', 1)[0]!.trim()
  if (/^multipart\//i.test(mediaType)) return false

  const isRawGraphqlHeader = mediaType === 'application/graphql'
  if (isRawGraphqlHeader) {
    return isStrictReadOnlyGraphqlDocument(trimmed)
  }

  const isJsonOrUnspecified = !mediaType || mediaType === 'application/json' || mediaType === 'application/graphql+json' || /^application\/[a-z0-9.+-]+\+json$/i.test(mediaType)
  if (!isJsonOrUnspecified) return false

  if (trimmed.startsWith('{')) {
    const envelope = parseJsonObject(trimmed)
    if (!envelope) return false
    if (!Object.prototype.hasOwnProperty.call(envelope, 'query')) return false
    const keys = Object.keys(envelope)
    if (!keys.every(key => graphqlEnvelopeKeys.has(key))) return false
    const document = envelope.query
    if (typeof document !== 'string' || !document.trim()) return false
    if (envelope.operationName !== undefined && envelope.operationName !== null && typeof envelope.operationName !== 'string') return false
    if (envelope.variables !== undefined && envelope.variables !== null && (typeof envelope.variables !== 'object' || Array.isArray(envelope.variables))) return false
    if (envelope.extensions !== undefined && envelope.extensions !== null) {
      if (typeof envelope.extensions !== 'object' || Array.isArray(envelope.extensions)) return false
      // Reject non-empty extensions (e.g. persistedQuery / APQ hashes that can resolve to mutations) unless the only
      // extension is an APQ registration whose sha256 is bound to THIS document (the server then executes this text).
      const ext = envelope.extensions as Record<string, unknown>
      if (Object.keys(ext).length > 0 && !isDocumentBoundApqExtension(ext, document)) return false
    }
    const expectedOp = typeof envelope.operationName === 'string' ? envelope.operationName : null
    return isStrictReadOnlyGraphqlDocument(document, expectedOp)
  }

  if (mediaType) return false
  return isStrictReadOnlyGraphqlDocument(trimmed)
}

/**
 * Classify a hash-only Apollo APQ request (no `query` text, only `extensions.persistedQuery`) at Tier <= 1. The
 * hash can resolve server-side to ANY operation (including mutations), so it is never sent blind: `negotiate` =
 * answer locally with `PersistedQueryNotFound` so Apollo re-sends the full document for the strict read-only
 * parser; `pass` = the hash is in the host's bundle-verified read-only query set. Everything else is `not_apq`.
 */
export function classifyApqTier1Negotiation(input: {
  method: string; pathAndQuery: string; body?: string | null; tier: number; verifiedReadOnlyHashes?: ReadonlySet<string>
}): ApqTier1Negotiation {
  const method = input.method.toUpperCase()
  if (input.tier > 1 || (method !== 'GET' && method !== 'POST')) return { kind: 'not_apq' }
  let envelope: Record<string, unknown> | undefined
  if (method === 'POST') envelope = parseStrictJsonObject((input.body ?? '').trim())
  else {
    const q = input.pathAndQuery.indexOf('?'), params = new URLSearchParams(q >= 0 ? input.pathAndQuery.slice(q + 1).split('#')[0] : '')
    const ext = params.get('extensions')
    envelope = ext === null ? undefined : { ...Object.fromEntries(params), extensions: parseStrictJsonObject(ext) }
  }
  if (!envelope || Object.keys(envelope).some(k => !graphqlEnvelopeKeys.has(k))) return { kind: 'not_apq' }
  if (typeof envelope.query === 'string' && envelope.query.trim()) return { kind: 'not_apq' }
  const pq = apqPersistedQuery(envelope.extensions)
  if (!pq) return { kind: 'not_apq' }
  const sha256Hash = String(pq.sha256Hash).toLowerCase()
  return { kind: input.verifiedReadOnlyHashes?.has(sha256Hash) ? 'pass' : 'negotiate', sha256Hash }
}

function allow(role: OriginRole, reason = 'Request is inside the approved scope.'): ScopeDecision {
  return { allowed: true, code: 'allowed', role, reason }
}

function deny(code: ScopeDecisionCode, role: OriginRole | null, reason: string): ScopeDecision {
  return { allowed: false, code, role, reason }
}

/**
 * The one place where broker + browser answer "may this request be sent?".
 *
 * Role rules (independent of environment mode):
 *  - `target`: subject to the environment contract below.
 *  - `auth`: redirect transit (GET/HEAD/OPTIONS) and OAuth/OIDC token exchange only.
 *  - `asset`: redirect transit and passive browser GET/HEAD hydration only.
 */
export function evaluateScopeRequest(policy: ScopePolicy, request: ScopeRequest): ScopeDecision {
  const role = originRoleFor(policy, request.origin)
  if (!role) {
    return deny('out_of_scope', null, `Origin ${request.origin} is outside the approved scope.`)
  }
  const canonical = canonicalPathAndQuery(request.pathAndQuery)
  const method = (request.method || 'GET').toUpperCase()
  const override = detectMethodOverride({ method, pathAndQuery: canonical ?? request.pathAndQuery, headers: request.headers, body: request.body })
  const effectiveMethod = override.effectiveMethod
  const readOnly = !override.hasOverrideRisk && isReadOnlyHttpMethod(effectiveMethod, request.body)
  const surface: ScopeSurface = request.surface ?? 'broker'
  const origin = normalizeScopeOrigin(request.origin) ?? request.origin

  if (role === 'auth') {
    if (request.redirectHop && readOnly) {
      return canonical === null
        ? deny('invalid_path', role, 'Request path is not canonical or contains ambiguous path syntax.')
        : allow('auth', `IdP redirect transit to ${origin}.`)
    }
    if (canonical !== null && isAuthTokenExchangeRequest(canonical, method, request.headers)) {
      return allow('auth', `SSO token exchange with ${origin}.`)
    }
    return deny('auth_origin_active_probe', 'auth', `Origin ${origin} is an authentication/IdP origin; active probing is forbidden (redirects and token exchange only).`)
  }

  if (role === 'asset') {
    if (request.redirectHop && readOnly) {
      return canonical === null
        ? deny('invalid_path', role, 'Request path is not canonical or contains ambiguous path syntax.')
        : allow('asset', `Asset redirect transit to ${origin}.`)
    }
    if (surface === 'browser' && (method === 'GET' || method === 'HEAD')) {
      return canonical === null
        ? deny('invalid_path', role, 'Request path is not canonical or contains ambiguous path syntax.')
        : allow('asset', `Passive asset hydration from ${origin}.`)
    }
    return deny('asset_origin_active_probe', 'asset', `Origin ${origin} is a passive asset/CDN origin; only browser GET/HEAD hydration is permitted.`)
  }

  // Target origin. Ambiguous paths keep their normal read-only/mutation classification here;
  // canonical rejection happens at the admission boundary and on every redirect hop.
  if (policy.mode === 'ephemeral_lab') return allow('target')

  if (readOnly) return allow('target')
  const confirmedEndpoints = request.confirmedGraphqlEndpoints ?? policy.confirmedGraphqlEndpoints
  if (canonical !== null && !override.hasOverrideRisk && effectiveMethod === 'POST' && isVerifiedReadOnlyGraphqlQuery(canonical, request.body, request.headers, {
    ...(confirmedEndpoints !== undefined ? { confirmedEndpoints } : {}), origin, method: effectiveMethod,
  })) {
    return allow('target', 'Verified read-only GraphQL query.')
  }

  if (policy.mode === 'prod_readonly') {
    const overrideSuffix = override.hasOverride ? ` (method override via ${override.carriers.join(', ')})` : ''
    return deny('readonly_environment', 'target', `prod_readonly refuses state-changing ${effectiveMethod} ${request.pathAndQuery}${overrideSuffix} without an approval prompt.`)
  }

  // staging_isolated
  if (canonical !== null && isRouteDenylisted(policy, canonical)) {
    return deny('staging_denylist', 'target', `Route ${canonical} is on the staging denylist and cannot be mutated.`)
  }
  if (request.hook === 'setup' || request.hook === 'cleanup') {
    return allow('target', `Explicit ${request.hook} hook context.`)
  }
  const ignoreHostInjected = Boolean(request.derivedEnvironmentMode ?? policy.derivedEnvironmentMode)
  if (canonical !== null && requestCarriesTenantTag({ ...request, pathAndQuery: canonical }, policy.tenantTag, {
    ignoreHostInjectedHeaders: ignoreHostInjected, ignoreHostInjectedBodyFields: ignoreHostInjected,
  })) {
    return allow('target', 'Mutation targets a run-tagged synthetic test tenant.')
  }
  return deny('staging_untagged_mutation', 'target', `staging_isolated mutations must target the run-tagged tenant "${policy.tenantTag ?? tenantTagForRun(policy.runId ?? '')}" or an explicit setup/cleanup hook.`)
}

/** Browser-facing alias; the classification lives in exactly one place. */
export function evaluateBrowserScopeRequest(policy: ScopePolicy, request: Omit<ScopeRequest, 'surface'>): ScopeDecision {
  return evaluateScopeRequest(policy, { ...request, surface: 'browser' })
}

export function signScopeManifest(
  payload: ScopeManifestPayload,
  options: ScopeManifestSignOptions,
): SignedScopeManifest {
  const bytes = manifestSigningBytes(payload)
  let signature: string
  if (options.algorithm === 'hmac-sha256') {
    signature = createHmac('sha256', options.secret).update(bytes).digest('base64url')
  } else {
    signature = cryptoSign(null, bytes, options.privateKey).toString('base64url')
  }
  return {
    payload,
    algorithm: options.algorithm,
    ...(options.keyId ? { keyId: options.keyId } : {}),
    signature,
  }
}

/** Fail-closed scope evaluation backed by a cryptographically verified scope manifest. */
export function evaluateSignedScopeRequest(
  manifest: unknown,
  verifyOptions: ScopeManifestVerifyOptions,
  request: ScopeRequest,
): ScopeDecision {
  const verified = verifyScopeManifest(manifest, verifyOptions)
  if (!verified.valid) {
    return deny('invalid_scope_manifest', null, verified.reason)
  }
  return evaluateScopeRequest(verified.payload.policy, request)
}
