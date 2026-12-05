/**
 * Read-only privileged-route guard, auth token-exchange detection, route denylist and tenant-tag isolation proof.
 * Split out of `policy.ts`, which re-exports the public surface unchanged.
 */
import { canonicalPathAndQuery, routePatternForPath } from './policy-origins.ts'
import type { ScopePolicy, ScopeRequest } from './policy-origins.ts'
import { headerValue } from './policy-text-scan.ts'
import {
  MAX_OVERRIDE_BODY_SCAN_CHARS,
  detectMethodOverride,
  isReadOnlyHttpMethod,
} from './policy-method-override.ts'

/** Host-injected tracing/tagging headers that must NEVER serve as standalone isolation proof. */
export const HOST_INJECTED_TENANT_HEADERS = new Set(['x-kovo-tenant-tag', 'x-kovo-run-id'])

/**
 * Benign entity-creation body field names automatically prefixed by `tagStagingEntityBody` /
 * `tagStagingEntityForm`. On derived `staging_isolated` runs, tags appearing only inside these
 * host-taggable fields MUST NEVER self-satisfy isolation proof (`R3-H-1(a)`).
 */
export const HOST_INJECTED_STAGING_BODY_FIELD_RE =
  /^(?:name|title|label|slug|subject|description|notes?|body|text|company|email|memos?|message|comment|display[_-]?name|first[_-]?name|last[_-]?name|full[_-]?name|username|handle)$/i

const STATIC_ASSET_PATH_RE = /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf)$/i
const PRIVILEGED_SIDE_EFFECT_TOKENS = new Set([
  'logout',
  'signout',
  'logoff',
  'delete',
  'remove',
  'revoke',
  'reset',
  'impersonate',
  'impersonation',
])
export type ReadOnlyPrivilegedReason = 'privileged_mutation' | 'privileged_side_effect_get'

/** True when a path/query names a session- or state-destroying action (`/logout`, `?action=delete`, `revokeToken`). */
function hasPrivilegedSideEffectToken(pathAndQuery: string): boolean {
  let decoded = pathAndQuery
  try {
    decoded = decodeURIComponent(pathAndQuery)
  } catch {
    /* keep raw */
  }
  if (STATIC_ASSET_PATH_RE.test(decoded.split(/[?#]/, 1)[0]!)) return false
  const tokens = decoded
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
  return tokens.some(
    (t, i) =>
      PRIVILEGED_SIDE_EFFECT_TOKENS.has(t) ||
      ((t === 'log' || t === 'sign') && tokens[i + 1] === 'out'),
  )
}

/**
 * `readOnlyPrivileged` guard for persona-backed (privileged) read-only exploration: permits idempotent reads
 * (safe methods, or a body operation the Operation IR decoded as read-only) and denies + records mutations,
 * method-override carriers, and side-effecting GETs that would destroy the session or state.
 */
export function evaluateReadOnlyPrivilegedGuard(input: {
  method: string
  pathAndQuery: string
  body?: string | null
  headers?: Record<string, string>
  readOperation: boolean
}): { readonly allowed: boolean; readonly reason: ReadOnlyPrivilegedReason | null } {
  const override = detectMethodOverride({
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    headers: input.headers,
    body: input.body,
  })
  if (
    override.hasOverrideRisk ||
    (!isReadOnlyHttpMethod(override.effectiveMethod, input.body) && !input.readOperation)
  ) {
    return { allowed: false, reason: 'privileged_mutation' }
  }
  if (hasPrivilegedSideEffectToken(input.pathAndQuery))
    return { allowed: false, reason: 'privileged_side_effect_get' }
  return { allowed: true, reason: null }
}

const authTokenPath =
  /(?:^|\/)(?:oauth2?\/token|token|connect\/token|auth\/token|\.well-known\/openid-configuration)(?:$|\/|\?)/i

/** Narrow auth-origin allowance: OIDC/OAuth token exchange (form POST) and discovery GET. */
export function isAuthTokenExchangeRequest(
  pathAndQuery: string,
  method: string,
  headers?: Record<string, string | string[] | undefined>,
): boolean {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null || !authTokenPath.test(canonical)) return false
  const upper = method.toUpperCase()
  if (upper === 'GET' || upper === 'HEAD') return true
  if (upper !== 'POST') return false
  const contentType = headerValue(headers, 'content-type').toLowerCase()
  return (
    contentType.includes('application/x-www-form-urlencoded') ||
    contentType.includes('application/json')
  )
}

export function isRouteDenylisted(policy: ScopePolicy, pathAndQuery: string): boolean {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  // Ambiguous paths never inherit a safe route's denylist classification.
  if (canonical === null) return true
  const entries = policy.routeDenylist ?? []
  if (!entries.length) return false
  const requestPath = routePatternForPath(canonical)
  if (!requestPath) return true
  for (const entry of entries) {
    const raw = (entry ?? '').trim()
    if (!raw) continue
    const pattern = routePatternForPath(raw.replace(/\*+$/, '') || '/')
    if (!pattern) continue
    const base = pattern !== '/' && pattern.endsWith('/') ? pattern.slice(0, -1) : pattern
    if (requestPath === base) return true
    if (base !== '/' && requestPath.startsWith(`${base}/`)) return true
    if (base === '/') return true
  }
  return false
}

function stripHostInjectedBodyFieldsForTagCheck(
  body: string | null | undefined,
  headers?: Record<string, string | string[] | undefined>,
): string {
  if (typeof body !== 'string' || body.length === 0) return ''
  // Fail closed: over-cap bodies cannot safely prove isolation on derived staging.
  if (body.length > MAX_OVERRIDE_BODY_SCAN_CHARS) return ''
  const contentType = headerValue(headers, 'content-type').toLowerCase()
  const trimmed = body.trim()
  if (trimmed.startsWith('{') || contentType.includes('json')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const filtered: Record<string, unknown> = {}
        for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
          if (HOST_INJECTED_STAGING_BODY_FIELD_RE.test(k)) continue
          filtered[k] = v
        }
        return JSON.stringify(filtered)
      }
      return JSON.stringify(parsed)
    } catch {
      return ''
    }
  }
  if (contentType.includes('application/x-www-form-urlencoded') || /(?:^|&)[^=&]+=/.test(trimmed)) {
    try {
      const params = new URLSearchParams(body)
      const kept: string[] = []
      for (const [k, v] of params.entries()) {
        if (HOST_INJECTED_STAGING_BODY_FIELD_RE.test(k)) continue
        kept.push(`${k}=${v}`)
      }
      return kept.join('&')
    } catch {
      return ''
    }
  }
  return body
}

/**
 * Does the request carry the run-scoped synthetic tenant tag (path, body, or headers)?
 *
 * R2-H-1 / R3-H-1(a): When `ignoreHostInjectedHeaders` is true (always enforced on derived
 * `staging_isolated` runs), host-injected tagging headers (`x-kovo-tenant-tag`, `x-kovo-run-id`)
 * AND host-taggable entity body fields (`tagStagingEntityBody` / `tagStagingEntityForm`, unless
 * `ignoreHostInjectedBodyFields: false` is explicitly requested) are excluded so host-stamped tags
 * can never serve as standalone isolation proof.
 */
export function requestCarriesTenantTag(
  request: ScopeRequest,
  tenantTag: string | null | undefined,
  options: { ignoreHostInjectedHeaders?: boolean; ignoreHostInjectedBodyFields?: boolean } = {},
): boolean {
  const tag = (tenantTag ?? '').trim().toLowerCase()
  if (!tag) return false
  const ignoreHostInjectedHeaders = options.ignoreHostInjectedHeaders === true
  const ignoreHostInjectedBody = options.ignoreHostInjectedBodyFields ?? ignoreHostInjectedHeaders
  const bodyForTagCheck = ignoreHostInjectedBody
    ? stripHostInjectedBodyFieldsForTagCheck(request.body, request.headers)
    : (request.body ?? '')
  const haystack = [
    request.pathAndQuery,
    bodyForTagCheck,
    ...Object.entries(request.headers ?? {})
      .filter(
        ([key]) =>
          !ignoreHostInjectedHeaders || !HOST_INJECTED_TENANT_HEADERS.has(key.toLowerCase()),
      )
      .flatMap(([key, value]) => [key, Array.isArray(value) ? value.join(' ') : (value ?? '')]),
  ]
    .join('\n')
    .toLowerCase()
  return haystack.includes(tag)
}
