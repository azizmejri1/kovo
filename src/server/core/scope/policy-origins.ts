/**
 * Scope policy model (origin roles, environment modes, request/decision shapes) plus pure origin and route canonicalization helpers.
 * Split out of `policy.ts`, which re-exports the public surface unchanged.
 */

export const environmentModes = ['prod_readonly', 'staging_isolated', 'ephemeral_lab'] as const
export type EnvironmentMode = (typeof environmentModes)[number]

export const originRoles = ['target', 'auth', 'asset'] as const
export type OriginRole = (typeof originRoles)[number]

export const TENANT_TAG_PREFIX = 'kovo-qa-'

export interface ScopePolicy {
  mode: EnvironmentMode
  /** Active probing, mutation (when the mode permits) and verification are allowed. */
  targetOrigins: readonly string[]
  /** External SSO/IdP origins: persona redirects and token exchange only, never probed. */
  authOrigins?: readonly string[]
  /** CDN/static hosts: passive GET asset hydration only, never probed. */
  assetOrigins?: readonly string[]
  /** Optional `staging_isolated` denylist of routes (path prefixes). */
  routeDenylist?: readonly string[]
  /**
   * H-3: Host-confirmed GraphQL endpoints (exact canonical pathnames like `/graphql` or
   * full `origin + pathname` strings). When supplied (even `[]`), ONLY these endpoints qualify
   * for the read-only GraphQL exception — path-suffix guessing is disabled.
   */
  confirmedGraphqlEndpoints?: readonly string[]
  /** Run-scoped synthetic-tenant tag (`kovo-qa-<runId>-`). */
  tenantTag?: string | null
  runId?: string | null
  /**
   * R2-H-1: True when `staging_isolated` was derived automatically (not explicitly declared by
   * the operator). On derived staging runs, host-injected run-tag headers (`x-kovo-tenant-tag`,
   * `x-kovo-run-id`) are NEVER treated as standalone isolation proof.
   */
  derivedEnvironmentMode?: boolean
}

export type ScopeSurface = 'broker' | 'browser'
export type ScopeHook = 'setup' | 'cleanup'

export interface ScopeRequest {
  origin: string
  method: string
  pathAndQuery: string
  body?: string | null
  headers?: Record<string, string | string[] | undefined>
  /** Optional per-request confirmed GraphQL endpoints override (defaults to `policy.confirmedGraphqlEndpoints`). */
  confirmedGraphqlEndpoints?: readonly string[]
  /** R2-H-1: Per-request override indicating a derived (non-explicit) staging environment mode. */
  derivedEnvironmentMode?: boolean
  /**
   * The request is a redirect hop rather than an actively-selected probe. IdP redirects and
   * CDN hydration transit are only reachable under this flag.
   */
  redirectHop?: boolean
  /** Explicit `staging_isolated` setup/cleanup hook context. */
  hook?: ScopeHook | null
  /** Override the surface (defaults to `broker`). */
  surface?: ScopeSurface
}

export type ScopeDecisionCode =
  | 'allowed'
  | 'out_of_scope'
  | 'invalid_path'
  | 'auth_origin_active_probe'
  | 'asset_origin_active_probe'
  | 'readonly_environment'
  | 'staging_denylist'
  | 'staging_untagged_mutation'
  | 'invalid_scope_manifest'

export interface ScopeDecision {
  allowed: boolean
  code: ScopeDecisionCode
  role: OriginRole | null
  reason: string
}

const defaultPorts: Record<string, string> = { 'http:': '80', 'https:': '443' }

/** Canonical origin key (`scheme://host[:non-default-port]`), or `null` when malformed. */
export function normalizeScopeOrigin(value: string): string | null {
  try {
    const parsed = new URL(value)
    const port = defaultPorts[parsed.protocol] === parsed.port ? '' : parsed.port
    const host = parsed.hostname.toLowerCase()
    return `${parsed.protocol}//${host}${port ? `:${port}` : ''}`
  } catch {
    return null
  }
}

const routeUuidSegment = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const routeNumericSegment = /^\d+$/
const routeLongHexSegment = /^[0-9a-f]{16,}$/i
const routePrefixedIdSegment = /^[a-z]{2,10}_[a-zA-Z0-9]{8,}$/
const routeOpaqueSegment = /^(?=.*\d)(?=.*[a-zA-Z])[a-zA-Z0-9_-]{14,}$/
export const ABSOLUTE_URL_RE = /^[a-z][a-z0-9+.-]*:\/\//i
const UNSAFE_PATH_RE = /(?:\.\.|\\|%(?:2e|2f|5c))/i
const INVALID_PATH_CHARS_RE = /[\r\n\0]/

/**
 * Reject path spellings whose URL-parser and downstream/router interpretations may differ.
 * This deliberately rejects rather than decodes: an encoded separator or dot segment is not a
 * canonical request path, even when a particular parser happens to normalize it today.
 */
export function hasUnsafeAdmissionPath(pathAndQuery: string): boolean {
  if (INVALID_PATH_CHARS_RE.test(pathAndQuery)) return true
  const q = pathAndQuery.indexOf('?')
  const h = pathAndQuery.indexOf('#')
  const cut = q >= 0 && h >= 0 ? Math.min(q, h) : q >= 0 ? q : h
  const pathPart = cut >= 0 ? pathAndQuery.slice(0, cut) : pathAndQuery
  return UNSAFE_PATH_RE.test(pathPart)
}

/** Canonical path + query view. All scope/approval/denylist consumers must use this form. */
export function canonicalPathAndQuery(pathAndQuery: string): string | null {
  const raw = (pathAndQuery || '/').trim()
  if (raw.length > 8192 || hasUnsafeAdmissionPath(raw)) return null
  let pathname: string
  let search: string
  if (ABSOLUTE_URL_RE.test(raw)) {
    try {
      const parsed = new URL(raw)
      pathname = parsed.pathname
      search = parsed.search
    } catch {
      return null
    }
  } else {
    if (!raw.startsWith('/') || raw.startsWith('//')) return null
    const q = raw.indexOf('?')
    const h = raw.indexOf('#')
    const end = q >= 0 ? q : h
    pathname = end >= 0 ? raw.slice(0, end) : raw
    search = q >= 0 && (h < 0 || q < h) ? raw.slice(q, h >= 0 ? h : undefined) : ''
  }
  if (
    !pathname ||
    !pathname.startsWith('/') ||
    hasUnsafeAdmissionPath(pathname) ||
    INVALID_PATH_CHARS_RE.test(search)
  )
    return null
  return `${pathname}${search}`
}

/**
 * Stable route key: identifier-shaped segments collapse to `*`, literals are lowercased and the
 * query string is dropped. Shared by durable approval leases and the `staging_isolated` denylist
 * so "same route" means the same thing everywhere.
 */
export function routePatternForPath(pathAndQuery: string): string {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null) return ''
  const pathname = canonical.split('?', 1)[0]!
  const segments = pathname.split('/').map((segment, index) => {
    if (index === 0 || segment === '') return segment
    if (segment === '*' || segment === '**') return segment
    if (
      routeUuidSegment.test(segment) ||
      routeNumericSegment.test(segment) ||
      routeLongHexSegment.test(segment) ||
      routePrefixedIdSegment.test(segment) ||
      routeOpaqueSegment.test(segment)
    ) {
      return '*'
    }
    return segment.toLowerCase()
  })
  return segments.join('/') || '/'
}

/** The run-scoped synthetic tenant tag required for `staging_isolated` mutations. */
export function tenantTagForRun(runId: string): string {
  return `${TENANT_TAG_PREFIX}${runId}-`
}

function normalizedOriginList(origins: readonly string[] | undefined): Set<string> {
  const set = new Set<string>()
  for (const origin of origins ?? []) {
    const normalized = normalizeScopeOrigin(origin)
    if (normalized) set.add(normalized)
  }
  return set
}

/** Role of an origin in this policy. Target wins if an origin appears in more than one tier. */
export function originRoleFor(policy: ScopePolicy, origin: string): OriginRole | null {
  const normalized = normalizeScopeOrigin(origin)
  if (!normalized) return null
  if (normalizedOriginList(policy.targetOrigins).has(normalized)) return 'target'
  if (normalizedOriginList(policy.authOrigins).has(normalized)) return 'auth'
  if (normalizedOriginList(policy.assetOrigins).has(normalized)) return 'asset'
  return null
}

/** Provenance allow-set: target origins plus benign infrastructure hops. */
export function provenanceOriginsFor(policy: ScopePolicy): Set<string> {
  return new Set([
    ...normalizedOriginList(policy.targetOrigins),
    ...normalizedOriginList(policy.authOrigins),
    ...normalizedOriginList(policy.assetOrigins),
  ])
}

/** A finding survives a cross-origin hop only through a benign auth/asset origin. */
export function isProvenanceOriginAllowed(policy: ScopePolicy, origin: string): boolean {
  return originRoleFor(policy, origin) !== null
}

/** Default mode when an operator has not chosen one: disposable labs stay open, live stays read-only. */
export function defaultEnvironmentMode(
  projectEnvironment: 'public' | 'local-lab' | string,
): EnvironmentMode {
  return projectEnvironment === 'local-lab' ? 'ephemeral_lab' : 'prod_readonly'
}
