import { randomBytes } from 'node:crypto'
import { BrokerDenied } from '../transport/broker.ts'
import type { Grant } from '../transport/broker.ts'
import type { WireTapDeps } from './wire-tap.ts'
import type { NamedSecret } from '../../redact.ts'
import { evaluateBrowserScopeRequest } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type {
  AssetOriginScope,
  BrowserRequestClassification,
  BrowserSessionBundle,
} from './scoped-browser-types.ts'

const allowedMethods = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const unsafeSelectorPattern = /[<>{};`\\]|javascript:/i

export function resolveBundleAllowedOrigins(
  grant: Grant,
  persona: string | undefined,
  initialOrigin: string,
): string[] {
  const out = new Set<string>([initialOrigin])
  if (persona) {
    const resolved = grant.personas?.get(persona)
    for (const candidate of resolved?.originAllowlist ?? []) {
      try {
        const parsed = new URL(candidate)
        if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
          out.add(parsed.origin)
        }
      } catch {
        // Ignore malformed allowlist entries.
      }
    }
  }
  return [...out]
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase()
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '[::1]' || lower === '::1'
}

function areSiblingSiteOrigins(originA: string, originB: string): boolean {
  let urlA: URL
  let urlB: URL
  try {
    urlA = new URL(originA)
    urlB = new URL(originB)
  } catch {
    return false
  }
  const hostA = urlA.hostname.toLowerCase()
  const hostB = urlB.hostname.toLowerCase()
  if (hostA === hostB) return true
  if (isLoopbackHost(hostA) && isLoopbackHost(hostB)) return true
  const labelsA = hostA.split('.').filter(Boolean)
  const labelsB = hostB.split('.').filter(Boolean)
  if (labelsA.length >= 2 && labelsB.length >= 2) {
    const tailA = `${labelsA[labelsA.length - 2]}.${labelsA[labelsA.length - 1]}`
    const tailB = `${labelsB[labelsB.length - 2]}.${labelsB[labelsB.length - 1]}`
    if (tailA === tailB) return true
  }
  return false
}

/**
 * Resolve whether a browser subrequest may attach `persona` credentials.
 *
 * Security invariants:
 * - Never attaches credentials to passive asset hydration (`assetHydration === true`).
 * - Always attaches for exact same-origin requests (`targetOrigin === pageOrigin`).
 * - For cross-origin requests (e.g. an SPA on `app.example.com` calling a sibling API on
 *   `api.example.com`), attaches `persona` ONLY when:
 *   1. `grant.canRead(targetOrigin)` is true (strictly in-scope target origin), AND
 *   2. `targetOrigin` is explicitly listed in `grant.personas.get(persona).originAllowlist`
 *      (strictly refusing out-of-scope or third-party origins — zero credential leakage), AND
 *   3. Not explicitly excluded by a non-credentialed `validatedFetch` (`credentials !== 'include'`), AND
 *   4. The request carries credentials, is same-site / sibling API, or is an API/navigation fetch.
 */
export function resolvePersonaForBrowserRequest(params: {
  persona: string | undefined
  pageOrigin: string
  targetOrigin: string
  grant: Pick<Grant, 'canRead' | 'personas'>
  assetHydration: boolean
  resourceType: string
  requestHeaders: Record<string, string>
  validatedFetch?: { origin: string; credentials: 'include' | 'same-origin' | 'omit' } | null
}): string | undefined {
  const {
    persona,
    pageOrigin,
    targetOrigin,
    grant,
    assetHydration,
    resourceType,
    requestHeaders,
    validatedFetch,
  } = params
  if (!persona || assetHydration) return undefined
  if (targetOrigin === pageOrigin) return persona
  if (!grant.canRead(targetOrigin)) return undefined

  const resolvedPersona = grant.personas?.get(persona)
  if (!resolvedPersona || resolvedPersona.originAllowlist.length === 0) return undefined
  let allowlisted = false
  for (const entry of resolvedPersona.originAllowlist) {
    try {
      const parsed = new URL(entry)
      if (
        (parsed.protocol === 'https:' || parsed.protocol === 'http:') &&
        parsed.origin === targetOrigin
      ) {
        allowlisted = true
        break
      }
    } catch {
      // Ignore malformed allowlist entries (fail closed).
    }
  }
  if (!allowlisted) return undefined

  if (validatedFetch && validatedFetch.origin === targetOrigin) {
    return validatedFetch.credentials === 'include' ? persona : undefined
  }

  let hasCredentialHeader = false
  let secFetchSite = ''
  let secFetchMode = ''
  for (const [key, value] of Object.entries(requestHeaders)) {
    const lower = key.toLowerCase()
    if ((lower === 'cookie' || lower === 'authorization') && value.trim().length > 0) {
      hasCredentialHeader = true
    } else if (lower === 'sec-fetch-site') {
      secFetchSite = value.trim().toLowerCase()
    } else if (lower === 'sec-fetch-mode') {
      secFetchMode = value.trim().toLowerCase()
    }
  }

  if (hasCredentialHeader) return persona
  if (secFetchSite === 'same-site' || secFetchSite === 'same-origin') return persona
  if (secFetchMode === 'cors' || secFetchMode === 'navigate') return persona
  if (
    resourceType === 'fetch' ||
    resourceType === 'xhr' ||
    resourceType === 'document' ||
    resourceType === 'other'
  ) {
    return persona
  }
  if (areSiblingSiteOrigins(pageOrigin, targetOrigin)) return persona
  return undefined
}

// ---------------------------------------------------------------------------------------------
// Passive asset-origin scope + read-only GraphQL/RPC POST classification
// ---------------------------------------------------------------------------------------------

/**
 * Match a browser request origin against the passive asset scope. Fail-closed: malformed entries,
 * wildcard-all patterns, and non-HTTP origins never match. `*.example.com` matches subdomains,
 * never the apex unless the apex is listed separately.
 */
export function isAssetOriginAllowed(origin: string, scope: AssetOriginScope | undefined): boolean {
  if (!scope) return false
  let parsed: URL
  try {
    parsed = new URL(origin)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false
  if (scope.allowlist) {
    try {
      if (scope.allowlist(parsed.origin)) return true
    } catch {
      return false
    }
  }
  const hostAndPort = parsed.host.toLowerCase()
  const hostOnly = parsed.hostname.toLowerCase()
  for (const raw of scope.origins ?? []) {
    const pattern = raw.trim().toLowerCase()
    if (!pattern || pattern === '*' || pattern === '*/*') continue
    if (pattern.includes('://')) {
      try {
        if (new URL(pattern).origin === parsed.origin) return true
      } catch {
        /* ignore malformed */
      }
      continue
    }
    if (pattern.startsWith('*.')) {
      const bare = pattern.slice(2)
      if (!bare) continue
      if (hostOnly !== bare && hostOnly.endsWith(`.${bare}`)) return true
      continue
    }
    if (pattern === hostAndPort || pattern === hostOnly) return true
  }
  return false
}

/** Strip GraphQL string/comment literals so operation keywords can be classified safely. */
function stripGraphqlLiterals(doc: string): string {
  return doc
    .replace(/"""[\s\S]*?"""/g, '""')
    .replace(/"(?:[^"\\]|\\.)*"/g, '""')
    .replace(/#[^\n\r]*/g, '')
}

function isReadOnlyGraphqlDocument(doc: string): boolean {
  if (!doc.trim()) return false
  const stripped = stripGraphqlLiterals(doc)
  // A mutation/subscription operation anywhere makes the document state-changing.
  if (/\b(?:mutation|subscription)\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*)?(?:\(|\{)/.test(stripped))
    return false
  return /^\s*(?:query\b|\{)/.test(stripped) || /^\s*fragment\b/.test(stripped)
}

const readOnlyRpcSegmentRe =
  /^(?:get|list|search|query|read|describe|introspect|fetch|lookup|find|count|view|status|health)/i
const mutatingRpcSegments = new Set([
  'create',
  'update',
  'delete',
  'remove',
  'write',
  'set',
  'put',
  'post',
  'patch',
  'mutate',
  'insert',
  'drop',
  'truncate',
  'charge',
  'pay',
  'send',
  'upload',
  'import',
  'reset',
  'revoke',
  'grant',
])

/**
 * True when a POST body is a read-only GraphQL operation (`query`/anonymous selection set) —
 * introspection-disabled targets still expose observed operations this way.
 */
export function isReadOnlyGraphqlOperation(body: string | null | undefined): boolean {
  if (!body || !body.trim()) return false
  try {
    const parsed = JSON.parse(body) as unknown
    const checkOp = (op: unknown): boolean => {
      if (!op || typeof op !== 'object') return false
      const record = op as Record<string, unknown>
      if (record.mutation !== undefined || record.subscription !== undefined) return false
      if (typeof record.query !== 'string') return false
      if (record.operationName !== undefined && typeof record.operationName !== 'string')
        return false
      if (
        record.variables !== undefined &&
        (typeof record.variables !== 'object' || Array.isArray(record.variables))
      )
        return false
      return isReadOnlyGraphqlDocument(record.query)
    }
    if (Array.isArray(parsed))
      return parsed.length > 0 && parsed.length <= 10 && parsed.every(checkOp)
    return checkOp(parsed)
  } catch {
    // Raw GraphQL document body.
    return isReadOnlyGraphqlDocument(body)
  }
}

/** True when a JSON-RPC style POST names a read-only method and carries no mutating verb. */
export function isReadOnlyRpcOperation(body: string | null | undefined): boolean {
  if (!body || !body.trim()) return false
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return false
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false
  const record = parsed as Record<string, unknown>
  const method = typeof record.method === 'string' ? record.method : ''
  if (!method) return false
  const segments = method.split(/[._:-]+/).filter(Boolean)
  if (segments.some(segment => mutatingRpcSegments.has(segment.toLowerCase()))) return false
  const lastSegment = segments[segments.length - 1] ?? ''
  if (!readOnlyRpcSegmentRe.test(lastSegment) && !readOnlyRpcSegmentRe.test(method)) return false
  if (record.mutation !== undefined || record.subscription !== undefined) return false
  return true
}

/**
 * Single decision point for every intercepted browser request. Read-only GraphQL/RPC POSTs are
 * classified below Tier 3 (the broker remains the authoritative boundary for the wire request).
 */
export function classifyBrowserHttpRequest(input: {
  method: string
  url: string
  body?: string | null
  tier: number
  canRead: (origin: string) => boolean
  allowLocalLab: boolean
  assetScope?: AssetOriginScope
  /** v6 three-tier scope: when present, the single `scope-policy` classifier is authoritative. Required key: callers must state `undefined` explicitly to use the legacy classifier. */
  scopePolicy: ScopePolicy | undefined
}): BrowserRequestClassification {
  const method = input.method.toUpperCase()
  let parsed: URL
  try {
    parsed = new URL(input.url)
  } catch {
    return {
      allowed: false,
      assetHydration: false,
      readOnlyGraphql: false,
      reason: 'malformed_url',
    }
  }
  if (input.scopePolicy) {
    const decision = evaluateBrowserScopeRequest(input.scopePolicy, {
      origin: parsed.origin,
      method,
      pathAndQuery: `${parsed.pathname}${parsed.search}`,
      body: input.body ?? null,
      redirectHop: true,
    })
    return {
      allowed: decision.allowed,
      assetHydration: decision.allowed && decision.role === 'asset',
      readOnlyGraphql: false,
      reason: decision.allowed ? null : decision.code,
    }
  }
  const protocolOk =
    parsed.protocol === 'https:' || (input.allowLocalLab && parsed.protocol === 'http:')
  const inScope = input.canRead(parsed.origin)
  const readOnlyGraphql =
    method === 'POST' &&
    (isReadOnlyGraphqlOperation(input.body ?? null) || isReadOnlyRpcOperation(input.body ?? null))

  if (!inScope) {
    // Passive hydration only: GET/HEAD from an explicit asset origin. Everything else fails closed.
    if (protocolOk && isAssetOriginAllowed(parsed.origin, input.assetScope)) {
      if (method === 'GET' || method === 'HEAD') {
        return { allowed: true, assetHydration: true, readOnlyGraphql: false, reason: null }
      }
      return {
        allowed: false,
        assetHydration: false,
        readOnlyGraphql: false,
        reason: 'asset_origin_active_probe',
      }
    }
    return { allowed: false, assetHydration: false, readOnlyGraphql: false, reason: 'out_of_scope' }
  }

  if (!protocolOk)
    return {
      allowed: false,
      assetHydration: false,
      readOnlyGraphql: false,
      reason: 'invalid_protocol',
    }
  if (!allowedMethods.has(method))
    return {
      allowed: false,
      assetHydration: false,
      readOnlyGraphql: false,
      reason: 'method_not_allowed',
    }

  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return { allowed: true, assetHydration: false, readOnlyGraphql: false, reason: null }
  }
  if (method === 'POST') {
    if (readOnlyGraphql)
      return { allowed: true, assetHydration: false, readOnlyGraphql: true, reason: null }
    if (input.tier >= 2)
      return { allowed: true, assetHydration: false, readOnlyGraphql: false, reason: null }
    return { allowed: false, assetHydration: false, readOnlyGraphql: false, reason: 'tier_too_low' }
  }
  if (input.tier >= 3)
    return { allowed: true, assetHydration: false, readOnlyGraphql: false, reason: null }
  return { allowed: false, assetHydration: false, readOnlyGraphql: false, reason: 'tier_too_low' }
}

/** Canonical classifier + persona resolver injected into the single WireTap (`wire-tap.ts`). */
export const wireTapDeps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}

/** Distinct, nested unmatched paths used to calibrate per-origin SPA catch-alls. */
export function buildSoft404ProbePaths(count = 3): string[] {
  const n = Math.max(1, Math.min(6, count))
  const token = randomBytes(6).toString('hex')
  const bases = [
    `/.kovo-cal-${token}`,
    `/api/.kovo-cal-${token}/missing`,
    `/app/.kovo-cal-${token}/detail/view`,
    `/v1/.kovo-cal-${token}?probe=1`,
    `/.well-known/kovo-cal-${token}`,
    `/static/.kovo-cal-${token}/absent.json`,
  ]
  return bases.slice(0, n)
}

/** Collects secret material seeded into a browser context so EgressSanitizer scrubs every field (H-8). */
export function collectBundleSecrets(
  bundle: BrowserSessionBundle | null | undefined,
): NamedSecret[] {
  if (!bundle) return []
  const out: NamedSecret[] = []
  for (const c of bundle.cookies ?? []) {
    if (c.value && c.value.length >= 6)
      out.push({ value: c.value, placeholder: `[redacted:cookie:${c.name}]` })
  }
  for (const [k, v] of Object.entries(bundle.localStorage ?? {})) {
    if (v && v.length >= 8) out.push({ value: v, placeholder: `[redacted:storage:${k}]` })
  }
  for (const [k, v] of Object.entries(bundle.sessionStorage ?? {})) {
    if (v && v.length >= 8) out.push({ value: v, placeholder: `[redacted:storage:${k}]` })
  }
  for (const [k, v] of Object.entries(bundle.headers ?? {})) {
    const trimmed = v.replace(/^Bearer\s+/i, '').trim()
    if (trimmed.length >= 6)
      out.push({ value: trimmed, placeholder: `[redacted:header:${k.toLowerCase()}]` })
  }
  return out
}

export function validateSafeSelector(selector: string, origin: string, grant: Grant) {
  if (!selector.trim() || selector.length > 256 || unsafeSelectorPattern.test(selector)) {
    grant.audit('denied', origin)
    throw new BrokerDenied('Browser selector must be a safe CSS selector.')
  }
}
