import { randomBytes } from 'node:crypto'
import { BrokerDenied } from '../transport/broker.ts'
import type { Grant } from '../transport/broker.ts'
import type { WireTapDeps } from './wire-tap.ts'
import type { NamedSecret } from '../../redact.ts'
import { evaluateBrowserScopeRequest } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type {
  AssetOriginScope,
  BrowserHarvestMode,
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

/** One JSON-RPC envelope names a read-only method and carries no mutating verb. */
function isReadOnlyRpcEnvelope(parsed: unknown): boolean {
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
 * True when a JSON-RPC style POST (single envelope or a bounded batch array) names only read-only methods. Arrays
 * that are not JSON-RPC batches (e.g. framework server-action argument lists) are never read-only here; the
 * `safe_interactive` harvest mode admits them through {@link classifyBrowserHttpRequest} instead.
 */
export function isReadOnlyRpcOperation(body: string | null | undefined): boolean {
  if (!body || !body.trim()) return false
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return false
  }
  if (Array.isArray(parsed)) {
    // kovo-cap: physical:RPC_BATCH_CLASSIFY_GUARD (bounded JSON-RPC batch envelope count)
    return parsed.length > 0 && parsed.length <= 10 && parsed.every(isReadOnlyRpcEnvelope)
  }
  return isReadOnlyRpcEnvelope(parsed)
}

// ---------------------------------------------------------------------------------------------
// Session-destructive guard (`safe_interactive` harvest mode)
// ---------------------------------------------------------------------------------------------

/**
 * Operations that end or irreversibly alter the test account's session (logout, account/org teardown, credential
 * or MFA reset, plan cancellation, ownership transfer). Split into narrow families so no single pattern mixes
 * vocabulary; {@link isSessionDestructiveText} is the one predicate every caller uses.
 */
export const SESSION_DESTRUCTIVE_PATTERNS: readonly RegExp[] = [
  /log.?out|sign.?out/i,
  /(?:delete|deactivate|close|destroy).?(?:account|org|team|workspace)/i,
  /change.?password|reset.?(?:password|mfa|2fa|totp)|revoke.?all/i,
  /cancel.?(?:subscription|plan)/i,
  /transfer.?ownership/i,
]

/** True when free text (URL path, operation name, control label) names a session-destructive operation. */
export function isSessionDestructiveText(text: string | null | undefined): boolean {
  if (!text) return false
  return SESSION_DESTRUCTIVE_PATTERNS.some(re => re.test(text))
}

function headerValue(
  headers: Record<string, string> | undefined,
  name: string,
): string | undefined {
  if (!headers) return undefined
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === name) return v
  return undefined
}

/** Operation names carried in a body (GraphQL `operationName` + root mutation fields, JSON-RPC `method`). */
function bodyOperationNames(body: string | null | undefined): string[] {
  if (!body || !body.trim()) return []
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return []
  }
  const names: string[] = []
  const envelopes = Array.isArray(parsed) ? parsed : [parsed]
  for (const envelope of envelopes) {
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) continue
    const record = envelope as Record<string, unknown>
    for (const key of ['operationName', 'method']) {
      const value = record[key]
      if (typeof value === 'string') names.push(value)
    }
    if (typeof record.query === 'string') {
      const root = /\bmutation\b[^{]*\{\s*([A-Za-z_][A-Za-z0-9_]*)/.exec(
        stripGraphqlLiterals(record.query),
      )
      if (root?.[1]) names.push(root[1])
    }
  }
  return names
}

/**
 * Hard-abort reason for a `safe_interactive` request: every `DELETE`, and any request whose path, query, or
 * operation name is session-destructive. `null` = not destructive.
 */
export function harvestDestructiveReason(input: {
  method: string
  url: URL
  body?: string | null
}): string | null {
  if (input.method.toUpperCase() === 'DELETE') return 'harvest_delete_blocked'
  let pathAndQuery = `${input.url.pathname}${input.url.search}`
  try {
    pathAndQuery = decodeURIComponent(pathAndQuery)
  } catch {
    /* keep raw */
  }
  if (isSessionDestructiveText(pathAndQuery)) return 'harvest_session_destructive'
  if (bodyOperationNames(input.body).some(isSessionDestructiveText))
    return 'harvest_session_destructive'
  return null
}

/** Framework RPC POST shapes: server actions (`Next-Action` header), tRPC procedures, GraphQL endpoints. */
export function isFrameworkRpcPost(input: {
  method: string
  url: URL
  headers?: Record<string, string>
}): boolean {
  if (input.method.toUpperCase() !== 'POST') return false
  if (headerValue(input.headers, 'next-action')) return true
  if (headerValue(input.headers, 'x-trpc-source')) return true
  const path = input.url.pathname.toLowerCase()
  return /(?:^|\/)trpc(?:\/|$)/.test(path) || /(?:^|\/)graphql(?:\/|$)/.test(path)
}

/** `safe_interactive` only applies at Tier >= 2; lower tiers always degrade to `read_only`. */
export function effectiveHarvestMode(
  mode: BrowserHarvestMode | undefined,
  tier: number,
): BrowserHarvestMode {
  return mode === 'safe_interactive' && tier >= 2 ? 'safe_interactive' : 'read_only'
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
  assetScope?: AssetOriginScope | undefined
  /** v6 three-tier scope: when present, the single `scope-policy` classifier is authoritative. Required key: callers must state `undefined` explicitly to use the legacy classifier. */
  scopePolicy: ScopePolicy | undefined
  /** Request headers (framework RPC detection in `safe_interactive`). */
  headers?: Record<string, string>
  /** Browser harvest mode; `safe_interactive` (Tier >= 2) admits benign writes and hard-aborts destructive ones. */
  harvestMode?: BrowserHarvestMode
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
  const harvestMode = effectiveHarvestMode(input.harvestMode, input.tier)
  if (harvestMode === 'safe_interactive') {
    // Deny-only tightening: evaluated before (and never widening) the scope-policy decision.
    const destructive = harvestDestructiveReason({ method, url: parsed, body: input.body ?? null })
    if (destructive) {
      return { allowed: false, assetHydration: false, readOnlyGraphql: false, reason: destructive }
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
  // `safe_interactive`: benign create/draft PUT/PATCH at Tier 2 (destructive shapes were aborted above).
  if (harvestMode === 'safe_interactive' && (method === 'PUT' || method === 'PATCH'))
    return { allowed: true, assetHydration: false, readOnlyGraphql: false, reason: null }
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
