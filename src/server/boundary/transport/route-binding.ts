/**
 * Origin + auth-scheme route binding shared by world-graph summaries, planner prompts, worker
 * prompts, and grey-box hypotheses. Every rendered route carries its full origin and (when known)
 * its discovered auth scheme so multi-origin verification plans never drift onto a sibling origin.
 * Pure leaf helpers; zero app-specific vocabulary.
 */

/** Canonical auth-scheme labels surfaced to planners/workers. Unknown scheme names pass through cleaned. */
export type CanonicalAuthScheme = 'bearer' | 'apiKey' | 'cookie' | 'basic' | 'oauth2' | 'service' | 'none' | 'optional'

export interface BoundRouteInput {
  origin?: string | null
  method?: string | null
  pathTemplate: string
  authScheme?: string | null
}

const SCHEME_TOKEN_RE = /^[A-Za-z0-9_.:-]{1,40}$/

function canonicalSchemeToken(raw: string): string | null {
  const token = raw.trim()
  if (!token) return null
  const lower = token.toLowerCase()
  if (/^(?:none|public|anonymous|anon|unauthenticated|noauth|no[-_]auth)$/.test(lower)) return 'none'
  if (lower === 'optional') return 'optional'
  if (/^(?:persona|user|member|authenticated|logged[-_]?in)(?::|$)/.test(lower)) return 'authenticated'
  if (/(?:^|[^a-z])(?:mtls|hmac|signature|signed|service|internal|machine|s2s)(?:[^a-z]|$)|^(?:service|internal|machine)/.test(lower)) return 'service'
  if (/oauth|openid|oidc/.test(lower)) return 'oauth2'
  if (/bearer|jwt/.test(lower)) return 'bearer'
  if (/api[-_]?key|apikey|x[-_]api|token[-_]?header/.test(lower)) return 'apiKey'
  if (/cookie|session/.test(lower)) return 'cookie'
  if (/basic/.test(lower)) return 'basic'
  return SCHEME_TOKEN_RE.test(token) ? token : null
}

/**
 * Normalize an OpenAPI security requirement (`bearerAuth|apiKeyHeader`), endpoint `auth_requirement`
 * column value, or observed auth context into canonical scheme labels (`bearer|apiKey`).
 */
export function normalizeAuthScheme(raw?: string | null): string | undefined {
  if (typeof raw !== 'string' || !raw.trim()) return undefined
  const out: string[] = []
  for (const part of raw.split(/[|,\s]+/)) {
    const token = canonicalSchemeToken(part)
    if (token && !out.includes(token)) out.push(token)
    if (out.length >= 3) break
  }
  return out.length ? out.join('|') : undefined
}

/**
 * Resolve declared OpenAPI security requirement names against `components.securitySchemes`
 * (OpenAPI 3) / `securityDefinitions` (Swagger 2) so `bearerAuth` becomes `bearer`, an `in: cookie`
 * key becomes `cookie`, and so on. Falls back to name-based normalization.
 */
export function resolveDeclaredAuthScheme(authRequirement: string | undefined, securitySchemes?: Record<string, unknown> | null): string | undefined {
  if (!authRequirement) return undefined
  const resolved = authRequirement.split('|').map(name => {
    const def = securitySchemes?.[name.trim()]
    if (!def || typeof def !== 'object' || Array.isArray(def)) return name
    const rec = def as Record<string, unknown>
    const type = typeof rec.type === 'string' ? rec.type.toLowerCase() : ''
    const scheme = typeof rec.scheme === 'string' ? rec.scheme.toLowerCase() : ''
    const location = typeof rec.in === 'string' ? rec.in.toLowerCase() : ''
    if (type === 'http') return scheme === 'basic' ? 'basic' : scheme === 'bearer' ? 'bearer' : (scheme || name)
    if (type === 'apikey') return location === 'cookie' ? 'cookie' : 'apiKey'
    if (type === 'oauth2' || type === 'openidconnect') return 'oauth2'
    if (type === 'mutualtls') return 'service'
    if (type === 'basic') return 'basic'
    return name
  })
  return normalizeAuthScheme(resolved.join('|'))
}

/** `https://api.example.test` (no trailing slash) or `''` when the origin is unusable. */
export function canonicalOrigin(origin?: string | null): string {
  const raw = (origin ?? '').trim()
  if (!raw) return ''
  try {
    return new URL(raw).origin
  } catch {
    return raw.replace(/\/+$/, '')
  }
}

/** Render `METHOD https://host:port/exact/path [auth=bearer]` (origin/auth omitted only when unknown). */
export function formatBoundRoute(input: BoundRouteInput): string {
  const method = (input.method ?? '').trim().toUpperCase()
  const path = input.pathTemplate.startsWith('/') ? input.pathTemplate : `/${input.pathTemplate}`
  const origin = canonicalOrigin(input.origin)
  const auth = normalizeAuthScheme(input.authScheme)
  return `${method ? `${method} ` : ''}${origin}${path}${auth ? ` [auth=${auth}]` : ''}`
}

/** Observed auth context from a per-principal status matrix (`anon` 2xx → `none`, persona-only 2xx → `authenticated`). */
export function observedAuthFromMatrix(matrix: Record<string, { '2xx': number; '401': number; '403': number }>): string | undefined {
  const anon = matrix.anon
  if (anon && anon['2xx'] > 0) return 'none'
  const personaOk = Object.entries(matrix).some(([principal, cell]) => principal !== 'anon' && cell['2xx'] > 0)
  if (personaOk && anon && anon['401'] + anon['403'] > 0) return 'authenticated'
  return undefined
}

/**
 * Prompt-facing surface path: binds a bare `/path` to its full origin (and auth scheme) when the
 * surface ref knows them; refs without an origin, or with non-path labels, render unchanged.
 */
export function boundSurfacePath(ref: { origin?: string | null; path: string; authScheme?: string | null }): string {
  const origin = canonicalOrigin(ref.origin)
  if (!origin || !ref.path.startsWith('/')) return ref.path
  const auth = normalizeAuthScheme(ref.authScheme)
  return `${origin}${ref.path}${auth ? ` [auth=${auth}]` : ''}`
}
