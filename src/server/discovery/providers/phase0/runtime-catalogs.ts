/**
 * Runtime SPA route and GraphQL field catalogs harvested from JS bundles and introspection
 * schemas, plus the declared-auth requirement of an OpenAPI operation.
 */
import {
  classifySurface,
  type RuntimeGraphqlCatalog,
  type RuntimeGraphqlField,
  type RuntimeSpaRoute,
} from '../../../invariant-synthesizer.ts'
import type { parseGraphqlIntrospection } from '../../../surface-engine.ts'
import { phase0Host } from './host.ts'
import {
  harvestJsRouteTable,
  hasUnexpandedJsTemplateArtifact,
  normalizeDiscoveryTemplate,
} from './js-harvest.ts'
import { harvestJsRequestParams } from './js-params.ts'
import { OPENAPI_AUTH_HEADER_RE } from './surface-catalog.ts'

export function deriveOpenApiAuthRequirement(
  effectiveSecurity: Array<Record<string, string[]>> | undefined,
  op: Record<string, unknown>,
  opParams: readonly unknown[],
  resolveNode: (node: unknown) => Record<string, unknown> | null,
): string | null {
  const { capOpenApiRoles, capOpenApiScopes } = phase0Host()
  if (effectiveSecurity !== undefined) {
    if (effectiveSecurity.length === 0) return 'none'
    const hasEmptyAlt = effectiveSecurity.some(entry => Object.keys(entry).length === 0)
    const parts: string[] = []
    for (const entry of effectiveSecurity) {
      for (const [scheme, scopes] of Object.entries(entry)) {
        const label = scopes.length > 0 ? `${scheme}:${capOpenApiScopes(scopes).join(',')}` : scheme
        if (!parts.includes(label)) parts.push(label)
      }
    }
    if (parts.length === 0 || hasEmptyAlt) return 'none'
    return parts.join(',').slice(0, 120)
  }

  // Secondary OpenAPI auth extension hints (x-auth-required / x-roles / x-required-roles / required auth header).
  if (op['x-auth-required'] === false || op['x-public'] === true) return 'none'
  const roleExt = op['x-required-roles'] ?? op['x-roles'] ?? op['x-permissions']
  if (Array.isArray(roleExt)) {
    const roles = roleExt
      .filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
      .map(r => r.trim())
    if (roles.length > 0) return `role:${capOpenApiRoles(roles).join(',')}`.slice(0, 120)
  } else if (typeof roleExt === 'string' && roleExt.trim()) {
    return `role:${roleExt.trim()}`.slice(0, 120)
  }
  if (op['x-auth-required'] === true) return 'auth_required'
  for (const rawParam of opParams) {
    const rec = resolveNode(rawParam)
    if (!rec) continue
    const inRaw = typeof rec.in === 'string' ? rec.in.toLowerCase() : ''
    const name = typeof rec.name === 'string' ? rec.name.trim() : ''
    if (inRaw === 'header' && OPENAPI_AUTH_HEADER_RE.test(name) && rec.required === true) {
      return `header:${name.toLowerCase()}`
    }
  }
  return null
}

/** Extract structured `RuntimeSpaRoute[]` summaries from a harvested JS bundle + router table. */
export function extractRuntimeSpaRoutesFromJs(
  code: string,
  harvested: {
    routes?: Array<{ path?: string }>
    adminPaths?: string[]
    apiPaths?: string[]
    httpCalls?: Array<{ url?: string; method?: string; bodyKeys?: string[] }>
  },
  origin: string,
  pagePath?: string,
): RuntimeSpaRoute[] {
  const {
    SPA_ROLE_GUARD_PATTERNS,
    STATIC_ASSET_RE,
    capSpaAttachedCalls,
    capSpaJsRequestSpecs,
    capSpaJsRouteTable,
    capSpaRouteActions,
    isPrivilegedPathTemplate,
    sanitizePathCandidate,
  } = phase0Host()
  const apiCalls: Array<{
    method: string
    path: string
    surface: ReturnType<typeof classifySurface>
    serviceOrigin?: string
  }> = []
  const seenCall = new Set<string>()
  const pushCall = (method: string, rawUrl: string): void => {
    if (apiCalls.length >= 24 || hasUnexpandedJsTemplateArtifact(rawUrl)) return
    let callOrigin: string | undefined
    let cleanPath: string | null = null
    if (/^https?:\/\//i.test(rawUrl.trim())) {
      try {
        const parsed = new URL(rawUrl.trim())
        if (hasUnexpandedJsTemplateArtifact(parsed.pathname)) return
        callOrigin = parsed.origin
        cleanPath = normalizeDiscoveryTemplate(parsed.pathname || '/')
      } catch {
        /* ignore */
      }
    } else {
      const clean = sanitizePathCandidate(rawUrl, origin)
      if (clean && !STATIC_ASSET_RE.test(clean))
        cleanPath = normalizeDiscoveryTemplate(clean.split('?')[0] || '/')
    }
    if (!cleanPath || cleanPath === '/' || hasUnexpandedJsTemplateArtifact(cleanPath)) return
    const upper = (method || 'GET').toUpperCase()
    const key = `${callOrigin ?? origin}|${upper}|${cleanPath}`
    if (seenCall.has(key)) return
    seenCall.add(key)
    apiCalls.push({
      method: upper,
      path: cleanPath,
      surface: classifySurface(cleanPath, upper),
      ...(callOrigin && callOrigin !== origin ? { serviceOrigin: callOrigin } : {}),
    })
  }

  for (const call of harvested.httpCalls ?? []) {
    if (call.url) pushCall(call.method || 'GET', call.url)
  }
  for (const p of harvested.apiPaths ?? []) {
    if (/^\/(?:api|rest|graphql|trpc|v\d+|internal|admin)\b/i.test(p)) pushCall('GET', p)
  }
  for (const spec of capSpaJsRequestSpecs(harvestJsRequestParams(code))) {
    pushCall(spec.method, spec.path)
  }

  const bundleRoles = new Set<string>()
  for (const re of SPA_ROLE_GUARD_PATTERNS) {
    re.lastIndex = 0
    for (const m of code.matchAll(re)) {
      if (m[1]) {
        for (const token of m[1].split(',')) {
          const clean = token.replace(/["'`\s]/g, '').trim()
          if (clean && clean.length <= 32) bundleRoles.add(clean)
        }
      } else if (m[0]) {
        const lower = m[0].toLowerCase()
        if (lower.includes('owner')) bundleRoles.add('owner')
        else if (lower.includes('staff')) bundleRoles.add('staff')
        else bundleRoles.add('admin')
      }
      if (bundleRoles.size >= 8) break
    }
  }

  const stateActions = new Set<string>()
  for (const call of apiCalls) {
    if (!/^(?:POST|PUT|PATCH|DELETE)$/.test(call.method) || stateActions.size >= 16) continue
    const tail = call.path
      .split('/')
      .filter(s => s && !/^[:{]/.test(s))
      .pop()
      ?.toLowerCase()
    if (tail) stateActions.add(tail)
  }

  const candidateRoutes = new Set<string>()
  for (const r of harvested.routes ?? []) {
    if (r.path) candidateRoutes.add(r.path)
  }
  for (const p of harvested.adminPaths ?? []) candidateRoutes.add(p)
  for (const p of capSpaJsRouteTable(harvestJsRouteTable(code))) candidateRoutes.add(p)
  if (
    candidateRoutes.size === 0 &&
    pagePath &&
    (apiCalls.length > 0 || stateActions.size > 0 || bundleRoles.size > 0)
  ) {
    candidateRoutes.add(pagePath)
  }

  const out: RuntimeSpaRoute[] = []
  const seenRoute = new Set<string>()
  for (const rawRoute of candidateRoutes) {
    if (out.length >= 24) break
    const clean = sanitizePathCandidate(rawRoute, origin)
    if (!clean || STATIC_ASSET_RE.test(clean)) continue
    const routePath = normalizeDiscoveryTemplate(clean.split('?')[0] || '/')
    if (seenRoute.has(routePath)) continue
    seenRoute.add(routePath)
    // Skip pure API routes when we have UI routes, unless they carry role/lifecycle cues.
    const isAdminOrPriv = isPrivilegedPathTemplate(routePath)
    const routeRoles = new Set<string>()
    if (isAdminOrPriv) {
      if (bundleRoles.size > 0) for (const role of bundleRoles) routeRoles.add(role)
      else routeRoles.add('admin')
    } else if (bundleRoles.size > 0 && apiCalls.length > 0) {
      for (const role of bundleRoles) routeRoles.add(role)
    }
    const matchingCalls = apiCalls.filter(
      c =>
        c.serviceOrigin ||
        c.path === routePath ||
        routePath === '/' ||
        isAdminOrPriv ||
        c.path
          .toLowerCase()
          .includes((routePath.split('/').filter(Boolean)[0] ?? '').toLowerCase()),
    )
    const attachedCalls = capSpaAttachedCalls(matchingCalls.length > 0 ? matchingCalls : apiCalls)
    const routeActions = capSpaRouteActions([...stateActions])
    if (attachedCalls.length === 0 && routeActions.length === 0 && routeRoles.size === 0) continue
    out.push({
      path: routePath,
      serviceOrigin: origin,
      ...(attachedCalls.length > 0 ? { apiCalls: attachedCalls } : {}),
      ...(routeActions.length > 0 ? { stateActions: routeActions } : {}),
      ...(routeRoles.size > 0 ? { requiredRoles: [...routeRoles] } : {}),
    })
  }
  return out
}

/** Extract `RuntimeGraphqlField[]` summaries from JS-harvested GraphQL documents. */
export function extractRuntimeGraphqlFieldsFromJs(
  graphqlDocs: ReadonlyArray<{ kind?: string; name?: string; fields?: string[]; preview?: string }>,
): RuntimeGraphqlField[] {
  const { capGraphqlJsFieldArgs, capGraphqlJsFieldNames } = phase0Host()
  const out: RuntimeGraphqlField[] = []
  const seen = new Set<string>()
  for (const doc of graphqlDocs) {
    const rawKind = (doc.kind ?? '').toLowerCase()
    if (rawKind !== 'query' && rawKind !== 'mutation' && rawKind !== 'subscription') continue
    const kind = rawKind as RuntimeGraphqlField['kind']
    const args: string[] = []
    if (typeof doc.preview === 'string') {
      for (const m of doc.preview.matchAll(/\$([A-Za-z_][A-Za-z0-9_]{0,48})/g)) {
        if (m[1] && !args.includes(m[1])) args.push(m[1])
      }
    }
    const fieldNames =
      Array.isArray(doc.fields) && doc.fields.length > 0 ? doc.fields : doc.name ? [doc.name] : []
    for (const rawName of capGraphqlJsFieldNames(fieldNames)) {
      const name = String(rawName).trim()
      if (!name || name.startsWith('__')) continue
      const key = `${kind}:${name}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push({
        name,
        kind,
        ...(args.length > 0 ? { args: capGraphqlJsFieldArgs(args) } : {}),
      })
    }
  }
  return out
}

/** Convert parsed GraphQL introspection / SDL schema into a `RuntimeGraphqlCatalog`. */
export function buildRuntimeGraphqlCatalogFromSchema(
  schema: ReturnType<typeof parseGraphqlIntrospection>,
  endpoint: string,
  serviceOrigin: string,
  options: { defaultRequiresAuth?: boolean } = {},
): RuntimeGraphqlCatalog {
  const { GQL_PRIVILEGED_FIELD_RE, capGraphqlSchemaFieldArgs, capGraphqlSchemaFields } =
    phase0Host()
  const fields: RuntimeGraphqlField[] = []
  const seen = new Set<string>()
  const pushRoot = (typeName: string | null | undefined, kind: RuntimeGraphqlField['kind']) => {
    if (!typeName) return
    for (const field of capGraphqlSchemaFields(schema.types[typeName] ?? [])) {
      const key = `${kind}:${field.name}`
      if (seen.has(key)) continue
      seen.add(key)
      const privileged = GQL_PRIVILEGED_FIELD_RE.test(field.name)
      fields.push({
        name: field.name,
        kind,
        ...(field.args.length > 0
          ? { args: capGraphqlSchemaFieldArgs(field.args.map(a => a.name)) }
          : {}),
        ...(field.returnTypeName ? { returnType: field.returnTypeName } : {}),
        ...(options.defaultRequiresAuth ? { requiresAuth: true } : {}),
        ...(privileged && kind === 'mutation' ? { requiredRole: 'admin' } : {}),
      })
    }
  }
  pushRoot(schema.queryType, 'query')
  pushRoot(schema.mutationType, 'mutation')
  if (schema.types.Subscription) pushRoot('Subscription', 'subscription')
  return {
    endpoint,
    serviceOrigin,
    fields,
  }
}
