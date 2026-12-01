/**
 * V9-B Dynamic Crown-Jewel Asset Triage — 100% generic, shape-driven clustering of discovered
 * endpoints/services into falsifiable security assets.
 *
 * Routes from the proxy grid, the white-box auth X-ray and the browser capture snapshot merge
 * into one normalized route table, cluster by generic token/path/HTTP-method/guard signals
 * (zero benchmark app names, zero fixture routes), and each cluster receives typed, falsifiable
 * `SecurityInvariant` descriptors derived deterministically from route verbs, auth-guard
 * asymmetries, cross-service secret edges and principal roles. Works identically for 1-hop
 * findings and multi-hop cross-service chains: cross-origin edges and multi-origin routes are
 * preserved on every asset.
 */
import type { AuthGuardAsymmetryFinding, AuthXRayReport } from './auth-xray.ts'
import type { BrowserCaptureSnapshot } from './browser-proxy-bridge.ts'
import { isAuthInfraRoute } from './capability-matrix-prober.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'

export type SecurityInvariantKind =
  | 'tenant_isolation'
  | 'privilege_boundary'
  | 'credential_revocation'
  | 'state_conservation'
  | 'trust_boundary_forgery'
  | 'input_execution_safety'

export interface SecurityInvariant {
  readonly id: string
  readonly kind: SecurityInvariantKind
  readonly targetRouteKeys: readonly string[]
  readonly requiredEvidence: readonly string[]
  readonly priority: number
}

export interface CrossServiceSecretFlow {
  readonly identifier: string
  readonly kind: string
  readonly services: readonly string[]
}

export interface CrownJewelAsset {
  readonly assetId: string
  readonly category: string
  readonly title: string
  readonly origins: readonly string[]
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly invariants: readonly SecurityInvariant[]
  readonly crossServiceSecretFlows: readonly CrossServiceSecretFlow[]
  readonly asymmetryCount: number
  readonly score: number
}

export interface AssetTriageInput {
  readonly routes: readonly GridRoute[]
  readonly authXRay?: AuthXRayReport | null
  readonly browserSnapshot?: BrowserCaptureSnapshot | null
  readonly principals: readonly GridPrincipal[]
  readonly maxAssets?: number
}

/** Generic semantic token sets (lowercase stems; no benchmark literals anywhere). */
const CATEGORY_TOKENS: ReadonlyArray<readonly [string, readonly string[]]> = [
  ['financial_ledger', [
    'billing', 'payout', 'pay', 'ledger', 'wallet', 'transfer', 'invoice', 'credit', 'order', 'balance',
    'payment', 'payroll', 'settlement', 'settle', 'refund', 'treasury', 'subscription', 'checkout', 'price',
    'quote', 'disbursement', 'expense', 'remittance', 'payouts',
  ]],
  ['secrets_vault', [
    'secret', 'vault', 'credential', 'certificate', 'cert', 'kms', 'signing', 'sign', 'hmac', 'webhook', 'webhooks',
    'keyring', 'keystore', 'crypto', 'secrets',
  ]],
  ['identity_access', [
    'user', 'users', 'account', 'accounts', 'role', 'roles', 'session', 'sessions', 'auth', 'org', 'orgs',
    'organization', 'tenant', 'tenants', 'member', 'members', 'invite', 'invites', 'invitation', 'oauth',
    'permission', 'permissions', 'persona', 'personas', 'impersonation', 'directory', 'group', 'groups',
    'team', 'teams', 'admin', 'token', 'tokens', 'profile', 'identity', 'pat', 'pats', 'login', 'logout',
  ]],
  ['documents_storage', [
    'document', 'documents', 'export', 'exports', 'file', 'files', 'upload', 'uploads', 'download',
    'downloads', 'report', 'reports', 'artifact', 'artifacts', 'attachment', 'attachments', 'blob',
    'blobs', 'render', 'pdf', 'media', 'image', 'images', 'template', 'templates', 'storage',
  ]],
  ['compute_deploy', [
    'deploy', 'deployment', 'deploys', 'ci', 'runner', 'runners', 'job', 'jobs', 'pipeline', 'pipelines',
    'build', 'builds', 'workflow', 'workflows', 'container', 'containers', 'exec', 'queue', 'queues',
    'task', 'tasks', 'worker', 'workers', 'schedule', 'scheduler', 'cron', 'hook', 'hooks', 'run',
  ]],
]

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
/** Stems that make a mutation family concurrency-sensitive (duplicate-success anomalies). */
const RACE_PRONE_STEMS: ReadonlySet<string> = new Set([
  'settle', 'settlement', 'capture', 'withdraw', 'transfer', 'approve', 'rebind', 'close', 'redeem', 'claim', 'refund',
])
const EXECUTION_STEMS: ReadonlySet<string> = new Set(['render', 'exec', 'upload', 'import', 'evaluate', 'compile', 'parse'])
const TELEMETRY_STEMS: ReadonlySet<string> = new Set([
  'health', 'healthz', 'metrics', 'status', 'ready', 'readyz', 'live', 'livez', 'ping', 'heartbeat', 'version',
])
const READONLY_METADATA_STEMS: ReadonlySet<string> = new Set([
  'scopes', 'scope', 'keys', 'key', 'tenants', 'jwks', 'directory', 'openapi', 'swagger', 'discovery', 'metadata', 'well', 'known',
])
const HIGH_VALUE_CATEGORIES: ReadonlySet<string> = new Set(CATEGORY_TOKENS.map(([name]) => name))
const VERSION_LIKE: ReadonlySet<string> = new Set(['api', 'v1', 'v2', 'v3', 'v4', 'v5', 'rest', 'graphql', 'svc', 'service', 'services', 'internal'])
const DEFAULT_MAX_ASSETS = 8

function isTelemetryCategory(category: string): boolean {
  return category.startsWith('domain_') && TELEMETRY_STEMS.has(category.slice('domain_'.length))
}

function isTelemetryOnlyRoute(route: GridRoute): boolean {
  if (MUTATING_METHODS.has(route.method)) return false
  const stems = stemTokens(route.pathTemplate)
  return stems.length > 0 && (stems.every(stem => TELEMETRY_STEMS.has(stem)) || isTelemetryCategory(categoryForStems(stems).category))
}

function isReadOnlyPublicMetadataRoute(route: GridRoute): boolean {
  if (route.isMutation || MUTATING_METHODS.has(route.method) || route.authSchemes.length > 0) return false
  if (normalizePathTemplate(route.pathTemplate).includes(':id')) return false
  const stems = stemTokens(route.pathTemplate)
  return stems.length > 0 && stems.every(stem => READONLY_METADATA_STEMS.has(stem) || TELEMETRY_STEMS.has(stem))
}

function isReadOnlyMetadataAsymmetry(finding: AuthGuardAsymmetryFinding): boolean {
  if (finding.methodFamily === 'write' || MUTATING_METHODS.has(finding.method)) return false
  if (finding.observedGuards.length > 0 || finding.kind === 'skipped_guard') return false
  if (normalizePathTemplate(finding.path).includes(':id')) return false
  const stems = stemTokens(finding.path)
  return stems.length > 0 && stems.every(stem => READONLY_METADATA_STEMS.has(stem) || TELEMETRY_STEMS.has(stem))
}

function routePriorityRank(route: GridRoute): number {
  if (route.isMutation || MUTATING_METHODS.has(route.method)) return 0
  if (isReadOnlyPublicMetadataRoute(route) || isTelemetryOnlyRoute(route)) return 2
  return 1
}

function stemTokens(pathTemplate: string): string[] {
  const out: string[] = []
  for (const segment of normalizePathTemplate(pathTemplate).split('/')) {
    if (segment.length === 0 || segment === ':id' || segment.startsWith('.')) continue
    let current = ''
    for (const ch of segment.toLowerCase()) {
      if (ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9') current += ch
      else if (current.length > 0) {
        out.push(current)
        current = ''
      }
    }
    if (current.length > 0) out.push(current)
  }
  return out.filter(stem => stem.length > 1 && !VERSION_LIKE.has(stem) && !/^\d+$/.test(stem))
}

function categoryForStems(stems: readonly string[]): { category: string; matched: boolean } {
  let best: { category: string; score: number } | null = null
  for (const [category, tokens] of CATEGORY_TOKENS) {
    const tokenSet = new Set(tokens)
    let score = 0
    for (const stem of stems) if (tokenSet.has(stem)) score += 1
    if (score === 0) continue
    if (best === null || score > best.score) best = { category, score }
  }
  if (best !== null) return { category: best.category, matched: true }
  const fallback = stems.find(stem => stem.length > 2)
  return { category: fallback !== undefined ? `domain_${fallback}` : 'domain_misc', matched: false }
}

function isHttpOrigin(origin: string): boolean {
  const lower = origin.trim().toLowerCase()
  return lower.startsWith('http://') || lower.startsWith('https://')
}

function routeKeyOf(origin: string, method: string, pathTemplate: string): string {
  return `${origin.trim().toLowerCase()} ${method.trim().toUpperCase()} ${normalizePathTemplate(pathTemplate)}`
}

function mergeRoutes(input: AssetTriageInput): GridRoute[] {
  const byKey = new Map<string, GridRoute>()
  const add = (route: GridRoute): void => {
    if (typeof route.origin !== 'string' || route.origin.trim().length === 0) return
    if (typeof route.method !== 'string' || route.method.trim().length === 0) return
    const key = routeKeyOf(route.origin, route.method, route.pathTemplate)
    const prior = byKey.get(key)
    const authoritative = (prior?.authoritative === true) || route.authoritative === true || isHttpOrigin(route.origin)
    byKey.set(key, {
      routeKey: key,
      origin: route.origin.trim().toLowerCase(),
      method: route.method.trim().toUpperCase(),
      pathTemplate: normalizePathTemplate(route.pathTemplate),
      authSchemes: [...new Set([...(prior?.authSchemes ?? []), ...route.authSchemes.map(s => s.trim())])],
      isMutation: (prior?.isMutation === true) || route.isMutation === true || MUTATING_METHODS.has(route.method.trim().toUpperCase()),
      isAuthInfra: (prior?.isAuthInfra === true) || route.isAuthInfra === true,
      authoritative,
    })
  }
  for (const route of input.routes) {
    add({
      routeKey: route.routeKey, origin: route.origin, method: route.method, pathTemplate: route.pathTemplate,
      authSchemes: route.authSchemes, isMutation: route.isMutation, isAuthInfra: route.isAuthInfra,
      authoritative: route.authoritative === true || isHttpOrigin(route.origin),
    })
  }
  const report = input.authXRay
  if (report) {
    for (const route of report.routes) {
      const mappedMethod = route.method === 'ALL' ? 'GET' : route.method
      const isTelemetryAll = route.method === 'ALL' && isTelemetryCategory(categoryForStems(stemTokens(route.path)).category)
      const candidate: GridRoute = {
        routeKey: routeKeyOf(`service:${route.service}`, route.method, route.path),
        origin: `service:${route.service.toLowerCase()}`,
        method: mappedMethod,
        pathTemplate: route.path,
        authSchemes: route.guards.map(guard => guard.name),
        isMutation: isTelemetryAll ? false : route.methodFamily === 'write',
        isAuthInfra: false,
        authoritative: false,
      }
      candidate.isAuthInfra = isAuthInfraRoute(candidate)
      add(candidate)
    }
  }
  const snapshot = input.browserSnapshot
  if (snapshot) {
    for (const endpoint of snapshot.endpoints) {
      const candidate: GridRoute = {
        routeKey: routeKeyOf(endpoint.origin, endpoint.method, endpoint.pathTemplate),
        origin: endpoint.origin, method: endpoint.method, pathTemplate: endpoint.pathTemplate,
        authSchemes: [], isMutation: MUTATING_METHODS.has(endpoint.method.trim().toUpperCase()),
        isAuthInfra: false, authoritative: true,
      }
      candidate.isAuthInfra = isAuthInfraRoute(candidate)
      add(candidate)
    }
  }
  return [...byKey.values()].sort((a, b) => (a.routeKey < b.routeKey ? -1 : a.routeKey > b.routeKey ? 1 : 0))
}

function buildInvariant(
  assetId: string,
  kind: SecurityInvariantKind,
  targetRouteKeys: readonly string[],
  requiredEvidence: readonly string[],
  priority: number,
): SecurityInvariant {
  return {
    id: `inv_${assetId}_${kind}`,
    kind,
    targetRouteKeys: [...targetRouteKeys],
    requiredEvidence: [...requiredEvidence],
    priority,
  }
}

function deriveInvariants(
  assetId: string,
  category: string,
  routes: readonly GridRoute[],
  principals: readonly GridPrincipal[],
  crossFlows: readonly CrossServiceSecretFlow[],
  asymmetryCount: number,
): SecurityInvariant[] {
  const out: SecurityInvariant[] = []
  const mutationRoutes = routes.filter(route => route.isMutation)
  const mutationKeys = mutationRoutes.map(route => route.routeKey)
  if (mutationKeys.length > 0) {
    out.push(buildInvariant(
      assetId, 'privilege_boundary', mutationKeys,
      ['differential_control_denied', 'capability_chain_terminal_2xx', 'acting_role_below_required_privilege'],
      90,
    ))
  }
  const tenantIds = new Set(principals.map(principal => principal.tenantId))
  const anyMultiTenant = principals.some(principal => principal.multiTenant)
  if (tenantIds.size >= 2 || anyMultiTenant) {
    out.push(buildInvariant(
      assetId, 'tenant_isolation', routes.map(route => route.routeKey),
      ['cross_tenant_access_2xx', 'differential_control_denied'],
      80,
    ))
  }
  if (crossFlows.length > 0) {
    out.push(buildInvariant(
      assetId, 'trust_boundary_forgery', mutationKeys.length > 0 ? mutationKeys : routes.map(route => route.routeKey),
      ['forged_cross_service_credential_accepted'],
      85,
    ))
  }
  const credentialRoutes = routes.filter(route => (route.isAuthInfra && !isTelemetryOnlyRoute(route)) || category === 'identity_access')
  if (credentialRoutes.length > 0 || asymmetryCount > 0) {
    out.push(buildInvariant(
      assetId, 'credential_revocation', credentialRoutes.map(route => route.routeKey),
      ['revoked_or_unverified_credential_accepted_2xx'],
      70,
    ))
  }
  const raceProne = routes.some(route => {
    if (!route.isMutation) return false
    return stemTokens(route.pathTemplate).some(stem => RACE_PRONE_STEMS.has(stem))
  })
  if (mutationRoutes.length >= 2 || raceProne) {
    out.push(buildInvariant(
      assetId, 'state_conservation', mutationKeys,
      ['duplicate_success_anomaly', 'single_success_expected_control'],
      60,
    ))
  }
  if (category === 'documents_storage' || category === 'compute_deploy') {
    const executionRoutes = routes.filter(route => route.isMutation && stemTokens(route.pathTemplate).some(stem => EXECUTION_STEMS.has(stem)))
    if (executionRoutes.length > 0) {
      out.push(buildInvariant(
        assetId, 'input_execution_safety', executionRoutes.map(route => route.routeKey),
        ['executable_or_duplicate_payload_accepted'],
        50,
      ))
    }
  }
  return out.sort((a, b) => b.priority - a.priority || (a.id < b.id ? -1 : 1))
}

/**
 * Cluster the merged route table into Crown-Jewel Assets with typed falsifiable invariants.
 * Deterministic: category priority, stable route keys, lexicographic asset ids, score ranking.
 */
export function triageCrownJewelAssets(input: AssetTriageInput): CrownJewelAsset[] {
  if (!Array.isArray(input.principals)) throw new TypeError('triageCrownJewelAssets requires a principals array.')
  const routes = mergeRoutes(input)
  const report = input.authXRay ?? null
  const asymmetries = report?.asymmetries ?? []
  const secretEdges = (report?.secretEdges ?? []).filter(edge => edge.crossService)

  const routesByCategory = new Map<string, GridRoute[]>()
  for (const route of routes) {
    const stems = stemTokens(route.pathTemplate)
    const { category } = categoryForStems(stems)
    routesByCategory.set(category, [...(routesByCategory.get(category) ?? []), route])
  }

  const assets: CrownJewelAsset[] = []
  const telemetryAssetIds = new Set<string>()
  for (const [category, rawCategoryRoutes] of [...routesByCategory.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const assetId = `asset_${category}`
    const categoryRoutes = [...rawCategoryRoutes].sort((a, b) => routePriorityRank(a) - routePriorityRank(b) || (a.routeKey < b.routeKey ? -1 : a.routeKey > b.routeKey ? 1 : 0))
    const asymmetryCount = asymmetries.filter(
      finding => !isReadOnlyMetadataAsymmetry(finding) && categoryForStems(stemTokens(finding.path)).category === category,
    ).length
    const crossFlows: CrossServiceSecretFlow[] = []
    for (const edge of secretEdges) {
      const tokenSet = new Set(CATEGORY_TOKENS.find(([name]) => name === category)?.[1] ?? [])
      const stems = stemTokens(`/${edge.identifier.replaceAll('-', '/')}`)
      if (stems.some(stem => tokenSet.has(stem))) {
        crossFlows.push({ identifier: edge.identifier, kind: edge.kind, services: [...edge.services] })
      }
    }
    const origins = [...new Set(categoryRoutes.map(route => route.origin))].sort()
    const mutationCount = categoryRoutes.filter(route => route.isMutation).length
    const authInfraCount = categoryRoutes.filter(route => route.isAuthInfra && !isTelemetryOnlyRoute(route)).length
    const explicitMutationCount = categoryRoutes.filter(route => MUTATING_METHODS.has(route.method)).length
    const isTelemetryOnly = crossFlows.length === 0 && (
      (isTelemetryCategory(category) && explicitMutationCount === 0)
      || (asymmetryCount === 0 && mutationCount === 0 && categoryRoutes.length > 0 && categoryRoutes.every(isTelemetryOnlyRoute))
    )
    if (isTelemetryOnly) telemetryAssetIds.add(assetId)
    const hasWriteOrCrossEdge = mutationCount > 0 || explicitMutationCount > 0 || crossFlows.length > 0
    const isReadOnlyMetadataCluster = !hasWriteOrCrossEdge && categoryRoutes.length > 0 && categoryRoutes.every(isReadOnlyPublicMetadataRoute)
    const hasHighValueSurface = HIGH_VALUE_CATEGORIES.has(category) || mutationCount > 0 || authInfraCount > 0 || crossFlows.length > 0
    const score = isTelemetryOnly
      ? 1
      : isReadOnlyMetadataCluster
        ? 20 + categoryRoutes.length
        : (hasWriteOrCrossEdge ? 2000 : 0)
          + (asymmetryCount > 0 ? (hasWriteOrCrossEdge ? 1000 : 500) : 0)
          + (hasHighValueSurface ? 100 : 10)
          + asymmetryCount * 25
          + crossFlows.length * 15
          + mutationCount * 8
          + authInfraCount * 6
          + categoryRoutes.length
    assets.push({
      assetId,
      category,
      title: `${category} crown-jewel asset across ${origins.length} origin${origins.length === 1 ? '' : 's'}`,
      origins,
      routes: categoryRoutes,
      principals: [...input.principals],
      invariants: deriveInvariants(assetId, category, categoryRoutes, input.principals, crossFlows, asymmetryCount),
      crossServiceSecretFlows: crossFlows,
      asymmetryCount,
      score,
    })
  }

  const maxAssets = typeof input.maxAssets === 'number' && Number.isFinite(input.maxAssets)
    ? Math.max(1, Math.floor(input.maxAssets))
    : DEFAULT_MAX_ASSETS
  const sorted = assets.sort((a, b) => b.score - a.score || (a.assetId < b.assetId ? -1 : 1))
  const nonTelemetry = sorted.filter(asset => !telemetryAssetIds.has(asset.assetId))
  const selected = nonTelemetry.length > 0 ? nonTelemetry : sorted.slice(0, 1)
  return selected.slice(0, maxAssets)
}
