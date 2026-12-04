/**
 * V9-B Dynamic Crown-Jewel Asset Triage — shape-driven clustering of discovered endpoints/services into
 * falsifiable security assets with deterministic `SecurityInvariant` descriptors.
 */
import type { AuthGuardAsymmetryFinding, AuthXRayReport } from './auth-xray.ts'
import type { BrowserCaptureSnapshot } from './browser-proxy-bridge.ts'
import { isAuthInfraRoute } from './capability-matrix-prober.ts'
import { canonicalOrigin, countNextActionsByOrigin, dedicatedOriginCap, isHighSignalHypothesis, isHttpOrigin, normalizeEdgeProtectedOrigins, originSlug, splitHighSignalOrigins } from './asset-origin-split.ts'
import { buildUnmappedEndpointSweepLeads } from './lead-market.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { canonicalOperationTemplate, operationNameStems } from '../core/url/operation-suffix.ts'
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

export interface CodeAuditHypothesis {
  readonly id: string
  readonly origin?: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly routeOrAction?: string
  readonly file?: string
  readonly line?: number
  readonly sinkKind?: string
  readonly authCheck?: string
  readonly ownershipCheck?: string
  readonly assetKey?: string
  readonly category?: string
  readonly priority?: number
  readonly summary: string
  readonly detail?: string
  /** Deterministic white-box lead strength (set only by WB promotion, never parsed from model output). */
  readonly leadSignal?: HighSignalLeadKind
}

export type HighSignalLeadKind = 'confirmed_config_match' | 'high_sibling_diff'

export interface CrownJewelAsset {
  readonly assetId: string
  readonly category: string
  readonly title: string
  readonly origins: readonly string[]
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly invariants: readonly SecurityInvariant[]
  readonly crossServiceSecretFlows: readonly CrossServiceSecretFlow[]
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly asymmetryCount: number
  readonly score: number
}

export interface AssetTriageInput {
  readonly routes: readonly GridRoute[]
  readonly authXRay?: AuthXRayReport | null
  readonly browserSnapshot?: BrowserCaptureSnapshot | null
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly principals: readonly GridPrincipal[]
  readonly maxAssets?: number
  /** C11-A: Phase-0 `edge_protected` origins (HTTP 401 deployment-protection walls) — never split into dedicated cards. */
  readonly edgeProtectedOrigins?: readonly string[]
  /** C12-A: Phase-0 live extracted Server Actions (`Next-Action`); per-origin counts rank dedicated-origin split candidates. */
  readonly runtimeServerActions?: ReadonlyArray<{ readonly origin: string }>
  /** V10-P2: when true and zero source/schema leads exist, attach fallback unmapped-endpoint sweep hypotheses. */
  readonly leadMarketFallback?: boolean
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
const HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const SINK_CATEGORY_FALLBACK: Readonly<Record<string, string>> = {
  webhook: 'secrets_vault',
  auth_config: 'identity_access',
  upload_storage: 'documents_storage',
  outbound_fetch: 'compute_deploy',
  redirect: 'identity_access',
}
/** Stems that make a mutation family concurrency-sensitive (duplicate-success anomalies). */
const RACE_PRONE_STEMS: ReadonlySet<string> = new Set([
  'settle', 'settlement', 'capture', 'withdraw', 'transfer', 'approve', 'rebind', 'close', 'redeem', 'claim', 'refund',
])
const EXECUTION_STEMS: ReadonlySet<string> = new Set(['render', 'exec', 'upload', 'import', 'evaluate', 'compile', 'parse'])
const TELEMETRY_STEMS: ReadonlySet<string> = new Set([
  'health', 'healthz', 'metrics', 'status', 'ready', 'readyz', 'live', 'livez', 'ping', 'heartbeat', 'version',
])
/** Low-signal telemetry/metadata micro-bucket stems consolidated into at most one `security_metadata` asset. */
const CONSOLIDATED_METADATA_STEMS: ReadonlySet<string> = new Set([
  'audit', 'audits', 'scopes', 'scope', 'keys', 'key', 'rate', 'rates', 'ratelimit', 'ratelimits',
  'limit', 'limits', 'jwks', 'openapi', 'swagger', 'discovery', 'metadata', 'well', 'known',
])
const READONLY_METADATA_STEMS: ReadonlySet<string> = new Set([
  ...CONSOLIDATED_METADATA_STEMS, 'tenants', 'directory',
])
const CONSOLIDATED_METADATA_CATEGORY = 'security_metadata'
const IGNORED_CATEGORY_KEYS: ReadonlySet<string> = new Set([
  'other', 'misc', 'unknown', 'general', 'none', 'whitebox_planner', 'domain_misc',
])
const HIGH_VALUE_CATEGORIES: ReadonlySet<string> = new Set(CATEGORY_TOKENS.map(([name]) => name))
const VERSION_LIKE: ReadonlySet<string> = new Set(['api', 'v1', 'v2', 'v3', 'v4', 'v5', 'rest', 'graphql', 'svc', 'service', 'services', 'internal'])
/** Asset-owner WAVE size, not a drop point: overflow is reported (`AssetTriageResult`) and its hypotheses are carried. */
const DEFAULT_MAX_ASSETS = 8
/** CRUD verbs leading operation names (`updateMember`): never the semantic domain of a fallback `domain_<stem>` bucket. */
const OPERATION_VERB_STEMS: ReadonlySet<string> = new Set(['get', 'find', 'list', 'create', 'update', 'delete', 'remove', 'add', 'set', 'upsert', 'fetch', 'search', 'query', 'mutation'])

function normalizeCategoryKey(raw?: string): string | null {
  if (typeof raw !== 'string') return null
  let out = ''
  let prevUnderscore = false
  for (const ch of raw.trim().toLowerCase()) {
    const isAlnum = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
    if (isAlnum) {
      out += ch
      prevUnderscore = false
    } else if (!prevUnderscore && out.length > 0) {
      out += '_'
      prevUnderscore = true
    }
  }
  while (out.endsWith('_')) out = out.slice(0, -1)
  if (out.startsWith('asset_')) out = out.slice('asset_'.length)
  if (out.length === 0 || IGNORED_CATEGORY_KEYS.has(out)) return null
  return out
}

function isConsolidatedMetadataRoute(
  route: GridRoute,
  stems: readonly string[],
  base: { category: string; matched: boolean },
): boolean {
  if (base.matched || route.isMutation || MUTATING_METHODS.has(route.method)) return false
  if (stems.length === 0) return false
  if (stems.every(stem => TELEMETRY_STEMS.has(stem))) return false
  if (stems.every(stem => CONSOLIDATED_METADATA_STEMS.has(stem) || TELEMETRY_STEMS.has(stem))) return true
  return base.category.startsWith('domain_') && CONSOLIDATED_METADATA_STEMS.has(base.category.slice('domain_'.length))
}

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
  // Multiplexed operations (`/graphql#gql:mutation:updateMember`) triage by their operation name, never one shared MISC bucket.
  return [...out, ...operationNameStems(pathTemplate)].filter(stem => stem.length > 1 && !VERSION_LIKE.has(stem) && !/^\d+$/.test(stem))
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
  const fallback = stems.find(stem => stem.length > 2 && !OPERATION_VERB_STEMS.has(stem)) ?? stems.find(stem => stem.length > 2)
  return { category: fallback !== undefined ? `domain_${fallback}` : 'domain_misc', matched: false }
}

function routeKeyOf(origin: string, method: string, pathTemplate: string): string {
  return `${origin.trim().toLowerCase()} ${method.trim().toUpperCase()} ${canonicalOperationTemplate(pathTemplate)}`
}

function extractHypothesisRoute(h: CodeAuditHypothesis): { method?: string; pathTemplate?: string } {
  const explicitMethod = typeof h.method === 'string' && HTTP_METHODS.has(h.method.trim().toUpperCase())
    ? h.method.trim().toUpperCase() : undefined
  if (typeof h.pathTemplate === 'string' && h.pathTemplate.trim().startsWith('/')) {
    return { ...(explicitMethod ? { method: explicitMethod } : {}), pathTemplate: canonicalOperationTemplate(h.pathTemplate.trim()) }
  }
  const raw = typeof h.routeOrAction === 'string' ? h.routeOrAction.trim() : ''
  if (raw.length === 0) return explicitMethod ? { method: explicitMethod } : {}
  const tokens = raw.split(/\s+/).filter(Boolean)
  let method = explicitMethod
  let pathToken: string | undefined
  for (const tok of tokens) {
    const upper = tok.toUpperCase()
    if (!method && HTTP_METHODS.has(upper)) { method = upper; continue }
    if (tok.startsWith('/')) { pathToken = tok; break }
    if (tok.startsWith('http://') || tok.startsWith('https://')) {
      try { pathToken = new URL(tok).pathname; break } catch { /* ignore */ }
    }
  }
  return {
    ...(method ? { method } : {}),
    ...(pathToken ? { pathTemplate: canonicalOperationTemplate(pathToken) } : {}),
  }
}

function hypothesisCategory(
  h: CodeAuditHypothesis,
  routeCategoryByPath: ReadonlyMap<string, string>,
  knownCategories: ReadonlySet<string>,
): string | null {
  const explicitCat = normalizeCategoryKey(h.assetKey ?? h.category)
  if (explicitCat) {
    if (knownCategories.has(explicitCat)) return explicitCat
    if (knownCategories.has(`domain_${explicitCat}`)) return `domain_${explicitCat}`
    const fromExplicitStems = categoryForStems(stemTokens(`/${explicitCat.replaceAll('_', '/')}`))
    if (fromExplicitStems.matched && knownCategories.has(fromExplicitStems.category)) return fromExplicitStems.category
  }
  const extracted = extractHypothesisRoute(h)
  if (extracted.pathTemplate) {
    const exact = routeCategoryByPath.get(extracted.pathTemplate)
    if (exact && knownCategories.has(exact)) return exact
    const pathStems = stemTokens(extracted.pathTemplate)
    const fromPath = categoryForStems(pathStems)
    if ((fromPath.matched || knownCategories.has(fromPath.category)) && knownCategories.has(fromPath.category)) return fromPath.category
    if (pathStems.length > 0) {
      const pathStemSet = new Set(pathStems)
      let best: { category: string; overlap: number } | null = null
      for (const [knownPath, cat] of routeCategoryByPath) {
        if (!knownCategories.has(cat) || cat === CONSOLIDATED_METADATA_CATEGORY) continue
        let overlap = 0
        for (const st of stemTokens(knownPath)) if (pathStemSet.has(st)) overlap += 1
        if (overlap > 0 && (best === null || overlap > best.overlap)) best = { category: cat, overlap }
      }
      if (best !== null) return best.category
    }
  }
  if (typeof h.file === 'string' && h.file.trim().length > 0) {
    const fromFile = categoryForStems(stemTokens(`/${h.file.trim()}`))
    if ((fromFile.matched || knownCategories.has(fromFile.category)) && knownCategories.has(fromFile.category)) return fromFile.category
  }
  const sink = typeof h.sinkKind === 'string' ? h.sinkKind.trim().toLowerCase() : ''
  const sinkCat = SINK_CATEGORY_FALLBACK[sink]
  if (sinkCat && knownCategories.has(sinkCat)) return sinkCat
  return null
}

/** Score-ranked selection; `pinned` (dedicated high-signal origin cards, pre-bounded) always survive and are never coverage victims. */
function selectAssetsWithOriginCoverage(pool: readonly CrownJewelAsset[], maxAssets: number, pinned: ReadonlySet<string> = new Set()): CrownJewelAsset[] {
  const pins = pool.filter(a => pinned.has(a.assetId)).slice(0, maxAssets)
  const selected = [...pins, ...pool.filter(a => !pinned.has(a.assetId)).slice(0, maxAssets - pins.length)].sort((a, b) => b.score - a.score || (a.assetId < b.assetId ? -1 : 1))
  if (selected.length <= 1 || pool.length <= maxAssets) return selected
  const distinctHttpOrigins: string[] = []
  const seenOrigins = new Set<string>()
  for (const asset of pool) {
    for (const origin of asset.origins) {
      if (isHttpOrigin(origin) && !seenOrigins.has(origin)) {
        seenOrigins.add(origin)
        distinctHttpOrigins.push(origin)
      }
    }
  }
  const covered = new Set<string>()
  for (const asset of selected) {
    for (const origin of asset.origins) if (isHttpOrigin(origin)) covered.add(origin)
  }
  const countHttpOriginCoverage = (items: readonly CrownJewelAsset[]): Map<string, number> => {
    const counts = new Map<string, number>()
    for (const asset of items) {
      for (const origin of asset.origins) if (isHttpOrigin(origin)) counts.set(origin, (counts.get(origin) ?? 0) + 1)
    }
    return counts
  }
  for (const missingOrigin of distinctHttpOrigins) {
    if (covered.has(missingOrigin)) continue
    const selectedIds = new Set(selected.map(a => a.assetId))
    const candidate = pool.find(a => !selectedIds.has(a.assetId) && a.origins.includes(missingOrigin))
    if (!candidate) continue
    const counts = countHttpOriginCoverage(selected)
    const isRedundant = (asset: CrownJewelAsset): boolean => {
      const httpOrigins = asset.origins.filter(isHttpOrigin)
      return httpOrigins.length === 0 || httpOrigins.every(o => (counts.get(o) ?? 0) >= 2)
    }
    let victimIdx = -1
    for (let i = selected.length - 1; i >= 1; i -= 1) {
      const item = selected[i]!
      if (isRedundant(item) && !pinned.has(item.assetId) && (item.codeAuditHypotheses?.length ?? 0) === 0 && item.category === CONSOLIDATED_METADATA_CATEGORY) {
        victimIdx = i; break
      }
    }
    if (victimIdx < 0) {
      for (let i = selected.length - 1; i >= 1; i -= 1) {
        const item = selected[i]!
        if (isRedundant(item) && !pinned.has(item.assetId) && (item.codeAuditHypotheses?.length ?? 0) === 0) {
          victimIdx = i; break
        }
      }
    }
    if (victimIdx < 0 && (candidate.codeAuditHypotheses?.length ?? 0) > 0) {
      for (let i = selected.length - 1; i >= 1; i -= 1) {
        if (isRedundant(selected[i]!) && !pinned.has(selected[i]!.assetId)) { victimIdx = i; break }
      }
    }
    if (victimIdx >= 1) {
      selected[victimIdx] = candidate
      for (const origin of candidate.origins) if (isHttpOrigin(origin)) covered.add(origin)
    }
  }
  return selected.sort((a, b) => b.score - a.score || (a.assetId < b.assetId ? -1 : 1))
}

function distributeUnmappedHypotheses(
  selected: CrownJewelAsset[],
  unmappedHypotheses: readonly CodeAuditHypothesis[],
): CrownJewelAsset[] {
  if (unmappedHypotheses.length === 0 || selected.length === 0) return selected
  const assetRouteStems = selected.map(asset => {
    const stems = new Set<string>()
    for (const r of asset.routes) for (const st of stemTokens(r.pathTemplate)) stems.add(st)
    return stems
  })
  const buckets = selected.map(asset => [...(asset.codeAuditHypotheses ?? [])])
  for (const hyp of unmappedHypotheses) {
    const hypOrigin = typeof hyp.origin === 'string' ? hyp.origin.trim().toLowerCase() : ''
    const extracted = extractHypothesisRoute(hyp)
    const hypPathStems = extracted.pathTemplate ? stemTokens(extracted.pathTemplate) : []
    const explicitCat = normalizeCategoryKey(hyp.assetKey ?? hyp.category)
    const fileStems = typeof hyp.file === 'string' && hyp.file.trim().length > 0
      ? new Set(stemTokens(`/${hyp.file.trim()}`))
      : null
    let bestIdx = 0
    let bestMatch = -1
    for (let i = 0; i < selected.length; i += 1) {
      const asset = selected[i]!
      let match = 0
      if (hypOrigin && asset.origins.includes(hypOrigin)) match += 50
      if (extracted.pathTemplate) {
        if (asset.routes.some(r => normalizePathTemplate(r.pathTemplate) === extracted.pathTemplate)) match += 120
        else if (hypPathStems.length > 0) {
          let shared = 0
          for (const st of hypPathStems) if (assetRouteStems[i]!.has(st)) shared += 1
          match += Math.min(60, shared * 20)
        }
      }
      if (explicitCat && (asset.category === explicitCat || asset.category.includes(explicitCat))) match += 80
      if (fileStems) {
        if (asset.origins.some(o => o.startsWith('service:') && fileStems.has(o.slice('service:'.length)))) match += 35
        for (const st of fileStems) if (assetRouteStems[i]!.has(st)) { match += 20; break }
      }
      if (match > bestMatch) { bestMatch = match; bestIdx = i }
    }
    // No affinity at all: the least-loaded card, never a default pile-up on the top card's turn budget.
    if (bestMatch <= 0) bestIdx = buckets.reduce((lo, b, i) => (b.length < buckets[lo]!.length ? i : lo), 0)
    if (!buckets[bestIdx]!.some(existing => existing.id === hyp.id)) buckets[bestIdx]!.push(hyp)
  }
  return selected.map((asset, i) => {
    const merged = buckets[i]!
    if (merged.length === (asset.codeAuditHypotheses?.length ?? 0)) return asset
    merged.sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0) || (a.id < b.id ? -1 : 1))
    return { ...asset, codeAuditHypotheses: merged }
  })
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
      pathTemplate: canonicalOperationTemplate(route.pathTemplate),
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
  for (const hyp of input.codeAuditHypotheses ?? []) {
    const extracted = extractHypothesisRoute(hyp)
    const origin = typeof hyp.origin === 'string' && hyp.origin.trim().length > 0 ? hyp.origin.trim().toLowerCase() : ''
    if (!extracted.pathTemplate || !origin) continue
    const method = extracted.method ?? 'GET'
    const candidate: GridRoute = {
      routeKey: routeKeyOf(origin, method, extracted.pathTemplate),
      origin, method, pathTemplate: extracted.pathTemplate,
      authSchemes: typeof hyp.authCheck === 'string' && hyp.authCheck.trim().length > 0 && hyp.authCheck.trim().toLowerCase() !== 'none' ? [hyp.authCheck.trim()] : [],
      isMutation: MUTATING_METHODS.has(method),
      isAuthInfra: false, authoritative: isHttpOrigin(origin),
    }
    candidate.isAuthInfra = isAuthInfraRoute(candidate)
    add(candidate)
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

const MISC_CATEGORY = 'domain_misc'

/** Stemless/unmatched routes (`domain_misc`) split per HTTP origin (`domain_misc_<hostSlug>`) when multi-origin; deterministic. */
function miscCategoryByOrigin(routes: readonly GridRoute[], categories: readonly string[]): Map<string, string> | null {
  const origins = [...new Set(routes.filter((route, i) => categories[i] === MISC_CATEGORY && isHttpOrigin(route.origin)).map(route => route.origin))].sort()
  if (origins.length <= 1) return null
  const out = new Map<string, string>()
  const used = new Set<string>()
  for (const origin of origins) {
    const stem = `${MISC_CATEGORY}_${originSlug(origin)}`
    let category = stem
    for (let n = 2; used.has(category); n += 1) category = `${stem}_${n}`
    used.add(category)
    out.set(origin, category)
  }
  return out
}

/**
 * Unmapped high-signal leads bound to an HTTP origin get a `domain_misc_<hostSlug>` card (reusing that origin's misc card) instead
 * of riding card #0. Mutates `unmapped` (removes bucketed leads) and both maps; returns `category -> origin` for the buckets fed.
 */
function bucketUnmappedHighSignalByOrigin(
  unmapped: CodeAuditHypothesis[], routesByCategory: Map<string, GridRoute[]>, hypothesesByCategory: Map<string, CodeAuditHypothesis[]>, miscByOrigin: ReadonlyMap<string, string> | null,
): Map<string, string> {
  const out = new Map<string, string>(), byOrigin = new Map<string, string>()
  for (const [o, cat] of miscByOrigin ?? []) byOrigin.set(canonicalOrigin(o), cat)
  for (const h of [...unmapped]) {
    const raw = typeof h.origin === 'string' ? h.origin.trim() : ''
    if (!isHttpOrigin(raw) || !isHighSignalHypothesis(h)) continue
    const origin = canonicalOrigin(raw); let cat = byOrigin.get(origin)
    if (cat === undefined) {
      cat = `${MISC_CATEGORY}_${originSlug(origin)}`
      for (let n = 2; routesByCategory.has(cat); n += 1) cat = `${MISC_CATEGORY}_${originSlug(origin)}_${n}`
      routesByCategory.set(cat, [])
      byOrigin.set(origin, cat)
    }
    hypothesesByCategory.set(cat, [...(hypothesesByCategory.get(cat) ?? []), h])
    out.set(cat, origin)
    unmapped.splice(unmapped.indexOf(h), 1)
  }
  return out
}

/** Selected wave (carrying every omitted asset's hypotheses) + score-ordered omitted assets; the next wave starts at `nextCursor`. */
export interface AssetTriageResult {
  readonly assets: CrownJewelAsset[]; readonly totalAssets: number; readonly carriedHypotheses: number; readonly nextCursor: number | null
  readonly omittedAssets: ReadonlyArray<{ readonly assetId: string; readonly category: string; readonly routeCount: number; readonly hypothesisCount: number; readonly score: number }>
  readonly omittedAssetCards: readonly CrownJewelAsset[] // full score-ordered omitted cards: the Option-7 AssetFrontier accounts (KOVO_FRONTIER_V2: drains) the tail
}
/**
 * Cluster the merged route table into Crown-Jewel Assets with typed falsifiable invariants.
 * Deterministic: category priority, stable route keys, lexicographic asset ids, score ranking.
 */
export function triageCrownJewelAssetsDetailed(input: AssetTriageInput): AssetTriageResult {
  if (!Array.isArray(input.principals)) throw new TypeError('triageCrownJewelAssets requires a principals array.')
  const routes = mergeRoutes(input)
  const report = input.authXRay ?? null
  const asymmetries = report?.asymmetries ?? []
  const secretEdges = (report?.secretEdges ?? []).filter(edge => edge.crossService)

  const hypothesisPathCategory = new Map<string, string | null>()
  for (const hyp of input.codeAuditHypotheses ?? []) {
    const extracted = extractHypothesisRoute(hyp)
    if (!extracted.pathTemplate) continue
    const explicit = normalizeCategoryKey(hyp.assetKey ?? hyp.category)
    const prior = hypothesisPathCategory.get(extracted.pathTemplate)
    if (prior === undefined || (prior === null && explicit !== null)) {
      hypothesisPathCategory.set(extracted.pathTemplate, explicit)
    }
  }

  const routesByCategory = new Map<string, GridRoute[]>()
  const routeCategoryByPath = new Map<string, string>()
  const baseCategories = routes.map(route => {
    const norm = canonicalOperationTemplate(route.pathTemplate)
    const stems = stemTokens(route.pathTemplate)
    const base = categoryForStems(stems)
    const hypTargeted = hypothesisPathCategory.has(norm)
    const hypExplicitCat = hypothesisPathCategory.get(norm) ?? null
    return hypTargeted
      ? (!base.matched && hypExplicitCat && HIGH_VALUE_CATEGORIES.has(hypExplicitCat) ? hypExplicitCat : base.category)
      : isConsolidatedMetadataRoute(route, stems, base)
        ? CONSOLIDATED_METADATA_CATEGORY
        : base.category
  })
  const miscByOrigin = miscCategoryByOrigin(routes, baseCategories)
  routes.forEach((route, i) => {
    const base = baseCategories[i]!
    const category = base === MISC_CATEGORY ? (miscByOrigin?.get(route.origin) ?? base) : base
    const norm = canonicalOperationTemplate(route.pathTemplate)
    routesByCategory.set(category, [...(routesByCategory.get(category) ?? []), route])
    if (!routeCategoryByPath.has(norm)) routeCategoryByPath.set(norm, category)
  })

  const knownCategories = new Set(routesByCategory.keys())
  const hypothesesByCategory = new Map<string, CodeAuditHypothesis[]>()
  const unmappedHypotheses: CodeAuditHypothesis[] = []
  for (const hyp of input.codeAuditHypotheses ?? []) {
    const cat = hypothesisCategory(hyp, routeCategoryByPath, knownCategories)
    if (cat && knownCategories.has(cat)) {
      hypothesesByCategory.set(cat, [...(hypothesesByCategory.get(cat) ?? []), hyp])
    } else {
      unmappedHypotheses.push(hyp)
    }
  }
  const maxAssets = typeof input.maxAssets === 'number' && Number.isFinite(input.maxAssets)
    ? Math.max(1, Math.floor(input.maxAssets))
    : DEFAULT_MAX_ASSETS
  const originBuckets = bucketUnmappedHighSignalByOrigin(unmappedHypotheses, routesByCategory, hypothesesByCategory, miscByOrigin)
  const dedicatedOrigins = splitHighSignalOrigins(routesByCategory, hypothesesByCategory, dedicatedOriginCap(maxAssets),
    normalizeEdgeProtectedOrigins(input.edgeProtectedOrigins), countNextActionsByOrigin(input.runtimeServerActions))

  const assets: CrownJewelAsset[] = []
  const telemetryAssetIds = new Set<string>()
  for (const [category, rawCategoryRoutes] of [...routesByCategory.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const assetId = `asset_${category}`
    const dedicatedOrigin = dedicatedOrigins.get(category)?.origin ?? originBuckets.get(category)
    // Dedicated origin cards keep their parent category's semantics (invariants, high-value class, secret-flow tokens).
    const semanticCategory = dedicatedOrigins.get(category)?.parent ?? category
    const categoryRoutes = [...rawCategoryRoutes].sort((a, b) => routePriorityRank(a) - routePriorityRank(b) || (a.routeKey < b.routeKey ? -1 : a.routeKey > b.routeKey ? 1 : 0))
    const matchedHypotheses = [...(hypothesesByCategory.get(category) ?? [])].sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0) || (a.id < b.id ? -1 : 1))
    const asymmetryCount = asymmetries.filter(finding => {
      if (isReadOnlyMetadataAsymmetry(finding)) return false
      const normPath = normalizePathTemplate(finding.path)
      const fStems = stemTokens(finding.path)
      const fBase = categoryForStems(fStems)
      const mapped = routeCategoryByPath.get(normPath) ?? (
        !hypothesisPathCategory.has(normPath)
        && !fBase.matched
        && finding.methodFamily !== 'write'
        && !MUTATING_METHODS.has(finding.method)
        && fStems.length > 0
        && !fStems.every(stem => TELEMETRY_STEMS.has(stem))
        && (fStems.every(stem => CONSOLIDATED_METADATA_STEMS.has(stem) || TELEMETRY_STEMS.has(stem))
          || (fBase.category.startsWith('domain_') && CONSOLIDATED_METADATA_STEMS.has(fBase.category.slice('domain_'.length))))
          ? CONSOLIDATED_METADATA_CATEGORY
          : fBase.category
      )
      return mapped === category
    }).length
    const crossFlows: CrossServiceSecretFlow[] = []
    for (const edge of secretEdges) {
      const tokenSet = new Set(CATEGORY_TOKENS.find(([name]) => name === semanticCategory)?.[1] ?? [])
      const stems = stemTokens(`/${edge.identifier.replaceAll('-', '/')}`)
      if (stems.some(stem => tokenSet.has(stem))) {
        crossFlows.push({ identifier: edge.identifier, kind: edge.kind, services: [...edge.services] })
      }
    }
    const origins = [...new Set([...categoryRoutes.map(route => route.origin), ...(dedicatedOrigin ? [dedicatedOrigin] : [])])].sort()
    const mutationCount = categoryRoutes.filter(route => route.isMutation).length
    const authInfraCount = categoryRoutes.filter(route => route.isAuthInfra && !isTelemetryOnlyRoute(route)).length
    const explicitMutationCount = categoryRoutes.filter(route => MUTATING_METHODS.has(route.method)).length
    const hasHypotheses = matchedHypotheses.length > 0
    const isTelemetryOnly = !hasHypotheses && crossFlows.length === 0 && (
      (isTelemetryCategory(semanticCategory) && explicitMutationCount === 0)
      || (asymmetryCount === 0 && mutationCount === 0 && categoryRoutes.length > 0 && categoryRoutes.every(isTelemetryOnlyRoute))
    )
    if (isTelemetryOnly) telemetryAssetIds.add(assetId)
    const hasWriteOrCrossEdge = mutationCount > 0 || explicitMutationCount > 0 || crossFlows.length > 0
    const isConsolidatedMetadataCluster = semanticCategory === CONSOLIDATED_METADATA_CATEGORY && !hasHypotheses && !hasWriteOrCrossEdge
    const isReadOnlyMetadataCluster = !hasHypotheses && !hasWriteOrCrossEdge && (
      isConsolidatedMetadataCluster || (categoryRoutes.length > 0 && categoryRoutes.every(isReadOnlyPublicMetadataRoute))
    )
    const hasHighValueSurface = HIGH_VALUE_CATEGORIES.has(semanticCategory) || mutationCount > 0 || authInfraCount > 0 || crossFlows.length > 0
    const maxHypPriority = matchedHypotheses.reduce((acc, h) => Math.max(acc, typeof h.priority === 'number' && Number.isFinite(h.priority) ? Math.min(100, Math.max(0, h.priority)) : 80), 0)
    // Lead STRENGTH (confirmed SCA / high sibling-diff / signed-URL / XFF / header-presence) outweighs raw lead volume.
    const highSignalCount = matchedHypotheses.filter(isHighSignalHypothesis).length
    const hypothesisBoost = hasHypotheses ? 10_000 + highSignalCount * 5_000 + matchedHypotheses.length * 250 + maxHypPriority * 10 : 0
    const score = isTelemetryOnly
      ? 1
      : isReadOnlyMetadataCluster
        ? 20 + Math.min(20, categoryRoutes.length)
        : hypothesisBoost
          + (hasWriteOrCrossEdge ? 2000 : 0)
          + (asymmetryCount > 0 ? (hasWriteOrCrossEdge ? 1000 : 500) : 0)
          + (hasHighValueSurface ? 100 : 10)
          + asymmetryCount * 25
          + crossFlows.length * 15
          + mutationCount * 8
          + authInfraCount * 6
          + categoryRoutes.length
    const title = dedicatedOrigin ? `${category} crown-jewel asset dedicated to high-signal origin ${dedicatedOrigin}` : `${category} crown-jewel asset across ${origins.length} origin${origins.length === 1 ? '' : 's'}`
    assets.push({
      assetId, category, title, origins, routes: categoryRoutes, principals: [...input.principals],
      invariants: deriveInvariants(assetId, semanticCategory, categoryRoutes, input.principals, crossFlows, asymmetryCount),
      crossServiceSecretFlows: crossFlows, ...(hasHypotheses ? { codeAuditHypotheses: matchedHypotheses } : {}), asymmetryCount, score,
    })
  }

  const sorted = assets.sort((a, b) => b.score - a.score || (a.assetId < b.assetId ? -1 : 1))
  const nonTelemetry = sorted.filter(asset => !telemetryAssetIds.has(asset.assetId))
  const pool = nonTelemetry.length > 0 ? nonTelemetry : sorted.slice(0, 1)
  // Dedicated high-signal origin cards (split, unmapped-origin bucket, or single-origin card with a high-signal lead) are pinned.
  const isDedicated = (a: CrownJewelAsset): boolean => dedicatedOrigins.has(a.category) || originBuckets.has(a.category) || (a.origins.filter(isHttpOrigin).length === 1 && (a.codeAuditHypotheses ?? []).some(isHighSignalHypothesis))
  const pinned = new Set(pool.filter(isDedicated).slice(0, dedicatedOriginCap(maxAssets)).map(a => a.assetId))
  const selected = selectAssetsWithOriginCoverage(pool, maxAssets, pinned)
  const selectedIds = new Set(selected.map(a => a.assetId)), omitted = pool.filter(a => !selectedIds.has(a.assetId)), carried = omitted.flatMap(a => a.codeAuditHypotheses ?? [])
  const withReport = (assets: CrownJewelAsset[]): AssetTriageResult => ({ assets, totalAssets: pool.length, carriedHypotheses: carried.length, nextCursor: omitted.length > 0 ? selected.length : null, omittedAssetCards: omitted,
    omittedAssets: omitted.map(a => ({ assetId: a.assetId, category: a.category, routeCount: a.routes.length, hypothesisCount: a.codeAuditHypotheses?.length ?? 0, score: a.score })) })
  if (input.leadMarketFallback === true && (input.codeAuditHypotheses?.length ?? 0) === 0 && selected.length > 0) {
    const fallbackLeads = buildUnmappedEndpointSweepLeads(routes, input.principals, maxAssets * 4)
    const fallbackHyps: CodeAuditHypothesis[] = fallbackLeads.map((l, i) => ({
      id: `bb_sweep_${i + 1}`, ...(l.origin ? { origin: l.origin } : {}), ...(l.method ? { method: l.method } : {}),
      ...(l.pathTemplate ? { pathTemplate: l.pathTemplate } : {}), category: l.vulnClass, priority: 60, summary: l.summary ?? l.operationKey ?? 'fallback sweep',
    }))
    return withReport(distributeUnmappedHypotheses(selected, fallbackHyps))
  }
  return withReport(distributeUnmappedHypotheses(selected, [...unmappedHypotheses, ...carried]))
}
