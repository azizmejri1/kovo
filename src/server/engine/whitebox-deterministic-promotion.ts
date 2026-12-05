/**
 * Deterministic white-box dossier promotion (shared dossier types live in `whitebox-dossiers.ts`).
 *
 * Turns static leads into code-guided dossiers without an LLM. Sources: high-severity sibling-guard anomalies,
 * confirmed SCA config matches, v10 data-access obligations (route-bound when the static matrix knows the handler),
 * and v10 P3 sibling RBAC divergence leads (`intra_tenant_rbac_bfla`, carrying their explicit role-restriction premise).
 */
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from './broker-policy.ts'
import { discriminatingOrigin } from './multirepo-layout.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { obligationRouteFields } from './obligation-route-binding.ts'
import { applyBasePath, applyBasePathToRouteToken, normalizeBasePath } from './probing-helpers.ts'
import type {
  AppAuditUnit, CodeGuidedAuthState, CodeGuidedHypothesis, GuardAnomalySummary, ObligationLeadSummary, ScaLeadSummary, StaticRouteSummary, VerificationHint,
} from './whitebox-dossiers.ts'
import { normWorkspaceRel as normRel } from './whitebox-shard-paths.ts'

/** Static `trust proxy` / `x-forwarded-for`-keyed limiter anomaly (`sibling-guard-diff.ts`), confirmed only by `verify_corroborated`. */
const XFF_RATE_LIMIT_ANOMALY_KIND = 'trust_proxy_rate_limit_bypass'

/** Control-vs-variant plan for an XFF rate-limit lead: baseline, spoofed `X-Forwarded-For`, post-spoof control (no payloads). */
function xffRateLimitVerificationHint(method: string, pathTemplate: string): VerificationHint {
  return {
    requiredHeaders: ['X-Forwarded-For'],
    controlVsVariant: `Run the rate-limit keying differential on ${method} ${pathTemplate} with ONE principal and identical method, path, body and non-XFF `
      + 'headers within 60s: 3 baseline requests without X-Forwarded-For, then 2 with one fresh benign X-Forwarded-For value, then 1 post-spoof '
      + 'control without it; then call verify_corroborated kind=xff_ratelimit_bypass.',
    inspectSignal: 'Compare RateLimit / RateLimit-Remaining / X-RateLimit-Remaining / Retry-After headers and 429 vs 2xx: the budget resets or the 429 clears only when X-Forwarded-For changes.',
  }
}

/** Sibling-diff anomaly kinds always promoted deterministically (even at medium severity / no LLM corroboration). */
const ALWAYS_PROMOTE_ANOMALY_KINDS: ReadonlySet<string> = new Set([
  'missing_auth_vs_siblings', 'missing_gateway_vs_siblings', 'unbounded_upload', 'public_cms_self_registration', 'missing_webhook_signature', XFF_RATE_LIMIT_ANOMALY_KIND,
])

const OBLIGATION_PRIORITY: Readonly<Record<ObligationLeadSummary['severity'], number>> = { high: 94, medium: 88, low: 80 }

const HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])

/** Shared parser for `METHOD /path` or `METHOD https://origin/path` tokens (used by auditor & planner). */
export function parseRouteToken(rawRoute: string): { method?: string; pathTemplate?: string; origin?: string } {
  let method: string | undefined, pathTemplate: string | undefined, origin: string | undefined
  for (const part of rawRoute.trim().split(' ').map(s => s.trim()).filter(Boolean)) {
    const upper = part.toUpperCase()
    if (!method && HTTP_METHODS.has(upper)) { method = upper; continue }
    if (part.startsWith('/')) { pathTemplate = normalizePathTemplate(part); break }
    if (part.startsWith('http://') || part.startsWith('https://')) {
      try { const u = new URL(part); origin = u.origin.toLowerCase(); pathTemplate = normalizePathTemplate(u.pathname); break } catch { /* ignore */ }
    }
  }
  return { ...(method ? { method } : {}), ...(pathTemplate ? { pathTemplate } : {}), ...(origin ? { origin } : {}) }
}


export const normalizeOrigins = (origins: readonly string[]): string[] => [...new Set(origins.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))]


export function belongsToApp(itemAppId: string | undefined, itemFile: string, unit: AppAuditUnit, otherRoots: readonly string[]): boolean {
  if (itemAppId && itemAppId.trim().toLowerCase() === unit.appId.toLowerCase()) return true
  const clean = normRel(itemFile)
  if (!clean) return false
  if (!unit.relRoot) return !otherRoots.some(r => r.length > 0 && (clean === r || clean.startsWith(`${r}/`)))
  return clean === unit.relRoot || clean.startsWith(`${unit.relRoot}/`)
}


function inferAnomalyAuthState(anomaly: GuardAnomalySummary): CodeGuidedAuthState {
  if (anomaly.authState) return anomaly.authState
  const text = `${anomaly.kind} ${anomaly.missingGuards.join(' ')}`.toLowerCase()
  if (text.includes('admin') || text.includes('role') || text.includes('privilege')) return 'admin'
  if (text.includes('tenant') || text.includes('owner') || text.includes('org') || text.includes('workspace')) return 'cross_tenant'
  return text.includes('auth') || text.includes('session') || text.includes('login') || text.includes('jwt') ? 'anon' : 'user'
}

/** Deterministically promote `sibling_diff` / `confirmed_config_match` SCA leads, plus v10 obligations (route-bound when the static matrix knows the handler). */
export function promoteDeterministicHypotheses(input: {
  readonly units: readonly AppAuditUnit[]; readonly guardAnomalies?: readonly GuardAnomalySummary[]
  readonly scaLeads?: readonly ScaLeadSummary[]; readonly obligations?: readonly ObligationLeadSummary[]; readonly allowedOrigins: readonly string[]
  readonly staticRoutes?: readonly StaticRouteSummary[]
  /** v10 P3 sibling RBAC divergence leads (`discovery/audit/policy-model-extractor.ts`); promotes `high` confidence and `medium` `privileged_sibling_divergence` leads with an explicit `sibling_handler_premise`. */
  readonly policyLeads?: readonly MissingRoleGuardLead[]
}): CodeGuidedHypothesis[] {
  const normOrigins = normalizeOrigins(input.allowedOrigins), unitRoots = input.units.map(u => u.relRoot)
  const unitFor = (appId: string | undefined, file: string) => input.units.find(u => belongsToApp(appId, file, u, unitRoots))
  const out: CodeGuidedHypothesis[] = []
  for (const a of input.guardAnomalies ?? []) {
    if (a.severity !== 'high' && a.confidence !== 'high' && !ALWAYS_PROMOTE_ANOMALY_KINDS.has(a.kind)) continue
    const unit = unitFor(a.appId, a.file), origin = discriminatingOrigin(unit?.origins, normOrigins), bp = normalizeBasePath(unit?.basePaths?.[0])
    const method = a.method.trim().toUpperCase() || 'POST', pathTemplate = bp ? applyBasePath(bp, normalizePathTemplate(a.path)) : normalizePathTemplate(a.path)
    // kovo-cap: render:peer-routes-in-hint-text
    const authState = inferAnomalyAuthState(a), missing = a.missingGuards.join(', ') || 'sibling_guard', peers = a.peerRoutes?.slice(0, 3).map(r => (bp ? applyBasePathToRouteToken(bp, r) : r)).join(', ')
    const isHeaderOnly = a.kind === 'missing_gateway_vs_siblings' || a.authStrength === 'header_presence_only'
    const verificationHint: VerificationHint = a.verificationHint ?? (a.kind === XFF_RATE_LIMIT_ANOMALY_KIND ? xffRateLimitVerificationHint(method, pathTemplate) : {
      controlVsVariant: isHeaderOnly
        ? `Run anon differential on ${method} ${pathTemplate}: control with no Authorization header (401/403) vs variant with header Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL} (200).`
        : `Compare denied baseline on sibling guarded route${peers ? ` (${peers})` : ''} against ${method} ${pathTemplate} missing guard(s) [${missing}] using ${authState} context.`,
      inspectSignal: 'Check HTTP 2xx vs 401/403 status and protected response body or persisted state change.',
    })
    const summary = (a.summary?.trim() || `${a.kind}: ${method} ${pathTemplate} omits sibling guard(s) ${missing}`).slice(0, 200)
    const detail = [summary, unit ? `[app ${unit.appId}${origin ? ` -> ${origin}` : ''}${bp ? ` basePath=${bp}` : ''}]` : '', `missingGuards=${missing}`, peers ? `peers=${peers}` : '', verificationHint.controlVsVariant ?? ''].filter(Boolean).join(' — ').slice(0, 600)
    out.push({
      id: `wb_det_diff_${out.length + 1}`, ...(unit ? { appId: unit.appId } : a.appId ? { appId: a.appId } : {}), ...(bp ? { basePath: bp } : {}), ...(origin ? { origin } : {}),
      method, pathTemplate, routeOrAction: `${method} ${pathTemplate}`, file: normRel(a.file), anomalyKind: a.kind, ...(a.authStrength ? { authStrength: a.authStrength } : {}),
      // kovo-cap: render:dossier-related-files-list
      ...(typeof a.line === 'number' && a.line > 0 ? { line: Math.floor(a.line) } : {}), ...(a.relatedFiles?.length ? { relatedFiles: a.relatedFiles.map(normRel).filter(Boolean).slice(0, 8) } : {}),
      authCheck: `missing:${missing}`, assetKey: 'identity_access', category: 'identity_access', priority: a.severity === 'high' ? 96 : 90, evidenceSource: 'sibling_diff', ...(a.severity === 'high' ? { leadSignal: 'high_sibling_diff' as const } : {}), authState, verificationHint, summary, detail,
    })
  }
  for (const s of input.scaLeads ?? []) {
    if (s.matchKind !== 'confirmed_config_match') continue
    const unit = unitFor(s.appId, s.file), bp = normalizeBasePath(s.basePath ?? unit?.basePaths?.[0]), route0 = s.routes?.find(r => !/\{[^}]*\}/.test(r)) ?? s.routes?.[0], parsedRoute = route0 ? parseRouteToken(route0) : {}
    const pathTemplate = parsedRoute.pathTemplate ? (bp ? applyBasePath(bp, parsedRoute.pathTemplate) : parsedRoute.pathTemplate) : undefined, origin = parsedRoute.origin ?? discriminatingOrigin(unit?.origins, normOrigins)
    const routeOrAction = pathTemplate ? `${parsedRoute.method ?? 'GET'} ${pathTemplate}` : (route0 ? (bp ? applyBasePathToRouteToken(bp, route0) : route0) : undefined)
    const baseHint: VerificationHint = s.verificationHint ?? {
      controlVsVariant: `Verify configured ${s.packageName}${s.version ? `@${s.version}` : ''} behavior at ${normRel(s.file)} with a benign control request vs protocol/header variant.`,
      inspectSignal: 'Inspect status divergence, security headers, or unexpected access under the matched configuration.',
    }
    const verificationHint: VerificationHint = bp && baseHint.selfRegisterEndpoint ? { ...baseHint, selfRegisterEndpoint: applyBasePathToRouteToken(bp, baseHint.selfRegisterEndpoint) } : baseHint
    const summary = (s.summary.trim() || `${s.packageName}${s.advisoryId ? ` (${s.advisoryId})` : ''} confirmed config match`).slice(0, 200)
    const detail = [
      summary, unit ? `[app ${unit.appId}${origin ? ` -> ${origin}` : ''}${bp ? ` basePath=${bp}` : ''}]` : '',
      `package=${s.packageName}${s.version ? `@${s.version}` : ''}`, s.advisoryId ? `advisory=${s.advisoryId}` : '',
      verificationHint.controlVsVariant ?? '',
    ].filter(Boolean).join(' — ').slice(0, 600)
    out.push({
      id: `wb_det_sca_${out.length + 1}`, ...(unit ? { appId: unit.appId } : s.appId ? { appId: s.appId } : {}), ...(bp ? { basePath: bp } : {}), ...(origin ? { origin } : {}),
      ...(parsedRoute.method ? { method: parsedRoute.method } : {}), ...(pathTemplate ? { pathTemplate } : {}), ...(routeOrAction ? { routeOrAction } : {}),
      // kovo-cap: render:dossier-related-files-list
      file: normRel(s.file), ...(typeof s.line === 'number' && s.line > 0 ? { line: Math.floor(s.line) } : {}), ...(s.relatedFiles?.length ? { relatedFiles: s.relatedFiles.map(normRel).filter(Boolean).slice(0, 8) } : {}),
      assetKey: 'identity_access', category: 'identity_access', priority: s.severity === 'critical' ? 98 : s.severity === 'high' ? 94 : 88,
      evidenceSource: 'sca_config', leadSignal: 'confirmed_config_match', ...(s.authState ? { authState: s.authState } : {}),
      verificationHint, summary, detail,
      packageName: s.packageName, ...(s.advisoryId ? { advisoryId: s.advisoryId } : {}),
    })
  }
  for (const o of input.obligations ?? []) {
    const unit = unitFor(o.appId, o.file), origin = discriminatingOrigin(unit?.origins, normOrigins), missing = o.missingPredicates.join(', ') || o.secondaryFkFields.join(', ') || 'tenant scope'
    const { entry, bindingNote, bindingKind, actionId, ...bound } = obligationRouteFields(unit && !o.appId ? { ...o, appId: unit.appId } : o, unit ? (input.staticRoutes ?? []).filter(r => belongsToApp(r.appId, r.file, unit, unitRoots)) : input.staticRoutes ?? [])
    const fkVariant = `tenant A's own ${o.model} (control) vs tenant B's ${o.model} id${o.secondaryFkFields.length ? ` / ${o.secondaryFkFields.join(', ')}` : ''} under tenant A's session (variant).`
    const verificationHint: VerificationHint = {
      controlVsVariant: entry ? `Entrypoint pre-bound from the static route matrix (${bindingKind}): ${entry} reaches ${o.enclosingSymbol} (${normRel(o.file)}:${o.line}). Run a cross-tenant differential on it: ${fkVariant}`
        : `Map ${o.enclosingSymbol} (${normRel(o.file)}:${o.line}) to its live entrypoint, then run a cross-tenant differential: ${fkVariant}`,
      inspectSignal: `Variant returns or mutates tenant B's ${o.model} (2xx + foreign tenant data / persisted cross-tenant binding) where a ${missing} check should deny.`, ...(actionId ? { actionId } : {}),
    }
    out.push({
      id: `wb_det_dao_${out.length + 1}`, ...(unit ? { appId: unit.appId } : o.appId ? { appId: o.appId } : {}), ...(origin ? { origin } : {}), ...bound,
      file: normRel(o.file), line: o.line, sinkKind: 'db_query_or_orm', ownershipCheck: `missing:${missing}`, assetKey: 'tenant_isolation', category: 'tenant_isolation',
      priority: OBLIGATION_PRIORITY[o.severity], evidenceSource: 'data_access_obligation', anomalyKind: o.kind, authState: 'cross_tenant', verificationHint,
      summary: `${o.kind}: ${o.summary}`.slice(0, 200), detail: [o.summary, `[${o.language} ${o.model} in ${o.enclosingSymbol}]`, bindingNote ?? '', o.siblingScoped ?? '', verificationHint.controlVsVariant ?? ''].filter(Boolean).join(' — ').slice(0, 600),
    })
  }
  for (const l of input.policyLeads ?? []) {
    const promotableMedium = l.confidence === 'medium'
      && l.reason === 'privileged_sibling_divergence'
      && l.rolePremise?.kind === 'sibling_handler_premise'
    if (l.confidence !== 'high' && !promotableMedium) continue
    const unit = unitFor(undefined, l.file), origin = discriminatingOrigin(unit?.origins, normOrigins), bp = normalizeBasePath(unit?.basePaths?.[0])
    out.push({
      id: `wb_det_rbac_${out.length + 1}`, ...(unit ? { appId: unit.appId } : {}), ...(bp ? { basePath: bp } : {}), ...(origin ? { origin } : {}), ...rbacLeadFields(l, bp),
    })
  }
  return out
}

/** Dossier fields for one sibling RBAC divergence lead: same-tenant role differential (zero exploit payloads). */
function rbacLeadFields(l: MissingRoleGuardLead, bp: string | undefined): Omit<CodeGuidedHypothesis, 'id'> {
  const route = l.routeHint ? parseRouteToken(l.routeHint) : {}, roles = l.requiredRoles.join('|') || 'privileged'
  const pathTemplate = route.pathTemplate ? (bp ? applyBasePath(bp, route.pathTemplate) : route.pathTemplate) : undefined
  const actionId = l.nextActionId?.trim().toLowerCase() || undefined
  const routeOrAction = pathTemplate ? `${route.method ?? 'POST'} ${pathTemplate}${actionId ? `#next-action:${actionId}` : ''}` : undefined
  const target = routeOrAction ?? `${l.enclosingSymbol} (${normRel(l.file)}:${l.line}; map it to its live entrypoint first)`
  const verificationHint: VerificationHint = {
    controlVsVariant: `Intra-tenant role differential on ${target}: a ${roles} session of tenant A (control) vs a lower-role member session `
      + `of the SAME tenant A (variant). Sibling handlers on ${l.resource} (${l.guardedSiblings.join(', ')}) deny that member.`,
    inspectSignal: `Variant returns 2xx AND the privileged state change persists on read-back, where the ${roles} role premise should deny it.`,
    ...(actionId ? { actionId } : {}),
  }
  const summary = `intra_tenant_rbac_bfla: ${l.enclosingSymbol} on ${l.resource} enforces no ${roles} role guard while its siblings do`.slice(0, 200)
  return {
    ...(route.method ? { method: route.method } : {}), ...(pathTemplate ? { pathTemplate, routeOrAction } : {}),
    file: normRel(l.file), line: l.line, authCheck: `missing_role:${roles}`, assetKey: 'identity_access', category: 'identity_access', priority: 93,
    evidenceSource: 'sibling_diff', leadSignal: 'high_sibling_diff', anomalyKind: 'intra_tenant_rbac_bfla', authState: 'user', verificationHint,
    rolePremise: l.rolePremise,
    summary,
    detail: [summary, `[${l.language} ${l.reason}]`, l.rolePremise.evidenceSummary, verificationHint.controlVsVariant ?? ''].filter(Boolean).join(' — ').slice(0, 600),
  }
}
