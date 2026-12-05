/**
 * Deterministic sibling-route guard diff (WB-1). Compares every route in a {@link StaticRouteMatrix} against its
 * sibling cohorts (same router group, same source directory, same app path prefix such as `/v1/*`, and same
 * kind - e.g. every `"use server"` action in one app) and emits structured {@link SiblingGuardAnomaly} records:
 *
 *   - `missing_auth_vs_siblings`        privileged sink, no auth-family guard, while >=50% of siblings carry one;
 *   - `missing_gateway_vs_siblings`     authenticated but missing the gateway / service-token hop siblings use;
 *   - `missing_admin_vs_siblings`       authenticated but missing the authorization guard siblings use;
 *   - `weak_guard_vs_siblings`          header-presence-only guard while siblings run a validating guard;
 *   - `missing_rate_limit_vs_siblings`  unauthenticated email / billing / upload / credential route without the
 *                                       rate limiter siblings use;
 *   - `trust_proxy_rate_limit_bypass`   `trust proxy: true` alongside IP-keyed rate limiting, or a limiter keyed directly on
 *                                       the caller-controlled `x-forwarded-for` header;
 *   - `unbounded_upload`                upload middleware without limits / signed upload URL without a size range;
 *   - `missing_webhook_signature`       webhook handler with side effects and no signature verification;
 *   - `public_cms_self_registration`    auth-enabled CMS collection with public `create` access;
 *   - `unscoped_query_vs_siblings`      ({@link diffOrmQueryScoping}) ORM site on model M with no tenant predicate while
 *                                       its sibling sites on M constrain by `teamId` / `organizationId` / `workspaceId`.
 *
 * Precision first: public infra paths (`/health`, `/robots.txt`, `/sitemap.xml`, static assets, `.well-known`) and
 * routes without a privileged sink are never flagged; cohorts need >= {@link MIN_SIBLINGS} comparable siblings.
 * Pure function over structured records; no I/O; no prose parsing.
 */
import type { OrmAccessSite, OrmScopingFinding } from '../discovery/audit/data-access-obligations.ts'
import type { GuardRole, StaticConfigSignal, StaticRouteEntry, StaticSinkHit, StaticSinkTag } from './static-route-matrix.ts'

export type SiblingGuardAnomalyType =
  | 'missing_auth_vs_siblings' | 'missing_gateway_vs_siblings' | 'missing_admin_vs_siblings' | 'weak_guard_vs_siblings'
  | 'missing_rate_limit_vs_siblings' | 'trust_proxy_rate_limit_bypass' | 'unbounded_upload' | 'missing_webhook_signature'
  | 'public_cms_self_registration'

/** Persona / credential state a verifier should use to reproduce the anomaly (benign control vs variant probe). */
export type SuggestedAuthState = 'anonymous' | 'authenticated_low_priv' | 'forged_header_only' | 'anonymous_unsigned' | 'anonymous_spoofed_forwarded_for'

export interface SiblingRouteExample {
  readonly file: string; readonly line: number; readonly method: string; readonly path: string; readonly guards: readonly string[]
}

export interface SiblingGuardAnomaly {
  readonly id: string
  readonly type: SiblingGuardAnomalyType
  readonly severity: 'high' | 'medium' | 'low'
  readonly appId: string
  readonly file: string; readonly line: number; readonly method: string; readonly path: string
  readonly kind: StaticRouteEntry['kind']
  readonly routerGroup: string
  /** Guard roles / identifiers the route lacks relative to its siblings. */
  readonly missingGuards: readonly string[]
  readonly presentGuards: readonly string[]
  /** Cohort that triggered the comparison and its guard coverage. */
  readonly cohort?: { readonly key: string; readonly withGuard: number; readonly total: number }
  readonly siblingExamples: readonly SiblingRouteExample[]
  readonly sinks: readonly StaticSinkHit[]
  readonly relatedFiles: readonly string[]
  readonly suggestedAuthState: SuggestedAuthState
}

const MIN_SIBLINGS = 2, MAJORITY = 0.5, MAX_EXAMPLES = 5, MAX_ANOMALIES = 400

const PRIVILEGED_SINKS: ReadonlySet<StaticSinkTag> = new Set([
  'external_fetch_or_paid_api', 'stripe_or_billing', 'db_query_or_orm', 'signed_url_mint', 'shell_or_sandbox_exec', 'email_send', 'file_write',
])
const ABUSE_SINKS: ReadonlySet<StaticSinkTag> = new Set(['email_send', 'stripe_or_billing', 'file_write', 'signed_url_mint', 'external_fetch_or_paid_api'])
const PUBLIC_INFRA_SEGMENTS: ReadonlySet<string> = new Set([
  'health', 'healthz', 'healthcheck', 'livez', 'readyz', 'ready', 'ping', 'status', 'robots.txt', 'sitemap.xml', 'favicon.ico', '.well-known',
  'manifest.json', 'version', 'metrics', '_next', 'openapi.json', 'swagger.json',
])
const STATIC_EXT: readonly string[] = ['.js', '.css', '.png', '.jpg', '.jpeg', '.svg', '.ico', '.webp', '.gif', '.woff', '.woff2', '.map', '.txt', '.xml']
/** Credential-lifecycle endpoints that are legitimately anonymous (still rate-limit candidates). */
const CREDENTIAL_SEGMENTS: readonly string[] = [
  'login', 'signin', 'sign-in', 'signup', 'sign-up', 'register', 'forgot', 'reset', 'password', 'otp', 'magic', 'verify', 'callback', 'oauth',
  'logout', 'signout', 'token', 'refresh', 'session', 'auth', 'invite', 'confirm',
]
const AUTH_FAMILY: ReadonlySet<GuardRole> = new Set(['auth', 'admin', 'gateway'])

function isPublicInfra(path: string): boolean {
  const segs = path.toLowerCase().split('/').filter(Boolean)
  if (segs.length === 0) return false
  const last = segs[segs.length - 1]!
  return segs.some(s => PUBLIC_INFRA_SEGMENTS.has(s)) || STATIC_EXT.some(e => last.endsWith(e))
}

function isCredentialEndpoint(path: string): boolean {
  const segs = path.toLowerCase().split('/').filter(Boolean)
  return segs.some(s => CREDENTIAL_SEGMENTS.some(c => s === c || s.startsWith(`${c}-`) || s.endsWith(`-${c}`) || s.startsWith(`${c}_`)))
}

interface RouteFacts {
  readonly r: StaticRouteEntry
  readonly roles: ReadonlySet<GuardRole>
  readonly authStrong: boolean
  readonly headerOnly: boolean
  readonly privileged: boolean
  readonly exempt: boolean
  /** `isCredentialEndpoint(r.path)`, computed once per route (cohort votes read it O(routes x siblings) times). */
  readonly credential: boolean
  /** Carries an auth-family role (auth / admin / gateway); also read O(routes x siblings) times. */
  readonly authFamily: boolean
}

function factsOf(r: StaticRouteEntry): RouteFacts {
  const roles = new Set<GuardRole>()
  for (const g of r.guards) if (g.role) roles.add(g.role)
  for (const a of r.authCalls) roles.add(a.role)
  const authGuards = r.guards.filter(g => g.role && AUTH_FAMILY.has(g.role))
  const authCalls = r.authCalls.filter(a => AUTH_FAMILY.has(a.role))
  const headerOnly = authGuards.length > 0 && authGuards.every(g => g.strength === 'header_presence_only') && !authCalls.some(a => a.validates)
  return {
    credential: isCredentialEndpoint(r.path), authFamily: [...roles].some(x => AUTH_FAMILY.has(x)),
    r, roles, headerOnly, authStrong: (authGuards.length > 0 || authCalls.length > 0) && !headerOnly,
    privileged: r.sinks.some(s => PRIVILEGED_SINKS.has(s.tag)), exempt: isPublicInfra(r.path) || r.declaredPublic === true || r.kind === 'agent_skill',
  }
}

const hasAuthFamily = (f: RouteFacts): boolean => f.authFamily

function firstSegments(path: string): string {
  const segs = path.split('/').filter(s => s && !s.startsWith(':') && s !== '*')
  if (segs.length === 0) return '/'
  return segs[0] === 'api' && segs.length > 1 ? `/${segs[0]}/${segs[1]}` : `/${segs[0]}`
}

const dirOf = (file: string): string => file.slice(0, Math.max(0, file.lastIndexOf('/')))

/** Ordered sibling cohort keys for one route (narrowest first). */
function cohortKeys(r: StaticRouteEntry): string[] {
  const keys = [`group:${r.routerGroup}`]
  if (r.kind === 'nextjs_server_action') keys.push(`kind:${r.appId}:${r.kind}`)
  if (r.kind === 'http_route' || r.kind === 'webhook_handler' || r.kind === 'nextjs_route_handler') {
    keys.push(`dir:${r.appId}:${dirOf(r.file)}`, `prefix:${r.appId}:${firstSegments(r.path)}`)
  }
  return keys
}

function fnv1a(s: string): string {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i += 1) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0 }
  return h.toString(16).padStart(8, '0')
}

/** Sibling evidence: middleware identifiers plus in-handler auth / guard calls (`auth()`, `getSession()`). */
const example = (f: RouteFacts): SiblingRouteExample => ({
  file: f.r.file, line: f.r.line, method: f.r.method, path: f.r.path,
  guards: [...new Set([...f.r.middlewares, ...f.r.authCalls.map(a => `${a.name}()`)])].slice(0, 6),
})

function anomaly(
  f: RouteFacts, type: SiblingGuardAnomalyType, severity: SiblingGuardAnomaly['severity'], missing: readonly string[], suggested: SuggestedAuthState,
  siblings: readonly RouteFacts[], cohort?: SiblingGuardAnomaly['cohort'], at?: { file: string; line: number },
): SiblingGuardAnomaly {
  const r = f.r, file = at?.file ?? r.file, line = at?.line ?? r.line
  return {
    id: `sga_${fnv1a(`${type}|${file}|${line}|${r.method}|${r.path}`)}`, type, severity, appId: r.appId, file, line, method: r.method, path: r.path,
    kind: r.kind, routerGroup: r.routerGroup, missingGuards: [...missing], presentGuards: [...r.middlewares], ...(cohort ? { cohort } : {}),
    siblingExamples: siblings.slice(0, MAX_EXAMPLES).map(example), sinks: r.sinks, relatedFiles: r.relatedFiles, suggestedAuthState: suggested,
  }
}

interface CohortHit { readonly key: string; readonly with: readonly RouteFacts[]; readonly withGuard: number; readonly total: number }

/** One cohort vote: which siblings count (`eligible`) and which of those carry the guard (`has`). */
interface Vote { readonly eligible: (s: RouteFacts) => boolean; readonly has: (s: RouteFacts) => boolean }
const comparable = (s: RouteFacts): boolean => !s.exempt && !s.credential
const VOTE_AUTH: Vote = { eligible: comparable, has: hasAuthFamily }
const VOTE_GATEWAY: Vote = { eligible: comparable, has: s => s.roles.has('gateway') }
const VOTE_STRONG: Vote = { eligible: comparable, has: s => s.authStrong }
const VOTE_ADMIN: Vote = { eligible: comparable, has: s => s.roles.has('admin') }
const VOTE_RATE_LIMIT: Vote = { eligible: s => !s.exempt, has: s => s.roles.has('rate_limit') }

/** Eligible / guarded members of one router group inside a wider cohort. */
interface GroupTally { eligible: number; readonly with: RouteFacts[] }
/**
 * Tallies of one (vote, cohort) pair, built once in cohort order. Each route's vote then subtracts its own
 * contribution in O(1) instead of rescanning the cohort (O(routes x cohort) blocked the host event loop at run scale).
 */
interface CohortTally {
  readonly eligible: number
  readonly with: readonly RouteFacts[]
  /** Per router group, in first-eligible-member order. */
  readonly groups: ReadonlyMap<string, GroupTally>
  /** Groups whose guarded share is >= MAJORITY, and their guarded members concatenated in group order. */
  readonly voters: number
  readonly voterWith: readonly RouteFacts[]
}
type CohortIndex = (key: string, vote: Vote) => CohortTally

function tallyCohort(members: readonly RouteFacts[], vote: Vote): CohortTally {
  let eligible = 0
  const withGuard: RouteFacts[] = [], groups = new Map<string, GroupTally>()
  for (const m of members) {
    if (!vote.eligible(m)) continue
    eligible += 1
    let g = groups.get(m.r.routerGroup)
    if (!g) { g = { eligible: 0, with: [] }; groups.set(m.r.routerGroup, g) }
    g.eligible += 1
    if (vote.has(m)) { withGuard.push(m); g.with.push(m) }
  }
  let voters = 0
  const voterWith: RouteFacts[] = []
  for (const g of groups.values()) {
    if (g.with.length / g.eligible < MAJORITY) continue
    voters += 1
    for (const m of g.with) voterWith.push(m)
  }
  return { eligible, with: withGuard, groups, voters, voterWith }
}

function cohortIndex(cohorts: ReadonlyMap<string, readonly RouteFacts[]>): CohortIndex {
  const memo = new Map<Vote, Map<string, CohortTally>>()
  return (key, vote) => {
    let byKey = memo.get(vote)
    if (!byKey) { byKey = new Map(); memo.set(vote, byKey) }
    let t = byKey.get(key)
    if (!t) { t = tallyCohort(cohorts.get(key) ?? [], vote); byKey.set(key, t) }
    return t
  }
}

/** Hit whose sibling list is materialized only when a caller reads it (most hits on guarded routes are discarded). */
function cohortHit(key: string, withGuard: number, total: number, members: () => readonly RouteFacts[]): CohortHit {
  let cached: readonly RouteFacts[] | undefined
  return { key, withGuard, total, get with() { return (cached ??= members()) } }
}

/**
 * Narrowest-first sibling majority test. The route's own router group votes per route; when that group already
 * has >= MIN_SIBLINGS comparable siblings and `decisiveOwnGroup` is set, its verdict is final (a router whose
 * routes are mostly unauthenticated is intentionally public, never escalated against other routers). Wider
 * cohorts (directory / path prefix / kind) vote per OTHER router group, so a router sharing one mount-level
 * deficit across all its routes cannot outvote itself. The route itself never votes (it is a member of every
 * cohort it is keyed into, so its own contribution is subtracted from the precomputed tallies).
 */
function majorityCohort(f: RouteFacts, index: CohortIndex, vote: Vote, decisiveOwnGroup: boolean): CohortHit | undefined {
  for (const key of cohortKeys(f.r)) {
    const t = index(key, vote)
    if (key.startsWith('group:') || key.startsWith('kind:')) {
      const selfEligible = vote.eligible(f), selfHas = selfEligible && vote.has(f)
      const total = t.eligible - (selfEligible ? 1 : 0)
      if (total < MIN_SIBLINGS) continue
      const withGuard = t.with.length - (selfHas ? 1 : 0)
      if (withGuard / total >= MAJORITY && withGuard >= MIN_SIBLINGS) {
        return cohortHit(key, withGuard, total, () => (selfHas ? t.with.filter(s => s !== f) : t.with))
      }
      if (decisiveOwnGroup) return undefined
      continue
    }
    const own = t.groups.get(f.r.routerGroup)
    const ownVotes = own !== undefined && own.with.length / own.eligible >= MAJORITY
    const total = t.groups.size - (own ? 1 : 0)
    if (total < MIN_SIBLINGS) continue
    const voters = t.voters - (ownVotes ? 1 : 0)
    if (voters / total >= MAJORITY && voters >= MIN_SIBLINGS) {
      return cohortHit(key, voters, total, () => (ownVotes ? t.voterWith.filter(s => s.r.routerGroup !== f.r.routerGroup) : t.voterWith))
    }
  }
  return undefined
}

function guardDiffs(f: RouteFacts, index: CohortIndex, out: SiblingGuardAnomaly[]): void {
  if (f.exempt || !f.privileged) return
  const cohortOf = (c: CohortHit): SiblingGuardAnomaly['cohort'] => ({ key: c.key, withGuard: c.withGuard, total: c.total })
  if (!hasAuthFamily(f)) {
    if (f.credential || f.r.kind === 'webhook_handler') return
    const c = majorityCohort(f, index, VOTE_AUTH, true)
    if (c) out.push(anomaly(f, 'missing_auth_vs_siblings', 'high', [...new Set(c.with.flatMap(s => s.r.guards.filter(g => g.role && AUTH_FAMILY.has(g.role)).map(g => g.name)))].slice(0, 4).concat(c.with.some(s => s.r.authCalls.length > 0) ? ['handler_auth_call'] : []), 'anonymous', c.with, cohortOf(c)))
    return
  }
  const gw = majorityCohort(f, index, VOTE_GATEWAY, false)
  if (!f.roles.has('gateway') && gw) {
    out.push(anomaly(f, 'missing_gateway_vs_siblings', 'high', [...new Set(gw.with.flatMap(s => s.r.guards.filter(g => g.role === 'gateway').map(g => g.name)))].slice(0, 4), f.headerOnly ? 'forged_header_only' : 'authenticated_low_priv', gw.with, cohortOf(gw)))
    return
  }
  if (f.headerOnly) {
    const strong = majorityCohort(f, index, VOTE_STRONG, false)
    if (strong) { out.push(anomaly(f, 'weak_guard_vs_siblings', 'high', ['validating_auth_guard'], 'forged_header_only', strong.with, cohortOf(strong))); return }
  }
  const adm = majorityCohort(f, index, VOTE_ADMIN, false)
  if (!f.roles.has('admin') && adm) {
    out.push(anomaly(f, 'missing_admin_vs_siblings', 'medium', [...new Set(adm.with.flatMap(s => s.r.guards.filter(g => g.role === 'admin').map(g => g.name)))].slice(0, 4), 'authenticated_low_priv', adm.with, cohortOf(adm)))
  }
}

function rateLimitDiff(f: RouteFacts, index: CohortIndex, out: SiblingGuardAnomaly[]): void {
  if (f.exempt || hasAuthFamily(f) || f.roles.has('rate_limit')) return
  const abuse = f.r.sinks.some(s => ABUSE_SINKS.has(s.tag)) || (f.credential && f.r.method !== 'GET')
  if (!abuse) return
  const c = majorityCohort(f, index, VOTE_RATE_LIMIT, true)
  if (c) out.push(anomaly(f, 'missing_rate_limit_vs_siblings', 'medium', ['rate_limit'], 'anonymous', c.with, { key: c.key, withGuard: c.withGuard, total: c.total }))
}

function structuralDiffs(f: RouteFacts, out: SiblingGuardAnomaly[]): void {
  const sig = (code: StaticConfigSignal['code']): StaticConfigSignal | undefined => f.r.configSignals.find(s => s.code === code)
  const up = sig('upload_without_limits') ?? sig('signed_upload_missing_length_range')
  if (up && !f.exempt) out.push(anomaly(f, 'unbounded_upload', 'medium', [up.code === 'upload_without_limits' ? 'upload_limits' : 'content_length_range'], hasAuthFamily(f) ? 'authenticated_low_priv' : 'anonymous', [], undefined, { file: up.file, line: up.line }))
  if (f.r.kind === 'webhook_handler' && !sig('webhook_signature_verified') && f.r.sinks.length > 0 && !hasAuthFamily(f)) {
    out.push(anomaly(f, 'missing_webhook_signature', 'high', ['webhook_signature'], 'anonymous_unsigned', []))
  }
  if (f.r.kind === 'cms_collection' && sig('cms_auth_collection') && sig('cms_public_create')) {
    const at = sig('cms_public_create')!
    out.push(anomaly(f, 'public_cms_self_registration', 'high', ['access.create'], 'anonymous', [], undefined, { file: at.file, line: at.line }))
  }
}

const isConcretePath = (path: string): boolean => !['/:', '*', '[', '{'].some(t => path.includes(t))

/** First non-exempt concrete route (GET/POST preferred), then any non-exempt route; exempt infra paths only as a last resort. */
function rateLimitAnchor(...pools: ReadonlyArray<readonly RouteFacts[]>): RouteFacts | undefined {
  for (const pool of pools) {
    const live = pool.filter(f => !f.exempt), concrete = live.filter(f => isConcretePath(f.r.path))
    const pick = concrete.find(f => f.r.method === 'GET' || f.r.method === 'POST') ?? concrete[0] ?? live[0]
    if (pick) return pick
  }
  return pools.find(p => p.length > 0)?.[0]
}

/**
 * `trust_proxy_rate_limit_bypass`: (a) `trust proxy: true` with an IP-keyed limiter (default key or a keyer reading the
 * client IP / `x-forwarded-for`); or (b) a limiter keyed directly on the caller-controlled `x-forwarded-for` header, with or
 * without `trust proxy`. Custom non-IP keyers (user id / API key) never fire. Anchors on a non-exempt business route.
 */
function trustProxyDiff(all: readonly RouteFacts[], appSignals: readonly StaticConfigSignal[], out: SiblingGuardAnomaly[]): void {
  const trust = appSignals.find(s => s.code === 'trust_proxy_all')
  const xffKeyer = appSignals.find(s => s.code === 'ip_rate_limiter' && s.detail === 'xff_keyer')
  const ipLimiter = appSignals.some(s => s.code === 'ip_rate_limiter'), customOnly = !ipLimiter && appSignals.some(s => s.code === 'rate_limiter_custom_key')
  const limited = all.filter(f => f.roles.has('rate_limit'))
  const site = trust && !customOnly && (ipLimiter || limited.length > 0) ? trust : xffKeyer
  if (!site) return
  const anchor = rateLimitAnchor(limited, all)
  if (!anchor) return
  const r = anchor.r, examples = [anchor, ...limited.filter(l => l !== anchor)].slice(0, MAX_EXAMPLES)
  out.push({
    id: `sga_${fnv1a(`trust_proxy_rate_limit_bypass|${site.file}|${site.line}`)}`, type: 'trust_proxy_rate_limit_bypass', severity: 'medium', appId: r.appId,
    file: site.file, line: site.line, method: r.method, path: r.path, kind: r.kind, routerGroup: r.routerGroup,
    missingGuards: [site === trust ? 'trusted_proxy_hop_count' : 'trusted_client_ip_source'], presentGuards: [...r.middlewares], siblingExamples: examples.map(example), sinks: [],
    relatedFiles: [...new Set([...(xffKeyer && xffKeyer !== site ? [xffKeyer.file] : []), ...examples.map(l => l.r.file)])].filter(x => x !== site.file),
    suggestedAuthState: 'anonymous_spoofed_forwarded_for',
  })
}

/**
 * Diff every route against its sibling cohorts and emit deterministic guard anomalies (stable ids, sorted by
 * severity then location). `appSignals` carries app-wide config such as `trust proxy` and rate-limiter keying.
 */
export function diffSiblingGuards(routes: readonly StaticRouteEntry[], appSignals: readonly StaticConfigSignal[] = []): SiblingGuardAnomaly[] {
  const facts = routes.map(factsOf)
  const cohorts = new Map<string, RouteFacts[]>()
  for (const f of facts) for (const k of cohortKeys(f.r)) { const arr = cohorts.get(k); if (arr) arr.push(f); else cohorts.set(k, [f]) }
  const out: SiblingGuardAnomaly[] = [], index = cohortIndex(cohorts)
  for (const f of facts) {
    guardDiffs(f, index, out)
    rateLimitDiff(f, index, out)
    structuralDiffs(f, out)
  }
  trustProxyDiff(facts, appSignals, out)
  const rank = { high: 0, medium: 1, low: 2 } as const
  const seen = new Set<string>()
  return out.filter(a => (seen.has(a.id) ? false : (seen.add(a.id), true)))
    .sort((a, b) => rank[a.severity] - rank[b.severity] || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line))
    .slice(0, MAX_ANOMALIES)
}

// ---- v10 ORM query-scoping sibling diff (data-access sites, any language) ----------------------------------

/** One ORM data-access site on model `model`; `tenantPredicates` are the tenant stems its filter constrains on. */
export type { OrmAccessSite } from '../discovery/audit/data-access-obligations.ts'

/** ORM query-scoping anomaly (the obligation graph's {@link OrmScopingFinding} plus a stable id and anomaly type). */
export interface OrmScopingAnomaly extends OrmScopingFinding { readonly id: string; readonly type: 'unscoped_query_vs_siblings' }

/**
 * Generalized sibling diff over ORM query scoping: flag a data-access site on model `M` whose filter carries no tenant
 * predicate while >= {@link MIN_SIBLINGS} sibling sites on `M` (and >= 50% of them) constrain by a tenant / owner key.
 * Pure function; stable ids; precision first (a model nobody scopes is treated as intentionally global).
 */
export function diffOrmQueryScoping(sites: readonly OrmAccessSite[]): OrmScopingAnomaly[] {
  const byModel = new Map<string, OrmAccessSite[]>()
  for (const s of sites) { const k = s.model.toLowerCase(); const arr = byModel.get(k); if (arr) arr.push(s); else byModel.set(k, [s]) }
  const out: OrmScopingAnomaly[] = []
  for (const group of byModel.values()) {
    for (const s of group) {
      if (s.tenantPredicates.length > 0) continue
      const siblings = group.filter(o => o !== s && !(o.file === s.file && o.line === s.line))
      const scoped = siblings.filter(o => o.tenantPredicates.length > 0)
      if (scoped.length < MIN_SIBLINGS || scoped.length / Math.max(1, siblings.length) < MAJORITY) continue
      const freq = new Map<string, number>()
      for (const o of scoped) for (const p of new Set(o.tenantPredicates)) freq.set(p, (freq.get(p) ?? 0) + 1)
      const missing = [...freq.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([p]) => p).slice(0, 3)
      out.push({
        id: `osd_${fnv1a(`${s.model}|${s.file}|${s.line}`)}`, type: 'unscoped_query_vs_siblings', model: s.model, file: s.file, line: s.line,
        enclosingSymbol: s.enclosingSymbol, op: s.op, language: s.language, missingPredicates: missing,
        cohort: { withScope: scoped.length, total: siblings.length },
        siblingExamples: scoped.slice(0, MAX_EXAMPLES).map(o => ({ file: o.file, line: o.line, tenantPredicates: o.tenantPredicates })),
      })
    }
  }
  return out.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line)).slice(0, MAX_ANOMALIES)
}
