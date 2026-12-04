/**
 * C10-A high-signal origin split for V9-B asset triage: a shared category bucket that spans many unrelated origins never
 * buries an origin carrying deterministic white-box leads (`confirmed_config_match` SCA x config, `high` sibling-guard
 * diffs). Each such origin is carved into its own origin-scoped asset card (bounded by the asset budget) so it gets a
 * dedicated Wave-1 owner and Wave-2 continuation. Pure and deterministic; zero app or host literals.
 */
import type { CodeAuditHypothesis } from './asset-triage.ts'
import type { GridRoute } from './proxy-grid.ts'
import { hasCorroboratedModernSaasLead } from './probing-helpers.ts'

export function isHttpOrigin(origin: string): boolean {
  const lower = origin.trim().toLowerCase()
  return lower.startsWith('http://') || lower.startsWith('https://')
}

export function originSlug(origin: string): string {
  let host = origin
  try {
    const url = new URL(origin)
    host = url.port ? `${url.hostname}_${url.port}` : url.hostname
  } catch { /* non-URL origin: slug the raw string */ }
  return host.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'origin'
}

/** Canonical lower-cased `scheme://host[:port]` (falls back to the trimmed lower-cased raw string when unparseable). */
export const canonicalOrigin = (raw: string): string => { try { return new URL(raw.trim()).origin.toLowerCase() } catch { return raw.trim().toLowerCase() } }

/** Live extracted Server Action (`Next-Action`) count per canonical origin. */
export function countNextActionsByOrigin(actions: ReadonlyArray<{ readonly origin: string }> | undefined): ReadonlyMap<string, number> {
  const out = new Map<string, number>()
  for (const a of actions ?? []) {
    if (typeof a?.origin !== 'string' || a.origin.trim().length === 0) continue
    const key = canonicalOrigin(a.origin)
    out.set(key, (out.get(key) ?? 0) + 1)
  }
  return out
}

/** C11-A: canonical lower-cased `scheme://host[:port]` set of Phase-0 `edge_protected` origins (non-HTTP entries dropped). */
export function normalizeEdgeProtectedOrigins(list: readonly string[] | undefined): ReadonlySet<string> {
  const out = new Set<string>()
  for (const raw of list ?? []) {
    if (typeof raw !== 'string' || !isHttpOrigin(raw)) continue
    try { out.add(new URL(raw.trim()).origin.toLowerCase()) } catch { /* unparseable: can never match a route origin */ }
  }
  return out
}

/** A shared category bucket spanning more origins than this may split out every high-signal origin (up to the global cap). */
export const MAX_SHARED_BUCKET_ORIGINS = 6
/**
 * C11-A / C12-A: smaller multi-origin cards (2..{@link MAX_SHARED_BUCKET_ORIGINS} origins, any category family) split at most
 * this many (and always keep >= 1 origin), so a CMS, a web app AND an API origin sharing one card can all earn dedicated cards.
 */
export const MAX_SPLITS_PER_SMALL_CARD = 4
/** Fraction of the asset budget that dedicated high-signal origin cards may occupy (the rest keeps category coverage). */
export const DEDICATED_ORIGIN_BUDGET_SHARE = 0.5
/** C12-A: run-wide floor on dedicated high-signal origin cards (still bounded by {@link MIN_CATEGORY_COVERAGE_CARDS}). */
export const MIN_DEDICATED_ORIGIN_SPLITS = 4
/** C12-A: asset-budget slots always left for category coverage cards, whatever the dedicated-origin floor. */
export const MIN_CATEGORY_COVERAGE_CARDS = 2

/** C12-A: run-wide dedicated-origin card cap: max(share of budget, floor), always leaving the category coverage slots. */
export function dedicatedOriginCap(maxAssets: number): number {
  const budget = Math.max(1, Math.floor(maxAssets))
  const wanted = Math.max(Math.floor(budget * DEDICATED_ORIGIN_BUDGET_SHARE), MIN_DEDICATED_ORIGIN_SPLITS)
  return Math.max(0, Math.min(budget - MIN_CATEGORY_COVERAGE_CARDS, wanted))
}

/** White-box promoted / sharded leads carry these fields structurally (CodeGuidedHypothesis superset of CodeAuditHypothesis). */
type WhiteBoxLeadFields = { readonly anomalyKind?: unknown; readonly authStrength?: unknown; readonly evidenceSource?: unknown }
const lowerField = (v: unknown): string => (typeof v === 'string' ? v.toLowerCase() : '')

/**
 * CA-W1: modern-SaaS corroborated lead (`signed_url_upload_policy` / `xff_ratelimit_bypass`, confirmed only by
 * `verify_corroborated`) — the same classifier the prompt views use. SCA leads are covered by `confirmed_config_match`.
 */
export function corroboratedLeadKind(h: CodeAuditHypothesis): 'signed_url_upload_policy' | 'xff_ratelimit_bypass' | null {
  const { anomalyKind, evidenceSource } = h as WhiteBoxLeadFields
  const kind = hasCorroboratedModernSaasLead({
    origin: h.origin, sinkKind: h.sinkKind, authCheck: h.authCheck,
    ...(typeof anomalyKind === 'string' ? { anomalyKind } : {}),
  })
  return evidenceSource === 'sca_config' || kind === 'sca_corroborated_cve' ? null : kind
}

/** CA-W1: header-presence-only guard or missing gateway hop vs siblings (mirrors the prompt-view classifier). */
export function isHeaderPresenceOrGatewayLead(h: CodeAuditHypothesis): boolean {
  const { anomalyKind, authStrength } = h as WhiteBoxLeadFields
  if (anomalyKind === 'missing_gateway_vs_siblings' || authStrength === 'header_presence_only') return true
  const text = `${lowerField(h.authCheck)} ${lowerField(h.detail)}`
  return text.includes('header_presence_only') || text.includes('missing_gateway_vs_siblings')
}

/**
 * True for a white-box lead strong enough to earn a dedicated origin-scoped asset card: deterministic `confirmed_config_match`
 * / `high_sibling_diff`, CA-W1 corroborated modern-SaaS leads, and header-presence / missing-gateway auth-boundary leads.
 */
export function isHighSignalHypothesis(h: CodeAuditHypothesis): boolean {
  return h.leadSignal === 'confirmed_config_match' || h.leadSignal === 'high_sibling_diff' || corroboratedLeadKind(h) !== null || isHeaderPresenceOrGatewayLead(h)
}

/** C13-A: `high` sibling-guard lead on an auth boundary (missing gateway / missing auth hop, or header-presence-only guard). */
export function isAuthBoundarySiblingLead(h: CodeAuditHypothesis): boolean {
  if (h.leadSignal !== 'high_sibling_diff') return false
  // White-box promoted leads carry the sibling-diff fields structurally (CodeGuidedHypothesis superset).
  const { anomalyKind, authStrength } = h as { readonly anomalyKind?: unknown; readonly authStrength?: unknown }
  return anomalyKind === 'missing_gateway_vs_siblings' || anomalyKind === 'missing_auth_vs_siblings' || authStrength === 'header_presence_only'
}

/** C13-A: canonical origin so `https://API.x/` (hypothesis) and `https://api.x` (route) are one split candidate. */
const hypothesisHttpOrigin = (h: CodeAuditHypothesis): string | undefined => {
  const o = typeof h.origin === 'string' ? h.origin.trim() : ''
  return isHttpOrigin(o) ? canonicalOrigin(o) : undefined
}
const routeHttpOrigin = (r: GridRoute): string | undefined => (isHttpOrigin(r.origin) ? canonicalOrigin(r.origin) : undefined)

/**
 * C10-A / C11-A: carve each high-signal origin (>= 1 `confirmed_config_match` SCA lead or `high` `sibling_diff` anomaly) out
 * of ANY multi-origin category card (every category family, not only identity buckets) into its own origin-scoped category
 * (`<category>_origin_<hostSlug>`), moving that origin's routes and every hypothesis bound to it. The dedicated card then
 * gets its own Wave-1 owner and Wave-2 continuation instead of competing with unrelated hosts for one turn budget.
 * Bounded: at most `maxDedicated` cards run-wide; a card spanning <= {@link MAX_SHARED_BUCKET_ORIGINS} origins splits at most
 * {@link MAX_SPLITS_PER_SMALL_CARD} (and always keeps >= 1 origin). C12-A: candidates rank deterministically by white-box signal
 * strength — (1) confirmed SCA + `high` sibling-guard lead count, (2) live extracted `Next-Action` routes on the origin,
 * (3) the origin's static/live surface (route count) in the card, then max priority and origin — and every distinct origin
 * gets its first dedicated card before any origin gets a second, so a multi-category origin cannot starve an API origin
 * carrying an auth-boundary anomaly. Origins in `edgeProtected` (Phase-0 HTTP 401 deployment-protection walls) are never
 * split out. Mutates the two maps in place and returns `splitCategory -> { origin, parent }` for the cards it created.
 */
export function splitHighSignalOrigins(
  routesByCategory: Map<string, GridRoute[]>, hypothesesByCategory: Map<string, CodeAuditHypothesis[]>, maxDedicated: number,
  edgeProtected: ReadonlySet<string> = new Set(), nextActionsByOrigin: ReadonlyMap<string, number> = new Map(),
): Map<string, { readonly origin: string; readonly parent: string }> {
  const dedicated = new Map<string, { readonly origin: string; readonly parent: string }>()
  if (maxDedicated <= 0) return dedicated
  const candidates: Array<{ category: string; origin: string; leads: number; authBoundary: number; nextActions: number; surface: number; maxPriority: number }> = []
  const splitCapByCategory = new Map<string, number>()
  for (const [category, hyps] of hypothesesByCategory) {
    const routes = routesByCategory.get(category) ?? []
    const origins = new Set(routes.map(routeHttpOrigin).filter((o): o is string => o !== undefined))
    for (const h of hyps) { const o = hypothesisHttpOrigin(h); if (o) origins.add(o) }
    if (origins.size < 2) continue
    const byOrigin = new Map<string, { leads: number; authBoundary: number; maxPriority: number }>()
    for (const h of hyps) {
      const o = hypothesisHttpOrigin(h)
      if (!o || !isHighSignalHypothesis(h) || edgeProtected.has(o)) continue
      const prev = byOrigin.get(o) ?? { leads: 0, authBoundary: 0, maxPriority: 0 }
      byOrigin.set(o, { leads: prev.leads + 1, authBoundary: prev.authBoundary + (isAuthBoundarySiblingLead(h) || isHeaderPresenceOrGatewayLead(h) ? 1 : 0), maxPriority: Math.max(prev.maxPriority, h.priority ?? 0) })
    }
    // C13-A: the keep->=1-origin rule only protects category coverage of a PLAIN (lead-free) origin; when every origin of a
    // small card is a split candidate, each may split (the emptied parent is dropped) — otherwise the weaker candidate is
    // stranded in a parent that may hold none of its routes while a stronger origin collects a second card elsewhere.
    const keep = [...origins].some(o => !byOrigin.has(o)) ? 1 : 0
    splitCapByCategory.set(category, origins.size > MAX_SHARED_BUCKET_ORIGINS ? maxDedicated : Math.min(MAX_SPLITS_PER_SMALL_CARD, origins.size - keep))
    for (const [origin, stats] of byOrigin) {
      const surface = routes.filter(r => routeHttpOrigin(r) === origin).length
      candidates.push({ category, origin, ...stats, nextActions: nextActionsByOrigin.get(origin) ?? 0, surface })
    }
  }
  // Rank: lead count, then C13-A auth-boundary sibling-guard leads (missing gateway / header-presence), then Next-Action
  // routes, then surface — a surface-heavy origin never outranks an equally-led auth-boundary origin.
  candidates.sort((a, b) => b.leads - a.leads || b.authBoundary - a.authBoundary || b.nextActions - a.nextActions || b.surface - a.surface
    || b.maxPriority - a.maxPriority || (a.origin < b.origin ? -1 : a.origin > b.origin ? 1 : 0) || (a.category < b.category ? -1 : 1))
  const splitsByCategory = new Map<string, number>()
  const splitOrigins = new Set<string>()
  const taken = new Set<(typeof candidates)[number]>()
  // Pass 1: at most one dedicated card per distinct origin (strongest first); pass 2: leftover budget for repeat origins.
  for (const allowRepeatOrigin of [false, true]) {
    for (const c of candidates) {
      if (dedicated.size >= maxDedicated) break
      if (taken.has(c) || (!allowRepeatOrigin && splitOrigins.has(c.origin))) continue
      const used = splitsByCategory.get(c.category) ?? 0
      if (used >= (splitCapByCategory.get(c.category) ?? 0)) continue
      taken.add(c)
      splitOrigins.add(c.origin)
      splitsByCategory.set(c.category, used + 1)
      let splitCategory = `${c.category}_origin_${originSlug(c.origin)}`
      for (let n = 2; routesByCategory.has(splitCategory); n += 1) splitCategory = `${c.category}_origin_${originSlug(c.origin)}_${n}`
      const routes = routesByCategory.get(c.category) ?? []
      routesByCategory.set(c.category, routes.filter(r => routeHttpOrigin(r) !== c.origin))
      routesByCategory.set(splitCategory, routes.filter(r => routeHttpOrigin(r) === c.origin))
      const hyps = hypothesesByCategory.get(c.category) ?? []
      hypothesesByCategory.set(c.category, hyps.filter(h => hypothesisHttpOrigin(h) !== c.origin))
      hypothesesByCategory.set(splitCategory, hyps.filter(h => hypothesisHttpOrigin(h) === c.origin))
      dedicated.set(splitCategory, { origin: c.origin, parent: c.category })
    }
  }
  for (const [category, routes] of [...routesByCategory]) {
    if (routes.length === 0 && (hypothesesByCategory.get(category)?.length ?? 0) === 0) routesByCategory.delete(category)
  }
  return dedicated
}
