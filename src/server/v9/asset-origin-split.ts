/**
 * C10-A high-signal origin split for V9-B asset triage: a shared category bucket that spans many unrelated origins never
 * buries an origin carrying deterministic white-box leads (`confirmed_config_match` SCA x config, `high` sibling-guard
 * diffs). Each such origin is carved into its own origin-scoped asset card (bounded by the asset budget) so it gets a
 * dedicated Wave-1 owner and Wave-2 continuation. Pure and deterministic; zero app or host literals.
 */
import type { CodeAuditHypothesis } from './asset-triage.ts'
import type { GridRoute } from './proxy-grid.ts'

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
/** C11-A: smaller multi-origin cards (2..{@link MAX_SHARED_BUCKET_ORIGINS} origins, any category family) split at most this many. */
export const MAX_SPLITS_PER_SMALL_CARD = 2
/** Fraction of the asset budget that dedicated high-signal origin cards may occupy (the rest keeps category coverage). */
export const DEDICATED_ORIGIN_BUDGET_SHARE = 0.5

/** True for a deterministic white-box lead strong enough to earn a dedicated origin-scoped asset card. */
export function isHighSignalHypothesis(h: CodeAuditHypothesis): boolean {
  return h.leadSignal === 'confirmed_config_match' || h.leadSignal === 'high_sibling_diff'
}

const hypothesisHttpOrigin = (h: CodeAuditHypothesis): string | undefined => {
  const o = typeof h.origin === 'string' ? h.origin.trim().toLowerCase() : ''
  return isHttpOrigin(o) ? o : undefined
}

/**
 * C10-A / C11-A: carve each high-signal origin (>= 1 `confirmed_config_match` SCA lead or `high` `sibling_diff` anomaly) out
 * of ANY multi-origin category card (every category family, not only identity buckets) into its own origin-scoped category
 * (`<category>_origin_<hostSlug>`), moving that origin's routes and every hypothesis bound to it. The dedicated card then
 * gets its own Wave-1 owner and Wave-2 continuation instead of competing with unrelated hosts for one turn budget.
 * Bounded: at most `maxDedicated` cards run-wide, strongest origins first (lead count, then max priority, then origin); a
 * card spanning <= {@link MAX_SHARED_BUCKET_ORIGINS} origins splits at most {@link MAX_SPLITS_PER_SMALL_CARD} (and always keeps
 * >= 1 origin). Origins in `edgeProtected` (Phase-0 HTTP 401 deployment-protection walls) are never split out. Mutates the
 * two maps in place and returns `splitCategory -> { origin, parent }` for the cards it created.
 */
export function splitHighSignalOrigins(
  routesByCategory: Map<string, GridRoute[]>, hypothesesByCategory: Map<string, CodeAuditHypothesis[]>, maxDedicated: number,
  edgeProtected: ReadonlySet<string> = new Set(),
): Map<string, { readonly origin: string; readonly parent: string }> {
  const dedicated = new Map<string, { readonly origin: string; readonly parent: string }>()
  if (maxDedicated <= 0) return dedicated
  const candidates: Array<{ category: string; origin: string; leads: number; maxPriority: number }> = []
  const splitCapByCategory = new Map<string, number>()
  for (const [category, hyps] of hypothesesByCategory) {
    const origins = new Set((routesByCategory.get(category) ?? []).map(r => r.origin).filter(isHttpOrigin))
    for (const h of hyps) { const o = hypothesisHttpOrigin(h); if (o) origins.add(o) }
    if (origins.size < 2) continue
    splitCapByCategory.set(category, origins.size > MAX_SHARED_BUCKET_ORIGINS ? maxDedicated : Math.min(MAX_SPLITS_PER_SMALL_CARD, origins.size - 1))
    const byOrigin = new Map<string, { leads: number; maxPriority: number }>()
    for (const h of hyps) {
      const o = hypothesisHttpOrigin(h)
      if (!o || !isHighSignalHypothesis(h) || edgeProtected.has(o)) continue
      const prev = byOrigin.get(o) ?? { leads: 0, maxPriority: 0 }
      byOrigin.set(o, { leads: prev.leads + 1, maxPriority: Math.max(prev.maxPriority, h.priority ?? 0) })
    }
    for (const [origin, stats] of byOrigin) candidates.push({ category, origin, ...stats })
  }
  candidates.sort((a, b) => b.leads - a.leads || b.maxPriority - a.maxPriority || (a.origin < b.origin ? -1 : a.origin > b.origin ? 1 : 0) || (a.category < b.category ? -1 : 1))
  const splitsByCategory = new Map<string, number>()
  for (const c of candidates) {
    if (dedicated.size >= maxDedicated) break
    const used = splitsByCategory.get(c.category) ?? 0
    if (used >= (splitCapByCategory.get(c.category) ?? 0)) continue
    splitsByCategory.set(c.category, used + 1)
    let splitCategory = `${c.category}_origin_${originSlug(c.origin)}`
    for (let n = 2; routesByCategory.has(splitCategory); n += 1) splitCategory = `${c.category}_origin_${originSlug(c.origin)}_${n}`
    const routes = routesByCategory.get(c.category) ?? []
    routesByCategory.set(c.category, routes.filter(r => r.origin !== c.origin))
    routesByCategory.set(splitCategory, routes.filter(r => r.origin === c.origin))
    const hyps = hypothesesByCategory.get(c.category) ?? []
    hypothesesByCategory.set(c.category, hyps.filter(h => hypothesisHttpOrigin(h) !== c.origin))
    hypothesesByCategory.set(splitCategory, hyps.filter(h => hypothesisHttpOrigin(h) === c.origin))
    dedicated.set(splitCategory, { origin: c.origin, parent: c.category })
  }
  for (const [category, routes] of [...routesByCategory]) {
    if (routes.length === 0 && (hypothesesByCategory.get(category)?.length ?? 0) === 0) routesByCategory.delete(category)
  }
  return dedicated
}
