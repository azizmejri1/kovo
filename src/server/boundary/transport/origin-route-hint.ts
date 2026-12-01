/**
 * Cross-origin 404 route-mismatch hint. When a worker's HTTP probe returns `404` on origin A, look
 * the request route up in the run's discovered surface endpoints (every approved origin) and, if
 * the route exists on a sibling origin B (or on A with different path casing), return a compact
 * `originHint` so the next probe targets the origin/casing the route was actually discovered on.
 * Pure and storage-free: callers inject the discovered route list (or a lookup callback).
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { canonicalOrigin } from './route-binding.ts'

export interface DiscoveredRouteRef {
  origin: string
  method: string
  pathTemplate: string
}

export type DiscoveredRouteSource = readonly DiscoveredRouteRef[] | (() => readonly DiscoveredRouteRef[])

export interface OriginRouteHintInput {
  status: number
  origin: string
  method: string
  /** Request path (query/hash tolerated) or absolute URL. */
  pathAndQuery: string
  routes: DiscoveredRouteSource
}

/** Upper bound on discovered routes scanned per 404 (bounded work on very large surfaces). */
export const MAX_ORIGIN_HINT_ROUTES = 2000

interface RouteMatch {
  route: DiscoveredRouteRef
  origin: string
  sameOrigin: boolean
  methodMatch: boolean
  exactCase: boolean
}

const PARAM_SEGMENT = ':id'

function splitTemplate(path: string): string[] {
  return normalizeRouteTemplate(path, { preserveCase: true }).split('/').filter(Boolean)
}

/**
 * Segment-wise match. Returns `null` (no match), `'exact'` (literal segments equal case-sensitively),
 * or `'case'` (literal segments equal only case-insensitively). Template params match any request
 * segment; a concrete request ID never matches a literal template segment.
 */
function matchSegments(request: readonly string[], template: readonly string[]): 'exact' | 'case' | null {
  if (request.length !== template.length) return null
  let exact = true
  for (let i = 0; i < template.length; i += 1) {
    const t = template[i]!, r = request[i]!
    if (t === PARAM_SEGMENT) continue
    if (r === PARAM_SEGMENT) return null
    if (t === r) continue
    if (t.toLowerCase() !== r.toLowerCase()) return null
    exact = false
  }
  return exact ? 'exact' : 'case'
}

function resolveRoutes(source: DiscoveredRouteSource): readonly DiscoveredRouteRef[] {
  const routes = typeof source === 'function' ? source() : source
  return Array.isArray(routes) ? routes.slice(0, MAX_ORIGIN_HINT_ROUTES) : []
}

function rankMatch(m: RouteMatch): number {
  // Exact method first; then a sibling origin with the exact-case route; then same-origin casing.
  return (m.methodMatch ? 8 : 0) + (!m.sameOrigin ? 4 : 0) + (m.exactCase ? 2 : 0)
}

function stripPath(pathAndQuery: string): string {
  let path = pathAndQuery.trim()
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) {
    try { path = new URL(path).pathname } catch { /* keep raw path; normalizeRouteTemplate tolerates it */ }
  }
  return path.split(/[?#]/, 1)[0] || '/'
}

/**
 * Build the `originHint` for a 404 exchange, or `undefined` when the status is not 404, nothing
 * matches, or the exact (origin, case-sensitive path) route already exists on the requested origin.
 */
export function buildOriginRouteHint(input: OriginRouteHintInput): string | undefined {
  if (input.status !== 404) return undefined
  const requestOrigin = canonicalOrigin(input.origin)
  if (!requestOrigin) return undefined
  const requestSegs = splitTemplate(stripPath(input.pathAndQuery))
  const method = input.method.trim().toUpperCase()
  const matches: RouteMatch[] = []
  for (const route of resolveRoutes(input.routes)) {
    if (!route || typeof route.pathTemplate !== 'string' || typeof route.origin !== 'string') continue
    const origin = canonicalOrigin(route.origin)
    if (!origin) continue
    const kind = matchSegments(requestSegs, splitTemplate(route.pathTemplate))
    if (!kind) continue
    const sameOrigin = origin === requestOrigin
    // The requested origin already serves this exact-case route: a 404 here is a resource/ID miss, not a routing miss.
    if (sameOrigin && kind === 'exact') return undefined
    matches.push({ route, origin, sameOrigin, methodMatch: (route.method ?? '').trim().toUpperCase() === method, exactCase: kind === 'exact' })
  }
  if (!matches.length) return undefined
  matches.sort((a, b) => rankMatch(b) - rankMatch(a) || a.origin.localeCompare(b.origin) || a.route.pathTemplate.localeCompare(b.route.pathTemplate))
  const best = matches[0]!
  const routeMethod = (best.route.method ?? '').trim().toUpperCase() || method
  const path = best.route.pathTemplate.startsWith('/') ? best.route.pathTemplate : `/${best.route.pathTemplate}`
  const notes = [
    best.sameOrigin ? 'case-sensitive path' : '',
    best.methodMatch ? '' : `requested ${method}`,
  ].filter(Boolean)
  return `404 on ${requestOrigin}; discovered matching route ${routeMethod} ${best.origin}${path}${notes.length ? ` (${notes.join('; ')})` : ''}`
}

/** Discovered-route lookups are cached briefly so 404-heavy path enumeration never re-reads the endpoint table per miss. */
export const ORIGIN_HINT_ROUTE_CACHE_TTL_MS = 15_000

export interface OriginRouteHintTarget { status: number; origin: string; method: string; pathAndQuery: string }

/**
 * Per-worker resolver returning a spread-friendly `{ originHint }` (empty object when no hint
 * applies). The injected lookup is invoked lazily (404s only) and cached for a short TTL.
 */
export function createOriginRouteHintResolver(
  lookup: () => readonly DiscoveredRouteRef[],
  options: { ttlMs?: number; now?: () => number } = {},
): (res: OriginRouteHintTarget) => { originHint?: string } {
  const ttlMs = Math.max(0, options.ttlMs ?? ORIGIN_HINT_ROUTE_CACHE_TTL_MS), now = options.now ?? Date.now
  let cache: { at: number; routes: readonly DiscoveredRouteRef[] } | null = null
  const routes = (): readonly DiscoveredRouteRef[] => {
    const t = now()
    if (!cache || t - cache.at > ttlMs) cache = { at: t, routes: lookup() }
    return cache.routes
  }
  return res => {
    if (res.status !== 404) return {}
    const originHint = buildOriginRouteHint({ status: res.status, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, routes })
    return originHint ? { originHint } : {}
  }
}
