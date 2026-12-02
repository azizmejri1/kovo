import { normalizeScopeOrigin } from '../../core/scope/policy.ts'

/** Broker exchange columns needed to decide whether a run modified a route. */
export interface RunWriteExchangeRow {
  origin: string
  method: string
  pathAndQuery: string
  status: number
  /** Response media type (`broker_exchanges.mediaType`), used to distinguish SSR `text/html` homepage fallbacks. */
  mediaType?: string | null
  /**
   * Request header map (names are enough; values may be redacted). Legacy / double-encoded rows may carry the map as a
   * JSON string or as `[name, value]` tuples; both are normalized by {@link requestHeaderNames}.
   */
  reqHeaders?: Readonly<Record<string, string>> | string | ReadonlyArray<readonly [string, string]> | null
}

const READ_ONLY_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])
/** Request headers that mark an RPC dispatched through a page URL rather than a write to that document. */
const PAGE_RPC_REQUEST_HEADERS: ReadonlySet<string> = new Set(['next-action'])

/**
 * C9-A: a Next.js Server Action (`POST <page>` + `Next-Action: <id>`) is an RPC routed through the page
 * URL; it never modifies the HTML document at that path, so it must not lock out browser session refresh there.
 */
export function isPageRpcRequest(row: Pick<RunWriteExchangeRow, 'reqHeaders'>): boolean {
  return requestHeaderNames(row.reqHeaders).some(name => PAGE_RPC_REQUEST_HEADERS.has(name))
}

/** C12-A: case-insensitive (trimmed, lower-cased) request header names from a map, JSON-string map, or tuple list. */
export function requestHeaderNames(headers: RunWriteExchangeRow['reqHeaders']): string[] {
  let parsed: unknown = headers
  if (typeof parsed === 'string') {
    // Unparseable: no header names, so the write still counts as a modification (fail closed for the refresh guard).
    try { parsed = JSON.parse(parsed) } catch { return [] }
  }
  if (!parsed || typeof parsed !== 'object') return []
  const names = Array.isArray(parsed)
    ? parsed.map(entry => (Array.isArray(entry) ? entry[0] : undefined))
    : Object.keys(parsed)
  return names.filter((name): name is string => typeof name === 'string').map(name => name.trim().toLowerCase())
}

/**
 * Only a 2xx/3xx answer to a state-changing request is treated as a route modification. Rejected writes (4xx) and
 * server errors (5xx: unhandled exceptions, gateway failures, Flight deserializer 500s) never committed a change to the
 * route, so they must not lock out automated browser session refresh on it.
 */
export function isRunMutationExchange(row: Pick<RunWriteExchangeRow, 'method' | 'status'>): boolean {
  const method = typeof row.method === 'string' ? row.method.trim().toUpperCase() : ''
  if (!method || READ_ONLY_METHODS.has(method)) return false
  return Number.isInteger(row.status) && row.status >= 200 && row.status < 400
}

/**
 * C13-A: an SSR framework (e.g. Next.js / SPA router) answering `POST /` (or `POST /?...`) with `200 text/html`
 * renders the homepage HTML fallback rather than committing a state mutation, so it must not lock out automated
 * browser session refresh on `/`. Non-HTML writes (e.g. `application/json`), `201`/`204`/3xx responses, non-root
 * paths, and `PUT`/`PATCH`/`DELETE` still count as state-modifying.
 */
export function isRootHtmlPostFallback(
  row: Pick<RunWriteExchangeRow, 'method' | 'pathAndQuery' | 'status' | 'mediaType'>,
): boolean {
  const method = typeof row.method === 'string' ? row.method.trim().toUpperCase() : ''
  if (method !== 'POST' || row.status !== 200) return false
  const path = typeof row.pathAndQuery === 'string' ? row.pathAndQuery.trim() : ''
  if (path !== '/' && !path.startsWith('/?')) return false
  const media = typeof row.mediaType === 'string' ? row.mediaType.trim().toLowerCase() : ''
  return media.startsWith('text/html')
}

/**
 * C7-B: Build the origin-scoped modified-path set that guards unattended browser session refresh.
 *
 * Every entry is `<normalizedRequestOrigin><pathAndQuery>`, scoped to the origin the write was
 * SENT to. The redirect/final origin is never paired with the request path: a write to origin B
 * that redirects to origin A did not modify that path on A, and pairing them used to lock out
 * persona refresh on A's `/`. Rejected writes (4xx/5xx), read-only methods, page-routed RPCs
 * (Next.js Server Action `Next-Action` requests, see {@link isPageRpcRequest}), and SSR homepage
 * HTML fallbacks (`POST /` returning `200 text/html`, see {@link isRootHtmlPostFallback}) are ignored.
 */
export function collectRunModifiedPaths(rows: Iterable<RunWriteExchangeRow>): string[] {
  const modified = new Set<string>()
  for (const row of rows) {
    if (!isRunMutationExchange(row) || isPageRpcRequest(row) || isRootHtmlPostFallback(row)) continue
    const path = row.pathAndQuery?.trim()
    if (!path || !path.startsWith('/') || path.startsWith('//')) continue
    const origin = normalizeScopeOrigin(row.origin)
    if (origin) modified.add(`${origin}${path}`)
  }
  return [...modified]
}
