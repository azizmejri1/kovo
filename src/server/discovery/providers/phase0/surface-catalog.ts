import type { RouteMapParamBinding } from './js-harvest.ts'
import type { EndpointRow, Store } from '../../../store.ts'

export const HTTP_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options'])

export const ROUTE_COLLECTION_KEYS =
  /^(?:routes?|paths?|endpoints?|apis?|operations?|handlers?|resources?|navigation|nav|menu|screens?)$/i

export interface RouteMapEntry {
  method: string
  path: string
  params: Array<{ name: string; location: 'query' | 'json' | 'form' | 'path' }>
  /** Logical route key from `{key: {method, path}}` map shapes (used for param bindings). */
  key?: string
}

export interface RouteMapParamHints {
  paramHints: string[]
  /** logical parameter key -> concrete runtime field name */
  paramMap: Record<string, string>
}

export function routeKeyTokens(raw: string): string[] {
  return raw
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .map(token => (token.length > 3 && token.endsWith('s') ? token.slice(0, -1) : token))
    .filter(token => token.length > 2 && !GENERIC_ROUTE_TOKENS.has(token))
}

const GENERIC_ROUTE_TOKENS = new Set([
  'api',
  'get',
  'list',
  'view',
  'create',
  'update',
  'delete',
  'remove',
  'patch',
  'put',
  'post',
  'run',
  'new',
  'all',
  'set',
  'the',
  'and',
  'for',
  'with',
  'by',
  'to',
  'from',
  'item',
  'data',
  'field',
  'body',
  'name',
  'query',
  'value',
  'id',
  'uuid',
  'key',
  'ref',
  'src',
  'page',
  'type',
  'current',
  'accept',
])

export interface RouteMapParseOptions {
  bindings?: ReadonlyMap<string, readonly RouteMapParamBinding[]>
  /** Override the discovery template normalizer (defaults to normalizeDiscoveryTemplate). */
  normalizeTemplate?: (path: string) => string
  /** Optional pre-parsed document produced inside `UntrustedComputePool`. */
  parsedDoc?: unknown
}

export interface ParsedOpenApiOperation {
  method: string
  pathTemplate: string
  operationId?: string
  security?: Array<Record<string, string[]>>
  authRequirement?: string | null
  parameters?: string[]
  requestBodyKeys?: string[]
  tags?: string[]
}

export const OPENAPI_AUTH_HEADER_RE =
  /^(?:authorization|x-api-key|api-key|x-auth-token|x-access-token)$/i

export function normalizeOpenApiSecurity(
  raw: unknown,
): Array<Record<string, string[]>> | undefined {
  if (!Array.isArray(raw)) return undefined
  const out: Array<Record<string, string[]>> = []
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue
    const rec: Record<string, string[]> = {}
    for (const [scheme, scopes] of Object.entries(item as Record<string, unknown>)) {
      const cleanScheme = scheme.trim()
      if (!cleanScheme) continue
      rec[cleanScheme] = Array.isArray(scopes)
        ? scopes
            .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
            .map(s => s.trim())
        : []
    }
    out.push(rec)
  }
  return out
}

/**
 * Tolerant OpenAPI operation extraction for stored references whose text is truncated or carries a
 * redaction placeholder (JSON.parse then fails). Reads path keys, methods, declared parameters and
 * colon/brace path placeholders textually; no network and no semantics beyond the document itself.
 */
export interface TolerantOpenApiOperation {
  method: string
  pathTemplate: string
  params: Array<{ name: string; location: 'query' | 'json' | 'form' | 'path' | 'header' }>
}

/**
 * Page size for lossless full-store reads. `listEndpoints` falls back to 500 rows, which silently
 * truncates ingestion and probe-selection views on large surfaces; 1,000 keeps pages cheap.
 */
export const ENDPOINT_PAGE_SIZE = 1000

export type EndpointListFilter = NonNullable<Parameters<Store['listEndpoints']>[1]>

/**
 * One discovery phase's paged endpoint read. `considered` counts every stored row the phase saw,
 * `used` counts the rows that became planning input for that phase, and `truncated` is always false:
 * the read pages until a short page proves completeness, so no phase can be silently capped at the
 * store's default 500-row page.
 */
export type PagedReadMetric = {
  phase: string
  origin: string
  considered: number
  used: number
  truncated: boolean
  reads: number
  pages: number
}

/**
 * Read every endpoint matching `filter` through the store's stable (risk, coverage, id) ordering.
 * Pages until a short page proves the read is complete, so no fixed page cap can truncate a caller.
 */
export function listEndpointsPaged(
  storage: Pick<Store, 'listEndpoints'>,
  runId: string,
  filter?: EndpointListFilter,
  pageSize: number = ENDPOINT_PAGE_SIZE,
): EndpointRow[] {
  const limit = Math.max(1, Math.round(pageSize))
  const start = Math.max(0, Math.round(filter?.offset ?? 0))
  const out: EndpointRow[] = []
  for (let offset = start; ; offset += limit) {
    const rows = storage.listEndpoints(runId, { ...filter, limit, offset })
    out.push(...rows)
    if (rows.length < limit) break
  }
  return out
}
