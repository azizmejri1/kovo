/**
 * Structural harvesting of JSON/XHR responses: link targets, field names, record ids, request
 * shapes, `Allow` methods, and validation-error field hints.
 */
import { DISCOVERY_PARSE_CEILINGS } from '../../../run-safety-budgets.ts'
import { operationSuffixOf, transportPathOf } from '../../graph/nest-graphql-resolvers.ts'
import { phase0Host } from './host.ts'
import {
  hasPrototypePollutionSegment,
  isSafeParamName,
  type JsRequestParam,
  type JsRequestSpec,
} from './js-harvest.ts'
import { HTTP_METHOD_SET } from './param-provenance.ts'

/**
 * Standard GraphQL transport mounts (the server-library default `/graphql` and its API-prefixed form). Any other
 * mount is never hardcoded: it is derived per origin from the static route graph's canonical
 * `<mount>#gql:<kind>:<field>` operation routes (see `Phase0RunCtx.staticGraphqlMounts`).
 */
export const STANDARD_GRAPHQL_MOUNTS: readonly string[] = ['/graphql', '/api/graphql']

/** Record the transport mount of a declared GraphQL operation route (`/x#gql:query:f` -> `/x`) for one origin. */
export function noteDeclaredGraphqlMount(
  mounts: Map<string, Set<string>>,
  origin: string,
  pathTemplate: string,
): void {
  if (!operationSuffixOf(pathTemplate)) return
  const mount = transportPathOf(pathTemplate).replace(/\/+$/, '')
  if (!mount.startsWith('/') || mount.startsWith('//')) return
  const set = mounts.get(origin) ?? new Set<string>()
  set.add(mount)
  mounts.set(origin, set)
}

/** GraphQL mounts Phase 0 probes on one origin: the standard mounts plus every statically declared mount. */
export function graphqlSeedMounts(
  mounts: ReadonlyMap<string, ReadonlySet<string>>,
  origin: string,
): Set<string> {
  return new Set([...STANDARD_GRAPHQL_MOUNTS, ...(mounts.get(origin) ?? [])])
}
/** API-plane path prefixes whose JSON/link targets are surface (REST, versioned, GraphQL, tRPC). */
export const API_PLANE_PATH_RE = /^\/(?:api|rest|v\d|graphql|trpc)\//i
const GRAPHQL_BODY_RE =
  /"errors"\s*:\s*\[|"data"\s*:\s*[{n]|\bgraphql\b|must provide (?:a )?query|query (?:string )?(?:is )?missing/i

/**
 * Structural GraphQL transport evidence on a GET probe: a GraphQL error/data envelope or a GraphQL-server
 * "missing query" diagnostic. 5xx and HTML soft pages never count.
 */
export function looksLikeGraphqlResponse(ex: {
  readonly status: number
  readonly mediaType: string
  readonly body: string
}): boolean {
  if (ex.status >= 500 || /html/i.test(ex.mediaType)) return false
  return GRAPHQL_BODY_RE.test(ex.body.slice(0, DISCOVERY_PARSE_CEILINGS.graphqlEnvelopeSniffChars))
}

/**
 * Bounded walk of an authenticated JSON document collecting same-origin navigation targets
 * (HATEOAS `_links`/`href`, `next`, API paths) without treating arbitrary response fields as routes.
 */
export function extractJsonLinkTargets(rawBody: string, origin: string): string[] {
  const { JSON_LINK_KEYS, STATIC_ASSET_RE, capJsonLinkWalkItems, sanitizePathCandidate } =
    phase0Host()
  let doc: unknown
  try {
    doc = JSON.parse(rawBody) as unknown
  } catch {
    return []
  }
  const out = new Set<string>()
  let visited = 0
  const consider = (value: string) => {
    if (out.size >= 40 || value.length > 240) return
    if (!value.startsWith('/') && !value.startsWith(origin)) return
    const clean = sanitizePathCandidate(value, origin)
    if (!clean || clean === '/' || STATIC_ASSET_RE.test(clean)) return
    out.add(clean)
  }
  const walk = (node: unknown, key: string, depth: number): void => {
    if (visited > 700 || depth > 6 || out.size >= 40) return
    visited += 1
    if (typeof node === 'string') {
      if (JSON_LINK_KEYS.test(key) || API_PLANE_PATH_RE.test(node)) consider(node)
      return
    }
    if (!node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      for (const item of capJsonLinkWalkItems(node)) walk(item, key, depth + 1)
      return
    }
    for (const [childKey, value] of Object.entries(node as Record<string, unknown>))
      walk(value, childKey, depth + 1)
  }
  walk(doc, '', 0)
  return [...out]
}

/**
 * Field names visible in an authenticated JSON response. Used to seed request-body parameter
 * names for sibling write routes on the same resource (schema-observed, never invented).
 */
export function extractJsonFieldNames(rawBody: string, max = 24): string[] {
  const { RESPONSE_ONLY_FIELD_RE } = phase0Host()
  let doc: unknown
  try {
    doc = JSON.parse(rawBody) as unknown
  } catch {
    return []
  }
  const names: string[] = []
  const seen = new Set<string>()
  const responseOnly = RESPONSE_ONLY_FIELD_RE
  const push = (key: string) => {
    if (names.length >= max) return
    if (!isSafeParamName(key) || responseOnly.test(key)) return
    if (seen.has(key)) return
    seen.add(key)
    names.push(key)
  }
  const isScalar = (value: unknown): boolean =>
    typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean'
  const collectObject = (obj: Record<string, unknown>, depth: number) => {
    for (const [key, value] of Object.entries(obj)) {
      if (isScalar(value)) push(key)
      else if (depth < 1 && value && typeof value === 'object' && !Array.isArray(value)) {
        const nested = value as Record<string, unknown>
        // A resource wrapper such as {settings:{...}} contributes its leaf fields directly.
        for (const [nestedKey, nestedValue] of Object.entries(nested))
          if (isScalar(nestedValue)) push(nestedKey)
      }
    }
  }
  const collectItems = (value: unknown, depth: number) => {
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 3)) {
        if (item && typeof item === 'object' && !Array.isArray(item))
          collectObject(item as Record<string, unknown>, depth)
      }
      return
    }
    if (value && typeof value === 'object') collectObject(value as Record<string, unknown>, depth)
  }
  if (Array.isArray(doc)) collectItems(doc, 0)
  else if (doc && typeof doc === 'object') {
    const root = doc as Record<string, unknown>
    for (const envelope of ['items', 'data', 'results', 'rows', 'records']) {
      if (envelope in root) collectItems(root[envelope], 0)
    }
    collectObject(root, 0)
  }
  return names
}

/** Collect stable record identifiers from an API listing so sibling detail routes can be walked. */
export function extractJsonRecordIds(rawBody: string, max = 4): string[] {
  let doc: unknown
  try {
    doc = JSON.parse(rawBody) as unknown
  } catch {
    return []
  }
  const rows: Array<Record<string, unknown>> = []
  const collect = (value: unknown) => {
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 3)) {
        if (item && typeof item === 'object' && !Array.isArray(item))
          rows.push(item as Record<string, unknown>)
      }
    }
  }
  if (Array.isArray(doc)) collect(doc)
  else if (doc && typeof doc === 'object') {
    const root = doc as Record<string, unknown>
    for (const envelope of ['items', 'data', 'results', 'rows', 'records', 'list', 'values']) {
      if (envelope in root) collect(root[envelope])
    }
  }
  const preferred = ['ext_id', 'id', 'uuid', 'uid', 'key', 'ref', 'slug', 'name']
  const out: string[] = []
  const seen = new Set<string>()
  const pushValue = (value: unknown) => {
    if (out.length >= max) return
    if (typeof value !== 'string' && typeof value !== 'number') return
    const clean = String(value).trim()
    if (!clean || clean.length > 80 || !/^[A-Za-z0-9_.:@-]+$/.test(clean)) return
    if (seen.has(clean)) return
    seen.add(clean)
    out.push(clean)
  }
  for (const key of preferred) for (const row of rows) if (key in row) pushValue(row[key])
  for (const row of rows) {
    for (const [key, value] of Object.entries(row)) {
      if (/(?:^|_)(?:id|key|ref|slug)$/i.test(key)) pushValue(value)
    }
  }
  return out.slice(0, max)
}

/** Normalise a concrete request URL/body into endpoint + parameter shape (query/json/form/xml). */
export function inferXhrRequestShape(input: {
  url: string
  method?: string | null
  body?: string | null
  contentType?: string | null
}): JsRequestSpec | null {
  const { capXhrShapeParams } = phase0Host()
  const trimmedUrl = input.url.trim()
  if (!trimmedUrl) return null
  let parsed: URL
  try {
    parsed = new URL(trimmedUrl, 'http://kovo.invalid')
  } catch {
    return null
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
  const path = parsed.pathname
  if (!path.startsWith('/') || path.length > 240) return null
  const params: JsRequestParam[] = []
  const seen = new Set<string>()
  const push = (name: string, location: JsRequestParam['location']) => {
    if (!isSafeParamName(name)) return
    const dedupe = `${name}|${location}`
    if (seen.has(dedupe)) return
    seen.add(dedupe)
    params.push({ name, location })
  }
  for (const name of parsed.searchParams.keys()) push(name, 'query')
  const body = typeof input.body === 'string' ? input.body.trim() : ''
  if (body) {
    const contentType = (input.contentType ?? '').toLowerCase()
    if (body.startsWith('{') || body.startsWith('[') || contentType.includes('json')) {
      try {
        const parsedBody = JSON.parse(body) as unknown
        if (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
          for (const [key, value] of Object.entries(parsedBody as Record<string, unknown>)) {
            if (value && typeof value === 'object' && !Array.isArray(value)) {
              for (const [nestedKey, nestedValue] of Object.entries(
                value as Record<string, unknown>,
              )) {
                if (nestedValue === null || typeof nestedValue !== 'object')
                  push(`${key}.${nestedKey}`, 'json')
              }
            } else {
              push(key, 'json')
            }
          }
        }
      } catch {
        /* not JSON */
      }
    } else if (body.startsWith('<')) {
      const tags = [...body.matchAll(/<([A-Za-z_][\w.:-]{0,63})[^>]*>/g)]
        .map(match => match[1])
        .filter(tag => !/^(?:\?xml|request|root|envelope|body|kovo)$/i.test(tag))
      const last = tags[tags.length - 1]
      if (last) push(last, 'xml')
    } else if (/^[\w.-]+=[\s\S]*$/.test(body)) {
      try {
        for (const name of new URLSearchParams(body).keys()) push(name, 'form')
      } catch {
        /* ignore */
      }
    }
    if (contentType.includes('multipart/form-data')) {
      for (const match of body.matchAll(/name="([^"]{1,64})"/g)) push(match[1], 'form')
    }
  }
  const method = HTTP_METHOD_SET.has((input.method ?? '').toUpperCase())
    ? (input.method ?? 'GET').toUpperCase()
    : 'GET'
  return { method, path, params: capXhrShapeParams(params) }
}

/**
 * Allowed methods advertised by an OPTIONS response or a 405 rejection (`Allow: GET, POST`).
 * Passive: the header is read from a response recon already received.
 */
export function harvestAllowMethods(
  respHeaders: Record<string, string> | undefined | null,
): string[] {
  const { capAllowMethods } = phase0Host()
  if (!respHeaders) return []
  const raw = respHeaders.allow ?? respHeaders.Allow ?? ''
  if (!raw) return []
  return capAllowMethods([
    ...new Set(
      raw
        .split(',')
        .map(part => part.trim().toUpperCase())
        .filter(method => HTTP_METHOD_SET.has(method) && method !== 'OPTIONS' && method !== 'HEAD'),
    ),
  ])
}

/**
 * Field names named by a JSON RFC7807 / express-validator / class-validator style 400/422 body.
 * Used to learn a declared write/query schema from a validation error instead of guessing nouns.
 */
export function harvestValidationFieldHints(body: string): string[] {
  const { capValidationFieldHints, capValidationWalkItems } = phase0Host()
  const out = new Set<string>()
  const push = (raw: unknown) => {
    if (typeof raw !== 'string') return
    if (hasPrototypePollutionSegment(raw)) return
    const name = raw.split('.').pop()?.trim() ?? ''
    if (/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(name) && !hasPrototypePollutionSegment(name))
      out.add(name)
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    parsed = undefined
  }
  if (parsed && typeof parsed === 'object') {
    const walk = (node: unknown, depth: number): void => {
      if (depth > 3 || !node || typeof node !== 'object') return
      if (Array.isArray(node)) {
        for (const item of capValidationWalkItems(node)) walk(item, depth + 1)
        return
      }
      const record = node as Record<string, unknown>
      for (const key of ['field', 'property', 'param', 'name', 'path']) {
        if (typeof record[key] === 'string') push(record[key])
      }
      for (const key of ['errors', 'issues', 'details', 'violations', 'required', 'missing']) {
        if (Array.isArray(record[key])) walk(record[key], depth + 1)
      }
    }
    walk(parsed, 0)
  }
  for (const match of body.matchAll(
    /([A-Za-z_][A-Za-z0-9_-]{0,63})\s+(?:is required|required|must be provided|is missing|missing)/gi,
  )) {
    push(match[1])
  }
  return capValidationFieldHints([...out])
}
