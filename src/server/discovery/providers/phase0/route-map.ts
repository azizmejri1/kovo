/**
 * Route-map / manifest document harvesting (JSON route tables, nav configs, router manifests)
 * into method+path entries and parameter hints.
 */
import type { Store } from '../../../store.ts'
import { phase0Host } from './host.ts'
import {
  CSRF_PARAM_RE,
  OBJECT_ID_PARAM_RE,
  extractDynamicPathParams,
  isSafeParamName,
  normalizeDiscoveryTemplate,
} from './js-harvest.ts'
import {
  HTTP_VERBS,
  ROUTE_COLLECTION_KEYS,
  routeKeyTokens,
  type RouteMapEntry,
  type RouteMapParamHints,
  type RouteMapParseOptions,
} from './surface-catalog.ts'
import { parseJsonOrYaml } from './surface-parsers.ts'

/**
 * Expand configuration/route-map documents served by a single-page app into endpoint candidates.
 * Recognizes path-keyed method tables (`{"/api/x": {"get": {...}}}`), operation arrays
 * (`[{path, method, params}]`) and plain path arrays under route-ish keys. Bounded and shape-driven;
 * no application-specific literals.
 */
export function harvestRouteMapDocument(raw: unknown, maxEntries = 200): RouteMapEntry[] {
  const { capRouteMapEntryParams, capRouteMapWalkItems } = phase0Host()
  const out: RouteMapEntry[] = []
  const seen = new Set<string>()
  const push = (
    method: string,
    rawPath: string,
    params: RouteMapEntry['params'] = [],
    routeKey?: string,
  ): void => {
    const path = rawPath.trim()
    if (
      !path.startsWith('/') ||
      path.startsWith('//') ||
      path.length > 200 ||
      /[\r\n\0\\]/.test(path)
    )
      return
    const m = method.toUpperCase()
    if (!HTTP_VERBS.has(method.toLowerCase())) return
    const clean = path.split('?')[0] || '/'
    const key = `${m} ${clean}`
    if (seen.has(key) || out.length >= maxEntries) return
    seen.add(key)
    const entry: RouteMapEntry = { method: m, path: clean, params: capRouteMapEntryParams(params) }
    if (routeKey && !ROUTE_COLLECTION_KEYS.test(routeKey)) entry.key = routeKey
    out.push(entry)
  }
  const paramList = (node: unknown): RouteMapEntry['params'] => {
    const params: RouteMapEntry['params'] = []
    if (Array.isArray(node)) {
      for (const p of node) {
        if (typeof p === 'string' && /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(p))
          params.push({ name: p, location: 'query' })
        else if (p && typeof p === 'object') {
          const rec = p as Record<string, unknown>
          const name =
            typeof rec.name === 'string' ? rec.name : typeof rec.key === 'string' ? rec.key : null
          if (!name || !/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(name)) continue
          const loc = String(rec.in ?? rec.location ?? rec.where ?? '').toLowerCase()
          params.push({
            name,
            location: loc === 'path' ? 'path' : loc === 'body' ? 'json' : 'query',
          })
        }
      }
    } else if (node && typeof node === 'object') {
      for (const [name, value] of Object.entries(node as Record<string, unknown>)) {
        if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(name)) continue
        const type = String(
          (value && typeof value === 'object' ? (value as Record<string, unknown>).type : value) ??
            '',
        ).toLowerCase()
        params.push({ name, location: type === 'path' ? 'path' : 'json' })
      }
    }
    return params
  }
  const operationParams = (node: unknown): RouteMapEntry['params'] => {
    if (!node || typeof node !== 'object') return []
    const rec = node as Record<string, unknown>
    return [
      ...paramList(rec.parameters ?? rec.params ?? rec.query ?? rec.args ?? rec.fields),
      ...paramList(rec.body ?? rec.requestBody ?? rec.data ?? rec.payload),
    ]
  }
  const methodFrom = (value: unknown, fallbackKey?: string): string | null => {
    if (typeof value === 'string' && HTTP_VERBS.has(value.toLowerCase())) return value
    if (fallbackKey && HTTP_VERBS.has(fallbackKey.toLowerCase())) return fallbackKey
    return null
  }
  const walk = (node: unknown, depth: number, contextKey?: string): void => {
    if (depth > 6 || out.length >= maxEntries || !node) return
    if (Array.isArray(node)) {
      for (const item of capRouteMapWalkItems(node)) {
        if (
          typeof item === 'string' &&
          contextKey &&
          ROUTE_COLLECTION_KEYS.test(contextKey) &&
          item.startsWith('/')
        ) {
          push('GET', item)
          continue
        }
        if (!item || typeof item !== 'object') continue
        const rec = item as Record<string, unknown>
        const rawPath =
          typeof rec.path === 'string'
            ? rec.path
            : typeof rec.route === 'string'
              ? rec.route
              : typeof rec.url === 'string'
                ? rec.url
                : typeof rec.endpoint === 'string'
                  ? rec.endpoint
                  : null
        if (rawPath) {
          const method = methodFrom(rec.method ?? rec.verb ?? rec.type) ?? 'GET'
          push(method, rawPath, operationParams(rec), contextKey)
          continue
        }
        walk(item, depth + 1, contextKey)
      }
      return
    }
    if (typeof node !== 'object') return
    const rec = node as Record<string, unknown>
    // Path-keyed method table.
    for (const [key, value] of Object.entries(rec)) {
      if (!key.startsWith('/') || key.startsWith('//')) continue
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        const methods = Object.entries(value as Record<string, unknown>).filter(([k]) =>
          HTTP_VERBS.has(k.toLowerCase()),
        )
        if (methods.length > 0) {
          for (const [verb, op] of methods) push(verb, key, operationParams(op))
          continue
        }
      }
      push('GET', key)
    }
    for (const [key, value] of Object.entries(rec)) {
      if (key.startsWith('/')) continue
      // A single operation object: { path|route, method, params }.
      if (
        (key === 'path' || key === 'route' || key === 'url' || key === 'endpoint') &&
        typeof value === 'string' &&
        value.startsWith('/')
      ) {
        const method = methodFrom(rec.method ?? rec.verb ?? rec.type) ?? 'GET'
        push(method, value, operationParams(rec), contextKey)
        continue
      }
      walk(value, depth + 1, key)
    }
  }
  walk(raw, 0)
  return out
}

/** Collect logical->actual parameter dictionaries from a route-map/config document. */
export function harvestRouteMapParamHints(raw: unknown): RouteMapParamHints {
  const { capRouteMapHintParamList, capRouteMapHintWalkItems, capRouteMapParamHints } = phase0Host()
  const paramHints: string[] = []
  const paramMap: Record<string, string> = Object.create(null) as Record<string, string>
  let visited = 0
  const walk = (node: unknown, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > 6 || visited > 600) return
    visited += 1
    if (Array.isArray(node)) {
      for (const item of capRouteMapHintWalkItems(node)) walk(item, depth + 1)
      return
    }
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (/^(?:params|paramNames|paramMap|parameterNames)$/i.test(key)) {
        if (Array.isArray(value)) {
          for (const item of capRouteMapHintParamList(value)) {
            if (typeof item === 'string' && isSafeParamName(item)) paramHints.push(item)
          }
        } else if (value && typeof value === 'object') {
          for (const [logical, actual] of Object.entries(value as Record<string, unknown>)) {
            if (typeof actual !== 'string' || !isSafeParamName(actual.trim())) continue
            paramHints.push(actual.trim())
            if (isSafeParamName(logical.trim())) paramMap[logical.trim()] = actual.trim()
          }
        }
        continue
      }
      walk(value, depth + 1)
    }
  }
  walk(raw, 0)
  return { paramHints: capRouteMapParamHints([...new Set(paramHints)]), paramMap }
}

/** Persist endpoints/params harvested from a served route-map/config document. */
export function parseRouteMapDoc(
  rawBody: string,
  origin: string,
  storage: Store,
  runId: string,
  scopeRevision: number,
  dynamicPaths: Set<string>,
  dynamicParams: Set<string>,
  options?: RouteMapParseOptions,
): { endpoints: number; params: number } {
  const {
    STATIC_ASSET_RE,
    capRouteMapDocEntries,
    capRouteMapRankedHints,
    sanitizePathCandidate,
    scoreEndpointRisk,
  } = phase0Host()
  const doc = options && 'parsedDoc' in options ? options.parsedDoc : parseJsonOrYaml(rawBody)
  if (doc === null || typeof doc !== 'object') return { endpoints: 0, params: 0 }
  const root = doc as Record<string, unknown>
  if (typeof root.openapi === 'string' || typeof root.swagger === 'string')
    return { endpoints: 0, params: 0 }
  const entries = harvestRouteMapDocument(doc)
  const normalize = options?.normalizeTemplate ?? normalizeDiscoveryTemplate
  const hints = harvestRouteMapParamHints(doc)
  let endpoints = 0
  let params = 0
  const created: Array<{ id: string; key?: string; method: string; path: string }> = []
  const paramKeys = new Set<string>()
  const addParam = (
    endpointId: string,
    name: string,
    location: RouteMapEntry['params'][number]['location'],
  ) => {
    if (!isSafeParamName(name)) return
    const dedupe = `${endpointId}|${name}|${location}`
    if (paramKeys.has(dedupe)) return
    paramKeys.add(dedupe)
    storage.upsertEndpointParam({
      runId,
      endpointId,
      name,
      location,
      isCsrf: CSRF_PARAM_RE.test(name),
      isObjectId: location === 'path' || OBJECT_ID_PARAM_RE.test(name),
      source: 'route_map',
    })
    dynamicParams.add(name)
    params += 1
  }
  for (const entry of capRouteMapDocEntries(entries)) {
    const clean = sanitizePathCandidate(entry.path, origin)
    if (!clean || STATIC_ASSET_RE.test(clean)) continue
    const tmpl = normalize(clean)
    const ep = storage.upsertEndpoint({
      runId,
      scopeRevision,
      origin,
      method: entry.method,
      pathTemplate: tmpl,
      source: 'route_map',
      riskScore: scoreEndpointRisk(entry.method, tmpl),
    } as unknown as Parameters<Store['upsertEndpoint']>[0])
    endpoints += 1
    dynamicPaths.add(tmpl)
    created.push({
      id: ep.id,
      ...(entry.key ? { key: entry.key } : {}),
      method: entry.method,
      path: tmpl,
    })
    for (const pathParam of extractDynamicPathParams(entry.path))
      addParam(ep.id, pathParam.name, 'path')
    for (const p of entry.params) addParam(ep.id, p.name, p.location)
    if (entry.key && options?.bindings) {
      for (const binding of options.bindings.get(entry.key) ?? []) {
        const actual = hints.paramMap[binding.name] ?? binding.name
        addParam(ep.id, actual, binding.location)
      }
    }
  }
  // Attach logical->actual parameter hints to same-resource write/read routes by shared name tokens.
  const attachedHints = new Set<string>()
  const attachHint = (matchKey: string, actualName: string) => {
    if (attachedHints.has(actualName) || !isSafeParamName(actualName)) return
    dynamicParams.add(actualName)
    const hintTokens = new Set(routeKeyTokens(matchKey))
    if (hintTokens.size === 0) return
    attachedHints.add(actualName)
    const ranked = capRouteMapRankedHints(
      created
        .filter(ep => ep.key)
        .map(ep => ({
          ep,
          overlap: routeKeyTokens(ep.key ?? '').filter(token => hintTokens.has(token)).length,
        }))
        .filter(candidate => candidate.overlap > 0)
        .sort(
          (a, b) =>
            b.overlap - a.overlap ||
            (a.ep.method === 'GET' ? 1 : 0) - (b.ep.method === 'GET' ? 1 : 0) ||
            a.ep.path.length - b.ep.path.length,
        ),
    )
    for (const { ep } of ranked)
      addParam(ep.id, actualName, ep.method === 'GET' || ep.method === 'HEAD' ? 'query' : 'json')
  }
  const paramMapValues = new Set(Object.values(hints.paramMap))
  for (const [logical, actual] of Object.entries(hints.paramMap)) attachHint(logical, actual)
  for (const hint of hints.paramHints) if (!paramMapValues.has(hint)) attachHint(hint, hint)
  return { endpoints, params }
}
