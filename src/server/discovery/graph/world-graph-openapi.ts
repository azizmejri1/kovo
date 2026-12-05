/**
 * Bounded, schema-only OpenAPI/Swagger declared-operation projection for grey-box World Graph
 * snapshots and Round-0 LLM threat modeling (names/keys only — zero raw values, bodies, or secrets).
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { normalizeAuthScheme, resolveDeclaredAuthScheme } from '../../boundary/transport/route-binding.ts'

export interface WorldGraphDeclaredOperation {
  origin: string
  method: string
  pathTemplate: string
  authRequirement?: string
  /** Canonical auth scheme (`bearer`/`apiKey`/`cookie`/`oauth2`/`service`/...) resolved from declared security schemes when it differs from `authRequirement`. */
  authScheme?: string
  /** Declared `text/event-stream` response (SSE / event-stream route). */
  eventStream?: true
  params?: string[]
  bodyKeys?: string[]
  /** Declared operation name (GraphQL / multi-operation endpoints: `#fragment`, `x-operations`, or `operationId`). */
  operationName?: string
}

/** Parsed spec operation; `distinctName` keeps distinct GraphQL / multi-op entries on one path template. */
interface ParsedDeclaredOperation extends WorldGraphDeclaredOperation {
  distinctName?: string
}

export interface WorldGraphSpecInput {
  name: string
  kind: string
  origin?: string | null
  content: string
}

export interface WorldGraphEndpointSeed {
  origin: string
  method: string
  pathTemplate: string
  /** Discovery-observed auth requirement (endpoint `auth_requirement` column), normalized into `authScheme`. */
  authRequirement?: string | null
}

export interface WorldGraphEndpointParamSeed {
  origin?: string | null
  method?: string | null
  pathTemplate?: string | null
  name: string
}

const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const MAX_PARAMS_PER_OP = 8
const MAX_BODY_KEYS_PER_OP = 10
const DEFAULT_MAX_OPERATIONS = 2_000
const MIN_PER_ORIGIN_CAP = 48
const MAX_AUTO_OPERATIONS = 2_000
const MAX_OPERATION_NAMES_PER_OP = 12
/** Minimum share of each origin's quota reserved for read/discovery (GET/HEAD/OPTIONS) operations. */
const READ_DISCOVERY_QUOTA_RATIO = 0.45
const OPERATION_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$/
const NAMESPACE_SEGMENT_RE = /^(?:api|rest|public|internal|v\d+(?:\.\d+)?(?:[_-]?(?:alpha|beta|rc)\d*)?)$/i
const HIGH_VALUE_READ_SURFACE_RE = /\/(?:events?|streams?|sse|exports?|archives?|audits?|vaults?|tokens?|secrets?|artifacts?|downloads?|profiles?|caches?|feeds?|webhooks?|deliveries|callbacks?|jobs?|tasks?|runs?|sessions?|keys?|credentials?|bundles?|snapshots?)(?:\/|$)/i
const LOW_VALUE_PROBE_RE = /\/(?:health|healthz|ready|readyz|livez|metrics|ping|version)(?:\/|$)/i

function cleanToken(value: string, max: number): string {
  const flat = value.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, Math.max(0, max - 1)).trimEnd()}…`
}

function cleanOperationName(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const name = raw.trim()
  return OPERATION_NAME_RE.test(name) ? name : undefined
}

/** Split a raw spec path key into its route path and an optional declared `#operation` fragment. */
function splitPathFragment(rawPath: string): { path: string; fragmentName?: string } {
  const idx = rawPath.indexOf('#')
  if (idx < 0) return { path: rawPath }
  const fragmentName = cleanOperationName(rawPath.slice(idx + 1))
  return { path: rawPath.slice(0, idx) || '/', ...(fragmentName ? { fragmentName } : {}) }
}

/** Names declared via `x-operations` (string array, `[{ name }]` object array, or `{ name: {...} }` map). */
function extractXOperationNames(...sources: unknown[]): string[] {
  const names: string[] = []
  const push = (raw: unknown) => {
    const name = cleanOperationName(raw)
    if (name && !names.includes(name) && names.length < MAX_OPERATION_NAMES_PER_OP) names.push(name)
  }
  for (const source of sources) {
    if (Array.isArray(source)) {
      for (const item of source) {
        const rec = asRecord(item)
        push(rec ? (rec.name ?? rec.operationName ?? rec.operationId) : item)
      }
    } else {
      const rec = asRecord(source)
      if (rec) for (const key of Object.keys(rec)) push(key)
    }
  }
  return names
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null
}

function parseOrigin(raw: string | null | undefined): string | null {
  if (!raw) return null
  try {
    const url = new URL(raw.trim())
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : null
  } catch {
    return null
  }
}

function resolveRef(root: Record<string, unknown>, schema: unknown, depth = 0): Record<string, unknown> | null {
  const rec = asRecord(schema)
  if (!rec) return null
  if (typeof rec.$ref === 'string' && rec.$ref.startsWith('#/') && depth < 4) {
    const parts = rec.$ref.slice(2).split('/').map(p => p.replace(/~1/g, '/').replace(/~0/g, '~'))
    let cur: unknown = root
    for (const part of parts) {
      const obj = asRecord(cur)
      if (!obj || !(part in obj)) return rec
      cur = obj[part]
    }
    return resolveRef(root, cur, depth + 1) ?? rec
  }
  return rec
}

function extractSchemaPropertyKeys(root: Record<string, unknown>, schema: unknown, depth = 0): string[] {
  const rec = resolveRef(root, schema, depth)
  if (!rec) return []
  const keys: string[] = []
  const props = asRecord(rec.properties)
  if (props) {
    for (const key of Object.keys(props)) {
      const clean = cleanToken(key, 40)
      if (clean && !keys.includes(clean)) keys.push(clean)
      if (keys.length >= MAX_BODY_KEYS_PER_OP) return keys
    }
  }
  for (const combiner of ['allOf', 'oneOf', 'anyOf']) {
    const list = rec[combiner]
    if (!Array.isArray(list) || depth >= 3) continue
    for (const item of list) {
      for (const key of extractSchemaPropertyKeys(root, item, depth + 1)) {
        if (!keys.includes(key)) keys.push(key)
        if (keys.length >= MAX_BODY_KEYS_PER_OP) return keys
      }
    }
  }
  return keys
}

/** True when any declared response (or `produces`) advertises `text/event-stream`. */
function declaresEventStream(op: Record<string, unknown>): boolean {
  if (Array.isArray(op.produces) && op.produces.some(t => typeof t === 'string' && /text\/event-stream/i.test(t))) return true
  const responses = asRecord(op.responses)
  if (!responses) return false
  return Object.values(responses).some(r => Object.keys(asRecord(asRecord(r)?.content) ?? {}).some(t => /text\/event-stream/i.test(t)))
}

function extractAuthRequirement(opSecurity: unknown, rootSecurity: unknown): string | undefined {
  const raw = opSecurity !== undefined ? opSecurity : rootSecurity
  if (!Array.isArray(raw)) return undefined
  if (raw.length === 0) return 'none'
  const schemes: string[] = []
  for (const item of raw) {
    const rec = asRecord(item)
    if (!rec) continue
    const names = Object.keys(rec)
    if (names.length === 0) {
      if (!schemes.includes('optional')) schemes.push('optional')
      continue
    }
    for (const name of names) {
      const clean = cleanToken(name, 32)
      if (clean && !schemes.includes(clean)) schemes.push(clean)
    }
  }
  return schemes.length ? cleanToken(schemes.join('|'), 48) : undefined
}

function extractParamNames(root: Record<string, unknown>, ...lists: unknown[]): string[] {
  const names: string[] = []
  for (const list of lists) {
    if (!Array.isArray(list)) continue
    for (const item of list) {
      const rec = resolveRef(root, item)
      if (!rec || rec.in === 'body') continue
      const name = typeof rec.name === 'string' ? cleanToken(rec.name, 40) : ''
      if (name && !names.includes(name)) names.push(name)
      if (names.length >= MAX_PARAMS_PER_OP) return names
    }
  }
  return names
}

function extractOperationBodyKeys(root: Record<string, unknown>, op: Record<string, unknown>): string[] {
  const reqBody = resolveRef(root, op.requestBody)
  const content = asRecord(reqBody?.content)
  if (content) {
    const preferred = asRecord(content['application/json'])
      ?? asRecord(content['application/x-www-form-urlencoded'])
      ?? asRecord(Object.values(content)[0])
    const keys = extractSchemaPropertyKeys(root, preferred?.schema)
    if (keys.length) return keys
  }
  if (Array.isArray(op.parameters)) {
    for (const item of op.parameters) {
      const rec = resolveRef(root, item)
      if (rec?.in === 'body') {
        const keys = extractSchemaPropertyKeys(root, rec.schema)
        if (keys.length) return keys
      }
    }
  }
  return []
}

function extractYamlFallbackOperations(content: string, origin: string): ParsedDeclaredOperation[] {
  const lines = content.split(/\r?\n/)
  const ops: ParsedDeclaredOperation[] = []
  let inPaths = false
  let currentPath: string | null = null
  let currentFragment: string | undefined
  let pathIndent = -1
  let current: ParsedDeclaredOperation | null = null
  for (const line of lines) {
    if (!inPaths) {
      if (/^\s*paths\s*:\s*$/.test(line)) inPaths = true
      continue
    }
    if (/^\S/.test(line) && !/^\s*#/.test(line)) break
    const pathMatch = /^(\s+)['"]?(\/[^\s:'"]+)['"]?\s*:\s*$/.exec(line)
    if (pathMatch) {
      pathIndent = pathMatch[1]!.length
      const split = splitPathFragment(pathMatch[2]!)
      currentPath = normalizeRouteTemplate(split.path)
      currentFragment = split.fragmentName
      current = null
      continue
    }
    if (currentPath && pathIndent >= 0) {
      const methodMatch = /^(\s+)(get|post|put|patch|delete|head|options)\s*:\s*$/i.exec(line)
      if (methodMatch && methodMatch[1]!.length > pathIndent) {
        current = {
          origin,
          method: methodMatch[2]!.toUpperCase(),
          pathTemplate: currentPath,
          ...(currentFragment ? { operationName: currentFragment, distinctName: currentFragment } : {}),
        }
        ops.push(current)
        continue
      }
      const opIdMatch = /^\s+operationId\s*:\s*['"]?([A-Za-z_][A-Za-z0-9_.:-]{0,63})['"]?\s*$/.exec(line)
      if (current && opIdMatch && !current.operationName) current.operationName = opIdMatch[1]!
      const xOpsMatch = /^\s+x-operations\s*:\s*\[([^\]]*)\]\s*$/.exec(line)
      if (current && xOpsMatch) {
        const base: ParsedDeclaredOperation = current
        const names = extractXOperationNames(xOpsMatch[1]!.split(',').map(n => n.trim().replace(/^['"]|['"]$/g, '')))
        ops.splice(ops.indexOf(base), 1, ...(names.length ? names.map(name => ({ ...base, operationName: name, distinctName: name })) : [base]))
        current = null
      }
    }
  }
  return ops
}

function resolveSpecOrigin(
  spec: WorldGraphSpecInput,
  root: Record<string, unknown> | null,
  approved: ReadonlySet<string>,
  defaultOrigin: string,
): string {
  const explicit = parseOrigin(spec.origin)
  if (explicit) return explicit
  if (root && Array.isArray(root.servers)) {
    for (const srv of root.servers) {
      const rec = asRecord(srv)
      const srvOrigin = parseOrigin(typeof rec?.url === 'string' ? rec.url : null)
      if (srvOrigin && (approved.size === 0 || approved.has(srvOrigin))) return srvOrigin
    }
  }
  if (root && typeof root.host === 'string' && root.host.trim()) {
    const scheme = Array.isArray(root.schemes) && typeof root.schemes[0] === 'string' ? root.schemes[0] : 'https'
    const srvOrigin = parseOrigin(`${scheme}://${root.host.trim()}`)
    if (srvOrigin && (approved.size === 0 || approved.has(srvOrigin))) return srvOrigin
  }
  return defaultOrigin
}

function parseSpecOperations(
  spec: WorldGraphSpecInput,
  approved: ReadonlySet<string>,
  defaultOrigin: string,
): ParsedDeclaredOperation[] {
  const text = (spec.content ?? '').trim()
  if (!text) return []
  let root: Record<string, unknown> | null = null
  if (text.startsWith('{')) {
    try {
      root = asRecord(JSON.parse(text))
    } catch {
      root = null
    }
  }
  const origin = resolveSpecOrigin(spec, root, approved, defaultOrigin)
  if (!origin) return []
  if (!root) {
    const looksYamlOpenApi = /openapi|swagger/i.test(spec.kind) || /^\s*(?:openapi|swagger|paths)\s*:/m.test(text.slice(0, 2000))
    if (looksYamlOpenApi && !text.startsWith('{')) return extractYamlFallbackOperations(text, origin)
    // Fallback for JSON OpenAPI specs partially mangled by storage redaction (e.g. `token":{...}`).
    const recovered: ParsedDeclaredOperation[] = []
    const pathBlockRe = /"(\/[A-Za-z0-9_\-.~:{}[\]/#]+)"\s*:\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)/g
    let match: RegExpExecArray | null
    while ((match = pathBlockRe.exec(text)) !== null) {
      const split = splitPathFragment(match[1]!)
      const pathTemplate = normalizeRouteTemplate(split.path)
      const methodRe = /"(get|post|put|patch|delete|head|options)"\s*:\s*\{/gi
      let m: RegExpExecArray | null
      while ((m = methodRe.exec(match[2]!)) !== null) {
        recovered.push({
          origin,
          method: m[1]!.toUpperCase(),
          pathTemplate,
          ...(split.fragmentName ? { operationName: split.fragmentName, distinctName: split.fragmentName } : {}),
        })
      }
    }
    return recovered
  }
  const paths = asRecord(root.paths)
  if (!paths) return []
  const ops: ParsedDeclaredOperation[] = []
  for (const [rawPath, rawItem] of Object.entries(paths)) {
    if (!rawPath.startsWith('/')) continue
    const pathItem = asRecord(rawItem)
    if (!pathItem) continue
    const split = splitPathFragment(rawPath)
    const pathTemplate = normalizeRouteTemplate(split.path)
    // Raw keys that collapse onto one template (`#op`, `?op=`) keep their declared name as a distinct entry.
    const collapsesOnTemplate = split.fragmentName !== undefined || rawPath.includes('?')
    for (const [rawMethod, rawOp] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase()
      if (!HTTP_METHODS.has(method)) continue
      const op = asRecord(rawOp)
      if (!op) continue
      const authRequirement = extractAuthRequirement(op.security, root.security)
      const authScheme = resolveDeclaredAuthScheme(authRequirement, asRecord(asRecord(root.components)?.securitySchemes) ?? asRecord(root.securityDefinitions))
      const params = extractParamNames(root, pathItem.parameters, op.parameters)
      const bodyKeys = extractOperationBodyKeys(root, op)
      const base: ParsedDeclaredOperation = {
        origin,
        method,
        pathTemplate,
        ...(authRequirement ? { authRequirement } : {}),
        ...(authScheme && authScheme !== authRequirement ? { authScheme } : {}),
        ...(declaresEventStream(op) ? { eventStream: true as const } : {}),
        ...(params.length ? { params } : {}),
        ...(bodyKeys.length ? { bodyKeys } : {}),
      }
      const xOperations = extractXOperationNames(op['x-operations'], pathItem['x-operations'])
      if (xOperations.length) {
        for (const name of xOperations) ops.push({ ...base, operationName: name, distinctName: name })
        continue
      }
      const operationName = split.fragmentName ?? cleanOperationName(op.operationId)
      ops.push({
        ...base,
        ...(operationName ? { operationName } : {}),
        ...(operationName && collapsesOnTemplate ? { distinctName: operationName } : {}),
      })
    }
  }
  return ops
}

function operationPriority(op: WorldGraphDeclaredOperation): number {
  const isMutating = MUTATING_METHODS.has(op.method)
  const isHighValueRead = !isMutating && HIGH_VALUE_READ_SURFACE_RE.test(op.pathTemplate)
  const isLowValueProbe = !isMutating && !isHighValueRead && LOW_VALUE_PROBE_RE.test(op.pathTemplate)
  return (isMutating ? 20 : 0)
    + (op.bodyKeys?.length ? 12 : 0)
    + (op.params?.length ? 8 : 0)
    + (op.authRequirement ? 5 : 0)
    + (op.pathTemplate.includes(':') ? 6 : 0)
    + (isHighValueRead ? 6 : 0)
    - (isLowValueProbe ? 4 : 0)
}

function compareOperations(a: WorldGraphDeclaredOperation, b: WorldGraphDeclaredOperation): number {
  return operationPriority(b) - operationPriority(a)
    || a.origin.localeCompare(b.origin)
    || a.pathTemplate.localeCompare(b.pathTemplate)
    || a.method.localeCompare(b.method)
    || (a.operationName ?? '').localeCompare(b.operationName ?? '')
}

/**
 * Normalized 1-2 segment resource prefix (`/v1/search`, `/api/records`, `/api/events`): leading
 * namespace/version segments are kept but not counted, and the prefix stops at the first path parameter.
 */
export function declaredOperationResourcePrefix(pathTemplate: string): string {
  const out: string[] = []
  let resourceSegments = 0
  for (const seg of pathTemplate.split('/').filter(Boolean)) {
    if (seg.startsWith(':') || resourceSegments >= 2) break
    out.push(seg.toLowerCase())
    if (!(resourceSegments === 0 && NAMESPACE_SEGMENT_RE.test(seg))) resourceSegments += 1
  }
  return `/${out.join('/')}`
}

/** Round-robin across distinct resource prefixes (each prefix bucket priority-desc, then lexicographic). */
function roundRobinByResourcePrefix(ops: readonly WorldGraphDeclaredOperation[]): WorldGraphDeclaredOperation[] {
  const buckets = new Map<string, WorldGraphDeclaredOperation[]>()
  for (const op of [...ops].sort(compareOperations)) {
    const prefix = declaredOperationResourcePrefix(op.pathTemplate)
    const bucket = buckets.get(prefix)
    if (bucket) bucket.push(op)
    else buckets.set(prefix, [op])
  }
  // Map insertion order follows the highest-priority member of each prefix (deterministic).
  const lanes = [...buckets.values()]
  const out: WorldGraphDeclaredOperation[] = []
  for (let i = 0; out.length < ops.length; i += 1) {
    for (const lane of lanes) if (lane[i]) out.push(lane[i]!)
  }
  return out
}

/** Fair water-filling: even per-origin shares, redistributing surplus from smaller origins to larger ones. */
function allocateOriginQuotas(sizes: readonly number[], cap: number): number[] {
  const quotas = sizes.map(() => 0)
  let remaining = cap
  let active = sizes.flatMap((size, idx) => (size > 0 ? [idx] : []))
  while (remaining > 0 && active.length > 0) {
    const share = Math.floor(remaining / active.length)
    let extra = remaining % active.length
    let distributed = 0
    const next: number[] = []
    for (const idx of active) {
      const want = share + (extra > 0 ? 1 : 0)
      if (extra > 0) extra -= 1
      const give = Math.min(want, sizes[idx]! - quotas[idx]!)
      quotas[idx]! += give
      distributed += give
      if (quotas[idx]! < sizes[idx]!) next.push(idx)
    }
    if (distributed === 0) break
    remaining -= distributed
    active = next
  }
  return quotas
}

/** Interleave two ordered lists so any downstream prefix truncation keeps both buckets represented. */
function interleave<T>(a: readonly T[], b: readonly T[]): T[] {
  const out: T[] = []
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    if (a[i] !== undefined) out.push(a[i]!)
    if (b[i] !== undefined) out.push(b[i]!)
  }
  return out
}

/**
 * Balanced declared-operation selector: per-origin fair quotas, then within each origin's quota `Q`
 * reserve >= 45% (`ceil(Q * 0.45)`) for read/discovery operations (round-robin across distinct resource
 * prefixes so parameterless GET stream/SSE/event/export/audit/discovery routes are never starved by
 * POST/PATCH routes), fill the rest with mutating operations, and backfill leftover slots from whichever
 * bucket remains.
 */
export function selectBalancedDeclaredOperations(
  ops: readonly WorldGraphDeclaredOperation[],
  cap: number,
): WorldGraphDeclaredOperation[] {
  const limit = Math.max(0, Math.floor(cap))
  const byOrigin = new Map<string, WorldGraphDeclaredOperation[]>()
  for (const op of ops) {
    const list = byOrigin.get(op.origin)
    if (list) list.push(op)
    else byOrigin.set(op.origin, [op])
  }
  const origins = [...byOrigin.keys()].sort()
  const quotas = allocateOriginQuotas(origins.map(origin => byOrigin.get(origin)!.length), limit)
  const perOrigin = origins.map((origin, idx) => {
    const quota = quotas[idx]!
    const list = byOrigin.get(origin)!
    const reads = roundRobinByResourcePrefix(list.filter(op => !MUTATING_METHODS.has(op.method)))
    const writes = roundRobinByResourcePrefix(list.filter(op => MUTATING_METHODS.has(op.method)))
    const reservedReads = Math.min(reads.length, Math.ceil(quota * READ_DISCOVERY_QUOTA_RATIO))
    const writeTake = Math.min(writes.length, quota - reservedReads)
    const readTake = Math.min(reads.length, quota - writeTake)
    return interleave(writes.slice(0, writeTake), reads.slice(0, readTake))
  })
  const out: WorldGraphDeclaredOperation[] = []
  for (let i = 0; out.length < limit && perOrigin.some(list => i < list.length); i += 1) {
    for (const list of perOrigin) if (list[i] && out.length < limit) out.push(list[i]!)
  }
  return out
}

/**
 * Project a bounded, schema-only declared-operation catalog from stored OpenAPI/Swagger specs
 * and discovered endpoints across approved origins (never raw payloads, bodies, or credentials).
 */
export function extractDeclaredOperations(input: {
  specs?: readonly WorldGraphSpecInput[]
  endpoints?: readonly WorldGraphEndpointSeed[]
  endpointParams?: readonly WorldGraphEndpointParamSeed[]
  approvedOrigins?: readonly string[]
  maxOperations?: number
}): WorldGraphDeclaredOperation[] {
  const approved = new Set(input.approvedOrigins ?? [])
  const inScope = (origin: string) => Boolean(origin) && (approved.size === 0 || approved.has(origin))
  const defaultOrigin = input.approvedOrigins?.[0] ?? input.endpoints?.[0]?.origin ?? ''
  const byKey = new Map<string, WorldGraphDeclaredOperation>()
  const baseKey = (origin: string, method: string, pathTemplate: string) => `${origin}|${method}|${pathTemplate}`

  const mergeOp = (op: ParsedDeclaredOperation) => {
    if (!inScope(op.origin)) return
    const method = op.method.toUpperCase()
    if (!HTTP_METHODS.has(method)) return
    const pathTemplate = normalizeRouteTemplate(op.pathTemplate)
    const key = `${baseKey(op.origin, method, pathTemplate)}${op.distinctName ? `#${op.distinctName}` : ''}`
    const prev = byKey.get(key)
    if (!prev) {
      byKey.set(key, {
        origin: op.origin,
        method,
        pathTemplate,
        ...(op.authRequirement ? { authRequirement: op.authRequirement } : {}),
        ...(op.authScheme ? { authScheme: op.authScheme } : {}),
        ...(op.eventStream ? { eventStream: true as const } : {}),
        ...(op.params?.length ? { params: [...new Set(op.params)].slice(0, MAX_PARAMS_PER_OP) } : {}),
        ...(op.bodyKeys?.length ? { bodyKeys: [...new Set(op.bodyKeys)].slice(0, MAX_BODY_KEYS_PER_OP) } : {}),
        ...(op.operationName ? { operationName: op.operationName } : {}),
      })
      return
    }
    const params = [...new Set([...(prev.params ?? []), ...(op.params ?? [])])].slice(0, MAX_PARAMS_PER_OP)
    const bodyKeys = [...new Set([...(prev.bodyKeys ?? []), ...(op.bodyKeys ?? [])])].slice(0, MAX_BODY_KEYS_PER_OP)
    const operationName = prev.operationName ?? op.operationName
    byKey.set(key, {
      ...prev,
      ...(prev.authRequirement || op.authRequirement ? { authRequirement: prev.authRequirement ?? op.authRequirement } : {}),
      ...(prev.authScheme || op.authScheme ? { authScheme: prev.authScheme ?? op.authScheme } : {}),
      ...(prev.eventStream || op.eventStream ? { eventStream: true as const } : {}),
      ...(params.length ? { params } : {}),
      ...(bodyKeys.length ? { bodyKeys } : {}),
      ...(operationName ? { operationName } : {}),
    })
  }

  for (const spec of input.specs ?? []) {
    for (const op of parseSpecOperations(spec, approved, defaultOrigin)) mergeOp(op)
  }
  // Templates already declared as distinct named operations (e.g. `/graphql#op`) absorb unnamed duplicates.
  const namedTemplates = new Set([...byKey.entries()]
    .filter(([key, op]) => key !== baseKey(op.origin, op.method, op.pathTemplate))
    .map(([, op]) => baseKey(op.origin, op.method, op.pathTemplate)))
  for (const ep of input.endpoints ?? []) {
    const method = ep.method.toUpperCase()
    if (namedTemplates.has(baseKey(ep.origin, method, normalizeRouteTemplate(ep.pathTemplate)))) continue
    const authScheme = normalizeAuthScheme(ep.authRequirement)
    mergeOp({ origin: ep.origin, method, pathTemplate: ep.pathTemplate, ...(authScheme ? { authScheme } : {}) })
  }
  for (const param of input.endpointParams ?? []) {
    if (!param.origin || !param.method || !param.pathTemplate || !param.name) continue
    const key = baseKey(param.origin, param.method.toUpperCase(), normalizeRouteTemplate(param.pathTemplate))
    const existing = byKey.get(key)
    if (!existing) continue
    const clean = cleanToken(param.name, 40)
    if (!clean) continue
    const params = [...new Set([...(existing.params ?? []), clean])].slice(0, MAX_PARAMS_PER_OP)
    byKey.set(key, { ...existing, params })
  }

  const values = [...byKey.values()]
  const originCount = new Set(values.map(op => op.origin)).size
  const autoCap = Math.min(MAX_AUTO_OPERATIONS, Math.max(DEFAULT_MAX_OPERATIONS, originCount * MIN_PER_ORIGIN_CAP))
  const cap = Math.max(1, Math.floor(input.maxOperations ?? autoCap))
  return selectBalancedDeclaredOperations(values, cap)
}
