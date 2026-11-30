/**
 * Bounded, schema-only OpenAPI/Swagger declared-operation projection for grey-box World Graph
 * snapshots and Round-0 LLM threat modeling (names/keys only — zero raw values, bodies, or secrets).
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'

export interface WorldGraphDeclaredOperation {
  origin: string
  method: string
  pathTemplate: string
  authRequirement?: string
  params?: string[]
  bodyKeys?: string[]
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
const DEFAULT_MAX_OPERATIONS = 64

function cleanToken(value: string, max: number): string {
  const flat = value.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, Math.max(0, max - 1)).trimEnd()}…`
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

function extractYamlFallbackOperations(content: string, origin: string): WorldGraphDeclaredOperation[] {
  const lines = content.split(/\r?\n/)
  const ops: WorldGraphDeclaredOperation[] = []
  let inPaths = false
  let currentPath: string | null = null
  let pathIndent = -1
  for (const line of lines) {
    if (!inPaths) {
      if (/^\s*paths\s*:\s*$/.test(line)) inPaths = true
      continue
    }
    if (/^\S/.test(line) && !/^\s*#/.test(line)) break
    const pathMatch = /^(\s+)(\/[^\s:]+)\s*:\s*$/.exec(line)
    if (pathMatch) {
      pathIndent = pathMatch[1]!.length
      currentPath = normalizeRouteTemplate(pathMatch[2]!)
      continue
    }
    if (currentPath && pathIndent >= 0) {
      const methodMatch = /^(\s+)(get|post|put|patch|delete|head|options)\s*:\s*$/i.exec(line)
      if (methodMatch && methodMatch[1]!.length > pathIndent) {
        ops.push({ origin, method: methodMatch[2]!.toUpperCase(), pathTemplate: currentPath })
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
): WorldGraphDeclaredOperation[] {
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
    const recovered: WorldGraphDeclaredOperation[] = []
    const pathBlockRe = /"(\/[A-Za-z0-9_\-.~:{}[\]/]+)"\s*:\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)/g
    let match: RegExpExecArray | null
    while ((match = pathBlockRe.exec(text)) !== null) {
      const pathTemplate = normalizeRouteTemplate(match[1]!)
      const methodRe = /"(get|post|put|patch|delete|head|options)"\s*:\s*\{/gi
      let m: RegExpExecArray | null
      while ((m = methodRe.exec(match[2]!)) !== null) {
        recovered.push({ origin, method: m[1]!.toUpperCase(), pathTemplate })
      }
    }
    return recovered
  }
  const paths = asRecord(root.paths)
  if (!paths) return []
  const ops: WorldGraphDeclaredOperation[] = []
  for (const [rawPath, rawItem] of Object.entries(paths)) {
    if (!rawPath.startsWith('/')) continue
    const pathItem = asRecord(rawItem)
    if (!pathItem) continue
    const pathTemplate = normalizeRouteTemplate(rawPath)
    for (const [rawMethod, rawOp] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase()
      if (!HTTP_METHODS.has(method)) continue
      const op = asRecord(rawOp)
      if (!op) continue
      const authRequirement = extractAuthRequirement(op.security, root.security)
      const params = extractParamNames(root, pathItem.parameters, op.parameters)
      const bodyKeys = extractOperationBodyKeys(root, op)
      ops.push({
        origin,
        method,
        pathTemplate,
        ...(authRequirement ? { authRequirement } : {}),
        ...(params.length ? { params } : {}),
        ...(bodyKeys.length ? { bodyKeys } : {}),
      })
    }
  }
  return ops
}

function operationPriority(op: WorldGraphDeclaredOperation): number {
  return (MUTATING_METHODS.has(op.method) ? 20 : 0)
    + (op.bodyKeys?.length ? 12 : 0)
    + (op.params?.length ? 8 : 0)
    + (op.authRequirement ? 5 : 0)
    + (op.pathTemplate.includes(':') ? 6 : 0)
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

  const mergeOp = (op: WorldGraphDeclaredOperation) => {
    if (!inScope(op.origin)) return
    const method = op.method.toUpperCase()
    if (!HTTP_METHODS.has(method)) return
    const pathTemplate = normalizeRouteTemplate(op.pathTemplate)
    const key = `${op.origin}|${method}|${pathTemplate}`
    const prev = byKey.get(key)
    if (!prev) {
      byKey.set(key, {
        origin: op.origin,
        method,
        pathTemplate,
        ...(op.authRequirement ? { authRequirement: op.authRequirement } : {}),
        ...(op.params?.length ? { params: [...new Set(op.params)].slice(0, MAX_PARAMS_PER_OP) } : {}),
        ...(op.bodyKeys?.length ? { bodyKeys: [...new Set(op.bodyKeys)].slice(0, MAX_BODY_KEYS_PER_OP) } : {}),
      })
      return
    }
    const params = [...new Set([...(prev.params ?? []), ...(op.params ?? [])])].slice(0, MAX_PARAMS_PER_OP)
    const bodyKeys = [...new Set([...(prev.bodyKeys ?? []), ...(op.bodyKeys ?? [])])].slice(0, MAX_BODY_KEYS_PER_OP)
    byKey.set(key, {
      ...prev,
      ...(prev.authRequirement || op.authRequirement ? { authRequirement: prev.authRequirement ?? op.authRequirement } : {}),
      ...(params.length ? { params } : {}),
      ...(bodyKeys.length ? { bodyKeys } : {}),
    })
  }

  for (const spec of input.specs ?? []) {
    for (const op of parseSpecOperations(spec, approved, defaultOrigin)) mergeOp(op)
  }
  for (const ep of input.endpoints ?? []) {
    mergeOp({ origin: ep.origin, method: ep.method, pathTemplate: ep.pathTemplate })
  }
  for (const param of input.endpointParams ?? []) {
    if (!param.origin || !param.method || !param.pathTemplate || !param.name) continue
    const key = `${param.origin}|${param.method.toUpperCase()}|${normalizeRouteTemplate(param.pathTemplate)}`
    const existing = byKey.get(key)
    if (!existing) continue
    const clean = cleanToken(param.name, 40)
    if (!clean) continue
    const params = [...new Set([...(existing.params ?? []), clean])].slice(0, MAX_PARAMS_PER_OP)
    byKey.set(key, { ...existing, params })
  }

  const cap = Math.max(1, Math.floor(input.maxOperations ?? DEFAULT_MAX_OPERATIONS))
  return [...byKey.values()]
    .sort((a, b) => operationPriority(b) - operationPriority(a)
      || a.origin.localeCompare(b.origin)
      || a.pathTemplate.localeCompare(b.pathTemplate)
      || a.method.localeCompare(b.method))
    .slice(0, cap)
}
