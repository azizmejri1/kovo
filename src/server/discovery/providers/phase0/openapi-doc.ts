/**
 * OpenAPI / Swagger document parsing into Phase-0 operations, plus the tolerant operation
 * harvester for documents that fail strict parsing.
 */
import type { ParamLocation } from '../../../../domain.ts'
import type { Store } from '../../../store.ts'
import { phase0Host } from './host.ts'
import {
  CSRF_PARAM_RE,
  OBJECT_ID_PARAM_RE,
  hasPrototypePollutionSegment,
  hasUnexpandedJsTemplateArtifact,
  isSafeParamName,
  normalizeDiscoveryTemplate,
} from './js-harvest.ts'
import { deriveOpenApiAuthRequirement } from './runtime-catalogs.ts'
import {
  normalizeOpenApiSecurity,
  type ParsedOpenApiOperation,
  type TolerantOpenApiOperation,
} from './surface-catalog.ts'
import { parseJsonOrYaml } from './surface-parsers.ts'

/** Deployment path prefix every documented path is mounted under (empty when none). */
function resolveOpenApiBasePrefix(doc: Record<string, unknown>, origin: string): string {
  // OpenAPI `servers[].url` / Swagger 2 `basePath` may carry a deployment prefix.
  let basePrefix = ''
  if (Array.isArray(doc.servers) && doc.servers.length > 0) {
    const first = doc.servers[0]
    if (first && typeof first === 'object') {
      const rawUrl = (first as Record<string, unknown>).url
      if (typeof rawUrl === 'string' && !rawUrl.includes('{')) {
        try {
          const pathname = rawUrl.startsWith('/') ? rawUrl : new URL(rawUrl, origin).pathname
          basePrefix = pathname === '/' ? '' : pathname.replace(/\/+$/, '')
        } catch {
          /* ignore malformed server url */
        }
      }
    }
  } else if (
    typeof doc.basePath === 'string' &&
    doc.basePath.startsWith('/') &&
    doc.basePath !== '/'
  ) {
    basePrefix = doc.basePath.replace(/\/+$/, '')
  }
  return basePrefix
}

/** Document-level state and helpers shared by every operation of one parsed OpenAPI document. */
interface OpenApiOperationContext {
  mKey: string
  opVal: unknown
  rawPath: string
  pathTemplate: string
  pathLevelParams: unknown[]
  docDefaultSecurity: ReturnType<typeof normalizeOpenApiSecurity>
  origin: string
  storage: Store
  runId: string
  scopeRevision: number
  operations: ParsedOpenApiOperation[]
  isRecord: (value: unknown) => value is Record<string, unknown>
  resolveNode: (node: unknown, depth?: number) => Record<string, unknown> | null
  addParam: (
    endpointId: string,
    name: string,
    location: ParamLocation,
    inferredType?: string | null,
  ) => void
  addSchemaParams: (schemaNode: unknown, location: ParamLocation, endpointId: string) => void
  addParameterRecord: (rawParam: unknown, endpointId: string) => string | null
  countEndpoint: () => void
}

/** Upsert one documented path+method endpoint with its params and record its parsed operation. */
function parseOpenApiOperation(ctx: OpenApiOperationContext): void {
  const { capOpenApiDeclaredParams, capOpenApiTags, scoreEndpointRisk } = phase0Host()
  const {
    mKey,
    opVal,
    rawPath,
    pathTemplate,
    pathLevelParams,
    docDefaultSecurity,
    origin,
    storage,
    runId,
    scopeRevision,
    operations,
    isRecord,
    resolveNode,
    addParam,
    addSchemaParams,
    addParameterRecord,
    countEndpoint,
  } = ctx
  const method = mKey.toUpperCase()
  const op = resolveNode(opVal) ?? {}
  const opParams = [...pathLevelParams, ...(Array.isArray(op.parameters) ? op.parameters : [])]
  const effectiveSecurity =
    op.security !== undefined ? normalizeOpenApiSecurity(op.security) : docDefaultSecurity
  const authRequirement = deriveOpenApiAuthRequirement(effectiveSecurity, op, opParams, resolveNode)
  const operationId =
    typeof op.operationId === 'string' && op.operationId.trim()
      ? op.operationId.trim().slice(0, 120)
      : undefined
  const tags = Array.isArray(op.tags)
    ? capOpenApiTags(
        op.tags
          .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
          .map(t => t.trim()),
      )
    : undefined
  const ep = storage.upsertEndpoint({
    runId,
    scopeRevision,
    origin,
    method,
    pathTemplate,
    source: 'openapi',
    ...(authRequirement !== null ? { authRequirement } : {}),
    riskScore: scoreEndpointRisk(method, pathTemplate),
  })
  countEndpoint()
  const declared = new Set<string>()
  const requestBodyKeys: string[] = []
  const collectBodyKeys = (schemaNode: unknown, depth = 0): void => {
    if (depth > 2 || requestBodyKeys.length >= 24) return
    const schema = resolveNode(schemaNode)
    if (!schema) return
    if (isRecord(schema.properties)) {
      for (const key of Object.keys(schema.properties)) {
        if (key && !requestBodyKeys.includes(key) && requestBodyKeys.length < 24)
          requestBodyKeys.push(key)
      }
    }
    if (Array.isArray(schema.allOf)) {
      for (const branch of schema.allOf) collectBodyKeys(branch, depth + 1)
    }
  }
  for (const rawParam of opParams) {
    const rec = resolveNode(rawParam)
    const inRaw = typeof rec?.in === 'string' ? rec.in.toLowerCase() : ''
    if (inRaw === 'body' || inRaw === 'formdata') collectBodyKeys(rec?.schema ?? rec)
    const name = addParameterRecord(rawParam, ep.id)
    if (name) declared.add(name)
  }
  // OpenAPI 3 requestBody (JSON/XML/form/multipart), resolving local $refs.
  const reqBody = resolveNode(op.requestBody)
  const content = isRecord(reqBody?.content) ? (reqBody.content as Record<string, unknown>) : {}
  for (const [mediaType, mediaNode] of Object.entries(content)) {
    const lower = mediaType.toLowerCase()
    const location: ParamLocation | null = lower.includes('json')
      ? 'json'
      : lower.includes('xml')
        ? 'xml'
        : lower.includes('x-www-form-urlencoded') || lower.includes('multipart/form-data')
          ? 'form'
          : null
    if (!location) continue
    const media = resolveNode(mediaNode)
    if (!media) continue
    collectBodyKeys(media.schema)
    addSchemaParams(media.schema, location, ep.id)
  }
  // OpenAPI path template placeholders that were not declared as parameters.
  for (const match of rawPath.matchAll(/\{([A-Za-z_][A-Za-z0-9_-]{0,63})\}/g)) {
    const name = match[1]
    if (!name || declared.has(name)) continue
    declared.add(name)
    addParam(ep.id, name, 'path')
  }
  operations.push({
    method,
    pathTemplate,
    ...(operationId ? { operationId } : {}),
    ...(effectiveSecurity !== undefined ? { security: effectiveSecurity } : {}),
    ...(authRequirement !== null ? { authRequirement } : {}),
    ...(declared.size > 0 ? { parameters: capOpenApiDeclaredParams([...declared]) } : {}),
    ...(requestBodyKeys.length > 0 ? { requestBodyKeys } : {}),
    ...(tags && tags.length > 0 ? { tags } : {}),
  })
}

export function parseOpenApiDoc(
  rawBody: string,
  origin: string,
  storage: Store,
  runId: string,
  scopeRevision: number,
  dynamicPaths: Set<string>,
  dynamicParams: Set<string>,
  options?: { parsedDoc?: unknown },
): { endpoints: number; params: number; operations: ParsedOpenApiOperation[] } {
  const parsed = options && 'parsedDoc' in options ? options.parsedDoc : parseJsonOrYaml(rawBody)
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    return { endpoints: 0, params: 0, operations: [] }
  const doc = parsed as Record<string, unknown>
  const pathsObj = doc.paths
  if (!pathsObj || typeof pathsObj !== 'object' || Array.isArray(pathsObj))
    return { endpoints: 0, params: 0, operations: [] }
  let endpoints = 0
  let params = 0
  const operations: ParsedOpenApiOperation[] = []
  const validMethods = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options'])
  const docDefaultSecurity = normalizeOpenApiSecurity(doc.security)

  const basePrefix = resolveOpenApiBasePrefix(doc, origin)

  const isRecord = (value: unknown): value is Record<string, unknown> =>
    Boolean(value) && typeof value === 'object' && !Array.isArray(value)

  const resolvePointer = (ref: string): unknown => {
    if (!ref.startsWith('#/')) return undefined
    let cursor: unknown = doc
    for (const rawToken of ref.slice(2).split('/')) {
      const token = rawToken.replace(/~1/g, '/').replace(/~0/g, '~')
      if (!isRecord(cursor)) return undefined
      cursor = cursor[token]
    }
    return cursor
  }

  /** Dereference local `$ref` chains; sibling keys of a `$ref` override the target. */
  const resolveNode = (node: unknown, depth = 0): Record<string, unknown> | null => {
    if (depth > 8 || !isRecord(node)) return null
    const ref = typeof node.$ref === 'string' ? node.$ref : null
    if (!ref) return node
    const target = resolvePointer(ref)
    const resolved = resolveNode(target, depth + 1)
    const merged: Record<string, unknown> = { ...node }
    delete merged.$ref
    return resolved ? { ...resolved, ...merged } : Object.keys(merged).length > 0 ? merged : null
  }

  const addParam = (
    endpointId: string,
    name: string,
    location: ParamLocation,
    inferredType?: string | null,
  ) => {
    const clean = name.trim()
    if (!clean || !isSafeParamName(clean)) return
    storage.upsertEndpointParam({
      runId,
      endpointId,
      name: clean,
      location,
      inferredType: inferredType ?? null,
      isCsrf: CSRF_PARAM_RE.test(clean),
      isObjectId: location === 'path' || OBJECT_ID_PARAM_RE.test(clean),
      source: 'openapi',
    })
    dynamicParams.add(clean)
    params += 1
  }

  /** Flatten a schema (through $ref/allOf/oneOf/anyOf/items) into param names, bounded by depth. */
  const addSchemaParams = (
    schemaNode: unknown,
    location: ParamLocation,
    endpointId: string,
    prefix = '',
    level = 0,
    refStack: readonly string[] = [],
  ): void => {
    if (level > 2) return
    const ref = isRecord(schemaNode) && typeof schemaNode.$ref === 'string' ? schemaNode.$ref : null
    if (ref) {
      if (refStack.includes(ref)) return
      refStack = [...refStack, ref]
    }
    const schema = resolveNode(schemaNode)
    if (!schema) return
    const props: Record<string, unknown> = Object.create(null) as Record<string, unknown>
    const collectProps = (node: Record<string, unknown>, depth: number) => {
      if (depth > 3) return
      if (isRecord(node.properties)) {
        for (const [k, v] of Object.entries(node.properties)) {
          if (!hasPrototypePollutionSegment(k)) props[k] = v
        }
      }
      for (const composite of ['allOf']) {
        const list = node[composite]
        if (Array.isArray(list)) {
          for (const branch of list) {
            const resolved = resolveNode(branch)
            if (resolved) collectProps(resolved, depth + 1)
          }
        }
      }
      for (const composite of ['oneOf', 'anyOf']) {
        const list = node[composite]
        if (Array.isArray(list) && list.length > 0) {
          const resolved = resolveNode(list[0])
          if (resolved) collectProps(resolved, depth + 1)
        }
      }
      const typeName = typeof node.type === 'string' ? node.type.toLowerCase() : ''
      if (typeName === 'array') {
        const items = resolveNode(node.items)
        if (items) collectProps(items, depth + 1)
      }
    }
    collectProps(schema, 0)

    for (const [propName, propNode] of Object.entries(props)) {
      if (!propName || hasPrototypePollutionSegment(propName) || params >= 800) continue
      const propSchema = resolveNode(propNode) ?? {}
      const inferredType = typeof propSchema.type === 'string' ? propSchema.type : null
      const xmlName =
        location === 'xml' && isRecord(propSchema.xml) && typeof propSchema.xml.name === 'string'
          ? String(propSchema.xml.name).trim()
          : ''
      const name = location === 'xml' ? xmlName || propName : `${prefix}${propName}`
      addParam(endpointId, name, location, inferredType)
      if (location === 'xml') continue
      const typeName = typeof propSchema.type === 'string' ? propSchema.type.toLowerCase() : ''
      if (typeName === 'array') {
        const items = resolveNode(propSchema.items)
        if (items && isRecord(items.properties)) {
          addSchemaParams(
            items,
            location,
            endpointId,
            `${prefix}${propName}.0.`,
            level + 1,
            refStack,
          )
        }
        continue
      }
      if (isRecord(propSchema.properties)) {
        addSchemaParams(
          propSchema,
          location,
          endpointId,
          `${prefix}${propName}.`,
          level + 1,
          refStack,
        )
      }
    }
  }

  const addParameterRecord = (rawParam: unknown, endpointId: string): string | null => {
    const rec = resolveNode(rawParam)
    if (!rec) return null
    const name = typeof rec.name === 'string' ? rec.name.trim() : ''
    const inRaw = typeof rec.in === 'string' ? rec.in.toLowerCase() : ''
    if (inRaw === 'body' || inRaw === 'formdata') {
      const location: ParamLocation = inRaw === 'body' ? 'json' : 'form'
      addSchemaParams(rec.schema ?? rec, location, endpointId)
      if (!rec.schema && name)
        addParam(endpointId, name, location, typeof rec.type === 'string' ? rec.type : null)
      return name || null
    }
    if (!name) return null
    const location: ParamLocation =
      inRaw === 'path'
        ? 'path'
        : inRaw === 'header'
          ? 'header'
          : inRaw === 'cookie'
            ? 'cookie'
            : inRaw === 'query'
              ? 'query'
              : 'query'
    const schemaObj = resolveNode(rec.schema) ?? {}
    addParam(endpointId, name, location, typeof schemaObj.type === 'string' ? schemaObj.type : null)
    return name
  }

  for (const [rawPath, rawPathItem] of Object.entries(pathsObj as Record<string, unknown>)) {
    const pathItem = resolveNode(rawPathItem)
    if (!pathItem || hasUnexpandedJsTemplateArtifact(rawPath)) continue
    let leading = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
    if (basePrefix && leading !== basePrefix && !leading.startsWith(`${basePrefix}/`)) {
      leading = `${basePrefix}${leading}`
    }
    // Preserve OpenAPI {param} placeholders while still collapsing raw literal IDs if any appear
    const pathTemplate = leading.includes('{')
      ? leading.split('?')[0].replace(/\/{2,}/g, '/')
      : normalizeDiscoveryTemplate(leading)
    dynamicPaths.add(pathTemplate)
    const pathLevelParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : []
    for (const [mKey, opVal] of Object.entries(pathItem)) {
      if (!validMethods.has(mKey.toLowerCase())) continue
      parseOpenApiOperation({
        mKey,
        opVal,
        rawPath,
        pathTemplate,
        pathLevelParams,
        docDefaultSecurity,
        origin,
        storage,
        runId,
        scopeRevision,
        operations,
        isRecord,
        resolveNode,
        addParam,
        addSchemaParams,
        addParameterRecord,
        countEndpoint: () => {
          endpoints += 1
        },
      })
    }
  }
  return { endpoints, params, operations }
}

/**
 * Extract every operation a malformed/truncated reference textually exposes, without the ingestion
 * cap. A generous hard ceiling bounds pathological input; callers decide the real bound.
 */
function harvestTolerantOperationsUncapped(
  content: string,
  hardCeiling = 100_000,
): TolerantOpenApiOperation[] {
  const { tolerantOpenApiParamRe } = phase0Host()
  const pathKeyRe = /"(\/[A-Za-z0-9_\-{}\/.:$\[\]]{0,300})"\s*:\s*\{/g
  const matches = [...content.matchAll(pathKeyRe)]
  if (matches.length === 0) return []
  const out: TolerantOpenApiOperation[] = []
  for (let idx = 0; idx < matches.length && out.length < hardCeiling; idx += 1) {
    const match = matches[idx]!
    const rawPath = match[1]!
    if (!rawPath.startsWith('/') || rawPath.length > 300) continue
    const start = (match.index ?? 0) + match[0].length
    const end =
      idx + 1 < matches.length ? (matches[idx + 1]!.index ?? content.length) : content.length
    const block = content.slice(start, Math.min(end, start + 20_000))
    const methods = [
      ...new Set(
        [...block.matchAll(/"(get|post|put|patch|delete|head|options)"\s*:\s*\{/g)].map(m =>
          m[1]!.toUpperCase(),
        ),
      ),
    ]
    if (methods.length === 0) continue
    const pathTemplate = normalizeDiscoveryTemplate(rawPath)
    const params: TolerantOpenApiOperation['params'] = []
    const pushParam = (
      name: string,
      location: TolerantOpenApiOperation['params'][number]['location'],
    ) => {
      if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(name)) return
      if (params.some(p => p.name === name)) return
      params.push({ name, location })
    }
    for (const rawParam of block.matchAll(tolerantOpenApiParamRe())) {
      const location =
        rawParam[2] === 'formData' || rawParam[2] === 'form'
          ? 'form'
          : rawParam[2] === 'body'
            ? 'json'
            : rawParam[2] === 'header'
              ? 'header'
              : rawParam[2] === 'path'
                ? 'path'
                : 'query'
      pushParam(rawParam[1]!, location)
    }
    for (const placeholder of rawPath.matchAll(/[/{:]([A-Za-z_][A-Za-z0-9_]{0,63})(?:[}/]|$)/g)) {
      if (rawPath.includes(`:${placeholder[1]}`) || rawPath.includes(`{${placeholder[1]}}`)) {
        pushParam(placeholder[1]!, 'path')
      }
    }
    for (const method of methods) out.push({ method, pathTemplate, params })
  }
  return out
}

/**
 * Bounded tolerant harvest for malformed references. The cap exists so a redacted/truncated blob
 * cannot balloon ingestion; when it binds the caller logs it and treats the result as incomplete.
 */
export function harvestTolerantOpenApiOperations(
  content: string,
  maxOps: number = phase0Host().DEFAULT_TOLERANT_OP_CAP,
): TolerantOpenApiOperation[] {
  const ops = harvestTolerantOperationsUncapped(content)
  const cap = Number.isFinite(maxOps) ? Math.max(0, Math.round(maxOps)) : ops.length
  return ops.slice(0, cap)
}

/** Declared operation count a malformed reference exposes, uncapped, so callers can detect cap binding. */
export function countTolerantOpenApiOperations(content: string): number {
  return harvestTolerantOperationsUncapped(content).length
}
