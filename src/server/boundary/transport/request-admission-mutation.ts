/**
 * Method / GraphQL / JSON-RPC mutation classification for request admission (H-3 parity, never regex-only).
 * The facade-pinned strict JSON validator is injected via `RequestMutationHost` (split from `request-admission.ts`).
 */
import {
  detectMethodOverride,
  isReadOnlyHttpMethod,
  isVerifiedReadOnlyGraphqlQuery,
} from '../../core/scope/policy.ts'
import type {
  JsonRpcInspection,
  RequestMutationClassification,
  RequestMutationHost,
  RequestMutationKind,
} from './request-admission-types.ts'
import type { MultipartBodyPart } from './approval-judge.ts'

const JSONRPC_READ_METHOD_RE =
  /^(?:[a-z][a-z0-9_-]*[./:])?(?:get|list|read|find|fetch|query|search|describe|inspect|show|view|check|ping|health|status|version|info|echo)(?:[A-Z_].*)?$/
const JSONRPC_DESTRUCTIVE_METHOD_RE =
  /(?:^|[./:_-])(?:delete|destroy|drop|purge|wipe|truncate|remove|revoke|reset|exec|eval|shell|shutdown|kill|nuke)(?:$|[./:_-]|[A-Z])/i

/**
 * Strictly parses a JSON-RPC 2.0 single or batch payload without regex-only body sniffing.
 * Duplicate keys, escaped envelope keys, mixed batches, or malformed frames fail closed.
 */
export function inspectJsonRpcPayloadWith(
  host: RequestMutationHost,
  body: string | null | undefined,
  headers?: Record<string, string>,
): JsonRpcInspection {
  const empty: JsonRpcInspection = {
    isJsonRpc: false,
    malformed: false,
    methods: [],
    hasDestructiveMethod: false,
    hasMutationMethod: false,
    allReadNamed: false,
  }
  const trimmed = (body ?? '').trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return empty

  const contentType = headerLookup(headers, 'content-type').toLowerCase()
  const contentEncoding = headerLookup(headers, 'content-encoding').trim()
  if (contentEncoding && !/^identity$/i.test(contentEncoding)) return empty
  if (contentType && !contentType.includes('json')) return empty

  const looksJsonRpcHint = /"jsonrpc"|"\\u006a/i.test(trimmed)
  if (!host.validateStrictJsonValue(trimmed)) {
    return looksJsonRpcHint
      ? { ...empty, isJsonRpc: true, malformed: true, hasMutationMethod: true }
      : empty
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return looksJsonRpcHint
      ? { ...empty, isJsonRpc: true, malformed: true, hasMutationMethod: true }
      : empty
  }

  const items = Array.isArray(parsed) ? parsed : [parsed]
  if (items.length === 0) return empty

  const hasAnyJsonRpcField = items.some(
    item => item !== null && typeof item === 'object' && !Array.isArray(item) && 'jsonrpc' in item,
  )
  if (!hasAnyJsonRpcField) return empty

  const methods: string[] = []
  let malformed = false
  let hasDestructiveMethod = false
  let hasMutationMethod = false

  for (const item of items) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      malformed = true
      hasMutationMethod = true
      continue
    }
    const rec = item as Record<string, unknown>
    if (rec.jsonrpc !== '2.0' || typeof rec.method !== 'string' || !rec.method.trim()) {
      malformed = true
      hasMutationMethod = true
      continue
    }
    const rpcMethod = rec.method.trim()
    methods.push(rpcMethod)
    if (JSONRPC_DESTRUCTIVE_METHOD_RE.test(rpcMethod)) {
      hasDestructiveMethod = true
      hasMutationMethod = true
    } else if (!JSONRPC_READ_METHOD_RE.test(rpcMethod)) {
      // Fail-closed: unknown JSON-RPC methods are treated as mutating.
      hasMutationMethod = true
    }
  }

  return {
    isJsonRpc: true,
    malformed,
    methods,
    hasDestructiveMethod,
    hasMutationMethod,
    allReadNamed: !malformed && methods.length > 0 && !hasMutationMethod && !hasDestructiveMethod,
  }
}

function headerLookup(headers: Record<string, string> | undefined, name: string): string {
  return headers?.[name.toLowerCase()] ?? ''
}

function isGraphqlPathCandidate(pathAndQuery: string): boolean {
  const pathname = (pathAndQuery.split('?')[0] ?? pathAndQuery).split('#')[0] ?? ''
  const segments = pathname.split('/').filter(Boolean)
  return segments.length > 0 && segments[segments.length - 1]!.toLowerCase() === 'graphql'
}

export function classifyRequestMutationWith(
  host: RequestMutationHost,
  input: {
    origin?: string | undefined
    method: string
    pathAndQuery: string
    body?: string | null | undefined
    headers?: Record<string, string> | undefined
    multipartParts?: readonly MultipartBodyPart[] | undefined
    confirmedGraphqlEndpoints?: readonly string[] | undefined
  },
): RequestMutationClassification {
  const method = (input.method || 'GET').toUpperCase()
  const override = detectMethodOverride({
    method,
    ...(input.pathAndQuery !== undefined ? { pathAndQuery: input.pathAndQuery } : {}),
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    body: input.body ?? null,
  })
  const effectiveMethod = override.effectiveMethod
  const hasMultipartParts = Array.isArray(input.multipartParts) && input.multipartParts.length > 0
  const contentType = headerLookup(input.headers, 'content-type')
  const contentEncoding = headerLookup(input.headers, 'content-encoding').trim()
  const hasMultipartContentType = /^\s*multipart\//i.test(contentType)
  const hasMultipart = hasMultipartParts || hasMultipartContentType
  const hasCompressedBody = contentEncoding !== '' && !/^identity$/i.test(contentEncoding)
  const hasOverCapBody = override.bodyExceedsScanWindow
  const overrideScanIncomplete = override.scanIncomplete
  const hasOverrideRisk = override.hasOverrideRisk || hasCompressedBody
  const isReadOnlyHttp =
    !hasMultipart && !hasOverrideRisk && isReadOnlyHttpMethod(effectiveMethod, input.body ?? null)
  // R2-H-1 / R3-H-1(b): Treat override carriers, over-cap bodies (>64 KiB), unscannable bodies,
  // effective DELETE verbs, multipart uploads, and compressed bodies as structural mutations so
  // auto_review gates and durable route leases can never be bypassed.
  const isStructuralMutation =
    method === 'DELETE' ||
    effectiveMethod === 'DELETE' ||
    override.hasOverride ||
    hasOverCapBody ||
    overrideScanIncomplete ||
    hasOverrideRisk ||
    hasMultipart ||
    hasCompressedBody
  const overrideMeta = {
    effectiveMethod,
    hasMethodOverride: override.hasOverride,
    hasOverCapBody,
    overrideScanIncomplete,
    hasOverrideRisk,
    ...(override.carriers.length > 0 ? { methodOverrideCarriers: override.carriers } : {}),
  }

  if (isReadOnlyHttp) {
    return {
      kind: 'read_only_http',
      ...overrideMeta,
      isReadOnly: true,
      isVerifiedGraphqlRead: false,
      isStateChanging: false,
      isStructuralMutation: false,
      hasMultipart: false,
      hasCompressedBody,
      isJsonRpc: false,
    }
  }

  if (hasMultipart) {
    return {
      kind: 'multipart_upload',
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: false,
      isStateChanging: true,
      isStructuralMutation: true,
      hasMultipart: true,
      hasCompressedBody,
      isJsonRpc: false,
    }
  }

  if (hasCompressedBody) {
    return {
      kind: 'compressed_mutation',
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: false,
      isStateChanging: true,
      isStructuralMutation: true,
      hasMultipart: false,
      hasCompressedBody: true,
      isJsonRpc: false,
    }
  }

  if (
    !hasOverrideRisk &&
    method === 'POST' &&
    isVerifiedReadOnlyGraphqlQuery(input.pathAndQuery, input.body ?? null, input.headers, {
      ...(input.confirmedGraphqlEndpoints !== undefined
        ? { confirmedEndpoints: input.confirmedGraphqlEndpoints }
        : {}),
      ...(input.origin ? { origin: input.origin } : {}),
      method: effectiveMethod,
    })
  ) {
    return {
      kind: 'graphql_readonly_query',
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: true,
      isStateChanging: false,
      isStructuralMutation: false,
      hasMultipart: false,
      hasCompressedBody: false,
      isJsonRpc: false,
    }
  }

  if (method === 'POST' && isGraphqlPathCandidate(input.pathAndQuery)) {
    return {
      kind: 'graphql_mutation_or_unverified',
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: false,
      isStateChanging: true,
      isStructuralMutation,
      hasMultipart: false,
      hasCompressedBody: false,
      isJsonRpc: false,
    }
  }

  const jsonRpc = host.inspectJsonRpcPayload(input.body ?? null, input.headers)
  if (jsonRpc.isJsonRpc) {
    // Fail-closed: JSON-RPC POSTs remain state-changing at the HTTP/approval boundary so they
    // never bypass prod_readonly or Tier-3 approval hooks, while preserving strict sub-classification.
    const kind: RequestMutationKind = jsonRpc.malformed
      ? 'jsonrpc_malformed'
      : jsonRpc.hasDestructiveMethod
        ? 'jsonrpc_destructive'
        : jsonRpc.hasMutationMethod
          ? 'jsonrpc_mutation'
          : 'jsonrpc_read_method'
    return {
      kind,
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: false,
      isStateChanging: true,
      isStructuralMutation: isStructuralMutation || jsonRpc.hasDestructiveMethod,
      hasMultipart: false,
      hasCompressedBody: false,
      isJsonRpc: true,
      jsonRpcMethods: jsonRpc.methods,
    }
  }

  return {
    kind: 'http_mutation',
    ...overrideMeta,
    isReadOnly: false,
    isVerifiedGraphqlRead: false,
    isStateChanging: true,
    isStructuralMutation,
    hasMultipart: false,
    hasCompressedBody: false,
    isJsonRpc: false,
  }
}
