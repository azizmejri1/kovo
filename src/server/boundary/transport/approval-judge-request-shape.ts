import {
  detectMethodOverride,
  isVerifiedReadOnlyGraphqlQuery,
  parseStrictJsonObject,
} from '../../core/scope/policy.ts'

// v6: keyword escalation ("billing", "delete", "admin", "password", …) is retired. The
// environment contract plus durable operator leases own the safety decision; English words in a
// path or body are not a security boundary and caused approval storms on benign staging routes.

// Benign unauthenticated sign-in / auth-check / inference / read-only endpoints
export const BENIGN_UNAUTH_ENDPOINT_PATTERN =
  /(?:^|\/)(?:v1\/client\/sign_ins|sign_ins|sign-in|signin|login|auth\/login|auth\/sign-in|auth\/session|auth\/token|oauth\/token|v1\/chat\/completions|v1\/completions|v1\/messages|v1\/responses|api\/chat|api\/completions)(?:\/|$|\?)/i

// Read-only search/filter POST endpoints
const READONLY_SEARCH_PATH_PATTERN =
  /(?:^|\/)(?:search|query|filter|lookup|introspect|validate|check|health|ping)(?:\/|$|\?)/i

const MUTATION_BODY_HINT =
  /(?:^|[^a-z])(mutation|delete|destroy|remove|drop|update|insert|create|write|transfer|refund|charge|cancel)(?:$|[^a-z])/i

// kovo-cap: physical:APPROVAL_BODY_CLASSIFICATION_DOS_GUARD
/**
 * Body inspection cap. Kept exported for callers/tests that pin the classification limit: a body
 * larger than this cannot be classified deterministically and is escalated structurally.
 */
export const MAX_KEYWORD_SCAN_CHARS = 64 * 1024

export function headerLookup(
  headers: Record<string, string> | undefined,
  name: string,
): string | undefined {
  if (!headers) return undefined
  const lower = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v
  }
  return undefined
}

export function isEmptyOrTrivialBody(body: string | null | undefined): boolean {
  if (!body) return true
  const trimmed = body.trim()
  return trimmed === '' || trimmed === '{}' || trimmed === '[]' || trimmed === 'null'
}

/**
 * Multipart classification derived from the actual request metadata, not only from a caller flag:
 * a declared `multipart/*` Content-Type is enough, a missing boundary is reported as malformed, and
 * a boundary-looking body is also treated as multipart. Callers must never fall back to the benign
 * fast paths for any of these.
 */
export type MultipartRequestKind = 'none' | 'multipart' | 'malformed_multipart'

export function detectMultipartRequest(input: {
  headers?: Record<string, string> | undefined
  hasMultipart?: boolean | undefined
  bodyPreview?: string | null | undefined
}): MultipartRequestKind {
  const contentType = (headerLookup(input.headers, 'content-type') ?? '').trim()
  const declared = /^multipart\//i.test(contentType)
  const boundaryLookingBody =
    /(?:^|\r?\n)--[-A-Za-z0-9'()+_,./:=?]{1,70}\r?\n/i.test(
      (input.bodyPreview ?? '').slice(0, MAX_KEYWORD_SCAN_CHARS),
    ) ||
    /content-disposition:\s*form-data/i.test(
      (input.bodyPreview ?? '').slice(0, MAX_KEYWORD_SCAN_CHARS),
    )

  if (!input.hasMultipart && !declared && !boundaryLookingBody) return 'none'
  if (declared && !/\bboundary\s*=/i.test(contentType)) return 'malformed_multipart'
  if (declared && !/\bboundary\s*=\s*\S+/i.test(contentType)) return 'malformed_multipart'
  return 'multipart'
}

export function hasCompressedContentEncoding(headers: Record<string, string> | undefined): boolean {
  const ce = (headerLookup(headers, 'content-encoding') ?? '').trim()
  return ce !== '' && !/^identity$/i.test(ce)
}

/** True when a Content-Type header declares multipart (malformed boundary included). */
export function hasDeclaredMultipartContentType(
  headers: Record<string, string> | undefined,
): boolean {
  return /^\s*multipart\//i.test(headerLookup(headers, 'content-type') ?? '')
}

/**
 * Strict RFC 8259 JSON object parser shared with `scope-policy.ts` (`H-3`): rejects duplicate
 * keys at any depth, escaped top-level keys, case-variant top-level duplicates, and malformed JSON.
 */
function parseJsonObjectBody(body: string | null | undefined): Record<string, unknown> | undefined {
  if (!body) return undefined
  return parseStrictJsonObject(body)
}

function collectDecodedJsonStrings(value: unknown, out: string[], depth = 0): void {
  if (depth > 16 || out.length > 512) return
  if (typeof value === 'string') {
    out.push(value)
    return
  }
  if (Array.isArray(value)) {
    for (const item of value) collectDecodedJsonStrings(item, out, depth + 1)
    return
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out.push(k)
      collectDecodedJsonStrings(v, out, depth + 1)
    }
  }
}

/**
 * Compatibility wrapper: read-only GraphQL classification lives in `scope-policy.ts` so the
 * environment contract, broker and browser all agree on what a verified read-only query is.
 */
export function isGraphqlReadOnlyQuery(
  pathAndQuery: string,
  body: string | null | undefined,
  headers?: Record<string, string>,
  options?: { confirmedEndpoints?: readonly string[]; origin?: string; method?: string },
): boolean {
  return isVerifiedReadOnlyGraphqlQuery(pathAndQuery, body, headers, options)
}

export function isReadOnlySearchPost(
  pathAndQuery: string,
  body: string | null | undefined,
): boolean {
  if (!READONLY_SEARCH_PATH_PATTERN.test(pathAndQuery)) return false
  const trimmed = (body ?? '').trim().slice(0, MAX_KEYWORD_SCAN_CHARS)
  if (!trimmed) return true
  // H-3: reuse strict RFC 8259 JSON parser and scan decoded keys/values so unicode-escaped
  // mutation hints (e.g. `\u0064elete`) cannot bypass the benign search fast-path check.
  if (trimmed.startsWith('{')) {
    const parsed = parseJsonObjectBody(trimmed)
    if (!parsed) return false
    const decodedStrings: string[] = []
    collectDecodedJsonStrings(parsed, decodedStrings)
    if (decodedStrings.some(s => MUTATION_BODY_HINT.test(s))) return false
  }
  return !MUTATION_BODY_HINT.test(trimmed)
}

/**
 * Non-overridable structural safety invariants that ALWAYS require explicit human approval, even
 * when an operator has approved a route pattern ("Approve similar"): RCE proofs, concurrent race
 * bursts, compressed request bodies, over-cap bodies (>64 KiB), malformed multipart uploads, and
 * HTTP method-override carriers (`R2-H-1`).
 */
export function detectNonOverridableEscalationReason(input: {
  method?: string | undefined
  pathAndQuery?: string | undefined
  bodyPreview?: string | null | undefined
  headers?: Record<string, string> | undefined
  hasMultipart?: boolean | undefined
  isRceProof?: boolean | undefined
  isRaceBurst?: boolean | undefined
  hasCompressedBody?: boolean | undefined
  hasMethodOverride?: boolean | undefined
}): string | null {
  if (input.isRceProof) {
    return 'RCE proof-of-execution probe always requires explicit human approval.'
  }
  if (input.isRaceBurst) {
    return 'Concurrent race-condition burst always requires explicit human approval.'
  }
  const override = detectMethodOverride({
    method: input.method ?? 'POST',
    ...(input.pathAndQuery !== undefined ? { pathAndQuery: input.pathAndQuery } : {}),
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    body: input.bodyPreview ?? null,
  })
  if (input.hasMethodOverride || override.hasOverride) {
    const detail =
      override.carriers.length > 0
        ? ` (${override.carriers.join(', ')} -> ${override.effectiveMethod})`
        : ''
    return `HTTP method-override carriers${detail} always require explicit human approval.`
  }
  const contentEncoding = (headerLookup(input.headers, 'content-encoding') ?? '').trim()
  if (input.hasCompressedBody || (contentEncoding && !/^identity$/i.test(contentEncoding))) {
    return 'Compressed (Content-Encoding) request bodies cannot be classified and always require explicit human approval.'
  }
  if ((input.bodyPreview?.length ?? 0) > MAX_KEYWORD_SCAN_CHARS) {
    return `Request body exceeds the ${Math.round(MAX_KEYWORD_SCAN_CHARS / 1024)} KiB classification cap and always requires explicit human approval.`
  }
  const multipartKind = detectMultipartRequest(input)
  if (multipartKind === 'malformed_multipart') {
    return 'Malformed multipart upload (missing or invalid boundary) always requires explicit human approval.'
  }
  return null
}

/**
 * Route-level structural escalations (well-formed multipart upload and HTTP DELETE). These
 * escalate in Stage 1A when unapproved, but are honored once the operator explicitly approves the
 * exact normalized route via "Approve similar" (Stage 1B).
 */
export function detectRouteStructuralEscalationReason(input: {
  method: string
  pathAndQuery?: string | undefined
  bodyPreview?: string | null | undefined
  headers?: Record<string, string> | undefined
  hasMultipart?: boolean | undefined
}): string | null {
  const multipartKind = detectMultipartRequest(input)
  if (multipartKind === 'multipart') {
    return 'Multipart file upload probe always requires explicit human approval.'
  }
  const effectiveMethod = detectMethodOverride({
    method: input.method,
    ...(input.pathAndQuery !== undefined ? { pathAndQuery: input.pathAndQuery } : {}),
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    body: input.bodyPreview ?? null,
  }).effectiveMethod
  if (input.method === 'DELETE' || effectiveMethod === 'DELETE') {
    return 'HTTP DELETE requests always require explicit human approval.'
  }
  return null
}

const JUDGE_JSONRPC_READ_METHOD_RE =
  /^(?:[a-z][a-z0-9_-]*[./:])?(?:get|list|read|find|fetch|query|search|describe|inspect|show|view|check|ping|health|status|version|info|echo)(?:[A-Z_].*)?$/
const JUDGE_JSONRPC_DESTRUCTIVE_METHOD_RE =
  /(?:^|[./:_-])(?:delete|destroy|drop|purge|wipe|truncate|remove|revoke|reset|exec|eval|shell|shutdown|kill|nuke)(?:$|[./:_-]|[A-Z])/i

export function classifyJsonRpcRiskForJudge(
  body: string | null | undefined,
  headers?: Record<string, string>,
): 'none' | 'read' | 'mutation' | 'destructive' | 'malformed' {
  const trimmed = (body ?? '').trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return 'none'
  const contentType = (headerLookup(headers, 'content-type') ?? '').toLowerCase()
  if (contentType && !contentType.includes('json')) return 'none'
  const looksJsonRpcHint = /"jsonrpc"|"\\u006a/i.test(trimmed)
  if (!looksJsonRpcHint) return 'none'
  let parsed: unknown
  try {
    parsed = trimmed.startsWith('{') ? parseStrictJsonObject(trimmed) : JSON.parse(trimmed)
    if (parsed === undefined) return 'malformed'
  } catch {
    return 'malformed'
  }
  const items = Array.isArray(parsed) ? parsed : [parsed]
  if (items.length === 0) return 'none'
  const hasJsonRpcField = items.some(item =>
    Boolean(
      item &&
      typeof item === 'object' &&
      !Array.isArray(item) &&
      'jsonrpc' in (item as Record<string, unknown>),
    ),
  )
  if (!hasJsonRpcField) return 'none'
  let hasMutation = false
  for (const item of items) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return 'malformed'
    const rec = item as Record<string, unknown>
    if (rec.jsonrpc !== '2.0' || typeof rec.method !== 'string' || !rec.method.trim())
      return 'malformed'
    const rpcMethod = rec.method.trim()
    if (JUDGE_JSONRPC_DESTRUCTIVE_METHOD_RE.test(rpcMethod)) return 'destructive'
    if (!JUDGE_JSONRPC_READ_METHOD_RE.test(rpcMethod)) hasMutation = true
  }
  return hasMutation ? 'mutation' : 'read'
}
