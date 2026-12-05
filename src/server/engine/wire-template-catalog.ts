/**
 * V10-P1 WireTemplateCatalog — secret-redacted catalog of live browser & runtime Wire Exemplars.
 *
 * Retains protocol headers (`Next-Action`, `x-trpc-source`, `apollo-require-preflight`,
 * `content-type`, CSRF header presence), redacted body skeletons (GraphQL query + variable shape,
 * tRPC JSON/SuperJSON shape, Next.js Flight array, REST JSON keys, form field names), response
 * status, and extracted non-secret entity IDs so downstream investigators never probe blind.
 *
 * Strict privacy invariant: NEVER stores raw cookies, Authorization headers, API keys, CSRF token
 * values, or secrets (reuses `redact` / `redactJsonValue` / `redactSignedUrlQueryParams`).
 */
import {
  boundaryError,
  defaultRuntimeEnv,
  err,
  flatMapResult,
  isErr,
  mapResult,
  ok,
  RunScope,
  tryResult,
  tryResultAsync,
  unwrapOr,
  type KovoBoundaryError,
  type Result,
  type RuntimeEnv,
} from '../core/fx/index.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import { redact, redactJsonValue, redactSignedUrlQueryParams, SENSITIVE_HTTP_HEADER_RE, type NamedSecret } from '../redact.ts'
import { registerRunDisposer } from '../run-disposers.ts'
import { extractDeepEntityIds, type DeepExtractedEntityId } from './persona-object-ledger.ts'

export interface WireProtocolHeaders {
  readonly nextAction?: string
  readonly xTrpcSource?: string
  readonly apolloRequirePreflight?: string
  readonly contentType?: string
  readonly accept?: string
  readonly hasCsrfToken?: boolean
  readonly csrfHeaderName?: string
}

export type WireBodyKind = 'graphql' | 'trpc' | 'next_action' | 'json' | 'form' | 'text' | 'empty'

export interface RedactedBodySkeleton {
  readonly kind: WireBodyKind
  readonly graphqlOperationName?: string
  readonly graphqlQuery?: string
  readonly variablesShape?: Record<string, unknown>
  readonly jsonShape?: unknown
  readonly formFields?: readonly string[]
  readonly preview?: string
}

export interface WireExemplar {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly pathTemplate: string
  readonly protocolHeaders: WireProtocolHeaders
  readonly redactedBodySkeleton: RedactedBodySkeleton | null
  readonly responseStatus: number
  readonly extractedEntityIds: readonly DeepExtractedEntityId[]
  readonly personaLabel: string
  /** Canonical protocol `OperationKey` (`POST /graphql#gql:mutation:createInvoice`): the multiplexed-endpoint identity. */
  readonly operationKey?: string
}

export interface WireExemplarCaptureInput {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly responseStatus: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly personaLabel?: string
  readonly secrets?: readonly NamedSecret[]
}

/**
 * Catalog memory guard. Reaching it never silently drops later routes: richness-based eviction (below) keeps the
 * richest, most distinct method+path+auth+status exemplars and counts every eviction / rejection in `stats()`.
 */
const DEFAULT_MAX_EXEMPLARS = 200 // kovo-cap: physical:WIRE_CATALOG_MEMORY_GUARD
/** GraphQL query skeleton ceiling: large enough for real fragment-heavy documents, bounded against OOM. */
const MAX_QUERY_CHARS = 4_096 // kovo-cap: physical:WIRE_QUERY_SKELETON_OOM_GUARD
/**
 * Keep-score weights for eviction (each above the max `exemplarRichness`, 84): covering a route no other exemplar
 * covers dominates, then a distinct auth context (persona) on that route, then a distinct status class.
 */
const DISTINCT_ROUTE_WEIGHT = 400
const DISTINCT_AUTH_WEIGHT = 200
const DISTINCT_STATUS_WEIGHT = 100
const MAX_SKELETON_DEPTH = 8
const MAX_SKELETON_KEYS = 24
const MAX_SKELETON_ARRAY = 4
const MAX_STRING_SAMPLE = 96
const MAX_PARSE_BYTES = 64 * 1024

const CSRF_HEADER_NAMES: ReadonlySet<string> = new Set(['x-csrf-token', 'x-xsrf-token', 'csrf-token', 'x-csrftoken', 'xsrf-token'])
const SECRET_FIELD_KEY_RE = /(?:password|passwd|secret|token|apikey|api_key|cookie|authorization|bearer|jwt|private_key|signing_key|hmac|salt|csrf|xsrf|credential|signature)/i
const GRAPHQL_OP_RE = /\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)/
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

function lookupHeader(headers: Readonly<Record<string, string>> | undefined, lowerName: string): string | undefined {
  if (!headers) return undefined
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lowerName && typeof v === 'string' && v.trim().length > 0) return v.trim()
  }
  return undefined
}

function sanitizeHeaderValue(raw: string | undefined, secrets: readonly NamedSecret[], maxLen = 128): string | undefined {
  if (!raw) return undefined
  const cleaned = redact(raw.replace(/[\r\n\0]+/g, ' ').trim(), secrets)
  if (!cleaned || cleaned === '[redacted]') return undefined
  return cleaned.slice(0, maxLen)
}

/** Allowlist-only protocol header extraction; NEVER retains cookies, Authorization, API keys, or raw CSRF values. */
export function extractSafeProtocolHeaders(
  requestHeaders: Readonly<Record<string, string>> | undefined,
  secrets: readonly NamedSecret[] = [],
): WireProtocolHeaders {
  if (!requestHeaders) return {}
  let csrfHeaderName: string | undefined
  for (const [rawKey, rawVal] of Object.entries(requestHeaders)) {
    const lower = rawKey.toLowerCase()
    if (CSRF_HEADER_NAMES.has(lower) && typeof rawVal === 'string' && rawVal.trim().length > 0) {
      csrfHeaderName = lower
      break
    }
  }
  const safeGet = (name: string, maxLen = 128): string | undefined => {
    if (SENSITIVE_HTTP_HEADER_RE.test(name)) return undefined
    return sanitizeHeaderValue(lookupHeader(requestHeaders, name), secrets, maxLen)
  }
  const nextAction = safeGet('next-action', 128)
  const xTrpcSource = safeGet('x-trpc-source', 64)
  const apolloRequirePreflight = safeGet('apollo-require-preflight', 32)
  const rawCt = safeGet('content-type', 128)
  const contentType = rawCt ? rawCt.split(';')[0]!.trim() : undefined
  const accept = safeGet('accept', 128)
  return {
    ...(nextAction ? { nextAction } : {}),
    ...(xTrpcSource ? { xTrpcSource } : {}),
    ...(apolloRequirePreflight ? { apolloRequirePreflight } : {}),
    ...(contentType ? { contentType } : {}),
    ...(accept ? { accept } : {}),
    ...(csrfHeaderName ? { hasCsrfToken: true, csrfHeaderName } : {}),
  }
}

function sanitizePath(rawPath: string, secrets: readonly NamedSecret[]): { path: string; pathTemplate: string } {
  const normalized = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
  const redacted = redact(redactSignedUrlQueryParams(normalized), secrets)
  const pathname = redacted.split('?')[0]?.split('#')[0] || '/'
  return { path: redacted.slice(0, 512), pathTemplate: normalizeRouteTemplate(pathname) }
}

function buildJsonShape(node: unknown, depth: number, secrets: readonly NamedSecret[]): unknown {
  if (node === null || node === undefined) return null
  if (typeof node === 'boolean') return '<boolean>'
  if (typeof node === 'number') return '<number>'
  if (typeof node === 'string') {
    const clean = redact(node, secrets)
    if (clean !== node || clean.includes('[redacted')) return '[redacted]'
    return clean.length <= MAX_STRING_SAMPLE ? clean : `${clean.slice(0, MAX_STRING_SAMPLE)}…`
  }
  if (depth >= MAX_SKELETON_DEPTH) return '<nested>'
  if (Array.isArray(node)) {
    return node.slice(0, MAX_SKELETON_ARRAY).map(item => buildJsonShape(item, depth + 1, secrets))
  }
  if (typeof node === 'object') {
    const out: Record<string, unknown> = {}
    let count = 0
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (count >= MAX_SKELETON_KEYS) break
      count += 1
      if (SECRET_FIELD_KEY_RE.test(k)) {
        out[k] = '[redacted]'
      } else {
        out[k] = buildJsonShape(v, depth + 1, secrets)
      }
    }
    return out
  }
  return '<unknown>'
}

function jsonEnvelope(raw: string): Result<string, KovoBoundaryError> {
  const trimmed = raw.trim()
  return trimmed && (trimmed[0] === '{' || trimmed[0] === '[')
    ? ok(trimmed)
    : err(boundaryError('invalid_envelope', 'body is not a JSON object or array'))
}

/** Result-typed JSON capture parse. The parser error is deliberately not retained (it can echo body bytes). */
function parseWireJson(raw: string): Result<unknown, KovoBoundaryError> {
  return flatMapResult(jsonEnvelope(raw), trimmed => tryResult(
    (): unknown => JSON.parse(trimmed.slice(0, MAX_PARSE_BYTES)),
    () => boundaryError('invalid_envelope', 'malformed JSON body'),
  ))
}

function tryParseJson(raw: string): unknown {
  return unwrapOr(parseWireJson(raw), undefined)
}

function isTrpcShape(path: string, headers: WireProtocolHeaders, parsed: unknown): boolean {
  if (headers.xTrpcSource) return true
  if (path.toLowerCase().includes('/trpc/')) return true
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const rec = parsed as Record<string, unknown>
    if ('json' in rec && (Object.keys(rec).length <= 2 || 'meta' in rec)) return true
    if ('0' in rec && rec['0'] && typeof rec['0'] === 'object' && 'json' in (rec['0'] as Record<string, unknown>)) return true
  }
  return false
}

function parseFormFields(body: string, contentType: string): string[] {
  const fields = new Set<string>()
  if (contentType.includes('application/x-www-form-urlencoded')) {
    try {
      const params = new URLSearchParams(body.slice(0, MAX_PARSE_BYTES))
      for (const key of params.keys()) {
        if (fields.size >= 32) break
        if (key.trim()) fields.add(key.trim().slice(0, 64))
      }
    } catch { /* ignore malformed form */ }
    return [...fields]
  }
  if (contentType.includes('multipart/form-data')) {
    const nameRe = /name="([^"]{1,64})"/g
    for (const m of body.slice(0, MAX_PARSE_BYTES).matchAll(nameRe)) {
      if (fields.size >= 32) break
      if (m[1]) fields.add(m[1])
    }
    return [...fields]
  }
  return []
}

/** Build a secret-redacted request body skeleton preserving protocol structure (GraphQL / tRPC / Next-Action / REST / form). */
export function buildRedactedBodySkeleton(
  rawBody: string | undefined,
  path: string,
  protocolHeaders: WireProtocolHeaders,
  secrets: readonly NamedSecret[] = [],
): RedactedBodySkeleton | null {
  const body = (rawBody ?? '').slice(0, MAX_PARSE_BYTES)
  const contentType = (protocolHeaders.contentType ?? '').toLowerCase()

  // GET GraphQL `?query=...` support.
  if (!body.trim() && path.includes('query=')) {
    try {
      const u = new URL(path, 'http://kovo.local')
      const q = u.searchParams.get('query')
      if (q && q.trim()) {
        const redactedQuery = redact(q.trim(), secrets).slice(0, MAX_QUERY_CHARS)
        const op = u.searchParams.get('operationName') || GRAPHQL_OP_RE.exec(redactedQuery)?.[1]
        return { kind: 'graphql', ...(op ? { graphqlOperationName: op } : {}), graphqlQuery: redactedQuery }
      }
    } catch { /* ignore */ }
    return null
  }
  if (!body.trim()) return null

  const parsed = tryParseJson(body)

  // 1) Next.js Server Action (React Flight positional array).
  if (protocolHeaders.nextAction) {
    if (parsed !== undefined) {
      const redactedParsed = redactJsonValue(parsed, secrets)
      return { kind: 'next_action', jsonShape: buildJsonShape(redactedParsed, 0, secrets) }
    }
    return { kind: 'next_action', preview: redact(body.trim(), secrets).slice(0, 240) }
  }

  // 2) GraphQL JSON body (single object or batched array).
  if (parsed !== undefined) {
    const candidate = Array.isArray(parsed) ? parsed[0] : parsed
    if (candidate && typeof candidate === 'object' && !Array.isArray(candidate) && typeof (candidate as Record<string, unknown>).query === 'string') {
      const rec = candidate as Record<string, unknown>
      const redactedQuery = redact(String(rec.query).trim(), secrets).slice(0, MAX_QUERY_CHARS)
      const op = typeof rec.operationName === 'string' && rec.operationName.trim()
        ? rec.operationName.trim()
        : GRAPHQL_OP_RE.exec(redactedQuery)?.[1]
      const rawVars = rec.variables && typeof rec.variables === 'object' && !Array.isArray(rec.variables)
        ? buildJsonShape(redactJsonValue(rec.variables, secrets), 0, secrets) as Record<string, unknown>
        : undefined
      return {
        kind: 'graphql',
        ...(op ? { graphqlOperationName: op } : {}),
        graphqlQuery: redactedQuery,
        ...(rawVars ? { variablesShape: rawVars } : {}),
      }
    }

    // 3) tRPC / SuperJSON body.
    if (isTrpcShape(path, protocolHeaders, parsed)) {
      return { kind: 'trpc', jsonShape: buildJsonShape(redactJsonValue(parsed, secrets), 0, secrets) }
    }

    // 4) REST JSON body.
    return { kind: 'json', jsonShape: buildJsonShape(redactJsonValue(parsed, secrets), 0, secrets) }
  }

  // 5) Form URL-encoded / multipart body (field names only, never raw secret values).
  if (contentType.includes('application/x-www-form-urlencoded') || contentType.includes('multipart/form-data')) {
    const formFields = parseFormFields(body, contentType)
    return { kind: 'form', formFields }
  }

  return { kind: 'text', preview: redact(body.trim(), secrets).slice(0, 200) }
}

function exemplarRichness(ex: WireExemplar): number {
  let score = 0
  if (ex.responseStatus >= 200 && ex.responseStatus < 300) score += 20
  if (ex.protocolHeaders.nextAction) score += 15
  if (ex.protocolHeaders.xTrpcSource || ex.redactedBodySkeleton?.kind === 'trpc') score += 12
  if (ex.redactedBodySkeleton?.kind === 'graphql') score += 12
  if (ex.protocolHeaders.hasCsrfToken) score += 4
  if (ex.redactedBodySkeleton) score += 6
  if (MUTATING_METHODS.has(ex.method)) score += 5
  score += Math.min(10, ex.extractedEntityIds.length * 2)
  return score
}

/** Eviction / rejection accounting: a full catalog never drops an exemplar without counting it. */
interface WireCatalogStats {
  readonly size: number
  readonly maxExemplars: number
  /** Stored exemplars displaced by a richer / more distinct newcomer. */
  readonly evicted: number
  /** Newcomers refused because every stored exemplar kept a higher keep-score. */
  readonly rejected: number
}

const routeIdentity = (ex: WireExemplar): string => `${ex.origin}|${ex.method}|${ex.pathTemplate}`
const authIdentity = (ex: WireExemplar): string => `${routeIdentity(ex)}|${ex.personaLabel.toLowerCase()}`
const statusIdentity = (ex: WireExemplar): string => `${routeIdentity(ex)}|${Math.floor(ex.responseStatus / 100)}`

function bump(counts: Map<string, number>, key: string, by: number): void {
  counts.set(key, (counts.get(key) ?? 0) + by)
}

/**
 * Keep-score of `ex` given identity counts over the catalog (`ex` included when stored): richness plus a bonus for
 * each identity (route, route+auth, route+status class) that only `ex` covers.
 */
function keepScore(ex: WireExemplar, counts: ReadonlyMap<string, number>, selfCounted: boolean): number {
  const solo = (key: string): boolean => (counts.get(key) ?? 0) <= (selfCounted ? 1 : 0)
  return exemplarRichness(ex)
    + (solo(routeIdentity(ex)) ? DISTINCT_ROUTE_WEIGHT : 0)
    + (solo(authIdentity(ex)) ? DISTINCT_AUTH_WEIGHT : 0)
    + (solo(statusIdentity(ex)) ? DISTINCT_STATUS_WEIGHT : 0)
}

export class WireTemplateCatalog {
  private readonly exemplars = new Map<string, WireExemplar>()
  private readonly maxExemplars: number
  private readonly listeners = new Set<(exemplar: WireExemplar) => void>()
  private readonly runtime: RuntimeEnv
  private readonly scope = new RunScope()
  private lastRecordedAt: number | null = null
  private evicted = 0
  private rejected = 0

  constructor(opts: { readonly maxExemplars?: number; readonly runtime?: RuntimeEnv } = {}) {
    this.maxExemplars = Math.max(16, opts.maxExemplars ?? DEFAULT_MAX_EXEMPLARS)
    this.runtime = opts.runtime ?? defaultRuntimeEnv()
    // Run teardown drops subscribers so run-scoped listeners never outlive the run.
    this.scope.defer(() => { this.listeners.clear() })
  }

  get size(): number {
    return this.exemplars.size
  }

  /** Structured capacity telemetry (size, ceiling, evictions, rejections). */
  stats(): WireCatalogStats {
    return { size: this.exemplars.size, maxExemplars: this.maxExemplars, evicted: this.evicted, rejected: this.rejected }
  }

  /**
   * Richness-based eviction at the memory guard: displace the stored exemplar with the lowest keep-score (oldest on
   * ties) when the newcomer scores strictly higher; otherwise refuse the newcomer. Both outcomes are counted.
   */
  private makeRoomFor(candidate: WireExemplar): boolean {
    const counts = new Map<string, number>()
    for (const ex of this.exemplars.values()) {
      bump(counts, routeIdentity(ex), 1)
      bump(counts, authIdentity(ex), 1)
      bump(counts, statusIdentity(ex), 1)
    }
    let victimKey: string | undefined
    let victimScore = Number.POSITIVE_INFINITY
    for (const [key, ex] of this.exemplars) {
      const score = keepScore(ex, counts, true)
      if (score < victimScore) { victimScore = score; victimKey = key }
    }
    if (victimKey === undefined || keepScore(candidate, counts, false) <= victimScore) {
      this.rejected += 1
      return false
    }
    this.exemplars.delete(victimKey)
    this.evicted += 1
    return true
  }

  /** Clock time (from the injected `RuntimeEnv`) of the last stored or upgraded exemplar. */
  get lastRecordedAtMs(): number | null {
    return this.lastRecordedAt
  }

  /** True once the catalog was disposed; captured exemplars stay readable but recording stops. */
  get disposed(): boolean {
    return this.scope.disposed
  }

  /** Idempotent run teardown: clears listeners and refuses further captures (fail-closed). */
  dispose(): Promise<void> {
    return this.scope.dispose()
  }

  onRecord(listener: (exemplar: WireExemplar) => void): () => void {
    if (this.scope.disposed) return () => {}
    this.listeners.add(listener)
    return () => { this.listeners.delete(listener) }
  }

  record(input: WireExemplarCaptureInput): WireExemplar | null {
    if (this.scope.disposed) return null
    const origin = input.origin.trim().toLowerCase()
    if (!origin.startsWith('http://') && !origin.startsWith('https://')) return null
    const method = input.method.trim().toUpperCase() || 'GET'
    const secrets = input.secrets ?? []
    const { path, pathTemplate } = sanitizePath(input.path, secrets)
    const protocolHeaders = extractSafeProtocolHeaders(input.requestHeaders, secrets)
    const redactedBodySkeleton = buildRedactedBodySkeleton(input.requestBody, path, protocolHeaders, secrets)
    const extractedEntityIds = typeof input.responseBody === 'string'
      ? unwrapOr(mapResult(parseWireJson(input.responseBody), json => extractDeepEntityIds(json, { path: pathTemplate, secrets })), [])
      : []
    const personaLabel = input.personaLabel?.trim() || 'browser'
    // Decode over the sanitized path (never the raw query) so GraphQL / tRPC batch / JSON-RPC / Next-Action share no key.
    const operationKey = decodeProtocolRequest({
      origin, method, path,
      ...(input.requestHeaders ? { headers: input.requestHeaders } : {}),
      ...(input.requestBody !== undefined ? { body: input.requestBody } : {}),
    }).operationKey
    const exemplar: WireExemplar = {
      origin,
      method,
      path,
      pathTemplate,
      protocolHeaders,
      redactedBodySkeleton,
      responseStatus: input.responseStatus,
      extractedEntityIds,
      personaLabel,
      operationKey,
    }
    const key = [personaLabel.toLowerCase(), origin, operationKey].join('|')
    const prev = this.exemplars.get(key)
    if (prev) {
      if (exemplarRichness(exemplar) > exemplarRichness(prev)) {
        this.exemplars.set(key, exemplar)
        this.lastRecordedAt = this.runtime.now()
        for (const fn of this.listeners) fn(exemplar)
      }
      return this.exemplars.get(key)!
    }
    if (this.exemplars.size >= this.maxExemplars && !this.makeRoomFor(exemplar)) return null
    this.exemplars.set(key, exemplar)
    this.lastRecordedAt = this.runtime.now()
    for (const fn of this.listeners) fn(exemplar)
    return exemplar
  }

  list(filter: { readonly origin?: string; readonly method?: string; readonly personaLabel?: string; readonly limit?: number } = {}): WireExemplar[] {
    const o = filter.origin?.trim().toLowerCase()
    const m = filter.method?.trim().toUpperCase()
    const p = filter.personaLabel?.trim().toLowerCase()
    const out: WireExemplar[] = []
    for (const ex of this.exemplars.values()) {
      if (o && ex.origin !== o) continue
      if (m && ex.method !== m) continue
      if (p && ex.personaLabel.toLowerCase() !== p) continue
      out.push(ex)
    }
    return filter.limit !== undefined && filter.limit > 0 ? out.slice(0, filter.limit) : out
  }

  /** Return top working wire exemplars ranked by protocol richness + 2xx success for prompt views. */
  topTemplates(limit = 10, allowedOrigins?: readonly string[]): WireExemplar[] {
    const allow = allowedOrigins && allowedOrigins.length > 0
      ? new Set(allowedOrigins.map(o => o.trim().toLowerCase()))
      : null
    const candidates = [...this.exemplars.values()].filter(ex => !allow || allow.has(ex.origin))
    candidates.sort((a, b) =>
      exemplarRichness(b) - exemplarRichness(a)
      || a.origin.localeCompare(b.origin)
      || a.pathTemplate.localeCompare(b.pathTemplate),
    )
    return candidates.slice(0, Math.max(1, limit))
  }

  snapshot(): WireExemplar[] {
    return [...this.exemplars.values()].map(ex => ({
      ...ex,
      protocolHeaders: { ...ex.protocolHeaders },
      extractedEntityIds: ex.extractedEntityIds.map(id => ({ ...id })),
    }))
  }
}

/** Run-scoped catalog registry so browser discovery feeds the live run's catalog without extra coordinator coupling. */
const runWireCatalogs = new Map<string, WireTemplateCatalog>()

function releaseRunWireCatalog(runId: string): void {
  const catalog = runWireCatalogs.get(runId)
  runWireCatalogs.delete(runId)
  if (!catalog) return
  void tryResultAsync(() => catalog.dispose(), cause => boundaryError('internal_error', 'wire catalog disposal failed', { cause }))
    .then(result => {
      if (isErr(result)) console.warn(`[v9-wire-template-catalog] run ${runId}: ${result.error.message}`)
    })
}

registerRunDisposer('v9-wire-template-catalog', releaseRunWireCatalog)

export function registerRunWireCatalog(runId: string, catalog: WireTemplateCatalog): void {
  const key = runId.trim()
  if (key) runWireCatalogs.set(key, catalog)
}

export function getRunWireCatalog(runId: string | null | undefined): WireTemplateCatalog | undefined {
  const key = runId?.trim()
  return key ? runWireCatalogs.get(key) : undefined
}

export function unregisterRunWireCatalog(runId: string | null | undefined): void {
  const key = runId?.trim()
  if (key) releaseRunWireCatalog(key)
}
