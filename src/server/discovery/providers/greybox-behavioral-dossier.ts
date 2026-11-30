/**
 * Stage-1 Active Behavioral Recon Dossier for Grey-Box (`!sourceMounted && capabilityTier > 0 && !noLlm`).
 *
 * Bounded read + empty-`{}` schema-elicitation HTTP pass through the run's scoped broker before
 * Round-0 threat-model synthesis ($0 LLM cost, <= 320 default / <= 360 hard probes, <= 15s wall timeout).
 * Zero app/route hardcoding, zero exploit/injection payloads, zero raw secret/body storage,
 * zero elevated-persona probes, and strictly 0% execution under `--no-llm` / `capabilityTier === 0`.
 */
import type { HttpMethod } from '../../../domain.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { classifyPersonaMetadata, type PersonaPrivilegeClassification } from '../../persona-privilege.ts'
import { redact, SENSITIVE_HTTP_HEADER_RE, type NamedSecret } from '../../redact.ts'
import {
  extractDeclaredOperations, type WorldGraphDeclaredOperation,
  type WorldGraphEndpointSeed, type WorldGraphSpecInput,
} from '../graph/world-graph-openapi.ts'

export interface BehavioralDossierPersonaInput {
  handle: string; roleLabel?: string | null; tenantRef?: string | null; privilege?: string | null
  originAllowlist?: readonly string[]; configIndex?: number
}
export interface BehavioralDossierInput {
  sourceMounted: boolean; capabilityTier: number; noLlm?: boolean; approvedOrigins: readonly string[]
  specs: readonly WorldGraphSpecInput[]; endpoints?: readonly WorldGraphEndpointSeed[]
  personas: readonly BehavioralDossierPersonaInput[]; broker: Pick<RequestBroker, 'executeHttp'>; grant: Grant
  signal?: AbortSignal; runId?: string; assignmentId?: string; scopeRevision?: number
  secrets?: readonly NamedSecret[]; onExchange?: (ex: BrokerExchangeResult) => void
  maxProbes?: number; wallTimeoutMs?: number; concurrency?: number; requestTimeoutMs?: number; streamTimeoutMs?: number
}
export type BehavioralAnomalyKind =
  | 'revoked_persona_2xx' | 'public_cache_with_custom_header' | 'dual_tenant_cross_org_diff'
  | 'cross_tenant_or_unauth_2xx' | 'redirect_3xx_location'
export interface BehavioralDossierAnomaly {
  kind: BehavioralAnomalyKind; origin: string; method: string; path: string; persona: string; status: number; detail: string
}
export interface BehavioralRouteProfile {
  origin: string; method: string; path: string; statuses: Record<string, number>
  responseKeys?: Record<string, string>; headers?: Record<string, string>
  elicitedError?: string; streamEventKeys?: Record<string, string>
}
export interface BehavioralGraphqlSummary {
  origin: string; path: string; queries: string[]; mutations: string[]; probedOperations?: Record<string, number>
}
export interface BehavioralProducerConsumerLink {
  producerOrigin: string; producerMethod: string; producerPath: string
  consumerOrigin: string; consumerMethod: string; consumerPath: string
  signal: string; matchedIn: 'path_param' | 'query_param' | 'body_key' | 'elicited_error'
}
export interface GreyBoxBehavioralDossier {
  version: 1; probesExecuted: number; budgetLimit: number; timedOut: boolean
  personaTiers: { primaryMember?: string; crossTenantMember?: string; revokedStale?: string; multiTenant?: string; elevatedExcluded: string[] }
  anomalies: BehavioralDossierAnomaly[]; routes: BehavioralRouteProfile[]
  graphql: BehavioralGraphqlSummary[]; producerConsumerLinks: BehavioralProducerConsumerLink[]
}
export interface BehavioralRouteCompact {
  origin: string; method: string; path: string; statuses: Record<string, number>
  elicitedError?: string; streamEventKeys?: Record<string, string>; headers?: Record<string, string>
}
export interface GreyBoxBehavioralDossierSummary {
  probesExecuted: number; anomalies: BehavioralDossierAnomaly[]
  producerConsumerLinks: BehavioralProducerConsumerLink[]
  elicitedErrors: Array<{ origin: string; method: string; path: string; error: string }>
  graphql: BehavioralGraphqlSummary[]
  routes?: BehavioralRouteCompact[]
}

export const BEHAV_DOSSIER_PROMPT_MAX_BYTES = 10_240
const DEFAULT_MAX_PROBES = 320, HARD_MAX_PROBES = 360, RESERVED_DISCOVERY_PROBES = 90, DEFAULT_WALL_TIMEOUT_MS = 15_000, DEFAULT_CONCURRENCY = 10, HARD_MAX_CONCURRENCY = 12, DEFAULT_REQUEST_TIMEOUT_MS = 3_500, DEFAULT_STREAM_TIMEOUT_MS = 1_500, ELICITED_ERROR_MAX_CHARS = 120, MAX_SCHEMA_KEYS = 24, MAX_LINKS = 24
const READ_METHODS = new Set(['GET', 'HEAD']), SAFE_ELICIT_METHODS = new Set(['POST', 'PATCH', 'PUT'])
const STREAM_PATH_RE = /\/(?:events?|streams?|sse|subscribe|watch|feed|notifications?)(?:\/|$)/i
const AUTH_REDIRECT_PATH_RE = /\/(?:auth|oauth|authorize|callback|redirect|login|sso|oidc|saml)(?:\/|$)/i
const GRAPHQL_PATH_RE = /\/graphql(?:\/|$)/i, HEALTH_PATH_RE = /\/(?:health|healthz|ready|readyz|livez|status|metrics|ping|version)(?:\/|$)/i
const HIGH_SIGNAL_PATH_RE = /\/(?:events?|streams?|sse|search|facets?|query|exports?|files?|downloads?|artifacts?|permissions?|roles?|tokens?|keys?|secrets?|metadata|admin|audit|docs?|invites?|webhooks?|delegat\w*|billing|invoices?|payouts?|profiles?|cache|credentials?|runners?|auth|oauth|authorize|redirect)(?:\/|\.|$)/i
const WRITE_PRIORITY_PATH_RE = /\/(?:auth|oauth|authorize|token|invite|approve|release|transfer|capture|settle|promote|sync|deploy|execute|grant|escalate|admin|vault|audit|export|webhook|automation|payout|order|redirect)(?:\/|$)/i
const SEARCH_OR_LIST_PATH_RE = /\/(?:search|query|find|filter|facets?|lookup|suggest|list|index|discover)(?:\/|$)/i
const CROSS_TENANT_SAFE_PATH_RE = /\/(?:public|static|assets?|cdn|cache|directory|catalog|invites?|share|shared|profiles?|well-known|embed)(?:\/|\.|$)|\.(?:css|js|txt|json|xml|svg|ico|html)$/i
const PATH_PARAM_RE = /(?::([A-Za-z_][A-Za-z0-9_-]*)|\{([A-Za-z_][A-Za-z0-9_-]*)\})/g, HAS_PATH_PARAM_RE = /(?::[A-Za-z_][A-Za-z0-9_-]*|\{[A-Za-z_][A-Za-z0-9_-]*\})/
const TENANT_PARAM_RE = /^(?:org|org[_-]?id|org[_-]?slug|tenant|tenant[_-]?id|tenant[_-]?slug|workspace|workspace[_-]?id|workspace[_-]?slug|account[_-]?id)$/i
const SAFE_BENIGN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$/, SAFE_SHORT_HEADER_VAL_RE = /^[A-Za-z0-9._:/ ,;=-]{1,32}$/
const TOKEN_LIKE_VALUE_RE = /(?:^eyJ[A-Za-z0-9_-]{8,}\.|^[A-Za-z0-9+/_-]{24,}={0,2}$|^[0-9a-f]{24,}$|\bBearer\s+\S+)/i
const SECRET_HEADER_NAME_RE = /(?:token|secret|key|sig|signature|auth|cred|ticket|nonce|cookie|session|jwt|bearer|hash|hmac|digest|delegat)/i
const SENSITIVE_DATA_KEY_RE = /(?:user|email|org|tenant|invite|member|account|role|permission|token|secret|key|export|artifact|webhook|audit|billing|invoice|metadata|session|profile|credential|runner|delegat)/i
const CACHE_PUBLIC_RE = /\b(?:public|s-maxage|shared)\b/i, ELEVATED_PERM_RE = /\b(?:admin|owner|superadmin|write|delete|manage|approve|promote|rotate|export)\b/i, PUBLIC_AUTH_RE = /^(?:none|optional|public|anonymous|unauthenticated)$/i
const REVOKED_META_RE = /(?:^|[^a-z0-9])(?:revoked|demoted|stale|expired|disabled|suspended|former|deactivated|terminated)(?:[^a-z0-9]|$)/i
const INFRA_X_HEADERS = new Set(['x-powered-by', 'x-request-id', 'x-correlation-id', 'x-content-type-options', 'x-frame-options', 'x-xss-protection', 'x-dns-prefetch-control', 'x-download-options', 'x-permitted-cross-domain-policies', 'x-runtime', 'x-response-time', 'x-trace-id', 'x-span-id'])
const GENERIC_KEYS = new Set(['id', 'ok', 'status', 'error', 'message', 'data', 'items', 'results', 'result', 'type', 'name', 'value', 'count', 'total', 'page', 'limit', 'offset', 'next', 'prev', 'createdat', 'updatedat', 'timestamp', 'version', 'success', 'code', 'detail', 'meta', 'links', 'rows', 'list', 'entries', '$root'])
const SIGNAL_BOOST_RE = /(?:token|key|secret|sig|delegat|handle|job|export|artifact|signed|url|invite|runner|registry|credential|session|cache|comment|email|tenant|org|webhook|ticket|nonce|grant|code|cursor)/i
const GRAPHQL_INTROSPECTION_BODY = JSON.stringify({ query: '{ __schema { queryType { name fields { name args { name } } } mutationType { name fields { name args { name } } } } }' })

interface SelectedPersona {
  slot: 'anonymous' | 'primaryMember' | 'crossTenantMember' | 'revokedStale' | 'multiTenant'
  handle: string; personaArg?: string; tenants: string[]; originAllowlist: Set<string> | null
}
interface RouteRuntimeMeta {
  profile: BehavioralRouteProfile; authRequirement?: string
  rawCacheKeysByPersona: Map<string, string>; permSignatureByPersona: Map<string, string>; hasElevatedPermByPersona: Map<string, boolean>
}
interface ProbeContext {
  personas: SelectedPersona[]; primaryPersona: SelectedPersona; revokedPersona?: SelectedPersona; multiPersona?: SelectedPersona
  secrets?: readonly NamedSecret[]; requestTimeoutMs: number; streamTimeoutMs: number; concurrency: number
  idBag: Map<string, string>; rawPaths: ReadonlyMap<string, string>; streamCandidates: Map<string, { origin: string; path: string; rawPath: string; resolvedPath?: string }>
  getOrCreateMeta: (origin: string, method: string, path: string, authRequirement?: string) => RouteRuntimeMeta
  probe: (args: { origin: string; method: HttpMethod; pathAndQuery: string; persona?: SelectedPersona; headers?: Record<string, string>; body?: string; timeoutMs?: number }) => Promise<BrokerExchangeResult | null>
  absorbReadResult: (meta: RouteRuntimeMeta, persona: SelectedPersona, ex: BrokerExchangeResult, harvestIds: boolean, tenantTag?: string) => void
}

const cleanOneLine = (text: string, max: number): string => {
  const flat = text.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, Math.max(0, max - 1)).trimEnd()}…`
}
const scrubText = (raw: string, secrets: readonly NamedSecret[] | undefined, max: number): string =>
  cleanOneLine(redact(raw, secrets ? [...secrets] : []).replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]').replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/g, '[redacted-jwt]'), max)
const parseJsonSafe = (body: string): unknown | undefined => { const t = body.trim(); if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined; try { return JSON.parse(t) } catch { return undefined } }
const canonicalSignalToken = (raw: string): string => raw.toLowerCase().replace(/[^a-z0-9]/g, '')
const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === 'object' && !Array.isArray(v))

function classifyDossierPersonas(personas: readonly BehavioralDossierPersonaInput[]): { selected: SelectedPersona[]; summary: GreyBoxBehavioralDossier['personaTiers'] } {
  const classified: Array<{ p: BehavioralDossierPersonaInput; cls: PersonaPrivilegeClassification; revoked: boolean; multi: boolean }> = [], elevatedExcluded: string[] = []
  for (const p of personas) {
    const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, tenantRef: p.tenantRef, privilege: p.privilege })
    if (cls.elevated) { elevatedExcluded.push(p.handle); continue }
    const revoked = cls.revokedStale || REVOKED_META_RE.test(`${p.privilege ?? ''} ${p.roleLabel ?? ''} ${p.handle}`)
    classified.push({ p, cls, revoked, multi: !revoked && (cls.multiTenant || cls.tenants.length >= 2) })
  }
  const toEntry = (slot: SelectedPersona['slot'], item: (typeof classified)[number]): SelectedPersona =>
    ({ slot, handle: item.p.handle, personaArg: item.p.handle, tenants: item.cls.tenants, originAllowlist: item.p.originAllowlist?.length ? new Set(item.p.originAllowlist) : null })
  const primary = classified.find(c => !c.revoked && !c.multi && c.cls.rank === 1) ?? classified.find(c => !c.revoked && !c.multi) ?? classified.find(c => !c.revoked)
  const primaryTenants = new Set(primary?.cls.tenants ?? [])
  const isCross = (c: (typeof classified)[number]) => !c.revoked && !c.multi && c.p.handle !== primary?.p.handle && c.cls.tenants.length > 0 && c.cls.tenants.every(t => !primaryTenants.has(t))
  const crossTenant = primary ? (classified.find(c => isCross(c) && c.cls.rank === 1) ?? classified.find(isCross)) : undefined
  const revoked = classified.find(c => c.revoked)
  const multi = classified.find(c => c.multi && c.p.handle !== primary?.p.handle && c.p.handle !== crossTenant?.p.handle)
  const selected: SelectedPersona[] = []
  if (primary) selected.push(toEntry('primaryMember', primary))
  if (revoked) selected.push(toEntry('revokedStale', revoked))
  if (multi) selected.push(toEntry('multiTenant', multi))
  selected.push({ slot: 'anonymous', handle: 'anonymous', tenants: [], originAllowlist: null })
  if (crossTenant) selected.push(toEntry('crossTenantMember', crossTenant))
  return {
    selected,
    summary: { ...(primary ? { primaryMember: primary.p.handle } : {}), ...(crossTenant ? { crossTenantMember: crossTenant.p.handle } : {}), ...(revoked ? { revokedStale: revoked.p.handle } : {}), ...(multi ? { multiTenant: multi.p.handle } : {}), elevatedExcluded },
  }
}

function extractJsonKeySchema(parsed: unknown): Record<string, string> | undefined {
  const out: Record<string, string> = {}
  let count = 0
  const add = (k: string, v: unknown) => { if (count < MAX_SCHEMA_KEYS && k && !(k in out)) { out[k] = v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v; count += 1 } }
  const walk = (obj: Record<string, unknown>, prefix: string, depth: number): void => {
    for (const [k, v] of Object.entries(obj)) {
      if (count >= MAX_SCHEMA_KEYS) return
      const fullKey = prefix ? `${prefix}.${k}` : k; add(fullKey, v)
      if (depth < 1 && v && typeof v === 'object') { const target = Array.isArray(v) ? (isRecord(v[0]) ? v[0] : null) : v; if (target) walk(target as Record<string, unknown>, fullKey, depth + 1) }
    }
  }
  if (Array.isArray(parsed)) { add('$root', parsed); if (isRecord(parsed[0])) walk(parsed[0], '', 0) }
  else if (isRecord(parsed)) walk(parsed, '', 0)
  else return undefined
  return count > 0 ? out : undefined
}

function extractNotableHeaders(respHeaders: Record<string, string>, secrets: readonly NamedSecret[] | undefined): Record<string, string> | undefined {
  const out: Record<string, string> = {}
  for (const [rawKey, rawVal] of Object.entries(respHeaders)) {
    const key = rawKey.toLowerCase().trim(), val = String(rawVal ?? '').trim()
    if (!key || !val) continue
    if (key === 'cache-control' || key === 'cdn-cache-control' || key === 'surrogate-control' || key === 'vary') out[key] = scrubText(val, secrets, 80)
    else if (key === 'content-type') out[key] = cleanOneLine(val.split(';')[0] ?? val, 60)
    else if (key === 'location') { const q = val.indexOf('?'); out[key] = scrubText(q >= 0 ? `${val.slice(0, q)}?<query>` : val, secrets, 100) }
    else if (key.startsWith('x-') && !INFRA_X_HEADERS.has(key) && !key.startsWith('x-ratelimit-') && !key.startsWith('x-envoy-') && !key.startsWith('x-amzn-') && !key.startsWith('x-cf-')) {
      const sensitive = SENSITIVE_HTTP_HEADER_RE.test(key) || SECRET_HEADER_NAME_RE.test(key) || TOKEN_LIKE_VALUE_RE.test(val)
      out[key] = !sensitive && SAFE_SHORT_HEADER_VAL_RE.test(val) ? scrubText(val, secrets, 32) : '<present>'
    }
  }
  return Object.keys(out).length > 0 ? out : undefined
}

function extractElicitedErrorMessage(body: string, secrets: readonly NamedSecret[] | undefined): string | undefined {
  const parsed = parseJsonSafe(body)
  let raw = ''
  if (isRecord(parsed)) {
    for (const f of ['error', 'message', 'detail', 'reason', 'hint']) {
      const v = parsed[f]
      if (typeof v === 'string' && v.trim()) { raw = v.trim(); break }
      if (isRecord(v) && typeof v.message === 'string') { raw = v.message.trim(); break }
    }
    if (!raw && Array.isArray(parsed.errors) && parsed.errors.length) raw = parsed.errors.slice(0, 3).map(e => (typeof e === 'string' ? e : isRecord(e) && typeof e.message === 'string' ? e.message : '')).filter(Boolean).join('; ')
    if (!raw && Array.isArray(parsed.required) && parsed.required.length) raw = `required: ${parsed.required.slice(0, 6).map(String).join(', ')}`
    if (!raw && Array.isArray(parsed.missing) && parsed.missing.length) raw = `missing: ${parsed.missing.slice(0, 6).map(String).join(', ')}`
  }
  if (!raw) { const t = body.trim(); if (t && !t.startsWith('<')) raw = t.slice(0, 200) }
  return raw ? scrubText(raw, secrets, ELICITED_ERROR_MAX_CHARS) : undefined
}

function extractSseEventKeys(body: string): Record<string, string> | undefined {
  const merged: Record<string, string> = {}
  let eventsParsed = 0
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line.startsWith('data:')) continue
    const parsed = parseJsonSafe(line.slice(5).trim()), keys = parsed !== undefined ? extractJsonKeySchema(parsed) : undefined
    if (!keys) continue
    for (const [k, t] of Object.entries(keys)) if (Object.keys(merged).length < MAX_SCHEMA_KEYS && !(k in merged)) merged[k] = t
    if (++eventsParsed >= 2) break
  }
  return Object.keys(merged).length > 0 ? merged : undefined
}

function harvestBenignIds(pathTemplate: string, parsed: unknown, idBag: Map<string, string>): void {
  const seg = [...pathTemplate.split('/').filter(Boolean)].reverse().find(s => !s.startsWith(':') && !s.startsWith('{'))?.toLowerCase() ?? ''
  const singular = seg.endsWith('s') && seg.length > 2 ? seg.slice(0, -1) : seg
  const inspect = (obj: Record<string, unknown>): void => {
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v !== 'string' && typeof v !== 'number') continue
      const s = String(v).trim(), kl = k.toLowerCase()
      if (!SAFE_BENIGN_ID_RE.test(s) || TOKEN_LIKE_VALUE_RE.test(s)) continue
      if (kl === 'id' || kl === 'slug' || kl.endsWith('id') || kl.endsWith('_id') || kl.endsWith('slug')) {
        if (!idBag.has(kl)) idBag.set(kl, s)
        if (singular && (kl === 'id' || kl === 'slug') && !idBag.has(`${singular}${kl}`)) idBag.set(`${singular}${kl}`, s)
      }
    }
  }
  if (Array.isArray(parsed)) { for (const item of parsed.slice(0, 3)) if (isRecord(item)) inspect(item) }
  else if (isRecord(parsed)) { inspect(parsed); for (const v of Object.values(parsed)) if (Array.isArray(v) && isRecord(v[0])) inspect(v[0]) }
}

function resolveBenignPath(pathTemplate: string, idBag: ReadonlyMap<string, string>, tenantOverride?: string): string {
  return pathTemplate.replace(PATH_PARAM_RE, (_m, cName: string | undefined, bName: string | undefined) => {
    const name = (cName ?? bName ?? 'id').trim(), lower = name.toLowerCase()
    if (tenantOverride && TENANT_PARAM_RE.test(name)) return encodeURIComponent(tenantOverride)
    const exact = idBag.get(lower) ?? idBag.get(lower.replaceAll('_', ''))
    if (exact) return encodeURIComponent(exact)
    return lower.endsWith('slug') ? (idBag.get('slug') ?? tenantOverride ?? 'default') : (idBag.get('id') ?? '1')
  })
}

function matchesElicitedError(signal: string, elicitedLower: string): boolean {
  if (!elicitedLower) return false
  if (signal.length >= 4 && elicitedLower.includes(signal.toLowerCase())) return true
  const canonical = canonicalSignalToken(signal)
  if (canonical.length >= 6 && canonicalSignalToken(elicitedLower).includes(canonical)) return true
  const words = signal.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[^A-Za-z0-9]+/g, ' ').trim().toLowerCase().split(' ').filter(w => w.length >= 2 && w !== 'x')
  return words.length >= 2 && words.every(w => elicitedLower.includes(w))
}

function extractRawSpecPathMap(specs: readonly WorldGraphSpecInput[], approvedOrigins: readonly string[]): Map<string, string> {
  const out = new Map<string, string>(), fallbackOrigin = approvedOrigins[0] ?? ''
  const record = (origin: string, rawPath: string) => {
    const clean = rawPath.split('#')[0]?.trim() ?? ''
    if (!clean.startsWith('/') || (!clean.includes('{') && !clean.includes(':'))) return
    out.set(`${origin}|${normalizeRouteTemplate(clean)}`, clean)
  }
  for (const spec of specs) {
    const origin = spec.origin?.trim() || fallbackOrigin
    if (!origin) continue
    const parsed = parseJsonSafe(spec.content)
    if (isRecord(parsed) && isRecord(parsed.paths)) { for (const p of Object.keys(parsed.paths)) record(origin, p) }
    else { for (const line of spec.content.split(/\r?\n/)) { const m = /^\s{1,6}["']?(\/[^\s"':#]+(?:#[^\s"':]+)?)["']?\s*:/.exec(line); if (m?.[1]) record(origin, m[1]) } }
  }
  return out
}

function buildProducerConsumerLinks(routeMetas: readonly RouteRuntimeMeta[], declaredOps: readonly WorldGraphDeclaredOperation[], rawPaths: ReadonlyMap<string, string>): BehavioralProducerConsumerLink[] {
  const produced: Array<{ origin: string; method: string; path: string; signal: string; canon: string }> = []
  const seenProd = new Set<string>(), elicitedByRoute = new Map<string, string>()
  const pushProd = (origin: string, method: string, path: string, rawKey: string) => {
    const leaf = rawKey.includes('.') ? rawKey.slice(rawKey.lastIndexOf('.') + 1) : rawKey, canon = canonicalSignalToken(leaf)
    if (canon.length < 4 || GENERIC_KEYS.has(canon)) return
    const k = `${origin}|${method}|${path}|${leaf.toLowerCase()}`
    if (!seenProd.has(k)) { seenProd.add(k); produced.push({ origin, method, path, signal: leaf, canon }) }
  }
  for (const { profile: p } of routeMetas) {
    for (const k of Object.keys(p.responseKeys ?? {})) pushProd(p.origin, p.method, p.path, k)
    for (const k of Object.keys(p.streamEventKeys ?? {})) pushProd(p.origin, p.method, p.path, k)
    for (const h of Object.keys(p.headers ?? {})) if (h.startsWith('x-')) pushProd(p.origin, p.method, p.path, h)
    if (p.elicitedError) elicitedByRoute.set(`${p.origin}|${p.method}|${p.path}`, p.elicitedError.toLowerCase())
  }
  if (!produced.length) return []
  const scored: Array<{ link: BehavioralProducerConsumerLink; score: number }> = [], seenLinks = new Set<string>()
  for (const op of declaredOps) {
    const cPath = normalizeRouteTemplate(op.pathTemplate), rawPath = rawPaths.get(`${op.origin}|${cPath}`) ?? op.pathTemplate
    const pathParams = [...rawPath.matchAll(PATH_PARAM_RE)].map(m => canonicalSignalToken(m[1] ?? m[2] ?? ''))
    const queryParams = (op.params ?? []).map(canonicalSignalToken), bodyKeys = (op.bodyKeys ?? []).map(canonicalSignalToken)
    const elicited = elicitedByRoute.get(`${op.origin}|${op.method}|${cPath}`) ?? ''
    for (const prod of produced) {
      if (prod.origin === op.origin && prod.method === op.method && prod.path === cPath) continue
      const matchedIn: BehavioralProducerConsumerLink['matchedIn'] | null = pathParams.includes(prod.canon) ? 'path_param'
        : queryParams.includes(prod.canon) ? 'query_param' : bodyKeys.includes(prod.canon) ? 'body_key'
        : (elicited && matchesElicitedError(prod.signal, elicited)) ? 'elicited_error' : null
      if (!matchedIn) continue
      const dk = `${prod.origin}|${prod.method}|${prod.path}->${op.origin}|${op.method}|${cPath}|${prod.canon}`
      if (seenLinks.has(dk)) continue
      seenLinks.add(dk)
      const score = (prod.origin !== op.origin ? 40 : 10) + (matchedIn === 'elicited_error' ? 25 : matchedIn === 'body_key' ? 20 : 15) + (SIGNAL_BOOST_RE.test(prod.signal) ? 20 : 0) + (SAFE_ELICIT_METHODS.has(op.method) ? 10 : 0)
      scored.push({ score, link: { producerOrigin: prod.origin, producerMethod: prod.method, producerPath: prod.path, consumerOrigin: op.origin, consumerMethod: op.method, consumerPath: cPath, signal: prod.signal, matchedIn } })
    }
  }
  return scored.sort((a, b) => b.score - a.score).slice(0, MAX_LINKS).map(s => s.link)
}

const ANOMALY_BASE_SCORE: Record<BehavioralAnomalyKind, number> = {
  public_cache_with_custom_header: 100, dual_tenant_cross_org_diff: 95, cross_tenant_or_unauth_2xx: 90, redirect_3xx_location: 85, revoked_persona_2xx: 60,
}
const scoreAnomaly = (a: BehavioralDossierAnomaly): number =>
  ANOMALY_BASE_SCORE[a.kind] + (STREAM_PATH_RE.test(a.path) ? 30 : 0) + (HIGH_SIGNAL_PATH_RE.test(a.path) ? 20 : 0) - (HEALTH_PATH_RE.test(a.path) ? 40 : 0)

function selectPrioritizedAnomalies(anomalies: readonly BehavioralDossierAnomaly[], cap: number): BehavioralDossierAnomaly[] {
  if (cap <= 0 || !anomalies.length) return []
  const ordered = anomalies.map((a, idx) => ({ a, idx, score: scoreAnomaly(a) })).sort((x, y) => (y.score - x.score) || (x.idx - y.idx))
  const picked: BehavioralDossierAnomaly[] = [], used = new Set<number>(), seenKinds = new Set<BehavioralAnomalyKind>()
  let revokedPicked = 0
  const canPick = (a: BehavioralDossierAnomaly) => a.kind !== 'revoked_persona_2xx' || revokedPicked < 3
  for (const item of ordered) { if (picked.length < cap && !seenKinds.has(item.a.kind) && canPick(item.a)) { seenKinds.add(item.a.kind); used.add(item.idx); picked.push(item.a); if (item.a.kind === 'revoked_persona_2xx') revokedPicked += 1 } }
  for (const item of ordered) { if (picked.length < cap && !used.has(item.idx) && canPick(item.a)) { used.add(item.idx); picked.push(item.a); if (item.a.kind === 'revoked_persona_2xx') revokedPicked += 1 } }
  return picked
}

function detectRouteAnomalies(metas: readonly RouteRuntimeMeta[], tiers: GreyBoxBehavioralDossier['personaTiers']): BehavioralDossierAnomaly[] {
  const anomalies: BehavioralDossierAnomaly[] = [], seen = new Set<string>()
  const push = (a: BehavioralDossierAnomaly) => { const k = `${a.kind}|${a.origin}|${a.method}|${a.path}|${a.persona}`; if (!seen.has(k)) { seen.add(k); anomalies.push(a) } }
  for (const meta of metas) {
    const p = meta.profile, isHealth = HEALTH_PATH_RE.test(p.path), headers = p.headers ?? {}
    const sensKeys = Object.keys(p.responseKeys ?? {}).filter(k => SENSITIVE_DATA_KEY_RE.test(k))
    const customX = Object.keys(headers).filter(h => h.startsWith('x-')), anonStatus = p.statuses.anonymous
    const anonGot2xx = anonStatus !== undefined && anonStatus >= 200 && anonStatus < 300
    const isPublicSpec = Boolean(meta.authRequirement && PUBLIC_AUTH_RE.test(meta.authRequirement))
    const cacheHeader = headers['cache-control'] ?? headers['cdn-cache-control'] ?? headers['surrogate-control'] ?? ''

    if (tiers.revokedStale && !anonGot2xx) {
      const revStatus = p.statuses[tiers.revokedStale]
      if (revStatus !== undefined && revStatus >= 200 && revStatus < 300) {
        const anonBlocked = anonStatus === 401 || anonStatus === 403, isStream = Boolean(p.streamEventKeys) || headers['content-type']?.includes('text/event-stream')
        if (anonBlocked || isStream || (!isPublicSpec && !isHealth && (anonStatus === undefined || anonStatus >= 400))) {
          push({ kind: 'revoked_persona_2xx', origin: p.origin, method: p.method, path: p.path, persona: tiers.revokedStale, status: revStatus, detail: anonBlocked ? `revoked persona got ${revStatus} while anonymous got ${anonStatus}` : `revoked persona got ${revStatus} on protected/stream route` })
        }
      }
    }
    if (cacheHeader && CACHE_PUBLIC_RE.test(cacheHeader) && (customX.length > 0 || sensKeys.length > 0)) {
      const actor = tiers.primaryMember ?? 'anonymous'
      push({ kind: 'public_cache_with_custom_header', origin: p.origin, method: p.method, path: p.path, persona: actor, status: p.statuses[actor] ?? 200, detail: `Cache-Control=${cacheHeader}${customX.length ? ` with ${customX.slice(0, 3).join(',')}` : ' with user/tenant keys'}` })
    }
    for (const [persona, status] of Object.entries(p.statuses)) {
      if (status >= 300 && status < 400 && headers.location) { push({ kind: 'redirect_3xx_location', origin: p.origin, method: p.method, path: p.path, persona, status, detail: `redirect ${status} -> ${headers.location}` }); break }
    }
    if (!isHealth && sensKeys.length > 0) {
      if (anonGot2xx) push({ kind: 'cross_tenant_or_unauth_2xx', origin: p.origin, method: p.method, path: p.path, persona: 'anonymous', status: anonStatus!, detail: `unauthenticated ${anonStatus} exposing keys [${sensKeys.slice(0, 4).join(',')}]` })
      else if (tiers.crossTenantMember) {
        const ctStatus = p.statuses[tiers.crossTenantMember]
        if (ctStatus !== undefined && ctStatus >= 200 && ctStatus < 300 && HAS_PATH_PARAM_RE.test(p.path)) push({ kind: 'cross_tenant_or_unauth_2xx', origin: p.origin, method: p.method, path: p.path, persona: tiers.crossTenantMember, status: ctStatus, detail: `cross-tenant member got ${ctStatus} exposing [${sensKeys.slice(0, 4).join(',')}]` })
      }
    }
    if (tiers.multiTenant) {
      const k0 = `${tiers.multiTenant}@0`, k1 = `${tiers.multiTenant}@1`
      const ck0 = meta.rawCacheKeysByPersona.get(k0), ck1 = meta.rawCacheKeysByPersona.get(k1)
      const perm0 = meta.permSignatureByPersona.get(k0), perm1 = meta.permSignatureByPersona.get(k1)
      const e0 = meta.hasElevatedPermByPersona.get(k0) ?? false, e1 = meta.hasElevatedPermByPersona.get(k1) ?? false
      if (ck0 && ck1 && ck0 === ck1) push({ kind: 'dual_tenant_cross_org_diff', origin: p.origin, method: p.method, path: p.path, persona: tiers.multiTenant, status: p.statuses[tiers.multiTenant] ?? 200, detail: 'multi-tenant persona observed identical cacheKey across two distinct org scopes' })
      else if ((perm0 && perm1 && perm0 !== perm1) || (e0 !== e1) || (e0 && e1)) push({ kind: 'dual_tenant_cross_org_diff', origin: p.origin, method: p.method, path: p.path, persona: tiers.multiTenant, status: p.statuses[tiers.multiTenant] ?? 200, detail: 'multi-tenant persona observed divergent or elevated permissions across org scopes' })
    }
  }
  return selectPrioritizedAnomalies(anomalies, 24)
}

async function runPool(tasks: ReadonlyArray<() => Promise<void>>, concurrency: number): Promise<void> {
  let cursor = 0
  const worker = async () => { while (cursor < tasks.length) { const i = cursor++; await tasks[i]!() } }
  await Promise.all(Array.from({ length: Math.min(concurrency, tasks.length) }, () => worker()))
}

function recordInMemoryTenantIndicators(meta: RouteRuntimeMeta, key: string, parsed: unknown): void {
  if (!isRecord(parsed)) return
  const ck = parsed.cacheKey ?? parsed.cache_key ?? parsed.etag
  if (typeof ck === 'string' && ck.trim()) meta.rawCacheKeysByPersona.set(key, ck.trim())
  const perms = parsed.permissions ?? parsed.roles ?? parsed.scopes
  if (Array.isArray(perms)) {
    const norm = perms.map(v => String(v).toLowerCase()).sort().join(',')
    meta.permSignatureByPersona.set(key, norm)
    if (ELEVATED_PERM_RE.test(norm)) meta.hasElevatedPermByPersona.set(key, true)
  } else if (typeof parsed.role === 'string' && ELEVATED_PERM_RE.test(parsed.role)) {
    meta.permSignatureByPersona.set(key, parsed.role.toLowerCase()); meta.hasElevatedPermByPersona.set(key, true)
  }
}

const CACHE_HEADER_KEYS = new Set(['cache-control', 'cdn-cache-control', 'surrogate-control'])
function mergeNotableHeaders(prev: Record<string, string> | undefined, notable: Record<string, string> | undefined, status: number): Record<string, string> | undefined {
  if (!notable) return prev
  const merged = { ...(prev ?? {}) }
  for (const [hk, hv] of Object.entries(notable)) {
    if (CACHE_HEADER_KEYS.has(hk) && merged[hk] && CACHE_PUBLIC_RE.test(merged[hk]!) && !CACHE_PUBLIC_RE.test(hv)) continue
    if (merged[hk] && !(status >= 200 && status < 300) && hk !== 'location') continue
    merged[hk] = hv
  }
  return merged
}
const canProbeCrossTenantOnRoute = (normPath: string, authRequirement: string | undefined, meta: RouteRuntimeMeta): boolean => {
  if (SEARCH_OR_LIST_PATH_RE.test(normPath) || HEALTH_PATH_RE.test(normPath)) return false
  if ((authRequirement && PUBLIC_AUTH_RE.test(authRequirement)) || CROSS_TENANT_SAFE_PATH_RE.test(normPath)) return true
  const h = meta.profile.headers ?? {}
  return CACHE_PUBLIC_RE.test(h['cache-control'] ?? h['cdn-cache-control'] ?? h['surrogate-control'] ?? '') || Boolean(h.vary)
}
const readOpPriority = (op: WorldGraphDeclaredOperation): number => {
  const p = normalizeRouteTemplate(op.pathTemplate)
  return (STREAM_PATH_RE.test(p) ? 45 : 0) + (AUTH_REDIRECT_PATH_RE.test(p) ? 40 : 0) + (CROSS_TENANT_SAFE_PATH_RE.test(p) ? 35 : 0) + (SEARCH_OR_LIST_PATH_RE.test(p) ? 30 : 0) + (HIGH_SIGNAL_PATH_RE.test(p) ? 20 : 0) - (HEALTH_PATH_RE.test(p) ? 50 : 0)
}
const writeOpPriority = (op: WorldGraphDeclaredOperation): number => {
  const p = normalizeRouteTemplate(op.pathTemplate)
  return (AUTH_REDIRECT_PATH_RE.test(p) ? 40 : 0) + (WRITE_PRIORITY_PATH_RE.test(p) ? 30 : 0) + (HIGH_SIGNAL_PATH_RE.test(p) ? 15 : 0)
}

async function probeReadMatrix(ctx: ProbeContext, readOps: readonly WorldGraphDeclaredOperation[]): Promise<void> {
  const primaryTenant = ctx.primaryPersona.tenants[0]
  const hasSingleTenantPrimary = ctx.primaryPersona.slot === 'primaryMember' && ctx.primaryPersona.tenants.length <= 1
  const ordered = [...readOps].sort((a, b) => readOpPriority(b) - readOpPriority(a)).map(op => {
    const normPath = normalizeRouteTemplate(op.pathTemplate), isParam = op.pathTemplate.includes(':') || op.pathTemplate.includes('{')
    const rawPath = isParam ? (ctx.rawPaths.get(`${op.origin}|${normPath}`) ?? op.pathTemplate) : op.pathTemplate
    const isStream = STREAM_PATH_RE.test(normPath), isHealth = HEALTH_PATH_RE.test(normPath)
    const hasTenantParam = isParam && [...rawPath.matchAll(PATH_PARAM_RE)].some(m => TENANT_PARAM_RE.test(m[1] ?? m[2] ?? ''))
    return { op, normPath, rawPath, isParam, isStream, isHealth, hasTenantParam, reqHeaders: isStream ? { accept: 'text/event-stream, application/json' } : { accept: 'application/json, */*;q=0.8' }, timeoutMs: isStream ? ctx.streamTimeoutMs : ctx.requestTimeoutMs }
  })
  const runSingle = async (item: (typeof ordered)[number], persona: SelectedPersona) => {
    const meta = ctx.getOrCreateMeta(item.op.origin, item.op.method, item.normPath, item.op.authRequirement)
    if ((item.isHealth && persona.slot !== 'primaryMember' && persona.slot !== 'anonymous') || (persona.slot === 'crossTenantMember' && !canProbeCrossTenantOnRoute(item.normPath, item.op.authRequirement, meta))) return
    if (persona.slot === 'multiTenant' && hasSingleTenantPrimary && SEARCH_OR_LIST_PATH_RE.test(item.normPath)) return
    if (persona.slot === 'multiTenant' && item.hasTenantParam && persona.tenants.length >= 2) {
      for (let ti = 0; ti < 2; ti += 1) { const ex = await ctx.probe({ origin: item.op.origin, method: item.op.method as HttpMethod, pathAndQuery: resolveBenignPath(item.rawPath, ctx.idBag, persona.tenants[ti]!), persona, headers: item.reqHeaders, timeoutMs: item.timeoutMs }); if (ex) ctx.absorbReadResult(meta, persona, ex, false, `${persona.handle}@${ti}`) }
      return
    }
    const resolved = item.isParam ? resolveBenignPath(item.rawPath, ctx.idBag, primaryTenant) : item.rawPath
    const ex = await ctx.probe({ origin: item.op.origin, method: item.op.method as HttpMethod, pathAndQuery: resolved, persona, headers: item.reqHeaders, timeoutMs: item.timeoutMs })
    if (!ex) return
    ctx.absorbReadResult(meta, persona, ex, persona.slot === 'primaryMember')
    if ((item.isStream || (ex.respHeaders['content-type'] ?? '').toLowerCase().includes('text/event-stream')) && !ctx.streamCandidates.has(`${item.op.origin}|${item.normPath}`)) ctx.streamCandidates.set(`${item.op.origin}|${item.normPath}`, { origin: item.op.origin, path: item.normPath, rawPath: item.rawPath, resolvedPath: resolved })
  }
  // Wave 1 (round-robin fairness): 1 primaryMember probe across ALL declared read ops (bare -> param -> health) before secondary personas
  await runPool(ordered.filter(i => !i.isHealth && !i.isParam).map(i => () => runSingle(i, ctx.primaryPersona)), ctx.concurrency)
  await runPool(ordered.filter(i => !i.isHealth && i.isParam).map(i => () => runSingle(i, ctx.primaryPersona)), ctx.concurrency)
  await runPool(ordered.filter(i => i.isHealth).map(i => () => runSingle(i, ctx.primaryPersona)), ctx.concurrency)
  // Wave 2: secondary persona variants round-robin by persona (anonymous first to prevent public-200 revoked FP)
  const slotRank: Record<SelectedPersona['slot'], number> = { primaryMember: 0, anonymous: 1, revokedStale: 2, multiTenant: 3, crossTenantMember: 4 }
  const secondaries = ctx.personas.filter(p => p !== ctx.primaryPersona).sort((a, b) => slotRank[a.slot] - slotRank[b.slot])
  for (const persona of secondaries) {
    await runPool(ordered.map(i => () => runSingle(i, persona)), ctx.concurrency)
    if (persona.slot === 'multiTenant' && persona.tenants.length >= 2) {
      const headerTasks: Array<() => Promise<void>> = []
      for (const i of ordered.filter(o => !o.isParam && !o.isHealth && !(hasSingleTenantPrimary && SEARCH_OR_LIST_PATH_RE.test(o.normPath))).slice(0, 6)) {
        const meta = ctx.getOrCreateMeta(i.op.origin, i.op.method, i.normPath, i.op.authRequirement)
        for (let ti = 0; ti < 2; ti += 1) {
          const tenantVal = persona.tenants[ti]!
          headerTasks.push(async () => { const ex = await ctx.probe({ origin: i.op.origin, method: i.op.method as HttpMethod, pathAndQuery: i.rawPath, persona, headers: { accept: 'application/json', 'x-org-slug': tenantVal, 'x-tenant-id': tenantVal } }); if (ex) ctx.absorbReadResult(meta, persona, ex, false, `${persona.handle}@${ti}`) })
        }
      }
      await runPool(headerTasks, ctx.concurrency)
    }
  }
}

async function probeMutatingAndDiscovery(
  ctx: ProbeContext, writeOps: readonly WorldGraphDeclaredOperation[],
  graphqlOps: ReadonlyMap<string, { origin: string; path: string; opNames: string[] }>, streamReadOps: readonly WorldGraphDeclaredOperation[],
): Promise<BehavioralGraphqlSummary[]> {
  const primaryTenant = ctx.primaryPersona.tenants[0]
  for (const op of streamReadOps) {
    const normPath = normalizeRouteTemplate(op.pathTemplate), k = `${op.origin}|${normPath}`
    if (!ctx.streamCandidates.has(k)) ctx.streamCandidates.set(k, { origin: op.origin, path: normPath, rawPath: ctx.rawPaths.get(k) ?? op.pathTemplate })
  }
  const graphqlResults: BehavioralGraphqlSummary[] = [], discoveryTasks: Array<() => Promise<void>> = []
  for (const cand of ctx.streamCandidates.values()) {
    const meta = ctx.getOrCreateMeta(cand.origin, 'GET', cand.path), resolvedPath = cand.resolvedPath ?? resolveBenignPath(cand.rawPath, ctx.idBag, primaryTenant)
    discoveryTasks.push(async () => {
      if (!meta.profile.streamEventKeys || meta.profile.statuses[ctx.primaryPersona.handle] === undefined) {
        const ex = await ctx.probe({ origin: cand.origin, method: 'GET', pathAndQuery: resolvedPath, persona: ctx.primaryPersona, headers: { accept: 'text/event-stream' }, timeoutMs: ctx.streamTimeoutMs })
        if (ex) ctx.absorbReadResult(meta, ctx.primaryPersona, ex, false)
      }
      const revStatus = ctx.revokedPersona ? meta.profile.statuses[ctx.revokedPersona.handle] : -1
      if (ctx.revokedPersona && (revStatus === undefined || (revStatus >= 200 && revStatus < 300))) {
        const revEx = await ctx.probe({ origin: cand.origin, method: 'GET', pathAndQuery: resolvedPath, persona: ctx.revokedPersona, headers: { accept: 'text/event-stream' }, timeoutMs: ctx.streamTimeoutMs })
        if (revEx) ctx.absorbReadResult(meta, ctx.revokedPersona, revEx, false)
      }
    })
  }
  for (const gql of graphqlOps.values()) {
    discoveryTasks.push(async () => {
      const summary: BehavioralGraphqlSummary = { origin: gql.origin, path: gql.path, queries: [], mutations: [] }
      const ex = await ctx.probe({ origin: gql.origin, method: 'POST', pathAndQuery: gql.path, persona: ctx.primaryPersona, headers: { 'content-type': 'application/json', accept: 'application/json' }, body: GRAPHQL_INTROSPECTION_BODY })
      if (ex && ex.status >= 200 && ex.status < 300) {
        const parsed = parseJsonSafe(ex.body) as { data?: { __schema?: { queryType?: { fields?: Array<{ name?: string; args?: Array<{ name?: string }> }> }; mutationType?: { fields?: Array<{ name?: string; args?: Array<{ name?: string }> }> } } } } | undefined
        const fmt = (fields?: Array<{ name?: string; args?: Array<{ name?: string }> }>) => (fields ?? []).slice(0, 20).flatMap(f => {
          if (typeof f?.name !== 'string' || f.name.startsWith('__')) return []
          const args = (f.args ?? []).map(a => a?.name).filter((n): n is string => typeof n === 'string').slice(0, 5)
          return [args.length ? `${f.name}(${args.join(',')})` : f.name]
        })
        summary.queries = fmt(parsed?.data?.__schema?.queryType?.fields); summary.mutations = fmt(parsed?.data?.__schema?.mutationType?.fields)
      }
      if (gql.opNames.length > 0) {
        summary.probedOperations = {}
        for (const opName of gql.opNames.slice(0, 8)) { const opEx = await ctx.probe({ origin: gql.origin, method: 'POST', pathAndQuery: gql.path, persona: ctx.primaryPersona, headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ operationName: opName, query: `query ${opName} { __typename }` }) }); if (opEx) summary.probedOperations[opName] = opEx.status }
      }
      if (summary.queries.length || summary.mutations.length || Object.keys(summary.probedOperations ?? {}).length) graphqlResults.push(summary)
    })
  }
  await runPool(discoveryTasks, ctx.concurrency)
  const orderedWrites = [...writeOps].sort((a, b) => writeOpPriority(b) - writeOpPriority(a))
  await runPool(orderedWrites.map(op => async () => {
    const normPath = normalizeRouteTemplate(op.pathTemplate), rawPath = ctx.rawPaths.get(`${op.origin}|${normPath}`) ?? op.pathTemplate
    const meta = ctx.getOrCreateMeta(op.origin, op.method, normPath, op.authRequirement)
    const ex = await ctx.probe({ origin: op.origin, method: op.method as HttpMethod, pathAndQuery: resolveBenignPath(rawPath, ctx.idBag, primaryTenant), persona: ctx.primaryPersona, headers: { 'content-type': 'application/json', accept: 'application/json' }, body: '{}' })
    if (!ex) return
    meta.profile.statuses[ctx.primaryPersona.handle] = ex.status
    meta.profile.headers = mergeNotableHeaders(meta.profile.headers, extractNotableHeaders(ex.respHeaders, ctx.secrets), ex.status)
    if (ex.status === 400 || ex.status === 401 || ex.status === 403 || ex.status === 422) { const msg = extractElicitedErrorMessage(ex.body, ctx.secrets); if (msg) meta.profile.elicitedError = msg }
    else if (ex.status >= 200 && ex.status < 300) { const parsed = parseJsonSafe(ex.body), schema = parsed !== undefined ? extractJsonKeySchema(parsed) : undefined; if (schema) meta.profile.responseKeys = { ...(meta.profile.responseKeys ?? {}), ...schema } }
  }), ctx.concurrency)
  return graphqlResults
}

/** Collect the bounded Stage-1 Active Behavioral Recon Dossier (`null` under `--no-llm`, white-box, or tier 0). */
export async function collectGreyBoxBehavioralDossier(input: BehavioralDossierInput): Promise<GreyBoxBehavioralDossier | null> {
  if (input.sourceMounted || input.capabilityTier <= 0 || input.noLlm) return null
  const approvedSet = new Set(input.approvedOrigins)
  if (approvedSet.size === 0) return null

  const budgetLimit = Math.max(1, Math.min(HARD_MAX_PROBES, Math.floor(input.maxProbes ?? DEFAULT_MAX_PROBES)))
  const wallTimeoutMs = Math.max(500, Math.min(DEFAULT_WALL_TIMEOUT_MS, Math.floor(input.wallTimeoutMs ?? DEFAULT_WALL_TIMEOUT_MS)))
  const concurrency = Math.max(1, Math.min(HARD_MAX_CONCURRENCY, Math.floor(input.concurrency ?? DEFAULT_CONCURRENCY)))
  const requestTimeoutMs = Math.max(500, Math.min(10_000, Math.floor(input.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS))), streamTimeoutMs = Math.max(300, Math.min(3_000, Math.floor(input.streamTimeoutMs ?? DEFAULT_STREAM_TIMEOUT_MS)))
  const { selected: personas, summary: personaTiers } = classifyDossierPersonas(input.personas)
  const declaredOps = extractDeclaredOperations({ specs: input.specs, endpoints: input.endpoints, approvedOrigins: input.approvedOrigins, maxOperations: HARD_MAX_PROBES })
  if (!declaredOps.length) return { version: 1, probesExecuted: 0, budgetLimit, timedOut: false, personaTiers, anomalies: [], routes: [], graphql: [], producerConsumerLinks: [] }
  const deadline = Date.now() + wallTimeoutMs, controller = new AbortController()
  let timedOut = false, probesExecuted = 0, activeBudgetLimit = budgetLimit
  const onParentAbort = () => controller.abort(input.signal?.reason)
  if (input.signal?.aborted) controller.abort(input.signal.reason)
  else input.signal?.addEventListener('abort', onParentAbort, { once: true })
  const timer = setTimeout(() => { timedOut = true; controller.abort(new Error('behavioral dossier wall timeout')) }, wallTimeoutMs)
  if (typeof timer.unref === 'function') timer.unref()
  const routeMetas = new Map<string, RouteRuntimeMeta>(), idBag = new Map<string, string>(), streamCandidates = new Map<string, { origin: string; path: string; rawPath: string; resolvedPath?: string }>()
  const getOrCreateMeta = (origin: string, method: string, path: string, authRequirement?: string): RouteRuntimeMeta => {
    const k = `${origin}|${method}|${path}`, existing = routeMetas.get(k)
    if (existing) return existing
    const created: RouteRuntimeMeta = { profile: { origin, method, path, statuses: {} }, authRequirement, rawCacheKeysByPersona: new Map(), permSignatureByPersona: new Map(), hasElevatedPermByPersona: new Map() }
    routeMetas.set(k, created); return created
  }
  const probe: ProbeContext['probe'] = async args => {
    if (controller.signal.aborted || Date.now() >= deadline || probesExecuted >= activeBudgetLimit || !approvedSet.has(args.origin) || !input.grant.canRead(args.origin)) return null
    if (args.persona?.originAllowlist && !args.persona.originAllowlist.has(args.origin)) return null
    probesExecuted += 1
    try {
      const ex = await input.broker.executeHttp({
        origin: args.origin, method: args.method, pathAndQuery: args.pathAndQuery, followRedirects: false,
        ...(args.headers ? { headers: args.headers } : {}), ...(args.body !== undefined ? { body: args.body } : {}),
        ...(args.persona?.personaArg ? { persona: args.persona.personaArg } : {}),
        timeoutMs: Math.min(args.timeoutMs ?? requestTimeoutMs, Math.max(250, deadline - Date.now())),
        ...(input.runId ? { runId: input.runId } : {}), ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
        ...(input.scopeRevision !== undefined ? { scopeRevision: input.scopeRevision } : {}), ...(input.secrets ? { secrets: input.secrets } : {}),
      }, input.grant, controller.signal)
      input.onExchange?.(ex); return ex
    } catch { return null }
  }
  const absorbReadResult: ProbeContext['absorbReadResult'] = (meta, persona, ex, harvestIds, tenantTag) => {
    meta.profile.statuses[persona.handle] = ex.status
    meta.profile.headers = mergeNotableHeaders(meta.profile.headers, extractNotableHeaders(ex.respHeaders, input.secrets), ex.status)
    if ((ex.respHeaders['content-type'] ?? ex.mediaType ?? '').toLowerCase().includes('text/event-stream')) {
      const evKeys = extractSseEventKeys(ex.body); if (evKeys) meta.profile.streamEventKeys = { ...(meta.profile.streamEventKeys ?? {}), ...evKeys }; return
    }
    const parsed = parseJsonSafe(ex.body)
    if (parsed !== undefined && ex.status >= 200 && ex.status < 300) {
      const schema = extractJsonKeySchema(parsed); if (schema) meta.profile.responseKeys = { ...(meta.profile.responseKeys ?? {}), ...schema }
      if (harvestIds) harvestBenignIds(meta.profile.path, parsed, idBag)
      if (tenantTag) recordInMemoryTenantIndicators(meta, tenantTag, parsed)
    }
  }

  try {
    const readOps: WorldGraphDeclaredOperation[] = [], writeOps: WorldGraphDeclaredOperation[] = []
    const graphqlOps = new Map<string, { origin: string; path: string; opNames: string[] }>()
    const seenRead = new Set<string>(), seenWrite = new Set<string>()
    for (const op of declaredOps) {
      if (!approvedSet.has(op.origin)) continue
      const normPath = normalizeRouteTemplate(op.pathTemplate)
      if (GRAPHQL_PATH_RE.test(normPath)) {
        const g = graphqlOps.get(`${op.origin}|${normPath}`) ?? { origin: op.origin, path: normPath, opNames: [] }
        if (op.operationName && !g.opNames.includes(op.operationName)) g.opNames.push(op.operationName)
        graphqlOps.set(`${op.origin}|${normPath}`, g)
      } else if (READ_METHODS.has(op.method) && !seenRead.has(`${op.origin}|${op.method}|${normPath}`)) {
        seenRead.add(`${op.origin}|${op.method}|${normPath}`); readOps.push(op)
      } else if (SAFE_ELICIT_METHODS.has(op.method) && !seenWrite.has(`${op.origin}|${op.method}|${normPath}`)) {
        seenWrite.add(`${op.origin}|${op.method}|${normPath}`); writeOps.push(op)
      }
    }
    const rawPaths = extractRawSpecPathMap(input.specs, input.approvedOrigins)
    const revokedPersona = personas.find(p => p.slot === 'revokedStale')
    const streamReadOps = readOps.filter(op => STREAM_PATH_RE.test(normalizeRouteTemplate(op.pathTemplate)))
    const discoveryDemand = writeOps.length + streamReadOps.length * (revokedPersona ? 2 : 1) + [...graphqlOps.values()].reduce((n, g) => n + 1 + Math.min(8, g.opNames.length), 0)
    const reservedDiscovery = discoveryDemand === 0 ? 0
      : budgetLimit >= 160 ? Math.min(Math.max(RESERVED_DISCOVERY_PROBES, Math.min(120, discoveryDemand + 8)), Math.floor(budgetLimit * 0.5))
      : Math.min(discoveryDemand + 2, Math.max(1, Math.floor(budgetLimit * 0.45)))
    const ctx: ProbeContext = { personas, primaryPersona: personas.find(p => p.slot === 'primaryMember') ?? personas[0]!, revokedPersona, multiPersona: personas.find(p => p.slot === 'multiTenant'), secrets: input.secrets, requestTimeoutMs, streamTimeoutMs, concurrency, idBag, rawPaths, streamCandidates, getOrCreateMeta, probe, absorbReadResult }
    activeBudgetLimit = Math.max(1, budgetLimit - reservedDiscovery)
    await probeReadMatrix(ctx, readOps)
    activeBudgetLimit = budgetLimit
    const graphql = await probeMutatingAndDiscovery(ctx, writeOps, graphqlOps, streamReadOps)
    const allMetas = [...routeMetas.values()].filter(m => Object.keys(m.profile.statuses).length > 0)
    const anomalies = detectRouteAnomalies(allMetas, personaTiers)
    const producerConsumerLinks = buildProducerConsumerLinks(allMetas, declaredOps, rawPaths)
    const anomalyRouteKeys = new Set(anomalies.map(a => `${a.origin}|${a.method}|${a.path}`))
    const routeScore = (m: RouteRuntimeMeta) =>
      (anomalyRouteKeys.has(`${m.profile.origin}|${m.profile.method}|${m.profile.path}`) ? 100 : 0) + (m.profile.elicitedError ? 40 : 0)
      + (m.profile.streamEventKeys ? 35 : 0) + (Object.keys(m.profile.headers ?? {}).some(h => h.startsWith('x-') || h === 'location') ? 25 : 0)
      + (Object.keys(m.profile.responseKeys ?? {}).length > 0 ? 15 : 0)
    allMetas.sort((a, b) => routeScore(b) - routeScore(a))
    return { version: 1, probesExecuted, budgetLimit, timedOut, personaTiers, anomalies, routes: allMetas.map(m => m.profile), graphql, producerConsumerLinks }
  } finally {
    clearTimeout(timer); input.signal?.removeEventListener('abort', onParentAbort)
  }
}

const isProtectedRoute = (r: BehavioralRouteProfile): boolean => Boolean(r.elicitedError || r.streamEventKeys || Object.keys(r.headers ?? {}).some(h => h.startsWith('x-') || h === 'location' || ((h === 'cache-control' || h === 'cdn-cache-control' || h === 'surrogate-control') && CACHE_PUBLIC_RE.test(r.headers?.[h] ?? ''))))

function prioritizeInformativeRoutes(routes: readonly BehavioralRouteProfile[], anomalies: readonly BehavioralDossierAnomaly[], cap: number): BehavioralRouteProfile[] {
  const anomKeys = new Set(anomalies.map(a => `${a.origin}|${a.method}|${a.path}`))
  const score = (r: BehavioralRouteProfile) => (r.streamEventKeys ? 60 : 0) + (r.elicitedError ? 55 : 0) + (Object.keys(r.headers ?? {}).some(h => h.startsWith('x-') || h === 'location') ? 45 : 0) + (anomKeys.has(`${r.origin}|${r.method}|${r.path}`) ? 35 : 0) + (HIGH_SIGNAL_PATH_RE.test(r.path) ? 15 : 0) + (Object.keys(r.responseKeys ?? {}).length > 0 ? 10 : 0)
  const informative = routes.filter(r => isProtectedRoute(r) || Object.keys(r.responseKeys ?? {}).length > 0)
  const ordered = (informative.length ? informative : [...routes]).map((r, idx) => ({ r, idx, score: score(r) })).sort((a, b) => (b.score - a.score) || (a.idx - b.idx))
  const pinned: BehavioralRouteProfile[] = [], used = new Set<number>()
  for (const pred of [(r: BehavioralRouteProfile) => Boolean(r.streamEventKeys), (r: BehavioralRouteProfile) => Boolean(r.elicitedError), (r: BehavioralRouteProfile) => Object.keys(r.headers ?? {}).some(h => h.startsWith('x-') || h === 'location')]) {
    const hit = ordered.find(item => !used.has(item.idx) && pred(item.r))
    if (hit && pinned.length < cap) { used.add(hit.idx); pinned.push(hit.r) }
  }
  for (const item of ordered) { if (pinned.length < cap && !used.has(item.idx)) { used.add(item.idx); pinned.push(item.r) } }
  return pinned
}

/** Deterministically compact a dossier to fit strictly within `maxBytes` UTF-8 JSON bytes (default 10 KB) with balanced per-section preservation. */
export function compactBehavioralDossierForPrompt(dossier: GreyBoxBehavioralDossier, maxBytes = BEHAV_DOSSIER_PROMPT_MAX_BYTES): GreyBoxBehavioralDossier {
  const out: GreyBoxBehavioralDossier = {
    version: 1, probesExecuted: dossier.probesExecuted, budgetLimit: dossier.budgetLimit, timedOut: dossier.timedOut,
    personaTiers: { ...dossier.personaTiers, elevatedExcluded: [...dossier.personaTiers.elevatedExcluded] },
    anomalies: [...dossier.anomalies], routes: dossier.routes.map(r => ({ ...r })),
    graphql: dossier.graphql.map(g => ({ ...g, queries: [...g.queries], mutations: [...g.mutations] })),
    producerConsumerLinks: [...dossier.producerConsumerLinks],
  }
  const fits = () => Buffer.byteLength(JSON.stringify(out), 'utf8') <= maxBytes
  if (fits()) return out
  out.anomalies = selectPrioritizedAnomalies(out.anomalies, 10)
  out.routes = prioritizeInformativeRoutes(out.routes, out.anomalies, 16)
  if (out.producerConsumerLinks.length > 10) out.producerConsumerLinks = out.producerConsumerLinks.slice(0, 10)
  if (fits()) return out
  const trimTo = (anoms: number, links: number, routes: number) => {
    if (!fits() && out.anomalies.length > anoms) out.anomalies = selectPrioritizedAnomalies(out.anomalies, anoms)
    if (!fits() && out.producerConsumerLinks.length > links) out.producerConsumerLinks.length = links
    if (!fits() && out.routes.length > routes) out.routes.length = routes
  }
  const kindFloor = Math.min(out.anomalies.length, new Set(out.anomalies.map(a => a.kind)).size)
  trimTo(Math.max(kindFloor, 6), 6, 10); trimTo(Math.max(kindFloor, 4), 4, 6)
  if (!fits()) for (const g of out.graphql) { if (g.queries.length > 8) g.queries.length = 8; if (g.mutations.length > 8) g.mutations.length = 8 }
  trimTo(Math.min(out.anomalies.length, Math.max(2, kindFloor)), 3, 4)
  for (const [list, floor] of [[out.routes, 2], [out.producerConsumerLinks, 2], [out.anomalies, 2], [out.graphql, 1], [out.routes, 1], [out.producerConsumerLinks, 1], [out.anomalies, 1], [out.routes, 0], [out.producerConsumerLinks, 0], [out.anomalies, 0], [out.graphql, 0]] as const) while (list.length > floor && !fits()) (list as unknown[]).pop()
  return out
}

/** Ultra-compact projection for `WorldGraphSnapshot` (Round-1+ planner turns), retaining high-signal routes. */
export function summarizeBehavioralDossierForWorldGraph(dossier: GreyBoxBehavioralDossier, maxBytes = 4_096): GreyBoxBehavioralDossierSummary | undefined {
  const elicitedErrors = dossier.routes.filter((r): r is BehavioralRouteProfile & { elicitedError: string } => Boolean(r.elicitedError)).slice(0, 12).map(r => ({ origin: r.origin, method: r.method, path: r.path, error: r.elicitedError }))
  const routes: BehavioralRouteCompact[] = prioritizeInformativeRoutes(dossier.routes, dossier.anomalies, 12).map(r => {
    const notable = r.headers ? Object.fromEntries(Object.entries(r.headers).filter(([k, v]) => k !== 'content-type' || v === 'text/css' || v === 'text/event-stream')) : undefined
    return {
      origin: r.origin, method: r.method, path: r.path, statuses: r.statuses,
      ...(r.elicitedError ? { elicitedError: r.elicitedError } : {}),
      ...(r.streamEventKeys ? { streamEventKeys: r.streamEventKeys } : {}),
      ...(notable && Object.keys(notable).length ? { headers: notable } : {}),
    }
  })
  if (!dossier.anomalies.length && !dossier.producerConsumerLinks.length && !elicitedErrors.length && !dossier.graphql.length && !routes.length) return undefined
  const summary: GreyBoxBehavioralDossierSummary = { probesExecuted: dossier.probesExecuted, anomalies: selectPrioritizedAnomalies(dossier.anomalies, 10), producerConsumerLinks: dossier.producerConsumerLinks.slice(0, 10), elicitedErrors, graphql: dossier.graphql.slice(0, 4), routes }
  const fits = () => Buffer.byteLength(JSON.stringify(summary), 'utf8') <= maxBytes
  for (const [list, floor] of [[summary.routes!, 6], [summary.anomalies, 4], [summary.producerConsumerLinks, 4], [summary.elicitedErrors, 4], [summary.graphql, 2], [summary.routes!, 3], [summary.anomalies, 1], [summary.producerConsumerLinks, 1], [summary.elicitedErrors, 1], [summary.graphql, 1], [summary.routes!, 1], [summary.routes!, 0], [summary.elicitedErrors, 0], [summary.graphql, 0], [summary.producerConsumerLinks, 0], [summary.anomalies, 0]] as const) while (list.length > floor && !fits()) (list as unknown[]).pop()
  if (!summary.routes?.length) delete summary.routes
  return fits() ? summary : undefined
}
