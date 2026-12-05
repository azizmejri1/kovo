/** Tier-1 evidence primitives (A2): pure, fail-closed, 0-LLM, over host-signed records. */
import { ROLE_RANK, flattenJson, isReadMethod, normalizeRole, resolvePersonaIdentity, routeFamily, stepReadsState, type ImpactAssessment, type RoleName,
} from './oracle-invariants.ts'; import type { HydratableEntry } from './v8-oracle-hydrate.ts'; import { resolveTerminalContractKind } from './oracle-spec.ts'
import { buildEvidenceFactGraph, isAuthDenied, isHttp2xx, isHttpAuthDenied as isDenied, isHttpDeniedOrNotFound } from './kernel/fact-graph/index.ts'
import { SENSITIVE_DATA_KEY_RE, SESSION_TOK_RE, classifyTerminalEffect, isVolatileStateKey } from './kernel/oracles/effect-typing.ts'
import { boundedContains } from './kernel/oracles/tenancy-visibility.ts'; export {
  classifyTerminalEffect, isCapabilityMintReadback, isCapabilityOrGrantMintResponse,
  type EffectClassification, type EffectClassificationInput, type MintRecordLike, type TerminalEffectKind, } from './kernel/oracles/effect-typing.ts'
export { resolveCompositeTerminalContract } from './oracle-spec.ts'; export type V8OracleFamily =
  | 'dual_tenant_abac' | 'temporal_revocation' | 'economic_conservation' | 'cryptographic_scope_replay' | 'parser_cache_differential' | 'cross_surface_pivot'
export type V8SurfaceKind = 'http' | 'graphql' | 'ws' | 'sse' | 'browser' | 'webhook' | 'async_job' | 'idp' | 'cdn' | 'storage'
export type CausalBindingKind = 'value_binding' | 'derived_crypto_binding' | 'state_transition_binding' | 'async_pivot_binding'
export type SignatureVerifier = (record: HostSignedRecord) => boolean; type StrMap = Readonly<Record<string, string>>; type HEntry = HydratableEntry
type HRec = HostSignedRecord; type FamDec = V8OracleDecision; export interface HostSignedRecord {
  id: string; hostSignature: string; timestampMs: number; status?: number | null; method?: string; route?: string; pathAndQuery?: string
  surface?: V8SurfaceKind; actorId?: string | null; tenantId?: string | null; entityId?: string | null; body?: string; json?: unknown
  requestHeaders?: StrMap | null; responseHeaders?: StrMap | null; requestBody?: string | null
  capabilityHandle?: string | null; artifactDigest?: string | null; derivedFromCapabilityId?: string | null; origin?: string }
export interface V8OracleDecision extends ImpactAssessment { family: V8OracleFamily; primitive?: UniversalEvidencePrimitive; subRule?: string }
interface WithVerifier { verifySignature?: SignatureVerifier } export interface OriginBearing {
  readonly origin?: string | null; readonly pathAndQuery?: string | null; readonly route?: string | null
  readonly step?: { readonly pathAndQuery?: string | null; readonly route?: string | null } | null }
export type OriginParityRejection = 'control_origin_mismatch' | 'control_origin_asymmetric' | 'control_origin_unparseable' | 'control_origin_missing'
export type OriginParityResult = | { readonly ok: true; readonly origin: string | null }
  | { readonly ok: false; readonly rejectedBy: OriginParityRejection; readonly reason: string }
const words = (s: string): ReadonlySet<string> => new Set(s.split(' '))
const uwords = (s: string): ReadonlySet<string> => new Set(s.split(' ').flatMap(w => (w.includes('_') ? [w, w.replaceAll('_', '')] : [w])))
const hwords = (s: string): ReadonlySet<string> => new Set(s.split(' ').flatMap(w => (w.includes('_') ? [w, w.replaceAll('_', '-')] : [w])))
const rmap = (s: string): StrMap => Object.fromEntries(s.split(' ').filter(Boolean).map(p => p.split(':') as [string, string]))
const PROTO_KEY_RE = /^(?:__proto__|constructor|prototype)$/, ABSOLUTE_URL_RE = /^[a-z][a-z0-9+.-]*:\/\//i
const ORIGIN_CONTROL_WS_RE = /[\s\x00-\x1f]/, ALLOWED_ORIGIN_PROTOCOLS = words('http: https: ws: wss:')
const normStr = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim() : '')
const normKey = (v: string | null | undefined): string => normStr(v).toLowerCase()
const normRoute = (r: string | null | undefined): string => (normStr(r).split('?')[0] ?? '').replace(/\/+$/, '').toLowerCase(); export const isOk = isHttp2xx
const isRedirect = (s: number | null | undefined): boolean => s === 301 || s === 302 || s === 303 || s === 307 || s === 308
const isReadVerb = (m: string | null | undefined): boolean => isReadMethod(normStr(m))
const allPos = (...vs: number[]): boolean => vs.every(v => Number.isFinite(v) && v >= 0); const round6 = (n: number): number => Number(n.toFixed(6))
const cmpStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === 'object' && !Array.isArray(v))
const hasOwnSafe = (obj: object, k: string): boolean => !PROTO_KEY_RE.test(k) && Object.hasOwn(obj, k)
const ownEntries = (v: unknown): [string, unknown][] => (isObj(v) ? Object.entries(v).filter(([k]) => !PROTO_KEY_RE.test(k)) : [])
const ownVal = (obj: Record<string, unknown>, k: string): unknown => (hasOwnSafe(obj, k) ? obj[k] : undefined)
const ownStr = (m: StrMap | undefined, k: string | null | undefined): string | undefined =>
  m && k && hasOwnSafe(m, k) && typeof m[k] === 'string' ? m[k] : undefined
const mapReason = (m: StrMap, k: string): string => (hasOwnSafe(m, k) ? m[k]! : k)
const diffBoth = (a: string, b: string): boolean => Boolean(a && b && a !== b)
const routeMismatch = (a: HRec, b: HRec): boolean => diffBoth(normRoute(a.route), normRoute(b.route))
const tryDecodeSeg = (s: string): string => { if (!s.includes('%')) return s; try { return decodeURIComponent(s) } catch { return s } }
const splitPq = (raw: string | null | undefined): [string, string] => { const [p = '', q = ''] = (raw ?? '').split('#', 1)[0]!.split('?', 2); return [p, q] }
const hasProtoKey = (o: Record<string, unknown>): boolean => Object.keys(o).some(k => PROTO_KEY_RE.test(k))
const unwrap1 = (root: Record<string, unknown>): Record<string, unknown> | null => {
  if (hasProtoKey(root)) return null; const es = Object.entries(root), v = es.length === 1 ? es[0]![1] : null
  return isObj(v) ? (hasProtoKey(v) ? null : v) : root }
const lbls = (control: string, variant: string, readback?: string, prime?: string) =>
  ({ control, variant, ...(readback ? { readback } : {}), ...(prime ? { prime } : {}) })
const stepRt = (e: HEntry): string => e.step.route ?? e.step.pathAndQuery ?? ''
const stepPq = (e: HEntry): string => e.step.pathAndQuery ?? e.step.route ?? ''; const entryFam = (e: HEntry): string => routeFamily(stepRt(e))
function findInJson<R>( node: unknown, maxD: number, maxA: number,
  visit: (obj: Record<string, unknown>, es: [string, unknown][], step: (c: unknown) => R | null) => R | null, d = 0, ): R | null {
  if (d > maxD || node == null || typeof node !== 'object') return null; const step = (c: unknown): R | null => findInJson(c, maxD, maxA, visit, d + 1)
  if (Array.isArray(node)) { for (const x of node.slice(0, maxA)) { const h = step(x); if (h !== null) return h } return null }
  return isObj(node) ? visit(node, ownEntries(node), step) : null }
function singleHeader(hdrs: StrMap | null | undefined, name: string): { ok: true; value: string | null } | { ok: false } {
  if (hdrs == null) return { ok: true, value: null }; if (!isObj(hdrs)) return { ok: false }; let hit: string | null = null
  for (const [k, v] of Object.entries(hdrs)) { if (PROTO_KEY_RE.test(k)) return { ok: false }; if (k.trim().toLowerCase() !== name) continue
    if (typeof v !== 'string' || hit !== null) return { ok: false }; hit = v.trim() } return { ok: true, value: hit } }
function allHeaderStrings(hdrs: StrMap | null | undefined, name?: string): string[] { if (!isObj(hdrs)) return []; const out: string[] = []
  for (const [k, v] of Object.entries(hdrs as Record<string, unknown>)) { if (name && k.trim().toLowerCase() !== name) continue
    if (typeof v === 'string') out.push(v.trim()); else if (Array.isArray(v)) for (const el of v) if (typeof el === 'string') out.push(el.trim()) } return out
} export function normalizeExchangeOrigin(x: OriginBearing | null | undefined): string | null {
  const cands = [x?.pathAndQuery, x?.route, x?.step?.pathAndQuery, x?.step?.route]
  const raw = normStr(x?.origin) || (cands.find((u): u is string => typeof u === 'string' && ABSOLUTE_URL_RE.test(u.trim()))?.trim() ?? '')
  if (!raw) return null; if (ORIGIN_CONTROL_WS_RE.test(raw)) return ''; try { const p = new URL(raw), o = p.origin
    return !ALLOWED_ORIGIN_PROTOCOLS.has(p.protocol) || p.username || p.password || !o || o === 'null' ? '' : o.toLowerCase() } catch { return '' } }
export function evaluateOriginParity(
  control: OriginBearing | null | undefined, variant: OriginBearing | null | undefined, opts: { readonly requireOrigin?: boolean } = {},
): OriginParityResult { const a = normalizeExchangeOrigin(control), b = normalizeExchangeOrigin(variant)
  const fail = (rejectedBy: OriginParityRejection, why: string): OriginParityResult =>
    ({ ok: false, rejectedBy, reason: `Control vs. variant origin parity failed closed: ${why}.` })
  if (a === '' || b === '') return fail('control_origin_unparseable', 'an exchange origin is unparseable')
  if (a === null && b === null) return opts.requireOrigin ? fail('control_origin_missing', 'host-signed exchanges carry no origin') : { ok: true, origin: null }
  if (a === null || b === null) return fail('control_origin_asymmetric', `only one arm carries an origin (${a ?? '(missing)'} vs ${b ?? '(missing)'})`)
  return a === b ? { ok: true, origin: a } : fail('control_origin_mismatch', `control origin ${a} differs from variant origin ${b}`) }
export const originsAgree = (a: OriginBearing | null | undefined, b: OriginBearing | null | undefined, requireOrigin = false): boolean =>
  evaluateOriginParity(a, b, { requireOrigin }).ok
const originErr = (a: OriginBearing | null | undefined, b: OriginBearing | null | undefined, pfx = ''): string | null => {
  const r = evaluateOriginParity(a, b); return r.ok ? null : `${pfx}${r.rejectedBy}` }; const MIN_SIG_LEN = 8, DEFAULT_TOL = 1e-6
const FINALIZED_STATES = words('fulfilled completed captured released settled paid shipped delivered disbursed')
const ERROR_ONLY_KEYS = words('error errors message detail code status statusCode ok success')
const TENANT_MARKER_KEYS = uwords('tenant tenant_id org org_id organization_id workspace_id ownertenant owner_tenant_id merchant_id')
const TEXT_TENANT_PAIR_RE = /^\s*["']?([A-Za-z][\w-]{1,40})["']?\s*[,:=\t]\s*["']?([\w.@-]{2,64})["']?\s*$/
const TEXT_TENANT_NOISE_RE = /^(?:tenant(?:_?id)?|org(?:_?id)?|organization|workspace|unknown|none|null|n\/a|na|true|false)$/
const B_FALSE = 'ok success allowed is_allowed authorized is_authorized permitted is_permitted granted is_granted has_access'
const B_TRUE = 'denied is_denied access_denied forbidden is_forbidden unauthorized is_unauthorized rejected is_rejected failed is_failed'
const B_ERR = 'error err error_code err_code error_message err_msg'
const BATCH_FALSE_KEYS = uwords(B_FALSE), BATCH_TRUE_KEYS = uwords(B_TRUE), BATCH_ERR_KEYS = uwords(B_ERR); const BATCH_DENIAL_KEYS = uwords(
  `${B_ERR} errors ${B_TRUE} unauthorised refused failures blocked disallowed skipped missing not_found `
  + 'inaccessible unaccessible invalid requested_id requested_ids input_id input_ids', ); const BATCH_NON_DATA_KEYS = uwords(
  `${B_FALSE} id record_id item_id entity_id object_id secret_id resource_id message detail details `
  + 'reason code status status_code status_text http_status found exists index idx', )
const BATCH_ST_NUM_KEYS = uwords('status status_code http_status code error_code')
const BATCH_ST_STR_KEYS = uwords('status state result outcome reason code error_code http_status')
const BATCH_DENIED_VALS = uwords('denied forbidden unauthorized unauthorised rejected refused failed error not_found blocked disallowed skipped')
const BATCH_ID_KEY_RE = /^(?:key|slug|ref)$|id$/i
const URL_OR_PATH_VAL_RE = /^(?:https?:\/\/\S+|\/[A-Za-z0-9._~/%?&=:@+-]+|[A-Za-z0-9._-]+\/[A-Za-z0-9._~/%-]*)$/; const HANDLE_EXACT_KEYS = uwords(
  'code signature hmac mac nonce redirect location etag checksum hash digest prefix cursor cache_key artifact_key file_key object_key storage_key', )
const HANDLE_SUFFIX_RE = /(?:token|handle|url|uri|href|link|path|sig)$/i
const isHandleKey = (k: string): boolean => HANDLE_EXACT_KEYS.has(k.toLowerCase()) || HANDLE_SUFFIX_RE.test(k)
const ID_KEY_RE = /^(?:id|key|ref|trace)$|(?:^|[a-z0-9_])(?:_id|Id)$/; const SCOPE_KEY_RE =
  /^(?:tenant|org|organization|workspace|owner|user|actor|merchant|account|roles?|email(?:_?raw)?|origin|via|mode|source|reason)(?:_?id|_?slug)?$/i
const META_NUM_WORDS = 'ts ttl eta exp iat nbf age retries attempts progress priority count size bytes length horodatage timestamp expires expiry'
const META_NUM_EXACT = words(META_NUM_WORDS); const META_EXACT = uwords(
  `${META_NUM_WORDS} ok success status status_code state kind type format scope scopes queued pending accepted `
  + 'created updated processed verified revoked linked cached primed active redeemed redacted', )
const META_SFX_RE = /(?:_(?:en|am)|at|ms|sec|in|ts|status|state|kind|type|slug|key)$/i, META_NUM_SFX_RE = /(?:_(?:en|am)|at|ms|sec|in|ts)$/i
const isMetaKey = (k: string): boolean => META_EXACT.has(k.toLowerCase()) || META_SFX_RE.test(k)
const HTTP_ST_KEY_RE = /^(?:status|status_?code|code|estado|statut)$/i; const S_SUB = 1, S_URL = 2, S_TOK = 4, S_HID = 8, S_TS = 16, S_BOOL = 32, S_ST = 64
const S_LOG = 128, S_BY = 256, S_AT = 512, S_TEN = 1024, S_WRAP = 2048, S_PEND = 4096
const S_ANCHOR = S_HID | S_URL | S_TOK | S_LOG, S_SIGNAL = S_URL | S_TOK | S_TS | S_ST | S_LOG | S_BOOL | S_PEND
type StubScan = { n: number; dom: number; f: number }
const isHttpSt = (k: string, v: number): boolean => Number.isInteger(v) && v >= 100 && v <= 599 && HTTP_ST_KEY_RE.test(k)
const isEpochMs = (v: number): boolean => v >= 1_000_000_000 && v <= 9_999_999_999_999
const isMetaNum = (k: string, v: number): boolean => isHttpSt(k, v) || isEpochMs(v) || META_NUM_EXACT.has(k.toLowerCase()) || META_NUM_SFX_RE.test(k)
function isStatusLogTuple(obj: Record<string, unknown>): boolean { const es = ownEntries(obj).filter(([, v]) => v !== null && v !== undefined && v !== '')
  if (es.length < 3 || es.length > 6) return false; let f = 0, prose = 0; for (const [k, v] of es) {
    if (typeof v === 'object' || SENSITIVE_DATA_KEY_RE.test(k)) return false
    if (typeof v === 'number') { if (isHttpSt(k, v)) f |= 1; else if (isMetaNum(k, v)) f |= 2; else return false }
    else if (typeof v === 'string') { if (ID_KEY_RE.test(k) && !/\s/.test(v.trim())) f |= 4; else if (/\s/.test(v.trim())) prose += 1 } }
  return f === 7 && prose <= 1 } function scanStub(node: unknown, d: number, a: StubScan): void { if (d > 4 || node == null || (a.f & S_SUB)) return
  if (Array.isArray(node)) { for (const x of node.slice(0, 32)) { if (x == null || x === '') continue
      if (typeof x === 'string' || typeof x === 'number' || typeof x === 'boolean') {
        a.n += 1; if ((typeof x === 'string' && /\s/.test(x.trim())) || (typeof x === 'number' && !isEpochMs(x))) a.f |= S_SUB
      } else if (isObj(x)) scanStub(x, d + 1, a); else a.f |= S_SUB } return } if (!isObj(node)) { a.f |= S_SUB; return }
  const es = ownEntries(node).filter(([, v]) => v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && v.length === 0))
  if (es.length === 0) return; if (isStatusLogTuple(node)) { a.f |= S_LOG | S_HID | S_ST | S_TS; a.n += es.length; return }
  const ownH = es.some(([k, v]) => typeof v === 'string' && (isHandleKey(k) || URL_OR_PATH_VAL_RE.test(v.trim())))
  if (d === 0 && es.length === 1 && typeof es[0]![1] === 'object' && !SENSITIVE_DATA_KEY_RE.test(es[0]![0])) a.f |= S_WRAP; for (const [k, v] of es) {
    if (SENSITIVE_DATA_KEY_RE.test(k)) { a.f |= S_SUB; return } if (typeof v === 'object') {
      if (!(Array.isArray(v) && v.every(x => x == null || typeof x !== 'object')) && (d >= 1 || es.length > 1)) {
        const c: StubScan = { n: 0, dom: 0, f: 0 }; scanStub(v, d + 1, c)
        if ((c.f & S_SUB) || (c.n > 0 && (!(c.f & S_ANCHOR) || !(c.f & S_SIGNAL)))) { a.f |= S_SUB; return }
        a.n += c.n; a.dom += c.dom; a.f |= c.f & (S_ANCHOR | S_SIGNAL) } else scanStub(v, d + 1, a); continue } a.n += 1
    if (typeof v === 'boolean') { a.f |= S_BOOL; if (!isMetaKey(k)) a.dom += 1; continue } if (typeof v === 'number') {
      if (isHttpSt(k, v)) { a.f |= S_ST; continue } if (isMetaNum(k, v)) { a.f |= S_TS | (/(?:At|_at)$/.test(k) ? S_AT : 0); continue } a.f |= S_SUB; return }
    if (typeof v === 'string') { const s = v.trim(); if (/\s/.test(s)) { a.f |= S_SUB; return } const isUrl = URL_OR_PATH_VAL_RE.test(s), isH = isHandleKey(k)
      a.f |= (isUrl ? S_URL : 0) | (isH ? S_TOK : 0) | (TENANT_MARKER_KEYS.has(k.toLowerCase()) ? S_TEN : 0)
      if (/(?:By|_by)$/.test(k)) { a.f |= S_BY; continue } if (ID_KEY_RE.test(k)) { if (!SCOPE_KEY_RE.test(k)) a.f |= S_HID; continue }
      if (LIFECYCLE_STATE_KEY_RE.test(k) && INTERMEDIATE_STATES.has(s.toLowerCase())) { a.f |= S_PEND; continue } if (isH || isUrl || isMetaKey(k)) continue
      if (SCOPE_KEY_RE.test(k)) { if (/^(?:email|roles?|origin)$/i.test(k) && !ownH) a.dom += 1; continue } a.dom += 1 } } }
const parseJsonOrBody = (json: unknown, body?: string): unknown => { if (json !== undefined) return json
  if (typeof body === 'string' && /^[\[{]/.test(body.trim())) { try { return JSON.parse(body) } catch { return undefined } } return undefined }
function isErrorOrDeniedBatchObj(obj: Record<string, unknown>): boolean {
  const errs = ownVal(obj, 'errors'); if (Array.isArray(errs) && errs.length > 0) return true; for (const [k, v] of ownEntries(obj)) {
    const lk = k.trim().toLowerCase(); if ((BATCH_FALSE_KEYS.has(lk) && v === false) || (BATCH_TRUE_KEYS.has(lk) && v === true)) return true
    if (BATCH_ERR_KEYS.has(lk) && (v === true || (typeof v === 'string' && v.trim().length > 0) || (v !== null && typeof v === 'object'))) return true
    if (typeof v === 'number' && v >= 400 && v <= 599 && BATCH_ST_NUM_KEYS.has(lk)) return true
    if (typeof v === 'string' && BATCH_ST_STR_KEYS.has(lk) && BATCH_DENIED_VALS.has(v.trim().toLowerCase())) return true } return false }
const isBatchDataKey = (k: string): boolean => { const lk = k.trim().toLowerCase(); return !BATCH_DENIAL_KEYS.has(lk) && !BATCH_NON_DATA_KEYS.has(lk) }
function hasNonErrorDataVal(v: unknown, d: number): boolean { if (d > 3 || v == null || v === '') return false
  if (typeof v === 'string') return v.trim().length > 0; if (typeof v === 'number' || typeof v === 'boolean') return true
  if (Array.isArray(v)) return v.some(x => hasNonErrorDataVal(x, d + 1))
  return isObj(v) && !isErrorOrDeniedBatchObj(v) && ownEntries(v).some(([k, sv]) => isBatchDataKey(k) && hasNonErrorDataVal(sv, d + 1)) }
const hasDataField = (obj: Record<string, unknown>, idKey?: string): boolean =>
  ownEntries(obj).some(([k, v]) => k !== idKey && isBatchDataKey(k) && hasNonErrorDataVal(v, 0))
export function findNonErrorBatchRecord(json: unknown, body: string | undefined, targetId: string): Record<string, unknown> | null {
  const needle = targetId.trim(), root = parseJsonOrBody(json, body); if (!needle || !root) return null; return findInJson(root, 5, 64, (obj, es, step) => {
    if (isErrorOrDeniedBatchObj(obj)) return null; for (const [k, v] of es) {
      if ((typeof v === 'string' || typeof v === 'number') && String(v).trim() === needle && BATCH_ID_KEY_RE.test(k) && hasDataField(obj, k)) return obj }
    for (const [k, v] of es) { if (BATCH_DENIAL_KEYS.has(k.trim().toLowerCase()) || !v || typeof v !== 'object') continue
      if (k.trim() === needle && isObj(v) && !isErrorOrDeniedBatchObj(v) && hasDataField(v)) return v; const h = step(v); if (h) return h } return null }) }
export function extractTenantMarkers(json: unknown, body?: string, skipDenied = false, known?: ReadonlySet<string>): Set<string> {
  const out = new Set<string>(), val = parseJsonOrBody(json, body); const walk = (v: unknown, d: number): void => {
    if (d > 4 || out.size > 32 || v == null || typeof v !== 'object') return; if (Array.isArray(v)) { for (const x of v) walk(x, d + 1); return }
    if (skipDenied && isErrorOrDeniedBatchObj(v as Record<string, unknown>)) return; for (const [k, x] of ownEntries(v)) {
      if (skipDenied && BATCH_DENIAL_KEYS.has(k.trim().toLowerCase())) continue
      if (typeof x === 'string' && x.trim() && TENANT_MARKER_KEYS.has(k.toLowerCase())) out.add(x.trim().toLowerCase())
      else if (x && typeof x === 'object') walk(x, d + 1) } }; walk(val, 0); if (val === undefined && known?.size && typeof body === 'string') {
    const kn = new Set([...known].map(normKey)), cand = new Set<string>()
    const cleanV = (s: string): string => s.trim().replace(/^["']|["']$/g, '').toLowerCase()
    const isTKey = (k: string): boolean => TENANT_MARKER_KEYS.has(cleanV(k).replace(/-/g, '_'))
    const add = (v: string): void => { if (/^[\w.@-]{2,64}$/.test(v) && !TEXT_TENANT_NOISE_RE.test(v)) cand.add(v) }
    const ls = body.slice(0, 65536).split(/\r?\n/).map(l => l.trim()).filter(Boolean).slice(0, 256)
    for (const l of ls) for (const seg of l.split(/[=:]/.test(l) ? /[;&,]/ : /[;&]/)) {
      const m = TEXT_TENANT_PAIR_RE.exec(seg); if (m && isTKey(m[1]!)) add(m[2]!.toLowerCase()) }
    const sep = ls[0]?.includes('\t') ? '\t' : ',', hdr = ls[0] ? ls[0].split(sep).map(cleanV) : []
    const cols = !(cand.size > 0 && hdr.length === 2 && isTKey(hdr[0]!)) ? hdr.flatMap((c, i) => (isTKey(c) ? [i] : [])) : []
    if (cols.length > 0 && ls.length >= 2) for (const r of ls.slice(1, 128)) { const cs = r.split(sep).map(cleanV); for (const i of cols) add(cs[i] ?? '') }
    if ([...cand].some(v => kn.has(v))) for (const v of cand) out.add(v) } return out } const SIGNED_AUTH_QUERY_KEYS: ReadonlySet<string> = new Set([
  ...'sig signature hmac mac token access_token code state nonce ts timestamp expires exp googleaccessid x-amz-security-token'.split(' '),
  ...'signature credential date expires signedheaders algorithm'.split(' ').flatMap(k => [`x-amz-${k}`, `x-goog-${k}`]), ])
const SIGNED_URL_PRIMARY_KEYS = uwords('signed_url presigned_url download_url share_url export_url verify_url invite_url redemption_url')
const SIGNED_URL_FALLBACK_KEYS = words('url href link uri location')
const SIGNED_URL_SIG_QUERY_RE = /[?&](?:sig|signature|hmac|mac|token|x-amz-signature|x-goog-signature)=/i
export function canonicalSignedResource(rawPathOrUrl: string | null | undefined): string { const raw = normStr(rawPathOrUrl); if (!raw) return ''
  let [p, q] = splitPq(raw); if (/^https?:\/\//i.test(raw)) { try { const u = new URL(raw); p = u.pathname; q = u.search.slice(1) } catch { return '' } }
  const clean = p.replace(/\/+$/, '').toLowerCase() || (p.startsWith('/') ? '/' : ''); if (!clean || !q) return clean
  const ps = [...new URLSearchParams(q).entries()].map(([k, v]) => [k.trim().toLowerCase(), v.trim()] as [string, string])
    .filter(([k]) => !SIGNED_AUTH_QUERY_KEYS.has(k)).sort(([a, av], [b, bv]) => cmpStr(a, b) || cmpStr(av, bv))
  return ps.length > 0 ? `${clean}?${ps.map(([k, v]) => `${k}=${v}`).join('&')}` : clean }
export function extractIssuedSignedUrl(json: unknown, body?: string): string { let fb = ''
  const hit = findInJson<string>(parseJsonOrBody(json, body), 4, 32, (obj, es, step) => { if (isErrorOrDeniedBatchObj(obj)) return null
    for (const [k, x] of es) { const lk = k.trim().toLowerCase(), s = typeof x === 'string' ? x.trim() : ''
      if (!s || BATCH_DENIAL_KEYS.has(lk) || !/^(?:https?:\/\/|\/)/i.test(s)) continue; if (SIGNED_URL_PRIMARY_KEYS.has(lk)) return s
      if (!fb && SIGNED_URL_FALLBACK_KEYS.has(lk) && SIGNED_URL_SIG_QUERY_RE.test(s)) fb = s }
    for (const [k, x] of es) if (!BATCH_DENIAL_KEYS.has(k.trim().toLowerCase())) { const h = step(x); if (h) return h } return null }); return hit || fb }
export interface HostAuthzDimension {
  tenant: string; responseTenants: Set<string>; personaTenant: string; responseScope: string; issuedSignedResource: string; requestSignedResource: string }
export function deriveRecordAuthzDimension( rec: Pick<HRec, 'route' | 'pathAndQuery' | 'json' | 'body' | 'tenantId'> | undefined,
  opts?: { personaTenant?: string | null; preferredTenant?: string | null; stripUrlTokens?: boolean }, ): HostAuthzDimension {
  if (!rec) return { tenant: '', responseTenants: new Set(), personaTenant: '', responseScope: '', issuedSignedResource: '', requestSignedResource: '' }
  let responseTenants = extractTenantMarkers(rec.json, rec.body, true); const rawPq = rec.pathAndQuery ?? rec.route ?? ''
  if (opts?.stripUrlTokens && responseTenants.size > 0 && rawPq) { const [p, q] = splitPq(rawPq), u = new Set<string>()
    for (const s of p.split('/')) if (s) { u.add(s.toLowerCase()); u.add(tryDecodeSeg(s).toLowerCase()) }
    if (q) for (const v of new URLSearchParams(q).values()) if (v.trim()) u.add(v.trim().toLowerCase())
    responseTenants = new Set([...responseTenants].filter(t => !u.has(t))) }
  const personaTenant = normKey(opts?.personaTenant ?? rec.tenantId), pref = normKey(opts?.preferredTenant)
  const tenant = (pref && responseTenants.has(pref) ? pref : [...responseTenants][0]) || personaTenant; return {
    tenant, responseTenants, personaTenant, responseScope: extractResponseScope(rec.json, rec.body),
    issuedSignedResource: canonicalSignedResource(extractIssuedSignedUrl(rec.json, rec.body)), requestSignedResource: canonicalSignedResource(rawPq), } }
export function extractResponseScope(json: unknown, body?: string): string { return findInJson<string>(parseJsonOrBody(json, body), 4, 32, (_o, es, step) => {
    for (const [k, x] of es) if (k.toLowerCase() === 'scope' && typeof x === 'string' && x.trim()) return x.trim().toLowerCase()
    for (const [, x] of es) { const h = step(x); if (h) return h } return null }) ?? '' } function shapeEqual(a: unknown, b: unknown, d = 0): boolean {
  if (d > 4 || a === b) return a === b
  if (a == null || b == null || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b)) return false
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => shapeEqual(x, b[i], d + 1))
  const ao = a as Record<string, unknown>, bo = b as Record<string, unknown>, ak = Object.keys(ao).sort(), bk = Object.keys(bo).sort()
  return ak.length === bk.length && ak.every((k, i) => k === bk[i] && shapeEqual(ao[k], bo[k], d + 1)) }
const SESSION_AUTH_RE = /^(?:roles?|permissions|(?:tenant|org|organization|user|actor)(?:_?id)?)$/i; const SESSION_DISQ_RE =
  /^(?:(?:job|export|task|upload|delivery|webhook|pat)_?id|(?:signed|presigned|download|share|export)_?url|url|href|link|redirect(?:_?uri)?|location)$/i
const NON_FINAL_GRANT_RE = /^(?:queued|pending|processing|accepted|unverified|denied|failed|error|rejected)$/i
const hasSessionTokenEntry = (es: [string, unknown][]): boolean =>
  es.some(([k, v]) => SESSION_TOK_RE.test(k.trim()) && typeof v === 'string' && v.trim().length >= 4)
function isVerifiedSessionGrant(val: unknown, status?: number | null, method?: string): boolean {
  if (!method || !/^(?:POST|PUT)$/i.test(method) || status === 202 || (typeof status === 'number' && !isOk(status)) || !isObj(val)) return false
  const raw = unwrap1(val); if (!raw) return false
  const es = ownEntries(raw); if (!hasSessionTokenEntry(es)) return false; let hasAuth = false; for (const [k, v] of es) { const lk = k.trim().toLowerCase()
    const disqBool = ((lk === 'verified' || lk === 'active' || lk === 'ok' || lk === 'success') && v === false)
      || ((lk === 'revoked' || lk === 'pending' || lk === 'queued') && v === true)
    const disqState = (lk === 'status' || lk === 'state') && typeof v === 'string' && NON_FINAL_GRANT_RE.test(v.trim())
    if (SESSION_DISQ_RE.test(lk) || disqBool || disqState) return false
    if (SESSION_AUTH_RE.test(lk) && ((typeof v === 'string' && v.trim().length > 0) || (Array.isArray(v) && v.length > 0))) hasAuth = true } return hasAuth }
export function serverBoundGrantTenant(body: string | undefined, status: number | null | undefined, method: string | undefined): string | null {
  const val = parseJsonOrBody(undefined, body); if (!isVerifiedSessionGrant(val, status, method)) return null
  const tenants = extractTenantMarkers(val, body, false); return tenants.size === 1 ? [...tenants][0]! : null } const LIFECYCLE_STATE_KEY_RE =
  /^(?:status|state|(?:workflow|approval|lifecycle|job|task|run|op(?:eration)?|export|delivery)[_-]?(?:status|state)|stage|phase)$/i
const INTERMEDIATE_STATES = hwords([ ...'approval review verification settlement'.split(' ').flatMap(x => [`pending_${x}`, `awaiting_${x}`]),
  ...'draft queued pending pending_execution pending_processing awaiting_confirmation unapproved unverified scheduled enqueued staged initiated'.split(' '),
  ...'requested submitted processing in_progress accepted primed running started starting waiting delayed working executing initializing'.split(' '),
].join(' ')); const FINALIZED_LIFECYCLE_STATES = words(
  'approved settled paid disbursed released completed fulfilled captured executed published active confirmed verified '
  + 'granted promoted revoked deleted voided refunded', )
const UNAPPROVED_BOOL_KEY_RE = /^(?:requires[_-]?approval|needs[_-]?approval|pending[_-]?approval|is[_-]?draft)$/i
const TERMINAL_BOOL_KEY_RE = /^(?:approved|settled|disbursed|verified|finalized|published|executed)$/i
const COLLECTION_COUNT_KEY_RE = /^(?:count|total_?count|length|size|updated_?at|version)$/i; export function intermediateLifecycleState(
  json: unknown, status?: number | null, beforeFlat?: Map<string, string>, ): { state: string | null; existingMutated: boolean } {
  if (!json || typeof json !== 'object') return { state: null, existingMutated: false }; let state: string | null = null, existingMutated = false
  for (const [path, rawVal] of flattenJson(json)) { const existed = Boolean(beforeFlat?.has(path)); if (existed && beforeFlat!.get(path) === rawVal) continue
    const leaf = (path.replace(/\[\d+\]/g, '').split('.').pop() ?? '').toLowerCase(), lv = rawVal.trim().toLowerCase()
    if (LIFECYCLE_STATE_KEY_RE.test(leaf)) { if (FINALIZED_LIFECYCLE_STATES.has(lv)) return { state: null, existingMutated }
      if (!state && INTERMEDIATE_STATES.has(lv)) state = lv } else if (!state && ((UNAPPROVED_BOOL_KEY_RE.test(leaf) && lv === 'true')
      || ((status === 201 || status === 202) && TERMINAL_BOOL_KEY_RE.test(leaf) && lv === 'false'))) state = 'unapproved'
    else if (existed && !COLLECTION_COUNT_KEY_RE.test(leaf)) existingMutated = true } return { state, existingMutated } } export function isJobOrHandleStub(
  json: unknown, body?: string, status?: number | null, method?: string, route?: string | null, baseJson?: unknown, deniedCtrl = false, ): boolean {
  const trimmed = normStr(body), val = parseJsonOrBody(json, trimmed)
  const isTok = (s: string): boolean => Boolean(s && !/[\r\n\s,;]/.test(s) && (s.length <= 32 || URL_OR_PATH_VAL_RE.test(s)))
  if (val == null) return isTok(trimmed); if (typeof val !== 'object') return typeof val === 'string' && isTok(val.trim())
  if (baseJson !== undefined && shapeEqual(val, baseJson)) return true
  const grant = deniedCtrl && isVerifiedSessionGrant(val, status, method); if (grant) return false
  if (classifyTerminalEffect({ json: val, status, method, route, hasVerifiedSessionGrantWithDeniedControl: grant }).kind === 'capability_mint_only') {
    return true } const a: StubScan = { n: 0, dom: 0, f: 0 }; scanStub(val, 0, a); const f = a.f, has = (m: number): boolean => (f & m) !== 0
  if (has(S_SUB)) return false; if (a.n === 0) return true
  if (method && /^(?:POST|PUT)$/i.test(method) && status !== 202 && !has(S_WRAP) && has(S_BY) && has(S_AT) && !has(S_URL | S_TOK | S_ST)) return false
  if (a.dom > (status === 202 || has(S_URL | S_TOK | S_LOG) ? 2 : 1)) return false
  const pend = has(S_PEND) && a.dom === 0, meta = has(S_HID | S_BOOL | S_ST | S_TS) || pend
  return status === 202 || has(S_URL | S_TOK | S_LOG) || (status === 201 && meta) || (has(S_WRAP) && meta)
    || (has(S_HID) && (has(S_BOOL | S_TS | S_ST) || (pend && !has(S_TEN)))) || (a.n <= 2 && (has(S_BOOL) || pend) && !has(S_TEN) && a.dom === 0) }
const stubRec = (r: Pick<HRec, 'json' | 'body' | 'status' | 'method' | 'route'>): boolean => isJobOrHandleStub(r.json, r.body, r.status, r.method, r.route)
function checkRecord(r: HRec | null | undefined, label: string, verify?: SignatureVerifier): string | null {
  if (!r || typeof r !== 'object') return `missing_${label}_record`; if (!normStr(r.id)) return `empty_${label}_id`
  if (normStr(r.hostSignature).length < MIN_SIG_LEN) return `unsigned_${label}_record`
  if (!Number.isFinite(r.timestampMs) || r.timestampMs <= 0) return `invalid_${label}_timestamp`
  return verify && !verify(r) ? `invalid_${label}_signature` : null }
const checkRecs = (verify: SignatureVerifier | undefined, ...items: [HRec | null | undefined, string, boolean?][]): string | null => {
  for (const [rec, label, req = true] of items) if (req) { const err = checkRecord(rec, label, verify); if (err) return err } return null }
function hasNonDeniedContent(v: unknown, d = 0): boolean { if (d > 4 || v === null || v === undefined || v === '') return false
  if (Array.isArray(v)) return v.some(x => hasNonDeniedContent(x, d + 1)); if (isObj(v)) { return !isErrorOrDeniedBatchObj(v)
      && ownEntries(v).some(([k, sv]) => !ERROR_ONLY_KEYS.has(k) && !BATCH_DENIAL_KEYS.has(k.trim().toLowerCase()) && hasNonDeniedContent(sv, d + 1)) }
  return typeof v === 'string' ? v.trim().length > 0 : true } export function hasSubstantivePayload(record: HostSignedRecord): boolean {
  if (stubRec(record)) return false; const parsed = parseJsonOrBody(record.json, record.body)
  if (parsed !== undefined && parsed !== null) return hasNonDeniedContent(parsed); if (record.json === null) return false; const body = normStr(record.body)
  if (body) return !/^\s*\{\s*"(?:ok|success)"\s*:\s*(?:true|false)\s*\}\s*$/i.test(body) && !/^\s*\{\s*"(?:error|message)"\s*:/i.test(body)
  return Boolean(normStr(record.artifactDigest) || normStr(record.capabilityHandle)) }

/* --- Tier-1 primitives (0-LLM) --- */
export const UNIVERSAL_EVIDENCE_PRIMITIVES = [
  'causal_dag', 'access_differential', 'state_delta_and_conservation', 'wire_framing_and_cache_differential', 'oob_and_execution_witness', ] as const
export type UniversalEvidencePrimitive = (typeof UNIVERSAL_EVIDENCE_PRIMITIVES)[number]; type UPrim = UniversalEvidencePrimitive
const UNIVERSAL_PRIMITIVE_SET: ReadonlySet<string> = new Set(UNIVERSAL_EVIDENCE_PRIMITIVES)
const [P_DAG, P_ACCESS, P_STATE, P_WIRE, P_WITNESS] = UNIVERSAL_EVIDENCE_PRIMITIVES
const aliasEntries = (p: UPrim, ks: string): [string, UPrim][] => ks.split(' ').map(k => [k, p])
const LEGACY_PRIMITIVE_ALIASES: ReadonlyMap<string, UPrim> = new Map([ ...aliasEntries(P_DAG, 'cross_surface_pivot webhook_forgery webhook forged_signature'),
  ...aliasEntries(P_ACCESS, 'dual_tenant_abac cross_org_transfer batch_partial_authz temporal_revocation cryptographic_scope_replay'),
  ...aliasEntries(P_STATE, 'economic_conservation over_refund balance_minting underpaid_fulfillment ineligible_discount quantity_conservation mass_assignment'),
  ...aliasEntries( P_WIRE, 'parser_cache_differential parser_differential cache_primed dual_org_cache_bleed cache_tenant_bleed request_smuggling '
    + 'http_request_smuggling duplicate_json_key path_normalization header_normalization hop_by_hop_smuggling '
    + 'content_type_confusion timing boolean_differential', ), ]); const CONTRACT_PRIMITIVE: ReadonlyMap<string, UPrim> = new Map([
  ...aliasEntries(P_ACCESS, 'access_control v8_dual_tenant v8_temporal v8_crypto'), ['v8_economic', P_STATE], ['v8_parser_cache', P_WIRE], ['v8_pivot', P_DAG],
  ...aliasEntries(P_WITNESS, 'browser injection_or_redirect oob'), ]); const AUTH_BOUNDARY_CLASSES = words(
  'auth_bypass authentication_bypass broken_auth auth_protocol jwt jwt_forgery token_forgery oauth sso session_fixation stale_privilege_use', )
export function resolveUniversalPrimitive(vulnClassOrFamily: string): UniversalEvidencePrimitive {
  const norm = typeof vulnClassOrFamily === 'string' ? vulnClassOrFamily.trim().toLowerCase().replace(/[\s-]+/g, '_') : ''; if (!norm) return P_DAG
  if (UNIVERSAL_PRIMITIVE_SET.has(norm)) return norm as UPrim; const alias = LEGACY_PRIMITIVE_ALIASES.get(norm); if (alias) return alias
  const contract = resolveTerminalContractKind(norm) ?? resolveTerminalContractKind(vulnClassOrFamily.trim().toLowerCase())
  if (contract === 'auth_or_logic') return AUTH_BOUNDARY_CLASSES.has(norm) ? P_ACCESS : P_STATE
  return (contract && CONTRACT_PRIMITIVE.get(contract)) || P_DAG }
export interface UniversalPrimitiveDecision extends ImpactAssessment { primitive: UniversalEvidencePrimitive; subRule?: string }
type PrimDec = UniversalPrimitiveDecision
const pOk = (primitive: UPrim, subRule: string | undefined, reason: string, evidence: Record<string, unknown>): PrimDec =>
  ({ primitive, subRule, required: true, satisfied: true, reason, evidence })
const pDeny = (primitive: UPrim, reason: string, subRule?: string, evidence?: Record<string, unknown>): PrimDec =>
  ({ primitive, subRule, required: true, satisfied: false, reason, evidence })
const primitiveOf = (family: V8OracleFamily, subRule?: string): UPrim => (subRule && LEGACY_PRIMITIVE_ALIASES.get(subRule)) || resolveUniversalPrimitive(family)
const ok = (family: V8OracleFamily, subRule: string, reason: string, evidence: Record<string, unknown>): FamDec =>
  ({ family, primitive: primitiveOf(family, subRule), subRule, required: true, satisfied: true, reason, evidence })
const deny = (family: V8OracleFamily, reason: string, subRule?: string, evidence?: Record<string, unknown>): FamDec =>
  ({ family, primitive: primitiveOf(family, subRule), subRule, required: true, satisfied: false, reason, evidence })
const denyVia = (family: V8OracleFamily, d: PrimDec, reasons: StrMap, subRule?: string): FamDec =>
  deny(family, mapReason(reasons, d.reason), subRule, d.evidence); const tsOf = (r: HRec): number => r.timestampMs
const rbReuseOrOriginErr = (rb: HRec, c: HRec, v: HRec, code: string): string | null =>
  rb.id === v.id || rb.id === c.id ? code : originErr(rb, v, 'readback_'); const MASKED_VALUE_RE =
  /^(?:x{4,}[\s\S]{0,8}|[\s\S]{0,24}[*•]{3,}[\s\S]{0,8}|\[(?:redacted|masked|hidden|filtered)\]|<(?:redacted|masked|hidden)>|redacted|masked|hidden)$/i
export function isMaskedReadPayload(json: unknown, body?: string): boolean { let masked = 0, clear = 0
  const walk = (v: unknown, k: string, d: number): void => { if (d > 5 || v == null || clear > 0) return
    if (Array.isArray(v)) { for (const x of v.slice(0, 64)) walk(x, k, d + 1); return }
    if (isObj(v)) { for (const [ck, cv] of ownEntries(v)) walk(cv, ck, d + 1); return }
    if (ID_KEY_RE.test(k) || isMetaKey(k) || SCOPE_KEY_RE.test(k) || TENANT_MARKER_KEYS.has(k.toLowerCase())) return
    if (typeof v === 'string') { if (MASKED_VALUE_RE.test(v.trim())) masked += 1; else if (v.trim()) clear += 1 }
    else if (typeof v === 'number' && !isMetaNum(k, v)) clear += 1 }; walk(parseJsonOrBody(json, body), '', 0); return masked > 0 && clear === 0 }

/* P1: causal_dag */
export interface CausalDagHop { hopId: string; surface: V8SurfaceKind | string; record: HRec } export interface CausalDagEdge {
  kind: CausalBindingKind; fromHopId: string; toHopId: string; boundValue?: string | null; hostVerified?: boolean; ablationControl?: HRec }
export interface CausalDagInput extends WithVerifier {
  hops: readonly CausalDagHop[]; edges: readonly CausalDagEdge[]; terminalHopId: string; requireCrossSurface?: boolean }
export const distinctSurfaceCount = (surfaces: Iterable<string | null | undefined>): number => new Set([...surfaces].map(normKey).filter(Boolean)).size
const MIN_BOUND_LEN = 6; function recordResponseText(r: HRec): string { const parsed = parseJsonOrBody(r.json, r.body)
  try { return `${parsed !== undefined ? JSON.stringify(parsed) : ''}\n${r.body ?? ''}\n${r.capabilityHandle ?? ''}\n${r.artifactDigest ?? ''}` }
  catch { return `${r.body ?? ''}` } } function recordRequestText(r: HRec, includeAll = false): string { let hdrVals: string[] = []
  if (includeAll) hdrVals = allHeaderStrings(r.requestHeaders); else if (isObj(r.requestHeaders)) { const byName = new Map<string, string | null>()
    for (const [k, v] of Object.entries(r.requestHeaders)) { const lk = k.trim().toLowerCase()
      byName.set(lk, PROTO_KEY_RE.test(k) || typeof v !== 'string' || byName.has(lk) ? null : v) }
    hdrVals = [...byName.values()].filter((v): v is string => v !== null) }
  return `${r.pathAndQuery ?? r.route ?? ''}\n${hdrVals.join('\n')}\n${r.derivedFromCapabilityId ?? ''}\n${r.capabilityHandle ?? ''}` }
function edgeBindingError(e: CausalDagEdge, from: HRec, to: HRec, verify?: SignatureVerifier, allHops?: readonly GuardChronoEntry[]): string | null {
  if (tsOf(to) < tsOf(from)) return 'non_monotonic_causal_edge'; if (e.hostVerified === true) return null
  const v = normStr(e.boundValue); if (v.length < MIN_BOUND_LEN) return 'unbound_causal_edge'; if (e.kind === 'derived_crypto_binding') {
    return normStr(to.derivedFromCapabilityId) === v && recordResponseText(from).includes(v) ? null : 'unbound_derived_crypto_edge' }
  if (e.kind === 'state_transition_binding') { if (!isOk(from.status) || isReadVerb(from.method)) return 'state_transition_requires_mutation'
    const abl = e.ablationControl, ablErr = checkRecord(abl, 'ablation_control', verify); if (ablErr) return ablErr
    if (abl!.id === from.id || abl!.id === to.id) return 'ablation_control_reuses_hop_exchange'
    const oErr = originErr(abl, to, 'ablation_'); if (oErr) return oErr; if (!isHttpDeniedOrNotFound(abl!.status)) return 'ablation_control_not_denied'
    if (isPreCreationNonexistenceControl(recAsEntry(abl!), v, allHops ?? [from, to].map(recAsEntry))) return 'pre_creation_nonexistence_404'
    if (routeMismatch(abl!, to)) return 'ablation_control_route_mismatch'
    const full = (r: HRec): string => `${recordRequestText(r)}\n${recordResponseText(r)}`
    return full(from).includes(v) && full(to).includes(v) ? null : 'unbound_state_transition_edge' }
  const toOk = recordRequestText(to).includes(v) || (e.kind === 'async_pivot_binding' && recordResponseText(to).includes(v))
  return recordResponseText(from).includes(v) && toOk ? null : 'unbound_causal_edge' } export function evaluateCausalDag(input: CausalDagInput): PrimDec {
  const no = (r: string) => pDeny(P_DAG, r); const hops = Array.isArray(input?.hops) ? input.hops : [], edges = Array.isArray(input?.edges) ? input.edges : []
  if (hops.length < 2) return no('invalid_hop_count'); const byId = new Map<string, CausalDagHop>(), seen = new Set<string>()
  for (const h of hops) { const id = normStr(h?.hopId); if (!id || byId.has(id)) return no('duplicate_or_empty_hop_id'); byId.set(id, h) }
  const recErr = checkRecs(input.verifySignature, ...hops.map(h => [h.record, `hop_${h.hopId}`] as [HRec, string])); if (recErr) return no(recErr)
  for (const h of hops) { if (seen.has(h.record.id)) return pDeny(P_DAG, 'duplicate_hop_exchange_id', undefined, { hopId: h.hopId, exchangeId: h.record.id })
    seen.add(h.record.id) } const term = byId.get(normStr(input.terminalHopId)); if (!term) return no('missing_terminal_hop')
  const inAdj = new Map<string, string[]>(), outAdj = new Map<string, string[]>(), inDeg = new Map<string, number>(hops.map(h => [h.hopId, 0]))
  const hopEntries = hops.map(h => recAsEntry(h.record)); for (const e of edges) {
    const from = byId.get(normStr(e?.fromHopId)), to = byId.get(normStr(e?.toHopId))
    if (!from || !to || from === to) return no('edge_references_unknown_hop')
    const err = edgeBindingError(e, from.record, to.record, input.verifySignature, hopEntries)
    if (err) return pDeny(P_DAG, err, e.kind, { fromHopId: from.hopId, toHopId: to.hopId }); inAdj.set(to.hopId, [...(inAdj.get(to.hopId) ?? []), from.hopId])
    outAdj.set(from.hopId, [...(outAdj.get(from.hopId) ?? []), to.hopId]); inDeg.set(to.hopId, (inDeg.get(to.hopId) ?? 0) + 1) }
  const q = [...inDeg.entries()].filter(([, d]) => d === 0).map(([id]) => id); let vis = 0; for (let i = 0; i < q.length; i++) {
    vis += 1; for (const n of outAdj.get(q[i]!) ?? []) { const d = (inDeg.get(n) ?? 0) - 1; inDeg.set(n, d); if (d === 0) q.push(n) } }
  if (vis !== hops.length) return no('causal_dag_cycle_detected'); const reach = new Set<string>([term.hopId]), rq = [term.hopId]
  for (let i = 0; i < rq.length; i++) for (const p of inAdj.get(rq[i]!) ?? []) if (!reach.has(p)) { reach.add(p); rq.push(p) }
  const orphan = hops.find(h => !reach.has(h.hopId)); if (orphan) return pDeny(P_DAG, 'hop_does_not_reach_terminal', undefined, { hopId: orphan.hopId })
  if (!isOk(term.record.status)) return no('terminal_hop_not_accepted')
  if (stubRec(term.record)) return no('terminal_impact_unproven_intermediate_stub')
  const surfaceCount = distinctSurfaceCount(hops.map(h => h.surface))
  if (input.requireCrossSurface && surfaceCount < 2) return no('single_surface_not_cross_surface_pivot')
  return pOk(P_DAG, surfaceCount >= 2 ? 'cross_surface' : 'single_surface', 'causal_dag_lineage_verified', {
    hopCount: hops.length, edgeCount: edges.length, surfaceCount, crossSurface: surfaceCount >= 2, terminalHopId: term.hopId, }) }

/* P2: access_differential */
export interface AccessPrincipalScope {
  actor: DualTenantActor; inScopeTenant: string; outOfScopeTenant: string; requiredInScopeRole?: RoleName; requiredOutOfScopeRole?: RoleName }
export function checkPrincipalScope(s: AccessPrincipalScope): string | null { if (!s?.actor || !normStr(s.actor.actorId)) return 'missing_actor_identity'
  const inS = normKey(s.inScopeTenant), out = normKey(s.outOfScopeTenant); if (!inS || !out) return 'missing_tenant_scope'
  if (inS === out) return 'same_tenant_not_cross_tenant'
  if (!hasTenantRoleAtLeast(s.actor, inS, s.requiredInScopeRole ?? 'member')) return 'principal_lacks_in_scope_role'
  return hasTenantRoleAtLeast(s.actor, out, s.requiredOutOfScopeRole ?? s.requiredInScopeRole ?? 'member') ? 'principal_authorized_out_of_scope' : null }
export interface AccessDifferentialInput extends WithVerifier {
  control: HRec; variant: HRec; readback?: HRec; persistedDelta?: boolean; requireReadback?: boolean; scope?: AccessPrincipalScope
  principalActorId?: string | null; controlPrincipal?: 'same_actor' | 'any'; protectedRecordId?: string
  protectedRecordReturned?: boolean; protectedDataObserved?: boolean; ownTenants?: readonly string[]
  bindRoute?: boolean; requireChronology?: boolean; requireMutatingVariant?: boolean; isolatedControl?: boolean
  labels?: { control?: string; variant?: string; readback?: string } } function accessReadImpactError(input: AccessDifferentialInput): string | null {
  const v = input.variant, pid = normStr(input.protectedRecordId); if (stubRec(v)) return 'terminal_impact_unproven_intermediate_stub'
  if (pid && (input.protectedRecordReturned !== true || (parseJsonOrBody(v.json, v.body) !== undefined && !findNonErrorBatchRecord(v.json, v.body, pid)))) {
    return 'protected_data_not_returned_or_mutated' }
  if (input.protectedDataObserved !== true && !hasSubstantivePayload(v)) return 'protected_data_not_returned_or_mutated'
  const own = new Set((input.ownTenants ?? []).map(normKey).filter(Boolean)), okM = extractTenantMarkers(v.json, v.body, true, own)
  const markers = okM.size > 0 ? okM : extractTenantMarkers(v.json, v.body, false, own)
  if (own.size > 0 && markers.size > 0 && [...markers].every(m => own.has(m))) return 'own_tenant_only_response'
  return isMaskedReadPayload(v.json, v.body) ? 'masked_read_without_protected_data' : null }
const factOf = (c: HRec) => buildEvidenceFactGraph({ exchanges: [{ ...c, exchangeId: c.id, seq: 0, method: c.method ?? 'GET',
  responseBody: c.body, responseJson: c.json }] }).exchanges[0]
/** BH4-07: HTTP, login-redirect or GraphQL/RPC typed auth denial. */
export function authDeniedStatus(c: HRec): number | null { const s = c.status ?? 0; if (isDenied(s)) return s; const f = factOf(c)
  return f && (isAuthDenied(f) || (isRedirect(s) && f.semanticOutcome === 'denied')) ? 401 : null }
/** R3-05: a typed (non-HTTP) denial binds the decoded op, not just `/graphql`. */
const opMismatch = (c: HRec, v: HRec): boolean => !isDenied(c.status) && factOf(c)?.opId !== factOf(v)?.opId
export function evaluateAccessDifferential(input: AccessDifferentialInput): PrimDec { if (!input) return pDeny(P_ACCESS, 'missing_input')
  const lc = input.labels?.control ?? 'control', lv = input.labels?.variant ?? 'variant', lr = input.labels?.readback ?? 'readback'
  const no = (r: string) => pDeny(P_ACCESS, r); if (input.scope) { const err = checkPrincipalScope(input.scope); if (err) return no(err) }
  const recErr = checkRecs(input.verifySignature, [input.control, lc], [input.variant, lv], [input.readback, lr, Boolean(input.requireReadback)])
  if (recErr) return no(recErr); const { control: c, variant: v, readback: rb } = input
  const cDen = authDeniedStatus(c); if (cDen === null) return no('control_not_denied')
  if (!isOk(v.status) || (input.requireMutatingVariant && isReadVerb(v.method))) return no('variant_rejected')
  if (c.id === v.id) return no('control_reuses_variant_exchange'); const oErr = originErr(c, v); if (oErr) return no(oErr)
  if (input.requireReadback && (!isOk(rb!.status) || rb!.id === v.id)) return no('readback_not_accepted')
  const pAct = normKey(input.principalActorId ?? input.scope?.actor.actorId), cAct = normKey(c.actorId), vAct = normKey(v.actorId)
  if (pAct && ((vAct && vAct !== pAct) || (cAct && cAct !== pAct))) return no('actor_record_mismatch'); const ref = pAct || vAct
  if ((input.controlPrincipal ?? 'same_actor') === 'same_actor' && cDen === 401 && (!cAct || !ref || cAct !== ref)) {
    return no('unauthenticated_baseline_control') }
  if (input.bindRoute && (routeMismatch(c, v) || opMismatch(c, v))) return no('control_and_variant_route_mismatch')
  if (input.requireChronology && !input.isolatedControl && tsOf(v) < tsOf(c)) return no('variant_precedes_control'); let mut = false; if (rb) {
    if (!input.requireReadback) { const err = checkRecord(rb, lr, input.verifySignature); if (err) return no(err) }
    const rbErr = rbReuseOrOriginErr(rb, c, v, input.requireReadback ? 'readback_not_accepted' : 'readback_reuses_probe_exchange')
    if (rbErr) return no(rbErr); if (stubRec(rb)) return no('terminal_impact_unproven_intermediate_stub')
    if (input.requireReadback && tsOf(rb) < tsOf(v)) return no('non_monotonic_readback_timestamp')
    mut = isOk(rb.status) && tsOf(rb) >= tsOf(v) && input.persistedDelta === true }
  if (input.requireReadback && !mut) return no('mutation_not_persisted')
  const readErr = mut ? null : accessReadImpactError(input); if (readErr) return no(readErr); const mode = mut ? 'mutation' : 'read'
  return pOk(P_ACCESS, mode, 'access_boundary_crossed', { controlId: c.id, variantId: v.id, ...(rb ? { readbackId: rb.id } : {}), impactMode: mode }) }

/* P3: state_delta_and_conservation */
export interface StateDeltaConservationInput extends WithVerifier {
  baselineReadback: HRec; actions: readonly HRec[]; finalReadback: HRec; tolerance?: number; quantitySelector?: string
  quantityBefore?: number; quantityAfter?: number; authorizedDelta?: number; controlDelta?: number; controlSuccessCount?: number; structuralOnly?: boolean }
const JSONPATH_TOKEN_RE = /\.([A-Za-z_$][\w$-]*)|\[(\d+)\]|\[['"]([^'"\]]+)['"]\]/g
export function evaluateJsonPathNumber(root: unknown, selector: string | null | undefined): number | undefined {
  const sel = normStr(selector); if (!sel.startsWith('$') || sel.length > 256) return undefined; let cur: unknown = root, pos = 1
  for (const m of sel.slice(1).matchAll(JSONPATH_TOKEN_RE)) { if (m.index !== pos - 1) return undefined; pos += m[0].length; const k = m[1] ?? m[3]
    if (k !== undefined) { if (!isObj(cur) || !hasOwnSafe(cur, k)) return undefined; cur = cur[k] }
    else { if (!Array.isArray(cur)) return undefined; cur = cur[Number(m[2])] } }
  return pos === sel.length && typeof cur === 'number' && Number.isFinite(cur) ? cur : undefined } function checkConservationWindow(
  input: Pick<StateDeltaConservationInput, 'baselineReadback' | 'finalReadback' | 'actions' | 'verifySignature' | 'tolerance'>, ): string | null {
  const recErr = checkRecs(input.verifySignature, [input.baselineReadback, 'baseline_readback'], [input.finalReadback, 'final_readback'])
  if (recErr) return recErr
  const b = input.baselineReadback, f = input.finalReadback, isGH = (r: HRec): boolean => !r.method || /^(?:GET|HEAD)$/i.test(normStr(r.method))
  if (!Array.isArray(input.actions) || input.actions.length === 0) return 'missing_action_records'; if (!isOk(b.status)) return 'baseline_readback_failed'
  if (!isOk(f.status)) return 'final_readback_failed'; if (b.id === f.id) return 'baseline_and_final_same_exchange'
  const wOrigErr = originErr(b, f, 'baseline_final_'); if (wOrigErr) return wOrigErr; if (!isGH(b)) return 'baseline_readback_not_read'
  if (!isGH(f)) return 'final_readback_not_read'; if (routeMismatch(b, f)) return 'baseline_and_final_route_mismatch'
  if (diffBoth(normKey(b.actorId), normKey(f.actorId))) return 'baseline_and_final_actor_mismatch'
  if (tsOf(f) <= tsOf(b)) return 'non_monotonic_baseline_final_timestamp'; let maxTs = -Infinity, anyOk = false; const seen = new Set<string>()
  for (let i = 0; i < input.actions.length; i++) {
    const act = input.actions[i]!, err = checkRecord(act, `action_${i}`, input.verifySignature); if (err) return err
    if (act.id === b.id || act.id === f.id) return 'action_reuses_readback_exchange'
    const aOrigErr = originErr(act, b, 'action_'); if (aOrigErr) return aOrigErr; if (act.method && isReadVerb(act.method)) return 'action_not_mutating'
    if (seen.has(act.id)) return 'duplicate_action_exchange_id'; seen.add(act.id); if (tsOf(act) < tsOf(b)) return 'action_precedes_baseline_readback'
    maxTs = Math.max(maxTs, tsOf(act)); anyOk ||= isOk(act.status) } if (!anyOk) return 'no_successful_action'
  if (tsOf(f) < maxTs) return 'final_readback_precedes_actions'; return allPos(input.tolerance ?? DEFAULT_TOL) ? null : 'invalid_tolerance' }
export function evaluateQuantityInvariant( before: number, after: number, ceilings: readonly (number | undefined)[], tol = DEFAULT_TOL,
): { violated: boolean; observedDelta: number; ceiling: number } | null {
  const cs = ceilings.filter((c): c is number => typeof c === 'number' && Number.isFinite(c))
  if (!Number.isFinite(before) || !Number.isFinite(after) || cs.length === 0) return null; const observedDelta = after - before, ceiling = Math.max(...cs)
  return { violated: observedDelta > ceiling + tol, observedDelta: round6(observedDelta), ceiling } }
export function evaluateStateDeltaAndConservation(input: StateDeltaConservationInput): PrimDec { if (!input) return pDeny(P_STATE, 'missing_input')
  const winErr = checkConservationWindow(input); if (winErr) return pDeny(P_STATE, winErr)
  const b = input.baselineReadback, f = input.finalReadback, tol = input.tolerance ?? DEFAULT_TOL; if (input.structuralOnly) {
    if (stubRec(f)) return pDeny(P_STATE, 'terminal_impact_unproven_intermediate_stub')
    return readbackStateFingerprint(b.json, b.body) === readbackStateFingerprint(f.json, f.body) ? pDeny(P_STATE, 'zero_state_delta', 'structural_delta')
      : pOk(P_STATE, 'structural_delta', 'persisted_state_delta_observed', { baselineId: b.id, finalReadbackId: f.id }) }
  const sel = normStr(input.quantitySelector); const before = sel ? evaluateJsonPathNumber(parseJsonOrBody(b.json, b.body), sel) : input.quantityBefore
  const after = sel ? evaluateJsonPathNumber(parseJsonOrBody(f.json, f.body), sel) : input.quantityAfter
  if (typeof before !== 'number' || typeof after !== 'number') {
    return pDeny(P_STATE, 'missing_conservation_quantity', 'quantity_conservation', sel ? { quantitySelector: sel } : undefined) }
  const cs = [input.authorizedDelta, input.controlDelta].filter((c): c is number => typeof c === 'number' && Number.isFinite(c))
  if (cs.length === 0) return pDeny(P_STATE, 'missing_authorized_delta_or_benign_control', 'quantity_conservation')
  const observedDelta = round6(after - before), dec = cs.every(c => c < 0), ceiling = dec ? Math.min(...cs) : Math.max(...cs)
  const violated = dec ? observedDelta < ceiling - tol : observedDelta > ceiling + tol; const ev = {
    ...(sel ? { quantitySelector: sel } : {}), quantityBefore: before, quantityAfter: after, observedDelta, ceiling, baselineId: b.id, finalReadbackId: f.id,
  }; return violated
    ? pOk(P_STATE, 'quantity_conservation', 'conservation_violated', { ...ev, excess: round6(dec ? ceiling - observedDelta : observedDelta - ceiling) })
    : pDeny(P_STATE, 'quantity_conserved', 'quantity_conservation', ev) }

/* P4: wire_framing_and_cache_differential */
const WIRE_DIFF_PROPERTIES = [ 'signature_validity', 'signature_scope', 'duplicate_json_key', 'path_normalization',
  'header_normalization', 'hop_by_hop_smuggling', 'content_type_confusion', 'cache_priming', ] as const
export type WireDifferentialProperty = (typeof WIRE_DIFF_PROPERTIES)[number]; const WIRE_DIFF_SET: ReadonlySet<string> = new Set(WIRE_DIFF_PROPERTIES)
export interface WireFramingCacheDifferentialInput extends WithVerifier {
  property: WireDifferentialProperty; control: HRec; variant: HRec; controlWireValue?: string; variantWireValue?: string; prime?: HRec
  victimDigest?: string; victimTenant?: string; primeTenant?: string; observedTenant?: string; targetRecordId?: string
  controlContainsVictimData?: boolean; requireDistinctPrincipals?: boolean; principalActorId?: string | null
  impactKind?: 'read' | 'mutation'; readback?: HRec; persistedDelta?: boolean; unauthorizedDigest?: string
  isolatedControl?: boolean; bindActor?: boolean; labels?: { control?: string; variant?: string; prime?: string; readback?: string } }
function wireControlError(input: WireFramingCacheDifferentialInput): string | null { const c = input.control, victim = normStr(input.victimDigest)
  if (authDeniedStatus(c) !== null) return null; if (input.property !== 'cache_priming' || !victim) return 'control_not_denied'
  if (input.controlContainsVictimData === true || normStr(c.artifactDigest) === victim) return 'resource_already_exposed_in_clean_control'
  return isOk(c.status) || c.status === 404 ? null : 'invalid_clean_control_status' }
function wireBindingError(input: WireFramingCacheDifferentialInput): string | null { const { control: c, variant: v, prime: p } = input
  if (c.id === v.id || (p && (p.id === c.id || p.id === v.id))) return 'wire_differential_reuses_exchange_id'
  const wOrigErr = originErr(c, v) ?? (p ? originErr(p, v) : null); if (wOrigErr) return wOrigErr
  if (diffBoth(normKey(c.method), normKey(v.method))) return 'control_and_variant_method_mismatch'; const cAct = normKey(c.actorId), vAct = normKey(v.actorId)
  if (input.bindActor && cAct !== vAct && (cAct || vAct)) return 'control_and_variant_actor_mismatch'
  if (input.property !== 'path_normalization' && (routeMismatch(c, v) || (authDeniedStatus(c) !== null && opMismatch(c, v)))) {
    return 'control_and_variant_route_mismatch' }
  const ref = normKey(input.principalActorId) || vAct; if (c.status === 401 && ref && cAct !== ref) return 'unauthenticated_baseline_control'
  if (!input.isolatedControl && tsOf(p ?? v) < tsOf(c)) return p ? 'prime_precedes_control' : 'variant_precedes_control'
  if (p && tsOf(v) < tsOf(p)) return 'variant_precedes_prime'; if (input.requireDistinctPrincipals && p) {
    const pa = normKey(p.actorId), va = normKey(v.actorId), pt = normKey(p.tenantId), vt = normKey(v.tenantId)
    if ((!pa && !pt) || (pa && va && pa === va && ((pt && vt && pt === vt) || (!pt && !vt)))) return 'principals_not_distinct' } return null }
function wireImpactError(input: WireFramingCacheDifferentialInput): string | null { const { control: c, variant: v, readback: rb } = input
  if (input.impactKind === 'mutation') { const err = checkRecord(rb, input.labels?.readback ?? 'readback', input.verifySignature)
      ?? rbReuseOrOriginErr(rb!, c, v, 'readback_reuses_probe_exchange'); if (err) return err; if (!isOk(rb!.status)) return 'readback_failed'
    if (tsOf(rb!) < tsOf(v)) return 'readback_precedes_variant'; if (stubRec(rb!)) return 'terminal_impact_unproven_intermediate_stub'
    return input.persistedDelta === true ? null : 'mutation_not_persisted' } const vt = normKey(input.victimTenant), obs = normKey(input.observedTenant)
  if (vt && obs && obs !== vt) return 'observed_tenant_mismatch'; if (stubRec(v)) return 'terminal_impact_unproven_intermediate_stub'
  const victim = normStr(input.victimDigest); if (victim) return normStr(v.artifactDigest) === victim ? null : 'variant_did_not_receive_victim_artifact'
  if (vt) { const prime = normKey(input.primeTenant), kn = new Set([prime, vt].filter(Boolean))
    const okM = extractTenantMarkers(v.json, v.body, true, kn), ownM = okM.size > 0 ? okM : extractTenantMarkers(v.json, v.body, false, kn)
    if (ownM.size > 0 && prime && ownM.has(prime) && !ownM.has(vt)) return 'variant_own_tenant_only'
    if (!okM.has(vt) && obs !== vt) return 'variant_missing_victim_tenant_marker'
    return !normStr(input.targetRecordId) && !hasSubstantivePayload(v) ? 'variant_missing_substantive_data' : null }
  const pDig = normStr(input.unauthorizedDigest ?? v.artifactDigest), cDig = normStr(c.artifactDigest)
  if (pDig && cDig && pDig === cDig) return 'variant_artifact_already_in_control'
  return !pDig && !hasSubstantivePayload(v) ? 'differential_read_missing_substantive_data' : null }
export function evaluateWireFramingAndCacheDifferential(input: WireFramingCacheDifferentialInput): PrimDec {
  if (!input || !WIRE_DIFF_SET.has(normStr(input.property))) return pDeny(P_WIRE, 'missing_wire_property')
  const sub = input.property, cache = sub === 'cache_priming', l = input.labels
  if (!cache && (input.controlWireValue === undefined || input.variantWireValue === undefined || input.controlWireValue === input.variantWireValue)) {
    return pDeny(P_WIRE, 'no_wire_differential_between_control_and_variant', sub) } const recErr = checkRecs(
    input.verifySignature, [input.control, l?.control ?? 'control'], [input.prime, l?.prime ?? 'prime', cache], [input.variant, l?.variant ?? 'variant'], )
  if (recErr) return pDeny(P_WIRE, recErr, sub); const ctrlErr = wireControlError(input); if (ctrlErr) return pDeny(P_WIRE, ctrlErr, sub)
  if (input.prime && !isOk(input.prime.status)) return pDeny(P_WIRE, 'prime_failed', sub)
  if (!isOk(input.variant.status)) return pDeny(P_WIRE, 'variant_rejected', sub)
  const err = wireBindingError(input) ?? wireImpactError(input); if (err) return pDeny(P_WIRE, err, sub)
  return pOk(P_WIRE, sub, 'wire_differential_confirmed', { property: sub, controlId: input.control.id, variantId: input.variant.id,
    ...(input.prime ? { primeId: input.prime.id } : {}), impactKind: input.impactKind ?? 'read', }) }

/* P5: oob_and_execution_witness */
const EXECUTION_WITNESS_KINDS = ['oob_callback', 'dom_sentinel', 'redirect_canary', 'host_evaluated_expression', 'server_side_effect'] as const
export type ExecutionWitnessKind = (typeof EXECUTION_WITNESS_KINDS)[number]; const WITNESS_KIND_SET: ReadonlySet<string> = new Set(EXECUTION_WITNESS_KINDS)
export interface OobExecutionWitnessInput extends WithVerifier { kind: ExecutionWitnessKind; trigger: HRec; witness: HRec; hostCanary: string
  observedCanary?: string | null; control?: HRec; controlObservedCanary?: string | null; expectedValue?: string }
const locHasCanary = (loc: string, canary: string): boolean => { if (!loc || (!/^https?:\/\//i.test(loc) && !loc.startsWith('//'))) return false
  try { return new URL(loc.startsWith('//') ? `https:${loc}` : loc).hostname.toLowerCase().includes(canary.toLowerCase()) } catch { return false } }
function isExternalRedirectToCanary(hdrs: StrMap | null | undefined, canary: string, anyHdr = false): boolean {
  if (anyHdr) return allHeaderStrings(hdrs, 'location').some(loc => locHasCanary(loc, canary))
  const h = singleHeader(hdrs, 'location'); return h.ok && h.value !== null && locHasCanary(h.value, canary) }
function witnessObservedError(input: OobExecutionWitnessInput, canary: string): string | null { const w = input.witness
  if (input.kind === 'redirect_canary') { if (!singleHeader(w.responseHeaders, 'location').ok) return 'redirect_canary_not_observed'
    return isRedirect(w.status) && (normStr(input.observedCanary) === canary || isExternalRedirectToCanary(w.responseHeaders, canary))
      ? null : 'redirect_canary_not_observed' } if (input.kind === 'host_evaluated_expression') {
    const exp = normStr(input.expectedValue); if (!exp || exp === canary) return 'missing_host_expected_value'
    if (recordRequestText(input.trigger, true).includes(exp)) return 'expected_value_reflected_from_request'
    return recordResponseText(w).includes(exp) ? null : 'expected_value_not_observed' }
  return normStr(input.observedCanary) === canary ? null : 'canary_not_observed' }
export function evaluateOobAndExecutionWitness(input: OobExecutionWitnessInput): PrimDec {
  if (!input || !WITNESS_KIND_SET.has(normStr(input.kind))) return pDeny(P_WITNESS, 'missing_witness_kind')
  const { kind: sub, trigger: trig, witness: wit, control: ctrl } = input, canary = normStr(input.hostCanary)
  if (canary.length < 8) return pDeny(P_WITNESS, 'weak_or_missing_host_canary', sub)
  const recErr = checkRecs(input.verifySignature, [trig, 'trigger'], [wit, 'witness'], [ctrl, 'control', Boolean(ctrl)])
  if (recErr) return pDeny(P_WITNESS, recErr, sub)
  if (sub !== 'redirect_canary' && sub !== 'host_evaluated_expression' && trig.id === wit.id) return pDeny(P_WITNESS, 'witness_reuses_trigger_exchange', sub)
  if (tsOf(wit) < tsOf(trig)) return pDeny(P_WITNESS, 'witness_precedes_trigger', sub)
  const obsErr = witnessObservedError(input, canary); if (obsErr) return pDeny(P_WITNESS, obsErr, sub); if (ctrl) {
    if (ctrl.id === wit.id || ctrl.id === trig.id) return pDeny(P_WITNESS, 'control_reuses_probe_exchange', sub)
    const cOrigErr = originErr(ctrl, trig); if (cOrigErr) return pDeny(P_WITNESS, cOrigErr, sub)
    const ctrlRedir = sub === 'redirect_canary' && (!singleHeader(ctrl.responseHeaders, 'location').ok
      || (isRedirect(ctrl.status) && isExternalRedirectToCanary(ctrl.responseHeaders, canary, true)))
    if (normStr(input.controlObservedCanary) === canary || ctrlRedir) return pDeny(P_WITNESS, 'witness_present_in_control', sub)
    const exp = normStr(input.expectedValue)
    if (sub === 'host_evaluated_expression' && exp && recordResponseText(ctrl).includes(exp)) return pDeny(P_WITNESS, 'expected_value_present_in_control', sub)
  } return pOk(P_WITNESS, sub, 'execution_witness_observed', { kind: sub, triggerId: trig.id, witnessId: wit.id, ...(ctrl ? { controlId: ctrl.id } : {}) }) }
export interface UniversalPrimitiveInputMap {
  causal_dag: CausalDagInput; access_differential: AccessDifferentialInput; state_delta_and_conservation: StateDeltaConservationInput
  wire_framing_and_cache_differential: WireFramingCacheDifferentialInput; oob_and_execution_witness: OobExecutionWitnessInput }
const PRIM_EVAL: Readonly<{ [K in UPrim]: (i: UniversalPrimitiveInputMap[K]) => PrimDec }> = Object.freeze({
  causal_dag: evaluateCausalDag, access_differential: evaluateAccessDifferential, state_delta_and_conservation: evaluateStateDeltaAndConservation,
  wire_framing_and_cache_differential: evaluateWireFramingAndCacheDifferential, oob_and_execution_witness: evaluateOobAndExecutionWitness, })
export function evaluateUniversalPrimitive<P extends UniversalEvidencePrimitive>(primitive: P, input: UniversalPrimitiveInputMap[P]): PrimDec {
  return hasOwnSafe(PRIM_EVAL, primitive) ? PRIM_EVAL[primitive](input) : pDeny(P_DAG, 'unknown_universal_primitive') }

/* --- Composite terminal-impact invariants --- */
export const normalizeTerminalVulnClass = (cls: string): string => cls.trim().toLowerCase().replace(/[\s-]+/g, '_')
export const matchesExactTenantIdentifier = (a: string | null | undefined, b: string | null | undefined): boolean => {
  const ka = normKey(a), kb = normKey(b); return Boolean(ka && kb && ka === kb) }
export function containsExactTenantToken(text: string | null | undefined, tenant: string | null | undefined): boolean {
  const hay = text?.toLowerCase() ?? '', needle = normKey(tenant); return needle.length >= 3 && Boolean(hay) && boundedContains(hay, needle) }
const matchesAnyOwn = (cand: string | null | undefined, own: ReadonlySet<string>): boolean =>
  Boolean(cand && [...own].some(t => matchesExactTenantIdentifier(cand, t)))
const guardActorOf = (e: HEntry): string | null => e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)
const guardJson = (e: HEntry | undefined): unknown => (e ? parseJsonOrBody(e.step.json, e.step.body) : undefined)
export function normalizeGuardPath(raw: string | null | undefined): string {
  const base = (raw ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '').toLowerCase(); if (!base) return ''; const st: string[] = []
  for (const s of base.split('/')) { const seg = tryDecodeSeg(s).split(';', 1)[0]!.trim().toLowerCase(); if (!seg || seg === '.') continue
    if (seg === '..') st.pop(); else st.push(seg) } return st.length > 0 ? `/${st.join('/')}` : '/' }
const ACCESS_EXEMPT_RE = /^(?:csrf|mass_assignment|signed_url_.*|.*_signed_url|presigned_url_.*|.*_presigned_url|azure_sas_mint)$/i
const AUTH_LOGIC_CLASSES = words(
  'auth_bypass authentication_bypass broken_auth business_logic workflow_bypass workflow_skip invariant_violation stale_privilege_use', )
const TENANT_SCOPE_SEG_RE = /^(?:orgs?|organizations?|tenants?|workspaces?)$/i
const PAGINATION_KEY_RE =
  /^(?:next_?(?:page_?)?token|prev(?:ious)?_?(?:page_?)?token|page_?token|(?:continuation|resume|scroll|sync|cursor)_?token|(?:next_?|prev_?)?cursor)$/i
const SENSITIVE_WORDS = words( 'secret secrets password passwd private credential credentials apikey api_key vault audit token tokens signing '
  + 'canary ssn card iban private_key access_token refresh_token auth_token session_token id_token bearer_token', )
const SLUG_LABEL_RE = /\bslug=([a-z0-9][a-z0-9._-]{0,63})(?![a-z0-9._-])/i; export const DYNAMIC_SEG_RE =
  /^(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,}|(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{8,}|[a-z]+[_-][\w-]*\d[\w-]*|:id|<scrubbed>)$/i
function isSensitivePayloadKey(key: string): boolean { const lk = key.trim().toLowerCase(), norm = key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()
  if (!lk || PAGINATION_KEY_RE.test(lk) || PAGINATION_KEY_RE.test(norm)) return false
  return SENSITIVE_WORDS.has(norm) || norm.split(/[^a-z0-9]+/).filter(Boolean).some(w => SENSITIVE_WORDS.has(w)) }
function scanPayloadShape(parsed: unknown): { arr: boolean; sens: boolean } { let arr = false, sens = false, vis = 0
  const walk = (n: unknown, d: number): void => { if (sens || d > 3 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) { arr = true; for (const x of n.slice(0, 16)) walk(x, d + 1); return }
    for (const [k, v] of ownEntries(n)) { if (sens || ++vis > 128) return; if (isSensitivePayloadKey(k)) { sens = true; return } walk(v, d + 1) } }
  walk(parsed, 0); return { arr, sens } } function requestCitesOwnTenantToken(entry: HEntry, own: ReadonlySet<string>): boolean {
  const raw = normStr(stepPq(entry)); if (own.size === 0 || !raw) return false; const [p, q] = splitPq(raw)
  for (const seg of p.split('/').filter(Boolean)) if (matchesAnyOwn(tryDecodeSeg(seg).split(';', 1)[0], own)) return true
  return Boolean(q) && [...new URLSearchParams(q).values()].some(v => matchesAnyOwn(v, own)) }
const AUTHN_SECRET_KEY_RE = /^(?:password|passwd|pass|pwd|passphrase|client_?secret|otp|totp|mfa_?code)$/i
const TENANT_VALUE_KEY_RE = /^(?:tenant|tenant_?id|org|org_?id|org_?slug|organization|organization_?id|workspace|workspace_?id)$/i
function shallowTenantValue(obj: unknown, d = 0): string { if (d > 2 || !isObj(obj)) return ''
  const es = ownEntries(obj), hit = es.find(([k, v]) => TENANT_VALUE_KEY_RE.test(k.trim()) && typeof v === 'string' && v.trim())?.[1] as string | undefined
  return normKey(hit) || es.map(([, v]) => shallowTenantValue(v, d + 1)).find(Boolean) || '' }
function mintedSession(e: HEntry): { respT: string; reqT: string; verFalse: boolean; role: RoleName | null } | null { const req = e.step.requestJson
  if (!/^(?:POST|PUT|PATCH)$/i.test(e.step.method) || (isObj(req) && ownEntries(req).some(([k]) => AUTHN_SECRET_KEY_RE.test(k.trim())))) return null
  const root = guardJson(e); if (!isObj(root)) return null; const raw = unwrap1(root)
  if (!raw) {
    const anyTok = hasSessionTokenEntry(ownEntries(root)) || ownEntries(root).some(([, v]) => isObj(v) && hasSessionTokenEntry(ownEntries(v)))
    return anyTok ? { respT: '', reqT: '', verFalse: true, role: null } : null
  }
  const es = ownEntries(raw); if (!hasSessionTokenEntry(es)) return null
  const r = es.find(([k, v]) => k.trim().toLowerCase() === 'role' && typeof v === 'string')?.[1] as string | undefined; return {
    respT: shallowTenantValue(Object.fromEntries(es)), reqT: shallowTenantValue(req),
    verFalse: es.some(([k, v]) => k.trim().toLowerCase() === 'verified' && v === false), role: r ? normalizeRole(r) : null, } }
const isSelfServiceRead = (e: HEntry): boolean => { const sh = scanPayloadShape(guardJson(e))
  return stepReadsState(e.step) && !normalizeGuardPath(stepRt(e)).split('/').some(s => DYNAMIC_SEG_RE.test(s)) && !sh.arr && !sh.sens }
export const hasDeniedControlFor = (t: HEntry, ids: readonly string[] | undefined, byId: ReadonlyMap<string, HEntry> | undefined): boolean => {
  const fam = entryFam(t); return Boolean(fam && ids?.some(id => { const c = byId?.get(id)
    return Boolean(c && c.exchangeId !== t.exchangeId && c.step.arm === 'control' && isDenied(c.step.status)
      && originsAgree(c, t) && c.step.method.toUpperCase() === t.step.method.toUpperCase() && entryFam(c) === fam) })) }
const tiu = (msg: string): string => `terminal_impact_unproven: ${msg}`
const MUT_OR_V8_TAIL = 'a state-mutating terminal action + postChainReadbackExchangeIds, or a verified v8 oracle family.'
const SELF_MINT_START_ERR = tiu('own-org flow starting directly at a self-minted session credential requires an upstream compromise hop, '
  + 'a verified denied control on the minting operation, or foreign-tenant exposure.')
const SELF_MINT_TERM_ERR = tiu('own-org self-minted session terminal requires genuine foreign-tenant exposure (exact tenant boundary match) '
  + 'or verified privilege-tier escalation with upstream compromise provenance.')
const SELF_OWNED_LIFECYCLE_ERR = tiu('self_owned_entity_lifecycle — the terminal entity was created in-chain by the SAME credential inside '
  + 'its own org and no post-creation 401/403 control denies that credential, so create-then-use is the normal own-tenant lifecycle, '
  + 'not a broken-access-control flip.')
const READONLY_DIR_ERR = tiu('privilege_escalation/bfla/cross-tenant/access-control/business-logic cannot confirm on a read-only '
  + `directory/roster/metadata listing GET without private payload content, ${MUT_OR_V8_TAIL}`)
const REFLECTED_TENANT_ERR = tiu('read-only terminal response contained only request-reflected tenant markers on an own-tenant-scoped '
  + 'request with zero host-verified non-reflected foreign-tenant evidence.')
const OWN_COLLECTION_GET_ERR = tiu(`own-org directory/invite/collection GET listing is non-terminal impact without foreign-tenant exposure, ${MUT_OR_V8_TAIL}`)
const OWN_COLLECTION_POST_ERR = tiu('plain own-org POST resource creation requires a verified v8 oracle family, '
  + 'postChainReadbackExchangeIds proving unauthorized persisted impact, forged cryptographic signature, or verified state_transition_binding.')
const OWN_BIZ_LOGIC_ERR = tiu('own-org business_logic without postChainReadbackExchangeIds requires a verified v8 oracle family '
  + '(e.g. economic_conservation) or an explicit forged-signature, state-transition, or escalated-credential mutation delta on the same resource.')
function selfMintedCapabilityError(p: OwnScopeGuardParams, own: ReadonlySet<string>, ownScoped: boolean): string | null {
  const term = p.termEx!, up = p.upstreamEntries ?? [], subUp = up.some(u => !mintedSession(u) && !isSelfServiceRead(u))
  const ownMint = (m: { respT: string; reqT: string; verFalse: boolean }): boolean => {
    const t = m.respT || m.reqT; return m.verFalse || !(t && own.size > 0 && !matchesAnyOwn(t, own)) }
  if (!((p.hopCount ?? 1) > 2 && subUp) && !p.hasForeignTenantData && ownScoped
    && up.some(u => { const m = mintedSession(u); return Boolean(m && ownMint(m) && !hasDeniedControlFor(u, p.preChainControlIds, p.entriesById)) })) {
    return SELF_MINT_START_ERR } const tm = mintedSession(term); if (!tm || (tm.respT && own.size > 0 && !matchesAnyOwn(tm.respT, own))) return null
  const base = resolvePersonaIdentity({
    roleLabel: term.actorRoleLabel ?? ownStr(p.personaRoleLabels, guardActorOf(term)), privilege: term.actorPrivilege ?? term.step.actor.role ?? null, }).role
  return tm.verFalse || !subUp || !tm.role || (base !== null && ROLE_RANK[tm.role] <= ROLE_RANK[base]) ? SELF_MINT_TERM_ERR : null }
export interface OwnScopeGuardParams { normCls: string; contract: string | null; isPrivEscCls: boolean; isCrossTenantCls: boolean
  termEx: HEntry | undefined; terminalCtrl: HEntry | undefined; attackerTenants: ReadonlySet<string>; personaRoleLabels?: StrMap
  ownTenantOnly: boolean; hasForeignTenantData: boolean; reflectedTenantOnly?: boolean; hasPostMutation: boolean; hasV8Oracle: boolean; isReadOnlyDir: boolean
  hasTermDerivedCrypto: boolean; hasVerifiedTermStateTransition: boolean; hasVerifiedTermValueBinding: boolean
  hopCount?: number; upstreamEntries?: readonly HEntry[]; preChainControlIds?: readonly string[]; entriesById?: ReadonlyMap<string, HEntry>
  sameCred?: (a: HEntry, b: HEntry) => boolean; sameAccount?: (a: HEntry, b: HEntry) => boolean
  termMintedCred?: boolean; statePreconditionCtrlIds?: ReadonlySet<string>; verifiedAnonSentinelDiff?: boolean }
export function evaluateOwnScopeTerminalGuard(p: OwnScopeGuardParams): string | null { const {
    normCls, contract, isPrivEscCls, isCrossTenantCls, termEx: term, terminalCtrl: tCtrl, attackerTenants, personaRoleLabels,
    ownTenantOnly, hasForeignTenantData: hasForeign, reflectedTenantOnly, hasPostMutation, hasV8Oracle, isReadOnlyDir,
    hasTermDerivedCrypto: hasCrypto, hasVerifiedTermStateTransition: hasStTrans, hasVerifiedTermValueBinding: hasValBind,
    upstreamEntries = [], entriesById, termMintedCred, statePreconditionCtrlIds, verifiedAnonSentinelDiff, } = p; if (hasV8Oracle || !term) return null
  const isAccOrLogic = (contract === 'access_control' && !ACCESS_EXEMPT_RE.test(normCls)) || AUTH_LOGIC_CLASSES.has(normCls.toLowerCase())
  if (!isPrivEscCls && !isCrossTenantCls && !isAccOrLogic) return null; const cleanPath = normalizeGuardPath(stepRt(term)), reads = stepReadsState(term.step)
  const tAct = guardActorOf(term), cAct = tCtrl ? guardActorOf(tCtrl) : null; const own = new Set<string>([...attackerTenants].map(normKey).filter(Boolean))
  const isCap = (a: string | null | undefined): boolean => Boolean(a?.startsWith('cap:')); const lblList = [
    isCap(tAct) ? undefined : term.actorRoleLabel, ownStr(personaRoleLabels, tAct), !isCap(cAct) ? ownStr(personaRoleLabels, cAct) : undefined,
    ...upstreamEntries.flatMap(u => { const a = guardActorOf(u); return isCap(a) ? [] : [u.actorRoleLabel, ownStr(personaRoleLabels, a)] }), ]
  for (const l of lblList) { const m = l ? SLUG_LABEL_RE.exec(l) : null; if (m?.[1]) own.add(m[1].toLowerCase()) }
  const segs = cleanPath.split('/').filter(Boolean), lastSeg = segs[segs.length - 1] ?? ''
  const sIdx = segs.findIndex(s => TENANT_SCOPE_SEG_RE.test(s)), sTen = sIdx >= 0 ? segs[sIdx + 1] ?? null : null
  const pathForeign = Boolean(sTen && own.size > 0 && !matchesAnyOwn(sTen, own))
  const ownScoped = ownTenantOnly || Boolean(!hasForeign && sTen && matchesAnyOwn(sTen, own))
  const mintErr = selfMintedCapabilityError(p, own, ownScoped); if (mintErr) return mintErr
  const sameCred = p.sameCred ?? ((a: HEntry, b: HEntry) => guardActorOf(a) === guardActorOf(b))
  const sameAcct = p.sameAccount ? ((a: HEntry, b: HEntry) => sameCred(a, b) || p.sameAccount!(a, b)) : sameCred
  const all = [...(entriesById?.values() ?? [])], tFam = entryFam(term), tOrig = (term as GuardChronoEntry).origin
  const ownCr = !hasForeign && !pathForeign && !isCrossTenantCls && !termMintedCred
    ? [...new Set([normKey(term.entityId), ...idSegsOf(term).filter(isEntityDynSeg)].filter(Boolean))]
      .map(cid => ({ cid, cr: findEntityCreationExchange(cid, all, tOrig) })).find(x => Boolean(x.cr)) : null
  if (ownCr?.cr && ownCr.cr.exchangeId !== term.exchangeId && sameAcct(ownCr.cr, term)) { const deniedAfter = all.some(c =>
      isDenied(c.step.status) && (c.step.arm === 'control' || (c as GuardChronoEntry).replayAttempt === 'ablation_control')
      && (c as GuardChronoEntry).cleanSession !== false && originsAgree(c, term) && c.step.method.toUpperCase() === term.step.method.toUpperCase()
      && sameCred(c, term) && isChronoBefore(ownCr.cr!, c) && isChronoBefore(c, term)
      && entryFam(c) === tFam && (normKey(c.entityId) === ownCr.cid || idSegsOf(c).includes(ownCr.cid)), ); if (!deniedAfter) return SELF_OWNED_LIFECYCLE_ERR
  } if (hasPostMutation) return null; if (isReadOnlyDir) return READONLY_DIR_ERR
  if (reads && reflectedTenantOnly && !hasForeign && requestCitesOwnTenantToken(term, own)) return REFLECTED_TENANT_ERR
  const cSt = tCtrl?.step.status ?? null
  const ctrlDenied = isDenied(cSt) || ((cSt === 409 || cSt === 412 || cSt === 422) && !statePreconditionCtrlIds?.has(tCtrl!.exchangeId))
  const escCap = Boolean(hasValBind && ctrlDenied && (isCap(tAct) || (term.consumedCapabilities?.length ?? 0) > 0) && tAct !== cAct)
  const flip = isDenied(cSt) && (hasValBind || hasCrypto || hasStTrans), sh = scanPayloadShape(guardJson(term))
  if (reads && lastSeg && !DYNAMIC_SEG_RE.test(lastSeg) && !flip && !hasStTrans && sh.arr && !sh.sens) {
    if (ownScoped || (!hasForeign && !pathForeign && attackerTenants.size > 0 && !escCap)) return OWN_COLLECTION_GET_ERR }
  const hasDyn = segs.some((seg, i) => !TENANT_SCOPE_SEG_RE.test(segs[i - 1] ?? '') && DYNAMIC_SEG_RE.test(seg))
  const plainCreate = term.step.method.toUpperCase() === 'POST' && !hasDyn && !flip && !verifiedAnonSentinelDiff && !sh.sens
  const noWriteDelta = !hasCrypto && !hasStTrans
  if ((ownScoped || (!hasForeign && !pathForeign && !isCrossTenantCls)) && plainCreate && noWriteDelta && (isAccOrLogic || (isPrivEscCls && !escCap))) {
    return OWN_COLLECTION_POST_ERR }
  return ownScoped && normCls === 'business_logic' && !(!reads && !plainCreate && ctrlDenied && (!noWriteDelta || escCap)) ? OWN_BIZ_LOGIC_ERR : null }
function canonicalReadbackState(node: unknown, d = 0): unknown { if (node === null || typeof node !== 'object') return node; if (d >= 32) return '[max_depth]'
  if (Array.isArray(node)) return node.map(x => canonicalReadbackState(x, d + 1))
  const es = ownEntries(node).filter(([k]) => !isVolatileStateKey(k)).sort(([a], [b]) => cmpStr(a, b))
  return Object.fromEntries(es.map(([k, v]) => [k, canonicalReadbackState(v, d + 1)])) }
export function readbackStateFingerprint(json: unknown, body?: string): string | null { const parsed = parseJsonOrBody(json, body)
  if (parsed !== undefined) { try { return `json:${JSON.stringify(canonicalReadbackState(parsed))}` } catch { return null } }
  return normStr(body) ? `text:${normStr(body)}` : null } const GUARD_ANON_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
const PRIV_MUT_KEY_RE = /^(?:roles?|permissions?|privileges?|admin|is_admin|isAdmin|acl|entitlements?|memberships?|tier)$/i
type GuardChronoEntry = HEntry & { origin?: string; cleanSession?: boolean; replayAttempt?: string }
const finiteNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isChronoBefore = (a: GuardChronoEntry, b: GuardChronoEntry): boolean => finiteNum(a.timestampMs) && finiteNum(b.timestampMs)
  && (a.timestampMs < b.timestampMs || (a.timestampMs === b.timestampMs && finiteNum(a.seq) && finiteNum(b.seq) && a.seq < b.seq))
export const compareChronoAsc = (a: GuardChronoEntry, b: GuardChronoEntry): number =>
  ((finiteNum(a.timestampMs) ? a.timestampMs : Number.MAX_SAFE_INTEGER) - (finiteNum(b.timestampMs) ? b.timestampMs : Number.MAX_SAFE_INTEGER))
  || ((finiteNum(a.seq) ? a.seq : Number.MAX_SAFE_INTEGER) - (finiteNum(b.seq) ? b.seq : Number.MAX_SAFE_INTEGER))
const originsCompat = (a?: string, b?: string): boolean => evaluateOriginParity({ origin: a }, { origin: b }).ok
const isCleanDeniedControl = <T extends GuardChronoEntry>(c: T, all: Iterable<T>, eid?: string): boolean =>
  c.cleanSession === true && (c.step.arm === 'control' || c.replayAttempt === 'ablation_control') && isHttpDeniedOrNotFound(c.step.status)
  && !isPreCreationNonexistenceControl(c, c.entityId ?? eid, all, Boolean(eid && !entityRefs(c, normKey(eid))))
const COMPOUND_SEG_RE = /^(?:[\w-]*[.:][\w.:-]*\d[\w.:-]*|[\w-]*\d[\w-]*[.:][\w.:-]+)$/i
const isEntityDynSeg = (s: string): boolean => DYNAMIC_SEG_RE.test(s) || COMPOUND_SEG_RE.test(s)
const JSON_ECHO_KEY_RE = /^(?:q|query|search|filter|input|requested_?ids?|errors?|message|detail)$/i; const idSegsFromRaw = (raw: string): string[] => {
  const [p, q] = splitPq(raw)
  return [...p.split('/').filter(Boolean).map(x => tryDecodeSeg(x).trim().toLowerCase()), ...(q ? [...new URLSearchParams(q).values()].map(normKey) : [])] }
const idSegsOf = (e: HEntry): string[] => idSegsFromRaw(stepPq(e)); const jsonHasLeaf = (v: unknown, id: string, d = 0): boolean => {
  if (d > 5 || v == null) return false; if (typeof v !== 'object') return String(v).trim().toLowerCase() === id
  if (Array.isArray(v)) return v.slice(0, 64).some(x => jsonHasLeaf(x, id, d + 1))
  if (!isObj(v) || isErrorOrDeniedBatchObj(v) || ownVal(v, 'found') === false || ownVal(v, 'exists') === false) return false
  return ownEntries(v).some(([k, x]) => !JSON_ECHO_KEY_RE.test(k) && jsonHasLeaf(x, id, d + 1)) }
const respRefsEntity = (e: HEntry, id: string, anyLoc = false): boolean => { const parsed = parseJsonOrBody(e.step.json, e.step.body)
  if (jsonHasLeaf(parsed, id)) return true; const h = anyLoc ? null : singleHeader(e.step.responseHeaders, 'location')
  const locs = anyLoc ? allHeaderStrings(e.step.responseHeaders, 'location') : (h?.ok && h.value ? [h.value] : [])
  if (locs.some(loc => idSegsFromRaw(loc.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, '')).includes(id))) return true
  return parsed === undefined && typeof e.step.body === 'string' && e.step.body.slice(0, 65536).toLowerCase().split(/[^a-z0-9_.:-]+/).includes(id) }
const entityRefs = (e: HEntry, id: string, anyLoc = false): boolean => normKey(e.entityId) === id || idSegsOf(e).includes(id) || respRefsEntity(e, id, anyLoc)
const recAsEntry = (r: HRec): GuardChronoEntry => ({
  exchangeId: r.id, timestampMs: r.timestampMs, ...(r.origin ? { origin: r.origin } : {}), ...(r.entityId ? { entityId: r.entityId } : {}), step: {
    arm: '', method: r.method ?? 'GET', ...(r.route ? { route: r.route } : {}), ...(r.pathAndQuery ? { pathAndQuery: r.pathAndQuery } : {}),
    status: r.status ?? null, actor: {}, ...(r.body !== undefined ? { body: r.body } : {}), json: r.json,
    responseHeaders: (r.responseHeaders ?? null) as Record<string, string> | null, }, })
export const entryRefsEntity = (e: HEntry, id: string): boolean => entityRefs(e, id)
export function findEntityCreationExchange<T extends HydratableEntry>(id: string, entries: Iterable<T>, refOrigin?: string): T | null {
  const nid = normKey(id); if (!nid) return null
  const pool = [...entries].filter(e => !refOrigin || originsCompat((e as GuardChronoEntry).origin, refOrigin)).sort(compareChronoAsc)
  const lastSeg = (e: T): string => splitPq(stepPq(e))[0].split('/').filter(Boolean).pop()?.trim().toLowerCase() ?? ''; const hasCrFlag = (e: T): boolean => {
    const j = parseJsonOrBody(e.step.json, e.step.body)
    return isObj(j) && (ownVal(j, 'created') === true || Object.hasOwn(j, 'createdAt') || Object.hasOwn(j, 'created_at')) }; const isCr = (e: T): boolean => {
    if (stepReadsState(e.step)) return false; if (e.step.status === 201) return entityRefs(e, nid, true); if (!respRefsEntity(e, nid, true)) return false
    if (!idSegsOf(e).includes(nid)) return true; const laterW = pool.some(o =>
      o.exchangeId !== e.exchangeId && isOk(o.step.status) && !stepReadsState(o.step) && isChronoBefore(e, o) && entityRefs(o, nid, true), )
    return e.step.method.toUpperCase() === 'PUT' && lastSeg(e) === nid && (hasCrFlag(e) || laterW) }; for (const e of pool) {
    if (!isOk(e.step.status)) continue; if (isCr(e)) return e
    if (respRefsEntity(e, nid)) return pool.find(u => isOk(u.step.status) && !finiteNum((u as GuardChronoEntry).timestampMs) && isCr(u)) ?? null }
  return null } export function isPreCreationNonexistenceControl<T extends HydratableEntry>(
  control: T, entityId: string | null | undefined, entries: Iterable<T>, requireSighting = false, ): boolean { if (control.step.status !== 404) return false
  const refOrig = (control as GuardChronoEntry).origin
  const others = [...entries].filter(e => e.exchangeId !== control.exchangeId && (!refOrig || originsCompat((e as GuardChronoEntry).origin, refOrig)))
  const eid = normKey(entityId), baseIds = [...new Set([normKey(control.entityId), ...idSegsOf(control).filter(isEntityDynSeg)])].filter(Boolean)
  const ids = eid ? [...new Set([eid, ...baseIds])] : baseIds, sightIds = eid ? [eid] : baseIds
  return ids.some(id => { const cr = findEntityCreationExchange(id, others, refOrig); return Boolean(cr && !isChronoBefore(cr, control)) })
    || (requireSighting && !sightIds.some(id => others.some(e => isOk(e.step.status) && respRefsEntity(e, id) && isChronoBefore(e, control)))) }
const hasPrivMutKey = (node: unknown): boolean =>
  findInJson<true>(node, 2, 16, (_o, es, step) => es.some(([k, v]) => PRIV_MUT_KEY_RE.test(k.trim()) || step(v) === true) ? true : null) === true
function mutationLogicalEntityId(fromEx: HEntry, fromHopEntityId: string | undefined, actorKey: string): string {
  if (fromEx.entityId?.trim()) return fromEx.entityId.trim(); if (fromHopEntityId?.trim()) return fromHopEntityId.trim()
  const segs = splitPq(stepPq(fromEx))[0].split('/').map(s => s.trim()).filter(s => s && !/^(?::id|<scrubbed>)$/i.test(s))
  return [...segs].reverse().find(s => DYNAMIC_SEG_RE.test(s)) ?? `actor:${actorKey}` } export interface AblationSelectionHelpers<T> {
  normRouteFam: (p: string | null | undefined, eid?: string) => string; sameCredIdentity: (a: T, b: T) => boolean
  isLoginCap: (cap: string) => boolean; canonicalNonAuthQuery: (p: string | null | undefined) => string }
function selectAblationControls<T extends GuardChronoEntry>(
  all: readonly T[], toEx: T, mutEx: T, eid: string | undefined, sameCred: boolean, h: AblationSelectionHelpers<T>, pred: (c: T) => boolean, ): T[] {
  const toFam = h.normRouteFam(stepRt(toEx), eid); if (!toFam) return []
  const toQ = h.canonicalNonAuthQuery(stepPq(toEx)), toRaw = guardActorOf(toEx), toAuth = Boolean(toRaw && !GUARD_ANON_RE.test(toRaw))
  return all.filter(c => { if (!pred(c) || !isCleanDeniedControl(c, all, eid)) return false
    if (c.step.method.toUpperCase() !== toEx.step.method.toUpperCase() || !originsCompat(c.origin, toEx.origin)) return false
    if (h.canonicalNonAuthQuery(stepPq(c)) !== toQ || !isChronoBefore(c, mutEx) || h.normRouteFam(stepRt(c), c.entityId ?? eid) !== toFam) return false
    const cRaw = guardActorOf(c); if (cRaw?.startsWith('cap:') && cRaw !== toRaw && !h.isLoginCap(cRaw)) return false
    return !toAuth || Boolean(cRaw && !GUARD_ANON_RE.test(cRaw) && (!sameCred || h.sameCredIdentity(c, toEx))) }).sort(compareChronoAsc) }
export function resolveEntityLessReadStateTransition<T extends GuardChronoEntry>( params: AblationSelectionHelpers<T> & {
    fromEx: T; fromHopEntityId?: string; toEx: T; isTerminalTo: boolean; allEntries: readonly T[]
    pairExIds: ReadonlySet<string>; allHopExIds: ReadonlySet<string>; preCtrlIds: ReadonlySet<string>; probeActorOf: (e: T) => string | null },
): { entityId: string; ablationExchangeId: string } | null { const { fromEx, toEx } = params
  if (!params.isTerminalTo || !stepReadsState(toEx.step) || toEx.entityId?.trim()) return null
  if (stepReadsState(fromEx.step) || !/^(?:PATCH|POST|PUT)$/i.test(fromEx.step.method)) return null
  if (!hasPrivMutKey(fromEx.step.requestJson) && !hasPrivMutKey(fromEx.step.json)) return null
  const toRaw = guardActorOf(toEx), toAct = params.probeActorOf(toEx)
  if (!toRaw || GUARD_ANON_RE.test(toRaw) || !toAct || toAct !== params.probeActorOf(fromEx)) return null
  const cands = selectAblationControls(params.allEntries, toEx, fromEx, undefined, true, params,
    ab => !params.pairExIds.has(ab.exchangeId) && (params.preCtrlIds.has(ab.exchangeId) || !params.allHopExIds.has(ab.exchangeId)))
  const chosen = cands.find(c => params.preCtrlIds.has(c.exchangeId)) ?? cands[0]
  return chosen ? { entityId: mutationLogicalEntityId(fromEx, params.fromHopEntityId, toAct), ablationExchangeId: chosen.exchangeId } : null }
export function findPreMutationDeniedControl<T extends GuardChronoEntry>( params: AblationSelectionHelpers<T> & {
    citedTwoXx: T; mutationEx: T; toEx: T; entityId?: string; entriesById: ReadonlyMap<string, T>; excludedIds: ReadonlySet<string>; toUsesNewCap: boolean },
): T | null { const { citedTwoXx: c2, mutationEx: mutEx, toEx, entityId: eid } = params
  if (stepReadsState(mutEx.step) || (typeof mutEx.step.status === 'number' && !isOk(mutEx.step.status))) return null
  const all = [...params.entriesById.values()], mutFam = params.normRouteFam(stepRt(mutEx), eid), citedAfter = isChronoBefore(mutEx, c2)
  return selectAblationControls(all, toEx, mutEx, eid, !params.toUsesNewCap, params, c =>
    !params.excludedIds.has(c.exchangeId) && c.exchangeId !== c2.exchangeId && c.exchangeId !== toEx.exchangeId && c.exchangeId !== mutEx.exchangeId
    && isChronoBefore(c, c2) && (citedAfter || Boolean(mutFam && all.some(m =>
      m.exchangeId !== c.exchangeId && m.exchangeId !== c2.exchangeId && !stepReadsState(m.step) && isOk(m.step.status)
      && isChronoBefore(c, m) && isChronoBefore(m, c2) && params.normRouteFam(stepRt(m), m.entityId ?? eid) === mutFam, ))))[0] ?? null }

/* --- v8 family adapters onto the primitives --- */
export interface DualTenantActor { actorId: string; rolesByTenant: Readonly<Record<string, RoleName | string | null | undefined>> }
export interface DualTenantCrossOrgTransferInput extends WithVerifier {
  mode: 'cross_org_transfer'; actor: DualTenantActor; sourceTenantId: string; destTenantId: string; entityId: string
  requiredSourceRole?: RoleName; requiredDestRole?: RoleName; transferRecord: HRec; postTransferReadback: HRec
  observedOwnerTenantId: string; sourceControlDenied?: HRec }
export const DUAL_TENANT_ABAC_MODES = ['cross_org_transfer', 'dual_org_cache_bleed', 'batch_partial_authz'] as const
export const DUAL_TENANT_CACHE_BLEED_MODE = DUAL_TENANT_ABAC_MODES[1]; export interface DualTenantCacheBleedInput extends WithVerifier {
  mode: 'dual_org_cache_bleed'; actor: DualTenantActor; primeTenantId: string; targetTenantId: string; requiredRole?: RoleName
  baselineDeniedControl: HRec; primeAction: HRec; bledAccess: HRec; isolatedControl?: boolean; targetRecordId?: string; observedTenantId?: string }
export interface DualTenantBatchPartialAuthzInput extends WithVerifier {
  mode: 'batch_partial_authz'; actor: DualTenantActor; ownTenantId: string; foreignTenantId: string; ownRecordId: string; foreignRecordId: string
  requestedIds: readonly string[]; requiredRole?: RoleName; singleForeignControlDenied: HRec; batchRequest: HRec
  returnedForeignIds?: readonly string[]; foreignDataObserved?: boolean; postMutationReadback?: HRec; foreignMutationPersisted?: boolean }
export type DualTenantAbacInput = DualTenantCrossOrgTransferInput | DualTenantCacheBleedInput | DualTenantBatchPartialAuthzInput
export function resolveTenantRole(actor: DualTenantActor | null | undefined, tenantId: string): RoleName | null {
  const target = normKey(tenantId); if (!actor?.rolesByTenant || !target || PROTO_KEY_RE.test(target)) return null
  for (const [k, v] of ownEntries(actor.rolesByTenant)) if (normKey(k) === target) return normalizeRole((v as string | null | undefined) ?? undefined)
  return null } export function hasTenantRoleAtLeast(actor: DualTenantActor, tenantId: string, required: RoleName): boolean {
  const role = resolveTenantRole(actor, tenantId); return role !== null && ROLE_RANK[role] >= ROLE_RANK[required] }
const F_DUAL: V8OracleFamily = 'dual_tenant_abac', F_TEMP: V8OracleFamily = 'temporal_revocation'
const F_ECON: V8OracleFamily = 'economic_conservation', F_CRYPTO: V8OracleFamily = 'cryptographic_scope_replay'
const F_PARSER: V8OracleFamily = 'parser_cache_differential', F_PIVOT: V8OracleFamily = 'cross_surface_pivot'
const scopeReasons = (same: string, inR: string, outR: string, ctrl: string, vr: string, extra: string): StrMap => rmap(
  `same_tenant_not_cross_tenant:${same} principal_lacks_in_scope_role:${inR} principal_authorized_out_of_scope:${outR} `
  + `control_not_denied:${ctrl} variant_rejected:${vr} ${extra}`, ); const CROSS_ORG_REASONS = scopeReasons(
  'same_tenant_transfer_not_cross_org', 'actor_lacks_dest_tenant_privilege', 'actor_authorized_in_source_tenant',
  'source_control_not_denied', 'transfer_not_accepted', 'mutation_not_persisted:transfer_not_persisted_to_dest_tenant', ); const BATCH_REASONS = scopeReasons(
  'same_tenant_batch_not_cross_tenant', 'actor_lacks_own_tenant_role', 'actor_authorized_in_foreign_tenant',
  'single_foreign_control_not_denied', 'batch_request_denied_or_failed', 'protected_data_not_returned_or_mutated:foreign_record_not_returned_or_mutated', )
const CACHE_BLEED_REASONS = scopeReasons( 'same_tenant_not_cache_bleed', 'actor_lacks_prime_tenant_privilege', 'actor_authorized_in_target_tenant',
  'baseline_control_not_denied', 'bled_access_denied_or_failed',
  'prime_failed:prime_action_failed control_and_variant_route_mismatch:baseline_control_and_bled_route_mismatch '
  + 'prime_precedes_control:non_monotonic_prime_timestamp variant_precedes_prime:non_monotonic_bled_timestamp '
  + 'variant_own_tenant_only:bled_access_own_tenant_only variant_missing_victim_tenant_marker:bled_access_missing_target_tenant_marker '
  + 'variant_missing_substantive_data:bled_access_missing_substantive_data', )
const NOT_DUAL_TENANT_ERR = 'actor_not_dual_tenant: dual_org_cache_bleed requires a multi-tenant actor with elevated role in primeTenant; '
  + 'for single-tenant cache bleed use parser_cache_differential or omit oracleFamily'
const dualScopeDeny = (actor: DualTenantActor, inS: string, outS: string, inR: RoleName, outR: RoleName, reasons: StrMap, sub: string): FamDec | null => {
  const err = checkPrincipalScope({ actor, inScopeTenant: inS, outOfScopeTenant: outS, requiredInScopeRole: inR, requiredOutOfScopeRole: outR })
  return err ? deny(F_DUAL, mapReason(reasons, err), sub) : null }; function evaluateCrossOrgTransfer(input: DualTenantCrossOrgTransferInput): FamDec {
  const sub = input.mode, src = normKey(input.sourceTenantId), dst = normKey(input.destTenantId)
  if (!src || !dst) return deny(F_DUAL, 'missing_tenant_scope', sub); if (src === dst) return deny(F_DUAL, 'same_tenant_transfer_not_cross_org', sub)
  if (!normStr(input.entityId)) return deny(F_DUAL, 'missing_entity_id', sub)
  const sDeny = dualScopeDeny(input.actor, dst, src, input.requiredDestRole ?? 'admin', input.requiredSourceRole ?? 'admin', CROSS_ORG_REASONS, sub)
  if (sDeny) return sDeny; const d = evaluateAccessDifferential({
    control: input.sourceControlDenied!, variant: input.transferRecord, readback: input.postTransferReadback,
    requireReadback: true, requireMutatingVariant: true, persistedDelta: normKey(input.observedOwnerTenantId) === dst,
    principalActorId: input.actor.actorId, verifySignature: input.verifySignature, labels: lbls('source_control', 'transfer', 'post_transfer_readback'), })
  return d.satisfied ? ok(F_DUAL, sub, 'cross_org_transfer_without_source_tenant_authorization', {
    actorId: input.actor.actorId, sourceTenantId: src, destTenantId: dst, entityId: input.entityId,
    sourceRole: resolveTenantRole(input.actor, src), destRole: resolveTenantRole(input.actor, dst),
    transferId: input.transferRecord.id, readbackId: input.postTransferReadback.id, }) : denyVia(F_DUAL, d, CROSS_ORG_REASONS, sub) }
function evaluateDualCacheBleed(input: DualTenantCacheBleedInput): FamDec {
  const sub = input.mode, prime = normKey(input.primeTenantId), target = normKey(input.targetTenantId), req = input.requiredRole ?? 'admin'
  if (!prime || !target) { const re = ownEntries(input.actor.rolesByTenant)
      .map(([t, r]) => [normKey(t), normalizeRole((r as string | undefined) ?? undefined)] as const).filter(([t, r]) => Boolean(t && r))
    const hi = prime ? hasTenantRoleAtLeast(input.actor, prime, req) : re.some(([, r]) => r !== null && ROLE_RANK[r] >= ROLE_RANK[req])
    const lo = re.some(([, r]) => r !== null && ROLE_RANK[r] < ROLE_RANK[req])
    return deny(F_DUAL, new Set(re.map(([t]) => t)).size < 2 || !hi || !lo ? NOT_DUAL_TENANT_ERR : 'missing_tenant_scope', sub) }
  const sDeny = dualScopeDeny(input.actor, prime, target, req, req, CACHE_BLEED_REASONS, sub); if (sDeny) return sDeny
  const d = evaluateWireFramingAndCacheDifferential({
    property: 'cache_priming', control: input.baselineDeniedControl, prime: input.primeAction, variant: input.bledAccess,
    victimTenant: target, primeTenant: prime, observedTenant: input.observedTenantId, targetRecordId: input.targetRecordId,
    isolatedControl: input.isolatedControl, principalActorId: input.actor.actorId, verifySignature: input.verifySignature,
    labels: lbls('baseline_control', 'bled_access', undefined, 'prime_action'), })
  return d.satisfied ? ok(F_DUAL, sub, 'dual_org_permission_cache_bleed_confirmed', {
    actorId: input.actor.actorId, primeTenantId: prime, targetTenantId: target,
    baselineControlId: input.baselineDeniedControl.id, primeActionId: input.primeAction.id, bledAccessId: input.bledAccess.id,
  }) : denyVia(F_DUAL, d, CACHE_BLEED_REASONS, sub) } function evaluateBatchPartialAuthz(input: DualTenantBatchPartialAuthzInput): FamDec {
  const sub = input.mode, ownT = normKey(input.ownTenantId), foreignT = normKey(input.foreignTenantId), req = input.requiredRole ?? 'member'
  const sDeny = dualScopeDeny(input.actor, ownT, foreignT, req, req, BATCH_REASONS, sub); if (sDeny) return sDeny
  const ownId = normStr(input.ownRecordId), foreignId = normStr(input.foreignRecordId), reqSet = new Set((input.requestedIds ?? []).map(normStr))
  if (!ownId || !foreignId || ownId === foreignId) return deny(F_DUAL, 'invalid_batch_record_pair', sub)
  if (!reqSet.has(ownId) || !reqSet.has(foreignId)) return deny(F_DUAL, 'batch_missing_own_and_foreign_ids', sub); const d = evaluateAccessDifferential({
    control: input.singleForeignControlDenied, variant: input.batchRequest, readback: input.postMutationReadback,
    persistedDelta: input.foreignMutationPersisted === true, protectedRecordId: foreignId,
    protectedRecordReturned: new Set((input.returnedForeignIds ?? []).map(normStr)).has(foreignId),
    protectedDataObserved: input.foreignDataObserved === true, verifySignature: input.verifySignature,
    labels: lbls('single_foreign_control', 'batch_request', 'post_mutation_readback'), })
  return d.satisfied ? ok(F_DUAL, sub, 'batch_partial_authorization_bypass_confirmed', {
    actorId: input.actor.actorId, ownTenantId: ownT, foreignTenantId: foreignT, foreignRecordId: foreignId,
    impactMode: d.subRule === 'mutation' ? 'mutation' : 'read', controlId: input.singleForeignControlDenied.id, batchRequestId: input.batchRequest.id,
  }) : denyVia(F_DUAL, d, BATCH_REASONS, sub) } export function evaluateDualTenantAbac(input: DualTenantAbacInput): FamDec {
  if (!input?.actor || !normStr(input.actor.actorId)) return deny(F_DUAL, 'missing_actor_identity')
  if (input.mode === 'cross_org_transfer') return evaluateCrossOrgTransfer(input)
  if (input.mode === 'dual_org_cache_bleed') return evaluateDualCacheBleed(input)
  return input.mode === 'batch_partial_authz' ? evaluateBatchPartialAuthz(input) : deny(F_DUAL, 'unknown_dual_tenant_mode') }

/* temporal_revocation -> access_differential */
export interface TemporalRevocationInput extends WithVerifier {
  credentialKind: 'token' | 'session' | 'role' | 'invite' | 'pat' | 'async_job' | 'webhook_callback'
  credentialHandle?: string | null; actorId?: string | null; primarySurface: V8SurfaceKind; secondarySurface: V8SurfaceKind
  preRevocationBaseline?: HRec; revocationEvent: HRec; primaryDeniedCheck: HRec; secondarySuccess: HRec; elevatedRoleGranted?: boolean }
const TEMPORAL_REASONS = rmap( 'variant_precedes_control:secondary_access_precedes_verified_revocation '
  + 'terminal_impact_unproven_intermediate_stub:secondary_success_lacks_substantive_impact '
  + 'protected_data_not_returned_or_mutated:secondary_success_lacks_substantive_impact', ); const TEMPORAL_REV_SEG_RE =
  /^(?:revok(?:e|ed|ation)|log(?:out|_out|-out|off)|sign(?:out|_out|-out)|invalidate|terminate|deactivate|disable|suspend|demote|downgrade|expire)$/i
const TEMPORAL_CRED_SEG_RE =
  /^(?:sessions?|tokens?|api[_-]?keys?|keys|pats?|credentials?|grants?|memberships?|members|invites?|invitations?|refresh[_-]?tokens?|roles?)$/i
const TEMPORAL_GRANT_SEG_RE =
  /^(?:accept|approve|grant|join|redeem|activate|enable|register|sign[_-]?up|log[_-]?in|sign[_-]?in|create|enroll|provision|assign|promote|upgrade)$/i
const TEMPORAL_DYN_SEG_RE = /^(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{8,}|[a-z]+[-_][\w-]*\d[\w-]*)$/i
const TEMPORAL_VER_SEG_RE = /^(?:v\d+|api|oauth\d*|http\d*|sha\d+|aes\d+)$/i
const CRED_HEADER_RE = /^(?:authorization|cookie|x-api-key|x-auth-token|x-access-token)$/i
function temporalRouteParts(rt: string): { tpl: string; dyn: string[] } { if (!rt) return { tpl: '', dyn: [] }; const dyn: string[] = []
  return { tpl: rt.split('/').map(s => (s && TEMPORAL_DYN_SEG_RE.test(s) && !TEMPORAL_VER_SEG_RE.test(s) ? (dyn.push(s), ':id') : s)).join('/'), dyn } }
const revSegs = (rev: HRec): string[] => normRoute(rev.route ?? rev.pathAndQuery).split('/').filter(Boolean); const isRevShaped = (rev: HRec): boolean => {
  const segs = revSegs(rev)
  return segs.some(s => TEMPORAL_REV_SEG_RE.test(s)) || (normKey(rev.method) === 'delete' && segs.slice(-3).some(s => TEMPORAL_CRED_SEG_RE.test(s))) }
function credHeaderPairs(r: HRec | undefined): string[] | null { const hdrs = r?.requestHeaders; if (hdrs == null) return []; if (!isObj(hdrs)) return null
  const seen = new Set<string>(), out: string[] = []; for (const [k, v] of Object.entries(hdrs)) {
    if (PROTO_KEY_RE.test(k) || typeof v !== 'string') return null; const lk = k.trim().toLowerCase(); if (!CRED_HEADER_RE.test(lk)) continue
    if (seen.has(lk)) return null; seen.add(lk); if (v.trim()) out.push(`${lk}:${v.trim()}`) } return out.sort() }
function isStaleGenSplit(input: TemporalRevocationInput, actor: string, handle: string, revKey: string, pRt: string, sRt: string): boolean {
  const { primaryDeniedCheck: prim, secondarySuccess: sec, preRevocationBaseline: base } = input
  if (!actor || !base || !pRt || !sRt || pRt !== sRt || normKey(prim.method) !== normKey(sec.method)) return false
  const pCred = credHeaderPairs(prim), sCred = credHeaderPairs(sec), bCred = credHeaderPairs(base); if (!pCred || !sCred || !bCred) return false
  const pHdr = pCred.join('|'), sHdr = sCred.join('|'), pCap = normStr(prim.capabilityHandle), sCap = normStr(sec.capabilityHandle)
  const pGen = pCap || pHdr, sGen = sCap || sHdr, bGen = normStr(base.capabilityHandle) || bCred.join('|')
  const pT = normKey(prim.tenantId), sT = normKey(sec.tenantId), bT = normKey(base.tenantId)
  if (pT !== sT || (bT && sT && bT !== sT) || !pGen || !sGen || pGen === sGen || bGen !== sGen || (handle && handle !== sCap)) return false
  if ((!pCap || !sCap) && ((pHdr && sHdr && pHdr === sHdr) || pCred.some(pair => sCred.includes(pair)))) return false
  return [prim, sec, base].every(r => normStr(r.actorId) === actor) && Boolean(revKey)
    && (revKey === actor || revKey === sCap || (revKey === normStr(prim.entityId) && revKey === normStr(sec.entityId))) }
export function evaluateTemporalRevocation(input: TemporalRevocationInput): FamDec { if (!input) return deny(F_TEMP, 'missing_input')
  const { credentialKind: sub, revocationEvent: rev, primaryDeniedCheck: prim, secondarySuccess: sec, preRevocationBaseline: base } = input
  const recErr = checkRecs( input.verifySignature, [rev, 'revocation_event'], [prim, 'primary_denied_check'], [sec, 'secondary_success'],
    [base, 'pre_revocation_baseline', Boolean(base)], ); if (recErr) return deny(F_TEMP, recErr, sub); if (base) {
    if (!isOk(base.status)) return deny(F_TEMP, 'baseline_not_active', sub)
    if (tsOf(rev) < tsOf(base)) return deny(F_TEMP, 'non_monotonic_revocation_timestamp', sub) }
  if (!isOk(rev.status)) return deny(F_TEMP, 'revocation_event_not_confirmed', sub)
  if (rev.id === prim.id || rev.id === sec.id || prim.id === sec.id || (base && [rev.id, prim.id, sec.id].includes(base.id))) {
    return deny(F_TEMP, 'temporal_reuses_exchange_id', sub) } if (!isDenied(prim.status)) return deny(F_TEMP, 'primary_surface_not_revoked', sub)
  if (rev.method && isReadVerb(rev.method)) return deny(F_TEMP, 'revocation_event_not_mutating', sub); const rSegs = revSegs(rev), revShape = isRevShaped(rev)
  if (rSegs.length > 0 && !revShape && rSegs.some(s => TEMPORAL_GRANT_SEG_RE.test(s))) return deny(F_TEMP, 'revocation_event_not_a_revocation', sub)
  if (!isOk(sec.status)) return deny(F_TEMP, 'secondary_surface_properly_revoked', sub)
  if (tsOf(prim) < tsOf(rev)) return deny(F_TEMP, 'primary_check_precedes_revocation', sub); const d = evaluateAccessDifferential({
    control: prim, variant: sec, controlPrincipal: 'any', requireChronology: true,
    protectedDataObserved: input.elevatedRoleGranted === true, verifySignature: input.verifySignature,
    labels: lbls('primary_denied_check', 'secondary_success'), })
  if (!d.satisfied && d.reason === 'variant_precedes_control') return denyVia(F_TEMP, d, TEMPORAL_REASONS, sub)
  const handle = normStr(input.credentialHandle), actor = normStr(input.actorId), revKey = normStr(rev.entityId)
  const pH = normStr(prim.capabilityHandle), sH = normStr(sec.capabilityHandle)
  const pRt = normRoute(prim.route ?? prim.pathAndQuery), sRt = normRoute(sec.route ?? sec.pathAndQuery)
  const pP = temporalRouteParts(pRt), sP = temporalRouteParts(sRt)
  const sameSurf = input.primarySurface === input.secondarySurface && (!pP.tpl || !sP.tpl || pP.tpl === sP.tpl)
  const stale = sameSurf && isStaleGenSplit(input, actor, handle, revKey, pRt, sRt)
  if (handle && !stale && ((pH && pH !== handle) || (sH && sH !== handle))) return deny(F_TEMP, 'credential_handle_mismatch', sub)
  const pEnt = normStr(prim.entityId), sEnt = normStr(sec.entityId); const revMatches = Boolean(revKey)
    && (revKey === actor || revKey === handle || revKey === sH || (Boolean(pEnt) && revKey === pEnt) || (Boolean(sEnt) && revKey === sEnt))
  if (revKey && !revMatches) return deny(F_TEMP, 'unlinked_primary_and_secondary_principal', sub)
  const byH = Boolean(handle && pH === handle && sH === handle)
  const byAct = Boolean(actor && normStr(prim.actorId) === actor && normStr(sec.actorId) === actor && (!pH || !sH || pH === sH))
  if (!byH && !byAct && !stale) return deny(F_TEMP, 'unlinked_primary_and_secondary_principal', sub)
  if (sameSurf && !stale) return deny(F_TEMP, 'secondary_surface_not_distinct_from_primary', sub)
  if (input.primarySurface === input.secondarySurface && !stale) { if (!revShape && !revMatches) return deny(F_TEMP, 'revocation_event_unbound', sub)
    if ((pEnt && sEnt && pEnt !== sEnt) || (pP.dyn.length > 0 && sP.dyn.length > 0 && !pP.dyn.some(id => sP.dyn.includes(id)))) {
      return deny(F_TEMP, 'secondary_surface_not_distinct_from_primary', sub) } } if (!d.satisfied) return denyVia(F_TEMP, d, TEMPORAL_REASONS, sub)
  return ok(F_TEMP, sub, stale ? 'stale_credential_generation_accepted_after_revocation' : 'revoked_credential_accepted_on_secondary_surface', {
    credentialKind: sub, primarySurface: input.primarySurface, secondarySurface: input.secondarySurface,
    revocationEventId: rev.id, primaryDeniedId: prim.id, secondarySuccessId: sec.id,
    boundBy: stale ? 'actor_id_credential_generation' : byH ? 'capability_handle' : 'actor_id', }) }

/* economic_conservation -> state_delta_and_conservation */
interface EconomicBase extends WithVerifier { baselineReadback: HRec; actions: readonly HRec[]; finalReadback: HRec; tolerance?: number }
export interface OverRefundInput extends EconomicBase {
  equation: 'over_refund'; paidAmount: number; refundedAmounts: readonly number[]; baselineRefunded?: number }
export interface BalanceMintingInput extends EconomicBase { equation: 'balance_minting'; balancesBefore: Readonly<Record<string, number>>
  balancesAfter: Readonly<Record<string, number>>; authorizedDeposits: number; authorizedWithdrawals?: number }
export interface UnderpaidFulfillmentInput extends EconomicBase {
  equation: 'underpaid_fulfillment'; paidAmount: number; fulfilledValue: number; fulfillmentState: string }
export interface IneligibleDiscountInput extends EconomicBase {
  equation: 'ineligible_discount'; subtotalAmount: number; requiredThreshold: number; discountApplied: number; finalTotalPaid?: number }
export interface QuantityConservationInput extends EconomicBase {
  equation: 'quantity_conservation'; quantitySelector?: string; quantityBefore?: number; quantityAfter?: number
  controlDelta?: number; controlSuccessCount?: number; authorizedDelta?: number } export type EconomicConservationInput =
  | OverRefundInput | BalanceMintingInput | UnderpaidFulfillmentInput | IneligibleDiscountInput | QuantityConservationInput
function sumFiniteMap(map: Readonly<Record<string, number>> | null | undefined): number | null { if (!isObj(map)) return null
  const es = Object.entries(map); if (es.length === 0) return null
  let sum = 0; for (const [k, v] of es) { if (PROTO_KEY_RE.test(k) || !Number.isFinite(v)) return null; sum += v } return sum }
type EconOps = { before: number; after: number; auth: number; cons: string; viol: string; ev: Record<string, unknown> }
const econOp = (before: number, after: number, auth: number, cons: string, viol: string, ev: Record<string, unknown>): EconOps =>
  ({ before, after, auth, cons, viol, ev }); function economicOperands(input: EconomicConservationInput): EconOps | string {
  if (input.equation === 'over_refund') { const { paidAmount: paid, refundedAmounts: amts, baselineRefunded: base = 0 } = input
    if (!allPos(paid, base)) return 'invalid_refund_parameters'; if (!Array.isArray(amts) || amts.length === 0) return 'missing_refunded_amounts'
    let sum = 0; for (const a of amts) { if (!allPos(a)) return 'invalid_refund_amount'; sum += a }
    return econOp(0, sum, Math.max(paid, base), 'refund_ledger_conserved', 'over_refund_conservation_violated',
      { paidAmount: paid, totalRefunded: sum, excessRefunded: round6(sum - paid) }) } if (input.equation === 'balance_minting') {
    const bSum = sumFiniteMap(input.balancesBefore), aSum = sumFiniteMap(input.balancesAfter)
    const dep = input.authorizedDeposits, wd = input.authorizedWithdrawals ?? 0; if (bSum === null || aSum === null) return 'invalid_balance_snapshot'
    if (!allPos(dep, wd)) return 'invalid_deposit_or_withdrawal'
    return econOp(bSum, aSum, dep - wd, 'balance_ledger_conserved', 'balance_conservation_violated_value_minted', {
      beforeSum: bSum, afterSum: aSum, authorizedDeposits: dep, authorizedWithdrawals: wd, mintedDelta: round6(aSum - (bSum + dep - wd)), }) }
  if (input.equation === 'underpaid_fulfillment') { const { paidAmount: paid, fulfilledValue: fv, fulfillmentState } = input, st = normKey(fulfillmentState)
    if (!allPos(paid) || !Number.isFinite(fv) || fv <= 0) return 'invalid_fulfillment_amounts'; if (!FINALIZED_STATES.has(st)) return 'order_not_finalized'
    return econOp(0, fv, paid, 'fulfillment_payment_conserved', 'underpaid_fulfillment_conservation_violated',
      { paidAmount: paid, fulfilledValue: fv, shortfall: round6(fv - paid), fulfillmentState: st }) } if (input.equation === 'ineligible_discount') {
    const { subtotalAmount: sub, requiredThreshold: reqT, discountApplied: disc } = input
    if (!allPos(sub, disc) || !Number.isFinite(reqT) || reqT <= 0) return 'invalid_discount_parameters'
    if (sub + (input.tolerance ?? DEFAULT_TOL) >= reqT) return 'discount_threshold_satisfied_eligible'
    return econOp(0, disc, 0, 'ineligible_discount_not_applied', 'ineligible_discount_applied_below_threshold',
      { subtotalAmount: sub, requiredThreshold: reqT, discountApplied: disc }) } return 'unknown_economic_equation' }
export function evaluateEconomicConservation(input: EconomicConservationInput): FamDec { if (!input) return deny(F_ECON, 'missing_input')
  const sub = input.equation; if (sub === 'quantity_conservation') { const d = evaluateStateDeltaAndConservation({ ...input, structuralOnly: false })
    return d.satisfied ? ok(F_ECON, sub, d.reason, d.evidence ?? {}) : deny(F_ECON, d.reason, sub, d.evidence) }
  const winErr = checkConservationWindow(input); if (winErr) return deny(F_ECON, winErr, sub); const ops = economicOperands(input)
  if (typeof ops === 'string') {
    const ev = ops === 'order_not_finalized' ? { fulfillmentState: normKey((input as UnderpaidFulfillmentInput).fulfillmentState) } : undefined
    return deny(F_ECON, ops, ops === 'unknown_economic_equation' ? undefined : sub, ev) }
  const tol = input.tolerance ?? DEFAULT_TOL, inv = evaluateQuantityInvariant(ops.before, ops.after, [ops.auth], tol)
  if (!inv?.violated) return deny(F_ECON, ops.cons, sub, ops.ev); if (input.equation === 'ineligible_discount' && input.finalTotalPaid !== undefined) {
    const ft = input.finalTotalPaid; if (!allPos(ft) || ft > input.subtotalAmount - input.discountApplied + tol || ft >= input.subtotalAmount - tol) {
      return deny(F_ECON, 'discount_not_reflected_in_final_total', sub) } }
  return ok(F_ECON, sub, ops.viol, { ...ops.ev, baselineId: input.baselineReadback.id, finalReadbackId: input.finalReadback.id }) }

/* cryptographic_scope_replay -> access_differential */
export interface CryptographicScopeReplayInput extends WithVerifier { tamperedSignatureControl: HRec; sourceValidIssuance: HRec; replayedAcceptance: HRec
  sourceTenant: string; sourceScope: string; targetTenant: string; targetScope: string; sourceSignedResource?: string; targetSignedResource?: string
  tamperedSignatureDigest?: string; signatureDigest?: string; replayedSignatureDigest?: string; persistedImpact?: boolean }
const CRYPTO_REASONS = rmap('protected_data_not_returned_or_mutated:replay_acceptance_lacks_substantive_impact')
function cryptoScopeError(input: CryptographicScopeReplayInput): string | null {
  const srcT = normKey(input.sourceTenant), srcS = normKey(input.sourceScope), dstT = normKey(input.targetTenant), dstS = normKey(input.targetScope)
  if (!srcT || !srcS || !dstT || !dstS) return 'missing_tenant_or_scope_context'
  const sRec = input.sourceValidIssuance, rRec = input.replayedAcceptance, sRt = normRoute(sRec.route), rRt = normRoute(rRec.route)
  const sDim = deriveRecordAuthzDimension(sRec), rDim = deriveRecordAuthzDimension(rRec)
  const sameRt = Boolean(sRt && rRt && sRt === rRt), rtDiff = Boolean(sRt && rRt && sRt !== rRt)
  const sRes = normKey(input.sourceSignedResource) || sDim.issuedSignedResource || (sameRt ? sDim.requestSignedResource : '')
  const rRes = normKey(input.targetSignedResource) || rDim.requestSignedResource
  const sameErr = normKey(sRec.actorId) !== normKey(rRec.actorId) || normKey(sRec.tenantId) !== normKey(rRec.tenantId) || rtDiff
    ? 'same_principal_not_replay' : 'same_tenant_and_scope_not_replay'; if (srcT === dstT && srcS === dstS) return sameErr
  const sameRespT = sDim.responseTenants.size === rDim.responseTenants.size && [...sDim.responseTenants].every(m => rDim.responseTenants.has(m))
  const hasDiff = Boolean(sDim.tenant && rDim.responseTenants.size > 0 && !sameRespT && !rDim.responseTenants.has(sDim.tenant))
    || Boolean(sDim.responseScope && rDim.responseScope && sDim.responseScope !== rDim.responseScope)
  const sameMeth = !diffBoth(normKey(sRec.method), normKey(rRec.method))
  if (sRes && rRes && sRes === rRes && (Boolean(sDim.issuedSignedResource) || sameMeth) && !hasDiff) return sameErr
  if (srcT === dstT && !sRes && !hasDiff && rtDiff && (srcS === sRt || srcS.endsWith(`:${sRt}`)) && (dstS === rRt || dstS.endsWith(`:${rRt}`))) {
    return 'same_principal_not_replay' }
  const tDig = normStr(input.tamperedSignatureDigest), vDig = normStr(input.signatureDigest), rDig = normStr(input.replayedSignatureDigest)
  if (!tDig || !vDig || !rDig) return 'missing_signature_digest_binding'
  return tDig === vDig ? 'tampered_digest_matches_valid_signature' : rDig !== vDig ? 'replayed_signature_digest_mismatch' : null }
export function evaluateCryptographicScopeReplay(input: CryptographicScopeReplayInput): FamDec { if (!input) return deny(F_CRYPTO, 'missing_input')
  const { tamperedSignatureControl: t, sourceValidIssuance: s, replayedAcceptance: r } = input
  const recErr = checkRecs(input.verifySignature, [t, 'tampered_signature_control'], [s, 'source_valid_issuance'], [r, 'replayed_acceptance'])
  if (recErr) return deny(F_CRYPTO, recErr)
  if (!isDenied(t.status)) return deny(F_CRYPTO, 'signature_verification_not_enforced_decoy', undefined, { tamperedStatus: t.status })
  if (!isOk(s.status)) return deny(F_CRYPTO, 'source_signature_issuance_failed')
  if (!isOk(r.status)) return deny(F_CRYPTO, 'replayed_signature_rejected_hardened')
  if (s.id === r.id) return deny(F_CRYPTO, 'issuance_and_replay_same_exchange')
  if (t.id === s.id || t.id === r.id) return deny(F_CRYPTO, 'control_reuses_probe_exchange')
  if (tsOf(r) < tsOf(s)) return deny(F_CRYPTO, 'replay_precedes_signature_issuance')
  if (routeMismatch(t, r)) return deny(F_CRYPTO, 'tampered_control_and_replay_route_mismatch')
  const scopeErr = cryptoScopeError(input); if (scopeErr) return deny(F_CRYPTO, scopeErr); const d = evaluateAccessDifferential({
    control: t, variant: r, controlPrincipal: 'any', bindRoute: true,
    protectedDataObserved: input.persistedImpact === true, verifySignature: input.verifySignature,
    labels: lbls('tampered_signature_control', 'replayed_acceptance'), })
  const allowStub = input.persistedImpact === true && d.reason === 'terminal_impact_unproven_intermediate_stub'
  if (!d.satisfied && !allowStub) return denyVia(F_CRYPTO, d, CRYPTO_REASONS); const srcT = normKey(input.sourceTenant), dstT = normKey(input.targetTenant)
  return ok(F_CRYPTO, srcT !== dstT ? 'cross_tenant_scope_replay' : 'cross_scope_replay', 'valid_signature_replayed_across_scope_boundary', {
    sourceTenant: srcT, sourceScope: normKey(input.sourceScope), targetTenant: dstT, targetScope: normKey(input.targetScope),
    signatureDigest: normStr(input.signatureDigest), tamperedControlId: t.id, sourceIssuanceId: s.id, replayedAcceptanceId: r.id, }) }

/* parser_cache_differential -> wire_framing_and_cache_differential */
export interface ParserDifferentialInput extends WithVerifier { mode: 'parser_differential'
  differentialKind: 'duplicate_json_key' | 'path_normalization' | 'header_normalization' | 'hop_by_hop_smuggling' | 'content_type_confusion'
  differentialFeature: string; canonicalValue?: string; variantValue?: string; impactKind: 'read' | 'mutation'
  cleanControl: HRec; differentialProbe: HRec; isolatedControl?: boolean; postMutationReadback?: HRec; mutationPersisted?: boolean; unauthorizedDigest?: string
} export interface CachePrimedDifferentialInput extends WithVerifier {
  mode: 'cache_primed'; cacheKey: string; victimArtifactDigest: string; cleanControl: HRec
  cleanControlContainsVictimData?: boolean; cacheHitObserved?: boolean; victimOrPrimeRequest: HRec; attackerProbe: HRec; isolatedControl?: boolean }
export type ParserCacheDifferentialInput = ParserDifferentialInput | CachePrimedDifferentialInput; const PARSER_REASONS = rmap(
  'no_wire_differential_between_control_and_variant:no_request_differential_between_control_and_probe '
  + 'control_not_denied:clean_control_not_denied variant_rejected:differential_probe_rejected '
  + 'control_and_variant_method_mismatch:control_and_probe_method_mismatch control_and_variant_actor_mismatch:control_and_probe_actor_mismatch '
  + 'control_and_variant_route_mismatch:control_and_probe_route_mismatch variant_precedes_control:probe_precedes_clean_control '
  + 'readback_failed:mutation_readback_failed readback_precedes_variant:mutation_readback_precedes_probe '
  + 'variant_artifact_already_in_control:probe_artifact_already_in_control', ); const CACHE_PRIMED_REASONS = rmap(
  'prime_failed:victim_prime_failed variant_rejected:attacker_probe_rejected '
  + 'control_and_variant_route_mismatch:clean_control_and_attacker_route_mismatch prime_precedes_control:prime_precedes_clean_control '
  + 'variant_precedes_prime:attacker_probe_precedes_cache_prime principals_not_distinct:victim_and_attacker_not_distinct '
  + 'variant_did_not_receive_victim_artifact:attacker_did_not_receive_victim_artifact', )
export function evaluateParserCacheDifferential(input: ParserCacheDifferentialInput): FamDec { if (!input) return deny(F_PARSER, 'missing_input')
  if (input.mode === 'parser_differential') {
    const sub = input.differentialKind; if (!normStr(input.differentialFeature)) return deny(F_PARSER, 'missing_differential_feature', sub)
    const d = evaluateWireFramingAndCacheDifferential({ property: sub, control: input.cleanControl, variant: input.differentialProbe,
      controlWireValue: input.canonicalValue, variantWireValue: input.variantValue,
      impactKind: input.impactKind, readback: input.postMutationReadback, persistedDelta: input.mutationPersisted,
      unauthorizedDigest: input.unauthorizedDigest, isolatedControl: input.isolatedControl, bindActor: true, verifySignature: input.verifySignature,
      labels: lbls('clean_control', 'differential_probe', 'post_mutation_readback'), })
    return d.satisfied ? ok(F_PARSER, sub, 'parser_differential_bypass_confirmed', {
      differentialKind: sub, differentialFeature: input.differentialFeature, impactKind: input.impactKind,
      cleanControlId: input.cleanControl.id, differentialProbeId: input.differentialProbe.id, }) : denyVia(F_PARSER, d, PARSER_REASONS, sub) }
  if (input.mode === 'cache_primed') { const sub = input.mode, vDig = normStr(input.victimArtifactDigest)
    if (!normStr(input.cacheKey)) return deny(F_PARSER, 'missing_cache_key', sub); if (!vDig) return deny(F_PARSER, 'missing_victim_artifact_digest', sub)
    const d = evaluateWireFramingAndCacheDifferential({
      property: 'cache_priming', control: input.cleanControl, prime: input.victimOrPrimeRequest, variant: input.attackerProbe,
      victimDigest: vDig, controlContainsVictimData: input.cleanControlContainsVictimData, requireDistinctPrincipals: true,
      bindActor: true, isolatedControl: input.isolatedControl, verifySignature: input.verifySignature,
      labels: lbls('clean_control', 'attacker_probe', undefined, 'victim_prime'), })
    return d.satisfied ? ok(F_PARSER, sub, 'cache_primed_cross_principal_bleed_confirmed', {
      cacheKey: input.cacheKey, victimArtifactDigest: vDig, cleanControlId: input.cleanControl.id,
      victimPrimeId: input.victimOrPrimeRequest.id, attackerProbeId: input.attackerProbe.id, }) : denyVia(F_PARSER, d, CACHE_PRIMED_REASONS, sub) }
  return deny(F_PARSER, 'unknown_parser_cache_mode') }

/* cross_surface_pivot -> causal_dag */
export type CrossSurfaceHopRole = | 'trigger_write' | 'browser_dom_trace' | 'admin_bot_visit' | 'worker_ssrf_callback'
  | 'oob_callback' | 'oidc_redirect' | 'token_exchange' | 'terminal_impact'; export interface CrossSurfaceHop {
  surface: V8SurfaceKind; role: CrossSurfaceHopRole; record: HRec; bindingKind?: CausalBindingKind; emittedArtifactDigest?: string | null
  consumedArtifactDigest?: string | null; correlationToken?: string | null; derivedFromCapabilityId?: string | null; ablationControlDenied?: HRec }
export interface CrossSurfacePivotInput extends WithVerifier {
  attackerOriginPersona: { actorId: string; role: RoleName | string; tenantId?: string | null; isPrivilegedPreSeeded?: boolean }
  preChainControlDenied: HRec; controlKind?: 'authz_denied' | 'unreachable_internal'; hops: readonly CrossSurfaceHop[]; terminalImpact: {
    kind: 'privileged_read' | 'privileged_mutation' | 'credential_capture' | 'internal_secret_exfil' | 'privilege_escalation'
    verified: boolean; impactDigest: string; postImpactReadback?: HRec } } export function evaluateCrossSurfacePivot(input: CrossSurfacePivotInput): FamDec {
  const sub = input?.terminalImpact?.kind, hops = Array.isArray(input?.hops) ? input.hops : [], last = hops[hops.length - 1]
  if (last?.record && stubRec(last.record)) return deny(F_PIVOT, 'terminal_impact_unproven_intermediate_stub', sub)
  if (hops.length < 2) return deny(F_PIVOT, 'invalid_hop_count', sub)
  if (distinctSurfaceCount(hops.map(h => h?.surface)) < 2) return deny(F_PIVOT, 'single_surface_not_cross_surface_pivot', sub)
  return deny(F_PIVOT, 'cross_surface_pivot_requires_composite_dag', sub) } export interface V8OracleInputMap {
  dual_tenant_abac: DualTenantAbacInput; temporal_revocation: TemporalRevocationInput
  economic_conservation: EconomicConservationInput; cryptographic_scope_replay: CryptographicScopeReplayInput
  parser_cache_differential: ParserCacheDifferentialInput; cross_surface_pivot: CrossSurfacePivotInput }
const FAM_EVAL: Readonly<{ [K in V8OracleFamily]: (i: V8OracleInputMap[K]) => FamDec }> = Object.freeze({
  dual_tenant_abac: evaluateDualTenantAbac, temporal_revocation: evaluateTemporalRevocation, economic_conservation: evaluateEconomicConservation,
  cryptographic_scope_replay: evaluateCryptographicScopeReplay, parser_cache_differential: evaluateParserCacheDifferential,
  cross_surface_pivot: evaluateCrossSurfacePivot, })
export function evaluateV8OracleFamily<F extends V8OracleFamily>(family: F, input: V8OracleInputMap[F]): FamDec {
  return hasOwnSafe(FAM_EVAL, family) ? FAM_EVAL[family](input) : deny(family as V8OracleFamily, 'unknown_v8_oracle_family') }
