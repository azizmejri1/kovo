/**
 * Universal Precision Primitive 1 (R4-H-6): `CapabilityMint ≠ ProtectedEffect` structural effect typing.
 * Pure, synchronous, fail-closed confirmation-kernel module. A 2xx response that only issues/activates a
 * capability (token, session, invite, PAT, OAuth code, grant, policy template, automation, signed URL) or only
 * acknowledges the caller's own request is NOT a protected terminal effect; disclosure of non-echoed victim or
 * sensitive data, or a durable state delta corroborated by readback, is. Classification is structural (leaf keys,
 * value provenance, envelope shape), never wrapper-name allowlists, so novel wrappers type the same way.
 * Defensive QA framing: every rule is a precision falsifier over host-observed response records.
 */

export type TerminalEffectKind = 'capability_mint_only' | 'self_scoped_ack' | 'protected_data_exfiltration' | 'protected_state_mutation'

export interface EffectClassification {
  readonly kind: TerminalEffectKind
  readonly isProtectedEffect: boolean
  readonly reason: string
  readonly signals: {
    readonly mintSurfaceCount: number
    readonly protectedPayloadCount: number
    readonly hasCorroboratedStateDelta: boolean
    readonly wrappedMintUnwrapped: boolean
    /** Strict allowlisted grant-metadata shape (`isCapabilityOrGrantMintResponse`): the conservative, context-free subset of `capability_mint_only`. */
    readonly allowlistedGrantShape: boolean
  }
}

export interface EffectClassificationInput {
  readonly json?: unknown
  readonly body?: string | null
  readonly status?: number | null
  readonly method?: string | null
  readonly route?: string | null
  readonly requestBody?: unknown
  readonly callerActorId?: string | null
  readonly callerEmail?: string | null
  readonly callerTenantId?: string | null
  readonly hasCorroboratedStateDelta?: boolean
  readonly hasVerifiedSessionGrantWithDeniedControl?: boolean
  readonly mintRecords?: Iterable<MintRecordLike | undefined>
}

export type MintRecordLike = { json?: unknown; body?: string | null; status?: number | null; method?: string | null; route?: string | null; pathAndQuery?: string | null }

/* ─────────────────────────── Shared structural helpers ─────────────────────────── */

export const SENSITIVE_DATA_KEY_RE = /secret|passw|private|credential|api_?key|ssn|card|iban|balance|amount|salary|price|credit|debit|ledger|cents|vault|payout|settlement/i
export const SESSION_TOK_RE = /^(?:token|access_?token|session_?token|id_?token|jwt|bearer_?token|auth_?token)$/i
const STATE_PRESERVE_KEY_RE = /^(?:role|roles|permission|permissions|scope|scopes|tenant|tenant_id|org|org_id|organization_id|workspace_id|user_id|account_id|wallet_id|owner|owner_id|balance|balance_cents|amount|amount_cents|credits|funds|status|state|verified|active|revoked|admin|is_admin|email|plan|tier|entitlements|members|entries|records|items|payouts|orders|secrets)$/
const VOLATILE_STATE_KEY_RE = /(?:^|_)(?:ts|timestamp|time|date|now|seen|login|accessed|synced|checked|refreshed|issued|expires|expiry|exp|iat|nbf|ttl|age|uptime|latency|duration)(?:$|_)|(?:_at|_ms|_sec|_ts)$|^(?:jti|nonce|etag|e_tag|version|ver|rev|revision|build|sid|csrf|csrf_token|xsrf_token)$|(?:^|_)(?:request|req|trace|span|correlation|session|csrf|xsrf|nonce)_id$/
/** Volatile (timestamp/nonce/version/trace) state key — excluded from readback state fingerprints and mint leaf pairs. */
export const isVolatileStateKey = (raw: string): boolean => { const n = snakeKey(raw); return Boolean(n) && !STATE_PRESERVE_KEY_RE.test(n) && VOLATILE_STATE_KEY_RE.test(n) }

const normStr = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim() : '')
const normRoute = (r: string | null | undefined): string => (normStr(r).split('?')[0] ?? '').replace(/\/+$/, '').toLowerCase()
const isOk = (s: number | null | undefined): boolean => typeof s === 'number' && s >= 200 && s < 300
const isReadMethodStr = (m: string | null | undefined): boolean => /^(?:GET|HEAD|OPTIONS)$/i.test(normStr(m))
const parseJsonOrBody = (json: unknown, body?: string): unknown => { if (json !== undefined) return json; if (typeof body === 'string' && /^[\[{]/.test(body.trim())) try { return JSON.parse(body) } catch { return undefined }; return undefined }
const snakeKey = (k: string): string => k.trim().replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[\s-]+/g, '_').toLowerCase()
const isPlainObj = (v: unknown): v is Record<string, unknown> => { if (v === null || typeof v !== 'object' || Array.isArray(v)) return false; const p = Object.getPrototypeOf(v); return p === Object.prototype || p === null }
const PROTO_KEY_RE = /^(?:__proto__|constructor|prototype)$/
const isProtoKey = (k: string): boolean => PROTO_KEY_RE.test(k) || PROTO_KEY_RE.test(snakeKey(k))

/* ─────────────────── Allowlisted grant-metadata mint detector (M2/M3 contract) ─────────────────── */

const MINT_STRONG_KEY_RE = /(?:^|_)(?:templates?|grants?|polic(?:y|ies)|delegations?|capabilit(?:y|ies)|inherited|auto_release|token_id|(?:grant|cap(?:ability)?|delegation|policy|template|token)_handles?)(?:_|$)/, MINT_PROSE_KEY_RE = /^(?:name|label)$/, MINT_GRANT_ATTR_RE = /^(?:scopes?|permissions?|expires|expiry|exp|ttl|expires_at)$/, MINT_WRAPPER_KEY_RE = /^(?:ok|success|status_code|http_status|count|total|total_count|page|limit|offset|has_more|cursor|next_cursor|prev_cursor)$/, MINT_ENV_META_KEY_RE = /^(?:ok|success|status|status_code|http_status|meta|pagination|total|total_count|count|page|limit|offset|has_more|cursor|next_cursor|prev_cursor|timestamp|ts|created_at|updated_at|request_id|trace_id|correlation_id)$/, AUTH_ROUTE_SEG_RE = /(?:^|\/)(?:login|logout|sessions?|oauth|auth|signin|signup|register)(?:\/|$)/
const MINT_META_KEY_RE = /^(?:id|key|ref|uid|uuid|name|label|slug|description|kind|type|status|state|status_code|http_status|handles?|roles?|scopes?|permissions?|level|tier|tenant|org|workspace|owner|principal|subject|actor|user|expires|expiry|exp|ttl|timestamp|ts|enabled|active|ok|success|items|data|meta|payload|pagination|result|results|records|entries|total|total_count|count|page|limit|offset|has_more|cursor|next_cursor|prev_cursor)$|_(?:id|ids|at|by|slug|key)$/, MINT_DOMAIN_KEY_RE = /(?:^|_)(?:users?|members?|memberships?|accounts?|customers?|clients?|profiles?|employees?|staff|patients?|persons?|people|contacts?|admins?|owners?|identit(?:y|ies)|credentials?|secrets?|payouts?|payments?|invoices?|orders?|billing|bills?|transactions?|transfers?|charges?|refunds?|subscriptions?|wallets?|cards?|banks?|records?|documents?|docs?|files?|attachments?|messages?|notes?|comments?|tickets?|audit_logs?|audits?|logs?|events?|reports?|exports?|sessions?|tenants?|orgs?|organi[sz]ations?|workspaces?|projects?|teams?|groups?|addresses|emails?|phones?|deployments?|releases?|artifacts?|environments?|clusters?|repositor(?:y|ies)|datasets?|backups?|snapshots?|buckets?|databases?|certificates?|incidents?|issues?|contracts?|products?|shipments?|inventory)(?:_|$)/, MINT_ENVELOPE_KEY_RE = /^(?:data|payload|result|results|items|records|entries)$/, isRealRecordKey = (k: string, nk: string): boolean => PROTO_KEY_RE.test(nk) || SENSITIVE_DATA_KEY_RE.test(k) || SESSION_TOK_RE.test(k.trim()) || (MINT_DOMAIN_KEY_RE.test(nk) && !MINT_ENVELOPE_KEY_RE.test(nk))
/** Bitmask: 0 = invalid (sensitive/session-token/free-form/unlisted/domain-record/overflow/non-plain), 1 = meta, 2 = bare handle, 4 = grant attr, 8 = strong mint key. A lone non-sensitive, non-domain-entity object or listing array wrapper (`{ automation: {...} }`, `{ ok, automation: {...} }`, `{ automations: [...] }`) at root, top-level array, or inside a data/listing envelope unwraps once all benign envelope-meta siblings pass; domain-entity & prototype keys never unwrap nor carry nested objects. */
function grantMintShape(node: unknown, depth: number, key = ''): number {
  if (node === null || node === undefined || typeof node === 'boolean' || typeof node === 'number') return 1
  if (typeof node === 'string') return /\s/.test(node.trim()) && !MINT_PROSE_KEY_RE.test(key) ? 0 : 1
  if (depth > 5 || typeof node !== 'object') return 0; const arr = Array.isArray(node); if (arr ? node.length > 64 : !isPlainObj(node)) return 0; let mask = 1; const es = arr ? [] : Object.entries(node as Record<string, unknown>); if (!arr && es.some(([k]) => isProtoKey(k))) return 0; if (!arr && (depth === 0 || (depth === 1 && !key) || MINT_ENVELOPE_KEY_RE.test(key))) { const wr = es.filter(([k]) => !MINT_ENV_META_KEY_RE.test(snakeKey(k))); if (wr.length === 1) { const [wk, wv] = wr[0]!, wnk = snakeKey(wk); if (wv !== null && typeof wv === 'object' && (Array.isArray(wv) || isPlainObj(wv)) && !MINT_STRONG_KEY_RE.test(wnk) && !MINT_META_KEY_RE.test(wnk) && !isRealRecordKey(wk, wnk)) { for (const [sk, sv] of es) if (sk !== wk && !grantMintShape(sv, depth + 1, snakeKey(sk))) return 0; return grantMintShape(wv, depth + 1, wnk) } } }
  for (const [k, v] of arr ? node.map(x => [key, x] as const) : es) {
    const nk = arr ? k : snakeKey(k), own = !arr && MINT_STRONG_KEY_RE.test(nk), sub = (arr || !(SENSITIVE_DATA_KEY_RE.test(k) || SESSION_TOK_RE.test(k.trim()) || !(own || MINT_META_KEY_RE.test(nk)) || (!own && v !== null && typeof v === 'object' && isRealRecordKey(k, nk)))) ? grantMintShape(v, depth + 1, nk) : 0
    if (!sub) return 0; mask |= sub | (own ? 8 : 0) | (!arr && /^handles?$/.test(nk) ? 2 : 0) | (!arr && MINT_GRANT_ATTR_RE.test(nk) ? 4 : 0)
  }
  return mask
}
/** Intermediate role/scope/grant/policy-handle mint (or its readback/listing): 2xx POST/PUT/GET/HEAD whose payload is allowlisted grant metadata only. Terminal only when a DIFFERENT exchange consumes the grant. */
export function isCapabilityOrGrantMintResponse(json: unknown, body?: string | null, status?: number | null, method?: string | null, route?: string | null): boolean {
  const val = isOk(status) && /^(?:POST|PUT|GET|HEAD)$/i.test(normStr(method)) && !AUTH_ROUTE_SEG_RE.test(normRoute(route)) ? parseJsonOrBody(json, body ?? undefined) : undefined
  const m = val && typeof val === 'object' ? grantMintShape(val, 0) : 0; return Boolean(m & 8) || (m & 6) === 6
}
const mintLeaves = (n: unknown, k: string, out: string[], d = 0, seen = new WeakSet<object>()): boolean => {
  if (n === null || n === undefined) return true
  if (d > 6 || out.length >= 256 || typeof n === 'function' || typeof n === 'symbol') return false
  if (typeof n !== 'object') { const nk = k ? snakeKey(k) : ''; if (nk && !isVolatileStateKey(k) && !MINT_WRAPPER_KEY_RE.test(nk) && !(d === 1 && nk === 'status' && /^(?:ok|success|created)$/i.test(String(n).trim()))) out.push(`${nk}=${String(n)}`); return true }
  const arr = Array.isArray(n); if (seen.has(n) || (arr ? n.length > 64 : !isPlainObj(n))) return false
  seen.add(n); let ok = true
  for (const [ck, v] of arr ? n.map(x => [k, x] as const) : Object.entries(n as Record<string, unknown>)) if ((!arr && isProtoKey(ck)) || !mintLeaves(v, ck, out, d + 1, seen)) { ok = false; break }
  seen.delete(n); return ok
}, mintLeafPairs = (r: MintRecordLike): string[] => { const out: string[] = []; return mintLeaves(parseJsonOrBody(r.json, r.body ?? undefined), '', out) ? out : [] }
const isCitedMint = (m: MintRecordLike): boolean =>
  MINT_METHOD_RE.test(normStr(m.method)) && (
    isCapabilityOrGrantMintResponse(m.json, m.body, m.status, m.method, m.route ?? m.pathAndQuery) ||
    (!AUTH_ROUTE_SEG_RE.test(normRoute(m.route ?? m.pathAndQuery)) && classifyTerminalEffect({ json: m.json, body: m.body, status: m.status, method: m.method, route: m.route ?? m.pathAndQuery }).kind === 'capability_mint_only')
  )
/** 2xx read whose every non-volatile, non-wrapper leaf re-exposes a DIFFERENT cited capability/grant mint's own record (readback or listing of the minted handle itself — no new data). */
export function isCapabilityMintReadback(rb: MintRecordLike, mints: Iterable<MintRecordLike | undefined>): boolean {
  const pairs = isOk(rb.status) && isReadMethodStr(rb.method) ? mintLeafPairs(rb) : []
  return pairs.length > 0 && [...mints].some(m => Boolean(m && m !== rb && isCitedMint(m)) && pairs.every(p => mintLeafPairs(m!).includes(p)))
}

/* ─────────────────── Structural terminal-effect classifier (Primitive 1) ─────────────────── */

const MAX_UNWRAP_DEPTH = 6
const MAX_ARRAY_ITEMS = 64
const MAX_MINT_LEAVES = 256
const MINT_METHOD_RE = /^(?:POST|PUT|PATCH)$/i
const READ_RPC_ROUTE_RE = /(?:^|\/)(?:graphql|query|search|lookup|fetch|read|dump)(?:\/|$)/
/** Bearer capability material newly issued by a mint (secret on reads, minted on writes). */
const CARRIER_KEY_RE = /(?:^|_)(?:token|jwt|pat|api_?key|apikey|access_?key|secret|secret_key|otp|passcode|passphrase|signed_url|presigned_url|magic_link|(?:invite|invitation|activation|enrollment|join|accept|redeem|claim|setup|onboarding|verification|reset|recovery)_(?:url|link)|(?:enrollment|provisioning|activation|registration|bootstrap|auth|bearer|client|service|app|integration|automation|webhook|signing|recovery|pairing|device|session|deploy|master|encryption|decryption|private|shared|hmac)_(?:key|token|secret|code|material)|(?:token|secret|key|pat|credential)_(?:value|material|plaintext|raw)|(?:raw|plain|plaintext)_(?:token|secret|key|pat))$|^(?:(?:invite|invitation|activation|enrollment|verification|redemption|authorization|auth|oauth|reset|recovery|pairing|device|access|user|login|one_time|otp|join|redeem|claim|setup|enroll)_)?code$/
/** Non-secret capability/grant anchors (grant records, policy templates, handles). */
const ANCHOR_KEY_RE = /(?:^|_)(?:templates?|grants?|polic(?:y|ies)|delegations?|capabilit(?:y|ies)|inherited|auto_release|handles?)(?:_|$)|^token_id$/
const GRANT_ATTR_KEY_RE = /^(?:scopes?|permissions?|expires|expiry|exp|ttl|expires_at|expires_in|token_type)$/
const GRANT_DESC_KEY_RE = /^(?:issuer|iss|audience|aud|sub|jti|alg|kid|provider|channel|method|grant_type|used|consumed|max_uses|uses_remaining|remaining_uses|usage_count|url|uri|href|endpoint|redirect_uri|callback_url|webhook_url|target_url|label|name)$/
const ID_KEY_RE = /^(?:id|ids|uid|uuid|ref|slug|key|schemas?)$|_(?:id|ids|uuid|ref|slug|key)$/
const ENUM_KEY_RE = /^(?:roles?|kind|type|level|tier|plan|mode|state|active|enabled|verified|redeemed|revoked|accepted|locale|timezone|resource_type|version)$|_(?:status|state|kind|type)$/
const TIME_KEY_RE = /^(?:ts|timestamp|created|updated|modified|last_modified|expires|expiry|exp|iat|nbf|ttl)$|_(?:at|ts|ms|sec|on)$/
const TIME_VAL_RE = /^\d{4}-\d{2}-\d{2}[ t]\d{2}:\d{2}/i
const ENV_META_CONTAINER_RE = /^(?:meta|pagination)$/
const ENV_META_LEAF_RE = /^(?:ok|success|status|status_code|http_status|total|total_count|count|page|limit|offset|has_more|cursor|next_cursor|prev_cursor|timestamp|ts|created_at|updated_at|request_id|trace_id|correlation_id)$/
const SUBJECT_WRAPPER_KEY_RE = /^(?:user|current_user|session_user|actor|principal|subject|identity|assignee|invitee|recipient)$/
const SUBJECT_ID_KEY_RE = /^(?:email|email_address|user_name|username|login|display_name|name|user|owner|principal|subject|actor)$/
const DOMAIN_RECORD_KEY_RE = /(?:^|_)(?:users|members?|memberships?|accounts?|customers?|clients?|profiles?|employees?|staff|patients?|persons?|people|contacts?|admins?|victims?|payouts?|payments?|invoices?|orders?|billing|bills?|transactions?|transfers?|charges?|refunds?|subscriptions?|wallets?|cards?|banks?|documents?|docs?|files?|attachments?|messages?|notes?|comments?|tickets?|audit_logs?|audits?|logs?|events?|reports?|exports?|sessions|tenants?|orgs?|organi[sz]ations?|workspaces?|projects?|teams?|groups?|addresses|deployments?|releases?|artifacts?|environments?|clusters?|repositor(?:y|ies)|datasets?|backups?|snapshots?|buckets?|databases?|certificates?|incidents?|issues?|contracts?|products?|shipments?|inventory|vaults?|secrets?)(?:_|$)/
const IDENTITY_KEY_RE = /^(?:email|email_address|phone|name|label|title|display_name|full_name|given_name|family_name|first_name|last_name|user_name|username|login|description|user|owner|principal|subject|actor)$|_by$/
const CONTENT_KEY_RE = /(?:^|_)(?:notes?|memo|messages?|content|body|text|comments?|documents?|transcript|diagnosis|dob|birth_?date|address)$/
const TENANT_KEY_RE = /^(?:tenant|tenant_id|org|org_id|organization_id|workspace_id|owner_tenant_id|merchant_id|account_tenant_id)$/
const ACK_TEXT_RE = /^(?:ok|okay|true|false|null|created|accepted|updated|success|done|noop|no content)$/i

interface ScanCtx { readonly write: boolean; readonly echoPairs: ReadonlySet<string>; readonly echoVals: ReadonlySet<string>; readonly self: ReadonlySet<string>; readonly tenant: string }
interface Scope { readonly grant: boolean; readonly subject: boolean; readonly domain: boolean; readonly envMeta: boolean }
interface Scan { anchors: number; attrs: number; prot: number; echo: number; leaves: number; subjectIdentities: number; subjectWrappers: number; wrapped: boolean; invalid: boolean }
const ROOT_SCOPE: Scope = Object.freeze({ grant: false, subject: false, domain: false, envMeta: false })

const lowerVal = (v: unknown): string => String(v).trim().toLowerCase()
/** Caller-supplied request values (object, JSON string, or form-encoded), bounded and cycle-safe; unparseable / hostile shapes contribute nothing. */
function collectEcho(node: unknown, key: string, depth: number, seen: WeakSet<object>, pairs: Set<string>, vals: Set<string>): void {
  if (node === null || node === undefined || depth > MAX_UNWRAP_DEPTH || pairs.size >= MAX_MINT_LEAVES || typeof node === 'function' || typeof node === 'symbol') return
  if (typeof node !== 'object') { const v = lowerVal(node); if (!v) return; if (key) pairs.add(`${key}=${v}`); if (typeof node === 'string' && v.length >= 6) vals.add(v); return }
  if (seen.has(node) || (Array.isArray(node) ? node.length > MAX_ARRAY_ITEMS : !isPlainObj(node))) return
  seen.add(node)
  if (!Array.isArray(node)) {
    const obj = node as Record<string, unknown>
    if (typeof obj.path === 'string' && obj.value !== undefined && obj.value !== null && typeof obj.value !== 'object' && typeof obj.value !== 'function' && typeof obj.value !== 'symbol') {
      const seg = obj.path.trim().replace(/\[[^\]]*\]/g, '').split(/[./]/).filter(Boolean).pop() ?? '', v = lowerVal(obj.value)
      if (seg && v) pairs.add(`${snakeKey(seg)}=${v}`)
    }
  }
  for (const [k, v] of Array.isArray(node) ? node.map(x => [key, x] as const) : Object.entries(node)) if (Array.isArray(node) || !isProtoKey(k)) collectEcho(v, Array.isArray(node) ? k : snakeKey(k), depth + 1, seen, pairs, vals)
  seen.delete(node)
}
function collectEchoInput(raw: unknown, pairs: Set<string>, vals: Set<string>): void {
  if (typeof raw === 'string') {
    const parsed = parseJsonOrBody(undefined, raw)
    if (parsed !== undefined) { collectEcho(parsed, '', 0, new WeakSet(), pairs, vals); return }
    if (raw.includes('=')) {
      for (const [k, v] of new URLSearchParams(raw).entries()) {
        if (pairs.size >= MAX_MINT_LEAVES) break
        if (!isProtoKey(k)) collectEcho(v, snakeKey(k), 1, new WeakSet(), pairs, vals)
      }
    }
    return
  }
  collectEcho(raw, '', 0, new WeakSet(), pairs, vals)
}
const isEchoed = (ctx: ScanCtx, nk: string, v: string): boolean => ctx.echoPairs.has(`${nk}=${v}`) || ctx.echoVals.has(v)

/** Classify one scalar leaf: mint carrier / grant attribute / neutral descriptor / protected payload. */
function scanLeaf(nk: string, raw: unknown, scope: Scope, depth: number, ctx: ScanCtx, acc: Scan): void {
  if (raw === null || raw === undefined || raw === '') return
  if (typeof raw === 'function' || typeof raw === 'symbol') { acc.invalid = true; return }
  if ((acc.leaves += 1) > MAX_MINT_LEAVES) { acc.invalid = true; return }
  const v = lowerVal(raw), isStr = typeof raw === 'string', prose = isStr && /\s/.test(v), compact = !prose && (!isStr || v.length <= 64)
  if (ctx.self.has(v) || isEchoed(ctx, nk, v)) { acc.echo += 1; return }
  if (scope.envMeta) {
    if (CARRIER_KEY_RE.test(nk) || SENSITIVE_DATA_KEY_RE.test(nk) || CONTENT_KEY_RE.test(nk) || IDENTITY_KEY_RE.test(nk)) { acc.prot += 1; return }
    if (typeof raw === 'boolean' || (TIME_KEY_RE.test(nk) && (!prose || TIME_VAL_RE.test(v)) && (!isStr || v.length <= 64)) || (compact && (ENV_META_LEAF_RE.test(nk) || ID_KEY_RE.test(nk) || ENUM_KEY_RE.test(nk)))) return
    acc.prot += 1; return
  }
  if (CARRIER_KEY_RE.test(nk)) {
    if (!ctx.write || scope.domain) { if (typeof raw !== 'boolean') acc.prot += 1; return }
    if ((isStr && (!prose || /^bearer\s+\S+$/i.test(v))) || typeof raw === 'number') { acc.anchors += 1; if (depth > 1) acc.wrapped = true } else acc.prot += 1
    return
  }
  if (SENSITIVE_DATA_KEY_RE.test(nk) || CONTENT_KEY_RE.test(nk)) { if (typeof raw !== 'boolean') acc.prot += 1; return }
  if (ANCHOR_KEY_RE.test(nk)) {
    if (!compact) { acc.prot += 1; return }
    if (ctx.write && !scope.domain) { acc.anchors += 1; if (depth > 1) acc.wrapped = true }
    return
  }
  if (GRANT_ATTR_KEY_RE.test(nk)) {
    if (!compact) { acc.prot += 1; return }
    if (ctx.write && !scope.domain) acc.attrs += 1
    return
  }
  if (TENANT_KEY_RE.test(nk)) {
    if (!compact || (!scope.grant && ctx.tenant && v !== ctx.tenant)) acc.prot += 1
    return
  }
  if (typeof raw === 'boolean') return
  if (TIME_KEY_RE.test(nk) && (!prose || TIME_VAL_RE.test(v)) && (!isStr || v.length <= 64)) return
  if (compact && (ENV_META_LEAF_RE.test(nk) || ID_KEY_RE.test(nk) || ENUM_KEY_RE.test(nk))) return
  if (SUBJECT_ID_KEY_RE.test(nk)) {
    if (ctx.write && !scope.domain && (scope.grant || scope.subject) && compact) acc.subjectIdentities += 1
    else acc.prot += 1
    return
  }
  if (IDENTITY_KEY_RE.test(nk)) { acc.prot += 1; return }
  if (GRANT_DESC_KEY_RE.test(nk) && ctx.write && scope.grant && compact) return
  acc.prot += 1
}

/** Bounded, cycle-safe structural walk; any non-domain wrapper unwraps (structure decides, not names). Hostile shapes set `invalid`. */
function scanEffect(node: unknown, key: string, depth: number, scope: Scope, seen: WeakSet<object>, ctx: ScanCtx, acc: Scan): void {
  if (acc.invalid) return
  if (typeof node === 'function' || typeof node === 'symbol') { acc.invalid = true; return }
  if (node === null || typeof node !== 'object') { scanLeaf(key, node, scope, depth, ctx, acc); return }
  if (depth > MAX_UNWRAP_DEPTH || seen.has(node)) { acc.invalid = true; return }
  if (Array.isArray(node)) {
    if (node.length > MAX_ARRAY_ITEMS) { acc.invalid = true; return }
    seen.add(node)
    for (const item of node) {
      const itemScope = item !== null && typeof item === 'object' ? { grant: false, subject: false, domain: scope.domain, envMeta: scope.envMeta } : scope
      scanEffect(item, key, depth + 1, itemScope, seen, ctx, acc)
    }
    seen.delete(node)
    return
  }
  if (!isPlainObj(node)) { acc.invalid = true; return }
  const es = Object.entries(node)
  if (es.some(([k]) => isProtoKey(k))) { acc.invalid = true; return }
  seen.add(node)
  const canMintHere = ctx.write && !scope.domain && !scope.envMeta
  const ownGrant = canMintHere && es.some(([k, v]) => {
    const nk = snakeKey(k)
    return v !== null && v !== undefined && v !== '' && typeof v !== 'object' && ((CARRIER_KEY_RE.test(nk) && (typeof v === 'string' || typeof v === 'number')) || ANCHOR_KEY_RE.test(nk))
  })
  const leafScope: Scope = { grant: (scope.grant || ownGrant) && canMintHere, subject: scope.subject, domain: scope.domain, envMeta: scope.envMeta }
  for (const [k, v] of es) {
    const nk = snakeKey(k)
    if (v === null || typeof v !== 'object') { scanEffect(v, nk, depth + 1, leafScope, seen, ctx, acc); continue }
    let childScope: Scope
    if (ENV_META_CONTAINER_RE.test(nk)) childScope = { grant: false, subject: false, domain: scope.domain, envMeta: true }
    else if (!Array.isArray(v) && canMintHere && SUBJECT_WRAPPER_KEY_RE.test(nk)) { acc.subjectWrappers += 1; childScope = { grant: false, subject: true, domain: false, envMeta: false } }
    else if (DOMAIN_RECORD_KEY_RE.test(nk)) childScope = { grant: false, subject: false, domain: true, envMeta: false }
    else if (canMintHere && ANCHOR_KEY_RE.test(nk)) { acc.anchors += 1; if (depth > 0) acc.wrapped = true; childScope = { grant: true, subject: false, domain: false, envMeta: false } }
    else childScope = { grant: Array.isArray(v) && leafScope.grant, subject: false, domain: scope.domain, envMeta: scope.envMeta }
    scanEffect(v, nk, depth + 1, childScope, seen, ctx, acc)
  }
  seen.delete(node)
}

const result = (kind: TerminalEffectKind, reason: string, mint: number, prot: number, delta: boolean, wrapped: boolean, allowlisted: boolean): EffectClassification => Object.freeze({
  kind, isProtectedEffect: kind === 'protected_data_exfiltration' || kind === 'protected_state_mutation', reason,
  signals: Object.freeze({ mintSurfaceCount: mint, protectedPayloadCount: prot, hasCorroboratedStateDelta: delta, wrappedMintUnwrapped: wrapped, allowlistedGrantShape: allowlisted }),
})

/**
 * Universal Primitive 1: structural terminal-effect type of one host-observed response. Precedence:
 * non-2xx → self_scoped_ack; corroborated durable delta → protected_state_mutation (unless the response only reads back a
 * cited mint); cited-mint readback / allowlisted grant metadata → capability_mint_only; hostile structure → fail closed as a
 * protected payload (never suppressed); non-echoed sensitive/victim data → protected_data_exfiltration; minted capability
 * material without protected payload → capability_mint_only (a verified session grant against a denied control stays
 * protected); otherwise caller-echo / descriptor-only acks → self_scoped_ack.
 */
export function classifyTerminalEffect(raw: EffectClassificationInput): EffectClassification {
  const input: EffectClassificationInput = raw ?? {}
  const delta = input.hasCorroboratedStateDelta === true, rec: MintRecordLike = { json: input.json, body: input.body, status: input.status, method: input.method, route: input.route }
  if (!isOk(input.status)) return result('self_scoped_ack', 'non_2xx_response', 0, 0, delta, false, false)
  const mints = input.mintRecords ? [...input.mintRecords] : [], readback = mints.length > 0 && isCapabilityMintReadback(rec, mints)
  if (delta && !readback) return result('protected_state_mutation', 'corroborated_state_delta', 0, 0, true, false, false)
  const val = parseJsonOrBody(input.json, input.body ?? undefined), text = normStr(input.body)
  if (val === undefined || val === null || typeof val !== 'object') {
    const scalar = val === undefined ? text : lowerVal(val)
    return !scalar || ACK_TEXT_RE.test(scalar) ? result('self_scoped_ack', 'empty_or_ack_only_body', 0, 0, delta, false, false) : result('protected_data_exfiltration', 'unstructured_body_not_provably_benign', 0, 1, delta, false, false)
  }
  if (readback) return result('capability_mint_only', 'cited_capability_mint_readback', 1, 0, delta, false, false)
  const echoPairs = new Set<string>(), echoVals = new Set<string>()
  collectEchoInput(input.requestBody, echoPairs, echoVals)
  const self = new Set([input.callerActorId, input.callerEmail, input.callerTenantId].map(v => normStr(v).toLowerCase()).filter(Boolean))
  const ctx: ScanCtx = { write: MINT_METHOD_RE.test(normStr(input.method)) && !READ_RPC_ROUTE_RE.test(normRoute(input.route)), echoPairs, echoVals, self, tenant: normStr(input.callerTenantId).toLowerCase() }
  const acc: Scan = { anchors: 0, attrs: 0, prot: 0, echo: 0, leaves: 0, subjectIdentities: 0, subjectWrappers: 0, wrapped: false, invalid: false }
  scanEffect(val, '', 0, ROOT_SCOPE, new WeakSet(), ctx, acc)
  const mint = ctx.write && acc.anchors > 0 ? acc.anchors + acc.attrs : 0
  if (acc.invalid) return result('protected_data_exfiltration', 'structure_rejected_fail_closed', mint, Math.max(acc.prot, 1), delta, false, false)
  if (isCapabilityOrGrantMintResponse(val, undefined, input.status, input.method, input.route)) return result('capability_mint_only', 'allowlisted_grant_metadata', Math.max(mint, 1), 0, delta, acc.wrapped, true)
  const effectiveProt = acc.prot + (acc.subjectIdentities > 0 && (mint === 0 || !ctx.write || acc.subjectWrappers > 1) ? acc.subjectIdentities : 0)
  if (effectiveProt > 0) return result('protected_data_exfiltration', mint > 0 ? 'mint_with_non_echoed_protected_payload' : 'non_echoed_protected_payload', mint, effectiveProt, delta, false, false)
  if (mint > 0) return input.hasVerifiedSessionGrantWithDeniedControl === true
    ? result('protected_data_exfiltration', 'verified_session_grant_with_denied_control', mint, acc.anchors, delta, acc.wrapped, false)
    : result('capability_mint_only', 'minted_capability_without_protected_payload', mint, 0, delta, acc.wrapped, false)
  return result('self_scoped_ack', ctx.write && acc.echo > 0 ? 'request_echo_or_caller_self_only' : 'no_protected_payload_or_corroborated_delta', 0, 0, delta, false, false)
}
