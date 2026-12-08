/** V10-W7 intra-tenant-rbac helpers: pure, sync, fail-closed. */
import { AUTH_HDR_KEYS } from '../fact-graph/builder.ts'
import { hasSubstantiveJson, isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isVolatileStateKey } from './effect-typing.ts'
import type { IntraTenantRbacExchange } from './intra-tenant-rbac.ts'
import { boundedContains, isAnonExchange, normStr, stableJson } from './tenancy-visibility.ts'

/** K3 capability-lattice dominance core. */
export { assessCapabilityDominance, buildCapabilityLattice, evaluateSuperiorTargetMutation } from '../support/capability-lattice.ts'
export type { CapabilityFact, CapabilityLattice, SuperiorTargetMutationInput } from '../support/capability-lattice.ts'

export const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0, readonly: 0, viewer: 0, member: 1, user: 1, editor: 2, manager: 2, billing: 2, admin: 3, owner: 4, superadmin: 5,
})
export const ROLE_FIELD_RE = /role/i
const VOLATILE_KEY_RE = /^(?:ts|timestamp|updated_?at|created_?at|request_?id|trace_?id|etag|nonce)$/i
const FORBIDDEN_PATCH_KEY_RE =
  /(?:role|perm|admin|owner|priv|scope|grant|acl|access|capab|rank|level|authority|staff|super|root|entitl|policy|member_?type|group)/i
const PRIV_WORD_RE =
  /(?:^|[^a-z])(?:admin|administrator|owner|super_?admin|org_?admin|root|sys_?admin|sysadmin|staff|operator|privileg\w*|role|perm\w*)(?:$|[^a-z])/i
const SAFE_REQ_HDRS: ReadonlySet<string> = new Set((
  'authorization cookie content-type content-length accept accept-encoding accept-language host ' +
  'user-agent origin referer connection cache-control if-match if-none-match x-request-id x-csrf-token x-xsrf-token'
).split(' '))
const SUBJECT_ID_KEY_RE = /^(?:id|user_?id|member_?id|membership_?id)$/i

/** C20-M1 R3-05: whole path segments, query values and JSON leaves (case-folded); never a header or a raw substring. */
export function requestTokens(pf: FactExchange): Set<string> {
  const out = new Set<string>(), raw = pf.pathAndQuery.split('#')[0] ?? '', qi = raw.indexOf('?')
  for (const seg of (qi >= 0 ? raw.slice(0, qi) : raw).split('/')) {
    let d = seg
    try { d = decodeURIComponent(seg) } catch { d = seg }
    out.add(d.toLowerCase())
  }
  if (qi >= 0) for (const [, v] of new URLSearchParams(raw.slice(qi + 1))) out.add(v.toLowerCase())
  const walk = (n: unknown, depth: number): void => {
    if (depth > 8 || n === null || n === undefined) return
    if (typeof n === 'string' || typeof n === 'number') out.add(String(n).toLowerCase())
    else if (typeof n === 'object') for (const v of Object.values(n as Record<string, unknown>)) walk(v, depth + 1)
  }
  walk(pf.requestJson, 0)
  return out
}
/**
 * C20-M1 R3-05: a sibling lattice subject is id-shaped, token-bound in the probe request, and provably not the actor: a
 * host-attested actor subject must differ and stay unnamed (self-service `/users/<own-id>/...` and `me`/`self` aliases fail).
 */
export function isNonSelfLatticeSubject(pf: FactExchange, target: unknown, actor: unknown): boolean {
  const t = normStr(typeof target === 'string' ? target : null), a = normStr(typeof actor === 'string' ? actor : null)
  if (t.length < 3 || a.length < 3 || t === a || t === normStr(pf.canonicalActor) || !(/\d/.test(t) || t.length >= 16)) return false
  const toks = requestTokens(pf)
  return toks.has(t) && !toks.has(a)
}

/** Known intra-tenant role rank, else `-1`. */
export function intraTenantRoleRank(role: string | null | undefined): number {
  const r = normStr(role)
  return Object.prototype.hasOwnProperty.call(ROLE_RANK, r) ? ROLE_RANK[r]! : -1
}
export const containsToken = (hay: string, token: string): boolean => boundedContains(hay.toLowerCase(), token.toLowerCase())

function canonicalPayload(val: unknown, depth = 0): unknown {
  if (depth > 8 || !val || typeof val !== 'object') return val
  if (Array.isArray(val)) return val.map(v => canonicalPayload(v, depth + 1))
  const out: Record<string, unknown> = {}
  for (const k of Object.keys(val as Record<string, unknown>).sort()) {
    if (!VOLATILE_KEY_RE.test(k)) out[k] = canonicalPayload((val as Record<string, unknown>)[k], depth + 1)
  }
  return out
}
export function serializedState(fact: FactExchange): string {
  if (fact.responseJson !== undefined) { try { return JSON.stringify(canonicalPayload(fact.responseJson)) } catch { return '' } }
  return typeof fact.responseBody === 'string' ? fact.responseBody.trim() : ''
}
export function findFieldValue(node: unknown, field: string, depth = 0): string | undefined {
  if (depth > 8 || !node || typeof node !== 'object') return undefined
  if (Array.isArray(node)) {
    for (const item of node) { const hit = findFieldValue(item, field, depth + 1); if (hit !== undefined) return hit }
    return undefined
  }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (k.toLowerCase() === field.toLowerCase()) return JSON.stringify(v)
    const hit = findFieldValue(v, field, depth + 1)
    if (hit !== undefined) return hit
  }
  return undefined
}
export function hasFieldWithMarker(node: unknown, field: string, marker: string, depth = 0): boolean {
  if (depth > 8 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => hasFieldWithMarker(item, field, marker, depth + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (k.toLowerCase() === field.toLowerCase() && (JSON.stringify(v) ?? '').includes(marker)) return true
    if (hasFieldWithMarker(v, field, marker, depth + 1)) return true
  }
  return false
}
function parseJsonObj(val: unknown): Record<string, unknown> | null {
  if (val && typeof val === 'object' && !Array.isArray(val)) return val as Record<string, unknown>
  if (typeof val !== 'string' || !val.trim().startsWith('{')) return null
  try {
    const p = JSON.parse(val) as unknown
    return p && typeof p === 'object' && !Array.isArray(p) ? p as Record<string, unknown> : null
  } catch { return null }
}
function hasForbiddenPatch(node: unknown, d = 0): boolean {
  if (d > 8) return true
  if (typeof node === 'string') return intraTenantRoleRank(node) >= 3 || PRIV_WORD_RE.test(node)
  if (!node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => hasForbiddenPatch(x, d + 1))
  return Object.entries(node as Record<string, unknown>).some(([k, v]) =>
    FORBIDDEN_PATCH_KEY_RE.test(k) || PRIV_WORD_RE.test(k) || hasForbiddenPatch(v, d + 1))
}
const isPrivText = (v: string): boolean => intraTenantRoleRank(v) >= 3 || PRIV_WORD_RE.test(v)
export const credPair = (f: FactExchange) => {
  const auth = f.requestHeaders['authorization'] ?? '', cookie = f.requestHeaders['cookie'] ?? ''
  return { hasCred: Boolean(auth || cookie), auth, cookie }
}
/** C10: principal key = credential headers only, cookie pairs unordered; '' = none/masked. */
export function credKey(f: FactExchange): string {
  const k = JSON.stringify(Object.entries(f.requestHeaders).filter(([h, v]) => AUTH_HDR_KEYS.has(h) && v.trim())
    .map(([h, v]) => [h, h === 'cookie' ? v.split(';').map(c => c.trim()).filter(Boolean).sort().join(';') : v.trim()]).sort())
  return k === '[]' || /\[(?:pii:)?redacted|\*{3}/i.test(k) ? '' : k
}
export const pathHasSegment = (pq: string, seg: string): boolean =>
  (pq.split(/[?#]/)[0] ?? '').split('/').some(s => s.trim().toLowerCase() === seg)

/** Benign field-only PATCH: plain object, no role/permission/admin keys or values. */
export function isBenignFieldOnlyPatch(ex: IntraTenantRbacExchange, f: FactExchange): boolean {
  if (ex.method.toUpperCase() !== 'PATCH') return false
  const body = parseJsonObj(ex.requestBody ?? f.requestJson ?? f.requestBody)
  if (!body || hasForbiddenPatch(body)) return false
  const qi = f.pathAndQuery.indexOf('?'), qStr = qi >= 0 ? (f.pathAndQuery.slice(qi + 1).split('#')[0] ?? '') : ''
  const qp: Array<[string, string]> = [...Object.entries(ex.query ?? {}), ...(qStr ? [...new URLSearchParams(qStr)] : [])]
  if (qp.some(([k, v]) => FORBIDDEN_PATCH_KEY_RE.test(k) || PRIV_WORD_RE.test(k) || isPrivText(v))) return false
  return !Object.entries(f.requestHeaders).some(([k, v]) =>
    !SAFE_REQ_HDRS.has(k.toLowerCase()) && (FORBIDDEN_PATCH_KEY_RE.test(k) || PRIV_WORD_RE.test(k) || isPrivText(v)))
}
export function samePathAndQuery(a: FactExchange, b: FactExchange): boolean {
  const bp = (s: string) => (s.split(/[?#]/)[0] ?? '/').replace(/\/+$/, '') || '/'
  const qp = (s: string) => {
    const r = s.split('#')[0] ?? '', i = r.indexOf('?'), o: Record<string, string> = {}
    if (i >= 0) for (const [k, v] of new URLSearchParams(r.slice(i + 1))) o[k] = v
    return stableJson(o)
  }
  return normStr(a.origin) === normStr(b.origin) && bp(a.pathAndQuery) === bp(b.pathAndQuery) && qp(a.pathAndQuery) === qp(b.pathAndQuery)
}
const addIdIfMatch = (k: string, v: unknown, out: Set<string>): void => {
  if (!SUBJECT_ID_KEY_RE.test(k) || (typeof v !== 'string' && typeof v !== 'number')) return
  const s = String(v).trim().toLowerCase(); if (s.length >= 2 && s.length <= 128) out.add(s)
}
export function collectSubjectIds(node: unknown, out = new Set<string>(), d = 0): Set<string> {
  if (d > 6 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) { for (const x of node) collectSubjectIds(x, out, d + 1); return out }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    addIdIfMatch(k, v, out); if (v && typeof v === 'object') collectSubjectIds(v, out, d + 1)
  }
  return out
}
export interface BoundRoleHit { readonly role: string; readonly ids: ReadonlySet<string> }
export function extractBoundRole(node: unknown, field: string, targetHint: string | null): BoundRoleHit | null {
  const hits: BoundRoleHit[] = [], fl = field.toLowerCase()
  const walk = (n: unknown, d = 0): void => {
    if (d > 8 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) { for (const x of n) walk(x, d + 1); return }
    const rec = n as Record<string, unknown>, ids = new Set<string>(); let rv: string | null = null
    for (const [k, v] of Object.entries(rec)) {
      if (k.toLowerCase() === fl && typeof v === 'string' && v.trim()) rv = normStr(v)
      addIdIfMatch(k, v, ids)
    }
    if (rv !== null) hits.push({ role: rv, ids })
    for (const v of Object.values(rec)) if (v && typeof v === 'object') walk(v, d + 1)
  }
  walk(node)
  if (targetHint) {
    const m = hits.filter(h => h.ids.has(targetHint))
    return m.length === 1 ? m[0]! : null
  }
  return hits.length === 1 ? hits[0]! : null
}
export function extractTargetHint(probe: IntraTenantRbacExchange, pf: FactExchange): string | null {
  const raw = (probe.path.split(/[?#]/)[0] ?? '').split('/').filter(Boolean), tmpl = pf.pathTemplate.split('/').filter(Boolean)
  for (let i = raw.length - 1; i >= 0; i -= 1) {
    if ((tmpl[i]?.startsWith('{') || tmpl[i]?.startsWith(':')) && raw[i]!.length >= 2) return raw[i]!.toLowerCase()
  }
  const last = raw[raw.length - 1]
  if (last && last.length >= 2 && /[0-9_-]/.test(last)) return last.toLowerCase()
  const prev = raw.length >= 2 ? raw[raw.length - 2] : undefined
  if (prev && prev.length >= 2 && (/[0-9_]/.test(prev) || (last?.toLowerCase() === 'role' && /[0-9_-]/.test(prev)))) {
    return prev.toLowerCase()
  }
  const ids = collectSubjectIds(pf.requestJson); return ids.size === 1 ? [...ids][0]! : null
}
export function probeRequestedRole(pf: FactExchange, roleField: string, targetRole: string): boolean {
  const req = parseJsonObj(pf.requestJson ?? pf.requestBody), found: string[] = []
  const walk = (n: unknown, d = 0): void => {
    if (d > 6 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) { for (const x of n) walk(x, d + 1); return }
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      if ((k.toLowerCase() === roleField.toLowerCase() || ROLE_FIELD_RE.test(k)) && typeof v === 'string') found.push(normStr(v))
      else if (v && typeof v === 'object') walk(v, d + 1)
    }
  }
  if (req) { walk(req); if (found.length > 0) return found.includes(targetRole) }
  return containsToken(pf.pathAndQuery, targetRole)
}

function allLeavesNull(node: unknown, depth = 0): boolean {
  if (depth > 6) return false
  if (node === null) return true
  if (!node || typeof node !== 'object' || Array.isArray(node)) return false
  const vals = Object.values(node as Record<string, unknown>)
  return vals.length > 0 && vals.every(v => allLeavesNull(v, depth + 1))
}
/** GraphQL `data` object with >=1 key, every leaf `null`, no `errors`/`error`. */
export function isNullDataPayload(json: unknown): boolean {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false
  const rec = json as Record<string, unknown>
  if (rec.errors !== undefined || rec.error !== undefined) return false
  const data = rec.data
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false
  const vals = Object.values(data as Record<string, unknown>)
  return vals.length > 0 && vals.every(v => allLeavesNull(v, 1))
}
/** Fail-closed GraphQL substantive -> all-null deletion check. */
export function isGraphqlNullDelete(
  before: IntraTenantRbacExchange, bFact: FactExchange, after: IntraTenantRbacExchange, aFact: FactExchange,
): boolean {
  if (isAnonExchange(before) || isAnonExchange(after) || normStr(before.actorPersona) !== normStr(after.actorPersona)) return false
  if (normStr(bFact.origin) !== normStr(aFact.origin)) return false
  const cB = credPair(bFact), cA = credPair(aFact), anyC = cB.hasCred || cA.hasCred
  if (anyC && (cB.auth !== cA.auth || cB.cookie !== cA.cookie)) return false
  return bFact.transport === 'graphql' && aFact.transport === 'graphql' && bFact.isReadOperation && aFact.isReadOperation
    && isHttp2xx(bFact.status) && isHttp2xx(aFact.status) && bFact.isSubstantive && !aFact.isSubstantive
    && aFact.semanticOutcome === 'ok' && !aFact.hasTypedDenialError && isNullDataPayload(aFact.responseJson)
}

const CALLER_SELF_KEY_RE = /^(?:viewer|me|current_?user|session)$/i
const CALLER_SELF_LEAVES: ReadonlySet<string> = new Set((
  'id uid uuid user_id account_id actor_id handle username name display_name email role roles tenant tenant_id ' +
  'org org_id organization organization_id workspace workspace_id sid expires_at issued_at created_at updated_at ' +
  'locale timezone avatar avatar_url permissions scopes is_admin plan'
).split(' '))
const ISO_DATETIME_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$/
const UUID_VAL_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const ETAG_VAL_RE = /^(?:W\/)?"[^"\r\n]{1,128}"$/
const OPAQUE_VOLATILE_VAL_RE = /^[A-Za-z0-9._:/"-]{1,128}$/
const REDACTED_WORDS: ReadonlySet<string> = new Set((
  'redacted masked hidden censored omitted stripped scrubbed filtered restricted forbidden unauthorized denied ' +
  'none null nil n/a na unknown unavailable private confidential secret'
).split(' '))
const REDACTED_SHAPE_RE = /^(?:\*+|x+|<[^>]*>|\[[^\]]*\])$/i
const EXPLICIT_VOLATILE_TOKEN_KEY_RE =
  /^(?:request_?id|trace_?id|correlation_?id|span_?id|nonce|csrf(?:_?token)?|xsrf(?:_?token)?|etag|jti|sid|version|rev|revision|timestamp|ts)$/i
const NUMERIC_VOLATILE_KEY_RE = /(?:_?at|time|timestamp|ts|epoch|ms|latency|duration|elapsed|ttl|expires_?in|version|rev|revision|seq|nonce|count)$/i
const STRIPPED_WRAPPER = Symbol('stripped_wrapper')
const snakeKey = (k: string): string => k.trim().replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[\s-]+/g, '_').toLowerCase()
const isRedactedScalar = (v: unknown): boolean => {
  if (typeof v !== 'string') return false
  const t = v.trim(); return REDACTED_WORDS.has(t.toLowerCase()) || REDACTED_SHAPE_RE.test(t) || /\*{2,}/.test(t)
}
function isSafeCallerSelfPair(pv: unknown, qv: unknown): boolean {
  if (!pv || !qv || typeof pv !== 'object' || typeof qv !== 'object' || Array.isArray(pv) || Array.isArray(qv)) return false
  const po = pv as Record<string, unknown>, qo = qv as Record<string, unknown>
  const pk = Object.keys(po).sort(), qk = Object.keys(qo).sort()
  if (pk.length === 0 || pk.length !== qk.length || pk.some((k, i) => k !== qk[i])) return false
  return pk.every(k => {
    if (!CALLER_SELF_LEAVES.has(snakeKey(k))) return false
    const a = po[k], b = qo[k]
    if (a == null || b == null || typeof a !== typeof b || isRedactedScalar(a) || isRedactedScalar(b)) return false
    if (typeof a === 'string' || typeof a === 'number' || typeof a === 'boolean') return true
    return Array.isArray(a) && Array.isArray(b) && [...a, ...b].every(x => typeof x === 'string' && !isRedactedScalar(x))
  })
}
function isGenuineVolatilePair(key: string, pv: unknown, qv: unknown): boolean {
  if (pv === null || pv === undefined || qv === null || qv === undefined || typeof pv !== typeof qv) return false
  if (typeof pv === 'string' && typeof qv === 'string') {
    const a = pv.trim(), b = qv.trim()
    if (!a || !b || isRedactedScalar(a) || isRedactedScalar(b)) return false
    if (ISO_DATETIME_RE.test(a) && ISO_DATETIME_RE.test(b)) return true
    if (UUID_VAL_RE.test(a) && UUID_VAL_RE.test(b)) return true
    if (ETAG_VAL_RE.test(a) && ETAG_VAL_RE.test(b)) return true
    return EXPLICIT_VOLATILE_TOKEN_KEY_RE.test(snakeKey(key)) && OPAQUE_VOLATILE_VAL_RE.test(a) && OPAQUE_VOLATILE_VAL_RE.test(b)
  }
  if (typeof pv === 'number' && typeof qv === 'number' && Number.isFinite(pv) && Number.isFinite(qv)) {
    return NUMERIC_VOLATILE_KEY_RE.test(snakeKey(key))
  }
  return false
}
function diffReadBflaPair(priv: unknown, probe: unknown, depth = 0): { readonly ok: boolean; readonly kept: unknown } {
  if (depth > 8) return { ok: false, kept: null }
  if (priv === probe) return { ok: true, kept: priv }
  if (priv === null || probe === null || typeof priv !== typeof probe || typeof priv !== 'object') return { ok: false, kept: null }
  if (Array.isArray(priv) || Array.isArray(probe)) {
    if (!Array.isArray(priv) || !Array.isArray(probe) || priv.length !== probe.length) return { ok: false, kept: null }
    const out: unknown[] = []
    for (let i = 0; i < priv.length; i += 1) {
      const r = diffReadBflaPair(priv[i], probe[i], depth + 1)
      if (!r.ok) return { ok: false, kept: null }
      if (r.kept !== STRIPPED_WRAPPER) out.push(r.kept)
    }
    return { ok: true, kept: out }
  }
  const pObj = priv as Record<string, unknown>, qObj = probe as Record<string, unknown>
  const pKeys = Object.keys(pObj).sort(), qKeys = Object.keys(qObj).sort()
  if (pKeys.length !== qKeys.length || pKeys.some((k, i) => k !== qKeys[i])) return { ok: false, kept: null }
  if (pKeys.length === 0) return { ok: true, kept: {} }
  const out: Record<string, unknown> = {}
  let kept = 0
  for (const k of pKeys) {
    const pv = pObj[k], qv = qObj[k]
    if (CALLER_SELF_KEY_RE.test(k) && isSafeCallerSelfPair(pv, qv)) continue
    if (isVolatileStateKey(k) && isGenuineVolatilePair(k, pv, qv)) continue
    const r = diffReadBflaPair(pv, qv, depth + 1)
    if (!r.ok) return { ok: false, kept: null }
    if (r.kept === STRIPPED_WRAPPER) continue
    out[k] = r.kept; kept += 1
  }
  return kept === 0 ? { ok: true, kept: STRIPPED_WRAPPER } : { ok: true, kept: out }
}
/** N3 + V11-M1: read-BFLA privileged-vs-probe state match after volatile / caller-self stripping (empty fails closed). */
export function readBflaStatesMatch(privFact: FactExchange, probeFact: FactExchange): boolean {
  if (privFact.responseJson !== undefined && probeFact.responseJson !== undefined) {
    const res = diffReadBflaPair(privFact.responseJson, probeFact.responseJson)
    return res.ok && res.kept !== STRIPPED_WRAPPER && hasSubstantiveJson(res.kept)
  }
  if (privFact.responseJson !== undefined || probeFact.responseJson !== undefined) return false
  const a = typeof privFact.responseBody === 'string' ? privFact.responseBody.trim() : ''
  const b = typeof probeFact.responseBody === 'string' ? probeFact.responseBody.trim() : ''
  return a.length > 0 && a === b
}

const SWAP_SCALAR_RE = /^[\w .:@-]{1,256}$/
/** Swapped-leaf count (-1 = mismatch): trees equal except probe strings whose ONE marker became a benign scalar. */
export function markerSwapLeaves(p: unknown, c: unknown, marker: string, depth: number): number {
  if (depth > 32) return -1
  if (typeof p === 'string' && p.includes(marker)) {
    const parts = p.split(marker), pre = parts[0] ?? '', suf = parts[1] ?? ''
    if (parts.length !== 2 || typeof c !== 'string' || c.includes(marker) || c.length <= pre.length + suf.length) return -1
    return c.startsWith(pre) && c.endsWith(suf) && SWAP_SCALAR_RE.test(c.slice(pre.length, c.length - suf.length)) ? 1 : -1
  }
  if (!p || typeof p !== 'object' || !c || typeof c !== 'object') return p === c ? 0 : -1
  if (Array.isArray(p) !== Array.isArray(c)) return -1
  const pk = Object.keys(p).sort(), ck = Object.keys(c).sort()
  if (pk.length !== ck.length) return -1
  let n = 0
  for (let i = 0; i < pk.length; i++) {
    if (pk[i] !== ck[i]) return -1
    const k = pk[i]!, r = markerSwapLeaves((p as Record<string, unknown>)[k], (c as Record<string, unknown>)[k], marker, depth + 1)
    if (r < 0) return -1
    n += r
  }
  return n
}

/**
 * C21 `tenant_resource_admin`: the attested guard covers the probe's tenant resource. The guard route shares the probe
 * route up to the target subject's path segment, which it names as a param (or literally); a `route` (router-level)
 * guard must also be a segment prefix of the probe route. Subjects outside the REST path fail closed.
 */
export function sameResourceRouter(route: unknown, pf: FactExchange, subject: unknown, scope: string): boolean {
  const seg = (p: string) => p.split(/[?#]/, 1)[0]!.split('/').filter(Boolean)
  const r = seg(typeof route === 'string' ? route : ''), q = seg(pf.pathTemplate), c = seg(pf.pathAndQuery), s = normStr(String(subject))
  const i = c.findIndex(x => normStr(x) === s), param = (x: string) => x.startsWith(':') || x.startsWith('{')
  if (i < 1 || q.length !== c.length || r.length <= i || r.slice(0, i).some((x, k) => x !== q[k])) return false
  if (!param(r[i]!) && normStr(r[i]) !== s) return false
  return scope !== 'route' || (r.length <= q.length && r.every((x, k) => k === i || x === q[k]))
}
