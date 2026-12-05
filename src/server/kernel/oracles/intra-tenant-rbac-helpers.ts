/** V10-W7 intra-tenant-rbac helpers: pure, sync, fail-closed. */
import { AUTH_HDR_KEYS } from '../fact-graph/builder.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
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
function requestTokens(pf: FactExchange): Set<string> {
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
