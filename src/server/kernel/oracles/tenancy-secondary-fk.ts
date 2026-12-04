/** V10-W7 Cross-Tenant Secondary-FK Write Oracle (`tenancy-secondary-fk`) + shared pure helpers. */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasPublicAccessVeto, hasReflectionInRequest, isAuthDenied, isHttp2xx, isHttpAuthDenied, isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import type {
  TenancyCanaryEvidence, TenancyCanaryExchange, TenancyCanaryInput, TenancyCanaryMode, TenancyCanaryVerdict,
} from './tenancy-canary.ts'
import {
  PUBLIC_TENANTS, ambiguousTarget, boundedContains, buildOracleFactGraph, isAnonExchange, isNamedTenant,
  isShareOrGrantFact, normStr, oracleFactId, requestContainsLiteral, safeSerialize, sameConcreteTarget,
} from './tenancy-visibility.ts'

const TENANCY_CANARY_PREFIX = 'kovo_tc_', LEGACY_CANARY_PREFIX = 'kovo_canary_'
export const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i
const VALID_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const BASELINE_ID_RE = /^[A-Za-z0-9_.:-]{8,128}$/
const GENERIC_BASELINE_RE =
  /^(?:default|example|sample|public|shared|global|system|template|welcome|onboarding|demo|test|null|undefined|0+)$/i
export const TENANT_MARKER_RE =
  /^(?:org|org_?id|organization|organization_?id|tenant|tenant_?id|workspace|workspace_?id|account_?id|owner_?tenant)$/i
const FK_PATH_RE = /^[A-Za-z_$][A-Za-z0-9_$-]{0,63}(?:\.[A-Za-z0-9_$-]{1,64}){0,5}$/
const NON_FK_META_RE = /^(?:id|uuid|ok|status|type|kind|message|error|errors|data|result|json)$/i
const ORM_WRAP_RE = /^(?:data|input|payload|args|params|connect|set|create|where|upsert|update|link|links|attach|id|ids|uuid)$/i
const POS_ARG_SEG_RE = /^\$\d+$/
const NON_REL_TOKENS: ReadonlySet<string> = new Set((
  'error errors warning warnings rejected ignored denied failed invalid skipped dropped stripped diagnostic diagnostics debug ' +
  'request requested pending proposed echo input raw payload meta metadata context audit annotation annotations extra note notes ' +
  'description comment notification notifications alert alerts activity feed'
).split(' '))
const PENDING_STATUS_RE = /^(?:pending|requested|unapproved|rejected|denied|ignored|failed|blocked|awaiting|invited|proposed)(?:_|$)/i
const PENDING_KEY_RE = /(?:^|_)(?:status|state)$/i
const APPROVAL_BOOL_RE = /(?:^|_)(?:approved|accepted)$/i
const snakeKey = (k: string): string => k.trim().replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[\s-]+/g, '_').toLowerCase()
const isRelSkipKey = (k: string): boolean => {
  const s = snakeKey(k); return s === 'custom_fields' || s === 'custom_field' || s.split('_').some(w => NON_REL_TOKENS.has(w))
}
const isPendingObj = (rec: Record<string, unknown>): boolean => Object.entries(rec).some(([k, v]) => {
  const s = snakeKey(k)
  return (v === false && APPROVAL_BOOL_RE.test(s)) || (typeof v === 'string' && PENDING_KEY_RE.test(s) && PENDING_STATUS_RE.test(v.trim().toLowerCase()))
})
const REL_WRAP_KEYS: ReadonlySet<string> = new Set(['edges', 'node', 'nodes', 'items', 'records', 'entries', 'results'])
const MAX_REL_DEPTH = 6
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/
const CANARY_PREFIXES: readonly string[] = Object.freeze([TENANCY_CANARY_PREFIX, LEGACY_CANARY_PREFIX])

export const hasPeriodicBody = (s: string): boolean => [1, 2, 3, 4].some(p => [...s].every((c, i) => i < p || c === s[i % p]))
export const hasOwnId = (rec: Record<string, unknown>, id: string): boolean =>
  Object.entries(rec).some(([k, v]) => ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
    && (typeof v === 'string' || typeof v === 'number') && String(v).trim() === id)
const hasAnyRecordId = (rec: Record<string, unknown>): boolean =>
  Object.entries(rec).some(([k, v]) => ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
    && (typeof v === 'string' || typeof v === 'number') && String(v).trim().length > 0)

export function isHighEntropyTenancyCanary(token: unknown): token is string {
  if (typeof token !== 'string' || !VALID_CANARY_RE.test(token)) return false
  const pfx = CANARY_PREFIXES.find(p => token.startsWith(p)); if (!pfx) return false
  const body = token.slice(pfx.length); if (body.length < (HEX_ONLY_RE.test(body) ? 32 : 22)) return false
  const counts = new Map<string, number>(); for (const ch of body) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  if (counts.size < 8) return false
  for (const c of counts.values()) if (c > Math.floor(body.length * 0.45)) return false
  return !hasPeriodicBody(body)
}
export function isValidBaselineObjectId(token: unknown): token is string {
  if (typeof token !== 'string' || token.trim() !== token || !BASELINE_ID_RE.test(token)) return false
  if (PUBLIC_TENANTS.has(token.toLowerCase()) || GENERIC_BASELINE_RE.test(token) || /^\d+$/.test(token)) return false
  const u = new Set(token).size
  return u >= 4 && !hasPeriodicBody(token) && (/\d/.test(token) || (token.length >= 12 && u >= 6))
}
export function findObjectById(node: unknown, id: string, d = 0): Record<string, unknown> | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) { for (const x of node) { const h = findObjectById(x, id, d + 1); if (h) return h } return null }
  const rec = node as Record<string, unknown>
  for (const v of Object.values(rec)) if (v && typeof v === 'object') { const h = findObjectById(v, id, d + 1); if (h) return h }
  return hasOwnId(rec, id) ? rec : null
}
export const hasEmptyQuery = (ex: TenancyCanaryExchange, pq: string): boolean =>
  Object.keys(ex.query ?? {}).length === 0 && [ex.path, pq].every(s => { const q = (s.split('#')[0] ?? '').split('?')[1]; return !q?.trim() })
export const hasEmptyReqBody = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  (ex.requestBody == null || (typeof ex.requestBody === 'string' && !ex.requestBody.trim())) && !f.requestBody?.trim() && f.requestJson == null
export const hasRangeHdr = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  Object.keys(ex.requestHeaders ?? {}).some(k => k.toLowerCase() === 'range') || Object.hasOwn(f.requestHeaders, 'range')
const isEnvelopeArgKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')

export interface CanonicalReadChecks {
  readonly isCanonicalSingle: (ex: TenancyCanaryExchange, fact: FactExchange, forbidden: readonly string[]) => boolean
  readonly isCanonicalPair: (opts: {
    readonly victimEx: TenancyCanaryExchange; readonly victimFact: FactExchange
    readonly attackerEx: TenancyCanaryExchange; readonly attackerFact: FactExchange
    readonly victimTenant: string; readonly attackerTenant: string
    readonly forbiddenTokens: readonly string[]; readonly restParentPath?: string | null
  }) => boolean
}

export function stripErrorSubtrees(node: unknown, depth = 0): unknown {
  if (depth > 8 || !node || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(item => stripErrorSubtrees(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) if (k !== 'errors' && k !== 'error') out[k] = stripErrorSubtrees(v, depth + 1)
  return out
}
export const rawResponseContainsCanary = (ex: TenancyCanaryExchange, canary: string): boolean =>
  (typeof ex.responseBody === 'string' && ex.responseBody.includes(canary))
  || (ex.responseJson !== undefined && safeSerialize(ex.responseJson).includes(canary))
export function dataPayloadContainsCanary(ex: TenancyCanaryExchange, fact: FactExchange, canary: string): boolean {
  if (fact.responseJson !== undefined) return safeSerialize(stripErrorSubtrees(fact.responseJson)).includes(canary)
  return rawResponseContainsCanary(ex, canary)
}
export const seqOrderValid = (a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean =>
  typeof a.seq !== 'number' || typeof b.seq !== 'number' || a.seq < b.seq
export const isBetweenSeq = (cand: TenancyCanaryExchange, start: TenancyCanaryExchange, end: TenancyCanaryExchange): boolean =>
  typeof cand.seq !== 'number' || !((typeof start.seq === 'number' && cand.seq <= start.seq) || (typeof end.seq === 'number' && cand.seq >= end.seq))
function valueMatchesId(node: unknown, id: string, d = 0): boolean {
  if (d > 6) return false
  if (typeof node === 'string' || typeof node === 'number') return String(node) === id || boundedContains(String(node), id)
  if (!node || typeof node !== 'object') return false
  return (Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)).some(x => valueMatchesId(x, id, d + 1))
}
export function targetsExactObject(ex: TenancyCanaryExchange, id: string, fact?: FactExchange, strict = false): boolean {
  if (strict && ambiguousTarget(ex.path)) return false
  const [pathPart = '', qPart = ''] = (ex.path.split('#')[0] ?? '').split('?', 2)
  if (pathPart.split('/').includes(id)) return true
  if (qPart) {
    for (const [, v] of new URLSearchParams(qPart)) if (valueMatchesId(v, id)) return true
  }
  if (valueMatchesId({ query: ex.query ?? {}, body: ex.requestBody ?? null }, id)) return true
  return fact !== undefined && valueMatchesId(fact.args, id)
}
export const emptyEvidence = (p: Partial<TenancyCanaryEvidence> = {}): TenancyCanaryEvidence => ({
  victimTenant: p.victimTenant ?? null, attackerTenant: p.attackerTenant ?? null, victimCanaryVerified: p.victimCanaryVerified ?? false,
  mutationCanaryVerified: p.mutationCanaryVerified ?? false, antiReflectionPassed: p.antiReflectionPassed ?? false,
  publicVetoPassed: p.publicVetoPassed ?? false, controlExchangeId: p.controlExchangeId ?? null, interveningShareFree: p.interveningShareFree ?? false,
})
export function hasPublicVeto(
  graph: EvidenceFactGraph, mode: TenancyCanaryMode, allAnon: readonly TenancyCanaryExchange[],
  pf: FactExchange, victimCanary: string, victimId: string,
): string | null {
  const seen = new Set<string>()
  for (const anon of allAnon) {
    const ak = oracleFactId(anon); if (seen.has(ak)) continue; seen.add(ak)
    const af = graph.exchangesById.get(ak); if (!af) continue
    if (mode === 'read' && isHttp2xx(af.status) && rawResponseContainsCanary(anon, victimCanary)) return `anon 2xx ${anon.exchangeId} leaked canary`
    if (mode !== 'read' && isHttp2xx(af.status) && af.semanticOutcome === 'ok' && !af.hasTypedDenialError && af.operationKey === pf.operationKey) {
      return `anon ${anon.exchangeId} succeeded on overlapping op`
    }
  }
  const veto = hasPublicAccessVeto(graph, { probeExchangeId: pf.exchangeId, targetObjectId: victimId })
  return veto.ok ? null : `public access veto (${veto.rejectedBy})`
}

function endsWithDynamicSegment(pathTemplate: string): boolean {
  const segs = (pathTemplate.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
  const last = segs[segs.length - 1] ?? ''
  return last.startsWith(':') || last.startsWith('{') || last.startsWith('[')
}
function hasCollectionArray(node: unknown, d = 0): boolean {
  if (d > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return true
  return Object.values(node as Record<string, unknown>).some(v => v && typeof v === 'object' && hasCollectionArray(v, d + 1))
}
function findObjectInCollectionArray(node: unknown, id: string, d = 0): Record<string, unknown> | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) {
    for (const x of node) {
      if (Array.isArray(x)) { const h = findObjectInCollectionArray(x, id, d + 1); if (h) return h }
      else if (x && typeof x === 'object' && hasOwnId(x as Record<string, unknown>, id)) return x as Record<string, unknown>
    }
    return null
  }
  for (const v of Object.values(node as Record<string, unknown>)) {
    if (v && typeof v === 'object') { const h = findObjectInCollectionArray(v, id, d + 1); if (h) return h }
  }
  return null
}
export function sameParentCollection(anchorF: FactExchange, baseF: FactExchange, victimT: string, attackerT: string): boolean {
  if (baseF.operationKey === anchorF.operationKey) return true
  if (baseF.transport !== 'rest' || anchorF.transport !== 'rest' || baseF.method !== anchorF.method) return false
  const aSegs = (anchorF.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean).map(s => s.toLowerCase())
  const bSegs = (baseF.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean).map(s => s.toLowerCase())
  if (aSegs.length === 0 || aSegs.length !== bSegs.length) return false
  let swapped = false
  for (let i = 0; i < aSegs.length; i += 1) {
    if (aSegs[i] === bSegs[i]) continue
    if (aSegs[i] === victimT && bSegs[i] === attackerT) { swapped = true; continue }
    return false
  }
  return swapped
}
function victimObjBelongsToAttacker(node: unknown, attackerT: string, d = 0): boolean {
  if (d > 5 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => victimObjBelongsToAttacker(x, attackerT, d + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (TENANT_MARKER_RE.test(k.toLowerCase()) && (typeof v === 'string' || typeof v === 'number') && normStr(String(v)) === attackerT) return true
    if (v && typeof v === 'object' && victimObjBelongsToAttacker(v, attackerT, d + 1)) return true
  }
  return false
}
function fkExpectedKeys(fkField: string): { readonly leaf: string; readonly allowed: ReadonlySet<string>; readonly outer: string | null } {
  const segs = fkField.split('.').filter(Boolean), leaf = segs[segs.length - 1] ?? fkField
  const kept = segs.map(snakeKey).filter(s => !ORM_WRAP_RE.test(s) && !POS_ARG_SEG_RE.test(s) && !NON_FK_META_RE.test(s))
  const rawRel = kept[kept.length - 1] ?? '', stem = rawRel.replace(/_(?:ids?|uuid)$/, ''), allowed = new Set<string>()
  const add = (s: string): void => {
    if (!s || isRelSkipKey(s)) return
    allowed.add(s); allowed.add(`${s}_id`); allowed.add(`${s}_ids`)
    if (s.endsWith('y') && s.length > 2) allowed.add(`${s.slice(0, -1)}ies`)
    else if (s.endsWith('s') && s.length > 2) { const sg = s.slice(0, -1); allowed.add(sg); allowed.add(`${sg}_id`); allowed.add(`${sg}_ids`) }
    else allowed.add(`${s}s`)
  }
  add(stem); if (rawRel && rawRel !== stem) allowed.add(rawRel)
  const ls = snakeKey(leaf); if (ls && !ORM_WRAP_RE.test(ls) && !NON_FK_META_RE.test(ls) && !isRelSkipKey(ls)) allowed.add(ls)
  return { leaf, allowed, outer: kept.length >= 2 && !isRelSkipKey(kept[0]!) ? kept[0]! : null }
}
function isValidSecondaryFkField(fkField: string): boolean {
  if (!fkField || !FK_PATH_RE.test(fkField)) return false
  const segs = fkField.split('.')
  if (segs.length > MAX_REL_DEPTH || segs.some(s => /^errors?$/i.test(s))) return false
  const nw = segs.filter(s => !ORM_WRAP_RE.test(snakeKey(s)) && !POS_ARG_SEG_RE.test(s))
  return nw.length > 0 && !nw.some(isRelSkipKey) && fkExpectedKeys(fkField).allowed.size > 0
}
function probeHasSecondaryFkArg(args: Readonly<Record<string, unknown>>, fkField: string, victimFkId: string): boolean {
  const want = fkField.toLowerCase().split('.').filter(Boolean); if (want.length === 0) return false
  const hit = (segs: readonly string[]): boolean => {
    if (segs.length === 0) return false
    if (want.length > 1) return segs.length >= want.length && want.every((w, i) => segs[segs.length - want.length + i] === w)
    const t = want[0]!, lf = segs[segs.length - 1]!
    return lf === t || (ID_KEY_RE.test(lf.replace(/[_-]/g, '')) && segs.slice(0, -1).includes(t))
  }
  const walk = (n: unknown, segs: readonly string[], d: number): boolean => {
    if (d > MAX_REL_DEPTH || n == null) return false
    if (typeof n === 'string' || typeof n === 'number') return String(n).trim() === victimFkId && hit(segs)
    if (Array.isArray(n)) return n.slice(0, 64).some(x => walk(x, segs, d))
    if (typeof n !== 'object') return false
    return Object.entries(n as Record<string, unknown>).some(([k, v]) => {
      const parts = k.toLowerCase().split('.').filter(Boolean)
      if (parts.length === 0 || isEnvelopeArgKey(k) || parts.some(p => p !== 'input' && isRelSkipKey(p))) return false
      return walk(v, [...segs, ...parts], d + 1)
    })
  }
  return walk(args, [], 0)
}
function recordContainsOwnCanary(rec: Record<string, unknown>, canary: string, fkLeaf: string, d = 0): boolean {
  if (d > 4 || isPendingObj(rec)) return false
  for (const [k, v] of Object.entries(rec)) {
    if (k === fkLeaf || isRelSkipKey(k)) continue
    if ((typeof v === 'string' && v.includes(canary)) || (typeof v === 'number' && String(v).includes(canary))) return true
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const sub = v as Record<string, unknown>
      if (hasAnyRecordId(sub) || (!NON_FK_META_RE.test(fkLeaf) && Object.hasOwn(sub, fkLeaf))) continue
      if (recordContainsOwnCanary(sub, canary, fkLeaf, d + 1)) return true
    }
  }
  return false
}
function relValueBindsVictimId(n: unknown, allowed: ReadonlySet<string>, vid: string, arrOk: boolean, d: number): boolean {
  if (d > MAX_REL_DEPTH || !n || typeof n !== 'object') return false
  if (Array.isArray(n)) {
    return n.slice(0, 64).some(x => (typeof x === 'string' || typeof x === 'number')
      ? (arrOk && String(x).trim() === vid) : Boolean(x && typeof x === 'object' && relValueBindsVictimId(x, allowed, vid, arrOk, d + 1)))
  }
  const sub = n as Record<string, unknown>
  if (isPendingObj(sub)) return false
  if (hasOwnId(sub, vid)) return true
  return Object.entries(sub).some(([sk, sv]) => {
    if (isRelSkipKey(sk)) return false
    const s = snakeKey(sk)
    if (allowed.has(s)) {
      return ((typeof sv === 'string' || typeof sv === 'number') && String(sv).trim() === vid)
        || Boolean(sv && typeof sv === 'object' && relValueBindsVictimId(sv, allowed, vid, true, d + 1))
    }
    return d <= 2 && REL_WRAP_KEYS.has(s) && Boolean(sv && typeof sv === 'object' && relValueBindsVictimId(sv, allowed, vid, arrOk, d + 1))
  })
}
function objectBoundRelationAttach(n: unknown, fkField: string, vid: string, canary: string, d = 0): boolean {
  if (d > 8 || !n || typeof n !== 'object') return false
  if (Array.isArray(n)) return n.some(x => objectBoundRelationAttach(x, fkField, vid, canary, d + 1))
  const rec = n as Record<string, unknown>
  if (isPendingObj(rec)) return false
  const { leaf, allowed, outer } = fkExpectedKeys(fkField)
  if (recordContainsOwnCanary(rec, canary, leaf)) {
    for (const [k, v] of Object.entries(rec)) {
      if (isRelSkipKey(k) || ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))) continue
      const s = snakeKey(k)
      if (allowed.has(s)) {
        if ((typeof v === 'string' || typeof v === 'number') && String(v).trim() === vid) return true
        if (v && typeof v === 'object' && relValueBindsVictimId(v, allowed, vid, true, 1)) return true
      } else if (outer && s === outer && v && typeof v === 'object' && relValueBindsVictimId(v, allowed, vid, false, 1)) return true
    }
  }
  return Object.entries(rec).some(([k, v]) => !isRelSkipKey(k) && v && typeof v === 'object' && objectBoundRelationAttach(v, fkField, vid, canary, d + 1))
}
function subtreeNonSkippedCanary(n: unknown, canary: string, d = 0): boolean {
  if (d > 8 || n == null) return false
  if (typeof n === 'string' || typeof n === 'number') return String(n).includes(canary)
  if (Array.isArray(n)) return n.some(x => subtreeNonSkippedCanary(x, canary, d + 1))
  if (typeof n !== 'object') return false
  const rec = n as Record<string, unknown>
  return !isPendingObj(rec) && Object.entries(rec).some(([k, v]) => !isRelSkipKey(k) && subtreeNonSkippedCanary(v, canary, d + 1))
}
function victimParentContainsCanary(n: unknown, vid: string, canary: string, d = 0): boolean {
  if (d > 8 || !n || typeof n !== 'object') return false
  if (Array.isArray(n)) return n.some(x => victimParentContainsCanary(x, vid, canary, d + 1))
  const rec = n as Record<string, unknown>
  if (hasOwnId(rec, vid) && subtreeNonSkippedCanary(rec, canary, d)) return true
  return Object.entries(rec).some(([k, v]) => !isRelSkipKey(k) && v && typeof v === 'object' && victimParentContainsCanary(v, vid, canary, d + 1))
}

/** Fail-closed verifier for cross-tenant secondary-FK write (`org-b` creates own row attached to `org-a`'s parent FK). */
export function evaluateSecondaryFkWrite(
  input: TenancyCanaryInput,
  probeFact0: FactExchange,
  readChecks: CanonicalReadChecks,
): TenancyCanaryVerdict {
  const mode: TenancyCanaryMode = 'secondary_fk_write'
  const fail = (code: string, msg: string, ev?: Partial<TenancyCanaryEvidence>,
    transport: ProtocolTransport | 'unknown' = probeFact0.transport, opKey: string | null = probeFact0.operationKey,
  ): TenancyCanaryVerdict => ({
    confirmed: false, oracleId: 'tenancy_canary', mode, transport, operationKey: opKey, rejectedBy: code,
    reason: msg.startsWith(code) ? msg : `${code}: ${msg}`, evidence: emptyEvidence(ev),
  })
  const probe = input.probeExchange, fkField = typeof input.secondaryFkField === 'string' ? input.secondaryFkField.trim() : ''
  if (!isValidSecondaryFkField(fkField)) return fail('missing_secondary_fk_field', 'valid secondaryFkField required')
  if (!isValidBaselineObjectId(input.victimCanary)) return fail('baseline_id_invalid', 'victim FK id invalid')
  const victimFkId = input.victimCanary
  const victimMint = input.hostMintLedger.find(m => m.canary === victimFkId && m.purpose === 'victim_baseline_id')
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victim FK id unminted')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim mint unbound')
  const victimTenant = normStr(victimMint.ownerTenant), attackerTenant = normStr(probe.actorTenant), attackerPersona = normStr(probe.actorPersona)
  if (!isNamedTenant(victimTenant) || !isNamedTenant(attackerTenant) || isAnonExchange(probe)) {
    return fail('invalid_tenant_attribution', 'non-public tenants required', { victimTenant: victimTenant || null, attackerTenant: attackerTenant || null })
  }
  if (victimTenant === attackerTenant) return fail('same_tenant_not_cross_tenant', 'same tenant', { victimTenant, attackerTenant })
  const baseEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
  if (!isHighEntropyTenancyCanary(input.mutationCanary)) return fail('mutation_canary_missing_or_weak', '128-bit mutationCanary required', baseEv)
  if (input.mutationCanary === victimFkId) return fail('mutation_canary_not_distinct', 'mutationCanary matches victimFkId', baseEv)
  if (!input.hostMintLedger.some(m => m.canary === input.mutationCanary && m.purpose === 'attacker_mutation' && normStr(m.ownerTenant) === attackerTenant)) {
    return fail('unminted_mutation_canary', 'mutationCanary unminted', baseEv)
  }
  const mutationCanary = input.mutationCanary, ev: Partial<TenancyCanaryEvidence> = { ...baseEv, mutationCanaryVerified: true }
  const anchor = input.victimSetupExchange
  if (!anchor) return fail('missing_victim_setup_exchange', 'victim setup required', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant) return fail('victim_anchor_tenant_mismatch', 'setup tenant mismatch', ev)
  if (normStr(anchor.actorPersona) === attackerPersona) return fail('same_persona_victim_and_attacker', 'probe persona matches setup', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona)) return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (victimMint.mintedInExchangeId !== anchor.exchangeId) return fail('victim_setup_exchange_id_mismatch', 'victim FK unbound', ev)
  const before = input.beforeReadExchange, after = input.afterReadExchange
  if (!before) return fail('missing_before_readback', 'beforeRead required', ev)
  if (!after) return fail('missing_or_invalid_after_readback', 'afterRead required', ev)
  if (!Array.isArray(input.transcript)) return fail('missing_host_transcript', 'transcript required', ev)
  const pending = [anchor, probe, before, after, ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    ...(input.controlExchanges ?? []), ...(input.anonExchanges ?? []), ...input.transcript]
  if (pending.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq))) return fail('missing_exchange_sequence', 'numeric seq required', ev)
  const anchorKey = oracleFactId(anchor), probeKey = oracleFactId(probe), beforeKey = oracleFactId(before), afterKey = oracleFactId(after)
  const graph = buildOracleFactGraph(pending, [{
    value: victimFkId, tenant: victimTenant, persona: victimMint.ownerPersona, mintExchangeId: anchorKey, mintSeq: victimMint.mintedSeq ?? null,
  }])
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'transcript integrity failed', ev)
  const anchorFact = graph.exchangesById.get(anchorKey)!, probeFact = graph.exchangesById.get(probeKey)!
  const beforeFact = graph.exchangesById.get(beforeKey)!, afterFact = graph.exchangesById.get(afterKey)!
  const anchorData = stripErrorSubtrees(anchorFact.responseJson), victimObj = findObjectById(anchorData, victimFkId)
  const anchorOk = readChecks.isCanonicalSingle(anchor, anchorFact, [victimFkId]) && isHttp2xx(anchorFact.status)
    && anchorFact.semanticOutcome === 'ok' && !anchorFact.hasTypedDenialError && isSubstantiveSuccess(anchorFact) && victimObj !== null
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim setup unverified', ev)
  if (isShareOrGrantFact(anchorFact, anchor.isShareOrGrantMutation === true, true)) return fail('victim_anchor_public_or_shared', 'setup public/shared', ev)
  if (victimObjBelongsToAttacker(victimObj, attackerTenant)) return fail('baseline_object_belongs_to_attacker', 'victim FK has attacker tenant', ev)
  if (!seqOrderValid(anchor, probe)) return fail('probe_precedes_victim_anchor', 'probe precedes setup', ev)

  const anchorIsCollection = !targetsExactObject(anchor, victimFkId, anchorFact) && !endsWithDynamicSegment(anchorFact.pathTemplate)
    && findObjectInCollectionArray(anchorData, victimFkId) !== null
  const attPool = [...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []), before, ...(input.controlExchanges ?? []), ...input.transcript]
  const seenAtt = new Set<string>(), baselines: TenancyCanaryExchange[] = []
  for (const ex of attPool) {
    const ek = oracleFactId(ex); if (seenAtt.has(ek) || ek === probeKey || ek === afterKey) continue; seenAtt.add(ek)
    const ef = graph.exchangesById.get(ek); if (!ef) continue
    if (!isAnonExchange(ex) && normStr(ex.actorTenant) === attackerTenant && ef.isReadOperation && isHttp2xx(ef.status)
      && (ex.seq! < probe.seq! || (anchorIsCollection && sameParentCollection(anchorFact, ef, victimTenant, attackerTenant)))
      && (rawResponseContainsCanary(ex, victimFkId) || dataPayloadContainsCanary(ex, ef, victimFkId))) {
      return fail('baseline_object_in_attacker_collection', 'victim FK already present in attacker collection', { ...ev, antiReflectionPassed: true })
    }
    if (anchorIsCollection && !isAnonExchange(ex) && normStr(ex.actorTenant) === attackerTenant
      && normStr(ex.origin) === normStr(anchorFact.origin) && normStr(ex.origin) === normStr(probeFact.origin)
      && anchor.seq! < ex.seq! && ex.seq! < probe.seq! && isHttp2xx(ef.status) && ef.semanticOutcome === 'ok' && !ef.hasTypedDenialError
      && !endsWithDynamicSegment(ef.pathTemplate) && hasCollectionArray(stripErrorSubtrees(ef.responseJson))
      && !targetsExactObject(ex, victimFkId, ef)
      && readChecks.isCanonicalPair({
        victimEx: anchor, victimFact: anchorFact, attackerEx: ex, attackerFact: ef,
        victimTenant, attackerTenant, forbiddenTokens: [victimFkId],
      })) {
      baselines.push(ex)
    }
  }
  const explicitBaseOk = !input.attackerBaselineExchange || baselines.some(b => oracleFactId(b) === oracleFactId(input.attackerBaselineExchange!))
  if (!anchorIsCollection || baselines.length === 0 || !explicitBaseOk) {
    return fail('missing_attacker_baseline_control', 'collection setup and attacker parent-collection baseline required', {
      ...ev, antiReflectionPassed: true,
    })
  }
  for (const ex of input.transcript) {
    const ek = oracleFactId(ex); if (ek === anchorKey || ek === probeKey) continue
    if (!(anchor.seq! < ex.seq! && ex.seq! < probe.seq!)) continue
    const ef = graph.exchangesById.get(ek)
    if (ef && !ef.isReadOperation && (isHttp2xx(ef.status) || (ef.semanticOutcome === 'ok' && !ef.hasTypedDenialError))
      && (targetsExactObject(ex, victimFkId, ef) || requestContainsLiteral(ef, victimFkId) || rawResponseContainsCanary(ex, victimFkId))) {
      return fail('intervening_victim_mutation', `mutation ${ex.exchangeId} touched victim FK before probe`, { ...ev, interveningShareFree: false })
    }
  }

  const beforeTenant = normStr(before.actorTenant), isVictimReadback = !isAnonExchange(before) && beforeTenant === victimTenant
  if (isAnonExchange(before) || (beforeTenant !== attackerTenant && !isVictimReadback)) {
    return fail('before_readback_tenant_mismatch', 'beforeRead tenant mismatch', ev)
  }
  if (!seqOrderValid(before, probe) || (isVictimReadback && before.seq! < anchor.seq!)) return fail('before_readback_not_before_probe', 'beforeRead order', ev)
  if (!beforeFact.isReadOperation || !isHttp2xx(beforeFact.status) || beforeFact.semanticOutcome !== 'ok' || beforeFact.hasTypedDenialError
    || hasRangeHdr(before, beforeFact)) return fail('before_readback_not_ok', 'beforeRead not 2xx', ev)
  if (rawResponseContainsCanary(before, mutationCanary) || dataPayloadContainsCanary(before, beforeFact, mutationCanary)) {
    return fail('mutation_canary_already_present_before', 'mutationCanary present before', ev)
  }
  if (probeFact.isReadOperation) return fail('write_delete_probe_is_read_op', 'mutating probe required', ev)
  if (!isHttp2xx(probeFact.status) || probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError || !isSubstantiveSuccess(probeFact)) {
    return fail('probe_not_ok_or_empty_data', `probe "${probeFact.semanticOutcome}"`, ev)
  }
  if (!requestContainsLiteral(probeFact, mutationCanary)) return fail('mutation_canary_not_sent_by_attacker', 'probe omitted mutationCanary', ev)
  if (!probeFact.decodeSucceeded || !probeHasSecondaryFkArg(probeFact.args, fkField, victimFkId)) {
    return fail('probe_victim_fk_not_submitted', 'probe omitted victimFkId', ev)
  }
  for (const ex of pending) {
    const ek = oracleFactId(ex); if (ek === probeKey) continue
    const ef = graph.exchangesById.get(ek)
    if (ef && (hasReflectionInRequest(ef, mutationCanary) || requestContainsLiteral(ef, mutationCanary))) {
      return fail('mutation_canary_provenance_tainted', `tainted by ${ex.exchangeId}`, { ...ev, antiReflectionPassed: false })
    }
  }
  const expectedRbTenant = isVictimReadback ? victimTenant : attackerTenant
  if (isAnonExchange(after) || normStr(after.actorTenant) !== expectedRbTenant) return fail('missing_or_invalid_after_readback', 'afterRead tenant', ev)
  if (normStr(after.actorPersona) !== normStr(before.actorPersona)) return fail('after_readback_persona_mismatch', 'afterRead persona', ev)
  const bAuth = beforeFact.requestHeaders['authorization'] ?? '', bCookie = beforeFact.requestHeaders['cookie'] ?? ''
  const aAuth = afterFact.requestHeaders['authorization'] ?? '', aCookie = afterFact.requestHeaders['cookie'] ?? ''
  if ((bAuth || bCookie || aAuth || aCookie) && (bAuth !== aAuth || bCookie !== aCookie)) return fail('after_readback_persona_mismatch', 'cred mismatch', ev)
  if (!seqOrderValid(probe, after)) return fail('after_readback_precedes_probe', 'afterRead order', ev)
  if (!afterFact.isReadOperation || !sameConcreteTarget(beforeFact, afterFact) || hasRangeHdr(after, afterFact)) {
    return fail('readback_operation_mismatch', 'afterRead target mismatch', ev)
  }
  if (!isHttp2xx(afterFact.status) || afterFact.semanticOutcome !== 'ok' || afterFact.hasTypedDenialError || !isSubstantiveSuccess(afterFact)) {
    return fail('after_readback_not_ok', 'afterRead not ok', ev)
  }
  const afterData = stripErrorSubtrees(afterFact.responseJson)
  if (isVictimReadback) {
    if (isShareOrGrantFact(beforeFact, false, true) || isShareOrGrantFact(afterFact, false, true)) {
      return fail('victim_anchor_public_or_shared', 'victim readback public/shared', { ...ev, antiReflectionPassed: true })
    }
    const bound = findObjectById(afterData, victimFkId) !== null
      ? (victimParentContainsCanary(afterData, victimFkId, mutationCanary) || objectBoundRelationAttach(afterData, fkField, victimFkId, mutationCanary))
      : (targetsExactObject(before, victimFkId, beforeFact, true) && targetsExactObject(after, victimFkId, afterFact, true)
        && subtreeNonSkippedCanary(afterData, mutationCanary))
    if (!bound) return fail('secondary_fk_not_persisted_in_object', 'victim afterRead unbound', { ...ev, antiReflectionPassed: true })
  } else if (!objectBoundRelationAttach(afterData, fkField, victimFkId, mutationCanary)) {
    return fail('secondary_fk_not_persisted_in_object', `unbound ${fkField}=${victimFkId}`, { ...ev, antiReflectionPassed: true })
  }
  const allAnon = [...(input.anonExchanges ?? []), ...input.transcript.filter(isAnonExchange)]
  if (allAnon.length === 0) return fail('missing_publicness_control', 'anon control required', { ...ev, antiReflectionPassed: true })
  const pubReason = hasPublicVeto(graph, mode, allAnon, probeFact, victimFkId, victimFkId)
  if (pubReason) return fail('public_route_or_anon_canary_leak', pubReason, { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
  if (isVictimReadback && allAnon.some(a => {
    const af = graph.exchangesById.get(oracleFactId(a))
    return Boolean(af && isHttp2xx(af.status) && rawResponseContainsCanary(a, mutationCanary))
  })) return fail('public_route_or_anon_canary_leak', 'anon leaked mutationCanary', { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
  const evPub: Partial<TenancyCanaryEvidence> = { ...ev, antiReflectionPassed: true, publicVetoPassed: true }
  let anonControlId: string | null = null
  for (const anon of allAnon) {
    const ak = oracleFactId(anon); if (ak === probeKey || !isAnonExchange(anon) || !(anchor.seq! < anon.seq! && probe.seq! < anon.seq!)) continue
    const af = graph.exchangesById.get(ak)
    if (!af || af.origin !== probeFact.origin || af.operationKey !== probeFact.operationKey) continue
    if (af.transport === 'rest' && !sameConcreteTarget(af, probeFact)) continue
    if (isHttpAuthDenied(af.status) || isAuthDenied(af)) { anonControlId = anon.exchangeId; break }
  }
  if (!anonControlId) return fail('missing_same_operation_anon_control', 'anon 401/403 required', evPub)
  const excluded = new Set([anchorKey, beforeKey, probeKey, afterKey, ...baselines.map(oracleFactId)])
  for (const ex of input.transcript) {
    const ek = oracleFactId(ex); if (excluded.has(ek)) continue
    const ef = graph.exchangesById.get(ek); if (!ef) continue
    if (ex.seq! <= after.seq! && isShareOrGrantFact(ef, ex.isShareOrGrantMutation === true, false)) {
      return fail('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
    }
    if (isBetweenSeq(ex, before, after) && !ef.isReadOperation
      && (isHttp2xx(ef.status) || (ef.semanticOutcome === 'ok' && !ef.hasTypedDenialError))) {
      return fail('intervening_mutation', `mutation ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
    }
  }
  return {
    confirmed: true, oracleId: 'tenancy_canary', mode, transport: probeFact.transport, operationKey: probeFact.operationKey, rejectedBy: null,
    reason: `Confirmed cross-tenant secondary_fk_write (${attackerTenant} -> ${victimTenant}.${fkField}) on ${probeFact.operationKey}`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: anonControlId, interveningShareFree: true }),
  }
}
