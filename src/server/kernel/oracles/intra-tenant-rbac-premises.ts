/**
 * C32-W0-K1 dynamic intra-tenant RBAC premise validators: pure, sync, deterministic,
 * zero-regex, zero-wordlist, fail-closed directly over the host EvidenceFactGraph.
 */
import { classifyNextActionResponse, decodeNextFlightPayload } from '../../core/http/next-flight.ts'
import { hasPublicAccessVeto, isHttp2xx, isObjectIdKey, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  assessMintedCapabilityEscalation, assessOwnerExclusiveCanaryRead, isStrictAuthzDenial, nonCredHeadersMatch, type CausalArm,
} from '../support/capability-lattice.ts'
import { foldOutcome, foldStatus, outcomeIsAuthDenial, outcomeIsOk, outcomeIsRedirect } from '../support/typed-outcome.ts'
import { collectSubjectIds, credKey, requestTokens, samePathAndQuery } from './intra-tenant-rbac-helpers.ts'
import type { IntraTenantRbacExchange as Ex } from './intra-tenant-rbac.ts'
import { canonicalBodyText, isAnonExchange, normStr, oracleFactId, sameConcreteTarget } from './tenancy-visibility.ts'

export type DynamicEffectRank = 0 | 1 | 2
export type DynamicSiblingScope = 'same_owner_entity' | 'collection_read_gate'
type DynamicBase = { readonly hostVerified: boolean; readonly operationKey: string; readonly opId?: string; readonly requiredRole: string }
export type ServerPageGatePremise = DynamicBase & {
  readonly kind: 'server_page_gate'; readonly ownerPageId: string; readonly memberDeniedPageId: string
  readonly memberAliveId: string; readonly routeExclusiveVerified: boolean; readonly routeModuleId?: string
  readonly probeEffectRank?: 1 | 2; readonly targetSubject?: string; readonly actorSubject?: string
}
export type DynamicSiblingDenialPremise = DynamicBase & {
  readonly kind: 'dynamic_sibling_denial'; readonly scope: DynamicSiblingScope; readonly ownerSibId: string
  readonly memberSibId: string; readonly memberAliveId: string; readonly sibEffectRank: DynamicEffectRank
  readonly probeEffectRank: DynamicEffectRank; readonly entityId?: string; readonly actorSubject?: string
  readonly routeModuleId?: string; readonly sharedScopeIds?: readonly string[]
}
/** C32 Tier 3: premise-free causal escalation; the host-attested causal chain itself is the role premise. */
export type CausalEscalationPremise = DynamicBase & { readonly kind: 'causal_escalation' } & (
  | { readonly mode: 'minted_capability_escalation'; readonly privGId: string; readonly memberBaseId: string
      readonly uBId: string; readonly uAId: string }
  | { readonly mode: 'owner_exclusive_canary_read'; readonly ownerSeedId: string; readonly ownerReadId: string
      readonly memberDeniedId: string; readonly memberAliveId: string; readonly canary: string })
export type DynamicRolePremise = ServerPageGatePremise | DynamicSiblingDenialPremise | CausalEscalationPremise
export const isDynamicRolePremise = (p: { readonly kind: string }): p is DynamicRolePremise =>
  p.kind === 'server_page_gate' || p.kind === 'dynamic_sibling_denial' || p.kind === 'causal_escalation'
export interface DynamicPremiseContext {
  readonly graph: EvidenceFactGraph; readonly transcript: readonly Ex[]; readonly probe: Ex
  readonly pf: FactExchange; readonly tenant: string; readonly atLeast: (role: string | null) => boolean
  readonly privControlKey: string | null
}
export type DynamicCheckResult =
  | { readonly ok: true; readonly anonControlId?: string } | { readonly ok: false; readonly code: string; readonly reason: string }
interface TxEntry { readonly ex: Ex; readonly fact: FactExchange }

const OK: DynamicCheckResult = Object.freeze({ ok: true })
const no = (code: string, reason: string): DynamicCheckResult => ({ ok: false, code, reason })
const BASE_URL = 'http://kernel.invalid'
const PRIMARY_ID_KEYS: readonly string[] = Object.freeze(['id', '_id', 'uuid'])
const EXPLICIT_SUB_KEYS: readonly string[] = Object.freeze(['userId', 'memberId'])
const PRINCIPAL_ATTR_KEYS: readonly string[] = Object.freeze(['email', 'username'])
const ALIVE_WRAP_KEYS: readonly string[] = Object.freeze(['user', 'data'])
const isForeignIdKey = (k: string): boolean =>
  k !== 'id' && k !== '_id' && k !== 'uuid' && k !== 'userId' && k !== 'memberId'
  && ((k.length > 2 && k.endsWith('Id')) || (k.length > 3 && k.toLowerCase().endsWith('_id')))
const isOk2xx = (f: FactExchange): boolean => isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError
const readHdr = (f: FactExchange, name: string): string => (f.responseHeaders[name] ?? '').trim()
const hasRedirHdr = (f: FactExchange): boolean => Boolean(readHdr(f, 'location') || readHdr(f, 'x-nextjs-redirect') || readHdr(f, 'x-action-redirect'))
const credId = (ex: Ex, f: FactExchange): string => credKey(f) || (normStr(ex.credentialFingerprint) ? `fp:${normStr(ex.credentialFingerprint)}` : '')
const sameCred = (a: TxEntry, bEx: Ex, bF: FactExchange): boolean => { const ka = credId(a.ex, a.fact), kb = credId(bEx, bF); return Boolean(ka && ka === kb) }
function distinctPrincipal(a: TxEntry, bEx: Ex, bF: FactExchange): boolean {
  if (a.fact.canonicalActor === null || a.fact.canonicalActor === bF.canonicalActor) return false
  const ka = credId(a.ex, a.fact), kb = credId(bEx, bF), fa = normStr(a.ex.credentialFingerprint), fb = normStr(bEx.credentialFingerprint)
  return Boolean(ka && kb && ka !== kb && !(fa && fb && fa === fb))
}
function indexTx(graph: EvidenceFactGraph, transcript: readonly Ex[]): Map<string, TxEntry | null> {
  const out = new Map<string, TxEntry | null>()
  for (const ex of transcript) {
    if (!ex.exchangeId) continue
    if (out.has(ex.exchangeId)) { out.set(ex.exchangeId, null); continue }
    const fact = graph.exchangesById.get(oracleFactId(ex))
    out.set(ex.exchangeId, fact ? { ex, fact } : null)
  }
  return out
}
const getTx = (tx: ReadonlyMap<string, TxEntry | null>, id: string | undefined, probeId: string): TxEntry | null =>
  typeof id === 'string' && id.trim() && id !== probeId ? tx.get(id) ?? null : null
function pathSegs(raw: string): string[] {
  const q = raw.indexOf('?'), h = raw.indexOf('#'), cut = q >= 0 && h >= 0 ? Math.min(q, h) : q >= 0 ? q : h >= 0 ? h : raw.length
  const out: string[] = []
  for (const s of raw.slice(0, cut).split('/')) {
    if (!s) continue
    try { out.push(decodeURIComponent(s).trim().toLowerCase()) } catch { out.push(s.trim().toLowerCase()) }
  }
  return out
}
function isAsciiAlpha(ch: string): boolean { return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') }
function isAsciiUpper(ch: string): boolean { return ch >= 'A' && ch <= 'Z' }
function isAsciiLower(ch: string): boolean { return ch >= 'a' && ch <= 'z' }
function isAsciiAlnum(ch: string): boolean { return isAsciiAlpha(ch) || (ch >= '0' && ch <= '9') }
function redirectDiffers(raw: string, srcPath: string, origin: string): boolean {
  const low = raw.trim().toLowerCase()
  const clean = low.endsWith(';replace') ? raw.trim().slice(0, -8).trim() : low.endsWith(';push') ? raw.trim().slice(0, -5).trim() : raw.trim()
  if (!clean) return false
  const base = origin || BASE_URL
  try {
    const t = new URL(clean, base), s = new URL(srcPath, base)
    if (t.origin.toLowerCase() !== s.origin.toLowerCase()) return true
    const ts = pathSegs(t.pathname), ss = pathSegs(s.pathname)
    if (ts.length === ss.length && ts.every((x, i) => x === ss[i])) return false
    if (ss.length === 0 && ts.length === 1 && ts[0]!.length === 2 && isAsciiAlpha(ts[0]![0]!) && isAsciiAlpha(ts[0]![1]!)) return false
    if (ss.length > 0 && ts.length > ss.length) {
      if (ss.every((x, i) => ts[i] === x) || ss.every((x, i) => ts[ts.length - ss.length + i] === x)) return false
    }
    return true
  } catch { return false }
}
function isPageGateDenied(f: FactExchange): boolean {
  const wire = foldStatus(f.status)
  if (outcomeIsAuthDenial(wire)) return true
  const nr = readHdr(f, 'x-nextjs-redirect') || readHdr(f, 'x-action-redirect')
  if (nr && (outcomeIsOk(wire) || outcomeIsRedirect(wire)) && redirectDiffers(nr, f.pathAndQuery, f.origin)) return true
  if (outcomeIsRedirect(wire) && redirectDiffers(readHdr(f, 'location'), f.pathAndQuery, f.origin)) return true
  const cls = classifyNextActionResponse({
    status: f.status, headers: f.responseHeaders, body: f.responseBody, json: f.responseJson,
    requestHeaders: f.requestHeaders, requestOrigin: f.origin,
  })
  if ((cls === 'rsc_auth_denial' || cls === 'auth_redirect')
    && decodeNextFlightPayload(f.responseBody ?? '', readHdr(f, 'content-type'), f.origin) === undefined) return true
  return !f.isSubstantive && f.hasTypedDenialError && f.semanticOutcome === 'denied'
}
function hasInterveningWindowMutation(ctx: DynamicPremiseContext, minSeq: number, excluded: ReadonlySet<string>): boolean {
  for (const mut of ctx.graph.interveningMutations) {
    if (mut.seq <= minSeq || mut.seq >= ctx.pf.seq || excluded.has(mut.exchangeId)) continue
    if (ctx.privControlKey && mut.exchangeId === ctx.privControlKey && !mut.isShareOrGrant) continue
    if (mut.isShareOrGrant || mut.canonicalActor !== ctx.pf.canonicalActor) return true
  }
  return false
}
function buildTxCredMap(ctx: DynamicPremiseContext): Map<string, string> {
  const txCred = new Map<string, string>()
  for (const ex of ctx.transcript) {
    const f = ctx.graph.exchangesById.get(oracleFactId(ex))
    if (f) txCred.set(f.exchangeId, credId(ex, f))
  }
  return txCred
}
function hasContradictingMemberSuccess(ctx: DynamicPremiseContext, match: (f: FactExchange) => boolean): boolean {
  const pk = credId(ctx.probe, ctx.pf), txCred = buildTxCredMap(ctx)
  for (const f of ctx.graph.exchanges) {
    const fk = txCred.get(f.exchangeId) ?? credKey(f)
    if (!pk || fk !== pk || !match(f) || hasRedirHdr(f)) continue
    if (outcomeIsOk(foldOutcome(f)) && isSubstantiveSuccess(f)) return true
  }
  return false
}
function resolveAlive(tx: ReadonlyMap<string, TxEntry | null>, id: string, denied: FactExchange, ctx: DynamicPremiseContext): TxEntry | null {
  const a = getTx(tx, id, ctx.probe.exchangeId)
  if (!a || a.fact.exchangeId === denied.exchangeId || a.fact.seq <= denied.seq) return null
  if (!a.fact.isReadOperation || !isIdFreeCollectionRead(a.fact, a.fact, ctx.tenant)) return null
  if (a.fact.operationKey === ctx.pf.operationKey || a.fact.origin !== ctx.pf.origin || isAnonExchange(a.ex)) return null
  if (a.fact.tenant !== ctx.tenant || a.fact.canonicalActor !== ctx.pf.canonicalActor || !sameCred(a, ctx.probe, ctx.pf)) return null
  if (hasRedirHdr(a.fact) || !outcomeIsOk(foldOutcome(a.fact)) || !isOk2xx(a.fact)) return null
  return hasPublicAccessVeto(ctx.graph, { probeExchangeId: a.fact.exchangeId }).ok ? a : null
}
function readPrincipalRecIds(rec: Record<string, unknown>, out: Set<string>): void {
  const addId = (v: unknown): void => {
    if (typeof v !== 'string' && typeof v !== 'number') return
    const s = normStr(String(v))
    if (s.length >= 2 && s.length <= 128) out.add(s)
  }
  let hasExplicit = false
  for (const k of EXPLICIT_SUB_KEYS) {
    const before = out.size
    addId(rec[k])
    if (out.size > before) hasExplicit = true
  }
  const hasAttr = PRINCIPAL_ATTR_KEYS.some(k => typeof rec[k] === 'string' && normStr(rec[k] as string).length > 0)
  const hasOtherFk = Object.entries(rec).some(([k, v]) => isForeignIdKey(k)
    && (typeof v === 'string' || typeof v === 'number') && normStr(String(v)).length > 0)
  if (hasAttr && (hasExplicit || !hasOtherFk)) addId(rec.id)
}
function extractPrincipalSelfIds(raw: unknown): Set<string> {
  const out = new Set<string>()
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out
  const rec = raw as Record<string, unknown>
  readPrincipalRecIds(rec, out)
  for (const wk of ALIVE_WRAP_KEYS) {
    const inner = rec[wk]
    if (!inner || typeof inner !== 'object' || Array.isArray(inner)) continue
    const ir = inner as Record<string, unknown>
    readPrincipalRecIds(ir, out)
    if (wk === 'data' && ir.user && typeof ir.user === 'object' && !Array.isArray(ir.user)) {
      readPrincipalRecIds(ir.user as Record<string, unknown>, out)
    }
  }
  return out
}
function actorSubjectMatchesAlive(alive: TxEntry, actorSub: string, ctx: DynamicPremiseContext): boolean {
  if (!alive.fact.isReadOperation || !isIdFreeCollectionRead(alive.fact, alive.fact, ctx.tenant)) return false
  const aliveIds = extractPrincipalSelfIds(alive.fact.responseJson)
  if (aliveIds.size !== 1 || !aliveIds.has(actorSub) || requestTokens(alive.fact).has(actorSub)) return false
  const pk = credId(ctx.probe, ctx.pf), txCred = buildTxCredMap(ctx), allSelfIds = new Set<string>(aliveIds)
  for (const f of ctx.graph.exchanges) {
    const fk = txCred.get(f.exchangeId) ?? credKey(f)
    if (!pk || fk !== pk || f.origin !== ctx.pf.origin || hasRedirHdr(f)) continue
    if (!f.isReadOperation || !outcomeIsOk(foldOutcome(f)) || !isOk2xx(f) || !isIdFreeCollectionRead(f, f, ctx.tenant)) continue
    const fIds = extractPrincipalSelfIds(f.responseJson)
    if (fIds.size === 0) continue
    const fToks = requestTokens(f)
    for (const sid of fIds) if (!fToks.has(sid)) allSelfIds.add(sid)
  }
  return allSelfIds.size === 1 && allSelfIds.has(actorSub)
}
const wireMinRank = (f: FactExchange): DynamicEffectRank => (f.method === 'DELETE' ? 2 : f.isReadOperation ? 0 : 1)
const isParam = (s: string): boolean => s.startsWith(':') || (s.startsWith('{') && s.endsWith('}'))
function splitOpTokens(raw: string): Set<string> {
  const tail = raw.slice(raw.lastIndexOf(':') + 1), out = new Set<string>()
  let cur = ''
  const flush = (): void => {
    const t = cur.toLowerCase(); cur = ''
    if (t.length < 4) return
    out.add(t)
    if (t.length >= 5 && t.endsWith('s')) out.add(t.slice(0, -1))
  }
  for (let i = 0; i < tail.length; i += 1) {
    const ch = tail[i]!, prev = i > 0 ? tail[i - 1]! : '', next = i + 1 < tail.length ? tail[i + 1]! : ''
    if (!isAsciiAlnum(ch)) { flush(); continue }
    if (cur.length > 0 && isAsciiUpper(ch) && (isAsciiLower(prev) || (isAsciiUpper(prev) && isAsciiLower(next)))) flush()
    cur += ch
  }
  flush()
  return out
}
function jsonHasEntityIdKey(node: unknown, tenant: string, d = 0): boolean {
  if (d > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => jsonHasEntityIdKey(x, tenant, d + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if ((typeof v === 'string' || typeof v === 'number') && isObjectIdKey(k)) { const nv = normStr(String(v)); if (nv && nv !== tenant) return true }
    else if (v && typeof v === 'object' && jsonHasEntityIdKey(v, tenant, d + 1)) return true
  }
  return false
}
function isIdFreeCollectionRead(sib: FactExchange, pf: FactExchange, tenant: string, shared?: readonly string[]): boolean {
  const pfToks = requestTokens(pf), allowed = new Set<string>([tenant])
  for (const raw of shared ?? []) { const s = normStr(raw); if (s && pfToks.has(s)) allowed.add(s) }
  if (sib.transport === 'rest') {
    const ts = pathSegs(sib.pathTemplate), cs = pathSegs(sib.pathAndQuery), ids = new Set(sib.objectIds)
    if (ts.length === 0 || ts.length !== cs.length) return false
    for (let i = 0; i < ts.length; i += 1) {
      if ((isParam(ts[i]!) || ids.has(cs[i]!)) && (i === ts.length - 1 || !allowed.has(cs[i]!))) return false
    }
  }
  const qi = sib.pathAndQuery.indexOf('?')
  if (qi >= 0) {
    const hi = sib.pathAndQuery.indexOf('#', qi), qs = hi >= 0 ? sib.pathAndQuery.slice(qi + 1, hi) : sib.pathAndQuery.slice(qi + 1)
    for (const [k, v] of new URLSearchParams(qs)) { const nv = normStr(v); if (isObjectIdKey(k) && nv && nv !== tenant) return false }
  }
  if (jsonHasEntityIdKey(sib.requestJson, tenant)) return false
  const sibToks = requestTokens(sib)
  return sib.objectIds.every(oid => !sibToks.has(oid) || allowed.has(oid))
}
function sharesNarrowRouter(sib: FactExchange, pf: FactExchange, routeModuleId?: string): boolean {
  if (sib.transport !== pf.transport || sib.origin !== pf.origin) return false
  const mod = (routeModuleId ?? '').trim()
  if (sib.transport === 'rest') {
    const st = pathSegs(sib.pathTemplate), pt = pathSegs(pf.pathTemplate), sc = pathSegs(sib.pathAndQuery), pc = pathSegs(pf.pathAndQuery)
    if (st.length === 0 || st.length > pt.length || sc.length !== st.length || pc.length !== pt.length) return false
    if (st.length === 1 && pt.length > 1) {
      const segToks = splitOpTokens(st[0]!), modToks = splitOpTokens(mod)
      if (mod.length < 4 || modToks.size === 0 || ![...modToks].every(t => segToks.has(t))) return false
    }
    return st.every((seg, i) => seg === pt[i] && sc[i] === pc[i])
  }
  if (sib.transport === 'trpc') {
    const sd = sib.opId.lastIndexOf('.'), pd = pf.opId.lastIndexOf('.')
    if (sd > 0 && pd > 0 && sib.opId.slice(0, sd).toLowerCase() === pf.opId.slice(0, pd).toLowerCase()) return true
  }
  if (mod.length < 4 || mod.includes('/') || mod.includes('.') || mod.includes(':')) return false
  if (mod.toLowerCase() === sib.transport) return false
  if (sib.transport === 'next-action' && !samePathAndQuery(sib, pf)) return false
  const modToks = splitOpTokens(mod), sibToks = splitOpTokens(sib.opId), pfToks = splitOpTokens(pf.opId)
  return modToks.size > 0 && [...modToks].every(t => sibToks.has(t) && pfToks.has(t))
}
function readOwnPrimaryId(rec: Record<string, unknown>): string | null {
  for (const k of PRIMARY_ID_KEYS) {
    const v = rec[k]
    if (typeof v === 'string' || typeof v === 'number') {
      const s = normStr(String(v))
      if (s.length >= 2 && s.length <= 128) return s
    }
  }
  return null
}
function collectCollectionItemPrimaryIds(node: unknown, out = new Set<string>(), d = 0): Set<string> {
  if (d > 3 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    for (const el of node) {
      if (!el || typeof el !== 'object' || Array.isArray(el)) continue
      const rec = el as Record<string, unknown>
      const direct = readOwnPrimaryId(rec)
      if (direct) { out.add(direct); continue }
      const inner = rec.node
      if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
        const nid = readOwnPrimaryId(inner as Record<string, unknown>)
        if (nid) out.add(nid)
      }
    }
    return out
  }
  for (const v of Object.values(node as Record<string, unknown>)) {
    if (v && typeof v === 'object') collectCollectionItemPrimaryIds(v, out, d + 1)
  }
  return out
}
function collectResponsePrimaryIds(node: unknown, out = new Set<string>(), d = 0): Set<string> {
  if (d > 4 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) { for (const x of node) collectResponsePrimaryIds(x, out, d + 1); return out }
  const rec = node as Record<string, unknown>, id = readOwnPrimaryId(rec)
  if (id) { out.add(id); return out }
  for (const v of Object.values(rec)) {
    if (v && typeof v === 'object') collectResponsePrimaryIds(v, out, d + 1)
  }
  return out
}
function entityCreatedByAttacker(ctx: DynamicPremiseContext, entityId: string): boolean {
  const pk = credId(ctx.probe, ctx.pf)
  for (const f of ctx.graph.exchanges) {
    if (f.isReadOperation || !isOk2xx(f)) continue
    if (!f.objectIds.includes(entityId) && !collectSubjectIds(f.responseJson).has(entityId)) continue
    return f.canonicalActor === ctx.pf.canonicalActor || Boolean(pk && credKey(f) === pk)
  }
  return false
}
function findExistingCollectionTarget(
  ownSib: FactExchange, ctx: DynamicPremiseContext, actorSub: string, probeEffectRank: DynamicEffectRank,
  shared?: readonly string[], wantEid?: string,
): string | null {
  if (actorSub.length < 2 || requestTokens(ctx.pf).has(actorSub)) return null
  const itemIds = collectCollectionItemPrimaryIds(ownSib.responseJson)
  if (itemIds.size === 0) return null
  const respIds = collectResponsePrimaryIds(ctx.pf.responseJson)
  const allowEmptyDel = probeEffectRank === 2 && ctx.pf.method === 'DELETE'
    && ctx.pf.responseJson == null && (ctx.pf.responseBody ?? '').trim() === ''
  if (respIds.size === 0 && !allowEmptyDel) return null
  for (const pid of respIds) if (!itemIds.has(pid)) return null
  const excluded = new Set<string>([
    ctx.tenant, normStr(ctx.pf.canonicalActor), normStr(ctx.probe.actorPersona), actorSub,
    ...(shared ?? []).map(normStr),
  ].filter(Boolean))
  const isRest = ownSib.transport === 'rest' && ctx.pf.transport === 'rest'
  const sc = isRest ? pathSegs(ownSib.pathAndQuery) : [], pc = isRest ? pathSegs(ctx.pf.pathAndQuery) : []
  if (isRest && (ownSib.pathTemplate === ctx.pf.pathTemplate || pc.length !== sc.length + 1)) return null
  const restItemSeg = isRest ? pc[sc.length]! : null
  const pfToks = requestTokens(ctx.pf), want = normStr(wantEid)
  for (const id of itemIds) {
    if (id.length < 2 || excluded.has(id) || (want && id !== want)) continue
    if (respIds.size > 0 && !respIds.has(id)) continue
    const bound = restItemSeg !== null ? restItemSeg === id : pfToks.has(id)
    if (bound && !entityCreatedByAttacker(ctx, id)) return id
  }
  return null
}
function scopeACoversProbe(sib: FactExchange, pf: FactExchange, eid: string): boolean {
  if (sib.transport !== 'rest' || pf.transport !== 'rest' || !sib.isReadOperation) return false
  const sc = pathSegs(sib.pathAndQuery), pc = pathSegs(pf.pathAndQuery)
  return sc.length >= 2 && sc[sc.length - 1] === eid && sc.length <= pc.length && sc.every((s, i) => s === pc[i])
}
function validateServerPageGate(p: ServerPageGatePremise, ctx: DynamicPremiseContext): DynamicCheckResult {
  if (p.routeExclusiveVerified !== true) return no('unverified_role_restriction_premise', 'routeExclusiveVerified: true required')
  if (ctx.pf.isReadOperation) return no('page_gate_probe_is_read', 'server_page_gate requires non-read probe')
  const aSub = normStr(p.actorSubject), tSub = normStr(p.targetSubject)
  if (aSub.length < 2 || aSub === tSub || requestTokens(ctx.pf).has(aSub)) {
    return no('page_gate_self_mutation', 'server_page_gate requires non-self attested actorSubject')
  }
  const tx = indexTx(ctx.graph, ctx.transcript), own = getTx(tx, p.ownerPageId, ctx.probe.exchangeId)
  if (!own || !own.fact.isReadOperation || !samePathAndQuery(own.fact, ctx.pf) || isAnonExchange(own.ex) || own.fact.tenant !== ctx.tenant
    || !ctx.atLeast(own.ex.actorRole) || !distinctPrincipal(own, ctx.probe, ctx.pf) || hasRedirHdr(own.fact)
    || !outcomeIsOk(foldOutcome(own.fact)) || !isSubstantiveSuccess(own.fact)) {
    return no('page_gate_owner_not_ok', 'ownerPage must be substantive non-redirect 200 on probe route')
  }
  const mem = getTx(tx, p.memberDeniedPageId, ctx.probe.exchangeId)
  if (!mem || mem.ex.exchangeId === own.ex.exchangeId || !mem.fact.isReadOperation || !samePathAndQuery(mem.fact, ctx.pf)
    || !nonCredHeadersMatch(own.fact, mem.fact) || isAnonExchange(mem.ex) || mem.fact.tenant !== ctx.tenant
    || mem.fact.canonicalActor !== ctx.pf.canonicalActor || !sameCred(mem, ctx.probe, ctx.pf) || !isPageGateDenied(mem.fact)) {
    return no('page_gate_member_not_denied', 'memberDeniedPage must be server-denied on probe route')
  }
  if (own.fact.seq >= ctx.pf.seq || mem.fact.seq >= ctx.pf.seq) {
    return no('denial_witness_not_before_probe', 'page gate witnesses must precede probe')
  }
  const alive = resolveAlive(tx, p.memberAliveId, mem.fact, ctx)
  if (!alive) return no('denial_witness_session_unproven', 'post-denial memberAlive 2xx required')
  if (!actorSubjectMatchesAlive(alive, aSub, ctx)) return no('page_gate_self_mutation', 'actorSubject does not match memberAlive identity')
  const pageOk = (f: FactExchange) => f.exchangeId !== mem.fact.exchangeId && f.isReadOperation && samePathAndQuery(f, mem.fact) && !isPageGateDenied(f)
  if (hasContradictingMemberSuccess(ctx, pageOk)) {
    return no('page_gate_member_not_denied', 'transcript contains contradicting substantive 2xx on denied page')
  }
  const excl = new Set([own.fact.exchangeId, mem.fact.exchangeId, ctx.pf.exchangeId])
  if (hasInterveningWindowMutation(ctx, Math.min(own.fact.seq, mem.fact.seq), excl)) {
    return no('intervening_role_mutation', 'intervening grant or other-principal mutation between denial witness and probe')
  }
  return OK
}
function validateDynamicSiblingDenial(p: DynamicSiblingDenialPremise, ctx: DynamicPremiseContext): DynamicCheckResult {
  if (ctx.pf.isReadOperation || (p.probeEffectRank !== 1 && p.probeEffectRank !== 2)) {
    return no('sibling_probe_is_read', 'dynamic_sibling_denial requires non-read probe with rank >= 1')
  }
  if (p.sibEffectRank !== 0 && p.sibEffectRank !== 1 && p.sibEffectRank !== 2) return no('non_monotonic_sibling_effect_rank', 'invalid rank')
  const tx = indexTx(ctx.graph, ctx.transcript), own = getTx(tx, p.ownerSibId, ctx.probe.exchangeId), mem = getTx(tx, p.memberSibId, ctx.probe.exchangeId)
  if (!own || !mem || own.ex.exchangeId === mem.ex.exchangeId) return no('sibling_witness_not_found', 'ownerSibId and memberSibId required')
  if (own.fact.origin !== ctx.pf.origin || mem.fact.origin !== ctx.pf.origin || own.fact.operationKey !== mem.fact.operationKey
    || own.fact.operationKey === ctx.pf.operationKey || !sameConcreteTarget(own.fact, mem.fact)
    || canonicalBodyText(own.ex.requestBody) !== canonicalBodyText(mem.ex.requestBody) || !nonCredHeadersMatch(own.fact, mem.fact)) {
    return no('sibling_witness_target_mismatch', 'ownerSib and memberSib must be ONF-identical with matching headers')
  }
  if (isAnonExchange(own.ex) || own.fact.tenant !== ctx.tenant || !ctx.atLeast(own.ex.actorRole)
    || !distinctPrincipal(own, ctx.probe, ctx.pf) || !outcomeIsOk(foldOutcome(own.fact)) || !isSubstantiveSuccess(own.fact)) {
    return no('sibling_owner_not_ok', 'ownerSib must be substantive 2xx by privileged same-tenant actor')
  }
  if (isAnonExchange(mem.ex) || mem.fact.tenant !== ctx.tenant || mem.fact.canonicalActor !== ctx.pf.canonicalActor
    || !sameCred(mem, ctx.probe, ctx.pf) || !isStrictAuthzDenial(mem.fact)) {
    return no('sibling_witness_not_authz_denied', 'memberSib must be strict 403 or 200 typed FORBIDDEN')
  }
  if (own.fact.seq >= ctx.pf.seq || mem.fact.seq >= ctx.pf.seq) {
    return no('denial_witness_not_before_probe', 'sibling witnesses must precede probe')
  }
  const alive = resolveAlive(tx, p.memberAliveId, mem.fact, ctx)
  if (!alive) return no('denial_witness_session_unproven', 'post-denial memberAlive 2xx required')
  if (hasContradictingMemberSuccess(ctx, f => f.operationKey === mem.fact.operationKey)) {
    return no('sibling_witness_not_authz_denied', 'transcript contains contradicting substantive 2xx on sibling operation')
  }
  const excl = new Set([own.fact.exchangeId, mem.fact.exchangeId, ctx.pf.exchangeId])
  if (hasInterveningWindowMutation(ctx, Math.min(own.fact.seq, mem.fact.seq), excl)) {
    return no('intervening_role_mutation', 'intervening grant or other-principal mutation between sibling witness and probe')
  }
  if (p.scope === 'collection_read_gate' && (!mem.fact.isReadOperation || !own.fact.isReadOperation)) {
    return no('sibling_not_collection_read_gate', 'collection_read_gate requires read sibling')
  }
  const effSib = Math.max(p.sibEffectRank, wireMinRank(mem.fact)), aSub = normStr(p.actorSubject)
  if ((mem.fact.isReadOperation && p.sibEffectRank !== 0) || (!mem.fact.isReadOperation && p.sibEffectRank === 0)) {
    return no('non_monotonic_sibling_effect_rank', 'sibEffectRank contradicts sibling operation class')
  }
  if (p.scope === 'same_owner_entity') {
    const eid = normStr(p.entityId)
    if (aSub.length < 2 || !actorSubjectMatchesAlive(alive, aSub, ctx) || eid.length < 2 || eid.length > 128
      || eid === ctx.tenant || eid === normStr(ctx.pf.canonicalActor) || eid === normStr(ctx.probe.actorPersona)
      || eid === aSub || requestTokens(ctx.pf).has(aSub)
      || !requestTokens(mem.fact).has(eid) || !requestTokens(ctx.pf).has(eid) || entityCreatedByAttacker(ctx, eid)) {
      return no('sibling_entity_not_bound_by_probe', 'owner entity E and non-self actorSubject must bind sibling and probe')
    }
    if (effSib > p.probeEffectRank || !scopeACoversProbe(mem.fact, ctx.pf, eid)) {
      return no('non_monotonic_sibling_effect_rank', 'sibling denial must be canonical REST read covering probe on entity E')
    }
    return OK
  }
  if (p.scope === 'collection_read_gate') {
    if (aSub.length < 2 || !actorSubjectMatchesAlive(alive, aSub, ctx)) {
      return no('sibling_not_collection_read_gate', 'collection_read_gate requires attested non-self actorSubject')
    }
    const existing = findExistingCollectionTarget(own.fact, ctx, aSub, p.probeEffectRank, p.sharedScopeIds, p.entityId)
    return effSib === 0 && existing !== null && isIdFreeCollectionRead(mem.fact, ctx.pf, ctx.tenant, p.sharedScopeIds)
      && sharesNarrowRouter(mem.fact, ctx.pf, p.routeModuleId)
      ? OK : no('sibling_not_collection_read_gate', 'collection_read_gate requires ID-free read, narrow router, and pre-existing item id')
  }
  return no('invalid_dynamic_sibling_scope', 'unsupported dynamic_sibling_denial scope')
}
export const isDynamicDeleteProbe = (p: { readonly kind: string; readonly probeEffectRank?: number }, pf: FactExchange): boolean =>
  p.kind === 'dynamic_sibling_denial' ? p.probeEffectRank === 2 : p.kind === 'server_page_gate' && (p.probeEffectRank === 2 || pf.method === 'DELETE')
/** Tier 3 delegation: resolve host transcript ids to graph arms; the causal verdict lives in the capability lattice. */
function validateCausalEscalation(p: CausalEscalationPremise, ctx: DynamicPremiseContext): DynamicCheckResult {
  const byFact = new Map<string, Ex>()
  for (const ex of ctx.transcript) byFact.set(oracleFactId(ex), ex)
  const arm = (f: FactExchange): CausalArm => {
    const ex = f === ctx.pf ? ctx.probe : byFact.get(f.exchangeId)
    return ex ? { fact: f, cred: credId(ex, f), anon: isAnonExchange(ex), privileged: ctx.atLeast(ex.actorRole) }
      : { fact: f, cred: credKey(f), anon: f.canonicalActor === null, privileged: false }
  }
  const tx = indexTx(ctx.graph, ctx.transcript), pick = (id: string): CausalArm | null => {
    const e = getTx(tx, id, ctx.probe.exchangeId)
    return e ? arm(e.fact) : null
  }
  const base = { graph: ctx.graph, tenant: ctx.tenant, pf: arm(ctx.pf), arm }
  const anonOk = (factId?: string): DynamicCheckResult => {
    const id = factId ? byFact.get(factId)?.exchangeId : undefined
    return id ? { ok: true, anonControlId: id } : OK
  }
  if (p.mode === 'minted_capability_escalation') {
    const [privG, memberBase, uB, uA] = [p.privGId, p.memberBaseId, p.uBId, p.uAId].map(pick)
    if (!privG || !memberBase || !uB || !uA) return no('causal_witness_not_found', 'privG, memberBase, uB and uA required')
    const r = assessMintedCapabilityEscalation({ ...base, privG, memberBase, uB, uA })
    return r.ok ? anonOk(r.anonControlFactId) : no(r.rejectedBy, `minted_capability_escalation rejected at ${r.failedStage}`)
  }
  if (p.mode !== 'owner_exclusive_canary_read') return no('invalid_causal_escalation_mode', 'unsupported causal_escalation mode')
  const [ownerSeed, ownerRead, memberDenied] = [p.ownerSeedId, p.ownerReadId, p.memberDeniedId].map(pick)
  if (!ownerSeed || !ownerRead || !memberDenied) return no('causal_witness_not_found', 'ownerSeed, ownerRead and memberDenied required')
  const canary = typeof p.canary === 'string' ? p.canary : ''
  const r = assessOwnerExclusiveCanaryRead({ ...base, ownerSeed, ownerRead, memberDenied, canary })
  if (!r.ok) return no(r.rejectedBy, `owner_exclusive_canary_read rejected at ${r.failedStage}`)
  const alive = resolveAlive(tx, p.memberAliveId, memberDenied.fact, ctx)
  return alive && extractPrincipalSelfIds(alive.fact.responseJson).size === 1
    ? anonOk(r.anonControlFactId) : no('denial_witness_session_unproven', 'post-denial principal-shaped ID-free memberAlive 2xx required')
}
export const validateDynamicPremise = (p: DynamicRolePremise, ctx: DynamicPremiseContext): DynamicCheckResult =>
  p.kind === 'server_page_gate' ? validateServerPageGate(p, ctx)
    : p.kind === 'dynamic_sibling_denial' ? validateDynamicSiblingDenial(p, ctx) : validateCausalEscalation(p, ctx)
const bindsEntity = (f: FactExchange, eid: string): boolean =>
  requestTokens(f).has(eid) || f.objectIds.includes(eid) || collectSubjectIds(f.responseJson).has(eid)
export function verifyDynamicReadback(
  p: DynamicRolePremise, ctx: DynamicPremiseContext, before: Ex, bF: FactExchange, after: Ex, aF: FactExchange, delEffect: boolean,
): DynamicCheckResult {
  if (p.kind === 'causal_escalation' || !bF.isReadOperation || !aF.isReadOperation) {
    return no('readback_operation_mismatch', 'dynamic premise readback requires reads')
  }
  if (delEffect && (bF.canonicalActor === null || bF.canonicalActor !== aF.canonicalActor
    || !distinctPrincipal({ ex: before, fact: bF }, ctx.probe, ctx.pf) || !sameCred({ ex: before, fact: bF }, after, aF))) {
    return no('readback_persona_mismatch', 'delete custody requires one non-attacker readback session')
  }
  if (p.kind === 'server_page_gate') {
    const aSub = normStr(p.actorSubject)
    return aSub && (requestTokens(bF).has(aSub) || requestTokens(aF).has(aSub)) ? no('page_gate_self_mutation', 'readback must be non-self') : OK
  }
  if (p.probeEffectRank === 2 && !delEffect) return no('non_monotonic_sibling_effect_rank', 'rank-2 probe requires durable delete readback')
  if (p.scope === 'same_owner_entity') {
    const eid = normStr(p.entityId)
    return bindsEntity(bF, eid) && (delEffect ? requestTokens(aF).has(eid) : bindsEntity(aF, eid))
      ? OK : no('sibling_entity_not_bound_by_probe', 'before/after readback must bind entity E')
  }
  const own = getTx(indexTx(ctx.graph, ctx.transcript), p.ownerSibId, ctx.probe.exchangeId)
  if (!own) return no('sibling_not_collection_read_gate', 'ownerSib required for collection readback')
  const existing = findExistingCollectionTarget(own.fact, ctx, normStr(p.actorSubject), p.probeEffectRank, p.sharedScopeIds, p.entityId)
  const sameOwnerSession = !isAnonExchange(before) && !isAnonExchange(after) && ctx.atLeast(after.actorRole)
    && distinctPrincipal({ ex: after, fact: aF }, ctx.probe, ctx.pf)
    && bF.canonicalActor === aF.canonicalActor && sameCred({ ex: before, fact: bF }, after, aF)
  if (delEffect) {
    const delBound = existing !== null && bindsEntity(bF, existing)
      && collectResponsePrimaryIds(bF.responseJson).has(existing) && requestTokens(aF).has(existing)
    return sameOwnerSession && delBound
      ? OK : no('sibling_not_collection_read_gate', 'delete readback must be same owner session binding deleted item primary id')
  }
  const sameCol = bF.operationKey === own.fact.operationKey && sameConcreteTarget(bF, own.fact)
    && aF.operationKey === own.fact.operationKey && sameConcreteTarget(aF, own.fact)
  const itemBound = existing !== null
    && collectCollectionItemPrimaryIds(bF.responseJson).has(existing)
    && collectCollectionItemPrimaryIds(aF.responseJson).has(existing)
  return sameOwnerSession && sameCol && itemBound
    ? OK : no('sibling_not_collection_read_gate', 'before/after readback must be same owner session on gated collection binding item primary id')
}
