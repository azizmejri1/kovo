/**
 * C32-W0-K1 dynamic intra-tenant RBAC premise validators: pure, sync, deterministic,
 * zero-regex, zero-wordlist, fail-closed directly over the host EvidenceFactGraph.
 */
import { classifyNextActionResponse, decodeNextFlightPayload } from '../../core/http/next-flight.ts'
import { hasPublicAccessVeto, isHttp2xx, isObjectIdKey, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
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
export type DynamicRolePremise = ServerPageGatePremise | DynamicSiblingDenialPremise
export interface DynamicPremiseContext {
  readonly graph: EvidenceFactGraph; readonly transcript: readonly Ex[]; readonly probe: Ex
  readonly pf: FactExchange; readonly tenant: string; readonly atLeast: (role: string | null) => boolean
}
export type DynamicCheckResult = { readonly ok: true } | { readonly ok: false; readonly code: string; readonly reason: string }
interface TxEntry { readonly ex: Ex; readonly fact: FactExchange }

const OK: DynamicCheckResult = Object.freeze({ ok: true })
const no = (code: string, reason: string): DynamicCheckResult => ({ ok: false, code, reason })
const BASE_URL = 'http://kernel.invalid'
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
function normPath(p: string): string {
  let e = p.length; while (e > 1 && p[e - 1] === '/') e -= 1
  return p.slice(0, e).toLowerCase() || '/'
}
function redirectDiffers(raw: string, srcPath: string, origin: string): boolean {
  const low = raw.trim().toLowerCase()
  const clean = low.endsWith(';replace') ? raw.trim().slice(0, -8).trim() : low.endsWith(';push') ? raw.trim().slice(0, -5).trim() : raw.trim()
  if (!clean) return false
  const base = origin || BASE_URL
  try {
    const t = new URL(clean, base), s = new URL(srcPath, base)
    return t.origin.toLowerCase() !== s.origin.toLowerCase() || normPath(t.pathname) !== normPath(s.pathname)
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
function isStrictAuthzDenial(f: FactExchange): boolean {
  const out = foldOutcome(f)
  return out.kind === 'forbidden' && (out.source === 'wire' || (!f.isSubstantive && f.hasTypedDenialError))
}
function verifyAlive(tx: ReadonlyMap<string, TxEntry | null>, id: string, denied: FactExchange, ctx: DynamicPremiseContext): boolean {
  const a = getTx(tx, id, ctx.probe.exchangeId)
  if (!a || a.fact.exchangeId === denied.exchangeId || a.fact.seq <= denied.seq) return false
  if (a.fact.operationKey === ctx.pf.operationKey || a.fact.origin !== ctx.pf.origin || isAnonExchange(a.ex)) return false
  if (a.fact.tenant !== ctx.tenant || a.fact.canonicalActor !== ctx.pf.canonicalActor || !sameCred(a, ctx.probe, ctx.pf)) return false
  if (hasRedirHdr(a.fact) || !outcomeIsOk(foldOutcome(a.fact)) || !isOk2xx(a.fact)) return false
  return hasPublicAccessVeto(ctx.graph, { probeExchangeId: a.fact.exchangeId }).ok
}
const wireMinRank = (f: FactExchange): DynamicEffectRank => (f.method === 'DELETE' ? 2 : f.isReadOperation ? 0 : 1)
function pathSegs(raw: string): string[] {
  const q = raw.indexOf('?'), h = raw.indexOf('#'), cut = q >= 0 && h >= 0 ? Math.min(q, h) : q >= 0 ? q : h >= 0 ? h : raw.length
  const out: string[] = []
  for (const s of raw.slice(0, cut).split('/')) {
    if (!s) continue
    try { out.push(decodeURIComponent(s).trim().toLowerCase()) } catch { out.push(s.trim().toLowerCase()) }
  }
  return out
}
const isParam = (s: string): boolean => s.startsWith(':') || (s.startsWith('{') && s.endsWith('}'))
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
    if (st.length === 1 && pt.length > 1 && mod.length < 2) return false
    return st.every((seg, i) => seg === pt[i] && sc[i] === pc[i])
  }
  if (sib.transport === 'trpc') {
    const sd = sib.opId.lastIndexOf('.'), pd = pf.opId.lastIndexOf('.')
    if (sd > 0 && pd > 0 && sib.opId.slice(0, sd).toLowerCase() === pf.opId.slice(0, pd).toLowerCase()) return true
  }
  const ml = mod.toLowerCase()
  if (mod.length < 2 || ml === normPath(sib.pathTemplate) || ml === sib.transport || mod.startsWith('/')) return false
  if (sib.transport === 'next-action' && !samePathAndQuery(sib, pf)) return false
  return mod.includes('/') ? mod.includes('.') : sib.opId.toLowerCase().includes(ml) && pf.opId.toLowerCase().includes(ml)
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
function validateServerPageGate(p: ServerPageGatePremise, ctx: DynamicPremiseContext): DynamicCheckResult {
  if (p.routeExclusiveVerified !== true) return no('unverified_role_restriction_premise', 'routeExclusiveVerified: true required')
  if (ctx.pf.isReadOperation) return no('page_gate_probe_is_read', 'server_page_gate requires non-read probe')
  const aSub = normStr(p.actorSubject), tSub = normStr(p.targetSubject)
  if (aSub && (aSub === tSub || requestTokens(ctx.pf).has(aSub))) return no('page_gate_self_mutation', 'server_page_gate forbids self-mutation')
  const tx = indexTx(ctx.graph, ctx.transcript), own = getTx(tx, p.ownerPageId, ctx.probe.exchangeId)
  if (!own || !own.fact.isReadOperation || !samePathAndQuery(own.fact, ctx.pf) || isAnonExchange(own.ex) || own.fact.tenant !== ctx.tenant
    || !ctx.atLeast(own.ex.actorRole) || !distinctPrincipal(own, ctx.probe, ctx.pf) || hasRedirHdr(own.fact)
    || !outcomeIsOk(foldOutcome(own.fact)) || !isSubstantiveSuccess(own.fact)) {
    return no('page_gate_owner_not_ok', 'ownerPage must be substantive non-redirect 200 on probe route')
  }
  const mem = getTx(tx, p.memberDeniedPageId, ctx.probe.exchangeId)
  if (!mem || mem.ex.exchangeId === own.ex.exchangeId || !mem.fact.isReadOperation || !samePathAndQuery(mem.fact, ctx.pf)
    || isAnonExchange(mem.ex) || mem.fact.tenant !== ctx.tenant || mem.fact.canonicalActor !== ctx.pf.canonicalActor
    || !sameCred(mem, ctx.probe, ctx.pf) || !isPageGateDenied(mem.fact)) {
    return no('page_gate_member_not_denied', 'memberDeniedPage must be server-denied on probe route')
  }
  return verifyAlive(tx, p.memberAliveId, mem.fact, ctx) ? OK : no('denial_witness_session_unproven', 'post-denial memberAlive 2xx required')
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
    || canonicalBodyText(own.ex.requestBody) !== canonicalBodyText(mem.ex.requestBody)) {
    return no('sibling_witness_target_mismatch', 'ownerSib and memberSib must be ONF-identical and distinct from probe')
  }
  if (isAnonExchange(own.ex) || own.fact.tenant !== ctx.tenant || !ctx.atLeast(own.ex.actorRole)
    || !distinctPrincipal(own, ctx.probe, ctx.pf) || !outcomeIsOk(foldOutcome(own.fact)) || !isSubstantiveSuccess(own.fact)) {
    return no('sibling_owner_not_ok', 'ownerSib must be substantive 2xx by privileged same-tenant actor')
  }
  if (isAnonExchange(mem.ex) || mem.fact.tenant !== ctx.tenant || mem.fact.canonicalActor !== ctx.pf.canonicalActor
    || !sameCred(mem, ctx.probe, ctx.pf) || !isStrictAuthzDenial(mem.fact)) {
    return no('sibling_witness_not_authz_denied', 'memberSib must be strict 403 or 200 typed FORBIDDEN')
  }
  if (!verifyAlive(tx, p.memberAliveId, mem.fact, ctx)) return no('denial_witness_session_unproven', 'post-denial memberAlive 2xx required')
  if (p.scope === 'collection_read_gate' && (!mem.fact.isReadOperation || !own.fact.isReadOperation)) {
    return no('sibling_not_collection_read_gate', 'collection_read_gate requires read sibling')
  }
  const effSib = Math.max(p.sibEffectRank, wireMinRank(mem.fact))
  if ((mem.fact.isReadOperation && p.sibEffectRank !== 0) || (!mem.fact.isReadOperation && p.sibEffectRank === 0)) {
    return no('non_monotonic_sibling_effect_rank', 'sibEffectRank contradicts sibling operation class')
  }
  if (p.scope === 'same_owner_entity') {
    const eid = normStr(p.entityId), aSub = normStr(p.actorSubject)
    if (eid.length < 2 || eid.length > 128 || eid === ctx.tenant || eid === normStr(ctx.pf.canonicalActor)
      || eid === normStr(ctx.probe.actorPersona) || (aSub && (eid === aSub || requestTokens(ctx.pf).has(aSub)))
      || !requestTokens(mem.fact).has(eid) || !requestTokens(ctx.pf).has(eid) || entityCreatedByAttacker(ctx, eid)) {
      return no('sibling_entity_not_bound_by_probe', 'owner entity E must be bound by both memberSib and probe')
    }
    return effSib <= p.probeEffectRank ? OK : no('non_monotonic_sibling_effect_rank', 'sibling effect rank exceeds probe effect rank')
  }
  if (p.scope === 'collection_read_gate') {
    return effSib === 0 && isIdFreeCollectionRead(mem.fact, ctx.pf, ctx.tenant, p.sharedScopeIds) && sharesNarrowRouter(mem.fact, ctx.pf, p.routeModuleId)
      ? OK : no('sibling_not_collection_read_gate', 'collection_read_gate requires ID-free read on shared narrow router')
  }
  return no('invalid_dynamic_sibling_scope', 'unsupported dynamic_sibling_denial scope')
}
export const isDynamicDeleteProbe = (p: { readonly kind: string; readonly probeEffectRank?: number }, pf: FactExchange): boolean =>
  p.kind === 'dynamic_sibling_denial' ? p.probeEffectRank === 2 : p.kind === 'server_page_gate' && (p.probeEffectRank === 2 || pf.method === 'DELETE')
export const validateDynamicPremise = (p: DynamicRolePremise, ctx: DynamicPremiseContext): DynamicCheckResult =>
  p.kind === 'server_page_gate' ? validateServerPageGate(p, ctx) : validateDynamicSiblingDenial(p, ctx)
const bindsEntity = (f: FactExchange, eid: string): boolean =>
  requestTokens(f).has(eid) || f.objectIds.includes(eid) || collectSubjectIds(f.responseJson).has(eid)
export function verifyDynamicReadback(
  p: DynamicRolePremise, ctx: DynamicPremiseContext, before: Ex, bF: FactExchange, after: Ex, aF: FactExchange, delEffect: boolean,
): DynamicCheckResult {
  if (!bF.isReadOperation || !aF.isReadOperation) return no('readback_operation_mismatch', 'dynamic premise readback requires reads')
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
  return own && !isAnonExchange(after) && ctx.atLeast(after.actorRole) && distinctPrincipal({ ex: after, fact: aF }, ctx.probe, ctx.pf)
    && bF.canonicalActor === aF.canonicalActor && aF.operationKey === own.fact.operationKey && sameConcreteTarget(aF, own.fact)
    ? OK : no('sibling_not_collection_read_gate', 'afterRead must be owner read of the gated collection')
}
