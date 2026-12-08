/**
 * V10-P2 intra-tenant RBAC/BFLA oracle: pure, sync, fail-closed. Peer-tenant denial is
 * isolation, not role restriction; needs premise, privileged control, state proof.
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasPublicAccessVeto, hasReflectionInRequest, isAuthDenied, isHttp2xx, isHttpAuthDenied,
  isNotFoundOutcome, isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  ROLE_FIELD_RE, assessCapabilityDominance, buildCapabilityLattice, collectSubjectIds, containsToken, credKey, credPair, evaluateSuperiorTargetMutation,
  extractBoundRole, extractTargetHint, findFieldValue, hasFieldWithMarker, intraTenantRoleRank, isBenignFieldOnlyPatch, isGraphqlNullDelete,
  isNonSelfLatticeSubject, markerSwapLeaves, pathHasSegment, probeRequestedRole, readBflaStatesMatch, sameResourceRouter, samePathAndQuery, serializedState,
} from './intra-tenant-rbac-helpers.ts'
import {
  isDynamicDeleteProbe, isDynamicRolePremise, validateDynamicPremise, verifyDynamicReadback,
  type DynamicPremiseContext, type DynamicRolePremise,
} from './intra-tenant-rbac-premises.ts'
export type {
  CausalEscalationPremise, DynamicEffectRank, DynamicRolePremise, DynamicSiblingDenialPremise, DynamicSiblingScope, ServerPageGatePremise,
} from './intra-tenant-rbac-premises.ts'
import { disposableTwinProbe, evaluateDisposableTwin, twinReadbackBound } from './intra-tenant-rbac-twin.ts'
import {
  buildOracleFactGraph, canonicalBodyText, isAnonExchange, isDeniedOrNotFoundFact, isNamedTenant,
  normStr, oracleFactId, requestContainsLiteral, sameConcreteTarget,
} from './tenancy-visibility.ts'

export type RoleDefiningEffectKind =
  | 'role_change' | 'owner_invite_or_remove' | 'billing_change'
  | 'org_delete' | 'sso_config_change' | 'api_key_rotation'
const LATTICE = Object.freeze({
  role_change: 1, permission_change: 1, api_key_mint: 1, mfa_or_reauth_factor: 1, member_privilege: 1, user_delete: 1, sso_config: 1,
  tenant_resource_admin: 1 })
type LatticeEffect = keyof typeof LATTICE
type PremiseBase = { readonly hostVerified: boolean; readonly operationKey: string; readonly opId?: string; readonly requiredRole: string }
export type IntraTenantRolePremise = (PremiseBase & (
  | { readonly kind: 'whitebox_guard'; readonly file: string; readonly line: number; readonly symbol: string; readonly guardPattern: string
      readonly scope: 'target' | 'sibling' | 'route'; readonly routeTemplate?: string
      readonly effectKind?: RoleDefiningEffectKind | LatticeEffect; readonly targetSubject?: string; readonly actorSubject?: string }
  | { readonly kind: 'schema_role_annotation'; readonly schemaRef: string; readonly operationRef: string; readonly annotation: string }
  | { readonly kind: 'role_defining_mutation'; readonly effectKind: RoleDefiningEffectKind; readonly changedField: string }))
  | DynamicRolePremise
export interface IntraTenantRbacExchange {
  readonly exchangeId: string; readonly seq?: number; readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>; readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown; readonly status: number; readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string; readonly responseJson?: unknown
  readonly actorPersona: string | null; readonly actorTenant: string | null; readonly actorRole: string | null
  readonly credentialFingerprint?: string | null
}
type Ex = IntraTenantRbacExchange
export interface IntraTenantRbacInput {
  readonly probeExchange: Ex; readonly premise?: IntraTenantRolePremise | null; readonly privilegedControlExchange?: Ex
  readonly beforeReadExchange?: Ex; readonly afterReadExchange?: Ex
  /** Optional sibling unlock pair (403 -> 2xx). */
  readonly capabilityUnlockBeforeExchange?: Ex; readonly capabilityUnlockAfterExchange?: Ex
  readonly controlExchanges?: readonly Ex[]; readonly anonExchanges?: readonly Ex[]
  /** Host-complete transcript; targetTenant = probe tenant. */
  readonly transcript?: readonly Ex[]; readonly targetTenant?: string
  /** Host-minted marker + field showing it post-mutation. */
  readonly readbackMarker?: string; readonly readbackField?: string
}
export interface IntraTenantRbacVerdict {
  readonly confirmed: boolean; readonly oracleId: 'intra_tenant_rbac_bfla'
  readonly transport: ProtocolTransport | 'unknown'; readonly operationKey: string | null
  readonly rejectedBy: string | null; readonly reason: string
  readonly evidence: {
    readonly tenant: string | null; readonly actorRole: string | null; readonly requiredRole: string | null
    readonly premiseKind: IntraTenantRolePremise['kind'] | null; readonly readbackVerified: boolean; readonly anonControlId: string | null
  }
}

const GLOBAL_TENANTS: ReadonlySet<string> = new Set(['global', 'system', 'default', 'all', '*'])
const EFFECT_FIELD_RE: Readonly<Record<RoleDefiningEffectKind, RegExp>> = Object.freeze({
  role_change: /role/i, owner_invite_or_remove: /(?:owner|member|collaborat|invite|membership)/i,
  billing_change: /(?:plan|billing|invoice|payment|subscription|seat)/i, org_delete: /(?:org|deleted|deletion)/i,
  sso_config_change: /(?:sso|saml|oidc|idp|config)/i, api_key_rotation: /(?:key|token|secret|credential|rotat)/i,
})
const ROLE_DEFINING_KINDS: ReadonlySet<string> = new Set(Object.keys(EFFECT_FIELD_RE))
const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/
const NO_ROLE_RE = /^(?:|unknown|none|null|undefined)$/
/** C10: sibling-unlocking effects. */
const UNLOCK_EFFECTS: ReadonlySet<string> = new Set(['role_change', 'owner_invite_or_remove', 'billing_change'])
const isOk = (f: FactExchange): boolean => f.semanticOutcome === 'ok' && !f.hasTypedDenialError
const isOk2xx = (f: FactExchange): boolean => isHttp2xx(f.status) && isOk(f)
const seqOrdered = (a: Ex, b: Ex): boolean =>
  typeof a.seq !== 'number' || typeof b.seq !== 'number' || a.seq < b.seq
function findInterveningMutationId(graph: EvidenceFactGraph, transcript: readonly Ex[], start: Ex, end: Ex, excludedKeys: ReadonlySet<string>): string | null {
  const tKeys = new Set(transcript.map(oracleFactId))
  for (const mut of graph.interveningMutations) {
    if (!tKeys.has(mut.exchangeId) || excludedKeys.has(mut.exchangeId)) continue
    if (typeof start.seq === 'number' && typeof end.seq === 'number' && (mut.seq <= start.seq || mut.seq >= end.seq)) continue
    const f = graph.exchangesById.get(mut.exchangeId)
    if (f && !f.isReadOperation && isOk(f)) return mut.exchangeId
  }
  return null
}
function hasCrossTenantDenial(graph: EvidenceFactGraph, controls: readonly Ex[], probeTenant: string, probeOpKey: string): boolean {
  for (const c of controls) {
    const ct = normStr(c.actorTenant)
    if (!isNamedTenant(ct) || ct === probeTenant) continue
    const cFact = graph.exchangesById.get(oracleFactId(c))
    if (cFact && cFact.operationKey === probeOpKey && isDeniedOrNotFoundFact(cFact)) return true
  }
  return false
}

const no = (code: string, reason: string) => ({ ok: false as const, code, reason })
function validatePremise(
  premise: IntraTenantRolePremise | null | undefined, below: (role: string) => boolean, pf: FactExchange,
  dynCtx: (reqRole: string) => DynamicPremiseContext,
): { ok: true; requiredRole: string; anonControlId?: string } | { ok: false; code: string; reason: string } {
  if (!premise || typeof premise !== 'object') return no('missing_role_restriction_premise', 'explicit role premise required')
  if (premise.hostVerified !== true) return no('unverified_role_restriction_premise', 'hostVerified: true required')
  if (premise.operationKey !== pf.operationKey || (premise.opId !== undefined && premise.opId !== pf.opId)) {
    return no('premise_operation_mismatch', 'premise operationKey/opId mismatch')
  }
  const reqRole = normStr(premise.requiredRole)
  if (!reqRole || !below(reqRole)) return no('actor_role_not_below_required', `actor not below ${reqRole}`)
  if (premise.kind === 'whitebox_guard') {
    // C20-M1: sibling = lattice write on a non-self subject; C21: `route` (router guard) only for tenant_resource_admin.
    const tra = premise.effectKind === 'tenant_resource_admin'
    const sib = (premise.scope === 'sibling' || (tra && premise.scope === 'route')) && Object.hasOwn(LATTICE, premise.effectKind!)
      && !pf.isReadOperation && isNonSelfLatticeSubject(pf, premise.targetSubject, premise.actorSubject)
      && (!tra || (intraTenantRoleRank(reqRole) >= 3 && sameResourceRouter(premise.routeTemplate, pf, premise.targetSubject, premise.scope)))
    if (!premise.file.trim() || !Number.isInteger(premise.line) || premise.line <= 0 || !premise.symbol.trim()
      || (premise.scope !== 'target' && !sib) || !containsToken(premise.guardPattern, reqRole)
      || (!sib && premise.routeTemplate !== undefined && premise.routeTemplate !== pf.pathTemplate)
      || (!sib && premise.effectKind !== undefined && (!ROLE_DEFINING_KINDS.has(premise.effectKind) || pf.isReadOperation))) {
      return no('invalid_whitebox_guard_premise', 'guard must bind target route and role')
    }
  } else if (premise.kind === 'schema_role_annotation') {
    if (!premise.schemaRef.trim() || !premise.annotation.trim() || !containsToken(premise.annotation, reqRole)
      || (premise.operationRef !== pf.opId && premise.operationRef !== pf.operationKey)) {
      return no('invalid_schema_role_premise', 'schema annotation must name role and op')
    }
  } else if (premise.kind === 'role_defining_mutation') {
    if (!ROLE_DEFINING_KINDS.has(premise.effectKind) || pf.isReadOperation || !premise.changedField.trim()
      || !EFFECT_FIELD_RE[premise.effectKind].test(premise.changedField)) {
      return no('invalid_role_defining_mutation_premise', 'effectKind/changedField mismatch')
    }
  } else if (isDynamicRolePremise(premise)) {
    const r = validateDynamicPremise(premise, dynCtx(reqRole))
    return r.ok ? { ...r, requiredRole: reqRole } : r
  } else return no('unknown_premise_kind', 'unsupported premise kind')
  return { ok: true, requiredRole: reqRole }
}

/** R3-05: non-REST mutation control equal to the probe modulo its host-marker leaves (shared with host parity). */
export function markerSwapControl(cf: FactExchange, pf: FactExchange, marker: string | undefined): boolean {
  if (!marker || !HOST_MARKER_RE.test(marker) || pf.transport === 'rest' || cf.transport !== pf.transport) return false
  if (pf.isReadOperation || cf.isReadOperation || cf.origin !== pf.origin || cf.method !== pf.method) return false
  if (cf.operationKey !== pf.operationKey || cf.pathAndQuery !== pf.pathAndQuery || hasReflectionInRequest(cf, marker)) return false
  return requestContainsLiteral(pf, marker) && markerSwapLeaves(pf.requestJson, cf.requestJson, marker, 0) > 0
}

type PrivRes = { readonly err: string | null; readonly usedPeerControl: boolean; readonly twin?: { targetId: string; privId: string } }
function verifyPrivilegedControl(
  graph: EvidenceFactGraph, priv: Ex | undefined, probe: Ex, before: Ex | undefined,
  pf: FactExchange, tenant: string, atLeast: (role: string | null) => boolean, allowPeerOrgDelete: boolean,
  twin: (f: FactExchange) => boolean, allowTwin: boolean,
): PrivRes {
  const bad = (err: string) => ({ err, usedPeerControl: false })
  if (!priv) return bad('missing_privileged_control')
  const privTenant = normStr(priv.actorTenant), sameTenant = privTenant === tenant
  const peerOk = allowPeerOrgDelete && !sameTenant && isNamedTenant(privTenant) && !GLOBAL_TENANTS.has(privTenant)
  if (isAnonExchange(priv) || (!sameTenant && !peerOk)) return bad('invalid_privileged_control')
  if (NO_ROLE_RE.test(normStr(priv.actorRole))) return bad('missing_principal_role')
  if (normStr(priv.actorPersona) === normStr(probe.actorPersona) || !atLeast(priv.actorRole)) {
    return bad('invalid_privileged_control')
  }
  if (typeof priv.seq !== 'number' || typeof probe.seq !== 'number' || priv.seq >= probe.seq) return bad('invalid_privileged_control')
  if (before !== undefined && (typeof before.seq !== 'number' || priv.seq >= before.seq)) return bad('privileged_control_not_before_readback')
  const privF = graph.exchangesById.get(oracleFactId(priv))
  if (!privF) return bad('invalid_privileged_control')
  // C10: same fingerprint or credential headers.
  const fa = normStr(priv.credentialFingerprint), k = credKey(privF)
  if ((fa && fa === normStr(probe.credentialFingerprint)) || (k && k === credKey(pf))) {
    return bad('same_principal_credential_fingerprint')
  }
  // C26-W2 / R3-05 F6: a distinct-entity REST DELETE or RPC mutation control (plain premise) must be an attested twin.
  const dt = allowTwin && sameTenant && disposableTwinProbe(pf) && !sameConcreteTarget(privF, pf) && !twin(privF)
    ? evaluateDisposableTwin(graph, priv, privF, probe, pf, tenant) : null
  // A non-twin-shaped RPC control keeps the legacy same-target verdict code.
  if (dt && !dt.ok) return bad(pf.transport !== 'rest' && dt.code === 'disposable_twin_operation_mismatch' ? 'invalid_privileged_control' : dt.code)
  const sameTarget = dt !== null || (sameTenant ? sameConcreteTarget(privF, pf) || twin(privF)
    : privF.origin === pf.origin && privF.operationKey === pf.operationKey)
  if (!sameTarget) {
    return bad('invalid_privileged_control')
  }
  return isOk2xx(privF) ? { err: null, usedPeerControl: !sameTenant, ...(dt?.ok ? { twin: dt } : {}) } : bad('invalid_privileged_control')
}

/** Intra-tenant RBAC/BFLA proof (member runs owner-only op). */
export function evaluateIntraTenantRbac(input: IntraTenantRbacInput): IntraTenantRbacVerdict {
  const mk = (confirmed: boolean, rejectedBy: string | null, reason: string, transport: ProtocolTransport | 'unknown' = 'unknown',
    operationKey: string | null = null, ev?: Partial<IntraTenantRbacVerdict['evidence']>): IntraTenantRbacVerdict => ({
    confirmed, oracleId: 'intra_tenant_rbac_bfla', transport, operationKey, rejectedBy, reason,
    evidence: { tenant: ev?.tenant ?? null, actorRole: ev?.actorRole ?? null, requiredRole: ev?.requiredRole ?? null,
      premiseKind: ev?.premiseKind ?? null, readbackVerified: ev?.readbackVerified ?? false, anonControlId: ev?.anonControlId ?? null },
  })

  if (!input || typeof input !== 'object' || !input.probeExchange) return mk(false, 'invalid_input', 'invalid_input: probeExchange required')
  const probe = input.probeExchange, probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const tenant = normStr(probe.actorTenant), actorRole = normStr(probe.actorRole), actorRank = intraTenantRoleRank(actorRole)
  const fail = (code: string, msg: string, ev?: Partial<IntraTenantRbacVerdict['evidence']>): IntraTenantRbacVerdict =>
    mk(false, code, msg.startsWith(code) ? msg : `${code}: ${msg}`, probeFact0.transport, probeFact0.operationKey, ev)
  if (isAnonExchange(probe) || !isNamedTenant(tenant) || NO_ROLE_RE.test(actorRole)) {
    return fail('invalid_actor_attribution', 'authenticated same-tenant actor required', { tenant: tenant || null, actorRole: actorRole || null })
  }
  const all = [probe, ...[input.beforeReadExchange, input.afterReadExchange, input.capabilityUnlockBeforeExchange,
    input.capabilityUnlockAfterExchange, input.privilegedControlExchange].flatMap(x => (x ? [x] : [])), ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []), ...(input.transcript ?? [])]
  if (all.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq))) return fail('missing_exchange_sequence', 'numeric seq required')
  if (!Array.isArray(input.transcript)) return fail('missing_host_transcript', 'host-complete transcript required')
  const graph = buildOracleFactGraph(all)
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'transcript integrity failed')
  const probeKey = oracleFactId(probe), probeFact = graph.exchangesById.get(probeKey)!
  const controls = [...(input.controlExchanges ?? []), ...(input.anonExchanges ?? []), ...input.transcript]
  // K3: pre-probe lattice; required-role holder below actor vetoes.
  const lat = buildCapabilityLattice(graph.exchanges.filter(f => f.seq < probeFact.seq)), actor = probeFact.canonicalActor ?? ''
  const holders = (r: string) => graph.exchanges.flatMap(f => (f.tenant === tenant && f.role === r && f.canonicalActor ? [f.canonicalActor] : []))
  const dom = (lo: string, hi: string) => assessCapabilityDominance(lat, tenant, lo, hi)
  const over = (r: string) => holders(r).some(h => h !== actor && dom(actor, h))
  const ord = (r: string, k = intraTenantRoleRank(r)) => (actorRank < 0 || k < 0 ? over(r) : actorRank < k)
  const below = (r: string) => r !== actorRole && !holders(r).some(h => dom(h, actor)) && ord(r)
  const atLeastFor = (reqRole: string) => {
    const k = intraTenantRoleRank(reqRole)
    return (r: string | null) => normStr(r) === reqRole || (k >= 0 && intraTenantRoleRank(r) >= k)
  }
  const dynCtx = (reqRole: string): DynamicPremiseContext => ({
    graph, transcript: input.transcript!, probe, pf: probeFact, tenant, atLeast: atLeastFor(reqRole), below,
    privControlKey: input.privilegedControlExchange ? oracleFactId(input.privilegedControlExchange) : null,
  })
  const prem = validatePremise(input.premise, below, probeFact, dynCtx)
  if (!prem.ok) {
    const crossOnly = input.premise?.hostVerified !== true
      && (prem.code === 'missing_role_restriction_premise' || prem.code === 'unverified_role_restriction_premise')
      && hasCrossTenantDenial(graph, controls, tenant, probeFact.operationKey)
    return fail(crossOnly ? 'cross_tenant_denial_not_role_premise' : prem.code,
      crossOnly ? 'cross-tenant denial is not a role premise' : prem.reason,
      { tenant, actorRole, premiseKind: input.premise?.kind ?? null })
  }
  const premiseKind = input.premise!.kind, eff = (input.premise as { effectKind?: string }).effectKind
  const isDynPremise = premiseKind === 'server_page_gate' || premiseKind === 'dynamic_sibling_denial'
  const evBase = { tenant, actorRole, requiredRole: prem.requiredRole, premiseKind }
  if (!input.targetTenant) return fail('missing_target_tenant_binding', 'targetTenant required', evBase)
  if (normStr(input.targetTenant) !== tenant) return fail('target_tenant_mismatch', 'target tenant mismatch', evBase)
  const msg = `Confirmed intra-tenant RBAC/BFLA (${actorRole} < ${prem.requiredRole} in ${tenant})`
    + ` via ${premiseKind} on ${probeFact.operationKey}`
  // C32 Tier 3: the lattice causal core already bound gate, denial, effect, unlock and anon control.
  if (premiseKind === 'causal_escalation') {
    const anonControlId = prem.anonControlId ?? null
    return mk(true, null, msg, probeFact.transport, probeFact.operationKey, { ...evBase, readbackVerified: true, anonControlId })
  }
  const isOrgDelete = (premiseKind === 'role_defining_mutation' || premiseKind === 'whitebox_guard')
    && input.premise!.hostVerified === true && eff === 'org_delete' && !probeFact.isReadOperation
  const windowBefore = input.capabilityUnlockBeforeExchange ?? input.beforeReadExchange
  const rr = intraTenantRoleRank(prem.requiredRole), mark = input.readbackMarker
  const deleteEffectProbe = isOrgDelete || (premiseKind === 'role_defining_mutation' && eff === 'owner_invite_or_remove')
  // R3-05: marker-swap twin (never delete effects) only while no non-probe exchange carries the host marker.
  const twin = (f: FactExchange) => !deleteEffectProbe && markerSwapControl(f, probeFact, mark)
    && !graph.exchanges.some(g => g.exchangeId !== probeKey && hasReflectionInRequest(g, mark!))
  const privRes = verifyPrivilegedControl(graph, input.privilegedControlExchange, probe, windowBefore, probeFact, tenant,
    atLeastFor(prem.requiredRole), isOrgDelete, twin, !deleteEffectProbe && !eff)
  if (privRes.err) return fail(privRes.err, 'privileged control invalid', evBase)
  const usedPeerControl = privRes.usedPeerControl, dTwin = privRes.twin
  // C26-W2: a disposable-twin control proves the probe only through delete custody on its own minted target.
  const dynDel = isDynamicDeleteProbe(input.premise!, probeFact)
  const delProbe = deleteEffectProbe || dTwin !== undefined || dynDel
  if (!isOk(probeFact)) return fail('probe_not_ok', `probe "${probeFact.semanticOutcome}"`, evBase)

  const allAnon = [...(input.anonExchanges ?? []), ...(input.controlExchanges ?? []).filter(isAnonExchange), ...input.transcript.filter(isAnonExchange)]
  // R3-05 N7: anon denial must be ordered with the probe.
  const anonControlSeqOk = (cand: Ex): boolean => {
    if (typeof cand.seq !== 'number' || typeof probe.seq !== 'number') return false
    if (!delProbe) return probe.seq < cand.seq
    const beforeSeq = windowBefore?.seq
    return typeof beforeSeq === 'number' && beforeSeq < cand.seq && cand.seq < probe.seq
  }
  const pubVeto = hasPublicAccessVeto(graph, { probeExchangeId: probeKey })
  if (!pubVeto.ok) return fail('public_operation_veto', `anonymous public access veto (${pubVeto.rejectedBy})`, evBase)
  let anonControlId: string | null = null
  const seenAnon = new Set<string>()
  for (const anon of allAnon) {
    const aKey = oracleFactId(anon)
    if (seenAnon.has(aKey) || aKey === probeKey) continue
    seenAnon.add(aKey)
    const aFact = graph.exchangesById.get(aKey)
    if (!aFact) continue
    if (!probeFact.isReadOperation && isOk2xx(aFact) && aFact.operationKey === probeFact.operationKey) {
      return fail('public_operation_veto', `anonymous ${anon.exchangeId} succeeded on overlapping op`, evBase)
    }
    if (!anonControlId && aFact.operationKey === probeFact.operationKey && (sameConcreteTarget(aFact, probeFact) || twin(aFact))
      && isDeniedOrNotFoundFact(aFact) && anonControlSeqOk(anon)) anonControlId = anon.exchangeId
  }
  if (!anonControlId) return fail('missing_anon_denied_control', `no denied anonymous control on the probed object for ${probeFact.operationKey}`, evBase)

  let readbackVerified = false
  if (!probeFact.isReadOperation) {
    const evRb = { ...evBase, anonControlId }
    if (eff === 'tenant_resource_admin') {
      // C21: shared tenant resource state = host-marker readback bound to the non-self subject, never the actor's own rows.
      const { targetSubject: ts = '', actorSubject: as = '' } = input.premise as { targetSubject?: string; actorSubject?: string }
      const unbound = (x: Ex | undefined) => {
        const f = x && graph.exchangesById.get(oracleFactId(x))
        return !f || !f.isReadOperation || !requestContainsLiteral(f, ts) || requestContainsLiteral(f, as)
      }
      if (!HOST_MARKER_RE.test(input.readbackMarker ?? '') || unbound(input.beforeReadExchange) || unbound(input.afterReadExchange)) {
        return fail('tenant_resource_readback_unbound', 'marker readback must bind the shared resource subject', evRb)
      }
    }
    const peerFail = () => fail('peer_privileged_control_requires_delete_effect', 'peer control needs delete proof', evRb)
    const hasExplicitUnlock = input.capabilityUnlockBeforeExchange !== undefined || input.capabilityUnlockAfterExchange !== undefined
    const allowEnumOrUnlock = !input.readbackMarker?.trim() && (premiseKind === 'role_defining_mutation' || premiseKind === 'whitebox_guard')
    const checkUnlock = (uB: Ex, uA: Ex): IntraTenantRbacVerdict | null => {
      if (isAnonExchange(uB) || isAnonExchange(uA) || normStr(uB.actorTenant) !== tenant || normStr(uA.actorTenant) !== tenant) {
        return fail('readback_tenant_mismatch', 'unlock tenant mismatch', evRb)
      }
      const tgt = normStr(uB.actorPersona)
      if (!UNLOCK_EFFECTS.has(eff ?? '')) return fail('capability_unlock_effect_unbound', 'unlock needs capability effect', evRb)
      const ubK = oracleFactId(uB), uaK = oracleFactId(uA), noMid = new Set([ubK, probeKey, uaK])
      const ubF = graph.exchangesById.get(ubK)!, uaF = graph.exchangesById.get(uaK)!, cB = credPair(ubF), cA = credPair(uaF), cP = credPair(probeFact)
      const same = (x: typeof cA) => x.auth === cA.auth && x.cookie === cA.cookie, anyC = cB.hasCred || cA.hasCred, sameC = same(cB)
      if (tgt !== normStr(probe.actorPersona) && (eff === 'role_change' || eff === 'owner_invite_or_remove')) {
        // K3: one non-actor target session; 401 = session loss.
        if (uaF.status === 401 || !sameC || (cP.hasCred && same(cP))) {
          return fail('capability_unlock_credential_mismatch', 'target cred mismatch', evRb)
        }
        const r = evaluateSuperiorTargetMutation({ facts: graph.exchanges, actor, target: tgt, mutationExchangeId: probeKey,
          beforeExchangeId: ubK, afterExchangeId: uaK })
        if (!r.ok) return fail(r.rejectedBy, r.failedStage, evRb)
        const mid = findInterveningMutationId(graph, input.transcript!, uB, uA, noMid)
        return mid ? fail('intervening_role_mutation', `intervening ${mid}`, evRb) : null
      }
      if (normStr(uB.actorPersona) !== normStr(probe.actorPersona) || normStr(uA.actorPersona) !== normStr(probe.actorPersona)) {
        return fail('capability_unlock_persona_mismatch', 'unlock actor mismatch', evRb)
      }
      if (!seqOrdered(uB, probe) || !seqOrdered(probe, uA)) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
      if (!sameConcreteTarget(ubF, uaF) || canonicalBodyText(uB.requestBody) !== canonicalBodyText(uA.requestBody)
        || ubF.operationKey === probeFact.operationKey) {
        return fail('capability_unlock_target_mismatch', 'sibling endpoint mismatch', evRb)
      }
      if (!(isHttpAuthDenied(ubF.status) || isAuthDenied(ubF))) return fail('capability_unlock_before_not_denied', 'before must be 401/403', evRb)
      if ((anyC && !sameC) || (!anyC && ubF.status !== 403)) {
        return fail('capability_unlock_credential_mismatch', 'unlock cred mismatch', evRb)
      }
      if (!isOk2xx(uaF) || !isSubstantiveSuccess(uaF)) {
        return fail('capability_unlock_after_not_ok', 'after must be substantive 2xx', evRb)
      }
      const sibAnonOk = allAnon.some(a => {
        const af = graph.exchangesById.get(oracleFactId(a))
        return Boolean(af && isOk2xx(af) && af.operationKey === uaF.operationKey)
      })
      if (!hasPublicAccessVeto(graph, { probeExchangeId: uaK }).ok || sibAnonOk) return fail('public_operation_veto', 'sibling public', evRb)
      const mid = findInterveningMutationId(graph, input.transcript!, uB, uA, noMid)
      return mid ? fail('intervening_role_mutation', `intervening ${mid}`, evRb) : null
    }
    if (hasExplicitUnlock) {
      if (usedPeerControl) return peerFail()
      if (!input.capabilityUnlockBeforeExchange || !input.capabilityUnlockAfterExchange) {
        return fail('missing_capability_unlock_pair', 'unlock pair required', evRb)
      }
      if (!allowEnumOrUnlock) return fail('invalid_capability_unlock_premise', 'unlock premise invalid', evRb)
      const err = checkUnlock(input.capabilityUnlockBeforeExchange, input.capabilityUnlockAfterExchange)
      if (err) return err
      readbackVerified = true
    } else {
      const before = input.beforeReadExchange, after = input.afterReadExchange
      if (!before || !after) return fail('missing_state_readback', 'before/after readback required', evRb)
      if (normStr(before.actorTenant) !== tenant || normStr(after.actorTenant) !== tenant) return fail('readback_tenant_mismatch', 'tenant mismatch', evRb)
      if (!seqOrdered(before, probe) || !seqOrdered(probe, after)) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
      const bKey = oracleFactId(before), aKey = oracleFactId(after), bFact = graph.exchangesById.get(bKey)!, aFact = graph.exchangesById.get(aKey)!
      if (allowEnumOrUnlock && (isHttpAuthDenied(bFact.status) || isAuthDenied(bFact)) && isHttp2xx(aFact.status)) {
        if (usedPeerControl) return peerFail()
        const err = checkUnlock(before, after); if (err) return err
      } else {
        const delEffect = delProbe && (!dTwin || twinReadbackBound(bFact, aFact, probeFact, dTwin)) && isOk(bFact)
          && sameConcreteTarget(bFact, aFact)
          && (isNotFoundOutcome(aFact) || aFact.semanticOutcome === 'not_found' || isGraphqlNullDelete(before, bFact, after, aFact))
        // R3-05 review: a twin control proves only target delete custody (never marker / enum-role readbacks).
        if (dTwin && !delEffect) return fail('readback_operation_mismatch', 'twin control needs target delete custody', evRb)
        if (dynDel && !delEffect && premiseKind === 'dynamic_sibling_denial') {
          return fail('non_monotonic_sibling_effect_rank', 'rank-2 delete probe requires durable delete readback', evRb)
        }
        const roleField = (input.readbackField ?? 'role').trim()
        const isRoleFieldReq = Boolean(input.readbackField && ROLE_FIELD_RE.test(input.readbackField))
        if (!delEffect && deleteEffectProbe && !input.readbackMarker?.trim() && !(usedPeerControl && isRoleFieldReq)
          && bFact.transport === 'graphql' && aFact.transport === 'graphql') {
          return fail('graphql_null_delete_unproven', 'GraphQL null deletion unproven', evRb)
        }
        if (usedPeerControl && !delEffect) return peerFail()
        const isEnumRole = !delEffect && input.readbackMarker === undefined && allowEnumOrUnlock && ROLE_FIELD_RE.test(roleField)
          && ((premiseKind === 'role_defining_mutation' && eff === 'role_change') || (premiseKind === 'whitebox_guard'
            && (input.readbackField !== undefined || findFieldValue(bFact.responseJson, roleField) !== undefined
              || findFieldValue(aFact.responseJson, roleField) !== undefined)))
        if (isEnumRole) {
          const cB = credPair(bFact), cA = credPair(aFact), anyC = cB.hasCred || cA.hasCred
          if (isAnonExchange(before) || isAnonExchange(after) || normStr(before.actorPersona) !== normStr(after.actorPersona)
            || (anyC && (cB.auth !== cA.auth || cB.cookie !== cA.cookie))) {
            return fail('readback_persona_mismatch', 'readback persona/cred mismatch', evRb)
          }
          if (!isOk2xx(bFact)) {
            return fail('readback_operation_mismatch', 'beforeRead not ok', evRb)
          }
          if (!isOk2xx(aFact)) {
            return fail('readback_no_state_delta', 'afterRead not ok', evRb)
          }
          if (!bFact.isReadOperation && !isBenignFieldOnlyPatch(before, bFact)) return fail('before_read_patch_not_benign', 'before PATCH not benign', evRb)
          const afterIsPatch = !aFact.isReadOperation
          if (afterIsPatch && !isBenignFieldOnlyPatch(after, aFact)) return fail('after_read_patch_not_benign', 'after PATCH not benign', evRb)
          const hint = extractTargetHint(probe, probeFact)
          const samePath = samePathAndQuery(bFact, aFact)
          const sameOpOrRest = bFact.operationKey === aFact.operationKey || (bFact.transport === 'rest' && aFact.transport === 'rest')
          const boundSamePath = samePath && sameOpOrRest
            && Boolean(hint && collectSubjectIds(bFact.responseJson).has(hint) && collectSubjectIds(aFact.responseJson).has(hint))
          const beforeOnProbe = samePathAndQuery(bFact, probeFact) || Boolean(hint && pathHasSegment(bFact.pathAndQuery, hint)) || boundSamePath
          const sameSubj = !samePath && bFact.isReadOperation && afterIsPatch && samePathAndQuery(probeFact, aFact) && beforeOnProbe
            && [...collectSubjectIds(bFact.responseJson)].some(id => collectSubjectIds(aFact.responseJson).has(id))
          if (!beforeOnProbe || (!samePath && !sameSubj)) return fail('readback_operation_mismatch', 'enum readback target mismatch', evRb)
          const bHit = extractBoundRole(bFact.responseJson, roleField, hint), aHit = extractBoundRole(aFact.responseJson, roleField, hint)
          if (!bHit || !aHit) return fail('enum_role_not_observed', 'unambiguous role required', evRb)
          const sharedId = bHit.ids.size > 0 && aHit.ids.size > 0 && [...bHit.ids].some(id => aHit.ids.has(id))
          if ((!hint && !sharedId) || (bHit.ids.size > 0 && aHit.ids.size > 0 && !sharedId)) {
            return fail('readback_operation_mismatch', 'role readback subject mismatch', evRb)
          }
          const bRank = intraTenantRoleRank(bHit.role), aRank = intraTenantRoleRank(aHit.role), bR = normStr(bHit.role)
          // K3: superior-subject demotion to actor role.
          const demoted = bR !== actorRole && normStr(aHit.role) === actorRole && over(bR) && ord(bR)
          if (!demoted && (bRank < 0 || bRank >= 3 || bRank >= rr || aRank < 3 || aRank <= bRank || aRank <= actorRank)) {
            return fail('enum_role_not_escalated', `role "${bHit.role}" -> "${aHit.role}" not escalated`, evRb)
          }
          if (!probeRequestedRole(probeFact, roleField, aHit.role)) return fail('enum_role_not_submitted', 'probe did not request role', evRb)
          if (serializedState(bFact) === serializedState(aFact)) return fail('readback_no_state_delta', 'no durable delta', evRb)
        } else if (!delEffect) {
          if (!isOk(bFact) || !sameConcreteTarget(bFact, aFact)) {
            return fail('readback_operation_mismatch', 'readback object mismatch', evRb)
          }
          const marker = input.readbackMarker ?? '', field = input.readbackField ?? ''
          if (!field.trim()) return fail('missing_readback_field', 'readbackField required', evRb)
          if (!HOST_MARKER_RE.test(marker)) return fail('readback_marker_missing_or_weak', 'readbackMarker required', evRb)
          if (!requestContainsLiteral(probeFact, marker)) return fail('readback_marker_not_submitted', 'probe omitted marker', evRb)
          for (const ef of graph.exchanges) {
            if (ef.exchangeId !== probeKey && hasReflectionInRequest(ef, marker)) return fail('readback_marker_provenance_tainted', 'tainted marker', evRb)
          }
          if (!isOk(aFact)) return fail('readback_no_state_delta', 'afterRead not ok', evRb)
          if (!hasFieldWithMarker(aFact.responseJson, field, marker) || hasFieldWithMarker(bFact.responseJson, field, marker)) {
            return fail('readback_marker_not_observed', 'marker not observed', evRb)
          }
          if (serializedState(bFact) === serializedState(aFact)) return fail('readback_no_state_delta', 'no durable delta', evRb)
        }
        if (isDynPremise) {
          const dynRb = verifyDynamicReadback(input.premise as DynamicRolePremise, dynCtx(prem.requiredRole), before, bFact, after, aFact, delEffect)
          if (!dynRb.ok) return fail(dynRb.code, dynRb.reason, evRb)
        }
        const mutId = findInterveningMutationId(graph, input.transcript, before, after, new Set([bKey, probeKey, aKey]))
        if (mutId) return fail('intervening_role_mutation', `intervening ${mutId}`, evRb)
      }
      readbackVerified = true
    }
  } else if (!isSubstantiveSuccess(probeFact) && !probeFact.isMasked) {
    return fail('probe_empty_data', 'probe data not substantive', { ...evBase, anonControlId })
  } else {
    // N3 + V11-M1: volatile/caller-self diff (empty fails closed).
    const privFact = graph.exchangesById.get(oracleFactId(input.privilegedControlExchange!))!
    if (probeFact.isMasked || !readBflaStatesMatch(privFact, probeFact)) {
      return fail('read_only_response_mismatch', 'probe differs from privileged control (redaction?)', { ...evBase, anonControlId })
    }
  }
  return mk(true, null, msg, probeFact.transport, probeFact.operationKey, { ...evBase, readbackVerified, anonControlId })
}
