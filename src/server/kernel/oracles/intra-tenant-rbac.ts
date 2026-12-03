/**
 * V10-P2 Intra-Tenant RBAC / BFLA Confirmation Oracle (`intra_tenant_rbac_bfla`). Pure, synchronous,
 * fail-closed confirmation-kernel module (zero I/O, zero wall clock). CRITICAL 0-FP RULE: an `org-b:owner`
 * denial proves tenancy isolation, NOT an owner-only restriction inside `org-a`. Confirmation requires a
 * host-verified premise BOUND to the probed operation, an honest privileged control on the same object, and
 * a host-minted marker observed in a before/after readback of a mutating probe (R3-05 B6-B8).
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasPublicAccessVeto, hasReflectionInRequest, isHttp2xx, isNotFoundOutcome, isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  boundedContains, buildOracleFactGraph, isAnonExchange, isDeniedOrNotFoundFact, isNamedTenant,
  normStr, oracleFactId, requestContainsLiteral, sameConcreteTarget,
} from './tenancy-visibility.ts'

export type RoleDefiningEffectKind =
  | 'role_change' | 'owner_invite_or_remove' | 'billing_change'
  | 'org_delete' | 'sso_config_change' | 'api_key_rotation'
export type IntraTenantRolePremise =
  | { readonly kind: 'whitebox_guard'; readonly hostVerified: boolean; readonly operationKey: string; readonly opId?: string
      readonly file: string; readonly line: number; readonly symbol: string; readonly guardPattern: string
      readonly requiredRole: string; readonly scope: 'target' | 'sibling'; readonly routeTemplate?: string }
  | { readonly kind: 'schema_role_annotation'; readonly hostVerified: boolean; readonly operationKey: string; readonly opId?: string
      readonly schemaRef: string; readonly operationRef: string; readonly annotation: string; readonly requiredRole: string }
  | { readonly kind: 'role_defining_mutation'; readonly hostVerified: boolean; readonly operationKey: string; readonly opId?: string
      readonly effectKind: RoleDefiningEffectKind; readonly requiredRole: string; readonly changedField: string }
export interface IntraTenantRbacExchange {
  readonly exchangeId: string; readonly seq?: number; readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>; readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown; readonly status: number; readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string; readonly responseJson?: unknown
  readonly actorPersona: string | null; readonly actorTenant: string | null; readonly actorRole: string | null
}
export interface IntraTenantRbacInput {
  readonly probeExchange: IntraTenantRbacExchange; readonly premise?: IntraTenantRolePremise | null
  readonly privilegedControlExchange?: IntraTenantRbacExchange
  readonly beforeReadExchange?: IntraTenantRbacExchange; readonly afterReadExchange?: IntraTenantRbacExchange
  readonly controlExchanges?: readonly IntraTenantRbacExchange[]; readonly anonExchanges?: readonly IntraTenantRbacExchange[]
  /** Host-complete transcript: required so intervening same-tenant mutations are visible (fail-closed). */
  readonly transcript?: readonly IntraTenantRbacExchange[]
  /** Host-attested tenant that owns the probed target object (must equal the probe actor tenant). */
  readonly targetTenant?: string
  /** Host-minted marker the probe must submit and the after-readback must observe. */
  readonly readbackMarker?: string
  /** Response field that must show the marker after (and not before) the mutation. */
  readonly readbackField?: string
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

const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0, readonly: 0, viewer: 0, member: 1, user: 1, editor: 2, manager: 2, billing: 2, admin: 3, owner: 4, superadmin: 5,
})
const ROLE_DEFINING_KINDS: ReadonlySet<string> = new Set([
  'role_change', 'owner_invite_or_remove', 'billing_change', 'org_delete', 'sso_config_change', 'api_key_rotation',
])
const EFFECT_FIELD_RE: Readonly<Record<RoleDefiningEffectKind, RegExp>> = Object.freeze({
  role_change: /role/i, owner_invite_or_remove: /(?:owner|member|collaborat|invite|membership)/i,
  billing_change: /(?:plan|billing|invoice|payment|subscription|seat)/i, org_delete: /(?:org|deleted|deletion)/i,
  sso_config_change: /(?:sso|saml|oidc|idp|config)/i, api_key_rotation: /(?:key|token|secret|credential|rotat)/i,
})
const VOLATILE_KEY_RE = /^(?:ts|timestamp|updated_?at|created_?at|request_?id|trace_?id|etag|nonce)$/i
const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/
const seqOrdered = (a: IntraTenantRbacExchange, b: IntraTenantRbacExchange): boolean =>
  typeof a.seq !== 'number' || typeof b.seq !== 'number' || a.seq < b.seq

/** Return numeric privilege rank for a known intra-tenant role, or `-1` for unknown/anonymous roles. */
function intraTenantRoleRank(role: string | null | undefined): number {
  const r = normStr(role)
  return Object.prototype.hasOwnProperty.call(ROLE_RANK, r) ? ROLE_RANK[r]! : -1
}
const containsToken = (hay: string, token: string): boolean => boundedContains(hay.toLowerCase(), token.toLowerCase())
function canonicalPayload(val: unknown, depth = 0): unknown {
  if (depth > 8 || !val || typeof val !== 'object') return val
  if (Array.isArray(val)) return val.map(v => canonicalPayload(v, depth + 1))
  const out: Record<string, unknown> = {}
  for (const k of Object.keys(val as Record<string, unknown>).sort()) {
    if (!VOLATILE_KEY_RE.test(k)) out[k] = canonicalPayload((val as Record<string, unknown>)[k], depth + 1)
  }
  return out
}
function serializedState(fact: FactExchange): string {
  if (fact.responseJson !== undefined) { try { return JSON.stringify(canonicalPayload(fact.responseJson)) } catch { return '' } }
  return typeof fact.responseBody === 'string' ? fact.responseBody.trim() : ''
}
function findFieldValue(node: unknown, field: string, depth = 0): string | undefined {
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
function hasCrossTenantDenial(graph: EvidenceFactGraph, controls: readonly IntraTenantRbacExchange[], probeTenant: string, probeOpKey: string): boolean {
  for (const c of controls) {
    const ct = normStr(c.actorTenant)
    if (!isNamedTenant(ct) || ct === probeTenant) continue
    const cFact = graph.exchangesById.get(oracleFactId(c))
    if (cFact && cFact.operationKey === probeOpKey && isDeniedOrNotFoundFact(cFact)) return true
  }
  return false
}

function validatePremise(
  premise: IntraTenantRolePremise | null | undefined, actorRank: number, probeFact: FactExchange,
): { ok: true; requiredRole: string; requiredRank: number } | { ok: false; code: string; reason: string } {
  if (!premise || typeof premise !== 'object') return { ok: false, code: 'missing_role_restriction_premise', reason: 'explicit role premise required' }
  if (premise.hostVerified !== true) return { ok: false, code: 'unverified_role_restriction_premise', reason: 'premise must be hostVerified: true' }
  if (premise.operationKey !== probeFact.operationKey || (premise.opId !== undefined && premise.opId !== probeFact.opId)) {
    return { ok: false, code: 'premise_operation_mismatch', reason: 'premise must bind the exact probed operationKey/opId' }
  }
  const reqRole = normStr(premise.requiredRole), reqRank = intraTenantRoleRank(reqRole)
  if (reqRank < 0 || actorRank >= reqRank) return { ok: false, code: 'actor_role_not_below_required', reason: `actor rank ${actorRank} not below ${reqRole}` }
  if (premise.kind === 'whitebox_guard') {
    if (!premise.file.trim() || !Number.isInteger(premise.line) || premise.line <= 0 || !premise.symbol.trim()
      || premise.scope !== 'target' || !containsToken(premise.guardPattern, reqRole)
      || (premise.routeTemplate !== undefined && premise.routeTemplate !== probeFact.pathTemplate)) {
      return { ok: false, code: 'invalid_whitebox_guard_premise', reason: 'guard must be scope:target, name the required role, and bind the route' }
    }
  } else if (premise.kind === 'schema_role_annotation') {
    // N2: the annotation must name the required role (same bar as `whitebox_guard`).
    if (!premise.schemaRef.trim() || !premise.annotation.trim() || !containsToken(premise.annotation, reqRole)
      || (premise.operationRef !== probeFact.opId && premise.operationRef !== probeFact.operationKey)) {
      return { ok: false, code: 'invalid_schema_role_premise',
        reason: 'schema annotation must name the required role and reference the exact probed operation' }
    }
  } else if (premise.kind === 'role_defining_mutation') {
    if (!ROLE_DEFINING_KINDS.has(premise.effectKind) || probeFact.isReadOperation || !premise.changedField.trim()
      || !EFFECT_FIELD_RE[premise.effectKind].test(premise.changedField)) {
      return { ok: false, code: 'invalid_role_defining_mutation_premise', reason: 'effectKind must match a mutating op and its changedField' }
    }
  } else return { ok: false, code: 'unknown_premise_kind', reason: 'unsupported premise kind' }
  return { ok: true, requiredRole: reqRole, requiredRank: reqRank }
}

/** Verify the honest privileged control: distinct privileged persona, same object, ok, before the before-readback. */
function verifyPrivilegedControl(
  graph: EvidenceFactGraph, priv: IntraTenantRbacExchange | undefined, probe: IntraTenantRbacExchange, before: IntraTenantRbacExchange | undefined,
  probeFact: FactExchange, tenant: string, requiredRank: number,
): string | null {
  if (!priv) return 'missing_privileged_control'
  if (isAnonExchange(priv) || normStr(priv.actorTenant) !== tenant) return 'invalid_privileged_control'
  if (normStr(priv.actorPersona) === normStr(probe.actorPersona) || intraTenantRoleRank(priv.actorRole) < requiredRank) return 'invalid_privileged_control'
  if (typeof priv.seq !== 'number' || typeof probe.seq !== 'number' || priv.seq >= probe.seq) return 'invalid_privileged_control'
  // R3-05 B13: the control must precede the before-readback so it can never land inside the readback window.
  if (before !== undefined && (typeof before.seq !== 'number' || priv.seq >= before.seq)) return 'privileged_control_not_before_readback'
  const privFact = graph.exchangesById.get(oracleFactId(priv))
  if (!privFact || !sameConcreteTarget(privFact, probeFact)) return 'invalid_privileged_control'
  return isHttp2xx(privFact.status) && privFact.semanticOutcome === 'ok' && !privFact.hasTypedDenialError ? null : 'invalid_privileged_control'
}

/**
 * Evaluate an intra-tenant RBAC / BFLA proof (`org-a:member` performing an `org-a:owner`-only op).
 * Pure, synchronous, fail-closed: rejects whenever the role-restriction premise is absent or unbound.
 */
export function evaluateIntraTenantRbac(input: IntraTenantRbacInput): IntraTenantRbacVerdict {
  const mk = (confirmed: boolean, rejectedBy: string | null, reason: string, transport: ProtocolTransport | 'unknown' = 'unknown',
    operationKey: string | null = null, ev?: Partial<IntraTenantRbacVerdict['evidence']>): IntraTenantRbacVerdict => ({
    confirmed, oracleId: 'intra_tenant_rbac_bfla', transport, operationKey, rejectedBy, reason,
    evidence: { tenant: ev?.tenant ?? null, actorRole: ev?.actorRole ?? null, requiredRole: ev?.requiredRole ?? null,
      premiseKind: ev?.premiseKind ?? null, readbackVerified: ev?.readbackVerified ?? false, anonControlId: ev?.anonControlId ?? null },
  })

  if (!input || typeof input !== 'object' || !input.probeExchange) return mk(false, 'invalid_input', 'probeExchange is required')
  const probe = input.probeExchange
  const probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const tenant = normStr(probe.actorTenant), actorRole = normStr(probe.actorRole), actorRank = intraTenantRoleRank(actorRole)
  const fail = (code: string, msg: string, ev?: Partial<IntraTenantRbacVerdict['evidence']>): IntraTenantRbacVerdict =>
    mk(false, code, msg, probeFact0.transport, probeFact0.operationKey, ev)
  if (isAnonExchange(probe) || !isNamedTenant(tenant) || actorRank < 0) {
    return fail('invalid_actor_attribution', 'authenticated same-tenant actor required', { tenant: tenant || null, actorRole: actorRole || null })
  }
  const all = [probe, ...(input.beforeReadExchange ? [input.beforeReadExchange] : []), ...(input.afterReadExchange ? [input.afterReadExchange] : []),
    ...(input.privilegedControlExchange ? [input.privilegedControlExchange] : []), ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []), ...(input.transcript ?? [])]
  if (all.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq))) {
    return fail('missing_exchange_sequence', 'every exchange requires a host-assigned numeric seq')
  }
  if (!Array.isArray(input.transcript)) return fail('missing_host_transcript', 'host-complete transcript is required')

  const graph = buildOracleFactGraph(all)
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'transcript integrity failed (duplicate, tied, or missing seq)')
  const probeKey = oracleFactId(probe)
  const probeFact = graph.exchangesById.get(probeKey)!
  const controls = [...(input.controlExchanges ?? []), ...(input.anonExchanges ?? []), ...input.transcript]
  const prem = validatePremise(input.premise, actorRank, probeFact)
  if (!prem.ok) {
    const crossOnly = (prem.code === 'missing_role_restriction_premise' || prem.code === 'unverified_role_restriction_premise')
      && hasCrossTenantDenial(graph, controls, tenant, probeFact.operationKey)
    return fail(crossOnly ? 'cross_tenant_denial_not_role_premise' : prem.code,
      crossOnly ? 'org-b denial proves tenancy isolation, NOT intra-tenant role restriction; explicit role premise required' : prem.reason,
      { tenant, actorRole, premiseKind: input.premise?.kind ?? null })
  }
  const evBase = { tenant, actorRole, requiredRole: prem.requiredRole, premiseKind: input.premise!.kind }
  if (!input.targetTenant) return fail('missing_target_tenant_binding', 'host-attested targetTenant is required', evBase)
  if (normStr(input.targetTenant) !== tenant) return fail('target_tenant_mismatch', 'probed target belongs to another tenant', evBase)
  const privErr = verifyPrivilegedControl(graph, input.privilegedControlExchange, probe, input.beforeReadExchange, probeFact, tenant, prem.requiredRank)
  if (privErr) return fail(privErr, 'honest privileged control on the same object before the before-readback is required', evBase)
  if (probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError) {
    return fail('probe_not_ok', `probe decoded as "${probeFact.semanticOutcome}"`, evBase)
  }

  const allAnon = [...(input.anonExchanges ?? []), ...(input.controlExchanges ?? []).filter(isAnonExchange), ...input.transcript.filter(isAnonExchange)]
  // R3-05 N7: an anonymous denial only describes the probed state when ordered with the probe.
  const premiseKind = input.premise!.kind
  const deleteEffectProbe = premiseKind === 'role_defining_mutation'
    && (input.premise!.effectKind === 'org_delete' || input.premise!.effectKind === 'owner_invite_or_remove')
  const anonControlSeqOk = (cand: IntraTenantRbacExchange): boolean => {
    if (typeof cand.seq !== 'number' || typeof probe.seq !== 'number') return false
    if (!deleteEffectProbe) return probe.seq < cand.seq
    const beforeSeq = input.beforeReadExchange?.seq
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
    if (!probeFact.isReadOperation && isHttp2xx(aFact.status) && aFact.semanticOutcome === 'ok'
      && !aFact.hasTypedDenialError && aFact.operationKey === probeFact.operationKey) {
      return fail('public_operation_veto', `anonymous ${anon.exchangeId} succeeded on overlapping op`, evBase)
    }
    if (!anonControlId && aFact.operationKey === probeFact.operationKey && sameConcreteTarget(aFact, probeFact)
      && isDeniedOrNotFoundFact(aFact) && anonControlSeqOk(anon)) anonControlId = anon.exchangeId
  }
  if (!anonControlId) return fail('missing_anon_denied_control', `no denied anonymous control on the probed object for ${probeFact.operationKey}`, evBase)

  let readbackVerified = false
  if (!probeFact.isReadOperation) {
    const before = input.beforeReadExchange, after = input.afterReadExchange, evRb = { ...evBase, anonControlId }
    if (!before || !after) return fail('missing_state_readback', 'beforeReadExchange and afterReadExchange are required for a mutating probe', evRb)
    if (normStr(before.actorTenant) !== tenant || normStr(after.actorTenant) !== tenant) {
      return fail('readback_tenant_mismatch', 'readback tenant mismatch', evRb)
    }
    if (!seqOrdered(before, probe) || !seqOrdered(probe, after)) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
    const bKey = oracleFactId(before), aKey = oracleFactId(after)
    const bFact = graph.exchangesById.get(bKey)!, aFact = graph.exchangesById.get(aKey)!
    if (bFact.semanticOutcome !== 'ok' || bFact.hasTypedDenialError || !sameConcreteTarget(bFact, aFact)) {
      return fail('readback_operation_mismatch', 'before/after readbacks must read the same ok before-state object', evRb)
    }
    const delEffect = deleteEffectProbe && (isNotFoundOutcome(aFact) || aFact.semanticOutcome === 'not_found')
    if (!delEffect) {
      const marker = input.readbackMarker ?? '', field = input.readbackField ?? ''
      if (!field.trim()) return fail('missing_readback_field', 'readbackField is required', evRb)
      if (!HOST_MARKER_RE.test(marker)) return fail('readback_marker_missing_or_weak', 'host-minted readbackMarker required', evRb)
      if (!requestContainsLiteral(probeFact, marker)) return fail('readback_marker_not_submitted', 'probe did not submit the host-minted marker', evRb)
      // R3-05 B13: the marker is only evidence if the PROBE is its sole source (anti-reflection via FactGraph).
      for (const exFact of graph.exchanges) {
        if (exFact.exchangeId === probeKey) continue
        if (hasReflectionInRequest(exFact, marker)) {
          return fail('readback_marker_provenance_tainted', `exchange ${exFact.exchangeId} also submitted the readbackMarker`, evRb)
        }
      }
      if (aFact.semanticOutcome !== 'ok' || aFact.hasTypedDenialError) {
        return fail('readback_no_state_delta', `afterReadExchange decoded as "${aFact.semanticOutcome}"`, evRb)
      }
      const beforeVal = findFieldValue(bFact.responseJson, field) ?? ''
      const afterVal = findFieldValue(aFact.responseJson, field) ?? ''
      if (!afterVal.includes(marker) || beforeVal.includes(marker)) {
        return fail('readback_marker_not_observed', `after-state field "${field}" did not newly observe the marker`, evRb)
      }
      if (serializedState(bFact) === serializedState(aFact)) {
        return fail('readback_no_state_delta', 'afterReadExchange did not show a durable state change', evRb)
      }
    }
    // R3-05 B13: scan graph.interveningMutations for ANY ok mutation (any tenant/anon, including 303 redirects) in (before.seq, after.seq).
    const transcriptKeys = new Set(input.transcript.map(oracleFactId))
    for (const mut of graph.interveningMutations) {
      if (!transcriptKeys.has(mut.exchangeId) || mut.exchangeId === bKey || mut.exchangeId === probeKey || mut.exchangeId === aKey) continue
      if (typeof before.seq === 'number' && typeof after.seq === 'number' && (mut.seq <= before.seq || mut.seq >= after.seq)) continue
      const mutFact = graph.exchangesById.get(mut.exchangeId)
      if (mutFact && !mutFact.isReadOperation && mutFact.semanticOutcome === 'ok' && !mutFact.hasTypedDenialError) {
        return fail('intervening_role_mutation', `intervening mutation ${mut.exchangeId} occurred between readbacks`, evRb)
      }
    }
    readbackVerified = true
  } else if (!isSubstantiveSuccess(probeFact) && !probeFact.isMasked) {
    return fail('probe_empty_data', 'probe response lacks substantive data payload', { ...evBase, anonControlId })
  } else {
    // N3: a read-only BFLA proof must show the same substantive object state as the privileged control (no redaction).
    const privFact = graph.exchangesById.get(oracleFactId(input.privilegedControlExchange!))!
    const probeState = serializedState(probeFact).trim(), privState = serializedState(privFact).trim()
    if (probeFact.isMasked || !probeState || !privState || probeState !== privState) {
      return fail('read_only_response_mismatch',
        'read-only probe response is not substantively identical to the privileged control (possible redaction)', { ...evBase, anonControlId })
    }
  }
  return mk(true, null,
    `Confirmed intra-tenant RBAC/BFLA (${actorRole} < ${prem.requiredRole} in ${tenant}) via ${input.premise!.kind} on ${probeFact.operationKey}`,
    probeFact.transport, probeFact.operationKey, { ...evBase, readbackVerified, anonControlId })
}
