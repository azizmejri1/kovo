/**
 * V10-P2 Intra-Tenant RBAC / BFLA Confirmation Oracle (`intra_tenant_rbac_bfla`).
 * Pure, synchronous, fail-closed confirmation-kernel module (zero I/O, zero wall clock).
 * CRITICAL 0-FP RULE: `org-b:owner` denial proves tenancy isolation, NOT owner-only role restriction
 * inside `org-a`. Confirmation requires an explicit host-verified premise (`whitebox_guard`,
 * `schema_role_annotation`, or readback-verified `role_defining_mutation`).
 */
import {
  decodeProtocolRequest, decodeProtocolResponse, protocolOperationsOverlapForPublicVeto,
  type DecodedRequest, type DecodedResponse, type ProtocolRequestInput, type ProtocolResponseInput, type ProtocolTransport,
} from '../../protocol/operation-ir.ts'

export type RoleDefiningEffectKind =
  | 'role_change' | 'owner_invite_or_remove' | 'billing_change'
  | 'org_delete' | 'sso_config_change' | 'api_key_rotation'
export type IntraTenantRolePremise =
  | { readonly kind: 'whitebox_guard'; readonly hostVerified: boolean; readonly file: string; readonly line: number
      readonly symbol: string; readonly guardPattern: string; readonly requiredRole: string; readonly scope?: 'target' | 'sibling' }
  | { readonly kind: 'schema_role_annotation'; readonly hostVerified: boolean; readonly schemaRef: string
      readonly operationRef: string; readonly annotation: string; readonly requiredRole: string }
  | { readonly kind: 'role_defining_mutation'; readonly hostVerified: boolean
      readonly effectKind: RoleDefiningEffectKind; readonly requiredRole: string; readonly changedField?: string }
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
  readonly transcript?: readonly IntraTenantRbacExchange[]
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
const PUBLIC_VALS: ReadonlySet<string> = new Set(['', 'anon', 'anonymous', 'public', 'unresolved', 'unknown', 'none', 'null'])
const ROLE_DEFINING_KINDS: ReadonlySet<string> = new Set([
  'role_change', 'owner_invite_or_remove', 'billing_change', 'org_delete', 'sso_config_change', 'api_key_rotation',
])
const GUARD_PATTERN_RE = /\b(?:role|roles|owner|admin|authoriz|isadmin|preauthorize|permission|ability|guard|require|can|policy)\b/i
const VOLATILE_KEY_RE = /^(?:ts|timestamp|updated_?at|created_?at|request_?id|trace_?id|etag|nonce)$/i
const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isNamed = (s: string): boolean => s.length > 0 && !PUBLIC_VALS.has(s)
const isAnon = (ex: IntraTenantRbacExchange): boolean => !isNamed(norm(ex.actorPersona)) || !isNamed(norm(ex.actorTenant)) || norm(ex.actorRole) === 'anon'
const sameBasePath = (a: string, b: string): boolean =>
  ((a.split('?')[0] ?? '/').replace(/\/+$/, '') || '/') === ((b.split('?')[0] ?? '/').replace(/\/+$/, '') || '/')
const seqOrdered = (a: IntraTenantRbacExchange, b: IntraTenantRbacExchange): boolean =>
  typeof a.seq !== 'number' || typeof b.seq !== 'number' || a.seq < b.seq
/** Return numeric privilege rank for a known intra-tenant role, or `-1` for unknown/anonymous roles. */
function intraTenantRoleRank(role: string | null | undefined): number {
  const r = norm(role)
  return Object.prototype.hasOwnProperty.call(ROLE_RANK, r) ? ROLE_RANK[r]! : -1
}
const toReq = (ex: IntraTenantRbacExchange): ProtocolRequestInput => ({
  origin: ex.origin, method: ex.method, path: ex.path, ...(ex.query ? { query: ex.query } : {}),
  ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}), ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}),
})
const toRes = (ex: IntraTenantRbacExchange): ProtocolResponseInput => ({
  status: ex.status, ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
  ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}), ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
})

function canonicalPayload(val: unknown, depth = 0): unknown {
  if (depth > 8 || !val || typeof val !== 'object') return val
  if (Array.isArray(val)) return val.map(v => canonicalPayload(v, depth + 1))
  const out: Record<string, unknown> = {}
  for (const k of Object.keys(val as Record<string, unknown>).sort()) {
    if (!VOLATILE_KEY_RE.test(k)) out[k] = canonicalPayload((val as Record<string, unknown>)[k], depth + 1)
  }
  return out
}

function serializedState(ex: IntraTenantRbacExchange, decoded: DecodedResponse): string {
  const target = decoded.dataPayload !== undefined ? decoded.dataPayload : ex.responseJson
  if (target !== undefined) { try { return JSON.stringify(canonicalPayload(target)) } catch { return '' } }
  return typeof ex.responseBody === 'string' ? ex.responseBody.trim() : ''
}

function findFieldValue(node: unknown, field: string, depth = 0): string | undefined {
  if (depth > 8 || !node || typeof node !== 'object') return undefined
  if (Array.isArray(node)) { for (const item of node) { const h = findFieldValue(item, field, depth + 1); if (h !== undefined) return h }; return undefined }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (k.toLowerCase() === field.toLowerCase()) return JSON.stringify(v)
    const h = findFieldValue(v, field, depth + 1)
    if (h !== undefined) return h
  }
  return undefined
}

function hasCrossTenantDenial(controls: readonly IntraTenantRbacExchange[], probeTenant: string, probeOpKey: string): boolean {
  for (const c of controls) {
    const ct = norm(c.actorTenant)
    if (!isNamed(ct) || ct === probeTenant) continue
    const cReq = decodeProtocolRequest(toReq(c))
    if (cReq.operationKey !== probeOpKey) continue
    const o = decodeProtocolResponse(cReq, toRes(c)).outcome
    if (o === 'denied' || o === 'not_found') return true
  }
  return false
}

function validatePremise(
  premise: IntraTenantRolePremise | null | undefined, actorRank: number, probeReq: DecodedRequest,
): { ok: true; requiredRole: string; requiredRank: number } | { ok: false; code: string; reason: string } {
  if (!premise || typeof premise !== 'object') return { ok: false, code: 'missing_role_restriction_premise', reason: 'explicit role premise required' }
  if (premise.hostVerified !== true) return { ok: false, code: 'unverified_role_restriction_premise', reason: 'premise must be hostVerified: true' }
  const reqRole = norm(premise.requiredRole), reqRank = intraTenantRoleRank(reqRole)
  if (reqRank < 0 || actorRank >= reqRank) return { ok: false, code: 'actor_role_not_below_required', reason: `actor rank ${actorRank} not below ${reqRole}` }
  if (premise.kind === 'whitebox_guard') {
    if (!premise.file.trim() || !Number.isInteger(premise.line) || premise.line <= 0 || !premise.symbol.trim()
      || !GUARD_PATTERN_RE.test(premise.guardPattern)) return { ok: false, code: 'invalid_whitebox_guard_premise', reason: 'invalid whitebox_guard' }
    // A guard on a *sibling* route never proves the probed operation is role-restricted (fail-closed).
    if (premise.scope === 'sibling') {
      return { ok: false, code: 'invalid_whitebox_guard_premise', reason: 'sibling guard scope does not bind the probed operation' }
    }
  } else if (premise.kind === 'schema_role_annotation') {
    if (!premise.schemaRef.trim() || !premise.operationRef.trim() || !premise.annotation.trim()) {
      return { ok: false, code: 'invalid_schema_role_premise', reason: 'invalid schema_role_annotation' }
    }
  } else if (premise.kind === 'role_defining_mutation') {
    if (!ROLE_DEFINING_KINDS.has(premise.effectKind) || probeReq.isReadOperation) {
      return { ok: false, code: 'invalid_role_defining_mutation_premise', reason: 'role_defining_mutation requires privileged mutating op' }
    }
  } else return { ok: false, code: 'unknown_premise_kind', reason: 'unsupported premise kind' }
  return { ok: true, requiredRole: reqRole, requiredRank: reqRank }
}

/**
 * Evaluate an intra-tenant RBAC / BFLA proof (`org-a:member` performing an `org-a:owner`-only op).
 * Pure, synchronous, fail-closed: rejects whenever an explicit role-restriction premise is absent.
 */
export function evaluateIntraTenantRbac(input: IntraTenantRbacInput): IntraTenantRbacVerdict {
  const mk = (
    confirmed: boolean, rejectedBy: string | null, reason: string,
    transport: ProtocolTransport | 'unknown' = 'unknown', operationKey: string | null = null,
    ev?: Partial<IntraTenantRbacVerdict['evidence']>,
  ): IntraTenantRbacVerdict => ({
    confirmed, oracleId: 'intra_tenant_rbac_bfla', transport, operationKey, rejectedBy, reason,
    evidence: {
      tenant: ev?.tenant ?? null, actorRole: ev?.actorRole ?? null, requiredRole: ev?.requiredRole ?? null,
      premiseKind: ev?.premiseKind ?? null, readbackVerified: ev?.readbackVerified ?? false, anonControlId: ev?.anonControlId ?? null,
    },
  })

  if (!input || typeof input !== 'object' || !input.probeExchange) return mk(false, 'invalid_input', 'probeExchange is required')
  const probe = input.probeExchange, probeReqIn = toReq(probe), probeResIn = toRes(probe)
  const probeReq = decodeProtocolRequest(probeReqIn), probeRes = decodeProtocolResponse(probeReq, probeResIn)
  const tenant = norm(probe.actorTenant), actorRole = norm(probe.actorRole), actorRank = intraTenantRoleRank(actorRole)
  const fail = (code: string, msg: string, ev?: Partial<IntraTenantRbacVerdict['evidence']>): IntraTenantRbacVerdict =>
    mk(false, code, msg, probeReq.transport, probeReq.operationKey, ev)

  if (isAnon(probe) || !isNamed(tenant) || actorRank < 0) {
    return fail('invalid_actor_attribution', 'authenticated same-tenant actor required', { tenant: tenant || null, actorRole: actorRole || null })
  }
  const controls = [...(input.controlExchanges ?? []), ...(input.anonExchanges ?? []), ...(input.transcript ?? [])]
  const prem = validatePremise(input.premise, actorRank, probeReq)
  if (!prem.ok) {
    const crossOnly = (prem.code === 'missing_role_restriction_premise' || prem.code === 'unverified_role_restriction_premise')
      && hasCrossTenantDenial(controls, tenant, probeReq.operationKey)
    return fail(
      crossOnly ? 'cross_tenant_denial_not_role_premise' : prem.code,
      crossOnly ? 'org-b denial proves tenancy isolation, NOT intra-tenant role restriction; explicit role premise required' : prem.reason,
      { tenant, actorRole, premiseKind: input.premise?.kind ?? null },
    )
  }

  const evBase = { tenant, actorRole, requiredRole: prem.requiredRole, premiseKind: input.premise!.kind }
  if (input.privilegedControlExchange) {
    const priv = input.privilegedControlExchange
    if (isAnon(priv) || norm(priv.actorTenant) !== tenant) return fail('not_same_tenant', 'privileged control tenant differs from probe', evBase)
    if (norm(priv.actorPersona) === norm(probe.actorPersona) || intraTenantRoleRank(priv.actorRole) < prem.requiredRank) {
      return fail('invalid_privileged_control', 'privileged control must be a distinct persona holding >= requiredRole', evBase)
    }
  }
  if (probeRes.outcome !== 'ok') return fail('probe_not_ok', `probe decoded as "${probeRes.outcome}"`, evBase)

  const allAnon = [...(input.anonExchanges ?? []), ...(input.controlExchanges ?? []).filter(isAnon), ...(input.transcript ?? []).filter(isAnon)]
  let anonControlId: string | null = null
  const seenAnon = new Set<string>()
  for (const anon of allAnon) {
    if (seenAnon.has(anon.exchangeId) || anon.exchangeId === probe.exchangeId) continue
    seenAnon.add(anon.exchangeId)
    const aReqIn = toReq(anon), aResIn = toRes(anon), aReq = decodeProtocolRequest(aReqIn), aRes = decodeProtocolResponse(aReq, aResIn)
    if (protocolOperationsOverlapForPublicVeto(aReqIn, aResIn, probeReqIn, probeResIn)
      && aRes.outcome === 'ok' && (!probeReq.isReadOperation || aRes.hasSubstantiveData)) {
      return fail('public_operation_veto', `anonymous ${anon.exchangeId} succeeded on overlapping op`, evBase)
    }
    if (!anonControlId && aReq.operationKey === probeReq.operationKey && (aRes.outcome === 'denied' || aRes.outcome === 'not_found')) {
      anonControlId = anon.exchangeId
    }
  }
  if (!anonControlId) return fail('missing_anon_denied_control', `no denied anonymous control for ${probeReq.operationKey}`, evBase)

  let readbackVerified = false
  if (input.premise!.kind === 'role_defining_mutation' || input.beforeReadExchange || input.afterReadExchange) {
    const before = input.beforeReadExchange, after = input.afterReadExchange, evRb = { ...evBase, anonControlId }
    if (!before || !after) return fail('missing_state_readback', 'beforeReadExchange and afterReadExchange are required', evRb)
    if (norm(before.actorTenant) !== tenant || norm(after.actorTenant) !== tenant) return fail('readback_tenant_mismatch', 'readback tenant mismatch', evRb)
    if (!seqOrdered(before, probe) || !seqOrdered(probe, after)) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
    const bReq = decodeProtocolRequest(toReq(before)), bRes = decodeProtocolResponse(bReq, toRes(before))
    const aReq = decodeProtocolRequest(toReq(after)), aRes = decodeProtocolResponse(aReq, toRes(after))
    if (bReq.operationKey !== aReq.operationKey || !sameBasePath(before.path, after.path) || bRes.outcome !== 'ok') {
      return fail('readback_operation_mismatch', 'before/after readbacks must match op/path with ok before-state', evRb)
    }
    const delEffect = input.premise!.kind === 'role_defining_mutation'
      && (input.premise!.effectKind === 'org_delete' || input.premise!.effectKind === 'owner_invite_or_remove') && aRes.outcome === 'not_found'
    const fieldDelta = input.premise!.kind === 'role_defining_mutation' && input.premise!.changedField
      ? findFieldValue(bRes.dataPayload ?? before.responseJson, input.premise!.changedField)
        !== findFieldValue(aRes.dataPayload ?? after.responseJson, input.premise!.changedField)
      : true
    if (!delEffect && (aRes.outcome !== 'ok' || serializedState(before, bRes) === serializedState(after, aRes) || !fieldDelta)) {
      return fail('readback_no_state_delta', 'afterReadExchange did not show a durable privileged state change', evRb)
    }
    for (const ex of input.transcript ?? []) {
      if (ex.exchangeId === before.exchangeId || ex.exchangeId === probe.exchangeId || ex.exchangeId === after.exchangeId) continue
      if (norm(ex.actorTenant) !== tenant || intraTenantRoleRank(ex.actorRole) < prem.requiredRank) continue
      if (typeof ex.seq === 'number' && typeof before.seq === 'number' && typeof after.seq === 'number'
        && (ex.seq <= before.seq || ex.seq >= after.seq)) continue
      const exReq = decodeProtocolRequest(toReq(ex))
      if (!exReq.isReadOperation && decodeProtocolResponse(exReq, toRes(ex)).outcome === 'ok') {
        return fail('intervening_privileged_mutation', `privileged mutation ${ex.exchangeId} occurred between readbacks`, evRb)
      }
    }
    readbackVerified = true
  } else if (!probeRes.hasSubstantiveData) {
    return fail('probe_empty_data', 'probe response lacks substantive data payload', { ...evBase, anonControlId })
  }
  return mk(
    true, null, `Confirmed intra-tenant RBAC/BFLA (${actorRole} < ${prem.requiredRole} in ${tenant}) via ${input.premise!.kind} on ${probeReq.operationKey}`,
    probeReq.transport, probeReq.operationKey, { ...evBase, readbackVerified, anonControlId },
  )
}
