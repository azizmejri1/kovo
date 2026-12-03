/**
 * V10-P2 Intra-Tenant RBAC / BFLA Confirmation Oracle (`intra_tenant_rbac_bfla`). Pure, synchronous,
 * fail-closed confirmation-kernel module (zero I/O, zero wall clock). CRITICAL 0-FP RULE: an `org-b:owner`
 * denial proves tenancy isolation, NOT an owner-only restriction inside `org-a`. Confirmation requires a
 * host-verified premise BOUND to the probed operation, an honest privileged control on the same object, and
 * a host-minted marker observed in a before/after readback of a mutating probe (R3-05 B6-B8).
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasPublicAccessVeto, hasReflectionInRequest, isAuthDenied, isHttp2xx, isHttpAuthDenied, isNotFoundOutcome, isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  boundedContains, buildOracleFactGraph, canonicalBodyText, isAnonExchange, isDeniedOrNotFoundFact, isNamedTenant,
  normStr, oracleFactId, requestContainsLiteral, sameConcreteTarget, stableJson,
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
  /** Optional privileged sibling-endpoint capability-unlock pair (401/403 before probe -> 2xx after probe). */
  readonly capabilityUnlockBeforeExchange?: IntraTenantRbacExchange
  readonly capabilityUnlockAfterExchange?: IntraTenantRbacExchange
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
const ROLE_FIELD_RE = /role/i
const FORBIDDEN_PATCH_KEY_RE =
  /(?:role|perm|admin|owner|priv|scope|grant|acl|access|capab|rank|level|authority|staff|super|root|entitl|policy|member_?type|group)/i
const SAFE_REQ_HDRS: ReadonlySet<string> = new Set([
  'authorization', 'cookie', 'content-type', 'content-length', 'accept', 'accept-encoding', 'accept-language',
  'host', 'user-agent', 'origin', 'referer', 'connection', 'cache-control', 'if-match', 'if-none-match',
  'x-request-id', 'x-csrf-token', 'x-xsrf-token',
])
const SUBJECT_ID_KEY_RE = /^(?:id|user_?id|member_?id|membership_?id|account_?id|email)$/i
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
  if (typeof node === 'string') return intraTenantRoleRank(node) >= 3
  if (!node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => hasForbiddenPatch(x, d + 1))
  return Object.entries(node as Record<string, unknown>).some(([k, v]) => FORBIDDEN_PATCH_KEY_RE.test(k) || hasForbiddenPatch(v, d + 1))
}
/** Benign field-only PATCH guard: plain JSON object, zero role/permission/admin keys or privileged values. */
function isBenignFieldOnlyPatch(ex: IntraTenantRbacExchange, f: FactExchange): boolean {
  if (ex.method.toUpperCase() !== 'PATCH') return false
  const body = parseJsonObj(ex.requestBody ?? f.requestJson ?? f.requestBody)
  if (!body || hasForbiddenPatch(body)) return false
  const qi = f.pathAndQuery.indexOf('?'), qStr = qi >= 0 ? (f.pathAndQuery.slice(qi + 1).split('#')[0] ?? '') : ''
  const qp: Array<[string, string]> = [...Object.entries(ex.query ?? {}), ...(qStr ? [...new URLSearchParams(qStr)] : [])]
  if (qp.some(([k, v]) => FORBIDDEN_PATCH_KEY_RE.test(k) || intraTenantRoleRank(v) >= 3)) return false
  return !Object.keys(f.requestHeaders).some(k => !SAFE_REQ_HDRS.has(k.toLowerCase()) && FORBIDDEN_PATCH_KEY_RE.test(k))
}
function samePathAndQuery(a: FactExchange, b: FactExchange): boolean {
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
function collectSubjectIds(node: unknown, out = new Set<string>(), d = 0): Set<string> {
  if (d > 6 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) { for (const x of node) collectSubjectIds(x, out, d + 1); return out }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    addIdIfMatch(k, v, out); if (v && typeof v === 'object') collectSubjectIds(v, out, d + 1)
  }
  return out
}
interface BoundRoleHit { readonly role: string; readonly ids: ReadonlySet<string> }
function extractBoundRole(node: unknown, field: string, targetHint: string | null): BoundRoleHit | null {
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
  if (hits.length <= 1) return hits[0] ?? null
  const m = targetHint ? hits.filter(h => h.ids.has(targetHint)) : []
  return m.length === 1 ? m[0]! : null
}
function extractTargetHint(probe: IntraTenantRbacExchange, pf: FactExchange): string | null {
  const raw = (probe.path.split(/[?#]/)[0] ?? '').split('/').filter(Boolean), tmpl = pf.pathTemplate.split('/').filter(Boolean)
  for (let i = raw.length - 1; i >= 0; i -= 1) if (tmpl[i]?.startsWith('{') && raw[i]!.length >= 2) return raw[i]!.toLowerCase()
  const ids = collectSubjectIds(pf.requestJson); return ids.size === 1 ? [...ids][0]! : null
}
function probeRequestedRole(pf: FactExchange, roleField: string, targetRole: string): boolean {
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
  return containsToken(pf.pathAndQuery, targetRole) || (pf.requestBody !== null && containsToken(pf.requestBody, targetRole))
}
function findInterveningMutationId(
  graph: EvidenceFactGraph, transcript: readonly IntraTenantRbacExchange[],
  start: IntraTenantRbacExchange, end: IntraTenantRbacExchange, excludedKeys: ReadonlySet<string>,
): string | null {
  const tKeys = new Set(transcript.map(oracleFactId))
  for (const mut of graph.interveningMutations) {
    if (!tKeys.has(mut.exchangeId) || excludedKeys.has(mut.exchangeId)) continue
    if (typeof start.seq === 'number' && typeof end.seq === 'number' && (mut.seq <= start.seq || mut.seq >= end.seq)) continue
    const f = graph.exchangesById.get(mut.exchangeId)
    if (f && !f.isReadOperation && f.semanticOutcome === 'ok' && !f.hasTypedDenialError) return mut.exchangeId
  }
  return null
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
    ...(input.capabilityUnlockBeforeExchange ? [input.capabilityUnlockBeforeExchange] : []),
    ...(input.capabilityUnlockAfterExchange ? [input.capabilityUnlockAfterExchange] : []),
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
  const windowBefore = input.capabilityUnlockBeforeExchange ?? input.beforeReadExchange
  const privErr = verifyPrivilegedControl(graph, input.privilegedControlExchange, probe, windowBefore, probeFact, tenant, prem.requiredRank)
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
    const evRb = { ...evBase, anonControlId }
    const hasExplicitUnlock = input.capabilityUnlockBeforeExchange !== undefined || input.capabilityUnlockAfterExchange !== undefined
    const allowEnumOrUnlock = !input.readbackMarker?.trim() && (premiseKind === 'role_defining_mutation' || premiseKind === 'whitebox_guard')
    const checkUnlock = (uB: IntraTenantRbacExchange, uA: IntraTenantRbacExchange): IntraTenantRbacVerdict | null => {
      if (isAnonExchange(uB) || isAnonExchange(uA) || normStr(uB.actorTenant) !== tenant || normStr(uA.actorTenant) !== tenant) {
        return fail('readback_tenant_mismatch', 'capability-unlock tenant mismatch', evRb)
      }
      if (normStr(uB.actorPersona) !== normStr(probe.actorPersona) || normStr(uA.actorPersona) !== normStr(probe.actorPersona)) {
        return fail('capability_unlock_persona_mismatch', 'capability-unlock actor mismatch', evRb)
      }
      if (!seqOrdered(uB, probe) || !seqOrdered(probe, uA)) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
      const ubK = oracleFactId(uB), uaK = oracleFactId(uA), ubF = graph.exchangesById.get(ubK)!, uaF = graph.exchangesById.get(uaK)!
      if (!sameConcreteTarget(ubF, uaF) || canonicalBodyText(uB.requestBody) !== canonicalBodyText(uA.requestBody)
        || ubF.operationKey === probeFact.operationKey) {
        return fail('capability_unlock_target_mismatch', 'must hit same privileged sibling endpoint', evRb)
      }
      if (!(isHttpAuthDenied(ubF.status) || isAuthDenied(ubF))) return fail('capability_unlock_before_not_denied', 'before must be 401/403', evRb)
      if (!isHttp2xx(uaF.status) || uaF.semanticOutcome !== 'ok' || uaF.hasTypedDenialError || !isSubstantiveSuccess(uaF)) {
        return fail('capability_unlock_after_not_ok', 'after must return substantive 2xx', evRb)
      }
      const sibAnonOk = allAnon.some(a => {
        const af = graph.exchangesById.get(oracleFactId(a))
        return Boolean(af && isHttp2xx(af.status) && af.semanticOutcome === 'ok' && !af.hasTypedDenialError && af.operationKey === uaF.operationKey)
      })
      if (!hasPublicAccessVeto(graph, { probeExchangeId: uaK }).ok || sibAnonOk) return fail('public_operation_veto', 'sibling endpoint public', evRb)
      const mid = findInterveningMutationId(graph, input.transcript!, uB, uA, new Set([ubK, probeKey, uaK]))
      return mid ? fail('intervening_role_mutation', `intervening mutation ${mid}`, evRb) : null
    }
    if (hasExplicitUnlock) {
      if (!input.capabilityUnlockBeforeExchange || !input.capabilityUnlockAfterExchange) {
        return fail('missing_capability_unlock_pair', 'both capability-unlock exchanges required', evRb)
      }
      if (!allowEnumOrUnlock) return fail('invalid_capability_unlock_premise', 'requires role_defining_mutation or whitebox_guard', evRb)
      const err = checkUnlock(input.capabilityUnlockBeforeExchange, input.capabilityUnlockAfterExchange)
      if (err) return err
      readbackVerified = true
    } else {
      const before = input.beforeReadExchange, after = input.afterReadExchange
      if (!before || !after) return fail('missing_state_readback', 'beforeReadExchange and afterReadExchange required', evRb)
      if (normStr(before.actorTenant) !== tenant || normStr(after.actorTenant) !== tenant) return fail('readback_tenant_mismatch', 'tenant mismatch', evRb)
      if (!seqOrdered(before, probe) || !seqOrdered(probe, after)) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
      const bKey = oracleFactId(before), aKey = oracleFactId(after)
      const bFact = graph.exchangesById.get(bKey)!, aFact = graph.exchangesById.get(aKey)!
      if (allowEnumOrUnlock && (isHttpAuthDenied(bFact.status) || isAuthDenied(bFact)) && isHttp2xx(aFact.status)) {
        const err = checkUnlock(before, after); if (err) return err
      } else {
        const delEffect = deleteEffectProbe && bFact.semanticOutcome === 'ok' && !bFact.hasTypedDenialError
          && sameConcreteTarget(bFact, aFact) && (isNotFoundOutcome(aFact) || aFact.semanticOutcome === 'not_found')
        const roleField = (input.readbackField ?? 'role').trim()
        const isEnumRole = !delEffect && input.readbackMarker === undefined && allowEnumOrUnlock && ROLE_FIELD_RE.test(roleField)
          && ((premiseKind === 'role_defining_mutation' && input.premise!.effectKind === 'role_change') || (premiseKind === 'whitebox_guard'
            && (input.readbackField !== undefined || findFieldValue(bFact.responseJson, roleField) !== undefined
              || findFieldValue(aFact.responseJson, roleField) !== undefined)))
        if (isEnumRole) {
          if (bFact.semanticOutcome !== 'ok' || bFact.hasTypedDenialError || !isHttp2xx(bFact.status)) {
            return fail('readback_operation_mismatch', 'beforeReadExchange must be ok', evRb)
          }
          if (aFact.semanticOutcome !== 'ok' || aFact.hasTypedDenialError || !isHttp2xx(aFact.status)) {
            return fail('readback_no_state_delta', `afterReadExchange decoded as "${aFact.semanticOutcome}"`, evRb)
          }
          if (!bFact.isReadOperation && !isBenignFieldOnlyPatch(before, bFact)) {
            return fail('before_read_patch_not_benign', 'before PATCH must be benign field-only', evRb)
          }
          const afterIsPatch = !aFact.isReadOperation
          if (afterIsPatch && !isBenignFieldOnlyPatch(after, aFact)) {
            return fail('after_read_patch_not_benign', 'after PATCH must omit role/permission/admin keys', evRb)
          }
          const samePath = samePathAndQuery(bFact, aFact)
          const sameSubj = !samePath && bFact.isReadOperation && afterIsPatch && samePathAndQuery(probeFact, aFact)
            && [...collectSubjectIds(bFact.responseJson)].some(id => collectSubjectIds(aFact.responseJson).has(id))
          if (!samePath && !sameSubj) return fail('readback_operation_mismatch', 'enum-role readbacks must bind same object', evRb)
          const hint = extractTargetHint(probe, probeFact)
          const bHit = extractBoundRole(bFact.responseJson, roleField, hint), aHit = extractBoundRole(aFact.responseJson, roleField, hint)
          if (!bHit || !aHit) return fail('enum_role_not_observed', `unambiguous before/after "${roleField}" required`, evRb)
          if (bHit.ids.size > 0 && aHit.ids.size > 0 && ![...bHit.ids].some(id => aHit.ids.has(id))) {
            return fail('readback_operation_mismatch', 'before/after role readbacks bound different subjects', evRb)
          }
          const bRank = intraTenantRoleRank(bHit.role), aRank = intraTenantRoleRank(aHit.role)
          if (bRank < 0 || bRank >= 3 || bRank >= prem.requiredRank || aRank < 3 || aRank <= bRank || aRank <= actorRank) {
            return fail('enum_role_not_escalated', `role "${bHit.role}" -> "${aHit.role}" did not escalate`, evRb)
          }
          if (!probeRequestedRole(probeFact, roleField, aHit.role)) {
            return fail('enum_role_not_submitted', `probe did not request "${aHit.role}"`, evRb)
          }
          if (serializedState(bFact) === serializedState(aFact)) return fail('readback_no_state_delta', 'no durable state delta', evRb)
        } else if (!delEffect) {
          if (bFact.semanticOutcome !== 'ok' || bFact.hasTypedDenialError || !sameConcreteTarget(bFact, aFact)) {
            return fail('readback_operation_mismatch', 'before/after readbacks must read same ok object', evRb)
          }
          const marker = input.readbackMarker ?? '', field = input.readbackField ?? ''
          if (!field.trim()) return fail('missing_readback_field', 'readbackField is required', evRb)
          if (!HOST_MARKER_RE.test(marker)) return fail('readback_marker_missing_or_weak', 'host-minted readbackMarker required', evRb)
          if (!requestContainsLiteral(probeFact, marker)) return fail('readback_marker_not_submitted', 'probe did not submit marker', evRb)
          for (const exFact of graph.exchanges) {
            if (exFact.exchangeId !== probeKey && hasReflectionInRequest(exFact, marker)) {
              return fail('readback_marker_provenance_tainted', `exchange ${exFact.exchangeId} also submitted marker`, evRb)
            }
          }
          if (aFact.semanticOutcome !== 'ok' || aFact.hasTypedDenialError) return fail('readback_no_state_delta', 'afterRead not ok', evRb)
          const bVal = findFieldValue(bFact.responseJson, field) ?? '', aVal = findFieldValue(aFact.responseJson, field) ?? ''
          if (!aVal.includes(marker) || bVal.includes(marker)) return fail('readback_marker_not_observed', 'marker not newly observed', evRb)
          if (serializedState(bFact) === serializedState(aFact)) return fail('readback_no_state_delta', 'no durable state delta', evRb)
        }
        const mutId = findInterveningMutationId(graph, input.transcript, before, after, new Set([bKey, probeKey, aKey]))
        if (mutId) return fail('intervening_role_mutation', `intervening mutation ${mutId}`, evRb)
      }
      readbackVerified = true
    }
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
