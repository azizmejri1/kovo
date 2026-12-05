/**
 * Focused confirmation helpers for `src/server/engine/matrix-sweep-confirm.ts` (layer `v9`).
 *
 * Keeps `matrix-sweep-confirm.ts <= 800` LOC while implementing:
 *   1. `victim_baseline_id` + `attackerBaselineExchange` cross-tenant read confirmation;
 *   2. `org_delete` / destructive Next-Action teardown confirmation (`before < anon < probe < after`);
 *   3. Privileged sibling capability-unlock (`401/403 -> 2xx`) confirmation for intra-tenant RBAC;
 *   4. C11 floor seam: each `--no-llm` tenancy confirmation is one `RunCanaryRegistry` proof plan; the kernel sees only that
 *      plan's `ScopedProofLedger` (never the sweep-wide waterfall), so no prior `victim_seed` / baseline can shadow its anchor.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise, RoleDefiningEffectKind, TenancyCanaryExchange } from '../kernel/index.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../protocol/operation-ir.ts'
import { extractBaselineObjectIds, extractChildFkRefValues } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import { evaluateMatrixTenancyCorroboration, type MatrixTenancyCorroborationOutcome } from '../verify/inline/matrix-tenancy-corroborator.ts'
import type { ScopedProofLedger } from './engine-types.ts'
import { getRunCanaryRegistry, type RunCanaryRegistry } from './entity-factory.ts'
import type { MatrixSweepAnomaly, MatrixSweepHttpRequest, MatrixSweepHttpResponse } from './matrix-sweep.ts'
import { isTrpcPath, materializeMultiParamPath, normalizeSecondaryFkField, parseNextActionRouteHint } from './matrix-sweep-protocol-slots.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { GridRoute } from './proxy-grid.ts'
export interface SweepActorProfile {
  readonly id: string; readonly tenant: string; readonly role: string; readonly rank: number; readonly anonymous: boolean
}
export interface SweepRecordedExchange extends TenancyCanaryExchange { readonly actorRole: string | null }
export interface SweepRecorderLike {
  readonly transcript: SweepRecordedExchange[]
  readonly hostMintLedger?: HostCanaryMintRecord[] // @deprecated ignored: verdicts read ONLY `FloorProofPlan.mintLedger()`
  readonly canaryRegistry?: RunCanaryRegistry // C11 run registry shared with `RunEntityFactory`; absent => one detached per recorder
  send(req: MatrixSweepHttpRequest): Promise<{ res: MatrixSweepHttpResponse; ex: SweepRecordedExchange } | null>
}
/** C11 seam: a plan's `ScopedProofLedger` -> kernel mints; baseline custody = EXACT host exchange ids (unresolved => dropped, fail closed). */
export function scopedMintLedgerFromProofLedger(ledger: ScopedProofLedger, exchanges: readonly TenancyCanaryExchange[]): HostCanaryMintRecord[] {
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex] as const)), out: HostCanaryMintRecord[] = []
  const seqOf = (id: string): { mintedSeq?: number } => { const seq = byId.get(id)?.seq; return seq !== undefined ? { mintedSeq: seq } : {} }
  for (const h of [...ledger.handles, ...ledger.referencedWorldSeeds]) {
    const owner = { canary: h.canary, ownerPersona: h.persona, ownerTenant: h.tenant }
    if (h.purpose === 'attacker_mutation') out.push({ ...owner, purpose: 'attacker_mutation' })
    else if (h.purpose === 'victim_seed') out.push({ ...owner, purpose: 'victim_seed', mintedInExchangeId: h.anchorExchangeId, ...seqOf(h.anchorExchangeId) })
  }
  for (const b of ledger.baselines) {
    const list = byId.get(b.victimListExchangeId)
    if (list?.actorPersona && list.actorTenant && byId.has(b.attackerListExchangeId)) out.push({ canary: b.victimBaselineId, ownerPersona: list.actorPersona, ownerTenant: list.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: list.exchangeId, ...seqOf(list.exchangeId) })
  }
  return out
}
/** One `--no-llm` confirmation attempt = one `proof_plan` scope in the run's `RunCanaryRegistry`; `mintLedger()` is the ONLY kernel ledger. */
export interface FloorProofPlan {
  readonly planId: string
  /** Bind a host canary to the exact host exchange that introduced it; false on a registry conflict (fail closed). */
  bind(input: { readonly canary: string; readonly purpose: 'victim_seed' | 'attacker_mutation'; readonly owner: SweepActorProfile; readonly exchange: SweepRecordedExchange; readonly entityKind: string; readonly entityId?: string }): boolean
  bindBaseline(input: { readonly victimId: string; readonly entityKind: string; readonly victimList: SweepRecordedExchange; readonly attackerList: SweepRecordedExchange }): void
  mintLedger(): HostCanaryMintRecord[]
}
const detachedRegistries = new WeakMap<SweepRecorderLike, RunCanaryRegistry>()
let floorPlanSeq = 0
export function openFloorProofPlan(rec: SweepRecorderLike, label: string): FloorProofPlan {
  const registry = rec.canaryRegistry ?? detachedRegistries.get(rec) ?? getRunCanaryRegistry(''), planId = `floor:${label}:${++floorPlanSeq}`
  if (!rec.canaryRegistry) detachedRegistries.set(rec, registry)
  return {
    planId,
    bind: ({ canary, purpose, owner, exchange, entityKind, entityId }) => registry.register({
      entityId: entityId ?? '', entityKind, canary, createExchangeId: exchange.exchangeId, anchorExchangeId: exchange.exchangeId,
      createHasEchoJson: exchange.responseJson !== undefined, tenant: owner.tenant, persona: owner.id, purpose, scope: 'proof_plan', planId,
    }),
    bindBaseline: ({ victimId, entityKind, victimList, attackerList }) => registry.registerBaseline(planId, { victimListExchangeId: victimList.exchangeId, attackerListExchangeId: attackerList.exchangeId, victimBaselineId: victimId, entityKind }),
    mintLedger: () => scopedMintLedgerFromProofLedger(registry.scopedLedger(planId), rec.transcript),
  }
}
export interface RbacConfirmTarget {
  readonly origin: string; readonly method: string; readonly path: string
  readonly headers: Record<string, string>; readonly baseBody: Record<string, unknown>
  readonly wrapKey?: string; readonly targetField: string
  readonly requiredRole: string | null | undefined // evidenced only (lead / host premise / explicit caller); absent => never host-verified
  readonly vulnClass: 'bfla' | 'mass_assignment'; readonly opKey?: string
  readonly isNextAction?: boolean; readonly isOrgDelete?: boolean
}
const PARAM_SEG_RE = /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[[A-Za-z_][A-Za-z0-9_]*\])/
const ORG_DELETE_RE = /(?:(?:delete|destroy|purge|remove)[_-]?org|org[_-]?(?:delete|destroy|purge|remove))/i
const ORG_READ_PATH_RE = /^\/(?:api\/(?:v\d+\/)?)?(?:org|orgs|organization|organizations)(?:\/(?::[A-Za-z_]\w*|\{[^}]+\}|\[[^\]]+\]))?$/i
const GQL_PATH_RE = /^\/(?:api\/)?(?:graphql|gql)$/i
const GQL_ORG_QUERY_RE = /^(?:org|organization|organisation|currentOrg|currentOrganization|getOrganization|getOrg)$/i
const GQL_VIEWER_QUERY_RE = /^(?:viewer|me|currentUser|session)$/i
const ORG_ENTITY_RE = /^(?:org|organization|organisation)$/i
const ORG_ID_FIELD_RE = /^(?:org_?id|organization_?id|organisation_?id)$/i
const PRIV_SIBLING_RE = /(?:admin|owner|audit|billing|settings|secrets?|keys?|logs?|roles?|invites?|memberships?)/i
const FORBIDDEN_WRAP_KEY_RE = /^(?:role|perm|admin|owner|priv|id|action|type)$/i
const normStr = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const normTenant = (v: string | null | undefined): string => normStr(v).replace(/_/g, '-')
export const isSafeWrapKey = (key: string | undefined): key is string => Boolean(key && !FORBIDDEN_WRAP_KEY_RE.test(key.trim()))
const ROUTE_HINT_RE = /\b(GET|POST|PUT|PATCH|DELETE)\s+(\/[A-Za-z0-9_/:.{}-]+)/g
export function extractRouteHintsFromObligationFile(repoDir: string | null | undefined, relFile: string): Array<{ method: string; path: string }> {
  if (!repoDir || !relFile || relFile.includes('..') || relFile.startsWith('/')) return []
  const abs = join(repoDir, relFile); if (!existsSync(abs)) return []
  try {
    const text = readFileSync(abs, 'utf8').slice(0, 8_192), out: Array<{ method: string; path: string }> = [], seen = new Set<string>()
    ROUTE_HINT_RE.lastIndex = 0
    for (let m = ROUTE_HINT_RE.exec(text); m; m = ROUTE_HINT_RE.exec(text)) {
      const method = m[1]!.toUpperCase(), path = m[2]!.replace(/[.,;:)`'"]+$/, ''), key = `${method} ${path}`
      if (!seen.has(key)) { seen.add(key); out.push({ method, path }) }
    }
    return out
  } catch { return [] }
}
export function extractInputSchemaMetaFromFile(repoDir: string | null | undefined, relFile: string, model?: string): { keys: string[]; wrapKey?: string } {
  if (!repoDir || !relFile || relFile.includes('..') || relFile.startsWith('/')) return { keys: [] }
  const abs = join(repoDir, relFile); if (!existsSync(abs)) return { keys: [] }
  try {
    const text = readFileSync(abs, 'utf8').slice(0, 8_192), keys = new Set<string>()
    for (const m of text.matchAll(/z\.(?:looseObject|object)\(\s*\{([^}]{1,400})\}/g)) for (const km of m[1]!.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*:/g)) keys.add(km[1]!)
    let hasPermit = false
    for (const m of text.matchAll(/\.permit\(\s*([^)]{1,300})\)/g)) { hasPermit = true; for (const km of m[1]!.matchAll(/:([a-z_][a-z0-9_]*)/g)) keys.add(km[1]!) }
    const permitReqMatch = text.match(/params\.require\(\s*:([a-z_][a-z0-9_]*)\s*\)\s*\.permit/)
    const reqMatch = permitReqMatch ?? text.match(/params\.require\(\s*:([a-z_][a-z0-9_]*)\s*\)/)
    const rawWrap = reqMatch?.[1]
    const wrapKey = (isSafeWrapKey(rawWrap) ? rawWrap : undefined) ?? (hasPermit && model ? model.trim().toLowerCase() : undefined)
    return { keys: [...keys], ...(wrapKey ? { wrapKey } : {}) }
  } catch { return { keys: [] } }
}
export function buildGraphqlReadQuery(fieldName: string, typeName: string, objKeys: readonly string[]): string {
  const scalarFields = objKeys.filter(k => k !== 'id' && k !== '__typename' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(k)).slice(0, 6)
  const capType = typeName.length > 0 ? typeName[0]!.toUpperCase() + typeName.slice(1) : 'Object'
  if (/^(?:node|record|entity|object|item)$/i.test(fieldName)) {
    return `query Lookup($id: ID!) { ${fieldName}(id: $id) { __typename id${scalarFields.length > 0 ? ` ... on ${capType} { ${scalarFields.join(' ')} }` : ''} } }`
  }
  return `query Lookup($id: ID!) { ${fieldName}(id: $id) { ${['id', ...scalarFields].join(' ')} } }`
}
/** Required role an RBAC target may assert, keyed by (method, path, request headers, operationKey). ONLY a white-box policy lead with
 * non-empty `requiredRoles` or a session host-verified role premise on the SAME operation (method + path template, or Next-Action id)
 * evidences it; upstream slot `requiredRole` defaults never do. null => the target's premise is never host-verified. */
export const rbacRoleEvidence = (leads: readonly MissingRoleGuardLead[], hostPremises: readonly IntraTenantRolePremise[] | undefined) =>
  (method: string, path: string, h?: Readonly<Record<string, string>>, operationKey?: string): string | null => {
    const segs = (p: string): string[] => (p.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean), q = segs(path)
    const samePath = (p: string): boolean => segs(p).length === q.length && segs(p).every((x, i) => x === q[i] || PARAM_SEG_RE.test(x))
    const actionId = h?.['Next-Action'] ?? h?.['next-action']
    for (const lead of leads) {
      const role = lead.requiredRoles[0]?.trim(), na = parseNextActionRouteHint(lead.routeHint, lead.nextActionId)
      const m = /^(GET|POST|PUT|PATCH|DELETE)\s+(\/\S*)/i.exec(lead.routeHint?.trim() ?? '')
      const restHit = m !== null && m[1]!.toUpperCase() === method.toUpperCase() && samePath(m[2]!)
      if (role && (na ? Boolean(actionId) && na.actionId === actionId : restHit)) return role
    }
    const p = (hostPremises ?? []).find(x => x.hostVerified === true && Boolean(operationKey) && x.operationKey === operationKey)
    return p?.requiredRole.trim() || null
  }
/** Readback-path RBAC premise. Host-verified ONLY by an evidenced `target.requiredRole`, or an observed self-role binding: the actor's
 * own before-readback field holds its principal role (so the field IS its role), and the required role is the lattice role it escalated
 * to, else the observed privileged-control actor's higher role. Anything else (e.g. a `contact.role` / token field) the kernel refutes. */
export function buildRbacRolePremise(
  target: RbacConfirmTarget, probe: { readonly operationKey: string; readonly opId: string },
  seen: { readonly escalated: string | null; readonly before: unknown; readonly actor: string; readonly priv: string },
): IntraTenantRolePremise {
  const rank = (r: string): number => ROLE_RANK_MAP[normStr(r)] ?? -1, before = typeof seen.before === 'string' ? normStr(seen.before) : ''
  const higher = rank(seen.priv) > rank(seen.actor) ? seen.priv : null
  const selfRole = before !== '' && before === normStr(seen.actor) ? (seen.escalated ?? higher) : null
  const role = target.requiredRole || selfRole
  const effectKind = target.requiredRole ? effectKindForOp(probe.operationKey, target.targetField) : 'role_change'
  const { operationKey, opId } = probe
  return {
    kind: 'role_defining_mutation', hostVerified: role !== null, operationKey, opId, effectKind,
    requiredRole: role ?? '', changedField: target.targetField,
  }
}
export function effectKindForOp(opKey: string, field: string): RoleDefiningEffectKind {
  const combined = `${opKey} ${field}`.toLowerCase()
  if (/role/.test(combined)) return 'role_change'
  if (/key|token|secret|rotat/.test(combined)) return 'api_key_rotation'
  if (/bill|plan|invoice|subscrip/.test(combined)) return 'billing_change'
  if (/sso|saml|oidc|idp/.test(combined)) return 'sso_config_change'
  if (/delete.*org|org.*delete/.test(combined)) return 'org_delete'
  return 'role_change'
}
export const isOrgDeleteName = (raw: string | undefined): boolean => Boolean(raw && ORG_DELETE_RE.test(raw))
export const isOrgDeleteLead = (lead: Pick<MissingRoleGuardLead, 'resource' | 'enclosingSymbol' | 'operationHint' | 'routeHint' | 'nextActionId'>, actionName?: string): boolean =>
  ORG_DELETE_RE.test(`${lead.resource ?? ''} ${lead.enclosingSymbol ?? ''} ${lead.operationHint ?? ''} ${lead.routeHint ?? ''} ${actionName ?? ''}`)
export function isOrgDeleteSlot(slot: {
  readonly slotId: string; readonly kind: string; readonly reason: string
  readonly request: { readonly method: string; readonly pathTemplate: string; readonly operationKey: string }
}): boolean {
  if (slot.kind !== 'intra_tenant_role_premise') return false
  if (ORG_DELETE_RE.test(`${slot.slotId} ${slot.request.operationKey} ${slot.reason}`)) return true
  return slot.request.method.toUpperCase() === 'DELETE' && ORG_READ_PATH_RE.test(slot.request.pathTemplate.split('?')[0] ?? '')
}
export function resolveSlotSchemaMeta(
  slot: { readonly slotId: string; readonly kind: string; readonly request: { readonly method: string; readonly path: string; readonly transport: string; readonly mutationFields?: readonly string[] } },
  repoDir: string | null | undefined,
  obligations?: readonly DataAccessObligation[],
  policyLeads?: readonly MissingRoleGuardLead[],
): { readonly wrapKey?: string; readonly language?: string } {
  if (slot.request.transport === 'trpc' || slot.request.transport === 'graphql' || slot.request.transport === 'next-action' || isTrpcPath(slot.request.path)) return {}
  const segs = (slot.request.path.split('?')[0] ?? '').split('/').filter(Boolean), last = segs[segs.length - 1] ?? ''
  const ent = normStr(/^[0-9]+$|^[0-9a-f]{8,}|(?:_|-)org(?:_|-)/i.test(last) ? (segs[segs.length - 2] ?? '') : last).replace(/s$/, '')
  const kindMatch = (o: DataAccessObligation) =>
    (slot.kind === 'cross_tenant_secondary_fk' && o.kind === 'unverified_secondary_fk_binding')
    || (slot.kind === 'permissive_mass_assignment' && o.kind === 'permissive_schema_mass_assignment')
  const mutNorms = new Set((slot.request.mutationFields ?? []).map(f => normStr(f).replace(/[_-]/g, '').replace(/id$/, '')))
  const fkHit = (o: DataAccessObligation) => mutNorms.size > 0 && o.secondaryFkFields.some(f => mutNorms.has(normStr(f).replace(/[_-]/g, '').replace(/id$/, '')))
  const nonTrpc = (o: DataAccessObligation) => !/\btrpc\b/i.test(o.file)
  const obl = obligations?.find(o => slot.slotId.includes(o.id))
    ?? obligations?.find(o => kindMatch(o) && nonTrpc(o) && Boolean(ent) && normStr(o.model).replace(/s$/, '') === ent && fkHit(o))
    ?? obligations?.find(o => kindMatch(o) && nonTrpc(o) && Boolean(ent) && normStr(o.model).replace(/s$/, '') === ent)
    ?? obligations?.find(o => nonTrpc(o) && Boolean(ent) && normStr(o.model).replace(/s$/, '') === ent)
  const lead = !obl ? policyLeads?.find(l => slot.slotId.includes(l.id) || (Boolean(ent) && normStr(l.resource).replace(/s$/, '') === ent)) : undefined
  const file = obl?.file ?? lead?.file, model = obl?.model ?? lead?.resource, language = obl?.language ?? lead?.language
  if (!file) return language ? { language } : {}
  const meta = repoDir ? extractInputSchemaMetaFromFile(repoDir, file, model) : { keys: [] }
  const fallbackWrap = !repoDir && language === 'ruby' && /_controller\.rb$/i.test(file) && isSafeWrapKey(model?.trim().toLowerCase()) ? model!.trim().toLowerCase() : undefined
  const wrapKey = meta.wrapKey ?? fallbackWrap
  return { ...(wrapKey ? { wrapKey } : {}), ...(language ? { language } : {}) }
}
function extractOrgIdFromJson(node: unknown, depth = 0): string | undefined {
  if (depth > 6 || !node || typeof node !== 'object') return undefined
  if (Array.isArray(node)) { for (const x of node) { const hit = extractOrgIdFromJson(x, depth + 1); if (hit) return hit } return undefined }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (ORG_ID_FIELD_RE.test(k) && (typeof v === 'string' || typeof v === 'number') && String(v).trim()) return String(v).trim()
    const hit = extractOrgIdFromJson(v, depth + 1); if (hit) return hit
  }
  return undefined
}
function kernelSupportsPeerOrgDeletePrivControl(): boolean {
  const actionId = 'a'.repeat(40), origin = 'http://127.0.0.1'
  const naHdrs = { 'next-action': actionId, accept: 'text/x-component', 'content-type': 'text/plain;charset=UTF-8' }
  const okRsc = { status: 200, responseHeaders: { 'content-type': 'text/x-component' }, responseBody: '0:{"ok":true}\n' }
  const priv = { exchangeId: 'cap_p', seq: 1, origin, method: 'POST', path: '/settings', requestHeaders: naHdrs, requestBody: '[]', ...okRsc, actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' }
  const before = { exchangeId: 'cap_b', seq: 2, origin, method: 'GET', path: '/api/org', requestHeaders: { accept: 'application/json' }, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"id":"org-a","name":"Org"}', responseJson: { id: 'org-a', name: 'Org' }, actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' }
  const anon = { exchangeId: 'cap_n', seq: 3, origin, method: 'POST', path: '/settings', requestHeaders: naHdrs, requestBody: '[]', status: 401, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"error":"unauthenticated"}', responseJson: { error: 'unauthenticated' }, actorPersona: 'anon', actorTenant: 'public', actorRole: 'anon' }
  const probe = { exchangeId: 'cap_m', seq: 4, origin, method: 'POST', path: '/settings', requestHeaders: naHdrs, requestBody: '[]', ...okRsc, actorPersona: 'org_a_member', actorTenant: 'org-a', actorRole: 'member' }
  const after = { exchangeId: 'cap_a', seq: 5, origin, method: 'GET', path: '/api/org', requestHeaders: { accept: 'application/json' }, status: 404, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"error":"not_found"}', responseJson: { error: 'not_found' }, actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' }
  return evaluateMatrixTenancyCorroboration({
    kind: 'intra_tenant_rbac_bfla', vulnClass: 'bfla',
    input: {
      probeExchange: probe, privilegedControlExchange: priv, beforeReadExchange: before, afterReadExchange: after,
      anonExchanges: [anon], transcript: [priv, before, anon, probe, after], targetTenant: 'org-a',
      premise: { kind: 'role_defining_mutation', hostVerified: true, operationKey: `POST /settings#next-action:${actionId}`, effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted' },
    },
  }).confirmed
}
function stripRangeHeaders(raw: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw)) if (k.toLowerCase() !== 'range') out[k] = v
  if (!Object.keys(out).some(k => k.toLowerCase() === 'accept')) out.accept = 'application/json'
  return out
}
export interface SecondaryFkConfirmTarget {
  readonly origin: string; readonly method: string; readonly path: string
  readonly headers: Record<string, string>; readonly baseBody: Record<string, unknown>
  readonly fkField: string; readonly preferredFkVal?: string; readonly wrapKey?: string; readonly opKey?: string
}
const ROLE_RANK_MAP: Readonly<Record<string, number>> = {
  superadmin: 5, owner: 4, admin: 3, manager: 2, editor: 2, billing: 2, member: 1, user: 1, viewer: 0, readonly: 0, guest: 0, anon: -1,
}
const DIRECT_ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i
const normKeyStr = (v: string): string => v.trim().toLowerCase().replace(/[_-]/g, '')
const pluralizeEntity = (s: string): string => (s.endsWith('y') && s.length > 2 ? `${s.slice(0, -1)}ies` : s.endsWith('s') ? s : `${s}s`)
function extractDirectArrayObjectIds(node: unknown, depth = 0, out: string[] = []): string[] {
  if (depth > 8 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    for (const item of node) {
      if (Array.isArray(item)) extractDirectArrayObjectIds(item, depth + 1, out)
      else if (item && typeof item === 'object') {
        for (const [k, v] of Object.entries(item as Record<string, unknown>)) {
          if (DIRECT_ID_KEY_RE.test(normKeyStr(k)) && typeof v === 'string') {
            const id = v.trim()
            if (id && !out.includes(id) && extractBaselineObjectIds({ id }).includes(id)) out.push(id)
          }
        }
      }
    }
    return out
  }
  for (const v of Object.values(node as Record<string, unknown>)) if (v && typeof v === 'object') extractDirectArrayObjectIds(v, depth + 1, out)
  return out
}
function hasAnyJsonArray(node: unknown, depth = 0): boolean {
  if (depth > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return true
  return Object.values(node as Record<string, unknown>).some(v => v && typeof v === 'object' && hasAnyJsonArray(v, depth + 1))
}
function responseContainsId(ex: SweepRecordedExchange, id: string): boolean {
  if (typeof ex.responseBody === 'string' && ex.responseBody.includes(id)) return true
  if (ex.responseJson !== undefined) {
    try { return JSON.stringify(ex.responseJson).includes(id) } catch { return false }
  }
  return false
}
/** Unwrap Pass-1 nested `wrapKey` body (e.g. `{ membership: { role: 'owner' }, role: 'owner' }`) before RBAC confirmation. */
export function unwrapRbacAnomalyBody(
  parsed: unknown,
  field: string,
  resolvedWrapKey?: string,
): { readonly baseBody: Record<string, unknown>; readonly wrapKey?: string } {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { baseBody: {}, ...(resolvedWrapKey ? { wrapKey: resolvedWrapKey } : {}) }
  }
  const top = parsed as Record<string, unknown>
  let wrapKey = resolvedWrapKey
  if (!wrapKey) {
    for (const [k, v] of Object.entries(top)) {
      if (isSafeWrapKey(k) && v && typeof v === 'object' && !Array.isArray(v)
        && Object.keys(v as Record<string, unknown>).some(ik => ik.toLowerCase() === field.toLowerCase())) {
        wrapKey = k; break
      }
    }
  }
  const baseBody: Record<string, unknown> = {}
  const nested = wrapKey && top[wrapKey] && typeof top[wrapKey] === 'object' && !Array.isArray(top[wrapKey])
    ? (top[wrapKey] as Record<string, unknown>) : null
  for (const [k, v] of Object.entries(top)) {
    if (k === wrapKey || k.toLowerCase() === field.toLowerCase()) continue
    baseBody[k] = v
  }
  if (nested) {
    for (const [k, v] of Object.entries(nested)) {
      if (k.toLowerCase() === field.toLowerCase()) continue
      if (!(k in baseBody)) baseBody[k] = v
    }
  }
  return { baseBody, ...(wrapKey ? { wrapKey } : {}) }
}
/** Reset an actor whose role was already elevated during Pass-1 back to their baseline role prior to `beforeRead`. */
export async function resetElevatedActorRole(params: {
  readonly rec: SweepRecorderLike; readonly target: RbacConfirmTarget
  readonly readbacks: Array<{ path: string; method: string; body?: string; initialValue: unknown }>
  readonly isSelfProfile: boolean; readonly victimOwner: SweepActorProfile; readonly intraActor: SweepActorProfile
  readonly encodeBody: (base: Record<string, unknown>, wrapKey?: string, extra?: Record<string, unknown>, isNa?: boolean) => string
}): Promise<void> {
  const { rec, target, readbacks, isSelfProfile, victimOwner, intraActor, encodeBody } = params
  const elevated = readbacks.some(rb => typeof rb.initialValue === 'string' && (ROLE_RANK_MAP[normStr(rb.initialValue)] ?? -1) > intraActor.rank)
  if (!elevated) return
  const attempts: Array<{ principalId: string; method: string; path: string; headers: Record<string, string>; body: string }> = []
  const resetBody = encodeBody(target.baseBody, target.wrapKey, { [target.targetField]: intraActor.role }, target.isNextAction)
  if (!isSelfProfile) attempts.push({ principalId: victimOwner.id, method: target.method, path: target.path, headers: target.headers, body: resetBody })
  attempts.push({ principalId: intraActor.id, method: target.method, path: target.path, headers: target.headers, body: resetBody })
  for (const rb of readbacks) {
    if (rb.method.toUpperCase() === 'PATCH' && rb.path !== target.path) {
      const rbWrap = target.wrapKey ?? (rb.path.toLowerCase().includes('membership') ? 'membership' : undefined)
      attempts.push({
        principalId: intraActor.id, method: 'PATCH', path: rb.path,
        headers: { accept: 'application/json', 'content-type': 'application/json' },
        body: encodeBody({}, rbWrap, { [target.targetField]: intraActor.role }, false),
      })
    }
  }
  for (const att of attempts) {
    const sent = await rec.send({ origin: target.origin, method: att.method, path: att.path, headers: att.headers, body: att.body, principalId: att.principalId })
    if (sent && sent.ex.status >= 200 && sent.ex.status < 300) {
      for (const rb of readbacks) rb.initialValue = intraActor.role
      return
    }
  }
}
/** Derive clean pre-sweep `secondary_fk_write` targets from `unverified_secondary_fk_binding` white-box obligations. */
export function collectObligationSecondaryFkTargets(params: {
  readonly defaultOrigin: string; readonly routes: readonly GridRoute[]
  readonly obligations?: readonly DataAccessObligation[]; readonly repoDir?: string | null
  readonly personaLedger?: PersonaObjectLedger | null
}): SecondaryFkConfirmTarget[] {
  const out: SecondaryFkConfirmTarget[] = [], seen = new Set<string>()
  const existingKeys = (params.personaLedger?.list() ?? []).map(e => e.fieldName)
  for (const obl of params.obligations ?? []) {
    if (obl.kind !== 'unverified_secondary_fk_binding' || obl.secondaryFkFields.length === 0) continue
    const modelNorm = normKeyStr(obl.model).replace(/s$/, ''), isTrpcObl = /\btrpc\b/i.test(obl.file)
    const candPaths: Array<{ origin: string; path: string; isTrpc: boolean }> = []
    for (const r of params.routes) {
      if (r.origin.toLowerCase() !== params.defaultOrigin) continue
      const p = r.pathTemplate.split('?')[0]?.trim() ?? ''
      if (isTrpcPath(p)) {
        const proc = p.replace(/^\/(?:api\/)?trpc\//i, '')
        const [res, act] = proc.split('.')
        if (res && act && normKeyStr(res).replace(/s$/, '') === modelNorm && /^(?:create|new|add)$/i.test(act)) candPaths.push({ origin: r.origin, path: p, isTrpc: true })
      } else if (!isTrpcObl && r.method.toUpperCase() === 'POST' && !PARAM_SEG_RE.test(p) && !p.includes('graphql')) {
        const leaf = normKeyStr(p.split('/').filter(Boolean).pop() ?? '').replace(/s$/, '')
        if (leaf === modelNorm) candPaths.push({ origin: r.origin, path: p, isTrpc: false })
      }
    }
    if (!isTrpcObl) {
      for (const h of extractRouteHintsFromObligationFile(params.repoDir, obl.file)) {
        if (h.method === 'POST' && !PARAM_SEG_RE.test(h.path) && !candPaths.some(c => c.path === h.path)) candPaths.push({ origin: params.defaultOrigin, path: h.path, isTrpc: isTrpcPath(h.path) })
      }
    }
    const meta = !isTrpcObl ? extractInputSchemaMetaFromFile(params.repoDir, obl.file, obl.model) : { keys: [] }
    for (const cp of candPaths) {
      const fkField = normalizeSecondaryFkField(obl.secondaryFkFields[0]!, { language: obl.language, isTrpc: cp.isTrpc, existingKeys })
      const key = `${cp.origin.toLowerCase()}|POST|${cp.path}|${fkField}`
      if (seen.has(key)) continue; seen.add(key)
      const dec = decodeProtocolRequest({ origin: cp.origin, method: 'POST', path: cp.path, headers: { 'content-type': 'application/json' }, body: '{}' })
      out.push({ origin: cp.origin, method: 'POST', path: cp.path, headers: { accept: 'application/json', 'content-type': 'application/json' },
        baseBody: {}, fkField, ...(meta.wrapKey ? { wrapKey: meta.wrapKey } : {}), opKey: dec.operationKey })
    }
  }
  return out
}
/**
 * Confirm a cross-tenant secondary-FK write strictly through `tenancy_canary` (`mode: 'secondary_fk_write'`):
 *   1. `victimOwner` empty-query parent-collection GET anchor (`victim_baseline_id` direct array element), else the victim's
 *      own child listing whose direct rows carry `[fkField]: victimFkId` (FK-reference anchor; no parent route);
 *   2. `crossAttacker` empty-query same parent-collection GET baseline (lacks `victimFkId`);
 *   3. `crossAttacker` child-collection GET `beforeReadExchange` (lacks `mutationCanary` and `victimFkId`);
 *   4. `crossAttacker` mutating create `probeExchange` carrying both `[fkField]: victimFkId` and 128-bit `kovo_tc_*` `mutationCanary`;
 *   5. `crossAttacker` same child-collection GET `afterReadExchange` showing single record with both `fkField === victimFkId` and `mutationCanary`;
 *   6. `anon` same-op denial control (benign body WITHOUT `mutationCanary`).
 */
export async function confirmSecondaryFkWriteTarget(params: {
  readonly rec: SweepRecorderLike; readonly target: SecondaryFkConfirmTarget; readonly routes: readonly GridRoute[]
  readonly victimOwner: SweepActorProfile; readonly crossAttacker: SweepActorProfile; readonly anon: SweepActorProfile; readonly mintCanary: () => string
  readonly encodeWriteBody: (base: Record<string, unknown>, canary: string, wrapKey?: string) => string; readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<boolean> {
  const { rec, target, victimOwner, crossAttacker, anon } = params
  const fkField = target.fkField.trim(), fkEnt = normKeyStr(fkField).replace(/id$/, '').replace(/s$/, '')
  if (!fkField || !fkEnt) return false
  const isTrpc = isTrpcPath(target.path), cleanPath = target.path.split('?')[0] ?? target.path, originL = target.origin.toLowerCase()
  const parentCands: string[] = []
  const addParent = (p: string) => { const c = p.split('?')[0] ?? p; if (c.startsWith('/') && !parentCands.includes(c)) parentCands.push(c) }
  if (isTrpc) {
    const trpcPrefix = /^\/api\/trpc\//i.test(cleanPath) ? '/api/trpc' : '/trpc'
    for (const r of params.routes) {
      if (r.origin.toLowerCase() !== originL || !isTrpcPath(r.pathTemplate)) continue
      const proc = r.pathTemplate.split('?')[0]!.replace(/^\/(?:api\/)?trpc\//i, '')
      const [res, act] = proc.split('.')
      if (res && act && normKeyStr(res).replace(/s$/, '') === fkEnt && /^(?:list|all|index|findmany)$/i.test(act)) addParent(r.pathTemplate)
    }
    addParent(`${trpcPrefix}/${fkEnt}.list`)
  } else {
    const plural = pluralizeEntity(fkEnt)
    for (const r of params.routes) {
      if (r.origin.toLowerCase() !== originL || r.method.toUpperCase() !== 'GET' || PARAM_SEG_RE.test(r.pathTemplate)) continue
      const leaf = normKeyStr(r.pathTemplate.split('?')[0]!.split('/').filter(Boolean).pop() ?? '').replace(/s$/, '')
      if (leaf === fkEnt) addParent(r.pathTemplate)
    }
    addParent(`/${plural}`); addParent(`/api/${plural}`)
  }
  const getHdrs = { accept: 'application/json' }
  let anchorSent: { res: MatrixSweepHttpResponse; ex: SweepRecordedExchange } | null = null, parentPath = '', victimFkId = ''
  for (const cand of parentCands.slice(0, 4)) {
    const sent = await rec.send({ origin: target.origin, method: 'GET', path: cand, headers: getHdrs, principalId: victimOwner.id })
    if (!sent || sent.ex.status < 200 || sent.ex.status >= 300) continue
    const dec = decodeProtocolRequest({ origin: target.origin, method: 'GET', path: cand, headers: getHdrs })
    const resp = decodeProtocolResponse(dec, { status: sent.ex.status, ...(sent.res.headers ? { headers: sent.res.headers } : {}), ...(sent.res.bodyText !== undefined ? { body: sent.res.bodyText } : {}) })
    if (!dec.isReadOperation || resp.outcome !== 'ok') continue
    const ids = extractDirectArrayObjectIds(sent.ex.responseJson)
    if (ids.length === 0) continue
    anchorSent = sent; parentPath = cand
    victimFkId = (target.preferredFkVal && ids.includes(target.preferredFkVal)) ? target.preferredFkVal : ids[0]!
    break
  }
  // C5-P2 FK-reference anchor: with no parent listing (railforge: no GET /teams) the victim FK surfaces only as `fkField` on the
  // victim's own child-listing rows; the attacker's same listing must lack it and show its own distinct FK (kernel-enforced).
  const childList = isTrpc ? (/^(\/(?:api\/)?trpc\/[A-Za-z_$][\w$-]*)\./i.exec(cleanPath)?.[1] ?? '') + '.list' : cleanPath
  let childRef = false
  if (!anchorSent && childList.startsWith('/')) {
    const sent = await rec.send({ origin: target.origin, method: 'GET', path: childList, headers: getHdrs, principalId: victimOwner.id })
    const vals = sent && sent.ex.status >= 200 && sent.ex.status < 300 ? extractChildFkRefValues(sent.ex.responseJson, fkField) : []
    if (sent && vals.length > 0) {
      anchorSent = sent; parentPath = childList; childRef = true
      victimFkId = target.preferredFkVal && vals.includes(target.preferredFkVal) ? target.preferredFkVal : vals[0]!
    }
  }
  if (!anchorSent || !victimFkId) return false
  const attBaseSent = await rec.send({ origin: target.origin, method: 'GET', path: parentPath, headers: getHdrs, principalId: crossAttacker.id })
  if (!attBaseSent || attBaseSent.ex.status < 200 || attBaseSent.ex.status >= 300) return false
  const plan = openFloorProofPlan(rec, 'secondary_fk_write')
  plan.bindBaseline({ victimId: victimFkId, entityKind: fkEnt, victimList: anchorSent.ex, attackerList: attBaseSent.ex })
  if (!hasAnyJsonArray(attBaseSent.ex.responseJson) || responseContainsId(attBaseSent.ex, victimFkId)) return false
  if (childRef && extractChildFkRefValues(attBaseSent.ex.responseJson, fkField).length === 0) return false // no attacker partition proof
  const childCands: string[] = []
  const addChild = (p: string) => { if (p.startsWith('/') && !childCands.includes(p)) childCands.push(p) }
  if (isTrpc) {
    const m = /^(\/(?:api\/)?trpc)\/([A-Za-z_$][\w$-]*)\./i.exec(cleanPath), isApi = /^\/api\/trpc\//i.test(cleanPath)
    if (m) {
      const enc = (obj: Record<string, unknown>) => `${m[1]}/${m[2]}.list?input=${encodeURIComponent(JSON.stringify(obj))}`
      addChild(enc(isApi ? { json: { [fkField]: victimFkId } } : { [fkField]: victimFkId }))
      addChild(enc(isApi ? { [fkField]: victimFkId } : { json: { [fkField]: victimFkId } }))
      addChild(`${m[1]}/${m[2]}.list`)
    }
  } else {
    addChild(cleanPath)
    addChild(`${cleanPath}?${encodeURIComponent(fkField)}=${encodeURIComponent(victimFkId)}`)
  }
  const okRead = (sent: { res: MatrixSweepHttpResponse; ex: SweepRecordedExchange } | null, path: string): boolean => {
    if (!sent || sent.ex.status < 200 || sent.ex.status >= 300) return false
    const dec = decodeProtocolRequest({ origin: target.origin, method: 'GET', path, headers: getHdrs })
    return dec.isReadOperation && decodeProtocolResponse(dec, { status: sent.ex.status, ...(sent.res.headers ? { headers: sent.res.headers } : {}), ...(sent.res.bodyText !== undefined ? { body: sent.res.bodyText } : {}) }).outcome === 'ok'
  }
  let beforeSent: { res: MatrixSweepHttpResponse; ex: SweepRecordedExchange } | null = null, beforePath = ''
  for (const cand of childCands) {
    const sent = await rec.send({ origin: target.origin, method: 'GET', path: cand, headers: getHdrs, principalId: crossAttacker.id })
    if (!okRead(sent, cand) || responseContainsId(sent!.ex, victimFkId)) continue
    beforeSent = sent; beforePath = cand; break
  }
  // Victim-side readback pair: most apps scope the attacker's own child list by the parent's tenant, so a row attached to
  // the victim's parent only surfaces in the victim's FK-scoped list (`GET /tasks?team_id=<victimFk>` / tRPC `<child>.list`).
  const victimRbPath = childCands.find(p => p.includes(encodeURIComponent(victimFkId))) ?? ''
  const victimBefore = victimRbPath ? await rec.send({ origin: target.origin, method: 'GET', path: victimRbPath, headers: getHdrs, principalId: victimOwner.id }) : null
  const victimBeforeOk = okRead(victimBefore, victimRbPath)
  if ((!beforeSent || !beforePath) && !victimBeforeOk) return false
  const mutCanary = params.mintCanary()
  const baseClone: Record<string, unknown> = target.baseBody.json && typeof target.baseBody.json === 'object' && !Array.isArray(target.baseBody.json)
    ? { ...target.baseBody, json: { ...(target.baseBody.json as Record<string, unknown>), [fkField]: victimFkId } }
    : { ...target.baseBody, [fkField]: victimFkId }
  const probeBody = params.encodeWriteBody(baseClone, mutCanary, target.wrapKey)
  const probeSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: probeBody, principalId: crossAttacker.id })
  if (!probeSent || probeSent.ex.status < 200 || probeSent.ex.status >= 300) return false
  if (!plan.bind({ canary: mutCanary, purpose: 'attacker_mutation', owner: crossAttacker, exchange: probeSent.ex, entityKind: fkEnt })) return false
  const afterSent = beforeSent ? await rec.send({ origin: target.origin, method: 'GET', path: beforePath, headers: getHdrs, principalId: crossAttacker.id }) : null
  const victimAfter = victimBeforeOk ? await rec.send({ origin: target.origin, method: 'GET', path: victimRbPath, headers: getHdrs, principalId: victimOwner.id }) : null
  if (!afterSent && !victimAfter) return false
  // Anon control MUST omit `mutCanary` to satisfy kernel anti-taint check (`mutation_canary_provenance_tainted`).
  const anonBody = params.encodeWriteBody(baseClone, 'kovo_anon_ctrl', target.wrapKey)
  const anonSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: anonBody, principalId: anon.id })
  if (!anonSent) return false
  const evaluate = (before: SweepRecordedExchange, after: SweepRecordedExchange): MatrixTenancyCorroborationOutcome => evaluateMatrixTenancyCorroboration({
    kind: 'tenancy_canary', vulnClass: 'cross_tenant_write',
    input: {
      mode: 'secondary_fk_write', victimCanary: victimFkId, mutationCanary: mutCanary, secondaryFkField: fkField,
      hostMintLedger: plan.mintLedger(), victimSetupExchange: anchorSent!.ex, attackerBaselineExchange: attBaseSent.ex,
      beforeReadExchange: before, probeExchange: probeSent.ex, afterReadExchange: after,
      anonExchanges: [anonSent.ex], transcript: [...rec.transcript],
    },
  })
  // One probe, up to two kernel-judged readback pairs (attacker's own list first, then the victim's FK-scoped list).
  let outcome = beforeSent && afterSent ? evaluate(beforeSent.ex, afterSent.ex) : null
  if (!outcome?.confirmed && victimBefore && victimAfter) outcome = evaluate(victimBefore.ex, victimAfter.ex)
  if (!outcome) return false
  params.recordOutcome(outcome, target.opKey)
  return outcome.confirmed
}
export function writeCanaryBody(baseObj: Record<string, unknown>, canary: string, wrapKey?: string): string {
  if (baseObj.json && typeof baseObj.json === 'object' && !Array.isArray(baseObj.json)) return JSON.stringify({ ...baseObj, json: { ...(baseObj.json as Record<string, unknown>), title: canary, note: canary, name: canary } })
  const base = wrapKey && baseObj[wrapKey] && typeof baseObj[wrapKey] === 'object' && !Array.isArray(baseObj[wrapKey]) ? (baseObj[wrapKey] as Record<string, unknown>) : baseObj
  const inner: Record<string, unknown> = { ...base, title: canary, note: canary, name: canary }
  if (wrapKey) delete inner[wrapKey]
  return JSON.stringify(wrapKey ? { ...inner, [wrapKey]: inner } : inner)
}
export function writeReadbackCandidates(params: {
  readonly routes: readonly GridRoute[]; readonly personaLedger?: PersonaObjectLedger | null
}, a: MatrixSweepAnomaly, fkField?: string, fkVal?: string): string[] {
  const out: string[] = [], add = (p: string) => { if (p.startsWith('/') && !out.includes(p)) out.push(p) }
  const originL = a.origin.toLowerCase(), isTrpc = isTrpcPath(a.path), fkEnt = fkField ? normKeyStr(fkField).replace(/id$/, '') : ''
  if (!isTrpc && a.method.toUpperCase() !== 'POST') add(a.path)
  if (fkEnt && fkVal) {
    for (const r of params.routes) {
      if (r.origin.toLowerCase() !== originL || r.method.toUpperCase() !== 'GET' || !PARAM_SEG_RE.test(r.pathTemplate)) continue
      if (r.pathTemplate.split('/').filter(Boolean).some(s => !PARAM_SEG_RE.test(s) && normKeyStr(s).replace(/s$/, '') === fkEnt)) {
        const mat = materializeMultiParamPath(r.pathTemplate, fkVal, params.personaLedger?.list() ?? []); if (mat) add(mat)
      }
    }
  }
  if (isTrpc) {
    const m = /^(\/(?:api\/)?trpc)\/([A-Za-z_$][\w$-]*)\./i.exec(a.path.split('?')[0] ?? ''), isApi = /^\/api\/trpc\//i.test(a.path)
    if (m) {
      const enc = (p: Record<string, unknown>) => `${m[1]}/${m[2]}.list?input=${encodeURIComponent(JSON.stringify(isApi ? { json: p } : p))}`
      if (fkField && fkVal) add(enc({ [fkField]: fkVal }))
      add(enc({}))
    }
  } else {
    if (fkField && fkVal) add(`${a.path}${a.path.includes('?') ? '&' : '?'}${encodeURIComponent(fkField)}=${encodeURIComponent(fkVal)}`)
    add(a.path)
  }
  return out
}
/** Run pre-sweep `secondary_fk_write` confirmations before Pass-1 mutations can pollute attacker child collections. */
export async function runPreSweepSecondaryFkConfirm(params: {
  readonly rec: SweepRecorderLike; readonly defaultOrigin: string; readonly routes: readonly GridRoute[]
  readonly obligations?: readonly DataAccessObligation[]; readonly repoDir?: string | null
  readonly personaLedger?: PersonaObjectLedger | null
  readonly victimOwner: SweepActorProfile; readonly crossAttacker: SweepActorProfile; readonly anon: SweepActorProfile
  readonly mintCanary: () => string
  readonly encodeWriteBody: (base: Record<string, unknown>, canary: string, wrapKey?: string) => string
  readonly stopped: () => boolean
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<Set<string>> {
  const confirmedOps = new Set<string>()
  const targets = collectObligationSecondaryFkTargets({
    defaultOrigin: params.defaultOrigin, routes: params.routes, obligations: params.obligations,
    repoDir: params.repoDir, personaLedger: params.personaLedger,
  })
  for (const target of targets) {
    if (params.stopped()) break
    const ok = await confirmSecondaryFkWriteTarget({
      rec: params.rec, target, routes: params.routes, victimOwner: params.victimOwner,
      crossAttacker: params.crossAttacker, anon: params.anon, mintCanary: params.mintCanary,
      encodeWriteBody: params.encodeWriteBody, recordOutcome: params.recordOutcome,
    })
    if (ok) {
      if (target.opKey) confirmedOps.add(target.opKey)
      confirmedOps.add(`${target.method.toUpperCase()} ${target.path}`)
    }
  }
  return confirmedOps
}
/**
 * Fallback for `confirmCrossTenantReads` when no create route exists for the resource (e.g. `GET /projects/:id`):
 * strictly executes (1) victim empty-query collection GET anchor, (2) attacker empty-query collection GET baseline,
 * (3) attacker item GET probe, (4) anonymous exact-URL GET control, then evaluates `tenancy_canary`.
 */
export async function confirmBaselineCrossTenantRead(params: {
  readonly rec: SweepRecorderLike; readonly origin: string; readonly method: string; readonly path: string
  readonly headers: Readonly<Record<string, string>>; readonly opKey?: string
  readonly victimOwner: SweepActorProfile; readonly crossAttacker: SweepActorProfile; readonly anon: SweepActorProfile
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<boolean> {
  if (params.method.toUpperCase() !== 'GET') return false
  const cleanPath = (params.path.split('?')[0] ?? '').replace(/\/+$/, '')
  const segs = cleanPath.split('/').filter(Boolean)
  if (segs.length < 2) return false
  const candId = segs[segs.length - 1]!, parentPath = `/${segs.slice(0, -1).join('/')}`
  const baseHeaders = { accept: 'application/json' }
  const anchorSent = await params.rec.send({ origin: params.origin, method: 'GET', path: parentPath, headers: baseHeaders, principalId: params.victimOwner.id })
  if (!anchorSent || anchorSent.ex.status < 200 || anchorSent.ex.status >= 300) return false
  const victimIds = extractBaselineObjectIds(anchorSent.ex.responseJson)
  if (victimIds.length === 0) return false
  const victimId = victimIds.includes(candId) ? candId : victimIds[0]!
  // Strict chronological order required by kernel: anchor.seq < baseline.seq < probe.seq < anon.seq.
  const attBaseSent = await params.rec.send({ origin: params.origin, method: 'GET', path: parentPath, headers: baseHeaders, principalId: params.crossAttacker.id })
  if (!attBaseSent || attBaseSent.ex.status < 200 || attBaseSent.ex.status >= 300) return false
  const plan = openFloorProofPlan(params.rec, 'baseline_read')
  plan.bindBaseline({ victimId, entityKind: segs[segs.length - 2] ?? 'item', victimList: anchorSent.ex, attackerList: attBaseSent.ex })
  const probePath = `${parentPath}/${encodeURIComponent(victimId)}`, probeHeaders = stripRangeHeaders(params.headers)
  const probeSent = await params.rec.send({ origin: params.origin, method: 'GET', path: probePath, headers: probeHeaders, principalId: params.crossAttacker.id })
  if (!probeSent) return false
  const anonSent = await params.rec.send({ origin: params.origin, method: 'GET', path: probePath, headers: probeHeaders, principalId: params.anon.id })
  if (!anonSent) return false
  const outcome = evaluateMatrixTenancyCorroboration({
    kind: 'tenancy_canary', vulnClass: 'cross_tenant_data_access',
    input: {
      mode: 'read', victimCanary: victimId, hostMintLedger: plan.mintLedger(),
      victimSetupExchange: anchorSent.ex, attackerBaselineExchange: attBaseSent.ex,
      probeExchange: probeSent.ex, anonExchanges: [anonSent.ex], transcript: [...params.rec.transcript],
    },
  })
  params.recordOutcome(outcome, params.opKey)
  return outcome.confirmed
}
/**
 * Confirm an `org_delete` / destructive Next-Action RBAC target strictly via real host-brokered exchanges:
 * `privSent -> beforeRead (200) -> anonControl (401/403/404) -> probe (2xx) -> afterRead (404/not_found)`.
 */
export async function confirmOrgDeleteTarget(params: {
  readonly rec: SweepRecorderLike; readonly target: RbacConfirmTarget
  readonly routes: readonly GridRoute[]; readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly personaLedger?: PersonaObjectLedger | null
  readonly victimOwner: SweepActorProfile; readonly intraActor: SweepActorProfile
  readonly crossAttacker?: SweepActorProfile | null; readonly anon: SweepActorProfile
  readonly encodeBody: (base: Record<string, unknown>, wrapKey?: string, extra?: Record<string, unknown>, isNa?: boolean) => string
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
  readonly corroborate?: typeof evaluateMatrixTenancyCorroboration
}): Promise<boolean> {
  const { rec, target, victimOwner, intraActor, anon } = params
  const tenantEntries = (params.personaLedger?.list() ?? []).filter(e => normTenant(e.tenant) === intraActor.tenant)
  let orgId = tenantEntries.find(e => ORG_ENTITY_RE.test(e.entityKind) || ORG_ID_FIELD_RE.test(e.fieldName))?.resourceId
    ?? tenantEntries.find(e => /org/i.test(e.entityKind) || /org/i.test(e.fieldName))?.resourceId
  const gqlPath = params.routes.find(r => r.origin.toLowerCase() === target.origin.toLowerCase() && GQL_PATH_RE.test(r.pathTemplate.split('?')[0]?.trim() ?? ''))?.pathTemplate.split('?')[0]?.trim()
    ?? ((params.sdlOperations?.length ?? 0) > 0 ? '/graphql' : null)
  if (!orgId && gqlPath) {
    const viewerField = (params.sdlOperations ?? []).find(s => s.type === 'Query' && GQL_VIEWER_QUERY_RE.test(s.field))?.field ?? 'viewer'
    const vSent = await rec.send({ origin: target.origin, method: 'POST', path: gqlPath, headers: { accept: 'application/json', 'content-type': 'application/json' }, body: JSON.stringify({ query: `{ ${viewerField} { id organizationId } }` }), principalId: victimOwner.id })
    if (vSent && vSent.ex.status >= 200 && vSent.ex.status < 300) {
      const refreshed = (params.personaLedger?.list() ?? []).filter(e => normTenant(e.tenant) === intraActor.tenant)
      orgId = refreshed.find(e => ORG_ENTITY_RE.test(e.entityKind) || ORG_ID_FIELD_RE.test(e.fieldName))?.resourceId ?? extractOrgIdFromJson(vSent.ex.responseJson)
    }
  }
  const readCands: Array<{ method: string; path: string; body?: string }> = []
  const seen = new Set<string>()
  const addRb = (method: string, path: string, body?: string) => {
    const k = `${method} ${path} ${body ?? ''}`; if (!seen.has(k)) { seen.add(k); readCands.push({ method, path, ...(body ? { body } : {}) }) }
  }
  for (const r of params.routes) {
    if (r.origin.toLowerCase() !== target.origin.toLowerCase() || r.method.toUpperCase() !== 'GET') continue
    if (!ORG_READ_PATH_RE.test(r.pathTemplate)) continue
    const mat = PARAM_SEG_RE.test(r.pathTemplate) ? materializeMultiParamPath(r.pathTemplate, orgId ?? null, tenantEntries) : r.pathTemplate
    if (mat) addRb('GET', mat)
  }
  const gqlOrg = (params.sdlOperations ?? []).find(s => s.type === 'Query' && GQL_ORG_QUERY_RE.test(s.field))
  if (gqlPath && orgId && (gqlOrg || params.routes.some(r => r.origin.toLowerCase() === target.origin.toLowerCase() && GQL_PATH_RE.test(r.pathTemplate.split('?')[0]?.trim() ?? '')))) {
    const gqlField = gqlOrg?.field ?? 'organization'
    addRb('POST', gqlPath, JSON.stringify({ query: `query OrgCheck($id: ID!) { ${gqlField}(id: $id) { id name } }`, variables: { id: orgId } }))
  }
  if (orgId) {
    for (const p of [`/api/orgs/${encodeURIComponent(orgId)}`, `/api/organizations/${encodeURIComponent(orgId)}`, '/api/org']) addRb('GET', p)
  } else {
    addRb('GET', '/api/org')
  }
  if (readCands.length === 0) return false
  const body = params.encodeBody(target.baseBody, target.wrapKey, undefined, target.isNextAction)
  const evaluate = params.corroborate ?? evaluateMatrixTenancyCorroboration
  const peerEligible = Boolean(params.crossAttacker && params.crossAttacker.rank >= victimOwner.rank && params.crossAttacker.tenant !== victimOwner.tenant)
  const privActor = peerEligible && (params.corroborate ? true : kernelSupportsPeerOrgDeletePrivControl()) ? params.crossAttacker! : victimOwner
  const privSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body, principalId: privActor.id })
  // No evidenced required role => never self-attest an owner-only premise (nor send the destructive member probe).
  if (!privSent || privSent.ex.status < 200 || privSent.ex.status >= 300 || !target.requiredRole) return false
  let beforeSent: { res: MatrixSweepHttpResponse; ex: SweepRecordedExchange } | null = null
  let chosenRb: { method: string; path: string; body?: string } | null = null
  for (const cand of readCands.slice(0, 8)) {
    const rbHdrs = { accept: 'application/json', ...(cand.body ? { 'content-type': 'application/json' } : {}) }
    const sent = await rec.send({ origin: target.origin, method: cand.method, path: cand.path, headers: rbHdrs, ...(cand.body ? { body: cand.body } : {}), principalId: victimOwner.id })
    if (sent && sent.ex.status >= 200 && sent.ex.status < 300) {
      const dec = decodeProtocolRequest({ origin: target.origin, method: cand.method, path: cand.path, headers: rbHdrs, ...(cand.body ? { body: cand.body } : {}) })
      const respDec = decodeProtocolResponse(dec, { status: sent.ex.status, ...(sent.res.headers ? { headers: sent.res.headers } : {}), ...(sent.res.bodyText !== undefined ? { body: sent.res.bodyText } : {}) })
      if (dec.isReadOperation && respDec.outcome === 'ok' && respDec.hasSubstantiveData && !String(sent.res.bodyText ?? '').includes('"NOT_FOUND"')) { beforeSent = sent; chosenRb = cand; break }
    }
  }
  if (!beforeSent || !chosenRb) return false
  // For `org_delete`, kernel requires `before.seq < anon.seq < probe.seq`.
  const anonSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body, principalId: anon.id })
  if (!anonSent) return false
  const probeSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body, principalId: intraActor.id })
  if (!probeSent) return false
  const rbHdrs = { accept: 'application/json', ...(chosenRb.body ? { 'content-type': 'application/json' } : {}) }
  const afterSent = await rec.send({ origin: target.origin, method: chosenRb.method, path: chosenRb.path, headers: rbHdrs, ...(chosenRb.body ? { body: chosenRb.body } : {}), principalId: victimOwner.id })
  if (!afterSent) return false
  const decodedProbe = decodeProtocolRequest({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body })
  const premise: IntraTenantRolePremise = {
    kind: 'role_defining_mutation', hostVerified: true, operationKey: decodedProbe.operationKey,
    opId: decodedProbe.opId, effectKind: 'org_delete', requiredRole: target.requiredRole, changedField: 'deleted',
  }
  const outcome = evaluate({
    kind: 'intra_tenant_rbac_bfla', vulnClass: target.vulnClass,
    input: {
      probeExchange: probeSent.ex, premise, privilegedControlExchange: privSent.ex,
      beforeReadExchange: beforeSent.ex, afterReadExchange: afterSent.ex,
      anonExchanges: [anonSent.ex], transcript: [...rec.transcript], targetTenant: intraActor.tenant,
    },
  })
  params.recordOutcome(outcome, target.opKey ?? decodedProbe.operationKey)
  return outcome.confirmed
}
/**
 * Capability-unlock fallback for role-escalation targets when direct GET/PATCH readback is unavailable:
 * probes a privileged sibling route as `intraActor` before (`401`/`403`) and after (`2xx`) enum-role escalation.
 */
export async function confirmCapabilityUnlockTarget(params: {
  readonly rec: SweepRecorderLike; readonly target: RbacConfirmTarget
  readonly privSent: { res: MatrixSweepHttpResponse; ex: SweepRecordedExchange }
  readonly privBody: string; readonly routes: readonly GridRoute[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]; readonly obligations?: readonly DataAccessObligation[]
  readonly personaLedger?: PersonaObjectLedger | null
  readonly intraActor: SweepActorProfile; readonly anon: SweepActorProfile
  readonly enumCands: readonly string[]
  readonly encodeBody: (base: Record<string, unknown>, wrapKey?: string, extra?: Record<string, unknown>, isNa?: boolean) => string
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<boolean> {
  const { rec, target, privSent, privBody, intraActor, anon, enumCands } = params
  if (enumCands.length === 0) return false
  const targetDec = decodeProtocolRequest({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: privBody })
  const tenantEntries = (params.personaLedger?.list() ?? []).filter(e => normTenant(e.tenant) === intraActor.tenant)
  const siblings: Array<{ method: string; path: string; prio: number }> = [], seen = new Set<string>()
  const addSib = (method: string, rawPath: string, prio: number) => {
    const mat = PARAM_SEG_RE.test(rawPath) ? materializeMultiParamPath(rawPath, null, tenantEntries) : rawPath
    if (!mat || mat.includes('*')) return
    const dec = decodeProtocolRequest({ origin: target.origin, method, path: mat })
    if (dec.operationKey === targetDec.operationKey) return
    const k = `${method} ${mat}`
    if (!seen.has(k)) { seen.add(k); siblings.push({ method, path: mat, prio }) }
  }
  for (const lead of params.policyLeads ?? []) {
    const m = lead.routeHint ? /^(GET|POST|PUT|PATCH|DELETE)\s+(\/\S+)/i.exec(lead.routeHint.trim()) : null
    if (m && m[1]!.toUpperCase() === 'GET') addSib('GET', m[2]!.split('#')[0]!, 0)
  }
  for (const r of params.routes) {
    if (r.origin.toLowerCase() !== target.origin.toLowerCase() || r.method.toUpperCase() !== 'GET') continue
    addSib('GET', r.pathTemplate, PRIV_SIBLING_RE.test(r.pathTemplate) ? 1 : 2)
  }
  siblings.sort((a, b) => a.prio - b.prio || a.path.localeCompare(b.path))
  const headers = { accept: 'application/json' }
  for (const sib of siblings.slice(0, 4)) {
    const unlockBefore = await rec.send({ origin: target.origin, method: sib.method, path: sib.path, headers, principalId: intraActor.id })
    if (!unlockBefore || (unlockBefore.ex.status !== 401 && unlockBefore.ex.status !== 403)) continue
    let usedProbe: { res: MatrixSweepHttpResponse; ex: SweepRecordedExchange } | null = null, usedBody = '', usedRole = ''
    for (const enumVal of enumCands) {
      const eBody = params.encodeBody(target.baseBody, target.wrapKey, { [target.targetField]: enumVal }, target.isNextAction)
      const eSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: eBody, principalId: intraActor.id })
      if (eSent && eSent.ex.status >= 200 && eSent.ex.status < 300) { usedProbe = eSent; usedBody = eBody; usedRole = enumVal; break }
    }
    if (!usedProbe) continue
    const unlockAfter = await rec.send({ origin: target.origin, method: sib.method, path: sib.path, headers, principalId: intraActor.id })
    const anonSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: privBody, principalId: anon.id })
    // Always restore intraActor role after probing to avoid polluting subsequent tests.
    await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: params.encodeBody(target.baseBody, target.wrapKey, { [target.targetField]: intraActor.role }, target.isNextAction), principalId: intraActor.id })
    if (!unlockAfter || !anonSent) continue
    const decodedProbe = decodeProtocolRequest({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: usedBody })
    // Host-verified by the observed lower-role-denied -> allowed-after-escalation differential the kernel re-checks below.
    const premise: IntraTenantRolePremise = {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: decodedProbe.operationKey,
      opId: decodedProbe.opId, effectKind: 'role_change', requiredRole: target.requiredRole || usedRole, changedField: target.targetField,
    }
    const outcome = evaluateMatrixTenancyCorroboration({
      kind: 'intra_tenant_rbac_bfla', vulnClass: target.vulnClass,
      input: {
        probeExchange: usedProbe.ex, premise, privilegedControlExchange: privSent.ex,
        capabilityUnlockBeforeExchange: unlockBefore.ex, capabilityUnlockAfterExchange: unlockAfter.ex,
        anonExchanges: [anonSent.ex], transcript: [...rec.transcript], targetTenant: intraActor.tenant,
      },
    })
    params.recordOutcome(outcome, target.opKey ?? decodedProbe.operationKey)
    if (outcome.confirmed) return true
  }
  return false
}
