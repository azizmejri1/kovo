/**
 * Recall v11 — Host Auto-Choreography for Missing Controls, Victim Seeding & K3 Capability-Lattice Witnesses.
 * Protocol-agnostic (REST, tRPC, GraphQL, Next.js Server Actions, JSON-RPC) choreography invoked by `HostTranscriptAdjudicator`.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { isDefaultOnFlagEnabled } from '../../core/fx/runtime-env.ts'
import { resolveCanonicalArm, type HostExchangeFact, type HostFactLog } from '../../host-fact-log.ts'
import { buildEvidenceFactGraph, type HostCanaryMintRecord, type IntraTenantRolePremise, type RawFactExchangeInput } from '../../kernel/index.ts'
import { assessCapabilityDominance, buildCapabilityLattice } from '../../kernel/support/capability-lattice.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { decodeProtocolRequest, decodeProtocolResponse, type DecodedRequest } from '../../protocol/operation-ir.ts'
import type { AdjudicateTranscriptInput, ExperimentArm, ExperimentArmRole, MissingFactSlot, TranscriptAdjudicationOutcome } from '../adjudicator/transcript-adjudicator.ts'
import { parseJsonSafe, type V11IntraTenantRbacClaim, type V11OracleClaim } from '../adjudicator/v11-claim-adjudicator.ts'
import { isCleanEmptyQueryGet, mintHostTenancyCanary, orderByEntityFitness, walkJsonBfs } from './live-tenancy-baseline-helpers.ts'
import { findReusablePrivilegedControl, privilegedReplayWithConflictRetry } from './priv-control-reuse.ts'
import { probeBoundaryOverSender, type ProbeBoundaryOverSenderResult, type ProbeBoundarySpec } from './probe-boundary-macro.ts'

export const KOVO_V11_CONTROL_CHOREOGRAPHY_ENV = 'KOVO_V11_CONTROL_CHOREOGRAPHY'
/** Default-ON (Layer 1 + Layer 2 certified); `KOVO_V11_CONTROL_CHOREOGRAPHY=0|false|off|no` opts out. */
export function isV11ControlChoreographyEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean { return isDefaultOnFlagEnabled(env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]) }

export interface ChoreographRequest {
  readonly role: ExperimentArmRole; readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>; readonly headers?: Readonly<Record<string, string>>; readonly body?: string
}
export interface ChoreographResponse {
  readonly exchangeId: string; readonly status: number; readonly headers?: Readonly<Record<string, string>>; readonly body?: string; readonly json?: unknown
}
export type ChoreographSendAsPersona = (persona: string, req: ChoreographRequest) => Promise<ChoreographResponse>
export class ChoreographStepUnsent extends Error {
  readonly code: string; constructor(code: string) { super(`choreography step unsent: ${code}`); this.name = 'ChoreographStepUnsent'; this.code = code }
}
export interface PersonaTenantContext {
  readonly hostTenant: string; readonly primary: string | null; readonly byKind: ReadonlyMap<string, string>; readonly allIds: readonly string[]
}
export interface ChoreographMissingControlsInput {
  readonly slot: MissingFactSlot; readonly oracleId: string; readonly rejectedBy?: string | null
  readonly factLog: HostFactLog; readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminalExchangeId: string; readonly ownerExchangeId?: string; readonly controlExchangeId?: string
  readonly sendAsPersona: ChoreographSendAsPersona; readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]; readonly privilegedWitnessCandidates?: readonly ExperimentArm[]
  readonly baselineCollectionCandidates?: readonly ExperimentArm[]; readonly victimSeedCandidates?: readonly ExperimentArm[]
  readonly appTenantByPersona?: ReadonlyMap<string, string | readonly string[]>; readonly maxExchanges?: number
}
export interface ChoreographMissingControlsResult {
  readonly choreographed: boolean; readonly steps: readonly string[]; readonly exchangesSent: number; readonly skipReason: string | null
  readonly terminalExchangeId?: string; readonly ownerExchangeId?: string; readonly controlExchangeId?: string
  readonly witnessExchangeIds: readonly string[]; readonly latticeDominanceObserved: boolean; readonly observedDominantPersona?: string
  readonly mintedRecords?: readonly HostCanaryMintRecord[]
}

const MAX_CONTROL_CHOREOGRAPHY_EXCHANGES = 16
/** K3 witnesses are entity-fitness-ordered and consumed until the request budget runs out (3 exchanges each, after the tail reserve). */
const WITNESS_EXCHANGE_COST = 3, WITNESS_TAIL_RESERVE = 3, PRIVILEGED_REPLAY_RESERVE = 4
export const witnessAffordance = (budget = MAX_CONTROL_CHOREOGRAPHY_EXCHANGES): number => Math.max(1, Math.floor((Math.floor(budget) - WITNESS_TAIL_RESERVE - PRIVILEGED_REPLAY_RESERVE) / WITNESS_EXCHANGE_COST))
const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({ guest: 0, readonly: 0, viewer: 0, member: 1, user: 1, editor: 2, manager: 2, billing: 2, admin: 3, owner: 4, superadmin: 5 })
const ROLE_ORDER: readonly string[] = ['superadmin', 'owner', 'admin', 'billing', 'manager', 'editor', 'member', 'user', 'viewer', 'readonly', 'guest']
const PUBLIC_TENANTS: ReadonlySet<string> = new Set(['', 'anon', 'anonymous', 'public', 'unauthenticated', 'unresolved', 'unknown', 'none', 'null'])
const NON_TENANT_TOKENS: ReadonlySet<string> = new Set([...PUBLIC_TENANTS, 'me', 'self', 'default', 'new', 'create', 'list', 'all', 'true', 'false', 'api', 'v1', 'v2', 'v3', 'trpc', 'graphql'])
const STRIPPED_REPLAY_HEADERS: ReadonlySet<string> = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'content-length', 'host', 'x-api-key', 'x-csrf-token', 'x-xsrf-token',
  'csrf-token', 'x-csrftoken', 'xsrf-token', 'x-csrf', 'x-xsrf', 'anti-forgery-token', 'x-anti-forgery-token', 'requestverificationtoken', '__requestverificationtoken',
])
const TENANT_CONTEXT_HEADERS: ReadonlySet<string> = new Set([
  'x-tenant-id', 'x-org-id', 'x-organization-id', 'x-team-id', 'x-workspace-id', 'x-project-id', 'x-environment-id', 'x-account-id',
  'x-tenant', 'x-org', 'x-workspace', 'x-team', 'x-project', 'x-environment',
])
const ANTI_FORGERY_BODY_KEYS: ReadonlySet<string> = new Set([
  '_csrf', 'csrftoken', 'csrf_token', 'xsrftoken', 'xsrf_token', 'authenticity_token', 'csrfmiddlewaretoken', '__requestverificationtoken', 'antiforgerytoken',
])
const TENANT_ARG_KEY_RE = /^(?:org|org_?id|org_?slug|organization|organization_?id|organization_?slug|tenant|tenant_?id|tenant_?slug|workspace|workspace_?id|workspace_?slug|team|team_?id|team_?slug|project|project_?id|project_?slug|environment|environment_?id|environment_?slug|env|env_?id|account|account_?id|account_?slug)$/i
const TENANT_CONTAINER_SEG_RE = /^(?:orgs?|organizations?|tenants?|workspaces?|teams?|projects?|environments?|envs?|accounts?)$/i
const TENANT_CONTAINER_OBJ_RE = /^(?:orgs?|organizations?|tenants?|workspaces?|teams?|projects?|environments?|envs?|accounts?|memberships?)$/i
const TENANCY_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const HOST_MARKER_GLOBAL_RE = /\b(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}\b/g
const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i
const TEXT_FIELD_RE = /^(?:title|name|text|body|content|description|label|note|summary|value)$/i
const DELETE_OP_RE = /(?:^|[._/-])(?:delete|remove|destroy|purge)(?:$|[._/-])/i
const TOKEN_BOUNDARY_RE = /[^a-z0-9]+/
const SUPPORTED_SLOTS: ReadonlySet<MissingFactSlot> = new Set(['privileged_control', 'victim_anchor', 'attacker_baseline', 'victim_seed', 'role_restriction_premise', 'anon_denied_control'])

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isAnonHandle = (s: string | null | undefined): boolean => { const v = norm(s); return v === '' || v === 'anon' || v === 'anonymous' }
const isNamedTenant = (t: string | null | undefined): boolean => { const v = norm(t); return v.length > 0 && !PUBLIC_TENANTS.has(v) }
const basePathOf = (raw: string): string => ((raw.split(/[?#]/)[0] ?? '/').replace(/\/+$/, '') || '/')
const normKey = (s: string): string => s.trim().toLowerCase().replace(/[_-]/g, '')

function lookupPersona(personas: ReadonlyMap<string, ResolvedPersona>, handle: string | null | undefined): ResolvedPersona | undefined {
  if (!handle) return undefined
  const direct = personas.get(handle); if (direct) return direct
  const want = norm(handle)
  for (const [k, v] of personas) if (norm(k) === want || norm(v.handle) === want) return v
  return undefined
}
function tenantOf(p: ResolvedPersona | undefined): string {
  if (!p) return ''
  const direct = norm(p.tenantRef); if (isNamedTenant(direct)) return direct
  const first = norm(classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef }).tenants[0])
  return isNamedTenant(first) ? first : ''
}
function roleInfoOf(p: ResolvedPersona | undefined): { role: string | null; rank: number } {
  if (!p) return { role: null, rank: -1 }
  const priv = norm(p.privilege); if (priv) return Object.hasOwn(ROLE_RANK, priv) ? { role: priv, rank: ROLE_RANK[priv]! } : { role: priv, rank: -1 }
  const labelTokens = new Set(norm(p.roleLabel).split(TOKEN_BOUNDARY_RE).filter(Boolean))
  for (const r of ROLE_ORDER) if (labelTokens.has(r)) return { role: r, rank: ROLE_RANK[r]! }
  const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef })
  if (cls.elevated) return { role: cls.rank >= 5 ? 'owner' : 'admin', rank: cls.rank >= 5 ? 4 : 3 }
  return cls.tier === 'low' ? { role: 'viewer', rank: 0 } : { role: null, rank: -1 }
}
const rankOf = (p: ResolvedPersona | undefined): number => roleInfoOf(p).rank
const roleOf = (p: ResolvedPersona | undefined): string | null => roleInfoOf(p).role

/** Combine `path` and optional `query` map into a single `pathAndQuery` string without duplicating `?`. */
export function mergePathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  if (!query || Object.keys(query).length === 0) return path
  const hashIdx = path.indexOf('#'), hash = hashIdx >= 0 ? path.slice(hashIdx) : '', noHash = hashIdx >= 0 ? path.slice(0, hashIdx) : path
  const qIdx = noHash.indexOf('?'), base = qIdx >= 0 ? noHash.slice(0, qIdx) : noHash
  const params = new URLSearchParams(qIdx >= 0 ? noHash.slice(qIdx + 1) : '')
  for (const [k, v] of Object.entries(query)) params.set(k, v)
  const qs = params.toString()
  return `${base}${qs ? `?${qs}` : ''}${hash}`
}
function parentPathOf(rawPath: string): string | null {
  const segs = basePathOf(rawPath).split('/').filter(Boolean)
  return segs.length > 1 ? `/${segs.slice(0, -1).join('/')}` : null
}
function sanitizeReplayHeaders(raw: Readonly<Record<string, string>> | undefined, method: string, hasBody: boolean, stripTenantHeaders = false): Record<string, string> {
  const out: Record<string, string> = {}, isGet = method.toUpperCase() === 'GET' || method.toUpperCase() === 'HEAD'
  for (const [k, v] of Object.entries(raw ?? {})) {
    const kl = k.trim().toLowerCase()
    if (!kl || STRIPPED_REPLAY_HEADERS.has(kl) || (stripTenantHeaders && TENANT_CONTEXT_HEADERS.has(kl)) || (isGet && (kl === 'content-type' || kl === 'range'))) continue
    out[k] = v
  }
  if (!isGet && hasBody && !Object.keys(out).some(k => k.toLowerCase() === 'content-type')) out['content-type'] = 'application/json'
  return out
}
function stripCsrfFromJson(node: unknown, depth = 0): unknown {
  if (depth > 8 || node === null || node === undefined || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(item => stripCsrfFromJson(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) if (!ANTI_FORGERY_BODY_KEYS.has(k.trim().toLowerCase())) out[k] = stripCsrfFromJson(v, depth + 1)
  return out
}
function stripAntiForgeryBody(rawBody: string | undefined, headers?: Readonly<Record<string, string>>): string | undefined {
  if (rawBody === undefined) return undefined
  const parsed = parseJsonSafe(rawBody)
  if (parsed !== undefined) return JSON.stringify(stripCsrfFromJson(parsed))
  const ct = Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1]?.toLowerCase() ?? ''
  if (ct.includes('application/x-www-form-urlencoded') || (!rawBody.includes('\n') && rawBody.includes('='))) {
    const params = new URLSearchParams(rawBody)
    let changed = false
    for (const k of [...params.keys()]) if (ANTI_FORGERY_BODY_KEYS.has(k.trim().toLowerCase())) { params.delete(k); changed = true }
    if (changed) return params.toString()
  }
  return rawBody
}
function decodeFact(f: HostExchangeFact): DecodedRequest {
  return decodeProtocolRequest({ origin: f.origin, method: f.method, path: f.pathAndQuery, headers: f.requestHeaders, ...(f.rawRequestBody !== null ? { body: f.rawRequestBody } : {}) })
}
function requestFromFact(f: HostExchangeFact, role: ExperimentArmRole, stripMarkers = false, crossPersona = false): ChoreographRequest {
  const method = f.method.toUpperCase()
  let rawBody = f.rawRequestBody !== null ? (stripMarkers ? f.rawRequestBody.replace(HOST_MARKER_GLOBAL_RE, 'kovo-ctrl-baseline') : f.rawRequestBody) : undefined
  if (crossPersona && rawBody !== undefined) rawBody = stripAntiForgeryBody(rawBody, f.requestHeaders)
  return {
    role, origin: f.origin, method, path: f.pathAndQuery,
    headers: sanitizeReplayHeaders(f.requestHeaders, method, rawBody !== undefined && rawBody.trim().startsWith('{'), crossPersona),
    ...(rawBody !== undefined ? { body: rawBody } : {}),
  }
}
function requestFromArm(arm: ExperimentArm, role: ExperimentArmRole, crossPersona = false): ChoreographRequest {
  const method = arm.method.toUpperCase(), path = mergePathAndQuery(arm.path, arm.query)
  const body = crossPersona ? stripAntiForgeryBody(arm.body, arm.headers) : arm.body
  return { role, origin: arm.origin, method, path, headers: sanitizeReplayHeaders(arm.headers, method, body !== undefined && body.trim().startsWith('{'), crossPersona), ...(body !== undefined ? { body } : {}) }
}
function tenantKindOfKey(rawKey: string): string | null {
  const k = rawKey.trim().toLowerCase().replace(/^x-/, '').replace(/[-_]?(?:id|slug)$/, '').replace(/s$/, '')
  if (k === 'org' || k === 'organization') return 'org'
  if (k === 'tenant' || k === 'workspace' || k === 'team' || k === 'project' || k === 'account') return k
  return k === 'environment' || k === 'env' ? 'environment' : null
}
function isUsableTenantVal(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false
  const t = raw.trim()
  return t.length >= 2 && t.length <= 128 && !NON_TENANT_TOKENS.has(t.toLowerCase()) && !/\s/.test(t)
}

/** Resolve a persona's real observed app tenant IDs (UUIDs/slugs) from metadata, World Builder `appTenant`, and prior 2xx readback facts. */
export function resolvePersonaAppTenantIds(
  persona: ResolvedPersona | undefined, factLog?: HostFactLog, extraAppTenants?: string | readonly string[],
  opts?: { readonly excludeExchangeId?: string; readonly foreignHostTenants?: ReadonlySet<string> },
): PersonaTenantContext {
  const hostTenant = tenantOf(persona), byKind = new Map<string, string>(), allIds: string[] = [], seen = new Set<string>()
  const add = (val: unknown, kind?: string | null): void => {
    const str = typeof val === 'number' && Number.isFinite(val) ? String(val) : val
    if (!isUsableTenantVal(str)) return
    const trimmed = str.trim(), lc = trimmed.toLowerCase()
    if (opts?.foreignHostTenants?.has(lc) && lc !== hostTenant) return
    if (!seen.has(lc)) { seen.add(lc); allIds.push(trimmed) }
    if (kind && !byKind.has(kind)) byKind.set(kind, trimmed)
  }
  const addList = (v: string | readonly string[] | undefined): void => { if (v) for (const item of Array.isArray(v) ? v : [v]) add(item, 'org') }
  addList(extraAppTenants)
  const meta = persona as (ResolvedPersona & { appTenant?: string; appTenantId?: string; appTenants?: readonly string[]; tenantIds?: readonly string[] }) | undefined
  add(meta?.appTenant, 'org'); add(meta?.appTenantId, 'org'); addList(meta?.appTenants); addList(meta?.tenantIds)
  const walkObj = (node: unknown, parentKind: string | null, depth: number): void => {
    if (depth > 6 || !node || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const item of node.slice(0, 16)) walkObj(item, parentKind, depth + 1); return }
    const rec = node as Record<string, unknown>
    if (parentKind) for (const k of ['id', 'uuid', 'slug']) if (isUsableTenantVal(rec[k])) add(rec[k], parentKind)
    for (const [k, v] of Object.entries(rec)) {
      if (TENANT_ARG_KEY_RE.test(k) && (typeof v === 'string' || typeof v === 'number')) add(v, tenantKindOfKey(k))
      if (v && typeof v === 'object') walkObj(v, TENANT_CONTAINER_OBJ_RE.test(k) ? (tenantKindOfKey(k) ?? 'org') : null, depth + 1)
    }
  }
  const harvestFact = (f: HostExchangeFact): void => {
    const segs = (f.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
    for (let i = 1; i < segs.length; i += 1) {
      if (!TENANT_CONTAINER_SEG_RE.test(segs[i - 1]!)) continue
      let dec = segs[i]!; try { dec = decodeURIComponent(dec) } catch { /* raw */ }
      add(dec, tenantKindOfKey(segs[i - 1]!))
    }
    const qIdx = f.pathAndQuery.indexOf('?')
    if (qIdx >= 0) for (const [k, v] of new URLSearchParams(f.pathAndQuery.slice(qIdx + 1)).entries()) {
      if (k === 'input') walkObj(parseJsonSafe(v), null, 0); else if (TENANT_ARG_KEY_RE.test(k)) add(v, tenantKindOfKey(k))
    }
    for (const [k, v] of Object.entries(f.requestHeaders ?? {})) if (TENANT_CONTEXT_HEADERS.has(k.trim().toLowerCase())) add(v, tenantKindOfKey(k))
    walkObj(parseJsonSafe(f.rawRequestBody), null, 0); walkObj(parseJsonSafe(f.rawResponseBody), null, 0)
  }
  if (factLog && persona) {
    const pHandle = norm(persona.handle)
    const facts = factLog.orderedExchanges().filter(f => f.exchangeId !== opts?.excludeExchangeId && (f.status ?? 0) >= 200 && (f.status ?? 0) < 300 && !isAnonHandle(f.actor))
    for (const f of facts) if (norm(f.actor) === pHandle) harvestFact(f)
    if (isNamedTenant(hostTenant)) for (const f of facts) if (norm(f.actor) !== pHandle && norm(f.actorTenant) === hostTenant) harvestFact(f)
  }
  const primary = allIds[0] ?? (isNamedTenant(hostTenant) ? hostTenant : null)
  if (isNamedTenant(hostTenant)) add(hostTenant)
  return { hostTenant, primary, byKind, allIds }
}
function toTenantCtx(v: string | PersonaTenantContext): PersonaTenantContext {
  if (typeof v !== 'string') return v
  const t = v.trim()
  return { hostTenant: norm(t), primary: t || null, byKind: new Map(t ? [['org', t]] : []), allIds: t ? [t] : [] }
}
function buildTenantValueMap(fromCtx: PersonaTenantContext, toCtx: PersonaTenantContext): { valMap: Map<string, string>; toByKind: ReadonlyMap<string, string> } {
  const valMap = new Map<string, string>(), toNormSet = new Set(toCtx.allIds.map(norm))
  for (const [kind, fromId] of fromCtx.byKind) {
    const toId = toCtx.byKind.get(kind) ?? toCtx.primary
    if (toId && norm(fromId) !== norm(toId) && !toNormSet.has(norm(fromId))) valMap.set(norm(fromId), toId)
  }
  if (fromCtx.primary && toCtx.primary && norm(fromCtx.primary) !== norm(toCtx.primary) && !toNormSet.has(norm(fromCtx.primary)) && !valMap.has(norm(fromCtx.primary))) valMap.set(norm(fromCtx.primary), toCtx.primary)
  for (const fromId of fromCtx.allIds) {
    const fLc = norm(fromId)
    if (valMap.has(fLc) || toNormSet.has(fLc)) continue
    const fallback = (fLc === fromCtx.hostTenant && isNamedTenant(toCtx.hostTenant)) ? toCtx.hostTenant : toCtx.primary
    if (fallback && norm(fallback) !== fLc) valMap.set(fLc, fallback)
  }
  return { valMap, toByKind: toCtx.byKind }
}
function lookupTenantReplacement(val: string, key: string | null, valMap: ReadonlyMap<string, string>, toByKind: ReadonlyMap<string, string>): string | null {
  const vLc = norm(val)
  if (!valMap.has(vLc)) return null
  const kind = key ? tenantKindOfKey(key) : null
  return (kind && toByKind.has(kind)) ? toByKind.get(kind)! : (valMap.get(vLc) ?? null)
}
function rewriteTenantInValue(node: unknown, valMap: ReadonlyMap<string, string>, toByKind: ReadonlyMap<string, string>, depth = 0): unknown {
  if (depth > 6 || node === null || node === undefined || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(item => rewriteTenantInValue(item, valMap, toByKind, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    out[k] = typeof v === 'string'
      ? ((TENANT_ARG_KEY_RE.test(k) ? lookupTenantReplacement(v, k, valMap, toByKind) : (valMap.get(norm(v)) ?? null)) ?? v)
      : rewriteTenantInValue(v, valMap, toByKind, depth + 1)
  }
  return out
}

/** Rewrite tenant-scoped path segments, query/body args (GraphQL, tRPC `?input=`, REST), and tenant headers by observed app tenant ID. */
export function rewriteTenantContext(
  req: ChoreographRequest, fromTenant: string | PersonaTenantContext, toTenant: string | PersonaTenantContext,
  opts?: { readonly stripUnmatchedTenantHeaders?: boolean },
): ChoreographRequest {
  const { valMap, toByKind } = buildTenantValueMap(toTenantCtx(fromTenant), toTenantCtx(toTenant))
  const hashIdx = req.path.indexOf('#'), hash = hashIdx >= 0 ? req.path.slice(hashIdx) : '', noHash = hashIdx >= 0 ? req.path.slice(0, hashIdx) : req.path
  const qIdx = noHash.indexOf('?'), rawBase = qIdx >= 0 ? noHash.slice(0, qIdx) : noHash
  let nextBase = rawBase
  if (valMap.size > 0 && rawBase.includes('/')) {
    const segs = rawBase.split('/')
    let pathChanged = false
    for (let i = 1; i < segs.length; i += 1) {
      const rawSeg = segs[i]!
      if (!rawSeg) continue
      let dec = rawSeg; try { dec = decodeURIComponent(rawSeg) } catch { /* raw */ }
      const prev = segs[i - 1] ?? '', isChild = TENANT_CONTAINER_SEG_RE.test(prev)
      if (!isChild && (dec.length < 3 || NON_TENANT_TOKENS.has(dec.toLowerCase()))) continue
      const rep = lookupTenantReplacement(dec, isChild ? prev : null, valMap, toByKind)
      if (rep) { segs[i] = encodeURIComponent(rep); pathChanged = true }
    }
    if (pathChanged) nextBase = segs.join('/')
  }
  let nextQueryStr = qIdx >= 0 ? noHash.slice(qIdx + 1) : ''
  if (valMap.size > 0 && qIdx >= 0) {
    const params = new URLSearchParams(nextQueryStr)
    let changed = false
    for (const [k, v] of [...params.entries()]) {
      if (k === 'input') {
        const parsed = parseJsonSafe(v)
        if (parsed !== undefined) { const rw = JSON.stringify(rewriteTenantInValue(parsed, valMap, toByKind)); if (rw !== v) { params.set(k, rw); changed = true } }
      } else {
        const rep = TENANT_ARG_KEY_RE.test(k) ? lookupTenantReplacement(v, k, valMap, toByKind) : (valMap.get(norm(v)) ?? null)
        if (rep) { params.set(k, rep); changed = true }
      }
    }
    if (changed) nextQueryStr = params.toString()
  }
  const nextPath = `${nextBase}${qIdx >= 0 && nextQueryStr ? `?${nextQueryStr}` : ''}${hash}`
  let nextQuery = req.query
  if (valMap.size > 0 && req.query) {
    const qOut: Record<string, string> = {}; let qChanged = false
    for (const [k, v] of Object.entries(req.query)) {
      const rep = TENANT_ARG_KEY_RE.test(k) ? lookupTenantReplacement(v, k, valMap, toByKind) : (valMap.get(norm(v)) ?? null)
      qOut[k] = rep ?? v; if (rep) qChanged = true
    }
    if (qChanged) nextQuery = qOut
  }
  let nextBody = req.body
  if (valMap.size > 0 && req.body !== undefined) { const parsed = parseJsonSafe(req.body); if (parsed !== undefined) nextBody = JSON.stringify(rewriteTenantInValue(parsed, valMap, toByKind)) }
  let nextHeaders = req.headers
  if (req.headers) {
    const hOut: Record<string, string> = {}; let hChanged = false
    for (const [k, v] of Object.entries(req.headers)) {
      if (TENANT_CONTEXT_HEADERS.has(k.trim().toLowerCase())) {
        const rep = lookupTenantReplacement(v, k, valMap, toByKind)
        if (rep) { hOut[k] = rep; hChanged = true } else if (opts?.stripUnmatchedTenantHeaders) hChanged = true; else hOut[k] = v
      } else hOut[k] = v
    }
    if (hChanged) nextHeaders = hOut
  }
  return { ...req, path: nextPath, ...(nextQuery ? { query: nextQuery } : {}), ...(nextHeaders ? { headers: nextHeaders } : {}), ...(nextBody !== undefined ? { body: nextBody } : {}) }
}

function findSameTenantPeers(personas: ReadonlyMap<string, ResolvedPersona>, probePersona: string): ResolvedPersona[] {
  const probe = lookupPersona(personas, probePersona), pTenant = tenantOf(probe), pRank = rankOf(probe)
  if (!isNamedTenant(pTenant)) return []
  const peers: ResolvedPersona[] = [], seen = new Set<string>()
  for (const [handle, rec] of personas) {
    const key = norm(rec.handle || handle)
    if (seen.has(key) || isAnonHandle(key) || key === norm(probePersona)) continue
    seen.add(key); if (tenantOf(rec) !== pTenant) continue
    const r = rankOf(rec); if (pRank >= 0 && r >= 0 && r <= pRank) continue
    peers.push(rec)
  }
  return peers.sort((a, b) => rankOf(b) - rankOf(a))
}
function findCrossTenantVictim(
  personas: ReadonlyMap<string, ResolvedPersona>, probePersona: string,
  hostMintLedger?: readonly HostCanaryMintRecord[], factLog?: HostFactLog, ownerExchangeId?: string,
): ResolvedPersona | null {
  const probeTenant = tenantOf(lookupPersona(personas, probePersona))
  if (ownerExchangeId && factLog) {
    const rec = factLog.getExchange(ownerExchangeId)?.actor ? lookupPersona(personas, factLog.getExchange(ownerExchangeId)!.actor) : undefined
    if (rec && !isAnonHandle(rec.handle) && isNamedTenant(tenantOf(rec)) && tenantOf(rec) !== probeTenant) return rec
  }
  for (const m of hostMintLedger ?? []) if ((m.purpose === 'victim_seed' || m.purpose === 'victim_baseline_id') && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== probeTenant) {
    const rec = lookupPersona(personas, m.ownerPersona); if (rec && !isAnonHandle(rec.handle)) return rec
  }
  const cands: ResolvedPersona[] = []
  for (const rec of personas.values()) if (!isAnonHandle(rec.handle) && norm(rec.handle) !== norm(probePersona) && isNamedTenant(tenantOf(rec)) && (!probeTenant || tenantOf(rec) !== probeTenant)) cands.push(rec)
  return cands.sort((a, b) => rankOf(b) - rankOf(a))[0] ?? null
}

/** True ONLY when a `TENANCY_CANARY_RE` victim canary is bound to a non-anon victim exchange recorded in `factLog`. */
export function hasBoundVictimSeedInFactLog(
  factLog: HostFactLog, probeTenant: string, hostMintLedger?: readonly HostCanaryMintRecord[], victim?: ResolvedPersona,
): boolean {
  const exchanges = factLog.orderedExchanges()
  const isVictimFact = (f: HostExchangeFact): boolean => {
    if (isAnonHandle(f.actor)) return false
    const t = norm(f.actorTenant) || (victim && norm(f.actor) === norm(victim.handle) ? tenantOf(victim) : '')
    return isNamedTenant(t) && t !== probeTenant
  }
  const boundInLog = (canary: string, mintedId?: string): boolean => {
    if (!TENANCY_CANARY_RE.test(canary)) return false
    if (mintedId) { const f = factLog.getExchange(mintedId); if (f && isVictimFact(f)) return true }
    return exchanges.some(f => isVictimFact(f) && (f.pathAndQuery.includes(canary) || Boolean(f.rawRequestBody?.includes(canary)) || Boolean(f.rawResponseBody?.includes(canary))))
  }
  if ((hostMintLedger ?? []).some(m => m.purpose === 'victim_seed' && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== probeTenant && boundInLog(m.canary, m.mintedInExchangeId))) return true
  return Boolean(victim && isNamedTenant(tenantOf(victim)) && tenantOf(victim) !== probeTenant && (victim.canaryMarkers ?? []).some(c => boundInLog(c.trim())))
}
function hasDominanceInFactLog(factLog: HostFactLog, personas: ReadonlyMap<string, ResolvedPersona>, tenant: string, inferior: string, superior: string): boolean {
  const raw: RawFactExchangeInput[] = factLog.orderedExchanges().map(f => {
    const pRec = f.actor ? lookupPersona(personas, f.actor) : undefined, reqJson = parseJsonSafe(f.rawRequestBody), resJson = parseJsonSafe(f.rawResponseBody)
    return {
      exchangeId: f.exchangeId, seq: f.seq, timestampMs: f.timestampMs ?? null, origin: f.origin, method: f.method, pathAndQuery: f.pathAndQuery,
      actorPersona: f.actor, tenant: f.actorTenant ?? (tenantOf(pRec) || null), role: roleOf(pRec) ?? f.actorRole, status: f.status,
      requestHeaders: f.requestHeaders, requestBody: f.rawRequestBody, ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      responseHeaders: f.responseHeaders, responseBody: f.rawResponseBody, ...(resJson !== undefined ? { responseJson: resJson } : {}),
    }
  })
  return assessCapabilityDominance(buildCapabilityLattice(buildEvidenceFactGraph({ exchanges: raw }).exchanges), tenant, inferior, superior)
}
/** Every distinct same-origin read witness candidate: explicit arms first, then fact-log reads by entity-type fitness (budget-consumed). */
function collectWitnessCandidates(factLog: HostFactLog, termFact: HostExchangeFact, termDecoded: DecodedRequest, explicit?: readonly ExperimentArm[]): ChoreographRequest[] {
  const seen = new Set<string>(), originLc = norm(termFact.origin)
  const accept = (req: ChoreographRequest): boolean => {
    const dec = decodeProtocolRequest({ origin: req.origin, method: req.method, path: req.path, headers: req.headers, ...(req.body !== undefined ? { body: req.body } : {}) })
    const key = `${dec.operationKey}|${req.path}|${req.body ?? ''}`
    if (norm(req.origin) !== originLc || dec.operationKey === termDecoded.operationKey || seen.has(key)) return false
    seen.add(key); return true
  }
  const explicitReqs = (explicit ?? []).map(arm => requestFromArm(arm, 'privileged_control', true)).filter(accept) // dedupe explicit arms first
  const facts = factLog.orderedExchanges().filter(f => f.exchangeId !== termFact.exchangeId && norm(f.origin) === originLc && decodeFact(f).isReadOperation)
  const factReqs = facts.map(f => requestFromFact(f, 'privileged_control', true, true)).filter(accept)
  return [...explicitReqs, ...orderByEntityFitness(factReqs, termFact.pathAndQuery, r => r.path)]
}
/** Pick canonical baseline collection read ONLY from explicit arms, attacker's own facts (never victim's!), or REST parent path. */
function resolveCanonicalBaselineArm(
  factLog: HostFactLog, termFact: HostExchangeFact, termDecoded: DecodedRequest, probePersona: string, explicit?: readonly ExperimentArm[],
): ChoreographRequest | null {
  const originLc = norm(termFact.origin), attackerLc = norm(probePersona)
  const isClean = (req: ChoreographRequest): boolean => norm(req.origin) === originLc && isCleanEmptyQueryGet({ method: req.method, path: req.path, requestHeaders: req.headers, ...(req.body !== undefined ? { requestBody: req.body } : {}) })
  for (const arm of explicit ?? []) {
    const req = requestFromArm(arm, 'attacker_baseline', false)
    if (decodeProtocolRequest({ origin: req.origin, method: req.method, path: req.path, headers: req.headers, ...(req.body !== undefined ? { body: req.body } : {}) }).transport === termDecoded.transport && isClean(req)) return req
  }
  for (const arm of explicit ?? []) { const req = requestFromArm(arm, 'attacker_baseline', false); if (isClean(req)) return req }
  for (const f of [...factLog.orderedExchanges()].reverse()) {
    if (f.exchangeId === termFact.exchangeId || norm(f.origin) !== originLc || norm(f.actor) !== attackerLc) continue
    const dec = decodeFact(f)
    if (dec.transport === termDecoded.transport && dec.isReadOperation) { const req = requestFromFact(f, 'attacker_baseline', true, false); if (isClean(req)) return req }
  }
  if (termDecoded.transport === 'rest' && termDecoded.isReadOperation) {
    const parent = parentPathOf(termFact.pathAndQuery)
    if (parent && parent !== basePathOf(termFact.pathAndQuery)) return { role: 'attacker_baseline', origin: termFact.origin, method: 'GET', path: parent, headers: sanitizeReplayHeaders(termFact.requestHeaders, 'GET', false, false) }
  }
  return null
}
function matchesAnyPremise(premises: readonly IntraTenantRolePremise[] | undefined, decoded: DecodedRequest): boolean {
  return Boolean(premises?.some(p => p.hostVerified === true && (
    p.operationKey === decoded.operationKey || (p.opId !== undefined && p.opId === decoded.opId)
    || (decoded.transport === 'trpc' && p.operationKey.includes(decoded.opId.replace(/^trpc:/, '')))
    || (decoded.transport === 'graphql' && p.operationKey.includes(decoded.opId))
  )))
}
/** Object id of the node carrying the seeded canary (visited-set BFS over the whole create response; deepest/last hit wins). */
function findSeededObjectId(root: unknown, canary: string): string | null {
  let hit: string | null = null
  walkJsonBfs(root, node => {
    if (Array.isArray(node)) return
    let hasCanary = false, objId: string | null = null
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (typeof v === 'string' && v.includes(canary)) hasCanary = true
      if (!objId && ID_KEY_RE.test(normKey(k)) && (typeof v === 'string' || typeof v === 'number')) { const s = String(v).trim(); if (s.length > 0 && s.length <= 128) objId = s }
    }
    if (hasCanary && objId) hit = objId
  })
  return hit
}
function replaceObjectIdInJson(node: unknown, victimId: string, mutationCanary?: string, depth = 0): { out: unknown; injectedCanary: boolean } {
  if (depth > 6 || !node || typeof node !== 'object' || Array.isArray(node)) return { out: node, injectedCanary: false }
  const out: Record<string, unknown> = {}; let injectedCanary = false
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (typeof v === 'string' && !TENANT_ARG_KEY_RE.test(k) && (ID_KEY_RE.test(normKey(k)) || /(?:id|uuid)$/i.test(k))) out[k] = victimId
    else if (mutationCanary && !injectedCanary && typeof v === 'string' && TEXT_FIELD_RE.test(k)) { out[k] = mutationCanary; injectedCanary = true }
    else if (v && typeof v === 'object' && !Array.isArray(v)) { const sub = replaceObjectIdInJson(v, victimId, injectedCanary ? undefined : mutationCanary, depth + 1); out[k] = sub.out; injectedCanary ||= sub.injectedCanary }
    else out[k] = v
  }
  return { out, injectedCanary }
}
function retargetMutationProbe(termFact: HostExchangeFact, termDecoded: DecodedRequest, victimId: string, mutationCanary?: string, crossPersona = false): ChoreographRequest {
  const base = requestFromFact(termFact, crossPersona ? 'anon_control' : 'probe', false, crossPersona)
  let nextPath = base.path
  if (termDecoded.transport === 'rest') {
    const parent = parentPathOf(base.path)
    if (parent) { const qIdx = base.path.indexOf('?'); nextPath = `${parent}/${encodeURIComponent(victimId)}${qIdx >= 0 ? base.path.slice(qIdx) : ''}` }
  }
  const qIdx = nextPath.indexOf('?')
  if (qIdx >= 0) {
    const params = new URLSearchParams(nextPath.slice(qIdx + 1)); let changed = false
    for (const [k] of [...params.entries()]) if (!TENANT_ARG_KEY_RE.test(k) && ID_KEY_RE.test(normKey(k))) { params.set(k, victimId); changed = true }
    if (changed) nextPath = `${nextPath.slice(0, qIdx)}?${params.toString()}`
  }
  let nextBody = base.body
  if (nextBody !== undefined) {
    const parsed = parseJsonSafe(nextBody)
    if (parsed !== undefined && typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      const rep = replaceObjectIdInJson(parsed, victimId, mutationCanary), obj = rep.out as Record<string, unknown>
      if (mutationCanary && !rep.injectedCanary) obj.title = mutationCanary
      nextBody = JSON.stringify(obj)
    }
  } else if (mutationCanary) nextBody = JSON.stringify({ title: mutationCanary })
  return { ...base, path: nextPath, ...(nextBody !== undefined ? { body: nextBody } : {}) }
}

interface DispatchedStep { readonly exchangeId: string; readonly status: number; readonly ok: boolean; readonly denied: boolean; readonly substantive: boolean; readonly json?: unknown; readonly seq: number }

/** Execute one bounded, protocol-agnostic auto-choreography pass for a typed kernel `MissingFactSlot`. */
export async function choreographMissingControls(input: ChoreographMissingControlsInput): Promise<ChoreographMissingControlsResult> {
  const empty = (skipReason: string): ChoreographMissingControlsResult => ({ choreographed: false, steps: [], exchangesSent: 0, skipReason, witnessExchangeIds: [], latticeDominanceObserved: false })
  if (!SUPPORTED_SLOTS.has(input.slot)) return empty(`unsupported_slot:${input.slot}`)
  const termFact = input.factLog.getExchange(input.terminalExchangeId)
  if (!termFact || isAnonHandle(termFact.actor)) return empty('missing_or_anon_terminal')

  const probePersona = termFact.actor!, probeRec = lookupPersona(input.personas, probePersona)
  const probeTenant = tenantOf(probeRec) || norm(termFact.actorTenant), termDecoded = decodeFact(termFact)
  const budget = Math.max(1, Math.min(MAX_CONTROL_CHOREOGRAPHY_EXCHANGES, Math.floor(input.maxExchanges ?? MAX_CONTROL_CHOREOGRAPHY_EXCHANGES)))
  const allHostTenants = new Set<string>([...input.personas.values()].map(tenantOf).filter(isNamedTenant))
  const steps: string[] = [], witnessExchangeIds: string[] = [], mintedRecords: HostCanaryMintRecord[] = []
  let exchangesSent = 0, nextTerminalId: string | undefined, nextOwnerId: string | undefined = input.ownerExchangeId
  let nextControlId: string | undefined = input.controlExchangeId, latticeDominanceObserved = false, observedDominantPersona: string | undefined, reusedPrivilegedControl = false

  const dispatch = async (label: string, persona: string, req: ChoreographRequest): Promise<DispatchedStep | null> => {
    if (exchangesSent >= budget) return null
    exchangesSent += 1
    let res: ChoreographResponse
    try { res = await input.sendAsPersona(persona, req) } catch (err) {
      if (!(err instanceof ChoreographStepUnsent)) throw err
      steps.push(`${label}_unsent:${persona}:${req.method}`); return null
    }
    const pRec = isAnonHandle(persona) ? undefined : lookupPersona(input.personas, persona), pTenant = tenantOf(pRec), pRole = roleOf(pRec)
    const pathAndQuery = mergePathAndQuery(req.path, req.query), rawResponseBody = res.body ?? (res.json !== undefined ? JSON.stringify(res.json) : null)
    const factArm = req.role === 'victim_setup' ? 'setup' : (req.role === 'probe' || req.role === 'attacker_baseline' ? 'probe' : 'control')
    if (!input.factLog.getExchange(res.exchangeId)) {
      input.factLog.recordExchange({
        exchangeId: res.exchangeId, origin: req.origin, method: req.method, pathAndQuery, status: res.status, requestHeaders: req.headers ?? {},
        rawRequestBody: req.body ?? null, responseHeaders: res.headers ?? {}, rawResponseBody, actor: isAnonHandle(persona) ? null : persona,
        ...(pTenant ? { actorTenant: pTenant } : {}), ...(pRole ? { actorRole: pRole as HostExchangeFact['actorRole'] } : {}), arm: factArm,
      })
    }
    const recorded = input.factLog.getExchange(res.exchangeId), effBody = recorded?.rawResponseBody ?? rawResponseBody, effJson = res.json ?? parseJsonSafe(effBody)
    const decReq = decodeProtocolRequest({ origin: req.origin, method: req.method, path: pathAndQuery, headers: req.headers, ...(req.body !== undefined ? { body: req.body } : {}) })
    const decRes = decodeProtocolResponse(decReq, { status: res.status, headers: recorded?.responseHeaders ?? res.headers ?? {}, ...(effBody !== null ? { body: effBody } : {}), ...(effJson !== undefined ? { json: effJson } : {}) })
    steps.push(`${label}:${persona}:${req.method}:${res.status}`)
    return {
      exchangeId: res.exchangeId, status: res.status, seq: recorded?.seq ?? input.factLog.orderedExchanges().length,
      ok: res.status >= 200 && res.status < 300 && decRes.outcome === 'ok', denied: res.status === 401 || res.status === 403 || decRes.outcome === 'denied',
      substantive: decRes.hasSubstantiveData, ...(effJson !== undefined ? { json: effJson } : {}),
    }
  }
  const runK3WitnessDiscovery = async (peers: readonly ResolvedPersona[], reserveTail = 0): Promise<void> => {
    if (!isNamedTenant(probeTenant) || peers.length === 0) return
    for (const peer of peers) if (hasDominanceInFactLog(input.factLog, input.personas, probeTenant, probePersona, peer.handle)) { latticeDominanceObserved = true; observedDominantPersona = peer.handle; return }
    for (const peer of peers) for (const cand of collectWitnessCandidates(input.factLog, termFact, termDecoded, input.privilegedWitnessCandidates)) {
      if (exchangesSent + 3 + reserveTail > budget) return
      const privRes = await dispatch('k3_witness_priv', peer.handle, { ...cand, role: 'privileged_control' })
      if (!privRes || !privRes.ok || !privRes.substantive) continue
      const low1 = await dispatch('k3_witness_low_1', probePersona, { ...cand, role: 'denied_control' }); if (!low1 || !low1.denied) continue
      const low2 = await dispatch('k3_witness_low_2', probePersona, { ...cand, role: 'denied_control' }); if (!low2 || !low2.denied) continue
      witnessExchangeIds.push(privRes.exchangeId, low1.exchangeId, low2.exchangeId)
      if (hasDominanceInFactLog(input.factLog, input.personas, probeTenant, probePersona, peer.handle)) { latticeDominanceObserved = true; observedDominantPersona = peer.handle; return }
    }
  }
  const replayPrivilegedProbeAnon = async (privHandle: string): Promise<void> => {
    const handleOf = (actor: string | null): string => norm(lookupPersona(input.personas, actor)?.handle ?? actor), peerHandles = new Set(findSameTenantPeers(input.personas, probePersona).map(p => norm(p.handle)))
    const reused = findReusablePrivilegedControl({ factLog: input.factLog, termFact, termDecoded, peerHandles, handleOf, probeTenant, preferHandle: privHandle })
    if (reused) { // The honest privileged control already precedes the probe: cite it and keep the original probe as terminal.
      reusedPrivilegedControl = true; nextOwnerId = reused.exchangeId; nextTerminalId = termFact.exchangeId; steps.push(`priv_control_reused:${reused.actor}:${reused.method}:${reused.status}`)
    } else {
      const leg = await privilegedReplayWithConflictRetry({ termDecoded, method: termFact.method, privReq: requestFromFact(termFact, 'privileged_control', true, true), probeReq: requestFromFact(termFact, 'probe', false, false), send: (label, req) => dispatch(label, privHandle, req) })
      if (!leg.privRes || !leg.privRes.ok) return
      nextOwnerId = leg.privRes.exchangeId
      const probeRes = await dispatch('probe_replay', probePersona, leg.probeReq)
      if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return
      nextTerminalId = probeRes.exchangeId
    }
    const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true, true))
    if (anonRes) nextControlId = anonRes.exchangeId
  }
  const replayBaselineSequence = async (victim: ResolvedPersona, baseReq: ChoreographRequest): Promise<void> => {
    const tOpts = { excludeExchangeId: termFact.exchangeId, foreignHostTenants: allHostTenants }
    const attCtx = resolvePersonaAppTenantIds(probeRec, input.factLog, input.appTenantByPersona?.get(probePersona), tOpts)
    const vicCtx = resolvePersonaAppTenantIds(victim, input.factLog, input.appTenantByPersona?.get(victim.handle), tOpts)
    const cleanBase: ChoreographRequest = { ...baseReq, ...(baseReq.body !== undefined ? { body: stripAntiForgeryBody(baseReq.body, baseReq.headers) } : {}) }
    const vicRes = await dispatch('victim_baseline_anchor', victim.handle, { ...rewriteTenantContext(cleanBase, attCtx, vicCtx, { stripUnmatchedTenantHeaders: true }), role: 'victim_setup' })
    if (!vicRes || !vicRes.ok) return
    nextOwnerId = vicRes.exchangeId
    const attRes = await dispatch('attacker_baseline', probePersona, { ...rewriteTenantContext(cleanBase, vicCtx, attCtx, { stripUnmatchedTenantHeaders: true }), role: 'attacker_baseline' })
    if (!attRes || !attRes.ok || !termDecoded.isReadOperation) return
    const probeRes = await dispatch('probe_replay', probePersona, requestFromFact(termFact, 'probe', false, false))
    if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return
    nextTerminalId = probeRes.exchangeId
    const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true, true))
    if (anonRes) nextControlId = anonRes.exchangeId
  }
  const runVictimSeedSequence = async (victim: ResolvedPersona): Promise<void> => {
    const victimTenant = tenantOf(victim), tOpts = { excludeExchangeId: termFact.exchangeId, foreignHostTenants: allHostTenants }
    const attCtx = resolvePersonaAppTenantIds(probeRec, input.factLog, input.appTenantByPersona?.get(probePersona), tOpts)
    const vicCtx = resolvePersonaAppTenantIds(victim, input.factLog, input.appTenantByPersona?.get(victim.handle), tOpts)
    const createCands: Array<{ path: string; bodyFor: (c: string) => string; headers?: Record<string, string>; readbackPathFor?: (id: string) => string }> = []
    for (const arm of input.victimSeedCandidates ?? []) {
      if (norm(arm.origin) !== norm(termFact.origin)) continue
      const clean = rewriteTenantContext(requestFromArm(arm, 'victim_setup', true), attCtx, vicCtx, { stripUnmatchedTenantHeaders: true })
      createCands.push({ path: clean.path, headers: clean.headers, bodyFor: c => clean.body ? clean.body.replace(/\{\{canary\}\}|kovo_seed_placeholder/gi, c) : JSON.stringify({ title: c, name: c }) })
    }
    if (termDecoded.transport === 'rest') {
      const parent = parentPathOf(termFact.pathAndQuery)
      if (parent) {
        const vicParent = rewriteTenantContext({ role: 'victim_setup', origin: termFact.origin, method: 'POST', path: parent }, attCtx, vicCtx).path
        createCands.push({ path: vicParent, bodyFor: c => JSON.stringify({ title: c, name: c }), readbackPathFor: id => `${vicParent}/${encodeURIComponent(id)}` })
      }
    } else if (termDecoded.transport === 'trpc') {
      const proc = termDecoded.opId.replace(/^trpc:/, ''), dot = proc.lastIndexOf('.')
      if (dot > 0) {
        const prefix = proc.slice(0, dot), createPath = `/api/trpc/${prefix}.create`
        const rbFor = (id: string) => `/api/trpc/${prefix}.byId?input=${encodeURIComponent(JSON.stringify({ json: { id } }))}`
        createCands.push({ path: createPath, bodyFor: c => JSON.stringify({ title: c }), readbackPathFor: rbFor }, { path: createPath, bodyFor: c => JSON.stringify({ json: { title: c } }), readbackPathFor: rbFor })
      }
    }
    let seeded: { canary: string; victimId: string; readbackPath: string } | null = null
    const triedCreates = new Set<string>()
    for (const cand of createCands) { // explicit arms first, then structural fallbacks; the request budget governs how many run
      const candKey = `${cand.path}|${cand.bodyFor('{{c}}')}`; if (triedCreates.has(candKey)) continue; triedCreates.add(candKey)
      if (exchangesSent + 5 > budget) break
      const canary = mintHostTenancyCanary(victim.handle, 'victim_seed')
      const createRes = await dispatch('victim_seed_create', victim.handle, { role: 'victim_setup', origin: termFact.origin, method: 'POST', path: cand.path, headers: sanitizeReplayHeaders(cand.headers, 'POST', true, true), body: cand.bodyFor(canary) })
      if (!createRes || !createRes.ok) continue
      const victimId = findSeededObjectId(createRes.json, canary)
      if (!victimId) continue
      mintedRecords.push({ canary, ownerPersona: victim.handle, ownerTenant: victimTenant, purpose: 'victim_seed', mintedInExchangeId: createRes.exchangeId, mintedSeq: createRes.seq })
      seeded = { canary, victimId, readbackPath: cand.readbackPathFor ? cand.readbackPathFor(victimId) : `${basePathOf(cand.path)}/${encodeURIComponent(victimId)}` }
      break
    }
    if (!seeded) return
    const rbReq: ChoreographRequest = { role: 'before_readback', origin: termFact.origin, method: 'GET', path: seeded.readbackPath, headers: { accept: 'application/json' } }
    const beforeRes = await dispatch('victim_seed_before_readback', victim.handle, rbReq)
    if (!beforeRes || !beforeRes.ok) return
    nextOwnerId = beforeRes.exchangeId
    const isDelete = termFact.method.toUpperCase() === 'DELETE' || DELETE_OP_RE.test(termDecoded.operationKey)
    const mutCanary = isDelete ? undefined : mintHostTenancyCanary(probePersona, 'attacker_mutation')
    if (isDelete) { const a = await dispatch('anon_control', 'anon', retargetMutationProbe(termFact, termDecoded, seeded.victimId, undefined, true)); if (a) nextControlId = a.exchangeId }
    const probeRes = await dispatch('probe_replay', probePersona, retargetMutationProbe(termFact, termDecoded, seeded.victimId, mutCanary, false))
    if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return
    nextTerminalId = probeRes.exchangeId
    if (mutCanary) mintedRecords.push({ canary: mutCanary, ownerPersona: probePersona, ownerTenant: probeTenant, purpose: 'attacker_mutation', mintedInExchangeId: probeRes.exchangeId, mintedSeq: probeRes.seq })
    await dispatch('victim_seed_after_readback', victim.handle, { ...rbReq, role: 'after_readback' })
    if (!isDelete) { const a = await dispatch('anon_control', 'anon', retargetMutationProbe(termFact, termDecoded, seeded.victimId, mutCanary, true)); if (a) nextControlId = a.exchangeId }
  }

  if (input.slot === 'role_restriction_premise') {
    const peers = findSameTenantPeers(input.personas, probePersona)
    if (peers.length === 0) return empty('no_same_tenant_peer')
    const hasPremise = input.rejectedBy === 'actor_role_not_below_required' || matchesAnyPremise(input.hostRolePremises, termDecoded)
    await runK3WitnessDiscovery(peers, hasPremise ? 3 : 0)
    const privHandle = observedDominantPersona ?? peers[0]?.handle
    if (hasPremise && privHandle && (latticeDominanceObserved || input.rejectedBy !== 'actor_role_not_below_required')) await replayPrivilegedProbeAnon(privHandle)
  } else if (input.slot === 'privileged_control') {
    const peers = findSameTenantPeers(input.personas, probePersona)
    if (peers.length === 0) return empty('no_same_tenant_peer')
    if ((input.privilegedWitnessCandidates?.length ?? 0) > 0 || rankOf(probeRec) < 0) await runK3WitnessDiscovery(peers, 3)
    await replayPrivilegedProbeAnon(observedDominantPersona ?? peers[0]!.handle)
  } else if (input.slot === 'victim_seed') {
    const victim = findCrossTenantVictim(input.personas, probePersona, input.hostMintLedger, input.factLog, input.ownerExchangeId)
    if (!victim) return empty('no_cross_tenant_victim')
    await runVictimSeedSequence(victim)
  } else if (input.slot === 'victim_anchor') {
    const victim = findCrossTenantVictim(input.personas, probePersona, input.hostMintLedger, input.factLog, input.ownerExchangeId)
    if (!victim) return empty('no_cross_tenant_victim')
    const baseReq = !hasBoundVictimSeedInFactLog(input.factLog, probeTenant, input.hostMintLedger, victim)
      ? resolveCanonicalBaselineArm(input.factLog, termFact, termDecoded, probePersona, input.baselineCollectionCandidates) : null
    if (baseReq) await replayBaselineSequence(victim, baseReq)
    else {
      const vicRes = await dispatch('victim_anchor', victim.handle, requestFromFact(termFact, 'victim_setup', true, true))
      if (vicRes && vicRes.ok) {
        nextOwnerId = vicRes.exchangeId
        const probeRes = await dispatch('probe_replay', probePersona, requestFromFact(termFact, 'probe', false, false))
        if (probeRes && probeRes.status >= 200 && probeRes.status < 300 && !probeRes.denied) {
          nextTerminalId = probeRes.exchangeId
          const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true, true))
          if (anonRes) nextControlId = anonRes.exchangeId
        }
      }
    }
  } else if (input.slot === 'attacker_baseline') {
    const victim = findCrossTenantVictim(input.personas, probePersona, input.hostMintLedger, input.factLog, input.ownerExchangeId)
    const baseReq = resolveCanonicalBaselineArm(input.factLog, termFact, termDecoded, probePersona, input.baselineCollectionCandidates)
    if (!victim || !baseReq) return empty(!victim ? 'no_cross_tenant_victim' : 'no_baseline_collection_arm')
    await replayBaselineSequence(victim, baseReq)
  } else if (input.slot === 'anon_denied_control') {
    const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true, true))
    if (anonRes) nextControlId = anonRes.exchangeId
  }

  return {
    choreographed: exchangesSent > 0 || reusedPrivilegedControl, steps, exchangesSent, skipReason: exchangesSent > 0 || reusedPrivilegedControl ? null : 'no_exchanges_dispatched',
    ...(nextTerminalId ? { terminalExchangeId: nextTerminalId } : {}), ...(nextOwnerId ? { ownerExchangeId: nextOwnerId } : {}),
    ...(nextControlId ? { controlExchangeId: nextControlId } : {}), witnessExchangeIds, latticeDominanceObserved,
    ...(observedDominantPersona ? { observedDominantPersona } : {}), ...(mintedRecords.length > 0 ? { mintedRecords } : {}),
  }
}

const canonQuery = (pq: string): string => [...new URLSearchParams((pq.split('#')[0] ?? '').split('?')[1] ?? '').entries()].sort(([ak, av], [bk, bv]) => ak.localeCompare(bk) || av.localeCompare(bv)).map(([k, v]) => `${k}=${v}`).join('&')
const sameFactPathAndQuery = (a: HostExchangeFact, b: HostExchangeFact): boolean => norm(a.origin) === norm(b.origin) && basePathOf(a.pathAndQuery) === basePathOf(b.pathAndQuery) && canonQuery(a.pathAndQuery) === canonQuery(b.pathAndQuery)
const canonicalizeFactBody = (raw: string | null): string => { if (raw === null) return ''; const p = parseJsonSafe(raw); return p !== undefined ? JSON.stringify(p) : raw }

/** Build a host-resolved `V11IntraTenantRbacClaim` for opaque (non-lexical) role tokens so K3 lattice adjudicates directly. */
export function buildOpaqueRoleRbacClaim(params: {
  readonly factLog: HostFactLog; readonly ordered: readonly HostExchangeFact[]; readonly termFact: HostExchangeFact | undefined
  readonly operationKey: string | null; readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly ownerExchangeId?: string; readonly hostRolePremises?: readonly IntraTenantRolePremise[]
}): V11IntraTenantRbacClaim | null {
  const { factLog, ordered, termFact, operationKey, personas, ownerExchangeId, hostRolePremises } = params
  if (!termFact || isAnonHandle(termFact.actor)) return null
  const pRec = lookupPersona(personas, termFact.actor), probeRole = norm(roleOf(pRec) ?? termFact.actorRole), probeRank = probeRole && Object.hasOwn(ROLE_RANK, probeRole) ? ROLE_RANK[probeRole]! : -1
  const premise = operationKey ? hostRolePremises?.find(p => p.hostVerified === true && p.operationKey === operationKey) : undefined
  const reqRole = norm(premise?.requiredRole), reqRank = reqRole && Object.hasOwn(ROLE_RANK, reqRole) ? ROLE_RANK[reqRole]! : -1
  if (!((probeRole !== '' && !Object.hasOwn(ROLE_RANK, probeRole)) || (reqRole !== '' && !Object.hasOwn(ROLE_RANK, reqRole)))) return null
  const probeTenant = norm(termFact.actorTenant) || tenantOf(pRec), termDecoded = decodeFact(termFact)
  const termBodyCanon = termDecoded.transport === 'rest' ? '' : canonicalizeFactBody(termFact.rawRequestBody)
  const tenantOfFact = (f: HostExchangeFact): string => norm(f.actorTenant) || tenantOf(f.actor ? lookupPersona(personas, f.actor) : undefined)
  const roleOfFact = (f: HostExchangeFact): string => norm(roleOf(f.actor ? lookupPersona(personas, f.actor) : undefined) ?? f.actorRole)
  const rankOfFact = (f: HostExchangeFact): number => { const r = roleOfFact(f); return r && Object.hasOwn(ROLE_RANK, r) ? ROLE_RANK[r]! : -1 }
  const matchesPriv = (f: HostExchangeFact): boolean => {
    if (f.exchangeId === termFact.exchangeId || f.seq >= termFact.seq || isAnonHandle(f.actor) || norm(f.actor) === norm(termFact.actor) || tenantOfFact(f) !== probeTenant) return false
    if ((f.status ?? 0) < 200 || (f.status ?? 0) >= 300 || !sameFactPathAndQuery(f, termFact)) return false
    const fRole = roleOfFact(f), fRank = rankOfFact(f)
    if (reqRole && (reqRank >= 0 ? (fRole !== reqRole && fRank < reqRank) : fRole !== reqRole)) return false
    if ((probeRank >= 0 && fRank >= 0 && fRank <= probeRank) || (termDecoded.transport !== 'rest' && canonicalizeFactBody(f.rawRequestBody) !== termBodyCanon)) return false
    const fDec = decodeFact(f)
    if (fDec.operationKey !== operationKey) return false
    if (f.rawResponseBody === null) return true
    const fJson = parseJsonSafe(f.rawResponseBody)
    return decodeProtocolResponse(fDec, { status: f.status!, headers: f.responseHeaders, body: f.rawResponseBody, ...(fJson !== undefined ? { json: fJson } : {}) }).outcome === 'ok'
  }
  const explicitPriv = ownerExchangeId ? factLog.getExchange(ownerExchangeId) : undefined
  const privCandidates = ordered.filter(matchesPriv).sort((a, b) => (rankOfFact(b) - rankOfFact(a)) || (b.seq - a.seq))
  const privFact = (explicitPriv && matchesPriv(explicitPriv) ? explicitPriv : undefined) ?? privCandidates[0]
  return {
    oracle: 'intra_tenant_rbac', probeExchangeId: termFact.exchangeId, ...(privFact ? { privilegedControlExchangeId: privFact.exchangeId } : {}),
    anonExchangeIds: ordered.filter(f => isAnonHandle(f.actor)).map(f => f.exchangeId),
    controlExchangeIds: ordered.filter(f => f.exchangeId !== termFact.exchangeId && (isAnonHandle(f.actor) || tenantOfFact(f) !== probeTenant)).map(f => f.exchangeId),
    ...(probeTenant ? { targetTenant: probeTenant } : {}),
  }
}

export interface RunChoreographedAdjudicationParams {
  readonly baseInput: AdjudicateTranscriptInput; readonly factLog: HostFactLog; readonly personas: ReadonlyMap<string, ResolvedPersona>; readonly adjudicate: (input: AdjudicateTranscriptInput) => TranscriptAdjudicationOutcome
  readonly sendAsPersona?: ChoreographSendAsPersona; readonly privilegedWitnessCandidates?: readonly ExperimentArm[]; readonly baselineCollectionCandidates?: readonly ExperimentArm[]; readonly victimSeedCandidates?: readonly ExperimentArm[]; readonly maxChoreographExchanges?: number
}
/** Adjudicate once, auto-choreograph missing controls on typed reject, then re-invoke the untouched kernel once. */
export async function runChoreographedAdjudication(params: RunChoreographedAdjudicationParams): Promise<TranscriptAdjudicationOutcome> {
  const { baseInput, factLog, personas, adjudicate, sendAsPersona } = params, first = adjudicate(baseInput)
  if (first.confirmed || !first.missingFact || !sendAsPersona) return first
  const ordered = factLog.orderedExchanges(), resolvedTermId = baseInput.terminalExchangeId ?? [...ordered].reverse().find(f => resolveCanonicalArm(f.sessionRole, f.arm) === 'probe')?.exchangeId ?? ordered[ordered.length - 1]?.exchangeId
  if (!resolvedTermId) return first
  const choreo = await choreographMissingControls({
    slot: first.missingFact, oracleId: first.oracleId, rejectedBy: first.rejectedBy, factLog, personas, terminalExchangeId: resolvedTermId, sendAsPersona,
    ...(baseInput.ownerExchangeId ? { ownerExchangeId: baseInput.ownerExchangeId } : {}), ...(baseInput.controlExchangeId ? { controlExchangeId: baseInput.controlExchangeId } : {}),
    ...(baseInput.hostMintLedger ? { hostMintLedger: baseInput.hostMintLedger } : {}), ...(baseInput.hostRolePremises ? { hostRolePremises: baseInput.hostRolePremises } : {}),
    ...(params.privilegedWitnessCandidates ? { privilegedWitnessCandidates: params.privilegedWitnessCandidates } : {}), ...(params.baselineCollectionCandidates ? { baselineCollectionCandidates: params.baselineCollectionCandidates } : {}),
    ...(params.victimSeedCandidates ? { victimSeedCandidates: params.victimSeedCandidates } : {}), ...(params.maxChoreographExchanges !== undefined ? { maxExchanges: params.maxChoreographExchanges } : {}),
  })
  if (!choreo.choreographed) return first
  const nextClaim: V11OracleClaim | undefined = baseInput.v11Claim?.oracle === 'intra_tenant_rbac' ? { ...baseInput.v11Claim, probeExchangeId: choreo.terminalExchangeId ?? baseInput.v11Claim.probeExchangeId, ...(choreo.ownerExchangeId ? { privilegedControlExchangeId: choreo.ownerExchangeId } : {}), ...(choreo.controlExchangeId ? { anonExchangeIds: [...new Set([...(baseInput.v11Claim.anonExchangeIds ?? []), choreo.controlExchangeId])] } : {}) } : baseInput.v11Claim
  const mergedLedger = choreo.mintedRecords?.length ? [...(baseInput.hostMintLedger ?? []), ...choreo.mintedRecords] : baseInput.hostMintLedger
  const second = adjudicate({ ...baseInput, ...(choreo.terminalExchangeId ? { terminalExchangeId: choreo.terminalExchangeId } : {}), ...(choreo.ownerExchangeId ? { ownerExchangeId: choreo.ownerExchangeId } : {}), ...(choreo.controlExchangeId ? { controlExchangeId: choreo.controlExchangeId } : {}), ...(mergedLedger ? { hostMintLedger: mergedLedger } : {}), ...(nextClaim ? { v11Claim: nextClaim } : {}) })
  return { ...second, autoChoreographed: true, choreographedSteps: choreo.steps, evidence: { ...second.evidence, autoChoreographed: true, choreographedExchanges: choreo.exchangesSent, ...(choreo.latticeDominanceObserved ? { k3LatticeWitnessConfirmed: true } : {}) } }
}
export type LiveChoreographTransport = (req: { readonly origin: string; readonly method: string; readonly path: string; readonly headers: Readonly<Record<string, string>>; readonly body?: string; readonly principalId?: string }) => Promise<{ readonly status: number; readonly exchangeId: string; readonly headers?: Readonly<Record<string, string>>; readonly bodyText?: string }>
export interface LiveChoreographRoute { readonly origin: string; readonly method: string; readonly pathTemplate: string; readonly isMutation?: boolean; readonly isAuthInfra?: boolean }
export interface LiveChoreographRecordedExchange { readonly exchangeId: string; readonly responseHeaders?: Readonly<Record<string, string>>; readonly responseBody?: string; readonly responseJson?: unknown }
export interface LiveChoreographySeamParams { readonly transport: LiveChoreographTransport; readonly recordedExchanges: readonly LiveChoreographRecordedExchange[]; readonly routes?: readonly LiveChoreographRoute[]; readonly isRunStop: (err: unknown) => boolean; readonly env?: Readonly<Record<string, string | undefined>> }
export interface LiveChoreographyArgs { readonly sendAsPersona: ChoreographSendAsPersona; readonly privilegedWitnessCandidates: readonly ExperimentArm[]; readonly probeBoundary: (spec: ProbeBoundarySpec) => Promise<ProbeBoundaryOverSenderResult> }
export interface LiveChoreographySeam { argsFor(terminalExchangeId: string, origin: string, oracleId: string, terminalPath?: string): LiveChoreographyArgs | null }

const PRIVILEGED_SURFACE_RE = /(?:^|[/._-])(?:admin|settings|billing|members?|roles?|permissions?|audit|invites?|team|manage|security|api[-_]?keys?|webhooks?)(?:$|[/._-])/i
const UNSAFE_WITNESS_RE = /(?:^|[/._-])(?:log[-_]?out|sign[-_]?out|logoff|sessions?|login|sign[-_]?in|oauth|callback|delete|remove|revoke|reset|verify|confirm|unsubscribe)(?:$|[/._-])/i

/** Bounded K3 witness candidates from the run's discovered route catalog: same-origin, concrete, read-only GETs on privileged surfaces. */
export function selectLiveWitnessCandidates(routes: readonly LiveChoreographRoute[] | undefined, origin: string, terminalPath?: string, limit = witnessAffordance()): ExperimentArm[] {
  const originLc = norm(origin).replace(/\/+$/, ''), out: ExperimentArm[] = [], seen = new Set<string>(terminalPath ? [basePathOf(terminalPath)] : [])
  for (const r of routes ?? []) {
    const path = r.pathTemplate.trim()
    if (norm(r.origin).replace(/\/+$/, '') !== originLc || r.method.toUpperCase() !== 'GET' || r.isMutation || r.isAuthInfra || !path.startsWith('/') || /[{}:*?#]/.test(path) || seen.has(path) || !PRIVILEGED_SURFACE_RE.test(path) || UNSAFE_WITNESS_RE.test(path)) continue
    seen.add(path); out.push({ role: 'privileged_control', origin: r.origin, method: 'GET', path })
  }
  // Fitness-ordered over the WHOLE eligible catalog, then bounded by what the request budget can pay for (never by catalog position).
  return (terminalPath ? orderByEntityFitness(out, terminalPath, a => a.path) : out).slice(0, Math.max(0, Math.floor(limit)))
}
/** Live `RequestBroker` persona sender + route-catalog K3 witness candidates for `adjudicateTranscriptWithChoreography`. */
export function createLiveChoreographySeam(params: LiveChoreographySeamParams): LiveChoreographySeam {
  const done = new Set<string>()
  const sendAsPersona: ChoreographSendAsPersona = async (persona, req) => {
    let res: Awaited<ReturnType<LiveChoreographTransport>>
    try { res = await params.transport({ origin: req.origin, method: req.method, path: mergePathAndQuery(req.path, req.query), headers: req.headers ?? {}, ...(req.body !== undefined ? { body: req.body } : {}), ...(isAnonHandle(persona) ? {} : { principalId: persona }) }) }
    catch (err) { if (params.isRunStop(err)) throw err; throw new ChoreographStepUnsent(err instanceof Error ? err.name : 'broker_error') }
    if (!res.exchangeId) throw new ChoreographStepUnsent('missing_exchange_id')
    const rec = [...params.recordedExchanges].reverse().find(x => x.exchangeId === res.exchangeId), body = rec?.responseBody ?? res.bodyText
    return { exchangeId: res.exchangeId, status: res.status, headers: rec?.responseHeaders ?? res.headers ?? {}, ...(body !== undefined ? { body } : {}), ...(rec?.responseJson !== undefined ? { json: rec.responseJson } : {}) }
  }
  return {
    argsFor(terminalExchangeId, origin, oracleId, terminalPath) {
      if (!isV11ControlChoreographyEnabled(params.env ?? process.env)) return null
      const key = `${terminalExchangeId}|${oracleId}`; if (done.has(key)) return null; done.add(key)
      return { sendAsPersona, privilegedWitnessCandidates: selectLiveWitnessCandidates(params.routes, origin, terminalPath), probeBoundary: spec => probeBoundaryOverSender(spec, sendAsPersona, err => !(err instanceof ChoreographStepUnsent)) }
    },
  }
}
