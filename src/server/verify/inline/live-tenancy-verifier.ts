/**
 * V10 Phase 2 Live Tenancy-Canary & Intra-Tenant RBAC Verification Adapter (layer `verify`).
 *
 * Authorized `verify -> kernel` bridge invoked by `src/server/engine/live-adapters.ts` (`createV9KernelVerifier`).
 * Constructs strict, host-derived `TenancyCanaryInput` / `IntraTenantRbacInput` exclusively from real
 * host-brokered `RecordedRequestExchange` records, `Grant` persona metadata, and host-minted canaries —
 * NEVER trusting LLM-supplied statuses, tenants, roles, or canary tokens — and evaluates them synchronously
 * and fail-closed through `createKernel().evaluateTenancyCanary` / `createKernel().evaluateIntraTenantRbac`.
 */
import { randomBytes } from 'node:crypto'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import {
  createKernel, type HostCanaryMintRecord, type IntraTenantRbacExchange, type IntraTenantRbacInput, type IntraTenantRolePremise,
  type IntraTenantRbacVerdict, type RoleDefiningEffectKind, type TenancyCanaryExchange, type TenancyCanaryInput, type TenancyCanaryMode,
} from '../../kernel/index.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { decodeProtocolRequest, decodeProtocolResponse, decodeRequestArgsMeta, extractSelectorValues, type DecodedRequest, type ProtocolRequestInput } from '../../protocol/operation-ir.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { isOkMutationCarrier } from './host-mint-carrier.ts'
import { afterReadFor, fallbackTenancyMode, isSemanticReadProbe, pickTenancyReadbackPair } from './live-tenancy-write-readback.ts'
import { structuredResponseField } from './xml-response-projection.ts'
import {
  attributeOwnerlessMutationMint, buildMinimalTenancyReplaySpec, extractBaselineObjectIds, findAttackerBaselineExchange, findCapabilityUnlockPair,
  findMarkerField, hasSecondaryFkWriteSignal, isBenignFieldOnlyPatchExchange, isBindableCreateResponse, isCleanEmptyQueryGet, isValidBaselineId,
  parsePathAndQuery, registerBaselineIdsFromExchange, resolveSecondaryFkWritePlan, responseHasRoleField,
  sameConcretePathAndQuery, walkJsonBfs,
} from './live-tenancy-baseline-helpers.ts'

export { buildMinimalTenancyReplaySpec, registerBaselineIdsFromExchange }
export type { HostCanaryMintRecord, IntraTenantRolePremise }
export type LiveTenancyOracleId = 'tenancy_canary' | 'intra_tenant_rbac_bfla'
export type LiveTenancyVerifyMode = TenancyCanaryMode
export interface VerifyChainOracleHints {
  readonly oracle?: LiveTenancyOracleId; readonly mode?: LiveTenancyVerifyMode
  readonly ownerExchangeId?: string; readonly controlExchangeId?: string; readonly terminalExchangeId?: string
}
export type VerifyChainPreflightStage =
  | 'preflight_no_recorded_exchanges' | 'preflight_no_invariants' | 'preflight_terminal_not_succeeding'
  | 'preflight_causal_compile_failed' | 'preflight_control_less_verify_cap' | 'preflight_structural_verify_cap'
export interface VerifyChainPreflightRejectEvent {
  readonly assetId: string; readonly failedStage: VerifyChainPreflightStage; readonly rejectedBy: 'option7_preflight'
  readonly errorCode: string; readonly terminalExchangeId?: string; readonly oracleId?: LiveTenancyOracleId
}
export interface VerifyChainPreflightSink { onPreflightReject?: (event: VerifyChainPreflightRejectEvent) => void }
export interface LiveTenancyVerifierInput {
  readonly oracle: LiveTenancyOracleId; readonly mode?: LiveTenancyVerifyMode
  readonly recordedExchanges: readonly RecordedRequestExchange[]; readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminalExchangeId?: string; readonly ownerExchangeId?: string; readonly controlExchangeId?: string
  /** Optional host-minted canary records (merged with host persona `canaryMarkers`). */
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  /** C11: mints scoped ONLY to the current proof plan; when set, replaces `hostMintLedger` and the victim mint is the first scoped one (no run-wide waterfall). */
  readonly scopedMintLedger?: readonly HostCanaryMintRecord[]
  /** Optional host-verified intra-tenant role premises (never from LLM args); `attestedPremiseOnly` disables role-defining inference. */
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]; readonly attestedPremiseOnly?: boolean
  readonly onRbacKernel?: (i: IntraTenantRbacInput, v: IntraTenantRbacVerdict) => void // diagnostic KIS tap; never alters a verdict
}
export interface LiveTenancyVerificationOutcome {
  readonly confirmed: boolean; readonly oracleId: LiveTenancyOracleId; readonly rejectedBy: string | null; readonly reason: string
  readonly vulnClass: 'cross_tenant_data_access' | 'bfla'; readonly operationKey: string | null
  readonly exchangeIds: readonly string[]; readonly receiptRow?: ReplayProofReceiptRow
  readonly evidence: Readonly<Record<string, string | number | boolean>>
}
interface HostPersonaIdentity {
  readonly handle: string; readonly tenant: string | null; readonly role: string | null
  readonly roleRank: number; readonly canaryMarkers: readonly string[]; readonly email: string
}
const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0, readonly: 0, viewer: 0, member: 1, user: 1, editor: 2, manager: 2, billing: 2, admin: 3, owner: 4, superadmin: 5,
})
const ROLE_ORDER: readonly string[] = ['superadmin', 'owner', 'admin', 'billing', 'manager', 'editor', 'member', 'user', 'viewer', 'readonly', 'guest']
const PUBLIC_TENANTS: ReadonlySet<string> = new Set(['', 'anon', 'anonymous', 'public', 'unresolved', 'unknown', 'none', 'null'])
const TENANCY_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/
const TOKEN_BOUNDARY_RE = /[^a-z0-9]+/
const EFFECT_FIELD_PATTERNS: ReadonlyArray<readonly [RoleDefiningEffectKind, RegExp, RegExp]> = [
  ['api_key_rotation', /(?:api[-_]?key|token|secret|credential|rotat)/i, /(?:key|token|secret|credential|rotat)/i],
  ['role_change', /(?:role|permission|privilege)/i, /role/i],
  ['owner_invite_or_remove', /(?:owner|member|collaborat|invite|membership)/i, /(?:owner|member|collaborat|invite|membership)/i],
  ['billing_change', /(?:plan|billing|invoice|payment|subscription|seat)/i, /(?:plan|billing|invoice|payment|subscription|seat)/i],
  ['sso_config_change', /(?:sso|saml|oidc|idp)/i, /(?:sso|saml|oidc|idp|config)/i],
  ['org_delete', /(?:org|orgs|organi[sz]ation|workspace|tenant|team)/i, /(?:org|deleted|deletion)/i],
]
const DYNAMIC_PARAM_SEG_RE = /^(?::[A-Za-z_]\w*|\{[^}]+\}|\[\[?(?:\.\.\.)?[^\]]+\]\]?)$/
const DELETE_OP_RE = /(?:delete|destroy|purge)/i
type SiblingLatticeEffect = 'role_change' | 'member_privilege' | 'api_key_mint' | 'sso_config'
/** C21: kernel C20-M1 lattice effect of each role-defining kind (typed total map, no vocabulary of its own). Billing and org
 * deletion carry none: tenant-resource admin binds only on a router-scoped guard. */
const SIBLING_LATTICE_EFFECT: Readonly<Record<RoleDefiningEffectKind, SiblingLatticeEffect | null>> = Object.freeze({
  role_change: 'role_change', owner_invite_or_remove: 'member_privilege', api_key_rotation: 'api_key_mint',
  sso_config_change: 'sso_config', billing_change: null, org_delete: null,
})
const PRIVILEGED_GUARD_ROLES: ReadonlySet<string> = new Set(['superadmin', 'owner', 'admin', 'billing', 'manager', 'editor', 'maintainer', 'moderator', 'staff'])
/** A `:id` premise segment binds only dynamic/ID-shaped probe segments (digit-bearing, non-version), never static nouns like `companies`. */
const idLikeSeg = (seg: string): boolean => seg === ':id' || DYNAMIC_PARAM_SEG_RE.test(seg) || isConcreteIdValue(seg)
/** Concrete id-shaped value: digit-bearing and not a `v1` / `v2.1` version tag (the kernel's lattice-subject shape, minus vocabulary). */
function isConcreteIdValue(v: string): boolean { return /\d/.test(v) && !/^v\d+(?:\.\d+)*$/i.test(v) }
export const DEFAULT_EFFECT_FIELD: Readonly<Record<RoleDefiningEffectKind, string>> = Object.freeze({
  org_delete: 'deleted', owner_invite_or_remove: 'membership', api_key_rotation: 'keys',
  role_change: 'role', billing_change: 'plan', sso_config_change: 'sso_config',
})
export interface PolicyRolePremiseInput {
  readonly kind: 'whitebox_guard_premise' | 'sibling_handler_premise' | 'schema_role_annotation'; readonly resource: string
  readonly operationHint: string; readonly requiredRoles: readonly string[]; readonly file: string; readonly line: number
  readonly evidenceSummary: string
}
const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isNamedTenant = (t: string | null | undefined): t is string => { const v = norm(t); return v.length > 0 && !PUBLIC_TENANTS.has(v) }
const pathOnly = (raw: string): string => ((raw.split('?')[0] ?? '/').replace(/\/+$/, '') || '/')
/** `{ outKey: src[srcKey] }` for every truthy string source value (verdict evidence projection). */
const pickTruthy = (src: object, keys: Readonly<Record<string, string>>): Record<string, string> => Object.fromEntries(Object.entries(keys)
  .flatMap(([k, from]) => { const v = (src as Record<string, unknown>)[from]; return typeof v === 'string' && v ? [[k, v]] : [] }))
const safeSerialize = (v: unknown): string => { try { return typeof v === 'string' ? v : JSON.stringify(v) ?? '' } catch { return '' } }
const canonicalizeMultiplexedBody = (val: unknown): string => {
  if (val === undefined || val === null) return ''
  if (typeof val === 'string') { const t = val.trim(); if (t && (t[0] === '{' || t[0] === '[')) try { return JSON.stringify(JSON.parse(t)) } catch { /* raw */ }; return val }
  try { return JSON.stringify(val) } catch { return '' }
}
const parseCanon = (canon: string): unknown => { try { return JSON.parse(canon) as unknown } catch { return canon } }
/** C21: structural body equality where ONLY probe string leaves carrying the host mutation marker may differ; the control leaf must be
 * marker-free and keep the leaf's literal prefix/suffix (an inline GraphQL / multipart leaf keeps its ids and shape). */
function sameBodyModuloMarker(probeV: unknown, ctrlV: unknown, marker: string): boolean {
  if (typeof probeV === 'string' && probeV.includes(marker)) {
    if (typeof ctrlV !== 'string' || ctrlV.includes(marker)) return false
    const pre = probeV.slice(0, probeV.indexOf(marker)), suf = probeV.slice(probeV.lastIndexOf(marker) + marker.length)
    if (ctrlV.length < pre.length + suf.length || !ctrlV.startsWith(pre) || !ctrlV.endsWith(suf)) return false
    return !(pre || suf) || !/["{}(),\r\n]/.test(ctrlV.slice(pre.length, ctrlV.length - suf.length))
  }
  if (Array.isArray(probeV)) {
    return Array.isArray(ctrlV) && probeV.length === ctrlV.length && probeV.every((v, i) => sameBodyModuloMarker(v, ctrlV[i], marker))
  }
  if (!probeV || typeof probeV !== 'object') return probeV === ctrlV
  if (!ctrlV || typeof ctrlV !== 'object' || Array.isArray(ctrlV)) return false
  const p = probeV as Record<string, unknown>, c = ctrlV as Record<string, unknown>, pk = Object.keys(p).sort(), ck = Object.keys(c).sort()
  return pk.length === ck.length && pk.every((k, i) => k === ck[i] && sameBodyModuloMarker(p[k], c[k], marker))
}
function normalizeTemplatePath(rawPath: string): string {
  const base = decodeProtocolRequest({ method: 'GET', path: rawPath }).key.pathTemplate
  const segs = base.split('/').filter(Boolean).map(s => (DYNAMIC_PARAM_SEG_RE.test(s) ? ':id' : s))
  return segs.length > 0 ? `/${segs.join('/')}` : '/'
}
function canonicalizePremiseOpKey(rawHint: string): string {
  const m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(\/[^\s]*)$/i.exec(rawHint.trim())
  if (!m) return rawHint.trim()
  const method = m[1]!.toUpperCase(), rest = m[2]!, hashIdx = rest.indexOf('#')
  return hashIdx >= 0
    ? `${method} ${normalizeTemplatePath(rest.slice(0, hashIdx))}#${rest.slice(hashIdx + 1)}` : `${method} ${normalizeTemplatePath(rest)}`
}
function inferEffectKindFromText(text: string): RoleDefiningEffectKind | null {
  for (const [effectKind, pathRe] of EFFECT_FIELD_PATTERNS) {
    if (!pathRe.test(text)) continue
    if (effectKind === 'org_delete' && !/\bDELETE\b/i.test(text) && !DELETE_OP_RE.test(text)) continue
    return effectKind
  }
  return null
}
/** Convert policy-model premises into kernel-valid `IntraTenantRolePremise` entries. C4-P1: only an explicit privileged role literally in the
 * target handler's own guard evidence binds a `scope: 'target'` guard; sibling evidence yields the target's own role-defining mutation and (C21)
 * a `scope: 'sibling'` lattice guard whose host-attested subjects are bound per probe (`bindSiblingSubjects`). Roles never default. Target guards
 * and schema annotations (SDL / OpenAPI) name the operation itself, so they bind reads too; sibling inference (speculative on a read) never. */
export function buildHostRolePremisesFromPolicy(rolePremises: readonly PolicyRolePremiseInput[]): IntraTenantRolePremise[] {
  const out: IntraTenantRolePremise[] = []
  for (const rp of rolePremises) {
    const requiredRole = norm(rp.requiredRoles[0])
    if (!PRIVILEGED_GUARD_ROLES.has(requiredRole)) continue
    const operationKey = canonicalizePremiseOpKey(rp.operationHint), guardPattern = rp.evidenceSummary
    const base = { hostVerified: true, operationKey, requiredRole }
    const namesRole = guardPattern.toLowerCase().split(TOKEN_BOUNDARY_RE).includes(requiredRole)
    if (rp.kind === 'whitebox_guard_premise' && namesRole) {
      out.push({ kind: 'whitebox_guard', ...base, file: rp.file, line: rp.line, symbol: rp.resource, guardPattern, scope: 'target' })
    } else if (rp.kind === 'schema_role_annotation' && namesRole && rp.file.trim() && rp.line > 0) {
      out.push({ kind: 'schema_role_annotation', ...base, schemaRef: `${rp.file}:${rp.line}`, operationRef: operationKey,
        annotation: guardPattern })
    }
    if (rp.kind !== 'sibling_handler_premise' || /^(?:GET|HEAD|OPTIONS)\s|#gql:query:/i.test(operationKey)) continue
    const text = `${rp.operationHint} ${rp.resource} ${/;\s*([\w$]+) enforces no role guard/.exec(rp.evidenceSummary)?.[1] ?? ''}`
    const effectKind = inferEffectKindFromText(text), sib = effectKind ? SIBLING_LATTICE_EFFECT[effectKind] : null
    if (effectKind) out.push({ kind: 'role_defining_mutation', ...base, effectKind, changedField: DEFAULT_EFFECT_FIELD[effectKind] })
    if (sib && rp.line > 0 && rp.file.trim() && rp.resource.trim() && namesRole) {
      out.push({ kind: 'whitebox_guard', ...base, file: rp.file, line: rp.line, symbol: rp.resource, guardPattern, scope: 'sibling',
        effectKind: sib })
    }
  }
  return out
}
/** Mint a 128-bit `kovo_tc_<32hex>` tenancy canary for `victim_seed`/`attacker_mutation` purposes; returns null for OOB SSRF mints. */
export function mintTenancyCanaryIntoLedger(
  args: { readonly purpose?: string; readonly label?: string; readonly principalId?: string; readonly persona?: string },
  personas: ReadonlyMap<string, ResolvedPersona> | undefined,
  ledger: HostCanaryMintRecord[],
): { token: string; httpUrl: string; url: string; dnsHost: string; listenerActive: boolean; dnsListenerActive: boolean; synthetic: boolean } | null {
  const purpose = norm(args.purpose)
  if (purpose !== 'victim_seed' && purpose !== 'attacker_mutation') return null
  let hex = ''
  for (let i = 0; i < 8 && new Set(hex).size < 8; i += 1) hex = randomBytes(16).toString('hex')
  const token = `kovo_tc_${hex}`, ident = buildPersonaDirectory(personas ?? new Map()).get(norm(args.principalId ?? args.persona))
  ledger.push({ canary: token, ownerPersona: ident?.tenant ? ident.handle : '', ownerTenant: ident?.tenant ?? '', purpose })
  return { token, httpUrl: '', url: '', dnsHost: '', listenerActive: false, dnsListenerActive: false, synthetic: false }
}
function inferHostRole(p: ResolvedPersona): { role: string | null; roleRank: number } {
  const priv = norm(p.privilege)
  if (priv && Object.prototype.hasOwnProperty.call(ROLE_RANK, priv)) return { role: priv, roleRank: ROLE_RANK[priv]! }
  const tokens = new Set([...norm(p.roleLabel).split(TOKEN_BOUNDARY_RE), ...norm(p.handle).split(TOKEN_BOUNDARY_RE)])
  const r = ROLE_ORDER.find(x => tokens.has(x))
  return r ? { role: r, roleRank: ROLE_RANK[r]! } : { role: null, roleRank: -1 }
}
function buildPersonaDirectory(personas: ReadonlyMap<string, ResolvedPersona>): Map<string, HostPersonaIdentity> {
  const map = new Map<string, HostPersonaIdentity>()
  for (const [key, p] of personas) {
    const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef })
    const rawTenant = norm(p.tenantRef) || norm(cls.tenants[0])
    const tenant = isNamedTenant(rawTenant) ? rawTenant : null
    const { role, roleRank } = inferHostRole(p)
    const canaryMarkers = (p.canaryMarkers ?? []).map(c => c.trim()).filter(c => c.length > 0)
    const entry: HostPersonaIdentity = { handle: p.handle, tenant, role, roleRank, canaryMarkers, email: norm(p.loginConfig?.email) }
    map.set(norm(key), entry).set(norm(p.handle), entry)
  }
  return map
}
function toKernelExchange(ex: RecordedRequestExchange, seq: number, dir: ReadonlyMap<string, HostPersonaIdentity>): TenancyCanaryExchange & IntraTenantRbacExchange {
  const pKey = norm(ex.persona), ident = pKey && pKey !== 'anon' && pKey !== 'anonymous' ? dir.get(pKey) ?? null : null
  const { path, query } = parsePathAndQuery(ex.pathAndQuery), reqBody = ex.requestJson !== undefined ? ex.requestJson : ex.requestBody
  return {
    exchangeId: ex.exchangeId, seq, origin: ex.origin, method: ex.method.toUpperCase(), path,
    ...(query ? { query } : {}), ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
    ...(reqBody !== undefined ? { requestBody: reqBody } : {}), status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { responseBody: ex.responseBody } : {}),
    ...structuredResponseField(ex),
    actorPersona: ident ? ident.handle : null, actorTenant: ident ? ident.tenant : null, actorRole: ident ? ident.role : null,
  }
}

const requestInputOf = (ex: TenancyCanaryExchange): ProtocolRequestInput => ({
  origin: ex.origin, method: ex.method, path: ex.path, ...(ex.query ? { query: ex.query } : {}),
  ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}), ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}),
})
function decodeEx(ex: TenancyCanaryExchange): { req: DecodedRequest; outcome: string; hasData: boolean; dataPayload: unknown } {
  const req = decodeProtocolRequest(requestInputOf(ex))
  const res = decodeProtocolResponse(req, {
    status: ex.status, ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
  })
  return { req, outcome: res.outcome, hasData: res.hasSubstantiveData, dataPayload: res.dataPayload }
}

const baselineIdsOf = (ex: TenancyCanaryExchange): string[] => extractBaselineObjectIds(ex.responseJson ?? decodeEx(ex).dataPayload)

function exchangeTextHas(ex: TenancyCanaryExchange, token: string, scope: 'req' | 'res' | 'any'): boolean {
  if (!token) return false
  const reqParts = (): string[] =>
    [ex.path, ...Object.values(ex.query ?? {}), ...Object.values(ex.requestHeaders ?? {}), safeSerialize(ex.requestBody)]
  if (scope !== 'res' && reqParts().some(p => p.includes(token))) return true
  if (scope === 'req') return false
  return (typeof ex.responseBody === 'string' && ex.responseBody.includes(token)) || safeSerialize(ex.responseJson).includes(token)
}

/** True iff the host transcript includes exchanges from at least two distinct authenticated personas in the run grant. */
export function hasGenuineMultiPersonaExchanges(
  recordedExchanges: readonly RecordedRequestExchange[], personas: ReadonlyMap<string, ResolvedPersona>,
): boolean {
  const dir = buildPersonaDirectory(personas)
  return new Set(recordedExchanges.flatMap(ex => dir.get(norm(ex.persona))?.handle ?? [])).size >= 2
}

/**
 * Pick the appropriate Phase-2 kernel oracle for secondary fail-closed evaluation after `composite_stage_rejected`
 * on `tenant_isolation` / `privilege_boundary`, strictly from host personas & host-recorded exchanges.
 */
export function selectSecondaryTenancyOracle(
  recordedExchanges: readonly RecordedRequestExchange[],
  personas: ReadonlyMap<string, ResolvedPersona>,
  terminalExchangeId?: string,
  hostMintLedger: readonly HostCanaryMintRecord[] = [],
): LiveTenancyOracleId | null {
  if (!hasGenuineMultiPersonaExchanges(recordedExchanges, personas)) return null
  const dir = buildPersonaDirectory(personas)
  const probeRaw = terminalExchangeId
    ? recordedExchanges.find(ex => ex.exchangeId === terminalExchangeId)
    : recordedExchanges[recordedExchanges.length - 1]
  if (!probeRaw) return null
  const probeIdent = dir.get(norm(probeRaw.persona))
  if (!probeIdent || !probeIdent.tenant) return null
  const probeIsRead = decodeProtocolRequest({ origin: probeRaw.origin, method: probeRaw.method, path: probeRaw.pathAndQuery, ...(probeRaw.requestHeaders ? { headers: probeRaw.requestHeaders } : {}), ...(probeRaw.requestJson !== undefined ? { body: probeRaw.requestJson } : probeRaw.requestBody !== undefined ? { body: probeRaw.requestBody } : {}) }).isReadOperation
  const otherTenantBaselineIds = new Set<string>(), otherTenantReads: unknown[] = []
  for (const ex of recordedExchanges) {
    const id = dir.get(norm(ex.persona))
    if (id?.tenant && id.tenant !== probeIdent.tenant && ex.status >= 200 && ex.status < 300
      && isCleanEmptyQueryGet({ method: ex.method, path: ex.pathAndQuery, ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}), ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {}) })) {
      otherTenantReads.push(ex.responseJson); for (const bid of extractBaselineObjectIds(ex.responseJson)) otherTenantBaselineIds.add(bid)
    }
  }
  const hasCrossTenantCanary = (
    hostMintLedger.some(m => (m.purpose === 'victim_seed' && TENANCY_CANARY_RE.test(m.canary) || (probeIsRead && m.purpose === 'victim_baseline_id' && isValidBaselineId(m.canary))) && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== probeIdent.tenant)
    || [...dir.values()].some(p => p.tenant && p.tenant !== probeIdent.tenant && p.canaryMarkers.some(c => TENANCY_CANARY_RE.test(c)))
    || (probeIsRead && [...otherTenantBaselineIds].some(bid => pathOnly(probeRaw.pathAndQuery).split('/').includes(bid)))
    || (!probeIsRead && hasSecondaryFkWriteSignal({ probeBody: probeRaw.requestJson ?? probeRaw.requestBody, probeTenant: probeIdent.tenant, hostMintLedger, baselineIdsByOtherTenant: otherTenantBaselineIds, otherTenantReads }))
  )
  const idents = recordedExchanges.flatMap(ex => dir.get(norm(ex.persona)) ?? [])
  if (hasCrossTenantCanary && idents.some(id => id.tenant !== null && id.tenant !== probeIdent.tenant)) return 'tenancy_canary'
  const higher = idents.some(id => id.tenant === probeIdent.tenant && id.handle !== probeIdent.handle && id.roleRank > probeIdent.roleRank)
  return higher ? 'intra_tenant_rbac_bfla' : null
}

function buildReceiptRow(params: {
  confirmed: boolean; vulnClass: 'cross_tenant_data_access' | 'bfla'; oracleId: LiveTenancyOracleId
  probe: TenancyCanaryExchange; exchangeIds: readonly string[]; reason: string; observed: string; expected: string
}): ReplayProofReceiptRow {
  const { vulnClass, reason } = params
  return {
    receipt: { vulnClass, target: { origin: params.probe.origin, method: params.probe.method, pathAndQuery: params.probe.path },
      exchangeIds: [...new Set(params.exchangeIds.filter(Boolean))], oobEventIds: [], browserTraceIds: [], claimedDelta: reason },
    verification: { confirmed: params.confirmed, vulnClass, rule: params.oracleId, reason, observed: params.observed,
      expected: params.expected },
  }
}

function findVictimSeedExchange(
  allExchanges: readonly TenancyCanaryExchange[], ownerPersona: string, ownerTenant: string, marker: string, probeSeq: number,
  ownerExchangeId?: string,
): TenancyCanaryExchange | undefined {
  const byPersona = (ex: TenancyCanaryExchange) => (ownerPersona ? norm(ex.actorPersona) === norm(ownerPersona) : norm(ex.actorTenant) === norm(ownerTenant))
  const byTenant = (ex: TenancyCanaryExchange) => isNamedTenant(ownerTenant) && norm(ex.actorTenant) === norm(ownerTenant)
  const search = (matchActor: (ex: TenancyCanaryExchange) => boolean): TenancyCanaryExchange | undefined => {
    const okBefore = (ex: TenancyCanaryExchange) => matchActor(ex) && (ex.seq ?? 0) < probeSeq && isBindableCreateResponse(ex.status, ex.responseHeaders)
    return allExchanges.find(ex => okBefore(ex) && exchangeTextHas(ex, marker, 'req'))
      ?? (ownerExchangeId ? allExchanges.find(ex => ex.exchangeId === ownerExchangeId && matchActor(ex) && (ex.seq ?? 0) < probeSeq && exchangeTextHas(ex, marker, 'any')) : undefined)
      ?? allExchanges.find(ex => okBefore(ex) && exchangeTextHas(ex, marker, 'res'))
  }
  return search(byPersona) ?? (ownerPersona ? search(byTenant) : undefined)
}

function buildHostMintLedger(
  allExchanges: readonly TenancyCanaryExchange[], dir: ReadonlyMap<string, HostPersonaIdentity>, probe: TenancyCanaryExchange,
  explicit: readonly HostCanaryMintRecord[], ownerExchangeId?: string,
): HostCanaryMintRecord[] {
  const out: HostCanaryMintRecord[] = [], idxByKey = new Map<string, number>(), probeSeq = probe.seq ?? Number.MAX_SAFE_INTEGER
  const bindExplicit = (m: HostCanaryMintRecord): HostCanaryMintRecord => {
    let rec = m
    if (!rec.ownerPersona || !isNamedTenant(rec.ownerTenant)) {
      const firstSub = rec.purpose === 'victim_seed'
        ? allExchanges.find(ex => ex.actorPersona !== null && isNamedTenant(ex.actorTenant) && (ex.seq ?? 0) < probeSeq && isBindableCreateResponse(ex.status, ex.responseHeaders) && exchangeTextHas(ex, rec.canary, 'req'))
          ?? allExchanges.find(ex => ex.actorPersona !== null && isNamedTenant(ex.actorTenant) && (ex.seq ?? 0) < probeSeq && ex.status >= 200 && ex.status < 300 && exchangeTextHas(ex, rec.canary, 'res'))
        : allExchanges.find(ex => ex.actorPersona !== null && isNamedTenant(ex.actorTenant) && exchangeTextHas(ex, rec.canary, 'req'))
      if (firstSub && firstSub.actorPersona && isNamedTenant(firstSub.actorTenant)) {
        const minted = rec.purpose === 'victim_seed' && !rec.mintedInExchangeId
          ? { mintedInExchangeId: firstSub.exchangeId, mintedSeq: firstSub.seq } : {}
        rec = { ...rec, ownerPersona: firstSub.actorPersona, ownerTenant: norm(firstSub.actorTenant), ...minted }
      }
    }
    if ((rec.purpose === 'victim_seed' || rec.purpose === 'victim_baseline_id') && !rec.mintedInExchangeId && isNamedTenant(rec.ownerTenant)) {
      const seedEx = rec.purpose === 'victim_baseline_id'
        ? allExchanges.find(ex => (rec.ownerPersona ? norm(ex.actorPersona) === norm(rec.ownerPersona) : norm(ex.actorTenant) === norm(rec.ownerTenant))
            && (ex.seq ?? 0) < probeSeq && ex.status >= 200 && ex.status < 300 && isCleanEmptyQueryGet(ex)
            && baselineIdsOf(ex).includes(rec.canary))
        : findVictimSeedExchange(allExchanges, rec.ownerPersona, rec.ownerTenant, rec.canary, probeSeq, ownerExchangeId)
      const owner = seedEx?.actorPersona ? { ownerPersona: seedEx.actorPersona } : {}
      if (seedEx) rec = { ...rec, ...owner, mintedInExchangeId: seedEx.exchangeId, mintedSeq: seedEx.seq }
    }
    return rec
  }
  for (const raw of explicit) {
    if (raw.purpose === 'victim_baseline_id' ? !isValidBaselineId(raw.canary) : !TENANCY_CANARY_RE.test(raw.canary)) continue
    const bound = bindExplicit(raw)
    const key = `${bound.purpose}|${bound.canary}|${norm(bound.ownerTenant)}`
    if (!idxByKey.has(key)) { idxByKey.set(key, out.length); out.push(bound) }
  }
  // Harvest `victim_baseline_id` entries from prior victim 2xx clean unfiltered reads (REST empty-query GET, empty-input tRPC query, unfiltered
  // GraphQL query); ids come from the decoded protocol payload when no parsed JSON body was recorded (C21).
  const probeTenantNorm = norm(probe.actorTenant)
  for (const ex of allExchanges) {
    if ((ex.seq ?? 0) >= probeSeq || ex.actorPersona === null || !isNamedTenant(ex.actorTenant) || norm(ex.actorTenant) === probeTenantNorm) continue
    if (ex.status < 200 || ex.status >= 300 || !isCleanEmptyQueryGet(ex)) continue
    for (const id of baselineIdsOf(ex)) {
      const key = `victim_baseline_id|${id}|${norm(ex.actorTenant)}`
      if (idxByKey.has(key)) continue
      idxByKey.set(key, out.length)
      out.push({ canary: id, ownerPersona: ex.actorPersona, ownerTenant: norm(ex.actorTenant), purpose: 'victim_baseline_id', mintedInExchangeId: ex.exchangeId, mintedSeq: ex.seq })
    }
  }
  for (const ident of new Map([...dir.values()].map(i => [i.handle, i] as const)).values()) {
    if (!ident.tenant) continue
    for (const marker of ident.canaryMarkers) {
      if (!TENANCY_CANARY_RE.test(marker)) continue
      const isAttackerTenant = probe.actorTenant !== null && ident.tenant === norm(probe.actorTenant)
      const purpose: HostCanaryMintRecord['purpose'] = isAttackerTenant ? 'attacker_mutation' : 'victim_seed'
      const key = `${purpose}|${marker}|${ident.tenant}`
      const existingIdx = idxByKey.get(key)
      if (existingIdx !== undefined) {
        if (purpose === 'victim_seed' && !out[existingIdx]!.mintedInExchangeId) out[existingIdx] = bindExplicit(out[existingIdx]!)
        continue
      }
      const rec = bindExplicit({ canary: marker, ownerPersona: ident.handle, ownerTenant: ident.tenant, purpose })
      idxByKey.set(key, out.length); out.push(rec)
    }
  }
  return out
}

function evaluateLiveTenancyCanary(
  input: LiveTenancyVerifierInput, allExchanges: readonly TenancyCanaryExchange[], dir: ReadonlyMap<string, HostPersonaIdentity>,
  probe: TenancyCanaryExchange,
): LiveTenancyVerificationOutcome {
  const probeDec = decodeEx(probe)
  const scoped = input.scopedMintLedger ? new Set(input.scopedMintLedger.map(m => m.canary)) : null
  const hostMintLedger = buildHostMintLedger(allExchanges, dir, probe, input.scopedMintLedger ?? input.hostMintLedger ?? [], input.ownerExchangeId)
  const explicitOwner = input.ownerExchangeId ? allExchanges.find(ex => ex.exchangeId === input.ownerExchangeId) : undefined
  const victimSeeds = hostMintLedger.filter(m => m.purpose === 'victim_seed' && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== norm(probe.actorTenant)), hasVictimSeed = victimSeeds.length > 0
  const probeIsRead = isSemanticReadProbe({ decoded: probeDec.req, method: probe.method, victimSeedCanaries: victimSeeds.map(m => m.canary), // POST-transported reads (Server Action / tRPC / GraphQL query) are never verb-forced into write
    attackerMutationCanaries: hostMintLedger.filter(m => m.purpose === 'attacker_mutation' && norm(m.ownerTenant) === norm(probe.actorTenant)).map(m => m.canary), has: (t, sc) => exchangeTextHas(probe, t, sc) })
  const secFkPlan = (input.mode === 'secondary_fk_write' || (!input.mode && !probeIsRead && probe.method !== 'DELETE')) ? resolveSecondaryFkWritePlan({ allExchanges, probe, hostMintLedger, ...(explicitOwner ? { explicitOwner } : {}) }) : null
  const useSecFk = Boolean(secFkPlan && (input.mode === 'secondary_fk_write' || secFkPlan.complete || !hasVictimSeed))
  const mode = useSecFk ? 'secondary_fk_write' : fallbackTenancyMode(input.mode, probeIsRead, probe.method)
  const victimMints = hostMintLedger.filter(m =>
    (m.purpose === 'victim_seed' || ((mode === 'read' || mode === 'secondary_fk_write') && m.purpose === 'victim_baseline_id'))
    && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== norm(probe.actorTenant))
  if (victimMints.length === 0) {
    return { confirmed: false, oracleId: 'tenancy_canary', rejectedBy: 'missing_victim_seed_canary',
      reason: `no host-minted victim_seed canary exists for a tenant other than probe actor tenant "${probe.actorTenant ?? 'unknown'}"`,
      vulnClass: 'cross_tenant_data_access', operationKey: probeDec.req.operationKey, exchangeIds: [probe.exchangeId],
      evidence: { oracleId: 'tenancy_canary', mode, kernelConfirmed: false, ...(probe.actorTenant ? { attackerTenant: probe.actorTenant } : {}) },
    }
  }
  const findAnchorForMint = (mint: HostCanaryMintRecord): TenancyCanaryExchange | undefined => {
    if (mint.purpose === 'victim_baseline_id') {
      const isCleanVictimGet = (ex: TenancyCanaryExchange) => norm(ex.actorPersona) === norm(mint.ownerPersona)
        && (ex.seq ?? 0) < (probe.seq ?? 0) && ex.status >= 200 && ex.status < 300 && isCleanEmptyQueryGet(ex)
        && baselineIdsOf(ex).includes(mint.canary)
      if (explicitOwner && isCleanVictimGet(explicitOwner)) return explicitOwner
      const byMintId = allExchanges.find(ex => ex.exchangeId === mint.mintedInExchangeId && isCleanVictimGet(ex))
      if (byMintId) return byMintId
      return [...allExchanges].reverse().find(isCleanVictimGet)
    }
    if (explicitOwner && norm(explicitOwner.actorPersona) === norm(mint.ownerPersona) && exchangeTextHas(explicitOwner, mint.canary, 'any')) return explicitOwner
    if (mode === 'read') {
      return allExchanges.find(ex => ex.exchangeId === mint.mintedInExchangeId)
        ?? allExchanges.find(ex => norm(ex.actorPersona) === norm(mint.ownerPersona) && (ex.seq ?? 0) < (probe.seq ?? 0) && exchangeTextHas(ex, mint.canary, 'any'))
    }
    const victimReadsBefore = allExchanges.filter(ex => norm(ex.actorPersona) === norm(mint.ownerPersona) && (ex.seq ?? 0) < (probe.seq ?? 0) && decodeEx(ex).req.isReadOperation && exchangeTextHas(ex, mint.canary, 'res'))
    for (const before of [...victimReadsBefore].reverse()) {
      if (allExchanges.some(a => norm(a.actorPersona) === norm(before.actorPersona) && (a.seq ?? 0) > (probe.seq ?? 0) && sameConcretePathAndQuery(before, a))) return before
    }
    return victimReadsBefore[victimReadsBefore.length - 1] ?? allExchanges.find(ex => ex.exchangeId === mint.mintedInExchangeId)
  }
  const findAfterForAnchor = (anc: TenancyCanaryExchange) => afterReadFor(allExchanges, probe, anc)
  const seedMints = victimMints.filter(m => m.purpose === 'victim_seed'), baselineMints = victimMints.filter(m => m.purpose === 'victim_baseline_id')
  const probeSelectorIds = new Set([...pathOnly(probe.path).split('/'), ...Object.values(probe.query ?? {}), ...(extractSelectorValues(decodeRequestArgsMeta({ origin: probe.origin, method: probe.method, path: probe.path, ...(probe.query ? { query: probe.query } : {}), ...(probe.requestHeaders ? { headers: probe.requestHeaders } : {}), ...(probe.requestBody !== undefined ? { body: probe.requestBody } : {}) }, probeDec.req).args, true) ?? [])]) // C5-P1: exact id values in path segments, query, JSON body, GraphQL variables/inline args and tRPC input
  const probeTargetsBaseline = (m: HostCanaryMintRecord): boolean => probeSelectorIds.has(m.canary) || exchangeTextHas(probe, m.canary, 'res'), boundFirst = (ms: readonly HostCanaryMintRecord[]): HostCanaryMintRecord | undefined => ms.find(m => Boolean(m.mintedInExchangeId))
  const targetedBaseline = (): HostCanaryMintRecord | undefined => baselineMints.find(m => { const anc = findAnchorForMint(m); return Boolean(anc && probeTargetsBaseline(m) && findAttackerBaselineExchange(allExchanges, anc, probe, norm(probe.actorTenant), m.canary)) })
    ?? baselineMints.find(m => probeTargetsBaseline(m) && findAnchorForMint(m) !== undefined)
  // C11-F3: on a read, an anchored seed absent from the probe data (unrelated route / world seed) never shadows a probe-targeted baseline id.
  let selectedMint = useSecFk && secFkPlan ? secFkPlan.victimMint : scoped ? victimMints.find(m => scoped.has(m.canary))
    : (explicitOwner ? seedMints.find(m => exchangeTextHas(explicitOwner, m.canary, 'any')) : undefined)
    ?? seedMints.find(m => mode === 'read' && exchangeTextHas(probe, m.canary, 'res') && findAnchorForMint(m) !== undefined)
    ?? (mode === 'read' ? targetedBaseline() : undefined)
    ?? seedMints.find(m => { const anc = findAnchorForMint(m); return Boolean(anc && (mode === 'read' || findAfterForAnchor(anc))) })
    ?? seedMints.find(m => findAnchorForMint(m) !== undefined) ?? targetedBaseline() ?? boundFirst(seedMints) ?? boundFirst(baselineMints) ?? seedMints[0] ?? baselineMints[0] // C5-P1: an unbound seed mint never shadows a bound baseline mint
  const anchor = useSecFk && secFkPlan ? secFkPlan.victimSetupExchange : (selectedMint ? findAnchorForMint(selectedMint) : explicitOwner)
  const attackerBaselineExchange = useSecFk && secFkPlan ? secFkPlan.attackerBaselineExchange
    : (selectedMint?.purpose === 'victim_baseline_id' && anchor ? findAttackerBaselineExchange(allExchanges, anchor, probe, norm(probe.actorTenant), selectedMint.canary) : undefined)
  const { beforeRead, afterRead } = pickTenancyReadbackPair({ mode, allExchanges, probe, anchor, secFk: useSecFk ? secFkPlan : null,
    canary: selectedMint?.canary ?? '', isRead: ex => decodeEx(ex).req.isReadOperation, echoes: (ex, c) => exchangeTextHas(ex, c, 'res') })
  const mutationMint = useSecFk && secFkPlan ? { canary: secFkPlan.mutationCanary } : mode === 'write'
    ? hostMintLedger.find(m => m.purpose === 'attacker_mutation' && norm(m.ownerTenant) === norm(probe.actorTenant) && exchangeTextHas(probe, m.canary, 'req'))
      ?? hostMintLedger.find(m => m.purpose === 'attacker_mutation' && norm(m.ownerTenant) === norm(probe.actorTenant))
    : undefined
  const shouldRebindMint = Boolean(selectedMint && anchor && (!selectedMint.mintedInExchangeId || (selectedMint.purpose === 'victim_baseline_id' && selectedMint.mintedInExchangeId !== anchor.exchangeId)))
  const boundSelected = shouldRebindMint && selectedMint && anchor
    ? { ...selectedMint, mintedInExchangeId: anchor.exchangeId, mintedSeq: anchor.seq } : selectedMint
  const isDupBaseline = (m: HostCanaryMintRecord): boolean =>
    boundSelected?.purpose === 'victim_baseline_id' && m.purpose === 'victim_baseline_id' && m.canary === boundSelected.canary
  const effectiveLedger = boundSelected
    ? [boundSelected, ...hostMintLedger.filter(m => m !== selectedMint && !isDupBaseline(m))] : hostMintLedger
  selectedMint = boundSelected
  const anonExchanges = allExchanges.filter(ex => ex.actorPersona === null)
  const explicitControl = input.controlExchangeId ? allExchanges.find(ex => ex.exchangeId === input.controlExchangeId) : undefined
  const controlExchanges = [...(explicitControl ? [explicitControl] : []), ...allExchanges.filter(ex => ex.exchangeId !== probe.exchangeId
    && ex.exchangeId !== anchor?.exchangeId && (ex.actorPersona === null
      || (ex.actorTenant !== null && ex.actorTenant !== probe.actorTenant && ex.actorTenant !== anchor?.actorTenant)))]
  const kernelInput: TenancyCanaryInput = {
    mode, victimCanary: selectedMint?.canary ?? '', ...(mutationMint ? { mutationCanary: mutationMint.canary } : {}),
    ...(useSecFk && secFkPlan ? { secondaryFkField: secFkPlan.secondaryFkField } : {}),
    hostMintLedger: effectiveLedger, ...((mode === 'read' || mode === 'secondary_fk_write') && anchor ? { victimSetupExchange: anchor } : {}),
    ...(attackerBaselineExchange ? { attackerBaselineExchange } : {}),
    ...(beforeRead ? { beforeReadExchange: beforeRead } : {}), probeExchange: probe,
    ...(afterRead ? { afterReadExchange: afterRead } : {}), controlExchanges, anonExchanges, transcript: allExchanges,
  }
  const verdict = createKernel().evaluateTenancyCanary(kernelInput)
  const citedIds = [verdict.evidence.controlExchangeId ?? '', anchor?.exchangeId ?? '', attackerBaselineExchange?.exchangeId ?? '', beforeRead?.exchangeId ?? '', probe.exchangeId, afterRead?.exchangeId ?? ''].filter(Boolean)
  const receiptRow = verdict.confirmed ? buildReceiptRow({
    confirmed: verdict.confirmed, vulnClass: 'cross_tenant_data_access', oracleId: 'tenancy_canary', probe, exchangeIds: citedIds, reason: verdict.reason,
    observed: `${verdict.evidence.attackerTenant ?? 'attacker'} performed cross-tenant ${mode} on ${verdict.operationKey ?? probe.path} exposing/mutating ${verdict.evidence.victimTenant ?? 'victim'} host-minted canary`,
    expected: `Cross-tenant ${mode} on ${verdict.operationKey ?? probe.path} denied (403/404) like anonymous control ${verdict.evidence.controlExchangeId ?? 'control'}`,
  }) : undefined
  return {
    confirmed: verdict.confirmed, oracleId: 'tenancy_canary', rejectedBy: verdict.rejectedBy, reason: verdict.reason,
    vulnClass: 'cross_tenant_data_access', operationKey: verdict.operationKey, exchangeIds: citedIds, ...(receiptRow ? { receiptRow } : {}),
    evidence: { oracleId: 'tenancy_canary', mode: verdict.mode, kernelConfirmed: verdict.confirmed, ...pickTruthy(verdict.evidence, {
      victimTenant: 'victimTenant', attackerTenant: 'attackerTenant', controlExchangeId: 'controlExchangeId' }) },
  }
}

function trpcProcMatches(pProc: string, probeProc: string, hintRes?: string): boolean {
  if (pProc === probeProc || probeProc.endsWith(`.${pProc}`)) return true
  const tok = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]/g, '')
  const split = (s: string) => { const i = s.lastIndexOf('.'); return i >= 0 ? { r: tok(s.slice(0, i)), l: tok(s.slice(i + 1)) } : { r: '', l: tok(s) } }
  const p = split(pProc), q = split(probeProc), pR = p.r || tok(hintRes ?? '')
  if (!p.l || !q.l || (!q.r && pR)) return false
  if (pR && q.r && pR !== q.r && !q.r.endsWith(pR) && !pR.endsWith(q.r)) return false
  if (p.l === q.l) return pR === q.r || (!p.r && !q.r)
  const r = q.r || pR
  if (!r) return false
  const strip = (leaf: string): string => {
    const stem = r.endsWith('s') && r.length > 3 ? r.slice(0, -1) : r
    for (const t of [r, stem]) { if (t.length >= 2 && leaf.includes(t)) { const out = leaf.replace(t, ''); if (out) return out } }
    return leaf
  }
  return strip(p.l) === strip(q.l)
}

/** Every match binds the full operation identity per transport (REST path template, multiplexed / RPC opId), so
 * `matchHostRolePremise` may re-key a hit onto the probe; a bare-path premise never covers a multiplexed endpoint. */
function premiseMatchesProbe(p: IntraTenantRolePremise, probeReq: DecodedRequest): boolean {
  if (p.operationKey === probeReq.operationKey) return true
  const raw = p.operationKey.trim()
  if (probeReq.transport === 'graphql') {
    const m = /^(?:POST|GET|ANY)\s+(\/[^#\s]+)#(.+)$/i.exec(raw)
    if (!m) return false
    const pPath = normalizeTemplatePath(m[1]!), frag = m[2]!.trim(), qPath = probeReq.key.pathTemplate
    const gqlPathOk = pPath === qPath || ((pPath === '/graphql' || pPath === '/metadata') && (qPath === '/graphql' || qPath === '/metadata'))
    if (!gqlPathOk) return false
    if (frag === probeReq.opId) return true
    if (frag.startsWith('gql:')) return false
    const opMatch = /^gql:(?:query|mutation|subscription):([^,]+)$/.exec(probeReq.opId)
    return opMatch !== null && opMatch[1]!.toLowerCase() === frag.toLowerCase()
  }
  if (probeReq.transport === 'next-action') { // C21: the action id binds regardless of the concrete (dynamic / locale) page prefix
    const m = /^(?:(GET|POST|ANY)\s+(?:\/[^\s#]*)?#|(?:\/[^\s#]*)?#?)next-action:([0-9a-z_-]+)$/i.exec(raw)
    const method = m?.[1]?.toUpperCase()
    const methodOk = !method || method === 'ANY' || method === probeReq.key.method
    return m !== null && methodOk && `next-action:${m[2]!.toLowerCase()}` === probeReq.opId
  }
  if (probeReq.transport === 'trpc') {
    if (probeReq.isBatch && (probeReq.subOperations?.length ?? 0) !== 1) return false
    const probeProc = (probeReq.isBatch ? probeReq.subOperations![0]! : probeReq.opId).replace(/^trpc:/, '')
    const m = /^(?:(GET|POST|ANY)\s+)?(?:\/[^?\s]*\/trpc\/|trpc:)([^\s?#]+)$/i.exec(raw)
    if (!m) return false
    const pMethod = m[1]?.toUpperCase(), pProc = m[2]!.trim()
    if (pMethod && pMethod !== 'ANY' && pMethod !== probeReq.key.method) return false
    return trpcProcMatches(pProc, probeProc, p.kind === 'whitebox_guard' ? p.symbol : undefined)
  }
  if (probeReq.transport === 'jsonrpc' || probeReq.transport === 'ws') { // multiplexed: only `METHOD /path#<opId>` binds, never a bare path
    const m = /^(GET|POST|WS|ANY)\s+(\/[^#\s]*)#(.+)$/i.exec(raw), pm = m?.[1]!.toUpperCase()
    const methodOk = pm === 'ANY' || pm === probeReq.key.method || (pm === 'WS' && probeReq.transport === 'ws')
    return m !== null && methodOk && normalizeTemplatePath(m[2]!) === probeReq.key.pathTemplate && m[3]!.trim() === probeReq.opId
  }
  if (probeReq.transport !== 'rest') return false
  const m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(\/[^\s#?]*)$/i.exec(raw)
  if (!m) return false
  const pMethod = m[1]!.toUpperCase()
  if (pMethod !== 'ANY' && pMethod !== probeReq.key.method) return false
  const pSegs = normalizeTemplatePath(m[2]!).split('/').filter(Boolean)
  const qSegs = probeReq.key.pathTemplate.split('/').filter(Boolean)
  return pSegs.length === qSegs.length && pSegs.every((s, i) => s === qSegs[i] || (s === ':id' && idLikeSeg(qSegs[i]!)))
}

/** C21: host-attested subjects for a `scope: 'sibling'` lattice premise. actorSubject = id of the actor's OWN record (exactly one 2xx response
 * object of its own exchanges whose `email` is its vault login email); targetSubject = the probe's last id-shaped path segment, else its single
 * id-shaped selector value, never the actor id. Unbindable -> unchanged (the kernel fails closed without subjects). */
function bindSiblingSubjects(
  p: IntraTenantRolePremise, probe: IntraTenantRbacExchange, probeReq: DecodedRequest,
  all: readonly IntraTenantRbacExchange[], email: string,
): IntraTenantRolePremise {
  if (p.kind !== 'whitebox_guard' || p.scope !== 'sibling' || !email) return p
  const selfIds = new Set<string>()
  let exhausted = false
  const visit = (n: object): void => {
    if (Array.isArray(n)) return
    const r = n as Record<string, unknown>
    const idOf = typeof r.id === 'string' || typeof r.id === 'number' ? norm(String(r.id)) : ''
    if (typeof r.email === 'string' && norm(r.email) === email && idOf) selfIds.add(idOf)
  }
  const own = all.filter(ex => norm(ex.actorPersona) === norm(probe.actorPersona) && ex.status >= 200 && ex.status < 300)
  // Shared budgeted BFS (MAX_JSON_WALK_NODES OOM guard); an exhausted walk may hide a second self id, so it binds no actor.
  for (const ex of own) exhausted = walkJsonBfs(ex.responseJson ?? decodeEx(ex).dataPayload, visit).exhausted || exhausted
  const actor = !exhausted && selfIds.size === 1 ? [...selfIds][0]! : ''
  const idOk = (v: string): boolean => isConcreteIdValue(v) && v !== actor && !HOST_MARKER_RE.test(v)
  const decodeSeg = (x: string): string => { try { return norm(decodeURIComponent(x)) } catch { return norm(x) } }
  const segs = pathOnly(probe.path).split('/').map(decodeSeg).filter(idOk)
  const selectors = extractSelectorValues(decodeRequestArgsMeta(requestInputOf(probe), probeReq).args, true) ?? []
  const args = [...new Set(selectors.map(norm).filter(idOk))]
  const target = segs[segs.length - 1] ?? (args.length === 1 ? args[0]! : '')
  return actor && target ? { ...p, targetSubject: target, actorSubject: actor } : p
}

function matchHostRolePremise(
  premises: readonly IntraTenantRolePremise[] | undefined, probeReq: DecodedRequest, probeRank: number,
  bind: (p: IntraTenantRolePremise) => IntraTenantRolePremise,
): IntraTenantRolePremise | null {
  const hits = (premises ?? []).filter(p => p.hostVerified === true && premiseMatchesProbe(p, probeReq)).map(bind)
  if (hits.length === 0) return null
  const above = (p: IntraTenantRolePremise): boolean => (ROLE_RANK[norm(p.requiredRole)] ?? -1) > probeRank
  const sibling = (p: IntraTenantRolePremise): boolean | null =>
    (p.kind === 'whitebox_guard' && p.scope === 'sibling' ? p.actorSubject !== undefined : null)
  // C21: a subject-bound sibling lattice guard first; an unbound one only when nothing else matches.
  const best = hits.find(p => above(p) && sibling(p) === true) ?? hits.find(p => above(p) && sibling(p) === null)
    ?? hits.find(above) ?? hits[0]!
  if (best.operationKey === probeReq.operationKey) return best
  const rebind = best.kind === 'whitebox_guard' && best.routeTemplate !== undefined ? { routeTemplate: probeReq.key.pathTemplate }
    : best.kind === 'schema_role_annotation' ? { operationRef: probeReq.operationKey } : {} // the matched op is the annotated op
  return { ...best, operationKey: probeReq.operationKey, ...rebind }
}

function inferHostRoleDefiningPremise(params: {
  probe: IntraTenantRbacExchange; probeReq: DecodedRequest; requiredRole: string; readbackField: string | null
}): IntraTenantRolePremise | null {
  const { probe, probeReq, readbackField: field, requiredRole } = params
  if (probeReq.isReadOperation || /^(?:GET|HEAD|OPTIONS)$/i.test(probe.method) || probeReq.opId.startsWith('gql:query:')) return null
  const bodyText = safeSerialize(probe.requestBody)
  const surface = `${probe.method} ${probe.path} ${probeReq.opId} ${field ?? ''} ${bodyText}`
  for (const [effectKind, pathRe, fieldRe] of EFFECT_FIELD_PATTERNS) {
    if (!pathRe.test(surface)) continue
    const deleteOp = probe.method === 'DELETE' || DELETE_OP_RE.test(`${probe.path} ${probeReq.opId} ${bodyText}`)
    if (effectKind === 'org_delete' && !deleteOp) continue
    const changedField = field && fieldRe.test(field) ? field : DEFAULT_EFFECT_FIELD[effectKind]
    if (!fieldRe.test(changedField)) continue
    const { operationKey } = probeReq
    return { kind: 'role_defining_mutation', hostVerified: true, operationKey, effectKind, requiredRole, changedField }
  }
  return null
}

function evaluateLiveIntraTenantRbac(
  input: LiveTenancyVerifierInput, allExchanges: readonly IntraTenantRbacExchange[], dir: ReadonlyMap<string, HostPersonaIdentity>, probe: IntraTenantRbacExchange,
): LiveTenancyVerificationOutcome {
  const probeDec = decodeEx(probe), tenant = norm(probe.actorTenant), probeRank = ROLE_RANK[norm(probe.actorRole)] ?? -1
  // Collect host-minted markers (never LLM-invented strings) for mutating readback attribution.
  const hostMarkers = new Set([...(input.hostMintLedger ?? []).map(m => m.canary), ...[...dir.values()].flatMap(i => i.canaryMarkers)]
    .filter(c => HOST_MARKER_RE.test(c)))
  const readbackMarker = !probeDec.req.isReadOperation ? [...hostMarkers].find(m => exchangeTextHas(probe, m, 'req')) : undefined
  // Resolve premise / requiredRole BEFORE selecting privilegedControl so rank + multiplexed body equality match the kernel.
  const actorEmail = dir.get(norm(probe.actorPersona))?.email ?? ''
  const bindSubjects = (p: IntraTenantRolePremise) => bindSiblingSubjects(p, probe, probeDec.req, allExchanges, actorEmail)
  const rawExplicitPremise = matchHostRolePremise(input.hostRolePremises, probeDec.req, probeRank, bindSubjects)
  const requiredRoleNorm = norm(rawExplicitPremise?.requiredRole)
  const requiredRoleRank = requiredRoleNorm && Object.hasOwn(ROLE_RANK, requiredRoleNorm) ? ROLE_RANK[requiredRoleNorm]! : -1
  const probeBodyCanon = probeDec.req.transport === 'rest' ? '' : canonicalizeMultiplexedBody(probe.requestBody)
  // C21: with a host marker in the non-REST probe, the honest control carries a different free-text leaf; compare bodies modulo that leaf only.
  const sameMultiplexedBody = (ex: IntraTenantRbacExchange): boolean => (readbackMarker
    ? sameBodyModuloMarker(parseCanon(probeBodyCanon), parseCanon(canonicalizeMultiplexedBody(ex.requestBody)), readbackMarker)
    : canonicalizeMultiplexedBody(ex.requestBody) === probeBodyCanon)
  const isPrivilegedMatch = (ex: IntraTenantRbacExchange): boolean => {
    if (ex.exchangeId === probe.exchangeId || (ex.seq ?? 0) >= (probe.seq ?? 0) || norm(ex.actorTenant) !== tenant || norm(ex.actorPersona) === norm(probe.actorPersona)) return false
    const exRole = norm(ex.actorRole), exRank = ROLE_RANK[exRole] ?? -1
    if (exRank <= probeRank || (requiredRoleNorm && (requiredRoleRank >= 0 ? exRank < requiredRoleRank : exRole !== requiredRoleNorm))) return false
    if (ex.status < 200 || ex.status >= 300 || (readbackMarker && exchangeTextHas(ex, readbackMarker, 'req'))) return false
    if (probeDec.req.transport !== 'rest' && !sameMultiplexedBody(ex)) return false
    const dec = decodeEx(ex)
    return dec.req.operationKey === probeDec.req.operationKey && sameConcretePathAndQuery(ex, probe) && dec.outcome === 'ok'
  }
  const rankOfEx = (ex: IntraTenantRbacExchange): number => ROLE_RANK[norm(ex.actorRole)] ?? -1
  const privCandidates = allExchanges.filter(isPrivilegedMatch).sort((a, b) => (rankOfEx(b) - rankOfEx(a)) || ((b.seq ?? 0) - (a.seq ?? 0)))
  const explicitPriv = input.ownerExchangeId ? privCandidates.find(ex => ex.exchangeId === input.ownerExchangeId) : undefined
  const selectReadbackWindow = (priv: IntraTenantRbacExchange | undefined) => {
    const minSeq = priv?.seq ?? 0
    if (probeDec.req.isReadOperation) return { beforeRead: undefined, afterRead: undefined, unlock: null }
    const isReadOk = (ex: IntraTenantRbacExchange) => norm(ex.actorTenant) === tenant && (ex.seq ?? 0) > minSeq && (ex.seq ?? 0) < (probe.seq ?? 0) && decodeEx(ex).req.isReadOperation && decodeEx(ex).outcome === 'ok'
    const readsBefore = allExchanges.filter(isReadOk)
    const readsAfter = allExchanges.filter(ex => norm(ex.actorTenant) === tenant && (ex.seq ?? 0) > (probe.seq ?? 0) && decodeEx(ex).req.isReadOperation)
    const patchBefore = allExchanges.filter(ex => norm(ex.actorTenant) === tenant && ex.actorPersona !== null && (ex.seq ?? 0) > minSeq && (ex.seq ?? 0) < (probe.seq ?? 0) && isBenignFieldOnlyPatchExchange(ex) && decodeEx(ex).outcome === 'ok')
    const patchAfter = allExchanges.filter(ex => norm(ex.actorTenant) === tenant && ex.actorPersona !== null && (ex.seq ?? 0) > (probe.seq ?? 0) && isBenignFieldOnlyPatchExchange(ex) && decodeEx(ex).outcome === 'ok')
    let beforeRead: IntraTenantRbacExchange | undefined, afterRead: IntraTenantRbacExchange | undefined
    for (const b of [...readsBefore].reverse()) {
      const sameActor = (a: IntraTenantRbacExchange) => norm(a.actorPersona) === norm(b.actorPersona)
      const matchingAfter = (readbackMarker ? readsAfter.find(a => sameConcretePathAndQuery(b, a) && exchangeTextHas(a, readbackMarker, 'res')) : undefined)
        ?? readsAfter.find(a => sameConcretePathAndQuery(b, a) && sameActor(a))
        ?? readsAfter.find(a => sameConcretePathAndQuery(b, a))
        ?? (!readbackMarker ? patchAfter.find(a => sameActor(a) && sameConcretePathAndQuery(probe, a)) : undefined)
      if (matchingAfter) { beforeRead = b; afterRead = matchingAfter; break }
    }
    if (!beforeRead) {
      for (const b of [...patchBefore].reverse()) {
        const matchingAfter = (readbackMarker ? patchAfter.find(a => sameConcretePathAndQuery(b, a) && exchangeTextHas(a, readbackMarker, 'res')) : undefined)
          ?? patchAfter.find(a => sameConcretePathAndQuery(b, a) && norm(a.actorPersona) === norm(b.actorPersona))
        if (matchingAfter) { beforeRead = b; afterRead = matchingAfter; break }
      }
    }
    const unlock = !readbackMarker ? findCapabilityUnlockPair(allExchanges, probe, probeDec.req.operationKey, tenant, minSeq) : null
    return { beforeRead, afterRead, unlock }
  }
  const orderedPrivs = explicitPriv ? [explicitPriv, ...privCandidates.filter(p => p.exchangeId !== explicitPriv.exchangeId)] : privCandidates
  let privilegedControl = orderedPrivs[0]
  let { beforeRead, afterRead, unlock } = selectReadbackWindow(privilegedControl)
  if (!probeDec.req.isReadOperation && !beforeRead && !unlock) {
    for (const cand of orderedPrivs.slice(1)) {
      const w = selectReadbackWindow(cand)
      if (w.beforeRead || w.unlock) { privilegedControl = cand; beforeRead = w.beforeRead; afterRead = w.afterRead; unlock = w.unlock; break }
    }
  }
  const useUnlock = Boolean(unlock && !readbackMarker && (!beforeRead || !afterRead || (!responseHasRoleField(afterRead.responseJson) && afterRead.status >= 200 && afterRead.status < 300)))
  const preferredFieldRe = rawExplicitPremise?.kind === 'role_defining_mutation'
    ? EFFECT_FIELD_PATTERNS.find(([k]) => k === rawExplicitPremise.effectKind)?.[2]
    : EFFECT_FIELD_PATTERNS.find(([, pathRe]) => pathRe.test(`${probe.method} ${probe.path} ${probeDec.req.opId}`))?.[2]
  const rawMarkerField = readbackMarker && afterRead
    ? findMarkerField(decodeEx(afterRead).dataPayload ?? afterRead.responseJson, beforeRead ? (decodeEx(beforeRead).dataPayload ?? beforeRead.responseJson) : undefined, readbackMarker, preferredFieldRe)
    : null
  const explicitPremise = rawExplicitPremise?.kind === 'role_defining_mutation' && rawMarkerField && preferredFieldRe?.test(rawMarkerField)
    ? { ...rawExplicitPremise, changedField: rawMarkerField }
    : rawExplicitPremise
  const sameTenantHigherRole = [...dir.values()].filter(p => p.tenant === tenant && p.role !== null && p.roleRank > probeRank)
    .sort((a, b) => b.roleRank - a.roleRank)[0]?.role
  const inferredRequiredRole = privilegedControl?.actorRole ?? sameTenantHigherRole
  const premise: IntraTenantRolePremise | null = explicitPremise
    ?? (inferredRequiredRole && !input.attestedPremiseOnly
      ? inferHostRoleDefiningPremise({ probe, probeReq: probeDec.req, requiredRole: inferredRequiredRole, readbackField: rawMarkerField })
      : null)
  const isDeleteEffect = premise?.kind === 'role_defining_mutation' && (premise.effectKind === 'org_delete' || premise.effectKind === 'owner_invite_or_remove')
  const readbackField = rawMarkerField
    ?? (!readbackMarker && !useUnlock && !isDeleteEffect && afterRead && (responseHasRoleField(afterRead.responseJson) || (premise?.kind === 'role_defining_mutation' && premise.effectKind === 'role_change')) ? 'role' : null)
  const anonExchanges = allExchanges.filter(ex => ex.actorPersona === null)
  const explicitControl = input.controlExchangeId ? allExchanges.find(ex => ex.exchangeId === input.controlExchangeId) : undefined
  const controlExchanges = [...(explicitControl ? [explicitControl] : []),
    ...allExchanges.filter(ex => ex.exchangeId !== probe.exchangeId && (ex.actorPersona === null || norm(ex.actorTenant) !== tenant))]
  const targetTenant = privilegedControl?.actorTenant ?? (premise ? tenant || undefined : undefined)
  const kernelInput: IntraTenantRbacInput = {
    probeExchange: probe, premise, ...(privilegedControl ? { privilegedControlExchange: privilegedControl } : {}),
    ...(useUnlock && unlock
      ? { capabilityUnlockBeforeExchange: unlock.before, capabilityUnlockAfterExchange: unlock.after }
      : { ...(beforeRead ? { beforeReadExchange: beforeRead } : {}), ...(afterRead ? { afterReadExchange: afterRead } : {}) }),
    controlExchanges, anonExchanges, transcript: allExchanges, ...(targetTenant ? { targetTenant } : {}),
    ...(readbackMarker ? { readbackMarker } : {}), ...(readbackField ? { readbackField } : {}),
  }
  const verdict = createKernel().evaluateIntraTenantRbac(kernelInput); input.onRbacKernel?.(kernelInput, verdict)
  const citedIds = [
    verdict.evidence.anonControlId ?? '', privilegedControl?.exchangeId ?? '',
    ...(useUnlock && unlock ? [unlock.before.exchangeId, probe.exchangeId, unlock.after.exchangeId] : [beforeRead?.exchangeId ?? '', probe.exchangeId, afterRead?.exchangeId ?? '']),
  ].filter(Boolean)
  const receiptRow = verdict.confirmed ? buildReceiptRow({
    confirmed: verdict.confirmed, vulnClass: 'bfla', oracleId: 'intra_tenant_rbac_bfla', probe, exchangeIds: citedIds, reason: verdict.reason,
    observed: `${verdict.evidence.actorRole ?? 'member'} executed ${verdict.evidence.requiredRole ?? 'owner'}-restricted ${verdict.operationKey ?? probe.path} in tenant ${verdict.evidence.tenant ?? tenant}`,
    expected: `${verdict.operationKey ?? probe.path} requires role ${verdict.evidence.requiredRole ?? 'owner'} and must reject ${verdict.evidence.actorRole ?? 'member'} (403)`,
  }) : undefined
  return {
    confirmed: verdict.confirmed, oracleId: 'intra_tenant_rbac_bfla', rejectedBy: verdict.rejectedBy, reason: verdict.reason,
    vulnClass: 'bfla', operationKey: verdict.operationKey, exchangeIds: citedIds, ...(receiptRow ? { receiptRow } : {}),
    evidence: { oracleId: 'intra_tenant_rbac_bfla', kernelConfirmed: verdict.confirmed, ...pickTruthy(verdict.evidence, {
      tenant: 'tenant', actorRole: 'actorRole', requiredRole: 'requiredRole', premiseKind: 'premiseKind', controlExchangeId: 'anonControlId' }) },
  }
}
/** Evaluate a live host-brokered exchange transcript against `evaluateTenancyCanary` or `evaluateIntraTenantRbac`. */
export function evaluateLiveTenancyOrRbac(input: LiveTenancyVerifierInput): LiveTenancyVerificationOutcome {
  const dir = buildPersonaDirectory(input.personas), allExchanges = input.recordedExchanges.map((ex, idx) => toKernelExchange(ex, idx + 1, dir))
  const probe = input.terminalExchangeId ? allExchanges.find(ex => ex.exchangeId === input.terminalExchangeId) : allExchanges[allExchanges.length - 1]
  if (!probe || (input.oracle === 'tenancy_canary' && probe.actorPersona === null)) return { confirmed: false, oracleId: input.oracle, rejectedBy: probe ? 'missing_authenticated_probe' : 'missing_probe_exchange', reason: probe ? 'missing_authenticated_probe: the terminal exchange is anonymous/unattributed (no authenticated attacker probe reached the target); send the cross-tenant probe as an attacker persona' : 'terminal probe exchange is absent from the host broker transcript',
    vulnClass: input.oracle === 'tenancy_canary' ? 'cross_tenant_data_access' : 'bfla', operationKey: null, exchangeIds: [], evidence: { oracleId: input.oracle, kernelConfirmed: false } }
  return input.oracle === 'tenancy_canary' ? evaluateLiveTenancyCanary(input, allExchanges, dir, probe) : evaluateLiveIntraTenantRbac(input, allExchanges, dir, probe)
}
/** Extract host-minted high-entropy tenancy/RBAC canary records from grant personas. */
export function seedHostMintLedgerFromGrant(personas?: ReadonlyMap<string, ResolvedPersona>): HostCanaryMintRecord[] {
  const out: HostCanaryMintRecord[] = [], seen = new Set<string>(); if (!personas) return out
  for (const ident of buildPersonaDirectory(personas).values()) {
    if (!ident.tenant) continue
    for (const canary of ident.canaryMarkers) {
      if (!TENANCY_CANARY_RE.test(canary) && !HOST_MARKER_RE.test(canary)) continue
      const key = `${canary}|${ident.tenant}`; if (seen.has(key)) continue
      seen.add(key); out.push({ canary, ownerPersona: ident.handle, ownerTenant: ident.tenant, purpose: 'victim_seed' })
    }
  }
  return out
}

/** Bind each unbound host-minted `kovo_tc_` victim_seed mint in place (first binding wins) to its owner persona's first recorded 2xx exchange carrying it in request path/query/body (any sender: http_send / run_experiment / submit_verify_script); an ownerless attacker_mutation mint takes its single authenticated carrier tenant (`attributeOwnerlessMutationMint`). */
export function bindHostMintsFromRecordedExchanges(ledger: HostCanaryMintRecord[] | undefined, exchanges: readonly RecordedRequestExchange[], personas: ReadonlyMap<string, ResolvedPersona>): number {
  const dir = buildPersonaDirectory(personas); let bound = 0
  ledger?.forEach((m, i) => {
    if (m.purpose === 'attacker_mutation') { const owned = attributeOwnerlessMutationMint(m, exchanges, p => dir.get(p)); if (owned) { ledger[i] = owned; bound += 1 } return }
    if (m.purpose !== 'victim_seed' || m.mintedInExchangeId || !TENANCY_CANARY_RE.test(m.canary)) return
    for (const [idx, ex] of exchanges.entries()) {
      if (!`${ex.pathAndQuery}\n${ex.requestBody ?? ''}\n${safeSerialize(ex.requestJson)}`.includes(m.canary)) continue
      const id = dir.get(norm(ex.persona)), tenant = id?.tenant
      // A declared owner skips other senders (an attacker echo never blocks the owner's later create).
      if (m.ownerPersona && norm(m.ownerPersona) !== norm(id?.handle)) continue
      const foreignTenant = !m.ownerPersona && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== tenant
      if (!id || !tenant || foreignTenant) return // ownerless: foreign / anon carrier first never re-attributes custody
      if (!isBindableCreateResponse(ex.status, ex.responseHeaders) || !isOkMutationCarrier(ex)) continue
      const ownerTenant = isNamedTenant(m.ownerTenant) ? m.ownerTenant : tenant
      const ownerPersona = m.ownerPersona || id.handle
      ledger[i] = { ...m, ownerPersona, ownerTenant, mintedInExchangeId: ex.exchangeId, mintedSeq: idx + 1 }
      bound += 1
      return
    }
  })
  return bound
}
/** `bindHostMintsFromRecordedExchanges` over a `submit_verify_script` proof's host-signed transcript (request bytes re-derived by `HostFactLog`). */
export const bindHostMintsFromSignedTranscript = (ledger: HostCanaryMintRecord[] | undefined, transcript: HostSignedTranscript, runId: string, personas: ReadonlyMap<string, ResolvedPersona>): number =>
  bindHostMintsFromRecordedExchanges(ledger, HostFactLog.fromTranscript(transcript, { runId }).orderedExchanges().map(f => ({ exchangeId: f.exchangeId, origin: f.origin, method: f.method, pathAndQuery: f.pathAndQuery, ...(f.actor ? { persona: f.actor } : {}), ...(f.rawRequestBody !== null ? { requestBody: f.rawRequestBody } : {}), status: f.status ?? 0, timestampMs: f.seq })), personas)
