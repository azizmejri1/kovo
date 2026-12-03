/**
 * V10 Phase 2 Live Tenancy-Canary & Intra-Tenant RBAC Verification Adapter (layer `verify`).
 *
 * Authorized `verify -> kernel` bridge invoked by `src/server/v9/live-adapters.ts` (`createV9KernelVerifier`).
 * Constructs strict, host-derived `TenancyCanaryInput` / `IntraTenantRbacInput` exclusively from real
 * host-brokered `RecordedRequestExchange` records, `Grant` persona metadata, and host-minted canaries —
 * NEVER trusting LLM-supplied statuses, tenants, roles, or canary tokens — and evaluates them synchronously
 * and fail-closed through `createKernel().evaluateTenancyCanary` / `createKernel().evaluateIntraTenantRbac`.
 */
import { randomBytes } from 'node:crypto'
import type { z } from 'zod'
import { personaHandle, type HttpMethod } from '../../../domain.ts'
import { httpChainReplaySpecSchema } from '../../../replay-spec.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import {
  createKernel, type HostCanaryMintRecord, type IntraTenantRbacExchange, type IntraTenantRbacInput, type IntraTenantRolePremise,
  type RoleDefiningEffectKind, type TenancyCanaryExchange, type TenancyCanaryInput, type TenancyCanaryMode,
} from '../../kernel/index.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { decodeProtocolRequest, decodeProtocolResponse, type DecodedRequest } from '../../protocol/operation-ir.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'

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
  /** Optional host-verified intra-tenant role premises (never from LLM args). */
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
}
export interface LiveTenancyVerificationOutcome {
  readonly confirmed: boolean; readonly oracleId: LiveTenancyOracleId; readonly rejectedBy: string | null; readonly reason: string
  readonly vulnClass: 'cross_tenant_data_access' | 'bfla'; readonly operationKey: string | null
  readonly exchangeIds: readonly string[]; readonly receiptRow?: ReplayProofReceiptRow
  readonly evidence: Readonly<Record<string, string | number | boolean>>
}
interface HostPersonaIdentity {
  readonly handle: string; readonly tenant: string | null; readonly role: string | null
  readonly roleRank: number; readonly canaryMarkers: readonly string[]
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
const DEFAULT_EFFECT_FIELD: Readonly<Record<RoleDefiningEffectKind, string>> = Object.freeze({
  org_delete: 'deleted', owner_invite_or_remove: 'membership', api_key_rotation: 'keys',
  role_change: 'role', billing_change: 'plan', sso_config_change: 'sso_config',
})

export interface PolicyRolePremiseInput {
  readonly kind: 'whitebox_guard_premise' | 'sibling_handler_premise'
  readonly resource: string; readonly operationHint: string; readonly requiredRoles: readonly string[]
  readonly file: string; readonly line: number; readonly evidenceSummary: string
}

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isNamedTenant = (t: string | null | undefined): t is string => { const v = norm(t); return v.length > 0 && !PUBLIC_TENANTS.has(v) }
const pathOnly = (raw: string): string => ((raw.split('?')[0] ?? '/').replace(/\/+$/, '') || '/')
const safeSerialize = (v: unknown): string => { try { return typeof v === 'string' ? v : JSON.stringify(v) ?? '' } catch { return '' } }

function normalizeTemplatePath(rawPath: string): string {
  const base = decodeProtocolRequest({ method: 'GET', path: rawPath }).key.pathTemplate
  const segs = base.split('/').filter(Boolean).map(s => (DYNAMIC_PARAM_SEG_RE.test(s) ? ':id' : s))
  return segs.length > 0 ? `/${segs.join('/')}` : '/'
}

function canonicalizePremiseOpKey(rawHint: string): string {
  const m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(\/[^\s]*)$/i.exec(rawHint.trim())
  if (!m) return rawHint.trim()
  const method = m[1]!.toUpperCase(), rest = m[2]!, hashIdx = rest.indexOf('#')
  if (hashIdx >= 0) return `${method} ${normalizeTemplatePath(rest.slice(0, hashIdx))}#${rest.slice(hashIdx + 1)}`
  return `${method} ${normalizeTemplatePath(rest)}`
}

function inferEffectKindFromText(text: string): RoleDefiningEffectKind | null {
  for (const [effectKind, pathRe] of EFFECT_FIELD_PATTERNS) {
    if (!pathRe.test(text)) continue
    if (effectKind === 'org_delete' && !/\bDELETE\b/i.test(text) && !DELETE_OP_RE.test(text)) continue
    return effectKind
  }
  return null
}

/** Convert policy-model premises into kernel-valid `IntraTenantRolePremise` entries (never emits `scope: 'sibling'`). */
export function buildHostRolePremisesFromPolicy(rolePremises: readonly PolicyRolePremiseInput[]): IntraTenantRolePremise[] {
  const out: IntraTenantRolePremise[] = []
  for (const rp of rolePremises) {
    const requiredRole = norm(rp.requiredRoles[0]) || 'owner'
    const operationKey = canonicalizePremiseOpKey(rp.operationHint)
    const guardPattern = rp.evidenceSummary.toLowerCase().includes(requiredRole)
      ? rp.evidenceSummary : `${rp.evidenceSummary} (requires ${requiredRole})`
    if (rp.kind === 'whitebox_guard_premise') {
      out.push({ kind: 'whitebox_guard', hostVerified: true, operationKey, file: rp.file, line: rp.line, symbol: rp.resource, guardPattern, requiredRole, scope: 'target' })
      continue
    }
    const isReadHint = /^(?:GET|HEAD|OPTIONS)\s+/i.test(operationKey) || operationKey.includes('#gql:query:')
    const effectKind = isReadHint ? null : inferEffectKindFromText(`${rp.operationHint} ${rp.resource}`)
    if (effectKind) {
      out.push({ kind: 'role_defining_mutation', hostVerified: true, operationKey, effectKind, requiredRole, changedField: DEFAULT_EFFECT_FIELD[effectKind] })
    } else if (/^(?:GET|POST|PUT|PATCH|DELETE|ANY)\s+\//i.test(operationKey)) {
      out.push({ kind: 'whitebox_guard', hostVerified: true, operationKey, file: rp.file, line: rp.line, symbol: rp.resource, guardPattern, requiredRole, scope: 'target' })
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
  for (let i = 0; i < 8; i += 1) {
    hex = randomBytes(16).toString('hex')
    if (new Set(hex).size >= 8) break
  }
  const token = `kovo_tc_${hex}`
  const dir = buildPersonaDirectory(personas ?? new Map())
  const ident = dir.get(norm(args.principalId ?? args.persona))
  ledger.push({
    canary: token,
    ownerPersona: ident?.tenant ? ident.handle : '',
    ownerTenant: ident?.tenant ?? '',
    purpose,
  })
  return { token, httpUrl: '', url: '', dnsHost: '', listenerActive: false, dnsListenerActive: false, synthetic: false }
}

function inferHostRole(p: ResolvedPersona): { role: string | null; roleRank: number } {
  const priv = norm(p.privilege)
  if (priv && Object.prototype.hasOwnProperty.call(ROLE_RANK, priv)) return { role: priv, roleRank: ROLE_RANK[priv]! }
  const tokens = new Set([...norm(p.roleLabel).split(TOKEN_BOUNDARY_RE), ...norm(p.handle).split(TOKEN_BOUNDARY_RE)])
  for (const r of ROLE_ORDER) {
    if (tokens.has(r)) return { role: r, roleRank: ROLE_RANK[r]! }
  }
  return { role: null, roleRank: -1 }
}

function buildPersonaDirectory(personas: ReadonlyMap<string, ResolvedPersona>): Map<string, HostPersonaIdentity> {
  const map = new Map<string, HostPersonaIdentity>()
  for (const [key, p] of personas) {
    const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef })
    const rawTenant = norm(p.tenantRef) || norm(cls.tenants[0])
    const tenant = isNamedTenant(rawTenant) ? rawTenant : null
    const { role, roleRank } = inferHostRole(p)
    const canaryMarkers = (p.canaryMarkers ?? []).map(c => c.trim()).filter(c => c.length > 0)
    const entry: HostPersonaIdentity = { handle: p.handle, tenant, role, roleRank, canaryMarkers }
    map.set(norm(key), entry)
    map.set(norm(p.handle), entry)
  }
  return map
}

function parsePathAndQuery(pathAndQuery: string): { path: string; query?: Record<string, string> } {
  const raw = pathAndQuery.startsWith('/') ? pathAndQuery : `/${pathAndQuery}`
  const qIdx = raw.indexOf('?')
  if (qIdx < 0) return { path: raw }
  const path = raw.slice(0, qIdx) || '/'
  const query: Record<string, string> = {}
  for (const [k, v] of new URLSearchParams(raw.slice(qIdx + 1))) query[k] = v
  return Object.keys(query).length > 0 ? { path, query } : { path }
}

function toKernelExchange(ex: RecordedRequestExchange, seq: number, dir: ReadonlyMap<string, HostPersonaIdentity>): TenancyCanaryExchange & IntraTenantRbacExchange {
  const pKey = norm(ex.persona)
  const ident = pKey && pKey !== 'anon' && pKey !== 'anonymous' ? dir.get(pKey) ?? null : null
  const { path, query } = parsePathAndQuery(ex.pathAndQuery)
  const reqBody = ex.requestJson !== undefined ? ex.requestJson : ex.requestBody
  return {
    exchangeId: ex.exchangeId, seq, origin: ex.origin, method: ex.method.toUpperCase(), path,
    ...(query ? { query } : {}), ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
    ...(reqBody !== undefined ? { requestBody: reqBody } : {}), status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { responseBody: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
    actorPersona: ident ? ident.handle : null, actorTenant: ident ? ident.tenant : null, actorRole: ident ? ident.role : null,
  }
}

function decodeEx(ex: TenancyCanaryExchange): { req: DecodedRequest; outcome: string; hasData: boolean; dataPayload: unknown } {
  const req = decodeProtocolRequest({
    origin: ex.origin, method: ex.method, path: ex.path,
    ...(ex.query ? { query: ex.query } : {}), ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
    ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}),
  })
  const res = decodeProtocolResponse(req, {
    status: ex.status, ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
  })
  return { req, outcome: res.outcome, hasData: res.hasSubstantiveData, dataPayload: res.dataPayload }
}

function exchangeTextHas(ex: TenancyCanaryExchange, token: string, scope: 'req' | 'res' | 'any'): boolean {
  if (!token) return false
  if (scope === 'req' || scope === 'any') {
    const reqParts = [ex.path, ...Object.values(ex.query ?? {}), ...Object.values(ex.requestHeaders ?? {}), safeSerialize(ex.requestBody)]
    if (reqParts.some(p => p.includes(token))) return true
  }
  if (scope === 'res' || scope === 'any') {
    if (typeof ex.responseBody === 'string' && ex.responseBody.includes(token)) return true
    if (ex.responseJson !== undefined && safeSerialize(ex.responseJson).includes(token)) return true
  }
  return false
}

function sameConcretePathAndQuery(a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean {
  if (pathOnly(a.path) !== pathOnly(b.path)) return false
  const qa = a.query ?? {}, qb = b.query ?? {}
  const ka = Object.keys(qa).sort(), kb = Object.keys(qb).sort()
  return ka.length === kb.length && ka.every((k, i) => k === kb[i] && qa[k] === qb[k])
}

/** True iff the host transcript includes exchanges from at least two distinct authenticated personas in the run grant. */
export function hasGenuineMultiPersonaExchanges(
  recordedExchanges: readonly RecordedRequestExchange[],
  personas: ReadonlyMap<string, ResolvedPersona>,
): boolean {
  const dir = buildPersonaDirectory(personas)
  const seen = new Set<string>()
  for (const ex of recordedExchanges) {
    const ident = dir.get(norm(ex.persona))
    if (ident) {
      seen.add(ident.handle)
      if (seen.size >= 2) return true
    }
  }
  return false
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

  const hasCrossTenantCanary = (
    hostMintLedger.some(m => m.purpose === 'victim_seed' && TENANCY_CANARY_RE.test(m.canary) && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== probeIdent.tenant)
    || [...dir.values()].some(p => p.tenant && p.tenant !== probeIdent.tenant && p.canaryMarkers.some(c => TENANCY_CANARY_RE.test(c)))
  )
  const hasOtherTenantEx = recordedExchanges.some(ex => {
    const id = dir.get(norm(ex.persona))
    return id !== undefined && id.tenant !== null && id.tenant !== probeIdent.tenant
  })
  if (hasCrossTenantCanary && hasOtherTenantEx) return 'tenancy_canary'

  const hasSameTenantHigherRole = recordedExchanges.some(ex => {
    const id = dir.get(norm(ex.persona))
    return id !== undefined && id.tenant === probeIdent.tenant && id.handle !== probeIdent.handle && id.roleRank > probeIdent.roleRank
  })
  if (hasSameTenantHigherRole) return 'intra_tenant_rbac_bfla'
  return null
}

function buildReceiptRow(params: {
  confirmed: boolean; vulnClass: 'cross_tenant_data_access' | 'bfla'; oracleId: LiveTenancyOracleId
  probe: TenancyCanaryExchange; exchangeIds: readonly string[]; reason: string; observed: string; expected: string
}): ReplayProofReceiptRow {
  return {
    receipt: {
      vulnClass: params.vulnClass, target: { origin: params.probe.origin, method: params.probe.method, pathAndQuery: params.probe.path },
      exchangeIds: [...new Set(params.exchangeIds.filter(Boolean))], oobEventIds: [], browserTraceIds: [], claimedDelta: params.reason,
    },
    verification: {
      confirmed: params.confirmed, vulnClass: params.vulnClass, rule: params.oracleId,
      reason: params.reason, observed: params.observed, expected: params.expected,
    },
  }
}

function findVictimSeedExchange(
  allExchanges: readonly TenancyCanaryExchange[],
  ownerPersona: string,
  ownerTenant: string,
  marker: string,
  probeSeq: number,
  ownerExchangeId?: string,
): TenancyCanaryExchange | undefined {
  const byPersona = (ex: TenancyCanaryExchange) => (ownerPersona ? norm(ex.actorPersona) === norm(ownerPersona) : norm(ex.actorTenant) === norm(ownerTenant))
  const byTenant = (ex: TenancyCanaryExchange) => isNamedTenant(ownerTenant) && norm(ex.actorTenant) === norm(ownerTenant)
  const search = (matchActor: (ex: TenancyCanaryExchange) => boolean): TenancyCanaryExchange | undefined => {
    const okBefore = (ex: TenancyCanaryExchange) => matchActor(ex) && (ex.seq ?? 0) < probeSeq && ex.status >= 200 && ex.status < 300
    return allExchanges.find(ex => okBefore(ex) && exchangeTextHas(ex, marker, 'req'))
      ?? (ownerExchangeId ? allExchanges.find(ex => ex.exchangeId === ownerExchangeId && matchActor(ex) && (ex.seq ?? 0) < probeSeq && exchangeTextHas(ex, marker, 'any')) : undefined)
      ?? allExchanges.find(ex => okBefore(ex) && exchangeTextHas(ex, marker, 'res'))
  }
  return search(byPersona) ?? (ownerPersona ? search(byTenant) : undefined)
}

function buildHostMintLedger(
  allExchanges: readonly TenancyCanaryExchange[],
  dir: ReadonlyMap<string, HostPersonaIdentity>,
  probe: TenancyCanaryExchange,
  explicit: readonly HostCanaryMintRecord[],
  ownerExchangeId?: string,
): HostCanaryMintRecord[] {
  const out: HostCanaryMintRecord[] = []
  const idxByKey = new Map<string, number>()
  const probeSeq = probe.seq ?? Number.MAX_SAFE_INTEGER

  const bindExplicit = (m: HostCanaryMintRecord): HostCanaryMintRecord => {
    let rec = m
    if (!rec.ownerPersona || !isNamedTenant(rec.ownerTenant)) {
      const firstSub = rec.purpose === 'victim_seed'
        ? allExchanges.find(ex => ex.actorPersona !== null && isNamedTenant(ex.actorTenant) && (ex.seq ?? 0) < probeSeq && ex.status >= 200 && ex.status < 300 && exchangeTextHas(ex, rec.canary, 'req'))
          ?? allExchanges.find(ex => ex.actorPersona !== null && isNamedTenant(ex.actorTenant) && (ex.seq ?? 0) < probeSeq && ex.status >= 200 && ex.status < 300 && exchangeTextHas(ex, rec.canary, 'res'))
        : allExchanges.find(ex => ex.actorPersona !== null && isNamedTenant(ex.actorTenant) && exchangeTextHas(ex, rec.canary, 'req'))
      if (firstSub && firstSub.actorPersona && isNamedTenant(firstSub.actorTenant)) {
        rec = {
          ...rec, ownerPersona: firstSub.actorPersona, ownerTenant: norm(firstSub.actorTenant),
          ...(rec.purpose === 'victim_seed' && !rec.mintedInExchangeId ? { mintedInExchangeId: firstSub.exchangeId, mintedSeq: firstSub.seq } : {}),
        }
      }
    }
    if (rec.purpose === 'victim_seed' && !rec.mintedInExchangeId && isNamedTenant(rec.ownerTenant)) {
      const seedEx = findVictimSeedExchange(allExchanges, rec.ownerPersona, rec.ownerTenant, rec.canary, probeSeq, ownerExchangeId)
      if (seedEx) {
        rec = {
          ...rec, ...(seedEx.actorPersona ? { ownerPersona: seedEx.actorPersona } : {}),
          mintedInExchangeId: seedEx.exchangeId, mintedSeq: seedEx.seq,
        }
      }
    }
    return rec
  }

  for (const raw of explicit) {
    if (!TENANCY_CANARY_RE.test(raw.canary)) continue
    const bound = bindExplicit(raw)
    const key = `${bound.purpose}|${bound.canary}|${norm(bound.ownerTenant)}`
    if (!idxByKey.has(key)) { idxByKey.set(key, out.length); out.push(bound) }
  }

  const uniquePersonas = new Map<string, HostPersonaIdentity>()
  for (const ident of dir.values()) uniquePersonas.set(ident.handle, ident)
  for (const ident of uniquePersonas.values()) {
    if (!ident.tenant) continue
    for (const marker of ident.canaryMarkers) {
      if (!TENANCY_CANARY_RE.test(marker)) continue
      const isAttackerTenant = probe.actorTenant !== null && ident.tenant === norm(probe.actorTenant)
      const purpose: HostCanaryMintRecord['purpose'] = isAttackerTenant ? 'attacker_mutation' : 'victim_seed'
      const key = `${purpose}|${marker}|${ident.tenant}`
      const existingIdx = idxByKey.get(key)
      if (existingIdx !== undefined) {
        if (purpose === 'victim_seed' && !out[existingIdx]!.mintedInExchangeId) {
          out[existingIdx] = bindExplicit(out[existingIdx]!)
        }
        continue
      }
      const rec = bindExplicit({ canary: marker, ownerPersona: ident.handle, ownerTenant: ident.tenant, purpose })
      idxByKey.set(key, out.length); out.push(rec)
    }
  }
  return out
}

function evaluateLiveTenancyCanary(
  input: LiveTenancyVerifierInput,
  allExchanges: readonly TenancyCanaryExchange[],
  dir: ReadonlyMap<string, HostPersonaIdentity>,
  probe: TenancyCanaryExchange,
): LiveTenancyVerificationOutcome {
  const probeDec = decodeEx(probe)
  const mode: TenancyCanaryMode = input.mode ?? (probeDec.req.isReadOperation ? 'read' : probe.method === 'DELETE' ? 'delete' : 'write')
  const hostMintLedger = buildHostMintLedger(allExchanges, dir, probe, input.hostMintLedger ?? [], input.ownerExchangeId)
  const victimMints = hostMintLedger.filter(m => m.purpose === 'victim_seed' && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== norm(probe.actorTenant))
  if (victimMints.length === 0) {
    return {
      confirmed: false, oracleId: 'tenancy_canary', rejectedBy: 'missing_victim_seed_canary',
      reason: `no host-minted victim_seed canary exists for a tenant other than probe actor tenant "${probe.actorTenant ?? 'unknown'}"`,
      vulnClass: 'cross_tenant_data_access', operationKey: probeDec.req.operationKey, exchangeIds: [probe.exchangeId],
      evidence: { oracleId: 'tenancy_canary', mode, kernelConfirmed: false, ...(probe.actorTenant ? { attackerTenant: probe.actorTenant } : {}) },
    }
  }

  const explicitOwner = input.ownerExchangeId ? allExchanges.find(ex => ex.exchangeId === input.ownerExchangeId) : undefined
  const findAnchorForMint = (mint: HostCanaryMintRecord): TenancyCanaryExchange | undefined => {
    if (explicitOwner && norm(explicitOwner.actorPersona) === norm(mint.ownerPersona) && exchangeTextHas(explicitOwner, mint.canary, 'any')) {
      return explicitOwner
    }
    if (mode === 'read') {
      return allExchanges.find(ex => ex.exchangeId === mint.mintedInExchangeId)
        ?? allExchanges.find(ex => norm(ex.actorPersona) === norm(mint.ownerPersona) && (ex.seq ?? 0) < (probe.seq ?? 0) && exchangeTextHas(ex, mint.canary, 'any'))
    }
    // Write/delete: prefer a victim before-readback (GET/read with canary in data) that has a matching after-readback.
    const victimReadsBefore = allExchanges.filter(ex => norm(ex.actorPersona) === norm(mint.ownerPersona) && (ex.seq ?? 0) < (probe.seq ?? 0) && decodeEx(ex).req.isReadOperation && exchangeTextHas(ex, mint.canary, 'res'))
    for (const before of [...victimReadsBefore].reverse()) {
      if (allExchanges.some(a => norm(a.actorPersona) === norm(before.actorPersona) && (a.seq ?? 0) > (probe.seq ?? 0) && sameConcretePathAndQuery(before, a))) {
        return before
      }
    }
    return victimReadsBefore[victimReadsBefore.length - 1]
      ?? allExchanges.find(ex => ex.exchangeId === mint.mintedInExchangeId)
  }

  const findAfterForAnchor = (anc: TenancyCanaryExchange): TenancyCanaryExchange | undefined =>
    allExchanges.find(ex => (ex.seq ?? 0) > (probe.seq ?? 0) && norm(ex.actorPersona) === norm(anc.actorPersona) && sameConcretePathAndQuery(anc, ex))

  let selectedMint = (explicitOwner ? victimMints.find(m => exchangeTextHas(explicitOwner, m.canary, 'any')) : undefined)
    ?? victimMints.find(m => mode === 'read' && exchangeTextHas(probe, m.canary, 'res') && findAnchorForMint(m) !== undefined)
    ?? victimMints.find(m => {
      const anc = findAnchorForMint(m)
      if (!anc) return false
      return mode === 'read' ? true : findAfterForAnchor(anc) !== undefined
    })
    ?? victimMints.find(m => findAnchorForMint(m) !== undefined)
    ?? victimMints[0]
  const anchor = selectedMint ? findAnchorForMint(selectedMint) : explicitOwner
  const afterRead = mode !== 'read' && anchor ? findAfterForAnchor(anchor) : undefined
  const mutationMint = mode === 'write'
    ? hostMintLedger.find(m => m.purpose === 'attacker_mutation' && norm(m.ownerTenant) === norm(probe.actorTenant) && exchangeTextHas(probe, m.canary, 'req'))
      ?? hostMintLedger.find(m => m.purpose === 'attacker_mutation' && norm(m.ownerTenant) === norm(probe.actorTenant))
    : undefined

  // Re-bind mintedInExchangeId to the earliest victim exchange containing the canary if it was unset on the ledger record.
  const effectiveLedger = selectedMint && !selectedMint.mintedInExchangeId && anchor
    ? hostMintLedger.map(m => (m === selectedMint ? { ...m, mintedInExchangeId: anchor.exchangeId, mintedSeq: anchor.seq } : m))
    : hostMintLedger
  if (selectedMint && !selectedMint.mintedInExchangeId && anchor) {
    selectedMint = { ...selectedMint, mintedInExchangeId: anchor.exchangeId, mintedSeq: anchor.seq }
  }

  const anonExchanges = allExchanges.filter(ex => ex.actorPersona === null)
  const explicitControl = input.controlExchangeId ? allExchanges.find(ex => ex.exchangeId === input.controlExchangeId) : undefined
  const controlExchanges = [
    ...(explicitControl ? [explicitControl] : []),
    ...allExchanges.filter(ex => ex.exchangeId !== probe.exchangeId && ex.exchangeId !== anchor?.exchangeId
      && (ex.actorPersona === null || (ex.actorTenant !== null && ex.actorTenant !== probe.actorTenant && ex.actorTenant !== anchor?.actorTenant))),
  ]

  const kernelInput: TenancyCanaryInput = {
    mode, victimCanary: selectedMint?.canary ?? '', ...(mutationMint ? { mutationCanary: mutationMint.canary } : {}),
    hostMintLedger: effectiveLedger, ...(mode === 'read' && anchor ? { victimSetupExchange: anchor } : {}),
    ...(mode !== 'read' && anchor ? { beforeReadExchange: anchor } : {}), probeExchange: probe,
    ...(afterRead ? { afterReadExchange: afterRead } : {}), controlExchanges, anonExchanges, transcript: allExchanges,
  }
  const verdict = createKernel().evaluateTenancyCanary(kernelInput)
  const citedIds = [verdict.evidence.controlExchangeId ?? '', anchor?.exchangeId ?? '', probe.exchangeId, afterRead?.exchangeId ?? ''].filter(Boolean)
  const receiptRow = verdict.confirmed ? buildReceiptRow({
    confirmed: verdict.confirmed, vulnClass: 'cross_tenant_data_access', oracleId: 'tenancy_canary', probe, exchangeIds: citedIds, reason: verdict.reason,
    observed: `${verdict.evidence.attackerTenant ?? 'attacker'} performed cross-tenant ${mode} on ${verdict.operationKey ?? probe.path} exposing/mutating ${verdict.evidence.victimTenant ?? 'victim'} host-minted canary`,
    expected: `Cross-tenant ${mode} on ${verdict.operationKey ?? probe.path} denied (403/404) like anonymous control ${verdict.evidence.controlExchangeId ?? 'control'}`,
  }) : undefined

  return {
    confirmed: verdict.confirmed, oracleId: 'tenancy_canary', rejectedBy: verdict.rejectedBy, reason: verdict.reason,
    vulnClass: 'cross_tenant_data_access', operationKey: verdict.operationKey, exchangeIds: citedIds, ...(receiptRow ? { receiptRow } : {}),
    evidence: {
      oracleId: 'tenancy_canary', mode: verdict.mode, kernelConfirmed: verdict.confirmed,
      ...(verdict.evidence.victimTenant ? { victimTenant: verdict.evidence.victimTenant } : {}),
      ...(verdict.evidence.attackerTenant ? { attackerTenant: verdict.evidence.attackerTenant } : {}),
      ...(verdict.evidence.controlExchangeId ? { controlExchangeId: verdict.evidence.controlExchangeId } : {}),
    },
  }
}

function findMarkerField(afterNode: unknown, beforeNode: unknown, marker: string, preferredRe?: RegExp, depth = 0): string | null {
  if (depth > 8 || !afterNode || typeof afterNode !== 'object') return null
  if (Array.isArray(afterNode)) {
    for (const item of afterNode) {
      const hit = findMarkerField(item, beforeNode, marker, preferredRe, depth + 1)
      if (hit) return hit
    }
    return null
  }
  const beforeRec = beforeNode && typeof beforeNode === 'object' && !Array.isArray(beforeNode) ? beforeNode as Record<string, unknown> : null
  const entries = Object.entries(afterNode as Record<string, unknown>)
  // First pass: keys matching preferredRe whose subtree newly carries marker.
  if (preferredRe) {
    for (const [k, v] of entries) {
      if (preferredRe.test(k) && safeSerialize(v).includes(marker) && !safeSerialize(beforeRec?.[k]).includes(marker)) return k
    }
  }
  // Second pass: any top-level key before descending.
  for (const [k, v] of entries) {
    if (safeSerialize(v).includes(marker) && !safeSerialize(beforeRec?.[k]).includes(marker)) {
      if (typeof v === 'string' || typeof v === 'number') return k
      const nested = findMarkerField(v, beforeRec?.[k], marker, preferredRe, depth + 1)
      return nested ?? k
    }
  }
  return null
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
  if (probeReq.transport === 'trpc') {
    if (probeReq.isBatch && (probeReq.subOperations?.length ?? 0) !== 1) return false
    const probeProc = (probeReq.isBatch ? probeReq.subOperations![0]! : probeReq.opId).replace(/^trpc:/, '')
    const m = /^(?:(GET|POST|ANY)\s+)?(?:\/[^?\s]*\/trpc\/|trpc:)([^\s?#]+)$/i.exec(raw)
    if (!m) return false
    const pMethod = m[1]?.toUpperCase(), pProc = m[2]!.trim()
    if (pMethod && pMethod !== 'ANY' && pMethod !== probeReq.key.method) return false
    return trpcProcMatches(pProc, probeProc, p.kind === 'whitebox_guard' ? p.symbol : undefined)
  }
  const m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(\/[^\s#?]*)$/i.exec(raw)
  if (!m) return false
  const pMethod = m[1]!.toUpperCase()
  if (pMethod !== 'ANY' && pMethod !== probeReq.key.method) return false
  const pSegs = normalizeTemplatePath(m[2]!).split('/').filter(Boolean)
  const qSegs = probeReq.key.pathTemplate.split('/').filter(Boolean)
  return pSegs.length === qSegs.length && pSegs.every((s, i) => s === ':id' || s === qSegs[i])
}

function matchHostRolePremise(
  premises: readonly IntraTenantRolePremise[] | undefined,
  probeReq: DecodedRequest,
  probeRank: number,
): IntraTenantRolePremise | null {
  const hits = (premises ?? []).filter(p => p.hostVerified === true && premiseMatchesProbe(p, probeReq))
  if (hits.length === 0) return null
  const best = hits.find(p => (ROLE_RANK[norm(p.requiredRole)] ?? -1) > probeRank) ?? hits[0]!
  return best.operationKey === probeReq.operationKey ? best : { ...best, operationKey: probeReq.operationKey, ...(best.kind === 'whitebox_guard' && best.routeTemplate !== undefined ? { routeTemplate: probeReq.key.pathTemplate } : {}) }
}

function inferHostRoleDefiningPremise(params: {
  probe: IntraTenantRbacExchange
  probeReq: DecodedRequest
  requiredRole: string
  readbackField: string | null
}): IntraTenantRolePremise | null {
  if (params.probeReq.isReadOperation) return null
  const bodyText = safeSerialize(params.probe.requestBody)
  const surface = `${params.probe.method} ${params.probe.path} ${params.probeReq.opId} ${params.readbackField ?? ''} ${bodyText}`
  for (const [effectKind, pathRe, fieldRe] of EFFECT_FIELD_PATTERNS) {
    if (!pathRe.test(surface)) continue
    if (effectKind === 'org_delete' && params.probe.method !== 'DELETE' && !DELETE_OP_RE.test(`${params.probe.path} ${params.probeReq.opId} ${bodyText}`)) continue
    const candidateField = params.readbackField && fieldRe.test(params.readbackField)
      ? params.readbackField
      : DEFAULT_EFFECT_FIELD[effectKind]
    if (!fieldRe.test(candidateField)) continue
    return {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: params.probeReq.operationKey,
      effectKind, requiredRole: params.requiredRole, changedField: candidateField,
    }
  }
  return null
}

function evaluateLiveIntraTenantRbac(
  input: LiveTenancyVerifierInput,
  allExchanges: readonly IntraTenantRbacExchange[],
  dir: ReadonlyMap<string, HostPersonaIdentity>,
  probe: IntraTenantRbacExchange,
): LiveTenancyVerificationOutcome {
  const probeDec = decodeEx(probe)
  const tenant = norm(probe.actorTenant)
  const probeRank = ROLE_RANK[norm(probe.actorRole)] ?? -1

  // Collect host-minted markers (never LLM-invented strings) for mutating readback attribution.
  const hostMarkers = new Set<string>()
  for (const m of input.hostMintLedger ?? []) if (HOST_MARKER_RE.test(m.canary)) hostMarkers.add(m.canary)
  for (const ident of dir.values()) for (const c of ident.canaryMarkers) if (HOST_MARKER_RE.test(c)) hostMarkers.add(c)
  const readbackMarker = !probeDec.req.isReadOperation
    ? [...hostMarkers].find(m => exchangeTextHas(probe, m, 'req'))
    : undefined

  // Select honest privileged control (same tenant, higher role rank, same concrete target, ok, before probe).
  const isPrivilegedMatch = (ex: IntraTenantRbacExchange): boolean => {
    if (ex.exchangeId === probe.exchangeId || (ex.seq ?? 0) >= (probe.seq ?? 0)) return false
    if (norm(ex.actorTenant) !== tenant || norm(ex.actorPersona) === norm(probe.actorPersona)) return false
    if ((ROLE_RANK[norm(ex.actorRole)] ?? -1) <= probeRank) return false
    if (readbackMarker && exchangeTextHas(ex, readbackMarker, 'req')) return false
    const dec = decodeEx(ex)
    return dec.req.operationKey === probeDec.req.operationKey && sameConcretePathAndQuery(ex, probe) && dec.outcome === 'ok'
  }
  const explicitPriv = input.ownerExchangeId ? allExchanges.find(ex => ex.exchangeId === input.ownerExchangeId && isPrivilegedMatch(ex)) : undefined
  const privCandidates = allExchanges.filter(isPrivilegedMatch)
  const privilegedControl = explicitPriv ?? privCandidates[privCandidates.length - 1]

  // Select before/after readbacks for mutating probes (priv.seq < before.seq < probe.seq < after.seq).
  let beforeRead: IntraTenantRbacExchange | undefined
  let afterRead: IntraTenantRbacExchange | undefined
  if (!probeDec.req.isReadOperation) {
    const readsBefore = allExchanges.filter(ex => norm(ex.actorTenant) === tenant && (ex.seq ?? 0) < (probe.seq ?? 0)
      && (privilegedControl === undefined || (ex.seq ?? 0) > (privilegedControl.seq ?? 0))
      && decodeEx(ex).req.isReadOperation && decodeEx(ex).outcome === 'ok')
    const readsAfter = allExchanges.filter(ex => norm(ex.actorTenant) === tenant && (ex.seq ?? 0) > (probe.seq ?? 0)
      && decodeEx(ex).req.isReadOperation)
    for (const b of [...readsBefore].reverse()) {
      const matchingAfter = readsAfter.find(a => sameConcretePathAndQuery(b, a) && (!readbackMarker || exchangeTextHas(a, readbackMarker, 'res')))
        ?? readsAfter.find(a => sameConcretePathAndQuery(b, a))
      if (matchingAfter) { beforeRead = b; afterRead = matchingAfter; break }
    }
  }

  const rawExplicitPremise = matchHostRolePremise(input.hostRolePremises, probeDec.req, probeRank)
  const preferredFieldRe = rawExplicitPremise?.kind === 'role_defining_mutation'
    ? EFFECT_FIELD_PATTERNS.find(([k]) => k === rawExplicitPremise.effectKind)?.[2]
    : EFFECT_FIELD_PATTERNS.find(([, pathRe]) => pathRe.test(`${probe.method} ${probe.path} ${probeDec.req.opId}`))?.[2]
  const readbackField = readbackMarker && afterRead
    ? findMarkerField(decodeEx(afterRead).dataPayload ?? afterRead.responseJson, beforeRead ? (decodeEx(beforeRead).dataPayload ?? beforeRead.responseJson) : undefined, readbackMarker, preferredFieldRe)
    : null
  const explicitPremise = rawExplicitPremise?.kind === 'role_defining_mutation' && readbackField && preferredFieldRe?.test(readbackField)
    ? { ...rawExplicitPremise, changedField: readbackField }
    : rawExplicitPremise

  const sameTenantHigherRole = [...dir.values()]
    .filter(p => p.tenant === tenant && p.role !== null && p.roleRank > probeRank)
    .sort((a, b) => b.roleRank - a.roleRank)[0]?.role
  const inferredRequiredRole = privilegedControl?.actorRole ?? sameTenantHigherRole
  const premise: IntraTenantRolePremise | null = explicitPremise
    ?? (inferredRequiredRole
      ? inferHostRoleDefiningPremise({ probe, probeReq: probeDec.req, requiredRole: inferredRequiredRole, readbackField })
      : null)

  const anonExchanges = allExchanges.filter(ex => ex.actorPersona === null)
  const explicitControl = input.controlExchangeId ? allExchanges.find(ex => ex.exchangeId === input.controlExchangeId) : undefined
  const controlExchanges = [
    ...(explicitControl ? [explicitControl] : []),
    ...allExchanges.filter(ex => ex.exchangeId !== probe.exchangeId && (ex.actorPersona === null || norm(ex.actorTenant) !== tenant)),
  ]
  const targetTenant = privilegedControl?.actorTenant ?? (premise ? tenant || undefined : undefined)

  const kernelInput: IntraTenantRbacInput = {
    probeExchange: probe, premise, ...(privilegedControl ? { privilegedControlExchange: privilegedControl } : {}),
    ...(beforeRead ? { beforeReadExchange: beforeRead } : {}), ...(afterRead ? { afterReadExchange: afterRead } : {}),
    controlExchanges, anonExchanges, transcript: allExchanges, ...(targetTenant ? { targetTenant } : {}),
    ...(readbackMarker ? { readbackMarker } : {}), ...(readbackField ? { readbackField } : {}),
  }
  const verdict = createKernel().evaluateIntraTenantRbac(kernelInput)
  const citedIds = [verdict.evidence.anonControlId ?? '', privilegedControl?.exchangeId ?? '', beforeRead?.exchangeId ?? '', probe.exchangeId, afterRead?.exchangeId ?? ''].filter(Boolean)
  const receiptRow = verdict.confirmed ? buildReceiptRow({
    confirmed: verdict.confirmed, vulnClass: 'bfla', oracleId: 'intra_tenant_rbac_bfla', probe, exchangeIds: citedIds, reason: verdict.reason,
    observed: `${verdict.evidence.actorRole ?? 'member'} executed ${verdict.evidence.requiredRole ?? 'owner'}-restricted ${verdict.operationKey ?? probe.path} in tenant ${verdict.evidence.tenant ?? tenant}`,
    expected: `${verdict.operationKey ?? probe.path} requires role ${verdict.evidence.requiredRole ?? 'owner'} and must reject ${verdict.evidence.actorRole ?? 'member'} (403)`,
  }) : undefined

  return {
    confirmed: verdict.confirmed, oracleId: 'intra_tenant_rbac_bfla', rejectedBy: verdict.rejectedBy, reason: verdict.reason,
    vulnClass: 'bfla', operationKey: verdict.operationKey, exchangeIds: citedIds, ...(receiptRow ? { receiptRow } : {}),
    evidence: {
      oracleId: 'intra_tenant_rbac_bfla', kernelConfirmed: verdict.confirmed,
      ...(verdict.evidence.tenant ? { tenant: verdict.evidence.tenant } : {}),
      ...(verdict.evidence.actorRole ? { actorRole: verdict.evidence.actorRole } : {}),
      ...(verdict.evidence.requiredRole ? { requiredRole: verdict.evidence.requiredRole } : {}),
      ...(verdict.evidence.premiseKind ? { premiseKind: verdict.evidence.premiseKind } : {}),
      ...(verdict.evidence.anonControlId ? { controlExchangeId: verdict.evidence.anonControlId } : {}),
    },
  }
}

/** Evaluate a live host-brokered exchange transcript against `evaluateTenancyCanary` or `evaluateIntraTenantRbac`. */
export function evaluateLiveTenancyOrRbac(input: LiveTenancyVerifierInput): LiveTenancyVerificationOutcome {
  const dir = buildPersonaDirectory(input.personas)
  const allExchanges = input.recordedExchanges.map((ex, idx) => toKernelExchange(ex, idx + 1, dir))
  const probe = input.terminalExchangeId ? allExchanges.find(ex => ex.exchangeId === input.terminalExchangeId) : allExchanges[allExchanges.length - 1]
  if (!probe) {
    return {
      confirmed: false, oracleId: input.oracle, rejectedBy: 'missing_probe_exchange',
      reason: 'terminal probe exchange is absent from the host broker transcript',
      vulnClass: input.oracle === 'tenancy_canary' ? 'cross_tenant_data_access' : 'bfla',
      operationKey: null, exchangeIds: [], evidence: { oracleId: input.oracle, kernelConfirmed: false },
    }
  }
  return input.oracle === 'tenancy_canary'
    ? evaluateLiveTenancyCanary(input, allExchanges, dir, probe)
    : evaluateLiveIntraTenantRbac(input, allExchanges, dir, probe)
}

/** Extract host-minted high-entropy tenancy/RBAC canary records from grant personas. */
export function seedHostMintLedgerFromGrant(personas?: ReadonlyMap<string, ResolvedPersona>): HostCanaryMintRecord[] {
  const out: HostCanaryMintRecord[] = [], seen = new Set<string>()
  if (!personas) return out
  for (const ident of buildPersonaDirectory(personas).values()) {
    if (!ident.tenant) continue
    for (const canary of ident.canaryMarkers) {
      if (!TENANCY_CANARY_RE.test(canary) && !HOST_MARKER_RE.test(canary)) continue
      const key = `${canary}|${ident.tenant}`
      if (seen.has(key)) continue
      seen.add(key); out.push({ canary, ownerPersona: ident.handle, ownerTenant: ident.tenant, purpose: 'victim_seed' })
    }
  }
  return out
}

const SPEC_HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const SPEC_FORBIDDEN_HDR_RE = /^(?:authorization|proxy-authorization|cookie)$/i

/** Build a schema-valid minimal `http_chain` ReplaySpec for a kernel-confirmed direct tenancy/RBAC finding. */
export function buildMinimalTenancyReplaySpec(params: {
  readonly origin: string; readonly method: string; readonly pathAndQuery: string; readonly persona?: string | null
  readonly headers?: Readonly<Record<string, string>>; readonly body?: unknown
  readonly oracle: LiveTenancyOracleId; readonly reason: string
}): z.output<typeof httpChainReplaySpecSchema> {
  const method = (SPEC_HTTP_METHODS.has(params.method.trim().toUpperCase()) ? params.method.trim().toUpperCase() : 'GET') as HttpMethod
  const rawPq = params.pathAndQuery.startsWith('/') && !params.pathAndQuery.startsWith('//') ? params.pathAndQuery : `/${params.pathAndQuery.replace(/^\/+/, '')}`
  const pathAndQuery = rawPq.slice(0, 4096) || '/', headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(params.headers ?? {})) {
    const key = k.trim().slice(0, 64)
    if (key && !SPEC_FORBIDDEN_HDR_RE.test(key)) headers[key] = String(v).slice(0, 1024)
  }
  const rawPersona = params.persona?.trim() ?? ''
  const parsedPersona = rawPersona && !/^(?:anon|anonymous)$/i.test(rawPersona) ? personaHandle.safeParse(rawPersona) : null
  const persona = parsedPersona?.success ? parsedPersona.data : undefined
  const bodyFields = params.body === undefined || params.body === null ? {}
    : typeof params.body === 'string' ? { textBody: params.body.slice(0, 32_768) } : { jsonBody: params.body }
  const cleanPath = (pathAndQuery.split('?')[0] ?? '/').slice(0, 140), isTenancy = params.oracle === 'tenancy_canary'
  const baseReq = { origin: params.origin, method, pathAndQuery, ...(Object.keys(headers).length > 0 ? { headers } : {}), ...bodyFields, followRedirects: false }
  const spec = {
    version: 1 as const, kind: 'http_chain' as const, origin: params.origin,
    title: `${isTenancy ? 'Cross-tenant isolation bypass' : 'Intra-tenant RBAC/BFLA bypass'} on ${method} ${cleanPath}`.slice(0, 200),
    category: 'broken-access-control', cwe: isTenancy ? 'CWE-639' : 'CWE-862', severity: 'high' as const,
    severityRationale: `Confirmed by confirmation-kernel oracle ${params.oracle}: ${params.reason}`.slice(0, 800),
    impact: (isTenancy
      ? `Cross-tenant isolation boundary violated on ${method} ${cleanPath}; a foreign tenant accessed or modified victim-tenant data proven via host-minted canary.`
      : `Intra-tenant authorization boundary violated on ${method} ${cleanPath}; a lower-privilege tenant member executed a role-restricted operation.`).slice(0, 1200),
    remediation: (isTenancy
      ? 'Scope every lookup and foreign-key binding to the authenticated caller tenant/organization derived from the verified server session.'
      : 'Enforce explicit server-side role checks and strict allowlisted input schemas on privileged tenant operations.').slice(0, 1500),
    recheckInstructions: `Re-run the differential ${params.oracle} verification on ${method} ${cleanPath} and confirm unauthorized personas receive denial.`.slice(0, 1000),
    expectControlDenied: true, spaCatchallControl: false,
    steps: [
      { id: 'control', role: 'control' as const, description: `Denied control on ${method} ${cleanPath}`.slice(0, 400), expectedStatus: [401, 403, 404], request: baseReq },
      { id: 'hop_1', role: 'probe' as const, description: `Authenticated ${params.oracle} probe on ${method} ${cleanPath}`.slice(0, 400), expectedStatus: 200, request: { ...baseReq, ...(persona ? { persona } : {}) } },
    ],
  }
  const parsed = httpChainReplaySpecSchema.safeParse(spec)
  if (!parsed.success) throw new Error(`buildMinimalTenancyReplaySpec failed validation (${parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 320)})`)
  return parsed.data
}
