/**
 * V10 Phase 2 Live Tenancy-Canary & Intra-Tenant RBAC Verification Adapter (layer `verify`).
 *
 * Authorized `verify -> kernel` bridge invoked by `src/server/engine/live-adapters.ts` (`createV9KernelVerifier`).
 * Constructs strict, host-derived `TenancyCanaryInput` / `IntraTenantRbacInput` exclusively from real
 * host-brokered `RecordedRequestExchange` records, `Grant` persona metadata, and host-minted canaries —
 * NEVER trusting LLM-supplied statuses, tenants, roles, or canary tokens — and evaluates them synchronously
 * and fail-closed through `createKernel().evaluateTenancyCanary` / `createKernel().evaluateIntraTenantRbac`.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import {
  createKernel, type HostCanaryMintRecord, type IntraTenantRbacExchange, type IntraTenantRbacInput, type IntraTenantRolePremise,
  type IntraTenantRbacVerdict, type TenancyCanaryExchange, type TenancyCanaryInput,
  type TenancyCanaryMode, type TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { decodeProtocolRequest, decodeProtocolResponse, decodeRequestArgsMeta, extractSelectorValues, type DecodedRequest, type ProtocolRequestInput } from '../../protocol/operation-ir.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { NON_TENANT_HEADERS } from '../compiler/trace-witness-modes.ts'
import { isOkMutationCarrier } from './host-mint-carrier.ts'
import { isKernelEligibleVictimMint, selectKernelEligibleMint } from './canary-mint-selector.ts'
import { isConcreteIdValue, premiseMatchesProbe } from './role-premise-coverage.ts'
import { DEFAULT_EFFECT_FIELD, DELETE_OP_RE, EFFECT_FIELD_PATTERNS, TOKEN_BOUNDARY_RE } from './role-premise-projection.ts'
import {
  privControlMarkerConflictReason, PRIV_CONTROL_MARKER_CONFLICT, selectParityPrivilegedControls,
} from './rbac-priv-control-parity.ts'
import { afterReadFor, fallbackTenancyMode, isSemanticReadProbe, pickTenancyReadbackPair } from './live-tenancy-write-readback.ts'
import { isTenancyReadbackCandidate } from './live-tenancy-opaque-readback.ts'
import { structuredResponseField } from './xml-response-projection.ts'
import {
  attributeOwnerlessMutationMint, buildMinimalTenancyReplaySpec, extractBaselineObjectIds, findAttackerBaselineExchange, findCapabilityUnlockPair,
  findMarkerField, isBenignFieldOnlyPatchExchange, isBindableCreateResponse, isCleanEmptyQueryGet, isValidBaselineId,
  mintHostTenancyCanary, mintLedgerCustodyCanary,
  parsePathAndQuery, registerBaselineIdsFromExchange, responseHasRoleField,
  sameConcretePathAndQuery, TENANCY_MUT_CANARY_RE as TENANCY_CANARY_RE, walkJsonBfs, type BaselineOwnScopeOf,
} from './live-tenancy-baseline-helpers.ts'
import { hasSecondaryFkWriteSignal, resolveSecondaryFkWritePlan } from './live-tenancy-secondary-fk-plan.ts'
import {
  DYNAMIC_PREMISE_EVALUATED_COUNTER, mergeDynamicWitnessExchanges, personaCredentialFingerprint,
  resolveLiveDynamicRolePremise, type DynamicPremiseEvalHook, type LiveDynamicDenialWitness,
} from './live-dynamic-role-premises.ts'

export {
  buildMinimalTenancyReplaySpec, DYNAMIC_PREMISE_EVALUATED_COUNTER, registerBaselineIdsFromExchange,
  type DynamicPremiseEvalHook, type HostCanaryMintRecord, type IntraTenantRolePremise, type LiveDynamicDenialWitness,
}
export { buildHostRolePremisesFromPolicy, DEFAULT_EFFECT_FIELD, type PolicyRolePremiseInput } from './role-premise-projection.ts'
export type LiveTenancyOracleId = 'tenancy_canary' | 'intra_tenant_rbac_bfla'; export type LiveTenancyVerifyMode = TenancyCanaryMode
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
  /** Plain-data same-tenant denial witnesses (`LiveRoleDenialLedger`) for Tier-1/Tier-2 dynamic RBAC premises. */
  readonly liveDenialWitnesses?: readonly LiveDynamicDenialWitness[]
  readonly onDynamicPremiseEvaluated?: DynamicPremiseEvalHook
  readonly onRbacKernel?: (i: IntraTenantRbacInput, v: IntraTenantRbacVerdict) => void // diagnostic KIS tap; never alters a verdict
  readonly onTenancyCanaryEvaluated?: (i: TenancyCanaryInput, v: TenancyCanaryVerdict) => void // KIS tap: confirmed AND rejected
  /** R3 sink: a secondary-FK body / readback walk hit `SECONDARY_FK_SCAN_BUDGETS` (structured counter, never silent). */
  readonly onSecondaryFkScanTruncated?: (counter: string) => void
  /** R3 sink: an RSC page Flight props projection hit `RSC_FLIGHT_PROJECTION_BUDGETS` (fails closed, never silent). */
  readonly onRscFlightTruncated?: (counter: string) => void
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
  readonly credentialFingerprint: string
}
const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0, readonly: 0, viewer: 0, member: 1, user: 1, editor: 2, manager: 2, billing: 2, admin: 3, owner: 4, superadmin: 5,
})
const ROLE_ORDER: readonly string[] = ['superadmin', 'owner', 'admin', 'billing', 'manager', 'editor', 'member', 'user', 'viewer', 'readonly', 'guest']
const PUBLIC_TENANTS: ReadonlySet<string> = new Set(['', 'anon', 'anonymous', 'public', 'unresolved', 'unknown', 'none', 'null'])
const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/
const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isNamedTenant = (t: string | null | undefined): t is string => { const v = norm(t); return v.length > 0 && !PUBLIC_TENANTS.has(v) }
const pathOnly = (raw: string): string => ((raw.split('?')[0] ?? '/').replace(/\/+$/, '') || '/')
/** `{ outKey: src[srcKey] }` for every truthy string source value (verdict evidence projection). */
const pickTruthy = (src: object, keys: Readonly<Record<string, string>>): Record<string, string> => Object.fromEntries(Object.entries(keys)
  .flatMap(([k, from]) => { const v = (src as Record<string, unknown>)[from]; return typeof v === 'string' && v ? [[k, v]] : [] }))
const safeSerialize = (v: unknown): string => { try { return typeof v === 'string' ? v : JSON.stringify(v) ?? '' } catch { return '' } }
/** Mint a 128-bit `kovo_tc_<32hex>` tenancy canary for `victim_seed`/`attacker_mutation` purposes; returns null for OOB SSRF mints. */
export function mintTenancyCanaryIntoLedger(
  args: { readonly purpose?: string; readonly label?: string; readonly principalId?: string; readonly persona?: string },
  personas: ReadonlyMap<string, ResolvedPersona> | undefined,
  ledger: HostCanaryMintRecord[],
): { token: string; httpUrl: string; url: string; dnsHost: string; listenerActive: boolean; dnsListenerActive: boolean; synthetic: boolean } | null {
  const purpose = norm(args.purpose)
  if (purpose !== 'victim_seed' && purpose !== 'attacker_mutation') return null
  const ident = buildPersonaDirectory(personas ?? new Map()).get(norm(args.principalId ?? args.persona))
  const owner = ident?.tenant ? ident.handle.trim() : '' // sealed to the resolved owner; ownerless => ledger custody only
  const token = owner ? mintHostTenancyCanary(owner, purpose) : mintLedgerCustodyCanary(purpose)
  ledger.push({ canary: token, ownerPersona: owner, ownerTenant: owner ? ident?.tenant ?? '' : '', purpose })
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
    const cls = classifyPersonaMetadata({
      handle: p.handle,
      roleLabel: p.roleLabel,
      privilege: p.privilege ?? null,
      tenantRef: p.tenantRef ?? null,
    })
    const rawTenant = norm(p.tenantRef) || norm(cls.tenants[0])
    const tenant = isNamedTenant(rawTenant) ? rawTenant : null
    const { role, roleRank } = inferHostRole(p)
    const canaryMarkers = (p.canaryMarkers ?? []).map(c => c.trim()).filter(c => c.length > 0)
    const entry: HostPersonaIdentity = {
      handle: p.handle, tenant, role, roleRank, canaryMarkers, email: norm(p.loginConfig?.email),
      credentialFingerprint: personaCredentialFingerprint(p),
    }
    map.set(norm(key), entry).set(norm(p.handle), entry)
  }
  return map
}
type OwnScopeOf = BaselineOwnScopeOf
type ScopeExchange = { readonly persona: string | null; readonly requestHeaders?: Readonly<Record<string, string>> | null }
/**
 * Attested caller-own scope per reading persona, in parity with the witness baseline pool's `ownScopeValues`: the persona's
 * vault tenant ref plus each tenant's own value of a tenant-discriminating request header (>= 2 tenants with distinct
 * values; `NON_TENANT_HEADERS` never; same rule as `discoverTenantHeaders`). The verifier has no persona ledger, so no
 * ledger-owned container ids. Feeds `isCleanEmptyQueryGet(ex, ownScope)` so planner pool and verifier harvest agree.
 */
function buildOwnScopes(personas: ReadonlyMap<string, ResolvedPersona>, dir: ReadonlyMap<string, HostPersonaIdentity>,
  exchanges: readonly ScopeExchange[]): OwnScopeOf {
  const perHdr = new Map<string, Map<string, Set<string>>>(), byTenant = new Map<string, Set<string>>()
  for (const ex of exchanges) {
    const t = dir.get(norm(ex.persona))?.tenant
    if (!t) continue
    for (const [k, raw] of Object.entries(ex.requestHeaders ?? {})) {
      const lc = norm(k), v = raw.trim()
      if (!v || NON_TENANT_HEADERS.has(lc)) continue
      const tm = perHdr.get(lc) ?? perHdr.set(lc, new Map()).get(lc)!
      ;(tm.get(t) ?? tm.set(t, new Set()).get(t)!).add(v)
    }
  }
  for (const tm of perHdr.values()) {
    const uniq = [...tm.values()].filter(vs => vs.size === 1).map(vs => [...vs][0]!)
    if (tm.size < 2 || new Set(uniq).size < 2) continue
    for (const [t, vs] of tm) {
      const own = vs.size === 1 ? [...vs] : [...vs].filter(v => !uniq.includes(v))
      if (own.length === 1) (byTenant.get(t) ?? byTenant.set(t, new Set()).get(t)!).add(own[0]!)
    }
  }
  const refs = new Map<string, string>()
  for (const [k, p] of personas) refs.set(norm(k), p.tenantRef?.trim() ?? '').set(norm(p.handle), p.tenantRef?.trim() ?? '')
  return persona => {
    const t = dir.get(norm(persona))?.tenant, ref = refs.get(norm(persona))
    if (!t) return undefined
    return new Set([...(ref ? [ref] : []), ...(byTenant.get(t) ?? [])])
  }
}
const scopeExchangesOf = (all: readonly TenancyCanaryExchange[]): ScopeExchange[] =>
  all.map(ex => ({ persona: ex.actorPersona, ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}) }))
/** `buildOwnScopes` over recorded exchanges: the verifier's pre-check and the live exchange-time baseline harvest. */
export const ownScopeOfRecorded = (personas: ReadonlyMap<string, ResolvedPersona>,
  recorded: readonly Pick<RecordedRequestExchange, 'persona' | 'requestHeaders'>[]): OwnScopeOf =>
  buildOwnScopes(personas, buildPersonaDirectory(personas),
    recorded.map(ex => ({ persona: ex.persona ?? null, requestHeaders: ex.requestHeaders ?? null })))
function toKernelExchange(
  ex: RecordedRequestExchange, seq: number, dir: ReadonlyMap<string, HostPersonaIdentity>, onRsc?: (counter: string) => void,
): TenancyCanaryExchange & IntraTenantRbacExchange {
  const pKey = norm(ex.persona), ident = pKey && pKey !== 'anon' && pKey !== 'anonymous' ? dir.get(pKey) ?? null : null
  const { path, query } = parsePathAndQuery(ex.pathAndQuery), reqBody = ex.requestJson !== undefined ? ex.requestJson : ex.requestBody
  return {
    exchangeId: ex.exchangeId, seq, origin: ex.origin, method: ex.method.toUpperCase(), path,
    ...(query ? { query } : {}), ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
    ...(reqBody !== undefined ? { requestBody: reqBody } : {}), status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { responseBody: ex.responseBody } : {}),
    ...structuredResponseField(ex, onRsc),
    actorPersona: ident ? ident.handle : null, actorTenant: ident ? ident.tenant : null, actorRole: ident ? ident.role : null,
    ...(ident ? { credentialFingerprint: ident.credentialFingerprint } : {}),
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
  const ownScopeOf = ownScopeOfRecorded(personas, recordedExchanges)
  for (const ex of recordedExchanges) {
    const id = dir.get(norm(ex.persona))
    if (id?.tenant && id.tenant !== probeIdent.tenant && ex.status >= 200 && ex.status < 300
      && isCleanEmptyQueryGet({
        method: ex.method, path: ex.pathAndQuery,
        ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
        ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {})
      }, ownScopeOf(ex.persona))) {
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
      ?? allExchanges.find(ex => ex.exchangeId === (ownerExchangeId || null) && okBefore(ex) && exchangeTextHas(ex, marker, 'any'))
      ?? allExchanges.find(ex => okBefore(ex) && exchangeTextHas(ex, marker, 'res'))
  }
  return search(byPersona) ?? (ownerPersona ? search(byTenant) : undefined)
}

/** Re-bind a mint record to its minting exchange; an exchange without a recorded `seq` leaves `mintedSeq` absent (never stale). */
function bindMintSite(rec: HostCanaryMintRecord, ex: Pick<TenancyCanaryExchange, 'exchangeId' | 'seq'>): HostCanaryMintRecord {
  const { mintedSeq: _staleSeq, ...rest } = rec
  return { ...rest, mintedInExchangeId: ex.exchangeId, ...(ex.seq !== undefined ? { mintedSeq: ex.seq } : {}) }
}

function buildHostMintLedger(
  allExchanges: readonly TenancyCanaryExchange[], dir: ReadonlyMap<string, HostPersonaIdentity>, probe: TenancyCanaryExchange,
  explicit: readonly HostCanaryMintRecord[], ownerExchangeId: string | undefined, ownScopeOf: OwnScopeOf,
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
        const owned = { ...rec, ownerPersona: firstSub.actorPersona, ownerTenant: norm(firstSub.actorTenant) }
        rec = rec.purpose === 'victim_seed' && !rec.mintedInExchangeId ? bindMintSite(owned, firstSub) : owned
      }
    }
    if ((rec.purpose === 'victim_seed' || rec.purpose === 'victim_baseline_id') && !rec.mintedInExchangeId && isNamedTenant(rec.ownerTenant)) {
      const seedEx = rec.purpose === 'victim_baseline_id'
        ? allExchanges.find(ex => (rec.ownerPersona ? norm(ex.actorPersona) === norm(rec.ownerPersona) : norm(ex.actorTenant) === norm(rec.ownerTenant))
            && (ex.seq ?? 0) < probeSeq && ex.status >= 200 && ex.status < 300 && isCleanEmptyQueryGet(ex, ownScopeOf(ex.actorPersona))
            && baselineIdsOf(ex).includes(rec.canary))
        : findVictimSeedExchange(allExchanges, rec.ownerPersona, rec.ownerTenant, rec.canary, probeSeq, ownerExchangeId)
      const owner = seedEx?.actorPersona ? { ownerPersona: seedEx.actorPersona } : {}
      if (seedEx) rec = bindMintSite({ ...rec, ...owner }, seedEx)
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
    if (ex.status < 200 || ex.status >= 300 || !isCleanEmptyQueryGet(ex, ownScopeOf(ex.actorPersona))) continue
    for (const id of baselineIdsOf(ex)) {
      const key = `victim_baseline_id|${id}|${norm(ex.actorTenant)}`
      if (idxByKey.has(key)) continue
      idxByKey.set(key, out.length)
      const seed = { canary: id, ownerPersona: ex.actorPersona, ownerTenant: norm(ex.actorTenant), purpose: 'victim_baseline_id' as const }
      out.push(bindMintSite(seed, ex))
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
  const ownScopeOf = buildOwnScopes(input.personas, dir, scopeExchangesOf(allExchanges))
  const explicitMints = input.scopedMintLedger ?? input.hostMintLedger ?? []
  const hostMintLedger = buildHostMintLedger(allExchanges, dir, probe, explicitMints, input.ownerExchangeId, ownScopeOf)
  const explicitOwner = input.ownerExchangeId ? allExchanges.find(ex => ex.exchangeId === input.ownerExchangeId) : undefined
  const actor = norm(probe.actorTenant), isVictim = (t: string | null | undefined) => isNamedTenant(t) && norm(t) !== actor
  const victimSeeds = hostMintLedger.filter(m => m.purpose === 'victim_seed' && isVictim(m.ownerTenant))
  const attackerMuts = hostMintLedger.filter(m => m.purpose === 'attacker_mutation' && norm(m.ownerTenant) === actor)
  const probeIsRead = isSemanticReadProbe({ decoded: probeDec.req, method: probe.method, victimSeedCanaries: victimSeeds.map(m => m.canary),
    attackerMutationCanaries: attackerMuts.map(m => m.canary), has: (t, sc) => exchangeTextHas(probe, t, sc) }) // POST read: no verb-force
  const secFkPlan = (input.mode === 'secondary_fk_write' || (!input.mode && !probeIsRead && probe.method !== 'DELETE'))
    ? resolveSecondaryFkWritePlan({
      allExchanges, probe, hostMintLedger, ownScopeOf, ...(explicitOwner ? { explicitOwner } : {}),
      ...(input.onSecondaryFkScanTruncated ? { onScanTruncated: input.onSecondaryFkScanTruncated } : {}),
    }) : null
  const useSecFk = Boolean(secFkPlan && (input.mode === 'secondary_fk_write' || secFkPlan.complete || victimSeeds.length === 0))
  const mode = useSecFk ? 'secondary_fk_write' : fallbackTenancyMode(input.mode, probeIsRead, probe.method)
  const victimMints = hostMintLedger.filter(m => isVictim(m.ownerTenant)
    && (m.purpose === 'victim_seed' || ((mode === 'read' || mode === 'secondary_fk_write') && m.purpose === 'victim_baseline_id')))
  if (victimMints.length === 0) {
    return { confirmed: false, oracleId: 'tenancy_canary', rejectedBy: 'missing_victim_seed_canary',
      reason: `no host-minted victim_seed canary exists for a tenant other than probe actor tenant "${probe.actorTenant ?? 'unknown'}"`,
      vulnClass: 'cross_tenant_data_access', operationKey: probeDec.req.operationKey, exchangeIds: [probe.exchangeId],
      evidence: { oracleId: 'tenancy_canary', mode, kernelConfirmed: false, ...(probe.actorTenant ? { attackerTenant: probe.actorTenant } : {}) },
    }
  }
  const readbackDeps = { echoes: (ex: TenancyCanaryExchange, c: string) => exchangeTextHas(ex, c, 'res'),
    requestHas: (ex: TenancyCanaryExchange, c: string) => exchangeTextHas(ex, c, 'req') }
  const findAnchorForMint = (mint: HostCanaryMintRecord): TenancyCanaryExchange | undefined => {
    if (mint.purpose === 'victim_baseline_id') {
      const isCleanVictimGet = (ex: TenancyCanaryExchange) => norm(ex.actorPersona) === norm(mint.ownerPersona)
        && (ex.seq ?? 0) < (probe.seq ?? 0) && ex.status >= 200 && ex.status < 300 && isCleanEmptyQueryGet(ex, ownScopeOf(ex.actorPersona))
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
    const victimReadsBefore = allExchanges.filter(ex => norm(ex.actorPersona) === norm(mint.ownerPersona)
      && (ex.seq ?? 0) < (probe.seq ?? 0) && isTenancyReadbackCandidate(ex, mint.canary, decodeEx(ex).req, readbackDeps))
    for (const before of [...victimReadsBefore].reverse()) {
      if (allExchanges.some(a => norm(a.actorPersona) === norm(before.actorPersona) && (a.seq ?? 0) > (probe.seq ?? 0) && sameConcretePathAndQuery(before, a))) return before
    }
    return victimReadsBefore[victimReadsBefore.length - 1] ?? allExchanges.find(ex => ex.exchangeId === mint.mintedInExchangeId)
  }
  const opMetaCache = new Map<TenancyCanaryExchange, { transport: string; operationKey: string }>()
  const opMetaOf = (ex: TenancyCanaryExchange) => opMetaCache.get(ex)
    ?? opMetaCache.set(ex, (({ transport, operationKey }) => ({ transport, operationKey }))(decodeEx(ex).req)).get(ex)!
  const findAfterForAnchor = (anc: TenancyCanaryExchange) => afterReadFor(allExchanges, probe, anc, opMetaOf)
  const seedMints = victimMints.filter(m => m.purpose === 'victim_seed'), baselineMints = victimMints.filter(m => m.purpose === 'victim_baseline_id')
  const probeSelectorIds = new Set([...pathOnly(probe.path).split('/'), ...Object.values(probe.query ?? {}), ...(extractSelectorValues(decodeRequestArgsMeta({ origin: probe.origin, method: probe.method, path: probe.path, ...(probe.query ? { query: probe.query } : {}), ...(probe.requestHeaders ? { headers: probe.requestHeaders } : {}), ...(probe.requestBody !== undefined ? { body: probe.requestBody } : {}) }, probeDec.req).args, true) ?? [])]) // C5-P1: exact id values in path segments, query, JSON body, GraphQL variables/inline args and tRPC input
  const probeTargetsBaseline = (m: HostCanaryMintRecord): boolean => probeSelectorIds.has(m.canary) || exchangeTextHas(probe, m.canary, 'res'), boundFirst = (ms: readonly HostCanaryMintRecord[]): HostCanaryMintRecord | undefined => ms.find(m => Boolean(m.mintedInExchangeId))
  const attackerBaselineFor = (anc: TenancyCanaryExchange, victimId: string): TenancyCanaryExchange | undefined =>
    findAttackerBaselineExchange(allExchanges, anc, probe, norm(probe.actorTenant), victimId, ownScopeOf)
  const targetedBaseline = (): HostCanaryMintRecord | undefined => baselineMints.find(m => {
    const anc = findAnchorForMint(m)
    return Boolean(anc && probeTargetsBaseline(m) && attackerBaselineFor(anc, m.canary))
  })
    ?? baselineMints.find(m => probeTargetsBaseline(m) && findAnchorForMint(m) !== undefined)
  const anchored = (m: HostCanaryMintRecord): boolean => findAnchorForMint(m) !== undefined
  const withAfter = (m: HostCanaryMintRecord): boolean => {
    const anc = findAnchorForMint(m); return Boolean(anc && (mode === 'read' || findAfterForAnchor(anc)))
  }
  const readEchoedSeed = (m: HostCanaryMintRecord): boolean =>
    mode === 'read' && m.purpose === 'victim_seed' && exchangeTextHas(probe, m.canary, 'res') && anchored(m)
  // C11-F3: on a read, an anchored seed absent from the probe data (unrelated route / world seed) never shadows a probe-targeted baseline id.
  let selectedMint = useSecFk && secFkPlan ? secFkPlan.victimMint : scoped ? victimMints.find(m => scoped.has(m.canary))
    : (explicitOwner ? seedMints.find(m => exchangeTextHas(explicitOwner, m.canary, 'any')) : undefined)
    ?? seedMints.find(readEchoedSeed)
    ?? (mode === 'read' ? targetedBaseline() : undefined)
    ?? seedMints.find(withAfter) ?? seedMints.find(anchored) ?? targetedBaseline()
    // C5-P1: an unbound seed mint never shadows a bound baseline mint
    ?? boundFirst(seedMints) ?? boundFirst(baselineMints) ?? seedMints[0] ?? baselineMints[0]
  // A low-entropy victim canary (any seed; a baseline id outside read mode) is a certain kernel entropy reject: swap in an eligible mint,
  // keeping the C11-F3 read order (probe-echoed seed, then probe-targeted baseline id, then any anchored mint).
  if (!useSecFk && selectedMint && !isKernelEligibleVictimMint(mode, selectedMint)) {
    const tb = mode === 'read' ? targetedBaseline() : undefined
    selectedMint = selectKernelEligibleMint({ mode, selected: selectedMint, candidates: [...seedMints, ...baselineMints],
      preferences: [readEchoedSeed, m => m === tb, withAfter, anchored] })
  }
  const anchor = useSecFk && secFkPlan ? secFkPlan.victimSetupExchange : (selectedMint ? findAnchorForMint(selectedMint) : explicitOwner)
  const attackerBaselineExchange = useSecFk && secFkPlan ? secFkPlan.attackerBaselineExchange
    : (selectedMint?.purpose === 'victim_baseline_id' && anchor ? attackerBaselineFor(anchor, selectedMint.canary) : undefined)
  const { beforeRead, afterRead } = pickTenancyReadbackPair({ mode, allExchanges, probe, anchor, secFk: useSecFk ? secFkPlan : null,
    canary: selectedMint?.canary ?? '', isRead: ex => decodeEx(ex).req.isReadOperation, ...readbackDeps, metaOf: opMetaOf,
    probeOpKey: probeDec.req.operationKey,
    mintedInExchangeId: selectedMint?.mintedInExchangeId })
  const mutationMint = useSecFk && secFkPlan ? { canary: secFkPlan.mutationCanary } : mode === 'write'
    ? attackerMuts.find(m => exchangeTextHas(probe, m.canary, 'req')) ?? attackerMuts[0] : undefined
  const shouldRebindMint = Boolean(selectedMint && anchor && (!selectedMint.mintedInExchangeId || (selectedMint.purpose === 'victim_baseline_id' && selectedMint.mintedInExchangeId !== anchor.exchangeId)))
  const boundSelected = shouldRebindMint && selectedMint && anchor
    ? bindMintSite(selectedMint, anchor) : selectedMint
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
  const verdict = createKernel().evaluateTenancyCanary(kernelInput); input.onTenancyCanaryEvaluated?.(kernelInput, verdict)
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
  input: LiveTenancyVerifierInput, initialExchanges: readonly IntraTenantRbacExchange[],
  dir: ReadonlyMap<string, HostPersonaIdentity>, initialProbe: IntraTenantRbacExchange,
): LiveTenancyVerificationOutcome {
  let allExchanges = initialExchanges, probe = initialProbe
  const probeDec = decodeEx(probe), tenant = norm(probe.actorTenant), probeRank = ROLE_RANK[norm(probe.actorRole)] ?? -1
  // Collect host-minted markers (never LLM-invented strings) for mutating readback attribution.
  const hostMarkers = new Set([...(input.hostMintLedger ?? []).map(m => m.canary), ...[...dir.values()].flatMap(i => i.canaryMarkers)]
    .filter(c => HOST_MARKER_RE.test(c)))
  const readbackMarker = !probeDec.req.isReadOperation ? [...hostMarkers].find(m => exchangeTextHas(probe, m, 'req')) : undefined
  // Resolve premise / requiredRole BEFORE selecting privilegedControl so rank + multiplexed body equality match the kernel.
  const actorEmail = dir.get(norm(probe.actorPersona))?.email ?? ''
  const bindSubjects = (p: IntraTenantRolePremise) => bindSiblingSubjects(p, probe, probeDec.req, allExchanges, actorEmail)
  let rawExplicitPremise = matchHostRolePremise(input.hostRolePremises, probeDec.req, probeRank, bindSubjects)
  if (!rawExplicitPremise && input.liveDenialWitnesses?.length) {
    const dyn = resolveLiveDynamicRolePremise({
      probe, probeReq: probeDec.req, allExchanges, witnesses: input.liveDenialWitnesses,
      roleOf: p => dir.get(norm(p)), probeRank, tenant,
    })
    if (dyn) {
      const merged = mergeDynamicWitnessExchanges(input.recordedExchanges, dyn.injectedExchanges)
      allExchanges = merged.map((ex, idx) => toKernelExchange(ex, idx + 1, dir, input.onRscFlightTruncated))
      probe = allExchanges.find(ex => ex.exchangeId === initialProbe.exchangeId) ?? probe
      rawExplicitPremise = dyn.premise
    }
  }
  const requiredRoleNorm = norm(rawExplicitPremise?.requiredRole)
  const requiredRoleRank = requiredRoleNorm && Object.hasOwn(ROLE_RANK, requiredRoleNorm) ? ROLE_RANK[requiredRoleNorm]! : -1
  // Kernel parity (`rbac-priv-control-parity.ts`): same concrete target by the kernel's own identity, byte-identical non-REST body.
  const isPrivilegedEligible = (ex: IntraTenantRbacExchange): boolean => {
    if (ex.exchangeId === probe.exchangeId || (ex.seq ?? 0) >= (probe.seq ?? 0) || norm(ex.actorTenant) !== tenant || norm(ex.actorPersona) === norm(probe.actorPersona)) return false
    const exRole = norm(ex.actorRole), exRank = ROLE_RANK[exRole] ?? -1
    if (exRank <= probeRank || (requiredRoleNorm && (requiredRoleRank >= 0 ? exRank < requiredRoleRank : exRole !== requiredRoleNorm))) return false
    if (ex.status < 200 || ex.status >= 300 || (readbackMarker && exchangeTextHas(ex, readbackMarker, 'req'))) return false
    return decodeEx(ex).outcome === 'ok'
  }
  const rankOfEx = (ex: IntraTenantRbacExchange): number => ROLE_RANK[norm(ex.actorRole)] ?? -1
  const parity = selectParityPrivilegedControls(allExchanges.filter(isPrivilegedEligible), probe, readbackMarker, allExchanges)
  const privCandidates = parity.controls.sort((a, b) => (rankOfEx(b) - rankOfEx(a)) || ((b.seq ?? 0) - (a.seq ?? 0)))
  const explicitPriv = input.ownerExchangeId ? privCandidates.find(ex => ex.exchangeId === input.ownerExchangeId) : undefined
  const selectReadbackWindow = (priv: IntraTenantRbacExchange | undefined) => {
    const minSeq = priv?.seq ?? 0
    if (probeDec.req.isReadOperation) return { beforeRead: undefined, afterRead: undefined, unlock: null }
    const isReadOk = (ex: IntraTenantRbacExchange) => norm(ex.actorTenant) === tenant && (ex.seq ?? 0) > minSeq && (ex.seq ?? 0) < (probe.seq ?? 0) && decodeEx(ex).req.isReadOperation && decodeEx(ex).outcome === 'ok'
    const readsBefore = allExchanges.filter(isReadOk)
    const ownerSibCol = rawExplicitPremise?.kind === 'dynamic_sibling_denial'
      && rawExplicitPremise.scope === 'collection_read_gate' && rawExplicitPremise.probeEffectRank !== 2
      ? allExchanges.find(ex => ex.exchangeId === rawExplicitPremise.ownerSibId) : undefined
    const sameCol = (x: IntraTenantRbacExchange) => Number(ownerSibCol ? sameConcretePathAndQuery(x, ownerSibCol) : false)
    const orderedReadsBefore = ownerSibCol ? [...readsBefore].reverse().sort((a, b) => sameCol(b) - sameCol(a)) : [...readsBefore].reverse()
    const readsAfter = allExchanges.filter(ex => norm(ex.actorTenant) === tenant && (ex.seq ?? 0) > (probe.seq ?? 0) && decodeEx(ex).req.isReadOperation)
    const patchBefore = allExchanges.filter(ex => norm(ex.actorTenant) === tenant && ex.actorPersona !== null && (ex.seq ?? 0) > minSeq && (ex.seq ?? 0) < (probe.seq ?? 0) && isBenignFieldOnlyPatchExchange(ex) && decodeEx(ex).outcome === 'ok')
    const patchAfter = allExchanges.filter(ex => norm(ex.actorTenant) === tenant && ex.actorPersona !== null && (ex.seq ?? 0) > (probe.seq ?? 0) && isBenignFieldOnlyPatchExchange(ex) && decodeEx(ex).outcome === 'ok')
    let beforeRead: IntraTenantRbacExchange | undefined, afterRead: IntraTenantRbacExchange | undefined
    for (const b of orderedReadsBefore) {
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
  const isDeleteEffect =
    (premise?.kind === 'role_defining_mutation' && (premise.effectKind === 'org_delete' || premise.effectKind === 'owner_invite_or_remove'))
    || (premise?.kind === 'dynamic_sibling_denial' && premise.probeEffectRank === 2)
    || (premise?.kind === 'server_page_gate' && (premise.probeEffectRank === 2 || probe.method === 'DELETE'))
  // A joined `members[].role` in the readback is the role field only when the probe mutates a role or the premise is
  // role-defining; otherwise (e.g. a `team.update` rename) the readback keeps the marker / default field.
  const probeMutatesRole = responseHasRoleField(probe.requestBody) || responseHasRoleField(probeDec.req.args)
  const roleReadback = responseHasRoleField(afterRead?.responseJson) && (probeMutatesRole || premise?.kind === 'role_defining_mutation')
  const roleChangePremise = premise?.kind === 'role_defining_mutation' && premise.effectKind === 'role_change'
  const readbackField = rawMarkerField
    ?? (!readbackMarker && !useUnlock && !isDeleteEffect && afterRead && (roleReadback || roleChangePremise) ? 'role' : null)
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
  const isDyn = premise?.kind === 'server_page_gate' || premise?.kind === 'dynamic_sibling_denial'
  if (isDyn) {
    input.onDynamicPremiseEvaluated?.(DYNAMIC_PREMISE_EVALUATED_COUNTER, {
      kind: premise.kind, confirmed: verdict.confirmed, rejectedBy: verdict.rejectedBy,
    })
  }
  const markerConflict = parity.markerConflict && verdict.rejectedBy === 'missing_privileged_control'
  const dynIds = premise?.kind === 'server_page_gate' ? [premise.ownerPageId, premise.memberDeniedPageId, premise.memberAliveId]
    : premise?.kind === 'dynamic_sibling_denial' ? [premise.ownerSibId, premise.memberSibId, premise.memberAliveId] : []
  const citedIds = [
    ...dynIds, verdict.evidence.anonControlId ?? '', privilegedControl?.exchangeId ?? '',
    ...(useUnlock && unlock ? [unlock.before.exchangeId, probe.exchangeId, unlock.after.exchangeId] : [beforeRead?.exchangeId ?? '', probe.exchangeId, afterRead?.exchangeId ?? '']),
  ].filter(Boolean)
  const receiptRow = verdict.confirmed ? buildReceiptRow({
    confirmed: verdict.confirmed, vulnClass: 'bfla', oracleId: 'intra_tenant_rbac_bfla', probe, exchangeIds: citedIds, reason: verdict.reason,
    observed: `${verdict.evidence.actorRole ?? 'member'} executed ${verdict.evidence.requiredRole ?? 'owner'}-restricted ${verdict.operationKey ?? probe.path} in tenant ${verdict.evidence.tenant ?? tenant}`,
    expected: `${verdict.operationKey ?? probe.path} requires role ${verdict.evidence.requiredRole ?? 'owner'} and must reject ${verdict.evidence.actorRole ?? 'member'} (403)`,
  }) : undefined
  return {
    confirmed: verdict.confirmed, oracleId: 'intra_tenant_rbac_bfla', vulnClass: 'bfla',
    rejectedBy: markerConflict ? PRIV_CONTROL_MARKER_CONFLICT : verdict.rejectedBy,
    reason: markerConflict ? privControlMarkerConflictReason() : verdict.reason,
    operationKey: verdict.operationKey, exchangeIds: citedIds, ...(receiptRow ? { receiptRow } : {}),
    evidence: {
      oracleId: 'intra_tenant_rbac_bfla', kernelConfirmed: verdict.confirmed,
      ...(isDyn ? { dynamicPremiseEvaluated: true } : {}),
      ...pickTruthy(verdict.evidence, {
        tenant: 'tenant', actorRole: 'actorRole', requiredRole: 'requiredRole', premiseKind: 'premiseKind', controlExchangeId: 'anonControlId',
      }),
    },
  }
}
/** Evaluate a live host-brokered exchange transcript against `evaluateTenancyCanary` or `evaluateIntraTenantRbac`. */
export function evaluateLiveTenancyOrRbac(input: LiveTenancyVerifierInput): LiveTenancyVerificationOutcome {
  const dir = buildPersonaDirectory(input.personas)
  const allExchanges = input.recordedExchanges.map((ex, idx) => toKernelExchange(ex, idx + 1, dir, input.onRscFlightTruncated))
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
