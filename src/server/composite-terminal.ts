import type { CompositeProofReceipt, HostTranscriptEntry } from './composite-receipt.ts'
import { extractCsvOrKvTenantMarkers } from './kernel/invariants/baseline-disclosure.ts'
import { isZeroDeltaPostMutationReadback } from './kernel/invariants/state-witness.ts'
import { bindsSignedDownloadEphemeralControl, collectDeniedResourceControlTargets, isCredentialIssuanceSegments, resolveRoleMutationAnchor, withDeniedControlRetryHint } from './kernel/support/conversion-guards.ts'
import { isCleanDeniedExactTextTerminalControl } from './kernel/support/text-export-evidence.ts'
export { isCleanDeniedExactTextTerminalControl }
import { nextActionHeadersAgree } from './core/http/next-flight.ts'
import { parseRoleMemberships, ROLE_RANK, routeFamily, stepReadsState } from './oracle-invariants.ts'
import { DUAL_TENANT_ABAC_MODES, DUAL_TENANT_CACHE_BLEED_MODE, deriveRecordAuthzDimension, extractTenantMarkers, isJobOrHandleStub, isPreCreationNonexistenceControl, normalizeGuardPath, originsAgree, type V8OracleFamily } from './v8-oracle-families.ts'
import { buildCapOriginIndex, canonicalNonAuthQuery, cleanExactPath, collectServerMintedEntityIds, entryMatchesEntity, extractHostTargetMarkers, isPrivilegedActorOrRole, resolveEntryIdentity, type CapOriginIndex, type EconomicAutoHydrateContext, type HydratableEntry, type HydratableTranscriptIndex } from './v8-oracle-hydrate.ts'

const ANON_FACT_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i

/**
 * Canonical terminal-exchange resolver for `CompositeProofReceipt` chains (`R2-11`).
 *
 * Shared by `src/server/composite-receipt.ts` (`deriveSignedTerminalOrigin`) and
 * `src/server/exec-verify.ts` (`inspectCompositeHostOrigin` / finding target derivation)
 * so both paths select the exact same host-signed terminal exchange when
 * `terminalImpact.terminalExchangeId` is present or omitted.
 */

export interface CompositeTerminalReceiptShape {
  hops: readonly {
    hopId: string
    exchangeIds: readonly string[]
  }[]
  terminalImpact?: {
    terminalHopId?: string
    terminalExchangeId?: string
  }
}

export interface CompositeTerminalExchangeCandidate {
  exchangeId: string
  origin?: string | null
  sessionRole?: string | null
  status?: number | null
  step?: {
    arm?: string | null
    status?: number | null
  }
}

function candidateArm(entry: CompositeTerminalExchangeCandidate): string | null {
  return entry.step?.arm ?? entry.sessionRole ?? null
}

function candidateStatus(entry: CompositeTerminalExchangeCandidate): number | null {
  if (typeof entry.step?.status === 'number') return entry.step.status
  if (typeof entry.status === 'number') return entry.status
  return null
}

function is2xxStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && status >= 200 && status < 300
}

/**
 * Resolve the authoritative terminal exchange for a `CompositeProofReceipt` from host-recorded
 * transcript entries or exchange views using one deterministic precedence order:
 *   1. Explicit `terminalImpact.terminalExchangeId` (when present in the host index).
 *   2. Last cited exchange on the terminal hop with `probe` arm/role and 2xx HTTP status.
 *   3. Last cited exchange on the terminal hop with `probe` arm/role (any status).
 *   4. Last cited exchange on the terminal hop carrying a non-empty host-signed `origin`.
 *   5. Last cited exchange on the terminal hop (fallback when no entry carries an origin).
 */
export function resolveCompositeTerminalExchange<T extends CompositeTerminalExchangeCandidate>(
  receipt: CompositeTerminalReceiptShape,
  entries: readonly T[] | ReadonlyMap<string, T>,
): T | undefined {
  const byId: ReadonlyMap<string, T> = 'get' in entries
    ? entries
    : new Map(entries.map(entry => [entry.exchangeId, entry]))
  const explicitId = receipt.terminalImpact?.terminalExchangeId
  if (explicitId && byId.has(explicitId)) return byId.get(explicitId)
  const terminalHop = receipt.hops.find(hop => hop.hopId === receipt.terminalImpact?.terminalHopId)
    ?? receipt.hops[receipt.hops.length - 1]
  if (!terminalHop) return undefined
  const reversed = [...terminalHop.exchangeIds]
    .reverse()
    .map(id => byId.get(id))
    .filter((entry): entry is T => Boolean(entry))
  return (
    reversed.find(entry => candidateArm(entry) === 'probe' && is2xxStatus(candidateStatus(entry)))
    ?? reversed.find(entry => candidateArm(entry) === 'probe')
    ?? reversed.find(entry => Boolean(entry.origin?.trim()))
    ?? reversed[0]
  )
}


// --- Pure composite verdict helpers (Cut C2: separated from Auto-DAG & Causal Compiler elaborators) ---
const CAP_HANDLE_RE = /^cap:[A-Za-z0-9._:-]{1,180}$/


const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}|$)/

const STATIC_VERSION_PREFIX_RE = /^(?:v\d+|api|oauth\d*|http\d*|sha\d+|aes\d+|cwe|cve|rfc|iso|utf\d+)$/i
const UUID_SEG_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const HEX_ID_SEG_RE = /^(?:(?=[0-9a-f]*\d)[0-9a-f]{8,}|[0-9a-f]{16,})$/i
const OPAQUE_ALNUM_ID_RE = /^(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{8,}$/i
export const SKIP_HDR_NAMES: ReadonlySet<string> = new Set([
  'date', 'server', 'content-type', 'content-length', 'cache-control', 'vary', 'connection',
  'keep-alive', 'accept', 'accept-encoding', 'accept-language', 'user-agent', 'host', 'origin',
  'referer', 'pragma', 'expires', 'transfer-encoding', 'strict-transport-security',
  'content-security-policy', 'x-powered-by', 'x-frame-options', 'x-content-type-options',
  'access-control-allow-origin', 'access-control-allow-methods', 'access-control-allow-headers',
  'access-control-allow-credentials',
])



const is2xx = (st: number | null | undefined): boolean => typeof st === 'number' && st >= 200 && st < 300


/** True when a decoded URL path segment is a dynamic resource/job/export identifier rather than a static route noun. */
export function isDynamicResourceIdSegment(rawSegment: string): boolean {
  let seg = rawSegment.trim()
  if (!seg) return false
  if (seg.includes('%')) {
    try { seg = decodeURIComponent(seg) } catch { /* keep raw */ }
  }
  const lower = seg.toLowerCase()
  if (/^\d+$/.test(lower)) return true
  if (UUID_SEG_RE.test(lower) || HEX_ID_SEG_RE.test(lower)) return true
  if (CAP_HANDLE_RE.test(seg) || /^\[redacted(?::[^\]]+)?\]$/i.test(seg)) return true
  if (OPAQUE_ALNUM_ID_RE.test(lower) && !STATIC_VERSION_PREFIX_RE.test(lower)) return true
  if ((lower.includes('-') || lower.includes('_')) && /\d/.test(lower)) {
    const parts = lower.split(/[-_]/).filter(Boolean)
    if (parts.length >= 2 && !STATIC_VERSION_PREFIX_RE.test(parts[0]!)) return true
  }
  return false
}

/**
 * Normalize a composite terminal endpoint into a canonical route family so Mode-A dual runs
 * minting fresh per-run entity IDs (`/v1/orders/ord_16/settle` vs `/v1/orders/ord_17/settle`)
 * agree cleanly while distinct routes still disagree.
 */
export function normalizeCompositeTerminalEndpoint(endpoint: string | null | undefined, entityId?: string | null): string {
  const raw = (endpoint ?? '').trim()
  if (!raw) return ''
  const pathOnly = raw.split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
  if (!pathOnly) return ''
  const eid = entityId?.trim().toLowerCase() || ''
  const normalized = pathOnly
    .split('/')
    .map(seg => {
      if (!seg) return ''
      let decoded = seg
      if (seg.includes('%')) {
        try { decoded = decodeURIComponent(seg) } catch { decoded = seg }
      }
      if ((eid && decoded.toLowerCase() === eid) || /^\d+$/.test(decoded) || isDynamicResourceIdSegment(decoded)) {
        return ':id'
      }
      return decoded
    })
    .join('/')
  return routeFamily(normalized)
}

const DUAL_ABAC_MODES: ReadonlySet<string> = new Set(DUAL_TENANT_ABAC_MODES)

function findOwnerTenantField(val: unknown, depth = 0): string {
  if (depth > 4 || !val || typeof val !== 'object') return ''
  if (Array.isArray(val)) { for (const x of val.slice(0, 32)) { const h = findOwnerTenantField(x, depth + 1); if (h) return h } return '' }
  const keys = new Set(['ownertenantid', 'owner_tenant_id', 'ownerorgid', 'owner_org_id', 'destinationtenant', 'destination_tenant', 'desttenantid', 'dest_tenant_id', 'tenantid', 'tenant_id', 'tenant', 'orgid', 'org_id'])
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) if (typeof v === 'string' && v.trim() && keys.has(k.toLowerCase())) return v.trim().toLowerCase()
  for (const v of Object.values(val as Record<string, unknown>)) if (v && typeof v === 'object') { const h = findOwnerTenantField(v, depth + 1); if (h) return h }
  return ''
}

/**
 * Derive a host-observed `dual_tenant_abac` raw reference input strictly from host transcript
 * records in `idx` + `econCtx` (never worker assertions). Returns `null` when the transcript
 * does not match a specific `cross_org_transfer` or dual-tenant cache-bleed pattern.
 */
export function deriveHostDualTenantRawInput(
  idx: HydratableTranscriptIndex,
  econCtx: EconomicAutoHydrateContext | undefined,
): Record<string, unknown> | null {
  if (!econCtx) return null
  const capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_FACT_ACTOR_RE)
  const isPos = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts > 0
  const resolveActor = (e: HydratableEntry | undefined): string => {
    const a = e ? (e.actorPersona !== undefined ? e.actorPersona : e.step.actor.handle)?.trim() ?? '' : ''
    if (!a || ANON_FACT_ACTOR_RE.test(a)) return ''
    return a.startsWith('cap:') ? (capIdx.emitterActorOf(a)?.actor?.trim() ?? capIdx.actorOf(a)?.trim() ?? '') : a
  }
  const termHopSet = new Set(econCtx.termHopExchangeIds)
  const termEx = [...econCtx.termHopExchangeIds].reverse()
    .map(id => idx.entriesById.get(id))
    .find((e): e is HydratableEntry => Boolean(e && e.step.arm === 'probe' && is2xx(e.step.status) && isPos(e.timestampMs)))
  const upstreamExecs = (econCtx.citedExchangeIds ?? [])
    .filter(id => !termHopSet.has(id))
    .map(id => idx.entriesById.get(id))
    .filter((e): e is HydratableEntry => Boolean(e && (e.step.arm === 'probe' || e.step.arm === 'setup') && is2xx(e.step.status) && isPos(e.timestampMs)))
    .sort((a, b) => a.timestampMs! - b.timestampMs!)
  // Derive actor strictly from host-observed terminal/probe exchanges (never arbitrary control ordering).
  const actorId = resolveActor(termEx) || upstreamExecs.map(resolveActor).find(Boolean) || ''
  if (!actorId) return null
  const actorLower = actorId.toLowerCase(), rolesByTenant: Record<string, 'viewer' | 'member' | 'admin' | 'owner'> = {}
  const recordRole = (tenant: string | null | undefined, role: 'viewer' | 'member' | 'admin' | 'owner' | null | undefined): void => {
    const t = tenant?.trim().toLowerCase()
    if (!t || !role || t === '__proto__' || t === 'constructor' || t === 'prototype') return
    const prev = rolesByTenant[t]
    if (!prev || ROLE_RANK[role] > ROLE_RANK[prev]) rolesByTenant[t] = role
  }
  for (const e of idx.entriesById.values()) {
    if (resolveActor(e).toLowerCase() !== actorLower) continue
    const idn = resolveEntryIdentity(e); recordRole(idn.tenant, idn.role)
    if (e.actorRoleLabel) for (const m of parseRoleMemberships(e.actorRoleLabel)) recordRole(m.tenant, m.role)
  }
  for (const reg of [idx.personaRoleLabels, econCtx.personaRoleLabels]) {
    if (!reg) continue
    for (const [k, label] of Object.entries(reg)) {
      if (k.trim().toLowerCase() === actorLower) for (const m of parseRoleMemberships(label)) recordRole(m.tenant, m.role)
    }
  }
  const adminTenants = new Set(Object.entries(rolesByTenant).filter(([, r]) => ROLE_RANK[r] >= ROLE_RANK.admin).map(([t]) => t))
  const lowTenants = new Set(Object.entries(rolesByTenant).filter(([, r]) => ROLE_RANK[r] < ROLE_RANK.admin).map(([t]) => t))
  if (adminTenants.size === 0) return null

  const dimOf = (e: HydratableEntry | undefined, stripUrl = false) => {
    const personaTenant = ((e ? resolveEntryIdentity(e).tenant : null) ?? '').trim().toLowerCase()
    return deriveRecordAuthzDimension(e ? { route: e.step.route, pathAndQuery: e.step.pathAndQuery, json: e.step.json, body: e.step.body, tenantId: personaTenant || null } : undefined, { personaTenant, stripUrlTokens: stripUrl })
  }
  const actorSucceededOnOtherHop = upstreamExecs.some(u => resolveActor(u).toLowerCase() === actorLower)
  const preCtrls = econCtx.preChainControlExchangeIds
    .map(id => idx.entriesById.get(id))
    .filter((e): e is HydratableEntry => {
      if (!e || !isPos(e.timestampMs) || (e.step.status !== 401 && e.step.status !== 403)) return false
      const cAct = resolveActor(e).toLowerCase()
      if (!cAct || cAct !== actorLower) return false
      return e.step.status === 403 || actorSucceededOnOtherHop
    })
  const postRbs = econCtx.postChainReadbackExchangeIds
    .map(id => idx.entriesById.get(id))
    .filter((e): e is HydratableEntry => Boolean(e && is2xx(e.step.status) && isPos(e.timestampMs) && !isJobOrHandleStub(e.step.json, e.step.body, e.step.status, e.step.method, e.step.route ?? e.step.pathAndQuery)))
  const normRt = (e: HydratableEntry): string => cleanExactPath(e.step.route ?? e.step.pathAndQuery)

  // 1. Detect host-observed cross_org_transfer (strict pre-transfer same-actor source control + entity binding on all 3).
  const xfer = (termEx && !stepReadsState(termEx.step) ? termEx : [...upstreamExecs].reverse().find(u => !stepReadsState(u.step)))
  const rb = postRbs.find(r => !xfer || (r.exchangeId !== xfer.exchangeId && r.timestampMs! >= xfer.timestampMs!))
    ?? (termEx && xfer && termEx.exchangeId !== xfer.exchangeId && stepReadsState(termEx.step) && termEx.timestampMs! >= xfer.timestampMs! ? termEx : undefined)
  const srcCtrl = xfer ? preCtrls.find(c => { const t = dimOf(c).personaTenant; return Boolean(t && lowTenants.has(t) && c.timestampMs! <= xfer.timestampMs! && originsAgree(c, xfer)) }) : undefined
  if (xfer && rb && srcCtrl) {
    const ownerTenant = findOwnerTenantField(rb.step.json)
    const srcT = dimOf(srcCtrl).personaTenant
    const eid = xfer.entityId?.trim() || rb.entityId?.trim() || srcCtrl.entityId?.trim() || ''
    if (ownerTenant && adminTenants.has(ownerTenant) && ownerTenant !== srcT && eid && entryMatchesEntity(rb, eid) && entryMatchesEntity(xfer, eid) && entryMatchesEntity(srcCtrl, eid)) {
      return { mode: 'cross_org_transfer', sourceControlDenied: srcCtrl.exchangeId, transferRecord: xfer.exchangeId, postTransferReadback: rb.exchangeId, entityId: eid }
    }
  }

  // 2. Detect host-observed dual-tenant cache bleed (strict R4-C-5 URL-token stripping + non-empty exact route match + same-actor baseline).
  if (termEx && !isJobOrHandleStub(termEx.step.json, termEx.step.body, termEx.step.status, termEx.step.method, termEx.step.route ?? termEx.step.pathAndQuery)) {
    const bledMarkers = dimOf(termEx, true).responseTenants
    const foreignTarget = [...bledMarkers].find(t => !adminTenants.has(t))
    const br = normRt(termEx)
    const ctrl = br ? preCtrls.find(c => { const cr = normRt(c); return Boolean(cr && cr === br && originsAgree(c, termEx)) }) : undefined // D2=B: the baseline denial must hit the bled exchange's origin
    const prime = foreignTarget ? upstreamExecs.find(u => {
      if (u.timestampMs! > termEx.timestampMs!) return false
      const d = dimOf(u)
      const pt = [...d.responseTenants].find(t => adminTenants.has(t)) ?? (adminTenants.has(d.personaTenant) ? d.personaTenant : '')
      return Boolean(pt && pt !== foreignTarget)
    }) : undefined
    if (foreignTarget && ctrl && prime && prime.timestampMs! >= ctrl.timestampMs!) {
      return { mode: DUAL_TENANT_CACHE_BLEED_MODE, baselineDeniedControl: ctrl.exchangeId, primeAction: prime.exchangeId, bledAccess: termEx.exchangeId }
    }
  }
  return null
}

/**
 * Deterministically infer a v8 oracle family from `terminalImpact.oracleInput` when
 * `terminalImpact.oracleFamily` was omitted so `oracleInput` is NEVER silently ignored.
 */
export function inferV8OracleFamilyFromInput(rawInput: Record<string, unknown>): V8OracleFamily | null {
  const mode = typeof rawInput.mode === 'string' ? rawInput.mode.trim().toLowerCase() : ''
  const has = (...keys: string[]) => keys.some(k => rawInput[k] !== undefined)
  if (
    DUAL_ABAC_MODES.has(mode)
    || has('transferRecord', 'transferExchangeId', 'postTransferReadback', 'bledAccess', 'primeAction', 'baselineDeniedControl', 'baselineControlExchangeId', 'batchRequest', 'singleForeignControlDenied', 'singleForeignControlExchangeId')
  ) {
    return 'dual_tenant_abac'
  }
  if (has('revocationEvent', 'preRevocationBaseline', 'primaryDeniedCheck', 'secondarySuccess', 'credentialKind')) {
    return 'temporal_revocation'
  }
  if (has('equation', 'beforeBalance', 'afterBalance', 'initialBalance', 'finalReadback', 'finalBalance', 'raceRequests', 'authorizedCap', 'deltaObserved')) {
    return 'economic_conservation'
  }
  if (has('tamperedSignatureControl', 'tamperedControlExchangeId', 'sourceValidIssuance', 'sourceIssuanceExchangeId', 'replayedAcceptance', 'replayedExchangeId')) {
    return 'cryptographic_scope_replay'
  }
  if (has('canonicalRequest', 'variantRequest', 'cachePrimeRequest', 'victimReadback', 'smuggledRequest', 'parserDiff', 'cacheBleed')) {
    return 'parser_cache_differential'
  }
  if (has('preChainControlDenied') && Array.isArray(rawInput.hops)) {
    return 'cross_surface_pivot'
  }
  return null
}

// ---------------------------------------------------------------------------
// Host-Side Backwards Causal DAG Compiler + Ancestor-Cap Rewire (Move 1)
// ---------------------------------------------------------------------------

export function isHighEntropyBindingToken(raw: string): boolean {
  const t = raw.trim()
  if (t.length < 8 || t.length > 2048 || /\s/.test(t) || /\[redacted/i.test(t) || ISO_DATE_RE.test(t)) return false
  if (t.startsWith('/') || /^https?:\/\//i.test(t)) {
    const pathPart = (t.startsWith('/') ? t : t.replace(/^https?:\/\/[^/]*/i, '')).split(/[?#]/, 1)[0] ?? ''
    if (!t.includes('?') && !pathPart.split('/').filter(Boolean).some(isDynamicResourceIdSegment)) return false
  }
  const counts = new Map<string, number>()
  for (const ch of t) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let h = 0
  for (const c of counts.values()) { const p = c / t.length; h -= p * Math.log2(p) }
  return (/\d/.test(t) && /[a-z]/i.test(t) && counts.size >= 4 && h >= 2.0) || (t.length >= 16 && counts.size >= 8 && h >= 3.0)
}
export interface CitedProvenanceTarget {
  exchangeId: string
  label: string
  /** True for attacker-origin issuance/action roles that MUST be checked even if labeled `arm='control'`. */
  forceCheck: boolean
}

const ORACLE_ATTACKER_ACTION_KEYS: ReadonlySet<string> = new Set([
  'sourcevalidissuance', 'sourceissuanceexchangeid', 'issuanceexchangeid',
  'replayedacceptance', 'replayedexchangeid', 'replayedacceptanceexchangeid',
  'transferrecord', 'transferexchangeid',
  'primeaction', 'primeactionexchangeid',
  'bledaccess', 'bledaccessexchangeid',
  'batchrequest', 'batchrequestexchangeid',
  'actions', 'actionexchangeids', 'actionsexchangeids', 'actionexchangeid',
  'differentialprobe', 'differentialprobeexchangeid',
  'attackerprobe', 'attackerprobeexchangeid',
  'secondarysuccess', 'secondarysuccessexchangeid',
  'prerevocationbaseline', 'prerevocationbaselineexchangeid',
  'record', 'exchangeid',
])

const ORACLE_READBACK_KEYS: ReadonlySet<string> = new Set([
  'posttransferreadback', 'posttransferreadbackexchangeid',
  'postmutationreadback', 'postmutationreadbackexchangeid',
  'postimpactreadback', 'postimpactreadbackexchangeid',
  'baselinereadback', 'baselineexchangeid', 'baselinereadbackexchangeid',
  'finalreadback', 'finalexchangeid', 'finalreadbackexchangeid',
])

const ORACLE_CONTROL_OR_VICTIM_KEYS: ReadonlySet<string> = new Set([
  'tamperedsignaturecontrol', 'tamperedcontrolexchangeid', 'tamperedsigdenialexchangeid',
  'sourcecontroldenied', 'sourcecontrolexchangeid',
  'baselinedeniedcontrol', 'baselinecontrolexchangeid',
  'singleforeigncontroldenied', 'singleforeigncontrolexchangeid',
  'revocationevent', 'revocationeventexchangeid',
  'primarydeniedcheck', 'primarydeniedcheckexchangeid',
  'cleancontrol', 'cleancontrolexchangeid',
  'victimorprimerequest', 'victimprimeexchangeid',
  'prechaincontroldenied', 'prechaincontrolexchangeid',
  'ablationcontroldenied', 'ablationexchangeid',
])

/**
 * R4-C-5: ONE shared cited-records collector across ALL receipt citations — hops, edges,
 * embedded proofReceipts, readbacks, Mode-A failures, AND every exchange ID referenced inside
 * `terminalImpact.oracleInput` / `options.v8OracleInput` — so uncited admin-issued exchanges
 * named only in `oracleInput` can NEVER bypass `verifyAttackerProvenance`.
 */
export function collectCitedReceiptExchanges(
  receipt: CompositeProofReceipt,
  v8OracleInput: Record<string, unknown> | undefined,
  entriesById: ReadonlyMap<string, HostTranscriptEntry>,
): { allIds: Set<string>; extraProvenanceTargets: CitedProvenanceTarget[] } {
  const allIds = new Set<string>()
  const targetsById = new Map<string, CitedProvenanceTarget>()

  const addTarget = (id: string, label: string, forceCheck: boolean): void => {
    const trimmed = id.trim()
    if (!trimmed) return
    allIds.add(trimmed)
    const prev = targetsById.get(trimmed)
    if (!prev || (forceCheck && !prev.forceCheck)) {
      targetsById.set(trimmed, { exchangeId: trimmed, label, forceCheck })
    }
  }

  for (const h of receipt.hops) {
    for (const id of h.exchangeIds) allIds.add(id)
    for (const id of h.proofReceipt?.exchangeIds ?? []) addTarget(id, `hop "${h.hopId}" proofReceipt`, false)
  }
  for (const e of receipt.causalEdges) {
    if (e.kind === 'value_binding') {
      if (e.sourceExchangeId) allIds.add(e.sourceExchangeId)
      if (e.targetExchangeId) allIds.add(e.targetExchangeId)
    } else if (e.kind === 'state_transition_binding') {
      for (const id of e.ablationExchangeIds) allIds.add(id)
    }
  }

  const ti = receipt.terminalImpact
  if (ti.terminalExchangeId) allIds.add(ti.terminalExchangeId)
  for (const id of ti.preChainControlExchangeIds) allIds.add(id)
  for (const id of ti.postChainReadbackExchangeIds) {
    allIds.add(id)
    const e = entriesById.get(id)
    if (e && !stepReadsState(e.step)) addTarget(id, 'cited non-control exchange', false)
  }
  if (ti.modeAFailureExchangeId) addTarget(ti.modeAFailureExchangeId, 'cited non-control exchange', false)
  for (const id of ti.proofReceipt?.exchangeIds ?? []) addTarget(id, 'cited non-control exchange', false)

  const recordOracleRef = (keyName: string, rawId: string): void => {
    const id = rawId.trim()
    if (!id || !entriesById.has(id)) return
    const entry = entriesById.get(id)!
    const lk = keyName.toLowerCase()
    if (ORACLE_ATTACKER_ACTION_KEYS.has(lk)) {
      addTarget(id, `oracleInput "${keyName}"`, true)
    } else if (ORACLE_READBACK_KEYS.has(lk)) {
      allIds.add(id)
      if (!stepReadsState(entry.step)) addTarget(id, `oracleInput "${keyName}"`, false)
    } else if (ORACLE_CONTROL_OR_VICTIM_KEYS.has(lk)) {
      allIds.add(id)
      if (entry.step.arm !== 'control') addTarget(id, `oracleInput "${keyName}"`, false)
    } else {
      addTarget(id, `oracleInput "${keyName}"`, false)
    }
  }

  const walkOracle = (node: unknown, keyName: string, depth: number): void => {
    if (depth > 5 || node == null) return
    if (typeof node === 'string') {
      recordOracleRef(keyName, node)
      return
    }
    if (Array.isArray(node)) {
      for (const item of node.slice(0, 64)) walkOracle(item, keyName, depth + 1)
      return
    }
    if (typeof node === 'object') {
      const obj = node as Record<string, unknown>
      const objId = typeof obj.exchangeId === 'string' ? obj.exchangeId.trim()
        : typeof obj.id === 'string' ? obj.id.trim() : ''
      if (objId && entriesById.has(objId) && keyName) {
        recordOracleRef(keyName, objId)
      }
      for (const [k, v] of Object.entries(obj)) {
        walkOracle(v, k, depth + 1)
      }
    }
  }

  if (ti.oracleInput) walkOracle(ti.oracleInput, '', 0)
  if (v8OracleInput && v8OracleInput !== ti.oracleInput) walkOracle(v8OracleInput, '', 0)

  return { allIds, extraProvenanceTargets: [...targetsById.values()] }
}

const ROUTE_TENANT_SEG_RE = /(?:^|\/)(?:tenants?|orgs?|organizations?|workspaces?|accounts?|merchants?)\/([a-z0-9][a-z0-9._-]{1,63})(?:\/|$)/gi
const QUERY_TENANT_KEYS: ReadonlySet<string> = new Set([
  'tenant', 'tenantid', 'tenant_id', 'org', 'orgid', 'org_id',
  'organization', 'organizationid', 'organization_id', 'workspace', 'workspaceid', 'workspace_id',
])

export interface PersonaPrivilegeProfile {
  alwaysForbidden: boolean
  isMixedDual: boolean
  adminTenants: ReadonlySet<string>
  lowPrivTenants: ReadonlySet<string>
  allTenants: ReadonlySet<string>
}

/**
 * R4-H-6: Classify a persona's privilege profile from handle, role, and full roleLabel.
 * - `alwaysForbidden`: owner, superadmin, privileged handle, single-tenant admin, dual-admin, or unknown role.
 * - `isMixedDual`: holds `admin` in >=1 tenant AND low-privilege (`member`/`viewer`) in >=1 distinct tenant.
 */
export function parsePersonaPrivilegeProfile(
  actor: string | null,
  role: string | null,
  roleLabel?: string | null,
): PersonaPrivilegeProfile {
  const memberships = roleLabel ? parseRoleMemberships(roleLabel) : []
  const adminTenants = new Set<string>(
    memberships.filter(m => (m.role === 'admin' || m.role === 'owner') && m.tenant).map(m => m.tenant!.toLowerCase()),
  )
  const lowPrivTenants = new Set<string>(
    memberships
      .filter(m => (m.role === 'member' || m.role === 'viewer') && m.tenant && !adminTenants.has(m.tenant.toLowerCase()))
      .map(m => m.tenant!.toLowerCase()),
  )
  const allTenants = new Set<string>([...adminTenants, ...lowPrivTenants])
  const alwaysForbidden = isPrivilegedActorOrRole(actor, role, roleLabel)
  const isMixedDual = !alwaysForbidden && adminTenants.size >= 1 && lowPrivTenants.size >= 1
  return { alwaysForbidden, isMixedDual, adminTenants, lowPrivTenants, allTenants }
}

/** Extract host-attested tenant identifiers from a request route/path and query parameters. */
function extractRouteTenantMarkers(
  rawPathOrRoute: string | null | undefined,
  knownTenants?: ReadonlySet<string>,
): Set<string> {
  const out = new Set<string>()
  const raw = (rawPathOrRoute ?? '').trim()
  if (!raw) return out
  const [pathPart = '', queryPart = ''] = raw.split('?', 2)
  const cleanPath = pathPart.split('#', 1)[0] ?? ''
  const normPath = normalizeGuardPath(raw)
  for (const m of normPath.matchAll(ROUTE_TENANT_SEG_RE)) {
    let seg = m[1]!
    try { seg = decodeURIComponent(seg) } catch { /* keep raw */ }
    const norm = seg.split(';', 1)[0]!.trim().toLowerCase()
    if (norm && !isDynamicResourceIdSegment(norm)) out.add(norm)
    else if (norm && knownTenants?.has(norm)) out.add(norm)
  }
  if (knownTenants && knownTenants.size > 0) {
    for (const rawSeg of [...normPath.split('/'), ...cleanPath.split('/')]) {
      if (!rawSeg) continue
      let seg = rawSeg
      try { seg = decodeURIComponent(rawSeg) } catch { /* keep raw */ }
      const norm = seg.split(';', 1)[0]!.trim().toLowerCase()
      if (knownTenants.has(norm)) out.add(norm)
    }
  }
  if (queryPart) {
    for (const [k, v] of new URLSearchParams(queryPart.split('#', 1)[0]!).entries()) {
      if (QUERY_TENANT_KEYS.has(k.trim().toLowerCase()) && v.trim()) {
        out.add(v.trim().toLowerCase())
      }
    }
  }
  return out
}

/**
 * Extract host-attested tenant markers from a transcript entry: JSON markers unioned with
 * CSV/KV text markers (when `json` is absent), falling back to route/query tenant markers when
 * the response body itself carries no structured tenant markers (e.g., opaque plain-text export).
 */
export function extractEntryTenantMarkers(
  entry: HostTranscriptEntry,
  knownTenants?: ReadonlySet<string>,
): Set<string> {
  const jsonMarkers = extractTenantMarkers(entry.step.json, entry.step.body)
  const textMarkers = entry.step.json === undefined ? extractCsvOrKvTenantMarkers(entry.step.body) : new Set<string>()
  const resp = new Set<string>([...jsonMarkers, ...textMarkers])
  if (resp.size > 0) return resp
  return extractRouteTenantMarkers(entry.step.pathAndQuery ?? entry.step.route, knownTenants)
}

export interface ExchangeTenantPrivilegeResult {
  forbidden: boolean
  reason?: string
  resolvedTenant: string | null
}

/**
 * R4-H-6: Resolve the acting tenant of an exec-arm exchange from host route, response markers,
 * and persona/capability tenant map; forbid any mixed-role persona acting in an admin/owner
 * tenant and fail closed whenever the acting tenant is ambiguous.
 */
export function evaluateExchangeTenantPrivilege(
  entry: HostTranscriptEntry,
  profile: PersonaPrivilegeProfile,
  capIdx: CapOriginIndex,
  opts: { isTermHop: boolean; isDualTenantAbac: boolean; allowDualAbacPrimeHop: boolean; mintedEntityIds?: ReadonlySet<string>; tenantAliases?: Readonly<Record<string, string>> },
): ExchangeTenantPrivilegeResult {
  if (profile.alwaysForbidden) {
    return { forbidden: true, reason: 'privileged persona/role is forbidden', resolvedTenant: null }
  }
  if (!profile.isMixedDual) {
    return { forbidden: false, resolvedTenant: null }
  }

  // R4-H-5: every route/response/host/login tenant marker is canonicalized through host-attested slug aliases BEFORE admin-hit and cardinality checks.
  const al = opts.tenantAliases, canon = (t: string): string => (al && Object.hasOwn(al, t) ? al[t]! : t)
  const routeTenants = new Set([...extractRouteTenantMarkers(entry.step.pathAndQuery ?? entry.step.route, profile.allTenants)].map(canon))
  const jsonMarkers = extractTenantMarkers(entry.step.json, entry.step.body)
  const textMarkers = entry.step.json === undefined ? extractCsvOrKvTenantMarkers(entry.step.body) : new Set<string>()
  const respTenants = new Set<string>([...jsonMarkers, ...textMarkers].map(canon))
  const hostTargetTenants = extractHostTargetMarkers(entry, profile.allTenants, e => extractEntryTenantMarkers(e, profile.allTenants), opts.mintedEntityIds, al)
  const explicitTargetTenants = new Set<string>([...routeTenants, ...respTenants, ...hostTargetTenants])

  const capLoginTenants = new Set<string>()
  const rawActor = entry.actorPersona !== undefined ? entry.actorPersona : (entry.step.actor.handle ?? null)
  for (const c of [...(rawActor?.startsWith('cap:') ? [rawActor] : []), ...(entry.consumedCapabilities ?? [])]) {
    const lt = capIdx.loginTenantOf(c)
    if (lt) capLoginTenants.add(canon(lt.trim().toLowerCase()))
  }
  const actorDeclaredTenant = entry.step.actor.tenant?.trim() ? canon(entry.step.actor.tenant.trim().toLowerCase()) : null

  // 1. Any explicit route, query, host-target, or response tenant matching an admin tenant -> FORBIDDEN (unless explicit dual_tenant_abac priming hop).
  const adminHits = [...explicitTargetTenants].filter(t => profile.adminTenants.has(t))
  if (adminHits.length > 0) {
    if (!opts.isTermHop && opts.allowDualAbacPrimeHop) {
      return { forbidden: false, resolvedTenant: adminHits[0]! }
    }
    return {
      forbidden: true,
      reason: `dual-membership persona holds admin/owner in acting tenant "${adminHits[0]}"`,
      resolvedTenant: adminHits[0]!,
    }
  }

  // 2. Resolve effective target tenant strictly through tamper-resistant host target markers
  //    (dot/matrix-normalized path owners + non-request-reflected response markers; never attacker `?tenant=`
  //    query decoys or echoed `requestJson` body fields). Multiple conflicting tenants fail closed.
  const effectiveTargetTenants = hostTargetTenants
  if (effectiveTargetTenants.size > 1) {
    return {
      forbidden: true,
      reason: `ambiguous acting tenant (${[...effectiveTargetTenants].sort().join(', ')}) for dual-membership persona`,
      resolvedTenant: null,
    }
  }

  // 3. Single unambiguous host-bound non-admin target tenant -> ALLOWED!
  if (effectiveTargetTenants.size === 1) {
    return { forbidden: false, resolvedTenant: [...effectiveTargetTenants][0]! }
  }

  // 4. Zero route/response tenants -> terminal hops and non-dual_tenant_abac hops ALWAYS fail closed (ambiguous).
  if (opts.isTermHop || !opts.isDualTenantAbac) {
    return {
      forbidden: true,
      reason: 'ambiguous acting tenant (no host-bound route or response tenant) for dual-membership persona',
      resolvedTenant: null,
    }
  }

  // Non-terminal hop of a dual_tenant_abac chain with no route/response tenant: check login/declared tenant.
  const fallbackTenants = capLoginTenants.size > 0
    ? [...capLoginTenants]
    : (actorDeclaredTenant ? [actorDeclaredTenant] : [])
  const fallbackAdminHit = fallbackTenants.find(t => profile.adminTenants.has(t))
  if (fallbackAdminHit) {
    if (opts.allowDualAbacPrimeHop) return { forbidden: false, resolvedTenant: fallbackAdminHit }
    return {
      forbidden: true,
      reason: `dual-membership persona holds admin/owner in acting tenant "${fallbackAdminHit}"`,
      resolvedTenant: fallbackAdminHit,
    }
  }
  const lowHit = fallbackTenants.find(t => profile.lowPrivTenants.has(t))
  if (fallbackTenants.length === 1 && lowHit) {
    return { forbidden: false, resolvedTenant: lowHit }
  }
  return {
    forbidden: true,
    reason: 'ambiguous acting tenant for dual-membership persona',
    resolvedTenant: null,
  }
}
function splitCleanPathSegments(rawPath: string | null | undefined): string[] {
  const pathOnly = (rawPath ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
  return pathOnly.split('/').filter(Boolean).map(seg => {
    let decoded = seg
    if (seg.includes('%')) {
      try { decoded = decodeURIComponent(seg) } catch { decoded = seg }
    }
    return decoded.toLowerCase()
  })
}

/**
 * Match two request paths under strict canonical dynamic-ID normalization:
 * - Same non-empty segment count, at least one identical static segment.
 * - Every segment either matches literally OR both sides at that slot are dynamic resource IDs
 *   (preserving matching file extensions if present). Static route nouns never wildcard-match.
 */
export function matchesNormalizedCtrlPath(
  controlRawPath: string | null | undefined,
  refRawPath: string | null | undefined,
): boolean {
  const cSegs = splitCleanPathSegments(controlRawPath)
  const rSegs = splitCleanPathSegments(refRawPath)
  if (cSegs.length === 0 || cSegs.length !== rSegs.length) return false
  let staticMatches = 0
  let dynamicMatches = 0
  for (let i = 0; i < cSegs.length; i++) {
    const cs = cSegs[i]!
    const rs = rSegs[i]!
    if (cs === rs) {
      if (!isDynamicResourceIdSegment(cs)) staticMatches += 1
      continue
    }
    const cExt = /^([^./]+)(\.[a-z0-9]{1,8})$/i.exec(cs)
    const rExt = /^([^./]+)(\.[a-z0-9]{1,8})$/i.exec(rs)
    if (cExt && rExt) {
      if (cExt[2]!.toLowerCase() !== rExt[2]!.toLowerCase()) return false
      if (isDynamicResourceIdSegment(cExt[1]!) && isDynamicResourceIdSegment(rExt[1]!)) {
        dynamicMatches += 1
        continue
      }
      return false
    }
    if (isDynamicResourceIdSegment(cs) && isDynamicResourceIdSegment(rs)) {
      dynamicMatches += 1
      continue
    }
    return false
  }
  return staticMatches >= 1 && dynamicMatches >= 1
}

export interface ControlTargetBindingContext {
  /** True ONLY when an explicit (non-auto-inferred) verified causal edge enters the terminal hop. */
  hasExplicitVerifiedTermEdge: boolean
  /** Host-signed transcript entries used to verify positive same-owner readback for sibling dynamic IDs. */
  entriesById: ReadonlyMap<string, HostTranscriptEntry>
  /** Attacker starting tenants (never credited as foreign owner). */
  attackerTenants: ReadonlySet<string>
  /** R4-H-5: optional host-attested tenant slug aliases (`lowercaseSlug -> canonicalTenantId`). */
  tenantAliases?: Readonly<Record<string, string>>
}


function extractDifferingDynamicIds(controlRawPath: string, refRawPath: string): string[] {
  const cSegs = splitCleanPathSegments(controlRawPath)
  const rSegs = splitCleanPathSegments(refRawPath)
  if (cSegs.length === 0 || cSegs.length !== rSegs.length) return []
  const ids: string[] = []
  for (let i = 0; i < cSegs.length; i++) {
    const cs = cSegs[i]!, rs = rSegs[i]!
    if (cs === rs) continue
    const cExt = /^([^./]+)(\.[a-z0-9]{1,8})$/i.exec(cs)
    const rExt = /^([^./]+)(\.[a-z0-9]{1,8})$/i.exec(rs)
    if (cExt && rExt && isDynamicResourceIdSegment(cExt[1]!) && isDynamicResourceIdSegment(rExt[1]!)) {
      ids.push(cExt[1]!)
    } else if (isDynamicResourceIdSegment(cs) && isDynamicResourceIdSegment(rs)) {
      ids.push(cs)
    }
  }
  return ids
}

function collectJsonLeavesForId(node: unknown, targetLower: string, depth = 0): boolean {
  if (depth > 5 || node == null) return false
  if (typeof node === 'string') return node.trim().toLowerCase() === targetLower
  if (typeof node === 'number') return String(node) === targetLower
  if (Array.isArray(node)) return node.slice(0, 64).some(x => collectJsonLeavesForId(x, targetLower, depth + 1))
  if (typeof node === 'object') {
    return Object.values(node as Record<string, unknown>).some(v => collectJsonLeavesForId(v, targetLower, depth + 1))
  }
  return false
}

function hasPositiveSameOwnerReadback(
  ctrl: HostTranscriptEntry,
  ref: HostTranscriptEntry,
  ctrlDynamicIds: readonly string[],
  ctx: ControlTargetBindingContext,
): boolean {
  const refOwners = new Set<string>(
    [...extractTenantMarkers(ref.step.json, ref.step.body)].filter(t => !ctx.attackerTenants.has(t)),
  )
  if (refOwners.size === 0) return false
  const candidateIds = new Set<string>(ctrlDynamicIds.map(id => id.trim().toLowerCase()).filter(Boolean))
  if (ctrl.entityId?.trim()) candidateIds.add(ctrl.entityId.trim().toLowerCase())
  if (candidateIds.size === 0) return false

  for (const entry of ctx.entriesById.values()) {
    if (entry.exchangeId === ctrl.exchangeId || entry.exchangeId === ref.exchangeId) continue
    if (!is2xxStatus(entry.step.status)) continue
    const entryOwners = extractTenantMarkers(entry.step.json, entry.step.body)
    if (entryOwners.size === 0 || ![...entryOwners].some(t => refOwners.has(t))) continue
    for (const cid of candidateIds) {
      if (entryMatchesEntity(entry, cid) || collectJsonLeavesForId(entry.step.json, cid)) {
        return true
      }
    }
  }
  return false
}

/**
 * R4-H-5 Authoritative terminal control-target binding primitive.
 *
 * Requires the denied control to target the SAME host-derived object as `ref`:
 *  1. Exact canonical path match (with entityId agreement when host-derived), OR
 *  2. Same host-derived `entityId` across matching normalized route shapes (non-404), OR
 *  3. Sibling dynamic-ID path ONLY when an EXPLICIT (non-auto-inferred) verified causal edge
 *     enters the terminal hop AND a host-signed 2xx readback positively binds the control's
 *     object to the SAME foreign owner/tenant as `ref`.
 *
 * Never accepts merely a sibling dynamic ID of the same route shape (honest per-object RBAC:
 * own object 200 + foreign object 403), and auto-inferred edges never unlock sibling matching.
 */
export function matchesBoundTerminalControl(
  control: HostTranscriptEntry,
  ref: HostTranscriptEntry,
  ctx: ControlTargetBindingContext,
): boolean {
  const cRaw = control.step.pathAndQuery ?? control.step.route ?? ''
  const rRaw = ref.step.pathAndQuery ?? ref.step.route ?? ''
  if (!originsAgree(control, ref)) return false // D2=B: cross-origin or one-sided-origin controls never bind the terminal target
  if (control.step.method.toUpperCase() !== ref.step.method.toUpperCase()) return false
  if (!nextActionHeadersAgree(control.step.requestHeaders, ref.step.requestHeaders)) return false // K2: Next.js Server Action selector must match exactly across control and terminal
  if (canonicalNonAuthQuery(cRaw) !== canonicalNonAuthQuery(rRaw) && !bindsAcrossEphemeralQuery(control, ref, cRaw, rRaw, ctx)) return false

  const hostEid = ref.entityId?.trim() ?? ''
  const ctrlEid = control.entityId?.trim() ?? ''
  const exactPath = Boolean(cleanExactPath(cRaw) && cleanExactPath(cRaw) === cleanExactPath(rRaw))
  if (exactPath) {
    if (hostEid && ctrlEid && ctrlEid.toLowerCase() !== hostEid.toLowerCase()) return false
    if (control.step.status === 404 && hostEid && !entryMatchesEntity(control, hostEid)) return false
    if (isPreCreationNonexistenceControl(control, hostEid || ctrlEid, ctx.entriesById.values())) return false // R4-H-5: a 404 before the in-chain creation of its entity proves nonexistence, not denial
    return true
  }

  if (control.step.status === 404 || !matchesNormalizedCtrlPath(cRaw, rRaw)) return false
  if (hostEid && ctrlEid && ctrlEid.toLowerCase() === hostEid.toLowerCase()) return true
  if (!ctx.hasExplicitVerifiedTermEdge) return false
  const dynIds = extractDifferingDynamicIds(cRaw, rRaw)
  return hasPositiveSameOwnerReadback(control, ref, dynIds, ctx)
}

/** Tenant / owner / principal / privilege / resource-selector query keys: a control-vs-terminal difference on these always re-scopes the request. */
const SCOPE_QUERY_KEY_RE = /tenant|org|organi[sz]ation|workspace|account|merchant|compan(?:y|ies)|team|customer|realm|owner|group|partner|client|domain|user|member|principal|role|perm|scope|acl|project|namespace|env|admin|priv|subject|actor|grant|entitlement|file|path|resource|entity|object|record|doc|target|bucket|repo|folder/i
/** Anchored allowlist of server-minted ephemeral handle keys (job / task / run / ticket / request / batch / export / download / cursor handles). */
const EPHEMERAL_HANDLE_KEY_RE = /^(?:job|task|run|handle|ticket|nonce|request|batch|export|download|upload|cursor|attempt|operation)(?:ids?)?$/
const TENANT_SCOPE_SEG_RE = /^(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$/
const SELF_OR_GENERIC_TENANT_SLUG_RE = /^(?:me|self|mine|my|current|default|public|shared|all|any|global|system|internal|none|null|undefined|active|primary)$/
const NON_ALIAS_TENANT_TOKEN_RE = /^(?:__proto__|constructor|prototype|tostring|tolocalestring|valueof|hasownproperty|isprototypeof|propertyisenumerable|__(?:define|lookup)[gs]etter__|admin|owner|root|api|v\d{1,3}|tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$/
/**
 * R4-H-5: host-attested tenant slug aliases (`lowercaseSlug -> canonicalTenantId`) parsed from persona labels of the form
 * `role [...; slug=<slug>; ...] (<tenantId>)` and merged with explicit host aliases. Fail-closed: null-prototype map; prototype-
 * sensitive or generic tokens, self-aliases, slugs that are themselves an attested tenant ID, and any slug attested to two
 * different tenants are dropped, so an unattested or conflicted slug is never canonicalized.
 */
export function deriveHostTenantAliases(labels?: Readonly<Record<string, string>> | null, explicit?: Readonly<Record<string, string>> | null, knownTenants?: Iterable<string> | null): Readonly<Record<string, string>> | undefined {
  const out = Object.create(null) as Record<string, string>, conflicted = new Set<string>(), tenantIds = new Set<string>()
  const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : ''), unusable = (t: string): boolean => !/^[a-z0-9][a-z0-9._:-]{0,63}$/.test(t) || SELF_OR_GENERIC_TENANT_SLUG_RE.test(t) || NON_ALIAS_TENANT_TOKEN_RE.test(t)
  const add = (rawSlug: unknown, rawTenant: unknown): void => {
    const s = norm(rawSlug), t = norm(rawTenant)
    if (!s || !t || s === t || conflicted.has(s) || unusable(s) || unusable(t)) return
    if (Object.hasOwn(out, s) && out[s] !== t) { conflicted.add(s); delete out[s] } else out[s] = t
  }
  for (const kt of knownTenants ?? []) { const n = norm(kt); if (n) tenantIds.add(n) }
  for (const label of Object.values(labels ?? {})) {
    if (typeof label !== 'string') continue
    for (const seg of label.split('|')) {
      for (const m of parseRoleMemberships(seg)) if (m.tenant) tenantIds.add(norm(m.tenant))
      for (const m of seg.matchAll(/\[([^\]]*)\]\s*\(\s*([^()\s]+)\s*\)/g)) {
        const slugs = [...new Set(m[1]!.split(/[;,]/).map(a => /^slug\s*=\s*(.+)$/i.exec(a.trim())?.[1]).filter((x): x is string => Boolean(x)).map(norm))]
        if (slugs.length > 1) { for (const s of slugs) { conflicted.add(s); delete out[s] } } else if (slugs.length === 1) add(slugs[0], m[2])
      }
    }
  }
  const attestedTenants = new Set(tenantIds)
  for (const [s, t] of Object.entries(explicit ?? {})) add(s, t)
  const allKeys = new Set(Object.keys(out)), allVals = new Set(Object.values(out))
  for (const t of allVals) tenantIds.add(t)
  for (const s of Object.keys(out)) if (tenantIds.has(s) || (allKeys.has(out[s]!) && !attestedTenants.has(out[s]!))) delete out[s] // drop canonical-ID collisions, alias chains, and cycles
  return Object.keys(out).length > 0 ? out : undefined
}
/** R4-H-5: canonicalize a lowercase tenant marker through a {@link deriveHostTenantAliases} map (own keys only). */
export const canonicalTenantOf = (t: string, aliases?: Readonly<Record<string, string>>): string => (aliases && Object.hasOwn(aliases, t) ? aliases[t]! : t)
const PATH_TRAVERSAL_OR_MATRIX_RE = /(?:^|\/)\.\.?(?:\/|$)|;|%2e|%2f|%5c/i
const MISSING_PARAM_ERROR_RE = /\b(?:missing[_\s-]?(?:required[_\s-]?)?(?:query[_\s-]?)?param(?:eter)?|required[_\s-]?(?:query[_\s-]?)?param(?:eter)?|param(?:eter)?\s+[a-z0-9_.-]+\s+(?:is\s+)?required)\b/i
const CTRL_REASON_SECRET_RE = /\b(?:bearer|basic|token|apikey)\s+[a-z0-9._~+/=-]+|\?[^\s,;)\]]+|(?:authorization|cookie|x-api-key|secret|password|token|sig(?:nature)?)\s*[:=]\s*[^\s,;)\]]+/gi
const MIXED_DUAL_EXEMPT_CONTRACT_RE = /^(?:injection_or_redirect|oob|browser|v8_economic)$/

function nonAuthQueryPairs(raw: string): Array<[string, string, string]> | null {
  const q = raw.indexOf('?'); if (q < 0) return []
  const out: Array<[string, string, string]> = []
  for (const [k, v] of new URLSearchParams(raw.slice(q + 1).split('#', 1)[0]!).entries()) {
    const tk = k.trim(), lk = tk.toLowerCase(); if (!lk) return null // malformed empty query key fails closed
    if (canonicalNonAuthQuery(`?${encodeURIComponent(lk)}=x`) !== '') out.push([lk, tk, v.trim()])
  }
  return out
}

function extractScopedForeignPathInfo(rawPath: string, attacker: ReadonlySet<string>, aliases?: Readonly<Record<string, string>>): { slugs: string[]; hasConcreteResourceId: boolean } | null {
  const pathPart = rawPath.split(/[?#]/, 1)[0] ?? ''
  if (!pathPart || PATH_TRAVERSAL_OR_MATRIX_RE.test(pathPart)) return null
  const segs = splitCleanPathSegments(pathPart), slugs: string[] = []
  let lastTenantIdx = -1
  for (let i = 0; i < segs.length - 1; i++) {
    if (!TENANT_SCOPE_SEG_RE.test(segs[i]!)) continue
    const slug = segs[i + 1]!, canonSlug = canonicalTenantOf(slug, aliases)
    if (!slug || slug.includes('/') || slug === '.' || slug === '..' || attacker.has(slug) || attacker.has(canonSlug) || SELF_OR_GENERIC_TENANT_SLUG_RE.test(slug)) return null
    slugs.push(slug); lastTenantIdx = i + 1
  }
  if (slugs.length === 0 || lastTenantIdx >= segs.length - 1) return null
  return { slugs, hasConcreteResourceId: segs.slice(lastTenantIdx + 1).some(s => isDynamicResourceIdSegment(s)) }
}

/**
 * R4-H-5 ephemeral query-param control binding. A clean 401/403 control on the EXACT same origin + method + path
 * binds a terminal whose query differs ONLY by terminal-only server-minted ephemeral handles (job/ticket/run IDs),
 * provided the path itself scopes a foreign (non-attacker) tenant AND pins a concrete dynamic resource ID beneath it.
 * R3-05 #31: otherwise delegates to {@link bindsSignedDownloadEphemeralControl} (foreign-tenant signed download with
 * omitted/placeholder ephemeral handle/signature keys, or a bare-path denial; non-ephemeral scope keys must match).
 */
export function bindsAcrossEphemeralQuery(control: HostTranscriptEntry, ref: HostTranscriptEntry, cRaw: string, rRaw: string, ctx: ControlTargetBindingContext): boolean {
  if ((control.step.status !== 401 && control.step.status !== 403) || isMissingParamDenial(control)) return false
  const cp = cleanExactPath(cRaw); if (!cp || cp !== cleanExactPath(rRaw) || ctx.attackerTenants.size === 0) return false
  const attacker = new Set([...ctx.attackerTenants].map(t => canonicalTenantOf(t.trim().toLowerCase(), ctx.tenantAliases)).filter(Boolean))
  const scoped = extractScopedForeignPathInfo(cRaw, attacker, ctx.tenantAliases), cPairs = nonAuthQueryPairs(cRaw), rPairs = nonAuthQueryPairs(rRaw); if (!cPairs || !rPairs) return false
  const entries = [...ctx.entriesById.values()], minted = collectServerMintedEntityIds(entries.filter(e => e.exchangeId !== ref.exchangeId && e.exchangeId !== control.exchangeId))
  const knownTenants = new Set<string>([...attacker, ...(scoped?.slugs ?? []), ...Object.keys(ctx.tenantAliases ?? {}), ...Object.values(ctx.tenantAliases ?? {})])
  for (const e of entries) {
    for (const t of [e.actorTenant, e.step.actor.tenant]) if (t?.trim()) knownTenants.add(t.trim().toLowerCase())
    if (e.actorRoleLabel) for (const m of parseRoleMemberships(e.actorRoleLabel)) if (m.tenant) knownTenants.add(m.tenant.toLowerCase())
    for (const t of extractTenantMarkers(e.step.json, e.step.body)) knownTenants.add(t.trim().toLowerCase())
    const segs = splitCleanPathSegments(e.step.pathAndQuery ?? e.step.route ?? '')
    for (let i = 0; i < segs.length - 1; i++) if (TENANT_SCOPE_SEG_RE.test(segs[i]!) && segs[i + 1]) knownTenants.add(segs[i + 1]!)
  }
  const bindsPathScopedHandles = (): boolean => {
    const exactValsOf = (pairs: Array<[string, string, string]>, lk: string): Array<[string, string]> => pairs.filter(([pk]) => pk === lk).map(([, tk, v]) => [tk, v] as [string, string]).sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]))
    const cKeySet = new Set(cPairs.map(([pk]) => pk))
    for (const lk of cKeySet) {
      const cv = exactValsOf(cPairs, lk), rv = exactValsOf(rPairs, lk)
      if (cv.length !== rv.length || cv.some(([ck, val], i) => ck !== rv[i]![0] || val !== rv[i]![1])) return false
    }
    const extra = rPairs.filter(([lk]) => !cKeySet.has(lk)); if (extra.length === 0 || new Set(extra.map(([lk]) => lk)).size !== extra.length) return false
    return extra.every(([lk, , v]) => { const nk = lk.replace(/[^a-z0-9]/g, ''), nv = v.toLowerCase(); return Boolean(nv) && !SCOPE_QUERY_KEY_RE.test(nk) && !knownTenants.has(nv) && !knownTenants.has(canonicalTenantOf(nv, ctx.tenantAliases)) && EPHEMERAL_HANDLE_KEY_RE.test(nk) && (minted.has(nv) || (nv.length >= 6 && isDynamicResourceIdSegment(nv))) })
  }
  return (Boolean(scoped?.hasConcreteResourceId) && bindsPathScopedHandles()) || bindsSignedDownloadEphemeralControl({ cRaw, rRaw, attackerTenants: attacker, canonTenant: t => canonicalTenantOf(t, ctx.tenantAliases), knownTenants, mintedIds: minted, pathScopesForeignTenant: Boolean(scoped), isOpaqueId: isDynamicResourceIdSegment })
}

/** R4-H-5/R4-H-6 diagnostic: compact, secret-scrubbed summary of why candidate denied controls failed to bind the terminal target. */
export function summarizeCtrlRejectReasons(reasons: readonly string[]): string {
  if (reasons.length === 0) return ''
  const clean = reasons.slice(0, 3).map(r => r.replace(/[\r\n]+/g, ' ').replace(CTRL_REASON_SECRET_RE, '[redacted]').trim().slice(0, 120)).filter(Boolean)
  return clean.length > 0 ? `rejected=[${clean.join('; ')}]` : ''
}

export const MIXED_DUAL_MUTATION_READBACK_HINT = "terminal_impact_unproven: mixed_dual_tenant_mutation_requires_readback — a state-mutating terminal (POST/PUT/PATCH/DELETE) by a multi-tenant persona holding mixed admin/member standing is only a bare 2xx intermediate acknowledgement; cite postChainReadbackExchangeIds with a host-verified post-mutation readback proving the durable cross-tenant effect (ownership/authorization state change or unlocked downstream foreign-tenant access) backed by a clean denied control on the target/downstream resource, or settle with record_coverage(status='ruled_out', proofGapReason='invariant_enforced_hardened') if blocked"

export interface MixedDualReadbackAuditContext {
  postRbCandidateIds: readonly string[]; entriesById: ReadonlyMap<string, HostTranscriptEntry>; preChainControlIds: readonly string[]
  attackerTenants: ReadonlySet<string>; knownTenants: ReadonlySet<string>; mintedIds: ReadonlySet<string>; ctrlCtx: ControlTargetBindingContext; tenantAliases?: Readonly<Record<string, string>>
  terminalCtrl?: HostTranscriptEntry; hasEntryBody: (e: HostTranscriptEntry) => boolean; isStubEntry: (e: HostTranscriptEntry) => boolean
  probeActorOf: (e: HostTranscriptEntry) => string | null; roleOf: (e: HostTranscriptEntry) => string | null; sameCred: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  alias: { canonKey: (h: string | null | undefined) => string | null; handlesOf: (h: string | null | undefined) => string[]; sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean; labelOf: (a: string | null | undefined, rl?: string | null) => string | null }
}

const isFiniteNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isStrictlyAfter = (later: HostTranscriptEntry, earlier: HostTranscriptEntry): boolean => {
  const hasSeq = isFiniteNum(later.seq) && isFiniteNum(earlier.seq), hasTs = isFiniteNum(later.timestampMs) && isFiniteNum(earlier.timestampMs)
  if (hasSeq && later.seq! <= earlier.seq!) return false
  return hasTs ? (later.timestampMs! > earlier.timestampMs! || (later.timestampMs === earlier.timestampMs && hasSeq && later.seq! > earlier.seq!)) : (hasSeq && later.seq! > earlier.seq!)
}

function resolveCanonicalMixedDualProfile(termEx: HostTranscriptEntry, ctx: MixedDualReadbackAuditContext) {
  const actor = ctx.probeActorOf(termEx), key = ctx.alias.canonKey(actor), labelParts = new Set<string>(), structured: Array<{ role: string; tenant: string }> = []
  const baseLabel = ctx.alias.labelOf(actor, termEx.actorRoleLabel); if (baseLabel?.trim()) labelParts.add(baseLabel.trim())
  if (key) for (const e of ctx.entriesById.values()) {
    if (ctx.alias.canonKey(ctx.probeActorOf(e)) !== key) continue
    if (e.actorRoleLabel?.trim()) labelParts.add(e.actorRoleLabel.trim())
    const rawA = e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)
    if (rawA && !rawA.startsWith('cap:')) {
      const er = (e.actorPrivilege ?? e.step.actor.role ?? '').trim().toLowerCase(), et = (e.actorTenant ?? e.step.actor.tenant ?? '').trim().toLowerCase()
      if (er && et && !structured.some(x => x.role === er && x.tenant === et)) structured.push({ role: er, tenant: et })
    }
  }
  const mergedBase = [...labelParts].join('; '), existing = mergedBase ? parsePersonaPrivilegeProfile(actor, null, mergedBase).allTenants : new Set<string>()
  const extra = structured.filter(p => !existing.has(p.tenant)).map(p => `${p.role}@${p.tenant}`)
  const effLabel = extra.length > 0 ? (mergedBase ? `${mergedBase}; ${extra.join(', ')}` : extra.join(', ')) : (mergedBase || null)
  const prof = parsePersonaPrivilegeProfile(actor, ctx.roleOf(termEx), effLabel)
  const anyForbid = Boolean(actor && ctx.alias.handlesOf(actor).some(h => h !== actor && parsePersonaPrivilegeProfile(h, ctx.roleOf(termEx), effLabel).alwaysForbidden))
  return (prof.alwaysForbidden || !anyForbid) ? prof : { ...prof, alwaysForbidden: true, isMixedDual: false }
}

function concreteResourceIdsOf(e: HostTranscriptEntry, tenantSet: ReadonlySet<string>): Set<string> {
  const out = new Set<string>(), eid = e.entityId?.trim().toLowerCase(); if (eid && !tenantSet.has(eid)) out.add(eid)
  const segs = splitCleanPathSegments(e.step.pathAndQuery ?? e.step.route ?? '')
  for (let i = 0; i < segs.length; i++) if (!(i > 0 && TENANT_SCOPE_SEG_RE.test(segs[i - 1]!)) && isDynamicResourceIdSegment(segs[i]!) && !tenantSet.has(segs[i]!)) out.add(segs[i]!)
  return out
}

function hasHostVerifiedMixedDualReadback(termEx: HostTranscriptEntry, adminTenants: ReadonlySet<string>, allActorTenants: ReadonlySet<string>, isCrossTenantCls: boolean, ctx: MixedDualReadbackAuditContext): boolean {
  const known = new Set<string>([...ctx.knownTenants, ...ctx.attackerTenants, ...allActorTenants]), idTenantSet = new Set<string>([...known, ...Object.keys(ctx.tenantAliases ?? {})])
  const markersOf = (e: HostTranscriptEntry) => extractHostTargetMarkers(e, known, x => extractEntryTenantMarkers(x, known), ctx.mintedIds, ctx.tenantAliases)
  const termForeign = new Set([...markersOf(termEx)].filter(t => !adminTenants.has(t))), termIds = concreteResourceIdsOf(termEx, idTenantSet)
  const termCleanPath = cleanExactPath(termEx.step.pathAndQuery ?? termEx.step.route ?? ''), preSet = new Set(ctx.preChainControlIds)
  const ctrlPool = [...new Set([...ctx.preChainControlIds, ...(ctx.terminalCtrl ? [ctx.terminalCtrl.exchangeId] : [])])].map(id => ctx.entriesById.get(id)).filter((c): c is HostTranscriptEntry => Boolean(c))

  for (const id of ctx.postRbCandidateIds) {
    if (preSet.has(id) || id === termEx.exchangeId) continue
    const rb = ctx.entriesById.get(id)
    if (!rb || !is2xxStatus(rb.step.status) || !stepReadsState({ method: rb.step.method.trim(), requestJson: rb.step.requestJson })) continue
    if (!originsAgree(rb, termEx) || !isStrictlyAfter(rb, termEx) || !ctx.hasEntryBody(rb) || ctx.isStubEntry(rb) || isZeroDeltaPostMutationReadback(rb, termEx, ctx.entriesById)) continue
    const rbMarkers = markersOf(rb), rbNonAdmin = [...rbMarkers].filter(t => !adminTenants.has(t))
    if (rbNonAdmin.length === 0 || (isCrossTenantCls && ctx.attackerTenants.size > 0 && [...rbMarkers].every(t => ctx.attackerTenants.has(t)))) continue
    const sameTargetTenant = termForeign.size === 0 || rbNonAdmin.some(t => termForeign.has(t))
    const rbCleanPath = cleanExactPath(rb.step.pathAndQuery ?? rb.step.route ?? '')
    const sharesTree = Boolean(termCleanPath && rbCleanPath && (termCleanPath === rbCleanPath || termCleanPath.startsWith(`${rbCleanPath}/`) || rbCleanPath.startsWith(`${termCleanPath}/`)) && rbCleanPath.split('/').filter(Boolean).length >= 2)
    const rbIds = concreteResourceIdsOf(rb, known)
    const sharesResource = termIds.size > 0 ? [...termIds].some(tid => rbIds.has(tid) || collectJsonLeavesForId(rb.step.json, tid)) : sharesTree
    if (sameTargetTenant && sharesResource) return true
    if ((ctx.sameCred(rb, termEx) || ctx.alias.sameAccount(rb, termEx)) && ctrlPool.some(c =>
      c.exchangeId !== rb.exchangeId && c.exchangeId !== termEx.exchangeId && (c.step.arm === 'control' || c.replayAttempt === 'ablation_control') &&
      (c.step.status === 401 || c.step.status === 403 || c.step.status === 404) && isStrictlyAfter(rb, c) &&
      (c.exchangeId === ctx.terminalCtrl?.exchangeId || ctx.sameCred(c, rb) || ctx.sameCred(c, termEx)) && matchesBoundTerminalControl(c, rb, ctx.ctrlCtx),
    )) return true
  }
  return false
}

/** R4-H-5/R4-H-6 universal persisted-readback invariant for mixed dual-tenant state-mutating terminals. */
export function evaluateMixedDualMutationReadbackGuard(p: {
  termEx: HostTranscriptEntry | undefined; isMixedDualActor: boolean; isCrossTenantCls: boolean; contract: string | null; hasPostMutation: boolean; readbackCheck?: MixedDualReadbackAuditContext
}): string | null {
  if (!p.termEx || stepReadsState({ method: p.termEx.step.method.trim(), requestJson: p.termEx.step.requestJson })) return null
  if (!p.isCrossTenantCls && (p.contract === null || MIXED_DUAL_EXEMPT_CONTRACT_RE.test(p.contract))) return null
  if (p.readbackCheck) {
    const prof = resolveCanonicalMixedDualProfile(p.termEx, p.readbackCheck)
    if (!p.isMixedDualActor && !prof.isMixedDual) return null
    return hasHostVerifiedMixedDualReadback(p.termEx, prof.adminTenants, prof.allTenants, p.isCrossTenantCls, p.readbackCheck) ? null : MIXED_DUAL_MUTATION_READBACK_HINT
  }
  return p.isMixedDualActor && !p.hasPostMutation ? MIXED_DUAL_MUTATION_READBACK_HINT : null
}
const IDENTITY_COLLECTION_SEG_RE = /^(?:users?|members?|memberships?|roles?|permissions?|groups?|teams?)$/, ACCOUNT_SCOPE_SEG_RE = /^accounts?$/, IDENTITY_SUFFIX_SEG_RE = /^(?:roles?|permissions?|memberships?|members?|privileges?|entitlements?|groups?|scopes?|grants?)$/, IDENTITY_NON_ID_SEG_RE = /^(?:invites?|invitations?|search|bulk|batch|import|export|login|logout|register|signup|password|reset|verify|new|count)$/, ROLE_COLL_LAST_RE = /^(?:memberships?|roles?|permissions?|entitlements?|grants?)$/, SELF_PRONOUN_SEG_RE = /^(?:me|my|self|myself|whoami|current|current[_-]?user|currentuser|userinfo)$/, SELF_NOUN_SEG_RE = /^(?:session|sessions|profile|account|user)$/, ROUTE_PREFIX_SEG_RE = /^(?:api|v\d{1,3}(?:\.\d{1,3})?|auth|oauth2?|rest|scim)$/, HEALTH_LAST_SEG_RE = /^_?(?:health|healthz|healthcheck|ready|readyz|readiness|live|livez|liveness|status|ping|version|metrics|heartbeat|docs|api-docs|swagger|swagger-ui|openapi|redoc|jwks|robots|favicon|info|uptime|alive|about|build|manifest|sitemap|spec|schema)$/, HEALTH_ANY_SEG_RE = /^_?(?:health|healthz|healthcheck|readyz|livez|metrics|\.well-known|api-docs|swagger(?:-ui)?|openapi|redoc)$/, ROLE_MINT_CLASS_RE = /^(?:privilege_escalation|bfla|authz_escalation|broken_access_control|auth_bypass|authentication_bypass|authz_bypass|authorization_bypass|access_control_bypass|rbac_bypass|role_escalation)$/, ANON_ACT_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest|public|none)$/i, FMT_EXT_RE = /\.(?:json|xml|txt|html|yaml|yml|csv)$/
export const ROLE_MUTATION_PROTECTED_EFFECT_HINT = 'role_mutation_requires_protected_effect: mutating a user/role/membership record verified only via self-profile readback (/me, /users/:id) is an intermediate privilege mint — chain a downstream hop or post-chain readback using the elevated session on a distinct privileged endpoint (with a pre-escalation 401/403 control on that endpoint).'
/** Canonical lowercase path segments: scheme/authority/query/hash stripped, percent-decoded (<= 3 rounds, fail-closed on over-encoding/NUL/root-escape), `\` -> `/`, matrix params and `.` dropped, `..` resolved. */ export function canonicalPathSegments(rawPath: string | null | undefined): string[] | null { let p = (rawPath ?? '').replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/, 1)[0]!; for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(p); i++) { try { p = decodeURIComponent(p) } catch { return null } } if (/%[0-9a-f]{2}/i.test(p) || p.includes('\0')) return null; const out: string[] = []; for (const seg of p.replace(/\\/g, '/').toLowerCase().split('/')) { const s = seg.split(';', 1)[0]!.trim(); if (!s || s === '.') continue; if (s === '..') { if (out.length === 0) return null; out.pop() } else out.push(s) } return out }
const stripExt = (s: string): string => s.replace(FMT_EXT_RE, ''), parsedJsonOf = (e: HostTranscriptEntry): unknown => { if (e.step.json !== undefined) return e.step.json; const t = typeof e.step.body === 'string' ? e.step.body.trim() : ''; if (t && /^[\[{]/.test(t)) { try { return JSON.parse(t) } catch { return undefined } } return undefined }, isTrivialBody = (e: HostTranscriptEntry): boolean => { const j = parsedJsonOf(e), raw = (typeof e.step.body === 'string' ? e.step.body : '').trim(); if (j === undefined) return !raw || /^(?:ok|true|success|accepted|done|null|\{\}|\[\])$/i.test(raw); if (j === null || typeof j !== 'object') return typeof j !== 'string' || !j.trim() || /^(?:ok|true|success|accepted|done)$/i.test(j.trim()); if (Array.isArray(j)) return j.length === 0; const obj = j as Record<string, unknown>, ks = Object.keys(obj); return ks.length === 0 || obj.ok === false || obj.success === false || typeof obj.error === 'string' || ks.every(k => /^(?:ok|success|status|message|result)$/i.test(k) && (typeof obj[k] === 'boolean' || /^(?:ok|true|success|accepted|done)$/i.test(String(obj[k] ?? '').trim()))) }, isAuthEntry = (e: HostTranscriptEntry, p: RoleMutationProtectedEffectContext): boolean => { if (p.isAuthenticated) return p.isAuthenticated(e); const raw = (e.actorPersona !== undefined ? e.actorPersona : e.step.actor.handle)?.trim() ?? ''; return Boolean(raw) && !ANON_ACT_RE.test(raw) && ((e.step.actor.auth as string | undefined) !== 'none' || raw.startsWith('cap:')) }, segsOf = (e: HostTranscriptEntry): string[] | null => canonicalPathSegments(e.step.pathAndQuery ?? e.step.route), isSelfIdentityPath = (segs: readonly string[]): boolean => { const ns = segs.map(stripExt), core = ns.filter(s => !ROUTE_PREFIX_SEG_RE.test(s)); return core.length === 0 || ns.some(s => SELF_PRONOUN_SEG_RE.test(s)) || core.every(s => SELF_NOUN_SEG_RE.test(s)) }, isSelfOrHealthPath = (segs: readonly string[]): boolean => { const ns = segs.map(stripExt); return isSelfIdentityPath(segs) || ns.some(s => HEALTH_ANY_SEG_RE.test(s)) || HEALTH_LAST_SEG_RE.test(ns[ns.length - 1] ?? '') }, targetsSameIdentityRecord = (segs: readonly string[], rec: { base: string; id: string }): boolean => { const joined = segs.join('/'); if (joined === rec.base || joined.startsWith(`${rec.base}/`)) return true; if (!rec.id) return identityRecordOf(segs) !== null || ROLE_COLL_LAST_RE.test(stripExt(segs[segs.length - 1] ?? '')); return identityRecordOf(segs)?.id === rec.id || segs.some((s, i) => i + 1 < segs.length && (IDENTITY_COLLECTION_SEG_RE.test(s) || ACCOUNT_SCOPE_SEG_RE.test(s)) && stripExt(segs[i + 1]!) === rec.id) }, responseTextOf = (e: HostTranscriptEntry): string => (e.step.json !== undefined ? JSON.stringify(e.step.json) : (typeof e.step.body === 'string' ? e.step.body : '')), isMissingParamDenial = (e: HostTranscriptEntry): boolean => MISSING_PARAM_ERROR_RE.test(responseTextOf(e)), endpointKeyOf = (e: HostTranscriptEntry, segs: readonly string[]): string => `${e.step.method.trim().toUpperCase()} /${segs.join('/')}?${canonicalNonAuthQuery(e.step.pathAndQuery ?? e.step.route ?? '')}`
/** Identity record (`base` path through the record ID, plus the ID) addressed by canonical segments, or null for non-identity routes. */ export function identityRecordOf(segs: readonly string[]): { base: string; id: string } | null { for (let i = 0; i + 1 < segs.length; i++) { const noun = segs[i]!, id = stripExt(segs[i + 1]!), rest = segs.slice(i + 2), isColl = IDENTITY_COLLECTION_SEG_RE.test(noun), isGrp = /^(?:groups?|teams?)$/.test(noun); if ((!isColl && !ACCOUNT_SCOPE_SEG_RE.test(noun)) || !id || IDENTITY_COLLECTION_SEG_RE.test(id) || IDENTITY_SUFFIX_SEG_RE.test(id) || IDENTITY_NON_ID_SEG_RE.test(id)) continue; if ((isColl && (!isGrp || rest.length > 0) && rest.length === 0) || (rest.length <= 2 && IDENTITY_SUFFIX_SEG_RE.test(stripExt(rest[0] ?? '')))) return { base: segs.slice(0, i + 2).join('/'), id } } return null }
export interface RoleMutationProtectedEffectContext { termEx: HostTranscriptEntry | undefined; normCls: string; contract: string | null; postRbIds: readonly string[]; preChainControlIds: readonly string[]; chainExchangeIds: readonly string[]; entriesById: ReadonlyMap<string, HostTranscriptEntry>; hasEntryBody: (e: HostTranscriptEntry) => boolean; isStubEntry: (e: HostTranscriptEntry) => boolean; sameActor: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean; isAuthenticated?: (e: HostTranscriptEntry) => boolean }
const isSelfLinkedRecord = (actorEx: HostTranscriptEntry, recId: string, allEntries: readonly HostTranscriptEntry[], p: RoleMutationProtectedEffectContext): boolean => Boolean(recId) && (SELF_PRONOUN_SEG_RE.test(recId) || [actorEx.actorPersona, actorEx.step.actor.handle].some(h => h?.trim().toLowerCase() === recId) || allEntries.some(e => { const segs = segsOf(e); return Boolean(segs) && is2xxStatus(e.step.status) && isSelfIdentityPath(segs!) && isAuthEntry(e, p) && p.sameActor(e, actorEx) && collectJsonLeavesForId(parsedJsonOf(e), recId) })), isProtectedEffectExercise = (rb: HostTranscriptEntry | undefined, t: HostTranscriptEntry, rec: { base: string; id: string }, ctrlPool: readonly HostTranscriptEntry[], allEntries: readonly HostTranscriptEntry[], preSet: ReadonlySet<string>, p: RoleMutationProtectedEffectContext): boolean => { const segs = rb ? segsOf(rb) : null; if (!rb || !segs || rb.exchangeId === t.exchangeId || preSet.has(rb.exchangeId) || rb.step.arm === 'control' || rb.replayAttempt === 'ablation_control' || /^(?:HEAD|OPTIONS)$/i.test(rb.step.method.trim()) || !is2xxStatus(rb.step.status) || !isStrictlyAfter(rb, t) || !originsAgree(rb, t) || !isAuthEntry(rb, p) || !(isAuthEntry(t, p) ? p.sameActor(rb, t) : isSelfLinkedRecord(rb, rec.id, allEntries, p)) || !p.hasEntryBody(rb) || p.isStubEntry(rb) || isTrivialBody(rb) || isZeroDeltaPostMutationReadback(rb, t, p.entriesById) || isSelfOrHealthPath(segs) || isCredentialIssuanceSegments(segs) || targetsSameIdentityRecord(segs, rec)) return false; const key = endpointKeyOf(rb, segs); return ctrlPool.some(c => { const cSegs = segsOf(c); return Boolean(cSegs) && c.exchangeId !== rb.exchangeId && c.exchangeId !== t.exchangeId && (c.step.status === 401 || c.step.status === 403) && (c.step.arm === 'control' || c.replayAttempt === 'ablation_control') && c.cleanSession !== false && isStrictlyAfter(t, c) && originsAgree(c, rb) && originsAgree(c, t) && !isMissingParamDenial(c) && endpointKeyOf(c, cSegs!) === key && isAuthEntry(c, p) && p.sameActor(c, rb) }) }, observedReadKey = (e: HostTranscriptEntry, recId: string): string | null => { const segs = segsOf(e); return segs && is2xxStatus(e.step.status) && stepReadsState(e.step) && identityRecordOf(segs)?.id === recId ? endpointKeyOf(e, segs) : null }, isIndependentlyObservedThirdPartyMutation = (t: HostTranscriptEntry, recId: string, pool: readonly HostTranscriptEntry[], allEntries: readonly HostTranscriptEntry[], p: RoleMutationProtectedEffectContext): boolean => Boolean(recId) && !isSelfLinkedRecord(t, recId, allEntries, p) && pool.some(rb => { const key = observedReadKey(rb, recId); return Boolean(key) && isStrictlyAfter(rb, t) && originsAgree(rb, t) && isAuthEntry(rb, p) && !p.sameActor(rb, t) && p.hasEntryBody(rb) && !p.isStubEntry(rb) && !isTrivialBody(rb) && !isZeroDeltaPostMutationReadback(rb, t, p.entriesById) && pool.some(bl => bl.exchangeId !== rb.exchangeId && (bl.step.arm === 'control' || bl.replayAttempt === 'ablation_control') && isStrictlyAfter(t, bl) && originsAgree(bl, rb) && isAuthEntry(bl, p) && p.sameActor(bl, rb) && observedReadKey(bl, recId) === key && responseTextOf(bl) !== responseTextOf(rb)) })
/** R4-H-5/R4-H-6 universal role-mint invariant: a state-mutating access-control terminal (or upstream role-mutation ancestor followed only by credential issuance/listing at the terminal) on a user/member/role/membership identity record is an intermediate privilege mint — it confirms only with a host-verified {@link isProtectedEffectExercise} in `postChainReadbackExchangeIds` or an independently observed third-party mutation. */ export function evaluateRoleMutationProtectedEffectGuard(p: RoleMutationProtectedEffectContext): string | null { const t = p.termEx; if (!t || (!ROLE_MINT_CLASS_RE.test(p.normCls.trim().toLowerCase()) && p.contract !== 'access_control')) return null; const classify = (e: HostTranscriptEntry): { base: string; id: string } | null => { if (stepReadsState({ method: e.step.method.trim(), requestJson: e.step.requestJson })) return null; const raw = e.step.pathAndQuery ?? e.step.route, segs = canonicalPathSegments(raw) ?? splitCleanPathSegments(raw); return identityRecordOf(segs) ?? (segs.length > 0 && (ROLE_COLL_LAST_RE.test(stripExt(segs[segs.length - 1]!)) || isSelfIdentityPath(segs) || (segs.length >= 2 && /^(?:groups?|teams?)$/.test(segs[segs.length - 2]!) && /^(?:users?|members?)$/.test(stripExt(segs[segs.length - 1]!)))) ? { base: segs.join('/'), id: '' } : null) }; const chainEntries = [...new Set(p.chainExchangeIds)].map(id => p.entriesById.get(id)).filter((e): e is HostTranscriptEntry => Boolean(e)), anchor = resolveRoleMutationAnchor({ termEx: t, chainEntries, segsOf, classifyRoleMutation: classify, isStrictlyAfter, is2xx: is2xxStatus, isNonProtectedDownstream: (s, r) => isCredentialIssuanceSegments(s) || isSelfOrHealthPath(s) || targetsSameIdentityRecord(s, r) }); if (!anchor) return null; const { mutEx: m, rec, includeTermInHint } = anchor, preSet = new Set(p.preChainControlIds), ctrlPool = [...new Set([...p.chainExchangeIds, ...p.preChainControlIds])].map(id => p.entriesById.get(id)).filter((e): e is HostTranscriptEntry => Boolean(e)), pool = [...new Set([...p.chainExchangeIds, ...p.preChainControlIds, ...p.postRbIds])].map(id => p.entriesById.get(id)).filter((e): e is HostTranscriptEntry => Boolean(e)), allEntries = [...p.entriesById.values()]; return isIndependentlyObservedThirdPartyMutation(m, rec.id, pool, allEntries, p) || p.postRbIds.some(id => isProtectedEffectExercise(p.entriesById.get(id), m, rec, ctrlPool, allEntries, preSet, p)) ? null : withDeniedControlRetryHint(ROLE_MUTATION_PROTECTED_EFFECT_HINT, collectDeniedResourceControlTargets({ citedReadbacks: [...(includeTermInHint ? [t] : []), ...p.postRbIds.map(id => p.entriesById.get(id))], controlPool: ctrlPool, segsOf, isEligibleControl: (c, cSegs) => c.exchangeId !== m.exchangeId && c.exchangeId !== t.exchangeId && isStrictlyAfter(m, c) && originsAgree(c, m) && !isMissingParamDenial(c) && isAuthEntry(c, p) && (!isAuthEntry(m, p) || p.sameActor(c, m)) && !isSelfOrHealthPath(cSegs) && !targetsSameIdentityRecord(cSegs, rec) })) } // R3-05 #31: credential/token/key/session mints (at post-readback or terminal hop) never count as the protected effect; the hint names an already-denied non-credential control to re-exercise
