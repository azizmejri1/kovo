/**
 * Recall v11 — Host Auto-Choreography for Missing Controls & K3 Capability-Lattice Witnesses.
 *
 * Protocol-agnostic (REST, tRPC GET/POST, GraphQL query/mutation, Next.js Server Actions, JSON-RPC)
 * control choreography invoked by `HostTranscriptAdjudicator` when the untouched pure confirmation
 * kernel rejects with a typed `MissingFactSlot`:
 *   - `privileged_control`: replays exact target under privileged same-tenant persona -> probe -> `anon`.
 *   - `victim_anchor`: replays exact target under victim owner persona -> probe -> `anon`.
 *   - `attacker_baseline`: replays canonical unfiltered collection read under victim owner -> attacker
 *     (with attacker's own tenant context when tenant-parameterized) -> target probe -> `anon`.
 *   - `role_restriction_premise`: runs K3 Observed Capability-Lattice Witness Discovery across up to 3
 *     candidate privileged same-tenant operations (`org_a_owner` 2xx vs `org_a_member` 401/403 + replay
 *     stability check) so `capability-lattice.ts` proves `p_low ≺ p_priv` with ZERO lexical shortcuts.
 *   - `anon_denied_control`: replays exact target under `anon`.
 *
 * Fail-closed by construction:
 *   - Never synthesizes or weakens any confirmation-kernel premise or invariant.
 *   - Personas are strictly host-resolved from the vault (`ResolvedPersona`).
 *   - Every choreographed exchange is recorded into the HMAC-signed `HostFactLog` before re-adjudication.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { resolveCanonicalArm, type HostExchangeFact, type HostFactLog } from '../../host-fact-log.ts'
import {
  buildEvidenceFactGraph,
  type HostCanaryMintRecord,
  type IntraTenantRolePremise,
  type RawFactExchangeInput,
} from '../../kernel/index.ts'
import { assessCapabilityDominance, buildCapabilityLattice } from '../../kernel/support/capability-lattice.ts'
import { decodeProtocolRequest, decodeProtocolResponse, type DecodedRequest } from '../../protocol/operation-ir.ts'
import type {
  AdjudicateTranscriptInput, ExperimentArm, ExperimentArmRole, MissingFactSlot, TranscriptAdjudicationOutcome,
} from '../adjudicator/transcript-adjudicator.ts'
import { parseJsonSafe, type V11IntraTenantRbacClaim, type V11OracleClaim } from '../adjudicator/v11-claim-adjudicator.ts'
import { isCleanEmptyQueryGet } from './live-tenancy-baseline-helpers.ts'

export const KOVO_V11_CONTROL_CHOREOGRAPHY_ENV = 'KOVO_V11_CONTROL_CHOREOGRAPHY'

/** Default-OFF (Live Public + UI Dogfood Gate): only `1|true|on|yes` enables host control choreography on live plans. */
export function isV11ControlChoreographyEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  return ['1', 'true', 'on', 'yes'].includes((env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV] ?? '').trim().toLowerCase())
}

export interface ChoreographRequest {
  readonly role: ExperimentArmRole
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}

export interface ChoreographResponse {
  readonly exchangeId: string
  readonly status: number
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly json?: unknown
}

/** Persona-brokered send callback; if the caller did not already record the exchange into `factLog`, choreography records it. */
export type ChoreographSendAsPersona = (persona: string, req: ChoreographRequest) => Promise<ChoreographResponse>

/** Thrown by a live sender when the host broker declined the send (scope / persona-origin policy / quarantined host): step skipped fail-closed. */
export class ChoreographStepUnsent extends Error {
  readonly code: string
  constructor(code: string) { super(`choreography step unsent: ${code}`); this.name = 'ChoreographStepUnsent'; this.code = code }
}

export interface ChoreographMissingControlsInput {
  readonly slot: MissingFactSlot
  readonly oracleId: string
  readonly rejectedBy?: string | null
  readonly factLog: HostFactLog
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminalExchangeId: string
  readonly ownerExchangeId?: string
  readonly controlExchangeId?: string
  readonly sendAsPersona: ChoreographSendAsPersona
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  /** Optional host-catalog privileged operations to probe as K3 witnesses (bounded to 3). */
  readonly privilegedWitnessCandidates?: readonly ExperimentArm[]
  /** Optional clean unfiltered collection reads for K1 attacker-baseline choreography. */
  readonly baselineCollectionCandidates?: readonly ExperimentArm[]
  /** Remaining exchange budget for this pass (default 16, capped at `MAX_CONTROL_CHOREOGRAPHY_EXCHANGES`). */
  readonly maxExchanges?: number
}

export interface ChoreographMissingControlsResult {
  readonly choreographed: boolean
  readonly steps: readonly string[]
  readonly exchangesSent: number
  readonly skipReason: string | null
  readonly terminalExchangeId?: string
  readonly ownerExchangeId?: string
  readonly controlExchangeId?: string
  readonly witnessExchangeIds: readonly string[]
  readonly latticeDominanceObserved: boolean
  readonly observedDominantPersona?: string
}

const MAX_CONTROL_CHOREOGRAPHY_EXCHANGES = 16
const MAX_WITNESS_CANDIDATES = 3
const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0, readonly: 0, viewer: 0, member: 1, user: 1, editor: 2, manager: 2, billing: 2, admin: 3, owner: 4, superadmin: 5,
})
const PUBLIC_TENANTS: ReadonlySet<string> = new Set([
  '', 'anon', 'anonymous', 'public', 'unauthenticated', 'unresolved', 'unknown', 'none', 'null',
])
const STRIPPED_REPLAY_HEADERS: ReadonlySet<string> = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'content-length', 'host', 'x-api-key',
])
const TENANT_ARG_KEY_RE = /^(?:org|org_?id|organization|organization_?id|tenant|tenant_?id|workspace|workspace_?id|account|account_?id)$/i
const HOST_MARKER_GLOBAL_RE = /\b(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}\b/g
const SUPPORTED_SLOTS: ReadonlySet<MissingFactSlot> = new Set([
  'privileged_control', 'victim_anchor', 'attacker_baseline', 'role_restriction_premise', 'anon_denied_control',
])

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isAnonHandle = (s: string | null | undefined): boolean => { const v = norm(s); return v === '' || v === 'anon' || v === 'anonymous' }
const isNamedTenant = (t: string | null | undefined): boolean => { const v = norm(t); return v.length > 0 && !PUBLIC_TENANTS.has(v) }
const rankOf = (p: ResolvedPersona | undefined): number => ROLE_RANK[norm(p?.privilege ?? null)] ?? -1
const tenantOf = (p: ResolvedPersona | undefined): string => norm(p?.tenantRef ?? null)
const basePathOf = (raw: string): string => ((raw.split(/[?#]/)[0] ?? '/').replace(/\/+$/, '') || '/')

/** Combine `path` and optional `query` map into a single `pathAndQuery` string without duplicating `?`. */
export function mergePathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  if (!query || Object.keys(query).length === 0) return path
  const hashIdx = path.indexOf('#')
  const hash = hashIdx >= 0 ? path.slice(hashIdx) : ''
  const withoutHash = hashIdx >= 0 ? path.slice(0, hashIdx) : path
  const qIdx = withoutHash.indexOf('?')
  const base = qIdx >= 0 ? withoutHash.slice(0, qIdx) : withoutHash
  const params = new URLSearchParams(qIdx >= 0 ? withoutHash.slice(qIdx + 1) : '')
  for (const [k, v] of Object.entries(query)) params.set(k, v)
  const qs = params.toString()
  return `${base}${qs ? `?${qs}` : ''}${hash}`
}

function parentPathOf(rawPath: string): string | null {
  const segs = basePathOf(rawPath).split('/').filter(Boolean)
  return segs.length > 1 ? `/${segs.slice(0, -1).join('/')}` : null
}

function sanitizeReplayHeaders(raw: Readonly<Record<string, string>> | undefined, method: string, hasBody: boolean): Record<string, string> {
  const out: Record<string, string> = {}
  const isGet = method.toUpperCase() === 'GET' || method.toUpperCase() === 'HEAD'
  for (const [k, v] of Object.entries(raw ?? {})) {
    const kl = k.trim().toLowerCase()
    if (!kl || STRIPPED_REPLAY_HEADERS.has(kl) || (isGet && (kl === 'content-type' || kl === 'range'))) continue
    out[k] = v
  }
  if (!isGet && hasBody && !Object.keys(out).some(k => k.toLowerCase() === 'content-type')) out['content-type'] = 'application/json'
  return out
}

function decodeFact(f: HostExchangeFact): DecodedRequest {
  return decodeProtocolRequest({
    origin: f.origin, method: f.method, path: f.pathAndQuery, headers: f.requestHeaders,
    ...(f.rawRequestBody !== null ? { body: f.rawRequestBody } : {}),
  })
}

function requestFromFact(f: HostExchangeFact, role: ExperimentArmRole, stripMarkers = false): ChoreographRequest {
  const method = f.method.toUpperCase()
  const rawBody = f.rawRequestBody !== null
    ? (stripMarkers ? f.rawRequestBody.replace(HOST_MARKER_GLOBAL_RE, 'kovo-ctrl-baseline') : f.rawRequestBody)
    : undefined
  return {
    role,
    origin: f.origin,
    method,
    path: f.pathAndQuery,
    headers: sanitizeReplayHeaders(f.requestHeaders, method, rawBody !== undefined && rawBody.trim().startsWith('{')),
    ...(rawBody !== undefined ? { body: rawBody } : {}),
  }
}

function requestFromArm(arm: ExperimentArm, role: ExperimentArmRole): ChoreographRequest {
  const method = arm.method.toUpperCase()
  const path = mergePathAndQuery(arm.path, arm.query)
  const hasJsonBody = arm.body !== undefined && arm.body.trim().startsWith('{')
  return {
    role,
    origin: arm.origin,
    method,
    path,
    headers: sanitizeReplayHeaders(arm.headers, method, hasJsonBody),
    ...(arm.body !== undefined ? { body: arm.body } : {}),
  }
}

function rewriteTenantInValue(node: unknown, fromTenant: string, toTenant: string, depth = 0): unknown {
  if (depth > 6 || node === null || node === undefined || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(item => rewriteTenantInValue(item, fromTenant, toTenant, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (typeof v === 'string' && TENANT_ARG_KEY_RE.test(k) && norm(v) === fromTenant) out[k] = toTenant
    else out[k] = rewriteTenantInValue(v, fromTenant, toTenant, depth + 1)
  }
  return out
}

/** Rewrite tenant-scoped parameters (GraphQL variables, tRPC `?input=`, JSON body) from `fromTenant` to `toTenant`. */
function rewriteTenantContext(req: ChoreographRequest, fromTenant: string, toTenant: string): ChoreographRequest {
  if (!fromTenant || !toTenant || fromTenant === toTenant) return req
  let nextPath = req.path
  const qIdx = req.path.indexOf('?')
  if (qIdx >= 0) {
    const base = req.path.slice(0, qIdx)
    const params = new URLSearchParams(req.path.slice(qIdx + 1))
    let changed = false
    for (const [k, v] of [...params.entries()]) {
      if (k === 'input') {
        const parsed = parseJsonSafe(v)
        if (parsed !== undefined) {
          const rewritten = JSON.stringify(rewriteTenantInValue(parsed, fromTenant, toTenant))
          if (rewritten !== v) { params.set(k, rewritten); changed = true }
        }
      } else if (TENANT_ARG_KEY_RE.test(k) && norm(v) === fromTenant) {
        params.set(k, toTenant); changed = true
      }
    }
    if (changed) nextPath = `${base}?${params.toString()}`
  }
  let nextBody = req.body
  if (req.body !== undefined) {
    const parsed = parseJsonSafe(req.body)
    if (parsed !== undefined) nextBody = JSON.stringify(rewriteTenantInValue(parsed, fromTenant, toTenant))
  }
  return { ...req, path: nextPath, ...(nextBody !== undefined ? { body: nextBody } : {}) }
}

function findSameTenantPeers(personas: ReadonlyMap<string, ResolvedPersona>, probePersona: string): ResolvedPersona[] {
  const probe = personas.get(probePersona)
  const pTenant = tenantOf(probe), pRank = rankOf(probe)
  if (!isNamedTenant(pTenant)) return []
  const peers: ResolvedPersona[] = []
  const seen = new Set<string>()
  for (const [handle, rec] of personas) {
    const key = norm(rec.handle || handle)
    if (seen.has(key) || isAnonHandle(key) || key === norm(probePersona)) continue
    seen.add(key)
    if (tenantOf(rec) !== pTenant) continue
    const r = rankOf(rec)
    // Skip peers with a strictly lower known lexical rank; keep higher known ranks AND all opaque roles (`r < 0`).
    if (pRank >= 0 && r >= 0 && r <= pRank) continue
    peers.push(rec)
  }
  return peers.sort((a, b) => rankOf(b) - rankOf(a))
}

function findCrossTenantVictim(
  personas: ReadonlyMap<string, ResolvedPersona>,
  probePersona: string,
  hostMintLedger?: readonly HostCanaryMintRecord[],
  factLog?: HostFactLog,
  ownerExchangeId?: string,
): ResolvedPersona | null {
  const probeTenant = tenantOf(personas.get(probePersona))
  if (ownerExchangeId && factLog) {
    const ownerFact = factLog.getExchange(ownerExchangeId)
    const rec = ownerFact?.actor ? personas.get(ownerFact.actor) : undefined
    if (rec && !isAnonHandle(rec.handle) && isNamedTenant(tenantOf(rec)) && tenantOf(rec) !== probeTenant) return rec
  }
  for (const m of hostMintLedger ?? []) {
    if ((m.purpose === 'victim_seed' || m.purpose === 'victim_baseline_id') && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== probeTenant) {
      const rec = personas.get(m.ownerPersona)
      if (rec && !isAnonHandle(rec.handle)) return rec
    }
  }
  const cands: ResolvedPersona[] = []
  for (const rec of personas.values()) {
    if (isAnonHandle(rec.handle) || norm(rec.handle) === norm(probePersona)) continue
    if (!isNamedTenant(tenantOf(rec)) || (probeTenant && tenantOf(rec) === probeTenant)) continue
    cands.push(rec)
  }
  return cands.sort((a, b) => rankOf(b) - rankOf(a))[0] ?? null
}

function hasDominanceInFactLog(
  factLog: HostFactLog,
  personas: ReadonlyMap<string, ResolvedPersona>,
  tenant: string,
  inferior: string,
  superior: string,
): boolean {
  const raw: RawFactExchangeInput[] = factLog.orderedExchanges().map(f => {
    const pRec = f.actor ? personas.get(f.actor) : undefined
    const reqJson = parseJsonSafe(f.rawRequestBody)
    const resJson = parseJsonSafe(f.rawResponseBody)
    return {
      exchangeId: f.exchangeId, seq: f.seq, timestampMs: f.timestampMs ?? null, origin: f.origin, method: f.method,
      pathAndQuery: f.pathAndQuery, actorPersona: f.actor,
      tenant: f.actorTenant ?? pRec?.tenantRef ?? null,
      role: (typeof pRec?.privilege === 'string' && pRec.privilege.trim()) ? pRec.privilege : f.actorRole,
      status: f.status, requestHeaders: f.requestHeaders, requestBody: f.rawRequestBody,
      ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      responseHeaders: f.responseHeaders, responseBody: f.rawResponseBody,
      ...(resJson !== undefined ? { responseJson: resJson } : {}),
    }
  })
  const graph = buildEvidenceFactGraph({ exchanges: raw })
  const lattice = buildCapabilityLattice(graph.exchanges)
  return assessCapabilityDominance(lattice, tenant, inferior, superior)
}

function collectWitnessCandidates(
  factLog: HostFactLog,
  termFact: HostExchangeFact,
  termDecoded: DecodedRequest,
  explicit?: readonly ExperimentArm[],
): ChoreographRequest[] {
  const out: ChoreographRequest[] = []
  const seen = new Set<string>()
  const originLc = norm(termFact.origin)
  const add = (req: ChoreographRequest): void => {
    if (out.length >= MAX_WITNESS_CANDIDATES || norm(req.origin) !== originLc) return
    const dec = decodeProtocolRequest({
      origin: req.origin, method: req.method, path: req.path, headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    if (dec.operationKey === termDecoded.operationKey) return
    const key = `${dec.operationKey}|${req.path}|${req.body ?? ''}`
    if (seen.has(key)) return
    seen.add(key)
    out.push(req)
  }
  for (const arm of explicit ?? []) add(requestFromArm(arm, 'privileged_control'))
  // Harvest same-origin READ operations already observed in the run's exchange catalog (never auto-replay mutations).
  for (const f of factLog.orderedExchanges()) {
    if (out.length >= MAX_WITNESS_CANDIDATES) break
    if (f.exchangeId === termFact.exchangeId || norm(f.origin) !== originLc) continue
    const dec = decodeFact(f)
    if (!dec.isReadOperation) continue
    add(requestFromFact(f, 'privileged_control', true))
  }
  return out
}

function resolveCanonicalBaselineArm(
  factLog: HostFactLog,
  termFact: HostExchangeFact,
  termDecoded: DecodedRequest,
  ownerExchangeId: string | undefined,
  explicit?: readonly ExperimentArm[],
): ChoreographRequest | null {
  const originLc = norm(termFact.origin)
  const isCleanCollectionReq = (req: ChoreographRequest): boolean => {
    if (norm(req.origin) !== originLc) return false
    return isCleanEmptyQueryGet({
      method: req.method, path: req.path, requestHeaders: req.headers,
      ...(req.body !== undefined ? { requestBody: req.body } : {}),
    })
  }
  for (const arm of explicit ?? []) {
    const req = requestFromArm(arm, 'attacker_baseline')
    const dec = decodeProtocolRequest({ origin: req.origin, method: req.method, path: req.path, headers: req.headers, ...(req.body !== undefined ? { body: req.body } : {}) })
    if (dec.transport === termDecoded.transport && isCleanCollectionReq(req)) return req
  }
  for (const arm of explicit ?? []) {
    const req = requestFromArm(arm, 'attacker_baseline')
    if (isCleanCollectionReq(req)) return req
  }
  const ownerFact = ownerExchangeId ? factLog.getExchange(ownerExchangeId) : undefined
  if (ownerFact && ownerFact.exchangeId !== termFact.exchangeId) {
    const req = requestFromFact(ownerFact, 'attacker_baseline', true)
    if (isCleanCollectionReq(req)) return req
  }
  for (const f of [...factLog.orderedExchanges()].reverse()) {
    if (f.exchangeId === termFact.exchangeId || norm(f.origin) !== originLc) continue
    const dec = decodeFact(f)
    if (dec.transport !== termDecoded.transport || !dec.isReadOperation) continue
    const req = requestFromFact(f, 'attacker_baseline', true)
    if (isCleanCollectionReq(req)) return req
  }
  if (termDecoded.transport === 'rest' && termDecoded.isReadOperation) {
    const parent = parentPathOf(termFact.pathAndQuery)
    if (parent && parent !== basePathOf(termFact.pathAndQuery)) {
      return { role: 'attacker_baseline', origin: termFact.origin, method: 'GET', path: parent, headers: sanitizeReplayHeaders(termFact.requestHeaders, 'GET', false) }
    }
  }
  return null
}

function matchesAnyPremise(premises: readonly IntraTenantRolePremise[] | undefined, decoded: DecodedRequest): boolean {
  return Boolean(premises?.some(p => p.hostVerified === true && (
    p.operationKey === decoded.operationKey
    || (p.opId !== undefined && p.opId === decoded.opId)
    || (decoded.transport === 'trpc' && p.operationKey.includes(decoded.opId.replace(/^trpc:/, '')))
    || (decoded.transport === 'graphql' && p.operationKey.includes(decoded.opId))
  )))
}

interface DispatchedStep {
  readonly exchangeId: string
  readonly status: number
  readonly ok: boolean
  readonly denied: boolean
  readonly substantive: boolean
}

/**
 * Execute one bounded, protocol-agnostic auto-choreography pass for a typed kernel `MissingFactSlot`,
 * recording every host-brokered exchange into `factLog` in strict kernel chronological order so the
 * caller can re-invoke the untouched pure confirmation kernel.
 */
export async function choreographMissingControls(input: ChoreographMissingControlsInput): Promise<ChoreographMissingControlsResult> {
  const empty = (skipReason: string): ChoreographMissingControlsResult => ({
    choreographed: false, steps: [], exchangesSent: 0, skipReason, witnessExchangeIds: [], latticeDominanceObserved: false,
  })
  if (!SUPPORTED_SLOTS.has(input.slot)) return empty(`unsupported_slot:${input.slot}`)
  const termFact = input.factLog.getExchange(input.terminalExchangeId)
  if (!termFact || isAnonHandle(termFact.actor)) return empty('missing_or_anon_terminal')

  const probePersona = termFact.actor!
  const probeRec = input.personas.get(probePersona)
  const probeTenant = tenantOf(probeRec) || norm(termFact.actorTenant)
  const termDecoded = decodeFact(termFact)
  const budget = Math.max(1, Math.min(MAX_CONTROL_CHOREOGRAPHY_EXCHANGES, Math.floor(input.maxExchanges ?? MAX_CONTROL_CHOREOGRAPHY_EXCHANGES)))

  const steps: string[] = []
  const witnessExchangeIds: string[] = []
  let exchangesSent = 0
  let nextTerminalId: string | undefined
  let nextOwnerId: string | undefined = input.ownerExchangeId
  let nextControlId: string | undefined = input.controlExchangeId
  let latticeDominanceObserved = false
  let observedDominantPersona: string | undefined

  const dispatch = async (label: string, persona: string, req: ChoreographRequest): Promise<DispatchedStep | null> => {
    if (exchangesSent >= budget) return null
    exchangesSent += 1
    let res: ChoreographResponse
    try { res = await input.sendAsPersona(persona, req) } catch (err) {
      if (!(err instanceof ChoreographStepUnsent)) throw err
      steps.push(`${label}_unsent:${persona}:${req.method}`); return null
    }
    const pRec = isAnonHandle(persona) ? undefined : input.personas.get(persona)
    const pathAndQuery = mergePathAndQuery(req.path, req.query)
    const rawResponseBody = res.body ?? (res.json !== undefined ? JSON.stringify(res.json) : null)
    const factArm = req.role === 'victim_setup' ? 'setup'
      : (req.role === 'probe' || req.role === 'attacker_baseline' ? 'probe' : 'control')
    if (!input.factLog.getExchange(res.exchangeId)) {
      input.factLog.recordExchange({
        exchangeId: res.exchangeId,
        origin: req.origin,
        method: req.method,
        pathAndQuery,
        status: res.status,
        requestHeaders: req.headers ?? {},
        rawRequestBody: req.body ?? null,
        responseHeaders: res.headers ?? {},
        rawResponseBody,
        actor: isAnonHandle(persona) ? null : persona,
        ...(pRec?.tenantRef ? { actorTenant: pRec.tenantRef } : {}),
        ...(pRec?.privilege ? { actorRole: pRec.privilege as HostExchangeFact['actorRole'] } : {}),
        arm: factArm,
      })
    }
    const recorded = input.factLog.getExchange(res.exchangeId)
    const effectiveRespBody = recorded?.rawResponseBody ?? rawResponseBody
    const effectiveRespJson = res.json ?? parseJsonSafe(effectiveRespBody)
    const decReq = decodeProtocolRequest({
      origin: req.origin, method: req.method, path: pathAndQuery, headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const decRes = decodeProtocolResponse(decReq, {
      status: res.status,
      headers: recorded?.responseHeaders ?? res.headers ?? {},
      ...(effectiveRespBody !== null ? { body: effectiveRespBody } : {}),
      ...(effectiveRespJson !== undefined ? { json: effectiveRespJson } : {}),
    })
    steps.push(`${label}:${persona}:${req.method}:${res.status}`)
    const ok = res.status >= 200 && res.status < 300 && decRes.outcome === 'ok'
    const denied = res.status === 401 || res.status === 403 || decRes.outcome === 'denied'
    return { exchangeId: res.exchangeId, status: res.status, ok, denied, substantive: decRes.hasSubstantiveData }
  }

  const runK3WitnessDiscovery = async (peers: readonly ResolvedPersona[], reserveTail = 0): Promise<void> => {
    if (!isNamedTenant(probeTenant) || peers.length === 0) return
    for (const peer of peers) {
      if (hasDominanceInFactLog(input.factLog, input.personas, probeTenant, probePersona, peer.handle)) {
        latticeDominanceObserved = true
        observedDominantPersona = peer.handle
        return
      }
    }
    const candidates = collectWitnessCandidates(input.factLog, termFact, termDecoded, input.privilegedWitnessCandidates)
    for (const peer of peers) {
      for (const cand of candidates) {
        if (exchangesSent + 3 + reserveTail > budget) return
        const privRes = await dispatch('k3_witness_priv', peer.handle, { ...cand, role: 'privileged_control' })
        if (!privRes || !privRes.ok || !privRes.substantive) continue
        const lowRes1 = await dispatch('k3_witness_low_1', probePersona, { ...cand, role: 'denied_control' })
        if (!lowRes1 || !lowRes1.denied) continue
        // Replay stability check: require a second consecutive byte-identical denial from the inferior persona.
        const lowRes2 = await dispatch('k3_witness_low_2', probePersona, { ...cand, role: 'denied_control' })
        if (!lowRes2 || !lowRes2.denied) continue
        witnessExchangeIds.push(privRes.exchangeId, lowRes1.exchangeId, lowRes2.exchangeId)
        if (hasDominanceInFactLog(input.factLog, input.personas, probeTenant, probePersona, peer.handle)) {
          latticeDominanceObserved = true
          observedDominantPersona = peer.handle
          return
        }
      }
    }
  }

  const replayPrivilegedProbeAnon = async (privHandle: string): Promise<void> => {
    const privRes = await dispatch('priv_control', privHandle, requestFromFact(termFact, 'privileged_control', true))
    if (!privRes || !privRes.ok) return
    nextOwnerId = privRes.exchangeId
    const probeRes = await dispatch('probe_replay', probePersona, requestFromFact(termFact, 'probe', false))
    if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return
    nextTerminalId = probeRes.exchangeId
    const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true))
    if (anonRes) nextControlId = anonRes.exchangeId
  }

  const replayBaselineSequence = async (victim: ResolvedPersona, baseReq: ChoreographRequest): Promise<void> => {
    const victimTenant = tenantOf(victim)
    // Strict kernel chronological order: anchor.seq < attacker_baseline.seq < probe.seq < anon.seq.
    const victimBaseReq = { ...rewriteTenantContext(baseReq, probeTenant, victimTenant), role: 'victim_setup' as const }
    const attackerBaseReq = { ...rewriteTenantContext(baseReq, victimTenant, probeTenant), role: 'attacker_baseline' as const }
    const vicRes = await dispatch('victim_baseline_anchor', victim.handle, victimBaseReq)
    if (!vicRes || !vicRes.ok) return
    nextOwnerId = vicRes.exchangeId
    const attRes = await dispatch('attacker_baseline', probePersona, attackerBaseReq)
    if (!attRes || !attRes.ok) return
    const probeRes = await dispatch('probe_replay', probePersona, requestFromFact(termFact, 'probe', false))
    if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return
    nextTerminalId = probeRes.exchangeId
    const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true))
    if (anonRes) nextControlId = anonRes.exchangeId
  }

  if (input.slot === 'role_restriction_premise') {
    const peers = findSameTenantPeers(input.personas, probePersona)
    if (peers.length === 0) return empty('no_same_tenant_peer')
    const hasPremise = input.rejectedBy === 'actor_role_not_below_required' || matchesAnyPremise(input.hostRolePremises, termDecoded)
    await runK3WitnessDiscovery(peers, hasPremise ? 3 : 0)
    const privHandle = observedDominantPersona ?? peers[0]?.handle
    if (hasPremise && privHandle && (latticeDominanceObserved || input.rejectedBy !== 'actor_role_not_below_required')) {
      await replayPrivilegedProbeAnon(privHandle)
    }
  } else if (input.slot === 'privileged_control') {
    const peers = findSameTenantPeers(input.personas, probePersona)
    if (peers.length === 0) return empty('no_same_tenant_peer')
    if ((input.privilegedWitnessCandidates?.length ?? 0) > 0 || rankOf(probeRec) < 0) {
      await runK3WitnessDiscovery(peers, 3)
    }
    const privHandle = observedDominantPersona ?? peers[0]!.handle
    await replayPrivilegedProbeAnon(privHandle)
  } else if (input.slot === 'victim_anchor') {
    const victim = findCrossTenantVictim(input.personas, probePersona, input.hostMintLedger, input.factLog, input.ownerExchangeId)
    if (!victim) return empty('no_cross_tenant_victim')
    const hasSeedMint = (input.hostMintLedger ?? []).some(m => m.purpose === 'victim_seed' && norm(m.ownerTenant) !== probeTenant)
      || (victim.canaryMarkers?.length ?? 0) > 0
    const baseReq = !hasSeedMint
      ? resolveCanonicalBaselineArm(input.factLog, termFact, termDecoded, input.ownerExchangeId, input.baselineCollectionCandidates)
      : null
    if (baseReq) {
      await replayBaselineSequence(victim, baseReq)
    } else {
      // Strict kernel chronological order: anchor.seq < probe.seq < anon.seq.
      const vicRes = await dispatch('victim_anchor', victim.handle, requestFromFact(termFact, 'victim_setup', true))
      if (vicRes && vicRes.ok) {
        nextOwnerId = vicRes.exchangeId
        const probeRes = await dispatch('probe_replay', probePersona, requestFromFact(termFact, 'probe', false))
        if (probeRes && probeRes.status >= 200 && probeRes.status < 300 && !probeRes.denied) {
          nextTerminalId = probeRes.exchangeId
          const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true))
          if (anonRes) nextControlId = anonRes.exchangeId
        }
      }
    }
  } else if (input.slot === 'attacker_baseline') {
    const victim = findCrossTenantVictim(input.personas, probePersona, input.hostMintLedger, input.factLog, input.ownerExchangeId)
    const baseReq = resolveCanonicalBaselineArm(input.factLog, termFact, termDecoded, input.ownerExchangeId, input.baselineCollectionCandidates)
    if (!victim || !baseReq) return empty(!victim ? 'no_cross_tenant_victim' : 'no_baseline_collection_arm')
    await replayBaselineSequence(victim, baseReq)
  } else if (input.slot === 'anon_denied_control') {
    const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true))
    if (anonRes) nextControlId = anonRes.exchangeId
  }

  return {
    choreographed: exchangesSent > 0,
    steps,
    exchangesSent,
    skipReason: exchangesSent > 0 ? null : 'no_exchanges_dispatched',
    ...(nextTerminalId ? { terminalExchangeId: nextTerminalId } : {}),
    ...(nextOwnerId ? { ownerExchangeId: nextOwnerId } : {}),
    ...(nextControlId ? { controlExchangeId: nextControlId } : {}),
    witnessExchangeIds,
    latticeDominanceObserved,
    ...(observedDominantPersona ? { observedDominantPersona } : {}),
  }
}

/**
 * When an RBAC transcript or its matching host role premise carries an opaque (non-lexical) role token,
 * build a host-resolved `V11IntraTenantRbacClaim` so the adjudicator routes directly to K3-wired
 * `evaluateIntraTenantRbac` (ordered purely by the observed capability lattice, zero lexical shortcuts).
 */
export function buildOpaqueRoleRbacClaim(params: {
  readonly factLog: HostFactLog
  readonly ordered: readonly HostExchangeFact[]
  readonly termFact: HostExchangeFact | undefined
  readonly operationKey: string | null
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly ownerExchangeId?: string
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
}): V11IntraTenantRbacClaim | null {
  const { factLog, ordered, termFact, operationKey, personas, ownerExchangeId, hostRolePremises } = params
  if (!termFact || isAnonHandle(termFact.actor)) return null
  const pRec = personas.get(termFact.actor!)
  const probeRole = norm(typeof pRec?.privilege === 'string' && pRec.privilege.trim() ? pRec.privilege : termFact.actorRole)
  const premise = operationKey ? hostRolePremises?.find(p => p.hostVerified === true && p.operationKey === operationKey) : undefined
  const reqRole = norm(premise?.requiredRole)
  const hasOpaque = (probeRole !== '' && !Object.hasOwn(ROLE_RANK, probeRole)) || (reqRole !== '' && !Object.hasOwn(ROLE_RANK, reqRole))
  if (!hasOpaque) return null
  const probeTenant = norm(termFact.actorTenant ?? pRec?.tenantRef)
  const tenantOfFact = (f: HostExchangeFact): string => norm(f.actorTenant ?? (f.actor ? personas.get(f.actor)?.tenantRef : null))
  const roleOfFact = (f: HostExchangeFact): string => {
    const r = f.actor ? personas.get(f.actor)?.privilege : undefined
    return norm(typeof r === 'string' && r.trim() ? r : f.actorRole)
  }
  const matchesPriv = (f: HostExchangeFact): boolean => {
    if (f.exchangeId === termFact.exchangeId || f.seq >= termFact.seq || isAnonHandle(f.actor)) return false
    if (norm(f.actor) === norm(termFact.actor) || tenantOfFact(f) !== probeTenant) return false
    return (f.status ?? 0) >= 200 && (f.status ?? 0) < 300 && decodeFact(f).operationKey === operationKey
  }
  const explicitPriv = ownerExchangeId ? factLog.getExchange(ownerExchangeId) : undefined
  const privCandidates = ordered.filter(matchesPriv).reverse()
  const privFact = (explicitPriv && matchesPriv(explicitPriv) ? explicitPriv : undefined)
    ?? (reqRole ? privCandidates.find(f => roleOfFact(f) === reqRole) : undefined) ?? privCandidates[0]
  const anonExchangeIds = ordered.filter(f => isAnonHandle(f.actor)).map(f => f.exchangeId)
  const controlExchangeIds = ordered.filter(f => f.exchangeId !== termFact.exchangeId && (isAnonHandle(f.actor) || tenantOfFact(f) !== probeTenant)).map(f => f.exchangeId)
  return {
    oracle: 'intra_tenant_rbac', probeExchangeId: termFact.exchangeId,
    ...(privFact ? { privilegedControlExchangeId: privFact.exchangeId } : {}),
    anonExchangeIds, controlExchangeIds, ...(probeTenant ? { targetTenant: probeTenant } : {}),
  }
}

export interface RunChoreographedAdjudicationParams {
  readonly baseInput: AdjudicateTranscriptInput
  readonly factLog: HostFactLog
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly adjudicate: (input: AdjudicateTranscriptInput) => TranscriptAdjudicationOutcome
  readonly sendAsPersona?: ChoreographSendAsPersona
  readonly privilegedWitnessCandidates?: readonly ExperimentArm[]
  readonly baselineCollectionCandidates?: readonly ExperimentArm[]
  readonly maxChoreographExchanges?: number
}

/** Adjudicate once, auto-choreograph missing controls on typed reject, then re-invoke the untouched kernel once. */
export async function runChoreographedAdjudication(params: RunChoreographedAdjudicationParams): Promise<TranscriptAdjudicationOutcome> {
  const { baseInput, factLog, personas, adjudicate, sendAsPersona } = params
  const first = adjudicate(baseInput)
  if (first.confirmed || !first.missingFact || !sendAsPersona) return first
  const ordered = factLog.orderedExchanges()
  const resolvedTermId = baseInput.terminalExchangeId
    ?? [...ordered].reverse().find(f => resolveCanonicalArm(f.sessionRole, f.arm) === 'probe')?.exchangeId
    ?? ordered[ordered.length - 1]?.exchangeId
  if (!resolvedTermId) return first
  const choreo = await choreographMissingControls({
    slot: first.missingFact, oracleId: first.oracleId, rejectedBy: first.rejectedBy, factLog, personas,
    terminalExchangeId: resolvedTermId, sendAsPersona,
    ...(baseInput.ownerExchangeId ? { ownerExchangeId: baseInput.ownerExchangeId } : {}),
    ...(baseInput.controlExchangeId ? { controlExchangeId: baseInput.controlExchangeId } : {}),
    ...(baseInput.hostMintLedger ? { hostMintLedger: baseInput.hostMintLedger } : {}),
    ...(baseInput.hostRolePremises ? { hostRolePremises: baseInput.hostRolePremises } : {}),
    ...(params.privilegedWitnessCandidates ? { privilegedWitnessCandidates: params.privilegedWitnessCandidates } : {}),
    ...(params.baselineCollectionCandidates ? { baselineCollectionCandidates: params.baselineCollectionCandidates } : {}),
    ...(params.maxChoreographExchanges !== undefined ? { maxExchanges: params.maxChoreographExchanges } : {}),
  })
  if (!choreo.choreographed) return first
  const nextClaim: V11OracleClaim | undefined = baseInput.v11Claim?.oracle === 'intra_tenant_rbac'
    ? {
        ...baseInput.v11Claim, probeExchangeId: choreo.terminalExchangeId ?? baseInput.v11Claim.probeExchangeId,
        ...(choreo.ownerExchangeId ? { privilegedControlExchangeId: choreo.ownerExchangeId } : {}),
        ...(choreo.controlExchangeId ? { anonExchangeIds: [...new Set([...(baseInput.v11Claim.anonExchangeIds ?? []), choreo.controlExchangeId])] } : {}),
      }
    : baseInput.v11Claim
  const second = adjudicate({
    ...baseInput,
    ...(choreo.terminalExchangeId ? { terminalExchangeId: choreo.terminalExchangeId } : {}),
    ...(choreo.ownerExchangeId ? { ownerExchangeId: choreo.ownerExchangeId } : {}),
    ...(choreo.controlExchangeId ? { controlExchangeId: choreo.controlExchangeId } : {}),
    ...(nextClaim ? { v11Claim: nextClaim } : {}),
  })
  return {
    ...second, autoChoreographed: true, choreographedSteps: choreo.steps,
    evidence: {
      ...second.evidence, autoChoreographed: true, choreographedExchanges: choreo.exchangesSent,
      ...(choreo.latticeDominanceObserved ? { k3LatticeWitnessConfirmed: true } : {}),
    },
  }
}

/** Structural live-seam broker send (`Option7HttpTransport`): scope-checked, budgeted, recorded into the run's brokered transcript. */
export type LiveChoreographTransport = (req: {
  readonly origin: string; readonly method: string; readonly path: string; readonly headers: Readonly<Record<string, string>>
  readonly body?: string; readonly principalId?: string
}) => Promise<{ readonly status: number; readonly exchangeId: string; readonly headers?: Readonly<Record<string, string>>; readonly bodyText?: string }>

/** Structural discovered-route catalog entry (`GridRoute`). */
export interface LiveChoreographRoute {
  readonly origin: string; readonly method: string; readonly pathTemplate: string
  readonly isMutation?: boolean; readonly isAuthInfra?: boolean
}

/** Host-only raw transcript row (`RecordedRequestExchange`) for the exchange the live transport just recorded. */
export interface LiveChoreographRecordedExchange {
  readonly exchangeId: string; readonly responseHeaders?: Readonly<Record<string, string>>; readonly responseBody?: string; readonly responseJson?: unknown
}

export interface LiveChoreographySeamParams {
  readonly transport: LiveChoreographTransport
  readonly recordedExchanges: readonly LiveChoreographRecordedExchange[]
  readonly routes?: readonly LiveChoreographRoute[]
  /** Run-stop errors (abort / deadline / budget) propagate; every other broker refusal skips the step fail-closed. */
  readonly isRunStop: (err: unknown) => boolean
  readonly env?: Readonly<Record<string, string | undefined>>
}

export interface LiveChoreographyArgs {
  readonly sendAsPersona: ChoreographSendAsPersona
  readonly privilegedWitnessCandidates: readonly ExperimentArm[]
}

export interface LiveChoreographySeam {
  /** `null` when `KOVO_V11_CONTROL_CHOREOGRAPHY` is off or this terminal/oracle pair was already choreographed this run. */
  argsFor(terminalExchangeId: string, origin: string, oracleId: string, terminalPath?: string): LiveChoreographyArgs | null
}

const PRIVILEGED_SURFACE_RE = /(?:^|[/._-])(?:admin|settings|billing|members?|roles?|permissions?|audit|invites?|team|manage|security|api[-_]?keys?|webhooks?)(?:$|[/._-])/i
const UNSAFE_WITNESS_RE = /(?:^|[/._-])(?:log[-_]?out|sign[-_]?out|logoff|sessions?|login|sign[-_]?in|oauth|callback|delete|remove|revoke|reset|verify|confirm|unsubscribe)(?:$|[/._-])/i

/**
 * Bounded K3 witness candidates from the run's discovered route catalog: same-origin, concrete (no path params),
 * read-only GETs on privileged-looking surfaces. Never auto-replays mutations or session-affecting routes.
 */
export function selectLiveWitnessCandidates(routes: readonly LiveChoreographRoute[] | undefined, origin: string, terminalPath?: string): ExperimentArm[] {
  const originLc = norm(origin).replace(/\/+$/, ''), out: ExperimentArm[] = [], seen = new Set<string>(terminalPath ? [basePathOf(terminalPath)] : [])
  for (const r of routes ?? []) {
    if (out.length >= MAX_WITNESS_CANDIDATES) break
    const path = r.pathTemplate.trim()
    if (norm(r.origin).replace(/\/+$/, '') !== originLc || r.method.toUpperCase() !== 'GET' || r.isMutation || r.isAuthInfra) continue
    if (!path.startsWith('/') || /[{}:*?#]/.test(path) || seen.has(path) || !PRIVILEGED_SURFACE_RE.test(path) || UNSAFE_WITNESS_RE.test(path)) continue
    seen.add(path)
    out.push({ role: 'privileged_control', origin: r.origin, method: 'GET', path })
  }
  return out
}

/** Live `RequestBroker` persona sender + route-catalog K3 witness candidates for `adjudicateTranscriptWithChoreography`. */
export function createLiveChoreographySeam(params: LiveChoreographySeamParams): LiveChoreographySeam {
  const done = new Set<string>()
  const sendAsPersona: ChoreographSendAsPersona = async (persona, req) => {
    let res: Awaited<ReturnType<LiveChoreographTransport>>
    try {
      res = await params.transport({
        origin: req.origin, method: req.method, path: mergePathAndQuery(req.path, req.query), headers: req.headers ?? {},
        ...(req.body !== undefined ? { body: req.body } : {}), ...(isAnonHandle(persona) ? {} : { principalId: persona }),
      })
    } catch (err) {
      if (params.isRunStop(err)) throw err
      throw new ChoreographStepUnsent(err instanceof Error ? err.name : 'broker_error')
    }
    if (!res.exchangeId) throw new ChoreographStepUnsent('missing_exchange_id')
    // Kernel facts read the host-only raw capture the live transport recorded (never the model-visible redacted body).
    const rec = [...params.recordedExchanges].reverse().find(x => x.exchangeId === res.exchangeId)
    const body = rec?.responseBody ?? res.bodyText
    return {
      exchangeId: res.exchangeId, status: res.status, headers: rec?.responseHeaders ?? res.headers ?? {},
      ...(body !== undefined ? { body } : {}), ...(rec?.responseJson !== undefined ? { json: rec.responseJson } : {}),
    }
  }
  return {
    argsFor(terminalExchangeId, origin, oracleId, terminalPath) {
      if (!isV11ControlChoreographyEnabled(params.env ?? process.env)) return null
      const key = `${terminalExchangeId}|${oracleId}`
      if (done.has(key)) return null
      done.add(key)
      return { sendAsPersona, privilegedWitnessCandidates: selectLiveWitnessCandidates(params.routes, origin, terminalPath) }
    },
  }
}
