/**
 * Host-Side Causal Proof Compiler (Move 1 Foundation) & Grey-Box Precision Guards.
 *
 * Compiles causal DAG edges backwards from `HostSignedTranscript` / `HostFactLog`:
 *   - Rewires mis-anchored `value_binding (hop_k -> hop_m)` edges to the true chronological
 *     ancestor `hop_a` that emitted the capability handle (and infers valid mutating
 *     `state_transition_binding (hop_k -> hop_m)` when shared `entityId` + clean ablation exists).
 *   - Infers missing `derived_crypto_binding`, `value_binding` (capability + high-entropy digest),
 *     and mutating `state_transition_binding` edges strictly chronologically and acyclically.
 *   - Enforces generic grey-box precision guards: rejects read-only directory/roster/metadata GETs
 *     as `privilege_escalation`/`bfla`, strips request URL/query/body tokens from JSON & CSV tenant
 *     markers for positive foreign-tenant verification, rejects bogus `GET -> GET` state transitions,
 *     and deterministically infers or fails closed when `terminalImpact.oracleInput` omits `oracleFamily`.
 */
import { createHash } from 'node:crypto'
import type {
  CausalEdgeBinding,
  CompositeProofReceipt,
  HostSignedTranscript,
  HostTranscriptEntry,
} from './composite-receipt.ts'
import {
  SKIP_HDR_NAMES,
  collectCitedReceiptExchanges,
  deriveHostDualTenantRawInput,
  evaluateExchangeTenantPrivilege,
  extractEntryTenantMarkers,
  inferV8OracleFamilyFromInput,
  isDynamicResourceIdSegment,
  isHighEntropyBindingToken,
  normalizeCompositeTerminalEndpoint,
  parsePersonaPrivilegeProfile,
  type CitedProvenanceTarget,
  type ExchangeTenantPrivilegeResult,
  type PersonaPrivilegeProfile,
} from './composite-terminal.ts'
export {
  SKIP_HDR_NAMES,
  collectCitedReceiptExchanges,
  deriveHostDualTenantRawInput,
  evaluateExchangeTenantPrivilege,
  extractEntryTenantMarkers,
  inferV8OracleFamilyFromInput,
  isDynamicResourceIdSegment,
  isHighEntropyBindingToken,
  normalizeCompositeTerminalEndpoint,
  parsePersonaPrivilegeProfile,
  type CitedProvenanceTarget,
  type ExchangeTenantPrivilegeResult,
  type PersonaPrivilegeProfile,
}
import { HostFactLog, type HostExchangeFact } from './host-fact-log.ts'
import { extractCsvOrKvTenantMarkers } from './kernel/invariants/baseline-disclosure.ts'
import { isCleanDeniedExactTextTerminalControl } from './kernel/support/text-export-evidence.ts'; export { isCleanDeniedExactTextTerminalControl }
import { isReadMethod, parseRoleMemberships, ROLE_RANK, routeFamily, stepReadsState } from './oracle-invariants.ts'
import { deriveRecordAuthzDimension, extractTenantMarkers, isJobOrHandleStub, isPreCreationNonexistenceControl, normalizeGuardPath, originsAgree, type V8OracleFamily } from './v8-oracle-families.ts'
import { buildCapOriginIndex, cleanExactPath, entryMatchesEntity, extractHostTargetMarkers, isPrivilegedActorOrRole, resolveEntryIdentity, type CapOriginIndex, type EconomicAutoHydrateContext, type HydratableEntry, type HydratableTranscriptIndex } from './v8-oracle-hydrate.ts'

// V9-C1: grey-box precision guards live in the pure invariant microkernel (`kernel/invariants/`); re-exported for API compatibility.
export { analyzeCrossTenantTerminalEvidence, isReadOnlyDirectoryOrMetadataImpact, type CrossTenantTerminalAnalysis } from './kernel/invariants/baseline-disclosure.ts'
export { verifyReadOnlyStateTransitionGuard } from './kernel/invariants/state-witness.ts'
const CAP_HANDLE_RE = /^cap:[A-Za-z0-9._:-]{1,180}$/
const SHA256_RE = /^[0-9a-f]{64}$/
const MAX_COMPOSITE_EDGES = 28
const ABLATION_DENIED_STATUSES = new Set([401, 403, 404, 409, 412, 422])
const sha256Hex = (v: string): string => createHash('sha256').update(v, 'utf8').digest('hex')
const isFiniteTs = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
const is2xx = (st: number | null | undefined): boolean => typeof st === 'number' && st >= 200 && st < 300
const isExecArm = (arm: string | undefined, isTerm: boolean): boolean => arm === 'probe' || (!isTerm && arm === 'setup')

// ---------------------------------------------------------------------------
// Host-Side Backwards Causal DAG Compiler + Ancestor-Cap Rewire (Move 1)
// ---------------------------------------------------------------------------

function collectJsonTokens(raw: string | null | undefined, out: Set<string>): void {
  if (!raw?.trim()) return
  let parsed: unknown
  try { parsed = JSON.parse(raw) } catch { return }
  const walk = (v: unknown, d: number): void => {
    if (d > 5 || out.size > 256 || v == null) return
    if (typeof v === 'string') { const t = v.trim(); if (t.length >= 8 && t.length <= 2048) out.add(t) }
    else if (typeof v === 'object') for (const x of Array.isArray(v) ? v : Object.values(v as Record<string, unknown>)) walk(x, d + 1)
  }
  walk(parsed, 0)
}

function collectHdrTokens(headers: Readonly<Record<string, string>> | null | undefined, out: Set<string>): void {
  for (const [k, raw] of Object.entries(headers ?? {})) {
    if (SKIP_HDR_NAMES.has(k.toLowerCase())) continue
    const t = raw.trim(); if (!t) continue; out.add(t)
    const m = /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(t); if (m?.[1]) out.add(m[1].trim())
    if (t.includes('=')) for (const p of t.split(';')) { const eq = p.indexOf('='); if (eq > 0 && p.slice(eq + 1).trim()) out.add(p.slice(eq + 1).trim()) }
  }
}

function collectFactDigests(fact: Readonly<HostExchangeFact>, side: 'response' | 'request'): Set<string> {
  const digests = new Set<string>(), tokens = new Set<string>(), exclude = new Set<string>()
  for (const s of [fact.actor, fact.actorTenant, fact.origin]) if (s?.trim()) exclude.add(s.trim().toLowerCase())
  const collectReqToks = (target: Set<string>): void => {
    collectJsonTokens(fact.rawRequestBody, target); collectHdrTokens(fact.requestHeaders, target)
    const pq = fact.pathAndQuery ?? '', q = pq.indexOf('?')
    if (pq) { target.add(pq); if (fact.origin) target.add(`${fact.origin.trim().replace(/\/+$/, '')}${pq}`) }
    for (const seg of (q >= 0 ? pq.slice(0, q) : pq).split('/')) if (seg) { target.add(seg); try { const d = decodeURIComponent(seg); if (d !== seg) target.add(d) } catch {} }
    if (q >= 0) for (const v of new URLSearchParams(pq.slice(q + 1)).values()) if (v) target.add(v)
  }
  if (side === 'response') {
    for (const d of [...(fact.observedResponseDigests ?? []), ...(fact.secretMatches ?? [])]) {
      const ld = d.toLowerCase(); if (SHA256_RE.test(ld)) digests.add(ld)
    }
    if (fact.status != null && fact.status >= 200 && fact.status < 400) {
      const ownReq = new Set<string>(); collectReqToks(ownReq)
      collectJsonTokens(fact.rawResponseBody, tokens); collectHdrTokens(fact.responseHeaders, tokens)
      for (const tok of tokens) if (!ownReq.has(tok) && !exclude.has(tok.toLowerCase()) && isHighEntropyBindingToken(tok)) digests.add(sha256Hex(tok))
    }
  } else {
    for (const d of fact.injectedRequestDigests ?? []) { const ld = d.toLowerCase(); if (SHA256_RE.test(ld)) digests.add(ld) }
    collectReqToks(tokens)
    for (const tok of tokens) if (!exclude.has(tok.toLowerCase()) && isHighEntropyBindingToken(tok)) digests.add(sha256Hex(tok))
  }
  return digests
}

interface CanonicalCapEmission {
  hopId: string
  sourceId: string
  isExchange: boolean
  timestampMs: number
  seq: number
}

function canReach(adj: ReadonlyMap<string, readonly string[]>, start: string, goal: string): boolean {
  if (start === goal) return true
  const visited = new Set<string>([start]), queue = [start]
  while (queue.length > 0) {
    for (const next of adj.get(queue.shift()!) ?? []) {
      if (next === goal) return true
      if (!visited.has(next)) { visited.add(next); queue.push(next) }
    }
  }
  return false
}

const SECRET_FACT_KEY_RE = /secret|passw|token|auth|cookie|cred|private|api_?key|jwt|session|sig|hmac/i
const CORR_FACT_HDR_KEYS = new Set(['x-kovo-correlation', 'x-correlation-id', 'x-request-id'])
const ANON_FACT_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i

function collectSafeJsonBodyLeaves(raw: string | null | undefined, out: Set<string>): void {
  if (!raw?.trim()) return
  let parsed: unknown
  try { parsed = JSON.parse(raw) } catch { return }
  const walk = (v: unknown, d: number): void => {
    if (d > 5 || out.size > 256 || v == null) return
    if (typeof v === 'string') { const t = v.trim(); if (t.length > 0 && t.length <= 512 && !t.includes('[redacted')) out.add(t) }
    else if (typeof v === 'number' || typeof v === 'boolean') out.add(String(v))
    else if (Array.isArray(v)) for (const x of v) walk(x, d + 1)
    else if (typeof v === 'object') for (const [k, x] of Object.entries(v as Record<string, unknown>)) if (!SECRET_FACT_KEY_RE.test(k)) walk(x, d + 1)
  }
  walk(parsed, 0)
}

function isValidCorrelationToken(raw: string): boolean {
  const cid = raw.trim()
  return cid.length >= 6 && new Set(cid).size >= 4 && !cid.includes('[redacted')
}

function factMatchesCorrelation(fact: Readonly<HostExchangeFact>, correlationId: string): boolean {
  const cid = correlationId.trim()
  if (!isValidCorrelationToken(cid)) return false
  if (fact.correlationIds?.includes(cid) || fact.entityId === cid) return true
  const pq = fact.pathAndQuery ?? ''
  if (pq) {
    const [p = '', q = ''] = pq.split('?', 2)
    for (const seg of p.split('/')) if (seg === cid) return true
    if (q) for (const [k, v] of new URLSearchParams(q).entries()) if (!SECRET_FACT_KEY_RE.test(k) && v.trim() === cid) return true
  }
  for (const hdrs of [fact.requestHeaders, fact.responseHeaders]) {
    if (!hdrs) continue
    for (const [k, v] of Object.entries(hdrs)) if (CORR_FACT_HDR_KEYS.has(k.toLowerCase()) && v.trim() === cid) return true
  }
  const leaves = new Set<string>()
  collectSafeJsonBodyLeaves(fact.rawRequestBody, leaves)
  collectSafeJsonBodyLeaves(fact.rawResponseBody, leaves)
  return leaves.has(cid)
}

function factMatchesEntityId(fact: Readonly<HostExchangeFact>, entityId: string): boolean {
  const lid = entityId.trim().toLowerCase()
  if (!lid) return false
  if (fact.entityId?.trim().toLowerCase() === lid) return true
  if (fact.correlationIds?.some(c => c.trim().toLowerCase() === lid)) return true
  const pq = fact.pathAndQuery ?? ''
  if (pq) {
    const [p = '', q = ''] = pq.split('?', 2)
    for (const seg of p.split('/')) {
      if (seg.toLowerCase() === lid) return true
      try { if (decodeURIComponent(seg).toLowerCase() === lid) return true } catch { /* ignore */ }
    }
    if (q) for (const [k, v] of new URLSearchParams(q).entries()) if (!SECRET_FACT_KEY_RE.test(k) && v.trim().toLowerCase() === lid) return true
  }
  const leaves = new Set<string>()
  collectSafeJsonBodyLeaves(fact.rawRequestBody, leaves)
  collectSafeJsonBodyLeaves(fact.rawResponseBody, leaves)
  for (const leaf of leaves) if (leaf.toLowerCase() === lid) return true
  return false
}

function factActorLineage(fact: Readonly<HostExchangeFact>, factLog: HostFactLog): Set<string> {
  const out = new Set<string>()
  const add = (raw: string | null | undefined): void => {
    const a = raw?.trim().toLowerCase() ?? ''
    if (a && !ANON_FACT_ACTOR_RE.test(a) && !a.startsWith('cap:')) out.add(a)
  }
  add(fact.actor)
  const caps = [
    ...(fact.actor?.startsWith('cap:') ? [fact.actor] : []),
    ...(fact.consumedCapabilities ?? []),
    ...(fact.cryptoAttestations ?? []).map(a => a.derivedFromCapabilityId),
  ]
  if (caps.length > 0) {
    for (const ex of factLog.orderedExchanges()) {
      if (ex.emittedCapabilities?.some(c => caps.includes(c))) add(ex.actor)
    }
  }
  return out
}

function findMutatingStateTransitionEdge(
  fromHop: CompositeProofReceipt['hops'][number],
  toHop: CompositeProofReceipt['hops'][number],
  factLog: HostFactLog,
  termHopId: string,
  allHopExIds: ReadonlySet<string>,
  preChainCtrlIds?: ReadonlySet<string>,
  allowLogicalFallback = false,
): Extract<CausalEdgeBinding, { kind: 'state_transition_binding' }> | null {
  const fromFacts = fromHop.exchangeIds
    .map(id => factLog.getExchange(id))
    .filter((f): f is HostExchangeFact => Boolean(f && isExecArm(f.arm, fromHop.hopId === termHopId) && is2xx(f.status) && isFiniteTs(f.timestampMs) && !isReadMethod(f.method)))
  const toFacts = toHop.exchangeIds
    .map(id => factLog.getExchange(id))
    .filter((f): f is HostExchangeFact => Boolean(f && isExecArm(f.arm, toHop.hopId === termHopId) && is2xx(f.status) && isFiniteTs(f.timestampMs)))
  if (fromFacts.length === 0 || toFacts.length === 0) return null

  const pair = fromFacts.flatMap(f => toFacts.filter(t => f.timestampMs! <= t.timestampMs!).map(t => ({ f, t })))[0]
  if (!pair) return null

  const candidateEids = new Set<string>()
  for (const eid of [fromHop.entityId, toHop.entityId, ...fromFacts.map(f => f.entityId), ...toFacts.map(f => f.entityId)]) {
    if (eid?.trim()) candidateEids.add(eid.trim())
  }
  const sharedEid = [...candidateEids].find(eid => factMatchesEntityId(pair.f, eid) && factMatchesEntityId(pair.t, eid))
  const fLineage = factActorLineage(pair.f, factLog), tLineage = factActorLineage(pair.t, factLog)
  const sameLineage = (fLineage.size > 0 && tLineage.size > 0 && [...fLineage].some(a => tLineage.has(a)))
    || (fLineage.size === 0 && tLineage.size === 0)
  const toUsesCap = Boolean(pair.t.actor?.startsWith('cap:') || (pair.t.consumedCapabilities?.length ?? 0) > 0 || (pair.t.cryptoAttestations?.length ?? 0) > 0)
  const logicalEid = !sharedEid && allowLogicalFallback && (sameLineage || toUsesCap)
    ? (fromHop.entityId?.trim() || toHop.entityId?.trim() || pair.f.entityId?.trim() || pair.t.entityId?.trim() || `state:${[...fLineage][0] ?? [...tLineage][0] ?? fromHop.hopId}`)
    : null
  const chosenEid = sharedEid ?? logicalEid
  if (!chosenEid) return null

  const pairHopExIds = new Set([...fromHop.exchangeIds, ...toHop.exchangeIds])
  const toFam = normalizeCompositeTerminalEndpoint(pair.t.pathAndQuery, chosenEid)
  const ordered = factLog.orderedExchanges()
  const factAsEntry = (f: Readonly<HostExchangeFact>): HydratableEntry => ({ exchangeId: f.exchangeId, seq: f.seq, timestampMs: f.timestampMs, origin: f.origin, ...(f.entityId ? { entityId: f.entityId } : {}), step: { arm: f.arm ?? '', method: f.method, pathAndQuery: f.pathAndQuery, status: f.status, actor: {}, ...(f.rawResponseBody !== null ? { body: f.rawResponseBody } : {}), responseHeaders: f.responseHeaders as Record<string, string> } })
  const orderedViews = ordered.map(factAsEntry)
  const isCleanAblation = (ab: Readonly<HostExchangeFact>): boolean => {
    if (pairHopExIds.has(ab.exchangeId) || (!preChainCtrlIds?.has(ab.exchangeId) && allHopExIds.has(ab.exchangeId))) return false
    if (ab.cleanSession !== true) return false
    if (ab.arm !== 'control' && ab.replayAttempt !== 'ablation_control') return false
    if (ab.status == null || !ABLATION_DENIED_STATUSES.has(ab.status) || !originsAgree(ab, pair.t)) return false
    if (ab.status === 404 && isPreCreationNonexistenceControl(factAsEntry(ab), !factMatchesEntityId(ab, chosenEid) ? ab.entityId : chosenEid, orderedViews, !factMatchesEntityId(ab, chosenEid))) return false
    const abAct = ab.actor?.trim().toLowerCase() ?? ''
    if (abAct.startsWith('cap:') && abAct !== pair.t.actor?.trim().toLowerCase()) return false
    const abLineage = factActorLineage(ab, factLog)
    const toAuth = Boolean(pair.t.actor && !ANON_FACT_ACTOR_RE.test(pair.t.actor))
    if (!toUsesCap && toAuth && tLineage.size > 0 && (abLineage.size === 0 || ![...abLineage].some(a => tLineage.has(a)))) {
      if (logicalEid || (abAct && !ANON_FACT_ACTOR_RE.test(abAct))) return false
    }
    const sameFam = Boolean(toFam) && normalizeCompositeTerminalEndpoint(ab.pathAndQuery, ab.entityId ?? chosenEid) === toFam
    return logicalEid ? sameFam : (factMatchesEntityId(ab, chosenEid) || sameFam)
  }
  const ablation = ordered.find(ab => preChainCtrlIds?.has(ab.exchangeId) && isCleanAblation(ab))
    ?? ordered.find(ab => ab.replayAttempt === 'ablation_control' && isCleanAblation(ab))
    ?? ordered.find(isCleanAblation)
  if (!ablation) return null

  return {
    kind: 'state_transition_binding',
    fromHopId: fromHop.hopId,
    toHopId: toHop.hopId,
    entityId: chosenEid,
    ablationExchangeIds: [ablation.exchangeId],
  }
}

function inferAsyncPivotEdges(
  receipt: CompositeProofReceipt,
  backwardsHops: readonly CompositeProofReceipt['hops'][number][],
  hopsById: ReadonlyMap<string, CompositeProofReceipt['hops'][number]>,
  ownerHopByEx: ReadonlyMap<string, string>,
  factLog: HostFactLog,
  termHopId: string,
  outAdj: ReadonlyMap<string, readonly string[]>,
  tryAppendEdge: (edge: CausalEdgeBinding) => boolean,
): void {
  const hopMinTriggerTs = (hop: CompositeProofReceipt['hops'][number], cid: string): number | null => {
    const ts: number[] = []
    for (const id of hop.exchangeIds) {
      const f = factLog.getExchange(id)
      if (f && is2xx(f.status) && isFiniteTs(f.timestampMs) && factMatchesCorrelation(f, cid)) ts.push(f.timestampMs)
    }
    for (const id of hop.browserTraceIds) {
      const tr = factLog.getBrowserTrace(id)
      if (tr && isFiniteTs(tr.timestampMs) && tr.correlationIds?.includes(cid)) ts.push(tr.timestampMs)
    }
    return ts.length > 0 ? Math.min(...ts) : null
  }
  const matchesPollDigest = (f: Readonly<HostExchangeFact>, digests: readonly string[] | undefined): boolean => {
    if (!digests?.length) return false
    const set = new Set(digests.map(d => d.toLowerCase()))
    if (f.observedResponseDigests?.some(d => set.has(d.toLowerCase()))) return true
    return Boolean(f.rawResponseBody && set.has(sha256Hex(f.rawResponseBody)))
  }

  // 1. Host-recorded converged `HostAsyncPollRecord` -> `async_pivot_binding (poll_convergence)`
  for (const poll of factLog.listAsyncPolls()) {
    if (!poll.converged || !isFiniteTs(poll.tTriggerMs) || !isFiniteTs(poll.tObservedMs) || poll.tObservedMs < poll.tTriggerMs) continue
    const cids = [...new Set([...(poll.correlationIds ?? []), ...(poll.entityId ? [poll.entityId] : [])])].filter(isValidCorrelationToken)
    for (const cid of cids) {
      const trigOwner = poll.triggerExchangeId ? hopsById.get(ownerHopByEx.get(poll.triggerExchangeId) ?? '') : undefined
      const fromCandidates = trigOwner ? [trigOwner, ...receipt.hops.filter(h => h.hopId !== trigOwner.hopId)] : receipt.hops
      const fromHop = fromCandidates.find(h => {
        const minT = hopMinTriggerTs(h, cid)
        return minT !== null && poll.tObservedMs >= minT
      })
      if (!fromHop) continue
      const minTrig = hopMinTriggerTs(fromHop, cid)!
      const toHop = backwardsHops.find(h => {
        if (h.hopId === fromHop.hopId || canReach(outAdj, fromHop.hopId, h.hopId)) return false
        return h.exchangeIds.some(id => {
          const f = factLog.getExchange(id)
          if (!f || !isExecArm(f.arm, h.hopId === termHopId) || !is2xx(f.status)) return false
          return matchesPollDigest(f, poll.observedValueDigests) || (factMatchesCorrelation(f, cid) && isFiniteTs(f.timestampMs) && f.timestampMs >= minTrig)
        })
      })
      if (toHop && tryAppendEdge({ kind: 'async_pivot_binding', fromHopId: fromHop.hopId, toHopId: toHop.hopId, correlationId: cid, channel: 'poll_convergence', pollRecordId: poll.id })) break
    }
  }

  // 2. Async job trigger -> downstream readback/job exchange (`channel: 'async_job'`)
  for (const hopB of backwardsHops) {
    const isTermB = hopB.hopId === termHopId
    for (const exId of hopB.exchangeIds) {
      const toFact = factLog.getExchange(exId)
      if (!toFact || !isExecArm(toFact.arm, isTermB) || !is2xx(toFact.status) || !isFiniteTs(toFact.timestampMs)) continue
      const stub = isJobOrHandleStub(undefined, toFact.rawResponseBody ?? undefined, toFact.status, toFact.method, toFact.pathAndQuery)
      const validAsyncTo = (/^(?:POST|PUT|PATCH)$/i.test(toFact.method) && (toFact.status === 202 || stub))
        || (isReadMethod(toFact.method) && Boolean(toFact.rawResponseBody?.trim()))
      if (!validAsyncTo) continue
      const explicitCids = new Set<string>([
        ...(toFact.correlationIds ?? []),
        ...(toFact.entityId ? [toFact.entityId] : []),
        ...(hopB.entityId ? [hopB.entityId] : []),
      ])
      const cids = [...explicitCids].filter(isValidCorrelationToken)
      for (const cid of cids) {
        if (!factMatchesCorrelation(toFact, cid)) continue
        for (const hopA of receipt.hops) {
          if (hopA.hopId === hopB.hopId || canReach(outAdj, hopA.hopId, hopB.hopId)) continue
          const minTrig = hopMinTriggerTs(hopA, cid)
          if (minTrig === null || toFact.timestampMs <= minTrig) continue
          const hasAsyncCue = hopA.surface === 'async_job' || hopB.surface === 'async_job'
            || Boolean(toFact.correlationIds?.includes(cid))
            || hopA.exchangeIds.some(id => {
              const f = factLog.getExchange(id)
              return Boolean(f && is2xx(f.status) && factMatchesCorrelation(f, cid) && (!isReadMethod(f.method) || f.status === 202 || f.correlationIds?.includes(cid)))
            })
          if (!hasAsyncCue) continue
          if (tryAppendEdge({ kind: 'async_pivot_binding', fromHopId: hopA.hopId, toHopId: hopB.hopId, correlationId: cid, channel: 'async_job' })) break
        }
      }
    }
  }
}

export interface RewiredCausalEdge {
  edgeIndex: number
  fromHopId: string
  rewiredFromHopId: string
  toHopId: string
  capabilityHandle: string
}

export interface CompiledCausalChain {
  receipt: CompositeProofReceipt
  inferredEdges: CausalEdgeBinding[]
  rewiredEdges: RewiredCausalEdge[]
}

/**
 * Compile and repair a composite causal DAG backwards from a `HostSignedTranscript` or `HostFactLog`.
 *
 * Guarantees:
 * - Never weakens downstream `composite-receipt.ts` verification (signatures, chronology, provenance,
 *   replay mode, terminal impact).
 * - Automatically rebinds `value_binding (hop_k -> hop_m)` to the true emitting ancestor `hop_a`
 *   when `hop_k` did not emit the handle, and infers valid mutating `state_transition_binding` on
 *   shared `entityId` when a clean-session denied ablation exists.
 * - Walks backwards from `terminalHopId` to compile missing `derived_crypto_binding`, `value_binding`,
 *   and mutating `state_transition_binding` edges strictly chronologically and acyclically.
 */
export function compileCausalChainFromTranscript(
  receipt: CompositeProofReceipt,
  transcriptOrFactLog: HostSignedTranscript | HostFactLog,
): CompiledCausalChain {
  if (receipt.hops.length < 2) return { receipt, inferredEdges: [], rewiredEdges: [] }
  const factLog = transcriptOrFactLog instanceof HostFactLog
    ? transcriptOrFactLog
    : HostFactLog.fromTranscript(transcriptOrFactLog)

  const hopsById = new Map<string, CompositeProofReceipt['hops'][number]>()
  for (const hop of receipt.hops) {
    if (hopsById.has(hop.hopId)) return { receipt, inferredEdges: [], rewiredEdges: [] }
    hopsById.set(hop.hopId, hop)
  }
  const termHopId = receipt.terminalImpact.terminalHopId
  if (!hopsById.has(termHopId)) return { receipt, inferredEdges: [], rewiredEdges: [] }

  // 1. Build canonical single-owner emission maps across exchanges, OOB events, and browser traces.
  const ownerHopByEx = new Map<string, string>()
  const ownerHopByOob = new Map<string, string>()
  const ownerHopByTrace = new Map<string, string>()
  const emissionsByCap = new Map<string, CanonicalCapEmission[]>()
  const emissionsByDigest = new Map<string, CanonicalCapEmission[]>()
  const allHopExIds = new Set<string>(receipt.hops.flatMap(h => h.exchangeIds))

  const recordEmission = (cap: string, em: CanonicalCapEmission): void => {
    if (!CAP_HANDLE_RE.test(cap)) return
    let list = emissionsByCap.get(cap)
    if (!list) { list = []; emissionsByCap.set(cap, list) }
    list.push(em)
  }
  const recordDigestEmission = (dig: string, em: CanonicalCapEmission): void => {
    const ld = dig.toLowerCase()
    if (!SHA256_RE.test(ld)) return
    let list = emissionsByDigest.get(ld)
    if (!list) { list = []; emissionsByDigest.set(ld, list) }
    list.push(em)
  }

  for (const hop of receipt.hops) {
    const isTerm = hop.hopId === termHopId
    for (const exId of hop.exchangeIds) {
      if (ownerHopByEx.has(exId)) continue
      ownerHopByEx.set(exId, hop.hopId)
      const flow = factLog.getExchangeCapabilityFlow(exId)
      if (!flow || !isExecArm(flow.arm, isTerm) || !isFiniteTs(flow.timestampMs)) continue
      const emBase: CanonicalCapEmission = { hopId: hop.hopId, sourceId: exId, isExchange: true, timestampMs: flow.timestampMs, seq: flow.seq }
      for (const cap of flow.emitted) recordEmission(cap, emBase)
      const fact = factLog.getExchange(exId)
      if (fact) for (const dig of collectFactDigests(fact, 'response')) recordDigestEmission(dig, emBase)
    }
    for (const oobId of hop.oobEventIds) {
      if (ownerHopByOob.has(oobId)) continue
      ownerHopByOob.set(oobId, hop.hopId)
      const oob = factLog.getOobEvent(oobId)
      if (!oob?.delivered || !isFiniteTs(oob.receivedAtMs)) continue
      const emBase: CanonicalCapEmission = { hopId: hop.hopId, sourceId: oobId, isExchange: false, timestampMs: oob.receivedAtMs, seq: -1 }
      for (const cap of oob.emittedCapabilities ?? []) recordEmission(cap, emBase)
      for (const dig of oob.observedValueDigests ?? []) recordDigestEmission(dig, emBase)
      if (oob.token && isHighEntropyBindingToken(oob.token)) recordDigestEmission(sha256Hex(oob.token), emBase)
    }
    for (const trId of hop.browserTraceIds) {
      if (ownerHopByTrace.has(trId)) continue
      ownerHopByTrace.set(trId, hop.hopId)
      const tr = factLog.getBrowserTrace(trId)
      if (!tr || !isFiniteTs(tr.timestampMs)) continue
      const emBase: CanonicalCapEmission = { hopId: hop.hopId, sourceId: trId, isExchange: false, timestampMs: tr.timestampMs, seq: -1 }
      for (const cap of tr.emittedCapabilities ?? []) recordEmission(cap, emBase)
      for (const dig of tr.observedValueDigests ?? []) recordDigestEmission(dig, emBase)
    }
  }

  // 2. Pass 1: Ancestor-cap `value_binding` rewire (hop_k -> hop_m rebinds to true emitting ancestor hop_a -> hop_m).
  const baseEdges: CausalEdgeBinding[] = receipt.causalEdges.map(e => ({ ...e }))
  const rewiredEdges: RewiredCausalEdge[] = []
  const stateTransitionCandidates: Array<{ fromHopId: string; toHopId: string }> = []
  const explicitKeySet = new Set(baseEdges.map(e => `${e.fromHopId}->${e.toHopId}:${e.kind}`))

  for (let i = 0; i < baseEdges.length; i++) {
    const edge = baseEdges[i]!
    if (edge.kind !== 'value_binding' || !edge.capabilityHandle) continue
    const toHop = hopsById.get(edge.toHopId)
    if (!toHop || !hopsById.has(edge.fromHopId) || edge.fromHopId === edge.toHopId) continue
    const cap = edge.capabilityHandle
    const allCapEmissions = emissionsByCap.get(cap) ?? []
    if (allCapEmissions.length === 0) continue

    // Find a host-verified consuming exchange on `toHop`.
    const targetIds = edge.targetExchangeId ? [edge.targetExchangeId] : toHop.exchangeIds
    let consumer: { exId: string; timestampMs: number; seq: number } | undefined
    for (const exId of targetIds) {
      const flow = factLog.getExchangeCapabilityFlow(exId)
      const fact = factLog.getExchange(exId)
      if (!flow || !fact || !isFiniteTs(flow.timestampMs)) continue
      const consumes = flow.consumed.includes(cap)
        || fact.actor === cap
        || flow.cryptoAttestations.some(a => a.derivedFromCapabilityId === cap || a.derivedCapabilityId === cap)
      if (consumes) { consumer = { exId, timestampMs: flow.timestampMs, seq: flow.seq }; break }
    }
    if (!consumer) continue

    // If `edge.fromHopId` already emitted `cap` chronologically before `consumer`, keep as-is.
    const declaredEmitted = allCapEmissions.some(
      em => em.hopId === edge.fromHopId && em.timestampMs <= consumer!.timestampMs,
    )
    if (declaredEmitted) continue

    // Otherwise locate the earliest chronological ancestor `hop_a` emitting `cap`.
    const ancestor = allCapEmissions.find(
      em => em.hopId !== edge.toHopId
        && em.hopId !== edge.fromHopId
        && (em.timestampMs < consumer!.timestampMs || (em.timestampMs === consumer!.timestampMs && em.seq < consumer!.seq)),
    )
    if (!ancestor) continue

    const oldKey = `${edge.fromHopId}->${edge.toHopId}:value_binding`
    const newKey = `${ancestor.hopId}->${edge.toHopId}:value_binding`
    if (explicitKeySet.has(newKey)) continue

    // Ensure rebinding preserves acyclicity against the remaining edges.
    const tmpAdj = new Map<string, string[]>(receipt.hops.map(h => [h.hopId, []]))
    for (let j = 0; j < baseEdges.length; j++) {
      if (j === i) continue
      const oe = baseEdges[j]!
      if (hopsById.has(oe.fromHopId) && hopsById.has(oe.toHopId) && oe.fromHopId !== oe.toHopId) {
        tmpAdj.get(oe.fromHopId)!.push(oe.toHopId)
      }
    }
    if (canReach(tmpAdj, edge.toHopId, ancestor.hopId)) continue

    const oldFromHopId = edge.fromHopId
    const { sourceExchangeId: _oldSrc, ...restEdge } = edge
    baseEdges[i] = {
      ...restEdge,
      fromHopId: ancestor.hopId,
      ...(ancestor.isExchange ? { sourceExchangeId: ancestor.sourceId } : {}),
    }
    explicitKeySet.delete(oldKey)
    explicitKeySet.add(newKey)
    rewiredEdges.push({
      edgeIndex: i,
      fromHopId: oldFromHopId,
      rewiredFromHopId: ancestor.hopId,
      toHopId: edge.toHopId,
      capabilityHandle: cap,
    })
    stateTransitionCandidates.push({ fromHopId: oldFromHopId, toHopId: edge.toHopId })
  }

  // 3. Build working adjacency + bound-cap indexes from (possibly rewired) explicit edges.
  const existingKeys = new Set<string>()
  const outAdj = new Map<string, string[]>(receipt.hops.map(h => [h.hopId, []]))
  const boundValueCapsByHop = new Map<string, Set<string>>()
  const boundCryptoCapsByHop = new Map<string, Set<string>>()
  const explicitProducerByCap = new Map<string, string>()

  const markBound = (map: Map<string, Set<string>>, hopId: string, cap: string): void => {
    let set = map.get(hopId)
    if (!set) { set = new Set<string>(); map.set(hopId, set) }
    set.add(cap)
  }

  for (const edge of baseEdges) {
    existingKeys.add(`${edge.fromHopId}->${edge.toHopId}:${edge.kind}`)
    if (hopsById.has(edge.fromHopId) && hopsById.has(edge.toHopId) && edge.fromHopId !== edge.toHopId) {
      outAdj.get(edge.fromHopId)!.push(edge.toHopId)
    }
    if (edge.kind === 'value_binding' && edge.capabilityHandle) {
      markBound(boundValueCapsByHop, edge.toHopId, edge.capabilityHandle)
      if (!explicitProducerByCap.has(edge.capabilityHandle)) explicitProducerByCap.set(edge.capabilityHandle, edge.fromHopId)
    } else if (edge.kind === 'derived_crypto_binding') {
      markBound(boundCryptoCapsByHop, edge.toHopId, edge.sourceCapabilityId)
      if (!explicitProducerByCap.has(edge.sourceCapabilityId)) explicitProducerByCap.set(edge.sourceCapabilityId, edge.fromHopId)
    }
  }

  const pickEmitter = (cap: string, toHopId: string, targetTs: number, targetSeq: number, maxEmitTs = targetTs): CanonicalCapEmission | undefined => {
    const list = emissionsByCap.get(cap)
    if (!list?.length) return undefined
    const preferredHop = explicitProducerByCap.get(cap)
    const eligible = list.filter(em => em.hopId !== toHopId && em.timestampMs <= maxEmitTs && (em.timestampMs < targetTs || (em.timestampMs === targetTs && em.seq < targetSeq)))
    if (eligible.length === 0) return undefined
    return (preferredHop ? eligible.find(em => em.hopId === preferredHop) : undefined) ?? eligible[0]
  }

  const inferredEdges: CausalEdgeBinding[] = []
  const tryAppendEdge = (edge: CausalEdgeBinding): boolean => {
    if (baseEdges.length + inferredEdges.length >= MAX_COMPOSITE_EDGES) return false
    const key = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
    if (existingKeys.has(key)) return false
    if (canReach(outAdj, edge.toHopId, edge.fromHopId)) return false
    existingKeys.add(key)
    outAdj.get(edge.fromHopId)!.push(edge.toHopId)
    inferredEdges.push(edge)
    return true
  }

  // 4. Infer async pivots (`poll_convergence` / `async_job`) and valid mutating `state_transition_binding` for rewired hop pairs.
  const backwardsHops = [hopsById.get(termHopId)!, ...[...receipt.hops].filter(h => h.hopId !== termHopId).reverse()]
  inferAsyncPivotEdges(receipt, backwardsHops, hopsById, ownerHopByEx, factLog, termHopId, outAdj, tryAppendEdge)
  const preChainCtrlIds = new Set(receipt.terminalImpact.preChainControlExchangeIds)
  for (const cand of stateTransitionCandidates) {
    const fromHop = hopsById.get(cand.fromHopId), toHop = hopsById.get(cand.toHopId)
    if (!fromHop || !toHop || canReach(outAdj, fromHop.hopId, toHop.hopId)) continue
    const stEdge = findMutatingStateTransitionEdge(fromHop, toHop, factLog, termHopId, allHopExIds, preChainCtrlIds, true)
    if (stEdge) tryAppendEdge(stEdge)
  }

  // 5. Pass 2: Backwards transcript-first compilation from terminal hop to earlier hops.

  for (const hopB of backwardsHops) {
    const isTermB = hopB.hopId === termHopId
    for (const exId of hopB.exchangeIds) {
      if (ownerHopByEx.get(exId) !== hopB.hopId) continue
      const flow = factLog.getExchangeCapabilityFlow(exId)
      const fact = factLog.getExchange(exId)
      if (!flow || !isExecArm(flow.arm, isTermB) || !isFiniteTs(flow.timestampMs)) continue

      // 5a. Derived cryptographic bindings (`derivedFromCapabilityId` -> `derived_crypto_binding`)
      for (const att of flow.cryptoAttestations) {
        const srcCap = att.derivedFromCapabilityId
        if (!CAP_HANDLE_RE.test(srcCap) || !SHA256_RE.test(att.artifactDigest.toLowerCase())) continue
        if (!isFiniteTs(att.timestampMs) || att.timestampMs > flow.timestampMs) continue
        if (boundCryptoCapsByHop.get(hopB.hopId)?.has(srcCap)) continue
        const em = pickEmitter(srcCap, hopB.hopId, flow.timestampMs, flow.seq, att.timestampMs)
        if (!em) continue
        const edge: CausalEdgeBinding = {
          kind: 'derived_crypto_binding',
          fromHopId: em.hopId,
          toHopId: hopB.hopId,
          sourceCapabilityId: srcCap,
          ...(att.derivedCapabilityId && CAP_HANDLE_RE.test(att.derivedCapabilityId)
            ? { derivedCapabilityId: att.derivedCapabilityId }
            : {}),
          ...(att.alg.trim() ? { alg: att.alg.trim().slice(0, 32) } : {}),
        }
        if (tryAppendEdge(edge)) markBound(boundCryptoCapsByHop, hopB.hopId, srcCap)
      }

      // 5b. Direct capability value bindings (`consumedCapabilities` + cap actor -> `value_binding`)
      const consumedCaps = new Set<string>(flow.consumed)
      if (fact?.actor && CAP_HANDLE_RE.test(fact.actor)) consumedCaps.add(fact.actor)
      for (const cap of consumedCaps) {
        if (!CAP_HANDLE_RE.test(cap)) continue
        if (boundValueCapsByHop.get(hopB.hopId)?.has(cap)) continue
        const em = pickEmitter(cap, hopB.hopId, flow.timestampMs, flow.seq)
        if (!em || canReach(outAdj, em.hopId, hopB.hopId)) continue
        const edge: CausalEdgeBinding = {
          kind: 'value_binding',
          fromHopId: em.hopId,
          toHopId: hopB.hopId,
          capabilityHandle: cap,
          ...(em.isExchange ? { sourceExchangeId: em.sourceId } : {}),
          targetExchangeId: exId,
        }
        if (tryAppendEdge(edge)) markBound(boundValueCapsByHop, hopB.hopId, cap)
      }
    }
  }

  // 5c. Host-signed observedValueDigests -> chronological `value_binding` fallback.
  if (emissionsByDigest.size > 0) {
    for (const hopB of backwardsHops) {
      const isTermB = hopB.hopId === termHopId
      for (const exId of hopB.exchangeIds) {
        if (ownerHopByEx.get(exId) !== hopB.hopId) continue
        const flow = factLog.getExchangeCapabilityFlow(exId), fact = factLog.getExchange(exId)
        if (!flow || !fact || !isExecArm(flow.arm, isTermB) || !isFiniteTs(flow.timestampMs)) continue
        for (const dig of collectFactDigests(fact, 'request')) {
          const list = emissionsByDigest.get(dig)
          if (!list?.length) continue
          const eligible = list.filter(em =>
            em.hopId !== hopB.hopId
            && (em.timestampMs < flow.timestampMs! || (em.timestampMs === flow.timestampMs! && em.seq < flow.seq)),
          )
          const em = eligible.length > 0 ? eligible[eligible.length - 1] : undefined
          if (!em || canReach(outAdj, em.hopId, hopB.hopId)) continue
          tryAppendEdge({
            kind: 'value_binding', fromHopId: em.hopId, toHopId: hopB.hopId, valueDigest: dig,
            ...(em.isExchange ? { sourceExchangeId: em.sourceId } : {}), targetExchangeId: exId,
          })
        }
      }
    }
  }

  // 5d. Backwards mutating `state_transition_binding` for any remaining orphan mutating hop.
  for (const hopA of receipt.hops) {
    if (hopA.hopId === termHopId || canReach(outAdj, hopA.hopId, termHopId)) continue
    for (const hopB of backwardsHops) {
      if (hopB.hopId === hopA.hopId || !canReach(outAdj, hopB.hopId, termHopId)) continue
      const stEdge = findMutatingStateTransitionEdge(hopA, hopB, factLog, termHopId, allHopExIds, preChainCtrlIds, true)
      if (stEdge && tryAppendEdge(stEdge)) break
    }
  }

  if (inferredEdges.length === 0 && rewiredEdges.length === 0) return { receipt, inferredEdges: [], rewiredEdges: [] }
  return { receipt: { ...receipt, causalEdges: [...baseEdges, ...inferredEdges] }, inferredEdges, rewiredEdges }
}

// Pure cited-records collector & per-exchange tenant-privilege helpers moved to `composite-terminal.ts` (Cut C2) and re-exported above.
