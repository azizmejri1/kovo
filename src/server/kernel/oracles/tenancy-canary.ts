/**
 * V10-P2 Cross-Tenant Canary-Taint Confirmation Oracle (`tenancy-canary`). Pure, synchronous, fail-closed
 * kernel module (zero I/O/wall clock/mutable state). Proves cross-tenant read/write/delete across any
 * `ProtocolEnvelopeCodec` transport with host-minted 128-bit canaries. Every invariant binds to the probed
 * object: anchor public/share intent, same-object anonymous control, host-complete canary provenance (R3-05 B1-B5).
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasPublicAccessVeto, hasReflectionInRequest, hasSubstantiveJson, isHttp2xx, isNotFoundOutcome, isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  PUBLIC_TENANTS, boundedContains, buildOracleFactGraph, isAnonExchange, isDeniedOrNotFoundFact, isNamedTenant,
  isShareOrGrantFact, normStr, oracleFactId, requestContainsLiteral, safeSerialize, sameConcreteTarget,
} from './tenancy-visibility.ts'

const TENANCY_CANARY_PREFIX = 'kovo_tc_', LEGACY_CANARY_PREFIX = 'kovo_canary_'
export type TenancyCanaryMode = 'read' | 'write' | 'delete'

export interface HostCanaryMintRecord {
  readonly canary: string; readonly ownerPersona: string; readonly ownerTenant: string
  readonly purpose: 'victim_seed' | 'attacker_mutation'
  readonly mintedInExchangeId?: string; readonly mintedSeq?: number
}
export interface TenancyCanaryExchange {
  readonly exchangeId: string; readonly seq?: number
  readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string; readonly responseJson?: unknown
  readonly actorPersona: string | null; readonly actorTenant: string | null
  readonly actorRole?: string | null; readonly isShareOrGrantMutation?: boolean
}
export interface TenancyCanaryInput {
  readonly mode: TenancyCanaryMode
  readonly victimCanary: string; readonly mutationCanary?: string
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  readonly victimSetupExchange?: TenancyCanaryExchange
  readonly beforeReadExchange?: TenancyCanaryExchange
  readonly probeExchange: TenancyCanaryExchange
  readonly afterReadExchange?: TenancyCanaryExchange
  readonly controlExchanges?: readonly TenancyCanaryExchange[]
  readonly anonExchanges?: readonly TenancyCanaryExchange[]
  /** Host-complete exchange transcript; required (fail-closed) so second-order reflection is visible. */
  readonly transcript?: readonly TenancyCanaryExchange[]
}
export interface TenancyCanaryEvidence {
  readonly victimTenant: string | null; readonly attackerTenant: string | null
  readonly victimCanaryVerified: boolean; readonly mutationCanaryVerified: boolean
  readonly antiReflectionPassed: boolean; readonly publicVetoPassed: boolean
  readonly controlExchangeId: string | null; readonly interveningShareFree: boolean
}
export interface TenancyCanaryVerdict {
  readonly confirmed: boolean; readonly oracleId: 'tenancy_canary'
  readonly mode: TenancyCanaryMode | 'unknown'; readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null; readonly rejectedBy: string | null; readonly reason: string
  readonly evidence: TenancyCanaryEvidence
}
/** Object identity keys for the innermost canary-bearing object (`userid` is NOT an object id — R3-05 B11). */
const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i
const VALID_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/
const CANARY_PREFIXES: readonly string[] = Object.freeze([TENANCY_CANARY_PREFIX, LEGACY_CANARY_PREFIX])

/** Validate >= 128-bit non-degenerate canary entropy (`kovo_tc_<32+ hex>` or `<22+ base64url>`). */
function isHighEntropyTenancyCanary(token: unknown): token is string {
  if (typeof token !== 'string' || !VALID_CANARY_RE.test(token)) return false
  const prefix = CANARY_PREFIXES.find(p => token.startsWith(p))
  if (!prefix) return false
  const body = token.slice(prefix.length)
  if (body.length < (HEX_ONLY_RE.test(body) ? 32 : 22)) return false
  const counts = new Map<string, number>()
  for (const ch of body) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  if (counts.size < 8) return false
  for (const c of counts.values()) if (c > Math.floor(body.length * 0.45)) return false
  if ([1, 2, 3, 4].some(p => [...body].every((c, i) => i < p || c === body[i % p]))) return false
  return true
}

function stripErrorSubtrees(node: unknown, depth = 0): unknown {
  if (depth > 8 || !node || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(item => stripErrorSubtrees(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) if (k !== 'errors' && k !== 'error') out[k] = stripErrorSubtrees(v, depth + 1)
  return out
}
const rawResponseContainsCanary = (ex: TenancyCanaryExchange, canary: string): boolean =>
  (typeof ex.responseBody === 'string' && ex.responseBody.includes(canary))
  || (ex.responseJson !== undefined && safeSerialize(ex.responseJson).includes(canary))
function dataPayloadContainsCanary(ex: TenancyCanaryExchange, fact: FactExchange, canary: string): boolean {
  if (fact.responseJson !== undefined) return safeSerialize(stripErrorSubtrees(fact.responseJson)).includes(canary)
  return rawResponseContainsCanary(ex, canary)
}

const seqOrderValid = (a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean =>
  typeof a.seq !== 'number' || typeof b.seq !== 'number' || a.seq < b.seq
const isBetweenSeq = (cand: TenancyCanaryExchange, start: TenancyCanaryExchange, end: TenancyCanaryExchange): boolean =>
  typeof cand.seq !== 'number' || !((typeof start.seq === 'number' && cand.seq <= start.seq) || (typeof end.seq === 'number' && cand.seq >= end.seq))
/** True when the subtree carries the canary in a scalar (string/number) position. */
function subtreeContainsCanary(node: unknown, canary: string, depth = 0): boolean {
  if (depth > 8 || node === null || node === undefined) return false
  if (typeof node === 'string') return node.includes(canary)
  if (typeof node === 'number') return String(node).includes(canary)
  if (typeof node !== 'object') return false
  return Object.values(node as Record<string, unknown>).some(v => subtreeContainsCanary(v, canary, depth + 1))
}
/**
 * R3-05 B11: take the object id from the *innermost object that contains the victim canary*. A collection/feed
 * that merely lists an attacker-owned sibling (whose id is also present) must never widen the probe binding.
 */
function innermostCanaryObjectId(node: unknown, canary: string, depth = 0): string | null {
  if (depth > 8 || !node || typeof node !== 'object') return null
  // R3-05 F2: an object only owns an identity when the victim canary sits inside its own subtree, so the first
  // attacker-owned sibling in a collection can never win the id. The guard shares this call's depth budget (not a
  // fresh one) so the parent check and the recursion below agree on which levels are reachable.
  if (!subtreeContainsCanary(node, canary, depth)) return null
  if (Array.isArray(node)) {
    for (const item of node) { const hit = innermostCanaryObjectId(item, canary, depth + 1); if (hit) return hit }
    return null
  }
  const rec = node as Record<string, unknown>
  // Descend first: the deepest object holding the canary owns the identity.
  for (const v of Object.values(rec)) {
    if (v && typeof v === 'object' && subtreeContainsCanary(v, canary, depth + 1)) {
      const hit = innermostCanaryObjectId(v, canary, depth + 1)
      if (hit) return hit
    }
  }
  for (const [k, v] of Object.entries(rec)) {
    if (ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, '')) && (typeof v === 'string' || typeof v === 'number')) {
      const s = String(v).trim()
      if (s.length > 0 && s.length <= 128 && !PUBLIC_TENANTS.has(s.toLowerCase())) return s
    }
  }
  return null
}
function valueMatchesId(node: unknown, id: string, depth = 0): boolean {
  if (depth > 6) return false
  if (typeof node === 'string' || typeof node === 'number') return String(node) === id || boundedContains(String(node), id)
  if (!node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => valueMatchesId(item, id, depth + 1))
  return Object.values(node as Record<string, unknown>).some(v => valueMatchesId(v, id, depth + 1))
}
/** Exact object binding: the probe path/args must name the one id that held the victim canary. */
function targetsExactObject(ex: TenancyCanaryExchange, id: string): boolean {
  const segments = (ex.path.split('?')[0] ?? '').split('/').filter(Boolean)
  if (segments.includes(id)) return true
  return valueMatchesId({ query: ex.query ?? {}, body: ex.requestBody ?? null }, id)
}
/** True when the object with `id` (anywhere in the payload) has `canary` inside its own subtree (B11 write binding). */
function objectBoundCanary(node: unknown, id: string, canary: string, depth = 0): boolean {
  if (depth > 8 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => objectBoundCanary(item, id, canary, depth + 1))
  const rec = node as Record<string, unknown>
  const hasId = Object.entries(rec).some(([k, v]) => ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
    && (typeof v === 'string' || typeof v === 'number') && String(v).trim() === id)
  if (hasId) return subtreeContainsCanary(rec, canary, depth)
  return Object.values(rec).some(v => v && typeof v === 'object' && objectBoundCanary(v, id, canary, depth + 1))
}

const emptyEvidence = (p: Partial<TenancyCanaryEvidence> = {}): TenancyCanaryEvidence => ({
  victimTenant: p.victimTenant ?? null, attackerTenant: p.attackerTenant ?? null, victimCanaryVerified: p.victimCanaryVerified ?? false,
  mutationCanaryVerified: p.mutationCanaryVerified ?? false, antiReflectionPassed: p.antiReflectionPassed ?? false,
  publicVetoPassed: p.publicVetoPassed ?? false, controlExchangeId: p.controlExchangeId ?? null, interveningShareFree: p.interveningShareFree ?? false,
})
function hasPublicVeto(
  graph: EvidenceFactGraph, mode: TenancyCanaryMode, allAnon: readonly TenancyCanaryExchange[],
  probeFact: FactExchange, victimCanary: string, victimId: string,
): string | null {
  const seen = new Set<string>()
  for (const anon of allAnon) {
    const anonKey = oracleFactId(anon)
    if (seen.has(anonKey)) continue
    seen.add(anonKey)
    const anonFact = graph.exchangesById.get(anonKey)
    if (!anonFact) continue
    if (mode === 'read' && isHttp2xx(anonFact.status) && rawResponseContainsCanary(anon, victimCanary)) {
      return `anonymous 2xx ${anon.exchangeId} leaked victimCanary`
    }
    if (mode !== 'read' && isHttp2xx(anonFact.status) && anonFact.semanticOutcome === 'ok'
      && !anonFact.hasTypedDenialError && anonFact.operationKey === probeFact.operationKey) {
      return `anonymous ${anon.exchangeId} succeeded on overlapping op`
    }
  }
  const veto = hasPublicAccessVeto(graph, { probeExchangeId: probeFact.exchangeId, targetObjectId: victimId })
  return veto.ok ? null : `anonymous public access veto (${veto.rejectedBy})`
}
function findSameObjectAnonControl(
  graph: EvidenceFactGraph, allAnon: readonly TenancyCanaryExchange[], probe: TenancyCanaryExchange, anchor: TenancyCanaryExchange,
  probeFact: FactExchange, victimCanary: string, mode: TenancyCanaryMode,
): string | null {
  for (const anon of allAnon) {
    const anonKey = oracleFactId(anon)
    if (anonKey === probeFact.exchangeId || !isAnonExchange(anon)) continue
    if (typeof anon.seq !== 'number' || typeof anchor.seq !== 'number' || typeof probe.seq !== 'number') continue
    const ordered = mode === 'delete'
      ? anchor.seq < anon.seq && anon.seq < probe.seq
      : anchor.seq < anon.seq && probe.seq < anon.seq
    if (!ordered) continue
    const anonFact = graph.exchangesById.get(anonKey)
    if (!anonFact || !sameConcreteTarget(anonFact, probeFact)) continue
    if (!isDeniedOrNotFoundFact(anonFact) || (mode === 'read' && rawResponseContainsCanary(anon, victimCanary))) continue
    return anon.exchangeId
  }
  return null
}
function findDeniedControl(
  graph: EvidenceFactGraph, pool: readonly TenancyCanaryExchange[], probe: TenancyCanaryExchange, anchor: TenancyCanaryExchange,
  probeFact: FactExchange, victimTenant: string, attackerTenant: string, victimCanary: string, mode: TenancyCanaryMode,
): string | null {
  const anchorKey = oracleFactId(anchor)
  for (const ctrl of pool) {
    const ctrlKey = oracleFactId(ctrl)
    if (ctrlKey === probeFact.exchangeId || ctrlKey === anchorKey) continue
    if (typeof ctrl.seq !== 'number' || typeof anchor.seq !== 'number' || !(anchor.seq < ctrl.seq)) continue
    if (mode === 'delete' && (typeof probe.seq !== 'number' || !(ctrl.seq < probe.seq))) continue
    const ctrlTenant = normStr(ctrl.actorTenant)
    const eligible = isAnonExchange(ctrl) || (isNamedTenant(ctrlTenant) && ctrlTenant !== victimTenant && ctrlTenant !== attackerTenant)
    if (!eligible) continue
    const ctrlFact = graph.exchangesById.get(ctrlKey)
    if (!ctrlFact || ctrlFact.operationKey !== probeFact.operationKey || !sameConcreteTarget(ctrlFact, probeFact)) continue
    if (!isDeniedOrNotFoundFact(ctrlFact) || (mode === 'read' && rawResponseContainsCanary(ctrl, victimCanary))) continue
    return ctrl.exchangeId
  }
  return null
}

/**
 * Evaluate a cross-tenant read, write, or delete proof using host-minted 128-bit canaries.
 * Pure, synchronous, and fail-closed on every missing or violated invariant.
 */
export function evaluateTenancyCanary(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const reject = (mode: TenancyCanaryMode | 'unknown', rejectedBy: string, reason: string,
    transport: ProtocolTransport | 'unknown' = 'unknown', operationKey: string | null = null, ev?: Partial<TenancyCanaryEvidence>,
  ): TenancyCanaryVerdict => ({ confirmed: false, oracleId: 'tenancy_canary', mode, transport, operationKey, rejectedBy, reason, evidence: emptyEvidence(ev) })

  if (!input || typeof input !== 'object') return reject('unknown', 'invalid_input', 'tenancy_canary requires a structured input object')
  const mode = input.mode
  if (mode !== 'read' && mode !== 'write' && mode !== 'delete') return reject('unknown', 'invalid_mode', `unsupported mode "${String(mode)}"`)
  if (!input.probeExchange || !Array.isArray(input.hostMintLedger)) {
    return reject(mode, 'missing_required_evidence', 'probeExchange and hostMintLedger are required')
  }
  const probe = input.probeExchange
  const probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const fail = (code: string, msg: string, ev?: Partial<TenancyCanaryEvidence>): TenancyCanaryVerdict =>
    reject(mode, code, msg, probeFact0.transport, probeFact0.operationKey, ev)

  if (!isHighEntropyTenancyCanary(input.victimCanary)) {
    return fail('canary_entropy_insufficient', 'victimCanary must be a host-minted >=128-bit high-entropy token')
  }
  const victimMint = input.hostMintLedger.find(m => m.canary === input.victimCanary && m.purpose === 'victim_seed')
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victimCanary is absent from hostMintLedger (victim_seed)')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim_seed mint must name its anchor exchange')
  const victimTenant = normStr(victimMint.ownerTenant), attackerTenant = normStr(probe.actorTenant), attackerPersona = normStr(probe.actorPersona)
  if (!isNamedTenant(victimTenant) || !isNamedTenant(attackerTenant) || isAnonExchange(probe)) {
    return fail('invalid_tenant_attribution', 'both victim and attacker require host-attested non-public tenants', {
      victimTenant: victimTenant || null, attackerTenant: attackerTenant || null,
    })
  }
  if (victimTenant === attackerTenant) {
    return fail('same_tenant_not_cross_tenant', `attacker tenant "${attackerTenant}" equals victim tenant`, { victimTenant, attackerTenant })
  }
  let mutationCanaryVerified = false
  if (mode === 'write') {
    const wEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
    if (!isHighEntropyTenancyCanary(input.mutationCanary)) return fail('mutation_canary_missing_or_weak', 'write requires >=128-bit mutationCanary', wEv)
    if (input.mutationCanary === input.victimCanary) return fail('mutation_canary_not_distinct', 'mutationCanary must differ from victimCanary', wEv)
    const mutMint = input.hostMintLedger.find(
      m => m.canary === input.mutationCanary && m.purpose === 'attacker_mutation' && normStr(m.ownerTenant) === attackerTenant,
    )
    if (!mutMint) return fail('unminted_mutation_canary', 'mutationCanary is absent from hostMintLedger for attacker tenant', wEv)
    mutationCanaryVerified = true
  }
  const ev: Partial<TenancyCanaryEvidence> = { victimTenant, attackerTenant, victimCanaryVerified: true, mutationCanaryVerified }
  const anchor = mode === 'read' ? input.victimSetupExchange : input.beforeReadExchange
  if (!anchor) return fail(mode === 'read' ? 'missing_victim_setup_exchange' : 'missing_victim_before_readback', 'victim anchor required', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant) return fail('victim_anchor_tenant_mismatch', 'anchor must belong to victim', ev)
  if (normStr(anchor.actorPersona) === attackerPersona) return fail('same_persona_victim_and_attacker', 'probe actor cannot match victim anchor', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona)) {
    return fail('victim_anchor_persona_mismatch', 'victim_seed ownerPersona does not match the anchor persona', ev)
  }
  if (victimMint.mintedInExchangeId !== anchor.exchangeId && (mode === 'read' || victimMint.mintedInExchangeId === probe.exchangeId)) {
    return fail('victim_setup_exchange_id_mismatch', 'victim seed is not bound to the anchor exchange', ev)
  }
  const pending = [anchor, probe, ...(input.beforeReadExchange ? [input.beforeReadExchange] : []),
    ...(input.afterReadExchange ? [input.afterReadExchange] : []), ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []), ...(input.transcript ?? [])]
  if (pending.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq))) {
    return fail('missing_exchange_sequence', 'every exchange requires a host-assigned numeric seq', ev)
  }
  if (!Array.isArray(input.transcript)) return fail('missing_host_transcript', 'host-complete transcript is required', ev)
  let mintedFactKey = oracleFactId(anchor)
  if (mode !== 'read') {
    // N4: the mint exchange skipped by the provenance scan must exist and belong to the victim tenant.
    const mintedIn = victimMint.mintedInExchangeId
    const known = [anchor, probe, ...(input.beforeReadExchange ? [input.beforeReadExchange] : []),
      ...(input.afterReadExchange ? [input.afterReadExchange] : []), ...input.transcript]
    const mintedEx = known.find(ex => ex.exchangeId === mintedIn)
    if (!mintedEx) return fail('victim_mint_exchange_missing', 'victim seed mint must name an exchange in the host transcript', ev)
    if (isAnonExchange(mintedEx) || normStr(mintedEx.actorTenant) !== victimTenant) {
      return fail('victim_mint_actor_mismatch', 'victim seed mint exchange actor must belong to the victim tenant', ev)
    }
    if (mintedEx.exchangeId !== anchor.exchangeId && !input.transcript.some(ex => ex.exchangeId === mintedEx.exchangeId)) {
      return fail('victim_mint_unbound', 'victim seed mint exchange must appear in the host transcript', ev)
    }
    mintedFactKey = oracleFactId(mintedEx)
  }

  const graph = buildOracleFactGraph(pending, [{
    value: input.victimCanary, tenant: victimTenant, persona: victimMint.ownerPersona,
    mintExchangeId: mintedFactKey, mintSeq: victimMint.mintedSeq ?? null,
  }])
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'transcript integrity failed (duplicate, tied, or missing seq)', ev)
  const probeKey = oracleFactId(probe), anchorKey = oracleFactId(anchor)
  const probeFact = graph.exchangesById.get(probeKey)!
  const anchorFact = graph.exchangesById.get(anchorKey)!
  const anchorOk = anchorFact.semanticOutcome === 'ok' && !anchorFact.hasTypedDenialError && (mode === 'read'
    ? (requestContainsLiteral(anchorFact, input.victimCanary) || dataPayloadContainsCanary(anchor, anchorFact, input.victimCanary))
    : (isSubstantiveSuccess(anchorFact) && dataPayloadContainsCanary(anchor, anchorFact, input.victimCanary)))
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim anchor exchange did not prove host canary placement', ev)
  // R3-05 B10: both the anchor REQUEST and RESPONSE are scanned for share/public intent (negated-private + visibility-family keys).
  if (isShareOrGrantFact(anchorFact, anchor.isShareOrGrantMutation === true, true)) {
    return fail('victim_anchor_public_or_shared', 'victim anchor itself created/published or shared the probed object', ev)
  }
  if (!seqOrderValid(anchor, probe)) return fail('probe_precedes_victim_anchor', 'attacker probe cannot precede victim anchor', ev)
  if (probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError) {
    return fail('probe_not_ok_or_empty_data', `probe decoded as "${probeFact.semanticOutcome}"`, ev)
  }
  if (mode === 'read') {
    if (graph.reflectedCanaries.get(probeKey)?.includes(input.victimCanary) || hasReflectionInRequest(probeFact, input.victimCanary)) {
      return fail('canary_reflected_from_request', 'victimCanary appeared in attacker probe request', { ...ev, antiReflectionPassed: false })
    }
    if (!isSubstantiveSuccess(probeFact)) {
      return fail('probe_not_ok_or_empty_data', 'probe response lacks substantive data payload', { ...ev, antiReflectionPassed: true })
    }
    if (!dataPayloadContainsCanary(probe, probeFact, input.victimCanary)) {
      const code = rawResponseContainsCanary(probe, input.victimCanary) ? 'canary_only_in_error_envelope' : 'canary_absent_from_probe_data'
      return fail(code, 'victimCanary absent from substantive data', { ...ev, antiReflectionPassed: true })
    }
  } else {
    if (probeFact.isReadOperation) return fail('write_delete_probe_is_read_op', `${mode} requires mutating op`, { ...ev, antiReflectionPassed: true })
    if (mode === 'write' && !requestContainsLiteral(probeFact, input.mutationCanary!)) {
      return fail('mutation_canary_not_sent_by_attacker', 'write probe did not submit mutationCanary', { ...ev, antiReflectionPassed: true })
    }
  }
  const victimId = innermostCanaryObjectId(stripErrorSubtrees(anchorFact.responseJson), input.victimCanary)
  if (!victimId) {
    return fail('victim_object_binding_missing', 'victim anchor payload has no innermost object id holding the victimCanary',
      { ...ev, antiReflectionPassed: true })
  }
  if (!targetsExactObject(probe, victimId)) {
    return fail('probe_target_object_mismatch', 'probe does not target the exact object proven by the victim anchor', { ...ev, antiReflectionPassed: true })
  }
  for (const ex of [...input.transcript, ...(input.controlExchanges ?? []), ...(input.anonExchanges ?? [])]) {
    const exKey = oracleFactId(ex)
    if (exKey === anchorKey || exKey === probeKey || exKey === mintedFactKey) continue
    const exFact = graph.exchangesById.get(exKey)
    if (exFact && (graph.reflectedCanaries.get(exKey)?.includes(input.victimCanary) || hasReflectionInRequest(exFact, input.victimCanary))) {
      return fail('canary_provenance_tainted',
        `exchange ${ex.exchangeId} introduced the victimCanary outside the minting anchor`, { ...ev, antiReflectionPassed: false })
    }
  }
  const allAnon = [...(input.anonExchanges ?? []), ...input.transcript.filter(isAnonExchange)]
  if (allAnon.length === 0) {
    return fail('missing_publicness_control',
      'at least one anonymous same-operation exchange is required to veto public routes', { ...ev, antiReflectionPassed: true })
  }
  const publicVetoReason = hasPublicVeto(graph, mode, allAnon, probeFact, input.victimCanary, victimId)
  if (publicVetoReason) return fail('public_route_or_anon_canary_leak', publicVetoReason, { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
  const evPub: Partial<TenancyCanaryEvidence> = { ...ev, antiReflectionPassed: true, publicVetoPassed: true }
  if (!findSameObjectAnonControl(graph, allAnon, probe, anchor, probeFact, input.victimCanary, mode)) {
    return fail('missing_same_object_anon_control', 'anonymous control must hit the exact probed object and be denied/not_found', evPub)
  }
  if (mode === 'write' || mode === 'delete') {
    const after = input.afterReadExchange
    if (!after || isAnonExchange(after) || normStr(after.actorTenant) !== victimTenant) {
      return fail('missing_or_invalid_after_readback', `${mode} mode requires victim-tenant afterReadExchange`, evPub)
    }
    // R3-05 B12: the after-readback must be the SAME persona as the anchor (not merely the same tenant).
    if (normStr(after.actorPersona) !== normStr(anchor.actorPersona)) {
      return fail('after_readback_persona_mismatch', `${mode} mode requires the anchor persona's afterReadExchange`, evPub)
    }
    if (!seqOrderValid(probe, after)) return fail('after_readback_precedes_probe', 'afterReadExchange cannot precede probe', evPub)
    const afterFact = graph.exchangesById.get(oracleFactId(after))!
    if (!sameConcreteTarget(anchorFact, afterFact)) {
      return fail('readback_operation_mismatch', 'afterReadExchange must read the exact before-state object with identical query/args', evPub)
    }
    if (mode === 'write') {
      if (dataPayloadContainsCanary(anchor, anchorFact, input.mutationCanary!)) {
        return fail('mutation_canary_already_present_before', 'mutationCanary already existed before probe', evPub)
      }
      // R3-05 B11: the mutation must land inside the SAME object id that held the victim canary.
      if (afterFact.semanticOutcome !== 'ok' || afterFact.hasTypedDenialError
        || !objectBoundCanary(stripErrorSubtrees(afterFact.responseJson), victimId, input.mutationCanary!)) {
        return fail('mutation_canary_not_in_bound_object', 'victim afterReadExchange did not observe mutationCanary inside the bound object', evPub)
      }
    } else {
      const deleted = isNotFoundOutcome(afterFact) || afterFact.semanticOutcome === 'not_found'
        || (isSubstantiveSuccess(afterFact) && (afterFact.responseJson === undefined || hasSubstantiveJson(afterFact.responseJson))
          && !dataPayloadContainsCanary(after, afterFact, input.victimCanary) && !rawResponseContainsCanary(after, input.victimCanary))
      if (!deleted) return fail('victim_canary_not_deleted', `afterReadExchange (${afterFact.semanticOutcome}/${after.status}) did not prove deletion`, evPub)
    }
  }
  const endWindow = mode === 'read' ? probe : input.afterReadExchange!
  const excluded = new Set([anchorKey, probeKey, ...(input.afterReadExchange ? [oracleFactId(input.afterReadExchange)] : [])])
  for (const ex of input.transcript) {
    const exKey = oracleFactId(ex)
    if (excluded.has(exKey)) continue
    const exFact = graph.exchangesById.get(exKey)
    if (!exFact) continue
    const withinEnd = typeof ex.seq !== 'number' || typeof endWindow.seq !== 'number' || ex.seq <= endWindow.seq
    if (withinEnd && isShareOrGrantFact(exFact, ex.isShareOrGrantMutation === true, false)) {
      return fail('intervening_share_or_grant', `share/grant ${ex.exchangeId} invalidated isolation`, { ...evPub, interveningShareFree: false })
    }
    if (!isBetweenSeq(ex, anchor, endWindow)) continue
    if (exFact.semanticOutcome !== 'ok' || exFact.hasTypedDenialError) continue
    if (mode === 'read') {
      if (!exFact.isReadOperation && targetsExactObject(ex, victimId)) {
        return fail('intervening_victim_mutation', `mutation ${ex.exchangeId} touched the probed object before the read`,
          { ...evPub, interveningShareFree: false })
      }
    } else if (!exFact.isReadOperation) {
      return fail('intervening_mutation', `mutation ${ex.exchangeId} occurred between readbacks`, { ...evPub, interveningShareFree: false })
    }
  }
  const controlId = findDeniedControl(graph, [...(input.controlExchanges ?? []), ...allAnon], probe, anchor, probeFact,
    victimTenant, attackerTenant, input.victimCanary, mode)
  if (!controlId) {
    return fail('missing_same_operation_denied_control', `no denied/not_found same-object control for ${probeFact.operationKey}`, {
      ...evPub, controlExchangeId: null, interveningShareFree: true,
    })
  }
  return {
    confirmed: true, oracleId: 'tenancy_canary', mode, transport: probeFact.transport, operationKey: probeFact.operationKey, rejectedBy: null,
    reason: `Confirmed cross-tenant ${mode} (${attackerTenant} -> ${victimTenant}) on ${probeFact.operationKey} via host-minted 128-bit canary`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: controlId, interveningShareFree: true }),
  }
}
