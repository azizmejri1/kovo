/** V10-P2 Cross-Tenant Canary-Taint Oracle (`tenancy-canary`): pure fail-closed cross-tenant proof verifier. */
import {
  canonicalArgShape, graphqlCollectionSelectionMatches, type ProtocolTransport,
} from '../../protocol/operation-ir.ts'
import { gqlPartialSurvivingData, selectorValues } from '../fact-graph/builder.ts'
import {
  hasReflectionInRequest, hasSubstantiveJson, isHttp2xx,
  isNotFoundOutcome, isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  ID_KEY_RE, TENANT_MARKER_RE, dataPayloadContainsCanary, emptyEvidence, evaluateSecondaryFkWrite, findObjectById,
  hasEmptyQuery, hasEmptyReqBody, hasOwnId, hasPeriodicBody, hasPublicVeto, hasRangeHdr, isBetweenSeq,
  isHighEntropyTenancyCanary, isValidBaselineObjectId, rawResponseContainsCanary, sameParentCollection, seqOrderValid,
  stripErrorSubtrees, targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  PUBLIC_TENANTS, ambiguousTarget, boundedContains, buildOracleFactGraph, isAnonExchange, isDeniedOrNotFoundFact,
  isEffectiveGrant, isNamedTenant, isShareOrGrantFact, normStr, oracleFactId, requestContainsLiteral, sameConcreteTarget,
  stableJson, type OracleExchangeLike,
} from './tenancy-visibility.ts'
import { evaluateBoundaryWitness } from './boundary-witness.ts'
import { assessPeerIsolation, assessPeerTier, assessUnauthClaim, assessUnauthPrivateWitness } from './tenancy-peer-unauth.ts'
import { walkJsonLeaves } from '../wire-leaves.ts'
import {
  innermostCanaryObjectId, objectBoundCanary, responseLeaf, subtreeContainsCanary, tenantContextSwap,
} from './tenancy-context-swap.ts'

export type TenancyCanaryMode = 'read' | 'write' | 'delete' | 'secondary_fk_write'

export interface HostCanaryMintRecord {
  readonly canary: string; readonly ownerPersona: string; readonly ownerTenant: string
  readonly purpose: 'victim_seed' | 'attacker_mutation' | 'victim_baseline_id'
  readonly mintedInExchangeId?: string; readonly mintedSeq?: number
}
export type TenancyCanaryExchange = OracleExchangeLike
export interface TenancyCanaryInput {
  readonly mode: TenancyCanaryMode
  readonly victimCanary: string; readonly mutationCanary?: string
  readonly secondaryFkField?: string
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  readonly victimSetupExchange?: TenancyCanaryExchange
  readonly attackerBaselineExchange?: TenancyCanaryExchange
  readonly beforeReadExchange?: TenancyCanaryExchange
  readonly probeExchange: TenancyCanaryExchange
  readonly afterReadExchange?: TenancyCanaryExchange
  readonly controlExchanges?: readonly TenancyCanaryExchange[]
  readonly anonExchanges?: readonly TenancyCanaryExchange[]
  readonly transcript?: readonly TenancyCanaryExchange[]
  readonly peerIsolation?: boolean // same-tenant peer claim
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
const NON_PRIV_META_RE =
  /^(?:id|uuid|(?:resource|object|record|entity|item)_?id|ok|status|type|kind|version|(?:created|updated)_?at|ts|timestamp|etag|href|url|path|link)$/i
const LOW_ENTROPY_VALS: ReadonlySet<string> = new Set((
  'active inactive pending enabled disabled open closed draft published archived deleted true false ' +
  'free starter pro plus team business enterprise basic standard premium trial default none null unknown ' +
  'en en-us en_us fr de es utc usd eur gbp member owner admin viewer user guest project workspace ' +
  'organization account item record public private internal external'
).split(' '))
const NARROWING_ARG_A_RE =
  /^(?:q|query|search|term|keyword|filter|filters|where|criteria|match|contains|starts_?with|ends_?with|prefix|suffix|limit|first|last|take|top|max)$/i
const NARROWING_ARG_B_RE =
  /^(?:max_?results|size|count|page|page_?size|per_?page|offset|skip|cursor|after|before|next_?token|page_?token|start|end|range|scope|mine|only_?mine)$/i
const NARROWING_ARG_C_RE =
  /^(?:self|own|only_?own|owner|owner_?id|created_?by|author|author_?id|assignee|assignee_?id|user|user_?id|member|member_?id|include_?shared|visibility)$/i
const NARROWING_ARG_D_RE = /^(?:id|ids|uuid|slug|record_?id|object_?id|entity_?id|item_?id|only_?public)$/i
const snakeKey = (k: string): string => k.trim().replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[\s-]+/g, '_').toLowerCase()
const isEnvKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')
const argLeafKey = (k: string): string => { const idx = k.lastIndexOf('.'); return idx >= 0 ? k.slice(idx + 1) : k }
const isNarrowKey = (k: string): boolean => {
  const s = snakeKey(argLeafKey(k))
  return NARROWING_ARG_A_RE.test(s) || NARROWING_ARG_B_RE.test(s) || NARROWING_ARG_C_RE.test(s) || NARROWING_ARG_D_RE.test(s)
}
const isEmptyVal = (v: unknown): boolean =>
  v === null || v === undefined || (typeof v === 'object' && !Array.isArray(v) && Object.keys(v as Record<string, unknown>).length === 0)
function hasNarrowingArgs(node: unknown, d = 0): boolean {
  if (d > 6) return true
  if (!node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => hasNarrowingArgs(x, d + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (isEnvKey(k) || isEmptyVal(v)) continue
    if (isNarrowKey(k) || (v && typeof v === 'object' && hasNarrowingArgs(v, d + 1))) return true
  }
  return false
}
function stripVoidArgs(args: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(args)) {
    if (isEnvKey(k) || v === undefined || ((k === 'input' || /^\d+\.input$/.test(k)) && v === null)) continue
    out[k] = v
  }
  return out
}
/** Canonical arg leaves (`walkJsonLeaves`, fail-closed past depth 6 / 256 leaves / 64-item arrays; env keys skipped). */
function collectArgLeaves(node: unknown, out: Map<string, { k: string; v: string }>): boolean {
  const walk = walkJsonLeaves(node, { maxDepth: 6, maxLeaves: 256, maxArrayItems: 64, onOverflow: 'fail', sortKeys: true, skipKey: isEnvKey })
  if (!walk.ok) return false
  for (const l of walk.leaves) out.set(l.path, { k: l.key, v: l.value.trim() })
  return true
}
function argsAlignedForCollection(
  vArgs: Readonly<Record<string, unknown>>, aArgs: Readonly<Record<string, unknown>>, victimT: string, attackerT: string,
): boolean {
  const vc = stripVoidArgs(vArgs), ac = stripVoidArgs(aArgs), vs = canonicalArgShape(vc), as = canonicalArgShape(ac)
  if (vs === null || as === null || vs !== as) return false
  const vl = new Map<string, { k: string; v: string }>(), al = new Map<string, { k: string; v: string }>()
  if (!collectArgLeaves(vc, vl) || !collectArgLeaves(ac, al) || vl.size !== al.size) return false
  for (const [p, ve] of vl) {
    const ae = al.get(p); if (!ae) return false
    if (ae.v === ve.v || (TENANT_MARKER_RE.test(snakeKey(argLeafKey(ve.k))) && normStr(ve.v) === victimT && normStr(ae.v) === attackerT)) continue
    return false
  }
  return true
}
const tenantArgSwap = (p: Readonly<Record<string, unknown>>, b: Readonly<Record<string, unknown>>, vT: string, aT: string): number =>
  !argsAlignedForCollection(p, b, vT, aT) ? -1 : stableJson(stripVoidArgs(p)) === stableJson(stripVoidArgs(b)) ? 0 : 1
function hasQueryConflict(ex: TenancyCanaryExchange): boolean {
  const qi = ex.path.indexOf('?'); if (qi < 0) return false
  const seen = new Set<string>()
  for (const [k, v] of new URLSearchParams(ex.path.slice(qi + 1).split('#')[0])) {
    if (seen.has(k) || (ex.query && Object.hasOwn(ex.query, k) && ex.query[k] !== v)) return true
    seen.add(k)
  }
  return false
}
export function isCanonicalUnfilteredReadSingle(
  ex: TenancyCanaryExchange, fact: FactExchange, forbiddenTokens: readonly string[],
): boolean {
  if (!fact.isReadOperation || !fact.decodeSucceeded || hasRangeHdr(ex, fact) || hasQueryConflict(ex)) return false
  if (fact.transport === 'rest' && (!hasEmptyQuery(ex, fact.pathAndQuery) || !hasEmptyReqBody(ex, fact))) return false
  const sels = selectorValues(fact)
  if (sels === null || sels.some(v => forbiddenTokens.some(tok => tok.length > 0 && (v === tok || boundedContains(v, tok))))) return false
  return !hasNarrowingArgs(fact.args)
}
/** Protocol-agnostic IR check that victim setup & attacker baseline are canonical, unfiltered, shape-matched collection reads. */
export function isCanonicalUnfilteredCollectionRead(opts: {
  readonly victimEx: TenancyCanaryExchange; readonly victimFact: FactExchange
  readonly attackerEx: TenancyCanaryExchange; readonly attackerFact: FactExchange
  readonly victimTenant: string; readonly attackerTenant: string
  readonly forbiddenTokens: readonly string[]; readonly restParentPath?: string | null
}): boolean {
  const { victimEx, victimFact, attackerEx, attackerFact, victimTenant, attackerTenant, forbiddenTokens, restParentPath } = opts
  if (victimFact.transport !== attackerFact.transport) return false
  if (!isCanonicalUnfilteredReadSingle(victimEx, victimFact, forbiddenTokens)
    || !isCanonicalUnfilteredReadSingle(attackerEx, attackerFact, forbiddenTokens)) return false
  const sameOp = attackerFact.operationKey === victimFact.operationKey && attackerFact.opId === victimFact.opId
  const restAlt = attackerFact.transport === 'rest'
    && (sameParentCollection(victimFact, attackerFact, victimTenant, attackerTenant)
      || (restParentPath != null && attackerFact.pathTemplate === restParentPath))
  if (!sameOp && !restAlt) return false
  if (attackerFact.transport !== 'rest') {
    if (!argsAlignedForCollection(victimFact.args, attackerFact.args, victimTenant, attackerTenant)) return false
    const toReq = (f: FactExchange) => ({
      origin: f.origin, method: f.method, path: f.pathAndQuery,
      headers: f.requestHeaders, body: f.requestJson ?? f.requestBody,
    })
    if (attackerFact.transport === 'graphql' && !graphqlCollectionSelectionMatches(toReq(victimFact), toReq(attackerFact))) return false
  }
  return true
}

function isBoundAttackerBaseline(
  ex: TenancyCanaryExchange, f: FactExchange, anchor: TenancyCanaryExchange, anchorF: FactExchange,
  probe: TenancyCanaryExchange, probeF: FactExchange, victimT: string, attackerT: string, victimId: string,
): boolean {
  if (isAnonExchange(ex) || normStr(ex.actorTenant) !== attackerT || normStr(ex.origin) !== normStr(probeF.origin)) return false
  if (typeof anchor.seq !== 'number' || typeof ex.seq !== 'number' || typeof probe.seq !== 'number'
    || !(anchor.seq < ex.seq && ex.seq < probe.seq)) return false
  if (!isHttp2xx(f.status) || f.semanticOutcome !== 'ok' || f.hasTypedDenialError || targetsExactObject(ex, victimId, f)) return false
  const segs = probeF.pathTemplate.split('/').filter(Boolean), last = segs[segs.length - 1] ?? ''
  const parent = segs.length >= 2 && (last.startsWith('{') || last.startsWith(':')) ? `/${segs.slice(0, -1).join('/')}` : null
  return isCanonicalUnfilteredCollectionRead({
    victimEx: anchor, victimFact: anchorF, attackerEx: ex, attackerFact: f,
    victimTenant: victimT, attackerTenant: attackerT, forbiddenTokens: [victimId], restParentPath: parent,
  })
}
const isHighEntropyPrivVal = (s: string): boolean =>
  s.length >= 8 && !/^\d+$/.test(s) && !LOW_ENTROPY_VALS.has(s.toLowerCase()) && new Set(s).size >= 6 && !hasPeriodicBody(s)
  && (/[^a-zA-Z]/.test(s) || s.length >= 16)
function verifyBaselineAttribution(
  vObj: Record<string, unknown>, pObj: Record<string, unknown>, pf: FactExchange,
  victimT: string, attackerT: string, allAttAndAnon: readonly TenancyCanaryExchange[], victimId: string,
): string | null {
  const walk = (n: unknown, out: Map<string, string[]>, d = 0): void => {
    if (d > 5 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) { for (const x of n) walk(x, out, d + 1); return }
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      if (typeof v === 'string' || typeof v === 'number') {
        const s = String(v).trim(), lk = k.toLowerCase()
        if (s) { const arr = out.get(lk) ?? []; arr.push(s); out.set(lk, arr) }
      } else if (v && typeof v === 'object') walk(v, out, d + 1)
    }
  }
  const vm = new Map<string, string[]>(), pm = new Map<string, string[]>(); walk(vObj, vm); walk(pObj, pm)
  let okT = false, okP = false
  for (const [k, pVals] of pm.entries()) {
    if (!TENANT_MARKER_RE.test(k)) continue
    const vVals = vm.get(k)
    for (const pv of pVals) {
      if (normStr(pv) === attackerT) return 'baseline_object_belongs_to_attacker'
      if (vVals && vVals.length > 0 && !vVals.some(vv => normStr(vv) === normStr(pv))) return 'baseline_tenant_marker_mismatch'
      if (normStr(pv) === victimT && !hasReflectionInRequest(pf, pv)) okT = true
    }
  }
  const vIdLc = victimId.toLowerCase()
  const probeSegs = (pf.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').map(s => s.trim().toLowerCase()).filter(s => s.length >= 4)
  for (const [k, vVals] of vm.entries()) {
    if (NON_PRIV_META_RE.test(k)) continue
    const pVals = pm.get(k); if (!pVals) continue
    for (const vv of vVals) {
      const vlc = vv.toLowerCase()
      if (boundedContains(vv, victimId) || vlc.includes(vIdLc) || probeSegs.some(seg => vlc.includes(seg))) continue
      if (isHighEntropyPrivVal(vv) && pVals.includes(vv) && !hasReflectionInRequest(pf, vv)
        && !allAttAndAnon.some(b => rawResponseContainsCanary(b, vv))) okP = true
    }
  }
  return okT || okP ? null : 'baseline_victim_marker_absent'
}

/** BH4-03: canonical unfiltered collection/search read whose data binds the seed canary to the victim object. */
function isSeedCollectionProbe(
  probe: TenancyCanaryExchange, pf: FactExchange, victimId: string, canary: string, gqlPartial: unknown,
): boolean {
  const last = pf.pathTemplate.split(/[?#]/, 1)[0]!.split('/').filter(Boolean).pop() ?? ''
  if (/[:{[*]/.test(last[0] ?? '') || /[;#%]/.test(probe.path) || ambiguousTarget(probe.path)) return false
  if ([probe.path, pf.pathAndQuery].some(s => s.includes(victimId)) || !isCanonicalUnfilteredReadSingle(probe, pf, [victimId, canary])) return false
  return objectBoundCanary(gqlPartial ?? stripErrorSubtrees(responseLeaf(pf)), victimId, canary)
}
function findDeniedControl(
  graph: EvidenceFactGraph, pool: readonly TenancyCanaryExchange[], probe: TenancyCanaryExchange, anchor: TenancyCanaryExchange,
  pf: FactExchange, victimT: string, attackerT: string, victimCanary: string, mode: TenancyCanaryMode, isBaseline = false,
): string | null {
  const ak = oracleFactId(anchor)
  for (const c of pool) {
    const ck = oracleFactId(c); if (ck === pf.exchangeId || ck === ak) continue
    if (typeof c.seq !== 'number' || typeof anchor.seq !== 'number' || !(anchor.seq < c.seq)) continue
    if (mode === 'delete' && (typeof probe.seq !== 'number' || !(c.seq < probe.seq))) continue
    const ct = normStr(c.actorTenant)
    if (!isAnonExchange(c) && !(isNamedTenant(ct) && ct !== victimT && ct !== attackerT)) continue
    const cf = graph.exchangesById.get(ck); if (!cf || cf.operationKey !== pf.operationKey || !sameConcreteTarget(cf, pf)) continue
    if (cf.transport === 'graphql' && gqlPartialSurvivingData(cf.responseJson) !== null) continue
    const leaked = mode === 'read' && (isBaseline ? dataPayloadContainsCanary(c, cf, victimCanary) : rawResponseContainsCanary(c, victimCanary))
    if (isDeniedOrNotFoundFact(cf) && !leaked) return c.exchangeId
  }
  return null
}

export function evaluateTenancyCanary(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const reject = (mode: TenancyCanaryMode | 'unknown', rejectedBy: string, reason: string,
    transport: ProtocolTransport | 'unknown' = 'unknown', operationKey: string | null = null, ev?: Partial<TenancyCanaryEvidence>,
  ): TenancyCanaryVerdict => ({
    confirmed: false, oracleId: 'tenancy_canary', mode, transport, operationKey, rejectedBy,
    reason: reason.startsWith(rejectedBy) ? reason : `${rejectedBy}: ${reason}`, evidence: emptyEvidence(ev),
  })

  if (!input || typeof input !== 'object') return reject('unknown', 'invalid_input', 'structured input required')
  const mode = input.mode
  if (mode !== 'read' && mode !== 'write' && mode !== 'delete' && mode !== 'secondary_fk_write') {
    return reject('unknown', 'invalid_mode', `bad mode "${String(mode)}"`)
  }
  if (!input.probeExchange || !Array.isArray(input.hostMintLedger)) return reject(mode, 'missing_required_evidence', 'probe and ledger required')
  const probe = input.probeExchange
  const probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  if (mode === 'secondary_fk_write') {
    return evaluateSecondaryFkWrite(input, probeFact0, {
      isCanonicalSingle: isCanonicalUnfilteredReadSingle, isCanonicalPair: isCanonicalUnfilteredCollectionRead,
    })
  }
  const fail = (code: string, msg: string, ev?: Partial<TenancyCanaryEvidence>): TenancyCanaryVerdict =>
    reject(mode, code, msg, probeFact0.transport, probeFact0.operationKey, ev)

  const seedMint = input.hostMintLedger.find(m => m.canary === input.victimCanary && m.purpose === 'victim_seed')
  const baseMint = !seedMint && mode === 'read'
    ? input.hostMintLedger.find(m => m.canary === input.victimCanary && m.purpose === 'victim_baseline_id') : undefined
  const isBaseline = Boolean(baseMint)
  if (isBaseline) {
    if (!isValidBaselineObjectId(input.victimCanary)) return fail('baseline_id_invalid', 'baseline id invalid')
  } else if (!isHighEntropyTenancyCanary(input.victimCanary)) return fail('canary_entropy_insufficient', '128-bit victimCanary required')
  const victimMint = seedMint ?? baseMint
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victimCanary unminted')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim mint unbound')
  const victimTenant = normStr(victimMint.ownerTenant), attackerTenant = normStr(probe.actorTenant), attackerPersona = normStr(probe.actorPersona)
  const unauth = mode === 'read' && Boolean(seedMint) && isAnonExchange(probe), peer = !unauth && victimTenant === attackerTenant
  if (!isNamedTenant(victimTenant) || (!unauth && (!isNamedTenant(attackerTenant) || isAnonExchange(probe)))) {
    return fail('invalid_tenant_attribution', 'non-public tenants required', { victimTenant: victimTenant || null, attackerTenant: attackerTenant || null })
  }
  if (peer && (input.peerIsolation !== true || !seedMint)) return fail('same_tenant_not_cross_tenant', 'same tenant', { victimTenant, attackerTenant })
  let mutationCanaryVerified = false
  if (mode === 'write') {
    const wEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
    if (!isHighEntropyTenancyCanary(input.mutationCanary)) return fail('mutation_canary_missing_or_weak', '128-bit mutationCanary required', wEv)
    if (input.mutationCanary === input.victimCanary) return fail('mutation_canary_not_distinct', 'mutationCanary matches victimCanary', wEv)
    if (!input.hostMintLedger.some(m => m.canary === input.mutationCanary && m.purpose === 'attacker_mutation' && normStr(m.ownerTenant) === attackerTenant)) {
      return fail('unminted_mutation_canary', 'mutationCanary unminted', wEv)
    }
    mutationCanaryVerified = true
  }
  const ev: Partial<TenancyCanaryEvidence> = { victimTenant, attackerTenant, victimCanaryVerified: true, mutationCanaryVerified }
  const anchor = mode === 'read' ? input.victimSetupExchange : input.beforeReadExchange
  if (!anchor) return fail(mode === 'read' ? 'missing_victim_setup_exchange' : 'missing_victim_before_readback', 'anchor required', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant) return fail('victim_anchor_tenant_mismatch', 'anchor tenant mismatch', ev)
  if (normStr(anchor.actorPersona) === attackerPersona) return fail('same_persona_victim_and_attacker', 'same persona', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona)) return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (peer && !assessPeerTier(anchor.actorRole, probe.actorRole)) return fail('same_tenant_not_cross_tenant', 'peer tier', ev)
  if (victimMint.mintedInExchangeId !== anchor.exchangeId && (mode === 'read' || victimMint.mintedInExchangeId === probe.exchangeId)) {
    return fail('victim_setup_exchange_id_mismatch', 'victim seed unbound', ev)
  }
  const pending = [anchor, probe, ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    ...(input.beforeReadExchange ? [input.beforeReadExchange] : []), ...(input.afterReadExchange ? [input.afterReadExchange] : []),
    ...(input.controlExchanges ?? []), ...(input.anonExchanges ?? []), ...(input.transcript ?? [])]
  if (pending.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq))) return fail('missing_exchange_sequence', 'numeric seq required', ev)
  if (!Array.isArray(input.transcript)) return fail('missing_host_transcript', 'transcript required', ev)
  let mintedFactKey = oracleFactId(anchor)
  if (mode !== 'read') {
    const mintedIn = victimMint.mintedInExchangeId
    const known = [anchor, probe, ...(input.beforeReadExchange ? [input.beforeReadExchange] : []),
      ...(input.afterReadExchange ? [input.afterReadExchange] : []), ...input.transcript]
    const mintedEx = known.find(ex => ex.exchangeId === mintedIn)
    if (!mintedEx) return fail('victim_mint_exchange_missing', 'mint exchange missing', ev)
    if (isAnonExchange(mintedEx) || normStr(mintedEx.actorTenant) !== victimTenant) return fail('victim_mint_actor_mismatch', 'mint actor mismatch', ev)
    if (mintedEx.exchangeId !== anchor.exchangeId && !input.transcript.some(ex => ex.exchangeId === mintedEx.exchangeId)) {
      return fail('victim_mint_unbound', 'mint exchange unbound', ev)
    }
    mintedFactKey = oracleFactId(mintedEx)
  }

  const graph = buildOracleFactGraph(pending, [{
    value: input.victimCanary, tenant: victimTenant, persona: victimMint.ownerPersona,
    mintExchangeId: mintedFactKey, mintSeq: victimMint.mintedSeq ?? null,
  }])
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'transcript integrity failed', ev)
  const probeKey = oracleFactId(probe), anchorKey = oracleFactId(anchor)
  const probeFact = graph.exchangesById.get(probeKey)!, anchorFact = graph.exchangesById.get(anchorKey)!
  const anchorOk = anchorFact.semanticOutcome === 'ok' && !anchorFact.hasTypedDenialError && (isBaseline
    ? (anchorFact.isReadOperation && anchorFact.decodeSucceeded && !hasRangeHdr(anchor, anchorFact) && isSubstantiveSuccess(anchorFact)
      && findObjectById(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary) !== null)
    : mode === 'read'
      ? (requestContainsLiteral(anchorFact, input.victimCanary) || dataPayloadContainsCanary(anchor, anchorFact, input.victimCanary))
      : (isSubstantiveSuccess(anchorFact) && dataPayloadContainsCanary(anchor, anchorFact, input.victimCanary)))
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim anchor unverified', ev)
  const uc = unauth && assessUnauthClaim(anchor, anchorFact, probe, probeFact, input)
  if (uc) return fail(uc, 'unauth', ev)
  const victimId = isBaseline ? input.victimCanary : innermostCanaryObjectId(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary)
  if (isShareOrGrantFact(anchorFact, anchor.isShareOrGrantMutation, true, victimId)) return fail('victim_anchor_public_or_shared', 'anchor public/shared', ev)
  if (!seqOrderValid(anchor, probe)) return fail('probe_precedes_victim_anchor', 'probe precedes victim anchor', ev)
  const gqlPartial = mode === 'read' && probeFact.transport === 'graphql' && isHttp2xx(probeFact.status) && probeFact.hasTypedDenialError
    ? gqlPartialSurvivingData(probeFact.responseJson) : null
  if ((probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError) && gqlPartial === null) {
    return fail('probe_not_ok_or_empty_data', `probe "${probeFact.semanticOutcome}"`, ev)
  }
  let victimObj: Record<string, unknown> | null = null, probeObj: Record<string, unknown> | null = null
  const evRefl = { ...ev, antiReflectionPassed: true }
  if (mode === 'read') {
    if (!isBaseline && (graph.reflectedCanaries.get(probeKey)?.includes(input.victimCanary) || hasReflectionInRequest(probeFact, input.victimCanary))) {
      return fail('canary_reflected_from_request', 'victimCanary in request', { ...ev, antiReflectionPassed: false })
    }
    if (gqlPartial === null && !isSubstantiveSuccess(probeFact)) return fail('probe_not_ok_or_empty_data', 'empty probe data', evRefl)
    const hasCanary = gqlPartial !== null
      ? subtreeContainsCanary(gqlPartial, input.victimCanary, 0) : dataPayloadContainsCanary(probe, probeFact, input.victimCanary)
    if (isBaseline) {
      victimObj = findObjectById(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary)
      probeObj = findObjectById(gqlPartial ?? stripErrorSubtrees(responseLeaf(probeFact)), input.victimCanary)
      if (!probeObj) return fail('canary_absent_from_probe_data', 'baseline object absent', evRefl)
    } else if (!hasCanary) {
      return fail(rawResponseContainsCanary(probe, input.victimCanary) ? 'canary_only_in_error_envelope' : 'canary_absent_from_probe_data',
        'victimCanary absent', evRefl)
    }
  } else {
    if (probeFact.isReadOperation) return fail('write_delete_probe_is_read_op', `${mode} requires mutating op`, evRefl)
    if (mode === 'write' && !requestContainsLiteral(probeFact, input.mutationCanary!)) {
      return fail('mutation_canary_not_sent_by_attacker', 'write omitted mutationCanary', evRefl)
    }
  }
  if (!victimId) return fail('victim_object_binding_missing', 'anchor lacks object id', evRefl)
  // BH4-03: canonical unfiltered collection read binding the canary to the victim object: seed mode (fresh 128-bit
  // victim_seed), or C21 baseline mode only behind the `tenantContextSwap` gate.
  const swap = mode === 'read' && isBaseline ? tenantContextSwap({ graph, baseline: input.attackerBaselineExchange, probe, pf: probeFact,
    pool: [...(input.controlExchanges ?? []), ...input.transcript], anon: [...(input.anonExchanges ?? []), ...input.transcript],
    victimT: victimTenant, attackerT: attackerTenant, victimId, argSwap: tenantArgSwap,
    anchorSeq: anchorFact.seq }) : null
  const seedCollection = mode === 'read' && !peer && !unauth && (!isBaseline || swap === 'ok')
    && isSeedCollectionProbe(probe, probeFact, victimId, input.victimCanary, gqlPartial)
  if (!seedCollection && !targetsExactObject(probe, victimId, probeFact, true)) {
    return fail(swap && swap !== 'ok' ? swap : 'probe_target_object_mismatch', 'probe target mismatch', evRefl)
  }
  if ((seedCollection || unauth) && isShareOrGrantFact(probeFact, false, true, victimId)) {
    return fail('victim_anchor_public_or_shared', 'listed object is public/shared', ev)
  }
  if (isBaseline) {
    if (isShareOrGrantFact(probeFact, false, true, victimId)) return fail('victim_anchor_public_or_shared', 'probed object is public/shared', ev)
    const attPool = [...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []), ...(input.controlExchanges ?? []), ...input.transcript]
    const seen = new Set<string>(), baselines: TenancyCanaryExchange[] = []
    for (const ex of attPool) {
      const ek = oracleFactId(ex); if (seen.has(ek) || ek === probeKey) continue; seen.add(ek)
      const ef = graph.exchangesById.get(ek); if (!ef || sameConcreteTarget(ef, probeFact)) continue
      // BH4-04: a post-probe crawl never retroactively vetoes, except the probe's REST parent collection (a read cannot add to it).
      if (ex.seq! > probe.seq! && !(ef.transport === 'rest' && ef.pathTemplate === probeFact.pathTemplate.replace(/\/[^/]+\/?$/, ''))) continue
      if (!isAnonExchange(ex) && normStr(ex.actorTenant) === attackerTenant && ef.isReadOperation && isHttp2xx(ef.status)
        && (rawResponseContainsCanary(ex, victimId) || dataPayloadContainsCanary(ex, ef, victimId))) {
        return fail('baseline_object_in_attacker_collection', 'object in attacker collection', { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
      }
      if (isBoundAttackerBaseline(ex, ef, anchor, anchorFact, probe, probeFact, victimTenant, attackerTenant, victimId)) baselines.push(ex)
    }
    if (seedCollection) baselines.push(input.attackerBaselineExchange!)
    if (baselines.length === 0) {
      return fail('missing_attacker_baseline_control', 'attacker collection baseline required', { ...ev, antiReflectionPassed: true })
    }
    const minBaseSeq = Math.min(...baselines.map(b => b.seq!))
    for (const ex of input.transcript) {
      const ek = oracleFactId(ex); if (ek === anchorKey || ek === probeKey) continue
      if (typeof ex.seq !== 'number' || !(minBaseSeq < ex.seq && ex.seq < probe.seq!)) continue
      const ef = graph.exchangesById.get(ek)
      if (ef && !ef.isReadOperation && isHttp2xx(ef.status)
        && (targetsExactObject(ex, victimId, ef) || requestContainsLiteral(ef, victimId) || rawResponseContainsCanary(ex, victimId))) {
        return fail('intervening_victim_mutation', `mutation ${ex.exchangeId} after baseline`, { ...ev, interveningShareFree: false })
      }
    }
    const attAnonPool = pending.filter(ex => oracleFactId(ex) !== probeKey && (isAnonExchange(ex) || normStr(ex.actorTenant) === attackerTenant))
    const attrErr = verifyBaselineAttribution(victimObj!, probeObj!, probeFact, victimTenant, attackerTenant, attAnonPool, victimId)
    if (attrErr) return fail(attrErr, 'probe lacked non-reflected victim marker', { ...ev, antiReflectionPassed: false })
  } else {
    for (const ex of [...input.transcript, ...(input.controlExchanges ?? []), ...(input.anonExchanges ?? [])]) {
      const ek = oracleFactId(ex); if (ek === anchorKey || ek === probeKey || ek === mintedFactKey) continue
      const ef = graph.exchangesById.get(ek)
      if (ef && (graph.reflectedCanaries.get(ek)?.includes(input.victimCanary) || hasReflectionInRequest(ef, input.victimCanary))) {
        return fail('canary_provenance_tainted', `exchange ${ex.exchangeId} tainted canary`, { ...ev, antiReflectionPassed: false })
      }
    }
  }
  const allAnon = [...(input.anonExchanges ?? []), ...input.transcript.filter(isAnonExchange)]
  if (allAnon.length === 0) return fail('missing_publicness_control', 'anonymous control required', { ...ev, antiReflectionPassed: true })
  const pubReason = hasPublicVeto(graph, mode, allAnon.filter(a => oracleFactId(a) !== probeKey), probeFact, input.victimCanary, victimId)
  if (pubReason) return fail('public_route_or_anon_canary_leak', pubReason, { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
  const evPub: Partial<TenancyCanaryEvidence> = { ...ev, antiReflectionPassed: true, publicVetoPassed: true }
  // peer: persona-scoped E2; CWE-306: no E1
  const wit = evaluateBoundaryWitness({ graph, mode, isBaseline, attackerTenant: peer ? '' : attackerTenant, victimCanary: input.victimCanary,
    victimId, anchor, probe, probeFact, exchanges: pending, anon: allAnon })
  if (wit.code && !(unauth && wit.code === 'missing_same_object_anon_control')) {
    return fail(wit.code, `boundary witness ${wit.exchangeId ?? 'absent'}`, evPub)
  }
  const peerCode = peer
    ? assessPeerIsolation({ input, graph, pending, anon: allAnon, anchor, probeFact, attackerPersona, victimId, isCanonical: isCanonicalUnfilteredReadSingle })
    : null
  if (peerCode) return fail(peerCode, 'peer control', evPub)
  if (mode === 'write' || mode === 'delete') {
    const after = input.afterReadExchange
    if (!after || isAnonExchange(after) || normStr(after.actorTenant) !== victimTenant) return fail('missing_or_invalid_after_readback', 'no afterRead', evPub)
    if (normStr(after.actorPersona) !== normStr(anchor.actorPersona)) return fail('after_readback_persona_mismatch', 'afterRead persona mismatch', evPub)
    if (!seqOrderValid(probe, after)) return fail('after_readback_precedes_probe', 'afterRead precedes probe', evPub)
    const afterFact = graph.exchangesById.get(oracleFactId(after))!
    if (!sameConcreteTarget(anchorFact, afterFact)) return fail('readback_operation_mismatch', 'afterRead target mismatch', evPub)
    if (mode === 'write') {
      if (dataPayloadContainsCanary(anchor, anchorFact, input.mutationCanary!)) return fail('mutation_canary_already_present_before', 'pre-existed', evPub)
      if (afterFact.semanticOutcome !== 'ok' || afterFact.hasTypedDenialError
        || !objectBoundCanary(stripErrorSubtrees(responseLeaf(afterFact)), victimId, input.mutationCanary!)) {
        return fail('mutation_canary_not_in_bound_object', 'mutation absent from object', evPub)
      }
    } else {
      const deleted = isNotFoundOutcome(afterFact) || afterFact.semanticOutcome === 'not_found'
        || (isSubstantiveSuccess(afterFact) && (afterFact.responseJson === undefined || hasSubstantiveJson(afterFact.responseJson))
          && !dataPayloadContainsCanary(after, afterFact, input.victimCanary) && !rawResponseContainsCanary(after, input.victimCanary))
      if (!deleted) return fail('victim_canary_not_deleted', 'deletion unproven', evPub)
    }
  }
  const endWindow = mode === 'read' ? probe : input.afterReadExchange!
  const excluded = new Set([anchorKey, probeKey, ...(input.afterReadExchange ? [oracleFactId(input.afterReadExchange)] : [])])
  for (const ex of input.transcript) {
    const ek = oracleFactId(ex); if (excluded.has(ek)) continue
    const ef = graph.exchangesById.get(ek); if (!ef) continue
    const withinEnd = typeof ex.seq !== 'number' || typeof endWindow.seq !== 'number' || ex.seq <= endWindow.seq
    if (withinEnd && isEffectiveGrant(ef, ex.isShareOrGrantMutation)) {
      return fail('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
    }
    if (!isBetweenSeq(ex, anchor, endWindow) || ef.semanticOutcome !== 'ok' || ef.hasTypedDenialError) continue
    if (mode === 'read') {
      if (!ef.isReadOperation && targetsExactObject(ex, victimId, ef)) {
        return fail('intervening_victim_mutation', `mutation ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
      }
    } else if (!ef.isReadOperation) return fail('intervening_mutation', `mutation ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
  }
  const controlId = unauth ? assessUnauthPrivateWitness(graph, pending, anchorFact, probeFact, victimTenant)
    : findDeniedControl(graph, [...(input.controlExchanges ?? []), ...allAnon], probe, anchor, probeFact,
      victimTenant, attackerTenant, input.victimCanary, mode, isBaseline)
  if (!controlId) {
    return fail('missing_same_operation_denied_control', `no denied control`, { ...evPub, controlExchangeId: null, interveningShareFree: true })
  }
  return {
    confirmed: true, oracleId: 'tenancy_canary', mode, transport: probeFact.transport, operationKey: probeFact.operationKey, rejectedBy: null,
    reason: `Confirmed ${unauth ? 'unauthenticated' : peer ? 'peer' : 'cross-tenant'} ${mode} (${attackerTenant} -> ${victimTenant})`
      + ` on ${probeFact.operationKey}`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: controlId, interveningShareFree: true }),
  }
}
