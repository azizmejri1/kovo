/**
 * V10-W7 Cross-Tenant Secondary-FK Write Oracle helper (`tenancy-secondary-fk`) + shared pure helpers
 * for `tenancy-canary`. Strictly pure, synchronous, fail-closed (zero I/O, wall clock, mutable state).
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasPublicAccessVeto, hasReflectionInRequest, isAuthDenied, isHttp2xx, isHttpAuthDenied, isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import type {
  TenancyCanaryEvidence, TenancyCanaryExchange, TenancyCanaryInput, TenancyCanaryMode, TenancyCanaryVerdict,
} from './tenancy-canary.ts'
import {
  PUBLIC_TENANTS, boundedContains, buildOracleFactGraph, isAnonExchange, isNamedTenant,
  isShareOrGrantFact, normStr, oracleFactId, requestContainsLiteral, safeSerialize, sameConcreteTarget,
} from './tenancy-visibility.ts'

const TENANCY_CANARY_PREFIX = 'kovo_tc_', LEGACY_CANARY_PREFIX = 'kovo_canary_'
export const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i
const VALID_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const BASELINE_ID_RE = /^[A-Za-z0-9_.:-]{8,128}$/
const GENERIC_BASELINE_RE =
  /^(?:default|example|sample|public|shared|global|system|template|welcome|onboarding|demo|test|null|undefined|0+)$/i
export const TENANT_MARKER_RE =
  /^(?:org|org_?id|organization|organization_?id|tenant|tenant_?id|workspace|workspace_?id|account_?id|owner_?tenant)$/i
const FK_FIELD_RE = /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/
const NON_FK_META_RE = /^(?:id|uuid|ok|status|type|kind|message|error|errors|data|result|json)$/i
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/
const CANARY_PREFIXES: readonly string[] = Object.freeze([TENANCY_CANARY_PREFIX, LEGACY_CANARY_PREFIX])

export const hasPeriodicBody = (s: string): boolean => [1, 2, 3, 4].some(p => [...s].every((c, i) => i < p || c === s[i % p]))
export const hasOwnId = (rec: Record<string, unknown>, id: string): boolean =>
  Object.entries(rec).some(([k, v]) => ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
    && (typeof v === 'string' || typeof v === 'number') && String(v).trim() === id)
const hasAnyRecordId = (rec: Record<string, unknown>): boolean =>
  Object.entries(rec).some(([k, v]) => ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
    && (typeof v === 'string' || typeof v === 'number') && String(v).trim().length > 0)

export function isHighEntropyTenancyCanary(token: unknown): token is string {
  if (typeof token !== 'string' || !VALID_CANARY_RE.test(token)) return false
  const pfx = CANARY_PREFIXES.find(p => token.startsWith(p)); if (!pfx) return false
  const body = token.slice(pfx.length); if (body.length < (HEX_ONLY_RE.test(body) ? 32 : 22)) return false
  const counts = new Map<string, number>(); for (const ch of body) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  if (counts.size < 8) return false
  for (const c of counts.values()) if (c > Math.floor(body.length * 0.45)) return false
  return !hasPeriodicBody(body)
}
export function isValidBaselineObjectId(token: unknown): token is string {
  if (typeof token !== 'string' || token.trim() !== token || !BASELINE_ID_RE.test(token)) return false
  if (PUBLIC_TENANTS.has(token.toLowerCase()) || GENERIC_BASELINE_RE.test(token) || /^\d+$/.test(token)) return false
  const u = new Set(token).size
  return u >= 4 && !hasPeriodicBody(token) && (/\d/.test(token) || (token.length >= 12 && u >= 6))
}
export function findObjectById(node: unknown, id: string, d = 0): Record<string, unknown> | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) { for (const x of node) { const h = findObjectById(x, id, d + 1); if (h) return h } return null }
  const rec = node as Record<string, unknown>
  for (const v of Object.values(rec)) if (v && typeof v === 'object') { const h = findObjectById(v, id, d + 1); if (h) return h }
  return hasOwnId(rec, id) ? rec : null
}
export const hasEmptyQuery = (ex: TenancyCanaryExchange, pq: string): boolean =>
  Object.keys(ex.query ?? {}).length === 0 && [ex.path, pq].every(s => { const q = (s.split('#')[0] ?? '').split('?')[1]; return !q?.trim() })
export const hasEmptyReqBody = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  (ex.requestBody == null || (typeof ex.requestBody === 'string' && !ex.requestBody.trim())) && !f.requestBody?.trim() && f.requestJson == null
export const hasRangeHdr = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  Object.keys(ex.requestHeaders ?? {}).some(k => k.toLowerCase() === 'range') || Object.hasOwn(f.requestHeaders, 'range')

export function stripErrorSubtrees(node: unknown, depth = 0): unknown {
  if (depth > 8 || !node || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(item => stripErrorSubtrees(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) if (k !== 'errors' && k !== 'error') out[k] = stripErrorSubtrees(v, depth + 1)
  return out
}
export const rawResponseContainsCanary = (ex: TenancyCanaryExchange, canary: string): boolean =>
  (typeof ex.responseBody === 'string' && ex.responseBody.includes(canary))
  || (ex.responseJson !== undefined && safeSerialize(ex.responseJson).includes(canary))
export function dataPayloadContainsCanary(ex: TenancyCanaryExchange, fact: FactExchange, canary: string): boolean {
  if (fact.responseJson !== undefined) return safeSerialize(stripErrorSubtrees(fact.responseJson)).includes(canary)
  return rawResponseContainsCanary(ex, canary)
}
export const seqOrderValid = (a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean =>
  typeof a.seq !== 'number' || typeof b.seq !== 'number' || a.seq < b.seq
export const isBetweenSeq = (cand: TenancyCanaryExchange, start: TenancyCanaryExchange, end: TenancyCanaryExchange): boolean =>
  typeof cand.seq !== 'number' || !((typeof start.seq === 'number' && cand.seq <= start.seq) || (typeof end.seq === 'number' && cand.seq >= end.seq))
function valueMatchesId(node: unknown, id: string, d = 0): boolean {
  if (d > 6) return false
  if (typeof node === 'string' || typeof node === 'number') return String(node) === id || boundedContains(String(node), id)
  if (!node || typeof node !== 'object') return false
  return (Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)).some(x => valueMatchesId(x, id, d + 1))
}
export function targetsExactObject(ex: TenancyCanaryExchange, id: string): boolean {
  return (ex.path.split('?')[0] ?? '').split('/').includes(id) || valueMatchesId({ query: ex.query ?? {}, body: ex.requestBody ?? null }, id)
}
export const emptyEvidence = (p: Partial<TenancyCanaryEvidence> = {}): TenancyCanaryEvidence => ({
  victimTenant: p.victimTenant ?? null, attackerTenant: p.attackerTenant ?? null, victimCanaryVerified: p.victimCanaryVerified ?? false,
  mutationCanaryVerified: p.mutationCanaryVerified ?? false, antiReflectionPassed: p.antiReflectionPassed ?? false,
  publicVetoPassed: p.publicVetoPassed ?? false, controlExchangeId: p.controlExchangeId ?? null, interveningShareFree: p.interveningShareFree ?? false,
})
export function hasPublicVeto(
  graph: EvidenceFactGraph, mode: TenancyCanaryMode, allAnon: readonly TenancyCanaryExchange[],
  pf: FactExchange, victimCanary: string, victimId: string,
): string | null {
  const seen = new Set<string>()
  for (const anon of allAnon) {
    const ak = oracleFactId(anon); if (seen.has(ak)) continue; seen.add(ak)
    const af = graph.exchangesById.get(ak); if (!af) continue
    if (mode === 'read' && isHttp2xx(af.status) && rawResponseContainsCanary(anon, victimCanary)) return `anon 2xx ${anon.exchangeId} leaked canary`
    if (mode !== 'read' && isHttp2xx(af.status) && af.semanticOutcome === 'ok' && !af.hasTypedDenialError && af.operationKey === pf.operationKey) {
      return `anon ${anon.exchangeId} succeeded on overlapping op`
    }
  }
  const veto = hasPublicAccessVeto(graph, { probeExchangeId: pf.exchangeId, targetObjectId: victimId })
  return veto.ok ? null : `public access veto (${veto.rejectedBy})`
}

function endsWithDynamicSegment(pathTemplate: string): boolean {
  const segs = (pathTemplate.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
  const last = segs[segs.length - 1] ?? ''
  return last.startsWith(':') || last.startsWith('{') || last.startsWith('[')
}
function hasCollectionArray(node: unknown, d = 0): boolean {
  if (d > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return true
  return Object.values(node as Record<string, unknown>).some(v => v && typeof v === 'object' && hasCollectionArray(v, d + 1))
}
function findObjectInCollectionArray(node: unknown, id: string, d = 0): Record<string, unknown> | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) {
    for (const x of node) {
      if (Array.isArray(x)) { const h = findObjectInCollectionArray(x, id, d + 1); if (h) return h }
      else if (x && typeof x === 'object' && hasOwnId(x as Record<string, unknown>, id)) return x as Record<string, unknown>
    }
    return null
  }
  for (const v of Object.values(node as Record<string, unknown>)) {
    if (v && typeof v === 'object') { const h = findObjectInCollectionArray(v, id, d + 1); if (h) return h }
  }
  return null
}
function sameParentCollection(anchorF: FactExchange, baseF: FactExchange, victimT: string, attackerT: string): boolean {
  if (baseF.operationKey === anchorF.operationKey) return true
  if (baseF.transport !== 'rest' || anchorF.transport !== 'rest' || baseF.method !== anchorF.method) return false
  const aSegs = (anchorF.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean).map(s => s.toLowerCase())
  const bSegs = (baseF.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean).map(s => s.toLowerCase())
  if (aSegs.length === 0 || aSegs.length !== bSegs.length) return false
  let swapped = false
  for (let i = 0; i < aSegs.length; i += 1) {
    if (aSegs[i] === bSegs[i]) continue
    if (aSegs[i] === victimT && bSegs[i] === attackerT) { swapped = true; continue }
    return false
  }
  return swapped
}
function victimObjBelongsToAttacker(node: unknown, attackerT: string, d = 0): boolean {
  if (d > 5 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => victimObjBelongsToAttacker(x, attackerT, d + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (TENANT_MARKER_RE.test(k.toLowerCase()) && (typeof v === 'string' || typeof v === 'number') && normStr(String(v)) === attackerT) return true
    if (v && typeof v === 'object' && victimObjBelongsToAttacker(v, attackerT, d + 1)) return true
  }
  return false
}
/** Checks that `canary` lives on the SAME JSON record `rec` (never crossing into arrays or nested records with own id/fk). */
function recordContainsOwnCanary(rec: Record<string, unknown>, canary: string, fkField: string, d = 0): boolean {
  if (d > 4) return false
  for (const [k, v] of Object.entries(rec)) {
    if (k === fkField) continue
    if (typeof v === 'string' && v.includes(canary)) return true
    if (typeof v === 'number' && String(v).includes(canary)) return true
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const sub = v as Record<string, unknown>
      if (hasAnyRecordId(sub) || Object.prototype.hasOwnProperty.call(sub, fkField)) continue
      if (recordContainsOwnCanary(sub, canary, fkField, d + 1)) return true
    }
  }
  return false
}
/** True iff one persisted JSON object carries BOTH `rec[fkField] === victimFkId` AND `mutationCanary` on that same record. */
function objectBoundSecondaryFk(node: unknown, fkField: string, victimFkId: string, canary: string, d = 0): boolean {
  if (d > 8 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => objectBoundSecondaryFk(x, fkField, victimFkId, canary, d + 1))
  const rec = node as Record<string, unknown>
  if (Object.prototype.hasOwnProperty.call(rec, fkField)) {
    const fv = rec[fkField]
    if ((typeof fv === 'string' || typeof fv === 'number') && String(fv).trim() === victimFkId
      && recordContainsOwnCanary(rec, canary, fkField)) return true
  }
  return Object.values(rec).some(v => v && typeof v === 'object' && objectBoundSecondaryFk(v, fkField, victimFkId, canary, d + 1))
}

/** Fail-closed verifier for cross-tenant secondary-FK write (`org-b` creates own row attached to `org-a`'s parent FK). */
export function evaluateSecondaryFkWrite(
  input: TenancyCanaryInput,
  probeFact0: FactExchange,
): TenancyCanaryVerdict {
  const mode: TenancyCanaryMode = 'secondary_fk_write'
  const fail = (code: string, msg: string, ev?: Partial<TenancyCanaryEvidence>,
    transport: ProtocolTransport | 'unknown' = probeFact0.transport, opKey: string | null = probeFact0.operationKey,
  ): TenancyCanaryVerdict => ({
    confirmed: false, oracleId: 'tenancy_canary', mode, transport, operationKey: opKey, rejectedBy: code,
    reason: msg.startsWith(code) ? msg : `${code}: ${msg}`, evidence: emptyEvidence(ev),
  })
  const probe = input.probeExchange
  const fkField = typeof input.secondaryFkField === 'string' ? input.secondaryFkField.trim() : ''
  if (!fkField || !FK_FIELD_RE.test(fkField) || NON_FK_META_RE.test(fkField)) {
    return fail('missing_secondary_fk_field', 'valid secondaryFkField required')
  }
  if (!isValidBaselineObjectId(input.victimCanary)) return fail('baseline_id_invalid', 'victim FK id invalid')
  const victimFkId = input.victimCanary
  const victimMint = input.hostMintLedger.find(m => m.canary === victimFkId && m.purpose === 'victim_baseline_id')
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victim FK id absent from hostMintLedger')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim mint must name setup exchange')
  const victimTenant = normStr(victimMint.ownerTenant), attackerTenant = normStr(probe.actorTenant), attackerPersona = normStr(probe.actorPersona)
  if (!isNamedTenant(victimTenant) || !isNamedTenant(attackerTenant) || isAnonExchange(probe)) {
    return fail('invalid_tenant_attribution', 'victim/attacker need non-public tenants', {
      victimTenant: victimTenant || null, attackerTenant: attackerTenant || null,
    })
  }
  if (victimTenant === attackerTenant) return fail('same_tenant_not_cross_tenant', 'attacker tenant equals victim tenant', { victimTenant, attackerTenant })
  const baseEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
  if (!isHighEntropyTenancyCanary(input.mutationCanary)) {
    return fail('mutation_canary_missing_or_weak', 'secondary_fk_write requires 128-bit mutationCanary', baseEv)
  }
  if (input.mutationCanary === victimFkId) return fail('mutation_canary_not_distinct', 'mutationCanary must differ from victimFkId', baseEv)
  if (!input.hostMintLedger.some(m => m.canary === input.mutationCanary && m.purpose === 'attacker_mutation' && normStr(m.ownerTenant) === attackerTenant)) {
    return fail('unminted_mutation_canary', 'mutationCanary absent from hostMintLedger', baseEv)
  }
  const mutationCanary = input.mutationCanary
  const ev: Partial<TenancyCanaryEvidence> = { ...baseEv, mutationCanaryVerified: true }
  const anchor = input.victimSetupExchange
  if (!anchor) return fail('missing_victim_setup_exchange', 'victim setup GET required', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant) return fail('victim_anchor_tenant_mismatch', 'setup must belong to victim', ev)
  if (normStr(anchor.actorPersona) === attackerPersona) return fail('same_persona_victim_and_attacker', 'probe actor cannot match victim setup', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona)) return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (victimMint.mintedInExchangeId !== anchor.exchangeId) return fail('victim_setup_exchange_id_mismatch', 'victim FK unbound to setup exchange', ev)
  const before = input.beforeReadExchange, after = input.afterReadExchange
  if (!before) return fail('missing_before_readback', 'attacker beforeReadExchange required', ev)
  if (!after) return fail('missing_or_invalid_after_readback', 'attacker afterReadExchange required', ev)
  if (!Array.isArray(input.transcript)) return fail('missing_host_transcript', 'host-complete transcript required', ev)
  const pending = [anchor, probe, before, after, ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    ...(input.controlExchanges ?? []), ...(input.anonExchanges ?? []), ...input.transcript]
  if (pending.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq))) return fail('missing_exchange_sequence', 'numeric seq required', ev)
  const anchorKey = oracleFactId(anchor), probeKey = oracleFactId(probe), beforeKey = oracleFactId(before), afterKey = oracleFactId(after)
  const graph = buildOracleFactGraph(pending, [{
    value: victimFkId, tenant: victimTenant, persona: victimMint.ownerPersona, mintExchangeId: anchorKey, mintSeq: victimMint.mintedSeq ?? null,
  }])
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'transcript integrity failed', ev)
  const anchorFact = graph.exchangesById.get(anchorKey)!, probeFact = graph.exchangesById.get(probeKey)!
  const beforeFact = graph.exchangesById.get(beforeKey)!, afterFact = graph.exchangesById.get(afterKey)!
  const anchorData = stripErrorSubtrees(anchorFact.responseJson)
  const victimObj = findObjectById(anchorData, victimFkId)
  const anchorOk = anchor.method.toUpperCase() === 'GET' && anchorFact.isReadOperation && anchorFact.semanticOutcome === 'ok'
    && !anchorFact.hasTypedDenialError && isSubstantiveSuccess(anchorFact) && hasEmptyQuery(anchor, anchorFact.pathAndQuery)
    && hasEmptyReqBody(anchor, anchorFact) && victimObj !== null
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim setup GET unverified', ev)
  if (isShareOrGrantFact(anchorFact, anchor.isShareOrGrantMutation === true, true)) {
    return fail('victim_anchor_public_or_shared', 'victim setup public/shared', ev)
  }
  if (victimObjBelongsToAttacker(victimObj, attackerTenant)) return fail('baseline_object_belongs_to_attacker', 'victim FK carries attacker tenant marker', ev)
  if (!seqOrderValid(anchor, probe)) return fail('probe_precedes_victim_anchor', 'probe precedes victim setup', ev)

  const anchorIsCollection = !targetsExactObject(anchor, victimFkId) && !endsWithDynamicSegment(anchorFact.pathTemplate)
    && findObjectInCollectionArray(anchorData, victimFkId) !== null
  const attPool = [...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []), before, ...(input.controlExchanges ?? []), ...input.transcript]
  const seenAtt = new Set<string>(), baselines: TenancyCanaryExchange[] = []
  for (const ex of attPool) {
    const ek = oracleFactId(ex); if (seenAtt.has(ek) || ek === probeKey || ek === afterKey) continue; seenAtt.add(ek)
    const ef = graph.exchangesById.get(ek); if (!ef) continue
    if (!isAnonExchange(ex) && normStr(ex.actorTenant) === attackerTenant && ef.isReadOperation && isHttp2xx(ef.status)
      && (ex.seq! < probe.seq! || (anchorIsCollection && sameParentCollection(anchorFact, ef, victimTenant, attackerTenant)))
      && (rawResponseContainsCanary(ex, victimFkId) || dataPayloadContainsCanary(ex, ef, victimFkId))) {
      return fail('baseline_object_in_attacker_collection', 'victim FK already present in attacker collection', { ...ev, antiReflectionPassed: true })
    }
    if (anchorIsCollection && !isAnonExchange(ex) && normStr(ex.actorTenant) === attackerTenant
      && normStr(ex.origin) === normStr(anchorFact.origin) && normStr(ex.origin) === normStr(probeFact.origin)
      && anchor.seq! < ex.seq! && ex.seq! < probe.seq! && ex.method.toUpperCase() === 'GET' && ef.isReadOperation
      && isHttp2xx(ef.status) && ef.semanticOutcome === 'ok' && !ef.hasTypedDenialError
      && hasEmptyQuery(ex, ef.pathAndQuery) && hasEmptyReqBody(ex, ef) && !hasRangeHdr(ex, ef)
      && !endsWithDynamicSegment(ef.pathTemplate) && hasCollectionArray(stripErrorSubtrees(ef.responseJson))
      && !targetsExactObject(ex, victimFkId) && sameParentCollection(anchorFact, ef, victimTenant, attackerTenant)) {
      baselines.push(ex)
    }
  }
  const explicitBaseOk = !input.attackerBaselineExchange || baselines.some(b => oracleFactId(b) === oracleFactId(input.attackerBaselineExchange!))
  if (!anchorIsCollection || baselines.length === 0 || !explicitBaseOk) {
    return fail('missing_attacker_baseline_control', 'collection GET setup and attacker parent-collection baseline required', {
      ...ev, antiReflectionPassed: true,
    })
  }
  for (const ex of input.transcript) {
    const ek = oracleFactId(ex); if (ek === anchorKey || ek === probeKey) continue
    if (!(anchor.seq! < ex.seq! && ex.seq! < probe.seq!)) continue
    const ef = graph.exchangesById.get(ek)
    if (ef && !ef.isReadOperation && (isHttp2xx(ef.status) || (ef.semanticOutcome === 'ok' && !ef.hasTypedDenialError))
      && (targetsExactObject(ex, victimFkId) || requestContainsLiteral(ef, victimFkId) || rawResponseContainsCanary(ex, victimFkId))) {
      return fail('intervening_victim_mutation', `mutation ${ex.exchangeId} touched victim FK before probe`, { ...ev, interveningShareFree: false })
    }
  }

  if (isAnonExchange(before) || normStr(before.actorTenant) !== attackerTenant) {
    return fail('before_readback_tenant_mismatch', 'beforeRead must belong to attacker', ev)
  }
  if (!seqOrderValid(before, probe)) return fail('before_readback_not_before_probe', 'beforeRead must precede probe', ev)
  if (!beforeFact.isReadOperation || !isHttp2xx(beforeFact.status) || beforeFact.semanticOutcome !== 'ok' || beforeFact.hasTypedDenialError
    || hasRangeHdr(before, beforeFact)) return fail('before_readback_not_ok', 'beforeRead must be 2xx read', ev)
  if (rawResponseContainsCanary(before, mutationCanary) || dataPayloadContainsCanary(before, beforeFact, mutationCanary)) {
    return fail('mutation_canary_already_present_before', 'mutationCanary already present in beforeRead', ev)
  }

  if (probeFact.isReadOperation) return fail('write_delete_probe_is_read_op', 'secondary_fk_write requires mutating probe', ev)
  if (!isHttp2xx(probeFact.status) || probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError || !isSubstantiveSuccess(probeFact)) {
    return fail('probe_not_ok_or_empty_data', `probe "${probeFact.semanticOutcome}" not substantive ok`, ev)
  }
  if (!requestContainsLiteral(probeFact, mutationCanary)) return fail('mutation_canary_not_sent_by_attacker', 'probe omitted mutationCanary', ev)
  if (!requestContainsLiteral(probeFact, victimFkId)) return fail('probe_victim_fk_not_submitted', 'probe omitted victimFkId', ev)
  for (const ex of pending) {
    const ek = oracleFactId(ex); if (ek === probeKey) continue
    const ef = graph.exchangesById.get(ek)
    if (ef && (hasReflectionInRequest(ef, mutationCanary) || requestContainsLiteral(ef, mutationCanary))) {
      return fail('mutation_canary_provenance_tainted', `exchange ${ex.exchangeId} tainted mutationCanary`, { ...ev, antiReflectionPassed: false })
    }
  }

  if (isAnonExchange(after) || normStr(after.actorTenant) !== attackerTenant) {
    return fail('missing_or_invalid_after_readback', 'afterRead must belong to attacker', ev)
  }
  if (normStr(after.actorPersona) !== normStr(before.actorPersona)) return fail('after_readback_persona_mismatch', 'afterRead persona mismatch', ev)
  const bAuth = beforeFact.requestHeaders['authorization'] ?? '', bCookie = beforeFact.requestHeaders['cookie'] ?? ''
  const aAuth = afterFact.requestHeaders['authorization'] ?? '', aCookie = afterFact.requestHeaders['cookie'] ?? ''
  if ((bAuth || bCookie || aAuth || aCookie) && (bAuth !== aAuth || bCookie !== aCookie)) {
    return fail('after_readback_persona_mismatch', 'before/after readback credentials differ', ev)
  }
  if (!seqOrderValid(probe, after)) return fail('after_readback_precedes_probe', 'afterRead precedes probe', ev)
  if (!afterFact.isReadOperation || !sameConcreteTarget(beforeFact, afterFact) || hasRangeHdr(after, afterFact)) {
    return fail('readback_operation_mismatch', 'afterRead target mismatch', ev)
  }
  if (!isHttp2xx(afterFact.status) || afterFact.semanticOutcome !== 'ok' || afterFact.hasTypedDenialError || !isSubstantiveSuccess(afterFact)) {
    return fail('after_readback_not_ok', 'afterRead not substantive ok', ev)
  }
  if (!objectBoundSecondaryFk(stripErrorSubtrees(afterFact.responseJson), fkField, victimFkId, mutationCanary)) {
    return fail('secondary_fk_not_persisted_in_object', `no single persisted object binds ${fkField}=${victimFkId} and mutationCanary`, {
      ...ev, antiReflectionPassed: true,
    })
  }

  const allAnon = [...(input.anonExchanges ?? []), ...input.transcript.filter(isAnonExchange)]
  if (allAnon.length === 0) return fail('missing_publicness_control', 'anonymous control required', { ...ev, antiReflectionPassed: true })
  const pubReason = hasPublicVeto(graph, mode, allAnon, probeFact, victimFkId, victimFkId)
  if (pubReason) return fail('public_route_or_anon_canary_leak', pubReason, { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
  const evPub: Partial<TenancyCanaryEvidence> = { ...ev, antiReflectionPassed: true, publicVetoPassed: true }
  let anonControlId: string | null = null
  for (const anon of allAnon) {
    const ak = oracleFactId(anon); if (ak === probeKey || !isAnonExchange(anon)) continue
    if (!(anchor.seq! < anon.seq! && probe.seq! < anon.seq!)) continue
    const af = graph.exchangesById.get(ak)
    if (!af || af.origin !== probeFact.origin || af.operationKey !== probeFact.operationKey) continue
    if (af.transport === 'rest' && !sameConcreteTarget(af, probeFact)) continue
    if (isHttpAuthDenied(af.status) || isAuthDenied(af)) { anonControlId = anon.exchangeId; break }
  }
  if (!anonControlId) return fail('missing_same_operation_anon_control', 'same-operation anon 401/403 denial required', evPub)

  const excluded = new Set([anchorKey, beforeKey, probeKey, afterKey, ...baselines.map(oracleFactId)])
  for (const ex of input.transcript) {
    const ek = oracleFactId(ex); if (excluded.has(ek)) continue
    const ef = graph.exchangesById.get(ek); if (!ef) continue
    if (ex.seq! <= after.seq! && isShareOrGrantFact(ef, ex.isShareOrGrantMutation === true, false)) {
      return fail('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
    }
    if (isBetweenSeq(ex, before, after) && !ef.isReadOperation
      && (isHttp2xx(ef.status) || (ef.semanticOutcome === 'ok' && !ef.hasTypedDenialError))) {
      return fail('intervening_mutation', `mutation ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
    }
  }
  return {
    confirmed: true, oracleId: 'tenancy_canary', mode, transport: probeFact.transport, operationKey: probeFact.operationKey, rejectedBy: null,
    reason: `Confirmed cross-tenant secondary_fk_write (${attackerTenant} -> ${victimTenant}.${fkField}) on ${probeFact.operationKey}`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: anonControlId, interveningShareFree: true }),
  }
}
