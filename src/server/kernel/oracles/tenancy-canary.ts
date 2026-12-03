/** V10-P2 Cross-Tenant Canary-Taint Oracle (`tenancy-canary`): pure fail-closed cross-tenant proof verifier. */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasPublicAccessVeto, hasReflectionInRequest, hasSubstantiveJson, isAuthDenied, isHttp2xx, isHttpAuthDenied,
  isNotFoundOutcome, isSubstantiveSuccess,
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
  readonly purpose: 'victim_seed' | 'attacker_mutation' | 'victim_baseline_id'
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
  readonly attackerBaselineExchange?: TenancyCanaryExchange
  readonly beforeReadExchange?: TenancyCanaryExchange
  readonly probeExchange: TenancyCanaryExchange
  readonly afterReadExchange?: TenancyCanaryExchange
  readonly controlExchanges?: readonly TenancyCanaryExchange[]
  readonly anonExchanges?: readonly TenancyCanaryExchange[]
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
const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i
const VALID_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const BASELINE_ID_RE = /^[A-Za-z0-9_.:-]{8,128}$/
const GENERIC_BASELINE_RE = /^(?:default|example|sample|public|shared|global|system|template|welcome|onboarding|demo|test|null|undefined|0+)$/i
const TENANT_MARKER_RE = /^(?:org|org_?id|organization|organization_?id|tenant|tenant_?id|workspace|workspace_?id|account_?id|owner_?tenant)$/i
const NON_PRIV_META_RE =
  /^(?:id|uuid|(?:resource|object|record|entity|item)_?id|ok|status|type|kind|version|(?:created|updated)_?at|ts|timestamp|etag|href|url|path|link)$/i
const LOW_ENTROPY_VALS: ReadonlySet<string> = new Set((
  'active inactive pending enabled disabled open closed draft published archived deleted true false ' +
  'free starter pro plus team business enterprise basic standard premium trial default none null unknown ' +
  'en en-us en_us fr de es utc usd eur gbp member owner admin viewer user guest project workspace ' +
  'organization account item record public private internal external'
).split(' '))
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/
const CANARY_PREFIXES: readonly string[] = Object.freeze([TENANCY_CANARY_PREFIX, LEGACY_CANARY_PREFIX])
const hasPeriodicBody = (s: string): boolean => [1, 2, 3, 4].some(p => [...s].every((c, i) => i < p || c === s[i % p]))
const hasOwnId = (rec: Record<string, unknown>, id: string): boolean =>
  Object.entries(rec).some(([k, v]) => ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
    && (typeof v === 'string' || typeof v === 'number') && String(v).trim() === id)

function isHighEntropyTenancyCanary(token: unknown): token is string {
  if (typeof token !== 'string' || !VALID_CANARY_RE.test(token)) return false
  const pfx = CANARY_PREFIXES.find(p => token.startsWith(p)); if (!pfx) return false
  const body = token.slice(pfx.length); if (body.length < (HEX_ONLY_RE.test(body) ? 32 : 22)) return false
  const counts = new Map<string, number>(); for (const ch of body) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  if (counts.size < 8) return false
  for (const c of counts.values()) if (c > Math.floor(body.length * 0.45)) return false
  return !hasPeriodicBody(body)
}
function isValidBaselineObjectId(token: unknown): token is string {
  if (typeof token !== 'string' || token.trim() !== token || !BASELINE_ID_RE.test(token)) return false
  if (PUBLIC_TENANTS.has(token.toLowerCase()) || GENERIC_BASELINE_RE.test(token) || /^\d+$/.test(token)) return false
  const u = new Set(token).size
  return u >= 4 && !hasPeriodicBody(token) && (/\d/.test(token) || (token.length >= 12 && u >= 6))
}
function findObjectById(node: unknown, id: string, d = 0): Record<string, unknown> | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) { for (const x of node) { const h = findObjectById(x, id, d + 1); if (h) return h } return null }
  const rec = node as Record<string, unknown>
  for (const v of Object.values(rec)) if (v && typeof v === 'object') { const h = findObjectById(v, id, d + 1); if (h) return h }
  return hasOwnId(rec, id) ? rec : null
}
const hasEmptyQuery = (ex: TenancyCanaryExchange, pq: string): boolean =>
  Object.keys(ex.query ?? {}).length === 0 && [ex.path, pq].every(s => { const q = (s.split('#')[0] ?? '').split('?')[1]; return !q?.trim() })
const hasEmptyReqBody = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  (ex.requestBody == null || (typeof ex.requestBody === 'string' && !ex.requestBody.trim())) && !f.requestBody?.trim() && f.requestJson == null
const hasRangeHdr = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  Object.keys(ex.requestHeaders ?? {}).some(k => k.toLowerCase() === 'range') || Object.hasOwn(f.requestHeaders, 'range')
function isBoundAttackerBaseline(
  ex: TenancyCanaryExchange, f: FactExchange, anchor: TenancyCanaryExchange, anchorF: FactExchange,
  probe: TenancyCanaryExchange, probeF: FactExchange, attackerT: string, victimId: string,
): boolean {
  if (isAnonExchange(ex) || normStr(ex.actorTenant) !== attackerT || normStr(ex.origin) !== normStr(probeF.origin)) return false
  if (typeof anchor.seq !== 'number' || typeof ex.seq !== 'number' || typeof probe.seq !== 'number'
    || !(anchor.seq < ex.seq && ex.seq < probe.seq)) return false
  if (!f.isReadOperation || !isHttp2xx(f.status) || f.semanticOutcome !== 'ok' || f.hasTypedDenialError || targetsExactObject(ex, victimId)) return false
  if (!hasEmptyQuery(ex, f.pathAndQuery) || !hasEmptyQuery(anchor, anchorF.pathAndQuery)) return false
  if (!hasEmptyReqBody(ex, f) || !hasEmptyReqBody(anchor, anchorF) || hasRangeHdr(ex, f)) return false
  const segs = probeF.pathTemplate.split('/').filter(Boolean)
  const parent = segs.length >= 2 && segs[segs.length - 1]!.startsWith('{') ? `/${segs.slice(0, -1).join('/')}` : null
  return f.operationKey === anchorF.operationKey || (parent !== null && f.pathTemplate === parent)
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
function subtreeContainsCanary(node: unknown, canary: string, depth = 0): boolean {
  if (depth > 8 || node === null || node === undefined) return false
  if (typeof node === 'string') return node.includes(canary)
  if (typeof node === 'number') return String(node).includes(canary)
  if (typeof node !== 'object') return false
  return Object.values(node as Record<string, unknown>).some(v => subtreeContainsCanary(v, canary, depth + 1))
}
function innermostCanaryObjectId(node: unknown, canary: string, d = 0): string | null {
  if (d > 8 || !node || typeof node !== 'object' || !subtreeContainsCanary(node, canary, d)) return null
  if (Array.isArray(node)) { for (const x of node) { const h = innermostCanaryObjectId(x, canary, d + 1); if (h) return h } return null }
  const rec = node as Record<string, unknown>
  for (const v of Object.values(rec)) {
    if (v && typeof v === 'object' && subtreeContainsCanary(v, canary, d + 1)) { const h = innermostCanaryObjectId(v, canary, d + 1); if (h) return h }
  }
  for (const [k, v] of Object.entries(rec)) {
    if (ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, '')) && (typeof v === 'string' || typeof v === 'number')) {
      const s = String(v).trim(); if (s.length > 0 && s.length <= 128 && !PUBLIC_TENANTS.has(s.toLowerCase())) return s
    }
  }
  return null
}
function valueMatchesId(node: unknown, id: string, d = 0): boolean {
  if (d > 6) return false
  if (typeof node === 'string' || typeof node === 'number') return String(node) === id || boundedContains(String(node), id)
  if (!node || typeof node !== 'object') return false
  return (Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)).some(x => valueMatchesId(x, id, d + 1))
}
function targetsExactObject(ex: TenancyCanaryExchange, id: string): boolean {
  return (ex.path.split('?')[0] ?? '').split('/').includes(id) || valueMatchesId({ query: ex.query ?? {}, body: ex.requestBody ?? null }, id)
}
function objectBoundCanary(node: unknown, id: string, canary: string, d = 0): boolean {
  if (d > 8 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => objectBoundCanary(x, id, canary, d + 1))
  const rec = node as Record<string, unknown>
  if (hasOwnId(rec, id)) return subtreeContainsCanary(rec, canary, d)
  return Object.values(rec).some(v => v && typeof v === 'object' && objectBoundCanary(v, id, canary, d + 1))
}

const emptyEvidence = (p: Partial<TenancyCanaryEvidence> = {}): TenancyCanaryEvidence => ({
  victimTenant: p.victimTenant ?? null, attackerTenant: p.attackerTenant ?? null, victimCanaryVerified: p.victimCanaryVerified ?? false,
  mutationCanaryVerified: p.mutationCanaryVerified ?? false, antiReflectionPassed: p.antiReflectionPassed ?? false,
  publicVetoPassed: p.publicVetoPassed ?? false, controlExchangeId: p.controlExchangeId ?? null, interveningShareFree: p.interveningShareFree ?? false,
})
function hasPublicVeto(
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
function findSameObjectAnonControl(
  graph: EvidenceFactGraph, allAnon: readonly TenancyCanaryExchange[], probe: TenancyCanaryExchange, anchor: TenancyCanaryExchange,
  pf: FactExchange, victimCanary: string, mode: TenancyCanaryMode, isBaseline = false,
): string | null {
  for (const anon of allAnon) {
    const ak = oracleFactId(anon)
    if (ak === pf.exchangeId || !isAnonExchange(anon)) continue
    if (typeof anon.seq !== 'number' || typeof anchor.seq !== 'number' || typeof probe.seq !== 'number') continue
    if (!(mode === 'delete' ? anchor.seq < anon.seq && anon.seq < probe.seq : anchor.seq < anon.seq && probe.seq < anon.seq)) continue
    const af = graph.exchangesById.get(ak); if (!af || !sameConcreteTarget(af, pf)) continue
    const denied = isBaseline ? (isHttpAuthDenied(af.status) || isAuthDenied(af)) : isDeniedOrNotFoundFact(af)
    const leaked = mode === 'read' && (isBaseline ? dataPayloadContainsCanary(anon, af, victimCanary) : rawResponseContainsCanary(anon, victimCanary))
    if (denied && !leaked) return anon.exchangeId
  }
  return null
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
  if (mode !== 'read' && mode !== 'write' && mode !== 'delete') return reject('unknown', 'invalid_mode', `bad mode "${String(mode)}"`)
  if (!input.probeExchange || !Array.isArray(input.hostMintLedger)) return reject(mode, 'missing_required_evidence', 'probe and ledger required')
  const probe = input.probeExchange
  const probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const fail = (code: string, msg: string, ev?: Partial<TenancyCanaryEvidence>): TenancyCanaryVerdict =>
    reject(mode, code, msg, probeFact0.transport, probeFact0.operationKey, ev)

  const seedMint = input.hostMintLedger.find(m => m.canary === input.victimCanary && m.purpose === 'victim_seed')
  const baseMint = !seedMint && mode === 'read'
    ? input.hostMintLedger.find(m => m.canary === input.victimCanary && m.purpose === 'victim_baseline_id') : undefined
  const isBaseline = Boolean(baseMint)
  if (isBaseline) {
    if (!isValidBaselineObjectId(input.victimCanary)) return fail('baseline_id_invalid', 'baseline id invalid')
  } else if (!isHighEntropyTenancyCanary(input.victimCanary)) {
    return fail('canary_entropy_insufficient', 'victimCanary must be >=128-bit high-entropy token')
  }
  const victimMint = seedMint ?? baseMint
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victimCanary absent from hostMintLedger')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim mint must name anchor exchange')
  const victimTenant = normStr(victimMint.ownerTenant), attackerTenant = normStr(probe.actorTenant), attackerPersona = normStr(probe.actorPersona)
  if (!isNamedTenant(victimTenant) || !isNamedTenant(attackerTenant) || isAnonExchange(probe)) {
    return fail('invalid_tenant_attribution', 'victim/attacker need non-public tenants', {
      victimTenant: victimTenant || null, attackerTenant: attackerTenant || null,
    })
  }
  if (victimTenant === attackerTenant) return fail('same_tenant_not_cross_tenant', 'attacker tenant equals victim tenant', { victimTenant, attackerTenant })
  let mutationCanaryVerified = false
  if (mode === 'write') {
    const wEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
    if (!isHighEntropyTenancyCanary(input.mutationCanary)) return fail('mutation_canary_missing_or_weak', 'write requires >=128-bit mutationCanary', wEv)
    if (input.mutationCanary === input.victimCanary) return fail('mutation_canary_not_distinct', 'mutationCanary must differ from victimCanary', wEv)
    if (!input.hostMintLedger.some(m => m.canary === input.mutationCanary && m.purpose === 'attacker_mutation' && normStr(m.ownerTenant) === attackerTenant)) {
      return fail('unminted_mutation_canary', 'mutationCanary absent from hostMintLedger', wEv)
    }
    mutationCanaryVerified = true
  }
  const ev: Partial<TenancyCanaryEvidence> = { victimTenant, attackerTenant, victimCanaryVerified: true, mutationCanaryVerified }
  const anchor = mode === 'read' ? input.victimSetupExchange : input.beforeReadExchange
  if (!anchor) return fail(mode === 'read' ? 'missing_victim_setup_exchange' : 'missing_victim_before_readback', 'victim anchor required', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant) return fail('victim_anchor_tenant_mismatch', 'anchor must belong to victim', ev)
  if (normStr(anchor.actorPersona) === attackerPersona) return fail('same_persona_victim_and_attacker', 'probe actor cannot match anchor', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona)) return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (victimMint.mintedInExchangeId !== anchor.exchangeId && (mode === 'read' || victimMint.mintedInExchangeId === probe.exchangeId)) {
    return fail('victim_setup_exchange_id_mismatch', 'victim seed unbound to anchor exchange', ev)
  }
  const pending = [anchor, probe, ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    ...(input.beforeReadExchange ? [input.beforeReadExchange] : []), ...(input.afterReadExchange ? [input.afterReadExchange] : []),
    ...(input.controlExchanges ?? []), ...(input.anonExchanges ?? []), ...(input.transcript ?? [])]
  if (pending.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq))) return fail('missing_exchange_sequence', 'numeric seq required', ev)
  if (!Array.isArray(input.transcript)) return fail('missing_host_transcript', 'host-complete transcript required', ev)
  let mintedFactKey = oracleFactId(anchor)
  if (mode !== 'read') {
    const mintedIn = victimMint.mintedInExchangeId
    const known = [anchor, probe, ...(input.beforeReadExchange ? [input.beforeReadExchange] : []),
      ...(input.afterReadExchange ? [input.afterReadExchange] : []), ...input.transcript]
    const mintedEx = known.find(ex => ex.exchangeId === mintedIn)
    if (!mintedEx) return fail('victim_mint_exchange_missing', 'mint exchange missing from transcript', ev)
    if (isAnonExchange(mintedEx) || normStr(mintedEx.actorTenant) !== victimTenant) return fail('victim_mint_actor_mismatch', 'mint actor mismatch', ev)
    if (mintedEx.exchangeId !== anchor.exchangeId && !input.transcript.some(ex => ex.exchangeId === mintedEx.exchangeId)) {
      return fail('victim_mint_unbound', 'mint exchange absent from transcript', ev)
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
    ? (anchor.method.toUpperCase() === 'GET' && anchorFact.isReadOperation && isSubstantiveSuccess(anchorFact)
      && findObjectById(stripErrorSubtrees(anchorFact.responseJson), input.victimCanary) !== null)
    : mode === 'read'
      ? (requestContainsLiteral(anchorFact, input.victimCanary) || dataPayloadContainsCanary(anchor, anchorFact, input.victimCanary))
      : (isSubstantiveSuccess(anchorFact) && dataPayloadContainsCanary(anchor, anchorFact, input.victimCanary)))
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim anchor unverified', ev)
  if (isShareOrGrantFact(anchorFact, anchor.isShareOrGrantMutation === true, true)) return fail('victim_anchor_public_or_shared', 'anchor public/shared', ev)
  if (!seqOrderValid(anchor, probe)) return fail('probe_precedes_victim_anchor', 'probe precedes victim anchor', ev)
  if (probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError) return fail('probe_not_ok_or_empty_data', `probe "${probeFact.semanticOutcome}"`, ev)
  let victimObj: Record<string, unknown> | null = null, probeObj: Record<string, unknown> | null = null
  if (mode === 'read') {
    if (!isBaseline && (graph.reflectedCanaries.get(probeKey)?.includes(input.victimCanary) || hasReflectionInRequest(probeFact, input.victimCanary))) {
      return fail('canary_reflected_from_request', 'victimCanary appeared in probe request', { ...ev, antiReflectionPassed: false })
    }
    if (!isSubstantiveSuccess(probeFact)) return fail('probe_not_ok_or_empty_data', 'empty probe data', { ...ev, antiReflectionPassed: true })
    if (isBaseline) {
      victimObj = findObjectById(stripErrorSubtrees(anchorFact.responseJson), input.victimCanary)
      probeObj = findObjectById(stripErrorSubtrees(probeFact.responseJson), input.victimCanary)
      if (!probeObj) return fail('canary_absent_from_probe_data', 'baseline object absent from probe', { ...ev, antiReflectionPassed: true })
    } else if (!dataPayloadContainsCanary(probe, probeFact, input.victimCanary)) {
      return fail(rawResponseContainsCanary(probe, input.victimCanary) ? 'canary_only_in_error_envelope' : 'canary_absent_from_probe_data',
        'victimCanary absent from substantive data', { ...ev, antiReflectionPassed: true })
    }
  } else {
    if (probeFact.isReadOperation) return fail('write_delete_probe_is_read_op', `${mode} requires mutating op`, { ...ev, antiReflectionPassed: true })
    if (mode === 'write' && !requestContainsLiteral(probeFact, input.mutationCanary!)) {
      return fail('mutation_canary_not_sent_by_attacker', 'write probe omitted mutationCanary', { ...ev, antiReflectionPassed: true })
    }
  }
  const victimId = isBaseline ? input.victimCanary : innermostCanaryObjectId(stripErrorSubtrees(anchorFact.responseJson), input.victimCanary)
  if (!victimId) return fail('victim_object_binding_missing', 'anchor lacks innermost object id', { ...ev, antiReflectionPassed: true })
  if (!targetsExactObject(probe, victimId)) return fail('probe_target_object_mismatch', 'probe target object mismatch', { ...ev, antiReflectionPassed: true })
  if (isBaseline) {
    if (isShareOrGrantFact(probeFact, false, true)) return fail('victim_anchor_public_or_shared', 'probed object is public/shared', ev)
    const attPool = [...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []), ...(input.controlExchanges ?? []), ...input.transcript]
    const seen = new Set<string>(), baselines: TenancyCanaryExchange[] = []
    for (const ex of attPool) {
      const ek = oracleFactId(ex); if (seen.has(ek) || ek === probeKey) continue; seen.add(ek)
      const ef = graph.exchangesById.get(ek); if (!ef || sameConcreteTarget(ef, probeFact)) continue
      if (!isAnonExchange(ex) && normStr(ex.actorTenant) === attackerTenant && ef.isReadOperation && isHttp2xx(ef.status)
        && (rawResponseContainsCanary(ex, victimId) || dataPayloadContainsCanary(ex, ef, victimId))) {
        return fail('baseline_object_in_attacker_collection', 'object in attacker collection', { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
      }
      if (isBoundAttackerBaseline(ex, ef, anchor, anchorFact, probe, probeFact, attackerTenant, victimId)) baselines.push(ex)
    }
    if (baselines.length === 0) {
      return fail('missing_attacker_baseline_control', 'attacker collection GET baseline required', { ...ev, antiReflectionPassed: true })
    }
    const minBaseSeq = Math.min(...baselines.map(b => b.seq!))
    for (const ex of input.transcript) {
      const ek = oracleFactId(ex); if (ek === anchorKey || ek === probeKey) continue
      if (typeof ex.seq !== 'number' || !(minBaseSeq < ex.seq && ex.seq < probe.seq!)) continue
      const ef = graph.exchangesById.get(ek)
      if (ef && !ef.isReadOperation && isHttp2xx(ef.status)
        && (targetsExactObject(ex, victimId) || requestContainsLiteral(ef, victimId) || rawResponseContainsCanary(ex, victimId))) {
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
  const pubReason = hasPublicVeto(graph, mode, allAnon, probeFact, input.victimCanary, victimId)
  if (pubReason) return fail('public_route_or_anon_canary_leak', pubReason, { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
  const evPub: Partial<TenancyCanaryEvidence> = { ...ev, antiReflectionPassed: true, publicVetoPassed: true }
  if (!findSameObjectAnonControl(graph, allAnon, probe, anchor, probeFact, input.victimCanary, mode, isBaseline)) {
    return fail('missing_same_object_anon_control', 'same-object denied anon required', evPub)
  }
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
        || !objectBoundCanary(stripErrorSubtrees(afterFact.responseJson), victimId, input.mutationCanary!)) {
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
    if (withinEnd && isShareOrGrantFact(ef, ex.isShareOrGrantMutation === true, false)) {
      return fail('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
    }
    if (!isBetweenSeq(ex, anchor, endWindow) || ef.semanticOutcome !== 'ok' || ef.hasTypedDenialError) continue
    if (mode === 'read') {
      if (!ef.isReadOperation && targetsExactObject(ex, victimId)) {
        return fail('intervening_victim_mutation', `mutation ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
      }
    } else if (!ef.isReadOperation) return fail('intervening_mutation', `mutation ${ex.exchangeId}`, { ...evPub, interveningShareFree: false })
  }
  const controlId = findDeniedControl(graph, [...(input.controlExchanges ?? []), ...allAnon], probe, anchor, probeFact,
    victimTenant, attackerTenant, input.victimCanary, mode, isBaseline)
  if (!controlId) {
    return fail('missing_same_operation_denied_control', `no denied control`, { ...evPub, controlExchangeId: null, interveningShareFree: true })
  }
  return {
    confirmed: true, oracleId: 'tenancy_canary', mode, transport: probeFact.transport, operationKey: probeFact.operationKey, rejectedBy: null,
    reason: `Confirmed cross-tenant ${mode} (${attackerTenant} -> ${victimTenant}) on ${probeFact.operationKey}`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: controlId, interveningShareFree: true }),
  }
}
