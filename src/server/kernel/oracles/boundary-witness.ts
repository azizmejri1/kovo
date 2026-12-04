/** C10 BoundaryWitness: P disjoint principals, E1 anon control, E2 no prior entitlement. */
import { gqlPartialSurvivingData } from '../fact-graph/builder.ts'
import { isAuthDenied, isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import type { TenancyCanaryExchange, TenancyCanaryMode } from './tenancy-canary.ts'
import {
  dataPayloadContainsCanary, isValidBaselineObjectId, rawResponseContainsCanary, stripErrorSubtrees, targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  boundedContains, isAnonExchange, isDeniedOrNotFoundFact, normStr, oracleFactId, requestContainsLiteral, safeSerialize, sameConcreteTarget,
} from './tenancy-visibility.ts'

export type BoundaryWitnessCode = 'same_principal_credential_fingerprint' | 'attacker_already_entitled' | 'missing_same_object_anon_control'
export interface BoundaryWitnessInput {
  readonly graph: EvidenceFactGraph; readonly mode: TenancyCanaryMode; readonly isBaseline: boolean
  readonly attackerTenant: string; readonly victimCanary: string; readonly victimId: string
  readonly anchor: TenancyCanaryExchange; readonly probe: TenancyCanaryExchange; readonly probeFact: FactExchange
  readonly exchanges: readonly TenancyCanaryExchange[]; readonly anon: readonly TenancyCanaryExchange[]
}
/** exchangeId: offender on reject, anon control on pass. */
export interface BoundaryWitnessVerdict { readonly ok: boolean; readonly code: BoundaryWitnessCode | null; readonly exchangeId: string | null }
const principalOf = (ex: TenancyCanaryExchange): string => (isAnonExchange(ex) ? 'anon' : `${normStr(ex.actorTenant)}\n${normStr(ex.actorPersona)}`)
/** P: first credential reused across principals. */
export function sharedCredentialExchange(exchanges: readonly TenancyCanaryExchange[]): string | null {
  const owner = new Map<string, string>()
  for (const ex of exchanges) {
    const fp = normStr(ex.credentialFingerprint), who = principalOf(ex), prev = owner.get(fp)
    if (!fp) continue
    if (prev === undefined) owner.set(fp, who)
    else if (prev !== who) return ex.exchangeId
  }
  return null
}
/** E2 (seed modes): attacker 2xx op returning the object unnamed. */
function attackerEntitledExchange(w: BoundaryWitnessInput): string | null {
  const toks = [w.victimCanary, ...(w.victimId !== w.victimCanary && isValidBaselineObjectId(w.victimId) ? [w.victimId] : [])]
  for (const ex of w.exchanges) {
    const k = oracleFactId(ex)
    if (k === w.probeFact.exchangeId || isAnonExchange(ex) || normStr(ex.actorTenant) !== w.attackerTenant) continue
    const f = w.graph.exchangesById.get(k)
    if (!f || !isHttp2xx(f.status) || sameConcreteTarget(f, w.probeFact)) continue
    if (targetsExactObject(ex, w.victimId, f) || toks.some(t => requestContainsLiteral(f, t))) continue
    const text = f.responseJson !== undefined ? safeSerialize(stripErrorSubtrees(f.responseJson)) : ex.responseBody ?? ''
    if (text.includes(w.victimCanary) || toks.some(t => boundedContains(text, t))) return ex.exchangeId
  }
  return null
}
/** E1: denied, leak-free same-object anon replay. */
function sameObjectAnonControl(w: BoundaryWitnessInput): string | null {
  const { graph, anchor, probe, probeFact: pf, victimCanary, mode, isBaseline } = w
  for (const anon of w.anon) {
    const ak = oracleFactId(anon)
    if (ak === pf.exchangeId || !isAnonExchange(anon)) continue
    if (typeof anon.seq !== 'number' || typeof anchor.seq !== 'number' || typeof probe.seq !== 'number') continue
    if (!(mode === 'delete' ? anchor.seq < anon.seq && anon.seq < probe.seq : anchor.seq < anon.seq && probe.seq < anon.seq)) continue
    const af = graph.exchangesById.get(ak); if (!af || !sameConcreteTarget(af, pf)) continue
    if (af.transport === 'graphql' && gqlPartialSurvivingData(af.responseJson) !== null) continue
    const denied = isBaseline ? (isHttpAuthDenied(af.status) || isAuthDenied(af)) : isDeniedOrNotFoundFact(af)
    const leaked = mode === 'read' && (isBaseline ? dataPayloadContainsCanary(anon, af, victimCanary) : rawResponseContainsCanary(anon, victimCanary))
    if (denied && !leaked) return anon.exchangeId
  }
  return null
}
/** P, E2, E1 in order; first failure wins. */
export function evaluateBoundaryWitness(w: BoundaryWitnessInput): BoundaryWitnessVerdict {
  const no = (code: BoundaryWitnessCode, exchangeId: string | null): BoundaryWitnessVerdict => ({ ok: false, code, exchangeId })
  const shared = sharedCredentialExchange(w.exchanges), entitled = shared || w.isBaseline ? null : attackerEntitledExchange(w)
  if (shared) return no('same_principal_credential_fingerprint', shared)
  if (entitled) return no('attacker_already_entitled', entitled)
  const anonId = sameObjectAnonControl(w)
  return anonId ? { ok: true, code: null, exchangeId: anonId } : no('missing_same_object_anon_control', null)
}
