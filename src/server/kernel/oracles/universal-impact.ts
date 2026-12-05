/**
 * Universal impact oracle dispatcher (Council 23 Move 3; R3-05 confirmation kernel).
 *
 * One synchronous entry point over the protocol-agnostic impact oracles that read Plane-1 host-witnessed exchanges
 * through the canonical `extractWireLeaves` codec. Unknown oracles, malformed requests, or any thrown error reject.
 */
import { evaluateEconomicConservation, type EconomicConservationInput } from './conservation.ts'
import { evaluateHeaderContract, type HeaderContractInput } from './header-contract.ts'
import { evaluateTemporalRevocation, type TemporalRevocationInput } from './temporal-revocation.ts'

export type UniversalImpactOracleId = 'header_contract' | 'temporal_revocation' | 'economic_conservation'
export interface UniversalImpactVerdict {
  readonly confirmed: boolean
  readonly oracleId: UniversalImpactOracleId
  readonly subRule: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: Readonly<Record<string, unknown>>
}
export type UniversalImpactInput =
  | { readonly oracle: 'header_contract'; readonly input: HeaderContractInput }
  | { readonly oracle: 'temporal_revocation'; readonly input: TemporalRevocationInput }
  | { readonly oracle: 'economic_conservation'; readonly input: EconomicConservationInput }

const ORACLE_IDS: ReadonlySet<string> = new Set(['header_contract', 'temporal_revocation', 'economic_conservation'])

const rejectUniversal = (oracleId: UniversalImpactOracleId, rejectedBy: string, reason: string): UniversalImpactVerdict =>
  Object.freeze({ confirmed: false, oracleId, subRule: null, rejectedBy, reason, evidence: Object.freeze({}) })

/** Dispatch one universal impact request to its pure oracle (fail-closed). */
export function evaluateUniversalImpact(request: UniversalImpactInput): UniversalImpactVerdict {
  if (request === null || typeof request !== 'object' || !ORACLE_IDS.has(request.oracle)) {
    return rejectUniversal('header_contract', 'unknown_universal_impact_oracle', 'Universal impact not proven: unknown oracle.')
  }
  try {
    switch (request.oracle) {
      case 'header_contract': return evaluateHeaderContract(request.input)
      case 'temporal_revocation': return evaluateTemporalRevocation(request.input)
      case 'economic_conservation': return evaluateEconomicConservation(request.input)
    }
  } catch {
    // Hostile getters / malformed nested input: never let a throw escape the verdict boundary as a non-verdict.
    return rejectUniversal(request.oracle, 'universal_impact_input_malformed', 'Universal impact not proven: malformed input.')
  }
  return rejectUniversal('header_contract', 'unknown_universal_impact_oracle', 'Universal impact not proven: unknown oracle.')
}

/** V8 oracle family each universal impact oracle confirms under (header contracts are browser-surface pivots). */
export const UNIVERSAL_IMPACT_V8_FAMILY: Readonly<Record<UniversalImpactOracleId, string>> = Object.freeze({
  header_contract: 'cross_surface_pivot', temporal_revocation: 'temporal_revocation', economic_conservation: 'economic_conservation',
})
export interface UniversalImpactFamilyDecision {
  readonly required: true; readonly satisfied: boolean; readonly reason: string; readonly subRule?: string
  readonly evidence: Readonly<Record<string, unknown>>
}

/** `evaluateV8OracleFamily` seam: a universal impact request is only honoured under its mapped V8 family (fail-closed). */
export function evaluateUniversalImpactForFamily(family: string, request: UniversalImpactInput): UniversalImpactFamilyDecision {
  const oracle = request !== null && typeof request === 'object' && ORACLE_IDS.has(request.oracle) ? request.oracle : null
  if (oracle === null || UNIVERSAL_IMPACT_V8_FAMILY[oracle] !== family) {
    return { required: true, satisfied: false, reason: 'universal_impact_family_mismatch', evidence: Object.freeze({ oracleId: oracle }) }
  }
  const v = evaluateUniversalImpact(request)
  return {
    required: true, satisfied: v.confirmed, reason: v.confirmed ? v.reason : v.rejectedBy ?? 'universal_impact_rejected',
    ...(v.subRule ? { subRule: v.subRule } : {}), evidence: Object.freeze({ ...v.evidence, oracleId: v.oracleId }),
  }
}
