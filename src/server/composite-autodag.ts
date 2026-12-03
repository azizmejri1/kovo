/**
 * Host-Derived Causal Graph (Auto-DAG) Elaborator (Cut C2: ejected outside the confirmation TCB).
 *
 * Delegates backwards causal DAG compilation and ancestor-cap rewiring to
 * `causal-proof-compiler.ts`. Pure verdict helpers live in `composite-terminal.ts` and are
 * re-exported here for backwards compatibility.
 */
import type { CompositeProofReceipt } from './composite-receipt.ts'
import type { HostFactLog } from './host-fact-log.ts'
import { compileCausalChainFromTranscript } from './causal-proof-compiler.ts'

export {
  MIXED_DUAL_MUTATION_READBACK_HINT,
  ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  bindsAcrossEphemeralQuery,
  canonicalPathSegments,
  canonicalTenantOf,
  deriveHostTenantAliases,
  evaluateMixedDualMutationReadbackGuard,
  evaluateRoleMutationProtectedEffectGuard,
  identityRecordOf,
  isDynamicResourceIdSegment,
  matchesBoundTerminalControl,
  matchesNormalizedCtrlPath,
  summarizeCtrlRejectReasons,
  type ControlTargetBindingContext,
  type MixedDualReadbackAuditContext,
  type RoleMutationProtectedEffectContext,
} from './composite-terminal.ts'

/**
 * Given a parsed `CompositeProofReceipt` and the host-authoritative `HostFactLog`,
 * deterministically rewire mis-anchored ancestor-cap `value_binding` edges and derive missing
 * `value_binding`, `derived_crypto_binding`, and valid mutating `state_transition_binding` edges.
 */
export function augmentCompositeReceiptWithAutoDag(
  receipt: CompositeProofReceipt,
  factLog: HostFactLog,
): ReturnType<typeof compileCausalChainFromTranscript> {
  return compileCausalChainFromTranscript(receipt, factLog)
}
