/**
 * Micro-Kernel v2 Cut C3a — Pure `EvidenceFactGraph` & Primitives Public Barrel.
 *
 * Strictly pure re-export barrel: zero I/O, zero side effects, lines <= 160 chars.
 */
export type {
  BuildEvidenceFactGraphInput,
  ControlBeforeProbeQuery,
  ControlFact,
  EvidenceFactGraph,
  FactExchange,
  FactExchangeArm,
  FactGraphIntegrity,
  FactGraphPredicateQuery,
  FactPredicateOutcome,
  FactPredicateVerdict,
  InterveningMutationFact,
  InterveningStateGrantQuery,
  MintedCanaryFact,
  MintedCanaryInput,
  PublicAccessVetoQuery,
  PublicVetoFact,
  RawFactExchangeInput,
  ReadbackFact,
  TargetBoundReadbackQuery,
} from './types.ts'
export { buildEvidenceFactGraph } from './builder.ts'
export {
  detectShareOrGrantSignals,
  evaluateFactGraphPredicate,
  hasInterveningStateGrant,
  hasPublicAccessVeto,
  hasReflectionInRequest,
  isAuthDenied,
  isNotFoundOutcome,
  isSubstantiveSuccess,
  verifyControlBeforeProbe,
  verifyTargetBoundReadback,
} from './predicates.ts'
