import type { Finding } from '../../../domain.ts'
import type { ComputedFindingFingerprint, MutatedInput } from './finding-fingerprint.ts'
import type { OriginPolicy } from './origin-policy.ts'
import type { RootViolationEdge } from './root-violation-edge.ts'

export interface SpecDedupeFields {
  endpoint: string
  authState: string
  specKind: string
  method: string
  param: string
  graphqlField: string
  /** Explicitly mutated input declared by the spec schema (sql/upload/cache/graphql). */
  mutated?: MutatedInput
}

export interface DedupeCandidate {
  id?: string
  origin: string
  title: string
  cwe?: string | null
  category?: string | null
  severity: Finding['severity']
  endpoint?: string | null
  authState?: string | null
  specKind?: string | null
  method?: string | null
  param?: string | null
  graphqlField?: string | null
  mutated?: MutatedInput | null
  handler?: string | null
  verifiedEndpoint?: string | null
  reason?: string
  impact?: string
  remediation?: string
  sourceOrigins?: string[]
  fingerprintHash?: string | null
  /** Optional root-boundary structure for the `root_violation_quotient` rule (`./root-violation-edge.ts`). */
  rootViolationEdge?: RootViolationEdge | null
  compositeReceipt?: unknown
  /** Host-resolved persona per composite hop id; anchors the root edge's `sourcePrincipal`. */
  hopActors?: Readonly<Record<string, string | null>> | null
  vulnClass?: string | null
  terminalOracleFamily?: string | null
}

export interface ExistingFindingRef {
  id: string
  origin: string
  title: string
  status: Finding['status'] | 'static_verified'
  cwe?: string | null
  category?: string | null
  severity: Finding['severity']
  endpoint?: string | null
  authState?: string | null
  specKind?: string | null
  method?: string | null
  param?: string | null
  graphqlField?: string | null
  mutated?: MutatedInput | null
  handler?: string | null
  verifiedEndpoint?: string | null
  reason?: string
  impact?: string
  remediation?: string
  sourceOrigins?: string[]
  fingerprintHash?: string | null
  /** Optional root-boundary structure for the `root_violation_quotient` rule (`./root-violation-edge.ts`). */
  rootViolationEdge?: RootViolationEdge | null
  compositeReceipt?: unknown
  /** Host-resolved persona per composite hop id; anchors the root edge's `sourcePrincipal`. */
  hopActors?: Readonly<Record<string, string | null>> | null
  vulnClass?: string | null
  terminalOracleFamily?: string | null
}

export interface StructuralDuplicateResult {
  isDuplicate: boolean
  duplicateOfId: string | null
  matchedFinding: ExistingFindingRef | null
  fingerprint: ComputedFindingFingerprint
  shouldUpgrade: boolean
  rationale: string
}

export type SemanticDedupeLlmCall = (prompt: {
  systemPrompt: string
  userPrompt: string
}) => Promise<string>

export type SameFindingIdentity = Pick<
  DedupeCandidate,
  | 'origin'
  | 'cwe'
  | 'category'
  | 'endpoint'
  | 'method'
  | 'param'
  | 'graphqlField'
  | 'mutated'
  | 'handler'
  | 'verifiedEndpoint'
>

export type SameFindingPredicateReason =
  | 'origin_wide_cwe'
  | 'same_surface'
  | 'origin_mismatch'
  | 'cwe_family_conflict'
  | 'endpoint_mismatch'
  | 'method_conflict'
  | 'param_conflict'
  | 'field_conflict'
  | 'mutation_conflict'
  | 'input_location_conflict'
  | 'handler_conflict'

export interface SameFindingPredicateEvaluation {
  allowed: boolean
  reason: SameFindingPredicateReason
  detail: string
}

export interface SemanticDuplicateResult {
  isDuplicate: boolean
  duplicateOfId: string | null
  shouldUpgrade: boolean
  rationale: string
  usedLlm: boolean
  /** Populated when the deterministic veto overrode an LLM `isDuplicate: true` verdict against a distinct sibling. */
  vetoedDuplicateOfId?: string
  /** Structured reason why `sameFindingPredicate` vetoed the LLM duplicate verdict. */
  vetoReason?: SameFindingPredicateReason
}

export interface EvaluateSubmissionDedupeParams {
  candidate: DedupeCandidate
  existingFindings: readonly ExistingFindingRef[]
  llmCall?: SemanticDedupeLlmCall
  excludeFindingId?: string
  /** D2=B origin policy (declared topology aliases); defaults to `DEFAULT_ORIGIN_POLICY`. */
  originPolicy?: OriginPolicy
}

export interface SubmissionDedupeDecision {
  action: 'accept' | 'reject_duplicate' | 'upgrade_existing'
  isDuplicate: boolean
  duplicateOfId: string | null
  shouldUpgrade: boolean
  stage: 'none' | 'structural' | 'semantic'
  fingerprintKey: string
  fingerprintHash: string
  normalizedEndpoint: string
  rationale: string
  instruction?: string
  /** Existing sibling finding ID when a model duplicate verdict was vetoed by `sameFindingPredicate`. */
  siblingOfId?: string
  /** Structured deterministic veto reason when `siblingOfId` is recorded. */
  vetoReason?: SameFindingPredicateReason
  /** Set when the candidate collapsed onto `duplicateOfId` through a shared `RootViolationEdge`. */
  reason?: 'root_violation_quotient'
}
