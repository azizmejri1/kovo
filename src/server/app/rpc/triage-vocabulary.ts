/**
 * Triage vocabularies for the `src/actions-triage.ts` validators. Validators ship in the client bundle,
 * so this module only re-exports client-safe constant tuples + types and must never import server runtime.
 */
export {
  operatorSeverityOverrides,
  operatorTriageStatuses,
} from '../../core/dedup/finding-codec.ts'
export type {
  OperatorSeverityOverride,
  OperatorTriage,
  OperatorTriageStatus,
  TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
export { patchProposalReviewStatuses } from '../../storage/repos/findings.ts'
export type { PatchProposalReviewStatus } from '../../storage/repos/findings.ts'
