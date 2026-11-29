/**
 * W3-C — `src/server/orchestration/assignments` public barrel: the instance-owned
 * `AssignmentLedger` and the lane/kind-typed `AssignmentPipeline` over `RunScope`.
 */
export { createAssignmentLedger } from './ledger.ts'
export type {
  AssignmentLedgerOptions,
  AssignmentLedgerSnapshot,
  ManagedAssignmentLedger,
  ManagedLease,
} from './ledger.ts'

export { ASSIGNMENT_LANE_TO_KIND, createAssignmentPipeline, createLaneAssignmentPlan } from './pipeline.ts'
export type {
  AssignmentLane,
  AssignmentPipeline,
  AssignmentPipelineEvent,
  AssignmentPipelineOptions,
  AssignmentPipelineRejected,
  AssignmentPipelineResult,
  AssignmentPipelineSettled,
  AssignmentRejectionReason,
  AssignmentRunnerRegistry,
  LaneAssignmentKind,
} from './pipeline.ts'
