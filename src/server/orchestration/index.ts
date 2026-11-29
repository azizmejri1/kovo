/**
 * W3-A1 — `src/server/orchestration` public barrel: pure FSM state contracts, orchestration SPIs,
 * and the per-run `RunScope` lifecycle primitive.
 */
export { createInitialRunState } from './state/types.ts'
export type {
  AssignmentKind,
  AssignmentOutcome,
  AssignmentPlan,
  AssignmentSettledStatus,
  AssignmentState,
  AssignmentStatus,
  BudgetSnapshot,
  Effect,
  EffectType,
  FrontierSnapshot,
  InitialRunStateOptions,
  PhaseDriver,
  Reducer,
  RunCommand,
  RunCommandType,
  RunInput,
  RunInputType,
  RunPhaseId,
  RunPhaseName,
  RunRevision,
  RunState,
  Transition,
  VerdictSummary,
  VerifyCandidate,
} from './state/types.ts'

export type {
  Assignment,
  AssignmentLedger,
  AssignmentRunner,
  FrontierCommitResult,
  FrontierPort,
  FrontierPreview,
  FrontierPreviewCounts,
  FrontierRejection,
  FrontierRejectionReason,
  FrontierRootEdgeClosure,
  Lease,
  PlannerView,
  StepBudget,
  StepProposal,
  StepSource,
} from './spi.ts'

export { createRunScope, RunScopeRegistry, RunTombstonedError } from './scope/run-scope.ts'
export type {
  LateWriteAfterDisposeEvent,
  RunDrainReport,
  RunScope,
  RunScopeOptions,
  TombstoneMode,
} from './scope/run-scope.ts'
