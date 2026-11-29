/**
 * W3-A1/W3-A2 — `src/server/orchestration` public barrel: pure FSM state contracts + reducer, orchestration SPIs,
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

// W3-A2 — pure FSM reducer, shadow-diff comparator, effect interpreter and the RunSupervisor facade.
export {
  composePhaseDrivers,
  isTerminalRunPhase,
  nextRunPhase,
  planAssignments,
  reduceRunState,
  RUN_PHASE_ORDER,
  runPhaseIndex,
} from './state/reduce.ts'
export type { ReduceOptions } from './state/reduce.ts'

export { createRunShadowComparator, mapLegacyPhase, RunShadowComparator } from './state/shadow-diff.ts'
export type {
  LegacyActiveAssignment,
  LegacyRunObservation,
  LegacyTerminalState,
  LegacyVerdictObservation,
  RunShadowComparatorOptions,
  RunShadowStats,
  ShadowDiffEvent,
  ShadowDiffField,
} from './state/shadow-diff.ts'

export { createEffectInterpreter } from './effects/interpreter.ts'
export type {
  EffectInterpreter,
  EffectInterpreterDeps,
  EffectInterpretReport,
  EffectPorts,
  EffectResult,
  EffectResultStatus,
  TimerHandle,
} from './effects/interpreter.ts'

export { createRunSupervisor, RunSupervisor, RunSupervisorRegistry } from './run-supervisor.ts'
export type {
  PhaseWorkSource,
  ProposalSubmission,
  RunSupervisorMode,
  RunSupervisorOptions,
  RunSupervisorRegistryOptions,
  RunSupervisorStep,
} from './run-supervisor.ts'
