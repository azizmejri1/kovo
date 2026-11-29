/**
 * W3-B — `orchestration/planner` public barrel: the planner `StepSource` adapters + deterministic
 * composition, and the moved recon/chain planner (`ExecReconPlanner`).
 */
export {
  CHAIN_PLANNER_STEP_SOURCE_ID,
  composeStepSources,
  createChainPlannerStepSource,
  createThreatModelStepSource,
  createVariantSweepStepSource,
  STEP_SOURCES,
  THREAT_MODEL_STEP_SOURCE_ID,
  VARIANT_SWEEP_STEP_SOURCE_ID,
} from './step-sources.ts'
export type {
  ComposeStepSourcesOptions,
  PlannerStepSourceOptions,
  StepProposalDraft,
  StepProposalProvider,
} from './step-sources.ts'
export { ExecReconPlanner } from './exec-recon-planner.ts'
export type { ExecReconPlannerHost } from './exec-recon-planner.ts'
