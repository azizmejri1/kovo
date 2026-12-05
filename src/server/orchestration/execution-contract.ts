/**
 * Abstract member contract of the `Execution` scheduler class chain (`src/server/execution.ts`).
 *
 * `Execution` is split into layered abstract bases (contract -> run lifecycle -> grants -> lanes ->
 * scheduling -> `Execution`). Run state, constructor wiring and path-pinned methods stay on the
 * `Execution` facade; lower layers reach them through these `protected abstract` declarations,
 * typed off the facade so every signature has exactly one authoritative declaration.
 */
import type { Execution } from '../execution.ts'

export abstract class ExecutionContract {
  protected abstract readonly storage: Execution['storage']
  abstract readonly broker: Execution['broker']
  abstract readonly browser: Execution['browser']
  protected abstract readonly ownsBrowser: Execution['ownsBrowser']
  abstract readonly canaryBroker: Execution['canaryBroker']
  abstract readonly backend: Execution['backend']
  abstract readonly personaAuth: Execution['personaAuth']
  abstract readonly labRunner: Execution['labRunner']
  protected abstract readonly active: Execution['active']
  abstract readonly runState: Execution['runState']
  abstract readonly shadowRuns: Execution['shadowRuns']
  protected abstract readonly coordinator: Execution['coordinator']
  protected abstract readonly threatModeling: Execution['threatModeling']
  protected abstract readonly plannerTasks: Execution['plannerTasks']
  protected abstract readonly dryStreakObserved: Execution['dryStreakObserved']
  protected abstract readonly deferredAuditSuspects: Execution['deferredAuditSuspects']
  protected abstract readonly programGraphLeadsSeeded: Execution['programGraphLeadsSeeded']
  protected abstract readonly dispatchFunnels: Execution['dispatchFunnels']
  protected abstract readonly strandedReadyEvents: Execution['strandedReadyEvents']
  protected abstract readonly reinvestigationGuards: Execution['reinvestigationGuards']
  protected abstract readonly circuitNotified: Execution['circuitNotified']
  protected abstract readonly runAuthStarted: Execution['runAuthStarted']
  protected abstract readonly runAuthInFlight: Execution['runAuthInFlight']
  protected abstract readonly startedLabRuns: Execution['startedLabRuns']
  protected abstract readonly startedLabHandles: Execution['startedLabHandles']
  protected abstract readonly variantSweptFindings: Execution['variantSweptFindings']
  protected abstract readonly variantSweepInFlight: Execution['variantSweepInFlight']
  protected abstract readonly stateChangeApprovals: Execution['stateChangeApprovals']
  protected abstract readonly burstApprovalInstances: Execution['burstApprovalInstances']
  protected abstract readonly deterministicOnly: Execution['deterministicOnly']
  protected abstract readonly wallClock: Execution['wallClock']
  protected abstract readonly agenticLaneJobs: Execution['agenticLaneJobs']
  protected abstract readonly agenticLaneStopping: Execution['agenticLaneStopping']
  protected abstract readonly agenticLaneAssignmentIds: Execution['agenticLaneAssignmentIds']
  protected abstract readonly verificationDraining: Execution['verificationDraining']
  protected abstract readonly lastOobDrain: Execution['lastOobDrain']
  protected abstract readonly workerSessionClones: Execution['workerSessionClones']
  protected abstract readonly laneStartedAt: Execution['laneStartedAt']
  protected abstract readonly laneWallByRun: Execution['laneWallByRun']
  protected abstract readonly assignmentWallByRun: Execution['assignmentWallByRun']
  protected abstract readonly completedAssignmentWallByRun: Execution['completedAssignmentWallByRun']
  protected abstract readonly turnLatencyByRun: Execution['turnLatencyByRun']
  protected abstract readonly earlyExitTurnsSavedByRun: Execution['earlyExitTurnsSavedByRun']
  protected abstract readonly proofObligationByRun: Execution['proofObligationByRun']
  protected abstract readonly gapValidationByRun: Execution['gapValidationByRun']
  protected abstract readonly providerStallTurnsByRun: Execution['providerStallTurnsByRun']
  protected abstract readonly providerStallRetriesByRun: Execution['providerStallRetriesByRun']
  protected abstract readonly providerStallTimeoutsByRun: Execution['providerStallTimeoutsByRun']
  protected abstract readonly providerStallWallSavedByRun: Execution['providerStallWallSavedByRun']
  protected abstract readonly wallClockRotationsByRun: Execution['wallClockRotationsByRun']
  protected abstract readonly warmPoolPolicyRotationsByRun: Execution['warmPoolPolicyRotationsByRun']
  protected abstract readonly lastAssignmentMetrics: Execution['lastAssignmentMetrics']
  protected abstract readonly agenticFloorDispatchedAt: Execution['agenticFloorDispatchedAt']
  protected abstract readonly agenticFloorStartedAt: Execution['agenticFloorStartedAt']
  protected abstract readonly agenticFloorFinishedAt: Execution['agenticFloorFinishedAt']
  protected abstract readonly phaseRequestBudgets: Execution['phaseRequestBudgets']
  protected abstract readonly budgetTracker: Execution['budgetTracker']
  protected abstract readonly runtime: Execution['runtime']
  protected abstract readonly ownsLabRunner: Execution['ownsLabRunner']
  protected abstract readonly actors: Execution['actors']
  protected abstract readonly timedOutActors: Execution['timedOutActors']
  protected abstract readonly disposingRuns: Execution['disposingRuns']
  protected abstract readonly livenessEmittedByRun: Execution['livenessEmittedByRun']
  protected abstract readonly maintenanceTasks: Execution['maintenanceTasks']
  protected abstract releaseRejectionGuard: Execution['releaseRejectionGuard']
  protected abstract unregisterRuntimeDisposer: Execution['unregisterRuntimeDisposer']
  protected abstract unsubKillSwitch: Execution['unsubKillSwitch']
  protected abstract stopPromise: Execution['stopPromise']
  protected abstract activeDetLeadRunId: Execution['activeDetLeadRunId']
  protected abstract readonly detLeadConsumed: Execution['detLeadConsumed']
  protected abstract readonly detLeadConsumedByRun: Execution['detLeadConsumedByRun']
  protected abstract readonly runTraces: Execution['runTraces']
  protected abstract readonly onCheckpoint?: Execution['onCheckpoint']
  protected abstract readonly warm: Execution['warm']
  protected abstract readonly stagingTaggedMutations: Execution['stagingTaggedMutations']
  protected abstract readonly stagingUntaggedSkipped: Execution['stagingUntaggedSkipped']
  protected abstract readonly stagingCleaned: Execution['stagingCleaned']
  protected abstract readonly stagingCreatedEntities: Execution['stagingCreatedEntities']
  protected abstract readonly stagingGrants: Execution['stagingGrants']
  protected abstract readonly claimRegistry: Execution['claimRegistry']
  protected abstract readonly board: Execution['board']
  protected abstract readonly verifier: Execution['verifier']
  protected abstract readonly reconPlanner: Execution['reconPlanner']
  protected abstract readonly tier3Approvals: Execution['tier3Approvals']
  protected abstract readonly capabilityVaults: Execution['capabilityVaults']
  protected abstract safetyTimer?: Execution['safetyTimer']
  protected abstract reclaimTimer?: Execution['reclaimTimer']
  protected abstract unsubWake?: Execution['unsubWake']
  protected abstract wakeScheduled: Execution['wakeScheduled']
  protected abstract stopped: Execution['stopped']
  protected abstract isCanaryDnsConfigured(
    ...args: Parameters<Execution['isCanaryDnsConfigured']>
  ): ReturnType<Execution['isCanaryDnsConfigured']>
  protected abstract isCanaryListenerConfigured(
    ...args: Parameters<Execution['isCanaryListenerConfigured']>
  ): ReturnType<Execution['isCanaryListenerConfigured']>
  protected abstract cleanupRunState(
    ...args: Parameters<Execution['cleanupRunState']>
  ): ReturnType<Execution['cleanupRunState']>
  abstract wake(...args: Parameters<Execution['wake']>): ReturnType<Execution['wake']>
  protected abstract recordFloorMetrics(
    ...args: Parameters<Execution['recordFloorMetrics']>
  ): ReturnType<Execution['recordFloorMetrics']>
  protected abstract recordAssignmentMetrics(
    ...args: Parameters<Execution['recordAssignmentMetrics']>
  ): ReturnType<Execution['recordAssignmentMetrics']>
  protected abstract recordDispatchFunnelSummary(
    ...args: Parameters<Execution['recordDispatchFunnelSummary']>
  ): ReturnType<Execution['recordDispatchFunnelSummary']>
}
