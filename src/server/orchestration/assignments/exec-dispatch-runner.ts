/**
 * Per-run orchestration state shape and its live `Map`/`Set` projection primitives (split out of
 * `exec-dispatch.ts`, which re-exports every public name here and owns `RunOrchestrationStateStore`).
 */
import type { AgentTrace } from '../../runtime/agent/agent-trace.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import type { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'
import type { ExecCoordinatorTask } from '../exec-exchange.ts'
import type { LabTargetHandle } from '../../lab-runner.ts'
import type { Fact } from '../../store.ts'
import type { ReinvestigationGuard } from './exec-dispatch.ts'
import type { FrontierWaveController } from './exec-dispatch-plan.ts'
import type { DispatchFunnelCounts, QuarantinedOriginRecord } from './exec-dispatch-types.ts'

// ============================================================================
// Unified per-run orchestration state (Move O5: replaces 40+ parallel Maps/Sets)
// ============================================================================

export interface RunPlannerErrorState {
  goalRevision: number
  consecutiveErrors: number
  backoffUntil: number
  breakerTripped: boolean
}

export interface RunAgenticLaneJob {
  controller: AbortController
  promise: Promise<void>
  key: string
  assignmentId: string
  allowThreatModelPhase?: boolean
}

export interface RunProofObligationCounts {
  probedRoutes: number
  coveredRoutes: number
  gapRoutes: number
  demandedRoutes: number
  dischargedByGap: number
}

export interface RunGapValidationCounts {
  accepted: number
  rejected: number
  byCode: Record<string, { accepted: number; rejected: number }>
}

export interface RunOobDrainSummary {
  oobDrainMs: number
  promotedLate: number
  remaining: number
}

/**
 * Single cohesive per-run orchestration record (Move O5) consolidating planner, lane, auth, lab,
 * telemetry, staging, and frontier bookkeeping so run disposal reclaims every field atomically.
 */
export interface RunOrchestrationState {
  readonly runId: string
  // Coordinator & planner lifecycle
  coordinatorTask?: ExecCoordinatorTask
  threatModelingTask?: ExecCoordinatorTask
  plannerTask?: ExecCoordinatorTask
  plannerTimerCancel?: () => void
  plannerDirty: boolean
  plannerDoneRound?: number
  plannerErrorState?: RunPlannerErrorState
  dryStreakObserved?: number
  /** Wave-1 overflow audit suspects awaiting promotion (Recall Lever 1 deferred suspect queue). */
  deferredAuditSuspects?: Fact[]
  dispatchFunnel?: DispatchFunnelCounts
  strandedReadyEvents?: number
  reinvestigationGuard?: ReinvestigationGuard
  plannerEmptyRounds?: number
  plannerDryRounds?: number
  plannerCompletedAtLastRound?: number
  plannerEvidenceFrontier?: { confirmed: number; primitives: number }
  frontierController?: FrontierWaveController
  plannerSeenCausalEdges?: Set<string>
  quarantinedOrigins?: Map<string, QuarantinedOriginRecord>
  stepIds?: Set<string>
  runLifecycleUnsub?: () => void
  // Auth / lab / floor / vault / trace
  recordedPersonaResources?: Set<string>
  runAuthStarted?: string
  runAuthInFlight?: AbortController
  startedLabRun: boolean
  startedLabHandle?: LabTargetHandle
  agenticLaneJob?: RunAgenticLaneJob
  agenticLaneStopping: boolean
  verificationDraining: boolean
  laneStartedAt?: number
  laneWallMs?: number
  agenticFloorDispatchedAt?: number
  agenticFloorStartedAt?: number
  agenticFloorFinishedAt?: number
  runTrace?: AgentTrace
  capabilityVault?: DerivedCapabilityVault
  detLeadConsumedIds?: Set<string>
  // Phase-B throughput & stall telemetry
  assignmentWalls?: number[]
  completedAssignmentWalls?: number[]
  turnLatencies?: number[]
  earlyExitTurnsSaved?: number
  proofObligation?: RunProofObligationCounts
  gapValidation?: RunGapValidationCounts
  providerStallTurns?: number
  providerStallRetries?: number
  providerStallTimeouts?: number
  providerStallWallSaved?: number
  providerRetryCounts?: Map<string, number>
  providerRetriesTotal?: number
  wallClockRotations?: number
  warmSecretEpoch?: string
  warmPoolPolicyRotations?: number
  // Staging isolation
  stagingTaggedMutations?: number
  stagingUntaggedSkipped?: number
  stagingCleaned?: number
  stagingCreatedEntities?: Set<string>
  stagingGrant?: Grant
  // Sub-keyed run-scoped sets/maps (reclaimed in O(1) on disposeRun)
  prePhase0SeededSteps: Map<string, boolean>
  programGraphLeadsSeeded: Set<string>
  circuitNotified: Set<string>
  agenticLaneCompleted: Set<string>
  emittedSealedHandleSets: Map<string, Set<string>>
  detLeadStepKeys: Set<string>
  detLeadGateRejected: Set<string>
  cappedLeadReported: Set<string>
  tierAStepKeys: Set<string>
  strandedBackstopReported: Set<string>
}

export function createRunOrchestrationState(runId: string): RunOrchestrationState {
  return {
    runId,
    plannerDirty: false,
    startedLabRun: false,
    agenticLaneStopping: false,
    verificationDraining: false,
    prePhase0SeededSteps: new Map(),
    programGraphLeadsSeeded: new Set(),
    circuitNotified: new Set(),
    agenticLaneCompleted: new Set(),
    emittedSealedHandleSets: new Map(),
    detLeadStepKeys: new Set(),
    detLeadGateRejected: new Set(),
    cappedLeadReported: new Set(),
    tierAStepKeys: new Set(),
    strandedBackstopReported: new Set(),
  }
}

export type RunBooleanField = NonNullable<
  {
    [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends boolean ? K : never
  }[keyof RunOrchestrationState]
>

export type RunOptionalField = NonNullable<
  {
    [K in keyof RunOrchestrationState]-?: undefined extends RunOrchestrationState[K] ? K : never
  }[keyof RunOrchestrationState]
>

export type RunSubMapField<V> = NonNullable<
  {
    [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends Map<string, V>
      ? K
      : never
  }[keyof RunOrchestrationState]
>

export type RunSubSetField = NonNullable<
  {
    [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends Set<string> ? K : never
  }[keyof RunOrchestrationState]
>

export function extractPrefixedRunId(key: string, delimiter: ':' | '\0'): string {
  const idx = key.indexOf(delimiter)
  return idx > 0 ? key.slice(0, idx) : key
}

export interface DisposeRunStateHooks {
  onStepIds?: (stepIds: ReadonlySet<string>) => void
  onDetLeadConsumedIds?: (factIds: ReadonlySet<string>) => void
}

export function makeBackedMap<V>(ops: {
  entries: () => Generator<[string, V], void, unknown>
  get: (key: string) => V | undefined
  has: (key: string) => boolean
  set: (key: string, value: V) => void
  delete: (key: string) => boolean
  clear: () => void
  size: () => number
}): Map<string, V> {
  const entries = () => ops.entries() as unknown as MapIterator<[string, V]>
  const view: Map<string, V> = {
    get size() {
      return ops.size()
    },
    get: ops.get,
    has: ops.has,
    set(key, value) {
      ops.set(key, value)
      return view
    },
    delete: ops.delete,
    clear: ops.clear,
    forEach(cb, thisArg) {
      for (const [k, v] of ops.entries()) cb.call(thisArg, v, k, view)
    },
    entries,
    *keys(): MapIterator<string> {
      for (const [k] of ops.entries()) yield k
    },
    *values(): MapIterator<V> {
      for (const [, v] of ops.entries()) yield v
    },
    [Symbol.iterator]: entries,
    [Symbol.toStringTag]: 'Map',
  }
  return view
}

export function makeBackedSet(ops: {
  values: () => Generator<string, void, unknown>
  has: (key: string) => boolean
  add: (key: string) => void
  delete: (key: string) => boolean
  clear: () => void
  size: () => number
}): Set<string> {
  const values = () => ops.values() as unknown as SetIterator<string>
  const view = {
    get size() {
      return ops.size()
    },
    has: ops.has,
    add(key: string) {
      ops.add(key)
      return view
    },
    delete: ops.delete,
    clear: ops.clear,
    forEach(cb: (v: string, v2: string, s: Set<string>) => void, thisArg?: unknown) {
      for (const v of ops.values()) cb.call(thisArg, v, v, view as unknown as Set<string>)
    },
    *entries(): SetIterator<[string, string]> {
      for (const v of ops.values()) yield [v, v]
    },
    keys: values,
    values,
    [Symbol.iterator]: values,
    [Symbol.toStringTag]: 'Set',
  } as unknown as Set<string>
  return view
}
