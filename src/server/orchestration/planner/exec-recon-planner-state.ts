import { defaultRetryGovernor } from '../../runtime/llm/retry-backoff.ts'
import type { Candidate, CheckCoverage, Finding } from '../../../domain.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import type { EvidenceReview } from '../../evidence-checks.ts'
import {
  FrontierWaveController,
  RunOrchestrationStateStore,
  type DispatchFunnelCounts,
  type DispatchStopReason,
  type FrontierWaveControllerOptions,
  type ReinvestigationGuard,
  type StructuredStepTarget,
} from '../assignments/exec-dispatch.ts'
import {
  ExecServiceModule,
  type ExecActiveJob,
  type ExecCoordinatorTask,
  type ExecCoreServices,
} from '../exec-exchange.ts'
import type { ProbePlanRegistry } from '../frontier/probe-plan.ts'
import type {
  CodeDataflowSlice,
  CodeToRuntimeHypothesis,
} from '../../discovery/graph/program-graph.ts'
import type { NamedSecret } from '../../redact.ts'
import type { SpawnTaskOptions, SupervisedTask } from '../../run-actor.ts'
import type { findings } from '../../storage/schema.ts'
import type { Assignment, ChainStep, Fact, Run } from '../../store.ts'

export type Active = ExecActiveJob
export type CoordinatorTask = ExecCoordinatorTask

export interface ExecReconPlannerHost extends ExecCoreServices {
  /** Shared unified per-run orchestration state store (Move O5). */
  runState?: RunOrchestrationStateStore
  maxDurationMs: number
  /** C2-B: authoritative per-run workload-scaled wall-clock budget (persisted once per run by `Execution`); `maxDurationMs` is the host default. */
  runMaxDurationMs?: (run: { id: string; maxDurationMs?: number }) => number
  active: Map<string, Active>
  coordinator: Map<string, CoordinatorTask>
  probePlans: ProbePlanRegistry
  plannerDoneRound: Map<string, number>
  dispatchFunnels: Map<string, DispatchFunnelCounts>
  detLeadConsumed: Set<string>
  tierAStepIds: Set<string>
  approvedOriginsSet: (run: Run) => Set<string>
  authorize: (job: Active) => boolean
  currentCoordinator: (runId: string, task: CoordinatorTask) => boolean
  buildGrant: (
    job: Active,
    run: Run,
    permittedAtAdmission: ReadonlySet<string>,
  ) => { grant: Grant; secrets: NamedSecret[]; currentSecrets: () => NamedSecret[] }
  projectReposMount: (projectId: string) => { reposDir?: string; mountedRepos: string[] }
  seedCodeToRuntimeLeads: (
    run: Run,
    assignment: Assignment,
    hypotheses: readonly CodeToRuntimeHypothesis[],
  ) => number
  baselineFinding: (
    run: Run,
    asset: Candidate,
    review: EvidenceReview,
  ) => typeof findings.$inferSelect | undefined
  saveBaselineFinding: (
    run: Run,
    asset: Candidate,
    review: EvidenceReview,
    status: Finding['status'],
    reason: string,
    evidenceIds: string[],
    existingId?: string,
  ) => void
  completeWorker: (
    worker: Assignment,
    run: Run,
    outcome: string,
    evidenceIds: string[],
    checks?: CheckCoverage[],
    secrets?: readonly NamedSecret[],
  ) => void
  endpointGraphCatalog: (runId: string) => { endpointParams: unknown[]; apiDependencies: unknown[] }
  noteDryStreak: (run: Run) => unknown
  reinvestigationGuardFor: (runId: string) => ReinvestigationGuard
  highPriorityQueueEmpty: (run: Pick<Run, 'id' | 'goalRevision'>) => boolean
  noteCappedReinvestigation: (run: Pick<Run, 'id'>, key: string, attempted: number) => void
  recordDispatchFunnel: (runId: string, funnel: DispatchFunnelCounts) => void
  noteStrandedReadySteps: (
    runId: string,
    detail: {
      roundNo: number
      stopReason: DispatchStopReason
      remainingReady: number
      dispatched: number
      planned: number
    },
  ) => void
  tracePlannerDecision: (
    runId: string,
    payload: {
      roundIdx: number
      factsCount: number
      detLeadsCount: number
      alreadyConfirmedCount: number
      spawnedSteps: number
      k6DryStreak: number
      dynamicStepBudget: number
      durationMs: number
      costUsd: number
      inputStateHash?: string
      summary?: string
      error?: string
    },
  ) => void
  codeSliceForAssignment: (
    run: Pick<Run, 'id'>,
    step: Pick<ChainStep, 'title' | 'hypothesis'>,
    parentFacts: readonly Fact[],
  ) => CodeDataflowSlice | undefined
  shouldCoordinatorAnswer: (content: string) => boolean
  resetBoardHops: (run: Run) => void
  spawnRunTask?: <T = void>(
    runId: string,
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options?: SpawnTaskOptions,
  ) => SupervisedTask<T>
}

/** Root of the `ExecReconPlanner` class chain: per-run planner state, its disposal, and lifecycle hooks. */
export abstract class ExecReconPlannerState extends ExecServiceModule<ExecReconPlannerHost> {
  private readonly ownRunState?: RunOrchestrationStateStore
  private get runState(): RunOrchestrationStateStore {
    return this.host.runState ?? this.ownRunState ?? new RunOrchestrationStateStore()
  }
  protected readonly structuredStepTargets = new Map<string, StructuredStepTarget[]>()
  protected get quarantinedOriginsByRun() {
    return this.runState.mapView('quarantinedOrigins')
  }
  protected get stepIdsByRun() {
    return this.runState.mapView('stepIds')
  }
  private get runLifecycleUnsubs() {
    return this.runState.mapView('runLifecycleUnsub')
  }
  private readonly emittedPreconditionUnmetByRun = new Map<string, Set<string>>()

  protected emitPreconditionUnmet(
    runId: string,
    input: {
      dedupeKey: string
      origin: string
      precondition: 'tier' | 'persona_count' | 'browser' | 'canary'
      vulnClass: string
      required: string
      observed: string
      method?: string
      route?: string
      skippedCount?: number
      source: string
    },
  ): void {
    let seen = this.emittedPreconditionUnmetByRun.get(runId)
    if (!seen) {
      seen = new Set<string>()
      this.emittedPreconditionUnmetByRun.set(runId, seen)
    }
    if (seen.has(input.dedupeKey)) return
    seen.add(input.dedupeKey)
    const method = (input.method ?? 'ANY').toUpperCase()
    const route = input.route?.trim() || '*'
    const skippedCount = Math.max(1, Math.floor(input.skippedCount ?? 1))
    try {
      this.storage.event(
        runId,
        'coverage.precondition_unmet',
        `Precondition unmet (${input.precondition}: need ${input.required}, got ${input.observed}) skipped ${input.vulnClass} on ${method} ${route}.`,
        {
          origin: input.origin,
          precondition: input.precondition,
          vulnClass: input.vulnClass,
          class: input.vulnClass,
          method,
          route,
          required: input.required,
          observed: input.observed,
          skippedCount,
          source: input.source,
        },
      )
    } catch {
      /* observational telemetry is best-effort */
    }
  }

  constructor(host: ExecReconPlannerHost) {
    super(host)
    if (!host.runState) this.ownRunState = new RunOrchestrationStateStore()
  }

  /**
   * Single-call eviction of all per-run planner state for `runId` (reclaims step checkpoints
   * and unsubscribes lifecycle hooks atomically via `RunOrchestrationStateStore`).
   */
  clearRunState(runId: string): void {
    const state = this.runState.get(runId)
    if (state?.stepIds) {
      for (const stepId of state.stepIds) this.structuredStepTargets.delete(stepId)
    }
    defaultRetryGovernor.clearRun(runId)
    this.emittedPreconditionUnmetByRun.delete(runId)
    if (this.ownRunState) {
      this.ownRunState.disposeRun(runId)
    } else if (state) {
      // Clear planner-owned fields while letting Execution's disposeRun own full record deletion.
      if (state.runLifecycleUnsub) {
        try {
          state.runLifecycleUnsub()
        } catch {
          /* ignore */
        }
        state.runLifecycleUnsub = undefined
      }
      state.plannerEmptyRounds = undefined
      state.plannerDryRounds = undefined
      state.plannerCompletedAtLastRound = undefined
      state.plannerEvidenceFrontier = undefined
      state.frontierController = undefined
      state.plannerSeenCausalEdges = undefined
      state.quarantinedOrigins = undefined
      state.stepIds = undefined
      state.emittedSealedHandleSets.clear()
      state.detLeadStepKeys.clear()
      state.detLeadGateRejected.clear()
      state.cappedLeadReported.clear()
      state.tierAStepKeys.clear()
    }
  }

  protected trackRunLifecycle(runId: string): void {
    if (this.runLifecycleUnsubs.has(runId)) return
    const onRunEventFn = (
      this.storage as unknown as {
        onRunEvent?: (
          runId: string,
          fn: (event: { kind?: string; detail?: Record<string, unknown> }) => void,
        ) => () => void
      }
    ).onRunEvent
    if (typeof onRunEventFn !== 'function') return
    const unsub = onRunEventFn.call(this.storage, runId, event => {
      const kind = typeof event?.kind === 'string' ? event.kind : ''
      if (kind !== 'report.complete' && kind !== 'report.partial' && !kind.startsWith('run.'))
        return
      try {
        const current = this.storage.run(runId)
        if (
          current.status === 'complete' ||
          current.status === 'failed' ||
          current.status === 'stopped'
        ) {
          this.clearRunState(runId)
        }
      } catch {
        this.clearRunState(runId)
      }
    })
    this.runLifecycleUnsubs.set(runId, unsub)
  }

  /** Return (or initialize) the run-scoped v8 FrontierWaveController bound to Store's CapabilityLedger. */
  frontierControllerFor(
    runId: string,
    options: Omit<FrontierWaveControllerOptions, 'ledger'> = {},
  ): FrontierWaveController {
    this.trackRunLifecycle(runId)
    const state = this.runState.ensure(runId)
    if (!state.frontierController) {
      state.frontierController = new FrontierWaveController({
        ...options,
        ledger: this.storage.capabilityLedger(runId),
      })
    } else {
      state.frontierController.syncNegativeEdgesFromLedger()
    }
    return state.frontierController
  }

  protected abstract noteLifecycleWarning(
    runId: string,
    hook: string,
    error: unknown,
    extra?: Record<string, unknown>,
  ): void
}
