import { type CheckCoverage } from '../../../domain.ts'
import { parseNegativeEdgeGapReason, type WorkerToolHandlers } from '../../runtime/agent/agent-session.ts'
import { type BrokerExchangeResult, type Grant } from '../../boundary/transport/broker.ts'
import { DERIVED_CAPABILITY_HANDLE_RE, type NegativeEdge } from '../../capability-ledger.ts'
import { ExecServiceModule, type ExecActiveJob, type ExecCoreServices } from '../exec-exchange.ts'
import { type ExecReconPlanner } from '../planner/exec-recon-planner.ts'; import type { PersonaSessionClone } from '../../boundary/auth/persona-auth.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import type { Assignment, ChainStep, Run } from '../../store.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import { type SastScanResult, type WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'

type Active = ExecActiveJob

export interface EffectiveWorkerElapsedInput {
  /** Total wall-clock elapsed time since assignment/session start (ms). */
  wallElapsedMs: number
  /** Time spent paused waiting on human approval or run pause (ms). */
  approvalPausedMs?: number
  /** Time spent waiting on provider HTTP retries, 429/5xx backoff, and stalled stream timeouts (ms). */
  providerStallWaitMs?: number
  /** Finite maximum stall-wait credit deductible from wall-clock elapsed time (ms). Non-finite values clamp to 0. */
  maxStallCreditMs?: number
}
export interface EffectiveWorkerElapsedBreakdown {
  wallElapsedMs: number; approvalPausedMs: number; providerStallWaitMs: number
  creditedStallWaitMs: number; activeElapsedMs: number; effectiveElapsedMs: number
}

/** Compact row projections & limit clamp for `search_facts` and `search_exchanges` (Track E2). */
export interface CompactSearchFactRow {
  id: string; kind: string; origin: string; summary: string
  dataPreview?: string; dataTruncated?: true; evidenceIds?: string[]; exchangeIds?: string[]
}
export interface CompactSearchExchangeRow {
  exchangeId: string; origin: string; method: string; pathAndQuery: string; status: number
  mediaType?: string; bodyPreview?: string
}

export interface WorkerWallClockPlan {
  remainingBudgetMs: number; effectiveSettlementMs: number; verifyGraceMs: number; expandedVerifyGraceMs: number
  settlementStreamGraceMs: number; maxStallCreditMs: number; hardWallClockCeilingMs: number
}

export type WorkerVerifyGraceReason =
  | 'none'
  | 'active_proof'
  | 'expanded_verify'
  | 'settlement_stream'

export interface WorkerVerifyGraceInput {
  plan: WorkerWallClockPlan; sessionActiveElapsedMs: number; inFlightProofCall: boolean; enteredKovoVerify: boolean
  kovoVerifyProgressed?: boolean; hasLiveSealedCapability: boolean; hasHopCheckpoint: boolean; inSettlementStream: boolean
  stallAbort?: boolean
}

export interface WorkerVerifyGraceDecision {
  graceMs: number; reason: WorkerVerifyGraceReason; verifyGraceApplied: boolean; hardCeilingRemainingMs: number
}

export interface ExecProofObligationCounts {
  probedRoutes: number
  coveredRoutes: number
  gapRoutes: number
  demandedRoutes: number
  dischargedByGap: number
}

export interface ExecGapValidationCounts {
  accepted: number
  rejected: number
  byCode: Record<string, { accepted: number; rejected: number }>
}

export interface ExecBrokeredTransportContext {
  job: Active
  step: ChainStep
  session: Awaited<ReturnType<WorkerBackend['openSession']>>
  grant: Grant
  currentSecrets: () => NamedSecret[]
  boardTools: { noteEvidence: () => void }
  sharedHandlers: { run_sast_scan?: (args: Parameters<NonNullable<WorkerToolHandlers['run_sast_scan']>>[0], signal: AbortSignal) => Promise<SastScanResult & { evidenceId?: string }> }
  trackPersonaResources: (curRun: Run, res: BrokerExchangeResult, exchangeId: string) => void
  prepareBudgetedProbe: (origin: string, requestedMax: number | undefined, defaultMax: number) => {
    curRun: Run; cleanOrigin: string; remainingReqs: number; cappedMax: number
  }
  stageJsonArtifact: (
    curRun: Run, kind: 'dns' | 'tls' | 'browser' | 'surface' | 'ws', title: string, filename: string, payload: unknown, signal: AbortSignal, secretsList?: readonly NamedSecret[],
  ) => Promise<{ evidenceId: string; stagedPath: string | null }>
  onExchangeRecorded?: (ex: RecordedRequestExchange) => void
}

export interface ExecWorkerHost extends ExecCoreServices {
  reconPlanner: ExecReconPlanner
  workerSessionClones: Map<string, Array<{ handle: string; clone: PersonaSessionClone }>>
  check: (job: Active) => Run
  approvedOriginsSet: (run: Run) => Set<string>
  parseOriginForRun: (run: Run, raw: string) => string
  safeEvent: (runId: string, kind: string, message: string, detail?: Record<string, unknown>) => void
}

export class ExecWorkerRunner extends ExecServiceModule<ExecWorkerHost> {

  /**
   * Record a negative-edge settlement (`invariant_enforced_hardened` | `control_blocked_cleanly` |
   * `decoy_guard_verified`) into `CapabilityLedger` and `FrontierWaveController` so dead-end
   * branches prune after 2 strikes and sibling workers skip re-probing them.
   */
  recordNegativeEdgeCoverage(
    runId: string,
    input: {
      origin: string
      category: string
      summary: string
      proofGapReason?: string
      route?: string
      enforcingControl?: string
      preconditionCapIds?: readonly string[]
      branchKey?: string
      hypothesisClass?: string
      exchangeIds?: readonly string[]
      assignmentId?: string
    },
  ): { recorded: boolean; pruned: boolean; attemptCount: number; negativeEdge?: NegativeEdge } {
    const reason = parseNegativeEdgeGapReason(input.proofGapReason)
    if (!reason) return { recorded: false, pruned: false, attemptCount: 0 }

    const ledger = this.storage.capabilityLedger(runId)
    const controller = this.host.reconPlanner.frontierControllerFor(runId)
    const targetSurfaceKey = input.route?.trim()
      ? input.route.trim()
      : `${input.origin}:${input.category}`
    const hypothesisClass = input.hypothesisClass?.trim() || input.category
    const branchKey = input.branchKey?.trim() || ''

    const extractedHandles = [
      ...(input.preconditionCapIds ?? []),
      ...(`${input.summary} ${input.proofGapReason ?? ''}`.match(/cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+/g) ?? []),
    ].map(h => h.trim()).filter(h => DERIVED_CAPABILITY_HANDLE_RE.test(h))
    const uniqueHandles = [...new Set(extractedHandles)]

    const extractedExchanges = [
      ...(input.exchangeIds ?? []),
      ...(`${input.enforcingControl ?? ''} ${input.summary}`.match(/\b(?:gx|ex)[_-][A-Za-z0-9._-]{2,80}\b/g) ?? []),
    ].map(id => id.trim()).filter(Boolean)
    const falsifiedByExchangeIds = extractedExchanges.length > 0
      ? [...new Set(extractedExchanges)]
      : [`cov_${input.assignmentId ?? 'worker'}_${Date.now()}`]

    let negativeEdge: NegativeEdge
    if (branchKey && controller.scheduler.getBranch(branchKey)) {
      const outcome = controller.recordPivotOutcome({
        branchKey,
        targetSurfaceKey,
        hypothesisClass,
        status: 'failed',
        failureReason: reason,
        falsifiedByExchangeIds,
      })
      if (uniqueHandles.length > 0 && outcome.ledgerNegativeEdge) {
        const recordedCaps = new Set(outcome.ledgerNegativeEdge.preconditionCapIds)
        const differs = uniqueHandles.length !== recordedCaps.size || uniqueHandles.some(h => !recordedCaps.has(h))
        negativeEdge = differs
          ? ledger.recordNegativeEdge({
              preconditionCapIds: uniqueHandles,
              targetSurfaceKey,
              hypothesisClass,
              falsifiedByExchangeIds,
              reason,
              forcePrune: outcome.pruned,
              notes: input.summary.slice(0, 240),
            })
          : outcome.ledgerNegativeEdge
      } else {
        negativeEdge = outcome.ledgerNegativeEdge ?? ledger.recordNegativeEdge({
          preconditionCapIds: uniqueHandles.length > 0 ? uniqueHandles : [`branch:${branchKey}`],
          targetSurfaceKey,
          hypothesisClass,
          falsifiedByExchangeIds,
          reason,
          forcePrune: outcome.pruned,
          notes: input.summary.slice(0, 240),
        })
      }
      controller.syncNegativeEdgesFromLedger()
    } else {
      const preconditionCapIds = uniqueHandles.length > 0
        ? uniqueHandles
        : [branchKey ? `branch:${branchKey}` : `surface:${targetSurfaceKey}`]
      negativeEdge = ledger.recordNegativeEdge({
        preconditionCapIds,
        targetSurfaceKey,
        hypothesisClass,
        falsifiedByExchangeIds,
        reason,
        notes: input.summary.slice(0, 240),
      })
      controller.syncNegativeEdgesFromLedger()
    }

    this.host.safeEvent(
      runId,
      'frontier.negative_edge',
      `Negative edge recorded (${reason}) on ${targetSurfaceKey} [${hypothesisClass}] (strike ${negativeEdge.attemptCount}${negativeEdge.pruned ? ', PRUNED' : ''}).`,
      {
        reason,
        targetSurfaceKey,
        hypothesisClass,
        preconditionCapIds: negativeEdge.preconditionCapIds,
        attemptCount: negativeEdge.attemptCount,
        pruned: negativeEdge.pruned,
        ...(branchKey ? { branchKey } : {}),
      },
    )
    return {
      recorded: true,
      pruned: negativeEdge.pruned,
      attemptCount: negativeEdge.attemptCount,
      negativeEdge,
    }
  }

  completeWorker(
    worker: Assignment,
    run: Run,
    summary: string,
    artifactIds: string[],
    checks?: CheckCoverage[],
    secrets: readonly NamedSecret[] = [],
  ) {
    const outcome = redact(summary, secrets)
    const result = this.storage.addArtifact(run, worker, 'handoff', 'result.md', [
      '# Result', '', outcome, '', 'Evidence: ' + artifactIds.join(', '),
    ].join('\n'), 'result', secrets)
    this.storage.updateWorker(worker.id, { status: 'complete', lease: null, leaseExpiresAt: null, outcome, checks })
    const trackedClones = this.host.workerSessionClones.get(worker.id)
    if (trackedClones) {
      for (const entry of trackedClones) entry.clone.dispose()
      this.host.workerSessionClones.delete(worker.id)
    }
    this.storage.message(run.id, worker.id, 'worker', outcome, undefined, [...artifactIds, result.id], secrets)
    this.storage.event(run.id, 'worker.complete', worker.title + ' completed.', {
      assignmentId: worker.id, artifactId: artifactIds[0] ?? result.id,
    })
  }

}
