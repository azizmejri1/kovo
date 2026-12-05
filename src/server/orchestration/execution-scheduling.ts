/**
 * `Execution` scheduling layer: dry-streak / reinvestigation guards, dispatch funnels, stranded
 * steps, code-to-runtime leads, OOB drain + final report, orphan reaping and worker dispatch.
 */
import { ExecutionLanes } from './execution-lanes.ts'
import {
  assessmentAssignments,
  type Assignment,
  type ChainStep,
  type Fact,
  type Run,
} from '../store.ts'
import {
  DISPATCH_FUNNEL_COUNT_KEYS,
  ReinvestigationGuard,
  countConsecutiveDrySteps,
  diminishingReturnsDryThreshold,
  dispatchableReadySteps,
  emptyDispatchFunnel,
  isDetLeadDispatchStep,
  openChainHoldForRun,
  type DispatchFunnelCounts,
  type DispatchStopReason,
} from './assignments/exec-dispatch.ts'
import type {
  CodeDataflowSlice,
  CodeToRuntimeHypothesis,
} from '../discovery/graph/program-graph.ts'
import { normalizeEndpointTemplate } from '../core/dedup/dedupe.ts'
import {
  HOST_PLANNER_PRODUCER,
  isTrustedHostControlFact,
  recordVerificationOrRetestFailure,
  rollbackRejectedWorkerSpawn,
} from '../run-actor.ts'
import { seedCodeToRuntimeLeads as seedGraphLeads } from '../graph-leads.ts'
import {
  drainPendingOob,
  scheduleFinalReport,
  type OobDrainOptions,
  type OobDrainResult,
} from './assignments/oob-drain.ts'
import { claimAssignment, reapOrphanedRunningAssignments } from '../assignment-claim.ts'
import { settleOrReport } from '../run-disposers.ts'
import { defaultWorkerConcurrency, maxWorkerConcurrency } from '../../domain.ts'
import { findings } from '../storage/schema.ts'
import { and, eq } from 'drizzle-orm'
import { redact } from '../redact.ts'
import type { ExecActiveJob } from './exec-exchange.ts'

type Active = ExecActiveJob

export abstract class ExecutionScheduling extends ExecutionLanes {
  /**
   * v6: record the current dry-streak length as telemetry. A productive step resets the streak by
   * definition, so only increases are emitted. This is deliberately **not** a halt: the planner
   * keeps scheduling until the budget/round contract ends the investigation phase.
   */
  protected noteDryStreak(run: Pick<Run, 'id' | 'goalRevision'>): void {
    const streak = countConsecutiveDrySteps(this.storage, run, this.agenticLaneAssignmentIds)
    const previous = this.dryStreakObserved.get(run.id) ?? 0
    if (streak <= previous) return
    this.dryStreakObserved.set(run.id, streak)
    this.storage.event(
      run.id,
      'planner.dry_streak',
      `Observed ${streak} consecutive dry step(s); planning continues while budget and work remain.`,
      {
        consecutiveDrySteps: streak,
        threshold: diminishingReturnsDryThreshold,
        halted: false,
      },
    )
  }

  /** Per-run reinvestigation guard (cap 2 per normalized route+class unless evidence unlocks). */
  protected reinvestigationGuardFor(runId: string): ReinvestigationGuard {
    let guard = this.reinvestigationGuards.get(runId)
    if (!guard) {
      guard = new ReinvestigationGuard()
      this.reinvestigationGuards.set(runId, guard)
    }
    return guard
  }

  /** True when no ready/pending high-priority step (`det_lead` upgrade / chain-primitive dispatch) remains
   * and no open chain hypothesis or deferred audit suspect holds the queue within run bounds (Lever 1).
   */
  protected highPriorityQueueEmpty(run: Pick<Run, 'id' | 'goalRevision'>): boolean {
    try {
      const fullRun = this.storage.run(run.id)
      const unavailableOrigins = this.reconPlanner.unavailableOriginsForRun(fullRun)
      const steps = this.storage.listChainSteps(run.id, run.goalRevision)
      if (
        dispatchableReadySteps(steps, undefined, unavailableOrigins).some(
          step =>
            isDetLeadDispatchStep(step) ||
            step.skills.some(skill => skill.startsWith('chain:') || skill === 'chain-primitives') ||
            step.priority >= 88,
        )
      )
        return false
      return !openChainHoldForRun(this.storage, fullRun, {
        maxDurationMs: this.runMaxDurationMs(fullRun),
        carried: this.deterministicOnly ? null : (this.deferredAuditSuspects.get(run.id) ?? []),
      }).hold
    } catch {
      return true
    }
  }

  /** Record a capped reinvestigation attempt as telemetry (one event per run). */
  protected noteCappedReinvestigation(run: Pick<Run, 'id'>, key: string, attempted: number): void {
    const guard = this.reinvestigationGuardFor(run.id)
    try {
      this.storage.event(
        run.id,
        'planner.capped_reinvestigations',
        `Capped reinvestigation of ${key.replace('\u0000', ' ')} (attempt ${attempted + 1} > cap ${guard.cap}); no new chain primitive or parent evidence.`,
        { routeClass: key, attempted: attempted + 1, cap: guard.cap, ...guard.snapshot() },
      )
    } catch {
      /* best-effort */
    }
  }

  /** Persist the latest structured funnel so the final metrics/report can read it directly. */
  protected recordDispatchFunnel(runId: string, funnel: DispatchFunnelCounts): void {
    const previous = this.dispatchFunnels.get(runId)
    if (previous && previous.roundNo >= funnel.roundNo) return
    const cumulative = emptyDispatchFunnel(funnel.roundNo)
    if (previous) {
      // Per-round counts are additive; the remaining/dispatched fields are observations, so the
      // latest round wins for those (the final report wants the end-of-run picture).
      for (const key of DISPATCH_FUNNEL_COUNT_KEYS) cumulative[key] = previous[key] + funnel[key]
      cumulative.filteredDep = funnel.filteredDep
    } else {
      for (const key of DISPATCH_FUNNEL_COUNT_KEYS) cumulative[key] = funnel[key]
    }
    cumulative.dispatched = funnel.dispatched
    cumulative.dispatchedThisRound = Math.max(0, funnel.dispatched - (previous?.dispatched ?? 0))
    cumulative.remainingReady = funnel.remainingReady
    cumulative.remainingReadyAtStop = funnel.remainingReadyAtStop
    cumulative.stopReason = funnel.stopReason
    this.dispatchFunnels.set(runId, cumulative)
  }

  /** Loud, counted signal: a terminal planner stop abandoned dispatchable planned work. */
  protected noteStrandedReadySteps(
    runId: string,
    detail: {
      roundNo: number
      stopReason: DispatchStopReason
      remainingReady: number
      dispatched: number
      planned: number
    },
  ): void {
    this.strandedReadyEvents.set(runId, (this.strandedReadyEvents.get(runId) ?? 0) + 1)
    try {
      this.storage.event(
        runId,
        'planner.ready_steps_stranded',
        `Planner stopped (${detail.stopReason}) with ${detail.remainingReady} dispatchable step(s) undispatched; planned ${detail.planned}, dispatched ${detail.dispatched}.`,
        { ...detail, strandedEvents: this.strandedReadyEvents.get(runId) ?? 1 },
      )
    } catch {
      /* best-effort */
    }
  }

  /**
   * The stored white-box slice for an assignment's route, if any. Parent det_lead facts win; a
   * fallback scan matches det_lead facts to routes the step explicitly names.
   */
  protected codeSliceForAssignment(
    run: Pick<Run, 'id'>,
    step: Pick<ChainStep, 'title' | 'hypothesis'>,
    parentFacts: readonly Fact[],
  ): CodeDataflowSlice | undefined {
    const mentioned = new Set(
      this.reconPlanner.stepMentionedRoutes(step).map(route => normalizeEndpointTemplate(route)),
    )
    const text = `${step.title} ${step.hypothesis}`
    const candidates = [
      ...parentFacts.filter(fact => isTrustedHostControlFact(fact, 'det_lead')),
      ...this.reconPlanner
        .pageAll((offset, limit) =>
          this.storage.listFacts(run.id, { includeTainted: false, limit, offset }),
        )
        .filter(fact => isTrustedHostControlFact(fact, 'det_lead')),
    ]
    for (const fact of candidates) {
      const data = fact.data as Record<string, unknown> | undefined
      const slice = data?.codeSlice as CodeDataflowSlice | undefined
      if (!slice || typeof slice !== 'object' || !Array.isArray(slice.hops)) continue
      const endpoint = typeof data?.endpoint === 'string' ? data.endpoint : ''
      const route = normalizeEndpointTemplate(endpoint || slice.route)
      const matched = mentioned.size
        ? mentioned.has(route)
        : Boolean(endpoint && text.includes(endpoint))
      if (!matched) continue
      return slice
    }
    return undefined
  }

  protected seedCodeToRuntimeLeads(
    run: Run,
    assignment: Assignment,
    hypotheses: readonly CodeToRuntimeHypothesis[],
  ): number {
    // M-47: Stamp explicit host planner provenance on seeded Program-Graph det_lead facts.
    const hostLeadStore = {
      addFact: (
        r: Run,
        a: Assignment,
        input: { kind: 'note'; origin: string; summary: string; data: Record<string, unknown> },
      ) =>
        this.storage.addFact(r, a, {
          ...input,
          data: { ...input.data, producer: HOST_PLANNER_PRODUCER },
        }),
      event: (runId: string, kind: string, message: string, detail?: Record<string, unknown>) =>
        this.storage.event(runId, kind, message, detail),
    }
    return seedGraphLeads(
      hostLeadStore,
      run,
      assignment,
      hypotheses,
      this.programGraphLeadsSeeded,
      [...this.approvedOriginsSet(run)].sort()[0] ?? '',
    )
  }

  async drainPendingOob(
    runOrId: Pick<Run, 'id'> | string,
    options: OobDrainOptions = {},
  ): Promise<OobDrainResult> {
    const runId = typeof runOrId === 'string' ? runOrId : runOrId.id
    // Convert already-delivered callbacks first: they may have landed while verification workers
    // were finishing, before this drain started. Callbacks that arrive during the bounded wait are
    // converted by the proxy as the shared drain promotes them (a promotion is claim-once, so a
    // post-drain call would never see them again).
    let promotedReceipts = this.verifier.promoteReceiptOob(runId)
    const convertingRelay = new Proxy(this.canaryBroker, {
      get: (target, prop, receiver) => {
        if (prop === 'promoteLate') {
          return (opts: { runId?: string; now?: number } = {}) => {
            const promotions = target.promoteLate(opts)
            try {
              promotedReceipts += this.verifier.convertOobPromotions(runId, promotions)
            } catch {
              /* best-effort */
            }
            return promotions
          }
        }
        const value = Reflect.get(target, prop, receiver)
        return typeof value === 'function' ? value.bind(target) : value
      },
    })
    const result = await drainPendingOob(convertingRelay, runId, options)
    this.lastOobDrain.set(runId, result)
    this.safeEvent(
      runId,
      'oob.drain_complete',
      `OOB drain finished in ${result.oobDrainMs} ms (${result.promotedLate} late callback(s) promoted, ${promotedReceipts} confirmed by ProofReceipt, ${result.remaining} still pending).`,
      { ...result, promotedReceipts },
    )
    return result
  }

  /** Read-only access to the last drain result (benchmark/test report meta). */
  getLastOobDrain(
    runId: string,
  ): { oobDrainMs: number; promotedLate: number; remaining: number } | null {
    return this.lastOobDrain.get(runId) ?? null
  }

  private scheduleFinalReport(run: Run): void {
    scheduleFinalReport(
      {
        storage: this.storage,
        relay: this.canaryBroker,
        draining: this.verificationDraining,
        lastDrain: this.lastOobDrain,
        drain: (runId, signal) => this.drainPendingOob(runId, signal ? { signal } : {}),
        spawn: (label, fn) => this.spawnRunTask(run.id, label, fn),
        onFinalized: finalizedRunId => {
          try {
            const current = this.storage.run(finalizedRunId)
            if (current.status === 'complete' || current.phase === 'complete') {
              this.evictCapabilityVault(finalizedRunId)
              queueMicrotask(() => {
                this.scheduleRunDisposal(finalizedRunId, 'completed', 'final report written')
              })
            }
          } catch {
            this.evictCapabilityVault(finalizedRunId)
            queueMicrotask(() => {
              this.scheduleRunDisposal(finalizedRunId, 'completed', 'final report written')
            })
          }
        },
      },
      run,
    )
  }

  protected reapOrphanedAssignments(run: Run): number {
    const activeLeases = new Set<string>(this.claimRegistry.activeLeases())
    for (const j of this.active.values())
      if (j.assignment.lease) activeLeases.add(j.assignment.lease)
    const hasActiveDet = this.agenticLaneJobs.has(run.id)
    return reapOrphanedRunningAssignments(this.storage, run, {
      activeAssignmentIds: new Set(this.active.keys()),
      activeLeases,
      claimRegistry: this.claimRegistry,
      hasActiveDeterministicPass: hasActiveDet,
      reportError: (id, k, m, d) => this.safeEvent(id, k, m, d),
      onVerificationOrRetestExpired: (w, reason) => {
        recordVerificationOrRetestFailure(
          this.storage,
          run,
          w,
          w.phase === 'retest' ? 'retest' : 'worker',
          w.phase === 'retest' ? 'Retest lease expired' : 'Verification lease expired',
          reason,
        )
      },
    }).reapedIds.length
  }

  protected driveVerification(run: Run) {
    settleOrReport(
      run.id,
      'approval.reconcile',
      () => this.reconcileSettledApprovalWorkers(run),
      (id, k, m, d) => this.safeEvent(id, k, m, d),
    )
    const approvedOrigins = this.approvedOriginsSet(run)
    const workers = this.storage.workerList(run.id)
    const maxConc = Math.max(
      1,
      Math.min(maxWorkerConcurrency, run.workerConcurrency || defaultWorkerConcurrency),
    )

    // 1. Ensure verification workers exist for every pending replay spec in current goalRevision
    const pendingFindings = this.storage.db
      .select()
      .from(findings)
      .where(
        and(
          eq(findings.runId, run.id),
          eq(findings.goalRevision, run.goalRevision),
          eq(findings.findingKind, 'multi_step_chain'),
        ),
      )
      .all()
      .filter(
        f =>
          f.finding.status === 'pending' &&
          f.replaySpecId &&
          run.approved.includes(f.assetId) &&
          f.sourceOrigins.every(o => approvedOrigins.has(o)),
      )

    for (const row of pendingFindings) {
      const existing = workers.find(
        w => w.phase === 'verification' && w.stepId === row.replaySpecId && w.status !== 'canceled',
      )
      if (!existing) {
        const asset = run.candidates.find(c => c.id === row.assetId)
        this.storage.makeWorker(
          run,
          'verification',
          asset,
          // kovo-cap: render:worker-title-excerpt
          `Replay verify · ${row.finding.title.slice(0, 80)}`,
          `Zero-LLM deterministic replay verification of spec ${row.replaySpecId}.`,
          {
            stepId: row.replaySpecId,
            sourceOrigins: row.sourceOrigins,
          },
        )
      }
    }

    // 2. Ensure baseline verification workers exist for every approved asset
    for (const asset of run.candidates.filter(c => run.approved.includes(c.id))) {
      const existing = workers.find(
        w =>
          w.phase === 'verification' &&
          w.assetId === asset.id &&
          w.stepId === null &&
          w.goalRevision === run.goalRevision &&
          w.status !== 'canceled',
      )
      if (!existing) {
        const { analysis } = assessmentAssignments(workers, asset.id, run.goalRevision)
        this.storage.makeWorker(
          run,
          'verification',
          asset,
          `Baseline verify · ${new URL(asset.origin).hostname}`,
          'Verify recorded baseline response and access policy evidence inside an air-gapped container.',
          {
            input: analysis?.status === 'complete' ? analysis : undefined,
            sourceOrigins: [asset.origin],
          },
        )
      }
    }

    let updatedWorkers = this.storage
      .workerList(run.id)
      .filter(
        w =>
          w.phase === 'verification' &&
          w.goalRevision === run.goalRevision &&
          w.sourceOrigins.every(o => approvedOrigins.has(o)),
      )

    // R3-07 phase-agnostic reaper (replaces H-27 verification-only loop).
    if (this.reapOrphanedAssignments(run) > 0) {
      updatedWorkers = this.storage
        .workerList(run.id)
        .filter(
          w =>
            w.phase === 'verification' &&
            w.goalRevision === run.goalRevision &&
            w.sourceOrigins.every(o => approvedOrigins.has(o)),
        )
    }

    const queued = updatedWorkers.filter(w => w.status === 'queued')
    const activeCount = [...this.active.values()].filter(j => j.assignment.runId === run.id).length

    if (
      !queued.length &&
      updatedWorkers.every(
        w => w.status === 'complete' || w.status === 'canceled' || w.status === 'failed',
      )
    ) {
      // v6: never finalize while async OOB callbacks can still land. A bounded drain promotes late
      // callbacks (Fixture #2 delivers 15–30 s after the response) before the report is written.
      this.scheduleFinalReport(run)
      return
    }

    let slots = Math.max(0, maxConc - activeCount)
    for (const worker of queued) {
      if (slots <= 0) break
      if (this.active.has(worker.id)) continue
      if (this.startVerificationWorker(run, worker)) slots -= 1
    }
  }

  private claimAndDispatchWorker(
    run: Run,
    worker: Assignment,
    eventPrefix: 'worker' | 'retest',
    failureLabel: string,
    work: (job: Active) => Promise<void>,
    skipIfUnauthorized: boolean,
  ): boolean {
    const claim = claimAssignment(this.storage, {
      runId: run.id,
      assignmentId: worker.id,
      leaseKind: eventPrefix === 'retest' ? 'retest' : 'verification',
      outcome: null,
      registry: this.claimRegistry,
      reportError: (id, k, m, d) => this.safeEvent(id, k, m, d),
      releaseStatus: 'queued',
      afterClaimInTx: () => {
        this.storage.event(run.id, `${eventPrefix}.started`, worker.title + ' started.', {
          assignmentId: worker.id,
        })
      },
    })
    if (!claim) return false
    const claimed = claim.assignment
    const job: Active = {
      assignment: claimed,
      origins: new Set(claimed.sourceOrigins),
      controller: new AbortController(),
    }
    this.active.set(claimed.id, job)
    const runWork = async () => {
      try {
        await work(job)
      } catch (error) {
        if (skipIfUnauthorized && (!this.authorize(job) || job.controller.signal.aborted)) return
        const msg = redact(error instanceof Error ? error.message : String(error)).slice(0, 400)
        recordVerificationOrRetestFailure(
          this.storage,
          run,
          claimed,
          eventPrefix,
          failureLabel,
          msg,
        )
      } finally {
        this.active.delete(claimed.id)
        claim.release()
        this.scheduleWake()
      }
    }
    const task = this.spawnRunTask(
      run.id,
      `${eventPrefix === 'worker' ? 'verification' : 'retest'}:${claimed.id}`,
      runWork,
      { controller: job.controller },
    )
    if (!task.started) {
      this.active.delete(claimed.id)
      this.claimRegistry.unregister(claimed.id, claimed.lease ?? undefined)
      rollbackRejectedWorkerSpawn(this.storage, claimed)
      const draining = this.disposingRuns.get(run.id)
      if (draining) this.trackMaintenance(draining.finally(() => this.scheduleWake()))
      return false
    }
    return true
  }

  private startVerificationWorker(run: Run, worker: Assignment): boolean {
    return this.claimAndDispatchWorker(
      run,
      worker,
      'worker',
      'Verification failed',
      job =>
        job.assignment.stepId
          ? this.verifyReplaySpecJob(job, job.assignment.stepId)
          : this.verifier.verifyBaselineJob(job),
      true,
    )
  }

  protected startRetestWorker(run: Run, worker: Assignment): boolean {
    return this.claimAndDispatchWorker(
      run,
      worker,
      'retest',
      'Verify Fix retest failed',
      job => this.verifier.runRetestJob(job),
      false,
    )
  }
}
