/**
 * `Execution` lane layer: run persona authentication, effective run-config telemetry, multi-trial
 * sibling cancellation, variant sweeps, deterministic/agentic lane deadlines, floor request phases
 * and assignment metrics.
 */
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { ExecutionGrants } from './execution-grants.ts'
import type { Run } from '../store.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import {
  conventionalWordlistEnabled,
  defaultEngineMaxDurationMs,
  defaultEngineMaxRequests,
  deterministicWallMarginMs,
} from '../discovery/detectors/deterministic-engine.ts'
import { effectiveProofReceiptMode } from '../verify/inline/exec-verify.ts'
import { VERIFY_RPC_SDK_VERSION } from '../verify/rpc/verify-rpc.ts'
import { personaSecrets, resolveRunPersonas } from '../boundary/custody/vault.ts'
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../boundary/custody/principal.ts'
import { prefetchScanStartRepoSync } from './startup-parallel.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { findings } from '../storage/schema.ts'
import { and, eq } from 'drizzle-orm'
import {
  PHASE_A_FLOOR_MAX_WALL_CLOCK_MS,
  recordRunAssignmentMetrics,
  recordRunFloorMetrics,
  resolvePhaseAFloorWallClockMs,
} from '../run-actor.ts'
import { resolve } from 'node:path'
import type { AssignmentThroughputMetrics } from './assignments/exec-dispatch.ts'
import {
  getRunTokenTelemetrySummary,
  hasRunTokenTelemetry,
  type RunTokenTelemetrySummary,
} from '../runtime/llm/token-telemetry.ts'

export abstract class ExecutionLanes extends ExecutionGrants {
  protected ensureEffectiveConfigRecorded(
    run: Run,
    profiles: readonly ResolvedModelProfile[],
  ): void {
    try {
      const existing = this.storage.client
        .prepare(`SELECT 1 FROM events WHERE run_id = ? AND kind = 'run.effective_config' LIMIT 1`)
        .get(run.id)
      if (existing) return
    } catch {
      return
    }
    const scopePolicy = (() => {
      try {
        return this.storage.scopePolicy(run)
      } catch {
        return { mode: 'ephemeral_lab' as const }
      }
    })()
    const environment = (() => {
      try {
        return this.storage.project(run.projectId).environment
      } catch {
        return scopePolicy.mode === 'ephemeral_lab' ? 'local-lab' : 'public'
      }
    })()
    const wordlistOn = conventionalWordlistEnabled()
    const conventionalEndpointsProbed = (() => {
      try {
        const row = this.storage.client
          .prepare(
            `SELECT COUNT(*) AS cnt FROM endpoints WHERE run_id = ? AND source = 'conventional'`,
          )
          .get(run.id) as { cnt?: number } | undefined
        return Number(row?.cnt ?? 0)
      } catch {
        return 0
      }
    })()
    const resolvedReceiptMode = effectiveProofReceiptMode(defaultRuntimeEnv().env)
    const siblings = /^(?:1|true|on|yes)$/i.test(
      (defaultRuntimeEnv().env.KOVO_RECON_SIBLINGS ?? '').trim(),
    )
    const effectiveMaxDurationMs = this.runMaxDurationMs(run)
    const floorDurationMs = this.deterministicOnly
      ? defaultEngineMaxDurationMs
      : this.deterministicLaneDeadlineMs(run)
    const floorRequestCap =
      this.phaseRequestBudgets?.floor ?? Math.min(defaultEngineMaxRequests, run.budgetRequests)
    const floorPolicy = this.deterministicOnly
      ? 'no_llm_240s'
      : scopePolicy.mode === 'staging_isolated'
        ? 'staging_isolated'
        : 'phase_a_12pct_cap_75s'
    const modelProfileId = this.deterministicOnly ? null : (profiles[0]?.id ?? null)
    const workerImageId = this.backend?.workerImageId ?? null
    const workerSourceHash = this.backend?.workerSourceHash ?? null
    this.safeEvent(
      run.id,
      'run.effective_config',
      `Effective run config recorded (env=${environment}/${scopePolicy.mode}, tier=${run.capabilityTier}, wordlist=${wordlistOn ? 'on' : 'off'}, floor=${Math.round(floorDurationMs / 1000)}s, sdk=${VERIFY_RPC_SDK_VERSION}).`,
      {
        environment,
        environmentMode: scopePolicy.mode,
        tier: run.capabilityTier,
        approvalPolicy: run.approvalPolicy ?? 'auto_review',
        deterministicOnly: this.deterministicOnly,
        wordlistOn,
        conventionalEndpointsProbed,
        proofReceiptMode: resolvedReceiptMode,
        siblings,
        floorDurationMs,
        floorWallMarginMs: deterministicWallMarginMs,
        maxDurationMs: effectiveMaxDurationMs,
        floorRequestCap,
        floorPolicy,
        modelProfileId,
        workerImageId,
        workerSourceHash,
        sdkVersion: VERIFY_RPC_SDK_VERSION,
      },
    )
  }

  private runAuthKey(run: Run): string {
    return `${run.scopeRevision}:${[...run.approvedPersonaIds].sort().join(',')}`
  }

  protected needsLoginPersonaAuth(run: Run): boolean {
    const key = this.runAuthKey(run)
    if (this.runAuthStarted.get(run.id) === key) return false
    try {
      const resolved = resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds)
      getOrCreatePrincipalCustodyStore(run.id, {
        persistDir: this.storage.directory,
      }).registerPersonas(resolved)
      return [...resolved.values()].some(p => p.authKind === 'login')
    } catch {
      return false
    }
  }

  protected ensureRunPersonasAuthenticated(run: Run): void {
    if (this.runAuthInFlight.has(run.id)) return
    const key = this.runAuthKey(run),
      controller = new AbortController()
    this.runAuthInFlight.set(run.id, controller)
    if (run.phase === 'threat_model' && !this.threatModeling.has(run.id))
      prefetchScanStartRepoSync(
        this.storage,
        run,
        fn => this.spawnRunTask(run.id, 'repo-sync-prefetch', fn).promise,
      ) // SPEEDUP-DYAD(d): overlap linked-repo sync with persona auth

    const spawned = this.spawnRunTask(
      run.id,
      'persona-auth',
      async signal => {
        try {
          await this.personaAuth.startRunRefreshers(
            this.storage,
            run.id,
            run.projectId,
            run.approvedPersonaIds,
            signal,
          )
          try {
            const current = this.storage.run(run.id)
            if (current.status === 'running' && this.runAuthKey(current) === key) {
              this.runAuthStarted.set(run.id, key)
            } else {
              this.personaAuth.stopRunRefreshers(run.id)
            }
          } catch {
            this.personaAuth.stopRunRefreshers(run.id)
          }
        } catch (error) {
          this.personaAuth.stopRunRefreshers(run.id)
          if (signal.aborted) return
          let secrets: NamedSecret[] = []
          try {
            const refreshedPersonas = resolveRunPersonas(
              this.storage,
              run.projectId,
              run.approvedPersonaIds,
            )
            const custody = getOrCreatePrincipalCustodyStore(run.id, {
              persistDir: this.storage.directory,
            })
            custody.registerPersonas(refreshedPersonas)
            secrets = mergeRunSecretsWithCustody([], personaSecrets(refreshedPersonas), custody)
          } catch {
            secrets = []
          }
          const msg = redact(error instanceof Error ? error.message : String(error), secrets).slice(
            0,
            320,
          )
          try {
            this.storage.transaction(() => {
              const current = this.storage.run(run.id)
              if (current.status !== 'running') return
              this.storage.setStatus(current, 'paused')
              this.storage.event(
                run.id,
                'persona.auth_failed',
                `Persona login failed; run paused: ${msg}`,
                {
                  error: msg,
                },
              )
              this.storage.message(
                run.id,
                run.coordinatorId,
                'kovo',
                `Paused run because Email + Password persona authentication failed: ${msg}`,
              )
            })
          } catch {
            // Ignore if run/storage closed
          }
        } finally {
          this.runAuthInFlight.delete(run.id)
          this.scheduleWake()
        }
      },
      { controller },
    )
    if (!spawned.started) {
      this.runAuthInFlight.delete(run.id)
    }
  }

  /**
   * The ONE sibling-trial early stop, shared by declarative replay confirmation and worker
   * `kovo_verify` full/terminal composite confirmation: cancels queued/running siblings in the
   * winning step's trial group (never the winning step or the winner assignment) and aborts their
   * live workers. Steps outside the trial group are untouched. Returns the canceled step ids.
   */
  protected cancelSiblingTrialsForStep(
    run: Run,
    winningStepId: string | null,
    winnerAssignmentId?: string | null,
    findingId?: string,
  ): string[] {
    const steps = winningStepId ? this.storage.listChainSteps(run.id, run.goalRevision) : []
    const winningStep = steps.find(s => s.id === winningStepId)
    const siblings = winningStep?.trialGroupId
      ? steps.filter(
          s =>
            s.trialGroupId === winningStep.trialGroupId &&
            s.id !== winningStep.id &&
            !(winnerAssignmentId && s.assignedWorkerId === winnerAssignmentId) &&
            ['pending', 'ready', 'running'].includes(s.status),
        )
      : []
    const canceledStepIds: string[] = []
    for (const sib of siblings) {
      this.storage.updateChainStep(sib.id, { status: 'canceled' })
      canceledStepIds.push(sib.id)
      if (!sib.assignedWorkerId) continue
      this.active.get(sib.assignedWorkerId)?.controller.abort('trial.early_stopped')
      try {
        const w = this.storage.worker(sib.assignedWorkerId)
        if (w.status === 'running' || w.status === 'queued' || w.status === 'waiting_approval') {
          this.storage.updateWorker(w.id, {
            status: 'canceled',
            lease: null,
            leaseExpiresAt: null,
            outcome: 'Canceled via multi-trial early stopping after sibling confirmation.',
          })
        }
      } catch {
        /* sibling worker row already gone */
      }
    }
    if (canceledStepIds.length > 0 && winningStep) {
      this.storage.event(
        run.id,
        'trial.early_stopped',
        `Early-stopped ${canceledStepIds.length} sibling trial(s) in group ${winningStep.trialGroupId} after ${winnerAssignmentId ? 'composite proof' : 'Zero-LLM'} confirmation.`,
        {
          trialGroupId: winningStep.trialGroupId,
          winningStepId: winningStep.id,
          winnerAssignmentId: winnerAssignmentId ?? null,
          findingId: findingId ?? null,
          canceledStepIds,
        },
      )
    }
    return canceledStepIds
  }

  protected ensureVariantSweepsForConfirmedFindings(run: Run) {
    const { reposDir, mountedRepos } = this.projectReposMount(run.projectId)
    if (!reposDir || mountedRepos.length === 0) return

    const confirmedRows = this.storage.db
      .select()
      .from(findings)
      .where(and(eq(findings.runId, run.id), eq(findings.goalRevision, run.goalRevision)))
      .all()
      .filter(
        row =>
          (row.finding.status === 'confirmed' || row.finding.status === 'static_verified') &&
          (row.finding.codeLocations?.length ?? 0) > 0 &&
          !this.variantSweptFindings.has(row.id) &&
          !this.variantSweepInFlight.has(row.id),
      )

    for (const row of confirmedRows) {
      this.scheduleVariantSweepForFinding(run, row)
    }
  }

  protected scheduleVariantSweepForFinding(run: Run, findingRow: typeof findings.$inferSelect) {
    if (
      this.variantSweptFindings.has(findingRow.id) ||
      this.variantSweepInFlight.has(findingRow.id)
    )
      return
    const { reposDir, mountedRepos } = this.projectReposMount(run.projectId)
    if (!reposDir || mountedRepos.length === 0) return
    const locs = findingRow.finding.codeLocations ?? []
    if (locs.length === 0) return

    this.variantSweepInFlight.add(findingRow.id)
    const spawned = this.spawnRunTask(run.id, `variant-sweep:${findingRow.id}`, async () => {
      try {
        await this.reconPlanner.runPostConfirmationVariantSweep(
          run,
          findingRow,
          reposDir,
          mountedRepos,
        )
      } catch {
        /* best-effort variant sweep */
      } finally {
        this.variantSweepInFlight.delete(findingRow.id)
        this.variantSweptFindings.add(findingRow.id)
        this.scheduleWake()
      }
    })
    if (!spawned.started) {
      this.variantSweepInFlight.delete(findingRow.id)
    }
  }

  /** `min(75 s, 12% × maxDurationMs)` on agentic runs; `--no-llm` / deterministicOnly stays unrestricted. */
  private deterministicLaneDeadlineMs(run?: Pick<Run, 'id'>): number {
    const effectiveMaxDurationMs = this.runMaxDurationMs(run)
    return (
      resolvePhaseAFloorWallClockMs(effectiveMaxDurationMs, { hasProfiles: true }) ??
      PHASE_A_FLOOR_MAX_WALL_CLOCK_MS
    )
  }

  /**
   * Abort the lane and wait for a fast settle. Callers gate the Phase-3 transition on the
   * returned promise so no deterministic work is still running when verification/report starts.
   */
  protected abortAgenticLane(run: Run, reason: string): Promise<void> {
    const lane = this.agenticLaneJobs.get(run.id)
    if (!lane) return Promise.resolve()
    if (this.agenticLaneStopping.has(run.id))
      return lane.promise.then(
        () => undefined,
        () => undefined,
      )
    this.agenticLaneStopping.add(run.id)
    try {
      this.storage.event(
        run.id,
        'deterministic_lane.aborting',
        `Stopping concurrent deterministic lane: ${reason}.`,
      )
    } catch {
      /* run may be gone */
    }
    this.traceLifecycle(run.id, 'abort', { reason })
    try {
      lane.controller.abort(new Error(reason))
    } catch {
      /* already aborted */
    }
    let timer: NodeJS.Timeout | undefined
    const settleTimeout = new Promise<void>(resolve => {
      timer = setTimeout(resolve, 2_000)
      timer.unref?.()
    })
    return Promise.race([
      lane.promise.then(
        () => undefined,
        () => undefined,
      ),
      settleTimeout,
    ]).finally(() => {
      if (timer) clearTimeout(timer)
    })
  }

  // --- v6 split request budgets & telemetry (delegated to run-actor.ts) -----------------------

  private beginFloorRequestPhase(run: Run) {
    return this.budgetTracker.beginPhase(run, 'floor')
  }
  private settleFloorRequestPhase(runId: string, reason: string): void {
    this.budgetTracker.settleFloor(runId, reason)
  }
  protected phaseRequestRemaining(run: Run): number | null {
    return this.budgetTracker.remaining(run)
  }

  protected recordFloorMetrics(runId: string, reason: string): void {
    recordRunFloorMetrics(
      {
        storage: this.storage,
        safeEvent: (id, kind, msg, detail) => this.safeEvent(id, kind, msg, detail),
        laneStartedAt: this.laneStartedAt,
        laneWallByRun: this.laneWallByRun,
        agenticFloorStartedAt: this.agenticFloorStartedAt,
        agenticFloorFinishedAt: this.agenticFloorFinishedAt,
        agenticFloorDispatchedAt: this.agenticFloorDispatchedAt,
        detLeadConsumed: this.detLeadConsumed,
        detLeadConsumedByRun: this.detLeadConsumedByRun,
        requestBudgetSnapshot: (id, floorReqs) => this.budgetTracker.snapshot(id, floorReqs),
      },
      runId,
      reason,
    )
  }

  protected recordAssignmentMetrics(
    runId: string,
    reason: string,
  ): AssignmentThroughputMetrics | null {
    return recordRunAssignmentMetrics(
      {
        storage: this.storage,
        backend: this.backend,
        safeEvent: (id, kind, msg, detail) => this.safeEvent(id, kind, msg, detail),
        assignmentWallByRun: this.assignmentWallByRun,
        completedAssignmentWallByRun: this.completedAssignmentWallByRun,
        turnLatencyByRun: this.turnLatencyByRun,
        earlyExitTurnsSavedByRun: this.earlyExitTurnsSavedByRun,
        providerStallTurnsByRun: this.providerStallTurnsByRun,
        providerStallRetriesByRun: this.providerStallRetriesByRun,
        providerStallTimeoutsByRun: this.providerStallTimeoutsByRun,
        providerStallWallSavedByRun: this.providerStallWallSavedByRun,
        warmPoolPolicyRotationsByRun: this.warmPoolPolicyRotationsByRun,
        wallClockRotationsByRun: this.wallClockRotationsByRun,
        proofObligationByRun: this.proofObligationByRun,
        gapValidationByRun: this.gapValidationByRun,
        lastAssignmentMetrics: this.lastAssignmentMetrics,
      },
      runId,
      reason,
    )
  }

  /** Last recorded Phase-B throughput metrics for a run (test/benchmark seam). */
  getAssignmentThroughput(runId: string): AssignmentThroughputMetrics | null {
    return this.lastAssignmentMetrics.get(runId) ?? null
  }

  /** Live structured per-run token, prompt-cache, cost, stall, rotation & tool-bloat telemetry snapshot. */
  getRunTokenTelemetry(runId: string): RunTokenTelemetrySummary | null {
    if (!hasRunTokenTelemetry(runId)) return null
    return getRunTokenTelemetrySummary(runId)
  }
}
