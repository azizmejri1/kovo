/**
 * C15 split of `src/server/run-actor.ts` — stateless per-run helpers extracted from `execution.ts`:
 * host planner control-signal trust (`M-47`), Phase A floor wall-clock sizing, floor / assignment
 * telemetry, tenant + kill-switch helpers, worker spawn rollback, tracked-active checks, and the
 * Tier 3 approval fact / decided-by builders. `run-actor.ts` re-exports every symbol here unchanged.
 */
import { eq } from 'drizzle-orm'
import {
  buildApprovalRequestFacts,
  computeHostApprovalRiskFloor,
  type ApprovalDecidedBy,
  type ApprovalRequestFacts,
  type Tier3ApprovalEvaluation,
} from '../boundary/transport/approval-judge.ts'
import { classifyRequestMutation } from '../boundary/transport/request-admission.ts'
import {
  percentile,
  summarizeTurnLatencies,
  type AssignmentThroughputMetrics,
} from './assignments/exec-dispatch.ts'
import { findings } from '../storage/schema.ts'
import type { Assignment, Fact, Run, Store } from '../store.ts'
import type {
  AssignmentMetricsContext,
  FloorMetricsContext,
  TrackedActiveRunChecks,
} from './run-actor-types.ts'

export const HOST_PLANNER_PRODUCER = 'host_planner'
export const HOST_FLOOR_PRODUCER = 'host_floor'
export const WORKER_FACT_PRODUCER = 'worker'

export const TRUSTED_DET_LEAD_SOURCES: ReadonlySet<string> = new Set([
  HOST_PLANNER_PRODUCER,
  HOST_FLOOR_PRODUCER,
  'deterministic_engine',
  'program_graph',
])

/**
 * Verify that a persisted fact carries trusted host provenance before the planner/scheduler
 * honors it as a host control signal (`det_lead` or `hop_checkpoint`).
 * Untrusted worker writes (`producer === 'worker'` or missing host provenance) are rejected.
 */
export function isTrustedHostControlFact(
  fact: Pick<Fact, 'data' | 'tainted'> | null | undefined,
  controlKind: 'det_lead' | 'hop_checkpoint',
): boolean {
  if (!fact || fact.tainted || !fact.data || typeof fact.data !== 'object') return false
  const data = fact.data as Record<string, unknown>
  const producer = typeof data.producer === 'string' ? data.producer : ''
  const source = typeof data.source === 'string' ? data.source : ''

  if (
    producer === WORKER_FACT_PRODUCER ||
    source === WORKER_FACT_PRODUCER ||
    data.untrusted === true
  ) {
    return false
  }

  if (controlKind === 'hop_checkpoint') {
    if (data.subkind !== 'hop_checkpoint') return false
    return producer === HOST_PLANNER_PRODUCER || source === HOST_PLANNER_PRODUCER
  }

  if (data.kind !== 'det_lead') return false
  return (
    producer === HOST_PLANNER_PRODUCER ||
    producer === HOST_FLOOR_PRODUCER ||
    TRUSTED_DET_LEAD_SOURCES.has(source)
  )
}

// past the short-run threshold: share of extra wall clock (<= 210s cap)
export const PHASE_A_FLOOR_MIN_WALL_CLOCK_MS = 15_000
export const PHASE_A_FLOOR_MAX_WALL_CLOCK_MS = 75_000
export const PHASE_A_FLOOR_WALL_CLOCK_SHARE = 0.12

export function resolvePhaseAFloorWallClockMs(
  maxDurationMs: number | undefined,
  options: { hasProfiles: boolean },
): number | undefined {
  if (!options.hasProfiles) return undefined
  if (typeof maxDurationMs === 'number' && Number.isFinite(maxDurationMs) && maxDurationMs > 0) {
    return Math.max(
      PHASE_A_FLOOR_MIN_WALL_CLOCK_MS,
      Math.min(
        PHASE_A_FLOOR_MAX_WALL_CLOCK_MS,
        Math.floor(maxDurationMs * PHASE_A_FLOOR_WALL_CLOCK_SHARE),
      ),
    )
  }
  return PHASE_A_FLOOR_MAX_WALL_CLOCK_MS
}

export function recordRunFloorMetrics(
  ctx: FloorMetricsContext,
  runId: string,
  reason: string,
): void {
  const deterministicIds = new Set<string>()
  let floorRequests = 0
  let floorStandaloneExpected = 0
  let floorLeadsEmitted = 0
  let after = 0
  for (;;) {
    const page = ctx.storage.eventsAfter(runId, after, 1_000)
    if (!page.length) break
    for (const event of page) {
      if (event.kind === 'deterministic_engine.confirmed') {
        const id = event.detail?.findingId
        if (typeof id === 'string') deterministicIds.add(id)
      } else if (event.kind === 'deterministic_engine.summary') {
        const used = Number(event.detail?.requestsUsed)
        if (Number.isFinite(used) && used > 0) floorRequests += used
        const confirmed = Number(event.detail?.confirmed)
        if (Number.isFinite(confirmed) && confirmed > 0) floorStandaloneExpected += confirmed
      } else if (event.kind === 'deterministic_engine.lead') {
        floorLeadsEmitted += 1
      }
    }
    after = page[page.length - 1]!.id
    if (page.length < 1_000) break
  }
  let floorConfirmed = 0
  let agenticConfirmed = 0
  try {
    const rows = ctx.storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    for (const row of rows) {
      if (row.finding.status !== 'confirmed') continue
      if (deterministicIds.has(row.id)) floorConfirmed += 1
      else agenticConfirmed += 1
    }
  } catch {
    /* run may be gone */
  }
  const startedAt = ctx.laneStartedAt.get(runId)
  const laneWallMs = startedAt
    ? Math.max(0, Date.now() - startedAt)
    : (ctx.laneWallByRun.get(runId) ?? 0)
  if (startedAt) ctx.laneWallByRun.set(runId, laneWallMs)
  const floorStartedAt = ctx.agenticFloorStartedAt.get(runId) ?? startedAt ?? null
  const floorFinishedAt =
    ctx.agenticFloorFinishedAt.get(runId) ??
    (floorStartedAt !== null ? floorStartedAt + laneWallMs : null)
  const preservationRatio =
    floorStandaloneExpected > 0
      ? Number((floorConfirmed / floorStandaloneExpected).toFixed(4))
      : floorConfirmed > 0
        ? 1
        : 0
  const dispatchedAt = ctx.agenticFloorDispatchedAt.get(runId)
  const phaseTimings = {
    floorStartedAt,
    floorFinishedAt,
    floorMs:
      floorStartedAt !== null && floorFinishedAt !== null
        ? Math.max(0, floorFinishedAt - floorStartedAt)
        : laneWallMs,
    agentDispatchAt: dispatchedAt ?? null,
    dispatchAfterFloorMs:
      dispatchedAt && floorFinishedAt ? Math.max(0, dispatchedAt - floorFinishedAt) : null,
  }
  const budget = ctx.requestBudgetSnapshot(runId, floorRequests)
  const floorLeadsConsumed = ctx.detLeadConsumedByRun
    ? (ctx.detLeadConsumedByRun.get(runId)?.size ?? 0)
    : ctx.detLeadConsumed.size
  const detail = {
    reason,
    floorConfirmed,
    floorStandaloneExpected,
    preservationRatio,
    agenticConfirmed,
    floorLeadsEmitted,
    floorLeadsConsumed,
    laneWallMs,
    floorRequests: budget.floorRequests,
    floorRequestBudget: budget.floorRequestBudget,
    agentRequests: budget.agentRequests,
    agentRequestBudget: budget.agentRequestBudget,
    totalRequestBudget: budget.totalRequestBudget,
    requestBudgetMode: budget.requestBudgetMode,
    floorBudgetExhausted: budget.floorBudgetExhausted,
    agentBudgetExhausted: budget.agentBudgetExhausted,
    terminationReason: budget.terminationReason,
    requestBudgets: budget,
    phaseTimings,
  }
  ctx.safeEvent(
    runId,
    'deterministic_lane.metrics',
    `Floor ${floorConfirmed} confirmed / agentic ${agenticConfirmed} confirmed; ${floorLeadsConsumed} det_lead(s) consumed; lane ${Math.round(laneWallMs / 1000)}s.`,
    detail,
  )
  ctx.safeEvent(
    runId,
    'deterministic_floor.summary',
    `Floor ${floorConfirmed}/${floorStandaloneExpected} preserved (${(preservationRatio * 100).toFixed(0)}%), ` +
      `${floorLeadsEmitted} lead(s) emitted / ${floorLeadsConsumed} consumed, ` +
      `${budget.floorRequests} floor request(s)${budget.floorRequestBudget !== null ? `/${budget.floorRequestBudget}` : ''}, ` +
      `${budget.agentRequests ?? 0} agent request(s)${budget.agentRequestBudget !== null ? `/${budget.agentRequestBudget}` : ''}, ` +
      `Phase A ${Math.round(laneWallMs / 1000)}s${budget.terminationReason ? `, stopped: ${budget.terminationReason}` : ''}.`,
    detail,
  )
}

export function resolveRunTenantId(
  storage: Store,
  run: Pick<Run, 'id' | 'projectId'>,
): string | null {
  try {
    const t = storage.getRunTenant(run.id)
    return t && t !== 'default' ? t : null
  } catch {
    try {
      const pt = storage.project(run.projectId).tenantId
      return pt && pt !== 'default' ? pt : null
    } catch {
      return null
    }
  }
}

export function trackDetLeadFactForRun(
  storage: Store,
  detLeadConsumedByRun: Map<string, Set<string>>,
  activeRunId: string | null,
  factId: string,
): void {
  let runId = activeRunId
  if (!runId) {
    try {
      const row = storage.client.prepare('SELECT run_id FROM facts WHERE id = ?').get(factId) as
        | { run_id?: string }
        | undefined
      runId = row?.run_id ?? null
    } catch {
      runId = null
    }
  }
  if (!runId) return
  let perRun = detLeadConsumedByRun.get(runId)
  if (!perRun) {
    perRun = new Set<string>()
    detLeadConsumedByRun.set(runId, perRun)
  }
  perRun.add(factId)
}

export function pauseRunsForKillSwitch(
  storage: Store,
  state: { tenantId: string | null; reason: string | null },
  safeEvent: (
    runId: string,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ) => void,
  onDispose: (runId: string) => void,
): void {
  try {
    for (const run of storage.runnable()) {
      const tenantId = resolveRunTenantId(storage, run)
      if (state.tenantId !== null && tenantId !== state.tenantId) continue
      try {
        storage.updateRun(run.id, { status: 'paused' })
        safeEvent(
          run.id,
          'run.kill_switch_paused',
          'Run paused because emergency kill switch tripped.',
          {
            tenantId,
            reason: state.reason,
          },
        )
      } catch {
        /* run may be gone or store closing */
      }
      onDispose(run.id)
    }
  } catch {
    /* store may be closed */
  }
}

/** Roll back a verification/retest worker claim when `RunActor.spawn()` rejects (`R2-H-17`). */
export function rollbackRejectedWorkerSpawn(
  storage: Store,
  claimed: Pick<Assignment, 'id' | 'lease'>,
): void {
  try {
    storage.transaction(
      () => {
        const cur = storage.worker(claimed.id)
        if (cur.status === 'running' && cur.lease === claimed.lease) {
          storage.updateWorker(claimed.id, {
            status: 'queued',
            lease: null,
            leaseExpiresAt: null,
          })
        }
      },
      { behavior: 'immediate' },
    )
  } catch {
    /* store or run may already be gone */
  }
}

export function isExecutionRunTrackedActive(
  runId: string,
  checks: TrackedActiveRunChecks,
): boolean {
  const timedOut = checks.timedOutActors.get(runId)
  if (timedOut) {
    if (timedOut.activeTaskCount > 0) return true
    checks.timedOutActors.delete(runId)
  }
  if (
    checks.disposingRuns.has(runId) ||
    (checks.actors.get(runId)?.activeTaskCount ?? 0) > 0 ||
    (checks.runtime.getRunContext(runId)?.activeTaskCount ?? 0) > 0 ||
    checks.coordinator.has(runId) ||
    checks.threatModeling.has(runId) ||
    checks.plannerTasks.has(runId) ||
    checks.runAuthInFlight.has(runId) ||
    checks.agenticLaneJobs.has(runId) ||
    checks.verificationDraining.has(runId)
  ) {
    return true
  }
  for (const job of checks.active.values()) {
    if (job.assignment.runId === runId) return true
  }
  return false
}

export function recordRunAssignmentMetrics(
  ctx: AssignmentMetricsContext,
  runId: string,
  reason: string,
): AssignmentThroughputMetrics | null {
  let workers: Assignment[] = []
  try {
    workers = ctx.storage.workerList(runId).filter(worker => worker.phase === 'investigation')
  } catch {
    return null
  }
  const walls = ctx.assignmentWallByRun.get(runId) ?? []
  const completedWalls = ctx.completedAssignmentWallByRun.get(runId) ?? []
  const turnSamples = ctx.turnLatencyByRun.get(runId) ?? []
  const turnSummary = summarizeTurnLatencies(turnSamples)
  const containers = ctx.backend.containerStats?.()
  const turns = workers.map(worker => worker.turnsUsed)
  const metrics: AssignmentThroughputMetrics = {
    reason,
    assignmentsObserved: workers.length,
    assignmentsCompleted: workers.filter(worker => worker.status === 'complete').length,
    assignmentsPausedAtStop: workers.filter(worker => worker.status === 'paused').length,
    assignmentWallP50: Math.round(percentile(walls, 50)),
    assignmentWallP90: Math.round(percentile(walls, 90)),
    assignmentWallSamples: walls.length,
    completedAssignmentWallP50: Math.round(percentile(completedWalls, 50)),
    completedAssignmentWallSamples: completedWalls.length,
    turnsPerAssignment: turns.length
      ? Math.round((turns.reduce((sum, n) => sum + n, 0) / turns.length) * 10) / 10
      : 0,
    earlyExitTurnsSaved: ctx.earlyExitTurnsSavedByRun.get(runId) ?? 0,
    providerStallTurns: ctx.providerStallTurnsByRun.get(runId) ?? 0,
    providerStallRetries: ctx.providerStallRetriesByRun.get(runId) ?? 0,
    providerStallTimeouts: ctx.providerStallTimeoutsByRun.get(runId) ?? 0,
    providerStallWallSavedMs: ctx.providerStallWallSavedByRun.get(runId) ?? 0,
    turnLatencyP50: turnSummary.p50,
    turnLatencyP90: turnSummary.p90,
    containersLaunched: containers?.created ?? 0,
    containersReused: containers?.reused ?? 0,
    containerSessions: containers?.sessions ?? 0,
    coldContainerSessions: containers?.coldSessions ?? 0,
    idleWarmContainers: containers?.idle ?? 0,
    warmCapacity: containers?.capacity ?? 0,
    containerReuseHitRate:
      containers && containers.sessions > 0
        ? Math.round((containers.reused / containers.sessions) * 1000) / 1000
        : 0,
    warmPoolPolicyRotations: ctx.warmPoolPolicyRotationsByRun.get(runId) ?? 0,
    wallClockRotations: ctx.wallClockRotationsByRun.get(runId) ?? 0,
    ...(ctx.proofObligationByRun.has(runId)
      ? { proofObligation: { ...ctx.proofObligationByRun.get(runId)! } }
      : {}),
    ...(ctx.gapValidationByRun.has(runId)
      ? {
          gapValidation: {
            accepted: ctx.gapValidationByRun.get(runId)!.accepted,
            rejected: ctx.gapValidationByRun.get(runId)!.rejected,
            byCode: Object.fromEntries(
              Object.entries(ctx.gapValidationByRun.get(runId)!.byCode).map(([k, v]) => [
                k,
                { ...v },
              ]),
            ),
          },
        }
      : {}),
  }
  ctx.lastAssignmentMetrics.set(runId, metrics)
  ctx.safeEvent(
    runId,
    'agentic.assignment_metrics',
    `Phase B throughput: ${metrics.assignmentsCompleted}/${metrics.assignmentsObserved} assignment(s) complete, ` +
      `p50 ${(metrics.assignmentWallP50 / 1000).toFixed(1)}s / p90 ${(metrics.assignmentWallP90 / 1000).toFixed(1)}s, ` +
      `${metrics.turnsPerAssignment} turn(s)/assignment, ${metrics.providerStallTurns} stall turn(s) / ` +
      `${metrics.providerStallRetries} bounded retry(ies) / ${metrics.providerStallTimeouts} no-token timeout(s) ` +
      `(${(metrics.providerStallWallSavedMs / 1000).toFixed(1)}s saved), ` +
      `${metrics.containersLaunched} container launch(es) / ${metrics.containersReused} reuse(s) ` +
      `(${(metrics.containerReuseHitRate * 100).toFixed(0)}% hit rate, ${metrics.idleWarmContainers}/${metrics.warmCapacity} idle).`,
    { ...metrics },
  )
  return metrics
}

/**
 * Build canonical `ApprovalRequestFacts` once for worker-path Tier-3 approval evaluations (`R3-03`)
 * using the exact same `classifyRequestMutation` + `computeHostApprovalRiskFloor` primitives as
 * `RequestAdmissionEngine`.
 */
export function buildWorkerApprovalRequestFacts(
  run: Pick<Run, 'environmentMode'>,
  input: {
    origin: string
    method: string
    pathAndQuery: string
    personaHandle?: string | null
    bodyPreview?: string | null
    headers?: Record<string, string>
    hasMultipart?: boolean
    isRceProof?: boolean
    isRaceBurst?: boolean
    hasCompressedBody?: boolean
    confirmedGraphqlEndpoints?: readonly string[]
  },
): ApprovalRequestFacts {
  const classification = classifyRequestMutation({
    origin: input.origin,
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    body: input.bodyPreview ?? null,
    headers: input.headers,
    ...(input.confirmedGraphqlEndpoints !== undefined
      ? { confirmedGraphqlEndpoints: input.confirmedGraphqlEndpoints }
      : {}),
  })
  const hasMultipart = Boolean(input.hasMultipart || classification.hasMultipart)
  const hasCompressedBody = Boolean(input.hasCompressedBody || classification.hasCompressedBody)
  const hostFloor = computeHostApprovalRiskFloor({
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    personaHandle: input.personaHandle ?? null,
    bodyPreview: input.bodyPreview ?? null,
    headers: input.headers,
    hasMultipart,
    isRceProof: Boolean(input.isRceProof),
    isRaceBurst: Boolean(input.isRaceBurst),
    hasCompressedBody,
    hasMethodOverride: classification.hasMethodOverride,
    isStructuralMutation: classification.isStructuralMutation,
    mutationKind: classification.kind,
  })
  return buildApprovalRequestFacts({
    origin: input.origin,
    method: input.method,
    effectiveMethod: classification.effectiveMethod,
    pathAndQuery: input.pathAndQuery,
    personaHandle: input.personaHandle ?? null,
    bodyPreview: input.bodyPreview ?? null,
    headers: input.headers,
    hasMultipart,
    isRceProof: Boolean(input.isRceProof),
    isRaceBurst: Boolean(input.isRaceBurst),
    hasCompressedBody,
    hasMethodOverride: classification.hasMethodOverride,
    isStructuralMutation: classification.isStructuralMutation,
    mutationKind: classification.kind,
    hostFloor,
    environmentMode: run.environmentMode ?? null,
    ...(input.confirmedGraphqlEndpoints !== undefined
      ? { confirmedGraphqlEndpoints: input.confirmedGraphqlEndpoints }
      : {}),
  })
}

/**
 * Attribute persisted automatic approval decisions honestly (`R3-03`): preserve the Judge /
 * policy / environment / rule actor instead of hard-coding `'auto-review:judge'` on denials
 * or overrides.
 */
export function resolveAutoApprovalDecidedBy(
  evaluation: Pick<Tier3ApprovalEvaluation, 'decidedBy' | 'failSafe' | 'hostFloor'>,
): Exclude<ApprovalDecidedBy, 'operator'> {
  if (evaluation.decidedBy !== 'operator') return evaluation.decidedBy
  return evaluation.failSafe || (evaluation.hostFloor && evaluation.hostFloor !== 'low')
    ? 'auto-review:policy'
    : 'auto-review:rule'
}
