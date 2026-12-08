/**
 * C25 W1-B: The ONE shared `$0`-LLM Plane-1 pre-swarm stage of a `RunSession`.
 *
 * BOTH turn sources (`agentic` and `--no-llm`) run this exact pipeline BEFORE `TurnSource.drive()` hands off:
 *   1. Coverage-gap `runStaticObligationSweep` (enrich routes + seed uncovered REST/GraphQL/tRPC/paired
 *      Next-Actions into Plane-1 `CapturedWireVault` + `PersonaObjectLedger`);
 *   2. `session.entityFactory.learnFromVault(vault)` + `autorize.ledger.tenant_headers_hydrated` telemetry;
 *   3. `executeAutorizeReplay` over `CapturedWireVault` with REQUIRED `personas` + `allowedOrigins`
 *      (`assertNoCrossTenantSelfGrant` always active);
 *   4. `confirmAutorizeAnomalies` backed by `session.entityFactory` (Mode 1 first, Mode 2 fallback ONLY when
 *      no create recipe exists) -> untouched `evaluateMatrixTenancyCorroboration` kernel.
 *
 * Replay and confirmation run in bounded-parallel lanes (`resolveAutorizePoolConcurrency`). `runSessionPreSwarmStage`
 * publishes every unconfirmed dossier, as it settles, as a Tier-0 `autorize/*` unit onto the run's swarm unit stream
 * (`publishPreSwarmUnits`, keyed by the run host breaker): a live `SwarmCoordinator` admits it at once, otherwise it
 * buffers and the frozen dossier handoff plans it (claim-key deduped).
 *
 * Every kernel-confirmed outcome persists through the session `FindingSink`. Agentic sessions
 * (`reserveForInvestigator`) meter sweep/replay under the pre-investigator request ceiling
 * (`withPrepassRequestCeiling`) and yield a confirmation grace window before the run deadline
 * (`resolveMatrixSweepConfirmReserveMs`).
 *
 * C32 W1: the whole stage runs under a real child `AbortSignal` (`resolvePreSwarmStageDeadlines`: the concurrent agentic
 * stage is clamped to `PRE_SWARM_STAGE_DEADLINES.stageMaxMs`) passed to EVERY broker call, replay and confirmation;
 * the seed sweep gets its own shorter child signal and never auto-re-authenticates (`disableAutoReauth`), so a wrong
 * mount answering 200 + an auth error can never start a re-login storm. Every unconfirmed anomaly (including the ones
 * a deadline-cut confirmation never reached) is streamed as a dossier and reported as a differential lead.
 */
import {
  confirmAutorizeAnomalies,
  type AutorizeAnomalyDossier,
  type ConfirmAutorizeAnomaliesResult,
} from '../engine/autorize-confirm.ts'
import {
  autorizeDifferentialLeads,
  planAutorizeWorkUnits,
  unreachedAnomalyDossiers,
} from '../engine/autorize-handoff.ts'
import { executeAutorizeReplay, type AutorizeReplayTransport } from '../engine/autorize-replay.ts'
import { stripNamedSecrets } from '../engine/exchange-custody-helpers.ts'
import { sendThroughHostBreaker } from '../engine/host-timeout-breaker.ts'
import { normalizeHttpMethod } from '../engine/live-bootstrap.ts'
import type {
  MatrixSweepConfirmResult,
  MatrixSweepResult,
  MatrixSweepTelemetry,
  Option7PreSwarmHandoff,
  PreSwarmConfirmed,
  PreSwarmHandle,
  PreSwarmOutcome,
  PreSwarmSettlement,
} from '../engine/option7-types.ts'
import { runStaticObligationSweep } from '../engine/static-obligation-sweep.ts'
import {
  publishPreSwarmUnits,
  subscribePreSwarmUnits,
  withTrack,
} from '../engine/swarm-unit-planning.ts'
import {
  MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON,
  PREPASS_REQUEST_CEILING_STOP_REASON,
  resolveMatrixSweepConfirmReserveMs,
  withPrepassRequestCeiling,
} from '../run-safety-budgets.ts'
import {
  PRE_SWARM_STAGE_DEADLINE_STOP_REASON,
  PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON,
  resolvePreSwarmStageDeadlines,
  resolvePreSwarmWallclockCeiling,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import {
  persistMatrixTenancyFinding,
  type MatrixTenancyCorroborationOutcome,
} from '../verify/inline/matrix-tenancy-corroborator.ts'
import type { RunSession } from './run-session.ts'

interface SessionTransportOptions {
  /** The stage's (or seed sweep's) child deadline signal: every broker call aborts with it. */
  readonly signal: AbortSignal
  /** Seed probes never trigger a persona re-login on an auth-shaped reply. */
  readonly disableAutoReauth?: boolean
  readonly onRequest?: () => void
}

function autorizeSessionTransport(
  session: RunSession,
  executed: RecordedRequestExchange[],
  opts: SessionTransportOptions,
): AutorizeReplayTransport {
  const { graph, run, assignment, grant, secrets, metrics } = session
  const { signal, onRequest } = opts
  const breaker = graph.originBudgetBreaker
  const hooks = {
    aborted: () => signal.aborted,
    emitQuarantined: (msg: string, detail: Record<string, string | number>) => {
      try {
        graph.storage.event(run.id, 'host.quarantined', msg, {
          assignmentId: assignment.id,
          ...detail,
        })
      } catch {
        /* ignore if closed */
      }
    },
  }
  return async req => {
    onRequest?.()
    try {
      const res = await sendThroughHostBreaker(breaker, req.origin, hooks, () =>
        graph.broker.executeHttp(
          {
            origin: req.origin,
            method: normalizeHttpMethod(req.method),
            pathAndQuery: req.pathAndQuery,
            headers: req.headers,
            ...(req.body !== undefined ? { body: req.body } : {}),
            ...(req.persona ? { persona: req.persona } : {}),
            ...(req.csrfBind ? { csrfBind: true } : {}),
            ...(opts.disableAutoReauth ? { disableAutoReauth: true } : {}),
            assignmentId: assignment.id,
            timeoutMs: breaker.requestTimeoutMs,
            secrets,
          },
          grant,
          signal,
        ),
      )
      metrics.probesSent += 1
      const saved = graph.exchangeRecorder.record({
        assignmentId: assignment.id,
        exchange: res,
        secrets,
        requestedPersona: req.persona,
      })
      graph.storage.noteEndpointProbe({
        runId: run.id,
        scopeRevision: run.scopeRevision,
        origin: res.origin,
        method: res.method,
        pathAndQuery: res.pathAndQuery,
        testedClass: 'autorize_pre_swarm',
        source: 'surface_probe',
        status: res.status,
      })
      executed.push({
        exchangeId: saved.id,
        origin: res.origin,
        method: res.method,
        pathAndQuery: res.pathAndQuery,
        status: res.status,
        timestampMs: Date.now(),
        ...(req.persona ? { persona: req.persona } : {}),
      })
      return {
        status: res.status,
        responseHeaders: res.respHeaders ?? {},
        responseBody: stripNamedSecrets(res.body ?? '', secrets),
        hostExchangeId: saved.id,
      }
    } catch {
      return null
    }
  }
}

type StageEvent = (kind: string, message: string, detail: Record<string, unknown>) => void

/** The session's secret-free run-event sink (stamped with the assignment; a closed store is ignored). */
export function sessionEventSink(session: RunSession): StageEvent {
  const { graph, run, assignment } = session
  return (kind, message, detail) => {
    try {
      graph.storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail })
    } catch {
      /* ignore if closed */
    }
  }
}

/**
 * Agentic pre-swarm slot stop: pre-investigator request ceiling (`withPrepassRequestCeiling`) over the
 * confirmation grace reserve (`resolveMatrixSweepConfirmReserveMs`) over the run stop. Confirmation
 * honours ONLY the plain run stop. Pure over the injected clock + run-row readers.
 */
export function resolveMatrixSweepSlotStop(input: {
  readonly runStop: () => string | null
  readonly deadlineMs: number
  readonly now: () => number
  readonly budgetRequests: number
  readonly spentRequests: () => number
  readonly onEvent: StageEvent
}): { readonly shouldStop: () => string | null; readonly reserveMs: number } {
  const { runStop, deadlineMs, now, onEvent } = input
  const reserveMs = Number.isFinite(deadlineMs)
    ? resolveMatrixSweepConfirmReserveMs(deadlineMs - now())
    : 0
  const sweepDeadline = deadlineMs - reserveMs
  let reported = false
  const graceStop =
    reserveMs <= 0
      ? runStop
      : (): string | null => {
          const hostStop = runStop()
          if (hostStop !== null) return hostStop
          if (now() < sweepDeadline) return null
          if (!reported) {
            reported = true
            onEvent(
              'v10.matrix_sweep.confirm_grace_reserved',
              `Pre-swarm stage yielded ${reserveMs}ms before the run deadline for kernel confirmation`,
              { reserveMs, msToRunDeadline: Math.max(0, deadlineMs - now()) },
            )
          }
          return MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON
        }
  const ceiling = withPrepassRequestCeiling({
    stage: 'matrix_sweep',
    runBudgetRequests: input.budgetRequests > 0 ? input.budgetRequests : undefined,
    spentRequests: input.spentRequests,
    shouldStop: graceStop,
    onEvent,
  })
  return { shouldStop: ceiling.shouldStop ?? graceStop, reserveMs: Math.max(0, reserveMs) }
}

/** Secret-free reject-code histogram (`oracleId:reasonCode` -> count). */
function countReasons(reasons: readonly string[]): Record<string, number> {
  const out: Record<string, number> = {}
  for (const r of reasons) out[r] = (out[r] ?? 0) + 1
  return out
}

/** The confirm summary of a stage that attempted nothing. */
export function emptyPreSwarmConfirm(): MatrixSweepConfirmResult {
  return {
    confirmed: [],
    findingIds: [],
    remainingLeads: [],
    attempted: 0,
    rejected: 0,
    rejectedReasons: [],
    elapsedMs: 0,
  }
}

/** The sweep summary of a stage that probed nothing (zero anomalies, hence zero differential leads). */
export function emptyPreSwarmSweep(sweepId: string): MatrixSweepResult {
  return {
    sweepId,
    slotsPlanned: 0,
    slotsExecuted: 0,
    anomaliesFound: 0,
    leadsProduced: [],
    anomalies: [],
    confirmedCount: 0,
    elapsedMs: 0,
    aborted: false,
  }
}

function toPreSwarmConfirm(res: ConfirmAutorizeAnomaliesResult | null): MatrixSweepConfirmResult {
  if (!res) return emptyPreSwarmConfirm()
  return {
    confirmed: res.confirmed,
    findingIds: res.findingIds,
    remainingLeads: [],
    attempted: res.attempted,
    rejected: res.rejected,
    rejectedReasons: res.rejectedReasons,
    elapsedMs: res.elapsedMs,
    ...(res.helperFaults ? { helperFaults: res.helperFaults } : {}),
  }
}

/** Stage options: agentic sessions reserve for the investigator; the async stream adds its wall-clock stop + hook. */
export interface RunSessionPreSwarmOptions {
  readonly reserveForInvestigator: boolean
  /** Extra sweep/replay slot stop (the concurrent stream's wall-clock ceiling); confirmation never honours it. */
  readonly slotStop?: () => string | null
  /**
   * The concurrent stream's wall-clock ceiling: the stage's hard child deadline is clamped to it and to
   * `PRE_SWARM_STAGE_DEADLINES.stageMaxMs`. Absent (`--no-llm` sole driver) = the run window.
   */
  readonly stageCeilingMs?: number
  /** Each kernel-confirmed outcome as it persists (the concurrent stream's live engine channel). */
  readonly onConfirmed?: (confirmed: PreSwarmConfirmed) => void
}

export interface RunSessionPreSwarmResult {
  readonly sweep: MatrixSweepResult | null
  readonly confirm: MatrixSweepConfirmResult | null
  readonly telemetry: MatrixSweepTelemetry | null
  readonly handoff: Option7PreSwarmHandoff
}

/**
 * Run the ONE shared Plane-1 pre-swarm stage to completion (no-op on a session without approved origins or after
 * abort). `executed` collects every exchange's coverage tuple for the session close. Agentic sessions
 * (`reserveForInvestigator`) publish each unconfirmed dossier's Tier-0 unit onto the run's swarm unit stream as it
 * settles; `--no-llm` sessions have no swarm (no stream).
 */
export async function runSessionPreSwarmStage(
  session: RunSession,
  executed: RecordedRequestExchange[],
  opts: RunSessionPreSwarmOptions,
): Promise<RunSessionPreSwarmResult> {
  let streamed = 0
  let buffered = 0
  const runKey = session.graph.originBudgetBreaker
  const onDossier = opts.reserveForInvestigator
    ? (dossier: AutorizeAnomalyDossier): void => {
        const units = withTrack(
          planAutorizeWorkUnits(session.approvedOrigins, [dossier]),
          'autorize',
        )
        if (units.length === 0) return
        streamed += units.length
        if (publishPreSwarmUnits(runKey, units) === 'buffered') buffered += units.length
      }
    : undefined
  const result = await runPreSwarmStage(session, executed, opts, onDossier)
  if (streamed > 0)
    sessionEventSink(session)(
      'pre_swarm.streamed_anomaly_units',
      `Pre-swarm streamed ${streamed} unconfirmed Autorize unit(s) to the swarm unit stream.`,
      {
        units: streamed,
        buffered,
        liveAdmitted: streamed - buffered,
        turnSource: session.turnSource,
      },
    )
  return result
}

/** A child deadline signal of `parent` (`Infinity` = the parent itself); `dispose` clears its timer (no leak). */
function childDeadlineSignal(
  parent: AbortSignal,
  ms: number,
): { readonly signal: AbortSignal; readonly dispose: () => void } {
  if (!Number.isFinite(ms)) return { signal: parent, dispose: () => undefined }
  const ctl = new AbortController()
  const timer = setTimeout(() => ctl.abort(PRE_SWARM_STAGE_DEADLINE_STOP_REASON), Math.max(0, ms))
  timer.unref?.()
  return { signal: AbortSignal.any([parent, ctl.signal]), dispose: () => clearTimeout(timer) }
}

async function runPreSwarmStage(
  session: RunSession,
  executed: RecordedRequestExchange[],
  opts: RunSessionPreSwarmOptions,
  onDossier: ((dossier: AutorizeAnomalyDossier) => void) | undefined,
): Promise<RunSessionPreSwarmResult> {
  const concurrent = opts.stageCeilingMs !== undefined
  const deadlines = resolvePreSwarmStageDeadlines(
    opts.stageCeilingMs ?? session.deadlineMs - Date.now(),
    concurrent,
  )
  const stage = childDeadlineSignal(session.graph.signal, deadlines.stageMs)
  const seed = childDeadlineSignal(stage.signal, deadlines.seedSweepMs)
  const startedAt = Date.now()
  try {
    const result = await runPreSwarmStageBody(session, executed, opts, onDossier, {
      stage: stage.signal,
      seed: seed.signal,
    })
    const elapsedMs = Math.max(0, Date.now() - startedAt)
    const tripped = stage.signal.aborted && !session.graph.signal.aborted
    if (result.sweep === null) return result
    const finite = (ms: number) => (Number.isFinite(ms) ? ms : null)
    sessionEventSink(session)(
      tripped ? 'pre_swarm.stage_deadline_reached' : 'pre_swarm.stage_settled_within_ceiling',
      tripped
        ? `Pre-swarm stage hit its ${deadlines.stageMs}ms hard deadline; unconfirmed anomalies ride as leads.`
        : `Pre-swarm stage settled in ${elapsedMs}ms within its ceiling.`,
      {
        turnSource: session.turnSource,
        concurrent,
        elapsedMs,
        stageMs: finite(deadlines.stageMs),
        seedSweepMs: finite(deadlines.seedSweepMs),
        seedSweepDeadlineReached: seed.signal.aborted && !stage.signal.aborted,
        stopReason: result.sweep?.stopReason ?? null,
      },
    )
    return result
  } finally {
    seed.dispose()
    stage.dispose()
  }
}

async function runPreSwarmStageBody(
  session: RunSession,
  executed: RecordedRequestExchange[],
  opts: RunSessionPreSwarmOptions,
  onDossier: ((dossier: AutorizeAnomalyDossier) => void) | undefined,
  signals: { readonly stage: AbortSignal; readonly seed: AbortSignal },
): Promise<RunSessionPreSwarmResult> {
  const { graph, run, assignment, secrets, findingSink } = session
  const { storage } = graph
  const signal = signals.stage
  const confirmed: { outcome: MatrixTenancyCorroborationOutcome; findingId: string | null }[] = []
  const handoff = (sweep: MatrixSweepResult | null): Option7PreSwarmHandoff => ({
    matrixSweep: sweep,
    confirmed,
    autorizeDossiers: [...session.autorizeDossiers],
  })
  if (session.approvedOrigins.length === 0 || signal.aborted) {
    return { sweep: null, confirm: null, telemetry: null, handoff: handoff(null) }
  }
  const startedAt = Date.now()
  const runStop = (): string | null =>
    graph.signal.aborted ? 'aborted' : Date.now() >= session.deadlineMs ? 'timed_out' : null
  // Every stage consumer (sweep, replay AND confirmation) honours the hard stage deadline, never only the run stop.
  const stageStop = (): string | null =>
    runStop() ?? (signal.aborted ? PRE_SWARM_STAGE_DEADLINE_STOP_REASON : null)
  const onEvent = sessionEventSink(session)
  const onConfirmed = (outcome: MatrixTenancyCorroborationOutcome) => {
    const persisted = persistMatrixTenancyFinding({
      storage,
      run,
      assignment,
      outcome,
      secrets,
      sink: findingSink,
    })
    const entry = { outcome, findingId: persisted?.findingId ?? null }
    confirmed.push(entry)
    opts.onConfirmed?.(entry)
    return persisted
  }

  const budget = opts.reserveForInvestigator
    ? investigatorReserve(session, stageStop, onEvent)
    : null
  const budgetStop = budget?.shouldStop ?? stageStop
  const extraStop = opts.slotStop
  const slotStop = extraStop ? (): string | null => budgetStop() ?? extraStop() : budgetStop
  let laneRequests = 0
  const onRequest = () => void (laneRequests += 1)
  const transport = autorizeSessionTransport(session, executed, { signal, onRequest })
  const seedTransport = autorizeSessionTransport(session, executed, {
    signal: signals.seed,
    disableAutoReauth: true,
    onRequest,
  })

  const vault = graph.capturedWireVault
  const fallback = await runStaticObligationSweep({
    vault,
    personaLedger: session.personaLedger,
    principals: session.principals,
    routes: session.routes,
    obligations: session.obligations,
    policyLeads: session.policyLeads,
    sdlOperations: session.sdlOperations,
    runtimeServerActions: session.runtimeServerActions,
    repoDir: session.repoDir,
    staticRouteIr: session.staticSurface.routeIr,
    allowedOrigins: session.approvedOrigins,
    transport: seedTransport,
    secrets,
    signal: signals.seed,
    shouldStop: slotStop,
    onEvent,
  })
  const observedTenantHeaders = session.personaLedger.listTenantHeaders()
  if (observedTenantHeaders.length > 0) {
    onEvent(
      'autorize.ledger.tenant_headers_hydrated',
      `Hydrated ${observedTenantHeaders.length} tenant-context header(s) into PersonaObjectLedger.`,
      {
        observed: observedTenantHeaders.length,
        count: observedTenantHeaders.length,
        headerNames: [...new Set(observedTenantHeaders.map(h => h.headerName))].sort(),
      },
    )
  }
  session.entityFactory.learnFromVault({
    listTemplates: () => vault.listTemplates(),
  })

  const replay =
    vault.listReplayable().length > 0
      ? await executeAutorizeReplay({
          vault,
          personaLedger: session.personaLedger,
          principals: session.principals,
          personas: session.personas,
          allowedOrigins: session.approvedOrigins,
          transport,
          signal,
          shouldStop: slotStop,
        })
      : null

  const autorizeConfirm =
    replay && replay.anomalies.length > 0
      ? await confirmAutorizeAnomalies({
          anomalies: replay.anomalies,
          vault,
          principals: session.principals,
          transport,
          entityFactory: session.entityFactory,
          hostRolePremises: session.hostRolePremises,
          canaryRunId: graph.canaryRegistry.runId,
          signal,
          shouldStop: stageStop,
          onEvent,
          onConfirmed,
          ...(onDossier ? { onDossier } : {}),
        })
      : null

  // 100% of unconfirmed anomalies survive: the ones confirmation never reached stream as dossiers too.
  const unreached = unreachedAnomalyDossiers(
    replay?.anomalies ?? [],
    autorizeConfirm?.dossiers ?? [],
  )
  for (const d of unreached) onDossier?.(d)
  const stageDossiers = [...(autorizeConfirm?.dossiers ?? []), ...unreached]
  session.autorizeDossiers.push(...stageDossiers)
  const leadsProduced = autorizeDifferentialLeads(stageDossiers)
  const factoryCounters = session.entityFactory.snapshotCounters()

  const stopReason =
    slotStop() ?? (replay?.aborted || graph.signal.aborted ? 'aborted' : 'completed')
  const confirm = { ...toPreSwarmConfirm(autorizeConfirm), remainingLeads: leadsProduced }
  const slotsPlanned = fallback.requestsSent + (replay?.framesConsidered ?? 0)
  const slotsExecuted = fallback.requestsSent + (replay?.armsSent ?? 0)
  const anomaliesFound = replay?.anomalies.length ?? 0
  const elapsedMs = Math.max(0, Date.now() - startedAt)
  const result: MatrixSweepResult = {
    sweepId: `autorize-pre-swarm:${run.id}`,
    slotsPlanned,
    slotsExecuted,
    anomaliesFound,
    leadsProduced,
    anomalies: (replay?.anomalies ?? []).map(a => ({
      origin: a.origin,
      method: a.method,
      slot: { request: { pathTemplate: a.pathTemplate } },
    })),
    confirmedCount: confirm.confirmed.length,
    seededObjectsCount: factoryCounters['fixture.mints_ok'],
    enrichedRoutesCount: fallback.enrichedRoutesCount,
    elapsedMs,
    aborted: Boolean(replay?.aborted || graph.signal.aborted),
    slotsTotal: slotsPlanned,
    slotsProbed: slotsExecuted,
    slotsUnreached: 0,
    stopReason,
  }
  const summaryNote =
    `Autorize pre-swarm completed: ${slotsExecuted} probe(s), ${anomaliesFound} anomaly(ies), ` +
    `${confirm.confirmed.length} confirmed, ${session.autorizeDossiers.length} dossier(s) (${stopReason}).`
  const telemetry: MatrixSweepTelemetry = {
    note: summaryNote,
    fact: {
      kind: 'note',
      origin: session.primaryOrigin,
      summary: summaryNote,
      data: {
        subkind: 'autorize_pre_swarm_summary',
        slotsPlanned,
        slotsExecuted,
        anomaliesFound,
        confirmedCount: confirm.confirmed.length,
        dossiers: session.autorizeDossiers.length,
        fixtureMintsOk: factoryCounters['fixture.mints_ok'],
        setupWriteExchanges: autorizeConfirm?.setupWriteExchanges ?? 0,
        framesSkippedSelfGrant: replay?.framesSkippedSelfGrant ?? 0,
      },
    },
  }

  if (anomaliesFound > 0)
    onEvent(
      'pre_swarm.differential_leads_emitted',
      `Pre-swarm emitted ${leadsProduced.length} differential lead(s) for unconfirmed anomalies.`,
      {
        turnSource: session.turnSource,
        leads: leadsProduced.length,
        anomaliesFound,
        confirmed: confirm.confirmed.length,
        unreachedDossiers: unreached.length,
        stopReason,
      },
    )
  onEvent('autorize.pre_swarm.completed', summaryNote, {
    turnSource: session.turnSource,
    fallbackActivated: fallback.activated,
    fallbackFramesCaptured: fallback.framesCaptured,
    framesConsidered: replay?.framesConsidered ?? 0,
    framesSkippedSelfGrant: replay?.framesSkippedSelfGrant ?? 0,
    armsSent: replay?.armsSent ?? 0,
    anomaliesFound,
    confirmed: confirm.confirmed.length,
    dossiers: session.autorizeDossiers.length,
    rejected: confirm.rejected,
    setupWriteExchanges: autorizeConfirm?.setupWriteExchanges ?? 0,
    fixtureMintsOk: factoryCounters['fixture.mints_ok'],
    fixtureRecipesLearned: factoryCounters['fixture.recipes_learned'],
    fixtureParseBodyTruncated: factoryCounters['fixture.parse_body_truncated'],
    fixtureRecipesTruncated: factoryCounters['fixture.recipes_truncated'],
    fixtureRecipeFallbacks: factoryCounters['fixture.recipe_fallbacks'],
  })
  onEvent(
    'v10.matrix_sweep.lane_summary',
    `Pre-swarm lane: ${anomaliesFound} anomaly(ies), ${confirm.attempted} kernel attempt(s), ` +
      `${confirm.confirmed.length} confirmed (${stopReason})`,
    {
      turnSource: session.turnSource,
      slotsPlanned,
      slotsExecuted,
      anomaliesFound,
      stopReason,
      prepassCeilingTripped: stopReason === PREPASS_REQUEST_CEILING_STOP_REASON,
      confirmGraceReserved: stopReason === MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON,
      confirmReserveMs: budget?.reserveMs ?? 0,
      laneRequests,
      confirmAttempted: confirm.attempted,
      confirmRejected: confirm.rejected,
      confirmed: confirm.confirmed.length,
      rejectedReasons: countReasons(confirm.rejectedReasons),
      helperFaults: confirm.helperFaults?.length ?? 0,
      remainingLeads: leadsProduced.length,
      autorizeDossiers: session.autorizeDossiers.length,
    },
  )
  return { sweep: result, confirm, telemetry, handoff: handoff(result) }
}

/** `resolveMatrixSweepSlotStop` over the session's run row (budget + spend) and the wall clock. */
function investigatorReserve(
  session: RunSession,
  runStop: () => string | null,
  onEvent: StageEvent,
): { readonly shouldStop: () => string | null; readonly reserveMs: number } {
  const { storage } = session.graph
  const readRun = () => {
    try {
      return storage.run(session.run.id)
    } catch {
      return null
    }
  }
  return resolveMatrixSweepSlotStop({
    runStop,
    deadlineMs: session.deadlineMs,
    now: Date.now,
    budgetRequests: readRun()?.budgetRequests ?? 0,
    spentRequests: () => readRun()?.spentRequests ?? 0,
    onEvent,
  })
}

type ConfirmedSink = (confirmed: PreSwarmConfirmed) => void

/**
 * The live `PreSwarmHandle` of one concurrent pre-swarm stage (C32 W1: handed to the engine as
 * `Option7EngineDeps.preSwarm`, never through a side channel). `runKey` is the run's swarm unit stream key (the host
 * breaker): units published after the swarm drained are counted at `settle`.
 */
export class PreSwarmStream implements PreSwarmHandle {
  readonly kind = 'stream' as const
  private readonly backlog: PreSwarmConfirmed[] = []
  private sink: ConfirmedSink | null = null
  private outcome: Promise<PreSwarmOutcome> | null = null
  private readonly runKey: object
  private readonly startedAtMs: number
  private readonly now: () => number

  constructor(runKey: object, startedAtMs: number, now: () => number = Date.now) {
    this.runKey = runKey
    this.startedAtMs = startedAtMs
    this.now = now
  }

  /** Bind the running stage; its rejection is captured as an outcome (never an unhandled rejection). */
  track(stage: Promise<Option7PreSwarmHandoff>): void {
    if (this.outcome) throw new Error('PreSwarmStream already tracks a pre-swarm stage.')
    this.outcome = stage.then(
      (handoff): PreSwarmOutcome => ({ ok: true, handoff }),
      (error: unknown): PreSwarmOutcome => ({ ok: false, error }),
    )
  }

  settled(): Promise<PreSwarmOutcome> {
    if (!this.outcome) throw new Error('PreSwarmStream settled before a stage was tracked.')
    return this.outcome
  }

  /** A kernel-confirmed (already persisted) outcome; buffered until the engine subscribes. */
  confirm(confirmed: PreSwarmConfirmed): void {
    if (this.sink) this.sink(confirmed)
    else this.backlog.push(confirmed)
  }

  subscribeConfirmed(sink: ConfirmedSink): () => void {
    this.sink = sink
    for (const c of this.backlog.splice(0)) sink(c)
    return () => {
      if (this.sink === sink) this.sink = null
    }
  }

  async settle(onEvent: StageEvent): Promise<PreSwarmSettlement> {
    let unadmittedUnits = 0
    const unsubscribe = subscribePreSwarmUnits(
      this.runKey,
      units => void (unadmittedUnits += units.length),
    )
    const waitStartedAt = this.now()
    let outcome: PreSwarmOutcome
    try {
      outcome = await this.settled()
    } finally {
      unsubscribe()
    }
    const handoff = outcome.ok ? outcome.handoff : null
    onEvent(
      'swarm.pre_swarm_async_settled',
      `Concurrent pre-swarm stage settled (${outcome.ok ? 'ok' : 'failed'}).`,
      {
        ok: outcome.ok,
        waitedAfterSwarmMs: Math.max(0, this.now() - waitStartedAt),
        elapsedMs: Math.max(0, this.now() - this.startedAtMs),
        confirmed: handoff?.confirmed.length ?? 0,
        dossiers: handoff?.autorizeDossiers.length ?? 0,
        leads: handoff?.matrixSweep?.leadsProduced.length ?? 0,
        unadmittedUnits,
      },
    )
    if (!outcome.ok) throw outcome.error
    return { handoff, unadmittedUnits }
  }
}

/**
 * C27 W1: launch the ONE shared pre-swarm stage WITHOUT blocking the agentic swarm's `T=0` launch. The stage runs with
 * `reserveForInvestigator` (Tier-0 dossiers stream onto the run's swarm unit stream as they settle) and its sweep/replay
 * slots stop at `PRE_SWARM_MAX_WALLCLOCK_FRACTION` of the remaining run window (truncation telemetry:
 * `pre_swarm.wallclock_ceiling_reached`); C32 W1 adds the hard child-signal deadline (`<= stageMaxMs`) over the whole
 * stage. The returned typed handle is the stage's ONLY output (the engine receives it as `Option7EngineDeps.preSwarm`):
 * kernel-confirmed outcomes reach the engine live through it, and its settled handoff carries the matrix-sweep summary
 * (`stopReason`, `leadsProduced`) the engine merges. `--no-llm` keeps the synchronous `runSessionPreSwarmStage`.
 */
export function startAsyncPreSwarmStream(
  session: RunSession,
  executed: RecordedRequestExchange[],
  now: () => number = Date.now,
): PreSwarmStream {
  const startedAt = now()
  const { ceilingMs, windowMs } = resolvePreSwarmWallclockCeiling(session.deadlineMs - startedAt)
  const onEvent = sessionEventSink(session)
  let reported = false
  const wallclockStop = (): string | null => {
    const elapsedMs = now() - startedAt
    if (elapsedMs < ceilingMs) return null
    if (!reported) {
      reported = true
      onEvent(
        'pre_swarm.wallclock_ceiling_reached',
        `Concurrent pre-swarm stage reached its ${ceilingMs}ms wall-clock ceiling; remaining slots yield to the swarm.`,
        { ceilingMs, windowMs, elapsedMs, stopReason: PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON },
      )
    }
    return PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON
  }
  const stream = new PreSwarmStream(session.graph.originBudgetBreaker, startedAt, now)
  onEvent(
    'pre_swarm.async_stream_started',
    'Pre-swarm stage streams concurrently with the T=0 swarm launch.',
    {
      ceilingMs: Number.isFinite(ceilingMs) ? ceilingMs : null,
      windowMs: Number.isFinite(windowMs) ? windowMs : null,
    },
  )
  const stage = runSessionPreSwarmStage(session, executed, {
    reserveForInvestigator: true,
    slotStop: wallclockStop,
    stageCeilingMs: ceilingMs,
    onConfirmed: c => stream.confirm(c),
  })
  stream.track(stage.then(r => r.handoff))
  return stream
}
