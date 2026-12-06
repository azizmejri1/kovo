/**
 * C24 Pass 2: the ONE shared `$0`-LLM pre-swarm stage of a `RunSession`. BOTH turn sources run it identically, and it
 * completes BEFORE `TurnSource.drive()` hands off (no concurrent sweep fiber beside the swarm):
 *
 *   1. Autorize: static-obligation fallback harvest -> replay over the Plane-1 `RunGraph.capturedWireVault` -> kernel
 *      confirm (`confirmAutorizeAnomalies`); every dossier lands on `session.autorizeDossiers`;
 *   2. the matrix-sweep pipeline (enrich -> seed -> pre-sweep FK confirm -> sweep -> kernel confirm).
 *
 * Every kernel-confirmed outcome persists through the session `FindingSink`. Agentic sessions (`reserveForInvestigator`)
 * meter the sweep SLOTS under the pre-investigator request ceiling (`withPrepassRequestCeiling`) and yield a confirmation
 * grace window before the run deadline (`resolveMatrixSweepConfirmReserveMs`); confirming already-found anomalies
 * honours only the run stop. The frozen result is the swarm's `Option7PreSwarmHandoff`.
 */
import { stripNamedSecrets } from '../engine/exchange-custody-helpers.ts'
import { sendThroughHostBreaker } from '../engine/host-timeout-breaker.ts'
import type {
  MatrixSweepConfirmResult,
  MatrixSweepResult,
  MatrixSweepTelemetry,
  MatrixSweepTransport,
} from '../engine/index.ts'
import {
  confirmAutorizeAnomalies,
  type ConfirmAutorizeAnomaliesResult,
} from '../engine/autorize-confirm.ts'
import { executeAutorizeReplay, type AutorizeReplayTransport } from '../engine/autorize-replay.ts'
import { toBrokerRequest } from '../engine/live-adapters.ts'
import {
  enrichMatrixSweepRoutes,
  runOption7MatrixSweepPipeline,
} from '../engine/matrix-sweep-confirm.ts'
import type { Option7PreSwarmHandoff } from '../engine/option7-types.ts'
import { runStaticObligationSweep } from '../engine/static-obligation-sweep.ts'
import {
  MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON,
  PREPASS_REQUEST_CEILING_STOP_REASON,
  resolveMatrixSweepConfirmReserveMs,
  withPrepassRequestCeiling,
} from '../run-safety-budgets.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import {
  persistMatrixTenancyFinding,
  type MatrixTenancyCorroborationOutcome,
} from '../verify/inline/matrix-tenancy-corroborator.ts'
import type { RunSession } from './run-session.ts'

const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

function autorizeSessionTransport(
  session: RunSession,
  executed: RecordedRequestExchange[],
): AutorizeReplayTransport {
  const { graph, run, assignment, grant, secrets, metrics } = session
  const breaker = graph.originBudgetBreaker
  const hooks = {
    aborted: () => graph.signal.aborted,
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
    try {
      const res = await sendThroughHostBreaker(breaker, req.origin, hooks, () =>
        graph.broker.executeHttp(
          {
            origin: req.origin,
            method: req.method.toUpperCase() as
              | 'GET'
              | 'HEAD'
              | 'OPTIONS'
              | 'POST'
              | 'PUT'
              | 'PATCH'
              | 'DELETE',
            pathAndQuery: req.pathAndQuery,
            headers: req.headers,
            ...(req.body !== undefined ? { body: req.body } : {}),
            ...(req.persona ? { persona: req.persona } : {}),
            ...(req.csrfBind ? { csrfBind: true } : {}),
            assignmentId: assignment.id,
            timeoutMs: breaker.requestTimeoutMs,
            secrets,
          },
          grant,
          graph.signal,
        ),
      )
      metrics.probesSent += 1
      const saved = graph.exchangeRecorder.record({
        assignmentId: assignment.id,
        exchange: res,
        secrets,
        requestedPersona: req.persona,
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

/**
 * Matrix-sweep transport over the run's breaker + broker (BOTH modes). Every executed exchange is appended to `executed`
 * as a secret-free coverage tuple (id / origin / method / path / status / persona — never bodies or headers) so the
 * session close runs the SAME per-origin `coverage.closeSweep` in either mode.
 */
function matrixSweepSessionTransport(
  session: RunSession,
  executed: RecordedRequestExchange[],
): MatrixSweepTransport {
  const { graph, run, assignment, grant, secrets, metrics } = session
  const breaker = graph.originBudgetBreaker
  const hooks = {
    aborted: () => graph.signal.aborted,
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
    const ctx = { run, assignmentId: assignment.id, grant, secrets }
    const { brokerReq } = toBrokerRequest(ctx, req, () => undefined, breaker.requestTimeoutMs)
    const res = await sendThroughHostBreaker(breaker, req.origin, hooks, () =>
      graph.broker.executeHttp(brokerReq, grant, graph.signal),
    )
    metrics.probesSent += 1
    const saved = graph.exchangeRecorder.record({
      assignmentId: assignment.id,
      exchange: res,
      secrets,
      requestedPersona: req.principalId,
    })
    graph.storage.noteEndpointProbe({
      runId: run.id,
      scopeRevision: run.scopeRevision,
      origin: res.origin,
      method: res.method,
      pathAndQuery: res.pathAndQuery,
      testedClass: 'v10_matrix_sweep',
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
      ...(req.principalId ? { persona: req.principalId } : {}),
    })
    const finalPath = res.finalPathAndQuery ?? res.pathAndQuery
    const finalUrl = res.finalOrigin && finalPath ? `${res.finalOrigin}${finalPath}` : undefined
    return {
      status: res.status,
      exchangeId: saved.id,
      headers: res.respHeaders,
      bodyText: stripNamedSecrets(res.body, secrets),
      durationMs: res.durationMs,
      ...(finalUrl ? { finalUrl } : {}),
      ...(res.redirectPaths?.length ? { redirectPaths: res.redirectPaths } : {}),
      stateMutated:
        MUTATION_METHODS.has(res.method.toUpperCase()) && res.status >= 200 && res.status < 300,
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
 * Agentic sweep-slot stop: the run's pre-investigator request ceiling (`withPrepassRequestCeiling` over the run spend)
 * over the confirmation grace reserve, which trips `reserveMs` before the run deadline (one secret-free
 * `v10.matrix_sweep.confirm_grace_reserved` event), over the run stop. Confirmation keeps the plain run stop, so it
 * starts on a live run. Pure over the injected clock + run-row readers.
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
              `Matrix sweep slots yielded ${reserveMs}ms before the run deadline for kernel confirmation`,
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

/** Autorize + matrix-sweep confirmations as ONE aggregate (Autorize first). */
function mergeConfirm(
  autorize: ConfirmAutorizeAnomaliesResult | null,
  sweep: MatrixSweepConfirmResult,
): MatrixSweepConfirmResult {
  if (!autorize) return sweep
  return {
    confirmed: [...autorize.confirmed, ...sweep.confirmed],
    findingIds: [...autorize.findingIds, ...sweep.findingIds],
    remainingLeads: sweep.remainingLeads,
    attempted: autorize.attempted + sweep.attempted,
    rejected: autorize.rejected + sweep.rejected,
    rejectedReasons: [...autorize.rejectedReasons, ...sweep.rejectedReasons],
    elapsedMs: autorize.elapsedMs + sweep.elapsedMs,
    ...(sweep.helperFaults ? { helperFaults: sweep.helperFaults } : {}),
  }
}

export interface RunSessionPreSwarmResult {
  readonly sweep: MatrixSweepResult | null
  readonly confirm: MatrixSweepConfirmResult | null
  readonly telemetry: MatrixSweepTelemetry | null
  readonly handoff: Option7PreSwarmHandoff
}

/**
 * Run the shared pre-swarm stage (no-op on a session without approved origins or after an abort). `executed` collects
 * every exchange's coverage tuple for the session close.
 */
export async function runSessionPreSwarmStage(
  session: RunSession,
  executed: RecordedRequestExchange[],
  opts: { readonly reserveForInvestigator: boolean },
): Promise<RunSessionPreSwarmResult> {
  const { graph, run, assignment, secrets, findingSink } = session
  const { storage, signal } = graph
  const confirmed: { outcome: MatrixTenancyCorroborationOutcome; findingId: string | null }[] = []
  const handoff = (sweep: MatrixSweepResult | null): Option7PreSwarmHandoff => ({
    matrixSweep: sweep,
    confirmed,
    autorizeDossiers: [...session.autorizeDossiers],
  })
  if (session.approvedOrigins.length === 0 || signal.aborted)
    return { sweep: null, confirm: null, telemetry: null, handoff: handoff(null) }
  const runStop = (): string | null =>
    signal.aborted ? 'aborted' : Date.now() >= session.deadlineMs ? 'timed_out' : null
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
    confirmed.push({ outcome, findingId: persisted?.findingId ?? null })
    return persisted
  }
  const autorize = await runAutorizeStage(session, executed, runStop, onEvent, onConfirmed)
  const budget = opts.reserveForInvestigator ? investigatorReserve(session, runStop, onEvent) : null
  let laneRequests = 0
  const transport = matrixSweepSessionTransport(session, executed)
  const out = await runOption7MatrixSweepPipeline({
    allowedOrigins: [...session.approvedOrigins],
    routes: session.routes,
    principals: session.principals,
    transport: req => {
      laneRequests += 1
      return transport(req)
    },
    wireCatalog: session.wireCatalog,
    personaLedger: session.personaLedger,
    obligations: session.obligations,
    policyLeads: session.policyLeads,
    sdlOperations: session.sdlOperations,
    // Mode parity: host-verified role premises gate privileged-read confirmation in both modes.
    hostRolePremises: session.hostRolePremises,
    ...(session.runtimeServerActions.length > 0
      ? { runtimeServerActions: session.runtimeServerActions }
      : {}),
    repoDir: session.repoDir,
    hostBreaker: graph.originBudgetBreaker,
    canaryRunId: graph.canaryRegistry.runId,
    signal,
    shouldStop: budget?.shouldStop ?? runStop,
    // Confirming already-found anomalies honours ONLY the run stop (never the prepass ceiling or grace reserve).
    confirmShouldStop: runStop,
    onEvent,
    onConfirmed,
  })
  const { result, remainingLeads } = out
  const confirm = mergeConfirm(autorize, out.confirm)
  const stopReason = result.stopReason ?? (result.aborted ? 'aborted' : 'completed')
  onEvent(
    'v10.matrix_sweep.lane_summary',
    `Matrix sweep lane: ${result.anomaliesFound} anomaly(ies), ${confirm.attempted} kernel attempt(s), ` +
      `${confirm.confirmed.length} confirmed, ${remainingLeads.length} unconfirmed lead(s) (${stopReason})`,
    {
      turnSource: session.turnSource,
      slotsPlanned: result.slotsPlanned,
      slotsExecuted: result.slotsExecuted,
      anomaliesFound: result.anomaliesFound,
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
      remainingLeads: remainingLeads.length,
      autorizeDossiers: session.autorizeDossiers.length,
    },
  )
  return { sweep: result, confirm, telemetry: out.telemetry, handoff: handoff(result) }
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

/**
 * Autorize half: static-obligation fallback harvest -> replay over the Plane-1 vault -> kernel confirm. Every dossier is
 * appended to `session.autorizeDossiers` (frozen for the swarm handoff).
 */
async function runAutorizeStage(
  session: RunSession,
  executed: RecordedRequestExchange[],
  shouldStop: () => string | null,
  onEvent: StageEvent,
  onConfirmed: (
    outcome: MatrixTenancyCorroborationOutcome,
  ) => { readonly findingId: string; readonly created: boolean } | void,
): Promise<ConfirmAutorizeAnomaliesResult | null> {
  const { graph, secrets } = session
  const { signal } = graph
  const vault = graph.capturedWireVault
  const transport = autorizeSessionTransport(session, executed)
  const fallbackRoutes =
    vault.listReplayable().length === 0
      ? enrichMatrixSweepRoutes({
          baseRoutes: session.routes,
          primaryOrigin: session.primaryOrigin,
          ...(session.repoDir !== undefined ? { repoDir: session.repoDir } : {}),
          obligations: session.obligations,
          policyLeads: session.policyLeads,
          sdlOperations: session.sdlOperations,
        })
      : session.routes
  const fallback = await runStaticObligationSweep({
    vault,
    personaLedger: session.personaLedger,
    principals: session.principals,
    routes: fallbackRoutes,
    policyLeads: session.policyLeads,
    allowedOrigins: session.approvedOrigins,
    transport,
    secrets,
    signal,
    shouldStop,
  })
  if (vault.listReplayable().length === 0) return null
  const replay = await executeAutorizeReplay({
    vault,
    personaLedger: session.personaLedger,
    principals: session.principals,
    transport,
    signal,
    shouldStop,
  })
  const confirm = await confirmAutorizeAnomalies({
    anomalies: replay.anomalies,
    vault,
    principals: session.principals,
    transport,
    hostRolePremises: session.hostRolePremises,
    canaryRunId: graph.canaryRegistry.runId,
    signal,
    shouldStop,
    onEvent,
    onConfirmed,
  })
  session.autorizeDossiers.push(...confirm.dossiers)
  onEvent(
    'autorize.pre_swarm.completed',
    `Autorize pre-swarm stage completed (${confirm.confirmed.length} confirmed, ${confirm.dossiers.length} dossiers).`,
    {
      turnSource: session.turnSource,
      fallbackActivated: fallback.activated,
      fallbackFramesCaptured: fallback.framesCaptured,
      framesConsidered: replay.framesConsidered,
      armsSent: replay.armsSent,
      anomaliesFound: replay.anomalies.length,
      confirmed: confirm.confirmed.length,
      dossiers: confirm.dossiers.length,
      rejected: confirm.rejected,
    },
  )
  return confirm
}
