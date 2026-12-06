/**
 * The two `TurnSource`s of the shared `RunSession` (`run-session.ts`): the mode is ONLY who produces turns.
 *
 * - `createLlmTurnSource`: the live Option 7 engine (fails fast without a tactical model profile; the asset pool width is
 *   routed through the authoritative `scaleRunWorkerConcurrency` primitive).
 * - `createNullTurnSource`: `--no-llm` (`$0`-LLM) — the Recall v10 matrix sweep + host confirmation kernel over the SAME
 *   session personas, catalogs, breaker, `FindingSink` and `ExchangeRecorder` the agentic engine uses.
 */
import { defaultWorkerConcurrency, maxWorkerConcurrency } from '../../domain.ts'
import { stripNamedSecrets } from '../engine/exchange-custody-helpers.ts'
import { sendThroughHostBreaker } from '../engine/host-timeout-breaker.ts'
import {
  assertV9ModelConfigured,
  buildV9LiveSeam,
  maybeRunV9Option7Engine,
  type MatrixSweepConfirmResult,
  type MatrixSweepResult,
  type MatrixSweepTransport,
} from '../engine/index.ts'
import { buildProtocolSurface } from '../engine/app-knowledge-index.ts'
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
import { runStaticObligationSweep } from '../engine/static-obligation-sweep.ts'
import type { Run } from '../store.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import { persistMatrixTenancyFinding } from '../verify/inline/matrix-tenancy-corroborator.ts'
import { parseEnvPhaseBConcurrencyOverride } from './assignments/exec-dispatch.ts'
import type { RunSession, TurnSource } from './run-session.ts'
import {
  scaleRunWorkerConcurrency,
  type ScaleRunWorkerConcurrencyInput,
} from './startup-parallel.ts'

interface MatrixNoLlmRunSummary {
  readonly sweep: MatrixSweepResult
  readonly confirm: MatrixSweepConfirmResult
  readonly probesSent: number
  readonly confirmedPersisted: number
}

const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/**
 * Crown-Jewel Asset Owner pool width: explicit `workerConcurrencyOverride` > `KOVO_PHASE_B_CONCURRENCY` /
 * `KOVO_WORKER_CONCURRENCY` > a non-default (workload-scaled or operator-chosen, >= 2) `run.workerConcurrency`.
 * `undefined` keeps the engine's own default; the engine clamps whatever it receives to its own hard cap.
 */
export function resolveV9AssetConcurrency(
  run: Pick<Run, 'workerConcurrency'>,
  explicitOverride?: number,
  env?: NodeJS.ProcessEnv,
): number | undefined {
  if (explicitOverride !== undefined)
    return Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(explicitOverride)))
  const fromEnv = parseEnvPhaseBConcurrencyOverride(env)
  if (fromEnv !== undefined) return fromEnv
  return run.workerConcurrency >= 2 && run.workerConcurrency !== defaultWorkerConcurrency
    ? Math.min(maxWorkerConcurrency, Math.floor(run.workerConcurrency))
    : undefined
}

/** Live Option 7 engine turns; a seam that does not start is a hard failure, never a silent fallback. */
export function createLlmTurnSource(
  concurrency?: ScaleRunWorkerConcurrencyInput,
): TurnSource<void> {
  return {
    kind: 'llm',
    worker: {
      title: 'Option 7 v9 Engine',
      objective:
        'Execute the v9 Option 7 dynamic asset triage, proxy grid, and confirmation-kernel verification sweep.',
    },
    prepare(graph, run) {
      assertV9ModelConfigured(graph.storage, run, graph.profiles)
      return concurrency ? scaleRunWorkerConcurrency(graph.storage, run, concurrency) : run
    },
    async drive(session) {
      recordSessionProtocolSurface(session)
      await runPreSwarmAutorizeStage(session)
      const assetConcurrency = resolveV9AssetConcurrency(
        session.run,
        concurrency?.explicitOverride,
        concurrency?.env,
      )
      const seam = buildV9LiveSeam(session)
      const started = maybeRunV9Option7Engine(
        assetConcurrency !== undefined ? { ...seam, assetConcurrency } : seam,
        session.run,
      )
      if (started === null)
        throw new Error(
          'Option 7 v9 engine did not start for a live run (no v9 turn driver/transport/verifier).',
        )
      await started
    },
  }
}

/** `$0`-LLM turns for `--no-llm`: the Recall v10 matrix sweep is the sole null-source driver (zero LLM profiles). */
export function createNullTurnSource(): TurnSource<MatrixNoLlmRunSummary> {
  return {
    kind: 'null',
    worker: {
      title: 'V10 Matrix Sweep (--no-llm)',
      objective:
        'Execute $0-LLM deterministic multi-persona matrix sweep and host confirmation-kernel verification.',
    },
    prepare: (_graph, run) => run,
    drive: driveMatrixSweep,
  }
}

/**
 * Seam parity: BOTH turn sources record the protocol surface (Server Actions, tRPC, GraphQL mounts/ops, tenant-header
 * slots, role premises) resolved by ONE primitive over the SAME session inputs the agentic briefing and the `--no-llm`
 * sweep consume, so a mode that silently drops a capability shows up as a structured count diff between runs.
 */
function recordSessionProtocolSurface(session: RunSession): void {
  const { graph, run, assignment } = session
  const surface = buildProtocolSurface({
    routes: session.routes,
    policyLeads: session.policyLeads,
    sdlOperations: session.sdlOperations,
    serverActions: session.runtimeServerActions,
    observedTenantHeaders: session.personaLedger.listTenantHeaders().map(h => h.headerName),
    hostRolePremises: session.hostRolePremises,
    repoDir: session.repoDir,
  })
  const detail = {
    assignmentId: assignment.id,
    turnSource: session.turnSource,
    serverActions: surface.serverActions.length,
    trpcProcedures: surface.trpcProcedures.length,
    graphqlMounts: [...surface.graphqlMounts],
    graphqlOperations: surface.graphqlOperations.length,
    tenantHeaders: surface.tenantHeaders.map(h => h.headerName),
    rolePremiseLeads: surface.rolePremises.length,
    hostVerifiedRolePremiseLeads: surface.rolePremises.filter(p => p.hostVerified).length,
    sessionHostRolePremises: session.hostRolePremises.length,
  }
  try {
    graph.storage.event(
      run.id,
      'session.protocol_surface',
      'Session protocol surface resolved.',
      detail,
    )
  } catch {
    /* ignore if closed */
  }
}

function autorizeSessionTransport(
  session: RunSession,
  executed?: RecordedRequestExchange[],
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
      executed?.push({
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
 * C24 Pass 1: shared `$0` Autorize pre-swarm stage executed identically by BOTH `--no-llm` and `agentic` sessions.
 * Populates `session.autorizeDossiers` and confirms cross-tenant / premise-backed RBAC anomalies via the untouched kernel.
 */
async function runPreSwarmAutorizeStage(
  session: RunSession,
  executed?: RecordedRequestExchange[],
): Promise<ConfirmAutorizeAnomaliesResult | null> {
  const { graph, run, assignment, secrets, findingSink } = session
  const { storage, signal } = graph
  if (session.approvedOrigins.length === 0 || signal.aborted) return null
  const shouldStop = (): string | null =>
    signal.aborted ? 'aborted' : Date.now() >= session.deadlineMs ? 'timed_out' : null
  const onEvent = (kind: string, message: string, detail: Record<string, unknown>): void => {
    try {
      storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail })
    } catch {
      /* ignore if closed */
    }
  }
  const transport = autorizeSessionTransport(session, executed)
  const fallbackRoutes =
    graph.capturedWireVault.listReplayable().length === 0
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
    vault: graph.capturedWireVault,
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
  if (graph.capturedWireVault.listReplayable().length === 0) return null
  const replay = await executeAutorizeReplay({
    vault: graph.capturedWireVault,
    personaLedger: session.personaLedger,
    principals: session.principals,
    transport,
    signal,
    shouldStop,
  })
  const confirm = await confirmAutorizeAnomalies({
    anomalies: replay.anomalies,
    vault: graph.capturedWireVault,
    principals: session.principals,
    transport,
    hostRolePremises: session.hostRolePremises,
    canaryRunId: graph.canaryRegistry.runId,
    signal,
    shouldStop,
    onEvent,
    onConfirmed: outcome =>
      persistMatrixTenancyFinding({
        storage,
        run,
        assignment,
        outcome,
        secrets,
        sink: findingSink,
      }),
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

/**
 * `--no-llm` sweep transport over the run's breaker + broker. Every executed exchange is appended to `executed` as a
 * secret-free coverage tuple (id / origin / method / path / status / persona — never bodies or headers) so the
 * session close can run the SAME per-origin `coverage.closeSweep` the agentic engine runs.
 */
function sweepTransport(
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

async function driveMatrixSweep(session: RunSession): Promise<MatrixNoLlmRunSummary> {
  const { graph, run, assignment, secrets, findingSink, metrics } = session
  const { storage, signal } = graph
  const onEvent = (kind: string, message: string, detail: Record<string, unknown>): void => {
    try {
      storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail })
    } catch {
      /* ignore if closed */
    }
  }
  const shouldStop = (): string | null =>
    signal.aborted ? 'aborted' : Date.now() >= session.deadlineMs ? 'timed_out' : null
  let sweep: MatrixSweepResult = {
    sweepId: 'v10-matrix-sweep:empty',
    slotsPlanned: 0,
    slotsExecuted: 0,
    anomaliesFound: 0,
    leadsProduced: [],
    anomalies: [],
    confirmedCount: 0,
    elapsedMs: 0,
    aborted: false,
  }
  let confirm: MatrixSweepConfirmResult = {
    confirmed: [],
    findingIds: [],
    remainingLeads: [],
    attempted: 0,
    rejected: 0,
    rejectedReasons: [],
    elapsedMs: 0,
  }
  let completedCleanly = false
  const executed: RecordedRequestExchange[] = []
  try {
    recordSessionProtocolSurface(session)
    if (session.approvedOrigins.length > 0 && !signal.aborted) {
      const autorizeConfirm = await runPreSwarmAutorizeStage(session, executed)
      // ONE authoritative pipeline for BOTH modes (enrich -> seed -> pre-sweep FK confirm -> sweep -> kernel confirm) over the run's registry + breaker.
      const out = await runOption7MatrixSweepPipeline({
        allowedOrigins: [...session.approvedOrigins],
        routes: session.routes,
        principals: session.principals,
        transport: sweepTransport(session, executed),
        wireCatalog: session.wireCatalog,
        personaLedger: session.personaLedger,
        obligations: session.obligations,
        policyLeads: session.policyLeads,
        sdlOperations: session.sdlOperations,
        // Mode parity with the agentic lane: host-verified role premises gate privileged-read confirmation.
        hostRolePremises: session.hostRolePremises,
        ...(session.runtimeServerActions.length > 0
          ? { runtimeServerActions: session.runtimeServerActions }
          : {}),
        repoDir: session.repoDir,
        hostBreaker: graph.originBudgetBreaker,
        canaryRunId: graph.canaryRegistry.runId,
        signal,
        shouldStop,
        onEvent,
        onConfirmed: outcome =>
          persistMatrixTenancyFinding({
            storage,
            run,
            assignment,
            outcome,
            secrets,
            sink: findingSink,
          }),
      })
      sweep = out.result
      confirm = autorizeConfirm
        ? {
            confirmed: [...autorizeConfirm.confirmed, ...out.confirm.confirmed],
            findingIds: [...autorizeConfirm.findingIds, ...out.confirm.findingIds],
            remainingLeads: out.confirm.remainingLeads,
            attempted: autorizeConfirm.attempted + out.confirm.attempted,
            rejected: autorizeConfirm.rejected + out.confirm.rejected,
            rejectedReasons: [...autorizeConfirm.rejectedReasons, ...out.confirm.rejectedReasons],
            elapsedMs: autorizeConfirm.elapsedMs + out.confirm.elapsedMs,
            ...(out.confirm.helperFaults ? { helperFaults: out.confirm.helperFaults } : {}),
          }
        : out.confirm
      const tel = out.telemetry
      try {
        storage.addFact(run, assignment, {
          kind: tel.fact.kind,
          origin: tel.fact.origin,
          // kovo-cap: render:fact-summary-excerpt
          summary: tel.fact.summary.slice(0, 320),
          data: tel.fact.data,
          secrets,
        })
      } catch {
        /* ignore if closed */
      }
      onEvent('v10.matrix_sweep.completed', tel.note, {
        mode: 'no_llm',
        sweepId: sweep.sweepId,
        slotsPlanned: sweep.slotsPlanned,
        slotsExecuted: sweep.slotsExecuted,
        anomaliesFound: sweep.anomaliesFound,
        confirmAttempted: confirm.attempted,
        confirmRejected: confirm.rejected,
        confirmedPersisted: findingSink.confirmedPersisted,
        seededObjectsCount: sweep.seededObjectsCount ?? 0,
        enrichedRoutesCount: sweep.enrichedRoutesCount ?? 0,
        probesSent: metrics.probesSent,
        obligationsCount: session.obligations.length,
        policyLeadsCount: session.policyLeads.length,
        elapsedMs: Date.now() - metrics.startedAt,
      })
    }
    completedCleanly = !sweep.aborted && shouldStop() === null
  } catch (err) {
    // A crashed sweep must never settle as `complete`: fail the worker (and the run unless an abort owns it), then rethrow.
    const message = stripNamedSecrets(err instanceof Error ? err.message : String(err), secrets)
    session.close({
      workerStatus: 'failed',
      turnsUsed: 0,
      runStatus: signal.aborted ? null : 'failed',
      partialReport: true,
      threatModel: null,
      sweep: { exchanges: executed, completed: false, terminationReason: 'failed' },
      // kovo-cap: render:worker-outcome-error-excerpt
      workerOutcome: `V10 matrix sweep (--no-llm) failed: ${message.slice(0, 180)}`,
    })
    throw err
  }
  session.close({
    workerStatus: 'complete',
    turnsUsed: 0,
    runStatus: 'complete',
    partialReport: !completedCleanly,
    threatModel: null,
    sweep: {
      exchanges: executed,
      completed: completedCleanly,
      terminationReason: completedCleanly
        ? 'completed'
        : (shouldStop() ?? sweep.stopReason ?? (sweep.aborted ? 'aborted' : 'incomplete')),
    },
    workerOutcome: `V10 matrix sweep (--no-llm) completed: ${findingSink.confirmedPersisted} confirmed finding(s), ${metrics.probesSent} probe(s).`,
  })
  return {
    sweep,
    confirm,
    probesSent: metrics.probesSent,
    confirmedPersisted: findingSink.confirmedPersisted,
  }
}
