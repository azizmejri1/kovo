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
import {
  assertV9ModelConfigured,
  buildV9LiveSeam,
  maybeRunV9Option7Engine,
  type MatrixSweepConfirmResult,
  type MatrixSweepResult,
} from '../engine/index.ts'
import { buildProtocolSurface } from '../engine/app-knowledge-index.ts'
import { attachAsyncPreSwarm } from '../engine/async-pre-swarm-handoff.ts'
import {
  armedRunCodeAuditorBackend,
  disarmRunCodeAuditorBackend,
  splitCodeAuditorProfiles,
} from '../engine/code-auditor-backend.ts'
import { armedRunSeedSurface } from '../engine/seed-surface.ts'
import type { Run } from '../store.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import {
  resolveSurfaceScaledConcurrency,
  type SurfaceScaledConcurrency,
  type SurfaceScaledConcurrencyInput,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import { parseEnvPhaseBConcurrencyOverride } from './assignments/exec-dispatch.ts'
import {
  runSessionPreSwarmStage,
  sessionEventSink,
  startAsyncPreSwarmStream,
} from './run-session-pre-swarm.ts'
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

/** Surface counts the asset pool scales with (`resolveSurfaceScaledConcurrency`). */
export type V9AssetSurface = Omit<
  SurfaceScaledConcurrencyInput,
  'explicitOverride' | 'engineCeiling'
>

export interface V9AssetConcurrency {
  readonly concurrency: number
  readonly source: 'explicit' | 'env' | 'run' | 'surface'
  /** Surface-density scaling (always computed for telemetry, even when an override wins). */
  readonly surface: SurfaceScaledConcurrency
}

/**
 * Crown-Jewel Asset Owner pool width: explicit `workerConcurrencyOverride` > `KOVO_PHASE_B_CONCURRENCY` /
 * `KOVO_WORKER_CONCURRENCY` > C26 W0 surface-density scaling (`base + floor(effectiveOps / 40)`, single-origin cap 24,
 * multi-origin cap 32). `run.workerConcurrency` is never a ceiling: internal workload scaling
 * (`scaleRunWorkerConcurrency`, always >= the default) only floors the surface width, and only an operator NARROWING
 * below the default (`2 <= workerConcurrency < default`, which internal scaling never produces) wins outright. Every
 * source is clamped to `maxWorkerConcurrency`; a clamp of the surface value is reported as `surface.clampedBy`.
 */
export function resolveV9AssetConcurrency(
  run: Pick<Run, 'workerConcurrency'>,
  surface: V9AssetSurface,
  explicitOverride?: number,
  env?: NodeJS.ProcessEnv,
): V9AssetConcurrency {
  const scaled = resolveSurfaceScaledConcurrency({
    ...surface,
    explicitOverride: explicitOverride !== undefined,
    engineCeiling: maxWorkerConcurrency,
  })
  if (explicitOverride !== undefined) {
    const concurrency = Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(explicitOverride)))
    return { concurrency, source: 'explicit', surface: scaled }
  }
  const fromEnv = parseEnvPhaseBConcurrencyOverride(env)
  if (fromEnv !== undefined) return { concurrency: fromEnv, source: 'env', surface: scaled }
  const fromRun = Number.isFinite(run.workerConcurrency) ? Math.floor(run.workerConcurrency) : 0
  if (fromRun >= 2 && fromRun < defaultWorkerConcurrency)
    return { concurrency: fromRun, source: 'run', surface: scaled }
  const floor = Math.min(maxWorkerConcurrency, fromRun)
  if (floor > scaled.slots) return { concurrency: floor, source: 'run', surface: scaled }
  return { concurrency: scaled.slots, source: 'surface', surface: scaled }
}

/**
 * T=0 asset surface: the live catalogs may still be filling when the swarm launches, so the effective op count is
 * `max(live routes + SDL operations + Server Actions, static route IR ops)` (the route IR already spans HTTP, tRPC,
 * GraphQL and `'use server'` records, so the static excess is credited to `endpoints` instead of double counting).
 */
export function sessionAssetSurface(
  session: Pick<
    RunSession,
    'routes' | 'sdlOperations' | 'runtimeServerActions' | 'approvedOrigins'
  > & {
    readonly staticSurface?: { readonly routeIr: readonly unknown[] } | null
  },
): V9AssetSurface {
  const sdlOperations = session.sdlOperations.length
  const serverActions = session.runtimeServerActions.length
  const live = session.routes.length + sdlOperations + serverActions
  const staticExcess = Math.max(0, (session.staticSurface?.routeIr.length ?? 0) - live)
  return {
    endpoints: session.routes.length + staticExcess,
    sdlOperations,
    serverActions,
    origins: session.approvedOrigins.length,
  }
}

/**
 * The session the live seam builds from: identity unless the run armed a Dual-Role `profile` auditor backend, whose
 * profile becomes the run's only reasoning profile (`splitCodeAuditorProfiles`; hunters stay on the tactical pool).
 * Prototype delegation keeps every live session getter / method (`closed`, `close`) bound to the real session.
 */
function codeAuditorSeamSession(session: RunSession): RunSession {
  const config = armedRunCodeAuditorBackend(session.run.id)
  if (config.kind !== 'profile') return session
  const profiles = splitCodeAuditorProfiles(session.graph.profiles, config)
  const graph = Object.create(session.graph, {
    profiles: { value: profiles },
  }) as RunSession['graph']
  return Object.create(session, { graph: { value: graph } }) as RunSession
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
      // A Dual-Role `profile` auditor backend must resolve to an enabled profile before the run starts (fail fast).
      splitCodeAuditorProfiles(graph.profiles, armedRunCodeAuditorBackend(run.id))
      return concurrency ? scaleRunWorkerConcurrency(graph.storage, run, concurrency) : run
    },
    async drive(session) {
      try {
        await driveLiveEngine(session, concurrency)
      } finally {
        // Run-scoped disposal of the run's armed auditor backend once its engine settled.
        disarmRunCodeAuditorBackend(session.run.id)
      }
    },
  }
}

async function driveLiveEngine(
  session: RunSession,
  concurrency: ScaleRunWorkerConcurrencyInput | undefined,
): Promise<void> {
  recordSessionProtocolSurface(session)
  // C27 W1: the shared `$0` Autorize + matrix-sweep stage streams CONCURRENTLY with the T=0 swarm launch (units ride
  // the run's swarm unit stream; confirmed outcomes + the settled handoff ride the channel the engine settles before
  // the session closes). A `--seed-surface-only` ablation scopes the run to its seeded lead, so it skips the floor.
  // Its exchanges close coverage with the swarm's.
  const executed: RecordedRequestExchange[] = []
  const asset = resolveV9AssetConcurrency(
    session.run,
    sessionAssetSurface(session),
    concurrency?.explicitOverride,
    concurrency?.env,
  )
  sessionEventSink(session)(
    'swarm.scaled_concurrency_slots',
    `Swarm asset pool width ${asset.concurrency} (${asset.source}).`,
    {
      slots: asset.concurrency,
      source: asset.source,
      surfaceSlots: asset.surface.slots,
      surfaceScaled: asset.surface.scaled,
      effectiveOps: asset.surface.effectiveOps,
      cap: asset.surface.cap,
      clampedBy: asset.surface.clampedBy,
    },
  )
  const seam = buildV9LiveSeam(codeAuditorSeamSession(session), {
    executed,
    assetConcurrency: asset.concurrency,
  })
  const factLog = seam.swarmRuntime?.factLog
  const withFloor = armedRunSeedSurface(session.run.id)?.only !== true
  if (withFloor && !factLog)
    throw new Error(
      'Live seam has no run fact log; the concurrent pre-swarm stage cannot hand off.',
    )
  const preSwarm = withFloor && factLog ? startAsyncPreSwarmStream(session, executed) : null
  if (preSwarm && factLog) attachAsyncPreSwarm(factLog, preSwarm)
  const started = maybeRunV9Option7Engine(
    { ...seam, assetConcurrency: asset.concurrency },
    session.run,
  )
  if (started === null) {
    // Never orphan the concurrent stage's requests past the failing drive: let it settle first.
    await preSwarm?.settled()
    throw new Error(
      'Option 7 v9 engine did not start for a live run (no v9 turn driver/transport/verifier).',
    )
  }
  await started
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

async function driveMatrixSweep(session: RunSession): Promise<MatrixNoLlmRunSummary> {
  const { graph, run, assignment, secrets, findingSink, metrics } = session
  const { storage, signal } = graph
  const onEvent = sessionEventSink(session)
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
    // ONE authoritative pre-swarm stage for BOTH modes (Autorize replay/confirm, then enrich -> seed -> pre-sweep FK
    // confirm -> sweep -> kernel confirm) over the run's registry + breaker.
    const out = await runSessionPreSwarmStage(session, executed, { reserveForInvestigator: false })
    if (out.sweep && out.confirm && out.telemetry) {
      sweep = out.sweep
      confirm = out.confirm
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
