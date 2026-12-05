/**
 * Council 15 C15-2A shared `RunSession`: ONE bootstrap + ONE close for BOTH `agentic` and `--no-llm` runs.
 *
 * `openRunSession(graph, run, source)` runs the exact same session bootstrap for every mode over the composition-root
 * `RunGraph` (`app/compose/compose-run.ts:composeRun`): worker assignment + live claim, persona sessions/clones +
 * principal custody, grid principals + arm scope, grant, prior-quarantine breaker seeding, persona ledger + wire
 * catalog world state, coverage ledger, the run's ONE `FindingSink`, Phase-0 runtime catalogs/routes, SDL operations
 * and the static policy model. The mode is ONLY the `TurnSource`: `createLlmTurnSource` (live Option 7 engine) or
 * `createNullTurnSource` (`$0`-LLM matrix sweep + host confirmation kernel). `RunSession.close` settles the worker,
 * coverage, seeded steps and run status for both, and `runRunSession` always drains `graph.scope`.
 */
import type { PersonaSessionClone } from '../boundary/auth/persona-auth.ts'
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../boundary/custody/principal.ts'
import {
  personaSecrets,
  resolveRunPersonas,
  type ResolvedPersona,
} from '../boundary/custody/vault.ts'
import type { NamedSecret } from '../redact.ts'
import type { RunScopeDrainReport } from '../core/ports/run-graph.ts'
import { attempt, degradeTo, reportDegradedStages } from '../core/result/stage-result.ts'
import {
  collectDataAccessObligations,
  type DataAccessObligation,
  type GraphqlSdlOperation,
} from '../discovery/audit/data-access-obligations.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import {
  extractPolicyModel,
  type MissingRoleGuardLead,
} from '../discovery/audit/policy-model-extractor.ts'
import {
  compileSinkHypotheses,
  type CompiledSinkHypothesis,
} from '../discovery/audit/sink-hypothesis-compiler.ts'
import { extractRouteGuardIR } from '../discovery/route-ir/index.ts'
import { cloneWorkerPersona } from '../session-isolation.ts'
import type { Run } from '../store.ts'
import {
  buildHostRolePremisesFromPolicy,
  type IntraTenantRolePremise,
} from '../verify/inline/live-tenancy-verifier.ts'
import {
  bootstrapV9Routes,
  buildV9Grant,
  computeV9DeadlineMs,
  loadPhase0RuntimeCatalogsFromStorage,
  mergeGraphqlSdlOperations,
  mergePhase0CatalogRoutes,
  projectV9Principals,
  resolveV9RepoDir,
  type LiveRunGraph,
  type LiveRunSession,
  type LiveRunSessionClose,
  type V9LiveMetrics,
  type V9PriorQuarantine,
} from '../engine/live-adapters.ts'
import {
  createV9CoverageLedger,
  markV9InvestigationPhase,
  seedV9BreakerFromPriorQuarantine,
  v9EdgeProtectedOrigins,
} from '../engine/live-seam-helpers.ts'
import { hydratePersonaLedgerFromStorage } from '../engine/persona-object-ledger.ts'
import { loadRuntimeServerActionsFromStorage } from '../engine/probing-helpers.ts'
import { closeRunSession } from './run-session-close.ts'
import { createRunSessionLeadEscrow, observeLeadConfirmed } from './run-session-leads.ts'
import { adoptV9RunWorldState } from '../engine/run-world-state.ts'
import { diffOrmQueryScoping } from '../engine/sibling-guard-diff.ts'

const SESSION_ORM_ADAPTERS = [
  tsPrismaTypeormAdapter,
  pythonDjangoSqlaAdapter,
  ...POLYGLOT_ORM_ADAPTERS,
]

type TurnSourceKind = 'llm' | 'null'

/** The ONLY mode parameter of a run session: who produces turns (the live LLM engine, or nobody). */
export interface TurnSource<R> {
  readonly kind: TurnSourceKind
  readonly worker: { readonly title: string; readonly objective: string }
  /** The null source has no white-box planner, so the session collects ORM data-access obligations eagerly. */
  readonly eagerObligations: boolean
  /** Fail fast BEFORE any session state exists (model configured, worker pool scaled); returns the run to open. */
  prepare(graph: LiveRunGraph, run: Run): Run
  drive(session: RunSession): Promise<R>
}

/** Structural, secret-free session fingerprint (`tests/mode-parity-run-session.test.ts` asserts mode equality). */
interface RunSessionDigest {
  readonly principals: readonly string[]
  readonly armOnlyPrincipalIds: readonly string[]
  readonly personas: readonly string[]
  readonly custodyPersonas: readonly string[]
  readonly approvedOrigins: readonly string[]
  readonly routes: readonly string[]
  readonly sdlOperations: number
  readonly policyLeads: number
  readonly sinkHypotheses: number
  readonly secrets: number
  readonly findingSinkBound: boolean
  readonly exchangeRecorder: boolean
}

export interface RunSession extends LiveRunSession {
  readonly turnSource: TurnSourceKind
  readonly closed: boolean
  digest(): RunSessionDigest
  /** Close a session no turn source settled (resources only, run row untouched) and drain `graph.scope`. */
  dispose(): Promise<RunScopeDrainReport>
  /** C21 white-box route-bound sink hypotheses (kernel leads, never findings); empty on black-box runs. */
  readonly sinkHypotheses: readonly CompiledSinkHypothesis[]
}

interface SessionPersonas {
  readonly personas: Map<string, ResolvedPersona>
  readonly secrets: NamedSecret[]
  readonly disposeClones: () => void
}

/** Resolve approved personas, register principal custody, and clone per-worker run-scoped sessions (shared by both modes). */
function bootstrapSessionPersonas(
  graph: LiveRunGraph,
  run: Run,
  assignmentId: string,
): SessionPersonas {
  const resolved = resolveRunPersonas(graph.storage, run.projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: graph.storage.directory })
  custody.registerPersonas(resolved)
  const clones: PersonaSessionClone[] = []
  const personas = new Map<string, ResolvedPersona>()
  for (const [handle, persona] of resolved.entries()) {
    let usedUnscoped = false
    const cloned = cloneWorkerPersona(
      persona,
      assignmentId,
      (h, wid) => {
        const scoped = graph.personaAuth.cloneSession(h, wid, run.id)
        if (scoped) return scoped
        const fallback = graph.personaAuth.cloneSession(h, wid)
        if (fallback && !fallback.runId) {
          usedUnscoped = true
          return fallback
        }
        fallback?.dispose()
        return null
      },
      h =>
        graph.personaAuth.sessions.session(h, run.id) ??
        (usedUnscoped ? graph.personaAuth.sessions.session(h) : null),
      run.id,
    )
    if (cloned) clones.push(cloned.clone)
    personas.set(handle, cloned ? cloned.persona : persona)
  }
  return {
    personas,
    secrets: mergeRunSecretsWithCustody([], personaSecrets(personas), custody),
    disposeClones: () => {
      for (const c of clones) c.dispose()
    },
  }
}

interface StaticAdvisory {
  readonly obligations: readonly DataAccessObligation[]
  readonly diskSdlOperations: readonly GraphqlSdlOperation[]
  readonly policyLeads: readonly MissingRoleGuardLead[]
  readonly hostRolePremises: readonly IntraTenantRolePremise[]
  readonly sinkHypotheses: readonly CompiledSinkHypothesis[]
}

/** Static white-box advisory (policy model + SDL, and ORM obligations for the null source); degraded stages are one event. */
function collectStaticAdvisory(
  graph: LiveRunGraph,
  run: Run,
  assignmentId: string,
  repoDir: string | null,
  eagerObligations: boolean,
  runtimeServerActions: ReturnType<typeof loadRuntimeServerActionsFromStorage>,
): StaticAdvisory {
  if (!repoDir || graph.signal.aborted)
    return {
      obligations: [],
      diskSdlOperations: [],
      policyLeads: [],
      hostRolePremises: [],
      sinkHypotheses: [],
    }
  const actions = runtimeServerActions.length > 0 ? { runtimeServerActions } : {}
  const policyStage = degradeTo(
    attempt('session.policy_model', () => extractPolicyModel({ repoRoot: repoDir, ...actions })),
    null,
  )
  const dataStage = degradeTo(
    attempt('session.data_access_obligations', () =>
      collectDataAccessObligations(repoDir, {
        adapters: eagerObligations ? SESSION_ORM_ADAPTERS : [],
        ...(eagerObligations ? { scopingDiff: diffOrmQueryScoping } : {}),
        signal: graph.signal,
      }),
    ),
    null,
  )
  // C21: unified route IR -> 0-2 hop sink hypotheses, sharing the disk SDL operations + Phase-0 Server Action bindings.
  const sinkStage = degradeTo(
    attempt('session.sink_hypotheses', () =>
      compileSinkHypotheses({
        repoDir,
        routeIr: extractRouteGuardIR({ root: repoDir, signal: graph.signal }).records,
        sdlOperations: dataStage.value?.sdlOperations ?? [],
        ...actions,
      }),
    ),
    null,
  )
  reportDegradedStages([policyStage, dataStage, sinkStage], (message, detail) =>
    graph.storage.event(run.id, 'session.advisory_stage.degraded', message, {
      assignmentId,
      ...detail,
    }),
  )
  const sinkReport = sinkStage.value
  if (sinkReport) {
    // Structured, secret-free bind telemetry: counts by hypothesis kind only (no routes, files, or sink text).
    const byKind: Record<string, number> = {}
    for (const h of sinkReport.hypotheses) byKind[h.kind] = (byKind[h.kind] ?? 0) + 1
    graph.storage.event(
      run.id,
      'session.sink_compiler.hypotheses_bound',
      `${sinkReport.hypotheses.length} sink hypotheses bound`,
      {
        assignmentId,
        count: sinkReport.hypotheses.length,
        byKind,
        truncated: sinkReport.truncated,
      },
    )
  }
  return {
    obligations: eagerObligations ? (dataStage.value?.obligations ?? []) : [],
    diskSdlOperations: dataStage.value?.sdlOperations ?? [],
    policyLeads: policyStage.value?.missingGuardLeads ?? [],
    hostRolePremises: policyStage.value
      ? buildHostRolePremisesFromPolicy(policyStage.value.rolePremises)
      : [],
    sinkHypotheses: sinkStage.value?.hypotheses ?? [],
  }
}

/** Open the run's ONE session over its `RunGraph`; identical for every `TurnSource` except the worker label. */
export function openRunSession(
  graph: LiveRunGraph,
  run: Run,
  source: Pick<TurnSource<unknown>, 'kind' | 'worker' | 'eagerObligations'>,
): RunSession {
  const { storage, trace } = graph
  const startedAt = Date.now()
  const maxDurationMs = graph.config.maxDurationMs
  const metrics: V9LiveMetrics = {
    probesSent: 0,
    costUsd: 0,
    tokens: 0,
    confirmedPersisted: 0,
    startedAt,
    terminationReason: 'completed',
  }
  markV9InvestigationPhase(graph, run)
  const approvedCandidateOrigins = [
    ...new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)),
  ]
  const approvedOrigins = [...new Set(approvedCandidateOrigins.map(o => o.toLowerCase()))]
  const primaryAsset = run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0]
  const assignment = storage.makeWorker(
    run,
    'investigation',
    primaryAsset,
    source.worker.title,
    source.worker.objective,
  )
  let releaseLiveClaim: (() => void) | null = null
  try {
    releaseLiveClaim = graph.claimLiveAssignment(assignment)
    if (releaseLiveClaim) storage.updateWorker(assignment.id, { status: 'running' })
  } catch {
    /* ignore if closed */
  }
  const { personas, secrets, disposeClones } = bootstrapSessionPersonas(graph, run, assignment.id)
  const { principals, scopePolicy } = projectV9Principals(personas)
  trace.count('seam.session.personas', principals.length)
  const grant = buildV9Grant(graph, run, assignment.id, personas, secrets)
  let priorQuarantine: readonly V9PriorQuarantine[] = []
  try {
    priorQuarantine = graph.priorQuarantine(run)
  } catch {
    /* advisory */
  }
  try {
    seedV9BreakerFromPriorQuarantine(
      graph.originBudgetBreaker,
      priorQuarantine,
      approvedOrigins,
      (msg, detail) =>
        storage.event(run.id, 'host.quarantined', msg, { assignmentId: assignment.id, ...detail }),
    )
  } catch {
    /* advisory */
  }
  const personaLedger = graph.personaLedger
  personaLedger.registerPrincipals(principals)
  const wireCatalog = adoptV9RunWorldState({
    runId: run.id,
    storage,
    approvedOrigins,
    secrets,
    personaLedger,
  })
  hydratePersonaLedgerFromStorage(personaLedger, storage, run.id, secrets)
  const coverage = createV9CoverageLedger(graph, run, assignment.id)
  const findingSink = graph.findingSink.bind({
    assignment,
    secrets,
    coverage,
    metrics,
    onConfirmedOperation: (origin, method, path) =>
      observeLeadConfirmed(reviewLeadEscrow, trace, origin, method, path),
  })
  const repoDir = resolveV9RepoDir(storage, run.projectId)
  const runtimeServerActions = loadRuntimeServerActionsFromStorage(storage, run.id)
  const statics = collectStaticAdvisory(
    graph,
    run,
    assignment.id,
    repoDir,
    source.eagerObligations,
    runtimeServerActions,
  )
  // Seam parity: Phase-0 runtime GraphQL/OpenAPI/API-dependency catalogs feed routes + SDL operations in every mode.
  const runtimeCatalogs = loadPhase0RuntimeCatalogsFromStorage(storage, run.id)
  const routes = mergePhase0CatalogRoutes(
    bootstrapV9Routes(storage, run),
    runtimeCatalogs,
    approvedOrigins,
  )
  // C19 W1 (C19-E1): ONE silent review-lead escrow per session, identical for both turn sources (the sink's confirm
  // hook above only fires once the session is open).
  const reviewLeadEscrow = createRunSessionLeadEscrow(graph, run, routes.length)
  let closed = false
  const close = (input: LiveRunSessionClose): void => {
    if (closed) return
    closed = true
    closeRunSession(session, input, disposeClones, releaseLiveClaim)
  }
  const session: RunSession = {
    graph,
    run,
    assignment,
    metrics,
    maxDurationMs,
    deadlineMs: computeV9DeadlineMs(startedAt, maxDurationMs),
    personas,
    principals,
    scopePolicy,
    secrets,
    grant,
    personaLedger,
    wireCatalog,
    coverage,
    findingSink,
    approvedOrigins,
    approvedCandidateOrigins,
    primaryOrigin: approvedOrigins[0] ?? primaryAsset?.origin ?? 'http://127.0.0.1',
    edgeProtectedOrigins: v9EdgeProtectedOrigins(priorQuarantine, approvedOrigins),
    routes,
    repoDir,
    runtimeServerActions,
    obligations: statics.obligations,
    policyLeads: statics.policyLeads,
    hostRolePremises: statics.hostRolePremises,
    sinkHypotheses: statics.sinkHypotheses,
    reviewLeadEscrow,
    sdlOperations: mergeGraphqlSdlOperations(
      statics.diskSdlOperations,
      runtimeCatalogs.sdlOperations,
    ),
    turnSource: source.kind,
    get closed() {
      return closed
    },
    close,
    digest: () => digestSession(session),
    dispose: () => {
      close({
        workerStatus: 'failed',
        workerOutcome: 'Run session ended before its turn source settled it.',
        turnsUsed: 0,
        runStatus: null,
        partialReport: true,
        threatModel: null,
        sweep: null,
      })
      return graph.scope.drainAndDispose()
    },
  }
  return session
}

function digestSession(session: RunSession): RunSessionDigest {
  const custody = getOrCreatePrincipalCustodyStore(session.run.id, {
    persistDir: session.graph.storage.directory,
  })
  return {
    principals: session.principals
      .map(p => `${p.id}:${p.privilegeTier}:${p.tenantId}:${p.role}:${p.authState}`)
      .sort(),
    armOnlyPrincipalIds: [...(session.scopePolicy.armOnlyPrincipalIds ?? [])].sort(),
    personas: [...session.personas.keys()].sort(),
    custodyPersonas: [...session.personas.keys()]
      .filter(h => custody.getPrincipal(h) !== null)
      .sort(),
    approvedOrigins: [...session.approvedOrigins],
    routes: session.routes.map(r => r.routeKey).sort(),
    sdlOperations: session.sdlOperations.length,
    policyLeads: session.policyLeads.length,
    sinkHypotheses: session.sinkHypotheses.length,
    secrets: session.secrets.length,
    findingSinkBound: session.graph.findingSink.bound === session.findingSink,
    exchangeRecorder: typeof session.graph.exchangeRecorder.record === 'function',
  }
}

/** Open the session, drive it with `source`, and ALWAYS close + drain the graph's scope (both modes). */
export async function runRunSession<R>(
  graph: LiveRunGraph,
  run: Run,
  source: TurnSource<R>,
): Promise<R> {
  let session: RunSession | null = null
  try {
    session = openRunSession(graph, source.prepare(graph, run), source)
    return await source.drive(session)
  } finally {
    if (session) await session.dispose()
    else await graph.scope.drainAndDispose()
  }
}
