/**
 * Council 15 C15-2A shared `RunSession`: ONE bootstrap + ONE close for BOTH `agentic` and `--no-llm` runs.
 *
 * `openRunSession(graph, run, source)` runs the exact same session bootstrap for every mode over the composition-root
 * `RunGraph` (`app/compose/compose-run.ts:composeRun`): worker assignment + live claim, persona sessions/clones +
 * principal custody, grid principals + arm scope, grant, prior-quarantine breaker seeding, persona ledger + wire
 * catalog world state, coverage ledger, the run's ONE `FindingSink`, Phase-0 runtime catalogs/routes, SDL operations
 * and the ONE `SessionStaticSurface` (`session-static-surface.ts`: workspace scope, route IR, Server Actions, policy
 * model, obligations, sink hypotheses). The mode is ONLY the `TurnSource`: `createLlmTurnSource` (live Option 7
 * engine) or `createNullTurnSource` (`$0`-LLM matrix sweep + host confirmation kernel). `RunSession.close` settles
 * the worker, coverage, seeded steps and run status for both, and `runRunSession` always drains `graph.scope`.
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
import { cloneWorkerPersona } from '../session-isolation.ts'
import type { Run } from '../store.ts'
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
import { normalizeHttpMethod } from '../engine/live-bootstrap.ts'
import type { WorldSetupTransport } from '../engine/engine-types.ts'
import type { RunEntityFactory, StaticCreateRecipe } from '../engine/entity-factory.ts'
import { stripNamedSecrets } from '../engine/exchange-custody-helpers.ts'
import { sendThroughHostBreaker } from '../engine/host-timeout-breaker.ts'
import {
  createV9CoverageLedger,
  markV9InvestigationPhase,
  seedV9BreakerFromPriorQuarantine,
  v9EdgeProtectedOrigins,
} from '../engine/live-seam-helpers.ts'
import {
  hydratePersonaLedgerFromStorage,
  type PersonaObjectLedger,
} from '../engine/persona-object-ledger.ts'
import type { AutorizeAnomalyDossier } from '../engine/autorize-confirm.ts'
import { loadRuntimeServerActionsFromStorage } from '../engine/probing-helpers.ts'
import { closeRunSession } from './run-session-close.ts'
import { createRunSessionLeadEscrow, observeLeadConfirmed } from './run-session-leads.ts'
import { adoptV9RunWorldState } from '../engine/run-world-state.ts'
import { buildSessionStaticSurface, type SessionStaticSurface } from './session-static-surface.ts'

type TurnSourceKind = 'llm' | 'null'

/** The ONLY mode parameter of a run session: who produces turns (the live LLM engine, or nobody). */
export interface TurnSource<R> {
  readonly kind: TurnSourceKind
  readonly worker: { readonly title: string; readonly objective: string }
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
  readonly obligations: number
  readonly routeIrRecords: number
  readonly sourceOnlyServerActions: number
  readonly workspaceScoped: boolean
  readonly secrets: number
  readonly findingSinkBound: boolean
  readonly exchangeRecorder: boolean
  readonly entityFactoryBound: boolean
}

export interface RunSession extends LiveRunSession {
  readonly turnSource: TurnSourceKind
  readonly closed: boolean
  digest(): RunSessionDigest
  /** Close a session no turn source settled (resources only, run row untouched) and drain `graph.scope`. */
  dispose(): Promise<RunScopeDrainReport>
  /** C21 W1-A: the run's ONE static white-box surface (identical for every turn source; empty on black-box runs). */
  readonly staticSurface: SessionStaticSurface
  /** C21 white-box route-bound sink hypotheses (`staticSurface.sinkHypotheses`: kernel leads, never findings). */
  readonly sinkHypotheses: SessionStaticSurface['sinkHypotheses']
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

/** Open the run's ONE session over its `RunGraph`; identical for every `TurnSource` except the worker label. */
export function openRunSession(
  graph: LiveRunGraph,
  run: Run,
  source: Pick<TurnSource<unknown>, 'kind' | 'worker'>,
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
  for (const frame of graph.capturedWireVault.listReplayable()) {
    personaLedger.ingestCapturedFrame(frame, secrets)
  }
  const emitTenantHeaders = createTenantHeaderEmitter(graph, run.id, assignment.id, personaLedger)
  emitTenantHeaders()
  const autorizeDossiers: AutorizeAnomalyDossier[] = []
  const coverage = createV9CoverageLedger(graph, run, assignment.id)
  const findingSink = graph.findingSink.bind({
    assignment,
    secrets,
    coverage,
    metrics,
    onConfirmedOperation: (origin, method, path, opId) =>
      observeLeadConfirmed(reviewLeadEscrow, trace, origin, method, path, opId),
  })
  const repoDir = resolveV9RepoDir(storage, run.projectId)
  const runtimeServerActions = loadRuntimeServerActionsFromStorage(storage, run.id)
  // Seam parity: Phase-0 runtime GraphQL/OpenAPI/API-dependency catalogs feed routes + SDL operations in every mode.
  const runtimeCatalogs = loadPhase0RuntimeCatalogsFromStorage(storage, run.id)
  const routes = mergePhase0CatalogRoutes(
    bootstrapV9Routes(storage, run),
    runtimeCatalogs,
    approvedOrigins,
  )
  // C21 W1-A: the ONE static white-box pass (workspace scope, route IR, Server Actions, policy, obligations, sinks).
  const statics = buildSessionStaticSurface({
    graph,
    run,
    assignmentId: assignment.id,
    repoDir,
    approvedOrigins,
    livePaths: routes.map(r => r.pathTemplate),
    runtimeServerActions,
  })
  const primaryOrigin = approvedOrigins[0] ?? primaryAsset?.origin ?? 'http://127.0.0.1'
  const entityFactory: RunEntityFactory = graph.canaryRegistry.createFactory({
    ledger: personaLedger,
    catalog: wireCatalog,
    transport: createSessionSetupTransport(graph, run.id, assignment.id, grant, secrets, metrics),
    allowedOrigins: approvedOrigins,
  })
  const mutationTemplatesView = {
    listTemplates: () => graph.capturedWireVault.listTemplates().filter(f => f.isMutation),
  }
  entityFactory.learnFromVault(
    mutationTemplatesView,
    staticCreateRecipesFromSurface(statics, primaryOrigin),
  )
  const unsubscribeVault = graph.capturedWireVault.onRecord(frame => {
    const ingested = personaLedger.ingestCapturedFrame(frame, secrets)
    if (ingested.headersAdded > 0) emitTenantHeaders()
    if (frame.isMutation && frame.status >= 200 && frame.status < 400) {
      entityFactory.learnFromVault(mutationTemplatesView)
    }
  })
  // C19 W1 (C19-E1): ONE silent review-lead escrow per session, identical for both turn sources (the sink's confirm
  // hook above only fires once the session is open).
  const reviewLeadEscrow = createRunSessionLeadEscrow(graph, run, routes.length)
  let closed = false
  const close = (input: LiveRunSessionClose): void => {
    if (closed) return
    closed = true
    unsubscribeVault()
    statics.release()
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
    entityFactory,
    coverage,
    findingSink,
    approvedOrigins,
    approvedCandidateOrigins,
    primaryOrigin,
    edgeProtectedOrigins: v9EdgeProtectedOrigins(priorQuarantine, approvedOrigins),
    routes,
    repoDir,
    runtimeServerActions,
    obligations: statics.obligations,
    policyLeads: statics.policyLeads,
    hostRolePremises: statics.hostRolePremises,
    staticSurface: statics,
    sinkHypotheses: statics.sinkHypotheses,
    reviewLeadEscrow,
    autorizeDossiers,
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
    obligations: session.obligations.length,
    routeIrRecords: session.staticSurface.routeIr.length,
    sourceOnlyServerActions: session.staticSurface.serverActions.sourceOnly.length,
    workspaceScoped: (session.staticSurface.workspaceScope?.allowedRelRoots ?? null) !== null,
    secrets: session.secrets.length,
    findingSinkBound: session.graph.findingSink.bound === session.findingSink,
    exchangeRecorder: typeof session.graph.exchangeRecorder.record === 'function',
    entityFactoryBound: typeof session.entityFactory.mintAndBind === 'function',
  }
}

const STATIC_PARAM_RE = /(?::[A-Za-z_]|\[|\{)/

/** Broker-backed setup transport for `RunSession.entityFactory` (routes through host breaker + exchange recorder). */
function createSessionSetupTransport(
  graph: LiveRunGraph,
  runId: string,
  assignmentId: string,
  grant: LiveRunSession['grant'],
  secrets: readonly NamedSecret[],
  metrics: V9LiveMetrics,
): WorldSetupTransport {
  const breaker = graph.originBudgetBreaker
  const hooks = {
    aborted: () => graph.signal.aborted,
    emitQuarantined: (msg: string, detail: Record<string, string | number>) => {
      try {
        graph.storage.event(runId, 'host.quarantined', msg, { assignmentId, ...detail })
      } catch {
        /* ignore if closed */
      }
    },
  }
  return async req => {
    const method = normalizeHttpMethod(req.method)
    const res = await sendThroughHostBreaker(breaker, req.origin, hooks, () =>
      graph.broker.executeHttp(
        {
          origin: req.origin,
          method,
          pathAndQuery: req.path,
          headers: { ...req.headers },
          ...(req.body !== undefined ? { body: req.body } : {}),
          persona: req.principalId,
          sessionGroupRole: req.arm === 'control' ? 'control' : 'setup',
          csrfBind: method !== 'GET' && method !== 'HEAD',
          followRedirects: req.followRedirects ?? false,
          assignmentId,
          timeoutMs: breaker.requestTimeoutMs,
          secrets,
        },
        grant,
        graph.signal,
      ),
    )
    metrics.probesSent += 1
    const saved = graph.exchangeRecorder.record({
      assignmentId,
      exchange: res,
      secrets,
      requestedPersona: req.principalId,
    })
    return {
      status: res.status,
      exchangeId: saved.id,
      headers: res.respHeaders ?? {},
      bodyText: stripNamedSecrets(res.body ?? '', secrets),
    }
  }
}

/** Structural static create recipes from `SessionStaticSurface` (HTTP POST + paired Next.js Server Actions). */
function staticCreateRecipesFromSurface(
  surface: SessionStaticSurface,
  primaryOrigin: string,
): StaticCreateRecipe[] {
  const origin = primaryOrigin.trim().toLowerCase()
  if (!origin.startsWith('http://') && !origin.startsWith('https://')) return []
  const out: StaticCreateRecipe[] = []
  const seen = new Set<string>()
  for (const rec of surface.routeIr) {
    if (rec.protocol !== 'http' || rec.method.toUpperCase() !== 'POST') continue
    const path = rec.pathTemplate.split('?')[0]?.trim() ?? ''
    if (!path.startsWith('/') || STATIC_PARAM_RE.test(path)) continue
    const bodySlots = rec.paramSlots.filter(s => s.location === 'body')
    if (bodySlots.length === 0) continue
    const key = `POST ${path}`
    if (seen.has(key)) continue
    seen.add(key)
    const payload = Object.fromEntries(bodySlots.map(s => [s.name, 'kovo']))
    out.push({
      origin,
      method: 'POST',
      path,
      body: JSON.stringify(payload),
      contentType: 'application/json',
    })
  }
  for (const live of surface.serverActions.live) {
    const actionId = live.action.actionId?.trim()
    if (!actionId || !live.source) continue
    const irRec = surface.routeIr.find(
      r =>
        r.protocol === 'server_action' &&
        r.sourceFile === live.source!.file &&
        r.line === live.source!.line,
    )
    const bodySlots = (irRec?.paramSlots ?? []).filter(s => s.location === 'body')
    if (bodySlots.length === 0) continue
    const page = (live.action.pageRoute ?? live.action.pagePath ?? '/').trim() || '/'
    const key = `POST ${page}#next-action:${actionId}`
    if (seen.has(key)) continue
    seen.add(key)
    const payload = Object.fromEntries(bodySlots.map(s => [s.name, 'kovo']))
    out.push({
      origin: live.action.origin?.trim().toLowerCase() || origin,
      method: 'POST',
      path: page,
      body: JSON.stringify([payload]),
      contentType: 'text/plain;charset=UTF-8',
      protocolHeaders: { 'next-action': actionId },
    })
  }
  return out
}

/** Emit secret-free `autorize.ledger.tenant_headers_hydrated` whenever observed tenant headers grow above 0. */
function createTenantHeaderEmitter(
  graph: LiveRunGraph,
  runId: string,
  assignmentId: string,
  personaLedger: PersonaObjectLedger,
): () => void {
  let emittedCount = 0
  return () => {
    const headers = personaLedger.listTenantHeaders()
    if (headers.length <= emittedCount) return
    emittedCount = headers.length
    try {
      graph.storage.event(
        runId,
        'autorize.ledger.tenant_headers_hydrated',
        `Hydrated ${headers.length} tenant-context header(s) into PersonaObjectLedger.`,
        {
          assignmentId,
          observed: headers.length,
          count: headers.length,
          headerNames: [...new Set(headers.map(h => h.headerName))].sort(),
        },
      )
    } catch {
      /* ignore if closed */
    }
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
