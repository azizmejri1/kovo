/**
 * C17 Swarm Engine public barrel + production cutover hook (`maybeRunV9Option7Engine`).
 *
 * Wires `SwarmCoordinator` + `SwarmBlackboard` + `AppKnowledgeIndex` + `run_sandbox_script` +
 * unified `verify_finding` + parallel Lane 0 `$0`-LLM `matrix_sweep` + `V9DurableTranscriptWriter`
 * into live `Execution` runs with zero pipeline flags and zero legacy dual paths.
 */
import { readEngineRunConfig } from '../core/config/index.ts'
import type { DataAccessObligation } from '../discovery/audit/data-access-obligations.ts'
import { attestSiblingRolePremise } from '../discovery/audit/sibling-role-attestation.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { NamedSecret } from '../redact.ts'
import type { ResourceSampleRow } from '../resource-harvest.ts'
import { ExploreRpcServer, SWARM_REPL_BROKER_EXCHANGES_RECORDED } from '../verify/rpc/explore-rpc.ts'
import { buildAppKnowledgeIndex } from './app-knowledge-index.ts'
import { analyzeRepoAuthXRay, type AuthXRayReport } from './auth-xray.ts'
import { createV9CorroboratedVerifier } from './corroborated-verify.ts'
import type {
  CodeAuditHypothesis,
  CrownJewelAsset,
  SecurityInvariant,
  SecurityInvariantKind,
} from './engine-types.ts'
import { computeV9DeadlineMs, type V9WebSocketTransport } from './live-adapters.ts'
import {
  createV9DurableTranscriptWriter,
  type V9DurableTranscriptWriter,
} from './live-transcript-writer.ts'
import {
  runOption7V9Engine,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type EngineRaceBurstRequest,
  type InvestigatorAction,
  type Option7BrowserLaunch,
  type Option7ConfirmedFinding,
  type Option7EngineDeps,
  type Option7FactRecord,
  type Option7HttpTransport,
  type Option7RaceTransport,
  type Option7RunResult,
  type Option7ToolMixCounts,
  type Option7TurnDriver,
  type Option7TurnRequest,
  type Option7Verifier,
  type Option7VerifyRequest,
  type Option7VerifyVerdict,
  type Option7Wave2Stats,
} from './option7-coordinator.ts'
import type { Option7OracleHandlers } from './oracle-tool-handlers.ts'
import { PersonaObjectLedger } from './persona-object-ledger.ts'
import { loadRuntimeServerActionsFromStorage, type RuntimeServerAction } from './probing-helpers.ts'
import type { RepoBashExecutor } from './repo-bash.ts'
import {
  buildReplScript,
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  RUN_SANDBOX_SCRIPT_PI_TOOL,
  runSandboxScript,
  SWARM_REPL_SCRIPTS_EXECUTED,
  type SandboxReplPool,
} from './sandbox-repl.ts'
import {
  applySeedSurface,
  scopeAuthXRayToSeedSurface,
  seedSurfaceOnlySeam,
  type AppliedSeedSurface,
} from './seed-surface.ts'
import { SwarmBlackboard } from './swarm-blackboard.ts'
import { runSwarm, SwarmCoordinator, type SwarmQuarantineView } from './swarm-coordinator.ts'
import {
  executeVerifyFinding,
  VERIFY_FINDING_PI_TOOL,
  VERIFY_FINDING_PROMPT_RULE,
  type VerifyFindingArgs,
  type VerifyFindingOutcome,
} from './tools/verify-finding.ts'
import {
  describeWhiteBoxStaticMatrix,
  runWhiteBoxPipeline,
  WB_STATIC_MATRIX_EVENT,
  type WhiteBoxPlanStats,
} from './whitebox-pipeline.ts'
import {
  registerRunWireCatalog,
  unregisterRunWireCatalog,
  WireTemplateCatalog,
} from './wire-template-catalog.ts'

export {
  attestSiblingRolePremise,
  buildAppKnowledgeIndex,
  buildReplScript,
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  createV9CorroboratedVerifier,
  createV9DurableTranscriptWriter,
  executeVerifyFinding,
  ExploreRpcServer,
  RUN_SANDBOX_SCRIPT_PI_TOOL,
  runOption7V9Engine,
  runSandboxScript,
  runSwarm,
  SWARM_REPL_BROKER_EXCHANGES_RECORDED,
  SWARM_REPL_SCRIPTS_EXECUTED,
  SwarmBlackboard,
  SwarmCoordinator,
  VERIFY_FINDING_PI_TOOL,
  VERIFY_FINDING_PROMPT_RULE,
}
export type {
  CodeAuditHypothesis,
  CrownJewelAsset,
  EngineHttpRequest,
  EngineHttpResponse,
  EngineRaceBurstRequest,
  InvestigatorAction,
  Option7BrowserLaunch,
  Option7ConfirmedFinding,
  Option7EngineDeps,
  Option7FactRecord,
  Option7HttpTransport,
  Option7RaceTransport,
  Option7RunResult,
  Option7ToolMixCounts,
  Option7TurnDriver,
  Option7TurnRequest,
  Option7Verifier,
  Option7VerifyRequest,
  Option7VerifyVerdict,
  Option7Wave2Stats,
  SecurityInvariant,
  SecurityInvariantKind,
  WhiteBoxPlanStats,
}
export type {
  CorroboratedVerifyRequest,
  HostExchangeCustodyMeta,
  Option7CorroboratedResult,
  Option7CorroboratedVerifier,
  V9CorroboratedVerifierHandle,
} from './corroborated-verify.ts'
export type {
  Option7AssistantOutput,
  Option7TurnEntry,
  Option7TurnRecord,
  V9DurableTranscriptWriter,
  V9DurableTranscriptWriterOptions,
} from './live-transcript-writer.ts'
export { EvidenceBus } from './evidence-bus.ts'
export type { EvidenceBusEvent, EvidenceBusStats } from './evidence-bus.ts'
export { hashContextPrefix } from './context-fork.ts'
export type { ContextMessage, ContextMessageRole, ForkBranch, ForkBranchResult } from './context-fork.ts'
export {
  assertV9ModelConfigured,
  bootstrapV9Routes,
  buildV9LiveSeam,
  computeV9DeadlineMs,
  executeV9BrokerWebSocket,
  resolveV9RepoDir,
  toBrokerRequest,
  V9_MODEL_REQUIRED_CODE,
} from './live-adapters.ts'
export type {
  LiveRunGraph,
  LiveRunSession,
  V9CoverageEntry,
  V9CoverageRecorder,
  V9CsrfMode,
  V9EgressCtx,
  V9EngineHttpRequest,
  V9LiveMetrics,
  V9TerminationReason,
  V9WebSocketCapableBroker,
  V9WebSocketRequest,
  V9WebSocketTransport,
} from './live-adapters.ts'
export { executeGrepSource, executeReadSource } from './source-tools.ts'
export type { GrepSourceArgs, ReadSourceArgs } from './source-tools.ts'
export {
  armedRunSeedSurface,
  armRunSeedSurface,
  disarmRunSeedSurface,
  MAX_SEED_SURFACE_LEADS,
  parseSeedSurfaceLeads,
} from './seed-surface.ts'
export type { SeedSurfaceConfig, SeedSurfaceLead } from './seed-surface.ts'
export { correlateServiceOrigins, renderPersonaWorldState } from './prompt-views.ts'
export type { PersonaWorldStateInput } from './prompt-views.ts'
export {
  extractDeepEntityIds,
  hydratePersonaLedgerFromStorage,
  parsePersonaIdentity,
  PersonaObjectLedger,
  SECONDARY_FK_SLOTS,
} from './persona-object-ledger.ts'
export type {
  DeepExtractedEntityId,
  LiveResponseIngestInput,
  PersonaHint,
  PersonaObjectEntry,
  PersonaObjectMintSource,
  PersonaObjectQuery,
  PersonaRoleKind,
  RedirectOrPathIngestInput,
} from './persona-object-ledger.ts'
export {
  buildRedactedBodySkeleton,
  extractSafeProtocolHeaders,
  getRunWireCatalog,
  registerRunWireCatalog,
  unregisterRunWireCatalog,
  WireTemplateCatalog,
} from './wire-template-catalog.ts'
export type {
  RedactedBodySkeleton,
  WireBodyKind,
  WireExemplar,
  WireExemplarCaptureInput,
  WireProtocolHeaders,
} from './wire-template-catalog.ts'
export { buildMatrixSweepPlan, executeMatrixSweep, formatMatrixSweepSummary } from './matrix-sweep.ts'
export type {
  ExecuteMatrixSweepDeps,
  MatrixSweepAnomaly,
  MatrixSweepHttpRequest,
  MatrixSweepHttpResponse,
  MatrixSweepInput,
  MatrixSweepOracleId,
  MatrixSweepPersona,
  MatrixSweepPlan,
  MatrixSweepRequest,
  MatrixSweepResult,
  MatrixSweepSkip,
  MatrixSweepSlot,
  MatrixSweepSlotKind,
  MatrixSweepTelemetry,
  MatrixSweepTransport,
} from './matrix-sweep.ts'
export {
  confirmMatrixSweepAnomalies,
  enrichMatrixSweepRoutes,
  extractRouteHintsFromObligationFile,
  resolveMatrixSweepActors,
} from './matrix-sweep-confirm.ts'
export type {
  EnrichMatrixSweepRoutesInput,
  MatrixSweepConfirmDeps,
  MatrixSweepConfirmResult,
} from './matrix-sweep-confirm.ts'
export { createV9LiveOracleHandlers, executeOracleToolAction } from './oracle-tool-handlers.ts'
export type {
  BrowserVerifyArgs,
  BrowserVerifyOutcome,
  CheckCanaryArgs,
  CheckCanaryOutcome,
  MintCanaryArgs,
  MintCanaryOutcome,
  Option7OracleHandlers,
  SubmitVerifyScriptArgs,
  SubmitVerifyScriptOutcome,
} from './oracle-tool-handlers.ts'

export interface V9Option7RunRef {
  readonly id: string
}

export interface V9Option7StorageSeam {
  event(runId: string | null, kind: string, message: string, detail?: Record<string, unknown>): unknown
  listEndpoints(runId: string, filter?: { limit?: number }): ReadonlyArray<{ origin: string; method: string; pathTemplate: string }>
  run(runId: string): {
    id: string
    approvedPersonaIds: readonly string[]
    goalRevision?: number
    budgetUsd?: number
    spentUsd?: number
    budgetRequests?: number
    spentRequests?: number
  }
  listFacts?(runId: string, filter?: { includeTainted?: boolean; kind?: string; limit?: number }): ReadonlyArray<{
    id: string
    kind: string
    origin?: string | null
    summary: string
    data?: Record<string, unknown> | null
    tainted?: boolean
  }>
  listChainSteps?(runId: string, goalRevision?: number): ReadonlyArray<{
    id: string
    title: string
    hypothesis: string
    priority?: number
    category?: string | null
    sourceOrigins?: readonly string[] | null
    status?: string
    dependsOnFactIds?: readonly string[] | null
  }>
  listResourceSamples?(runId: string): ReadonlyArray<ResourceSampleRow>
}

export interface V9Option7ExecutionSeam {
  readonly storage: V9Option7StorageSeam
  readonly v9TurnDriver?: Option7TurnDriver | null
  readonly v9Transport?: Option7HttpTransport | null
  readonly v9RaceTransport?: Option7RaceTransport | null
  readonly v9WebSocketTransport?: V9WebSocketTransport | null
  readonly personaLedger?: PersonaObjectLedger | null
  readonly wireCatalog?: WireTemplateCatalog | null
  readonly v9Verifier?: Option7Verifier | null
  readonly credentialProvenance?: Option7EngineDeps['credentialProvenance']
  readonly frontierStore?: Option7EngineDeps['frontierStore']
  readonly v9OracleHandlers?: Option7OracleHandlers | null
  readonly matrixSweepEnabled?: Option7EngineDeps['matrixSweepEnabled']
  readonly onMatrixConfirmed?: Option7EngineDeps['onMatrixConfirmed']
  readonly policyLeads?: Option7EngineDeps['policyLeads']
  readonly hostRolePremises: Option7EngineDeps['hostRolePremises']
  readonly sdlOperations?: Option7EngineDeps['sdlOperations']
  readonly onEvent?: Option7EngineDeps['onEvent']
  readonly v9RepoDir?: string | null
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly dataAccessObligations?: readonly DataAccessObligation[]
  readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly routes?: Option7EngineDeps['routes']
  readonly allowedOrigins?: Option7EngineDeps['allowedOrigins']
  readonly assetConcurrency?: Option7EngineDeps['assetConcurrency']
  readonly maxTurnsPerBranch?: Option7EngineDeps['maxTurnsPerBranch']
  readonly principals?: Option7EngineDeps['principals']
  readonly principalScopePolicy?: Option7EngineDeps['principalScopePolicy']
  readonly edgeProtectedOrigins?: Option7EngineDeps['edgeProtectedOrigins']
  readonly browser?: Option7EngineDeps['browser']
  readonly repoBash?: RepoBashExecutor
  readonly closeRepoBash?: () => Promise<void>
  readonly swarmRuntime?: {
    readonly factLog?: HostFactLog | null
    readonly sandboxReplPool?: SandboxReplPool | null
    readonly closeSandboxRepl?: () => Promise<void>
    readonly verifyFinding?: ((args: VerifyFindingArgs) => Promise<VerifyFindingOutcome>) | null
    readonly scriptRunExchanges?: Map<string, readonly string[]>
    readonly hostBreaker?: SwarmQuarantineView | null
    readonly personas?: Option7EngineDeps['personas']
  }
  readonly deadlineMs?: number
  readonly maxDurationMs?: number
  readonly budgetUsd?: number
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly onFact?: Option7EngineDeps['onFact']
  readonly onTurn?: Option7EngineDeps['onTurn']
  readonly transcript?: { readonly directory: string; readonly sessionId: string; readonly secrets?: readonly NamedSecret[] } | null
  readonly getMetrics?: () => {
    readonly probesSent: number
    readonly costUsd: number
    readonly tokens: number
    readonly confirmedPersisted: number
    readonly elapsedMs: number
    readonly terminationReason: string
  }
  readonly onComplete?: (result: Option7RunResult) => void
  readonly onError?: (err: unknown) => void
}

const positiveNum = (v: unknown): number | undefined =>
  typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : undefined

function resolveV9RunBudget(
  seam: V9Option7ExecutionSeam,
  runId: string,
  fallbackStartedAt: number,
): Pick<Option7EngineDeps, 'deadlineMs' | 'runStartedAtMs' | 'budgetUsd' | 'spentUsd' | 'requestBudget' | 'spentRequests'> {
  const elapsed = seam.getMetrics?.().elapsedMs
  const runStartedAtMs =
    typeof elapsed === 'number' && Number.isFinite(elapsed) && elapsed >= 0 ? Date.now() - elapsed : fallbackStartedAt
  const durationMs = positiveNum(seam.maxDurationMs) ?? readEngineRunConfig().maxDurationMs
  const deadlineMs = positiveNum(seam.deadlineMs) ?? (durationMs !== undefined ? computeV9DeadlineMs(runStartedAtMs, durationMs) : undefined)
  const readRun = (): ReturnType<V9Option7StorageSeam['run']> | null => {
    try { return seam.storage.run(runId) } catch { return null }
  }
  const budgetUsd = positiveNum(seam.budgetUsd) ?? positiveNum(readRun()?.budgetUsd)
  const spentUsd = (): number => Math.max(positiveNum(seam.getMetrics?.().costUsd) ?? 0, positiveNum(readRun()?.spentUsd) ?? 0)
  const requestBudget = positiveNum(readRun()?.budgetRequests)
  return {
    ...(deadlineMs !== undefined ? { deadlineMs, runStartedAtMs } : {}),
    ...(budgetUsd !== undefined ? { budgetUsd, spentUsd } : {}),
    ...(requestBudget !== undefined
      ? { requestBudget: Math.floor(requestBudget), spentRequests: () => readRun()?.spentRequests ?? 0 }
      : {}),
  }
}

export function composeV9ShouldStop(
  seam: Pick<V9Option7ExecutionSeam, 'shouldStop' | 'getMetrics'>,
): (() => string | null) | undefined {
  if (!seam.shouldStop && !seam.getMetrics) return undefined
  return () => {
    const host = seam.shouldStop?.() ?? null
    if (host !== null) return host
    const reason = seam.getMetrics?.().terminationReason
    return typeof reason === 'string' && reason.length > 0 && reason !== 'completed' ? `turn_driver_${reason}` : null
  }
}

function routesFromEndpoints(
  endpoints: ReadonlyArray<{ origin: string; method: string; pathTemplate: string }>,
): Option7EngineDeps['routes'] {
  return endpoints.map(ep => ({
    routeKey: `${ep.origin.toLowerCase()} ${ep.method.toUpperCase()} ${ep.pathTemplate}`,
    origin: ep.origin,
    method: ep.method,
    pathTemplate: ep.pathTemplate,
    authSchemes: [],
    isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(ep.method.toUpperCase()),
    isAuthInfra: false,
    authoritative: true,
  }))
}

function principalsFromApproved(approved: readonly string[]): Option7EngineDeps['principals'] {
  return approved.map(id => ({
    id, tenantId: 'unresolved', role: 'unknown', privilegeTier: 'low' as const, authState: 'active' as const, multiTenant: false,
  }))
}

function resolveAllowedOriginsForPlan(seam: V9Option7ExecutionSeam, routes: Option7EngineDeps['routes']): string[] {
  const raw = seam.allowedOrigins && seam.allowedOrigins.length > 0 ? seam.allowedOrigins : routes.map(r => r.origin)
  const out = new Set<string>()
  for (const item of raw) {
    if (typeof item !== 'string') continue
    const t = item.trim().toLowerCase()
    if (t.startsWith('http://') || t.startsWith('https://')) out.add(t)
  }
  return [...out]
}

function resolveAllowedPersonasForPlan(seam: V9Option7ExecutionSeam, principals: Option7EngineDeps['principals']): string[] {
  const pol = seam.principalScopePolicy
  if (Array.isArray(pol)) return [...pol]
  if (pol && typeof pol === 'object' && 'allowedPrincipalIds' in pol) return [...pol.allowedPrincipalIds]
  return principals.map(p => p.id)
}

function openV9Transcript(seam: V9Option7ExecutionSeam, runId: string): V9DurableTranscriptWriter | null {
  const t = seam.transcript
  if (!t || !t.directory || !t.sessionId) return null
  return createV9DurableTranscriptWriter({
    directory: t.directory,
    sessionId: t.sessionId,
    ...(t.secrets ? { secrets: t.secrets } : {}),
    onError: message => {
      try {
        seam.storage.event(runId, 'v9.option7.transcript_error', `Durable transcript degraded: ${message}`, {
          sessionId: t.sessionId,
        })
      } catch {
        /* ignore */
      }
    },
  })
}

function composeOnTurn(
  transcript: V9DurableTranscriptWriter | null,
  observer: Option7EngineDeps['onTurn'],
): Option7EngineDeps['onTurn'] {
  if (!transcript && !observer) return undefined
  return record => {
    transcript?.recordTurn(record)
    observer?.(record)
  }
}

async function closeResources(seam: V9Option7ExecutionSeam, runId: string): Promise<void> {
  if (seam.swarmRuntime?.closeSandboxRepl) {
    try { await seam.swarmRuntime.closeSandboxRepl() } catch { /* ignore */ }
  }
  if (seam.closeRepoBash) {
    try { await seam.closeRepoBash() } catch (err) {
      try {
        const msg = `repo_bash close failed: ${err instanceof Error ? err.message : String(err)}`.slice(0, 300)
        seam.storage.event(runId, 'v9.repo_bash.error', msg, {})
      } catch {
        /* ignore */
      }
    }
  }
}

export function maybeRunV9Option7Engine(seam: V9Option7ExecutionSeam, runRef: V9Option7RunRef): Promise<boolean> | null {
  const hasFullCallbacks =
    seam.v9TurnDriver !== undefined &&
    seam.v9TurnDriver !== null &&
    seam.v9Transport !== undefined &&
    seam.v9Transport !== null
  if (!hasFullCallbacks) {
    try {
      const endpoints = seam.storage.listEndpoints(runRef.id, { limit: 200 })
      const current = seam.storage.run(runRef.id)
      seam.storage.event(runRef.id, 'v9.option7.deferred', `Kovo Swarm armed (${endpoints.length} routes) without live callbacks.`, {
        seededRoutes: endpoints.length,
        approvedPersonas: (current.approvedPersonaIds ?? []).length,
      })
    } catch { /* ignore */ }
    void closeResources(seam, runRef.id)
    return null
  }
  const startedAt = Date.now()
  const execution = (async () => {
    try { return await runV9EngineBody(seam, runRef, startedAt) } finally { await closeResources(seam, runRef.id) }
  })()
  return execution
    .then(result => {
      const m = seam.getMetrics?.()
      const elapsedMs = m?.elapsedMs ?? Date.now() - startedAt
      const confirmedCount = m?.confirmedPersisted ?? result.confirmedFindings.length
      const costUsd = Math.round((m?.costUsd ?? 0) * 1_000_000) / 1_000_000
      seam.storage.event(
        runRef.id,
        'v9.option7.completed',
        `Kovo Swarm completed: ${confirmedCount} confirmed finding(s) across ${result.swarm.originsVisited.length} origin(s).`,
        {
          assets: result.assets.length,
          probes: m?.probesSent ?? 0,
          confirmedCount,
          confirmedFindings: result.confirmedFindings.length,
          costUsd,
          tokens: m?.tokens ?? 0,
          elapsedMs,
          terminationReason: m?.terminationReason ?? 'completed',
          turnsExecuted: result.turnsExecuted,
          repoDirResolved: Boolean(seam.v9RepoDir),
          authXRayRoutes: result.authXRaySummary?.totalRoutes ?? 0,
          authXRayAsymmetries: result.authXRaySummary?.asymmetryCount ?? 0,
          toolCounts: result.toolCounts,
          swarm: {
            workers: result.swarm.workers.length,
            turnsUsed: result.swarm.turnsUsed,
            durableTranscriptTurns: result.swarm.durableTranscriptTurns,
            transcriptInvariantOk: result.swarm.transcriptInvariantOk,
            siblingSweepsSpawned: result.swarm.siblingSweepsSpawned,
            originsVisited: result.swarm.originsVisited,
            originsQuarantined: result.swarm.originsQuarantined,
            peakConcurrency: result.swarm.peakConcurrency,
          },
          ...(result.matrixSweep ? {
            matrixSweep: {
              slotsPlanned: result.matrixSweep.slotsPlanned,
              slotsExecuted: result.matrixSweep.slotsExecuted,
              anomaliesFound: result.matrixSweep.anomaliesFound,
              confirmedCount: result.matrixSweep.confirmedCount ?? 0,
              elapsedMs: result.matrixSweep.elapsedMs,
              aborted: result.matrixSweep.aborted,
            },
          } : {}),
        },
      )
      seam.onComplete?.(result)
      return true
    })
    .catch((err: unknown) => {
      const m = seam.getMetrics?.()
      const message = (err instanceof Error ? err.message : String(err)).slice(0, 400)
      seam.storage.event(runRef.id, 'v9.option7.failed', `Kovo Swarm failed: ${message}`, {
        errorName: err instanceof Error ? err.name : typeof err,
        error: message,
        elapsedMs: m?.elapsedMs ?? Date.now() - startedAt,
        probes: m?.probesSent ?? 0,
        confirmedCount: m?.confirmedPersisted ?? 0,
      })
      seam.onError?.(err)
      return false
    })
}

async function runV9EngineBody(
  rawSeam: V9Option7ExecutionSeam,
  runRef: V9Option7RunRef,
  startedAt: number,
): Promise<Option7RunResult> {
  const baseRoutes = rawSeam.routes ?? routesFromEndpoints(rawSeam.storage.listEndpoints(runRef.id, { limit: 400 }))
  const seed = applySeedSurface(rawSeam.storage, runRef.id, baseRoutes, resolveAllowedOriginsForPlan(rawSeam, baseRoutes))
  const seam = seed?.only ? seedSurfaceOnlySeam(rawSeam, seed) : rawSeam
  const routes = seed ? seed.routes : baseRoutes
  const principals = seam.principals ?? principalsFromApproved(seam.storage.run(runRef.id).approvedPersonaIds ?? [])
  const repoDir = typeof seam.v9RepoDir === 'string' && seam.v9RepoDir.trim().length > 0 ? seam.v9RepoDir.trim() : null
  const transcript = openV9Transcript(seam, runRef.id)
  try {
    return await runV9EngineWithTranscript(seam, runRef, startedAt, routes, principals, repoDir, transcript, seed)
  } finally {
    await transcript?.close()
  }
}

async function runV9EngineWithTranscript(
  seam: V9Option7ExecutionSeam,
  runRef: V9Option7RunRef,
  startedAt: number,
  routes: Option7EngineDeps['routes'],
  principals: Option7EngineDeps['principals'],
  repoDir: string | null,
  transcript: V9DurableTranscriptWriter | null,
  seed: AppliedSeedSurface | null,
): Promise<Option7RunResult> {
  const onTurn = composeOnTurn(transcript, seam.onTurn)
  let precomputedAuthXRay: AuthXRayReport | null = null
  if (repoDir && !seam.signal?.aborted) {
    try {
      const knownLivePaths = routes.map(r => r.pathTemplate)
      precomputedAuthXRay = analyzeRepoAuthXRay(repoDir, knownLivePaths.length > 0 ? { knownLivePaths } : {})
    } catch {
      precomputedAuthXRay = null
    }
  }
  if (seed?.only && precomputedAuthXRay) precomputedAuthXRay = scopeAuthXRayToSeedSurface(precomputedAuthXRay, seed)
  const runtimeServerActions = seam.runtimeServerActions ?? loadRuntimeServerActionsFromStorage(seam.storage, runRef.id)
  let plannedObligations: readonly DataAccessObligation[] = []
  if (repoDir && !seam.signal?.aborted) {
    const wbResult = await runWhiteBoxPipeline({
      repoDir,
      allowedOrigins: resolveAllowedOriginsForPlan(seam, routes),
      allowedPersonas: resolveAllowedPersonasForPlan(seam, principals),
      liveRoutes: routes
        .filter(r => r.origin.startsWith('http://') || r.origin.startsWith('https://'))
        .map(r => ({ origin: r.origin, pathTemplate: r.pathTemplate })),
      ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
      ...(seam.signal ? { signal: seam.signal } : {}),
      onMatrixStats: m => {
        try { seam.storage.event(runRef.id, WB_STATIC_MATRIX_EVENT, describeWhiteBoxStaticMatrix(m), { ...m }) } catch { /* ignore */ }
      },
    })
    plannedObligations = wbResult.obligations ?? []
  }
  const mergedObligations = [...(seam.dataAccessObligations ?? []), ...plannedObligations]
  const wireCatalog = seam.wireCatalog ?? new WireTemplateCatalog()
  const ownsCatalog = !seam.wireCatalog
  if (ownsCatalog) registerRunWireCatalog(runRef.id, wireCatalog)
  const runBudget = resolveV9RunBudget(seam, runRef.id, startedAt)
  const shouldStop = composeV9ShouldStop(seam)
  try {
    return await runOption7V9Engine({
      runId: runRef.id,
      routes,
      principals,
      transport: seam.v9Transport!,
      ...(seam.v9RaceTransport ? { raceTransport: seam.v9RaceTransport } : {}),
      ...(seam.v9Verifier ? { verifier: seam.v9Verifier } : {}),
      ...(seam.v9OracleHandlers ? { oracleHandlers: seam.v9OracleHandlers } : {}),
      turnDriver: seam.v9TurnDriver!,
      repoDir,
      ...(seam.repoBash ? { repoBash: seam.repoBash } : {}),
      ...(seam.browser ? { browser: seam.browser } : {}),
      ...(precomputedAuthXRay ? { precomputedAuthXRay } : {}),
      ...(mergedObligations.length > 0 ? { dataAccessObligations: mergedObligations } : {}),
      ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
      ...(seam.policyLeads ? { policyLeads: seam.policyLeads } : {}),
      hostRolePremises: seam.hostRolePremises,
      ...(seam.sdlOperations ? { sdlOperations: seam.sdlOperations } : {}),
      ...(seam.allowedOrigins ? { allowedOrigins: seam.allowedOrigins } : {}),
      ...(seam.assetConcurrency !== undefined ? { assetConcurrency: seam.assetConcurrency } : {}),
      ...(seam.maxTurnsPerBranch !== undefined ? { maxTurnsPerBranch: seam.maxTurnsPerBranch } : {}),
      ...(seam.principalScopePolicy ? { principalScopePolicy: seam.principalScopePolicy } : {}),
      ...(seam.edgeProtectedOrigins ? { edgeProtectedOrigins: seam.edgeProtectedOrigins } : {}),
      ...(seam.personaLedger ? { personaLedger: seam.personaLedger } : {}),
      wireCatalog,
      ...(seam.matrixSweepEnabled !== undefined ? { matrixSweepEnabled: seam.matrixSweepEnabled } : {}),
      ...(seam.onMatrixConfirmed ? { onMatrixConfirmed: seam.onMatrixConfirmed } : {}),
      ...(seam.credentialProvenance ? { credentialProvenance: seam.credentialProvenance } : {}),
      ...(seam.frontierStore ? { frontierStore: seam.frontierStore } : {}),
      ...(seam.swarmRuntime?.factLog ? { factLog: seam.swarmRuntime.factLog } : {}),
      ...(seam.swarmRuntime?.sandboxReplPool ? { sandboxReplPool: seam.swarmRuntime.sandboxReplPool } : {}),
      ...(seam.swarmRuntime?.verifyFinding ? { verifyFinding: seam.swarmRuntime.verifyFinding } : {}),
      ...(seam.swarmRuntime?.scriptRunExchanges ? { scriptRunExchanges: seam.swarmRuntime.scriptRunExchanges } : {}),
      ...(seam.swarmRuntime?.hostBreaker ? { hostBreaker: seam.swarmRuntime.hostBreaker } : {}),
      ...(seam.swarmRuntime?.personas ? { personas: seam.swarmRuntime.personas } : {}),
      ...(seam.signal ? { signal: seam.signal } : {}),
      ...(shouldStop ? { shouldStop } : {}),
      ...(seam.onFact ? { onFact: seam.onFact } : {}),
      ...(onTurn ? { onTurn } : {}),
      ...(seam.onEvent ? { onEvent: seam.onEvent } : {}),
      ...runBudget,
    })
  } finally {
    if (ownsCatalog) unregisterRunWireCatalog(runRef.id)
  }
}
