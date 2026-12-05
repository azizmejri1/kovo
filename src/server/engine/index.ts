/**
 * V9-B public barrel + production cutover hook for the Option 7 v9 engine.
 *
 * `runOption7V9Engine` is the full engine entry point (tests, harness runners, and any caller
 * with an injected turn driver / transport / verifier). Pure v9 is the only live LLM engine (Kill-v8
 * Stage 2 deleted the legacy v8 engine and its rollback switch). `maybeRunV9Option7Engine` is the thin
 * execution adapter used by `src/server/execution.ts` (which never calls it for `--no-llm` /
 * `deterministicOnly` runs); a structural seam without a v9 driver/transport/verifier records
 * `v9.option7.deferred` and returns `null`. The live
 * `Execution` cutover (`orchestration/v9-cutover-helper.ts`) treats any `null` on a v9-owned run as a
 * hard failure — pure v9 never silently falls back to legacy v8 workers. All seam types are
 * structural — no orchestration-layer imports (layer map: `orchestration` may import `v9`,
 * never the reverse).
 */
import type { CodeAuditHypothesis } from './asset-triage.ts'
import { resolveLeadMarketBreadth } from './deep-run-breadth.ts'
import { analyzeRepoAuthXRay, type AuthXRayReport } from './auth-xray.ts'
import type { Option7OracleHandlers } from './oracle-tool-handlers.ts'
import type { NamedSecret } from '../redact.ts'
import type { ResourceSampleRow } from '../resource-harvest.ts'
import { computeV9DeadlineMs, type V9WebSocketTransport } from './live-adapters.ts'
import { applySeedSurface, scopeAuthXRayToSeedSurface, seedSurfaceOnlySeam, type AppliedSeedSurface } from './seed-surface.ts'
import { createV9DurableTranscriptWriter, recordPipelineTurns, type V9DurableTranscriptWriter } from './live-transcript-writer.ts'
import { runOption7V9Engine } from './option7-coordinator.ts'
import { hydratePersonaLedgerFromStorage, PersonaObjectLedger } from './persona-object-ledger.ts'
import { renderPersonaWorldState } from './prompt-views.ts'
import { registerRunWireCatalog, unregisterRunWireCatalog, WireTemplateCatalog } from './wire-template-catalog.ts'
import { createV9CorroboratedVerifier, type CorroboratedVerifyRequest, type HostExchangeCustodyMeta, type Option7CorroboratedResult, type Option7CorroboratedVerifier, type V9CorroboratedVerifierHandle } from './corroborated-verify.ts'
import type { RepoBashExecutor } from './repo-bash.ts'
import type { ScaCorrelationResult } from './sca-config-correlator.ts'
import { planWhiteBoxHypothesesDetailed, type WhiteBoxPlanInput, type WhiteBoxPlanStats } from './whitebox-planner.ts'
import type { DataAccessObligation } from '../discovery/audit/data-access-obligations.ts'
import { describeWhiteBoxStaticMatrix, runWhiteBoxPipeline, WB_STATIC_MATRIX_EVENT } from './whitebox-pipeline.ts'
import type { WorkflowPlan } from './workflow-synthesizer.ts'
import { loadRuntimeServerActionsFromStorage, type RuntimeServerAction } from './probing-helpers.ts'
import type {
  EngineHttpRequest, EngineHttpResponse, EngineRaceBurstRequest,
  InvestigatorAction, Option7BrowserLaunch, Option7ConfirmedFinding, Option7EngineDeps, Option7FactRecord, Option7HttpTransport,
  Option7ModelClient, Option7RaceTransport, Option7RunResult, Option7ToolMixCounts, Option7TurnDriver, Option7TurnRequest, Option7VerifyRequest,
  Option7Verifier, Option7VerifyVerdict, Option7Wave2Stats,
} from './option7-coordinator.ts'

export { runOption7V9Engine }
export type {
  EngineHttpRequest, EngineHttpResponse, EngineRaceBurstRequest,
  InvestigatorAction, Option7BrowserLaunch, Option7ConfirmedFinding, Option7EngineDeps, Option7FactRecord, Option7HttpTransport,
  Option7ModelClient, Option7RaceTransport, Option7RunResult, Option7ToolMixCounts, Option7TurnDriver, Option7TurnRequest, Option7VerifyRequest,
  Option7Verifier, Option7VerifyVerdict, Option7Wave2Stats,
}
export { createV9CorroboratedVerifier }
export type { CorroboratedVerifyRequest, HostExchangeCustodyMeta, Option7CorroboratedResult, Option7CorroboratedVerifier, V9CorroboratedVerifierHandle }
export { createV9DurableTranscriptWriter }
export type { Option7AssistantOutput, Option7TurnEntry, Option7TurnRecord, V9DurableTranscriptWriter, V9DurableTranscriptWriterOptions } from './live-transcript-writer.ts'
export { triageCrownJewelAssetsDetailed } from './asset-triage.ts'
export type { AssetTriageInput, CodeAuditHypothesis, CrownJewelAsset, SecurityInvariant, SecurityInvariantKind } from './asset-triage.ts'
export { EvidenceBus } from './evidence-bus.ts'
export type { EvidenceBusEvent, EvidenceBusStats } from './evidence-bus.ts'
export { ContextForkManager, hashContextPrefix } from './context-fork.ts'
export type { ContextMessage, ContextMessageRole, ForkBranch, ForkBranchResult } from './context-fork.ts'
export { assertV9ModelConfigured, buildV9LiveSeam, bootstrapV9Routes, computeV9DeadlineMs, executeV9BrokerWebSocket, resolveV9RepoDir, toBrokerRequest, V9_MODEL_REQUIRED_CODE, vulnClassForInvariant } from './live-adapters.ts'
export type { V9CoverageEntry, V9CoverageRecorder, V9CsrfMode, V9EgressCtx, V9EngineHttpRequest, V9LiveMetrics, V9LiveSeamHost, V9TerminationReason, V9WebSocketCapableBroker, V9WebSocketRequest, V9WebSocketTransport } from './live-adapters.ts'
export { executeGrepSource, executeReadSource } from './source-tools.ts'
export { armedRunSeedSurface, armRunSeedSurface, disarmRunSeedSurface, MAX_SEED_SURFACE_LEADS, parseSeedSurfaceLeads } from './seed-surface.ts'
export type { SeedSurfaceConfig, SeedSurfaceLead } from './seed-surface.ts'
export type { GrepSourceArgs, ReadSourceArgs } from './source-tools.ts'
export { correlateServiceOrigins, renderPersonaWorldState } from './prompt-views.ts'
export type { PersonaWorldStateInput } from './prompt-views.ts'
export { extractDeepEntityIds, hydratePersonaLedgerFromStorage, parsePersonaIdentity, PersonaObjectLedger, SECONDARY_FK_SLOTS } from './persona-object-ledger.ts'
export type { DeepExtractedEntityId, LiveResponseIngestInput, PersonaHint, PersonaObjectEntry, PersonaObjectMintSource, PersonaObjectQuery, PersonaRoleKind, RedirectOrPathIngestInput } from './persona-object-ledger.ts'
export { buildRedactedBodySkeleton, extractSafeProtocolHeaders, getRunWireCatalog, registerRunWireCatalog, unregisterRunWireCatalog, WireTemplateCatalog } from './wire-template-catalog.ts'
export type { RedactedBodySkeleton, WireBodyKind, WireExemplar, WireExemplarCaptureInput, WireProtocolHeaders } from './wire-template-catalog.ts'
export { buildMatrixSweepPlan, executeMatrixSweep, formatMatrixSweepSummary } from './matrix-sweep.ts'
export type { ExecuteMatrixSweepDeps, MatrixSweepAnomaly, MatrixSweepHttpRequest, MatrixSweepHttpResponse, MatrixSweepInput, MatrixSweepOracleId, MatrixSweepPersona, MatrixSweepPlan, MatrixSweepRequest, MatrixSweepResult, MatrixSweepSkip, MatrixSweepSlot, MatrixSweepSlotKind, MatrixSweepTelemetry, MatrixSweepTransport } from './matrix-sweep.ts'
export { confirmMatrixSweepAnomalies, enrichMatrixSweepRoutes, extractRouteHintsFromObligationFile, resolveMatrixSweepActors } from './matrix-sweep-confirm.ts'
export type { EnrichMatrixSweepRoutesInput, MatrixSweepConfirmDeps, MatrixSweepConfirmResult } from './matrix-sweep-confirm.ts'
export { planWhiteBoxHypothesesDetailed }
export type { WhiteBoxPlanInput, WhiteBoxPlanStats }
export { SpendController } from './spend-controller.ts'
export type { SpendControllerInput, SpendControllerTelemetry, SpendFrontierSnapshot, SpendPoolAllocation, SpendPoolKind, SpendStopDecision, SpendStopReason } from './spend-controller.ts'
export { buildUnmappedEndpointSweepLeads, LeadMarket } from './lead-market.ts'
export type { BetaPosterior, CodeObservation, ExecutableLead, ExecutableLeadInput, LeadMarketSnapshot, LeadOracleKind } from './lead-market.ts'
export { executeLeadMarketSweep, resolveSpecialistModelPool, runSpecialistAuditors, SPECIALIST_AUDITORS } from './specialist-auditors.ts'
export type { SpecialistAuditorConfig, SpecialistAuditorId, SpecialistAuditorsResult, SpecialistRunSummary } from './specialist-auditors.ts'
export { buildProofSynthesisUserBrief, escalateStuckLead, isLeadEligibleForEscalation, validateSynthesizedVerifyScript } from './proof-synthesizer.ts'
export type { FailedTraceEntry, ProofSynthesisInput, ProofSynthesisOutcome } from './proof-synthesizer.ts'
export { createV9LiveOracleHandlers, executeOracleToolAction, isOracleToolAction } from './oracle-tool-handlers.ts'
export type { BrowserVerifyArgs, BrowserVerifyOutcome, CheckCanaryArgs, CheckCanaryOutcome, MintCanaryArgs, MintCanaryOutcome, Option7OracleHandlers, SubmitVerifyScriptArgs, SubmitVerifyScriptOutcome } from './oracle-tool-handlers.ts'

/** Minimal structural run reference satisfied by the orchestration layer's `Run` rows. */
export interface V9Option7RunRef {
  readonly id: string
}

/** Structural storage seam satisfied by the existing `Store` (no orchestration imports). */
export interface V9Option7StorageSeam {
  event(runId: string | null, kind: string, message: string, detail?: Record<string, unknown>): unknown
  listEndpoints(runId: string, filter?: { limit?: number }): ReadonlyArray<{ origin: string; method: string; pathTemplate: string }>
  run(runId: string): {
    id: string; approvedPersonaIds: readonly string[]; goalRevision?: number; budgetUsd?: number; spentUsd?: number
    budgetRequests?: number; spentRequests?: number
  }
  listFacts?(runId: string, filter?: { includeTainted?: boolean; kind?: string; limit?: number }): ReadonlyArray<{
    id: string; kind: string; origin?: string | null; summary: string; data?: Record<string, unknown> | null; tainted?: boolean
  }>
  listChainSteps?(runId: string, goalRevision?: number): ReadonlyArray<{
    id: string; title: string; hypothesis: string; priority?: number; category?: string | null
    sourceOrigins?: readonly string[] | null; status?: string; dependsOnFactIds?: readonly string[] | null
  }>
  listResourceSamples?(runId: string): ReadonlyArray<ResourceSampleRow>
  /** The run DB's shared `node:sqlite` handle (`Store.client`, borrowed): backs the durable Option-7 asset `FrontierStore`. */
  readonly client?: import('node:sqlite').DatabaseSync
}

/** Structural execution seam satisfied by `Execution` plus optional v9 execution callbacks. */
export interface V9Option7ExecutionSeam {
  readonly storage: V9Option7StorageSeam
  readonly v9TurnDriver?: Option7TurnDriver | null
  readonly v9Transport?: Option7HttpTransport | null
  /** Broker-mediated synchronized race seam (absent: race_burst fans out through `v9Transport`, never raw sockets). */
  readonly v9RaceTransport?: Option7RaceTransport | null
  /** Broker-mediated WebSocket transport seam (wired to `broker.executeWebSocket` / `broker.probeWebsocket` when available). */
  readonly v9WebSocketTransport?: V9WebSocketTransport | null
  /** Run-wide non-secret entity ID ledger hydrated from resource samples, browser captures, and live 2xx responses. */
  readonly personaLedger?: PersonaObjectLedger | null
  /** Run-wide secret-redacted WireTemplateCatalog populated from browser discovery and live 2xx responses. */
  readonly wireCatalog?: WireTemplateCatalog | null
  readonly v9Verifier?: Option7Verifier | null
  readonly v9CorroboratedVerifier?: Option7CorroboratedVerifier | null
  readonly v9OracleHandlers?: Option7OracleHandlers | null
  readonly hasReasoningPool?: boolean
  readonly leadMarketEnabled?: boolean
  readonly matrixSweepEnabled?: Option7EngineDeps['matrixSweepEnabled']
  readonly worldBuilderEnabled?: Option7EngineDeps['worldBuilderEnabled']
  readonly onMatrixConfirmed?: Option7EngineDeps['onMatrixConfirmed']
  readonly policyLeads?: Option7EngineDeps['policyLeads']
  readonly sdlOperations?: Option7EngineDeps['sdlOperations']
  readonly onEvent?: Option7EngineDeps['onEvent']
  /**
   * Late-binding sink for the white-box pipeline's (Trivy + catalog) SCA × config results. The corroborated verifier is
   * built before the pre-pass runs, so the engine injects `runWhiteBoxPipeline` results through this hook.
   */
  readonly v9SetPrecomputedScaResults?: ((results: readonly ScaCorrelationResult[]) => void) | null
  readonly v9RepoDir?: string | null
  /** Optional white-box code-audit pre-pass executed before Crown-Jewel Asset triage (capped <= 120s). */
  readonly v9RunCodeAudit?: ((signal: AbortSignal) => Promise<unknown>) | null
  readonly v9CodeAuditTimeoutMs?: number
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly workflowPlans?: readonly WorkflowPlan[]
  readonly dataAccessObligations?: readonly DataAccessObligation[]
  readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly routes?: Option7EngineDeps['routes']
  readonly allowedOrigins?: Option7EngineDeps['allowedOrigins']
  readonly assetConcurrency?: Option7EngineDeps['assetConcurrency']
  readonly maxTurnsPerBranch?: Option7EngineDeps['maxTurnsPerBranch']
  readonly principals?: Option7EngineDeps['principals']
  readonly principalScopePolicy?: Option7EngineDeps['principalScopePolicy']
  /** C11-A: Phase-0 `edge_protected` origins (planner quarantine) forwarded to triage + Wave-2 ranking. */
  readonly edgeProtectedOrigins?: Option7EngineDeps['edgeProtectedOrigins']
  /**
   * Optional broker-proxied browser launch for authenticated SPA endpoint capture before asset triage (threaded verbatim
   * to the coordinator's `browser` dep). Omitted / `null` keeps the browserless engine path byte-identical.
   */
  readonly browser?: Option7EngineDeps['browser']
  /**
   * Read-only sandboxed `repo_bash` over the white-box repo (`/repos`), forwarded to the white-box auditor shards and the
   * Option 7 investigators. `closeRepoBash` releases its shared worker session and is ALWAYS awaited when the run ends.
   */
  readonly repoBash?: RepoBashExecutor
  readonly closeRepoBash?: () => Promise<void>
  /** Run wall-clock window (absolute `deadlineMs`, else `maxDurationMs`, else `KOVO_MAX_DURATION_MS`) arming the Wave-2 continuation pass. */
  readonly deadlineMs?: number
  readonly maxDurationMs?: number
  /** Run USD ceiling override (default: the stored run row's `budgetUsd`). */
  readonly budgetUsd?: number
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly onFact?: Option7EngineDeps['onFact']
  /** Live per-turn observer (fired right after the turn is queued to the durable transcript). */
  readonly onTurn?: Option7EngineDeps['onTurn']
  /**
   * Durable worker transcript sink: when set, every turn is persisted to
   * `<directory>/agent-sessions/<sessionId>.sqlite` (the worker assignment's session) so the
   * Workflow UI worker drill-in (`readWorkerSession`) can render it. The writer is opened and
   * closed by `maybeRunV9Option7Engine` itself.
   */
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

const DEFAULT_V9_CODE_AUDIT_CAP_MS = 120_000

const positiveNum = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : undefined)

/**
 * Resolve the wall-clock window + USD budget the engine needs to arm its Wave-2 continuation pass. The start anchor is
 * the live seam's own start (`now - getMetrics().elapsedMs`) so pre-pass time (code audit / white-box plan) counts.
 */
function resolveV9RunBudget(
  seam: V9Option7ExecutionSeam, runId: string, fallbackStartedAt: number,
): Pick<Option7EngineDeps, 'deadlineMs' | 'runStartedAtMs' | 'budgetUsd' | 'spentUsd' | 'requestBudget' | 'spentRequests'> {
  const elapsed = seam.getMetrics?.().elapsedMs
  const runStartedAtMs = typeof elapsed === 'number' && Number.isFinite(elapsed) && elapsed >= 0 ? Date.now() - elapsed : fallbackStartedAt
  const durationMs = positiveNum(seam.maxDurationMs) ?? positiveNum(Number(process.env.KOVO_MAX_DURATION_MS))
  const deadlineMs = positiveNum(seam.deadlineMs) ?? (durationMs !== undefined ? computeV9DeadlineMs(runStartedAtMs, durationMs) : undefined)
  const readRun = (): ReturnType<V9Option7StorageSeam['run']> | null => { try { return seam.storage.run(runId) } catch { return null } }
  const budgetUsd = positiveNum(seam.budgetUsd) ?? positiveNum(readRun()?.budgetUsd)
  const spentUsd = (): number => Math.max(positiveNum(seam.getMetrics?.().costUsd) ?? 0, positiveNum(readRun()?.spentUsd) ?? 0)
  // The run row's live-request budget (0 = unlimited) reaches `SpendController` so its stop predicate honors it too.
  const requestBudget = positiveNum(readRun()?.budgetRequests)
  return {
    ...(deadlineMs !== undefined ? { deadlineMs, runStartedAtMs } : {}),
    ...(budgetUsd !== undefined ? { budgetUsd, spentUsd } : {}),
    // Live run-total counter (Phase-0 + every earlier stage): arms the pre-investigator request ceiling on the sweep.
    ...(requestBudget !== undefined
      ? { requestBudget: Math.floor(requestBudget), spentRequests: () => readRun()?.spentRequests ?? 0 }
      : {}),
  }
}

/**
 * Host stop seam composed with the turn driver's terminal signal: once the driver stops serving turns (global turn
 * ceiling / budget / deadline / abort recorded in `getMetrics().terminationReason`), every engine loop — including the
 * Lead Market drain — must stop popping work instead of spinning empty turns and refuting still-queued leads.
 */
export function composeV9ShouldStop(seam: Pick<V9Option7ExecutionSeam, 'shouldStop' | 'getMetrics'>): (() => string | null) | undefined {
  if (!seam.shouldStop && !seam.getMetrics) return undefined
  return () => {
    const host = seam.shouldStop?.() ?? null
    if (host !== null) return host
    const reason = seam.getMetrics?.().terminationReason
    return typeof reason === 'string' && reason.length > 0 && reason !== 'completed' ? `turn_driver_${reason}` : null
  }
}

/** `{ maxAssets }` only for an explicitly deep single/few-origin audit (`resolveDeepRunMaxAssets`); `{}` keeps the default 8. */
function deepRunMaxAssets(
  seam: V9Option7ExecutionSeam, routes: Option7EngineDeps['routes'], budget: Pick<Option7EngineDeps, 'deadlineMs' | 'runStartedAtMs' | 'budgetUsd'>, leadCount = 0,
): { maxAssets?: number } {
  const origins = new Set(seam.allowedOrigins && seam.allowedOrigins.length > 0 ? seam.allowedOrigins : routes.map(r => r.origin)).size
  const deadlineMinutes = budget.deadlineMs !== undefined && budget.runStartedAtMs !== undefined
    ? (budget.deadlineMs - budget.runStartedAtMs) / 60_000 : undefined
  const maxAssets = resolveLeadMarketBreadth({
    endpoints: routes.length, origins, ...(budget.budgetUsd !== undefined ? { budgetUsd: budget.budgetUsd } : {}),
    ...(deadlineMinutes !== undefined ? { deadlineMinutes } : {}), leadCount,
    leadMarketEnabled: seam.leadMarketEnabled !== false,
  })
  return maxAssets !== undefined ? { maxAssets } : {}
}

const nonEmptyStr = (v: unknown): string | undefined => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined)

/** Host producers / sources whose `det_lead` facts are trusted control signals (mirrors run-actor's M-47 rule; workers never qualify). */
const TRUSTED_DET_LEAD_ORIGINS: ReadonlySet<string> = new Set(['host_planner', 'host_floor', 'deterministic_engine', 'program_graph'])
const DET_LEAD_SEVERITY_PRIORITY: Readonly<Record<string, number>> = { critical: 95, high: 90, medium: 85, low: 80 }
const isTrustedDetLead = (data: Record<string, unknown>): boolean => data.kind === 'det_lead' && data.untrusted !== true && data.producer !== 'worker' && data.source !== 'worker'
  && (TRUSTED_DET_LEAD_ORIGINS.has(String(data.producer ?? '')) || TRUSTED_DET_LEAD_ORIGINS.has(String(data.source ?? '')))

/**
 * Read structured white-box code-audit suspects, Phase 0 Program-Graph `det_lead` slices (host-trusted only), and chain
 * hypotheses from storage without prose regexes. Both fact families seed the engine's starting leads.
 */
export function loadCodeAuditHypothesesFromStorage(storage: V9Option7StorageSeam, runId: string): CodeAuditHypothesis[] {
  const out: CodeAuditHypothesis[] = []
  const seenFactIds = new Set<string>()
  try {
    const explicitFacts = storage.listFacts?.(runId, { includeTainted: false, kind: 'code_audit_suspect', limit: 200 }) ?? []
    const detLeadNotes = storage.listFacts?.(runId, { includeTainted: false, kind: 'note', limit: 400 }) ?? [] // det_lead slices are host `note` facts
    const generalFacts = storage.listFacts?.(runId, { includeTainted: false, limit: 200 }) ?? []
    for (const fact of [...explicitFacts, ...detLeadNotes, ...generalFacts]) {
      if (fact.tainted || seenFactIds.has(fact.id)) continue
      const data = fact.data && typeof fact.data === 'object' ? fact.data : {}
      const isSuspect = fact.kind === 'code_audit_suspect' || data.subkind === 'code_audit_suspect'
      const isDetLead = !isSuspect && isTrustedDetLead(data)
      if (!isSuspect && !isDetLead) continue
      seenFactIds.add(fact.id)
      const tier = typeof data.recommendedTier === 'number' && Number.isFinite(data.recommendedTier) ? data.recommendedTier : 2
      const priority = typeof data.priority === 'number' && Number.isFinite(data.priority)
        ? data.priority : isDetLead ? (DET_LEAD_SEVERITY_PRIORITY[String(data.severity ?? '').toLowerCase()] ?? 85) : (tier >= 3 ? 95 : tier === 2 ? 85 : 80)
      const origin = nonEmptyStr(fact.origin)
      const method = nonEmptyStr(data.method)
      const endpoint = nonEmptyStr(data.endpoint)
      const pathTemplate = nonEmptyStr(data.pathTemplate) ?? nonEmptyStr(data.path) ?? (isDetLead && endpoint?.startsWith('/') ? endpoint : undefined)
      const routeOrAction = nonEmptyStr(data.routeOrAction) ?? endpoint
      const file = nonEmptyStr(data.file)
      const line = typeof data.line === 'number' && Number.isFinite(data.line) ? data.line : undefined
      const sinkKind = nonEmptyStr(data.sinkKind)
      const authCheck = nonEmptyStr(data.authCheck)
      const ownershipCheck = nonEmptyStr(data.ownershipCheck)
      const category = nonEmptyStr(data.category)
      const detail = nonEmptyStr(data.hypothesis) ?? (isDetLead ? nonEmptyStr(data.reason) : undefined)
      out.push({
        id: fact.id,
        ...(origin ? { origin } : {}), ...(method ? { method } : {}), ...(pathTemplate ? { pathTemplate } : {}),
        ...(routeOrAction ? { routeOrAction } : {}), ...(file ? { file } : {}), ...(line !== undefined ? { line } : {}),
        ...(sinkKind ? { sinkKind } : {}), ...(authCheck ? { authCheck } : {}), ...(ownershipCheck ? { ownershipCheck } : {}),
        ...(category ? { category } : {}), priority, summary: fact.summary, ...(detail ? { detail } : {}),
      })
    }
  } catch { /* storage facts are additive */ }
  try {
    const goalRev = storage.run(runId)?.goalRevision
    const steps = storage.listChainSteps?.(runId, goalRev) ?? []
    for (const step of steps) {
      if (step.status === 'canceled') continue
      const deps = step.dependsOnFactIds ?? []
      if (deps.length > 0 && deps.some(id => seenFactIds.has(id))) continue
      const origin = nonEmptyStr(step.sourceOrigins?.[0])
      const category = nonEmptyStr(step.category)
      const detail = nonEmptyStr(step.hypothesis)
      out.push({
        id: `step:${step.id}`,
        ...(origin ? { origin } : {}),
        ...(category ? { category } : {}),
        priority: typeof step.priority === 'number' && Number.isFinite(step.priority) ? step.priority : 85,
        summary: step.title,
        ...(detail ? { detail } : {}),
      })
    }
  } catch { /* chain steps are additive */ }
  return out
}

async function runCappedV9CodeAudit(seam: V9Option7ExecutionSeam, runId: string): Promise<void> {
  if (!seam.v9RepoDir || !seam.v9RunCodeAudit || seam.signal?.aborted) return
  const capMs = Math.min(DEFAULT_V9_CODE_AUDIT_CAP_MS, Math.max(2_000, Math.floor(seam.v9CodeAuditTimeoutMs ?? DEFAULT_V9_CODE_AUDIT_CAP_MS)))
  const controller = new AbortController()
  const onParentAbort = () => controller.abort(seam.signal?.reason)
  seam.signal?.addEventListener('abort', onParentAbort, { once: true })
  const timer = setTimeout(() => controller.abort(new Error(`v9 white-box code audit time cap (${capMs}ms) reached`)), capMs)
  timer.unref?.()
  try {
    await seam.v9RunCodeAudit(controller.signal)
  } catch (err) {
    if (seam.signal?.aborted) return
    const msg = (err instanceof Error ? err.message : String(err)).slice(0, 240)
    try {
      seam.storage.event(runId, 'v9.option7.code_audit_skipped', `Option 7 white-box code audit skipped cleanly: ${msg}`, { error: msg, capMs })
    } catch { /* ignore */ }
  } finally {
    clearTimeout(timer)
    seam.signal?.removeEventListener('abort', onParentAbort)
  }
}

function routesFromEndpoints(
  endpoints: ReadonlyArray<{ origin: string; method: string; pathTemplate: string }>,
): Option7EngineDeps['routes'] {
  return endpoints.map(endpoint => ({
    routeKey: `${endpoint.origin.toLowerCase()} ${endpoint.method.toUpperCase()} ${endpoint.pathTemplate}`,
    origin: endpoint.origin,
    method: endpoint.method,
    pathTemplate: endpoint.pathTemplate,
    authSchemes: [],
    isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(endpoint.method.toUpperCase()),
    isAuthInfra: false,
    authoritative: true,
  }))
}

function principalsFromApproved(approved: readonly string[]): Option7EngineDeps['principals'] {
  return approved.map(id => ({
    id, tenantId: 'unresolved', role: 'unknown', privilegeTier: 'low' as const,
    authState: 'active' as const, multiTenant: false,
  }))
}

function resolveAllowedOriginsForPlan(
  seam: V9Option7ExecutionSeam,
  routes: Option7EngineDeps['routes'],
): string[] {
  const raw = seam.allowedOrigins && seam.allowedOrigins.length > 0 ? seam.allowedOrigins : routes.map(r => r.origin)
  const out = new Set<string>()
  for (const item of raw) {
    if (typeof item !== 'string') continue
    const t = item.trim().toLowerCase()
    if (t.startsWith('http://') || t.startsWith('https://')) out.add(t)
  }
  return [...out]
}

function resolveAllowedPersonasForPlan(
  seam: V9Option7ExecutionSeam,
  principals: Option7EngineDeps['principals'],
): string[] {
  const pol = seam.principalScopePolicy
  if (Array.isArray(pol)) return [...pol]
  if (pol && typeof pol === 'object' && 'allowedPrincipalIds' in pol) return [...pol.allowedPrincipalIds]
  return principals.map(p => p.id)
}

async function runNativeWhiteBoxPlan(
  seam: V9Option7ExecutionSeam,
  runId: string,
  repoDir: string,
  authXRay: AuthXRayReport | null,
  allowedOrigins: readonly string[],
  allowedPersonas: readonly string[],
  routes: Option7EngineDeps['routes'],
  runtimeServerActions: readonly RuntimeServerAction[] | undefined,
  turnDriver: NonNullable<Option7EngineDeps['turnDriver']>,
  llmAudit: 'inline' | 'hunters',
): Promise<{
  readonly hypotheses: readonly CodeAuditHypothesis[]; readonly workflowPlans: readonly WorkflowPlan[]; readonly obligations: readonly DataAccessObligation[]
  readonly deferredScaResults?: Promise<readonly ScaCorrelationResult[]>
}> {
  let stats: WhiteBoxPlanStats = { filesPacked: 0, sourceChars: 0, hypothesesCount: 0, elapsedMs: 0 }
  // Discovered live routes let multi-repo `<owner>/<repo>` roots bind to their live origin by path overlap.
  const liveRoutes = routes
    .filter(r => typeof r.origin === 'string' && (r.origin.startsWith('http://') || r.origin.startsWith('https://')))
    .map(r => ({ origin: r.origin, pathTemplate: r.pathTemplate }))
  const budgetUsd = positiveNum(seam.budgetUsd) ?? (() => { try { return positiveNum(seam.storage.run(runId).budgetUsd) } catch { return undefined } })()
  // WB-1 static matrix + WB-2 SCA x config + WB-3 (sharded) auditor: the single white-box pre-pass ($0-LLM in hunters mode).
  const wbResult = await runWhiteBoxPipeline({
    repoDir,
    llmAudit,
    authXRay,
    allowedOrigins,
    allowedPersonas,
    ...(liveRoutes.length > 0 ? { liveRoutes } : {}),
    ...(runtimeServerActions && runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
    ...(budgetUsd !== undefined ? { budgetUsd } : {}),
    turnDriver,
    ...(seam.repoBash ? { repoBash: seam.repoBash } : {}),
    ...(seam.signal !== undefined ? { signal: seam.signal } : {}),
    onPlanStats: s => { stats = s },
    onMatrixStats: m => {
      try { seam.storage.event(runId, WB_STATIC_MATRIX_EVENT, describeWhiteBoxStaticMatrix(m), { ...m }) } catch { /* telemetry is additive */ }
    },
  })
  const planned = wbResult.hypotheses
  injectWhiteBoxScaResults(seam, runId, wbResult)
  try {
    seam.storage.event(
      runId,
      'v9.option7.wb_plan',
      [
        stats.auditMode === 'hunters_stream'
          ? `Option 7 white-box pre-pass ($0-LLM; multi-lens hunters stream LLM leads beside live verification) promoted ${stats.hypothesesCount} deterministic hypothesis(es) in ${stats.elapsedMs}ms`
          : `Option 7 white-box planner packed ${stats.filesPacked} file(s) (${stats.sourceChars} chars) and planned ${stats.hypothesesCount} hypothesis(es) in ${stats.elapsedMs}ms`,
        stats.hypothesisCap !== undefined ? ` (cap ${stats.hypothesisCap}, ${stats.candidateHypotheses ?? 0} candidate(s))` : '',
        stats.reposDetected !== undefined ? `; repos: ${stats.reposPacked ?? 0}/${stats.reposDetected} packed, ${stats.reposWithHypotheses ?? 0} with hypotheses` : '',
        '.',
      ].join(''),
      {
        filesPacked: stats.filesPacked, sourceChars: stats.sourceChars, hypothesesCount: stats.hypothesesCount, elapsedMs: stats.elapsedMs,
        ...(stats.auditMode !== undefined ? { auditMode: stats.auditMode } : {}),
        ...(stats.chunksTotal !== undefined ? { chunksTotal: stats.chunksTotal } : {}),
        ...(stats.chunksSucceeded !== undefined ? { chunksSucceeded: stats.chunksSucceeded } : {}),
        ...(stats.parseFailures !== undefined ? { parseFailures: stats.parseFailures } : {}),
        ...(stats.chunkResults !== undefined ? { chunkResults: stats.chunkResults } : {}),
        ...(stats.hypothesisCap !== undefined ? { hypothesisCap: stats.hypothesisCap, candidateHypotheses: stats.candidateHypotheses } : {}),
        ...(stats.reposDetected !== undefined
          ? {
              reposDetected: stats.reposDetected, reposPacked: stats.reposPacked, repoOriginBindings: stats.repoOriginBindings,
              reposWithHypotheses: stats.reposWithHypotheses, hypothesesPerRepo: stats.hypothesesPerRepo, liveRoutes: liveRoutes.length,
            }
          : {}),
        ...(stats.walkTruncated !== undefined ? { walkTruncated: stats.walkTruncated } : {}),
        ...(stats.error !== undefined ? { error: stats.error } : {}),
      },
    )
  } catch { /* ignore */ }
  if (stats.filesPacked > 0) {
    try {
      const sample = planned.slice(0, 3).map(h => h.summary).join('; ')
      seam.onFact?.({
        kind: 'note',
        origin: allowedOrigins[0] ?? 'http://127.0.0.1',
        summary: `White-box planner (${stats.filesPacked} file(s), ${stats.sourceChars} chars, ${stats.elapsedMs}ms): ${stats.hypothesesCount} hypothesis(es)${sample ? ` — ${sample}` : ''}.`,
        data: { subkind: 'v9_wb_plan', filesPacked: stats.filesPacked, sourceChars: stats.sourceChars, hypothesesCount: stats.hypothesesCount, elapsedMs: stats.elapsedMs },
      })
    } catch { /* ignore */ }
  }
  const obligations = (wbResult as { readonly obligations?: readonly DataAccessObligation[] }).obligations ?? []
  return { hypotheses: planned, workflowPlans: wbResult.workflowPlans ?? [], obligations, ...(wbResult.deferredScaResults ? { deferredScaResults: wbResult.deferredScaResults } : {}) }
}

/** Late-inject the background Trivy-backed SCA results into `verify_corroborated` while the engine is still live. */
function injectDeferredScaResults(seam: V9Option7ExecutionSeam, runId: string, pending: Promise<readonly ScaCorrelationResult[]>, engineLive: () => boolean): void {
  void pending.then(results => {
    if (!engineLive()) return
    const apps = results.length > 0 ? injectWhiteBoxScaResults(seam, runId, { scaResults: results }) : 0
    try { seam.storage.event(runId, 'v9.option7.sca_deferred', `Background Trivy-backed SCA finished: ${results.length} app result(s), ${apps} injected into verify_corroborated.`, { apps: results.length, injected: apps }) } catch { /* telemetry is additive */ }
  })
}

/**
 * Hand the white-box pipeline's precomputed (Trivy + catalog) SCA × config results to the corroborated verifier so
 * `verify_corroborated` resolves Trivy-only leads instead of re-scanning catalog-only (`host_sca_lead_not_found`).
 * `scaResults` is read structurally so this compiles before the pipeline exposes it.
 */
export function injectWhiteBoxScaResults(seam: Pick<V9Option7ExecutionSeam, 'storage' | 'v9SetPrecomputedScaResults'>, runId: string, wbResult: unknown): number {
  const scaResults = (wbResult as { scaResults?: readonly ScaCorrelationResult[] } | null | undefined)?.scaResults
  if (!seam.v9SetPrecomputedScaResults || !Array.isArray(scaResults) || scaResults.length === 0) return 0
  try {
    seam.v9SetPrecomputedScaResults(scaResults)
  } catch (err) {
    try { seam.storage.event(runId, 'v9.option7.sca_inject_failed', `White-box SCA results could not be injected into verify_corroborated: ${err instanceof Error ? err.message : String(err)}`.slice(0, 300), {}) } catch { /* ignore */ }
    return 0
  }
  const leads = scaResults.reduce((n, r) => n + (Array.isArray(r?.leads) ? r.leads.length : 0), 0)
  try { seam.storage.event(runId, 'v9.option7.sca_injected', `Injected ${scaResults.length} white-box SCA app result(s) (${leads} lead(s)) into verify_corroborated.`, { apps: scaResults.length, leads }) } catch { /* telemetry is additive */ }
  return scaResults.length
}

/** Open the durable worker transcript when the seam names a session (never throws; failures become one run event). */
function openV9Transcript(seam: V9Option7ExecutionSeam, runId: string): V9DurableTranscriptWriter | null {
  const t = seam.transcript
  if (!t || !t.directory || !t.sessionId) return null
  return createV9DurableTranscriptWriter({
    directory: t.directory, sessionId: t.sessionId, ...(t.secrets ? { secrets: t.secrets } : {}),
    onError: message => {
      try { seam.storage.event(runId, 'v9.option7.transcript_error', `Option 7 v9 durable transcript degraded: ${message}`, { sessionId: t.sessionId }) } catch { /* ignore */ }
    },
  })
}

/** Durable transcript row first, then the live observer; `undefined` when neither is configured. */
function composeOnTurn(transcript: V9DurableTranscriptWriter | null, observer: Option7EngineDeps['onTurn']): Option7EngineDeps['onTurn'] {
  if (!transcript && !observer) return undefined
  return record => {
    transcript?.recordTurn(record)
    observer?.(record)
  }
}

/**
 * Production cutover hook. Returns `null` when the seam does not provide the v9 execution callbacks
 * (the live seam never reaches this: `buildV9LiveSeam` throws `V9_MODEL_REQUIRED` without a model).
 * Otherwise it launches the full Option 7 engine and resolves `true`.
 */
export function maybeRunV9Option7Engine(seam: V9Option7ExecutionSeam, runRef: V9Option7RunRef): Promise<boolean> | null {
  const hasFullCallbacks = seam.v9TurnDriver !== undefined && seam.v9TurnDriver !== null
    && seam.v9Transport !== undefined && seam.v9Transport !== null
    && seam.v9Verifier !== undefined && seam.v9Verifier !== null
  if (!hasFullCallbacks) {
    try {
      const endpoints = seam.storage.listEndpoints(runRef.id, { limit: 200 })
      const current = seam.storage.run(runRef.id)
      seam.storage.event(
        runRef.id,
        'v9.option7.deferred',
        `Option 7 v9 engine armed for this run (${endpoints.length} seeded route(s), ${(current.approvedPersonaIds ?? []).length} approved persona(s)) but no v9 turn driver/transport/verifier is configured; the engine did not start.`,
        { seededRoutes: endpoints.length, approvedPersonas: (current.approvedPersonaIds ?? []).length },
      )
    } catch (err) {
      seam.storage.event(
        runRef.id,
        'v9.option7.hook_error',
        `Option 7 v9 cutover hook failed to inventory the run: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
    void closeV9RepoBash(seam, runRef.id) // lazily opened, so normally a no-op; never leave a handle dangling
    return null
  }
  const startedAt = Date.now()
  const execution = (async () => {
    try { return await runV9EngineBody(seam, runRef, startedAt) } finally { await closeV9RepoBash(seam, runRef.id) }
  })()
  return execution
    .then(({ result, codeAuditHypothesesCount }) => {
      const m = seam.getMetrics?.()
      const elapsedMs = m?.elapsedMs ?? (Date.now() - startedAt)
      const confirmedCount = m?.confirmedPersisted ?? result.confirmedFindings.length
      const costUsd = Math.round((m?.costUsd ?? 0) * 1_000_000) / 1_000_000
      seam.storage.event(
        runRef.id,
        'v9.option7.completed',
        `Option 7 v9 engine completed: ${confirmedCount} confirmed finding(s) across ${result.assets.length} crown-jewel asset(s).`,
        {
          assets: result.assets.length, forks: result.forksCreated, forksCreated: result.forksCreated,
          probes: m?.probesSent ?? 0, negCacheHits: result.negativeCacheHits, negativeCacheHits: result.negativeCacheHits,
          confirmedCount, confirmedFindings: result.confirmedFindings.length,
          costUsd, tokens: m?.tokens ?? 0, elapsedMs, terminationReason: m?.terminationReason ?? 'completed',
          turnsExecuted: result.turnsExecuted, repoDirResolved: Boolean(seam.v9RepoDir),
          // Streamed multi-lens hunter leads are white-box hypotheses too (the scorecard's `wb_hypotheses_count` reads this).
          codeAuditHypotheses: codeAuditHypothesesCount + hunterLeadsOf(result), codeAuditHypothesesPrePass: codeAuditHypothesesCount,
          ...(result.hunters ? {
            hunters: {
              sessions: result.hunters.summaries.length, turns: result.hunters.summaries.reduce((n, s) => n + s.turns, 0), sourceCalls: result.hunters.summaries.reduce((n, s) => n + s.sourceCalls, 0),
              leadsEmitted: hunterLeadsOf(result), leadsStreamed: result.hunters.leadsStreamed, skepticDropped: result.hunters.skepticDropped,
              ...(result.hunters.firstLeadMs !== undefined ? { firstLeadMs: result.hunters.firstLeadMs } : {}),
            },
          } : {}),
          authXRayRoutes: result.authXRaySummary?.totalRoutes ?? 0,
          authXRayAsymmetries: result.authXRaySummary?.asymmetryCount ?? 0,
          prefixCachePreservedCount: result.prefixCachePreservedCount, capabilityUnlocks: result.capabilityUnlocks,
          raceBurstsExecuted: result.raceBurstsExecuted, autoCompiledDrafts: result.autoCompiledDrafts,
          policyDenials: result.policyDenials, toolCounts: result.toolCounts,
          wave2Rounds: result.wave2?.rounds ?? 0, wave2Slices: result.wave2?.slices ?? 0, wave2Turns: result.wave2?.turns ?? 0,
          wave2TurnCap: result.wave2?.turnCap ?? null, ...(result.wave2?.skippedReason ? { wave2SkippedReason: result.wave2.skippedReason } : {}),
          ...(result.matrixSweep ? {
            matrixSweep: {
              slotsPlanned: result.matrixSweep.slotsPlanned, slotsExecuted: result.matrixSweep.slotsExecuted,
              anomaliesFound: result.matrixSweep.anomaliesFound, leadsProduced: result.matrixSweep.leadsProduced.length,
              confirmedCount: result.matrixSweep.confirmedCount ?? 0,
              ...(result.matrixSweep.seededObjectsCount !== undefined ? { seededObjectsCount: result.matrixSweep.seededObjectsCount } : {}),
              ...(result.matrixSweep.enrichedRoutesCount !== undefined ? { enrichedRoutesCount: result.matrixSweep.enrichedRoutesCount } : {}),
              elapsedMs: result.matrixSweep.elapsedMs,
              aborted: result.matrixSweep.aborted,
            },
          } : {}),
          ...(result.leadMarket ? {
            leadMarket: {
              totalQueued: result.leadMarket.totalQueued, totalInFlight: result.leadMarket.totalInFlight,
              totalConfirmed: result.leadMarket.totalConfirmed, totalRefuted: result.leadMarket.totalRefuted,
              totalEscalated: result.leadMarket.totalEscalated, observationsRetained: result.leadMarket.observationsRetained,
              truncatedCount: result.leadMarket.truncatedCount,
            },
          } : {}),
          ...(result.spendController ? {
            spendController: {
              budgetUsd: result.spendController.budgetUsd, spentUsd: result.spendController.spentUsd,
              requestsUsed: result.spendController.requestsUsed, requestBudget: result.spendController.requestBudget,
              closedLoopPasses: result.spendController.closedLoopPasses, stopReason: result.spendController.stopReason,
              truncated: result.spendController.truncated,
            },
          } : {}),
        },
      )
      seam.onComplete?.(result)
      return true
    })
    .catch((err: unknown) => {
      const m = seam.getMetrics?.()
      const elapsedMs = m?.elapsedMs ?? (Date.now() - startedAt)
      const message = (err instanceof Error ? err.message : String(err)).slice(0, 400)
      seam.storage.event(
        runRef.id,
        'v9.option7.failed',
        `Option 7 v9 engine failed: ${message}`,
        {
          errorName: err instanceof Error ? err.name : typeof err,
          error: message,
          elapsedMs,
          probes: m?.probesSent ?? 0,
          costUsd: Math.round((m?.costUsd ?? 0) * 1_000_000) / 1_000_000,
          tokens: m?.tokens ?? 0,
          confirmedCount: m?.confirmedPersisted ?? 0,
          repoDirResolved: Boolean(seam.v9RepoDir),
          terminationReason: m?.terminationReason ?? 'failed',
        },
      )
      seam.onError?.(err)
      return false
    })
}

const hunterLeadsOf = (result: Option7RunResult): number => (result.hunters?.summaries ?? []).reduce((n, s) => n + s.leadsEmitted, 0)

/** Release the run-shared `repo_bash` worker session (never throws; a failed close becomes one run event). */
async function closeV9RepoBash(seam: V9Option7ExecutionSeam, runId: string): Promise<void> {
  if (!seam.closeRepoBash) return
  try { await seam.closeRepoBash() } catch (err) {
    try { seam.storage.event(runId, 'v9.repo_bash.error', `repo_bash session close failed: ${err instanceof Error ? err.message : String(err)}`.slice(0, 300), {}) } catch { /* ignore if closed */ }
  }
}

/** White-box pre-pass + full Option 7 engine run for `maybeRunV9Option7Engine` (the caller owns `repo_bash` teardown). */
async function runV9EngineBody(rawSeam: V9Option7ExecutionSeam, runRef: V9Option7RunRef, startedAt: number): Promise<{ result: Option7RunResult; codeAuditHypothesesCount: number }> {
  const baseRoutes = rawSeam.routes ?? routesFromEndpoints(rawSeam.storage.listEndpoints(runRef.id, { limit: 400 }))
  const seed = applySeedSurface(rawSeam.storage, runRef.id, baseRoutes, resolveAllowedOriginsForPlan(rawSeam, baseRoutes))
  const seam = seed?.only ? seedSurfaceOnlySeam(rawSeam, seed) : rawSeam
  const routes = seed ? seed.routes : baseRoutes
  const principals = seam.principals ?? principalsFromApproved(seam.storage.run(runRef.id).approvedPersonaIds ?? [])
  const repoDir = typeof seam.v9RepoDir === 'string' && seam.v9RepoDir.trim().length > 0 ? seam.v9RepoDir.trim() : null
  // The durable transcript opens BEFORE the white-box pre-pass: its LLM turns are billed run turns too, so they must be
  // durable (turnsUsed > 0 => durableTranscriptTurns > 0) even when the pre-pass consumes the run before the engine starts.
  const transcript = openV9Transcript(seam, runRef.id)
  try {
    return await runV9EngineWithTranscript(seam, runRef, startedAt, routes, principals, repoDir, transcript, seed)
  } finally {
    await transcript?.close()
    if (seed?.only) { try { seam.storage.event(runRef.id, 'v11.seed_surface.finished', `Seed-surface-only run settled ${seed.gatedHunterTurns} background hunter turn(s) without an LLM call.`, { gatedHunterTurns: seed.gatedHunterTurns }) } catch { /* ignore */ } }
  }
}

async function runV9EngineWithTranscript(
  seam: V9Option7ExecutionSeam, runRef: V9Option7RunRef, startedAt: number, routes: Option7EngineDeps['routes'], principals: Option7EngineDeps['principals'],
  repoDir: string | null, transcript: V9DurableTranscriptWriter | null, seed: AppliedSeedSurface | null,
): Promise<{ result: Option7RunResult; codeAuditHypothesesCount: number }> {
  const recordedOnTurn = composeOnTurn(transcript, seam.onTurn)
  const prePass = recordPipelineTurns(seam.v9TurnDriver!, {
    handledBy: 'whitebox_prepass', onTurn: recordedOnTurn,
    onObserverError: note => { try { seam.storage.event(runRef.id, 'v9.option7.transcript_error', note.slice(0, 300), {}) } catch { /* ignore */ } },
  })
  // Engine turn numbers continue after the pre-pass turns so the worker's `turnsUsed` stays monotone.
  const onTurn: Option7EngineDeps['onTurn'] = recordedOnTurn && (record => recordedOnTurn({ ...record, turnsExecuted: record.turnsExecuted + prePass.turns() }))
  let precomputedAuthXRay: AuthXRayReport | null = null
  if (repoDir && !seam.signal?.aborted) {
    try {
      const knownLivePaths = routes.map(r => r.pathTemplate)
      precomputedAuthXRay = analyzeRepoAuthXRay(repoDir, knownLivePaths.length > 0 ? { knownLivePaths } : {})
    } catch { precomputedAuthXRay = null }
  }
  if (seed?.only && precomputedAuthXRay) precomputedAuthXRay = scopeAuthXRayToSeedSurface(precomputedAuthXRay, seed)
  const runtimeServerActions = seam.runtimeServerActions ?? loadRuntimeServerActionsFromStorage(seam.storage, runRef.id)
  let plannedHypotheses: readonly CodeAuditHypothesis[] = []
  let plannedWorkflowPlans: readonly WorkflowPlan[] = []
  let plannedObligations: readonly DataAccessObligation[] = []
  let deferredScaResults: Promise<readonly ScaCorrelationResult[]> | undefined
  // v11 no-waterfall: with the Lead Market on, the 5 multi-lens hunters are the single LLM white-box path and stream leads
  // beside live verification, so the pre-pass is $0-LLM (seconds) and never awaits a multi-turn planner ahead of the matrix
  // sweep. Only the test-composed classic flow (`leadMarketEnabled: false`, no streaming hunters) keeps the inline planner.
  const llmAudit = seam.leadMarketEnabled !== false ? 'hunters' as const : 'inline' as const
  if (repoDir && seam.v9RunCodeAudit) {
    await runCappedV9CodeAudit(seam, runRef.id)
  } else if (repoDir && seam.codeAuditHypotheses === undefined && !seam.signal?.aborted) {
    const wbPlan = await runNativeWhiteBoxPlan(
      seam, runRef.id, repoDir, precomputedAuthXRay,
      resolveAllowedOriginsForPlan(seam, routes), resolveAllowedPersonasForPlan(seam, principals), routes,
      runtimeServerActions, prePass.driver, llmAudit,
    )
    plannedHypotheses = wbPlan.hypotheses
    plannedWorkflowPlans = wbPlan.workflowPlans
    plannedObligations = wbPlan.obligations
    deferredScaResults = wbPlan.deferredScaResults
  }
  const storedHypotheses = seam.codeAuditHypotheses === undefined ? loadCodeAuditHypothesesFromStorage(seam.storage, runRef.id) : []
  const codeAuditHypotheses = [...(seed?.hypotheses ?? []), ...(seam.codeAuditHypotheses ?? [...plannedHypotheses, ...storedHypotheses])]
  const workflowPlans = seam.workflowPlans ?? plannedWorkflowPlans
  const dataAccessObligations = seam.dataAccessObligations ?? plannedObligations
  const runBudget = resolveV9RunBudget(seam, runRef.id, startedAt)
  const shouldStop = composeV9ShouldStop(seam)
  const ownsCatalog = !seam.wireCatalog
  const personaLedger = seam.personaLedger ?? new PersonaObjectLedger({ principals })
  const wireCatalog = seam.wireCatalog ?? new WireTemplateCatalog()
  if (!seam.personaLedger) hydratePersonaLedgerFromStorage(personaLedger, seam.storage, runRef.id)
  if (ownsCatalog) {
    registerRunWireCatalog(runRef.id, wireCatalog)
    wireCatalog.onRecord(ex => { personaLedger.hydrateFromWireExemplars([ex]) })
  }
  // Live Persona World State: the coordinator re-renders it every turn, so IDs / wire templates / canaries discovered
  // mid-run (Phase 0 backfill, http_send captures) reach later investigator + specialist prompts, not a pre-run snapshot.
  const worldStateOrigins = resolveAllowedOriginsForPlan(seam, routes)
  const renderWorldState = (): string => renderPersonaWorldState({ personaLedger, wireCatalog, allowedOrigins: worldStateOrigins })
  const initialWorldState = renderWorldState()
  let engineLive = true
  if (deferredScaResults) injectDeferredScaResults(seam, runRef.id, deferredScaResults, () => engineLive)
  try {
    const result = await runOption7V9Engine({
      runId: runRef.id,
      routes,
      ...runBudget,
      ...deepRunMaxAssets(seam, routes, runBudget, codeAuditHypotheses.length),
      ...(seam.v9OracleHandlers ? { oracleHandlers: seam.v9OracleHandlers } : {}),
      ...(seam.hasReasoningPool !== undefined ? { hasReasoningPool: seam.hasReasoningPool } : {}),
      ...(seam.leadMarketEnabled !== undefined ? { leadMarketEnabled: seam.leadMarketEnabled } : {}),
      ...(seam.matrixSweepEnabled !== undefined ? { matrixSweepEnabled: seam.matrixSweepEnabled } : {}),
      ...(seam.worldBuilderEnabled !== undefined ? { worldBuilderEnabled: seam.worldBuilderEnabled } : {}),
      ...(seam.onMatrixConfirmed ? { onMatrixConfirmed: seam.onMatrixConfirmed } : {}),
      ...(seam.policyLeads?.length ? { policyLeads: seam.policyLeads } : {}),
      ...(seam.sdlOperations?.length ? { sdlOperations: seam.sdlOperations } : {}),
      onEvent: seam.onEvent ?? ((kind, message, detail) => { try { seam.storage.event(runRef.id, kind, message, detail) } catch { /* ignore */ } }),
      ...(seam.allowedOrigins !== undefined ? { allowedOrigins: seam.allowedOrigins } : {}),
      ...(seam.assetConcurrency !== undefined ? { assetConcurrency: seam.assetConcurrency } : {}),
      ...(seam.maxTurnsPerBranch !== undefined ? { maxTurnsPerBranch: seam.maxTurnsPerBranch } : {}),
      ...(seam.storage.client ? { frontierStore: { db: seam.storage.client, runId: runRef.id } } : {}), // C7/C12: durable asset frontier on the run's SQLite handle (Lead Market + asset-owner paths)
      principals,
      ...(seam.principalScopePolicy !== undefined ? { principalScopePolicy: seam.principalScopePolicy } : {}),
      ...(seam.edgeProtectedOrigins?.length ? { edgeProtectedOrigins: seam.edgeProtectedOrigins } : {}),
      wireCatalog,
      personaLedger,
      ...(precomputedAuthXRay ? { precomputedAuthXRay } : {}),
      ...(codeAuditHypotheses.length > 0 ? { codeAuditHypotheses } : {}),
      ...(workflowPlans.length > 0 ? { workflowPlans } : {}),
      ...(dataAccessObligations.length > 0 ? { dataAccessObligations } : {}),
      ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
      transport: seam.v9Transport!,
      ...(seam.v9RaceTransport ? { raceTransport: seam.v9RaceTransport } : {}),
      verifier: seam.v9Verifier!,
      ...(seam.v9CorroboratedVerifier ? { corroboratedVerifier: seam.v9CorroboratedVerifier } : {}),
      turnDriver: seam.v9TurnDriver!,
      initialWorldState,
      renderWorldState,
      ...(repoDir !== null ? { repoDir } : {}),
      ...(repoDir !== null && seam.repoBash ? { repoBash: seam.repoBash } : {}),
      ...(seam.browser ? { browser: seam.browser } : {}),
      ...(seam.signal !== undefined ? { signal: seam.signal } : {}),
      ...(shouldStop !== undefined ? { shouldStop } : {}),
      ...(seam.onFact !== undefined ? { onFact: seam.onFact } : {}),
      ...(onTurn ? { onTurn } : {}),
    })
    return { result, codeAuditHypothesesCount: codeAuditHypotheses.length }
  } finally {
    engineLive = false
    if (ownsCatalog) unregisterRunWireCatalog(runRef.id)
  }
}
