/**
 * C17 Swarm Coordinator Production Entrypoint (`runOption7V9Engine`).
 *
 * Replaces the retired v9–v11 waterfall (`LeadMarket`, `specialist-auditors`, `multi-lens-hunters`,
 * `flash-world-seeder`, `world-escrow`, `startup-lanes`, `option7-c12-runtime`, `asset-triage`) with
 * ONE zero-waterfall `SwarmCoordinator` + `SwarmBlackboard` + read-only `AppKnowledgeIndex` + pooled
 * `run_sandbox_script` + single `verify_finding`. The `$0`-LLM Autorize + matrix-sweep stage runs ONCE inside
 * `RunSession`; agentic runs stream it CONCURRENTLY with the T=0 swarm (C27 W1, `async-pre-swarm-handoff.ts`): Tier-0
 * units ride the swarm unit stream, confirmed outcomes fan out Sibling-Sweeps live, and the engine settles the stage
 * before returning. A frozen handoff (`deps.preSwarm`) still seeds the board and Tier-0 units when supplied.
 */
import { createHash } from 'node:crypto'
import type { HostFactLog } from '../host-fact-log.ts'
import { createHostFactLog } from '../verify/compiler/trace-to-kernel.ts'
import type { MatrixTenancyCorroborationOutcome } from '../verify/inline/matrix-tenancy-corroborator.ts'
import {
  APP_KNOWLEDGE_BRIEFING_MAX_CHARS,
  resolveSwarmTurnWindow,
  resolveV9GlobalTurnBudget,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../run-safety-budgets.ts'
import type { SwarmTurnWindowInput } from '../core/budgets/run-safety-budgets-workload.ts'

/** The swarm's global turn ceiling: ONE derivation for the v9 turn driver and the coordinator's CAM pool share. */
export function resolveSwarmGlobalTurnCeiling(input: SwarmTurnWindowInput & { readonly budgetUsd?: number }) {
  const window = resolveSwarmTurnWindow(input)
  const usd = input.budgetUsd !== undefined ? { budgetUsd: input.budgetUsd } : {}
  return { window, maxTurns: resolveV9GlobalTurnBudget({ maxDurationMs: window.windowMs, ...usd }).maxTurns }
}
import {
  buildAppKnowledgeIndex,
  type AppKnowledgeIndex,
  type AppKnowledgeStaticSurface,
} from './app-knowledge-index.ts'
import { ArmedExchangeIndex } from './armed-exchange-index.ts'
import { asyncPreSwarmOf, settleAsyncPreSwarm } from './async-pre-swarm-handoff.ts'
import { autorizeLiveWireAnomalies, capturedTrpcProtocolFrames } from './autorize-handoff.ts'
import { isAuthInfraRoute, type CapabilityUnlockEvent } from './capability-matrix-prober.ts'
import { ConfirmedEndpointLedger } from './confirmed-endpoint-ledger.ts'
import type { ContextMessage } from './context-fork.ts'
import type { CapabilityNodeRecord, CrownJewelAsset, SecurityInvariantKind } from './engine-types.ts'
import { EvidenceBus } from './evidence-bus.ts'
import { assistantOutputOf, isTextOnlySettle, markTextOnlySettle } from './live-transcript-writer.ts'
import { NegativeKnowledgeCache } from './negative-knowledge.ts'
import {
  bindingForTransport,
  extractMintedCandidates,
  type GridCapabilityTransport,
} from './option7-helpers.ts'
import {
  executeInvestigatorAction,
  isRunStopError,
  type ArmedExchangeRecord,
  type AuthXRayState,
  type Option7ToolContext,
  type Option7ToolCounts,
} from './option7-tools.ts'
import {
  normalizeApprovedOrigins,
  renderSwarmEnvironmentContext,
  replObservations,
  resolveAuthXRayState,
  summarizeAuthXRay,
} from './option7-session-context.ts'
import type { ProviderCircuitBreakerRouter } from './provider-circuit-breaker.ts'
import { ProxyGrid, type GridRoute, type PrincipalScopePolicy } from './proxy-grid.ts'
import { ResourceIsolationLedger } from './resource-isolation.ts'
import { runProviderCircuit } from './run-provider-circuit.ts'
import { routeModuleOf, SwarmBlackboard, type SwarmConfirmedFinding } from './swarm-blackboard.ts'
import { runSwarm, type SwarmTranscriptSink } from './swarm-coordinator.ts'
import { resolveSwarmRunProgress } from './swarm-wind-down.ts'
import {
  assertCodeAuditorToolSurface,
  codeAuditorToolNames,
  type CodeAuditorTurnDriver,
} from './code-auditor-worker.ts'
import { attachCodeAuditorRuntime } from './code-auditor-cam.ts'
import { createPolyglotCodeGraph, type CodeGraphPort } from '../discovery/graph/code-graph-port.ts'
import { guardPersonasFromPrincipals } from './swarm-unverified-guard.ts'
import {
  defaultSwarmContextBudget,
  turnUsageOf,
  type SwarmContextBudget,
  type SwarmToolOutcome,
  type SwarmWorkerTurnDriver,
  type TurnTerminationReason,
} from './swarm-worker.ts'
import {
  bumpToolCount,
  initialToolCounts,
  investigatorToolNames,
  malformedToolArgsSummary,
  parseToolSummary,
  VERDICT_TOOLS,
  type InvestigatorAction,
  type Option7ToolMixCounts,
} from './tools/index.ts'

import {
  attachRawCapture,
  getRawCapture,
  type ArmScopedPrincipalPolicy,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type EngineRaceBurstRequest,
  type NonProbeArm,
  type Option7ConfirmedFinding,
  type Option7EngineDeps,
  type Option7FactRecord,
  type Option7HttpTransport,
  type Option7RaceTransport,
  type Option7RunResult,
  type Option7TurnDriver,
  type Option7TurnRequest,
  type Option7Verifier,
  type Option7VerifyRequest,
  type Option7VerifyVerdict,
  type Option7Wave2Stats,
  type RawResponseCapture,
} from './option7-types.ts'

export { attachRawCapture, VERDICT_TOOLS }
export type {
  ArmScopedPrincipalPolicy,
  EngineHttpRequest,
  EngineHttpResponse,
  EngineRaceBurstRequest,
  InvestigatorAction,
  NonProbeArm,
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
  RawResponseCapture,
}

/** Why a turn returned no actions without being served: a run stop, or a request-scoped (stage) abort. */
export type Option7TurnTermination = TurnTerminationReason
const TERMINATED_TURNS = new WeakMap<readonly InvestigatorAction[], Option7TurnTermination>()

/** A fresh empty action list tagged as terminated, so callers never mistake a stop for an idle model turn. */
export function terminatedTurn(reason: Option7TurnTermination): readonly InvestigatorAction[] {
  const actions: readonly InvestigatorAction[] = Object.freeze([])
  TERMINATED_TURNS.set(actions, reason)
  return actions
}

/** Non-null when `actions` came from a turn the driver terminated (deadline / abort / budget / request abort). */
export function turnTerminationOf(
  actions: readonly InvestigatorAction[],
): Option7TurnTermination | null {
  return TERMINATED_TURNS.get(actions) ?? null
}

const valueDigest = (value: string): string =>
  `sha256:${createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12)}`

/**
 * C21 W1-B: the run session's ONE `SessionStaticSurface`, attached by the live seam (`buildV9LiveSeam`) to the run's own
 * `HostFactLog` (the per-run object that already flows seam -> engine deps), so the knowledge index, the Tier-0 `hyp/*`
 * units and the REPL catalog read the session's route IR + sink hypotheses instead of re-walking the repo. Weakly held:
 * the surface lives exactly as long as the run's fact log (no run-keyed module state, no disposer).
 */
const sessionStaticSurfaces = new WeakMap<HostFactLog, AppKnowledgeStaticSurface>()

/** Attach a run session's static surface to the run's fact log (the engine of that run reads it at index build). */
export function attachSessionStaticSurface(factLog: HostFactLog, surface: AppKnowledgeStaticSurface): void {
  sessionStaticSurfaces.set(factLog, surface)
}

/** C22: the run's pool-resolved `SwarmContextBudget`, attached by `buildV9LiveSeam` through the same fact-log channel. */
const sessionContextBudgets = new WeakMap<HostFactLog, SwarmContextBudget>()

export function attachSessionContextBudget(factLog: HostFactLog, budget: SwarmContextBudget): void {
  sessionContextBudgets.set(factLog, budget)
}

/** Run the C17 Swarm + Unified `verify_finding` engine over the pre-swarm `$0` Autorize / matrix-sweep handoff. */
export const runOption7V9Engine = (deps: Option7EngineDeps): Promise<Option7RunResult> =>
  new SwarmEngineSession(deps).run()

class SwarmEngineSession implements Option7ToolContext {
  readonly deps: Option7EngineDeps
  readonly now: () => number
  readonly bus: EvidenceBus
  readonly grid: ProxyGrid
  readonly factLog: HostFactLog
  readonly ledger = new ResourceIsolationLedger()
  readonly circuit: ProviderCircuitBreakerRouter
  readonly allowedOrigins: readonly string[]
  readonly vault = new Map<string, { value: string; transport: GridCapabilityTransport }>()
  readonly exchanges: ArmedExchangeRecord[] = []
  readonly capabilityNodes: CapabilityNodeRecord[] = []
  readonly scriptRunExchanges: Map<string, readonly string[]>
  readonly confirmed: Option7ConfirmedFinding[] = []
  readonly notes: string[] = []
  readonly confirmedEndpoints = new ConfirmedEndpointLedger()
  readonly contextBudget: SwarmContextBudget
  readonly toolResultBytes: number
  readonly counts: Option7ToolCounts = {
    forksCreated: 0,
    prefixCachePreservedCount: 0,
    negativeCacheHits: 0,
    capabilityUnlocks: 0,
    raceBurstsExecuted: 0,
    autoCompiledDrafts: 0,
    policyDenials: 0,
    turnsExecuted: 0,
  }
  private readonly toolCounts = initialToolCounts()
  private readonly activeToolNames: readonly string[]
  /** A white-box repository root is attached (source tools on): the streaming Code Auditor runs beside the swarm. */
  private readonly whiteBox: boolean
  private readonly succeededGets = new Map<string, Map<string, { status: number; exchangeId: string }>>()
  private readonly mintedValues = new Set<string>()
  /** O(1) `exchangeId` / `hostExchangeId` index beside the append-only `exchanges` log (no per-call linear scans). */
  readonly exchangeIndex = new ArmedExchangeIndex()
  private authXRayState: AuthXRayState = { report: null, brief: '', error: undefined }
  private liveRoutes: readonly GridRoute[] = []
  /** Session route + guard IR (`read_call_chain` guard bodies / sibling table). */
  routeGuards?: Option7ToolContext['routeGuards']
  private exchangeSeq = 0
  private capabilitySeq = 0

  constructor(deps: Option7EngineDeps) {
    this.deps = deps
    this.now = deps.now ?? (() => Date.now())
    if (
      deps.negativeCache !== undefined &&
      deps.negativeCache !== null &&
      !(deps.negativeCache instanceof NegativeKnowledgeCache)
    ) {
      throw new TypeError('Option 7 deps.negativeCache must be a NegativeKnowledgeCache instance.')
    }
    this.allowedOrigins = normalizeApprovedOrigins(deps)
    this.factLog = deps.factLog ?? createHostFactLog()
    this.contextBudget = sessionContextBudgets.get(this.factLog) ?? defaultSwarmContextBudget()
    this.toolResultBytes = this.contextBudget.toolResultBytes
    this.scriptRunExchanges = deps.scriptRunExchanges ?? new Map()
    const source = typeof deps.repoDir === 'string' && deps.repoDir.trim().length > 0
    this.whiteBox = source
    const oracle = deps.oracleHandlers
    this.activeToolNames = investigatorToolNames({
      source,
      repo_bash: source && Boolean(deps.repoBash),
      oracle_host: Boolean(oracle),
      code_graph: source && Boolean(oracle?.codeGraph),
      sandbox_repl: Boolean(deps.sandboxReplPool),
    })
    this.bus = new EvidenceBus({ runId: deps.runId })
    this.grid = new ProxyGrid({ runId: deps.runId })
    this.circuit = runProviderCircuit(deps.runId, { now: this.now }) // the run-shared circuit the live turn driver records into
    if (typeof deps.turnDriver !== 'function') {
      throw new TypeError('runOption7V9Engine requires a turnDriver (no silent fallback).')
    }
  }

  async run(): Promise<Option7RunResult> {
    const asyncPreSwarm = asyncPreSwarmOf(this.factLog)
    try {
      this.seedGrid()
      this.authXRayState = resolveAuthXRayState(this.deps)
      this.liveRoutes = this.deps.routes
      const preSwarm = this.deps.preSwarm ?? null
      const dossiers = preSwarm?.autorizeDossiers ?? []
      this.confirmedEndpoints.setKnownRoutes(this.liveRoutes)
      const preConfirmed = (preSwarm?.confirmed ?? []).map(c => this.ingestPreSwarmConfirmed(c.outcome, c.findingId))

      // C17-E9: build read-only AppKnowledgeIndex (never pushes unverified static tickets onto a queue) over the run
      // session's static surface (route IR, sink hypotheses, every static `'use server'` export): no repo re-walk.
      const staticSurface = sessionStaticSurfaces.get(this.factLog) ?? null
      if (staticSurface) this.routeGuards = staticSurface.routeIr
      const knowledge = buildAppKnowledgeIndex({
        routes: this.liveRoutes,
        authXRay: this.authXRayState.report,
        ...(this.deps.dataAccessObligations ? { obligations: this.deps.dataAccessObligations } : {}),
        ...(this.deps.policyLeads ? { policyLeads: this.deps.policyLeads } : {}),
        ...(this.deps.sdlOperations ? { sdlOperations: this.deps.sdlOperations } : {}),
        ...(this.deps.runtimeServerActions ? { serverActions: this.deps.runtimeServerActions } : {}),
        // Static App Router route handlers + page-bound `'use server'` actions (paired with live ids by export name).
        staticSurface,
        // Turn-1 parity with `--no-llm`: the sweep's tenant-header planner merges ledger-observed names, and the kernel
        // binds the session's full host role premises (not only the missing-guard leads).
        ...(this.deps.personaLedger
          ? { observedTenantHeaders: this.deps.personaLedger.listTenantHeaders().map(h => h.headerName) }
          : {}),
        hostRolePremises: this.deps.hostRolePremises,
        // The frozen prefix fits the pool's window (never above the physical briefing ceiling).
        maxMapChars: Math.min(this.contextBudget.promptPrefixChars, APP_KNOWLEDGE_BRIEFING_MAX_CHARS),
        onPromptBudget: ev =>
          this.deps.onEvent?.('swarm.prompt_budget.allocated', `Prompt budget allocated (${ev.surface})`, { ...ev }),
      })
      this.deps.onEvent?.('swarm.knowledge_index.built', `AppKnowledgeIndex built (${knowledge.entries.length} entries)`, {
        entries: knowledge.entries.length,
        byKind: knowledge.stats.byKind,
        origins: knowledge.stats.origins,
        staticActionsCount: knowledge.stats.staticActionsCount,
        sessionStaticSurface: staticSurface !== null,
        briefingChars: knowledge.briefingStats.chars,
        mapChars: knowledge.architectureMap.length,
      })

      const blackboard = new SwarmBlackboard()
      // The pre-swarm sweep's anomalies are status-free host observations (unconfirmed Autorize dossiers ride as Tier-0
      // `autorize/*` units with their structured replay arms, never as a prose note).
      for (const anomaly of preSwarm?.matrixSweep?.anomalies ?? []) {
        blackboard.ingestObservation({
          source: 'matrix_sweep',
          origin: anomaly.origin,
          method: anomaly.method,
          pathTemplate: anomaly.slot.request.pathTemplate,
        })
      }

      let durableTurns = 0
      const transcript: SwarmTranscriptSink = {
        recordTurn: record => {
          durableTurns += 1
          this.counts.turnsExecuted = durableTurns
          this.deps.onTurn?.({ ...record, turnsExecuted: durableTurns })
        },
        flush: async () => undefined,
        turnsWritten: () => durableTurns,
      }

      const envContext = renderSwarmEnvironmentContext({
        allowedOrigins: this.allowedOrigins, liveRoutes: this.liveRoutes, authXRay: this.authXRayState.report,
        principals: this.deps.principals, allowedPrincipalIds: this.allowedPrincipalIds(),
        personaLedger: this.deps.personaLedger, wireCatalog: this.deps.wireCatalog,
        capturedAnomalies: autorizeLiveWireAnomalies(dossiers),
        ...(this.deps.capturedWireVault ? { capturedTrpcFrames: capturedTrpcProtocolFrames(this.deps.capturedWireVault) } : {}),
      })
      const swarmAsset: CrownJewelAsset = {
        assetId: 'asset_swarm',
        category: 'swarm',
        title: 'C17 Autonomous Flash Swarm',
        origins: [...this.allowedOrigins],
        routes: [...this.liveRoutes],
        principals: [...this.deps.principals],
        invariants: [],
        crossServiceSecretFlows: [],
        ...(this.deps.codeAuditHypotheses ? { codeAuditHypotheses: this.deps.codeAuditHypotheses } : {}),
        asymmetryCount: this.authXRayState.report?.asymmetries.length ?? 0,
        score: 100,
      }

      // One driver adapter per tool surface: hunters on the tactical pool; the read-only Code Auditor on the reasoning
      // pool (the live driver falls back to the tactical pool when no reasoning profile is configured).
      const turnDriverFor = (role: 'tactical' | 'reasoning', toolNames: readonly string[]): CodeAuditorTurnDriver => async req => {
        const messages: ContextMessage[] = [{ role: 'system', content: req.system }, ...req.messages]
        const actions = await this.deps.turnDriver({
          asset: swarmAsset,
          branchId: req.workerId,
          turn: req.turn,
          messages,
          toolNames,
          role,
          ...(req.signal ? { signal: req.signal } : {}),
          ...(req.shardOps !== undefined ? { shardOps: req.shardOps } : {}),
        })
        // A deadline / abort / budget stop is never an idle model turn: surface it so the swarm stops pumping.
        const termination =
          turnTerminationOf(actions) ??
          (actions.length === 0 ? this.runStopReason(req.signal) : null)
        if (termination !== null) return { actions: [], terminated: termination }
        const out = assistantOutputOf(actions)
        const usage = turnUsageOf(actions)
        return {
          // The text-only settle brand is object identity (WeakSet): re-brand the clone or the swarm's nudge never fires.
          actions: actions.map(a => (isTextOnlySettle(a) ? markTextOnlySettle({ ...a }) : { ...a })),
          ...(usage ? { usage } : {}),
          ...(out?.text ? { text: out.text } : {}),
          ...(out?.thinking ? { thinking: out.thinking } : {}),
        }
      }
      const driver: SwarmWorkerTurnDriver = turnDriverFor('tactical', this.activeToolNames)

      const executeTool = async (
        workerId: string,
        action: { readonly tool: string; readonly callId?: string; readonly [arg: string]: unknown },
      ): Promise<SwarmToolOutcome> => {
        const malformed = malformedToolArgsSummary(action)
        if (malformed !== undefined) return { result: malformed }
        bumpToolCount(this.toolCounts, action.tool)
        const result = await executeInvestigatorAction(
          this,
          workerId,
          swarmAsset,
          action as InvestigatorAction,
        )
        const parsed = parseToolSummary(result)
        // Live REPL discoveries enrich the shared blackboard for peer hunters (host-recorded exchanges only).
        if (action.tool === 'run_sandbox_script' && typeof parsed?.scriptRunId === 'string') {
          const ids = this.scriptRunExchanges.get(parsed.scriptRunId) ?? []
          const observations = ids.length > 0 ? replObservations(this.factLog, ids) : []
          if (observations.length > 0) {
            this.deps.onEvent?.('swarm.repl.blackboard_observations', `REPL script shared ${observations.length} observation(s)`, {
              workerId, observations: observations.length,
              total: blackboard.observationCount('repl') + observations.length,
            })
            return { result, observations }
          }
          return { result }
        }
        if (action.tool === 'verify_finding' && parsed?.verified === true && typeof parsed.findingId === 'string') {
          return {
            result,
            confirmedFinding: {
              findingId: parsed.findingId,
              origin: String(parsed.origin ?? this.allowedOrigins[0] ?? ''),
              method: String(parsed.method ?? 'GET'),
              pathTemplate: String(parsed.path ?? '/'),
              oracle: String(parsed.oracleId ?? 'tenancy_canary'),
              summary: String(parsed.reason ?? 'kernel confirmed'),
            },
          }
        }
        if (action.tool === 'http_send' && parsed?.wireSent === true && typeof action.origin === 'string') {
          const path = typeof action.path === 'string' ? action.path : '/'
          return {
            result,
            observations: [
              {
                source: 'request_broker',
                origin: action.origin.toLowerCase(),
                method: typeof action.method === 'string' ? action.method.toUpperCase() : 'GET',
                pathTemplate: path.split('?')[0] ?? '/',
                ...(typeof parsed.status === 'number' ? { status: parsed.status } : {}),
              },
            ],
          }
        }
        return { result }
      }

      // Same window as the turn driver: the run duration (deadline - start) when known, so the CAM share never
      // exceeds the driver's global ceiling on short windows.
      const { deadlineMs, runStartedAtMs, budgetUsd } = this.deps
      const maxTotalTurns =
        this.deps.maxTotalTurns ??
        resolveSwarmGlobalTurnCeiling({
          ...(deadlineMs !== undefined && runStartedAtMs !== undefined
            ? { maxDurationMs: deadlineMs - runStartedAtMs }
            : {}),
          deadlineMs: deadlineMs ?? this.now(),
          nowMs: runStartedAtMs ?? this.now(),
          ...(budgetUsd !== undefined ? { budgetUsd } : {}),
        }).maxTurns
      const poolMax = Math.min(
        RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency,
        Math.max(1, this.deps.assetConcurrency ?? 8),
      )
      const poolMin = Math.min(poolMax, Math.max(1, Math.min(8, poolMax)))

      const swarmRun = runSwarm({
        runId: this.deps.runId,
        origins: this.allowedOrigins,
        routes: this.liveRoutes,
        knowledge,
        driver,
        executeTool,
        transcript,
        blackboard,
        codeAuditor: this.codeAuditorLaunch(turnDriverFor, knowledge, poolMax, maxTotalTurns),
        autorizeDossiers: dossiers,
        preConfirmed,
        breaker: this.deps.hostBreaker ?? null,
        isRunStop: err => isRunStopError(this, err),
        runProgress: () => resolveSwarmRunProgress({
          nowMs: this.now(), runStartedAtMs: this.deps.runStartedAtMs, deadlineMs: this.deps.deadlineMs,
          budgetUsd: this.deps.budgetUsd, spentUsd: this.deps.spentUsd?.(),
        }),
        hunterPoolMin: poolMin,
        hunterPoolMax: poolMax,
        maxTotalTurns,
        // No per-worker turn cliff: complete() / stall / the global budget govern (explicit overrides only).
        ...(this.deps.maxTurnsPerBranch !== undefined ? { maxTurnsPerWorker: this.deps.maxTurnsPerBranch } : {}),
        environmentContext: envContext,
        personas: guardPersonasFromPrincipals(this.deps.principals),
        contextBudget: this.contextBudget,
        ...(this.deps.signal ? { signal: this.deps.signal } : {}),
        onEvent: (kind, detail) =>
          this.deps.onEvent?.(kind, `Swarm event ${kind}`, { ...detail }),
      })
      // The swarm launched synchronously at T=0: concurrent pre-swarm confirmations fan out Sibling-Sweeps live.
      const liveIngested = new Set<MatrixTenancyCorroborationOutcome>()
      const stopConfirmed = asyncPreSwarm?.subscribeConfirmed(c => {
        liveIngested.add(c.outcome)
        blackboard.recordConfirmedFinding(this.ingestPreSwarmConfirmed(c.outcome, c.findingId))
      })
      const swarm = await swarmRun.finally(() => stopConfirmed?.())
      const settled = asyncPreSwarm
        ? await settleAsyncPreSwarm(asyncPreSwarm, this.deps.hostBreaker ?? null, (kind, message, detail) =>
            this.deps.onEvent?.(kind, message, detail),
          )
        : null
      for (const c of settled?.handoff?.confirmed ?? [])
        if (!liveIngested.has(c.outcome)) this.ingestPreSwarmConfirmed(c.outcome, c.findingId)
      const matrixSweep = preSwarm?.matrixSweep ?? settled?.handoff?.matrixSweep ?? null

      const assets: CrownJewelAsset[] =
        this.allowedOrigins.length > 0
          ? this.allowedOrigins.map((origin, idx) => ({
              ...swarmAsset,
              assetId: `asset_origin_${idx + 1}`,
              title: `Origin ${origin}`,
              origins: [origin],
              routes: this.liveRoutes.filter(r => r.origin.toLowerCase() === origin),
            }))
          : [swarmAsset]

      return {
        runId: this.deps.runId,
        assets,
        forksCreated: swarm.siblingSweepsSpawned,
        prefixCachePreservedCount: this.counts.prefixCachePreservedCount,
        negativeCacheHits: this.counts.negativeCacheHits,
        capabilityUnlocks: this.counts.capabilityUnlocks,
        raceBurstsExecuted: this.counts.raceBurstsExecuted,
        autoCompiledDrafts: this.counts.autoCompiledDrafts,
        confirmedFindings: [...this.confirmed],
        policyDenials: this.counts.policyDenials,
        toolCounts: { ...this.toolCounts },
        authXRaySummary: summarizeAuthXRay(this.authXRayState),
        circuitBreakerSnapshot: this.circuit.getSnapshot(),
        busStats: this.bus.getStats(),
        turnsExecuted: swarm.turnsUsed,
        notes: [...this.notes],
        ...(matrixSweep ? { matrixSweep } : {}),
        swarm,
      }
    } finally {
      // A failed swarm still never returns ahead of the concurrent stage (the session closes right after).
      await asyncPreSwarm?.settled()
      this.deps.oracleHandlers?.codeGraph?.dispose()
    }
  }

  /**
   * One kernel-confirmed pre-swarm outcome (already persisted by `RunSession`) onto the engine ledgers + evidence bus;
   * returns the blackboard finding whose Sibling-Sweep fan-out the swarm launches.
   */
  private ingestPreSwarmConfirmed(
    outcome: MatrixTenancyCorroborationOutcome,
    persistedId: string | null,
  ): SwarmConfirmedFinding {
    const findingId = persistedId ?? `mxs_${this.confirmed.length + 1}`
    const invariantKind: SecurityInvariantKind =
      outcome.oracleId === 'tenancy_canary' ? 'tenant_isolation' : 'privilege_boundary'
    this.confirmedEndpoints.record({
      findingId, origin: outcome.origin, method: outcome.method, path: outcome.path,
      ...(outcome.verdict?.operationKey ? { operationKey: outcome.verdict.operationKey } : {}),
      oracleId: outcome.oracleId, vulnClass: outcome.vulnClass, invariantKind, source: 'matrix_sweep',
    })
    if (!this.confirmed.some(f => f.findingId === findingId)) {
      this.confirmed.push({
        findingId, assetId: 'asset_matrix_sweep', invariantKind, principalId: 'host_verified',
        draftId: `matrix_${outcome.oracleId}`, summary: outcome.title,
        terminal: { origin: outcome.origin, method: outcome.method, path: outcome.path, impactTier: 'matrix_kernel_confirmed' },
        verifierReason: outcome.reason,
      })
      this.bus.publish({
        kind: 'invariant_falsified', assetId: 'asset_matrix_sweep', invariantKind, principalId: 'host_verified',
        findingId, draftId: `matrix_${outcome.oracleId}`, summary: outcome.reason,
      })
    }
    return {
      findingId, origin: outcome.origin, method: outcome.method, pathTemplate: outcome.path,
      oracle: outcome.oracleId, summary: outcome.title, workerId: 'pre_swarm',
    }
  }

  /**
   * White-box only: the Code Auditor launch on THE single resolved surface (`emit_blueprint` unconditional, `code_graph`
   * when the run has a code graph), asserted complete so no auditor tool is ever dropped silently. The CAM run ports
   * (raw reasoning driver, Gate-B skeptic on a tool-less reasoning turn, on-demand Next-Action page fetch, lazy code
   * graph for Tier-D variants, USD / wall-clock budgets) attach to the run's knowledge index.
   */
  private codeAuditorLaunch(
    turnDriverFor: (role: 'reasoning', toolNames: readonly string[]) => CodeAuditorTurnDriver,
    knowledge: AppKnowledgeIndex,
    poolCap: number,
    maxTotalTurns: number,
  ): { driver: CodeAuditorTurnDriver; toolNames: readonly string[] } | null {
    if (!this.whiteBox) return null
    const toolNames = assertCodeAuditorToolSurface(
      codeAuditorToolNames({ code_graph: this.activeToolNames.includes('code_graph') }),
    )
    const driver = turnDriverFor('reasoning', toolNames)
    const repoDir = typeof this.deps.repoDir === 'string' ? this.deps.repoDir.trim() : ''
    const oneShot = turnDriverFor('reasoning', [])
    let skepticSeq = 0
    let graph: CodeGraphPort | undefined
    attachCodeAuditorRuntime(knowledge, {
      repoDir,
      driver,
      poolCap,
      maxTotalTurns,
      skeptic: {
        complete: async req => {
          const user: ContextMessage = { role: 'user', content: req.user }
          const res = await oneShot({ workerId: `code_auditor-skeptic-${++skepticSeq}`, turn: 1, system: req.system,
            messages: [user], signal: req.signal })
          if (res.terminated !== undefined) throw new Error(`skeptic turn terminated (${res.terminated})`)
          return { text: res.text ?? '' }
        },
      },
      fetchText: async (url, limits) => {
        const target = new URL(url)
        const principalId = this.allowedPrincipalIds()[0]
        if (!this.allowedOrigins.includes(target.origin.toLowerCase()) || !principalId) return undefined
        const res = await this.deps.transport({ origin: target.origin.toLowerCase(), method: 'GET',
          path: `${target.pathname}${target.search}`, headers: {}, principalId })
        return { status: res.status, text: (res.bodyText ?? '').slice(0, limits.maxBytes) }
      },
      codeGraph: () => (repoDir ? (graph ??= createPolyglotCodeGraph(repoDir)) : undefined),
      ...(this.deps.budgetUsd !== undefined ? { runBudgetUsd: this.deps.budgetUsd } : {}),
      ...(this.deps.spentUsd ? { spentUsd: this.deps.spentUsd } : {}),
      ...(this.deps.deadlineMs !== undefined ? { deadlineAt: this.deps.deadlineMs } : {}),
    })
    return { driver, toolNames }
  }

  /** Run-level stop (abort / deadline / budget) behind an empty turn; `request_aborted` for a stage-scoped abort. */
  private runStopReason(requestSignal?: AbortSignal): Option7TurnTermination | null {
    const stop = this.deps.shouldStop?.() ?? null
    if (stop === 'budget_exhausted' || stop === 'timed_out') return stop
    if (stop !== null || this.deps.signal?.aborted) return 'aborted'
    if (this.deps.deadlineMs !== undefined && this.now() >= this.deps.deadlineMs) return 'timed_out'
    return requestSignal?.aborted ? 'request_aborted' : null
  }

  private seedGrid(): void {
    for (const p of this.deps.principals) this.grid.registerPrincipal(p)
    for (const r of this.deps.routes) {
      const route: GridRoute = { ...r, isAuthInfra: r.isAuthInfra || isAuthInfraRoute(r) }
      this.grid.upsertRoute(route)
    }
  }

  principalPolicy(): PrincipalScopePolicy | readonly string[] {
    return this.deps.principalScopePolicy ?? this.deps.principals.map(p => p.id)
  }

  allowedPrincipalIds(): readonly string[] {
    const pol = this.principalPolicy()
    return Array.isArray(pol) ? pol : (pol as PrincipalScopePolicy).allowedPrincipalIds
  }

  checkDuplicateGet(origin: string, dedupKey: string): { status: number; exchangeId: string } | undefined {
    return this.succeededGets.get(origin)?.get(dedupKey)
  }

  recordSucceededGet(origin: string, dedupKey: string, entry: { status: number; exchangeId: string }): void {
    let bucket = this.succeededGets.get(origin)
    if (!bucket) {
      bucket = new Map()
      this.succeededGets.set(origin, bucket)
    }
    bucket.set(dedupKey, entry)
  }

  invalidateOriginGets(origin: string): void {
    this.succeededGets.delete(origin)
  }

  capabilityHeaders(capabilityId: string | undefined): Record<string, string> {
    if (!capabilityId) return {}
    const entry = this.vault.get(capabilityId)
    if (!entry) return {}
    if (entry.transport.kind === 'bearer') return { Authorization: `Bearer ${entry.value}` }
    if (entry.transport.kind === 'cookie') return { Cookie: entry.value }
    if (entry.transport.kind === 'header') {
      return { [entry.transport.headerName ?? 'x-api-key']: entry.value }
    }
    return {}
  }

  rawCapture(response: EngineHttpResponse): RawResponseCapture | undefined {
    return getRawCapture(response)
  }

  recordExchange(input: Parameters<Option7ToolContext['recordExchange']>[0]): string {
    const seq = ++this.exchangeSeq
    const rawHostId = typeof input.hostExchangeId === 'string' ? input.hostExchangeId.trim() : ''
    const exchangeId = rawHostId && !this.exchangeIndex.has(rawHostId) ? rawHostId : `ex_${seq}`
    const rec: ArmedExchangeRecord = {
      exchangeId,
      ...(rawHostId ? { hostExchangeId: rawHostId } : {}),
      seq,
      timestamp: this.now(),
      origin: input.origin,
      method: input.method,
      path: input.path,
      status: input.status,
      ...(input.query ? { query: input.query } : {}),
      ...(input.headers ? { headers: input.headers } : {}),
      ...(input.body !== undefined ? { body: input.body } : {}),
      ...(input.principalId ? { personaId: input.principalId } : {}),
      ...(input.arm ? { arm: input.arm } : { arm: 'probe' }),
      ...(input.consumedCapabilities ? { consumedCapabilities: input.consumedCapabilities } : {}),
      ...(input.mintedCapabilities ? { mintedCapabilities: input.mintedCapabilities } : {}),
      ...(input.derivedCryptoBindings ? { derivedCryptoBindings: [...input.derivedCryptoBindings] } : {}),
      ...(input.responseJson !== undefined ? { responseJson: input.responseJson } : {}),
      ...(input.isRaceBurst ? { isRaceBurst: true } : {}),
      ...(input.responseHeaders ? { responseHeaders: input.responseHeaders } : {}),
      ...(input.responseBody !== undefined ? { responseBody: input.responseBody } : {}),
    }
    this.exchanges.push(rec)
    this.exchangeIndex.add(rec)
    return exchangeId
  }

  detectMintedCapabilities(
    response: EngineHttpResponse,
    origin: string,
    principalId: string,
    exchangeId: string,
  ): string[] {
    const raw = this.rawCapture(response)
    const body = raw?.body ?? response.bodyText ?? ''
    const headers = raw?.headers ?? response.headers ?? {}
    const candidates = extractMintedCandidates({
      status: response.status,
      bodyText: body,
      headers,
    })
    const minted: string[] = []
    for (const c of candidates) {
      if (this.mintedValues.has(c.value)) continue
      this.mintedValues.add(c.value)
      const capabilityId = `cap${++this.capabilitySeq}`
      this.vault.set(capabilityId, { value: c.value, transport: c.transport })
      const gridKind =
        c.kind === 'signing_key'
          ? 'signing_key'
          : c.kind === 'api_key'
            ? 'api_key'
            : c.transport.kind === 'header'
              ? 'header_token'
              : 'session'
      this.grid.recordCapability(
        {
          id: capabilityId,
          kind: gridKind,
          transport: c.transport,
          mintedOrigin: origin,
          mintedByExchangeId: exchangeId,
          parentExchangeIds: [],
          ownerPrincipalId: principalId,
          valueDigest: valueDigest(c.value),
        },
        c.value,
      )
      this.capabilityNodes.push({
        capabilityId,
        handle: `cap:${capabilityId}`,
        kind: c.kind,
        mintedByExchangeId: exchangeId,
        bindingLocation: bindingForTransport(c.transport),
        ...(c.source ? { sourceSelector: c.source } : {}),
      })
      minted.push(capabilityId)
    }
    return minted
  }

  publishUnlocks(
    asset: CrownJewelAsset,
    capabilityId: string,
    principalId: string | undefined,
    unlocks: readonly CapabilityUnlockEvent[],
  ): void {
    for (const u of unlocks) {
      this.counts.capabilityUnlocks += 1
      this.bus.publish({
        kind: 'access_unlocked',
        assetId: asset.assetId,
        capabilityId,
        principalId: principalId ?? u.principalId ?? 'anon',
        origin: u.origin,
        method: u.method,
        pathTemplate: u.pathTemplate,
        fromStatus: u.previousStatus,
        toStatus: u.unlockedStatus,
      })
    }
  }
}

export { routeModuleOf }
