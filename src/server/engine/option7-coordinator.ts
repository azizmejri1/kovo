/**
 * C17 Swarm Coordinator Production Entrypoint (`runOption7V9Engine`).
 *
 * Replaces the retired v9–v11 waterfall (`LeadMarket`, `specialist-auditors`, `multi-lens-hunters`,
 * `flash-world-seeder`, `world-escrow`, `startup-lanes`, `option7-c12-runtime`, `asset-triage`) with
 * ONE zero-waterfall `SwarmCoordinator` + `SwarmBlackboard` + read-only `AppKnowledgeIndex` +
 * parallel Lane 0 `$0`-LLM `matrix_sweep` + pooled `run_sandbox_script` + single `verify_finding`.
 */
import { createHash } from 'node:crypto'
import type { HostFactLog } from '../host-fact-log.ts'
import { createHostFactLog } from '../verify/compiler/trace-to-kernel.ts'
import {
  resolveV9GlobalTurnBudget,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../run-safety-budgets.ts'
import { buildAppKnowledgeIndex, type AppKnowledgeStaticSurface } from './app-knowledge-index.ts'
import { analyzeRepoAuthXRay, renderAuthXRayBrief } from './auth-xray.ts'
import {
  buildBrowserDiscoverySessionOptions,
  createProxyWiredBrowserSession,
  type BrowserCaptureSnapshot,
} from './browser-proxy-bridge.ts'
import { isAuthInfraRoute, type CapabilityUnlockEvent } from './capability-matrix-prober.ts'
import { ConfirmedEndpointLedger } from './confirmed-endpoint-ledger.ts'
import type { ContextMessage } from './context-fork.ts'
import type { CapabilityNodeRecord, CrownJewelAsset } from './engine-types.ts'
import { EvidenceBus } from './evidence-bus.ts'
import { assistantOutputOf } from './live-transcript-writer.ts'
import type { MatrixSweepResult } from './matrix-sweep.ts'
import { NegativeKnowledgeCache } from './negative-knowledge.ts'
import { runCoordinatorMatrixSweep } from './option7-matrix-sweep-stage.ts'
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
import { correlateServiceOrigins, renderPersonaWorldState } from './prompt-views.ts'
import type { ProviderCircuitBreakerRouter } from './provider-circuit-breaker.ts'
import { ProxyGrid, type GridRoute, type PrincipalScopePolicy } from './proxy-grid.ts'
import { ResourceIsolationLedger } from './resource-isolation.ts'
import { runProviderCircuit } from './run-provider-circuit.ts'
import { routeModuleOf, SwarmBlackboard, type SwarmObservation } from './swarm-blackboard.ts'
import {
  runSwarm,
  type SwarmMatrixSweepFiber,
  type SwarmTranscriptSink,
} from './swarm-coordinator.ts'
import type {
  SwarmToolOutcome,
  SwarmWorkerTurnDriver,
  TurnTerminationReason,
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
  type Option7BrowserLaunch,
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

function normalizeApprovedOrigins(deps: Option7EngineDeps): readonly string[] {
  const raw =
    deps.allowedOrigins && deps.allowedOrigins.length > 0
      ? deps.allowedOrigins
      : [...deps.routes.map(r => r.origin), ...(deps.browser?.allowedOrigins ?? [])]
  const out = new Set<string>()
  for (const item of raw) {
    const t = typeof item === 'string' ? item.trim() : ''
    if (t.startsWith('http://') || t.startsWith('https://')) {
      try {
        out.add(new URL(t).origin.toLowerCase())
      } catch {
        /* ignore */
      }
    }
  }
  return [...out]
}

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

/** Host-attested REPL observations: the broker exchanges a `run_sandbox_script` run recorded (never model claims). */
function replObservations(factLog: HostFactLog, exchangeIds: readonly string[]): SwarmObservation[] {
  return factLog.orderedExchanges(exchangeIds).map(ex => ({
    source: 'repl' as const,
    origin: ex.origin.toLowerCase(),
    method: ex.method.toUpperCase(),
    pathTemplate: ex.pathAndQuery.split('?')[0] || '/',
    ...(typeof ex.status === 'number' ? { status: ex.status } : {}),
    ...(ex.op ? { note: ex.op } : {}),
  }))
}

/** Run the C17 Swarm + Parallel Lane 0 Matrix Sweep + Unified `verify_finding` engine. */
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
  private readonly succeededGets = new Map<string, Map<string, { status: number; exchangeId: string }>>()
  private readonly mintedValues = new Set<string>()
  private readonly exchangeIds = new Set<string>()
  private authXRayState: AuthXRayState = { report: null, brief: '', error: undefined }
  private liveRoutes: readonly GridRoute[] = []
  private browserEndpointCount = 0
  private matrixSweepResult?: MatrixSweepResult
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
    this.scriptRunExchanges = deps.scriptRunExchanges ?? new Map()
    const source = typeof deps.repoDir === 'string' && deps.repoDir.trim().length > 0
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
    try {
      this.seedGrid()
      this.authXRayState = this.runAuthXRay()
      const browserSnapshot = await this.runBrowserDiscovery()
      this.browserEndpointCount = browserSnapshot?.endpoints.length ?? 0
      const browserRoutes: GridRoute[] = (browserSnapshot?.endpoints ?? []).map(ep => ({
        routeKey: `${ep.origin.toLowerCase()} ${ep.method.toUpperCase()} ${ep.pathTemplate}`,
        origin: ep.origin.toLowerCase(),
        method: ep.method.toUpperCase(),
        pathTemplate: ep.pathTemplate,
        authSchemes: [],
        isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(ep.method.toUpperCase()),
        isAuthInfra: false,
        authoritative: true,
      }))
      this.liveRoutes = [...this.deps.routes, ...browserRoutes]
      this.confirmedEndpoints.setKnownRoutes(this.liveRoutes)

      // C17-E9: build read-only AppKnowledgeIndex (never pushes unverified static tickets onto a queue) over the run
      // session's static surface (route IR, sink hypotheses, every static `'use server'` export): no repo re-walk.
      const staticSurface = sessionStaticSurfaces.get(this.factLog) ?? null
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
      const matrixSweep: SwarmMatrixSweepFiber | null =
        this.deps.matrixSweepEnabled === false
          ? null
          : async ({ blackboard: bb }) => {
              const out = await runCoordinatorMatrixSweep(this, this.liveRoutes, this.authXRayState.report)
              this.matrixSweepResult = out.result
              for (const anomaly of out.result.anomalies ?? []) {
                bb.ingestObservation({
                  source: 'matrix_sweep',
                  origin: anomaly.origin,
                  method: anomaly.method,
                  pathTemplate: anomaly.slot.request.pathTemplate,
                  note: anomaly.lead.summary,
                })
              }
              for (const finding of this.confirmed) {
                bb.recordConfirmedFinding({
                  findingId: finding.findingId,
                  origin: finding.terminal.origin,
                  method: finding.terminal.method,
                  pathTemplate: finding.terminal.path,
                  oracle: finding.draftId.replace(/^matrix_/, ''),
                  summary: finding.summary,
                  workerId: 'matrix_sweep',
                })
              }
              return {
                anomalies: out.result.anomaliesFound,
                confirmed: out.confirm.confirmed.length,
              }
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

      const envContext = this.buildEnvironmentContext()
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

      const driver: SwarmWorkerTurnDriver = async req => {
        const messages: ContextMessage[] = [{ role: 'system', content: req.system }, ...req.messages]
        const actions = await this.deps.turnDriver({
          asset: swarmAsset,
          branchId: req.workerId,
          turn: req.turn,
          messages,
          toolNames: this.activeToolNames,
          role: 'tactical',
          ...(req.signal ? { signal: req.signal } : {}),
        })
        // A deadline / abort / budget stop is never an idle model turn: surface it so the swarm stops pumping.
        const termination =
          turnTerminationOf(actions) ??
          (actions.length === 0 ? this.runStopReason(req.signal) : null)
        if (termination !== null) return { actions: [], terminated: termination }
        const out = assistantOutputOf(actions)
        return {
          actions: actions.map(a => ({ ...a })),
          ...(out?.text ? { text: out.text } : {}),
          ...(out?.thinking ? { thinking: out.thinking } : {}),
        }
      }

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

      const maxTotalTurns =
        this.deps.maxTotalTurns ??
        resolveV9GlobalTurnBudget({
          ...(this.deps.budgetUsd !== undefined ? { budgetUsd: this.deps.budgetUsd } : {}),
        }).maxTurns
      const poolMax = Math.min(
        RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency,
        Math.max(1, this.deps.assetConcurrency ?? 8),
      )
      const poolMin = Math.min(poolMax, Math.max(1, Math.min(8, poolMax)))

      const swarm = await runSwarm({
        runId: this.deps.runId,
        origins: this.allowedOrigins,
        routes: this.liveRoutes,
        knowledge,
        driver,
        executeTool,
        transcript,
        blackboard,
        matrixSweep,
        breaker: this.deps.hostBreaker ?? null,
        isRunStop: err => isRunStopError(this, err),
        hunterPoolMin: poolMin,
        hunterPoolMax: poolMax,
        maxTotalTurns,
        // No per-worker turn cliff: complete() / stall / the global budget govern (explicit overrides only).
        ...(this.deps.maxTurnsPerBranch !== undefined ? { maxTurnsPerWorker: this.deps.maxTurnsPerBranch } : {}),
        environmentContext: envContext,
        ...(this.deps.signal ? { signal: this.deps.signal } : {}),
        onEvent: (kind, detail) =>
          this.deps.onEvent?.(kind, `Swarm event ${kind}`, { ...detail }),
      })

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
        authXRaySummary: this.buildAuthXRaySummary(),
        browserEndpointsDiscovered: this.browserEndpointCount,
        circuitBreakerSnapshot: this.circuit.getSnapshot(),
        busStats: this.bus.getStats(),
        turnsExecuted: swarm.turnsUsed,
        notes: [...this.notes],
        ...(this.matrixSweepResult ? { matrixSweep: this.matrixSweepResult } : {}),
        swarm,
      }
    } finally {
      this.deps.oracleHandlers?.codeGraph?.dispose()
    }
  }

  /** Run-level stop (abort / deadline / budget) behind an empty turn; `request_aborted` for a stage-scoped abort. */
  private runStopReason(requestSignal?: AbortSignal): Option7TurnTermination | null {
    const stop = this.deps.shouldStop?.() ?? null
    if (stop === 'budget_exhausted' || stop === 'timed_out') return stop
    if (stop !== null || this.deps.signal?.aborted) return 'aborted'
    if (this.deps.deadlineMs !== undefined && this.now() >= this.deps.deadlineMs) return 'timed_out'
    return requestSignal?.aborted ? 'request_aborted' : null
  }

  private buildEnvironmentContext(): string {
    const lines: string[] = []
    if (this.allowedOrigins.length > 0) {
      lines.push(`Allowed Live Origins: ${this.allowedOrigins.join(', ')}`)
    }
    const serviceMap = correlateServiceOrigins({
      allowedOrigins: this.allowedOrigins,
      liveRoutes: this.liveRoutes,
      authXRay: this.authXRayState.report,
    })
    for (const [svc, origins] of Object.entries(serviceMap).slice(0, 8)) {
      lines.push(`Service ${svc} -> ${origins.join(', ')}`)
    }
    if (this.deps.principals.length > 0) {
      const allowed = new Set(this.allowedPrincipalIds())
      lines.push('Available principals:')
      for (const p of this.deps.principals) {
        const tag = allowed.has(p.id) ? '[PROBE]' : '[SETUP_CONTROL_ONLY — pass arm:"setup" or arm:"control"]'
        lines.push(`- ${p.id}: role=${p.role} tenant=${p.tenantId} tier=${p.privilegeTier} ${tag}`)
      }
    }
    const world = renderPersonaWorldState({
      personaLedger: this.deps.personaLedger,
      wireCatalog: this.deps.wireCatalog,
      allowedOrigins: this.allowedOrigins,
    })
    if (world) lines.push(world)
    return lines.join('\n')
  }

  private seedGrid(): void {
    for (const p of this.deps.principals) this.grid.registerPrincipal(p)
    for (const r of this.deps.routes) {
      const route: GridRoute = { ...r, isAuthInfra: r.isAuthInfra || isAuthInfraRoute(r) }
      this.grid.upsertRoute(route)
    }
  }

  private runAuthXRay(): AuthXRayState {
    if (this.deps.precomputedAuthXRay) {
      return {
        report: this.deps.precomputedAuthXRay,
        brief: renderAuthXRayBrief(this.deps.precomputedAuthXRay),
      }
    }
    const repoDir = typeof this.deps.repoDir === 'string' ? this.deps.repoDir.trim() : ''
    if (!repoDir) return { report: null, brief: '' }
    try {
      const report = analyzeRepoAuthXRay(repoDir, {
        knownLivePaths: this.deps.routes.map(r => r.pathTemplate),
      })
      return { report, brief: renderAuthXRayBrief(report) }
    } catch (err) {
      return { report: null, brief: '', error: err instanceof Error ? err.message : String(err) }
    }
  }

  private buildAuthXRaySummary(): Option7RunResult['authXRaySummary'] {
    const r = this.authXRayState.report
    if (!r) return null
    return {
      filesScanned: r.summary.filesScanned,
      totalRoutes: r.summary.totalRoutes,
      asymmetryCount: r.summary.asymmetryCount,
      highSeverityAsymmetryCount: r.summary.highSeverityAsymmetryCount,
      crossServiceEdgeCount: r.summary.crossServiceEdgeCount,
      guardConsistencyRatio: r.summary.guardConsistencyRatio,
      briefChars: this.authXRayState.brief.length,
      ...(this.authXRayState.error ? { error: this.authXRayState.error } : {}),
    }
  }

  private async runBrowserDiscovery(): Promise<BrowserCaptureSnapshot | null> {
    if (!this.deps.browser || this.deps.signal?.aborted) return null
    try {
      const session = await createProxyWiredBrowserSession(
        buildBrowserDiscoverySessionOptions({
          runId: this.deps.runId,
          allowedOrigins: this.deps.browser.allowedOrigins,
          ...(this.deps.browser.extraHTTPHeaders
            ? { extraHTTPHeaders: this.deps.browser.extraHTTPHeaders }
            : {}),
          ...(this.deps.browser.cookies ? { cookies: this.deps.browser.cookies } : {}),
          ...(this.deps.browser.initScript ? { initScript: this.deps.browser.initScript } : {}),
          ...(this.deps.browser.personaLabel ? { personaLabel: this.deps.browser.personaLabel } : {}),
          ...(this.deps.browser.secrets ? { secrets: this.deps.browser.secrets } : {}),
          ...(this.deps.wireCatalog ? { wireCatalog: this.deps.wireCatalog } : {}),
        }),
      )
      try {
        for (const url of this.deps.browser.entryUrls) {
          if (this.deps.signal?.aborted) break
          await session.navigate(url)
        }
        return session.snapshot()
      } finally {
        await session.close()
      }
    } catch (err) {
      this.notes.push(
        `browser discovery degraded: ${err instanceof Error ? err.message : String(err)}`.slice(0, 200),
      )
      return null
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
    const exchangeId = rawHostId && !this.exchangeIds.has(rawHostId) ? rawHostId : `ex_${seq}`
    this.exchangeIds.add(exchangeId)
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
