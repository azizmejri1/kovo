import { randomUUID } from 'node:crypto'
import { resolve } from 'node:path'
import { getAppRuntime, type AppRuntime, type KillSwitchState } from './app-runtime.ts'
import {
  maxWorkerConcurrency,
  type CheckCoverage,
  type Finding,
} from '../domain.ts'
import {
  StateChangeApprovalLedger,
} from './boundary/transport/approval-judge.ts'
import { WarmSpecialistController } from './board-tools.ts'
import { RunSupervisorRegistry } from './orchestration/index.ts'
import {
  RequestBroker,
  type BrokerOptions,
  type Grant,
} from './boundary/transport/broker.ts'
import type { CanaryBroker, SecondOrderStore } from './boundary/transport/canary-broker.ts'
import { resetRunCustodyBudgets } from './boundary/custody/derived.ts'
import { getOrCreatePrincipalCustodyStore, mergeRunSecretsWithCustody } from './boundary/custody/principal.ts'
import { deferRunCleanup, disposeRunScope, settleOrReport, type RunScopeDisposeResult } from './run-disposers.ts'
import { clearRunLivenessState } from './orchestration/execution-liveness.ts'
import { RunWallClockBudgets, type ExecutionWallClockOptions } from './orchestration/run-wallclock-helper.ts'
import { readEngineRunConfig } from './core/config/index.ts'
import { resolveLlmTurnTimeoutBudgets } from './run-safety-budgets.ts'
import { AssignmentClaimRegistry, claimAssignment, purgeActiveJobsForRun, type ClaimHandle } from './assignment-claim.ts'
 import {
  findFindingRow,
  findPatchableFindingRow,
  type ExecActiveJob,
  type ExecCoordinatorTask,
  type ExecCoreServices,
} from './orchestration/exec-exchange.ts'
import {
  ExecReconPlanner,
} from './orchestration/planner/exec-recon-planner.ts'
import { ExecVerifier } from './verify/inline/exec-verify.ts'
import { ExecWorkerRunner } from './orchestration/assignments/exec-worker-runner.ts'
export { agentProofAttribution, probeCanaryClass, runV8AgentScriptProof, syncVerifyArtifactsToLedger } from './verify/inline/exec-verify.ts'
import { joinScanStartRepoSync } from './orchestration/startup-parallel.ts'
import type { LabRunner } from './lab-runner.ts'
import { assertV9ModelConfigured } from './engine/index.ts'
import { runRunSession } from './orchestration/run-session.ts'
import { closeUnsettledRun } from './orchestration/run-session-close.ts'
import { createLlmTurnSource, createNullTurnSource } from './orchestration/run-session-turn-sources.ts'
import { openV9RunWorldState, releaseV9RunWorldState } from './engine/run-world-state.ts'
import type { V9TurnTimeoutOverrides } from './engine/live-turn-driver.ts'
import { privateModelProfiles, type ResolvedModelProfile } from './runtime/llm/model-settings.ts'
import { generateAndReviewPatch } from './remediation/patch-workflow.ts'
import type { PersonaAuthManager, PersonaSessionClone } from './boundary/auth/persona-auth.ts'
import { personaSecrets, resolveRunPersonas } from './boundary/custody/vault.ts'
import { ProbePlanRegistry } from './orchestration/frontier/probe-plan.ts'
import { redact, type NamedSecret } from './redact.ts'
import {
  PhaseRequestBudgetTracker,
  RunActor,
  RunTier3ApprovalCoordinator,
  deriveRunActorState,
  pauseRunsForKillSwitch,
  type TerminalRunActorState,
} from './run-actor.ts'
export {
  PHASE_A_FLOOR_MAX_WALL_CLOCK_MS,
  PHASE_A_FLOOR_MIN_WALL_CLOCK_MS,
  PHASE_A_FLOOR_WALL_CLOCK_SHARE,
  recordVerificationOrRetestFailure,
  resolvePhaseAFloorWallClockMs,
  rollbackRejectedWorkerSpawn,
} from './run-actor.ts'
import type { RunDrainReport } from './run-context.ts'
import type { ScopedBrowser } from './boundary/browser/scoped-browser.ts'
import { bindScopedBrowserToGrant, registerScopedBrowserForRun } from './verify/script/verify-support.ts'
import { releaseScopedBrowserForRun } from './orchestration/browser-lifecycle.ts'
import { cloneWorkerPersona } from './session-isolation.ts'
import {
  dataDirectory,
  store,
  type Assignment,
  type PatchProposal,
  type Run,
  type Store,
} from './store.ts'
import type { WorkerBackend } from './runtime/sandbox/worker-backend.ts'
export { DEFAULT_OOB_DRAIN_MS, OOB_DRAIN_POLL_MS, resolveOobDrainMs } from './orchestration/assignments/oob-drain.ts'
export { type Phase0GraphwireExtras, type Phase0ProbePlanSummary } from './orchestration/frontier/probe-plan.ts'
export { extractResourceRefsFromExchange as extractPersonaResourcesFromExchange } from './store.ts'
import {
  resolvePhaseRequestBudgets,
  STRANDED_READY_STOP_REASONS,
  permanentlyBlockedStepIds,
  dispatchableReadySteps,
  evaluateDispatchStop,
  RunOrchestrationStateStore,
  type PhaseRequestBudgets,
  type DispatchStopReason,
  type AssignmentThroughputMetrics,
  type RunOobDrainSummary,
} from './orchestration/assignments/exec-dispatch.ts'
export * from './orchestration/assignments/exec-dispatch.ts'
import { ExecBoardManager } from './orchestration/frontier/exec-board.ts'
import { getExecutionRegistry } from './orchestration/execution-run-lifecycle.ts'
import { ExecutionScheduling } from './orchestration/execution-scheduling.ts'
import { cvssV31Severity } from '../shared/cvss-v31.ts'

type Active = ExecActiveJob

/**
 * Single authoritative Gate-6 advisory band: a runtime-confirmed, non-superseded finding whose calibrated CVSS v3.1
 * score rates High or Critical (>= 7.0, `cvssV31Severity`). Medium metadata bugs never enter the upstream queue.
 */
export function isGate6AdvisoryEligible(f: {
  status: string; cvssScore?: number | null; supersededByFindingId?: string | null; verificationStatus?: string | null
}): boolean {
  if (f.status !== 'confirmed' || f.supersededByFindingId) return false
  if (f.verificationStatus != null && f.verificationStatus !== 'runtime_confirmed') return false
  if (typeof f.cvssScore !== 'number' || !Number.isFinite(f.cvssScore)) return false
  const band = cvssV31Severity(f.cvssScore)
  return band === 'high' || band === 'critical'
}
/** Gate-6 certified patch: the post-patch dynamic retest no longer reproduces and the reviewer did not reject/withhold it. */
export function isGate6CertifiedPatch(p: Pick<PatchProposal, 'status' | 'dynamicRetestVerdict'> | null | undefined): boolean {
  return Boolean(p && p.dynamicRetestVerdict === 'fixed' && (p.status === 'draft' || p.status === 'approved'))
}
export type Gate6AdvisoryExportResult = { status: 'exported'; bundleId: string; bundleDir: string } | { status: 'skipped'; reason: string }
/** Local human-review advisory exporter injected by the app layer (`exportAdvisoryBundle`); never an upstream submission. */
export type Gate6AdvisoryExporter = (certified: { runId: string; findingId: string; patch: PatchProposal }) => Gate6AdvisoryExportResult
type CoordinatorTask = ExecCoordinatorTask

export function createBroker(options: {
  storage: SecondOrderStore
  canaryBroker: CanaryBroker
  reauth?: BrokerOptions['reauth']
  mintIsolatedSession?: BrokerOptions['mintIsolatedSession']
}) {
  const target = process.env.KOVO_NETWORK_FIXTURE
  const sharedOpts = { // shared by all three production brokers: `{}` = default run-scoped pre-dial wire budget + tarpit quarantine (C14)
    originBudgetBreaker: {}, ...(options.reauth ? { reauth: options.reauth } : {}),
    ...(options.mintIsolatedSession ? { mintIsolatedSession: options.mintIsolatedSession } : {}),
  }
  if (!target) {
    return process.env.KOVO_OFFLINE === '1'
      ? new RequestBroker({ resolve: async () => [], storage: options.storage, canaryBroker: options.canaryBroker, ...sharedOpts })
      : new RequestBroker({ storage: options.storage, canaryBroker: options.canaryBroker, ...sharedOpts })
  }
  const fixture = new URL(target)
  if (fixture.origin !== target || fixture.hostname !== '127.0.0.1' || fixture.protocol !== 'http:' || !fixture.port) {
    throw new Error('KOVO_NETWORK_FIXTURE must identify a loopback HTTP origin.')
  }
  return new RequestBroker({
    storage: options.storage,
    canaryBroker: options.canaryBroker,
    ...sharedOpts,
    source: 'fixture response',
    resolve: async host => host.endsWith('.private-fixture.example')
      ? [{ address: '127.0.0.1', family: 4 }]
      : [{ address: '93.184.216.34', family: 4 }],
    transport: async (url, _address, signal, options) => {
      const reqHeaders: Record<string, string> = {
        ...(options?.headers ?? {}),
        'x-kovo-fixture-target': url.href,
      }
      const response = await fetch(fixture, {
        method: options?.method ?? 'GET',
        headers: reqHeaders,
        body: options?.body,
        signal,
        redirect: 'manual',
      })
      const body = options?.readBody === false ? '' : (await response.text()).slice(0, options?.maxBodyBytes ?? 1024 * 1024)
      return {
        status: response.status,
        headers: Object.fromEntries(response.headers),
        body,
        bodyBytes: Buffer.byteLength(body, 'utf8'),
        bodyTruncated: false,
      }
    },
  })
}

export interface ExecutionOptions extends ExecutionWallClockOptions {
  broker?: RequestBroker
  browser?: ScopedBrowser
  canaryBroker?: CanaryBroker
  backend?: WorkerBackend
  personaAuth?: PersonaAuthManager
  labRunner?: LabRunner
  /**
   * Explicit `--no-llm` deterministic path: the deterministic engine runs and no model profile is
   * ever loaded. When false (default) pure v9 owns every live run (it fails loudly without a model).
   */
  deterministicOnly?: boolean
  /**
   * @deprecated Inert since Kill-v8 Stage 2: the v6 agentic floor sibling lane it toggled was deleted with
   * the v8 engine (pure v9 owns live runs; `--no-llm` always runs the deterministic engine). Accepted only
   * so existing callers compile; scheduled for removal in Kill-v8 Stage 3.
   */
  deterministicSweep?: boolean | 'always'
  /**
   * Wall-clock ceiling the harness will allow for the whole run. The concurrent lane derives its
   * own deadline as `min(240 s, 40% × maxDurationMs)`. Falls back to
   * `KOVO_MAX_DURATION_MS`, then 600 s (which keeps the 240 s lane cap).
   */
  maxDurationMs?: number
  /**
   * Phase/planner-round boundary hook (v5.1 snapshot resume). Called *outside* SQLite
   * transactions with a run id and a boundary label; the harness may capture a checkpoint here.
   * Throwing is swallowed so a best-effort snapshot can never disturb the engine.
   */
  onCheckpoint?: (event: { runId: string; checkpoint: ExecutionCheckpoint }) => void
  /**
   * v6 budget split: per-phase request allowances (see `PhaseRequestBudgets`). Omit both to keep
   * the legacy single shared `run.budgetRequests` behavior. `KOVO_FLOOR_REQUEST_BUDGET` /
   * `KOVO_AGENT_REQUEST_BUDGET` are the env equivalents.
   */
  floorRequestBudget?: number
  agentRequestBudget?: number
  /** Optional explicit Phase-B worker concurrency override (takes precedence over dynamic AIMD). */
  workerConcurrencyOverride?: number
  /**
   * Live v9 per-turn provider timeout overrides threaded to `composeRun`. Production factories (`execution()`, the CLI)
   * always pass `productionTurnTimeouts()`; tests pass explicit short windows.
   */
  turnTimeouts?: V9TurnTimeoutOverrides
  /** Optional AppRuntime composition root (defaults to `getAppRuntime()`). */
  runtime?: AppRuntime
}

export type ExecutionCheckpoint = 'phase0' | 'deterministic-lane' | 'post-floor' | 'planner-round'

export class Execution extends ExecutionScheduling {
  protected readonly storage: Store
  readonly broker: RequestBroker
  readonly browser: ScopedBrowser
  /** True when this engine created `browser` itself, so `stop()` must close its Chromium pool + loopback proxy. */
  protected readonly ownsBrowser: boolean
  readonly canaryBroker: CanaryBroker
  readonly backend: WorkerBackend
  readonly personaAuth: PersonaAuthManager
  readonly labRunner: LabRunner
  protected readonly active = new Map<string, Active>()
  /** Unified per-run orchestration state (Move O5: single-call atomic cleanup on run disposal). */
  readonly runState = new RunOrchestrationStateStore()
  readonly shadowRuns = new RunSupervisorRegistry({ onDiff: d => this.traceLifecycle(d.runId, 'checkpoint', { checkpoint: 'shadow_diff', ...d }) }) // W3-A2 shadow-observe FSM; diffs go to the opt-in run trace only
  // Live projection views over `runState` keeping legacy external hosts & test seams intact.
  protected readonly coordinator = this.runState.mapView('coordinatorTask')
  protected readonly threatModeling = this.runState.mapView('threatModelingTask')
  protected readonly plannerTasks = this.runState.mapView('plannerTask')
  private readonly plannerDoneRound = this.runState.mapView('plannerDoneRound')
  protected readonly dryStreakObserved = this.runState.mapView('dryStreakObserved')
  protected readonly deferredAuditSuspects = this.runState.mapView('deferredAuditSuspects')
  /** Phase-0 ranked probe plans (probe breadth hint; the endpoint store stays lossless). */
  private readonly probePlans = new ProbePlanRegistry()
  protected readonly programGraphLeadsSeeded = this.runState.prefixedSetView('programGraphLeadsSeeded', '\0')
  protected readonly dispatchFunnels = this.runState.mapView('dispatchFunnel')
  protected readonly strandedReadyEvents = this.runState.mapView('strandedReadyEvents')
  protected readonly reinvestigationGuards = this.runState.mapView('reinvestigationGuard')
  protected readonly circuitNotified = this.runState.prefixedSetView('circuitNotified', ':')
  protected readonly runAuthStarted = this.runState.mapView('runAuthStarted')
  protected readonly runAuthInFlight = this.runState.mapView('runAuthInFlight')
  protected readonly startedLabRuns = this.runState.setView('startedLabRun')
  protected readonly startedLabHandles = this.runState.mapView('startedLabHandle')
  protected readonly variantSweptFindings = new Set<string>()
  protected readonly variantSweepInFlight = new Set<string>()
  private readonly pendingTier3ApprovalKeys = new Set<string>()
  /** Exact, single-use Tier-3 approvals consumed by the broker fast path (see authorizeStateChange). */
  protected readonly stateChangeApprovals = new StateChangeApprovalLedger()
  protected readonly burstApprovalInstances = new Map<string, { remaining: number; expiresAt: number }>()
  protected readonly deterministicOnly: boolean
  /** Host-level default wall-clock (explicit option > `KOVO_MAX_DURATION_MS` > base); per-run readers use `runMaxDurationMs(run)`. */
  private readonly maxDurationMs: number
  /** C2-B: per-run workload-scaled wall-clock budget, resolved + persisted once (`run.wall_clock_budget`). */
  protected readonly wallClock: RunWallClockBudgets
  protected readonly agenticLaneJobs = this.runState.mapView('agenticLaneJob')
  protected readonly agenticLaneStopping = this.runState.setView('agenticLaneStopping')
  protected readonly agenticLaneAssignmentIds = new Set<string>()
  /** Floor assignment IDs explicitly launched to overlap Phase A (`threat_model` -> `investigation`). */
  protected readonly verificationDraining = this.runState.setView('verificationDraining')
  /** Post-completion drain/throughput summaries (retained after disposeRun, cleared on deleteRun). */
  protected readonly lastOobDrain = new Map<string, RunOobDrainSummary>()
  /** assignmentId → per-worker composite persona session clones (v6 credential isolation). */
  protected readonly workerSessionClones = new Map<string, Array<{ handle: string; clone: PersonaSessionClone }>>()
  protected readonly laneStartedAt = this.runState.mapView('laneStartedAt')
  protected readonly laneWallByRun = this.runState.mapView('laneWallMs')
  protected readonly assignmentWallByRun = this.runState.mapView('assignmentWalls')
  protected readonly completedAssignmentWallByRun = this.runState.mapView('completedAssignmentWalls')
  protected readonly turnLatencyByRun = this.runState.mapView('turnLatencies')
  protected readonly earlyExitTurnsSavedByRun = this.runState.mapView('earlyExitTurnsSaved')
  protected readonly proofObligationByRun = this.runState.mapView('proofObligation')
  protected readonly gapValidationByRun = this.runState.mapView('gapValidation')
  protected readonly providerStallTurnsByRun = this.runState.mapView('providerStallTurns')
  protected readonly providerStallRetriesByRun = this.runState.mapView('providerStallRetries')
  protected readonly providerStallTimeoutsByRun = this.runState.mapView('providerStallTimeouts')
  protected readonly providerStallWallSavedByRun = this.runState.mapView('providerStallWallSaved')
  protected readonly wallClockRotationsByRun = this.runState.mapView('wallClockRotations')
  protected readonly warmPoolPolicyRotationsByRun = this.runState.mapView('warmPoolPolicyRotations')
  protected readonly lastAssignmentMetrics = new Map<string, AssignmentThroughputMetrics>()
  protected readonly agenticFloorDispatchedAt = this.runState.mapView('agenticFloorDispatchedAt')
  protected readonly agenticFloorStartedAt = this.runState.mapView('agenticFloorStartedAt')
  protected readonly agenticFloorFinishedAt = this.runState.mapView('agenticFloorFinishedAt')
  /** v6 budget split: null = legacy single shared budget. */
  protected readonly phaseRequestBudgets: PhaseRequestBudgets | null
  protected readonly budgetTracker: PhaseRequestBudgetTracker
  protected readonly runtime: AppRuntime
  protected readonly ownsLabRunner: boolean
  protected readonly actors = new Map<string, RunActor>()
  protected readonly timedOutActors = new Map<string, RunActor>()
  protected readonly disposingRuns = new Map<string, Promise<RunDrainReport | null>>()
  protected readonly livenessEmittedByRun = new Map<string, Set<string>>()
  protected readonly maintenanceTasks = new Set<Promise<unknown>>()
  protected releaseRejectionGuard: (() => void) | null = null
  protected unregisterRuntimeDisposer: (() => void) | null = null
  protected unsubKillSwitch: (() => void) | null = null
  protected stopPromise: Promise<void> | null = null
  protected activeDetLeadRunId: string | null = null
  protected readonly detLeadConsumed = new Set<string>()
  protected readonly detLeadConsumedByRun = this.runState.mapView('detLeadConsumedIds')
  /** Tier-A Program-Graph facts/steps: seeded first, exempt from the generic lead cap. */
  private readonly tierAStepIds = new Set<string>()
  protected readonly runTraces = this.runState.mapView('runTrace')
  protected readonly onCheckpoint?: (event: { runId: string; checkpoint: ExecutionCheckpoint }) => void
  private readonly workerConcurrencyOverride?: number
  private readonly turnTimeouts?: V9TurnTimeoutOverrides
  /** v5 M5: chain-scoped warm specialist lifecycle (pure in-memory; mirrored to board_members). */
  protected readonly warm = new WarmSpecialistController()
  protected readonly stagingTaggedMutations = this.runState.mapView('stagingTaggedMutations')
  protected readonly stagingUntaggedSkipped = this.runState.mapView('stagingUntaggedSkipped')
  protected readonly stagingCleaned = this.runState.mapView('stagingCleaned')
  protected readonly stagingCreatedEntities = this.runState.mapView('stagingCreatedEntities')
  protected readonly stagingGrants = this.runState.mapView('stagingGrant')
  private readonly boardHandleByAssignment = new Map<string, string>()
  protected readonly claimRegistry = new AssignmentClaimRegistry()
  protected readonly board: ExecBoardManager
  protected readonly verifier: ExecVerifier
  protected readonly reconPlanner: ExecReconPlanner
  private readonly workerRunner: ExecWorkerRunner
  protected readonly tier3Approvals: RunTier3ApprovalCoordinator
  protected readonly capabilityVaults = this.runState.mapView('capabilityVault')
  protected safetyTimer?: NodeJS.Timeout
  protected reclaimTimer?: NodeJS.Timeout
  protected unsubWake?: () => void
  protected wakeScheduled = false
  /** Set by stop(); prevents queued microtasks/timers from touching a closed store. */
  protected stopped = false

  /** Read-only view of whether `stop()` has been invoked on this Execution instance. */
  get isStopped(): boolean { return this.stopped }

  constructor(storage: Store, options: ExecutionOptions = {}) {
    super()
    this.storage = storage
    this.deterministicOnly = options.deterministicOnly === true
    this.wallClock = new RunWallClockBudgets({ storage, approvedHostCount: run => this.approvedOriginsSet(run).size, mountedRepoCount: projectId => this.projectReposMount(projectId).mountedRepos.length, event: (id, k, m, d) => this.safeEvent(id, k, m, d) }, options.maxDurationMs, options.requestedMaxDurationMs)
    this.maxDurationMs = this.wallClock.defaultMs
    this.onCheckpoint = options.onCheckpoint
    if (options.turnTimeouts) this.turnTimeouts = { ...options.turnTimeouts }
    const concOverride = Number(options.workerConcurrencyOverride)
    this.workerConcurrencyOverride = Number.isFinite(concOverride) && concOverride > 0
      ? Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(concOverride)))
      : undefined
    this.phaseRequestBudgets = resolvePhaseRequestBudgets({
      ...(options.floorRequestBudget !== undefined ? { floorRequestBudget: options.floorRequestBudget } : {}),
      ...(options.agentRequestBudget !== undefined ? { agentRequestBudget: options.agentRequestBudget } : {}),
    })
    this.budgetTracker = new PhaseRequestBudgetTracker(
      this.storage,
      this.phaseRequestBudgets,
      (runId, kind, message, detail) => this.safeEvent(runId, kind, message, detail),
    )
    const baseDetLeadAdd = this.detLeadConsumed.add.bind(this.detLeadConsumed)
    this.detLeadConsumed.add = (factId: string) => {
      baseDetLeadAdd(factId)
      this.trackDetLeadConsumed(factId)
      return this.detLeadConsumed
    }
    this.runtime = options.runtime ?? getAppRuntime({
      dataDir: storage.directory,
      store: storage,
    })
    // Composition root (`app/compose/compose-app.ts`): every collaborator default is resolved once, never `?? new X()` here.
    const services = this.runtime.composeExecutionServices(storage, options, createBroker)
    this.canaryBroker = services.canaryBroker
    this.unregisterRuntimeDisposer = this.runtime.registerDisposer(
      `execution:${randomUUID()}`,
      () => this.stop(),
    )
    this.unsubKillSwitch = this.runtime.killSwitch.onChange(state => {
      if (state.active) this.handleKillSwitchTripped(state)
      else if (!this.stopped) this.scheduleWake()
    })
    this.personaAuth = services.personaAuth
    this.broker = services.broker
    this.ownsBrowser = services.ownsBrowser
    this.browser = services.browser
    this.backend = services.backend
    this.ownsLabRunner = services.ownsLabRunner
    this.labRunner = services.labRunner
    const core: ExecCoreServices = {
      storage: this.storage, broker: this.broker, browser: this.browser,
      canaryBroker: this.canaryBroker, backend: this.backend,
    }
    const approvedOriginsSet = (run: Run) => this.approvedOriginsSet(run)
    const permitted = (run: Run, origin: string) => this.permitted(run, origin)
    const buildGrant = (job: Active, run: Run, allowed: ReadonlySet<string>) => this.buildGrant(job, run, allowed)
    const projectReposMount = (projectId: string) => this.projectReposMount(projectId)
    const completeWorker = (w: Assignment, r: Run, o: string, e: string[], c?: CheckCoverage[], s?: readonly NamedSecret[]) =>
      this.completeWorker(w, r, o, e, c, s)

    this.board = new ExecBoardManager({
      storage: this.storage, warm: this.warm, boardHandleByAssignment: this.boardHandleByAssignment,
      approvedOriginsSet, scheduleWake: () => this.scheduleWake(),
    })
    this.verifier = new ExecVerifier({
      ...core, approvedOriginsSet, permitted, buildGrant, projectReposMount, completeWorker,
      check: job => this.check(job),
      isCanaryDnsConfigured: () => this.isCanaryDnsConfigured(),
      isCanaryListenerConfigured: () => this.isCanaryListenerConfigured(),
      markEndpointCoverage: (run, o, m, p, c) => this.markEndpointCoverage(run, o, m, p, c),
      markReplaySpecCoverage: (run, spec, c) => this.markReplaySpecCoverage(run, spec, c),
      waitForTier3Approval: (job, input, signal) => this.waitForTier3Approval(job, input, signal),
      postVerificationVerdict: (run, opts) => this.postVerificationVerdict(run, opts),
      cancelSiblingTrialsOnConfirmation: (run, stepId, findingId) => { this.cancelSiblingTrialsForStep(run, stepId, null, findingId) },
      scheduleVariantSweepForFinding: (run, row) => this.scheduleVariantSweepForFinding(run, row),
      recordSpecVerification: (runId, specId, feedback, summary) =>
        this.storage.recordReplaySpecVerification(runId, specId, feedback, summary),
      resolveInlineVerdictRow: (runId, findingRow) => {
        const verdictRow = findingRow ? findFindingRow(this.storage, runId, findingRow.id) : undefined
        return verdictRow
      },
      capabilityVaultFor: runId => this.capabilityVaultFor(runId),
    })
    this.reconPlanner = new ExecReconPlanner({
      ...core, runState: this.runState, maxDurationMs: this.maxDurationMs,
      runMaxDurationMs: run => this.runMaxDurationMs(run),
      active: this.active, coordinator: this.coordinator, probePlans: this.probePlans,
      plannerDoneRound: this.plannerDoneRound,
      dispatchFunnels: this.dispatchFunnels, detLeadConsumed: this.detLeadConsumed,
      tierAStepIds: this.tierAStepIds,
      approvedOriginsSet, buildGrant, projectReposMount, completeWorker,
      authorize: job => this.authorize(job),
      currentCoordinator: (runId, task) => this.currentCoordinator(runId, task),
      seedCodeToRuntimeLeads: (run, assignment, hyps) => this.seedCodeToRuntimeLeads(run, assignment, hyps),
      baselineFinding: (r, a, rev) => this.baselineFinding(r, a, rev),
      saveBaselineFinding: (r, a, rev, st, reason, eIds, exId) => this.verifier.saveBaselineFinding(r, a, rev, st, reason, eIds, exId),
      endpointGraphCatalog: runId => this.endpointGraphCatalog(runId),
      noteDryStreak: run => this.noteDryStreak(run),
      reinvestigationGuardFor: runId => this.reinvestigationGuardFor(runId),
      highPriorityQueueEmpty: run => this.highPriorityQueueEmpty(run),
      noteCappedReinvestigation: (run, key, attempted) => this.noteCappedReinvestigation(run, key, attempted),
      recordDispatchFunnel: (runId, f) => this.recordDispatchFunnel(runId, f),
      noteStrandedReadySteps: (runId, d) => this.noteStrandedReadySteps(runId, d),
      tracePlannerDecision: (runId, payload) => this.tracePlannerDecision(runId, payload),
      codeSliceForAssignment: (run, step, facts) => this.codeSliceForAssignment(run, step, facts),
      shouldCoordinatorAnswer: content => this.shouldCoordinatorAnswer(content),
      resetBoardHops: run => this.board.resetBoardHops(run),
      spawnRunTask: (runId, label, fn, opts) => this.spawnRunTask(runId, label, fn, opts),
    })
    this.workerRunner = new ExecWorkerRunner({ ...core, workerSessionClones: this.workerSessionClones })
    this.tier3Approvals = new RunTier3ApprovalCoordinator({
      storage: this.storage,
      broker: this.broker,
      active: this.active,
      pendingTier3ApprovalKeys: this.pendingTier3ApprovalKeys,
      stateChangeApprovals: this.stateChangeApprovals,
      burstApprovalInstances: this.burstApprovalInstances,
      authorize: job => this.authorize(job),
      check: job => this.check(job),
      phaseRequestRemaining: run => this.phaseRequestRemaining(run),
      postApprovalCard: (run, aid, input, secrets) => this.postApprovalCard(run, aid, input, secrets),
      postApprovalResolution: (run, aid, input) => this.postApprovalResolution(run, aid, input),
      registerTimer: (runId, name, timer) => this.ensureRunActor(runId).registerTimer(name, timer),
      scheduleWake: () => this.scheduleWake(),
    })
  }

  /** Clear per-run state; the returned promise settles once the run's `RunScope` (fx-2) is LIFO-disposed. */
  protected cleanupRunState(runId: string, actor?: RunActor): Promise<RunScopeDisposeResult> {
    purgeActiveJobsForRun(this.active, runId, this.claimRegistry)
    this.reconPlanner.clearRunState(runId)
    this.runState.disposeRun(runId, { onDetLeadConsumedIds: ids => { for (const factId of ids) this.detLeadConsumed.delete(factId) } })
    this.budgetTracker.deleteRun(runId)
    this.board.cleanupRun(runId)
    this.broker.disposeRun(runId)
    deferRunCleanup(runId, 'scoped-browser:release', () => releaseScopedBrowserForRun(this.browser, runId)) // fx-4: awaited in the LIFO scope drain below (no-op if adopted at actor start); per-run contexts only, the shared pool stays warm
    resetRunCustodyBudgets(runId)
    clearRunLivenessState(this.livenessEmittedByRun, runId)
    this.wallClock.dispose(runId)
    this.shadowRuns.dispose(runId)
    if (!actor || this.actors.get(runId) === actor) this.actors.delete(runId)
    // fx-2: abort scope.signal → LIFO run-scoped resources → registerRunDisposer drain (errors reported, never thrown)
    return disposeRunScope(runId, (id, k, m, d) => this.safeEvent(id, k, m, d))
  }

  private handleKillSwitchTripped(state: KillSwitchState): void {
    if (this.stopped) return
    pauseRunsForKillSwitch(
      this.storage,
      state,
      (id, kind, msg, detail) => this.safeEvent(id, kind, msg, detail),
      runId => { this.scheduleRunDisposal(runId, 'canceled', 'kill switch tripped') },
    )
    for (const [runId, actor] of [...this.actors.entries()]) {
      if (state.tenantId === null || actor.context.tenantId === state.tenantId) {
        this.scheduleRunDisposal(runId, 'canceled', 'kill switch tripped')
      }
    }
  }

  private buildGrant(job: Active, run: Run, permittedAtAdmission: ReadonlySet<string>): {
    grant: Grant
    secrets: NamedSecret[]
    currentSecrets: () => NamedSecret[]
  } {
    const project = this.storage.project(run.projectId)
    const resolvedPersonas = resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds)
    const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: this.storage.directory })
    custody.registerPersonas(resolvedPersonas)
    if (!this.capabilityVaults.has(run.id)) this.capabilityVaults.set(run.id, custody.vault)
    // v6: every worker (always-on floor lane and agentic specialists alike) gets its own composite
    // session clone. A logout/rotation in one clone can never 401 a sibling worker.
    const personas = new Map(
      [...resolvedPersonas.entries()].map(([handle, persona]) => {
        let usedUnscopedClone = false
        const cloned = cloneWorkerPersona(
          persona,
          job.assignment.id,
          (h, wid) => {
            const scoped = this.personaAuth.cloneSession(h, wid, run.id)
            if (scoped) return scoped
            // Backwards-compatible fallback ONLY for legacy unscoped pool entries (`entry.runId === undefined`);
            // never attach a clone belonging to a different run.
            const fallback = this.personaAuth.cloneSession(h, wid)
            if (fallback && !fallback.runId) {
              usedUnscopedClone = true
              return fallback
            }
            fallback?.dispose()
            return null
          },
          h => this.personaAuth.sessions.session(h, run.id)
            ?? (usedUnscopedClone ? this.personaAuth.sessions.session(h) : null),
          run.id,
        )
        if (!cloned) return [handle, persona] as const
        const tracked = this.workerSessionClones.get(job.assignment.id) ?? []
        tracked.push({ handle: cloned.persona.handle, clone: cloned.clone })
        this.workerSessionClones.set(job.assignment.id, tracked)
        return [handle, cloned.persona] as const
      }),
    )
    const secrets = mergeRunSecretsWithCustody([], personaSecrets(personas), custody)
    const currentSecrets = () => mergeRunSecretsWithCustody(secrets, personaSecrets(personas), custody)
    const allowLocalLab = project.environment === 'local-lab'
    const readLiveMaxRpsPerOrigin = (): number => {
      try {
        return this.storage.run(run.id)?.maxRpsPerOrigin ?? run.maxRpsPerOrigin
      } catch {
        return run.maxRpsPerOrigin
      }
    }

    const grant: Grant = {
      tier: run.capabilityTier,
      tenantId: project.tenantId,
      get maxRpsPerOrigin() {
        return readLiveMaxRpsPerOrigin()
      },
      getMaxRpsPerOrigin: readLiveMaxRpsPerOrigin,
      allowLocalLab,
      personas,
      secrets,
      ...(project.sandboxWriteAllowlist?.length ? { sandboxWriteAllowlist: project.sandboxWriteAllowlist } : {}),
      // Second-order canary scanning needs both the store and the minting broker; without these
      // the broker/browser silently skip `scanSecondOrderMarkers`.
      storage: this.storage,
      canaryBroker: this.canaryBroker,
      scopeRevision: run.scopeRevision,
      // v6 Layer-1: every request is evaluated against the run's 3-tier origin policy, and an
      // explicit operator lease (never a body-hash token) authorizes an otherwise-refused route.
      scopePolicy: this.storage.scopePolicy(run),
      approvalPolicy: run.approvalPolicy,
      // Explicit operator leases authorize otherwise-refused routes for long-lived engagements.
      // Ephemeral local labs keep the exact single-use fingerprint ledger authoritative, so a
      // consumed instance can never be replayed.
      approvalLeases: (origin, method, pathAndQuery, personaHandle) => {
        if (project.environment === 'local-lab') return false
        return this.storage.approvalLeaseAuthorizer(run.id)(origin, method, pathAndQuery, personaHandle)
      },
      mintCanary: (purpose, origin) => {
        const minted = this.canaryBroker.mintCanary(run.id, purpose, origin, {
          storage: this.storage,
          assignmentId: job.assignment.id,
        })
        return { httpUrl: minted.httpUrl, url: minted.url }
      },
      canRead: origin => {
        if (!this.authorize(job)) return false
        const fresh = this.storage.run(run.id)
        return permittedAtAdmission.has(origin) && this.permitted(fresh, origin)
      },
      isStateChangeApproved: this.grantStateChangeApprover(job, run, project, allowLocalLab, currentSecrets),
      audit: this.grantAuditHook(job, run, currentSecrets),
    }
    if (run.capabilityTier >= 1) {
      bindScopedBrowserToGrant(grant, this.browser)
      registerScopedBrowserForRun(run.id, this.browser)
    }
    return { grant, secrets, currentSecrets }
  }

  /**
   * Scan a brokered HTTP exchange (response body + headers) for second-order canary markers.
   * Runs in Execution (not only inside RequestBroker) so injected/custom brokers are covered too.
   */
  /** SQLite endpoint-parameter and API-dependency catalog, resolved to route/method display keys. */
  private endpointGraphCatalog(runId: string) {
    const byId = new Map(this.storage.listEndpoints(runId, { limit: 2000 }).map(ep => [ep.id, ep]))
    const endpointParams = this.storage.listEndpointParams(runId).slice(0, 400).map(param => {
      const ep = byId.get(param.endpointId)
      return {
        endpoint: ep ? `${ep.method} ${ep.pathTemplate}` : param.endpointId,
        origin: ep?.origin ?? '', method: ep?.method ?? '', name: param.name, location: param.location,
        inferredType: param.inferredType, isCsrf: param.isCsrf, isObjectId: param.isObjectId, source: param.source,
      }
    })
    const apiDependencies = this.storage.listApiDependencies(runId).slice(0, 200).map(dep => {
      const producer = byId.get(dep.producerEndpointId)
      const consumer = byId.get(dep.consumerEndpointId)
      return {
        producer: producer ? `${producer.method} ${producer.pathTemplate}` : dep.producerEndpointId,
        consumer: consumer ? `${consumer.method} ${consumer.pathTemplate}` : dep.consumerEndpointId,
        ...(producer?.origin ? { producerOrigin: producer.origin } : {}),
        ...(consumer?.origin ? { consumerOrigin: consumer.origin } : {}),
        resourceKey: dep.resourceKey, personaHandle: dep.personaHandle, testedBola: dep.testedBola,
      }
    })
    return { endpointParams, apiDependencies }
  }

  // --- Event-Driven Scheduler ---

  wake() {
    if (this.stopped) return
    // 0. Mirror roster state and retire warm members on stop/scope revocation.
    this.board.syncTrackedRuns()

    // 1. Revoke/abort any active job that lost authorization
    for (const [id, job] of [...this.active.entries()]) {
      if (this.authorize(job)) continue
      job.controller.abort()
      settleOrReport(job.assignment.runId, 'worker.cancel_unauthorized', () => {
        const current = this.storage.worker(id)
        if ((current.status === 'running' || current.status === 'waiting_approval') && current.lease === job.assignment.lease) {
          this.storage.transaction(() => {
            this.storage.updateWorker(id, { status: 'canceled', lease: null, leaseExpiresAt: null, outcome: 'Assignment authorization changed.' })
            this.storage.event(current.runId, 'worker.canceled', 'Assignment canceled after scope or status change.', { assignmentId: id })
          })
        }
      }, (rid, k, m, d) => this.safeEvent(rid, k, m, d), { assignmentId: id })
      this.claimRegistry.unregister(id, job.assignment.lease ?? undefined)
      this.active.delete(id)
    }

    for (const [runId, task] of this.coordinator) {
      if (!this.currentCoordinator(runId, task)) task.controller.abort()
    }
    for (const [runId, task] of this.threatModeling) {
      if (!this.currentCoordinator(runId, task)) task.controller.abort()
    }
    for (const [runId, task] of this.plannerTasks) {
      if (!this.currentCoordinator(runId, task)) task.controller.abort()
    }

    // Slice 3: stop the concurrent deterministic lane as soon as its run leaves investigation or
    // is no longer authorized. Tracked via maintenanceTasks; Phase-3 gates on the settle promise.
    for (const [runId, lane] of this.agenticLaneJobs) {
      try {
        const current = this.storage.run(runId)
        const active = current.status === 'running'
          && (current.phase === 'investigation' || (Boolean(lane.allowThreatModelPhase) && current.phase === 'threat_model'))
        if (!active) this.trackMaintenance(this.abortAgenticLane(current, 'run left investigation'))
      } catch {
        try { lane.controller.abort(new Error('run unavailable')) } catch { /* already aborted */ }
        this.agenticLaneJobs.delete(runId)
      }
    }

    // Stop background login-persona session refreshers for any run that paused, stopped, failed, or completed
    for (const runId of [...this.runAuthStarted.keys()]) {
      try {
        const current = this.storage.run(runId)
        if (current.status !== 'running' || current.phase === 'complete') {
          this.personaAuth.stopRunRefreshers(runId)
          this.runAuthStarted.delete(runId)
        }
      } catch {
        this.personaAuth.stopRunRefreshers(runId)
        this.runAuthStarted.delete(runId)
      }
    }
    for (const [runId, ctrl] of [...this.runAuthInFlight.entries()]) {
      try {
        const current = this.storage.run(runId)
        if (current.status !== 'running') {
          ctrl.abort()
        }
      } catch {
        ctrl.abort()
      }
    }

    // Tear down LabRunner containers and dispose RunActors/RunContexts for runs no longer active
    const trackedRunIds = new Set<string>([
      ...this.actors.keys(),
      ...this.startedLabRuns,
      ...this.capabilityVaults.keys(),
    ])
    for (const runId of trackedRunIds) {
      try {
        const current = this.storage.run(runId)
        if (current.status === 'complete' || current.status === 'failed' || current.status === 'stopped' || current.phase === 'complete') {
          if ((current.status === 'complete' || current.phase === 'complete') && this.hasActiveRetest(runId)) {
            continue
          }
          const terminalState: TerminalRunActorState = current.status === 'failed' ? 'failed' : current.status === 'stopped' ? 'canceled' : 'completed'
          this.shadowRuns.observe(current, this.active.values())
          this.evictCapabilityVault(runId)
          this.scheduleRunDisposal(runId, terminalState, `run ${current.status}`)
        } else {
          const actor = this.actors.get(runId)
          if (actor && !actor.isTerminal && actor.state !== 'stopping') {
            const targetState = deriveRunActorState(current)
            actor.reconcileWithPersisted(targetState, `wake:${current.status}:${current.phase}`)
            if (current.status === 'paused' || current.status === 'budget_paused') this.trackMaintenance(actor.context.reconcileResourcesForState(current.status))
          }
        }
        this.emitRunLiveness(current)
      } catch {
        this.evictCapabilityVault(runId)
        this.scheduleRunDisposal(runId, 'canceled', 'run unavailable')
      }
    }

    // 2. Dispatch pending one-click Verify Fix retests (works even on completed runs, Zero-LLM!)
    for (const run of this.storage.runsWithPendingRetests()) {
      const tenantId = this.runTenantId(run)
      if (this.runtime.killSwitch.isActive(tenantId)) continue
      const draining = this.disposingRuns.get(run.id)
      if (draining) {
        this.trackMaintenance(draining.finally(() => this.scheduleWake()))
        continue
      }
      const existingActor = this.actors.get(run.id)
      if (existingActor && (existingActor.isDisposed || existingActor.isTerminal || existingActor.state === 'stopping' || existingActor.signal.aborted)) {
        if (!existingActor.context.isDisposed) {
          this.trackMaintenance(
            this.scheduleRunDisposal(run.id, 'canceled', 'reset actor before retest').finally(() => this.scheduleWake()),
          )
          continue
        }
        this.actors.delete(run.id)
      }
      const existingCtx = this.runtime.getRunContext(run.id)
      if (existingCtx && (existingCtx.isAborted || existingCtx.isDraining) && !existingCtx.isDisposed) {
        this.trackMaintenance(
          this.scheduleRunDisposal(run.id, 'canceled', 'reset aborted context before retest').finally(() => this.scheduleWake()),
        )
        continue
      }
      const retests = this.storage.workerList(run.id).filter(w => w.phase === 'retest' && w.status === 'queued')
      for (const worker of retests) {
        if (this.active.has(worker.id)) continue
        this.startRetestWorker(run, worker)
      }
    }

    // 3. Process runnable runs
    const profiles = this.deterministicOnly ? [] : privateModelProfiles(this.storage) // `--no-llm` never loads a model profile
    for (const run of this.storage.runnable()) {
      const tenantId = this.runTenantId(run)
      if (this.runtime.killSwitch.isActive(tenantId)) {
        settleOrReport(run.id, 'run.kill_switch_pause', () => {
          if (run.status === 'running') {
            this.storage.updateRun(run.id, { status: 'paused' })
            this.safeEvent(run.id, 'run.kill_switch_paused', 'Run paused because emergency kill switch is active.', { tenantId })
          }
        }, (rid, k, m, d) => this.safeEvent(rid, k, m, d), { tenantId })
        this.scheduleRunDisposal(run.id, 'canceled', 'kill switch tripped')
        continue
      }
      const draining = this.disposingRuns.get(run.id)
      if (draining) {
        this.trackMaintenance(draining.finally(() => this.scheduleWake()))
        continue
      }
      const existingActor = this.actors.get(run.id)
      if (existingActor && (existingActor.isDisposed || existingActor.isTerminal || existingActor.state === 'stopping' || existingActor.signal.aborted)) {
        if (!existingActor.context.isDisposed) {
          this.trackMaintenance(
            this.scheduleRunDisposal(run.id, 'canceled', 'reset actor on resume').finally(() => this.scheduleWake()),
          )
          continue
        }
        this.actors.delete(run.id)
      }
      const existingCtx = this.runtime.getRunContext(run.id)
      if (existingCtx && (existingCtx.isAborted || existingCtx.isDraining) && !existingCtx.isDisposed) {
        this.trackMaintenance(
          this.scheduleRunDisposal(run.id, 'canceled', 'reset aborted context on resume').finally(() => this.scheduleWake()),
        )
        continue
      }
      const actor = this.ensureRunActor(run)
      const desiredState = deriveRunActorState(run)
      actor.reconcileWithPersisted(desiredState, `runnable:${run.status}:${run.phase}`)
      this.shadowRuns.observe(run, this.active.values())
      this.ensureEffectiveConfigRecorded(run, profiles)
      if (this.storage.checkBudgetExceeded(run.id)) continue
      this.ensureVariantSweepsForConfirmedFindings(run)
      this.routeOperatorBoardMessages(run)
      this.reapOrphanedAssignments(run)
      this.emitRunLiveness(run)

      if (profiles.length) {
        this.reconPlanner.startCoordinator(run, profiles)
      }

      if (
        run.capabilityTier >= 2 &&
        run.approvedPersonaIds.length > 0 &&
        (run.phase === 'threat_model' || run.phase === 'investigation' || run.phase === 'verification') &&
        this.needsLoginPersonaAuth(run)
      ) {
        this.ensureRunPersonasAuthenticated(run)
        continue
      }

      if (run.phase === 'threat_model' || run.phase === 'investigation') { // pure v9 owns live runs; the Recall v10 matrix sweep is the sole `--no-llm` path
        if (!this.threatModeling.has(run.id)) this.startThreatModel(run, profiles)
        continue
      }

      if (run.phase === 'verification') {
        this.driveVerification(run)
        continue
      }
    }
  }

  // --- Phase 1: Round-0 Threat Model & Initial Baseline Checks ---

  /** Composition-root inputs for `composeRun` (app-lifetime collaborators + this engine's scope/claim/quarantine hooks). */
  private runComposeDeps(
    run: Run, profiles: readonly ResolvedModelProfile[], signal: AbortSignal): Parameters<AppRuntime['composeRun']>[0] {
    return {
      storage: this.storage, broker: this.broker, browser: this.browser,
      personaAuth: this.personaAuth, canaryBroker: this.canaryBroker, backend: this.backend,
      maxDurationMs: this.runMaxDurationMs(run), profiles, signal, permitted: (r, o) => this.permitted(r, o),
      ...(this.turnTimeouts ? { turnTimeouts: this.turnTimeouts } : {}),
      claimLiveAssignment: a => {
        const registry = this.claimRegistry, reportError: typeof this.safeEvent = (id, k, m, d) => this.safeEvent(id, k, m, d)
        const h = claimAssignment(this.storage, { runId: a.runId, assignmentId: a.id, leaseKind: 'investigation', registry, reportError })
        return h ? () => { this.claimRegistry.unregister(a.id, h.lease) } : null
      },
      priorQuarantine: r => [...this.reconPlanner.getQuarantinedOriginRecords(r).values()],
    }
  }

  private startThreatModel(run: Run, profiles: readonly ResolvedModelProfile[]) {
    const useV9 = !this.deterministicOnly, controller = new AbortController() // pure v9 owns live runs; `--no-llm` always runs the Recall v10 matrix sweep (the sole `--no-llm` path)
    const task: CoordinatorTask = { controller, goalRevision: run.goalRevision, scopeRevision: run.scopeRevision }
    this.threatModeling.set(run.id, task)
    const spawned = this.spawnRunTask(run.id, useV9 ? 'v9-option7' : 'v10-matrix-nollm', async signal => {
      const worldState = openV9RunWorldState(run.id) // run's WireTemplateCatalog registered BEFORE Phase-0 (prepareRunForV9) and adopted by the v9 seam; released on every exit path below
      try { if (useV9) assertV9ModelConfigured(this.storage, run, profiles); await joinScanStartRepoSync(this.storage, run, signal) // fail fast without a model on live runs; REPO-SYNC-DESIGN(a): refresh linked repos + pin scanned HEAD SHAs before discovery
        const prepared = await this.reconPlanner.prepareRunForV9(run, task)
        const concurrency = {
          approvedHosts: () => this.approvedOriginsSet(run).size,
          mountedRepos: () => this.projectReposMount(run.projectId).mountedRepos.length,
          explicitOverride: this.workerConcurrencyOverride,
        }
        // ONE composition root per run (`RunGraph`) + ONE shared `RunSession`; the mode is only the `TurnSource`.
        const graph = this.runtime.composeRun(this.runComposeDeps(run, profiles, signal), prepared)
        if (useV9) await runRunSession(graph, prepared, createLlmTurnSource(concurrency))
        else await runRunSession(graph, prepared, createNullTurnSource())
      } catch (error) {
        if (!this.currentCoordinator(run.id, task)) return
        const msg = redact(error instanceof Error ? error.message : String(error)).slice(0, 300)
        this.storage.transaction(() => {
          const current = this.storage.run(run.id)
          this.storage.setStatus(current, 'failed')
          this.storage.event(run.id, 'threat_model.failed', `Threat modeling failed: ${msg}`)
          this.storage.writeReport(this.storage.run(run.id), true)
        })
      } finally {
        this.threatModeling.delete(run.id)
        releaseV9RunWorldState(run.id, worldState)
        closeUnsettledRun(this.storage, run.id, controller.signal.aborted || signal.aborted)
        this.scheduleWake()
      }
    }, { controller })
    if (!spawned.started) this.threatModeling.delete(run.id)
  }

  // --- Phase 2: Closed-Loop Investigation & Debounced Stateless Planner ---

  /**
   * Run-meta emission: the structured dispatch funnel for the whole run, plus the stranded-ready
   * invariant verdict. `stopReason` comes from the persisted run status so a wall-clock/budget stop
   * is reported as such (and therefore never counted as a violation).
   */
  protected recordDispatchFunnelSummary(runId: string): void {
    const funnel = this.dispatchFunnels.get(runId)
    if (!funnel) return
    let currentRun: Run
    try { currentRun = this.storage.run(runId) } catch { return }
    const status = currentRun.status
    const stopReason: DispatchStopReason = status === 'paused'
      ? 'run_paused'
      : status === 'stopped' ? 'run_stopped' : funnel.stopReason
    const latestSteps = this.storage.listChainSteps(runId)
    const knownFacts = new Set(this.reconPlanner.pageAll((offset, limit) =>
      this.storage.listFacts(runId, { includeTainted: true, limit, offset })).map(fact => fact.id))
    const unavailableOrigins = this.reconPlanner.unavailableOriginsForRun(currentRun)
    const remainingReady = dispatchableReadySteps(latestSteps, knownFacts, unavailableOrigins).length
    const dispatched = latestSteps.filter(step => step.assignedWorkerId !== null).length
    const blocked = permanentlyBlockedStepIds(latestSteps, knownFacts, unavailableOrigins).length
    const evaluation = evaluateDispatchStop({
      decision: STRANDED_READY_STOP_REASONS.includes(stopReason) ? 'stop' : 'continue',
      reason: stopReason,
      remainingReady,
      freeSlots: 0,
      inFlight: latestSteps.filter(step => step.status === 'running').length,
      budgetExhausted: stopReason === 'budget_exhausted',
      requestExhausted: stopReason === 'requests_exhausted',
      wallExhausted: stopReason === 'wallclock_exhausted' || stopReason === 'run_stopped',
    })
    const strandedEventsBefore = this.strandedReadyEvents.get(runId) ?? 0
    if (evaluation.stranded) {
      this.noteStrandedReadySteps(runId, {
        roundNo: funnel.roundNo, stopReason, remainingReady, dispatched, planned: funnel.planned,
      })
    }
    const strandedEvents = this.strandedReadyEvents.get(runId) ?? 0
    try {
      this.storage.event(
        runId,
        'planner.funnel.summary',
        `Dispatch funnel: planned ${funnel.planned}, enqueued ${funnel.enqueued}, dispatched ${dispatched}, ready ${remainingReady}, blocked ${blocked}, stop ${stopReason}, stranded events ${strandedEvents}.`,
        {
          ...funnel, stopReason, remainingReadyAtStop: status === 'running' ? 0 : remainingReady,
          dispatched, filteredDep: blocked, strandedEvents,
          stranded: evaluation.stranded || strandedEventsBefore > 0,
        },
      )
    } catch { /* metrics are best-effort */ }
  }

  // --- On-Demand / Opt-In Air-Gapped Verified Patch Workflow (§4.6) ---

  async runPatchWorkflow(
    runId: string,
    findingId: string,
    repoOverride?: string,
    signal?: AbortSignal,
  ): Promise<PatchProposal> {
    const run = this.storage.run(runId)
    const findingRow = findPatchableFindingRow(this.storage, run.id, findingId)

    const hydratedFinding: Finding = {
      ...findingRow.finding,
      verificationTier: findingRow.verificationTier ?? findingRow.finding.verificationTier,
      codeLocations: findingRow.codeLocations ?? findingRow.finding.codeLocations,
    }
    if (hydratedFinding.status !== 'confirmed' && hydratedFinding.status !== 'static_verified') {
      throw new Error('Verified patch generation requires a confirmed or static_verified finding.')
    }

    const { reposDir, mountedRepos } = this.projectReposMount(run.projectId)
    if (!reposDir || !mountedRepos.length) {
      throw new Error('No mounted source repository found for this project. Sync a GitHub repo first.')
    }
    const repo = repoOverride?.trim() || hydratedFinding.codeLocations?.[0]?.repo || mountedRepos[0]
    const profiles = privateModelProfiles(this.storage)
    const personas = resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds)
    const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: this.storage.directory })
    custody.registerPersonas(personas)
    const secrets = mergeRunSecretsWithCustody([], personaSecrets(personas), custody)

    // Gate 6: when a local-lab target exists, rebuild the patched lab and replay the finding's spec.
    // A temporary `retest` assignment supplies the scoped grant (no interactive worker needed).
    let labRetest: Parameters<typeof generateAndReviewPatch>[0]['labRetest'] | undefined
    let retestClaim: ClaimHandle | null = null
    const labHandle = this.getLabTargetHandle(run.id)
    const findingSpecId = findingRow.replaySpecId ?? hydratedFinding.replaySpecId ?? null
    if (labHandle && findingSpecId) {
      try {
        const specRow = this.storage.getReplaySpec(run.id, findingSpecId)
        const approvedOrigins = this.approvedOriginsSet(run)
        if (specRow.sourceOrigins.every(o => approvedOrigins.has(o))) {
          const retestWorker = this.storage.makeWorker(
            run, 'retest', run.candidates.find(c => c.id === findingRow.assetId),
            `Patch Gate 6 retest · ${hydratedFinding.title.slice(0, 70)}`,
            `Deterministic post-patch retest of replay spec ${specRow.id}.`,
            { stepId: findingRow.id, sourceOrigins: specRow.sourceOrigins },
          )
          retestClaim = claimAssignment(this.storage, {
            runId: run.id, assignmentId: retestWorker.id, leaseKind: 'patch_retest',
            registry: this.claimRegistry, reportError: (id, k, m, d) => this.safeEvent(id, k, m, d),
          })
          const claimedRetest = retestClaim?.assignment ?? retestWorker
          const retestJob: Active = { assignment: claimedRetest, origins: new Set(specRow.sourceOrigins), controller: new AbortController() }
          const { grant: retestGrant } = this.buildGrant(retestJob, run, approvedOrigins)
          const controlStep = specRow.spec.kind === 'http_chain'
            ? specRow.spec.steps.find(step => step.role === 'control') ?? specRow.spec.steps[0]
            : undefined
          labRetest = {
            labRunner: this.labRunner,
            runId: run.id,
            replaySpec: specRow.spec,
            broker: this.broker,
            browser: this.browser,
            canaryBroker: this.canaryBroker,
            backend: this.backend,
            grant: retestGrant,
            storage: this.storage,
            assignmentId: claimedRetest.id,
            ...(controlStep ? {
              baselineCaller: {
                origin: controlStep.request.origin,
                method: controlStep.request.method,
                pathAndQuery: controlStep.request.pathAndQuery,
                persona: controlStep.request.persona,
                ...(controlStep.request.headers ? { headers: controlStep.request.headers } : {}),
                ...(controlStep.request.jsonBody !== undefined ? { body: JSON.stringify(controlStep.request.jsonBody) } : {}),
              },
              baselineExpectStatus: [200, 201, 204],
            } : {}),
            sanitizedRepoDir: labHandle.sanitizedRepoDir,
          }
        }
      } catch {
        // Gate 6 stays unverified when the spec/lab context cannot be resolved.
      }
    }

    let result: Awaited<ReturnType<typeof generateAndReviewPatch>>
    try {
      result = await generateAndReviewPatch({
        runId: run.id,
        finding: hydratedFinding,
        repo,
        reposDir,
        backend: this.backend,
        modelProfiles: profiles,
        signal,
        secrets,
        ...(labRetest ? { labRetest } : {}),
        onUsage: u => this.storage.recordLlmSpend(run.id, { usd: u.costUsd, tokens: u.inputTokens + u.outputTokens }),
      })
    } finally {
      retestClaim?.settle({ status: 'complete', outcome: 'Patch Gate 6 retest finished.' })
    }

    const saved = this.storage.savePatchProposal({
      id: result.id,
      runId: run.id,
      findingId: hydratedFinding.id,
      repo: result.repo,
      status: result.status,
      callerCompatibility: result.callerCompatibility,
      diff: result.diff,
      codeLocations: result.codeLocations,
      reviewNotes: result.reviewNotes,
      dynamicRetestVerdict: result.dynamicRetestVerdict,
      secrets,
    })

    const anchorWorker = this.storage.workerList(run.id).at(-1)
    if (anchorWorker) {
      this.storage.addArtifact(
        run,
        anchorWorker,
        'patch',
        `Patch proposal (${saved.status}) · ${hydratedFinding.title.slice(0, 80)}`,
        JSON.stringify({
          patchId: saved.id,
          findingId: saved.findingId,
          repo: saved.repo,
          status: saved.status,
          callerCompatibility: saved.callerCompatibility,
          dynamicRetestVerdict: saved.dynamicRetestVerdict,
          gates: result.gates,
          reviewNotes: saved.reviewNotes,
          diff: saved.diff,
        }, null, 2),
        undefined,
        secrets,
      )
    }

    return saved
  }

  /**
   * Gate-6 auto-certification for confirmed CVSS >= 7.0 findings (`isGate6AdvisoryEligible`): run the verified patch
   * workflow (Gate-6 lab retest when a lab is up), then hand the proposal to the configured local advisory exporter.
   * Below-band findings return `null` untouched; nothing is ever submitted upstream.
   */
  async autoCertifyHighSeverityPatch(runId: string, findingId: string, exportBundle: Gate6AdvisoryExporter, signal?: AbortSignal) {
    const row = findPatchableFindingRow(this.storage, runId, findingId)
    const cvssScore = row.finding.cvssScore
    const gate = {
      status: row.status, cvssScore, supersededByFindingId: row.supersededByFindingId, verificationStatus: row.verificationClass,
    }
    if (!isGate6AdvisoryEligible(gate)) return null
    const patch = await this.runPatchWorkflow(runId, findingId, undefined, signal)
    const bundle = exportBundle({ runId, findingId, patch })
    this.safeEvent(runId, 'remediation.gate6.auto_certified', `Gate-6 auto-certification ran for a CVSS ${cvssScore} finding.`, {
      findingId, cvssScore, patchId: patch.id, patchStatus: patch.status, dynamicRetestVerdict: patch.dynamicRetestVerdict,
      certified: isGate6CertifiedPatch(patch), bundle: bundle.status === 'exported' ? bundle.bundleId : null, autoSubmitted: false,
    })
    return { patch, bundle }
  }

  private completeWorker(
    worker: Assignment,
    run: Run,
    summary: string,
    artifactIds: string[],
    checks?: CheckCoverage[],
    secrets: readonly NamedSecret[] = [],
  ) {
    return this.workerRunner.completeWorker(worker, run, summary, artifactIds, checks, secrets)
  }
}
/** Authoritative production `ExecutionOptions.turnTimeouts` (`KOVO_LLM_TURN_TIMEOUT_MS` bounded by run-safety budgets). */
export function productionTurnTimeouts(): V9TurnTimeoutOverrides {
  return resolveLlmTurnTimeoutBudgets(readEngineRunConfig())
}

export function execution(): Execution {
  const key = resolve(dataDirectory())
  const reg = getExecutionRegistry()
  let existing = reg.get(key)
  if (!existing) {
    existing = new Execution(store(), { turnTimeouts: productionTurnTimeouts() })
    reg.set(key, existing)
  }
  return existing
}
