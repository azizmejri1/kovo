/**
 * C17 zero-waterfall Swarm Coordinator (Move 5, seams C17-E10 / C17-E11 / C17-E12).
 *
 * Replaces the staged park-and-wait choreography with one T=0 launch, all concurrent and none blocking:
 *
 *   (a) the `$0`-LLM Autorize + matrix-sweep stage already finished inside `RunSession` (C24): its kernel-confirmed
 *       findings are on the blackboard and every unconfirmed `AutorizeAnomalyDossier` is a Tier-0 `autorize/*` unit;
 *   (b) one World & Auth Scout worker (no turn choke and no escrow park: hunters never wait on it);
 *   (c) an elastic Hunter-Verifier pool (C17-E11) over origin/module work units admitted by the C29 4-lane fair-share
 *       scheduler (`admitNextSwarmWorker`). T=0 seeds the floor (default 8); the first served turn opens the launch
 *       width, which the burn-rate pacer (`SwarmBurnRatePacer`) widens while spend lags, inside the LLM governor limit.
 *       Every worker runs under its finite work-class turn lease (`resolveSwarmWorkerLease`).
 *
 * `spawn_worker` is truly async (enqueue, return an ID now; the child runs when a slot frees). Every
 * kernel-confirmed finding fans out ONE Sibling-Sweep worker per origin/module/oracle (C17-E12). All
 * workers share ONE physical LLM-turn budget. Quarantined (tarpit) origins are skipped at launch and
 * abandoned mid-run via the injected breaker view, never stalling the pool. Every turn reaches the
 * durable transcript sink; `transcriptInvariantOk` reports `turnsUsed > 0 => durableTranscriptTurns > 0`.
 *
 * White-box runs (`codeAuditor` set) launch read-only streaming Code Auditors at T=0 beside the scout (2..4 domain
 * shards on a large repo, one otherwise): every streamed Exploit Blueprint that clears Gate A (`SwarmBlueprintGateA`)
 * becomes a `bp/*` unit on the `bp` lane. Claim leases renew on every worker turn; Pass-2 frontier units mint every 90s
 * or when the queue runs low.
 */
import type { Option7TurnRecord } from './live-transcript-writer.ts'
import { planAutorizeWorkUnits } from './autorize-handoff.ts'
import { armedRunSeedSurface } from './seed-surface.ts'
import { recordToolResultSizeTelemetry } from '../runtime/llm/token-telemetry.ts'
import {
  BRANCH_ECONOMY_HARD_CEILINGS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  SWARM_ZERO_ACTION_STALL_CIRCUIT_WORKERS,
  V9_GLOBAL_TURN_BUDGET_DEFAULTS,
} from '../run-safety-budgets.ts'
import {
  planSwarmWorkUnits,
  SwarmBlackboard,
  swarmClaimKey,
  swarmErrorText,
  swarmModuleIsDead,
  type SwarmConfirmedFinding,
  type SwarmExploitBlueprint,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'
import {
  defaultSwarmContextBudget,
  runSwarmWorkerLoop,
  swarmModuleSignals,
  swarmProtocolClusters,
  swarmUnitFocus,
  type SwarmSpawnRequest,
  type SwarmSpawnResult,
  type SwarmWorkerFocus,
  type SwarmWorkerHost,
  type SwarmWorkerSpec,
  type SwarmWorkerSummary,
} from './swarm-worker.ts'
import { CODE_AUDITOR_TOOL_NAMES, type CodeAuditorSummary } from './code-auditor-worker.ts'
import {
  BlueprintUnitQueue,
  blueprintVerificationOutcome,
  hunterWindDownFraction,
  renderAuditorWindDownNotice,
  swarmWindDownTrigger,
  type SwarmRunProgress,
  type SwarmWindDownState,
} from './swarm-wind-down.ts'
import { admitNextSwarmWorker, createSwarmAdmissionState } from './swarm-unit-admission.ts'
import {
  resolveSwarmWorkerLease,
  SWARM_POOL_WIDTH_PACED_EVENT,
  SwarmBurnRatePacer,
} from './swarm-hunter-pacing.ts'
import { SwarmBlueprintGateA } from './swarm-blueprint-admission.ts'
import { SwarmUnitTelemetry, swarmDropAccounting } from './swarm-unit-telemetry.ts'
import {
  requeueFairShare,
  subscribePreSwarmUnits,
  SWARM_PASS2_REFRESH_MS,
  SwarmFrontierLedger,
} from './swarm-unit-planning.ts'
import {
  aggregateAuditorSummaries,
  emitSwarmLaunchTelemetry,
  planAuditorShards,
  renderRouteCatalog,
  runCodeAuditorShard,
  siblingSweepPlan,
  type SwarmAuditorShard,
  type SwarmCodeAuditorLaunch,
  type SwarmCoordinatorOptions,
  type SwarmRunResult,
} from './swarm-coordinator-helpers.ts'

export type {
  SwarmCodeAuditorLaunch,
  SwarmCoordinatorOptions,
  SwarmQuarantineView,
  SwarmRunResult,
  SwarmTranscriptSink,
} from './swarm-coordinator-helpers.ts'

const DEFAULT_SWARM_HUNTER_MIN_CONCURRENCY = 8
const DEFAULT_SWARM_HUNTER_MAX_CONCURRENCY =
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency
/** Finite single-conversation runaway backstop (480 = the branch economy hard ceiling) behind every finite lease. */
export const SWARM_WORKER_RUNAWAY_TURN_BACKSTOP = BRANCH_ECONOMY_HARD_CEILINGS.maxTurns

interface PendingWorker {
  readonly spec: SwarmWorkerSpec
  /** Work-unit launches claim on the blackboard at launch time (skip when already claimed). */
  readonly claimOnLaunch: boolean
  readonly unit?: SwarmWorkUnit
}

const ZERO_COUNTS = { turnsUsed: 0, actionsExecuted: 0, confirmedFindings: 0, spawned: 0 } as const

export class SwarmCoordinator {
  readonly blackboard: SwarmBlackboard
  private readonly abort = new AbortController()
  private readonly host: SwarmWorkerHost
  private readonly units: SwarmWorkUnit[]
  /** Streamed Code Auditor `bp/*` units (signal-density ranked), claimed ahead of every planned unit. */
  private readonly blueprintUnits = new BlueprintUnitQueue()
  private readonly admissionState = createSwarmAdmissionState()
  private readonly pacer: SwarmBurnRatePacer
  private readonly gateA: SwarmBlueprintGateA
  /** Latched soft wind-down (run wall-clock / USD share crossed the threshold). */
  private windDown: SwarmWindDownState | null = null
  private auditorsActive = 0
  private readonly auditorSummaries: CodeAuditorSummary[] = []
  private auditorDedupedReads = 0
  /** Claim heartbeats, abandoned-lease recovery, Pass-2 frontier dedupe + retry candidates. */
  private readonly frontier: SwarmFrontierLedger
  private frontierTimer: ReturnType<typeof setInterval> | null = null
  private unsubscribeStream: (() => void) | null = null
  private readonly pending: PendingWorker[] = []
  private readonly summaries: SwarmWorkerSummary[] = []
  private readonly sweptSiblings = new Set<string>()
  /** Units already re-queued once behind live work because their module was observed all-404. */
  private readonly demotedDead = new Set<string>()
  private readonly quarantinedSeen = new Set<string>()
  private readonly poolMin: number
  private readonly poolMax: number
  private readonly maxTotalTurns: number
  /** `--seed-surface-only` ablation: the swarm is scoped to the seeded lead (no whole-repo Code Auditor). */
  private readonly seedOnly: boolean
  private running = 0
  /** Every live worker (scout included); `running` counts only hunter-pool slots. */
  private active = 0
  private peak = 0
  private seq = 0
  private turnsUsed = 0
  private siblingSweeps = 0
  private autorizeUnits = 0
  private spawnRejected = 0
  private idleWaiters: Array<() => void> = []
  private started = false
  private rampOpen = false
  /** First model-driver failure; rethrown when no driver call succeeded all run (unusable pool fails, never inert). */
  private firstDriverError: { readonly err: unknown } | null = null
  private driverOk = 0
  /** Consecutive finished workers that stalled with 0 actions executed (reset by any worker that acted). */
  private zeroActionStalls = 0
  private stallCircuitOpen = false
  private readonly toolResults = { calls: 0, bytes: 0, budgetApplied: 0 }
  private readonly unitLedger = new SwarmUnitTelemetry((kind, detail) => this.event(kind, detail))

  private readonly opts: SwarmCoordinatorOptions

  constructor(opts: SwarmCoordinatorOptions) {
    this.opts = opts
    this.blackboard = opts.blackboard ?? new SwarmBlackboard()
    this.poolMin = Math.max(1, opts.hunterPoolMin ?? DEFAULT_SWARM_HUNTER_MIN_CONCURRENCY)
    this.poolMax = Math.max(
      this.poolMin,
      opts.hunterPoolMax ?? DEFAULT_SWARM_HUNTER_MAX_CONCURRENCY,
    )
    this.maxTotalTurns = Math.max(1, opts.maxTotalTurns ?? V9_GLOBAL_TURN_BUDGET_DEFAULTS.minTurns)
    this.pacer = new SwarmBurnRatePacer(this.poolMax)
    this.gateA = new SwarmBlueprintGateA(this.blackboard, (kind, detail) => this.event(kind, detail))
    // High-signal modules (white-box role-guard leads, Server Actions, tRPC / GraphQL mutations) rank into wave 0;
    // Tier-0 `hyp/*` units come straight from the session's route-bound sink hypotheses and Tier-1 `proto/*` units
    // from the protocol surface (never on a `--seed-surface-only` ablation run, which scopes the swarm to the seeded
    // lead); observed all-404 modules rank last.
    const seedOnly = armedRunSeedSurface(opts.runId)?.only === true
    this.seedOnly = seedOnly
    this.units = planSwarmWorkUnits(opts.origins, opts.routes, swarmModuleSignals(opts.knowledge), {
      observations: this.blackboard.observationsFor(),
      ...(seedOnly
        ? {}
        : {
            leadUnits: planAutorizeWorkUnits(opts.origins, opts.autorizeDossiers ?? []),
            hypotheses: opts.knowledge.surface.sinkHypotheses,
            protocols: swarmProtocolClusters(opts.knowledge, opts.routes),
          }),
    })
    // External run abort drains the queue (not just the signal) so `whenIdle()` resolves instead of hanging.
    if (opts.signal?.aborted) this.stop()
    else opts.signal?.addEventListener('abort', () => this.externalAbort(), { once: true })
    this.host = {
      blackboard: this.blackboard,
      knowledge: opts.knowledge,
      routeCatalog: renderRouteCatalog(opts.routes),
      ...(opts.environmentContext ? { environmentContext: opts.environmentContext } : {}),
      ...(opts.personas ? { personas: opts.personas } : {}),
      onSeamEvent: (kind, detail) => this.event(kind, { ...detail }),
      onToolResult: (tool, result) => this.recordToolResult(tool, result),
      spawnWorker: req => this.spawnWorker(req),
      isOriginQuarantined: origin => this.isQuarantined(origin),
      turnBudgetExhausted: () => this.turnBudgetLeft() <= 0,
      runWindDownFraction: () => {
        const progress = this.sampleProgress()
        return progress ? hunterWindDownFraction(progress) : null
      },
      isRunStop: err => this.isRunStop(err),
      signal: this.abort.signal,
    }
    this.blackboard.onConfirmedFinding(f => this.spawnSiblingSweep(f))
    if (opts.onConfirmedFinding) this.blackboard.onConfirmedFinding(opts.onConfirmedFinding)
    this.blackboard.onBlueprintUnit((unit, bp) => this.queueBlueprintUnit(unit, bp))
    const discoveredOps = opts.knowledge.entries.length
    this.frontier = new SwarmFrontierLedger(this.blackboard, this.maxTotalTurns, discoveredOps)
    this.unitLedger.launch(opts.runId, this.frontier.admit(this.units))
    if (opts.breaker && !seedOnly)
      this.unsubscribeStream = subscribePreSwarmUnits(opts.breaker, u => this.admitStreamed(u))
  }

  /** Pre-swarm streamed Tier-0 units: deduped by claim key against planned work, fair-share merged into the queue. */
  private admitStreamed(units: readonly SwarmWorkUnit[]): void {
    const fresh = this.abort.signal.aborted ? [] : this.frontier.admit(units)
    if (fresh.length > 0) requeueFairShare(this.units, this.unitLedger.planned(fresh))
    if (this.started) this.autorizeUnits += fresh.length
    this.event('swarm.pre_swarm_units_admitted', {
      streamed: units.length,
      admitted: fresh.length,
      deduped: units.length - fresh.length,
    })
    if (this.started) queueMicrotask(() => this.pump())
  }

  /** `$0` Pass-2 frontier refresh (+ abandoned-lease recovery) without stopping the swarm. */
  private refreshFrontier(trigger: 'interval' | 'queue_low'): void {
    if (this.abort.signal.aborted || this.windDown) return
    for (const { claim, unit } of this.frontier.recoverExpired()) {
      this.units.unshift(unit)
      const { workerId, origin, module, leaseMs } = claim
      this.event('blackboard.lease_expired_recovered', { workerId, origin, module, leaseMs })
    }
    const res = this.frontier.refresh(this.opts.origins, o => this.isQuarantined(o))
    if (res.units.length === 0) return
    requeueFairShare(this.units, this.unitLedger.planned(res.units))
    this.event('swarm.pass2_dynamic_units_minted', {
      trigger,
      units: res.units.length,
      observedModules: res.observedModules,
      retried: res.retried.length,
      total: this.frontier.minted,
    })
  }

  /**
   * Per-tool result bytes into the run token telemetry (`topToolResultDrivers`; a byte-fitted page counts as a spill).
   * The `llm.tool_result.bytes_recorded` seam event fires on power-of-two call counts (log-bounded volume).
   */
  private recordToolResult(tool: string, result: string): void {
    const bytes = Buffer.byteLength(result, 'utf8')
    const spilled = result.includes('"truncated":true')
    recordToolResultSizeTelemetry({ runId: this.opts.runId, toolName: tool, bytes, spilled })
    this.toolResults.calls += 1
    this.toolResults.bytes += bytes
    if (spilled) this.toolResults.budgetApplied += 1
    const n = this.toolResults.calls
    if ((n & (n - 1)) === 0) this.event('llm.tool_result.bytes_recorded', { ...this.toolResults })
  }

  /** T=0 concurrent launch: World & Auth Scout and the hunter pool (Tier-0 `autorize/*` units first), no awaits. */
  start(): void {
    if (this.started) return
    this.started = true
    this.event('swarm_started', { origins: this.opts.origins.length, units: this.units.length })
    this.autorizeUnits = emitSwarmLaunchTelemetry(this.units, this.opts, (kind, detail) =>
      this.event(kind, detail),
    )
    if (this.abort.signal.aborted) return this.checkIdle()
    const brief =
      this.opts.scoutBrief ??
      'Map the world: attest tenants, record entity-creation recipes, share auth facts.'
    this.launch({ spec: this.spec('scout', brief), claimOnLaunch: false }, true)
    this.spawnAuditors()
    this.frontierTimer = setInterval(() => {
      this.refreshFrontier('interval')
      this.paceHunterPool()
      this.pump()
    }, SWARM_PASS2_REFRESH_MS)
    this.frontierTimer.unref?.()
    this.pump()
    for (const finding of this.opts.preConfirmed ?? [])
      this.blackboard.recordConfirmedFinding(finding)
  }

  /** Non-blocking `spawn_worker`: enqueue, return an ID now; the child runs when a slot frees. */
  spawnWorker(req: SwarmSpawnRequest): SwarmSpawnResult {
    const reject = (reason: string): SwarmSpawnResult => {
      this.spawnRejected += 1
      return { accepted: false, reason }
    }
    if (this.abort.signal.aborted) return reject('swarm stopping')
    if (this.turnBudgetLeft() <= this.running + this.pending.length)
      return reject('turn budget exhausted')
    if (req.focus && this.isQuarantined(req.focus.origin))
      return reject(`origin quarantined: ${req.focus.origin}`)
    const spec = { ...this.spec(req.role, req.brief, req.focus), parentId: req.parentId }
    this.pending.push({ spec, claimOnLaunch: false })
    this.event('swarm.workers.async_spawned', {
      workerId: spec.workerId,
      role: spec.role,
      parentId: req.parentId,
    })
    queueMicrotask(() => this.pump())
    return { accepted: true, workerId: spec.workerId }
  }

  /** Resolves once no worker runs, nothing is queued, and every unit is drained. */
  whenIdle(): Promise<void> {
    if (this.isIdle()) return Promise.resolve()
    return new Promise(resolve => this.idleWaiters.push(resolve))
  }

  stop(): void {
    if (!this.abort.signal.aborted) {
      const drop = this.dropAccounting()
      this.unitLedger.dropped()
      // Never a silent drop: every unit / pending worker a stop discards is accounted for (wind-down state included).
      if (drop.unitsDropped + drop.pendingDropped > 0) this.event('swarm.units_dropped', drop)
    }
    this.abort.abort()
    this.pending.length = 0
    this.units.length = 0
    this.blueprintUnits.clear()
    this.checkIdle()
  }

  private detachFrontier(): void {
    if (this.frontierTimer) clearInterval(this.frontierTimer)
    this.frontierTimer = null
    this.unsubscribeStream?.()
    this.unsubscribeStream = null
  }

  /** Queue state a stop would discard (`swarmDropAccounting`). */
  private dropAccounting() {
    return swarmDropAccounting(this.units, this.blueprintUnits, this.pending.length, this.windDown)
  }

  private externalAbort(): void {
    if (!this.abort.signal.aborted) this.event('swarm.run_aborted', this.dropAccounting())
    this.stop()
  }

  async run(): Promise<SwarmRunResult> {
    this.start()
    await this.whenIdle()
    this.unitLedger.flush()
    await this.opts.transcript.flush()
    if (this.firstDriverError && this.driverOk === 0) throw this.firstDriverError.err
    return this.result()
  }

  result(): SwarmRunResult {
    const durable = this.opts.transcript.turnsWritten()
    const visited = this.blackboard.originsVisited()
    const quarantined = this.opts.origins.filter(
      o => this.isQuarantined(o) || this.quarantinedSeen.has(o),
    )
    return {
      runId: this.opts.runId,
      workers: [...this.summaries],
      autorizeUnits: this.autorizeUnits,
      confirmedFindings: this.blackboard.confirmedFindings(),
      turnsUsed: this.turnsUsed,
      durableTranscriptTurns: durable,
      transcriptInvariantOk: this.turnsUsed === 0 || durable > 0,
      originsVisited: visited,
      originsQuarantined: quarantined,
      originsUncovered: this.opts.origins.filter(
        o => !visited.includes(o) && !quarantined.includes(o),
      ),
      siblingSweepsSpawned: this.siblingSweeps,
      spawnRejected: this.spawnRejected,
      peakConcurrency: this.peak,
      blackboard: this.blackboard.snapshot(),
      codeAuditor: aggregateAuditorSummaries(this.auditorSummaries),
      windDown: this.windDown,
      blueprintVerification: this.blueprintUnits.stats(),
    }
  }

  /**
   * Latch the soft wind-down once the run's wall-clock / USD share crosses the threshold: the Code Auditor flushes its
   * pending blueprints and hands off, and queued blueprint units (signal-density ranked) keep winning every free slot.
   */
  private checkWindDown(): SwarmWindDownState | null {
    if (this.windDown || this.abort.signal.aborted) return this.windDown
    const progress = this.sampleProgress()
    const state = progress ? swarmWindDownTrigger(progress) : null
    if (!state) return null
    this.windDown = state
    this.event('swarm.wind_down.entered', {
      ...state,
      turnsUsed: this.turnsUsed,
      codeAuditorActive: this.auditorsActive > 0,
      plannedUnitsQueued: this.units.length,
      blueprintUnitsQueued: this.blueprintUnits.length,
      pendingWorkers: this.pending.length,
      runningWorkers: this.running,
      blueprintVerification: this.blueprintUnits.stats(),
    })
    return state
  }

  /** Spec of one worker under its finite work-class lease (an explicit per-worker override still caps the loop). */
  private spec(
    role: SwarmWorkerSpec['role'],
    brief: string,
    focus?: SwarmWorkerFocus,
    unit?: SwarmWorkUnit,
  ): SwarmWorkerSpec {
    const workerId = `${role}-${++this.seq}`
    const crud = this.frontier.crudTurnCap
    const lease = resolveSwarmWorkerLease({ role, ...(focus ? { module: focus.module } : {}), unit, crud })
    const maxTurns = Math.min(
      this.opts.maxTurnsPerWorker ?? lease.maxTurns,
      SWARM_WORKER_RUNAWAY_TURN_BACKSTOP,
    )
    const preemptible = this.windDown === null
    const base = { workerId, role, brief, maxTurns, lease, windDownPreemptible: preemptible }
    return { ...base, ...(focus ? { focus } : {}) }
  }

  /** One run-progress sample (`null` without the seam; a failing seam is reported, never thrown into scheduling). */
  private sampleProgress(): SwarmRunProgress | null {
    try {
      return this.opts.runProgress?.() ?? null
    } catch (err) {
      this.event('swarm.wind_down.progress_failed', { error: swarmErrorText(err) })
      return null
    }
  }

  /** Burn-rate pacer tick (Pass-2 cadence): widen while spend lags, narrow on throttling, inside the governor. */
  private paceHunterPool(): void {
    const paced = this.rampOpen ? this.pacer.sample(this.sampleProgress()) : null
    if (paced) this.event(SWARM_POOL_WIDTH_PACED_EVENT, { ...paced, baseWidth: this.poolMax })
  }

  private turnBudgetLeft(): number {
    return this.maxTotalTurns - this.turnsUsed
  }

  private isQuarantined(origin: string): boolean {
    const hit = this.opts.breaker?.check(origin).quarantined ?? false
    if (hit && !this.quarantinedSeen.has(origin)) {
      this.quarantinedSeen.add(origin)
      this.event('origin_quarantined', { origin })
    }
    return hit
  }

  /** Elastic cap: T=0 seeds the floor; the first served turn opens the burn-rate paced width (>= launch width). */
  private poolCap(): number {
    return this.rampOpen ? this.pacer.width : this.poolMin
  }

  /** Per free slot: one 4-lane fair-share pick over `hyp/*`, `bp/*`, `autorize/*` and sweep (+ pending) work. */
  private pump(): void {
    if (this.started && this.units.length + this.pending.length < this.poolCap())
      this.refreshFrontier('queue_low')
    while (!this.abort.signal.aborted && this.running < this.poolCap()) {
      const next = admitNextSwarmWorker({
        state: this.admissionState,
        blueprints: this.blueprintUnits,
        units: this.units,
        windingDown: this.windDown !== null,
        pendingCount: () => this.pending.length,
        takePending: () => this.pending.shift(),
        claimUnit: unit => this.claimUnit(unit),
        onEvent: (kind, detail) => this.event(kind, detail),
      })
      if (!next) break
      this.launch(next, false)
    }
    this.checkIdle()
  }

  /** Claim one taken unit; `null` = skipped (quarantined origin, or an all-404 module demoted behind live work). */
  private claimUnit(unit: SwarmWorkUnit): PendingWorker | null {
    if (this.isQuarantined(unit.origin)) {
      this.event('unit_skipped_quarantined', { origin: unit.origin, module: unit.module })
      return null
    }
    // Broker traffic observed since planning: an all-404 module waits once behind the remaining live units.
    const key = unit.claimKey ?? swarmClaimKey(unit.origin, unit.module)
    if (
      !this.demotedDead.has(key) &&
      this.units.length > 0 &&
      swarmModuleIsDead(this.blackboard.observationsFor(unit.origin), unit.origin, unit.module)
    ) {
      this.demotedDead.add(key)
      this.units.push(unit)
      this.event('unit_demoted_dead_module', { origin: unit.origin, module: unit.module })
      return null
    }
    const brief =
      unit.brief ?? `Hunt and verify ${unit.module} on ${unit.origin}; spawn helpers for side leads.`
    return { spec: this.spec('hunter', brief, swarmUnitFocus(unit, key), unit), claimOnLaunch: true, unit }
  }

  /** A streamed blueprint that clears Gate A joins the `bp` lane and is pumped now. */
  private queueBlueprintUnit(unit: SwarmWorkUnit, blueprint: SwarmExploitBlueprint): void {
    if (this.abort.signal.aborted || !this.gateA.admit(unit, blueprint)) return
    this.blueprintUnits.push(this.unitLedger.planned(unit), blueprint)
    this.event('swarm.blueprint_unit.queued', {
      origin: unit.origin,
      module: unit.module,
      queued: this.blueprintUnits.length,
    })
    queueMicrotask(() => this.pump())
  }

  /** T=0 white-box Code Auditors beside the scout (no hunter slot); black-box / `--seed-surface-only` runs skip them. */
  private spawnAuditors(): void {
    const launch = this.opts.codeAuditor
    if (!launch || this.seedOnly) {
      this.event('swarm.code_auditor.skipped', {
        reason: launch ? 'seed_surface_only' : 'no_whitebox_repo',
      })
      return
    }
    for (const shard of planAuditorShards(this.opts.knowledge.entries))
      this.launchCodeAuditor(launch, shard)
  }

  /** One auditor; a sharded one gets a domain directive + the board's deduplicated audited-file ledger. */
  private launchCodeAuditor(launch: SwarmCodeAuditorLaunch, shard: SwarmAuditorShard): void {
    const workerId = `code_auditor-${++this.seq}`
    const sharded = shard.count > 1
    this.active += 1
    this.auditorsActive += 1
    const toolNames = [...(launch.toolNames ?? CODE_AUDITOR_TOOL_NAMES)]
    const shardDetail = sharded ? { shard: shard.index, shards: shard.count } : {}
    this.event('swarm.code_auditor.started', { workerId, toolNames, ...shardDetail })
    const auditorRun = runCodeAuditorShard(
      {
        workerId,
        driver: launch.driver,
        ...(launch.toolNames ? { toolNames: launch.toolNames } : {}),
        executeSource: this.gateA.trackAuditor(workerId, this.opts.executeTool),
        host: {
          blackboard: this.blackboard,
          knowledge: this.opts.knowledge,
          origins: this.opts.origins.filter(o => !this.isQuarantined(o)),
          signal: this.abort.signal,
          turnBudgetExhausted: () => this.turnBudgetLeft() <= 0,
          isRunStop: err => this.isRunStop(err),
          windDownNotice: () => {
            const state = this.checkWindDown()
            return state ? renderAuditorWindDownNotice(state) : null
          },
          onEvent: (kind, detail) => this.event(kind, { ...detail }),
        },
        onTurn: record => this.recordTurn(record),
        onDriverOutcome: o => {
          if (o.ok) this.driverOk += 1
          else this.firstDriverError ??= { err: o.err }
        },
        contextBudget: this.opts.contextBudget ?? defaultSwarmContextBudget(),
      },
      shard,
      () => {
        this.auditorDedupedReads += 1
      },
    )
    void auditorRun
      .catch((err): CodeAuditorSummary => {
        const stopped = this.isRunStop(err)
        this.event('worker_crashed', { workerId, error: swarmErrorText(err) })
        if (stopped) this.stop()
        const stopReason = stopped ? 'aborted' : 'driver_error'
        return { workerId, turnsUsed: 0, blueprintsEmitted: 0, stopReason }
      })
      .then(summary => {
        this.active -= 1
        this.auditorsActive -= 1
        this.auditorSummaries.push(summary)
        this.event('swarm.code_auditor.finished', { ...summary, toolNames, ...shardDetail })
        if (sharded && this.auditorsActive === 0)
          this.event('swarm.sharded_auditor_blueprints', {
            shards: shard.count,
            blueprintsByShard: this.auditorSummaries.map(s => s.blueprintsEmitted),
            blueprintUnits: this.blackboard.snapshot().blueprints,
            dedupedReads: this.auditorDedupedReads,
          })
        if (summary.stopReason === 'terminated' && summary.terminationReason !== 'request_aborted')
          this.stop()
        this.pump()
      })
  }

  private launch(item: PendingWorker, isScout: boolean): void {
    const { spec } = item
    const focus = spec.focus
    if (focus && this.isQuarantined(focus.origin)) return
    if (item.claimOnLaunch && focus) {
      const claim = this.blackboard.tryClaim({
        origin: focus.origin,
        module: focus.module,
        workerId: spec.workerId,
      })
      if (!claim) return
      if (item.unit) this.unitLedger.claimed(item.unit, spec.workerId)
      const admitted =
        item.unit && spec.lease ? this.frontier.noteClaimed(spec.workerId, item.unit, spec.lease) : null
      if (admitted) this.event(admitted.kind, admitted.detail)
    } else if (focus) {
      this.blackboard.markOriginVisited(focus.origin)
    }
    this.active += 1
    if (!isScout) this.running += 1
    this.peak = Math.max(this.peak, this.running)
    this.event('worker_started', {
      workerId: spec.workerId,
      role: spec.role,
      origin: focus?.origin,
    })
    void runSwarmWorkerLoop({
      spec,
      driver: this.opts.driver,
      executeTool: this.opts.executeTool,
      host: this.host,
      onTurn: record => this.recordTurn(record),
      ...(this.opts.contextBudget ? { contextBudget: this.opts.contextBudget } : {}),
      onDriverOutcome: o => {
        if (o.ok) this.driverOk += 1
        else this.firstDriverError ??= { err: o.err }
      },
    })
      .catch(err => this.crashSummary(spec, err))
      .then(summary => this.finish(item, summary, isScout))
  }

  private isRunStop(err: unknown): boolean {
    return this.abort.signal.aborted || (this.opts.isRunStop?.(err) ?? false)
  }

  private crashSummary(spec: SwarmWorkerSpec, err: unknown): SwarmWorkerSummary {
    if (this.isRunStop(err)) {
      this.event('swarm.run_stopped', { workerId: spec.workerId, error: swarmErrorText(err) })
      this.stop()
      return { workerId: spec.workerId, role: spec.role, ...ZERO_COUNTS, stopReason: 'aborted' }
    }
    this.event('worker_crashed', { workerId: spec.workerId, error: swarmErrorText(err) })
    return { workerId: spec.workerId, role: spec.role, ...ZERO_COUNTS, stopReason: 'driver_error' }
  }

  private finish(item: PendingWorker, summary: SwarmWorkerSummary, isScout: boolean): void {
    this.active -= 1
    if (!isScout) this.running -= 1
    this.summaries.push(summary)
    this.frontier.noteFinished(summary.workerId, summary.confirmedFindings > 0)
    const key = item.spec.focus?.claimKey
    if (key && item.claimOnLaunch) {
      this.blackboard.releaseClaim(key, item.spec.workerId, summary.stopReason)
      const outcome = blueprintVerificationOutcome(summary)
      this.blueprintUnits.recordOutcome(key, outcome)
      this.gateA.noteOutcome(key, outcome)
      if (item.unit) this.unitLedger.completed(item.unit, summary)
    }
    this.event('worker_finished', {
      workerId: summary.workerId,
      stopReason: summary.stopReason,
      ...(summary.terminationReason !== undefined
        ? { terminationReason: summary.terminationReason }
        : {}),
      turns: summary.turnsUsed,
      ...(summary.leaseYield !== undefined ? { leaseYield: summary.leaseYield } : {}),
    })
    this.observeTermination(summary)
    this.pump()
  }

  /**
   * Run deadline / abort / budget surfaced by the turn driver, or a zero-action stall streak: stop pumping.
   * A request-scoped (`request_aborted`) termination ends only that worker; the swarm keeps pumping.
   */
  private observeTermination(summary: SwarmWorkerSummary): void {
    if (summary.stopReason === 'aborted') return this.stop()
    if (summary.stopReason === 'terminated' && summary.terminationReason !== 'request_aborted') {
      if (!this.abort.signal.aborted) {
        this.event('swarm.run_terminated', {
          workerId: summary.workerId,
          terminationReason: summary.terminationReason ?? null,
          ...this.dropAccounting(),
        })
      }
      this.stop()
      return
    }
    if (summary.actionsExecuted > 0) this.zeroActionStalls = 0
    else if (summary.stopReason === 'stalled') this.zeroActionStalls += 1
    if (this.stallCircuitOpen || this.zeroActionStalls < SWARM_ZERO_ACTION_STALL_CIRCUIT_WORKERS)
      return
    this.stallCircuitOpen = true
    this.event('swarm.stall_circuit_open', {
      consecutiveZeroActionStalls: this.zeroActionStalls,
      threshold: SWARM_ZERO_ACTION_STALL_CIRCUIT_WORKERS,
      lastWorkerId: summary.workerId,
      ...this.dropAccounting(),
      workersFinished: this.summaries.length,
    })
    this.stop()
  }

  private recordTurn(record: Option7TurnRecord): void {
    this.turnsUsed += 1
    const n = this.frontier.heartbeat(record.branchId) ? this.frontier.renewals : 0
    if (n > 0 && (n & (n - 1)) === 0)
      this.event('blackboard.lease_heartbeats_renewed', {
        renewals: n,
        holders: this.frontier.holderCount,
      })
    this.checkWindDown()
    this.opts.transcript.recordTurn(record)
    this.event('swarm.durable_transcript.turns_written', {
      workerId: record.branchId,
      turn: record.turn,
      turnsUsed: this.turnsUsed,
    })
    if (!this.rampOpen) {
      this.rampOpen = true
      queueMicrotask(() => this.pump())
    }
  }

  /** C17-E12: one Sibling-Sweep worker per origin/module/oracle for each new kernel-confirmed finding. */
  private spawnSiblingSweep(finding: SwarmConfirmedFinding): void {
    const { key, module, siblings, brief } = siblingSweepPlan(finding, this.opts.routes)
    if (this.sweptSiblings.has(key)) return
    this.sweptSiblings.add(key)
    const res = this.spawnWorker({
      role: 'sibling_sweep',
      brief,
      focus: { origin: finding.origin, module },
      parentId: finding.workerId,
    })
    if (res.accepted) this.siblingSweeps += 1
    this.event('swarm.sibling_sweep.spawned', {
      findingId: finding.findingId,
      accepted: res.accepted,
      siblings: siblings.length,
    })
  }

  private isIdle(): boolean {
    return (
      this.started &&
      this.active === 0 &&
      this.pending.length === 0 &&
      this.units.length === 0 &&
      this.blueprintUnits.length === 0
    )
  }

  private checkIdle(): void {
    if (!this.isIdle()) return
    this.detachFrontier()
    const waiters = this.idleWaiters
    this.idleWaiters = []
    for (const resolve of waiters) resolve()
  }

  private event(kind: string, detail: Record<string, unknown>): void {
    try {
      this.opts.onEvent?.(kind, detail)
    } catch {
      /* telemetry observers never break scheduling */
    }
  }
}

/** Convenience: construct, launch at T=0, and await the drained swarm. */
export function runSwarm(opts: SwarmCoordinatorOptions): Promise<SwarmRunResult> {
  return new SwarmCoordinator(opts).run()
}
