/**
 * C17 zero-waterfall Swarm Coordinator (Move 5, seams C17-E10 / C17-E11 / C17-E12).
 *
 * Replaces the staged park-and-wait choreography with one T=0 launch, all concurrent and none blocking:
 *
 *   (a) the `$0`-LLM Autorize + matrix-sweep stage already finished inside `RunSession` (C24): its kernel-confirmed
 *       findings are on the blackboard and every unconfirmed `AutorizeAnomalyDossier` is a Tier-0 `autorize/*` unit;
 *   (b) one World & Auth Scout worker (no turn choke and no escrow park: hunters never wait on it);
 *   (c) an elastic Hunter-Verifier pool (C17-E11) over origin/module work units, interleaved
 *       round-robin across origins so the first wave reaches every in-scope origin. T=0 seeds the
 *       floor (default 8); the first served turn opens the ceiling (default 16).
 *
 * `spawn_worker` is truly async (enqueue, return an ID now; the child runs when a slot frees). Every
 * kernel-confirmed finding fans out ONE Sibling-Sweep worker per origin/module/oracle (C17-E12). All
 * workers share ONE physical LLM-turn budget. Quarantined (tarpit) origins are skipped at launch and
 * abandoned mid-run via the injected breaker view, never stalling the pool. Every turn reaches the
 * durable transcript sink; `transcriptInvariantOk` reports `turnsUsed > 0 => durableTranscriptTurns > 0`.
 *
 * White-box runs (`codeAuditor` set) also launch ONE read-only streaming Code Auditor at T=0 beside the scout: every
 * Exploit Blueprint it streams onto the board becomes a `bp/*` unit claimed ahead of every planned unit, and the swarm
 * stays alive while the auditor audits (no fixed-turn barrier: hunters never wait on it).
 */
import type { Option7TurnRecord } from './live-transcript-writer.ts'
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import {
  AUTORIZE_HANDOFF_TIER0_UNITS,
  isAutorizeUnitModule,
  planAutorizeWorkUnits,
} from './autorize-handoff.ts'
import type { AutorizeAnomalyDossier } from './autorize-confirm.ts'
import type { GridRoute } from './proxy-grid.ts'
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
  routeModuleOf,
  SwarmBlackboard,
  swarmClaimKey,
  swarmErrorText,
  swarmModuleIsDead,
  isHypothesisUnitModule,
  isProtocolUnitModule,
  type SwarmBlackboardSnapshot,
  type SwarmConfirmedFinding,
  type SwarmExploitBlueprint,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'
import {
  defaultSwarmContextBudget,
  runSwarmWorkerLoop,
  swarmModuleSignals,
  swarmProtocolClusters,
  type SwarmContextBudget,
  type SwarmSpawnRequest,
  type SwarmSpawnResult,
  type SwarmToolExecutor,
  type SwarmWorkerFocus,
  type SwarmWorkerHost,
  type SwarmWorkerSpec,
  type SwarmWorkerSummary,
  type SwarmWorkerTurnDriver,
} from './swarm-worker.ts'
import type { GuardPersona } from './swarm-unverified-guard.ts'
import {
  CODE_AUDITOR_TOOL_NAMES,
  runCodeAuditorLoop,
  type CodeAuditorSummary,
  type CodeAuditorTurnDriver,
} from './code-auditor-worker.ts'
import {
  BlueprintUnitQueue,
  blueprintVerificationOutcome,
  renderAuditorWindDownNotice,
  swarmWindDownTrigger,
  type BlueprintQueueStats,
  type SwarmRunProgress,
  type SwarmWindDownState,
} from './swarm-wind-down.ts'
import { countBy, takePlannedUnit, windDownSkipDetail } from './swarm-unit-admission.ts'

/** Structural view of `HostTimeoutBreaker` (the run's breaker is injected, never constructed here). */
export interface SwarmQuarantineView {
  check(origin: string): { readonly quarantined: boolean }
}

/** Structural subset of `V9DurableTranscriptWriter`. */
export interface SwarmTranscriptSink {
  recordTurn(record: Option7TurnRecord): void
  flush(): Promise<void>
  turnsWritten(): number
}

/** White-box Code Auditor launch (its source tools run through the swarm's `executeTool`). */
export interface SwarmCodeAuditorLaunch {
  readonly driver: CodeAuditorTurnDriver
  /** The surface `driver` offers (`codeAuditorToolNames`); omitted => the minimal surface. */
  readonly toolNames?: readonly string[]
}

export interface SwarmCoordinatorOptions {
  readonly runId: string
  readonly origins: readonly string[]
  readonly routes: readonly GridRoute[]
  readonly knowledge: AppKnowledgeIndex
  readonly driver: SwarmWorkerTurnDriver
  readonly executeTool: SwarmToolExecutor
  readonly transcript: SwarmTranscriptSink
  readonly blackboard?: SwarmBlackboard
  /** White-box repo attached: launch the streaming Code Auditor; `null` / omitted on black-box scans (skipped). */
  readonly codeAuditor?: SwarmCodeAuditorLaunch | null
  /** Pre-swarm `$0` Autorize dossiers (`RunSession.autorizeDossiers`): unconfirmed ones become Tier-0 `autorize/*` units. */
  readonly autorizeDossiers?: readonly AutorizeAnomalyDossier[]
  /** Kernel-confirmed pre-swarm findings: recorded on the board at launch, so each fans out its Sibling-Sweep worker. */
  readonly preConfirmed?: readonly SwarmConfirmedFinding[]
  readonly breaker?: SwarmQuarantineView | null
  readonly hunterPoolMin?: number
  readonly hunterPoolMax?: number
  /** Shared physical LLM-turn budget across every worker (resolve from the run's V9 global turn budget). */
  readonly maxTotalTurns?: number
  /**
   * Explicit per-worker turn override (tests / operators), clamped to the runaway backstop. Default: none — workers end
   * on `complete()`, `OPTION7_BRANCH_STALL_TURNS`, or the run's global USD / wall-clock / turn budget, with only the
   * finite `SWARM_WORKER_RUNAWAY_TURN_BACKSTOP` behind them.
   */
  readonly maxTurnsPerWorker?: number
  readonly scoutBrief?: string
  /** Per-run LLM context budget every worker's `ContextCompactor` and host tools share (default: built-in profile). */
  readonly contextBudget?: SwarmContextBudget
  /** Optional shared environment header (allowed origins, personas, world state) in the KV prefix. */
  readonly environmentContext?: string
  /** Structured persona roles (run principals) for every worker's verify-before-complete guard. */
  readonly personas?: readonly GuardPersona[]
  readonly signal?: AbortSignal
  /** B3: a worker unwinding on a run stop (budget / abort / deadline) halts the whole pool. */
  readonly isRunStop?: (err: unknown) => boolean
  /** Run wall-clock / USD consumption: past `SWARM_WIND_DOWN_BUDGET_FRACTION` the swarm winds down (flush + verify). */
  readonly runProgress?: () => SwarmRunProgress
  readonly onEvent?: (kind: string, detail: Readonly<Record<string, unknown>>) => void
}

export interface SwarmRunResult {
  readonly runId: string
  readonly workers: readonly SwarmWorkerSummary[]
  /** Tier-0 `autorize/*` units scheduled from the pre-swarm dossiers. */
  readonly autorizeUnits: number
  readonly confirmedFindings: readonly SwarmConfirmedFinding[]
  readonly turnsUsed: number
  readonly durableTranscriptTurns: number
  readonly transcriptInvariantOk: boolean
  readonly originsVisited: readonly string[]
  readonly originsQuarantined: readonly string[]
  readonly originsUncovered: readonly string[]
  readonly siblingSweepsSpawned: number
  readonly spawnRejected: number
  readonly peakConcurrency: number
  readonly blackboard: SwarmBlackboardSnapshot
  /** Streaming Code Auditor outcome (`null` when no white-box repo was attached). */
  readonly codeAuditor: CodeAuditorSummary | null
  /** Soft wind-down entered before the run ended (`null` when the run never crossed the threshold). */
  readonly windDown: SwarmWindDownState | null
  /** Streamed blueprint verification accounting (launched / confirmed / refuted / still queued). */
  readonly blueprintVerification: BlueprintQueueStats
}

const DEFAULT_SWARM_HUNTER_MIN_CONCURRENCY = 8
const DEFAULT_SWARM_HUNTER_MAX_CONCURRENCY =
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency
const MAX_CATALOG_LINES = 160 // kovo-cap: render:route-catalog-prompt (tail counted, repo_search pages it)
/** Finite single-conversation runaway backstop (480 = the branch economy hard ceiling), never a per-worker budget. */
export const SWARM_WORKER_RUNAWAY_TURN_BACKSTOP = BRANCH_ECONOMY_HARD_CEILINGS.maxTurns

interface PendingWorker {
  readonly spec: SwarmWorkerSpec
  /** Work-unit launches claim on the blackboard at launch time (skip when already claimed). */
  readonly claimOnLaunch: boolean
}

const ZERO_COUNTS = { turnsUsed: 0, actionsExecuted: 0, confirmedFindings: 0, spawned: 0 } as const

function renderRouteCatalog(routes: readonly GridRoute[]): string {
  const lines = routes
    .slice(0, MAX_CATALOG_LINES)
    .map(r => `${r.method} ${r.origin}${r.pathTemplate}`)
  if (routes.length > MAX_CATALOG_LINES)
    lines.push(`…+${routes.length - MAX_CATALOG_LINES} more (use repo_search)`)
  return lines.join('\n') || '(no live routes yet)'
}

export class SwarmCoordinator {
  readonly blackboard: SwarmBlackboard
  private readonly abort = new AbortController()
  private readonly host: SwarmWorkerHost
  private readonly units: SwarmWorkUnit[]
  /** Streamed Code Auditor `bp/*` units (signal-density ranked), claimed ahead of every planned unit. */
  private readonly blueprintUnits = new BlueprintUnitQueue()
  /** Latched soft wind-down (run wall-clock / USD share crossed the threshold). */
  private windDown: SwarmWindDownState | null = null
  private codeAuditorActive = false
  private codeAuditorSummary: CodeAuditorSummary | null = null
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
      isRunStop: err => this.isRunStop(err),
      signal: this.abort.signal,
    }
    this.blackboard.onConfirmedFinding(f => this.spawnSiblingSweep(f))
    this.blackboard.onBlueprintUnit((unit, bp) => this.queueBlueprintUnit(unit, bp))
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
    // Structured truncation telemetry for the run-wide Turn-1 briefing every worker kickoff leads with.
    const briefing = this.opts.knowledge.briefingStats
    this.event('swarm.turn_one_briefing', {
      chars: briefing.chars,
      listed: { ...briefing.listed },
      truncated: { ...briefing.truncated },
      charBudgetHit: briefing.charBudgetHit,
      graphqlMounts: [...this.opts.knowledge.surface.graphqlMounts],
    })
    const hypothesisUnits = this.units.filter(u => isHypothesisUnitModule(u.module))
    this.event('swarm.hypothesis_units.scheduled', {
      units: hypothesisUnits.length,
      hypotheses: this.opts.knowledge.surface.sinkHypotheses.length,
      byFamily: countBy(hypothesisUnits, u => u.module.split('/')[1] ?? ''),
    })
    const protocolUnits = this.units.filter(u => isProtocolUnitModule(u.module))
    this.event('swarm.protocol_units.scheduled', {
      units: protocolUnits.length,
      byTransport: countBy(protocolUnits, u => u.module.split('/')[1] ?? ''),
    })
    const autorizeUnits = this.units.filter(u => isAutorizeUnitModule(u.module))
    this.autorizeUnits = autorizeUnits.length
    // Seam counter: emitted only when the handoff actually scheduled Tier-0 work (a zero count never reads as wired).
    if (autorizeUnits.length > 0)
      this.event(AUTORIZE_HANDOFF_TIER0_UNITS, {
        units: autorizeUnits.length,
        dossiers: this.opts.autorizeDossiers?.length ?? 0,
        byTransport: countBy(autorizeUnits, u => u.module.split('/')[1] ?? ''),
      })
    if (this.abort.signal.aborted) return this.checkIdle()
    const brief =
      this.opts.scoutBrief ??
      'Map the world: attest tenants, record entity-creation recipes, share auth facts.'
    this.launch({ spec: this.spec('scout', brief), claimOnLaunch: false }, true)
    this.launchCodeAuditor()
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
      // Never a silent drop: every unit / pending worker a stop discards is accounted for (wind-down state included).
      if (drop.unitsDropped + drop.pendingDropped > 0) this.event('swarm.units_dropped', drop)
    }
    this.abort.abort()
    this.pending.length = 0
    this.units.length = 0
    this.blueprintUnits.clear()
    this.checkIdle()
  }

  /** Queue state a stop would discard: planned vs. unverified blueprint units, pending spawns, wind-down state. */
  private dropAccounting() {
    return {
      unitsDropped: this.units.length + this.blueprintUnits.length,
      plannedUnitsDropped: this.units.length,
      blueprintUnitsDropped: this.blueprintUnits.length,
      pendingDropped: this.pending.length,
      windDown: this.windDown !== null,
      windDownTrigger: this.windDown?.trigger ?? null,
      blueprintVerification: this.blueprintUnits.stats(),
    }
  }

  private externalAbort(): void {
    if (!this.abort.signal.aborted) this.event('swarm.run_aborted', this.dropAccounting())
    this.stop()
  }

  async run(): Promise<SwarmRunResult> {
    this.start()
    await this.whenIdle()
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
      codeAuditor: this.codeAuditorSummary,
      windDown: this.windDown,
      blueprintVerification: this.blueprintUnits.stats(),
    }
  }

  /**
   * Latch the soft wind-down once the run's wall-clock / USD share crosses the threshold: the Code Auditor flushes its
   * pending blueprints and hands off, and queued blueprint units (signal-density ranked) keep winning every free slot.
   */
  private checkWindDown(): SwarmWindDownState | null {
    if (this.windDown || !this.opts.runProgress || this.abort.signal.aborted) return this.windDown
    let progress: SwarmRunProgress
    try {
      progress = this.opts.runProgress()
    } catch (err) {
      this.event('swarm.wind_down.progress_failed', { error: swarmErrorText(err) })
      return null
    }
    const state = swarmWindDownTrigger(progress)
    if (!state) return null
    this.windDown = state
    this.event('swarm.wind_down.entered', {
      ...state,
      turnsUsed: this.turnsUsed,
      codeAuditorActive: this.codeAuditorActive,
      plannedUnitsQueued: this.units.length,
      blueprintUnitsQueued: this.blueprintUnits.length,
      pendingWorkers: this.pending.length,
      runningWorkers: this.running,
      blueprintVerification: this.blueprintUnits.stats(),
    })
    return state
  }

  private spec(
    role: SwarmWorkerSpec['role'],
    brief: string,
    focus?: SwarmWorkerFocus,
  ): SwarmWorkerSpec {
    const workerId = `${role}-${++this.seq}`
    const maxTurns = Math.min(
      this.opts.maxTurnsPerWorker ?? SWARM_WORKER_RUNAWAY_TURN_BACKSTOP,
      SWARM_WORKER_RUNAWAY_TURN_BACKSTOP,
    )
    return { workerId, role, brief, maxTurns, ...(focus ? { focus } : {}) }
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

  /** Elastic cap: T=0 seeds the floor; the first served turn (target responsive) opens the ceiling. */
  private poolCap(): number {
    return this.rampOpen ? this.poolMax : this.poolMin
  }

  /** Per free slot: streamed blueprints, then auto-spawned sweeps, then planned units (Tier-0 once wound down). */
  private pump(): void {
    while (!this.abort.signal.aborted && this.running < this.poolCap()) {
      const next = this.nextBlueprintUnit() ?? this.pending.shift() ?? this.nextPlannedUnit()
      if (!next) break
      this.launch(next, false)
    }
    this.checkIdle()
  }

  private nextBlueprintUnit(): PendingWorker | null {
    return this.claimUnit(() => this.blueprintUnits.take())
  }

  private nextPlannedUnit(): PendingWorker | null {
    return this.claimUnit(() => {
      const { unit, skipped } = takePlannedUnit(this.units, this.windDown !== null)
      if (skipped.length > 0)
        this.event('swarm.wind_down.planned_units_skipped', windDownSkipDetail(skipped))
      return unit
    })
  }

  private claimUnit(take: () => SwarmWorkUnit | undefined): PendingWorker | null {
    for (let unit = take(); unit; unit = take()) {
      if (this.isQuarantined(unit.origin)) {
        this.event('unit_skipped_quarantined', { origin: unit.origin, module: unit.module })
        continue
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
        continue
      }
      const brief =
        unit.brief ??
        `Hunt and verify ${unit.module} on ${unit.origin}; spawn helpers for side leads.`
      const focus: SwarmWorkerFocus = { origin: unit.origin, module: unit.module, claimKey: key }
      return { spec: this.spec('hunter', brief, focus), claimOnLaunch: true }
    }
    return null
  }

  /** A streamed blueprint: ranked ahead of planned units and pumped now (a free slot claims it immediately). */
  private queueBlueprintUnit(unit: SwarmWorkUnit, blueprint: SwarmExploitBlueprint): void {
    if (this.abort.signal.aborted) return
    this.blueprintUnits.push(unit, blueprint)
    this.event('swarm.blueprint_unit.queued', {
      origin: unit.origin,
      module: unit.module,
      queued: this.blueprintUnits.length,
    })
    queueMicrotask(() => this.pump())
  }

  /** T=0 white-box Code Auditor beside the scout (no hunter slot); black-box scans and `--seed-surface-only` ablations skip it cleanly. */
  private launchCodeAuditor(): void {
    const launch = this.opts.codeAuditor
    if (!launch || this.seedOnly) {
      this.event('swarm.code_auditor.skipped', {
        reason: launch ? 'seed_surface_only' : 'no_whitebox_repo',
      })
      return
    }
    const workerId = `code_auditor-${++this.seq}`
    this.active += 1
    this.codeAuditorActive = true
    const toolNames = [...(launch.toolNames ?? CODE_AUDITOR_TOOL_NAMES)]
    this.event('swarm.code_auditor.started', { workerId, toolNames })
    void runCodeAuditorLoop({
      workerId,
      driver: launch.driver,
      ...(launch.toolNames ? { toolNames: launch.toolNames } : {}),
      executeSource: this.opts.executeTool,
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
    })
      .catch((err): CodeAuditorSummary => {
        const stopped = this.isRunStop(err)
        this.event('worker_crashed', { workerId, error: swarmErrorText(err) })
        if (stopped) this.stop()
        const stopReason = stopped ? 'aborted' : 'driver_error'
        return { workerId, turnsUsed: 0, blueprintsEmitted: 0, stopReason }
      })
      .then(summary => {
        this.active -= 1
        this.codeAuditorActive = false
        this.codeAuditorSummary = summary
        this.event('swarm.code_auditor.finished', { ...summary, toolNames })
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
    const key = item.spec.focus?.claimKey
    if (key && item.claimOnLaunch) {
      this.blackboard.releaseClaim(key, item.spec.workerId, summary.stopReason)
      this.blueprintUnits.recordOutcome(key, blueprintVerificationOutcome(summary))
    }
    this.event('worker_finished', {
      workerId: summary.workerId,
      stopReason: summary.stopReason,
      ...(summary.terminationReason !== undefined
        ? { terminationReason: summary.terminationReason }
        : {}),
      turns: summary.turnsUsed,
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
    const module = routeModuleOf(finding.pathTemplate)
    const key = `${finding.origin}::${module}::${finding.oracle}`
    if (this.sweptSiblings.has(key)) return
    this.sweptSiblings.add(key)
    const siblings = this.opts.routes
      .filter(r => r.origin === finding.origin && routeModuleOf(r.pathTemplate) === module)
      .filter(r => !(r.pathTemplate === finding.pathTemplate && r.method === finding.method))
      .map(r => `${r.method} ${r.pathTemplate}`)
    const brief = [
      `Sibling sweep: ${finding.oracle} confirmed on ${finding.method} ${finding.pathTemplate}.`,
      'Re-run the same differential check on each sibling route and verify independently.',
      siblings.length
        ? `Siblings: ${siblings.join('; ')}`
        : 'No catalogued siblings: discover them first.',
    ].join('\n')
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
