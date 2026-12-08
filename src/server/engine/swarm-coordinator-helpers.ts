/**
 * Swarm coordinator support (split from `swarm-coordinator.ts`, which re-exports the option / result types): the
 * coordinator's public option + result shapes, launch telemetry, the shared route catalog and Sibling-Sweep plans.
 */
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import type { AutorizeAnomalyDossier } from './autorize-dossier.ts'
import { AUTORIZE_HANDOFF_TIER0_UNITS, isAutorizeUnitModule } from './autorize-handoff.ts'
import {
  runCodeAuditorLoop,
  type CodeAuditorSummary,
  type CodeAuditorTurnDriver,
  type RunCodeAuditorOptions,
} from './code-auditor-worker.ts'
import type { Option7TurnRecord } from './live-transcript-writer.ts'
import type { GridRoute } from './proxy-grid.ts'
import {
  isHypothesisUnitModule,
  isProtocolUnitModule,
  type SwarmBlackboard,
  type SwarmBlackboardSnapshot,
  swarmErrorText,
  type SwarmConfirmedFinding,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'
import type { SwarmBlueprintTurn0Ports } from './swarm-blueprint-turn0.ts'
import { countBy } from './swarm-unit-admission.ts'
import type { GuardPersona } from './swarm-unverified-guard.ts'
import { routeModuleOf } from './swarm-route-shape.ts'
import type {
  BlueprintQueueStats,
  SwarmRunProgress,
  SwarmWindDownState,
} from './swarm-wind-down.ts'
import type {
  SwarmContextBudget,
  SwarmSpawnRequest,
  SwarmSpawnResult,
  SwarmToolExecutor,
  SwarmWorkerSummary,
  SwarmWorkerTurnDriver,
} from './swarm-worker.ts'
import { recordToolResultSizeTelemetry } from '../runtime/llm/token-telemetry.ts'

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
  /**
   * `$0` Turn-0 recipe binding ports (run principals, object ledger, tRPC envelope); omitted => every recipe fails
   * closed to `persona_unbound` and its unit goes to a repair hunter.
   */
  readonly blueprintTurn0?: SwarmBlueprintTurn0Ports | null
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
   * Explicit per-worker turn ceiling override (tests / operators), clamped to the runaway backstop. Default: each
   * worker's finite work-class lease (`resolveSwarmWorkerLease`: base + one progress renewal); the lease's verify
   * breaker and wind-down preemption apply either way.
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

type SwarmEventSink = (kind: string, detail: Record<string, unknown>) => void

/**
 * The run's ONE white-box Code Auditor (CAM) run: a crash settles to a structured zero-turn summary (`worker_crashed`).
 * `stop` = the auditor ended the run (a run-stop crash, or a run-scoped termination).
 */
export async function runSwarmCodeAuditor(
  opts: RunCodeAuditorOptions,
  emit: SwarmEventSink,
): Promise<{ readonly summary: CodeAuditorSummary; readonly stop: boolean }> {
  try {
    const summary = await runCodeAuditorLoop(opts)
    const terminated = summary.stopReason === 'terminated'
    return { summary, stop: terminated && summary.terminationReason !== 'request_aborted' }
  } catch (err) {
    const stop = opts.host.isRunStop(err)
    emit('worker_crashed', { workerId: opts.workerId, error: swarmErrorText(err) })
    const stopReason = stop ? 'aborted' : 'driver_error'
    return {
      summary: { workerId: opts.workerId, turnsUsed: 0, blueprintsEmitted: 0, stopReason },
      stop,
    }
  }
}

/**
 * Per-coordinator tool-result meter: per-tool result bytes into the run token telemetry (`topToolResultDrivers`; a
 * byte-fitted page counts as a spill). The `llm.tool_result.bytes_recorded` seam event fires on power-of-two call
 * counts (log-bounded volume).
 */
export function createToolResultMeter() {
  const totals = { calls: 0, bytes: 0, budgetApplied: 0 }
  return {
    record(runId: string, tool: string, result: string, emit: SwarmEventSink): void {
      const bytes = Buffer.byteLength(result, 'utf8')
      const spilled = result.includes('"truncated":true')
      recordToolResultSizeTelemetry({ runId, toolName: tool, bytes, spilled })
      totals.calls += 1
      totals.bytes += bytes
      if (spilled) totals.budgetApplied += 1
      const n = totals.calls
      if ((n & (n - 1)) === 0) emit('llm.tool_result.bytes_recorded', { ...totals })
    },
  }
}
const unitKind = (u: SwarmWorkUnit): string => u.module.split('/')[1] ?? ''

/**
 * T=0 launch telemetry (structured counts only): the Turn-1 briefing truncation, scheduled `hyp/*` / `proto/*` /
 * Tier-0 `autorize/*` units and coalesced micro-unit packs. Returns the scheduled `autorize/*` unit count.
 */
export function emitSwarmLaunchTelemetry(
  units: readonly SwarmWorkUnit[],
  opts: Pick<SwarmCoordinatorOptions, 'knowledge' | 'autorizeDossiers'>,
  emit: SwarmEventSink,
): number {
  const briefing = opts.knowledge.briefingStats
  emit('swarm.turn_one_briefing', {
    chars: briefing.chars,
    listed: { ...briefing.listed },
    truncated: { ...briefing.truncated },
    charBudgetHit: briefing.charBudgetHit,
    graphqlMounts: [...opts.knowledge.surface.graphqlMounts],
  })
  const hypothesisUnits = units.filter(u => isHypothesisUnitModule(u.module))
  emit('swarm.hypothesis_units.scheduled', {
    units: hypothesisUnits.length,
    hypotheses: opts.knowledge.surface.sinkHypotheses.length,
    byFamily: countBy(hypothesisUnits, unitKind),
  })
  const protocolUnits = units.filter(u => isProtocolUnitModule(u.module))
  emit('swarm.protocol_units.scheduled', {
    units: protocolUnits.length,
    byTransport: countBy(protocolUnits, unitKind),
  })
  const packs = units.filter(u => (u.coalescedClaimKeys?.length ?? 0) > 0)
  if (packs.length > 0)
    emit('swarm.unit_coalesce.micro_units_packed', {
      packs: packs.length,
      coalesced: packs.reduce((n, u) => n + 1 + u.coalescedClaimKeys!.length, 0),
    })
  const autorizeUnits = units.filter(u => isAutorizeUnitModule(u.module))
  // Seam counter: emitted only when the handoff actually scheduled Tier-0 work (a zero count never reads as wired).
  if (autorizeUnits.length > 0)
    emit(AUTORIZE_HANDOFF_TIER0_UNITS, {
      units: autorizeUnits.length,
      dossiers: opts.autorizeDossiers?.length ?? 0,
      byTransport: countBy(autorizeUnits, unitKind),
    })
  return autorizeUnits.length
}

const MAX_CATALOG_LINES = 160 // kovo-cap: render:route-catalog-prompt (tail counted, repo_search pages it)

/** Shared route catalog every swarm worker's host header carries (tail counted; `repo_search` pages the rest). */
export function renderRouteCatalog(routes: readonly GridRoute[]): string {
  const lines = routes
    .slice(0, MAX_CATALOG_LINES)
    .map(r => `${r.method} ${r.origin}${r.pathTemplate}`)
  if (routes.length > MAX_CATALOG_LINES)
    lines.push(`…+${routes.length - MAX_CATALOG_LINES} more (use repo_search)`)
  return lines.join('\n') || '(no live routes yet)'
}

/** C17-E12 Sibling-Sweep plan of one kernel-confirmed finding: dedupe key, route module, sibling routes, brief. */
function siblingSweepPlan(finding: SwarmConfirmedFinding, routes: readonly GridRoute[]) {
  const module = routeModuleOf(finding.pathTemplate)
  const siblings = routes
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
  return { key: `${finding.origin}::${module}::${finding.oracle}`, module, siblings, brief }
}

/** C17-E12 Sibling-Sweep fan-out: ONE async sweep worker per origin/module/oracle across the run's confirmed findings. */
export class SwarmSiblingSweeps {
  private readonly swept = new Set<string>()
  private accepted = 0

  get spawned(): number {
    return this.accepted
  }

  fanOut(
    finding: SwarmConfirmedFinding,
    routes: readonly GridRoute[],
    spawnWorker: (req: SwarmSpawnRequest) => SwarmSpawnResult,
    emit: SwarmEventSink,
  ): void {
    const { key, module, siblings, brief } = siblingSweepPlan(finding, routes)
    if (this.swept.has(key)) return
    this.swept.add(key)
    const res = spawnWorker({
      role: 'sibling_sweep',
      brief,
      focus: { origin: finding.origin, module },
      parentId: finding.workerId,
    })
    if (res.accepted) this.accepted += 1
    emit('swarm.sibling_sweep.spawned', {
      findingId: finding.findingId,
      accepted: res.accepted,
      siblings: siblings.length,
    })
  }
}
