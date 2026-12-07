/**
 * Swarm coordinator support (split from `swarm-coordinator.ts`, which re-exports the option / result types): the
 * coordinator's public option + result shapes and the domain-sharded Code Auditor primitives (partitioning, per-shard
 * domain directive, the board-shared deduplicated audited-file ledger executor, summary aggregation, shard launch).
 */
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import type { AutorizeAnomalyDossier } from './autorize-confirm.ts'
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
  type SwarmConfirmedFinding,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'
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
  SwarmToolExecutor,
  SwarmWorkerSummary,
  SwarmWorkerTurnDriver,
} from './swarm-worker.ts'
import { READ_SOURCE_TOOL } from './tools/registry.ts'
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
  /**
   * C30 variant-sweep hook: fires synchronously once per newly recorded kernel-confirmed finding on the swarm board
   * (pre-confirmed findings included), beside the built-in Sibling-Sweep fan-out. Listener errors are isolated.
   */
  readonly onConfirmedFinding?: (finding: SwarmConfirmedFinding) => void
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

/**
 * Domain-sharded Code Auditor partitioning: large repos (>= `minFiles` distinct source files or >= `minOps` operations
 * on the knowledge index) split into 2..`maxShards` auditors, one per balanced group of top-level backend directories
 * (the segment after the repo-wide common directory prefix) or, for a file-less index, route groups.
 */
export const AUDITOR_SHARDING = Object.freeze({
  minFiles: 500,
  minOps: 80,
  maxShards: 4, // kovo-cap: physical:CODE_AUDITOR_SHARD_CEILING (one reasoning-pool worker per shard)
})

export interface SwarmAuditorShard {
  readonly index: number
  readonly count: number
  /** Domains (top-level backend directories, or `route:/<group>` route groups) this shard audits first. */
  readonly domains: readonly string[]
  /** Repo-wide common directory prefix the domains sit under. */
  readonly prefix: readonly string[]
  /** Knowledge-index entries (operations) this shard audits: scales its reasoning turn cap. */
  readonly ops: number
}

/** Whether `file` falls in one of the shard's own domains. */
export const auditorShardOwnsFile = (shard: SwarmAuditorShard, file: string): boolean =>
  shard.domains.includes(auditorFileDomain(file, shard.prefix))

interface ShardableEntry {
  readonly file?: string
  readonly method?: string
  readonly pathTemplate?: string
}

const normSourcePath = (file: string): string => file.replace(/\\/g, '/').replace(/^\.?\//, '')

/** Directory segments every file shares (the repo-wide common prefix; never the file name itself). */
function commonDirPrefix(files: readonly string[]): readonly string[] {
  const dirs = files.map(f => normSourcePath(f).split('/').slice(0, -1))
  if (dirs.length === 0) return []
  let n = Math.min(...dirs.map(d => d.length))
  for (let i = 0; i < n; i += 1) if (dirs.some(d => d[i] !== dirs[0]![i])) n = i
  return dirs[0]!.slice(0, n)
}

/** Shard domain of a source file under the common prefix (`.` for top-level files). */
export function auditorFileDomain(file: string, prefix: readonly string[]): string {
  const segs = normSourcePath(file).split('/').slice(prefix.length)
  return segs.length > 1 ? segs[0]! : '.'
}

/** Partition the knowledge index into auditor shards (a single shard below the thresholds or with < 2 domains). */
export function planAuditorShards(entries: readonly ShardableEntry[]): SwarmAuditorShard[] {
  const files = [...new Set(entries.flatMap(e => (e.file ? [normSourcePath(e.file)] : [])))]
  const ops = new Set(
    entries.flatMap(e => (e.method && e.pathTemplate ? [`${e.method} ${e.pathTemplate}`] : [])),
  )
  const prefix = commonDirPrefix(files)
  const weight = new Map<string, number>()
  for (const e of entries) {
    // Source-bearing index: directory domains only (file-less live routes are no source work); else route groups.
    const domain =
      files.length > 0
        ? e.file
          ? auditorFileDomain(e.file, prefix)
          : null
        : e.pathTemplate
          ? `route:${routeModuleOf(e.pathTemplate)}`
          : null
    if (domain !== null) weight.set(domain, (weight.get(domain) ?? 0) + 1)
  }
  const { minFiles, minOps, maxShards } = AUDITOR_SHARDING
  const large = files.length >= minFiles || ops.size >= minOps
  const count = large ? Math.min(maxShards, weight.size) : 1
  if (count < 2)
    return [{ index: 0, count: 1, domains: [...weight.keys()].sort(), prefix, ops: entries.length }]
  const bins = Array.from({ length: count }, () => ({ load: 0, domains: [] as string[] }))
  const ranked = [...weight].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
  for (const [domain, w] of ranked) {
    const bin = bins.reduce((lo, b) => (b.load < lo.load ? b : lo))
    bin.load += w
    bin.domains.push(domain)
  }
  return bins.map((b, index) => ({ index, count, domains: b.domains.sort(), prefix, ops: b.load }))
}

const SHARD_DIRECTIVE_DOMAINS = 12 // kovo-cap: render:auditor-shard-directive (overflow counted as …+N more)

/** System-prompt directive of one sharded auditor (domain-first audit; peers own the other domains). */
export function auditorShardDirective(shard: SwarmAuditorShard): string {
  const shown = shard.domains.slice(0, SHARD_DIRECTIVE_DOMAINS)
  const more = shard.domains.length - shown.length
  return (
    `Domain shard ${shard.index + 1}/${shard.count}: audit the source under ${shown.join(', ')}` +
    `${more > 0 ? ` …+${more} more` : ''} first; peer Code Auditor shards own the other domains. A read of a ` +
    'file a peer shard already audited returns a dedupe note instead of its text. Emit a blueprint for every sink ' +
    'you trace to a live entrypoint.'
  )
}

/** Shared deduplicated audited-file ledger (`SwarmBlackboard.claimAuditedFile`). */
export interface AuditedFilesLedger {
  claimAuditedFile(file: string, workerId: string): string | null
}

/**
 * Sharded auditor source executor: a `readTool` call on a file outside this shard's domains that a peer shard already
 * audited returns a structured dedupe note (no re-read); every other call reaches `base` unchanged.
 */
export function dedupedAuditorExecutor(input: {
  readonly base: SwarmToolExecutor
  readonly ledger: AuditedFilesLedger
  readonly readTool: string
  readonly ownsFile: (file: string) => boolean
  readonly onDeduped: (file: string, auditedBy: string) => void
}): SwarmToolExecutor {
  return (workerId, action) => {
    const raw = action.tool === input.readTool ? (action.path ?? action.file) : undefined
    if (typeof raw !== 'string' || !raw.trim()) return input.base(workerId, action)
    const file = normSourcePath(raw.trim())
    const auditedBy = input.ledger.claimAuditedFile(file, workerId)
    if (auditedBy === null || input.ownsFile(file)) return input.base(workerId, action)
    input.onDeduped(file, auditedBy)
    return Promise.resolve(
      JSON.stringify({
        ok: true,
        deduped: true,
        file,
        auditedBy,
        note: 'A peer Code Auditor shard already audited this file; continue in your own domain.',
      }),
    )
  }
}

/** Aggregate of every auditor shard's summary (turns + blueprints summed; a run-ending shard stop wins). */
export function aggregateAuditorSummaries(
  summaries: readonly CodeAuditorSummary[],
): CodeAuditorSummary | null {
  if (summaries.length === 0) return null
  if (summaries.length === 1) return summaries[0]!
  const ending =
    summaries.find(s => s.stopReason === 'terminated') ?? summaries[summaries.length - 1]!
  return {
    ...ending,
    workerId: summaries.map(s => s.workerId).join('+'),
    turnsUsed: summaries.reduce((n, s) => n + s.turnsUsed, 0),
    blueprintsEmitted: summaries.reduce((n, s) => n + s.blueprintsEmitted, 0),
  }
}

/**
 * Run one Code Auditor shard: a single shard runs the plain loop; a sharded one audits its own domains first (system
 * directive) and reads through the board's deduplicated audited-file ledger.
 */
export function runCodeAuditorShard(
  opts: RunCodeAuditorOptions,
  shard: SwarmAuditorShard,
  onDeduped: (file: string, auditedBy: string) => void,
): Promise<CodeAuditorSummary> {
  // Every shard's turns carry its size: the reasoning-pool governor scales the shard's turn cap with it.
  const driver: typeof opts.driver = req => opts.driver({ ...req, shardOps: shard.ops })
  if (shard.count < 2) return runCodeAuditorLoop({ ...opts, driver })
  const directive = auditorShardDirective(shard)
  return runCodeAuditorLoop({
    ...opts,
    driver: req => driver({ ...req, system: `${req.system}\n\n${directive}` }),
    executeSource: dedupedAuditorExecutor({
      base: opts.executeSource,
      ledger: opts.host.blackboard,
      readTool: READ_SOURCE_TOOL.name,
      ownsFile: file => auditorShardOwnsFile(shard, file),
      onDeduped,
    }),
  })
}

type SwarmEventSink = (kind: string, detail: Record<string, unknown>) => void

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
export function siblingSweepPlan(finding: SwarmConfirmedFinding, routes: readonly GridRoute[]) {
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
