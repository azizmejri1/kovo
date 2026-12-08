/**
 * C30 Code-Auditor Mission Queue (CAM) runtime: THE single white-box audit path.
 *
 * `planCodeAuditorMissions` splits the run's static surface (route IR guard origins, sink hypotheses, authorization
 * entries + advisory policy leads) into bounded Tier A/B/C missions; an `ElasticMissionScheduler` leases them to
 * ephemeral mission workers (`runCodeAuditorMission`, `code-auditor-worker.ts`) under the governor share, the
 * mission USD share, blueprint-queue backpressure and the wall clock. Every worker shares the board's admission ledger
 * (`SwarmBlackboard.blueprintGate`; `code-auditor-emit.ts`: Gate A + Gate B, the single blueprint admission path). A
 * kernel-confirmed finding mints a Tier-D variant sweep over the vulnerable helper's / flawed guard's other call sites
 * (`mintVariantSweepMission`); the run stays open while its blueprints await a hunter verdict so late confirmations
 * still mint their sweeps (`blueprintsQueued` + claimed-but-unreleased `bp/*` units).
 *
 * Run ports (raw reasoning driver, skeptic LLM, on-demand page fetch, code graph, USD / wall-clock budgets) ride a
 * run-scoped `WeakMap` keyed by the run's `AppKnowledgeIndex` (`attachCodeAuditorRuntime`); one CAM run per
 * `SwarmBlackboard`, so a second auditor launch on the same board joins it instead of re-auditing the surface.
 */
import { LLM_CONCURRENCY_GOVERNOR_BOUNDS } from '../core/budgets/run-safety-budgets-llm.ts'
import {
  CAM_GRAPHQL_DI_OPS_PER_MISSION,
  CODE_AUDITOR_POOL_BOUNDS,
  CODE_AUDITOR_SKEPTIC_BOUNDS,
  resolveCodeAuditorTurnCeiling,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import type { CodeGraphPort } from '../discovery/graph/code-graph-port.ts'
import { llmConcurrencyGovernorTotals } from '../runtime/llm/llm-concurrency-governor.ts'
import { briefingOperationLabel } from './app-knowledge-briefing.ts'
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import { executeReadCallChain } from './code-auditor-callchain-pack.ts'
import type { CodeAuditorBackendRuntime } from './code-auditor-backend.ts'
import type { AdmittedBlueprint, BlueprintAdmission } from './code-auditor-emit.ts'
import { RELATION_LENS_IDS } from './code-auditor-lenses.ts'
import {
  planCodeAuditorMissions,
  posixRepoPath,
  renderMissionKickoff,
  type CamRouteRecord,
  type CodeAuditorMission,
  type CodeAuditorMissionPlan,
} from './code-auditor-missions.ts'
import {
  auditorMissionsIncompleteEvent,
  blueprintWatermarks,
  CODE_AUDITOR_SCHEDULER_BOUNDS,
  ElasticMissionScheduler,
  missionUsdCap,
  missionWorkerCap,
  type MissionCoverageOutcome,
  type MissionRunOutcome,
  type MissionSchedulerResult,
} from './code-auditor-scheduler.ts'
import type { SkepticLlmPort } from './code-auditor-skeptic.ts'
import { mintVariantSweepMission, type VariantSeed } from './code-auditor-variant-mission.ts'
import type { CodeAuditorTurnDriver } from './code-auditor-worker.ts'
import {
  entityForFkName,
  extractServerActionParamShapesFromRepo,
  type ServerActionParamShape,
} from './next-action-hydrate.ts'
import { newPairChunkCache, type OnDemandFetchText } from './next-action-on-demand.ts'
import { SWARM_BLUEPRINT_UNIT_PREFIX, type SwarmBlackboard } from './swarm-blackboard.ts'
import type { GuardContract } from './swarm-blueprint-gate.ts'

/** Run ports the engine attaches for the CAM (every field optional: tests run the same path without them). */
export interface CodeAuditorRuntime {
  readonly repoDir: string
  /** The raw reasoning-pool driver on the auditor surface (mission workers never inherit shard prompt wrappers). */
  readonly driver?: CodeAuditorTurnDriver
  readonly skeptic?: SkepticLlmPort
  /** Dual-role frontier backend (`code-auditor-backend.ts`); absent => every mission rides `driver` (default). */
  readonly backend?: CodeAuditorBackendRuntime
  readonly fetchText?: OnDemandFetchText
  readonly runBudgetUsd?: number
  readonly deadlineAt?: number
  /** The run's global turn budget; mission turns stop at its registered share (`turn_budget`). */
  readonly maxTotalTurns?: number
  /** Live hunter pool cap (blueprint-queue watermarks; floor of the governor-limit fallback). */
  readonly poolCap?: number
  /** Mission concurrency source; absent => the process-wide `LlmConcurrencyGovernor` live limit. */
  readonly governor?: CamGovernorView
  /** Lazily built polyglot code graph (Tier-D caller resolution). */
  readonly codeGraph?: () => Pick<CodeGraphPort, 'findCallers'> | undefined
}

/** The live in-flight LLM limit the CAM worker share is cut from (`missionWorkerCap`). */
export interface CamGovernorView {
  snapshot(): { readonly limit: number }
}

/**
 * Process-wide `LlmConcurrencyGovernor` view: the tightest per-profile live limit. Before any profile has reported, the
 * governor's initial limit (never below the hunter pool cap) — never the small hunter pool cap alone.
 */
function liveCamGovernor(poolCap: number): CamGovernorView {
  return {
    snapshot: () => {
      const limits = Object.values(llmConcurrencyGovernorTotals().profiles).map(p => p.limit)
      if (limits.length > 0) return { limit: Math.min(...limits) }
      return { limit: Math.max(poolCap, LLM_CONCURRENCY_GOVERNOR_BOUNDS.initialLimit) }
    },
  }
}

/** One mission worker's report: coverage + turns + the mission's OWN LLM spend (never the run-wide meter). */
export type CamMissionRunOutcome = MissionCoverageOutcome & { readonly costUsd?: number }

const runtimes = new WeakMap<AppKnowledgeIndex, CodeAuditorRuntime>()

/** Attach the run's CAM ports to its knowledge index (the object every auditor launch of the run carries). */
export function attachCodeAuditorRuntime(
  knowledge: AppKnowledgeIndex,
  runtime: CodeAuditorRuntime,
): void {
  runtimes.set(knowledge, runtime)
}

export const codeAuditorRuntimeOf = (knowledge: AppKnowledgeIndex): CodeAuditorRuntime =>
  runtimes.get(knowledge) ?? { repoDir: '.' }

/** Shared run state of one CAM run (admission ledger, read anchors, the scheduler for Tier-D enqueues). */
export interface CamRunState {
  readonly admission: BlueprintAdmission & {
    readonly readFiles: Set<string>
    readonly fileLineCounts: Map<string, number>
  }
  readonly runtime: CodeAuditorRuntime
  readonly plan: CodeAuditorMissionPlan
  readonly guardContracts: GuardContract[]
  /** The repo's `'use server'` parameter shapes (one route-IR walk per run, on the first kickoff that needs them). */
  readonly serverActionShapes: () => readonly ServerActionParamShape[]
  /** Run event sink (kickoff context telemetry). */
  readonly onEvent?: (kind: string, detail: Readonly<Record<string, unknown>>) => void
}

export const KICKOFF_CONTEXT_PACKED = 'swarm.code_auditor.kickoff_context_packed'

/** Advisory `GuardContract`s of every guard declaration site the route IR resolved (one per guard label + file). */
function guardContractsOf(routeIr: readonly CamRouteRecord[]): GuardContract[] {
  const byKey = new Map<string, GuardContract & { routes: number }>()
  for (const r of routeIr)
    for (const g of r.guardOrigins ?? []) {
      const file = posixRepoPath(g.file)
      const key = `${g.label}|${file}`
      const prior = byKey.get(key)
      const routes = (prior?.routes ?? 0) + 1
      byKey.set(key, {
        guardSymbol: g.label,
        file,
        line: g.line,
        summary: `guards ${routes} operation(s)`,
        routes,
      })
    }
  return [...byKey.values()].map(({ routes: _r, ...c }) => c)
}

/**
 * Plan the run's missions. A surface that yields none (no route IR, sinks or leads) still gets one open sweep
 * mission so the auditor audits the repository rather than silently idling (reported as `sweepOnly`).
 */
export function planCamMissions(
  knowledge: AppKnowledgeIndex,
): CodeAuditorMissionPlan & { sweepOnly: boolean } {
  const plan = planCodeAuditorMissions(
    { entries: knowledge.entries, advisoryLeads: knowledge.advisoryPolicyLeads ?? [] },
    { routeIr: knowledge.routeIr ?? [], sinkHypotheses: knowledge.surface.sinkHypotheses },
  )
  if (plan.missions.length > 0) return { ...plan, sweepOnly: false }
  const sweep: CodeAuditorMission = {
    id: 'C/sweep',
    tier: 'C',
    cohort: 'sweep',
    priority: 0,
    targets: [],
    files: [],
    lenses: RELATION_LENS_IDS,
  }
  return {
    missions: [sweep],
    byTier: { ...plan.byTier, C: 1 },
    operations: plan.operations,
    sweepOnly: true,
  }
}

const NO_MISSION_GUARDS: readonly GuardContract[] = []

/** One kickoff context section: its header and candidate lines (packed in order; overflow counted per section). */
interface KickoffSection {
  readonly id: 'mounts' | 'actions' | 'callchains'
  readonly header: string
  readonly lines: readonly string[]
  /** Candidates a registered per-mission cap cut before packing (counted, never silent). */
  readonly capped?: number
  readonly overflowHint?: string
}

/** GraphQL ops on their resolved mount (`briefingOperationLabel`) + tRPC framing of the mission's operations. */
function mountSection(mission: CodeAuditorMission, knowledge: AppKnowledgeIndex): KickoffSection {
  const ops = mission.targets.filter(t => t.kind === 'operation' && t.method && t.pathTemplate)
  const lines: string[] = []
  const mounts = knowledge.surface.graphqlMounts
  const gql = ops.filter(t => t.transport === 'graphql')
  if (gql.length > 0 && mounts.length > 0) lines.push(`GraphQL mounts: ${mounts.join(', ')}`)
  for (const t of gql) {
    const label = briefingOperationLabel(
      `${t.method} ${t.pathTemplate}`,
      knowledge.graphqlMountByOp,
    )
    lines.push(`- ${label}: request {document, operationName, variables}`)
  }
  for (const t of ops.filter(o => o.transport === 'trpc')) {
    const path = t.pathTemplate!
    const proc = knowledge.surface.trpcProcedures.find(p => {
      const at = path.length - p.procedure.length
      return at > 0 && path.endsWith(p.procedure) && '/:#'.includes(path[at - 1]!)
    })
    if (proc)
      lines.push(
        `- tRPC ${proc.kind} ${proc.procedure}: ${proc.method} ${proc.path} request {procedure, kind, input}`,
      )
  }
  return { id: 'mounts', header: 'Resolved transport mounts:', lines }
}

/** Paired / source-only Server Actions declared in the mission files, with their parameter shape + FK entity kinds. */
function actionSection(
  state: CamRunState,
  mission: CodeAuditorMission,
  knowledge: AppKnowledgeIndex,
): KickoffSection {
  const files = new Set(mission.files)
  const actions = knowledge.surface.serverActions.filter(
    a => a.file && files.has(posixRepoPath(a.file)),
  )
  const shapes = actions.length > 0 ? state.serverActionShapes() : []
  const lines = actions.map(a => {
    const sh = shapes.find(
      x => x.actionName === a.exportName && posixRepoPath(x.file) === posixRepoPath(a.file!),
    )
    const head = a.actionId
      ? `- action ${a.exportName ?? '(unnamed)'} page ${a.page ?? '?'} actionId ${a.actionId}`
      : `- source-only action ${a.exportName ?? '?'} page ${a.page ?? '?'} (operation = export name)`
    if (!sh) return head
    const positional = (sh.positionalParams ?? []).map(p =>
      p.isObject ? `${p.name}{${(p.objectFields ?? []).join(',')}}` : p.name,
    )
    const params = positional.length > 0 ? positional : sh.paramNames
    const entities = [...new Set(sh.fkFields.map(entityForFkName).filter(Boolean))]
    return [
      head,
      `params ${sh.paramKind}(${params.join(', ')})`,
      entities.length > 0 ? `persona entities ${entities.join(', ')}` : '',
    ]
      .filter(Boolean)
      .join('; ')
  })
  return {
    id: 'actions',
    header: 'Server Actions declared in mission files (transport next_action, POST to the page):',
    lines,
    overflowHint: 'repo_search kinds=["server_action"]',
  }
}

type PackedHop = {
  readonly name?: string
  readonly label?: string
  readonly file: string
  readonly startLine: number
}
const hopRef = (h: PackedHop): string => `${h.name ?? h.label ?? '?'}@${h.file}:${h.startLine}`

/** Compact depth-2 `read_call_chain` slices (locations only) for GraphQL / delegated (DI-dispatched) operations. */
function callchainSection(
  state: CamRunState,
  mission: CodeAuditorMission,
  knowledge: AppKnowledgeIndex,
): KickoffSection {
  const candidates = mission.targets.filter(
    t => t.kind === 'operation' && t.file && t.line && (t.transport === 'graphql' || t.delegated),
  )
  const picked = candidates.slice(0, CAM_GRAPHQL_DI_OPS_PER_MISSION)
  const lines: string[] = []
  for (const t of picked) {
    const raw = executeReadCallChain(
      {
        repoDir: state.runtime.repoDir,
        routeGuards: knowledge.routeIr ?? [],
        toolResultBytes: CODE_AUDITOR_POOL_BOUNDS.kickoffBytes,
      },
      { file: t.file!, line: t.line!, direction: 'callees', depth: 2 },
    )
    const pack = JSON.parse(raw) as {
      ok?: boolean
      handler?: PackedHop & { endLine: number }
      guards?: PackedHop[]
      callees?: PackedHop[]
    }
    if (!pack.ok || !pack.handler) continue
    const h = pack.handler
    lines.push(
      [
        `- ${t.method ?? ''} ${t.pathTemplate ?? ''} -> ${h.name ?? '?'} @ ${h.file}:${h.startLine}-${h.endLine}`,
        `guards [${(pack.guards ?? []).map(hopRef).join(', ')}]`,
        `callees [${(pack.callees ?? []).map(hopRef).join(', ')}]`,
      ].join('; '),
    )
  }
  return {
    id: 'callchains',
    header: 'Call chains (depth 2; read_call_chain for source):',
    lines,
    capped: candidates.length - picked.length,
  }
}

/**
 * One mission's kickoff: the bounded target list + guard contracts / refuted patterns touching its files, then ONE
 * packed context block sharing the kickoff byte budget: resolved GraphQL mounts + tRPC framing, Server Actions with
 * their parameter shape (`actionId` / export binding), and compact depth-2 call chains of GraphQL / DI operations.
 * Overflow is counted per section; `swarm.code_auditor.kickoff_context_packed` reports what was packed.
 */
export function renderCamKickoff(
  state: CamRunState,
  mission: CodeAuditorMission,
  knowledge: AppKnowledgeIndex,
) {
  const contracts =
    mission.files.length > 0 || mission.tier === 'A' ? state.guardContracts : NO_MISSION_GUARDS
  const base = renderMissionKickoff(mission, contracts, state.admission.ledger.refutedPatterns())
  const sections = [
    mountSection(mission, knowledge),
    actionSection(state, mission, knowledge),
    callchainSection(state, mission, knowledge),
  ]
  let room = Math.max(0, CODE_AUDITOR_POOL_BOUNDS.kickoffBytes - base.bytes)
  const fits = (line: string): boolean => {
    const size = Buffer.byteLength(line, 'utf8') + 1
    if (size > room) return false
    room -= size
    return true
  }
  const out: string[] = [base.kickoff]
  const packed: Record<KickoffSection['id'], number> = { mounts: 0, actions: 0, callchains: 0 }
  const omitted: Record<KickoffSection['id'], number> = { mounts: 0, actions: 0, callchains: 0 }
  for (const sec of sections) {
    if (sec.lines.length === 0 || !fits(sec.header)) {
      omitted[sec.id] = sec.lines.length + (sec.capped ?? 0)
      continue
    }
    out.push(sec.header)
    const kept = sec.lines.filter(fits)
    out.push(...kept)
    packed[sec.id] = kept.length
    omitted[sec.id] = sec.lines.length - kept.length + (sec.capped ?? 0)
    if (omitted[sec.id] > 0) {
      const hint = sec.overflowHint ? `: ${sec.overflowHint}` : ''
      out.push(`(${omitted[sec.id]} more ${sec.id} line(s)${hint})`)
    }
  }
  state.onEvent?.(KICKOFF_CONTEXT_PACKED, {
    mission: mission.id,
    callchainsPacked: packed.callchains,
    mountsInjected: packed.mounts,
    actionsPacked: packed.actions,
    omitted: { ...omitted },
  })
  const kickoff = out.join('\n')
  return {
    ...base,
    kickoff,
    bytes: Buffer.byteLength(kickoff, 'utf8'),
    actionsOmitted: omitted.actions,
  }
}

/** Mission coverage: a target is checked once its file was read (or a blueprint was admitted on it). */
export function missionCoverage(mission: CodeAuditorMission, reads: ReadonlySet<string>): number {
  return mission.targets.filter(t => t.file !== undefined && reads.has(posixRepoPath(t.file)))
    .length
}

const camRuns = new WeakMap<SwarmBlackboard, Promise<unknown>>()

/** The board's in-flight CAM run, or `undefined` (the caller starts it and registers it via `claimCamRun`). */
export const activeCamRun = (board: SwarmBlackboard): Promise<unknown> | undefined =>
  camRuns.get(board)
export const claimCamRun = <T>(board: SwarmBlackboard, run: Promise<T>): Promise<T> => {
  camRuns.set(board, run)
  return run
}

export interface CamSchedulerInput {
  readonly knowledge: AppKnowledgeIndex
  readonly blackboard: SwarmBlackboard
  readonly signal: AbortSignal
  readonly runtime: CodeAuditorRuntime
  /** Clean wind-down (no new leases; active missions finish their trace). */
  readonly shouldStop: () => boolean
  readonly runMission: (
    state: CamRunState,
    mission: CodeAuditorMission,
    attempt: number,
  ) => Promise<CamMissionRunOutcome>
  readonly onEvent: (kind: string, detail: Readonly<Record<string, unknown>>) => void
  /** Blueprint units the swarm queued but no hunter has taken yet: the authoritative backpressure depth + hold-open. */
  readonly blueprintsQueued: () => number
}

/** Tier-D seeds of a live confirmation: the admitted blueprint's helper + every guard on the confirmed route. */
function variantSeedsFor(
  finding: { readonly method: string; readonly pathTemplate: string },
  admitted: AdmittedBlueprint | undefined,
  routeIr: readonly CamRouteRecord[],
): VariantSeed[] {
  const seeds: VariantSeed[] = []
  if (admitted?.helperSymbol)
    seeds.push({
      kind: 'finding',
      vulnClass: admitted.vulnClass,
      sinkFile: admitted.sinkFile,
      ...(admitted.sinkLine !== undefined ? { sinkLine: admitted.sinkLine } : {}),
      helperSymbol: admitted.helperSymbol,
    })
  const method = finding.method.toUpperCase()
  const route = routeIr.find(
    r => r.method.toUpperCase() === method && r.pathTemplate === finding.pathTemplate,
  )
  const vulnClass = admitted?.vulnClass ?? 'authz'
  for (const g of route?.guardOrigins ?? [])
    seeds.push({
      kind: 'guard_contract',
      vulnClass,
      contract: {
        guardSymbol: g.label,
        file: g.file,
        line: g.line,
        summary: 'flawed: live-confirmed bypass',
        flawed: true,
      },
    })
  return seeds
}

/** Run the CAM: plan, lease missions elastically, mint Tier-D variants on live confirmations, report leftovers. */
export async function runCamScheduler(
  input: CamSchedulerInput,
): Promise<MissionSchedulerResult & { missions: number }> {
  const { knowledge, blackboard, runtime, onEvent } = input
  const plan = planCamMissions(knowledge)
  const routeIr = knowledge.routeIr ?? []
  let actionShapes: readonly ServerActionParamShape[] | undefined
  const state: CamRunState = {
    admission: {
      repoDir: runtime.repoDir,
      ledger: blackboard.blueprintGate,
      readFiles: new Set<string>(),
      fileLineCounts: new Map<string, number>(),
      admitted: new Map(),
      ...(runtime.skeptic ? { skeptic: runtime.skeptic } : {}),
      ...(runtime.fetchText
        ? { fetchText: runtime.fetchText, chunkCache: newPairChunkCache() }
        : {}),
    },
    runtime,
    plan,
    guardContracts: guardContractsOf(routeIr),
    serverActionShapes: () =>
      (actionShapes ??= runtime.repoDir
        ? extractServerActionParamShapesFromRepo(runtime.repoDir)
        : []),
    onEvent,
  }
  const poolCap = runtime.poolCap ?? CODE_AUDITOR_SCHEDULER_BOUNDS.minWorkers
  const governor = runtime.governor ?? liveCamGovernor(poolCap)
  const runBudgetUsd = runtime.runBudgetUsd ?? Number.POSITIVE_INFINITY
  const turnCap = resolveCodeAuditorTurnCeiling(runtime.maxTotalTurns)
  onEvent('swarm.code_auditor.missions_planned', {
    missions: plan.missions.length,
    byTier: { ...plan.byTier },
    operations: plan.operations,
    sweepOnly: plan.sweepOnly,
    advisoryLeads: knowledge.advisoryPolicyLeads?.length ?? 0,
    workerCap: missionWorkerCap(governor.snapshot().limit),
    watermarks: blueprintWatermarks(poolCap),
    missionUsdCap: Number.isFinite(runBudgetUsd) ? missionUsdCap(runBudgetUsd) : null,
    missionTurnCap: Number.isFinite(turnCap) ? turnCap : null,
    skepticGate: runtime.skeptic ? CODE_AUDITOR_SKEPTIC_BOUNDS.timeoutMs : null,
    backend: runtime.backend?.kind ?? 'default',
  })
  // Claimed `bp/*` units whose hunter has not released them yet (a verdict, and maybe a Tier-D seed, is coming).
  const verifying = new Set<string>()
  const scheduler = new ElasticMissionScheduler({
    missions: plan.missions,
    governor,
    runBudgetUsd,
    ...(runtime.maxTotalTurns !== undefined ? { maxTotalTurns: runtime.maxTotalTurns } : {}),
    poolCap,
    // Blueprint-queue depth (backpressure) is read from the swarm's own `bp` lane, never mirrored from board events:
    // a unit the coordinator drops unclaimed (quarantined origin, stop) emits no claim/release and must not leak here.
    blueprintQueueDepth: () => input.blueprintsQueued(),
    // Late confirmations still mint Tier-D sweeps: hold the run open while a blueprint awaits its hunter verdict.
    holdOpen: () => (verifying.size > 0 || input.blueprintsQueued() > 0) && !input.shouldStop(),
    ...(runtime.deadlineAt !== undefined ? { deadlineAt: runtime.deadlineAt } : {}),
    runMission: async (mission, attempt) => {
      if (input.shouldStop()) {
        scheduler.stop('stop')
        return {
          assignedTargets: mission.targets.length,
          checkedTargets: 0,
          turnsUsed: 0,
          costUsd: 0, // never leased: no spend
        }
      }
      // The mission's own LLM spend (its turns' provider-reported cost; 0 when uncosted). Never the whole-run
      // meter: concurrent hunters spend too. The run USD budget still bounds total spend (`shouldStop`).
      const outcome = await input.runMission(state, mission, attempt)
      const costUsd = Number.isFinite(outcome.costUsd) ? Math.max(0, outcome.costUsd ?? 0) : 0
      return { ...outcome, costUsd }
    },
    onEvent: ev => onEvent(`swarm.code_auditor.mission_${ev.kind}`, { ...ev }),
  })
  const minted = new Set<string>()
  const unsubscribe = [
    // Hunter verdicts settle the board ledger in the swarm coordinator (`blueprintGate.noteOutcome`); the CAM only
    // tracks in-flight verification (hold-open) and re-pumps when a hunter takes / settles a blueprint.
    blackboard.onEvent(ev => {
      const module =
        ev.kind === 'work_claimed' || ev.kind === 'work_released' ? ev.claim.module : ''
      if (!module.startsWith(SWARM_BLUEPRINT_UNIT_PREFIX)) return
      if (ev.kind === 'work_claimed') verifying.add(module)
      else verifying.delete(module)
      scheduler.poke()
    }),
    blackboard.onConfirmedFinding(finding => {
      const key = `${finding.method.toUpperCase()} ${finding.pathTemplate}`
      const admitted = state.admission.admitted.get(key)
      const graph = runtime.codeGraph?.()
      for (const seed of variantSeedsFor(finding, admitted, routeIr)) {
        if (!graph) {
          onEvent('swarm.code_auditor.variant_skipped', { reason: 'no_code_graph' })
          break
        }
        const res = mintVariantSweepMission(seed, { routeIr }, graph, minted)
        for (const mission of res.missions) scheduler.enqueue(mission)
        onEvent('swarm.code_auditor.variant_minted', {
          seedKind: seed.kind,
          minted: res.missions.length > 0,
          missions: res.missions.length,
          ...(res.reason ? { reason: res.reason } : {}),
        })
        if (res.overflowCallSites > 0) {
          onEvent('swarm.code_auditor.variant_truncated', {
            seedKind: seed.kind,
            overflowCallSites: res.overflowCallSites,
            limit: CODE_AUDITOR_POOL_BOUNDS.maxVariantMissionsPerSeed,
          })
        }
      }
    }),
  ]
  const onAbort = (): void => scheduler.stop('stop')
  input.signal.addEventListener('abort', onAbort, { once: true })
  try {
    const result = await scheduler.run()
    const incomplete = auditorMissionsIncompleteEvent(result)
    if (incomplete) onEvent(incomplete.kind, { ...incomplete.detail, message: incomplete.message })
    return { ...result, missions: plan.missions.length }
  } finally {
    input.signal.removeEventListener('abort', onAbort)
    for (const off of unsubscribe) off()
    // Run-scoped pairing chunk cache: dropped deterministically with the run.
    const cache = state.admission.chunkCache
    if (cache) {
      cache.bodies.clear()
      cache.bytes = 0
    }
  }
}
