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
  CODE_AUDITOR_POOL_BOUNDS,
  CODE_AUDITOR_SKEPTIC_BOUNDS,
  resolveCodeAuditorTurnCeiling,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import type { CodeGraphPort } from '../discovery/graph/code-graph-port.ts'
import { llmConcurrencyGovernorTotals } from '../runtime/llm/llm-concurrency-governor.ts'
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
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
}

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

/**
 * One mission's kickoff: the bounded target list + guard contracts / refuted patterns touching its files, plus the
 * paired Next-Action ids (and source-only exports) declared in those files so `actionId` / `exportName` bind exactly.
 */
export function renderCamKickoff(
  state: CamRunState,
  mission: CodeAuditorMission,
  knowledge: AppKnowledgeIndex,
) {
  const contracts =
    mission.files.length > 0 || mission.tier === 'A' ? state.guardContracts : NO_MISSION_GUARDS
  const base = renderMissionKickoff(mission, contracts, state.admission.ledger.refutedPatterns())
  const files = new Set(mission.files)
  const actions = knowledge.surface.serverActions.filter(
    a => a.file && files.has(posixRepoPath(a.file)),
  )
  const lines = actions.map(a =>
    a.actionId
      ? `- action ${a.exportName ?? '(unnamed)'} page ${a.page ?? '?'} actionId ${a.actionId}`
      : `- source-only action ${a.exportName ?? '?'} page ${a.page ?? '?'} (pass exportName + page)`,
  )
  // The action list shares the mission kickoff byte budget (overflow counted; repo_search pages the rest).
  const room = Math.max(0, CODE_AUDITOR_POOL_BOUNDS.kickoffBytes - base.bytes)
  let used = 0
  const kept = lines.filter(l => (used += Buffer.byteLength(l, 'utf8') + 1) <= room)
  const omitted = lines.length - kept.length
  const tail =
    omitted > 0 ? [`(${omitted} more action(s): repo_search kinds=["server_action"])`] : []
  const entry =
    kept.length > 0 ? ['Server Actions declared in mission files:', ...kept, ...tail] : []
  return { ...base, kickoff: [base.kickoff, ...entry].join('\n'), actionsOmitted: omitted }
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
