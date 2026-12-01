import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { cpus as osCpus, freemem as osFreemem } from 'node:os'
import { and, eq } from 'drizzle-orm'
import { z } from 'zod'
import {
  defaultWorkerConcurrency,
  maxWorkerConcurrency,
  type Candidate,
  type OwaspCategory,
  type ThreatModelSummary,
} from '../../../domain.ts'
import { matchesMultiHopStepSignal, wallClockSettlementMs } from '../../runtime/agent/agent-prompts.ts'
import {
  classifyHostTier,
  routeStepToSpecialist,
  type CodeAuditSuspectData,
  type HostTier,
  type PersonaResourceQueueItem,
} from '../../runtime/agent/agent-session.ts'
import type { AgentTrace } from '../../runtime/agent/agent-trace.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import {
  CapabilityLedger,
  type NegativeEdge as LedgerNegativeEdge,
  type NegativeEdgeReason as LedgerNegativeEdgeReason,
} from '../../capability-ledger.ts'
import { isClosedRootViolationStep, normalizeEndpointTemplate } from '../../core/dedup/index.ts'
import { registerRunDisposer } from '../../run-disposers.ts'; import type { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'
import { classifyPersonaPrivilege } from '../../persona-privilege.ts'
import { hasDynamicIdSegment, identifierFormsForRoute, intentFamily } from '../../discovery/detectors/deterministic-engine.ts'
import type { ExecCoordinatorTask } from '../exec-exchange.ts'
import { classifyProviderFailure, type ProviderFailureError, type ProviderFailureKind } from '../../runtime/llm/provider.ts'
import {
  FrontierScheduler,
  MAX_CHAIN_DEPTH,
  MAX_CHECKPOINT_BRIEF_BYTES,
  MIN_CHAIN_DEPTH,
  buildHopCheckpointBrief,
  computeBranchEvi,
  computeNegativeEdgeKey,
  type AttemptUpdateResult,
  type DiscoverySurfaceCandidate,
  type FrontierBranch,
  type FrontierSchedulerOptions,
  type FrontierWasteTelemetry,
  type HopCheckpointBrief,
  type NegativeEdgeRecord,
  type PivotAttemptOutcome,
  type RouteSweepCandidate,
  type VerifiedHopReceiptEvent,
  type WaveProgressDecision,
  type WaveQuotaConfig,
  type WaveSelectionResult,
} from '../../frontier-scheduler.ts'
import { collectOpenChainHypotheses, evaluateOpenChainHold, parseDeclaredChainHops, rankSuspectsByPriority, type OpenChainHoldDecision } from '../../discovery/graph/world-graph.ts'
import {
  decideNext,
  extractChainHops,
  type ChainHop,
  type CoordinatorFact,
  type SchedulerDecision,
} from '../../graph-coordinator.ts'
import type { LabTargetHandle } from '../../lab-runner.ts'
import { selectRankedProbeTargets, type Phase0ProbePlanSummary } from '../frontier/probe-plan.ts'
import type { ServiceOriginMapping } from '../../discovery/graph/program-graph.ts'
import { resolveRunSafetyBudgets, type RunSafetyBudgets } from '../../run-safety-budgets.ts'
import {
  chainStepRetryableStatuses,
  chainStepTerminalStatuses,
  isRetryableStepStatus,
  isTerminalStepStatus,
  stepBlocksDependent,
  type ChainStepRetryableStatus,
  type ChainStepStatus,
  type ChainStepTerminalStatus,
} from '../../../step-status.ts'
import { findings } from '../../storage/schema.ts'
import { dedupeCodeAuditSuspects } from '../../discovery/audit/semantic-audit.ts'
import {
  isOpaqueResourceId,
  type ChainStep,
  type Fact,
  type ResourceSampleRow,
  type Run,
  type Store,
} from '../../store.ts'
import { createAssignmentLedger, createAssignmentPipeline } from './index.ts'; import { hasActiveSourceAuditContext, isClosedOrRefutedAuditFact, isSingleRouteHrcStub, maintainGreyBoxDispatchQueue } from '../planner/greybox-coverage.ts'

/** Bounded probe breadth per lane. The cap is a request-budget decision, not a store-read limit. */
export const DETERMINISTIC_PROBE_CAP = 150
export const ENGINE_PROBE_CAP = 220

export interface ProbeSelection<T> {
  targets: T[]
  usedPlan: boolean
  /** Every stored row paged out of the store for this lane, before origin/method filters. */
  storedRows: number
  /** Rows that passed the scope filter — i.e. the rows actually ranked for probing. */
  considered: number
  selected: number
  cap: number
  skippedStored: number
}

/**
 * Filter the losslessly paged surface to the in-scope routes and apply the ranked probe plan.
 * `endpoints` must come from a paged read of the full store: the selected cap bounds probes only,
 * so a route below a fixed page boundary can never be silently ignored during selection.
 */
export function selectProbeCandidates<T extends {
  origin: string
  method: string
  pathTemplate: string
  riskScore?: number
}>(input: {
  endpoints: readonly T[]
  probePlan: Phase0ProbePlanSummary | null | undefined
  cap: number
  approvedOrigins: ReadonlySet<string>
  excludeMethods?: readonly string[]
  planOnly?: boolean
}): ProbeSelection<T> {
  const excluded = new Set((input.excludeMethods ?? []).map(method => method.trim().toUpperCase()))
  const considered = input.endpoints.filter(endpoint =>
    input.approvedOrigins.has(endpoint.origin)
    && !excluded.has(endpoint.method.trim().toUpperCase()))
  const ranked = selectRankedProbeTargets(considered, input.probePlan, { cap: input.cap, planOnly: input.planOnly })
  return {
    targets: ranked.targets,
    usedPlan: ranked.usedPlan,
    storedRows: input.endpoints.length,
    considered: considered.length,
    selected: ranked.targets.length,
    cap: Math.max(1, Math.round(input.cap)),
    skippedStored: ranked.skippedStored,
  }
}

/** Stable metric names for probe-selection events and artifacts. */
export function probeSelectionMetrics(selection: Pick<ProbeSelection<unknown>, 'storedRows' | 'considered' | 'selected' | 'cap'>) {
  return {
    probeCandidatesConsidered: selection.considered,
    probeSelected: selection.selected,
    probeCap: selection.cap,
    storedRows: selection.storedRows,
  }
}

// ---------------------------------------------------------------------------------------------
// Realism #4 — Tier-A code-lead dispatch priority
//
// The engine ranks every candidate route by static risk and then takes a bounded prefix. On a
// 2,500-route monorepo the generic generated routes (risk 83–95) fill that prefix and the
// hypothesis-linked white-box sinks (hand-written GET sinks score lower) never reach the harvest.
// A code lead is a Tier-A hypothesis, not a long-tail route: it must outrank generic schema-typed
// routes for the probe prefix. This does not widen the cap; it only orders it.
// ---------------------------------------------------------------------------------------------

/** Risk floor applied to Program-Graph code-lead routes for the engine's bounded probe prefix. */
export const CODE_LEAD_PRIORITY_RISK = 240
/** Concrete identifier-form read targets derived per Tier-A code-lead object route. */
export const CODE_LEAD_IDENTIFIER_FORMS_PER_ROUTE = 2

export interface CodeLeadTarget {
  origin: string
  method: string
  pathTemplate: string
  riskScore: number
  source?: string
  params: Array<{ name: string; location: string }>
}

/**
 * Raise code-lead routes above generic routes for the engine's risk-ranked probe prefix.
 * Pure: only the risk score changes, identity and params are preserved.
 */
export function prioritizeCodeLeadTargets<T extends { riskScore: number }>(targets: readonly T[]): T[] {
  return targets.map(target => (
    target.riskScore >= CODE_LEAD_PRIORITY_RISK
      ? target
      : { ...target, riskScore: CODE_LEAD_PRIORITY_RISK }
  ))
}

/**
 * Derive bounded, concrete read targets for a code-lead object route.
 *
 * A white-box sink route such as `GET /<svc>/invoices/:id` has no readable collection on the
 * target, so the engine's harvester has no identifier to bind an authz read to. The target's own
 * declared tenants plus the route noun give a small, deterministic set of identifier forms
 * (`<noun>-<tenant>-<n>`), and a benign read of those forms seeds the engine's per-origin id pool.
 * Derived targets are read-only, deduped against the stored surface and capped; they add no proof
 * primitive and never bypass the differential verifier.
 */
export function deriveCodeLeadIdentifierTargets(input: {
  targets: readonly CodeLeadTarget[]
  /** Tenant labels declared by the run's personas (e.g. `tenant-alpha`). */
  tenants: readonly string[]
  existing: readonly { origin: string; method: string; pathTemplate: string }[]
  perRoute?: number
}): CodeLeadTarget[] {
  const perRoute = Math.max(0, Math.min(input.perRoute ?? CODE_LEAD_IDENTIFIER_FORMS_PER_ROUTE, 4))
  if (perRoute === 0 || input.tenants.length === 0) return []
  const seen = new Set(input.existing.map(route =>
    `${route.origin}|${route.method.toUpperCase()}|${route.pathTemplate}`))
  const out: CodeLeadTarget[] = []
  for (const target of [...input.targets].sort((a, b) =>
    a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))) {
    if (target.method.toUpperCase() !== 'GET') continue
    const template = target.pathTemplate.split('?')[0] || '/'
    if (!hasDynamicIdSegment(template)) continue
    const forms = identifierFormsForRoute(template, input.tenants).slice(0, perRoute)
    for (const form of forms) {
      const pathTemplate = template.replace(
        /(?:\/:[A-Za-z_][A-Za-z0-9_]*|\/\{[A-Za-z0-9_]+\}|\/\[[^\]]+\])/,
        `/${encodeURIComponent(form)}`,
      )
      if (pathTemplate === template) continue
      const key = `${target.origin}|GET|${pathTemplate}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push({
        origin: target.origin,
        method: 'GET',
        pathTemplate,
        riskScore: CODE_LEAD_PRIORITY_RISK,
        source: 'program_graph',
        params: [],
      })
    }
  }
  return out
}

/** Extract declared tenant labels from persona role labels (`member (tenant-alpha)`). */
export function tenantLabelsFromRoleLabels(roleLabels: readonly string[]): string[] {
  const labels = new Set<string>()
  for (const label of roleLabels) {
    const match = /\(([^()]+)\)\s*$/.exec(label)
    if (!match) continue
    const tenant = match[1]!.trim()
    if (tenant.length >= 2 && tenant.length <= 48) labels.add(tenant)
  }
  return [...labels].sort()
}

export const hardChainStepsCeiling = 300
/** Legacy K=6 label retained for observability tests; it is no longer a halt threshold. */
export const diminishingReturnsDryThreshold = 6

export const plannerDebounceMs = 1_200
export const intentLeaseMs = 30 * 60_000
/** Hard ceiling for Phase A (the sequential deterministic floor that runs before agents). */
export const deterministicFloorMaxWallClockMs = 180_000
/** Phase A may consume at most this share of the run's wall clock (25–30% target). */
export const deterministicFloorWallClockShare = 0.28
export type DeterministicSweepMode = 'off' | 'on' | 'always'

/**
 * v6 budget split (Phase-B starvation fix). The run's `budgetRequests` is one shared ledger, but
 * its consumption is accounted per phase:
 *
 *  - Phase A (deterministic floor) may spend at most `floor` requests, measured from the moment
 *    the floor starts (Phase-0 discovery/scope requests are not charged to it);
 *  - Phase B (agentic investigation and later agent-driven work) may spend at most `agent`
 *    requests, measured from the moment the floor settles;
 *  - neither phase may borrow the other's allowance;
 *  - the run-total request budget (and the USD/wall caps) still applies as a hard outer bound.
 *
 * Split budgets are opt-in. Without an option or env var the engine keeps the legacy single
 * shared budget (the floor is capped only by what remains of `run.budgetRequests`).
 */
export const DEFAULT_FLOOR_REQUEST_BUDGET = 6_000
export const DEFAULT_AGENT_REQUEST_BUDGET = 25_000

export interface PhaseRequestBudgets {
  /** Requests the deterministic floor (Phase A) may spend. */
  floor: number
  /** Requests agentic investigation (Phase B) may spend. Never borrowed from Phase A. */
  agent: number
}

function positiveRequestBudget(value: unknown): number | undefined {
  const parsed = Number(value)
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.trunc(parsed)
}

/**
 * Resolve the split request budgets. Returns `null` for the legacy single-budget path (no option
 * and no env var set). A single configured phase keeps the other phase's default so a run can
 * never accidentally starve a phase by configuring only one half.
 */
export function resolvePhaseRequestBudgets(
  options: { floorRequestBudget?: number; agentRequestBudget?: number } = {},
  env: NodeJS.ProcessEnv = process.env,
): PhaseRequestBudgets | null {
  const floor = positiveRequestBudget(options.floorRequestBudget)
    ?? positiveRequestBudget(env.KOVO_FLOOR_REQUEST_BUDGET)
  const agent = positiveRequestBudget(options.agentRequestBudget)
    ?? positiveRequestBudget(env.KOVO_AGENT_REQUEST_BUDGET)
  if (floor === undefined && agent === undefined) return null
  return {
    floor: floor ?? DEFAULT_FLOOR_REQUEST_BUDGET,
    agent: agent ?? DEFAULT_AGENT_REQUEST_BUDGET,
  }
}

function parseSweepMode(
  option: boolean | 'always' | undefined,
  env: NodeJS.ProcessEnv,
  defaultMode: 'on' | 'off',
): DeterministicSweepMode {
  if (option === 'always') return 'always'
  if (option === true) return 'on'
  if (option === false) return 'off'
  const raw = env.KOVO_DETERMINISTIC_SWEEP?.trim().toLowerCase()
  if (raw === 'always') return 'always'
  if (defaultMode === 'off') return raw === '1' || raw === 'true' || raw === 'yes' || raw === 'on' ? 'on' : 'off'
  return raw === '0' || raw === 'off' || raw === 'false' || raw === 'no' ? 'off' : 'on'
}

/** Legacy v5.1 parser: unset resolves to `off`. `Execution` uses `resolveFloorLaneMode`. */
export function resolveDeterministicSweepMode(
  option?: boolean | 'always',
  env: NodeJS.ProcessEnv = process.env,
): DeterministicSweepMode {
  return parseSweepMode(option, env, 'off')
}

/** v6 Phase 1: Layer-2 deterministic floor is always-on unless explicitly disabled. */
export function resolveFloorLaneMode(
  option?: boolean | 'always',
  env: NodeJS.ProcessEnv = process.env,
): DeterministicSweepMode {
  return parseSweepMode(option, env, 'on')
}
/** Page a Store listing to exhaustion; the coordinator never plans from a fixed-size snapshot. */
export function collectAllPages<T>(
  fetchPage: (offset: number, limit: number) => readonly T[],
  pageSize = 500,
): T[] {
  const size = Math.max(1, Math.floor(pageSize))
  const out: T[] = []
  for (let offset = 0; ;) {
    const page = fetchPage(offset, size)
    out.push(...page)
    if (page.length < size) return out
    offset += page.length
  }
}

export interface CoordinatorSchedulerState {
  budgetExhausted: boolean
  budgetRequests: number
  spentRequests: number
  startedAt: number
  maxDurationMs: number
  emptyRounds?: number
  coordinatorDone?: boolean
  pendingOob?: number
  /** True when no ready/pending high-priority (det_lead / chain) step, open chain, or deferred suspect remains. */
  highPriorityQueueEmpty?: boolean
  /** Consecutive rounds with no new runtime_confirmed finding and no new chain primitive. */
  consecutiveDryRounds?: number
  /** v8 M3: count of host-verified HopReceipts that expanded tenant/role/service/surface reach. */
  verifiedHopReachExpansions?: number
  /** v8 M3: optional FrontierScheduler wave-progression evaluation for frontier-aware termination. */
  frontierDecision?: WaveProgressDecision | null
  /** Count of investigation assignments that reached a terminal state since the previous planner round. */
  completedSinceLastRound?: number
  /** Investigation workers still executing (e.g. steps woken by new evidence) when the round ends. */
  inFlightInvestigations?: number
}

/**
 * Deterministic v6/v7/v8 scheduler guard: budget, requests, wall clock, K=2 empty rounds,
 * v8 frontier-progress continuation (verified HopReceipt reach expansion continues waves even
 * before terminal confirmation), improving-round precision stop, and done+OOB drain.
 */
export function coordinatorSchedulerDecision(state: CoordinatorSchedulerState): SchedulerDecision {
  const decision = decideNext({
    budgetExhausted: state.budgetExhausted,
    requestsLeft: state.budgetRequests > 0 ? state.budgetRequests - state.spentRequests : null,
    wallClockLeft: state.maxDurationMs > 0 ? state.startedAt + state.maxDurationMs - Date.now() : null,
    consecutiveEmptyPlannerRounds: state.emptyRounds ?? 0,
    coordinatorDone: state.coordinatorDone === true,
    pendingOob: state.pendingOob ?? 0,
  })
  // Lever 1: planner `done` never ends a run while high-priority work (incl. open chains / deferred suspects) remains.
  if (decision.decision === 'stop' && decision.reason === 'coordinator_done' && state.highPriorityQueueEmpty === false) {
    return { decision: 'continue', reason: 'continue', detail: 'Coordinator reported done, but high-priority work (open chain hypotheses or deferred suspects) remains.' }
  }
  // K=2 empty rounds never pre-empt high-priority work that workers are still executing (their evidence re-wakes the planner).
  if (decision.reason === 'diminishing_returns' && state.highPriorityQueueEmpty === false && (state.inFlightInvestigations ?? 0) > 0) {
    return { decision: 'continue', reason: 'continue', detail: `${state.emptyRounds ?? 0} empty planner round(s), but ${state.inFlightInvestigations} investigation worker(s) are still executing high-priority work.` }
  }
  if (decision.decision === 'stop') return decision
  const pending = state.pendingOob ?? 0
  // A done coordinator with OOB subscriptions still draining keeps running (decideNext returned
  // `continue` here), so the precision stop must not pre-empt the callback drain.
  if (state.coordinatorDone === true && pending > 0) return decision
  // v8 M3 frontier-progress termination: verified HopReceipt reach expansion keeps waves running
  // even before terminal CompositeProofReceipt confirmation.
  if (
    (state.verifiedHopReachExpansions ?? 0) > 0
    || (state.frontierDecision?.decision === 'continue' && state.frontierDecision.reason === 'frontier_progress')
  ) {
    return {
      decision: 'continue',
      reason: 'continue',
      detail: state.frontierDecision?.detail
        ?? `Continuing: ${state.verifiedHopReachExpansions ?? 1} host-verified HopReceipt reach expansion(s) advanced the causal frontier.`,
    }
  }
  const frontierStopEligible = state.frontierDecision?.decision === 'stop'
    && state.highPriorityQueueEmpty === true
    && (
      state.frontierDecision.reason !== 'frontier_exhausted'
      || (state.completedSinceLastRound ?? 1) > 0
      || (state.consecutiveDryRounds ?? 0) > 0
    )
  if (frontierStopEligible && state.frontierDecision) {
    return {
      decision: 'stop',
      reason: 'diminishing_returns',
      detail: state.frontierDecision.detail,
    }
  }
  const dryRounds = state.consecutiveDryRounds ?? 0
  if (state.highPriorityQueueEmpty === true && dryRounds >= DRY_ROUND_LIMIT) {
    return {
      decision: 'stop',
      reason: 'diminishing_returns',
      detail: `High-priority queue drained and ${dryRounds} consecutive dry round(s) produced no new runtime_confirmed finding or chain primitive.`,
    }
  }
  return decision
}

/**
 * Advance the planner's dry-round streak without false-dry kills:
 *  - Round 1 seeds initial agentic work before any specialist wave has run (`-> 0`).
 *  - A mid-wave round with zero newly completed investigation assignments has no new worker
 *    evidence to judge yet, so preserve the existing streak rather than incrementing it.
 *  - Any new runtime confirmation, chain primitive, or v8 verified HopReceipt reach expansion
 *    resets the streak to 0.
 *  - Keeps `DRY_ROUND_LIMIT = 2` intact once real completed waves stop advancing the frontier.
 */
export function nextPlannerDryRounds(input: {
  roundNo: number; previousDryRounds: number; newRuntimeConfirmed: number; newChainPrimitives: number
  completedInvestigations: number; previousCompletedInvestigations: number; verifiedHopReachExpansions?: number
}): number {
  if (input.newRuntimeConfirmed + input.newChainPrimitives + (input.verifiedHopReachExpansions ?? 0) > 0) return 0
  if (input.roundNo <= 1) return 0
  if (input.completedInvestigations <= input.previousCompletedInvestigations) return input.previousDryRounds
  return input.previousDryRounds + 1
}

/** K=2 empty-planner streak: a watermark-suppressed (0 provider calls) or cap-starved LLM round holds the streak; only a real empty round counts. */
export function nextPlannerEmptyRounds(input: { previous: number; addedCount: number; llmRound: boolean; suppressed?: boolean; remainingStepCap: number }): number {
  if (input.addedCount > 0) return 0
  return input.llmRound && (input.suppressed === true || input.remainingStepCap <= 0) ? input.previous : input.previous + 1
}

/** 2-wave planner dispatch capacity (`>= 12` or `workerConcurrency * 2`, clamped to remaining budget). */
export function plannerWaveDispatchCap(workerConcurrency: number, remainingBudget: number): number {
  const conc = Math.max(1, Math.min(maxWorkerConcurrency, workerConcurrency || defaultWorkerConcurrency))
  return Math.max(0, Math.min(Math.max(12, conc * 2), remainingBudget))
}

export type LlmPlannerGateReason =
  | 'milestone_forced'
  | 'queue_draining'
  | 'milestone_confirmed_finding'
  | 'milestone_cross_origin_capability'
  | 'milestone_open_proof_gap'
  | 'round_one_bootstrap'
  | 'queue_below_buffer'
  | 'queue_saturated_deferred'

export interface LlmPlannerGateInput {
  roundNo: number
  readyStepCount: number
  activeWorkerCount: number
  waveBufferTarget: number
  /** Confirmed findings added since the previous planner round. */
  newConfirmedFindings?: number
  /** Newly sealed cross-origin / causal capabilities since the previous planner round. */
  newCrossOriginCapabilities?: number
  /** Unresolved proof gaps requiring coordinator attention. */
  openProofGaps?: number
  /** True when queue is drained or pre-stop review is required. */
  queueEmptyOrDraining?: boolean
  /** Explicit high-signal milestone override. */
  forceMilestone?: boolean
}

export interface LlmPlannerGateDecision { invokeLlm: boolean; reason: LlmPlannerGateReason }

/**
 * Pure gate preventing redundant 10-turn LLM planner storms when the dispatch queue is already
 * saturated (`readyStepCount >= waveBufferTarget`). Cheap deterministic synthesis (Tier-A,
 * det-leads, `dispatchChainRound`, BOLA matrix, second-order surfaces) still runs immediately;
 * the LLM session runs only when queue depth drops below buffer or a high-signal milestone fires.
 */
export function shouldInvokeLlmPlanner(input: LlmPlannerGateInput): LlmPlannerGateDecision {
  const ready = Math.max(0, Math.floor(input.readyStepCount))
  const active = Math.max(0, Math.floor(input.activeWorkerCount))
  const target = Math.max(1, Math.floor(input.waveBufferTarget))
  if (input.forceMilestone === true) return { invokeLlm: true, reason: 'milestone_forced' }
  if (input.queueEmptyOrDraining === true || (ready === 0 && active === 0)) return { invokeLlm: true, reason: 'queue_draining' }
  if ((input.newConfirmedFindings ?? 0) > 0) return { invokeLlm: true, reason: 'milestone_confirmed_finding' }
  if ((input.newCrossOriginCapabilities ?? 0) > 0) return { invokeLlm: true, reason: 'milestone_cross_origin_capability' }
  if (ready < target) return { invokeLlm: true, reason: input.roundNo <= 1 ? 'round_one_bootstrap' : 'queue_below_buffer' }
  if ((input.openProofGaps ?? 0) > 0 && ready < target * 2) return { invokeLlm: true, reason: 'milestone_open_proof_gap' }
  return { invokeLlm: false, reason: 'queue_saturated_deferred' }
}

/** Rehydrate typed `ChainHop` artifacts from untainted parent/store facts. */
export function readChainHopsFromFacts(
  facts: readonly Pick<CoordinatorFact, 'id' | 'origin' | 'kind' | 'summary' | 'data' | 'tainted' | 'evidenceIds' | 'createdAt'>[],
): ChainHop[] {
  const hopFacts = facts.filter(fact => !fact.tainted && (fact.data?.subkind === 'chain_hop' || fact.data?.kind === 'chain_hop'))
  return hopFacts.length ? extractChainHops({ facts: hopFacts }) : []
}

/** Format a pre-hydrated Hop-Checkpoint brief strictly <= `maxBytes` (default 2 KB UTF-8). */
export function formatHopCheckpointForAssignment(
  briefOrBranch: HopCheckpointBrief | { branch: FrontierBranch; evi: number },
  maxBytes = MAX_CHECKPOINT_BRIEF_BYTES,
): { brief: HopCheckpointBrief; json: string; bytes: number } {
  const cap = Math.max(256, Math.min(MAX_CHECKPOINT_BRIEF_BYTES, Math.floor(maxBytes)))
  if ('branch' in briefOrBranch) {
    const built = buildHopCheckpointBrief(briefOrBranch.branch, briefOrBranch.evi, cap)
    return { brief: built.brief, json: built.checkpointJson, bytes: built.checkpointBytes }
  }
  const clone: HopCheckpointBrief = {
    ...briefOrBranch,
    verifiedHops: [...briefOrBranch.verifiedHops],
    capabilityHandles: [...briefOrBranch.capabilityHandles],
    nextGoal: { ...briefOrBranch.nextGoal },
  }
  let json = JSON.stringify(clone)
  let bytes = Buffer.byteLength(json, 'utf8')
  while (bytes > cap && clone.verifiedHops.length > 0) {
    clone.verifiedHops.shift()
    clone.omittedEarlierHops = (clone.omittedEarlierHops ?? 0) + 1
    json = JSON.stringify(clone)
    bytes = Buffer.byteLength(json, 'utf8')
  }
  while (bytes > cap && clone.capabilityHandles.length > 1) {
    clone.capabilityHandles.shift()
    json = JSON.stringify(clone)
    bytes = Buffer.byteLength(json, 'utf8')
  }
  if (bytes > cap) {
    clone.nextGoal.goal = clone.nextGoal.goal.slice(0, 48)
    json = JSON.stringify(clone)
    bytes = Buffer.byteLength(json, 'utf8')
  }
  return { brief: clone, json, bytes }
}

export interface FrontierWaveControllerOptions extends FrontierSchedulerOptions {
  ledger?: CapabilityLedger | null
}

function toLedgerNegativeReason(reason: PivotAttemptOutcome['failureReason']): LedgerNegativeEdgeReason {
  if (reason === 'control_blocked_cleanly' || reason === 'decoy_guard_verified' || reason === 'invariant_enforced_hardened') {
    return reason
  }
  return 'invariant_enforced_hardened'
}

/**
 * v8 M3 wave-progression controller binding `FrontierScheduler` to `CapabilityLedger`:
 *  - Syncs pruned negative edges from SQLite WAL `CapabilityLedger` before wave selection so
 *    dead-end `(preconditionCapIds, targetSurfaceKey, hypothesisClass)` tuples are never re-probed.
 *  - Records 2-strike dead-end pruning directly as negative edges in `CapabilityLedger`.
 *  - Emits strictly `<= 2 KB` pre-hydrated hop-checkpoint briefs on depth `>= 2` assignments.
 *  - Evaluates frontier-progress termination so waves continue whenever a host-verified
 *    `HopReceipt` expands tenant/role/service/surface reach even before terminal confirmation.
 */
export class FrontierWaveController {
  readonly scheduler: FrontierScheduler
  readonly ledger: CapabilityLedger | null

  constructor(options: FrontierWaveControllerOptions = {}) {
    this.scheduler = new FrontierScheduler(options)
    this.ledger = options.ledger ?? null
    this.syncNegativeEdgesFromLedger()
  }

  /** Pull every pruned negative edge from `CapabilityLedger` into `FrontierScheduler`. */
  syncNegativeEdgesFromLedger(): number {
    if (!this.ledger) return 0
    const pruned = this.ledger.listNegativeEdges({ prunedOnly: true })
    if (!pruned.length) return 0
    const records: NegativeEdgeRecord[] = pruned.map(neg => ({
      negativeEdgeKey: computeNegativeEdgeKey(neg.preconditionCapIds, neg.targetSurfaceKey, neg.hypothesisClass),
      branchKey: `ledger:${neg.preconditionKey}`,
      preconditionCapIds: [...neg.preconditionCapIds],
      targetSurfaceKey: neg.targetSurfaceKey,
      hypothesisClass: neg.hypothesisClass,
      reason: neg.reason,
      failedAttempts: neg.attemptCount,
      falsifiedByExchangeIds: [...neg.falsifiedByExchangeIds],
      recordedAtWave: 0,
    }))
    this.scheduler.seedNegativeEdges(records)
    return records.length
  }

  admitBranch(branch: FrontierBranch): boolean {
    this.syncNegativeEdgesFromLedger()
    return this.scheduler.admitBranch(branch)
  }

  admitBranches(branches: readonly FrontierBranch[]): number {
    this.syncNegativeEdgesFromLedger()
    return this.scheduler.admitBranches(branches)
  }

  /**
   * Single-authority admission helper for Wave-1, runtime chain, and hop-continuation steps:
   * constructs a normalized `FrontierBranch`, syncs pruned negative edges from `CapabilityLedger`,
   * and routes admission strictly through `this.admitBranch(...)`.
   */
  admitStepBranch(input: {
    branchKey: string
    parentBranchKey?: string | null
    depth?: number
    origin: string
    endpoint: string
    method?: string
    surface?: FrontierBranch['nextTarget']['surface']
    hypothesisClass: string
    goalSummary: string
    capabilityId?: string
    preconditionCapIds?: readonly string[]
    verifiedHops?: FrontierBranch['verifiedHops']
    feasibilityProb?: number
    terminalImpactWeight?: number
    surfaceNovelty?: number
    waveNo?: number
  }): { admitted: boolean; branchKey: string } {
    const cleanOrigin = (input.origin || 'unknown').trim() || 'unknown'
    const cleanEndpoint = normalizeEndpointTemplate((input.endpoint || '/').trim() || '/')
    const surface = input.surface ?? 'http'
    const depth = Math.max(MIN_CHAIN_DEPTH, Math.min(MAX_CHAIN_DEPTH, Math.floor(input.depth ?? 1)))
    const waveNo = Math.max(1, Math.floor(input.waveNo ?? 1))
    const verifiedHops: FrontierBranch['verifiedHops'] = input.verifiedHops && input.verifiedHops.length > 0
      ? input.verifiedHops
      : (input.preconditionCapIds?.length
          ? input.preconditionCapIds
          : input.capabilityId ? [input.capabilityId] : []).map((capId, idx) => ({
            hopIndex: idx + 1,
            hopReceiptId: `seed:${capId}`,
            capabilityId: capId,
            kind: 'state_handle' as const,
            surface,
            serviceOrigin: cleanOrigin,
            tenantScope: 'observed',
            actorPersona: 'worker',
            endpoint: cleanEndpoint,
          }))
    const branch: FrontierBranch = {
      branchKey: input.branchKey,
      ...(input.parentBranchKey ? { parentBranchKey: input.parentBranchKey } : {}),
      depth,
      verifiedHops,
      nextTarget: {
        targetSurfaceKey: `${cleanOrigin}|${surface}|${cleanEndpoint}`,
        surface,
        serviceOrigin: cleanOrigin,
        endpoint: cleanEndpoint,
        ...(input.method ? { method: input.method.toUpperCase() } : {}),
        hypothesisClass: (input.hypothesisClass || 'unknown').trim() || 'unknown',
        goalSummary: input.goalSummary.slice(0, 180),
      },
      feasibilityProb: Math.max(0.05, Math.min(1, input.feasibilityProb ?? 0.65)),
      terminalImpactWeight: Math.max(0.1, Math.min(1, input.terminalImpactWeight ?? 0.75)),
      surfaceNovelty: Math.max(0.05, Math.min(1, input.surfaceNovelty ?? 0.8)),
      attemptsOnBranch: 0,
      consecutiveFailedAttempts: 0,
      lane: 'partial_chain',
      createdWave: waveNo,
      lastUpdatedWave: waveNo,
    }
    const admitted = this.admitBranch(branch)
    return { admitted, branchKey: branch.branchKey }
  }

  addDiscoverySurface(candidate: DiscoverySurfaceCandidate): void {
    this.scheduler.addDiscoverySurface(candidate)
  }

  addRouteSweepCandidate(candidate: RouteSweepCandidate): void {
    this.scheduler.addRouteSweepCandidate(candidate)
  }

  selectNextWave(waveCapacity: number, quotaOverride?: WaveQuotaConfig): WaveSelectionResult {
    this.syncNegativeEdgesFromLedger()
    return this.scheduler.selectNextWaveAssignments(waveCapacity, quotaOverride)
  }

  /**
   * Record a pivot attempt outcome in `FrontierScheduler` and persist failure strikes / 2-strike
   * pruning into `CapabilityLedger` as negative edges so sibling workers skip the dead end.
   */
  recordPivotOutcome(outcome: PivotAttemptOutcome): AttemptUpdateResult & { ledgerNegativeEdge?: LedgerNegativeEdge } {
    const branchBefore = this.scheduler.getBranch(outcome.branchKey)
    const result = this.scheduler.recordAttemptOutcome(outcome)
    let ledgerNegativeEdge: LedgerNegativeEdge | undefined
    if (this.ledger && outcome.status === 'failed') {
      const capIds = branchBefore?.verifiedHops.map(h => h.capabilityId).filter(Boolean) ?? []
      const preconditionCapIds = capIds.length > 0 ? capIds : [`branch:${outcome.branchKey}`]
      const hypothesisClass = outcome.hypothesisClass ?? branchBefore?.nextTarget.hypothesisClass ?? 'unknown'
      const exchanges = outcome.falsifiedByExchangeIds?.length
        ? outcome.falsifiedByExchangeIds
        : [`ex_strike_${outcome.waveNo ?? 0}_${outcome.branchKey}`]
      ledgerNegativeEdge = this.ledger.recordNegativeEdge({
        preconditionCapIds,
        targetSurfaceKey: outcome.targetSurfaceKey,
        hypothesisClass,
        falsifiedByExchangeIds: exchanges,
        reason: toLedgerNegativeReason(outcome.failureReason),
        forcePrune: result.pruned,
        notes: result.pruned
          ? `Pruned after ${this.scheduler.strikeLimit}-strike dead-end stagnation on ${outcome.branchKey}.`
          : `Failed pivot attempt (${result.reason}) on ${outcome.branchKey}.`,
      })
    }
    return { ...result, ...(ledgerNegativeEdge ? { ledgerNegativeEdge } : {}) }
  }

  evaluateWaveProgress(input: {
    completedAssignments: number
    confirmedCompositeReceipts?: readonly string[]
    verifiedHopReceipts?: readonly VerifiedHopReceiptEvent[]
    pendingAsyncOrOob?: number
    budgetUsdSpent?: number
    budgetUsdLimit?: number
    elapsedMs?: number
    maxDurationMs?: number
    requestsSpent?: number
    agentRequestBudget?: number
    coverageSettledCount?: number
  }): WaveProgressDecision {
    return this.scheduler.evaluateWaveProgress(input)
  }

  getTelemetry(): FrontierWasteTelemetry {
    return this.scheduler.getTelemetry()
  }
}

export const compactText = (value: string, max = 160): string => value.length <= max ? value : `${value.slice(0, max - 1)}…`
export const compactChainTitle = (hypothesis: string): string => {
  const head = hypothesis.split(' — ')[0] ?? hypothesis
  return compactText(head.trim() || 'Chain hypothesis', 160)
}

/** clamp(24, crownJewels*2 + suspects, 200); grey-box runs with surface but no SAST suspects get a surface-scaled 80-step floor. */
export function computeDynamicStepBudget(storage: Store, runId: string, opts: { greyBox?: boolean } = {}): number {
  const endpoints = storage.listEndpoints(runId)
  const crownJewels = endpoints.filter(e => e.riskScore >= 80).length
  const suspects = storage.listFacts(runId, { includeTainted: false, kind: 'code_audit_suspect', limit: 500 }).length
  if (opts.greyBox === true && suspects === 0 && endpoints.length > 0) return Math.max(80, Math.min(200, crownJewels * 3 + Math.ceil(endpoints.length * 0.4)))
  return Math.max(24, Math.min(200, crownJewels * 2 + suspects))
}
/** Canceled rows and `[continuation #N]` / `[retry #N]` follow-ups (`chain_continuation:` / `cq5:retry:` skills) never spend `dynamicStepBudget`. */
export const isBudgetConsumingChainStep = (step: Pick<ChainStep, 'status' | 'title' | 'skills'>): boolean => step.status !== 'canceled'
  && !/\[(?:continuation|retry)\s*#\d+\]/i.test(step.title) && !step.skills.some(s => s.startsWith('chain_continuation:') || s.startsWith('cq5:retry:'))
/** Remaining `dynamicStepBudget` headroom for new top-level steps, still bounded by `hardChainStepsCeiling` total rows. */
export const remainingChainStepBudget = (budget: number, steps: readonly Pick<ChainStep, 'status' | 'title' | 'skills'>[]): number =>
  Math.max(0, Math.min(budget - steps.filter(isBudgetConsumingChainStep).length, hardChainStepsCeiling - steps.length))

export function computeMultiTrialFanout(
  run: Pick<Run, 'multiTrialEnabled' | 'workerConcurrency'>,
  step: Pick<ChainStep, 'priority' | 'dependsOnFactIds' | 'trialGroupId'>,
  highSignalFactIds?: ReadonlySet<string>,
): number {
  if (step.trialGroupId) return 1
  if (run.multiTrialEnabled === false) return 1
  const concurrencyCap = Math.max(1, run.workerConcurrency || defaultWorkerConcurrency)
  const linkedHighSignal = step.dependsOnFactIds.some(id => highSignalFactIds?.has(id))
  // E1 pacing: at most ONE duplicate trial upfront; retries/continuations handle failures.
  if (step.priority >= 88 || linkedHighSignal) return Math.min(2, concurrencyCap)
  return 1
}

// ============================================================================
// v7 dispatch funnel — structured coverage accounting
//
// The v7 coverage defect was invisible in logs: the planner reported "added N steps" while the
// scheduler dispatched far fewer, because planned → enqueued → ready → dispatched is a funnel and
// every stage can silently drop work. These helpers make the funnel a structured object (never
// derived from log text) and pin the two product invariants:
//
//   1. multi-trial fanout may only spend *surplus* worker slots; it must never turn one planned
//      hypothesis into the whole fleet while distinct hypotheses wait in the queue, and
//   2. a dry-round/coordinator-done stop may not strand dispatchable ready steps unless the run is
//      genuinely out of budget/requests/wall clock.
// ============================================================================

/** Why the planner/dispatcher stopped (or `running` while it may continue). */
export type DispatchStopReason =
  | 'running'
  | 'dry_rounds'
  | 'coordinator_done'
  | 'budget_exhausted'
  | 'requests_exhausted'
  | 'wallclock_exhausted'
  | 'circuit_open'
  | 'provider_paused'
  | 'run_paused'
  | 'run_stopped'

/** Stop reasons that must never leave dispatchable planned work behind. */
export const STRANDED_READY_STOP_REASONS: readonly DispatchStopReason[] = ['dry_rounds', 'coordinator_done']

/** Structured per-round dispatch funnel. Every field is a count of step/hypothesis objects. */
export interface DispatchFunnelCounts {
  roundNo: number
  /** Hypotheses the planner/lead lanes produced this round, before any filtering. */
  planned: number
  /** Dropped because the route/class is already confirmed and the step cites no parent evidence. */
  filteredAlreadyConfirmed: number
  /** Dropped by the reinvestigation cap (same route+class re-emitted with no new evidence). */
  filteredCap: number
  /** Pending steps whose declared dependencies can never be satisfied (permanently blocked). */
  filteredDep: number
  /** Dropped as a duplicate title already queued for this goal revision. */
  filteredDedupe: number
  /** Dropped because no approved asset matches the hypothesis origins. */
  filteredNoAsset: number
  /** Dropped because the dynamic step budget had no remaining slot. */
  filteredBudget: number
  /** Steps actually persisted as chain steps this round. */
  enqueued: number
  /** Cumulative distinct steps that reached `running` (assignedWorkerId set). */
  dispatched: number
  /** Distinct steps dispatched during this round window. */
  dispatchedThisRound: number
  /** Steps currently dispatchable (ready, or pending without an unsatisfiable dependency). */
  remainingReady: number
  /** Dispatchable steps left when the stop decision was taken (0 when it may continue). */
  remainingReadyAtStop: number
  stopReason: DispatchStopReason
}

export type DispatchFunnelCountKey =
  | 'planned' | 'filteredAlreadyConfirmed' | 'filteredCap' | 'filteredDep'
  | 'filteredDedupe' | 'filteredNoAsset' | 'filteredBudget' | 'enqueued'

export const DISPATCH_FUNNEL_COUNT_KEYS: readonly DispatchFunnelCountKey[] = [
  'planned', 'filteredAlreadyConfirmed', 'filteredCap', 'filteredDep',
  'filteredDedupe', 'filteredNoAsset', 'filteredBudget', 'enqueued',
]

export function emptyDispatchFunnel(roundNo = 0): DispatchFunnelCounts {
  return {
    roundNo,
    planned: 0,
    filteredAlreadyConfirmed: 0,
    filteredCap: 0,
    filteredDep: 0,
    filteredDedupe: 0,
    filteredNoAsset: 0,
    filteredBudget: 0,
    enqueued: 0,
    dispatched: 0,
    dispatchedThisRound: 0,
    remainingReady: 0,
    remainingReadyAtStop: 0,
    stopReason: 'running',
  }
}

/** Map a scheduler reason onto the funnel vocabulary (`diminishing_returns` is the dry stop). */
export function normalizeDispatchStopReason(reason: string | null | undefined): DispatchStopReason {
  switch ((reason ?? '').trim()) {
    case 'diminishing_returns':
    case 'dry_rounds':
    case 'frontier_stagnated':
    case 'frontier_exhausted':
      return 'dry_rounds'
    case 'coordinator_done':
      return 'coordinator_done'
    case 'budget_exhausted':
      return 'budget_exhausted'
    case 'requests_exhausted':
    case 'request_budget_exhausted':
      return 'requests_exhausted'
    case 'wallclock_exhausted':
    case 'duration_exhausted':
      return 'wallclock_exhausted'
    case 'circuit_open':
      return 'circuit_open'
    case 'provider_paused':
      return 'provider_paused'
    case 'paused':
      return 'run_paused'
    case 'stopped':
      return 'run_stopped'
    default:
      return 'running'
  }
}

export const TERMINAL_CHAIN_STEP_STATUSES: ReadonlySet<ChainStepStatus> = new Set<ChainStepStatus>(chainStepTerminalStatuses)
export const RETRYABLE_CHAIN_STEP_STATUSES: ReadonlySet<ChainStepStatus> = new Set<ChainStepStatus>(chainStepRetryableStatuses)
export const MAX_RETRYABLE_STEP_RETRIES = 1

export function isTerminalChainStepStatus(status: string): status is ChainStepTerminalStatus {
  return isTerminalStepStatus(status)
}

export function isRetryableChainStepStatus(status: string): status is ChainStepRetryableStatus {
  return isRetryableStepStatus(status)
}

export type WorkerSessionExitStatus = 'completed' | 'turn_limit' | 'nudged_out' | 'wall_clock_rotated'

/** Map an agent session's exit status to its exact typed terminal `chain_steps.status`. */
export function mapSessionStatusToStepStatus(sessionStatus: WorkerSessionExitStatus): ChainStepTerminalStatus {
  switch (sessionStatus) {
    case 'completed':
      return 'complete'
    case 'turn_limit':
      return 'turn_capped'
    case 'nudged_out':
      return 'nudged_out'
    case 'wall_clock_rotated':
      return 'rotated_partial'
  }
}

/** Classify an uncaught worker error into `model_failure` vs `infra_failed` via the single typed provider classifier. */
export function classifyWorkerErrorToStepStatus(error: unknown): 'model_failure' | 'infra_failed' {
  return classifyProviderFailure(error) !== null ? 'model_failure' : 'infra_failed'
}

export interface TransientProviderRetryInput {
  failure: ProviderFailureError
  retryKey: string
  priorKeyRetries: number
  stepSkills: readonly string[]
  stepTrialIndex?: number | null
  assignmentAttempt: number
  toolCallsExecutedInTurn: number
  runStatus: string
  runPhase: string
  budgetExhausted: boolean
  requestBudgetExhausted: boolean
  wallClockExhausted: boolean
  existingStepCount: number
  effectiveStepCap: number
  runProviderRetries: number
}

export interface TransientProviderRetryDecision {
  retry: boolean
  reason: string
  retryKey: string
  failureKind: ProviderFailureKind
}

/**
 * Pure bounded transient-provider retry gate (`R2-13`).
 *
 * Enforces:
 * - Only retryable transient provider kinds (`rate_limited`, `server`, `stall`, `stream_drop`).
 * - Target-safety idempotency invariant: mid-stream retry (`failure.emitted === true`) is
 *   allowed ONLY when `toolCallsExecutedInTurn === 0` on the dropped turn.
 * - Strict 1-retry-per-key cap (`MAX_RETRYABLE_STEP_RETRIES`) charged to `RunSafetyBudgets`.
 */
export function evaluateTransientProviderRetry(
  input: TransientProviderRetryInput,
): TransientProviderRetryDecision {
  const { failure, retryKey } = input
  if (!failure.retryable) {
    return { retry: false, reason: 'non_retryable_failure', retryKey, failureKind: failure.kind }
  }
  if (failure.emitted && input.toolCallsExecutedInTurn > 0) {
    return { retry: false, reason: 'midstream_tool_call_executed', retryKey, failureKind: failure.kind }
  }
  if (
    input.stepSkills.includes('r213:provider_retry:1')
    || input.stepSkills.includes('cq5:retry:1')
    || (input.stepTrialIndex ?? 0) > 0
    || input.assignmentAttempt >= MAX_RETRYABLE_STEP_RETRIES
    || input.priorKeyRetries >= MAX_RETRYABLE_STEP_RETRIES
  ) {
    return { retry: false, reason: 'retry_cap_reached', retryKey, failureKind: failure.kind }
  }
  if (input.runStatus !== 'running' || input.runPhase !== 'investigation') {
    return { retry: false, reason: 'run_not_investigating', retryKey, failureKind: failure.kind }
  }
  if (input.budgetExhausted) {
    return { retry: false, reason: 'budget_exhausted', retryKey, failureKind: failure.kind }
  }
  if (input.requestBudgetExhausted) {
    return { retry: false, reason: 'request_budget_exhausted', retryKey, failureKind: failure.kind }
  }
  if (input.wallClockExhausted) {
    return { retry: false, reason: 'wall_clock_exhausted', retryKey, failureKind: failure.kind }
  }
  if (input.existingStepCount + input.runProviderRetries >= input.effectiveStepCap) {
    return { retry: false, reason: 'step_budget_exhausted', retryKey, failureKind: failure.kind }
  }
  return { retry: true, reason: 'transient_retry_allowed', retryKey, failureKind: failure.kind }
}

/** Structured `(origin, METHOD, route, class)` target bound at chain-step creation. */
export interface StructuredStepTarget {
  origin: string
  method: string
  route: string
  vulnClass: string
}

/** Canonical `(origin, METHOD, normalizedRoute, classFamily)` coverage key. */
export function structuredCoverageKey(target: StructuredStepTarget): string {
  const origin = (target.origin ?? '').trim()
  const method = (target.method ?? 'ANY').trim().toUpperCase() || 'ANY'
  const rawRoute = (target.route ?? '').trim().replace(/^[A-Za-z]+\s+/, '')
  const normalizedRoute = normalizeEndpointTemplate(rawRoute.split(/[?#]/, 1)[0] ?? rawRoute)
  const family = confirmedCategoryFamily((target.vulnClass ?? '').trim() || 'unknown')
  return `${origin}\u0000${method}\u0000${normalizedRoute}\u0000${family}`
}

/** Canonical `(origin, METHOD, normalizedRoute)` key for route-level lookups. */
export function structuredCoverageRouteMethodKey(origin: string, method: string, route: string): string {
  const cleanOrigin = (origin ?? '').trim()
  const cleanMethod = (method ?? 'ANY').trim().toUpperCase() || 'ANY'
  const rawRoute = (route ?? '').trim().replace(/^[A-Za-z]+\s+/, '')
  const normalizedRoute = normalizeEndpointTemplate(rawRoute.split(/[?#]/, 1)[0] ?? rawRoute)
  return `${cleanOrigin}\u0000${cleanMethod}\u0000${normalizedRoute}`
}

export interface DispatchFunnelStep {
  id: string
  status: string
  dependsOnFactIds?: readonly string[]
  dependsOnStepIds?: readonly string[]
  sourceOrigins?: readonly string[]
}

const ORIGIN_QUARANTINE_SKILL_PREFIX = 'kovo:origin_quarantined:'
const ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG = 'kovo:quarantine_dependent_tainted'
const CIRCUIT_OPEN_SKILL_TAG = 'kovo:circuit_open'

/**
 * Single authoritative predicate (`R4-H-12`): true when every declared origin of `step` is
 * unavailable (origin-quarantined and/or circuit-open). Shared across `dispatchFrontierWave`,
 * `applyCrownJewelStepBudget`, `permanentlyBlockedStepIds`, `dispatchableReadySteps`,
 * `hasActiveInvestigationSteps`, `passOneCoverageFor`, and `reconcileUnavailableOriginSteps`.
 */
export function isStepOriginUnavailable(
  step: { sourceOrigins?: readonly string[]; origins?: readonly string[] },
  unavailableOrigins?: ReadonlySet<string>,
): boolean {
  if (!unavailableOrigins || unavailableOrigins.size === 0) return false
  const raw = Array.isArray(step.sourceOrigins)
    ? step.sourceOrigins
    : Array.isArray(step.origins)
      ? step.origins
      : []
  const origins = raw.map(o => o.trim()).filter(Boolean)
  return origins.length > 0 && origins.every(origin => unavailableOrigins.has(origin))
}

/**
 * Pending steps whose declared dependencies can never resolve: a step dependency that is missing,
 * has a terminal non-satisfying status per `STEP_STATUS` (or transitively depends on one), targets
 * exclusively unavailable (quarantined / circuit-open) origins, forms a dependency cycle with no
 * resolvable root, or (when the fact set is supplied) cites a fact id that does not exist.
 */
export function permanentlyBlockedStepIds(
  steps: readonly DispatchFunnelStep[],
  knownFactIds?: ReadonlySet<string>,
  unavailableOrigins?: ReadonlySet<string>,
): string[] {
  const byId = new Map(steps.map(step => [step.id, step]))
  const unavailableStepIds = new Set<string>()
  if (unavailableOrigins && unavailableOrigins.size > 0) {
    for (const step of steps) {
      if (step.status !== 'running' && !isTerminalStepStatus(step.status) && isStepOriginUnavailable(step, unavailableOrigins)) {
        unavailableStepIds.add(step.id)
      }
    }
  }
  const blockedSet = new Set<string>()
  let changed = true
  while (changed) {
    changed = false
    for (const step of steps) {
      if (step.status !== 'pending' || blockedSet.has(step.id)) continue
      if (unavailableStepIds.has(step.id)) {
        blockedSet.add(step.id)
        changed = true
        continue
      }
      const deadStepDep = (step.dependsOnStepIds ?? []).some(id => {
        if (blockedSet.has(id) || unavailableStepIds.has(id)) return true
        const dep = byId.get(id)
        return !dep || stepBlocksDependent(dep.status)
      })
      const missingFactDep = knownFactIds
        ? (step.dependsOnFactIds ?? []).some(id => !knownFactIds.has(id))
        : false
      if (deadStepDep || missingFactDep) {
        blockedSet.add(step.id)
        changed = true
      }
    }
  }
  // Detect genuine dependency cycles among remaining pending steps (e.g. A -> B -> A with no
  // resolvable root). Acyclic chains rooted at a `pending` (deps=[]), `ready`, `running`, or
  // `complete` step remain resolvable and are NOT marked blocked.
  const resolvable = new Set<string>()
  for (const step of steps) {
    if (blockedSet.has(step.id) || unavailableStepIds.has(step.id)) continue
    if (step.status === 'ready' || step.status === 'running' || step.status === 'complete') {
      resolvable.add(step.id)
    } else if (step.status === 'pending' && (step.dependsOnStepIds ?? []).length === 0) {
      resolvable.add(step.id)
    }
  }
  let resolvedMore = true
  while (resolvedMore) {
    resolvedMore = false
    for (const step of steps) {
      if (step.status !== 'pending' || blockedSet.has(step.id) || resolvable.has(step.id)) continue
      const deps = step.dependsOnStepIds ?? []
      if (deps.length > 0 && deps.every(id => resolvable.has(id))) {
        resolvable.add(step.id)
        resolvedMore = true
      }
    }
  }
  for (const step of steps) {
    if (step.status === 'pending' && !blockedSet.has(step.id) && !resolvable.has(step.id)) {
      blockedSet.add(step.id)
    }
  }
  return steps.filter(step => blockedSet.has(step.id)).map(step => step.id)
}

/** Steps the scheduler could still dispatch: `ready`, plus `pending` with satisfiable deps.
 *  All terminal statuses (derived from `STEP_STATUS`), any step whose origins are all unavailable
 *  (quarantined / circuit-open), and any pending step whose dependency is terminal non-satisfying
 *  (directly or transitively) are excluded. */
export function dispatchableReadySteps<T extends DispatchFunnelStep>(
  steps: readonly T[],
  knownFactIds?: ReadonlySet<string>,
  unavailableOrigins?: ReadonlySet<string>,
): T[] {
  const blocked = new Set(permanentlyBlockedStepIds(steps, knownFactIds, unavailableOrigins))
  return steps.filter(step =>
    !isTerminalStepStatus(step.status)
    && !isStepOriginUnavailable(step, unavailableOrigins)
    && (step.status === 'ready' || (step.status === 'pending' && !blocked.has(step.id))),
  )
}

/**
 * Single quarantine- and terminal-status-aware activity predicate (`R4-H-12` / `R4-H-13`).
 * True iff at least one step is actively `running` or dispatchable per {@link dispatchableReadySteps}.
 */
export function hasActiveInvestigationSteps(
  steps: readonly DispatchFunnelStep[],
  knownFactIds?: ReadonlySet<string>,
  unavailableOrigins?: ReadonlySet<string>,
): boolean {
  if (steps.some(step => step.status === 'running')) return true
  return dispatchableReadySteps(steps, knownFactIds, unavailableOrigins).length > 0
}

export interface ReconcileUnavailableOriginStepsInput {
  storage: Pick<Store, 'listChainSteps' | 'updateChainStep' | 'refreshReadyChainSteps' | 'event' | 'upsertCoverageEntry'>
  run: Run
  /** Currently quarantined origins -> quarantine record (`edge_protected` | `unreachable`). */
  quarantinedOrigins?: ReadonlyMap<string, QuarantinedOriginRecord>
  /** Origins whose defensive broker circuit breaker is currently open. */
  circuitOpenOrigins?: ReadonlySet<string>
  /** In-flight assignment IDs (running steps are never mutated mid-execution). */
  activeAssignmentIds?: ReadonlySet<string>
}

export interface ReconcileUnavailableOriginStepsResult {
  blockedForQuarantineIds: string[]
  blockedForCircuitIds: string[]
  restoredStepIds: string[]
  refreshed: boolean
}

function isOriginQuarantinedBlockedStep(step: Pick<ChainStep, 'status' | 'skills'>): boolean {
  return step.status === 'blocked' && step.skills.some(s => s.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX))
}

function isOriginQuarantineDependentTaintedStep(step: Pick<ChainStep, 'status' | 'skills'>): boolean {
  return step.status === 'tainted' && step.skills.includes(ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG)
}

/**
 * Single authoritative terminal-transition & restore primitive for BOTH origin quarantine and
 * circuit-open steps (`R4-H-12`).
 *
 * 1. When a previously quarantined origin is released (e.g. live response or authenticated persona),
 *    restores `blocked` steps tagged `kovo:origin_quarantined:*` (and any dependents tainted solely
 *    by them) to `pending` so `refreshReadyChainSteps` promotes them back to `ready`.
 * 2. Transitions every non-running active (`ready` / `pending`) step whose origins are all
 *    quarantined or circuit-open to typed `blocked` with a structured gap tag + coverage gap, then
 *    invokes `refreshReadyChainSteps` so downstream dependents never wedge in `pending`.
 */
export function reconcileUnavailableOriginSteps(
  input: ReconcileUnavailableOriginStepsInput,
): ReconcileUnavailableOriginStepsResult {
  const { storage, run, quarantinedOrigins, circuitOpenOrigins, activeAssignmentIds } = input
  const unavailableOrigins = new Set<string>()
  if (quarantinedOrigins) {
    for (const origin of quarantinedOrigins.keys()) unavailableOrigins.add(origin)
  }
  if (circuitOpenOrigins) {
    for (const origin of circuitOpenOrigins) unavailableOrigins.add(origin)
  }

  const steps = storage.listChainSteps(run.id, run.goalRevision)
  const restoredStepIds: string[] = []
  const restoredSet = new Set<string>()

  // 1. Restore steps whose quarantined origin(s) have since become available.
  for (const step of steps) {
    if (!isOriginQuarantinedBlockedStep(step)) continue
    if (isStepOriginUnavailable(step, unavailableOrigins)) continue
    const cleanedSkills = step.skills.filter(s => !s.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX))
    storage.updateChainStep(step.id, { status: 'pending', skills: cleanedSkills })
    restoredStepIds.push(step.id)
    restoredSet.add(step.id)
  }
  if (restoredSet.size > 0) {
    // Also restore downstream dependents that were tainted solely by a restored quarantined step.
    let restoredMore = true
    while (restoredMore) {
      restoredMore = false
      for (const step of steps) {
        if (restoredSet.has(step.id) || !isOriginQuarantineDependentTaintedStep(step)) continue
        if (isStepOriginUnavailable(step, unavailableOrigins)) continue
        if (!step.dependsOnStepIds.some(sid => restoredSet.has(sid))) continue
        const cleanedSkills = step.skills.filter(s => s !== ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG)
        storage.updateChainStep(step.id, { status: 'pending', skills: cleanedSkills })
        restoredStepIds.push(step.id)
        restoredSet.add(step.id)
        restoredMore = true
      }
    }
  }

  // 2. Transition non-running active steps whose origins are all unavailable to `blocked`.
  const blockedForQuarantineIds: string[] = []
  const blockedForCircuitIds: string[] = []
  const recordedGapOrigins = new Set<string>()
  if (unavailableOrigins.size > 0) {
    for (const step of steps) {
      if (step.status === 'running') continue
      if (step.assignedWorkerId && activeAssignmentIds?.has(step.assignedWorkerId)) continue
      if (isTerminalStepStatus(step.status)) continue
      if (!isStepOriginUnavailable(step, unavailableOrigins)) continue

      const stepOrigins = step.sourceOrigins.map(o => o.trim()).filter(Boolean)
      const allCircuit = Boolean(
        circuitOpenOrigins && circuitOpenOrigins.size > 0 && stepOrigins.every(o => circuitOpenOrigins.has(o)),
      )
      if (allCircuit) {
        const nextSkills = step.skills.includes(CIRCUIT_OPEN_SKILL_TAG)
          ? step.skills
          : [...step.skills, CIRCUIT_OPEN_SKILL_TAG]
        storage.updateChainStep(step.id, { status: 'blocked', skills: nextSkills })
        blockedForCircuitIds.push(step.id)
      } else {
        let primaryReason: OriginQuarantineReason = 'edge_protected'
        for (const o of stepOrigins) {
          if (quarantinedOrigins?.get(o)?.reason === 'unreachable') {
            primaryReason = 'unreachable'
            break
          }
        }
        const tag = `${ORIGIN_QUARANTINE_SKILL_PREFIX}${primaryReason}`
        const nextSkills = [
          ...step.skills.filter(s => !s.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX)),
          tag,
        ]
        storage.updateChainStep(step.id, { status: 'blocked', skills: nextSkills })
        blockedForQuarantineIds.push(step.id)

        for (const origin of stepOrigins) {
          const rec = quarantinedOrigins?.get(origin)
          if (!rec) continue
          const gapKey = `${origin}\0${rec.reason}`
          if (recordedGapOrigins.has(gapKey)) continue
          recordedGapOrigins.add(gapKey)
          const category = rec.reason === 'edge_protected' ? 'auth-identity' : 'misconfig-exposure'
          const summary = rec.reason === 'edge_protected'
            ? `Host quarantined (edge_protected): ${rec.detail}. Queued steps transitioned to blocked until an authenticated persona or live response unlocks this origin.`
            : `Host quarantined (unreachable): ${rec.detail}. Queued steps transitioned to blocked until a live response confirms recovery.`
          try {
            storage.upsertCoverageEntry(run, 'planner:host-quarantine', {
              origin,
              category,
              status: 'needs_follow_up',
              summary,
              proofGapReason: rec.reason,
            })
          } catch { /* coverage gap recording is best-effort */ }
        }
      }
    }
  }

  const changed = restoredStepIds.length > 0 || blockedForQuarantineIds.length > 0 || blockedForCircuitIds.length > 0
  if (changed) {
    storage.refreshReadyChainSteps(run.id, run.goalRevision)
    try {
      if (blockedForQuarantineIds.length > 0 || blockedForCircuitIds.length > 0) {
        storage.event(
          run.id,
          'scheduler.steps_blocked_origin_unavailable',
          `Transitioned ${blockedForQuarantineIds.length} quarantined-origin and ${blockedForCircuitIds.length} circuit-open step(s) to blocked.`,
          {
            blockedForQuarantineIds,
            blockedForCircuitIds,
            quarantinedOrigins: [...(quarantinedOrigins?.keys() ?? [])],
            circuitOpenOrigins: [...(circuitOpenOrigins ?? [])],
          },
        )
      }
      if (restoredStepIds.length > 0) {
        storage.event(
          run.id,
          'scheduler.steps_restored_origin_unquarantined',
          `Restored ${restoredStepIds.length} previously quarantined step(s) after origin recovery.`,
          { restoredStepIds },
        )
      }
    } catch { /* telemetry is best-effort */ }
  }

  return {
    blockedForQuarantineIds,
    blockedForCircuitIds,
    restoredStepIds,
    refreshed: changed,
  }
}

/**
 * Worker slots a multi-trial fanout may spend without starving a distinct hypothesis: the fleet
 * minus the hypotheses already queued and the assignments already running. With 6 slots and 19
 * planned steps this is 0, so each planned hypothesis gets its own worker; with 1 planned step and
 * 6 idle slots it is 5, so the intended deterministic-trial fanout still happens.
 */
export function multiTrialSurplusSlots(distinctQueued: number, concurrency: number, activeAssignments = 0): number {
  const busy = Math.max(0, Math.floor(distinctQueued)) + Math.max(0, Math.floor(activeAssignments))
  return Math.max(0, Math.max(1, Math.floor(concurrency)) - busy)
}

export interface MultiTrialExpansion<T> {
  step: T
  /** Total size of the trial group (1 = no expansion). Never exceeds the surplus budget. */
  fanout: number
}

/**
 * Choose which queued hypotheses fan out into duplicate trials this tick. Expansion is capped by
 * {@link multiTrialSurplusSlots} so duplicate trials can never occupy a slot a distinct planned
 * hypothesis could use. Running assignments count as occupied slots, so a busy fleet never spawns
 * upfront duplicates. Order is the caller's (priority/seq) order, so the choice is deterministic.
 */
export function planMultiTrialExpansion<T extends DispatchFunnelStep & {
  priority: number
  trialGroupId?: string | null
  title?: string
}>(input: {
  steps: readonly T[]
  concurrency: number
  /** Assignments already holding a worker slot; duplicate trials only spend truly idle slots. */
  activeAssignments?: number
  multiTrialEnabled?: boolean
  highSignalFactIds?: ReadonlySet<string>
}): MultiTrialExpansion<T>[] {
  if (input.multiTrialEnabled === false) return []
  const concurrency = Math.max(1, Math.floor(input.concurrency))
  if (concurrency <= 1) return []
  const queued = input.steps.filter(step =>
    (step.status === 'pending' || step.status === 'ready') && !step.trialGroupId)
  // Existing queued trial-group members already occupy slots; count them so duplicates never
  // accumulate across ticks beyond actual idle worker capacity.
  const queuedInTrialGroups = input.steps.filter(step =>
    (step.status === 'pending' || step.status === 'ready') && Boolean(step.trialGroupId)).length
  let surplus = multiTrialSurplusSlots(queued.length + queuedInTrialGroups, concurrency, input.activeAssignments ?? 0)
  if (surplus <= 0) return []
  const expansions: MultiTrialExpansion<T>[] = []
  for (const step of queued) {
    if (isSingleRouteHrcStub(step)) continue
    const requested = computeMultiTrialFanout(
      { multiTrialEnabled: true, workerConcurrency: concurrency },
      { priority: step.priority, dependsOnFactIds: [...(step.dependsOnFactIds ?? [])], trialGroupId: step.trialGroupId ?? null },
      input.highSignalFactIds,
    )
    const fanout = Math.min(requested, surplus + 1)
    if (fanout <= 1) continue
    expansions.push({ step, fanout })
    surplus -= fanout - 1
    if (surplus <= 0) break
  }
  return expansions
}

export interface DispatchStopEvaluation {
  /** Decision after the stranded-ready guard (`continue` wins when queued work can use a slot). */
  decision: 'continue' | 'stop'
  stopReason: DispatchStopReason
  remainingReady: number
  /** True when the guard deferred a stop so planned ready work could be dispatched. */
  deferred: boolean
  /** True when a dry/coordinator stop would abandon dispatchable planned work. */
  stranded: boolean
}

/** One step's contribution to Pass-1 coverage (pure input, no store access). */
export interface PassOneCoverageStep {
  id: string
  /** Ready/pending steps can still be dispatched this pass. */
  dispatchable: boolean
  /** True once any assignment was created for the step (legacy fallback when `covered` is omitted). */
  dispatched: boolean
  /**
   * Typed CQ-5 coverage flag: true ONLY for steps that reached a `proved` or `gap_coded`
   * completion (never `infra_failed`, `turn_capped`, `nudged_out`, `rotated_partial`, `model_failure`,
   * or merely assigned/running). When supplied, overrides `dispatched` for coverage accounting.
   */
  covered?: boolean
  /** Structured `(origin, METHOD, route, class)` targets bound at step creation. */
  structuredTargets?: readonly StructuredStepTarget[]
  /** Normalized route templates the step names (or derived from `structuredTargets`). */
  routes: readonly string[]
  /** `route|class` (or structured) coverage keys the step belongs to. */
  keys: readonly string[]
}

export interface PassOneCoverage {
  /** Tier-A endpoints (`METHOD /path`) with no covered step. */
  uncoveredTierAEndpoints: string[]
  /** Distinct first-pass keys with a dispatchable step but no proved/gap_coded coverage yet. */
  uninvestigatedFirstPassClasses: string[]
}

/**
 * Pass-1 coverage: what remains genuinely first-pass at a would-be stop. When `step.covered` is
 * supplied (the CQ-5 product contract), ONLY `proved` / `gap_coded` completions count as covered;
 * capped/failed/rotated/nudged/in-flight steps stay uncovered so lost work is never misclassified
 * as a clean negative. Deterministic ordering (sorted) so the metric is stable.
 */
export function passOneCoverage(input: {
  tierAEndpoints: readonly string[]
  steps: readonly PassOneCoverageStep[]
}): PassOneCoverage {
  const coveredKeys = new Set<string>()
  const coveredRoutes = new Set<string>()
  const coveredMethodRoutes = new Set<string>()
  for (const step of input.steps) {
    const isCovered = step.covered !== undefined ? step.covered : step.dispatched
    if (!isCovered) continue
    for (const key of step.keys) coveredKeys.add(key)
    for (const route of step.routes) coveredRoutes.add(route)
    for (const target of step.structuredTargets ?? []) {
      const method = (target.method || 'ANY').toUpperCase()
      const normRoute = normalizeEndpointTemplate(target.route.split(/[?#]/, 1)[0] ?? target.route)
      coveredKeys.add(structuredCoverageKey(target))
      coveredKeys.add(reinvestigationKey(normRoute, target.vulnClass))
      coveredRoutes.add(normRoute)
      coveredMethodRoutes.add(`${method} ${normRoute}`)
    }
  }
  const uncoveredTierAEndpoints = [...new Set(input.tierAEndpoints)]
    .filter(endpoint => {
      const parts = endpoint.trim().split(/\s+/)
      const method = parts.length >= 2 ? parts[0]!.toUpperCase() : ''
      const rawPath = parts.length >= 2 ? parts.slice(1).join(' ') : endpoint.trim()
      const normPath = normalizeEndpointTemplate(rawPath.split(/[?#]/, 1)[0] ?? rawPath)
      if (method && coveredMethodRoutes.has(`${method} ${normPath}`)) return false
      if (coveredMethodRoutes.has(`ANY ${normPath}`)) return false
      return ![...coveredRoutes].some(route => {
        const normRoute = normalizeEndpointTemplate(route.split(/[?#]/, 1)[0] ?? route)
        return normRoute === normPath || route === endpoint
      })
    })
    .sort()
  const firstPass = new Set<string>()
  for (const step of input.steps) {
    const isCovered = step.covered !== undefined ? step.covered : step.dispatched
    if (!step.dispatchable || isCovered) continue
    if (step.structuredTargets && step.structuredTargets.length > 0) {
      for (const target of step.structuredTargets) {
        const sKey = structuredCoverageKey(target)
        const rKey = reinvestigationKey(target.route, target.vulnClass)
        if (!coveredKeys.has(sKey) && !coveredKeys.has(rKey)) firstPass.add(sKey)
      }
      continue
    }
    for (const key of step.keys) {
      if (!coveredKeys.has(key)) firstPass.add(key)
    }
  }
  return {
    uncoveredTierAEndpoints,
    uninvestigatedFirstPassClasses: [...firstPass].sort(),
  }
}

/**
 * v7 coverage guard: never honour a dry-round/coordinator-done stop while dispatchable planned
 * work can still use a free worker slot. Budget/request/wall-clock exhaustion is terminal and is
 * reported as such (those steps are unaffordable, not stranded), and a genuinely empty queue (or a
 * queue waiting only on in-flight slots) still stops.
 */
export function evaluateDispatchStop(input: {
  decision: 'continue' | 'stop'
  reason: string
  remainingReady: number
  freeSlots?: number
  /** Investigation assignments still in flight; they release the slots queued work waits for. */
  inFlight?: number
  budgetExhausted?: boolean
  requestExhausted?: boolean
  wallExhausted?: boolean
  /** Pass-1 keys with a dispatchable step but no dispatch yet (never stop in front of these). */
  uninvestigatedFirstPassClasses?: readonly string[]
  /** Tier-A endpoints with no dispatched step (never stop in front of these). */
  uncoveredTierAEndpoints?: readonly string[]
}): DispatchStopEvaluation {
  const stopReason = normalizeDispatchStopReason(input.reason)
  const remainingReady = Math.max(0, Math.floor(input.remainingReady))
  if (input.decision !== 'stop') {
    return { decision: 'continue', stopReason, remainingReady, deferred: false, stranded: false }
  }
  const exhausted = input.budgetExhausted === true || input.requestExhausted === true || input.wallExhausted === true
  const guarded = STRANDED_READY_STOP_REASONS.includes(stopReason)
  // A dry/coordinator stop may only end *speculative* re-investigation. First-pass work that is
  // still dispatchable, or a Tier-A slice that was never dispatched, must block the stop; budget,
  // request and wall-clock exhaustion still win.
  const firstPassPending = (input.uninvestigatedFirstPassClasses?.length ?? 0) > 0
  const tierAUncovered = (input.uncoveredTierAEndpoints?.length ?? 0) > 0
  if (guarded && !exhausted && (firstPassPending || tierAUncovered)) {
    return { decision: 'continue', stopReason, remainingReady, deferred: true, stranded: false }
  }
  if (guarded && !exhausted && remainingReady > 0) {
    if ((input.freeSlots ?? 0) > 0) {
      return { decision: 'continue', stopReason, remainingReady, deferred: true, stranded: false }
    }
    // A busy fleet is not stranding: every ready step is queued behind an in-flight assignment and
    // the scheduler dispatches it as the slot frees. Only an idle fleet abandons planned work.
    if ((input.inFlight ?? 0) > 0) {
      return { decision: 'stop', stopReason, remainingReady, deferred: false, stranded: false }
    }
    return { decision: 'stop', stopReason, remainingReady, deferred: false, stranded: true }
  }
  return { decision: 'stop', stopReason, remainingReady, deferred: false, stranded: false }
}

/**
 * Breaker policy: a route-scoped 5xx cooldown is evidence (often the target's own response to an
 * approved probe) and must never block traffic or pause a run; only an origin-wide trip does.
 */
export function circuitBreakAction(input: {
  originWide: boolean
  approvedOrigins: readonly string[]
  trippedOrigin: string
  /** Predicate over the *other* approved origins (true when that origin's circuit is also open). */
  isOpen?: (origin: string) => boolean
}): 'continue' | 'block_origin' | 'pause_run' {
  if (!input.originWide) return 'continue'
  const others = input.approvedOrigins.filter(origin => origin !== input.trippedOrigin)
  const allTripped = others.length === 0 || others.every(origin => input.isOpen?.(origin) ?? false)
  return allTripped ? 'pause_run' : 'block_origin'
}

// ============================================================================
// v6 Phase B F2 — dispatch policy
//
// The Phase-B diagnosis found that four `det_lead` upgrade steps (created at priority 88) consumed
// 80% of the agentic wall clock while 8/11 unconfirmed target classes never received a probe. Two
// independent rules fix the ordering without weakening verification:
//
//  1. a deterministic lead is only promoted when it carries contrast evidence (a control that did
//     not collapse, or a near-miss from a verification attempt), and
//  2. the scheduler fills slots round-robin across lanes, with at most
//     {@link DET_LEAD_CONCURRENT_CAP} lead assignments in flight at a time.
//
// The pure helpers below are exported so the scheduler contract is testable without a live run.
// ============================================================================

/** det_lead upgrades sit *below* unproven class/route steps (planner steps start at 60). */
export const DET_LEAD_STEP_PRIORITY = 55
/** At most this many det_lead upgrade assignments may be in flight concurrently. */
export const DET_LEAD_CONCURRENT_CAP = 2
/**
 * Tier-A Program-Graph leads (code dataflow slice on a live route) outrank generic work and are
 * exempt from the generic concurrent-lead cap: all of them must be dispatched in Round 1's first
 * slots, never gated behind class/route steps and never killed by a dry-round stop.
 */
export const TIER_A_STEP_PRIORITY = 90
/** Hard per-run cap on Tier-A lead steps seeded from Program-Graph facts (black-box/default). */
export const TIER_A_MAX_SEEDED_STEPS = 6
/** Expanded Tier-A white-box cap when repository source is mounted (`sourceDir` / `mountedRepos`). */
export const WHITEBOX_TIER_A_MAX_SEEDED_STEPS = 16
/** Maximum initial priority for generic black-box recon steps when source repos are mounted. */
export const WHITEBOX_BLACKBOX_CAP_PRIORITY = 65
/** Up to this many interesting BOLA queue items are injected into a single assignment prompt. */
export const ASSIGNMENT_BOLA_QUEUE_MAX_ITEMS = 10
/** Hard byte ceiling for the per-assignment BOLA queue slice (was 53 KB for the full queue). */
export const ASSIGNMENT_BOLA_QUEUE_MAX_BYTES = 4096
/**
 * v7 precision guard: a `(normalizedRoute, vulnClass)` pair may be re-investigated at most this
 * many times unless new chain-primitive/parent evidence unlocks another pass. Tail-scraping the
 * same route/class is the dominant source of late-run false positives.
 */
export const REINVESTIGATION_CAP = 2
/** Stop the planner after this many consecutive rounds with no new confirmed finding/chain primitive. */
export const DRY_ROUND_LIMIT = 2

/** Canonical `(normalizedRoute, vulnClass)` key for the reinvestigation guard. */
export function reinvestigationKey(route: string, vulnClass: string): string {
  const raw = (route ?? '').trim()
  const withoutMethod = raw.replace(/^[A-Za-z]+\s+/, '')
  const canonicalRoute = normalizeEndpointTemplate(withoutMethod.split(/[?#]/, 1)[0] ?? withoutMethod)
  const canonicalClass = confirmedCategoryFamily((vulnClass ?? '').trim() || 'unknown')
  return `${canonicalRoute}\u0000${canonicalClass}`
}

export interface ReinvestigationVerdict {
  /** False means the scheduler must not queue another pass for this route/class. */
  allowed: boolean
  /** Investigation count *after* this call when allowed (the attempted count when capped). */
  count: number
  capped: boolean
  /** New chain primitive / parent evidence bypassed (or re-opened) the cap. */
  unlocked: boolean
}

/**
 * Deterministic per-route+class reinvestigation counter. Pure bookkeeping: a caller records the
 * attempt and obeys `allowed`. `unlocked` (new chain primitive or parent evidence) lets the
 * investigation proceed beyond {@link REINVESTIGATION_CAP}.
 */
export class ReinvestigationGuard {
  private readonly counts = new Map<string, number>()
  private capped = 0
  readonly cap: number

  constructor(cap = REINVESTIGATION_CAP) {
    this.cap = Math.max(1, Math.floor(cap))
  }

  countFor(key: string): number {
    return this.counts.get(key) ?? 0
  }

  /** Record one investigation attempt for the route/class key. */
  record(key: string, unlocked = false): ReinvestigationVerdict {
    const previous = this.countFor(key)
    const allowed = unlocked || previous < Math.max(1, this.cap)
    if (!allowed) {
      this.capped += 1
      return { allowed: false, count: previous, capped: true, unlocked }
    }
    const count = previous + 1
    this.counts.set(key, count)
    return { allowed: true, count, capped: false, unlocked }
  }

  cappedCount(): number {
    return this.capped
  }

  /** Snapshot of the capped counter and per-key counts (telemetry only). */
  snapshot(): { capped: number; counts: Record<string, number> } {
    return { capped: this.capped, counts: Object.fromEntries([...this.counts.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) }
  }
}

/**
 * Whether a det_lead's evidence unlocks another investigation of the same route/class: a chain
 * primitive or parent evidence id means the assignment is escalating, not re-scraping.
 */
export function detLeadUnlocksReinvestigation(data: Record<string, unknown> | null | undefined): boolean {
  if (!data) return false
  if (typeof data.chainPrimitiveKind === 'string' && data.chainPrimitiveKind.trim()) return true
  if (typeof data.chainPrimitive === 'string' && data.chainPrimitive.trim()) return true
  if (Array.isArray(data.parentEvidenceIds) && data.parentEvidenceIds.length > 0) return true
  if (Array.isArray(data.evidenceExchangeIds) && data.evidenceExchangeIds.length > 0) return true
  return false
}

/** A lead only reaches the scheduler when a control contrast / near-miss exists. */
export interface DetLeadEvidenceGate {
  admitted: boolean
  reason: string
}

/**
 * Reject shapes where the "signal" is explained by the control (idempotent 2xx, nonexistent-id
 * acceptance, duplicate) rather than a real differential. Until the tightened `detlane-leads`
 * contract lands, this consumes the existing `verifyFailureReason`/`failureReason` plus explicit
 * `controlPassed` / `nearMiss` / `contrast` flags so the stricter contract plugs in unchanged.
 */
export function detLeadEvidenceGate(data: Record<string, unknown> | null | undefined): DetLeadEvidenceGate {
  if (!data || data.kind !== 'det_lead') return { admitted: false, reason: 'not_a_det_lead' }
  if (data.controlPassed === false) return { admitted: false, reason: 'control_collapsed' }
  if (data.contrast === false || data.differsFromControl === false) return { admitted: false, reason: 'no_contrast' }
  // A Program-Graph white-box lead carries a bounded dataflow slice (route -> hops -> sink),
  // sibling RBAC/middleware policy diff, or static secret/IaC lead as its evidence: it is
  // admit-eligible without the runtime control contrast a black-box det_lead requires.
  if (data.source === 'program_graph') {
    const slice = data.codeSlice as { hops?: unknown } | undefined
    if (slice && Array.isArray(slice.hops) && slice.hops.length > 0) {
      return { admitted: true, reason: 'code_dataflow_slice' }
    }
    if ((Array.isArray(data.guardDiff) && data.guardDiff.length > 0) || data.policyDiff === true) {
      return { admitted: true, reason: 'rbac_policy_diff' }
    }
    if (data.staticLeadKind === 'secret' || data.staticLeadKind === 'iac') {
      return { admitted: true, reason: 'static_secret_or_iac' }
    }
    return { admitted: false, reason: 'code_slice_missing' }
  }
  // `detlane-leads` contract: emitted leads carry the promotion evidence that justified them. The
  // three kinds are exactly "a boundary was observed but not yet bound into a replay".
  const evidenceKind = typeof data.leadEvidenceKind === 'string' ? data.leadEvidenceKind : ''
  if (evidenceKind === 'near_miss' || evidenceKind === 'denied_control' || evidenceKind === 'data_delta') {
    return { admitted: true, reason: 'failed_control_or_near_miss' }
  }
  if (evidenceKind === 'bare_anomaly' || evidenceKind === 'none') {
    return { admitted: false, reason: 'no_contrast_evidence' }
  }
  const failureCode = typeof data.verifyFailureCode === 'string' ? data.verifyFailureCode : ''
  if (/^(?:status_only|missing_control_differential|control_failed)$/.test(failureCode)) {
    return { admitted: false, reason: 'no_control_contrast' }
  }
  if (/^(?:missing_identifier_binding|missing_state_delta|missing_probe_binding)$/.test(failureCode)) {
    return { admitted: true, reason: 'failed_control_or_near_miss' }
  }
  const failure = typeof data.verifyFailureReason === 'string'
    ? data.verifyFailureReason
    : typeof data.failureReason === 'string'
      ? data.failureReason
      : ''
  if (failure) {
    const collapsed = /control\s*(?:passed\s*[:=]?\s*false)|controlpassed\s*[:=]?\s*false|no\s+contrast|control\s+(?:also|matched|did\s+not\s+differ)|also\s+(?:returned|succeeded)|same\s+(?:result|response|status)|idempoten|non-?existent/i.test(failure)
    const nearMiss = /near[\s_-]?miss|control\s+(?:diverg|mismatch|differ)|differs?\s+from\s+(?:the\s+)?control|contrast|delta|failed\s+control/i.test(failure)
    if (collapsed && !nearMiss) return { admitted: false, reason: 'no_control_contrast' }
    return { admitted: true, reason: 'failed_control_or_near_miss' }
  }
  if (data.controlPassed === true || data.nearMiss === true || data.contrast === true || data.differsFromControl === true) {
    return { admitted: true, reason: 'control_contrast_evidence' }
  }
  const anomalies = Array.isArray(data.anomalies) ? data.anomalies : []
  const contrastAnomaly = anomalies.some(anomaly => {
    if (!anomaly || typeof anomaly !== 'object') return false
    const record = anomaly as Record<string, unknown>
    const tag = typeof record.classification === 'string' ? record.classification : typeof record.type === 'string' ? record.type : ''
    return /control|contrast|delta|differ|near[\s_-]?miss/i.test(tag)
  })
  if (contrastAnomaly) return { admitted: true, reason: 'near_miss_anomaly' }
  return { admitted: false, reason: 'no_contrast_evidence' }
}

export type DispatchLane = 'lead' | 'route' | 'workflow' | 'business_logic' | 'race' | 'chain' | 'other'

/** Non-lead lanes in round-robin order. Multi-hop chains lead so they never starve behind route sweeps. */
export const DISPATCH_LANE_ORDER: readonly Exclude<DispatchLane, 'lead'>[] = [
  'chain', 'route', 'workflow', 'business_logic', 'race', 'other',
]

/** Minimum Phase-B worker concurrency when >= 3 distinct primary steps are ready and budget/RPS allow. */
export const PHASE_B_MIN_CONCURRENCY_FLOOR = 3

export interface EffectivePhaseBConcurrencyInput {
  configuredConcurrency: number
  /** Distinct primary (`trialIndex <= 0`) ready steps waiting in the Phase-B queue. */
  readyPrimarySteps: number
  /** Ready multi-hop chain steps (`isMultiHopChainStep`) waiting in the Phase-B queue. */
  readyChainSteps?: number
  /** Remaining USD budget for the run (omitted = unconstrained). */
  budgetUsdRemaining?: number
  /** Remaining request budget for the run (omitted = unconstrained). */
  budgetRequestsRemaining?: number
  /** Configured per-origin RPS limit (omitted = unconstrained). */
  maxRpsPerOrigin?: number
  /** Optional concurrency ceiling (defaults to `maxWorkerConcurrency`). */
  maxConcurrency?: number
}

/**
 * Resolve effective Phase-B specialist concurrency so a low caller default (e.g., cell concurrency
 * `1` passed as `workerConcurrency`) cannot starve a queued multi-hop frontier behind a single
 * worker when >= 3 distinct primary steps are ready and budget/RPS headroom allow parallel slots.
 */
export function resolveEffectivePhaseBConcurrency(input: EffectivePhaseBConcurrencyInput): number {
  const ceiling = Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(input.maxConcurrency ?? maxWorkerConcurrency)))
  const base = Math.max(1, Math.min(ceiling, Math.floor(input.configuredConcurrency || defaultWorkerConcurrency)))
  const readyPrimary = Math.max(0, Math.floor(input.readyPrimarySteps))
  const readyChains = Math.max(0, Math.floor(input.readyChainSteps ?? 0))
  const usdOk = input.budgetUsdRemaining === undefined || input.budgetUsdRemaining > 0.05
  const reqOk = input.budgetRequestsRemaining === undefined || input.budgetRequestsRemaining >= PHASE_B_MIN_CONCURRENCY_FLOOR * 10
  const rpsOk = input.maxRpsPerOrigin === undefined || input.maxRpsPerOrigin >= PHASE_B_MIN_CONCURRENCY_FLOOR
  if (usdOk && reqOk && rpsOk) {
    if (readyPrimary >= PHASE_B_MIN_CONCURRENCY_FLOOR) {
      return Math.min(ceiling, Math.max(base, PHASE_B_MIN_CONCURRENCY_FLOOR))
    }
    if (readyChains >= 1 && readyPrimary >= 2 && base < 2) {
      return Math.min(ceiling, 2)
    }
  }
  return base
}

/** Dynamic AIMD Phase-B worker concurrency defaults & bounds. */
export const PHASE_B_AIMD_MAX_CEILING = 12
export const PHASE_B_AIMD_WARM_START = 6
export const PHASE_B_AIMD_MIN_FLOOR = 2
export const PHASE_B_AIMD_INCREASE_STEP = 2
export const PHASE_B_AIMD_CLEAN_WINDOW_MS = 18_000
export const PHASE_B_AIMD_CLEAN_COMPLETIONS_THRESHOLD = 3
export const PHASE_B_AIMD_USD_PER_SLOT = 0.15
/** I/O-bound LLM/HTTP workers use ~30 MB RAM and spend ~85% awaiting LLM/HTTPS I/O; Docker verify slots are bounded separately in `worker-backend.ts`. */
export const PHASE_B_AIMD_RAM_GB_PER_SLOT = 0.35
export const PHASE_B_AIMD_CPU_FRACTION = 3
export const PHASE_B_AIMD_SPAWN_LATENCY_WARN_MS = 8_000

export type PhaseBPressureKind =
  | 'llm_429'
  | 'target_429'
  | 'target_503'
  | 'target_timeout'
  | 'container_spawn_error'
  | 'container_pressure'

/** Read Linux `/proc/meminfo` `MemAvailable` when present (more accurate than `os.freemem()`). */
export function detectHostAvailableMemoryBytes(): number {
  try {
    const meminfo = readFileSync('/proc/meminfo', 'utf8')
    const match = /^MemAvailable:\s+(\d+)\s+kB$/m.exec(meminfo)
    if (match) {
      const kb = Number(match[1])
      if (Number.isFinite(kb) && kb > 0) return kb * 1024
    }
  } catch { /* non-Linux or restricted procfs: fall back to os.freemem() */ }
  return osFreemem()
}

/** Parse explicit operator env override (`KOVO_PHASE_B_CONCURRENCY` or `KOVO_WORKER_CONCURRENCY`). */
export function parseEnvPhaseBConcurrencyOverride(env: NodeJS.ProcessEnv = process.env): number | undefined {
  const raw = env.KOVO_PHASE_B_CONCURRENCY ?? env.KOVO_WORKER_CONCURRENCY
  if (raw === undefined || raw.trim() === '') return undefined
  const parsed = Number(raw.trim())
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(parsed)))
}

/** Auto-compute host I/O-bound LLM worker concurrency ceiling (`llmWorkerHardwareCap`) from CPU cores & available RAM (Docker verify containers are bounded separately). */
export function computeHostPhaseBConcurrencyCap(input: {
  cpuCount?: number
  availMemBytes?: number
  ceiling?: number
} = {}): number {
  const hardCeiling = Math.max(
    1,
    Math.min(maxWorkerConcurrency, Math.floor(input.ceiling ?? PHASE_B_AIMD_MAX_CEILING)),
  )
  const cpuCount = Math.max(1, Math.floor(input.cpuCount ?? osCpus().length))
  const availBytes = Math.max(0, input.availMemBytes ?? detectHostAvailableMemoryBytes())
  const availGb = availBytes / (1024 ** 3)
  const cpuCap = Math.max(PHASE_B_AIMD_MIN_FLOOR, Math.floor(cpuCount * PHASE_B_AIMD_CPU_FRACTION))
  const ramCap = Math.max(PHASE_B_AIMD_MIN_FLOOR, Math.floor(availGb / PHASE_B_AIMD_RAM_GB_PER_SLOT))
  return Math.min(hardCeiling, Math.max(PHASE_B_AIMD_MIN_FLOOR, Math.min(cpuCap, ramCap)))
}

/** Cap concurrency by remaining USD budget (`>= 1` slot; winds down cleanly as budget depletes). */
export function computeBudgetPhaseBConcurrencyCap(remainingBudgetUsd?: number): number {
  if (remainingBudgetUsd === undefined || !Number.isFinite(remainingBudgetUsd)) return Number.POSITIVE_INFINITY
  return Math.max(1, Math.floor(Math.max(0, remainingBudgetUsd) / PHASE_B_AIMD_USD_PER_SLOT))
}

export interface PhaseBConcurrencyControllerOptions {
  cpuCount?: number
  availMemBytes?: number
  ceiling?: number
  warmStart?: number
  cleanWindowMs?: number
  cleanCompletionsThreshold?: number
  /** Explicit CLI/API/test concurrency override (always takes precedence over AIMD). */
  explicitOverride?: number
  env?: NodeJS.ProcessEnv
  now?: () => number
}

export interface PhaseBConcurrencySnapshot {
  current: number
  hardwareCap: number
  effectiveMaxCap: number
  override: number | null
  cleanCompletionsInWindow: number
  pressureCount: number
  increases: number
  decreases: number
  lastPressureKind: PhaseBPressureKind | null
}

/**
 * Dynamic AIMD Phase-B specialist concurrency controller.
 * - Auto-computes `hardwareCap` from host CPUs/available RAM (ceiling 12 on 16c/11GiB hosts).
 * - Starts warm at `min(6, hardwareCap)` so Wave 1 fills immediately.
 * - Additive Increase (`+2` up to `effectiveMaxCap`) after a clean window (~18s or clean completions
 *   with zero LLM 429s, low target 5xx/timeout rate, and healthy container spawn latency).
 * - Multiplicative Decrease (`max(2, floor(current / 2))`) immediately on pressure.
 * - Dynamically winds down when remaining USD budget shrinks (`floor(remainingUsd / 0.15)`).
 * - Explicit env/CLI override always wins.
 */
export class PhaseBConcurrencyController {
  readonly hardwareCap: number
  get llmWorkerHardwareCap(): number { return this.hardwareCap }
  readonly override: number | null
  private readonly cleanWindowMs: number
  private readonly cleanCompletionsThreshold: number
  private readonly now: () => number
  private current: number
  private windowStartedAt: number
  private cleanCompletionsInWindow = 0
  private targetOutcomesInWindow = 0
  private targetErrorsInWindow = 0
  private pressureEventsInWindow = 0
  private maxSpawnLatencyInWindowMs = 0
  private pressureCount = 0
  private increases = 0
  private decreases = 0
  private lastPressureKind: PhaseBPressureKind | null = null

  constructor(options: PhaseBConcurrencyControllerOptions = {}) {
    this.now = options.now ?? (() => Date.now())
    this.hardwareCap = computeHostPhaseBConcurrencyCap({
      ...(options.cpuCount !== undefined ? { cpuCount: options.cpuCount } : {}),
      ...(options.availMemBytes !== undefined ? { availMemBytes: options.availMemBytes } : {}),
      ...(options.ceiling !== undefined ? { ceiling: options.ceiling } : {}),
    })
    const explicit = options.explicitOverride !== undefined && Number.isFinite(options.explicitOverride) && options.explicitOverride > 0
      ? Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(options.explicitOverride)))
      : parseEnvPhaseBConcurrencyOverride(options.env)
    this.override = explicit ?? null
    this.cleanWindowMs = Math.max(1_000, Math.floor(options.cleanWindowMs ?? PHASE_B_AIMD_CLEAN_WINDOW_MS))
    this.cleanCompletionsThreshold = Math.max(1, Math.floor(options.cleanCompletionsThreshold ?? PHASE_B_AIMD_CLEAN_COMPLETIONS_THRESHOLD))
    const warm = Math.max(1, Math.floor(options.warmStart ?? PHASE_B_AIMD_WARM_START))
    this.current = this.override ?? Math.min(warm, this.hardwareCap)
    this.windowStartedAt = this.now()
  }

  private resetWindow(nowMs: number): void {
    this.windowStartedAt = nowMs
    this.cleanCompletionsInWindow = 0
    this.targetOutcomesInWindow = 0
    this.targetErrorsInWindow = 0
    this.pressureEventsInWindow = 0
    this.maxSpawnLatencyInWindowMs = 0
  }

  private effectiveCap(remainingBudgetUsd?: number): number {
    if (this.override !== null) return this.override
    return Math.min(this.hardwareCap, computeBudgetPhaseBConcurrencyCap(remainingBudgetUsd))
  }

  private maybeIncrease(nowMs: number, remainingBudgetUsd?: number): void {
    if (this.override !== null) return
    const cap = this.effectiveCap(remainingBudgetUsd)
    if (this.current >= cap) return
    const errorRate = this.targetOutcomesInWindow > 0 ? this.targetErrorsInWindow / this.targetOutcomesInWindow : 0
    const healthy = this.pressureEventsInWindow === 0
      && errorRate <= 0.15
      && this.maxSpawnLatencyInWindowMs <= PHASE_B_AIMD_SPAWN_LATENCY_WARN_MS
    if (!healthy) return
    const windowElapsed = nowMs - this.windowStartedAt >= this.cleanWindowMs
    const readyByTime = windowElapsed && (this.cleanCompletionsInWindow > 0 || this.targetOutcomesInWindow > 0)
    const readyByCompletions = this.cleanCompletionsInWindow >= this.cleanCompletionsThreshold
    if (readyByTime || readyByCompletions) {
      const next = Math.min(cap, this.current + PHASE_B_AIMD_INCREASE_STEP)
      if (next > this.current) {
        this.current = next
        this.increases += 1
      }
      this.resetWindow(nowMs)
    }
  }

  /** Current effective concurrency cap, applying clean-window ramp-up and remaining-budget wind-down. */
  getEffectiveConcurrency(input: { remainingBudgetUsd?: number; nowMs?: number } = {}): number {
    if (this.override !== null) return this.override
    const nowMs = input.nowMs ?? this.now()
    this.maybeIncrease(nowMs, input.remainingBudgetUsd)
    const cap = this.effectiveCap(input.remainingBudgetUsd)
    return Math.max(1, Math.min(cap, this.current))
  }

  /** Immediate Multiplicative Decrease (`max(2, floor(current / 2))`) on rate-limit, target, or container pressure. */
  recordPressure(kind: PhaseBPressureKind, nowMs = this.now()): number {
    this.pressureCount += 1
    this.lastPressureKind = kind
    this.pressureEventsInWindow += 1
    if (this.override !== null) return this.override
    const floor = Math.min(PHASE_B_AIMD_MIN_FLOOR, this.hardwareCap)
    const next = Math.max(floor, Math.floor(this.current / 2))
    if (next < this.current) {
      this.current = next
      this.decreases += 1
    }
    this.resetWindow(nowMs)
    return this.current
  }

  /** Record a target HTTP status or timeout; backs off immediately on 429/503/timeout spikes. */
  recordTargetOutcome(statusOrError: number | 'timeout', nowMs = this.now()): void {
    this.targetOutcomesInWindow += 1
    const isSpikeError = statusOrError === 'timeout' || statusOrError === 429 || statusOrError === 503
    if (!isSpikeError) return
    this.targetErrorsInWindow += 1
    const errorRate = this.targetErrorsInWindow / this.targetOutcomesInWindow
    if (this.targetErrorsInWindow >= 3 || (this.targetOutcomesInWindow >= 4 && errorRate > 0.25)) {
      const kind: PhaseBPressureKind = statusOrError === 'timeout'
        ? 'target_timeout'
        : statusOrError === 429
          ? 'target_429'
          : 'target_503'
      this.recordPressure(kind, nowMs)
    }
  }

  /** Record a clean specialist completion; high spawn latency triggers backoff instead of ramp-up. */
  recordCleanCompletion(input: {
    spawnLatencyMs?: number
    nowMs?: number
    remainingBudgetUsd?: number
  } = {}): number {
    const nowMs = input.nowMs ?? this.now()
    if (typeof input.spawnLatencyMs === 'number' && Number.isFinite(input.spawnLatencyMs)) {
      this.maxSpawnLatencyInWindowMs = Math.max(this.maxSpawnLatencyInWindowMs, input.spawnLatencyMs)
      if (input.spawnLatencyMs > PHASE_B_AIMD_SPAWN_LATENCY_WARN_MS) {
        return this.recordPressure('container_pressure', nowMs)
      }
    }
    this.cleanCompletionsInWindow += 1
    this.maybeIncrease(nowMs, input.remainingBudgetUsd)
    return this.getEffectiveConcurrency({
      ...(input.remainingBudgetUsd !== undefined ? { remainingBudgetUsd: input.remainingBudgetUsd } : {}),
      nowMs,
    })
  }

  snapshot(remainingBudgetUsd?: number): PhaseBConcurrencySnapshot {
    const cap = this.effectiveCap(remainingBudgetUsd)
    return {
      current: this.override ?? Math.max(1, Math.min(cap, this.current)),
      hardwareCap: this.hardwareCap,
      effectiveMaxCap: cap,
      override: this.override,
      cleanCompletionsInWindow: this.cleanCompletionsInWindow,
      pressureCount: this.pressureCount,
      increases: this.increases,
      decreases: this.decreases,
      lastPressureKind: this.lastPressureKind,
    }
  }
}

export type StepOriginSource =
  | 'whitebox_code_audit'
  | 'whitebox_tier_a'
  | 'runtime_chain'
  | 'det_lead'
  | 'planner'
  | 'boundary_stub'

export interface DispatchLaneStep {
  id: string
  seq: number
  priority: number
  title: string
  category?: string | null
  hypothesis?: string | null
  skills?: readonly string[]
  dependsOnFactIds?: readonly string[]
  dependsOnStepIds?: readonly string[]
  sourceOrigins?: readonly string[]
  /** Multi-trial sibling index (`0` or omitted = primary hypothesis; `> 0` = unstarted duplicate). */
  trialIndex?: number | null
  /** Optional typed routing metadata (avoids free-text regex classification when stamped at creation). */
  lane?: DispatchLane
  evi?: number
  originSource?: StepOriginSource
  hopDepth?: number
  budgetClass?: AssignmentBudgetClass
}

export interface TypedStepDispatchMeta {
  lane: DispatchLane
  evi: number
  originSource: StepOriginSource
  hopDepth: number
  budgetClass: AssignmentBudgetClass
  whiteBox: boolean
  multiHop: boolean
  genericWave1Stub: boolean
  sealedCapability: boolean
}

export interface RoundRobinDispatchOptions {
  /** Total concurrent lead assignments allowed (default {@link DET_LEAD_CONCURRENT_CAP}). */
  leadCap?: number
  /** Lead assignments already in flight; subtracted from the cap. */
  activeLeadCount?: number
  /** Host tiers used to order Tier-A/B routes ahead of low-value static hosts. */
  hostTiers?: Record<string, HostTier>
  /**
   * Tier-A Program-Graph step ids. They are dispatched first and do not consume the generic
   * concurrent-lead cap, so every Tier-A slice reaches a slot in Round 1.
   */
  tierALeadIds?: ReadonlySet<string>
  /**
   * v7 M2 white-box-first default: when repository source is mounted (`sourceDir` / `mountedRepos`),
   * AST/RBAC/dataflow/source-audit steps are prioritized strictly ahead of generic black-box steps
   * without being throttled by `DET_LEAD_CONCURRENT_CAP`.
   */
  sourceMounted?: boolean
  /** Additional white-box step ids (e.g. source-audit or RBAC policy diff steps). */
  whiteBoxStepIds?: ReadonlySet<string>
  /** Allow leads past the cap only when no non-lead ready step remains (default true). */
  allowLeadOverflow?: boolean
  /** Dedicated frontier slots reserved for ready multi-hop chain steps before generic lead/route fill. */
  chainReservedSlots?: number
  /** Multi-hop chain assignments already in flight; subtracted from the chain reservation. */
  activeChainCount?: number
  /** Optional EVI scores keyed by step ID (wired from `FrontierWaveController` / `planChainRound`). */
  eviByStepId?: ReadonlyMap<string, number>
  /** Optional active `FrontierWaveController` supplying live EVI beam scores & wave ranking. */
  frontierController?: FrontierWaveController | null
  /** Optional pre-registered typed step metadata keyed by step ID. */
  stepMetaById?: ReadonlyMap<string, Partial<TypedStepDispatchMeta>>
  /** Optional quarantined origins (edge-protected / dead) excluded from dispatch. */
  quarantinedOrigins?: ReadonlySet<string>
  /** W2-P2 live frontier closure: steps tagged with a closed root-violation edge key (e.g. `FrontierPort.isRootViolationEdgeClosed`) never dispatch. */
  isRootViolationEdgeClosed?: (rootViolationKey: string) => boolean
  /** Optional soft per-origin concentration cap (default 0.5 when >= 2 live origins have ready steps). */
  maxOriginShare?: number
  /** Optional starting cursor into `DISPATCH_LANE_ORDER` for equal-merit tie-breaking across waves. */
  laneCursor?: number
}

export type OriginQuarantineReason = 'edge_protected' | 'unreachable'

export interface QuarantinedOriginRecord {
  origin: string
  reason: OriginQuarantineReason
  detail: string
  observedStatuses?: number[]
  requestsObserved?: number
  quarantinedAt?: number
  source: 'phase0_edge_protected' | 'phase0_dead_host' | 'telemetry_401_wall' | 'telemetry_52x_dead'
}

export interface QuarantineObservedExchange {
  origin: string
  status?: number | null
  error?: string | null
  personaHandle?: string | null
  pathAndQuery?: string
  createdAt?: number | null
  /** Assignment phase from `assignments.phase` (used to exclude arbitrary worker traffic). */
  assignmentPhase?: string | null
  /** Explicit probe provenance (`phase0`/`host` preferred; `worker` never triggers quarantine). */
  probeSource?: 'phase0' | 'host' | 'worker' | null
}

export interface DetectQuarantinedOriginsInput {
  approvedOrigins: readonly string[]
  /** Explicit uniform edge-protected origins reported by Phase-0 (string or structured entry). */
  edgeProtectedOrigins?: ReadonlyArray<string | { origin: string; reason?: string; status?: number; requestsUsed?: number }>
  /** Explicit dead/unreachable origins short-circuited by Phase-0. */
  skippedDeadHosts?: ReadonlyArray<{ origin: string; reason: string; requestsUsed?: number }>
  /** Observed HTTP exchanges / probe telemetry (per-origin sampled; host/Phase-0 probes preferred). */
  observedExchanges?: ReadonlyArray<QuarantineObservedExchange>
  /** Active authenticated personas with optional origin allowlist. */
  personas?: ReadonlyArray<{ handle?: string; originAllowlist?: readonly string[] | null }>
  /** Origins that have EVER recorded a live non-401/407/52x HTTP response during this run (lifetime immunity). */
  everLiveOrigins?: ReadonlySet<string>
  /** Origins that have EVER recorded any non-52x HTTP response during this run (never unreachable). */
  everReachableOrigins?: ReadonlySet<string>
  /** Optional overrides for `RunSafetyBudgets` quarantine thresholds (defaults via `resolveRunSafetyBudgets()`). */
  budgets?: Partial<Pick<
    RunSafetyBudgets,
    'originQuarantineMin52xCount' | 'originQuarantineMin401Count' | 'originQuarantineMinDistinctPaths' | 'originQuarantineWindowMs'
  >>
  /** Reference clock in epoch ms for `originQuarantineWindowMs` filtering (defaults to latest probe timestamp). */
  nowMs?: number
}

export interface DetectQuarantinedOriginsResult {
  quarantined: Map<string, QuarantinedOriginRecord>
  quarantinedSet: Set<string>
  activeOrigins: string[]
  records: QuarantinedOriginRecord[]
}

function isDead52xStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && status >= 520 && status <= 526
}

/** True for any live HTTP response from the target that is neither an edge 52x error nor a 401/407 auth wall. */
export function isLiveNon401HttpStatus(status: number | null | undefined): boolean {
  return (
    typeof status === 'number'
    && status >= 100
    && status < 600
    && status !== 401
    && status !== 407
    && !isDead52xStatus(status)
  )
}

function isReachableHttpStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && status >= 100 && status < 600 && !isDead52xStatus(status)
}

function isHostOriginatedQuarantineProbe(ex: QuarantineObservedExchange): boolean {
  if (ex.probeSource === 'worker') return false
  if (ex.probeSource === 'phase0' || ex.probeSource === 'host') return true
  if (typeof ex.assignmentPhase === 'string' && ex.assignmentPhase.trim()) {
    const phase = ex.assignmentPhase.trim().toLowerCase()
    return phase === 'discovery' || phase === 'threat_model'
  }
  return true
}

function normalizeQuarantineProbePath(pathAndQuery: string | undefined): string {
  const raw = (pathAndQuery ?? '/').trim()
  const base = raw.split(/[?#]/, 1)[0]?.trim() || '/'
  return base.startsWith('/') ? base : `/${base}`
}

/** True when at least one authenticated persona is permitted to access `origin`. */
export function hasAuthenticatedPersonaForOrigin(
  origin: string,
  personas?: ReadonlyArray<{ handle?: string; originAllowlist?: readonly string[] | null }>,
): boolean {
  if (!personas || personas.length === 0) return false
  let targetHost = ''
  try { targetHost = new URL(origin).hostname.toLowerCase() } catch { targetHost = origin.toLowerCase() }
  for (const persona of personas) {
    const allowlist = persona.originAllowlist
    if (!allowlist || allowlist.length === 0) return true
    for (const allowed of allowlist) {
      const clean = allowed.trim()
      if (!clean) continue
      if (clean === origin || clean.toLowerCase() === origin.toLowerCase()) return true
      try {
        if (new URL(clean).hostname.toLowerCase() === targetHost) return true
      } catch {
        if (clean.toLowerCase() === targetHost) return true
      }
    }
  }
  return false
}

/**
 * Evidence-based per-origin quarantine detector (`R4-H-11`).
 *
 * Thresholds come strictly from `resolveRunSafetyBudgets()`:
 *   - `originQuarantineMin52xCount` (default 3)
 *   - `originQuarantineMin401Count` (default 3)
 *   - `originQuarantineMinDistinctPaths` (default 2)
 *   - `originQuarantineWindowMs` (default 300_000 ms)
 *
 * Invariants:
 *   1. Samples strictly per origin (busy origin A can never scroll origin B's live rows out).
 *   2. Any live non-401 HTTP response ever recorded for an origin (host OR worker traffic) grants
 *      quarantine immunity and releases prior `unreachable` / `edge_protected` quarantine.
 *   3. Telemetry quarantine uses only Phase-0 / host-originated probes (never worker traffic) and
 *      requires both minimum probe count AND minimum distinct paths within `originQuarantineWindowMs`.
 */
export function detectQuarantinedOrigins(input: DetectQuarantinedOriginsInput): DetectQuarantinedOriginsResult {
  const approvedList = [...new Set(input.approvedOrigins.map(o => o.trim()).filter(Boolean))]
  const approvedSet = new Set(approvedList)
  const quarantined = new Map<string, QuarantinedOriginRecord>()

  const budgets = resolveRunSafetyBudgets({ overrides: input.budgets })
  const min52xCount = budgets.originQuarantineMin52xCount
  const min401Count = budgets.originQuarantineMin401Count
  const minDistinctPaths = budgets.originQuarantineMinDistinctPaths
  const windowMs = budgets.originQuarantineWindowMs

  // Collect per-origin lifetime liveness across ALL exchanges (host AND worker) + caller sets.
  const liveNon401Origins = new Set<string>(input.everLiveOrigins ?? [])
  const reachableOrigins = new Set<string>(input.everReachableOrigins ?? [])
  for (const o of liveNon401Origins) reachableOrigins.add(o)

  const hostProbesByOrigin = new Map<string, QuarantineObservedExchange[]>()
  for (const ex of input.observedExchanges ?? []) {
    const origin = (ex?.origin ?? '').trim()
    if (!origin || !approvedSet.has(origin)) continue
    if (isLiveNon401HttpStatus(ex.status)) {
      liveNon401Origins.add(origin)
      reachableOrigins.add(origin)
    } else if (isReachableHttpStatus(ex.status)) {
      reachableOrigins.add(origin)
    }
    if (isHostOriginatedQuarantineProbe(ex)) {
      const list = hostProbesByOrigin.get(origin)
      if (list) list.push(ex)
      else hostProbesByOrigin.set(origin, [ex])
    }
  }

  // 1. Explicit Phase-0 dead / unreachable hosts (superseded if a live/reachable response arrived).
  for (const dead of input.skippedDeadHosts ?? []) {
    const origin = (dead?.origin ?? '').trim()
    if (!origin || !approvedSet.has(origin) || quarantined.has(origin)) continue
    if (liveNon401Origins.has(origin) || reachableOrigins.has(origin)) continue
    quarantined.set(origin, {
      origin,
      reason: 'unreachable',
      detail: dead.reason?.trim() || 'Phase-0 short-circuited host as unreachable',
      ...(typeof dead.requestsUsed === 'number' ? { requestsObserved: dead.requestsUsed } : {}),
      source: 'phase0_dead_host',
    })
  }

  // 2. Explicit Phase-0 uniform edge-protected hosts (superseded by authenticated persona or live non-401 response).
  for (const entry of input.edgeProtectedOrigins ?? []) {
    const origin = (typeof entry === 'string' ? entry : entry?.origin ?? '').trim()
    if (!origin || !approvedSet.has(origin) || quarantined.has(origin)) continue
    if (liveNon401Origins.has(origin)) continue
    if (hasAuthenticatedPersonaForOrigin(origin, input.personas)) continue
    const detail = typeof entry === 'string'
      ? 'uniform edge authentication wall (no authenticated persona configured)'
      : (entry.reason?.trim() || `uniform edge auth wall (HTTP ${entry.status ?? 401}) with no authenticated persona`)
    quarantined.set(origin, {
      origin,
      reason: 'edge_protected',
      detail,
      ...(typeof entry !== 'string' && typeof entry.status === 'number' ? { observedStatuses: [entry.status] } : { observedStatuses: [401] }),
      ...(typeof entry !== 'string' && typeof entry.requestsUsed === 'number' ? { requestsObserved: entry.requestsUsed } : {}),
      source: 'phase0_edge_protected',
    })
  }

  // 3. Per-origin evidence-based telemetry fallback (strictly Phase-0 / host-originated probes).
  for (const [origin, probes] of hostProbesByOrigin.entries()) {
    if (!probes.length || quarantined.has(origin)) continue
    if (liveNon401Origins.has(origin)) continue

    const timestamps = probes
      .map(ex => ex.createdAt)
      .filter((ts): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts > 0)
    const refNow = typeof input.nowMs === 'number' && Number.isFinite(input.nowMs)
      ? input.nowMs
      : (timestamps.length > 0 ? Math.max(...timestamps) : Date.now())
    const windowed = probes.filter(ex =>
      typeof ex.createdAt !== 'number'
      || !Number.isFinite(ex.createdAt)
      || ex.createdAt <= 0
      || (ex.createdAt <= refNow && refNow - ex.createdAt <= windowMs),
    )
    if (!windowed.length) continue

    const statuses = windowed.map(ex => (typeof ex.status === 'number' && ex.status > 0 ? ex.status : 0))
    const uniqueStatuses = [...new Set(statuses.filter(s => s > 0))].sort((a, b) => a - b)
    const allDeadOrError = windowed.every((ex, idx) => {
      const st = statuses[idx]!
      return isDead52xStatus(st) || (st === 0 && Boolean(ex.error))
    })
    const distinctWindowPaths = new Set(windowed.map(ex => normalizeQuarantineProbePath(ex.pathAndQuery)))
    const hasDead52x = statuses.some(isDead52xStatus)
    if (
      !reachableOrigins.has(origin)
      && allDeadOrError
      && windowed.length >= min52xCount
      && distinctWindowPaths.size >= minDistinctPaths
    ) {
      quarantined.set(origin, {
        origin,
        reason: 'unreachable',
        detail: hasDead52x
          ? `host returned only origin/TLS error status(es) [${uniqueStatuses.join(', ')}] across ${windowed.length} host probe(s) (${distinctWindowPaths.size} path(s))`
          : `host failed all ${windowed.length} transport host probe(s) (${distinctWindowPaths.size} path(s)) with no live HTTP response`,
        ...(uniqueStatuses.length ? { observedStatuses: uniqueStatuses } : {}),
        requestsObserved: windowed.length,
        source: 'telemetry_52x_dead',
      })
      continue
    }

    if (hasAuthenticatedPersonaForOrigin(origin, input.personas)) continue
    const anonList = windowed.filter(ex => !ex.personaHandle || ex.personaHandle === 'anonymous')
    if (anonList.length < min401Count) continue
    const all401Wall = anonList.every(ex => ex.status === 401 || ex.status === 407)
    if (!all401Wall) continue
    const distinct401Paths = new Set(anonList.map(ex => normalizeQuarantineProbePath(ex.pathAndQuery)))
    if (distinct401Paths.size >= minDistinctPaths) {
      quarantined.set(origin, {
        origin,
        reason: 'edge_protected',
        detail: `uniform edge 401 auth wall across ${anonList.length} host probe(s) (${distinct401Paths.size} path(s)) with no authenticated persona`,
        observedStatuses: [...new Set(anonList.map(ex => ex.status!).filter(Boolean))].sort((a, b) => a - b),
        requestsObserved: anonList.length,
        source: 'telemetry_401_wall',
      })
    }
  }

  const records = approvedList
    .map(origin => quarantined.get(origin))
    .filter((rec): rec is QuarantinedOriginRecord => Boolean(rec))
  const quarantinedSet = new Set(quarantined.keys())
  const activeOrigins = approvedList.filter(origin => !quarantinedSet.has(origin))
  return { quarantined, quarantinedSet, activeOrigins, records }
}

/** Soft per-origin concentration cap when multiple live origins compete for queued slots. */
export const DEFAULT_MAX_ORIGIN_SHARE = 0.5

export interface PerOriginFairnessOptions<T> {
  limit: number
  maxOriginShare?: number
  existingCountsByOrigin?: ReadonlyMap<string, number>
  existingTotal?: number
  originOf: (item: T) => string | undefined
  quarantinedOrigins?: ReadonlySet<string>
}

/**
 * Apply a soft per-origin fairness / concentration guard over priority-ordered candidates:
 * - Drops candidates targeting quarantined origins (when `quarantinedOrigins` is supplied).
 * - When >= 2 distinct origins exist across active + candidate items, caps any single origin at
 *   `max(1, floor(projectedTotal * maxOriginShare))` (default <= 50%) during Pass 1 so one host
 *   cannot monopolize the queue while sibling live origins have untested surfaces.
 * - Soft backfill in Pass 2 fills any remaining slots only after sibling origins are exhausted.
 */
export function enforcePerOriginFairness<T>(
  orderedCandidates: readonly T[],
  options: PerOriginFairnessOptions<T>,
): T[] {
  const limit = Math.max(0, Math.floor(options.limit))
  if (limit <= 0 || orderedCandidates.length === 0) return []
  const quarantined = options.quarantinedOrigins
  const eligible = quarantined && quarantined.size > 0
    ? orderedCandidates.filter(item => {
        const origin = options.originOf(item)
        return !origin || !quarantined.has(origin)
      })
    : [...orderedCandidates]
  if (eligible.length === 0) return []

  const distinctOrigins = new Set<string>()
  const counts = new Map<string, number>()
  let existingSum = 0
  if (options.existingCountsByOrigin) {
    for (const [origin, count] of options.existingCountsByOrigin.entries()) {
      if (count <= 0) continue
      if (quarantined?.has(origin)) continue
      counts.set(origin, count)
      distinctOrigins.add(origin)
      existingSum += count
    }
  }
  for (const item of eligible) {
    const origin = options.originOf(item)
    if (origin) distinctOrigins.add(origin)
  }
  if (distinctOrigins.size <= 1) {
    return eligible.slice(0, limit)
  }

  const share = Math.max(0.1, Math.min(1, options.maxOriginShare ?? DEFAULT_MAX_ORIGIN_SHARE))
  const existingTotal = Math.max(existingSum, Math.floor(options.existingTotal ?? existingSum))
  const projectedTotal = existingTotal + Math.min(limit, eligible.length)
  const perOriginCap = Math.max(1, Math.floor(projectedTotal * share))

  const selected: T[] = []
  const deferred: T[] = []
  for (const item of eligible) {
    if (selected.length >= limit) break
    const origin = options.originOf(item)
    if (!origin || (counts.get(origin) ?? 0) < perOriginCap) {
      selected.push(item)
      if (origin) counts.set(origin, (counts.get(origin) ?? 0) + 1)
    } else {
      deferred.push(item)
    }
  }
  // Soft backfill: never leave slots unused if sibling origins ran out of eligible items.
  for (const item of deferred) {
    if (selected.length >= limit) break
    selected.push(item)
  }
  return selected
}

export type FrontierDispatchOptions = RoundRobinDispatchOptions

export interface RoundRobinDispatchPlan<T extends DispatchLaneStep> {
  ordered: T[]
  selectedByLane: Record<DispatchLane, number>
  leadCapRemaining: number
  deferredLeads: number
}

export interface FrontierDispatchPlan<T extends DispatchLaneStep> extends RoundRobinDispatchPlan<T> {
  whiteBoxSelected: number
  runtimeChainReserved: number
  eviRankedCount: number
  nextLaneCursor: number
  waveSelection?: WaveSelectionResult | null
}

/** Identify white-box AST/RBAC/dataflow/source-audit steps so mounted-source runs prioritize them first. */
export function isWhiteBoxStep(
  step: Pick<DispatchLaneStep, 'title' | 'hypothesis' | 'skills' | 'dependsOnFactIds'>,
  whiteBoxFactIds?: ReadonlySet<string>,
): boolean {
  if (whiteBoxFactIds?.size && (step.dependsOnFactIds ?? []).some(id => whiteBoxFactIds.has(id))) return true
  if ((step.skills ?? []).includes('source-first-audit')) return true
  const text = `${step.title} ${step.hypothesis ?? ''}`
  return /\btier[- ]a code lead\b/i.test(text)
    || /\bsource[- ]first code audit\b/i.test(text)
    || /\bsource audit verify\b/i.test(text)
    || /\bsemantic audit\b/i.test(text)
    || /\bwhite[- ]box dataflow slice\b/i.test(text)
    || /\bmiddleware\/rbac policy diff\b|\brbac\/middleware policy diff\b|\bmissing_guard\b/i.test(text)
    || /\bprogram[- ]graph\b/i.test(text)
}

/**
 * Remove black-box-first priority overrides when repository source is mounted (`sourceDir` /
 * `mountedRepos`): white-box steps retain full priority, while generic black-box steps are capped
 * below white-box AST/RBAC/dataflow leads (`<= WHITEBOX_BLACKBOX_CAP_PRIORITY`).
 */
export function prioritizeMountedSourceInitialSteps<T extends {
  title: string
  hypothesis?: string | null
  skills?: readonly string[]
  dependsOnFactIds?: readonly string[]
  priority: number
}>(
  steps: readonly T[],
  options: { sourceMounted: boolean; hasWhiteBoxSteps?: boolean; whiteBoxFactIds?: ReadonlySet<string> },
): T[] {
  if (!options.sourceMounted) return [...steps]
  return steps
    .map(step => {
      if (isWhiteBoxStep(step, options.whiteBoxFactIds)) return step
      return {
        ...step,
        priority: Math.min(step.priority, WHITEBOX_BLACKBOX_CAP_PRIORITY),
      }
    })
    .sort((a, b) =>
      Number(isWhiteBoxStep(b, options.whiteBoxFactIds)) - Number(isWhiteBoxStep(a, options.whiteBoxFactIds))
      || b.priority - a.priority)
}

/** A det_lead upgrade is identified by its title/hypothesis contract, not by numeric priority. */
export function isDetLeadDispatchStep(step: Pick<DispatchLaneStep, 'title' | 'hypothesis'>): boolean {
  const text = `${step.title} ${step.hypothesis ?? ''}`
  return /\bdet[_ ]lead\b/i.test(text) ||
    /\btier[- ]a code lead\b/i.test(text) ||
    /deterministic floor observed an unproven/i.test(text) ||
    /\bunproven\b[^.]{0,80}\blead\b/i.test(text) ||
    /\blead upgrade\b/i.test(text)
}

/** Prefix on `ChainStep.skills` tracking automatic hop-continuation depth (`chain_continuation:1`, `:2`). */
export const CHAIN_CONTINUATION_SKILL_PREFIX = 'chain_continuation:'
/** Maximum automatic hop-continuation steps enqueued per source/planner chain lineage that sealed a capability handle. */
export const MAX_CHAIN_CONTINUATIONS = 2
/** Maximum automatic hop-continuation steps enqueued for generic Wave-1 heuristic boundary chains. */
export const MAX_GENERIC_WAVE1_CHAIN_CONTINUATIONS = 1
/** Maximum targeted multi-hop steps promoted immediately into Wave 1 from Source-First Code Audit. */
export const CODE_AUDIT_WAVE1_MAX_STEPS = 6
/** Maximum distinct sibling code-audit suspects attached to each Wave-1 multi-hop step. */
export const MAX_CODE_AUDIT_SIBLING_LEADS = 4

const SEALED_HOP_CAP_HANDLE_RE = /\bcap:hop_(?!synth:)[A-Za-z0-9._-]+:[A-Za-z0-9._-]+/
const SOURCE_AUDIT_ORIGIN_TEXT_RE = /\b(?:source[- ]first code audit|source audit verify|semantic audit|code_audit_suspect|code_audit|source_audit|semantic_audit)\b/i
const CAUSAL_ARROW_HYPOTHESIS_RE = /->|→|=>/
const RUNTIME_BACKED_CHAIN_SKILLS: ReadonlySet<string> = new Set([
  'api-dependency',
  'runtime-dependency',
  'runtime-composite-chain',
  'cross-origin-chain',
  'runtime-cross-origin',
  'persona-differential',
  'runtime-persona-diff',
])
const RUNTIME_API_DEP_HYPOTHESIS_RE = /\b(?:api_dependency:|api_dep_producer=|producer\s*(?:->|→)\s*consumer|resource_key=)/i
const RUNTIME_PERSONA_DIFF_HYPOTHESIS_RE = /\b(?:denied_control:|persona_diff:|runtime_surface_asymmetry|catalog_weaker=|client_roles=)\b|\bis\s+denied\s*\((?:401|403)\)[\s\S]{0,160}\bbut\s+succeeds\s*\(2\d\d\)/i
const RUNTIME_CROSS_ORIGIN_HYPOTHESIS_RE = /\b(?:cross_origin_edge:|cross_origin=|cross-origin\s+(?:transition|api\s+dependency|composite\s+chain))\b/i
const HTTP_ORIGIN_IN_TEXT_RE = /https?:\/\/[A-Za-z0-9.-]+(?::\d+)?/gi

/**
 * True when a grey-box/runtime Wave-1 chain step is backed by concrete runtime evidence:
 * producer->consumer API dependencies, real cross-origin transitions (>= 2 distinct origins),
 * or multi-persona differential observations (exempting it from generic Wave-1 stub demotion).
 */
export function hasRuntimeBackedChainEvidence(
  step: Pick<DispatchLaneStep, 'title' | 'hypothesis' | 'skills'> & Partial<Pick<DispatchLaneStep, 'sourceOrigins'>>,
): boolean {
  if ((step.skills ?? []).some(skill => RUNTIME_BACKED_CHAIN_SKILLS.has(skill) || skill.startsWith('api_dep:'))) {
    return true
  }
  const distinctSourceOrigins = new Set((step.sourceOrigins ?? []).filter(Boolean))
  if (distinctSourceOrigins.size >= 2) return true
  const hyp = step.hypothesis ?? ''
  const text = `${step.title} ${hyp}`
  if (RUNTIME_API_DEP_HYPOTHESIS_RE.test(text)) return true
  if (RUNTIME_PERSONA_DIFF_HYPOTHESIS_RE.test(text)) return true
  if (RUNTIME_CROSS_ORIGIN_HYPOTHESIS_RE.test(text)) return true
  const mentionedOrigins = new Set<string>()
  for (const m of hyp.matchAll(HTTP_ORIGIN_IN_TEXT_RE)) {
    mentionedOrigins.add(m[0]!.toLowerCase())
    if (mentionedOrigins.size >= 2) return true
  }
  return false
}

/** Extract the continuation depth (`0` for original steps, `1..N` for continuation steps). */
export function extractContinuationDepth(step: { skills?: readonly string[] }): number {
  let maxDepth = 0
  for (const skill of step.skills ?? []) {
    if (!skill.startsWith(CHAIN_CONTINUATION_SKILL_PREFIX)) continue
    const parsed = Number(skill.slice(CHAIN_CONTINUATION_SKILL_PREFIX.length).trim())
    if (Number.isInteger(parsed) && parsed > maxDepth) maxDepth = parsed
  }
  return maxDepth
}

/** True when a step is an automatic hop-continuation step carrying a verified checkpoint. */
export function isChainContinuationStep(step: { skills?: readonly string[] }): boolean {
  return extractContinuationDepth(step) > 0
}

/** True when a step originates from code_audit / source_audit / semantic_audit. */
export function hasSourceAuditOrigin(
  step: Pick<DispatchLaneStep, 'title' | 'hypothesis' | 'skills'>,
): boolean {
  if ((step.skills ?? []).some(skill =>
    skill === 'source-first-audit'
    || skill === 'code_audit'
    || skill === 'source_audit'
    || skill === 'semantic_audit',
  )) {
    return true
  }
  return SOURCE_AUDIT_ORIGIN_TEXT_RE.test(`${step.title} ${step.hypothesis ?? ''}`)
}

/**
 * True when a step is a generic Wave-1 heuristic boundary stub (`Wave-1 chain · ...` without
 * `dependsOnFactIds` at depth 0, concrete source-audit suspect linkage, or runtime dependency /
 * cross-origin / multi-persona differential backing), including any continuation spawned from
 * such a stub.
 */
export function isGenericWave1BoundaryChainStep(
  step: Pick<DispatchLaneStep, 'title' | 'hypothesis' | 'skills' | 'dependsOnFactIds'>
    & Partial<Pick<DispatchLaneStep, 'sourceOrigins'>>,
): boolean {
  if (hasSourceAuditOrigin(step)) return false
  if (hasRuntimeBackedChainEvidence(step)) return false
  const isWave1StubMarker = /^wave-1\s+chain\b/i.test(step.title)
    || /\[inv_hyp=[^\]]+\]/i.test(step.hypothesis ?? '')
    || (step.skills ?? []).includes('wave1-boundary-stub')
  if (!isWave1StubMarker) return false
  if (extractContinuationDepth(step) === 0 && (step.dependsOnFactIds?.length ?? 0) > 0) return false
  return true
}

/**
 * True when a chain step is backed by concrete source-audit findings, upstream facts
 * (`dependsOnFactIds`), runtime dependency/cross-origin/multi-persona evidence, or a
 * planner-synthesized causal arrow hypothesis (as opposed to a generic Wave-1 heuristic stub).
 */
export function isHighSignalSourceOrPlannerChainStep(
  step: Pick<DispatchLaneStep, 'title' | 'hypothesis' | 'skills' | 'dependsOnFactIds'>
    & Partial<Pick<DispatchLaneStep, 'sourceOrigins'>>,
): boolean {
  if (isGenericWave1BoundaryChainStep(step)) return false
  if (hasSourceAuditOrigin(step)) return true
  if (hasRuntimeBackedChainEvidence(step)) return true
  if ((step.dependsOnFactIds?.length ?? 0) > 0) return true
  if ((step.skills ?? []).some(skill => skill.startsWith('chain:'))) return true
  return CAUSAL_ARROW_HYPOTHESIS_RE.test(`${step.title} ${step.hypothesis ?? ''}`)
}

/**
 * True when a step carries a runtime-sealed `cap:hop_*` capability handle from `CapabilityLedger`
 * (excluding static `cap:hop_synth:*` invariant seeds).
 */
export function hasSealedHopCapability(
  step: Pick<DispatchLaneStep, 'hypothesis' | 'skills'>,
): boolean {
  if ((step.skills ?? []).some(skill =>
    skill.startsWith('checkpoint_cap:')
    && SEALED_HOP_CAP_HANDLE_RE.test(skill.slice('checkpoint_cap:'.length)),
  )) {
    return true
  }
  return SEALED_HOP_CAP_HANDLE_RE.test(step.hypothesis ?? '')
}

/**
 * Fair multi-hop frontier interleaving rank within the `chain` lane (lower = higher priority):
 *  0. Unstarted (`depth === 0`) source-audit / planner-synthesized / runtime-evidence-backed chains,
 *  1. `depth === 1` continuations that sealed a `cap:hop_*` capability handle,
 *  2. Remaining unstarted (`depth === 0`) Wave-1 boundary stubs,
 *  3. `depth === 1` continuations without a sealed `cap:hop_*` handle,
 *  4. `depth >= 2` continuations (only after distinct chains have had their first shot).
 */
export function chainLaneDispatchRank(
  step: Pick<DispatchLaneStep, 'title' | 'hypothesis' | 'skills' | 'dependsOnFactIds'>
    & Partial<Pick<DispatchLaneStep, 'sourceOrigins'>>,
): number {
  const depth = extractContinuationDepth(step)
  if (depth === 0) {
    return isHighSignalSourceOrPlannerChainStep(step) ? 0 : 2
  }
  if (depth === 1) {
    return hasSealedHopCapability(step) ? 1 : 3
  }
  return 4
}

/** Identify genuine multi-hop / depth >= 2 chain steps eligible for dedicated frontier slot reservation. */
export function isMultiHopChainStep(
  step: Pick<DispatchLaneStep, 'title' | 'hypothesis' | 'category' | 'skills' | 'dependsOnStepIds' | 'dependsOnFactIds'>,
): boolean {
  return matchesMultiHopStepSignal(step)
}

const TYPED_LANE_TAG_RE = /\[lane=(lead|route|workflow|business_logic|race|chain|other)\]/i
const TYPED_EVI_TAG_RE = /\[evi=([0-9]+(?:\.[0-9]+)?)\]/i
const TYPED_CAP_TAG_RE = /\[cap=([^\]]+)\]/i
const VALID_DISPATCH_LANES: ReadonlySet<string> = new Set(['lead', 'route', 'workflow', 'business_logic', 'race', 'chain', 'other'])

/** Map a step onto its dispatch lane: prefers typed `step.lane` and `[lane=...]` tags before regex fallback. */
export function classifyDispatchLane(
  step: DispatchLaneStep,
  hostTiers?: Record<string, HostTier>,
): DispatchLane {
  if (step.lane && VALID_DISPATCH_LANES.has(step.lane)) return step.lane
  if (step.originSource === 'det_lead') return 'lead'
  if (step.originSource === 'runtime_chain') return 'chain'
  const taggedLane = TYPED_LANE_TAG_RE.exec(step.hypothesis ?? '')?.[1]?.toLowerCase()
  if (taggedLane && VALID_DISPATCH_LANES.has(taggedLane)) return taggedLane as DispatchLane
  if (isDetLeadDispatchStep(step)) return 'lead'
  const text = `${step.title} ${step.hypothesis ?? ''} ${step.category ?? ''} ${(step.skills ?? []).join(' ')}`.toLowerCase()
  if (isMultiHopChainStep(step) || /\bchain\b|second[\s_-]?order|cross[\s_-]?host|cross[\s_-]?origin|escalat/.test(text)) return 'chain'
  if (/\brace\b|concurren|toctou|double[\s_-]?spend|simultaneous|parallel/.test(text)) return 'race'
  if (/\bworkflow\b|state[\s_-]?machine|transition|invite|onboard|checkout[\s_-]?flow|approval[\s_-]?bypass/.test(text)) return 'workflow'
  if (/\bbusiness\b|invariant|quantity|price|seat|credit|balance|discount|coupon|refund|quota|entitlement/.test(text)) return 'business_logic'
  const origins = step.sourceOrigins ?? []
  if (hostTiers && origins.length > 0 &&
    origins.every(origin => (hostTiers[origin] ?? classifyHostTier(origin)) === 'low_value_static')) return 'other'
  return 'route'
}

/** Resolve typed dispatch metadata for a step (stamped fields + FrontierWaveController EVI first). */
export function resolveStepDispatchMeta(
  step: DispatchLaneStep,
  options: Pick<FrontierDispatchOptions, 'hostTiers' | 'tierALeadIds' | 'whiteBoxStepIds' | 'eviByStepId' | 'stepMetaById'> = {},
  branchEviByCapOrEndpoint?: ReadonlyMap<string, number>,
): TypedStepDispatchMeta {
  const registered = options.stepMetaById?.get(step.id)
  const lane = registered?.lane ?? classifyDispatchLane(step, options.hostTiers)
  const whiteBox = registered?.whiteBox
    ?? (step.originSource === 'whitebox_code_audit'
      || step.originSource === 'whitebox_tier_a'
      || Boolean(options.tierALeadIds?.has(step.id))
      || Boolean(options.whiteBoxStepIds?.has(step.id))
      || isWhiteBoxStep(step))
  const hopDepth = registered?.hopDepth ?? step.hopDepth ?? extractContinuationDepth(step)
  const multiHop = registered?.multiHop ?? (lane === 'chain' && (step.originSource === 'runtime_chain' || hopDepth >= 2 || isMultiHopChainStep(step)))
  const genericWave1Stub = registered?.genericWave1Stub ?? (step.originSource === 'boundary_stub' || (!step.originSource && isGenericWave1BoundaryChainStep(step)))
  const sealedCapability = registered?.sealedCapability ?? hasSealedHopCapability(step)
  const originSource: StepOriginSource = registered?.originSource ?? step.originSource ?? (
    options.tierALeadIds?.has(step.id)
      ? 'whitebox_tier_a'
      : whiteBox
        ? 'whitebox_code_audit'
        : isDetLeadDispatchStep(step)
          ? 'det_lead'
          : genericWave1Stub
            ? 'boundary_stub'
            : hasRuntimeBackedChainEvidence(step)
              ? 'runtime_chain'
              : 'planner'
  )

  let evi = 0
  if (typeof registered?.evi === 'number' && Number.isFinite(registered.evi) && registered.evi > 0) {
    evi = registered.evi
  } else if (typeof step.evi === 'number' && Number.isFinite(step.evi) && step.evi > 0) {
    evi = step.evi
  } else if (options.eviByStepId?.has(step.id)) {
    evi = Math.max(0, options.eviByStepId.get(step.id) ?? 0)
  } else {
    const tagMatch = TYPED_EVI_TAG_RE.exec(step.hypothesis ?? '')
    if (tagMatch?.[1]) {
      const parsed = Number(tagMatch[1])
      if (Number.isFinite(parsed) && parsed > 0) evi = parsed
    }
    if (evi === 0 && branchEviByCapOrEndpoint && branchEviByCapOrEndpoint.size > 0) {
      const capMatch = TYPED_CAP_TAG_RE.exec(step.hypothesis ?? '')?.[1]
      if (capMatch && branchEviByCapOrEndpoint.has(capMatch)) {
        evi = branchEviByCapOrEndpoint.get(capMatch)!
      } else {
        for (const [key, score] of branchEviByCapOrEndpoint.entries()) {
          if (key.length >= 4 && ((step.hypothesis ?? '').includes(key) || step.title.includes(key))) {
            evi = Math.max(evi, score)
          }
        }
      }
    }
  }

  const budgetClass = registered?.budgetClass ?? step.budgetClass ?? classifyAssignmentBudgetClass({
    title: step.title,
    hypothesis: step.hypothesis,
    category: step.category,
    skills: step.skills,
    dependsOnFactIds: step.dependsOnFactIds,
    dependsOnStepIds: step.dependsOnStepIds,
    multiHopChain: multiHop,
  })

  return { lane, evi, originSource, hopDepth, budgetClass, whiteBox, multiHop, genericWave1Stub, sealedCapability }
}

function dispatchTierRank(step: DispatchLaneStep, hostTiers?: Record<string, HostTier>): number {
  if (!hostTiers) return 1
  const origins = step.sourceOrigins ?? []
  if (origins.some(origin => (hostTiers[origin] ?? classifyHostTier(origin)) === 'crown_jewel')) return 0
  if (origins.length > 0 && origins.every(origin => (hostTiers[origin] ?? classifyHostTier(origin)) === 'low_value_static')) return 2
  return 1
}

function isTrialDuplicateStep(step: Pick<DispatchLaneStep, 'trialIndex'>): boolean {
  return typeof step.trialIndex === 'number' && step.trialIndex > 0
}

function compareLaneHeadMerit(a: DispatchLaneStep, b: DispatchLaneStep, hostTiers?: Record<string, HostTier>, metaById?: ReadonlyMap<string, TypedStepDispatchMeta>): number {
  const tier = dispatchTierRank(a, hostTiers) - dispatchTierRank(b, hostTiers)
  if (tier !== 0) return tier
  const eviDiff = (metaById?.get(b.id)?.evi ?? 0) - (metaById?.get(a.id)?.evi ?? 0)
  if (Math.abs(eviDiff) > 1e-6) return eviDiff
  return b.priority - a.priority
}

function compareDispatchSteps(a: DispatchLaneStep, b: DispatchLaneStep, hostTiers?: Record<string, HostTier>, metaById?: ReadonlyMap<string, TypedStepDispatchMeta>): number {
  const trialDup = Number(isTrialDuplicateStep(a)) - Number(isTrialDuplicateStep(b))
  if (trialDup !== 0) return trialDup
  const merit = compareLaneHeadMerit(a, b, hostTiers, metaById)
  if (merit !== 0) return merit
  return a.seq !== b.seq ? a.seq - b.seq : a.id < b.id ? -1 : a.id > b.id ? 1 : 0
}

function rankSemanticLanes<T extends DispatchLaneStep>(
  lanes: ReadonlyMap<DispatchLane, T[]>,
  headOf: (q: readonly T[]) => T | undefined,
  cursor: number,
  hostTiers?: Record<string, HostTier>,
  metaById?: ReadonlyMap<string, TypedStepDispatchMeta>,
): Array<Exclude<DispatchLane, 'lead'>> {
  const n = DISPATCH_LANE_ORDER.length
  const active: Array<{ lane: Exclude<DispatchLane, 'lead'>; head: T; rank: number }> = []
  for (let i = 0; i < n; i += 1) {
    const lane = DISPATCH_LANE_ORDER[i]!
    const head = headOf(lanes.get(lane)!)
    if (head) active.push({ lane, head, rank: (i - cursor + n) % n })
  }
  active.sort((a, b) => compareLaneHeadMerit(a.head, b.head, hostTiers, metaById) || a.rank - b.rank)
  return active.map(entry => entry.lane)
}

/**
 * Unified Typed Frontier Dispatcher (Move O3): collapses `FrontierWaveController` EVI wave scoring
 * and multi-lane round-robin dispatch into one deterministic selector.
 *
 * Ordering guarantees:
 *  1. Typed routing metadata (`lane`, `evi`, `originSource`, `hopDepth`) is respected before regexes.
 *  2. White-box source-confirmed steps take priority when `sourceMounted === true` (never throttled
 *     by `DET_LEAD_CONCURRENT_CAP`), while reserving 1 slot for a ready high-signal runtime/grey-box
 *     chain whenever white-box backlogs would otherwise saturate all `>= 2` slots.
 *  3. Within `chain` and across lanes, live EVI scores from `FrontierWaveController` rank high-value
 *     branches ahead of lower-EVI branches while preserving fair depth-0 / continuation interleaving.
 *  4. Dedicated chain frontier slots, lead concurrent cap, round-robin semantic lanes, and surplus-only
 *     trial duplicates stay strictly enforced.
 */
export function dispatchFrontierWave<T extends DispatchLaneStep>(
  steps: readonly T[],
  slots: number,
  options: FrontierDispatchOptions = {},
): FrontierDispatchPlan<T> {
  const capacity = Math.max(0, Math.floor(slots))
  const selectedByLane: Record<DispatchLane, number> = {
    lead: 0, route: 0, workflow: 0, business_logic: 0, race: 0, chain: 0, other: 0,
  }
  const branchEviIndex = new Map<string, number>()
  let waveSelection: WaveSelectionResult | null = null
  if (options.frontierController && capacity > 0) {
    waveSelection = options.frontierController.selectNextWave(capacity)
    const indexEvi = (key: string, score: number) => {
      if (key) branchEviIndex.set(key, Math.max(branchEviIndex.get(key) ?? 0, score))
    }
    for (const item of waveSelection.assignments) {
      const score = Math.max(0, item.evi)
      indexEvi(item.branchKey, score)
      indexEvi(item.targetSurfaceKey, score)
      for (const capId of item.preconditionCapIds) indexEvi(capId, score)
      const branch = options.frontierController.scheduler.getBranch(item.branchKey)
      if (branch) {
        const branchScore = Math.max(score, computeBranchEvi(branch))
        indexEvi(branch.branchKey, branchScore)
        indexEvi(branch.nextTarget.endpoint, branchScore)
        for (const hop of branch.verifiedHops) indexEvi(hop.capabilityId, branchScore)
      }
    }
  }

  const lanes = new Map<DispatchLane, T[]>()
  for (const lane of ['lead', ...DISPATCH_LANE_ORDER] as DispatchLane[]) lanes.set(lane, [])
  const duplicateTrials: Array<{ lane: DispatchLane; step: T }> = []
  const metaById = new Map<string, TypedStepDispatchMeta>()
  const seenStepIds = new Set<string>()
  let eviRankedCount = 0

  const quarantined = options.quarantinedOrigins
  for (const step of steps) {
    if (seenStepIds.has(step.id)) continue
    seenStepIds.add(step.id)
    if (isStepOriginUnavailable(step, quarantined) || isClosedRootViolationStep(step, options.isRootViolationEdgeClosed)) continue
    const meta = resolveStepDispatchMeta(step, options, branchEviIndex)
    metaById.set(step.id, meta)
    if (meta.evi > 0) eviRankedCount += 1
    if (isTrialDuplicateStep(step)) duplicateTrials.push({ lane: meta.lane, step })
    else lanes.get(meta.lane)!.push(step)
  }

  for (const lane of lanes.values()) {
    lane.sort((a, b) => compareDispatchSteps(a, b, options.hostTiers, metaById))
  }
  lanes.get('chain')!.sort((a, b) =>
    chainLaneDispatchRank(a) - chainLaneDispatchRank(b)
    || Number(metaById.get(a.id)?.genericWave1Stub ?? false) - Number(metaById.get(b.id)?.genericWave1Stub ?? false)
    || compareDispatchSteps(a, b, options.hostTiers, metaById),
  )
  duplicateTrials.sort((a, b) => compareDispatchSteps(a.step, b.step, options.hostTiers, metaById))

  const leadCap = Math.max(
    0,
    Math.floor(options.leadCap ?? DET_LEAD_CONCURRENT_CAP) - Math.max(0, Math.floor(options.activeLeadCount ?? 0)),
  )
  const ordered: T[] = []
  const selectedOriginCounts = new Map<string, number>()
  const primaryOriginOf = (step: T): string | undefined => {
    const origins = (step.sourceOrigins ?? []).filter(Boolean)
    return origins.length === 1 ? origins[0] : origins[0]
  }
  const allReadyOrigins = new Set<string>()
  for (const queue of lanes.values()) {
    for (const s of queue) {
      const o = primaryOriginOf(s)
      if (o) allReadyOrigins.add(o)
    }
  }
  const fairnessShare = Math.max(0.1, Math.min(1, options.maxOriginShare ?? DEFAULT_MAX_ORIGIN_SHARE))
  const fairnessActive = capacity >= 2 && allReadyOrigins.size >= 2
  const perOriginWaveCap = fairnessActive ? Math.max(1, Math.floor(capacity * fairnessShare)) : Number.POSITIVE_INFINITY
  const recordSelected = (step: T, lane: DispatchLane) => {
    ordered.push(step)
    selectedByLane[lane] += 1
    const origin = primaryOriginOf(step)
    if (origin) selectedOriginCounts.set(origin, (selectedOriginCounts.get(origin) ?? 0) + 1)
  }
  const hasUnderCapStepIn = (queue: readonly T[], predicate?: (s: T) => boolean): number => {
    for (let i = 0; i < queue.length; i += 1) {
      const s = queue[i]!
      if (predicate && !predicate(s)) continue
      const o = primaryOriginOf(s)
      if (!o || (selectedOriginCounts.get(o) ?? 0) < perOriginWaveCap) return i
    }
    return -1
  }
  const hasAnyOtherUnderCapStep = (excludeQueue?: readonly T[]): boolean => {
    if (!fairnessActive) return false
    for (const q of lanes.values()) {
      if (q === excludeQueue) continue
      if (hasUnderCapStepIn(q) >= 0) return true
    }
    return false
  }
  const peekFairFromQueue = (queue: readonly T[]): T | undefined => {
    if (!queue.length) return undefined
    if (!fairnessActive) return queue[0]
    const fairIdx = hasUnderCapStepIn(queue)
    return fairIdx >= 0 ? queue[fairIdx] : hasAnyOtherUnderCapStep(queue) ? undefined : queue[0]
  }
  const popFairFromQueue = (queue: T[], predicate?: (s: T) => boolean): T | undefined => {
    if (!queue.length) return undefined
    if (fairnessActive) {
      const fairIdx = hasUnderCapStepIn(queue, predicate)
      if (fairIdx >= 0) return queue.splice(fairIdx, 1)[0]
      if (hasAnyOtherUnderCapStep(queue)) return undefined
    }
    if (!predicate) return queue.shift()
    const idx = queue.findIndex(predicate)
    return idx >= 0 ? queue.splice(idx, 1)[0] : undefined
  }

  const leadQueue = lanes.get('lead')!
  const tierALeadIds = options.tierALeadIds
  const whiteBoxStepIds = options.whiteBoxStepIds
  const whiteBoxFirst = options.sourceMounted === true || Boolean(whiteBoxStepIds?.size)

  let tierASelected = 0
  let whiteBoxSelected = 0
  let runtimeChainReserved = 0

  if (whiteBoxFirst) {
    const whiteBoxCandidates: Array<{ lane: DispatchLane; step: T }> = []
    for (const [lane, queue] of lanes.entries()) {
      for (let idx = 0; idx < queue.length;) {
        if (!metaById.get(queue[idx]!.id)?.whiteBox) { idx += 1; continue }
        whiteBoxCandidates.push({ lane, step: queue.splice(idx, 1)[0]! })
      }
    }
    whiteBoxCandidates.sort((a, b) =>
      Number(isChainContinuationStep(a.step)) - Number(isChainContinuationStep(b.step))
      || (a.lane === 'chain' && b.lane === 'chain'
        ? chainLaneDispatchRank(a.step) - chainLaneDispatchRank(b.step)
        : 0)
      || compareDispatchSteps(a.step, b.step, options.hostTiers, metaById),
    )

    // Anti-starvation: when white-box steps alone would fill every slot (capacity >= 2), reserve
    // 1 slot for a ready high-signal non-white-box runtime/grey-box chain if none is active yet.
    const chainQueueNow = lanes.get('chain')!
    const isHighSignalRuntimeChain = (step: T) => {
      const m = metaById.get(step.id)
      return Boolean(
        m && !m.whiteBox && !m.genericWave1Stub && m.multiHop
        && (m.originSource === 'runtime_chain' || m.evi > 0 || hasRuntimeBackedChainEvidence(step)),
      )
    }
    const reserveSlotForRuntimeChain = capacity >= 2
      && whiteBoxCandidates.length >= capacity
      && chainQueueNow.some(isHighSignalRuntimeChain)
      && Math.max(0, Math.floor(options.activeChainCount ?? 0)) === 0
      && options.chainReservedSlots !== 0
      ? 1
      : 0
    const whiteBoxSlotCap = Math.max(0, capacity - reserveSlotForRuntimeChain)

    const fairWhiteBox = enforcePerOriginFairness(whiteBoxCandidates, {
      limit: whiteBoxSlotCap,
      maxOriginShare: fairnessShare,
      originOf: entry => primaryOriginOf(entry.step),
    })
    const chosenWbIds = new Set(fairWhiteBox.map(entry => entry.step.id))
    const remainingWhiteBox: Array<{ lane: DispatchLane; step: T }> = []
    for (const entry of fairWhiteBox) {
      if (ordered.length < whiteBoxSlotCap) {
        recordSelected(entry.step, entry.lane)
        whiteBoxSelected += 1
        if (entry.lane === 'lead') tierASelected += 1
      }
    }
    for (const entry of whiteBoxCandidates) {
      if (!chosenWbIds.has(entry.step.id)) remainingWhiteBox.push(entry)
    }
    for (const entry of remainingWhiteBox.reverse()) {
      lanes.get(entry.lane)!.unshift(entry.step)
    }
    if (reserveSlotForRuntimeChain > 0 && ordered.length < capacity) {
      const rtIdx = chainQueueNow.findIndex(isHighSignalRuntimeChain)
      if (rtIdx >= 0) {
        recordSelected(chainQueueNow.splice(rtIdx, 1)[0]!, 'chain')
        runtimeChainReserved += 1
      }
    }
  } else if (tierALeadIds?.size) {
    while (ordered.length < capacity) {
      const picked = popFairFromQueue(leadQueue, step => tierALeadIds.has(step.id))
      if (!picked) break
      recordSelected(picked, 'lead')
      tierASelected += 1
    }
  }

  // Dedicated frontier slots for ready multi-hop / depth >= 2 chain steps so synthesized chains
  // never starve behind generic det_lead or single-route BOLA sweeps.
  const chainQueue = lanes.get('chain')!
  const readyMultiHopCount = chainQueue.filter(step => metaById.get(step.id)?.multiHop).length
  const nonChainPrimaryCount = leadQueue.length +
    DISPATCH_LANE_ORDER.filter(lane => lane !== 'chain').reduce((sum, lane) => sum + lanes.get(lane)!.length, 0)
  const defaultChainReserve = readyMultiHopCount > 0
    ? (capacity >= 3 ? Math.max(1, Math.ceil(capacity / 2)) : 1)
    : 0
  const rawChainReserve = options.chainReservedSlots !== undefined
    ? Math.max(0, Math.floor(options.chainReservedSlots))
    : defaultChainReserve
  const maxChainReserve = nonChainPrimaryCount > 0 && capacity >= 2
    ? Math.min(rawChainReserve, capacity - 1)
    : rawChainReserve
  const chainReserveRemaining = Math.max(
    0,
    maxChainReserve - Math.max(0, Math.floor(options.activeChainCount ?? 0)) - runtimeChainReserved,
  )
  let chainReservedSelected = 0
  while (ordered.length < capacity && chainReservedSelected < chainReserveRemaining) {
    const picked = popFairFromQueue(chainQueue, step => Boolean(metaById.get(step.id)?.multiHop))
    if (!picked) break
    recordSelected(picked, 'chain')
    chainReservedSelected += 1
  }

  while (ordered.length < capacity && leadQueue.length > 0 && selectedByLane.lead - tierASelected < leadCap) {
    const picked = popFairFromQueue(leadQueue)
    if (!picked) break
    recordSelected(picked, 'lead')
  }

  const laneCount = DISPATCH_LANE_ORDER.length
  const normalizedCursor = Number.isFinite(options.laneCursor) ? ((Math.floor(options.laneCursor!) % laneCount) + laneCount) % laneCount : 0
  let lastSemanticLane: Exclude<DispatchLane, 'lead'> | undefined
  let progressed = true
  while (ordered.length < capacity && progressed) {
    progressed = false
    for (const lane of rankSemanticLanes(lanes, peekFairFromQueue, normalizedCursor, options.hostTiers, metaById)) {
      if (ordered.length >= capacity) break
      const picked = popFairFromQueue(lanes.get(lane)!)
      if (!picked) continue
      recordSelected(picked, lane)
      lastSemanticLane = lane
      progressed = true
    }
  }
  // Soft backfill pass across semantic lanes if fairness deferred steps while sibling origins ran out.
  let backfillProgressed = true
  while (ordered.length < capacity && backfillProgressed) {
    backfillProgressed = false
    for (const lane of rankSemanticLanes(lanes, queue => queue[0], normalizedCursor, options.hostTiers, metaById)) {
      if (ordered.length >= capacity) break
      const queue = lanes.get(lane)!
      if (!queue.length) continue
      recordSelected(queue.shift()!, lane)
      lastSemanticLane = lane
      backfillProgressed = true
    }
  }
  const nextLaneCursor = lastSemanticLane ? (DISPATCH_LANE_ORDER.indexOf(lastSemanticLane) + 1) % laneCount : normalizedCursor

  if (options.allowLeadOverflow ?? true)
    while (ordered.length < capacity && leadQueue.length > 0) recordSelected(leadQueue.shift()!, 'lead')
  // Surplus slots only: unstarted trial duplicates never displace a distinct primary hypothesis.
  for (const entry of duplicateTrials) {
    if (ordered.length >= capacity) break
    recordSelected(entry.step, entry.lane)
  }

  return {
    ordered,
    selectedByLane,
    leadCapRemaining: Math.max(0, leadCap - selectedByLane.lead),
    deferredLeads: leadQueue.length,
    whiteBoxSelected,
    runtimeChainReserved,
    eviRankedCount,
    nextLaneCursor,
    waveSelection,
  }
}

/**
 * Stateful unified Frontier Dispatcher combining a run's `FrontierWaveController` (EVI beam &
 * negative-edge pruning) with typed step routing metadata and multi-lane dispatch.
 */
export class FrontierDispatcher {
  readonly controller: FrontierWaveController | null
  private readonly stepMeta = new Map<string, Partial<TypedStepDispatchMeta>>()
  private readonly getQuarantinedOrigins?: () => ReadonlySet<string>
  private laneCursor = 0
  constructor(options: { controller?: FrontierWaveController | null; getQuarantinedOrigins?: () => ReadonlySet<string> } = {}) {
    this.controller = options.controller ?? null
    this.getQuarantinedOrigins = options.getQuarantinedOrigins
  }
  registerStepMeta(stepId: string, meta: Partial<TypedStepDispatchMeta>): void { this.stepMeta.set(stepId, { ...(this.stepMeta.get(stepId) ?? {}), ...meta }) }
  getStepMeta(stepId: string): Partial<TypedStepDispatchMeta> | undefined { return this.stepMeta.get(stepId) }
  clearStepMeta(stepId?: string): void {
    if (stepId) this.stepMeta.delete(stepId); else { this.stepMeta.clear(); this.laneCursor = 0 }
  }
  selectNextWave(waveCapacity: number, quotaOverride?: WaveQuotaConfig): WaveSelectionResult | null { return this.controller ? this.controller.selectNextWave(waveCapacity, quotaOverride) : null }
  dispatch<T extends DispatchLaneStep>(steps: readonly T[], slots: number, options: FrontierDispatchOptions = {}): FrontierDispatchPlan<T> {
    const quarantinedOrigins = options.quarantinedOrigins ?? this.getQuarantinedOrigins?.()
    const plan = dispatchFrontierWave(steps, slots, {
      ...options, frontierController: options.frontierController ?? this.controller, stepMetaById: options.stepMetaById ?? this.stepMeta, laneCursor: options.laneCursor ?? this.laneCursor,
      ...(quarantinedOrigins && quarantinedOrigins.size > 0 ? { quarantinedOrigins } : {}),
    })
    if (options.laneCursor === undefined) this.laneCursor = plan.nextLaneCursor
    return plan
  }
}

/** Backwards-compatible entry point delegating directly to the unified `dispatchFrontierWave`. */
export function planRoundRobinDispatch<T extends DispatchLaneStep>(
  steps: readonly T[],
  slots: number,
  options: RoundRobinDispatchOptions = {},
): RoundRobinDispatchPlan<T> {
  return dispatchFrontierWave(steps, slots, options)
}

export interface HighRiskEndpointCandidate {
  origin: string
  method: string
  pathTemplate: string
  riskScore: number
  source?: string | null
  coveragePct?: number | null
  testedClasses?: readonly string[] | null
}

function isWhiteBoxEndpointSource(source?: string | null): boolean {
  const s = (source ?? '').toLowerCase()
  return s === 'repo_ast' || s === 'program_graph' || s === 'code_audit'
}

/**
 * Discovered high-risk endpoints (`riskScore >= minRisk`) that are neither confirmed nor covered
 * by any existing planned/dispatched step. Used by the planner coverage assertion before accepting
 * a dry/coordinator stop so high-risk routes cannot be silently dropped.
 */
export function selectUncoveredHighRiskEndpoints<T extends HighRiskEndpointCandidate>(input: {
  endpoints: readonly T[]
  approvedOrigins: ReadonlySet<string>
  confirmedPaths: ReadonlySet<string>
  coveredRoutes: ReadonlySet<string>
  minRisk?: number
  limit?: number
  /** When repository source is mounted, prioritize AST/Program-Graph endpoints ahead of crawled routes. */
  sourceMounted?: boolean
  /** Optional quarantined origins (edge-protected / unreachable) excluded from new high-risk steps. */
  quarantinedOrigins?: ReadonlySet<string>
  /** Soft per-origin concentration cap when multiple live origins have untested high-risk routes (default 0.5). */
  maxOriginShare?: number
}): T[] {
  const minRisk = input.minRisk ?? 60
  const limit = Math.max(0, Math.floor(input.limit ?? 6))
  if (limit === 0) return []
  const seen = new Set<string>()
  const eligible: T[] = []
  for (const ep of input.endpoints) {
    if (!input.approvedOrigins.has(ep.origin)) continue
    if (input.quarantinedOrigins?.has(ep.origin)) continue
    if (ep.riskScore < minRisk) continue
    const normalizedPath = normalizeEndpointTemplate(ep.pathTemplate)
    if (!normalizedPath || normalizedPath === '/') continue
    if (input.confirmedPaths.has(normalizedPath)) continue
    if (input.coveredRoutes.has(normalizedPath)) continue
    const method = (ep.method || 'GET').toUpperCase()
    const key = `${ep.origin}\u0000${method}\u0000${normalizedPath}`
    if (seen.has(key)) continue
    seen.add(key)
    eligible.push(ep)
  }
  eligible.sort((a, b) =>
    (input.sourceMounted
      ? Number(isWhiteBoxEndpointSource(b.source)) - Number(isWhiteBoxEndpointSource(a.source))
      : 0) ||
    b.riskScore - a.riskScore ||
    (a.coveragePct ?? 0) - (b.coveragePct ?? 0) ||
    a.method.localeCompare(b.method) ||
    a.pathTemplate.localeCompare(b.pathTemplate))
  return enforcePerOriginFairness(eligible, {
    limit,
    maxOriginShare: input.maxOriginShare ?? DEFAULT_MAX_ORIGIN_SHARE,
    originOf: ep => ep.origin,
    quarantinedOrigins: input.quarantinedOrigins,
  })
}

/**
 * Extract deduplicated assigned target routes for per-route proof-obligation tracking from a step's
 * title/hypothesis and its parent `det_lead`/Program-Graph facts.
 */
export function extractAssignedTargetRoutes(input: {
  title: string
  hypothesis: string
  parentFacts?: ReadonlyArray<{ origin?: string; data?: Record<string, unknown> | null }>
  defaultOrigin?: string
}): Array<{ method?: string; path?: string; origin?: string }> {
  const routes: Array<{ method?: string; path?: string; origin?: string }> = []
  const seen = new Set<string>()
  const add = (entry: { method?: string; path?: string; origin?: string }) => {
    const rawPath = entry.path?.trim()
    if (!rawPath || !rawPath.startsWith('/')) return
    const normalizedPath = normalizeEndpointTemplate(rawPath.split(/[?#]/, 1)[0] ?? rawPath)
    const method = entry.method ? entry.method.toUpperCase() : undefined
    const key = `${method ?? '*'} ${normalizedPath}`
    if (seen.has(key)) return
    seen.add(key)
    routes.push({
      ...(method ? { method } : {}),
      path: rawPath,
      ...(entry.origin ? { origin: entry.origin } : input.defaultOrigin ? { origin: input.defaultOrigin } : {}),
    })
  }
  for (const fact of input.parentFacts ?? []) {
    const data = fact.data
    if (!data || typeof data !== 'object') continue
    const endpoint = typeof data.endpoint === 'string'
      ? data.endpoint
      : typeof data.path === 'string'
        ? data.path
        : undefined
    const method = typeof data.method === 'string' ? data.method : undefined
    if (endpoint) add({ method, path: endpoint, origin: fact.origin })
  }
  for (const route of templatesMentionedInText(`${input.title} ${input.hypothesis}`)) {
    add({ path: route, origin: input.defaultOrigin })
  }
  return routes.slice(0, 8)
}

/** Endpoint templates named inside free text (title/hypothesis), normalized. */
export function templatesMentionedInText(text: string): string[] {
  const routes = new Set<string>()
  for (const match of text.matchAll(/(?:^|[\s`'"(,])((?:\/[A-Za-z0-9_\-.:{}[\]]+){2,})/g)) {
    const raw = match[1].replace(/[),.;:'"`]+$/, '')
    if (!raw.startsWith('/')) continue
    if (/^\/(?:api|v\d+)$/i.test(raw)) continue
    routes.add(normalizeEndpointTemplate(raw))
  }
  return [...routes]
}

export interface AssignmentBolaQueueInput {
  queue: readonly BolaTestQueueItem[]
  targetOrigins: readonly string[]
  step: {
    title: string
    hypothesis: string
    category?: string | null
    skills?: readonly string[]
    specialistProfile?: string | null
  }
  /** Defaults to {@link ASSIGNMENT_BOLA_QUEUE_MAX_ITEMS}. */
  maxItems?: number
  /** Defaults to {@link ASSIGNMENT_BOLA_QUEUE_MAX_BYTES}. */
  maxBytes?: number
}

export function measureBolaQueueBytes(items: readonly BolaTestQueueItem[]): number {
  return Buffer.byteLength(JSON.stringify(items), 'utf8')
}

function readFirstVariants(variants: readonly BolaConsumerVariant[]): BolaConsumerVariant[] {
  return [...variants].sort((a, b) =>
    (a.method === 'GET' ? 0 : 1) - (b.method === 'GET' ? 0 : 1) ||
    Number(a.destructive) - Number(b.destructive))
}

/**
 * Slice the cross-persona resource queue down to what one assignment can actually use.
 *
 * The full queue (58 items / 53 KB) was injected into every worker, including the cache/CORS
 * specialist, and biased reads towards destructive DELETE variants. Only BOLA/IDOR-relevant
 * assignments get a slice now, ordered by route/resource relevance, read variants first, capped at
 * {@link ASSIGNMENT_BOLA_QUEUE_MAX_ITEMS} items and {@link ASSIGNMENT_BOLA_QUEUE_MAX_BYTES} bytes.
 * The remainder stays queryable through the worker tools.
 */
export function selectAssignmentBolaQueueItems(input: AssignmentBolaQueueInput): BolaTestQueueItem[] {
  const maxItems = Math.max(0, Math.min(
    ASSIGNMENT_BOLA_QUEUE_MAX_ITEMS,
    Math.floor(input.maxItems ?? ASSIGNMENT_BOLA_QUEUE_MAX_ITEMS),
  ))
  const maxBytes = Math.max(0, Math.floor(input.maxBytes ?? ASSIGNMENT_BOLA_QUEUE_MAX_BYTES))
  if (!maxItems || !maxBytes || !input.queue.length) return []
  const text = `${input.step.title} ${input.step.hypothesis} ${input.step.category ?? ''} ${(input.step.skills ?? []).join(' ')}`.toLowerCase()
  const eligible = input.step.specialistProfile === 'bola-bfla-specialist' ||
    (input.step.skills ?? []).includes('bola-idor-race') ||
    /broken-access-control|\bbola\b|\bidor\b|cross[\s_-]?persona/.test(text)
  if (!eligible) return []

  const origins = new Set(input.targetOrigins)
  const mentioned = new Set(templatesMentionedInText(`${input.step.title} ${input.step.hypothesis}`))
  const leadingSegments = new Set(
    [...mentioned].map(template => template.split('/').filter(Boolean)[0]).filter((segment): segment is string => Boolean(segment)),
  )
  const scored = input.queue
    .filter(item => origins.has(item.origin))
    .map(item => {
      const template = normalizeEndpointTemplate(item.endpoint)
      let score = 0
      if (mentioned.has(template)) score += 100
      else if ([...mentioned].some(named => named.startsWith(template) || template.startsWith(named))) score += 60
      const leading = template.split('/').filter(Boolean)[0]
      if (leading && leadingSegments.has(leading)) score += 20
      if ((item.method ?? '').toUpperCase() === 'GET' && item.variants.some(variant => variant.method === 'GET' && !variant.destructive)) score += 15
      if (text.includes(item.resourceKey.toLowerCase())) score += 30
      if (text.includes(item.resourceId.toLowerCase())) score += 15
      return { item, score }
    })
    .sort((a, b) =>
      b.score - a.score ||
      a.item.origin.localeCompare(b.item.origin) ||
      a.item.resourceKey.localeCompare(b.item.resourceKey) ||
      a.item.endpoint.localeCompare(b.item.endpoint) ||
      a.item.resourceId.localeCompare(b.item.resourceId))

  const selected: BolaTestQueueItem[] = []
  for (const { item } of scored) {
    if (selected.length >= maxItems) break
    const normalized: BolaTestQueueItem = { ...item, variants: readFirstVariants(item.variants) }
    const next = [...selected, normalized]
    if (measureBolaQueueBytes(next) > maxBytes) continue
    selected.push(normalized)
  }
  return selected
}

export function countConsecutiveDrySteps(
  storage: Store,
  run: Pick<Run, 'id' | 'goalRevision'>,
  excludedAssignmentIds: ReadonlySet<string> = new Set(),
): number {
  const completedSteps = storage.listChainSteps(run.id, run.goalRevision)
    .filter(s => s.status === 'complete')
    .sort((a, b) => b.updatedAt - a.updatedAt || b.seq - a.seq)
  if (completedSteps.length === 0) return 0

  const productiveWorkerIds = new Set<string>()
  const runFacts = storage.listFacts(run.id, { includeTainted: false, limit: 500 })
  for (const f of runFacts) {
    // The concurrent deterministic lane (v5.1 Slice 3) is not a specialist step: its facts and
    // findings must never reset the K=6 dry-streak counter.
    if (f.data?.source === 'deterministic_engine') continue
    if (f.assignmentId && !excludedAssignmentIds.has(f.assignmentId)) productiveWorkerIds.add(f.assignmentId)
  }
  const runFindings = storage.db.select().from(findings).where(and(
    eq(findings.runId, run.id),
    eq(findings.goalRevision, run.goalRevision),
  )).all()
  const runSpecs = storage.listReplaySpecs(run.id)
  for (const sp of runSpecs) {
    if (sp.assignmentId && excludedAssignmentIds.has(sp.assignmentId)) continue
    if (runFindings.some(f => f.id === sp.findingId && f.finding.status !== 'dismissed')) {
      if (sp.assignmentId) productiveWorkerIds.add(sp.assignmentId)
    }
  }

  let dry = 0
  for (const st of completedSteps) {
    if (!st.assignedWorkerId || !productiveWorkerIds.has(st.assignedWorkerId)) {
      dry += 1
    } else {
      break
    }
  }
  return dry
}

const chainHopStepFields = { stepKind: z.enum(['single_surface', 'multi_hop_chain']).optional(), chainHops: z.array(z.object({ hop: z.number().optional(), origin: z.string().optional(), method: z.string().optional(), endpoint: z.string(), role: z.string().optional() })).max(8).optional(), terminalVulnClass: z.string().optional() }
export const threatModelResponseSchema = z.object({
  summary: z.string().min(1).max(2000),
  entries: z.array(z.object({
    origin: z.string(),
    riskTier: z.enum(['critical', 'high', 'medium', 'low']),
    hostTier: z.enum(['crown_jewel', 'standard', 'low_value_static']).optional(),
    surfaceTags: z.array(z.string()).default([]),
    rationale: z.string().min(1).max(500),
  })),
  initialSteps: z.array(z.object({
    title: z.string().min(1).max(200),
    hypothesis: z.string().min(1).max(1200),
    category: z.string().default('misconfig-exposure'),
    priority: z.number().min(0).max(100).default(70),
    origins: z.array(z.string()).min(1),
    skills: z.array(z.string()).default([]), ...chainHopStepFields,
  })).default([]),
})
export const plannerResponseSchema = z.object({
  summary: z.string().default(''),
  newSteps: z.array(z.object({
    title: z.string().min(1).max(200),
    hypothesis: z.string().min(1).max(1200),
    category: z.string().default('misconfig-exposure'),
    priority: z.number().min(0).max(100).default(60),
    origins: z.array(z.string()).min(1),
    skills: z.array(z.string()).default([]),
    dependsOnFactIds: z.array(z.string()).default([]),
    dependsOnStepIds: z.array(z.string()).default([]), ...chainHopStepFields,
  })).default([]),
  cancelStepIds: z.array(z.string()).default([]),
  done: z.boolean().default(false),
})

export function derivedResult(result: { exitStatus: number; result: string; stdout: string }) {
  return JSON.stringify({ exitStatus: result.exitStatus, result: (result.result || result.stdout).slice(0, 1200) })
}

export function stripJsonFences(raw: string): string {
  const trimmed = raw.trim()
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed)
  if (fenced) return fenced[1].trim()
  const start = trimmed.indexOf('{')
  const end = trimmed.lastIndexOf('}')
  if (start >= 0 && end > start) return trimmed.slice(start, end + 1)
  return trimmed
}

export const hostTierOrder: Record<HostTier, number> = {
  crown_jewel: 0,
  standard: 1,
  low_value_static: 2,
}

export function classifyHostHeuristic(asset: Candidate): ThreatModelSummary {
  const host = new URL(asset.origin).hostname.toLowerCase()
  const tags: string[] = []
  let riskTier: ThreatModelSummary['riskTier'] = 'medium'

  if (/(?:auth|login|sso|oauth|clerk|account|accounts|academy|id|identity)/.test(host)) { tags.push('auth'); riskTier = 'critical' }
  if (/(?:api|graphql|trpc|gateway|backend|cloud|app|dash|admin|portal)/.test(host)) { tags.push('api'); riskTier = riskTier === 'critical' ? 'critical' : 'high' }
  if (/(?:upload|media|file|storage|cdn|asset|bucket|blob)/.test(host)) { tags.push('upload'); riskTier = riskTier === 'medium' ? 'high' : riskTier }
  if (/(?:billing|pay|stripe|checkout|webhook|hook)/.test(host)) { tags.push('billing'); riskTier = 'critical' }
  if (/(?:llm|ai|chat|engine|model|prompt|agent|proxy)/.test(host)) { tags.push('llm-proxy'); riskTier = 'critical' }
  if (/(?:dev|stage|staging|debug|test|beta|preview|sandbox|sandpack|internal|bundler)/.test(host)) { tags.push('staging-debug'); riskTier = 'high' }
  if (asset.dnsSource?.externalAliases?.length) { tags.push('external-cname') }
  if (/(?:blog|docs|marketing|www|status|landing|static)/.test(host) && !tags.length) { tags.push('static'); riskTier = 'low' }
  if (!tags.length) tags.push('web')

  const hostTier = classifyHostTier(asset.origin, tags)
  if (hostTier === 'crown_jewel' && !tags.includes('crown_jewel')) tags.unshift('crown_jewel')
  if (hostTier === 'low_value_static' && !tags.includes('low_value_static')) tags.push('low_value_static')

  return {
    origin: asset.origin,
    riskTier,
    surfaceTags: tags,
    rationale: `Heuristic surface ranking for ${host} (${hostTier}; ${tags.join(', ')}).`,
  }
}

export function computeHostTiers(
  approvedOrigins: readonly string[],
  threatModel?: readonly ThreatModelSummary[],
): Record<string, HostTier> {
  const map: Record<string, HostTier> = {}
  for (const origin of approvedOrigins) {
    const entry = threatModel?.find(e => e.origin === origin)
    map[origin] = classifyHostTier(origin, entry?.surfaceTags)
  }
  return map
}

export function computeStepMaxTurns(
  stepOrigins: readonly string[],
  hostTiers: Record<string, HostTier>,
  baseMaxTurns: number,
): number {
  const hasCrownJewel = Object.values(hostTiers).some(t => t === 'crown_jewel')
  if (!hasCrownJewel || !stepOrigins.length) return baseMaxTurns
  const allLowValueStatic = stepOrigins.every(o => (hostTiers[o] ?? classifyHostTier(o)) === 'low_value_static')
  if (!allLowValueStatic) return baseMaxTurns
  return Math.max(4, Math.min(baseMaxTurns, 15, Math.floor(baseMaxTurns * 0.2)))
}

// ============================================================================
// Phase-B throughput: assignment budget + provider-stall accounting
//
// The Phase-B measurement showed a median assignment wall of ~150 s at K=6, dominated by
// single-route steps held open for 25+ turns. A slot is the scarce resource, so a step that names
// one or two routes gets a short wall cap and a tight turn budget; only a chain step that cites
// upstream evidence (parent facts / prior steps) is allowed the long cap. The helpers are pure so
// the contract is testable without a live run.
// ============================================================================

/** Turn budget for a single-route / single-step assignment (settlement fires at N-2).
 * Raised 12 -> 18 on 2026-11-24: 14 of 19 held-out `no_spec_submitted` targets hit the turn cap while
 * still probing or repairing a spec (7 of them mid-`verify_replay_spec`), so 12 truncated real work. */
export const SINGLE_STEP_ASSIGNMENT_MAX_TURNS = 18
/** Wall cap for a single-step assignment; a slot must turn over inside ~120 s. */
export const SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS = 120_000
/** Multi-step/race assignments need more turns than a single probe (observed 20–29). */
export const MULTI_STEP_ASSIGNMENT_MIN_TURNS = 20
export const MULTI_STEP_ASSIGNMENT_MAX_TURNS = 30
/** Multi-step evidence work: race bursts, cross-persona matrices, workflow/second-order chains. */
const MULTI_STEP_ASSIGNMENT_RE = /\brace\b|race[_-]|bola|bfla|idor|cross[_-]?persona|multi[_-]?step|second[_-]?order|workflow|business[_-]?logic|\bchain\b|escalat/i
/** Multi-step/race assignments keep the long wall cap (never the 85 s single-step cap). */
export function isMultiStepAssignment(input: {
  title?: string
  hypothesis?: string | null
  category?: string | null
  skills?: readonly string[]
}): boolean {
  // A det_lead upgrade is one hypothesis, not a multi-step assignment: its prose says "chain it
  // into a higher-impact finding" on every upgrade, and it must keep the 12-turn single-step lane.
  if (/\bdet[_ ]lead\b|\blead upgrade\b/i.test(input.title ?? '')) return false
  if (matchesMultiHopStepSignal({
    title: input.title ?? '',
    hypothesis: input.hypothesis,
    category: input.category,
    skills: input.skills,
  })) {
    return true
  }
  const skillText = (input.skills ?? []).join(' ')
  return MULTI_STEP_ASSIGNMENT_RE.test(`${input.title ?? ''} ${input.category ?? ''} ${skillText}`)
}
/** Multi-step chains that cite parent evidence keep the long cap (bounded below; allows non-decreasing sec/turn up to 34 turns). */
export const CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS = 120_000
export const CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS = 180_000
/** Proportional wall-clock bounds for multi-hop `chain` / continuation workers (180s–210s). */
export const MULTI_HOP_CHAIN_MIN_WALL_CLOCK_MS = 180_000
export const MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS = 210_000
export const MULTI_HOP_CHAIN_DEFAULT_WALL_CLOCK_MS = 210_000
export const MULTI_HOP_CHAIN_WALL_CLOCK_SHARE = 0.30
/** Settlement buffer for multi-hop `chain` workers (`max(wall - 25s, wall * 0.82)`). */
export const MULTI_HOP_CHAIN_SETTLEMENT_BUFFER_MS = 25_000
export const MULTI_HOP_CHAIN_SETTLEMENT_SHARE = 0.82
/** A provider generation longer than this is recorded as a stall turn (flag threshold). */
export const PROVIDER_STALL_TURN_MS = 10_000
/** Hard-stall abort threshold floor/ceiling (multiple of the observed median turn latency). */
export const PROVIDER_STALL_ABORT_FLOOR_MS = 45_000
export const PROVIDER_STALL_ABORT_CEILING_MS = 75_000
/** Before enough turns have been observed there is no baseline: wait this long before aborting. */
export const PROVIDER_STALL_ABORT_COLD_MS = 90_000
/** Turns needed before the median is trusted for the abort threshold. */
export const PROVIDER_STALL_BASELINE_TURNS = 3
/** One retry only: a stream that stalls twice is treated as an assignment failure. */
export const MAX_PROVIDER_STALL_RETRIES = 1
/**
 * Per-turn no-token watchdog (25–30 s). A turn that has not emitted a single provider token
 * for this long is hung, not slow: abort and requeue instead of waiting out the 45–90 s
 * generation watchdog. The timer resets on every token, so a slow-but-streaming turn is safe.
 */
export const PROVIDER_STALL_NO_TOKEN_MS = 28_000

/**
 * Per-turn watchdog that fires only after `thresholdMs()` of **no token activity**. `noteToken()`
 * re-arms the full threshold, so streaming turns never trip it; a silent provider stream does.
 * Extracted so the reset/fire semantics are unit-testable without a live model.
 */
export class ProviderNoTokenWatchdog {
  private timer?: NodeJS.Timeout
  private lastActivityAt?: number
  private turn = 0
  private readonly thresholdMs: () => number
  private readonly onStall: (info: { turn: number; idleMs: number; thresholdMs: number }) => void
  private readonly clock: () => number
  private readonly setTimer: (fn: () => void, ms: number) => NodeJS.Timeout
  private readonly clearTimer: (timer: NodeJS.Timeout) => void

  constructor(input: {
    thresholdMs?: () => number
    onStall: (info: { turn: number; idleMs: number; thresholdMs: number }) => void
    clock?: () => number
    setTimer?: (fn: () => void, ms: number) => NodeJS.Timeout
    clearTimer?: (timer: NodeJS.Timeout) => void
  }) {
    this.thresholdMs = input.thresholdMs ?? (() => PROVIDER_STALL_NO_TOKEN_MS)
    this.onStall = input.onStall
    this.clock = input.clock ?? (() => Date.now())
    this.setTimer = input.setTimer ?? ((fn, ms) => {
      const timer = setTimeout(fn, ms)
      timer.unref?.()
      return timer
    })
    this.clearTimer = input.clearTimer ?? (timer => clearTimeout(timer))
  }

  get active(): boolean { return this.timer !== undefined }

  /** Start the idle window for `turn`; a fresh request always begins with no token yet. */
  arm(turn: number): void {
    this.clear()
    this.turn = Math.max(0, Math.floor(turn))
    this.lastActivityAt = this.clock()
    this.schedule()
  }

  /** A provider token (text/thinking/tool-call delta) arrived: restart the idle window. */
  noteToken(): void {
    if (this.lastActivityAt === undefined) return
    this.lastActivityAt = this.clock()
    this.schedule()
  }

  clear(): void {
    if (this.timer !== undefined) this.clearTimer(this.timer)
    this.timer = undefined
  }

  private schedule(): void {
    if (this.timer !== undefined) this.clearTimer(this.timer)
    this.timer = undefined
    const threshold = Math.max(0, Math.floor(this.thresholdMs()))
    if (threshold <= 0) return
    this.timer = this.setTimer(() => {
      this.timer = undefined
      const last = this.lastActivityAt
      this.lastActivityAt = undefined
      if (last === undefined) return
      this.onStall({ turn: this.turn, idleMs: Math.max(0, this.clock() - last), thresholdMs: threshold })
    }, threshold)
  }
}

/** Stable fingerprint of persona credential generations: a rotation changes the warm-pool policy. */
export function secretGenerationFingerprint(generations: readonly string[]): string {
  const hash = createHash('sha256')
  for (const entry of [...generations].sort()) {
    hash.update(entry)
    hash.update('\0')
  }
  return hash.digest('hex').slice(0, 16)
}

/** Env override for the single-step wall cap (bounded to 30–120 s so a slot still turns over). */
export function singleStepWallClockMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = Number(env.KOVO_SINGLE_STEP_WALL_CLOCK_MS)
  if (!Number.isFinite(raw) || raw <= 0) return SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS
  return Math.max(30_000, Math.min(120_000, Math.round(raw)))
}

export type AssignmentBudgetClass = 'single_step' | 'multi_step' | 'multi_hop_chain'

export interface AssignmentStepDescriptor {
  title?: string
  hypothesis?: string | null
  category?: string | null
  skills?: readonly string[]
  /** Endpoint templates the step names (see `stepMentionedRoutes`). */
  routes?: readonly string[]
  /** Upstream evidence the step cites (`dependsOnFactIds`; the chain signal). */
  parentEvidenceIds?: readonly string[]
  dependsOnFactIds?: readonly string[]
  dependsOnStepIds?: readonly string[]
  /** Explicit pre-stamped budget class (bypasses heuristic classification when provided). */
  budgetClass?: AssignmentBudgetClass
  /** Explicit multi-step override (race / cross-persona / BOLA). */
  multiStep?: boolean
  /** Explicit multi-hop chain override. */
  multiHopChain?: boolean
}

export interface AssignmentRunPolicy {
  baseMaxTurns: number
  /** Optional explicit wall-clock floor/hint (legacy callers/tests); live dispatch derives wall-clock directly from `maxTurns`. */
  baseWallClockMs?: number
  /** Overall run wall-clock duration in ms (scales multi-hop chain budgets proportionally). */
  runDurationMs?: number
  /** Single-step wall cap (default {@link SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS}). */
  singleStepWallClockMs?: number
  /** Explicit run-level wall-clock override (e.g. deterministic rotation tests). */
  wallClockOverrideMs?: number
}

export interface AssignmentBudgetInput {
  /** Endpoint templates the step names (see `stepMentionedRoutes`). */
  routes: readonly string[]
  /** Upstream evidence the step cites (`dependsOnFactIds`; the chain signal). */
  parentEvidenceIds: readonly string[]
  dependsOnStepIds: readonly string[]
  /** Race / cross-persona / multi-step evidence work (see `isMultiStepAssignment`). */
  multiStep?: boolean
  /** True when the step is a multi-hop `chain` or hop-continuation step (`isMultiHopChainStep`). */
  multiHopChain?: boolean
  /** Overall run wall-clock duration in ms (scales multi-hop chain budgets proportionally). */
  runDurationMs?: number
  baseMaxTurns: number
  baseWallClockMs: number
  singleStepWallClockMs?: number
}

export interface AssignmentBudget {
  kind: 'single_step' | 'chain'
  budgetClass?: AssignmentBudgetClass
  maxTurns: number
  wallClockMs: number
  /** Wall-clock settlement threshold in ms (multi-hop uses `max(wall - 25s, wall * 0.82)`). */
  wallClockSettlementMs?: number
  /** Turn at which the hard settlement nudge fires (N-2). */
  settlementTurn: number
}

/**
 * Resolve when the worker settlement nudge fires — delegates to the single authoritative
 * `wallClockSettlementMs` formula in `agent-prompts.ts` so dispatch, runner, and session
 * share one wall-clock settlement schedule.
 */
export function resolveWorkerSettlementMs(wallClockMs: number, isMultiHop: boolean): number {
  return wallClockSettlementMs(wallClockMs, isMultiHop)
}

/** Classify a step descriptor into its canonical budget tier (`single_step` | `multi_step` | `multi_hop_chain`). */
export function classifyAssignmentBudgetClass(step: AssignmentStepDescriptor): AssignmentBudgetClass {
  if (step.budgetClass) return step.budgetClass
  const parentFactIds = step.parentEvidenceIds ?? step.dependsOnFactIds ?? []
  const depStepIds = step.dependsOnStepIds ?? []
  const isMultiHop = step.multiHopChain === true
    || (step.multiHopChain !== false && isMultiHopChainStep({
      title: step.title ?? '',
      hypothesis: step.hypothesis,
      category: step.category,
      skills: step.skills,
      dependsOnFactIds: parentFactIds,
      dependsOnStepIds: depStepIds,
    }))
  if (isMultiHop) return 'multi_hop_chain'
  const isMultiStep = step.multiStep === true
    || parentFactIds.length > 0
    || depStepIds.length > 0
    || (step.multiStep !== false && isMultiStepAssignment({
      title: step.title,
      hypothesis: step.hypothesis,
      category: step.category,
      skills: step.skills,
    }))
  return isMultiStep ? 'multi_step' : 'single_step'
}

/**
 * Single pure authoritative budget resolver (Move O5 / R2-19): derives turn and wall-clock budgets
 * inside one calculator bounded by `intentLeaseMs` and run budgets so seconds-per-turn is
 * non-decreasing as `maxTurns` grows across `single_step`, `multi_step`, and `multi_hop_chain`.
 */
export function resolveAssignmentBudget(
  stepDescriptor: AssignmentStepDescriptor,
  runPolicy: AssignmentRunPolicy,
): AssignmentBudget & { budgetClass: AssignmentBudgetClass } {
  const budgetClass = classifyAssignmentBudgetClass(stepDescriptor)
  const baseTurns = Math.max(4, Math.floor(runPolicy.baseMaxTurns))
  const explicitBaseWall = typeof runPolicy.baseWallClockMs === 'number'
    && Number.isFinite(runPolicy.baseWallClockMs)
    && runPolicy.baseWallClockMs > 0
    ? Math.max(20_000, Math.round(runPolicy.baseWallClockMs))
    : undefined
  const leaseWallCeilingMs = Math.floor(intentLeaseMs * 0.85)
  const overrideWall = typeof runPolicy.wallClockOverrideMs === 'number'
    && Number.isFinite(runPolicy.wallClockOverrideMs)
    && runPolicy.wallClockOverrideMs > 0
    ? Math.max(1, Math.min(leaseWallCeilingMs, Math.floor(runPolicy.wallClockOverrideMs)))
    : undefined

  const singleCap = Math.max(
    30_000,
    Math.min(
      SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS,
      leaseWallCeilingMs,
      Math.round(runPolicy.singleStepWallClockMs ?? SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS),
    ),
  )
  // Integer ms/turn floors guarantee `wallClockMs / maxTurns` never decreases as `maxTurns` grows
  // across single_step (8..18) -> multi_step (20..34) -> multi_hop_chain (20..34).
  const singleStepMinRateMs = Math.floor(singleCap / SINGLE_STEP_ASSIGNMENT_MAX_TURNS)
  const multiStepMinRateMs = Math.max(
    Math.ceil(singleCap / SINGLE_STEP_ASSIGNMENT_MAX_TURNS),
    Math.ceil(CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS / MULTI_STEP_ASSIGNMENT_MIN_TURNS),
  )

  if (budgetClass === 'multi_hop_chain') {
    const maxTurns = Math.max(20, Math.min(34, baseTurns))
    const proportionalWall = typeof runPolicy.runDurationMs === 'number'
      && Number.isFinite(runPolicy.runDurationMs)
      && runPolicy.runDurationMs > 0
      ? Math.min(
          MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS,
          Math.max(MULTI_HOP_CHAIN_MIN_WALL_CLOCK_MS, Math.floor(runPolicy.runDurationMs * MULTI_HOP_CHAIN_WALL_CLOCK_SHARE)),
        )
      : MULTI_HOP_CHAIN_DEFAULT_WALL_CLOCK_MS
    const computedWall = Math.min(
      leaseWallCeilingMs,
      MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS,
      Math.max(proportionalWall, maxTurns * multiStepMinRateMs),
    )
    const wallClockMs = overrideWall ?? computedWall
    return {
      kind: 'chain',
      budgetClass,
      maxTurns,
      wallClockMs,
      wallClockSettlementMs: resolveWorkerSettlementMs(wallClockMs, true),
      settlementTurn: Math.max(1, maxTurns - 2),
    }
  }

  if (budgetClass === 'multi_step') {
    const parentFactIds = stepDescriptor.parentEvidenceIds ?? stepDescriptor.dependsOnFactIds ?? []
    const depStepIds = stepDescriptor.dependsOnStepIds ?? []
    const citesUpstream = parentFactIds.length > 0 || depStepIds.length > 0
    const maxTurns = citesUpstream
      ? Math.max(20, Math.min(34, baseTurns))
      : Math.max(MULTI_STEP_ASSIGNMENT_MIN_TURNS, Math.min(MULTI_STEP_ASSIGNMENT_MAX_TURNS, baseTurns))
    const turnDerivedWall = Math.max(CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS, maxTurns * multiStepMinRateMs)
    const desiredWall = explicitBaseWall !== undefined
      ? Math.max(turnDerivedWall, explicitBaseWall)
      : turnDerivedWall
    const computedWall = Math.min(leaseWallCeilingMs, CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS, desiredWall)
    const wallClockMs = overrideWall ?? computedWall
    return {
      kind: 'chain',
      budgetClass,
      maxTurns,
      wallClockMs,
      wallClockSettlementMs: resolveWorkerSettlementMs(wallClockMs, false),
      settlementTurn: Math.max(1, maxTurns - 2),
    }
  }

  const maxTurns = Math.max(8, Math.min(SINGLE_STEP_ASSIGNMENT_MAX_TURNS, baseTurns))
  const turnDerivedSingleWall = maxTurns >= SINGLE_STEP_ASSIGNMENT_MAX_TURNS
    ? singleCap
    : maxTurns * singleStepMinRateMs
  const computedSingleWall = explicitBaseWall !== undefined
    ? Math.min(singleCap, explicitBaseWall, turnDerivedSingleWall)
    : turnDerivedSingleWall
  const wallClockMs = overrideWall ?? Math.min(leaseWallCeilingMs, computedSingleWall)
  return {
    kind: 'single_step',
    budgetClass,
    maxTurns,
    wallClockMs,
    wallClockSettlementMs: resolveWorkerSettlementMs(wallClockMs, false),
    settlementTurn: Math.max(1, maxTurns - 2),
  }
}

/** Backwards-compatible wrapper over {@link resolveAssignmentBudget}. */
export function resolveWorkerWallClockMs(
  step: Pick<DispatchLaneStep, 'title' | 'hypothesis' | 'category' | 'skills' | 'dependsOnStepIds' | 'dependsOnFactIds'>,
  runDurationMs?: number,
  options: { singleStepWallClockMs?: number } = {},
): number {
  const singleCap = Math.max(
    30_000,
    Math.min(SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS, Math.round(options.singleStepWallClockMs ?? SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS)),
  )
  return resolveAssignmentBudget(
    {
      title: step.title,
      hypothesis: step.hypothesis,
      category: step.category,
      skills: step.skills,
      dependsOnFactIds: step.dependsOnFactIds,
      dependsOnStepIds: step.dependsOnStepIds,
      multiHopChain: isMultiHopChainStep(step),
      multiStep: false,
    },
    {
      baseMaxTurns: SINGLE_STEP_ASSIGNMENT_MAX_TURNS,
      baseWallClockMs: singleCap,
      runDurationMs,
      singleStepWallClockMs: singleCap,
    },
  ).wallClockMs
}

/** Backwards-compatible wrapper over {@link resolveAssignmentBudget}. */
export function planAssignmentBudget(input: AssignmentBudgetInput): AssignmentBudget {
  return resolveAssignmentBudget(
    {
      routes: input.routes,
      parentEvidenceIds: input.parentEvidenceIds,
      dependsOnStepIds: input.dependsOnStepIds,
      multiStep: input.multiStep === true,
      multiHopChain: input.multiHopChain === true,
    },
    {
      baseMaxTurns: input.baseMaxTurns,
      baseWallClockMs: input.baseWallClockMs,
      runDurationMs: input.runDurationMs,
      singleStepWallClockMs: input.singleStepWallClockMs,
    },
  )
}

/** Nearest-rank percentile (0 for an empty sample). */
export function percentile(values: readonly number[], p: number): number {
  if (!values.length) return 0
  const sorted = [...values].sort((a, b) => a - b)
  const rank = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))
  return sorted[rank]!
}

export interface TurnLatencySummary {
  samples: number
  p50: number
  p90: number
  /** Turns whose generation wall exceeded `stallMs`. */
  stallTurns: number
  stallMs: number
}

/** Run-level Phase-B throughput telemetry, mirrored into an event the scorecard can read. */
export interface AssignmentThroughputMetrics {
  reason: string
  assignmentsObserved: number
  assignmentsCompleted: number
  assignmentsPausedAtStop: number
  /** Assignment wall (dispatch → completion/stop) percentiles in ms. */
  assignmentWallP50: number
  assignmentWallP90: number
  assignmentWallSamples: number
  /** Wall p50 over assignments that reached `complete` (excludes wall-capped/failed attempts). */
  completedAssignmentWallP50: number
  completedAssignmentWallSamples: number
  /** Mean turns per observed investigation assignment. */
  turnsPerAssignment: number
  /** Turns saved by earned early exits (`agent.early_exit`) in this run. */
  earlyExitTurnsSaved: number
  providerStallTurns: number
  /** Bounded requeues triggered by the stall watchdog (max one per assignment). */
  providerStallRetries: number
  /** Times the per-turn no-token watchdog fired (28 s of silence). */
  providerStallTimeouts: number
  /** Wall estimated saved versus the previous 45–90 s generation watchdog, summed over timeouts. */
  providerStallWallSavedMs: number
  turnLatencyP50: number
  turnLatencyP90: number
  containersLaunched: number
  containersReused: number
  containerSessions: number
  coldContainerSessions: number
  idleWarmContainers: number
  warmCapacity: number
  /** `containersReused / containerSessions` (0..1); how often a session took a warm container. */
  containerReuseHitRate: number
  /** Warm pools retired because the run/tenant/credential-generation policy changed. */
  warmPoolPolicyRotations: number
  /** Clean bounded worker rotations enforced when an assignment hit its hard `wallClockMs` deadline. */
  wallClockRotations?: number
  /** Aggregated per-route proof-obligation stats forwarded from specialist sessions. */
  proofObligation?: {
    probedRoutes: number
    coveredRoutes: number
    gapRoutes: number
    demandedRoutes: number
    dischargedByGap: number
  }
  /** Aggregated coded proof-gap validation totals forwarded from specialist sessions. */
  gapValidation?: {
    accepted: number
    rejected: number
    byCode: Record<string, { accepted: number; rejected: number }>
  }
}

/** Per-turn generation latencies: p50/p90 + how many turns crossed the stall flag threshold. */
export function summarizeTurnLatencies(samples: readonly number[], stallMs = PROVIDER_STALL_TURN_MS): TurnLatencySummary {
  const clean = samples.filter(ms => Number.isFinite(ms) && ms >= 0)
  return {
    samples: clean.length,
    p50: Math.round(percentile(clean, 50)),
    p90: Math.round(percentile(clean, 90)),
    stallTurns: clean.filter(ms => ms > stallMs).length,
    stallMs,
  }
}

/**
 * Hard-stall abort threshold. With no trusted baseline (fewer than
 * {@link PROVIDER_STALL_BASELINE_TURNS} observed turns) a cold prompt may legitimately take a
 * while, so the watchdog waits the cold floor. After that it scales with the observed median, never
 * below the floor (a slow-but-progressing turn must not be killed) and never above the ceiling.
 */
export function providerStallAbortMs(medianTurnMs: number, samples = PROVIDER_STALL_BASELINE_TURNS): number {
  if (samples < PROVIDER_STALL_BASELINE_TURNS) return PROVIDER_STALL_ABORT_COLD_MS
  const scaled = Number.isFinite(medianTurnMs) && medianTurnMs > 0 ? medianTurnMs * 4 : PROVIDER_STALL_ABORT_FLOOR_MS
  return Math.min(PROVIDER_STALL_ABORT_CEILING_MS, Math.max(PROVIDER_STALL_ABORT_FLOOR_MS, Math.round(scaled)))
}

export function shouldRetryStalledAssignment(attempt: number): boolean {
  return Math.max(0, Math.floor(attempt)) < MAX_PROVIDER_STALL_RETRIES
}

/**
 * Queue drain: a paused/queued assignment whose chain step is still `running` (pause mid-flight,
 * process restart, slot reclaimed) never re-enters dispatch on its own. Reset the step to `ready`
 * and retire the dead assignment so the freed slot is used by the scheduler instead of the step
 * starving forever. Returns the number of recovered steps.
 */
export function requeueInterruptedAssignments(
  storage: Pick<Store, 'workerList' | 'listChainSteps' | 'updateWorker' | 'updateChainStep' | 'event' | 'transaction'>,
  run: Pick<Run, 'id' | 'goalRevision'>,
): number {
  const steps = storage.listChainSteps(run.id, run.goalRevision)
  const stepById = new Map(steps.map(step => [step.id, step]))
  let recovered = 0
  for (const worker of storage.workerList(run.id)) {
    if (worker.phase !== 'investigation' || !worker.stepId) continue
    if (worker.status !== 'paused' && worker.status !== 'queued') continue
    const step = stepById.get(worker.stepId)
    if (!step || (step.status !== 'running' && step.status !== 'ready')) continue
    storage.transaction(() => {
      storage.updateWorker(worker.id, {
        status: 'canceled',
        outcome: 'Requeued after interruption; slot reclaimed by the queue drain.',
        lease: null,
        leaseExpiresAt: null,
      })
      storage.updateChainStep(step.id, { status: 'ready', assignedWorkerId: null })
      storage.event(run.id, 'worker.requeued', `${step.title} requeued after pause; slot returned to the scheduler.`, {
        assignmentId: worker.id,
        stepId: step.id,
        previousStatus: worker.status,
        attempt: worker.attempt,
      })
    }, { behavior: 'immediate' })
    recovered += 1
  }
  return recovered
}

export function applyCrownJewelStepBudget<T extends { title: string; priority: number; origins: string[] }>(
  candidates: readonly T[],
  hostTiers: Record<string, HostTier>,
  existingSteps: readonly Pick<ChainStep, 'title' | 'sourceOrigins' | 'status'>[],
  maxNewSteps: number,
  options: {
    quarantinedOrigins?: ReadonlySet<string>
    maxOriginShare?: number
  } = {},
): T[] {
  if (maxNewSteps <= 0 || !candidates.length) return []
  const quarantined = options.quarantinedOrigins
  const maxOriginShare = options.maxOriginShare ?? DEFAULT_MAX_ORIGIN_SHARE
  const hasCrownJewel = Object.entries(hostTiers).some(([origin, tier]) =>
    tier === 'crown_jewel' && !quarantined?.has(origin))
  const existingTitles = new Set(existingSteps.map(s => s.title.trim().toLowerCase()))

  const isPureStatic = (origins: readonly string[]) =>
    origins.length > 0 && origins.every(o => (hostTiers[o] ?? classifyHostTier(o)) === 'low_value_static')
  const hasCrownOrigin = (origins: readonly string[]) =>
    origins.some(o => (hostTiers[o] ?? classifyHostTier(o)) === 'crown_jewel')
  const isQuarantined = (origins: readonly string[]) =>
    isStepOriginUnavailable({ origins }, quarantined)

  const staticStepsByOrigin = new Map<string, number>()
  const existingNonStaticCountsByOrigin = new Map<string, number>()
  let existingActiveSteps = 0
  let existingStaticSteps = 0
  let existingNonStaticTotal = 0
  for (const step of existingSteps) {
    if (step.status === 'canceled' || step.status === 'tainted') continue
    existingActiveSteps += 1
    if (isPureStatic(step.sourceOrigins)) {
      existingStaticSteps += 1
      for (const o of step.sourceOrigins) {
        staticStepsByOrigin.set(o, (staticStepsByOrigin.get(o) ?? 0) + 1)
      }
    } else {
      existingNonStaticTotal += 1
      const primary = step.sourceOrigins[0]
      if (primary && !quarantined?.has(primary)) {
        existingNonStaticCountsByOrigin.set(primary, (existingNonStaticCountsByOrigin.get(primary) ?? 0) + 1)
      }
    }
  }

  const normalized = candidates
    .map(step => (quarantined && quarantined.size > 0
      ? { ...step, origins: step.origins.filter(o => !quarantined.has(o)) }
      : { ...step }))
    .filter(step =>
      step.origins.length > 0
      && !isQuarantined(step.origins)
      && !existingTitles.has(step.title.trim().toLowerCase()))
    .map(step => {
      if (!hasCrownJewel) return { ...step }
      if (isPureStatic(step.origins)) {
        return { ...step, priority: Math.min(step.priority, 35) }
      }
      if (hasCrownOrigin(step.origins)) {
        return { ...step, priority: Math.min(100, Math.max(75, step.priority + 10)) }
      }
      return { ...step }
    })

  // Sort crown-jewel first, then standard, then low-value static; tie-break by priority descending
  normalized.sort((a, b) => {
    const tierA = hasCrownOrigin(a.origins) ? 0 : isPureStatic(a.origins) ? 2 : 1
    const tierB = hasCrownOrigin(b.origins) ? 0 : isPureStatic(b.origins) ? 2 : 1
    return tierA - tierB || b.priority - a.priority
  })

  // Dedupe candidate titles before fairness selection so duplicate titles cannot distort per-origin counts.
  const dedupedNormalized: T[] = []
  const seenCandidateTitles = new Set(existingTitles)
  for (const step of normalized) {
    const key = step.title.trim().toLowerCase()
    if (seenCandidateTitles.has(key)) continue
    seenCandidateTitles.add(key)
    dedupedNormalized.push(step)
  }

  if (!hasCrownJewel) {
    return enforcePerOriginFairness(dedupedNormalized, {
      limit: maxNewSteps,
      maxOriginShare,
      existingCountsByOrigin: existingNonStaticCountsByOrigin,
      existingTotal: existingNonStaticTotal,
      originOf: step => step.origins[0],
      quarantinedOrigins: quarantined,
    })
  }

  const crownOrStandardPool = dedupedNormalized.filter(s => !isPureStatic(s.origins))
  const staticPool = dedupedNormalized.filter(s => isPureStatic(s.origins))

  // Target ~80% crown-jewel/standard allocation when crown-jewel hosts are present, while enforcing
  // soft per-origin fairness (<= 50%) among multiple live non-static origins.
  const projectedTotal = existingActiveSteps + Math.min(maxNewSteps, dedupedNormalized.length)
  const maxTotalStaticSteps = Math.max(1, Math.floor(projectedTotal * 0.2))
  const crownTargetSlots = crownOrStandardPool.length > 0
    ? Math.max(1, Math.ceil(maxNewSteps * 0.8))
    : 0

  const selected = enforcePerOriginFairness(crownOrStandardPool, {
    limit: maxNewSteps,
    maxOriginShare,
    existingCountsByOrigin: existingNonStaticCountsByOrigin,
    existingTotal: existingNonStaticTotal,
    originOf: step => step.origins[0],
    quarantinedOrigins: quarantined,
  })
  const seenTitles = new Set([...existingTitles, ...selected.map(s => s.title.trim().toLowerCase())])

  let staticAdded = 0
  for (const step of staticPool) {
    if (selected.length >= maxNewSteps) break
    // Cap static marketing hosts to 1 fast step per origin and <= ~20% overall share
    if (existingStaticSteps + staticAdded >= maxTotalStaticSteps) break
    if (step.origins.some(o => (staticStepsByOrigin.get(o) ?? 0) >= 1)) continue
    // Ensure we don't crowd out reserved crown-jewel capacity
    if (crownTargetSlots > 0 && selected.length < maxNewSteps && staticAdded >= Math.max(1, maxNewSteps - crownTargetSlots) && crownOrStandardPool.length >= crownTargetSlots) {
      break
    }
    const key = step.title.trim().toLowerCase()
    if (seenTitles.has(key)) continue
    seenTitles.add(key)
    selected.push(step)
    staticAdded += 1
    for (const o of step.origins) {
      staticStepsByOrigin.set(o, (staticStepsByOrigin.get(o) ?? 0) + 1)
    }
  }

  return selected
}

function sinkCategoryAndSkills(sinkKind: string): { category: OwaspCategory; skills: string[] } {
  switch (sinkKind) {
    case 'server_action':
    case 'api_route':
      return { category: 'broken-access-control', skills: ['source-first-audit', 'bola-idor-race', 'false-positive-elimination'] }
    case 'webhook':
    case 'auth_config':
      return { category: 'auth-identity', skills: ['source-first-audit', 'false-positive-elimination'] }
    case 'outbound_fetch':
    case 'redirect':
      return { category: 'ssrf-redirects', skills: ['source-first-audit', 'oob-ssrf-browser-chain', 'false-positive-elimination'] }
    case 'postmessage_iframe':
      return { category: 'cors-client-side', skills: ['cross-host-chaining', 'oob-ssrf-browser-chain'] }
    case 'upload_storage':
      return { category: 'upload-storage', skills: ['source-first-audit', 'false-positive-elimination'] }
    case 'db_query':
      return { category: 'injection-input', skills: ['source-first-audit', 'false-positive-elimination'] }
    default:
      return { category: 'broken-access-control', skills: ['source-first-audit', 'false-positive-elimination'] }
  }
}

const CODE_AUDIT_DEFECT_SIGNAL_RE = /\b(?:missing|absent|omits?|lacks?|without|bypass(?:es|able)?|unauthenticated|unverified|untrusted|forged?|spoof(?:ed|ing)?|broken|weak|improper|unsafe|inject(?:ion|able)?|idor|bola|bfla|ssrf|csrf|xss|sqli|rce|desync|smuggl(?:ing|ed)?|asymmetry|asymmetric|mismatch|inconsistent|cross[- ]?tenant|privilege\s+escalation|escalat(?:e|ion)|unauthorized|state[- ]?machine|creator\/approver|self[- ]?approv|replay|race\s+condition|toctou|mass\s+assignment|leak(?:s|ed|ing)?|expos(?:e|es|ed|ure)|plaintext|in[- ]?log|log\s+sink|cache\s+poison|trust[- ]?boundary|secret|token|signing\s+key|hmac|jwt|credential|api[- ]?key|private[- ]?key)\b/i
const CODE_AUDIT_BOUNDARY_SINK_RE = /\b(?:cross[- ]?service|multi[- ]?service|multi[- ]?hop|downstream|upstream|outbound[- ]?fetch|async[- ]?worker|background\s+worker|queue\s+consumer|webhook|graphql|websocket|sse|stream|proxy|edge\s+gateway|internal\s+service|x-forwarded|forwarded[- ]?header|cache[- ]?key|storage\s+sink|export\s+sink|server\s+action)\b/i
const CODE_AUDIT_NON_DEFECT_SUBKINDS = new Set(['hop_checkpoint', 'chain_hop'])

/**
 * Identify non-tainted facts produced during Source-First Code Audit that describe a concrete
 * security defect, authz asymmetry, trust-boundary leak, secret/token exposure, or multi-service
 * sink — even when recorded under a general fact kind rather than `code_audit_suspect`.
 */
export function isPromotableCodeAuditFact(fact: { kind: string; summary: string; data: unknown; tainted?: boolean }, options?: { sourceMounted?: boolean }): boolean {
  if (fact.tainted || options?.sourceMounted === false || isClosedOrRefutedAuditFact(fact)) return false
  const kind = String(fact.kind)
  const data = (fact.data && typeof fact.data === 'object' ? fact.data : {}) as Record<string, unknown>
  if (data.source === 'deterministic_engine') return false
  const subkind = typeof data.subkind === 'string' ? data.subkind : ''
  if (CODE_AUDIT_NON_DEFECT_SUBKINDS.has(subkind)) return false
  if (kind === 'code_audit_suspect' || subkind === 'code_audit_suspect') return true
  if (kind === 'tech_fingerprint') return false

  const dataPieces: string[] = []
  for (const key of [
    'hypothesis', 'defect', 'vulnerability', 'authCheck', 'ownershipCheck', 'sinkKind',
    'routeOrAction', 'endpoint', 'path', 'file', 'impact', 'trustBoundary', 'asymmetry',
    'category', 'title', 'detail', 'notes', 'summary',
  ]) {
    const val = data[key]
    if (typeof val === 'string' && val.trim()) dataPieces.push(val.trim())
  }
  const combined = `${fact.summary} ${dataPieces.join(' ')}`.slice(0, 2400)
  if (CODE_AUDIT_DEFECT_SIGNAL_RE.test(combined)) return true
  if (CODE_AUDIT_BOUNDARY_SINK_RE.test(combined)) {
    const hasConcreteAnchor = Boolean(
      (typeof data.file === 'string' && data.file.trim())
      || (typeof data.routeOrAction === 'string' && data.routeOrAction.trim())
      || (typeof data.endpoint === 'string' && data.endpoint.trim())
      || (typeof data.sinkKind === 'string' && data.sinkKind.trim())
      || /\/[A-Za-z0-9_\-.:{}[\]]+\/[A-Za-z0-9_\-.:{}[\]]+/.test(combined)
      || /\b[A-Za-z0-9_-]+\.(?:ts|tsx|js|jsx|py|go|java|rb):\d+\b/.test(combined),
    )
    if (hasConcreteAnchor) return true
  }
  return false
}

/**
 * Deduplicate promotable code-audit facts, keeping explicit `code_audit_suspect` facts ahead of
 * general cross-cutting facts and collapsing duplicates by `(repo, file, line, sinkKind)`,
 * normalized endpoint+sink, or normalized summary prefix.
 */
export function dedupePromotableCodeAuditFacts<T extends { id: string; kind: string; summary: string; data: unknown }>(
  facts: readonly T[],
): T[] {
  const ordered = [...facts].sort((a, b) => {
    const aExplicit = String(a.kind) === 'code_audit_suspect' || (a.data as Record<string, unknown> | undefined)?.subkind === 'code_audit_suspect'
    const bExplicit = String(b.kind) === 'code_audit_suspect' || (b.data as Record<string, unknown> | undefined)?.subkind === 'code_audit_suspect'
    return Number(bExplicit) - Number(aExplicit)
  })
  const byLocation = dedupeCodeAuditSuspects(ordered)
  const seenKeys = new Set<string>()
  const out: T[] = []
  for (const fact of byLocation) {
    const data = (fact.data && typeof fact.data === 'object' ? fact.data : {}) as Record<string, unknown>
    const file = typeof data.file === 'string' ? data.file.trim().toLowerCase() : ''
    const line = typeof data.line === 'number' && Number.isFinite(data.line) ? String(data.line) : ''
    const sink = typeof data.sinkKind === 'string' ? data.sinkKind.trim().toLowerCase() : ''
    let key: string
    if (file) {
      // Preserve distinct source locations (matching `codeAuditSuspectLocationKey`), while collapsing
      // duplicate explicit suspects and plain notes that cite the exact same file:line:sink.
      key = `loc:${file}:${line}:${sink}`
    } else {
      const endpoint = typeof data.endpoint === 'string' && data.endpoint.trim()
        ? normalizeEndpointTemplate(data.endpoint.trim())
        : typeof data.routeOrAction === 'string' && data.routeOrAction.trim()
          ? normalizeEndpointTemplate(data.routeOrAction.trim())
          : ''
      const summaryKey = fact.summary.trim().toLowerCase().replace(/\s+/g, ' ').slice(0, 96)
      key = endpoint && sink
        ? `ep:${endpoint}:${sink}`
        : summaryKey
          ? `sum:${summaryKey}`
          : `id:${fact.id}`
    }
    if (seenKeys.has(key)) continue
    seenKeys.add(key)
    out.push(fact)
  }
  return out
}

function inferSinkKindFromFactText(text: string): string {
  const lower = text.toLowerCase()
  if (/\bwebhook\b|hmac|x-signature|x-hub-signature/.test(lower)) return 'webhook'
  if (/\boutbound[- ]?fetch\b|\bssrf\b|internal\s+service|proxy|redirect/.test(lower)) return 'outbound_fetch'
  if (/\bjwt\b|\boauth\b|\boidc\b|signing\s+key|auth[-_ ]?config|token\s+(?:mint|forg|leak|expos)/.test(lower)) return 'auth_config'
  if (/\bupload\b|\bstorage\b|\bbucket\b|\bexport\b/.test(lower)) return 'upload_storage'
  if (/\bsql\b|db[._]query|raw\s+query|injection/.test(lower)) return 'db_query'
  return 'api_route'
}

type CodeAuditChainRole =
  | 'outbound_fetch' | 'signing_webhook' | 'info_disclosure' | 'auth_session' | 'privileged_mutation'
  | 'async_worker' | 'cache_permission' | 'request_parsing'

interface NormalizedCodeAuditSuspect {
  fact: Fact
  serviceScope: string
  sinkKind: string
  roles: ReadonlySet<CodeAuditChainRole>
  asset: Run['candidates'][number]
  explicitSuspect: boolean
  routeOrAction: string
  endpointHint: string
  fileLoc: string
  hypothesisBody: string
  authCheck: string
  ownershipCheck: string
  explicitCategory: string
  mappedSkills: string[]
  isCrown: boolean
  missingAuthOrOwner: boolean
  host: string
}

const CODE_AUDIT_SIBLING_BLOCK_MAX_CHARS = 680

function inferServiceScopeFromSuspect(fileLoc: string, endpointHint: string, origin: string): string {
  const cleanFile = fileLoc.replace(/:\d+$/, '').replace(/^\/+/, '')
  if (cleanFile) {
    const parts = cleanFile.split('/').filter(Boolean)
    if (parts.length >= 2 && /^(?:services|apps|packages|microservices|workers|modules|src)$/i.test(parts[0]!)) {
      return `${parts[0]!.toLowerCase()}/${parts[1]!.toLowerCase()}`
    }
    if (parts.length >= 2) return parts[0]!.toLowerCase()
  }
  const routeSeg = endpointHint.replace(/^[A-Z]+\s+/, '').split('/').filter(Boolean)[0]
  const host = (() => {
    try { return new URL(origin).hostname.toLowerCase() } catch { return origin.toLowerCase() }
  })()
  return routeSeg ? `${host}/${routeSeg.toLowerCase()}` : host
}

function classifyCodeAuditChainRoles(input: {
  sinkKind: string
  text: string
}): ReadonlySet<CodeAuditChainRole> {
  const roles = new Set<CodeAuditChainRole>()
  const sink = input.sinkKind.toLowerCase()
  const lower = input.text.toLowerCase()

  if (
    sink === 'outbound_fetch'
    || sink === 'redirect'
    || /\b(?:outbound[- ]?fetch|ssrf|url[- ]?fetch|render(?:er)?|headless|pdf|open\s+redirect|redirect\s+to|edge\s+proxy|reverse\s+proxy|follows?\s+redirects?)\b/.test(lower)
  ) {
    roles.add('outbound_fetch')
  }
  if (
    sink === 'webhook'
    || /\b(?:webhook|hmac|x-signature|x-hub-signature|signature\s+verif|signing[- ]?key|signing[- ]?secret|signing[- ]?material|jwt\s+(?:sign|forg|mint)|jwks|hs256|rs256)\b/.test(lower)
  ) {
    roles.add('signing_webhook')
  }
  if (
    /\b(?:leak(?:s|ed|ing)?|expos(?:e|es|ed|ure)|disclos(?:e|es|ed|ure)|plaintext|in[- ]?log|log\s+sink|debug\s+endpoint|diagnostic|directory(?:\s+(?:listing|leak|expos|lookup|endpoint))?|member\s+list|user\s+lookup|enumerat(?:e|ion)|cache[- ]?key|cache\s+(?:deception|poison))\b/.test(lower)
  ) {
    roles.add('info_disclosure')
  }
  if (
    sink === 'auth_config'
    || /\b(?:session|jwt|oauth|oidc|sso|saml|invite|magic[- ]?link|impersonat|x-forwarded|forwarded[- ]?(?:role|user|identity|header)|trust[- ]?boundary|role[- ]?grant|roles\/grant|identity|token\s+(?:mint|forg|exchange|leak|expos)|revok(?:e|ed|ation)|cookie\s+scope)\b/.test(lower)
  ) {
    roles.add('auth_session')
  }
  if (
    sink === 'upload_storage'
    || sink === 'db_query'
    || /\b(?:transfer|payout|approve|self[- ]?approv|ledger|refund|credit|debit|billing|admin|roles\/grant|export|download|batch|delete|mutat(?:e|ion)|write|state[- ]?(?:machine|change)|creator\/approver|mass\s+assignment|cross[- ]?tenant|bola|bfla|idor|escalat(?:e|ion)|missing\s+authz?)\b/.test(lower)
  ) {
    roles.add('privileged_mutation')
  }
  if (
    /\b(?:async[- ]?worker|background\s+worker|queue|job|export|download|deliver|render(?:er)?|webhook|sse|stream|poll|callback)\b/.test(lower)
  ) {
    roles.add('async_worker')
  }
  if (
    /\b(?:cache[- ]?key|permission[- ]?cache|rbac[- ]?cache|policy[- ]?cache|tenant(?:less)?[- ]?cache|shared[- ]?cache|cache[- ]?(?:prime|priming|poison|deception|bleed)|edge[- ]?cache)\b/.test(lower)
  ) {
    roles.add('cache_permission')
  }
  if (
    /\b(?:request[- ]?pars(?:e|er|ing)|parser[- ]?differential|smuggl(?:e|ing)|desync|path[- ]?normaliz|url[- ]?normaliz|duplicate[- ]?(?:key|param|header)|content[- ]?type\s+(?:mismatch|confusion)|parameter\s+pollution|header\s+override|multipart\s+pars|json\s+pars)\b/.test(lower)
  ) {
    roles.add('request_parsing')
  }
  return roles
}

function compactSuspectCue(text: string, maxLen = 78): string {
  const cleaned = text.replace(/\s+/g, ' ').trim()
  return cleaned.length <= maxLen ? cleaned : `${cleaned.slice(0, maxLen - 1).trimEnd()}…`
}

function selectCrossServiceSiblingLeads(
  anchor: Pick<NormalizedCodeAuditSuspect, 'serviceScope' | 'sinkKind' | 'fileLoc' | 'roles'>,
  pool: readonly NormalizedCodeAuditSuspect[],
  excludeFactIds: ReadonlySet<string>,
  maxSiblings = MAX_CODE_AUDIT_SIBLING_LEADS,
): NormalizedCodeAuditSuspect[] {
  const scored = pool
    .filter(item => !excludeFactIds.has(item.fact.id))
    .map((item, idx) => {
      let score = 0
      if (item.serviceScope !== anchor.serviceScope) score += 4
      if (item.sinkKind !== anchor.sinkKind) score += 3
      if (item.fileLoc && item.fileLoc !== anchor.fileLoc) score += 2
      for (const role of item.roles) {
        if (!anchor.roles.has(role)) {
          score += 2
          break
        }
      }
      if (item.explicitSuspect) score += 1
      return { item, score, idx }
    })
    .sort((a, b) => (b.score - a.score) || (a.idx - b.idx))
  return scored.slice(0, maxSiblings).map(entry => entry.item)
}

function formatCrossServiceSiblingLeadsBlock(siblings: readonly NormalizedCodeAuditSuspect[]): string {
  if (!siblings.length) return ''
  const prefix = 'Cross-Service Sibling Leads (chain across these if composable): '
  const parts: string[] = []
  let totalLen = prefix.length
  for (let i = 0; i < siblings.length; i += 1) {
    const sib = siblings[i]!
    const label = sib.endpointHint || sib.routeOrAction || compactSuspectCue(sib.fact.summary, 48)
    const loc = sib.fileLoc || sib.host
    const cue = compactSuspectCue(sib.fact.summary, 68)
    const entry = `[S${i + 1}] ${label} (${loc}, sink=${sib.sinkKind}): ${cue}`
    const sepLen = parts.length ? 3 : 0
    if (totalLen + sepLen + entry.length > CODE_AUDIT_SIBLING_BLOCK_MAX_CHARS) {
      if (!parts.length) {
        parts.push(entry.slice(0, Math.max(48, CODE_AUDIT_SIBLING_BLOCK_MAX_CHARS - prefix.length)))
      }
      break
    }
    parts.push(entry)
    totalLen += sepLen + entry.length
  }
  return parts.length ? `${prefix}${parts.join(' | ')}` : ''
}

interface PlannedCodeAuditSuspect { item: NormalizedCodeAuditSuspect; title: string; priority: number; declaredHops: number; index: number }

/**
 * Recall Lever 1: priority-ranked conversion plan over every eligible audit suspect. A suspect is
 * converted once a step cites it as its primary dependency (sibling-lead mentions do not count), so
 * overflow suspects stay queued until promoted. Empty once the hard chain-step ceiling is reached.
 */
function planCodeAuditSuspectConversion(storage: Store, run: Run, suspects: readonly Fact[], hostTiers?: Record<string, HostTier>, options?: { sourceMounted?: boolean }): { planned: PlannedCodeAuditSuspect[]; normalized: NormalizedCodeAuditSuspect[]; totalSteps: number } {
  if (options?.sourceMounted === false) return { planned: [], normalized: [], totalSteps: storage.listChainSteps(run.id, run.goalRevision).length }
  const approvedOrigins = new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin))
  const existingSteps = storage.listChainSteps(run.id, run.goalRevision)
  const existingTitles = new Set(existingSteps.map(s => s.title.trim().toLowerCase()))
  const coveredFactIds = new Set(existingSteps.flatMap(s => s.dependsOnFactIds.slice(0, 1)))
  const text = (value: unknown): string => (typeof value === 'string' && value.trim() ? value.trim() : '')

  const normalized: NormalizedCodeAuditSuspect[] = []
  for (const fact of dedupePromotableCodeAuditFacts(suspects.filter(f => isPromotableCodeAuditFact(f, options)))) {
    const asset = !fact.tainted && approvedOrigins.has(fact.origin) ? run.candidates.find(c => c.origin === fact.origin && run.approved.includes(c.id)) : undefined
    if (!asset) continue
    const data = fact.data as Partial<CodeAuditSuspectData> & Record<string, unknown>
    const routeOrAction = text(data.routeOrAction)
    const endpointHint = text(data.endpoint) || routeOrAction || templatesMentionedInText(fact.summary)[0] || ''
    const fileLoc = text(data.file) ? `${text(data.file)}${typeof data.line === 'number' ? `:${data.line}` : ''}` : ''
    const hypothesisBody = text(data.hypothesis) || fact.summary
    const sinkKind = text(data.sinkKind) || inferSinkKindFromFactText(`${fact.summary} ${hypothesisBody} ${endpointHint}`)
    const authCheck = typeof data.authCheck === 'string' ? data.authCheck : 'unknown'
    const ownershipCheck = typeof data.ownershipCheck === 'string' ? data.ownershipCheck : 'unknown'
    const mapped = sinkCategoryAndSkills(sinkKind)
    normalized.push({
      fact, asset, routeOrAction, endpointHint, fileLoc, hypothesisBody, sinkKind, authCheck, ownershipCheck,
      explicitSuspect: String(fact.kind) === 'code_audit_suspect' || data.subkind === 'code_audit_suspect',
      explicitCategory: text(data.category) || mapped.category, mappedSkills: mapped.skills, host: new URL(fact.origin).hostname,
      isCrown: (hostTiers?.[fact.origin] ?? classifyHostTier(fact.origin)) === 'crown_jewel',
      missingAuthOrOwner: /missing|none|weak|bypass|absent|unverified|no |asymmetry|leak|expos|untrusted|forged|spoof/i.test(`${authCheck} ${ownershipCheck} ${fact.summary}`),
      serviceScope: inferServiceScopeFromSuspect(fileLoc, endpointHint, fact.origin),
      roles: classifyCodeAuditChainRoles({ sinkKind, text: `${fact.summary} ${hypothesisBody} ${endpointHint} ${fileLoc}` }),
    })
  }

  if (existingSteps.length >= hardChainStepsCeiling) return { planned: [], normalized, totalSteps: existingSteps.length }
  // Deterministic tie-break independent of the listing source: oldest suspect first, then fact id.
  const recordOrder = new Map([...normalized].sort((a, b) => a.fact.createdAt - b.fact.createdAt || (a.fact.id < b.fact.id ? -1 : a.fact.id > b.fact.id ? 1 : 0))
    .map((item, index) => [item.fact.id, index]))
  const planned: PlannedCodeAuditSuspect[] = []
  for (const item of normalized) {
    const title = `Source audit verify · ${item.routeOrAction ? item.routeOrAction.slice(0, 90) : item.fact.summary.slice(0, 80)} (${item.host})`
    if (coveredFactIds.has(item.fact.id) || existingTitles.has(title.toLowerCase())) continue
    existingTitles.add(title.toLowerCase())
    const declaredHops = parseDeclaredChainHops(`${item.fact.summary} ${item.hypothesisBody}`).reduce((max, h) => Math.max(max, h.hop), 0)
    planned.push({ item, title, priority: item.missingAuthOrOwner ? (item.isCrown ? 96 : 92) : (item.isCrown ? 90 : 85), declaredHops, index: recordOrder.get(item.fact.id) ?? 0 })
  }
  return { planned: rankSuspectsByPriority(planned), normalized, totalSteps: existingSteps.length }
}

/** Ranked eligible audit suspects not yet converted into chain steps (the deferred suspect queue). */
export function planDeferredCodeAuditSuspects(storage: Store, run: Run, suspects: readonly Fact[], hostTiers?: Record<string, HostTier>): Fact[] {
  return planCodeAuditSuspectConversion(storage, run, suspects, hostTiers).planned.map(p => p.item.fact)
}

/** Wave-1 overflow beyond the cap is queued in priority order (never dropped); returns the carried queue. */
export function queueDeferredCodeAuditSuspects(storage: Store, run: Run, suspects: readonly Fact[], hostTiers: Record<string, HostTier>, assignmentId: string): Fact[] {
  const deferred = planDeferredCodeAuditSuspects(storage, run, suspects, hostTiers)
  if (deferred.length) storage.event(run.id, 'code_audit.suspects_deferred', `Queued ${deferred.length} overflow audit suspect(s) beyond the Wave-1 cap for priority-ordered promotion.`, { assignmentId, deferredCount: deferred.length, factIds: deferred.slice(0, 50).map(f => f.id) })
  return deferred
}

/** Durable deferred-suspect pool: every untainted open audit suspect plus carried Wave-1 overflow (white-box only). */
export function deferredCodeAuditSuspectPool(storage: Store, run: Pick<Run, 'id' | 'projectId'>, carried: readonly Fact[] = [], options?: { sourceMounted?: boolean }): Fact[] {
  if (!hasActiveSourceAuditContext(storage, run, options?.sourceMounted)) return []
  const explicit = collectAllPages((offset, limit) => storage.listFacts(run.id, { includeTainted: false, kind: 'code_audit_suspect', limit, offset })).filter(f => isPromotableCodeAuditFact(f, { sourceMounted: true }))
  return dedupePromotableCodeAuditFacts([...explicit, ...carried.filter(f => isPromotableCodeAuditFact(f, { sourceMounted: true }) && !explicit.some(e => e.id === f.id))])
}

/** Promote deferred audit suspects in white-box; in grey-box, cap spin/HRC flood, escalate minted caps & run stalled-planner fallback. */
export function promoteDeferredCodeAuditSuspects(storage: Store, run: Run, input: { activeAssignments: number; carried?: readonly Fact[]; configuredConcurrency?: number; sourceMounted?: boolean; noLlm?: boolean; hasLlmProfile?: boolean; maxDurationMs?: number; nowMs?: number }): ChainStep[] {
  const conc = input.configuredConcurrency ?? Math.max(1, Math.min(maxWorkerConcurrency, run.workerConcurrency || defaultWorkerConcurrency))
  if (!hasActiveSourceAuditContext(storage, run, input.sourceMounted)) {
    return maintainGreyBoxDispatchQueue(storage, run, { concurrency: conc, activeAssignments: input.activeAssignments, sourceMounted: false, noLlm: input.noLlm, hasLlmProfile: input.hasLlmProfile, maxDurationMs: input.maxDurationMs, nowMs: input.nowMs })
  }
  const freeSlots = Math.min(CODE_AUDIT_WAVE1_MAX_STEPS, conc - input.activeAssignments - storage.listChainSteps(run.id, run.goalRevision).filter(s => s.status === 'ready').length)
  const pool = freeSlots > 0 ? deferredCodeAuditSuspectPool(storage, run, input.carried, { sourceMounted: true }) : []
  if (!pool.length) return []
  const hostTiers = computeHostTiers(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin), storage.latestThreatModel(run.id, run.goalRevision)?.entries)
  const promoted = convertCodeAuditSuspectsToChainSteps(storage, run, pool, hostTiers, { maxSteps: freeSlots, promoteMultiHop: true, sourceMounted: true })
  if (promoted.length) storage.event(run.id, 'code_audit.deferred_promoted', `Promoted ${promoted.length} deferred audit suspect(s) into chain steps.`, { stepIds: promoted.map(s => s.id) })
  return promoted
}

/** Lever 1 stop hold: open chain hypotheses and (unless `carried` is null) deferred suspects, within run bounds. */
export function openChainHoldForRun(storage: Store, run: Run, opts: { maxDurationMs: number; carried: readonly Fact[] | null }): OpenChainHoldDecision {
  const deferred = opts.carried ? planDeferredCodeAuditSuspects(storage, run, deferredCodeAuditSuspectPool(storage, run, opts.carried)).length : 0
  return evaluateOpenChainHold({ openChainCount: collectOpenChainHypotheses(storage, run).filter(c => c.converted && !c.exhausted).length, deferredSuspectCount: deferred,
    elapsedMs: Date.now() - run.createdAt, maxDurationMs: opts.maxDurationMs, budgetUsdSpent: run.spentUsd, budgetUsdLimit: run.budgetUsd, requestsSpent: run.spentRequests, requestBudget: run.budgetRequests })
}

export function convertCodeAuditSuspectsToChainSteps(
  storage: Store, run: Run, suspects: readonly Fact[], hostTiers?: Record<string, HostTier>, options: { maxSteps?: number; promoteMultiHop?: boolean; sourceMounted?: boolean } = {},
): ChainStep[] {
  const { planned, normalized, totalSteps: existingCount } = planCodeAuditSuspectConversion(storage, run, suspects, hostTiers, { sourceMounted: options.sourceMounted })
  const created: ChainStep[] = []
  let totalSteps = existingCount
  const maxSteps = options.maxSteps !== undefined ? Math.max(0, Math.floor(options.maxSteps)) : Number.POSITIVE_INFINITY
  const promoteMultiHop = options.promoteMultiHop === true

  // Emit priority-ordered targeted steps up to the cap (overflow stays in the deferred queue),
  // enriching each multi-hop step with a compact Cross-Service Sibling Leads block + sibling deps.
  for (const { item, title, priority } of planned) {
    if (created.length >= maxSteps || totalSteps >= hardChainStepsCeiling) break

    const specialistProfile = routeStepToSpecialist({
      title: `${item.fact.summary} ${title}`, hypothesis: item.hypothesisBody, category: item.explicitCategory,
      skills: item.mappedSkills, endpoint: item.endpointHint, sinkKind: item.sinkKind,
    })
    const stepSkills = promoteMultiHop ? [...new Set([...item.mappedSkills, 'multihop-chains', 'chain-primitives'])] : item.mappedSkills
    const siblings = promoteMultiHop ? selectCrossServiceSiblingLeads(item, normalized, new Set([item.fact.id]), MAX_CODE_AUDIT_SIBLING_LEADS) : []
    const siblingBlock = promoteMultiHop ? formatCrossServiceSiblingLeadsBlock(siblings) : ''
    const dependsOnFactIds = promoteMultiHop ? [item.fact.id, ...siblings.map(s => s.fact.id)] : [item.fact.id]
    const hypothesisParts = [
      `Source-First Code Audit suspect${item.fileLoc ? ` at ${item.fileLoc}` : ''}${item.endpointHint ? ` targeting ${item.endpointHint}` : ''}.`,
      `Auth check: ${item.authCheck}; Ownership check: ${item.ownershipCheck}; Sink: ${item.sinkKind}.`,
      item.hypothesisBody,
      promoteMultiHop
        ? 'Verify ALL stages in ONE cohesive kovo_verify script from ONE starting low-privilege persona (never use a target-tenant persona on the probe arm): run clean denied control BEFORE Stage 1, seal intermediate handles/tokens/keys with ctx.seal_capability, chain across sibling services (using ctx.hmac_sign/ctx.jwt_sign/ctx.await_async/ctx.prove_race_burst as needed), and confirm the full DAG via ctx.prove_composite (Mode A fresh_clean_replay) — never stop at an intermediate info-disclosure, job creation, cache prime, or token/link stub.'
        : 'Verify live reachability via kovo_verify with a negative control + differential probe (and cross-persona BOLA check if Tier >= 2).',
    ]
    if (siblingBlock) hypothesisParts.push(siblingBlock)
    const step = storage.addChainStep(run, {
      title, hypothesis: hypothesisParts.join(' '), category: item.explicitCategory, priority, targetAssetIds: [item.asset.id],
      skills: stepSkills, dependsOnFactIds, sourceOrigins: [item.fact.origin], specialistProfile,
    })
    created.push(step)
    totalSteps += 1
  }

  return created
}

export interface BolaConsumerVariant {
  method: 'GET' | 'PUT' | 'PATCH' | 'DELETE'
  endpoint: string
  /** Reversible write variants are benign; DELETE is only replayable at Tier 3 / local-lab. */
  destructive: boolean
  requiresTier: 1 | 2 | 3
}

export interface BolaTestQueueItem extends PersonaResourceQueueItem {
  resourceKey: string
  variants: BolaConsumerVariant[]
  source: 'fact' | 'sample'
}

/**
 * Instantiate consumer item endpoints (`GET/PUT/PATCH/DELETE /…/:resourceId`) from a producer path.
 * Observed concrete item URLs are preserved; collection URLs get the harvested id appended.
 */
export function instantiateConsumerEndpoints(
  endpoint: string,
  resourceId: string,
  method = 'GET',
): BolaConsumerVariant[] {
  const bare = (endpoint.split('?')[0] || '/').replace(/\/+$/, '') || '/'
  let itemEndpoint = bare
  const last = bare.split('/').filter(Boolean).at(-1) ?? ''
  if (!/:[A-Za-z_][A-Za-z0-9_-]*|\{[A-Za-z0-9_-]+\}|\[[A-Za-z0-9_-]+\]/.test(bare)) {
    if (!isOpaqueResourceId(last)) {
      itemEndpoint = `${bare === '/' ? '' : bare}/${encodeURIComponent(resourceId)}`
    }
  } else {
    itemEndpoint = bare.replace(
      /:[A-Za-z_][A-Za-z0-9_-]*|\{[A-Za-z0-9_-]+\}|\[[A-Za-z0-9_-]+\]/,
      encodeURIComponent(resourceId),
    )
  }
  const itemTemplate = normalizeEndpointTemplate(itemEndpoint)
  const hasPlaceholder = /:[A-Za-z_][A-Za-z0-9_-]*/.test(itemTemplate)
  const concrete = hasPlaceholder
    ? itemTemplate.replace(/:[A-Za-z_][A-Za-z0-9_-]*/, encodeURIComponent(resourceId))
    : itemEndpoint
  const methods: Array<BolaConsumerVariant['method']> = ['GET', 'PUT', 'PATCH', 'DELETE']
  const variants = methods.map(variant => ({
    method: variant,
    endpoint: concrete,
    destructive: variant === 'DELETE',
    requiresTier: (variant === 'DELETE' ? 3 : variant === 'GET' ? 2 : 2) as 1 | 2 | 3,
  }))
  // Keep the original method first so existing single-method consumers remain deterministic.
  const requested = method.toUpperCase()
  return variants.sort((a, b) => Number(b.method === requested) - Number(a.method === requested))
}

function testPersonasForOwner(ownerPersona: string, origin: string, personas: readonly { handle: string; roleLabel?: string; tenantRef?: string | null; privilege?: string | null; configIndex?: number; originAllowlist: readonly string[] }[], endpoint = '', method = 'GET'): string[] {
  const isSearchGet = method.toUpperCase() === 'GET' && /\/(?:search|query|find|filter|facets?|lookup|suggest|index|discover)(?:\/|\?|$)/i.test(endpoint)
  const ranked = personas.flatMap((p, idx) => {
    if (!p.originAllowlist.includes(origin) || (ownerPersona !== 'anonymous' && p.handle === ownerPersona)) return []
    const cls = classifyPersonaPrivilege({ handle: p.handle, roleLabel: p.roleLabel, tenantRef: p.tenantRef, privilege: p.privilege })
    if (cls.elevated || cls.revokedStale) return []
    const rank = /^(?:anon|anonymous|unauthenticated|outsider)$/i.test(p.handle.trim()) ? 0 : cls.rank
    return [{ handle: p.handle, multi: Number(cls.multiTenant || cls.tenants.length >= 2), rank, configIndex: typeof p.configIndex === 'number' && Number.isFinite(p.configIndex) ? p.configIndex : idx }]
  })
  const pool = isSearchGet && ranked.some(r => r.multi === 0) ? ranked.filter(r => r.multi === 0) : ranked
  if (ownerPersona !== 'anonymous' && !pool.some(r => r.handle === 'anonymous')) pool.push({ handle: 'anonymous', multi: 0, rank: 0, configIndex: personas.length })
  return [...new Set(pool.sort((a, b) => (a.multi - b.multi) || (a.rank - b.rank) || (a.configIndex - b.configIndex)).map(r => r.handle))]
}

export function buildBolaTestQueue(
  facts: readonly Fact[],
  personas: readonly { handle: string; roleLabel?: string; tenantRef?: string | null; privilege?: string | null; configIndex?: number; originAllowlist: readonly string[] }[],
  approvedOrigins: ReadonlySet<string>,
  samples: readonly ResourceSampleRow[] = [],
): BolaTestQueueItem[] {
  if (personas.length < 2) return []
  const queue: BolaTestQueueItem[] = []
  const seen = new Set<string>()
  const perTypeCount = new Map<string, number>()
  const perTypeBudget = 8
  const overallBudget = 80
  const enqueue = (item: Omit<BolaTestQueueItem, 'variants' | 'testAsPersonas'>) => {
    if (queue.length >= overallBudget) return
    const key = `${item.origin}|${item.ownerPersona}|${item.endpoint}|${item.resourceId}|${item.method ?? 'GET'}`
    if (seen.has(key)) return
    const typeKey = `${item.origin}|${item.resourceKey}`
    const used = perTypeCount.get(typeKey) ?? 0
    if (used >= perTypeBudget) return
    if (!item.resourceId || item.resourceId === '[redacted]') return
    const testAsPersonas = testPersonasForOwner(item.ownerPersona, item.origin, personas, item.endpoint, item.method ?? 'GET')
    if (!testAsPersonas.length) return
    seen.add(key); perTypeCount.set(typeKey, used + 1)
    queue.push({
      ...item, testAsPersonas,
      variants: instantiateConsumerEndpoints(item.endpoint, item.resourceId, item.method ?? 'GET'),
    })
  }

  for (const fact of facts) {
    if (fact.tainted || !approvedOrigins.has(fact.origin)) continue
    const subkind = typeof fact.data?.subkind === 'string' ? fact.data.subkind : ''
    if (subkind !== 'persona_resource' && fact.kind !== 'object_ref') continue

    const data = fact.data ?? {}
    const ownerPersona = typeof data.ownerPersona === 'string' ? data.ownerPersona
      : typeof data.persona === 'string' ? data.persona
        : typeof data.personaHandle === 'string' ? data.personaHandle : ''
    const resourceId = typeof data.resourceId === 'string' ? data.resourceId
      : typeof data.id === 'string' ? data.id
        : typeof data.resourceId === 'number' ? String(data.resourceId) : ''
    const endpoint = typeof data.endpoint === 'string' ? data.endpoint
      : typeof data.path === 'string' ? data.path
        : typeof data.pathAndQuery === 'string' ? data.pathAndQuery : ''
    if (!ownerPersona || !resourceId || !endpoint) continue
    const method = typeof data.method === 'string' ? data.method.toUpperCase() : 'GET'
    const resourceKey = typeof data.field === 'string' ? data.field.replace(/^path:/, '') : 'id'
    enqueue({
      factId: fact.id,
      origin: fact.origin,
      ownerPersona,
      resourceKey,
      resourceId,
      endpoint,
      method,
      summary: fact.summary,
      source: 'fact',
    })
  }

  for (const sample of samples) {
    if (!approvedOrigins.has(sample.origin)) continue
    enqueue({
      origin: sample.origin,
      ownerPersona: sample.ownerPersona,
      resourceKey: sample.resourceKey,
      resourceId: sample.resourceId,
      endpoint: sample.endpoint,
      method: sample.method,
      summary: `${sample.authenticated ? 'Authenticated' : 'Unauthenticated'} sample ${sample.resourceKey}=${sample.resourceId} observed at ${sample.method} ${sample.endpoint}.`,
      source: 'sample',
    })
  }

  // Prioritize authenticated owners and higher-risk item routes deterministically.
  return queue.sort((a, b) =>
    Number(b.ownerPersona !== 'anonymous') - Number(a.ownerPersona !== 'anonymous') ||
    Number(/:(?:id|uuid)|[0-9]{1,}/i.test(b.endpoint)) - Number(/:(?:id|uuid)|[0-9]{1,}/i.test(a.endpoint)) ||
    a.resourceKey.localeCompare(b.resourceKey),
  ).slice(0, overallBudget)
}

const DET_LEAD_CATEGORY_MAP: Record<string, string> = {
  authz_matrix: 'broken-access-control', graphql_audit: 'broken-access-control',
  sqli_boolean: 'injection', sqli_time_diff: 'injection', sql_boolean_diff: 'injection', sql_time_diff: 'injection', ssti_math: 'injection',
  xss_context: 'xss', stored_xss: 'xss', ssrf_canary: 'ssrf', xxe_canary: 'xxe',
  command_injection: 'command-injection', path_traversal_benign: 'path-traversal',
  workflow_invariant: 'business-logic', open_redirect_differential: 'open-redirect',
  csrf_state_change: 'csrf', mass_assignment: 'mass-assignment', cache_poison_deception: 'misconfig-exposure',
}

export function detLeadCategory(probeClass: string): string {
  return DET_LEAD_CATEGORY_MAP[probeClass] ?? 'misconfig-exposure'
}

const CONFIRMED_CATEGORY_FAMILY_RULES: ReadonlyArray<[RegExp, string]> = [
  [/access-control|authz|bola|bfla|idor/, 'authz'], [/injection/, 'sqli'], [/xss/, 'xss'],
  [/ssrf/, 'ssrf'], [/xxe/, 'xxe'], [/traversal/, 'traversal'], [/redirect/, 'redirect'],
  [/mass|overpost/, 'mass_assign'], [/csrf/, 'csrf'], [/logic|business/, 'logic'],
  [/disclos|exposure/, 'disclosure'], [/cmdi|command/, 'cmdi'],
]

/** v6 Phase 1: map a persisted finding category onto the engine family namespace. */
export function confirmedCategoryFamily(category: string): string {
  const raw = category.toLowerCase()
  return CONFIRMED_CATEGORY_FAMILY_RULES.find(([re]) => re.test(raw))?.[1] ?? intentFamily(category)
}

const DET_LEAD_SKILL_MAP: Record<string, string> = {
  authz_matrix: 'bola-idor-race', graphql_audit: 'bola-idor-race',
  sqli_boolean: 'injection-sqli-nosqli', sqli_time_diff: 'injection-sqli-nosqli',
  sql_boolean_diff: 'injection-sqli-nosqli', sql_time_diff: 'injection-sqli-nosqli',
  ssrf_canary: 'oob-ssrf-browser-chain', xss_context: 'client-side-xss-postmessage',
  stored_xss: 'client-side-xss-postmessage', workflow_invariant: 'business-logic-chains',
}

/** v6 Phase 1: the skills a det_lead upgrade assignment should pre-inject. */
export function detLeadSkills(probeClass: string): string[] {
  const primary = DET_LEAD_SKILL_MAP[probeClass]
  return primary ? [primary, 'false-positive-elimination'] : ['false-positive-elimination']
}

// ============================================================================
// Unified per-run orchestration state (Move O5: replaces 40+ parallel Maps/Sets)
// ============================================================================

export interface RunPlannerErrorState {
  goalRevision: number
  consecutiveErrors: number
  backoffUntil: number
  breakerTripped: boolean
}

export interface RunAgenticLaneJob {
  controller: AbortController
  promise: Promise<void>
  key: string
  assignmentId: string
  allowThreatModelPhase?: boolean
}

export interface RunProofObligationCounts {
  probedRoutes: number
  coveredRoutes: number
  gapRoutes: number
  demandedRoutes: number
  dischargedByGap: number
}

export interface RunGapValidationCounts {
  accepted: number
  rejected: number
  byCode: Record<string, { accepted: number; rejected: number }>
}

export interface RunOobDrainSummary {
  oobDrainMs: number
  promotedLate: number
  remaining: number
}

/**
 * Single cohesive per-run orchestration record (Move O5) consolidating planner, lane, auth, lab,
 * telemetry, staging, and frontier bookkeeping so run disposal reclaims every field atomically.
 */
export interface RunOrchestrationState {
  readonly runId: string
  // Coordinator & planner lifecycle
  coordinatorTask?: ExecCoordinatorTask
  threatModelingTask?: ExecCoordinatorTask
  plannerTask?: ExecCoordinatorTask
  plannerTimerCancel?: () => void
  plannerDirty: boolean
  plannerDoneRound?: number
  plannerErrorState?: RunPlannerErrorState
  dryStreakObserved?: number
  /** Wave-1 overflow audit suspects awaiting promotion (Recall Lever 1 deferred suspect queue). */
  deferredAuditSuspects?: Fact[]
  dispatchFunnel?: DispatchFunnelCounts
  strandedReadyEvents?: number
  reinvestigationGuard?: ReinvestigationGuard
  plannerEmptyRounds?: number
  plannerDryRounds?: number
  plannerCompletedAtLastRound?: number
  plannerEvidenceFrontier?: { confirmed: number; primitives: number }
  frontierController?: FrontierWaveController
  frontierDispatcher?: FrontierDispatcher
  invariantsSeeded: boolean
  wave1InvariantChainsPromoted: boolean
  plannerSeenCausalEdges?: Set<string>
  quarantinedOrigins?: Map<string, QuarantinedOriginRecord>
  repoOriginMappings?: ServiceOriginMapping[]
  stepIds?: Set<string>
  runLifecycleUnsub?: () => void
  // Auth / lab / floor / vault / trace
  recordedPersonaResources?: Set<string>
  runAuthStarted?: string
  runAuthInFlight?: AbortController
  startedLabRun: boolean
  startedLabHandle?: LabTargetHandle
  agenticLaneJob?: RunAgenticLaneJob
  agenticLaneStopping: boolean
  verificationDraining: boolean
  laneStartedAt?: number
  laneWallMs?: number
  agenticFloorDispatchedAt?: number
  agenticFloorStartedAt?: number
  agenticFloorFinishedAt?: number
  phaseBController?: PhaseBConcurrencyController
  runTrace?: AgentTrace
  capabilityVault?: DerivedCapabilityVault
  detLeadConsumedIds?: Set<string>
  // Phase-B throughput & stall telemetry
  assignmentWalls?: number[]
  completedAssignmentWalls?: number[]
  turnLatencies?: number[]
  earlyExitTurnsSaved?: number
  proofObligation?: RunProofObligationCounts
  gapValidation?: RunGapValidationCounts
  providerStallTurns?: number
  providerStallRetries?: number
  providerStallTimeouts?: number
  providerStallWallSaved?: number
  providerRetryCounts?: Map<string, number>
  providerRetriesTotal?: number
  wallClockRotations?: number
  warmSecretEpoch?: string
  warmPoolPolicyRotations?: number
  // Staging isolation
  stagingTaggedMutations?: number
  stagingUntaggedSkipped?: number
  stagingCleaned?: number
  stagingCreatedEntities?: Set<string>
  stagingGrant?: Grant
  // Sub-keyed run-scoped sets/maps (reclaimed in O(1) on disposeRun)
  prePhase0SeededSteps: Map<string, boolean>
  programGraphLeadsSeeded: Set<string>
  circuitNotified: Set<string>
  deterministicInFlight: Set<string>
  deterministicCompleted: Set<string>
  agenticLaneCompleted: Set<string>
  emittedSealedHandleSets: Map<string, Set<string>>
  detLeadStepKeys: Set<string>
  detLeadGateRejected: Set<string>
  cappedLeadReported: Set<string>
  tierAStepKeys: Set<string>
  strandedBackstopReported: Set<string>
}

export function createRunOrchestrationState(runId: string): RunOrchestrationState {
  return {
    runId,
    plannerDirty: false,
    invariantsSeeded: false,
    wave1InvariantChainsPromoted: false,
    startedLabRun: false,
    agenticLaneStopping: false,
    verificationDraining: false,
    prePhase0SeededSteps: new Map(),
    programGraphLeadsSeeded: new Set(),
    circuitNotified: new Set(),
    deterministicInFlight: new Set(),
    deterministicCompleted: new Set(),
    agenticLaneCompleted: new Set(),
    emittedSealedHandleSets: new Map(),
    detLeadStepKeys: new Set(),
    detLeadGateRejected: new Set(),
    cappedLeadReported: new Set(),
    tierAStepKeys: new Set(),
    strandedBackstopReported: new Set(),
  }
}

type RunBooleanField = NonNullable<{
  [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends boolean ? K : never
}[keyof RunOrchestrationState]>

type RunOptionalField = NonNullable<{
  [K in keyof RunOrchestrationState]-?: undefined extends RunOrchestrationState[K] ? K : never
}[keyof RunOrchestrationState]>

type RunSubMapField<V> = NonNullable<{
  [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends Map<string, V> ? K : never
}[keyof RunOrchestrationState]>

type RunSubSetField = NonNullable<{
  [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends Set<string> ? K : never
}[keyof RunOrchestrationState]>

function extractPrefixedRunId(key: string, delimiter: ':' | '\0'): string {
  const idx = key.indexOf(delimiter)
  return idx > 0 ? key.slice(0, idx) : key
}

export interface DisposeRunStateHooks {
  onStepIds?: (stepIds: ReadonlySet<string>) => void
  onDetLeadConsumedIds?: (factIds: ReadonlySet<string>) => void
}

function makeBackedMap<V>(ops: {
  entries: () => Generator<[string, V], void, unknown>
  get: (key: string) => V | undefined
  has: (key: string) => boolean
  set: (key: string, value: V) => void
  delete: (key: string) => boolean
  clear: () => void
  size: () => number
}): Map<string, V> {
  const entries = () => ops.entries() as unknown as MapIterator<[string, V]>
  const view: Map<string, V> = {
    get size() { return ops.size() },
    get: ops.get,
    has: ops.has,
    set(key, value) { ops.set(key, value); return view },
    delete: ops.delete,
    clear: ops.clear,
    forEach(cb, thisArg) { for (const [k, v] of ops.entries()) cb.call(thisArg, v, k, view) },
    entries,
    *keys(): MapIterator<string> { for (const [k] of ops.entries()) yield k },
    *values(): MapIterator<V> { for (const [, v] of ops.entries()) yield v },
    [Symbol.iterator]: entries,
    [Symbol.toStringTag]: 'Map',
  }
  return view
}

function makeBackedSet(ops: {
  values: () => Generator<string, void, unknown>
  has: (key: string) => boolean
  add: (key: string) => void
  delete: (key: string) => boolean
  clear: () => void
  size: () => number
}): Set<string> {
  const values = () => ops.values() as unknown as SetIterator<string>
  const view = {
    get size() { return ops.size() },
    has: ops.has,
    add(key: string) { ops.add(key); return view },
    delete: ops.delete,
    clear: ops.clear,
    forEach(cb: (v: string, v2: string, s: Set<string>) => void, thisArg?: unknown) {
      for (const v of ops.values()) cb.call(thisArg, v, v, view as unknown as Set<string>)
    },
    *entries(): SetIterator<[string, string]> { for (const v of ops.values()) yield [v, v] },
    keys: values,
    values,
    [Symbol.iterator]: values,
    [Symbol.toStringTag]: 'Set',
  } as unknown as Set<string>
  return view
}

/**
 * Cohesive per-run state store backing `Execution` and `ExecReconPlanner`.
 * Exposes live `Map`/`Set` projection views for legacy external adapters while guaranteeing that
 * a single `disposeRun(runId)` call cancels timers/controllers and reclaims every field atomically.
 */
export class RunOrchestrationStateStore {
  private readonly byRun = new Map<string, RunOrchestrationState>()
  /** W3-C: instance-owned assignment ledger + pipeline (no runners registered yet); `disposeRun` releases the run's leases. */
  private readonly assignmentLedger = createAssignmentLedger()
  readonly assignmentPipeline = createAssignmentPipeline({ ledger: this.assignmentLedger, runners: {} })

  get size(): number { return this.byRun.size }
  has(runId: string): boolean { return this.byRun.has(runId) }
  get(runId: string): RunOrchestrationState | undefined { return this.byRun.get(runId) }
  runIds(): string[] { return [...this.byRun.keys()] }

  ensure(runId: string): RunOrchestrationState {
    let state = this.byRun.get(runId)
    if (!state) {
      state = createRunOrchestrationState(runId)
      this.byRun.set(runId, state)
    }
    return state
  }

  /** Single-call atomic cleanup of all per-run orchestration state, timers, and abort controllers. */
  disposeRun(runId: string, hooks?: DisposeRunStateHooks): boolean {
    this.assignmentLedger.releaseRun(runId)
    const state = this.byRun.get(runId)
    if (!state) return false
    try { state.plannerTimerCancel?.() } catch { /* ignore */ }
    try { state.runAuthInFlight?.abort() } catch { /* ignore */ }
    try { state.agenticLaneJob?.controller.abort(new Error('run disposed')) } catch { /* ignore */ }
    try { state.runLifecycleUnsub?.() } catch { /* ignore */ }
    if (state.stepIds && hooks?.onStepIds) hooks.onStepIds(state.stepIds)
    if (state.detLeadConsumedIds && hooks?.onDetLeadConsumedIds) hooks.onDetLeadConsumedIds(state.detLeadConsumedIds)
    state.frontierDispatcher?.clearStepMeta()
    this.byRun.delete(runId)
    return true
  }

  clear(hooks?: DisposeRunStateHooks): void {
    for (const runId of [...this.byRun.keys()]) this.disposeRun(runId, hooks)
  }

  /** Live `Map<runId, V>` projection over an optional field of `RunOrchestrationState`. */
  mapView<K extends RunOptionalField>(field: K): Map<string, NonNullable<RunOrchestrationState[K]>> {
    type V = NonNullable<RunOrchestrationState[K]>
    const byRun = this.byRun
    return makeBackedMap<V>({
      *entries() {
        for (const [runId, state] of byRun.entries()) {
          const val = state[field]
          if (val !== undefined) yield [runId, val as V]
        }
      },
      size() {
        let n = 0
        for (const state of byRun.values()) if (state[field] !== undefined) n += 1
        return n
      },
      get: runId => byRun.get(runId)?.[field] as V | undefined,
      has: runId => byRun.get(runId)?.[field] !== undefined,
      set: (runId, value) => { (this.ensure(runId) as unknown as Record<string, unknown>)[field] = value },
      delete: runId => {
        const state = byRun.get(runId)
        if (!state || state[field] === undefined) return false
        ;(state as unknown as Record<string, unknown>)[field] = undefined
        return true
      },
      clear: () => {
        for (const state of byRun.values()) (state as unknown as Record<string, unknown>)[field] = undefined
      },
    })
  }

  /** Live `Set<runId>` projection over a boolean flag of `RunOrchestrationState`. */
  setView(field: RunBooleanField): Set<string> {
    const byRun = this.byRun
    return makeBackedSet({
      *values() { for (const [runId, state] of byRun.entries()) if (state[field]) yield runId },
      size() {
        let n = 0
        for (const state of byRun.values()) if (state[field]) n += 1
        return n
      },
      has: runId => Boolean(byRun.get(runId)?.[field]),
      add: runId => { this.ensure(runId)[field] = true },
      delete: runId => {
        const state = byRun.get(runId)
        if (!state || !state[field]) return false
        state[field] = false
        return true
      },
      clear: () => { for (const state of byRun.values()) state[field] = false },
    })
  }

  /** Live `Map<prefixedKey, V>` projection where keys carry `${runId}${delimiter}...`. */
  prefixedMapView<V, K extends RunSubMapField<V>>(field: K, delimiter: ':' | '\0'): Map<string, V> {
    const byRun = this.byRun
    const sub = (key: string) => byRun.get(extractPrefixedRunId(key, delimiter))?.[field] as Map<string, V> | undefined
    return makeBackedMap<V>({
      *entries() {
        for (const state of byRun.values()) yield* (state[field] as Map<string, V>).entries()
      },
      size() {
        let n = 0
        for (const state of byRun.values()) n += (state[field] as Map<string, V>).size
        return n
      },
      get: key => sub(key)?.get(key),
      has: key => Boolean(sub(key)?.has(key)),
      set: (key, value) => { (this.ensure(extractPrefixedRunId(key, delimiter))[field] as Map<string, V>).set(key, value) },
      delete: key => Boolean(sub(key)?.delete(key)),
      clear: () => { for (const state of byRun.values()) (state[field] as Map<string, V>).clear() },
    })
  }

  /** Live `Set<prefixedKey>` projection where keys carry `${runId}${delimiter}...`. */
  prefixedSetView(field: RunSubSetField, delimiter: ':' | '\0'): Set<string> {
    const byRun = this.byRun
    const sub = (key: string) => byRun.get(extractPrefixedRunId(key, delimiter))?.[field] as Set<string> | undefined
    return makeBackedSet({
      *values() {
        for (const state of byRun.values()) yield* (state[field] as Set<string>).values()
      },
      size() {
        let n = 0
        for (const state of byRun.values()) n += (state[field] as Set<string>).size
        return n
      },
      has: key => Boolean(sub(key)?.has(key)),
      add: key => { (this.ensure(extractPrefixedRunId(key, delimiter))[field] as Set<string>).add(key) },
      delete: key => Boolean(sub(key)?.delete(key)),
      clear: () => { for (const state of byRun.values()) (state[field] as Set<string>).clear() },
    })
  }
}

const autoDisposedRunStates = new Set<WeakRef<RunOrchestrationStateStore>>()
registerRunDisposer('exec-dispatch:auto-run-states', runId => { for (const r of [...autoDisposedRunStates]) { const s = r.deref(); if (!s) autoDisposedRunStates.delete(r); else s.disposeRun(runId) } })
export function createAutoDisposedRunState(): RunOrchestrationStateStore { const s = new RunOrchestrationStateStore(); autoDisposedRunStates.add(new WeakRef(s)); return s }
