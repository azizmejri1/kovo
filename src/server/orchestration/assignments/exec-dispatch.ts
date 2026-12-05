/**
 * Exec dispatch scheduler facade. Public API is unchanged: types live in `exec-dispatch-types.ts`,
 * planning primitives in `exec-dispatch-plan.ts`, pure helpers in `exec-dispatch-helpers.ts`, and the
 * per-run state shape in `exec-dispatch-runner.ts`; all are re-exported below. This module keeps the
 * store-backed and env-backed entry points, origin-unavailability reconciliation, the
 * re-investigation guard, code-audit suspect conversion, and `RunOrchestrationStateStore`.
 */
import { createHash } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import { classifyHostTier, type CodeAuditSuspectData, type HostTier } from '../../runtime/agent/agent-session.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/index.ts'
import { resolveTargetLoadPolicy } from '../../target-load-policy.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import {
  collectOpenChainHypotheses,
  evaluateOpenChainHold,
  parseDeclaredChainHops,
  rankSuspectsByPriority,
  type OpenChainHoldDecision,
} from '../../discovery/graph/world-graph.ts'
import {
  chainStepRetryableStatuses,
  chainStepTerminalStatuses,
  isTerminalStepStatus,
  type ChainStepStatus,
  type ChainStepTerminalStatus,
} from '../../../step-status.ts'
import { findings } from '../../storage/schema.ts'
import type { ChainStep, Fact, Run, Store } from '../../store.ts'
import { createAssignmentLedger, createAssignmentPipeline } from './index.ts'
import { hasActiveSourceAuditContext, isClosedOrRefutedAuditFact } from '../planner/greybox-coverage.ts'
import type {
  CodeAuditChainRole,
  NormalizedCodeAuditSuspect,
  OriginQuarantineReason,
  PhaseRequestBudgets,
  PlannedCodeAuditSuspect,
  ReconcileUnavailableOriginStepsInput,
  ReconcileUnavailableOriginStepsResult,
  ReinvestigationVerdict,
  StructuredStepTarget,
} from './exec-dispatch-types.ts'
import { isStepOriginUnavailable } from './exec-dispatch-plan.ts'
import {
  collectAllPages,
  confirmedCategoryFamily,
  dedupePromotableCodeAuditFacts,
  inferServiceScopeFromSuspect,
  inferSinkKindFromFactText,
  sinkCategoryAndSkills,
  templatesMentionedInText,
} from './exec-dispatch-helpers.ts'
import {
  createRunOrchestrationState,
  extractPrefixedRunId,
  makeBackedMap,
  makeBackedSet,
  type DisposeRunStateHooks,
  type RunBooleanField,
  type RunOptionalField,
  type RunOrchestrationState,
  type RunSubMapField,
  type RunSubSetField,
} from './exec-dispatch-runner.ts'

export type {
  AssignmentBolaQueueInput, AssignmentBudgetClass, AssignmentStepDescriptor, AssignmentThroughputMetrics,
  BolaConsumerVariant, BolaTestQueueItem, CodeLeadTarget, CoordinatorSchedulerState, DetLeadEvidenceGate,
  DetectQuarantinedOriginsInput, DetectQuarantinedOriginsResult, DispatchFunnelCountKey, DispatchFunnelCounts,
  DispatchFunnelStep, DispatchLane, DispatchLaneStep, DispatchStopEvaluation, DispatchStopReason,
  EffectivePhaseBConcurrencyInput, HighRiskEndpointCandidate, LlmPlannerGateDecision, LlmPlannerGateInput,
  LlmPlannerGateReason, MultiTrialExpansion, OriginQuarantineReason, PassOneCoverage, PassOneCoverageStep,
  PerOriginFairnessOptions, PhaseBConcurrencyControllerOptions, PhaseBConcurrencySnapshot, PhaseBPressureKind,
  PhaseRequestBudgets, ProbeSelection, QuarantineObservedExchange, QuarantinedOriginRecord,
  ReconcileUnavailableOriginStepsInput, ReconcileUnavailableOriginStepsResult, ReinvestigationVerdict,
  StepOriginSource, StructuredStepTarget, TransientProviderRetryDecision, TransientProviderRetryInput,
  TurnLatencySummary, TypedStepDispatchMeta, WorkerSessionExitStatus,
} from './exec-dispatch-types.ts'
export {
  DISPATCH_FUNNEL_COUNT_KEYS, FrontierWaveController, STRANDED_READY_STOP_REASONS, circuitBreakAction,
  computeMultiTrialFanout, dispatchableReadySteps, emptyDispatchFunnel, evaluateDispatchStop,
  isStepOriginUnavailable, multiTrialSurplusSlots, normalizeDispatchStopReason, permanentlyBlockedStepIds,
  planMultiTrialExpansion,
} from './exec-dispatch-plan.ts'
export type {
  FrontierDispatchOptions, FrontierDispatchPlan, FrontierWaveControllerOptions, RoundRobinDispatchOptions,
  RoundRobinDispatchPlan,
} from './exec-dispatch-plan.ts'
export {
  PROVIDER_STALL_TURN_MS, classifyWorkerErrorToStepStatus, collectAllPages, confirmedCategoryFamily,
  dedupePromotableCodeAuditFacts, detectQuarantinedOrigins, hasAuthenticatedPersonaForOrigin, isDetLeadDispatchStep,
  isLiveNon401HttpStatus, percentile, summarizeTurnLatencies, templatesMentionedInText,
} from './exec-dispatch-helpers.ts'
export {
  createRunOrchestrationState,
} from './exec-dispatch-runner.ts'
export type {
  DisposeRunStateHooks, RunAgenticLaneJob, RunGapValidationCounts, RunOobDrainSummary, RunOrchestrationState,
  RunPlannerErrorState, RunProofObligationCounts,
} from './exec-dispatch-runner.ts'

export const hardChainStepsCeiling = 300
/** Legacy K=6 label retained for observability tests; it is no longer a halt threshold. */
export const diminishingReturnsDryThreshold = 6

/** Hard ceiling for Phase A (the sequential deterministic floor that runs before agents). */
export const deterministicFloorMaxWallClockMs = 180_000
/** Phase A may consume at most this share of the run's wall clock (25–30% target). */
export const deterministicFloorWallClockShare = 0.28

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

export const compactText = (value: string, max = 160): string => value.length <= max ? value : `${value.slice(0, max - 1)}…`

/** clamp(24, crownJewels*2 + suspects, 200); grey-box runs with surface but no SAST suspects get a surface-scaled 80-step floor. */
export function computeDynamicStepBudget(storage: Store, runId: string, opts: { greyBox?: boolean } = {}): number {
  const endpoints = storage.listEndpoints(runId)
  const crownJewels = endpoints.filter(e => e.riskScore >= 80).length
  const suspects = storage.listFacts(runId, { includeTainted: false, kind: 'code_audit_suspect', limit: 500 }).length
  if (opts.greyBox === true && suspects === 0 && endpoints.length > 0) return Math.max(80, Math.min(200, crownJewels * 3 + Math.ceil(endpoints.length * 0.4)))
  return Math.max(24, Math.min(200, crownJewels * 2 + suspects))
}

export const TERMINAL_CHAIN_STEP_STATUSES: ReadonlySet<ChainStepStatus> = new Set<ChainStepStatus>(chainStepTerminalStatuses)
export const RETRYABLE_CHAIN_STEP_STATUSES: ReadonlySet<ChainStepStatus> = new Set<ChainStepStatus>(chainStepRetryableStatuses)

export function isTerminalChainStepStatus(status: string): status is ChainStepTerminalStatus {
  return isTerminalStepStatus(status)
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

const ORIGIN_QUARANTINE_SKILL_PREFIX = 'kovo:origin_quarantined:'
const ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG = 'kovo:quarantine_dependent_tainted'
const CIRCUIT_OPEN_SKILL_TAG = 'kovo:circuit_open'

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
 * v7 precision guard: a `(normalizedRoute, vulnClass)` pair may be re-investigated at most this
 * many times unless new chain-primitive/parent evidence unlocks another pass. Tail-scraping the
 * same route/class is the dominant source of late-run false positives.
 */
export const REINVESTIGATION_CAP = 2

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

/** Explicit operator env override (`KOVO_PHASE_B_CONCURRENCY` or `KOVO_WORKER_CONCURRENCY`) via `resolveTargetLoadPolicy().lanes` (DD-05). */
export function parseEnvPhaseBConcurrencyOverride(env: NodeJS.ProcessEnv = process.env): number | undefined {
  return resolveTargetLoadPolicy({ env }).lanes.phaseBConcurrencyOverride ?? undefined
}

/** Maximum distinct sibling code-audit suspects attached to each Wave-1 multi-hop step. */
export const MAX_CODE_AUDIT_SIBLING_LEADS = 4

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

export function derivedResult(result: { exitStatus: number; result: string; stdout: string }) {
  return JSON.stringify({ exitStatus: result.exitStatus, result: (result.result || result.stdout).slice(0, 1200) })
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

/** Durable deferred-suspect pool: every untainted open audit suspect plus carried Wave-1 overflow (white-box only). */
export function deferredCodeAuditSuspectPool(storage: Store, run: Pick<Run, 'id' | 'projectId'>, carried: readonly Fact[] = [], options?: { sourceMounted?: boolean }): Fact[] {
  if (!hasActiveSourceAuditContext(storage, run, options?.sourceMounted)) return []
  const explicit = collectAllPages((offset, limit) => storage.listFacts(run.id, { includeTainted: false, kind: 'code_audit_suspect', limit, offset })).filter(f => isPromotableCodeAuditFact(f, { sourceMounted: true }))
  return dedupePromotableCodeAuditFacts([...explicit, ...carried.filter(f => isPromotableCodeAuditFact(f, { sourceMounted: true }) && !explicit.some(e => e.id === f.id))])
}

/** Lever 1 stop hold: open chain hypotheses and (unless `carried` is null) deferred suspects, within run bounds. */
export function openChainHoldForRun(storage: Store, run: Run, opts: { maxDurationMs: number; carried: readonly Fact[] | null }): OpenChainHoldDecision {
  const deferred = opts.carried ? planDeferredCodeAuditSuspects(storage, run, deferredCodeAuditSuspectPool(storage, run, opts.carried)).length : 0
  return evaluateOpenChainHold({ openChainCount: collectOpenChainHypotheses(storage, run).filter(c => c.converted && !c.exhausted).length, deferredSuspectCount: deferred,
    elapsedMs: Date.now() - run.createdAt, maxDurationMs: opts.maxDurationMs, budgetUsdSpent: run.spentUsd, budgetUsdLimit: run.budgetUsd, requestsSpent: run.spentRequests, requestBudget: run.budgetRequests })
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
