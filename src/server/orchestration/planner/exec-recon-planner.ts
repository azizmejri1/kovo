import { randomUUID } from 'node:crypto'
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { basename, extname, isAbsolute, join, relative, resolve as resolvePath, sep } from 'node:path'
import { and, asc, eq } from 'drizzle-orm'
import {
  endpointSources, workerHistory,
  type Candidate, type CheckCoverage, type Finding,
} from '../../../domain.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../../safety-primitives.ts'; export { isSensitiveRepoEntry, isSensitiveRepoRelativePath }
import { defaultRetryGovernor } from '../../runtime/llm/retry-backoff.ts'
import {
  agentTurn,
  coordinatorPrompt,
  routeStepToSpecialist,
} from '../../runtime/agent/agent-session.ts'
import { classifyPersonaPrivilege } from '../assignments/assignment-brief.ts'
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { EvidenceReview } from '../../evidence-checks.ts'
import {
  FrontierWaveController,
  RunOrchestrationStateStore,
  collectAllPages,
  computeDynamicStepBudget,
  detectQuarantinedOrigins,
  hasAuthenticatedPersonaForOrigin,
  isLiveNon401HttpStatus,
  reconcileUnavailableOriginSteps,
  structuredCoverageKey,
  templatesMentionedInText,
  type DetectQuarantinedOriginsInput, type DetectQuarantinedOriginsResult, type DispatchFunnelCounts,
  type DispatchStopReason, type FrontierWaveControllerOptions, type QuarantineObservedExchange,
  type QuarantinedOriginRecord, type ReinvestigationGuard, type StructuredStepTarget,
} from '../assignments/exec-dispatch.ts'
import {
  ExecServiceModule,
  llmRunHooks,
  recordBrokerExchange,
  type ExecActiveJob,
  type ExecCoordinatorTask,
  type ExecCoreServices,
} from '../exec-exchange.ts'
import {
  privateModelProfiles,
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../../runtime/llm/model-settings.ts'
import { resolveRunPersonas } from '../../boundary/custody/vault.ts'
import { runPhase0Recon } from '../../discovery/providers/phase0-recon.ts'; import { recordPhase0ExchangeInRunCatalog } from './phase0-wire-catalog.ts'
import {
  applyDiscoveredSubdomainsToRun,
  discoverSubdomainsForOrigins,
  extractDiscoverableApex,
  isMultiTenantSaasOrigin,
  isSharedPaasOrigin,
} from '../../discovery/surface/subdomain-discovery.ts'
import type { Phase0GraphwireExtras, ProbePlanRegistry } from '../frontier/probe-plan.ts'
import type {
  CodeDataflowSlice,
  CodeToRuntimeHypothesis,
} from '../../discovery/graph/program-graph.ts'
import type { NamedSecret } from '../../redact.ts'
import type { SpawnTaskOptions, SupervisedTask } from '../../run-actor.ts'
import { findings, messages } from '../../storage/schema.ts'
import { runVariantSweepForFinding } from '../../discovery/audit/semantic-audit.ts'
import type { Assignment, ChainStep, Fact, Run, Store } from '../../store.ts'

type Active = ExecActiveJob
type Phase0Grant = Pick<ReturnType<ExecReconPlannerHost['buildGrant']>, 'grant' | 'secrets'>
/** Assignment/grant context `runStandalonePhase0` lends Phase-0 so it runs inside its threat-model worker. */
type Phase0Context = Phase0Grant & { job: Active; claimed: Assignment; approvedOrigins: Set<string>; approvedAssets: Run['candidates']; reposDir: string | undefined }
/** `phase0RootExchanges`: root `GET /` exchanges recorded by Phase-0, reused by the baseline capture. */
type Phase0Outcome = Phase0Grant & { freshRun: ReturnType<Store['run']>; phase0RootExchanges: Map<string, BrokerExchangeResult> }
type CoordinatorTask = ExecCoordinatorTask

export const VARIANT_SWEEP_MAX_FILE_BYTES = 256 * 1024

function isPathStrictlyInside(canonicalRoot: string, candidatePath: string): boolean {
  const rel = relative(canonicalRoot, candidatePath)
  if (!rel || rel === '.' || rel === '..') return false
  if (rel.startsWith(`..${sep}`) || rel.startsWith('../') || isAbsolute(rel)) return false
  return true
}

/**
 * Resolve a model-controlled or discovered file path strictly inside `allowedRootDir`.
 * Enforces:
 *  (a) canonical `realpathSync` strictly contained inside the canonical root (rejects `..` escapes,
 *      null bytes, and symlinks pointing outside the root),
 *  (b) `isSensitiveRepoRelativePath` refusal (rejects `.env`, `.env.*.js`, `.ssh/*`, `.git/*`, keys),
 *  (c) `stat.isFile()` (rejects directories, FIFOs, sockets, devices),
 *  (d) bounded file size (`<= maxBytes`, default 256 KiB).
 */
export function resolveSafeVariantSweepFile(
  allowedRootDir: string,
  candidatePath: string,
  maxBytes = VARIANT_SWEEP_MAX_FILE_BYTES,
): { realPath: string; size: number } | null {
  if (!allowedRootDir || !candidatePath || allowedRootDir.includes('\0') || candidatePath.includes('\0')) {
    return null
  }
  let canonicalRoot: string
  try {
    canonicalRoot = realpathSync(allowedRootDir)
  } catch {
    return null
  }
  let rootStat
  try {
    rootStat = statSync(canonicalRoot)
  } catch {
    return null
  }
  if (!rootStat.isDirectory()) return null

  const resolvedCandidate = isAbsolute(candidatePath)
    ? resolvePath(candidatePath)
    : resolvePath(canonicalRoot, candidatePath)
  if (!isPathStrictlyInside(canonicalRoot, resolvedCandidate)) return null

  const candidateRelPosix = relative(canonicalRoot, resolvedCandidate).split(sep).join('/')
  if (isSensitiveRepoRelativePath(candidateRelPosix)) return null

  let canonicalTarget: string
  try {
    canonicalTarget = realpathSync(resolvedCandidate)
  } catch {
    return null
  }
  if (!isPathStrictlyInside(canonicalRoot, canonicalTarget)) return null

  const canonicalRelPosix = relative(canonicalRoot, canonicalTarget).split(sep).join('/')
  if (isSensitiveRepoRelativePath(canonicalRelPosix)) return null

  let targetStat
  try {
    targetStat = statSync(canonicalTarget)
  } catch {
    return null
  }
  if (!targetStat.isFile() || targetStat.size > maxBytes) return null
  return { realPath: canonicalTarget, size: targetStat.size }
}

const VARIANT_SWEEP_SCAN_EXT = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.java', '.rb'])
const VARIANT_SWEEP_SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build'])

/**
 * Deterministic variant-sweep sibling walker over mounted `/repos` (`H-39` sibling).
 * Enforces `isSensitiveRepoEntry` on every directory and file and `resolveSafeVariantSweepFile`
 * before reading so worker-excluded files (`.env.*.js`, `.ssh/*`, `.git/config`, keys) can never
 * be echoed into chain-step hypotheses.
 */
export function collectVariantSweepSiblingHits(
  reposDir: string,
  mountedRepos: readonly string[],
  searchTokens: readonly string[],
  excludeLocations: readonly { repo?: string; file: string; startLine: number; endLine: number }[] = [],
  maxHits = 20,
): Array<{ repo: string; file: string; line: number; preview: string }> {
  const siblingHits: Array<{ repo: string; file: string; line: number; preview: string }> = []
  if (searchTokens.length === 0) return siblingHits

  let canonicalReposRoot: string | null = null
  try { canonicalReposRoot = realpathSync(reposDir) } catch { canonicalReposRoot = null }
  if (!canonicalReposRoot) return siblingHits

  const seenHit = new Set<string>()
  const overlapsOriginal = (repo: string, file: string, line: number) =>
    excludeLocations.some(l => l.repo === repo && l.file === file && line >= l.startLine - 1 && line <= l.endLine + 1)

  for (const mountedRepo of mountedRepos) {
    if (siblingHits.length >= maxHits) break
    const repoRel = mountedRepo.replace(/^\/repos\//, '').replace(/\/+$/, '')
    if (!repoRel || repoRel.includes('\0') || isAbsolute(repoRel)) continue
    const repoRootCandidate = resolvePath(canonicalReposRoot, repoRel)
    const repoRelCheck = relative(canonicalReposRoot, repoRootCandidate)
    if (!repoRelCheck || repoRelCheck === '..' || repoRelCheck.startsWith(`..${sep}`) || isAbsolute(repoRelCheck)) continue
    let canonicalRepoRoot: string
    try { canonicalRepoRoot = realpathSync(repoRootCandidate) } catch { continue }
    const canonicalRepoRel = relative(canonicalReposRoot, canonicalRepoRoot)
    if (!canonicalRepoRel || canonicalRepoRel === '..' || canonicalRepoRel.startsWith(`..${sep}`) || isAbsolute(canonicalRepoRel)) continue

    const stack = [canonicalRepoRoot]
    while (stack.length > 0 && siblingHits.length < maxHits) {
      const dir = stack.pop()!
      let entries: string[]
      try { entries = readdirSync(dir) } catch { continue }
      for (const entry of entries) {
        if (VARIANT_SWEEP_SKIP_DIRS.has(entry)) continue
        const full = join(dir, entry)
        let lst
        try { lst = lstatSync(full) } catch { continue }
        if (lst.isSymbolicLink()) continue
        const relEntryPosix = relative(canonicalRepoRoot, full).split(sep).join('/')
        if (lst.isDirectory()) {
          if (isSensitiveRepoEntry(relEntryPosix, entry, true)) continue
          stack.push(full)
          continue
        }
        if (isSensitiveRepoEntry(relEntryPosix, entry, false)) continue
        if (!VARIANT_SWEEP_SCAN_EXT.has(extname(entry).toLowerCase())) continue
        const safeSibling = resolveSafeVariantSweepFile(canonicalRepoRoot, full, VARIANT_SWEEP_MAX_FILE_BYTES)
        if (!safeSibling) continue
        const relFile = relative(canonicalRepoRoot, safeSibling.realPath).split(sep).join('/')
        if (isSensitiveRepoEntry(relFile, basename(safeSibling.realPath), false)) continue
        let content: string
        try { content = readFileSync(safeSibling.realPath, 'utf8') } catch { continue }
        const lines = content.split('\n')
        for (let i = 0; i < lines.length && siblingHits.length < maxHits; i += 1) {
          const line = lines[i]!
          const lineNo = i + 1
          if (!searchTokens.some(tok => line.includes(tok)) || overlapsOriginal(repoRel, relFile, lineNo)) continue
          const key = `${repoRel}:${relFile}:${lineNo}`
          if (seenHit.has(key)) continue
          seenHit.add(key)
          siblingHits.push({ repo: repoRel, file: relFile, line: lineNo, preview: line.trim().slice(0, 180) })
        }
      }
    }
  }
  return siblingHits
}

/**
 * Resolve a model-controlled `{ repo, file }` code location strictly within `reposDir` and
 * (when provided) one of the explicitly mounted repositories.
 */
export function resolveSafeVariantSweepLocation(
  reposDir: string,
  repo: string,
  file: string,
  mountedRepos?: readonly string[],
  maxBytes = VARIANT_SWEEP_MAX_FILE_BYTES,
): { realPath: string; size: number } | null {
  if (!reposDir || !repo || !file) return null
  if (reposDir.includes('\0') || repo.includes('\0') || file.includes('\0')) return null
  if (isAbsolute(file)) return null

  const repoRel = repo.replace(/^\/repos\//, '').replace(/\/+$/, '')
  if (!repoRel || isAbsolute(repoRel)) return null

  if (mountedRepos && mountedRepos.length > 0) {
    const allowedRepos = new Set(
      mountedRepos.map(m => m.replace(/^\/repos\//, '').replace(/\/+$/, '')).filter(Boolean),
    )
    if (!allowedRepos.has(repoRel)) return null
  }

  let canonicalReposRoot: string
  try {
    canonicalReposRoot = realpathSync(reposDir)
  } catch {
    return null
  }

  const candidateRepoRoot = resolvePath(canonicalReposRoot, repoRel)
  if (!isPathStrictlyInside(canonicalReposRoot, candidateRepoRoot)) return null

  let canonicalRepoRoot: string
  try {
    canonicalRepoRoot = realpathSync(candidateRepoRoot)
  } catch {
    return null
  }
  if (!isPathStrictlyInside(canonicalReposRoot, canonicalRepoRoot)) return null

  return resolveSafeVariantSweepFile(canonicalRepoRoot, file, maxBytes)
}

/** Phase-0 pool order: persona-allowlisted origins, then project seeds, then the rest (stable), so authenticated crawling starts first and a hanging tail host cannot starve it. */
export function prioritizePhase0Origins(origins: readonly string[], personaOrigins: readonly string[], seeds: readonly string[]): string[] {
  const rank = (o: string) => personaOrigins.includes(o) ? 0 : seeds.includes(o) ? 1 : 2
  return [...origins].sort((a, b) => rank(a) - rank(b))
}

/**
 * Normalize concrete resource ID segments (UUIDs, ULIDs, numeric IDs, opaque tokens, prefixed IDs,
 * and framework param templates) to `:id` via the canonical `normalizeRouteTemplate`.
 */
export function normalizeConfirmedRouteTemplate(path?: string | null): string {
  return normalizeRouteTemplate(path, { preserveCase: false })
}

export interface ExecReconPlannerHost extends ExecCoreServices {
  /** Shared unified per-run orchestration state store (Move O5). */
  runState?: RunOrchestrationStateStore
  maxDurationMs: number
  /** C2-B: authoritative per-run workload-scaled wall-clock budget (persisted once per run by `Execution`); `maxDurationMs` is the host default. */
  runMaxDurationMs?: (run: { id: string; maxDurationMs?: number }) => number
  active: Map<string, Active>
  coordinator: Map<string, CoordinatorTask>
  probePlans: ProbePlanRegistry
  plannerDoneRound: Map<string, number>
  dispatchFunnels: Map<string, DispatchFunnelCounts>
  detLeadConsumed: Set<string>
  tierAStepIds: Set<string>
  approvedOriginsSet: (run: Run) => Set<string>
  authorize: (job: Active) => boolean
  currentCoordinator: (runId: string, task: CoordinatorTask) => boolean
  buildGrant: (job: Active, run: Run, permittedAtAdmission: ReadonlySet<string>) => { grant: Grant; secrets: NamedSecret[]; currentSecrets: () => NamedSecret[] }
  projectReposMount: (projectId: string) => { reposDir?: string; mountedRepos: string[] }
  seedCodeToRuntimeLeads: (run: Run, assignment: Assignment, hypotheses: readonly CodeToRuntimeHypothesis[]) => number
  baselineFinding: (run: Run, asset: Candidate, review: EvidenceReview) => typeof findings.$inferSelect | undefined
  saveBaselineFinding: (run: Run, asset: Candidate, review: EvidenceReview, status: Finding["status"], reason: string, evidenceIds: string[], existingId?: string) => void
  completeWorker: (worker: Assignment, run: Run, outcome: string, evidenceIds: string[], checks?: CheckCoverage[], secrets?: readonly NamedSecret[]) => void
  endpointGraphCatalog: (runId: string) => { endpointParams: unknown[]; apiDependencies: unknown[] }
  noteDryStreak: (run: Run) => unknown
  reinvestigationGuardFor: (runId: string) => ReinvestigationGuard
  highPriorityQueueEmpty: (run: Pick<Run, 'id' | 'goalRevision'>) => boolean
  noteCappedReinvestigation: (run: Pick<Run, 'id'>, key: string, attempted: number) => void
  recordDispatchFunnel: (runId: string, funnel: DispatchFunnelCounts) => void
  noteStrandedReadySteps: (runId: string, detail: { roundNo: number; stopReason: DispatchStopReason; remainingReady: number; dispatched: number; planned: number }) => void
  tracePlannerDecision: (runId: string, payload: { roundIdx: number; factsCount: number; detLeadsCount: number; alreadyConfirmedCount: number; spawnedSteps: number; k6DryStreak: number; dynamicStepBudget: number; durationMs: number; costUsd: number; inputStateHash?: string; summary?: string; error?: string }) => void
  codeSliceForAssignment: (run: Pick<Run, 'id'>, step: Pick<ChainStep, 'title' | 'hypothesis'>, parentFacts: readonly Fact[]) => CodeDataflowSlice | undefined
  shouldCoordinatorAnswer: (content: string) => boolean
  resetBoardHops: (run: Run) => void
  spawnRunTask?: <T = void>(
    runId: string,
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options?: SpawnTaskOptions,
  ) => SupervisedTask<T>
}

/** Sort personas lowest-privilege-first via `classifyPersonaPrivilege`, preserving configured order (`configIndex` ASC). */
export function sortPersonasLowPrivFirst<T extends { handle: string; roleLabel?: string; tenantRef?: string | null; privilege?: string | null; configIndex?: number }>(personas: readonly T[]): T[] {
  return personas
    .map((persona, idx) => ({
      persona,
      rank: classifyPersonaPrivilege({ handle: persona.handle, roleLabel: persona.roleLabel, tenantRef: persona.tenantRef, privilege: persona.privilege }).rank,
      configIndex: typeof persona.configIndex === 'number' && Number.isFinite(persona.configIndex) ? persona.configIndex : idx,
    }))
    .sort((a, b) => (a.rank - b.rank) || (a.configIndex - b.configIndex))
    .map(entry => entry.persona)
}

export class ExecReconPlanner extends ExecServiceModule<ExecReconPlannerHost> {
  private readonly ownRunState?: RunOrchestrationStateStore
  private get runState(): RunOrchestrationStateStore {
    return this.host.runState ?? (this.ownRunState ?? new RunOrchestrationStateStore())
  }
  private readonly structuredStepTargets = new Map<string, StructuredStepTarget[]>()
  private get quarantinedOriginsByRun() { return this.runState.mapView('quarantinedOrigins') }
  private get stepIdsByRun() { return this.runState.mapView('stepIds') }
  private get runLifecycleUnsubs() { return this.runState.mapView('runLifecycleUnsub') }
  private readonly emittedPreconditionUnmetByRun = new Map<string, Set<string>>()

  private emitPreconditionUnmet(
    runId: string,
    input: {
      dedupeKey: string
      origin: string
      precondition: 'tier' | 'persona_count' | 'browser' | 'canary'
      vulnClass: string
      required: string
      observed: string
      method?: string
      route?: string
      skippedCount?: number
      source: string
    },
  ): void {
    let seen = this.emittedPreconditionUnmetByRun.get(runId)
    if (!seen) {
      seen = new Set<string>()
      this.emittedPreconditionUnmetByRun.set(runId, seen)
    }
    if (seen.has(input.dedupeKey)) return
    seen.add(input.dedupeKey)
    const method = (input.method ?? 'ANY').toUpperCase()
    const route = input.route?.trim() || '*'
    const skippedCount = Math.max(1, Math.floor(input.skippedCount ?? 1))
    try {
      this.storage.event(
        runId,
        'coverage.precondition_unmet',
        `Precondition unmet (${input.precondition}: need ${input.required}, got ${input.observed}) skipped ${input.vulnClass} on ${method} ${route}.`,
        {
          origin: input.origin,
          precondition: input.precondition,
          vulnClass: input.vulnClass,
          class: input.vulnClass,
          method,
          route,
          required: input.required,
          observed: input.observed,
          skippedCount,
          source: input.source,
        },
      )
    } catch { /* observational telemetry is best-effort */ }
  }

  constructor(host: ExecReconPlannerHost) {
    super(host)
    if (!host.runState) this.ownRunState = new RunOrchestrationStateStore()
  }

  /**
   * Single-call eviction of all per-run planner state for `runId` (reclaims step checkpoints
   * and unsubscribes lifecycle hooks atomically via `RunOrchestrationStateStore`).
   */
  clearRunState(runId: string): void {
    const state = this.runState.get(runId)
    if (state?.stepIds) {
      for (const stepId of state.stepIds) this.structuredStepTargets.delete(stepId)
    }
    defaultRetryGovernor.clearRun(runId)
    this.emittedPreconditionUnmetByRun.delete(runId)
    if (this.ownRunState) {
      this.ownRunState.disposeRun(runId)
    } else if (state) {
      // Clear planner-owned fields while letting Execution's disposeRun own full record deletion.
      if (state.runLifecycleUnsub) {
        try { state.runLifecycleUnsub() } catch { /* ignore */ }
        state.runLifecycleUnsub = undefined
      }
      state.plannerEmptyRounds = undefined
      state.plannerDryRounds = undefined
      state.plannerCompletedAtLastRound = undefined
      state.plannerEvidenceFrontier = undefined
      state.frontierController = undefined
      state.plannerSeenCausalEdges = undefined
      state.quarantinedOrigins = undefined
      state.stepIds = undefined
      state.emittedSealedHandleSets.clear()
      state.detLeadStepKeys.clear()
      state.detLeadGateRejected.clear()
      state.cappedLeadReported.clear()
      state.tierAStepKeys.clear()
    }
  }

  private trackRunLifecycle(runId: string): void {
    if (this.runLifecycleUnsubs.has(runId)) return
    const onRunEventFn = (this.storage as unknown as {
      onRunEvent?: (runId: string, fn: (event: { kind?: string; detail?: Record<string, unknown> }) => void) => () => void
    }).onRunEvent
    if (typeof onRunEventFn !== 'function') return
    const unsub = onRunEventFn.call(this.storage, runId, event => {
      const kind = typeof event?.kind === 'string' ? event.kind : ''
      if (kind !== 'report.complete' && kind !== 'report.partial' && !kind.startsWith('run.')) return
      try {
        const current = this.storage.run(runId)
        if (current.status === 'complete' || current.status === 'failed' || current.status === 'stopped') {
          this.clearRunState(runId)
        }
      } catch {
        this.clearRunState(runId)
      }
    })
    this.runLifecycleUnsubs.set(runId, unsub)
  }

  /** Emit structured warning telemetry for non-fatal planner lifecycle failures (never silent catch). */
  private noteLifecycleWarning(
    runId: string,
    hook: string,
    error: unknown,
    extra: Record<string, unknown> = {},
  ): void {
    const reason = (error instanceof Error ? error.message : String(error)).slice(0, 240)
    try {
      this.storage.event(
        runId,
        'planner.lifecycle_warning',
        `Planner lifecycle hook "${hook}" failed: ${reason}`,
        { hook, error: reason, ...extra },
      )
    } catch { /* run may already be deleted */ }
  }

  /**
   * Bind structured `(origin, METHOD, route, class)` target(s) to a chain step at creation time
   * so coverage, confirmed-exclusion, and bounded-retry accounting never depend on prose parsing.
   */
  registerStepTargets(
    runId: string,
    stepId: string,
    targets: readonly StructuredStepTarget[],
  ): void {
    const deduped: StructuredStepTarget[] = []
    const seen = new Set<string>()
    for (const raw of targets) {
      const origin = (raw.origin ?? '').trim()
      const method = (raw.method ?? 'ANY').trim().toUpperCase() || 'ANY'
      const rawRoute = (raw.route ?? '').trim().replace(/^[A-Za-z]+\s+/, '')
      const route = normalizeConfirmedRouteTemplate(rawRoute)
      const vulnClass = (raw.vulnClass ?? '').trim() || 'unknown'
      if (!origin || !route) continue
      const target: StructuredStepTarget = { origin, method, route, vulnClass }
      const key = structuredCoverageKey(target)
      if (seen.has(key)) continue
      seen.add(key)
      deduped.push(target)
    }
    if (!deduped.length) return
    this.trackRunLifecycle(runId)
    this.structuredStepTargets.set(stepId, deduped)
    const stepIds = this.stepIdsByRun.get(runId) ?? new Set<string>()
    stepIds.add(stepId)
    this.stepIdsByRun.set(runId, stepIds)
  }

  /** Return (or initialize) the run-scoped v8 FrontierWaveController bound to Store's CapabilityLedger. */
  frontierControllerFor(runId: string, options: Omit<FrontierWaveControllerOptions, 'ledger'> = {}): FrontierWaveController {
    this.trackRunLifecycle(runId)
    const state = this.runState.ensure(runId)
    if (!state.frontierController) {
      state.frontierController = new FrontierWaveController({
        ...options,
        ledger: this.storage.capabilityLedger(runId),
      })
    } else {
      state.frontierController.syncNegativeEdgesFromLedger()
    }
    return state.frontierController
  }

  /**
   * Per-origin SQLite evidence reader (`R4-H-11`):
   *  1. Lifetime per-origin live-response summary across ALL `broker_exchanges` rows for the run
   *     (never truncated by a global 240-row window, so busy origin A can never scroll origin B's
   *     earlier live 2xx response out of visibility).
   *  2. Per-origin bounded probe sample (up to 64 recent rows PER origin) joined with `assignments`
   *     so `detectQuarantinedOrigins` can distinguish Phase-0 / host-originated probes from
   *     arbitrary investigation worker traffic and apply `originQuarantineWindowMs`.
   */
  private queryPerOriginQuarantineEvidence(
    runId: string,
    originsToSample: readonly string[],
  ): {
    everLiveOrigins: Set<string>
    everReachableOrigins: Set<string>
    perOriginProbes: QuarantineObservedExchange[]
  } {
    const everLiveOrigins = new Set<string>()
    const everReachableOrigins = new Set<string>()
    const perOriginProbes: QuarantineObservedExchange[] = []
    try {
      const summaryRows = this.storage.client.prepare(`
        SELECT origin,
               MAX(CASE WHEN status >= 100 AND status < 600 AND status NOT IN (401, 407) AND (status < 520 OR status > 526) THEN created_at ELSE 0 END) AS lastLiveNon401At,
               MAX(CASE WHEN status >= 100 AND status < 600 AND (status < 520 OR status > 526) THEN created_at ELSE 0 END) AS lastReachableAt
        FROM broker_exchanges
        WHERE run_id = ?
        GROUP BY origin
      `).all(runId) as Array<{ origin: string; lastLiveNon401At: number; lastReachableAt: number }>
      for (const row of summaryRows) {
        if (!row.origin) continue
        if (Number(row.lastLiveNon401At) > 0) {
          everLiveOrigins.add(row.origin)
          everReachableOrigins.add(row.origin)
        } else if (Number(row.lastReachableAt) > 0) {
          everReachableOrigins.add(row.origin)
        }
      }
      if (originsToSample.length > 0) {
        const sampleStmt = this.storage.client.prepare(`
          SELECT be.origin,
                 be.path_and_query AS pathAndQuery,
                 be.status,
                 be.persona_handle AS personaHandle,
                 be.created_at AS createdAt,
                 a.phase AS assignmentPhase
          FROM broker_exchanges be
          LEFT JOIN assignments a ON a.id = be.assignment_id
          WHERE be.run_id = ? AND be.origin = ?
          ORDER BY be.created_at DESC
          LIMIT 64
        `)
        for (const origin of originsToSample) {
          const rows = sampleStmt.all(runId, origin) as Array<{
            origin: string
            pathAndQuery: string
            status: number
            personaHandle: string | null
            createdAt: number | null
            assignmentPhase: string | null
          }>
          for (const row of rows) {
            perOriginProbes.push(row)
          }
        }
      }
    } catch { /* best-effort DB read */ }
    return { everLiveOrigins, everReachableOrigins, perOriginProbes }
  }

  /** Reconcile non-running steps against current quarantined + circuit-open origins (`R4-H-12`). */
  private reconcileOriginUnavailableStepsForRun(
    run: Run,
    quarantinedRecords: ReadonlyMap<string, QuarantinedOriginRecord>,
    approvedOrigins?: ReadonlySet<string>,
  ): void {
    const scope = approvedOrigins ?? this.host.approvedOriginsSet(run)
    const circuitOpenOrigins = new Set<string>()
    for (const origin of scope) {
      if (this.broker.isCircuitOpen(origin)) circuitOpenOrigins.add(origin)
    }
    try {
      reconcileUnavailableOriginSteps({
        storage: this.storage,
        run,
        quarantinedOrigins: quarantinedRecords,
        circuitOpenOrigins,
        activeAssignmentIds: new Set(this.host.active.keys()),
      })
    } catch { /* step reconciliation is best-effort inside advisory calls */ }
  }

  /**
   * Record quarantined hosts (`edge_protected` / `unreachable`) on run state, emit a single
   * structured coverage gap per quarantined origin (idempotent via `(runId, goalRevision, origin, category)`),
   * transition non-running steps via `reconcileUnavailableOriginSteps`, and emit telemetry so
   * planner & dispatch concentrate turn budgets on live origins.
   */
  quarantineOrigins(
    run: Run,
    records: readonly QuarantinedOriginRecord[],
    assignmentId?: string,
  ): QuarantinedOriginRecord[] {
    if (!records.length) return []
    const existingMap = this.quarantinedOriginsByRun.get(run.id) ?? new Map<string, QuarantinedOriginRecord>()
    this.quarantinedOriginsByRun.set(run.id, existingMap)
    const gapAssignmentId = assignmentId?.trim() || 'planner:host-quarantine'
    const newlyQuarantined: QuarantinedOriginRecord[] = []
    const now = Date.now()

    for (const rec of records) {
      const origin = rec.origin.trim()
      if (!origin) continue
      const prev = existingMap.get(origin)
      // Preserve an existing `unreachable` diagnosis over a softer `edge_protected` one.
      if (prev && (prev.reason === rec.reason || prev.reason === 'unreachable')) continue
      const stamped: QuarantinedOriginRecord = { ...rec, origin, quarantinedAt: rec.quarantinedAt ?? now }
      existingMap.set(origin, stamped)
      newlyQuarantined.push(stamped)

      const category = stamped.reason === 'edge_protected' ? 'auth-identity' : 'misconfig-exposure'
      const summary = stamped.reason === 'edge_protected'
        ? `Host quarantined (edge_protected): ${stamped.detail}. Excluded from unauthenticated investigation steps; supply an authenticated persona for this origin to test behind the edge auth wall.`
        : `Host quarantined (unreachable): ${stamped.detail}. Excluded from investigation queue to concentrate budget on reachable origins.`
      try {
        this.storage.upsertCoverageEntry(run, gapAssignmentId, {
          origin,
          category,
          status: 'needs_follow_up',
          summary,
          proofGapReason: stamped.reason,
        })
      } catch (err) {
        this.noteLifecycleWarning(run.id, 'quarantineOrigins.upsertCoverageEntry', err, { origin, reason: stamped.reason })
      }
      try {
        this.storage.event(
          run.id,
          'planner.origin_quarantined',
          `Quarantined origin ${origin} (${stamped.reason}): ${stamped.detail}`,
          {
            origin,
            reason: stamped.reason,
            source: stamped.source,
            ...(stamped.observedStatuses?.length ? { observedStatuses: stamped.observedStatuses } : {}),
            ...(typeof stamped.requestsObserved === 'number' ? { requestsObserved: stamped.requestsObserved } : {}),
          },
        )
      } catch { /* telemetry is best-effort */ }
    }
    if (newlyQuarantined.length > 0) {
      this.reconcileOriginUnavailableStepsForRun(run, existingMap)
    }
    return newlyQuarantined
  }

  /**
   * Detect and quarantine edge-protected / dead hosts from Phase-0 output + per-origin broker
   * probes, automatically releasing any previously quarantined origin that has since returned a
   * live response, and reconciling queued steps cleanly (`R4-H-11`, `R4-H-12`).
   */
  refreshQuarantinedOriginsFromPhase0(
    run: Run,
    input: {
      approvedOrigins?: ReadonlySet<string>
      edgeProtectedOrigins?: DetectQuarantinedOriginsInput['edgeProtectedOrigins']
      skippedDeadHosts?: DetectQuarantinedOriginsInput['skippedDeadHosts']
      extraExchanges?: DetectQuarantinedOriginsInput['observedExchanges']
      assignmentId?: string
    },
  ): DetectQuarantinedOriginsResult {
    const approvedOrigins = input.approvedOrigins ?? this.host.approvedOriginsSet(run)
    const personas = [...resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds).values()]
      .map(p => ({ handle: p.handle, originAllowlist: p.originAllowlist }))
    const approvedList = [...approvedOrigins]
    const evidence = this.queryPerOriginQuarantineEvidence(run.id, approvedList)
    const extraWithSource: QuarantineObservedExchange[] = (input.extraExchanges ?? []).map(ex => ({
      ...ex,
      probeSource: ex.probeSource ?? 'phase0',
    }))
    for (const ex of extraWithSource) {
      const origin = (ex.origin ?? '').trim()
      if (!origin) continue
      if (isLiveNon401HttpStatus(ex.status)) {
        evidence.everLiveOrigins.add(origin)
        evidence.everReachableOrigins.add(origin)
      }
    }

    // Release any previously quarantined origin that has now recorded a live response or persona.
    const stored = this.quarantinedOriginsByRun.get(run.id)
    let anyReleased = false
    if (stored) {
      for (const [origin, rec] of [...stored.entries()]) {
        const liveRecovered = evidence.everLiveOrigins.has(origin)
        const personaRecovered =
          rec.reason === 'edge_protected' && hasAuthenticatedPersonaForOrigin(origin, personas)
        if (liveRecovered || personaRecovered) {
          stored.delete(origin)
          anyReleased = true
          try {
            this.storage.event(
              run.id,
              'planner.origin_unquarantined',
              `Released origin ${origin} from ${rec.reason} quarantine (${liveRecovered ? 'live HTTP response observed' : 'authenticated persona available'}).`,
              { origin, previousReason: rec.reason, trigger: liveRecovered ? 'live_response' : 'persona_available' },
            )
          } catch { /* telemetry is best-effort */ }
        }
      }
    }

    const combinedExchanges: QuarantineObservedExchange[] = [
      ...evidence.perOriginProbes,
      ...extraWithSource,
    ]
    const detected = detectQuarantinedOrigins({
      approvedOrigins: approvedList,
      edgeProtectedOrigins: input.edgeProtectedOrigins,
      skippedDeadHosts: input.skippedDeadHosts,
      observedExchanges: combinedExchanges,
      personas,
      everLiveOrigins: evidence.everLiveOrigins,
      everReachableOrigins: evidence.everReachableOrigins,
    })
    if (detected.records.length > 0) {
      this.quarantineOrigins(run, detected.records, input.assignmentId)
    } else if (anyReleased && stored) {
      this.reconcileOriginUnavailableStepsForRun(run, stored, approvedOrigins)
    }
    return detected
  }

  /**
   * Return currently quarantined origin records for `run`. Automatically releases BOTH
   * `edge_protected` (when an authenticated persona OR live non-401 response arrives) AND
   * `unreachable` (when a live non-401 response arrives, or a reachable response with an
   * authenticated persona arrives), and samples unexamined origins strictly per origin (`R4-H-11`).
   */
  getQuarantinedOriginRecords(
    run: Run,
    approvedOrigins?: ReadonlySet<string>,
  ): Map<string, QuarantinedOriginRecord> {
    const scope = approvedOrigins ?? this.host.approvedOriginsSet(run)
    const personas = [...resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds).values()]
      .map(p => ({ handle: p.handle, originAllowlist: p.originAllowlist }))
    const stored = this.quarantinedOriginsByRun.get(run.id)
    const unexamined = [...scope].filter(origin => !stored?.has(origin))
    const evidence = this.queryPerOriginQuarantineEvidence(run.id, unexamined)

    const out = new Map<string, QuarantinedOriginRecord>()
    let anyReleased = false
    if (stored) {
      for (const [origin, rec] of [...stored.entries()]) {
        if (scope.size > 0 && !scope.has(origin)) continue
        const hasLive = evidence.everLiveOrigins.has(origin)
        const hasPersona = hasAuthenticatedPersonaForOrigin(origin, personas)
        const shouldRelease =
          hasLive
          || (rec.reason === 'edge_protected' && hasPersona)
          || (rec.reason === 'unreachable' && evidence.everReachableOrigins.has(origin) && hasPersona)
        if (shouldRelease) {
          stored.delete(origin)
          anyReleased = true
          try {
            this.storage.event(
              run.id,
              'planner.origin_unquarantined',
              `Released origin ${origin} from ${rec.reason} quarantine (${hasLive ? 'live HTTP response observed' : 'authenticated persona available'}).`,
              { origin, previousReason: rec.reason, trigger: hasLive ? 'live_response' : 'persona_available' },
            )
          } catch { /* telemetry is best-effort */ }
          continue
        }
        out.set(origin, rec)
      }
    }

    // Detect any newly observed per-origin dead/401-wall hosts from host-originated probes
    // (covers resumed runs or direct planner invocations without a preceding Phase-0 baseline capture).
    const sampleableUnexamined = unexamined.filter(origin => !evidence.everLiveOrigins.has(origin))
    if (sampleableUnexamined.length > 0 && evidence.perOriginProbes.length > 0) {
      const detected = detectQuarantinedOrigins({
        approvedOrigins: sampleableUnexamined,
        observedExchanges: evidence.perOriginProbes,
        personas,
        everLiveOrigins: evidence.everLiveOrigins,
        everReachableOrigins: evidence.everReachableOrigins,
      })
      if (detected.records.length > 0) {
        this.quarantineOrigins(run, detected.records)
        const updatedMap = this.quarantinedOriginsByRun.get(run.id)
        for (const rec of detected.records) {
          out.set(rec.origin, updatedMap?.get(rec.origin) ?? rec)
        }
      }
    }

    if (anyReleased) {
      this.reconcileOriginUnavailableStepsForRun(run, out, scope)
    }
    return out
  }

  /**
   * Return currently quarantined origin set for `run`. Delegates to
   * {@link getQuarantinedOriginRecords} so live-response release and per-origin detection stay in
   * one authoritative path.
   */
  getQuarantinedOriginSet(run: Run, approvedOrigins?: ReadonlySet<string>): Set<string> {
    return new Set(this.getQuarantinedOriginRecords(run, approvedOrigins).keys())
  }

  /** Union of currently quarantined origins and circuit-open origins for `run` (`R4-H-12`). */
  unavailableOriginsForRun(run: Run, approvedOrigins?: ReadonlySet<string>): Set<string> {
    const scope = approvedOrigins ?? this.host.approvedOriginsSet(run)
    const unavailable = this.getQuarantinedOriginSet(run, scope)
    for (const origin of scope) {
      if (this.broker.isCircuitOpen(origin)) unavailable.add(origin)
    }
    return unavailable
  }

  private approvedAsset(run: Run, origin: string): Candidate | undefined {
    return run.candidates.find(c => c.origin === origin && run.approved.includes(c.id))
  }

  /**
   * Phase-0 deterministic surface discovery (CT/DNS subdomain admission, `runPhase0Recon` crawl,
   * graphwire bookkeeping). Idempotent on `phase0CompletedAt`, so a resumed run never maps twice.
   * Without `ctx` it claims its own `threat_model` worker.
   */
  async runPhase0IfNeeded(run: Run, task: CoordinatorTask): Promise<void>
  async runPhase0IfNeeded(run: Run, task: CoordinatorTask, ctx: Phase0Context): Promise<Phase0Outcome>
  async runPhase0IfNeeded(run: Run, task: CoordinatorTask, ctx?: Phase0Context): Promise<Phase0Outcome | void> {
    if (!ctx) return this.runStandalonePhase0(run, task)
    let freshRun = this.storage.run(run.id), { grant, secrets } = ctx
    const { job, claimed, approvedOrigins, approvedAssets, reposDir } = ctx
    // 0b. Persist initial dynamic step budget from pre-existing endpoints + suspects
    this.storage.updateRunDynamicStepBudget(freshRun.id, computeDynamicStepBudget(this.storage, freshRun.id))

    // 0c. Zero-LLM Phase-0 deterministic surface mapper (runs before LLM Turn 1)
    const phase0RootExchanges = new Map<string, BrokerExchangeResult>()
    if (!freshRun.phase0CompletedAt && approvedOrigins.size > 0 && this.host.authorize(job)) {
      // Passive CT-log + live DNS subdomain discovery for public HTTPS origins only (skipped for local-lab/localhost, shared-PaaS, SaaS, and third-party CNAME hosts).
      if (
        freshRun.sourceMode !== 'prepared' &&
        freshRun.capabilityTier > 0 &&
        this.storage.project(freshRun.projectId).environment === 'public'
      ) {
        try {
          const discoverableOrigins = [...approvedOrigins].filter(origin => {
            if (isSharedPaasOrigin(origin) || isMultiTenantSaasOrigin(origin)) return false
            if (extractDiscoverableApex(origin) === null) return false
            const asset = approvedAssets.find(a => a.origin === origin)
            if (asset && (asset.thirdParty || (asset.dnsSource?.externalAliases?.length ?? 0) > 0)) return false
            return true
          })
          if (discoverableOrigins.length > 0) {
            const subResult = await discoverSubdomainsForOrigins(discoverableOrigins, {
              signal: task.controller.signal,
            })
            if (subResult.queriedApexes.length > 0) {
              const applied = applyDiscoveredSubdomainsToRun(this.storage, freshRun.id, subResult, approvedOrigins)
              if (applied.admitted.length > 0) {
                for (const cand of applied.admitted) {
                  if (isSharedPaasOrigin(cand.origin) || isMultiTenantSaasOrigin(cand.origin)) continue
                  job.origins.add(cand.origin)
                  if (!approvedAssets.some(a => a.origin === cand.origin)) {
                    approvedAssets.push(cand)
                  }
                }
                freshRun = this.storage.run(freshRun.id)
                const refreshed = this.host.buildGrant(job, freshRun, approvedOrigins)
                grant = refreshed.grant
                secrets = refreshed.secrets
              }
            }
          }
        } catch {
          // Passive CT discovery must never fail or block Phase-0
        }
      }
      try {
        const phase0Browser = freshRun.capabilityTier >= 2 ? this.browser : undefined
        if (!phase0Browser) {
          const firstOrigin = [...approvedOrigins][0] ?? 'run'
          this.emitPreconditionUnmet(freshRun.id, {
            dedupeKey: `phase0:browser:${freshRun.capabilityTier}`,
            origin: firstOrigin,
            precondition: freshRun.capabilityTier < 2 ? 'tier' : 'browser',
            vulnClass: 'dom-xss',
            required: freshRun.capabilityTier < 2 ? 'tier>=2' : 'browser_available',
            observed: freshRun.capabilityTier < 2 ? `tier=${freshRun.capabilityTier}` : 'browser=unavailable',
            method: 'GET',
            route: '*',
            skippedCount: Math.max(1, approvedOrigins.size),
            source: 'planner.phase0_browser_crawl',
          })
        }
        const reconResult = await runPhase0Recon({
          storage: this.storage,
          runId: freshRun.id,
          scopeRevision: freshRun.scopeRevision,
          tier: freshRun.capabilityTier,
          origins: prioritizePhase0Origins([...approvedOrigins], [...(grant.personas?.values() ?? [])].flatMap(p => p.originAllowlist), this.storage.project(freshRun.projectId).seeds),
          budgetRequests: freshRun.budgetRequests,
          reposDir,
          personas: sortPersonasLowPrivFirst([...(grant.personas?.values() ?? [])]).map(p => p.handle),
          broker: this.broker,
          browser: phase0Browser,
          canaryBroker: this.canaryBroker,
          grant,
          signal: task.controller.signal,
          assignmentId: claimed.id,
          onExchange: ex => {
            if (ex.method === 'GET' && ex.pathAndQuery === '/' && !phase0RootExchanges.has(ex.origin)) phase0RootExchanges.set(ex.origin, ex)
            const savedId = recordBrokerExchange(this.storage, freshRun, claimed.id, ex, secrets).id
            recordPhase0ExchangeInRunCatalog(freshRun.id, ex, secrets) // live WorldState feed; no-op without a registered run catalog
            return savedId
          },
        }) as Awaited<ReturnType<typeof runPhase0Recon>> & Phase0GraphwireExtras & {
          edgeProtectedOrigins?: DetectQuarantinedOriginsInput['edgeProtectedOrigins']
        }
        // v6 graphwire: the ranked plan bounds probe breadth without trimming the store, and
        // AST code→runtime hypotheses become prioritized leads for the floor/agentic lane.
        this.host.probePlans.record(this.storage, freshRun.id, reconResult.probePlan)
        this.host.seedCodeToRuntimeLeads(this.storage.run(freshRun.id), claimed, reconResult.codeToRuntimeHypotheses ?? [])
        this.refreshQuarantinedOriginsFromPhase0(this.storage.run(freshRun.id), {
          approvedOrigins,
          edgeProtectedOrigins: reconResult.edgeProtectedOrigins,
          skippedDeadHosts: reconResult.skippedDeadHosts,
          extraExchanges: [...phase0RootExchanges.values()].map(ex => ({
            origin: ex.origin,
            status: ex.status,
            pathAndQuery: ex.pathAndQuery,
          })),
          assignmentId: claimed.id,
        })
        this.storage.updateRunDynamicStepBudget(freshRun.id, computeDynamicStepBudget(this.storage, freshRun.id))
      } catch {
        // Phase-0 failure must not block threat model progression
      }
    }
    return { freshRun, grant, secrets, phase0RootExchanges }
  }

  /** Pre-v9 hook: Phase-0 for every unmapped live run (white-box included), then the fresh row so v9 bootstraps from the mapped surface. */
  async prepareRunForV9(run: Run, task: CoordinatorTask): Promise<ReturnType<Store['run']>> {
    if (this.needsPhase0BeforeV9(run)) await this.runPhase0IfNeeded(run, task)
    return this.storage.run(run.id)
  }

  /** Phase-0 runs before v9 until the live surface is mapped (local-lab included). Linked repos / JSON OpenAPI specs never skip it (white-box + authenticated
   *  scans still need the browser crawl); only a pre-seeded declared (non-`surface_probe`) surface covering every approved persona-allowlisted origin does. */
  needsPhase0BeforeV9(run: Run): boolean {
    if (run.phase0CompletedAt || run.capabilityTier === 0) return false
    const mapped = (origin?: string) => endpointSources.some(source => source !== 'surface_probe' && this.storage.listEndpoints(run.id, { source, ...(origin ? { origin } : {}), limit: 1 }).length > 0)
    if (!mapped()) return true
    return [...resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds).values()].some(p => p.originAllowlist.some(o => !mapped(o) && run.candidates.some(c => c.origin === o && run.approved.includes(c.id))))
  }

  /** Claim a leased `threat_model` assignment over all approved origins and register it as active. */
  private claimThreatModelWorker(run: Run, approvedAssets: Run['candidates'], task: CoordinatorTask, title: string, summary: string): { claimed: Assignment; job: Active } {
    const origins = [...new Set(approvedAssets.map(a => a.origin))]
    const worker = this.storage.makeWorker(run, 'threat_model', approvedAssets[0], title, summary, { sourceOrigins: origins })
    const claimed = this.storage.updateWorker(worker.id, { status: 'running', lease: randomUUID(), leaseExpiresAt: Date.now() + 10 * 60_000 })!
    const job: Active = { assignment: claimed, origins: new Set(origins), controller: task.controller }
    this.host.active.set(claimed.id, job)
    return { claimed, job }
  }

  private async runStandalonePhase0(run: Run, task: CoordinatorTask): Promise<void> {
    const freshRun = this.storage.run(run.id)
    const approvedAssets = freshRun.candidates.filter(c => freshRun.approved.includes(c.id))
    const approvedOrigins = new Set(approvedAssets.map(a => a.origin))
    if (freshRun.phase0CompletedAt || approvedOrigins.size === 0) return
    const { claimed, job } = this.claimThreatModelWorker(freshRun, approvedAssets, task, 'Phase-0 Surface Discovery',
      `Map the deterministic surface (endpoints, JS, forms, subdomains) of ${approvedAssets.length} approved hosts before planning.`)
    try {
      const { grant, secrets } = this.host.buildGrant(job, freshRun, approvedOrigins)
      const { reposDir } = this.host.projectReposMount(freshRun.projectId)
      const outcome = await this.runPhase0IfNeeded(freshRun, task, { job, claimed, approvedOrigins, approvedAssets, reposDir, grant, secrets })
      if (this.storage.worker(claimed.id).status !== 'running') return
      const latest = this.storage.run(freshRun.id)
      const endpoints = this.storage.listEndpoints(freshRun.id, { limit: 250 }).length
      this.host.completeWorker(claimed, latest, latest.phase0CompletedAt
        ? `Phase-0 surface discovery mapped ${endpoints}${endpoints >= 250 ? '+' : ''} endpoints across ${approvedOrigins.size} approved hosts.`
        : 'Phase-0 surface discovery did not complete; planning continues from the approved roots.', [], undefined, outcome.secrets)
    } finally {
      this.host.active.delete(claimed.id)
    }
  }

  async runPostConfirmationVariantSweep(
    run: Run,
    findingRow: typeof findings.$inferSelect,
    reposDir: string,
    mountedRepos: readonly string[],
  ) {
    const locs = findingRow.finding.codeLocations ?? []
    const primaryLoc = locs[0]
    if (!primaryLoc) return

    const approvedOrigins = this.host.approvedOriginsSet(run)
    const targetOrigin = approvedOrigins.has(findingRow.finding.origin)
      ? findingRow.finding.origin
      : [...approvedOrigins][0]
    if (!targetOrigin) return
    const asset = this.approvedAsset(run, targetOrigin) ?? run.candidates.find(c => run.approved.includes(c.id))
    if (!asset) return

    // 1. Fast deterministic sibling pattern sweep over mounted /repos (matches static_ast_proof ruleOrPattern or primary call signature)
    const searchTokens: string[] = []
    if (findingRow.replaySpecId) {
      try {
        const sp = this.storage.getReplaySpec(run.id, findingRow.replaySpecId)
        if (sp.spec.kind === 'static_ast_proof' && sp.spec.ruleOrPattern.trim()) {
          searchTokens.push(sp.spec.ruleOrPattern.trim())
        }
      } catch { /* ignore */ }
    }
    const safePrimary = resolveSafeVariantSweepLocation(
      reposDir,
      primaryLoc.repo,
      primaryLoc.file,
      mountedRepos,
      VARIANT_SWEEP_MAX_FILE_BYTES,
    )
    if (safePrimary) {
      try {
        const lines = readFileSync(safePrimary.realPath, 'utf8').split('\n')
        const lineText = lines[Math.max(0, primaryLoc.startLine - 1)] ?? ''
        const callSig = /[A-Za-z_$][A-Za-z0-9_$]*\.[A-Za-z_$][A-Za-z0-9_$]*\s*\([^)]*\)/.exec(lineText)
        if (callSig && !searchTokens.includes(callSig[0])) searchTokens.push(callSig[0])
      } catch { /* ignore */ }
    }

    const siblingHits = collectVariantSweepSiblingHits(reposDir, mountedRepos, searchTokens, locs)
    const seenHit = new Set<string>(siblingHits.map(h => `${h.repo}:${h.file}:${h.line}`))

    // 2. Also invoke runVariantSweepForFinding (semantic-audit.ts) when no direct deterministic sibling hits were found
    if (siblingHits.length === 0) {
      try {
        const currentRun = this.storage.run(run.id)
        const profiles = privateModelProfiles(this.storage)
        const sweepRes = await runVariantSweepForFinding({
          storage: this.storage,
          run: currentRun,
          backend: this.backend,
          reposDir,
          mountedRepos,
          approvedOrigins: [...approvedOrigins],
          modelProfiles: resolveProfilePoolForRole('reasoning', profiles),
          signal: AbortSignal.timeout(15_000),
        }, {
          finding: findingRow.finding,
          mountedRepos,
        })
        for (const s of sweepRes.newSuspects) {
          const key = `${s.repo}:${s.file}:${s.line}`
          if (seenHit.has(key)) continue
          seenHit.add(key)
          siblingHits.push({ repo: s.repo, file: s.file, line: s.line, preview: s.hypothesis.slice(0, 180) })
        }
      } catch { /* best-effort */ }
    }

    if (siblingHits.length === 0) return

    const currentRun = this.storage.run(run.id)
    const existingSteps = this.storage.listChainSteps(currentRun.id, currentRun.goalRevision)
    const existingTitles = new Set(existingSteps.map(s => s.title.trim().toLowerCase()))
    for (const hit of siblingHits.slice(0, 12)) {
      const title = `Variant sweep · ${hit.file}:${hit.line} (sibling of ${findingRow.finding.title.slice(0, 60)})`
      if (existingTitles.has(title.toLowerCase())) continue
      const specialistProfile = routeStepToSpecialist({
        title: `${title} ${findingRow.finding.title}`,
        hypothesis: hit.preview,
        category: findingRow.finding.category,
      })
      this.storage.addChainStep(currentRun, {
        title,
        hypothesis: `Post-confirmation Variant Sweep matched sibling pattern of confirmed finding ${findingRow.id} (${findingRow.finding.title}) at ${hit.repo}/${hit.file}:${hit.line}: ${hit.preview}`,
        category: findingRow.finding.category ?? 'broken-access-control',
        priority: 92,
        targetAssetIds: [asset.id],
        skills: ['source-first-audit', 'bola-idor-race', 'false-positive-elimination'],
        sourceOrigins: [targetOrigin],
        specialistProfile,
      })
      existingTitles.add(title.toLowerCase())
    }
    this.storage.event(
      currentRun.id,
      'variant_sweep.complete',
      `Variant sweep for finding "${findingRow.finding.title}" discovered ${siblingHits.length} sibling target(s).`,
      { findingId: findingRow.id, siblingsFound: siblingHits.length },
    )
  }

  /** Legacy helper retained for `execution.ts` compatibility; prefers structured step targets. */
  stepMentionedRoutes(step: Pick<ChainStep, 'title' | 'hypothesis'> & { id?: string }): string[] {
    if (step.id) {
      const structured = this.structuredStepTargets.get(step.id)
      if (structured && structured.length > 0) {
        return [...new Set(structured.map(t => normalizeConfirmedRouteTemplate(t.route)).filter(Boolean))]
      }
    }
    return [...new Set(templatesMentionedInText(`${step.title} ${step.hypothesis}`).map(normalizeConfirmedRouteTemplate))]
  }

  pageAll<T>(fetchPage: (offset: number, limit: number) => readonly T[], pageSize = 500): T[] {
    return collectAllPages(fetchPage, pageSize)
  }

  // --- Coordinator Chat ---

  startCoordinator(run: Run, profiles: readonly ResolvedModelProfile[]) {
    if (this.host.coordinator.has(run.id)) return
    const thread = this.storage.db.select().from(messages).where(and(
      eq(messages.runId, run.id), eq(messages.threadId, run.coordinatorId),
    )).orderBy(asc(messages.createdAt)).all()
    const answered = new Set(thread.map(item => item.replyTo))
    const next = thread.find(item => item.role === 'operator' && !answered.has(item.id) &&
      item.id !== run.reviewPlan?.goalMessageId && !item.content.startsWith('Steering hint:') &&
      this.host.shouldCoordinatorAnswer(item.content))
    if (!next) return
    this.host.resetBoardHops(run)

    const controller = new AbortController()
    const task: CoordinatorTask = { controller, goalRevision: run.goalRevision, scopeRevision: run.scopeRevision }
    this.host.coordinator.set(run.id, task)

    const detail = this.storage.runDetail(run.id)
    const history = workerHistory(run, detail.assignments)
    const currentWorkers = detail.assignments.filter(worker => !history.has(worker.id))
    const prompt = coordinatorPrompt({
      phase: run.phase,
      status: run.status,
      approved: run.approved.length,
      queued: currentWorkers.filter(w => w.status === 'queued').length,
      complete: currentWorkers.filter(w => w.status === 'complete').length,
      question: next.content,
      capabilityTier: run.capabilityTier,
      facts: detail.facts.filter(f => !f.tainted).length,
      confirmedFindings: detail.findings.filter(f => f.status === 'confirmed').length,
      pendingFindings: detail.findings.filter(f => f.status === 'pending').length,
      pendingApprovals: detail.approvals.filter(a => a.status === 'pending').length,
      spentUsd: run.spentUsd,
      budgetUsd: run.budgetUsd,
      spentRequests: run.spentRequests,
      budgetRequests: run.budgetRequests === 0 ? 'unlimited' : run.budgetRequests,
      turnsUsed: run.turnsUsed,
    })

    const runTurn = async (signal: AbortSignal) => {
      try {
        const answer = await agentTurn({
          directory: this.storage.directory,
          sessionId: run.coordinatorId,
          requestId: `${next.id}:${run.goalRevision}:${run.scopeRevision}`,
          profiles: resolveProfilePoolForRole('fast', profiles),
          scenario: 'coordinator',
          roleAffinity: 'fast',
          thinkingLevel: 'off',
          prompt,
          signal,
          ...llmRunHooks(this.storage, run.id),
        })
        if (!this.host.currentCoordinator(run.id, task)) return
        this.storage.transaction(() => {
          this.storage.message(run.id, run.coordinatorId, 'coordinator', answer, next.id)
          this.storage.event(run.id, 'coordinator.reply', 'The coordinator replied.')
        })
      } catch {
        if (!this.host.currentCoordinator(run.id, task)) return
        this.storage.transaction(() => {
          this.storage.message(run.id, run.coordinatorId, 'kovo',
            'The coordinator could not reach the model. Review the workflow for current progress.', next.id)
          this.storage.event(run.id, 'coordinator.unavailable', 'The coordinator could not complete its reply.')
        })
      } finally {
        this.host.coordinator.delete(run.id)
      }
    }

    if (this.host.spawnRunTask) {
      this.host.spawnRunTask(run.id, 'coordinator', runTurn, { controller })
    } else {
      void runTurn(controller.signal)
    }
  }

}
