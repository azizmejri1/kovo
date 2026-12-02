import { randomUUID } from 'node:crypto'
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { lstat, readdir, readFile } from 'node:fs/promises'
import { basename, extname, isAbsolute, join, relative, resolve as resolvePath, sep } from 'node:path'
import { and, asc, eq, inArray } from 'drizzle-orm'
import {
  defaultWorkerConcurrency, endpointSources, isLocalLabEnvEnabled, maxWorkerConcurrency, responseCheckIds, workerHistory,
  type AssessmentCheckId, type Candidate, type CheckCoverage, type Finding, type ResponseCheckId, type ThreatModelSummary,
} from '../../../domain.ts'
import type { PlannerView, StepBudget, StepProposal, StepSource } from '../spi.ts'
import { composeStepSources, STEP_SOURCES } from './step-sources.ts'
import { suppliedResponseLabel } from '../../../report-summary.ts'
import { isContinuableStepStatus } from '../../../step-status.ts'
import { accessPolicyReviews } from '../../access-policy-checks.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../../safety-primitives.ts'; export { isSensitiveRepoEntry, isSensitiveRepoRelativePath }
import { defaultRetryGovernor } from '../../runtime/llm/retry-backoff.ts'
import { settleOrReport, settleOrReportAsync } from '../../run-disposers.ts'
import {
  agentTurn,
  classifyHostTier,
  coordinatorPrompt,
  detLeadsFromParentFacts,
  routeStepToSpecialist,
  threatModelPrompt,
  type AlreadyConfirmedRef,
  type DetLeadSummary,
  type UnconfirmedSurfaceRef,
} from '../../runtime/agent/agent-session.ts'
import {
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  assertAssignmentBriefSize,
  buildAssignmentBrief, classifyPersonaPrivilege, selectBriefRoutes,
  type MissionKind,
} from '../assignments/assignment-brief.ts'
import {
  BrokerCircuitOpen,
  BrokerDenied,
  type BrokerExchangeResult,
  type Grant,
  type PublicObservation,
} from '../../boundary/transport/broker.ts'
import {
  CapabilityLedger, DERIVED_CAPABILITY_HANDLE_RE, computeArtifactDigest, finalizeHopCheckpointBrief, formatDerivedCapabilityHandle,
  sanitizeCheckpointHandleRef, sanitizeCheckpointText, type AddCapabilityInput, type CapabilityKind, type CapabilitySurface,
  type CausalEdge, type HopCheckpointBrief, type HopProofDraft, type HopWorkflowNotebook,
  // R2 proof-carrying rotation handoff: parent-context resolution, repair budget & prompt context.
  collectParentHopCheckpointBriefs, isActiveProofDraft, isSearchDiscoveryContinuation, parseDeclaredHopsFromText, parseHopCheckpointBriefJson,
  renderHopContinuationRepairContext, resolveContinuationParentContext, resolveHopContinuationBudget,
} from '../../capability-ledger.ts'
import { extractCoverageEvidenceMetadata, normalizeOriginForCoverage } from '../../coverage-category.ts'
import { extractSpecDedupeFields, normalizeEndpointTemplate } from '../../core/dedup/dedupe.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { buildWave1UncoveredOriginFallbackSteps, canonicalPlannerDedupeFamily, classifyRepoDirTier, resolveWave1MultiOriginFallback, selectBalancedRepoSourceCandidates } from './exec-recon-multiorigin.ts'
import { meetsBaseline, type EvidenceReview } from '../../evidence-checks.ts'
import {
  CHAIN_CONTINUATION_SKILL_PREFIX, DEFAULT_MAX_ORIGIN_SHARE, DET_LEAD_STEP_PRIORITY, DRY_ROUND_LIMIT,
  FrontierDispatcher, FrontierWaveController, MAX_CHAIN_CONTINUATIONS, MAX_GENERIC_WAVE1_CHAIN_CONTINUATIONS,
  MAX_RETRYABLE_STEP_RETRIES, RunOrchestrationStateStore, TIER_A_MAX_SEEDED_STEPS, TIER_A_STEP_PRIORITY,
  WHITEBOX_BLACKBOX_CAP_PRIORITY, WHITEBOX_TIER_A_MAX_SEEDED_STEPS, applyCrownJewelStepBudget,
  buildBolaTestQueue, classifyHostHeuristic, collectAllPages, compactChainTitle, compactText,
  computeDynamicStepBudget, computeHostTiers, confirmedCategoryFamily, coordinatorSchedulerDecision,
  detLeadCategory, detLeadEvidenceGate, detLeadSkills, detLeadUnlocksReinvestigation, detectQuarantinedOrigins,
  dispatchableReadySteps, emptyDispatchFunnel, enforcePerOriginFairness, evaluateDispatchStop,
  hasAuthenticatedPersonaForOrigin, isGenericWave1BoundaryChainStep, extractContinuationDepth,
  formatHopCheckpointForAssignment, hardChainStepsCeiling, hostTierOrder, isDetLeadDispatchStep,
  isLiveNon401HttpStatus, isMultiHopChainStep, isRetryableChainStepStatus, nextPlannerDryRounds, nextPlannerEmptyRounds, passOneCoverage, remainingChainStepBudget,
  permanentlyBlockedStepIds, plannerResponseSchema, plannerWaveDispatchCap, prioritizeMountedSourceInitialSteps,
  readChainHopsFromFacts, reconcileUnavailableOriginSteps, reinvestigationKey, selectUncoveredHighRiskEndpoints,
  shouldInvokeLlmPlanner, stripJsonFences, structuredCoverageKey, structuredCoverageRouteMethodKey,
  templatesMentionedInText, threatModelResponseSchema, type BolaTestQueueItem,
  type DetectQuarantinedOriginsInput, type DetectQuarantinedOriginsResult, type DispatchFunnelCounts,
  type DispatchStopReason, type FrontierWaveControllerOptions, type QuarantineObservedExchange,
  type QuarantinedOriginRecord, type ReinvestigationGuard, type StructuredStepTarget,
} from '../assignments/exec-dispatch.ts'
import {
  ExecServiceModule,
  llmRunHooks,
  recordBrokerExchange,
  type ExecActiveJob,
  type ExecCapture,
  type ExecCoordinatorTask,
  type ExecCoreServices,
} from '../exec-exchange.ts'
import { buildGreyBoxMultiHopProofObligation, buildGreyBoxThreatModelContext, collectAndPersistGreyBoxBehavioralDossier, evaluateGreyBoxEarlyExitGuard, filterBolaQueueForCollectionDiscovery, prepareMultiHopChainStepForPersistence, selectGreyBoxChainPersonas, structuredPersonasFromGrant, type StructuredMultiHopStepFields } from './greybox-multihop.ts'
import { MAX_CHECKPOINT_BRIEF_BYTES, type VerifiedHopReceiptEvent } from '../../frontier-scheduler.ts'
import { normalizeSearchHop1PlannedSteps } from './greybox-fanout-archetypes.ts'
import {
  dispatchInvestigations,
  extractChainHops,
  formatChainHopsBrief,
  isPendingOobFinding,
  type ChainHop,
  type CoordinatorEndpoint,
  type CoordinatorFinding,
  type DispatchPlan,
} from '../../graph-coordinator.ts'
import {
  classifySurface,
  toCapabilityLedgerSeeds,
  type CapabilitySeedRecord,
  type InvariantHypothesis,
  type SourceFileInput,
  type SynthesizeInvariantsResult,
  type SynthesizerMode,
} from '../../invariant-synthesizer.ts'
import type { LabRunner, LabTargetHandle } from '../../lab-runner.ts'
import { derivePersonaTenancy, planWithWorldGraph, type LlmPlannerDecision } from '../../llm-planner.ts'
import {
  privateModelProfiles,
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../../runtime/llm/model-settings.ts'
import { resolveRunPersonas } from '../../boundary/custody/vault.ts'
import { runPhase0Recon } from '../../discovery/providers/phase0-recon.ts'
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
  MonorepoService,
  ProgramGraph,
  ServiceOriginMapping,
} from '../../discovery/graph/program-graph.ts'
import type { NamedSecret } from '../../redact.ts'
import { responseReview } from '../../response-checks.ts'
import { availableReviewChecks, parseReviewPlan, reviewPlanPrompt, standardChecks } from '../../review-plan.ts'
import {
  HOST_PLANNER_PRODUCER,
  isTrustedHostControlFact,
  type SpawnTaskOptions,
  type SupervisedTask,
} from '../../run-actor.ts'
import { resolveRunSafetyBudgets } from '../../run-safety-budgets.ts'
import { BoundedSeedRetry } from '../run-wallclock-helper.ts'
import { brokerExchanges, coverageEntries, findings, messages, type ChainStepRetryableStatus } from '../../storage/schema.ts'
import { runVariantSweepForFinding } from '../../discovery/audit/semantic-audit.ts'
import type { StaticWorkspaceSnapshot } from '../../static-workspace-snapshot.ts'
import type { Assignment, ChainStep, Fact, Run, Store } from '../../store.ts'
import { extractProgramGraphInWorker, synthesizeInvariantsInWorker } from '../../runtime/sandbox/untrusted-compute-pool.ts'
import { collectWorldGraphFromStore, serializeWorldGraph, worldGraphByteBudget, type WorldGraphProgramGraphInput } from '../../discovery/graph/world-graph.ts'

type Active = ExecActiveJob
type Phase0Grant = Pick<ReturnType<ExecReconPlannerHost['buildGrant']>, 'grant' | 'secrets'>
/** Assignment/grant context `runThreatModel` lends Phase-0 so it runs inside the threat-model worker. */
type Phase0Context = Phase0Grant & { job: Active; claimed: Assignment; approvedOrigins: Set<string>; approvedAssets: Run['candidates']; reposDir: string | undefined }
/** `phase0RootExchanges`: root `GET /` exchanges recorded by Phase-0, reused by the baseline capture. */
type Phase0Outcome = Phase0Grant & { freshRun: ReturnType<Store['run']>; phase0RootExchanges: Map<string, BrokerExchangeResult> }
type Capture = ExecCapture
type CoordinatorTask = ExecCoordinatorTask

const VALID_REFERRER_POLICIES = [
  'no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin',
  'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url',
] as const

const BASELINE_CAPTURE_CONCURRENCY = 6
const BASELINE_CAPTURE_MIN_CONCURRENCY = 1
const BASELINE_CAPTURE_MAX_CONCURRENCY = 12
const BASELINE_CAPTURE_TIMEOUT_MS = 8_000

/** Parse and clamp `KOVO_BASELINE_CAPTURE_CONCURRENCY` to `[1, 12]` (default `6`). */
function resolveBaselineCaptureConcurrency(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.KOVO_BASELINE_CAPTURE_CONCURRENCY
  if (raw === undefined || raw.trim() === '') return BASELINE_CAPTURE_CONCURRENCY
  const parsed = Number(raw.trim())
  if (!Number.isFinite(parsed)) return BASELINE_CAPTURE_CONCURRENCY
  return Math.max(
    BASELINE_CAPTURE_MIN_CONCURRENCY,
    Math.min(BASELINE_CAPTURE_MAX_CONCURRENCY, Math.floor(parsed)),
  )
}

function buildObservationFromHeaders(
  row: { origin: string; finalOrigin: string; status: number; mediaType: string },
  headersObj: Record<string, string>,
): PublicObservation {
  const h = (name: string): string | undefined => headersObj[name.toLowerCase()]
  const transport = h('strict-transport-security') ?? ''
  const ages = transport.split(';').filter(d => /^\s*max-age\s*(?:=|$)/i.test(d))
  const parsedAge = ages.length === 1 ? ages[0].match(/^\s*max-age\s*=\s*(?:"(\d+)"|(\d+))\s*$/i) : null
  const maxAge = parsedAge ? Number(parsedAge[1] ?? parsedAge[2]) : NaN
  const xcto = h('x-content-type-options')
  const cspVal = h('content-security-policy')
  const cspRo = h('content-security-policy-report-only')
  const xfo = h('x-frame-options')
  const frameAncestors = Boolean(cspVal && /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(cspVal))
  const validXfo = Boolean(xfo && /^(?:deny|sameorigin)\s*$/i.test(xfo.split(',', 1)[0]))
  const refRaw = h('referrer-policy')
  const refPolicy: PublicObservation['referrerPolicy'] = refRaw === undefined ? 'absent'
    : refRaw.includes('"') ? 'unrecognized'
      : (refRaw.split(',').map(t => t.trim()).findLast((t): t is typeof VALID_REFERRER_POLICIES[number] => (VALID_REFERRER_POLICIES as readonly string[]).includes(t)) ?? 'unrecognized')
  const srv = h('server')?.trim()
  return {
    origin: row.origin, finalOrigin: row.finalOrigin, status: row.status, mediaType: row.mediaType || 'unknown',
    transportMaxAge: Number.isSafeInteger(maxAge) && maxAge >= 0 ? maxAge : null,
    includeSubDomains: /(?:^|;)\s*includeSubDomains\s*(?:;|$)/i.test(transport),
    source: 'public response',
    contentTypeOptions: xcto === undefined ? 'absent' : xcto.split(',', 1)[0].trim().toLowerCase() === 'nosniff' ? 'nosniff' : 'unrecognized',
    referrerPolicy: refPolicy,
    contentSecurityPolicy: cspVal !== undefined ? (cspVal.trim() ? 'enforced' : 'unrecognized') : cspRo !== undefined ? (cspRo.trim() ? 'report-only' : 'unrecognized') : 'absent',
    frameProtection: frameAncestors && validXfo ? 'both' : frameAncestors ? 'csp-frame-ancestors' : validXfo ? 'x-frame-options' : xfo !== undefined ? 'unrecognized' : 'absent',
    serverDisclosure: h('x-powered-by') ? 'technology' : !srv ? 'absent' : /(?:\d|\/|next|express|php|asp\.net|nginx|apache)/i.test(srv) ? 'technology' : 'generic',
  }
}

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

export interface PlannerConfirmedRef extends AlreadyConfirmedRef {
  hasCompositeReceipt?: boolean
}

export type DuplicatePlannedStepReason = 'already_confirmed' | 'in_flight' | null

export interface PlannedStepDedupeCandidate {
  title: string
  hypothesis: string
  category?: string | null
  origins?: readonly string[]
  sourceOrigins?: readonly string[]
  skills?: readonly string[]
  dependsOnFactIds?: readonly string[]
  dependsOnStepIds?: readonly string[]
  checkpointCapId?: string | null
  trialIndex?: number
  structuredTargets?: readonly StructuredStepTarget[]
}

const IN_FLIGHT_STEP_STATUSES = new Set<ChainStep['status']>(['pending', 'ready', 'running'])

/** Canonical `(origin, normalizedRoute, classFamily)` dedupe key for planner/dispatch suppression. */
export function plannerDedupeTupleKey(origin: string, route: string, categoryOrClass: string): string | null {
  const cleanOrigin = origin.trim()
  const normRoute = normalizeConfirmedRouteTemplate(route)
  if (!cleanOrigin || !normRoute || normRoute === '/') return null
  const rawClass = (categoryOrClass ?? '').trim()
  if (!rawClass) return null
  const family = canonicalPlannerDedupeFamily(rawClass, confirmedCategoryFamily)
  if (!family) return null
  return `${cleanOrigin}\u0000${normRoute}\u0000${family}`
}

/** Build confirmed `(origin, normalizedRoute, classFamily)` and composite-confirmed lookup sets. */
export function buildConfirmedTupleKeySets(confirmed: readonly PlannerConfirmedRef[]): {
  all: Set<string>
  composite: Set<string>
  compositeRoutes: Set<string>
} {
  const all = new Set<string>()
  const composite = new Set<string>()
  const compositeRoutes = new Set<string>()
  for (const ref of confirmed) {
    const origin = ref.origin?.trim()
    const normRoute = normalizeConfirmedRouteTemplate(ref.path)
    if (!origin || !normRoute || normRoute === '/') continue
    if (ref.hasCompositeReceipt) {
      compositeRoutes.add(`${origin}\u0000${normRoute}`)
    }
    const probeClass = ref.probeClass?.trim()
    if (!probeClass) continue
    const tupleKey = plannerDedupeTupleKey(origin, normRoute, probeClass)
    if (!tupleKey) continue
    all.add(tupleKey)
    if (ref.hasCompositeReceipt) {
      composite.add(tupleKey)
    }
  }
  return { all, composite, compositeRoutes }
}

/** Build active in-flight `(origin, normalizedRoute, classFamily)` tuple set (excludes `trialIndex > 0`). */
export function buildInFlightTupleKeys(
  steps: readonly Pick<ChainStep, 'status' | 'trialIndex' | 'title' | 'hypothesis' | 'category' | 'sourceOrigins'>[],
): Set<string> {
  const keys = new Set<string>()
  for (const step of steps) {
    if (!IN_FLIGHT_STEP_STATUSES.has(step.status)) continue
    if ((step.trialIndex ?? 0) > 0) continue
    const routes = [...new Set(templatesMentionedInText(`${step.title} ${step.hypothesis}`).map(normalizeConfirmedRouteTemplate))]
      .filter(route => route && route !== '/')
    if (!routes.length) continue
    for (const origin of step.sourceOrigins ?? []) {
      for (const route of routes) {
        const key = plannerDedupeTupleKey(origin, route, step.category)
        if (key) keys.add(key)
      }
    }
  }
  return keys
}

function isCompositeVerificationConfirmed(
  proofReceiptObj: Record<string, unknown> | undefined,
  findingEvidence?: Record<string, unknown>,
  compReceiptObj?: Record<string, unknown>,
): boolean {
  const compVer = (
    proofReceiptObj?.compositeVerification
    ?? findingEvidence?.compositeVerification
    ?? compReceiptObj?.verification
  ) as Record<string, unknown> | undefined
  if (compVer && typeof compVer === 'object') {
    if (compVer.confirmed === true || compVer.ok === true) return true
    if (compVer.confirmed === false || compVer.ok === false) return false
  }
  const ver = proofReceiptObj?.verification as Record<string, unknown> | undefined
  if (ver && typeof ver === 'object') {
    return ver.confirmed === true || ver.ok === true
  }
  return false
}

function parseTerminalEndpointCandidate(raw: unknown): { method: string | null; path: string } | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  const withMethod = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/\S*)$/i.exec(trimmed)
  if (withMethod) {
    return { method: withMethod[1]!.toUpperCase(), path: withMethod[2]! }
  }
  if (trimmed.startsWith('/')) {
    return { method: null, path: trimmed }
  }
  return null
}

/** Build normalized confirmed path + `(METHOD, path)` lookup sets for floor-dedupe filtering. */
export function buildConfirmedRouteSets(confirmed: readonly AlreadyConfirmedRef[]): {
  paths: Set<string>
  methodPaths: Set<string>
  anyMethodPaths: Set<string>
} {
  const paths = new Set<string>()
  const methodPaths = new Set<string>()
  const anyMethodPaths = new Set<string>()
  for (const ref of confirmed) {
    const norm = normalizeConfirmedRouteTemplate(ref.path)
    if (!norm || norm === '/') continue
    paths.add(norm)
    const method = ref.method?.trim().toUpperCase()
    if (method && method !== 'ANY') {
      methodPaths.add(`${method} ${norm}`)
    } else {
      anyMethodPaths.add(norm)
    }
  }
  return { paths, methodPaths, anyMethodPaths }
}

/** True when a candidate `(method, path)` matches an already-confirmed floor/agent route template. */
export function isRouteConfirmed(
  candidate: { method?: string | null; path: string },
  sets: { paths: ReadonlySet<string>; methodPaths: ReadonlySet<string>; anyMethodPaths: ReadonlySet<string> },
  options?: { matchAnyMethod?: boolean },
): boolean {
  const norm = normalizeConfirmedRouteTemplate(candidate.path)
  if (!norm || norm === '/') return false
  if (options?.matchAnyMethod) return sets.paths.has(norm)
  if (sets.anyMethodPaths.has(norm)) return true
  const method = candidate.method?.trim().toUpperCase()
  if (!method || method === 'ANY') return sets.paths.has(norm)
  return sets.methodPaths.has(`${method} ${norm}`)
}

export interface ExecReconPlannerHost extends ExecCoreServices {
  /** Shared unified per-run orchestration state store (Move O5). */
  runState?: RunOrchestrationStateStore
  labRunner: LabRunner
  maxDurationMs: number
  /** C2-B: authoritative per-run workload-scaled wall-clock budget (persisted once per run by `Execution`); `maxDurationMs` is the host default. */
  runMaxDurationMs?: (run: { id: string; maxDurationMs?: number }) => number
  active: Map<string, Active>
  coordinator: Map<string, CoordinatorTask>
  probePlans: ProbePlanRegistry
  startedLabRuns: Set<string>
  startedLabHandles: Map<string, LabTargetHandle>
  prePhase0SeededSteps: Map<string, boolean>
  plannerDoneRound: Map<string, number>
  dispatchFunnels: Map<string, DispatchFunnelCounts>
  detLeadConsumed: Set<string>
  tierAStepIds: Set<string>
  tierAFactIds: Set<string>
  approvedOriginsSet: (run: Run) => Set<string>
  authorize: (job: Active) => boolean
  currentCoordinator: (runId: string, task: CoordinatorTask) => boolean
  buildGrant: (job: Active, run: Run, permittedAtAdmission: ReadonlySet<string>) => { grant: Grant; secrets: NamedSecret[]; currentSecrets: () => NamedSecret[] }
  projectReposMount: (projectId: string) => { reposDir?: string; mountedRepos: string[] }
  deterministicLaneKey: (run: Run) => string
  notifyCheckpoint: (runId: string, checkpoint: "phase0" | "post-floor" | "deterministic-lane") => void
  seedCodeToRuntimeLeads: (run: Run, assignment: Assignment, hypotheses: readonly CodeToRuntimeHypothesis[]) => number
  correlateSpecDependencies: (
    freshRun: Run,
    claimed: Assignment,
    specs: ReturnType<Store["listProjectSpecsFull"]>,
    approvedOrigins: ReadonlySet<string>,
    defaultOrigin: string | undefined,
    signal: AbortSignal,
    secrets: readonly NamedSecret[],
  ) => Promise<void>
  runSourceFirstCodeAudit: (run: Run, threatModel: readonly ThreatModelSummary[], profiles: readonly ResolvedModelProfile[], signal: AbortSignal) => Promise<{ suspects: Fact[]; stepsCreated: ChainStep[] }>
  baselineFinding: (run: Run, asset: Candidate, review: EvidenceReview) => typeof findings.$inferSelect | undefined
  saveBaselineFinding: (run: Run, asset: Candidate, review: EvidenceReview, status: Finding["status"], reason: string, evidenceIds: string[], existingId?: string) => void
  completeWorker: (worker: Assignment, run: Run, outcome: string, evidenceIds: string[], checks?: CheckCoverage[], secrets?: readonly NamedSecret[]) => void
  expandEligibleMultiTrialSteps: (run: Run) => void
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

/**
 * Convert an `InvariantSynthesizer` `CapabilitySeedRecord` into a strictly quarantined
 * (`promotionStatus: 'capability_only'`) `CapabilityLedger` node input with a valid opaque handle.
 */
export function seedRecordToLedgerInput(
  seed: CapabilitySeedRecord,
  defaultOrigin = 'unknown',
): AddCapabilityInput {
  const slot = seed.metadata.hypothesisId.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[^A-Za-z0-9]+/, '').slice(0, 60) || 'seed'
  const capId = formatDerivedCapabilityHandle('synth', slot)
  const serviceOrigin = seed.serviceOrigin && seed.serviceOrigin !== 'unknown'
    ? seed.serviceOrigin
    : (defaultOrigin || 'unknown')
  return {
    capId,
    kind: seed.kind,
    promotionStatus: 'capability_only',
    provenance: seed.metadata.mode === 'white-box' ? 'static_analysis' : 'runtime_discovery',
    tenantScope: seed.tenantScope,
    actorPersona: seed.actorPersona,
    serviceOrigin,
    surface: seed.surface,
    temporalState: seed.temporalState,
    artifactDigest: seed.artifactDigest,
    artifactSummary: seed.summary,
    metadata: {
      hypothesisId: seed.metadata.hypothesisId,
      hypothesisKind: seed.metadata.hypothesisKind,
      entity: seed.metadata.entity,
      mode: seed.metadata.mode,
      score: seed.metadata.score,
      ...(seed.metadata.targetRoute ? { targetRoute: seed.metadata.targetRoute } : {}),
      synthCapId: seed.capId,
      synthProvenance: seed.provenance,
    },
  }
}

export interface SeedCapabilityLedgerInvariantsOptions {
  mode?: SynthesizerMode
  graph?: ProgramGraph
  /** Optional Phase-0 / Phase-A `StaticWorkspaceSnapshot` to reuse pre-extracted graph & sources without walking disk or re-parsing. */
  staticSnapshot?: StaticWorkspaceSnapshot
  sourceFiles?: readonly SourceFileInput[]
  services?: readonly MonorepoService[]
  serviceOrigins?: readonly ServiceOriginMapping[]
  compose?: string
  ingress?: string
  reposDir?: string
  mountedRepos?: readonly string[]
  specs?: ReturnType<Store['listProjectSpecsFull']>
  approvedOrigins?: ReadonlySet<string>
  maxHypotheses?: number
  /** Promote high-signal cross-surface / cross-service / lifecycle hypotheses into Wave 1 `chain` steps (default true when tier > 0). */
  promoteWave1Chains?: boolean
  /** Cap on Wave 1 `chain` steps seeded from invariant synthesis (default 6). */
  maxWave1ChainSteps?: number
  /** Optional abort signal propagated to async file collection and worker-isolated `ProgramGraph` extraction. */
  signal?: AbortSignal
}

export interface SeedCapabilityLedgerInvariantsResult {
  mode: SynthesizerMode
  synthesis: SynthesizeInvariantsResult
  seededCount: number
  quarantinedCount: number
  capIds: string[]
  wave1ChainStepsCreated: number
  wave1ChainStepIds: string[]
}

const WAVE1_INVARIANT_KIND_RANK: Record<InvariantHypothesis['kind'], number> = {
  trust_boundary_mismatch: 0,
  policy_asymmetry: 1,
  runtime_surface_asymmetry: 2,
  lifecycle_invariant: 3,
}

const WAVE1_INVARIANT_PRIORITY: Record<InvariantHypothesis['severity'], number> = {
  critical: 96,
  high: 93,
  medium: 90,
  low: 88,
}

function invariantHypothesisSkills(hyp: InvariantHypothesis): string[] {
  const skills = new Set<string>(['multihop-chains', 'chain-primitives', 'false-positive-elimination'])
  if (hyp.kind === 'trust_boundary_mismatch') {
    skills.add('cross-host-chaining')
    skills.add('auth-oauth-oidc')
    if (hyp.capabilityKind === 'parser_or_cache_primitive') skills.add('cache-smuggling-desync')
  } else if (hyp.kind === 'policy_asymmetry' || hyp.kind === 'runtime_surface_asymmetry') {
    skills.add('access-control-bola-bfla')
    if (hyp.surface === 'graphql') skills.add('api-rest-graphql')
    if (hyp.surface === 'ws') skills.add('websocket-cswsh')
    if (hyp.surface === 'storage') skills.add('upload-storage-security')
  } else if (hyp.kind === 'lifecycle_invariant') {
    skills.add('business-logic-workflows')
    skills.add('access-control-bola-bfla')
  }
  return [...skills]
}

function invariantHypothesisCategory(hyp: InvariantHypothesis): string {
  if (hyp.kind === 'lifecycle_invariant') return 'business-logic'
  if (hyp.kind === 'trust_boundary_mismatch' && hyp.capabilityKind === 'identity_session') return 'auth-identity'
  return 'broken-access-control'
}

function extractRouteRefsFromText(texts: readonly string[]): string[] {
  const found: string[] = []
  const seen = new Set<string>()
  const re = /\b(?:(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?(\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{2,120})/g
  for (const text of texts) {
    for (const match of text.matchAll(re)) {
      const method = match[1]?.toUpperCase()
      const rawPath = match[2]!.replace(/[),.;:'"`]+$/, '')
      if (rawPath.length < 2 || rawPath.startsWith('//') || /\.(?:ts|tsx|js|jsx|py|go|java|rb|yml|yaml|json|md)$/i.test(rawPath)) continue
      const ref = method ? `${method} ${rawPath}` : rawPath
      if (seen.has(ref)) continue
      seen.add(ref)
      found.push(ref)
      if (found.length >= 4) return found
    }
  }
  return found
}

const INVARIANT_SCAN_EXT = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.java', '.rb'])
const INVARIANT_SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', '__pycache__'])
const INVARIANT_WALK_YIELD_EVERY = 8

function yieldEventLoopTurn(): Promise<void> {
  return new Promise<void>(resolve => {
    setImmediate(resolve)
  })
}

export type RepoOriginAffinityConfidence =
  | 'exact'
  | 'config'
  | 'host'
  | 'path'
  | 'port'
  | 'live_route'
  | 'hostname_affinity'
  | 'single_origin'
  | 'unmapped'

export interface RepoAffinityDescriptor {
  /** Mounted repo identifier or slug (e.g. `mail-svc`, `owner/payments-api`, `/repos/worker-engine`). */
  repo: string
  /** Optional relative root prefix inside workspace/source files. */
  root?: string
  /** Optional `package.json` `name` field. */
  packageName?: string
  /** Optional `package.json` `homepage` URL or hostname. */
  homepage?: string
  /** Optional explicit hostnames/URLs extracted from config files (`wrangler.toml`, `vercel.json`, `fly.toml`, `.env`, `CNAME`, etc.). */
  configHosts?: readonly string[]
  /** Optional routes declared by this repo in static/AST extraction. */
  declaredRoutes?: readonly string[]
}

export interface LiveOriginEndpointObservation {
  origin: string
  pathTemplate: string
  method?: string
  status?: number | null
  source?: string | null
}

export interface RepoOriginAffinityInput {
  approvedOrigins: readonly string[]
  repos: readonly (string | RepoAffinityDescriptor)[]
  /** Optional pre-computed compose/ingress/AST service-to-origin mappings. */
  serviceOrigins?: readonly ServiceOriginMapping[]
  /** Optional docker-compose YAML text. */
  compose?: string
  /** Optional Kubernetes/Traefik ingress YAML text. */
  ingress?: string
  /** Optional discovered live endpoints per origin for route-overlap cross-matching. */
  liveEndpoints?: readonly LiveOriginEndpointObservation[]
}

export interface RepoOriginAffinityMapping {
  repo: string
  root: string
  origin?: string
  pathPrefix?: string
  confidence: RepoOriginAffinityConfidence
  score: number
  evidence: string[]
}

const AFFINITY_GENERIC_STOPWORDS = new Set([
  'app', 'web', 'svc', 'service', 'server', 'backend', 'frontend', 'bot', 'repo',
  'mono', 'monorepo', 'client', 'ui', 'site', 'core', 'main', 'hub', 'platform',
  'tool', 'tools', 'cli', 'lib', 'pkg', 'sdk', 'www', 'prod', 'production', 'staging',
])

const LIVE_ROUTE_BOILERPLATE = new Set([
  '/', '/health', '/healthz', '/ready', '/readyz', '/livez', '/status', '/ping',
  '/metrics', '/robots.txt', '/favicon.ico', '/sitemap.xml',
])

const STATIC_ONLY_ENDPOINT_SOURCES = new Set(['repo_ast', 'program_graph', 'static_ast', 'code_audit'])

function normalizeRepoRelPath(raw: string): string {
  return raw.trim().replace(/^\/repos\//, '').replace(/^\/+|\/+$/g, '')
}

function repoBasenameSlug(raw: string): string {
  const clean = normalizeRepoRelPath(raw)
  const parts = clean.split('/').filter(Boolean)
  return (parts[parts.length - 1] ?? clean).toLowerCase()
}

function stemAffinityToken(raw: string): string {
  const tok = raw.toLowerCase().replace(/[^a-z0-9]/g, '')
  if (!tok) return ''
  if (tok.length > 5 && tok.endsWith('ers')) return tok.slice(0, -3)
  if (tok.length > 5 && tok.endsWith('er') && !/(?:server|worker|cluster|master|helper|member|folder|header|broker|driver|runner|ledger|docker|center|number|filter|render|router|parser)$/.test(tok)) return tok.slice(0, -2)
  if (tok.length > 5 && tok.endsWith('ing')) return tok.slice(0, -3)
  if (tok.length > 4 && tok.endsWith('ies')) return `${tok.slice(0, -3)}y`
  if (tok.length > 4 && /(?:ches|shes|xes|zes|ses)$/.test(tok)) return tok.slice(0, -2)
  return tok.length > 3 && tok.endsWith('s') && !/(?:ss|us|is|status|access)$/.test(tok) ? tok.slice(0, -1) : tok
}

function tokenizeAffinitySlug(raw: string): string[] {
  return raw
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .map(t => t.trim())
    .filter(Boolean)
}

function extractHostCandidate(raw: string): string | null {
  const trimmed = raw.trim().replace(/^['"`]+|['"`]+$/g, '')
  if (!trimmed) return null
  if (/^https?:\/\//i.test(trimmed)) {
    try { return new URL(trimmed).hostname.toLowerCase() } catch { return null }
  }
  const hostOnly = trimmed.split(/[/:?#]/, 1)[0]?.toLowerCase() ?? ''
  if (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(hostOnly)) {
    return hostOnly
  }
  return null
}

function extractHostsFromConfigText(text: string): string[] {
  const hosts = new Set<string>()
  for (const m of text.matchAll(/https?:\/\/([A-Za-z0-9.-]+)(?::\d+)?/g)) {
    const h = m[1]?.toLowerCase()
    if (h && h.includes('.')) hosts.add(h)
  }
  for (const m of text.matchAll(/\b(?:host|hostname|domain|route|pattern|custom_domain|cname|app_url|public_url|base_url|site_url)\s*[:=]\s*['"]?([A-Za-z0-9.-]+\.[A-Za-z]{2,})/gi)) {
    const h = m[1]?.toLowerCase()
    if (h) hosts.add(h)
  }
  return [...hosts]
}

interface ParsedOriginAffinityInfo {
  origin: string
  hostname: string
  subdomain: string
  apexBrand: string
  subTokens: string[]
  subStems: string[]
  subStemSet: Set<string>
}

function parseOriginAffinityInfo(origin: string): ParsedOriginAffinityInfo | null {
  try {
    const url = new URL(origin)
    const hostname = url.hostname.toLowerCase()
    const labels = hostname.split('.').filter(Boolean)
    let subdomain = hostname
    let apexBrand = ''
    if (labels.length >= 3) {
      // Handle multi-label public suffixes conservatively (e.g. .co.uk) as well as standard 2-label apex (dyad.sh)
      const secondLast = labels[labels.length - 2]!
      const last = labels[labels.length - 1]!
      const isTwoPartTld = last.length === 2 && /^(?:co|com|org|net|gov|edu|ac)$/.test(secondLast) && labels.length >= 4
      const apexStart = isTwoPartTld ? labels.length - 3 : labels.length - 2
      subdomain = labels.slice(0, apexStart).join('.')
      apexBrand = labels[apexStart] ?? ''
    } else if (labels.length === 2) {
      // e.g. `dmail.example` or `upload-logs.example` -> subdomain `dmail` / `upload-logs`, brand `example`
      subdomain = labels[0]!
      apexBrand = labels[1]!
    }
    const subTokens = tokenizeAffinitySlug(subdomain)
    const subStems = [...new Set(subTokens.map(stemAffinityToken).filter(Boolean))]
    return {
      origin,
      hostname,
      subdomain,
      apexBrand,
      subTokens,
      subStems,
      subStemSet: new Set(subStems),
    }
  } catch {
    return null
  }
}

function parseComposeOrIngressHostMatches(
  text: string | undefined,
  approvedHostToOrigin: ReadonlyMap<string, string>,
): Array<{ serviceHint: string; origin: string; source: 'compose' | 'ingress' }> {
  if (!text || !approvedHostToOrigin.size) return []
  const results: Array<{ serviceHint: string; origin: string; source: 'compose' | 'ingress' }> = []
  const lines = text.split(/\r?\n/)
  let currentService = ''
  let currentHost = ''
  for (const rawLine of lines) {
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    // Compose top-level service key under `services:` (`  my-svc:`)
    const svcMatch = /^ {2}([A-Za-z0-9_.-]{1,80}):\s*$/.exec(rawLine)
    if (svcMatch) {
      currentService = svcMatch[1]!.toLowerCase()
      currentHost = ''
    }
    // Ingress host line (`- host: foo.example` or `host: foo.example`)
    const hostLine = /^-?\s*host\s*:\s*['"]?([A-Za-z0-9.-]+)['"]?/.exec(trimmed)
    if (hostLine) {
      currentHost = hostLine[1]!.toLowerCase()
    }
    // Ingress backend service name (`name: my-svc` or `serviceName: my-svc`)
    const ingressSvc = /^(?:name|serviceName)\s*:\s*['"]?([A-Za-z0-9_.-]{1,80})['"]?/.exec(trimmed)
    if (ingressSvc && currentHost) {
      const origin = approvedHostToOrigin.get(currentHost)
      if (origin) {
        results.push({ serviceHint: ingressSvc[1]!.toLowerCase(), origin, source: 'ingress' })
      }
    }
    // Any approved hostname mentioned inside a compose service stanza (Traefik Host(`...`), env VIRTUAL_HOST, etc.)
    if (currentService) {
      const lower = trimmed.toLowerCase()
      for (const [host, origin] of approvedHostToOrigin.entries()) {
        if (lower.includes(host)) {
          results.push({ serviceHint: currentService, origin, source: 'compose' })
        }
      }
    }
  }
  return results
}

function normalizeDeclaredRouteForOverlap(raw: string): string | null {
  const cleaned = raw.trim().replace(/^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+/i, '').split(/[?#]/, 1)[0] ?? ''
  if (!cleaned.startsWith('/')) return null
  const norm = normalizeEndpointTemplate(cleaned)
  if (!norm || LIVE_ROUTE_BOILERPLATE.has(norm.toLowerCase())) return null
  return norm.toLowerCase()
}

/**
 * Deterministic Repo→Origin affinity resolution:
 * 1. Explicit `serviceOrigins`, compose/ingress host rules, `package.json` `homepage`, or config host hints.
 * 2. Live-route overlap cross-matching (live origin returning 2xx/401/403 on routes matching repo's declared routes).
 * 3. Deterministic repo-slug / package-name ↔ hostname token & stem affinity (bipartite highest-score-first).
 * 4. Single-origin fallback ONLY when `approvedOrigins.length === 1`. When `approvedOrigins.length > 1`
 *    and ZERO confident match exists, marks the repo `unmapped` — NEVER dumping onto `approvedOrigins[0]`.
 */
export function resolveRepoOriginAffinity(input: RepoOriginAffinityInput): RepoOriginAffinityMapping[] {
  const uniqueOrigins = [...new Set(input.approvedOrigins.map(o => o.trim()).filter(Boolean))]
  const parsedOrigins = uniqueOrigins
    .map(parseOriginAffinityInfo)
    .filter((info): info is ParsedOriginAffinityInfo => info !== null)
  const approvedOriginSet = new Set(parsedOrigins.map(o => o.origin))
  const approvedHostToOrigin = new Map<string, string>()
  const brandCounts = new Map<string, number>()
  for (const info of parsedOrigins) {
    approvedHostToOrigin.set(info.hostname, info.origin)
    if (info.apexBrand) brandCounts.set(info.apexBrand, (brandCounts.get(info.apexBrand) ?? 0) + 1)
  }
  // Brand tokens that appear as the apex brand on approved origins (e.g. `dyad` for `*.dyad.sh`).
  const brandTokens = new Set<string>(
    [...brandCounts.entries()].filter(([, count]) => count >= 1).map(([brand]) => brand.toLowerCase()),
  )

  const normalizedRepos: Array<{
    descriptor: RepoAffinityDescriptor
    root: string
    slug: string
    pkgSlug: string
  }> = input.repos.map(entry => {
    const desc: RepoAffinityDescriptor = typeof entry === 'string' ? { repo: entry } : entry
    const root = normalizeRepoRelPath(desc.root ?? desc.repo)
    const slug = repoBasenameSlug(desc.repo)
    const rawPkg = (desc.packageName ?? '').trim().toLowerCase()
    const pkgSlug = rawPkg.includes('/') ? (rawPkg.split('/').pop() ?? rawPkg) : rawPkg
    return { descriptor: desc, root, slug, pkgSlug }
  })

  const resolved = new Map<number, RepoOriginAffinityMapping>()
  const claimedOrigins = new Set<string>()

  // Pre-index compose/ingress host rules if supplied.
  const composeIngressHints = [
    ...parseComposeOrIngressHostMatches(input.compose, approvedHostToOrigin),
    ...parseComposeOrIngressHostMatches(input.ingress, approvedHostToOrigin),
  ]

  // --- Pass 1: Explicit serviceOrigins, homepage, configHosts, compose/ingress ---
  for (let i = 0; i < normalizedRepos.length; i += 1) {
    const item = normalizedRepos[i]!
    const { descriptor, root, slug, pkgSlug } = item
    const aliases = new Set<string>([slug, root.toLowerCase(), ...(pkgSlug ? [pkgSlug] : [])].filter(Boolean))

    // 1a. Pre-computed ServiceOriginMapping (from Phase-0 / mapServicesToOrigins)
    const explicitMapping = (input.serviceOrigins ?? []).find(m => {
      if (!m.origin || m.confidence === 'unmapped' || !approvedOriginSet.has(m.origin)) return false
      const mSvc = m.service.toLowerCase()
      const mRoot = m.root ? normalizeRepoRelPath(m.root).toLowerCase() : ''
      return aliases.has(mSvc) || (Boolean(mRoot) && (aliases.has(mRoot) || mRoot.endsWith(`/${slug}`)))
    })
    if (explicitMapping?.origin) {
      resolved.set(i, {
        repo: descriptor.repo,
        root,
        origin: explicitMapping.origin,
        ...(explicitMapping.pathPrefix ? { pathPrefix: explicitMapping.pathPrefix } : {}),
        confidence: explicitMapping.confidence as RepoOriginAffinityConfidence,
        score: 120,
        evidence: explicitMapping.evidence.length ? [...explicitMapping.evidence] : [`explicit service mapping -> ${explicitMapping.origin}`],
      })
      if (!explicitMapping.pathPrefix) claimedOrigins.add(explicitMapping.origin)
      continue
    }

    // 1b. Explicit homepage or configHosts
    const configCandidates = [
      ...(descriptor.homepage ? [descriptor.homepage] : []),
      ...(descriptor.configHosts ?? []),
    ]
    let configOrigin: string | undefined
    let configHostMatched = ''
    for (const rawHint of configCandidates) {
      const host = extractHostCandidate(rawHint)
      if (!host) continue
      const hit = approvedHostToOrigin.get(host)
      if (hit) {
        configOrigin = hit
        configHostMatched = host
        break
      }
    }
    if (configOrigin) {
      resolved.set(i, {
        repo: descriptor.repo,
        root,
        origin: configOrigin,
        confidence: 'config',
        score: 115,
        evidence: [`repo manifest/config host hint "${configHostMatched}" matches ${configOrigin}`],
      })
      claimedOrigins.add(configOrigin)
      continue
    }

    // 1c. Explicit compose/ingress host rule matching repo alias
    const ciHit = composeIngressHints.find(h => aliases.has(h.serviceHint) || h.serviceHint === slug || slug.endsWith(`-${h.serviceHint}`))
    if (ciHit) {
      resolved.set(i, {
        repo: descriptor.repo,
        root,
        origin: ciHit.origin,
        confidence: 'host',
        score: 110,
        evidence: [`${ciHit.source} service "${ciHit.serviceHint}" mapped to ${ciHit.origin}`],
      })
      claimedOrigins.add(ciHit.origin)
    }
  }

  // --- Pass 2: Live-route overlap cross-matching ---
  const liveRoutesByOrigin = new Map<string, Set<string>>()
  const routeOriginFreq = new Map<string, number>()
  for (const ep of input.liveEndpoints ?? []) {
    const origin = ep.origin.trim()
    if (!approvedOriginSet.has(origin)) continue
    if (typeof ep.status === 'number') {
      const isLiveStatus = (ep.status >= 200 && ep.status < 300) || ep.status === 401 || ep.status === 403
      if (!isLiveStatus) continue
    } else if (ep.source && STATIC_ONLY_ENDPOINT_SOURCES.has(ep.source.toLowerCase())) {
      continue
    }
    const norm = normalizeDeclaredRouteForOverlap(ep.pathTemplate)
    if (!norm) continue
    let set = liveRoutesByOrigin.get(origin)
    if (!set) {
      set = new Set<string>()
      liveRoutesByOrigin.set(origin, set)
    }
    if (!set.has(norm)) {
      set.add(norm)
      routeOriginFreq.set(norm, (routeOriginFreq.get(norm) ?? 0) + 1)
    }
  }

  if (liveRoutesByOrigin.size > 0 && !(normalizedRepos.length === 1 && parsedOrigins.length > 1)) {
    for (let i = 0; i < normalizedRepos.length; i += 1) {
      if (resolved.has(i)) continue
      const { descriptor, root } = normalizedRepos[i]!
      const declared = [...new Set((descriptor.declaredRoutes ?? [])
        .map(normalizeDeclaredRouteForOverlap)
        .filter((r): r is string => Boolean(r)))]
      if (!declared.length) continue
      const scores: Array<{ origin: string; score: number; matched: string[] }> = []
      for (const [origin, liveSet] of liveRoutesByOrigin.entries()) {
        let score = 0
        const matched: string[] = []
        for (const route of declared) {
          if (!liveSet.has(route)) continue
          matched.push(route)
          const freq = routeOriginFreq.get(route) ?? 1
          score += freq === 1 ? 2 : 1
        }
        if (score > 0) scores.push({ origin, score, matched })
      }
      scores.sort((a, b) => b.score - a.score || b.matched.length - a.matched.length || a.origin.localeCompare(b.origin))
      const top = scores[0]
      const second = scores[1]
      if (top && (!second || (normalizedRepos.length >= parsedOrigins.length && top.score > second.score))) {
        resolved.set(i, {
          repo: descriptor.repo,
          root,
          origin: top.origin,
          confidence: 'live_route',
          score: 95 + top.matched.length,
          evidence: [`live-route overlap (${top.matched.length} route(s): ${top.matched.slice(0, 3).join(', ')}) matches ${top.origin}`],
        })
        claimedOrigins.add(top.origin)
      }
    }
  }

  // --- Pass 3: Deterministic repo-slug / package-name <-> hostname affinity (bipartite highest-score-first) ---
  const scoreRepoVsOrigin = (
    item: { slug: string; pkgSlug: string },
    originInfo: ParsedOriginAffinityInfo,
  ): { score: number; confidence: 'exact' | 'hostname_affinity'; reason: string } => {
    const candidates = [item.slug, ...(item.pkgSlug && item.pkgSlug !== item.slug ? [item.pkgSlug] : [])]
    let bestScore = 0
    let bestConfidence: 'exact' | 'hostname_affinity' = 'hostname_affinity'
    let bestReason = ''

    for (const rawName of candidates) {
      const allTokens = tokenizeAffinitySlug(rawName)
      if (!allTokens.length) continue
      // Strip leading/trailing apex brand tokens (e.g. `acme-payments` -> `payments`) when non-brand tokens remain.
      const withoutBrand = allTokens.filter(t => !brandTokens.has(t))
      const baseTokens = withoutBrand.length > 0 ? withoutBrand : allTokens
      const distinctiveTokens = baseTokens.filter(t => !AFFINITY_GENERIC_STOPWORDS.has(t))
      const effectiveTokens = distinctiveTokens.length > 0 ? distinctiveTokens : baseTokens

      const joinedBase = baseTokens.join('-')
      const joinedEffective = effectiveTokens.join('-')
      const subClean = originInfo.subdomain.toLowerCase()
      const subCompact = subClean.replace(/[^a-z0-9]/g, '')
      const baseCompact = joinedBase.replace(/[^a-z0-9]/g, '')
      const effCompact = joinedEffective.replace(/[^a-z0-9]/g, '')

      // Exact subdomain match after brand/stopword normalization
      if (rawName === subClean || joinedBase === subClean || joinedEffective === subClean) {
        if (100 > bestScore) {
          bestScore = 100
          bestConfidence = 'exact'
          bestReason = `repo slug "${rawName}" matches subdomain "${originInfo.subdomain}"`
        }
        continue
      }
      if (baseCompact.length >= 3 && (baseCompact === subCompact || effCompact === subCompact)) {
        if (95 > bestScore) {
          bestScore = 95
          bestConfidence = 'hostname_affinity'
          bestReason = `normalized slug "${joinedEffective}" matches subdomain "${originInfo.subdomain}"`
        }
        continue
      }

      const repoStems = [...new Set(effectiveTokens.map(stemAffinityToken).filter(Boolean))]
      const repoStemSet = new Set(repoStems)
      const subStems = originInfo.subStems
      const subStemSet = originInfo.subStemSet
      if (!repoStems.length || !subStems.length) continue

      const sharedStems = repoStems.filter(s => subStemSet.has(s))
      if (!sharedStems.length) continue

      // Identical stem sets (e.g. `image-uploader` -> {image, upload} === `upload-image` -> {upload, image})
      if (sharedStems.length === repoStemSet.size && sharedStems.length === subStemSet.size) {
        if (90 > bestScore) {
          bestScore = 90
          bestConfidence = 'hostname_affinity'
          bestReason = `repo stems [${repoStems.join(',')}] match subdomain "${originInfo.subdomain}"`
        }
        continue
      }

      // Every subdomain stem appears in repo stems (e.g. `llm-engine` -> `engine`, `dyad-eve-bot` -> `eve`)
      if (subStems.every(s => repoStemSet.has(s))) {
        const extra = Math.max(0, repoStems.length - subStems.length)
        const s = Math.max(62, 78 + subStems.length * 5 - extra * 3)
        if (s > bestScore) {
          bestScore = s
          bestConfidence = 'hostname_affinity'
          bestReason = `subdomain stems [${subStems.join(',')}] matched by repo "${rawName}"`
        }
        continue
      }

      // Every effective repo stem appears in subdomain stems (e.g. `dmail` -> `dmail-app`)
      if (repoStems.every(s => subStemSet.has(s))) {
        const extra = Math.max(0, subStems.length - repoStems.length)
        const s = Math.max(58, 72 + repoStems.length * 5 - extra * 3)
        if (s > bestScore) {
          bestScore = s
          bestConfidence = 'hostname_affinity'
          bestReason = `repo stems [${repoStems.join(',')}] contained in subdomain "${originInfo.subdomain}"`
        }
        continue
      }

      // Partial meaningful stem overlap (e.g. `chat-uploader` sharing `upload` with `upload-logs`)
      const meaningfulShared = sharedStems.filter(s => s.length >= 4 && !AFFINITY_GENERIC_STOPWORDS.has(s))
      if (meaningfulShared.length > 0) {
        const s = 30 + meaningfulShared.length * 15
        if (s > bestScore) {
          bestScore = s
          bestConfidence = 'hostname_affinity'
          bestReason = `shared stem(s) [${meaningfulShared.join(',')}] between repo "${rawName}" and subdomain "${originInfo.subdomain}"`
        }
      }
    }

    return { score: bestScore, confidence: bestConfidence, reason: bestReason }
  }

  // Phase 3a: commit strong hostname affinity matches (score >= 60), highest score first
  const strongEdges: Array<{ repoIdx: number; origin: string; score: number; confidence: 'exact' | 'hostname_affinity'; reason: string }> = []
  for (let i = 0; i < normalizedRepos.length; i += 1) {
    if (resolved.has(i)) continue
    const perOrigin = parsedOrigins
      .map(info => ({ origin: info.origin, ...scoreRepoVsOrigin(normalizedRepos[i]!, info) }))
      .filter(e => e.score >= 60)
      .sort((a, b) => b.score - a.score || a.origin.localeCompare(b.origin))
    if (perOrigin.length > 0 && (perOrigin.length === 1 || perOrigin[0]!.score > perOrigin[1]!.score)) {
      strongEdges.push({ repoIdx: i, ...perOrigin[0]! })
    }
  }
  strongEdges.sort((a, b) => b.score - a.score || a.repoIdx - b.repoIdx)
  for (const edge of strongEdges) {
    if (resolved.has(edge.repoIdx)) continue
    const { descriptor, root } = normalizedRepos[edge.repoIdx]!
    resolved.set(edge.repoIdx, {
      repo: descriptor.repo,
      root,
      origin: edge.origin,
      confidence: edge.confidence,
      score: edge.score,
      evidence: [edge.reason],
    })
    claimedOrigins.add(edge.origin)
  }

  // Phase 3b: commit unique partial stem matches (score >= 30) against UNCLAIMED origins only
  // (e.g., after `image-uploader` claims `upload-image`, `chat-uploader` uniquely binds to `upload-logs`).
  const unclaimedOrigins = parsedOrigins.filter(info => !claimedOrigins.has(info.origin))
  if (unclaimedOrigins.length > 0) {
    const partialCandidates: Array<{ repoIdx: number; origin: string; score: number; reason: string }> = []
    for (let i = 0; i < normalizedRepos.length; i += 1) {
      if (resolved.has(i)) continue
      const perOrigin = unclaimedOrigins
        .map(info => ({ origin: info.origin, ...scoreRepoVsOrigin(normalizedRepos[i]!, info) }))
        .filter(e => e.score >= 30)
        .sort((a, b) => b.score - a.score || a.origin.localeCompare(b.origin))
      if (perOrigin.length > 0 && (perOrigin.length === 1 || perOrigin[0]!.score > perOrigin[1]!.score)) {
        partialCandidates.push({ repoIdx: i, origin: perOrigin[0]!.origin, score: perOrigin[0]!.score, reason: perOrigin[0]!.reason })
      }
    }
    partialCandidates.sort((a, b) => b.score - a.score || a.repoIdx - b.repoIdx)
    for (const edge of partialCandidates) {
      if (resolved.has(edge.repoIdx) || claimedOrigins.has(edge.origin)) continue
      const { descriptor, root } = normalizedRepos[edge.repoIdx]!
      resolved.set(edge.repoIdx, {
        repo: descriptor.repo,
        root,
        origin: edge.origin,
        confidence: 'hostname_affinity',
        score: edge.score,
        evidence: [edge.reason],
      })
      claimedOrigins.add(edge.origin)
    }
  }

  // --- Pass 4: Single-origin bind vs explicit `unmapped` on multi-origin runs ---
  const output: RepoOriginAffinityMapping[] = []
  for (let i = 0; i < normalizedRepos.length; i += 1) {
    const existing = resolved.get(i)
    if (existing) {
      output.push(existing)
      continue
    }
    const { descriptor, root } = normalizedRepos[i]!
    if (parsedOrigins.length === 1) {
      const soleOrigin = parsedOrigins[0]!.origin
      output.push({
        repo: descriptor.repo,
        root,
        origin: soleOrigin,
        confidence: 'single_origin',
        score: 10,
        evidence: [`single approved origin; bound mounted repo "${descriptor.repo}" to ${soleOrigin}`],
      })
    } else {
      output.push({
        repo: descriptor.repo,
        root,
        confidence: 'unmapped',
        score: 0,
        evidence: [
          parsedOrigins.length > 1
            ? `no compose/ingress/config, live-route, or hostname affinity match across ${parsedOrigins.length} approved origins; marked unmapped instead of falling back to approvedOrigins[0]`
            : 'no approved origins configured',
        ],
      })
    }
  }
  return output
}

/** Convert `RepoOriginAffinityMapping[]` into `ServiceOriginMapping[]` for `synthesizeInvariants`. */
export function repoOriginMappingsToServiceOrigins(
  mappings: readonly RepoOriginAffinityMapping[],
): ServiceOriginMapping[] {
  return mappings.map(m => {
    const confidence: ServiceOriginMapping['confidence'] =
      m.confidence === 'unmapped' || !m.origin
        ? 'unmapped'
        : m.confidence === 'exact' || m.confidence === 'config' || m.confidence === 'single_origin'
          ? 'exact'
          : m.confidence === 'path'
            ? 'path'
            : m.confidence === 'port'
              ? 'port'
              : 'host'
    return {
      service: repoBasenameSlug(m.repo),
      ...(m.root ? { root: m.root } : {}),
      ...(m.origin ? { origin: m.origin } : {}),
      ...(m.pathPrefix ? { pathPrefix: m.pathPrefix } : {}),
      confidence,
      evidence: m.evidence,
    }
  })
}

const HOST_HINT_CONFIG_FILES = new Set([
  'wrangler.toml',
  'vercel.json',
  'fly.toml',
  'cname',
  '.env.example',
  '.env.production',
])

async function collectBoundedRepoSourceFiles(
  reposDir: string,
  mountedRepos: readonly string[],
  maxFiles = 160, signal?: AbortSignal,
): Promise<{ files: SourceFileInput[]; compose?: string; ingress?: string; repoDescriptors: RepoAffinityDescriptor[] }> {
  const files: SourceFileInput[] = []
  let compose: string | undefined
  let ingress: string | undefined
  const repoDescriptors: RepoAffinityDescriptor[] = []
  let opsSinceYield = 0
  const maybeYield = async () => {
    if (++opsSinceYield >= INVARIANT_WALK_YIELD_EVERY) { opsSinceYield = 0; await yieldEventLoopTurn() }
  }
  for (let repoIdx = 0; repoIdx < mountedRepos.length; repoIdx += 1) {
    const mountedRepo = mountedRepos[repoIdx]!
    if (signal?.aborted) break
    const remainingFiles = Math.max(0, maxFiles - files.length)
    const remainingRepos = Math.max(1, mountedRepos.length - repoIdx)
    const perRepoCap = mountedRepos.length > 1
      ? Math.min(remainingFiles, Math.max(16, Math.ceil(remainingFiles / remainingRepos)))
      : remainingFiles
    const repoRel = mountedRepo.replace(/^\/repos\//, '').replace(/\/+$/, '')
    const repoRoot = repoRel ? join(reposDir, repoRel) : reposDir
    let rootStat
    try { rootStat = await lstat(repoRoot) } catch { continue }
    if (!rootStat.isDirectory()) continue
    let packageName: string | undefined
    let homepage: string | undefined
    const configHosts = new Set<string>()
    const runtimeQueue: Array<{ dir: string; depth: number; dirTier: 0 | 1 | 2 }> = [{ dir: repoRoot, depth: 0, dirTier: 0 }]
    const deprioritizedQueue: Array<{ dir: string; depth: number; dirTier: 0 | 1 | 2 }> = []
    const candidates: Array<{ full: string; relPath: string; depth: number }> = []
    const maxDirs = Math.max(256, Math.max(perRepoCap, 16) * 8)
    let dirsVisited = 0
    while ((runtimeQueue.length > 0 || deprioritizedQueue.length > 0) && dirsVisited < maxDirs && !signal?.aborted) {
      const { dir, depth, dirTier } = runtimeQueue.length > 0 ? runtimeQueue.shift()! : deprioritizedQueue.shift()!
      dirsVisited += 1
      let entries: string[]
      try { entries = await readdir(dir) } catch { continue }
      entries.sort()
      for (const entry of entries) {
        if (signal?.aborted) break
        if (INVARIANT_SKIP_DIRS.has(entry)) continue
        const full = join(dir, entry)
        let st
        try { st = await lstat(full) } catch { continue }
        await maybeYield()
        if (signal?.aborted) break
        if (st.isSymbolicLink()) continue
        if (st.isDirectory()) {
          const nextTier = classifyRepoDirTier(entry, dirTier)
          ;(nextTier === 2 ? deprioritizedQueue : runtimeQueue).push({ dir: full, depth: depth + 1, dirTier: nextTier })
          continue
        }
        if (!st.isFile() || st.size > 128 * 1024) continue
        const lower = entry.toLowerCase()
        if (lower === 'docker-compose.yml' || lower === 'docker-compose.yaml' || lower === 'compose.yml' || lower === 'compose.yaml') {
          try {
            const text = await readFile(full, 'utf8')
            compose = compose ? `${compose}\n${text}` : text
            for (const h of extractHostsFromConfigText(text)) configHosts.add(h)
          } catch { continue }
          continue
        }
        if (lower === 'ingress.yml' || lower === 'ingress.yaml') {
          try {
            const text = await readFile(full, 'utf8')
            ingress = ingress ? `${ingress}\n${text}` : text
            for (const h of extractHostsFromConfigText(text)) configHosts.add(h)
          } catch { continue }
          continue
        }
        if (lower === 'package.json' && dir === repoRoot && st.size <= 32 * 1024) {
          try {
            const raw = await readFile(full, 'utf8')
            const pkg = JSON.parse(raw) as { name?: unknown; homepage?: unknown }
            if (typeof pkg.name === 'string' && pkg.name.trim()) packageName = pkg.name.trim()
            if (typeof pkg.homepage === 'string' && pkg.homepage.trim()) homepage = pkg.homepage.trim()
            for (const h of extractHostsFromConfigText(raw)) configHosts.add(h)
          } catch { continue }
          continue
        }
        if (HOST_HINT_CONFIG_FILES.has(lower) && st.size <= 32 * 1024) {
          try {
            const raw = await readFile(full, 'utf8')
            if (lower === 'cname') {
              const cnameHost = extractHostCandidate(raw.split(/\r?\n/, 1)[0] ?? '')
              if (cnameHost) configHosts.add(cnameHost)
            } else { for (const h of extractHostsFromConfigText(raw)) configHosts.add(h) }
          } catch { continue }
          continue
        }
        if (!INVARIANT_SCAN_EXT.has(extname(lower))) continue
        candidates.push({ full, relPath: relative(repoRoot, full).split(sep).join('/'), depth })
      }
    }
    for (const cand of selectBalancedRepoSourceCandidates(candidates, perRepoCap)) {
      if (signal?.aborted || files.length >= maxFiles) break
      await maybeYield()
      try { files.push({ path: repoRel ? `${repoRel}/${cand.relPath}` : cand.relPath, content: await readFile(cand.full, 'utf8') }) } catch { continue }
    }
    repoDescriptors.push({
      repo: mountedRepo,
      root: repoRel || mountedRepo,
      ...(packageName ? { packageName } : {}),
      ...(homepage ? { homepage } : {}),
      ...(configHosts.size ? { configHosts: [...configHosts] } : {}),
    })
  }
  return {
    files,
    ...(compose ? { compose } : {}),
    ...(ingress ? { ingress } : {}),
    repoDescriptors,
  }
}

export const CHECKPOINT_CAP_SKILL_PREFIX = 'checkpoint_cap:'
export const MAX_WORKSPACE_DIGEST_BYTES = 8 * 1024
// Skip redundant recon, but replay the full ordered root-to-terminal hop chain in ONE verification script so
// sealed capability handles stay valid within that script (they are not reusable across separate scripts).
export const HOP_CONTINUATION_DIRECTIVE =
  'Skip redundant discovery/recon but re-execute the full ordered hop chain from root to terminal in ONE verification script (sealed handles stay valid) using ctx.prove_composite.'

/**
 * Shared chain lineage of a host-verified ledger edge (E1). Walks the edge's preconditions back
 * through their producing edges to the chain's root capability, so every hop of one chain reports
 * the SAME stable `lineageKey` and a depth advancing one per verified hop (edges whose
 * preconditions are all roots keep the legacy `preconditions + 1` depth). Bounded, cycle-safe.
 */
export function resolveCausalEdgeLineage(
  ledger: Pick<CapabilityLedger, 'getIncomingEdges'>,
  edge: Pick<CausalEdge, 'edgeId' | 'preconditionCapIds' | 'postconditionCapId'>,
  maxWalk = 32,
): { lineageKey: string; depth: number } {
  const roots = new Set<string>()
  const memo = new Map<string, number>()
  const hopsAbove = (capId: string, path: ReadonlySet<string>): number => {
    const cached = memo.get(capId)
    if (cached !== undefined) return cached
    const incoming = path.has(capId) || path.size >= maxWalk ? [] : ledger.getIncomingEdges(capId)
    if (!incoming.length) roots.add(capId)
    const next = new Set(path).add(capId)
    const hops = incoming.length ? 1 + Math.max(...incoming.map(e => Math.max(0, ...e.preconditionCapIds.map(pre => hopsAbove(pre, next))))) : 0
    memo.set(capId, hops)
    return hops
  }
  const pres = edge.preconditionCapIds
  const above = Math.max(0, ...pres.map(pre => hopsAbove(pre, new Set())))
  const legacyDepth = Math.max(1, pres.length + 1)
  const root = [...roots].sort()[0] ?? edge.postconditionCapId ?? edge.edgeId
  return { lineageKey: `ledger:${root}`, depth: pres.length ? Math.max(legacyDepth, above + 2) : legacyDepth }
}

export function extractCheckpointCapIdFromStep(step: { skills?: readonly string[] }): string | null {
  for (const skill of step.skills ?? []) {
    if (skill.startsWith(CHECKPOINT_CAP_SKILL_PREFIX)) {
      const capId = skill.slice(CHECKPOINT_CAP_SKILL_PREFIX.length).trim()
      if (capId) return capId
    }
  }
  return null
}

function serviceGroupForPath(relPath: string, mountedRepos: readonly string[]): string {
  const parts = relPath.split('/').filter(Boolean)
  if (parts.length <= 1) return '(root)'
  // Strip mounted repo prefix (`owner/repo` or `repo`) when present so service subdirectories group cleanly.
  let offset = 0
  for (const repo of mountedRepos) {
    const clean = repo.replace(/^\/+|\/+$/g, '')
    if (clean && (relPath === clean || relPath.startsWith(`${clean}/`))) {
      offset = clean.split('/').filter(Boolean).length
      break
    }
  }
  const rest = parts.slice(offset)
  if (rest.length <= 1) return offset > 0 ? parts.slice(0, offset).join('/') : '(root)'
  const first = rest[0]!
  if ((first === 'services' || first === 'apps' || first === 'packages' || first === 'workers') && rest.length >= 3) {
    return `${first}/${rest[1]}`
  }
  return first
}

const HIGH_SIGNAL_FILE_RE = /(?:route|router|controller|handler|endpoint|api|auth|guard|middleware|rbac|policy|tenant|webhook|sign|jwt|oauth|oidc|worker|queue|job|consumer|graphql|resolver|sse|stream|socket|proxy|gateway|edge|export|upload|storage|cache)/i
const GRAPHQL_OP_RE = /\b(?:type\s+(?:Query|Mutation|Subscription)|(?:Query|Mutation|Subscription)\s*[:=]\s*\{)\b/
const WEBHOOK_OR_WORKER_RE = /\b(?:webhook|hmac|verifySignature|x-signature|x-hub-signature|queue\.process|worker\.on|subscribe\(|EventSource|text\/event-stream|WebSocketServer|on\(['"](?:message|job|task)['"])/i

/**
 * Build a compact `<= 8 KB` Pre-Indexed Multi-Service Route, Authz Guard & Sink Digest directly
 * from an in-memory `StaticWorkspaceSnapshot` (zero extra filesystem walks). Injected into
 * `Source-First Code Audit` on Turn 1 so the auditor immediately sees services, routes, guards,
 * GraphQL/webhook/worker handlers, and sinks with exact `file:line` references.
 */
export function buildWorkspaceSourceDigest(
  snapshot: StaticWorkspaceSnapshot,
  maxBytes = MAX_WORKSPACE_DIGEST_BYTES,
): string {
  const cap = Math.max(512, Math.min(MAX_WORKSPACE_DIGEST_BYTES, Math.floor(maxBytes)))
  const pg = snapshot.programGraph
  const lines: string[] = []
  const frameworks = pg.frameworks.length ? pg.frameworks.join(', ') : 'unknown'
  const reposLabel = snapshot.mountedRepos.length ? snapshot.mountedRepos.join(', ') : '(workspace-root)'
  const sinkNodes = pg.nodes.filter(n => n.kind === 'sink')
  const middlewareNodes = pg.nodes.filter(n => n.kind === 'middleware')

  lines.push('# Pre-Indexed Multi-Service Route, Authz Guard & Sink Digest')
  lines.push(
    `Summary: files=${snapshot.walkStats.filesScanned}, repos=[${reposLabel}], frameworks=[${frameworks}], routes=${pg.routes.length}, sinks=${sinkNodes.length}, middleware=${middlewareNodes.length}`
    + `${snapshot.compose ? ', compose=yes' : ''}${snapshot.ingress ? ', ingress=yes' : ''}`,
  )

  // 1. Group files by service / top-level directory (prioritizing high-signal files).
  const byService = new Map<string, string[]>()
  for (const relPath of snapshot.files) {
    const svc = serviceGroupForPath(relPath, snapshot.mountedRepos)
    const bucket = byService.get(svc) ?? []
    bucket.push(relPath)
    byService.set(svc, bucket)
  }
  if (byService.size > 0) {
    lines.push('## Services & Key Files')
    const sortedServices = [...byService.entries()].sort((a, b) => a[0].localeCompare(b[0]))
    for (const [svc, svcFiles] of sortedServices.slice(0, 24)) {
      const prioritized = [...svcFiles].sort((a, b) =>
        Number(HIGH_SIGNAL_FILE_RE.test(b)) - Number(HIGH_SIGNAL_FILE_RE.test(a))
        || a.localeCompare(b),
      )
      const shown = prioritized.slice(0, 8).join(', ')
      const extra = prioritized.length > 8 ? ` (+${prioritized.length - 8} more)` : ''
      lines.push(`- ${svc} (${svcFiles.length} files): ${shown}${extra}`)
    }
  }

  // 2. Discovered HTTP routes with authz guards & parameters (unguarded first so asymmetries jump out).
  if (pg.routes.length > 0) {
    lines.push('## Discovered HTTP Routes (method path @ file:line [guards])')
    const unguardedFirst = [...pg.routes].sort((a, b) =>
      Number(b.guards.length === 0) - Number(a.guards.length === 0)
      || a.file.localeCompare(b.file)
      || a.line - b.line,
    )
    for (const r of unguardedFirst.slice(0, 60)) {
      const guardLabel = r.guards.length ? `guards=[${r.guards.slice(0, 4).join(',')}]` : 'guards=[NONE]'
      const params = [...r.input.params, ...r.input.query, ...r.input.body].slice(0, 6)
      const paramLabel = params.length ? ` params=[${params.join(',')}]` : ''
      const handlerLabel = r.handler ? ` (${r.handler})` : ''
      lines.push(`- ${r.method.toUpperCase()} ${r.path} @ ${r.file}:${r.line}${handlerLabel} ${guardLabel}${paramLabel}`)
    }
    if (unguardedFirst.length > 60) {
      lines.push(`- ... +${unguardedFirst.length - 60} additional routes`)
    }
  }

  // 3. GraphQL / Webhook / Async-Worker / SSE / WS entrypoints from cached snapshot sources.
  const secondaryHandlers: string[] = []
  const routeFilesSeen = new Set(pg.routes.map(r => `${r.file}:${r.line}`))
  for (const [relPath, content] of snapshot.sourceByPath.entries()) {
    if (secondaryHandlers.length >= 30) break
    const isGqlFile = /\.(?:graphql|gql)$/i.test(relPath)
    if (!isGqlFile && !GRAPHQL_OP_RE.test(content) && !WEBHOOK_OR_WORKER_RE.test(content)) continue
    const fileLines = content.split(/\r?\n/)
    for (let idx = 0; idx < fileLines.length && secondaryHandlers.length < 30; idx += 1) {
      const lineText = fileLines[idx] ?? ''
      if (
        (isGqlFile && /^\s*(?:type\s+(?:Query|Mutation|Subscription)|[a-zA-Z_][A-Za-z0-9_]*\s*\()/.test(lineText))
        || GRAPHQL_OP_RE.test(lineText)
        || WEBHOOK_OR_WORKER_RE.test(lineText)
      ) {
        const loc = `${relPath}:${idx + 1}`
        if (routeFilesSeen.has(loc)) continue
        routeFilesSeen.add(loc)
        const kindTag = isGqlFile || GRAPHQL_OP_RE.test(lineText) ? 'graphql' : 'webhook/worker'
        secondaryHandlers.push(`- [${kindTag}] ${loc}: ${lineText.trim().slice(0, 96)}`)
      }
    }
  }
  if (secondaryHandlers.length > 0) {
    lines.push('## GraphQL / Webhook / Async Worker Handlers')
    lines.push(...secondaryHandlers)
  }

  // 4. Middleware & Authz Guards.
  if (pg.globalMiddleware.length > 0 || middlewareNodes.length > 0) {
    lines.push('## Middleware & Authz Guards')
    if (pg.globalMiddleware.length > 0) {
      lines.push(`- global: ${pg.globalMiddleware.slice(0, 16).join(', ')}`)
    }
    for (const mw of middlewareNodes.slice(0, 24)) {
      lines.push(`- ${mw.symbol} @ ${mw.file}:${mw.line}${mw.guards.length ? ` [${mw.guards.join(',')}]` : ''}`)
    }
  }

  // 5. Key Sinks & Static Leads (file:line).
  if (sinkNodes.length > 0 || (pg.staticLeads?.length ?? 0) > 0) {
    lines.push('## Key Sinks & Handlers (file:line)')
    const sortedSinks = [...sinkNodes].sort((a, b) =>
      Number(b.guards.length === 0) - Number(a.guards.length === 0)
      || a.file.localeCompare(b.file)
      || a.line - b.line,
    )
    for (const sink of sortedSinks.slice(0, 40)) {
      const guards = sink.guards.length ? ` guards=[${sink.guards.slice(0, 3).join(',')}]` : ' guards=[NONE]'
      lines.push(`- [${sink.sinkKind ?? 'sink'}] ${sink.symbol} @ ${sink.file}:${sink.line}${guards}`)
    }
    for (const lead of (pg.staticLeads ?? []).slice(0, 12)) {
      lines.push(`- [static:${lead.kind}] ${lead.note} @ ${lead.file}:${lead.line}`)
    }
  }

  // Strictly enforce `<= maxBytes` UTF-8 at clean line boundaries.
  const footer = '\n[digest truncated to byte cap]'
  const footerBytes = Buffer.byteLength(footer, 'utf8')
  const outLines: string[] = []
  let usedBytes = 0
  let truncated = false
  for (const line of lines) {
    const prefix = outLines.length > 0 ? '\n' : ''
    const chunk = `${prefix}${line}`
    const chunkBytes = Buffer.byteLength(chunk, 'utf8')
    if (usedBytes + chunkBytes + footerBytes > cap) {
      if (usedBytes + chunkBytes <= cap && line === lines[lines.length - 1]) {
        outLines.push(line)
        usedBytes += chunkBytes
      } else {
        truncated = true
      }
      break
    }
    outLines.push(line)
    usedBytes += chunkBytes
  }
  const joined = truncated ? `${outLines.join('\n')}${footer}` : outLines.join('\n')
  if (Buffer.byteLength(joined, 'utf8') <= cap) return joined
  let trimmed = joined
  while (trimmed.length > 0 && Buffer.byteLength(trimmed, 'utf8') > cap) {
    trimmed = trimmed.slice(0, -1)
  }
  return trimmed
}

export interface HopContinuationExchangeRef {
  id: string
  origin: string
  method: string
  pathAndQuery: string
  status: number
  personaHandle?: string | null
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

const PERSISTENT_WORKFLOW_STEP_RE = /\b(?:workflow|business[_ -]?logic|state[_ -]?machine|lifecycle|authz|bola|bfla|idor|abac|broken[_ -]?access[_ -]?control|access[_ -]?control)\b/i

export function isPersistentWorkflowContinuationStep(
  step: Pick<ChainStep, 'title' | 'hypothesis' | 'category' | 'skills'> & { lane?: string | null },
): boolean {
  if (step.lane === 'workflow' || step.lane === 'business_logic') return true
  return PERSISTENT_WORKFLOW_STEP_RE.test(`${step.title} ${step.hypothesis} ${step.category} ${step.skills.join(' ')}`)
}

export interface EnqueueHopContinuationInput {
  run: Run
  step: ChainStep
  assignment: Assignment
  targetOrigins: readonly string[]
  confirmed: boolean
  partialSummary: string
  recordedFacts: readonly Fact[]
  recordedExchanges: readonly HopContinuationExchangeRef[]
  sealedCapHandles: readonly string[]
  maxContinuations?: number
  trigger?: 'wall_clock_rotated' | 'sealed_handle_exit' | 'partial_composite' | 'proof_draft_repair'
  allowNonChainWithSealedCap?: boolean
  /** Hop count of the largest composite persisted as a confirmed finding during this assignment. */
  confirmedCompositeHopCount?: number
  /** Near-miss proof draft from the last rejected verification attempt (proof-carrying handoff). */
  proofDraft?: HopProofDraft
}

export interface EnqueueHopContinuationResult {
  enqueued: boolean
  reason?: 'not_multi_hop_chain' | 'already_confirmed' | 'max_continuations_reached' | 'no_concrete_progress' | 'already_enqueued' | 'duplicate_sealed_handles' | 'dispatch_filtered'
  continuationStep?: ChainStep
  continuationDepth?: number
  checkpointCapId?: string
  checkpointBytes?: number
}

// Single authoritative `v8.hop_checkpoint.v1` parser lives in capability-ledger.ts (no dual parsing path).
const parseHopCheckpointJson = parseHopCheckpointBriefJson

export class ExecReconPlanner extends ExecServiceModule<ExecReconPlannerHost> {
  private readonly ownRunState?: RunOrchestrationStateStore
  private get runState(): RunOrchestrationStateStore {
    return this.host.runState ?? (this.ownRunState ?? new RunOrchestrationStateStore())
  }
  private readonly persistedStepCheckpoints = new Map<string, { checkpointCapId?: string; checkpointJson?: string }>()
  private readonly structuredStepTargets = new Map<string, StructuredStepTarget[]>()
  private readonly invariantsSeedingInFlight = new Map<string, Promise<void>>()
  /** C2-B: single bounded `seedInvariants` entry point (attempt cap + backoff; no per-round retry spam). */
  private readonly invariantsSeeder = new BoundedSeedRetry<Run, SeedCapabilityLedgerInvariantsOptions>({
    seeded: runId => this.invariantsSeededRuns.has(runId), seed: (run, options) => this.seedCapabilityLedgerInvariants(run, options),
    warn: (runId, hook, err, detail) => this.noteLifecycleWarning(runId, hook, err, detail), event: (runId, kind, message, detail) => this.storage.event(runId, kind, message, detail),
  })
  private get frontierControllers() { return this.runState.mapView('frontierController') }
  private get invariantsSeededRuns() { return this.runState.setView('invariantsSeeded') }
  private get wave1InvariantChainsPromoted() { return this.runState.setView('wave1InvariantChainsPromoted') }
  private get quarantinedOriginsByRun() { return this.runState.mapView('quarantinedOrigins') }
  private get repoOriginMappingsByRun() { return this.runState.mapView('repoOriginMappings') }
  private get detLeadStepKeys() { return this.runState.prefixedSetView('detLeadStepKeys', '\0') }
  private get tierAStepKeys() { return this.runState.prefixedSetView('tierAStepKeys', '\0') }
  private get stepIdsByRun() { return this.runState.mapView('stepIds') }
  private get runLifecycleUnsubs() { return this.runState.mapView('runLifecycleUnsub') }
  private get labRunner() { return this.host.labRunner }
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
      for (const stepId of state.stepIds) {
        this.persistedStepCheckpoints.delete(stepId)
        this.structuredStepTargets.delete(stepId)
      }
    }
    defaultRetryGovernor.clearRun(runId)
    this.invariantsSeedingInFlight.delete(runId)
    this.invariantsSeeder.dispose(runId)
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
      state.frontierDispatcher?.clearStepMeta()
      state.frontierDispatcher = undefined
      state.invariantsSeeded = false
      state.wave1InvariantChainsPromoted = false
      state.plannerSeenCausalEdges = undefined
      state.quarantinedOrigins = undefined
      state.repoOriginMappings = undefined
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

  /** Resolve the effective finite run wall-clock duration budget (ms) for `run`. */
  getRunMaxDurationMs(run?: { id?: string; maxDurationMs?: number }): number {
    const runMax = Number(run?.maxDurationMs)
    return Number.isFinite(runMax) && runMax > 0 ? runMax : run?.id && this.host.runMaxDurationMs ? this.host.runMaxDurationMs({ id: run.id }) : this.host.maxDurationMs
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

  /** Return (or initialize) the run-scoped unified `FrontierDispatcher` bound to `FrontierWaveController`. */
  frontierDispatcherFor(runId: string): FrontierDispatcher {
    const state = this.runState.ensure(runId)
    if (!state.frontierDispatcher) {
      state.frontierDispatcher = new FrontierDispatcher({
        controller: this.frontierControllerFor(runId),
        getQuarantinedOrigins: () => {
          try {
            const currentRun = this.storage.run(runId)
            return this.getQuarantinedOriginSet(currentRun)
          } catch {
            return new Set<string>()
          }
        },
      })
    }
    return state.frontierDispatcher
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
    // (covers resumed runs or direct planner invocations without a preceding runThreatModel call).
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

  /** Approved origins minus any currently quarantined (`edge_protected` / `unreachable`) hosts. */
  activeApprovedOrigins(run: Run, approvedOrigins?: ReadonlySet<string>): Set<string> {
    const scope = approvedOrigins ?? this.host.approvedOriginsSet(run)
    const quarantined = this.getQuarantinedOriginSet(run, scope)
    if (!quarantined.size) return new Set(scope)
    return new Set([...scope].filter(origin => !quarantined.has(origin)))
  }

  /**
   * Run v8 Layer-2 General Invariant Synthesis (white-box mounted source OR grey-box/black-box
   * runtime parity) and idempotently seed `CapabilityLedger` with strictly quarantined
   * (`promotionStatus: 'capability_only'`) capability nodes.
   *
   * Async & host-event-loop-safe (`R3-H-12`): reuses a pre-extracted `ProgramGraph` /
   * `StaticWorkspaceSnapshot` when supplied, otherwise reads bounded repo files asynchronously
   * via `fs.promises` with periodic event-loop yields and offloads `ProgramGraph` extraction
   * into `extractProgramGraphInWorker`.
   */
  async seedCapabilityLedgerInvariants(
    run: Run,
    options: SeedCapabilityLedgerInvariantsOptions = {},
  ): Promise<SeedCapabilityLedgerInvariantsResult> {
    const approvedOrigins = options.approvedOrigins ?? this.host.approvedOriginsSet(run)
    const mount = this.host.projectReposMount(run.projectId)
    const reposDir = options.reposDir ?? mount.reposDir
    const mountedRepos = options.mountedRepos ?? mount.mountedRepos

    const snap = options.staticSnapshot
    let sourceFiles: readonly SourceFileInput[] = options.sourceFiles ?? []
    let compose = options.compose ?? snap?.compose
    let ingress = options.ingress ?? snap?.ingress
    let graph = options.graph ?? snap?.programGraph
    let repoDescriptors: RepoAffinityDescriptor[] = []

    if (!sourceFiles.length && snap) {
      const fromSnap: SourceFileInput[] = []
      for (const [path, content] of snap.sourceByPath.entries()) {
        if (fromSnap.length >= 160) break
        if (!INVARIANT_SCAN_EXT.has(extname(path.toLowerCase()))) continue
        if (content.length > 128 * 1024) continue
        fromSnap.push({ path, content })
      }
      sourceFiles = fromSnap
    }

    if (!sourceFiles.length && !graph && reposDir && mountedRepos.length > 0 && options.mode !== 'grey-box' && options.mode !== 'black-box') {
      const collected = await collectBoundedRepoSourceFiles(reposDir, mountedRepos, 160, options.signal)
      sourceFiles = collected.files
      compose = compose ?? collected.compose
      ingress = ingress ?? collected.ingress
      repoDescriptors = collected.repoDescriptors
    }

    const hasWhiteBoxSource = Boolean(graph || sourceFiles.length > 0)
    const specs = options.specs ?? this.storage.listProjectSpecsFull(run.projectId)
    const hasGreyBoxContext = run.approvedPersonaIds.length > 0 || specs.length > 0
    const mode: SynthesizerMode = options.mode
      ?? (hasWhiteBoxSource ? 'white-box' : hasGreyBoxContext ? 'grey-box' : 'black-box')

    if (mode === 'white-box' && !graph && sourceFiles.length > 0) {
      graph = await extractProgramGraphInWorker(
        { files: sourceFiles, repo: mountedRepos[0] ?? 'mounted-repo' },
        { signal: options.signal },
      )
    }

    const { repoOriginMappings, resolvedServiceOrigins } = this.resolveInvariantOriginMappings(run, {
      approvedOrigins,
      mountedRepos,
      repoDescriptors,
      graph,
      serviceOrigins: options.serviceOrigins,
      compose,
      ingress,
    })

    // R4-H-16: White-box post-ProgramGraph invariant synthesis runs off the host event loop inside
    // `UntrustedComputePool` with a hard wall-clock timeout so hostile repo bytes never stall host.
    let precomputedSynthesis: SynthesizeInvariantsResult | undefined
    if (mode === 'white-box' && graph) {
      precomputedSynthesis = await synthesizeInvariantsInWorker({
        mode: 'white-box',
        graph,
        sourceFiles,
        services: options.services,
        serviceOrigins: resolvedServiceOrigins.length ? resolvedServiceOrigins : options.serviceOrigins,
        compose,
        ingress,
        totalRunBudgetUsd: run.budgetUsd,
        maxHypotheses: options.maxHypotheses ?? 64,
      }, { signal: options.signal })
    }

    return this.finalizeCapabilityLedgerInvariants(run, {
      ...options,
      approvedOrigins,
      mountedRepos,
      repoDescriptors,
      specs,
      mode,
      graph,
      sourceFiles,
      compose,
      ingress,
      precomputedSynthesis,
      precomputedRepoOriginMappings: repoOriginMappings,
    })
  }

  private resolveInvariantOriginMappings(
    run: Run,
    input: {
      approvedOrigins: ReadonlySet<string>
      mountedRepos?: readonly string[]
      repoDescriptors?: readonly RepoAffinityDescriptor[]
      graph?: ProgramGraph
      serviceOrigins?: readonly ServiceOriginMapping[]
      compose?: SeedCapabilityLedgerInvariantsOptions['compose']
      ingress?: SeedCapabilityLedgerInvariantsOptions['ingress']
    },
  ): {
    repoOriginMappings: RepoOriginAffinityMapping[]
    resolvedServiceOrigins: ServiceOriginMapping[]
  } {
    const { approvedOrigins, graph } = input
    const mountedRepos = input.mountedRepos ?? this.host.projectReposMount(run.projectId).mountedRepos
    const storedLiveEndpoints = this.storage.listEndpoints(run.id, { limit: 250 })
      .filter(ep => approvedOrigins.has(ep.origin))
    const descriptorByRoot = new Map<string, RepoAffinityDescriptor>()
    for (const desc of input.repoDescriptors ?? []) {
      const root = normalizeRepoRelPath(desc.root ?? desc.repo)
      descriptorByRoot.set(root, { ...desc, root })
    }
    for (const repo of mountedRepos) {
      const root = normalizeRepoRelPath(repo)
      if (!descriptorByRoot.has(root)) {
        descriptorByRoot.set(root, { repo, root })
      }
    }
    if (graph && descriptorByRoot.size > 0) {
      const routesByRoot = new Map<string, string[]>()
      for (const route of graph.routes) {
        const fileNorm = route.file.replace(/^\/+/, '')
        for (const root of descriptorByRoot.keys()) {
          if (root && (fileNorm === root || fileNorm.startsWith(`${root}/`))) {
            const list = routesByRoot.get(root) ?? []
            list.push(route.path)
            routesByRoot.set(root, list)
            break
          }
        }
      }
      for (const [root, routes] of routesByRoot.entries()) {
        const desc = descriptorByRoot.get(root)!
        descriptorByRoot.set(root, {
          ...desc,
          declaredRoutes: [...new Set([...(desc.declaredRoutes ?? []), ...routes])],
        })
      }
    }
    const cachedPhase0Mappings = this.repoOriginMappingsByRun.get(run.id) ?? []
    const combinedExplicitServiceOrigins = [
      ...(input.serviceOrigins ?? []),
      ...cachedPhase0Mappings,
    ]
    const repoOriginMappings = descriptorByRoot.size > 0
      ? resolveRepoOriginAffinity({
          approvedOrigins: [...approvedOrigins],
          repos: [...descriptorByRoot.values()],
          serviceOrigins: combinedExplicitServiceOrigins,
          compose: input.compose,
          ingress: input.ingress,
          liveEndpoints: storedLiveEndpoints.map(ep => ({
            origin: ep.origin,
            pathTemplate: ep.pathTemplate,
            method: ep.method,
            source: ep.source,
          })),
        })
      : []
    const resolvedServiceOrigins = [
      ...combinedExplicitServiceOrigins,
      ...repoOriginMappingsToServiceOrigins(repoOriginMappings),
    ]
    if (resolvedServiceOrigins.length > 0) {
      this.repoOriginMappingsByRun.set(run.id, resolvedServiceOrigins)
    }
    return { repoOriginMappings, resolvedServiceOrigins }
  }

  /**
   * Pure in-memory / SQLite finalization for `seedCapabilityLedgerInvariants` (zero filesystem
   * I/O, zero synchronous `ProgramGraph` extraction or white-box `synthesizeInvariants`). Shared
   * by async white-box worker seeding and the synchronous no-source fast path in
   * `ensureWave1InvariantChainSteps` (which seeds nothing without a ProgramGraph).
   */
  private finalizeCapabilityLedgerInvariants(
    run: Run,
    input: SeedCapabilityLedgerInvariantsOptions & {
      approvedOrigins: ReadonlySet<string>
      repoDescriptors?: readonly RepoAffinityDescriptor[]
      specs: ReturnType<Store['listProjectSpecsFull']>
      mode: SynthesizerMode
      graph?: ProgramGraph
      sourceFiles: readonly SourceFileInput[]
      precomputedSynthesis?: SynthesizeInvariantsResult
      precomputedRepoOriginMappings?: readonly RepoOriginAffinityMapping[]
    },
  ): SeedCapabilityLedgerInvariantsResult {
    const { approvedOrigins, mode, graph } = input
    // Never silently default unmapped multi-origin seeds to approvedList[0].
    const defaultOrigin = approvedOrigins.size === 1 ? ([...approvedOrigins][0] ?? 'unknown') : 'unmapped'

    const mountedRepos = input.mountedRepos ?? this.host.projectReposMount(run.projectId).mountedRepos
    const repoOriginMappings = input.precomputedRepoOriginMappings
      ?? this.resolveInvariantOriginMappings(run, {
        approvedOrigins,
        mountedRepos,
        repoDescriptors: input.repoDescriptors,
        graph,
        serviceOrigins: input.serviceOrigins,
        compose: input.compose,
        ingress: input.ingress,
      }).repoOriginMappings

    // Only worker-isolated white-box synthesis yields hypotheses; no-source runs plan from the World Graph.
    const synthesis: SynthesizeInvariantsResult = input.precomputedSynthesis ?? { mode, hypotheses: [], capabilitySeeds: [] }

    const seeds = synthesis.capabilitySeeds.length > 0
      ? synthesis.capabilitySeeds
      : toCapabilityLedgerSeeds(synthesis.hypotheses)
    const ledger = this.storage.capabilityLedger(run.id)
    const capIds: string[] = []
    const capIdByHypothesisId = new Map<string, string>()
    let seededCount = 0
    for (const seed of seeds) {
      const ledgerInput = seedRecordToLedgerInput(seed, defaultOrigin)
      capIdByHypothesisId.set(seed.metadata.hypothesisId, ledgerInput.capId)
      if (ledger.getCapability(ledgerInput.capId)) {
        capIds.push(ledgerInput.capId)
        continue
      }
      try {
        const added = ledger.addCapability(ledgerInput)
        capIds.push(added.capId)
        seededCount += 1
      } catch {
        // Strict fail-closed validation on malformed/secret-bearing seeds never crashes recon.
      }
    }
    this.invariantsSeededRuns.add(run.id)

    const shouldPromote = input.promoteWave1Chains !== false && run.capabilityTier > 0
    const wave1ChainStepIds = shouldPromote
      ? this.promoteInvariantHypothesesToWave1ChainSteps(run, synthesis, {
          approvedOrigins,
          capIdByHypothesisId,
          repoOriginMappings,
          mountedRepos,
          maxSteps: input.maxWave1ChainSteps ?? 6,
        })
      : []

    try {
      this.storage.event(
        run.id,
        'invariants.synthesized',
        `InvariantSynthesizer (${mode}) seeded ${seededCount} quarantined capability hypothesis node(s) (${synthesis.hypotheses.length} total, ${wave1ChainStepIds.length} Wave-1 chain step(s)).`,
        {
          mode,
          hypotheses: synthesis.hypotheses.length,
          seeded: seededCount,
          quarantined: capIds.length,
          wave1ChainStepsCreated: wave1ChainStepIds.length,
          wave1ChainStepIds,
          guardAsymmetries: synthesis.guardMatrix?.hypotheses.length ?? 0,
          trustBoundaries: synthesis.trustBoundaries?.hypotheses.length ?? 0,
          lifecycleSlices: synthesis.lifecycleSlices?.slices.length ?? 0,
        },
      )
    } catch { /* telemetry is best-effort */ }

    return {
      mode,
      synthesis,
      seededCount,
      quarantinedCount: capIds.length,
      capIds,
      wave1ChainStepsCreated: wave1ChainStepIds.length,
      wave1ChainStepIds,
    }
  }

  /**
   * Promote high-signal cross-surface / cross-service / entity-lifecycle hypotheses from
   * `synthesizeInvariants()` directly into ready Wave-1 `chain` lane `ChainStep`s BEFORE Phase B's
   * first dispatch tick so multi-hop chain proving starts in Wave 1 instead of Wave 2.
   */
  promoteInvariantHypothesesToWave1ChainSteps(
    run: Run,
    synthesis: SynthesizeInvariantsResult,
    options: {
      approvedOrigins?: ReadonlySet<string>
      capIdByHypothesisId?: ReadonlyMap<string, string>
      repoOriginMappings?: readonly RepoOriginAffinityMapping[]
      mountedRepos?: readonly string[]
      maxSteps?: number
    } = {},
  ): string[] {
    if (run.capabilityTier <= 0) {
      if (synthesis.hypotheses.length > 0) {
        const origins = [...(options.approvedOrigins ?? this.host.approvedOriginsSet(run))]
        this.emitPreconditionUnmet(run.id, {
          dedupeKey: `wave1_invariants:tier:${run.capabilityTier}`,
          origin: origins[0] ?? 'run',
          precondition: 'tier',
          vulnClass: 'chain-invariants',
          required: 'tier>=1',
          observed: `tier=${run.capabilityTier}`,
          method: 'ANY',
          route: '*',
          skippedCount: synthesis.hypotheses.length,
          source: 'planner.promote_wave1_invariants',
        })
      }
      return []
    }
    const approvedOrigins = options.approvedOrigins ?? this.host.approvedOriginsSet(run)
    if (!approvedOrigins.size) return []
    const quarantinedSet = this.getQuarantinedOriginSet(run, approvedOrigins)
    const activeOrigins = new Set([...approvedOrigins].filter(o => !quarantinedSet.has(o)))
    if (!activeOrigins.size) {
      this.wave1InvariantChainsPromoted.add(run.id)
      return []
    }

    const eligible = synthesis.hypotheses
      .filter(h => h.score >= 0.55 || h.severity === 'critical' || h.severity === 'high')
      .sort((a, b) =>
        WAVE1_INVARIANT_KIND_RANK[a.kind] - WAVE1_INVARIANT_KIND_RANK[b.kind]
        || b.score - a.score
        || a.id.localeCompare(b.id),
      )
    if (!eligible.length) {
      this.wave1InvariantChainsPromoted.add(run.id)
      return []
    }

    const existingSteps = this.storage.listChainSteps(run.id, run.goalRevision)
    const existingHypIds = new Set<string>()
    const existingTitles = new Set<string>()
    const existingActiveOriginCounts = new Map<string, number>()
    let existingActiveTotal = 0
    for (const step of existingSteps) {
      existingTitles.add(step.title.trim().toLowerCase())
      const m = /\[inv_hyp=([^\]]+)\]/.exec(step.hypothesis)
      if (m?.[1]) existingHypIds.add(m[1])
      if (step.status !== 'canceled' && step.status !== 'tainted') {
        existingActiveTotal += 1
        const primary = step.sourceOrigins[0]
        if (primary && activeOrigins.has(primary)) {
          existingActiveOriginCounts.set(primary, (existingActiveOriginCounts.get(primary) ?? 0) + 1)
        }
      }
    }

    const budget = computeDynamicStepBudget(this.storage, run.id)
    const maxToAdd = Math.max(0, Math.min(options.maxSteps ?? 6, budget - existingSteps.length))
    if (maxToAdd <= 0) {
      this.wave1InvariantChainsPromoted.add(run.id)
      return []
    }

    const personas = sortPersonasLowPrivFirst(
      [...resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds).values()],
    ).slice(0, 6)
    const personasSummary = personas.length
      ? personas.map(p => `${p.handle} (${p.roleLabel})`).join(', ')
      : 'unauthenticated / active run personas'
    const storedEndpoints = this.storage.listEndpoints(run.id, { limit: 250 })
      .filter(ep => approvedOrigins.has(ep.origin))
    const approvedList = [...approvedOrigins]

    // Build / reuse deterministic repo -> origin affinity table so mounted repo hypotheses bind
    // to their true origin and NEVER fall back onto `approvedList[0]` when `approvedOrigins.size > 1`.
    const mountedRepos = options.mountedRepos ?? this.host.projectReposMount(run.projectId).mountedRepos
    const repoMappings: readonly RepoOriginAffinityMapping[] = options.repoOriginMappings?.length
      ? options.repoOriginMappings
      : mountedRepos.length > 0
        ? resolveRepoOriginAffinity({
            approvedOrigins: approvedList,
            repos: mountedRepos,
            serviceOrigins: this.repoOriginMappingsByRun.get(run.id),
            liveEndpoints: storedEndpoints.map(ep => ({
              origin: ep.origin,
              pathTemplate: ep.pathTemplate,
              method: ep.method,
              source: ep.source,
            })),
          })
        : []

    // Index live non-AST endpoints by normalized path for live-route overlap matching.
    const liveOriginsByRoute = new Map<string, Set<string>>()
    for (const ep of storedEndpoints) {
      if (ep.source && STATIC_ONLY_ENDPOINT_SOURCES.has(ep.source.toLowerCase())) continue
      const norm = normalizeDeclaredRouteForOverlap(ep.pathTemplate)
      if (!norm) continue
      let set = liveOriginsByRoute.get(norm)
      if (!set) {
        set = new Set<string>()
        liveOriginsByRoute.set(norm, set)
      }
      set.add(ep.origin)
    }

    const resolveRepoMappingForFile = (filePath?: string): RepoOriginAffinityMapping | undefined => {
      if (!filePath || !repoMappings.length) return undefined
      const cleanFile = filePath.trim().replace(/^\/repos\//, '').replace(/^\/+/, '')
      for (const mapping of repoMappings) {
        if (mapping.root && (cleanFile === mapping.root || cleanFile.startsWith(`${mapping.root}/`))) {
          return mapping
        }
        const slug = repoBasenameSlug(mapping.repo)
        if (slug && (cleanFile === slug || cleanFile.startsWith(`${slug}/`))) {
          return mapping
        }
      }
      return undefined
    }

    const seenCluster = new Set<string>()
    let unmappedCount = 0
    let quarantinedSkippedCount = 0
    const unmappedHypIds: string[] = []
    interface PreparedWave1Candidate {
      hyp: InvariantHypothesis
      targetOrigins: string[]
      targetAssetIds: string[]
      capId: string
      uniqueRoutes: string[]
      hopDepth: number
      title: string
      hypothesis: string
      category: string
      skills: string[]
      clusterKey: string
    }
    const preparedCandidates: PreparedWave1Candidate[] = []

    for (const hyp of eligible) {
      if (existingHypIds.has(hyp.id)) continue
      const clusterKey = `${hyp.kind}|${hyp.entity.toLowerCase()}|${(hyp.targetRoute ?? hyp.surface).toLowerCase()}`
      if (seenCluster.has(clusterKey)) continue

      const resolvedOrigins: string[] = []
      const pushOrigin = (o?: string) => {
        if (o && approvedOrigins.has(o) && !resolvedOrigins.includes(o)) {
          resolvedOrigins.push(o)
        }
      }

      // 1. Explicit serviceOrigin on the hypothesis
      if (hyp.serviceOrigin && approvedOrigins.has(hyp.serviceOrigin)) pushOrigin(hyp.serviceOrigin)

      // 2. Explicit host/origin mention in evidence or summary (critical for trust_boundary_mismatch)
      const evidenceText = `${hyp.summary} ${hyp.evidence.join(' ')}`
      for (const origin of approvedList) {
        if (resolvedOrigins.includes(origin)) continue
        try {
          const host = new URL(origin).host
          if (evidenceText.includes(origin) || evidenceText.includes(host)) pushOrigin(origin)
        } catch { /* ignore */ }
      }

      // 3. Live-route overlap matching BEFORE whole-repo affinity (essential for shared monorepos)
      const candidateRouteRefs = [
        ...(hyp.targetRoute ? [hyp.targetRoute] : []),
        ...extractRouteRefsFromText([...hyp.evidence, ...hyp.preconditions, hyp.summary]),
      ]
      if ((!resolvedOrigins.length || hyp.kind === 'trust_boundary_mismatch') && candidateRouteRefs.length > 0) {
        const originHits = new Map<string, number>()
        for (const ref of candidateRouteRefs) {
          const norm = normalizeDeclaredRouteForOverlap(ref)
          if (!norm) continue
          const hits = liveOriginsByRoute.get(norm)
          if (!hits || hits.size === 0) continue
          const weight = hits.size === 1 ? 2 : 1
          for (const origin of hits) originHits.set(origin, (originHits.get(origin) ?? 0) + weight)
        }
        const rankedHits = [...originHits.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        if (rankedHits.length > 0 && (rankedHits.length === 1 || rankedHits[0]![1] > rankedHits[1]![1])) {
          pushOrigin(rankedHits[0]![0])
        }
      }

      // 4. Deterministic repo->origin affinity (skip whole-repo single-origin binding on shared monorepos)
      const isSharedMonorepo = mountedRepos.length > 0 && mountedRepos.length < approvedList.length
      const fileRepoMapping = resolveRepoMappingForFile(hyp.location?.file)
      const skipWholeRepoBind = isSharedMonorepo && (mountedRepos.length === 1 || fileRepoMapping?.confidence === 'live_route')
      if (!resolvedOrigins.length && !skipWholeRepoBind && fileRepoMapping?.origin && fileRepoMapping.confidence !== 'unmapped') {
        pushOrigin(fileRepoMapping.origin)
      }

      // 5. Repo slug mention inside evidence/summary (when no location.file was attached)
      if (!resolvedOrigins.length && !skipWholeRepoBind && repoMappings.length > 0) {
        const lowerEvidence = evidenceText.toLowerCase()
        for (const mapping of repoMappings) {
          if (!mapping.origin || mapping.confidence === 'unmapped') continue
          if (isSharedMonorepo && mapping.confidence === 'live_route') continue
          const slug = repoBasenameSlug(mapping.repo)
          if (slug.length >= 3 && (lowerEvidence.includes(`${slug}/`) || lowerEvidence.includes(` ${slug} `))) {
            pushOrigin(mapping.origin); break
          }
        }
      }

      // 6. Fuzzy path-prefix match + multi-origin fallback + cross-service sibling preservation.
      if (!resolvedOrigins.length) {
        const fb = resolveWave1MultiOriginFallback({
          hypEntity: hyp.entity, candidateRouteRefs, approvedList, activeOrigins, storedEndpoints,
          staticOnlySources: STATIC_ONLY_ENDPOINT_SOURCES,
          explicitlyUnmappedMountedRepo: mountedRepos.length > 1 && fileRepoMapping?.confidence === 'unmapped',
          normalizeRoute: normalizeDeclaredRouteForOverlap, classifyTier: classifyHostTier,
        })
        if (fb.origins.length) { for (const o of fb.origins) pushOrigin(o) }
        else { unmappedCount += 1; if (unmappedHypIds.length < 16) unmappedHypIds.push(hyp.id); continue }
      }
      if (hyp.kind === 'trust_boundary_mismatch' && activeOrigins.size > 1 && resolvedOrigins.some(o => activeOrigins.has(o))) {
        for (const o of approvedList) { if (activeOrigins.has(o)) pushOrigin(o) }
      }

      // 7. Quarantine filter: exclude uniform edge-protected / dead origins so they never burn turns.
      const targetOrigins = resolvedOrigins.filter(origin => activeOrigins.has(origin))
      if (!targetOrigins.length) {
        quarantinedSkippedCount += 1
        continue
      }

      const targetAssetIds = run.candidates
        .filter(c => targetOrigins.includes(c.origin) && run.approved.includes(c.id))
        .map(c => c.id)
      if (!targetAssetIds.length) continue

      const capId = options.capIdByHypothesisId?.get(hyp.id)
        ?? formatDerivedCapabilityHandle(
          'synth',
          hyp.id.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[^A-Za-z0-9]+/, '').slice(0, 60) || 'seed',
        )
      const routeRefs = [...candidateRouteRefs]
      if (routeRefs.length < 2 && hyp.entity && hyp.entity !== 'service' && hyp.entity !== 'boundary') {
        const entityToken = hyp.entity.toLowerCase().replace(/[^a-z0-9]/g, '')
        for (const ep of storedEndpoints) {
          if (!targetOrigins.includes(ep.origin)) continue
          if (entityToken.length >= 3 && ep.pathTemplate.toLowerCase().includes(entityToken)) {
            const ref = `${ep.method} ${ep.pathTemplate}`
            if (!routeRefs.includes(ref)) routeRefs.push(ref)
            if (routeRefs.length >= 3) break
          }
        }
      }
      const uniqueRoutes = [...new Set(routeRefs)].slice(0, 4)
      const hopDepth = hyp.kind === 'trust_boundary_mismatch' || targetOrigins.length >= 2 ? 3 : 2
      const kindLabel = hyp.kind === 'trust_boundary_mismatch'
        ? 'Cross-service boundary chain'
        : hyp.kind === 'policy_asymmetry' || hyp.kind === 'runtime_surface_asymmetry'
          ? 'Cross-surface policy chain'
          : 'Entity lifecycle chain'
      const routeSuffix = uniqueRoutes[0] ? ` · ${uniqueRoutes[0]}` : ''
      const title = `Wave-1 chain · ${kindLabel} (${hyp.entity}/${hyp.surface})${routeSuffix}`.slice(0, 180)
      if (existingTitles.has(title.toLowerCase())) continue

      const locationTag = hyp.location ? ` Source: ${hyp.location.file}:${hyp.location.line}.` : ''
      const preconditionsTag = hyp.preconditions.length
        ? ` Preconditions: ${hyp.preconditions.slice(0, 3).join('; ')}.`
        : ''
      const endpointsTag = uniqueRoutes.length ? ` Endpoints: ${uniqueRoutes.join(', ')}.` : ''
      const hypothesis = (
        `[chain_hops=${hopDepth}] [lane=chain] [inv_hyp=${hyp.id}] [cap=${capId}] `
        + `Multi-hop invariant chain (${hyp.mode} ${hyp.kind}): ${hyp.summary}`
        + `${endpointsTag} Personas: ${personasSummary}.${preconditionsTag}${locationTag} `
        + `Verification: ${hyp.verificationHint}`
      ).slice(0, 1200)

      const category = invariantHypothesisCategory(hyp)
      const skills = invariantHypothesisSkills(hyp)
      preparedCandidates.push({
        hyp,
        targetOrigins,
        targetAssetIds,
        capId,
        uniqueRoutes,
        hopDepth,
        title,
        hypothesis,
        category,
        skills,
        clusterKey,
      })
      seenCluster.add(clusterKey)
      existingTitles.add(title.toLowerCase())
    }

    // Apply soft per-origin concentration guard (<= 50%) so no single live host monopolizes Wave-1 chains.
    const fairCandidates = enforcePerOriginFairness(preparedCandidates, {
      limit: maxToAdd,
      maxOriginShare: DEFAULT_MAX_ORIGIN_SHARE,
      existingCountsByOrigin: existingActiveOriginCounts,
      existingTotal: existingActiveTotal,
      originOf: item => item.targetOrigins[0],
      quarantinedOrigins: quarantinedSet,
    })

    const createdIds: string[] = []
    for (const item of fairCandidates) {
      const { hyp, targetOrigins, targetAssetIds, capId, uniqueRoutes, hopDepth, title, hypothesis, category, skills } = item
      const primaryRouteRef = uniqueRoutes[0] ?? '/'
      const primaryRouteParts = primaryRouteRef.trim().split(/\s+/)
      const primaryMethod = primaryRouteParts.length >= 2 ? primaryRouteParts[0]!.toUpperCase() : 'ANY'
      const primaryPath = primaryRouteParts.length >= 2 ? primaryRouteParts.slice(1).join(' ') : primaryRouteRef
      const frontierController = this.frontierControllerFor(run.id)
      const branchAdmission = frontierController.admitStepBranch({
        branchKey: `wave1:inv:${hyp.id}`.slice(0, 120),
        depth: hopDepth,
        origin: targetOrigins[0] ?? 'unknown',
        endpoint: primaryPath,
        method: primaryMethod,
        hypothesisClass: category,
        goalSummary: title,
        capabilityId: capId,
        waveNo: Math.max(1, run.roundNo || 1),
      })
      if (!branchAdmission.admitted) {
        try {
          this.storage.event(
            run.id,
            'frontier.branch_suppressed',
            `FrontierWaveController suppressed Wave-1 invariant branch "${title}" (dead-end negative edge).`,
            { branchKey: branchAdmission.branchKey, hypothesisId: hyp.id, category },
          )
        } catch (err) {
          this.noteLifecycleWarning(run.id, 'wave1.branch_suppressed_event', err, { hypothesisId: hyp.id })
        }
        continue
      }
      const created = this.storage.addChainStep(run, {
        title,
        hypothesis,
        category,
        priority: WAVE1_INVARIANT_PRIORITY[hyp.severity],
        targetAssetIds,
        skills,
        dependsOnFactIds: [],
        dependsOnStepIds: [],
        sourceOrigins: targetOrigins,
        specialistProfile: routeStepToSpecialist({ title, hypothesis, category, skills }),
      })
      const targetsToRegister: StructuredStepTarget[] = uniqueRoutes.length > 0
        ? uniqueRoutes.flatMap(ref => {
            const parts = ref.trim().split(/\s+/)
            const method = parts.length >= 2 ? parts[0]!.toUpperCase() : 'ANY'
            const route = parts.length >= 2 ? parts.slice(1).join(' ') : ref
            return targetOrigins.map(origin => ({ origin, method, route, vulnClass: category }))
          })
        : targetOrigins.map(origin => ({ origin, method: 'ANY', route: '/', vulnClass: category }))
      this.registerStepTargets(run.id, created.id, targetsToRegister)
      createdIds.push(created.id)
      existingHypIds.add(hyp.id)
    }

    this.wave1InvariantChainsPromoted.add(run.id)
    if (unmappedCount > 0 || quarantinedSkippedCount > 0) {
      try {
        this.storage.event(
          run.id,
          'invariants.unmapped_origin_skipped',
          `Skipped ${unmappedCount} unmapped-origin and ${quarantinedSkippedCount} quarantined-origin Wave-1 invariant hypothesis(es) instead of falling back to approvedOrigins[0].`,
          {
            unmappedCount,
            quarantinedSkippedCount,
            unmappedHypothesisIds: unmappedHypIds,
            approvedOriginCount: approvedList.length,
          },
        )
      } catch { /* telemetry is best-effort */ }
    }
    if (createdIds.length > 0) {
      try {
        this.storage.event(
          run.id,
          'invariants.wave1_chains_seeded',
          `Promoted ${createdIds.length} synthesized invariant hypothesis(es) directly into ready Wave-1 chain steps.`,
          {
            mode: synthesis.mode,
            count: createdIds.length,
            stepIds: createdIds,
            hypothesisKinds: [...new Set(fairCandidates.slice(0, createdIds.length).map(c => c.hyp.kind))],
          },
        )
      } catch { /* telemetry is best-effort */ }
    }
    return createdIds
  }

  private approvedAsset(run: Run, origin: string): Candidate | undefined {
    return run.candidates.find(c => c.origin === origin && run.approved.includes(c.id))
  }

  static readonly BASELINE_CAPTURE_CONCURRENCY = BASELINE_CAPTURE_CONCURRENCY
  static readonly BASELINE_CAPTURE_MIN_CONCURRENCY = BASELINE_CAPTURE_MIN_CONCURRENCY
  static readonly BASELINE_CAPTURE_MAX_CONCURRENCY = BASELINE_CAPTURE_MAX_CONCURRENCY
  static readonly BASELINE_CAPTURE_TIMEOUT_MS = BASELINE_CAPTURE_TIMEOUT_MS
  static resolveBaselineCaptureConcurrency = resolveBaselineCaptureConcurrency

  async captureBaselineObservations(input: {
    run: Run
    approvedAssets: readonly Candidate[]
    claimed: Assignment
    job: Active
    grant: Grant
    secrets: readonly NamedSecret[]
    phase0RootExchanges: ReadonlyMap<string, BrokerExchangeResult>
    signal: AbortSignal
    selectedChecks: readonly AssessmentCheckId[]
    concurrency?: number
    timeoutMs?: number
  }): Promise<Record<string, unknown>[]> {
    const {
      run: freshRun,
      approvedAssets,
      claimed,
      job,
      grant,
      secrets,
      phase0RootExchanges,
      signal,
      selectedChecks,
    } = input
    const observations: Record<string, unknown>[] = []
    if (approvedAssets.length === 0) return observations

    const responseChecks = selectedChecks.filter(c => c !== 'access-policy') as ResponseCheckId[]
    const configuredConcurrency = input.concurrency !== undefined && Number.isFinite(input.concurrency)
      ? Math.max(BASELINE_CAPTURE_MIN_CONCURRENCY, Math.min(BASELINE_CAPTURE_MAX_CONCURRENCY, Math.floor(input.concurrency)))
      : resolveBaselineCaptureConcurrency()
    const concurrency = Math.max(1, Math.min(approvedAssets.length, configuredConcurrency))
    const timeoutMs = input.timeoutMs !== undefined && Number.isFinite(input.timeoutMs) && input.timeoutMs > 0
      ? Math.floor(input.timeoutMs)
      : BASELINE_CAPTURE_TIMEOUT_MS

    const selectPriorRootStmt = freshRun.sourceMode !== 'prepared' && freshRun.capabilityTier > 0
      ? this.storage.client.prepare(
          `SELECT id, origin, final_origin AS finalOrigin, status, media_type AS mediaType, resp_headers AS respHeadersJson
           FROM broker_exchanges
           WHERE run_id = ? AND origin = ? AND method = 'GET' AND path_and_query = '/'
           ORDER BY created_at ASC LIMIT 1`,
        )
      : null

    type PriorRootRow = {
      id: string
      origin: string
      finalOrigin: string
      status: number
      mediaType: string
      respHeadersJson: string
    }
    type BaselineCaptureSlot = {
      asset: Candidate
      hostWorker: Assignment
      capture: Capture
      fetchedExchange?: BrokerExchangeResult
      observationEntry?: Record<string, unknown>
      attachSavedExchangeId?: boolean
    }

    const buildObsEntry = (
      origin: string,
      row: { finalOrigin: string; status: number; mediaType: string },
      headers: Record<string, string>,
      exchangeId?: string,
    ): Record<string, unknown> => ({
      origin,
      finalOrigin: row.finalOrigin,
      status: row.status,
      mediaType: row.mediaType,
      server: headers['server'],
      poweredBy: headers['x-powered-by'],
      ...(exchangeId ? { exchangeId } : {}),
    })

    const results = new Array<BaselineCaptureSlot | undefined>(approvedAssets.length)
    let nextCommitIdx = 0

    const commitSlot = (slot: BaselineCaptureSlot) => {
      this.storage.transaction(() => {
        let savedExchangeId: string | undefined
        if (slot.fetchedExchange) {
          const savedEx = recordBrokerExchange(this.storage, freshRun, slot.hostWorker.id, slot.fetchedExchange, secrets)
          savedExchangeId = savedEx.id
        }
        if (slot.observationEntry) {
          observations.push(
            slot.attachSavedExchangeId && savedExchangeId
              ? { ...slot.observationEntry, exchangeId: savedExchangeId }
              : slot.observationEntry,
          )
        }

        const obsArtifact = this.storage.addArtifact(
          freshRun, slot.hostWorker, 'observation',
          freshRun.sourceMode === 'prepared' ? suppliedResponseLabel : 'Observed public response',
          JSON.stringify(slot.capture, null, 2), 'capture:' + freshRun.scopeRevision, secrets,
        )
        const reviews = responseChecks.length ? responseReview(slot.capture.observation, slot.capture.note, responseChecks) : []
        const inputs = [{ artifactId: obsArtifact.id, reviews }]

        if (selectedChecks.includes('access-policy')) {
          const snapshot = slot.asset.accessPolicy?.origin === slot.asset.origin ? slot.asset.accessPolicy : undefined
          const apArtifact = this.storage.addArtifact(freshRun, slot.hostWorker, 'access-policy', 'Supplied access policy records',
            JSON.stringify({ origin: slot.asset.origin, snapshot: snapshot ?? null }, null, 2), 'access-policy', secrets)
          inputs.push({ artifactId: apArtifact.id, reviews: accessPolicyReviews(snapshot) })
        }

        for (const { artifactId, reviews: revs } of inputs) {
          for (const rev of revs) {
            if (rev.comparison && !meetsBaseline(rev.comparison)) {
              const earlier = this.host.baselineFinding(freshRun, slot.asset, rev)
              this.host.saveBaselineFinding(freshRun, slot.asset, rev, 'pending',
                'The recorded value falls outside the expected policy. Verification is pending.', [artifactId], earlier?.id)
            }
          }
        }
        this.storage.updateWorker(slot.hostWorker.id, { status: 'complete', lease: null, outcome: slot.capture.note })
      })
    }

    const flushCompletedInOrder = () => {
      while (nextCommitIdx < results.length) {
        const slot = results[nextCommitIdx]
        if (!slot) break
        results[nextCommitIdx] = undefined
        nextCommitIdx += 1
        commitSlot(slot)
      }
    }

    let nextIndex = 0
    const workers = Array.from({ length: concurrency }, async () => {
      while (true) {
        if (!this.host.authorize(job) || signal.aborted) return
        const idx = nextIndex
        if (idx >= approvedAssets.length) return
        nextIndex += 1
        const asset = approvedAssets[idx]!

        const hostWorker = this.storage.makeWorker(freshRun, 'threat_model', asset,
          `Baseline capture · ${new URL(asset.origin).hostname}`,
          'Capture initial baseline response and access-policy evidence for deterministic checks.', {
            sourceOrigins: [asset.origin],
          })
        this.storage.updateWorker(hostWorker.id, { status: 'running', lease: claimed.lease })

        let capture: Capture
        let fetchedExchange: BrokerExchangeResult | undefined
        let observationEntry: Record<string, unknown> | undefined
        let attachSavedExchangeId = false

        if (freshRun.sourceMode === 'prepared' || freshRun.capabilityTier === 0) {
          capture = asset.prepared
            ? { observation: { ...asset.prepared, origin: asset.origin, finalOrigin: asset.origin, source: 'supplied observation' }, note: 'Supplied project evidence.' }
            : { observation: null, note: 'No prepared observation was supplied.' }
        } else {
          try {
            const cachedPhase0Root = phase0RootExchanges.get(asset.origin)
            const priorRootRow = !cachedPhase0Root && selectPriorRootStmt
              ? selectPriorRootStmt.get(freshRun.id, asset.origin) as PriorRootRow | undefined
              : undefined

            if (cachedPhase0Root) {
              capture = { observation: cachedPhase0Root.observation, note: 'Recorded approved HTTPS root response.' }
              observationEntry = buildObsEntry(asset.origin, cachedPhase0Root, cachedPhase0Root.respHeaders)
            } else if (priorRootRow) {
              let headersObj: Record<string, string> = {}
              try { headersObj = JSON.parse(priorRootRow.respHeadersJson) as Record<string, string> } catch { /* ignore */ }
              capture = { observation: buildObservationFromHeaders(priorRootRow, headersObj), note: 'Reused recorded approved HTTPS root response.' }
              observationEntry = buildObsEntry(asset.origin, priorRootRow, headersObj, priorRootRow.id)
            } else {
              const hostController = new AbortController()
              const onParentAbort = () => {
                hostController.abort(signal.reason ?? new DOMException('Baseline capture aborted', 'AbortError'))
              }
              if (signal.aborted) {
                onParentAbort()
              } else {
                signal.addEventListener('abort', onParentAbort, { once: true })
              }
              const hostTimer = setTimeout(() => {
                hostController.abort(new DOMException(`Baseline capture timed out after ${timeoutMs}ms`, 'TimeoutError'))
              }, timeoutMs)
              hostTimer.unref?.()
              try {
                const abortPromise = new Promise<never>((_, reject) => {
                  const rejectWithReason = () => {
                    reject(hostController.signal.reason ?? new DOMException('Baseline capture aborted', 'AbortError'))
                  }
                  if (hostController.signal.aborted) {
                    rejectWithReason()
                    return
                  }
                  hostController.signal.addEventListener('abort', rejectWithReason, { once: true })
                })
                abortPromise.catch(() => undefined)
                const fetchPromise = this.broker.executeHttp({
                  origin: asset.origin, method: 'GET', pathAndQuery: '/', followRedirects: true, timeoutMs,
                }, grant, hostController.signal)
                fetchPromise.catch(() => undefined)
                const ex = await Promise.race([fetchPromise, abortPromise])
                fetchedExchange = ex
                capture = { observation: ex.observation, note: 'Recorded approved HTTPS root response.' }
                observationEntry = buildObsEntry(asset.origin, ex, ex.respHeaders)
                attachSavedExchangeId = true
              } finally {
                clearTimeout(hostTimer)
                signal.removeEventListener('abort', onParentAbort)
              }
            }
          } catch (error) {
            capture = {
              observation: null,
              note: error instanceof BrokerDenied || error instanceof BrokerCircuitOpen
                ? error.message : 'The approved public response could not be read.',
            }
            observationEntry = { origin: asset.origin, error: capture.note }
          }
        }

        results[idx] = {
          asset,
          hostWorker,
          capture,
          fetchedExchange,
          observationEntry,
          attachSavedExchangeId,
        }
        flushCompletedInOrder()
      }
    })

    await Promise.all(workers)
    // Flush any remaining started slots in deterministic approvedAssets order if an early abort left unstarted gaps
    for (let i = nextCommitIdx; i < results.length; i += 1) {
      const slot = results[i]
      if (!slot) continue
      results[i] = undefined
      commitSlot(slot)
    }
    return observations
  }

  /**
   * Phase-0 deterministic surface discovery (CT/DNS subdomain admission, `runPhase0Recon` crawl,
   * graphwire bookkeeping). Idempotent on `phase0CompletedAt`, so the pre-v9 call and the v8
   * `runThreatModel` fallback never map twice. Without `ctx` it claims its own `threat_model` worker.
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
            if (ex.method === 'GET' && ex.pathAndQuery === '/' && !phase0RootExchanges.has(ex.origin)) {
              phase0RootExchanges.set(ex.origin, ex)
            }
            return recordBrokerExchange(this.storage, freshRun, claimed.id, ex, secrets).id
          },
        }) as Awaited<ReturnType<typeof runPhase0Recon>> & Phase0GraphwireExtras & {
          edgeProtectedOrigins?: DetectQuarantinedOriginsInput['edgeProtectedOrigins']
        }
        // v6 graphwire: the ranked plan bounds probe breadth without trimming the store, and
        // AST code→runtime hypotheses become prioritized leads for the floor/agentic lane.
        this.host.probePlans.record(this.storage, freshRun.id, reconResult.probePlan)
        this.host.seedCodeToRuntimeLeads(this.storage.run(freshRun.id), claimed, reconResult.codeToRuntimeHypotheses ?? [])
        if (reconResult.repoStaticExtraction?.originMappings?.length) {
          this.repoOriginMappingsByRun.set(freshRun.id, reconResult.repoStaticExtraction.originMappings)
        }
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

  async runThreatModel(run: Run, profiles: readonly ResolvedModelProfile[], task: CoordinatorTask) {
    const approvedAssets = run.candidates.filter(c => run.approved.includes(c.id))
    const approvedOrigins = new Set(approvedAssets.map(a => a.origin))

    // Resolve baseline review plan if pending
    if (run.reviewPlan?.status === 'pending') {
      const available = availableReviewChecks(approvedAssets, run.sourceMode)
      let selection = standardChecks(available)
      if (approvedAssets.length && profiles.length) {
        try {
          const answer = await agentTurn({
            directory: this.storage.directory,
            sessionId: `${run.reviewPlan.goalMessageId}-plan-${run.scopeRevision}`,
            requestId: 'plan',
            profiles: resolveProfilePoolForRole('fast', profiles),
            scenario: 'coordinator-plan',
            roleAffinity: 'fast',
            thinkingLevel: 'off',
            prompt: reviewPlanPrompt(run.goal, run.sourceMode, available),
            signal: task.controller.signal,
            ...llmRunHooks(this.storage, run.id),
          })
          selection = parseReviewPlan(answer, available) ?? selection
        } catch {
          // Fall back cleanly to standard checks
        }
      }
      if (!this.host.currentCoordinator(run.id, task)) return
      this.storage.commitReviewPlan(run, selection)
    }

    let freshRun = this.storage.run(run.id)
    // Slice 3 guard input: remember whether any investigation step was already seeded BEFORE the
    // Phase-0 recon / threat-model seeding ran. A resumed or operator-seeded run skips the
    // concurrent lane (unless deterministicSweep === 'always').
    try {
      this.host.prePhase0SeededSteps.set(
        this.host.deterministicLaneKey(freshRun),
        this.storage.listChainSteps(freshRun.id, freshRun.goalRevision).length > 0,
      )
    } catch { /* guard is advisory only */ }
    const { claimed, job } = this.claimThreatModelWorker(freshRun, approvedAssets, task, 'Round-0 Threat Model & Surface Ranking',
      `Rank ${approvedAssets.length} approved hosts by attack-surface richness and seed prioritized chain investigation steps.`)

    try {
      let { grant, secrets } = this.host.buildGrant(job, freshRun, approvedOrigins)
      const specs = this.storage.listProjectSpecsFull(freshRun.projectId)
      const { reposDir, mountedRepos } = this.host.projectReposMount(freshRun.projectId)

      // 0a. Optional LabRunner boot when local-lab project has labConfig.enabled
      try {
        const project = this.storage.project(freshRun.projectId)
        if (
          project.environment === 'local-lab' &&
          project.labConfig?.enabled &&
          isLocalLabEnvEnabled() &&
          !this.host.startedLabRuns.has(freshRun.id) &&
          reposDir
        ) {
          const primaryRepoRel = mountedRepos[0] ? mountedRepos[0].replace(/^\/repos\//, '') : ''
          const primaryRepoDir = primaryRepoRel ? join(reposDir, primaryRepoRel) : reposDir
          const hasLabLaunchSpec = Boolean(
            project.labConfig.dockerComposeFile ||
            project.labConfig.dockerfile ||
            project.labConfig.image ||
            project.labConfig.startCommand ||
            (Array.isArray(project.labConfig.services) && project.labConfig.services.length > 0) ||
            (existsSync(primaryRepoDir) && existsSync(join(primaryRepoDir, 'Dockerfile'))),
          )
          if (existsSync(primaryRepoDir) && hasLabLaunchSpec) {
            const handle = await this.labRunner.startLabTarget({
              runId: freshRun.id,
              environment: project.environment,
              repoDir: primaryRepoDir,
              labConfig: project.labConfig,
              storage: this.storage,
              projectId: project.id,
              ...(project.labConfig.iastEnabled ? { telemetryDir: join(this.storage.directory, 'evidence', 'lab-telemetry') } : {}),
              signal: task.controller.signal,
            })
            this.host.startedLabRuns.add(freshRun.id)
            this.host.startedLabHandles.set(freshRun.id, handle)
            this.storage.event(
              freshRun.id,
              'lab.started',
              `Local lab target booted at ${handle.origin}.`,
              {
                origin: handle.origin,
                baseUrls: handle.baseUrls,
                containerName: handle.containerName,
                seededPersonas: handle.seededPersonas.map(p => p.handle),
              },
            )
            // Expose the booted local-lab origin & any seeded personas into the run scope via canonical admission
            let scopeChanged = false
            if (!approvedOrigins.has(handle.origin)) {
              const admitRes = this.storage.runsRepo.admitDynamicOrigin({
                runId: freshRun.id,
                origin: handle.origin,
                source: 'lab_runner',
                thirdParty: false,
                reason: 'lab_runner_boot',
              })
              if (admitRes.admitted) {
                approvedOrigins.add(handle.origin)
                job.origins.add(handle.origin)
                scopeChanged = true
              }
            }
            const seededPersonaIds = handle.seededPersonas
              .map(p => p.personaId)
              .filter((id): id is string => typeof id === 'string' && id.length > 0)
            if (seededPersonaIds.length > 0) {
              const latestForPersonas = this.storage.run(freshRun.id)
              const mergedPersonas = [...new Set([...latestForPersonas.approvedPersonaIds, ...seededPersonaIds])]
              if (mergedPersonas.length !== latestForPersonas.approvedPersonaIds.length) {
                this.storage.updateRun(freshRun.id, { approvedPersonaIds: mergedPersonas })
                scopeChanged = true
              }
            }
            if (scopeChanged) {
              freshRun = this.storage.run(freshRun.id)
              const refreshed = this.host.buildGrant(job, freshRun, approvedOrigins)
              grant = refreshed.grant
              secrets = refreshed.secrets
            }
          }
        }
      } catch {
        // Best-effort lab boot; proceed cleanly if target is externally managed
      }

      // 0b/0c. Phase-0 deterministic surface mapping (shared with the pre-v9 path in Execution.startThreatModel;
      //        a no-op when that already persisted phase0CompletedAt, so a v9 -> v8 fallback never re-maps).
      const phase0 = await this.runPhase0IfNeeded(freshRun, task, { job, claimed, approvedOrigins, approvedAssets, reposDir, grant, secrets })
      ;({ freshRun, grant, secrets } = phase0)
      const { phase0RootExchanges } = phase0

      // Phase-0 boundary: capture the deterministic surface before the LLM threat model. Resuming
      // here is valid (the threat model simply re-runs from the saved discovery state).
      if (this.storage.run(freshRun.id).phase0CompletedAt) {
        this.host.notifyCheckpoint(freshRun.id, 'phase0')
      }

      // 1. Correlate dependencies from uploaded/synced specs via CVE broker
      await this.host.correlateSpecDependencies(freshRun, claimed, specs, approvedOrigins, approvedAssets[0]?.origin, task.controller.signal, secrets)

      // 1b. v8 M2 General Invariant Synthesis (white-box mounted source OR grey-box/black-box runtime parity)
      //     Seeds SQLite WAL CapabilityLedger with strictly quarantined `capability_only` hypotheses
      //     and promotes high-signal cross-surface / cross-service / lifecycle hypotheses into ready Wave-1 chain steps.
      try { // Additive Layer-2 synthesis must never block threat model progression (failures are bounded + reported).
        await this.invariantsSeeder.seed(this.storage.run(freshRun.id), {
          reposDir,
          mountedRepos,
          specs,
          approvedOrigins,
          promoteWave1Chains: freshRun.capabilityTier > 0 && profiles.length > 0,
          signal: task.controller.signal,
        }, 'threatModel.seedInvariants')
      } catch (err) { this.noteLifecycleWarning(freshRun.id, 'threatModel.seedInvariants', err) }

      // 2. Capture initial lightweight baseline observations for approved hosts (bounded concurrent pool)
      const selectedChecks: readonly AssessmentCheckId[] = freshRun.reviewPlan?.status === 'ready'
        ? freshRun.reviewPlan.checks : responseCheckIds
      const observations = await this.captureBaselineObservations({
        run: freshRun,
        approvedAssets,
        claimed,
        job,
        grant,
        secrets,
        phase0RootExchanges,
        signal: task.controller.signal,
        selectedChecks,
      })
      const baselineTelemetry = observations
        .map(obs => {
          const origin = typeof obs.origin === 'string' ? obs.origin : ''
          if (!origin) return null
          const status = typeof obs.status === 'number' ? obs.status : null
          const error = typeof obs.error === 'string' ? obs.error : null
          return { origin, status, error, pathAndQuery: '/' }
        })
        .filter((entry): entry is NonNullable<typeof entry> => entry !== null)
      this.refreshQuarantinedOriginsFromPhase0(freshRun, {
        approvedOrigins,
        extraExchanges: baselineTelemetry,
        assignmentId: claimed.id,
      })
      const quarantinedOrigins = this.getQuarantinedOriginSet(freshRun, approvedOrigins)
      const activeOrigins = this.activeApprovedOrigins(freshRun, approvedOrigins)

      // 3. Build prioritized Threat Model via LLM (with deterministic fallback)
      const heuristicEntries = approvedAssets.map(classifyHostHeuristic)
      const riskOrder = { critical: 0, high: 1, medium: 2, low: 3 }
      heuristicEntries.sort((a, b) =>
        hostTierOrder[classifyHostTier(a.origin, a.surfaceTags)] - hostTierOrder[classifyHostTier(b.origin, b.surfaceTags)] ||
        riskOrder[a.riskTier] - riskOrder[b.riskTier],
      )
      const initialHostTiers = computeHostTiers([...approvedOrigins], heuristicEntries)

      let finalEntries = heuristicEntries
      let tmSummary = `Ranked ${heuristicEntries.length} approved hosts by attack surface.`
      let seededSteps: Array<{
        title: string
        hypothesis: string
        category: string
        priority: number
        origins: string[]
        skills: string[]
      } & StructuredMultiHopStepFields> = []

      if (profiles.length && freshRun.capabilityTier > 0 && approvedAssets.length > 0) {
        try {
          const personasPub = sortPersonasLowPrivFirst(structuredPersonasFromGrant(grant))
          const graphCatalog = this.host.endpointGraphCatalog(freshRun.id); const tmEndpoints = this.storage.listEndpoints(freshRun.id, { limit: 250 }); const behavioralDossier = await collectAndPersistGreyBoxBehavioralDossier({ sourceMounted: mountedRepos.length > 0, capabilityTier: freshRun.capabilityTier, noLlm: profiles.length === 0, approvedOrigins: [...approvedOrigins], specs, endpoints: tmEndpoints, personas: personasPub, broker: this.broker, grant, signal: task.controller.signal, runId: freshRun.id, assignmentId: claimed.id, scopeRevision: freshRun.scopeRevision, secrets, storage: this.storage, run: freshRun, anchorWorker: claimed }); const gbCtx = buildGreyBoxThreatModelContext({ sourceMounted: mountedRepos.length > 0, capabilityTier: freshRun.capabilityTier, profilesCount: profiles.length, approvedOrigins: [...approvedOrigins], specs, endpoints: tmEndpoints, endpointParams: graphCatalog.endpointParams, apiDependencies: graphCatalog.apiDependencies, personas: personasPub, behavioralDossier })
          const answer = await agentTurn({
            directory: this.storage.directory,
            sessionId: `tm-${freshRun.id}-${freshRun.goalRevision}-${freshRun.scopeRevision}`,
            requestId: 'threat-model',
            profiles: resolveProfilePoolForRole('tactical', profiles),
            scenario: 'threat-model',
            roleAffinity: 'tactical',
            prompt: threatModelPrompt({
              goal: freshRun.goal,
              capabilityTier: freshRun.capabilityTier,
              approvedOrigins: [...approvedOrigins],
              hostTiers: initialHostTiers,
              personas: personasPub, ...(gbCtx ? { personaTenancy: gbCtx.personaTenancy } : {}),
              specs: gbCtx ? gbCtx.specs : specs.slice(0, 12).map(s => ({
                name: s.name, kind: s.kind, origin: s.origin, preview: s.content.slice(0, 1200),
              })),
              mountedRepos,
              observations: [
                ...observations.slice(0, 38), ...(gbCtx ? [gbCtx.observation] : []),
                ...(graphCatalog.endpointParams.length || graphCatalog.apiDependencies.length
                  ? [{
                      kind: 'endpoint_graph_catalog',
                      endpointParams: graphCatalog.endpointParams.slice(0, 80),
                      apiDependencies: graphCatalog.apiDependencies.slice(0, 40),
                      note: 'Persisted endpoint_params (injectable locations/CSRF/object-id flags) and producer→consumer api_dependencies harvested from Phase-0, crawl and worker exchanges. Prioritize ID-bearing consumer routes and CSRF-bound write paths.',
                    }]
                  : []),
              ],
            }),
            signal: task.controller.signal,
            secrets,
            ...llmRunHooks(this.storage, freshRun.id),
          })
          const parsed = threatModelResponseSchema.safeParse(JSON.parse(stripJsonFences(answer)))
          if (parsed.success) {
            tmSummary = parsed.data.summary
            const validEntries: ThreatModelSummary[] = parsed.data.entries
              .filter(e => approvedOrigins.has(e.origin))
              .map(e => {
                const tags = [...new Set(e.surfaceTags)]
                const tier = e.hostTier ?? classifyHostTier(e.origin, tags)
                if (tier === 'crown_jewel' && !tags.includes('crown_jewel')) tags.unshift('crown_jewel')
                if (tier === 'low_value_static' && !tags.includes('low_value_static')) tags.push('low_value_static')
                return { origin: e.origin, riskTier: e.riskTier, surfaceTags: tags, rationale: e.rationale }
              })
            if (validEntries.length) {
              const seen = new Set(validEntries.map(e => e.origin))
              finalEntries = [
                ...validEntries,
                ...heuristicEntries.filter(h => !seen.has(h.origin)),
              ].sort((a, b) =>
                hostTierOrder[classifyHostTier(a.origin, a.surfaceTags)] - hostTierOrder[classifyHostTier(b.origin, b.surfaceTags)] ||
                riskOrder[a.riskTier] - riskOrder[b.riskTier],
              )
            }
            seededSteps = parsed.data.initialSteps.filter(s => s.origins.some(o => approvedOrigins.has(o)))
          }
        } catch {
          // Deterministic heuristic fallback guarantees progress even if LLM response isn't valid JSON
        }
      }

      if (!this.host.authorize(job)) return

      const finalHostTiers = computeHostTiers([...approvedOrigins], finalEntries)

      // Save Threat Model before Source-First Code Audit so audit & planner see ranked hosts
      const savedTm = this.storage.transaction(() => {
        const current = this.storage.run(freshRun.id)
        if (current.status !== 'running' || current.phase !== 'threat_model') return null
        const tm = this.storage.saveThreatModel(current, finalEntries, tmSummary)
        const tmArtifact = this.storage.addArtifact(current, claimed, 'threat-model', 'Round-0 Threat Model',
          JSON.stringify({ threatModelId: tm.id, summary: tmSummary, entries: finalEntries, hostTiers: finalHostTiers }, null, 2), 'threat-model', secrets)
        return { tm, tmArtifact }
      }, { behavior: 'immediate' })
      if (!savedTm) return

      // 4. Priority #1 (v7 M2 white-box-first default): Dedicated Source-First Code Audit +
      // Program-Graph Tier-A AST/RBAC/dataflow seeding BEFORE live black-box HTTP steps.
      const sourceMounted = mountedRepos.length > 0
      let codeAuditStepsCreated = 0
      if (sourceMounted && freshRun.capabilityTier > 0 && profiles.length > 0 && this.host.authorize(job)) {
        const reportSettlement = (id: string, kind: string, msg: string, detail?: Record<string, unknown>) => { this.storage.event(id, kind, msg, detail) }
        const auditRes = await settleOrReportAsync(
          freshRun.id,
          'code_audit.run',
          () => this.host.runSourceFirstCodeAudit(
            this.storage.run(freshRun.id),
            finalEntries,
            profiles,
            task.controller.signal,
          ),
          reportSettlement,
        )
        if (auditRes.ok && auditRes.value) codeAuditStepsCreated = auditRes.value.stepsCreated.length
        const tierARes = settleOrReport(
          freshRun.id,
          'code_audit.tier_a_seed',
          () => this.queueTierALeadSteps(
            this.storage.run(freshRun.id), approvedOrigins, computeDynamicStepBudget(this.storage, freshRun.id), { sourceMounted: true },
          ),
          reportSettlement,
        )
        if (tierARes.ok && tierARes.value) codeAuditStepsCreated += tierARes.value
      }

      if (!this.host.authorize(job)) return

      // Ensure every reachable approved origin with discovered endpoints gets Wave-1 coverage
      // even when codeAuditStepsCreated > 0 or LLM threat model only seeded a subset of origins.
      // Fallback steps include reachable sibling origins and stay capped below white-box leads.
      const reachableFinalEntries = finalEntries.filter(entry => activeOrigins.has(entry.origin))
      const preFallbackSteps = this.storage.listChainSteps(freshRun.id, freshRun.goalRevision)
      const discoveredEndpointOrigins = new Set(this.storage.listEndpoints(freshRun.id, { limit: 250 })
        .filter(ep => activeOrigins.has(ep.origin)).map(ep => ep.origin))
      const fallbackResult = buildWave1UncoveredOriginFallbackSteps({
        reachableFinalEntries,
        seededSteps,
        existingSteps: preFallbackSteps,
        discoveredEndpointOrigins,
        finalHostTiers,
        sourceMounted,
        codeAuditStepsCreated,
        capabilityTier: freshRun.capabilityTier,
        whiteBoxCapPriority: WHITEBOX_BLACKBOX_CAP_PRIORITY,
        classifyTier: classifyHostTier,
        storage: this.storage,
        run: freshRun,
      })
      seededSteps = fallbackResult.seededSteps
      const uncoveredFallbackSlots = fallbackResult.uncoveredAddedCount

      const prioritizedInitialSteps = prioritizeMountedSourceInitialSteps(
        seededSteps
          .map(step => ({ ...step, origins: step.origins.filter(o => activeOrigins.has(o)) }))
          .filter(step => step.origins.length > 0),
        { sourceMounted, hasWhiteBoxSteps: codeAuditStepsCreated > 0, whiteBoxFactIds: this.host.tierAFactIds },
      )

      this.storage.transaction(() => {
        const current = this.storage.run(freshRun.id)
        if (current.status !== 'running' || current.phase !== 'threat_model') return

        const existingSteps = this.storage.listChainSteps(current.id, current.goalRevision)
        const remainingInitialSlots = Math.max(uncoveredFallbackSlots, 12 - existingSteps.length)
        const budgetedSteps = applyCrownJewelStepBudget(
          prioritizedInitialSteps,
          finalHostTiers,
          existingSteps,
          remainingInitialSlots,
          { quarantinedOrigins },
        )

        let addedInitial = 0
        for (const step of normalizeSearchHop1PlannedSteps(this.storage, current, budgetedSteps)) {
          const validOrigins = step.origins.filter(o => activeOrigins.has(o))
          const assetIds = current.candidates.filter(c => validOrigins.includes(c.origin) && current.approved.includes(c.id)).map(c => c.id)
          if (!assetIds.length) continue
          const mh = prepareMultiHopChainStepForPersistence({ storage: this.storage, run: current, anchorWorker: claimed, step, validOrigins })
          const specialistProfile = routeStepToSpecialist({ title: step.title, hypothesis: mh.hypothesis, category: step.category, skills: mh.skills })
          const createdInitial = this.storage.addChainStep(current, {
            title: step.title,
            hypothesis: mh.hypothesis,
            category: step.category,
            priority: step.priority,
            targetAssetIds: assetIds,
            skills: mh.skills,
            dependsOnFactIds: mh.dependsOnFactIds,
            sourceOrigins: validOrigins,
            specialistProfile,
          })
          if (mh.isMultiHop) {
            this.frontierDispatcherFor(current.id).registerStepMeta(createdInitial.id, { lane: 'chain', budgetClass: 'multi_hop_chain', multiHop: true, hopDepth: mh.hopDepth })
          }
          addedInitial += 1
        }
        this.host.expandEligibleMultiTrialSteps(current)
        this.storage.updateRunDynamicStepBudget(current.id, computeDynamicStepBudget(this.storage, current.id))

        const totalQueued = codeAuditStepsCreated + addedInitial
        this.host.completeWorker(claimed, current, tmSummary, [savedTm.tmArtifact.id], undefined, secrets)
        const deterministicMode = !profiles.length && current.capabilityTier > 0
        const nextPhase = current.capabilityTier === 0 ? 'verification' : 'investigation'
        this.storage.updateRun(current.id, { phase: nextPhase })
        this.storage.event(current.id, `${nextPhase}.started`,
          nextPhase === 'investigation'
            ? deterministicMode
              ? 'Threat model complete (no model profile configured). Starting bounded deterministic differential probing.'
              : `Threat model complete${codeAuditStepsCreated ? ` (${codeAuditStepsCreated} source-audit steps + ${addedInitial} initial steps)` : ` (${totalQueued} initial steps)`}. Starting closed-loop chain investigation.`
            : 'Baseline captures complete. Starting deterministic Zero-LLM verification.')
        this.storage.message(current.id, current.coordinatorId, 'kovo',
          nextPhase === 'investigation'
            ? deterministicMode
              ? `Threat model ranked ${finalEntries.length} hosts. No model profile is configured, so Kovo will run a bounded deterministic probe pass over discovered endpoints instead of agentic investigation.`
              : `Threat model ranked ${finalEntries.length} hosts and queued ${totalQueued} initial investigation steps${codeAuditStepsCreated ? ` (including ${codeAuditStepsCreated} from Source-First Code Audit)` : ''}.`
            : 'Baseline capture complete. Deterministic verification is checking the recorded evidence.')
      }, { behavior: 'immediate' })

      // Post-floor boundary: Phase-0 + threat model + deterministic lane are complete and the
      // first agentic assignment has not started yet. This is the primary resume checkpoint.
      const afterFloor = this.storage.run(freshRun.id)
      if (afterFloor.status === 'running' && afterFloor.phase === 'investigation') {
        this.host.notifyCheckpoint(afterFloor.id, 'post-floor')
      } else if (afterFloor.status === 'running' && afterFloor.phase === 'verification') {
        this.host.notifyCheckpoint(afterFloor.id, 'deterministic-lane')
      }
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

  // --- Slice 3 / agentic value-add: read-only prompt context builders ---
  /** Confirmed + static-verified (endpoint, method, param, cwe) refs. Prompt context only. */
  alreadyConfirmedRefs(run: Run, limit = 30): PlannerConfirmedRef[] {
    try {
      const rows = this.storage.db.select().from(findings).where(and(
        eq(findings.runId, run.id),
        eq(findings.goalRevision, run.goalRevision),
      )).all()
      const specById = new Map(this.storage.listReplaySpecs(run.id).map(spec => [spec.id, spec]))
      const refs: PlannerConfirmedRef[] = []
      const refIndexByKey = new Map<string, number>()
      const pushRef = (ref: PlannerConfirmedRef): void => {
        const normPath = normalizeConfirmedRouteTemplate(ref.path)
        if (!normPath) return
        const key = `${ref.origin ?? ''} ${ref.method ?? ''} ${normPath} ${ref.param ?? ''} ${ref.cwe ?? ''} ${ref.probeClass ?? ''}`
        const existingIdx = refIndexByKey.get(key)
        if (existingIdx !== undefined) {
          if (ref.hasCompositeReceipt && !refs[existingIdx]!.hasCompositeReceipt) {
            refs[existingIdx] = { ...refs[existingIdx]!, hasCompositeReceipt: true }
          }
          return
        }
        if (refs.length >= limit) return
        refIndexByKey.set(key, refs.length)
        refs.push(ref)
      }
      for (const row of rows) {
        if (row.finding.status !== 'confirmed' && row.finding.status !== 'static_verified') continue
        const spec = row.replaySpecId ? specById.get(row.replaySpecId) : undefined
        const fields = spec ? extractSpecDedupeFields(spec.spec) : null
        const proofReceiptObj = spec?.proofReceipt && typeof spec.proofReceipt === 'object'
          ? spec.proofReceipt as unknown as Record<string, unknown>
          : undefined
        const findingEvidence = (row.finding as Finding & { evidence?: Record<string, unknown> }).evidence
        const compReceiptObj = (proofReceiptObj?.compositeReceipt ?? findingEvidence?.compositeReceipt) as Record<string, unknown> | undefined
        const compVerified = Boolean(compReceiptObj && typeof compReceiptObj === 'object')
          && isCompositeVerificationConfirmed(proofReceiptObj, findingEvidence, compReceiptObj)
        const receiptTarget = spec?.proofReceipt?.receipt?.target
        const rawPath = (fields?.endpoint?.trim() && fields.endpoint.trim() !== '/')
          ? fields.endpoint.trim()
          : (receiptTarget?.pathAndQuery?.trim() ?? fields?.endpoint?.trim() ?? '')
        const path = rawPath.trim()
        if (path) {
          const rawMethod = (fields?.method && fields.method !== 'ANY')
            ? fields.method
            : (receiptTarget?.method?.trim() ?? null)
          const method = rawMethod && rawMethod !== 'ANY' ? rawMethod.toUpperCase() : null
          pushRef({
            origin: row.finding.origin,
            ...(method ? { method } : {}),
            path,
            ...(fields?.param ? { param: fields.param } : {}),
            ...(row.finding.cwe ? { cwe: row.finding.cwe } : {}),
            ...(row.finding.category ? { probeClass: row.finding.category } : {}),
            ...(compVerified ? { hasCompositeReceipt: true } : {}),
          })
        }
        if (compVerified && compReceiptObj) {
          const terminalVulnClass = typeof compReceiptObj.terminalVulnClass === 'string' && compReceiptObj.terminalVulnClass.trim()
            ? compReceiptObj.terminalVulnClass.trim()
            : undefined
          const compProbeClass = row.finding.category || terminalVulnClass
          const hops = Array.isArray(compReceiptObj.hops) ? compReceiptObj.hops as Array<Record<string, unknown>> : []
          let terminalOrigin = row.finding.origin
          const terminalHopId = typeof (compReceiptObj.terminalImpact as Record<string, unknown> | undefined)?.terminalHopId === 'string'
            ? String((compReceiptObj.terminalImpact as Record<string, unknown>).terminalHopId)
            : null
          for (const hop of hops) {
            if (!hop || typeof hop !== 'object') continue
            const target = hop.target && typeof hop.target === 'object' ? hop.target as Record<string, unknown> : undefined
            const hopOrigin = typeof target?.origin === 'string' && target.origin.trim()
              ? target.origin.trim()
              : row.finding.origin
            if (terminalHopId && hop.hopId === terminalHopId) {
              terminalOrigin = hopOrigin
            }
            const hopPath = typeof target?.pathAndQuery === 'string' ? target.pathAndQuery.trim() : ''
            if (!hopPath) continue
            const hopRawMethod = typeof target?.method === 'string' ? target.method.trim().toUpperCase() : ''
            const hopMethod = hopRawMethod && hopRawMethod !== 'ANY' ? hopRawMethod : null
            const hopParam = typeof target?.param === 'string' && target.param.trim() ? target.param.trim() : null
            pushRef({
              origin: hopOrigin,
              ...(hopMethod ? { method: hopMethod } : {}),
              path: hopPath,
              ...(hopParam ? { param: hopParam } : {}),
              ...(row.finding.cwe ? { cwe: row.finding.cwe } : {}),
              ...(compProbeClass ? { probeClass: compProbeClass } : {}),
              hasCompositeReceipt: true,
            })
          }
          const compVer = (
            proofReceiptObj?.compositeVerification
            ?? findingEvidence?.compositeVerification
            ?? compReceiptObj.verification
          ) as Record<string, unknown> | undefined
          const parsedTerminal = parseTerminalEndpointCandidate(compVer?.terminalEndpoint ?? findingEvidence?.terminalEndpoint)
          if (parsedTerminal) {
            pushRef({
              origin: terminalOrigin,
              ...(parsedTerminal.method ? { method: parsedTerminal.method } : {}),
              path: parsedTerminal.path,
              ...(row.finding.cwe ? { cwe: row.finding.cwe } : {}),
              ...(compProbeClass ? { probeClass: compProbeClass } : {}),
              hasCompositeReceipt: true,
            })
          }
        }
        if (refs.length >= limit) break
      }
      return refs
    } catch {
      return []
    }
  }

  /** All deterministic lead facts for the run (not only parent-fact dependencies). */
  detLeadSummaries(run: Run): DetLeadSummary[] {
    try {
      const facts = this.pageAll((offset, limit) =>
        this.storage.listFacts(run.id, { includeTainted: false, limit, offset }))
        .filter(f => isTrustedHostControlFact(f, 'det_lead'))
      return detLeadsFromParentFacts(facts)
    } catch {
      return []
    }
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

  /**
   * Turn *evidence-backed* deterministic leads into upgrade assignments. A det_lead is only useful
   * to the agentic lane when it is (a) admitted by {@link detLeadEvidenceGate} — a control contrast
   * or near-miss exists, (b) unconfirmed and not a route/class the floor already confirmed, and
   * (c) bound to its originating fact so it becomes a `det_lead_upgrade` mission with a brief.
   *
   * Priority is deliberately below planner-authored class steps; the scheduler also caps lead
   * concurrency independently, so a lead backlog can never pre-empt unproven target classes.
   */
  /** Program-Graph code leads carrying a dataflow slice, RBAC policy diff, or static secret/IaC lead. */
  tierALeadFacts(run: Pick<Run, 'id'>): Fact[] {
    return this.pageAll((offset, limit) =>
      this.storage.listFacts(run.id, { includeTainted: false, limit, offset }))
      .filter(fact => {
        if (!isTrustedHostControlFact(fact, 'det_lead')) return false
        const data = fact.data
        if (data?.source !== 'program_graph') return false
        const slice = data.codeSlice as { hops?: unknown } | undefined
        const hasSlice = Boolean(slice && Array.isArray(slice.hops) && slice.hops.length > 0)
        const hasPolicyDiff = (Array.isArray(data.guardDiff) && data.guardDiff.length > 0) || data.policyDiff === true
        const hasStaticLead = data.staticLeadKind === 'secret' || data.staticLeadKind === 'iac'
        return hasSlice || hasPolicyDiff || hasStaticLead
      })
      .sort((a, b) => {
        const keyOf = (fact: typeof a) =>
          `${String(fact.data?.method ?? '')}\u0000${String(fact.data?.endpoint ?? '')}\u0000${fact.id}`
        return keyOf(a).localeCompare(keyOf(b))
      })
  }

  private enqueueLeadStep(
    run: Run,
    asset: Candidate,
    fact: Fact,
    input: {
      probeClass: string; method: string; endpoint: string; category: string
      dedupeKey: string; isTierA: boolean; reason: string; eventKind: string; eventMessage: string; extraDetail?: Record<string, unknown>
    },
  ): ChainStep {
    const skills = detLeadSkills(input.probeClass)
    const title = `${input.isTierA ? 'Tier-A code lead' : 'det_lead upgrade'} · ${input.probeClass} ${input.method} ${input.endpoint}`.slice(0, 180)
    const hypothesis = input.isTierA
      ? `A white-box dataflow slice proves a ${input.probeClass} sink on ${input.method} ${input.endpoint} (${input.reason}). Prove it on the live route (control/variant differential) or record a coded proofGapReason.`
      : `The deterministic floor observed an unproven ${input.probeClass} signal at ${input.method} ${input.endpoint} (${input.reason}). Reproduce it, identify the concretely mutated input, and submit a verified proof or chain it into a higher-impact finding.`
    const createdStep = this.storage.addChainStep(run, {
      title, hypothesis, category: input.category,
      priority: input.isTierA ? TIER_A_STEP_PRIORITY : DET_LEAD_STEP_PRIORITY,
      targetAssetIds: [asset.id], skills, dependsOnFactIds: [fact.id], sourceOrigins: [fact.origin],
      specialistProfile: routeStepToSpecialist({ title, hypothesis, category: input.category, skills }),
    })
    this.storage.updateChainStep(createdStep.id, { status: 'ready' })
    this.registerStepTargets(run.id, createdStep.id, [{
      origin: fact.origin,
      method: input.method,
      route: input.endpoint,
      vulnClass: input.category,
    }])
    const runScopedDedupeKey = `${run.id}\0${input.dedupeKey}`
    this.detLeadStepKeys.add(runScopedDedupeKey)
    if (input.isTierA) {
      this.tierAStepKeys.add(runScopedDedupeKey)
      this.host.tierAStepIds.add(createdStep.id)
      this.host.tierAFactIds.add(fact.id)
    }
    try {
      this.storage.event(run.id, input.eventKind, input.eventMessage, {
        probeClass: input.probeClass, endpoint: input.endpoint, method: input.method,
        factId: fact.id, stepId: createdStep.id, ...input.extraDetail,
      })
    } catch { /* best-effort */ }
    return createdStep
  }

  /**
   * Seed every Tier-A Program-Graph lead as a ready step before the planner's first round. These
   * are the white-box AST/RBAC/dataflow hypotheses; they must never wait behind generic class/route
   * steps or a dry-round stop. Idempotent per (route, class), bounded by
   * {@link WHITEBOX_TIER_A_MAX_SEEDED_STEPS} when source is mounted (or {@link TIER_A_MAX_SEEDED_STEPS}).
   */
  queueTierALeadSteps(
    run: Run,
    approvedOrigins: ReadonlySet<string>,
    budget: number,
    options: { sourceMounted?: boolean } = {},
  ): number {
    const facts = this.tierALeadFacts(run)
    if (!facts.length) return 0
    const activeOrigins = this.activeApprovedOrigins(run, approvedOrigins)
    if (!activeOrigins.size) return 0
    const existing = this.storage.listChainSteps(run.id, run.goalRevision)
    const boundFactIds = new Set(existing.flatMap(step => step.dependsOnFactIds))
    const confirmedTuples = buildConfirmedTupleKeySets(this.alreadyConfirmedRefs(run, 100)).all
    const inFlightTuples = buildInFlightTupleKeys(existing)
    const sourceMounted = options.sourceMounted ?? (this.host.projectReposMount(run.projectId).mountedRepos.length > 0)
    const maxSeeded = sourceMounted ? WHITEBOX_TIER_A_MAX_SEEDED_STEPS : TIER_A_MAX_SEEDED_STEPS
    let slots = Math.max(0, Math.min(maxSeeded, budget - existing.length))
    let created = 0
    for (const fact of facts) {
      if (slots <= 0) break
      this.host.tierAFactIds.add(fact.id)
      if (boundFactIds.has(fact.id) || !activeOrigins.has(fact.origin)) continue
      const endpoint = typeof fact.data?.endpoint === 'string' ? fact.data.endpoint : ''
      const probeClass = typeof fact.data?.probeClass === 'string' ? fact.data.probeClass : ''
      const method = typeof fact.data?.method === 'string' ? fact.data.method.toUpperCase() : 'GET'
      if (!endpoint.startsWith('/') || !probeClass) continue
      const asset = this.approvedAsset(run, fact.origin)
      if (!asset) continue
      const category = detLeadCategory(probeClass)
      const dedupeKey = `${method} ${normalizeEndpointTemplate(endpoint)}|${confirmedCategoryFamily(category)}`
      const runScopedDedupeKey = `${run.id}\0${dedupeKey}`
      if (this.tierAStepKeys.has(runScopedDedupeKey) || this.detLeadStepKeys.has(runScopedDedupeKey)) continue
      const tupleKey = plannerDedupeTupleKey(fact.origin, endpoint, category)
      if (tupleKey && (confirmedTuples.has(tupleKey) || inFlightTuples.has(tupleKey))) continue
      const reason = typeof fact.data.reason === 'string' ? fact.data.reason.slice(0, 200) : 'white-box dataflow slice'
      this.enqueueLeadStep(run, asset, fact, {
        probeClass, method, endpoint, category, dedupeKey, isTierA: true, reason,
        eventKind: 'deterministic_lane.tier_a_seeded',
        eventMessage: `Tier-A code lead ${probeClass} on ${method} ${endpoint} seeded as a Round-1 step.`,
        extraDetail: { priority: TIER_A_STEP_PRIORITY },
      })
      slots -= 1
      created += 1
    }
    return created
  }

  /**
   * Explicit settlement deliverable for a Tier-A white-box assignment: which typed proof tool to run
   * against the named sink, and the coded-gap alternative. The tool still decides the verdict; this
   * only removes "which proof shape / what do I do when it is unreachable" friction.
   */
  tierAProofDeliverable(input: {
    category?: string | null
    title?: string | null
    hypothesis?: string | null
    sinkKind?: string | null
  }): string {
    const text = `${input.category ?? ''} ${input.title ?? ''} ${input.hypothesis ?? ''} ${input.sinkKind ?? ''}`.toLowerCase()
    const tool = /bfla|mass.assignment|privilege|role|grant|persist|csrf|workflow|state.change|business.logic/.test(text)
      ? 'prove_persisted_mutation'
      : /sqli|sql|inject|xss|ssti|command|template|xml|xxe/.test(text)
        ? 'prove_boolean_or_timing_diff'
        : 'prove_access_boundary'
    return `Invoke kovo_verify(${tool}) against this sink (control vs variant on the exact route above), or record_coverage(proofGapReason="<status|cannot_build_spec>") with the blocking HTTP status. A bare "leaning true" without either is rejected at settlement.`
  }

  missionKindForStep(step: ChainStep, hasDetLead: boolean): MissionKind {
    if (/second.order|stored|canary/i.test(`${step.title} ${step.hypothesis}`)) return 'second_order'
    if (step.dependsOnStepIds.length > 0) return 'chain_step_2'
    if (isMultiHopChainStep(step)) return 'multihop_chain'
    if (/workflow|race|double.spend|business|quantity|price/i.test(`${step.title} ${step.hypothesis} ${step.category}`)) return 'business_logic'
    return (step.dependsOnFactIds.length > 0 && hasDetLead) ? 'det_lead_upgrade' : 'class_scan' }

  /** Pre-packaged <=1.5 KB evidence brief for one assignment (routes/params/personas/IDs). */
  assignmentBriefForStep(input: {
    run: Run
    step: ChainStep
    targetOrigins: readonly string[]
    personas: readonly { handle: string; roleLabel: string; tenantRef?: string | null; privilege?: string | null; configIndex?: number }[]
    parentFacts: readonly Fact[]
    confirmed: readonly AlreadyConfirmedRef[]
    detLeads: readonly DetLeadSummary[]
    maxTurns: number
  }): string | undefined {
    const origin = input.targetOrigins[0]
    if (!origin) return undefined
    try {
      const publicOrigins = [...new Set([...input.targetOrigins, ...input.run.candidates.filter(c => input.run.approved.includes(c.id)).map(c => c.origin)])]
      const confirmedPathSet = new Set(
        input.confirmed
          .filter(ref => !ref.origin || ref.origin === origin)
          .map(ref => normalizeConfirmedRouteTemplate(ref.path)),
      )
      const confirmedOriginPathSet = new Set(input.confirmed.map(ref => `${ref.origin ?? origin} ${normalizeConfirmedRouteTemplate(ref.path)}`))
      const samples = this.storage.listResourceSamples(input.run.id).filter(sample => publicOrigins.includes(sample.origin))
      const routes = selectBriefRoutes(
        publicOrigins.length > 1 ? publicOrigins.flatMap(orig => this.storage.listEndpoints(input.run.id, { origin: orig, orderBy: 'risk', limit: 60 })) : this.storage.listEndpoints(input.run.id, { orderBy: 'risk', limit: 40 }),
        {
          publicOrigins,
          targetOrigins: input.targetOrigins,
          confirmedPaths: confirmedPathSet,
          confirmedOriginPaths: confirmedOriginPathSet,
          normalizePath: normalizeConfirmedRouteTemplate,
        },
      )
      // v7 M2: extract typed ChainHop artifacts persisted from prior/current rounds so follow-on
      // round briefs receive structured handles (tokens, leaked IDs, SSRF/redirect targets, role
      // transitions, workflow state handles) without prompt soup.
      const parentChainHops: ChainHop[] = readChainHopsFromFacts(input.parentFacts)
      const hopLinkedRoutes = parentChainHops
        .filter(hop => Boolean(hop.endpoint && hop.endpoint.startsWith('/')))
        .map(hop => ({
          method: hop.method ?? 'GET',
          path: hop.endpoint!,
          riskScore: hop.verified ? 95 : 85,
        }))
      const hopLeakedIds = parentChainHops
        .filter(hop => hop.artifactKind === 'leaked_id' || hop.artifactKind === 'workflow_state_handle')
        .map(hop => hop.artifactRef)
      const tierAPersonas = sortPersonasLowPrivFirst(input.personas)
      const personas = tierAPersonas.map(persona => {
        const hopIdsForPersona = parentChainHops
          .filter(hop =>
            (hop.artifactKind === 'leaked_id' || hop.artifactKind === 'workflow_state_handle')
            && (!hop.persona || hop.persona.toLowerCase() === persona.handle.toLowerCase()))
          .map(hop => hop.artifactRef)
        return {
          handle: persona.handle,
          role: persona.roleLabel,
          harvestedIds: [
            ...new Set([
              ...samples.filter(s => s.ownerPersona === persona.handle).map(s => s.resourceId),
              ...hopIdsForPersona,
              ...(hopIdsForPersona.length === 0 ? hopLeakedIds.slice(0, 2) : []),
            ]),
          ].slice(0, 6),
        }
      })
      const parentDetLead = input.detLeads.find(lead =>
        input.parentFacts.some(f => isTrustedHostControlFact(f, 'det_lead') && f.id === lead.exchangeId) ||
        (Boolean(lead.endpoint) && input.targetOrigins.includes(origin)),
      )
      const missionKind = parentChainHops.length > 0 && input.step.dependsOnFactIds.length > 0
        ? 'chain_step_2'
        : this.missionKindForStep(input.step, Boolean(parentDetLead))
      // v7/v8: wire multi-origin & CapabilityLedger counts so grey-box briefs receive Mode-A proof contracts.
      // Compact by default; chains, multi-origin/ledger runs, and multi-persona 4-hop slices expand to full.
      const ledger = this.storage.capabilityLedger(input.run.id)
      const sealedCapabilityCount = ledger.listCapabilities().length
      const codeSlice = this.host.codeSliceForAssignment(input.run, input.step, input.parentFacts)
      const codeExpansion: 'compact' | 'full' = missionKind === 'chain_step_2' ||
        input.step.dependsOnStepIds.length > 0 || parentChainHops.length > 0 || publicOrigins.length >= 2 ||
        sealedCapabilityCount > 0 || ((codeSlice?.hops.length ?? 0) >= 4 && input.personas.length > 0)
        ? 'full' : 'compact'
      // Exact control/variant actors for the differential: tenant/auth-aware in grey-box, low-priv-first otherwise.
      const variantHints = [/\[acting_persona=([A-Za-z0-9._:-]+)\]/i.exec(`${input.step.title} ${input.step.hypothesis}`)?.[1],
        ...parentChainHops.map(hop => hop.persona).reverse()].map(h => h?.trim().toLowerCase()).filter((h): h is string => Boolean(h))
      const { controlPersona, variantPersona } = !codeSlice
        ? selectGreyBoxChainPersonas({ personas: tierAPersonas, step: input.step, parentFacts: input.parentFacts, variantHints, capabilityTier: input.run.capabilityTier })
        : {
            controlPersona: tierAPersonas[0],
            variantPersona: tierAPersonas[0] ? (variantHints.map(h => tierAPersonas.find(p => p.handle.toLowerCase() === h && p.handle !== tierAPersonas[0]!.handle)).find(Boolean) ?? tierAPersonas.find(persona => persona.handle !== tierAPersonas[0]!.handle)) : undefined,
          }
      const hopChainSummary = parentChainHops.length > 0
        ? parentChainHops.slice(0, 4).map(hop =>
            `${hop.artifactKind}:${hop.artifactRef}${hop.stateAfter ? `[${hop.stateBefore ?? '*'}->${hop.stateAfter}]` : ''}`).join('→')
        : ''
      // v8: Resolve canonical <= 2 KB HopCheckpointBrief from SQLite CapabilityLedger (restart-safe)
      // or persisted host-authored checkpoint metadata, preferring the deepest/latest round checkpoint.
      const checkpointFact = input.parentFacts
        .filter(f => isTrustedHostControlFact(f, 'hop_checkpoint'))
        .sort((a, b) => {
          const depthA = parseHopCheckpointJson(a.data?.checkpointBrief ?? a.data?.checkpointJson)?.depth ?? 0
          const depthB = parseHopCheckpointJson(b.data?.checkpointBrief ?? b.data?.checkpointJson)?.depth ?? 0
          return (depthB - depthA) || (b.createdAt - a.createdAt)
        })[0]
      const cachedCheckpoint = this.persistedStepCheckpoints.get(input.step.id)
      const persistedBrief = parseHopCheckpointJson(checkpointFact?.data?.checkpointBrief ?? checkpointFact?.data?.checkpointJson)
        ?? parseHopCheckpointJson(cachedCheckpoint?.checkpointJson)
      const checkpointCapId = extractCheckpointCapIdFromStep(input.step)
        ?? (typeof checkpointFact?.data?.checkpointCapId === 'string' ? checkpointFact.data.checkpointCapId : null)
        ?? cachedCheckpoint?.checkpointCapId
        ?? persistedBrief?.capabilityHandles[persistedBrief.capabilityHandles.length - 1]
        ?? parentChainHops.map(h => h.artifactRef).find(ref => ref.startsWith('cap:hop_'))
        ?? null
      let hopCheckpoint: HopCheckpointBrief | undefined
      if (checkpointCapId && ledger.getCapability(checkpointCapId)) {
        hopCheckpoint = ledger.buildHopCheckpointBrief(checkpointCapId, MAX_CHECKPOINT_BRIEF_BYTES, {
          ...(persistedBrief?.branchKey ? { branchKey: persistedBrief.branchKey } : {}),
          ...(persistedBrief?.evi !== undefined ? { evi: persistedBrief.evi } : {}),
          ...(persistedBrief?.mode ? { mode: persistedBrief.mode } : {}),
          ...(persistedBrief?.fuseWithBranchKey ? { fuseWithBranchKey: persistedBrief.fuseWithBranchKey } : {}),
          ...(persistedBrief?.nextGoal ? { nextGoal: persistedBrief.nextGoal } : {}),
          ...(persistedBrief?.workflowNotebook ? { workflowNotebook: persistedBrief.workflowNotebook } : {}),
        })
      }
      if (!hopCheckpoint && persistedBrief) {
        hopCheckpoint = finalizeHopCheckpointBrief(persistedBrief, MAX_CHECKPOINT_BRIEF_BYTES).brief
      }
      if (!hopCheckpoint && parentChainHops.length > 0) {
        const controller = this.frontierControllers.get(input.run.id)
        const matchingBranch = controller?.scheduler.getActiveBeam().find(item =>
          item.branch.depth >= 2 && item.branch.verifiedHops.some(h =>
            parentChainHops.some(p => p.endpoint && h.endpoint === p.endpoint)))
        if (matchingBranch) {
          hopCheckpoint = formatHopCheckpointForAssignment(
            { branch: matchingBranch.branch, evi: matchingBranch.evi },
            MAX_CHECKPOINT_BRIEF_BYTES,
          ).brief
        }
      }
      const text = buildAssignmentBrief({
        missionKind,
        origin,
        routes,
        ...(hopLinkedRoutes.length ? { linkedRoutes: hopLinkedRoutes } : {}),
        personas,
        alreadyConfirmedOnOrigin: input.confirmed
          .filter(ref => !ref.origin || ref.origin === origin)
          .map(ref => ({
            method: ref.method ?? 'ANY',
            path: ref.path,
            param: ref.param ?? null,
            cwe: ref.cwe ?? null,
            origin: ref.origin ?? origin,
          })),
        ...(parentDetLead
          ? {
              detLead: {
                probeClass: parentDetLead.probeClass,
                exchangeId: parentDetLead.exchangeId ?? null,
                signalSummary: parentDetLead.signalSummary ?? '',
                verifyFailureReason: parentDetLead.verifyFailureReason ?? null,
              },
            }
          : {}),
        ...(codeSlice ? { codeSlice, codeExpansion } : {}),
        ...(hopCheckpoint ? { hopCheckpoint } : {}),
        ...(publicOrigins.length >= 2 ? { publicOrigins } : {}),
        ...(sealedCapabilityCount > 0 ? { sealedCapabilityCount } : {}),
        // Explicit proof obligation for a white-box assignment or a typed multi-round chain step.
        ...(codeSlice
          ? {
              proofObligation: {
                route: codeSlice.route,
                method: codeSlice.methods[0],
                params: [
                  ...(codeSlice.input?.params ?? []),
                  ...(codeSlice.input?.query ?? []),
                  ...(codeSlice.input?.body ?? []),
                ],
                auth: codeSlice.auth,
                ...(codeSlice.sink ? { sink: `${codeSlice.sink.kind}@${codeSlice.sink.at}` } : {}),
                chain: hopChainSummary
                  ? `${hopChainSummary} | ${codeSlice.hops.slice(0, 4).map(hop => hop.at).join('→')}`
                  : codeSlice.hops.slice(0, 6).map(hop => hop.at).join('→'),
                ...(controlPersona
                  ? {
                      controlPersona: controlPersona.handle,
                      variantPersona: (variantPersona ?? controlPersona).handle,
                    }
                  : {}),
                deliverable: this.tierAProofDeliverable({
                  category: input.step.category,
                  title: input.step.title,
                  hypothesis: input.step.hypothesis,
                  ...(codeSlice.sink ? { sinkKind: codeSlice.sink.kind } : {}),
                }),
              },
            }
          : isMultiHopChainStep(input.step)
            ? {
                proofObligation: buildGreyBoxMultiHopProofObligation({
                  step: input.step, parentFacts: input.parentFacts, routes,
                  controlPersona, variantPersona, personas: tierAPersonas, capabilityTier: input.run.capabilityTier,
                  specs: input.run.projectId ? this.storage.listProjectSpecsFull(input.run.projectId) : [],
                  approvedOrigins: publicOrigins,
                }),
              }
            : parentChainHops.length > 0
              ? {
                  proofObligation: {
                    route: hopLinkedRoutes[hopLinkedRoutes.length - 1]
                      ? `${hopLinkedRoutes[hopLinkedRoutes.length - 1]!.method} ${hopLinkedRoutes[hopLinkedRoutes.length - 1]!.path}`
                      : routes[0] ? `${routes[0].method} ${routes[0].path}` : 'ANY /',
                    chain: formatChainHopsBrief(parentChainHops, 200),
                    ...(controlPersona ? { controlPersona: controlPersona.handle, variantPersona: (variantPersona ?? controlPersona).handle } : {}),
                    deliverable: this.tierAProofDeliverable({ category: input.step.category, title: input.step.title, hypothesis: input.step.hypothesis }),
                  },
                }
              : {}),
        targetCount: routes.length > 1 ? 2 : 1,
        turnBudget: input.maxTurns,
      })
      // The renderer owns the ladder; this assert turns a future regression into a loud failure.
      assertAssignmentBriefSize(text, ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE)
      return text
    } catch {
      return undefined
    }
  }

  pageAll<T>(fetchPage: (offset: number, limit: number) => readonly T[], pageSize = 500): T[] {
    return collectAllPages(fetchPage, pageSize)
  }

  /** R2 parent-hypothesis context of a step (shared by hop continuation and sibling-trial early stop). */
  private continuationParentContext(step: ChainStep, parentFacts: readonly Fact[], structuredHops: readonly ChainHop[], confirmedCompositeHopCount?: number, proofDraft?: HopProofDraft) {
    return resolveContinuationParentContext({
      parentBriefs: collectParentHopCheckpointBriefs(parentFacts, this.persistedStepCheckpoints.get(step.id)?.checkpointJson),
      predictedHops: structuredHops.length ? structuredHops : parseDeclaredHopsFromText([step.hypothesis, ...parentFacts.flatMap(f => [f.summary, typeof f.data?.hypothesis === 'string' ? f.data.hypothesis : undefined])]),
      ...(confirmedCompositeHopCount ? { confirmedCompositeHopCount } : {}), ...(proofDraft ? { proofDraft } : {}),
    })
  }

  /**
   * R2 partial-composite rule for a freshly persisted composite proof: true when a confirmed
   * composite of `compositeHopCount` hops stops short of the step's declared/predicted chain and
   * therefore still needs continuation (sibling trials must keep running). 0 hops is never partial.
   */
  isPartialCompositeConfirmation(run: Pick<Run, 'id'>, step: ChainStep, compositeHopCount: number): boolean {
    if (!(compositeHopCount > 0)) return false
    const byId = new Map(this.pageAll((offset, limit) => this.storage.listFacts(run.id, { includeTainted: false, limit, offset })).map(f => [f.id, f]))
    const parentFacts = step.dependsOnFactIds.flatMap(id => byId.get(id) ?? [])
    return this.continuationParentContext(step, parentFacts, readChainHopsFromFacts(parentFacts), compositeHopCount).partialComposite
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
