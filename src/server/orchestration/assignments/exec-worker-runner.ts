import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { and, eq } from 'drizzle-orm'
import { maxInlineVerifyRetries, type CheckCoverage, type CodeLocation } from '../../../domain.ts'
import { declarativeReplaySpecSchema, replaySpecOrigins, type DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { ActiveClock, getRunClock, registerAssignmentClock, type DeadlineTimerHandle } from '../scope/active-clock.ts'
import { createCheckpointOnlySessionGuard } from '../../runtime/agent/agent-prompts.ts'
import { KOVO_VERIFY_TS_ONLY_ERROR, createBoardTools, filterHandlersForSpecialist, injectBoardTurnInstructions, listSkills, loadSkill, parseNegativeEdgeGapReason, resolveSpecialistProfile, routeStepToSpecialist, runAgentSession, selectPreInjectionSkills, summarizeKovoVerifyOutcome, workerInvestigationPrompt, type AgentSessionHandle, type GapValidationEvent, type KovoVerifyArgs, type KovoVerifyRuntime, type ProofObligationEvent, type WorkerToolHandlers } from '../../runtime/agent/agent-session.ts'
import { detectKovoVerifyScriptAliases, recordKovoVerifyAliasUsage, type KovoVerifyAliasKey } from '../../verify/script/verify-runner.ts'
import type { AgentTrace } from '../../runtime/agent/agent-trace.ts'
import { BrokerDenied, type BrokerExchangeResult, type Grant } from '../../boundary/transport/broker.ts'
import { AssignmentProofHandoffState, DERIVED_CAPABILITY_HANDLE_RE, isActiveProofDraft, type NegativeEdge } from '../../capability-ledger.ts'
import type { CompositeProofReceipt, CompositeReceiptVerification, HostSignedTranscript } from '../../composite-receipt.ts'
import { extractCoverageEvidenceMetadata } from '../../coverage-category.ts'
import { queryCves } from '../../cve-broker.ts'
import { classifyPersonaPrivilege } from './assignment-brief.ts'
import { DerivedCapabilityVault, vaultScrubDescriptors } from '../../boundary/custody/derived.ts'
import { createEgressSanitizer } from '../../boundary/egress/sanitizer.ts'
import { createProviderLlmCall, evaluateSubmissionDedupe, extractSpecDedupeFields, normalizeEndpointTemplate } from '../../core/dedup/dedupe.ts'
import type { ExecBoardManager } from '../frontier/exec-board.ts'
import { ProviderNoTokenWatchdog, createAutoDisposedRunState, type RunOrchestrationStateStore, buildBolaTestQueue, classifyWorkerErrorToStepStatus, collectAllPages, compactText, computeDynamicStepBudget, evaluateTransientProviderRetry, extractAssignedTargetRoutes, hardChainStepsCeiling, isMultiHopChainStep, isRetryableChainStepStatus, mapSessionStatusToStepStatus, percentile, providerStallAbortMs, reinvestigationKey, resolveWorkerSettlementMs, selectAssignmentBolaQueueItems, shouldRetryStalledAssignment, type AssignmentBudget } from './exec-dispatch.ts'
import { ExecServiceModule, buildChainFindingBase, buildExistingFindingRefs, createExchangeRecorder, findFindingRow, llmRunHooks, promoteExchangeSecretCapabilities, retryLimitExceededFeedback, type ExecActiveJob, type ExecCoreServices } from '../exec-exchange.ts'
import { DETERMINISTIC_PARAM_HINT_RE } from './exec-floor-lane.ts'
import { isPersistentWorkflowContinuationStep, sortPersonasLowPrivFirst, type ExecReconPlanner } from '../planner/exec-recon-planner.ts'; import { applyCompositeRejectionRepairHint, filterBolaQueueForCollectionDiscovery, preflightSealOnlyKovoVerifyScript, structuredPersonasFromGrant } from '../planner/greybox-multihop.ts'
import { FindingsRepository } from '../../storage/repos/findings.ts'
import { STATIC_AST_LIVE_TARGET_REJECT_MESSAGE, guardConfirmedFindingMutation, isLiveRuntimeVerificationRun, type ExecVerifier, type InlineDeferredFindingCandidate } from '../../verify/inline/exec-verify.ts'
import { extractVerifiedNegativeEdge } from '../../runtime/tools/exploiter-tools.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { resolveProfilePoolForRole, type ResolvedModelProfile } from '../../runtime/llm/model-settings.ts'
import type { PersonaAuthManager, PersonaSessionClone } from '../../boundary/auth/persona-auth.ts'
import { crawlStateGraph } from '../../discovery/providers/phase0-recon.ts'
import { resolveProviderRuntimePolicy } from '../../provider-runtime-policy.ts'
import { createProviderStreamTelemetry, resolveProfileNoTokenWatchdogMs } from '../../runtime/llm/provider-stream.ts'
import { BudgetExceededError, ProviderFailureError, QuotaExhaustedError, classifyProviderFailure, evaluateRoleProviderCircuit } from '../../runtime/llm/provider.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { defaultRetryGovernor, peekLatestProviderFailureForProfile } from '../../runtime/llm/retry-backoff.ts'
import { sanitizeWorkerFactData } from '../../run-actor.ts'
import { resolveRunSafetyBudgets } from '../../run-safety-budgets.ts'
import { brokerExchanges, type ChainStepTerminalStatus } from '../../storage/schema.ts'
import type { Assignment, BoardMessageRow, BrokerExchange, ChainStep, Fact, Run } from '../../store.ts'
import { probeDifferential, probeSurface } from '../../surface-engine.ts'
import { isDecoupledOrPtcExploiterEnabled, prepareExploiterSession } from '../../runtime/tools/ptc-exploiter.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import { recordProviderUsageTelemetry } from '../../runtime/llm/token-telemetry.ts'
import { buildWarmPoolPolicy, type WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'

const CORPUS_SENSITIVE_HEADER_RE = /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-session-token|x-secret|x-webhook-secret)$/i
const CORPUS_SECRET_VALUE_RE = /-----BEGIN [^-\n]*PRIVATE KEY-----[\s\S]*?-----END [^-\n]*PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._-]+|\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}|\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,})\b/gi
const CORPUS_QUERY_SECRET_RE = /([?&](?:token|access_token|refresh_token|api_key|apikey|secret|password|passwd|session_id)=)[^&#\s]+/gi

function scrubCorpusString(input: string, secrets: readonly NamedSecret[]): string {
  let out = input
  for (const s of secrets) {
    if (s.value && s.value.length >= 4 && out.includes(s.value)) out = out.split(s.value).join('<scrubbed>')
  }
  return redact(out.replace(CORPUS_SECRET_VALUE_RE, '<scrubbed>').replace(CORPUS_QUERY_SECRET_RE, '$1<scrubbed>'))
    .replace(/\[redacted(?::[^\]]*)?\]/gi, '<scrubbed>')
}

function scrubCorpusValue(value: unknown, secrets: readonly NamedSecret[], depth = 0): unknown {
  if (depth > 8 || value == null) return value
  if (typeof value === 'string') return scrubCorpusString(value, secrets)
  if (Array.isArray(value)) return value.map(item => scrubCorpusValue(item, secrets, depth + 1))
  if (typeof value !== 'object') return value
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (k === 'hostSignature') continue
    if ((k === 'requestHeaders' || k === 'responseHeaders') && v && typeof v === 'object' && !Array.isArray(v)) {
      const cleanHdrs: Record<string, string> = {}
      for (const [hk, hv] of Object.entries(v as Record<string, unknown>)) {
        if (!CORPUS_SENSITIVE_HEADER_RE.test(hk) && typeof hv === 'string') cleanHdrs[hk] = scrubCorpusString(hv, secrets)
      }
      out[k] = cleanHdrs
    } else {
      out[k] = scrubCorpusValue(v, secrets, depth + 1)
    }
  }
  return out
}

/** Opt-in (`KOVO_CAPTURE_VERIFY_CORPUS_DIR`) sanitized CompositeProofReceipt + HostSignedTranscript corpus writer. */
const GENERIC_SINGLE_TENANT_AC_CLASS_RE = /^(?:broken_access_control|access_control|bola|idor|bfla|authorization_bypass|authz_bypass|auth_bypass|missing_authorization|insecure_direct_object_reference)$/, ELEVATED_MEMBERSHIP_ROLE_RE = /\b(?:admin|owner|superadmin|root|org_admin|billing_admin|workspace_admin|maintainer|manager|operator)\b/i
/**
 * R4-H-6: actionable worker repair hint (never relaxes the verifier) when `kovo_verify` rejects a composite at
 * attacker provenance because a mixed dual-tenant persona is a forbidden shortcut under a generic single-tenant
 * access-control class. No-op on confirmed proofs, other stages/reasons, cross-/dual-tenant classes, or non-dual personas.
 */
export function applyDualTenantClassRepairHint<T extends { detail?: unknown; usageHint?: unknown }>(outcome: T, personas: Grant['personas'] | undefined,
  composite: { receipt: { terminalVulnClass: string }; verification: { confirmed: boolean; failedStage?: string; reason: string } } | null | undefined): T {
  const v = composite?.verification, cls = (composite?.receipt.terminalVulnClass ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (!v || v.confirmed || v.failedStage !== 'attacker_provenance' || !/forbidden/i.test(v.reason) || !GENERIC_SINGLE_TENANT_AC_CLASS_RE.test(cls)) return outcome
  const dual = [...(personas?.entries() ?? [])].find(([h, p]) => v.reason.includes(`"${h}"`) && classifyPersonaPrivilege(h, p.roleLabel).tier === 'multi_tenant' && ((rs: string[]) => rs.some(r => ELEVATED_MEMBERSHIP_ROLE_RE.test(r)) && rs.some(r => !ELEVATED_MEMBERSHIP_ROLE_RE.test(r)))((/memberships=([^\]);]+)/i.exec(p.roleLabel ?? '')?.[1] ?? '').split(',').map(m => m.split(':')[0]!.trim()).filter(Boolean)))?.[0] // mixed dual: multi-tenant with an elevated AND a non-elevated membership
  const hint = !dual ? '' : `Repair: mixed dual-tenant persona "${dual}" is a restricted shortcut persona under the generic single-tenant class "${cls}". `
    + 'Either (i) classify the terminal impact accurately with a cross-tenant / dual-tenant class (e.g. dual_tenant_abac or cross_tenant_export) when proving a causal chain from its admin tenant into a non-admin tenant, or (ii) use a strictly single-tenant non-admin persona for generic BOLA/BAC checks.'
  const add = (x: unknown): string => (typeof x === 'string' && x.trim() ? (x.includes(hint) ? x : `${x.trim()} ${hint}`) : hint)
  return hint ? { ...outcome, detail: add(outcome.detail), usageHint: add(outcome.usageHint) } : outcome
}
export function captureVerifyCorpusRecord(params: {
  captureDir?: string
  app: string
  runId: string
  assignmentId?: string
  receipt: CompositeProofReceipt
  verification: CompositeReceiptVerification
  hostTranscript: HostSignedTranscript
  personaRoleLabels?: Record<string, string>
  secrets?: readonly NamedSecret[]
  onError?: (err: unknown) => void
}): string | null {
  const dir = (params.captureDir ?? process.env.KOVO_CAPTURE_VERIFY_CORPUS_DIR ?? '').trim()
  if (!dir) return null
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const secrets = params.secrets ?? [], safeRun = params.runId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 64) || 'run'
    const filePath = join(dir, `${safeRun}_${Date.now()}_${randomUUID().slice(0, 8)}.json`)
    const payload = {
      schemaVersion: 1, capturedAt: new Date().toISOString(), app: params.app.trim() || 'unknown', runId: params.runId,
      ...(params.assignmentId ? { assignmentId: params.assignmentId } : {}),
      receipt: scrubCorpusValue(params.receipt, secrets), transcript: scrubCorpusValue(params.hostTranscript, secrets),
      ...(params.personaRoleLabels && Object.keys(params.personaRoleLabels).length > 0 ? { verifyOptions: { personaRoleLabels: params.personaRoleLabels } } : {}),
      verdict: {
        confirmed: params.verification.confirmed, failedStage: params.verification.failedStage ?? null, rejectedBy: params.verification.rejectedBy ?? null,
        reason: scrubCorpusString(params.verification.reason, secrets).slice(0, 400),
        terminalOracleFamily: params.verification.terminalOracleFamily ?? null, terminalEndpoint: params.verification.terminalEndpoint ?? null,
      },
    }
    writeFileSync(filePath, `${JSON.stringify(payload, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
    return filePath
  } catch (err) { params.onError?.(err); return null }
}

type Active = ExecActiveJob

/** Output-size threshold above which `derive_evidence` persists a SQLite `artifacts` row (matches 12 KiB spill threshold). */
export const DERIVE_EVIDENCE_PERSIST_THRESHOLD_BYTES = 12 * 1024

/** Bounded verify-grace bounds applied when an active proof call is running at `wallClockMs`. */
export const DEFAULT_VERIFY_GRACE_MIN_MS = 20_000
export const DEFAULT_VERIFY_GRACE_MAX_MS = 45_000
/** Expanded bounded verify-grace window (+60s) when a worker already entered `kovo_verify` or holds a live sealed capability / active `hop_checkpoint`. */
export const EXPANDED_VERIFY_GRACE_MS = 60_000
/** Bounded settlement-stream grace cap when a worker already entered settlement and is mid-generation at `wallClockMs`. */
export const DEFAULT_SETTLEMENT_VERIFY_GRACE_MAX_MS = 20_000
const SHORT_WALL_CLOCK_THRESHOLD_MS = 20_000
const SETTLEMENT_LEAD_THRESHOLD_MS = 45_000

function clampFiniteNonNegativeMs(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return 0
  return Math.floor(value)
}

export interface EffectiveWorkerElapsedInput {
  /** Total wall-clock elapsed time since assignment/session start (ms). */
  wallElapsedMs: number
  /** Time spent paused waiting on human approval or run pause (ms). */
  approvalPausedMs?: number
  /** Time spent waiting on provider HTTP retries, 429/5xx backoff, and stalled stream timeouts (ms). */
  providerStallWaitMs?: number
  /** Finite maximum stall-wait credit deductible from wall-clock elapsed time (ms). Non-finite values clamp to 0. */
  maxStallCreditMs?: number
}
export interface EffectiveWorkerElapsedBreakdown {
  wallElapsedMs: number; approvalPausedMs: number; providerStallWaitMs: number
  creditedStallWaitMs: number; activeElapsedMs: number; effectiveElapsedMs: number
}
/** Pure helper computing effective worker elapsed time breakdown for wall-clock rotation decisions. */
export function computeEffectiveWorkerElapsedBreakdown(input: EffectiveWorkerElapsedInput): EffectiveWorkerElapsedBreakdown {
  const wallElapsedMs = clampFiniteNonNegativeMs(input.wallElapsedMs), approvalPausedMs = clampFiniteNonNegativeMs(input.approvalPausedMs)
  const providerStallWaitMs = clampFiniteNonNegativeMs(input.providerStallWaitMs), maxStallCreditMs = clampFiniteNonNegativeMs(input.maxStallCreditMs)
  const activeElapsedMs = Math.max(0, wallElapsedMs - approvalPausedMs), creditedStallWaitMs = Math.min(providerStallWaitMs, maxStallCreditMs)
  return { wallElapsedMs, approvalPausedMs, providerStallWaitMs, creditedStallWaitMs, activeElapsedMs, effectiveElapsedMs: Math.max(0, activeElapsedMs - creditedStallWaitMs) }
}
export function computeEffectiveWorkerElapsedMs(input: EffectiveWorkerElapsedInput): number { return computeEffectiveWorkerElapsedBreakdown(input).effectiveElapsedMs }

/** Compact row projections & limit clamp for `search_facts` and `search_exchanges` (Track E2). */
export interface CompactSearchFactRow {
  id: string; kind: string; origin: string; summary: string
  dataPreview?: string; dataTruncated?: true; evidenceIds?: string[]; exchangeIds?: string[]
}
export interface CompactSearchExchangeRow {
  exchangeId: string; origin: string; method: string; pathAndQuery: string; status: number
  mediaType?: string; bodyPreview?: string
}
export const clampSearchLimit = (limit: number | undefined, fallback = 15, max = 40): number =>
  Math.min(max, Math.max(1, typeof limit === 'number' && Number.isFinite(limit) ? Math.floor(limit) : fallback))
export function compactSearchFactRow(f: Pick<Fact, 'id' | 'kind' | 'origin' | 'summary' | 'data' | 'evidenceIds' | 'exchangeIds'>): CompactSearchFactRow {
  const rawData = f.data && typeof f.data === 'object' && Object.keys(f.data).length > 0 ? JSON.stringify(f.data) : ''
  const dataTruncated = rawData.length > 240
  return {
    id: f.id, kind: f.kind, origin: f.origin, summary: compactText(f.summary ?? '', 200),
    ...(rawData ? { dataPreview: dataTruncated ? compactText(rawData, 240) : rawData } : {}),
    ...(dataTruncated ? { dataTruncated: true as const } : {}),
    ...(f.evidenceIds?.length ? { evidenceIds: f.evidenceIds } : {}),
    ...(f.exchangeIds?.length ? { exchangeIds: f.exchangeIds } : {}),
  }
}
export function compactSearchExchangeRow(ex: Pick<BrokerExchange, 'id' | 'origin' | 'method' | 'pathAndQuery' | 'status' | 'mediaType' | 'bodyPreview'>): CompactSearchExchangeRow {
  const mediaType = ex.mediaType?.trim() || ''
  const bodyPreview = ex.bodyPreview ? compactText(ex.bodyPreview, 180) : ''
  return {
    exchangeId: ex.id, origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery, status: ex.status,
    ...(mediaType ? { mediaType } : {}),
    ...(bodyPreview ? { bodyPreview } : {}),
  }
}

/**
 * Decide whether a `derive_evidence` shell call warrants inserting a SQLite `artifacts` row.
 * Ephemeral shell reads (`ls`, `head`, `rg`, `cat`) with small stdout and no materialized `/work/*`
 * output files skip SQLite persistence to eliminate thousands of write-amplifying rows per run.
 */
export function shouldPersistDeriveEvidenceArtifact(input: {
  outputs?: Record<string, string>
  stdout?: string
  stderr?: string
  explicitPersist?: boolean
}): boolean {
  if (input.explicitPersist) return true
  if (input.outputs && Object.values(input.outputs).some(v => typeof v === 'string' && v.trim().length > 0)) return true
  const combinedBytes = Buffer.byteLength(input.stdout ?? '', 'utf8') + Buffer.byteLength(input.stderr ?? '', 'utf8')
  return combinedBytes > DERIVE_EVIDENCE_PERSIST_THRESHOLD_BYTES
}

export interface WorkerWallClockPlan {
  remainingBudgetMs: number; effectiveSettlementMs: number; verifyGraceMs: number; expandedVerifyGraceMs: number
  settlementStreamGraceMs: number; maxStallCreditMs: number; hardWallClockCeilingMs: number
}

export type WorkerVerifyGraceReason =
  | 'none'
  | 'active_proof'
  | 'expanded_verify'
  | 'settlement_stream'

export interface WorkerVerifyGraceInput {
  plan: WorkerWallClockPlan; sessionActiveElapsedMs: number; inFlightProofCall: boolean; enteredKovoVerify: boolean
  kovoVerifyProgressed?: boolean; hasLiveSealedCapability: boolean; hasHopCheckpoint: boolean; inSettlementStream: boolean
  stallAbort?: boolean
}

export interface WorkerVerifyGraceDecision {
  graceMs: number; reason: WorkerVerifyGraceReason; verifyGraceApplied: boolean; hardCeilingRemainingMs: number
}

/**
 * Compute bounded wall-clock settlement, stall-credit ceiling, and verify-grace windows for an
 * investigation worker.
 *
 * - Normal production budgets (>= 20s) receive a 20s–45s active-proof grace, an expanded +60s
 *   verify grace ONLY for an in-flight/progressed `kovo_verify` call or live sealed capability /
 *   active `hop_checkpoint`, plus a bounded 10s–20s settlement-stream grace.
 * - `maxStallCreditMs` is strictly capped at `min(60s, floor(remainingBudgetMs * 0.35))` so
 *   `hardWallClockCeilingMs` never exceeds `1.35x` base (<= 270s for 210s base).
 * - Short test budgets (< 20s) preserve fast proportional scaling with zero settlement-stream
 *   extension so unit/integration rotation tests stay strictly bounded.
 */
export function computeWorkerWallClockPlan(input: {
  wallClockMs: number
  preSessionElapsedMs?: number
  explicitSettlementMs?: number
  isMultiHop?: boolean
}): WorkerWallClockPlan {
  const wallClockMs = Math.max(1, Math.floor(input.wallClockMs))
  const preSessionElapsedMs = Math.max(0, Math.floor(input.preSessionElapsedMs ?? 0))
  const remainingBudgetMs = Math.max(1, wallClockMs - preSessionElapsedMs)
  const isMultiHop = Boolean(input.isMultiHop)
  const maxStallCreditMs = Math.min(60_000, Math.floor((remainingBudgetMs * 35) / 100))
  const hardWallClockCeilingMs = remainingBudgetMs + maxStallCreditMs

  const baseSettlementMs = resolveWorkerSettlementMs(wallClockMs, isMultiHop)
  const effectiveSettlementMs = input.explicitSettlementMs !== undefined
    ? Math.max(1, Math.floor(input.explicitSettlementMs))
    : wallClockMs >= SETTLEMENT_LEAD_THRESHOLD_MS
      ? Math.max(1, Math.min(baseSettlementMs, Math.floor(wallClockMs * 0.75)))
      : baseSettlementMs

  if (remainingBudgetMs < SHORT_WALL_CLOCK_THRESHOLD_MS) {
    return {
      remainingBudgetMs,
      effectiveSettlementMs,
      verifyGraceMs: Math.min(5_000, Math.max(25, Math.floor(remainingBudgetMs * 0.25))),
      expandedVerifyGraceMs: Math.min(5_000, Math.max(50, Math.floor(remainingBudgetMs * 0.50))),
      settlementStreamGraceMs: 0,
      maxStallCreditMs,
      hardWallClockCeilingMs,
    }
  }

  const verifyShare = isMultiHop ? 0.30 : 0.25
  const verifyGraceMs = Math.min(
    DEFAULT_VERIFY_GRACE_MAX_MS,
    Math.max(DEFAULT_VERIFY_GRACE_MIN_MS, Math.round(remainingBudgetMs * verifyShare)),
  )
  const expandedVerifyGraceMs = Math.min(EXPANDED_VERIFY_GRACE_MS, maxStallCreditMs)
  const settlementStreamGraceMs = Math.min(
    DEFAULT_SETTLEMENT_VERIFY_GRACE_MAX_MS,
    Math.max(10_000, Math.round(remainingBudgetMs * 0.20)),
  )
  return {
    remainingBudgetMs,
    effectiveSettlementMs,
    verifyGraceMs,
    expandedVerifyGraceMs,
    settlementStreamGraceMs,
    maxStallCreditMs,
    hardWallClockCeilingMs,
  }
}

/**
 * Decide whether a worker whose soft wall-clock budget has expired qualifies for a bounded
 * verify-grace extension, strictly clamped by the remaining headroom to `hardWallClockCeilingMs`.
 */
export function resolveWorkerVerifyGrace(input: WorkerVerifyGraceInput): WorkerVerifyGraceDecision {
  const activeElapsed = clampFiniteNonNegativeMs(input.sessionActiveElapsedMs)
  const hardCeilingRemainingMs = Math.max(0, input.plan.hardWallClockCeilingMs - activeElapsed)
  if (hardCeilingRemainingMs <= 0) {
    return { graceMs: 0, reason: 'none', verifyGraceApplied: false, hardCeilingRemainingMs: 0 }
  }
  const hasExpandedContext = Boolean(
    (input.enteredKovoVerify && (input.inFlightProofCall || input.kovoVerifyProgressed))
    || input.hasLiveSealedCapability
    || input.hasHopCheckpoint,
  )
  if (hasExpandedContext) {
    const graceMs = Math.min(input.plan.expandedVerifyGraceMs, hardCeilingRemainingMs)
    return {
      graceMs,
      reason: graceMs > 0 ? 'expanded_verify' : 'none',
      verifyGraceApplied: graceMs > 0,
      hardCeilingRemainingMs,
    }
  }
  if (input.inFlightProofCall) {
    const graceMs = Math.min(input.plan.verifyGraceMs, hardCeilingRemainingMs)
    return {
      graceMs,
      reason: graceMs > 0 ? 'active_proof' : 'none',
      verifyGraceApplied: graceMs > 0,
      hardCeilingRemainingMs,
    }
  }
  if (input.inSettlementStream && !input.stallAbort && input.plan.settlementStreamGraceMs > 0) {
    const graceMs = Math.min(input.plan.settlementStreamGraceMs, hardCeilingRemainingMs)
    return {
      graceMs,
      reason: graceMs > 0 ? 'settlement_stream' : 'none',
      verifyGraceApplied: graceMs > 0,
      hardCeilingRemainingMs,
    }
  }
  return { graceMs: 0, reason: 'none', verifyGraceApplied: false, hardCeilingRemainingMs }
}


export interface ExecProofObligationCounts {
  probedRoutes: number
  coveredRoutes: number
  gapRoutes: number
  demandedRoutes: number
  dischargedByGap: number
}

export interface ExecGapValidationCounts {
  accepted: number
  rejected: number
  byCode: Record<string, { accepted: number; rejected: number }>
}

export interface ExecBrokeredTransportContext {
  job: Active
  step: ChainStep
  session: Awaited<ReturnType<WorkerBackend['openSession']>>
  grant: Grant
  currentSecrets: () => NamedSecret[]
  boardTools: { noteEvidence: () => void }
  sharedHandlers: ReturnType<ExecWorkerRunner['buildSharedSessionHandlers']>
  trackPersonaResources: (curRun: Run, res: BrokerExchangeResult, exchangeId: string) => void
  prepareBudgetedProbe: (origin: string, requestedMax: number | undefined, defaultMax: number) => {
    curRun: Run; cleanOrigin: string; remainingReqs: number; cappedMax: number
  }
  stageJsonArtifact: (
    curRun: Run, kind: 'dns' | 'tls' | 'browser' | 'surface' | 'ws', title: string, filename: string, payload: unknown, signal: AbortSignal, secretsList?: readonly NamedSecret[],
  ) => Promise<{ evidenceId: string; stagedPath: string | null }>
  onExchangeRecorded?: (ex: RecordedRequestExchange) => void
}

/**
 * E1 sibling-trial early stop after a worker `kovo_verify` proof PERSISTED (call only after
 * `commitPersistence` returned). Only a confirmed full/terminal finding stops the trial group; a
 * held (`needs_review`) finding or an R2 partial composite that still needs continuation leaves
 * every sibling running. Never throws into the tool result; failures are reported as events.
 */
export function cancelSiblingTrialsAfterProofPersistence(
  host: Pick<ExecWorkerHost, 'cancelSiblingTrialsForStep' | 'safeEvent'> & { reconPlanner: Pick<ExecReconPlanner, 'isPartialCompositeConfirmation'> },
  input: { run: Run; step: ChainStep; assignmentId: string; persisted: { findingId: string; findingStatus: string }; compositeHopCount: number },
): string[] {
  const { run, step, persisted } = input
  try {
    return persisted.findingStatus === 'confirmed' && !host.reconPlanner.isPartialCompositeConfirmation(run, step, input.compositeHopCount)
      ? host.cancelSiblingTrialsForStep(run, step.id, input.assignmentId, persisted.findingId) : []
  } catch (err) {
    host.safeEvent(run.id, 'trial.early_stop_failed', `Sibling-trial early stop failed after proof persistence: ${err instanceof Error ? err.message : String(err)}`.slice(0, 400), { stepId: step.id, assignmentId: input.assignmentId, findingId: persisted.findingId })
    return []
  }
}

const UNSAFE_PROTO_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype'])

/**
 * R2-C-2: Reject prototype-accessor segments (`__proto__`, `constructor`, `prototype`) in any
 * dotted or bracketed parameter path before it can reach JSON/GraphQL injection helpers.
 */
export function isSafeParamName(name: string): boolean {
  if (typeof name !== 'string') return false
  const trimmed = name.trim()
  if (!trimmed || /[\0\r\n]/.test(trimmed)) return false
  const segments = trimmed
    .split(/[.[\]]+/)
    .map(seg => seg.trim().replace(/^['"]|['"]$/g, ''))
    .filter(Boolean)
  if (segments.length === 0) return false
  return segments.every(seg => !UNSAFE_PROTO_SEGMENTS.has(seg))
}

export function assertSafeParamName(name: string, fieldLabel = 'paramName'): string {
  if (!isSafeParamName(name)) {
    throw new Error(`Invalid ${fieldLabel}: prototype accessor segments (__proto__, constructor, prototype) are forbidden.`)
  }
  return name.trim()
}

export interface ExecWorkerHost extends ExecCoreServices {
  runState?: RunOrchestrationStateStore
  personaAuth: PersonaAuthManager
  board: ExecBoardManager
  verifier: ExecVerifier
  reconPlanner: ExecReconPlanner
  recordedPersonaResources: Map<string, Set<string>>
  workerSessionClones: Map<string, Array<{ handle: string; clone: PersonaSessionClone }>>
  boardHandleByAssignment: Map<string, string>
  warmSecretEpochByRun: Map<string, string>
  warmPoolPolicyRotationsByRun: Map<string, number>
  wallClockRotatedAssignments: Set<string>
  wallClockRotationsByRun: Map<string, number>
  providerStallTimeoutsByRun: Map<string, number>
  providerStallTurnsByRun: Map<string, number>
  providerStallRetriesByRun: Map<string, number>
  providerStallWallSavedByRun: Map<string, number>
  proofObligationByRun: Map<string, ExecProofObligationCounts>
  gapValidationByRun: Map<string, ExecGapValidationCounts>
  earlyExitTurnsSavedByRun: Map<string, number>
  assignmentWallByRun: Map<string, number[]>
  completedAssignmentWallByRun: Map<string, number[]>
  turnLatencyByRun: Map<string, number[]>
  authorize: (job: Active) => boolean
  check: (job: Active) => Run
  permitted: (run: Run, origin: string) => boolean
  approvedOriginsSet: (run: Run) => Set<string>
  parseOriginForRun: (run: Run, raw: string) => string
  projectReposMount: (projectId: string) => { reposDir?: string; mountedRepos: string[] }
  buildGrant: (job: Active, run: Run, permittedAtAdmission: ReadonlySet<string>) => {
    grant: Grant
    secrets: NamedSecret[]
    currentSecrets: () => NamedSecret[]
  }
  stageProjectSpecs: (
    projectId: string,
    session: Awaited<ReturnType<WorkerBackend['openSession']>>,
    signal: AbortSignal,
  ) => Promise<Array<{ name: string; kind: string; origin?: string | null; stagedPath?: string }>>
  safeEvent: (runId: string, kind: string, message: string, detail?: Record<string, unknown>) => void
  ensureCanaryListenerForRun: (run: Run, ignoreErrors?: boolean) => Promise<void>
  phaseRequestRemaining: (run: Run) => number | null
  markEndpointCoverage: (run: Run, origin: string, method: string, pathAndQuery: string, testedClass: string) => void
  scanSecondOrderExchange: (
    run: Run,
    assignmentId: string,
    res: Pick<BrokerExchangeResult, 'origin' | 'pathAndQuery' | 'personaHandle' | 'mediaType' | 'respHeaders' | 'body'>,
    exchangeId: string | null,
    mediaTypeOverride?: string,
  ) => void
  postCanaryLead: (run: Run, input: Parameters<ExecBoardManager['postCanaryLead']>[1]) => BoardMessageRow | null
  boardTurnDelta: (run: Run, handle: string, lastReadSeq: number) => { text: string; cursor: number }
  ensureRunTrace: (run: Run, profiles?: readonly ResolvedModelProfile[]) => AgentTrace | null
  capabilityVaultFor: (runId: string) => DerivedCapabilityVault
  executeInlineVerification: (...a: Parameters<ExecVerifier['executeInlineVerification']>) => ReturnType<ExecVerifier['executeInlineVerification']>
  persistAgentScriptProof: (...a: Parameters<ExecVerifier['persistAgentScriptProof']>) => ReturnType<ExecVerifier['persistAgentScriptProof']>
  /** The one sibling-trial early stop: cancels active siblings of `stepId`'s trial group except the winner; returns canceled step ids. */
  cancelSiblingTrialsForStep: (run: Run, stepId: string, winnerAssignmentId: string, findingId?: string) => string[]
  alreadyConfirmedRefs: (...a: Parameters<ExecReconPlanner['alreadyConfirmedRefs']>) => ReturnType<ExecReconPlanner['alreadyConfirmedRefs']>
  detLeadSummaries: (...a: Parameters<ExecReconPlanner['detLeadSummaries']>) => ReturnType<ExecReconPlanner['detLeadSummaries']>
  assignmentBriefForStep: (...a: Parameters<ExecReconPlanner['assignmentBriefForStep']>) => ReturnType<ExecReconPlanner['assignmentBriefForStep']>
  buildBrokeredTransportHandlers: (ctx: ExecBrokeredTransportContext) => Partial<WorkerToolHandlers>
}

export class ExecWorkerRunner extends ExecServiceModule<ExecWorkerHost> {





  /**
   * Record a negative-edge settlement (`invariant_enforced_hardened` | `control_blocked_cleanly` |
   * `decoy_guard_verified`) into `CapabilityLedger` and `FrontierWaveController` so dead-end
   * branches prune after 2 strikes and sibling workers skip re-probing them.
   */
  recordNegativeEdgeCoverage(
    runId: string,
    input: {
      origin: string
      category: string
      summary: string
      proofGapReason?: string
      route?: string
      enforcingControl?: string
      preconditionCapIds?: readonly string[]
      branchKey?: string
      hypothesisClass?: string
      exchangeIds?: readonly string[]
      assignmentId?: string
    },
  ): { recorded: boolean; pruned: boolean; attemptCount: number; negativeEdge?: NegativeEdge } {
    const reason = parseNegativeEdgeGapReason(input.proofGapReason)
    if (!reason) return { recorded: false, pruned: false, attemptCount: 0 }

    const ledger = this.storage.capabilityLedger(runId)
    const controller = this.host.reconPlanner.frontierControllerFor(runId)
    const targetSurfaceKey = input.route?.trim()
      ? input.route.trim()
      : `${input.origin}:${input.category}`
    const hypothesisClass = input.hypothesisClass?.trim() || input.category
    const branchKey = input.branchKey?.trim() || ''

    const extractedHandles = [
      ...(input.preconditionCapIds ?? []),
      ...(`${input.summary} ${input.proofGapReason ?? ''}`.match(/cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+/g) ?? []),
    ].map(h => h.trim()).filter(h => DERIVED_CAPABILITY_HANDLE_RE.test(h))
    const uniqueHandles = [...new Set(extractedHandles)]

    const extractedExchanges = [
      ...(input.exchangeIds ?? []),
      ...(`${input.enforcingControl ?? ''} ${input.summary}`.match(/\b(?:gx|ex)[_-][A-Za-z0-9._-]{2,80}\b/g) ?? []),
    ].map(id => id.trim()).filter(Boolean)
    const falsifiedByExchangeIds = extractedExchanges.length > 0
      ? [...new Set(extractedExchanges)]
      : [`cov_${input.assignmentId ?? 'worker'}_${Date.now()}`]

    let negativeEdge: NegativeEdge
    if (branchKey && controller.scheduler.getBranch(branchKey)) {
      const outcome = controller.recordPivotOutcome({
        branchKey,
        targetSurfaceKey,
        hypothesisClass,
        status: 'failed',
        failureReason: reason,
        falsifiedByExchangeIds,
      })
      if (uniqueHandles.length > 0 && outcome.ledgerNegativeEdge) {
        const recordedCaps = new Set(outcome.ledgerNegativeEdge.preconditionCapIds)
        const differs = uniqueHandles.length !== recordedCaps.size || uniqueHandles.some(h => !recordedCaps.has(h))
        negativeEdge = differs
          ? ledger.recordNegativeEdge({
              preconditionCapIds: uniqueHandles,
              targetSurfaceKey,
              hypothesisClass,
              falsifiedByExchangeIds,
              reason,
              forcePrune: outcome.pruned,
              notes: input.summary.slice(0, 240),
            })
          : outcome.ledgerNegativeEdge
      } else {
        negativeEdge = outcome.ledgerNegativeEdge ?? ledger.recordNegativeEdge({
          preconditionCapIds: uniqueHandles.length > 0 ? uniqueHandles : [`branch:${branchKey}`],
          targetSurfaceKey,
          hypothesisClass,
          falsifiedByExchangeIds,
          reason,
          forcePrune: outcome.pruned,
          notes: input.summary.slice(0, 240),
        })
      }
      controller.syncNegativeEdgesFromLedger()
    } else {
      const preconditionCapIds = uniqueHandles.length > 0
        ? uniqueHandles
        : [branchKey ? `branch:${branchKey}` : `surface:${targetSurfaceKey}`]
      negativeEdge = ledger.recordNegativeEdge({
        preconditionCapIds,
        targetSurfaceKey,
        hypothesisClass,
        falsifiedByExchangeIds,
        reason,
        notes: input.summary.slice(0, 240),
      })
      controller.syncNegativeEdgesFromLedger()
    }

    this.host.safeEvent(
      runId,
      'frontier.negative_edge',
      `Negative edge recorded (${reason}) on ${targetSurfaceKey} [${hypothesisClass}] (strike ${negativeEdge.attemptCount}${negativeEdge.pruned ? ', PRUNED' : ''}).`,
      {
        reason,
        targetSurfaceKey,
        hypothesisClass,
        preconditionCapIds: negativeEdge.preconditionCapIds,
        attemptCount: negativeEdge.attemptCount,
        pruned: negativeEdge.pruned,
        ...(branchKey ? { branchKey } : {}),
      },
    )
    return {
      recorded: true,
      pruned: negativeEdge.pruned,
      attemptCount: negativeEdge.attemptCount,
      negativeEdge,
    }
  }

  buildSharedSessionHandlers(
    job: Active,
    session: Awaited<ReturnType<WorkerBackend['openSession']>>,
    currentSecrets: () => readonly NamedSecret[],
    options: {
      offlineScriptLabel: string
      deriveEvidenceTitle: string
      onFactRecorded?: (curRun: Run) => void
      guardPrematureRuledOut?: (input: {
        runId: string
        origins: readonly string[]
        status: string
        category?: string
        hypothesisClass?: string
        summary?: string
        enforcingControl?: string
        exchangeIds?: readonly string[]
      }) => void
    },
  ) {
    return {
      spillOutput: async (id: string, content: string, sig: AbortSignal) => session.stage(`tool-output/${id}.txt`, content, sig),
      derive_evidence: async ({ command, outputs, timeoutMs }: Parameters<NonNullable<WorkerToolHandlers['derive_evidence']>>[0], sig: AbortSignal) => {
        const curRun = this.host.check(job)
        const res = await session.exec(command, outputs ?? ['result.txt'], sig, timeoutMs ?? 60_000)
        const shouldPersist = shouldPersistDeriveEvidenceArtifact({
          outputs: res.outputs,
          stdout: res.stdout,
          stderr: res.stderr,
        })
        if (!shouldPersist) {
          return { exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr, outputs: res.outputs, ephemeral: true }
        }
        const sec = currentSecrets()
        const ev = this.storage.addArtifact(curRun, job.assignment, 'analysis', options.deriveEvidenceTitle,
          JSON.stringify({
            command: redact(command, sec),
            exitStatus: res.exitCode,
            stdout: redact(res.stdout, sec),
            stderr: redact(res.stderr, sec),
            outputs: res.outputs,
          }, null, 2), undefined, sec)
        return { evidenceId: ev.id, exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr, outputs: res.outputs }
      },
      analyze_artifact: async (args: Parameters<NonNullable<WorkerToolHandlers['analyze_artifact']>>[0], sig: AbortSignal) => {
        this.host.check(job)
        const { tool, ...rest } = args
        return await session.analyze(tool, rest, sig)
      },
      run_sast_scan: async (args: Parameters<NonNullable<WorkerToolHandlers['run_sast_scan']>>[0], sig: AbortSignal) => {
        const curRun = this.host.check(job)
        const res = await session.sast(args, sig)
        const ev = this.storage.addArtifact(curRun, job.assignment, 'sast',
          `SAST scan · ${res.repo} (${res.enginesRun.join(', ')})`,
          JSON.stringify(res, null, 2), undefined, currentSecrets())
        for (const engine of res.enginesRun) {
          const st = res.engineStatus[engine]
          this.storage.recordSastRun({
            runId: curRun.id,
            assignmentId: job.assignment.id,
            repo: res.repo,
            engine,
            rawArtifactId: ev.id,
            findingCount: st?.count ?? 0,
            durationMs: st?.durationMs ?? res.durationMs,
          })
        }
        return { evidenceId: ev.id, ...res }
      },
      run_offline_script: async (args: Parameters<NonNullable<WorkerToolHandlers['run_offline_script']>>[0], sig: AbortSignal) => {
        const curRun = this.host.check(job)
        const res = await session.runScript(args, sig)
        const ev = this.storage.addArtifact(curRun, job.assignment, 'analysis',
          options.offlineScriptLabel.replace('{runtime}', args.runtime),
          JSON.stringify({
            runtime: res.runtime,
            exitCode: res.exitCode,
            timedOut: res.timedOut,
            durationMs: res.durationMs,
            stdout: redact(res.stdout, currentSecrets()),
            stderr: redact(res.stderr, currentSecrets()),
          }, null, 2), undefined, currentSecrets())
        return { evidenceId: ev.id, ...res }
      },
      query_cves: async (args: Parameters<NonNullable<WorkerToolHandlers['query_cves']>>[0], sig: AbortSignal) => {
        this.host.check(job)
        const advisories = await queryCves(args, sig)
        return { count: advisories.length, advisories }
      },
      load_skill: async ({ name }: { name: string }) => {
        if (name.trim().toLowerCase() === 'list') return { skills: listSkills() }
        const skill = loadSkill(name)
        if (!skill) return { error: `Unknown skill "${name}".`, available: listSkills().map(s => s.name) }
        return skill
      },
      search_facts: async ({ query, origin, kind, limit }: Parameters<NonNullable<WorkerToolHandlers['search_facts']>>[0]) => {
        const curRun = this.host.check(job), currentApproved = this.host.approvedOriginsSet(curRun), capped = clampSearchLimit(limit)
        return this.storage.listFacts(curRun.id, { includeTainted: false, query, origin, kind, limit: capped })
          .filter(f => currentApproved.has(f.origin) && f.sourceOrigins.every(o => currentApproved.has(o)))
          .slice(0, capped).map(compactSearchFactRow)
      },
      record_fact: async (args: Parameters<NonNullable<WorkerToolHandlers['record_fact']>>[0]) => {
        const curRun = this.host.check(job)
        const currentApproved = this.host.approvedOriginsSet(curRun)
        const cleanOrigin = this.host.parseOriginForRun(curRun, args.origin)
        if (!currentApproved.has(cleanOrigin)) throw new BrokerDenied(`Origin ${cleanOrigin} is not approved.`)
        // M-47: Untrusted worker writes can never spoof host planner control signals (det_lead, hop_checkpoint).
        const sanitizedData = sanitizeWorkerFactData(args.data as Record<string, unknown> | undefined)
        const fact = this.storage.addFact(curRun, job.assignment, {
          kind: args.kind,
          origin: cleanOrigin,
          summary: args.summary,
          data: sanitizedData,
          exchangeIds: args.exchangeIds,
          evidenceIds: args.evidenceIds,
          sourceOrigins: args.sourceOrigins,
          secrets: currentSecrets(),
        })
        options.onFactRecorded?.(curRun)
        return { factId: fact.id, kind: args.kind, origin: fact.origin }
      },
      record_coverage: async (args: Parameters<NonNullable<WorkerToolHandlers['record_coverage']>>[0]) => {
        const curRun = this.host.check(job)
        const currentApproved = this.host.approvedOriginsSet(curRun)
        const cleanOrigin = this.host.parseOriginForRun(curRun, args.origin)
        if (!currentApproved.has(cleanOrigin)) throw new BrokerDenied(`Origin ${cleanOrigin} is not approved.`)
        const ext = args as typeof args & {
          enforcingControl?: string
          proofGapReason?: string
          linkedFindingId?: string
          route?: string
          preconditionCapIds?: string[]
          branchKey?: string
          hypothesisClass?: string
          exchangeIds?: string[]
        }
        if (args.status === 'ruled_out' && !ext.enforcingControl?.trim()) {
          throw new Error('record_coverage with status "ruled_out" requires a non-empty enforcingControl (exact file:line or negative-control exchangeId proving the control runs on the attacker path).')
        }
        options.guardPrematureRuledOut?.({
          runId: curRun.id,
          origins: [cleanOrigin],
          status: args.status,
          category: args.category,
          hypothesisClass: ext.hypothesisClass,
          summary: args.summary,
          enforcingControl: ext.enforcingControl,
          exchangeIds: ext.exchangeIds,
        })
        const entry = this.storage.upsertCoverageEntry(curRun, job.assignment.id, {
          origin: cleanOrigin,
          category: args.category,
          status: args.status,
          summary: args.summary,
          enforcingControl: ext.enforcingControl,
          proofGapReason: args.status === 'needs_follow_up' ? (ext.proofGapReason?.trim() || args.summary) : ext.proofGapReason,
          linkedFindingId: ext.linkedFindingId,
          route: ext.route,
          branchKey: ext.branchKey,
          exchangeIds: ext.exchangeIds,
        })
        const storedMeta = extractCoverageEvidenceMetadata(entry)
        const neg = this.recordNegativeEdgeCoverage(curRun.id, {
          origin: cleanOrigin,
          category: args.category,
          summary: args.summary,
          proofGapReason: ext.proofGapReason,
          route: ext.route ?? storedMeta.route ?? undefined,
          enforcingControl: ext.enforcingControl,
          preconditionCapIds: ext.preconditionCapIds,
          branchKey: ext.branchKey ?? storedMeta.branchKey ?? undefined,
          hypothesisClass: ext.hypothesisClass,
          exchangeIds: storedMeta.exchangeIds.length > 0 ? storedMeta.exchangeIds : ext.exchangeIds,
          assignmentId: job.assignment.id,
        })
        return {
          id: entry.id,
          origin: entry.origin,
          category: entry.category,
          status: entry.status,
          ...(storedMeta.route ? { route: storedMeta.route } : {}),
          ...(storedMeta.exchangeIds.length > 0 ? { exchangeIds: storedMeta.exchangeIds } : {}),
          ...(entry.status !== args.status ? { monotonePreserved: true } : {}),
          ...(neg.recorded ? { negativeEdgeRecorded: true, pruned: neg.pruned, attemptCount: neg.attemptCount } : {}),
        }
      },
      complete_intent: async (completion: Parameters<NonNullable<WorkerToolHandlers['complete_intent']>>[0]) => ({ recorded: true, status: completion.status }),
    } satisfies Partial<WorkerToolHandlers>
  }

  completeWorker(
    worker: Assignment,
    run: Run,
    summary: string,
    artifactIds: string[],
    checks?: CheckCoverage[],
    secrets: readonly NamedSecret[] = [],
  ) {
    const outcome = redact(summary, secrets)
    const result = this.storage.addArtifact(run, worker, 'handoff', 'result.md', [
      '# Result', '', outcome, '', 'Evidence: ' + artifactIds.join(', '),
    ].join('\n'), 'result', secrets)
    this.storage.updateWorker(worker.id, { status: 'complete', lease: null, leaseExpiresAt: null, outcome, checks })
    const trackedClones = this.host.workerSessionClones.get(worker.id)
    if (trackedClones) {
      for (const entry of trackedClones) entry.clone.dispose()
      this.host.workerSessionClones.delete(worker.id)
    }
    this.storage.message(run.id, worker.id, 'worker', outcome, undefined, [...artifactIds, result.id], secrets)
    this.storage.event(run.id, 'worker.complete', worker.title + ' completed.', {
      assignmentId: worker.id, artifactId: artifactIds[0] ?? result.id,
    })
  }



}
