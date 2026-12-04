import { createHash, randomUUID } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import type { AccessPolicySnapshot } from '../../../access-policy.ts'
import {
  maxInlineVerifyRetries,
  responseCheckIds,
  type AssessmentCheckId,
  type Candidate,
  type CheckCoverage,
  type CodeLocation,
  type Finding,
  type InlineVerifyFeedback,
  type ResponseCheckId,
  type VerificationTier,
} from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { attributionFromTaxonomy, cweFamilyFromTaxonomy, type TaxonomyCategory } from '../../../vuln-taxonomy.ts'
import { accessPolicyReviews } from '../../access-policy-checks.ts'
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import {
  runAgentScriptProof,
  safeVaultRunId,
  type AgentScriptProofParams,
  type AgentScriptProofResult,
  type V8CompositeProofBundle,
} from '../script/agent-script-proof.ts'
import {
  ALWAYS_QUARANTINED_KINDS,
  DERIVED_CAPABILITY_HANDLE_RE,
  computeArtifactDigest,
  formatDerivedCapabilityHandle,
  type CapabilityKind,
  type CapabilityLedger,
  type CapabilitySurface,
  type CausalEdgeBindingKind,
} from '../../capability-ledger.ts'
import type {
  CompositeProofReceipt, CompositeReceiptVerification,
  HostTranscriptEntry,
} from '../../composite-receipt.ts'
import {
  inspectCompositeHostOrigin,
  normalizeMethodToken,
  resolveAgentProofPersistenceGate,
  resolveCompositeTerminalExchange,
  resolveVerifiedProofTerminal,
  selectCitedReceiptExchange,
  type HostRecordedExchangeView,
} from '../../kernel/receipts/composite-host.ts'
import { DerivedCapabilityVault, type DerivedCapabilityMeta, type DerivedSecretKind } from '../../boundary/custody/derived.ts'
import { checkCoverage, readComparisons, verificationCommand, type EvidenceReview } from '../../evidence-checks.ts'
import { executeCompiledVerifyFixPredicate, readCompiledVerifyFixPredicate } from '../../verify-fix-predicate.ts'
import type { ExecBoardManager } from '../../orchestration/frontier/exec-board.ts'
import {
  ExecServiceModule,
  createExchangeRecorder,
  findFindingRow,
  recordReportedFindingCoverage,
  type ExecActiveJob,
  type ExecCapture,
  type ExecCoreServices,
  type ExecReviewInput,
  type ExecTier3ApprovalInput,
} from '../../orchestration/exec-exchange.ts'
import { computeFindingFingerprint, normalizeCwe, normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { CWE_TO_RECEIPT_CLASS, SEVERITY_BY_CLASS } from '../floor/floor-recipe-engine.ts'
import { alignClaimClass, resolvePersonaIdentity, type RoleName } from '../../oracle-invariants.ts'
import { resolveBasePersonaHandle, resolveSealedCapabilitySyncContext } from '../../own-org-terminal-guard.ts'
import {
  buildOobReceipt,
  verifyReceipt,
  type ProofReceipt,
  type ReceiptOobEvent,
  type ReceiptVerification,
} from '../../proof-receipt.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { buildInlineVerifyFeedback, persistedAgentScriptOf, retestReplaySpec, verifyReplaySpec } from '../replay/replay-verifier.ts'
import { responseReview } from '../../response-checks.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../../safety-primitives.ts'
import { canaries, findings, type ReplayProofReceiptRow } from '../../storage/schema.ts'

export { isSensitiveRepoEntry, isSensitiveRepoRelativePath }
import { isGenericSharedAuthOrUtilityEndpoint } from '../../storage/repos/findings.ts'
import { personaForHopActor, originsEquivalentForAgentProofDedupe, planRestoredChainRededup } from '../../core/dedup/index.ts'
export { originsEquivalentForAgentProofDedupe }
import { evaluateProofPromotion } from '../../oracle-spec.ts'
export { isGenericSharedAuthOrUtilityEndpoint }
// W4-A2: pure host-origin / terminal / persistence-gate verdict logic lives in the R3-05 kernel; re-exported for API compatibility.
export { inspectCompositeHostOrigin, resolveAgentProofPersistenceGate, resolveCompositeTerminalExchange, resolveVerifiedProofTerminal, selectCitedReceiptExchange, type HostRecordedExchangeView }
import {
  assessmentAssignments,
  InvariantError,
  type Assignment,
  type BoardMessageRow,
  type ReplaySpecRow,
  type Run,
  type Store,
} from '../../store.ts'
import type {
  VerifyTranscriptRecord,
} from '../rpc/verify-rpc.ts'
import { LinuxWorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
type Active = ExecActiveJob
type Capture = ExecCapture
type ReviewInput = ExecReviewInput

export interface ExecVerifyHost extends ExecCoreServices {
  approvedOriginsSet: (run: Run) => Set<string>
  permitted: (run: Run, origin: string) => boolean
  check: (job: Active) => Run
  buildGrant: (job: Active, run: Run, permittedAtAdmission: ReadonlySet<string>) => { grant: Grant; secrets: NamedSecret[]; currentSecrets: () => NamedSecret[] }
  projectReposMount: (projectId: string) => { reposDir?: string; mountedRepos: string[] }
  isCanaryDnsConfigured: () => boolean
  isCanaryListenerConfigured: () => boolean
  markEndpointCoverage: (run: Run, origin: string, method: string, pathAndQuery: string, probeClass: string) => void
  markReplaySpecCoverage: (run: Run, spec: DeclarativeReplaySpec, probeClass: string) => void
  waitForTier3Approval: (job: Active, input: ExecTier3ApprovalInput, signal: AbortSignal) => Promise<{ approved: boolean; deniedReason?: string }>
  postVerificationVerdict: (run: Run, opts: Parameters<ExecBoardManager["postVerificationVerdict"]>[1]) => BoardMessageRow | null
  cancelSiblingTrialsOnConfirmation: (run: Run, winningStepId: string | null, findingId?: string) => void
  scheduleVariantSweepForFinding: (run: Run, findingRow: typeof findings.$inferSelect) => void
  completeWorker: (worker: Assignment, run: Run, outcome: string, evidenceIds: string[], checks?: CheckCoverage[], secrets?: readonly NamedSecret[]) => void
  recordSpecVerification: (runId: string, specId: string, feedback: InlineVerifyFeedback, summary: string) => void
  resolveInlineVerdictRow: (runId: string, findingRow: typeof findings.$inferSelect | undefined) => typeof findings.$inferSelect | undefined
  /** Shared run-scoped Layer-1 DerivedCapabilityVault across all VerifyRpcServer worker sessions. */
  capabilityVaultFor?: (runId: string) => DerivedCapabilityVault
}



/**
 * A finding's declared class can disagree with what the proof actually showed (the common case:
 * a protected-field overpost reported as BOLA). The verifier records the verified `evidenceClass`;
 * align the persisted finding with it so the report and the benchmark see the class the evidence
 * supports. Authorization evidence never relabels a claim.
 */
function alignFindingForEvidence(
  finding: Finding,
  replay: { evidencePayload?: Record<string, unknown> | null },
): Finding {
  const payload = replay.evidencePayload
  const evidenceClass = payload && typeof payload.evidenceClass === 'string' ? payload.evidenceClass : null
  const label = alignClaimClass({ cwe: finding.cwe, category: finding.category }, evidenceClass)
  if (!label) return finding
  return { ...finding, cwe: label.cwe, category: label.category }
}


function buildTier3VerifyGateReq(spec: Extract<DeclarativeReplaySpec, { kind: 'rce_proof' }>, label: string) {
  return {
    origin: spec.probeStep.request.origin,
    method: spec.probeStep.request.method,
    pathAndQuery: spec.probeStep.request.pathAndQuery,
    personaHandle: spec.probeStep.request.persona ?? null,
    rationale: `[rce_proof:${spec.proofMode}] ${label} for "${spec.title}"`,
    requestPreview: JSON.stringify({ proofMode: spec.proofMode, controlStep: spec.controlStep, probeStep: spec.probeStep }, null, 2),
    bodyPreview: spec.probeStep.request.textBody
      ?? (spec.probeStep.request.jsonBody !== undefined ? JSON.stringify(spec.probeStep.request.jsonBody) : undefined),
    hasMultipart: false,
    isRceProof: true,
  }
}


type ReplayVerificationResult = Awaited<ReturnType<typeof verifyReplaySpec>>

/**
 * Returns true when this run has live runtime verification available (`kovo_verify` supported by
 * the active worker backend AND the run is NOT an offline / static-repo-only Tier 0 or `prepared`
 * audit). On live-target runtime runs, static AST pattern matches cannot distinguish hardened/decoy
 * controls from runtime-exploitable vulnerabilities and must be recorded as `code_audit_suspect`
 * facts + proved with `kovo_verify` rather than persisted as findings.
 */
export function isLiveRuntimeVerificationRun(
  run: Pick<Run, 'capabilityTier' | 'sourceMode'>,
  supportsVerifyScript: boolean,
): boolean {
  return supportsVerifyScript && run.capabilityTier > 0 && run.sourceMode !== 'prepared'
}

export const STATIC_AST_LIVE_TARGET_REJECT_MESSAGE =
  "Live target is reachable — static_ast_proof cannot be submitted as a finding because static pattern matches cannot prove runtime exploitability or rule out runtime guards. Record static code observations with record_fact(kind='code_audit_suspect') and prove runtime exploitability with kovo_verify instead."

export interface InlineDeferredFindingCandidate {
  assetId: string
  finding: Finding
  sourceOrigins: string[]
  validFactIds: string[]
}


/** D2: needs_review note when a replay's confirmed ProofReceipt class has no canonical taxonomy entry. */
export function replayUnclassifiedConfirmationNote(replay: Pick<ReplayVerificationResult, 'receipt'>): string | null {
  const decision = replay.receipt?.verification.confirmed ? evaluateProofPromotion({ receiptClass: replay.receipt.receipt.vulnClass }) : null
  return decision?.status === 'needs_review' ? decision.note : null
}

function deriveReplayOutcomeStatus(spec: DeclarativeReplaySpec, replay: ReplayVerificationResult) {
  const staticSpec = spec.kind === 'static_ast_proof' ? spec : null
  const isStaticAst = staticSpec !== null
  const rawVerdict = replay.verdict as Finding['status']
  const finalStatus: Finding['status'] = isStaticAst
    ? (rawVerdict === 'confirmed' || rawVerdict === 'static_verified' ? 'static_verified' : rawVerdict)
    : rawVerdict === 'confirmed' && replayUnclassifiedConfirmationNote(replay) ? 'needs_review' : rawVerdict
  const verificationTier: VerificationTier | undefined = finalStatus === 'static_verified'
    ? 'static_verified'
    : finalStatus === 'confirmed'
      ? 'runtime_confirmed'
      : undefined
  return { staticSpec, isStaticAst, finalStatus, verificationTier }
}


/**
 * Confirmed findings have immutable core identity fields once runtime_confirmed or static_verified.
 * Post-confirmation updates (`update_proposed_finding`, inline retries, etc.) must never mutate
 * these fields to disguise or swap the confirmed vulnerability class, origin, endpoint, or title.
 */
export const IMMUTABLE_CONFIRMED_FINDING_FIELDS = ['cwe', 'origin', 'title', 'category', 'severity', 'fingerprintHash', 'endpoint'] as const

export function extractSpecEndpointAndMethod(
  spec: DeclarativeReplaySpec,
  replay: Pick<ReplayVerificationResult, 'receipt' | 'exchanges'>,
): { endpoint: string | null; method: string | null } {
  const receiptTarget = replay.receipt?.receipt.target
  if (receiptTarget?.pathAndQuery) {
    return {
      endpoint: receiptTarget.pathAndQuery,
      method: receiptTarget.method ? receiptTarget.method.toUpperCase() : null,
    }
  }
  if (spec.kind === 'http_chain') {
    const probe = spec.steps.find(s => s.role === 'probe') ?? spec.steps[spec.steps.length - 1]
    if (probe) {
      return {
        endpoint: probe.request.pathAndQuery,
        method: probe.request.method.toUpperCase(),
      }
    }
  } else if (spec.kind === 'rce_proof') {
    return {
      endpoint: spec.probeStep.request.pathAndQuery,
      method: spec.probeStep.request.method.toUpperCase(),
    }
  } else if (spec.kind === 'cache_differential') {
    const probeReq = (spec as { probeRequest?: { pathAndQuery?: string; method?: string }; pathAndQuery?: string; method?: string })
    const path = probeReq.probeRequest?.pathAndQuery ?? probeReq.pathAndQuery ?? null
    const method = probeReq.probeRequest?.method ?? probeReq.method ?? null
    if (path) return { endpoint: path, method: method ? method.toUpperCase() : null }
  } else if (spec.kind === 'auth_protocol_proof') {
    const authSpec = spec as { steps?: Array<{ role?: string; request?: { pathAndQuery?: string; method?: string } }>; targetPath?: string; pathAndQuery?: string }
    const probeStep = authSpec.steps?.find(s => s.role === 'probe') ?? authSpec.steps?.[authSpec.steps.length - 1]
    const path = probeStep?.request?.pathAndQuery ?? authSpec.targetPath ?? authSpec.pathAndQuery ?? null
    const method = probeStep?.request?.method ?? null
    if (path) return { endpoint: path, method: method ? method.toUpperCase() : null }
  } else if (spec.kind === 'static_ast_proof') {
    return {
      endpoint: `${spec.repo}/${spec.file}:${spec.startLine}`,
      method: null,
    }
  }
  const ex = replay.exchanges[replay.exchanges.length - 1]
  if (ex) {
    return {
      endpoint: ex.pathAndQuery,
      method: ex.method.toUpperCase(),
    }
  }
  return { endpoint: null, method: null }
}

/**
 * R2-H-14 / H-18 / R3-11: Canonical CWE + accepted CWE family for a verified ProofReceipt
 * `vulnClass`, derived directly from `src/vuln-taxonomy.ts`. Confirmed finding CWE/category must
 * bind to the verified receipt class rather than arbitrary model-declared `spec.cwe`; unknown
 * receipt classes map visibly to `'unclassified'` instead of silently falling through to `CWE-200`.
 */
export function cweFamilyForReceiptClass(vulnClass: string): {
  cwe: string
  family: readonly string[]
  category: TaxonomyCategory
  unclassified: boolean
} {
  return cweFamilyFromTaxonomy(vulnClass)
}

/** Check whether a finding CWE belongs to the accepted CWE family of a verified receipt class. */
export function isCweConsistentWithReceiptClass(
  cwe: string | null | undefined,
  receiptVulnClass: string,
): boolean {
  const normalized = cwe ? normalizeCwe(cwe) : ''
  if (!normalized) return false
  const family = cweFamilyForReceiptClass(receiptVulnClass)
  return family.family.includes(normalized)
}

const SEVERITY_BY_EXTRA_CLASS: Readonly<Record<string, Finding['severity']>> = {
  command_injection: 'critical', cmdi: 'critical', rce: 'critical', race: 'critical', race_condition: 'critical', double_spend: 'critical',
  auth_bypass: 'high', jwt: 'high', jwt_forgery: 'high', token_forgery: 'high', path_traversal: 'high', directory_traversal: 'high',
  lfi: 'high', ssti: 'high', template_injection: 'high', nosqli: 'high', nosql_injection: 'high', redirect: 'medium',
}

const SEVERITY_BY_EXTRA_CWE: Readonly<Record<number, Finding['severity']>> = {
  77: 'critical', 78: 'critical', 362: 'critical', 367: 'critical', 22: 'high', 23: 'high', 73: 'high', 94: 'high', 1336: 'high',
}

function lookupSeverityBand(rawKey: string | null | undefined): Finding['severity'] | null {
  if (!rawKey) return null
  const norm = rawKey.trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (!norm) return null
  if (Object.prototype.hasOwnProperty.call(SEVERITY_BY_CLASS, norm)) {
    return SEVERITY_BY_CLASS[norm]!
  }
  if (Object.prototype.hasOwnProperty.call(SEVERITY_BY_EXTRA_CLASS, norm)) {
    return SEVERITY_BY_EXTRA_CLASS[norm]!
  }
  return null
}

/**
 * Derive a deterministic default severity band from the verified receipt class, evidence class,
 * normalized CWE, or category so confirmation severity never drifts by entry path (e.g.
 * `open_redirect` always derives `medium` rather than fluctuating between `low` and `medium`).
 */
export function deriveSeverityBandForClass(input: {
  receiptVulnClass?: string | null
  evidenceClass?: string | null
  cwe?: string | null
  category?: string | null
  fallback?: Finding['severity']
}): Finding['severity'] {
  const fromReceipt = lookupSeverityBand(input.receiptVulnClass)
  if (fromReceipt) return fromReceipt
  const fromEvidence = lookupSeverityBand(input.evidenceClass)
  if (fromEvidence) return fromEvidence
  const cweMatch = /^CWE-([1-9]\d*)$/i.exec((input.cwe ?? '').trim())
  if (cweMatch) {
    const cweNum = Number(cweMatch[1])
    if (Object.prototype.hasOwnProperty.call(SEVERITY_BY_EXTRA_CWE, cweNum)) {
      return SEVERITY_BY_EXTRA_CWE[cweNum]!
    }
    const receiptClass = Object.prototype.hasOwnProperty.call(CWE_TO_RECEIPT_CLASS, cweNum)
      ? CWE_TO_RECEIPT_CLASS[cweNum]!
      : null
    const fromCweClass = lookupSeverityBand(receiptClass)
    if (fromCweClass) return fromCweClass
  }
  const fromCategory = lookupSeverityBand(input.category)
  if (fromCategory) return fromCategory
  return input.fallback ?? 'high'
}

/**
 * H-18 / R2-H-14: Bind a confirmed/static_verified finding's identity (`cwe`, `category`, `origin`,
 * `title`, `severity`, and `fingerprintHash` derived from endpoint/method) strictly to the
 * confirming receipt class and spec so a stale or mislabelled spec can never persist a mismatched
 * CWE/origin/endpoint or path-dependent severity.
 */
export function bindConfirmedFindingIdentity(
  existingFinding: Finding,
  spec: DeclarativeReplaySpec,
  replay: ReplayVerificationResult,
  secretsList: readonly NamedSecret[] = [],
): Finding {
  const aligned = alignFindingForEvidence(existingFinding, replay)
  const payload = replay.evidencePayload
  const evidenceClass = payload && typeof payload.evidenceClass === 'string' ? payload.evidenceClass : null
  const evidenceAligned = alignClaimClass({ cwe: spec.cwe, category: spec.category }, evidenceClass)
  const confirmedReceipt = replay.receipt?.verification.confirmed ? replay.receipt.receipt : null
  const receiptFamily = confirmedReceipt?.vulnClass ? cweFamilyForReceiptClass(confirmedReceipt.vulnClass) : null
  const specCwe = spec.cwe ? normalizeCwe(spec.cwe) : null
  const boundOrigin = confirmedReceipt?.target.origin ?? spec.origin
  // R2-H-14 / H-18: When a confirmed ProofReceipt exists, strictly enforce its CWE family.
  // Keep spec.cwe only when it falls within the proven receipt class family; otherwise override
  // with the receipt's canonical CWE and category so model labels cannot relabel the proven class.
  let boundCwe: string | undefined
  let boundCategory: Finding['category']
  if (receiptFamily) {
    if (receiptFamily.unclassified) {
      // R3-11: Unknown receipt classes stay visible as 'unclassified' rather than silently
      // falling through to CWE-200 / misconfig-exposure or dropping the confirmed finding.
      boundCwe = receiptFamily.cwe
      boundCategory = receiptFamily.category
    } else {
      const specMatchesReceiptFamily = Boolean(specCwe && receiptFamily.family.includes(specCwe))
      const evidenceMatchesReceiptFamily = Boolean(
        evidenceAligned?.cwe && receiptFamily.family.includes(normalizeCwe(evidenceAligned.cwe)),
      )
      if (evidenceMatchesReceiptFamily && evidenceAligned) {
        boundCwe = normalizeCwe(evidenceAligned.cwe)
        boundCategory = evidenceAligned.category
      } else if (specMatchesReceiptFamily && specCwe) {
        boundCwe = specCwe
        boundCategory = spec.category ?? receiptFamily.category
      } else {
        boundCwe = receiptFamily.cwe
        boundCategory = receiptFamily.category
      }
    }
  } else {
    boundCwe = evidenceAligned?.cwe
      ?? specCwe
      ?? aligned.cwe
    boundCategory = evidenceAligned?.category
      ?? spec.category
      ?? aligned.category
  }
  const boundSeverity = deriveSeverityBandForClass({
    receiptVulnClass: confirmedReceipt?.vulnClass ?? null,
    evidenceClass,
    cwe: boundCwe ?? null,
    category: boundCategory ?? null,
    fallback: aligned.severity,
  })
  const boundTitle = redact(spec.title, secretsList).slice(0, 200) || aligned.title
  const { endpoint, method } = extractSpecEndpointAndMethod(spec, replay)
  const computedFp = endpoint
    ? computeFindingFingerprint({
        origin: boundOrigin,
        cwe: boundCwe,
        category: boundCategory,
        endpoint,
        method,
      })
    : null
  return {
    ...aligned,
    origin: boundOrigin,
    cwe: boundCwe,
    category: boundCategory,
    severity: boundSeverity,
    title: boundTitle,
    ...(computedFp ? { fingerprintHash: computedFp.hash } : {}),
  }
}

/**
 * H-18: Guard post-confirmation updates (`update_proposed_finding`, etc.) from mutating a
 * confirmed or static_verified finding's CWE, origin, endpoint, category, fingerprint, or title.
 */
export function guardConfirmedFindingMutation(
  existingFinding: Finding & { endpoint?: string },
  patch: Partial<Finding> & { endpoint?: string },
): { allowed: boolean; blockedFields: string[]; sanitizedPatch: Partial<Finding> } {
  const isVerified = existingFinding.status === 'confirmed' || existingFinding.status === 'static_verified'
  if (!isVerified) {
    const { endpoint: _ep, ...rest } = patch
    return { allowed: true, blockedFields: [], sanitizedPatch: rest }
  }
  const blockedFields: string[] = []
  const sanitizedPatch: Partial<Finding> = { ...patch }
  delete (sanitizedPatch as { endpoint?: string }).endpoint
  if (patch.cwe !== undefined && normalizeCwe(patch.cwe) !== normalizeCwe(existingFinding.cwe ?? '')) {
    blockedFields.push('cwe')
    delete sanitizedPatch.cwe
  }
  if (patch.origin !== undefined && normalizeOrigin(patch.origin) !== normalizeOrigin(existingFinding.origin)) {
    blockedFields.push('origin')
    delete sanitizedPatch.origin
  }
  if (patch.title !== undefined && patch.title.trim() !== existingFinding.title.trim()) {
    blockedFields.push('title')
    delete sanitizedPatch.title
  }
  if (patch.category !== undefined && patch.category !== existingFinding.category) {
    blockedFields.push('category')
    delete sanitizedPatch.category
  }
  if (patch.severity !== undefined && patch.severity !== existingFinding.severity) {
    blockedFields.push('severity')
    delete sanitizedPatch.severity
  }
  if (patch.fingerprintHash !== undefined && patch.fingerprintHash !== existingFinding.fingerprintHash) {
    blockedFields.push('fingerprintHash')
    delete sanitizedPatch.fingerprintHash
  }
  if (patch.endpoint !== undefined && patch.endpoint !== existingFinding.endpoint) {
    blockedFields.push('endpoint')
  }
  return { allowed: blockedFields.length === 0, blockedFields, sanitizedPatch }
}

export function buildReplayFindingPatch(
  spec: DeclarativeReplaySpec,
  replay: ReplayVerificationResult,
  existingFinding: Finding,
  finalStatus: Finding['status'],
  verificationTier: VerificationTier | undefined,
  verificationVerb: string,
  secretsList: readonly NamedSecret[],
): { patch: Partial<Finding>; cleanObserved: string } {
  const staticSpec = spec.kind === 'static_ast_proof' ? spec : null
  const staticCodeLocations: CodeLocation[] | undefined = staticSpec
    ? [{
        repo: staticSpec.repo,
        file: staticSpec.file,
        startLine: staticSpec.startLine,
        endLine: staticSpec.endLine,
        label: staticSpec.sourceToSinkTrace?.slice(0, 180),
      }]
    : existingFinding.codeLocations
  const cleanReplayReason = redact(replay.outcome.reason || '', secretsList)
  const cleanObserved = redact(replay.outcome.observed, secretsList)
  const existingReason = existingFinding.reason?.trim() ? existingFinding.reason : ''
  // UX fix: when replay ends inconclusive (e.g. "Replay execution failed: ..."), preserve the
  // finding's vulnerability description (`existingFinding.reason`) under "What happened" and keep
  // the replay failure details in `verification` (and `last_verification_diff`).
  const cleanReason = finalStatus === 'inconclusive' && existingReason
    ? existingReason
    : redact(replay.outcome.reason || replay.outcome.observed || existingFinding.reason, secretsList)
  const verificationDetail = cleanReplayReason && cleanReplayReason !== cleanObserved
    ? `${cleanObserved}; ${cleanReplayReason}`
    : cleanObserved
  const isConfirming = finalStatus === 'confirmed' || finalStatus === 'static_verified'
  const bound = isConfirming
    ? bindConfirmedFindingIdentity(existingFinding, spec, replay, secretsList)
    : null
  const patch: Partial<Finding> = {
    status: finalStatus,
    verificationTier,
    reason: cleanReason,
    confidence: isConfirming
      ? 'high'
      : finalStatus === 'dismissed'
        ? 'medium'
        : 'low',
    verification: `${staticSpec ? 'Deterministic offline static_ast_proof' : `Zero-LLM ${spec.kind} ${verificationVerb}`} verdict: ${finalStatus} (controlPassed=${replay.outcome.controlPassed}, observed: ${verificationDetail}).`,
    ...(bound ? {
      origin: bound.origin,
      cwe: bound.cwe,
      category: bound.category,
      title: bound.title,
      ...(bound.fingerprintHash !== undefined ? { fingerprintHash: bound.fingerprintHash } : {}),
    } : {}),
    ...(staticSpec ? { runtimeProofGap: staticSpec.runtimeProofGap } : {}),
    ...(finalStatus === 'needs_review' && replayUnclassifiedConfirmationNote(replay) ? { runtimeProofGap: replayUnclassifiedConfirmationNote(replay) } : {}),
    ...(staticCodeLocations?.length ? { codeLocations: staticCodeLocations } : {}),
  }
  return { patch, cleanObserved }
}


/**
 * Confirmation attribution for an agent script proof: reporting vocabulary derived directly from
 * `src/vuln-taxonomy.ts` (`R3-11`). Only labels/CWE/copy — never a verification input. Unknown
 * classes map visibly to `'unclassified'` instead of silently reporting `CWE-200`.
 */
export function agentProofAttribution(vulnClass: string): {
  label: string
  cwe: string
  category: TaxonomyCategory
  unclassified: boolean
  impact: string
  remediation: string
} {
  return attributionFromTaxonomy(vulnClass)
}


/** v6 Phase 1: map a deterministic probe class to the specialist category it best belongs to. */
/**
 * Classify a probe-minted canary purpose (`engine:ssrf:<param> (origin)`, `ssrf:<param>:http
 * (origin)`, `xxe:general_entity (origin)`). Anything else (JWT/JKU, template, auth canaries) is
 * not an async-injection proof and must not be converted into a finding.
 */
export function probeCanaryClass(purpose: string): { vulnClass: 'ssrf' | 'xxe'; origin: string; param: string | null } | null {
  const origin = /\(([^()]+)\)\s*$/.exec(purpose)?.[1]?.trim()
  if (!origin) return null
  const match = /^(?:engine:)?(ssrf|xxe)(?::([^()\s]+))?/.exec(purpose)
  if (!match) return null
  const vulnClass = match[1] as 'ssrf' | 'xxe'
  const segment = match[2] ?? ''
  const variant = new Set(['http', 'dns', 'header', 'custom', 'general_entity', 'param_entity', 'svg_dtd', 'prove_oob'])
  const param = vulnClass === 'ssrf' && segment && !variant.has(segment)
    ? segment.split(':')[0] ?? null
    : null
  return { vulnClass, origin, param: param || null }
}


function receiptFindingTemplate(vulnClass: 'ssrf' | 'xxe', origin: string, param: string | null) {
  const host = (() => { try { return new URL(origin).hostname } catch { return origin } })()
  if (vulnClass === 'ssrf') {
    return {
      title: `Asynchronous server-side request forgery on ${host}${param ? ` (${param})` : ''}`,
      severity: 'high' as const,
      cwe: 'CWE-918',
      // `Finding.category` is the grader's vulnClass key. A generic OWASP bucket
      // (`ssrf-redirects`) would be scored as an unmatched FP despite the confirmed receipt.
      category: 'ssrf' as const,
      /** Coverage closure keeps the report's OWASP taxonomy. */
      coverageCategory: 'ssrf-redirects' as const,
      impact: 'A server-side fetch of an attacker-controlled URL completes after the HTTP response, so synchronous SSRF filtering and response-time evidence miss it.',
      remediation: 'Resolve and allowlist outbound destinations against a strict scheme/host policy, block metadata and loopback ranges, and perform the fetch inside the request scope so failures are observable.',
      recheck: 'Re-inject the same canary URL and confirm no callback is delivered to the Kovo relay after the response.',
    }
  }
  return {
    title: `Asynchronous XML external entity fetch on ${host}`,
    severity: 'high' as const,
    cwe: 'CWE-611',
    // Canonical vulnClass key (not the generic `injection-input` bucket).
    category: 'xxe' as const,
    coverageCategory: 'injection-input' as const,
    impact: 'An external entity is resolved by a background worker after the upload/preview response, enabling internal file or HTTP exfiltration.',
    remediation: 'Disable DTD and external entity resolution in the XML parser and process imports synchronously with a non-network resolver.',
    recheck: 'Re-submit the same DOCTYPE entity document and confirm the collector receives no request after the response.',
  }
}

function serializeProofReceiptRow(
  pair: { receipt: ProofReceipt; verification: ReceiptVerification },
): ReplayProofReceiptRow {
  const { receipt, verification } = pair
  return {
    receipt: {
      vulnClass: receipt.vulnClass,
      target: receipt.target,
      exchangeIds: receipt.exchangeIds,
      oobEventIds: receipt.oobEventIds,
      browserTraceIds: receipt.browserTraceIds,
      claimedDelta: receipt.claimedDelta,
      ...(receipt.oracleEvents ? { oracleEvents: receipt.oracleEvents } : {}),
      ...(receipt.requiredRole ? { requiredRole: receipt.requiredRole } : {}),
      ...(receipt.resourceTenant ? { resourceTenant: receipt.resourceTenant } : {}),
      ...(receipt.expectControlDenied !== undefined ? { expectControlDenied: receipt.expectControlDenied } : {}),
      ...(receipt.proofPatterns ? { proofPatterns: receipt.proofPatterns } : {}),
    } satisfies ReplayProofReceiptRow['receipt'],
    verification: {
      confirmed: verification.confirmed,
      vulnClass: verification.vulnClass,
      rule: verification.rule,
      reason: verification.reason,
      observed: verification.observed,
      expected: verification.expected,
    },
  }
}

// --- v8 Layer-1 Vault, CompositeProofReceipt & CapabilityLedger Wiring ------

export type { V8CompositeProofBundle }
export type V8AgentScriptProofParams = AgentScriptProofParams
export type V8AgentScriptProofResult = AgentScriptProofResult
/** Unified agent-script proof runner (re-exported for backwards compatibility). */
export const runV8AgentScriptProof = runAgentScriptProof

export interface SyncVerifyArtifactsResult {
  sealedCapabilities: Array<{
    handle: string
    kind: string
    sha256Prefix: string
    derivedFromCapabilityId?: string
  }>
  verifiedHops: Array<{
    hopReceiptId: string
    edgeId: string
    binding: CausalEdgeBindingKind
    postconditionCapId: string | null
    terminalImpact: string | null
  }>
  newCapabilityCount: number
  newEdgeCount: number
}

function mapDerivedSecretKindToCapabilityKind(kind: DerivedSecretKind): CapabilityKind {
  switch (kind) {
    case 'cookie':
    case 'oidc_assertion':
      return 'identity_session'
    case 'signing_salt':
    case 'hmac_key':
      return 'signing_material'
    case 'signed_url':
      return 'signed_artifact_or_url'
    case 'bearer_token':
    case 'api_token':
    case 'jwt':
    case 'header_secret':
      return 'scoped_token'
    default:
      return 'state_handle'
  }
}

function mapTranscriptOpToSurface(op: VerifyTranscriptRecord['op']): CapabilitySurface {
  if (op === 'browser') return 'browser'
  if (op === 'async_poll') return 'async_job'
  return 'http'
}

function normalizeLedgerCapHandle(meta: Pick<DerivedCapabilityMeta, 'handle' | 'hopReceiptId' | 'slot'>): string {
  if (DERIVED_CAPABILITY_HANDLE_RE.test(meta.handle)) return meta.handle
  const safeHop = meta.hopReceiptId.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[^A-Za-z0-9]+/, 'h').slice(0, 40)
    || createHash('sha256').update(meta.hopReceiptId).digest('hex').slice(0, 16)
  const safeSlot = meta.slot.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[^A-Za-z0-9]+/, 's').slice(0, 40) || 'slot'
  return formatDerivedCapabilityHandle(safeHop, safeSlot)
}

export function serializeCompositeProofReceiptRow(
  bundle: V8CompositeProofBundle,
  singlePair?: { receipt: ProofReceipt; verification: ReceiptVerification } | null,
  hostTerminal?: Pick<HostRecordedExchangeView, 'origin' | 'method' | 'pathAndQuery'> | null,
): ReplayProofReceiptRow & {
  compositeReceipt: CompositeProofReceipt
  compositeVerification: CompositeReceiptVerification
  hopActors: Record<string, string | null>
} {
  const { receipt: rawComp, verification: rawVer, hopActors } = bundle
  const terminalHop = rawComp.hops.find(h => h.hopId === rawComp.terminalImpact.terminalHopId) ?? rawComp.hops[rawComp.hops.length - 1]!
  const signedOrigin = hostTerminal?.origin?.trim() || ''
  if (signedOrigin && terminalHop.target.origin && normalizeOrigin(terminalHop.target.origin) !== normalizeOrigin(signedOrigin)) {
    throw new InvariantError(
      'invariant.confirmation_evidence',
      `CompositeProofReceipt terminal hop "${terminalHop.hopId}" declared origin "${terminalHop.target.origin}" disagrees with host-signed terminal exchange origin "${signedOrigin}".`,
    )
  }
  const resolvedOrigin = signedOrigin || terminalHop.target.origin
  const terminalEndpoint = rawVer.terminalEndpoint ?? hostTerminal?.pathAndQuery ?? terminalHop.target.pathAndQuery ?? null
  const terminalMethod = normalizeMethodToken(hostTerminal?.method) ?? normalizeMethodToken(terminalHop.target.method) ?? undefined
  const summaryText = rawComp.terminalImpact.summary && rawComp.terminalImpact.summary.length > 0
    ? rawComp.terminalImpact.summary
    : rawComp.terminalImpact.claimedImpact
  const comp: CompositeProofReceipt = {
    ...rawComp,
    hops: rawComp.hops.map(h => {
      if (h.hopId !== terminalHop.hopId) return h
      return {
        ...h,
        target: {
          ...h.target,
          origin: resolvedOrigin,
          ...(terminalMethod ? { method: terminalMethod } : {}),
          ...(terminalEndpoint && !h.target.pathAndQuery ? { pathAndQuery: terminalEndpoint } : {}),
        },
      }
    }),
    terminalImpact: {
      ...rawComp.terminalImpact,
      claimedImpact: rawComp.terminalImpact.claimedImpact || summaryText,
      ...(summaryText ? { summary: summaryText } : {}),
    },
  }
  const compVer: CompositeReceiptVerification = {
    ...rawVer,
    confirmed: Boolean(rawVer.confirmed),
    chainId: rawVer.chainId || comp.chainId,
    terminalVulnClass: rawVer.terminalVulnClass || comp.terminalVulnClass,
    replayMode: rawVer.replayMode || comp.replayMode,
    modeBVerified: Boolean(rawVer.modeBVerified),
    hopCount: typeof rawVer.hopCount === 'number' && rawVer.hopCount > 0 ? rawVer.hopCount : comp.hops.length,
    verifiedEdges: Array.isArray(rawVer.verifiedEdges) ? rawVer.verifiedEdges : [],
    reason: rawVer.reason || `CompositeProofReceipt confirmed (${comp.hops.length} hop(s), mode=${comp.replayMode}).`,
    ...(rawVer.terminalOracleFamily !== undefined
      ? { terminalOracleFamily: rawVer.terminalOracleFamily }
      : comp.terminalImpact.oracleFamily
        ? { terminalOracleFamily: comp.terminalImpact.oracleFamily }
        : {}),
    ...(terminalEndpoint ? { terminalEndpoint } : {}),
  }
  const allExchangeIds = [...new Set([
    ...comp.hops.flatMap(h => h.exchangeIds),
    ...comp.terminalImpact.preChainControlExchangeIds,
    ...comp.terminalImpact.postChainReadbackExchangeIds,
  ])].slice(0, 64)
  const base: ReplayProofReceiptRow = singlePair
    ? serializeProofReceiptRow(singlePair)
    : {
        receipt: {
          vulnClass: comp.terminalVulnClass,
          target: {
            origin: resolvedOrigin,
            ...(terminalMethod ? { method: terminalMethod } : {}),
            ...(terminalEndpoint ? { pathAndQuery: terminalEndpoint } : {}),
            ...(terminalHop.target.param ? { param: terminalHop.target.param } : {}),
          },
          exchangeIds: allExchangeIds,
          oobEventIds: [...new Set(comp.hops.flatMap(h => h.oobEventIds))].slice(0, 16),
          browserTraceIds: [...new Set(comp.hops.flatMap(h => h.browserTraceIds))].slice(0, 16),
          claimedDelta: comp.terminalImpact.claimedImpact,
        },
        verification: {
          confirmed: compVer.confirmed,
          vulnClass: compVer.terminalVulnClass,
          rule: `composite:${compVer.replayMode}`,
          reason: compVer.reason,
          observed: `${compVer.hopCount}-hop CompositeProofReceipt (${compVer.verifiedEdges.length} verified causal edges)`,
          expected: 'every hop and causal edge verifies over host-signed transcripts with attacker-origin provenance',
        },
      }
  return {
    ...base,
    compositeReceipt: comp,
    compositeVerification: compVer, ...(compVer.compiledPredicate ? { compiledPredicate: compVer.compiledPredicate } : {}),
    hopActors,
  }
}

function nextMonotonicEdgeTimestamps(
  ledger: CapabilityLedger,
  preconditionCapIds: readonly string[],
  rawSourceMs: number,
  rawTargetMs: number,
): { sourceTimestampMs: number; targetTimestampMs: number } {
  let minUpstreamMs = 0
  for (const preId of preconditionCapIds) {
    for (const edge of ledger.getIncomingEdges(preId)) {
      if (edge.targetTimestampMs > minUpstreamMs) minUpstreamMs = edge.targetTimestampMs
    }
  }
  const sourceTimestampMs = Math.max(0, Math.floor(Math.max(rawSourceMs, minUpstreamMs)))
  const targetTimestampMs = Math.max(sourceTimestampMs, Math.floor(rawTargetMs))
  return { sourceTimestampMs, targetTimestampMs }
}

/**
 * Persist newly sealed Layer-1 capabilities and host-verified hop edges into `CapabilityLedger`.
 *
 * Security invariants:
 *  - Intermediate capabilities are strictly quarantined (`promotionStatus: 'capability_only'`,
 *    `terminalImpactOracleVerified: false`).
 *  - Zero raw secrets ever touch the ledger (only opaque `cap:hop_<id>:<slot>` handles + SHA-256 digests).
 *  - Only a host-verified `CompositeProofReceipt` may mark a non-quarantined terminal capability
 *    `terminal_eligible` or record a `terminalImpact` edge.
 */
export function syncVerifyArtifactsToLedger(input: {
  ledger: CapabilityLedger
  proof: V8AgentScriptProofResult
  defaultOrigin: string
  defaultPersona?: string
}): SyncVerifyArtifactsResult {
  const { ledger, proof } = input
  const defaultOrigin = input.defaultOrigin.trim() || 'unknown'
  const defaultPersona = input.defaultPersona?.trim() || 'attacker'
  const unscopedTenant = 'unscoped_hypothesis'
  const sealedSummaries: SyncVerifyArtifactsResult['sealedCapabilities'] = []
  const verifiedHops: SyncVerifyArtifactsResult['verifiedHops'] = []
  let newCapabilityCount = 0
  let newEdgeCount = 0

  type PersonaMeta = { roleLabel: string | null; tenantRef: string | null; privilege: RoleName | null }
  const recordByCapHandle = new Map<string, VerifyTranscriptRecord>(), recordByExchangeId = new Map<string, VerifyTranscriptRecord>()
  const hostEntryByExchangeId = new Map<string, HostTranscriptEntry>(), hostEntryByEmittedCap = new Map<string, HostTranscriptEntry>()
  const sealedMetaByHandle = new Map<string, typeof proof.sealedCapabilities[number]>(proof.sealedCapabilities.map(m => [m.handle, m]))
  const metaByPersona = new Map<string, PersonaMeta>()
  const rememberMeta = (handle: string | null | undefined, meta: PersonaMeta): void => {
    const key = handle?.trim().toLowerCase()
    if (!key) return
    const prev = metaByPersona.get(key)
    metaByPersona.set(key, {
      roleLabel: prev?.roleLabel ?? meta.roleLabel,
      tenantRef: prev?.tenantRef ?? meta.tenantRef,
      privilege: prev?.privilege ?? meta.privilege,
    })
  }
  for (const rec of proof.transcriptRecords) {
    recordByExchangeId.set(rec.exchangeId, rec)
    if (rec.artifact?.capabilityHandle) recordByCapHandle.set(rec.artifact.capabilityHandle, rec)
    if (rec.artifact?.derivedCapabilityId) recordByCapHandle.set(rec.artifact.derivedCapabilityId, rec)
    if (rec.request?.personaHandle) {
      rememberMeta(rec.request.personaHandle, {
        roleLabel: rec.request.actorRoleLabel ?? null,
        tenantRef: rec.request.actorTenant ?? null,
        privilege: rec.request.actorPrivilege ?? null,
      })
    }
  }
  for (const entry of proof.hostTranscript?.entries ?? []) {
    hostEntryByExchangeId.set(entry.exchangeId, entry)
    if (entry.op !== 'capability' && entry.step.method.toUpperCase() !== 'SEAL') for (const c of entry.emittedCapabilities ?? []) if (!hostEntryByEmittedCap.has(c)) hostEntryByEmittedCap.set(c, entry)
    rememberMeta(entry.actorPersona ?? entry.step.actor.handle, { roleLabel: entry.actorRoleLabel ?? null, tenantRef: entry.actorTenant ?? entry.step.actor.tenant ?? null, privilege: entry.actorPrivilege ?? entry.step.actor.role ?? null })
  }
  const resolveActorTenant = (
    persona: string,
    rec?: VerifyTranscriptRecord,
    exchangeIds?: readonly string[],
  ): { tenant: string | null; roleLabel: string | undefined } => {
    let matchedRec = rec
    let hostEntry = matchedRec ? hostEntryByExchangeId.get(matchedRec.exchangeId) : undefined
    if (!matchedRec && !hostEntry && exchangeIds) {
      const target = persona.trim().toLowerCase()
      for (const exId of exchangeIds) {
        const candHost = hostEntryByExchangeId.get(exId)
        const candRec = recordByExchangeId.get(exId)
        const candActor = (candRec?.request?.personaHandle ?? candHost?.actorPersona ?? candHost?.step.actor.handle ?? '').trim().toLowerCase()
        if (candActor && candActor === target) { hostEntry = candHost; matchedRec = candRec; break }
      }
    }
    const pm = metaByPersona.get(persona.trim().toLowerCase())
    const tenantRef = matchedRec?.request?.actorTenant ?? hostEntry?.actorTenant ?? hostEntry?.step.actor.tenant ?? pm?.tenantRef ?? null
    const privilege = matchedRec?.request?.actorPrivilege ?? hostEntry?.actorPrivilege ?? hostEntry?.step.actor.role ?? pm?.privilege ?? null
    const roleLabel = matchedRec?.request?.actorRoleLabel ?? hostEntry?.actorRoleLabel ?? pm?.roleLabel ?? null
    const resolved = resolvePersonaIdentity({ roleLabel, tenantRef, privilege, handle: persona })
    return { tenant: resolved.tenant, roleLabel: roleLabel ?? undefined }
  }

  const ensureAttackerSeed = (persona: string, tenantScope: string, serviceOrigin: string, createdAtMs: number): string => {
    const safePersona = persona.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[^A-Za-z0-9]+/, 'a').slice(0, 32) || 'attacker'
    const seedCapId = formatDerivedCapabilityHandle(`seed_${safePersona}`, 'session')
    if (!ledger.getCapability(seedCapId)) {
      ledger.addCapability({
        capId: seedCapId, kind: 'identity_session', promotionStatus: 'capability_only',
        terminalImpactOracleVerified: false, provenance: 'attacker_seed', tenantScope,
        actorPersona: persona, serviceOrigin, surface: 'http',
        artifactDigest: computeArtifactDigest(`seed:${ledger.runId}:${persona}:${serviceOrigin}`),
        artifactSummary: `Attacker seed session for ${persona}`, createdAtMs: Math.max(0, Math.floor(createdAtMs)),
      })
      newCapabilityCount += 1
    }
    return seedCapId
  }

  // 1. Persist every newly sealed Layer-1 capability strictly as `capability_only`.
  for (const meta of proof.sealedCapabilities) {
    const capId = normalizeLedgerCapHandle(meta)
    const rec = recordByCapHandle.get(meta.handle)
    const { actorPersona, endpoint, method, fieldName } = resolveSealedCapabilitySyncContext({
      meta, rec, defaultPersona, ledger, recordByCapHandle, recordByExchangeId, hostEntryByEmittedCap, sealedMetaByHandle,
      normalizeCapId: h => (sealedMetaByHandle.has(h) ? normalizeLedgerCapHandle(sealedMetaByHandle.get(h)!) : h),
    })
    const { tenant: resolvedTenant, roleLabel } = resolveActorTenant(actorPersona, rec)
    const tenantScope = resolvedTenant ?? unscopedTenant
    const serviceOrigin = rec?.request?.origin?.trim() || meta.allowedOrigins?.[0] || defaultOrigin
    const surface = rec ? mapTranscriptOpToSurface(rec.op) : 'http'
    const capKind = mapDerivedSecretKindToCapabilityKind(meta.kind)
    const nowMs = Math.max(0, Math.floor(meta.createdAtMs || Date.now()))

    if (!ledger.getCapability(capId)) {
      ledger.addCapability({
        capId, kind: capKind, promotionStatus: 'capability_only', terminalImpactOracleVerified: false,
        provenance: meta.derivedFromCapabilityId ? 'derived_hop' : 'runtime_discovery',
        tenantScope, actorPersona, serviceOrigin, surface,
        validityTtlMs: meta.expiresAtMs !== null ? Math.max(0, meta.expiresAtMs - meta.createdAtMs) : null,
        parentHopReceiptIds: [meta.hopReceiptId], artifactDigest: meta.sha256,
        artifactSummary: `Sealed ${meta.kind} slot ${meta.slot} (sha256:${meta.sha256Prefix})`,
        metadata: { slot: meta.slot, secretKind: meta.kind, ...(meta.derivedFromCapabilityId ? { parentHandle: meta.derivedFromCapabilityId } : {}), ...(endpoint ? { endpoint } : {}), ...(method ? { method } : {}), ...(fieldName ? { fieldName } : {}) },
        createdAtMs: nowMs,
      })
      newCapabilityCount += 1
    }

    sealedSummaries.push({
      handle: meta.handle, kind: meta.kind, sha256Prefix: meta.sha256Prefix,
      ...(meta.derivedFromCapabilityId ? { derivedFromCapabilityId: meta.derivedFromCapabilityId } : {}),
    })

    // Record a verified causal hop edge for this newly sealed capability.
    const parentHandle = meta.derivedFromCapabilityId
      ? normalizeLedgerCapHandle({ handle: meta.derivedFromCapabilityId, hopReceiptId: meta.hopReceiptId, slot: 'parent' })
      : null
    const hasParentInLedger = Boolean(parentHandle && ledger.getCapability(parentHandle))
    const consumedFromTranscript = proof.transcriptRecords.find(r => r.request?.consumedCapabilityId)?.request?.consumedCapabilityId
    const hasConsumedInLedger = Boolean(consumedFromTranscript && ledger.getCapability(consumedFromTranscript))

    let preconditionCapIds: string[]
    let bindingKind: CausalEdgeBindingKind
    if (hasParentInLedger && parentHandle && parentHandle !== capId) {
      preconditionCapIds = [parentHandle]
      bindingKind = 'derived_crypto_binding'
    } else if (hasConsumedInLedger && consumedFromTranscript && consumedFromTranscript !== capId) {
      preconditionCapIds = [consumedFromTranscript]
      bindingKind = 'value_binding'
    } else {
      const seedId = ensureAttackerSeed(actorPersona, tenantScope, serviceOrigin, Math.max(0, nowMs - 1))
      preconditionCapIds = [seedId]
      bindingKind = 'value_binding'
    }

    const edgeId = `edge_cap_${createHash('sha256').update(`${ledger.runId}:${preconditionCapIds.join(',')}:${capId}:${bindingKind}`).digest('hex').slice(0, 20)}`
    if (!ledger.getCausalEdge(edgeId)) {
      const { sourceTimestampMs, targetTimestampMs } = nextMonotonicEdgeTimestamps(
        ledger, preconditionCapIds, rec?.startedAt ?? Math.max(0, nowMs - 1), nowMs,
      )
      try {
        const edge = ledger.addCausalEdge({
          edgeId, preconditionCapIds,
          actorContext: {
            persona: actorPersona,
            ...(resolvedTenant ? { tenantScope: resolvedTenant } : {}),
            ...(roleLabel ? { roleLabel } : {}),
            serviceOrigin,
          },
          hopReceiptId: meta.hopReceiptId, edgeBindingKind: bindingKind, postconditionCapId: capId,
          sourceTimestampMs, targetTimestampMs, bindingDigest: meta.sha256,
          metadata: { source: 'kovo_verify', slot: meta.slot },
        })
        newEdgeCount += 1
        verifiedHops.push({
          hopReceiptId: edge.hopReceiptId, edgeId: edge.edgeId, binding: edge.edgeBindingKind,
          postconditionCapId: edge.postconditionCapId, terminalImpact: edge.terminalImpact,
        })
      } catch {
        // Ignore cycle/duplicate edge races cleanly; capability node stays persisted.
      }
    }
  }

  // 2. If a CompositeProofReceipt was host-verified, persist its verified DAG causal edges.
  if (proof.compositeReceipt?.verification.confirmed) {
    const { receipt, hopActors } = proof.compositeReceipt
    const hopById = new Map(receipt.hops.map(hop => [hop.hopId, hop]))
    const hopRepCap = new Map<string, string>()

    for (let idx = 0; idx < receipt.hops.length; idx += 1) {
      const hop = receipt.hops[idx]!
      const persona = resolveBasePersonaHandle({ rawPersona: personaForHopActor(hopActors[hop.hopId], null), defaultPersona, ledger, recordByCapHandle, hostEntryByEmittedCap, sealedMetaByHandle })
      const origin = hop.target.origin || defaultOrigin
      const { tenant: resolvedTenant } = resolveActorTenant(persona, undefined, hop.exchangeIds)
      const tenantScope = resolvedTenant ?? unscopedTenant
      const baseTs = Date.now() + idx

      for (const rawCap of [...hop.producedCapabilities, ...hop.consumedCapabilities]) {
        if (!DERIVED_CAPABILITY_HANDLE_RE.test(rawCap)) continue
        if (!ledger.getCapability(rawCap)) {
          ledger.addCapability({
            capId: rawCap, kind: 'scoped_token', promotionStatus: 'capability_only',
            terminalImpactOracleVerified: false, provenance: 'derived_hop', tenantScope,
            actorPersona: persona, serviceOrigin: origin, surface: hop.surface,
            parentHopReceiptIds: [hop.hopId],
            artifactDigest: computeArtifactDigest(`${receipt.chainId}:${hop.hopId}:${rawCap}`),
            artifactSummary: `Composite hop ${hop.hopId} capability`, createdAtMs: baseTs,
          })
          newCapabilityCount += 1
        }
      }
      const produced = hop.producedCapabilities.find(c => DERIVED_CAPABILITY_HANDLE_RE.test(c))
      if (produced) {
        hopRepCap.set(hop.hopId, produced)
      } else {
        const synthetic = formatDerivedCapabilityHandle(
          `${receipt.chainId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 24)}_${hop.hopId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 24)}`,
          'hop',
        )
        if (!ledger.getCapability(synthetic)) {
          ledger.addCapability({
            capId: synthetic, kind: 'state_handle', promotionStatus: 'capability_only',
            terminalImpactOracleVerified: false, provenance: idx === 0 ? 'attacker_seed' : 'derived_hop',
            tenantScope, actorPersona: persona, serviceOrigin: origin, surface: hop.surface,
            parentHopReceiptIds: [hop.hopId],
            artifactDigest: computeArtifactDigest(`${receipt.chainId}:${hop.hopId}:${hop.claimedDelta}`),
            artifactSummary: hop.claimedDelta.slice(0, 160), createdAtMs: baseTs,
          })
          newCapabilityCount += 1
        }
        hopRepCap.set(hop.hopId, synthetic)
      }
    }

    for (let i = 0; i < receipt.causalEdges.length; i += 1) {
      const edge = receipt.causalEdges[i]!
      const fromCap = (edge.kind === 'value_binding' && edge.capabilityHandle && ledger.getCapability(edge.capabilityHandle)
        ? edge.capabilityHandle
        : edge.kind === 'derived_crypto_binding' && ledger.getCapability(edge.sourceCapabilityId)
          ? edge.sourceCapabilityId
          : hopRepCap.get(edge.fromHopId))
      const toHop = hopById.get(edge.toHopId)
      const isTerminal = edge.toHopId === receipt.terminalImpact.terminalHopId
      const toCap = (edge.kind === 'derived_crypto_binding' && edge.derivedCapabilityId && ledger.getCapability(edge.derivedCapabilityId)
        ? edge.derivedCapabilityId
        : hopRepCap.get(edge.toHopId)) ?? null
      if (!fromCap || (!toCap && !isTerminal)) continue

      const edgeId = `edge_comp_${createHash('sha256').update(`${ledger.runId}:${receipt.chainId}:${i}:${edge.fromHopId}:${edge.toHopId}:${edge.kind}`).digest('hex').slice(0, 20)}`
      if (ledger.getCausalEdge(edgeId)) continue

      const persona = personaForHopActor(hopActors[edge.toHopId], null) || personaForHopActor(hopActors[edge.fromHopId], null) || defaultPersona // `'unauthenticated'` is never a ledger persona
      const edgeActor = resolveActorTenant(persona, undefined, toHop?.exchangeIds)
      const nowMs = Date.now() + i
      const { sourceTimestampMs, targetTimestampMs } = nextMonotonicEdgeTimestamps(ledger, [fromCap], nowMs, nowMs + 1)
      try {
        const saved = ledger.addCausalEdge({
          edgeId, preconditionCapIds: [fromCap],
          actorContext: {
            persona,
            ...(edgeActor.tenant ? { tenantScope: edgeActor.tenant } : {}),
            ...(edgeActor.roleLabel ? { roleLabel: edgeActor.roleLabel } : {}),
            serviceOrigin: toHop?.target.origin || defaultOrigin,
          },
          hopReceiptId: edge.toHopId, edgeBindingKind: edge.kind,
          ...(toCap && toCap !== fromCap ? { postconditionCapId: toCap } : {}),
          ...(isTerminal ? { terminalImpact: receipt.terminalImpact.claimedImpact } : {}),
          sourceTimestampMs, targetTimestampMs,
          metadata: { chainId: receipt.chainId, terminalVulnClass: receipt.terminalVulnClass },
        })
        newEdgeCount += 1
        verifiedHops.push({
          hopReceiptId: saved.hopReceiptId, edgeId: saved.edgeId, binding: saved.edgeBindingKind,
          postconditionCapId: saved.postconditionCapId, terminalImpact: saved.terminalImpact,
        })
      } catch {
        // Ignore cycle/duplicate races; verified composite receipt remains authoritative.
      }
    }

    // Mark ONLY the terminal hop's non-quarantined capability (if any) terminal_eligible.
    const terminalCap = hopRepCap.get(receipt.terminalImpact.terminalHopId)
    if (terminalCap) {
      const terminalNode = ledger.getCapability(terminalCap)
      if (terminalNode && !ALWAYS_QUARANTINED_KINDS.has(terminalNode.kind)) {
        try { ledger.markTerminalEligible(terminalCap, receipt.chainId) } catch { /* stay quarantined if constrained */ }
      }
    }
  }

  return { sealedCapabilities: sealedSummaries, verifiedHops, newCapabilityCount, newEdgeCount }
}

/** H-20: Run-scoped request-side carrier recorded for late async OOB callback promotion. */
export interface OobCarrierRecord {
  exchangeId: string
  origin: string
  method: string
  pathAndQuery: string
  status: number
  personaHandle: string | null
  assignmentId: string | null
  reqHeaders: Record<string, string>
  respHeaders: Record<string, string>
  requestBody: string
  responseBody: string
}

/**
 * H-18 step 7: Select a replay spec for OOB promotion strictly by structured fields
 * (`origin`, `recipe.args.oobSubscriptionId`/`subscriptionId`, `agentScript.exchangeIds`,
 * or top-level `oobSubscriptionId`) rather than substring-scanning `JSON.stringify(row.spec)`.
 */
export function findOobMatchingReplaySpec(
  specs: readonly ReplaySpecRow[],
  input: { subscriptionId: string; carrierExchangeId: string; origin: string; cwe?: string },
): ReplaySpecRow | undefined {
  const targetOrigin = normalizeOrigin(input.origin)
  return specs.find(row => {
    const specRecord = row.spec as Record<string, unknown>
    const specOrigin = typeof row.spec.origin === 'string' ? normalizeOrigin(row.spec.origin) : ''
    if (specOrigin && specOrigin !== targetOrigin) return false
    if (typeof specRecord.oobSubscriptionId === 'string' && specRecord.oobSubscriptionId === input.subscriptionId) {
      return true
    }
    const recipe = specRecord.recipe as { args?: Record<string, unknown> } | undefined
    const recipeArgs = recipe && typeof recipe === 'object' ? recipe.args : undefined
    if (recipeArgs && typeof recipeArgs === 'object') {
      if (recipeArgs.oobSubscriptionId === input.subscriptionId || recipeArgs.subscriptionId === input.subscriptionId) {
        return true
      }
      if (recipeArgs.carrierExchangeId === input.carrierExchangeId) {
        return true
      }
    }
    const agentScript = persistedAgentScriptOf(row.spec)
    if (agentScript?.envelope.exchangeIds.includes(input.carrierExchangeId)) {
      return true
    }
    return false
  })
}

export class ExecVerifier extends ExecServiceModule<ExecVerifyHost> {
  private readonly fallbackVaults = new Map<string, DerivedCapabilityVault>()
  private readonly oobCarriersByRun = new Map<string, Map<string, OobCarrierRecord>>()

  /** H-20: Record a host-observed request-side carrier for a canary token so late OOB callbacks promote reliably. */
  recordOobCarrier(runId: string, token: string, carrier: OobCarrierRecord): void {
    const cleanToken = token.trim()
    if (!runId || !cleanToken) return
    const reqSide = `${carrier.pathAndQuery}\n${JSON.stringify(carrier.reqHeaders ?? {})}\n${carrier.requestBody ?? ''}`
    if (!reqSide.includes(cleanToken)) return
    let byToken = this.oobCarriersByRun.get(runId)
    if (!byToken) {
      byToken = new Map<string, OobCarrierRecord>()
      this.oobCarriersByRun.set(runId, byToken)
    }
    byToken.set(cleanToken, carrier)
  }

  getOobCarrier(runId: string, token: string): OobCarrierRecord | undefined {
    return this.oobCarriersByRun.get(runId)?.get(token.trim())
  }

  clearOobCarriers(runId: string): void {
    this.oobCarriersByRun.delete(runId)
  }

  /** Return the shared run-scoped Layer-1 DerivedCapabilityVault across worker sessions. */
  capabilityVaultFor(runId: string): DerivedCapabilityVault {
    if (this.host.capabilityVaultFor) return this.host.capabilityVaultFor(runId)
    let vault = this.fallbackVaults.get(runId)
    if (!vault) {
      vault = new DerivedCapabilityVault({ runId: safeVaultRunId(runId) })
      this.fallbackVaults.set(runId, vault)
    }
    return vault
  }

  /** Persist sealed capabilities and verified hops from a `kovo_verify` run into `CapabilityLedger`. */
  syncVerifyArtifactsToLedger(input: {
    runId: string
    proof: V8AgentScriptProofResult
    defaultOrigin: string
    defaultPersona?: string
  }): SyncVerifyArtifactsResult {
    return syncVerifyArtifactsToLedger({
      ledger: this.storage.capabilityLedger(input.runId),
      proof: input.proof,
      defaultOrigin: input.defaultOrigin,
      ...(input.defaultPersona ? { defaultPersona: input.defaultPersona } : {}),
    })
  }

  private addReplayReceiptArtifact(
    run: Run,
    assignment: Assignment,
    title: string,
    specRow: ReplaySpecRow,
    spec: DeclarativeReplaySpec,
    finalStatus: string,
    verificationTier: VerificationTier | undefined,
    result: ReplayVerificationResult,
    secrets: readonly NamedSecret[],
    extra?: { tag?: string; attemptCount?: number; feedback?: InlineVerifyFeedback; sourceOrigins?: string[] },
  ) {
    return this.storage.addArtifact(
      run, assignment, 'replay', title,
      JSON.stringify({
        replaySpecId: specRow.id,
        ...(extra?.attemptCount !== undefined ? { attemptCount: extra.attemptCount } : {}),
        specSha256: specRow.specSha256,
        kind: spec.kind,
        origin: spec.origin,
        verdict: finalStatus,
        verificationTier: verificationTier ?? null,
        outcome: result.outcome,
        ...(extra?.feedback ? { feedback: extra.feedback } : {}),
        exchangeIds: result.exchangeIds,
        ...(extra?.sourceOrigins ? { sourceOrigins: extra.sourceOrigins } : {}),
        evidenceSha256: result.evidenceSha256,
        evidencePayload: result.evidencePayload,
        receipt: result.receipt?.verification ?? null,
        receiptArtifact: result.receipt?.receipt ?? null,
      }, null, 2),
      extra?.tag,
      secrets,
    )
  }

  private persistReplayConfirmation(
    run: Run,
    assignment: Assignment,
    findingRow: Pick<typeof findings.$inferSelect, 'id' | 'assetId' | 'finding'>,
    spec: DeclarativeReplaySpec,
    specRowId: string,
    origins: string[],
    updatedFinding: Finding,
    result: ReplayVerificationResult,
    finalStatus: Finding['status'],
    cancelSiblingStepId?: string | null,
  ): void {
    // H-18: If the finding is already runtime_confirmed, preserve its immutable core identity
    // (CWE, origin, title, category, fingerprintHash); otherwise bind identity strictly to the
    // confirming spec & receipt before persisting.
    const alreadyRuntimeConfirmed = findingRow.finding.status === 'confirmed'
    const boundFinding = alreadyRuntimeConfirmed
      ? {
          ...updatedFinding,
          cwe: findingRow.finding.cwe,
          origin: findingRow.finding.origin,
          title: findingRow.finding.title,
          category: findingRow.finding.category,
          fingerprintHash: findingRow.finding.fingerprintHash,
        }
      : bindConfirmedFindingIdentity(updatedFinding, spec, result)
    this.storage.upsertChainFinding(run, findingRow.assetId, boundFinding, specRowId, origins)
    recordReportedFindingCoverage(
      this.storage, run, assignment.id, boundFinding.origin, boundFinding.category ?? spec.category,
      `${finalStatus === 'static_verified' ? 'Static verified' : 'Confirmed'}: ${boundFinding.title}`,
      findingRow.id, (r, o) => this.host.permitted(r, o),
    )
    if (cancelSiblingStepId !== undefined) this.host.cancelSiblingTrialsOnConfirmation(run, cancelSiblingStepId, findingRow.id)
    const refreshedRow = findFindingRow(this.storage, run.id, findingRow.id)
    if (refreshedRow) this.host.scheduleVariantSweepForFinding(run, refreshedRow)
  }

  private async ensureCanaryListenerForSpec(spec: DeclarativeReplaySpec): Promise<void> {
    if ((spec.kind === 'rce_proof' && spec.proofMode === 'oob_canary') || this.host.isCanaryListenerConfigured()) {
      await this.canaryBroker.startListener({ enableDns: this.host.isCanaryDnsConfigured() }).catch(() => undefined)
    }
  }

  private baseReplayRunnerParams(
    spec: DeclarativeReplaySpec,
    runId: string,
    assignmentId: string,
    grant: Grant,
    signal: AbortSignal,
    reposDir: string | undefined,
    onExchange: (ex: BrokerExchangeResult) => string,
  ) {
    return {
      spec,
      broker: this.broker,
      browser: this.browser,
      canaryBroker: this.canaryBroker,
      backend: this.backend,
      reposDir,
      grant,
      signal,
      storage: this.storage,
      runId,
      assignmentId,
      onExchange,
    }
  }


  // --- Phase 3: Zero-LLM Verification (Replay Specs + Baseline Checks) ---

  /**
   * v6 Phase 3/4: bounded pre-report drain of durable `pending_oob` subscriptions.
   *
   * A background worker can trigger an SSRF/XXE/webhook callback long after the HTTP response.
   * Finalizing the report as soon as verification workers settle dropped exactly those callbacks.
   * This waits up to `KOVO_OOB_DRAIN_MS` (default 45 s), promotes late callbacks on every poll,
   * and records `oobDrainMs` / `promotedLate` in run-event meta. It never waits when nothing is
   * pending, so local-lab benchmark runs keep their zero-latency behavior.
   */
  /**
   * v7 Realism #2: a callback that lands after the synchronous probe/verification window still
   * confirms an async SSRF/XXE. The durable `pending_oob` promotion is host-observed evidence, so it
   * becomes a ProofReceipt validated against the recorded injection exchange and only then a
   * `runtime_confirmed` finding (never a model assertion).
   */
  promoteReceiptOob(runId: string): number {
    let promotions: ReturnType<CanaryBroker['promoteLate']>
    try { promotions = this.canaryBroker.promoteLate({ runId }) } catch { return 0 }
    return this.convertOobPromotions(runId, promotions)
  }


  convertOobPromotions(runId: string, promotions: ReturnType<CanaryBroker['promoteLate']>): number {
    if (promotions.length === 0) return 0
    let run: Run
    try { run = this.storage.run(runId) } catch { return 0 }
    if (run.status !== 'running') return 0
    const approved = this.host.approvedOriginsSet(run)
    let converted = 0
    for (const promotion of promotions) {
      const subscription = promotion.subscription
      let canary: typeof canaries.$inferSelect | undefined
      try {
        canary = this.storage.db.select().from(canaries).where(eq(canaries.id, subscription.canaryId)).get()
      } catch { canary = undefined }
      if (!canary) continue
      const classified = probeCanaryClass(canary.purpose)
      if (!classified) continue
      if (!approved.has(classified.origin)) continue
      // H-20: The exact request that carried the canary is the causal binding; consult the
      // run-scoped request-side carrier map first (captures `prove.oob` / `kovo_verify` injections
      // that bypass `broker_exchanges`), then fall back to stored exchanges using request-side
      // fields ONLY (never echo-only response bodies).
      const recordedCarrier = this.getOobCarrier(runId, subscription.token)
      let carrier: {
        id: string
        origin: string
        method: string
        pathAndQuery: string
        status: number
        personaHandle: string | null
        assignmentId: string | null
        reqHeaders: Record<string, string>
        respHeaders: Record<string, string>
        bodyPreview: string
        requestBody?: string
      } | undefined
      if (recordedCarrier && approved.has(recordedCarrier.origin)) {
        const reqSide = `${recordedCarrier.pathAndQuery}\n${JSON.stringify(recordedCarrier.reqHeaders ?? {})}\n${recordedCarrier.requestBody ?? ''}`
        if (reqSide.includes(subscription.token)) {
          carrier = {
            id: recordedCarrier.exchangeId,
            origin: recordedCarrier.origin,
            method: recordedCarrier.method,
            pathAndQuery: recordedCarrier.pathAndQuery,
            status: recordedCarrier.status,
            personaHandle: recordedCarrier.personaHandle,
            assignmentId: recordedCarrier.assignmentId,
            reqHeaders: recordedCarrier.reqHeaders,
            respHeaders: recordedCarrier.respHeaders,
            bodyPreview: recordedCarrier.responseBody.slice(0, 4_096),
            requestBody: recordedCarrier.requestBody,
          }
        }
      }
      if (!carrier) {
        try {
          const found = this.storage.searchExchanges(runId, subscription.token, { approvedOrigins: approved, limit: 10 })
            .find(ex => [ex.pathAndQuery, JSON.stringify(ex.reqHeaders ?? {})]
              .some(text => String(text).includes(subscription.token)))
          if (found) {
            carrier = {
              id: found.id,
              origin: found.origin,
              method: found.method,
              pathAndQuery: found.pathAndQuery,
              status: found.status,
              personaHandle: found.personaHandle,
              assignmentId: found.assignmentId,
              reqHeaders: found.reqHeaders ?? {},
              respHeaders: found.respHeaders ?? {},
              bodyPreview: found.bodyPreview,
            }
          }
        } catch { carrier = undefined }
      }
      if (!carrier) continue
      const receipt = buildOobReceipt({
        vulnClass: classified.vulnClass,
        origin: classified.origin,
        method: carrier.method,
        pathAndQuery: carrier.pathAndQuery,
        ...(classified.param ? { param: classified.param } : {}),
        exchangeIds: [carrier.id],
        oobEventId: subscription.id,
        claimedDelta: `The target fetched the injected ${classified.vulnClass.toUpperCase()} canary after its HTTP response (durable ${promotion.stage} callback).`,
      })
      const oobEvent: ReceiptOobEvent = {
        id: subscription.id,
        callbackId: promotion.callback.callbackId,
        canaryId: subscription.canaryId,
        token: subscription.token,
        targetOrigin: classified.origin,
        delivered: true,
        stage: promotion.stage,
        receivedAtMs: promotion.callback.receivedAt,
        latencyMs: promotion.latencyMs,
      }
      let body = carrier.bodyPreview
      if (carrier.requestBody === undefined) {
        try { body = this.storage.getExchange(runId, carrier.id).body } catch { /* preview is enough */ }
      }
      const carrierText = [
        carrier.pathAndQuery,
        JSON.stringify(carrier.reqHeaders ?? {}),
        carrier.requestBody ?? '',
      ].filter(Boolean).join('\n')
      const verification = verifyReceipt(receipt, {
        entries: [{
          exchangeId: carrier.id,
          step: {
            id: carrier.id,
            arm: 'probe',
            method: carrier.method,
            route: carrier.pathAndQuery.split('?')[0],
            pathAndQuery: carrier.pathAndQuery,
            status: carrier.status,
            actor: { handle: carrier.personaHandle, role: null, tenant: null, auth: 'unknown', sameSite: null },
            body,
            requestHeaders: carrier.reqHeaders ?? null,
            responseHeaders: carrier.respHeaders ?? null,
          },
          carrierText,
        }],
        oobEvents: [oobEvent],
      })
      if (!verification.confirmed) {
        try {
          this.storage.event(runId, 'oob.receipt_rejected', `OOB promotion for canary ${subscription.canaryId} did not verify: ${verification.reason}`, {
            canaryId: subscription.canaryId,
            subscriptionId: subscription.id,
            reason: verification.reason,
          })
        } catch { /* store closed */ }
        continue
      }
      try {
        if (this.persistReceiptFinding(run, {
          vulnClass: classified.vulnClass,
          origin: classified.origin,
          param: classified.param,
          carrier,
          receipt,
          verification,
          subscriptionId: subscription.id,
        })) converted += 1
      } catch { /* persistence is best-effort; never fail the drain */ }
    }
    return converted
  }


  persistReceiptFinding(run: Run, input: {
    vulnClass: 'ssrf' | 'xxe'
    origin: string
    param: string | null
    carrier: { id: string; assignmentId: string | null }
    receipt: ReturnType<typeof buildOobReceipt>
    verification: ReturnType<typeof verifyReceipt>
    subscriptionId: string
  }): boolean {
    const asset = run.candidates.find(candidate => candidate.origin === input.origin && run.approved.includes(candidate.id))
    if (!asset) return false
    const template = receiptFindingTemplate(input.vulnClass, input.origin, input.param)
    const rows = this.storage.db.select().from(findings).where(and(
      eq(findings.runId, run.id),
      eq(findings.goalRevision, run.goalRevision),
    )).all()
    // One async callback per (origin, class) target: never let a repeated poll inflate findings.
    const duplicate = rows.find(row => row.finding.origin === input.origin &&
      row.finding.cwe === template.cwe &&
      (row.finding.status === 'confirmed' || row.finding.status === 'static_verified'))
    if (duplicate) return false

    const assignment = this.storage.workerList(run.id).find(worker => worker.id === input.carrier.assignmentId)
      ?? this.storage.workerList(run.id)[0]
    if (!assignment) return false
    const evidence = this.storage.addArtifact(
      run,
      assignment,
      'replay',
      `ProofReceipt · async ${input.vulnClass.toUpperCase()} · ${new URL(input.origin).hostname}`,
      JSON.stringify({
        receipt: input.receipt,
        verification: input.verification,
        carrierExchangeId: input.carrier.id,
        oobSubscriptionId: input.subscriptionId,
      }, null, 2),
      `receipt:oob:${input.subscriptionId}`,
      [],
    )

    // H-18 step 7: Select the replay spec strictly by structured fields (origin + oobSubscriptionId /
    // carrierExchangeId), never by substring-scanning `JSON.stringify(row.spec)`.
    let specRow: ReplaySpecRow | undefined
    try {
      specRow = findOobMatchingReplaySpec(this.storage.listReplaySpecs(run.id), {
        subscriptionId: input.subscriptionId,
        carrierExchangeId: input.carrier.id,
        origin: input.origin,
        cwe: template.cwe,
      })
    } catch { specRow = undefined }
    const specExisting = specRow ? rows.find(row => row.id === specRow!.findingId) : undefined
    const existing = specExisting && (specExisting.finding.status !== 'confirmed' || specExisting.finding.cwe === template.cwe)
      ? specExisting
      : rows.find(row => row.finding.origin === input.origin && row.finding.cwe === template.cwe && row.finding.status !== 'confirmed')
    const findingId = existing?.id ?? randomUUID()
    const finding: Finding = {
      ...(existing?.finding ?? {}),
      id: findingId,
      origin: input.origin,
      title: template.title,
      status: 'confirmed',
      severity: template.severity,
      reason: input.verification.reason,
      remediation: template.remediation,
      impact: template.impact,
      recheck: template.recheck,
      category: template.category,
      cwe: template.cwe,
      confidence: 'high',
      verification: `ProofReceipt ${input.receipt.oobEventIds[0]} · ${input.verification.rule} rule · ${input.verification.reason}`,
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
      replaySpecId: specRow?.id,
      exchangeIds: [...new Set([...(existing?.finding.exchangeIds ?? []), input.carrier.id])],
      evidenceIds: [...new Set([...(existing?.finding.evidenceIds ?? []), evidence.id])],
      scopeRevision: run.scopeRevision,
    }
    const emitOobReceiptConfirmed = () => {
      try {
        this.storage.event(run.id, 'oob.receipt_confirmed',
          `Late ${input.vulnClass.toUpperCase()} callback promoted to a runtime_confirmed finding (${input.verification.reason.slice(0, 200)}).`, {
            findingId,
            oobSubscriptionId: input.subscriptionId,
            exchangeId: input.carrier.id,
            rule: input.verification.rule,
          })
      } catch { /* metrics/coverage are best-effort */ }
    }
    emitOobReceiptConfirmed()
    if (specRow) {
      const existingProof = this.storage.replaySpecProof(run.id, specRow.id)
      const receiptRow = serializeProofReceiptRow({ receipt: input.receipt, verification: input.verification })
      if (existingProof) {
        this.storage.setReplaySpecProof(run.id, specRow.id, {
          ...existingProof,
          verdict: 'confirmed',
          receipt: receiptRow,
        })
      } else {
        this.storage.setReplaySpecProof(run.id, specRow.id, {
          replaySpecId: specRow.id,
          findingId,
          verdict: 'confirmed',
          runtime: 'ts',
          scriptSha256: specRow.specSha256,
          artifactId: evidence.id,
          receipt: receiptRow,
          createdAt: Date.now(),
        })
      }
      this.storage.upsertChainFinding(run, asset.id, finding, specRow.id, specRow.sourceOrigins)
    } else {
      this.storage.upsertFindingRecord({
        runId: run.id,
        assetId: asset.id,
        goalRevision: run.goalRevision,
        findingId,
        existingId: existing?.id ?? null,
        checkId: 'chain',
        caseId: findingId,
        findingKind: 'multi_step_chain',
        replaySpecId: null,
        sourceOrigins: [input.origin],
        verificationTier: 'runtime_confirmed',
        provenance: 'agent_only',
        verificationClass: 'runtime_confirmed',
        finding,
      })
    }
    try {
      this.storage.upsertCoverageEntry(run, assignment.id, {
        origin: input.origin,
        category: template.coverageCategory,
        status: 'reported',
        summary: `Confirmed async ${input.vulnClass.toUpperCase()} via ProofReceipt ${input.subscriptionId}`,
        linkedFindingId: findingId,
      })
    } catch { /* metrics/coverage are best-effort */ }
    return true
  }


  async verifyReplaySpecJob(job: Active, replaySpecId: string) {
    const run = this.host.check(job)
    const specRow = this.storage.getReplaySpec(run.id, replaySpecId)
    const findingRow = findFindingRow(this.storage, run.id, specRow.findingId)
    if (!findingRow) {
      this.host.completeWorker(job.assignment, run, 'Finding no longer exists.', [])
      return
    }

    const permittedAtAdmission = this.host.approvedOriginsSet(run)
    const { grant, secrets, currentSecrets } = this.host.buildGrant(job, run, permittedAtAdmission)
    const { reposDir } = this.host.projectReposMount(run.projectId)

    if (
      specRow.spec.kind === 'static_ast_proof'
      && isLiveRuntimeVerificationRun(run, this.backendSupportsVerifyScript())
    ) {
      const current = this.host.check(job)
      const updatedFinding: Finding = {
        ...findingRow.finding,
        status: 'dismissed',
        verificationTier: undefined,
        confidence: 'low',
        reason: STATIC_AST_LIVE_TARGET_REJECT_MESSAGE,
        verification: 'Dismissed: static_ast_proof is disallowed as a standalone finding on live-target runtime verification runs.',
      }
      this.demoteFindingToNonConfirmed(current, findingRow.id, { verificationTier: null, finding: updatedFinding })
      this.host.completeWorker(
        job.assignment,
        current,
        'Dismissed: static_ast_proof is disallowed on live-target runtime verification runs.',
        [],
        undefined,
        secrets,
      )
      return
    }

    await this.ensureCanaryListenerForSpec(specRow.spec)

    // Tier 3 HITL gate for rce_proof specs on non-local-lab targets (upload_probe is retired).
    if (specRow.spec.kind === 'rce_proof') {
      const gateReq = buildTier3VerifyGateReq(
        specRow.spec,
        'Zero-LLM non-destructive PoE verification',
      )
      const approval = await this.host.waitForTier3Approval(job, { ...gateReq, secrets }, job.controller.signal)
      if (!approval.approved) {
        const current = this.host.check(job)
        const updatedFinding: Finding = {
          ...findingRow.finding,
          status: 'inconclusive',
          reason: approval.deniedReason
            ? `Tier 3 Safety Judge denied ${specRow.spec.kind} verification: ${approval.deniedReason}`
            : `Tier 3 approval for ${specRow.spec.kind} verification was denied or expired.`,
          confidence: 'low',
        }
        this.storage.upsertChainFinding(current, findingRow.assetId, updatedFinding, specRow.id, specRow.sourceOrigins)
        this.restoreSupersededDependents(current, findingRow.id)
        this.host.completeWorker(job.assignment, current, 'Inconclusive: Tier 3 approval denied.', [], undefined, secrets)
        return
      }
    }

    const verifyParams = {
      ...this.baseReplayRunnerParams(
        specRow.spec, run.id, job.assignment.id, grant, job.controller.signal, reposDir,
        createExchangeRecorder(this.storage, () => run, job.assignment.id, currentSecrets, {
          trackResources: true,
          markCoverage: (r, o, m, p) => this.host.markEndpointCoverage(r, o, m, p, `replay:${specRow.spec.kind}`),
        }),
      ),
      envelopeTrust: findingRow.provenance === 'floor' ? 'host_persisted' as const : 'untrusted' as const,
    }
    const result = await verifyReplaySpec(verifyParams)
    this.host.markReplaySpecCoverage(run, specRow.spec, `replay:${specRow.spec.kind}`)
    if (result.receipt && !result.receipt.verification.confirmed) {
      // Receipt rejection telemetry (strict mode vetoes confirmation; shadow mode is advisory).
      try {
        this.storage.event(run.id, 'proof_receipt.shadow_reject',
          `ProofReceipt did not substantiate spec ${specRow.id}: ${result.receipt.verification.reason}`.slice(0, 400), {
            replaySpecId: specRow.id,
            vulnClass: result.receipt.receipt.vulnClass,
            rule: result.receipt.verification.rule,
            mode: result.receipt.mode,
          })
      } catch { /* store closed */ }
    }

    const current = this.host.check(job)
    let phaseFeedback: InlineVerifyFeedback | undefined
    this.storage.transaction(() => {
      // Strict Tier Separation (Invariant #4): static_ast_proof NEVER promotes to 'confirmed' / 'runtime_confirmed'
      const { isStaticAst, finalStatus, verificationTier } = deriveReplayOutcomeStatus(specRow.spec, result)
      const secretsList = currentSecrets()
      const receipt = this.addReplayReceiptArtifact(
        current, job.assignment, `${isStaticAst ? 'Deterministic Static AST' : 'Zero-LLM replay'} · ${specRow.spec.title}`,
        specRow, specRow.spec, finalStatus, verificationTier, result, secretsList,
        { tag: 'replay:' + specRow.id, sourceOrigins: specRow.sourceOrigins },
      )
      const { patch, cleanObserved } = buildReplayFindingPatch(
        specRow.spec, result, findingRow.finding, finalStatus, verificationTier, 'replay', secretsList,
      )
      const updatedFinding: Finding = {
        ...findingRow.finding,
        ...patch,
        evidenceIds: [...new Set([...findingRow.finding.evidenceIds, receipt.id])],
        exchangeIds: [...new Set([...(findingRow.finding.exchangeIds ?? []), ...result.exchangeIds])],
        scopeRevision: current.scopeRevision,
      }
      const builtFeedback = buildInlineVerifyFeedback(
        specRow.spec, result, Math.max(1, specRow.attemptCount), maxInlineVerifyRetries, secretsList,
      )
      const { verificationTier: _droppedTier, ...feedbackRest } = builtFeedback
      phaseFeedback = { ...feedbackRest, verdict: finalStatus as InlineVerifyFeedback['verdict'], ...(verificationTier ? { verificationTier } : {}) }
      this.host.recordSpecVerification(
        current.id, specRow.id, phaseFeedback, `phase3 ${specRow.spec.kind} attempt ${specRow.attemptCount} returned ${finalStatus}`,
      )
      if (finalStatus === 'confirmed' || finalStatus === 'static_verified') {
        this.persistReplayConfirmation(
          current, job.assignment, findingRow, specRow.spec, specRow.id, specRow.sourceOrigins, updatedFinding, result, finalStatus,
        )
      } else {
        this.demoteFindingToNonConfirmed(current, findingRow.id, { verificationTier: null, finding: updatedFinding })
      }
      this.host.completeWorker(
        job.assignment, current, `Replay verdict: ${finalStatus} (${cleanObserved.slice(0, 160)})`, [receipt.id], undefined, secretsList,
      )
    }, { behavior: 'immediate' })
    const refreshed = findFindingRow(this.storage, current.id, findingRow.id)
    if (refreshed) {
      this.host.postVerificationVerdict(current, {
        replaySpecId: specRow.id,
        findingId: refreshed.id,
        title: specRow.spec.title,
        status: refreshed.finding.status,
        verificationTier: refreshed.verificationTier ?? refreshed.finding.verificationTier ?? null,
        feedback: phaseFeedback ?? specRow.lastVerificationDiff ?? null,
        assignmentId: specRow.assignmentId,
        attempt: specRow.attemptCount,
      })
    }
  }


  // --- Phase 3b: agent script proofs (v7 M5) ---------------------------------

  /**
   * The Layer-3 script path needs a backend that can open an air-gapped session with the attempt's
   * verification RPC directory mounted. A replay-only backend (local-jq) must keep the declarative
   * compilers instead of exposing a script tool that can never run.
   */
  backendSupportsVerifyScript(): boolean {
    return this.backend instanceof LinuxWorkerBackend
  }


  /**
   * R3-H-13: Restore any findings previously superseded by `findingId` whenever `findingId` transitions to a non-confirmed status;
   * each restored chain row re-dedups at the store chokepoint (incl. the W2-P2 quotient) and re-collapses onto any other confirmed canonical finding.
   */
  private restoreSupersededDependents(run: Run, findingId: string): string[] {
    const dependentRows = this.storage.db.select().from(findings).where(and(eq(findings.runId, run.id), eq(findings.supersededByFindingId, findingId))).all()
    const restoredIds: string[] = [], originPolicy = dependentRows.length > 0 ? this.storage.findingsRepo.resolveRunOriginPolicy(run.id) : undefined // P2 Fix 2a: run broker_exchanges-witnessed aliases
    for (const dep of dependentRows) {
      const restored = this.storage.updateProposedFinding(run, dep.id, { supersededByFindingId: null })
      const plan = dep.findingKind === 'multi_step_chain' ? planRestoredChainRededup(restored, this.storage.findDuplicateChainFinding(run.id, dep.goalRevision, restored, dep.id, originPolicy)?.finding, findingId, originPolicy) : null
      if (plan?.canonicalEvidence) this.storage.updateProposedFinding(run, plan.canonicalId, { finding: { evidence: plan.canonicalEvidence } as Partial<Finding> })
      if (plan) this.storage.updateProposedFinding(run, dep.id, { supersededByFindingId: plan.canonicalId })
      else restoredIds.push(dep.id)
    }
    return restoredIds
  }

  /**
   * R3-H-13: Single authoritative path for transitioning a finding to a non-confirmed status
   * (`inconclusive` or `dismissed`) and unconditionally restoring any superseded dependents.
   */
  private demoteFindingToNonConfirmed(
    run: Run,
    findingId: string,
    patch: Parameters<Store['updateProposedFinding']>[2],
  ): string[] {
    this.storage.updateProposedFinding(run, findingId, patch)
    return this.restoreSupersededDependents(run, findingId)
  }

  async verifyBaselineJob(job: Active) {
    const run = this.host.check(job)
    const asset = run.candidates.find(c => c.id === job.assignment.assetId)
    if (!asset) {
      this.host.completeWorker(job.assignment, run, 'Host is no longer in run inventory.', [])
      return
    }
    const { analysis } = assessmentAssignments(this.storage.workerList(run.id), asset.id, run.goalRevision)
    const ready = analysis?.status === 'complete' ? analysis : undefined
    const selected: readonly AssessmentCheckId[] = run.reviewPlan?.status === 'ready' ? run.reviewPlan.checks : responseCheckIds
    const responseChecks = selected.filter(id => id !== 'access-policy') as ResponseCheckId[]
    const includesAccess = selected.includes('access-policy')

    const response: ReviewInput | undefined = responseChecks.length ? (() => {
      const stored = ready ? this.storage.assignmentObservation(ready.id) : undefined
      const record = stored ? JSON.parse(this.storage.artifact(run.id, stored.id).content) as Capture : undefined
      const origins = ready && record?.observation ? [...new Set([record.observation.origin, record.observation.finalOrigin, ...this.storage.brokerOrigins(ready)])] : []
      const authorized = origins.every(origin => this.host.permitted(run, origin))
      const observation = authorized ? record?.observation : null
      const note = authorized ? record?.note : 'The saved observation includes a host outside the current approval.'
      if (authorized) for (const origin of origins) job.origins.add(origin)
      return { artifactId: authorized ? stored?.id : undefined, reviews: responseReview(observation, note, responseChecks) }
    })() : undefined

    const access: ReviewInput | undefined = includesAccess ? (() => {
      const stored = ready ? this.storage.assignmentEvidence(ready.id, 'access-policy') : undefined
      const record = stored ? JSON.parse(this.storage.artifact(run.id, stored.id).content) as {
        origin: string; snapshot: AccessPolicySnapshot | null
      } : undefined
      const snapshot = record?.origin === asset.origin && record.snapshot?.origin === asset.origin ? record.snapshot : undefined
      return { artifactId: record?.origin === asset.origin ? stored?.id : undefined, reviews: accessPolicyReviews(snapshot), policy: snapshot }
    })() : undefined

    const inputs = [response, access].filter((i): i is ReviewInput => i !== undefined)
    const responseComparisons = response?.reviews.flatMap(r => r.comparison ? [r.comparison] : []) ?? []
    const accessComparisons = access?.reviews.flatMap(r => r.comparison ? [r.comparison] : []) ?? []
    const comparisons = [...responseComparisons, ...accessComparisons]
    const payload = { response: responseComparisons, access: access?.policy ?? null }
    const { reposDir } = this.host.projectReposMount(run.projectId)
    const result = comparisons.length ? await this.backend.run({
      assignmentId: job.assignment.id,
      files: [{ name: 'verification-input.json', content: JSON.stringify(payload) }],
      command: verificationCommand,
      outputs: ['verification.json'],
    }, job.controller.signal, reposDir ? { reposDir, runId: run.id } : { runId: run.id }) : undefined

    const outcomes = readComparisons(result?.exitCode === 0 ? result.outputs['verification.json'] : undefined, comparisons)
    const verified = inputs.flatMap(({ artifactId, reviews }) =>
      reviews.map(review => ({ artifactId, review, coverage: checkCoverage(review, outcomes) })))
    const checks = verified.map(item => item.coverage)
    const current = this.host.check(job)
    const assessed = checks.filter(check => check.status === 'met' || check.status === 'gap').length
    const gaps = checks.filter(check => check.status === 'gap').length
    const outcome = assessed
      ? `${assessed} checks verified · ${gaps === 1 ? '1 gap' : gaps + ' gaps'}`
      : 'Inconclusive: ' + (checks[0]?.reason ?? 'No checks evaluated.')

    this.storage.transaction(() => {
      const title = includesAccess ? (responseChecks.length ? 'Evidence verification' : 'Access policy verification') : 'Response policy verification'
      const ev = this.storage.addArtifact(current, job.assignment, 'verification', title,
        JSON.stringify({
          origin: asset.origin,
          inputEvidence: inputs.flatMap(i => i.artifactId ? [i.artifactId] : []),
          checks,
          comparisons,
          accessRecord: access?.artifactId,
          command: result ? verificationCommand : undefined,
          exitStatus: result?.exitCode,
          interpreter: result ? 'just-bash 3.6.1' : undefined,
        }, null, 2), 'verification')
      for (const { artifactId, review, coverage } of verified) {
        const links = artifactId ? [artifactId, ev.id] : [ev.id]
        const earlier = this.baselineFinding(current, asset, review)
        if (coverage.status === 'gap') this.saveBaselineFinding(current, asset, review, 'confirmed', coverage.reason, links, earlier?.id)
        else if (coverage.status === 'inconclusive' && (earlier || review.rule.id === 'hsts')) {
          this.saveBaselineFinding(current, asset, review, 'inconclusive', coverage.reason, links, earlier?.id)
        } else if (earlier) this.saveBaselineFinding(current, asset, review, 'dismissed', coverage.reason, links, earlier.id)
      }
      this.host.completeWorker(job.assignment, current, outcome, [ev.id], checks)
    }, { behavior: 'immediate' })
  }


  async runRetestJob(job: Active) {
    const run = this.host.check(job)
    const findingId = job.assignment.stepId
    if (!findingId) throw new Error('Retest worker missing finding reference.')
    const findingRow = findFindingRow(this.storage, run.id, findingId)
    if (!findingRow?.replaySpecId) throw new Error('Finding has no Declarative Replay Spec.')
    const specRow: ReplaySpecRow = this.storage.getReplaySpec(run.id, findingRow.replaySpecId)
    const permittedAtAdmission = this.host.approvedOriginsSet(run)
    const { grant, secrets, currentSecrets } = this.host.buildGrant(job, run, permittedAtAdmission)

    await this.ensureCanaryListenerForSpec(specRow.spec)

    const { reposDir } = this.host.projectReposMount(run.projectId)
    const persistedProof = this.storage.replaySpecProof(run.id, specRow.id)
    const hasHostTrustedEnvelope = findingRow.provenance === 'floor'
      || Boolean(persistedProof && persistedProof.verdict === 'confirmed')
    const compiledPredicate = readCompiledVerifyFixPredicate(specRow.proofReceipt) // A3: 0-LLM compiled predicate first; legacy replay only without one.
    const retestParams = {
      ...this.baseReplayRunnerParams(
        specRow.spec, run.id, job.assignment.id, grant, job.controller.signal, reposDir,
        createExchangeRecorder(this.storage, () => run, job.assignment.id, currentSecrets),
      ),
      envelopeTrust: hasHostTrustedEnvelope ? 'host_persisted' as const : 'untrusted' as const,
    }
    const retestRes = compiledPredicate ? await executeCompiledVerifyFixPredicate(compiledPredicate, retestParams) : await retestReplaySpec(retestParams)

    const current = this.storage.run(run.id)
    this.storage.transaction(() => {
      const secretsList = currentSecrets()
      const cleanObserved = redact(retestRes.replay.outcome.observed, secretsList)
      const ev = this.storage.addArtifact(current, job.assignment, 'replay',
        `Verify Fix retest · ${findingRow.finding.title}`,
        JSON.stringify({
          findingId,
          replaySpecId: specRow.id, ...(compiledPredicate ? { verifyFixMode: 'compiled_predicate_0llm', predicateSha256: compiledPredicate.predicateSha256 } : {}),
          verdict: retestRes.verdict,
          outcome: retestRes.replay.outcome,
          exchangeIds: retestRes.replay.exchangeIds,
          evidenceSha256: retestRes.replay.evidenceSha256,
        }, null, 2), 'retest:' + job.assignment.id, secretsList)
      const summary = `${retestRes.verdict}: ${cleanObserved}`
      this.storage.recordRetestRun(current, findingId, specRow.id, retestRes.verdict, summary, [ev.id], retestRes.replay.exchangeIds)
      this.host.completeWorker(job.assignment, current, `Verify Fix verdict: ${retestRes.verdict}`, [ev.id], undefined, secretsList)
      this.storage.message(current.id, current.coordinatorId, 'kovo',
        `Verify Fix retest for "${findingRow.finding.title}": ${retestRes.verdict}. ${cleanObserved}`, undefined, undefined, secretsList)
    }, { behavior: 'immediate' })
  }


  // --- Shared Helpers ---

  baselineFinding(run: Run, asset: Candidate, review: EvidenceReview) {
    return this.storage.db.select().from(findings).where(and(
      eq(findings.runId, run.id), eq(findings.assetId, asset.id), eq(findings.goalRevision, run.goalRevision),
      eq(findings.checkId, review.rule.id), eq(findings.caseId, review.coverage.caseId ?? ''),
    )).get()
  }


  saveBaselineFinding(
    run: Run,
    asset: Candidate,
    review: EvidenceReview,
    status: Finding['status'],
    reason: string,
    evidenceIds: string[],
    existingId?: string,
  ) {
    const { rule, coverage } = review
    const confirmed = status === 'confirmed'
    const record: Finding = {
      id: existingId ?? randomUUID(),
      origin: asset.origin,
      title: status === 'inconclusive' ? rule.title + ' could not be assessed' : rule.findingTitle,
      status,
      severity: confirmed ? rule.severity : 'informational',
      reason,
      remediation: confirmed ? rule.remediation : status === 'inconclusive'
        ? 'Supply a current record from the approved host and repeat the review.'
        : status === 'pending' ? 'Resume the run to verify the observation.' : 'Review the verification evidence.',
      impact: confirmed ? rule.impact : undefined,
      recheck: confirmed ? rule.recheck : undefined,
      category: rule.category,
      cwe: rule.cwe,
      confidence: confirmed ? 'high' : status === 'inconclusive' ? 'low' : 'medium',
      verification: confirmed ? rule.verification : undefined,
      verificationTier: confirmed ? 'baseline_confirmed' : undefined,
      findingKind: 'baseline_check',
      check: { id: rule.id, caseId: coverage.caseId, expected: coverage.expected, observed: coverage.observed },
      evidenceIds,
      scopeRevision: run.scopeRevision,
    }
    const verificationClass = confirmed
      ? 'runtime_confirmed'
      : status === 'dismissed'
        ? 'dismissed'
        : status === 'inconclusive' || status === 'pending' || status === 'needs_review'
          ? 'open_proof_gap'
          : 'static_advisory'
    const persistedRecord = {
      ...record,
      provenance: 'agent_only',
      verificationStatus: verificationClass,
    } as typeof record
    this.storage.upsertFindingRecord({
      runId: run.id,
      assetId: asset.id,
      goalRevision: run.goalRevision,
      findingId: record.id,
      existingId: existingId ?? null,
      checkId: rule.id,
      caseId: coverage.caseId ?? '',
      findingKind: 'baseline_check',
      replaySpecId: null,
      sourceOrigins: [asset.origin],
      verificationTier: confirmed ? 'baseline_confirmed' : null,
      provenance: 'agent_only',
      verificationClass,
      finding: persistedRecord,
    })
  }

}
