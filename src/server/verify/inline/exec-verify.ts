import { createHash } from 'node:crypto'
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
  type CapabilityLedger,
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
import { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'
import { checkCoverage, readComparisons, verificationCommand, type EvidenceReview } from '../../evidence-checks.ts'
import { executeCompiledVerifyFixPredicate, readCompiledVerifyFixPredicate } from '../../verify-fix-predicate.ts'
import type { InlineVerificationVerdictPost } from '../../core/ports/remediation-and-verify.ts'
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
} from './exec-verify-exchange.ts'
import { normalizeCwe, normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { resolvePersonaIdentity, type RoleName } from '../../oracle-invariants.ts'
import { resolveBasePersonaHandle, resolveSealedCapabilitySyncContext } from '../../own-org-terminal-guard.ts'
import { proofReceiptMode, type ProofReceipt, type ReceiptVerification } from '../../proof-receipt.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { buildInlineVerifyFeedback, retestReplaySpec, verifyReplaySpec } from '../replay/replay-verifier.ts'
import { responseReview } from '../../response-checks.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../../safety-primitives.ts'
import { findings, type ReplayProofReceiptRow } from '../../storage/schema.ts'

export { isSensitiveRepoEntry, isSensitiveRepoRelativePath }
import { isGenericSharedAuthOrUtilityEndpoint } from '../../storage/repos/findings.ts'
import { personaForHopActor, originsEquivalentForAgentProofDedupe } from '../../core/dedup/index.ts'
export { originsEquivalentForAgentProofDedupe }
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
// C15: cohesive sub-modules; this file stays the backward-compatible public surface.
import {
  bindConfirmedFindingIdentity,
  buildTier3VerifyGateReq,
  cweFamilyForReceiptClass,
  deriveReplayOutcomeStatus,
  isLiveRuntimeVerificationRun,
  replayUnclassifiedConfirmationNote,
  serializeProofReceiptRow,
  type ReplayVerificationResult,
} from './exec-verify-finding-identity.ts'
import {
  mapDerivedSecretKindToCapabilityKind,
  mapTranscriptOpToSurface,
  nextMonotonicEdgeTimestamps,
  normalizeLedgerCapHandle,
  type SyncVerifyArtifactsResult,
} from './exec-verify-ledger-support.ts'
import { convertOobPromotionsToFindings, type OobCarrierRecord } from './exec-verify-oob.ts'
import {
  addReplayReceiptArtifact,
  demoteFindingAndRestoreDependents,
  persistOobReceiptFinding,
  restoreSupersededFindings,
  selectBaselineFindingRow,
  upsertBaselineFinding,
  type OobReceiptFindingInput,
} from './exec-verify-finding-store.ts'
export {
  agentProofAttribution,
  bindConfirmedFindingIdentity,
  cweFamilyForReceiptClass,
  deriveSeverityBandForClass,
  extractSpecEndpointAndMethod,
  isLiveRuntimeVerificationRun,
  probeCanaryClass,
  replayUnclassifiedConfirmationNote,
  type InlineDeferredFindingCandidate,
} from './exec-verify-finding-identity.ts'
export type { SyncVerifyArtifactsResult } from './exec-verify-ledger-support.ts'
export type { OobCarrierRecord } from './exec-verify-oob.ts'
export { findOobMatchingReplaySpec } from './exec-verify-finding-store.ts'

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
  postVerificationVerdict: (run: Run, opts: InlineVerificationVerdictPost) => BoardMessageRow | null
  cancelSiblingTrialsOnConfirmation: (run: Run, winningStepId: string | null, findingId?: string) => void
  scheduleVariantSweepForFinding: (run: Run, findingRow: typeof findings.$inferSelect) => void
  completeWorker: (worker: Assignment, run: Run, outcome: string, evidenceIds: string[], checks?: CheckCoverage[], secrets?: readonly NamedSecret[]) => void
  recordSpecVerification: (runId: string, specId: string, feedback: InlineVerifyFeedback, summary: string) => void
  resolveInlineVerdictRow: (runId: string, findingRow: typeof findings.$inferSelect | undefined) => typeof findings.$inferSelect | undefined
  /** Shared run-scoped Layer-1 DerivedCapabilityVault across all VerifyRpcServer worker sessions. */
  capabilityVaultFor?: (runId: string) => DerivedCapabilityVault
}

/**
 * Effective proof-receipt mode recorded in `run.effective_config` telemetry: the validated
 * `KOVO_PROOF_RECEIPT` mode, or its normalized raw value when validation rejects it.
 */
export function effectiveProofReceiptMode(env: Readonly<Record<string, string | undefined>>): string {
  try { return proofReceiptMode(env) } catch { return (env.KOVO_PROOF_RECEIPT ?? 'strict').trim().toLowerCase() || 'strict' }
}

export const STATIC_AST_LIVE_TARGET_REJECT_MESSAGE =
  "Live target is reachable — static_ast_proof cannot be submitted as a finding because static pattern matches cannot prove runtime exploitability or rule out runtime guards. Record static code observations with record_fact(kind='code_audit_suspect') and prove runtime exploitability with kovo_verify instead."

/**
 * Confirmed findings have immutable core identity fields once runtime_confirmed or static_verified.
 * Post-confirmation updates (`update_proposed_finding`, inline retries, etc.) must never mutate
 * these fields to disguise or swap the confirmed vulnerability class, origin, endpoint, or title.
 */
export const IMMUTABLE_CONFIRMED_FINDING_FIELDS = ['cwe', 'origin', 'title', 'category', 'severity', 'fingerprintHash', 'endpoint'] as const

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

// --- v8 Layer-1 Vault, CompositeProofReceipt & CapabilityLedger Wiring ------

export type { V8CompositeProofBundle }
export type V8AgentScriptProofParams = AgentScriptProofParams
export type V8AgentScriptProofResult = AgentScriptProofResult
/** Unified agent-script proof runner (re-exported for backwards compatibility). */
export const runV8AgentScriptProof = runAgentScriptProof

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
    return convertOobPromotionsToFindings({
      storage: this.storage,
      approvedOriginsSet: run => this.host.approvedOriginsSet(run),
      getOobCarrier: (oobRunId, token) => this.getOobCarrier(oobRunId, token),
      persistReceiptFinding: (run, input) => this.persistReceiptFinding(run, input),
    }, runId, promotions)
  }

  persistReceiptFinding(run: Run, input: OobReceiptFindingInput): boolean {
    return persistOobReceiptFinding(this.storage, run, input)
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
      const receipt = addReplayReceiptArtifact(this.storage, 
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
    return restoreSupersededFindings(this.storage, run, findingId)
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
    return demoteFindingAndRestoreDependents(this.storage, run, findingId, patch)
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
    return selectBaselineFindingRow(this.storage, run, asset, review)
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
    return upsertBaselineFinding(this.storage, run, asset, review, status, reason, evidenceIds, existingId)
  }

}
