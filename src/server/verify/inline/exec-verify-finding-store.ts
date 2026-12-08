/**
 * Finding persistence helpers for inline verification (split from `exec-verify.ts`): replay receipt
 * artifacts, async OOB ProofReceipt findings, the single non-confirmed demotion path with
 * superseded-dependent restoration, and baseline-check finding records.
 */
import { randomUUID } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import type { Candidate, Finding, InlineVerifyFeedback, VerificationTier } from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { planRestoredChainRededup } from '../../core/dedup/index.ts'
import type { EvidenceReview } from '../../evidence-checks.ts'
import type { buildOobReceipt, verifyReceipt } from '../../proof-receipt.ts'
import type { NamedSecret } from '../../redact.ts'
import { persistedAgentScriptOf } from '../replay/replay-verifier.ts'
import { findings } from '../../storage/schema.ts'
import type { Assignment, ReplaySpecRow, Run, Store } from '../../store.ts'
import {
  receiptFindingTemplate,
  serializeProofReceiptRow,
  type ReplayVerificationResult,
} from './exec-verify-finding-identity.ts'

export function addReplayReceiptArtifact(
  storage: Store,
  run: Run,
  assignment: Assignment,
  title: string,
  specRow: ReplaySpecRow,
  spec: DeclarativeReplaySpec,
  finalStatus: string,
  verificationTier: VerificationTier | undefined,
  result: ReplayVerificationResult,
  secrets: readonly NamedSecret[],
  extra?: {
    tag?: string
    attemptCount?: number
    feedback?: InlineVerifyFeedback
    sourceOrigins?: string[]
  },
) {
  return storage.addArtifact(
    run,
    assignment,
    'replay',
    title,
    JSON.stringify(
      {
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
      },
      null,
      2,
    ),
    extra?.tag,
    secrets,
  )
}

/**
 * R3-H-13: Restore any findings previously superseded by `findingId` whenever `findingId` transitions to a non-confirmed status;
 * each restored chain row re-dedups at the store chokepoint (incl. the W2-P2 quotient) and re-collapses onto any other confirmed canonical finding.
 */
export function restoreSupersededFindings(storage: Store, run: Run, findingId: string): string[] {
  const dependentRows = storage.db
    .select()
    .from(findings)
    .where(and(eq(findings.runId, run.id), eq(findings.supersededByFindingId, findingId)))
    .all()
  const restoredIds: string[] = [],
    originPolicy =
      dependentRows.length > 0 ? storage.findingsRepo.resolveRunOriginPolicy(run.id) : undefined // P2 Fix 2a: run broker_exchanges-witnessed aliases
  for (const dep of dependentRows) {
    const restored = storage.updateProposedFinding(run, dep.id, { supersededByFindingId: null })
    const plan =
      dep.findingKind === 'multi_step_chain'
        ? planRestoredChainRededup(
            restored,
            storage.findDuplicateChainFinding(
              run.id,
              dep.goalRevision,
              restored,
              dep.id,
              originPolicy,
            )?.finding,
            findingId,
            originPolicy,
          )
        : null
    if (plan?.canonicalEvidence)
      storage.updateProposedFinding(run, plan.canonicalId, {
        finding: { evidence: plan.canonicalEvidence } as Partial<Finding>,
      })
    if (plan)
      storage.updateProposedFinding(run, dep.id, { supersededByFindingId: plan.canonicalId })
    else restoredIds.push(dep.id)
  }
  return restoredIds
}

/**
 * R3-H-13: Single authoritative path for transitioning a finding to a non-confirmed status
 * (`inconclusive` or `dismissed`) and unconditionally restoring any superseded dependents.
 */
export function demoteFindingAndRestoreDependents(
  storage: Store,
  run: Run,
  findingId: string,
  patch: Parameters<Store['updateProposedFinding']>[2],
): string[] {
  storage.updateProposedFinding(run, findingId, patch)
  return restoreSupersededFindings(storage, run, findingId)
}

export function selectBaselineFindingRow(
  storage: Store,
  run: Run,
  asset: Candidate,
  review: EvidenceReview,
) {
  return storage.db
    .select()
    .from(findings)
    .where(
      and(
        eq(findings.runId, run.id),
        eq(findings.assetId, asset.id),
        eq(findings.goalRevision, run.goalRevision),
        eq(findings.checkId, review.rule.id),
        eq(findings.caseId, review.coverage.caseId ?? ''),
      ),
    )
    .get()
}

export function upsertBaselineFinding(
  storage: Store,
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
    remediation: confirmed
      ? rule.remediation
      : status === 'inconclusive'
        ? 'Supply a current record from the approved host and repeat the review.'
        : status === 'pending'
          ? 'Resume the run to verify the observation.'
          : 'Review the verification evidence.',
    ...(confirmed ? { impact: rule.impact, recheck: rule.recheck } : {}),
    ...(rule.category !== undefined ? { category: rule.category } : {}),
    ...(rule.cwe !== undefined ? { cwe: rule.cwe } : {}),
    confidence: confirmed ? 'high' : status === 'inconclusive' ? 'low' : 'medium',
    ...(confirmed
      ? { verification: rule.verification, verificationTier: 'baseline_confirmed' as const }
      : {}),
    findingKind: 'baseline_check',
    check: {
      id: rule.id,
      ...(coverage.caseId !== undefined ? { caseId: coverage.caseId } : {}),
      expected: coverage.expected,
      observed: coverage.observed,
    },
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
  storage.upsertFindingRecord({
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
    if (
      typeof specRecord.oobSubscriptionId === 'string' &&
      specRecord.oobSubscriptionId === input.subscriptionId
    ) {
      return true
    }
    const recipe = specRecord.recipe as { args?: Record<string, unknown> } | undefined
    const recipeArgs = recipe && typeof recipe === 'object' ? recipe.args : undefined
    if (recipeArgs && typeof recipeArgs === 'object') {
      if (
        recipeArgs.oobSubscriptionId === input.subscriptionId ||
        recipeArgs.subscriptionId === input.subscriptionId
      ) {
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

/** Input for `persistOobReceiptFinding` (a host-verified async OOB ProofReceipt). */
export interface OobReceiptFindingInput {
  vulnClass: 'ssrf' | 'xxe'
  origin: string
  param: string | null
  carrier: { id: string; assignmentId: string | null }
  receipt: ReturnType<typeof buildOobReceipt>
  verification: ReturnType<typeof verifyReceipt>
  subscriptionId: string
}

export function persistOobReceiptFinding(
  storage: Store,
  run: Run,
  input: OobReceiptFindingInput,
): boolean {
  const asset = run.candidates.find(
    candidate => candidate.origin === input.origin && run.approved.includes(candidate.id),
  )
  if (!asset) return false
  const template = receiptFindingTemplate(input.vulnClass, input.origin, input.param)
  const rows = storage.db
    .select()
    .from(findings)
    .where(and(eq(findings.runId, run.id), eq(findings.goalRevision, run.goalRevision)))
    .all()
  // One async callback per (origin, class) target: never let a repeated poll inflate findings.
  const duplicate = rows.find(
    row =>
      row.finding.origin === input.origin &&
      row.finding.cwe === template.cwe &&
      (row.finding.status === 'confirmed' || row.finding.status === 'static_verified'),
  )
  if (duplicate) return false

  const assignment =
    storage.workerList(run.id).find(worker => worker.id === input.carrier.assignmentId) ??
    storage.workerList(run.id)[0]
  if (!assignment) return false
  const evidence = storage.addArtifact(
    run,
    assignment,
    'replay',
    `ProofReceipt · async ${input.vulnClass.toUpperCase()} · ${new URL(input.origin).hostname}`,
    JSON.stringify(
      {
        receipt: input.receipt,
        verification: input.verification,
        carrierExchangeId: input.carrier.id,
        oobSubscriptionId: input.subscriptionId,
      },
      null,
      2,
    ),
    `receipt:oob:${input.subscriptionId}`,
    [],
  )

  // H-18 step 7: Select the replay spec strictly by structured fields (origin + oobSubscriptionId /
  // carrierExchangeId), never by substring-scanning `JSON.stringify(row.spec)`.
  let specRow: ReplaySpecRow | undefined
  try {
    specRow = findOobMatchingReplaySpec(storage.listReplaySpecs(run.id), {
      subscriptionId: input.subscriptionId,
      carrierExchangeId: input.carrier.id,
      origin: input.origin,
      cwe: template.cwe,
    })
  } catch {
    specRow = undefined
  }
  const specExisting = specRow ? rows.find(row => row.id === specRow!.findingId) : undefined
  const existing =
    specExisting &&
    (specExisting.finding.status !== 'confirmed' || specExisting.finding.cwe === template.cwe)
      ? specExisting
      : rows.find(
          row =>
            row.finding.origin === input.origin &&
            row.finding.cwe === template.cwe &&
            row.finding.status !== 'confirmed',
        )
  const findingId = existing?.id ?? randomUUID()
  // The replay spec link is re-bound from this callback's matched spec only; a prior row's link never carries over.
  const { replaySpecId: _priorReplaySpecId, ...prior }: Partial<Finding> = existing?.finding ?? {}
  const finding: Finding = {
    ...prior,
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
    ...(specRow ? { replaySpecId: specRow.id } : {}),
    exchangeIds: [...new Set([...(existing?.finding.exchangeIds ?? []), input.carrier.id])],
    evidenceIds: [...new Set([...(existing?.finding.evidenceIds ?? []), evidence.id])],
    scopeRevision: run.scopeRevision,
  }
  const emitOobReceiptConfirmed = () => {
    try {
      storage.event(
        run.id,
        'oob.receipt_confirmed',
        `Late ${input.vulnClass.toUpperCase()} callback promoted to a runtime_confirmed finding (${input.verification.reason.slice(0, 200)}).`,
        {
          findingId,
          oobSubscriptionId: input.subscriptionId,
          exchangeId: input.carrier.id,
          rule: input.verification.rule,
        },
      )
    } catch {
      /* metrics/coverage are best-effort */
    }
  }
  emitOobReceiptConfirmed()
  if (specRow) {
    const existingProof = storage.replaySpecProof(run.id, specRow.id)
    const receiptRow = serializeProofReceiptRow({
      receipt: input.receipt,
      verification: input.verification,
    })
    if (existingProof) {
      storage.setReplaySpecProof(run.id, specRow.id, {
        ...existingProof,
        verdict: 'confirmed',
        receipt: receiptRow,
      })
    } else {
      storage.setReplaySpecProof(run.id, specRow.id, {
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
    storage.upsertChainFinding(run, asset.id, finding, specRow.id, specRow.sourceOrigins)
  } else {
    storage.upsertFindingRecord({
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
    storage.upsertCoverageEntry(run, assignment.id, {
      origin: input.origin,
      category: template.coverageCategory,
      status: 'reported',
      summary: `Confirmed async ${input.vulnClass.toUpperCase()} via ProofReceipt ${input.subscriptionId}`,
      linkedFindingId: findingId,
    })
  } catch {
    /* metrics/coverage are best-effort */
  }
  return true
}
