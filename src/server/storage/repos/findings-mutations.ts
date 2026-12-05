/**
 * Findings repository, layer 3 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * confirmation-gated finding mutations — replay specs and agent proofs, the confirmation-evidence
 * gate (`assertConfirmationEvidence` / `enforceConfirmationEvidence`), and replay verification.
 */
import { createHash, randomUUID } from 'node:crypto'
import { and, desc, eq, sql } from 'drizzle-orm'
import type { Finding, InlineVerifyFeedback, VerificationTier } from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { type FindingProvenance } from '../../../report-summary.ts'
import { FindingCodec } from '../../core/dedup/finding-codec.ts'
import { redactJsonValue, redactProofReceiptDisplayText, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import {
  InvariantError,
  proofColumns,
  proofRecordOf,
  replayVerdictConfirmsRuntime,
  type AgentScriptProofRecord,
  type Assignment,
  type ConfirmationBackingKind,
  type ConfirmationEvidence,
  type ReplaySpecRow,
  type Run,
} from '../store-session.ts'
import { FindingsRetentionRepository } from './findings-retention.ts'

export interface SecondaryReceiptSource {
  finding: Finding
  replaySpecId?: string | null
}

/**
 * R3-H-14: Single authoritative predicate for confirmed deterministic-floor rows.
 * Immutability, `floor_artifact` backing, and `host_persisted` envelope trust apply ONLY to
 * rows that are both floor-attributed AND already `confirmed` (never pending proposals).
 */
export function isConfirmedFloorFinding(
  row:
    | {
        provenance?: FindingProvenance | null
        status?: Finding['status'] | null
        finding?: Pick<Finding, 'status'> | null
      }
    | null
    | undefined,
): boolean {
  if (!row || row.provenance !== 'floor') return false
  const status = row.finding?.status ?? row.status ?? null
  return status === 'confirmed'
}

export abstract class FindingsMutationsRepository extends FindingsRetentionRepository {
  protected abstract preserveMergedSecondaryReceipts(
    runId: string,
    winner: Finding,
    sources: readonly SecondaryReceiptSource[],
  ): Finding

  // --- Replay Specs, Retests, Coverage, Findings ---

  private hasConfirmedProofReceipt(proof: AgentScriptProofRecord | null | undefined): boolean {
    const raw = proof?.receipt as unknown as Record<string, unknown> | null | undefined
    if (!raw || typeof raw !== 'object') return false
    const single = Boolean(
      raw.receipt &&
      typeof raw.receipt === 'object' &&
      (raw.verification as { confirmed?: unknown } | undefined)?.confirmed === true,
    )
    const composite = Boolean(
      raw.compositeReceipt &&
      typeof raw.compositeReceipt === 'object' &&
      (raw.compositeVerification as { confirmed?: unknown } | undefined)?.confirmed === true,
    )
    return single || composite
  }

  protected isAuthorizedHostBackingKind(kind: ConfirmationBackingKind | undefined): boolean {
    return (
      kind === 'inline_verifier' ||
      kind === 'floor_engine' ||
      kind === 'oob_receipt' ||
      kind === 'baseline' ||
      kind === 'verifier_receipt'
    )
  }

  protected isScriptHarnessCaller(stack: string | undefined = new Error().stack): boolean {
    if (!stack) return false
    const frames = stack.split('\n').slice(1)
    for (const frame of frames) {
      if (/[\\/]src[\\/]server[\\/]store(?:-[a-z]+)?\.ts/.test(frame)) continue
      if (/[\\/]scripts[\\/][^)]+\.(?:ts|js|mjs|cjs)/.test(frame)) return true
      if (/[\\/]src[\\/]server[\\/]/.test(frame)) return false
    }
    return false
  }

  createReplaySpec(
    run: Run,
    assignment: Assignment,
    findingId: string,
    spec: DeclarativeReplaySpec,
    sourceOrigins: string[],
    options?: {
      initialAttemptCount?: number
      verifiedInline?: boolean
      lastVerificationDiff?: InlineVerifyFeedback | null
      proof?: AgentScriptProofRecord | null
      backingKind?: ConfirmationBackingKind
      requireReceiptOrBackingKind?: boolean
    },
  ): ReplaySpecRow {
    this.assertTenantRun(run.id)
    if (options?.verifiedInline === true) {
      if (options.backingKind === 'harness_assisted') {
        throw new InvariantError(
          'invariant.harness_assisted_confirmation',
          `Invariant: harness_assisted proofs cannot persist verifiedInline=true for finding ${findingId}.`,
        )
      }
      const hasReceipt = this.hasConfirmedProofReceipt(options.proof)
      const hasAuthorizedBacking = this.isAuthorizedHostBackingKind(options.backingKind)
      const diffVerdict = options.lastVerificationDiff?.verdict
      const hasConfirmingDiff = diffVerdict === 'confirmed' || diffVerdict === 'static_verified'
      if (!hasReceipt && !hasAuthorizedBacking) {
        if (
          !hasConfirmingDiff ||
          options.requireReceiptOrBackingKind === true ||
          this.isScriptHarnessCaller()
        ) {
          throw new InvariantError(
            'invariant.unbacked_verified_inline',
            `Invariant: createReplaySpec(verifiedInline=true) requires a verifier-issued ProofReceipt or an authorized host backingKind for finding ${findingId}.`,
          )
        }
      }
    }
    const specSha256 = createHash('sha256').update(JSON.stringify(spec)).digest('hex')
    return this.session.db
      .insert(tables.replaySpecs)
      .values({
        id: randomUUID(),
        runId: run.id,
        findingId,
        assignmentId: assignment.id,
        scopeRevision: run.scopeRevision,
        goalRevision: assignment.goalRevision,
        spec,
        specSha256,
        sourceOrigins: [...new Set(sourceOrigins)],
        attemptCount: options?.initialAttemptCount ?? 1,
        verifiedInline: options?.verifiedInline ?? false,
        lastVerificationDiff: options?.lastVerificationDiff
          ? redactJsonValue(options.lastVerificationDiff)
          : null,
        ...proofColumns(redactProofReceiptDisplayText(options?.proof)),
        createdAt: Date.now(),
      })
      .returning()
      .get()
  }

  /** Persist (or replace) the agent-script proof attached to a replay spec row. */
  setReplaySpecProof(
    runId: string,
    replaySpecId: string,
    proof: AgentScriptProofRecord,
  ): ReplaySpecRow {
    this.assertTenantRun(runId)
    const row = this.session.db
      .update(tables.replaySpecs)
      .set(proofColumns(redactProofReceiptDisplayText(proof)))
      .where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId)))
      .returning()
      .get()
    if (!row) throw new Error('Replay spec not found.')
    return row
  }

  /** Proof columns for a row (or null when the row is not a script proof). */
  replaySpecProof(runId: string, replaySpecId: string): AgentScriptProofRecord | null {
    this.assertTenantRun(runId)
    const row = this.session.db
      .select()
      .from(tables.replaySpecs)
      .where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId)))
      .get()
    return row ? proofRecordOf(row) : null
  }

  /** Latest script proof attached to any spec row of a finding (null when none). */
  agentProofForFinding(runId: string, findingId: string): AgentScriptProofRecord | null {
    this.assertTenantRun(runId)
    const rows = this.session.db
      .select()
      .from(tables.replaySpecs)
      .where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.findingId, findingId)))
      .orderBy(desc(tables.replaySpecs.createdAt))
      .all()
    for (const row of rows) {
      const proof = proofRecordOf(row)
      if (proof) return proof
    }
    return null
  }

  getReplaySpec(runId: string, replaySpecId: string): ReplaySpecRow {
    this.assertTenantRun(runId)
    const row = this.session.db
      .select()
      .from(tables.replaySpecs)
      .where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId)))
      .get()
    if (!row) throw new Error('Replay spec not found.')
    return row
  }

  listReplaySpecs(runId: string): ReplaySpecRow[] {
    this.assertTenantRun(runId)
    return this.session.db
      .select()
      .from(tables.replaySpecs)
      .where(eq(tables.replaySpecs.runId, runId))
      .orderBy(desc(tables.replaySpecs.createdAt))
      .all()
  }

  listReplaySpecsForFinding(runId: string, findingId: string): ReplaySpecRow[] {
    this.assertTenantRun(runId)
    return this.session.db
      .select()
      .from(tables.replaySpecs)
      .where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.findingId, findingId)))
      .orderBy(desc(tables.replaySpecs.createdAt))
      .all()
  }

  /**
   * Resolve the persisted proof that backs a runtime claim. A `confirmed` finding is only valid when
   * one of these holds: its linked replay spec's persisted diff verdict is `confirmed`; a verified
   * OOB ProofReceipt promoted it; or (legacy floor rows only, before spec diffs were persisted) the
   * deterministic-engine confirmation event exists and no later spec verdict contradicts it.
   * Baseline checks are evidenced by their coverage review, not a replay spec.
   */
  private confirmationEvidenceFor(
    runId: string,
    input: {
      findingId: string
      replaySpecId?: string | null
      verification?: string
      findingKind?: Finding['findingKind']
      verificationTier?: VerificationTier | null
      provenance?: FindingProvenance | null
      status?: Finding['status'] | null
      requireReceiptOnly?: boolean
    },
  ): ConfirmationEvidence {
    const replaySpecId = input.replaySpecId ?? null
    if (input.findingKind === 'baseline_check' || input.verificationTier === 'baseline_confirmed') {
      return {
        backed: true,
        contradicted: false,
        kind: 'baseline',
        verdict: 'baseline_confirmed',
        replaySpecId,
      }
    }
    const spec = replaySpecId
      ? this.session.db
          .select()
          .from(tables.replaySpecs)
          .where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId)))
          .get()
      : undefined
    const verdict = spec?.lastVerificationDiff?.verdict ?? null
    if (!input.requireReceiptOnly && replayVerdictConfirmsRuntime(verdict)) {
      return { backed: true, contradicted: false, kind: 'spec', verdict, replaySpecId }
    }
    // An explicit non-confirming verdict on the linked replay spec always contradicts the claim
    // (including prior ProofReceipt / OOB confirmations) so contradicting retries demote cleanly.
    if (verdict !== null && !replayVerdictConfirmsRuntime(verdict)) {
      return { backed: false, contradicted: true, kind: 'spec', verdict, replaySpecId }
    }

    const rawProofReceipt = spec?.proofReceipt as unknown as
      | Record<string, unknown>
      | null
      | undefined
    const singleReceiptConfirmed = Boolean(
      rawProofReceipt &&
      typeof rawProofReceipt === 'object' &&
      rawProofReceipt.receipt &&
      typeof rawProofReceipt.receipt === 'object' &&
      (rawProofReceipt.verification as { confirmed?: unknown } | undefined)?.confirmed === true,
    )
    const compositeReceiptConfirmed = Boolean(
      rawProofReceipt &&
      typeof rawProofReceipt === 'object' &&
      rawProofReceipt.compositeReceipt &&
      typeof rawProofReceipt.compositeReceipt === 'object' &&
      (rawProofReceipt.compositeVerification as { confirmed?: unknown } | undefined)?.confirmed ===
        true,
    )
    const oobReceiptConfirmed = Boolean(
      this.session.db
        .select({ id: tables.events.id })
        .from(tables.events)
        .where(
          and(
            eq(tables.events.runId, runId),
            eq(tables.events.kind, 'oob.receipt_confirmed'),
            sql`json_extract(${tables.events.detail}, '$.findingId') = ${input.findingId}`,
          ),
        )
        .get(),
    )
    if (singleReceiptConfirmed || compositeReceiptConfirmed || oobReceiptConfirmed) {
      return { backed: true, contradicted: false, kind: 'receipt', verdict, replaySpecId }
    }
    // Legacy floor confirmations predate persisted spec diffs: their deterministic-engine event (or
    // the floor's own in-flight confirmation write) is the anchor. An explicit non-confirming diff
    // still wins (it is the later, contradicting write).
    // R3-H-14: Scope `floor_artifact` backing strictly to confirmed floor rows — never pending proposals.
    if (
      input.provenance === 'floor' &&
      (input.status === undefined || input.status === null || input.status === 'confirmed')
    ) {
      const existingRow = this.session.db
        .select({ finding: tables.findings.finding })
        .from(tables.findings)
        .where(and(eq(tables.findings.runId, runId), eq(tables.findings.id, input.findingId)))
        .get()
      const backedByConfirmedFloor = existingRow
        ? existingRow.finding.status === 'confirmed'
        : input.status === 'confirmed'
      if (backedByConfirmedFloor) {
        return {
          backed: true,
          contradicted: false,
          kind: 'floor_artifact',
          verdict: null,
          replaySpecId,
        }
      }
    }
    const floorEvent = this.session.db
      .select({ id: tables.events.id })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.runId, runId),
          eq(tables.events.kind, 'deterministic_engine.confirmed'),
          sql`json_extract(${tables.events.detail}, '$.findingId') = ${input.findingId}`,
        ),
      )
      .get()
    if (floorEvent)
      return {
        backed: true,
        contradicted: false,
        kind: 'floor_artifact',
        verdict: null,
        replaySpecId,
      }
    return { backed: false, contradicted: false, kind: 'none', verdict, replaySpecId }
  }

  /**
   * Hard write gate: a confirmed finding may only be persisted when its own persisted evidence is
   * confirming (linked spec diff `confirmed`, a verified ProofReceipt, or a baseline review).
   * Throws `InvariantError('invariant.confirmation_evidence')` otherwise, so an inconclusive result
   * can never structurally persist as confirmed.
   */
  assertConfirmationEvidence(
    runId: string,
    input: {
      findingId: string
      replaySpecId?: string | null
      verification?: string
      findingKind?: Finding['findingKind']
      verificationTier?: VerificationTier | null
      provenance?: FindingProvenance | null
      status?: Finding['status'] | null
      requireReceiptOnly?: boolean
    },
  ): ConfirmationEvidence {
    const evidence = this.confirmationEvidenceFor(runId, input)
    if (!evidence.backed) {
      throw new InvariantError(
        'invariant.confirmation_evidence',
        `Invariant: a confirmed finding requires confirming persisted evidence ` +
          `(linked spec diff 'confirmed' or a verified ProofReceipt); got ` +
          `${evidence.kind} verdict '${evidence.verdict ?? 'none'}' for ${input.findingId}.`,
      )
    }
    return evidence
  }

  /**
   * Precision-integrity invariant: a finding may only be persisted `runtime_confirmed` while its
   * own persisted evidence satisfies the oracle. When a later verdict downgrades that evidence the
   * finding is demoted to `open_proof_gap`/`inconclusive`, a loud `finding.confirmation_conflict`
   * event is emitted, and the per-run conflict counter is incremented. Never leaves a confirmed
   * claim whose persisted diff says otherwise.
   */
  enforceConfirmationEvidence(runId: string, findingId: string, cause: string): boolean {
    this.assertTenantRun(runId)
    return this.session.transaction(
      () => {
        const row = this.session.db
          .select()
          .from(tables.findings)
          .where(and(eq(tables.findings.runId, runId), eq(tables.findings.id, findingId)))
          .get()
        if (!row) return false
        if (row.verificationClass !== 'runtime_confirmed' || row.finding.status !== 'confirmed')
          return false
        const evidence = this.confirmationEvidenceFor(runId, {
          findingId: row.id,
          replaySpecId: row.replaySpecId,
          verification: row.finding.verification,
          findingKind: row.findingKind,
          verificationTier: row.finding.verificationTier ?? row.verificationTier,
          provenance: row.provenance,
          status: row.finding.status,
        })
        if (evidence.backed || !evidence.contradicted) return false
        const conflicts = this.confirmationConflictCount(runId) + 1
        const demoted: Finding = {
          ...row.finding,
          status: 'inconclusive',
          verificationTier: undefined,
          confidence: 'low',
          reason:
            `Confirmation conflict: ${cause}; the persisted evidence no longer satisfies the ` +
            `${row.finding.category ?? 'claimed'} oracle (${evidence.kind}: ${evidence.verdict ?? 'no verdict'}).` +
            (row.finding.reason ? ` Prior: ${row.finding.reason}` : ''),
        }
        const encoded = FindingCodec.toUpdateColumns({
          finding: demoted,
          verificationClass: 'open_proof_gap',
          verificationTier: null,
        })
        this.session.client
          .prepare(`
        UPDATE findings
        SET verification_class = ?, verification_tier = ?,
            status = ?, severity = ?, cwe = ?, origin = ?, triage_status = ?,
            finding = ?
        WHERE run_id = ? AND id = ?
      `)
          .run(
            encoded.verification_class,
            encoded.verification_tier ?? null,
            encoded.status,
            encoded.severity,
            encoded.cwe,
            encoded.origin,
            encoded.triage_status,
            encoded.finding,
            runId,
            findingId,
          )
        this.session.event(
          runId,
          'finding.confirmation_conflict',
          // kovo-cap: render:event-message title preview
          `Demoted confirmed finding "${row.finding.title.slice(0, 160)}" (${row.id}): ${cause}; ` +
            `persisted evidence is ${evidence.kind} (${evidence.verdict ?? 'no verdict'}).`,
          {
            findingId: row.id,
            previousStatus: 'confirmed',
            previousVerificationClass: 'runtime_confirmed',
            replaySpecId: evidence.replaySpecId,
            evidenceKind: evidence.kind,
            evidenceVerdict: evidence.verdict,
            provenance: row.provenance,
            cause,
            conflictsForRun: conflicts,
          },
        )
        return true
      },
      { behavior: 'immediate' },
    )
  }

  incrementReplaySpecAttempt(
    id: string,
    feedback: InlineVerifyFeedback,
    updated?: {
      spec?: DeclarativeReplaySpec
      sourceOrigins?: string[]
      secrets?: readonly NamedSecret[]
    },
  ): ReplaySpecRow {
    const secrets = updated?.secrets ?? []
    const cleanFeedback = redactJsonValue(feedback, secrets)
    return this.session.transaction(
      () => {
        const existing = this.session.db
          .select()
          .from(tables.replaySpecs)
          .where(eq(tables.replaySpecs.id, id))
          .get()
        if (!existing) throw new Error('Replay spec not found.')
        const verified =
          existing.verifiedInline ||
          cleanFeedback.verdict === 'confirmed' ||
          cleanFeedback.verdict === 'static_verified'
        const specPatch =
          updated?.spec && !existing.verifiedInline
            ? {
                spec: updated.spec,
                specSha256: createHash('sha256').update(JSON.stringify(updated.spec)).digest('hex'),
                ...(updated.sourceOrigins
                  ? { sourceOrigins: [...new Set(updated.sourceOrigins)] }
                  : {}),
              }
            : {}
        const row = this.session.db
          .update(tables.replaySpecs)
          .set({
            attemptCount: sql`${tables.replaySpecs.attemptCount} + 1`,
            verifiedInline: verified,
            lastVerificationDiff: cleanFeedback,
            ...specPatch,
          })
          .where(eq(tables.replaySpecs.id, id))
          .returning()
          .get()!
        // A retry that no longer confirms must not leave the finding's confirmed claim backed by a
        // non-confirming diff. Demote (and count) instead of silently keeping the old status.
        if (cleanFeedback.verdict !== 'confirmed') {
          this.enforceConfirmationEvidence(
            existing.runId,
            existing.findingId,
            `replay spec attempt ${row.attemptCount} returned ${cleanFeedback.verdict}`,
          )
        }
        return row
      },
      { behavior: 'immediate' },
    )
  }

  /**
   * Persist a verification diff on an existing spec (Phase-3 retest path). Shares the confirmation
   * invariant with `incrementReplaySpecAttempt`: a non-confirming write demotes a confirmed claim.
   */
  recordReplaySpecVerification(
    runId: string,
    replaySpecId: string,
    feedback: InlineVerifyFeedback,
    cause: string,
  ): ReplaySpecRow {
    return this.session.transaction(
      () => {
        const row = this.session.db
          .update(tables.replaySpecs)
          .set({ lastVerificationDiff: redactJsonValue(feedback) })
          .where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId)))
          .returning()
          .get()
        if (!row) throw new Error('Replay spec not found.')
        if (feedback.verdict !== 'confirmed') {
          this.enforceConfirmationEvidence(runId, row.findingId, cause)
        }
        return row
      },
      { behavior: 'immediate' },
    )
  }
}
