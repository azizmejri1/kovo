/**
 * Findings repository, layer 2 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * confirmation-gated finding mutations — replay specs and agent proofs, the confirmation-evidence
 * gate (`assertConfirmationEvidence` / `enforceConfirmationEvidence`), replay verification,
 * `updateProposedFinding`, chain-duplicate lookup, and `upsertFindingRecord`.
 */
import { createHash, randomUUID } from 'node:crypto'
import { and, desc, eq, sql } from 'drizzle-orm'
import type { CodeLocation, Finding, InlineVerifyFeedback, VerificationTier } from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { chainFindingDedupKey, type FindingProvenance, type FindingVerificationClass } from '../../../report-summary.ts'
import {
  canonicalAliasOrigin, classifyRootViolationQuotientPair, extractCompositeChainDedupSignature,
  extractRowCompositeSignature, matchesSameClassCompositeDuplicateRow, matchesSameTerminalCrossClassCompositeRow,
  sortChainDuplicateRows, type CompositeChainDedupSignature, type OriginPolicy,
} from '../../core/dedup/composite-chain-dedup.ts'
import { FindingCodec, type TriagedFinding } from '../../core/dedup/finding-codec.ts'
import { computeFindingFingerprint, isOriginWideCwe } from '../../core/dedup/finding-fingerprint.ts'
import { redactJsonValue, redactProofReceiptDisplayText, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import {
  InvariantError, assertConfirmedVerificationClass, proofColumns, proofRecordOf, replayVerdictConfirmsRuntime,
  verificationClassForFinding, type AgentScriptProofRecord, type Assignment, type ConfirmationBackingKind,
  type ConfirmationEvidence, type ReplaySpecRow, type Run,
} from '../store-session.ts'
import { FindingsQueriesRepository } from './findings-queries.ts'

export interface SecondaryReceiptSource { finding: Finding; replaySpecId?: string | null }

/**
 * R3-H-14: Single authoritative predicate for confirmed deterministic-floor rows.
 * Immutability, `floor_artifact` backing, and `host_persisted` envelope trust apply ONLY to
 * rows that are both floor-attributed AND already `confirmed` (never pending proposals).
 */
export function isConfirmedFloorFinding(
  row: {
    provenance?: FindingProvenance | null
    status?: Finding['status'] | null
    finding?: Pick<Finding, 'status'> | null
  } | null | undefined,
): boolean {
  if (!row || row.provenance !== 'floor') return false
  const status = row.finding?.status ?? row.status ?? null
  return status === 'confirmed'
}

export abstract class FindingsMutationsRepository extends FindingsQueriesRepository {
  protected abstract preserveMergedSecondaryReceipts(runId: string, winner: Finding, sources: readonly SecondaryReceiptSource[]): Finding

  // --- Replay Specs, Retests, Coverage, Findings ---

  private hasConfirmedProofReceipt(proof: AgentScriptProofRecord | null | undefined): boolean {
    const raw = proof?.receipt as unknown as Record<string, unknown> | null | undefined
    if (!raw || typeof raw !== 'object') return false
    const single = Boolean(
      raw.receipt
      && typeof raw.receipt === 'object'
      && (raw.verification as { confirmed?: unknown } | undefined)?.confirmed === true,
    )
    const composite = Boolean(
      raw.compositeReceipt
      && typeof raw.compositeReceipt === 'object'
      && (raw.compositeVerification as { confirmed?: unknown } | undefined)?.confirmed === true,
    )
    return single || composite
  }

  protected isAuthorizedHostBackingKind(kind: ConfirmationBackingKind | undefined): boolean {
    return (
      kind === 'inline_verifier'
      || kind === 'floor_engine'
      || kind === 'oob_receipt'
      || kind === 'baseline'
      || kind === 'verifier_receipt'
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
        if (!hasConfirmingDiff || options.requireReceiptOrBackingKind === true || this.isScriptHarnessCaller()) {
          throw new InvariantError(
            'invariant.unbacked_verified_inline',
            `Invariant: createReplaySpec(verifiedInline=true) requires a verifier-issued ProofReceipt or an authorized host backingKind for finding ${findingId}.`,
          )
        }
      }
    }
    const specSha256 = createHash('sha256').update(JSON.stringify(spec)).digest('hex')
    return this.session.db.insert(tables.replaySpecs).values({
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
      lastVerificationDiff: options?.lastVerificationDiff ? redactJsonValue(options.lastVerificationDiff) : null,
      ...proofColumns(redactProofReceiptDisplayText(options?.proof)),
      createdAt: Date.now(),
    }).returning().get()
  }

  /** Persist (or replace) the agent-script proof attached to a replay spec row. */
  setReplaySpecProof(runId: string, replaySpecId: string, proof: AgentScriptProofRecord): ReplaySpecRow {
    this.assertTenantRun(runId)
    const row = this.session.db.update(tables.replaySpecs)
      .set(proofColumns(redactProofReceiptDisplayText(proof)))
      .where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId)))
      .returning().get()
    if (!row) throw new Error('Replay spec not found.')
    return row
  }

  /** Proof columns for a row (or null when the row is not a script proof). */
  replaySpecProof(runId: string, replaySpecId: string): AgentScriptProofRecord | null {
    this.assertTenantRun(runId)
    const row = this.session.db.select().from(tables.replaySpecs).where(and(
      eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId),
    )).get()
    return row ? proofRecordOf(row) : null
  }

  /** Latest script proof attached to any spec row of a finding (null when none). */
  agentProofForFinding(runId: string, findingId: string): AgentScriptProofRecord | null {
    this.assertTenantRun(runId)
    const rows = this.session.db.select().from(tables.replaySpecs).where(and(
      eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.findingId, findingId),
    )).orderBy(desc(tables.replaySpecs.createdAt)).all()
    for (const row of rows) {
      const proof = proofRecordOf(row)
      if (proof) return proof
    }
    return null
  }

  getReplaySpec(runId: string, replaySpecId: string): ReplaySpecRow {
    this.assertTenantRun(runId)
    const row = this.session.db.select().from(tables.replaySpecs).where(and(
      eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId),
    )).get()
    if (!row) throw new Error('Replay spec not found.')
    return row
  }

  listReplaySpecs(runId: string): ReplaySpecRow[] {
    this.assertTenantRun(runId)
    return this.session.db.select().from(tables.replaySpecs).where(eq(tables.replaySpecs.runId, runId))
      .orderBy(desc(tables.replaySpecs.createdAt)).all()
  }

  listReplaySpecsForFinding(runId: string, findingId: string): ReplaySpecRow[] {
    this.assertTenantRun(runId)
    return this.session.db.select().from(tables.replaySpecs).where(and(
      eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.findingId, findingId),
    )).orderBy(desc(tables.replaySpecs.createdAt)).all()
  }

  /**
   * Resolve the persisted proof that backs a runtime claim. A `confirmed` finding is only valid when
   * one of these holds: its linked replay spec's persisted diff verdict is `confirmed`; a verified
   * OOB ProofReceipt promoted it; or (legacy floor rows only, before spec diffs were persisted) the
   * deterministic-engine confirmation event exists and no later spec verdict contradicts it.
   * Baseline checks are evidenced by their coverage review, not a replay spec.
   */
  private confirmationEvidenceFor(runId: string, input: {
    findingId: string
    replaySpecId?: string | null
    verification?: string
    findingKind?: Finding['findingKind']
    verificationTier?: VerificationTier | null
    provenance?: FindingProvenance | null
    status?: Finding['status'] | null
    requireReceiptOnly?: boolean
  }): ConfirmationEvidence {
    const replaySpecId = input.replaySpecId ?? null
    if (input.findingKind === 'baseline_check' || input.verificationTier === 'baseline_confirmed') {
      return { backed: true, contradicted: false, kind: 'baseline', verdict: 'baseline_confirmed', replaySpecId }
    }
    const spec = replaySpecId
      ? this.session.db.select().from(tables.replaySpecs).where(and(
          eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId),
        )).get()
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

    const rawProofReceipt = spec?.proofReceipt as unknown as Record<string, unknown> | null | undefined
    const singleReceiptConfirmed = Boolean(
      rawProofReceipt
      && typeof rawProofReceipt === 'object'
      && rawProofReceipt.receipt
      && typeof rawProofReceipt.receipt === 'object'
      && (rawProofReceipt.verification as { confirmed?: unknown } | undefined)?.confirmed === true,
    )
    const compositeReceiptConfirmed = Boolean(
      rawProofReceipt
      && typeof rawProofReceipt === 'object'
      && rawProofReceipt.compositeReceipt
      && typeof rawProofReceipt.compositeReceipt === 'object'
      && (rawProofReceipt.compositeVerification as { confirmed?: unknown } | undefined)?.confirmed === true,
    )
    const oobReceiptConfirmed = Boolean(this.session.db.select({ id: tables.events.id }).from(tables.events).where(and(
      eq(tables.events.runId, runId),
      eq(tables.events.kind, 'oob.receipt_confirmed'),
      sql`json_extract(${tables.events.detail}, '$.findingId') = ${input.findingId}`,
    )).get())
    if (singleReceiptConfirmed || compositeReceiptConfirmed || oobReceiptConfirmed) {
      return { backed: true, contradicted: false, kind: 'receipt', verdict, replaySpecId }
    }
    // Legacy floor confirmations predate persisted spec diffs: their deterministic-engine event (or
    // the floor's own in-flight confirmation write) is the anchor. An explicit non-confirming diff
    // still wins (it is the later, contradicting write).
    // R3-H-14: Scope `floor_artifact` backing strictly to confirmed floor rows — never pending proposals.
    if (input.provenance === 'floor' && (input.status === undefined || input.status === null || input.status === 'confirmed')) {
      const existingRow = this.session.db.select({ finding: tables.findings.finding }).from(tables.findings).where(and(
        eq(tables.findings.runId, runId), eq(tables.findings.id, input.findingId),
      )).get()
      const backedByConfirmedFloor = existingRow
        ? existingRow.finding.status === 'confirmed'
        : input.status === 'confirmed'
      if (backedByConfirmedFloor) {
        return { backed: true, contradicted: false, kind: 'floor_artifact', verdict: null, replaySpecId }
      }
    }
    const floorEvent = this.session.db.select({ id: tables.events.id }).from(tables.events).where(and(
      eq(tables.events.runId, runId),
      eq(tables.events.kind, 'deterministic_engine.confirmed'),
      sql`json_extract(${tables.events.detail}, '$.findingId') = ${input.findingId}`,
    )).get()
    if (floorEvent) return { backed: true, contradicted: false, kind: 'floor_artifact', verdict: null, replaySpecId }
    return { backed: false, contradicted: false, kind: 'none', verdict, replaySpecId }
  }

  /**
   * Hard write gate: a confirmed finding may only be persisted when its own persisted evidence is
   * confirming (linked spec diff `confirmed`, a verified ProofReceipt, or a baseline review).
   * Throws `InvariantError('invariant.confirmation_evidence')` otherwise, so an inconclusive result
   * can never structurally persist as confirmed.
   */
  assertConfirmationEvidence(runId: string, input: {
    findingId: string
    replaySpecId?: string | null
    verification?: string
    findingKind?: Finding['findingKind']
    verificationTier?: VerificationTier | null
    provenance?: FindingProvenance | null
    status?: Finding['status'] | null
    requireReceiptOnly?: boolean
  }): ConfirmationEvidence {
    const evidence = this.confirmationEvidenceFor(runId, input)
    if (!evidence.backed) {
      throw new InvariantError(
        'invariant.confirmation_evidence',
        `Invariant: a confirmed finding requires confirming persisted evidence `
          + `(linked spec diff 'confirmed' or a verified ProofReceipt); got `
          + `${evidence.kind} verdict '${evidence.verdict ?? 'none'}' for ${input.findingId}.`,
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
    return this.session.transaction(() => {
      const row = this.session.db.select().from(tables.findings).where(and(
        eq(tables.findings.runId, runId), eq(tables.findings.id, findingId),
      )).get()
      if (!row) return false
      if (row.verificationClass !== 'runtime_confirmed' || row.finding.status !== 'confirmed') return false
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
        reason: `Confirmation conflict: ${cause}; the persisted evidence no longer satisfies the `
          + `${row.finding.category ?? 'claimed'} oracle (${evidence.kind}: ${evidence.verdict ?? 'no verdict'}).`
          + (row.finding.reason ? ` Prior: ${row.finding.reason}` : ''),
      }
      const encoded = FindingCodec.toUpdateColumns({ finding: demoted, verificationClass: 'open_proof_gap', verificationTier: null })
      this.session.client.prepare(`
        UPDATE findings
        SET verification_class = ?, verification_tier = ?,
            status = ?, severity = ?, cwe = ?, origin = ?, triage_status = ?,
            finding = ?
        WHERE run_id = ? AND id = ?
      `).run(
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
        `Demoted confirmed finding "${row.finding.title.slice(0, 160)}" (${row.id}): ${cause}; `
          + `persisted evidence is ${evidence.kind} (${evidence.verdict ?? 'no verdict'}).`,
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
    }, { behavior: 'immediate' })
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
    return this.session.transaction(() => {
      const existing = this.session.db.select().from(tables.replaySpecs).where(eq(tables.replaySpecs.id, id)).get()
      if (!existing) throw new Error('Replay spec not found.')
      const verified = existing.verifiedInline ||
        cleanFeedback.verdict === 'confirmed' ||
        cleanFeedback.verdict === 'static_verified'
      const specPatch = updated?.spec && !existing.verifiedInline
        ? {
            spec: updated.spec,
            specSha256: createHash('sha256').update(JSON.stringify(updated.spec)).digest('hex'),
            ...(updated.sourceOrigins ? { sourceOrigins: [...new Set(updated.sourceOrigins)] } : {}),
          }
        : {}
      const row = this.session.db.update(tables.replaySpecs).set({
        attemptCount: sql`${tables.replaySpecs.attemptCount} + 1`,
        verifiedInline: verified,
        lastVerificationDiff: cleanFeedback,
        ...specPatch,
      }).where(eq(tables.replaySpecs.id, id)).returning().get()!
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
    }, { behavior: 'immediate' })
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
    return this.session.transaction(() => {
      const row = this.session.db.update(tables.replaySpecs).set({ lastVerificationDiff: redactJsonValue(feedback) }).where(and(
        eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, replaySpecId),
      )).returning().get()
      if (!row) throw new Error('Replay spec not found.')
      if (feedback.verdict !== 'confirmed') {
        this.enforceConfirmationEvidence(runId, row.findingId, cause)
      }
      return row
    }, { behavior: 'immediate' })
  }

  updateProposedFinding(
    run: Run,
    findingId: string,
    patch: {
      finding?: Partial<Finding>
      replaySpecId?: string
      sourceOrigins?: string[]
      verificationTier?: VerificationTier | null
      fingerprintHash?: string | null
      supersededByFindingId?: string | null
      counterevidence?: string | null
      confidenceRationale?: string | null
      severityChangeConditions?: string | null
      codeLocations?: CodeLocation[] | null
      parentFindingIds?: string[] | null
      verificationClass?: FindingVerificationClass
    },
  ): Finding {
    this.assertTenantRun(run.id)
    return this.session.transaction(() => {
      const existing = this.session.db.select().from(tables.findings).where(and(
        eq(tables.findings.runId, run.id), eq(tables.findings.id, findingId),
      )).get()
      if (!existing) throw new Error('Finding not found.')

      // Floor-confirmed rows are immutable: later agent passes may add evidence elsewhere but can
      // never overwrite, downgrade or reclassify the floor's own runtime confirmation.
      // Pending or static_verified floor rows remain monotonically upgradable once runtime proof arrives.
      if (isConfirmedFloorFinding(existing)) {
        this.session.event(
          run.id,
          'finding.floor_preserved',
          `Rejected update of floor-confirmed finding "${existing.finding.title}" (${existing.id}); floor rows are immutable.`,
          { findingId: existing.id, provenance: 'floor' },
        )
        return existing.finding
      }

      const freshRun = this.session.db.select({ scopeRevision: tables.runs.scopeRevision })
        .from(tables.runs).where(eq(tables.runs.id, run.id)).get()
      const currentScopeRevision = Math.max(run.scopeRevision, freshRun?.scopeRevision ?? run.scopeRevision)

      const isExistingConfirmed = existing.finding.status === 'confirmed'
      const rawIncomingFinding: Partial<Finding> = patch.finding ? { ...patch.finding } : {}
      if (isExistingConfirmed && rawIncomingFinding.status === 'static_verified') {
        // Monotonicity: never downgrade a runtime-confirmed finding back to static_verified.
        delete rawIncomingFinding.status
      }
      const staysConfirmed = isExistingConfirmed
        && (rawIncomingFinding.status === undefined || rawIncomingFinding.status === 'confirmed')
      if (isExistingConfirmed) {
        // H-4 / H-18: Never allow post-confirmation updates to mutate confirmed finding identity/severity/category.
        delete rawIncomingFinding.cwe
        delete rawIncomingFinding.origin
        delete rawIncomingFinding.title
        delete rawIncomingFinding.category
        delete rawIncomingFinding.severity
        delete rawIncomingFinding.fingerprintHash
        if (staysConfirmed && existing.replaySpecId) {
          delete rawIncomingFinding.replaySpecId
        }
      }
      const effectiveReplaySpecId = staysConfirmed && existing.replaySpecId
        ? existing.replaySpecId
        : (patch.replaySpecId ?? existing.replaySpecId)
      const mergedFinding: Finding = this.preserveMergedSecondaryReceipts(run.id, {
        ...existing.finding,
        ...rawIncomingFinding,
        id: existing.id,
        ...(effectiveReplaySpecId !== undefined && effectiveReplaySpecId !== null ? { replaySpecId: effectiveReplaySpecId } : {}),
        ...(patch.verificationTier !== undefined ? { verificationTier: patch.verificationTier ?? undefined } : {}),
        ...(!isExistingConfirmed && patch.fingerprintHash !== undefined ? { fingerprintHash: patch.fingerprintHash } : {}),
        ...(patch.supersededByFindingId !== undefined ? { supersededByFindingId: patch.supersededByFindingId } : {}),
        ...(patch.counterevidence !== undefined ? { counterevidence: patch.counterevidence } : {}),
        ...(patch.confidenceRationale !== undefined ? { confidenceRationale: patch.confidenceRationale } : {}),
        ...(patch.severityChangeConditions !== undefined ? { severityChangeConditions: patch.severityChangeConditions } : {}),
        ...(patch.codeLocations !== undefined ? { codeLocations: patch.codeLocations ?? undefined } : {}),
        evidenceIds: [...new Set([...existing.finding.evidenceIds, ...(patch.finding?.evidenceIds ?? [])])],
        exchangeIds: [...new Set([...(existing.finding.exchangeIds ?? []), ...(patch.finding?.exchangeIds ?? [])])],
        chainFactIds: [...new Set([...(existing.finding.chainFactIds ?? []), ...(patch.finding?.chainFactIds ?? [])])],
        scopeRevision: Math.max(existing.finding.scopeRevision, currentScopeRevision),
      }, [{ finding: existing.finding, replaySpecId: existing.replaySpecId }, { finding: { ...existing.finding, ...rawIncomingFinding } as Finding, replaySpecId: patch.replaySpecId ?? rawIncomingFinding.replaySpecId ?? null }])

      const cleanOrigins = [...new Set([
        ...existing.sourceOrigins,
        ...(patch.sourceOrigins ?? []),
        ...(mergedFinding.origin ? [mergedFinding.origin] : []),
      ])]

      const parentFindingIds = patch.parentFindingIds !== undefined
        ? (patch.parentFindingIds ? [...new Set(patch.parentFindingIds)] : null)
        : existing.parentFindingIds
      if (mergedFinding.status === 'confirmed') {
        if (mergedFinding.verificationTier === 'static_verified' || mergedFinding.verificationTier === undefined) {
          mergedFinding.verificationTier = existing.findingKind === 'baseline_check' ? 'baseline_confirmed' : 'runtime_confirmed'
        }
        if (existing.finding.status === 'static_verified' && rawIncomingFinding.runtimeProofGap === undefined) {
          mergedFinding.runtimeProofGap = null
        }
      }
      const verificationClass = verificationClassForFinding(mergedFinding, patch.verificationClass)
      assertConfirmedVerificationClass(mergedFinding.status, verificationClass)
      if (mergedFinding.status === 'confirmed') {
        this.assertConfirmationEvidence(run.id, {
          findingId: existing.id,
          replaySpecId: effectiveReplaySpecId,
          verification: mergedFinding.verification,
          findingKind: existing.findingKind,
          verificationTier: mergedFinding.verificationTier ?? existing.verificationTier,
          provenance: isConfirmedFloorFinding(existing) ? 'floor' : null,
          status: existing.finding.status,
        })
      }
      const existingOperatorTriage = (existing.finding as TriagedFinding).operatorTriage
      const persistedFinding = {
        ...mergedFinding,
        ...(existingOperatorTriage !== undefined ? { operatorTriage: existingOperatorTriage } : {}),
        provenance: existing.provenance,
        ...(parentFindingIds?.length ? { parentFindingIds } : {}),
        verificationStatus: verificationClass,
      } as Finding

      const nextVerificationTier = mergedFinding.status === 'confirmed'
        ? (mergedFinding.verificationTier ?? 'runtime_confirmed')
        : (patch.verificationTier !== undefined
            ? patch.verificationTier
            : (mergedFinding.verificationTier ?? existing.verificationTier))
      const nextFingerprintHash = !isExistingConfirmed && patch.fingerprintHash !== undefined
        ? patch.fingerprintHash
        : (mergedFinding.fingerprintHash ?? existing.fingerprintHash)
      const nextSupersededBy = patch.supersededByFindingId !== undefined
        ? patch.supersededByFindingId
        : (mergedFinding.supersededByFindingId ?? existing.supersededByFindingId)
      const nextCounterevidence = patch.counterevidence !== undefined
        ? patch.counterevidence
        : (mergedFinding.counterevidence ?? existing.counterevidence)
      const nextConfidenceRationale = patch.confidenceRationale !== undefined
        ? patch.confidenceRationale
        : (mergedFinding.confidenceRationale ?? existing.confidenceRationale)
      const nextSeverityConditions = patch.severityChangeConditions !== undefined
        ? patch.severityChangeConditions
        : (mergedFinding.severityChangeConditions ?? existing.severityChangeConditions)
      const nextCodeLocations = patch.codeLocations !== undefined
        ? patch.codeLocations
        : (mergedFinding.codeLocations ?? existing.codeLocations)

      const encoded = FindingCodec.toUpdateColumns({
        finding: persistedFinding,
        replaySpecId: effectiveReplaySpecId ?? null,
        provenance: existing.provenance,
        parentFindingIds: parentFindingIds?.length ? parentFindingIds : null,
        verificationClass,
        sourceOrigins: cleanOrigins,
        verificationTier: nextVerificationTier,
        fingerprintHash: nextFingerprintHash,
        supersededByFindingId: nextSupersededBy,
        counterevidence: nextCounterevidence,
        confidenceRationale: nextConfidenceRationale,
        severityChangeConditions: nextSeverityConditions,
        codeLocations: nextCodeLocations,
      })

      this.session.client.prepare(`
        UPDATE findings
        SET replay_spec_id = ?, source_origins = ?, verification_tier = ?, fingerprint_hash = ?,
            superseded_by_finding_id = ?, counterevidence = ?, confidence_rationale = ?,
            severity_change_conditions = ?, code_locations = ?, parent_finding_ids = ?,
            verification_class = ?, status = ?, severity = ?, cwe = ?, origin = ?,
            triage_status = ?, finding = ?
        WHERE id = ?
      `).run(
        encoded.replay_spec_id ?? null,
        encoded.source_origins ?? JSON.stringify(cleanOrigins),
        encoded.verification_tier ?? null,
        encoded.fingerprint_hash ?? null,
        encoded.superseded_by_finding_id ?? null,
        encoded.counterevidence ?? null,
        encoded.confidence_rationale ?? null,
        encoded.severity_change_conditions ?? null,
        encoded.code_locations ?? null,
        encoded.parent_finding_ids ?? null,
        encoded.verification_class,
        encoded.status,
        encoded.severity,
        encoded.cwe,
        encoded.origin,
        encoded.triage_status,
        encoded.finding,
        existing.id,
      )

      this.session.event(run.id, 'finding.updated', `Updated finding "${mergedFinding.title}" (${mergedFinding.status}).`, {
        findingId: mergedFinding.id,
        status: encoded.status,
        severity: encoded.severity,
        verificationTier: encoded.verification_tier ?? null,
        verificationClass: encoded.verification_class,
      })
      return encoded.canonical
    }, { behavior: 'immediate' })
  }

  findDuplicateChainFinding(
    runId: string,
    goalRevision: number,
    candidate: Pick<Finding, 'origin' | 'cwe' | 'category' | 'title' | 'fingerprintHash'> & {
      endpoint?: string | null
      method?: string | null
      param?: string | null
      graphqlField?: string | null
      evidence?: Record<string, unknown> | null
      compositeSignature?: CompositeChainDedupSignature | null
      status?: Finding['status']; severity?: Finding['severity'] // W2-P2 quotient collapses only a `confirmed` candidate onto a `confirmed` row
    },
    excludeId?: string, originPolicy: OriginPolicy = this.resolveRunOriginPolicy(runId), // P2 Fix 2a: transcript-witnessed proxy aliases (default: the run's broker_exchanges-witnessed policy)
  ) {
    const originWide = isOriginWideCwe(candidate.cwe, candidate.category)
    const legacyKey = chainFindingDedupKey(candidate)
    const candidateHash = candidate.fingerprintHash ?? (candidate.endpoint
      ? computeFindingFingerprint({
          origin: canonicalAliasOrigin(candidate.origin, originPolicy),
          cwe: candidate.cwe,
          category: candidate.category,
          endpoint: candidate.endpoint,
          method: candidate.method,
          param: candidate.param,
          graphqlField: candidate.graphqlField,
        }).hash
      : null)
    const candidateOrigin = candidate.origin.trim().toLowerCase(), candidateCwe = (candidate.cwe ?? '').trim().toUpperCase()
    const candidateCompSig = candidate.compositeSignature ?? extractCompositeChainDedupSignature({ origin: candidate.origin, evidence: candidate.evidence })
    const rows = this.session.db.select().from(tables.findings).where(and(eq(tables.findings.runId, runId), eq(tables.findings.goalRevision, goalRevision), eq(tables.findings.findingKind, 'multi_step_chain'))).all()
    const rowCompSigById = new Map<string, CompositeChainDedupSignature | null>()
    const matches = rows.filter(row => {
      if (row.id === excludeId || row.supersededByFindingId || row.finding.supersededByFindingId) return false
      if (originWide && row.finding.origin.trim().toLowerCase() === candidateOrigin && (row.finding.cwe ?? '').trim().toUpperCase() === candidateCwe) return true
      const rowHash = row.fingerprintHash ?? row.finding.fingerprintHash ?? null
      if (candidateHash && rowHash && candidateHash === rowHash) return true
      // W2-P2 quotient (before the class gate): one host-anchored root edge, strict D2=B on the ROOT-HOP origin, collapses lateral terminals (blast-radius rollup on merge).
      if (candidate.status === 'confirmed' && row.finding.status === 'confirmed' && candidate.evidence?.compositeReceipt && classifyRootViolationQuotientPair(candidate, row.finding, originPolicy) !== 'none') return true
      // Fix 2: same-terminal compatible CWEs (e.g. integrity forgery onto economic logic), both real multi-hop
      const sameClass = Boolean(candidateCwe && (row.finding.cwe ?? '').trim().toUpperCase() === candidateCwe),
        crossClass = !sameClass && Boolean(candidateCompSig && candidateCompSig.hopCount >= 2)
          && matchesSameTerminalCrossClassCompositeRow({ origin: candidate.origin, cwe: candidateCwe }, candidateCompSig, row, originPolicy).matched
      if (crossClass || (candidateHash && rowHash && !sameClass)) return crossClass
      if (candidateCompSig && candidateCompSig.hopCount >= 2 && sameClass) {
        const res = matchesSameClassCompositeDuplicateRow(candidate.origin, candidateCompSig, row, originPolicy)
        rowCompSigById.set(row.id, res.rowSig)
        if (res.matched) return true
      }
      if (candidateHash && rowHash) return false
      return !candidateHash && !rowHash && chainFindingDedupKey(row.finding) === legacyKey
    })
    if (!matches.length) return undefined
    const order: Record<Finding['status'], number> = { confirmed: 0, static_verified: 1, needs_review: 2, pending: 3, inconclusive: 4, dismissed: 5 }
    return sortChainDuplicateRows(matches, order, r => rowCompSigById.get(r.id) ?? extractRowCompositeSignature(r))[0]
  }

  /** Persist or update a baseline or OOB-confirmed finding through the repository boundary. */
  upsertFindingRecord(input: {
    runId: string; assetId: string; goalRevision: number; findingId: string; existingId?: string | null; checkId: string; caseId: string
    findingKind: 'baseline_check' | 'multi_step_chain'; replaySpecId?: string | null; sourceOrigins: string[]; verificationTier: VerificationTier | null
    provenance?: FindingProvenance; verificationClass: FindingVerificationClass; finding: Finding
  }): TriagedFinding {
    this.assertTenantRun(input.runId)
    return this.session.transaction(() => {
      const provenance = input.provenance ?? 'agent_only'
      const verificationClass = verificationClassForFinding(input.finding, input.verificationClass)
      assertConfirmedVerificationClass(input.finding.status, verificationClass)
      if (input.finding.status === 'confirmed') {
        this.assertConfirmationEvidence(input.runId, {
          findingId: input.findingId, replaySpecId: input.replaySpecId ?? null, verification: input.finding.verification,
          findingKind: input.findingKind, verificationTier: input.verificationTier, provenance, status: input.finding.status,
        })
      }
      if (input.existingId) {
        const encoded = FindingCodec.toUpdateColumns({ finding: input.finding, verificationTier: input.verificationTier, verificationClass })
        this.session.client.prepare('UPDATE findings SET verification_tier = ?, verification_class = ?, status = ?, severity = ?, cwe = ?, origin = ?, triage_status = ?, finding = ? WHERE run_id = ? AND id = ?')
          .run(
            encoded.verification_tier ?? null, encoded.verification_class, encoded.status, encoded.severity, encoded.cwe, encoded.origin,
            encoded.triage_status, encoded.finding, input.runId, input.existingId,
          )
        return encoded.canonical
      }
      const encoded = FindingCodec.toRow({
        id: input.findingId, runId: input.runId, assetId: input.assetId, goalRevision: input.goalRevision, checkId: input.checkId, caseId: input.caseId,
        findingKind: input.findingKind, replaySpecId: input.replaySpecId ?? null,
        provenance, parentFindingIds: null, verificationClass, sourceOrigins: input.sourceOrigins, verificationTier: input.verificationTier,
        fingerprintHash: null, supersededByFindingId: null, counterevidence: null, confidenceRationale: null, severityChangeConditions: null,
        codeLocations: null, finding: input.finding,
      })
      this.session.client.prepare(
        'INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, replay_spec_id, provenance, '
        + 'parent_finding_ids, verification_class, source_origins, verification_tier, fingerprint_hash, superseded_by_finding_id, '
        + 'counterevidence, confidence_rationale, severity_change_conditions, code_locations, status, severity, cwe, origin, triage_status, finding) '
        + 'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      )
        .run(
          encoded.id, encoded.run_id, encoded.asset_id, encoded.goal_revision, encoded.check_id, encoded.case_id, encoded.finding_kind,
          encoded.replay_spec_id, encoded.provenance, encoded.parent_finding_ids, encoded.verification_class, encoded.source_origins,
          encoded.verification_tier, encoded.fingerprint_hash, encoded.superseded_by_finding_id, encoded.counterevidence,
          encoded.confidence_rationale, encoded.severity_change_conditions, encoded.code_locations, encoded.status, encoded.severity,
          encoded.cwe, encoded.origin, encoded.triage_status, encoded.finding,
        )
      return encoded.canonical
    }, { behavior: 'immediate' })
  }
}
