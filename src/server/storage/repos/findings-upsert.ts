/**
 * Findings repository, layer 4 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * finding record writes — `updateProposedFinding`, chain-duplicate lookup, and `upsertFindingRecord`.
 */
import { and, eq } from 'drizzle-orm'
import type { CodeLocation, Finding, VerificationTier } from '../../../domain.ts'
import {
  chainFindingDedupKey,
  type FindingProvenance,
  type FindingVerificationClass,
} from '../../../report-summary.ts'
import {
  canonicalAliasOrigin,
  classifyRootViolationQuotientPair,
  extractCompositeChainDedupSignature,
  extractRowCompositeSignature,
  matchesSameClassCompositeDuplicateRow,
  matchesSameTerminalCrossClassCompositeRow,
  sortChainDuplicateRows,
  type CompositeChainDedupSignature,
  type OriginPolicy,
} from '../../core/dedup/composite-chain-dedup.ts'
import {
  FindingCodec,
  type RawFindingRow,
  type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { computeFindingFingerprint, isOriginWideCwe } from '../../core/dedup/finding-fingerprint.ts'
import * as tables from '../schema.ts'
import {
  assertConfirmedVerificationClass,
  verificationClassForFinding,
  type Run,
} from '../store-session.ts'
import { FindingsMutationsRepository, isConfirmedFloorFinding } from './findings-mutations.ts'

/** Statuses a merge may never implicitly move an existing `confirmed` row to (explicit demotion only). */
const IMPLICIT_CONFIRMED_DOWNGRADES: ReadonlySet<string> = new Set([
  'pending',
  'needs_review',
  'inconclusive',
  'static_verified',
])

/**
 * True when a write would silently downgrade a `confirmed` row. Upserts/merges are monotone; demoting a confirmed
 * claim goes only through the explicit, evented `finding.confirmation_conflict` mutation.
 */
export function isImplicitConfirmedDowngrade(
  existingStatus: Finding['status'] | undefined,
  incomingStatus: Finding['status'] | undefined,
): boolean {
  return existingStatus === 'confirmed' && IMPLICIT_CONFIRMED_DOWNGRADES.has(incomingStatus ?? '')
}

export abstract class FindingsUpsertRepository extends FindingsMutationsRepository {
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
    return this.session.transaction(
      () => {
        const existing = this.session.db
          .select()
          .from(tables.findings)
          .where(and(eq(tables.findings.runId, run.id), eq(tables.findings.id, findingId)))
          .get()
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

        const freshRun = this.session.db
          .select({ scopeRevision: tables.runs.scopeRevision })
          .from(tables.runs)
          .where(eq(tables.runs.id, run.id))
          .get()
        const currentScopeRevision = Math.max(
          run.scopeRevision,
          freshRun?.scopeRevision ?? run.scopeRevision,
        )

        const isExistingConfirmed = existing.finding.status === 'confirmed'
        const rawIncomingFinding: Partial<Finding> = patch.finding ? { ...patch.finding } : {}
        if (isImplicitConfirmedDowngrade(existing.finding.status, rawIncomingFinding.status)) {
          // Monotonicity: never implicitly downgrade a runtime-confirmed finding (static/pending/review/inconclusive).
          this.session.event(
            run.id,
            'finding.downgrade_blocked',
            `Kept confirmed status of "${existing.finding.title}" (${existing.id}); implicit downgrades are refused.`,
            { findingId: existing.id, refusedStatus: rawIncomingFinding.status },
          )
          delete rawIncomingFinding.status
        }
        const staysConfirmed =
          isExistingConfirmed &&
          (rawIncomingFinding.status === undefined || rawIncomingFinding.status === 'confirmed')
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
        const effectiveReplaySpecId =
          staysConfirmed && existing.replaySpecId
            ? existing.replaySpecId
            : (patch.replaySpecId ?? existing.replaySpecId)
        const mergedInput: Finding = {
            ...existing.finding,
            ...rawIncomingFinding,
            id: existing.id,
            ...(effectiveReplaySpecId !== undefined && effectiveReplaySpecId !== null
              ? { replaySpecId: effectiveReplaySpecId }
              : {}),
            ...(patch.verificationTier != null ? { verificationTier: patch.verificationTier } : {}),
            ...(!isExistingConfirmed && patch.fingerprintHash !== undefined
              ? { fingerprintHash: patch.fingerprintHash }
              : {}),
            ...(patch.supersededByFindingId !== undefined
              ? { supersededByFindingId: patch.supersededByFindingId }
              : {}),
            ...(patch.counterevidence !== undefined
              ? { counterevidence: patch.counterevidence }
              : {}),
            ...(patch.confidenceRationale !== undefined
              ? { confidenceRationale: patch.confidenceRationale }
              : {}),
            ...(patch.severityChangeConditions !== undefined
              ? { severityChangeConditions: patch.severityChangeConditions }
              : {}),
            ...(patch.codeLocations != null ? { codeLocations: patch.codeLocations } : {}),
            evidenceIds: [
              ...new Set([...existing.finding.evidenceIds, ...(patch.finding?.evidenceIds ?? [])]),
            ],
            exchangeIds: [
              ...new Set([
                ...(existing.finding.exchangeIds ?? []),
                ...(patch.finding?.exchangeIds ?? []),
              ]),
            ],
            chainFactIds: [
              ...new Set([
                ...(existing.finding.chainFactIds ?? []),
                ...(patch.finding?.chainFactIds ?? []),
              ]),
            ],
            scopeRevision: Math.max(existing.finding.scopeRevision, currentScopeRevision),
          }
        // An explicit `null` patch clears the stored value.
        if (patch.verificationTier === null) delete mergedInput.verificationTier
        if (patch.codeLocations === null) delete mergedInput.codeLocations
        const mergedFinding: Finding = this.preserveMergedSecondaryReceipts(
          run.id,
          mergedInput,
          [
            { finding: existing.finding, replaySpecId: existing.replaySpecId },
            {
              finding: { ...existing.finding, ...rawIncomingFinding } as Finding,
              replaySpecId: patch.replaySpecId ?? rawIncomingFinding.replaySpecId ?? null,
            },
          ],
        )

        const cleanOrigins = [
          ...new Set([
            ...existing.sourceOrigins,
            ...(patch.sourceOrigins ?? []),
            ...(mergedFinding.origin ? [mergedFinding.origin] : []),
          ]),
        ]

        const parentFindingIds =
          patch.parentFindingIds !== undefined
            ? patch.parentFindingIds
              ? [...new Set(patch.parentFindingIds)]
              : null
            : existing.parentFindingIds
        if (mergedFinding.status === 'confirmed') {
          if (
            mergedFinding.verificationTier === 'static_verified' ||
            mergedFinding.verificationTier === undefined
          ) {
            mergedFinding.verificationTier =
              existing.findingKind === 'baseline_check' ? 'baseline_confirmed' : 'runtime_confirmed'
          }
          if (
            existing.finding.status === 'static_verified' &&
            rawIncomingFinding.runtimeProofGap === undefined
          ) {
            mergedFinding.runtimeProofGap = null
          }
        }
        const verificationClass = verificationClassForFinding(
          mergedFinding,
          patch.verificationClass,
        )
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
          ...(existingOperatorTriage !== undefined
            ? { operatorTriage: existingOperatorTriage }
            : {}),
          provenance: existing.provenance,
          ...(parentFindingIds?.length ? { parentFindingIds } : {}),
          verificationStatus: verificationClass,
        } as Finding

        const nextVerificationTier =
          mergedFinding.status === 'confirmed'
            ? (mergedFinding.verificationTier ?? 'runtime_confirmed')
            : patch.verificationTier !== undefined
              ? patch.verificationTier
              : (mergedFinding.verificationTier ?? existing.verificationTier)
        const nextFingerprintHash =
          !isExistingConfirmed && patch.fingerprintHash !== undefined
            ? patch.fingerprintHash
            : (mergedFinding.fingerprintHash ?? existing.fingerprintHash)
        const nextSupersededBy =
          patch.supersededByFindingId !== undefined
            ? patch.supersededByFindingId
            : (mergedFinding.supersededByFindingId ?? existing.supersededByFindingId)
        const nextCounterevidence =
          patch.counterevidence !== undefined
            ? patch.counterevidence
            : (mergedFinding.counterevidence ?? existing.counterevidence)
        const nextConfidenceRationale =
          patch.confidenceRationale !== undefined
            ? patch.confidenceRationale
            : (mergedFinding.confidenceRationale ?? existing.confidenceRationale)
        const nextSeverityConditions =
          patch.severityChangeConditions !== undefined
            ? patch.severityChangeConditions
            : (mergedFinding.severityChangeConditions ?? existing.severityChangeConditions)
        const nextCodeLocations =
          patch.codeLocations !== undefined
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

        this.session.client
          .prepare(`
        UPDATE findings
        SET replay_spec_id = ?, source_origins = ?, verification_tier = ?, fingerprint_hash = ?,
            superseded_by_finding_id = ?, counterevidence = ?, confidence_rationale = ?,
            severity_change_conditions = ?, code_locations = ?, parent_finding_ids = ?,
            verification_class = ?, status = ?, severity = ?, cwe = ?, origin = ?,
            triage_status = ?, finding = ?
        WHERE id = ?
      `)
          .run(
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

        this.session.event(
          run.id,
          'finding.updated',
          `Updated finding "${mergedFinding.title}" (${mergedFinding.status}).`,
          {
            findingId: mergedFinding.id,
            status: encoded.status,
            severity: encoded.severity,
            verificationTier: encoded.verification_tier ?? null,
            verificationClass: encoded.verification_class,
          },
        )
        return encoded.canonical
      },
      { behavior: 'immediate' },
    )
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
      status?: Finding['status']
      severity?: Finding['severity'] // W2-P2 quotient collapses only a `confirmed` candidate onto a `confirmed` row
    },
    excludeId?: string,
    originPolicy: OriginPolicy = this.resolveRunOriginPolicy(runId), // P2 Fix 2a: transcript-witnessed proxy aliases (default: the run's broker_exchanges-witnessed policy)
  ) {
    const originWide = isOriginWideCwe(candidate.cwe, candidate.category)
    const legacyKey = chainFindingDedupKey(candidate)
    const candidateHash =
      candidate.fingerprintHash ??
      (candidate.endpoint
        ? computeFindingFingerprint({
            origin: canonicalAliasOrigin(candidate.origin, originPolicy),
            cwe: candidate.cwe ?? null,
            category: candidate.category ?? null,
            endpoint: candidate.endpoint,
            method: candidate.method ?? null,
            param: candidate.param ?? null,
            graphqlField: candidate.graphqlField ?? null,
          }).hash
        : null)
    const candidateOrigin = candidate.origin.trim().toLowerCase(),
      candidateCwe = (candidate.cwe ?? '').trim().toUpperCase()
    const candidateCompSig =
      candidate.compositeSignature ??
      extractCompositeChainDedupSignature({
        origin: candidate.origin,
        evidence: candidate.evidence ?? null,
      })
    const rows = this.session.db
      .select()
      .from(tables.findings)
      .where(
        and(
          eq(tables.findings.runId, runId),
          eq(tables.findings.goalRevision, goalRevision),
          eq(tables.findings.findingKind, 'multi_step_chain'),
        ),
      )
      .all()
    const rowCompSigById = new Map<string, CompositeChainDedupSignature | null>()
    const matches = rows.filter(row => {
      if (row.id === excludeId || row.supersededByFindingId || row.finding.supersededByFindingId)
        return false
      if (
        originWide &&
        row.finding.origin.trim().toLowerCase() === candidateOrigin &&
        (row.finding.cwe ?? '').trim().toUpperCase() === candidateCwe
      )
        return true
      const rowHash = row.fingerprintHash ?? row.finding.fingerprintHash ?? null
      if (candidateHash && rowHash && candidateHash === rowHash) return true
      // W2-P2 quotient (before the class gate): one host-anchored root edge, strict D2=B on the ROOT-HOP origin, collapses lateral terminals (blast-radius rollup on merge).
      if (
        candidate.status === 'confirmed' &&
        row.finding.status === 'confirmed' &&
        candidate.evidence?.compositeReceipt &&
        classifyRootViolationQuotientPair(candidate, row.finding, originPolicy) !== 'none'
      )
        return true
      // Fix 2: same-terminal compatible CWEs (e.g. integrity forgery onto economic logic), both real multi-hop
      const sameClass = Boolean(
          candidateCwe && (row.finding.cwe ?? '').trim().toUpperCase() === candidateCwe,
        ),
        crossClass =
          !sameClass &&
          Boolean(candidateCompSig && candidateCompSig.hopCount >= 2) &&
          matchesSameTerminalCrossClassCompositeRow(
            { origin: candidate.origin, cwe: candidateCwe },
            candidateCompSig,
            row,
            originPolicy,
          ).matched
      if (crossClass || (candidateHash && rowHash && !sameClass)) return crossClass
      if (candidateCompSig && candidateCompSig.hopCount >= 2 && sameClass) {
        const res = matchesSameClassCompositeDuplicateRow(
          candidate.origin,
          candidateCompSig,
          row,
          originPolicy,
        )
        rowCompSigById.set(row.id, res.rowSig)
        if (res.matched) return true
      }
      if (candidateHash && rowHash) return false
      return !candidateHash && !rowHash && chainFindingDedupKey(row.finding) === legacyKey
    })
    if (!matches.length) return undefined
    const order: Record<Finding['status'], number> = {
      confirmed: 0,
      static_verified: 1,
      needs_review: 2,
      pending: 3,
      inconclusive: 4,
      dismissed: 5,
    }
    return sortChainDuplicateRows(
      matches,
      order,
      r => rowCompSigById.get(r.id) ?? extractRowCompositeSignature(r),
    )[0]
  }

  /** Persist or update a baseline or OOB-confirmed finding through the repository boundary. */
  upsertFindingRecord(input: {
    runId: string
    assetId: string
    goalRevision: number
    findingId: string
    existingId?: string | null
    checkId: string
    caseId: string
    findingKind: 'baseline_check' | 'multi_step_chain'
    replaySpecId?: string | null
    sourceOrigins: string[]
    verificationTier: VerificationTier | null
    provenance?: FindingProvenance
    verificationClass: FindingVerificationClass
    finding: Finding
  }): TriagedFinding {
    this.assertTenantRun(input.runId)
    return this.session.transaction(
      () => {
        const provenance = input.provenance ?? 'agent_only'
        const verificationClass = verificationClassForFinding(
          input.finding,
          input.verificationClass,
        )
        assertConfirmedVerificationClass(input.finding.status, verificationClass)
        if (input.finding.status === 'confirmed') {
          this.assertConfirmationEvidence(input.runId, {
            findingId: input.findingId,
            replaySpecId: input.replaySpecId ?? null,
            verification: input.finding.verification,
            findingKind: input.findingKind,
            verificationTier: input.verificationTier,
            provenance,
            status: input.finding.status,
          })
        }
        if (input.existingId) {
          const priorRaw = this.session.client
            .prepare('SELECT * FROM findings WHERE run_id = ? AND id = ?')
            .get(input.runId, input.existingId) as RawFindingRow | undefined
          const prior = priorRaw ? FindingCodec.fromRow(priorRaw) : undefined
          if (prior && isImplicitConfirmedDowngrade(prior.status, input.finding.status)) {
            this.session.event(
              input.runId,
              'finding.downgrade_blocked',
              `Kept confirmed status of "${prior.title}" (${prior.id}); implicit downgrades are refused.`,
              { findingId: prior.id, refusedStatus: input.finding.status },
            )
            return prior
          }
          const encoded = FindingCodec.toUpdateColumns({
            finding: input.finding,
            verificationTier: input.verificationTier,
            verificationClass,
          })
          this.session.client
            .prepare(
              'UPDATE findings SET verification_tier = ?, verification_class = ?, status = ?, severity = ?, cwe = ?, origin = ?, triage_status = ?, finding = ? WHERE run_id = ? AND id = ?',
            )
            .run(
              encoded.verification_tier ?? null,
              encoded.verification_class,
              encoded.status,
              encoded.severity,
              encoded.cwe,
              encoded.origin,
              encoded.triage_status,
              encoded.finding,
              input.runId,
              input.existingId,
            )
          return encoded.canonical
        }
        const encoded = FindingCodec.toRow({
          id: input.findingId,
          runId: input.runId,
          assetId: input.assetId,
          goalRevision: input.goalRevision,
          checkId: input.checkId,
          caseId: input.caseId,
          findingKind: input.findingKind,
          replaySpecId: input.replaySpecId ?? null,
          provenance,
          parentFindingIds: null,
          verificationClass,
          sourceOrigins: input.sourceOrigins,
          verificationTier: input.verificationTier,
          fingerprintHash: null,
          supersededByFindingId: null,
          counterevidence: null,
          confidenceRationale: null,
          severityChangeConditions: null,
          codeLocations: null,
          finding: input.finding,
        })
        this.session.client
          .prepare(
            'INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, replay_spec_id, provenance, ' +
              'parent_finding_ids, verification_class, source_origins, verification_tier, fingerprint_hash, superseded_by_finding_id, ' +
              'counterevidence, confidence_rationale, severity_change_conditions, code_locations, status, severity, cwe, origin, triage_status, finding) ' +
              'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
          )
          .run(
            encoded.id,
            encoded.run_id,
            encoded.asset_id,
            encoded.goal_revision,
            encoded.check_id,
            encoded.case_id,
            encoded.finding_kind,
            encoded.replay_spec_id,
            encoded.provenance,
            encoded.parent_finding_ids,
            encoded.verification_class,
            encoded.source_origins,
            encoded.verification_tier,
            encoded.fingerprint_hash,
            encoded.superseded_by_finding_id,
            encoded.counterevidence,
            encoded.confidence_rationale,
            encoded.severity_change_conditions,
            encoded.code_locations,
            encoded.status,
            encoded.severity,
            encoded.cwe,
            encoded.origin,
            encoded.triage_status,
            encoded.finding,
          )
        return encoded.canonical
      },
      { behavior: 'immediate' },
    )
  }
}
