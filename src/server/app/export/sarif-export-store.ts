/**
 * Store readers feeding `exportReportSarif`: hydrate report findings with persisted proof /
 * triage metadata, and project patch proposals + coverage entries into SARIF inputs.
 */
import { eq } from 'drizzle-orm'
import type { Finding } from '../../../domain.ts'
import { resolveSavedReportTriage, type OperatorTriageOverlay } from '../../../findings-view.ts'
import { FindingCodec } from '../../core/dedup/finding-codec.ts'
import { findings as findingsTable, replaySpecs } from '../../storage/schema.ts'
import type { Store } from '../../store.ts'
import type {
  SarifCoverageInput,
  SarifFindingInput,
  SarifPatchInput,
} from './sarif-export-types.ts'

export function hydrateFindingsForSarif(
  storage: Store,
  runId: string,
  baseFindings: readonly Finding[],
  specRows: ReadonlyArray<typeof replaySpecs.$inferSelect>,
): SarifFindingInput[] {
  const rowsById = new Map(
    storage.db
      .select()
      .from(findingsTable)
      .where(eq(findingsTable.runId, runId))
      .all()
      .map(row => [row.id, row]),
  )
  const specsById = new Map(specRows.map(s => [s.id, s]))
  const specsByFindingId = new Map(specRows.map(s => [s.findingId, s]))
  return baseFindings.map(f => {
    const row = rowsById.get(f.id)
    const decoded = row ? FindingCodec.fromRow(row) : undefined
    const specRow =
      ((f.replaySpecId ?? row?.replaySpecId)
        ? specsById.get((f.replaySpecId ?? row?.replaySpecId)!)
        : undefined) ?? specsByFindingId.get(f.id)
    const rawProof = specRow?.proofReceipt as Record<string, unknown> | null | undefined
    const hasCompositeReceipt = Boolean(
      rawProof &&
      (rawProof.compositeReceipt ||
        (Array.isArray(rawProof.hops) && typeof rawProof.chainId === 'string')),
    )
    const hasReceipt = Boolean(rawProof && 'receipt' in rawProof && rawProof.receipt)
    const hasOobBacking = Boolean(
      hasReceipt && (specRow?.proofReceipt?.receipt?.oobEventIds?.length ?? 0) > 0,
    )
    const replaySpecKind =
      specRow?.spec && typeof specRow.spec === 'object'
        ? String((specRow.spec as { kind?: unknown }).kind ?? '')
        : null
    return {
      ...f,
      verificationTier: f.verificationTier ?? row?.verificationTier ?? undefined,
      verificationStatus: decoded?.verificationStatus ?? row?.verificationClass ?? undefined,
      provenance: decoded?.provenance ?? row?.provenance ?? undefined,
      sourceOrigins: row?.sourceOrigins ?? undefined,
      assetId: row?.assetId ?? undefined,
      operatorTriage: resolveSavedReportTriage<OperatorTriageOverlay>(
        (f as { operatorTriage?: OperatorTriageOverlay | null }).operatorTriage,
        decoded?.operatorTriage,
      ),
      hasReceipt,
      hasCompositeReceipt,
      hasOobBacking,
      replaySpecKind,
      fingerprintHash: f.fingerprintHash ?? row?.fingerprintHash ?? undefined,
      supersededByFindingId: f.supersededByFindingId ?? row?.supersededByFindingId ?? undefined,
      counterevidence: f.counterevidence ?? row?.counterevidence ?? undefined,
      confidenceRationale: f.confidenceRationale ?? row?.confidenceRationale ?? undefined,
      severityChangeConditions:
        f.severityChangeConditions ?? row?.severityChangeConditions ?? undefined,
      codeLocations: f.codeLocations ?? row?.codeLocations ?? undefined,
    }
  })
}

export function readPatchProposalsFromStore(storage: Store, runId: string): SarifPatchInput[] {
  return storage.listPatchProposals(runId).map(row => ({
    id: row.id,
    findingId: row.findingId,
    repo: row.repo,
    status: row.status,
    callerCompatibility: row.callerCompatibility,
    diff: row.diff,
    codeLocations: row.codeLocations,
    reviewNotes: row.reviewNotes,
    dynamicRetestVerdict: row.dynamicRetestVerdict,
  }))
}

export function readCoverageEntriesFromStore(
  storage: Store,
  runId: string,
  goalRevision: number,
): SarifCoverageInput[] {
  return storage.listCoverageEntries(runId, goalRevision).map(row => ({
    origin: row.origin,
    category: row.category,
    status: row.status,
    summary: row.summary,
    enforcingControl: row.enforcingControl,
    proofGapReason: row.proofGapReason,
    linkedFindingId: row.linkedFindingId,
  }))
}
