/**
 * Run-detail and report projections for the `RunsRepository` facade (`./runs.ts`): `runDetail`
 * exchange columns, findings, and paging; and for `writeReport`, per-host coverage rows (with
 * independent access-verification retention across scope revisions), the approved-scope,
 * provenance-filtered finding set, OWASP coverage, and patch proposals. Reaches the repository
 * only through `RunsFacadeHost`.
 */
import { and, eq } from 'drizzle-orm'
import type {
  CheckCoverage,
  Finding,
  PatchProposalSummary,
  SelectedChecks,
} from '../../../domain.ts'
import { isActiveFinding, type FindingProvenanceFields } from '../../../report-summary.ts'
import { summarizeReportChainSteps } from '../../run-status.ts'
import * as tables from '../schema.ts'
import {
  assessmentAssignments,
  inconclusiveReasons,
  reportAccessOperation,
  untestedCoverage,
  untestedReason,
  type Assignment,
  type Evidence,
  resolvePageOffset,
  type Run,
  type RunDetailOptions,
} from '../store-session.ts'
import { restrictAccessVerification } from './runs-access-verification.ts'
import type { RunsFacadeHost } from './runs-host.ts'
import type { RunsRepository } from './runs.ts'

export type RetainedAccessVerification = NonNullable<ReturnType<typeof retainAccessVerification>>

type RunDetailSnapshot = ReturnType<RunsRepository['runDetail']>

function retainAccessVerification(
  host: RunsFacadeHost,
  run: Run,
  origin: string,
  worker: Assignment,
  source: Evidence,
  receipt: Evidence,
) {
  if (
    source.goalRevision !== run.goalRevision ||
    receipt.goalRevision !== run.goalRevision ||
    source.scopeRevision > receipt.scopeRevision ||
    receipt.scopeRevision > run.scopeRevision ||
    source.createdAt > receipt.createdAt
  )
    return
  const restricted = (() => {
    try {
      return restrictAccessVerification(
        host.findings.artifact(run.id, receipt.id).content,
        host.findings.artifact(run.id, source.id),
        origin,
      )
    } catch {
      return undefined
    }
  })()
  if (!restricted) return

  const operation = reportAccessOperation + run.scopeRevision
  const existing = host.findings.assignmentEvidence(worker.id, operation)
  const evidence =
    existing ??
    host.findings.addArtifact(
      run,
      worker,
      'verification',
      'Access policy verification',
      JSON.stringify(
        { ...restricted.receipt, verifiedAt: new Date(receipt.createdAt).toISOString() },
        null,
        2,
      ),
      operation,
    )
  if (!existing)
    host.session.event(
      run.id,
      'evidence.restricted',
      'Preserved the independent access verification for the current scope.',
      {
        assignmentId: worker.id,
        artifactId: evidence.id,
        sourceArtifactId: receipt.id,
        scopeRevision: run.scopeRevision,
      },
    )
  return {
    sourceId: source.id,
    receiptId: receipt.id,
    evidenceId: evidence.id,
    origin,
    checks: restricted.receipt.checks,
    recordedAt: restricted.recordedAt,
  }
}

/** Per-approved-host coverage rows of a report; pushes every unverified host onto `gaps`. */
/** Coverage access-evidence reference; `recordedAt` stays absent when unknown. */
function accessEvidenceRef(
  id: string,
  recordedAt: string | undefined,
): { id: string; recordedAt?: string } {
  return recordedAt !== undefined ? { id, recordedAt } : { id }
}

export function buildReportCoverage(
  host: RunsFacadeHost,
  run: Run,
  snapshot: RunDetailSnapshot,
  scope: Run['candidates'],
  selection: SelectedChecks | undefined,
  gaps: string[],
  provenanceAllowed: (origin: string) => boolean,
  retainedAccess: Map<string, RetainedAccessVerification>,
) {
  return scope.map(asset => {
    const { analysis, verification } = assessmentAssignments(
      snapshot.assignments,
      asset.id,
      run.goalRevision,
    )
    const analyzed = analysis?.status === 'complete' ? analysis : undefined
    const verified = verification?.status === 'complete' ? verification : undefined
    const done = verified ?? analyzed
    const evList = snapshot.evidence.filter(
      item =>
        (item.assignmentId === analyzed?.id || item.assignmentId === verified?.id) &&
        !item.operationId?.startsWith(reportAccessOperation),
    )
    const artifact = evList.findLast(
      item =>
        item.assignmentId === done?.id &&
        (verified
          ? item.kind === 'verification'
          : ['observation', 'access-policy'].includes(item.kind)),
    )
    const access = evList.findLast(
      item => item.assignmentId === analyzed?.id && item.kind === 'access-policy',
    )

    if (
      analyzed &&
      host.findings.brokerOrigins(analyzed).some(origin => !provenanceAllowed(origin))
    ) {
      const reason = 'A source in the recorded redirect chain is no longer approved.'
      const retained =
        verified?.inputAssignmentId === analyzed.id && access && artifact
          ? retainAccessVerification(host, run, asset.origin, verified, access, artifact)
          : undefined
      if (retained) retainedAccess.set(asset.id, retained)
      const checks: CheckCoverage[] = (verified?.checks ?? [])
        .filter(check => check.id !== 'access-policy' || !retained)
        .map(check => ({
          ...check,
          observed: null,
          status: check.status === 'untested' ? 'untested' : 'inconclusive',
          reason:
            check.status === 'untested'
              ? untestedReason
              : check.id === 'access-policy'
                ? 'The saved verification does not support a separate access policy result.'
                : reason,
        }))
      if (retained) checks.push(...retained.checks)
      if (selection) {
        for (const check of untestedCoverage(asset, selection)) {
          if (!checks.some(saved => saved.id === check.id && saved.caseId === check.caseId))
            checks.push(check)
        }
      }
      const status = 'Inconclusive. ' + reason
      gaps.push(asset.origin + ' · ' + status)
      for (const r of inconclusiveReasons(retained?.checks ?? []))
        gaps.push(asset.origin + ' · ' + r)
      return {
        origin: asset.origin,
        status: retained?.checks.some(check => check.status === 'met' || check.status === 'gap')
          ? 'Access policy reviewed. Response checks inconclusive.'
          : status,
        evidenceId: retained?.evidenceId ?? null,
        ...(retained
          ? { accessEvidence: accessEvidenceRef(retained.sourceId, retained.recordedAt) }
          : {}),
        ...(checks.length ? { checks } : {}),
      }
    }

    const derived = evList.findLast(
      item => item.assignmentId === analyzed?.id && item.kind === 'analysis',
    )
    const status =
      verified?.outcome ??
      (analyzed ? 'Analysis complete. Verification pending.' : 'Pending review')
    const checks = verified ? verified.checks : selection && untestedCoverage(asset, selection)
    if (!verified || !artifact) {
      gaps.push(asset.origin + ' · ' + status)
    } else if (verified.checks) {
      for (const r of inconclusiveReasons(verified.checks)) gaps.push(asset.origin + ' · ' + r)
    } else if (status.startsWith('Inconclusive')) {
      gaps.push(asset.origin + ' · ' + status)
    }
    return {
      origin: asset.origin,
      status,
      evidenceId: artifact?.id ?? null,
      ...(derived ? { analysisEvidenceId: derived.id } : {}),
      ...(access
        ? { accessEvidence: accessEvidenceRef(access.id, asset.accessPolicy?.recordedAt) }
        : {}),
      ...(checks ? { checks } : {}),
    }
  })
}

/** Current-goal findings restricted to approved scope, allowed provenance, and live evidence. */
export function selectReportFindings(
  host: RunsFacadeHost,
  run: Run,
  approvedOrigins: ReadonlySet<string>,
  provenanceAllowed: (origin: string) => boolean,
  taintedFactIds: ReadonlySet<string>,
  currentEvidence: ReadonlySet<string>,
  retainedAccess: ReadonlyMap<string, RetainedAccessVerification>,
) {
  return host.session.db
    .select()
    .from(tables.findings)
    .where(
      and(eq(tables.findings.runId, run.id), eq(tables.findings.goalRevision, run.goalRevision)),
    )
    .all()
    .flatMap(row => {
      const { assetId, checkId, caseId, findingKind, sourceOrigins, replaySpecId } = row
      // Row columns win over the embedded finding; a field absent on both sides stays absent.
      const verificationTier = row.verificationTier ?? row.finding.verificationTier
      const fingerprintHash = row.fingerprintHash ?? row.finding.fingerprintHash
      const supersededByFindingId = row.supersededByFindingId ?? row.finding.supersededByFindingId
      const counterevidence = row.counterevidence ?? row.finding.counterevidence
      const confidenceRationale = row.confidenceRationale ?? row.finding.confidenceRationale
      const severityChangeConditions =
        row.severityChangeConditions ?? row.finding.severityChangeConditions
      const finding: Finding & FindingProvenanceFields = {
        ...row.finding,
        ...(verificationTier !== undefined ? { verificationTier } : {}),
        ...(fingerprintHash !== undefined ? { fingerprintHash } : {}),
        ...(supersededByFindingId !== undefined ? { supersededByFindingId } : {}),
        ...(counterevidence !== undefined ? { counterevidence } : {}),
        ...(confidenceRationale !== undefined ? { confidenceRationale } : {}),
        ...(severityChangeConditions !== undefined ? { severityChangeConditions } : {}),
        ...(row.codeLocations?.length
          ? { codeLocations: row.codeLocations }
          : row.finding.codeLocations?.length
            ? { codeLocations: row.finding.codeLocations }
            : {}),
        provenance: row.provenance,
        ...(row.parentFindingIds?.length ? { parentFindingIds: row.parentFindingIds } : {}),
        verificationStatus: row.verificationClass,
      }
      if (!isActiveFinding(finding)) return []
      const isStaticVerified =
        finding.status === 'static_verified' || finding.verificationTier === 'static_verified'
      if (!isStaticVerified) {
        if (!run.approved.includes(assetId) || !approvedOrigins.has(finding.origin)) return []
        if (sourceOrigins.some(o => !provenanceAllowed(o))) return []
      } else {
        // Static-verified findings may reference approved origins or synthetic 'https://static-analysis.invalid'
        const nonSynthetic = sourceOrigins.filter(o => o !== 'https://static-analysis.invalid')
        if (nonSynthetic.some(o => !provenanceAllowed(o))) return []
      }
      if (finding.chainFactIds?.some(fid => taintedFactIds.has(fid))) return []
      if (!finding.evidenceIds.length && !finding.exchangeIds?.length) return []
      if (findingKind === 'multi_step_chain') {
        const chainSpecId = replaySpecId ?? finding.replaySpecId
        return [
          {
            ...finding,
            findingKind,
            ...(chainSpecId !== undefined ? { replaySpecId: chainSpecId } : {}),
          },
        ]
      }
      if (finding.evidenceIds.every(eid => currentEvidence.has(eid))) return [finding]
      const retained = retainedAccess.get(assetId)
      const check = finding.check
      if (
        !retained ||
        checkId !== 'access-policy' ||
        finding.status !== 'confirmed' ||
        finding.origin !== retained.origin ||
        check?.id !== 'access-policy' ||
        check.caseId !== caseId ||
        finding.evidenceIds.length !== 2 ||
        !finding.evidenceIds.includes(retained.sourceId) ||
        !finding.evidenceIds.includes(retained.receiptId)
      )
        return []
      const verified = retained.checks.find(item => item.caseId === caseId && item.status === 'gap')
      if (!verified || verified.observed !== check.observed || verified.expected !== check.expected)
        return []
      return [{ ...finding, evidenceIds: [retained.sourceId, retained.evidenceId] }]
    })
}

/** Chain-step report metrics of the current goal revision; pushes untested / revoked-step gaps. */
export function reportChainStepMetrics(snapshot: RunDetailSnapshot, run: Run, gaps: string[]) {
  const currentSteps = snapshot.chainSteps.filter(s => s.goalRevision === run.goalRevision)
  const stepMetrics = summarizeReportChainSteps(currentSteps)
  const chainStepsCompleted = stepMetrics.completed
  const chainStepsUntested = stepMetrics.untested
  if (chainStepsUntested > 0) {
    gaps.push(
      `${chainStepsUntested} planned investigation ${chainStepsUntested === 1 ? 'step remained' : 'steps remained'} untested when this report was saved.`,
    )
  }
  if (stepMetrics.tainted > 0) {
    gaps.push(
      `${stepMetrics.tainted} chain ${stepMetrics.tainted === 1 ? 'step was' : 'steps were'} omitted due to mid-run scope revocation.`,
    )
  }
  return { chainStepsCompleted, chainStepsUntested }
}

/** OWASP coverage rows of the current goal revision on approved origins. */
export function reportOwaspCoverage(
  snapshot: RunDetailSnapshot,
  run: Run,
  approvedOrigins: ReadonlySet<string>,
) {
  return snapshot.coverageEntries
    .filter(c => c.goalRevision === run.goalRevision && approvedOrigins.has(c.origin))
    .map(c => ({
      origin: c.origin,
      category: c.category,
      status: c.status,
      summary: c.summary,
      ...(c.enforcingControl ? { enforcingControl: c.enforcingControl } : {}),
      ...(c.proofGapReason ? { proofGapReason: c.proofGapReason } : {}),
      ...(c.linkedFindingId ? { linkedFindingId: c.linkedFindingId } : {}),
    }))
}

/** Patch proposals of the findings a report includes. */
export function reportPatchProposals(
  snapshot: RunDetailSnapshot,
  finalFindings: readonly { id: string }[],
) {
  const includedFindingIds = new Set(finalFindings.map(f => f.id))
  const patchProposals: PatchProposalSummary[] = snapshot.patchProposals
    .filter(p => includedFindingIds.has(p.findingId))
    .map(p => ({
      id: p.id,
      findingId: p.findingId,
      repo: p.repo,
      status: p.status,
      callerCompatibility: p.callerCompatibility,
      diff: p.diff,
      codeLocations: p.codeLocations,
      reviewNotes: p.reviewNotes,
      dynamicRetestVerdict: p.dynamicRetestVerdict,
      createdAt: p.createdAt,
      updatedAt: p.updatedAt,
    }))
  return patchProposals
}

/** `runDetail` exchange summary columns (never the full stored body). */
export function runDetailExchangeColumns() {
  return {
    id: tables.brokerExchanges.id,
    assignmentId: tables.brokerExchanges.assignmentId,
    scopeRevision: tables.brokerExchanges.scopeRevision,
    origin: tables.brokerExchanges.origin,
    finalOrigin: tables.brokerExchanges.finalOrigin,
    redirectOrigins: tables.brokerExchanges.redirectOrigins,
    method: tables.brokerExchanges.method,
    pathAndQuery: tables.brokerExchanges.pathAndQuery,
    personaHandle: tables.brokerExchanges.personaHandle,
    status: tables.brokerExchanges.status,
    mediaType: tables.brokerExchanges.mediaType,
    bodyPreview: tables.brokerExchanges.bodyPreview,
    bodyArtifactId: tables.brokerExchanges.bodyArtifactId,
    bodySha256: tables.brokerExchanges.bodySha256,
    durationMs: tables.brokerExchanges.durationMs,
    createdAt: tables.brokerExchanges.createdAt,
  }
}

/** `runDetail` paging envelope: exact per-table totals (unless opted out) plus the page window. */
export function runDetailPaging(host: RunsFacadeHost, runId: string, options?: RunDetailOptions) {
  return options
    ? {
        ...(options.includeTotals === false
          ? {}
          : {
              totals: {
                evidence: host.session.countRunRows('evidence', runId),
                facts: host.session.countRunRows('facts', runId),
                exchanges: host.session.countRunRows('broker_exchanges', runId),
                endpoints: host.session.countRunRows('endpoints', runId),
                endpointParams: host.session.countRunRows('endpoint_params', runId),
                messages: host.session.countRunRows('messages', runId),
                boardMessages: host.session.countRunRows('board_messages', runId),
              },
            }),
        limit: options.limit,
        offset: resolvePageOffset(options.offset),
      }
    : undefined
}

/** Run-detail finding: DB-authoritative scope/provenance columns ride along for UI ↔ export parity. */
export type RunDetailFinding = Finding &
  FindingProvenanceFields & { sourceOrigins: string[]; assetId: string; goalRevision: number }

/** `runDetail` findings: the DB row is authoritative for kind, replay spec, tier, and v6 provenance. */
export function runDetailFindings(
  findingsRows: readonly (typeof tables.findings.$inferSelect)[],
): RunDetailFinding[] {
  return findingsRows.map(
    row =>
      ({
        ...row.finding,
        findingKind: row.findingKind,
        replaySpecId: row.replaySpecId ?? row.finding.replaySpecId,
        verificationTier: row.verificationTier ?? row.finding.verificationTier,
        fingerprintHash: row.fingerprintHash ?? row.finding.fingerprintHash,
        supersededByFindingId: row.supersededByFindingId ?? row.finding.supersededByFindingId,
        counterevidence: row.counterevidence ?? row.finding.counterevidence,
        confidenceRationale: row.confidenceRationale ?? row.finding.confidenceRationale,
        severityChangeConditions:
          row.severityChangeConditions ?? row.finding.severityChangeConditions,
        ...(row.codeLocations?.length
          ? { codeLocations: row.codeLocations }
          : row.finding.codeLocations?.length
            ? { codeLocations: row.finding.codeLocations }
            : {}),
        // The DB row is authoritative for the v6 provenance/verification contract.
        provenance: row.provenance,
        ...(row.parentFindingIds?.length ? { parentFindingIds: row.parentFindingIds } : {}),
        verificationStatus: row.verificationClass,
        // BH1-07/08: scope + goal-revision columns so the UI projects exactly like the exports.
        sourceOrigins: row.sourceOrigins,
        assetId: row.assetId,
        goalRevision: row.goalRevision,
      }) as RunDetailFinding,
  )
}
