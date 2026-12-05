/**
 * Pure row/read-model helpers shared by the store repositories: agent-script proof columns,
 * report labels, assessment assignment selection, fact-kind normalization, and spec summaries.
 */
import { resolve } from 'node:path'
import type { CheckCoverage, EvidenceSummary } from '../../domain.ts'
import { suppliedResponseLabel } from '../../report-summary.ts'
import { resolveSafetyConfig } from '../core/config/index.ts'
import type {
  AgentScriptProofRecord,
  Assignment,
  Fact,
  FactKind,
  ReplaySpecRow,
  Run,
} from './store-session-types.ts'

/** Columns written for an agent-script proof (kept in one place so accessors cannot drift). */
export function proofColumns(proof: AgentScriptProofRecord | null | undefined) {
  if (!proof) {
    return {
      proofKind: null,
      proofVerdict: null,
      proofRuntime: null,
      proofScriptSha256: null,
      proofArtifactId: null,
      proofReceipt: null,
    }
  }
  return {
    proofKind: 'agent_script' as const,
    proofVerdict: proof.verdict,
    proofRuntime: proof.runtime,
    proofScriptSha256: proof.scriptSha256,
    proofArtifactId: proof.artifactId ?? null,
    proofReceipt: proof.receipt ?? null,
  }
}

export function proofRecordOf(row: ReplaySpecRow): AgentScriptProofRecord | null {
  if (
    row.proofKind !== 'agent_script' ||
    !row.proofVerdict ||
    !row.proofRuntime ||
    !row.proofScriptSha256
  )
    return null
  return {
    replaySpecId: row.id,
    findingId: row.findingId,
    verdict: row.proofVerdict,
    runtime: row.proofRuntime,
    scriptSha256: row.proofScriptSha256,
    artifactId: row.proofArtifactId ?? null,
    receipt: row.proofReceipt ?? null,
    createdAt: row.createdAt,
  }
}

export const inventoryTitle = 'Supplied asset inventory'
export const reportAccessOperation = 'report-access:'

export function evidenceTitle(run: Run, kind: EvidenceSummary['kind'], title: string) {
  return run.sourceMode === 'prepared' &&
    kind === 'observation' &&
    title === 'Observed public response'
    ? suppliedResponseLabel
    : title
}

export const dataDirectory = () => resolve(resolveSafetyConfig().dataDir)

export function assessmentAssignments(
  assignments: readonly Assignment[],
  assetId: string,
  goalRevision: number,
) {
  const ordered = assignments
    .filter(worker => worker.assetId === assetId && worker.goalRevision === goalRevision)
    .sort((a, b) => b.scopeRevision - a.scopeRevision || b.createdAt - a.createdAt)
  const analysis = ordered.find(
    worker => worker.phase === 'threat_model' || worker.phase === 'investigation',
  )
  const verification = ordered.find(
    worker =>
      worker.phase === 'verification' &&
      worker.status !== 'canceled' &&
      worker.scopeRevision >= (analysis?.scopeRevision ?? 0),
  )
  return { analysis, verification }
}

export function inconclusiveReasons(checks: readonly CheckCoverage[]) {
  return new Set(checks.filter(check => check.status === 'inconclusive').map(check => check.reason))
}

export function normalizeFactKind(kind: FactKind): Fact['kind'] {
  if (kind === 'tech_fingerprint') return 'config'
  if (kind === 'cve_hypothesis') return 'note'
  if (kind === 'code_audit_suspect') return 'policy_gap'
  if (kind === 'persona_resource') return 'object_ref'
  return kind
}
