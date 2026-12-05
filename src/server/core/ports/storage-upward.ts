/**
 * Storage-facing primitives formerly owned by higher layers (Council 15 Phase 2B: zero upward
 * `storage -> *` edges). Hosted in `core` so `storage/**` and the `store.ts` facade depend only
 * downward, while the original owners re-export the SAME bindings (one authoritative path):
 *
 *  - Tier-3 approval audit vocabulary (`boundary/transport/approval-judge-types.ts` re-exports it;
 *    `storage/repos/runs.ts` persists it on approval rows).
 *  - Evidence review shapes and `checkCoverage` (`evidence-checks.ts` re-exports them; storage
 *    synthesizes untested coverage and restricts retained access verifications with them).
 *  - Persona credential-file cleanup for the data-directory custody layout
 *    (`boundary/custody/vault.ts` re-exports it; `ProjectsRepository.deleteProject` calls it after
 *    the cascade commits).
 */
import { unlinkSync } from 'node:fs'
import { join } from 'node:path'
import type { AssessmentCheckId, CheckCoverage, Finding } from '../../../domain.ts'

export type ApprovalDecisionKind = 'approve' | 'escalate_human' | 'deny'
export type ApprovalDecidedBy =
  | 'auto-review:rule'
  | 'auto-review:judge'
  | 'auto-review:policy'
  | 'auto-review:local-lab'
  | 'auto-review:environment'
  | 'auto-yolo'
  | 'operator'
export type ApprovalRiskLevel = 'low' | 'medium' | 'high'
export type ApprovalFailSafeReason =
  | 'judge_offline'
  | 'judge_unconfigured'
  | 'judge_provider_rate_limited'
  | 'judge_provider_quota'
  | 'judge_provider_auth'
  | 'judge_provider_server'
  | 'judge_provider_stall'
  | 'judge_provider_stream_drop'
  | 'judge_provider_context_overflow'
  | 'judge_invalid_response'
  | 'judge_provider_unavailable'

export type Baseline = { minimum: number } | { allowed: readonly string[] }
export type CheckValue = number | string | null
export type Comparison = { id: string; observed: CheckValue; baseline: Baseline }
export type FindingRule = {
  id: AssessmentCheckId
  title: string
  findingTitle: string
  severity: Finding['severity']
  impact: string
  remediation: string
  recheck: string
  category?: string
  cwe?: string
  verification?: string
}

export type EvidenceReview = {
  rule: FindingRule
  coverage: CheckCoverage
  comparison?: Comparison
}

function meetsBaseline({ observed, baseline }: Comparison) {
  if ('minimum' in baseline) return typeof observed === 'number' && observed >= baseline.minimum
  return typeof observed === 'string' && baseline.allowed.includes(observed)
}

export function checkCoverage(
  review: EvidenceReview,
  outcomes: ReadonlyMap<string, 'met' | 'gap'>,
): CheckCoverage {
  const { coverage, comparison } = review
  if (!comparison) return coverage
  const result = outcomes.get(comparison.id)
  if (!result || (result === 'met') !== meetsBaseline(comparison)) {
    return {
      ...coverage,
      reason: 'The worker did not return a valid comparison for this observation.',
    }
  }
  const baseline = review.rule.id === 'access-policy' ? 'supplied policy' : 'response baseline'
  return {
    ...coverage,
    status: result,
    reason:
      result === 'met'
        ? `The recorded value meets the ${baseline}.`
        : `The recorded value falls outside the ${baseline}.`,
  }
}

/**
 * Remove local 0600 persona credential & minted session files for one or more credential IDs.
 * Intended to run after a project-deletion transaction commits so credential files are never
 * orphaned on disk and a rolled-back transaction never loses credentials.
 */
export function deletePersonaCredentialFiles(
  dataDirectory: string,
  credentialIds: readonly string[],
): number {
  let removed = 0
  const credDir = join(dataDirectory, 'credentials')
  for (const credentialId of credentialIds) {
    if (!credentialId || credentialId.includes('..') || /[\\/\0]/.test(credentialId)) continue
    const basePath = join(credDir, credentialId)
    for (const candidate of [basePath, `${basePath}.session`, `${basePath}.headers`]) {
      try {
        unlinkSync(candidate)
        removed += 1
      } catch {
        // Already absent or unreadable; best-effort cleanup.
      }
    }
  }
  return removed
}
