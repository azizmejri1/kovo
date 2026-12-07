/**
 * BH24-01 — the single authoritative Gate-6 advisory band, triage-aware.
 *
 * A finding enters the High/Critical advisory queue only when it is runtime-confirmed, non-superseded, carries a
 * calibrated CVSS v3.1 score rating High or Critical (>= 7.0, `cvssV31Severity`), AND the operator's triage agrees:
 * `false_positive` / `accepted_risk` rows are suppressed (same rule as `src/findings-view.ts` and SARIF), and a
 * `severityOverride` below `high` drops the row out of the band. The effective band is `severityOverride ?? CVSS band`.
 */
import { normalizeFindingSeverityOverride } from '../../../findings-view.ts'
import { cvssV31Severity } from '../../../shared/cvss-v31.ts'

export interface Gate6AdvisoryBandInput {
  status: string
  cvssScore?: number | null
  supersededByFindingId?: string | null
  verificationStatus?: string | null
  operatorTriage?: { status?: string | null; severityOverride?: string | null } | null
}

/** Effective advisory band for a Gate-6 eligible finding, or `null` when the finding must not be advised. */
export function gate6AdvisoryBand(f: Gate6AdvisoryBandInput): 'high' | 'critical' | null {
  if (f.status !== 'confirmed' || f.supersededByFindingId) return null
  if (f.verificationStatus != null && f.verificationStatus !== 'runtime_confirmed') return null
  const triageStatus = f.operatorTriage?.status
  if (triageStatus === 'false_positive' || triageStatus === 'accepted_risk') return null
  if (typeof f.cvssScore !== 'number' || !Number.isFinite(f.cvssScore)) return null
  const cvssBand = cvssV31Severity(f.cvssScore)
  if (cvssBand !== 'high' && cvssBand !== 'critical') return null
  const override = normalizeFindingSeverityOverride(f.operatorTriage?.severityOverride)
  if (override == null) return cvssBand
  return override === 'high' || override === 'critical' ? override : null
}

/** Gate-6 advisory eligibility (`gate6AdvisoryBand(f) !== null`). Medium metadata bugs never enter the upstream queue. */
export function isGate6AdvisoryEligible(f: Gate6AdvisoryBandInput): boolean {
  return gate6AdvisoryBand(f) !== null
}
