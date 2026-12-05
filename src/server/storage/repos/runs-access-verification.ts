/**
 * Retained access-policy verification restriction for report assembly (moved down from the
 * app-layer `report-evidence.ts`, which imports these SAME schemas for report evidence
 * projection). `RunsRepository.writeReport` re-checks a saved verification receipt against its
 * access-policy source record here, so storage never imports the app layer.
 */
import { z } from 'zod'
import {
  accessCaseLabel,
  accessPolicySnapshot,
  maxAccessPolicyCases,
} from '../../../access-policy.ts'
import {
  assessmentCheckIds,
  assetOrigin,
  id,
  referrerPolicies,
  responseCheckIds,
} from '../../../domain.ts'
import { checkCoverage } from '../../core/ports/storage-upward.ts'
import { accessPolicyReviews } from '../store-session-check-rules.ts'

export const accessRecord = z.object({
  origin: assetOrigin,
  snapshot: accessPolicySnapshot.nullable(),
})
const interpreter = z.string().regex(/^just-bash \d+\.\d+\.\d+$/)
const receipt = z.object({
  inputEvidence: z.array(id).max(16),
  interpreter: interpreter.optional(),
  exitStatus: z.number().int().min(0).max(255).optional(),
})
const minimum = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER)
const values = z.enum([
  'absent',
  'unrecognized',
  'nosniff',
  'allow',
  'deny',
  ...referrerPolicies,
  'enforced',
  'report-only',
  'x-frame-options',
  'csp-frame-ancestors',
  'both',
  'generic',
  'technology',
  'restricted',
  'wildcard',
  'reflected-origin',
  'reflected-origin-with-credentials',
  'none',
  'internal-details',
  'stack-trace',
  'secure-httponly',
  'secure-only',
  'insecure',
])
const maxComparisons = maxAccessPolicyCases + responseCheckIds.length
const comparison = z.object({
  id: z
    .string()
    .refine(
      value =>
        responseCheckIds.some(cid => cid === value) ||
        (value.startsWith('access-policy:') &&
          accessCaseLabel.safeParse(value.slice('access-policy:'.length)).success),
    ),
  observed: z.union([minimum, values, z.null()]),
  baseline: z.union([
    z.object({ minimum }),
    z.object({ allowed: z.array(values).min(1).max(values.options.length) }),
  ]),
})
export const verification = receipt.extend({
  origin: assetOrigin,
  verifiedAt: z.iso.datetime().optional(),
  checks: z
    .array(
      z.object({
        id: z.enum(assessmentCheckIds),
        caseId: accessCaseLabel.optional(),
        status: z.enum(['met', 'gap', 'inconclusive', 'not-applicable']),
      }),
    )
    .max(maxComparisons),
  comparisons: z.array(comparison).max(maxComparisons),
})
export function parseEvidence(content: string): unknown {
  try {
    return JSON.parse(content)
  } catch {
    return undefined
  }
}

export function restrictAccessVerification(
  content: string,
  source: { id: string; content: string },
  origin: string,
) {
  const saved = verification.safeParse(parseEvidence(content))
  const access = accessRecord.safeParse(parseEvidence(source.content))
  if (
    !saved.success ||
    saved.data.origin !== origin ||
    !saved.data.inputEvidence.includes(source.id) ||
    !access.success ||
    access.data.origin !== origin ||
    (access.data.snapshot && access.data.snapshot.origin !== origin)
  )
    return

  const accessChecks = saved.data.checks.filter(check => check.id === 'access-policy')
  const savedChecks = new Map(accessChecks.map(check => [check.caseId, check.status]))
  const savedComparisons = new Map(saved.data.comparisons.map(item => [item.id, item]))
  if (
    savedChecks.size !== accessChecks.length ||
    savedComparisons.size !== saved.data.comparisons.length
  )
    return

  const reviews = accessPolicyReviews(access.data.snapshot ?? undefined).filter(review =>
    savedChecks.has(review.coverage.caseId),
  )
  const outcomes = new Map<string, 'met' | 'gap'>()
  const comparisons = reviews.flatMap(({ coverage, comparison: comp }) => {
    if (!comp || !('allowed' in comp.baseline)) return []
    const recorded = savedComparisons.get(comp.id)
    if (
      !recorded ||
      recorded.observed !== comp.observed ||
      !('allowed' in recorded.baseline) ||
      recorded.baseline.allowed.length !== 1 ||
      recorded.baseline.allowed[0] !== comp.baseline.allowed[0]
    )
      return []
    const outcome = savedChecks.get(coverage.caseId)
    if (saved.data.exitStatus === 0 && (outcome === 'met' || outcome === 'gap'))
      outcomes.set(recorded.id, outcome)
    return [recorded]
  })
  const checks = reviews.map(review => checkCoverage(review, outcomes))
  if (!checks.length) return
  return {
    recordedAt: access.data.snapshot?.recordedAt,
    receipt: {
      origin,
      inputEvidence: [source.id],
      checks,
      comparisons,
      interpreter: saved.data.interpreter,
      exitStatus: saved.data.exitStatus,
    },
  }
}
