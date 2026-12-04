import { publicResponseCheckIds } from '../domain.ts'
import type { AssessmentCheckId, Candidate } from '../domain.ts'

export function availableReviewChecks(assets: Candidate[], sourceMode: 'prepared' | 'public'): readonly AssessmentCheckId[] {
  const response: AssessmentCheckId[] = sourceMode === 'public' ? [...publicResponseCheckIds] : [
    ...publicResponseCheckIds,
    ...(assets.some(asset => asset.prepared?.corsPolicy !== undefined) ? ['cors-policy' as const] : []),
    ...(assets.some(asset => asset.prepared?.errorExposure !== undefined) ? ['error-exposure' as const] : []),
    ...(assets.some(asset => asset.prepared?.sessionCookiePolicy !== undefined) ? ['session-cookie' as const] : []),
  ]
  return assets.some(asset => asset.accessPolicy) ? [...response, 'access-policy'] : response
}
