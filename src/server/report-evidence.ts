import { z } from 'zod'
import { assetOrigin, id, preparedObservation } from '../domain.ts'
import type { EvidenceSummary } from '../domain.ts'
import { accessRecord, parseEvidence, verification } from './storage/repos/runs-access-verification.ts'
import type { ReplayVerdict, RetestVerdict } from './verify/replay/replay-verifier.ts'

const STATIC_ANALYSIS_ORIGIN = 'https://static-analysis.invalid'

export const REPORT_EVIDENCE_VERDICTS = [
  'confirmed',
  'static_verified',
  'dismissed',
  'inconclusive',
  'reproduced',
  'fixed',
] as const satisfies readonly (ReplayVerdict | RetestVerdict)[]

type _AssertAllReportVerdictsCovered =
  Exclude<ReplayVerdict | RetestVerdict, (typeof REPORT_EVIDENCE_VERDICTS)[number]> extends never ? true : never
const _allReportVerdictsCovered: _AssertAllReportVerdictsCovered = true
void _allReportVerdictsCovered

export const reportEvidenceVerdictSchema = z.enum(REPORT_EVIDENCE_VERDICTS)

export const responseCapture = z.object({
  observation: preparedObservation.extend({
    origin: assetOrigin,
    finalOrigin: assetOrigin,
    mediaType: z.union([preparedObservation.shape.mediaType, z.literal('unknown')]),
    source: z.enum(['public response', 'fixture response', 'supplied observation']),
  }).nullable(),
  reusedFrom: z.object({
    artifactId: id,
    capturedAt: z.iso.datetime(),
    scopeRevision: z.number().int().positive(),
  }).optional(),
})
const replayReceipt = z.object({
  replaySpecId: id.optional(),
  specSha256: z.string().optional(),
  kind: z.string().optional(),
  origin: assetOrigin.optional(),
  verdict: reportEvidenceVerdictSchema.optional(),
  outcome: z.object({
    confirmed: z.boolean(),
    controlPassed: z.boolean(),
    observed: z.string(),
    expected: z.string(),
    reason: z.string().optional(),
  }).optional(),
  exchangeIds: z.array(z.string()).optional(),
  sourceOrigins: z.array(assetOrigin).optional(),
}).passthrough()
const genericRecord = z.record(z.string(), z.unknown())

export function isReportSource(kind: EvidenceSummary['kind']) {
  return (
    kind === 'observation'
    || kind === 'access-policy'
    || kind === 'exchange'
    || kind === 'dns'
    || kind === 'tls'
    || kind === 'browser'
    || kind === 'sast'
    || kind === 'surface'
    || kind === 'patch'
    || kind === 'ws'
  )
}

function isOriginAllowedForEvidence(
  candidate: string,
  approved: ReadonlySet<string>,
  allowStaticOrigin: boolean,
): boolean {
  return approved.has(candidate) || (allowStaticOrigin && candidate === STATIC_ANALYSIS_ORIGIN)
}

export function projectReportEvidence(
  kind: EvidenceSummary['kind'],
  content: string,
  origin: string,
  approved: ReadonlySet<string>,
): { data: object; sources?: string[] } | undefined {
  const input = parseEvidence(content)
  switch (kind) {
    case 'observation': {
      const parsed = responseCapture.safeParse(input)
      if (!parsed.success) return
      const observed = parsed.data.observation
      if (observed && (observed.origin !== origin || !approved.has(observed.finalOrigin))) return
      const source = parsed.data.reusedFrom
      return { data: source ? { ...parsed.data, capturedAt: source.capturedAt } : parsed.data }
    }
    case 'access-policy': {
      const parsed = accessRecord.safeParse(input)
      if (!parsed.success || parsed.data.origin !== origin || (parsed.data.snapshot && parsed.data.snapshot.origin !== origin)) return
      return { data: parsed.data }
    }
    case 'verification': {
      const parsed = verification.safeParse(input)
      if (parsed.success) {
        const { inputEvidence, ...data } = parsed.data
        if (data.origin && data.origin !== origin) return
        return { data, sources: inputEvidence }
      }
      const replay = replayReceipt.safeParse(input)
      if (replay.success) {
        const allowStaticOrigin = replay.data.verdict === 'static_verified' || replay.data.kind === 'static_ast_proof'
        if (replay.data.origin && !isOriginAllowedForEvidence(replay.data.origin, approved, allowStaticOrigin)) return
        if (replay.data.sourceOrigins?.some(o => !isOriginAllowedForEvidence(o, approved, allowStaticOrigin))) return
        return { data: replay.data }
      }
      return
    }
    case 'replay': {
      const replay = replayReceipt.safeParse(input)
      if (!replay.success) return
      const allowStaticOrigin = replay.data.verdict === 'static_verified' || replay.data.kind === 'static_ast_proof'
      if (replay.data.origin && !isOriginAllowedForEvidence(replay.data.origin, approved, allowStaticOrigin)) return
      if (replay.data.sourceOrigins?.some(o => !isOriginAllowedForEvidence(o, approved, allowStaticOrigin))) return
      return { data: replay.data }
    }
    case 'analysis':
    case 'exchange':
    case 'dns':
    case 'tls':
    case 'browser':
    case 'threat-model':
    case 'digest':
    case 'sast':
    case 'surface':
    case 'patch':
    case 'ws': {
      const parsed = genericRecord.safeParse(input)
      if (!parsed.success) return
      const allowStaticOrigin = kind === 'sast' || kind === 'patch'
      const rawOrigin = typeof parsed.data.origin === 'string' ? parsed.data.origin : undefined
      if (rawOrigin && !isOriginAllowedForEvidence(rawOrigin, approved, allowStaticOrigin)) return
      const redirectOrigins = Array.isArray(parsed.data.redirectOrigins) ? parsed.data.redirectOrigins : []
      if (redirectOrigins.some(item => typeof item === 'string' && !approved.has(item))) return
      const inputEvidence = Array.isArray(parsed.data.inputEvidence)
        ? parsed.data.inputEvidence.filter((item): item is string => typeof item === 'string' && id.safeParse(item).success)
        : undefined
      return { data: parsed.data, ...(inputEvidence?.length ? { sources: inputEvidence } : {}) }
    }
    case 'inventory':
    case 'handoff': {
      // Internal run-orchestration records are intentionally excluded from exported report appendices.
      return undefined
    }
    default: {
      const _exhaustive: never = kind
      return _exhaustive
    }
  }
}
