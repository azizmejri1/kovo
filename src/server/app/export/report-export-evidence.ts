import { id as evidenceId } from '../../../domain.ts'
import type { EvidenceSummary } from '../../../domain.ts'
import { redact, redactHeaders, redactJsonValue } from '../../redact.ts'
import { isReportSource, projectReportEvidence } from '../../report-evidence.ts'
import type { ReportExportContext } from './report-export-context.ts'
import { evidenceLabels, linkTo } from './report-export-markdown.ts'
import type { Attachment } from './report-export-markdown.ts'

/** Numbered evidence appendix entries, assigned lazily in first-link order while the report renders. */
export interface ReportEvidenceRegistry {
  readonly attachments: Map<string, Attachment>
  evidenceLinks(origin: string, ids: string[], exchangeIds?: string[]): string
}

export function createReportEvidenceRegistry(ctx: ReportExportContext): ReportEvidenceRegistry {
  const { storage, run, secrets, body, createdAt, approved, assignments, runExchanges } = ctx
  const attachments = new Map<string, Attachment>()

  const STATIC_ANALYSIS_ORIGIN = 'https://static-analysis.invalid'
  const staticOriginAllowedKinds = new Set<EvidenceSummary['kind']>([
    'sast',
    'patch',
    'replay',
    'verification',
  ])

  function includeEvidence(origin: string, id: string, sourceOnly = false): Attachment | undefined {
    const key = 'ev:' + origin + ':' + id
    const existing = attachments.get(key)
    if (existing)
      return sourceOnly && (!existing.kind || !isReportSource(existing.kind)) ? undefined : existing
    const originAllowed = approved.has(origin) || origin === STATIC_ANALYSIS_ORIGIN
    const record = (() => {
      if (!originAllowed || !evidenceId.safeParse(id).success) return
      try {
        return storage.artifact(run.id, id)
      } catch {
        return
      }
    })()
    if (sourceOnly && record && !isReportSource(record.kind)) return

    const entry: Attachment = { number: attachments.size + 1, origin, kind: record?.kind }
    attachments.set(key, entry)
    if (!record || !evidenceLabels[record.kind]) return entry
    if (origin === STATIC_ANALYSIS_ORIGIN && !staticOriginAllowedKinds.has(record.kind))
      return entry
    const assignment = assignments.get(record.assignmentId)
    if (
      !assignment ||
      record.goalRevision !== body.goalRevision ||
      record.scopeRevision > body.scopeRevision ||
      record.createdAt > createdAt
    )
      return entry
    if (
      record.kind === 'observation' &&
      storage.brokerOrigins(assignment).some(host => !approved.has(host))
    )
      return entry

    const projected = projectReportEvidence(record.kind, record.content, origin, approved)
    if (!projected) return entry
    const sources = [...new Set(projected.sources ?? [])].map(source =>
      includeEvidence(origin, source, true),
    )
    entry.sources = sources.filter((source): source is Attachment => source !== undefined)
    if (sources.some(source => !source?.json)) return entry
    // Structural redaction: scrubbing serialized JSON text can corrupt it (a needle meeting JSON syntax).
    entry.json = JSON.stringify(
      redactJsonValue(
        {
          kind: record.kind,
          artifactId: record.id,
          assignmentId: assignment.id,
          origin,
          capturedAt: new Date(record.createdAt).toISOString(),
          scopeRevision: record.scopeRevision,
          goalRevision: record.goalRevision,
          ...(projected.sources ? { inputEvidence: [...new Set(projected.sources)] } : {}),
          ...projected.data,
        },
        secrets,
      ),
      null,
      2,
    )
    return entry
  }

  function includeExchange(exchangeId: string): Attachment | undefined {
    const key = 'ex:' + exchangeId
    const existing = attachments.get(key)
    if (existing) return existing
    const ex = runExchanges.get(exchangeId)
    if (!ex || ex.scopeRevision > body.scopeRevision || ex.createdAt > createdAt) return undefined
    const allOrigins = [ex.origin, ex.finalOrigin, ...ex.redirectOrigins]
    if (allOrigins.some(o => !approved.has(o))) return undefined
    const payload = JSON.stringify(
      redactJsonValue(
        {
          kind: 'exchange',
          exchangeId: ex.id,
          assignmentId: ex.assignmentId,
          origin: ex.origin,
          finalOrigin: ex.finalOrigin,
          redirectOrigins: ex.redirectOrigins,
          method: ex.method,
          pathAndQuery: redact(ex.pathAndQuery, secrets),
          personaHandle: ex.personaHandle,
          status: ex.status,
          mediaType: ex.mediaType,
          reqHeaders: redactHeaders(ex.reqHeaders, secrets),
          respHeaders: redactHeaders(ex.respHeaders, secrets),
          bodySha256: ex.bodySha256,
          // kovo-cap: render:redacted-body-preview-in-report-appendix
          bodyPreview: redact(ex.bodyPreview.slice(0, 2048), secrets),
          durationMs: ex.durationMs,
          capturedAt: new Date(ex.createdAt).toISOString(),
        },
        secrets,
      ),
      null,
      2,
    )
    const entry: Attachment = {
      number: attachments.size + 1,
      origin: ex.origin,
      kind: 'exchange',
      label: `Redacted HTTP exchange (${ex.method} ${ex.status})`,
      json: payload,
    }
    attachments.set(key, entry)
    return entry
  }

  function evidenceLinks(origin: string, ids: string[], exchangeIds: string[] = []) {
    const links: string[] = []
    for (const id of new Set(ids)) {
      const entry = includeEvidence(origin, id)
      if (entry) links.push(linkTo(entry))
    }
    for (const exId of new Set(exchangeIds)) {
      const entry = includeExchange(exId)
      if (entry) links.push(linkTo(entry))
    }
    return links.join(' · ')
  }

  return { attachments, evidenceLinks }
}
