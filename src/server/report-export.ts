import { and, eq } from 'drizzle-orm'
import type { ReportBody } from '../domain.ts'
import { buildCoverageGapReport } from './discovery/audit/coverage-gaps.ts'
import type { CoverageGapReport } from './discovery/audit/coverage-gaps.ts'
import type { CompositeProofReceipt } from './composite-receipt.ts'
import { personaSecrets, resolveRunPersonas } from './boundary/custody/vault.ts'
import {
  buildPortableCompositeReceiptRecord,
  exportRunReceiptBundle,
  extractStoreCompositeReceipts,
  isPortableCompositeReceiptRecord,
  loadRetestCompositeArtifacts,
  verifyProofReceiptBundle,
} from './receipt-export.ts'
import type {
  CompositeReceiptExportInput,
  PortableCompositeReceiptRecord,
} from './receipt-export.ts'
import { redact, redactZdr } from './redact.ts'
import type { NamedSecret } from './redact.ts'
import { reports } from './storage/schema.ts'
import { updateReportBody } from './storage/store-reports.ts'
import type { Store } from './store.ts'
import { appendCoverageAndEvidenceSections, appendRemediationSections } from './app/export/report-export-appendix.ts'
import { renderCompositeChainMarkdown } from './app/export/report-export-composite.ts'
import { loadReportExportContext, projectReportFindingsView } from './app/export/report-export-context.ts'
import { createReportEvidenceRegistry } from './app/export/report-export-evidence.ts'
import { filterCoverageGapsAsOfReport } from './app/export/report-export-gaps.ts'
import { appendReportFindingSections, buildReportHeaderLines } from './app/export/report-export-summary.ts'

// Facade: Markdown report rendering lives in `./app/export/report-export-*.ts`; this module keeps the public
// export surface plus the report-version snapshot and composite-normalization steps.

export { exportRunReceiptBundle, verifyProofReceiptBundle }

export type CompositeChainMarkdownInput =
  | PortableCompositeReceiptRecord
  | CompositeProofReceipt
  | CompositeReceiptExportInput

export interface FormatCompositeChainMarkdownOptions {
  secrets?: readonly NamedSecret[]
  zdr?: boolean
}

function normalizeCompositeForMarkdown(
  item: CompositeChainMarkdownInput,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): PortableCompositeReceiptRecord {
  if (isPortableCompositeReceiptRecord(item)) {
    return item
  }
  const input: CompositeReceiptExportInput = 'receipt' in item && 'hops' in item.receipt
    ? item
    : { receipt: item as CompositeProofReceipt }
  return buildPortableCompositeReceiptRecord(input, { secrets, zdr })
}

/**
 * Render multi-hop `CompositeProofReceipt` DAG chains cleanly in Markdown:
 * `Hop 1 -> Hop 2 -> ... -> Terminal Impact`, actor/surface per hop, causal edge binding kind,
 * Mode-A / Mode-B verification badge, and `patchBrokeHopId` when retested against a patch.
 */
export function formatCompositeChainMarkdown(
  receipts: readonly CompositeChainMarkdownInput[],
  options: FormatCompositeChainMarkdownOptions = {},
): string {
  if (!receipts.length) return ''
  const secrets = options.secrets ?? []
  const zdr = options.zdr === true

  return renderCompositeChainMarkdown(
    receipts.map(raw => normalizeCompositeForMarkdown(raw, secrets, zdr)),
    secrets,
    zdr,
  )
}

export interface ExportReportMarkdownOptions {
  zdr?: boolean
  tenantId?: string
  compositeReceipts?: readonly CompositeChainMarkdownInput[]
}

type ReportBodyWithGapSnapshot = ReportBody & {
  operationalCoverageGaps?: CoverageGapReport
}

/**
 * Snapshot operational coverage gaps and open proof gaps onto a saved report version so
 * version-N exports never drift when live run telemetry or gaps change later.
 */
export function snapshotReportCoverageGaps(
  storage: Store,
  runId: string,
  reportId: string,
  options: { approvedOrigins?: ReadonlySet<string>; secrets?: readonly NamedSecret[] } = {},
): CoverageGapReport {
  const run = storage.run(runId)
  const report = storage.db.select().from(reports).where(and(eq(reports.runId, run.id), eq(reports.id, reportId))).get()
  if (!report) throw new Error('Report version not found.')

  const body = report.body as ReportBodyWithGapSnapshot
  if (body.operationalCoverageGaps) {
    return body.operationalCoverageGaps
  }

  const approved = options.approvedOrigins ?? new Set(body.scope.map(asset => asset.origin))
  const secrets = options.secrets ?? (() => {
    try {
      return personaSecrets(resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds))
    } catch {
      return [] as NamedSecret[]
    }
  })()

  const liveReport = buildCoverageGapReport(storage, run.id, {
    approvedOrigins: approved,
    secrets,
    zdr: false,
    now: report.createdAt,
  })

  const snapshot = filterCoverageGapsAsOfReport(storage, run.id, report.createdAt, body, liveReport)

  const snapshottedOpenProofGaps = body.openProofGaps !== undefined
    ? body.openProofGaps
    : storage.listOpenProofGaps(run.id, body.goalRevision)
        .filter(g => approved.has(g.origin) && g.updatedAt <= report.createdAt && g.scopeRevision <= body.scopeRevision)
        .map(g => ({
          origin: g.origin,
          category: g.category,
          summary: g.summary,
          proofGapReason: g.proofGapReason || g.summary,
        }))

  const updatedBody: ReportBodyWithGapSnapshot = {
    ...body,
    operationalCoverageGaps: snapshot,
    openProofGaps: snapshottedOpenProofGaps,
  }
  updateReportBody(storage.db, report.id, updatedBody)
  return snapshot
}

export function exportReportMarkdown(
  storage: Store,
  runId: string,
  reportId: string,
  options: ExportReportMarkdownOptions = {},
) {
  const run = storage.run(runId)
  if (options.tenantId !== undefined) {
    storage.assertRunTenantAccess(run.id, options.tenantId)
  }
  const report = storage.db.select().from(reports).where(and(eq(reports.runId, run.id), eq(reports.id, reportId))).get()
  if (!report) throw new Error('Report version not found.')

  const secrets = (() => {
    try {
      return personaSecrets(resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds))
    } catch {
      return [] as NamedSecret[]
    }
  })()

  const ctx = loadReportExportContext(storage, run, report, secrets)
  const evidence = createReportEvidenceRegistry(ctx)
  const view = projectReportFindingsView(ctx)
  const { body, approved, runSpecs, runRetests } = ctx
  const { findings } = view

  // Snapshot operational & open proof gaps on the report row so version-N exports never drift.
  const operationalGaps = snapshotReportCoverageGaps(storage, run.id, report.id, {
    approvedOrigins: approved,
    secrets,
  })
  const refreshedReport = storage.db.select().from(reports).where(eq(reports.id, report.id)).get()
  const openProofGaps = ((refreshedReport?.body.openProofGaps ?? body.openProofGaps) ?? [])
    .filter(g => approved.has(g.origin))

  const patchProposals = body.patchProposals?.length
    ? body.patchProposals
    : storage.listPatchProposals(run.id).filter(p => findings.some(f => f.id === p.findingId))

  const lines = buildReportHeaderLines(ctx, view)
  appendReportFindingSections(lines, ctx, view, evidence)

  const findingsMetaById = new Map(findings.map(f => [f.id, { title: f.title, severity: f.severity, cwe: f.cwe ?? null }]))
  const activeFindingIds = new Set(findings.map(f => f.id))
  const retestArtifactsById = loadRetestCompositeArtifacts(storage, run.id, runRetests)
  const storeCompositeInputs = extractStoreCompositeReceipts([...runSpecs.values()], runRetests, findingsMetaById, retestArtifactsById)
    .filter(item => !item.findingId || activeFindingIds.has(item.findingId))
  const compositeByChain = new Map<string, PortableCompositeReceiptRecord>()
  const addCompositeIfInScope = (item: CompositeChainMarkdownInput) => {
    const normalized = normalizeCompositeForMarkdown(item, secrets, options.zdr === true)
    if (normalized.hops.some(h => !approved.has(h.origin))) return
    compositeByChain.set(normalized.chainId, normalized)
  }
  for (const item of storeCompositeInputs) addCompositeIfInScope(item)
  for (const item of options.compositeReceipts ?? []) addCompositeIfInScope(item)
  const compositeChains = [...compositeByChain.values()].sort((a, b) => a.chainId.localeCompare(b.chainId))
  if (compositeChains.length > 0) {
    lines.push(formatCompositeChainMarkdown(compositeChains, { secrets, zdr: options.zdr === true }))
  }

  const tailInputs = { patchProposals, openProofGaps, operationalGaps }
  appendRemediationSections(lines, ctx, view, tailInputs)
  appendCoverageAndEvidenceSections(lines, ctx, view, evidence, tailInputs)

  const rawContent = lines.join('\n')
  const content = options.zdr ? redactZdr(rawContent, secrets) : redact(rawContent, secrets)
  return { filename: `kovo-report-${run.id.slice(0, 8)}-v${report.version}.md`, content }
}
