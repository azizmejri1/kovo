import { desc, eq, sql } from 'drizzle-orm'
import type { Finding } from '../../../domain.ts'
import { projectRunFindings, resolveSavedReportTriage } from '../../../findings-view.ts'
import type { FindingsViewInputRow, OperatorTriageOverlay } from '../../../findings-view.ts'
import {
  isConsolidatedHeaderPostureFinding,
  reportHighlights,
  reportPlanLabel,
} from '../../../report-summary.ts'
import { FindingCodec } from '../../core/dedup/finding-codec.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  brokerExchanges,
  facts,
  findings as findingsTable,
  replaySpecs,
  reports,
  retestRuns,
} from '../../storage/schema.ts'
import type { Store } from '../../store.ts'
import { selectUnverifiedLeads } from './leads-export.ts'

export type ReportExportRun = ReturnType<Store['run']>
export type ReportExportRow = typeof reports.$inferSelect
type RetestRow = typeof retestRuns.$inferSelect

/** Run-scoped rows a single Markdown report export reads, loaded once in a fixed order. */
export interface ReportExportContext {
  readonly storage: Store
  readonly run: ReportExportRun
  readonly report: ReportExportRow
  readonly secrets: readonly NamedSecret[]
  readonly body: ReportExportRow['body']
  readonly createdAt: number
  readonly approved: Set<string>
  readonly assignments: Map<string, ReturnType<Store['workerList']>[number]>
  readonly runFacts: Map<string, typeof facts.$inferSelect>
  readonly runSpecs: Map<string, typeof replaySpecs.$inferSelect>
  readonly runExchanges: Map<string, typeof brokerExchanges.$inferSelect>
  readonly runRetests: RetestRow[]
  readonly retestsByFinding: Map<string, RetestRow[]>
}

export function loadReportExportContext(
  storage: Store,
  run: ReportExportRun,
  report: ReportExportRow,
  secrets: readonly NamedSecret[],
): ReportExportContext {
  const { body, createdAt } = report
  const scope = new Map(body.scope.map(asset => [asset.origin, asset.id]))
  const approved = new Set(scope.keys())
  const assignments = new Map(storage.workerList(run.id).map(worker => [worker.id, worker]))
  const runFacts = new Map(
    storage.db
      .select()
      .from(facts)
      .where(eq(facts.runId, run.id))
      .all()
      .map(f => [f.id, f]),
  )
  const runSpecs = new Map(
    storage.db
      .select()
      .from(replaySpecs)
      .where(eq(replaySpecs.runId, run.id))
      .all()
      .map(s => [s.id, s]),
  )
  const runExchanges = new Map(
    storage.db
      .select()
      .from(brokerExchanges)
      .where(eq(brokerExchanges.runId, run.id))
      .all()
      .map(e => [e.id, e]),
  )
  const runRetests = storage.db
    .select()
    .from(retestRuns)
    .where(eq(retestRuns.runId, run.id))
    .orderBy(desc(retestRuns.createdAt), desc(sql`rowid`))
    .all()
  const retestsByFinding = new Map<string, typeof runRetests>()
  for (const r of runRetests) {
    const arr = retestsByFinding.get(r.findingId) ?? []
    arr.push(r)
    retestsByFinding.set(r.findingId, arr)
  }
  return {
    storage,
    run,
    report,
    secrets,
    body,
    createdAt,
    approved,
    assignments,
    runFacts,
    runSpecs,
    runExchanges,
    runRetests,
    retestsByFinding,
  }
}

/** Hydrate saved report findings with live finding rows and split them into the report's display buckets. */
export function projectReportFindingsView(ctx: ReportExportContext) {
  const { storage, run, body, approved, runFacts } = ctx
  const findingRowsById = new Map(
    storage.db
      .select()
      .from(findingsTable)
      .where(eq(findingsTable.runId, run.id))
      .all()
      .map(row => [row.id, row]),
  )
  const hydratedFindings = body.findings.map(item => {
    const row = findingRowsById.get(item.id)
    const decoded = row ? FindingCodec.fromRow(row) : undefined
    return {
      ...item,
      verificationTier: item.verificationTier ?? row?.verificationTier ?? undefined,
      verificationStatus: decoded?.verificationStatus ?? row?.verificationClass ?? undefined,
      provenance: decoded?.provenance ?? row?.provenance ?? undefined,
      sourceOrigins: row?.sourceOrigins ?? undefined,
      assetId: row?.assetId ?? undefined,
      supersededByFindingId: item.supersededByFindingId ?? row?.supersededByFindingId ?? undefined,
      operatorTriage: resolveSavedReportTriage<OperatorTriageOverlay>(
        (item as { operatorTriage?: OperatorTriageOverlay | null }).operatorTriage,
        decoded?.operatorTriage,
      ),
    } as Finding & FindingsViewInputRow
  })
  const taintedFactIds =
    body.scopeRevision === run.scopeRevision
      ? [...runFacts.values()].filter(f => f.tainted).map(f => f.id)
      : []
  const provenanceAllowedOrigins = [...(run.authOrigins ?? []), ...(run.assetOrigins ?? [])]
  const projected = projectRunFindings(hydratedFindings, {
    approvedOrigins: approved,
    ...(provenanceAllowedOrigins.length ? { provenanceAllowedOrigins } : {}),
    ...(taintedFactIds.length ? { taintedFactIds } : {}),
  })
  const withEffectiveSeverity = (item: (typeof projected.confirmed)[number]): Finding =>
    item.effectiveSeverity === item.finding.severity
      ? item.finding
      : { ...item.finding, severity: item.effectiveSeverity }
  const confirmedFindings = projected.confirmed.map(withEffectiveSeverity)
  const staticVerifiedFindings = projected.advisories.map(withEffectiveSeverity)
  const unverifiedFindings = projected.unverified.map(withEffectiveSeverity)
  const findings = [...confirmedFindings, ...staticVerifiedFindings, ...unverifiedFindings]
  const { coverage, confirmed, staticVerified, chainConfirmed, priority } = reportHighlights(
    { ...body, findings: hydratedFindings },
    {
      ...(provenanceAllowedOrigins.length ? { provenanceAllowedOrigins } : {}),
      ...(taintedFactIds.length ? { taintedFactIds } : {}),
    },
  )
  const plan = reportPlanLabel(body.selectedChecks)
  const suppressedItems = projected.suppressed
  const confirmedProminent = confirmedFindings.filter(
    item => !isConsolidatedHeaderPostureFinding(item),
  )
  const staticAdvisoryProminent = staticVerifiedFindings.filter(
    item => !isConsolidatedHeaderPostureFinding(item),
  )
  // Unverified leads (non-dismissed) render only in the dedicated "Unverified Leads (Not Confirmed
  // Findings)" appendix; dismissed observations stay in "Other Observations".
  const unverifiedLeadItems = selectUnverifiedLeads(projected.unverified).filter(
    item => !isConsolidatedHeaderPostureFinding(item.finding),
  )
  const unverifiedProminent = unverifiedFindings.filter(
    item => !isConsolidatedHeaderPostureFinding(item) && item.status === 'dismissed',
  )
  const confirmedHeaderPosture = confirmedFindings.filter(item =>
    isConsolidatedHeaderPostureFinding(item),
  )
  const otherHeaderPosture = [...staticVerifiedFindings, ...unverifiedFindings].filter(item =>
    isConsolidatedHeaderPostureFinding(item),
  )
  const severityCounts = (['critical', 'high', 'medium', 'low', 'informational'] as const).flatMap(
    severity => {
      const count = projected.counts.byConfirmedSeverity[severity]
      return count ? [`- **${severity[0].toUpperCase() + severity.slice(1)}** ${count}`] : []
    },
  )
  const staticSeverityCounts = (
    ['critical', 'high', 'medium', 'low', 'informational'] as const
  ).flatMap(severity => {
    const count = staticVerifiedFindings.filter(item => item.severity === severity).length
    return count
      ? [`- **${severity[0].toUpperCase() + severity.slice(1)} (static verified)** ${count}`]
      : []
  })
  return {
    findings,
    confirmedFindings,
    staticVerifiedFindings,
    unverifiedFindings,
    coverage,
    confirmed,
    staticVerified,
    chainConfirmed,
    priority,
    plan,
    suppressedItems,
    confirmedProminent,
    staticAdvisoryProminent,
    unverifiedProminent,
    unverifiedLeadItems,
    confirmedHeaderPosture,
    otherHeaderPosture,
    severityCounts,
    staticSeverityCounts,
  }
}

export type ReportFindingsView = ReturnType<typeof projectReportFindingsView>
