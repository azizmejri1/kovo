import type { Finding } from '../../../domain.ts'
import { capabilityTierLabel, reportEvidenceSource } from '../../../report-summary.ts'
import type { ReportExportContext, ReportFindingsView } from './report-export-context.ts'
import type { ReportEvidenceRegistry } from './report-export-evidence.ts'
import { appendFindingMarkdown } from './report-export-finding.ts'
import { buildUnverifiedLeadsAppendix } from './leads-export.ts'
import { inline } from './report-export-markdown.ts'

/** Title block, executive summary, Fix first, approved scope, and threat-model prioritization. */
export function buildReportHeaderLines(
  ctx: ReportExportContext,
  view: ReportFindingsView,
): string[] {
  const { run, report, secrets, body, createdAt, approved } = ctx
  const { coverage, confirmed, staticVerified, chainConfirmed, priority, plan } = view
  const { confirmedFindings, staticVerifiedFindings, severityCounts, staticSeverityCounts } = view
  const lines = [
    `# Kovo v3 ${report.partial ? 'partial' : 'complete'} report`,
    '',
    `**${confirmed} runtime/baseline confirmed ${confirmed === 1 ? 'finding' : 'findings'}**` +
      `${chainConfirmed ? ` (${chainConfirmed} multi-step ${chainConfirmed === 1 ? 'chain' : 'chains'})` : ''}` +
      `${staticVerified ? ` · **${staticVerified} static-verified ${staticVerified === 1 ? 'finding' : 'findings'}**` : ''}`,
    '',
    ...(coverage ? [inline(coverage, secrets), ''] : []),
    `- **Run** ${run.id}`,
    `- **Report version** ${report.version}`,
    `- **Saved** ${new Date(createdAt).toISOString()}`,
    `- **Goal** ${inline(body.goal, secrets)}`,
    `- **Capability tier** ${inline(capabilityTierLabel(body.capabilityTier), secrets)}`,
    `- **Scope revision** ${body.scopeRevision} · **Goal revision** ${body.goalRevision}`,
    `- **Evidence source** ${inline(reportEvidenceSource(run.sourceMode, body.selectedChecks), secrets)}`,
    ...(plan ? ['- ' + inline(plan, secrets)] : []),
    ...(body.metrics
      ? [
          `- **Execution metrics** ${body.metrics.turnsUsed} turns · ${body.metrics.requestsUsed} brokered requests · ${body.metrics.factsRecorded} facts` +
            ` · ${body.metrics.chainStepsCompleted} chain steps completed (${body.metrics.chainStepsUntested} untested) · $${body.metrics.spentUsd.toFixed(2)} USD`,
        ]
      : []),
    '',
    '## Executive summary',
    '',
    ...(confirmedFindings.length || staticVerifiedFindings.length
      ? [
          ...(confirmedFindings.length
            ? [
                `${confirmedFindings.length} evidence-backed ${confirmedFindings.length === 1 ? 'finding was' : 'findings were'} confirmed within the approved scope via Zero-LLM deterministic verification. ` +
                  `${severityCounts.length ? 'The confirmed severity distribution is listed below.' : ''}`,
                '',
                ...severityCounts,
                '',
              ]
            : []),
          ...(staticVerifiedFindings.length
            ? [
                `${staticVerifiedFindings.length} additional white-box ${staticVerifiedFindings.length === 1 ? 'finding was' : 'findings were'} verified statically via deterministic offline AST/SAST re-execution (\`static_verified\` tier — distinct from runtime confirmation).`,
                '',
                ...staticSeverityCounts,
                '',
              ]
            : []),
        ]
      : [
          'No evidence-backed security gap was confirmed in the completed checks. This does not mean the approved assets are free of vulnerabilities.',
          '',
        ]),
    ...(priority
      ? [
          '## Fix first',
          '',
          ...(priority.finding
            ? [
                `**${inline(priority.label, secrets)}** · ${inline(priority.finding.origin, secrets)}`,
                '',
                inline(priority.finding.remediation, secrets),
              ]
            : [inline(priority.label, secrets), '', '[Findings](#findings)']),
        ]
      : []),
    '',
    '## Approved scope',
    '',
    ...(approved.size
      ? [...approved].map(origin => '- ' + inline(origin, secrets))
      : ['No approved hosts.']),
    '',
  ]

  if (body.threatModel?.length) {
    lines.push(
      '## Threat model prioritization',
      '',
      '| Host | Risk tier | Surface tags | Rationale |',
      '| :--- | :--- | :--- | :--- |',
    )
    for (const entry of body.threatModel.filter(e => approved.has(e.origin))) {
      lines.push(
        `| ${inline(entry.origin, secrets)} | **${inline(entry.riskTier, secrets)}** | ${inline(entry.surfaceTags.join(', ') || 'general', secrets)} | ${inline(entry.rationale, secrets)} |`,
      )
    }
    lines.push('')
  }
  return lines
}

/** Findings, header-posture tables, static-verified advisories, unverified leads, and suppressed triage items. */
export function appendReportFindingSections(
  lines: string[],
  ctx: ReportExportContext,
  view: ReportFindingsView,
  evidence: ReportEvidenceRegistry,
) {
  const { secrets } = ctx
  const { evidenceLinks } = evidence
  const { findings, confirmedProminent, confirmedHeaderPosture, staticAdvisoryProminent } = view
  const { unverifiedProminent, unverifiedLeadItems, otherHeaderPosture, suppressedItems } = view
  lines.push('## Findings', '')
  if (!findings.length) {
    lines.push('No findings recorded.', '')
  } else if (!confirmedProminent.length && !confirmedHeaderPosture.length) {
    if (staticAdvisoryProminent.length) {
      lines.push(
        'No runtime-confirmed findings were recorded. Static-verified advisories are listed separately below.',
        '',
      )
    } else if (!otherHeaderPosture.length) {
      lines.push(
        'No runtime-confirmed findings were recorded. Unverified leads (not confirmed findings) are listed separately below.',
        '',
      )
    } else {
      lines.push(
        'No Medium, High, Critical, or non-header findings were recorded. Baseline HTTP security header posture is summarized below.',
        '',
      )
    }
  } else if (!confirmedProminent.length && confirmedHeaderPosture.length) {
    lines.push(
      'No Medium, High, Critical, or non-header findings were recorded. Baseline HTTP security header posture is summarized below.',
      '',
    )
  }
  for (const finding of confirmedProminent) {
    appendFindingMarkdown(lines, finding, ctx, evidence)
  }

  const renderHeaderPostureTable = (items: Finding[]) => {
    lines.push(
      '### HTTP Security Header Posture (Baseline Hygiene)',
      '',
      'Repetitive per-origin missing-header baseline checks (CSP, frame protection, `X-Content-Type-Options`, `Referrer-Policy`, and `Server` disclosure) are consolidated below:',
      '',
      '| Host | Severity | Status | Summary | Evidence |',
      '| :--- | :--- | :--- | :--- | :--- |',
    )
    for (const posture of items) {
      const links = evidenceLinks(posture.origin, posture.evidenceIds, posture.exchangeIds ?? [])
      lines.push(
        `| ${inline(posture.origin, secrets)} | ${inline(posture.severity, secrets)} | ${inline(posture.status, secrets)} | ${inline(posture.reason, secrets)} | ${links || '—'} |`,
      )
    }
    lines.push('')
  }

  if (confirmedHeaderPosture.length) {
    renderHeaderPostureTable(confirmedHeaderPosture)
  }

  if (staticAdvisoryProminent.length) {
    lines.push(
      '## Static-Verified Advisories',
      '',
      'The following items were verified deterministically via offline static AST/SAST analysis (`static_verified` tier) and are strictly separated from runtime-confirmed findings.',
      '',
    )
    for (const finding of staticAdvisoryProminent) {
      appendFindingMarkdown(lines, finding, ctx, evidence)
    }
  }

  const storedLeads = ctx.storage.listVerificationLeadsForRun(ctx.run.id)
  lines.push(...buildUnverifiedLeadsAppendix(unverifiedLeadItems, secrets, false, storedLeads))

  if (unverifiedProminent.length || otherHeaderPosture.length) {
    lines.push(
      '## Other Observations (Not Confirmed Findings)',
      '',
      'Dismissed observations and non-confirmed header posture retained for audit completeness (not confirmed findings).',
      '',
    )
    for (const finding of unverifiedProminent) {
      appendFindingMarkdown(lines, finding, ctx, evidence)
    }
    if (otherHeaderPosture.length) {
      renderHeaderPostureTable(otherHeaderPosture)
    }
  }

  if (suppressedItems.length) {
    lines.push(
      '## Suppressed Findings (Operator Triage)',
      '',
      'Findings marked `false_positive` or `accepted_risk` by operator triage are excluded from confirmed counts, Fix first, and remediation priority:',
      '',
    )
    for (const item of suppressedItems) {
      const f = item.finding
      const note = f.operatorTriage?.notes?.trim()
      lines.push(
        `- **${inline(f.title, secrets)}** (${inline(f.origin, secrets)}) · **Triage** \`${item.suppressedBy}\` · **Effective severity** ${inline(item.effectiveSeverity, secrets)}${note ? ` — ${inline(note, secrets)}` : ''}`,
      )
    }
    lines.push('')
  }
}
