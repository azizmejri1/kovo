import type { Finding } from '../../../domain.ts'
import {
  findingVerificationTier,
  retestVerdictLabels,
  verificationTierLabels,
} from '../../../report-summary.ts'
import type { ReportExportContext } from './report-export-context.ts'
import type { ReportEvidenceRegistry } from './report-export-evidence.ts'
import { inline } from './report-export-markdown.ts'

type ReplaySpecRow = NonNullable<ReturnType<ReportExportContext['runSpecs']['get']>>

/** Append one finding's Markdown block (summary bullets, then the fact + replay chain timeline). */
export function appendFindingMarkdown(
  lines: string[],
  finding: Finding,
  ctx: ReportExportContext,
  evidence: ReportEvidenceRegistry,
) {
  const { secrets, runSpecs, retestsByFinding } = ctx
  const { evidenceLinks } = evidence
  const links = evidenceLinks(finding.origin, finding.evidenceIds, finding.exchangeIds ?? [])
  const specRow = finding.replaySpecId ? runSpecs.get(finding.replaySpecId) : undefined
  const retests = retestsByFinding.get(finding.id) ?? []
  const tier = findingVerificationTier(finding)
  lines.push(
    `### ${inline(finding.title, secrets)}`,
    '',
    `- **Host** ${inline(finding.origin, secrets)}`,
    `- **Severity** ${inline(finding.severity, secrets)} · **Status** ${inline(finding.status, secrets)}${tier ? ` · **Verification tier** ${inline(verificationTierLabels[tier], secrets)}` : ''}${finding.findingKind === 'multi_step_chain' ? ' · **Type** Multi-step chain' : ''}`,
    ...(finding.category
      ? [
          `- **Class** ${inline(finding.category, secrets)}${finding.cwe ? ` · ${inline(finding.cwe, secrets)}` : ''}`,
        ]
      : []),
    ...(finding.confidence
      ? [
          `- **Confidence** ${inline(finding.confidence, secrets)}${finding.confidenceRationale ? ` — ${inline(finding.confidenceRationale, secrets)}` : ''}`,
        ]
      : []),
    ...(finding.check
      ? [
          `- **Observed** ${inline(finding.check.observed ?? 'Unavailable', secrets)}`,
          `- **Expected** ${inline(finding.check.expected, secrets)}`,
        ]
      : []),
    `- **Result** ${inline(finding.reason, secrets)}`,
    ...(finding.impact ? [`- **Impact** ${inline(finding.impact, secrets)}`] : []),
    ...(finding.counterevidence
      ? [`- **Counterevidence** ${inline(finding.counterevidence, secrets)}`]
      : []),
    ...(finding.severityChangeConditions
      ? [`- **Severity change conditions** ${inline(finding.severityChangeConditions, secrets)}`]
      : []),
    ...(finding.runtimeProofGap
      ? [`- **Runtime proof gap** ${inline(finding.runtimeProofGap, secrets)}`]
      : []),
    ...(finding.codeLocations?.length
      ? [
          `- **Code locations** ${finding.codeLocations.map(loc => `\`${loc.repo}/${loc.file}:${loc.startLine}${loc.endLine > loc.startLine ? `-${loc.endLine}` : ''}\``).join(', ')}`,
        ]
      : []),
    ...(finding.verification
      ? [`- **Verification** ${inline(finding.verification, secrets)}`]
      : []),
    ...(specRow
      ? [`- **Replay spec** \`${specRow.spec.kind}\` · SHA-256 \`${specRow.specSha256}\``]
      : []),
    ...(retests.length
      ? [
          `- **Latest Verify Fix retest** ${inline(retestVerdictLabels[retests[0].verdict], secrets)} (${new Date(retests[0].createdAt).toISOString()}) — ${inline(retests[0].summary, secrets)}`,
        ]
      : []),
    `- **${finding.status === 'confirmed' || finding.status === 'static_verified' ? 'Remediation' : 'Follow-up'}** ${inline(finding.remediation, secrets)}`,
    ...(finding.recheck ? [`- **Check the fix** ${inline(finding.recheck, secrets)}`] : []),
    ...(links ? ['- **Evidence** ' + links] : []),
    '',
  )

  if (finding.chainFactIds?.length || specRow) {
    appendChainTimeline(lines, finding, specRow, ctx)
  }
}

function appendChainTimeline(
  lines: string[],
  finding: Finding,
  specRow: ReplaySpecRow | undefined,
  ctx: ReportExportContext,
) {
  const { secrets, runFacts, approved } = ctx
  lines.push('#### Chain timeline', '')
  let stepNum = 1
  for (const fId of finding.chainFactIds ?? []) {
    const fact = runFacts.get(fId)
    if (!fact || fact.tainted || !approved.has(fact.origin)) continue
    lines.push(
      `${stepNum++}. **[Fact · ${inline(fact.kind, secrets)}]** ${inline(fact.origin, secrets)} — ${inline(fact.summary, secrets)}`,
    )
  }
  if (specRow) {
    if (specRow.spec.kind === 'http_chain') {
      for (const step of specRow.spec.steps) {
        lines.push(
          `${stepNum++}. **[Replay · ${inline(step.role, secrets)}]** \`${step.request.method}\` ${inline(step.request.origin + step.request.pathAndQuery, secrets)} — ${inline(step.description, secrets)}`,
        )
      }
    } else if (specRow.spec.kind === 'browser_chain') {
      for (const step of specRow.spec.steps) {
        lines.push(
          `${stepNum++}. **[Replay · ${inline(step.role, secrets)} · ${inline(step.action, secrets)}]** ${inline(step.origin + (step.pathAndQuery ?? ' (reusePage)'), secrets)} — ${inline(step.description, secrets)}`,
        )
      }
    } else if (specRow.spec.kind === 'race_burst') {
      if (specRow.spec.controlStep) {
        lines.push(
          `${stepNum++}. **[Replay · control]** \`${specRow.spec.controlStep.request.method}\` ${inline(specRow.spec.controlStep.request.origin + specRow.spec.controlStep.request.pathAndQuery, secrets)} — ${inline(specRow.spec.controlStep.description, secrets)}`,
        )
      }
      const firstReq = specRow.spec.burst[0]
      lines.push(
        `${stepNum++}. **[Replay · race_burst (${specRow.spec.burst.length}x concurrent)]** \`${firstReq.method}\` ${inline(firstReq.origin + firstReq.pathAndQuery, secrets)}`,
      )
      if (specRow.spec.postCheckStep) {
        lines.push(
          `${stepNum++}. **[Replay · post-check]** \`${specRow.spec.postCheckStep.request.method}\` ${inline(specRow.spec.postCheckStep.request.origin + specRow.spec.postCheckStep.request.pathAndQuery, secrets)} — ${inline(specRow.spec.postCheckStep.description, secrets)}`,
        )
      }
    } else if (specRow.spec.kind === 'rce_proof') {
      lines.push(
        `${stepNum++}. **[Replay · control]** \`${specRow.spec.controlStep.request.method}\` ${inline(specRow.spec.controlStep.request.origin + specRow.spec.controlStep.request.pathAndQuery, secrets)} — ${inline(specRow.spec.controlStep.description, secrets)}`,
      )
      lines.push(
        `${stepNum++}. **[Replay · ${inline(specRow.spec.proofMode, secrets)} probe]** \`${specRow.spec.probeStep.request.method}\` ${inline(specRow.spec.probeStep.request.origin + specRow.spec.probeStep.request.pathAndQuery, secrets)} — ${inline(specRow.spec.probeStep.description, secrets)}`,
      )
    } else if (specRow.spec.kind === 'sql_boolean_diff') {
      lines.push(
        `${stepNum++}. **[Replay · sql_boolean_diff]** \`${specRow.spec.method}\` ${inline(specRow.spec.targetOrigin + specRow.spec.pathAndQuery, secrets)} (3 randomized boolean pairs)`,
      )
    } else if (specRow.spec.kind === 'ws_chain') {
      for (const step of specRow.spec.steps) {
        lines.push(
          `${stepNum++}. **[Replay · ws_chain · ${inline(step.role, secrets)}]** ${inline(step.origin + step.pathAndQuery, secrets)} — ${inline(step.description, secrets)}`,
        )
      }
    } else if (specRow.spec.kind === 'upload_probe') {
      lines.push(
        `${stepNum++}. **[Replay · upload_probe]** \`${specRow.spec.uploadStep.method}\` ${inline(specRow.spec.uploadStep.origin + specRow.spec.uploadStep.pathAndQuery, secrets)} (${inline(specRow.spec.uploadStep.filename, secrets)})` +
          ` → fetch ${inline(specRow.spec.fetchStep.request.origin + specRow.spec.fetchStep.request.pathAndQuery, secrets)}`,
      )
    } else if (specRow.spec.kind === 'static_ast_proof') {
      lines.push(
        `${stepNum++}. **[Static AST · ${inline(specRow.spec.engine, secrets)}]** \`${specRow.spec.repo}/${specRow.spec.file}:${specRow.spec.startLine}-${specRow.spec.endLine}\` — ${inline(specRow.spec.runtimeProofGap, secrets)}`,
      )
    } else {
      const target =
        'targetOrigin' in specRow.spec && typeof specRow.spec.targetOrigin === 'string'
          ? specRow.spec.targetOrigin
          : specRow.spec.origin
      lines.push(
        `${stepNum++}. **[Replay · ${inline(specRow.spec.kind, secrets)}]** ${inline(target, secrets)}`,
      )
    }
  }
  lines.push('')
}
