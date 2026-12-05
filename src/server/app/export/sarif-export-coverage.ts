/**
 * Coverage ledger rows -> non-failing SARIF results (`pass` / `notApplicable` / `open`), each under
 * a per-category `KOVO-COVERAGE-*` rule.
 */
import type { OwaspCategory } from '../../../domain.ts'
import { OWASP_CATEGORY_LABELS } from '../../../vuln-taxonomy.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import type {
  SarifCoverageInput,
  SarifReportingDescriptor,
  SarifResult,
} from './sarif-export-types.ts'

export function buildCoverageSarifResult(
  cov: SarifCoverageInput,
  ensureRule: (id: string, factory: () => SarifReportingDescriptor) => number,
  secrets: readonly NamedSecret[],
): SarifResult {
  const cleanCat = String(cov.category).replace(/[^a-zA-Z0-9_-]/g, '-')
  const covRuleId = `KOVO-COVERAGE-${cleanCat}`
  const catTitle = OWASP_CATEGORY_LABELS[cov.category as OwaspCategory] ?? cov.category

  const ruleIndex = ensureRule(covRuleId, () => ({
    id: covRuleId,
    name: `Coverage: ${catTitle}`,
    shortDescription: { text: `Kovo coverage ledger for ${catTitle}` },
    fullDescription: {
      text: `Tracks defensive review coverage, ruled-out controls, and open proof gaps for ${catTitle}.`,
    },
    help: {
      text: 'Non-failing coverage record documenting verified controls or open follow-up proof gaps.',
      markdown:
        'Non-failing coverage record documenting verified controls or open follow-up proof gaps.',
    },
    defaultConfiguration: { level: 'none' },
    properties: {
      tags: ['security', 'kovo/coverage', `kovo/category/${cleanCat}`],
    },
  }))

  const kind: SarifResult['kind'] =
    cov.status === 'not_applicable'
      ? 'notApplicable'
      : cov.status === 'needs_follow_up'
        ? 'open'
        : 'pass'
  // OASIS SARIF 2.1.0 §3.27.10: When kind is anything other than "fail", level SHALL be "none".
  const level: SarifResult['level'] = 'none'

  const msgParts = [
    `[${cov.status}] ${catTitle} on ${cov.origin}: ${cov.summary}`,
    ...(cov.enforcingControl ? [`Enforcing control: ${cov.enforcingControl}`] : []),
    ...(cov.proofGapReason ? [`Proof gap: ${cov.proofGapReason}`] : []),
  ]

  return {
    ruleId: covRuleId,
    ruleIndex,
    kind,
    level,
    message: { text: redact(msgParts.join(' — '), secrets) },
    locations: [
      {
        logicalLocations: [
          {
            name: redact(cov.origin, secrets),
            fullyQualifiedName: redact(`${cov.origin}::coverage::${cleanCat}`, secrets),
            kind: 'origin',
          },
        ],
      },
    ],
    properties: {
      kovo: {
        recordType: 'coverage_entry',
        origin: cov.origin,
        category: cov.category,
        coverageStatus: cov.status,
        ...(cov.enforcingControl ? { enforcingControl: cov.enforcingControl } : {}),
        ...(cov.proofGapReason ? { proofGapReason: cov.proofGapReason } : {}),
        ...(cov.linkedFindingId ? { linkedFindingId: cov.linkedFindingId } : {}),
      },
    },
  }
}
