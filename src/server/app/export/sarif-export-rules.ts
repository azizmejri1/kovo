/**
 * SARIF rule taxonomy: CWE mapping tables, severity -> SARIF level / security-severity score,
 * and the canonical rule id used by every failing SARIF result.
 */
import type { Finding, OwaspCategory } from '../../../domain.ts'
import { cvssV31Severity } from '../../../shared/cvss-v31.ts'
import { OWASP_CATEGORY_LABELS, resolveVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import type { SarifFindingInput } from './sarif-export-types.ts'

const CHECK_ID_TO_CWE: Record<string, { cwe: string; name: string }> = {
  hsts: { cwe: 'CWE-319', name: 'Cleartext Transmission of Sensitive Information (Missing HSTS)' },
  nosniff: {
    cwe: 'CWE-693',
    name: 'Protection Mechanism Failure (Missing X-Content-Type-Options)',
  },
  'referrer-policy': {
    cwe: 'CWE-200',
    name: 'Exposure of Sensitive Information (Weak Referrer-Policy)',
  },
  'content-security-policy': {
    cwe: 'CWE-693',
    name: 'Protection Mechanism Failure (Missing or Weak CSP)',
  },
  'frame-protection': {
    cwe: 'CWE-1021',
    name: 'Improper Restriction of Rendered UI Layers (Clickjacking)',
  },
  'server-disclosure': {
    cwe: 'CWE-200',
    name: 'Exposure of Sensitive Information (Server Banner Disclosure)',
  },
  'cors-policy': { cwe: 'CWE-942', name: 'Permissive Cross-domain Policy with Untrusted Domains' },
  'error-exposure': {
    cwe: 'CWE-209',
    name: 'Generation of Error Message Containing Sensitive Information',
  },
  'session-cookie': {
    cwe: 'CWE-614',
    name: 'Sensitive Cookie in HTTPS Session Without Secure/HttpOnly Attribute',
  },
  'access-policy': { cwe: 'CWE-284', name: 'Improper Access Control' },
}

const CATEGORY_TO_CWE: Record<string, { cwe: string; name: string }> = {
  'broken-access-control': { cwe: 'CWE-284', name: 'Improper Access Control' },
  'auth-identity': { cwe: 'CWE-287', name: 'Improper Authentication' },
  'injection-input': {
    cwe: 'CWE-74',
    name: 'Improper Neutralization of Special Elements (Injection)',
  },
  'cors-client-side': {
    cwe: 'CWE-942',
    name: 'Permissive Cross-domain Policy / Client-Side Security',
  },
  'ssrf-redirects': { cwe: 'CWE-918', name: 'Server-Side Request Forgery (SSRF)' },
  'crypto-tls-transport': {
    cwe: 'CWE-295',
    name: 'Improper Certificate Validation / Transport Security',
  },
  'misconfig-exposure': { cwe: 'CWE-16', name: 'Security Misconfiguration' },
  'upload-storage': { cwe: 'CWE-434', name: 'Unrestricted Upload of File with Dangerous Type' },
  'business-logic-race': {
    cwe: 'CWE-362',
    name: 'Concurrent Execution Using Shared Resource (Race Condition)',
  },
  'dns-takeover-infra': { cwe: 'CWE-350', name: 'Reliance on Reverse DNS / Subdomain Takeover' },
  'llm-ai-security': { cwe: 'CWE-77', name: 'Prompt / AI Tool Injection' },
}

/**
 * Lowest CVSS v3.1 score inside each qualitative band: the never-inflating `security-severity` of a legacy finding
 * that carries no calibrated `cvssScore` (or whose operator-overridden severity left its CVSS band).
 */
const UNCALIBRATED_BAND_FLOOR: Readonly<Record<Finding['severity'], number>> = {
  critical: 9,
  high: 7,
  medium: 4,
  low: 0.1,
  informational: 0,
}

/**
 * SARIF `security-severity` (numeric string, one decimal): the finding's deterministic CVSS v3.1 base score when it
 * falls in the effective severity band, else the band floor.
 */
export function sarifSecuritySeverity(
  finding: Pick<SarifFindingInput, 'cvssScore'>,
  effectiveSeverity: Finding['severity'],
): string {
  const score = finding.cvssScore
  const calibrated =
    typeof score === 'number' &&
    Number.isFinite(score) &&
    score >= 0 &&
    score <= 10 &&
    cvssV31Severity(score) === effectiveSeverity
  return (calibrated ? score : UNCALIBRATED_BAND_FLOOR[effectiveSeverity]).toFixed(1)
}

export function severityToSarifLevel(severity: Finding['severity']): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error'
  if (severity === 'medium') return 'warning'
  return 'note'
}

/** SARIF rule id / name / CWE number for a finding (exported for the taxonomy exhaustiveness contract gate). */
export function canonicalRuleId(finding: SarifFindingInput): {
  id: string
  name: string
  cweNumber?: string
} {
  const owaspTitle = finding.category
    ? OWASP_CATEGORY_LABELS[finding.category as OwaspCategory]
    : undefined
  // Class-shaped categories (grader keys such as `unrestricted_upload`) resolve through the canonical taxonomy.
  const taxonomy = finding.category && !owaspTitle ? resolveVulnTaxonomy(finding.category) : null
  const rawCwe = finding.cwe?.trim().toUpperCase()
  if (rawCwe && /^CWE-\d{1,5}$/.test(rawCwe)) {
    const num = rawCwe.slice(4)
    return {
      id: rawCwe,
      name: finding.category
        ? `${rawCwe} (${owaspTitle ?? taxonomy?.categoryTitle ?? finding.category})`
        : rawCwe,
      cweNumber: num,
    }
  }
  if (taxonomy)
    return {
      id: taxonomy.cwe,
      name: `${taxonomy.cwe} (${taxonomy.title})`,
      cweNumber: taxonomy.cwe.slice(4),
    }
  if (finding.check?.id && CHECK_ID_TO_CWE[finding.check.id]) {
    const mapped = CHECK_ID_TO_CWE[finding.check.id]
    return { id: mapped.cwe, name: mapped.name, cweNumber: mapped.cwe.slice(4) }
  }
  if (finding.category && CATEGORY_TO_CWE[finding.category]) {
    const mapped = CATEGORY_TO_CWE[finding.category]
    return { id: mapped.cwe, name: mapped.name, cweNumber: mapped.cwe.slice(4) }
  }
  return { id: 'CWE-693', name: 'Protection Mechanism Failure', cweNumber: '693' }
}
