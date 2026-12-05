/** Same-terminal / causal-prefix composite class-compatibility families (split from `composite-chain-dedup.ts`). */

const AUTHZ_PRIVESC_CWE_SET = new Set([
  'CWE-269',
  'CWE-284',
  'CWE-285',
  'CWE-287',
  'CWE-639',
  'CWE-862',
  'CWE-863',
])
const AUTHZ_PRIVESC_CLASS_SET = new Set([
  'broken_access_control',
  'bola',
  'bfla',
  'idor',
  'privilege_escalation',
  'privesc',
  'auth_bypass',
  'authentication_bypass',
  'broken_auth',
  'cross_tenant_read',
  'cross_tenant_write',
  'cross_tenant_export',
  'cross_tenant_exfiltration',
  'dual_tenant_abac',
  'self_approved_payout',
  'stale_privilege_use',
  'temporal_revocation',
])
const ECONOMIC_LOGIC_CWE_SET = new Set(['CWE-362', 'CWE-840', 'CWE-841'])
/** Data-authenticity / signature-verification failures (forged webhooks, settlements, signed payloads). */
const INTEGRITY_FORGERY_CWE_SET = new Set(['CWE-345', 'CWE-347'])
export const ECONOMIC_LOGIC_CLASS_SET = new Set([
  'economic_conservation',
  'business_logic',
  'race_condition',
  'double_spend',
  'workflow_bypass',
  'workflow_skip',
  'invariant_violation',
  'toctou',
  'webhook_forgery',
  'forged_settlement',
  'cryptographic_scope_replay',
  'parser_cache_differential',
])
const SAME_TERMINAL_ORACLE_FAMILIES = new Set([
  'dual_tenant_abac',
  'temporal_revocation',
  'economic_conservation',
  'cryptographic_scope_replay',
  'parser_cache_differential',
  'cross_surface_pivot',
])

/**
 * R6: Compatible authz / privilege-escalation / access-control class check for causal-prefix
 * supersession. Strictly excludes injection/XSS/SSRF/economic classes so distinct-class findings
 * are never hidden behind a deeper chain.
 */
export function isAuthzPrivescClassSupersessionCompatible(
  earlier: { cwe: string; vulnClass: string },
  composite: { vulnClasses: readonly string[] },
): boolean {
  const norm = (s: string) =>
    s
      .trim()
      .toLowerCase()
      .replace(/[\s-]+/g, '_')
  const hasConcreteEarlierCwe = /^CWE-\d{1,5}$/.test(earlier.cwe)
  if (hasConcreteEarlierCwe && !AUTHZ_PRIVESC_CWE_SET.has(earlier.cwe)) return false
  const earlierInFamily =
    (hasConcreteEarlierCwe && AUTHZ_PRIVESC_CWE_SET.has(earlier.cwe)) ||
    (Boolean(earlier.vulnClass) && AUTHZ_PRIVESC_CLASS_SET.has(norm(earlier.vulnClass)))
  if (!earlierInFamily) return false
  return composite.vulnClasses.some(cls => AUTHZ_PRIVESC_CLASS_SET.has(norm(cls)))
}

/**
 * R6-nx: Exact-same-terminal multi-hop composite class compatibility (`authz`/`privesc`/`economic`/integrity
 * forgery `CWE-345`/`CWE-347`). Strictly rejects concrete injection/XSS/SSRF/XXE/RCE/traversal/redirect CWEs so
 * unrelated classes on the same endpoint are never merged. An integrity-forgery side pairs only with another
 * integrity-forgery or economic-logic side (forged settlement / webhook), never with an authz / tenant-isolation one.
 */
export function isSameTerminalCompositeClassCompatible(
  earlier: { cwe?: string | null; vulnClass?: string | null; terminalOracleFamily?: string | null },
  composite: {
    cwe?: string | null
    vulnClass?: string | null
    terminalOracleFamily?: string | null
  },
): boolean {
  const norm = (s: string | null | undefined) =>
    (s ?? '')
      .trim()
      .toLowerCase()
      .replace(/[\s-]+/g, '_')
  const inScope = (side: {
    cwe?: string | null
    vulnClass?: string | null
    terminalOracleFamily?: string | null
  }): boolean => {
    const cwe = (side.cwe ?? '').trim().toUpperCase()
    const hasCwe = /^CWE-\d{1,5}$/.test(cwe)
    const cweInScope =
      AUTHZ_PRIVESC_CWE_SET.has(cwe) ||
      ECONOMIC_LOGIC_CWE_SET.has(cwe) ||
      INTEGRITY_FORGERY_CWE_SET.has(cwe)
    if (hasCwe && !cweInScope) return false
    const cls = norm(side.vulnClass)
    const fam = norm(side.terminalOracleFamily)
    return (
      (hasCwe && cweInScope) ||
      Boolean(cls && (AUTHZ_PRIVESC_CLASS_SET.has(cls) || ECONOMIC_LOGIC_CLASS_SET.has(cls))) ||
      Boolean(fam && SAME_TERMINAL_ORACLE_FAMILIES.has(fam))
    )
  }
  type Side = { cwe?: string | null; vulnClass?: string | null }
  const cweOf = (side: Side): string => (side.cwe ?? '').trim().toUpperCase()
  const isIntegrity = (side: Side): boolean => INTEGRITY_FORGERY_CWE_SET.has(cweOf(side))
  const isEconomicOrIntegrity = (side: Side): boolean =>
    /^CWE-\d{1,5}$/.test(cweOf(side))
      ? ECONOMIC_LOGIC_CWE_SET.has(cweOf(side)) || isIntegrity(side)
      : ECONOMIC_LOGIC_CLASS_SET.has(norm(side.vulnClass))
  if (
    (isIntegrity(earlier) && !isEconomicOrIntegrity(composite)) ||
    (isIntegrity(composite) && !isEconomicOrIntegrity(earlier))
  )
    return false
  return inScope(earlier) && inScope(composite)
}
