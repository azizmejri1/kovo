import type { Candidate, DnsSource } from '../../../domain.ts'
import { isPublicSuffixHost } from '../../public-suffix.ts'
import type { Run, Store } from '../../store.ts'
import {
  apexDomainOfHost,
  autoAdmitAnchorForOrigin,
  isMultiTenantSaasHost,
  isMultiTenantSaasOrigin,
  isSharedPaasHost,
  isSharedPaasOrigin,
  matchesAutoAdmitAnchor,
  normalizeHostname,
} from './subdomain-discovery-hosts.ts'
import type { DiscoveredSubdomain, SubdomainDiscoveryResult } from './subdomain-discovery-types.ts'

export interface AppliedSubdomainDiscovery {
  admitted: Candidate[]
  candidatesOnly: Candidate[]
  thirdParty: Candidate[]
  admittedOrigins: string[]
  candidateOrigins: string[]
  thirdPartyOrigins: string[]
}

export function buildDnsSource(sub: DiscoveredSubdomain): DnsSource {
  const recordTypes: ('A' | 'AAAA' | 'CNAME')[] = []
  if (sub.cnames.length > 0) recordTypes.push('CNAME')
  if (sub.addresses.some(addr => !addr.includes(':'))) recordTypes.push('A')
  if (sub.addresses.some(addr => addr.includes(':'))) recordTypes.push('AAAA')
  if (recordTypes.length === 0) recordTypes.push('A')
  return {
    zone: sub.apexDomain,
    recordTypes,
    externalAliases: sub.thirdParty && sub.cnameTarget ? [sub.cnameTarget] : [],
  }
}

/**
 * Apply Phase-0 discovered subdomains to a run (`R2-H-5`):
 * - Anchors auto-admission strictly at each approved non-third-party first-party asset's host
 *   (stripping only a leading `www.`), admitting ONLY `*.anchor` — never widening to a shared
 *   PaaS/SaaS vendor apex.
 * - Never auto-admits origins declined by the operator in scope review (`runs.declined_origins`),
 *   nor hosts that only answered because of wildcard DNS (`wildcardOnly` or `wildcardApexes`).
 * - Routes all dynamic admissions through `storage.runsRepo.admitDynamicOrigin`, which bumps
 *   `scopeRevision` and emits `asset.auto_admitted`.
 */
export function applyDiscoveredSubdomainsToRun(
  storage: Store,
  runId: string,
  result: SubdomainDiscoveryResult,
  approvedOrigins: Set<string>,
): AppliedSubdomainDiscovery {
  // Reconcile fresh DNS/CNAME verdicts onto already-stored hosts (including approved ones) BEFORE
  // computing anchors, so a stale `thirdParty` on a project asset / run candidate can neither
  // anchor auto-admission under a now-third-party host nor block a now-first-party host.
  // Operator-owned rows are never flipped (`reconcileAssetClassification`).
  const reclassifiedOrigins: string[] = []
  for (const sub of result.discovered) {
    const reconciled = storage.projectsRepo.reconcileRunCandidateClassification(runId, sub.origin, {
      thirdParty: sub.thirdParty,
      dnsSource: buildDnsSource(sub),
      thirdPartyReason: sub.thirdParty ? 'phase0_third_party_cname' : 'phase0_first_party_dns',
    })
    if (reconciled.changed) reclassifiedOrigins.push(sub.origin)
  }
  const run = storage.run(runId)
  const detail = storage.projectDetail(run.projectId)
  const allowedAnchors = new Set<string>()
  const approvedAnchorAssets = [
    ...detail.assets,
    ...run.candidates.filter(c => !detail.assets.some(a => a.origin === c.origin)),
  ]
  for (const asset of approvedAnchorAssets) {
    if (!asset.includeSubdomains || asset.thirdParty) continue
    if (!approvedOrigins.has(asset.origin)) continue
    if (isSharedPaasOrigin(asset.origin) || isMultiTenantSaasOrigin(asset.origin)) continue
    if (asset.dnsSource?.externalAliases?.length) continue
    const anchor = autoAdmitAnchorForOrigin(asset.origin)
    if (anchor) {
      allowedAnchors.add(anchor)
    }
  }
  const wildcardApexSet = new Set(
    (result.wildcardApexes ?? []).map(normalizeHostname).filter(Boolean),
  )

  const admitted: Candidate[] = []
  const candidatesOnly: Candidate[] = []
  const thirdParty: Candidate[] = []
  const admittedOrigins: string[] = []
  const candidateOrigins: string[] = []
  const thirdPartyOrigins: string[] = []

  for (const sub of result.discovered) {
    if (approvedOrigins.has(sub.origin)) continue
    // Defense-in-depth: PSL private multi-tenant hosts, known multi-tenant SaaS vendors, and bare
    // public suffixes must never auto-admit sibling tenants even from synthetic discovery entries.
    const subHost = normalizeHostname(sub.hostname)
    const subApex = apexDomainOfHost(sub.hostname)
    const isSharedOrUnsafeTenant =
      isSharedPaasHost(sub.hostname) ||
      isSharedPaasOrigin(sub.origin) ||
      isSharedPaasHost(sub.apexDomain) ||
      isSharedPaasOrigin(sub.parentOrigin) ||
      isMultiTenantSaasHost(sub.hostname) ||
      isMultiTenantSaasOrigin(sub.origin) ||
      isMultiTenantSaasHost(sub.apexDomain) ||
      isMultiTenantSaasOrigin(sub.parentOrigin) ||
      isPublicSuffixHost(sub.apexDomain)
    if (isSharedOrUnsafeTenant) continue

    const dnsSource = buildDnsSource(sub)
    const isWildcardHost =
      Boolean(sub.wildcardOnly) ||
      (subApex !== null && wildcardApexSet.has(subApex)) ||
      wildcardApexSet.has(normalizeHostname(sub.apexDomain))
    const matchedAnchor =
      [...allowedAnchors].find(anchor => matchesAutoAdmitAnchor(subHost, anchor)) ?? null
    const isDeclined = storage.runsRepo.isOriginDeclined(runId, sub.origin)
    const shouldAutoAdmit =
      !sub.thirdParty &&
      !isWildcardHost &&
      !isDeclined &&
      matchedAnchor !== null &&
      subApex !== null

    const latestRun: Run = storage.run(runId)
    storage.suggestCandidateHost(
      latestRun,
      sub.origin,
      'phase0_ct_discovery',
      sub.thirdParty,
      dnsSource,
    )
    const withCand = storage.run(runId)
    const cand = withCand.candidates.find(c => c.origin === sub.origin)
    if (!cand) continue

    if (shouldAutoAdmit) {
      const admitRes = storage.runsRepo.admitDynamicOrigin({
        runId,
        origin: sub.origin,
        source: 'phase0_ct_discovery',
        thirdParty: sub.thirdParty,
        dnsSource,
        anchor: matchedAnchor,
        reason: 'phase0_subdomain_auto_admit',
      })
      if (admitRes.admitted && admitRes.candidate) {
        approvedOrigins.add(sub.origin)
        admitted.push(admitRes.candidate)
        admittedOrigins.push(sub.origin)
      } else {
        candidatesOnly.push(cand)
        candidateOrigins.push(sub.origin)
      }
    } else {
      candidatesOnly.push(cand)
      candidateOrigins.push(sub.origin)
      if (sub.thirdParty) {
        thirdParty.push(cand)
        thirdPartyOrigins.push(sub.origin)
      }
    }
  }

  storage.event(
    runId,
    'phase0.subdomains_discovered',
    `Passive CT discovery checked ${result.queriedApexes.length} apex ${result.queriedApexes.length === 1 ? 'domain' : 'domains'}: ${result.discovered.length} live (${admittedOrigins.length} auto-admitted, ${candidateOrigins.length} candidate-only, ${thirdPartyOrigins.length} third-party CNAME).`,
    {
      queriedApexes: result.queriedApexes,
      skippedOrigins: result.skippedOrigins,
      discoveredCount: result.discovered.length,
      admittedCount: admittedOrigins.length,
      candidateCount: candidateOrigins.length,
      thirdPartyCount: thirdPartyOrigins.length,
      admittedOrigins,
      candidateOrigins,
      thirdPartyOrigins,
      reclassifiedOrigins,
      warnings: result.warnings,
      ...(result.reusedApexes?.length ? { reusedApexes: result.reusedApexes } : {}),
    },
  )

  return {
    admitted,
    candidatesOnly,
    thirdParty,
    admittedOrigins,
    candidateOrigins,
    thirdPartyOrigins,
  }
}
