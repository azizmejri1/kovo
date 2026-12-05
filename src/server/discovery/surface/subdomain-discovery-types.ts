export interface DnsLookupResult {
  cnames: string[]
  addresses: string[]
}

export type SubdomainDnsResolver = (
  hostname: string,
  signal?: AbortSignal,
) => Promise<DnsLookupResult>

export type SubdomainDiscoverySource = 'crt.sh' | 'certspotter' | 'hackertarget' | 'dns_sweep'

export interface ThirdPartyCnameClassification {
  thirdParty: boolean
  externalCname: boolean
  matchedVendor: string | null
  cnameApex: string | null
  cnameTarget: string | null
}

export interface DiscoveredSubdomain {
  hostname: string
  origin: string
  parentOrigin: string
  apexDomain: string
  cnames: string[]
  addresses: string[]
  thirdParty: boolean
  thirdPartyVendor: string | null
  cnameTarget: string | null
  /** True when the host only answered identically to the apex wildcard DNS probe. */
  wildcardOnly?: boolean
  sources?: SubdomainDiscoverySource[]
}

export interface SubdomainDiscoveryOptions {
  fetchImpl?: typeof fetch
  dnsResolver?: SubdomainDnsResolver
  ctTimeoutMs?: number
  certspotterTimeoutMs?: number
  hackerTargetTimeoutMs?: number
  retryDelayMs?: number
  dnsTimeoutMs?: number
  dnsConcurrency?: number
  maxCandidates?: number
  wildcardProbeLabel?: string
  /**
   * When true, allows local/private suffixes (`.local`, `.internal`, `.test`, `.home.arpa`)
   * via local DNS sweep only — external internet CT APIs are never queried for local domains.
   */
  allowLocal?: boolean
  signal?: AbortSignal
  /** Invoked incrementally as each discovery source finishes resolving live subdomains. */
  onBatch?: (hosts: DiscoveredSubdomain[]) => void
}

export interface SubdomainDiscoveryResult {
  discovered: DiscoveredSubdomain[]
  queriedApexes: string[]
  skippedOrigins: string[]
  warnings: string[]
  wildcardApexes?: string[]
  /** Apexes answered from a fresh identical pass (`reuseRecentSubdomainDiscovery`) instead of re-querying CT/DNS. */
  reusedApexes?: string[]
}
