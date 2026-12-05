import { randomBytes } from 'node:crypto'
import { collectCtHosts, rankAndCapCandidates } from './subdomain-discovery-candidates.ts'
import {
  combineSignals,
  mapWithConcurrency,
  sleepAbortable,
  withTimeout,
} from './subdomain-discovery-dns.ts'
import {
  classifyThirdPartyCname,
  COMMON_SUBDOMAIN_PREFIXES,
  formatSubdomainOrigin,
  isLocalSuffixHost,
  normalizeHostname,
  VALID_HOSTNAME_RE,
} from './subdomain-discovery-hosts.ts'
import type {
  DiscoveredSubdomain,
  DnsLookupResult,
  SubdomainDiscoveryOptions,
  SubdomainDiscoverySource,
  SubdomainDnsResolver,
} from './subdomain-discovery-types.ts'

const CRT_RETRYABLE_STATUSES = new Set([429, 502, 503, 504])
const DISCOVERY_USER_AGENT = 'Kovo/2 passive subdomain discovery'

/** Candidate extractors that stay on the `subdomain-discovery.ts` facade (default `maxCandidates`), injected per pass. */
export interface ApexCandidateExtractors {
  certspotter: (
    entries: readonly { dns_names?: unknown }[],
    apex: string,
    excludedHosts: ReadonlySet<string>,
    maxCandidates?: number,
  ) => string[]
  hackerTarget: (
    body: string,
    apex: string,
    excludedHosts: ReadonlySet<string>,
    maxCandidates?: number,
  ) => { hosts: string[]; rateLimitedOrError: string | null }
}

/** Pass-wide inputs and accumulators shared by every apex of one `discoverSubdomainsForOrigins` pass. */
export interface ApexDiscoveryPass {
  options: SubdomainDiscoveryOptions
  fetchFn: typeof fetch
  dnsResolver: SubdomainDnsResolver
  ctTimeoutMs: number
  certspotterTimeoutMs: number
  hackerTargetTimeoutMs: number
  retryDelayMs: number
  dnsTimeoutMs: number
  dnsConcurrency: number
  maxCandidates: number
  excludedHosts: Set<string>
  seenOrigins: Set<string>
  discovered: DiscoveredSubdomain[]
  warnings: string[]
  wildcardApexes: string[]
  originKey: (origin: string) => string
  extractors: ApexCandidateExtractors
}

interface ApexDiscoveryState {
  pass: ApexDiscoveryPass
  apex: string
  parentOrigin: string
  probeHost: string
  apexErrors: string[]
  dnsInFlight: Map<string, Promise<DnsLookupResult>>
  resolvedDns: Map<string, DnsLookupResult>
  sourcesByHost: Map<string, Set<SubdomainDiscoverySource>>
  discoveredByOrigin: Map<string, DiscoveredSubdomain>
  apexEmittedCount: number
  wildcardProbeSignature: { cnamesKey: string; addressesKey: string } | null
}

function recordSource(
  state: ApexDiscoveryState,
  hostname: string,
  source: SubdomainDiscoverySource,
): void {
  if (hostname === state.probeHost || state.pass.excludedHosts.has(hostname)) return
  let set = state.sourcesByHost.get(hostname)
  if (!set) {
    set = new Set<SubdomainDiscoverySource>()
    state.sourcesByHost.set(hostname, set)
  }
  set.add(source)
}

function resolveHostCached(state: ApexDiscoveryState, hostname: string): Promise<DnsLookupResult> {
  const { options, dnsResolver, dnsTimeoutMs } = state.pass
  const existing = state.dnsInFlight.get(hostname)
  if (existing) return existing
  const pending = (async (): Promise<DnsLookupResult> => {
    if (options.signal?.aborted) return { cnames: [], addresses: [] }
    try {
      const raw = await withTimeout(dnsResolver(hostname, options.signal), dnsTimeoutMs, {
        cnames: [],
        addresses: [],
      })
      const normalized: DnsLookupResult = {
        cnames: (raw.cnames ?? []).map(normalizeHostname).filter(Boolean),
        addresses: (raw.addresses ?? []).filter(Boolean),
      }
      state.resolvedDns.set(hostname, normalized)
      return normalized
    } catch {
      const empty: DnsLookupResult = { cnames: [], addresses: [] }
      state.resolvedDns.set(hostname, empty)
      return empty
    }
  })()
  state.dnsInFlight.set(hostname, pending)
  return pending
}

function isWildcardEquivalentDns(state: ApexDiscoveryState, dns: DnsLookupResult): boolean {
  const signature = state.wildcardProbeSignature
  if (!signature) return false
  const cnamesKey = [...dns.cnames].sort().join(',')
  const addressesKey = [...dns.addresses].sort().join(',')
  return cnamesKey === signature.cnamesKey && addressesKey === signature.addressesKey
}

function emitLiveBatch(
  state: ApexDiscoveryState,
  hosts: readonly string[],
  source: SubdomainDiscoverySource,
): void {
  const { pass, apex, parentOrigin } = state
  const { options, maxCandidates, seenOrigins } = pass
  const liveForSource: string[] = []
  for (const hostname of hosts) {
    if (hostname === state.probeHost || pass.excludedHosts.has(hostname)) continue
    const dns = state.resolvedDns.get(hostname)
    if (!dns || (dns.cnames.length === 0 && dns.addresses.length === 0)) continue
    liveForSource.push(hostname)
  }
  if (liveForSource.length === 0) return

  const rankedBatch = rankAndCapCandidates(liveForSource, apex, maxCandidates)
  const newlyEmitted: DiscoveredSubdomain[] = []
  for (const hostname of rankedBatch) {
    const origin = formatSubdomainOrigin(hostname, parentOrigin)
    const originKey = pass.originKey(origin)
    const existing = state.discoveredByOrigin.get(origin)
    if (existing) {
      if (!existing.sources) existing.sources = []
      if (!existing.sources.includes(source)) existing.sources.push(source)
      continue
    }
    if (seenOrigins.has(originKey) || state.apexEmittedCount >= maxCandidates) continue
    const dns = state.resolvedDns.get(hostname)
    if (!dns) continue
    const classification = classifyThirdPartyCname(dns.cnames, hostname)
    const wildcardOnly = isWildcardEquivalentDns(state, dns)
    const entry: DiscoveredSubdomain = {
      hostname,
      origin,
      parentOrigin,
      apexDomain: apex,
      cnames: dns.cnames,
      addresses: dns.addresses,
      thirdParty: classification.thirdParty,
      thirdPartyVendor: classification.matchedVendor,
      cnameTarget: classification.cnameTarget,
      ...(wildcardOnly ? { wildcardOnly: true } : {}),
      sources: [...(state.sourcesByHost.get(hostname) ?? [source])],
    }
    if (!entry.sources!.includes(source)) entry.sources!.push(source)
    seenOrigins.add(originKey)
    state.discoveredByOrigin.set(origin, entry)
    pass.discovered.push(entry)
    state.apexEmittedCount += 1
    newlyEmitted.push(entry)
  }

  if (newlyEmitted.length > 0 && options.onBatch) {
    try {
      options.onBatch(newlyEmitted)
    } catch {
      // Incremental batch consumer errors must never disrupt discovery
    }
  }
}

async function resolveSourceCandidates(
  state: ApexDiscoveryState,
  hosts: readonly string[],
  source: SubdomainDiscoverySource,
): Promise<void> {
  if (hosts.length === 0) return
  for (const host of hosts) recordSource(state, host, source)
  await mapWithConcurrency(hosts, state.pass.dnsConcurrency, async hostname => {
    if (state.pass.options.signal?.aborted) return
    await resolveHostCached(state, hostname)
  })
  emitLiveBatch(state, hosts, source)
}

/** 1. Wildcard DNS check + common-prefix sweep (runs concurrently with passive HTTP CT sources). */
async function runWildcardSweep(state: ApexDiscoveryState): Promise<void> {
  const { pass, apex } = state
  const { options } = pass
  if (options.signal?.aborted) return
  let isWildcard = false
  try {
    const probe = await withTimeout(
      pass.dnsResolver(state.probeHost, options.signal),
      pass.dnsTimeoutMs,
      { cnames: [], addresses: [] },
    )
    const probeCnames = (probe.cnames ?? []).map(normalizeHostname).filter(Boolean)
    const probeAddrs = (probe.addresses ?? []).filter(Boolean)
    isWildcard = probeCnames.length > 0 || probeAddrs.length > 0
    if (isWildcard) {
      state.wildcardProbeSignature = {
        cnamesKey: [...probeCnames].sort().join(','),
        addressesKey: [...probeAddrs].sort().join(','),
      }
    }
  } catch {
    isWildcard = false
  }
  if (isWildcard) {
    pass.wildcardApexes.push(apex)
    return
  }
  const sweepHosts = COMMON_SUBDOMAIN_PREFIXES.map(prefix => `${prefix}.${apex}`).filter(
    host => !pass.excludedHosts.has(host) && VALID_HOSTNAME_RE.test(host),
  )
  const resolvedSweepHosts: string[] = []
  await mapWithConcurrency(sweepHosts, pass.dnsConcurrency, async hostname => {
    if (options.signal?.aborted) return
    const res = await resolveHostCached(state, hostname)
    if (res.cnames.length > 0 || res.addresses.length > 0) {
      recordSource(state, hostname, 'dns_sweep')
      resolvedSweepHosts.push(hostname)
    }
  })
  emitLiveBatch(state, resolvedSweepHosts, 'dns_sweep')
}

/** 2. Primary passive CT source: crt.sh (skipped for local/internal apexes). */
async function runCrtSource(state: ApexDiscoveryState): Promise<void> {
  const { pass, apex, apexErrors } = state
  const { options, fetchFn, ctTimeoutMs } = pass
  if (options.signal?.aborted) return
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(apex)}&output=json&exclude=expired&deduplicate=Y`
  const startedAt = Date.now()
  try {
    let res = await fetchFn(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': DISCOVERY_USER_AGENT,
      },
      signal: combineSignals(options.signal, ctTimeoutMs),
    })
    if (CRT_RETRYABLE_STATUSES.has(res.status) && !options.signal?.aborted) {
      await res.body?.cancel().catch(() => undefined)
      await sleepAbortable(pass.retryDelayMs, options.signal)
      const remainingMs = ctTimeoutMs - (Date.now() - startedAt)
      if (!options.signal?.aborted && remainingMs > 250) {
        res = await fetchFn(url, {
          method: 'GET',
          headers: {
            Accept: 'application/json',
            'User-Agent': DISCOVERY_USER_AGENT,
          },
          signal: combineSignals(options.signal, remainingMs),
        })
      }
    }
    if (!res.ok) {
      apexErrors.push(`crt.sh returned HTTP ${res.status}`)
      return
    }
    const parsed = await res.json().catch(() => null)
    if (!Array.isArray(parsed)) {
      apexErrors.push('crt.sh returned non-array payload')
      return
    }
    const ctHosts = rankAndCapCandidates(
      collectCtHosts(
        parsed as Array<{ name_value?: unknown; common_name?: unknown }>,
        apex,
        pass.excludedHosts,
      ),
      apex,
      pass.maxCandidates,
    )
    await resolveSourceCandidates(state, ctHosts, 'crt.sh')
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'CT lookup failed'
    // kovo-cap: render:source-warning error message preview (operator-facing discovery warning text)
    apexErrors.push(`crt.sh lookup failed: ${msg.slice(0, 120)}`)
  }
}

/** 3. Backup passive CT source: Certspotter public issuances API (skipped for local/internal apexes). */
async function runCertspotterSource(state: ApexDiscoveryState): Promise<void> {
  const { pass, apex, apexErrors } = state
  const { options } = pass
  if (options.signal?.aborted) return
  const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(apex)}&include_subdomains=true&expand=dns_names`
  try {
    const res = await pass.fetchFn(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': DISCOVERY_USER_AGENT,
      },
      signal: combineSignals(options.signal, pass.certspotterTimeoutMs),
    })
    if (!res.ok) {
      apexErrors.push(`certspotter returned HTTP ${res.status}`)
      return
    }
    const parsed = await res.json().catch(() => null)
    if (!Array.isArray(parsed)) {
      apexErrors.push('certspotter returned non-array payload')
      return
    }
    const hosts = pass.extractors.certspotter(
      parsed as Array<{ dns_names?: unknown }>,
      apex,
      pass.excludedHosts,
      pass.maxCandidates,
    )
    await resolveSourceCandidates(state, hosts, 'certspotter')
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Certspotter lookup failed'
    // kovo-cap: render:source-warning error message preview (operator-facing discovery warning text)
    apexErrors.push(`certspotter lookup failed: ${msg.slice(0, 120)}`)
  }
}

/** 4. Backup passive source: HackerTarget hostsearch API (skipped for local/internal apexes). */
async function runHackerTargetSource(state: ApexDiscoveryState): Promise<void> {
  const { pass, apex, apexErrors } = state
  const { options } = pass
  if (options.signal?.aborted) return
  const url = `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(apex)}`
  try {
    const res = await pass.fetchFn(url, {
      method: 'GET',
      headers: {
        Accept: 'text/plain',
        'User-Agent': DISCOVERY_USER_AGENT,
      },
      signal: combineSignals(options.signal, pass.hackerTargetTimeoutMs),
    })
    if (!res.ok) {
      apexErrors.push(`hackertarget returned HTTP ${res.status}`)
      return
    }
    const text = await res.text().catch(() => '')
    const { hosts, rateLimitedOrError } = pass.extractors.hackerTarget(
      text,
      apex,
      pass.excludedHosts,
      pass.maxCandidates,
    )
    if (rateLimitedOrError) {
      apexErrors.push(`hackertarget unavailable (${rateLimitedOrError})`)
      return
    }
    await resolveSourceCandidates(state, hosts, 'hackertarget')
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'HackerTarget lookup failed'
    // kovo-cap: render:source-warning error message preview (operator-facing discovery warning text)
    apexErrors.push(`hackertarget lookup failed: ${msg.slice(0, 120)}`)
  }
}

/** Reconcile sources and ensure any remaining resolved hosts (within maxCandidates) are included. */
function emitRemainingLiveHosts(state: ApexDiscoveryState): void {
  const { pass, apex, parentOrigin } = state
  const { options, maxCandidates, seenOrigins } = pass
  const liveHosts: string[] = []
  for (const hostname of state.sourcesByHost.keys()) {
    const dns = state.resolvedDns.get(hostname)
    if (!dns) continue
    if (dns.cnames.length === 0 && dns.addresses.length === 0) continue
    liveHosts.push(hostname)
  }

  const rankedLiveHosts = rankAndCapCandidates(liveHosts, apex, maxCandidates)
  const remainingBatch: DiscoveredSubdomain[] = []
  for (const hostname of rankedLiveHosts) {
    const origin = formatSubdomainOrigin(hostname, parentOrigin)
    const originKey = pass.originKey(origin)
    const existing = state.discoveredByOrigin.get(origin)
    if (existing) {
      existing.sources = [...(state.sourcesByHost.get(hostname) ?? existing.sources ?? [])]
      continue
    }
    if (seenOrigins.has(originKey) || state.apexEmittedCount >= maxCandidates) continue
    const dns = state.resolvedDns.get(hostname)
    if (!dns) continue
    const classification = classifyThirdPartyCname(dns.cnames, hostname)
    const wildcardOnly = isWildcardEquivalentDns(state, dns)
    seenOrigins.add(originKey)
    const entry: DiscoveredSubdomain = {
      hostname,
      origin,
      parentOrigin,
      apexDomain: apex,
      cnames: dns.cnames,
      addresses: dns.addresses,
      thirdParty: classification.thirdParty,
      thirdPartyVendor: classification.matchedVendor,
      cnameTarget: classification.cnameTarget,
      ...(wildcardOnly ? { wildcardOnly: true } : {}),
      sources: [...(state.sourcesByHost.get(hostname) ?? [])],
    }
    state.discoveredByOrigin.set(origin, entry)
    pass.discovered.push(entry)
    state.apexEmittedCount += 1
    remainingBatch.push(entry)
  }
  if (remainingBatch.length > 0 && options.onBatch) {
    try {
      options.onBatch(remainingBatch)
    } catch {
      // Ignore consumer errors
    }
  }
}

/**
 * One apex of a `discoverSubdomainsForOrigins` pass: the wildcard-safe DNS sweep and the three passive
 * sources run concurrently, each streaming live hosts through `onBatch`, then any remaining resolved
 * hosts are reconciled. Results accumulate into the shared `pass` (`discovered`, `warnings`, ...).
 */
export async function discoverApexSubdomains(
  pass: ApexDiscoveryPass,
  apex: string,
  parentOrigin: string,
): Promise<void> {
  const isLocalApex = isLocalSuffixHost(apex)
  const probeLabel =
    (pass.options.wildcardProbeLabel ?? `kovo-nx-${randomBytes(6).toString('hex')}`)
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '') || `kovo-nx-${randomBytes(6).toString('hex')}`
  const state: ApexDiscoveryState = {
    pass,
    apex,
    parentOrigin,
    probeHost: `${probeLabel}.${apex}`,
    apexErrors: [],
    dnsInFlight: new Map<string, Promise<DnsLookupResult>>(),
    resolvedDns: new Map<string, DnsLookupResult>(),
    sourcesByHost: new Map<string, Set<SubdomainDiscoverySource>>(),
    discoveredByOrigin: new Map<string, DiscoveredSubdomain>(),
    apexEmittedCount: 0,
    wildcardProbeSignature: null,
  }

  const wildcardSweepTask = runWildcardSweep(state)
  const crtTask = isLocalApex ? Promise.resolve() : runCrtSource(state)
  const certspotterTask = isLocalApex ? Promise.resolve() : runCertspotterSource(state)
  const hackerTargetTask = isLocalApex ? Promise.resolve() : runHackerTargetSource(state)

  await Promise.all([wildcardSweepTask, crtTask, certspotterTask, hackerTargetTask])

  if (state.apexErrors.length > 0) {
    pass.warnings.push(
      `Passive subdomain discovery issues for ${apex}: ${state.apexErrors.join('; ')}.`,
    )
  }

  emitRemainingLiveHosts(state)
}
