import { resolve4, resolve6 } from 'node:dns/promises'
import { isMultiTenantPublicSuffix, registrableApex } from '../../public-suffix.ts'
import type { Store } from '../../store.ts'
import { discoverApexSubdomains, type ApexDiscoveryPass } from './subdomain-discovery-apex.ts'
import { buildDnsSource } from './subdomain-discovery-apply.ts'
import {
  collectCtHosts,
  extractOriginHostname,
  normalizeCandidateHost,
  rankAndCapCandidates,
  sprawlPatternKey,
} from './subdomain-discovery-candidates.ts'
import { combineSignals, resolveCnameChain, withTimeout } from './subdomain-discovery-dns.ts'
import {
  classifyThirdPartyCname,
  extractDiscoverableApex,
  formatSubdomainOrigin,
  isMultiTenantSaasHost,
  isPublicDiscoverableOrigin,
  isSharedPaasHost,
  normalizeHostname,
  VALID_HOSTNAME_RE,
} from './subdomain-discovery-hosts.ts'
import type {
  DiscoveredSubdomain,
  DnsLookupResult,
  SubdomainDiscoveryOptions,
  SubdomainDiscoveryResult,
  SubdomainDnsResolver,
} from './subdomain-discovery-types.ts'

export { icannRegistrableDomain, isMultiTenantPublicSuffix, registrableApex } from '../../public-suffix.ts'
export { applyDiscoveredSubdomainsToRun, type AppliedSubdomainDiscovery } from './subdomain-discovery-apply.ts'
export { collapseSprawlCandidates } from './subdomain-discovery-candidates.ts'
export {
  apexDomainOfHost,
  autoAdmitAnchorForOrigin,
  CLERK_FRONTEND_API_VENDOR,
  classifyThirdPartyCname,
  COMMON_SUBDOMAIN_PREFIXES,
  extractDiscoverableApex,
  formatSubdomainOrigin,
  isMultiTenantSaasHost,
  isMultiTenantSaasOrigin,
  isPublicDiscoverableOrigin,
  isSharedPaasHost,
  isSharedPaasOrigin,
  matchesAutoAdmitAnchor,
  THIRD_PARTY_SAAS_CNAME_SUFFIXES,
} from './subdomain-discovery-hosts.ts'
export type {
  DiscoveredSubdomain,
  DnsLookupResult,
  SubdomainDiscoveryOptions,
  SubdomainDiscoveryResult,
  SubdomainDiscoverySource,
  SubdomainDnsResolver,
  ThirdPartyCnameClassification,
} from './subdomain-discovery-types.ts'

const DEFAULT_CT_TIMEOUT_MS = 15_000
const DEFAULT_CERTSPOTTER_TIMEOUT_MS = 10_000
const DEFAULT_HACKERTARGET_TIMEOUT_MS = 8_000
const DEFAULT_RETRY_DELAY_MS = 350
const DEFAULT_DNS_TIMEOUT_MS = 3_000
const DEFAULT_DNS_CONCURRENCY = 12
const DEFAULT_MAX_CANDIDATES = 80
const DEFAULT_RUN_DISCOVERY_TIMEOUT_MS = 15_000


export interface ScopeRankableAsset {
  id?: string
  origin: string
  source?: string
  thirdParty?: boolean
  includeSubdomains?: boolean
  dnsSource?: unknown
}

export interface ScopeRankingOptions {
  maxAssets?: number
  includeThirdParty?: boolean
  includeBulkDns?: boolean
}

export interface RankedScopeAsset<T extends ScopeRankableAsset = ScopeRankableAsset> {
  asset: T
  score: number
  apex: string | null
  sameApexAsSeed: boolean
  depth: number
  noisy: boolean
}

const SCOPE_HIGH_VALUE_TIER1: ReadonlySet<string> = new Set([
  'api', 'app', 'auth', 'admin', 'billing', 'oauth', 'sso', 'login', 'portal',
  'dashboard', 'console', 'graphql', 'gateway', 'accounts', 'account',
])

const SCOPE_HIGH_VALUE_TIER2: ReadonlySet<string> = new Set([
  'www', 'pay', 'payments', 'checkout', 'mcp', 'cloud', 'engine', 'internal',
  'staging', 'stage', 'dev', 'beta', 'sandbox', 'studio', 'web', 'my', 'id',
  'identity', 'token', 'webhooks', 'webhook', 'docs', 'blog', 'status',
])

function canonicalOriginKey(origin: string): string {
  try {
    return new URL(origin).origin.toLowerCase()
  } catch {
    return origin.trim().toLowerCase().replace(/\/+$/, '')
  }
}

export function isDiscoveredSubdomainSource(source?: string): boolean {
  return (
    source === 'subdomain_discovery'
    || source === 'phase0_ct_discovery'
    || source === 'phase0_subdomain_discovery'
  )
}

/**
 * Canonical PSL-backed scope ranking helper for Scope Review (`consent.tsx`) and
 * server-side asset prioritization:
 * - Resolves registrable apex via PSL (correctly handling `.co.uk`, `.com.au`,
 *   multi-part ccTLDs, nested subdomains, and non-443 origins).
 * - Refuses to collapse shared multi-tenant PSL private suffixes (`*.vercel.app`,
 *   `*.github.io`, etc.) across unrelated tenants.
 * - Computes subdomain depth relative to the PSL registrable apex so multi-part
 *   ccTLDs (`api.acme.co.uk`) are never penalized relative to `.com` domains.
 * - Ranks seeds > repo/spec > exact apex > Tier-1 prefixes > Tier-2 prefixes >
 *   standard subdomains > noisy preview sprawl > foreign apex / third-party CNAMEs.
 */
export function rankScopeAssets<T extends ScopeRankableAsset>(
  assets: readonly T[],
  seedOrigins: readonly string[],
  options: ScopeRankingOptions = {},
): RankedScopeAsset<T>[] {
  const seedOriginSet = new Set(seedOrigins.map(canonicalOriginKey))
  const seedHostSet = new Set(seedOrigins.map(extractOriginHostname).filter(Boolean))
  const seedApexes = new Set<string>()
  for (const seed of seedOrigins) {
    const seedHost = extractOriginHostname(seed)
    if (!seedHost || isMultiTenantPublicSuffix(seedHost)) continue
    const apex = registrableApex(seed)
    if (apex && !isMultiTenantPublicSuffix(apex)) {
      seedApexes.add(apex)
    }
  }

  const ranked: Array<RankedScopeAsset<T> & { _idx: number; _hostLen: number }> = []

  for (let idx = 0; idx < assets.length; idx += 1) {
    const asset = assets[idx]!
    if (options.includeThirdParty === false && asset.thirdParty) continue
    const isBulkDns = Boolean(asset.dnsSource) && !isDiscoveredSubdomainSource(asset.source)
    if (options.includeBulkDns === false && isBulkDns) continue

    const host = extractOriginHostname(asset.origin)
    const apex = registrableApex(asset.origin)
    const originKey = canonicalOriginKey(asset.origin)
    const isExactSeed = seedOriginSet.has(originKey) || (seedHostSet.has(host) && !isDiscoveredSubdomainSource(asset.source))
    const isSharedTenant = host ? isMultiTenantPublicSuffix(host) : false
    const sameApexAsSeed = isExactSeed || (
      !isSharedTenant && apex !== null && seedApexes.has(apex)
    )

    let relativePrefix = ''
    let depth = 0
    if (apex && host === apex) {
      depth = 0
    } else if (apex && host.endsWith(`.${apex}`)) {
      relativePrefix = host.slice(0, -(apex.length + 1))
      depth = relativePrefix.split('.').filter(Boolean).length
    } else if (host) {
      const parts = host.split('.').filter(Boolean)
      depth = Math.max(0, parts.length - 2)
      relativePrefix = depth > 0 ? parts.slice(0, depth).join('.') : ''
    }

    const firstLabel = relativePrefix ? (relativePrefix.split('.')[0] ?? '') : ''
    const noisy = relativePrefix ? sprawlPatternKey(relativePrefix) !== null : false

    const src = (asset.source ?? '').toLowerCase()
    let score: number
    if (isExactSeed || src === 'project seed' || (!asset.dnsSource && !isDiscoveredSubdomainSource(asset.source) && src === '')) {
      score = 1000
    } else if (/repo|spec|openapi|swagger|github|graphql/.test(src)) {
      score = 850
    } else if (depth === 0 && sameApexAsSeed) {
      score = 760
    } else if (noisy) {
      score = 50
    } else if (SCOPE_HIGH_VALUE_TIER1.has(firstLabel)) {
      score = Math.max(300, 700 - Math.max(0, depth - 1) * 40)
    } else if (SCOPE_HIGH_VALUE_TIER2.has(firstLabel)) {
      score = Math.max(200, 550 - Math.max(0, depth - 1) * 40)
    } else {
      score = Math.max(100, 440 - depth * 40)
    }

    if (seedOrigins.length > 0 && !sameApexAsSeed) {
      score -= 200
    }
    if (asset.thirdParty) {
      score -= 500
    }

    ranked.push({
      asset,
      score,
      apex,
      sameApexAsSeed,
      depth,
      noisy,
      _idx: idx,
      _hostLen: host.length,
    })
  }

  ranked.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score
    if (a.depth !== b.depth) return a.depth - b.depth
    if (a._hostLen !== b._hostLen) return a._hostLen - b._hostLen
    const cmp = a.asset.origin.localeCompare(b.asset.origin)
    return cmp !== 0 ? cmp : a._idx - b._idx
  })

  const limited = options.maxAssets !== undefined
    ? ranked.slice(0, Math.max(0, Math.floor(options.maxAssets)))
    : ranked

  return limited.map(({ asset, score, apex, sameApexAsSeed, depth, noisy }) => ({
    asset,
    score,
    apex,
    sameApexAsSeed,
    depth,
    noisy,
  }))
}

/** Alias for `rankScopeAssets` for discoverability by UI and planner callers. */
export const rankDiscoveredAssets = rankScopeAssets


export function extractCtCandidates(
  entries: readonly { name_value?: unknown; common_name?: unknown }[],
  apex: string,
  excludedHosts: ReadonlySet<string>,
  maxCandidates = DEFAULT_MAX_CANDIDATES,
): string[] {
  const normalizedApex = normalizeHostname(apex)
  const found = new Set<string>(collectCtHosts(entries, normalizedApex, excludedHosts))

  const wwwHost = `www.${normalizedApex}`
  if (!excludedHosts.has(wwwHost) && VALID_HOSTNAME_RE.test(wwwHost)) {
    found.add(wwwHost)
  }

  return rankAndCapCandidates(found, normalizedApex, maxCandidates, { collapseSprawl: false })
}

export function extractCertspotterCandidates(
  entries: readonly { dns_names?: unknown }[],
  apex: string,
  excludedHosts: ReadonlySet<string>,
  maxCandidates = DEFAULT_MAX_CANDIDATES,
): string[] {
  const normalizedApex = normalizeHostname(apex)
  const found = new Set<string>()
  for (const entry of entries) {
    if (!Array.isArray(entry?.dns_names)) continue
    for (const raw of entry.dns_names) {
      if (typeof raw !== 'string') continue
      const host = normalizeCandidateHost(raw, normalizedApex, excludedHosts)
      if (host) found.add(host)
    }
  }
  return rankAndCapCandidates(found, normalizedApex, maxCandidates)
}

export function extractHackerTargetCandidates(
  body: string,
  apex: string,
  excludedHosts: ReadonlySet<string>,
  maxCandidates = DEFAULT_MAX_CANDIDATES,
): { hosts: string[]; rateLimitedOrError: string | null } {
  const normalizedApex = normalizeHostname(apex)
  const trimmed = body.trim()
  if (!trimmed) return { hosts: [], rateLimitedOrError: null }
  if (/^(?:API count exceeded|error\b)/i.test(trimmed)) {
    return { hosts: [], rateLimitedOrError: trimmed.slice(0, 120) }
  }
  const found = new Set<string>()
  for (const line of trimmed.split(/\r?\n/)) {
    const cleanLine = line.trim()
    if (!cleanLine || /API count exceeded/i.test(cleanLine)) continue
    const commaIdx = cleanLine.indexOf(',')
    if (commaIdx <= 0) continue
    const hostToken = cleanLine.slice(0, commaIdx)
    const host = normalizeCandidateHost(hostToken, normalizedApex, excludedHosts)
    if (host) found.add(host)
  }
  return { hosts: rankAndCapCandidates(found, normalizedApex, maxCandidates), rateLimitedOrError: null }
}

export async function defaultSubdomainDnsResolver(
  hostname: string,
  signal?: AbortSignal,
  timeoutMs = DEFAULT_DNS_TIMEOUT_MS,
): Promise<DnsLookupResult> {
  if (signal?.aborted) return { cnames: [], addresses: [] }
  const [cnames, ipv4, ipv6] = await Promise.all([
    resolveCnameChain(hostname, timeoutMs, signal),
    withTimeout(resolve4(hostname).catch(() => [] as string[]), timeoutMs, [] as string[]),
    withTimeout(resolve6(hostname).catch(() => [] as string[]), timeoutMs, [] as string[]),
  ])
  return {
    cnames: cnames.filter(Boolean),
    addresses: [...ipv4, ...ipv6].filter(Boolean),
  }
}


/**
 * Duplicate-pass elimination (SPEEDUP-DYAD S1): the scope-review pass (`discovery.subdomains_discovered`,
 * `runDiscoverySubdomainsForRun`) and the Phase-0 pass (`phase0.subdomains_discovered`) query the SAME
 * apexes seconds apart. A clean (no source errors, not aborted, under the candidate cap) per-apex
 * snapshot is reused for `KOVO_SUBDOMAIN_REUSE_TTL_MS` (default 120s, `0` disables, max 10m) when the
 * resolver/fetch dependencies and config are identical. Reuse is refused (fresh pass) whenever it could
 * hide a host the fresh pass would surface: an earlier seed host under the apex that is not excluded now,
 * or an apex whose earlier emission hit `maxCandidates`.
 */
const SUBDOMAIN_REUSE_TTL_MS = 120_000
const SUBDOMAIN_REUSE_MAX_APEXES = 256

interface ApexDiscoverySnapshot {
  at: number
  fetchRef: unknown
  resolverRef: unknown
  configKey: string
  seedHosts: string[]
  wildcard: boolean
  entries: DiscoveredSubdomain[]
}

const recentApexDiscoveries = new Map<string, ApexDiscoverySnapshot>()

function resolveSubdomainReuseTtlMs(envValue = process.env.KOVO_SUBDOMAIN_REUSE_TTL_MS): number {
  const parsed = Number.parseInt((envValue ?? '').trim(), 10)
  if (!Number.isFinite(parsed) || parsed < 0) return SUBDOMAIN_REUSE_TTL_MS
  return Math.min(parsed, 600_000)
}

function subdomainReuseConfigKey(options: SubdomainDiscoveryOptions): string {
  return `${Boolean(options.allowLocal)}|${Math.max(1, Math.min(options.maxCandidates ?? DEFAULT_MAX_CANDIDATES, 200))}`
}

function isHostUnderApex(host: string, apex: string): boolean {
  return host === apex || host.endsWith(`.${apex}`)
}

function seedHostsOf(origins: readonly string[]): Set<string> {
  const hosts = new Set<string>()
  for (const origin of origins) {
    try { hosts.add(normalizeHostname(new URL(origin).hostname)) } catch { /* malformed origin: skipped by the pass itself */ }
  }
  return hosts
}

function reuseRecentSubdomainDiscovery(
  origins: readonly string[],
  options: SubdomainDiscoveryOptions,
): SubdomainDiscoveryResult | null {
  const ttlMs = resolveSubdomainReuseTtlMs()
  if (ttlMs <= 0 || options.signal?.aborted) return null
  const allowLocal = Boolean(options.allowLocal)
  const configKey = subdomainReuseConfigKey(options)
  const fetchRef = options.fetchImpl ?? globalThis.fetch
  const resolverRef = options.dnsResolver ?? null
  const now = Date.now()
  const seedHosts = seedHostsOf(origins)
  const skippedOrigins: string[] = []
  const apexToParent = new Map<string, string>()
  for (const origin of origins) {
    let host: string
    try { host = normalizeHostname(new URL(origin).hostname) } catch { skippedOrigins.push(origin); continue }
    const apex = isSharedPaasHost(host) || isMultiTenantSaasHost(host) ? null : extractDiscoverableApex(origin, { allowLocal })
    if (!apex) { skippedOrigins.push(origin); continue }
    if (!apexToParent.has(apex)) apexToParent.set(apex, origin)
  }
  if (apexToParent.size === 0) return null
  const snapshots: Array<[string, ApexDiscoverySnapshot]> = []
  for (const apex of apexToParent.keys()) {
    const snap = recentApexDiscoveries.get(apex)
    if (!snap || now - snap.at > ttlMs || snap.configKey !== configKey) return null
    if (snap.fetchRef !== fetchRef || snap.resolverRef !== resolverRef) return null
    if (snap.seedHosts.some(h => !seedHosts.has(h))) return null
    snapshots.push([apex, snap])
  }
  const seenOrigins = new Set<string>(origins.map(canonicalOriginKey))
  const discovered: DiscoveredSubdomain[] = []
  for (const [apex, snap] of snapshots) {
    const parentOrigin = apexToParent.get(apex)!
    for (const entry of snap.entries) {
      if (seedHosts.has(entry.hostname)) continue
      const origin = formatSubdomainOrigin(entry.hostname, parentOrigin)
      const originKey = canonicalOriginKey(origin)
      if (seenOrigins.has(originKey)) continue
      seenOrigins.add(originKey)
      discovered.push({ ...entry, origin, parentOrigin, cnames: [...entry.cnames], addresses: [...entry.addresses], ...(entry.sources ? { sources: [...entry.sources] } : {}) })
    }
  }
  if (discovered.length > 0 && options.onBatch) {
    try { options.onBatch(discovered) } catch { /* incremental batch consumer errors must never disrupt discovery */ }
  }
  const queriedApexes = [...apexToParent.keys()]
  return {
    discovered,
    queriedApexes,
    skippedOrigins,
    warnings: [],
    wildcardApexes: snapshots.filter(([, snap]) => snap.wildcard).map(([apex]) => apex),
    reusedApexes: queriedApexes,
  }
}

function rememberSubdomainDiscovery(
  origins: readonly string[],
  options: SubdomainDiscoveryOptions,
  result: SubdomainDiscoveryResult,
): SubdomainDiscoveryResult {
  if (resolveSubdomainReuseTtlMs() <= 0 || options.signal?.aborted) return result
  const maxCandidates = Math.max(1, Math.min(options.maxCandidates ?? DEFAULT_MAX_CANDIDATES, 200))
  const seedHosts = [...seedHostsOf(origins)]
  const wildcard = new Set(result.wildcardApexes ?? [])
  const now = Date.now()
  for (const apex of result.queriedApexes) {
    const entries = result.discovered.filter(d => d.apexDomain === apex)
    const unclean = result.warnings.some(w => w.includes(`for ${apex}:`)) || entries.length >= maxCandidates
    recentApexDiscoveries.delete(apex)
    if (unclean) continue
    recentApexDiscoveries.set(apex, {
      at: now,
      fetchRef: options.fetchImpl ?? globalThis.fetch,
      resolverRef: options.dnsResolver ?? null,
      configKey: subdomainReuseConfigKey(options),
      seedHosts: seedHosts.filter(h => isHostUnderApex(h, apex)),
      wildcard: wildcard.has(apex),
      entries: entries.map(e => ({ ...e, cnames: [...e.cnames], addresses: [...e.addresses], ...(e.sources ? { sources: [...e.sources] } : {}) })),
    })
  }
  while (recentApexDiscoveries.size > SUBDOMAIN_REUSE_MAX_APEXES) {
    const oldest = recentApexDiscoveries.keys().next().value
    if (oldest === undefined) break
    recentApexDiscoveries.delete(oldest)
  }
  return result
}

/**
 * Multi-source resilient passive + wildcard-safe DNS subdomain discovery:
 * - `crt.sh` (15s timeout, 1 fast retry on 429/502/503/504)
 * - Certspotter public issuances API (10s timeout)
 * - HackerTarget hostsearch API (8s timeout)
 * - Wildcard-safe common-prefix DNS sweep (~60 high-value prefixes, skipped if random label resolves)
 * Preserves the seed origin's scheme (`http:` / `https:`) and explicit non-default ports
 * (e.g. `:8443`, `:8080`). Skips localhost, IP literals, and PSL private multi-tenant PaaS
 * suffixes with zero network calls; local/internal suffixes run DNS sweep only when
 * `options.allowLocal` is enabled (never leaking internal names to public CT APIs).
 */
export async function discoverSubdomainsForOrigins(
  origins: readonly string[],
  options: SubdomainDiscoveryOptions = {},
): Promise<SubdomainDiscoveryResult> {
  const reused = reuseRecentSubdomainDiscovery(origins, options)
  if (reused) return reused
  const fetchFn = options.fetchImpl ?? fetch
  const ctTimeoutMs = Math.max(500, Math.min(options.ctTimeoutMs ?? DEFAULT_CT_TIMEOUT_MS, 30_000))
  const certspotterTimeoutMs = Math.max(500, Math.min(options.certspotterTimeoutMs ?? DEFAULT_CERTSPOTTER_TIMEOUT_MS, 20_000))
  const hackerTargetTimeoutMs = Math.max(500, Math.min(options.hackerTargetTimeoutMs ?? DEFAULT_HACKERTARGET_TIMEOUT_MS, 20_000))
  const retryDelayMs = Math.max(0, Math.min(options.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS, 3_000))
  const dnsTimeoutMs = Math.max(200, Math.min(options.dnsTimeoutMs ?? DEFAULT_DNS_TIMEOUT_MS, 10_000))
  const dnsConcurrency = Math.max(1, Math.min(options.dnsConcurrency ?? DEFAULT_DNS_CONCURRENCY, 24))
  const maxCandidates = Math.max(1, Math.min(options.maxCandidates ?? DEFAULT_MAX_CANDIDATES, 200))
  const allowLocal = Boolean(options.allowLocal)
  const dnsResolver: SubdomainDnsResolver = options.dnsResolver
    ?? ((host, sig) => defaultSubdomainDnsResolver(host, sig, dnsTimeoutMs))

  const skippedOrigins: string[] = []
  const excludedHosts = new Set<string>()
  const apexToParent = new Map<string, string>()

  for (const origin of origins) {
    let seedHost: string
    try {
      const parsed = new URL(origin)
      seedHost = normalizeHostname(parsed.hostname)
      excludedHosts.add(seedHost)
    } catch {
      skippedOrigins.push(origin)
      continue
    }
    if (isSharedPaasHost(seedHost) || isMultiTenantSaasHost(seedHost)) {
      skippedOrigins.push(origin)
      continue
    }
    const apex = extractDiscoverableApex(origin, { allowLocal })
    if (!apex) {
      skippedOrigins.push(origin)
      continue
    }
    // R2-H-5: Check third-party CNAME ownership on subdomain seeds before using them as discovery anchors.
    if (seedHost !== apex) {
      try {
        const seedDns = await withTimeout(
          dnsResolver(seedHost, options.signal),
          dnsTimeoutMs,
          { cnames: [], addresses: [] },
        )
        const seedCnames = (seedDns.cnames ?? []).map(normalizeHostname).filter(Boolean)
        if (classifyThirdPartyCname(seedCnames, seedHost).thirdParty) {
          skippedOrigins.push(origin)
          continue
        }
      } catch {
        // Best-effort DNS check for seed CNAME ownership
      }
    }
    if (!apexToParent.has(apex)) {
      apexToParent.set(apex, origin)
    }
  }

  if (apexToParent.size === 0 || options.signal?.aborted) return { discovered: [], queriedApexes: [], skippedOrigins, warnings: [], wildcardApexes: [] }

  const queriedApexes = [...apexToParent.keys()]
  const warnings: string[] = []
  const wildcardApexes: string[] = []
  const discovered: DiscoveredSubdomain[] = []
  const seenOrigins = new Set<string>(origins.map(canonicalOriginKey))

  const pass: ApexDiscoveryPass = {
    options,
    fetchFn,
    dnsResolver,
    ctTimeoutMs,
    certspotterTimeoutMs,
    hackerTargetTimeoutMs,
    retryDelayMs,
    dnsTimeoutMs,
    dnsConcurrency,
    maxCandidates,
    excludedHosts,
    seenOrigins,
    discovered,
    warnings,
    wildcardApexes,
    originKey: canonicalOriginKey,
    extractors: { certspotter: extractCertspotterCandidates, hackerTarget: extractHackerTargetCandidates },
  }

  for (const apex of queriedApexes) {
    if (options.signal?.aborted) break
    await discoverApexSubdomains(pass, apex, apexToParent.get(apex)!)
  }

  return rememberSubdomainDiscovery(origins, options, { discovered, queriedApexes, skippedOrigins, warnings, wildcardApexes })
}

export interface RunDiscoverySubdomainsOptions extends SubdomainDiscoveryOptions {
  timeoutMs?: number
}

export interface RunDiscoverySubdomainsResult {
  skipped: boolean
  reason?: string
  discovery: SubdomainDiscoveryResult
  addedOrigins: string[]
  thirdPartyOrigins: string[]
  totalCandidates: number
}

/**
 * Pre-scope-review subdomain discovery for a run:
 * - Skips `local-lab`, `prepared`, localhost, IP literal, and PSL private PaaS seeds with zero network calls.
 * - Discovers live subdomains across multi-source passive CT APIs + wildcard-safe common-prefix DNS sweep,
 *   preserving seed scheme and explicit non-default ports.
 * - Persists discovered hosts into `project_assets` and `run.candidates` (unapproved until scope approval)
 *   so the Scope Review screen displays all live subdomains immediately.
 */
export async function runDiscoverySubdomainsForRun(
  storage: Store,
  runId: string,
  options: RunDiscoverySubdomainsOptions = {},
): Promise<RunDiscoverySubdomainsResult> {
  const run = storage.run(runId)
  const detail = storage.projectDetail(run.projectId)
  const { project } = detail

  const emptyDiscovery: SubdomainDiscoveryResult = {
    discovered: [],
    queriedApexes: [],
    skippedOrigins: [],
    warnings: [],
    wildcardApexes: [],
  }

  if (project.environment !== 'public') {
    return {
      skipped: true,
      reason: 'non_public_environment',
      discovery: emptyDiscovery,
      addedOrigins: [],
      thirdPartyOrigins: [],
      totalCandidates: run.candidates.length,
    }
  }

  if (run.sourceMode === 'prepared') {
    return {
      skipped: true,
      reason: 'prepared_source_mode',
      discovery: emptyDiscovery,
      addedOrigins: [],
      thirdPartyOrigins: [],
      totalCandidates: run.candidates.length,
    }
  }

  const seedOrigins = [...new Set([
    ...project.seeds,
    ...detail.assets
      .filter(a => !a.thirdParty && !a.dnsSource && !a.source.startsWith('phase0_') && !a.source.startsWith('subdomain_discovery'))
      .map(a => a.origin),
  ])]

  if (!seedOrigins.some(isPublicDiscoverableOrigin)) {
    return {
      skipped: true,
      reason: 'no_public_seeds',
      discovery: {
        ...emptyDiscovery,
        skippedOrigins: seedOrigins,
      },
      addedOrigins: [],
      thirdPartyOrigins: [],
      totalCandidates: run.candidates.length,
    }
  }

  const timeoutMs = Math.max(500, Math.min(options.timeoutMs ?? DEFAULT_RUN_DISCOVERY_TIMEOUT_MS, 60_000))
  const boundedSignal = combineSignals(options.signal, timeoutMs)

  const addedOrigins: string[] = []
  const thirdPartyOrigins: string[] = []
  const reclassifiedOrigins: string[] = []
  const persistedOrigins = new Set<string>()

  const persistBatch = (batch: DiscoveredSubdomain[], emitBatchEvent: boolean) => {
    const batchAdded: string[] = []
    for (const sub of batch) {
      if (persistedOrigins.has(sub.origin)) continue
      persistedOrigins.add(sub.origin)
      const dnsSource = buildDnsSource(sub)
      const latestRun = storage.run(runId)
      const res = storage.suggestCandidateHost(latestRun, sub.origin, 'subdomain_discovery', sub.thirdParty, dnsSource)
      if (res.reclassified) reclassifiedOrigins.push(sub.origin)
      if (res.added) {
        addedOrigins.push(sub.origin)
        batchAdded.push(sub.origin)
        if (sub.thirdParty) thirdPartyOrigins.push(sub.origin)
      }
    }
    if (emitBatchEvent && batchAdded.length > 0) {
      storage.event(
        runId,
        'discovery.subdomains_batch',
        `Discovered ${batchAdded.length} live ${batchAdded.length === 1 ? 'subdomain' : 'subdomains'} (${addedOrigins.length} total so far).`,
        {
          addedCount: batchAdded.length,
          totalAddedCount: addedOrigins.length,
          addedOrigins: batchAdded,
        },
      )
    }
  }

  const discovery = await discoverSubdomainsForOrigins(seedOrigins, {
    ...options,
    signal: boundedSignal,
    onBatch: batch => {
      persistBatch(batch, true)
      options.onBatch?.(batch)
    },
  })

  // Ensure any remaining entries not already persisted during streaming are recorded
  persistBatch(discovery.discovered, false)

  const finalRun = storage.run(runId)
  storage.event(
    runId,
    'discovery.subdomains_discovered',
    `Subdomain discovery checked ${discovery.queriedApexes.length} apex ${discovery.queriedApexes.length === 1 ? 'domain' : 'domains'}: ${discovery.discovered.length} live (${addedOrigins.length} newly added to scope review, ${thirdPartyOrigins.length} third-party CNAME).`,
    {
      queriedApexes: discovery.queriedApexes,
      skippedOrigins: discovery.skippedOrigins,
      wildcardApexes: discovery.wildcardApexes ?? [],
      discoveredCount: discovery.discovered.length,
      addedCount: addedOrigins.length,
      thirdPartyCount: thirdPartyOrigins.length,
      addedOrigins,
      thirdPartyOrigins,
      reclassifiedOrigins,
      warnings: discovery.warnings,
    },
  )

  return {
    skipped: false,
    discovery,
    addedOrigins,
    thirdPartyOrigins,
    totalCandidates: finalRun.candidates.length,
  }
}
