/**
 * Server-authoritative PSL-backed scope ranking for the run consent/review view (`runData`).
 * Lives server-side so the browser bundle never ships the vendored PSL dataset.
 */
import { isDiscoveredSubdomainSource } from '../../discovery/surface/subdomain-discovery.ts'
import type {
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  rankScopeAssets,
} from '../../discovery/surface/subdomain-discovery.ts'

export interface ServerRankedScopeAsset {
  id: string
  origin: string
  score: number
  apex: string | null
  sameApexAsSeed: boolean
  /**
   * True when this non-third-party candidate shares a registrable apex with a project seed
   * (e.g., sibling tenant `tenant-b.vendor.example` or `admin.vendor.example` for seed
   * `tenant-a.vendor.example`) but falls outside every seed's strict `autoAdmitAnchorForOrigin`
   * anchor, so it is surfaced unchecked for explicit operator opt-in (R3-H-8).
   */
  sameApexOutsideAnchor: boolean
  depth: number
  noisy: boolean
}

export interface ServerScopeRanking {
  rankedAssets: ServerRankedScopeAsset[]
  recommendedScopeAssetIds: string[]
  highSignalScopeAssetIds: string[]
}

function extractHostnameServer(origin: string): string {
  try {
    return new URL(origin).hostname.toLowerCase().replace(/\.$/, '')
  } catch {
    return origin.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').replace(/:\d+$/, '').toLowerCase().replace(/\.$/, '')
  }
}

/** Canonical `scheme://host[:port]` key so `https://a.example/`, `https://A.example` match. */
function scopeOriginKey(raw: string): string | null {
  try {
    const url = new URL(raw)
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
    return url.origin.toLowerCase().replace(/\.(?=(?::\d+)?$)/, '')
  } catch {
    return null
  }
}

/** Non-secret persona fields that name the hosts a bound test account starts on. */
export interface ScopePersonaOrigins {
  id: string
  originAllowlist?: readonly string[] | null
  loginConfig?: { loginUrl?: string | null; verifyOrigin?: string | null } | null
}

/**
 * Origins a bound persona starts on (`loginConfig.loginUrl`, `loginConfig.verifyOrigin`,
 * `originAllowlist`). Bound = listed in `approvedPersonaIds`, or every project persona when the
 * run has not bound any yet (consent phase). Third-party hosts among them are filtered later by
 * `computeServerScopeRanking`, which never pre-selects a third-party candidate for a persona.
 */
export function personaScopeOrigins(
  personas: readonly ScopePersonaOrigins[] | null | undefined,
  approvedPersonaIds: readonly string[] | null | undefined,
): string[] {
  const list = personas ?? []
  const approved = new Set(approvedPersonaIds ?? [])
  const bound = approved.size > 0 ? list.filter(p => approved.has(p.id)) : list
  const out = new Map<string, string>()
  for (const persona of bound) {
    const raw = [persona.loginConfig?.loginUrl, persona.loginConfig?.verifyOrigin, ...(persona.originAllowlist ?? [])]
    for (const value of raw) {
      if (!value) continue
      const key = scopeOriginKey(value)
      if (key && !out.has(key)) out.set(key, new URL(value).origin)
    }
  }
  return [...out.values()]
}

export interface ScopeRankingDeps {
  rankScopeAssets: typeof rankScopeAssets
  autoAdmitAnchorForOrigin: typeof autoAdmitAnchorForOrigin
  matchesAutoAdmitAnchor: typeof matchesAutoAdmitAnchor
}

/**
 * Server-authoritative PSL-backed scope ranking (`src/server/subdomain-discovery.ts` +
 * `src/server/public-suffix.ts`) so the browser bundle never ships the 142 KB PSL dataset.
 * Pre-selection is strictly anchored via `autoAdmitAnchorForOrigin` / `matchesAutoAdmitAnchor`
 * (R3-H-8) so sibling tenants sharing an unlisted vendor's apex are surfaced unchecked.
 * Dependencies are injected by `runData`'s server handler (and by tests) so the ranking stays a
 * pure function of its inputs.
 */
export function computeServerScopeRanking(
  run: {
    scopeRevision: number
    approved: readonly string[]
    candidates: readonly {
      id: string
      origin: string
      source?: string
      thirdParty: boolean
      includeSubdomains?: boolean
      dnsSource?: unknown
    }[]
  },
  project: {
    seeds: readonly string[]
    defaultScope: readonly string[]
    /** Bound persona starting origins (`personaScopeOrigins`); always pre-selected unless third-party. */
    personaOrigins?: readonly string[]
  },
  includeSubdomainOrigins: readonly string[],
  deps: ScopeRankingDeps,
  maxAutoSelect = 30,
): ServerScopeRanking {
  const cap = Math.max(1, Math.min(Math.floor(maxAutoSelect), 30))
  const isBulkDnsImport = (c: { source?: string; dnsSource?: unknown }): boolean =>
    Boolean(c.dnsSource) && !isDiscoveredSubdomainSource(c.source)

  // Compute strict auto-admit anchors across all project seeds so same-apex siblings
  // outside every seed host anchor can be labeled clearly while remaining unchecked.
  const allSeedHosts = new Set<string>()
  const allSeedAnchors = new Set<string>()
  const recordSeedAnchor = (origin: string) => {
    const h = extractHostnameServer(origin)
    if (h) allSeedHosts.add(h)
    const anchor = deps.autoAdmitAnchorForOrigin(origin)
    if (anchor) allSeedAnchors.add(anchor)
  }
  for (const seed of project.seeds) recordSeedAnchor(seed)
  for (const origin of includeSubdomainOrigins) recordSeedAnchor(origin)
  // Explicitly approved Inventory hosts and bound persona hosts are operator-named anchors:
  // they are never labeled as out-of-anchor same-apex siblings.
  for (const origin of project.defaultScope) recordSeedAnchor(origin)
  for (const origin of project.personaOrigins ?? []) recordSeedAnchor(origin)
  for (const c of run.candidates) {
    if (!c.thirdParty && !isBulkDnsImport(c) && !isDiscoveredSubdomainSource(c.source)) {
      recordSeedAnchor(c.origin)
    }
  }
  const matchesAnySeedAnchor = (origin: string): boolean => {
    const h = extractHostnameServer(origin)
    if (!h) return false
    if (allSeedHosts.has(h)) return true
    for (const anchor of allSeedAnchors) {
      if (h === anchor || deps.matchesAutoAdmitAnchor(h, anchor)) return true
    }
    return false
  }

  // Pinned candidates are selected in BOTH the recommended and the high-signal set (ahead of the
  // ranked fill): approved Inventory hosts as-is, bound persona hosts only when first-party.
  const approvedKeys = new Set(project.defaultScope.map(scopeOriginKey).filter((k): k is string => k !== null))
  const personaKeys = new Set((project.personaOrigins ?? []).map(scopeOriginKey).filter((k): k is string => k !== null))
  const pinnedIds = run.candidates
    .filter(c => {
      const key = scopeOriginKey(c.origin)
      if (!key) return false
      return approvedKeys.has(key) || (!c.thirdParty && personaKeys.has(key))
    })
    .map(c => c.id)
  const withPinned = (ids: readonly string[]): string[] => [...new Set([...pinnedIds, ...ids])]

  const computeFor = (
    effectiveRun: typeof run,
    projectDefaultScope: readonly string[],
    effectiveIncludeSubdomains: readonly string[],
  ): { ranked: ServerRankedScopeAsset[]; selectedIds: string[] } => {
    const seedOriginsForRank: string[] = []
    const autoAdmitAnchors = new Set<string>()
    for (const origin of effectiveIncludeSubdomains) {
      seedOriginsForRank.push(origin)
      const anchor = deps.autoAdmitAnchorForOrigin(origin)
      if (anchor) autoAdmitAnchors.add(anchor)
    }
    for (const c of effectiveRun.candidates) {
      if (c.includeSubdomains && !c.thirdParty) {
        seedOriginsForRank.push(c.origin)
        const anchor = deps.autoAdmitAnchorForOrigin(c.origin)
        if (anchor) autoAdmitAnchors.add(anchor)
      } else if (!c.thirdParty && !isBulkDnsImport(c) && !isDiscoveredSubdomainSource(c.source)) {
        seedOriginsForRank.push(c.origin)
      }
    }

    const rankedAll: ServerRankedScopeAsset[] = deps.rankScopeAssets(effectiveRun.candidates, seedOriginsForRank).map(entry => ({
      id: entry.asset.id,
      origin: entry.asset.origin,
      score: entry.score,
      apex: entry.apex,
      sameApexAsSeed: entry.sameApexAsSeed,
      sameApexOutsideAnchor: !entry.asset.thirdParty && entry.sameApexAsSeed && !matchesAnySeedAnchor(entry.asset.origin),
      depth: entry.depth,
      noisy: entry.noisy,
    }))

    if (effectiveRun.scopeRevision > 0) {
      return { ranked: rankedAll, selectedIds: [...effectiveRun.approved] }
    }

    const matchesAnchoredParent = (origin: string): boolean => {
      if (autoAdmitAnchors.size === 0) return false
      const h = extractHostnameServer(origin)
      if (!h) return false
      for (const anchor of autoAdmitAnchors) {
        if (deps.matchesAutoAdmitAnchor(h, anchor)) return true
      }
      return false
    }

    const pickRanked = (
      list: typeof effectiveRun.candidates,
      limit: number,
    ): string[] => {
      if (limit <= 0) return []
      if (list.length <= limit) return list.map(c => c.id)
      const chosen = new Set(deps.rankScopeAssets(list, seedOriginsForRank, { maxAssets: limit }).map(r => r.asset.id))
      return list.filter(c => chosen.has(c.id)).map(c => c.id)
    }

    const pinnedSet = new Set(pinnedIds)
    if (projectDefaultScope.length > 0) {
      const savedIds = withPinned([])
      if (autoAdmitAnchors.size === 0) return { ranked: rankedAll, selectedIds: savedIds }
      const savedSet = new Set(savedIds)
      const extraSubs = effectiveRun.candidates.filter(
        a => !savedSet.has(a.id) && !a.thirdParty && isDiscoveredSubdomainSource(a.source) && matchesAnchoredParent(a.origin),
      )
      const remaining = Math.max(0, cap - savedIds.length)
      return { ranked: rankedAll, selectedIds: withPinned(pickRanked(extraSubs, remaining)) }
    }

    const eligible = effectiveRun.candidates.filter(a => {
      if (pinnedSet.has(a.id)) return false
      if (a.thirdParty) return false
      if (isBulkDnsImport(a)) return false
      if (isDiscoveredSubdomainSource(a.source)) {
        if (autoAdmitAnchors.size > 0) return matchesAnchoredParent(a.origin)
        return false
      }
      return true
    })
    return { ranked: rankedAll, selectedIds: withPinned(pickRanked(eligible, cap - pinnedIds.length)) }
  }

  const recommended = computeFor(run, project.defaultScope, includeSubdomainOrigins)
  const highSignal = computeFor(
    { scopeRevision: 0, approved: [], candidates: run.candidates },
    [],
    includeSubdomainOrigins.length > 0 ? includeSubdomainOrigins : project.seeds,
  )

  return {
    rankedAssets: recommended.ranked,
    recommendedScopeAssetIds: recommended.selectedIds,
    highSignalScopeAssetIds: highSignal.selectedIds,
  }
}
