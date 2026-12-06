import { resolveTargetLoadPolicy } from '../../../../target-load-policy.ts'
import { createPhase0Semaphore } from '../../phase0-concurrency.ts'
import type { SiblingVerbOriginSnapshot } from '../../phase0-sibling-verbs.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import {
  CSRF_PARAM_RE,
  OBJECT_ID_PARAM_RE,
  isSafeParamName,
  normalizeDiscoveryTemplate,
  type RouteMapParamBinding,
} from '../js-harvest.ts'
import { normalizeRouteTemplate } from '../../../../core/url/route-template.ts'
import {
  isDefaultLowPrivPersona,
  rankPersonasLowestPrivFirst,
  type RankedPersona,
} from '../../../../persona-privilege.ts'
import type { EndpointRow } from '../../../../store.ts'
import type { EndpointSource } from '../../../../../domain.ts'
import {
  extractResponseStructuralSignals,
  type ResponseSignalEdgeKind,
} from '../../../../resource-harvest.ts'
import { ENDPOINT_PAGE_SIZE, listEndpointsPaged } from '../surface-catalog.ts'
import type { BrokerExchangeResult } from '../../../../boundary/transport/broker.ts'

/** Per-origin ranked persona spine, kept so crawl-time selection re-applies live persona rejection. */
const rankedPersonasByOrigin = new WeakMap<Phase0OriginCtx, readonly RankedPersona<string>[]>()

const sharesTenant = (a: readonly string[], b: readonly string[]): boolean =>
  a.some(tenant => b.includes(tenant))

/** Tenants unknown on either side cannot prove a shared tenant, so they never disqualify a candidate. */
const disjointTenants = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === 0 || b.length === 0 || !sharesTenant(a, b)

/**
 * Stratified representative persona selection for the Phase-0 browser crawl: up to one highest-privilege
 * primary-tenant owner/admin, one same-tenant lower-privilege member, and one peer-tenant owner/admin, in that order.
 * The primary tenant is the lowest-privilege member's tenant (the default discovery actor); revoked/stale and
 * multi-tenant personas never qualify. Without any elevated persona, the low-privilege-first fallback is unchanged
 * (low-privilege personas, else every usable persona; `[]` means anonymous-only).
 */
export function selectStratifiedCrawlPersonas(
  ranked: readonly RankedPersona<string>[],
  usable: (handle: string) => boolean = () => true,
): string[] {
  const live = ranked.filter(entry => usable(entry.item) && !entry.cls.revokedStale)
  const lowPriv = live.filter(entry => isDefaultLowPrivPersona(entry.cls))
  // Highest privilege first; configured order breaks ties (never alphabetical).
  const elevated = live
    .filter(entry => entry.cls.elevated && !entry.cls.multiTenant)
    .sort((a, b) => b.cls.rank - a.cls.rank || a.configIndex - b.configIndex)
  if (elevated.length === 0) {
    const fallback = lowPriv.length > 0 ? lowPriv : live
    return fallback.map(entry => entry.item)
  }
  const anchor = lowPriv[0]
  const primaryTenants = anchor?.cls.tenants ?? []
  const owner =
    elevated.find(entry => sharesTenant(entry.cls.tenants, primaryTenants)) ?? elevated[0]!
  const ownerTenants = owner.cls.tenants.length > 0 ? owner.cls.tenants : primaryTenants
  // Same-tenant member first, then a member whose tenant is unknown, then the default discovery actor.
  const member =
    lowPriv.find(entry => sharesTenant(entry.cls.tenants, ownerTenants)) ??
    lowPriv.find(entry => entry.cls.tenants.length === 0) ??
    anchor
  const peer = elevated.find(
    entry => entry !== owner && disjointTenants(entry.cls.tenants, ownerTenants),
  )
  return [owner, member, peer]
    .filter((entry): entry is RankedPersona<string> => Boolean(entry))
    .map(entry => entry.item)
}

/** Crawl-time stratified persona set for one origin (live-rejected / out-of-allowlist personas excluded). */
export function stratifiedCrawlPersonasFor(oc: Phase0OriginCtx): string[] {
  const ranked = rankedPersonasByOrigin.get(oc) ?? []
  return selectStratifiedCrawlPersonas(ranked, handle => Boolean(oc.personaForOrigin(handle)))
}

/** Primary owner/admin of the stratified crawl set (first slot when elevated), else undefined. */
export function stratifiedPrimaryOwnerFor(oc: Phase0OriginCtx): string | undefined {
  const ranked = rankedPersonasByOrigin.get(oc) ?? []
  const first = stratifiedCrawlPersonasFor(oc)[0]
  return ranked.find(entry => entry.item === first)?.cls.elevated ? first : undefined
}

export function phase0PrepareOriginPool(run: Phase0RunCtx): void {
  const { normalizedOrigins } = run
  // 2. Live Black-Box / Grey-Box Pass (100% through RequestBroker, bounded multi-host pool)
  const hostsTotal = normalizedOrigins.length
  run.hostsTotal = hostsTotal
  const {
    phase0OriginConcurrency: originConcurrency,
    phase0BrowserConcurrency: browserConcurrency,
  } = resolveTargetLoadPolicy().lanes
  run.originConcurrency = originConcurrency
  const browserSemaphore = createPhase0Semaphore(browserConcurrency)
  run.browserSemaphore = browserSemaphore
  run.hostsDone = 0
  run.hostsStarted = 0
  const siblingVerbOrigins = new Map<string, SiblingVerbOriginSnapshot>()
  run.siblingVerbOrigins = siblingVerbOrigins
}

export function phase0OriginOpen(run: Phase0RunCtx, oc: Phase0OriginCtx): boolean | void {
  const { signal, grant, emitPhase0Stage, hostsTotal } = run
  const { origin } = oc
  if (signal.aborted) {
    run.stoppedReason = 'aborted'
    return true
  }
  if (!grant.canRead(origin)) {
    run.stoppedReason = 'scope_revoked'
    run.hostsDone += 1
    return true
  }

  run.hostsStarted += 1
  emitPhase0Stage(
    'host_fingerprint',
    `Fingerprinting ${origin} (${run.hostsStarted}/${hostsTotal}).`,
    {
      origin,
      hostsDone: run.hostsDone,
      hostsTotal,
      force: run.hostsStarted === 1,
    },
  )

  oc.originUsed = 0
  oc.consecutiveDeadResponses = 0
  oc.healthyResponses = 0
  oc.htmlResponsesObserved = 0
  oc.deadHostReason = null
  const edgeWallDistinctPaths = new Set<string>()
  oc.edgeWallDistinctPaths = edgeWallDistinctPaths
  oc.edgeWallMatch = null
  oc.nonEdgeWallResponses = 0
  oc.edgeProtectedRecord = null
  oc.originNavigationRequests = 0
  const probedPaths = new Set<string>()
  oc.probedPaths = probedPaths
  const jsQueue: string[] = []
  oc.jsQueue = jsQueue
  const jsCursor = { i: 0 }
  oc.jsCursor = jsCursor // C9-A: declared before queueJsChunk so App Router page chunks can be inserted ahead of unprocessed vendor chunks
  const jsPageByScript = new Map<string, string>()
  oc.jsPageByScript = jsPageByScript
  const discoveredCandidatePaths: string[] = []
  oc.discoveredCandidatePaths = discoveredCandidatePaths
  const discoveredTemplates: string[] = []
  oc.discoveredTemplates = discoveredTemplates
  const idsByCollection = new Map<string, string[]>()
  oc.idsByCollection = idsByCollection
  const jsonDocCandidates: string[] = []
  oc.jsonDocCandidates = jsonDocCandidates
  const navSeeds: Array<{ path: string; depth: number }> = []
  oc.navSeeds = navSeeds
  const writeOnlyPaths = new Set<string>()
  oc.writeOnlyPaths = writeOnlyPaths
  const protectedPaths = new Set<string>()
  oc.protectedPaths = protectedPaths
  const configBindings = new Map<string, RouteMapParamBinding[]>()
  oc.configBindings = configBindings
  // Crawl-time parameter evidence, keyed by normalized route template. `fields` comes from a
  // served JSON response body; `redirectQuery` comes from a same-origin Location header.
  const paramEvidence = new Map<string, { fields: Set<string>; redirectQuery: Set<string> }>()
  oc.paramEvidence = paramEvidence
  const evidenceFor = (template: string) => {
    let evidence = paramEvidence.get(template)
    if (!evidence) {
      evidence = { fields: new Set<string>(), redirectQuery: new Set<string>() }
      paramEvidence.set(template, evidence)
    }
    return evidence
  }
  oc.evidenceFor = evidenceFor
  oc.observedFieldAttachments = 0
  oc.originHalted = false
  const rejectedPersonas = new Set<string>()
  oc.rejectedPersonas = rejectedPersonas
  oc.softCalibration = null
  oc.protectedPathsObserved = 0
  oc.jsonDocsObserved = 0
  oc.candidatePathsObserved = 0
  oc.templatesObserved = 0
  oc.jsQueueObserved = 0
  oc.jsRoutesObserved = 0
  oc.jsReqParamsObserved = 0
  oc.jsRouteTableObserved = 0
  oc.trpcProcsObserved = 0
}

export function phase0OriginReadHelpers(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  const { scoreEndpointRisk, STATIC_ASSET_RE } = run.host
  const {
    storage,
    runId,
    readPagedMetrics,
    scopeRevision,
    dynamicPaths,
    grant,
    params,
    dynamicParams,
  } = run
  const { origin, rejectedPersonas, evidenceFor } = oc
  // Surface-planning reads (nav targets, GraphQL, sibling derivation, dependency inference) must
  // see the whole stored surface. `storage.listEndpoints(runId, { origin })` pages at 500 rows by
  // default and silently truncates large apps, so every planning read goes through
  // `listEndpointsPaged` and contributes a `phase0.read_paged` metric for its phase.
  const readPaged = (phase: string, countUsed?: (rows: EndpointRow[]) => number): EndpointRow[] => {
    const rows = listEndpointsPaged(storage, runId, { origin })
    let metric = readPagedMetrics.find(entry => entry.phase === phase && entry.origin === origin)
    if (!metric) {
      metric = { phase, origin, considered: 0, used: 0, truncated: false, reads: 0, pages: 0 }
      readPagedMetrics.push(metric)
    }
    metric.considered += rows.length
    metric.used += countUsed ? countUsed(rows) : rows.length
    metric.reads += 1
    metric.pages += Math.max(1, Math.ceil(rows.length / ENDPOINT_PAGE_SIZE))
    return rows
  }
  oc.readPaged = readPaged

  const recordEndpoint = (
    method: string,
    rawPath: string,
    source: EndpointSource,
    extra?: {
      framework?: string | null
      riskScore?: number
      authRequirement?: string | null
      targetOrigin?: string
    },
  ) => {
    const epOrigin = extra?.targetOrigin ?? origin
    const pathTemplate = /(?:^|\/):[A-Za-z_][A-Za-z0-9_-]*/.test(rawPath)
      ? normalizeDiscoveryTemplate(rawPath)
      : normalizeRouteTemplate(rawPath)
    const ep = storage.upsertEndpoint({
      runId,
      scopeRevision,
      origin: epOrigin,
      method: method.toUpperCase(),
      pathTemplate,
      source,
      framework: extra?.framework ?? null,
      authRequirement: extra?.authRequirement ?? null,
      riskScore: extra?.riskScore ?? scoreEndpointRisk(method, pathTemplate),
    })
    run.endpointsDiscovered += 1
    dynamicPaths.add(pathTemplate)
    return ep
  }
  oc.recordEndpoint = recordEndpoint

  const personaForOrigin = (handle: string | undefined): string | undefined => {
    const persona =
      handle && !rejectedPersonas.has(handle) ? grant.personas?.get(handle) : undefined
    return persona && persona.originAllowlist.includes(origin) ? handle : undefined
  }
  oc.personaForOrigin = personaForOrigin
  // Lowest-privilege-first via the authoritative `classifyPersonaMetadata` spine (configured order breaks ties,
  // never alphabetical); elevated / revoked-stale / multi-tenant personas are never default discovery actors.
  const rankedOriginPersonas = rankPersonasLowestPrivFirst(params.personas ?? [], handle => {
    const p = grant.personas?.get(handle)
    return { handle, roleLabel: p?.roleLabel, privilege: p?.privilege, tenantRef: p?.tenantRef }
  })
  const orderedOriginPersonas = rankedOriginPersonas.map(entry => entry.item)
  oc.orderedOriginPersonas = orderedOriginPersonas
  const lowPrivOriginPersonas = rankedOriginPersonas
    .filter(
      entry =>
        isDefaultLowPrivPersona(entry.cls) &&
        Boolean(grant.personas?.get(entry.item)?.originAllowlist.includes(origin)),
    )
    .map(entry => entry.item)
  oc.lowPrivOriginPersonas = lowPrivOriginPersonas
  rankedPersonasByOrigin.set(oc, rankedOriginPersonas)
  const nextUsablePersona = (): string | undefined =>
    (lowPrivOriginPersonas.length > 0 ? lowPrivOriginPersonas : orderedOriginPersonas)
      .map(personaForOrigin)
      .find((c): c is string => Boolean(c))
  oc.nextUsablePersona = nextUsablePersona
  const isPersonaWideAuthInvalidation = (message: string): boolean =>
    /(?:unknown persona|persona\b[^.\n]{0,60}\b(?:not registered|revoked|invalid|not allowed for origin|not permitted for origin)|originAllowlist|session\b[^.\n]{0,60}\b(?:expired|revoked|invalidated|terminated|not found)|credential\b[^.\n]{0,60}\b(?:expired|revoked|invalidated|missing))/i.test(
      message,
    )
  oc.isPersonaWideAuthInvalidation = isPersonaWideAuthInvalidation
  // Prefer low-privilege non-admin/non-owner personas for passive Phase-0 discovery (fallback only if none exist).
  oc.discoveryPersona = nextUsablePersona()

  const harvestRedirectHop = (hopOrigin: string, targetUrl: URL): void => {
    if (hopOrigin !== origin && !grant.canRead(hopOrigin)) return
    const targetPath = targetUrl.pathname || '/'
    if (!targetPath.startsWith('/') || targetPath.startsWith('//')) return
    if (/[\r\n\0]/.test(targetPath) || STATIC_ASSET_RE.test(targetPath)) return
    const targetTmpl = normalizeDiscoveryTemplate(targetPath)
    const queryNames = [...targetUrl.searchParams.keys()].filter(name => isSafeParamName(name))
    if (hopOrigin === origin) {
      const evidence = evidenceFor(targetTmpl)
      for (const name of queryNames) {
        evidence.redirectQuery.add(name)
        dynamicParams.add(name)
      }
    } else {
      for (const name of queryNames) dynamicParams.add(name)
    }
    if (targetPath !== '/' || queryNames.length > 0) {
      const ep = recordEndpoint('GET', targetPath, 'surface_probe', { targetOrigin: hopOrigin })
      for (const name of queryNames) {
        storage.upsertEndpointParam({
          runId,
          endpointId: ep.id,
          name,
          location: 'query',
          inferredType: 'string',
          isCsrf: CSRF_PARAM_RE.test(name),
          isObjectId: OBJECT_ID_PARAM_RE.test(name),
          source: 'observed:redirect_query',
        })
        run.paramsDiscovered += 1
      }
    }
  }
  oc.harvestRedirectHop = harvestRedirectHop

  // Bounded secret-free structural signals (JSON keys, workflow headers, 202 status) per route template.
  const producerResponseSignals = new Map<
    string,
    { method: string; template: string; signals: Map<string, ResponseSignalEdgeKind> }
  >()
  oc.producerResponseSignals = producerResponseSignals
}

export function phase0OriginResponseObserver(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  const { STATIC_ASSET_RE, extractJsonFieldNames } = run.host
  const { grant } = run
  const {
    producerResponseSignals,
    origin,
    protectedPaths,
    MAX_PROTECTED_PATHS,
    evidenceFor,
    harvestRedirectHop,
  } = oc
  // Calibrated protected/API path hints for safe-template path variables (`{{discovered_*_path}}`)
  // plus wire-observed redirect query harvesting across BOTH 3xx Location headers and followed
  // `ex.redirectPaths` / `ex.redirectOrigins` hops.
  const noteDiscoveryResponse = (ex: BrokerExchangeResult): void => {
    const method = ex.method.toUpperCase()
    const bare = ex.pathAndQuery.split('?')[0] || '/'
    if (!bare.startsWith('/') || bare.startsWith('//')) return
    if (/[:{}[\]]/.test(bare) || /[\r\n\0]/.test(bare) || STATIC_ASSET_RE.test(bare)) return
    // Secret-free structural response harvesting across all 2xx/202 responses (JSON keys + headers).
    if (ex.status >= 200 && ex.status < 300 && producerResponseSignals.size < 120) {
      const extractedSignals = extractResponseStructuralSignals(ex, 24)
      if (extractedSignals.length > 0) {
        const tmpl = normalizeDiscoveryTemplate(bare)
        const sigKey = `${method} ${tmpl}`
        let bucket = producerResponseSignals.get(sigKey)
        if (!bucket) {
          bucket = { method, template: tmpl, signals: new Map() }
          producerResponseSignals.set(sigKey, bucket)
        }
        for (const sig of extractedSignals) {
          if (bucket.signals.size >= 24) break
          if (!bucket.signals.has(sig.field)) bucket.signals.set(sig.field, sig.edgeKind)
        }
      }
    }
    if (method !== 'GET' && method !== 'HEAD') return
    const is3xx = [301, 302, 303, 307, 308].includes(ex.status)
    const redirectPaths = Array.isArray(ex.redirectPaths) ? ex.redirectPaths : []
    const redirectOrigins =
      Array.isArray(ex.redirectOrigins) && ex.redirectOrigins.length > 0
        ? ex.redirectOrigins
        : [origin]
    const finalBare = (ex.finalPathAndQuery ?? ex.pathAndQuery).split('?')[0] || '/'
    const redirectedToDifferentPath =
      redirectPaths.length > 0 &&
      ((ex.finalOrigin && ex.finalOrigin !== origin) ||
        (bare.replace(/\/+$/, '') || '/') !== (finalBare.replace(/\/+$/, '') || '/'))
    if (is3xx || ex.status === 401 || ex.status === 403 || redirectedToDifferentPath) {
      if (!protectedPaths.has(bare)) {
        oc.protectedPathsObserved += 1
        if (protectedPaths.size < MAX_PROTECTED_PATHS) protectedPaths.add(bare)
      }
    }
    // Parameter evidence the crawler already holds. Bounded and passive: no extra requests.
    if (
      ex.status >= 200 &&
      ex.status < 300 &&
      /json/i.test(ex.mediaType) &&
      ex.body.length <= 262_144
    ) {
      const fields = extractJsonFieldNames(ex.body, 32)
      if (fields.length > 0) {
        const evidence = evidenceFor(normalizeDiscoveryTemplate(bare))
        for (const field of fields) evidence.fields.add(field)
      }
    }
    // Harvest redirect targets & query params across all followed in-scope redirect hops
    // (fixes dead 3xx harvesting when `safeGet` follows redirects to a final `200`).
    const allSameOrigin = redirectOrigins.every(ro => ro === origin)
    const allInScope = redirectOrigins.every(ro => ro === origin || grant.canRead(ro))
    for (let i = 0; i < redirectPaths.length; i += 1) {
      const hop = redirectPaths[i]
      if (typeof hop !== 'string' || hop.length > 2048) continue
      const isLastHop = i === redirectPaths.length - 1
      try {
        if (/^https?:\/\//i.test(hop)) {
          const target = new URL(hop)
          if (target.origin === origin || grant.canRead(target.origin)) {
            harvestRedirectHop(target.origin, target)
          }
        } else if (allSameOrigin) {
          const target = new URL(hop, origin)
          harvestRedirectHop(origin, target)
        } else if (
          isLastHop &&
          ex.finalOrigin &&
          (ex.finalOrigin === origin || grant.canRead(ex.finalOrigin))
        ) {
          const target = new URL(hop, ex.finalOrigin)
          harvestRedirectHop(ex.finalOrigin, target)
        } else if (allInScope) {
          // Intermediate cross-origin hop within approved scope: attribute to the best matching
          // in-scope redirect origin (preferring secondary origin if present, else final/initial).
          const secondary = redirectOrigins.find(ro => ro !== origin && grant.canRead(ro))
          const hopOrigin =
            secondary ?? (ex.finalOrigin && grant.canRead(ex.finalOrigin) ? ex.finalOrigin : origin)
          const target = new URL(hop, hopOrigin)
          harvestRedirectHop(hopOrigin, target)
        }
      } catch {
        /* malformed redirect hop */
      }
    }
    // Also capture a final 3xx Location header (when followRedirects is false or hop cap hit).
    if (is3xx) {
      const location = ex.respHeaders?.location ?? ex.respHeaders?.Location
      if (typeof location === 'string' && location.length <= 2048) {
        try {
          const target = new URL(location, ex.finalOrigin || origin)
          if (target.origin === origin || grant.canRead(target.origin)) {
            harvestRedirectHop(target.origin, target)
          }
        } catch {
          /* malformed Location */
        }
      }
    }
  }
  oc.noteDiscoveryResponse = noteDiscoveryResponse
}
