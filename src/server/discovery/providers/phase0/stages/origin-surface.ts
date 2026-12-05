import { randomUUID } from 'node:crypto'
import type { BrokerExchangeResult } from '../../../../boundary/transport/broker.ts'
import { bodyStructuralSignature } from '../param-provenance.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import { resolveSpaCrawlMaxPages } from '../origin-runtime.ts'
import { privilegeReasons } from '../../../explorer/access-verdict.ts'
import type { EndpointRow } from '../../../../store.ts'

export async function phase0OriginSiblingSurface(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<void> {
  const { STATIC_ASSET_RE, harvestAllowMethods, scoreEndpointRisk, sanitizePathCandidate } =
    run.host
  const {
    signal,
    perOriginCap,
    siblingDerivationEnabled,
    broker,
    requestTimeoutMs,
    runId,
    params,
    grant,
    storage,
    dynamicParams,
  } = run
  const {
    discoveredCandidatePaths,
    discoveredTemplates,
    safeGet,
    readPaged,
    origin,
    recordEndpoint,
  } = oc
  // 2c-bis. Parent-route derivation: a documented subresource (`/api/reports/summary`) implies its
  // parent resource (`/api/reports`). Bounded to a handful of read-only confirmation probes; the
  // soft-404 calibration below filters SPA catch-all responses.
  const parentProbes: string[] = []
  oc.parentProbes = parentProbes
  for (const candidatePath of [...discoveredCandidatePaths, ...discoveredTemplates]) {
    const bare = (candidatePath.split('?')[0] || '/').replace(/\/+$/, '')
    const segments = bare.split('/').filter(Boolean)
    if (segments.length < 3) continue
    const parent = `/${segments.slice(0, -1).join('/')}`
    if (/[:{}[\]]/.test(parent)) continue
    if (parentProbes.includes(parent) || discoveredCandidatePaths.includes(parent)) continue
    parentProbes.push(parent)
    if (parentProbes.length >= 6) break
  }

  // 2d-cal. Extend soft-404 calibration under the discovered API prefix: many SPAs answer unknown
  // `/api/*` paths with the same HTML shell (HTTP 200) as unknown top-level routes, while real API
  // routes answer JSON. Two extra probes keep this a cheap confirmation.
  if (
    oc.softCalibration &&
    !oc.originHalted &&
    !signal.aborted &&
    oc.originUsed + 2 <= perOriginCap - 8
  ) {
    const prefixCounts = new Map<string, number>()
    for (const candidatePath of [...discoveredCandidatePaths, ...discoveredTemplates]) {
      const prefixMatch = /^\/((?:api|rest|graphql|internal|v\d+)(?:\/v\d+)?)\//i.exec(
        candidatePath,
      )
      if (!prefixMatch) continue
      const prefix = `/${prefixMatch[1]}`
      prefixCounts.set(prefix, (prefixCounts.get(prefix) ?? 0) + 1)
    }
    const apiPrefix = [...prefixCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0]
    if (apiPrefix) {
      const token = randomUUID().replace(/-/g, '').slice(0, 12)
      const prefixProbes = [
        `${apiPrefix}/.kovo-cal-${token}`,
        `${apiPrefix}/.kovo-cal-${token}/missing`,
        `${apiPrefix}/.kovo-cal-${token}/detail/view`,
      ]
      for (const probePath of prefixProbes) {
        if (oc.originHalted || signal.aborted || oc.originUsed >= perOriginCap) break
        const ex = await safeGet(probePath)
        if (!ex) continue
        oc.softCalibration.statuses.push(ex.status)
        oc.softCalibration.mediaTypes.push(ex.mediaType)
        oc.softCalibration.lengths.push(ex.body.length)
        oc.softCalibration.signatures.push(bodyStructuralSignature(ex.body))
      }
    }
  }

  // 2d. Bounded probe of discovered route candidates (links, route maps, JS-AST/OpenAPI paths).
  // Strictly within perOriginCap; template routes are probed later with concrete ids.
  const siblingSeen = new Set<string>()
  const siblingPending = new Set<string>()
  const detailMethodsSeen = new Set<string>()
  for (const ep of readPaged('detail_methods')) {
    const template = ep.pathTemplate.split('?')[0] || '/'
    const detailBase = /^(.+)\/(?::[A-Za-z0-9_]+|\{[^}]+\}|\[[^\]]+\])$/.exec(template)?.[1]
    if (detailBase) detailMethodsSeen.add(`${detailBase}|${ep.method.toUpperCase()}`)
  }
  let siblingOptionsProbes = 0
  const recordSiblingSurface = async (
    rawCollection: string,
    sampleId?: string,
  ): Promise<number> => {
    if (!siblingDerivationEnabled) return 0
    if (siblingSeen.size >= 8) return 0
    const bare = (rawCollection.split('?')[0] || '/').replace(/\/+$/, '')
    if (!bare || bare === '/' || STATIC_ASSET_RE.test(bare)) return 0
    if (/[:{}[\]]/.test(bare)) return 0
    const segments = bare.split('/').filter(Boolean)
    if (segments.length === 0 || segments.length > 5) return 0
    const template = `${bare}/:id`
    if (siblingSeen.has(template) || siblingPending.has(template)) return 0
    siblingPending.add(template)
    try {
      // Methods the target advertises for the object route (OPTIONS is a safe, read-only request).
      let allowed = new Set<string>(['GET'])
      if (
        sampleId &&
        siblingOptionsProbes < 6 &&
        oc.originUsed < perOriginCap - 2 &&
        !oc.originHalted &&
        !signal.aborted
      ) {
        siblingOptionsProbes += 1
        try {
          const optionsEx = await broker.executeHttp(
            {
              origin,
              method: 'OPTIONS',
              pathAndQuery: `${bare}/${encodeURIComponent(sampleId)}`,
              ...(oc.discoveryPersona ? { persona: oc.discoveryPersona } : {}),
              followRedirects: false,
              timeoutMs: Math.min(6_000, requestTimeoutMs),
              runId,
              assignmentId: params.assignmentId,
            },
            grant,
            signal,
          )
          oc.originUsed += 1
          run.requestsUsed += 1
          params.onExchange?.(optionsEx)
          const advertised = harvestAllowMethods(optionsEx.respHeaders)
          if (advertised.length > 0) {
            allowed = new Set(['GET', ...advertised])
            run.methodHints += advertised.length
          }
        } catch {
          /* OPTIONS is optional; fall back to the safe GET sibling */
        }
      }
      if (siblingSeen.has(template) || siblingSeen.size >= 8) return 0
      siblingSeen.add(template)
      let added = 0
      for (const method of ['GET', 'PATCH', 'DELETE'] as const) {
        if (!allowed.has(method)) continue
        if (detailMethodsSeen.has(`${bare}|${method}`)) continue
        const ep = recordEndpoint(method, template, 'surface_probe', {
          riskScore: scoreEndpointRisk(method, template),
        })
        storage.upsertEndpointParam({
          runId,
          endpointId: ep.id,
          name: 'id',
          location: 'path',
          isObjectId: true,
          isCsrf: false,
          source: 'phase0_sibling',
        })
        dynamicParams.add('id')
        detailMethodsSeen.add(`${bare}|${method}`)
        run.siblingEndpoints += 1
        run.paramsDiscovered += 1
        added += 1
      }
      return added
    } finally {
      siblingPending.delete(template)
    }
  }
  oc.recordSiblingSurface = recordSiblingSurface
  /** A Location header that points below the requested path implies a created resource sibling. */
  const recordLocationSibling = async (
    requestPath: string,
    ex: BrokerExchangeResult,
  ): Promise<void> => {
    const rawLocation = ex.respHeaders?.location ?? ex.respHeaders?.Location
    if (!rawLocation) return
    const clean = sanitizePathCandidate(rawLocation, origin)
    if (!clean) return
    const requested = (requestPath.split('?')[0] || '/').replace(/\/+$/, '')
    const located = (clean.split('?')[0] || '/').replace(/\/+$/, '')
    if (!requested || requested === '/' || !located.startsWith(`${requested}/`)) return
    const sampleId = located.slice(requested.length + 1).split('/')[0]
    await recordSiblingSurface(requested, sampleId)
  }
  oc.recordLocationSibling = recordLocationSibling
}

export async function phase0OriginCrawl(run: Phase0RunCtx, oc: Phase0OriginCtx): Promise<void> {
  const { crawlStateGraph } = run.host
  const {
    storage,
    runId,
    perOriginCap,
    params,
    signal,
    grant,
    browserSemaphore,
    emitPhase0Stage,
    hostsTotal,
    scopeRevision,
    apqReadOnlyHashes,
    mergeRuntimeSpaRoute,
  } = run
  const {
    jsCursor,
    jsQueue,
    maxJsChunks,
    drainJs,
    origin,
    originIndex,
    lowPrivOriginPersonas,
    orderedOriginPersonas,
    noteDiscoveryResponse,
    pairedRoleKeys,
    phase0Visibility,
  } = oc
  // 2d-quater. Deferred JS drain: scripts queued after 2b (nav crawl / persona shells) are fetched now, bounded by the
  // remaining chunk budget + nav overflow lane, so their Server Action ids are extracted instead of silently unfetched.
  if (jsCursor.i < jsQueue.length && maxJsChunks > 0) {
    const before = { fetched: oc.jsFetched, cursor: jsCursor.i }
    oc.jsLateLane = true
    await drainJs()
    oc.jsLateLane = false
    storage.event(runId, 'phase0.js_late_drain', `Deferred JS drain on ${origin}.`, {
      origin,
      queued: jsQueue.length - before.cursor,
      fetched: oc.jsFetched - before.fetched,
      unattempted: jsQueue.length - jsCursor.i,
    })
  }

  // 2e. Optional browser SPA crawl when caller supplies ScopedBrowser, origin served HTML, and
  // budget remains. Bounded across live origins by `browserSemaphore` (`resolveTargetLoadPolicy().lanes`)
  // and skipped automatically on dead/525/JSON-only/static origins with 0 HTML pages.
  const remainingForCrawl = perOriginCap - oc.originUsed
  if (
    params.browser &&
    !oc.originHalted &&
    !signal.aborted &&
    remainingForCrawl >= 2 &&
    grant.canRead(origin)
  ) {
    if (oc.htmlResponsesObserved === 0) {
      run.skippedBrowserNonHtml += 1
    } else {
      try {
        await browserSemaphore.withPermit(async () => {
          if (oc.originHalted || signal.aborted || !grant.canRead(origin)) return
          const crawlBudget = Math.max(0, perOriginCap - oc.originUsed)
          if (crawlBudget < 2) return
          emitPhase0Stage(
            'crawl_state_graph',
            `Crawling SPA state graph on ${origin} (${originIndex + 1}/${hostsTotal}).`,
            { origin, hostsDone: run.hostsDone, hostsTotal },
          )
          let browserExchanges = 0
          const crawlRes = await crawlStateGraph({
            storage,
            runId,
            scopeRevision,
            origin,
            personas:
              lowPrivOriginPersonas.length > 0 ? lowPrivOriginPersonas : orderedOriginPersonas,
            maxPages: resolveSpaCrawlMaxPages(crawlBudget, hostsTotal),
            maxDepth: 3,
            budgetRemaining: crawlBudget,
            browser: params.browser!,
            grant,
            signal,
            apqVerifiedReadOnlyHashes: apqReadOnlyHashes,
            assignmentId: params.assignmentId,
            ...(params.assetOrigins ? { assetOrigins: params.assetOrigins } : {}),
            ...(params.interactiveTraversal !== undefined
              ? { interactiveTraversal: params.interactiveTraversal }
              : {}),
            ...(params.readOnlyMode !== undefined ? { readOnlyMode: params.readOnlyMode } : {}),
            onExchange: ex => {
              browserExchanges += 1
              oc.originUsed += 1
              run.requestsUsed += 1
              noteDiscoveryResponse(ex)
              return params.onExchange?.(ex)
            },
          })
          run.endpointsDiscovered += crawlRes.endpointsDiscovered
          run.paramsDiscovered += crawlRes.paramsDiscovered
          run.routeMapEndpoints += crawlRes.routeMapEndpoints ?? 0
          for (const key of crawlRes.roleRestrictedKeys ?? []) pairedRoleKeys.add(key)
          for (const [key, personas] of Object.entries(crawlRes.visibleToPersonas ?? {})) {
            const set = phase0Visibility.get(key) ?? new Set<string>()
            for (const handle of personas) set.add(handle)
            phase0Visibility.set(key, set)
          }
          for (const spaRoute of crawlRes.spaRoutes ?? []) {
            mergeRuntimeSpaRoute(spaRoute)
          }
          // Browser traffic is accounted per accepted exchange above; page visits that produced no
          // recorded exchange still consumed a broker call.
          const unaccountedPages = Math.max(0, crawlRes.pagesVisited - browserExchanges)
          oc.originUsed += unaccountedPages
          run.requestsUsed += unaccountedPages
        }, signal)
      } catch {
        if (signal.aborted) run.stoppedReason = 'aborted'
      }
    }
  }
}

export function phase0OriginClose(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  const { isPrivilegedPathTemplate } = run.host
  const {
    visibleToPersonasUnion,
    privilegedSurface,
    storage,
    runId,
    scopeRevision,
    noteTruncation,
    siblingVerbOrigins,
    perOriginCap,
    emitPhase0Stage,
    hostsTotal,
  } = run
  const {
    readPaged,
    phase0Visibility,
    pairedRoleKeys,
    origin,
    MAX_PROTECTED_PATHS,
    MAX_JSON_DOCS,
    MAX_CANDIDATE_PATHS,
    MAX_DISCOVERED_TEMPLATES,
    MAX_JS_QUEUE,
    maxJsChunks,
    jsQueue,
    jsCursor,
    MAX_JS_ROUTES_PER_CHUNK,
    MAX_JS_REQ_PARAMS_PER_CHUNK,
    MAX_JS_ROUTE_TABLE_PER_CHUNK,
    MAX_TRPC_PROCS_PER_CHUNK,
    softNotFoundResponse,
    idsByCollection,
    navVisited,
    discoveredCandidatePaths,
    probedPaths,
    lowPrivOriginPersonas,
    rejectedPersonas,
  } = oc
  // 2g. Persona-union visibility: persist `visibleToPersonas` on discovered endpoints and surface
  // admin/privileged routes immediately instead of waiting for a later probe pass.
  // One paged snapshot instead of a full-store read per visibility key.
  const endpointsByRouteKey = new Map<string, EndpointRow>()
  for (const ep of readPaged('persona_visibility')) {
    const routeKey = `${ep.method.toUpperCase()} ${ep.pathTemplate}`
    if (!endpointsByRouteKey.has(routeKey)) endpointsByRouteKey.set(routeKey, ep)
  }
  for (const [key, set] of phase0Visibility) {
    const spaceAt = key.indexOf(' ')
    const method = key.slice(0, spaceAt)
    const pathTemplate = key.slice(spaceAt + 1)
    const personas = [...set].sort()
    const merged = visibleToPersonasUnion.get(key) ?? new Set<string>()
    for (const handle of personas) merged.add(handle)
    visibleToPersonasUnion.set(key, merged)
    const rolePersonas = personas.filter(handle => handle !== 'anonymous')
    const reasons = privilegeReasons({
      key,
      personas,
      privilegedPath: isPrivilegedPathTemplate(pathTemplate),
      minPersonas: 2,
      paired: pairedRoleKeys,
    })
    if (reasons.length === 0) continue
    const entryKey = `${method} ${pathTemplate}`
    if (!privilegedSurface.some(entry => `${entry.method} ${entry.pathTemplate}` === entryKey)) {
      privilegedSurface.push({ method, pathTemplate, personas, reason: reasons.join('+') })
    }
    try {
      const existing = endpointsByRouteKey.get(entryKey)
      if (existing) {
        storage.upsertEndpoint({
          runId,
          scopeRevision,
          origin,
          method,
          pathTemplate,
          source: existing.source,
          authRequirement: rolePersonas.map(handle => `persona:${handle}`).join(',') || null,
        })
      }
    } catch {
      /* visibility tagging is best-effort */
    }
  }
  noteTruncation('protected_paths', MAX_PROTECTED_PATHS, oc.protectedPathsObserved, origin)
  noteTruncation('json_doc_candidates', MAX_JSON_DOCS, oc.jsonDocsObserved, origin)
  noteTruncation(
    'discovered_candidate_paths',
    MAX_CANDIDATE_PATHS,
    oc.candidatePathsObserved,
    origin,
  )
  noteTruncation('discovered_templates', MAX_DISCOVERED_TEMPLATES, oc.templatesObserved, origin)
  noteTruncation('js_chunk_queue', MAX_JS_QUEUE, oc.jsQueueObserved, origin)
  // Cap telemetry counts only chunks the budget actually skipped (fetched + unattempted-at-cap), never 4xx/ordering gaps.
  noteTruncation(
    'js_chunk_fetches',
    maxJsChunks,
    oc.jsFetched >= maxJsChunks ? oc.jsFetched + (jsQueue.length - jsCursor.i) : oc.jsFetched,
    origin,
  )
  noteTruncation('js_routes_per_chunk', MAX_JS_ROUTES_PER_CHUNK, oc.jsRoutesObserved, origin)
  noteTruncation('js_request_params', MAX_JS_REQ_PARAMS_PER_CHUNK, oc.jsReqParamsObserved, origin)
  noteTruncation('js_route_table', MAX_JS_ROUTE_TABLE_PER_CHUNK, oc.jsRouteTableObserved, origin)
  noteTruncation('trpc_procedures', MAX_TRPC_PROCS_PER_CHUNK, oc.trpcProcsObserved, origin)
  siblingVerbOrigins.set(origin, {
    requestsUsed: oc.originUsed,
    perOriginCap,
    halted: oc.originHalted,
    isSoftNotFound: softNotFoundResponse,
    idsByCollection,
    observedConcretePaths: [...navVisited, ...discoveredCandidatePaths],
    probedKeys: probedPaths,
    persona: lowPrivOriginPersonas.find(h => !rejectedPersonas.has(h)),
  })
  run.hostsDone += 1
  emitPhase0Stage(
    'auth_privileged',
    `Analyzing auth & privileged surface on ${origin} (${run.hostsDone}/${hostsTotal}).`,
    { origin, hostsDone: run.hostsDone, hostsTotal, force: run.hostsDone === hostsTotal },
  )
}
