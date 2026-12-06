/**
 * Per-origin JS chunk harvesting and JSON document / template discovery stages.
 */
import type { ParamLocation } from '../../../../../domain.ts'
import { BrokerCircuitOpen } from '../../../../boundary/transport/broker.ts'
import { normalizeRouteTemplate } from '../../../../core/url/route-template.ts'
import { runSafeTemplates, surfaceProbeTimeoutMs } from '../../../../surface-engine.ts'
import { extractNextChunkMapUrls, isNextClientChunkPath } from '../../../nextjs-server-actions.ts'
import { runBoundedPool } from '../../phase0-concurrency.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import { safeJsHarvestInWorker, safeParseJsonOrYamlInWorker } from '../declared-surface.ts'
import {
  CSRF_PARAM_RE,
  OBJECT_ID_PARAM_RE,
  extractAssetReferences,
  extractJsModuleImports,
  harvestJsRouteTable,
  hasUnexpandedJsTemplateArtifact,
  normalizeDiscoveryTemplate,
} from '../js-harvest.ts'
import {
  harvestConfigParamBindings,
  harvestJsRequestParams,
  harvestTrpcProcedures,
} from '../js-params.ts'
import { extractJsonLinkTargets } from '../json-harvest.ts'
import {
  PHASE0_INNER_CONCURRENCY,
  drainJsChunkQueue,
  isHtmlLikeResponse,
  originOrRaw,
} from '../origin-runtime.ts'
import { isUsefulParamForLocation } from '../param-discovery.ts'
import { harvestRouteMapDocument, parseRouteMapDoc } from '../route-map.ts'
import {
  extractRuntimeGraphqlFieldsFromJs,
  extractRuntimeSpaRoutesFromJs,
} from '../runtime-catalogs.ts'

/** Request budget of the tech-matched safe-template stage (2c); reserved behind the Next.js action-chunk lane. */
const SAFE_TEMPLATE_STAGE_REQUESTS = 20

/**
 * C21 Unlock-1 JS fetch ceilings. Generic chunks keep the registered `js_chunks_fetch` ceiling. On an origin whose queue
 * holds Next.js build client chunks (`isNextClientChunkPath`), those chunks may also use the remaining per-origin
 * request budget (the physical guard) minus the safe-template stage's reserve, because split chunks for authenticated
 * App Router pages carry most `createServerReference` action ids. Non-Next origins are unchanged.
 */
export function resolveJsChunkFetchCeilings(input: {
  readonly genericCeiling: number
  readonly remainingRequests: number
  readonly nextClientChunksQueued: boolean
}): { readonly total: number; readonly generic: number } {
  const remaining = Math.max(0, input.remainingRequests)
  const generic = Math.min(input.genericCeiling, remaining)
  if (!input.nextClientChunksQueued) return { total: generic, generic }
  return { total: Math.max(generic, remaining - SAFE_TEMPLATE_STAGE_REQUESTS), generic }
}

export async function phase0OriginJsChunks(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<boolean | void> {
  const { perOriginCap, signal, emitPhase0Stage, hostsTotal, navOverflow } = run
  const { shortCircuitIfDeadHost, MAX_JS_CHUNKS_FETCH, jsQueue, origin, originIndex, jsCursor } = oc
  if (shortCircuitIfDeadHost()) return true

  // 2b. Fetch same-origin JS chunks in a bounded concurrent BFS pool. The queue is drained
  // breadth-first (imports, manifests, webpack/Vite chunk maps) within a scaled 96-bundle budget;
  // seed probes reserved jsReserve.
  const ceilings = resolveJsChunkFetchCeilings({
    genericCeiling: MAX_JS_CHUNKS_FETCH,
    remainingRequests: perOriginCap - oc.originUsed,
    nextClientChunksQueued: jsQueue.some(isNextClientChunkPath),
  })
  const maxJsChunks = ceilings.total
  oc.maxJsChunks = maxJsChunks
  if (!oc.originHalted && !signal.aborted && jsQueue.length > 0 && maxJsChunks > 0) {
    emitPhase0Stage(
      'crawl_state_graph',
      `Harvesting client bundles & routes on ${origin} (${originIndex + 1}/${hostsTotal}).`,
      { origin, hostsDone: run.hostsDone, hostsTotal },
    )
  }
  oc.jsFetched = 0
  oc.jsLateLane = false // late lane: page chunks found after 2b may use the nav overflow lane
  const jsStop = () =>
    oc.originHalted ||
    oc.originUsed >= perOriginCap + (oc.jsLateLane ? navOverflow : 0) ||
    signal.aborted ||
    oc.jsFetched >= maxJsChunks
  // Generic (non-Next client) chunks stay within the generic ceiling; budget-skipped ones are reported, never silent.
  let genericFetched = 0,
    genericSkipped = 0
  const processJsChunk = async (jsPath: string): Promise<void> => {
    if (isNextClientChunkPath(jsPath)) {
      await harvestOriginJsChunk(run, oc, jsStop, jsPath)
      return
    }
    if (genericFetched >= ceilings.generic) {
      genericSkipped += 1
      run.noteTruncation(
        'js_generic_chunk_fetches',
        ceilings.generic,
        genericFetched + genericSkipped,
        origin,
      )
      return
    }
    if (await harvestOriginJsChunk(run, oc, jsStop, jsPath)) genericFetched += 1
  }
  const drainJs = () =>
    drainJsChunkQueue(
      jsQueue,
      jsCursor,
      Math.min(PHASE0_INNER_CONCURRENCY, maxJsChunks),
      jsStop,
      processJsChunk,
    )
  oc.drainJs = drainJs
  if (!oc.originHalted && !signal.aborted && jsQueue.length > 0 && maxJsChunks > 0) await drainJs()
}

/** Builds the per-chunk JS endpoint recorder (dedupes routes within one chunk, records body params). */
function createJsChunkEndpointRecorder(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): (method: string, rawPath: string, bodyKeys?: string[]) => string | null {
  const { JSON_CONFIG_DOC_PATH_RE, STATIC_ASSET_RE, capJsBodyKeys, sanitizePathCandidate } =
    run.host
  const { storage, runId, dynamicParams } = run
  const { origin, MAX_JS_ROUTES_PER_CHUNK, recordEndpoint, queueJsonDoc, queueDiscoveredRoute } = oc
  const seenJsRoutes = new Map<string, string>()
  const addJsEndpoint = (
    method: string,
    rawPath: string,
    bodyKeys: string[] = [],
  ): string | null => {
    const clean = sanitizePathCandidate(rawPath, origin)
    if (!clean || STATIC_ASSET_RE.test(clean)) return null
    const tmpl = /(?:^|\/):[A-Za-z_][A-Za-z0-9_-]*/.test(clean)
      ? normalizeDiscoveryTemplate(clean)
      : normalizeRouteTemplate(clean)
    if (hasUnexpandedJsTemplateArtifact(tmpl)) return null
    const key = `${method.toUpperCase()} ${tmpl}`
    const existingId = seenJsRoutes.get(key)
    // The same route is often referenced by several sources (harvested calls, regex literal scan,
    // OpenAPI-derived body keys). Merge parameters instead of dropping later evidence.
    if (existingId) return existingId
    oc.jsRoutesObserved += 1
    if (seenJsRoutes.size >= MAX_JS_ROUTES_PER_CHUNK) return null
    const ep = recordEndpoint(method, tmpl, 'js_ast')
    seenJsRoutes.set(key, ep.id)
    if (
      method.toUpperCase() === 'GET' &&
      (/\.json$/i.test(clean) || JSON_CONFIG_DOC_PATH_RE.test(clean))
    ) {
      queueJsonDoc(clean)
    }
    for (const bk of capJsBodyKeys(bodyKeys)) {
      const bkLocation: ParamLocation = method.toUpperCase() === 'GET' ? 'query' : 'json'
      if (!bk || !isUsefulParamForLocation(bk, bkLocation)) continue
      storage.upsertEndpointParam({
        runId,
        endpointId: ep.id,
        name: bk,
        location: bkLocation,
        isCsrf: CSRF_PARAM_RE.test(bk),
        isObjectId: OBJECT_ID_PARAM_RE.test(bk),
        source: 'inferred_ast',
      })
      dynamicParams.add(bk)
      run.paramsDiscovered += 1
    }
    queueDiscoveredRoute(method, clean)
    return ep.id
  }
  return addJsEndpoint
}

/** Fetches one same-origin JS chunk and harvests its routes, params, actions and follow-up chunks (true = fetched). */
async function harvestOriginJsChunk(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
  jsStop: () => boolean,
  jsPath: string,
): Promise<boolean> {
  const { capNextActionId, capNextServerActions, sanitizePathCandidate } = run.host
  const {
    perOriginCap,
    signal,
    apqReadOnlyHashes,
    storage,
    runId,
    dynamicParams,
    mergeRuntimeSpaRoute,
    mergeRuntimeGraphqlCatalog,
    nextActionLedger,
  } = run
  const {
    origin,
    safeGet,
    recordEndpoint,
    queueJsonDoc,
    MAX_JS_REQ_PARAMS_PER_CHUNK,
    MAX_JS_ROUTE_TABLE_PER_CHUNK,
    jsPageByScript,
    MAX_TRPC_PROCS_PER_CHUNK,
    recordParams,
    configBindings,
    queueJsChunk,
  } = oc
  if (jsStop()) return false
  const ex = await safeGet(jsPath, { exceedCap: oc.jsLateLane })
  if (!ex || ex.status >= 400 || !ex.body) return false
  oc.jsFetched += 1

  const harvested = (await safeJsHarvestInWorker(
    ex.body,
    `${origin}${jsPath}`,
    undefined,
    signal,
  )) as {
    apiPaths?: string[]
    adminPaths?: string[]
    routes?: Array<{ path?: string }>
    httpCalls?: Array<{ url?: string; method?: string; bodyKeys?: string[] }>
    graphqlDocs?: Array<{ kind?: string; name?: string }>
    nextActions?: Array<{ id?: string }>
    scriptChunks?: string[]
    apiSurface?: { trpcBases?: string[]; readOnlyApqHashes?: string[] } // worker TS-AST surface
  }
  for (const hash of harvested.apiSurface?.readOnlyApqHashes ?? [])
    if (/^[a-f0-9]{64}$/.test(hash)) apqReadOnlyHashes.add(hash)
  const addJsEndpoint = createJsChunkEndpointRecorder(run, oc)

  for (const call of harvested.httpCalls ?? []) {
    if (call.url) addJsEndpoint(call.method || 'GET', call.url, call.bodyKeys ?? [])
  }
  for (const p of [...(harvested.apiPaths ?? []), ...(harvested.adminPaths ?? [])]) {
    addJsEndpoint('GET', p)
  }
  for (const r of harvested.routes ?? []) {
    if (r.path) addJsEndpoint('GET', r.path)
  }
  // Regex request-literal scan: fills in methods and body/XML parameter names even when the
  // bundle AST parser is unavailable (fetch/axios/XHR init object literals).
  const reqParamSpecs = harvestJsRequestParams(ex.body)
  oc.jsReqParamsObserved = Math.max(oc.jsReqParamsObserved, reqParamSpecs.length)
  for (const spec of reqParamSpecs.slice(0, MAX_JS_REQ_PARAMS_PER_CHUNK)) {
    const epId = addJsEndpoint(spec.method, spec.path)
    if (!epId) continue
    for (const p of spec.params) {
      if (!isUsefulParamForLocation(p.name, p.location)) continue
      storage.upsertEndpointParam({
        runId,
        endpointId: epId,
        name: p.name,
        location: p.location,
        isCsrf: CSRF_PARAM_RE.test(p.name),
        isObjectId: OBJECT_ID_PARAM_RE.test(p.name),
        source: 'inferred_bundle',
      })
      dynamicParams.add(p.name)
      run.paramsDiscovered += 1
    }
  }
  // SPA router tables: path literals in router config are navigable endpoints even without hrefs.
  const routeTablePaths = harvestJsRouteTable(ex.body)
  oc.jsRouteTableObserved = Math.max(oc.jsRouteTableObserved, routeTablePaths.length)
  for (const routePath of routeTablePaths.slice(0, MAX_JS_ROUTE_TABLE_PER_CHUNK)) {
    if (addJsEndpoint('GET', routePath)) run.jsRouterRoutes += 1
  }
  // Emit structured SPA route summaries (route -> API calls + client roles + lifecycle actions).
  for (const spaRoute of extractRuntimeSpaRoutesFromJs(
    ex.body,
    harvested,
    origin,
    jsPageByScript.get(jsPath),
  )) {
    mergeRuntimeSpaRoute(spaRoute)
  }
  // tRPC procedures: batched GET uses a query `input`, mutations POST a JSON `input`.
  const trpcProcs =
    (harvested.apiSurface?.trpcBases?.length ?? 0) > 0 ? [] : harvestTrpcProcedures(ex.body) // AST-bound bases already emitted their calls
  oc.trpcProcsObserved = Math.max(oc.trpcProcsObserved, trpcProcs.length)
  for (const proc of trpcProcs.slice(0, MAX_TRPC_PROCS_PER_CHUNK)) {
    const trpcPath = `/trpc/${proc.router}.${proc.procedure}`
    const getId = addJsEndpoint('GET', trpcPath)
    if (getId) recordParams(getId, [{ name: 'input', location: 'query' }], 'inferred_bundle')
    const postId = addJsEndpoint('POST', trpcPath)
    if (postId) recordParams(postId, [{ name: 'input', location: 'json' }], 'inferred_bundle')
  }
  // Runtime config-parameter -> API body-field bindings for route-map expansion.
  for (const binding of harvestConfigParamBindings(ex.body)) {
    const list = configBindings.get(binding.routeKey) ?? []
    if (
      !list.some(
        existing => existing.name === binding.name && existing.location === binding.location,
      )
    ) {
      list.push(binding)
      configBindings.set(binding.routeKey, list)
    }
  }
  // Module imports + build-asset references (manifest/chunk maps) extend the BFS queue.
  for (const specifier of extractJsModuleImports(ex.body)) queueJsChunk(specifier, jsPath)
  for (const chunk of harvested.scriptChunks ?? []) queueJsChunk(chunk, jsPath)
  // Next.js runtime / build-manifest chunk maps: every lazily loaded route chunk (Server Action references).
  const noteChunkMapCap = (category: string, cap: number, observed: number): void =>
    run.noteTruncation(category, cap, observed, origin)
  for (const chunk of extractNextChunkMapUrls(ex.body, noteChunkMapCap)) queueJsChunk(chunk, jsPath)
  for (const asset of extractAssetReferences(ex.body)) {
    if (/\.json(?:$|[?#])/i.test(asset)) queueJsonDoc(asset)
    else queueJsChunk(asset, jsPath)
  }
  if ((harvested.graphqlDocs?.length ?? 0) > 0) {
    recordEndpoint('POST', '/graphql', 'graphql', { framework: 'graphql', riskScore: 85 })
    const jsGqlFields = extractRuntimeGraphqlFieldsFromJs(harvested.graphqlDocs ?? [])
    if (jsGqlFields.length > 0) {
      mergeRuntimeGraphqlCatalog({
        endpoint: '/graphql',
        serviceOrigin: origin,
        fields: jsGqlFields,
      })
    }
  }
  // Next Server Actions: synthetic action endpoint + `POST <page>` with Next-Action metadata; the ledger pairs live ids with export names.
  for (const act of capNextServerActions(
    nextActionLedger.add({
      origin,
      pageRoute: jsPageByScript.get(jsPath),
      chunkPath: jsPath,
      code: ex.body,
      harvestedIds: (harvested.nextActions ?? []).map(a => a.id),
    }),
  )) {
    recordEndpoint('POST', `/_next/action/${capNextActionId(act.actionId)}`, 'js_ast', {
      framework: 'nextjs',
      riskScore: 85,
    })
    if (act.pageRoute)
      recordParams(
        recordEndpoint('POST', act.pageRoute, 'js_ast', { framework: 'nextjs', riskScore: 88 }).id,
        [{ name: 'Next-Action', location: 'header' }],
        'inferred_bundle',
      )
  }

  // Opportunistically fetch same-origin source map if budget permits
  const mapMatch = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/.exec(ex.body)
  if (mapMatch && oc.originUsed < perOriginCap) {
    const mapPath = sanitizePathCandidate(mapMatch[1], `${origin}${jsPath}`)
    if (mapPath && mapPath.endsWith('.map')) {
      const mapEx = await safeGet(mapPath)
      if (mapEx && mapEx.status < 400 && mapEx.body) {
        const mapHarvest = (await safeJsHarvestInWorker(
          mapEx.body,
          `${origin}${mapPath}`,
          { sourceMapContent: mapEx.body },
          signal,
        )) as {
          apiPaths?: string[]
          httpCalls?: Array<{ url?: string; method?: string; bodyKeys?: string[] }>
        }
        for (const call of mapHarvest.httpCalls ?? []) {
          if (call.url) addJsEndpoint(call.method || 'GET', call.url, call.bodyKeys ?? [])
        }
        for (const p of mapHarvest.apiPaths ?? []) addJsEndpoint('GET', p)
      }
    }
  }
  return true
}

export async function phase0OriginJsonDocsAndTemplates(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<void> {
  const { capJsonDocListItems, capJsonDocRouteMapEntries, capUniqueJsonDocs } = run.host
  const {
    noteTruncation,
    perOriginCap,
    signal,
    storage,
    runId,
    scopeRevision,
    dynamicPaths,
    dynamicParams,
  } = run
  const {
    jsonDocCandidates,
    origin,
    safeGet,
    softNotFoundResponse,
    queueJsChunk,
    configBindings,
    recordEndpoint,
    queueDiscoveredRoute,
    navSeeds,
    writeOnlyPaths,
    queueJsonDoc,
  } = oc
  // 2b-bis. Fetch same-origin JSON/YAML route-map & config artifacts referenced by the SPA
  // (runtime config, API index, Vite/webpack manifests) in a bounded inner pool.
  const uniqueJsonDocs = [...new Set(jsonDocCandidates)]
  if (uniqueJsonDocs.length > 16)
    noteTruncation('json_doc_fetches', 16, uniqueJsonDocs.length, origin)
  await runBoundedPool(
    capUniqueJsonDocs(uniqueJsonDocs),
    PHASE0_INNER_CONCURRENCY,
    async docPath => {
      if (oc.originHalted || oc.originUsed >= perOriginCap - 4 || signal.aborted) return
      const ex = await safeGet(docPath)
      if (!ex || ex.status >= 400 || !ex.body) return
      if (softNotFoundResponse(ex)) {
        run.soft404Rejected += 1
        return
      }
      const isStructured = /json|yaml/i.test(ex.mediaType) || /^\s*[{[]/.test(ex.body)
      if (!isStructured) {
        // A manifest-like JS body: follow the chunk references it lists.
        for (const asset of extractAssetReferences(ex.body)) queueJsChunk(asset, docPath)
        return
      }
      const doc = await safeParseJsonOrYamlInWorker(ex.body, signal)
      const expanded = parseRouteMapDoc(
        ex.body,
        origin,
        storage,
        runId,
        scopeRevision,
        dynamicPaths,
        dynamicParams,
        { bindings: configBindings, parsedDoc: doc },
      )
      run.endpointsDiscovered += expanded.endpoints
      run.paramsDiscovered += expanded.params
      run.routeMapEndpoints += expanded.endpoints
      if (doc && typeof doc === 'object') {
        // Declared-surface hydration: an OIDC discovery document and a CDN asset manifest both
        // name routes the origin actually serves. Absolute discovery URLs are accepted only when
        // they stay on the document's own origin; manifest entries resolve against the document.
        const docOrigin = originOrRaw(origin)
        const recordDeclared = (method: string, pathname: string): void => {
          if (
            !pathname.startsWith('/') ||
            pathname.startsWith('//') ||
            /[:{}\s]/.test(pathname) ||
            hasUnexpandedJsTemplateArtifact(pathname)
          )
            return
          recordEndpoint(method, pathname, 'spa_crawl', { authRequirement: 'none' })
          queueDiscoveredRoute(method, pathname)
        }
        for (const key of [
          'authorization_endpoint',
          'token_endpoint',
          'jwks_uri',
          'userinfo_endpoint',
          'end_session_endpoint',
          'introspection_endpoint',
          'revocation_endpoint',
          'registration_endpoint',
        ]) {
          const value = (doc as Record<string, unknown>)[key]
          if (typeof value !== 'string') continue
          try {
            const parsed = new URL(value, docOrigin)
            if (parsed.origin !== docOrigin) continue
            recordDeclared(
              /token|introspection|revocation|registration/.test(key) ? 'POST' : 'GET',
              parsed.pathname,
            )
          } catch {
            /* malformed declaration */
          }
        }
        for (const key of ['chunks', 'files', 'assets', 'scripts', 'entrypoints']) {
          const list = (doc as Record<string, unknown>)[key]
          if (!Array.isArray(list)) continue
          for (const item of capJsonDocListItems(list)) {
            const raw =
              typeof item === 'string'
                ? item
                : item && typeof item === 'object'
                  ? ((item as Record<string, unknown>).file ??
                    (item as Record<string, unknown>).src ??
                    (item as Record<string, unknown>).path)
                  : null
            if (typeof raw !== 'string' || !raw.trim()) continue
            const clean =
              (raw.startsWith('/') ? raw : `/${raw.replace(/^\.?\//, '')}`).split('?')[0] ?? ''
            if (
              !clean ||
              clean.startsWith('//') ||
              !/^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{1,512}$/.test(clean)
            )
              continue
            recordEndpoint('GET', clean, 'spa_crawl')
            if (/\.(?:js|mjs)$/i.test(clean)) queueJsChunk(clean, docPath)
          }
        }
        for (const link of extractJsonLinkTargets(ex.body, origin))
          navSeeds.push({ path: link, depth: 0 })
        const entries = capJsonDocRouteMapEntries(harvestRouteMapDocument(doc))
        const docGetPaths = new Set(
          entries
            .filter(entry => entry.method === 'GET')
            .map(entry => normalizeDiscoveryTemplate(entry.path)),
        )
        for (const entry of entries) {
          const tmpl = normalizeDiscoveryTemplate(entry.path)
          if (entry.method !== 'GET' && entry.method !== 'HEAD' && !docGetPaths.has(tmpl))
            writeOnlyPaths.add(tmpl)
          else if (entry.method === 'GET') {
            queueDiscoveredRoute(entry.method, entry.path)
            if (!/:/.test(entry.path)) navSeeds.push({ path: entry.path, depth: 0 })
          }
        }
      }
      for (const asset of extractAssetReferences(ex.body)) {
        if (/\.json(?:$|[?#])/i.test(asset)) queueJsonDoc(asset)
        else queueJsChunk(asset, docPath)
      }
    },
    () => oc.originHalted || oc.originUsed >= perOriginCap - 4 || signal.aborted,
  )
  await probeOriginSafeTemplates(run, oc)
}

/** Runs tech-matched safe templates against the origin within the remaining per-origin budget. */
async function probeOriginSafeTemplates(run: Phase0RunCtx, oc: Phase0OriginCtx): Promise<void> {
  const { STATIC_ASSET_RE, capTemplateApiPaths, capTemplateProtectedPaths } = run.host
  const {
    perOriginCap,
    signal,
    storage,
    runId,
    params,
    grant,
    emitPhase0Stage,
    hostsTotal,
    techFingerprint,
    requestTimeoutMs,
    broker,
  } = run
  const {
    origin,
    recordEndpoint,
    originIndex,
    readPaged,
    discoveredCandidatePaths,
    protectedPaths,
    noteDiscoveryResponse,
  } = oc
  // 2c. Tech-matched safe templates (strictly bounded by remaining per-origin budget). Generic
  // exposure templates run even when no fingerprint matched, so they must not be gated on a
  // non-empty tag set. Reserve a small slice for Playwright when a browser is attached to an HTML
  // origin so template probing cannot starve SPA state-graph discovery under adaptive caps.
  const browserReserve =
    params.browser && oc.htmlResponsesObserved > 0 && perOriginCap >= 24
      ? Math.min(6, Math.floor(perOriginCap * 0.15))
      : 0
  const remainingForTemplates = perOriginCap - oc.originUsed - browserReserve
  if (!oc.originHalted && !signal.aborted && remainingForTemplates >= 4 && grant.canRead(origin)) {
    emitPhase0Stage(
      'api_templates',
      `Probing API templates & methods on ${origin} (${originIndex + 1}/${hostsTotal}).`,
      { origin, hostsDone: run.hostsDone, hostsTotal },
    )
    const templateBudget = Math.min(SAFE_TEMPLATE_STAGE_REQUESTS, remainingForTemplates)
    const templateApiPaths = new Set<string>()
    const considerApiPath = (rawPath: string): void => {
      const bare = rawPath.split('?')[0] || '/'
      if (!bare.startsWith('/') || /[:{}[\]]/.test(bare) || STATIC_ASSET_RE.test(bare)) return
      if (!/^\/(?:api|rest|graphql|trpc|v\d+)(?:\/|$)/i.test(bare)) return
      if (templateApiPaths.size < 24) templateApiPaths.add(bare)
    }
    for (const ep of readPaged('template_api_paths')) considerApiPath(ep.pathTemplate)
    for (const p of discoveredCandidatePaths) considerApiPath(p)
    let stagedTemplateExchanges = 0
    try {
      const tplRes = await runSafeTemplates(
        {
          origin,
          techFingerprint: [...techFingerprint],
          discoveredPaths: {
            protectedPaths: capTemplateProtectedPaths([...protectedPaths]),
            apiPaths: capTemplateApiPaths([...templateApiPaths]),
          },
          maxTemplates: Math.max(1, Math.floor(templateBudget / 2)),
          maxRequests: templateBudget,
          timeoutMs: Math.min(surfaceProbeTimeoutMs, requestTimeoutMs),
          ...(oc.discoveryPersona ? { persona: oc.discoveryPersona } : {}),
          runId,
          assignmentId: params.assignmentId,
          storage,
          onExchange: ex => {
            stagedTemplateExchanges += 1
            oc.originUsed += 1
            run.requestsUsed += 1
            if (isHtmlLikeResponse(ex.status, ex.mediaType, ex.body)) oc.htmlResponsesObserved += 1
            noteDiscoveryResponse(ex)
            return params.onExchange?.(ex)
          },
        },
        broker,
        grant,
        params.canaryBroker,
        signal,
      )
      const unaccounted = Math.max(0, tplRes.requestsSent - stagedTemplateExchanges)
      oc.originUsed += unaccounted
      run.requestsUsed += unaccounted
      for (const m of tplRes.matches) {
        recordEndpoint(m.method, m.path, 'surface_probe', { riskScore: 85 })
      }
    } catch (err) {
      if (err instanceof BrokerCircuitOpen && err.scope !== 'route') {
        oc.originHalted = true
        if (!run.stoppedReason) run.stoppedReason = 'circuit_open'
      }
    }
  }
}
