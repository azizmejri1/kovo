/**
 * Per-origin candidate probes and navigation stages.
 */
import { runBoundedPool } from '../../phase0-concurrency.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import { safeExtractHtmlInWorker } from '../declared-surface.ts'
import { CSRF_PARAM_RE, OBJECT_ID_PARAM_RE, normalizeDiscoveryTemplate } from '../js-harvest.ts'
import {
  API_PLANE_PATH_RE,
  extractJsonFieldNames,
  extractJsonLinkTargets,
  extractJsonRecordIds,
  harvestAllowMethods,
  harvestValidationFieldHints,
} from '../json-harvest.ts'
import { PHASE0_INNER_CONCURRENCY } from '../origin-runtime.ts'
import { isUsefulParamName, recordQueryParamsForEndpoint } from '../param-discovery.ts'

export async function phase0OriginCandidateProbes(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<void> {
  const {
    INTERESTING_FIELD_NAME_RE,
    NON_TEXT_INPUT_TYPE_RE,
    STATIC_ASSET_RE,
    capAttachedFieldNames,
    capCandidateFormInputs,
    capCandidateJsonLinks,
    capCandidateTargets,
    capFieldAttachTargets,
    capNavQueue,
    capNavSeedPaths,
    scoreEndpointRisk,
  } = run.host
  const { perOriginCap, signal, storage, runId, dynamicParams, noteTruncation, navOverflow } = run
  const {
    safeGet,
    softNotFoundResponse,
    recordEndpoint,
    origin,
    recordLocationSibling,
    idsByCollection,
    recordSiblingSurface,
    queueDiscoveredRoute,
    queuePageAssets,
    navSeeds,
    discoveredCandidatePaths,
    parentProbes,
    readPaged,
    recordParams,
  } = oc
  const probeDiscovered = async (candidate: string): Promise<void> => {
    if (oc.originHalted || oc.originUsed >= perOriginCap || signal.aborted) return
    if (candidate === '/' || STATIC_ASSET_RE.test(candidate)) return
    const ex = await safeGet(candidate)
    // 401/403/405 means the route exists but is gated or method-restricted: still part of the surface.
    if (ex && softNotFoundResponse(ex)) {
      run.soft404Rejected += 1
      return
    }
    if (!ex || !(ex.status < 400 || ex.status === 401 || ex.status === 403 || ex.status === 405))
      return
    // A 405 response advertises the methods the route really accepts. Record those with their
    // declared method instead of inventing a GET, and never probe them from recon.
    const allow = harvestAllowMethods(ex.respHeaders)
    if (ex.status === 405 && allow.length > 0) {
      for (const method of allow) {
        recordEndpoint(method, candidate, 'surface_probe', {
          riskScore: scoreEndpointRisk(method, candidate),
        })
        run.methodHints += 1
      }
      return
    }
    const ep = recordEndpoint('GET', candidate, 'surface_probe')
    run.paramsDiscovered += recordQueryParamsForEndpoint({
      rawPathAndQuery: candidate,
      origin,
      endpointId: ep.id,
      source: 'phase0_html',
      storage,
      runId,
      dynamicParams,
    })
    await recordLocationSibling(candidate, ex)
    // A 400/422 validation body names the schema the route wants; learn it passively.
    if (ex.status === 400 || ex.status === 422) {
      for (const field of harvestValidationFieldHints(ex.body)) {
        storage.upsertEndpointParam({
          runId,
          endpointId: ep.id,
          name: field,
          location: 'query',
          isCsrf: CSRF_PARAM_RE.test(field),
          isObjectId: OBJECT_ID_PARAM_RE.test(field),
          source: 'phase0_validation',
        })
        dynamicParams.add(field)
        run.paramsDiscovered += 1
        run.methodHints += 1
      }
      return
    }
    if (ex.status >= 400) return
    if (/json/i.test(ex.mediaType) || /^\s*[{[]/.test(ex.body.slice(0, 64))) {
      // Collection listings seed concrete ids for templated detail routes.
      const ids = extractJsonRecordIds(ex.body)
      if (ids.length > 0) {
        idsByCollection.set(normalizeDiscoveryTemplate(candidate.split('?')[0] || '/'), ids)
        // Observed collection: derive the object siblings without assuming any noun.
        await recordSiblingSurface(candidate.split('?')[0] || '/', ids[0])
      }
      for (const link of capCandidateJsonLinks(extractJsonLinkTargets(ex.body, origin))) {
        queueDiscoveredRoute('GET', link)
      }
    }
    if (/<html\b|<input\b|<form\b/i.test(ex.body)) {
      const parsed = await safeExtractHtmlInWorker(ex.body, origin, signal)
      for (const inp of capCandidateFormInputs(parsed.inputs)) {
        if (inp.type && NON_TEXT_INPUT_TYPE_RE.test(inp.type)) continue
        if (!isUsefulParamName(inp.name)) continue
        storage.upsertEndpointParam({
          runId,
          endpointId: ep.id,
          name: inp.name,
          location: 'query',
          isCsrf: CSRF_PARAM_RE.test(inp.name),
          isObjectId: OBJECT_ID_PARAM_RE.test(inp.name),
          source: 'observed:form_field',
        })
        dynamicParams.add(inp.name)
        run.paramsDiscovered += 1
      }
      queuePageAssets(parsed.scripts, ex.body, candidate)
    }
  }
  oc.probeDiscovered = probeDiscovered

  const navSeedPaths = new Set(capNavSeedPaths(navSeeds).map(seed => seed.path))
  const uniqueCandidates = [...new Set(discoveredCandidatePaths)]
  if (uniqueCandidates.length > 64)
    noteTruncation('discovered_candidate_probes', 64, uniqueCandidates.length, origin)
  // Route-map/HTML candidates are also navigation seeds; let the navigation pass probe them so
  // observed listing fields still seed sibling write endpoints.
  const candidateTargets = capCandidateTargets(uniqueCandidates).filter(
    candidate => !navSeedPaths.has(candidate),
  )
  await runBoundedPool(
    candidateTargets,
    PHASE0_INNER_CONCURRENCY,
    async candidate => {
      await probeDiscovered(candidate)
    },
    () => oc.originHalted || oc.originUsed >= perOriginCap || signal.aborted,
  )
  const parentTargets = parentProbes.filter(parent => !navSeedPaths.has(parent))
  await runBoundedPool(
    parentTargets,
    PHASE0_INNER_CONCURRENCY,
    async parent => {
      await probeDiscovered(parent)
    },
    () => oc.originHalted || oc.originUsed >= perOriginCap || signal.aborted,
  )

  // 2d-bis. Authenticated JSON navigation: follow HATEOAS links found in API responses and infer
  // collection->detail reads from ids observed in authenticated listings. Read-only, depth <= 2,
  // per-origin capped; only JSON/API responses become endpoints (SPA shell HTML is not recorded).
  const navVisited = new Set<string>()
  oc.navVisited = navVisited
  if (navSeeds.length > 96) noteTruncation('nav_seeds', 96, navSeeds.length, origin)
  const navQueue = capNavQueue(navSeeds)
  oc.navQueue = navQueue
  const navGetTemplates = [
    ...new Set(
      readPaged(
        'nav_targets',
        rows =>
          rows.filter(
            ep => ep.method === 'GET' && ep.pathTemplate.split('/').filter(Boolean).length >= 2,
          ).length,
      )
        .filter(ep => ep.method === 'GET' && ep.pathTemplate.split('/').filter(Boolean).length >= 2)
        .map(ep => ep.pathTemplate),
    ),
  ]
  oc.navGetTemplates = navGetTemplates
  const navCap = Math.min(28, Math.max(0, perOriginCap + navOverflow - oc.originUsed))
  oc.navCap = navCap
  const navOriginCap = perOriginCap + navOverflow
  oc.navOriginCap = navOriginCap
  const attachObservedFields = (baseTemplate: string, body: string) => {
    if (oc.observedFieldAttachments >= 12) return
    const fields = extractJsonFieldNames(body).filter(
      name => !/^(?:ext_)?id$/i.test(name) && !/(?:_id|Id|_at|_by|uuid|ref)$/.test(name),
    )
    if (fields.length === 0) return
    const priority = (name: string): number => (INTERESTING_FIELD_NAME_RE.test(name) ? 0 : 1)
    const ranked = [...fields].sort((a, b) => priority(a) - priority(b))
    // Paged surface read: a write target may sit far past the store's default 500-row page on a
    // large app, so read the whole origin surface and filter to the collection's write methods.
    const targets = readPaged(
      'observed_fields',
      rows =>
        rows.filter(
          ep =>
            ['POST', 'PUT', 'PATCH'].includes(ep.method) &&
            (ep.pathTemplate === baseTemplate || ep.pathTemplate.startsWith(`${baseTemplate}/`)),
        ).length,
    ).filter(
      ep =>
        ['POST', 'PUT', 'PATCH'].includes(ep.method) &&
        (ep.pathTemplate === baseTemplate || ep.pathTemplate.startsWith(`${baseTemplate}/`)),
    )
    let attached = 0
    for (const target of capFieldAttachTargets(targets)) {
      if (oc.observedFieldAttachments >= 12 || attached >= 4) break
      // Per-endpoint param lookup keeps the full-scan cost off the navigation hot path.
      if (storage.listEndpointParams(runId, target.id).length > 0) continue
      recordParams(
        target.id,
        capAttachedFieldNames(ranked).map(name => ({ name, location: 'json' as const })),
        'inferred_html',
      )
      oc.observedFieldAttachments += 1
      attached += 1
    }
  }
  oc.attachObservedFields = attachObservedFields
}

export async function phase0OriginNavigation(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<void> {
  const {
    JSON_COLLECTION_BODY_RE,
    STATIC_ASSET_RE,
    capNavCollectionIds,
    capTemplateProbeIds,
    sanitizePathCandidate,
  } = run.host
  const { signal, storage, runId, dynamicParams, perOriginCap } = run
  const {
    navQueue,
    navCap,
    navOriginCap,
    origin,
    navVisited,
    writeOnlyPaths,
    safeGet,
    softNotFoundResponse,
    recordEndpoint,
    tagVisibility,
    queuePageAssets,
    attachObservedFields,
    idsByCollection,
    recordSiblingSurface,
    navGetTemplates,
    discoveredTemplates,
    probeDiscovered,
  } = oc
  for (
    let navIndex = 0;
    navIndex < navQueue.length && oc.originNavigationRequests < navCap;
    navIndex += 1
  ) {
    if (oc.originHalted || oc.originUsed >= navOriginCap || signal.aborted) break
    const item = navQueue[navIndex]
    if (!item) continue
    const clean = sanitizePathCandidate(item.path, origin)
    if (!clean || clean === '/' || STATIC_ASSET_RE.test(clean)) continue
    if (/[:{}]/.test(clean) || navVisited.has(clean)) continue
    if (writeOnlyPaths.has(normalizeDiscoveryTemplate(clean))) continue
    navVisited.add(clean)
    const ex = await safeGet(clean, { exceedCap: true })
    if (!ex) continue
    oc.originNavigationRequests += 1
    run.navigationRequests += 1
    if (softNotFoundResponse(ex)) {
      run.soft404Rejected += 1
      continue
    }
    const isJson = /json/i.test(ex.mediaType) || /^\s*[{[]/.test(ex.body)
    const bare = clean.split('?')[0] || '/'
    const surfaceStatus =
      ex.status < 400 || ex.status === 401 || ex.status === 403 || ex.status === 405
    if (!surfaceStatus) continue
    if (!isJson && !API_PLANE_PATH_RE.test(bare) && !/\.json$/i.test(bare)) {
      // HTML pages reached only through links are real surface too (soft-404 already filtered the
      // SPA catch-all above). Record them instead of silently dropping every non-API navigation hit.
      if (!/html/i.test(ex.mediaType)) continue
    }
    const ep = recordEndpoint('GET', bare, 'spa_crawl', {
      authRequirement: oc.discoveryPersona ? `persona:${oc.discoveryPersona}` : null,
      riskScore: 60,
    })
    tagVisibility('GET', bare, oc.discoveryPersona ?? 'anonymous')
    run.navigationEndpoints += 1
    run.paramsDiscovered += recordQueryParamsForEndpoint({
      rawPathAndQuery: clean,
      origin,
      endpointId: ep.id,
      source: 'spa_crawl',
      storage,
      runId,
      dynamicParams,
    })
    // Link-only HTML pages load their own page chunks (App Router Server Actions); queue them for the deferred drain.
    if (!isJson && ex.status < 400 && /html/i.test(ex.mediaType))
      queuePageAssets(
        (await safeExtractHtmlInWorker(ex.body, origin, signal)).scripts,
        ex.body,
        bare,
      )
    if (!isJson || ex.status >= 400) continue
    const template = normalizeDiscoveryTemplate(bare)
    const baseTemplate = template.replace(/\/:[A-Za-z_][A-Za-z0-9_-]*$/, '')
    attachObservedFields(baseTemplate, ex.body)
    if (item.depth < 2) {
      for (const link of extractJsonLinkTargets(ex.body, origin)) {
        if (navQueue.length >= 64) break
        if (writeOnlyPaths.has(normalizeDiscoveryTemplate(link))) continue
        navQueue.push({ path: link, depth: item.depth + 1 })
      }
    }
    const ids = extractJsonRecordIds(ex.body)
    if (ids.length > 0) {
      idsByCollection.set(normalizeDiscoveryTemplate(bare), ids)
      await recordSiblingSurface(bare, ids[0])
    }
    if (
      ids.length > 0 &&
      item.depth === 0 &&
      navQueue.length < 72 &&
      JSON_COLLECTION_BODY_RE.test(ex.body)
    ) {
      // Collections without a documented detail template still imply `collection/:id` reads; probe
      // one concrete id (never a placeholder) so undocumented detail routes become visible.
      navQueue.push({
        path: `${bare.replace(/\/+$/, '')}/${encodeURIComponent(ids[0]!)}`,
        depth: item.depth + 1,
      })
    }
    if (ids.length === 0 || item.depth >= 2) continue
    // Subresource templates (…/:id/view, …/:id/notes) imply the parent detail route; walk it too.
    const detailTemplates = new Set(navGetTemplates)
    for (const templatePath of navGetTemplates) {
      if (!templatePath.startsWith(`${baseTemplate}/:`)) continue
      const rest = templatePath.slice(baseTemplate.length + 1)
      const slash = rest.indexOf('/')
      if (slash > 0) detailTemplates.add(`${baseTemplate}/${rest.slice(0, slash)}`)
    }
    for (const candidateTemplate of detailTemplates) {
      if (navQueue.length >= 72) break
      if (!candidateTemplate.startsWith(`${baseTemplate}/`)) continue
      const placeholderHits = candidateTemplate.match(/(^|\/):[A-Za-z_][A-Za-z0-9_-]*/g) ?? []
      if (placeholderHits.length !== 1) continue
      for (const id of capNavCollectionIds(ids)) {
        navQueue.push({
          path: candidateTemplate.replace(
            /(^|\/):[A-Za-z_][A-Za-z0-9_-]*/,
            (_match, prefix: string) => `${prefix}${encodeURIComponent(id)}`,
          ),
          depth: item.depth + 1,
        })
      }
    }
  }

  // 2d-bis. Templated entry routes: probe with concrete ids harvested from their collection
  // listings (never with placeholder literals). This is what turns a route-map `…/:id` entry into a
  // confirmed live route; the remaining budget slice is reserved by the navigation cap above.
  let templateProbes = 0
  for (const template of [...new Set(discoveredTemplates)]) {
    if (templateProbes >= 8 || oc.originHalted || oc.originUsed >= perOriginCap || signal.aborted)
      break
    const templateMatch = /^(.*?)\/:[A-Za-z_][A-Za-z0-9_-]*(.*)$/.exec(template)
    if (!templateMatch) continue
    const [, base = '', rest = ''] = templateMatch
    const ids = idsByCollection.get(normalizeDiscoveryTemplate(base)) ?? []
    for (const id of capTemplateProbeIds(ids)) {
      if (templateProbes >= 8 || oc.originHalted || oc.originUsed >= perOriginCap || signal.aborted)
        break
      templateProbes += 1
      await probeDiscovered(`${base}/${encodeURIComponent(id)}${rest}`)
    }
  }
}
