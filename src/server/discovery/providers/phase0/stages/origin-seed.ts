/**
 * Per-origin seed stages: parameter recorders, root surface, and the seed probe pool.
 */
import type { ParamLocation } from '../../../../../domain.ts'
import { mergeTechTags, techTagsFromResponse } from '../../../../../templates/tech-tags.ts'
import { normalizeRouteTemplate } from '../../../../core/url/route-template.ts'
import { accessKey } from '../../../explorer/access-verdict.ts'
import { appRouterCanonicalPaths } from '../../../next-flight-canonical.ts'
import {
  extractNextChunkMapUrls,
  routeParamIdsFromCollections,
} from '../../../nextjs-server-actions.ts'
import { runBoundedPool } from '../../phase0-concurrency.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import { safeExtractHtmlInWorker, safeParseJsonOrYamlInWorker } from '../declared-surface.ts'
import {
  CSRF_PARAM_RE,
  OBJECT_ID_PARAM_RE,
  PHASE0_SEED_PATHS,
  normalizeDiscoveryTemplate,
} from '../js-harvest.ts'
import {
  STANDARD_GRAPHQL_MOUNTS,
  extractJsonLinkTargets,
  graphqlSeedMounts,
  looksLikeGraphqlResponse,
} from '../json-harvest.ts'
import { parseOpenApiDoc } from '../openapi-doc.ts'
import { PHASE0_INNER_CONCURRENCY, isHtmlLikeResponse } from '../origin-runtime.ts'
import { isUsefulParamForLocation, isUsefulParamName } from '../param-discovery.ts'
import { harvestRouteMapDocument, parseRouteMapDoc } from '../route-map.ts'
import { stratifiedPrimaryOwnerFor } from './origin-setup.ts'
import { browserHarvestSlice } from './origin-surface.ts'

/**
 * Authenticated App Router page-seed fetch: the stratified primary owner/admin persona first (owner-only pages and
 * their privileged chunk manifests), then the default discovery persona when the owner view is refused.
 */
export async function fetchPageSeedAsPrimaryOwner(
  oc: Pick<Phase0OriginCtx, 'safeGet' | 'discoveryPersona'>,
  owner: string | undefined,
  path: string,
): ReturnType<Phase0OriginCtx['safeGet']> {
  if (!owner || owner === oc.discoveryPersona) return oc.safeGet(path)
  const asOwner = await oc.safeGet(path, { persona: owner })
  if (asOwner && asOwner.status < 400) return asOwner
  return (await oc.safeGet(path)) ?? asOwner
}

export function phase0OriginParamRecorders(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  const { capRecordedParams } = run.host
  const { noteTruncation, storage, runId, dynamicParams } = run
  const { origin, jsonDocCandidates, MAX_JSON_DOCS } = oc
  /** Track which role personas can reach an endpoint (merged after all passes). */
  const phase0Visibility = new Map<string, Set<string>>(),
    pairedRoleKeys = new Set<string>()
  oc.phase0Visibility = phase0Visibility
  oc.pairedRoleKeys = pairedRoleKeys
  const tagVisibility = (method: string, rawPath: string, who: string): void => {
    const key = accessKey(method, rawPath)
    const set = phase0Visibility.get(key) ?? new Set<string>()
    set.add(who)
    phase0Visibility.set(key, set)
  }
  oc.tagVisibility = tagVisibility

  const recordParams = (
    endpointId: string,
    paramList: readonly { name: string; location: ParamLocation }[],
    source: string,
  ): number => {
    let added = 0
    if (paramList.length > 64) noteTruncation('endpoint_params_batch', 64, paramList.length, origin)
    for (const p of capRecordedParams(paramList)) {
      if (!p.name || !isUsefulParamForLocation(p.name, p.location)) continue
      storage.upsertEndpointParam({
        runId,
        endpointId,
        name: p.name,
        location: p.location,
        isCsrf: CSRF_PARAM_RE.test(p.name),
        isObjectId: p.location === 'path' || OBJECT_ID_PARAM_RE.test(p.name),
        source,
      })
      dynamicParams.add(p.name)
      added += 1
    }
    run.paramsDiscovered += added
    return added
  }
  oc.recordParams = recordParams

  const queueJsonDoc = (cleanPath: string) => {
    if (jsonDocCandidates.includes(cleanPath)) return
    oc.jsonDocsObserved += 1
    if (jsonDocCandidates.length >= MAX_JSON_DOCS) return
    jsonDocCandidates.push(cleanPath)
  }
  oc.queueJsonDoc = queueJsonDoc
}

export function phase0OriginRootSurface(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  const { capRootHtmlLinks } = run.host
  const {
    techFingerprint,
    signal,
    noteTruncation,
    dynamicPaths,
    storage,
    runId,
    dynamicParams,
    nextActionLedger,
    normalizedOrigins,
    params,
    perOriginCap,
  } = run
  const {
    recordEndpoint,
    tagVisibility,
    origin,
    queuePageAssets,
    discoveredCandidatePaths,
    MAX_CANDIDATE_PATHS,
    queueJsonDoc,
    navSeeds,
    jsReserve,
    softNotFoundResponse,
    queueJsChunk,
    jsPageByScript,
  } = oc
  const processRootSurface = async (
    status: number,
    mediaType: string,
    respHeaders: Record<string, string>,
    body: string,
    fromRecovery: boolean,
  ): Promise<void> => {
    if (status < 500) {
      if (fromRecovery) {
        oc.healthyResponses += 1
        oc.consecutiveDeadResponses = 0
      }
      if (fromRecovery && isHtmlLikeResponse(status, mediaType, body)) {
        oc.htmlResponsesObserved += 1
      }
    }
    for (const t of mergeTechTags(techTagsFromResponse(respHeaders, body))) techFingerprint.add(t)
    if (status < 400) {
      recordEndpoint('GET', '/', 'surface_probe')
      if (fromRecovery) {
        tagVisibility('GET', '/', 'anonymous')
        if (oc.discoveryPersona) tagVisibility('GET', '/', oc.discoveryPersona)
      } else {
        tagVisibility('GET', '/', oc.discoveryPersona ?? 'anonymous')
      }
    }
    const html = await safeExtractHtmlInWorker(body, origin, signal)
    queuePageAssets(html.scripts, body, '/')
    // Next.js runtime / flight chunk references inlined in the root document (escaped `static/chunks/*.js` literals).
    for (const sc of extractNextChunkMapUrls(body, (category, cap, observed) =>
      noteTruncation(category, cap, observed, origin),
    ))
      queueJsChunk(sc, '/')
    if (html.links.length > 160) noteTruncation('html_links', 160, html.links.length, origin)
    for (const l of capRootHtmlLinks(html.links)) {
      dynamicPaths.add(normalizeRouteTemplate(l))
      if (discoveredCandidatePaths.length < MAX_CANDIDATE_PATHS) discoveredCandidatePaths.push(l)
      else oc.candidatePathsObserved += 1
      if (/\.json(?:\?|$)/i.test(l)) queueJsonDoc(l)
      else navSeeds.push({ path: l, depth: 0 })
    }
    for (const form of html.forms) {
      const ep = recordEndpoint(form.method, form.action, 'surface_probe')
      for (const inp of form.inputs) {
        if (!isUsefulParamName(inp)) continue
        storage.upsertEndpointParam({
          runId,
          endpointId: ep.id,
          name: inp,
          location: form.method === 'GET' ? 'query' : 'form',
          isCsrf: CSRF_PARAM_RE.test(inp),
          isObjectId: OBJECT_ID_PARAM_RE.test(inp),
          source: 'observed:form_field',
        })
        dynamicParams.add(inp)
        run.paramsDiscovered += 1
      }
    }
    // C10-A: visit high-value App Router pages (repo `app/<route>/page.tsx` + root links) so their page chunks queue with the exact pageRoute.
    // Visits run as the stratified primary owner and never eat into the reserved browser harvest slice.
    const pageSeedOwner = stratifiedPrimaryOwnerFor(oc)
    const browserSlice = params.browser ? browserHarvestSlice(perOriginCap) : 0
    await nextActionLedger.visitPageSeeds({
      origin,
      origins: normalizedOrigins,
      reposDir: params.reposDir,
      scripts: html.scripts,
      links: html.links,
      // The root document's flight canonical path names an authenticated landing reached through a redirect.
      concreteUrls: appRouterCanonicalPaths(body),
      // Tenant / entity ids harvested from JSON collection listings so far (re-read per pass) bind `:param` templates
      // (`/environments/:environmentId/surveys`); redirect-URL query ids are added by the ledger itself.
      ids: () => routeParamIdsFromCollections(oc.idsByCollection),
      shouldStop: () =>
        oc.originHalted ||
        signal.aborted ||
        oc.originUsed + jsReserve + browserSlice >= perOriginCap,
      visit: async p => {
        const ex = await fetchPageSeedAsPrimaryOwner(oc, pageSeedOwner, p)
        if (!ex || ex.status >= 400 || softNotFoundResponse(ex)) return []
        // Authenticated redirect targets / final URL materialize `[param]` page templates in the next pass.
        const landed = [
          ...(ex.redirectPaths ?? []),
          ...(ex.finalPathAndQuery ? [ex.finalPathAndQuery] : []),
          ...appRouterCanonicalPaths(ex.body),
        ]
        const finalPage = (ex.finalPathAndQuery ?? p).split(/[?#]/, 1)[0] || p
        const surface = await safeExtractHtmlInWorker(ex.body, origin, signal)
        // A page seed redirected onto a credential form (structural: an HTML `type=password` input) landed on a
        // sign-in wall; its chunks belong to that wall, not this route's actions.
        if (
          finalPage !== p &&
          surface.inputs.some(i => i.type?.trim().toLowerCase() === 'password')
        )
          return landed
        recordEndpoint('GET', finalPage, 'surface_probe')
        for (const sc of surface.scripts) {
          queueJsChunk(sc, finalPage)
          jsPageByScript.set(sc, finalPage)
        }
        // Inline build manifests / flight payloads list lazily loaded chunks; they are not bound to this page
        // (an App Router page chunk path still carries its own route).
        const noteChunkMapCap = (category: string, cap: number, observed: number): void =>
          noteTruncation(category, cap, observed, origin)
        for (const sc of extractNextChunkMapUrls(ex.body, noteChunkMapCap))
          queueJsChunk(sc, finalPage)
        return landed
      },
    })
  }
  oc.processRootSurface = processRootSurface
}

export async function phase0OriginSeedPool(run: Phase0RunCtx, oc: Phase0OriginCtx): Promise<void> {
  const { capSeedRouteMapEntries, capSpecRouteMapEntries, sanitizePathCandidate } = run.host
  const {
    perOriginCap,
    signal,
    dynamicPaths,
    storage,
    runId,
    scopeRevision,
    dynamicParams,
    mergeRuntimeOpenApiOp,
    techFingerprint,
  } = run
  const {
    seedBudget,
    safeGet,
    lowPrivOriginPersonas,
    personaForOrigin,
    origin,
    discoveredCandidatePaths,
    recordEndpoint,
    softNotFoundResponse,
    queueDiscoveredRoute,
    configBindings,
    navSeeds,
    writeOnlyPaths,
  } = oc
  // 2a-seeds. Probe remaining read-only seed paths in a bounded inner pool.
  // GraphQL transport mounts: the standard mounts plus every mount the static route graph declares for this origin
  // (e.g. a second code-first schema plane); mounts beyond the shared seed list ride the same seed budget.
  const graphqlMounts = graphqlSeedMounts(run.staticGraphqlMounts, origin)
  const seedPaths = [
    ...PHASE0_SEED_PATHS,
    ...[...graphqlMounts].filter(p => !PHASE0_SEED_PATHS.includes(p)),
  ]
  const remainingSeeds = seedPaths.slice(1, Math.max(1, seedBudget))
  const seedPoolConcurrency = oc.healthyResponses > 0 ? PHASE0_INNER_CONCURRENCY : 1
  await runBoundedPool(
    remainingSeeds,
    seedPoolConcurrency,
    async seedPath => {
      if (oc.originHalted || oc.originUsed >= perOriginCap || signal.aborted) return
      let ex = await safeGet(seedPath)
      // Retry auth-gated non-root seeds with low-privilege personas ONLY — never escalate to
      // owner/admin/victim personas on non-root seed/API endpoints during passive Phase-0 discovery.
      if (ex && (ex.status === 401 || ex.status === 403) && lowPrivOriginPersonas.length) {
        for (const handle of lowPrivOriginPersonas) {
          if (!personaForOrigin(handle)) continue
          if (oc.originHalted || oc.originUsed >= perOriginCap) break
          ex = await safeGet(seedPath, { persona: handle })
          if (ex && ex.status < 400) break
        }
      }
      if (!ex) return

      if (seedPath === '/robots.txt' && ex.status < 400) {
        for (const m of ex.body.matchAll(/^(?:Allow|Disallow)\s*:\s*(\/\S+)/gim)) {
          const clean = sanitizePathCandidate(m[1].replace(/\*+$/, ''), origin)
          if (clean) {
            dynamicPaths.add(normalizeRouteTemplate(clean))
            if (discoveredCandidatePaths.length < 40) discoveredCandidatePaths.push(clean)
          }
        }
      } else if (seedPath === '/sitemap.xml' && ex.status < 400) {
        for (const m of ex.body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
          const clean = sanitizePathCandidate(m[1], origin)
          if (clean) {
            dynamicPaths.add(normalizeRouteTemplate(clean))
            if (discoveredCandidatePaths.length < 40) discoveredCandidatePaths.push(clean)
          }
        }
      } else if (seedPath === '/.well-known/openid-configuration' && ex.status < 400) {
        recordEndpoint('GET', seedPath, 'surface_probe', { riskScore: 65 })
        try {
          const oidc = JSON.parse(ex.body) as Record<string, unknown>
          for (const k of [
            'authorization_endpoint',
            'token_endpoint',
            'userinfo_endpoint',
            'jwks_uri',
            'registration_endpoint',
          ]) {
            if (typeof oidc[k] === 'string') {
              const clean = sanitizePathCandidate(oidc[k] as string, origin)
              if (clean) recordEndpoint('GET', clean, 'surface_probe', { riskScore: 80 })
            }
          }
        } catch {
          /* ignore invalid JSON */
        }
      } else if (
        /(?:openapi|swagger|api-docs)/i.test(seedPath) &&
        ex.status < 400 &&
        !softNotFoundResponse(ex)
      ) {
        const specDoc = await safeParseJsonOrYamlInWorker(ex.body, signal)
        const parsed = parseOpenApiDoc(
          ex.body,
          origin,
          storage,
          runId,
          scopeRevision,
          dynamicPaths,
          dynamicParams,
          { parsedDoc: specDoc },
        )
        run.endpointsDiscovered += parsed.endpoints
        run.paramsDiscovered += parsed.params
        for (const op of parsed.operations) {
          mergeRuntimeOpenApiOp({
            method: op.method,
            path: op.pathTemplate,
            serviceOrigin: origin,
            ...(op.operationId ? { operationId: op.operationId } : {}),
            ...(op.security !== undefined ? { security: op.security } : {}),
            ...(op.authRequirement !== undefined ? { authRequirement: op.authRequirement } : {}),
            ...(op.parameters ? { parameters: op.parameters } : {}),
            ...(op.requestBodyKeys ? { requestBodyKeys: op.requestBodyKeys } : {}),
            ...(op.tags ? { tags: op.tags } : {}),
          })
        }
        if (parsed.endpoints > 0) {
          if (specDoc && typeof specDoc === 'object') {
            for (const entry of capSpecRouteMapEntries(harvestRouteMapDocument(specDoc))) {
              queueDiscoveredRoute(entry.method, entry.path)
            }
          }
        }
        if (parsed.endpoints === 0) {
          // Swagger-less API index documents are handled by the structural route-map expander.
          const expanded = parseRouteMapDoc(
            ex.body,
            origin,
            storage,
            runId,
            scopeRevision,
            dynamicPaths,
            dynamicParams,
            { bindings: configBindings, parsedDoc: specDoc },
          )
          run.endpointsDiscovered += expanded.endpoints
          run.paramsDiscovered += expanded.params
          run.routeMapEndpoints += expanded.endpoints
        }
      } else if (
        graphqlMounts.has(seedPath) &&
        // standard mounts keep their 2xx/3xx contract; a declared mount needs structural GraphQL evidence
        ((ex.status < 400 && STANDARD_GRAPHQL_MOUNTS.includes(seedPath)) ||
          looksLikeGraphqlResponse(ex))
      ) {
        recordEndpoint('POST', seedPath, 'graphql', { framework: 'graphql', riskScore: 85 })
        techFingerprint.add('graphql')
      } else if (ex.status >= 200 && ex.status < 300) {
        if (softNotFoundResponse(ex)) {
          run.soft404Rejected += 1
          return
        }
        recordEndpoint('GET', seedPath, 'surface_probe')
        // Any served JSON/YAML document may be a route map or config with an endpoint table.
        if (/json|yaml/i.test(ex.mediaType) || /^\s*[{[]/.test(ex.body)) {
          try {
            const doc = await safeParseJsonOrYamlInWorker(ex.body, signal)
            const parsed = parseRouteMapDoc(
              ex.body,
              origin,
              storage,
              runId,
              scopeRevision,
              dynamicPaths,
              dynamicParams,
              { bindings: configBindings, parsedDoc: doc },
            )
            run.endpointsDiscovered += parsed.endpoints
            run.paramsDiscovered += parsed.params
            run.routeMapEndpoints += parsed.endpoints
            if (doc && typeof doc === 'object') {
              for (const link of extractJsonLinkTargets(ex.body, origin))
                navSeeds.push({ path: link, depth: 0 })
              const entries = capSeedRouteMapEntries(harvestRouteMapDocument(doc))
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
          } catch {
            /* not a route map */
          }
        }
      }
    },
    () => oc.originHalted || oc.originUsed >= perOriginCap || signal.aborted,
  )
}
