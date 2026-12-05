/**
 * Phase-0 static stages: mounted-repo graph extraction / AST probe plan and declared-surface ingestion.
 */
import { mergeTechTags, techTagsFromManifests } from '../../../../../templates/tech-tags.ts'
import { UntrustedComputeAbortedError } from '../../../../core/ports/runtime-discovery.ts'
import { operationSuffixOfTemplate } from '../../../../core/url/operation-suffix.ts'
import { redact } from '../../../../redact.ts'
import { operationSuffixOf, transportPathOf } from '../../../graph/nest-graphql-resolvers.ts'
import { repoQualifiedPath } from '../../code-routes.ts'
import type { Phase0RunCtx } from '../context.ts'
import { ingestDeclaredApiSurfaceAsync } from '../declared-surface.ts'
import { noteDeclaredGraphqlMount } from '../json-harvest.ts'
import {
  CSRF_PARAM_RE,
  hasPrototypePollutionSegment,
  hasUnexpandedJsTemplateArtifact,
} from '../js-harvest.ts'
import {
  mergeStaticRouteExtractions,
  resolveRouteOrigin,
  withRepoRelativeCodeLocations,
  type RepoProgramGraphExtraction,
} from '../program-graph-merge.ts'
import { readRepoManifests } from '../repo-files.ts'
import { extractRepoProgramGraphInWorker, phase0MountedRepos } from '../repo-graph.ts'
import { rankAndClusterAstRoutes } from '../route-clusters.ts'
import {
  attachCodeSlicesToPhase0Hypotheses,
  emptyCodeSliceSummary,
  routeKey,
} from '../route-ranking.ts'
import { extractStaticFrameworkRoutes } from '../static-routes.ts'
import type { DeclaredSurfaceSummary } from '../types.ts'
import { isPathInRelRoots } from '../../../route-ir/walker.ts'
import { resolveWorkspaceRootScope } from '../../../workspace-scope.ts'

export async function phase0ExtractStaticGraph(run: Phase0RunCtx): Promise<void> {
  const { capProbePlanSample, capStaticExtractionWarnings } = run.host
  const {
    params,
    techFingerprint,
    normalizedOrigins,
    emitPhase0Stage,
    signal,
    storage,
    runId,
    frameworksDetected,
    noteTruncation,
  } = run
  // Repo dependency manifests contribute tech tags even when live responses are uninformative (or when Tier 0 sends no requests at all).
  for (const tag of mergeTechTags(
    techTagsFromManifests(readRepoManifests(params.reposDir ?? '', 200, run.staticSnapshot)),
  )) {
    techFingerprint.add(tag)
  }

  // 1. White-box static route extraction (runs at ALL tiers including Tier 0).
  //    AST Program Graph is authoritative when a mounted/synced repo is present: it resolves full mount prefixes, exact methods, input schemas
  //    and middleware/guard chains. Regex extraction stays as an explicitly-marked fallback for constructs the structural scanner cannot attribute.

  run.codeSlices = emptyCodeSliceSummary(params.maxCodeSlices)

  let graphExtractionError: string | null = null // graph extraction threw: never misreport that as "no mounted graph/source"
  if ((params.reposDir || run.staticSnapshot) && normalizedOrigins.length > 0) {
    emitPhase0Stage('static_ast', 'Extracting static routes & workspace program graph.', {
      hostsDone: 0,
      hostsTotal: normalizedOrigins.length,
      force: true,
    })
    const primaryOrigin = normalizedOrigins[0]!
    const regexExtracted = withRepoRelativeCodeLocations(
      extractStaticFrameworkRoutes(params.reposDir ?? '', run.staticSnapshot),
      phase0MountedRepos(params.reposDir, run.staticSnapshot),
    )
    let graphExtraction: RepoProgramGraphExtraction | null = null
    try {
      graphExtraction = await extractRepoProgramGraphInWorker({
        reposDir: params.reposDir,
        origins: normalizedOrigins,
        ...(run.staticSnapshot ? { staticSnapshot: run.staticSnapshot } : {}),
        signal,
      })
    } catch (err) {
      if (signal.aborted || err instanceof UntrustedComputeAbortedError) throw err
      graphExtractionError = redact(
        err instanceof Error ? `${err.name}: ${err.message}` : String(err),
      ).slice(0, 500)
      storage.event(
        runId,
        'phase0.graph_extraction_failed',
        'White-box program graph extraction failed; regex route fallback only.',
        { reason: graphExtractionError, regexFallback: true },
      )
    }
    const originMappings = graphExtraction?.originMappings ?? []
    const regexRoutesWithOrigins =
      normalizedOrigins.length > 1 && originMappings.length
        ? regexExtracted.routes.map(route => {
            if (route.origin || route.originConfidence) return route
            const resolved = resolveRouteOrigin(
              repoQualifiedPath(route.codeLocation),
              originMappings,
              normalizedOrigins,
            )
            return {
              ...route,
              ...(resolved.service ? { service: resolved.service } : {}),
              ...(resolved.origin ? { origin: resolved.origin } : {}),
              originConfidence: resolved.confidence,
            }
          })
        : regexExtracted.routes
    // A single origin serves the deployed workspace app(s) only: undeployed sibling apps are never stamped onto it.
    const scopeRoots = resolvePhase0WorkspaceScope(run)
    const inScope = (route: { codeLocation: { repo: string; file: string } }): boolean =>
      isPathInRelRoots(repoQualifiedPath(route.codeLocation), scopeRoots, false)
    if (graphExtraction && scopeRoots) {
      graphExtraction = { ...graphExtraction, routes: graphExtraction.routes.filter(inScope) }
    }
    const merged = mergeStaticRouteExtractions({
      astRoutes: graphExtraction?.routes ?? [],
      regexRoutes: scopeRoots ? regexRoutesWithOrigins.filter(inScope) : regexRoutesWithOrigins,
      defaultOrigin: primaryOrigin,
    })
    for (const fw of graphExtraction?.frameworks ?? []) frameworksDetected.add(fw)
    for (const fw of regexExtracted.frameworks) frameworksDetected.add(fw)
    const unmappedRoutes = persistMergedStaticRoutes(run, merged.routes, primaryOrigin)
    for (const t of graphExtraction?.truncations ?? []) {
      noteTruncation(t.category, t.cap, t.observed, t.origin)
    }
    const extractionWarnings = [
      ...(graphExtractionError
        ? [`Program graph extraction failed (${graphExtractionError}); regex fallback only.`]
        : []),
      ...(graphExtraction?.warnings ?? []),
      ...(unmappedRoutes > 0
        ? [
            `Left ${unmappedRoutes} multi-origin AST route(s) unmapped instead of misattributing to ${primaryOrigin}.`,
          ]
        : []),
    ]
    run.repoStaticExtraction = {
      astRoutes: graphExtraction?.routes.length ?? 0,
      regexFallbackRoutes: regexExtracted.routes.length,
      mergedRoutes: merged.routes.length,
      duplicateRoutes: merged.duplicates,
      ...(unmappedRoutes > 0 ? { unmappedRoutes } : {}),
      frameworks: [
        ...new Set([...(graphExtraction?.frameworks ?? []), ...regexExtracted.frameworks]),
      ],
      ...(regexExtracted.serverActions.length > 0
        ? { serverActions: regexExtracted.serverActions }
        : {}),
      originMappings: graphExtraction?.originMappings ?? [],
      routeOrigins: graphExtraction?.routeOrigins ?? {},
      warnings: extractionWarnings,
      ...(graphExtraction?.truncations.length
        ? { truncations: [...graphExtraction.truncations] }
        : {}),
    }
    if (graphExtraction) {
      run.phase0ProgramGraph = graphExtraction.graph
      // Lossless store, ranked probe: every AST route is persisted above; this plan only prioritizes and clusters the probing/consumption order for downstream consumers.
      const plan = rankAndClusterAstRoutes({
        routes: graphExtraction.routes,
        hypotheses: graphExtraction.hypotheses,
      })
      // White-box slices ride on the hypothesis payload (bounded `codeSlice` field) so the brief
      // builder can hand exact file:line evidence to a specialist without re-reading the graph.
      // Tier-A (hypothesis-linked) routes are sliced first, then Tier-B, then the long tail.
      const attached = attachCodeSlicesToPhase0Hypotheses({
        graph: graphExtraction.graph,
        hypotheses: graphExtraction.hypotheses,
        priorityRouteIds: new Set(
          plan.priority.map(route => route.routeId).filter((id): id is string => Boolean(id)),
        ),
        priorityRouteKeys: new Set(plan.priority.map(route => routeKey(route))),
        schemaTypedRouteIds: new Set(
          plan.schemaTyped.map(route => route.routeId).filter((id): id is string => Boolean(id)),
        ),
        schemaTypedRouteKeys: new Set(plan.schemaTyped.map(route => routeKey(route))),
        ...(params.maxCodeSlices !== undefined ? { maxSlices: params.maxCodeSlices } : {}),
      })
      run.codeToRuntimeHypotheses = attached.hypotheses
      run.codeSlices = attached.summary
      run.probePlan = {
        totalRoutes: plan.totalRoutes,
        priority: plan.priority.length,
        schemaTyped: plan.schemaTyped.length,
        longTail: plan.longTail.length,
        clusters: plan.clusters.length,
        representatives: plan.representatives.length,
        probeSubset: plan.probeSubset.length,
        sample: capProbePlanSample(
          plan.probeSubset.map(route => `${route.method.toUpperCase()} ${route.pathTemplate}`),
        ),
      }
      storage.event(
        runId,
        'phase0.probe_plan',
        'Ranked AST probe plan (lossless store, clustered sampling).',
        run.probePlan,
      )
      recordAuthzVisibilityHints(run, graphExtraction)
      storage.event(
        runId,
        'phase0.program_graph',
        'Program Graph route extraction (AST primary, regex fallback).',
        {
          astRoutes: run.repoStaticExtraction.astRoutes,
          regexFallbackRoutes: run.repoStaticExtraction.regexFallbackRoutes,
          mergedRoutes: run.repoStaticExtraction.mergedRoutes,
          duplicateRoutes: run.repoStaticExtraction.duplicateRoutes,
          hypotheses: run.codeToRuntimeHypotheses.length,
          ...(regexExtracted.serverActions.length > 0
            ? { serverActionsCount: regexExtracted.serverActions.length }
            : {}),
          origins: run.repoStaticExtraction.originMappings,
          warnings: capStaticExtractionWarnings(run.repoStaticExtraction.warnings),
        },
      )
    }
  }

  // 1a. White-box dataflow slices (metrics for every tier). `codeSlice: 'unavailable'` records
  // that no graph/source existed; nothing is fabricated in that case.
  storage.event(
    runId,
    'phase0.code_slices',
    run.codeSlices.attached > 0
      ? `Attached ${run.codeSlices.attached} code dataflow slice(s) (${run.codeSlices.routes} route(s), avg ${run.codeSlices.avgBytes} B).`
      : `No code dataflow slices available (${graphExtractionError ? 'program graph extraction failed' : 'no mounted graph/source'}); hypotheses stay slice-free.`,
    {
      ...(graphExtractionError
        ? { graph_extraction_failed: true, graph_extraction_error: graphExtractionError }
        : {}),
      code_slices_attached: run.codeSlices.attached,
      code_slices_unavailable: run.codeSlices.unavailable,
      code_slices_capped: run.codeSlices.capped,
      code_slices_routes: run.codeSlices.routes,
      avg_slice_bytes: run.codeSlices.avgBytes,
      guard_diffs: run.codeSlices.guardDiffs,
      max_slices: run.codeSlices.maxSlices,
      codeSlice: run.codeSlices.codeSlice,
    },
  )
}

/**
 * Resolves the deployed workspace scope of the mounted repos for a single-origin run and records the structured
 * `phase0.workspace_scope.resolved` event (counts only). Returns `null` (fail open) when no unit discriminates.
 */
function resolvePhase0WorkspaceScope(run: Phase0RunCtx): readonly string[] | null {
  const root = run.params.reposDir || run.staticSnapshot?.rootReal
  if (!root || run.normalizedOrigins.length !== 1) return null
  const scope = resolveWorkspaceRootScope({
    root,
    allowedOrigins: run.normalizedOrigins,
    liveRoutes: [...run.dynamicPaths],
    frameworkHints: [...run.techFingerprint],
  })
  run.storage.event(
    run.runId,
    'phase0.workspace_scope.resolved',
    scope.allowedRelRoots
      ? `Scoped static discovery to ${scope.counts.deployedApps} deployed workspace app(s); quarantined ${scope.counts.quarantinedApps} sibling app(s).`
      : 'Workspace scope not discriminated; static discovery keeps every workspace unit.',
    {
      ...scope.counts,
      scoped: scope.allowedRelRoots !== null,
      reasons: [...new Set(scope.reasons)],
    },
  )
  return scope.allowedRelRoots
}

/** Persists merged static routes (transport + canonical operation rows, params); returns the unmapped multi-origin route count. */
function persistMergedStaticRoutes(
  run: Phase0RunCtx,
  routes: ReturnType<typeof mergeStaticRouteExtractions>['routes'],
  primaryOrigin: string,
): number {
  const { normalizedOrigins, storage, runId, scopeRevision, dynamicPaths, dynamicParams } = run
  let unmappedRoutes = 0
  for (const route of routes) {
    if (hasUnexpandedJsTemplateArtifact(route.pathTemplate)) continue
    if (normalizedOrigins.length > 1 && route.originConfidence === 'unmapped' && !route.origin) {
      unmappedRoutes += 1
      continue
    }
    const origin = route.origin ?? primaryOrigin
    const ep = storage.upsertEndpoint({
      runId,
      scopeRevision,
      origin,
      method: route.method,
      pathTemplate: transportPathOf(route.pathTemplate), // shared transport row (black-box probes); each operation also gets its own canonical row below
      source: 'repo_ast',
      framework: route.framework,
      authRequirement: operationSuffixOf(route.pathTemplate) ? null : route.authRequirement, // per-operation guards never relabel the shared endpoint
      ownershipGuard: operationSuffixOf(route.pathTemplate) ? null : route.ownershipGuard,
      sinkKinds: route.sinkKinds,
      riskScore: route.riskScore,
      codeLocation: route.codeLocation,
    })
    run.endpointsDiscovered += 1
    // canonical operation row (`POST /graphql#gql:mutation:x`): distinct operations never collapse into one transport row
    if (operationSuffixOfTemplate(route.pathTemplate))
      storage.upsertEndpoint({
        runId,
        scopeRevision,
        origin,
        method: route.method,
        pathTemplate: route.pathTemplate,
        source: 'repo_ast',
        framework: route.framework,
        authRequirement: route.authRequirement,
        ownershipGuard: route.ownershipGuard,
        sinkKinds: route.sinkKinds,
        riskScore: route.riskScore,
        codeLocation: route.codeLocation,
      })
    dynamicPaths.add(transportPathOf(route.pathTemplate))
    // A declared GraphQL operation route names its transport mount: Phase 0 probes that mount live per origin.
    noteDeclaredGraphqlMount(run.staticGraphqlMounts, origin, route.pathTemplate)
    for (const p of operationSuffixOf(route.pathTemplate) ? [] : route.params) {
      // operation args are GraphQL variables, not top-level JSON params
      if (!p.name || hasPrototypePollutionSegment(p.name)) continue
      storage.upsertEndpointParam({
        runId,
        endpointId: ep.id,
        name: p.name,
        location: p.location,
        isCsrf: CSRF_PARAM_RE.test(p.name),
        isObjectId: p.isObjectId,
        source: 'repo_ast',
      })
      dynamicParams.add(p.name)
      run.paramsDiscovered += 1
    }
  }
  return unmappedRoutes
}

/** Tags persona visibility and privileged surface from AST guard chains and code hypotheses. */
function recordAuthzVisibilityHints(
  run: Phase0RunCtx,
  graphExtraction: RepoProgramGraphExtraction,
): void {
  const { visibleToPersonasUnion, privilegedSurface } = run
  // Middleware-aware authz hints: guard chains tag visibility without touching probe eligibility.
  for (const route of graphExtraction.routes) {
    const key = `${route.method.toUpperCase()} ${route.pathTemplate}`
    const label =
      route.authClass === 'admin'
        ? 'role:admin'
        : route.authClass === 'tenant'
          ? 'role:tenant'
          : route.authClass === 'auth'
            ? 'role:authenticated'
            : 'anonymous'
    const set = visibleToPersonasUnion.get(key) ?? new Set<string>()
    set.add(label)
    visibleToPersonasUnion.set(key, set)
    if (route.authClass === 'admin') {
      const entryKey = `${route.method.toUpperCase()} ${route.pathTemplate}`
      if (!privilegedSurface.some(entry => `${entry.method} ${entry.pathTemplate}` === entryKey)) {
        privilegedSurface.push({
          method: route.method.toUpperCase(),
          pathTemplate: route.pathTemplate,
          personas: [label],
          reason: 'code_admin_guard',
        })
      }
    }
  }
  for (const hypothesis of graphExtraction.hypotheses) {
    const method = hypothesis.method?.toUpperCase()
    if (!method || !hypothesis.path) continue
    const reason =
      hypothesis.kind === 'admin_route_missing_admin_guard'
        ? 'code_admin_route_unguarded'
        : hypothesis.kind === 'tenant_param_without_scope'
          ? 'code_tenant_unscoped'
          : undefined
    if (!reason) continue
    if (
      privilegedSurface.some(
        entry => `${entry.method} ${entry.pathTemplate}` === `${method} ${hypothesis.path}`,
      )
    )
      continue
    privilegedSurface.push({ method, pathTemplate: hypothesis.path, personas: [], reason })
  }
}

export async function phase0IngestDeclaredSurface(run: Phase0RunCtx): Promise<void> {
  const { MAX_DECLARED_SPECS, siblingDerivationRequestedByEnv } = run.host
  const {
    normalizedOrigins,
    storage,
    runId,
    scopeRevision,
    dynamicPaths,
    dynamicParams,
    signal,
    noteTruncation,
    mergeRuntimeOpenApiOp,
    mergeRuntimeGraphqlCatalog,
  } = run
  // 1b. Lossless ingestion of the grey-box API reference. Offline: every declared operation is
  // recorded with its declared method (DELETE/PATCH/body-only POST included), so a variant that
  // renames resources still gets the full declared surface without any noun wordlist.

  if (normalizedOrigins.length > 0) {
    // The project reference may describe several origins (SPA shell, API, IdP). Ingesting only
    // the primary origin silently dropped every declared operation of the others, so the engine
    // never saw body-only API routes or the IdP token/JWKS endpoints.
    const total: DeclaredSurfaceSummary = {
      specs: 0,
      endpoints: 0,
      params: 0,
      methods: {},
      declaredOpsSeen: 0,
      declaredOpsMatched: 0,
      declaredTolerantCapped: 0,
    }
    // Declared references may cover origins the run never scopes as targets (external IdP, CDN).
    // Ingest them so the surface is complete, while the live crawl below stays target-only.
    const declaredOrigins = new Set(normalizedOrigins)
    try {
      for (const spec of storage.listProjectSpecsFull(storage.run(runId).projectId)) {
        if (!spec.origin) continue
        try {
          declaredOrigins.add(new URL(spec.origin).origin)
        } catch {
          /* malformed spec origin */
        }
      }
    } catch {
      /* no project specs */
    }
    for (const origin of declaredOrigins) {
      const part = await ingestDeclaredApiSurfaceAsync({
        storage,
        runId,
        scopeRevision,
        origin,
        dynamicPaths,
        dynamicParams,
        signal,
      })
      total.specs += part.specs
      total.endpoints += part.endpoints
      total.params += part.params
      total.declaredOpsSeen += part.declaredOpsSeen
      total.declaredOpsMatched += part.declaredOpsMatched
      total.declaredTolerantCapped += part.declaredTolerantCapped
      if (part.specsTruncated) {
        total.specsTruncated = (total.specsTruncated ?? 0) + part.specsTruncated
        noteTruncation(
          'declared_specs',
          MAX_DECLARED_SPECS,
          MAX_DECLARED_SPECS + part.specsTruncated,
          origin,
        )
      }
      for (const [method, count] of Object.entries(part.methods))
        total.methods[method] = (total.methods[method] ?? 0) + count
      for (const op of part.openApiOperations ?? []) mergeRuntimeOpenApiOp(op)
      for (const cat of part.graphqlCatalogs ?? []) mergeRuntimeGraphqlCatalog(cat)
    }
    run.declaredSurface = total
    run.endpointsDiscovered += total.endpoints
    run.paramsDiscovered += total.params
    if (total.declaredOpsSeen > 0) {
      storage.event(
        runId,
        'phase0.declared_surface',
        `Ingested ${total.endpoints} new declared operation(s); ${total.declaredOpsMatched}/${total.declaredOpsSeen} declared operation(s) are visible in the store.`,
        total,
      )
    }
  }
  run.siblingEndpoints = 0
  run.methodHints = 0
  // Sibling derivation and its OPTIONS probes are opt-in and stay a blind-target fallback: when
  // the mounted AST or the declared API reference already describes the surface, speculative
  // collection->item derivation is disabled (the declared truth is strictly better evidence).
  const siblingDerivationRequested = siblingDerivationRequestedByEnv()
  const declaredOrAstSurfacePresent =
    (run.repoStaticExtraction?.mergedRoutes ?? 0) > 0 ||
    (run.declaredSurface?.declaredOpsMatched ?? 0) > 0
  const siblingDerivationEnabled = siblingDerivationRequested && !declaredOrAstSurfacePresent
  run.siblingDerivationEnabled = siblingDerivationEnabled
  const siblingDerivationSuppressed =
    siblingDerivationRequested && declaredOrAstSurfacePresent
      ? ('declared_surface' as const)
      : undefined
  run.siblingDerivationSuppressed = siblingDerivationSuppressed
  if (siblingDerivationSuppressed) {
    storage.event(
      runId,
      'phase0.siblings_suppressed',
      'Speculative sibling derivation disabled: AST/declared surface is available for this origin.',
      {
        astRoutes: run.repoStaticExtraction?.mergedRoutes ?? 0,
        declared: run.declaredSurface?.declaredOpsMatched ?? run.declaredSurface?.endpoints ?? 0,
      },
    )
  }
}
