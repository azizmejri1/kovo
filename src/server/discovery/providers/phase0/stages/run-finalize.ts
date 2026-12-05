/**
 * Phase-0 run finalization stages: the tier-0 static-only result, persisted counts, runtime
 * catalogs, and the run result.
 */
import type {
  RuntimeApiDependency,
  RuntimeGraphqlCatalog,
  RuntimeOpenApiOperation,
  RuntimeSpaRoute,
} from '../../../../invariant-synthesizer.ts'
import { finalizePhase0DiscoverySurface } from '../../index.ts'
import { runPhase0SiblingVerbPass } from '../../phase0-sibling-verbs.ts'
import type { Phase0RunCtx } from '../context.ts'
import { summarizeParamDiscovery } from '../param-discovery.ts'
import { phase0MountedRepos } from '../repo-graph.ts'
import { listEndpointsPaged } from '../surface-catalog.ts'
import type { Phase0ReconResult } from '../types.ts'

export function phase0StaticOnlyResult(run: Phase0RunCtx): Phase0ReconResult | void {
  const { capStaticDynamicParams, capStaticDynamicPaths, emitStaticPhase0DiscoveryCounts } =
    run.host
  const {
    tier,
    noteTruncation,
    dynamicPaths,
    dynamicParams,
    truncations,
    storage,
    runId,
    perOriginCap,
    frameworksDetected,
    visibleToPersonasUnion,
    techFingerprint,
    siblingDerivationSuppressed,
    privilegedSurface,
  } = run
  // Tier 0: zero live HTTP requests
  if (tier === 0) {
    noteTruncation('dynamic_wordlist_paths', 500, dynamicPaths.size)
    noteTruncation('dynamic_wordlist_params', 250, dynamicParams.size)
    if (truncations.length > 0) {
      storage.event(
        runId,
        'phase0.truncation',
        `Phase-0 hit ${truncations.length} finite discovery cap(s).`,
        { truncations },
      )
    }
    emitStaticPhase0DiscoveryCounts(run)
    storage.updateRunPhase0Completed(runId, Date.now())
    const staticVisibility: Record<string, string[]> = {}
    for (const [key, set] of visibleToPersonasUnion) staticVisibility[key] = [...set].sort()
    return {
      requestsUsed: 0,
      perOriginCap,
      endpointsDiscovered: run.endpointsDiscovered,
      paramsDiscovered: run.paramsDiscovered,
      frameworksDetected: [...frameworksDetected],
      techFingerprint: [...techFingerprint],
      dynamicWordlist: {
        paths: capStaticDynamicPaths([...dynamicPaths]),
        params: capStaticDynamicParams([...dynamicParams]),
      },
      stoppedReason: null,
      routeMapEndpoints: run.routeMapEndpoints,
      jsRouterRoutes: run.jsRouterRoutes,
      navigationRequests: run.navigationRequests,
      navigationEndpoints: run.navigationEndpoints,
      authRequests: run.authRequests,
      soft404Rejected: run.soft404Rejected,
      ...(run.declaredSurface ? { declaredSurface: run.declaredSurface } : {}),
      ...(run.repoStaticExtraction ? { repoStaticExtraction: run.repoStaticExtraction } : {}),
      ...(run.codeToRuntimeHypotheses && run.codeToRuntimeHypotheses.length
        ? { codeToRuntimeHypotheses: run.codeToRuntimeHypotheses }
        : {}),
      codeSlices: run.codeSlices,
      ...(run.probePlan ? { probePlan: run.probePlan } : {}),
      ...(siblingDerivationSuppressed ? { siblingDerivationSuppressed } : {}),
      visibleToPersonas: staticVisibility,
      ...(privilegedSurface.length > 0 ? { privilegedEndpoints: privilegedSurface } : {}),
      ...(truncations.length > 0 ? { truncations } : {}),
    }
  }
}

export async function phase0FinalizeRun(run: Phase0RunCtx): Promise<void> {
  const { capPrivilegedSurfaceEvent } = run.host
  const {
    signal,
    storage,
    runId,
    scopeRevision,
    broker,
    grant,
    normalizedOrigins,
    params,
    siblingVerbOrigins,
    requestTimeoutMs,
    dynamicPaths,
    readPagedMetrics,
    visibleToPersonasUnion,
    privilegedSurface,
    emitPhase0Stage,
    hostsTotal,
    paramSensitivity,
  } = run
  const siblingVerbRes = signal.aborted
    ? null
    : await runPhase0SiblingVerbPass({
        storage,
        runId,
        scopeRevision,
        broker,
        grant,
        signal,
        approvedOrigins: normalizedOrigins,
        personas: params.personas,
        originSnapshots: siblingVerbOrigins,
        requestTimeoutMs,
        assignmentId: params.assignmentId,
        onExchange: params.onExchange,
      })
  if (siblingVerbRes) {
    run.requestsUsed += siblingVerbRes.requestsSent
    run.endpointsDiscovered += siblingVerbRes.endpointsDiscovered
    run.paramsDiscovered += siblingVerbRes.paramsDiscovered
    run.siblingEndpoints += siblingVerbRes.endpointsDiscovered
    run.soft404Rejected += siblingVerbRes.soft404Rejected
    for (const d of siblingVerbRes.discovered) dynamicPaths.add(d.pathTemplate)
  }
  if (signal.aborted) run.stoppedReason = 'aborted'
  readPagedMetrics.sort(
    (a, b) => a.origin.localeCompare(b.origin) || a.phase.localeCompare(b.phase),
  )
  // Paged-read accounting: every phase reads to completion, so `truncated` is always false. A
  // non-zero `used` shortfall is a planning filter, never a dropped page.
  for (const metric of readPagedMetrics) {
    storage.event(
      runId,
      'phase0.read_paged',
      `Phase-0 ${metric.phase} read ${metric.considered} endpoint row(s) across ${metric.pages} page(s); ${metric.used} used.`,
      metric,
    )
  }

  const visibleToPersonas: Record<string, string[]> = {}
  run.visibleToPersonas = visibleToPersonas
  for (const [key, set] of visibleToPersonasUnion) visibleToPersonas[key] = [...set].sort()
  if (privilegedSurface.length > 0) {
    storage.event(
      runId,
      'phase0.privileged_surface',
      `Surfaced ${privilegedSurface.length} privileged/role-restricted route(s) from the persona union and mounted-source guard chains.`,
      { routes: capPrivilegedSurfaceEvent(privilegedSurface) },
    )
  }

  // Per-endpoint param-discovery metrics: one event, deterministic ordering, no raw bodies.
  if (run.requestsUsed > 0 || run.endpointsDiscovered > 0) {
    emitPhase0Stage(
      'param_discovery',
      `Finalizing parameter discovery across ${hostsTotal} host(s).`,
      { hostsDone: hostsTotal, hostsTotal, force: true },
    )
  }
  const paramDiscovery = summarizeParamDiscovery(storage, runId)
  run.paramDiscovery = paramDiscovery
  if (paramDiscovery.endpoints.length > 0) {
    const provenance = paramDiscovery.totals.byProvenance
    storage.event(
      runId,
      'phase0.param_discovery',
      `Parameter discovery: ${provenance.observed} observed / ${provenance.inferred_bundle} inferred_bundle / ${provenance.inferred_html} inferred_html / ${provenance.inferred_ast} inferred_ast across ` +
        `${paramDiscovery.endpoints.length} endpoint(s); sensitivity ${paramSensitivity.checked} checked, ${paramSensitivity.passed} passed, ${paramSensitivity.dropped} dead dropped.`,
      {
        endpoints: paramDiscovery.endpoints,
        totals: paramDiscovery.totals,
        sensitivity: { ...paramSensitivity },
      },
    )
  }
}

export function phase0PersistRuntimeCatalogs(run: Phase0RunCtx): void {
  const { capRuntimeGraphqlFields, capRuntimeOpenApiOps, capRuntimeSpaRoutes } = run.host
  const {
    runtimeSpaMap,
    noteTruncation,
    runtimeGraphqlMap,
    runtimeOpenApiMap,
    storage,
    runId,
    params,
    normalizedOrigins,
  } = run
  const allRuntimeSpaRoutes = [...runtimeSpaMap.values()]
  noteTruncation('runtime_spa_routes', 250, allRuntimeSpaRoutes.length)
  const runtimeSpaRoutes = capRuntimeSpaRoutes(allRuntimeSpaRoutes)
  run.runtimeSpaRoutes = runtimeSpaRoutes
  const runtimeGraphqlCatalogs: RuntimeGraphqlCatalog[] = [...runtimeGraphqlMap.values()]
    .filter(entry => entry.fields.size > 0)
    .map(entry => {
      const allFields = [...entry.fields.values()]
      noteTruncation('runtime_graphql_fields', 250, allFields.length, entry.serviceOrigin)
      return {
        endpoint: entry.endpoint,
        ...(entry.serviceOrigin ? { serviceOrigin: entry.serviceOrigin } : {}),
        fields: capRuntimeGraphqlFields(allFields),
      }
    })
  run.runtimeGraphqlCatalogs = runtimeGraphqlCatalogs
  const allRuntimeOpenApiOps = [...runtimeOpenApiMap.values()]
  noteTruncation('runtime_openapi_operations', 1000, allRuntimeOpenApiOps.length)
  const runtimeOpenApiOperations = capRuntimeOpenApiOps(allRuntimeOpenApiOps)
  run.runtimeOpenApiOperations = runtimeOpenApiOperations

  const persistedApiDeps = storage.listApiDependencies(runId)
  if (
    runtimeSpaRoutes.length > 0 ||
    runtimeGraphqlCatalogs.length > 0 ||
    runtimeOpenApiOperations.length > 0 ||
    persistedApiDeps.length > 0
  ) {
    storage.event(
      runId,
      'phase0.runtime_catalog',
      `Phase-0 runtime catalog: ${runtimeSpaRoutes.length} SPA route(s), ${runtimeGraphqlCatalogs.reduce((sum, c) => sum + c.fields.length, 0)} GraphQL field(s) ` +
        `across ${runtimeGraphqlCatalogs.length} catalog(s), ${runtimeOpenApiOperations.length} OpenAPI op(s), ${persistedApiDeps.length} API dependency edge(s).`,
      {
        spaRoutes: runtimeSpaRoutes.length,
        graphqlCatalogs: runtimeGraphqlCatalogs.length,
        graphqlFields: runtimeGraphqlCatalogs.reduce((sum, c) => sum + c.fields.length, 0),
        openApiOperations: runtimeOpenApiOperations.length,
        apiDependencies: persistedApiDeps.length,
      },
    )
    // Persist bounded summary facts so SPA routes, GraphQL catalogs, and OpenAPI security/operationId
    // metadata stay visible to fact consumers (World Graph planner snapshot, worker briefs).
    try {
      const runRow = storage.run(runId)
      const assignmentRow = params.assignmentId ? storage.worker(params.assignmentId) : undefined
      if (runRow && assignmentRow) {
        const primaryOrigin = normalizedOrigins[0] ?? assignmentRow.sourceOrigins[0]
        if (runtimeSpaRoutes.length > 0 && primaryOrigin) {
          const spaByOrigin = new Map<string, RuntimeSpaRoute[]>()
          for (const route of runtimeSpaRoutes) {
            const routeOrigin = route.serviceOrigin ?? primaryOrigin
            const bucket = spaByOrigin.get(routeOrigin) ?? []
            bucket.push(route)
            spaByOrigin.set(routeOrigin, bucket)
          }
          for (const [routeOrigin, routes] of spaByOrigin) {
            storage.addFact(runRow, assignmentRow, {
              kind: 'note',
              origin: routeOrigin,
              summary: `Phase-0 runtime SPA route catalog (${routes.length} route(s)) on ${routeOrigin}.`,
              data: {
                subkind: 'runtime_spa_routes',
                origin: routeOrigin,
                spaRoutes: routes,
              },
              sourceOrigins: [routeOrigin],
            })
          }
        }
        for (const catalog of runtimeGraphqlCatalogs) {
          const gqlOrigin = catalog.serviceOrigin ?? primaryOrigin
          if (!gqlOrigin) continue
          storage.addFact(runRow, assignmentRow, {
            kind: 'note',
            origin: gqlOrigin,
            summary: `Phase-0 runtime GraphQL catalog (${catalog.fields.length} field(s) at ${catalog.endpoint ?? '/graphql'}) on ${gqlOrigin}.`,
            data: {
              subkind: 'runtime_graphql_catalog',
              origin: gqlOrigin,
              graphqlCatalog: catalog,
            },
            sourceOrigins: [gqlOrigin],
          })
        }
        const openApiWithMeta = runtimeOpenApiOperations.filter(
          op => op.operationId || op.security !== undefined || op.authRequirement !== undefined,
        )
        if (openApiWithMeta.length > 0 && primaryOrigin) {
          const opsByOrigin = new Map<string, RuntimeOpenApiOperation[]>()
          for (const op of openApiWithMeta) {
            const opOrigin = op.serviceOrigin ?? primaryOrigin
            const bucket = opsByOrigin.get(opOrigin) ?? []
            bucket.push(op)
            opsByOrigin.set(opOrigin, bucket)
          }
          for (const [opOrigin, ops] of opsByOrigin) {
            storage.addFact(runRow, assignmentRow, {
              kind: 'note',
              origin: opOrigin,
              summary: `Phase-0 runtime OpenAPI catalog (${ops.length} operation(s) with security/operationId metadata) on ${opOrigin}.`,
              data: {
                subkind: 'runtime_openapi_catalog',
                origin: opOrigin,
                openApiOperations: ops,
              },
              sourceOrigins: [opOrigin],
            })
          }
        }
        if (persistedApiDeps.length > 0 && primaryOrigin) {
          const epById = new Map(listEndpointsPaged(storage, runId).map(e => [e.id, e]))
          const depsByOrigin = new Map<string, RuntimeApiDependency[]>()
          for (const d of persistedApiDeps) {
            const pEp = epById.get(d.producerEndpointId),
              cEp = epById.get(d.consumerEndpointId)
            if (!pEp || !cEp) continue
            const depOrigin = pEp.origin || primaryOrigin
            const list = depsByOrigin.get(depOrigin) ?? []
            if (list.length >= 60) continue
            list.push({
              producer: `${pEp.method.toUpperCase()} ${pEp.pathTemplate}`,
              consumer: `${cEp.method.toUpperCase()} ${cEp.pathTemplate}`,
              resourceKey: d.resourceKey,
              producerOrigin: pEp.origin,
              consumerOrigin: cEp.origin,
              ...(d.personaHandle !== undefined ? { personaHandle: d.personaHandle } : {}),
              ...(d.observedTransitions?.length
                ? { observedTransitions: d.observedTransitions }
                : {}),
              testedBola: d.testedBola,
            })
            depsByOrigin.set(depOrigin, list)
          }
          for (const [depOrigin, deps] of depsByOrigin) {
            storage.addFact(runRow, assignmentRow, {
              kind: 'note',
              origin: depOrigin,
              summary: `Phase-0 runtime API dependency graph (${deps.length} produces->consumes edge(s)) on ${depOrigin}.`,
              data: {
                subkind: 'runtime_api_dependencies',
                origin: depOrigin,
                apiDependencies: deps,
              },
              sourceOrigins: [
                ...new Set([
                  depOrigin,
                  ...deps.map(x => x.consumerOrigin).filter((o): o is string => Boolean(o)),
                ]),
              ],
            })
          }
        }
      }
    } catch {
      /* structured catalog fact persistence is best-effort */
    }
  }
}

export async function phase0BuildResult(run: Phase0RunCtx): Promise<Phase0ReconResult> {
  const { PHASE0_SURFACE_CLASSIFIER, capResultDynamicParams, capResultDynamicPaths } = run.host
  const {
    nextActionLedger,
    storage,
    runId,
    params,
    noteTruncation,
    dynamicPaths,
    dynamicParams,
    prepassCeiling,
    truncations,
    perOriginCap,
    frameworksDetected,
    readPagedMetrics,
    skippedDeadHosts,
    edgeProtectedOrigins,
    signal,
    scopeRevision,
    normalizedOrigins,
    broker,
    grant,
    requestTimeoutMs,
    techFingerprint,
    paramDiscovery,
    visibleToPersonas,
    siblingDerivationSuppressed,
    privilegedSurface,
    runtimeSpaRoutes,
    runtimeGraphqlCatalogs,
    runtimeOpenApiOperations,
  } = run
  nextActionLedger.flush(storage, runId, params.assignmentId)
  noteTruncation('dynamic_wordlist_paths', 500, dynamicPaths.size)
  noteTruncation('dynamic_wordlist_params', 250, dynamicParams.size)
  if (run.prepassBlocked > 0)
    noteTruncation('prepass_request_ceiling', prepassCeiling, run.requestsUsed + run.prepassBlocked)
  if (truncations.length > 0) {
    storage.event(
      runId,
      'phase0.truncation',
      `Phase-0 hit ${truncations.length} finite discovery cap(s).`,
      { truncations },
    )
  }

  storage.event(runId, 'phase0.discovery', 'Phase-0 discovery counts.', {
    requestsUsed: run.requestsUsed,
    perOriginCap,
    endpointsDiscovered: run.endpointsDiscovered,
    paramsDiscovered: run.paramsDiscovered,
    frameworksDetected: [...frameworksDetected],
    routeMapEndpoints: run.routeMapEndpoints,
    jsRouterRoutes: run.jsRouterRoutes,
    navigationRequests: run.navigationRequests,
    navigationEndpoints: run.navigationEndpoints,
    authRequests: run.authRequests,
    soft404Rejected: run.soft404Rejected,
    stoppedReason: run.stoppedReason,
    readPaged: readPagedMetrics,
    ...(skippedDeadHosts.length > 0 ? { skippedDeadHosts } : {}),
    ...(edgeProtectedOrigins.length > 0 ? { edgeProtectedOrigins } : {}),
    ...(run.skippedBrowserNonHtml > 0 ? { skippedBrowserNonHtml: run.skippedBrowserNonHtml } : {}),
    ...(truncations.length > 0 ? { truncations } : {}),
  })
  // Ledger + SPI surface (RouteGuardIR) land in `endpoints` BEFORE Phase-0 is marked complete.
  const discoverySpi = signal.aborted
    ? undefined
    : await finalizePhase0DiscoverySurface({
        storage,
        scopeRevision,
        classify: PHASE0_SURFACE_CLASSIFIER,
        mountedRepos: phase0MountedRepos(params.reposDir, run.staticSnapshot),
        runId,
        origins: normalizedOrigins,
        broker,
        grant,
        signal,
        maxRequests: perOriginCap * normalizedOrigins.length - run.requestsUsed,
        graph: run.phase0ProgramGraph,
        browser: params.browser,
        personas: params.personas,
        assignmentId: params.assignmentId,
        requestTimeoutMs,
        ...(params.reposDir ? { repoRoot: params.reposDir } : {}),
        ...(run.staticSnapshot ? { sourceFiles: run.staticSnapshot.sourceByPath } : {}),
      })
  // An aborted Phase 0 never settled: leave `phase0CompletedAt` unset so a resume re-runs it.
  if (!signal.aborted && run.stoppedReason !== 'aborted') {
    storage.updateRunPhase0Completed(runId, Date.now())
  }
  return {
    requestsUsed: run.requestsUsed,
    perOriginCap,
    endpointsDiscovered: run.endpointsDiscovered,
    paramsDiscovered: run.paramsDiscovered,
    frameworksDetected: [...frameworksDetected],
    techFingerprint: [...techFingerprint],
    ...(paramDiscovery.endpoints.length > 0 ? { paramDiscovery } : {}),
    dynamicWordlist: {
      paths: capResultDynamicPaths([...dynamicPaths]),
      params: capResultDynamicParams([...dynamicParams]),
    },
    stoppedReason: run.stoppedReason,
    routeMapEndpoints: run.routeMapEndpoints,
    jsRouterRoutes: run.jsRouterRoutes,
    navigationRequests: run.navigationRequests,
    navigationEndpoints: run.navigationEndpoints,
    authRequests: run.authRequests,
    soft404Rejected: run.soft404Rejected,
    ...(run.declaredSurface ? { declaredSurface: run.declaredSurface } : {}),
    siblingEndpoints: run.siblingEndpoints,
    methodHints: run.methodHints,
    visibleToPersonas,
    ...(run.repoStaticExtraction ? { repoStaticExtraction: run.repoStaticExtraction } : {}),
    ...(run.codeToRuntimeHypotheses && run.codeToRuntimeHypotheses.length
      ? { codeToRuntimeHypotheses: run.codeToRuntimeHypotheses }
      : {}),
    codeSlices: run.codeSlices,
    ...(run.probePlan ? { probePlan: run.probePlan } : {}),
    ...(siblingDerivationSuppressed ? { siblingDerivationSuppressed } : {}),
    ...(privilegedSurface.length > 0 ? { privilegedEndpoints: privilegedSurface } : {}),
    ...(run.staticSnapshot ? { staticSnapshot: run.staticSnapshot } : {}),
    ...(runtimeSpaRoutes.length > 0 ? { runtimeSpaRoutes } : {}),
    ...(nextActionLedger.hints().length > 0
      ? { runtimeServerActions: nextActionLedger.hints() }
      : {}),
    ...(runtimeGraphqlCatalogs.length > 0 ? { runtimeGraphqlCatalogs } : {}),
    ...(runtimeOpenApiOperations.length > 0 ? { runtimeOpenApiOperations } : {}),
    ...(skippedDeadHosts.length > 0 ? { skippedDeadHosts } : {}),
    ...(edgeProtectedOrigins.length > 0 ? { edgeProtectedOrigins } : {}),
    ...(truncations.length > 0 ? { truncations } : {}),
    ...(discoverySpi ? { discoverySpi } : {}),
  }
}
