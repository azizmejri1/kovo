/**
 * Phase-0 run setup stages: run context, runtime catalog mergers, and run telemetry.
 */
import { existsSync } from 'node:fs'
import { UntrustedComputeAbortedError } from '../../../../core/ports/runtime-discovery.ts'
import type {
  RuntimeGraphqlCatalog,
  RuntimeGraphqlField,
  RuntimeOpenApiOperation,
  RuntimeSpaRoute,
} from '../../../../invariant-synthesizer.ts'
import { resolvePrepassRequestCeiling } from '../../../../run-safety-budgets.ts'
import { getOrBuildStaticWorkspaceSnapshotInWorker } from '../../../../static-workspace-snapshot.ts'
import { NextServerActionLedger } from '../../../nextjs-server-actions.ts'
import { resolvePhase0RequestTimeoutMs } from '../../phase0-timeout.ts'
import type { Phase0RunCtx } from '../context.ts'
import { computeAdaptivePhase0PerOriginCap } from '../origin-runtime.ts'
import { MULTI_REPO_GRAPH_WORKER_TIMEOUT_MS } from '../program-graph-merge.ts'
import { recordTruncationEntry } from '../repo-files.ts'
import type { PagedReadMetric } from '../surface-catalog.ts'
import type { EdgeProtectedOriginRecord, Phase0TruncationRecord } from '../types.ts'

export function phase0PrepareRun(run: Phase0RunCtx): void {
  const { params } = run
  const { storage, runId, scopeRevision, tier, broker, grant, signal } = params
  run.storage = storage
  run.runId = runId
  run.scopeRevision = scopeRevision
  run.tier = tier
  run.broker = broker
  run.grant = grant
  run.signal = signal
  const normalizedOrigins: string[] = [],
    nextActionLedger = new NextServerActionLedger()
  run.normalizedOrigins = normalizedOrigins
  run.nextActionLedger = nextActionLedger
  run.staticGraphqlMounts = new Map()
  for (const raw of params.origins) {
    try {
      const o = new URL(raw).origin
      if (!normalizedOrigins.includes(o)) normalizedOrigins.push(o)
    } catch {
      /* skip malformed */
    }
  }
  const runBudget = (() => {
    if (
      typeof params.budgetRequests === 'number' &&
      Number.isFinite(params.budgetRequests) &&
      params.budgetRequests > 0
    ) {
      return params.budgetRequests
    }
    try {
      const r = storage.run(runId)
      return r.budgetRequests > 0 ? r.budgetRequests : 1000
    } catch {
      return 1000
    }
  })()
  const perOriginCap = computeAdaptivePhase0PerOriginCap({
    hostCount: Math.max(1, normalizedOrigins.length),
    runBudget,
    ...(params.perOriginCap !== undefined ? { explicitCap: params.perOriginCap } : {}),
  })
  run.perOriginCap = perOriginCap
  // Navigation gets a small overflow lane, but only when the cap is large enough that 16 extra
  // requests cannot violate a deliberately tight budget.
  const navOverflow = perOriginCap >= 40 ? 16 : 0
  run.navOverflow = navOverflow
  // Run-total share for pre-investigator stages (unlimited / unknown budgets => no ceiling; per-origin caps still apply).
  const knownBudget =
    params.budgetRequests ??
    (() => {
      try {
        return storage.run(runId).budgetRequests
      } catch {
        return 0
      }
    })()
  const prepassCeiling =
    resolvePrepassRequestCeiling({ runBudgetRequests: knownBudget })?.ceiling ??
    Number.POSITIVE_INFINITY
  run.prepassCeiling = prepassCeiling
  run.prepassBlocked = 0
  const requestTimeoutMs = resolvePhase0RequestTimeoutMs(params.requestTimeoutMs)
  run.requestTimeoutMs = requestTimeoutMs

  run.requestsUsed = 0
  run.endpointsDiscovered = 0
  run.paramsDiscovered = 0
  run.stoppedReason = null
  run.routeMapEndpoints = 0
  run.jsRouterRoutes = 0
  run.navigationRequests = 0
  run.navigationEndpoints = 0
  run.authRequests = 0
  run.soft404Rejected = 0
  // Sensitivity-check accounting for inferred parameters (checked / passed / dropped as dead).
  const paramSensitivity = { checked: 0, passed: 0, dropped: 0 }
  run.paramSensitivity = paramSensitivity
  const visibleToPersonasUnion = new Map<string, Set<string>>()
  run.visibleToPersonasUnion = visibleToPersonasUnion
  const privilegedSurface: Array<{
    method: string
    pathTemplate: string
    personas: string[]
    reason: string
  }> = []
  run.privilegedSurface = privilegedSurface
  const frameworksDetected = new Set<string>()
  run.frameworksDetected = frameworksDetected
  const techFingerprint = new Set<string>()
  run.techFingerprint = techFingerprint
  const dynamicPaths = new Set<string>()
  run.dynamicPaths = dynamicPaths
  const dynamicParams = new Set<string>(),
    apqReadOnlyHashes = new Set<string>()
  run.dynamicParams = dynamicParams
  run.apqReadOnlyHashes = apqReadOnlyHashes // bundle-AST verified read-only APQ hashes (C14 WireTap)
  // Structured runtime catalogs for grey-box / black-box InvariantSynthesizer parity.
  const runtimeOpenApiMap = new Map<string, RuntimeOpenApiOperation>()
  run.runtimeOpenApiMap = runtimeOpenApiMap
  const runtimeSpaMap = new Map<string, RuntimeSpaRoute>()
  run.runtimeSpaMap = runtimeSpaMap
  const runtimeGraphqlMap = new Map<
    string,
    { endpoint: string; serviceOrigin: string; fields: Map<string, RuntimeGraphqlField> }
  >()
  run.runtimeGraphqlMap = runtimeGraphqlMap
}

export function phase0DefineCatalogMergers(run: Phase0RunCtx): void {
  const { capMergedGraphqlArgs, capMergedSpaActions, capMergedSpaRoles } = run.host
  const { runtimeOpenApiMap, runtimeSpaMap, runtimeGraphqlMap } = run
  const mergeRuntimeOpenApiOp = (op: RuntimeOpenApiOperation): void => {
    const key = `${op.serviceOrigin ?? ''}|${op.method.toUpperCase()}|${op.path}`
    const prev = runtimeOpenApiMap.get(key)
    if (!prev) {
      runtimeOpenApiMap.set(key, { ...op, method: op.method.toUpperCase() })
      return
    }
    runtimeOpenApiMap.set(key, {
      ...prev,
      ...op,
      method: op.method.toUpperCase(),
      operationId: op.operationId ?? prev.operationId,
      security: op.security !== undefined ? op.security : prev.security,
      authRequirement: op.authRequirement ?? prev.authRequirement,
      parameters: op.parameters?.length ? op.parameters : prev.parameters,
      requestBodyKeys: op.requestBodyKeys?.length ? op.requestBodyKeys : prev.requestBodyKeys,
      tags: op.tags?.length ? op.tags : prev.tags,
    })
  }
  run.mergeRuntimeOpenApiOp = mergeRuntimeOpenApiOp
  const mergeRuntimeSpaRoute = (route: RuntimeSpaRoute): void => {
    // bounded once, with truncation telemetry, at `runtime_spa_routes`
    const key = `${route.serviceOrigin ?? ''}|${route.path}`
    const prev = runtimeSpaMap.get(key)
    if (!prev) {
      runtimeSpaMap.set(key, { ...route })
      return
    }
    const mergedCalls = [...(prev.apiCalls ?? [])]
    for (const c of route.apiCalls ?? []) {
      if (
        !mergedCalls.some(
          x => x.method === c.method && x.path === c.path && x.serviceOrigin === c.serviceOrigin,
        ) &&
        mergedCalls.length < 12
      ) {
        mergedCalls.push(c)
      }
    }
    const mergedActions = capMergedSpaActions([
      ...new Set([...(prev.stateActions ?? []), ...(route.stateActions ?? [])]),
    ])
    const mergedRoles = capMergedSpaRoles([
      ...new Set([...(prev.requiredRoles ?? []), ...(route.requiredRoles ?? [])]),
    ])
    runtimeSpaMap.set(key, {
      path: prev.path,
      ...((prev.serviceOrigin ?? route.serviceOrigin)
        ? { serviceOrigin: prev.serviceOrigin ?? route.serviceOrigin }
        : {}),
      ...(mergedCalls.length > 0 ? { apiCalls: mergedCalls } : {}),
      ...(mergedActions.length > 0 ? { stateActions: mergedActions } : {}),
      ...(mergedRoles.length > 0 ? { requiredRoles: mergedRoles } : {}),
    })
  }
  run.mergeRuntimeSpaRoute = mergeRuntimeSpaRoute
  const mergeRuntimeGraphqlCatalog = (catalog: RuntimeGraphqlCatalog): void => {
    const endpoint = catalog.endpoint ?? '/graphql'
    const serviceOrigin = catalog.serviceOrigin ?? ''
    const key = `${serviceOrigin}|${endpoint}`
    let bucket = runtimeGraphqlMap.get(key)
    if (!bucket) {
      bucket = { endpoint, serviceOrigin, fields: new Map() }
      runtimeGraphqlMap.set(key, bucket)
    }
    for (const field of catalog.fields) {
      const fKey = `${field.kind}:${field.name}`
      const prev = bucket.fields.get(fKey)
      if (!prev) {
        bucket.fields.set(fKey, { ...field })
      } else {
        bucket.fields.set(fKey, {
          ...prev,
          ...field,
          args: capMergedGraphqlArgs([...new Set([...(prev.args ?? []), ...(field.args ?? [])])]),
          returnType: field.returnType ?? prev.returnType,
          requiresAuth: prev.requiresAuth || field.requiresAuth,
          requiredRole: field.requiredRole ?? prev.requiredRole,
        })
      }
    }
  }
  run.mergeRuntimeGraphqlCatalog = mergeRuntimeGraphqlCatalog
}

export async function phase0PrepareRunTelemetry(run: Phase0RunCtx): Promise<void> {
  const { createPhase0StageEmitter } = run.host
  const { params, signal } = run
  // Per-phase paged-read metrics for the discovery planning reads (nav, GraphQL, sibling derivation).
  const readPagedMetrics: PagedReadMetric[] = []
  run.readPagedMetrics = readPagedMetrics
  const skippedDeadHosts: Array<{ origin: string; reason: string; requestsUsed: number }> = []
  run.skippedDeadHosts = skippedDeadHosts
  const edgeProtectedOrigins: EdgeProtectedOriginRecord[] = []
  run.edgeProtectedOrigins = edgeProtectedOrigins
  run.skippedBrowserNonHtml = 0

  // Build or reuse ONE StaticWorkspaceSnapshot per Phase 0 run so manifests, regex fallback routes,
  // and ProgramGraph extraction all read from memory without redundant repo filesystem walks.
  run.staticSnapshot = params.staticSnapshot
  if (!run.staticSnapshot && params.reposDir && existsSync(params.reposDir)) {
    try {
      run.staticSnapshot = await getOrBuildStaticWorkspaceSnapshotInWorker(
        params.reposDir,
        undefined,
        {
          // Equals the snapshot builder's own hard clamp (`static-workspace-snapshot.ts`); byte caps bound the cache.
          // kovo-cap: physical:STATIC_SNAPSHOT_MAX_FILES_CLAMP
          maxFiles: 20_000,
          workerTimeoutMs: MULTI_REPO_GRAPH_WORKER_TIMEOUT_MS,
          signal,
        },
      )
    } catch (err) {
      if (signal.aborted || err instanceof UntrustedComputeAbortedError) throw err
      run.staticSnapshot = undefined
    }
  }

  const truncations: Phase0TruncationRecord[] = []
  run.truncations = truncations
  const noteTruncation = (category: string, cap: number, observed: number, origin?: string) => {
    recordTruncationEntry(truncations, category, cap, observed, origin)
  }
  run.noteTruncation = noteTruncation

  run.emitPhase0Stage = createPhase0StageEmitter(run)
}
