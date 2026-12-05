/**
 * Ranking and clustering of AST-extracted routes into a bounded Phase-0 probe plan.
 */
import type { CodeToRuntimeHypothesis } from '../../graph/program-graph.ts'
import { phase0Host } from './host.ts'
import {
  MUTATING_METHODS,
  routeKey,
  routeProtocolOpId,
  type AstRouteCluster,
  type RankedAstProbePlan,
} from './route-ranking.ts'
import type { StaticExtractedRoute } from './types.ts'

/**
 * Rank AST routes for probing and sample CRUD boilerplate by structural cluster.
 * The caller stores every route losslessly; this plan only decides probe order/breadth.
 */
export function rankAndClusterAstRoutes(input: {
  routes: readonly StaticExtractedRoute[]
  hypotheses?: readonly CodeToRuntimeHypothesis[]
  /** Representatives sampled per long-tail cluster (default 1). */
  maxRepresentativesPerCluster?: number
  /** Upper bound on sampled long-tail clusters (default 24). */
  maxLongTailClusters?: number
}): RankedAstProbePlan {
  const { astRouteClusterSignature: transportSignature } = phase0Host()
  // A multiplexed RPC operation (`#gql:` / `#next-action:` / `#trpc:` opId) is its own cluster: distinct
  // operations on one transport path are never sampled away behind a single representative.
  const astRouteClusterSignature = (route: StaticExtractedRoute): string => {
    const opId = routeProtocolOpId(route.pathTemplate)
    return opId ? `${transportSignature(route)}#${opId}` : transportSignature(route)
  }
  const perCluster = Math.max(1, Math.min(input.maxRepresentativesPerCluster ?? 1, 8))
  const maxClusters = Math.max(1, Math.min(input.maxLongTailClusters ?? 24, 200))
  const hypothesisKeys = new Set<string>()
  for (const hypothesis of input.hypotheses ?? []) {
    if (hypothesis.routeId) hypothesisKeys.add(`id:${hypothesis.routeId}`)
    if (hypothesis.method && hypothesis.path)
      hypothesisKeys.add(routeKey({ method: hypothesis.method, pathTemplate: hypothesis.path }))
  }
  const isPriority = (route: StaticExtractedRoute) =>
    (route.routeId ? hypothesisKeys.has(`id:${route.routeId}`) : false) ||
    hypothesisKeys.has(routeKey(route))

  const priority: StaticExtractedRoute[] = []
  const schemaTyped: StaticExtractedRoute[] = []
  const longTail: StaticExtractedRoute[] = []
  const clusters = new Map<string, { meta: AstRouteCluster; members: StaticExtractedRoute[] }>()
  for (const route of input.routes) {
    const signature = astRouteClusterSignature(route)
    const entry = clusters.get(signature) ?? {
      meta: {
        signature,
        method: route.method.toUpperCase(),
        framework: route.framework,
        routes: 0,
        representatives: [],
      },
      members: [],
    }
    entry.members.push(route)
    entry.meta.routes += 1
    clusters.set(signature, entry)

    if (isPriority(route)) {
      priority.push(route)
      continue
    }
    const mutating = MUTATING_METHODS.has(route.method.toUpperCase())
    const idBearing = route.params.some(param => param.location === 'path')
    const schemaTypedInput = route.params.some(
      param => param.location === 'json' || param.location === 'query',
    )
    if ((mutating && (idBearing || schemaTypedInput)) || route.authClass === 'admin') {
      schemaTyped.push(route)
      continue
    }
    longTail.push(route)
  }

  const representatives: StaticExtractedRoute[] = []
  const longTailKeys = new Set(longTail.map(routeKey))
  let usedClusters = 0
  const clusterList = [...clusters.values()].sort((a, b) => b.meta.routes - a.meta.routes)
  for (const cluster of clusterList) {
    const candidates = cluster.members
      .filter(route => longTailKeys.has(routeKey(route)))
      .sort((a, b) => b.riskScore - a.riskScore)
    if (candidates.length === 0) continue
    if (usedClusters >= maxClusters) break
    usedClusters += 1
    const sampled = candidates.slice(0, perCluster)
    representatives.push(...sampled)
    cluster.meta.representatives = sampled.map(route => ({
      method: route.method.toUpperCase(),
      pathTemplate: route.pathTemplate,
    }))
  }

  const seen = new Set<string>()
  const probeSubset: StaticExtractedRoute[] = []
  for (const route of [...priority, ...schemaTyped, ...representatives]) {
    const key = routeKey(route)
    if (seen.has(key)) continue
    seen.add(key)
    probeSubset.push(route)
  }
  return {
    totalRoutes: input.routes.length,
    priority,
    schemaTyped,
    longTail,
    clusters: [...clusters.values()].map(cluster => cluster.meta),
    representatives,
    probeSubset,
  }
}
