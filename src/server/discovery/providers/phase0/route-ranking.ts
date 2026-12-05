import type { StaticExtractedRoute } from './types.ts'
import { mintOperationKey, splitOperationSuffix } from '../../../protocol/operation-key.ts'
import {
  buildCodeDataflowSlice,
  type CodeDataflowSlice,
  type CodeToRuntimeHypothesis,
  type ProgramGraph,
  type RouteSinkPath,
} from '../../graph/program-graph.ts'

// ----------------------------------------------------------------------------
// Ranked probe plan: lossless storage, prioritized/sampled probing
// ----------------------------------------------------------------------------

export interface AstRouteCluster {
  /** Structural CRUD signature: framework|method|path-shape|guard-chain. */
  signature: string
  method: string
  framework: string
  routes: number
  representatives: Array<{ method: string; pathTemplate: string }>
}

export interface RankedAstProbePlan {
  totalRoutes: number
  /** Tier A: linked to an AST sink/recent-diff/admin-guard hypothesis. */
  priority: StaticExtractedRoute[]
  /** Tier B: mutating ID-bearing/schema-typed routes and role-exclusive admin routes. */
  schemaTyped: StaticExtractedRoute[]
  /** Tier C: structural long tail, probed by cluster representatives. */
  longTail: StaticExtractedRoute[]
  clusters: AstRouteCluster[]
  representatives: StaticExtractedRoute[]
  /** Tier A + Tier B + Tier C representatives, deduped. */
  probeSubset: StaticExtractedRoute[]
}

export const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/**
 * Canonical operation identity of a static route (`METHOD /path`, `POST /graphql#gql:query:x`,
 * `POST /settings#next-action:<id>`): multiplexed RPC operations sharing one transport path stay distinct.
 */
export function routeKey(route: Pick<StaticExtractedRoute, 'method' | 'pathTemplate'>): string {
  return mintOperationKey({ method: route.method, endpoint: route.pathTemplate })
}

/** Protocol opId (`gql:…`, `next-action:…`, `trpc:…`) carried by a route template, or `''` for plain REST. */
export function routeProtocolOpId(pathTemplate: string): string {
  return splitOperationSuffix(pathTemplate).opId
}

/** Bounded accounting for Phase-0 code-slice attachment (metrics + result payload). */
export interface Phase0CodeSliceSummary {
  /** Route-bound hypotheses considered for a slice. */
  candidates: number
  /** Hypotheses that received a rendered slice. */
  attached: number
  /** Route-bound candidates that produced no slice (route absent from the graph). */
  unavailable: number
  /** Candidates left without an eager slice because an explicit caller `maxSlices` budget was reached (hydrate via `sliceRouteOnDemand`). */
  capped: number
  /** Distinct routes that produced a slice. */
  routes: number
  /** Mean rendered JSON size across the distinct attached slices. */
  avgBytes: number
  /** `missing_guard` entries carried by the distinct attached slices. */
  guardDiffs: number
  /** Explicit caller budget, or `null` when every route-bound candidate is sliced (default). */
  maxSlices: number | null
  /** `attached` when at least one slice was attached, else `unavailable` (no graph/source). */
  codeSlice: 'attached' | 'unavailable'
}

export type CodeSliceHypothesis = CodeToRuntimeHypothesis & { codeSlice?: CodeDataflowSlice }

const CODE_SLICE_SEVERITY_RANK: Record<CodeToRuntimeHypothesis['severity'], number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
}

export function emptyCodeSliceSummary(maxSlices: number | null = null): Phase0CodeSliceSummary {
  return {
    candidates: 0,
    attached: 0,
    unavailable: 0,
    capped: 0,
    routes: 0,
    avgBytes: 0,
    guardDiffs: 0,
    maxSlices,
    codeSlice: 'unavailable',
  }
}

/** On-demand slice for any graph route (lazy shortest-first sink walk, no per-run budget), so no route is ever unreachable. */
export function sliceRouteOnDemand(
  graph: ProgramGraph,
  route: Parameters<typeof buildCodeDataflowSlice>[1],
  sinkPaths?: readonly RouteSinkPath[],
): CodeDataflowSlice | null {
  return buildCodeDataflowSlice(graph, route, { ...(sinkPaths ? { sinkPaths } : {}), maxHops: 8 })
}

/**
 * Attach compact (`<= 600 B`) dataflow slices to code-to-runtime hypotheses.
 *
 * Selection is deterministic and layer-first: Tier-A routes (hypothesis-linked probe-plan
 * priorities) first, then Tier-B schema/admin routes, then the long tail; ties break on severity,
 * confidence and hypothesis id. Every route-bound candidate is sliced unless the caller passes an explicit
 * `maxSlices` budget (counted in `capped`, never silent); each route's sink paths are walked lazily and
 * shortest-first. Hypotheses whose route is not in the graph stay untouched — no slice is fabricated.
 */
export function attachCodeSlicesToPhase0Hypotheses(input: {
  graph?: ProgramGraph | null
  hypotheses: readonly CodeToRuntimeHypothesis[]
  /** Tier-A probe-plan route ids/keys (`METHOD path`). */
  priorityRouteIds?: ReadonlySet<string>
  priorityRouteKeys?: ReadonlySet<string>
  /** Tier-B probe-plan route ids/keys (`METHOD path`). */
  schemaTypedRouteIds?: ReadonlySet<string>
  schemaTypedRouteKeys?: ReadonlySet<string>
  maxSlices?: number
  /** Reuse a precomputed sink-path set (avoids re-walking a large graph). */
  sinkPaths?: readonly RouteSinkPath[]
}): { hypotheses: CodeSliceHypothesis[]; summary: Phase0CodeSliceSummary } {
  const maxSlices = input.maxSlices === undefined ? null : Math.max(0, input.maxSlices)
  const summary = emptyCodeSliceSummary(maxSlices)
  const keyOf = (
    hypothesis: CodeToRuntimeHypothesis,
  ): { key: string; ref: { routeId?: string; method?: string; path?: string } } | null => {
    const routeId =
      typeof hypothesis.routeId === 'string' && hypothesis.routeId ? hypothesis.routeId : undefined
    const method =
      typeof hypothesis.method === 'string' && hypothesis.method
        ? hypothesis.method.toUpperCase()
        : undefined
    const path =
      typeof hypothesis.path === 'string' && hypothesis.path ? hypothesis.path : undefined
    if (!routeId && !path) return null
    return {
      key: routeId ?? routeKey({ method: method ?? '', pathTemplate: path ?? '' }),
      ref: {
        ...(routeId ? { routeId } : {}),
        ...(method ? { method } : {}),
        ...(path ? { path } : {}),
      },
    }
  }
  const candidates: Array<{
    index: number
    key: string
    ref: { routeId?: string; method?: string; path?: string }
  }> = []
  for (let index = 0; index < input.hypotheses.length; index += 1) {
    const bound = keyOf(input.hypotheses[index]!)
    if (bound) candidates.push({ index, ...bound })
  }
  summary.candidates = candidates.length
  if (!input.graph || candidates.length === 0) {
    summary.unavailable = candidates.length
    return { hypotheses: input.hypotheses.map(hypothesis => hypothesis), summary }
  }

  const hypothesisKey = (method?: string, path?: string) =>
    routeKey({ method: method ?? '', pathTemplate: path ?? '' })
  const tierOf = (hypothesis: CodeToRuntimeHypothesis): number => {
    const id = hypothesis.routeId
    const key = hypothesisKey(hypothesis.method, hypothesis.path)
    if (
      (id && input.priorityRouteIds?.has(id)) ||
      (hypothesis.path && input.priorityRouteKeys?.has(key))
    )
      return 0
    if (
      (id && input.schemaTypedRouteIds?.has(id)) ||
      (hypothesis.path && input.schemaTypedRouteKeys?.has(key))
    )
      return 1
    return 2
  }
  const ordered = [...candidates].sort((a, b) => {
    const ha = input.hypotheses[a.index]!
    const hb = input.hypotheses[b.index]!
    return (
      tierOf(ha) - tierOf(hb) ||
      CODE_SLICE_SEVERITY_RANK[ha.severity] - CODE_SLICE_SEVERITY_RANK[hb.severity] ||
      hb.confidence - ha.confidence ||
      (ha.id < hb.id ? -1 : ha.id > hb.id ? 1 : 0)
    )
  })

  const built = new Map<string, CodeDataflowSlice | null>()
  const assigned = new Map<number, CodeDataflowSlice>()
  const bytesByKey = new Map<string, number>()
  let attempted = 0
  for (const candidate of ordered) {
    let slice = built.get(candidate.key)
    if (slice === undefined) {
      if (maxSlices !== null && attempted >= maxSlices) {
        summary.capped += 1
        continue
      }
      attempted += 1
      slice = sliceRouteOnDemand(input.graph, candidate.ref, input.sinkPaths)
      built.set(candidate.key, slice)
      if (slice) bytesByKey.set(candidate.key, Buffer.byteLength(JSON.stringify(slice), 'utf8'))
    }
    if (!slice) {
      summary.unavailable += 1
      continue
    }
    assigned.set(candidate.index, slice)
    summary.attached += 1
  }

  summary.routes = bytesByKey.size
  if (bytesByKey.size > 0) {
    let total = 0
    for (const bytes of bytesByKey.values()) total += bytes
    summary.avgBytes = Math.round(total / bytesByKey.size)
  }
  for (const slice of built.values()) {
    const diff = slice?.guardDiff?.length ?? 0
    if (diff > 0) summary.guardDiffs += diff
  }
  summary.codeSlice = summary.attached > 0 ? 'attached' : 'unavailable'

  return {
    hypotheses: input.hypotheses.map((hypothesis, index) => {
      const slice = assigned.get(index)
      return slice ? { ...hypothesis, codeSlice: slice } : hypothesis
    }),
    summary,
  }
}
