import type { Phase0TruncationRecord, StaticExtractedRoute } from './types.ts'
import { transportPathOf } from '../../graph/nest-graphql-resolvers.ts'
import type {
  CodeToRuntimeHypothesis,
  MonorepoOriginInput,
  MonorepoService,
  ProgramGraph,
  ProgramRoute,
  ServiceOriginMapping,
} from '../../graph/program-graph.ts'
import type { ParamLocation } from '../../../../domain.ts'
import { OBJECT_ID_PARAM_RE, extractDynamicPathParams } from './js-harvest.ts'
import { repoQualifiedPath, repoRelativeCodeLocation } from '../code-routes.ts'
import type { RepoGraphInputs } from './repo-files.ts'

export function authRequirementFromGuards(
  guards: readonly string[],
  authClass: StaticExtractedRoute['authClass'],
): string | null {
  if (!guards.length) return null
  return `${authClass}:${guards.join(',')}`
}

export function routeParamsFromGraph(route: ProgramRoute): StaticExtractedRoute['params'] {
  const out: StaticExtractedRoute['params'] = []
  const seen = new Set<string>()
  const push = (name: string, location: ParamLocation) => {
    const clean = name.trim()
    if (!clean || seen.has(`${location}:${clean}`)) return
    seen.add(`${location}:${clean}`)
    out.push({
      name: clean,
      location,
      isObjectId: location === 'path' || OBJECT_ID_PARAM_RE.test(clean),
    })
  }
  for (const name of route.input.params) push(name, 'path')
  for (const name of extractDynamicPathParams(transportPathOf(route.path))) push(name.name, 'path')
  for (const name of route.input.query) push(name, 'query')
  for (const name of route.input.body) push(name, 'json')
  return out
}

export function withRepoRelativeCodeLocations<T extends { routes: StaticExtractedRoute[] }>(
  extracted: T,
  mountedRepos: readonly string[],
): T {
  return {
    ...extracted,
    routes: extracted.routes.map(r => ({
      ...r,
      codeLocation: {
        ...r.codeLocation,
        ...repoRelativeCodeLocation(repoQualifiedPath(r.codeLocation), mountedRepos),
      },
    })),
  }
}

export interface RouteOriginResolution {
  origin?: string
  pathPrefix?: string
  confidence: ServiceOriginMapping['confidence']
  service?: string
  evidence: string[]
}

/**
 * Attribute a route file to a target origin. Monorepo service roots are matched longest-first;
 * genuinely unmapped services on multi-origin targets are marked `unmapped` instead of silently
 * misattributing their routes to `origins[0]`.
 */
export function resolveRouteOrigin(
  file: string,
  mappings: readonly ServiceOriginMapping[],
  origins: readonly string[],
): RouteOriginResolution {
  const candidates = mappings
    .filter(
      mapping => mapping.root && (file === mapping.root || file.startsWith(`${mapping.root}/`)),
    )
    .sort((a, b) => (b.root?.length ?? 0) - (a.root?.length ?? 0))
  const strong = candidates.find(
    mapping =>
      mapping.origin && mapping.confidence !== 'fallback' && mapping.confidence !== 'unmapped',
  )
  if (strong && strong.origin) {
    return {
      origin: strong.origin,
      ...(strong.pathPrefix ? { pathPrefix: strong.pathPrefix } : {}),
      confidence: strong.confidence,
      ...(strong.root ? { service: strong.service } : {}),
      evidence: strong.evidence.length
        ? strong.evidence
        : [`service root ${strong.root} matched ${file}`],
    }
  }
  if (origins.length === 1) {
    const matchedUnmapped = candidates[0]
    return {
      origin: origins[0]!,
      ...(matchedUnmapped?.pathPrefix ? { pathPrefix: matchedUnmapped.pathPrefix } : {}),
      confidence: 'exact',
      ...(matchedUnmapped?.root ? { service: matchedUnmapped.service } : {}),
      evidence: ['single approved origin for the run'],
    }
  }
  const matched = candidates[0]
  if (matched) {
    return {
      ...(matched.origin && matched.confidence !== 'unmapped' ? { origin: matched.origin } : {}),
      ...(matched.pathPrefix ? { pathPrefix: matched.pathPrefix } : {}),
      confidence: matched.origin ? matched.confidence : 'unmapped',
      ...(matched.root ? { service: matched.service } : {}),
      evidence: matched.evidence.length
        ? matched.evidence
        : [`service root ${matched.root} matched ${file} with no target origin mapping`],
    }
  }
  return {
    confidence: 'unmapped',
    evidence: [
      'no service root/ingress/port/compose evidence for multi-origin target; route left unmapped instead of misattributing to origins[0]',
    ],
  }
}

export interface RepoProgramGraphExtraction {
  graph: ProgramGraph
  /** AST-derived routes tagged with guard chain, service and origin provenance. */
  routes: StaticExtractedRoute[]
  frameworks: string[]
  hypotheses: CodeToRuntimeHypothesis[]
  originMappings: ServiceOriginMapping[]
  routeOrigins: Record<string, RouteOriginResolution>
  warnings: string[]
  truncations: Phase0TruncationRecord[]
}

export function monorepoOriginInput(
  services: MonorepoService[],
  origins: readonly string[],
  inputs: RepoGraphInputs,
): MonorepoOriginInput {
  return {
    services,
    origins,
    dockerfiles: inputs.dockerfiles,
    manifests: inputs.manifests,
    ...(inputs.compose ? { compose: inputs.compose } : {}),
    ...(inputs.composeFiles.length ? { composeFiles: inputs.composeFiles } : {}),
    ...(inputs.ingress ? { ingress: inputs.ingress } : {}),
    ...(inputs.ingressFiles.length ? { ingressFiles: inputs.ingressFiles } : {}),
  }
}

export const MULTI_REPO_GRAPH_WORKER_TIMEOUT_MS = 25_000

/** Partition source files by mounted repo prefix (supports both `owner/repo/...` and top-level `<repo>/...`). */
export function partitionSourceFilesByRepo(
  sourceFiles: ReadonlyArray<{ path: string; content: string }>,
  mountedRepos: readonly string[],
): Array<{ repo: string; files: Array<{ path: string; content: string }> }> {
  const sortedMounted = [...mountedRepos].filter(Boolean).sort((a, b) => b.length - a.length)
  const buckets = new Map<string, Array<{ path: string; content: string }>>()
  for (const file of sourceFiles) {
    const owner =
      sortedMounted.find(m => file.path === m || file.path.startsWith(`${m}/`)) ??
      file.path.split('/')[0] ??
      'repo'
    const list = buckets.get(owner)
    if (list) list.push(file)
    else buckets.set(owner, [file])
  }
  return [...buckets.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([repo, files]) => ({ repo, files }))
}

/** Merge multiple per-repo ProgramGraphs deterministically without losing routes, nodes, edges, or code hints. */
export function mergeProgramGraphs(
  graphs: readonly ProgramGraph[],
  repoLabel?: string,
): ProgramGraph {
  const frameworks = new Set<ProgramGraph['frameworks'][number]>()
  const routes: ProgramGraph['routes'] = []
  const routeSeen = new Set<string>()
  const nodes: ProgramGraph['nodes'] = []
  const nodeSeen = new Set<string>()
  const edges: ProgramGraph['edges'] = []
  const edgeSeen = new Set<string>()
  const globalMiddleware = new Set<string>()
  const warnings: string[] = []
  const warningSeen = new Set<string>()
  const codeHints: NonNullable<ProgramGraph['codeHints']> = {}
  const staticLeads: NonNullable<ProgramGraph['staticLeads']> = []
  const leadSeen = new Set<string>()
  let filesScanned = 0

  for (const g of graphs) {
    filesScanned += g.filesScanned
    for (const fw of g.frameworks) frameworks.add(fw)
    for (const r of g.routes) {
      if (routeSeen.has(r.id)) continue
      routeSeen.add(r.id)
      routes.push(r)
    }
    for (const n of g.nodes) {
      if (nodeSeen.has(n.id)) continue
      nodeSeen.add(n.id)
      nodes.push(n)
    }
    for (const e of g.edges) {
      const ek = `${e.fromId}|${e.toId}|${e.kind ?? ''}|${e.file}:${e.line}`
      if (edgeSeen.has(ek)) continue
      edgeSeen.add(ek)
      edges.push(e)
    }
    for (const mw of g.globalMiddleware) globalMiddleware.add(mw)
    for (const w of g.warnings) {
      if (warningSeen.has(w)) continue
      warningSeen.add(w)
      warnings.push(w)
    }
    if (g.codeHints) {
      for (const [k, hints] of Object.entries(g.codeHints)) {
        const list = codeHints[k] ?? []
        for (const h of hints) list.push(h)
        codeHints[k] = list
      }
    }
    for (const lead of g.staticLeads ?? []) {
      const lk = `${lead.id}|${lead.kind}|${lead.file}:${lead.line}|${lead.note}`
      if (leadSeen.has(lk)) continue
      leadSeen.add(lk)
      staticLeads.push(lead)
    }
  }

  return {
    ...(repoLabel ? { repo: repoLabel } : {}),
    filesScanned,
    frameworks: [...frameworks],
    routes,
    nodes,
    edges,
    globalMiddleware: [...globalMiddleware],
    warnings,
    ...(Object.keys(codeHints).length > 0 ? { codeHints } : {}),
    ...(staticLeads.length > 0 ? { staticLeads } : {}),
  }
}

/**
 * Merge AST routes with regex fallback routes, deduped by `(origin, METHOD, pathTemplate)`.
 * AST wins on collision; regex-only routes are retained and marked `extraction: 'regex'`.
 */
export function mergeStaticRouteExtractions(input: {
  astRoutes: readonly StaticExtractedRoute[]
  regexRoutes: readonly StaticExtractedRoute[]
  defaultOrigin: string
}): { routes: StaticExtractedRoute[]; duplicates: number } {
  const merged: StaticExtractedRoute[] = []
  const seen = new Set<string>()
  const astFileRoutes = new Set<string>()
  let duplicates = 0
  const keyOf = (route: StaticExtractedRoute) =>
    `${(route.origin ?? (route.originConfidence === 'unmapped' ? 'unmapped' : input.defaultOrigin)).toLowerCase()}|${route.method.toUpperCase()}|${route.pathTemplate}`
  const fileRouteKeyOf = (route: StaticExtractedRoute) =>
    `${repoQualifiedPath(route.codeLocation)}|${route.method.toUpperCase()}|${route.pathTemplate}`
  for (const route of input.astRoutes) {
    const key = keyOf(route)
    astFileRoutes.add(fileRouteKeyOf(route))
    if (seen.has(key)) {
      duplicates += 1
      continue
    }
    seen.add(key)
    merged.push(route)
  }
  for (const route of input.regexRoutes) {
    // AST extraction is authoritative for the same (file, method, pathTemplate), including when
    // AST resolved a specific target origin or intentionally marked a microservice route `unmapped`.
    if (astFileRoutes.has(fileRouteKeyOf(route))) {
      duplicates += 1
      continue
    }
    const key = keyOf(route)
    if (seen.has(key)) {
      duplicates += 1
      continue
    }
    seen.add(key)
    merged.push({ ...route, extraction: route.extraction ?? 'regex' })
  }
  return { routes: merged, duplicates }
}
