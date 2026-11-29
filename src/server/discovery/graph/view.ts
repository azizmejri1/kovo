/**
 * `GraphView` over a static `ProgramGraph` (W1-D discovery SPI).
 *
 * Delegates to the single authoritative graph walks in `program-graph.ts`
 * (`resolveRouteSinkPaths`, `resolveRouteForLocation`) and only adds route-template keyed
 * indexing plus file-path normalization. Zero-copy: the view reads the caller's graph, which must
 * not be mutated after the view is created (route -> sink paths are memoized on first use).
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { resolveRouteForLocation, resolveRouteSinkPaths } from './program-graph.ts'
import type { ProgramGraph, ProgramRoute, ReversePathOptions, RouteSinkPath } from './program-graph.ts'
import type { GraphView } from '../spi.ts'

/** Route -> sink walk budget used by the view (matches the widest existing caller). */
const DEFAULT_VIEW_WALK: Required<ReversePathOptions> = { maxDepth: 16, maxPaths: 5000 }

const METHOD_PREFIX_RE = /^([A-Za-z]{3,10})\s+(\S.*)$/
const ANY_METHODS: ReadonlySet<string> = new Set(['ALL', 'ANY', 'USE', '*'])

/** POSIX, `./`-free, slash-collapsed repo-relative file path. */
function normalizeGraphFilePath(file: string): string {
  let out = file.trim().replace(/\\/g, '/').replace(/\/{2,}/g, '/')
  while (out.startsWith('./')) out = out.slice(2)
  return out
}

function parseRouteQuery(query: string): { method: string | null; template: string } {
  const trimmed = query.trim()
  const m = METHOD_PREFIX_RE.exec(trimmed)
  if (m && !m[2]!.startsWith('//') && (m[2]!.startsWith('/') || /^[a-z][a-z0-9+.-]*:\/\//i.test(m[2]!))) {
    return { method: m[1]!.toUpperCase(), template: normalizeRouteTemplate(m[2]) }
  }
  return { method: null, template: normalizeRouteTemplate(trimmed) }
}

function compareSinkPaths(a: RouteSinkPath, b: RouteSinkPath): number {
  return a.routeId.localeCompare(b.routeId)
    || a.sinkFile.localeCompare(b.sinkFile)
    || a.sinkLine - b.sinkLine
    || a.sinkId.localeCompare(b.sinkId)
}

function methodMatches(routeMethod: string, wanted: string | null): boolean {
  if (wanted === null) return true
  const method = routeMethod.toUpperCase()
  return method === wanted || ANY_METHODS.has(method)
}

function indexSinkPaths(graph: ProgramGraph, walk: ReversePathOptions): Map<string, RouteSinkPath[]> {
  const byTemplate = new Map<string, RouteSinkPath[]>()
  for (const path of resolveRouteSinkPaths(graph, walk)) {
    const key = normalizeRouteTemplate(path.route.path)
    const list = byTemplate.get(key) ?? []
    list.push(path)
    byTemplate.set(key, list)
  }
  for (const list of byTemplate.values()) list.sort(compareSinkPaths)
  return byTemplate
}

function indexGraphFiles(graph: ProgramGraph): Map<string, string> {
  const files = new Map<string, string>()
  const add = (file: string | undefined) => {
    if (file) files.set(normalizeGraphFilePath(file), file)
  }
  for (const route of graph.routes) {
    add(route.file)
    add(route.handlerFile)
  }
  for (const node of graph.nodes) add(node.file)
  return files
}

/** Map a caller path onto the graph's own spelling: exact normalized match, else a unique `/suffix` match. */
function resolveGraphFile(files: ReadonlyMap<string, string>, file: string): string | null {
  const wanted = normalizeGraphFilePath(file)
  const exact = files.get(wanted)
  if (exact !== undefined) return exact
  const suffixHits = [...files.keys()].filter(f => wanted.endsWith(`/${f}`))
  return suffixHits.length === 1 ? files.get(suffixHits[0]!)! : null
}

function declaredRouteAt(graph: ProgramGraph, file: string, line: number): ProgramRoute | null {
  const hits = graph.routes.filter(r =>
    (r.file === file && r.line === line) || (r.handlerFile === file && r.handlerLine === line))
  hits.sort((a, b) => a.id.localeCompare(b.id))
  return hits[0] ?? null
}

/** Build a read-only `GraphView` over `graph`. */
export function createGraphView(graph: ProgramGraph, options: ReversePathOptions = {}): GraphView {
  const walk: ReversePathOptions = { ...DEFAULT_VIEW_WALK, ...options }
  let sinkIndex: Map<string, RouteSinkPath[]> | null = null
  let fileIndex: Map<string, string> | null = null
  return Object.freeze({
    graph,
    routeSinks(routeTemplate: string): readonly RouteSinkPath[] {
      sinkIndex ??= indexSinkPaths(graph, walk)
      const { method, template } = parseRouteQuery(routeTemplate)
      return Object.freeze((sinkIndex.get(template) ?? []).filter(p => methodMatches(p.route.method, method)))
    },
    routeFor(file: string, line: number): ProgramRoute | null {
      if (!Number.isInteger(line) || line < 1) return null
      fileIndex ??= indexGraphFiles(graph)
      const graphFile = resolveGraphFile(fileIndex, file)
      if (graphFile === null) return null
      return declaredRouteAt(graph, graphFile, line)
        ?? resolveRouteForLocation(graph, { file: graphFile, line }, walk)?.route
        ?? null
    },
  })
}
