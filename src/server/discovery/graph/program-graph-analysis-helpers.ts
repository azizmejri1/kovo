/**
 * Program Graph — pure helpers for code dataflow slices: route resolution, best sink-path ranking, and
 * bounded list / path formatting used by the slice builder.
 */
import { programGraphIndex } from './program-graph-query.ts'
import type {
  ProgramGraph,
  ProgramRoute,
  ProgramSinkKind,
  RouteSinkPath,
} from './program-graph-types.ts'

function sinkKindRank(kind: ProgramSinkKind): number {
  if (kind === 'db_query' || kind === 'command') return 3
  if (kind === 'outbound_fetch' || kind === 'template' || kind === 'file') return 2
  if (kind === 'redirect') return 1
  return 0
}

export function boundedStringList(values: readonly string[] | undefined, max: number): string[] {
  return [...new Set((values ?? []).map(value => value.trim()).filter(Boolean))].slice(0, max)
}

/** Longest shared directory prefix across hop/sink files (min 1 segment, trailing slash). */
export function commonDirPrefix(files: readonly string[]): string {
  const split = files.filter(Boolean).map(file => file.split('/').slice(0, -1))
  if (!split.length || !split[0].length) return ''
  const first = split[0]
  let length = first.length
  for (const segments of split.slice(1)) {
    let i = 0
    while (i < length && i < segments.length && segments[i] === first[i]) i += 1
    length = i
  }
  return length ? `${first.slice(0, length).join('/')}/` : ''
}

export function relativeAt(file: string, line: number, root: string): string {
  const relative = root && file.startsWith(root) ? file.slice(root.length) : file
  return `${relative}:${line}`.slice(0, 160)
}

/** Pick the strongest sink path per route (db/command > network/template/file > rest, then depth). */
export function bestSinkPath(paths: readonly RouteSinkPath[]): RouteSinkPath | null {
  if (!paths.length) return null
  return [...paths].sort(
    (a, b) =>
      sinkKindRank(b.sinkKind) - sinkKindRank(a.sinkKind) ||
      b.hops - a.hops ||
      a.sinkId.localeCompare(b.sinkId) ||
      a.routeId.localeCompare(b.routeId),
  )[0]
}

export function resolveSliceRoute(
  graph: ProgramGraph,
  routeRef:
    | string
    | Pick<ProgramRoute, 'id' | 'method' | 'path'>
    | { routeId?: string; method?: string; path?: string },
): ProgramRoute | null {
  const candidate = (typeof routeRef === 'string' ? { id: routeRef } : routeRef) as {
    id?: string
    routeId?: string
    method?: string
    path?: string
  }
  const id = candidate.id ?? candidate.routeId
  const byId = id ? programGraphIndex(graph).routeById.get(id) : undefined
  if (byId) return byId
  let method = candidate.method?.toUpperCase(),
    path = candidate.path
  if (typeof routeRef === 'string') {
    const methodMatch = /^([A-Za-z]+)\s+(.+)$/.exec(routeRef.trim())
    method = methodMatch?.[1].toUpperCase()
    path = (methodMatch ? methodMatch[2] : routeRef.trim()).trim()
  }
  if (path === undefined || (!path && typeof routeRef !== 'string')) return null
  return (
    graph.routes.find(
      route => route.path === path && (!method || route.method.toUpperCase() === method),
    ) ?? null
  )
}
