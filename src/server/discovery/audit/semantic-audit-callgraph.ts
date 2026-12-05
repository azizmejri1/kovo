/**
 * Semantic-audit Stage 2 call graph: worker analyzer + ProgramGraph-backed call graphs, and the reverse
 * `file:line` -> enclosing HTTP entrypoint resolver with route -> sink chain evidence.
 * Split from `semantic-audit.ts`, which re-exports every public symbol unchanged.
 */
import type {
  SemanticAuditCallGraphResult,
  SemanticAuditWorkerSession,
} from '../../core/ports/semantic-audit-runtime.ts'
import type { StaticWorkspaceSnapshot } from '../../static-workspace-snapshot.ts'
import { resolveRouteForLocation } from '../graph/program-graph.ts'
import type { ProgramGraph, ProgramNode, ProgramRoute } from '../graph/program-graph.ts'
import type { ProjectSecuritySpec } from './semantic-audit.ts'
import {
  PROGRAM_SINK_KIND_MAP,
  combineCallGraphs,
  dedupeGuards,
  evidenceForCallGraphChain,
  evidenceForProgramRoute,
  formatAuditError,
  lookupSource,
  reconcileSuspectWithEndpoints,
  routeTemplateParamNames,
} from './semantic-audit-helpers.ts'
import { semanticAuditHost } from './semantic-audit-host.ts'
import { normalizeRepoIdentifier } from './semantic-audit-rules.ts'
import { qualifySinkCallSite } from './semantic-audit-taint.ts'
import type {
  CallGraphEdge,
  CallGraphIndex,
  CallGraphNode,
  ResolvedEntrypoint,
  SemanticAuditWarning,
} from './semantic-audit-types.ts'

export async function buildRepoCallGraph(
  session: SemanticAuditWorkerSession | undefined,
  repo: string,
  spec: ProjectSecuritySpec,
  signal: AbortSignal,
  staticSnapshot?: StaticWorkspaceSnapshot,
  programGraph?: ProgramGraph,
): Promise<CallGraphIndex> {
  const { callGraphCustomPatterns, pushAuditWarning } = semanticAuditHost()
  const cleanRepo = normalizeRepoIdentifier(repo)
  const req = {
    repo: cleanRepo,
    maxDepth: 6,
    ...callGraphCustomPatterns(spec),
  }
  const effectivePg = programGraph ?? staticSnapshot?.programGraph
  const programCallGraph =
    effectivePg && effectivePg.nodes.length > 0
      ? callGraphFromProgramGraph(effectivePg, {
          repo: cleanRepo,
          sourceByPath: staticSnapshot?.sourceByPath,
        })
      : undefined

  // Never silently bypass AST/worker call-graph analyzers when a worker session provides them.
  let workerGraph: CallGraphIndex | undefined
  const warnings: SemanticAuditWarning[] = []
  if (session && typeof session.callGraph === 'function') {
    try {
      const res: SemanticAuditCallGraphResult = await session.callGraph(req, signal)
      workerGraph = {
        repo: cleanRepo,
        filesScanned: res.filesScanned,
        nodes: res.nodes as CallGraphNode[],
        edges: res.edges,
        analyzerSource: 'worker_analyzer',
      }
    } catch (err) {
      pushAuditWarning(warnings, {
        stage: 'stage2_call_graph',
        repo: cleanRepo,
        analyzer: 'session.callGraph',
        message: `Worker callGraph analyzer failed; falling back: ${formatAuditError(err)}`,
      })
    }
  }
  if (!workerGraph && session && typeof session.analyze === 'function') {
    try {
      const analyzed = await session.analyze('call-graph', req, signal)
      if (Array.isArray(analyzed.nodes) && Array.isArray(analyzed.edges)) {
        workerGraph = {
          repo: cleanRepo,
          filesScanned: Number(analyzed.filesScanned ?? 0),
          nodes: analyzed.nodes as CallGraphNode[],
          edges: analyzed.edges as CallGraphEdge[],
          analyzerSource: 'worker_analyzer',
        }
      }
    } catch (err) {
      pushAuditWarning(warnings, {
        stage: 'stage2_call_graph',
        repo: cleanRepo,
        analyzer: 'session.analyze',
        message: `Worker analyze('call-graph') failed; falling back to ProgramGraph: ${formatAuditError(err)}`,
      })
    }
  }

  const combined = combineCallGraphs(workerGraph, programCallGraph) ?? {
    repo: cleanRepo,
    filesScanned: 0,
    nodes: [],
    edges: [],
    analyzerSource: 'offline_script_fallback',
  }
  if (warnings.length > 0) {
    return { ...combined, warnings: [...(combined.warnings ?? []), ...warnings] }
  }
  return combined
}

function programNodeToCallGraphNode(
  node: ProgramNode,
  routeById: ReadonlyMap<string, ProgramRoute>,
  stripPrefix: string,
  sourceByPath?: ReadonlyMap<string, string>,
  repo?: string,
): CallGraphNode {
  const file =
    stripPrefix && node.file.startsWith(stripPrefix)
      ? node.file.slice(stripPrefix.length)
      : node.file
  const base = {
    id: node.id,
    file,
    line: node.line,
    ...(node.endLine !== undefined ? { endLine: node.endLine } : {}),
    guards: [...node.guards],
    sanitizers: [] as string[],
    calls: [...node.calls],
  }
  if (node.kind === 'route') {
    const route = routeById.get(node.id)
    return {
      ...base,
      symbol: route?.handler ?? node.symbol,
      kind: 'entrypoint',
      ...(route?.method ? { httpMethod: route.method } : {}),
      ...(route?.path ? { routePath: route.path } : {}),
    }
  }
  const sinkKind = node.sinkKind ? (PROGRAM_SINK_KIND_MAP[node.sinkKind] ?? 'other') : undefined
  let taintQualified: boolean | undefined
  let taintReason: string | undefined
  let sanitizers: string[] = []
  if (node.kind === 'sink' && sinkKind && sourceByPath) {
    const src =
      lookupSource(sourceByPath, node.file, repo) ?? lookupSource(sourceByPath, file, repo)
    if (src !== undefined) {
      const qual = qualifySinkCallSite(src, node.line, sinkKind)
      taintQualified = qual.qualified
      taintReason = qual.reason
      sanitizers = qual.sanitizers
    }
  }
  const mappedKind: CallGraphNode['kind'] =
    node.kind === 'service_endpoint' || node.kind === 'async_channel' ? 'function' : node.kind
  return {
    ...base,
    symbol: node.symbol,
    kind: mappedKind,
    ...(node.httpMethod ? { httpMethod: node.httpMethod } : {}),
    ...(node.routePath ? { routePath: node.routePath } : {}),
    ...(sinkKind ? { sinkKind } : {}),
    sanitizers,
    ...(taintQualified !== undefined ? { taintQualified } : {}),
    ...(taintReason ? { taintReason } : {}),
  }
}

/** Adapt a mounted Program Graph into the Stage-2 call-graph shape (route/sink edges preserved). */
export function callGraphFromProgramGraph(
  graph: ProgramGraph,
  options: { repo?: string; sourceByPath?: ReadonlyMap<string, string> } = {},
): CallGraphIndex {
  const repo = options.repo ?? graph.repo ?? 'unknown'
  const prefix = options.repo ? `${options.repo.replace(/^\/+|\/+$/g, '')}/` : ''
  const hasPrefixed = Boolean(prefix && graph.nodes.some(n => n.file.startsWith(prefix)))
  const stripPrefix = hasPrefixed ? prefix : ''
  const filteredNodes = hasPrefixed
    ? graph.nodes.filter(n => n.file.startsWith(stripPrefix))
    : graph.nodes
  const keptIds = new Set(filteredNodes.map(n => n.id))
  const routeById = new Map(graph.routes.map(r => [r.id, r]))
  const nodes = filteredNodes.map(node =>
    programNodeToCallGraphNode(node, routeById, stripPrefix, options.sourceByPath, options.repo),
  )
  const edges = graph.edges
    .filter(edge => !hasPrefixed || (keptIds.has(edge.fromId) && keptIds.has(edge.toId)))
    .map(edge => ({
      fromId: edge.fromId,
      toId: edge.toId,
      file:
        stripPrefix && edge.file.startsWith(stripPrefix)
          ? edge.file.slice(stripPrefix.length)
          : edge.file,
      line: edge.line,
    }))
  const filesScanned = hasPrefixed ? new Set(nodes.map(n => n.file)).size : graph.filesScanned
  return {
    repo,
    filesScanned,
    nodes,
    edges,
    analyzerSource: 'offline_script_fallback',
  }
}

/** Map a `file:line` suspect backwards to its enclosing HTTP entrypoint with route->sink chain evidence. */
export function resolveSuspectEntrypoint(
  graph: CallGraphIndex | undefined,
  target: { file: string; line: number },
  liveEndpoints?: ReadonlyArray<{ method: string; path: string }>,
  options: { maxHops?: number; programGraph?: ProgramGraph } = {},
): ResolvedEntrypoint | null {
  const effectiveGraph = combineCallGraphs(
    graph,
    options.programGraph
      ? callGraphFromProgramGraph(options.programGraph, {
          ...(graph?.repo ? { repo: graph.repo } : {}),
        })
      : undefined,
  )
  if (!effectiveGraph) return null
  const maxHops = Math.max(1, Math.min(options.maxHops ?? (options.programGraph ? 8 : 7), 16))
  let best: {
    node: CallGraphNode
    matchedBy: 'range' | 'nearest' | 'reverse'
    chainNodes?: CallGraphNode[]
  } | null = null
  for (const node of effectiveGraph.nodes
    .filter(n => n.kind === 'entrypoint' && n.routePath && n.file === target.file)
    .sort((a, b) => a.line - b.line)) {
    if (target.line >= node.line && target.line <= (node.endLine ?? node.line)) {
      best = { node, matchedBy: 'range' }
      break
    }
    if (node.line <= target.line) best = { node, matchedBy: 'nearest' }
  }
  if (!best) {
    const nodeById = new Map(effectiveGraph.nodes.map(n => [n.id, n]))
    const incoming = new Map<string, CallGraphEdge[]>()
    for (const edge of effectiveGraph.edges) {
      const list = incoming.get(edge.toId) ?? []
      list.push(edge)
      incoming.set(edge.toId, list)
    }
    const sameFile = effectiveGraph.nodes
      .filter(n => n.file === target.file && n.kind !== 'entrypoint')
      .sort(
        (a, b) => (a.kind === 'sink' ? -1 : 1) - (b.kind === 'sink' ? -1 : 1) || b.line - a.line,
      )
    const start =
      sameFile.find(n => target.line >= n.line && target.line <= (n.endLine ?? n.line)) ??
      sameFile.find(n => n.line <= target.line)
    if (start) {
      let found: { node: CallGraphNode; hops: number; stack: CallGraphNode[] } | null = null
      const walk = (
        cur: CallGraphNode,
        hops: number,
        visited: Set<string>,
        stack: CallGraphNode[],
      ) => {
        if (found && hops >= found.hops) return
        if (cur.kind === 'entrypoint' && cur.routePath) {
          found = { node: cur, hops, stack }
          return
        }
        if (hops >= maxHops) return
        for (const edge of incoming.get(cur.id) ?? []) {
          const caller = nodeById.get(edge.fromId)
          if (!caller || visited.has(caller.id)) continue
          visited.add(caller.id)
          walk(caller, hops + 1, visited, [...stack, caller])
          visited.delete(caller.id)
        }
      }
      walk(start, 0, new Set([start.id]), [start])
      if (found) {
        const res = found as { node: CallGraphNode; hops: number; stack: CallGraphNode[] }
        best = { node: res.node, matchedBy: 'reverse', chainNodes: [...res.stack].reverse() }
      }
    }
    if (!best && options.programGraph) {
      const routed = resolveRouteForLocation(options.programGraph, target, { maxDepth: maxHops })
      if (routed) {
        const reconciled = reconcileSuspectWithEndpoints(
          routed.route.method,
          routed.route.path,
          liveEndpoints,
        )
        return {
          routePath: routed.route.path,
          ...(routed.route.method ? { httpMethod: routed.route.method } : {}),
          symbol: routed.route.handler,
          file: routed.route.file,
          line: routed.route.line,
          paramNames: routeTemplateParamNames(routed.route.path),
          matchedBy: routed.matchedBy === 'nearest' ? 'nearest' : 'reverse',
          ...evidenceForProgramRoute(options.programGraph, routed.route, maxHops),
          ...(reconciled ? { reconciledEndpoint: reconciled } : {}),
        }
      }
    }
    if (!best) return null
  }
  const routePath = best.node.routePath ?? best.node.symbol
  const reconciled = reconcileSuspectWithEndpoints(best.node.httpMethod, routePath, liveEndpoints)
  const programRoute = options.programGraph?.routes.find(
    r =>
      r.path === best!.node.routePath &&
      (!best!.node.httpMethod || r.method.toUpperCase() === best!.node.httpMethod.toUpperCase()),
  )
  const evidence = best.chainNodes
    ? evidenceForCallGraphChain(best.chainNodes)
    : programRoute
      ? evidenceForProgramRoute(options.programGraph!, programRoute, maxHops)
      : {
          chain: [
            {
              symbol: best.node.symbol,
              file: best.node.file,
              line: best.node.line,
              kind: 'route' as const,
            },
          ],
          guards: dedupeGuards(best.node.guards),
          depth: 0,
        }
  return {
    routePath,
    ...(best.node.httpMethod ? { httpMethod: best.node.httpMethod } : {}),
    symbol: best.node.symbol,
    file: best.node.file,
    line: best.node.line,
    paramNames: routeTemplateParamNames(routePath),
    matchedBy: best.matchedBy,
    ...evidence,
    ...(reconciled ? { reconciledEndpoint: reconciled } : {}),
  }
}
