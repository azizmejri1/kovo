/**
 * Call-graph taint-path phase: backward traversal from every sink to its entrypoints, then per-path guard /
 * sanitizer dominance, ownership and tenant-scope checks (`CallGraphBuildResult.taintPaths`).
 *
 * Sub-module of `worker/analyzers.ts` (public facade); keep every import a relative `.ts` path so the
 * worker image boots under Node type stripping.
 */
import { maskSecretsInText, uniq } from './ast-utils.ts'
import {
  DEFAULT_GUARD_RE,
  DEFAULT_OWNERSHIP_GUARD_RE,
  DEFAULT_SANITIZER_RE,
  TENANT_SCOPE_RE,
} from './call-graph-model.ts'
import type {
  CallGraphBuildOptions,
  CallGraphEdgeOut,
  CallGraphNodeOut,
  CallGraphSinkKind,
  CallGraphTaintPathOut,
} from './call-graph-model.ts'
import { findOccurrences, findSinkOccurrences, maskCommentsAndStrings } from './call-graph-text.ts'
import type { PatternOccurrence } from './call-graph-text.ts'

/** Derive taint paths over a built node/edge graph (`fileLineTexts`: per-file source lines for snippets). */
export function computeTaintPaths(
  nodes: readonly CallGraphNodeOut[],
  edges: readonly CallGraphEdgeOut[],
  maxDepth: number,
  fileLineTexts: ReadonlyMap<string, string[]>,
  options: CallGraphBuildOptions,
): CallGraphTaintPathOut[] {
  // Build reverse adjacency map (callee -> callers) for sinkpoint-backward traversal
  const nodeById = new Map(nodes.map(n => [n.id, n]))
  const callersOf = new Map<string, CallGraphNodeOut[]>()
  for (const edge of edges) {
    const caller = nodeById.get(edge.fromId)
    if (!caller) continue
    const list = callersOf.get(edge.toId) ?? []
    list.push(caller)
    callersOf.set(edge.toId, list)
  }

  // Backward traversal from every sink node
  const rawPaths: Array<{
    ep: CallGraphNodeOut
    sink: CallGraphNodeOut
    chain: CallGraphNodeOut[]
  }> = []
  const sinkNodes = nodes.filter(n => n.kind === 'sink' || n.sinkKind !== undefined)

  for (const sink of sinkNodes) {
    const dfs = (cur: CallGraphNodeOut, visited: Set<string>, chainRev: CallGraphNodeOut[]) => {
      if (rawPaths.length >= 250) return
      const callers = callersOf.get(cur.id) ?? []
      if (cur.kind === 'entrypoint' || (callers.length === 0 && chainRev.length > 1)) {
        const ep = cur
        rawPaths.push({ ep, sink, chain: [...chainRev].reverse() })
        if (cur.kind === 'entrypoint') return
      }
      if (chainRev.length >= maxDepth) return
      for (const caller of callers) {
        if (visited.has(caller.id)) continue
        visited.add(caller.id)
        chainRev.push(caller)
        dfs(caller, visited, chainRev)
        chainRev.pop()
        visited.delete(caller.id)
      }
    }
    const vis = new Set<string>([sink.id])
    dfs(sink, vis, [sink])
  }

  // Group by (ep.id, sink.id) to compute path dominance intersection
  const grouped = new Map<
    string,
    Array<{ ep: CallGraphNodeOut; sink: CallGraphNodeOut; chain: CallGraphNodeOut[] }>
  >()
  for (const p of rawPaths) {
    const key = `${p.ep.id}::${p.sink.id}`
    const arr = grouped.get(key) ?? []
    arr.push(p)
    grouped.set(key, arr)
  }

  const taintPaths: CallGraphTaintPathOut[] = []

  const nodeTextCache = new Map<string, string>()
  const guardOccurrenceCache = new Map<string, PatternOccurrence[]>()
  const sanitizerOccurrenceCache = new Map<string, PatternOccurrence[]>()
  const nodeTextFor = (node: CallGraphNodeOut): string => {
    const cached = nodeTextCache.get(node.id)
    if (cached !== undefined) return cached
    const lines = fileLineTexts.get(node.file) ?? []
    const startIndex = Math.max(0, node.line - 1)
    const endIndex =
      typeof node.endLine === 'number'
        ? Math.min(lines.length, node.endLine)
        : Math.min(lines.length, startIndex + 25)
    const text = lines.slice(startIndex, endIndex).join('\n')
    nodeTextCache.set(node.id, text)
    return text
  }
  const guardOccurrencesFor = (node: CallGraphNodeOut): PatternOccurrence[] => {
    const cached = guardOccurrenceCache.get(node.id)
    if (cached) return cached
    const occurrences = findOccurrences(
      nodeTextFor(node),
      DEFAULT_GUARD_RE.source,
      options.customGuardPatterns,
    )
    guardOccurrenceCache.set(node.id, occurrences)
    return occurrences
  }
  const sanitizerOccurrencesFor = (node: CallGraphNodeOut): PatternOccurrence[] => {
    const cached = sanitizerOccurrenceCache.get(node.id)
    if (cached) return cached
    const occurrences = findOccurrences(
      nodeTextFor(node),
      DEFAULT_SANITIZER_RE.source,
      options.customSanitizerPatterns,
    )
    sanitizerOccurrenceCache.set(node.id, occurrences)
    return occurrences
  }
  const escapeRegExp = (value: string): string => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const offsetOfSymbol = (text: string, symbol: string): number | null => {
    if (!symbol) return null
    const masked = maskCommentsAndStrings(text)
    const match = new RegExp(`\\b${escapeRegExp(symbol)}\\b`).exec(masked)
    return match ? match.index : null
  }
  const firstSinkOffset = (node: CallGraphNodeOut, sinkKind: CallGraphSinkKind): number | null => {
    const hits = findSinkOccurrences(nodeTextFor(node), options.customSinkPatterns)
    const hit = hits.find(h => h.sinkKind === sinkKind) ?? hits[0]
    return hit ? hit.offset : null
  }
  /**
   * Statement-order dominance: a guard/sanitizer only counts when it appears
   * before the call into the next chain node (or before the sink itself).
   * Comments, string literals and post-sink checks are excluded.
   */
  const dominanceLimitOffset = (
    chain: CallGraphNodeOut[],
    index: number,
    sink: CallGraphNodeOut,
    sinkKind: CallGraphSinkKind,
  ): number | null => {
    const node = chain[index]
    if (index === chain.length - 1) return firstSinkOffset(node, sinkKind)
    const next = chain[index + 1]
    const endLine = node.endLine ?? node.line + 25
    const nested = next.file === node.file && next.line >= node.line && next.line <= endLine
    if (nested) {
      if (next.id === sink.id) return firstSinkOffset(node, sinkKind)
      const nestedSymbol = offsetOfSymbol(nodeTextFor(node), next.symbol)
      if (nestedSymbol !== null) return nestedSymbol
      return firstSinkOffset(node, next.sinkKind ?? sinkKind)
    }
    return offsetOfSymbol(nodeTextFor(node), next.symbol)
  }

  for (const group of grouped.values()) {
    const { ep, sink, chain } = group[0]
    const sinkKind = sink.sinkKind ?? 'other'
    const dominatingSetFor = (
      occurrencesFor: (node: CallGraphNodeOut) => PatternOccurrence[],
      includeInheritedGuards: boolean,
    ): Array<Set<string>> =>
      group.map(g => {
        const set = new Set<string>()
        for (let i = 0; i < g.chain.length; i += 1) {
          const node = g.chain[i]
          // Framework-inherited guards (Express mount middleware, NestJS @UseGuards,
          // FastAPI Depends, middleware.ts matchers) are pre-handler by construction,
          // so they dominate the sink even though their text lives in another file.
          if (
            includeInheritedGuards &&
            (node.kind === 'entrypoint' || node.kind === 'middleware')
          ) {
            // Guards recorded as framework metadata (mount middleware, decorators, Depends) have no
            // textual occurrence in this node and dominate by construction. Textual guards still go
            // through the statement-order check below, so a post-sink check cannot count.
            const textual = occurrencesFor(node)
            for (const guard of node.guards) {
              if (!textual.some(occurrence => occurrence.name === guard)) set.add(guard)
            }
          }
          if (!includeInheritedGuards) {
            for (const sanitizer of node.sanitizers) set.add(sanitizer)
          }
          const limit = dominanceLimitOffset(g.chain, i, g.sink, sinkKind)
          for (const occurrence of occurrencesFor(node)) {
            if (limit === null || occurrence.offset < limit) set.add(occurrence.name)
          }
        }
        return set
      })
    const guardSets = dominatingSetFor(guardOccurrencesFor, true)
    const sanSets = dominatingSetFor(sanitizerOccurrencesFor, false)
    const allGuards = uniq(
      guardSets.flatMap(s => [...s]),
      20,
    )
    const dominatingGuards = allGuards.filter(g => guardSets.every(s => s.has(g)))
    const partialGuards = allGuards.filter(g => !dominatingGuards.includes(g))
    const allSans = uniq(
      sanSets.flatMap(s => [...s]),
      20,
    )
    const dominatingSanitizers = allSans.filter(sn => sanSets.every(s => s.has(sn)))

    const isAuthSensitive = [
      'api_route',
      'server_action',
      'webhook',
      'auth_config',
      'db_query',
    ].includes(sinkKind)
    const isInjectionSink = [
      'db_query',
      'outbound_fetch',
      'redirect',
      'postmessage_iframe',
      'upload_storage',
      'other',
    ].includes(sinkKind)
    const hasDomGuard = dominatingGuards.length > 0
    const hasDomSanitizer = dominatingSanitizers.length > 0
    // Guards and sanitizers are distinct controls: a sanitizer never satisfies
    // an authorization check, and an auth guard never sanitizes a sink.
    const isAuthUnguarded = isAuthSensitive && !hasDomGuard
    const isInjectionUnsanitized = isInjectionSink && !hasDomSanitizer
    const isUnguardedPath = isAuthUnguarded || isInjectionUnsanitized

    const hasOwnershipGuard = dominatingGuards.some(g => DEFAULT_OWNERSHIP_GUARD_RE.test(g))
    const authCheck = hasDomGuard
      ? `present (${dominatingGuards.join(', ')})`
      : partialGuards.length > 0
        ? `partial (${partialGuards.join(', ')})`
        : 'missing'
    const ownershipCheck = hasOwnershipGuard
      ? `present (${dominatingGuards.filter(g => DEFAULT_OWNERSHIP_GUARD_RE.test(g)).join(', ')})`
      : 'missing'
    const severity: 'critical' | 'high' | 'medium' | 'low' = isUnguardedPath
      ? sinkKind === 'db_query' || sinkKind === 'other'
        ? 'critical'
        : 'high'
      : partialGuards.length > 0
        ? 'medium'
        : 'low'

    const lines = fileLineTexts.get(sink.file) ?? []
    const snippet = maskSecretsInText(
      lines
        .slice(Math.max(0, sink.line - 1), sink.line + 2)
        .join(' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 240),
    )

    taintPaths.push({
      entrypointId: ep.id,
      entrypointSymbol: ep.symbol,
      entrypointFile: ep.file,
      entrypointLine: ep.line,
      routeOrAction: ep.routePath ?? ep.symbol,
      ...(ep.httpMethod ? { httpMethod: ep.httpMethod } : {}),
      sinkId: sink.id,
      sinkSymbol: sink.symbol,
      sinkFile: sink.file,
      sinkLine: sink.line,
      sinkKind,
      callChain: chain.map((n, i) => ({
        file: n.file,
        line: n.line,
        symbol: n.symbol,
        role:
          i === 0
            ? 'entrypoint'
            : i === chain.length - 1
              ? 'sink'
              : n.guards.length > 0
                ? 'guard'
                : n.sanitizers.length > 0
                  ? 'sanitizer'
                  : 'intermediate',
      })),
      dominatingGuards,
      partialGuards,
      dominatingSanitizers,
      isAuthUnguarded,
      isInjectionUnsanitized,
      isUnguardedPath,
      ...(sinkKind === 'db_query'
        ? { missingTenantScope: !TENANT_SCOPE_RE.test(nodeTextFor(sink)) }
        : {}),
      authCheck,
      ownershipCheck,
      severity,
      maskedSnippet: snippet,
    })
  }

  return taintPaths
}
