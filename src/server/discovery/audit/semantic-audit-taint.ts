/**
 * Semantic-audit Stage 2 taint qualification: sink call-site qualification (constant / parameterized /
 * sanitizer-wrapped arguments) and backward entrypoint -> sink path dominance analysis.
 * Split from `semantic-audit.ts`, which re-exports every public symbol unchanged.
 */
import type { ProjectSecuritySpec } from './semantic-audit.ts'
import {
  SAFE_TAGGED_SQL_RE,
  type SinkQualification,
  UNSAFE_RAW_SQL_RE,
  extractBalancedParen,
  hasDynamicConcat,
  isConstantExpr,
  isStringLiteral,
  lookupSource,
  routeTemplateParamNames,
  splitTopLevelArgs,
} from './semantic-audit-helpers.ts'
import { semanticAuditHost } from './semantic-audit-host.ts'
import type {
  AuditSinkKind,
  CallGraphIndex,
  CallGraphNode,
  SinkBackwardPath,
} from './semantic-audit-types.ts'

export function qualifySinkCallSite(
  source: string,
  line: number,
  sinkKind: AuditSinkKind,
): SinkQualification {
  const { DIRECT_SANITIZER_WRAP_RE, SANITIZER_CALL_RE, SINK_CALL_PATTERNS, UNTRUSTED_INPUT_RE } =
    semanticAuditHost()
  const lines = source.split('\n')
  const startIdx = Math.max(0, line - 1)
  const windowText = lines.slice(startIdx, Math.min(lines.length, startIdx + 6)).join('\n')
  const lineText = lines[startIdx] ?? ''

  if (
    sinkKind === 'db_query' &&
    SAFE_TAGGED_SQL_RE.test(windowText) &&
    !UNSAFE_RAW_SQL_RE.test(windowText)
  ) {
    return { qualified: false, sanitizers: [], directInput: false }
  }

  const match = SINK_CALL_PATTERNS[sinkKind]?.exec(windowText)
  if (!match) {
    const dynamic = hasDynamicConcat(lineText)
    return {
      qualified: dynamic,
      ...(dynamic ? { reason: `dynamic ${sinkKind} expression` } : {}),
      sanitizers: [],
      directInput: UNTRUSTED_INPUT_RE.test(lineText),
    }
  }

  const argList = extractBalancedParen(windowText, match.index + match[0].length - 1)
  const args = argList !== null ? splitTopLevelArgs(argList) : []
  if (args.length === 0) return { qualified: false, sanitizers: [], directInput: false }

  let targetArg = args[0]!
  const callee = match[0]
  if (sinkKind === 'outbound_fetch') {
    if (/(?:NewRequest|requests\.request)\s*\($/.test(callee) && args.length >= 2)
      targetArg = args[1]!
    else if (targetArg.startsWith('{'))
      targetArg = targetArg.match(/\burl\s*:\s*([^,}]+)/)?.[1]?.trim() ?? targetArg
  } else if (sinkKind === 'redirect' && args.length >= 2 && /^\d{3}$/.test(targetArg)) {
    targetArg = args[1]!
  }

  if (isConstantExpr(targetArg)) return { qualified: false, sanitizers: [], directInput: false }
  if (
    sinkKind === 'db_query' &&
    (/^[A-Z][A-Za-z0-9_]*$/.test(targetArg) || targetArg.startsWith('{'))
  ) {
    return { qualified: false, sanitizers: [], directInput: false }
  }

  const sanitizers = [...new Set([...targetArg.matchAll(SANITIZER_CALL_RE)].map(m => m[1]!))]
  if (
    DIRECT_SANITIZER_WRAP_RE.test(targetArg) ||
    (sinkKind === 'upload_storage' && /\bpath\.basename\s*\(/.test(targetArg))
  ) {
    return { qualified: false, sanitizers, directInput: false }
  }

  let effectiveExpr = targetArg
  let referencedParam: string | undefined
  if (/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(targetArg)) {
    let rhs: string | undefined
    for (let i = Math.min(lines.length - 1, line - 2); i >= Math.max(0, line - 80); i -= 1) {
      const m = lines[i]!.match(
        /^\s*(?:(?:export\s+)?(?:const|let|var)|final\s+\w+)?\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?::[^=\n]+)?=\s*(.+)$/,
      )
      if (m && m[1] === targetArg && !m[2]!.startsWith('=')) {
        rhs = m[2]!.replace(/;\s*$/, '').trim()
        break
      }
    }
    if (rhs !== undefined) {
      if (isConstantExpr(rhs)) return { qualified: false, sanitizers, directInput: false }
      effectiveExpr = rhs
    } else {
      referencedParam = targetArg
    }
  }

  const directInput = UNTRUSTED_INPUT_RE.test(effectiveExpr) || UNTRUSTED_INPUT_RE.test(targetArg)
  if (sinkKind === 'db_query') {
    if (hasDynamicConcat(effectiveExpr) || directInput || UNSAFE_RAW_SQL_RE.test(callee)) {
      return {
        qualified: true,
        reason: 'dynamic SQL query construction',
        sanitizers,
        directInput,
        referencedParam,
      }
    }
    return referencedParam
      ? {
          qualified: true,
          reason: 'caller-supplied SQL argument',
          sanitizers,
          directInput: false,
          referencedParam,
        }
      : { qualified: false, sanitizers, directInput: false }
  }

  const reason =
    sinkKind === 'outbound_fetch'
      ? 'dynamic outbound URL'
      : sinkKind === 'redirect'
        ? 'dynamic redirect target'
        : sinkKind === 'upload_storage'
          ? 'dynamic file path'
          : 'dynamic command/template argument'
  return { qualified: true, reason, sanitizers, directInput, referencedParam }
}

function chainHasUntrustedInput(
  chain: readonly CallGraphNode[],
  sourceByPath: ReadonlyMap<string, string>,
  repo?: string,
): boolean {
  const { UNTRUSTED_INPUT_RE } = semanticAuditHost()
  for (const node of chain) {
    if (node.routePath && routeTemplateParamNames(node.routePath).length > 0) return true
    const src = lookupSource(sourceByPath, node.file, repo)
    if (!src) continue
    const lines = src.split('\n')
    const start = Math.max(0, node.line - 1)
    // Bound span strictly to the node's own lines (never spill into adjacent handlers in the same file).
    const defaultSpan = node.kind === 'sink' || node.kind === 'entrypoint' ? 4 : 25
    const end = Math.min(
      lines.length,
      node.endLine ? Math.max(start + 1, node.endLine) : start + defaultSpan,
    )
    const slice = lines.slice(start, end).join('\n')
    if (UNTRUSTED_INPUT_RE.test(slice)) return true
    if (
      node.kind === 'function' &&
      /\bdef\s+\w+\s*\(\s*[a-zA-Z_]/.test(lines[start] ?? '') &&
      !/\bdef\s+\w+\s*\(\s*(?:self|cls)?\s*\)/.test(lines[start] ?? '')
    ) {
      return true
    }
  }
  return false
}

function callerPassesOnlyConstants(
  caller: CallGraphNode,
  calleeSymbol: string,
  sourceByPath: ReadonlyMap<string, string>,
  repo?: string,
): boolean {
  const { UNTRUSTED_INPUT_RE } = semanticAuditHost()
  const src = lookupSource(sourceByPath, caller.file, repo)
  if (!src) return false
  const lines = src.split('\n')
  const start = Math.max(0, caller.line - 1)
  const end = Math.min(
    lines.length,
    caller.endLine ? Math.max(start + 1, caller.endLine) : start + 25,
  )
  const slice = lines.slice(start, end).join('\n')
  let idx = slice.indexOf(calleeSymbol)
  while (idx >= 0) {
    const prev = idx > 0 ? slice[idx - 1]! : ' '
    let after = idx + calleeSymbol.length
    while (after < slice.length && (slice[after] === ' ' || slice[after] === '\t')) after += 1
    if (!/[A-Za-z0-9_$]/.test(prev) && slice[after] === '(') {
      const argList = extractBalancedParen(slice, after)
      if (!argList || hasDynamicConcat(argList) || UNTRUSTED_INPUT_RE.test(argList)) return false
      return splitTopLevelArgs(argList).some(isStringLiteral)
    }
    idx = slice.indexOf(calleeSymbol, idx + 1)
  }
  return false
}

export function analyzeSinkBackwardPaths(
  graph: CallGraphIndex,
  spec: ProjectSecuritySpec,
  options: { maxDepth?: number; sourceByPath?: ReadonlyMap<string, string> } = {},
): SinkBackwardPath[] {
  const nodeById = new Map<string, CallGraphNode>(graph.nodes.map(n => [n.id, n]))
  const callersOf = new Map<string, CallGraphNode[]>()
  for (const edge of graph.edges) {
    const caller = nodeById.get(edge.fromId)
    if (!caller) continue
    const list = callersOf.get(edge.toId) ?? []
    list.push(caller)
    callersOf.set(edge.toId, list)
  }

  const sinkNodes = graph.nodes.filter(
    n =>
      n.kind === 'sink' ||
      n.sinkKind !== undefined ||
      spec.sinks.some(s => s.patterns.some(p => n.calls.includes(p) || n.symbol.includes(p))),
  )
  const grouped = new Map<
    string,
    Array<{ ep: CallGraphNode; sink: CallGraphNode; chain: CallGraphNode[] }>
  >()
  const maxDepth = Math.max(1, Math.min(options.maxDepth ?? 7, 16))
  let totalPaths = 0
  for (const sink of sinkNodes) {
    const dfs = (cur: CallGraphNode, visited: Set<string>, chainRev: CallGraphNode[]) => {
      if (totalPaths >= 400) return
      // Only route/handler entrypoints terminate a valid backward taint path (never unreached utility helpers).
      if (cur.kind === 'entrypoint') {
        totalPaths += 1
        const key = `${cur.id}::${sink.id}`
        const arr = grouped.get(key) ?? []
        arr.push({ ep: cur, sink, chain: [...chainRev].reverse() })
        grouped.set(key, arr)
        return
      }
      if (chainRev.length >= maxDepth) return
      for (const caller of callersOf.get(cur.id) ?? []) {
        if (visited.has(caller.id)) continue
        visited.add(caller.id)
        chainRev.push(caller)
        dfs(caller, visited, chainRev)
        chainRev.pop()
        visited.delete(caller.id)
      }
    }
    dfs(sink, new Set<string>([sink.id]), [sink])
  }

  const results: SinkBackwardPath[] = []
  for (const group of grouped.values()) {
    const { ep, sink, chain } = group[0]
    const sinkKind: AuditSinkKind = sink.sinkKind ?? 'other'
    let taintQualified: boolean | undefined = sink.taintQualified
    let taintReason: string | undefined = sink.taintReason
    const extraSanitizers: string[] = []
    if (options.sourceByPath) {
      const sinkSource = lookupSource(options.sourceByPath, sink.file, graph.repo)
      if (sinkSource !== undefined) {
        const qual = qualifySinkCallSite(sinkSource, sink.line, sinkKind)
        extraSanitizers.push(...qual.sanitizers)
        if (!qual.qualified) {
          taintQualified = false
          taintReason = undefined
        } else {
          const hasInput =
            qual.directInput || chainHasUntrustedInput(chain, options.sourceByPath, graph.repo)
          const enclosingFn = chain.length >= 2 ? chain[chain.length - 2] : undefined
          const callerOfEnclosing = chain.length >= 3 ? chain[chain.length - 3] : undefined
          const constantAtCaller = Boolean(
            !qual.directInput &&
            enclosingFn &&
            callerOfEnclosing &&
            callerPassesOnlyConstants(
              callerOfEnclosing,
              enclosingFn.symbol,
              options.sourceByPath,
              graph.repo,
            ),
          )
          taintQualified = hasInput && !constantAtCaller
          taintReason = taintQualified ? qual.reason : undefined
        }
      }
    }

    const guardSets = group.map(g => new Set(g.chain.flatMap(n => n.guards)))
    const sanSets = group.map(
      g => new Set([...g.chain.flatMap(n => n.sanitizers), ...extraSanitizers]),
    )
    const allGuards = [...new Set(guardSets.flatMap(s => [...s]))]
    const dominatingGuards = allGuards.filter(g => guardSets.every(s => s.has(g)))
    const partialGuards = allGuards.filter(g => !dominatingGuards.includes(g))
    const dominatingSanitizers = [...new Set(sanSets.flatMap(s => [...s]))].filter(sn =>
      sanSets.every(s => s.has(sn)),
    )

    const authSensitive = [
      'api_route',
      'server_action',
      'webhook',
      'auth_config',
      'db_query',
    ].includes(sinkKind)
    const injectionSink = [
      'db_query',
      'outbound_fetch',
      'redirect',
      'postmessage_iframe',
      'upload_storage',
      'other',
    ].includes(sinkKind)
    const isAuthUnguarded =
      taintQualified === false ? false : authSensitive && dominatingGuards.length === 0
    const isInjectionUnsanitized =
      taintQualified === false ? false : injectionSink && dominatingSanitizers.length === 0
    results.push({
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
      callChain: chain.map(n => n.symbol),
      dominatingGuards,
      partialGuards,
      dominatingSanitizers,
      isAuthUnguarded,
      isInjectionUnsanitized,
      isUnguardedPath: isAuthUnguarded || isInjectionUnsanitized,
      ...(taintQualified !== undefined ? { taintQualified } : {}),
      ...(taintReason ? { taintReason } : {}),
    })
  }
  return results
}
