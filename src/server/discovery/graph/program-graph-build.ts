/**
 * Program Graph — graph assembly: per-file extraction under the global raw-route budget, function /
 * route / sink nodes, import-resolved call edges and cross-service/async edges. The facade-owned
 * pattern host ({@link ProgramGraphBuildHost}) is threaded through from `program-graph.ts`.
 */
import { backfillUnresolvedHandlers } from './code-graph-port.ts'
import type {
  Extraction,
  MountSpec,
  ProgramEdge,
  ProgramFunction,
  ProgramGraph,
  ProgramNode,
} from './program-graph-types.ts'
import {
  MAX_FUNCTION_BODY_SCAN_BYTES,
  MAX_MOUNTED_ROUTES,
  MAX_TOTAL_WARNINGS,
  buildNewlineOffsets,
  detectSinks,
  lineAtFromOffsets,
  resolveImportTarget,
} from './program-graph-helpers.ts'
import { deriveGraphCodeHints, extractStaticSecretsAndIacLeads } from './program-graph-query.ts'
import { extractFile } from './program-graph-extract.ts'
import { languageOfFile } from './program-graph-extract-helpers.ts'
import { resolveMountedRoutes } from './program-graph-mounts.ts'
import {
  extractCrossServiceAndAsyncEdges,
  type CrossServiceHost,
} from './program-graph-cross-service.ts'

/** Facade-owned pattern table + predicates consumed by graph assembly. */
export type ProgramGraphBuildHost = CrossServiceHost & {
  readonly looksLikeRouterMountTarget: (mount: MountSpec) => boolean
}

type ImportMaps = {
  importsByFile: Map<string, Map<string, { targetFile: string; exportedName: string }>>
  namespaceImportsByFile: Map<string, string[]>
}

function buildImportMaps(files: ReadonlyArray<{ path: string; content: string }>): ImportMaps {
  // Build per-file import maps so cross-file calls resolve deterministically even when
  // multiple modules export helpers with identical names (e.g., `findById`, `execute`, `save`).
  const normalizedFileByStem = new Map<string, string>()
  for (const file of files) {
    const norm = file.path.replaceAll('\\', '/')
    const stem = norm.replace(/\.(?:[cm]?[jt]sx?|py|go|java|rb)$/, '')
    normalizedFileByStem.set(stem, file.path)
    if (stem.endsWith('/index')) normalizedFileByStem.set(stem.slice(0, -6), file.path)
  }
  const importsByFile = new Map<string, Map<string, { targetFile: string; exportedName: string }>>()
  const namespaceImportsByFile = new Map<string, string[]>()
  for (const file of files) {
    const symbolMap = new Map<string, { targetFile: string; exportedName: string }>()
    const nsFiles: string[] = []
    const lang = languageOfFile(file.path)
    if (lang === 'js') {
      for (const m of file.content.matchAll(
        /(?<![\w$])import[ \t]{1,16}\{([^}]{1,1024})\}[ \t]{1,16}from[ \t]{1,16}(['"])([^'"\r\n]{1,256})\2/g,
      )) {
        const stem = resolveImportTarget(file.path, m[3])
        const targetFile = stem ? normalizedFileByStem.get(stem) : undefined
        if (!targetFile) continue
        for (const spec of m[1].split(',')) {
          const clean = spec.replace(/\btype[ \t]+/, '').trim()
          if (!clean) continue
          const [orig, alias] = clean.split(/[ \t]+as[ \t]+/).map(s => s.trim())
          if (orig) symbolMap.set(alias || orig, { targetFile, exportedName: orig })
        }
      }
      for (const m of file.content.matchAll(
        /(?<![\w$])import[ \t]{1,16}(?:\*[ \t]{1,16}as[ \t]{1,16})?([A-Za-z_$][\w$]{0,127})[ \t]{1,16}from[ \t]{1,16}(['"])([^'"\r\n]{1,256})\2/g,
      )) {
        const stem = resolveImportTarget(file.path, m[3])
        const targetFile = stem ? normalizedFileByStem.get(stem) : undefined
        if (!targetFile) continue
        nsFiles.push(targetFile)
        symbolMap.set(m[1], { targetFile, exportedName: m[1] })
      }
      for (const m of file.content.matchAll(
        /(?<![\w$])(?:const|let|var)[ \t]{1,16}\{([^}]{1,1024})\}[ \t]{0,16}=[ \t]{0,16}require[ \t]{0,16}\([ \t]{0,16}(['"])([^'"\r\n]{1,256})\2[ \t]{0,16}\)/g,
      )) {
        const stem = resolveImportTarget(file.path, m[3])
        const targetFile = stem ? normalizedFileByStem.get(stem) : undefined
        if (!targetFile) continue
        for (const spec of m[1].split(',')) {
          const [orig, alias] = spec
            .trim()
            .split(/[ \t]*:[ \t]*/)
            .map(s => s.trim())
          if (orig) symbolMap.set(alias || orig, { targetFile, exportedName: orig })
        }
      }
    } else if (lang === 'python') {
      for (const m of file.content.matchAll(
        /(?<![\w$])from[ \t]{1,16}(\.{1,3}[A-Za-z0-9_.]{0,128})[ \t]{1,16}import[ \t]{1,16}([^\n#]{1,512})/g,
      )) {
        const dots = /^\.+/.exec(m[1])?.[0].length ?? 1
        const modPath = m[1].slice(dots).replaceAll('.', '/')
        const prefix = dots === 1 ? './' : '../'.repeat(dots - 1)
        const stem = resolveImportTarget(file.path, `${prefix}${modPath}`)
        const targetFile = stem ? normalizedFileByStem.get(stem) : undefined
        if (!targetFile) continue
        for (const spec of m[2].split(',')) {
          const [orig, alias] = spec
            .trim()
            .split(/[ \t]+as[ \t]+/)
            .map(s => s.trim())
          if (orig) symbolMap.set(alias || orig, { targetFile, exportedName: orig })
        }
      }
    }
    if (symbolMap.size) importsByFile.set(file.path, symbolMap)
    if (nsFiles.length) namespaceImportsByFile.set(file.path, [...new Set(nsFiles)])
  }
  return { importsByFile, namespaceImportsByFile }
}

function buildGraph(
  repo: string | undefined,
  files: ReadonlyArray<{ path: string; content: string }>,
  extractions: readonly Extraction[],
  globalMiddleware: string[],
  warnings: string[],
  host: ProgramGraphBuildHost,
): ProgramGraph {
  const { routes, warnings: mountWarnings } = resolveMountedRoutes(
    extractions,
    host.looksLikeRouterMountTarget,
  )
  const functions = extractions.flatMap(e => e.functions)
  const nodes: ProgramNode[] = []
  const edges: ProgramEdge[] = []
  const warningsOut = [...warnings, ...mountWarnings]

  const fnByFile = new Map<string, Map<string, ProgramFunction>>()
  const fnByName = new Map<string, ProgramFunction[]>()
  for (const fn of functions) {
    const perFile = fnByFile.get(fn.file) ?? new Map<string, ProgramFunction>()
    if (!perFile.has(fn.name)) perFile.set(fn.name, fn)
    fnByFile.set(fn.file, perFile)
    const list = fnByName.get(fn.name) ?? []
    list.push(fn)
    fnByName.set(fn.name, list)
  }
  const fnId = (fn: ProgramFunction) => `fn:${fn.file}:${fn.name}:${fn.line}`
  const functionNodes = new Map<ProgramFunction, ProgramNode>()
  for (const fn of functions) {
    const node: ProgramNode = {
      id: fnId(fn),
      kind: 'function',
      symbol: fn.name,
      file: fn.file,
      line: fn.line,
      endLine: fn.endLine,
      guards: fn.guardNames,
      calls: fn.calls,
    }
    functionNodes.set(fn, node)
    nodes.push(node)
  }

  const findFunction = (name: string, file: string, line?: number): ProgramFunction | undefined => {
    const sameFile = fnByFile.get(file)?.get(name)
    if (sameFile) return sameFile
    const candidates = fnByName.get(name) ?? []
    if (candidates.length === 1) return candidates[0]
    if (line !== undefined) {
      return candidates
        .filter(c => line >= c.line && line <= c.endLine)
        .sort((a, b) => a.line - b.line)[0]
    }
    return candidates.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)[0]
  }

  for (const route of routes) {
    const handlerFn = findFunction(route.handler, route.file, route.line)
    const node: ProgramNode = {
      id: route.id,
      kind: 'route',
      symbol: route.handler,
      file: route.file,
      line: route.line,
      routePath: route.path,
      httpMethod: route.method,
      guards: route.guards,
      calls: [],
    }
    nodes.push(node)
    if (handlerFn) {
      edges.push({
        fromId: route.id,
        toId: fnId(handlerFn),
        file: route.file,
        line: route.line,
        kind: 'route_handler',
      })
    }
  }

  const contentByFile = new Map(files.map(file => [file.path, file.content]))
  const newlineOffsetsByFile = new Map<string, number[]>()
  const sinkNodes: ProgramNode[] = []
  for (const fn of functions) {
    const content = contentByFile.get(fn.file)
    if (content === undefined) continue
    const body = content.slice(
      fn.startIndex,
      Math.min(fn.endIndex, fn.startIndex + MAX_FUNCTION_BODY_SCAN_BYTES),
    )
    let offsets = newlineOffsetsByFile.get(fn.file)
    for (const hit of detectSinks(body)) {
      if (!offsets) {
        offsets = buildNewlineOffsets(content)
        newlineOffsetsByFile.set(fn.file, offsets)
      }
      const line = lineAtFromOffsets(offsets, fn.startIndex + hit.index, content.length)
      const sink: ProgramNode = {
        id: `sink:${fn.file}:${line}:${hit.kind}:${fn.name}`,
        kind: 'sink',
        symbol: `${fn.name}:${hit.kind}`,
        file: fn.file,
        line,
        sinkKind: hit.kind,
        guards: [],
        calls: [],
      }
      sinkNodes.push(sink)
      nodes.push(sink)
      edges.push({ fromId: fnId(fn), toId: sink.id, file: fn.file, line, kind: 'sink' })
    }
  }

  const { importsByFile, namespaceImportsByFile } = buildImportMaps(files)

  // Call graph edges: same-file first, then explicit import target, then namespace imports, then unambiguous repo-wide matches.
  // Lossless: every resolved call becomes an edge (linear in already byte-bounded source); no edge-count cliff.
  for (const fn of functions) {
    const fileImports = importsByFile.get(fn.file)
    const nsFiles = namespaceImportsByFile.get(fn.file)
    for (const call of fn.calls) {
      let target = fnByFile.get(fn.file)?.get(call)
      if (!target && fileImports) {
        const imported = fileImports.get(call)
        if (imported) target = fnByFile.get(imported.targetFile)?.get(imported.exportedName)
      }
      if (!target && nsFiles) {
        for (const nsFile of nsFiles) {
          const candidate = fnByFile.get(nsFile)?.get(call)
          if (candidate) {
            target = candidate
            break
          }
        }
      }
      if (!target && fnByName.get(call)?.length === 1) {
        target = fnByName.get(call)![0]
      }
      if (!target || (target.name === fn.name && target.file === fn.file)) continue
      edges.push({
        fromId: fnId(fn),
        toId: fnId(target),
        file: fn.file,
        line: fn.line,
        kind: 'call',
      })
    }
  }

  // First-class cross-service HTTP/RPC (`client_call`) and async queue/webhook/job (`async_dispatch`) edges.
  extractCrossServiceAndAsyncEdges(
    {
      files,
      functions,
      routes,
      nodes,
      edges,
      fnByFile,
      fnByName,
      fnId,
      contentByFile,
      newlineOffsetsByFile,
      warningsOut,
    },
    host,
  )

  const frameworks = [...new Set(routes.map(r => r.framework))]
  if (routes.some(r => r.framework === 'unknown'))
    warningsOut.push('Some routes were extracted with unknown framework.')
  const codeHints = deriveGraphCodeHints(files, routes)
  const staticLeads = extractStaticSecretsAndIacLeads(files, routes)
  return {
    repo,
    filesScanned: files.length,
    frameworks,
    routes,
    nodes,
    edges,
    globalMiddleware,
    warnings: warningsOut,
    ...(Object.keys(codeHints).length ? { codeHints } : {}),
    ...(staticLeads.length ? { staticLeads } : {}),
  }
}

export function extractFilesBounded(
  repo: string | undefined,
  files: ReadonlyArray<{ path: string; content: string }>,
  host: ProgramGraphBuildHost,
): ProgramGraph {
  const warnings: string[] = []
  const extractions: Extraction[] = []
  const globalMiddleware: string[] = []
  let totalRawRoutes = 0
  let totalBudgetWarned = false

  for (const file of files) {
    const remaining = Math.max(0, MAX_MOUNTED_ROUTES - totalRawRoutes)
    const extraction = extractFile(file.path, file.content, remaining)
    totalRawRoutes += extraction.routes.length
    extractions.push(extraction)
    globalMiddleware.push(...extraction.globalMiddleware)
    for (const w of extraction.warnings) {
      if (warnings.length < MAX_TOTAL_WARNINGS) warnings.push(w)
    }
    if (totalRawRoutes >= MAX_MOUNTED_ROUTES && !totalBudgetWarned) {
      if (warnings.length < MAX_TOTAL_WARNINGS)
        warnings.push(`Cross-file raw route budget capped at ${MAX_MOUNTED_ROUTES}`)
      totalBudgetWarned = true
    }
  }
  return backfillUnresolvedHandlers(
    buildGraph(repo, files, extractions, [...new Set(globalMiddleware)], warnings, host),
    files,
  )
}
