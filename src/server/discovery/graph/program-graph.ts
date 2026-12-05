/**
 * Program Graph — code-first structural analysis for v6 Phase 4.
 *
 * This module is deliberately dependency-free: it parses JavaScript/TypeScript,
 * Python, Java, Go and Ruby source with a delimiter-balanced structural scanner
 * (strings/comments/nesting aware) rather than line regexes. The resulting
 * graph keeps file:line for every route, handler, call edge and sink so live
 * findings can be reconciled back to exact code locations.
 *
 * Regexes are only used as an explicit last-resort fallback for constructs the
 * structural scanner cannot attribute to a handler; those routes are marked
 * with `extraction: 'regex'` and recorded in `warnings`.
 */
import type { StaticWorkspaceSnapshot } from '../../static-workspace-snapshot.ts'
import { backfillUnresolvedHandlers } from './code-graph-port.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import {
  CODE_DATAFLOW_SLICE_MAX_BYTES, buildCodeDataflowSlice, guardDiffsForRoute, renderCodeDataflowSlice,
  type CodeDataflowSlice, type CodeSliceBuildOptions,
} from './program-graph-analysis.ts'
import type {
  CodeToRuntimeHypothesis, CrossServiceExtractContext, Extraction, MonorepoOriginInput, MountSpec,
  ParsedComposeService, ProgramEdge, ProgramFunction, ProgramGraph, ProgramNode, ProgramRoute, RouterDef,
  ServiceOriginMapping,
} from './program-graph-types.ts'
import {
  EMPTY_STRINGS, MAX_COMPOSE_HOSTS_PER_SERVICE, MAX_COMPOSE_LINES, MAX_COMPOSE_PORTS_PER_SERVICE,
  MAX_COMPOSE_PREFIXES_PER_SERVICE, MAX_COMPOSE_SERVICES, MAX_CROSS_SERVICE_EDGES,
  MAX_FUNCTION_BODY_SCAN_BYTES, MAX_INGRESS_RULES, MAX_MIDDLEWARE_PER_ROUTE, MAX_MOUNTED_ROUTES,
  MAX_MOUNTS_PER_ROUTER, MAX_MOUNT_PATH_LENGTH, MAX_ROUTER_MOUNT_DEPTH, MAX_ROUTER_MOUNT_STEPS,
  MAX_SCAN_LINE_LENGTH, MAX_TOTAL_WARNINGS, buildNewlineOffsets, detectSinks, guardsFromMiddleware,
  joinPathsBounded, lineAtFromOffsets, mergeBoundedUnique, resolveImportTarget, routeParamNames,
} from './program-graph-helpers.ts'
import { buildSiblingGuardIndex, deriveGraphCodeHints, extractStaticSecretsAndIacLeads } from './program-graph-query.ts'
import { extractFile } from './program-graph-extract.ts'
import { languageOfFile } from './program-graph-extract-helpers.ts'

export type {
  ProgramFramework, ProgramSinkKind, ProgramExtractionMode, ProgramRouteInput, ProgramRoute, ProgramNodeKind,
  ProgramNode, ProgramEdgeKind, ProgramEdge, ProgramGraph, RouteSinkPath, CodeHypothesisKind,
  CodeToRuntimeHypothesis, LineIndex, ReversePathOptions, ProgramGraphIndex, ResolvedRouteLocation,
  CodeSliceHint, MiddlewarePolicyDiff, StaticCodeLead, MonorepoService, ServiceOriginMapping,
  MonorepoOriginInput,
} from './program-graph-types.ts'
export { buildLineIndex, lineAtOffset, extractLineRange } from './program-graph-helpers.ts'
export {
  programGraphIndex, iterateRouteSinkPaths, resolveRouteSinkPaths, resolveRouteForLocation, routeModuleKey,
  diffMiddlewarePolicies, extractStaticSecretsAndIacLeads, deriveGraphCodeHints, collectModuleCodeHints,
} from './program-graph-query.ts'
export {
  mineSecurityRelevantCommitDiffs, deriveCodeToRuntimeHypotheses, CODE_DATAFLOW_SLICE_MAX_BYTES,
  buildCodeDataflowSlice, renderCodeDataflowSlice,
} from './program-graph-analysis.ts'
export type {
  CommitDiffLine, CommitDiffSignal, CommitDiffInput, CodeSliceHop, CodeSliceGuardDiff, CodeDataflowSlice,
  CodeSliceBuildOptions, RenderedCodeDataflowSlice,
} from './program-graph-analysis.ts'

function resolveMountedRoutes(extractions: readonly Extraction[]): { routes: ProgramRoute[]; warnings: string[] } {
  const routers = new Map<string, RouterDef>()
  const mounts: MountSpec[] = []
  const warnings: string[] = []
  const pushWarn = (msg: string) => {
    if (warnings.length < MAX_TOTAL_WARNINGS) warnings.push(msg)
  }
  for (const extraction of extractions) {
    for (const router of extraction.routers) routers.set(router.key, router)
    mounts.push(...extraction.mounts)
  }

  const byName = new Map<string, RouterDef[]>()
  const routerStems: Array<{ router: RouterDef; stem: string }> = []
  for (const router of routers.values()) {
    const list = byName.get(router.name) ?? []
    list.push(router)
    byName.set(router.name, list)
    routerStems.push({
      router,
      stem: router.file.replaceAll('\\', '/').replace(/\.(?:[cm]?[jt]sx?)$/, ''),
    })
  }
  const resolveChild = (mount: MountSpec): RouterDef | undefined => {
    if (mount.childKey && routers.has(mount.childKey)) return routers.get(mount.childKey)
    const candidates = byName.get(mount.childName) ?? []
    if (candidates.length === 1) return candidates[0]
    if (mount.childFile) {
      const target = mount.childFile.replaceAll('\\', '/')
      const inTarget = routerStems.filter(c => c.stem.endsWith(target)).map(c => c.router)
      if (inTarget.length === 1) return inTarget[0]
      const exported = inTarget.filter(c => c.exported)
      if (exported.length === 1) return exported[0]
    }
    return undefined
  }

  const mountsByParent = new Map<string, Array<{ mount: MountSpec; child: RouterDef }>>()
  const hasParent = new Set<string>()
  let cycleWarnings = 0
  let unresolvedWarnings = 0
  let mountFanoutWarned = false
  let depthWarned = false
  let stepsWarned = false
  let pathWarned = false

  const looksLikeRouterMountTarget = (mount: MountSpec): boolean =>
    Boolean(mount.childKey)
    || Boolean(mount.childFile && mount.childFile !== mount.file)
    || /(?:router|routes|controller|subapp|blueprint|urls|api|v\d+)/i.test(mount.childName)

  for (const mount of mounts) {
    const child = resolveChild(mount)
    if (!mount.parentKey || !routers.has(mount.parentKey)) {
      if (unresolvedWarnings < 20) {
        pushWarn(`Unresolved router mount parent "${mount.parentName}" -> "${mount.childName}" (${mount.prefix || '/'}) at ${mount.file}:${mount.line}`)
        unresolvedWarnings += 1
      }
      continue
    }
    if (!child) {
      if (looksLikeRouterMountTarget(mount) && unresolvedWarnings < 20) {
        pushWarn(`Unresolved router mount target "${mount.childName}" (${mount.prefix || '/'}) at ${mount.file}:${mount.line}`)
        unresolvedWarnings += 1
      }
      continue
    }
    if (child.key === mount.parentKey) {
      if (cycleWarnings < 10) {
        pushWarn(`Skipped self-mounting router cycle on ${child.key} at ${mount.file}:${mount.line}`)
        cycleWarnings += 1
      }
      continue
    }
    const list = mountsByParent.get(mount.parentKey) ?? []
    list.push({ mount, child })
    mountsByParent.set(mount.parentKey, list)
    hasParent.add(child.key)
  }

  // Key mount expansion by `(mountPath, childKey)` rather than global `settled.has(childKey)` so a
  // shared sub-router mounted at multiple prefixes (e.g., `/v1` + `/v2`, `/org` + `/admin`) retains
  // every mounted prefix & guard chain. Cycles are blocked strictly along `pathVisited`.
  const mountsByRouter = new Map<string, Array<{ base: string; chain: MountSpec[] }>>()
  const visitedMounts = new Set<string>()
  const reachedRouters = new Set<string>()
  let steps = 0

  const walk = (
    routerKey: string,
    currentBase: string,
    chain: MountSpec[],
    pathVisited: Set<string>,
    depth: number,
  ): void => {
    if (steps >= MAX_ROUTER_MOUNT_STEPS) {
      if (!stepsWarned) {
        pushWarn(`Router mount expansion capped at ${MAX_ROUTER_MOUNT_STEPS} steps`)
        stepsWarned = true
      }
      return
    }
    const mountInstanceKey = `${currentBase}\0${routerKey}`
    if (visitedMounts.has(mountInstanceKey)) return
    visitedMounts.add(mountInstanceKey)
    reachedRouters.add(routerKey)
    steps += 1

    const existingInstances = mountsByRouter.get(routerKey) ?? []
    if (existingInstances.length >= MAX_MOUNTS_PER_ROUTER) {
      if (!mountFanoutWarned) {
        pushWarn(`Router mount fan-out capped at ${MAX_MOUNTS_PER_ROUTER} prefixes for ${routerKey}`)
        mountFanoutWarned = true
      }
      return
    }
    existingInstances.push({ base: currentBase, chain })
    mountsByRouter.set(routerKey, existingInstances)

    if (depth >= MAX_ROUTER_MOUNT_DEPTH) {
      if (!depthWarned && (mountsByParent.get(routerKey)?.length ?? 0) > 0) {
        pushWarn(`Router mount depth capped at ${MAX_ROUTER_MOUNT_DEPTH} levels`)
        depthWarned = true
      }
      return
    }

    const children = mountsByParent.get(routerKey)
    if (!children) return
    for (const { mount, child } of children) {
      if (pathVisited.has(child.key)) {
        if (cycleWarnings < 10) {
          pushWarn(`Skipped cyclic router mount ${routerKey} -> ${child.key} at ${mount.file}:${mount.line}`)
          cycleWarnings += 1
        }
        continue
      }
      const stepBase = joinPathsBounded(currentBase, mount.prefix)
      const nextBase = stepBase !== null ? joinPathsBounded(stepBase, child.prefix) : null
      if (nextBase === null) {
        if (!pathWarned) {
          pushWarn(`Skipped mounted path exceeding ${MAX_MOUNT_PATH_LENGTH} chars on ${child.key}`)
          pathWarned = true
        }
        continue
      }
      if (visitedMounts.has(`${nextBase}\0${child.key}`)) continue
      pathVisited.add(child.key)
      walk(child.key, nextBase, [...chain, mount], pathVisited, depth + 1)
      pathVisited.delete(child.key)
    }
  }

  // First traverse from zero-in-degree root routers (normal apps & lassos).
  for (const router of routers.values()) {
    if (hasParent.has(router.key) || reachedRouters.has(router.key)) continue
    walk(router.key, router.prefix, [], new Set([router.key]), 0)
  }
  // Then traverse any remaining pure-cycle components without an external root.
  for (const router of routers.values()) {
    if (reachedRouters.has(router.key)) continue
    walk(router.key, router.prefix, [], new Set([router.key]), 0)
  }

  // Share precomputed router+mount middleware/guards/mountedFrom arrays by reference across routes
  // within each `(routerKey, mountInstanceIdx)` instead of cloning them per route (`R2-H-25`).
  const routerSharedCache = new Map<string, { middleware: string[]; guards: string[]; mountedFrom: string[] }>()
  const getRouterShared = (routerKey: string, instanceIdx: number, chain: MountSpec[]) => {
    const cacheKey = `${routerKey}\0${instanceIdx}`
    let cached = routerSharedCache.get(cacheKey)
    if (cached) return cached
    const router = routers.get(routerKey)
    const mwSeen = new Set<string>()
    const mw: string[] = []
    const pushMw = (list: readonly string[]) => {
      for (const item of list) {
        if (mw.length >= MAX_MIDDLEWARE_PER_ROUTE) break
        if (!mwSeen.has(item)) {
          mwSeen.add(item)
          mw.push(item)
        }
      }
    }
    if (router?.middleware.length) pushMw(router.middleware)
    for (const m of chain) {
      if (mw.length >= MAX_MIDDLEWARE_PER_ROUTE) break
      if (m.middleware.length) pushMw(m.middleware)
    }
    const middleware = mw.length > 0 ? mw : EMPTY_STRINGS
    const guards = guardsFromMiddleware(middleware)
    const mountedFrom = chain.map(m => m.prefix).filter(Boolean)
    cached = {
      middleware,
      guards,
      mountedFrom: mountedFrom.length > 0 ? mountedFrom : EMPTY_STRINGS,
    }
    routerSharedCache.set(cacheKey, cached)
    return cached
  }

  const routes: ProgramRoute[] = []
  const seen = new Set<string>()
  let routeCapWarned = false
  for (const extraction of extractions) {
    for (const raw of extraction.routes) {
      if (routes.length >= MAX_MOUNTED_ROUTES) {
        if (!routeCapWarned) {
          pushWarn(`Mounted routes capped at ${MAX_MOUNTED_ROUTES}`)
          routeCapWarned = true
        }
        break
      }
      const mountInstances = raw.routerKey
        ? (mountsByRouter.get(raw.routerKey) ?? [{ base: routers.get(raw.routerKey)?.prefix ?? '', chain: [] }])
        : [{ base: '', chain: [] }]
      for (let instanceIdx = 0; instanceIdx < mountInstances.length; instanceIdx += 1) {
        if (routes.length >= MAX_MOUNTED_ROUTES) {
          if (!routeCapWarned) {
            pushWarn(`Mounted routes capped at ${MAX_MOUNTED_ROUTES}`)
            routeCapWarned = true
          }
          break
        }
        const instance = mountInstances[instanceIdx]!
        const path = raw.routerKey
          ? joinPathsBounded(instance.base, raw.path)
          : (raw.path.length <= MAX_MOUNT_PATH_LENGTH ? raw.path : null)
        if (path === null) {
          if (!pathWarned) {
            pushWarn(`Skipped mounted path exceeding ${MAX_MOUNT_PATH_LENGTH} chars at ${raw.file}:${raw.line}`)
            pathWarned = true
          }
          continue
        }
        const shared = raw.routerKey ? getRouterShared(raw.routerKey, instanceIdx, instance.chain) : undefined
        const mountedFrom = shared ? shared.mountedFrom : EMPTY_STRINGS
        const middleware = shared
          ? mergeBoundedUnique(shared.middleware, raw.middleware, MAX_MIDDLEWARE_PER_ROUTE)
          : (raw.middleware.length > MAX_MIDDLEWARE_PER_ROUTE ? raw.middleware.slice(0, MAX_MIDDLEWARE_PER_ROUTE) : raw.middleware)
        const rawGuards = raw.guards.length > 0 ? raw.guards : guardsFromMiddleware(raw.middleware)
        const guards = shared
          ? mergeBoundedUnique(shared.guards, rawGuards, MAX_MIDDLEWARE_PER_ROUTE)
          : (rawGuards.length > MAX_MIDDLEWARE_PER_ROUTE ? rawGuards.slice(0, MAX_MIDDLEWARE_PER_ROUTE) : rawGuards)
        const id = `route:${raw.method}:${path}:${raw.file}:${raw.line}`
        if (seen.has(id)) continue
        seen.add(id)
        const pathParams = routeParamNames(path)
        const mergedParams = raw.input.params.length === 0
          ? pathParams
          : pathParams.length === 0
            ? raw.input.params
            : mergeBoundedUnique(raw.input.params, pathParams, 32)
        routes.push({
          id,
          framework: raw.framework,
          method: raw.method,
          path,
          file: raw.file,
          line: raw.line,
          handler: raw.handler,
          input: mergedParams === raw.input.params ? raw.input : { ...raw.input, params: mergedParams },
          middleware,
          guards,
          mountedFrom,
          extraction: raw.extraction,
        })
      }
    }
    if (routes.length >= MAX_MOUNTED_ROUTES) break
  }
  return { routes, warnings }
}

function buildGraph(
  repo: string | undefined,
  files: ReadonlyArray<{ path: string; content: string }>,
  extractions: readonly Extraction[],
  globalMiddleware: string[],
  warnings: string[],
): ProgramGraph {
  const { routes, warnings: mountWarnings } = resolveMountedRoutes(extractions)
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
      id: fnId(fn), kind: 'function', symbol: fn.name, file: fn.file, line: fn.line,
      endLine: fn.endLine, guards: fn.guardNames, calls: fn.calls,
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
      id: route.id, kind: 'route', symbol: route.handler, file: route.file, line: route.line,
      routePath: route.path, httpMethod: route.method, guards: route.guards, calls: [],
    }
    nodes.push(node)
    if (handlerFn) {
      edges.push({ fromId: route.id, toId: fnId(handlerFn), file: route.file, line: route.line, kind: 'route_handler' })
    }
  }

  const contentByFile = new Map(files.map(file => [file.path, file.content]))
  const newlineOffsetsByFile = new Map<string, number[]>()
  const sinkNodes: ProgramNode[] = []
  for (const fn of functions) {
    const content = contentByFile.get(fn.file)
    if (content === undefined) continue
    const body = content.slice(fn.startIndex, Math.min(fn.endIndex, fn.startIndex + MAX_FUNCTION_BODY_SCAN_BYTES))
    let offsets = newlineOffsetsByFile.get(fn.file)
    for (const hit of detectSinks(body)) {
      if (!offsets) {
        offsets = buildNewlineOffsets(content)
        newlineOffsetsByFile.set(fn.file, offsets)
      }
      const line = lineAtFromOffsets(offsets, fn.startIndex + hit.index, content.length)
      const sink: ProgramNode = {
        id: `sink:${fn.file}:${line}:${hit.kind}:${fn.name}`, kind: 'sink', symbol: `${fn.name}:${hit.kind}`,
        file: fn.file, line, sinkKind: hit.kind, guards: [], calls: [],
      }
      sinkNodes.push(sink)
      nodes.push(sink)
      edges.push({ fromId: fnId(fn), toId: sink.id, file: fn.file, line, kind: 'sink' })
    }
  }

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
      for (const m of file.content.matchAll(/(?<![\w$])import[ \t]{1,16}\{([^}]{1,1024})\}[ \t]{1,16}from[ \t]{1,16}(['"])([^'"\r\n]{1,256})\2/g)) {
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
      for (const m of file.content.matchAll(/(?<![\w$])import[ \t]{1,16}(?:\*[ \t]{1,16}as[ \t]{1,16})?([A-Za-z_$][\w$]{0,127})[ \t]{1,16}from[ \t]{1,16}(['"])([^'"\r\n]{1,256})\2/g)) {
        const stem = resolveImportTarget(file.path, m[3])
        const targetFile = stem ? normalizedFileByStem.get(stem) : undefined
        if (!targetFile) continue
        nsFiles.push(targetFile)
        symbolMap.set(m[1], { targetFile, exportedName: m[1] })
      }
      for (const m of file.content.matchAll(/(?<![\w$])(?:const|let|var)[ \t]{1,16}\{([^}]{1,1024})\}[ \t]{0,16}=[ \t]{0,16}require[ \t]{0,16}\([ \t]{0,16}(['"])([^'"\r\n]{1,256})\2[ \t]{0,16}\)/g)) {
        const stem = resolveImportTarget(file.path, m[3])
        const targetFile = stem ? normalizedFileByStem.get(stem) : undefined
        if (!targetFile) continue
        for (const spec of m[1].split(',')) {
          const [orig, alias] = spec.trim().split(/[ \t]*:[ \t]*/).map(s => s.trim())
          if (orig) symbolMap.set(alias || orig, { targetFile, exportedName: orig })
        }
      }
    } else if (lang === 'python') {
      for (const m of file.content.matchAll(/(?<![\w$])from[ \t]{1,16}(\.{1,3}[A-Za-z0-9_.]{0,128})[ \t]{1,16}import[ \t]{1,16}([^\n#]{1,512})/g)) {
        const dots = /^\.+/.exec(m[1])?.[0].length ?? 1
        const modPath = m[1].slice(dots).replaceAll('.', '/')
        const prefix = dots === 1 ? './' : '../'.repeat(dots - 1)
        const stem = resolveImportTarget(file.path, `${prefix}${modPath}`)
        const targetFile = stem ? normalizedFileByStem.get(stem) : undefined
        if (!targetFile) continue
        for (const spec of m[2].split(',')) {
          const [orig, alias] = spec.trim().split(/[ \t]+as[ \t]+/).map(s => s.trim())
          if (orig) symbolMap.set(alias || orig, { targetFile, exportedName: orig })
        }
      }
    }
    if (symbolMap.size) importsByFile.set(file.path, symbolMap)
    if (nsFiles.length) namespaceImportsByFile.set(file.path, [...new Set(nsFiles)])
  }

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
          if (candidate) { target = candidate; break }
        }
      }
      if (!target && fnByName.get(call)?.length === 1) {
        target = fnByName.get(call)![0]
      }
      if (!target || (target.name === fn.name && target.file === fn.file)) continue
      edges.push({ fromId: fnId(fn), toId: fnId(target), file: fn.file, line: fn.line, kind: 'call' })
    }
  }

  // First-class cross-service HTTP/RPC (`client_call`) and async queue/webhook/job (`async_dispatch`) edges.
  extractCrossServiceAndAsyncEdges({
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
  })

  const frameworks = [...new Set(routes.map(r => r.framework))]
  if (routes.some(r => r.framework === 'unknown')) warningsOut.push('Some routes were extracted with unknown framework.')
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

const CLIENT_HTTP_URL_RE = /\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?|got(?:\.(?:get|post|put|patch|delete))?|superagent(?:\.(?:get|post|put|patch|delete))?|http\.(?:get|request|Get|Post|NewRequest)|https\.(?:get|request)|requests\.(?:get|post|put|patch|delete|request)|session\.(?:get|post|put|patch|delete)|RestTemplate\.\w{1,24}|WebClient\.\w{1,24})[ \t]{0,8}\([ \t]{0,8}(['"`])([^'"`\r\n]{1,320})\1/g
const CLIENT_RPC_CALL_RE = /\b([A-Za-z_$][\w$]{0,63}(?:Client|Stub|Rpc|Service|Proxy))[ \t]{0,4}\.[ \t]{0,4}([A-Za-z_$][\w$]{1,63})[ \t]{0,4}\(/g
const CLIENT_TRPC_CALL_RE = /\btrpc[ \t]{0,4}\.[ \t]{0,4}([A-Za-z_$][\w$]{0,63})[ \t]{0,4}\.[ \t]{0,4}([A-Za-z_$][\w$]{0,63})[ \t]{0,4}\.[ \t]{0,4}(?:mutate|query)[ \t]{0,4}\(/g
const ASYNC_PRODUCER_CHANNEL_RE = /\b(?:[A-Za-z_$][\w$]{0,63}\.)?(?:sendToQueue|publish|basic_publish|enqueue|add_task|send_task|convertAndSend|emit|dispatchWebhook|sendWebhook|triggerWebhook|deliverWebhook|NewTask)[ \t]{0,8}\([ \t]{0,8}(['"`])([^'"`\r\n]{1,160})\1/g
const ASYNC_QUEUE_ADD_RE = /\b([A-Za-z_$][\w$]{0,63}(?:Queue|Bus|Broker|Topic|Producer|Publisher|Events?|Jobs?|Tasks?|Worker|Sqs|Kafka|Rabbit|Nats|Amqp|Redis))[ \t]{0,4}\.[ \t]{0,4}(?:add|send|publish|emit|enqueue|sendMessage|putEvents)[ \t]{0,8}\([ \t]{0,8}(?:(['"`])([^'"`\r\n]{1,160})\2|\{[^{}\r\n]{0,200}\b(?:topic|queue|channel|event|name|QueueUrl)[ \t]{0,4}:[ \t]{0,4}(['"`])([^'"`\r\n]{1,160})\3)/gi
const ASYNC_CELERY_DELAY_RE = /\b([A-Za-z_][\w]{1,63})\.(?:delay|apply_async|perform_async|perform_later)[ \t]{0,4}\(/g
const ASYNC_WEBHOOK_CALL_RE = /\b(?:dispatchWebhook|sendWebhook|triggerWebhook|deliverWebhook|postWebhook|fireWebhook)[ \t]{0,8}\(/g

const ASYNC_CONSUMER_CALL_RE = /\b(?:[A-Za-z_$][\w$]{0,63}\.)?(?:process|consume|subscribe|on|handle|registerHandler|registerTask|listen)[ \t]{0,8}\([ \t]{0,8}(?:(['"`])([^'"`\r\n]{1,160})\1|\{[^{}\r\n]{0,160}\b(?:topic|queue|channel|event|name)[ \t]{0,4}:[ \t]{0,4}(['"`])([^'"`\r\n]{1,160})\2)[ \t]{0,8},[ \t]{0,8}([A-Za-z_$][\w$]{0,127})/g
const ASYNC_DECORATOR_CONSUMER_RE = /@(?:KafkaListener|RabbitListener|SqsListener|EventPattern|MessagePattern|Cron|Task|shared_task|celery\.task)[ \t]{0,8}\(([^)\r\n]{0,200})\)/g

function serviceRootOfFile(filePath: string): string {
  const parts = filePath.replaceAll('\\', '/').split('/').filter(Boolean)
  if (parts.length >= 2 && /^(?:services|apps|packages|microservices|workers)$/i.test(parts[0]!)) {
    return `${parts[0]}/${parts[1]}`.toLowerCase()
  }
  return (parts[0] ?? '').toLowerCase()
}

function parseClientTarget(rawUrl: string): { targetService?: string; targetPath?: string; isWebhook?: boolean } | null {
  const trimmed = rawUrl.trim()
  if (!trimmed || trimmed.length > 320) return null
  let targetService: string | undefined
  let rawPath = ''

  if (/^https?:\/\//i.test(trimmed)) {
    // Strip template interpolations inside host/path cleanly without dynamic regex.
    const cleanForUrl = trimmed.replace(/\$\{[^}]{1,80}\}/g, ':param')
    try {
      const parsed = new URL(cleanForUrl)
      targetService = parsed.hostname.toLowerCase()
      rawPath = parsed.pathname || '/'
    } catch {
      return null
    }
  } else if (trimmed.startsWith('${')) {
    const closeBrace = trimmed.indexOf('}')
    if (closeBrace < 0) return null
    const envHint = trimmed.slice(2, closeBrace).trim()
    const svcHint = envHint
      .replace(/^process\.env\./, '')
      .replace(/(?:_URL|_BASE_URL|_ORIGIN|_HOST|_ENDPOINT|_SERVICE)$/i, '')
      .replace(/[^A-Za-z0-9_-]+/g, '')
      .toLowerCase()
    if (svcHint) targetService = svcHint
    rawPath = trimmed.slice(closeBrace + 1).replace(/\$\{[^}]{1,80}\}/g, ':param')
  } else if (trimmed.startsWith('/')) {
    rawPath = trimmed.replace(/\$\{[^}]{1,80}\}/g, ':param')
  } else {
    return null
  }

  const barePath = rawPath.split('?')[0] ?? ''
  if (!barePath.startsWith('/')) return null
  const normalizedPath = normalizeRouteTemplate(barePath, { preserveParamNames: true, collapseConcreteIds: false })
  const isWebhook = /\/webhooks?(?:\/|$)/i.test(normalizedPath) || (targetService ? /webhook|callback/i.test(targetService) : false)
  return { ...(targetService ? { targetService } : {}), targetPath: normalizedPath, isWebhook }
}

function routeMatchesTargetPath(routePath: string, targetPath: string): boolean {
  if (routePath === targetPath) return true
  const rSegs = routePath.split('/').filter(Boolean)
  const tSegs = targetPath.split('/').filter(Boolean)
  if (rSegs.length !== tSegs.length || rSegs.length === 0) return false
  for (let i = 0; i < rSegs.length; i += 1) {
    const rs = rSegs[i]!
    const ts = tSegs[i]!
    if (rs === ts) continue
    if (rs.startsWith(':') || ts.startsWith(':')) continue
    return false
  }
  return true
}

function extractCrossServiceAndAsyncEdges(ctx: CrossServiceExtractContext): void {
  const {
    files, functions, routes, nodes, edges,
    fnByFile, fnByName, fnId, contentByFile, newlineOffsetsByFile, warningsOut,
  } = ctx

  const syntheticNodes = new Map<string, ProgramNode>()
  const ensureSyntheticNode = (
    id: string,
    kind: 'service_endpoint' | 'async_channel',
    symbol: string,
    file: string,
    line: number,
  ): ProgramNode => {
    const existing = syntheticNodes.get(id)
    if (existing) return existing
    const node: ProgramNode = { id, kind, symbol, file, line, guards: [], calls: [] }
    syntheticNodes.set(id, node)
    nodes.push(node)
    return node
  }

  // 1. Index async consumers across files (queue/event/job/listener handlers -> nodeId).
  const consumersByChannel = new Map<string, string[]>()
  const addConsumer = (rawChannel: string, targetNodeId: string) => {
    const key = rawChannel.trim().toLowerCase()
    if (!key || key.length > 160) return
    const list = consumersByChannel.get(key) ?? []
    if (!list.includes(targetNodeId)) list.push(targetNodeId)
    consumersByChannel.set(key, list)
  }

  for (const file of files) {
    const content = file.content.length > 512 * 1024 ? file.content.slice(0, 512 * 1024) : file.content
    const fileFns = fnByFile.get(file.path)
    // Match `queue.process('job', handler)` / `eventBus.on('topic', handler)`
    for (const m of content.matchAll(ASYNC_CONSUMER_CALL_RE)) {
      const channel = (m[2] ?? m[4] ?? '').trim()
      const handlerName = (m[5] ?? '').trim()
      if (!channel || !handlerName) continue
      const targetFn = fileFns?.get(handlerName) ?? (fnByName.get(handlerName)?.length === 1 ? fnByName.get(handlerName)![0] : undefined)
      if (targetFn) addConsumer(channel, fnId(targetFn))
    }
    // Match `@KafkaListener(topics = "orders")` / `@EventPattern('order.created')` / `@shared_task`
    for (const m of content.matchAll(ASYNC_DECORATOR_CONSUMER_RE)) {
      const inner = m[1] ?? ''
      const lit = /['"]([^'"\r\n]{1,120})['"]/.exec(inner)?.[1]
      const after = content.slice((m.index ?? 0) + m[0].length, Math.min(content.length, (m.index ?? 0) + m[0].length + 240))
      const fnMatch = /(?:def|async[ \t]+def|public|private|protected|async|function)[ \t]+(?:[A-Za-z0-9_<>,[\]? \t]{1,64}[ \t]+)?([A-Za-z_$][\w$]{0,127})[ \t]*\(/.exec(after)
      const handlerName = fnMatch?.[1]
      const targetFn = handlerName ? fileFns?.get(handlerName) : undefined
      if (targetFn) {
        if (lit) addConsumer(lit, fnId(targetFn))
        addConsumer(targetFn.name, fnId(targetFn))
      }
    }
  }
  // Index webhook routes as consumers too (e.g. POST /webhooks/stripe).
  for (const route of routes) {
    if (/\/webhooks?(?:\/|$)/i.test(route.path)) {
      addConsumer(route.path, route.id)
      const tail = route.path.split('/').filter(Boolean).pop()
      if (tail && !tail.startsWith(':')) addConsumer(`webhook:${tail}`, route.id)
    }
  }

  // Helper to resolve a client HTTP call to an extracted ProgramRoute when present in the graph.
  const findMatchingRoute = (callerFile: string, targetPath: string, targetService?: string): ProgramRoute | undefined => {
    const callerRoot = serviceRootOfFile(callerFile)
    const matching = routes.filter(r => routeMatchesTargetPath(r.path, targetPath))
    if (matching.length === 0) return undefined
    if (targetService) {
      const svcClean = targetService.replace(/[^a-z0-9_-]/g, '')
      const byService = matching.find(r => {
        const lowerFile = r.file.toLowerCase()
        return svcClean.length > 0 && (
          lowerFile.includes(`/${svcClean}/`)
          || lowerFile.startsWith(`${svcClean}/`)
          || serviceRootOfFile(r.file).includes(svcClean)
        )
      })
      if (byService) return byService
    }
    const crossService = matching.find(r => serviceRootOfFile(r.file) !== callerRoot)
    return crossService ?? matching[0]
  }

  const seenEdges = new Set<string>()
  let crossEdgeCount = 0
  let capWarned = false

  const pushCrossEdge = (edge: ProgramEdge): boolean => {
    if (crossEdgeCount >= MAX_CROSS_SERVICE_EDGES) {
      if (!capWarned && warningsOut.length < MAX_TOTAL_WARNINGS) {
        warningsOut.push(`Cross-service/async edges capped at ${MAX_CROSS_SERVICE_EDGES}`)
        capWarned = true
      }
      return false
    }
    const key = `${edge.fromId}|${edge.toId}|${edge.kind}|${edge.channel ?? edge.targetPath ?? ''}`
    if (seenEdges.has(key)) return true
    seenEdges.add(key)
    edges.push(edge)
    crossEdgeCount += 1
    return true
  }

  const lineFor = (file: string, content: string, absIndex: number): number => {
    let offsets = newlineOffsetsByFile.get(file)
    if (!offsets) {
      offsets = buildNewlineOffsets(content)
      newlineOffsetsByFile.set(file, offsets)
    }
    return lineAtFromOffsets(offsets, absIndex, content.length)
  }

  for (const fn of functions) {
    if (crossEdgeCount >= MAX_CROSS_SERVICE_EDGES) break
    const content = contentByFile.get(fn.file)
    if (content === undefined) continue
    const body = content.slice(fn.startIndex, Math.min(fn.endIndex, fn.startIndex + MAX_FUNCTION_BODY_SCAN_BYTES))
    const sourceId = fnId(fn)

    // 2a. Cross-service HTTP calls (`fetch`, `axios.*`, `requests.*`, `http.Post`, `RestTemplate`, etc.)
    for (const m of body.matchAll(CLIENT_HTTP_URL_RE)) {
      const target = parseClientTarget(m[2] ?? '')
      if (!target || !target.targetPath) continue
      const line = lineFor(fn.file, content, fn.startIndex + (m.index ?? 0))
      const matchedRoute = findMatchingRoute(fn.file, target.targetPath, target.targetService)
      // Avoid creating a self-loop from a handler to its own route in the same file.
      if (matchedRoute && matchedRoute.file === fn.file && matchedRoute.handler === fn.name) continue
      const toId = matchedRoute
        ? matchedRoute.id
        : ensureSyntheticNode(
            `svc:${target.targetService ?? 'http'}:${target.targetPath}`,
            target.isWebhook ? 'async_channel' : 'service_endpoint',
            target.targetService ? `${target.targetService}${target.targetPath}` : target.targetPath,
            fn.file,
            line,
          ).id
      if (target.isWebhook) {
        if (!pushCrossEdge({
          fromId: sourceId,
          toId,
          file: fn.file,
          line,
          kind: 'async_dispatch',
          protocol: 'webhook',
          ...(target.targetService ? { targetService: target.targetService } : {}),
          targetPath: target.targetPath,
          channel: target.targetPath,
        })) break
      } else {
        if (!pushCrossEdge({
          fromId: sourceId,
          toId,
          file: fn.file,
          line,
          kind: 'client_call',
          protocol: 'http',
          ...(target.targetService ? { targetService: target.targetService } : {}),
          targetPath: target.targetPath,
        })) break
      }
    }

    // 2b. Cross-service RPC / gRPC client calls (`billingClient.charge(...)`, `trpc.billing.settle.mutate(...)`)
    for (const m of body.matchAll(CLIENT_RPC_CALL_RE)) {
      const clientVar = m[1]!
      const rpcMethod = m[2]!
      if (/^(?:get|set|on|off|once|close|connect|disconnect|use|then|catch|finally|toString|valueOf)$/i.test(rpcMethod)) continue
      const line = lineFor(fn.file, content, fn.startIndex + (m.index ?? 0))
      const svcName = clientVar.replace(/(?:Client|Stub|Rpc|Service|Proxy)$/i, '').toLowerCase() || clientVar.toLowerCase()
      const candidates = fnByName.get(rpcMethod) ?? []
      const remoteFn = candidates.find(c => c.file !== fn.file && (serviceRootOfFile(c.file).includes(svcName) || c.file.toLowerCase().includes(svcName)))
        ?? candidates.find(c => serviceRootOfFile(c.file) !== serviceRootOfFile(fn.file))
      const toId = remoteFn
        ? fnId(remoteFn)
        : ensureSyntheticNode(`rpc:${svcName}:${rpcMethod}`, 'service_endpoint', `${svcName}.${rpcMethod}`, fn.file, line).id
      if (!pushCrossEdge({
        fromId: sourceId,
        toId,
        file: fn.file,
        line,
        kind: 'client_call',
        protocol: /stub|grpc/i.test(clientVar) ? 'grpc' : 'rpc',
        targetService: svcName,
        targetPath: `/${svcName}/${rpcMethod}`,
      })) break
    }
    for (const m of body.matchAll(CLIENT_TRPC_CALL_RE)) {
      const routerName = m[1]!
      const procName = m[2]!
      const line = lineFor(fn.file, content, fn.startIndex + (m.index ?? 0))
      const trpcPath = `/trpc/${routerName}.${procName}`
      const matchedRoute = findMatchingRoute(fn.file, trpcPath, routerName)
      const toId = matchedRoute
        ? matchedRoute.id
        : ensureSyntheticNode(`rpc:trpc:${routerName}.${procName}`, 'service_endpoint', `trpc.${routerName}.${procName}`, fn.file, line).id
      if (!pushCrossEdge({
        fromId: sourceId,
        toId,
        file: fn.file,
        line,
        kind: 'client_call',
        protocol: 'rpc',
        targetService: routerName.toLowerCase(),
        targetPath: trpcPath,
      })) break
    }

    // 2c. Async queue / event / job / webhook dispatches
    const recordAsync = (channel: string, protocol: 'queue' | 'webhook' | 'job' | 'event', matchIndex: number): boolean => {
      const cleanChannel = channel.trim()
      if (!cleanChannel || cleanChannel.length > 160) return true
      const line = lineFor(fn.file, content, fn.startIndex + matchIndex)
      const consumers = consumersByChannel.get(cleanChannel.toLowerCase()) ?? []
      if (consumers.length > 0) {
        for (const consumerId of consumers) {
          if (consumerId === sourceId) continue
          if (!pushCrossEdge({
            fromId: sourceId,
            toId: consumerId,
            file: fn.file,
            line,
            kind: 'async_dispatch',
            protocol,
            channel: cleanChannel,
          })) return false
        }
        return true
      }
      const chNode = ensureSyntheticNode(`async:${protocol}:${cleanChannel.toLowerCase()}`, 'async_channel', cleanChannel, fn.file, line)
      return pushCrossEdge({
        fromId: sourceId,
        toId: chNode.id,
        file: fn.file,
        line,
        kind: 'async_dispatch',
        protocol,
        channel: cleanChannel,
      })
    }

    for (const m of body.matchAll(ASYNC_PRODUCER_CHANNEL_RE)) {
      const raw = m[0]
      const channel = m[2] ?? ''
      const protocol: 'queue' | 'webhook' | 'job' | 'event' = /webhook/i.test(raw)
        ? 'webhook'
        : /emit/i.test(raw)
          ? 'event'
          : /task|enqueue/i.test(raw)
            ? 'job'
            : 'queue'
      if (!recordAsync(channel, protocol, m.index ?? 0)) break
    }
    for (const m of body.matchAll(ASYNC_QUEUE_ADD_RE)) {
      const objName = m[1] ?? ''
      const channel = (m[3] ?? m[4] ?? '').trim() || objName
      const protocol: 'queue' | 'job' | 'event' = /event|bus/i.test(objName)
        ? 'event'
        : /job|task|worker/i.test(objName)
          ? 'job'
          : 'queue'
      if (!recordAsync(channel, protocol, m.index ?? 0)) break
    }
    for (const m of body.matchAll(ASYNC_CELERY_DELAY_RE)) {
      const taskName = m[1]!
      const line = lineFor(fn.file, content, fn.startIndex + (m.index ?? 0))
      const taskFn = fnByFile.get(fn.file)?.get(taskName)
        ?? (fnByName.get(taskName)?.length === 1 ? fnByName.get(taskName)![0] : undefined)
      if (taskFn && fnId(taskFn) !== sourceId) {
        if (!pushCrossEdge({
          fromId: sourceId,
          toId: fnId(taskFn),
          file: fn.file,
          line,
          kind: 'async_dispatch',
          protocol: 'job',
          channel: taskName,
        })) break
      } else {
        if (!recordAsync(taskName, 'job', m.index ?? 0)) break
      }
    }
    for (const m of body.matchAll(ASYNC_WEBHOOK_CALL_RE)) {
      // Only emit generic webhook channel if not already matched with a literal channel by ASYNC_PRODUCER_CHANNEL_RE.
      const after = body.slice((m.index ?? 0) + m[0].length, (m.index ?? 0) + m[0].length + 80).trimStart()
      if (after.startsWith("'") || after.startsWith('"') || after.startsWith('`')) continue
      if (!recordAsync('webhook', 'webhook', m.index ?? 0)) break
    }
  }
}

function extractFilesBounded(
  repo: string | undefined,
  files: ReadonlyArray<{ path: string; content: string }>,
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
      if (warnings.length < MAX_TOTAL_WARNINGS) warnings.push(`Cross-file raw route budget capped at ${MAX_MOUNTED_ROUTES}`)
      totalBudgetWarned = true
    }
  }
  return backfillUnresolvedHandlers(buildGraph(repo, files, extractions, [...new Set(globalMiddleware)], warnings), files)
}

/** Extract the cross-framework Program Graph from a set of repository sources or a StaticWorkspaceSnapshot. */
export function extractProgramGraph(input: {
  files?: ReadonlyArray<{ path: string; content: string }>
  repo?: string
  maxFileBytes?: number
  staticSnapshot?: StaticWorkspaceSnapshot
}): ProgramGraph {
  if (input.staticSnapshot && (!input.files || input.files.length === 0)) {
    const snap = input.staticSnapshot
    const repoPrefix = input.repo && snap.files.some(f => f.startsWith(`${input.repo}/`))
      ? `${input.repo}/`
      : ''
    if (input.maxFileBytes === undefined && !repoPrefix) {
      if (!input.repo || input.repo === snap.programGraph.repo) {
        return snap.programGraph
      }
      return { ...snap.programGraph, repo: input.repo }
    }
    const maxBytes = Math.max(4096, input.maxFileBytes ?? 1024 * 1024)
    const files: Array<{ path: string; content: string }> = []
    for (const [path, content] of snap.sourceByPath.entries()) {
      if (repoPrefix && !path.startsWith(repoPrefix)) continue
      if (!/\.(?:[cm]?[jt]sx?|py|java|kt|go|rb)$/i.test(path)) continue
      if (content.length <= maxBytes) files.push({ path, content })
    }
    return extractFilesBounded(input.repo, files)
  }
  const maxBytes = Math.max(4096, input.maxFileBytes ?? 1024 * 1024)
  const files = (input.files ?? []).filter(file => file.content.length <= maxBytes)
  return extractFilesBounded(input.repo, files)
}
/** Expanded budget a coordinator may request when it wants the full hop chain. */
export const CODE_DATAFLOW_SLICE_EXPANDED_BYTES = 1600

/** Render a slice as compact JSON text, hard-truncated to the budget. */
export function renderCodeDataflowSliceText(input: CodeDataflowSlice, maxBytes = CODE_DATAFLOW_SLICE_MAX_BYTES): string {
  return renderCodeDataflowSlice(input, maxBytes).text
}

/**
 * Resolve a hop/sink `at` value back to its repo path. Hop and sink `at` values are relative to
 * `slice.root` (a shared directory prefix kept explicit to fit the byte cap); guard-diff and hint
 * `at` values are already repo-relative.
 */
export function expandCodeSlicePath(slice: CodeDataflowSlice, at: string): string {
  if (!slice.root || !at || at.startsWith(slice.root)) return at
  return `${slice.root}${at}`
}

/**
 * Explicit `missing_guard` evidence lines for hypothesis evidence arrays.
 * Format: `missing_guard=<family> <symbol>@<sibling file:line> (sibling <METHOD /path>)`.
 */
export function describeGuardDiffs(graph: ProgramGraph, route: ProgramRoute, limit = 2): string[] {
  return guardDiffsForRoute(route, buildSiblingGuardIndex(graph), { limit })
    .map(diff => `missing_guard=${diff.guard} ${diff.symbol}@${diff.at} (sibling ${diff.sibling})`)
}

/** Attach bounded slices to hypotheses so a planner can hand code evidence to specialists. */
export function attachCodeSlicesToHypotheses(
  graph: ProgramGraph,
  hypotheses: readonly CodeToRuntimeHypothesis[],
  options: CodeSliceBuildOptions = {},
): Array<CodeToRuntimeHypothesis & { codeSlice?: CodeDataflowSlice }> {
  return hypotheses.map(hypothesis => {
    if (!hypothesis.routeId && !hypothesis.path) return hypothesis
    const slice = buildCodeDataflowSlice(graph, hypothesis.routeId ?? { method: hypothesis.method, path: hypothesis.path as string }, options)
    return slice ? { ...hypothesis, codeSlice: slice } : hypothesis
  })
}

function dirOfRelativePath(filePath: string): string {
  const norm = filePath.replaceAll('\\', '/').replace(/^\/+|\/+$/g, '')
  const idx = norm.lastIndexOf('/')
  return idx >= 0 ? norm.slice(0, idx) : ''
}

function joinRelativeDir(baseDir: string, rel: string): string {
  const cleanRel = rel.trim().replace(/^['"]|['"]$/g, '').replaceAll('\\', '/')
  if (!cleanRel || cleanRel === '.') return baseDir
  const parts = baseDir ? baseDir.split('/').filter(Boolean) : []
  for (const seg of cleanRel.split('/')) {
    if (!seg || seg === '.') continue
    if (seg === '..') parts.pop()
    else parts.push(seg)
  }
  return parts.join('/')
}

const TRAEFIK_HOST_OPEN_RE = /\bHost[ \t]{0,8}\(/g
const TRAEFIK_PATH_PREFIX_OPEN_RE = /\bPathPrefix[ \t]{0,8}\(/g
const MAX_TRAEFIK_RULE_SPAN = 512
const MAX_TRAEFIK_MATCHES_PER_LINE = 16
const MAX_TRAEFIK_HOST_LENGTH = 253
const MAX_TRAEFIK_PREFIX_LENGTH = 256

/**
 * Strictly linear, bounded Traefik rule extractor for `Host(...)` and `PathPrefix(...)`.
 * Avoids backtracking and unbounded captures on adversarial compose labels (`R3-H-12`).
 */
function extractTraefikRuleArgs(
  line: string,
  openRe: RegExp,
  mode: 'host' | 'pathPrefix',
  out: string[],
  maxOut: number,
): void {
  if (out.length >= maxOut) return
  openRe.lastIndex = 0
  let match: RegExpExecArray | null
  let attempts = 0
  while ((match = openRe.exec(line)) !== null) {
    if (out.length >= maxOut || attempts >= MAX_TRAEFIK_MATCHES_PER_LINE) break
    attempts += 1
    const open = match.index + match[0].length - 1
    const windowSlice = line.slice(open + 1, Math.min(line.length, open + 1 + MAX_TRAEFIK_RULE_SPAN))
    const relClose = windowSlice.indexOf(')')
    if (relClose < 0) continue
    const inner = windowSlice.slice(0, relClose)
    for (const part of inner.split(',')) {
      if (out.length >= maxOut) break
      const cleaned = part.trim().replace(/^[`'"]+|[`'"]+$/g, '').trim()
      if (!cleaned) continue
      if (mode === 'host') {
        if (cleaned.length > MAX_TRAEFIK_HOST_LENGTH || /[\s`'")(]/.test(cleaned)) continue
      } else {
        if (cleaned.length > MAX_TRAEFIK_PREFIX_LENGTH || /[\s`'")(]/.test(cleaned)) continue
      }
      if (!out.includes(cleaned)) out.push(cleaned)
    }
    openRe.lastIndex = open + 1 + relClose + 1
  }
}

function parseComposeServicesFromFiles(
  files: ReadonlyArray<{ path: string; content: string }>,
): ParsedComposeService[] {
  const byKey = new Map<string, ParsedComposeService>()
  for (const file of files) {
    const dirPrefix = dirOfRelativePath(file.path)
    const lines = file.content.split('\n')
    const lineCount = Math.min(lines.length, MAX_COMPOSE_LINES)
    let inServices = false
    let servicesIndent = -1
    let current: ParsedComposeService | null = null
    let serviceIndent = -1
    let inPorts = false
    let portsIndent = -1
    let inBuild = false
    let buildIndent = -1
    for (let li = 0; li < lineCount; li += 1) {
      const rawLine = lines[li]
      const raw = rawLine.length > MAX_SCAN_LINE_LENGTH ? rawLine.slice(0, MAX_SCAN_LINE_LENGTH) : rawLine
      if (/^[ \t]{0,64}services[ \t]{0,16}:/.test(raw)) {
        inServices = true
        servicesIndent = raw.length - raw.trimStart().length
        current = null
        inPorts = false
        inBuild = false
        continue
      }
      if (!inServices) continue
      const indent = raw.length - raw.trimStart().length
      if (raw.trim() && !raw.trim().startsWith('#') && indent <= servicesIndent && !/^[ \t]{0,64}services[ \t]{0,16}:/.test(raw)) {
        inServices = false
        current = null
        inPorts = false
        inBuild = false
        continue
      }
      const serviceMatch = /^([ \t]{1,64})([A-Za-z0-9_.-]{1,128})[ \t]{0,16}:[ \t]{0,16}$/.exec(raw)
      if (serviceMatch && indent <= servicesIndent + 2) {
        const svcName = serviceMatch[2]
        const key = `${dirPrefix}\0${svcName.toLowerCase()}`
        let entry = byKey.get(key)
        if (!entry) {
          if (byKey.size >= MAX_COMPOSE_SERVICES) {
            current = null
            continue
          }
          entry = {
            name: svcName,
            hosts: [],
            ports: [],
            pathPrefixes: [],
            rootHints: dirPrefix ? [dirPrefix] : [],
            sourceFiles: [file.path],
          }
          byKey.set(key, entry)
        } else if (!entry.sourceFiles.includes(file.path)) {
          entry.sourceFiles.push(file.path)
        }
        current = entry
        serviceIndent = indent
        inPorts = false
        inBuild = false
        continue
      }
      if (!current) continue
      if (raw.trim() && indent <= serviceIndent && !raw.trim().startsWith('#')) {
        current = null
        inPorts = false
        inBuild = false
        continue
      }
      if (/^[ \t]{0,64}build[ \t]{0,16}:/.test(raw)) {
        const inlineBuild = /^[ \t]{0,64}build[ \t]{0,16}:[ \t]{0,16}['"]?([^\s'"#]{1,256})['"]?[ \t]{0,16}$/.exec(raw)?.[1]
        if (inlineBuild) {
          const resolved = joinRelativeDir(dirPrefix, inlineBuild)
          if (resolved && !current.rootHints.includes(resolved) && current.rootHints.length < 16) current.rootHints.push(resolved)
          inBuild = false
        } else {
          inBuild = true
          buildIndent = indent
        }
        continue
      }
      if (inBuild && indent <= buildIndent && raw.trim() && !raw.trim().startsWith('#')) {
        inBuild = false
      }
      if (inBuild) {
        const ctxMatch = /^[ \t]{0,64}context[ \t]{0,16}:[ \t]{0,16}['"]?([^\s'"#]{1,256})['"]?/.exec(raw)?.[1]
        if (ctxMatch) {
          const resolved = joinRelativeDir(dirPrefix, ctxMatch)
          if (resolved && !current.rootHints.includes(resolved) && current.rootHints.length < 16) current.rootHints.push(resolved)
        }
      }
      if (/^[ \t]{0,64}ports[ \t]{0,16}:/.test(raw)) {
        inPorts = true
        portsIndent = indent
        const inline = /ports[ \t]{0,16}:[ \t]{0,16}\[([^\]]{0,512})\]/.exec(raw)?.[1]
        if (inline) {
          for (const port of inline.matchAll(/(?:^|,)[ \t]{0,16}['"]?(?:[\d.]{1,32}:)?(\d{2,5})(?::(\d{2,5}))?(?:\/(?:tcp|udp))?['"]?/g)) {
            if (current.ports.length >= MAX_COMPOSE_PORTS_PER_SERVICE) break
            const p1 = Number(port[1])
            if (p1 > 0 && p1 <= 65535 && !current.ports.includes(p1)) current.ports.push(p1)
            if (port[2] && current.ports.length < MAX_COMPOSE_PORTS_PER_SERVICE) {
              const p2 = Number(port[2])
              if (p2 > 0 && p2 <= 65535 && !current.ports.includes(p2)) current.ports.push(p2)
            }
          }
          inPorts = false
        }
        continue
      }
      if (inPorts && indent <= portsIndent && raw.trim() && !/^[ \t]{0,64}-/.test(raw)) {
        inPorts = false
      }
      if (inPorts && current.ports.length < MAX_COMPOSE_PORTS_PER_SERVICE) {
        const singlePort = /^[ \t]{0,64}-[ \t]{0,16}['"]?(?:[\d.]{1,32}:)?(\d{2,5})(?::(\d{2,5}))?(?:\/(?:tcp|udp))?['"]?[ \t]{0,16}$/.exec(raw)
        if (singlePort) {
          const p1 = Number(singlePort[1])
          if (p1 > 0 && p1 <= 65535 && !current.ports.includes(p1)) current.ports.push(p1)
          if (singlePort[2] && current.ports.length < MAX_COMPOSE_PORTS_PER_SERVICE) {
            const p2 = Number(singlePort[2])
            if (p2 > 0 && p2 <= 65535 && !current.ports.includes(p2)) current.ports.push(p2)
          }
        }
      }
      if (raw.includes('Host')) {
        extractTraefikRuleArgs(raw, TRAEFIK_HOST_OPEN_RE, 'host', current.hosts, MAX_COMPOSE_HOSTS_PER_SERVICE)
      }
      if (raw.includes('PathPrefix')) {
        extractTraefikRuleArgs(raw, TRAEFIK_PATH_PREFIX_OPEN_RE, 'pathPrefix', current.pathPrefixes, MAX_COMPOSE_PREFIXES_PER_SERVICE)
      }
      if (current.hosts.length < MAX_COMPOSE_HOSTS_PER_SERVICE) {
        const containerName = /container_name[ \t]{0,16}:[ \t]{0,16}['"]?([A-Za-z0-9_.-]{1,128})/.exec(raw)?.[1]
        if (containerName && !current.hosts.includes(containerName)) current.hosts.push(containerName)
      }
    }
  }
  return [...byKey.values()]
}

function parseIngressRulesFromFiles(
  files: ReadonlyArray<{ path: string; content: string }>,
): Array<{ host: string; service: string; path?: string; sourceFile: string; dirPrefix: string }> {
  const rules: Array<{ host: string; service: string; path?: string; sourceFile: string; dirPrefix: string }> = []
  for (const file of files) {
    if (rules.length >= MAX_INGRESS_RULES) break
    const dirPrefix = dirOfRelativePath(file.path)
    // Support multi-document YAML separated by `---`.
    const docs = file.content.split(/^[ \t]{0,64}---[ \t]{0,64}$/m)
    let totalLinesScanned = 0
    for (const doc of docs) {
      if (rules.length >= MAX_INGRESS_RULES || totalLinesScanned >= MAX_COMPOSE_LINES) break
      const lines = doc.split('\n')
      let host = ''
      let path: string | undefined
      let pendingService = false
      for (const rawLine of lines) {
        if (rules.length >= MAX_INGRESS_RULES || totalLinesScanned >= MAX_COMPOSE_LINES) break
        totalLinesScanned += 1
        const raw = rawLine.length > MAX_SCAN_LINE_LENGTH ? rawLine.slice(0, MAX_SCAN_LINE_LENGTH) : rawLine
        const hostMatch = /^[ \t]{0,64}-[ \t]{0,16}host[ \t]{0,16}:[ \t]{0,16}['"]?([^'"\s]{1,253})/.exec(raw)
        if (hostMatch) {
          host = hostMatch[1]
          path = undefined
        }
        const quotedHost = /host[ \t]{0,16}:[ \t]{0,16}['"]([^'"]{1,253})['"]/.exec(raw)
        if (quotedHost && !hostMatch) {
          host = quotedHost[1]
          path = undefined
        }
        const pathMatch = /path[ \t]{0,16}:[ \t]{0,16}['"]?([^'"\s]{1,256})/.exec(raw)
        if (pathMatch) path = pathMatch[1]
        if (/service[ \t]{0,16}:[ \t]{0,16}$/.test(raw)) {
          pendingService = true
          continue
        }
        const serviceNameInline = /^[ \t]{0,64}serviceName[ \t]{0,16}:[ \t]{0,16}['"]?([A-Za-z0-9_.-]{1,128})/.exec(raw)
        if (serviceNameInline) {
          rules.push({ host, service: serviceNameInline[1], ...(path ? { path } : {}), sourceFile: file.path, dirPrefix })
          pendingService = false
          continue
        }
        const nameMatch = /^[ \t]{0,64}name[ \t]{0,16}:[ \t]{0,16}['"]?([A-Za-z0-9_.-]{1,128})/.exec(raw)
        if (pendingService && nameMatch) {
          rules.push({ host, service: nameMatch[1], ...(path ? { path } : {}), sourceFile: file.path, dirPrefix })
          pendingService = false
        }
      }
    }
  }
  return rules
}

/**
 * Map monorepo services to concrete target origins using ALL parsed compose files (with build
 * contexts, ports, labels, and path prefixes), Dockerfile EXPOSE, ALL k8s ingress host/path
 * backends, and manifest names. Genuinely unmapped services are marked `unmapped` instead of
 * silently misattributing their routes to `origins[0]`.
 */
/**
 * Strictly linear O(n) line-wise Dockerfile `EXPOSE` port scanner (R4-H-16).
 * Uses only horizontal `[ \t]*` whitespace skipping per line so multiline whitespace
 * Dockerfiles can never trigger regex backtracking.
 */
function extractDockerfileExposePorts(content: string): number[] {
  const ports: number[] = []
  const len = content.length
  let pos = 0
  while (pos < len) {
    let nl = content.indexOf('\n', pos)
    if (nl === -1) nl = len
    const lineEnd = nl > pos && content.charCodeAt(nl - 1) === 13 ? nl - 1 : nl
    let i = pos
    while (i < lineEnd && (content.charCodeAt(i) === 32 || content.charCodeAt(i) === 9)) i += 1
    if (lineEnd - i >= 8) {
      const kw = content.slice(i, i + 6)
      if (kw === 'EXPOSE' || kw.toUpperCase() === 'EXPOSE') {
        let j = i + 6
        if (j < lineEnd && (content.charCodeAt(j) === 32 || content.charCodeAt(j) === 9)) {
          let linePorts = 0
          while (j < lineEnd && linePorts < 16) {
            while (j < lineEnd && (content.charCodeAt(j) === 32 || content.charCodeAt(j) === 9)) j += 1
            if (j >= lineEnd || content.charCodeAt(j) === 35 /* '#' */) break
            const tokenStart = j
            while (j < lineEnd && content.charCodeAt(j) !== 32 && content.charCodeAt(j) !== 9) j += 1
            let digitEnd = tokenStart
            while (
              digitEnd < j
              && content.charCodeAt(digitEnd) >= 48
              && content.charCodeAt(digitEnd) <= 57
              && digitEnd - tokenStart < 5
            ) {
              digitEnd += 1
            }
            const digitCount = digitEnd - tokenStart
            if (digitCount >= 2 && (digitEnd === j || content.charCodeAt(digitEnd) === 47 /* '/' */)) {
              const port = Number(content.slice(tokenStart, digitEnd))
              if (Number.isInteger(port) && port >= 1 && port <= 65535) {
                ports.push(port)
                linePorts += 1
              }
            }
          }
        }
      }
    }
    pos = nl + 1
  }
  return ports
}

export function mapServicesToOrigins(input: MonorepoOriginInput): ServiceOriginMapping[] {
  const composeFileList: Array<{ path: string; content: string }> = [
    ...(input.composeFiles ?? []),
    ...(input.compose && !(input.composeFiles ?? []).some(f => f.content === input.compose)
      ? [{ path: 'docker-compose.yml', content: input.compose }]
      : []),
  ]
  const ingressFileList: Array<{ path: string; content: string }> = [
    ...(input.ingressFiles ?? []),
    ...(input.ingress && !(input.ingressFiles ?? []).some(f => f.content === input.ingress)
      ? [{ path: 'ingress.yaml', content: input.ingress }]
      : []),
  ]

  const composeEntries = parseComposeServicesFromFiles(composeFileList)
  const ingressRules = parseIngressRulesFromFiles(ingressFileList)
  const dockerPorts = new Map<string, number[]>()
  for (const dockerfile of input.dockerfiles ?? []) {
    const root = dockerfile.path.replace(/(?:\/)?Dockerfile(?:\..*)?$/i, '').replace(/\/$/, '')
    const ports = extractDockerfileExposePorts(dockerfile.content)
    if (ports.length) dockerPorts.set(root || '/', ports)
  }
  const manifestNames = new Map<string, string>()
  for (const manifest of input.manifests ?? []) {
    try {
      const parsed = JSON.parse(manifest.content) as { name?: string }
      if (parsed.name) manifestNames.set(manifest.path.replace(/(?:\/)?package\.json$/, '').replace(/\/$/, ''), parsed.name.split('/').pop() ?? parsed.name)
    } catch { /* ignore non-json manifests */ }
  }

  const results: ServiceOriginMapping[] = []
  for (const service of input.services) {
    const root = service.root?.replace(/\/$/, '')
    const aliases = new Set<string>([service.name.toLowerCase()])
    // Match all compose entries belonging to this service (preferring build-context/dir-prefix matches).
    const matchingCompose = composeEntries.filter(entry => {
      if (root && entry.rootHints.some(hint => hint === root || root.endsWith(`/${hint}`) || hint.endsWith(`/${root}`))) {
        return entry.name.toLowerCase() === service.name.toLowerCase() || entry.rootHints.includes(root)
      }
      return entry.name.toLowerCase() === service.name.toLowerCase()
    })
    const evidence: string[] = []
    for (const host of service.hosts ?? []) aliases.add(host.toLowerCase())
    const composePathPrefixes: string[] = []
    const ports = new Set<number>([...(service.ports ?? [])])
    for (const composeEntry of matchingCompose) {
      for (const host of composeEntry.hosts) aliases.add(host.toLowerCase())
      for (const port of composeEntry.ports) ports.add(port)
      for (const prefix of composeEntry.pathPrefixes) {
        if (!composePathPrefixes.includes(prefix)) composePathPrefixes.push(prefix)
      }
    }
    if (root && manifestNames.has(root)) aliases.add(manifestNames.get(root)!.toLowerCase())
    if (root) for (const port of dockerPorts.get(root) ?? []) ports.add(port)

    let best: ServiceOriginMapping | null = null
    for (const origin of input.origins) {
      let host = ''
      let originPort = 0
      try {
        const url = new URL(origin)
        host = url.hostname.toLowerCase()
        originPort = Number(url.port || (url.protocol === 'https:' ? 443 : 80))
      } catch { continue }
      const hostMatch = [...aliases].find(alias => host === alias || host.startsWith(`${alias}.`) || host.includes(`-${alias}.`) || host.includes(`.${alias}.`))
      const ingressMatch = ingressRules.find(rule =>
        (rule.service.toLowerCase() === service.name.toLowerCase() || aliases.has(rule.service.toLowerCase()))
        && (!rule.host || rule.host.toLowerCase() === host),
      )
      const portMatch = ports.has(originPort)
      const retainedPathPrefix = ingressMatch?.path ?? composePathPrefixes[0]
      if (hostMatch) {
        const candidate: ServiceOriginMapping = {
          service: service.name,
          ...(root ? { root } : {}),
          origin,
          ...(retainedPathPrefix ? { pathPrefix: retainedPathPrefix } : {}),
          confidence: 'exact',
          evidence: [
            `host ${host} matches alias ${hostMatch}`,
            ...(retainedPathPrefix ? [`path prefix ${retainedPathPrefix}`] : []),
          ],
        }
        if (!best || best.confidence !== 'exact') best = candidate
      } else if (ingressMatch) {
        const candidate: ServiceOriginMapping = {
          service: service.name,
          ...(root ? { root } : {}),
          origin,
          ...(ingressMatch.path ? { pathPrefix: ingressMatch.path } : {}),
          confidence: ingressMatch.path ? 'path' : 'host',
          evidence: [`ingress ${ingressMatch.sourceFile} host ${ingressMatch.host || host}${ingressMatch.path ? ` path ${ingressMatch.path}` : ''} -> service ${ingressMatch.service}`],
        }
        if (!best || best.confidence === 'port' || (best.confidence === 'host' && candidate.confidence === 'path')) best = candidate
      } else if (portMatch && !best) {
        best = {
          service: service.name,
          ...(root ? { root } : {}),
          origin,
          ...(composePathPrefixes[0] ? { pathPrefix: composePathPrefixes[0] } : {}),
          confidence: 'port',
          evidence: [`port ${originPort} exposed by service`],
        }
      }
    }
    if (best) {
      results.push({ ...best, evidence: [...best.evidence, ...evidence] })
    } else if (input.origins.length === 1 && input.services.length === 1) {
      results.push({
        service: service.name,
        ...(root ? { root } : {}),
        origin: input.origins[0],
        confidence: 'exact',
        evidence: ['single service mapped to single approved origin'],
      })
    } else {
      results.push({
        service: service.name,
        ...(root ? { root } : {}),
        confidence: 'unmapped',
        evidence: [
          input.origins.length
            ? 'no host/port/ingress/compose match; service marked unmapped instead of misattributing to origins[0]'
            : 'no target origins configured',
        ],
      })
    }
  }
  return results
}
