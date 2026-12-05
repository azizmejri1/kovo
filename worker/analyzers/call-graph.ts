/**
 * Offline symbol & call-graph / interprocedural data-flow indexer (`buildCallGraphFromFiles`).
 *
 * Sub-module of `worker/analyzers.ts` (public facade); keep every import a relative `.ts` path so the
 * worker image boots under Node type stripping.
 */
import {
  buildLineOffsets,
  getCallArgs,
  getCalleeParts,
  getObjectProps,
  getPropName,
  isAstNode,
  nodeLine,
  parseJsTsAst,
  resolveStringValue,
  uniq,
  walkAst,
} from './ast-utils.ts'
import type { AstNode } from './ast-utils.ts'
import {
  NEST_ROUTE_DECORATORS,
  collectRouteGuardNames,
  decoratorInfo,
  joinRoutePath,
  nextRoutePathFromFile,
  parseTsconfigPaths,
  resolveImportSpec,
} from './call-graph-model.ts'
import type {
  CallGraphBuildOptions,
  CallGraphBuildResult,
  CallGraphEdgeOut,
  CallGraphFileInput,
  CallGraphNodeOut,
  ExtractedRoute,
} from './call-graph-model.ts'
import {
  collectTextGuardNames,
  detectGuardsAndSanitizers,
  detectSinksInText,
  extractBodyRange,
  extractNonJsRoutes,
} from './call-graph-text.ts'
import { computeTaintPaths } from './call-graph-taint.ts'

export function buildCallGraphFromFiles(
  files: readonly CallGraphFileInput[],
  options: CallGraphBuildOptions = {},
): CallGraphBuildResult {
  const maxDepth = Math.max(2, Math.min(options.maxDepth ?? 6, 12))
  const allFilePaths = new Set(files.map(f => f.file))
  const nodes: CallGraphNodeOut[] = []
  const edges: CallGraphEdgeOut[] = []
  const fileImports = new Map<string, Map<string, string>>() // file -> localName -> targetFile
  const nodesByFileAndSymbol = new Map<string, CallGraphNodeOut>()
  const nodesBySymbol = new Map<string, CallGraphNodeOut[]>()
  const fileLineTexts = new Map<string, string[]>()

  const registerNode = (n: CallGraphNodeOut) => {
    nodes.push(n)
    nodesByFileAndSymbol.set(`${n.file}::${n.symbol}`, n)
    const list = nodesBySymbol.get(n.symbol) ?? []
    list.push(n)
    nodesBySymbol.set(n.symbol, list)
  }

  const tsPaths = parseTsconfigPaths(files)
  const fileMounts = new Map<string, Array<{ prefix: string; guards: string[] }>>()
  const localMounts = new Map<string, { prefix: string; guards: string[] }>()
  const fileGlobals = new Map<string, string[]>()
  const pendingRoutes: Array<ExtractedRoute & { owner?: string }> = []
  const registeredRouteKeys = new Set<string>()
  const contentByFile = new Map(files.map(f => [f.file, f.content]))

  const sanitizersFor = (text: string): string[] =>
    detectGuardsAndSanitizers(text, options.customGuardPatterns, options.customSanitizerPatterns)
      .sanitizers

  const registerExtractedRoute = (r: ExtractedRoute & { owner?: string }) => {
    const dedupeKey = `${r.file}:${r.line}:${r.method ?? 'ANY'}:${r.routePath}:${r.symbol}`
    if (registeredRouteKeys.has(dedupeKey)) return
    registeredRouteKeys.add(dedupeKey)
    let routePath = r.routePath || r.symbol
    let guards = [...r.guards]
    if (r.owner) {
      const local = localMounts.get(`${r.file}::${r.owner}`)
      const targetFile = fileImports.get(r.file)?.get(r.owner)
      const mounts = [
        ...(local ? [local] : []),
        ...(fileMounts.get(r.file) ?? []),
        ...(targetFile ? (fileMounts.get(targetFile) ?? []) : []),
      ]
      const best = mounts.filter(m => m.prefix).sort((a, b) => b.prefix.length - a.prefix.length)[0]
      if (best && !routePath.startsWith(best.prefix))
        routePath = joinRoutePath(best.prefix, routePath)
      for (const mount of mounts) guards.push(...mount.guards)
      guards.push(...(fileGlobals.get(r.file) ?? []))
      if (targetFile) guards.push(...(fileGlobals.get(targetFile) ?? []))
    }
    guards = uniq(guards, 20)
    const sinks =
      r.sinks.length > 0 ? r.sinks : detectSinksInText(r.text, options.customSinkPatterns)
    const node: CallGraphNodeOut = {
      id: `${r.file}:${r.line}:${r.symbol}`,
      file: r.file,
      line: r.line,
      ...(r.endLine ? { endLine: r.endLine } : {}),
      symbol: r.symbol,
      kind: r.kind,
      ...(r.method && r.method !== 'ANY' ? { httpMethod: r.method } : {}),
      routePath,
      ...(sinks[0] ? { sinkKind: sinks[0].sinkKind } : {}),
      guards,
      sanitizers: sanitizersFor(r.text),
      calls: uniq(r.calls, 40),
    }
    registerNode(node)
    if (sinks.length > 0 && node.kind === 'entrypoint') {
      const sinkNode: CallGraphNodeOut = {
        id: `${r.file}:${r.line}:sink:${sinks[0].label}`,
        file: r.file,
        line: r.line,
        ...(r.endLine ? { endLine: r.endLine } : {}),
        symbol: sinks[0].label,
        kind: 'sink',
        sinkKind: sinks[0].sinkKind,
        guards,
        sanitizers: sanitizersFor(r.text),
        calls: [],
      }
      registerNode(sinkNode)
      edges.push({ fromId: node.id, toId: sinkNode.id, file: r.file, line: r.line })
    }
  }

  const callsInText = (text: string): string[] => {
    const calls: string[] = []
    for (const match of text.matchAll(
      /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\.\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*\(/g,
    )) {
      calls.push(match[2] ?? match[1])
      if (match[2]) calls.push(`${match[1]}.${match[2]}`)
    }
    return uniq(calls, 40)
  }

  for (const f of files) {
    const lines = f.content.split('\n')
    fileLineTexts.set(f.file, lines)
    const importMap = new Map<string, string>()
    fileImports.set(f.file, importMap)

    const isJsTs = /\.(?:[cm]?[jt]sx?)$/i.test(f.file)
    if (isJsTs) {
      const { ast } = parseJsTsAst(f.content)
      if (ast) {
        const lineOffsets = buildLineOffsets(f.content)
        const fileLines = f.content.split('\n')
        // Imports, require() bindings and env string constants.
        walkAst(ast, node => {
          if (node.type === 'ImportDeclaration' && isAstNode(node.source)) {
            const spec = resolveStringValue(node.source)
            const resolved = spec ? resolveImportSpec(f.file, spec, allFilePaths, tsPaths) : null
            if (resolved && Array.isArray(node.specifiers)) {
              for (const sp of node.specifiers) {
                if (!isAstNode(sp)) continue
                const local = getPropName(sp.local)
                if (local) importMap.set(local, resolved)
              }
            }
          }
          if (
            node.type === 'VariableDeclarator' &&
            isAstNode(node.init) &&
            node.init.type === 'CallExpression'
          ) {
            const callee = getCalleeParts(node.init.callee)
            if (callee[callee.length - 1] === 'require') {
              const spec = resolveStringValue(getCallArgs(node.init)[0])
              const resolved = spec ? resolveImportSpec(f.file, spec, allFilePaths, tsPaths) : null
              const local = getPropName(node.id)
              if (resolved && local) importMap.set(local, resolved)
            }
          }
        })

        walkAst(ast, (node, ancestors) => {
          // Express/Fastify-style route registration: app.get('/x', mw, handler)
          if (node.type === 'CallExpression') {
            const parts = getCalleeParts(node.callee)
            const last = parts[parts.length - 1] ?? ''
            const owner = parts.length === 2 ? parts[0] : undefined
            const routeMethods = ['get', 'post', 'put', 'patch', 'delete', 'all', 'options', 'head']
            if (owner && routeMethods.includes(last.toLowerCase())) {
              const args = getCallArgs(node)
              const routePath = resolveStringValue(args[0])
              if (routePath && routePath.startsWith('/')) {
                const { startLine, endLine, text } = extractBodyRange(
                  node,
                  f.content,
                  lineOffsets,
                  fileLines,
                )
                pendingRoutes.push({
                  file: f.file,
                  line: startLine,
                  endLine,
                  text,
                  method: last.toUpperCase(),
                  routePath,
                  symbol: `${last.toUpperCase()} ${routePath}`,
                  kind: 'entrypoint',
                  guards: collectRouteGuardNames(args.slice(1)),
                  sinks: detectSinksInText(text, options.customSinkPatterns),
                  calls: callsInText(text),
                  owner,
                })
              }
            } else if (owner && last === 'use') {
              const args = getCallArgs(node)
              const prefix = resolveStringValue(args[0])
              const middlewareArgs = prefix && prefix.startsWith('/') ? args.slice(1) : args
              const guards = collectRouteGuardNames(middlewareArgs)
              const lastArg = middlewareArgs[middlewareArgs.length - 1]
              const routerVar =
                isAstNode(lastArg) &&
                (lastArg.type === 'Identifier' || lastArg.type === 'MemberExpression')
                  ? getCalleeParts(lastArg).pop()
                  : undefined
              const isPathful = Boolean(prefix && prefix.startsWith('/'))
              if (routerVar) {
                if (!isPathful) {
                  const globals = fileGlobals.get(f.file) ?? []
                  fileGlobals.set(f.file, uniq([...globals, ...guards], 12))
                }
                const existingLocal = localMounts.get(`${f.file}::${routerVar}`)
                const localMount = {
                  prefix: isPathful ? prefix! : (existingLocal?.prefix ?? ''),
                  guards: uniq([...(existingLocal?.guards ?? []), ...guards], 12),
                }
                if (localMount.prefix || localMount.guards.length)
                  localMounts.set(`${f.file}::${routerVar}`, localMount)
                const targetFile = importMap.get(routerVar)
                if (targetFile && (localMount.prefix || localMount.guards.length)) {
                  const list = fileMounts.get(targetFile) ?? []
                  list.push({ prefix: localMount.prefix, guards: localMount.guards })
                  fileMounts.set(targetFile, list)
                }
              } else if (!isPathful) {
                const globals = fileGlobals.get(f.file) ?? []
                fileGlobals.set(f.file, uniq([...globals, ...guards], 12))
              }
            }

            // tRPC router procedures: router({ orders: protectedProcedure.input(...).query(...) })
            if (['router', 'createTRPCRouter'].includes(last)) {
              const obj = getCallArgs(node)[0]
              if (isAstNode(obj) && obj.type === 'ObjectExpression') {
                const parent = ancestors[ancestors.length - 1]
                const routerName =
                  parent && parent.type === 'VariableDeclarator'
                    ? (getPropName(parent.id) ?? 'router')
                    : 'router'
                for (const prop of getObjectProps(obj)) {
                  let op = 'query'
                  let protectedProc = false
                  const paramNames: string[] = []
                  walkAst(prop.value, inner => {
                    if (inner.type !== 'CallExpression') return
                    const cp = getCalleeParts(inner.callee)
                    const name = cp[cp.length - 1] ?? ''
                    if (['query', 'mutation', 'subscription'].includes(name)) op = name
                    if (
                      cp.some(p =>
                        /protectedProcedure|authedProcedure|privateProcedure|isAuthed/i.test(p),
                      )
                    )
                      protectedProc = true
                    if (name === 'input') {
                      for (const arg of getCallArgs(inner)) {
                        if (
                          isAstNode(arg) &&
                          (arg.type === 'ObjectExpression' || arg.type === 'CallExpression')
                        ) {
                          walkAst(arg, a => {
                            if (a.type === 'ObjectExpression') {
                              for (const p2 of getObjectProps(a)) paramNames.push(p2.key)
                            }
                          })
                        }
                      }
                    }
                  })
                  if (protectedProc) importMap.set('__trpcProtected', '__trpcProtected')
                  const trpcLine = nodeLine(node, f.content, lineOffsets) ?? 1
                  pendingRoutes.push({
                    file: f.file,
                    line: trpcLine,
                    text: fileLines.slice(trpcLine - 1, trpcLine + 24).join('\n'),
                    method: 'POST',
                    routePath: `/trpc/${routerName}.${prop.key}`,
                    symbol: `TRPC ${routerName}.${prop.key}`,
                    kind: 'entrypoint',
                    guards: protectedProc ? ['protectedProcedure'] : [],
                    sinks: detectSinksInText(
                      prop.value && isAstNode(prop.value) ? f.content : '',
                      options.customSinkPatterns,
                    ),
                    calls: paramNames.length ? [] : [],
                    owner: undefined,
                  })
                }
              }
            }
          }

          // NestJS controllers: @Controller('users') class UserController { @Get(':id') ... }
          if (node.type === 'ClassDeclaration' || node.type === 'ClassExpression') {
            const classDecs = decoratorInfo(node)
            const controller = classDecs.find(d => d.name === 'Controller')
            const classPrefix = controller?.argStrings[0] ?? ''
            const classGuards = classDecs
              .filter(d => /Guard|Roles|Secured|PreAuthorize|UseGuards/i.test(d.name))
              .flatMap(d => [d.name, ...d.argStrings, ...collectRouteGuardNames(d.args)])
            const className = getPropName(node.identifier ?? node.id) ?? 'AnonymousClass'
            const bodyNode = isAstNode(node.body) ? node.body : undefined
            const membersRaw: unknown[] = Array.isArray(node.body)
              ? (node.body as unknown[])
              : bodyNode && Array.isArray(bodyNode.body)
                ? (bodyNode.body as unknown[])
                : bodyNode
                  ? Object.values(bodyNode).filter(
                      v => isAstNode(v) && String((v as AstNode).type).startsWith('Class'),
                    )
                  : []
            for (const rawMember of membersRaw) {
              if (!isAstNode(rawMember)) continue
              if (
                ![
                  'ClassMethod',
                  'ClassProperty',
                  'MethodDefinition',
                  'PropertyDefinition',
                ].includes(String(rawMember.type))
              )
                continue
              const methodName = getPropName(rawMember.key ?? rawMember.id) ?? 'method'
              const mDecs = decoratorInfo(rawMember)
              const routeDec = mDecs.find(d => NEST_ROUTE_DECORATORS[d.name])
              const { startLine, endLine, text } = extractBodyRange(
                rawMember,
                f.content,
                lineOffsets,
                fileLines,
              )
              const methodGuards = mDecs
                .filter(d => /Guard|Roles|Secured|PreAuthorize|UseGuards|Auth/i.test(d.name))
                .flatMap(d => [d.name, ...d.argStrings, ...collectRouteGuardNames(d.args)])
              const gs = detectGuardsAndSanitizers(
                text,
                options.customGuardPatterns,
                options.customSanitizerPatterns,
              )
              const guards = uniq([...classGuards, ...methodGuards, ...gs.guards], 20)
              if (routeDec) {
                pendingRoutes.push({
                  file: f.file,
                  line: startLine,
                  endLine,
                  text,
                  method: NEST_ROUTE_DECORATORS[routeDec.name],
                  routePath: joinRoutePath(classPrefix, routeDec.argStrings[0] ?? ''),
                  symbol: `${routeDec.name.toUpperCase()} ${joinRoutePath(classPrefix, routeDec.argStrings[0] ?? '')}`,
                  kind: 'entrypoint',
                  guards,
                  sinks: detectSinksInText(text, options.customSinkPatterns),
                  calls: callsInText(text),
                })
              } else {
                const sinks = detectSinksInText(text, options.customSinkPatterns)
                if (!registeredRouteKeys.has(`${f.file}:${startLine}:${methodName}`)) {
                  registeredRouteKeys.add(`${f.file}:${startLine}:${methodName}`)
                  registerNode({
                    id: `${f.file}:${startLine}:${className}.${methodName}`,
                    file: f.file,
                    line: startLine,
                    endLine,
                    symbol: methodName,
                    kind: sinks.length > 0 ? 'sink' : 'function',
                    ...(sinks[0] ? { sinkKind: sinks[0].sinkKind } : {}),
                    guards,
                    sanitizers: gs.sanitizers,
                    calls: callsInText(text),
                  })
                }
              }
            }
          }

          // GraphQL resolvers: { Query: { order: (...) => ... }, Mutation: {...} }
          if (node.type === 'ObjectExpression') {
            for (const prop of getObjectProps(node)) {
              if (!['Query', 'Mutation', 'Subscription', 'Resolver'].includes(prop.key)) continue
              if (!isAstNode(prop.value) || prop.value.type !== 'ObjectExpression') continue
              for (const resolver of getObjectProps(prop.value)) {
                const resolverValue = isAstNode(resolver.value) ? resolver.value : node
                const line =
                  nodeLine(resolverValue, f.content, lineOffsets) ??
                  nodeLine(node, f.content, lineOffsets) ??
                  1
                const text = fileLines.slice(line - 1, line + 24).join('\n')
                pendingRoutes.push({
                  file: f.file,
                  line,
                  text,
                  method: prop.key === 'Mutation' ? 'POST' : 'POST',
                  routePath: `/graphql#${prop.key}.${resolver.key}`,
                  symbol: `GraphQL ${prop.key}.${resolver.key}`,
                  kind: 'entrypoint',
                  guards: detectGuardsAndSanitizers(
                    text,
                    options.customGuardPatterns,
                    options.customSanitizerPatterns,
                  ).guards,
                  sinks: detectSinksInText(text, options.customSinkPatterns),
                  calls: callsInText(text),
                })
              }
            }
          }

          // Named functions / exported arrow functions / Next.js route handlers.
          let fnName: string | null = null
          let fnNode: AstNode | null = null
          if (node.type === 'FunctionDeclaration') {
            fnName = getPropName(node.identifier ?? node.id)
            fnNode = node
          } else if (
            node.type === 'VariableDeclarator' &&
            isAstNode(node.init) &&
            (node.init.type === 'ArrowFunctionExpression' ||
              node.init.type === 'FunctionExpression')
          ) {
            fnName = getPropName(node.id)
            fnNode = node.init
          }
          if (fnName && fnNode) {
            const { startLine, endLine, text } = extractBodyRange(
              fnNode,
              f.content,
              lineOffsets,
              fileLines,
            )
            const rangeKey = `${f.file}:${startLine}:${fnName}`
            if (registeredRouteKeys.has(rangeKey)) return
            registeredRouteKeys.add(rangeKey)

            const isExported = ancestors.some(
              a =>
                a.type === 'ExportDeclaration' ||
                a.type === 'ExportNamedDeclaration' ||
                a.type === 'ExportDefaultDeclaration',
            )
            const nextRoute = nextRoutePathFromFile(f.file)
            const isHttpVerb = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(fnName)
            const isNextRouteMethod = isExported && isHttpVerb && Boolean(nextRoute)
            const isNextPagesDefault =
              Boolean(nextRoute) &&
              nextRoute?.kind === 'pages' &&
              isExported &&
              /^(?:default|handler)$/i.test(fnName)
            const isServerAction = isExported && f.content.includes('use server')
            const calls: string[] = []
            walkAst(fnNode.body ?? fnNode, inner => {
              if (inner.type === 'CallExpression') {
                const cp = getCalleeParts(inner.callee)
                if (cp.length) {
                  calls.push(cp[cp.length - 1])
                  if (cp.length >= 2) calls.push(cp.join('.'))
                }
              }
            })
            const gs = detectGuardsAndSanitizers(
              text,
              options.customGuardPatterns,
              options.customSanitizerPatterns,
            )
            const sinks = detectSinksInText(text, options.customSinkPatterns)
            if (isNextRouteMethod || isNextPagesDefault) {
              pendingRoutes.push({
                file: f.file,
                line: startLine,
                endLine,
                text,
                method: isNextRouteMethod ? fnName : 'ANY',
                routePath: nextRoute!.routePath,
                symbol: `${isNextRouteMethod ? fnName : 'ANY'} ${nextRoute!.routePath}`,
                kind: 'entrypoint',
                guards: gs.guards,
                sinks,
                calls: uniq(calls, 40),
              })
            } else {
              const kind: CallGraphNodeOut['kind'] = isServerAction
                ? 'entrypoint'
                : sinks.length > 0
                  ? 'sink'
                  : gs.guards.length > 0 && fnName.toLowerCase().includes('require')
                    ? 'guard'
                    : 'function'
              registerNode({
                id: rangeKey,
                file: f.file,
                line: startLine,
                endLine,
                symbol: fnName,
                kind,
                ...(isServerAction
                  ? { routePath: `action:${fnName}`, sinkKind: 'server_action' }
                  : {}),
                ...(sinks[0] ? { sinkKind: sinks[0].sinkKind } : {}),
                guards: gs.guards,
                sanitizers: gs.sanitizers,
                calls: uniq(calls, 40),
              })
            }
          }
        })

        // Next.js middleware matcher -> protect matching routes.
        if (/(?:^|\/)middleware\.[jt]sx?$/i.test(f.file)) {
          const matchers = [...f.content.matchAll(/matcher\s*:\s*\[([^\]]+)\]/g)].flatMap(m =>
            [...m[1].matchAll(/['"]([^'"]+)['"]/g)].map(x => x[1]),
          )
          const prefixGuards = matchers.map(m =>
            m.replace(/\/:path\*?$/, '').replace(/\/\(\.\*\)$/, ''),
          )
          for (const route of pendingRoutes) {
            if (prefixGuards.some(prefix => prefix === '/' || route.routePath.startsWith(prefix))) {
              route.guards = uniq([...route.guards, 'next-middleware'], 20)
            }
          }
          registerNode({
            id: `${f.file}:1:MIDDLEWARE`,
            file: f.file,
            line: 1,
            symbol: 'MIDDLEWARE',
            kind: 'middleware',
            routePath: '/*',
            guards: ['next-middleware'],
            sanitizers: [],
            calls: callsInText(f.content),
          })
        }
        continue
      }
      // Malformed/minified JS or worker deps unavailable: regex fallback still resolves
      // imports, aliases and router mounts so the graph stays useful.
      for (const match of f.content.matchAll(
        /(?:import\s+[^'"]*?from\s*|import\s*|require\s*\(\s*)["']([^"']+)["']/g,
      )) {
        const spec = match[1]
        const resolved = resolveImportSpec(f.file, spec, allFilePaths, tsPaths)
        if (!resolved) continue
        const localName =
          match[0].match(/\bas\s+([A-Za-z_$][A-Za-z0-9_$]*)/)?.[1] ??
          match[0].match(/^\s*import\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from/)?.[1]
        if (localName) importMap.set(localName, resolved)
        const named = match[0].match(/\{([^}]*)\}/)?.[1]
        if (named) {
          for (const part of named.split(',')) {
            const [imported, alias] = part.trim().split(/\s+as\s+/)
            const name = (alias ?? imported)?.trim()
            if (name && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name)) importMap.set(name, resolved)
          }
        }
        const requireBinding = match[0].match(
          /^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/,
        )
        if (requireBinding) importMap.set(requireBinding[1], resolved)
      }
      for (const use of f.content.matchAll(
        /\b([A-Za-z_$][A-Za-z0-9_$]*)\.use\s*\(\s*["']([^"']+)["']\s*,?\s*([^)]*)/g,
      )) {
        const guards = collectTextGuardNames(use[3])
        const routerVar = use[3].match(/([A-Za-z_$][A-Za-z0-9_$]*)\s*$/)?.[1]
        if (!routerVar) continue
        localMounts.set(`${f.file}::${routerVar}`, { prefix: use[2], guards })
        const targetFile = importMap.get(routerVar)
        if (targetFile) {
          const list = fileMounts.get(targetFile) ?? []
          list.push({ prefix: use[2], guards })
          fileMounts.set(targetFile, list)
        }
      }
    }

    // Language-aware structural extraction for Python / Java / Go / Ruby / PHP.
    for (const route of extractNonJsRoutes(f.file, f.content, options)) {
      pendingRoutes.push(route)
    }
  }

  for (const route of pendingRoutes) registerExtractedRoute(route)

  // Link callEdges across files
  const edgeKeys = new Set<string>()
  const resolveBarrelExports = (file: string, symbol: string, depth = 0): string[] => {
    if (depth > 2) return []
    const content = contentByFile.get(file)
    if (!content) return []
    const targets: string[] = []
    for (const match of content.matchAll(
      /export\s*(?:\{[^}]*\}|(?:\*|\w+)\s+as\s+\w+[^;]*?)\s*from\s*["']([^"']+)["']/g,
    )) {
      const resolved = resolveImportSpec(file, match[1], allFilePaths, tsPaths)
      if (resolved && !targets.includes(resolved)) targets.push(resolved)
    }
    for (const match of content.matchAll(/export\s*\*\s*from\s*["']([^"']+)["']/g)) {
      const resolved = resolveImportSpec(file, match[1], allFilePaths, tsPaths)
      if (resolved && !targets.includes(resolved)) targets.push(resolved)
    }
    const out: string[] = []
    for (const target of targets) {
      if (nodesByFileAndSymbol.has(`${target}::${symbol}`)) out.push(target)
      else out.push(...resolveBarrelExports(target, symbol, depth + 1))
    }
    return out
  }
  for (const caller of nodes) {
    const imps = fileImports.get(caller.file)
    for (const calleeSym of caller.calls) {
      if (calleeSym === caller.symbol) continue
      const targetFile = imps?.get(calleeSym)
      const candidates: CallGraphNodeOut[] = []
      if (targetFile) {
        const exact = nodesByFileAndSymbol.get(`${targetFile}::${calleeSym}`)
        if (exact) candidates.push(exact)
        else {
          for (const viaBarrel of resolveBarrelExports(targetFile, calleeSym)) {
            const hit = nodesByFileAndSymbol.get(`${viaBarrel}::${calleeSym}`)
            if (hit) candidates.push(hit)
          }
        }
      }
      const sameFile = nodesByFileAndSymbol.get(`${caller.file}::${calleeSym}`)
      if (sameFile) candidates.push(sameFile)
      if (candidates.length === 0) {
        for (const globalHit of nodesBySymbol.get(calleeSym) ?? []) {
          candidates.push(globalHit)
        }
      }
      for (const callee of candidates.slice(0, 4)) {
        if (callee.id === caller.id) continue
        const key = `${caller.id}->${callee.id}`
        if (edgeKeys.has(key)) continue
        edgeKeys.add(key)
        edges.push({ fromId: caller.id, toId: callee.id, file: caller.file, line: caller.line })
      }
    }
  }

  const taintPaths = computeTaintPaths(nodes, edges, maxDepth, fileLineTexts, options)

  return {
    filesScanned: files.length,
    nodes,
    edges,
    taintPaths,
  }
}
