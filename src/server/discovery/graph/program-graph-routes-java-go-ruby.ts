/**
 * Program Graph — compiled-language framework route extractors (Spring, Gin, Chi, Rails). Each appends raw
 * routes / router definitions to the shared per-file `Extraction`.
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { scanJavaMethodHeaders } from './program-graph-extract-helpers.ts'
import {
  EMPTY_STRINGS,
  MAX_CALL_ARGS_SCAN_BYTES,
  MAX_MIDDLEWARE_PER_ROUTE,
  MAX_MOUNT_PATH_LENGTH,
  MAX_RAILS_LINES,
  MAX_RAW_ROUTES_PER_FILE,
  MAX_ROUTER_MOUNT_DEPTH,
  MAX_SCAN_LINE_LENGTH,
  decoratorGuards,
  findMatching,
  flattenMiddlewareTokens,
  guardsFromMiddleware,
  handlerNameFromToken,
  inputFromSignature,
  joinPathsBounded,
  nextBraceOpen,
  routeParamNames,
  splitTopLevel,
  stringListValue,
  valueOrFallback,
} from './program-graph-helpers.ts'
import type { Extraction, FileExtractCtx } from './program-graph-types.ts'

export function extractSpring(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  if (!/@(?:RestController|Controller|RequestMapping|GetMapping|PostMapping)\b/.test(content))
    return false
  const { braceOpens, braceClose, parenClose } = ctx.delimiters

  // Linear O(n) class scanner + bounded lookback for class-level annotations (no nested quantifier regex).
  for (const match of content.matchAll(/(?<![\w$])class[ \t]{1,16}([A-Za-z_]\w{0,63})\b/g)) {
    if (!ctx.routesRemaining()) break
    const classPos = match.index
    const lookbackStart = Math.max(0, classPos - 2048)
    let headerStart = lookbackStart
    for (let k = classPos - 1; k >= lookbackStart; k -= 1) {
      const ch = content.charCodeAt(k)
      if (ch === 125 || ch === 59) {
        // '}' or ';' ends previous declaration
        headerStart = k + 1
        break
      }
    }
    const classDecorators = content.slice(headerStart, classPos)
    if (!classDecorators.includes('@')) continue

    let basePath = ''
    const reqMapIdx = classDecorators.indexOf('@RequestMapping')
    if (reqMapIdx >= 0) {
      const openRel = classDecorators.indexOf('(', reqMapIdx + 15)
      if (openRel >= 0 && openRel - (reqMapIdx + 15) <= 16) {
        const closeRel = findMatching(classDecorators, openRel, {
          open: '(',
          close: ')',
          maxScan: 512,
        })
        if (closeRel > openRel && closeRel - openRel <= 512) {
          const classBase = classDecorators.slice(openRel + 1, closeRel)
          basePath =
            stringListValue(
              splitTopLevel(classBase, 0, classBase.length).find(
                a => !/method[ \t]{0,8}=/.test(a),
              ) ?? '',
            )[0] ?? ''
        }
      }
    }
    const classGuards = decoratorGuards(classDecorators)
    const bodyOpen = nextBraceOpen(braceOpens, classPos + match[0].length)
    if (bodyOpen < 0) continue
    const bodyClose = braceClose.get(bodyOpen) ?? -1
    if (bodyClose < 0) continue

    const mappingRe = /@(Get|Post|Put|Patch|Delete|Request)Mapping[ \t]{0,16}\(/g
    mappingRe.lastIndex = bodyOpen + 1
    let routeMatch: RegExpExecArray | null
    while ((routeMatch = mappingRe.exec(content)) !== null && routeMatch.index < bodyClose) {
      if (!ctx.routesRemaining() || !ctx.consumeMatchAttempt()) break
      const decoratorStart = routeMatch.index
      const openParen = routeMatch.index + routeMatch[0].length - 1
      const closeParen = parenClose.get(openParen)
      if (closeParen === undefined || closeParen > bodyClose || closeParen - openParen > 1024)
        continue
      const argSlice = content.slice(openParen + 1, closeParen)
      const routeArgs = splitTopLevel(argSlice, 0, argSlice.length)
      const pathToken = routeArgs.find(a => !/method[ \t]{0,8}=/.test(a)) ?? ''
      const routePath = stringListValue(pathToken)[0] ?? ''
      let methods: string[] = []
      const explicit = /RequestMethod\.(\w{1,16})/.exec(argSlice)?.[1]
      if (explicit) methods = [explicit.toUpperCase()]
      else if (routeMatch[1] !== 'Request') methods = [routeMatch[1].toUpperCase()]
      else methods = ['ANY']
      const region = content.slice(decoratorStart, Math.min(bodyClose, decoratorStart + 1500))
      const javaHandlers = scanJavaMethodHeaders(region, true)
      let handler = 'anonymous'
      let signature = ''
      let methodDecorators = ''
      if (javaHandlers.length > 0) {
        const hm = javaHandlers[0]
        handler = hm.name
        const signatureOpen = decoratorStart + hm.openParen
        signature = ctx.argsAtCall(signatureOpen, MAX_CALL_ARGS_SCAN_BYTES).args.join(', ')
        methodDecorators = region.slice(0, hm.index)
      }
      const methodGuards = decoratorGuards(methodDecorators)
      const input = inputFromSignature(signature)
      input.params.push(...routeParamNames(routePath))
      const baseNormalized = joinPathsBounded('', basePath, out.warnings, file)
      const fullPath =
        baseNormalized !== null
          ? joinPathsBounded(baseNormalized, routePath, out.warnings, file)
          : null
      if (fullPath === null) continue
      const combinedGuards = [...new Set([...classGuards, ...methodGuards])].slice(
        0,
        MAX_MIDDLEWARE_PER_ROUTE,
      )
      const line = ctx.lineAt(decoratorStart)
      for (const method of methods) {
        if (
          !ctx.addRoute({
            framework: 'spring',
            method,
            path: fullPath,
            file,
            line,
            handler,
            middleware: combinedGuards,
            guards: combinedGuards,
            input: { ...input, params: [...new Set(input.params)] },
            extraction: 'ast',
          })
        )
          break
      }
    }
  }
  return true
}

export function extractGin(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  if (!/\bgin\.(?:Default|New)[ \t]{0,16}\(/.test(content)) return false
  interface Event {
    index: number
    kind: 'group' | 'route'
    name: string
    method?: string
    path?: string
    args?: string[]
  }
  const events: Event[] = []
  const MAX_GIN_EVENTS = MAX_RAW_ROUTES_PER_FILE * 2 + 256

  for (const match of content.matchAll(
    /(?<![\w$])([A-Za-z_]\w{0,63})[ \t]{0,16}:?=[ \t]{0,16}([A-Za-z_]\w{0,63})[ \t]{0,16}\.[ \t]{0,16}Group[ \t]{0,16}\([ \t]{0,16}(['"])([^'"\r\n]{0,512})\3/g,
  )) {
    if (events.length >= MAX_GIN_EVENTS) break
    events.push({
      index: match.index,
      kind: 'group',
      name: match[1],
      path: match[4],
      args: [match[2]],
    })
  }
  for (const match of content.matchAll(
    /(?<![\w$])([A-Za-z_]\w{0,63})[ \t]{0,16}\.[ \t]{0,16}(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|Any)[ \t]{0,16}\([ \t]{0,16}(['"])([^'"\r\n]{0,512})\3[ \t]{0,16},/g,
  )) {
    if (events.length >= MAX_GIN_EVENTS || !ctx.consumeMatchAttempt()) break
    const open = content.indexOf('(', match.index)
    const { args } = ctx.argsAtCall(open, MAX_CALL_ARGS_SCAN_BYTES)
    events.push({
      index: match.index,
      kind: 'route',
      name: match[1],
      method: match[2],
      path: match[4],
      args,
    })
  }
  events.sort((a, b) => a.index - b.index)

  const prefixes = new Map<string, string>()
  const groupDepth = new Map<string, number>()
  const groupAncestors = new Map<string, Set<string>>()
  let selfGroupWarned = 0
  let depthWarned = false

  for (const event of events) {
    if (!ctx.routesRemaining()) break
    if (event.kind === 'group') {
      const parent = event.args?.[0] ?? ''
      if (event.name === parent) {
        if (selfGroupWarned < 5) {
          ctx.addWarning(
            `Skipped self-referential Gin group "${event.name}" at ${file}:${ctx.lineAt(event.index)}`,
          )
          selfGroupWarned += 1
        }
        continue
      }
      const parentAncestors = groupAncestors.get(parent)
      if (parentAncestors?.has(event.name)) {
        if (selfGroupWarned < 5) {
          ctx.addWarning(
            `Skipped cyclic Gin group "${event.name}" <- "${parent}" at ${file}:${ctx.lineAt(event.index)}`,
          )
          selfGroupWarned += 1
        }
        continue
      }
      const nextDepth = (groupDepth.get(parent) ?? 0) + 1
      if (nextDepth > MAX_ROUTER_MOUNT_DEPTH) {
        if (!depthWarned) {
          ctx.addWarning(`Gin group nesting depth capped at ${MAX_ROUTER_MOUNT_DEPTH} in ${file}`)
          depthWarned = true
        }
        continue
      }
      const nextPrefix = joinPathsBounded(
        prefixes.get(parent) ?? '',
        event.path ?? '',
        out.warnings,
        `${file}:${ctx.lineAt(event.index)}`,
      )
      if (nextPrefix === null) continue
      prefixes.set(event.name, nextPrefix)
      groupDepth.set(event.name, nextDepth)
      const nextAncestors = new Set<string>(parentAncestors)
      nextAncestors.add(parent)
      groupAncestors.set(event.name, nextAncestors)
      continue
    }
    const routeArgs = event.args ?? []
    const middleware =
      routeArgs.length > 2
        ? flattenMiddlewareTokens(routeArgs.slice(1, -1), MAX_MIDDLEWARE_PER_ROUTE)
        : EMPTY_STRINGS
    const handler = handlerNameFromToken(routeArgs[routeArgs.length - 1] ?? 'anonymous')
    const method = event.method === 'Any' ? 'ANY' : (event.method ?? 'ANY')
    const fullPath = joinPathsBounded(
      prefixes.get(event.name) ?? '',
      event.path ?? '',
      out.warnings,
      `${file}:${ctx.lineAt(event.index)}`,
    )
    if (fullPath === null) continue
    if (
      !ctx.addRoute({
        framework: 'gin',
        method,
        path: fullPath,
        file,
        line: ctx.lineAt(event.index),
        handler,
        middleware,
        guards: guardsFromMiddleware(middleware),
        input: valueOrFallback(fullPath),
        extraction: 'ast',
      })
    )
      break
  }
  return true
}

export function extractChi(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  if (!/chi\.(?:NewRouter|Router)/.test(content)) return false
  const prefixes = new Map<string, string>()
  const { braceOpens, braceClose } = ctx.delimiters
  const chiEventRe =
    /(?<![\w$])([A-Za-z_]\w{0,63})[ \t]{0,16}\.[ \t]{0,16}(Route|Mount|Group|With|Get|Post|Put|Patch|Delete|Head|Options|Handle|Any)[ \t]{0,16}\(/g
  const chiWithChainRe =
    /[ \t\r\n]{0,32}\.[ \t\r\n]{0,16}(Get|Post|Put|Patch|Delete|Head|Options|Handle|Any)[ \t\r\n]{0,16}\(/y

  const parseBlock = (start: number, end: number, prefix: string, depth: number) => {
    if (depth > MAX_ROUTER_MOUNT_DEPTH || !ctx.routesRemaining()) return
    let cursor = start
    while (cursor < end && ctx.routesRemaining()) {
      chiEventRe.lastIndex = cursor
      const event = chiEventRe.exec(content)
      if (!event || event.index >= end) break
      if (!ctx.consumeMatchAttempt()) break
      const callIndex = event.index + event[0].length - 1
      const { args, closeIndex } = ctx.argsAtCall(callIndex, MAX_CALL_ARGS_SCAN_BYTES)
      if (closeIndex < 0 || closeIndex > end) break
      const verb = event[2]
      if (verb === 'Route' || verb === 'Mount' || verb === 'Group') {
        const routePath = verb === 'Group' ? '' : stringListValue(args[0])[0]
        if (verb === 'Mount') {
          const child = (args[1] ?? '').trim()
          if (routePath !== undefined && child) {
            const joined = joinPathsBounded(prefix, routePath, out.warnings, file)
            if (joined !== null) prefixes.set(child, joined)
          }
        } else if (routePath !== undefined) {
          const bodyOpen = nextBraceOpen(braceOpens, callIndex)
          if (bodyOpen > 0 && bodyOpen < end) {
            const bodyClose = braceClose.get(bodyOpen) ?? -1
            if (bodyClose > bodyOpen && bodyClose <= end) {
              const nextPrefix = joinPathsBounded(prefix, routePath, out.warnings, file)
              if (nextPrefix !== null) {
                parseBlock(bodyOpen + 1, bodyClose, nextPrefix, depth + 1)
              }
              cursor = bodyClose + 1
              continue
            }
          }
        }
      } else if (verb === 'With') {
        const middleware = flattenMiddlewareTokens(args, MAX_MIDDLEWARE_PER_ROUTE)
        const guards = guardsFromMiddleware(middleware)
        let pos = closeIndex + 1
        let chainSteps = 0
        while (pos < end && chainSteps < 32 && ctx.routesRemaining()) {
          chainSteps += 1
          chiWithChainRe.lastIndex = pos
          const chain = chiWithChainRe.exec(content)
          if (!chain || chain.index >= end) break
          if (!ctx.consumeMatchAttempt()) break
          const chainOpen = pos + chain[0].length - 1
          const chainArgs = ctx.argsAtCall(chainOpen, MAX_CALL_ARGS_SCAN_BYTES)
          if (chainArgs.closeIndex < 0 || chainArgs.closeIndex > end) break
          const routePath = stringListValue(chainArgs.args[0])[0]
          if (routePath !== undefined) {
            const handler = handlerNameFromToken(
              chainArgs.args[chainArgs.args.length - 1] ?? 'anonymous',
            )
            const fullPath = joinPathsBounded(prefix, routePath, out.warnings, file)
            if (fullPath !== null) {
              if (
                !ctx.addRoute({
                  framework: 'chi',
                  method:
                    chain[1] === 'Any' || chain[1] === 'Handle' ? 'ANY' : chain[1].toUpperCase(),
                  path: fullPath,
                  file,
                  line: ctx.lineAt(event.index),
                  handler,
                  middleware,
                  guards,
                  input: valueOrFallback(fullPath),
                  extraction: 'ast',
                })
              )
                break
            }
          }
          pos = chainArgs.closeIndex + 1
        }
        cursor = pos
        continue
      } else {
        const routePath = stringListValue(args[0])[0]
        if (routePath !== undefined) {
          const middleware =
            args.length > 2
              ? flattenMiddlewareTokens(args.slice(1, -1), MAX_MIDDLEWARE_PER_ROUTE)
              : EMPTY_STRINGS
          const handler = handlerNameFromToken(args[args.length - 1] ?? 'anonymous')
          const fullPath = joinPathsBounded(prefix, routePath, out.warnings, file)
          if (fullPath !== null) {
            if (
              !ctx.addRoute({
                framework: 'chi',
                method: verb === 'Handle' || verb === 'Any' ? 'ANY' : verb.toUpperCase(),
                path: fullPath,
                file,
                line: ctx.lineAt(event.index),
                handler,
                middleware,
                guards: guardsFromMiddleware(middleware),
                input: valueOrFallback(fullPath),
                extraction: 'ast',
              })
            )
              break
          }
        }
      }
      cursor = closeIndex + 1
    }
  }
  parseBlock(0, content.length, '', 0)
  return true
}

/** Parse Rails `only: [:index, :show]` linearly without backtracking regexes. */
function parseRailsOnlyActions(line: string): Set<string> | undefined {
  const onlyIdx = line.indexOf('only:')
  if (onlyIdx < 0) return undefined
  const bracketOpen = line.indexOf('[', onlyIdx + 5)
  if (bracketOpen < 0 || bracketOpen - (onlyIdx + 5) > 32) return undefined
  const bracketClose = line.indexOf(']', bracketOpen + 1)
  if (bracketClose < 0 || bracketClose - bracketOpen > 256) return undefined
  const slice = line.slice(bracketOpen + 1, bracketClose)
  const set = new Set<string>()
  for (const m of slice.matchAll(/:(\w{1,32})/g)) {
    set.add(m[1])
    if (set.size >= 16) break
  }
  return set
}

/** Parse a Rails `namespace`/`scope ... do` line in strictly linear O(line.length) time. */
function parseRailsNamespaceLine(
  trimmed: string,
): { segment: string; isModuleScope: boolean } | null {
  // Fast end-of-line check for `do` (optionally followed by block params `|...|` or `# comment`).
  const hashIdx = trimmed.indexOf('#')
  const codePart = (hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed).trimEnd()
  if (!/(?:^|[ \t])do(?:[ \t]*\|[^|]{0,64}\|)?$/.test(codePart)) return null
  const head = /^(namespace|scope)[ \t]+(?::([A-Za-z_]\w{0,63})|(['"])([^'"\r\n]{1,128})\3)/.exec(
    codePart,
  )
  if (!head) return null
  const segment = head[2] ?? head[4] ?? ''
  const isModuleScope = head[1] === 'scope' && /\bmodule:/.test(codePart)
  return { segment, isModuleScope }
}

export function extractRails(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  if (!/Rails\.application\.routes\.draw/.test(content)) return false
  const allLines = content.split('\n')
  const lineCount = Math.min(allLines.length, MAX_RAILS_LINES)
  if (allLines.length > MAX_RAILS_LINES) {
    ctx.addWarning(`Rails routes file truncated at ${MAX_RAILS_LINES} lines in ${file}`)
  }

  // Pass 1 (O(n)): Match every `do` block to its closing `end` so unterminated namespace/scope
  // blocks are detected and rejected instead of nesting all the way to EOF (`R2-H-24`, `R2-H-25`).
  interface OpenBlock {
    lineIdx: number
    indent: number
    isNs: boolean
  }
  const openBlocks: OpenBlock[] = []
  const matchedBlockEnd = new Map<number, number>()
  const parsedNsByLine = new Map<number, { segment: string; isModuleScope: boolean }>()
  let longLineWarned = false

  for (let i = 0; i < lineCount; i += 1) {
    const line = allLines[i]
    if (line.length > MAX_SCAN_LINE_LENGTH) {
      if (!longLineWarned) {
        ctx.addWarning(
          `Skipped oversized Rails line (>${MAX_SCAN_LINE_LENGTH} chars) at ${file}:${i + 1}`,
        )
        longLineWarned = true
      }
      continue
    }
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const indent = line.length - line.trimStart().length

    if (/^end(?:\b|$)/.test(trimmed)) {
      while (openBlocks.length > 0 && openBlocks[openBlocks.length - 1].indent >= indent) {
        const closed = openBlocks.pop()!
        if (closed.isNs) matchedBlockEnd.set(closed.lineIdx, i)
        if (closed.indent === indent) break
      }
      continue
    }

    const ns = parseRailsNamespaceLine(trimmed)
    if (ns) {
      parsedNsByLine.set(i, ns)
      openBlocks.push({ lineIdx: i, indent, isNs: true })
      continue
    }
    // Track non-namespace `do` blocks (e.g. `draw do`, `resources :x do`, `member do`) so their
    // matching `end` closes them rather than prematurely closing an enclosing namespace.
    const hashIdx = trimmed.indexOf('#')
    const codePart = (hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed).trimEnd()
    if (/(?:^|[ \t])do(?:[ \t]*\|[^|]{0,64}\|)?$/.test(codePart)) {
      openBlocks.push({ lineIdx: i, indent, isNs: false })
    }
  }

  const addRoute = (method: string, routePath: string, handler: string, line: number): boolean => {
    if (routePath.length > MAX_MOUNT_PATH_LENGTH) return true
    const normalized = routePath.startsWith('/') ? routePath : `/${routePath}`
    const finalPath = normalizeRouteTemplate(normalized, {
      preserveParamNames: true,
      collapseConcreteIds: false,
    })
    if (finalPath.length > MAX_MOUNT_PATH_LENGTH) return true
    return ctx.addRoute({
      framework: 'rails',
      method,
      path: finalPath,
      file,
      line,
      handler,
      middleware: EMPTY_STRINGS,
      guards: EMPTY_STRINGS,
      input: valueOrFallback(finalPath),
      extraction: 'ast',
    })
  }

  const expandResources = (
    resourcePath: string,
    line: number,
    only?: Set<string>,
    prefix = '',
  ): boolean => {
    const base = joinPathsBounded(prefix, `/${resourcePath}`, out.warnings, `${file}:${line}`)
    if (base === null) return true
    const singular = resourcePath.split('/').pop() ?? resourcePath
    const actions: Array<[string, string, string, string]> = [
      ['index', 'GET', base, `${singular}#index`],
      ['create', 'POST', base, `${singular}#create`],
      ['show', 'GET', `${base}/:id`, `${singular}#show`],
      ['update', 'PATCH', `${base}/:id`, `${singular}#update`],
      ['destroy', 'DELETE', `${base}/:id`, `${singular}#destroy`],
    ]
    for (const [action, method, routePath, handler] of actions) {
      if (only && !only.has(action)) continue
      if (!addRoute(method, routePath, handler, line)) return false
    }
    if (!only) {
      if (!addRoute('GET', `${base}/new`, `${singular}#new`, line)) return false
      if (!addRoute('GET', `${base}/:id/edit`, `${singular}#edit`, line)) return false
    }
    return true
  }

  // Pass 2 (O(n)): Walk lines with bounded namespace stack (max depth 12).
  interface NsFrame {
    endLine: number
    prefix: string
  }
  const nsStack: NsFrame[] = []
  let unterminatedWarned = false
  let depthWarned = false

  for (let i = 0; i < lineCount && ctx.routesRemaining(); i += 1) {
    while (nsStack.length > 0 && i >= nsStack[nsStack.length - 1].endLine) {
      nsStack.pop()
    }
    const line = allLines[i]
    if (line.length > MAX_SCAN_LINE_LENGTH) continue
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const prefix = nsStack.length > 0 ? nsStack[nsStack.length - 1].prefix : ''

    const ns = parsedNsByLine.get(i)
    if (ns) {
      const endLine = matchedBlockEnd.get(i)
      if (endLine === undefined) {
        if (!unterminatedWarned) {
          ctx.addWarning(`Rejected unterminated Rails namespace/scope block at ${file}:${i + 1}`)
          unterminatedWarned = true
        }
        continue
      }
      if (nsStack.length >= MAX_ROUTER_MOUNT_DEPTH) {
        if (!depthWarned) {
          ctx.addWarning(
            `Rails namespace nesting depth capped at ${MAX_ROUTER_MOUNT_DEPTH} in ${file}`,
          )
          depthWarned = true
        }
        i = endLine
        continue
      }
      const nextPrefix = ns.isModuleScope
        ? prefix
        : joinPathsBounded(prefix, ns.segment, out.warnings, `${file}:${i + 1}`)
      if (nextPrefix === null) {
        i = endLine
        continue
      }
      nsStack.push({ endLine, prefix: nextPrefix })
      continue
    }

    const resources = /^resources[ \t]+:(\w{1,64})\b/.exec(trimmed)
    if (resources) {
      const only = parseRailsOnlyActions(trimmed)
      if (!expandResources(resources[1], i + 1, only, prefix)) break
      continue
    }
    const resource = /^resource[ \t]+:(\w{1,64})\b/.exec(trimmed)
    if (resource) {
      const base = joinPathsBounded(prefix, `/${resource[1]}`, out.warnings, `${file}:${i + 1}`)
      if (base === null) continue
      if (!addRoute('GET', base, `${resource[1]}#show`, i + 1)) break
      if (!addRoute('POST', base, `${resource[1]}#create`, i + 1)) break
      if (!addRoute('PATCH', base, `${resource[1]}#update`, i + 1)) break
      if (!addRoute('DELETE', base, `${resource[1]}#destroy`, i + 1)) break
      continue
    }
    const verb = /^(get|post|put|patch|delete|match)[ \t]+(['"])([^'"\r\n]{1,512})\2(.*)$/.exec(
      trimmed,
    )
    if (verb) {
      const tail = verb[4]
      const method =
        verb[1] === 'match'
          ? (/via:[ \t]{0,8}:(\w{1,16})/.exec(tail)?.[1] ?? 'ANY').toUpperCase()
          : verb[1].toUpperCase()
      const to = /to:[ \t]{0,8}['"]([^'"\r\n]{1,128})['"]/.exec(tail)?.[1] ?? 'anonymous'
      const fullPath = joinPathsBounded(prefix, verb[3], out.warnings, `${file}:${i + 1}`)
      if (fullPath !== null) {
        if (!addRoute(method, fullPath, to, i + 1)) break
      }
    }
  }
  return true
}
