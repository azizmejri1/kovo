/**
 * Program Graph — per-file extraction: function bodies (JS/TS, Python, Java/Go brace languages, Ruby),
 * Express-style routers, and the `extractFile` dispatcher over every framework route extractor.
 */
import { extractNestGraphqlResolvers } from './nest-graphql-resolvers.ts'
import {
  AUTH_GUARD_RE,
  CALL_KEYWORDS,
  EMPTY_STRINGS,
  JS_METHOD_MODIFIERS,
  MAX_CALL_ARGS_SCAN_BYTES,
  MAX_CALL_ARG_SCAN_BYTES_PER_FILE,
  MAX_FILE_WARNINGS,
  MAX_FUNCTIONS_PER_FILE,
  MAX_FUNCTION_BODY_SCAN_BYTES,
  MAX_MIDDLEWARE_PER_ROUTE,
  MAX_MIDDLEWARE_PER_ROUTER,
  MAX_MOUNTS_PER_FILE,
  MAX_MOUNT_PATH_LENGTH,
  MAX_RAW_ROUTES_PER_FILE,
  MAX_RAW_ROUTE_BYTES_PER_FILE,
  MAX_ROUTE_MATCH_ATTEMPTS_PER_FILE,
  MAX_SCAN_LINE_LENGTH,
  TENANT_GUARD_RE,
  argsAtCall,
  buildDelimiterIndex,
  buildNewlineOffsets,
  collectCalls,
  flattenMiddlewareTokens,
  guardsFromMiddleware,
  handlerNameFromToken,
  isJsIdentPart,
  isJsIdentStart,
  isWsChar,
  lineAtFromOffsets,
  maskCode,
  nextBraceOpen,
  resolveImportTarget,
  scanJavaMethodHeaders,
  splitTopLevel,
  stringListValue,
  valueOrFallback,
} from './program-graph-helpers.ts'
import type {
  DelimiterIndex,
  Extraction,
  FileExtractCtx,
  MountSpec,
  ProgramFramework,
  ProgramFunction,
  RawRoute,
  RouterDef,
} from './program-graph-types.ts'
import {
  extractChi,
  extractDjango,
  extractGin,
  extractNest,
  extractNext,
  extractPythonRoutes,
  extractRails,
  extractSpring,
} from './program-graph-routes.ts'

function extractJsFunctions(
  file: string,
  content: string,
  sharedDelimiters?: DelimiterIndex,
  sharedNewlineOffsets?: readonly number[],
): ProgramFunction[] {
  const out: ProgramFunction[] = []
  const seen = new Set<number>()
  const newlineOffsets = sharedNewlineOffsets ?? buildNewlineOffsets(content)
  const { braceOpens, braceClose, parenClose } = sharedDelimiters ?? buildDelimiterIndex(content)

  const push = (
    name: string | undefined,
    startIndex: number,
    bodyOpen: number,
    bodyClose: number,
  ) => {
    if (
      out.length >= MAX_FUNCTIONS_PER_FILE ||
      !name ||
      bodyOpen < 0 ||
      bodyClose < 0 ||
      seen.has(startIndex)
    )
      return
    seen.add(startIndex)
    const bodyEnd = Math.min(bodyClose + 1, bodyOpen + MAX_FUNCTION_BODY_SCAN_BYTES)
    const body = content.slice(bodyOpen, bodyEnd)
    out.push({
      name,
      file,
      line: lineAtFromOffsets(newlineOffsets, startIndex, content.length),
      endLine: lineAtFromOffsets(newlineOffsets, bodyClose, content.length),
      startIndex,
      endIndex: bodyClose,
      calls: collectCalls(maskCode(body, false)),
      guardNames: guardIdentifiers(body),
    })
  }

  for (const match of content.matchAll(
    /(?<![\w$])(?:export[ \t]{1,16})?(?:async[ \t]{1,16})?function[ \t]{1,16}([A-Za-z_$][\w$]{0,127})[ \t]{0,16}\(/g,
  )) {
    if (out.length >= MAX_FUNCTIONS_PER_FILE) break
    const name = match[1]
    const openParen = match.index + match[0].length - 1
    const closeParen = parenClose.get(openParen)
    const open = nextBraceOpen(
      braceOpens,
      closeParen !== undefined ? closeParen + 1 : openParen + 1,
    )
    const close = open >= 0 ? (braceClose.get(open) ?? -1) : -1
    push(name, match.index, open, close)
  }
  for (const match of content.matchAll(
    /(?<![\w$])(?:export[ \t]{1,16})?(?:const|let|var)[ \t]{1,16}([A-Za-z_$][\w$]{0,127})[ \t]{0,16}=[ \t]{0,16}(?:async[ \t]{0,16})?/g,
  )) {
    if (out.length >= MAX_FUNCTIONS_PER_FILE) break
    const name = match[1]
    let pos = match.index + match[0].length
    if (pos >= content.length) continue
    const ch = content.charCodeAt(pos)
    if (ch === 40) {
      // '('
      const cp = parenClose.get(pos)
      if (cp === undefined) continue
      pos = cp + 1
    } else if (isJsIdentStart(ch)) {
      pos += 1
      while (pos < content.length && isJsIdentPart(content.charCodeAt(pos))) pos += 1
    } else {
      continue
    }
    while (pos < content.length && isWsChar(content.charCodeAt(pos))) pos += 1
    if (!content.startsWith('=>', pos)) continue
    const afterArrow = pos + 2
    const open = nextBraceOpen(braceOpens, afterArrow)
    if (open >= 0 && open - afterArrow < 200) {
      const close = braceClose.get(open) ?? -1
      push(name, match.index, open, close)
    }
  }

  // Linear-time line scanner for class/object method declarations (replaces backtracking regex).
  let noReturnBraceUntil = -1
  let lineStart = 0
  const len = content.length
  while (lineStart < len) {
    const nl = content.indexOf('\n', lineStart)
    const lineEnd = nl < 0 ? len : nl
    const nextLineStart = nl < 0 ? len : nl + 1

    let p = lineStart
    while (
      p < lineEnd &&
      (content.charCodeAt(p) === 32 || content.charCodeAt(p) === 9 || content.charCodeAt(p) === 13)
    )
      p += 1
    const declStart = p

    let name: string | undefined
    while (p < lineEnd && isJsIdentStart(content.charCodeAt(p))) {
      const tokStart = p
      p += 1
      while (p < lineEnd && isJsIdentPart(content.charCodeAt(p))) p += 1
      const tok = content.slice(tokStart, p)
      const wsStart = p
      while (p < lineEnd && (content.charCodeAt(p) === 32 || content.charCodeAt(p) === 9)) p += 1
      if (p < lineEnd && content.charCodeAt(p) === 40) {
        // '('
        name = tok
        break
      }
      if (p > wsStart && JS_METHOD_MODIFIERS.has(tok)) continue
      break
    }

    if (name && !CALL_KEYWORDS.has(name) && p < lineEnd && content.charCodeAt(p) === 40) {
      const openParen = p
      const closeParen = parenClose.get(openParen)
      if (closeParen !== undefined && closeParen > openParen && closeParen - openParen <= 4096) {
        let k = closeParen + 1
        while (k < len && isWsChar(content.charCodeAt(k))) k += 1
        let ok = true
        if (k < len && content.charCodeAt(k) === 58) {
          // ':' return type annotation
          k += 1
          while (k < len && isWsChar(content.charCodeAt(k))) k += 1
          if (k < noReturnBraceUntil) {
            ok = false
          } else {
            const rtStart = k
            while (k < len) {
              const ck = content.charCodeAt(k)
              if (ck === 123) break // '{'
              if (ck === 125 || ck === 59) {
                // '}' or ';'
                noReturnBraceUntil = k
                ok = false
                break
              }
              k += 1
            }
            if (k >= len) {
              noReturnBraceUntil = len
              ok = false
            } else if (k === rtStart) {
              ok = false
            }
          }
        }
        if (ok && k < len && content.charCodeAt(k) === 123) {
          // '{'
          const paramSlice = content.slice(openParen + 1, closeParen)
          if (!paramSlice.includes(';')) {
            const close = braceClose.get(k) ?? -1
            push(name, declStart, k, close)
          }
        }
      }
    }

    lineStart = nextLineStart
  }
  return out
}

function guardIdentifiers(body: string): string[] {
  const bounded =
    body.length > MAX_FUNCTION_BODY_SCAN_BYTES ? body.slice(0, MAX_FUNCTION_BODY_SCAN_BYTES) : body
  const found: string[] = []
  const seen = new Set<string>()
  for (const match of bounded.matchAll(
    /(?<![\w$])([A-Za-z_$][\w$]{2,127})[ \t\r\n]{0,16}(?:\(|\.)/g,
  )) {
    const name = match[1]
    if (!seen.has(name) && (AUTH_GUARD_RE.test(name) || TENANT_GUARD_RE.test(name))) {
      seen.add(name)
      found.push(name)
      if (found.length >= 12) break
    }
  }
  return found
}

function buildLineStartOffsets(lines: readonly string[]): number[] {
  const starts: number[] = new Array(lines.length + 1)
  let offset = 0
  for (let i = 0; i < lines.length; i += 1) {
    starts[i] = offset
    offset += lines[i].length + 1
  }
  starts[lines.length] = offset
  return starts
}

function extractPythonFunctions(file: string, content: string): ProgramFunction[] {
  const out: ProgramFunction[] = []
  const lines = content.split('\n')
  const lineStarts = buildLineStartOffsets(lines)
  for (let i = 0; i < lines.length && out.length < MAX_FUNCTIONS_PER_FILE; i += 1) {
    const lineText = lines[i]
    if (lineText.length > MAX_SCAN_LINE_LENGTH) continue
    const match =
      /^([ \t]{0,128})(?:async[ \t]{1,16})?def[ \t]{1,16}([A-Za-z_]\w{0,63})[ \t]{0,16}\(/.exec(
        lineText,
      )
    if (!match) continue
    const indent = match[1].length
    let endLine = i
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j]
      if (!line.trim()) continue
      const lineIndent = line.length - line.trimStart().length
      if (lineIndent <= indent) break
      endLine = j
    }
    const startIndex = lineStarts[i]
    const endIndex = Math.min(content.length, lineStarts[endLine + 1] - 1)
    const body = content.slice(
      startIndex,
      Math.min(endIndex, startIndex + MAX_FUNCTION_BODY_SCAN_BYTES),
    )
    out.push({
      name: match[2],
      file,
      line: i + 1,
      endLine: endLine + 1,
      startIndex,
      endIndex,
      calls: collectCalls(maskCode(body, true)),
      guardNames: guardIdentifiers(body),
    })
  }
  return out
}

function extractBraceFunctions(
  file: string,
  content: string,
  language: 'java' | 'go',
  sharedDelimiters?: DelimiterIndex,
  sharedNewlineOffsets?: readonly number[],
): ProgramFunction[] {
  const out: ProgramFunction[] = []
  const newlineOffsets = sharedNewlineOffsets ?? buildNewlineOffsets(content)
  const { braceOpens, braceClose, parenClose } = sharedDelimiters ?? buildDelimiterIndex(content)

  const emit = (name: string, startIndex: number, openParen: number) => {
    if (out.length >= MAX_FUNCTIONS_PER_FILE || !name || CALL_KEYWORDS.has(name)) return
    const closeParen = parenClose.get(openParen)
    const open = nextBraceOpen(
      braceOpens,
      closeParen !== undefined ? closeParen + 1 : openParen + 1,
    )
    if (open < 0) return
    const close = braceClose.get(open) ?? -1
    if (close < 0) return
    const body = content.slice(open, Math.min(close + 1, open + MAX_FUNCTION_BODY_SCAN_BYTES))
    out.push({
      name,
      file,
      line: lineAtFromOffsets(newlineOffsets, startIndex, content.length),
      endLine: lineAtFromOffsets(newlineOffsets, close, content.length),
      startIndex,
      endIndex: close,
      calls: collectCalls(maskCode(body, false)),
      guardNames: guardIdentifiers(body),
    })
  }

  if (language === 'go') {
    for (const match of content.matchAll(
      /(?<![\w$])func[ \t]{1,16}(?:\([^)\n]{0,200}\)[ \t]{0,16})?([A-Za-z_]\w{0,63})[ \t]{0,16}\(/g,
    )) {
      if (out.length >= MAX_FUNCTIONS_PER_FILE) break
      emit(match[1], match.index, match.index + match[0].length - 1)
    }
    return out
  }

  for (const header of scanJavaMethodHeaders(content, false)) {
    if (out.length >= MAX_FUNCTIONS_PER_FILE) break
    emit(header.name, header.index, header.openParen)
  }
  return out
}

function extractRubyFunctions(file: string, content: string): ProgramFunction[] {
  const out: ProgramFunction[] = []
  const lines = content.split('\n')
  const lineStarts = buildLineStartOffsets(lines)
  for (let i = 0; i < lines.length && out.length < MAX_FUNCTIONS_PER_FILE; i += 1) {
    const lineText = lines[i]
    if (lineText.length > MAX_SCAN_LINE_LENGTH) continue
    const match = /^([ \t]{0,128})def[ \t]{1,16}([A-Za-z_]\w{0,63}[?!=]?)/.exec(lineText)
    if (!match) continue
    const indent = match[1].length
    let endLine = i
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j]
      if (/^[ \t]{0,128}end\b/.test(line) && line.length - line.trimStart().length <= indent) break
      endLine = j
    }
    const startIndex = lineStarts[i]
    const endIndex = Math.min(content.length, lineStarts[endLine + 1] - 1)
    const body = content.slice(
      startIndex,
      Math.min(endIndex, startIndex + MAX_FUNCTION_BODY_SCAN_BYTES),
    )
    out.push({
      name: match[2],
      file,
      line: i + 1,
      endLine: endLine + 1,
      startIndex,
      endIndex,
      calls: collectCalls(maskCode(body, true)),
      guardNames: guardIdentifiers(body),
    })
  }
  return out
}

export function languageOfFile(file: string): 'js' | 'python' | 'java' | 'go' | 'ruby' | 'unknown' {
  const lower = file.toLowerCase()
  if (/\.(?:[cm]?[jt]sx?)$/.test(lower)) return 'js'
  if (lower.endsWith('.py')) return 'python'
  if (lower.endsWith('.java') || lower.endsWith('.kt')) return 'java'
  if (lower.endsWith('.go')) return 'go'
  if (lower.endsWith('.rb')) return 'ruby'
  return 'unknown'
}

function extractFunctions(
  file: string,
  content: string,
  sharedDelimiters?: DelimiterIndex,
  sharedNewlineOffsets?: readonly number[],
): ProgramFunction[] {
  switch (languageOfFile(file)) {
    case 'js':
      return extractJsFunctions(file, content, sharedDelimiters, sharedNewlineOffsets)
    case 'python':
      return extractPythonFunctions(file, content)
    case 'java':
      return extractBraceFunctions(file, content, 'java', sharedDelimiters, sharedNewlineOffsets)
    case 'go':
      return extractBraceFunctions(file, content, 'go', sharedDelimiters, sharedNewlineOffsets)
    case 'ruby':
      return extractRubyFunctions(file, content)
    default:
      return []
  }
}

const EXPRESS_METHOD_RE =
  /(?<![\w$])([A-Za-z_$][\w$]{0,127})[ \t\r\n]{0,16}\.[ \t\r\n]{0,16}(get|post|put|patch|delete|options|head|all|route)[ \t\r\n]{0,16}\(/g
const EXPRESS_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all'])

function extractExpressLike(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): void {
  const routers = new Map<string, RouterDef>()
  const routerMwSets = new Map<string, Set<string>>()
  let mwCapWarned = false
  const framework: ProgramFramework = /\bfastify\b/i.test(content) ? 'fastify' : 'express'
  const routerKey = (name: string) => `${file}#${name}`
  const exportNames = new Set<string>()
  for (const exportMatch of content.matchAll(
    /(?:module\.exports[ \t]{0,16}=|export[ \t]{1,16}default[ \t]{1,16}|export[ \t]{0,16}\{[^}]{0,512}\b)[ \t]{0,16}([A-Za-z_$][\w$]{0,127})/g,
  )) {
    exportNames.add(exportMatch[1])
  }
  const importTargets = new Map<string, string>()
  for (const importMatch of content.matchAll(
    /(?<![\w$])import[ \t]{1,16}([A-Za-z_$][\w$]{0,127})[ \t]{1,16}from[ \t]{1,16}(['"])([^'"\r\n]{1,256})\2/g,
  )) {
    const target = resolveImportTarget(file, importMatch[3])
    if (target) importTargets.set(importMatch[1], target)
  }
  for (const importMatch of content.matchAll(
    /(?<![\w$])(?:const|let|var)[ \t]{1,16}([A-Za-z_$][\w$]{0,127})[ \t]{0,16}=[ \t]{0,16}require[ \t]{0,16}\([ \t]{0,16}(['"])([^'"\r\n]{1,256})\2[ \t]{0,16}\)/g,
  )) {
    const target = resolveImportTarget(file, importMatch[3])
    if (target) importTargets.set(importMatch[1], target)
  }

  const registerRouter = (name: string) => {
    if (routers.has(name) || routers.size >= 256) return
    const router: RouterDef = {
      key: routerKey(name),
      name,
      file,
      prefix: '',
      middleware: [],
      exported: exportNames.has(name),
    }
    routers.set(name, router)
    routerMwSets.set(name, new Set())
    out.routers.push(router)
  }
  for (const match of content.matchAll(
    /(?<![\w$])(?:const|let|var)[ \t]{1,16}([A-Za-z_$][\w$]{0,127})[ \t]{0,16}=[ \t]{0,16}(?:express[ \t]{0,16}\.[ \t]{0,16})?(?:Router|router)[ \t]{0,16}\(/g,
  )) {
    registerRouter(match[1])
  }
  for (const match of content.matchAll(
    /(?<![\w$])(?:const|let|var)[ \t]{1,16}([A-Za-z_$][\w$]{0,127})[ \t]{0,16}=[ \t]{0,16}(?:express|Fastify|fastify)[ \t]{0,16}\(/g,
  )) {
    registerRouter(match[1])
  }
  if (!routers.size) return

  // Mounts and router-level middleware.
  for (const match of content.matchAll(
    /(?<![\w$])([A-Za-z_$][\w$]{0,127})[ \t\r\n]{0,16}\.[ \t\r\n]{0,16}use[ \t\r\n]{0,16}\(/g,
  )) {
    const parent = routers.get(match[1])
    if (!parent) continue
    if (!ctx.consumeMatchAttempt()) break
    const open = match.index + match[0].length - 1
    const { args } = ctx.argsAtCall(open, MAX_CALL_ARGS_SCAN_BYTES)
    if (!args.length) continue
    const childToken = args[args.length - 1]?.trim() ?? ''
    const childName = /^([A-Za-z_$][\w$]{0,127})$/.exec(childToken)?.[1]
    const child = childName ? routers.get(childName) : undefined
    if (args.length >= 2 && (child || childName)) {
      const mountPaths = stringListValue(args[0])
      const middleware = flattenMiddlewareTokens(args.slice(1, -1), MAX_MIDDLEWARE_PER_ROUTE)
      const line = ctx.lineAt(match.index)
      for (const mountPath of mountPaths.length ? mountPaths : ['']) {
        if (
          !ctx.addMount({
            parentKey: parent.key,
            parentFile: file,
            parentName: match[1],
            ...(child ? { childKey: child.key } : {}),
            childName: childName ?? childToken,
            childFile:
              childName && importTargets.has(childName) ? importTargets.get(childName) : file,
            prefix: mountPath.slice(0, MAX_MOUNT_PATH_LENGTH),
            middleware,
            file,
            line,
          })
        )
          break
      }
    } else {
      const mwSet = routerMwSets.get(match[1])!
      if (parent.middleware.length >= MAX_MIDDLEWARE_PER_ROUTER) {
        if (!mwCapWarned) {
          ctx.addWarning(
            `Router middleware capped at ${MAX_MIDDLEWARE_PER_ROUTER} entries in ${file}`,
          )
          mwCapWarned = true
        }
        continue
      }
      const remaining = MAX_MIDDLEWARE_PER_ROUTER - parent.middleware.length
      const middleware = flattenMiddlewareTokens(args, remaining + 1)
      for (const name of middleware) {
        if (parent.middleware.length >= MAX_MIDDLEWARE_PER_ROUTER) {
          if (!mwCapWarned) {
            ctx.addWarning(
              `Router middleware capped at ${MAX_MIDDLEWARE_PER_ROUTER} entries in ${file}`,
            )
            mwCapWarned = true
          }
          break
        }
        if (!mwSet.has(name)) {
          mwSet.add(name)
          parent.middleware.push(name)
        }
      }
    }
  }

  // Fastify object routes.
  for (const match of content.matchAll(
    /(?<![\w$])([A-Za-z_$][\w$]{0,127})[ \t\r\n]{0,16}\.[ \t\r\n]{0,16}route[ \t\r\n]{0,16}\([ \t\r\n]{0,16}\{/g,
  )) {
    if (!ctx.routesRemaining()) break
    const parent = routers.get(match[1])
    if (!parent) continue
    if (!ctx.consumeMatchAttempt()) break
    const open = match.index + match[0].length - 1
    const close = ctx.findBraceClose(open)
    if (close < 0 || close - open > 16_384) continue
    const object = content.slice(open, close + 1)
    const url = /(?<![\w$])url[ \t]{0,16}:[ \t]{0,16}(['"`])([^'"`\r\n]{1,512})\1/.exec(object)?.[2]
    if (!url) continue
    const methodRaw =
      /(?<![\w$])method[ \t]{0,16}:[ \t]{0,16}(?:\[([^\]]{0,256})\]|(['"`])([A-Za-z]{1,16})\2)/.exec(
        object,
      )
    const methods = methodRaw
      ? methodRaw[1]
        ? stringListValue(`[${methodRaw[1]}]`)
            .map(m => m.toUpperCase())
            .slice(0, 12)
        : [methodRaw[3].toUpperCase()]
      : ['ANY']
    const preHandler =
      /(?<![\w$])preHandler[ \t]{0,16}:[ \t]{0,16}(\[[^\]]{0,1024}\]|[A-Za-z_$][\w$]{0,63}(?:[ \t]{0,8},[ \t]{0,8}[A-Za-z_$][\w$]{0,63}){0,16})/.exec(
        object,
      )?.[1]
    const middleware = preHandler
      ? flattenMiddlewareTokens(
          splitTopLevel(preHandler, 0, preHandler.length),
          MAX_MIDDLEWARE_PER_ROUTE,
        )
      : EMPTY_STRINGS
    const guards = guardsFromMiddleware(middleware)
    const handler =
      /(?<![\w$])handler[ \t]{0,16}:[ \t]{0,16}([^,}\r\n]{1,128})/.exec(object)?.[1]?.trim() ??
      'anonymous'
    const line = ctx.lineAt(match.index)
    for (const method of methods) {
      if (
        !ctx.addRoute({
          framework: 'fastify',
          method,
          path: url,
          file,
          line,
          handler,
          routerKey: parent.key,
          middleware,
          guards,
          input: valueOrFallback(url),
          extraction: 'ast',
        })
      )
        break
    }
  }

  // Method routes (including `.route('/x').get(...)` chains).
  for (const match of content.matchAll(EXPRESS_METHOD_RE)) {
    if (!ctx.routesRemaining()) break
    const parent = routers.get(match[1])
    if (!parent) continue
    const method = match[2].toLowerCase()
    if (method === 'route') continue
    if (!ctx.consumeMatchAttempt()) break
    const open = match.index + match[0].length - 1
    const { args } = ctx.argsAtCall(open, MAX_FUNCTION_BODY_SCAN_BYTES)
    if (!args.length) continue
    const routePaths = stringListValue(args[0])
    const routeLine = ctx.lineAt(match.index)
    if (!routePaths.length) {
      ctx.addWarning(`Skipped non-literal Express/Fastify route at ${file}:${routeLine}`)
      continue
    }
    const middleware =
      args.length > 2
        ? flattenMiddlewareTokens(args.slice(1, -1), MAX_MIDDLEWARE_PER_ROUTE)
        : EMPTY_STRINGS
    const guards = guardsFromMiddleware(middleware)
    const handlerToken = args[args.length - 1] ?? 'anonymous'
    let handler = handlerNameFromToken(handlerToken)
    if (
      handler === 'anonymous' &&
      /=>|\bfunction\b/.test(handlerToken.slice(0, 256)) &&
      out.functions.length < MAX_FUNCTIONS_PER_FILE
    ) {
      const syntheticName = `inline_${method}_${routeLine}`
      const tokenOffset = handlerToken.length <= 4096 ? content.indexOf(handlerToken, open) : open
      const bodyStart = tokenOffset >= 0 ? tokenOffset : open
      const bodyEnd = bodyStart + handlerToken.length
      const boundedToken =
        handlerToken.length > MAX_FUNCTION_BODY_SCAN_BYTES
          ? handlerToken.slice(0, MAX_FUNCTION_BODY_SCAN_BYTES)
          : handlerToken
      out.functions.push({
        name: syntheticName,
        file,
        line: routeLine,
        endLine: ctx.lineAt(Math.min(content.length - 1, bodyEnd)),
        startIndex: bodyStart,
        endIndex: Math.min(content.length, bodyEnd),
        calls: collectCalls(maskCode(boundedToken, false)),
        guardNames: guardIdentifiers(boundedToken),
      })
      handler = syntheticName
    }
    for (const routePath of routePaths) {
      if (
        !ctx.addRoute({
          framework,
          method: method === 'all' ? 'ANY' : method.toUpperCase(),
          path: routePath,
          file,
          line: routeLine,
          handler,
          routerKey: parent.key,
          middleware,
          guards,
          input: valueOrFallback(routePath),
          extraction: 'ast',
        })
      )
        break
    }
  }

  // `.route('/x').get(auth, handler).post(handler)` chains.
  const chainStickyRe = /[ \t\r\n]{0,32}\.[ \t\r\n]{0,16}([A-Za-z_$][\w$]{0,127})[ \t\r\n]{0,16}\(/y
  for (const match of content.matchAll(
    /(?<![\w$])([A-Za-z_$][\w$]{0,127})[ \t\r\n]{0,16}\.[ \t\r\n]{0,16}route[ \t\r\n]{0,16}\([ \t\r\n]{0,16}(['"`])([^'"`\r\n]{1,512})\2[ \t\r\n]{0,16}\)/g,
  )) {
    if (!ctx.routesRemaining()) break
    const parent = routers.get(match[1])
    if (!parent) continue
    if (!ctx.consumeMatchAttempt()) break
    const basePath = match[3]
    const routeLine = ctx.lineAt(match.index)
    let pos = match.index + match[0].length
    let chainSteps = 0
    while (pos < content.length && chainSteps < 32 && ctx.routesRemaining()) {
      chainSteps += 1
      chainStickyRe.lastIndex = pos
      const chain = chainStickyRe.exec(content)
      if (!chain) break
      const chainMethod = chain[1].toLowerCase()
      if (!EXPRESS_METHODS.has(chainMethod) && chainMethod !== 'route') break
      if (!ctx.consumeMatchAttempt()) break
      const chainOpen = pos + chain[0].length - 1
      const { args, closeIndex } = ctx.argsAtCall(chainOpen, MAX_FUNCTION_BODY_SCAN_BYTES)
      if (closeIndex < 0) break
      if (chainMethod !== 'route' && args.length) {
        const middleware =
          args.length > 1
            ? flattenMiddlewareTokens(args.slice(0, -1), MAX_MIDDLEWARE_PER_ROUTE)
            : EMPTY_STRINGS
        const guards = guardsFromMiddleware(middleware)
        const handler = handlerNameFromToken(args[args.length - 1])
        if (
          !ctx.addRoute({
            framework: 'express',
            method: chainMethod === 'all' ? 'ANY' : chainMethod.toUpperCase(),
            path: basePath,
            file,
            line: routeLine,
            handler,
            routerKey: parent.key,
            middleware,
            guards,
            input: valueOrFallback(basePath),
            extraction: 'ast',
          })
        )
          break
      }
      pos = closeIndex + 1
    }
  }
}

export function extractFile(
  file: string,
  content: string,
  remainingRouteBudget = MAX_RAW_ROUTES_PER_FILE,
): Extraction {
  const out: Extraction = {
    routes: [],
    routers: [],
    mounts: [],
    functions: [],
    globalMiddleware: [],
    warnings: [],
  }
  const lang = languageOfFile(file)
  const normalized = file.replaceAll('\\', '/')
  const newlineOffsets = buildNewlineOffsets(content)
  const delimiters: DelimiterIndex =
    lang === 'js' || lang === 'python' || lang === 'java' || lang === 'go'
      ? buildDelimiterIndex(content, {
          hashComments: lang === 'python',
          cComments: lang !== 'python',
        })
      : { braceOpens: [], braceClose: new Map(), parenClose: new Map(), bracketClose: new Map() }
  const routeLimit = Math.max(0, Math.min(MAX_RAW_ROUTES_PER_FILE, remainingRouteBudget))
  let rawRouteBytes = 0
  let matchAttempts = 0
  let argScanBytes = 0
  let routeBudgetExhausted = routeLimit <= 0
  let matchBudgetWarned = false
  let argScanBudgetWarned = false
  let routeCapWarned = false
  let byteCapWarned = false
  let pathCapWarned = false
  let mountCapWarned = false

  const consumeArgScanBytes = (bytes: number): boolean => {
    argScanBytes += Math.max(1, bytes)
    if (argScanBytes > MAX_CALL_ARG_SCAN_BYTES_PER_FILE) {
      if (!argScanBudgetWarned) {
        if (out.warnings.length < MAX_FILE_WARNINGS) {
          out.warnings.push(
            `Call argument scan budget (${MAX_CALL_ARG_SCAN_BYTES_PER_FILE} bytes) exceeded in ${file}`,
          )
        }
        argScanBudgetWarned = true
      }
      return false
    }
    return true
  }

  const ctx: FileExtractCtx = {
    file,
    delimiters,
    lineAt: (index: number) => lineAtFromOffsets(newlineOffsets, index, content.length),
    addWarning: (msg: string) => {
      if (out.warnings.length < MAX_FILE_WARNINGS) out.warnings.push(msg)
    },
    routesRemaining: () => !routeBudgetExhausted,
    consumeMatchAttempt: () => {
      matchAttempts += 1
      if (matchAttempts > MAX_ROUTE_MATCH_ATTEMPTS_PER_FILE) {
        routeBudgetExhausted = true
        if (!matchBudgetWarned) {
          ctx.addWarning(
            `Route match attempt budget capped at ${MAX_ROUTE_MATCH_ATTEMPTS_PER_FILE} in ${file}`,
          )
          matchBudgetWarned = true
        }
        return false
      }
      return true
    },
    argsAtCall: (openParenIndex: number, maxSpan = MAX_CALL_ARGS_SCAN_BYTES) =>
      argsAtCall(content, openParenIndex, {
        delimiters,
        maxSpan,
        consumeScanBytes: consumeArgScanBytes,
      }),
    findBraceClose: (openBraceIndex: number) => delimiters.braceClose.get(openBraceIndex) ?? -1,
    addRoute: (route: RawRoute) => {
      if (routeBudgetExhausted) return false
      if (out.routes.length >= routeLimit) {
        routeBudgetExhausted = true
        if (!routeCapWarned) {
          ctx.addWarning(`Raw routes capped at ${routeLimit} in ${file}`)
          routeCapWarned = true
        }
        return false
      }
      if (route.path.length > MAX_MOUNT_PATH_LENGTH) {
        if (!pathCapWarned) {
          ctx.addWarning(`Skipped route path exceeding ${MAX_MOUNT_PATH_LENGTH} chars in ${file}`)
          pathCapWarned = true
        }
        return true
      }
      let mwBytes = 0
      for (const m of route.middleware) mwBytes += m.length
      rawRouteBytes += route.path.length + route.handler.length + mwBytes + 64
      if (rawRouteBytes > MAX_RAW_ROUTE_BYTES_PER_FILE) {
        routeBudgetExhausted = true
        if (!byteCapWarned) {
          ctx.addWarning(
            `Raw route byte budget (${MAX_RAW_ROUTE_BYTES_PER_FILE} bytes) exceeded in ${file}`,
          )
          byteCapWarned = true
        }
        return false
      }
      out.routes.push(route)
      return true
    },
    addMount: (mount: MountSpec) => {
      if (out.mounts.length >= MAX_MOUNTS_PER_FILE) {
        if (!mountCapWarned) {
          ctx.addWarning(`Router mounts capped at ${MAX_MOUNTS_PER_FILE} in ${file}`)
          mountCapWarned = true
        }
        return false
      }
      out.mounts.push(mount)
      return true
    },
  }

  out.functions = extractFunctions(file, content, delimiters, newlineOffsets)

  if (lang === 'js') {
    if (extractNext(normalized, content, out, ctx)) return out
    if (
      [extractNest(file, content, out, ctx), extractNestGraphqlResolvers(file, content, ctx)].some(
        Boolean,
      )
    )
      return out
    extractExpressLike(file, content, out, ctx)
    if (/(?:^|\/)middleware\.[jt]sx?$/.test(normalized)) out.globalMiddleware.push('middleware')
    return out
  }
  if (lang === 'python') {
    extractPythonRoutes(file, content, out, ctx)
    extractDjango(file, content, out, ctx)
    return out
  }
  if (lang === 'java') {
    extractSpring(file, content, out, ctx)
    return out
  }
  if (lang === 'go') {
    extractGin(file, content, out, ctx)
    extractChi(file, content, out, ctx)
    return out
  }
  if (lang === 'ruby') {
    extractRails(file, content, out, ctx)
    return out
  }
  return out
}
