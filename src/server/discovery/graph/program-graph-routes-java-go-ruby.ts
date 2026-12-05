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
  stringLiteralValue,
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

// ---------------------------------------------------------------------------------------------- Go routers

/** Router -> its mounted prefix, nesting depth, and inherited group middleware. */
interface GoRouterScope {
  prefix: string
  depth: number
  middleware: string[]
}
type GoScope = Map<string, GoRouterScope>
interface GoSelectorCall {
  name: string
  open: number
  close: number
}
interface GoWalk {
  file: string
  content: string
  out: Extraction
  ctx: FileExtractCtx
  framework: 'gin' | 'chi' | 'unknown'
  /** Library-gated file: an unbound receiver with a route-shaped call is a router (function-param routers). */
  openReceivers: boolean
  selfWarned: number
  depthWarned: boolean
}

const GO_ROUTE_METHODS: ReadonlyMap<string, string> = new Map([
  ...['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].flatMap(m => [
    [m, m] as const,
    [m[0] + m.slice(1).toLowerCase(), m] as const,
  ]),
  ['Any', 'ANY'],
  ['Handle', 'ANY'],
  ['HandleFunc', 'ANY'],
])
const GO_CHAIN_METHODS: ReadonlySet<string> = new Set(['Group', 'Route', 'With', 'Use'])

const isGoIdStart = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '_')
const isGoIdChar = (c: string | undefined): boolean =>
  isGoIdStart(c) || (c !== undefined && c >= '0' && c <= '9')

/** End of the Go string / rune / raw-string literal or comment starting at `i` (`i` when none starts there). */
function skipGoLexeme(text: string, i: number, end: number): number {
  const c = text[i]
  if (c === '"' || c === "'") {
    let j = i + 1
    while (j < end && text[j] !== c && text[j] !== '\n') j += text[j] === '\\' ? 2 : 1
    return Math.min(end, j + 1)
  }
  const close = c === '`' ? text.indexOf('`', i + 1) : -2
  if (close !== -2) return close < 0 || close >= end ? end : close + 1
  if (c !== '/' || (text[i + 1] !== '/' && text[i + 1] !== '*')) return i
  const stop = text[i + 1] === '/' ? text.indexOf('\n', i) : text.indexOf('*/', i + 2) + 1
  return stop <= 0 || stop >= end ? end : stop + 1
}

function skipGoSpace(text: string, i: number, end: number): number {
  while (i < end && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r' || text[i] === '\n'))
    i += 1
  return i
}

/** `.name(...)` selector call right after an expression ending at `from`. */
function goSelectorCall(w: GoWalk, from: number, end: number): GoSelectorCall | null {
  const { content: text } = w
  const dot = skipGoSpace(text, from, end)
  if (text[dot] !== '.') return null
  const start = skipGoSpace(text, dot + 1, end)
  let stop = start
  while (stop < end && isGoIdChar(text[stop])) stop += 1
  const open = skipGoSpace(text, stop, end)
  if (stop === start || text[open] !== '(') return null
  const close = w.ctx.delimiters.parenClose.get(open) ?? -1
  return close > open && close < end ? { name: text.slice(start, stop), open, close } : null
}

/** Next `recv.name(...)` call in `[from, end)`, skipping strings, raw strings, runes, and comments. */
function nextGoCall(
  w: GoWalk,
  from: number,
  end: number,
): (GoSelectorCall & { recv: string; at: number }) | null {
  const text = w.content
  for (let i = from; i < end;) {
    const skipped = skipGoLexeme(text, i, end)
    if (skipped !== i) {
      i = skipped
      continue
    }
    if (!isGoIdStart(text[i])) {
      i += 1
      continue
    }
    let k = i
    while (k < end && isGoIdChar(text[k])) k += 1
    const call = text[i - 1] === '.' || isGoIdChar(text[i - 1]) ? null : goSelectorCall(w, k, end)
    if (call) return { ...call, recv: text.slice(i, k), at: i }
    i = k
  }
  return null
}

/** `x :=` / `x =` directly before `at` (the assigned identifier, or ''). */
function goAssignedName(text: string, at: number): string {
  let i = at - 1
  while (i >= 0 && (text[i] === ' ' || text[i] === '\t')) i -= 1
  if (text[i] !== '=' || '=!<>+-*/%&|^'.includes(text[i - 1] ?? '')) return ''
  i -= text[i - 1] === ':' ? 2 : 1
  while (i >= 0 && (text[i] === ' ' || text[i] === '\t')) i -= 1
  const stop = i + 1
  while (i >= 0 && isGoIdChar(text[i])) i -= 1
  return isGoIdStart(text[i + 1]) ? text.slice(i + 1, stop) : ''
}

/** Top-level argument spans of the call `(open, close)`, jumping nested delimiters and literals. */
function goArgs(w: GoWalk, open: number, close: number): Array<{ s: number; e: number }> {
  const { content: text, ctx } = w
  const out: Array<{ s: number; e: number }> = []
  let s = open + 1
  for (let i = open + 1; i < close && out.length < MAX_MIDDLEWARE_PER_ROUTE + 2; i += 1) {
    const skipped = skipGoLexeme(text, i, close)
    if (skipped !== i) i = skipped - 1
    else if (text[i] === '(') i = ctx.delimiters.parenClose.get(i) ?? i
    else if (text[i] === '{') i = ctx.delimiters.braceClose.get(i) ?? i
    else if (text[i] === '[') i = ctx.delimiters.bracketClose.get(i) ?? i
    else if (text[i] === ',') {
      out.push({ s, e: i })
      s = i + 1
    }
  }
  if (out.length < MAX_MIDDLEWARE_PER_ROUTE + 2 && text.slice(s, close).trim())
    out.push({ s, e: close })
  return out
}

const goArgText = (w: GoWalk, a: { s: number; e: number }): string =>
  w.content.slice(a.s, Math.min(a.e, a.s + MAX_SCAN_LINE_LENGTH)).trim()

/** `func(p T) { body }` argument -> callback parameter name and body braces. */
function goFuncLit(
  w: GoWalk,
  a: { s: number; e: number },
): { param: string; open: number; close: number } | null {
  const text = w.content
  const s = skipGoSpace(text, a.s, a.e)
  const paren = skipGoSpace(text, s + 4, a.e)
  if (!text.startsWith('func', s) || text[paren] !== '(') return null
  const paramsClose = w.ctx.delimiters.parenClose.get(paren) ?? -1
  const open = paramsClose < 0 ? -1 : nextBraceOpen(w.ctx.delimiters.braceOpens, paramsClose)
  const close = open < 0 ? -1 : w.ctx.findBraceClose(open)
  if (open < 0 || close < 0 || close >= a.e) return null
  let p = skipGoSpace(text, paren + 1, paramsClose)
  const ps = p
  while (p < paramsClose && isGoIdChar(text[p])) p += 1
  return { param: text.slice(ps, p), open, close }
}

/** Router-receiving `x.Group(.., func(p R) {..})` / `x.Route(..)`: the callback form proves `x` is a router. */
function isGoScopedGroup(w: GoWalk, call: GoSelectorCall): boolean {
  return (
    (call.name === 'Group' || call.name === 'Route') &&
    goArgs(w, call.open, call.close).some(a => goFuncLit(w, a))
  )
}

function emitGoRoute(
  w: GoWalk,
  router: GoRouterScope,
  inline: string[],
  call: GoSelectorCall,
  at: number,
): boolean {
  const args = goArgs(w, call.open, call.close)
  const first = stringLiteralValue(args[0] ? goArgText(w, args[0]) : undefined)
  const second = stringLiteralValue(args[1] ? goArgText(w, args[1]) : undefined)
  const explicit = call.name === 'Handle' && first !== null && second !== null
  const routePath = explicit ? second : first
  if (routePath === null) return true
  const rest = args.slice(explicit ? 2 : 1).map(a => goArgText(w, a))
  const middleware = flattenMiddlewareTokens(
    [...router.middleware, ...inline, ...rest.slice(0, -1)],
    MAX_MIDDLEWARE_PER_ROUTE,
  )
  const line = w.ctx.lineAt(at)
  const path = joinPathsBounded(router.prefix, routePath, w.out.warnings, `${w.file}:${line}`)
  if (path === null) return true
  return w.ctx.addRoute({
    framework: w.framework,
    method: explicit ? first.toUpperCase() : GO_ROUTE_METHODS.get(call.name)!,
    path,
    file: w.file,
    line,
    handler: handlerNameFromToken(rest[rest.length - 1] ?? 'anonymous'),
    middleware,
    guards: guardsFromMiddleware(middleware),
    input: valueOrFallback(path),
    extraction: 'ast',
  })
}

/** `x.Group(..)` / `x.Route(..)`: child scope, walking a `func(p R) {..}` callback with `p` bound to it. */
function goGroup(
  w: GoWalk,
  scope: GoScope,
  router: GoRouterScope,
  call: GoSelectorCall,
  at: number,
): GoRouterScope | null {
  if (router.depth + 1 > MAX_ROUTER_MOUNT_DEPTH) {
    if (!w.depthWarned)
      w.ctx.addWarning(
        `Go router group nesting depth capped at ${MAX_ROUTER_MOUNT_DEPTH} in ${w.file}`,
      )
    w.depthWarned = true
    return null
  }
  const args = goArgs(w, call.open, call.close)
  const lit = stringLiteralValue(args[0] ? goArgText(w, args[0]) : undefined)
  const fn = args.map(a => goFuncLit(w, a)).find(Boolean) ?? null
  const middleware = args
    .filter((a, k) => !(k === 0 && lit !== null) && !goFuncLit(w, a))
    .map(a => goArgText(w, a))
  const prefix = joinPathsBounded(
    router.prefix,
    lit ?? '',
    w.out.warnings,
    `${w.file}:${w.ctx.lineAt(at)}`,
  )
  if (prefix === null) return null
  const child = {
    prefix,
    depth: router.depth + 1,
    middleware: [...router.middleware, ...middleware],
  }
  if (fn) walkGoBlock(w, fn.open + 1, fn.close, new Map(scope).set(fn.param, child))
  return child
}

/** Walk one Go block with a lexical receiver -> router scope (callback params shadow outer bindings). */
function walkGoBlock(w: GoWalk, start: number, end: number, scope: GoScope): void {
  for (let pre = nextGoCall(w, start, end); pre; pre = nextGoCall(w, pre.close + 1, end)) {
    if (!scope.has(pre.recv) && isGoScopedGroup(w, pre))
      scope.set(pre.recv, { prefix: '', depth: 0, middleware: [] })
  }
  for (let call = nextGoCall(w, start, end); call && w.ctx.routesRemaining();) {
    const head = call
    const bound = scope.get(head.recv)
    const routerCall = GO_CHAIN_METHODS.has(head.name) || GO_ROUTE_METHODS.has(head.name)
    if (
      !routerCall ||
      (!bound && !w.openReceivers && head.name !== 'Group') ||
      !w.ctx.consumeMatchAttempt()
    ) {
      call = nextGoCall(w, head.open + 1, end)
      continue
    }
    let router: GoRouterScope | null = bound ?? { prefix: '', depth: 0, middleware: [] }
    const inline: string[] = []
    let grouped = false
    let last: GoSelectorCall | null = head
    let close = head.close
    for (; last && router; last = goSelectorCall(w, close + 1, end)) {
      close = last.close
      if (last.name === 'Group' || last.name === 'Route') {
        router = goGroup(w, scope, router, last, head.at)
        grouped = true
      } else if (last.name === 'With')
        inline.push(...goArgs(w, last.open, last.close).map(a => goArgText(w, a)))
      else if (GO_ROUTE_METHODS.has(last.name)) {
        if (!emitGoRoute(w, router, inline, last, head.at)) return
        router = null
      } else if (last.name !== 'Use') router = null
    }
    const assign = goAssignedName(w.content, head.at)
    if (assign && grouped && assign === head.recv) {
      if (w.selfWarned < 5) {
        const label = w.framework === 'gin' ? 'Gin' : 'Go'
        w.ctx.addWarning(
          `Skipped self-referential ${label} group "${assign}" at ${w.file}:${w.ctx.lineAt(head.at)}`,
        )
      }
      w.selfWarned += 1
    } else if (assign && router)
      scope.set(assign, { ...router, middleware: [...router.middleware, ...inline] })
    call = nextGoCall(w, close + 1, end)
  }
}

function goRouterFramework(content: string): GoWalk['framework'] {
  if (/\bgin\.(?:Default|New)[ \t]{0,16}\(/.test(content) || content.includes('gin-gonic/gin'))
    return 'gin'
  return /chi\.(?:NewRouter|Router)/.test(content) || content.includes('go-chi/chi')
    ? 'chi'
    : 'unknown'
}

function walkGoRouters(file: string, content: string, out: Extraction, ctx: FileExtractCtx): void {
  const framework = goRouterFramework(content)
  const w: GoWalk = {
    file,
    content,
    out,
    ctx,
    framework,
    openReceivers: framework !== 'unknown',
    selfWarned: 0,
    depthWarned: false,
  }
  walkGoBlock(w, 0, content.length, new Map())
}

/** Gin files: variable-assigned and callback-scoped `Group` prefix stacks. */
export function extractGin(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  if (goRouterFramework(content) !== 'gin') return false
  walkGoRouters(file, content, out, ctx)
  return true
}

/** Chi and other Go routers (`routing.RouteRegister` / macaron / echo groups proven by callback or assignment). */
export function extractChi(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  if (goRouterFramework(content) === 'gin') return false
  walkGoRouters(file, content, out, ctx)
  return goRouterFramework(content) === 'chi'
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
