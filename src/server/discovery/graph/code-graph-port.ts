/**
 * Polyglot CodeGraphPort — symbol definitions, callers, route→handler bindings and middleware chains.
 * `CodeGraphPort` is the pluggable query surface (an LSP/SCIP/ast-grep adapter can implement it).
 * `createPolyglotCodeGraph` is the built-in zero-shell, zero-dependency provider for TS/JS, Python, Ruby,
 * Go, PHP and Java: a deterministic line scanner bounded by file/byte/record caps (`stats().truncated`).
 * `CompositeCodeGraph` merges an external adapter ahead of the built-in fallback with stable dedup.
 * Program Graph uses `backfillUnresolvedHandlers` to locate handlers its structural extractor could not bind.
 */
import { readdirSync, readFileSync, statSync, type Dirent } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { type AstGrepAdapterOptions, createAstGrepCodeGraphAdapter, detectAstGrep } from './ast-grep-adapter.ts'

export type CodeLanguage = 'typescript' | 'python' | 'ruby' | 'go' | 'php' | 'java'
export interface CodeSymbolDef {
  symbol: string; kind: 'function' | 'method' | 'class'; language: CodeLanguage; file: string; line: number; container?: string
}
export interface CodeCallSite { callee: string; caller?: string; language: CodeLanguage; file: string; line: number }
export interface MiddlewareStep {
  name: string; kind: 'middleware' | 'guard' | 'dependency'; scope: 'group' | 'route' | 'class' | 'method'; file: string; line: number
}
export interface RouteHandlerBinding {
  framework: string; method: string; path: string; handler: string; file: string; line: number; language: CodeLanguage
  handlerFile?: string; handlerLine?: number; middleware: readonly string[]
}
export interface CodeGraphStats { filesIndexed: number; symbolsIndexed: number; languages: readonly CodeLanguage[]; truncated: boolean; adapterErrors?: number }
export interface DefinitionQuery { language?: CodeLanguage; limit?: number }
export interface CodeGraphPort {
  findDefinitions(symbol: string, opts?: DefinitionQuery): readonly CodeSymbolDef[]
  findCallers(symbol: string, opts?: { limit?: number }): readonly CodeCallSite[]
  resolveRouteHandler(routeHint: string): readonly RouteHandlerBinding[]
  traceMiddlewareChain(file: string, symbol: string): readonly MiddlewareStep[]
  /** Methods declared in class `container` (in `file` when given), source order; optional for external adapters. */
  membersOf?(container: string, file?: string): readonly CodeSymbolDef[]
  stats(): CodeGraphStats
}
export interface CodeGraphOptions {
  files?: ReadonlyArray<{ path: string; content: string }> /** In-memory sources (paths kept as given); `rootDir` is then not walked. */
  external?: CodeGraphPort /** LSP/SCIP/ast-grep adapter queried ahead of the built-in provider. */
  maxFiles?: number; maxFileBytes?: number; maxTotalBytes?: number
}

/** Lines one parameter list may span (`name(\n  @Args() a: T,\n): R {`); longer headers stay unindexed. */
export const MAX_SIGNATURE_LINES = 24 // kovo-cap: physical:signature-header-lines
const MAX_WALK_ENTRIES = 50_000; const MAX_LINES_PER_FILE = 20_000; const MAX_LINE_CHARS = 4096; const MAX_RECORDS = 200_000; const DEFAULT_LIMIT = 200
const SKIP_DIRS = new Set(['node_modules', 'vendor', 'dist', 'build', 'out', 'coverage', 'target', '__pycache__', 'venv', 'tmp', 'log', 'bower_components'])
const LANG_BY_EXT: Record<string, CodeLanguage> = { py: 'python', rb: 'ruby', go: 'go', php: 'php', java: 'java',
  ts: 'typescript', tsx: 'typescript', mts: 'typescript', cts: 'typescript', js: 'typescript', jsx: 'typescript', mjs: 'typescript', cjs: 'typescript' }
const KEYWORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'function', 'new', 'throw', 'else', 'elif', 'typeof', 'await', 'def',
  'class', 'and', 'or', 'not', 'in', 'is', 'do', 'end', 'unless', 'until', 'then', 'super', 'import', 'require', 'from', 'with', 'yield', 'case',
  'when', 'lambda', 'print', 'echo', 'isset', 'empty', 'array', 'list', 'sizeof', 'synchronized', 'nil', 'true', 'false', 'self', 'this', 'null'])
const PY_PLAIN_DECORATORS = new Set(['staticmethod', 'classmethod', 'property', 'wraps', 'dataclass', 'abstractmethod', 'override', 'lru_cache', 'cache'])
/** Conventional resource actions: [rails action, laravel action, verb, path suffix]. */
const RESOURCE_ACTIONS = [['index', 'index', 'GET', ''], ['create', 'store', 'POST', ''], ['show', 'show', 'GET', '/:id'],
  ['update', 'update', 'PATCH', '/:id'], ['destroy', 'destroy', 'DELETE', '/:id']] as const
/** Function/method heads per language: group 1 = receiver type (Go only), group 2 = name. */
const DEF_RE: Partial<Record<CodeLanguage, RegExp>> = {
  python: /^(?:async\s+)?def\s+()(\w+)/, php: /^(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?()(\w+)/,
  ruby: /^def\s+(?:self\.)?()(\w+[!?=]?)/, go: /^func\s+(?:\(\s*\w*\s*\*?(\w+)(?:\[[^\]]*\])?\s*\)\s*)?(\w+)\s*[[(]/,
}
const HTTP_VERB = /^(?:get|post|put|patch|delete|head|options|all|any)$/i
const isGuardName = (s: string) => /auth|guard|role|admin|permission|owner|tenant|login|require|polic|secur|protect|sanctum|verif|scope/i.test(s)
  || /^can[:(]|\bcan\b|Depends|PreAuthorize|Secured|RolesAllowed/.test(s)

interface RouteRec {
  framework: string; method: string; path: string; handler: string; sym: string; container?: string
  file: string; line: number; language: CodeLanguage; steps: MiddlewareStep[]; boundFile?: string; boundLine?: number
}
type PendingRoute = Omit<RouteRec, 'handler' | 'sym' | 'steps'>
interface StepRec extends MiddlewareStep { container?: string; target?: string; only?: string[]; except?: string[]; skip?: boolean }
interface Index {
  defs: CodeSymbolDef[]; calls: CodeCallSite[]; routes: RouteRec[]; steps: StepRec[]; parents: Map<string, string>
  files: number; languages: Set<CodeLanguage>; truncated: boolean
}

const languageOf = (path: string): CodeLanguage | undefined => LANG_BY_EXT[path.slice(path.lastIndexOf('.') + 1).toLowerCase()]
const strings = (text: string) => [...text.matchAll(/['"]([^'"]*)['"]/g)].map(m => m[1] ?? '')
const symbols = (text: string) => [...text.matchAll(/:(\w+[!?]?)/g)].map(m => m[1] ?? '')
const depends = (text: string) => [...text.matchAll(/Depends\(\s*([\w.]+)/g)].map(m => `Depends(${m[1]})`)
const clip = (s: string) => s.replace(/\s+/g, ' ').trim().slice(0, 96)
const camel = (s: string) => s.split(/[_/]/).filter(Boolean).map(p => p[0]!.toUpperCase() + p.slice(1)).join('')
const lastSeg = (s: string) => s.split(/::|\.|\\/).at(-1) ?? s
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
const locKey = (x: { file: string; line: number; symbol?: string; callee?: string }) => `${x.file}:${x.line}:${x.symbol ?? x.callee ?? ''}`
const sortByLoc = <T extends { file: string; line: number }>(xs: T[]) => xs.sort((a, b) => cmp(a.file, b.file) || a.line - b.line)

function normalizeRoutePath(path: string): string {
  const p = path.replace(/\{(\w+)(?::[^}]*)?\}/g, ':$1').replace(/<(?:\w+:)?(\w+)>/g, ':$1').replace(/\[(?:\.\.\.)?(\w+)\]/g, ':$1')
  const out = `/${p}`.replace(/\/{2,}/g, '/')
  return out.length > 1 ? out.replace(/\/$/, '') : out
}
const joinPath = (a: string, b: string) => normalizeRoutePath(`${a}/${b}`)
const pathMatches = (pattern: string, concrete: string) => {
  const a = normalizeRoutePath(pattern).split('/'); const b = normalizeRoutePath(concrete).split('/')
  return a.length === b.length && a.every((seg, i) => seg === b[i] || (seg.startsWith(':') && !!b[i]))
}

/** Split a call-argument tail at top-level commas (balanced (), [], {}); stops at the closing paren. */
function splitArgs(text: string): string[] {
  const out: string[] = []; let depth = 0; let cur = ''
  for (const ch of text) {
    if ('([{'.includes(ch)) depth++
    else if (')]}'.includes(ch)) { if (depth === 0) break; depth-- }
    if (ch === ',' && depth === 0) { out.push(cur.trim()); cur = '' } else cur += ch
  }
  return [...out, cur.trim()].flatMap(t => (t.startsWith('[') ? splitArgs(t.slice(1)) : [t])).filter(Boolean)
}
const isInline = (t: string) => /=>|^(?:async\b|function\b|func\s*\()/.test(t)
/** Handler + middleware from route args: wrappers like `auth(http.HandlerFunc(h))` become middleware. */
function handlerArgs(args: string[], handlerFirst: boolean): { handler: string; mw: string[] } {
  const inlineAt = args.findIndex(isInline)
  if (inlineAt >= 0) return { handler: '<inline>', mw: args.slice(0, inlineAt).map(clip) }
  const last = (handlerFirst ? args[0] : args.at(-1)) ?? '<inline>'
  const rest = handlerFirst ? args.slice(1) : args.slice(0, -1)
  const chain = [...last.matchAll(/([\w.$]+)\s*\(/g)].map(m => m[1] ?? '').filter(n => !/^http\.Handler(?:Func)?$/.test(n))
  return { handler: /([\w$]+(?:\.[\w$]+)*)\)*\s*$/.exec(last)?.[1] ?? last, mw: [...rest.map(clip), ...chain] }
}
/** `ctrl#action` (Rails), `Ctrl@action` (Laravel), `Class.method`, `Mod::Class#m` → method symbol + capitalised container. */
function splitHandler(handler: string): { sym: string; container?: string } {
  const rails = /^([a-z][\w/]*)#(\w+[!?]?)$/.exec(handler)
  if (rails) return { sym: rails[2]!, container: `${camel(rails[1]!.split('/').at(-1)!)}Controller` }
  const m = /^(?:(.+?)(?:#|@|::|\.))?([\w$]+[!?]?)$/.exec(handler)
  if (!m) return { sym: handler }
  return m[1] && /^[A-Z]/.test(lastSeg(m[1])) ? { sym: m[2]!, container: lastSeg(m[1]) } : { sym: m[2]! }
}
const step = (name: string, scope: MiddlewareStep['scope'], file: string, line: number): MiddlewareStep =>
  ({ name: clip(name), kind: /Depends/.test(name) ? 'dependency' : isGuardName(name) ? 'guard' : 'middleware', scope, file, line })
function nextRoutePath(file: string): string | undefined {
  const m = /(?:^|\/)app\/(.*?)\/?route\.[cm]?[jt]sx?$/.exec(file) ?? /(?:^|\/)pages\/(api\/.*?)(?:\/index)?\.[cm]?[jt]sx?$/.exec(file)
  return m ? normalizeRoutePath((m[1] ?? '').split('/').filter(s => !/^\(.*\)$/.test(s)).join('/')) : undefined
}
function stripCode(line: string, lang: CodeLanguage): string {
  const noStr = line.replace(/(["'`])(?:\\.|(?!\1)[^\\])*\1/g, '""')
  return lang === 'python' || lang === 'ruby' ? noStr.replace(/#.*$/, '') : noStr.replace(/\/\/.*$/, '').replace(/^\s*(?:\/?\*|#).*$/, '')
}

/**
 * Balanced parameter list opening at the first `(` of 0-based line `i` and spanning <= `MAX_SIGNATURE_LINES` lines: its
 * inner text (strings / comments blanked), 0-based end line, and the text after its closing `)`.
 */
export function signatureAt(file: string, lines: readonly string[], i: number): { params: string; end: number; tail: string } | undefined {
  const lang = languageOf(file) ?? 'typescript'; let depth = 0; let params = ''
  for (let j = i; j < lines.length && j - i < MAX_SIGNATURE_LINES; j++) {
    const s = stripCode((lines[j] ?? '').slice(0, MAX_LINE_CHARS), lang)
    for (let k = j === i ? Math.max(0, s.indexOf('(')) : 0; k < s.length; k++) {
      const ch = s[k]!
      if (ch === ')' && depth === 1) return { params, end: j, tail: s.slice(k + 1) }
      if (depth > 0) params += ch
      depth += ch === '(' ? 1 : ch === ')' ? -1 : 0
    }
    if (depth <= 0) return undefined
    params += '\n'
  }
  return undefined
}
/** GraphQL object type a `@Resolver(...)` argument names (`() => T`, `of => T`, `T`, `'T'`). */
const resolverOf = (args: string): string | undefined =>
  strings(args)[0] || /=>\s*\[?([\w$]+)/.exec(args)?.[1] || /^\s*([\w$]+)\s*(?:,|$)/.exec(args)?.[1] || undefined

function indexFile(file: string, content: string, lang: CodeLanguage, idx: Index): void {
  const lines = content.split('\n')
  if (lines.length > MAX_LINES_PER_FILE) { idx.truncated = true; lines.length = MAX_LINES_PER_FILE }
  const receivers = new Map<string, { prefix: string; steps: MiddlewareStep[] }>(); const aliases = new Map<string, string>()
  const frames: Array<{ indent: number; prefix: string; steps: MiddlewareStep[] }> = []; const gqlFields: RouteRec[] = []
  let cls: string | undefined; let caller: string | undefined; let gqlType: string | undefined; let pendingPrefix: string | undefined
  let paramUntil = 0; let gqlOwner: string | undefined; let pendingGqlOwner: string | undefined
  let classPrefix = ''; let pendingRoutes: PendingRoute[] = []; let pendingSteps: MiddlewareStep[] = []; let trpc: Array<{ indent: number; key: string }> = []
  const nextPath = lang === 'typescript' ? nextRoutePath(file) : undefined
  const serverActions = lang === 'typescript' && /^\s*(?:\/\/[^\n]*\n\s*)*['"]use server['"]/.test(content)
  const base = (n: number, framework: string, method: string, path: string): PendingRoute =>
    ({ framework, method: method.toUpperCase(), path, file, line: n, language: lang })
  const groupSteps = () => frames.flatMap(f => f.steps); const groupPrefix = () => frames.map(f => f.prefix).join('/')
  const capped = (list: unknown[]) => (list.length >= MAX_RECORDS ? !(idx.truncated = true) : true)
  const addRoute = (r: Omit<RouteRec, 'sym' | 'container'>) => { if (capped(idx.routes)) idx.routes.push({ ...r, ...splitHandler(r.handler) }) }
  const addStep = (s: StepRec) => { if (capped(idx.steps)) idx.steps.push(s) }
  const classSteps = (names: string[], n: number, only?: string[], except?: string[], skip?: boolean) => names.forEach(name =>
    addStep({ ...step(name, 'class', file, n), container: cls, ...(only && { only }), ...(except && { except }), ...(skip && { skip }) }))
  const addResources = (n: number, res: string, handler: (rails: string, laravel: string) => string, only?: string[]) => {
    for (const [rails, laravel, verb, suffix] of RESOURCE_ACTIONS) {
      if (!only || only.includes(rails)) addRoute({ ...base(n, lang === 'php' ? 'laravel' : 'rails', verb, joinPath(groupPrefix(), `${res}${suffix}`)),
        handler: handler(rails, laravel), steps: groupSteps() })
    }
  }
  const addDef = (symbol: string, kind: CodeSymbolDef['kind'], n: number, container?: string) => {
    if (!capped(idx.defs)) return
    idx.defs.push({ symbol, kind, language: lang, file, line: n, ...(container ? { container } : {}) })
    const owner = container ? { container } : {}
    if (kind === 'class') {
      cls = symbol; classPrefix = pendingPrefix ?? ''; pendingPrefix = undefined; gqlOwner = pendingGqlOwner; pendingGqlOwner = undefined
      for (const r of pendingRoutes) classPrefix = joinPath(classPrefix, r.path)
      for (const s of pendingSteps) addStep({ ...s, scope: 'class', container: symbol })
    } else {
      caller = symbol; paramUntil = (signatureAt(file, lines, n - 1)?.end ?? n - 1) + 1 // parameter decorators never bind
      const bound = { handler: container ? `${container}.${symbol}` : symbol, steps: [], boundFile: file, boundLine: n }
      const routePath = (r: PendingRoute) => r.framework === 'next-action' ? r.path
        : r.framework === 'graphql' ? (r.path.endsWith('.') ? `${r.path}${symbol}` : r.path) : joinPath(classPrefix, r.path)
      for (const r of pendingRoutes) addRoute({ ...r, ...bound, path: routePath(r) })
      for (const s of pendingSteps) addStep({ ...s, scope: 'method', ...owner, target: symbol })
      if (lang === 'python') {
        const signature = lines.slice(n - 1, n + 4).join(' ').split(/\)\s*(?:->[^:]*)?:/)[0] ?? ''
        for (const dep of depends(signature)) addStep({ ...step(dep, 'method', file, n), ...owner, target: symbol })
      }
    }
    pendingRoutes = []; pendingSteps = []
  }

  lines.forEach((raw, i) => {
    const n = i + 1; const line = raw.slice(0, MAX_LINE_CHARS); const t = line.trim(); const ind = line.length - line.trimStart().length
    if (!t) return
    while (frames.length && frames.at(-1)!.indent >= ind) frames.pop()
    trpc = trpc.filter(f => f.indent < ind); let m: RegExpExecArray | null
    if (cls && ind === 0 && (lang === 'ruby' ? /^end\b/.test(t) : lang === 'python' ? !/^(?:@|#|class\b)/.test(t) : /^}/.test(t))) cls = undefined
    if ((m = /^(?:export\s+)?(?:default\s+)?(?:(?:abstract|final|public|private|protected|static)\s+)*(?:class|interface|record)\s+([\w$]+)(.*)$/.exec(t))
      && !(lang === 'typescript' && /^(?:export\s+)?interface\b/.test(t))) {
      const parent = /(?:<|extends|\()\s*([\w:.]+)/.exec(m[2] ?? '')?.[1]
      if (parent && parent !== 'object') idx.parents.set(m[1]!, lastSeg(parent))
      addDef(m[1]!, 'class', n)
    } else if ((m = DEF_RE[lang]?.exec(t) ?? null)) {
      const owner = lang === 'go' ? m[1] : lang === 'python' && ind === 0 ? undefined : cls
      addDef(m[2]!, owner ? 'method' : 'function', n, owner)
    } else if (lang === 'java' && !/^(?:return|new|throw|else)\b/.test(t) && !/[=;]\s*$/.test(t)
      && (m = /^(?:(public|private|protected|static|final|synchronized|abstract|default)\s+)?(?:\w+\s+)*?[\w<>[\],.?]+\s+(\w+)\s*\(/.exec(t))
      && (m[1] || pendingRoutes.length || pendingSteps.length)) addDef(m[2]!, 'method', n, cls)
    else if (lang === 'typescript') {
      if ((m = /^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([\w$]+)/.exec(t)
        ?? /^(?:export\s+)?(?:const|let|var)\s+([\w$]+)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[\w$]+\s*=>)/.exec(t))) {
        const name = m[1]!
        if (nextPath !== undefined && /^export\b/.test(t) && (HTTP_VERB.test(name) || /^export\s+default/.test(t))) {
          pendingRoutes.push(base(n, 'nextjs', HTTP_VERB.test(name) ? name : 'ANY', nextPath))
        } else if (serverActions && /^export\b/.test(t)) pendingRoutes.push(base(n, 'next-action', 'POST', `action:${name}`))
        addDef(name, 'function', n)
      } else if (ind > 0 && (m = /^(?:(?:public|private|protected|static|async|readonly|override|get|set)\s+)*([\w$]+)\s*(?:<[^>]*>)?\(/.exec(t))
        && !KEYWORDS.has(m[1]!)) {
        const oneLine = /\)\s*(?::\s*[^={]+)?\{\s*$/.test(t); const sig = oneLine ? undefined : signatureAt(file, lines, i)
        if (oneLine || (sig && sig.end > i && /^\s*(?::\s*[^={;]+)?\{\s*$/.test(sig.tail))) addDef(m[1]!, 'method', n, cls) // `): R {`
      }
    }
    // ---- decorators / annotations (bound to the next class or def) ----
    if (t.startsWith('@') && lang !== 'ruby') {
      const [, name = '', args = ''] = /^@([\w.]+)(?:\((.*)\))?/.exec(t) ?? []
      if (n <= paramUntil) return // `@Args()` / `@Query()` / `@RequestBody` parameter decorators inside a multi-line header
      if (lang === 'typescript' && (m = /^@(Query|Mutation|Subscription|ResolveField)\b/.exec(t))) {
        const field = (/\bname\s*:\s*['"]([\w$]+)['"]/.exec(args) ?? /^\s*['"]([\w$]+)['"]/.exec(args))?.[1] ?? ''
        const type = m[1] === 'ResolveField' ? (gqlOwner ?? cls ?? 'Field') : m[1]!
        pendingRoutes.push(base(n, 'graphql', /^(?:Query|ResolveField)$/.test(m[1]!) ? 'QUERY' : 'MUTATION', `/graphql#${type}.${field}`))
      } else if (lang === 'typescript' && name === 'Resolver') pendingGqlOwner = resolverOf(args)
      else if (lang === 'python' && (m = /^@(\w+)\.(route|get|post|put|patch|delete|api_route)\(\s*['"]([^'"]*)['"](.*)$/.exec(t))) {
        const listed = /route$/.test(m[2]!) ? strings(/methods\s*=\s*\[([^\]]*)\]/.exec(m[4] ?? '')?.[1] ?? '') : [m[2]!]
        const recv = receivers.get(m[1]!)
        const framework = m[2] === 'route' ? 'flask' : 'fastapi'
        for (const verb of listed.length ? listed : ['GET']) pendingRoutes.push(base(n, framework, verb, joinPath(recv?.prefix ?? '', m[3]!)))
        pendingSteps.push(...(recv?.steps ?? []), ...depends(m[4] ?? '').map(d => step(d, 'route', file, n)))
      } else if ((m = /^@(Get|Post|Put|Patch|Delete|All|Options|Head|Request)(Mapping)?\b/.exec(t)) && (lang === 'java' || !m[2])) {
        const verb = m[1] === 'Request' ? (/RequestMethod\.(\w+)/.exec(args)?.[1] ?? 'ANY') : m[1]!
        pendingRoutes.push(base(n, lang === 'java' ? 'spring' : 'nestjs', verb, strings(args)[0] ?? ''))
      } else if (name === 'Controller' && lang === 'typescript') pendingPrefix = strings(args)[0] ?? ''
      else if (name === 'UseGuards' || name === 'UseInterceptors') pendingSteps.push(...splitArgs(args).map(a => step(a, 'method', file, n)))
      else if (isGuardName(name) || (lang === 'python' && !PY_PLAIN_DECORATORS.has(lastSeg(name)))) {
        pendingSteps.push(step(args ? `${name}(${args})` : name, 'method', file, n))
      }
      return
    }
    // ---- route declarations ----
    if (lang === 'typescript' || lang === 'go') {
      if ((m = /^(?:const|let|var)?\s*(\w+)\s*:?=\s*(\w+)\.(?:Group|group)\(\s*["'`]([^"'`]*)["'`]\s*,?(.*)$/.exec(t))) {
        const parent = receivers.get(m[2]!)
        const steps = [...(parent?.steps ?? []), ...splitArgs(m[4] ?? '').map(a => step(a, 'group', file, n))]
        receivers.set(m[1]!, { prefix: joinPath(parent?.prefix ?? '', m[3]!), steps })
      } else if ((m = /^(\w+)\.(?:use|Use)\((.*)$/.exec(t)) && !/^\s*["'`]/.test(m[2] ?? '')) {
        const recv = receivers.get(m[1]!) ?? { prefix: '', steps: [] }
        recv.steps.push(...splitArgs(m[2] ?? '').filter(a => !isInline(a)).map(a => step(a, 'group', file, n)))
        receivers.set(m[1]!, recv)
      } else if ((m = /^(\w+)\.Route\(\s*"([^"]*)"/.exec(t))) frames.push({ indent: ind, prefix: m[2]!, steps: [] })
      else if ((m = /^(\w+)(?:\.With\(([^)]*)\))?\.(get|post|put|patch|delete|all|options|head|any|handle|handlefunc)\(/i.exec(t))
        && (m = /^(\w+)(?:\.With\(([^)]*)\))?\.(\w+)\(\s*["'`]((?:[A-Z]+\s+)?\/[^"'`]*)["'`]\s*,(.*)$/.exec(t))) {
        const verbPath = /^handle/i.test(m[3]!) ? /^(?:([A-Z]+)\s+)?(.+)$/.exec(m[4]!) : null
        const recv = receivers.get(m[1]!); const echo = lang === 'go' && /labstack\/echo/.test(content)
        const { handler, mw } = handlerArgs(splitArgs(m[5] ?? ''), echo)
        const framework = lang === 'go' ? (echo ? 'echo' : /gin-gonic/.test(content) ? 'gin' : /go-chi/.test(content) ? 'chi' : 'net/http')
          : /fastify/.test(content) ? 'fastify' : /\bhono\b/.test(content) ? 'hono' : 'express'
        const path = joinPath(joinPath(groupPrefix(), recv?.prefix ?? ''), verbPath ? verbPath[2]! : m[4]!)
        const steps = [...groupSteps(), ...(recv?.steps ?? []), ...[...splitArgs(m[2] ?? ''), ...mw].map(a => step(a, 'route', file, n))]
        addRoute({ ...base(n, framework, verbPath ? (verbPath[1] ?? 'ANY') : m[3]!, path), handler, steps })
      }
      if (lang === 'typescript') {
        if ((m = /^(\w+)\s*:\s*(?:\w+\.)?router\(\s*\{/.exec(t))) trpc.push({ indent: ind, key: m[1]! })
        else if ((m = /^(\w+)\s*:\s*(\w*[Pp]rocedure)\b/.exec(t))) {
          const kind = /\.(query|mutation|subscription)\(/.exec(lines.slice(i, i + 4).join(' '))?.[1] ?? 'mutation'
          const key = [...trpc.map(f => f.key), m[1]!].join('.'); const route = base(n, 'trpc', kind === 'query' ? 'GET' : 'POST', `/trpc/${key}`)
          addRoute({ ...route, handler: key, steps: [step(m[2]!, 'route', file, n)], boundFile: file, boundLine: n })
        }
        if ((m = /\btype\s+(Query|Mutation|Subscription)\s*\{/.exec(t))) gqlType = m[1]
        else if (gqlType && /^}/.test(t)) gqlType = undefined
        else if (gqlType && (m = /^(\w+)\s*[(:]/.exec(t))) {
          const route = base(n, 'graphql', gqlType === 'Query' ? 'QUERY' : 'MUTATION', `/graphql#${gqlType}.${m[1]}`)
          gqlFields.push({ ...route, handler: m[1]!, sym: m[1]!, steps: [] })
        }
        for (const e of /\bresolvers\b[^=]*=\s*\{(.*)\}/.exec(t)?.[1]?.split(',') ?? []) {
          const [k, v] = e.split(':').map(s => s.trim()); if (k) aliases.set(k, v || k)
        }
      }
    } else if (lang === 'python') {
      if ((m = /^(\w+)\s*=\s*(?:APIRouter|Blueprint)\((.*)$/.exec(t))) {
        const prefix = /(?:url_)?prefix\s*=\s*['"]([^'"]*)['"]/.exec(m[2]!)?.[1] ?? ''
        receivers.set(m[1]!, { prefix, steps: depends(m[2]!).map(d => step(d, 'group', file, n)) })
      } else if ((m = /^(?:re_)?path\(\s*r?['"]([^'"]*)['"]\s*,\s*([\w.]+)/.exec(t))) {
        addRoute({ ...base(n, 'django', 'ANY', joinPath('', m[1]!.replace(/^\^|\$$/g, ''))), handler: m[2]!.replace(/\.as_view$/, ''), steps: [] })
      }
    } else if (lang === 'ruby') {
      const ns = frames.map(f => f.prefix).filter(Boolean)
      if ((m = /^(get|post|put|patch|delete)\s+['"]([^'"]+)['"]\s*(?:,\s*to:\s*['"]([\w/]+)#(\w+)['"]|do\b)/.exec(t))) {
        const handler = m[3] ? `${[...ns, m[3]].map(camel).join('::')}Controller#${m[4]}` : '<inline>'
        addRoute({ ...base(n, m[3] ? 'rails' : 'sinatra', m[1]!, joinPath(groupPrefix(), m[2]!)), handler, steps: groupSteps() })
      } else if ((m = /^resources?\s+:(\w+)(.*)$/.exec(t))) {
        const only = /only:\s*(\[[^\]]*\]|:\w+)/.exec(m[2] ?? '')?.[1]; const ctrl = `${[...ns, m[1]!].map(camel).join('::')}Controller`
        addResources(n, m[1]!, action => `${ctrl}#${action}`, only ? symbols(only) : undefined)
      } else if ((m = /^(?:namespace|scope)\s+(?::(\w+)|['"]([^'"]*)['"])/.exec(t))) frames.push({ indent: ind, prefix: m[1] ?? m[2] ?? '', steps: [] })
      else if ((m = /^(skip_)?(?:prepend_)?before_(?:action|filter)\s+(.*)$/.exec(t))) {
        const [names = '', ...opts] = m[2]!.split(/,\s*(?=only:|except:)/)
        const opt = (k: string) => { const o = opts.find(r => r.startsWith(k)); return o ? symbols(o) : undefined }
        classSteps(symbols(names), n, opt('only:'), opt('except:'), !!m[1] || undefined)
      }
    } else if (lang === 'php') {
      if ((m = /^Route::(get|post|put|patch|delete|any|options)\(\s*['"]([^'"]+)['"]\s*,\s*(.*)$/.exec(t))) {
        const ref = /\[\s*\\?([\w\\]+)::class\s*,\s*['"](\w+)['"]\s*\]/.exec(m[3]!) ?? /^['"]([\w\\]+)@(\w+)['"]/.exec(m[3]!)
        const routeMw = [...t.matchAll(/->middleware\(([^)]*)\)/g)].flatMap(x => strings(x[1] ?? '')).map(s => step(s, 'route', file, n))
        const route = base(n, 'laravel', m[1]!, joinPath(groupPrefix(), m[2]!))
        addRoute({ ...route, handler: ref ? `${lastSeg(ref[1]!)}@${ref[2]}` : '<inline>', steps: [...groupSteps(), ...routeMw] })
      } else if ((m = /^Route::(?:api)?[Rr]esource\(\s*['"]([^'"]+)['"]\s*,\s*\\?([\w\\]+)::class/.exec(t))) {
        const ctrl = lastSeg(m[2]!); addResources(n, m[1]!, (_, action) => `${ctrl}@${action}`)
      } else if (/^Route::.*\bgroup\(/.test(t)) {
        const mw = [...t.matchAll(/(?:middleware\(|'middleware'\s*=>\s*)(\[[^\]]*\]|['"][^'"]*['"])/g)].flatMap(x => strings(x[1] ?? ''))
        const prefix = /(?:prefix\(|'prefix'\s*=>\s*)['"]([^'"]*)['"]/.exec(t)?.[1] ?? ''
        frames.push({ indent: ind, prefix, steps: mw.map(s => step(s, 'group', file, n)) })
      } else if ((m = /\$this->middleware\(([^)]*)\)(.*)$/.exec(t))) {
        const opt = (k: string) => { const o = /->(only|except)\(([^)]*)\)/g; for (const x of m![2]!.matchAll(o)) if (x[1] === k) return strings(x[2]!) }
        classSteps(strings(m[1]!), n, opt('only'), opt('except'))
      }
    }
    if (!capped(idx.calls)) return // ---- call sites ----
    const callRe = lang === 'ruby' ? /(?<![\w:@$])([a-zA-Z_]\w*[!?]?)(?=\s*\(|\s*\.|\s*$|\s+(?![=|&+\-*/<>]|unless\b|if\b))/g : /([A-Za-z_$][\w$]*)\s*\(/g
    const defName = idx.defs.at(-1)?.line === n && idx.defs.at(-1)?.file === file ? idx.defs.at(-1)?.symbol : undefined
    for (const c of stripCode(line, lang).matchAll(callRe)) {
      if (!KEYWORDS.has(c[1]!) && c[1] !== defName) idx.calls.push({ callee: c[1]!, caller, language: lang, file, line: n })
    }
  })
  for (const r of gqlFields) addRoute({ ...r, handler: aliases.get(r.handler) ?? r.handler })
}

/** Bounded, deterministic walk: server-ish paths first, tests/fixtures last; every cap hit sets `truncated`. */
function buildIndex(rootDir: string, opts: CodeGraphOptions): Index {
  const idx: Index = { defs: [], calls: [], routes: [], steps: [], parents: new Map(), files: 0, languages: new Set(), truncated: false }
  const { maxFiles = 3000, maxFileBytes = 512 * 1024 } = opts; let budget = opts.maxTotalBytes ?? 24 * 1024 * 1024
  const priority = (p: string) => (/(?:^|\/)(?:tests?|spec|__tests__|e2e|fixtures?|examples?)\//i.test(p) ? 3
    : /(?:^|\/)(?:server|api|routes?|controllers?|handlers?|app|src|cmd|internal|config|lib)\//i.test(p) ? 0
    : /(?:^|\/)(?:components|public|static|assets|frontend|client|ui)\//i.test(p) ? 2 : 1)
  let sources: Array<{ path: string; load: () => string; size: number }> = []
  if (opts.files) sources = opts.files.map(f => ({ path: f.path, load: () => f.content, size: f.content.length }))
  else {
    const stack = [rootDir]; let seen = 0
    while (stack.length) {
      const dir = stack.pop()!; let entries: Dirent[]
      try { entries = readdirSync(dir, { withFileTypes: true }) } catch { idx.truncated = true; continue }
      for (const e of entries.sort((a, b) => cmp(a.name, b.name))) {
        if (++seen > MAX_WALK_ENTRIES) { idx.truncated = true; stack.length = 0; break }
        const abs = join(dir, e.name)
        if (e.isDirectory() && !SKIP_DIRS.has(e.name) && !e.name.startsWith('.')) stack.push(abs)
        else if (e.isFile() && languageOf(e.name)) sources.push({ path: relative(rootDir, abs).split(sep).join('/'), load: () => readFileSync(abs, 'utf8'),
          size: statSync(abs).size })
      }
    }
  }
  sources = sources.filter(s => languageOf(s.path)).sort((a, b) => priority(a.path) - priority(b.path) || cmp(a.path, b.path))
  for (const s of sources) {
    if (idx.files >= maxFiles || s.size > maxFileBytes || s.size > budget) { idx.truncated = true; continue }
    const lang = languageOf(s.path)!; budget -= s.size; idx.files++; idx.languages.add(lang)
    indexFile(s.path, s.load(), lang, idx)
  }
  return idx
}

class PolyglotCodeGraph implements CodeGraphPort {
  private readonly idx: Index; constructor(idx: Index) { this.idx = idx }
  findDefinitions(symbol: string, opts: DefinitionQuery = {}): readonly CodeSymbolDef[] {
    const { sym, container } = splitHandler(symbol)
    const hits = this.idx.defs.filter(d => d.symbol === sym && (!container || d.container === container))
    return sortByLoc(hits.filter(d => !opts.language || d.language === opts.language)).slice(0, opts.limit ?? DEFAULT_LIMIT)
  }
  findCallers(symbol: string, opts: { limit?: number } = {}): readonly CodeCallSite[] {
    return sortByLoc(this.idx.calls.filter(c => c.callee === splitHandler(symbol).sym)).slice(0, opts.limit ?? DEFAULT_LIMIT)
  }
  /** Hint forms: `GET /users/42`, `/users/:id`, `/trpc/a.b`, `/graphql#Query.x`, or a handler (`Ctrl@action`, `ctrl#action`, `fn`). */
  resolveRouteHandler(routeHint: string): readonly RouteHandlerBinding[] {
    const hint = /^([A-Za-z]+)\s+(\S+)$/.exec(routeHint.trim())
    const method = hint && (HTTP_VERB.test(hint[1]!) || /^(?:QUERY|MUTATION)$/i.test(hint[1]!)) ? hint[1]!.toUpperCase() : undefined
    const target = method ? hint![2]! : routeHint.trim(); const wanted = splitHandler(target)
    const routes = this.idx.routes.filter(r => (target.startsWith('/') ? r.path === target || pathMatches(r.path, target.split('?')[0]!)
      : r.handler === target || (r.sym === wanted.sym && (!wanted.container || r.container === wanted.container)))
      && (!method || r.method === method || r.method === 'ANY' || r.method === 'ALL'))
    return sortByLoc(routes).map(r => {
      const def = r.boundFile ? { file: r.boundFile, line: r.boundLine! } : this.handlerDef(r)
      const chain = def ? this.traceMiddlewareChain(def.file, r.container ? `${r.container}#${r.sym}` : r.sym) : []
      return { framework: r.framework, method: r.method, path: r.path, handler: r.handler, file: r.file, line: r.line, language: r.language,
        ...(def ? { handlerFile: def.file, handlerLine: def.line } : {}), middleware: [...new Set([...chain, ...r.steps].map(s => s.name))] }
    })
  }
  private handlerDef(r: RouteRec): CodeSymbolDef | undefined {
    const defs = r.handler === '<inline>' ? [] : this.idx.defs.filter(d => d.symbol === r.sym && d.kind !== 'class'
      && (!r.container || d.container === r.container))
    return defs.find(d => d.file === r.file) ?? sortByLoc(defs)[0]
  }
  /** Ordered chain: route/group middleware → inherited class filters (only/except/skip) → method decorators. */
  traceMiddlewareChain(file: string, symbol: string): readonly MiddlewareStep[] {
    const { sym, container: hinted } = splitHandler(symbol)
    const def = this.idx.defs.find(d => d.file === file && d.symbol === sym && d.kind !== 'class' && (!hinted || d.container === hinted))
    const container = def?.container ?? hinted; const out: MiddlewareStep[] = []
    for (const r of this.idx.routes) {
      if (r.sym !== sym || (r.container && container && r.container !== container)) continue
      if (r.boundFile ? r.boundFile === file && r.boundLine === def?.line : this.handlerDef(r)?.file === file) out.push(...r.steps)
    }
    const lineage: string[] = []
    for (let c = container; c && !lineage.includes(c) && lineage.length < 32; c = this.idx.parents.get(c)) lineage.unshift(c)
    for (const c of lineage) for (const s of this.idx.steps) {
      if (s.container !== c || s.scope !== 'class' || (s.only && !s.only.includes(sym)) || s.except?.includes(sym)) continue
      if (s.skip) { for (let i = out.length - 1; i >= 0; i--) if (out[i]!.name === s.name) out.splice(i, 1) } else out.push(s)
    }
    out.push(...this.idx.steps.filter(s => s.scope === 'method' && s.target === sym && s.file === file && (s.container ?? '') === (container ?? '')
      && (!def || (s.line <= def.line && s.line >= def.line - 12))))
    const seen = new Set<string>()
    return out.filter(s => !seen.has(`${s.scope}:${s.name}`) && !!seen.add(`${s.scope}:${s.name}`))
      .map(({ name, kind, scope, file: f, line }) => ({ name, kind, scope, file: f, line }))
  }
  membersOf(container: string, file?: string): readonly CodeSymbolDef[] {
    return sortByLoc(this.idx.defs.filter(d => d.kind === 'method' && d.container === container && (!file || d.file === file)))
  }
  stats(): CodeGraphStats {
    return { filesIndexed: this.idx.files, symbolsIndexed: this.idx.defs.length, languages: [...this.idx.languages].sort(), truncated: this.idx.truncated }
  }
}

/** Keeps the higher-priority binding; middleware is unioned (built-in group/mount guards an external adapter cannot see stay visible). */
const foldRoute = (a: RouteHandlerBinding, b: RouteHandlerBinding) => ({ ...b, ...a, middleware: [...new Set([...a.middleware, ...b.middleware])] })
/** External adapter (queried first) + built-in provider: stable dedup, duplicate routes union middleware; adapter failures counted, built-in throw. */
export class CompositeCodeGraph implements CodeGraphPort {
  private adapterErrors = 0
  private readonly ports: readonly CodeGraphPort[]
  constructor(parts: { external?: CodeGraphPort; builtin: CodeGraphPort }) { this.ports = parts.external ? [parts.external, parts.builtin] : [parts.builtin] }
  private merge<T>(query: (p: CodeGraphPort) => readonly T[], key: (x: T) => string, limit = Infinity, fold: (kept: T, dup: T) => T = kept => kept): T[] {
    const seen = new Map<string, number>(); const out: T[] = []
    for (const [i, port] of this.ports.entries()) {
      let rows: readonly T[] = []
      try { rows = query(port) } catch (err) { if (i === this.ports.length - 1) throw err; this.adapterErrors++ }
      for (const row of rows) if (!seen.has(key(row))) { if (out.length < limit) seen.set(key(row), out.push(row) - 1) }
        else { const at = seen.get(key(row))!; out[at] = fold(out[at]!, row) }
    }
    return out
  }
  findDefinitions(symbol: string, opts: DefinitionQuery = {}) { return this.merge(p => p.findDefinitions(symbol, opts), locKey, opts.limit ?? DEFAULT_LIMIT) }
  findCallers(symbol: string, opts: { limit?: number } = {}) { return this.merge(p => p.findCallers(symbol, opts), locKey, opts.limit ?? DEFAULT_LIMIT) }
  resolveRouteHandler(hint: string) { return this.merge(p => p.resolveRouteHandler(hint), r => `${r.method} ${r.path} ${locKey(r)}`, Infinity, foldRoute) }
  membersOf(container: string, file?: string) { return this.merge(p => p.membersOf?.(container, file) ?? [], locKey) }
  traceMiddlewareChain(file: string, symbol: string) { return this.merge(p => p.traceMiddlewareChain(file, symbol), s => `${s.scope}:${s.name}`) }
  stats(): CodeGraphStats {
    const all = this.ports.flatMap(p => { try { return [p.stats()] } catch { this.adapterErrors++; return [] } })
    const max = (f: (s: CodeGraphStats) => number) => Math.max(0, ...all.map(f))
    return { filesIndexed: max(s => s.filesIndexed), symbolsIndexed: max(s => s.symbolsIndexed), languages: [...new Set(all.flatMap(s => s.languages))].sort(),
      truncated: all.some(s => s.truncated), adapterErrors: this.adapterErrors }
  }
}

/** Built-in polyglot provider over `rootDir` (or `opts.files`), composed behind `opts.external` when given. */
export function createPolyglotCodeGraph(rootDir: string, opts: CodeGraphOptions = {}): CodeGraphPort {
  const builtin = new PolyglotCodeGraph(buildIndex(rootDir, opts))
  return opts.external ? new CompositeCodeGraph({ external: opts.external, builtin }) : builtin
}

/** Built-in provider behind the `ast-grep`/SCIP adapter (when `ast-grep` is detected / `enableAstGrep: true`, or `<rootDir>/index.scip`
 * exists); adapter failures degrade to built-in answers (`stats().adapterErrors`). `enableAstGrep: false` / `KOVO_CODEGRAPH_AST_GREP=0` opt out. */
type BestEffortOptions = CodeGraphOptions & { enableAstGrep?: boolean; astGrep?: AstGrepAdapterOptions }
export function createBestEffortCodeGraph(rootDir: string, opts: BestEffortOptions = {}): CodeGraphPort {
  const { enableAstGrep, astGrep = {}, ...base } = opts; const builtin = createPolyglotCodeGraph(rootDir, base)
  if (enableAstGrep === false || process.env.KOVO_CODEGRAPH_AST_GREP === '0') return builtin
  const sg = enableAstGrep ?? detectAstGrep(astGrep.binary, astGrep.execFn)
  const helpers = { splitHandler, normalizePath: normalizeRoutePath, pathMatches, classify: (n: string) => step(n, 'method', '', 0).kind,
    isPlainDecorator: (n: string) => PY_PLAIN_DECORATORS.has(lastSeg(n)) }
  const adapter = createAstGrepCodeGraphAdapter(rootDir, { ...astGrep, files: opts.files, astGrep: sg, helpers })
  return sg || adapter.stats().filesIndexed > 0 ? new CompositeCodeGraph({ external: adapter, builtin }) : builtin
}

/**
 * Program Graph post-pass: routes the structural extractor left unbound (no `route_handler` edge, no `handlerFile`)
 * get `handlerFile`/`handlerLine` when the polyglot index has exactly one (or one same-file) definition. Only files
 * mentioning a pending handler symbol are indexed, so the common all-bound case costs nothing.
 */
export function backfillUnresolvedHandlers<G extends {
  routes: Array<{ id: string; handler: string; file: string; handlerFile?: string; handlerLine?: number }>
  edges: ReadonlyArray<{ fromId: string; kind?: string }>
}>(graph: G, files: ReadonlyArray<{ path: string; content: string }>): G {
  const bound = new Set(graph.edges.filter(e => e.kind === 'route_handler').map(e => e.fromId))
  const pending = graph.routes.filter(r => !bound.has(r.id) && !r.handlerFile && /^[\w$.#@:/]+[!?]?$/.test(r.handler) && !/anonymous/.test(r.handler))
  if (!pending.length) return graph
  const syms = [...new Set(pending.map(r => splitHandler(r.handler).sym))]
  const cg = createBestEffortCodeGraph('', { files: files.filter(f => syms.some(s => f.content.includes(s))),
    enableAstGrep: process.env.KOVO_CODEGRAPH_AST_GREP === '1' ? undefined : false }) // ast-grep opt-in until the Layer 1+2 dogfood gate
  for (const route of pending) {
    const defs = cg.findDefinitions(route.handler, { limit: 8 }).filter(d => d.kind !== 'class')
    const sameFile = defs.filter(d => d.file === route.file)
    const def = defs.length === 1 ? defs[0] : sameFile.length === 1 ? sameFile[0] : undefined
    if (def) { route.handlerFile = def.file; route.handlerLine = def.line }
  }
  return graph
}
