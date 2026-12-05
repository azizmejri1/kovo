/**
 * NestJS code-first GraphQL resolver extraction for the Program Graph (`@nestjs/graphql`).
 *
 * A resolver is identified by its METHOD decorators, not its class decorator: any class member decorated
 * with `Query` / `Mutation` imported from `@nestjs/graphql` (named, aliased, or namespace import) is a root
 * GraphQL operation. Workspaces commonly wrap `@Resolver()` in their own scoped class decorators
 * (`applyDecorators(Resolver(), SetMetadata(...))`), so keying on `@Resolver(` alone silently drops almost
 * every operation of such a codebase.
 *
 * Each operation becomes one route `POST /graphql#gql:<query|mutation>:<rootField>` — the canonical
 * protocol operation key of `src/server/protocol/operation-ir.ts` — carrying the decorator line, the handler
 * method (so code slices bind to its function node), `@Args` inputs, and the class + method guard chain
 * (`@UseGuards(A, B)` is split into one `UseGuards(A)` token per guard so a long first guard can never
 * truncate a later admin guard out of the chain). The endpoint is the same-file `GraphQLModule.forRoot({ path })`
 * mount, else the `@nestjs/graphql` default `/graphql`.
 *
 * Linear, bounded scanning only (no nested-quantifier regex); strings, template literals and comments are
 * skipped when matching decorator argument parentheses.
 */
import { DISCOVERY_PARSE_CEILINGS } from '../../run-safety-budgets.ts'
import type { ProgramRouteInput } from './program-graph.ts'

const NEST_GRAPHQL_DEFAULT_ENDPOINT = '/graphql'

/** Raw route shape accepted by the Program Graph per-file extractor context. */
interface NestGraphqlRawRoute {
  framework: 'nestjs'
  method: string
  path: string
  file: string
  line: number
  handler: string
  handlerLine?: number
  middleware: string[]
  guards: string[]
  input: ProgramRouteInput
  extraction: 'ast'
}

/** Structural subset of the Program Graph `FileExtractCtx` this extractor needs. */
interface NestGraphqlExtractCtx {
  readonly delimiters: { readonly braceOpens: readonly number[] }
  lineAt(index: number): number
  findBraceClose(openBraceIndex: number): number
  routesRemaining(): boolean
  consumeMatchAttempt(): boolean
  addRoute(route: NestGraphqlRawRoute): boolean
  /** Per-file structured parser warning sink (the program-graph `FileExtractCtx.addWarning`). */
  addWarning(msg: string): void
}
/** Structured truncation sink (`category`, registered `cap`, `observed` lower bound). */
export type NestGraphqlTruncationSink = (category: string, cap: number, observed: number) => void

type GqlOpKind = 'query' | 'mutation'

const MAX_DECORATOR_ARGS_SCAN = 4096
const MAX_CLASS_HEADER_SCAN = 8192
const MAX_GUARD_TOKEN_LENGTH = 128
const MAX_GUARDS_PER_ROUTE = 64
const MAX_ARGS_PER_OPERATION = 32
/** Auth decorators recorded verbatim (besides each member of `@UseGuards(...)`). */
const AUTH_DECORATOR_NAMES: ReadonlySet<string> = new Set([
  'Roles', 'Permissions', 'PreAuthorize', 'Secured', 'RolesAllowed', 'Authorize',
])
const GRAPHQL_OP_EXPORTS: Readonly<Record<string, GqlOpKind>> = { Query: 'query', Mutation: 'mutation' }

interface DecoratorSpan {
  /** Last identifier segment (`gql.UseGuards` -> `UseGuards`). */
  name: string
  qualifier?: string
  start: number
  /** Index just past the decorator (after `)` when called). */
  end: number
  args?: string
}

/** Root-operation decorator locals imported from `@nestjs/graphql` (named/aliased) plus namespace aliases. */
function graphqlImports(content: string): { ops: Map<string, GqlOpKind>; namespaces: Set<string> } {
  const ops = new Map<string, GqlOpKind>()
  const namespaces = new Set<string>()
  for (const m of content.matchAll(/import[ \t\r\n]{1,16}(?:type[ \t\r\n]{1,16})?\{([^}]{0,4096})\}[ \t\r\n]{0,16}from[ \t\r\n]{0,16}['"]@nestjs\/graphql['"]/g)) {
    for (const spec of m[1]!.split(',')) {
      const parts = spec.trim().replace(/^type[ \t]+/, '').split(/[ \t\r\n]+as[ \t\r\n]+/)
      const imported = parts[0]?.trim() ?? ''
      const local = (parts[1] ?? imported).trim()
      const kind = GRAPHQL_OP_EXPORTS[imported]
      if (kind && /^[A-Za-z_$][\w$]*$/.test(local)) ops.set(local, kind)
    }
  }
  for (const m of content.matchAll(/import[ \t\r\n]{1,16}\*[ \t\r\n]{1,16}as[ \t\r\n]{1,16}([A-Za-z_$][\w$]*)[ \t\r\n]{1,16}from[ \t\r\n]{0,16}['"]@nestjs\/graphql['"]/g)) {
    namespaces.add(m[1]!)
  }
  return { ops, namespaces }
}

function opKindOf(span: DecoratorSpan, imports: ReturnType<typeof graphqlImports>): GqlOpKind | undefined {
  if (span.qualifier) return imports.namespaces.has(span.qualifier) ? GRAPHQL_OP_EXPORTS[span.name] : undefined
  return imports.ops.get(span.name)
}

/** Index past a string / template literal / comment starting at `i`, or `i` when none starts there. */
function skipTrivia(text: string, i: number, limit: number): number {
  const ch = text.charCodeAt(i)
  if (ch === 39 || ch === 34 || ch === 96) {
    let j = i + 1
    while (j < limit) {
      const c = text.charCodeAt(j)
      if (c === 92) { j += 2; continue }
      if (c === ch) return j + 1
      j += 1
    }
    return limit
  }
  if (ch === 47 && text.charCodeAt(i + 1) === 47) {
    const nl = text.indexOf('\n', i + 2)
    return nl < 0 || nl > limit ? limit : nl + 1
  }
  if (ch === 47 && text.charCodeAt(i + 1) === 42) {
    const close = text.indexOf('*/', i + 2)
    return close < 0 || close + 2 > limit ? limit : close + 2
  }
  return i
}

/** Matching `)` for the `(` at `open` (bounded; strings/comments skipped), or -1. */
function matchParen(text: string, open: number, maxScan = MAX_DECORATOR_ARGS_SCAN): number {
  const limit = Math.min(text.length, open + maxScan)
  let depth = 0
  let i = open
  while (i < limit) {
    const skipped = skipTrivia(text, i, limit)
    if (skipped !== i) { i = skipped; continue }
    const c = text.charCodeAt(i)
    if (c === 40) depth += 1
    else if (c === 41) {
      depth -= 1
      if (depth === 0) return i
    }
    i += 1
  }
  return -1
}

function skipSpaceAndComments(text: string, i: number, limit: number): number {
  let pos = i
  while (pos < limit) {
    const c = text.charCodeAt(pos)
    if (c === 32 || c === 9 || c === 10 || c === 13) { pos += 1; continue }
    if (c === 47 && (text.charCodeAt(pos + 1) === 47 || text.charCodeAt(pos + 1) === 42)) { pos = skipTrivia(text, pos, limit); continue }
    break
  }
  return pos
}

/** Parse one decorator at `at` (`@name`, `@ns.name`, optionally called). */
function decoratorAt(text: string, at: number, limit: number): DecoratorSpan | null {
  const m = /^@([A-Za-z_$][\w$]{0,127})(?:\.([A-Za-z_$][\w$]{0,127}))?/.exec(text.slice(at, Math.min(limit, at + 260)))
  if (!m) return null
  const name = m[2] ?? m[1]!
  const qualifier = m[2] ? m[1] : undefined
  const afterName = at + m[0].length
  let p = afterName
  while (p < limit && (text.charCodeAt(p) === 32 || text.charCodeAt(p) === 9)) p += 1
  if (text.charCodeAt(p) !== 40) return { name, ...(qualifier ? { qualifier } : {}), start: at, end: afterName }
  const close = matchParen(text, p)
  if (close < 0) return null
  return { name, ...(qualifier ? { qualifier } : {}), start: at, end: close + 1, args: text.slice(p + 1, close) }
}

/** Top-level comma split (parens/brackets/braces/strings aware). */
function splitTopLevelArgs(text: string): string[] {
  const out: string[] = []
  let depth = 0
  let from = 0
  let i = 0
  while (i < text.length) {
    const skipped = skipTrivia(text, i, text.length)
    if (skipped !== i) { i = skipped; continue }
    const c = text[i]
    if (c === '(' || c === '[' || c === '{') depth += 1
    else if (c === ')' || c === ']' || c === '}') depth -= 1
    else if (c === ',' && depth === 0) {
      out.push(text.slice(from, i).trim())
      from = i + 1
    }
    i += 1
  }
  const tail = text.slice(from).trim()
  if (tail) out.push(tail)
  return out.filter(Boolean)
}

const compact = (text: string): string => text.replace(/[ \t\r\n]+/g, '').slice(0, MAX_GUARD_TOKEN_LENGTH)

/** Guard tokens from decorators: one `UseGuards(X)` per listed guard plus known auth decorators. */
function nestDecoratorGuardTokens(decorators: readonly DecoratorSpan[]): string[] {
  const out: string[] = []
  const push = (token: string) => {
    if (token && !out.includes(token) && out.length < MAX_GUARDS_PER_ROUTE) out.push(token)
  }
  for (const d of decorators) {
    if (d.name === 'UseGuards' && d.args !== undefined) {
      for (const arg of splitTopLevelArgs(d.args)) {
        const head = /^(?:new[ \t]+)?([A-Za-z_$][\w$.]{0,127})/.exec(arg)?.[1]
        if (!head) continue
        const full = compact(arg.replace(/^new[ \t]+/, ''))
        push(`UseGuards(${full.length <= 96 ? full : head})`)
      }
    } else if (AUTH_DECORATOR_NAMES.has(d.name)) {
      push(`${d.name}(${compact(d.args ?? '')})`)
    }
  }
  return out
}

/** All decorators starting at line beginnings in `[from, to)`. */
function lineStartDecorators(text: string, from: number, to: number): DecoratorSpan[] {
  const out: DecoratorSpan[] = []
  const re = /(?:^|\n)[ \t]{0,64}@/g
  re.lastIndex = from
  let m: RegExpExecArray | null
  while ((m = re.exec(text)) !== null) {
    const at = m.index + m[0].length - 1
    if (at >= to) break
    const span = decoratorAt(text, at, to)
    if (span) {
      out.push(span)
      re.lastIndex = Math.max(span.end, at + 1)
    } else {
      re.lastIndex = at + 1
    }
  }
  return out
}

/** `@Args` names (body/variables) and DTO type names of one handler parameter list. */
function operationInput(params: string): ProgramRouteInput {
  const body: string[] = []
  const schemas: string[] = []
  for (const part of splitTopLevelArgs(params)) {
    const at = part.indexOf('@')
    if (at < 0) continue
    const span = decoratorAt(part, at, part.length)
    if (!span || span.name !== 'Args') continue
    const explicit = /^[ \t\r\n]*['"]([A-Za-z_][\w]{0,63})['"]/.exec(span.args ?? '')?.[1]
      ?? /\bname[ \t]*:[ \t]*['"]([A-Za-z_][\w]{0,63})['"]/.exec(span.args ?? '')?.[1]
    const rest = part.slice(span.end)
    const decl = /^[ \t\r\n]*(?:(?:public|private|protected|readonly)[ \t]+)*([A-Za-z_$][\w$]{0,63})[ \t]*\??[ \t]*:[ \t\r\n]*([A-Za-z_$][\w$]{0,127})?/.exec(rest)
    const name = explicit ?? decl?.[1]
    if (name && !body.includes(name) && body.length < MAX_ARGS_PER_OPERATION) body.push(name)
    const type = decl?.[2]
    if (type && /^[A-Z]/.test(type) && !/^(?:String|Number|Boolean|Date|Promise|Array|Record)$/.test(type) && !schemas.includes(type)) schemas.push(type)
  }
  return { params: [], query: [], body, schemas }
}

/** Class member declared right after `pos`: `[modifiers] name[<T>](` -> name + param-list span. */
function methodAfter(text: string, pos: number, limit: number): { name: string; nameIndex: number; params: string } | null {
  let p = skipSpaceAndComments(text, pos, limit)
  for (let guard = 0; guard < 16 && text.charCodeAt(p) === 64; guard += 1) {
    const bare = decoratorAt(text, p, limit)
    if (!bare) return null
    p = skipSpaceAndComments(text, bare.end, limit)
  }
  const m = /^((?:(?:public|private|protected|static|async|readonly|override|abstract)[ \t\r\n]{1,16}){0,6})([A-Za-z_$][\w$]{0,127})[ \t]{0,16}(?:<[^(){};]{0,256}>)?[ \t]{0,16}\(/.exec(text.slice(p, Math.min(limit, p + 1024)))
  if (!m) return null
  const open = p + m[0].length - 1
  const close = matchParen(text, open)
  if (close < 0) return null
  return { name: m[2]!, nameIndex: p + m[1]!.length, params: text.slice(open + 1, close) }
}

function nextBraceAtOrAfter(braceOpens: readonly number[], from: number): number {
  let lo = 0
  let hi = braceOpens.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (braceOpens[mid]! < from) lo = mid + 1
    else hi = mid
  }
  return lo < braceOpens.length ? braceOpens[lo]! : -1
}

/** Operation name: explicit `name: '...'` option, a leading string literal, else the handler method name. */
function operationName(args: string | undefined, method: string): string {
  const text = args ?? ''
  return /\bname[ \t]*:[ \t]*['"`]([A-Za-z_][\w]{0,127})['"`]/.exec(text)?.[1]
    ?? /^[ \t\r\n]*['"]([A-Za-z_][\w]{0,127})['"]/.exec(text)?.[1]
    ?? method
}

const GRAPHQL_MODULE_ROOT_RE = /\bGraphQLModule[ \t\r\n]{0,16}\.[ \t\r\n]{0,16}forRoot(?:Async)?[ \t\r\n]{0,16}(?:<[^>()]{0,256}>)?[ \t\r\n]{0,16}\(/g
const MOUNT_PATH_PROP_RE = /\bpath[ \t]{0,8}:[ \t\r\n]{0,8}['"`](\/[A-Za-z0-9._~\/-]{0,127})['"`]/

/**
 * Every GraphQL mount path declared by `GraphQLModule.forRoot({ path })` / `forRootAsync({ useFactory: () => ({ path }) })`
 * in one module file, in declaration order (a dual data-plane + metadata-plane server declares two). Bounded scan of
 * each call's balanced argument window ({@link DISCOVERY_PARSE_CEILINGS} `nestGraphqlMountScanChars`); string/comment aware.
 * An unclosed window past the ceiling is reported to `onTruncate` (`nest_graphql_mount_scan`), never clipped silently.
 */
export function resolveNestGraphqlMountPaths(content: string, onTruncate?: NestGraphqlTruncationSink): string[] {
  if (!content.includes('GraphQLModule')) return []
  const out: string[] = [], scanCap = DISCOVERY_PARSE_CEILINGS.nestGraphqlMountScanChars
  for (const m of content.matchAll(GRAPHQL_MODULE_ROOT_RE)) {
    const open = m.index + m[0].length - 1
    const close = matchParen(content, open, scanCap)
    if (close < 0 && content.length - open > scanCap) onTruncate?.('nest_graphql_mount_scan', scanCap, content.length - open)
    const window = content.slice(open + 1, close < 0 ? Math.min(content.length, open + scanCap) : close)
    const path = MOUNT_PATH_PROP_RE.exec(window)?.[1]?.replace(/\/+$/, '')
    if (path && !out.includes(path)) out.push(path)
  }
  return out
}

/** The single GraphQL mount a file declares (ambiguous multi-mount files resolve through the caller hook). */
export function resolveNestGraphqlMountPath(content: string, onTruncate?: NestGraphqlTruncationSink): string | undefined {
  const paths = resolveNestGraphqlMountPaths(content, onTruncate)
  return paths.length === 1 ? paths[0] : undefined
}

/**
 * Extract NestJS code-first GraphQL root operations from one file. Returns true when the file declared at
 * least one resolver operation (so the caller can skip unrelated extractors).
 */
export function extractNestGraphqlResolvers(file: string, content: string, ctx: NestGraphqlExtractCtx): boolean {
  if (!content.includes('@nestjs/graphql')) return false
  const imports = graphqlImports(content)
  if (imports.ops.size === 0 && imports.namespaces.size === 0) return false
  let matched = false
  const endpoint = resolveNestGraphqlMountPath(content, (category, cap, observed) =>
    ctx.addWarning(`Parse ceiling ${category} (${cap} chars, observed >=${observed}) hit in ${file}`)) ?? NEST_GRAPHQL_DEFAULT_ENDPOINT
  const classRe = /(?:^|\n)[ \t]{0,64}(?:export[ \t]+)?(?:default[ \t]+)?(?:abstract[ \t]+)?class[ \t]+[A-Za-z_$][\w$]{0,127}/g
  for (const cm of content.matchAll(classRe)) {
    if (!ctx.routesRemaining() || !ctx.consumeMatchAttempt()) break
    const classStart = cm.index + (cm[0].startsWith('\n') ? 1 : 0)
    const bodyOpen = nextBraceAtOrAfter(ctx.delimiters.braceOpens, cm.index + cm[0].length)
    if (bodyOpen < 0) break
    const bodyClose = ctx.findBraceClose(bodyOpen)
    if (bodyClose < 0) continue
    const headerFloor = Math.max(0, classStart - MAX_CLASS_HEADER_SCAN, content.lastIndexOf('\n}', classStart) + 1, content.lastIndexOf(';', classStart) + 1)
    const classGuards = nestDecoratorGuardTokens(lineStartDecorators(content, headerFloor, classStart))
    const memberDecorators = lineStartDecorators(content, bodyOpen + 1, bodyClose)
    // Group decorators stacked on the same member (only whitespace/comments between them).
    let i = 0
    while (i < memberDecorators.length) {
      let j = i
      while (j + 1 < memberDecorators.length
        && skipSpaceAndComments(content, memberDecorators[j]!.end, bodyClose) === memberDecorators[j + 1]!.start) j += 1
      const block = memberDecorators.slice(i, j + 1)
      i = j + 1
      const opDecorator = block.find(d => opKindOf(d, imports) !== undefined)
      if (!opDecorator) continue
      if (!ctx.routesRemaining() || !ctx.consumeMatchAttempt()) return matched
      const method = methodAfter(content, block[block.length - 1]!.end, bodyClose)
      if (!method) continue
      const kind = opKindOf(opDecorator, imports)!
      const opName = operationName(opDecorator.args, method.name)
      const guards = [...new Set([...classGuards, ...nestDecoratorGuardTokens(block)])].slice(0, MAX_GUARDS_PER_ROUTE)
      matched = true
      if (!ctx.addRoute({
        framework: 'nestjs',
        method: 'POST',
        path: `${endpoint}#gql:${kind}:${opName}`,
        file,
        line: ctx.lineAt(opDecorator.start),
        handler: method.name,
        handlerLine: ctx.lineAt(method.nameIndex),
        middleware: guards,
        guards,
        input: operationInput(method.params),
        extraction: 'ast',
      })) return matched
    }
  }
  return matched
}

/** Protocol operation suffix (`#gql:...`) of a route path, or `''` for plain REST paths. */
export function operationSuffixOf(path: string): string {
  const idx = path.indexOf('#gql:')
  return idx < 0 ? '' : path.slice(idx)
}

/** Transport path of a (possibly operation-keyed) route path: `/graphql#gql:query:x` -> `/graphql`. */
export function transportPathOf(path: string): string {
  const idx = path.indexOf('#gql:')
  return idx < 0 ? path : path.slice(0, idx)
}
