/**
 * Syntax-only per-file `RouteGuardIR` fact extraction (Council 9, Wave 2A).
 *
 * One `ts.SourceFile` walk per file (no `ts.createProgram`, no type checker) collects, in a single pass:
 *   - Next.js App Router handlers (`app/**\/route.ts` exported `GET`/`POST`/...), Pages API (`pages/api/**`),
 *     page routes and `'use server'` actions (file-level and inline; bound to pages later, never `/_next/action`),
 *   - Express / Fastify / Hono units, routes, `use` / `route` / `register` mounts and hooks (linked cross-file by
 *     `linkHttpMounts`),
 *   - NestJS `@Controller` + verb decorators + `@UseGuards`, and `@Resolver` GraphQL root fields,
 *   - tRPC v10/v11 procedure builders (`.use()` chains), routers (`router` / `createTRPCRouter` / nested objects)
 *     and `mergeRouters`,
 *   - GraphQL resolver maps (`{ Query: {...}, Mutation: {...} }`) and Pothos root fields.
 * Guard chains are identifiers as written; nothing is classified by vocabulary.
 */
import ts from 'typescript'
import { stripNextAppRouterUrlLessPath } from '../../core/url/next-app-route.ts'
import { ROUTE_IR_GUARD_LABEL_BUDGETS } from '../../core/budgets/run-safety-budgets-sink-scan.ts'
import type { GuardSite, HttpFileFacts, HttpFramework, HttpRouteFact, HttpUnitFact, HttpUseFact, MountArg, PathPiece } from './import-graph.ts'
import { joinRoutePath } from './import-graph.ts'
import type { RouteIRFramework, RouteIRParamLocation, RouteIRParamSlot, RouteIRProtocol } from './types.ts'

export interface LocalRecord {
  readonly framework: RouteIRFramework; readonly protocol: RouteIRProtocol; readonly method: string; readonly path: string; readonly line: number
  readonly guardChain: readonly string[]; readonly slots: readonly RouteIRParamSlot[]; readonly proven: boolean
}
export type OpType = 'QUERY' | 'MUTATION' | 'SUBSCRIPTION'
export interface TrpcChain { readonly base: string | null; readonly uses: readonly string[] }
export type TrpcEntry =
  | { readonly kind: 'proc'; readonly key: string; readonly op: OpType; readonly chain: TrpcChain; readonly slots: readonly RouteIRParamSlot[]; readonly line: number }
  | { readonly kind: 'ref'; readonly key: string; readonly ident: string; readonly line: number }
  | { readonly kind: 'nested'; readonly key: string; readonly entries: readonly TrpcEntry[]; readonly line: number }
export interface TrpcRouterFact { readonly name: string; readonly entries: readonly TrpcEntry[]; readonly merges: readonly string[]; readonly line: number }
export interface ActionFact {
  readonly name: string; readonly line: number; readonly slots: readonly RouteIRParamSlot[]
  /** Wrapper / builder guard chain as written (`authActionClient`, `.use(mw)` args, `withAuth(...)` wrappers). */
  readonly guardChain?: readonly string[]
}
export interface FileFacts {
  readonly file: string
  readonly local: LocalRecord[]
  readonly http: HttpFileFacts
  readonly trpcRouters: TrpcRouterFact[]
  readonly trpcProcedures: Map<string, TrpcChain>
  /** Exported actions of a file-level `'use server'` module. */
  readonly exportedActions: ActionFact[]
  /** Inline `'use server'` functions (bound to this file's page route when it is a page). */
  readonly inlineActions: ActionFact[]
  pageRoute: string | null
  nestGlobalPrefix: string | null
  /** Guard labels clipped at `ROUTE_IR_GUARD_LABEL_BUDGETS` in this file (per-extraction, never process-global). */
  guardLabelClips: number
}

const HTTP_VERBS: ReadonlyMap<string, string> = new Map([['get', 'GET'], ['post', 'POST'], ['put', 'PUT'], ['patch', 'PATCH'], ['delete', 'DELETE'], ['head', 'HEAD'], ['options', 'OPTIONS'], ['all', 'ALL']])
/** Members a unit construction chain may link through (`new Hono().basePath(p).use(mw).route(p, sub).post(...)`). */
const CHAIN_LINKS = (member: string): boolean => HTTP_VERBS.has(member) || member === 'use' || member === 'route' || member === 'basePath'
const EXPORT_VERBS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
const NEST_VERBS: ReadonlyMap<string, string> = new Map([['Get', 'GET'], ['Post', 'POST'], ['Put', 'PUT'], ['Patch', 'PATCH'], ['Delete', 'DELETE'], ['Head', 'HEAD'], ['Options', 'OPTIONS'], ['All', 'ALL']])
const GQL_ROOTS: ReadonlyMap<string, OpType> = new Map([['Query', 'QUERY'], ['Mutation', 'MUTATION'], ['Subscription', 'SUBSCRIPTION']])
const TRPC_OPS: ReadonlyMap<string, OpType> = new Map([['query', 'QUERY'], ['mutation', 'MUTATION'], ['subscription', 'SUBSCRIPTION']])
const TRPC_BUILDERS: ReadonlySet<string> = new Set(['use', 'input', 'output', 'meta', 'concat', 'unstable_concat'])
const TRPC_ROUTER_FNS: ReadonlySet<string> = new Set(['router', 'createTRPCRouter', 'createRouter'])
const FASTIFY_HOOK_KEYS: ReadonlySet<string> = new Set(['onRequest', 'preParsing', 'preValidation', 'preHandler'])
const POTHOS_SINGLE: ReadonlyMap<string, OpType> = new Map([['queryField', 'QUERY'], ['mutationField', 'MUTATION'], ['subscriptionField', 'SUBSCRIPTION']])
const POTHOS_MULTI: ReadonlyMap<string, OpType> = new Map([['queryFields', 'QUERY'], ['mutationFields', 'MUTATION'], ['subscriptionFields', 'SUBSCRIPTION']])
const POTHOS_TYPE: ReadonlyMap<string, OpType> = new Map([['queryType', 'QUERY'], ['mutationType', 'MUTATION'], ['subscriptionType', 'SUBSCRIPTION']])
const INPUT_CONTAINERS: ReadonlyMap<string, RouteIRParamLocation> = new Map([['body', 'body'], ['query', 'query'], ['params', 'path']])
/** NestJS input decorators (`@Args` = GraphQL arguments, carried in the request body). */
const NEST_PARAM_DECORATORS: ReadonlyMap<string, RouteIRParamLocation> = new Map([
  ['Param', 'path'], ['Query', 'query'], ['Body', 'body'], ['Args', 'body'],
])
const LABEL_MAX_CHARS = ROUTE_IR_GUARD_LABEL_BUDGETS.maxChars // clips are counted per file (`FileFacts.guardLabelClips`)
/** Hono request validator / body targets (`c.req.valid('form')`) -> slot location. */
const VALID_TARGETS: ReadonlyMap<string, RouteIRParamLocation> = new Map([
  ['form', 'body'], ['json', 'body'], ['query', 'query'], ['param', 'path'],
])
/** Fetch / Hono body readers whose result carries the request body (`await c.req.parseBody()`, `await req.formData()`). */
const BODY_READERS: ReadonlySet<string> = new Set(['json', 'parseBody', 'formData'])
const DENY_STATUS: ReadonlySet<string> = new Set(['401', '403'])

type FnLike = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration

const isFnLike = (n: ts.Node | undefined): n is FnLike =>
  !!n && (ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n))
const propName = (n: ts.PropertyName | undefined): string | null =>
  !n ? null : ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isNumericLiteral(n) || ts.isPrivateIdentifier(n) ? n.text : null
const calleeName = (call: ts.CallExpression): string | null =>
  ts.isIdentifier(call.expression) ? call.expression.text : ts.isPropertyAccessExpression(call.expression) ? call.expression.name.text : null

/**
 * Syntactic passthrough middleware: the body calls its `next` parameter, never throws, carries no `401` / `403` literal,
 * and every own `return` hands back the `next()` result or ends with an explicit non-auth error status (`c.json(e, 429)`).
 */
export function isPassthroughMiddlewareFn(fn: ts.FunctionLikeDeclaration): boolean {
  if (!fn.body) return false
  const p1 = fn.parameters[1]
  const next = p1 && ts.isIdentifier(p1.name) ? p1.name.text : 'next'
  const isNext = (e: ts.Expression | undefined, status = false): boolean => {
    let x = e
    while (x && (ts.isAwaitExpression(x) || ts.isParenthesizedExpression(x))) x = x.expression
    return !!x && ts.isCallExpression(x) && ((ts.isIdentifier(x.expression) && x.expression.text === next)
      || (status && x.arguments.some(a => ts.isNumericLiteral(a) && Number(a.text) >= 400 && Number(a.text) < 600)))
  }
  let calls = false
  let denies = false
  const visit = (n: ts.Node, own: boolean): void => {
    if (denies) return
    if (ts.isThrowStatement(n) || (ts.isNumericLiteral(n) && DENY_STATUS.has(n.text))) denies = true
    else if (own && ts.isReturnStatement(n) && !isNext(n.expression, true)) denies = true
    else if (ts.isCallExpression(n) && isNext(n)) calls = true
    ts.forEachChild(n, c => visit(c, own && !isFnLike(c)))
  }
  if (ts.isBlock(fn.body)) visit(fn.body, true)
  else if (!isNext(fn.body)) visit(fn.body, false)
  else calls = true
  return calls && !denies
}

function asObject(e: ts.Node | undefined): ts.ObjectLiteralExpression | null {
  let cur = e
  while (cur && ts.isParenthesizedExpression(cur)) cur = cur.expression
  return cur && ts.isObjectLiteralExpression(cur) ? cur : null
}

/** Object literal returned by `t => ({ ... })` / `function (t) { return { ... } }`. */
function returnedObject(fn: ts.Node | undefined): ts.ObjectLiteralExpression | null {
  if (!fn || !(ts.isArrowFunction(fn) || ts.isFunctionExpression(fn))) return null
  if (!ts.isBlock(fn.body)) return asObject(fn.body)
  const ret = fn.body.statements.find(ts.isReturnStatement)
  return asObject(ret?.expression)
}

class FileWalker {
  readonly facts: FileFacts
  readonly sf: ts.SourceFile
  readonly consts = new Map<string, string>()
  readonly topInits = new Map<string, ts.Expression>()
  readonly fnStack: Array<{ name: string; params: ReadonlySet<string> }> = []
  readonly units: HttpUnitFact[] = []
  readonly routes: HttpRouteFact[] = []
  readonly uses: HttpUseFact[] = []
  readonly pluginCalls: Array<{ callee: string; arg: string; key: string; pos: number }> = []
  readonly receivers = new Set<string>()

  constructor(file: string, sf: ts.SourceFile) {
    this.sf = sf
    this.facts = {
      file, local: [], http: { file, units: this.units, routes: this.routes, uses: this.uses }, trpcRouters: [], trpcProcedures: new Map(),
      exportedActions: [], inlineActions: [], pageRoute: null, nestGlobalPrefix: null, guardLabelClips: 0,
    }
  }

  line(n: ts.Node): number { return this.sf.getLineAndCharacterOfPosition(n.getStart(this.sf)).line + 1 }

  /** Guard-chain label; `keepArgs` preserves a guard factory call with its arguments (`Guard(Flag.X)`) as written. */
  label(e: ts.Expression, keepArgs = false): string {
    if (ts.isIdentifier(e)) return e.text
    if (ts.isCallExpression(e) && keepArgs && e.arguments.length > 0) {
      const text = e.getText(this.sf).replace(/\s+/g, '')
      if (text.length <= LABEL_MAX_CHARS) return text
      this.facts.guardLabelClips += 1
    }
    if (ts.isCallExpression(e)) return this.label(e.expression)
    if (isFnLike(e)) return `inline@L${this.line(e)}`
    if (ts.isAwaitExpression(e) || ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e)) return this.label(e.expression)
    const text = e.getText(this.sf).replace(/\s+/g, '')
    if (text.length <= LABEL_MAX_CHARS) return text
    this.facts.guardLabelClips += 1
    return `expr@L${this.line(e)}`
  }

  flatten(args: readonly ts.Expression[]): ts.Expression[] {
    return args.flatMap(a => (ts.isArrayLiteralExpression(a) ? this.flatten(a.elements.filter((x): x is ts.Expression => !ts.isOmittedExpression(x))) : [a]))
  }

  /** String path value: literals and same-file consts are `proven`; anything dynamic becomes `:param` + `inferred`. */
  path(e: ts.Expression | undefined): PathPiece | null {
    if (!e) return null
    if (ts.isStringLiteralLike(e)) return { text: e.text, proven: true }
    if (ts.isIdentifier(e)) { const v = this.consts.get(e.text); return v !== undefined ? { text: v, proven: true } : null }
    if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e)) return this.path(e.expression)
    if (ts.isTemplateExpression(e)) {
      let text = e.head.text
      let proven = true
      for (const span of e.templateSpans) {
        const v = this.path(span.expression)
        text += (v ? v.text : ':param') + span.literal.text
        proven &&= !!v?.proven
      }
      return { text, proven }
    }
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const l = this.path(e.left)
      const r = this.path(e.right)
      if (!l && !r) return null
      return { text: `${l?.text ?? ':param'}${r?.text ?? ':param'}`, proven: !!l?.proven && !!r?.proven }
    }
    return null
  }

  /** Unit key for a receiver identifier: enclosing-function params scope as `fn:<name>`. */
  unitKey(ident: string): string {
    for (let i = this.fnStack.length - 1; i >= 0; i--) if (this.fnStack[i]!.params.has(ident)) return `fn:${this.fnStack[i]!.name}`
    return ident
  }

  /** Declaration site of a middleware argument (inline function bodies are checked for a syntactic passthrough). */
  site(e: ts.Expression): GuardSite {
    return { line: this.line(e), ...(isFnLike(e) && isPassthroughMiddlewareFn(e) ? { inlinePassthrough: true } : {}) }
  }

  mountArg(e: ts.Expression): MountArg {
    return { ...this.mountRef(e), ...this.site(e) }
  }

  mountRef(e: ts.Expression): MountArg {
    if (ts.isIdentifier(e)) return { name: e.text, ref: { ident: e.text } }
    if (ts.isCallExpression(e) && e.arguments.length === 1 && ts.isStringLiteralLike(e.arguments[0]!)
      && ((ts.isIdentifier(e.expression) && e.expression.text === 'require') || e.expression.kind === ts.SyntaxKind.ImportKeyword)) {
      return { name: `module:${e.arguments[0].text}`, ref: { spec: e.arguments[0].text } }
    }
    if (ts.isAwaitExpression(e)) return this.mountRef(e.expression)
    return { name: this.label(e) }
  }

  slots(fn: ts.Node | undefined): RouteIRParamSlot[] {
    if (!fn) return []
    const out = new Map<string, RouteIRParamSlot>()
    const add = (name: string, location: RouteIRParamLocation) => { if (name) out.set(`${location}:${name}`, { name, location }) }
    const formParams = new Set(isFnLike(fn) ? fn.parameters.filter(p => ts.isIdentifier(p.name) && p.type?.getText(this.sf) === 'FormData').map(p => (p.name as ts.Identifier).text) : [])
    /** Locals bound to a whole body / validated target (`const body = await c.req.parseBody()`). */
    const boundLocals = new Map<string, RouteIRParamLocation>()
    /** Location a body reader / validator call yields (`c.req.valid('form')` -> body, `c.req.parseBody()` -> body). */
    /** `strict`: a generic reader (`json` / `formData`) counts only on a request receiver (never an outbound response). */
    const readerLoc = (e: ts.Expression, strict = true): RouteIRParamLocation | undefined => {
      let x = e
      while (ts.isAwaitExpression(x) || ts.isParenthesizedExpression(x)) x = x.expression
      if (!ts.isCallExpression(x)) return undefined
      const callee = calleeName(x)
      const a0 = x.arguments[0]
      if (callee === 'valid' && a0 && ts.isStringLiteralLike(a0)) return VALID_TARGETS.get(a0.text)
      const recv = ts.isPropertyAccessExpression(x.expression) ? x.expression.expression.getText(this.sf).toLowerCase() : ''
      const request = recv.endsWith('req') || recv.endsWith('request')
      return callee && BODY_READERS.has(callee) && (!strict || callee === 'parseBody' || request) ? 'body' : undefined
    }
    const visit = (n: ts.Node): void => {
      if (ts.isPropertyAccessExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
        const loc = INPUT_CONTAINERS.get(n.expression.name.text)
        if (loc && !(ts.isCallExpression(n.parent) && n.parent.expression === n)) add(n.name.text, loc)
      } else if (ts.isPropertyAccessExpression(n) && !(ts.isCallExpression(n.parent) && n.parent.expression === n)) {
        const loc = ts.isIdentifier(n.expression) ? boundLocals.get(n.expression.text) : readerLoc(n.expression)
        if (loc) add(n.name.text, loc)
      } else if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.name)) {
        const loc = readerLoc(n.initializer)
        if (loc) boundLocals.set(n.name.text, loc)
      } else if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && n.initializer) {
        let init: ts.Expression = n.initializer
        while (ts.isAwaitExpression(init) || ts.isParenthesizedExpression(init)) init = init.expression
        const loc = ts.isPropertyAccessExpression(init) ? INPUT_CONTAINERS.get(init.name.text) : readerLoc(init, false)
        if (loc) for (const el of n.name.elements) add(propName(el.propertyName) ?? (ts.isIdentifier(el.name) ? el.name.text : ''), loc)
      } else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.arguments[0] && ts.isStringLiteralLike(n.arguments[0])) {
        const m = n.expression.name.text
        const recv = n.expression.expression.getText(this.sf)
        if (m === 'get' && recv.endsWith('searchParams')) add(n.arguments[0].text, 'query')
        else if (m === 'get' && (recv.endsWith('formData') || formParams.has(recv))) add(n.arguments[0].text, 'body')
        else if ((m === 'query' || m === 'param') && recv.endsWith('req')) add(n.arguments[0].text, m === 'query' ? 'query' : 'path')
      }
      ts.forEachChild(n, visit)
    }
    visit(fn)
    return [...out.values()]
  }

  // -------------------------------------------------------------------------------------------
  // Express / Fastify / Hono
  // -------------------------------------------------------------------------------------------

  unitFactory(init: ts.Expression): Omit<HttpUnitFact, 'key'> | null {
    let e = init
    while (ts.isAwaitExpression(e) || ts.isParenthesizedExpression(e) || ts.isAsExpression(e)) e = e.expression
    if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === 'basePath') {
      const inner = this.unitFactory(e.expression.expression)
      const base = this.path(e.arguments[0])
      return inner ? { ...inner, ...(base ? { basePrefix: base } : {}) } : null
    }
    // A construction chain (`new Hono().use(mw).post(...)`) declares the unit its root constructs.
    if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && CHAIN_LINKS(e.expression.name.text)) {
      return this.unitFactory(e.expression.expression)
    }
    const name = ts.isCallExpression(e) || ts.isNewExpression(e) ? (ts.isIdentifier(e.expression) ? e.expression.text : ts.isPropertyAccessExpression(e.expression) ? e.expression.getText(this.sf) : '') : ''
    if (ts.isNewExpression(e) && (name === 'Hono' || name === 'OpenAPIHono')) return { kind: 'app', framework: 'hono' }
    if (ts.isCallExpression(e) && name === 'express') return { kind: 'app', framework: 'express' }
    if (ts.isCallExpression(e) && (name === 'fastify' || name === 'Fastify')) return { kind: 'app', framework: 'fastify' }
    if (name === 'Router' || name === 'express.Router') return { kind: 'router', framework: 'express' }
    return null
  }

  hookMiddleware(opts: ts.Expression | undefined): ts.Expression[] {
    if (!opts || !ts.isObjectLiteralExpression(opts)) return []
    return opts.properties.flatMap(p =>
      (ts.isPropertyAssignment(p) && FASTIFY_HOOK_KEYS.has(propName(p.name) ?? '') ? this.flatten([p.initializer]) : []))
  }

  /** `recv.<verb>(path, ...mw, handler)`, `recv.route(path).<verb>(...)`, `recv.route({ method, url, ... })`. */
  /**
   * Variable a construction chain belongs to (`const r = new Hono().use(mw).post(...)` -> `r`) when `recv` (a chain
   * link's receiver) is rooted at a unit constructor; null for identifier-rooted chains and anonymous chains.
   */
  chainOwner(recv: ts.Expression, call: ts.CallExpression): string | null {
    let root = recv
    while (ts.isCallExpression(root) && ts.isPropertyAccessExpression(root.expression) && CHAIN_LINKS(root.expression.name.text)) {
      root = root.expression.expression
    }
    if (!ts.isNewExpression(root) || !this.unitFactory(root)) return null
    let top: ts.Node = call
    const link = (n: ts.Node): boolean =>
      ts.isPropertyAccessExpression(n.parent) && ts.isCallExpression(n.parent.parent) && n.parent.parent.expression === n.parent
    while (link(top)) {
      top = top.parent.parent
    }
    let p = top.parent
    while (ts.isParenthesizedExpression(p) || ts.isAsExpression(p) || ts.isSatisfiesExpression(p)) p = p.parent
    return ts.isVariableDeclaration(p) && ts.isIdentifier(p.name) && p.initializer ? p.name.text : null
  }

  httpCall(call: ts.CallExpression, pa: ts.PropertyAccessExpression): boolean {
    const name = pa.name.text
    const verb = HTTP_VERBS.get(name)
    let recv = pa.expression
    const owner = verb && !ts.isIdentifier(recv) ? this.chainOwner(recv, call) : null
    if (owner) {
      const p = this.path(call.arguments[0])
      if (!p?.text.startsWith('/') || call.arguments.length < 2) return false
      this.addRoute(owner, 'hono', verb!, p, call.arguments.slice(1), call, false, pa.name)
      return true
    }
    if (verb && ts.isCallExpression(recv)) {
      let base: ts.Expression = recv
      while (ts.isCallExpression(base) && ts.isPropertyAccessExpression(base.expression) && HTTP_VERBS.has(base.expression.name.text)) base = base.expression.expression
      if (ts.isIdentifier(base) && call.arguments.length >= 2) {
        const p = this.path(call.arguments[0])
        if (!p?.text.startsWith('/')) return false
        this.addRoute(base.text, 'hono', verb, p, call.arguments.slice(1), call, false, pa.name)
        return true
      }
      if (!ts.isCallExpression(base) || !ts.isPropertyAccessExpression(base.expression) || base.expression.name.text !== 'route' || base.arguments.length !== 1) return false
      const p = this.path(base.arguments[0])
      if (!p || !ts.isIdentifier(base.expression.expression)) return false
      this.addRoute(base.expression.expression.text, 'express', verb, p, [...call.arguments], call, true)
      return true
    }
    if (!ts.isIdentifier(recv)) return false
    if (verb && call.arguments.length >= 2) {
      const p = this.path(call.arguments[0])
      const dynamic = !p && !ts.isStringLiteralLike(call.arguments[0]!)
      if (!p && !dynamic) return false
      if (p && !p.text.startsWith('/') && p.text !== '*') return false
      this.addRoute(recv.text, 'express', verb, p ?? { text: '/:param', proven: false }, call.arguments.slice(1), call, false, pa.name)
      return true
    }
    if (name === 'route' && call.arguments.length === 1 && ts.isObjectLiteralExpression(call.arguments[0]!)) {
      const obj = call.arguments[0]
      const prop = (k: string) => obj.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && propName(p.name) === k)?.initializer
      const url = this.path(prop('url') ?? prop('path'))
      const m = prop('method')
      const methods = m ? this.flatten([m]).filter(ts.isStringLiteralLike).map(x => x.text.toUpperCase()) : []
      const handler = prop('handler')
      for (const method of methods) this.addRoute(recv.text, 'fastify', method, url ?? { text: '/:param', proven: false }, [obj, ...(handler ? [handler] : [])], call, false)
      return methods.length > 0
    }
    return false
  }

  /** `at` anchors a construction-chain link at its member name (every link of one chain starts at the same `new`). */
  addRoute(
    recv: string, framework: HttpFramework, method: string, path: PathPiece, rest: readonly ts.Expression[], call: ts.CallExpression,
    chained: boolean, at: ts.Node = call,
  ): void {
    const args = this.flatten([...rest])
    const handler = args.length > 0 ? args[args.length - 1] : undefined
    const mid = args.slice(0, Math.max(0, args.length - 1))
    const items = mid.flatMap(a => (ts.isObjectLiteralExpression(a) ? this.hookMiddleware(a) : [a]))
    const middleware = items.map(a => this.label(a))
    const fw: HttpFramework = mid.some(ts.isObjectLiteralExpression) ? 'fastify' : framework
    this.receivers.add(recv)
    this.routes.push({
      unit: this.unitKey(recv), framework: fw, method, path, middleware, middlewareSites: items.map(a => this.site(a)),
      slots: this.slots(isFnLike(handler) ? handler : undefined),
      pos: at.getStart(this.sf), line: this.line(at), strong: chained || isFnLike(handler),
    })
  }

  /** `use(prefix?, ...args)`, Hono `route(prefix, sub)`, Fastify `register(plugin, { prefix })` / `addHook(name, fn)`. */
  mountCall(call: ts.CallExpression, pa: ts.PropertyAccessExpression): boolean {
    const owner = ts.isIdentifier(pa.expression) ? null : this.chainOwner(pa.expression, call)
    if (!ts.isIdentifier(pa.expression) && !owner) return false
    const recv = owner ?? (pa.expression as ts.Identifier).text
    const args = call.arguments
    const pos = (owner ? pa.name : call).getStart(this.sf)
    const push = (prefix: PathPiece | null, list: readonly ts.Expression[], mountOnly: boolean, at = pos) => {
      this.receivers.add(recv)
      this.uses.push({ unit: this.unitKey(recv), prefix, args: this.flatten([...list]).map(a => this.mountArg(a)), pos: at, mountOnly })
    }
    switch (pa.name.text) {
      case 'use': {
        const prefix = this.path(args[0])
        if (args.length === 0) return false
        push(prefix, prefix ? args.slice(1) : [...args], false)
        return true
      }
      case 'route': {
        const prefix = this.path(args[0])
        if (args.length !== 2 || !prefix?.text.startsWith('/') || isFnLike(args[1])) return false
        push(prefix, [args[1]!], true)
        return true
      }
      case 'register': {
        if (args.length === 0) return false
        const opts = args[1]
        const prefixProp = opts && ts.isObjectLiteralExpression(opts)
          ? opts.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && propName(p.name) === 'prefix') : undefined
        push(prefixProp ? this.path(prefixProp.initializer) ?? { text: '/:param', proven: false } : null, [args[0]!], true)
        return true
      }
      case 'addHook': {
        if (args.length !== 2 || !ts.isStringLiteralLike(args[0]!) || !FASTIFY_HOOK_KEYS.has(args[0].text)) return false
        push(null, [args[1]!], false, -1)
        return true
      }
      default:
        return false
    }
  }

  // -------------------------------------------------------------------------------------------
  // tRPC
  // -------------------------------------------------------------------------------------------

  /** Unwind a procedure builder chain (`base.use(a).input(z).use(b)`) to its base and ordered `.use` labels. */
  trpcChain(e: ts.Expression): { chain: TrpcChain; input: ts.Expression | undefined; rooted: boolean; steps: number } {
    const uses: string[] = []
    let input: ts.Expression | undefined
    let steps = 0
    let cur = e
    while (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression) && TRPC_BUILDERS.has(cur.expression.name.text)) {
      if (cur.expression.name.text === 'use') uses.unshift(...cur.arguments.map(a => this.label(a)))
      if (cur.expression.name.text === 'input') input = cur.arguments[0]
      cur = cur.expression.expression
      steps++
    }
    const rooted = ts.isPropertyAccessExpression(cur) && cur.name.text === 'procedure'
    const base = ts.isIdentifier(cur) || rooted ? cur.getText(this.sf) : null
    return { chain: { base, uses }, input, rooted, steps }
  }

  inputSlots(input: ts.Expression | undefined): RouteIRParamSlot[] {
    if (!input) return []
    const obj = ts.isCallExpression(input) && input.arguments[0] && ts.isObjectLiteralExpression(input.arguments[0]) ? input.arguments[0] : null
    const names = obj ? obj.properties.map(p => propName(p.name)).filter((n): n is string => !!n) : []
    return names.length > 0 ? names.map(name => ({ name, location: 'input' as const })) : [{ name: 'input', location: 'input' }]
  }

  trpcEntries(obj: ts.ObjectLiteralExpression): TrpcEntry[] {
    const out: TrpcEntry[] = []
    for (const p of obj.properties) {
      const key = propName(p.name)
      if (!key) continue
      const line = this.line(p)
      if (ts.isShorthandPropertyAssignment(p)) { out.push({ kind: 'ref', key, ident: p.name.text, line }); continue }
      if (!ts.isPropertyAssignment(p)) continue
      const v = p.initializer
      if (ts.isIdentifier(v)) out.push({ kind: 'ref', key, ident: v.text, line })
      else if (ts.isObjectLiteralExpression(v)) out.push({ kind: 'nested', key, entries: this.trpcEntries(v), line })
      else if (ts.isCallExpression(v) && TRPC_ROUTER_FNS.has(calleeName(v) ?? '') && v.arguments[0] && ts.isObjectLiteralExpression(v.arguments[0])) {
        out.push({ kind: 'nested', key, entries: this.trpcEntries(v.arguments[0]), line })
      } else if (ts.isCallExpression(v) && ts.isPropertyAccessExpression(v.expression) && TRPC_OPS.has(v.expression.name.text)) {
        const { chain, input } = this.trpcChain(v.expression.expression)
        out.push({ kind: 'proc', key, op: TRPC_OPS.get(v.expression.name.text)!, chain, slots: this.inputSlots(input), line })
      }
    }
    return out
  }

  trpcDecl(name: string, init: ts.Expression, line: number): void {
    if (ts.isCallExpression(init)) {
      const callee = calleeName(init)
      if (callee && TRPC_ROUTER_FNS.has(callee) && init.arguments[0] && ts.isObjectLiteralExpression(init.arguments[0])) {
        const entries = this.trpcEntries(init.arguments[0])
        if (entries.length > 0) this.facts.trpcRouters.push({ name, entries, merges: [], line })
        return
      }
      if (callee === 'mergeRouters') {
        this.facts.trpcRouters.push({ name, entries: [], merges: init.arguments.filter(ts.isIdentifier).map(a => a.text), line })
        return
      }
    }
    const { chain, rooted, steps } = this.trpcChain(init)
    if (rooted || (steps > 0 && chain.base !== null && chain.uses.length > 0)) this.facts.trpcProcedures.set(name, chain)
  }

  // -------------------------------------------------------------------------------------------
  // GraphQL (resolver maps + Pothos) and NestJS
  // -------------------------------------------------------------------------------------------

  gql(op: OpType, field: string, at: ts.Node, guards: readonly string[], fn?: ts.Node): void {
    this.facts.local.push({ framework: 'graphql', protocol: 'graphql', method: op, path: `#gql:${field}`, line: this.line(at), guardChain: guards, slots: this.slots(fn), proven: true })
  }

  /** Wrapper calls around a resolver (`requireX(resolver)`) and Pothos `authScopes` options, as written. */
  fieldGuards(v: ts.Node | undefined): string[] {
    const out: string[] = []
    let cur = v
    while (cur && ts.isCallExpression(cur) && ts.isIdentifier(cur.expression) && cur.arguments.length > 0) { out.push(cur.expression.text); cur = cur.arguments[cur.arguments.length - 1] }
    const scan = (n: ts.Node): void => {
      if (ts.isPropertyAssignment(n) && propName(n.name) === 'authScopes') out.push('authScopes')
      else ts.forEachChild(n, scan)
    }
    if (v) scan(v)
    return out
  }

  gqlObject(op: OpType, obj: ts.ObjectLiteralExpression): void {
    for (const p of obj.properties) {
      const key = propName(p.name)
      if (!key || ts.isSpreadAssignment(p)) continue
      const v = ts.isPropertyAssignment(p) ? p.initializer : undefined
      this.gql(op, key, p, this.fieldGuards(v), ts.isMethodDeclaration(p) ? p : v)
    }
  }

  pothosCall(call: ts.CallExpression, name: string): void {
    const single = POTHOS_SINGLE.get(name)
    const a0 = call.arguments[0]
    if (single && a0 && ts.isStringLiteralLike(a0)) { this.gql(single, a0.text, call, this.fieldGuards(call.arguments[1]), call.arguments[1]); return }
    const multi = POTHOS_MULTI.get(name)
    const typed = POTHOS_TYPE.get(name)
    const fieldsFn = multi ? a0 : typed && a0 && ts.isObjectLiteralExpression(a0)
      ? a0.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && propName(p.name) === 'fields')?.initializer : undefined
    const obj = returnedObject(fieldsFn)
    if (obj) this.gqlObject((multi ?? typed)!, obj)
  }

  decorators(n: ts.Node): Array<{ name: string; args: readonly ts.Expression[] }> {
    if (!ts.canHaveDecorators(n)) return []
    return (ts.getDecorators(n) ?? []).flatMap((d): Array<{ name: string; args: readonly ts.Expression[] }> => {
      const e = d.expression
      if (ts.isCallExpression(e) && ts.isIdentifier(e.expression)) return [{ name: e.expression.text, args: e.arguments }]
      return ts.isIdentifier(e) ? [{ name: e.text, args: [] }] : []
    })
  }

  nestPrefix(arg: ts.Expression | undefined): PathPiece {
    if (arg && ts.isObjectLiteralExpression(arg)) {
      const p = arg.properties.find((x): x is ts.PropertyAssignment => ts.isPropertyAssignment(x) && propName(x.name) === 'path')
      return p ? this.path(p.initializer) ?? { text: '/:param', proven: false } : { text: '', proven: true }
    }
    return arg ? this.path(this.flatten([arg])[0]) ?? { text: '/:param', proven: false } : { text: '', proven: true }
  }

  nestParamSlots(m: ts.MethodDeclaration): RouteIRParamSlot[] {
    return m.parameters.flatMap(p => this.decorators(p).flatMap(d => {
      const loc = NEST_PARAM_DECORATORS.get(d.name)
      const a = d.args[0]
      return loc && a && ts.isStringLiteralLike(a) ? [{ name: a.text, location: loc }] : []
    }))
  }

  nestClass(node: ts.ClassDeclaration): void {
    const decs = this.decorators(node)
    const ctl = decs.find(d => d.name === 'Controller')
    const isResolver = decs.some(d => d.name === 'Resolver')
    if (!ctl && !isResolver) return
    const useGuards = (ds: typeof decs): string[] =>
      ds.filter(d => d.name === 'UseGuards').flatMap(d => d.args.map(a => this.label(a, true)))
    const classGuards = useGuards(decs)
    const prefix = ctl ? this.nestPrefix(ctl.args[0]) : { text: '', proven: true }
    for (const m of node.members) {
      if (!ts.isMethodDeclaration(m)) continue
      const mdecs = this.decorators(m)
      const guards = [...classGuards, ...useGuards(mdecs)]
      const methodName = propName(m.name) ?? 'anonymous'
      for (const d of mdecs) {
        const verb = ctl ? NEST_VERBS.get(d.name) : undefined
        const op = isResolver ? GQL_ROOTS.get(d.name) : undefined
        if (verb) {
          const sub = d.args[0] ? this.path(d.args[0]) ?? { text: '/:param', proven: false } : { text: '', proven: true }
          this.facts.local.push({
            framework: 'nestjs', protocol: 'http', method: verb, path: joinRoutePath(prefix.text, sub.text), line: this.line(m),
            guardChain: guards, slots: this.nestParamSlots(m), proven: prefix.proven && sub.proven,
          })
        } else if (op) {
          const opts = d.args.find(ts.isObjectLiteralExpression)
          const named = opts?.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && propName(p.name) === 'name')
          const field = named && ts.isStringLiteralLike(named.initializer) ? named.initializer.text : methodName
          this.facts.local.push({ framework: 'nestjs', protocol: 'graphql', method: op, path: `#gql:${field}`, line: this.line(m), guardChain: guards, slots: this.nestParamSlots(m), proven: true })
        }
      }
    }
  }

  // -------------------------------------------------------------------------------------------
  // Walk
  // -------------------------------------------------------------------------------------------

  fnName(n: FnLike): string {
    if ((ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isMethodDeclaration(n)) && n.name) return propName(n.name) ?? 'anonymous'
    let p: ts.Node = n.parent
    while (p && (ts.isCallExpression(p) || ts.isParenthesizedExpression(p) || ts.isAsExpression(p))) p = p.parent
    if (p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) return p.name.text
    if (p && ts.isExportAssignment(p)) return 'default'
    if (ts.isFunctionDeclaration(n) && (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.DefaultKeyword)) return 'default'
    return `anon@L${this.line(n)}`
  }

  visitCall(call: ts.CallExpression): void {
    const name = calleeName(call)
    if (!name) return
    if (ts.isPropertyAccessExpression(call.expression)) {
      const pa = call.expression
      if (this.httpCall(call, pa) || this.mountCall(call, pa)) return
      if (name === 'setGlobalPrefix' && call.arguments[0] && ts.isStringLiteralLike(call.arguments[0])) {
        this.facts.nestGlobalPrefix = call.arguments[0].text
        return
      }
      this.pothosCall(call, name)
    } else if (ts.isIdentifier(call.expression)) {
      for (const a of call.arguments) if (ts.isIdentifier(a)) this.pluginCalls.push({ callee: name, arg: a.text, key: this.unitKey(a.text), pos: call.getStart(this.sf) })
    }
  }

  visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      const unit = this.unitFactory(n.initializer)
      if (unit) this.units.push({ key: n.name.text, ...unit })
      this.trpcDecl(n.name.text, n.initializer, this.line(n))
    } else if (ts.isCallExpression(n)) this.visitCall(n)
    else if (ts.isClassDeclaration(n)) this.nestClass(n)
    else if (ts.isObjectLiteralExpression(n)) {
      for (const p of n.properties) {
        const op = ts.isPropertyAssignment(p) ? GQL_ROOTS.get(propName(p.name) ?? '') : undefined
        if (op && ts.isPropertyAssignment(p) && ts.isObjectLiteralExpression(p.initializer)) this.gqlObject(op, p.initializer)
      }
    }
    if (isFnLike(n)) {
      const name = this.fnName(n)
      const params = new Set(n.parameters.map(p => (ts.isIdentifier(p.name) ? p.name.text : '')).filter(Boolean))
      if (n.body && ts.isBlock(n.body) && hasDirective(n.body.statements, 'use server')) this.facts.inlineActions.push({ name, line: this.line(n), slots: this.slots(n) })
      this.fnStack.push({ name, params })
      ts.forEachChild(n, this.visit)
      this.fnStack.pop()
      return
    }
    ts.forEachChild(n, this.visit)
  }

  finish(): void {
    const known = new Set([...this.units.map(u => u.key), ...this.receivers])
    for (const c of this.pluginCalls) {
      if (!known.has(c.arg) || c.callee === 'require') continue
      this.uses.push({ unit: c.key, prefix: null, args: [{ name: c.callee, ref: { ident: c.callee } }], pos: c.pos, mountOnly: false })
    }
  }
}

/** Root client + `.use(mw)` args of a builder chain (`authActionClient.use(m).schema(s)` -> `authActionClient`, `m`). */
function builderChainGuards(e: ts.Expression | undefined, sf: ts.SourceFile, facts: FileFacts): string[] {
  const out: string[] = []
  let cur: ts.Expression | undefined = e
  while (cur && ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression)) {
    for (const a of cur.expression.name.text === 'use' ? cur.arguments : []) {
      const text = a.getText(sf)
      if (text.length > LABEL_MAX_CHARS) facts.guardLabelClips += 1
      out.unshift(text.slice(0, LABEL_MAX_CHARS))
    }
    cur = cur.expression.expression
  }
  if (cur && ts.isIdentifier(cur)) out.unshift(cur.text)
  return out
}

function hasDirective(stmts: ts.NodeArray<ts.Statement>, directive: string): boolean {
  for (const st of stmts) {
    if (!ts.isExpressionStatement(st) || !ts.isStringLiteral(st.expression)) return false
    if (st.expression.text === directive) return true
  }
  return false
}

/** `app/(group)/users/[id]/route.ts` -> `/users/:id` (catch-all `[...x]` -> `:x*`); `null` when not under `app/`. */
function nextAppPath(file: string, leaf: string): string | null {
  const segs = file.split('/')
  const stem = segs[segs.length - 1]!.replace(/\.[^.]+$/, '')
  if (stem !== leaf) return null
  const appAt = segs.lastIndexOf('app', segs.length - 2)
  if (appAt < 0 || segs.includes('pages')) return null
  const rel = stripNextAppRouterUrlLessPath(segs.slice(appAt + 1, -1).join('/'))
  return joinRoutePath('', rel.split('/').map(nextSegment).join('/'))
}

function nextSegment(seg: string): string {
  const opt = /^\[\[\.\.\.([^\]]+)\]\]$/.exec(seg) ?? /^\[\.\.\.([^\]]+)\]$/.exec(seg)
  if (opt) return `:${opt[1]}*`
  const one = /^\[([^\]]+)\]$/.exec(seg)
  return one ? `:${one[1]}` : seg
}

/** `pages/api/users/[id].ts` -> `/api/users/:id`; `null` otherwise. */
function nextPagesApiPath(file: string): string | null {
  const segs = file.split('/')
  const at = segs.lastIndexOf('pages')
  if (at < 0 || segs[at + 1] !== 'api') return null
  const rest = segs.slice(at + 1)
  rest[rest.length - 1] = rest[rest.length - 1]!.replace(/\.[^.]+$/, '')
  if (rest[rest.length - 1] === 'index') rest.pop()
  return joinRoutePath('', rest.map(nextSegment).join('/'))
}

function nextFileRoutes(w: FileWalker, sf: ts.SourceFile, file: string): void {
  const appRoute = nextAppPath(file, 'route')
  const pagesApi = appRoute === null ? nextPagesApiPath(file) : null
  const fileLevelServer = hasDirective(sf.statements, 'use server')
  const wrappers = (e: ts.Expression | undefined): { guards: string[]; fn: ts.Node | undefined } => {
    const guards: string[] = []
    let cur = e
    while (cur && ts.isIdentifier(cur) && w.topInits.has(cur.text)) cur = w.topInits.get(cur.text)
    while (cur && ts.isCallExpression(cur) && cur.arguments.length > 0) {
      // Multiline builder chains (`client.use(mw).schema(s).action(async () => ...)`) keep their root client + `.use()` guards.
      const chain = ts.isPropertyAccessExpression(cur.expression) && ts.isCallExpression(cur.expression.expression)
        ? builderChainGuards(cur.expression.expression, sf, w.facts) : []
      guards.push(...(chain.length > 0 ? chain : [w.label(cur.expression)]))
      cur = cur.arguments[cur.arguments.length - 1]
    }
    return { guards, fn: cur && isFnLike(cur) ? cur : undefined }
  }
  const exported: Array<{ name: string; node: ts.Node; value: ts.Expression | ts.FunctionDeclaration | undefined }> = []
  for (const st of sf.statements) {
    const mods = ts.canHaveModifiers(st) ? ts.getModifiers(st) ?? [] : []
    const isExport = mods.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
    const isDefault = mods.some(m => m.kind === ts.SyntaxKind.DefaultKeyword)
    if (ts.isFunctionDeclaration(st) && isExport) exported.push({ name: isDefault ? 'default' : st.name?.text ?? 'default', node: st, value: st })
    else if (ts.isVariableStatement(st) && isExport) {
      for (const d of st.declarationList.declarations) if (ts.isIdentifier(d.name)) exported.push({ name: d.name.text, node: d, value: d.initializer })
    } else if (ts.isExportAssignment(st)) exported.push({ name: 'default', node: st, value: st.expression })
    else if (ts.isExportDeclaration(st) && !st.moduleSpecifier && st.exportClause && ts.isNamedExports(st.exportClause)) {
      for (const el of st.exportClause.elements) exported.push({ name: el.name.text, node: el, value: ts.factory.createIdentifier(el.propertyName?.getText(sf) ?? el.name.text) })
    }
  }
  for (const ex of exported) {
    const { guards, fn } = ex.value && ts.isFunctionDeclaration(ex.value) ? { guards: [], fn: ex.value } : wrappers(ex.value as ts.Expression | undefined)
    const line = w.line(ex.node)
    if (appRoute !== null && EXPORT_VERBS.has(ex.name)) {
      w.facts.local.push({ framework: 'next-app', protocol: 'http', method: ex.name, path: appRoute, line, guardChain: guards, slots: w.slots(fn), proven: true })
    } else if (pagesApi !== null && ex.name === 'default') {
      for (const method of pagesMethods(fn ?? sf)) w.facts.local.push({ framework: 'next-pages', protocol: 'http', method, path: pagesApi, line, guardChain: guards, slots: w.slots(fn), proven: true })
    } else if (fileLevelServer && (fn || ex.value)) {
      w.facts.exportedActions.push({ name: ex.name, line, slots: w.slots(fn), guardChain: guards })
    }
  }
  w.facts.pageRoute = nextAppPath(file, 'page')
}

/** Methods a Pages API handler dispatches on (`req.method === 'POST'`, `case 'POST':`); `ALL` when undetermined. */
function pagesMethods(root: ts.Node): string[] {
  const out = new Set<string>()
  const isMethodRef = (e: ts.Expression) => ts.isPropertyAccessExpression(e) && e.name.text === 'method'
  const visit = (n: ts.Node): void => {
    if (ts.isBinaryExpression(n) && (n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken || n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken)) {
      const lit = isMethodRef(n.left) ? n.right : isMethodRef(n.right) ? n.left : null
      if (lit && ts.isStringLiteralLike(lit) && EXPORT_VERBS.has(lit.text.toUpperCase())) out.add(lit.text.toUpperCase())
    } else if (ts.isSwitchStatement(n) && isMethodRef(n.expression)) {
      for (const c of n.caseBlock.clauses) if (ts.isCaseClause(c) && ts.isStringLiteralLike(c.expression) && EXPORT_VERBS.has(c.expression.text.toUpperCase())) out.add(c.expression.text.toUpperCase())
    }
    ts.forEachChild(n, visit)
  }
  visit(root)
  return out.size > 0 ? [...out].sort() : ['ALL']
}

/** Extract every per-file fact from one syntax-only source file. */
export function extractFileFacts(file: string, sf: ts.SourceFile): FileFacts {
  const w = new FileWalker(file, sf)
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue
    for (const d of st.declarationList.declarations) {
      if (!ts.isIdentifier(d.name) || !d.initializer) continue
      w.topInits.set(d.name.text, d.initializer)
      if (ts.isStringLiteralLike(d.initializer) && (st.declarationList.flags & ts.NodeFlags.Const) !== 0) w.consts.set(d.name.text, d.initializer.text)
    }
  }
  nextFileRoutes(w, sf, file)
  w.visit(sf)
  w.finish()
  return w.facts
}
