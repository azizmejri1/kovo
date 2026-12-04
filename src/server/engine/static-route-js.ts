/**
 * WB-1 JS / TS route extractor (TypeScript compiler API, `ts.createSourceFile`, no typechecker): Express / Hono /
 * Fastify / Koa router calls and mounts, NestJS controllers, Next.js App Router handlers, Pages API routes,
 * `"use server"` actions, Payload-style CMS collections, GraphQL servers and Next.js middleware matchers. Emits
 * tRPC procedures (`trpc:<path>`) and NestJS GraphQL resolvers (`graphql:<Op>.<field>`) as logical operations. Emits
 * per-file facts (imports, client singletons, per-function sink / auth summaries, raw routes, `use()` mounts)
 * that `static-route-matrix.ts` resolves across files.
 */
import { posix } from 'node:path'
import ts from 'typescript'
import { stripNextAppRouterUrlLessSegments } from '../core/url/next-app-route.ts'
import type { FnSummary, ImportBinding, JsFacts, MwRef, RawRoute, StaticConfigSignal, UseArg, WalkedFile } from './static-route-types.ts'
import {
  callRole, DB_ROOTS, guardRoleOfName, hasAny, HTTP_METHODS, isAuthFamily, isValidatorCall, joinPath, JS_EXT, MODULE_HTTP, moduleMatches,
  MODULE_RATE_LIMIT, newSummary, PUBLIC_MARKERS, rootName, ROUTER_FACTORIES, ROUTER_NAME_HINTS, SERVER_FRAMEWORK_MODULES, sinkTagOf,
} from './static-route-vocab.ts'
interface JsCtx {
  readonly sf: ts.SourceFile; readonly cite: string; readonly appRel: string; readonly imports: Map<string, ImportBinding>
  readonly clientVars: Map<string, string>; readonly httpClientVars: Set<string>; readonly multerVars: Map<string, boolean>
  readonly localFns: Set<string>; readonly fileSet: ReadonlySet<string>; readonly limiterNodes: Set<ts.Node>
}

const lineOf = (ctx: { sf: ts.SourceFile }, node: ts.Node): number => ctx.sf.getLineAndCharacterOfPosition(node.getStart(ctx.sf)).line + 1
const endLineOf = (ctx: { sf: ts.SourceFile }, node: ts.Node): number => ctx.sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1

function unwrap(e: ts.Expression): ts.Expression {
  let cur = e
  while (ts.isParenthesizedExpression(cur) || ts.isAwaitExpression(cur) || ts.isNonNullExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur) || ts.isTypeAssertionExpression(cur)) cur = cur.expression
  return cur
}

/** Identifier chain of a callee (`db.select().from` -> `['db','select','from']`, `cookies().set` -> `['cookies()','set']`). */
function chainOf(e: ts.Expression): string[] | undefined {
  const x = unwrap(e)
  if (ts.isIdentifier(x)) return [x.text]
  if (x.kind === ts.SyntaxKind.ThisKeyword) return ['this']
  if (ts.isPropertyAccessExpression(x)) { const base = chainOf(x.expression); return base ? [...base, x.name.text] : undefined }
  if (ts.isElementAccessExpression(x)) { const base = chainOf(x.expression); return base && ts.isStringLiteral(x.argumentExpression) ? [...base, x.argumentExpression.text] : base }
  if (ts.isCallExpression(x)) { const base = chainOf(x.expression); return base && (base.length === 1 ? [`${base[0]}()`] : base) }
  return undefined
}

const literalText = (e: ts.Expression | undefined): string | undefined => e && (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) ? e.text : undefined
const isFnLike = (e: ts.Node | undefined): e is ts.ArrowFunction | ts.FunctionExpression => !!e && (ts.isArrowFunction(e) || ts.isFunctionExpression(e))

function objectKeys(e: ts.Expression | undefined): string[] {
  return !e || !ts.isObjectLiteralExpression(e) ? [] : e.properties.flatMap(p => (p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) ? [p.name.text] : []))
}

function objectProp(e: ts.Expression | undefined, key: string): ts.Expression | undefined {
  if (!e || !ts.isObjectLiteralExpression(e)) return undefined
  for (const p of e.properties) {
    if (!p.name || !(ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) || p.name.text !== key) continue
    if (ts.isPropertyAssignment(p)) return p.initializer
    if (ts.isShorthandPropertyAssignment(p)) return p.name
    if (ts.isMethodDeclaration(p)) return p as unknown as ts.Expression
  }
  return undefined
}

const moduleOf = (ctx: JsCtx, root: string): string | undefined => ctx.imports.get(root)?.spec ?? ctx.clientVars.get(root)

function resolveSpec(fromRel: string, spec: string, fileSet: ReadonlySet<string>): string | undefined {
  let base: string, roots: readonly string[]
  if (spec.startsWith('.')) { base = posix.normalize(posix.join(posix.dirname(fromRel), spec)); roots = [''] }
  else if (spec.startsWith('@/') || spec.startsWith('~/')) { base = spec.slice(2); roots = ['src/', '', 'app/'] }
  else if (spec.startsWith('@') && spec.split('/').length >= 3) { base = spec.split('/').slice(2).join('/'); roots = ['', 'src/', 'app/'] }
  else return undefined
  const stems = [base]
  for (const e of ['.js', '.mjs', '.cjs', '.jsx']) if (base.endsWith(e)) stems.push(base.slice(0, -e.length))
  for (const r of roots) for (const s of stems) {
    const p = `${r}${s}`
    if (fileSet.has(p)) return p
    for (const e of JS_EXT) { if (fileSet.has(`${p}${e}`)) return `${p}${e}`; if (fileSet.has(`${p}/index${e}`)) return `${p}/index${e}` }
  }
  return undefined
}

function collectImports(ctx: JsCtx, reexports: JsFacts['reexports'], starReexports: string[]): void {
  for (const st of ctx.sf.statements) {
    if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier) && st.importClause && !st.importClause.isTypeOnly) {
      const spec = st.moduleSpecifier.text, resolved = resolveSpec(ctx.appRel, spec, ctx.fileSet), clause = st.importClause, nb = clause.namedBindings
      const add = (local: string, imported: string): void => { ctx.imports.set(local, { spec, imported, ...(resolved ? { resolved } : {}) }) }
      if (clause.name) add(clause.name.text, 'default')
      if (nb && ts.isNamespaceImport(nb)) add(nb.name.text, '*')
      if (nb && ts.isNamedImports(nb)) for (const el of nb.elements) if (!el.isTypeOnly) add(el.name.text, (el.propertyName ?? el.name).text)
    } else if (ts.isExportDeclaration(st) && st.moduleSpecifier && ts.isStringLiteral(st.moduleSpecifier) && !st.isTypeOnly) {
      const resolved = resolveSpec(ctx.appRel, st.moduleSpecifier.text, ctx.fileSet)
      if (!st.exportClause) { if (resolved) starReexports.push(resolved) }
      else if (ts.isNamedExports(st.exportClause)) for (const el of st.exportClause.elements) reexports.set(el.name.text, { file: resolved ?? '', imported: (el.propertyName ?? el.name).text })
    } else if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations) {
      const init = d.initializer && unwrap(d.initializer)
      const spec = init && ts.isCallExpression(init) && ts.isIdentifier(init.expression) && init.expression.text === 'require' ? literalText(init.arguments[0]) : undefined
      if (!spec) continue
      const resolved = resolveSpec(ctx.appRel, spec, ctx.fileSet)
      if (ts.isIdentifier(d.name)) ctx.imports.set(d.name.text, { spec, imported: 'default', ...(resolved ? { resolved } : {}) })
      else if (ts.isObjectBindingPattern(d.name)) for (const el of d.name.elements) if (ts.isIdentifier(el.name)) {
        ctx.imports.set(el.name.text, { spec, imported: el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text, ...(resolved ? { resolved } : {}) })
      }
    }
  }
}

/** Visit any subtree, recording sinks, auth calls, header reads, validator calls and resolvable call refs. */
function summarizeInto(ctx: JsCtx, node: ts.Node, s: FnSummary): void {
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
      const chain = chainOf(n.expression)
      if (chain) recordCall(ctx, n, chain, s)
    } else if (ts.isTaggedTemplateExpression(n)) {
      const chain = chainOf(n.tag)
      if (chain && (rootName(chain) === 'sql' || DB_ROOTS.has(rootName(chain).toLowerCase()))) s.sinks.push({ tag: 'db_query_or_orm', callee: chain.join('.'), file: ctx.cite, line: lineOf(ctx, n) })
    } else if (ts.isJsxAttribute(n) && ts.isIdentifier(n.name) && n.name.text === 'dangerouslySetInnerHTML') {
      s.sinks.push({ tag: 'html_or_eval', callee: 'dangerouslySetInnerHTML', file: ctx.cite, line: lineOf(ctx, n) })
    } else if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind
      if (op === ts.SyntaxKind.EqualsToken && ts.isPropertyAccessExpression(n.left) && (n.left.name.text === 'innerHTML' || n.left.name.text === 'outerHTML')) {
        s.sinks.push({ tag: 'html_or_eval', callee: n.left.name.text, file: ctx.cite, line: lineOf(ctx, n) })
      }
      if (op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken) {
        const sides = [n.left, n.right]
        if (sides.some(x => { const c = chainOf(x); return !!c && (c.includes('env') || c[0] === 'env') })) s.validates = true
        const methodSide = sides.find(x => { const c = chainOf(x); return !!c && c.length > 1 && c[c.length - 1] === 'method' })
        const lit = literalText(sides.find(x => x !== methodSide))
        if (methodSide && lit) s.methods.add(lit.toUpperCase())
      }
    } else if (ts.isPropertyAccessExpression(n) && (n.name.text === 'headers' || n.name.text === 'cookies' || n.name.text === 'signedCookies')) {
      s.readsHeaders = true
    } else if (ts.isCaseClause(n)) {
      const lit = literalText(n.expression)
      if (lit && HTTP_METHODS.has(lit.toLowerCase())) s.methods.add(lit.toUpperCase())
    }
    ts.forEachChild(n, visit)
  }
  visit(node)
}

function recordCall(ctx: JsCtx, n: ts.CallExpression | ts.NewExpression, chain: string[], s: FnSummary): void {
  const root = rootName(chain), mod = moduleOf(ctx, root), line = lineOf(ctx, n), args = n.arguments ?? ts.factory.createNodeArray(), last = chain[chain.length - 1] ?? ''
  if (last === 'header' || last === 'headers' || last === 'headers()' || root === 'headers' || last === 'cookies()' || root === 'cookies') s.readsHeaders = true
  const firstNonNumeric = args.find(a => !ts.isNumericLiteral(a)), firstArgLiteral = literalText(args[0])
  const tag = sinkTagOf({
    chain, moduleOfRoot: mod, isNew: ts.isNewExpression(n), ...(firstArgLiteral !== undefined ? { firstArgLiteral } : {}), firstNonNumericArgDynamic: firstNonNumeric !== undefined && literalText(firstNonNumeric) === undefined,
  })
  if (tag) {
    s.sinks.push({ tag, callee: chain.join('.'), file: ctx.cite, line })
    if (tag === 'signed_url_mint') signedUploadSignal(ctx, n, last, line, s)
    if (tag === 'db_query_or_orm' && isValidatorCall(chain, mod)) s.validates = true
    if (tag === 'external_fetch_or_paid_api') s.validates = true
    return
  }
  const role = callRole(chain, mod)
  const validates = isValidatorCall(chain, mod) || (moduleMatches(mod, ['crypto', 'node:crypto']) && (last === 'timingSafeEqual' || last === 'createHmac'))
  if (validates) s.validates = true
  if (role) s.authCalls.push({ name: chain.join('.'), role, validates, file: ctx.cite, line })
  if (ctx.localFns.has(root) || ctx.imports.get(root)?.resolved || (chain.length === 2 && ctx.localFns.has(`${chain[0]}.${chain[1]}`))) s.refs.push({ chain, line })
}

/** Signed upload URL minted without a content-length range / size condition. */
function signedUploadSignal(ctx: JsCtx, call: ts.CallExpression | ts.NewExpression, fn: string, line: number, s: FnSummary): void {
  const lowerFn = fn.toLowerCase(), opts = [...(call.arguments ?? [])].find(a => ts.isObjectLiteralExpression(unwrap(a)))
  const action = literalText(objectProp(opts && unwrap(opts), 'action'))
  const text = call.getText(ctx.sf).toLowerCase()
  const write = lowerFn.includes('put') || lowerFn.includes('upload') || lowerFn.includes('post') || action === 'write' || action === 'resumable'
    || text.includes('putobjectcommand') || text.includes('uploadpartcommand') || text.includes("'put'") || text.includes('"put"')
  if (!write) return
  const bounded = ['contentlength', 'content-length', 'maxsize', 'maximumsizeinbytes', 'sizelimit'].some(t => text.includes(t))
  if (!bounded) s.signals.push({ code: 'signed_upload_missing_length_range', file: ctx.cite, line, detail: fn })
}

function summarizeFn(ctx: JsCtx, name: string, node: ts.Node): FnSummary {
  const s = newSummary(name, lineOf(ctx, node), endLineOf(ctx, node)); summarizeInto(ctx, node, s); return s
}

function mwRefOf(ctx: JsCtx, e: ts.Expression): MwRef[] {
  const x = unwrap(e)
  if (ts.isArrayLiteralExpression(x)) return x.elements.flatMap(el => mwRefOf(ctx, el as ts.Expression))
  const chain = chainOf(ts.isCallExpression(x) ? x.expression : x)
  if (!chain) return []
  const name = chain.join('.').split('()').join(''), limits = ctx.multerVars.get(rootName(chain))
  return [{ name, chain, line: lineOf(ctx, x), ...(limits !== undefined ? { uploadLimits: limits } : {}) }]
}

function isRouterReceiver(ctx: JsCtx, chain: readonly string[], routerVars: ReadonlyMap<string, unknown>, serverFile: boolean): boolean {
  const root = rootName(chain), last = chain[chain.length - 1] ?? ''
  if (routerVars.has(root) || routerVars.has(chain.join('.'))) return true
  if (ctx.httpClientVars.has(root) || moduleMatches(moduleOf(ctx, root), MODULE_HTTP)) return false
  if (!serverFile) return false
  const l = last.toLowerCase()
  return ROUTER_NAME_HINTS.has(l) || l.endsWith('router') || l.endsWith('app') || l.endsWith('routes') || ROUTER_NAME_HINTS.has(root.toLowerCase())
}

function routerInitPrefix(init: ts.Expression): { factory: boolean; prefix: string } {
  let x = unwrap(init), prefix = ''
  if (ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression) && x.expression.name.text === 'basePath') {
    prefix = literalText(x.arguments[0]) ?? ''
    x = unwrap(x.expression.expression)
  }
  if (!ts.isCallExpression(x) && !ts.isNewExpression(x)) return { factory: false, prefix }
  const chain = chainOf(x.expression)
  const last = chain?.[chain.length - 1]?.split('()').join('') ?? ''
  if (!ROUTER_FACTORIES.has(last)) return { factory: false, prefix }
  const optPrefix = literalText(objectProp(x.arguments?.[0], 'prefix'))
  return { factory: true, prefix: optPrefix ?? prefix }
}

function trackVariable(ctx: JsCtx, d: ts.VariableDeclaration, routerVars: Map<string, { prefix: string }>, signals: StaticConfigSignal[]): void {
  if (!ts.isIdentifier(d.name) || !d.initializer) return
  const name = d.name.text, init = unwrap(d.initializer)
  const rp = routerInitPrefix(init)
  if (rp.factory) { routerVars.set(name, { prefix: rp.prefix }); trustProxyFromOptions(ctx, init, signals); return }
  if (!ts.isCallExpression(init) && !ts.isNewExpression(init)) return
  const chain = chainOf(init.expression)
  if (!chain) return
  const root = rootName(chain), mod = moduleOf(ctx, root), last = chain[chain.length - 1] ?? ''
  if (moduleMatches(mod, MODULE_HTTP) && (last === 'create' || last === 'extend')) { ctx.httpClientVars.add(name); return }
  if (moduleMatches(mod, ['multer']) || last === 'multer') ctx.multerVars.set(name, objectKeys(init.arguments?.[0]).includes('limits'))
  if (mod) ctx.clientVars.set(name, mod)
  if (isLimiterFactory(init, chain, mod)) rateLimiterSignal(ctx, init, signals, mod)
}

/** Limiter packages keyed at the call site (`consume(key)` / `limit(id)`), and factory keyer option names. */
const CALL_SITE_KEYED_LIMITERS: readonly string[] = ['rate-limiter-flexible', '@upstash/ratelimit'], LIMITER_KEYER_PROPS: readonly string[] = ['keyGenerator', 'identifier', 'key', 'id', 'getKey', 'keyFn']
/** Client-IP source a subtree reads: caller-controlled `x-forwarded-for` (`xff`) or the framework client IP (`ip`). */
function clientIpSource(node: ts.Node): 'xff' | 'ip' | undefined {
  let found: 'xff' | 'ip' | undefined
  const visit = (n: ts.Node): void => {
    if ((ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && n.text.trim().toLowerCase() === 'x-forwarded-for') found = 'xff'
    else if (ts.isPropertyAccessExpression(n) && (n.name.text === 'ip' || n.name.text === 'ips')) found ??= 'ip'
    if (found !== 'xff') ts.forEachChild(n, visit)
  }
  visit(node)
  return found
}

/** Keyer body: inline fn / method, or a same-file function / const referenced by identifier. */
function keyerBody(ctx: JsCtx, keyer: ts.Node): ts.Node {
  const name = ts.isIdentifier(keyer) ? keyer.text : undefined, same = (n: ts.Node | undefined): boolean => !!n && ts.isIdentifier(n) && n.text === name
  return (name === undefined ? undefined : ctx.sf.statements.flatMap((st): ts.Node[] => ts.isFunctionDeclaration(st) && same(st.name) ? [st]
    : ts.isVariableStatement(st) ? st.declarationList.declarations.filter(d => same(d.name) && d.initializer).map(d => d.initializer!) : [])[0]) ?? keyer
}

/** Limiter factory: keyer reading `x-forwarded-for` -> `xff_keyer`, client IP -> `ip_keyer`, other -> custom; `keyPrefix` only namespaces. */
function rateLimiterSignal(ctx: JsCtx, call: ts.CallExpression | ts.NewExpression, signals: StaticConfigSignal[], mod?: string): void {
  if (ctx.limiterNodes.has(call)) return
  ctx.limiterNodes.add(call)
  const opts = call.arguments?.[0] && unwrap(call.arguments[0]), line = lineOf(ctx, call)
  const keyer = LIMITER_KEYER_PROPS.map(k => objectProp(opts, k)).find((k): k is ts.Expression => k !== undefined)
  const src = keyer ? clientIpSource(keyerBody(ctx, keyer)) : undefined
  if (keyer ? !src : moduleMatches(mod, CALL_SITE_KEYED_LIMITERS)) signals.push({ code: 'rate_limiter_custom_key', file: ctx.cite, line, ...(keyer ? {} : { detail: 'call_site' }) })
  else signals.push({ code: 'ip_rate_limiter', file: ctx.cite, line, ...(src ? { detail: src === 'xff' ? 'xff_keyer' : 'ip_keyer' } : {}) })
}

/** Limiter construction (`new RateLimiterRedis(o)`, `rateLimit(o)`, `createLimiter()`), never a `limiter.consume(key)` call site. */
function isLimiterFactory(n: ts.CallExpression | ts.NewExpression, chain: readonly string[], mod: string | undefined): boolean {
  const last = (chain[chain.length - 1] ?? '').split('()').join(''), opts = n.arguments?.[0] && unwrap(n.arguments[0])
  return (moduleMatches(mod, MODULE_RATE_LIMIT) || guardRoleOfName(last) === 'rate_limit') && (ts.isNewExpression(n) || chain.length === 1 || (!!opts && ts.isObjectLiteralExpression(opts) && !['limit', 'consume', 'check', 'hit'].includes(last.toLowerCase())))
}

/** Generic visit: inline / factory-returned limiters, and call-site keying from `x-forwarded-for` / client IP in the enclosing fn. */
function visitRateLimiterCall(ctx: JsCtx, n: ts.CallExpression | ts.NewExpression, signals: StaticConfigSignal[]): void {
  const chain = ctx.limiterNodes.has(n) ? undefined : chainOf(n.expression), mod = chain && moduleOf(ctx, rootName(chain))
  if (!chain) return
  if (isLimiterFactory(n, chain, mod)) { rateLimiterSignal(ctx, n, signals, mod); return }
  if (callRole(chain, mod) !== 'rate_limit' || !ts.isCallExpression(n)) return
  let fn: ts.Node | undefined = n.parent
  while (fn && !ts.isFunctionLike(fn)) fn = fn.parent
  const src = fn && clientIpSource(fn)
  if (src) { ctx.limiterNodes.add(n); signals.push({ code: 'ip_rate_limiter', file: ctx.cite, line: lineOf(ctx, n), detail: src === 'xff' ? 'xff_keyer' : 'ip_keyer' }) }
}

function trustProxyFromOptions(ctx: JsCtx, init: ts.Expression, signals: StaticConfigSignal[]): void {
  if (!ts.isCallExpression(init) && !ts.isNewExpression(init)) return
  const v = objectProp(init.arguments?.[0], 'trustProxy')
  if (v && v.kind === ts.SyntaxKind.TrueKeyword) signals.push({ code: 'trust_proxy_all', file: ctx.cite, line: lineOf(ctx, init) })
}

function trustProxySignal(ctx: JsCtx, call: ts.CallExpression, signals: StaticConfigSignal[]): void {
  const v = call.arguments[1] && unwrap(call.arguments[1]), line = lineOf(ctx, call)
  if (!v) return
  if (v.kind === ts.SyntaxKind.TrueKeyword) signals.push({ code: 'trust_proxy_all', file: ctx.cite, line })
  else if (ts.isNumericLiteral(v)) signals.push({ code: 'trust_proxy_hops', file: ctx.cite, line, detail: `hops:${v.text}` })
  else if (literalText(v) !== undefined) signals.push({ code: 'trust_proxy_hops', file: ctx.cite, line, detail: 'list' })
}

/** Next.js App Router path from a `route.ts` file location (route groups / parallel slots / private dirs stripped). */
function nextRoutePath(appRel: string): string | undefined {
  const segs = appRel.split('/'), appIdx = segs[0] === 'app' ? 0 : segs[0] === 'src' && segs[1] === 'app' ? 1 : -1
  if (appIdx < 0) return undefined
  const out = stripNextAppRouterUrlLessSegments(segs.slice(appIdx + 1, -1)).filter(d => !d.startsWith('_'))
    .map(d => (d.startsWith('[[...') || d.startsWith('[...') ? '*' : d.startsWith('[') && d.endsWith(']') ? `:${d.slice(1, -1)}` : d))
  return `/${out.join('/')}`
}

function pagesApiPath(appRel: string): string | undefined {
  const segs = appRel.split('/'), i = segs[0] === 'pages' ? 0 : segs[0] === 'src' && segs[1] === 'pages' ? 1 : -1
  if (i < 0 || segs[i + 1] !== 'api') return undefined
  const rest = segs.slice(i + 1), lastSeg = rest[rest.length - 1]!
  rest[rest.length - 1] = lastSeg.slice(0, lastSeg.lastIndexOf('.'))
  if (rest[rest.length - 1] === 'index') rest.pop()
  return `/${rest.map(d => (d.startsWith('[...') || d.startsWith('[[...') ? '*' : d.startsWith('[') ? `:${d.slice(1, -1)}` : d)).join('/')}`
}

const NEXT_METHODS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])

function hasDirective(stmts: readonly ts.Statement[] | undefined, directive: string): boolean {
  for (const st of stmts ?? []) {
    if (!ts.isExpressionStatement(st) || !ts.isStringLiteral(st.expression)) return false
    if (st.expression.text === directive) return true
  }
  return false
}

const hasExportModifier = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
const hasDefaultModifier = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.DefaultKeyword)

/** Unwrap `withAuth(withRateLimit(async (req) => {...}))` into wrapper names + the innermost function. */
function unwrapHandler(ctx: JsCtx, e: ts.Expression): { wrappers: MwRef[]; fn?: ts.Node; ref?: string[] } {
  const wrappers: MwRef[] = []; let cur = unwrap(e)
  for (let depth = 0; depth < 6; depth += 1) {
    if (isFnLike(cur)) return { wrappers, fn: cur }
    if (ts.isCallExpression(cur)) {
      const chain = chainOf(cur.expression)
      if (chain) wrappers.push({ name: chain.join('.').split('()').join(''), chain, line: lineOf(ctx, cur) })
      const inner = [...cur.arguments].reverse().find(a => isFnLike(unwrap(a)) || ts.isCallExpression(unwrap(a)) || ts.isIdentifier(unwrap(a)))
      if (!inner) return { wrappers }
      cur = unwrap(inner); continue
    }
    const chain = chainOf(cur); return chain ? { wrappers, ref: chain } : { wrappers }
  }
  return { wrappers }
}

interface JsExtractState { readonly ctx: JsCtx; readonly facts: JsFacts; readonly serverFile: boolean; readonly useServerFile: boolean }
const pushRoute = (st: JsExtractState, r: Omit<RawRoute, 'scopeOf' | 'signals'> & { signals?: StaticConfigSignal[]; scopeOf?: RawRoute['scopeOf'] }): void => {
  st.facts.routes.push({ ...r, signals: r.signals ?? [], scopeOf: r.scopeOf ?? (() => 'route') })
}

/** Express / Hono / Fastify / Koa style `recv.method(path, ...mws, handler)` and friends. */
function visitRouterCall(st: JsExtractState, call: ts.CallExpression): void {
  const { ctx, facts } = st
  if (!ts.isPropertyAccessExpression(call.expression)) return
  const method = call.expression.name.text, lower = method.toLowerCase()
  let recvExpr = unwrap(call.expression.expression), chainPath: string | undefined
  if (ts.isCallExpression(recvExpr) && ts.isPropertyAccessExpression(recvExpr.expression) && recvExpr.expression.name.text === 'route' && recvExpr.arguments.length === 1) {
    chainPath = literalText(recvExpr.arguments[0])
    recvExpr = unwrap(recvExpr.expression.expression)
  }
  const recvChain = chainOf(recvExpr)
  if (!recvChain) return
  const receiver = recvChain.join('.')
  if (method === 'set' && literalText(call.arguments[0])?.toLowerCase() === 'trust proxy') { trustProxySignal(ctx, call, facts.signals); return }
  if (!isRouterReceiver(ctx, recvChain, facts.routerVars, st.serverFile)) return
  const pos = call.getStart(ctx.sf), line = lineOf(ctx, call)
  if (method === 'use' || (method === 'route' && call.arguments.length === 2) || method === 'register' || method === 'addHook') {
    recordUse(st, call, receiver, method, pos, line)
    return
  }
  if (method === 'useGlobalGuards') { for (const a of call.arguments) facts.globalGuards.push(...mwRefOf(ctx, ts.isNewExpression(unwrap(a)) ? (unwrap(a) as ts.NewExpression).expression : a)); return }
  let methods: string[], args: readonly ts.Expression[], path: string | undefined
  if (lower === 'on' && call.arguments.length >= 3) {
    const m = unwrap(call.arguments[0]!)
    methods = ts.isArrayLiteralExpression(m) ? m.elements.flatMap(x => literalText(x as ts.Expression) ?? []) : [literalText(m) ?? '']
    path = literalText(call.arguments[1]); args = call.arguments.slice(2)
  } else if (method === 'route' && call.arguments.length === 1 && ts.isObjectLiteralExpression(unwrap(call.arguments[0]!))) {
    fastifyRouteObject(st, unwrap(call.arguments[0]!) as ts.ObjectLiteralExpression, receiver, pos, line, call)
    return
  } else if (HTTP_METHODS.has(lower)) {
    methods = [lower === 'del' ? 'DELETE' : lower === 'all' ? 'ALL' : lower.toUpperCase()]
    if (chainPath !== undefined) { path = chainPath; args = call.arguments }
    else { path = literalText(call.arguments[0]); args = call.arguments.slice(1) }
  } else return
  if (path === undefined || !(path.startsWith('/') || path === '*' || path === '')) return
  if (args.length === 0) return
  const handlerExpr = unwrap(args[args.length - 1]!)
  const hasServerHandler = isFnLike(handlerExpr) || ((ts.isIdentifier(handlerExpr) || ts.isPropertyAccessExpression(handlerExpr) || ts.isCallExpression(handlerExpr))
    && (facts.routerVars.has(rootName(recvChain)) || args.length > 1 || resolvableRef(ctx, handlerExpr)))
  if (!hasServerHandler) return
  const mws: MwRef[] = []
  for (const a of args.slice(0, -1)) {
    const ua = unwrap(a)
    if (ts.isObjectLiteralExpression(ua)) for (const k of ['preHandler', 'onRequest', 'preValidation', 'beforeHandler']) { const v = objectProp(ua, k); if (v) mws.push(...mwRefOf(ctx, v)) }
    else mws.push(...mwRefOf(ctx, ua))
  }
  const h = unwrapHandler(ctx, handlerExpr)
  mws.push(...h.wrappers)
  const handler = h.fn ? summarizeFn(ctx, `${methods[0]} ${path}`, h.fn) : undefined
  const prefix = facts.routerVars.get(rootName(recvChain))?.prefix ?? ''
  for (const m of methods) {
    if (!m) continue
    pushRoute(st, {
      kind: 'http_route', method: m.toUpperCase(), path: joinPath(prefix, path), line, endLine: endLineOf(ctx, call), pos, receiver, mws: [...mws],
      ...(handler ? { handler } : {}), ...(h.ref ? { handlerRef: h.ref } : {}),
    })
  }
}

function resolvableRef(ctx: JsCtx, e: ts.Expression): boolean {
  const chain = chainOf(ts.isCallExpression(e) ? e.expression : e)
  if (!chain) return false
  const root = rootName(chain)
  return ctx.localFns.has(root) || !!ctx.imports.get(root)?.resolved || hasAny(root.toLowerCase(), ['handler', 'controller'])
}

function fastifyRouteObject(st: JsExtractState, obj: ts.ObjectLiteralExpression, receiver: string, pos: number, line: number, call: ts.CallExpression): void {
  const { ctx } = st
  const path = literalText(objectProp(obj, 'url')) ?? literalText(objectProp(obj, 'path'))
  if (path === undefined) return
  const mRaw = objectProp(obj, 'method')
  const methods = mRaw && ts.isArrayLiteralExpression(mRaw) ? mRaw.elements.flatMap(x => literalText(x as ts.Expression) ?? []) : [literalText(mRaw) ?? 'ALL']
  const mws: MwRef[] = []
  for (const k of ['preHandler', 'onRequest', 'preValidation']) { const v = objectProp(obj, k); if (v) mws.push(...mwRefOf(ctx, v)) }
  const hExpr = objectProp(obj, 'handler')
  const h = hExpr ? unwrapHandler(ctx, hExpr) : { wrappers: [] as MwRef[] }
  const handler = h.fn ? summarizeFn(ctx, `${methods[0]} ${path}`, h.fn) : hExpr && ts.isMethodDeclaration(hExpr as ts.Node) ? summarizeFn(ctx, 'handler', hExpr) : undefined
  for (const m of methods) pushRoute(st, {
    kind: 'http_route', method: m.toUpperCase(), path, line, endLine: endLineOf(ctx, call), pos, receiver, mws: [...mws, ...h.wrappers],
    ...(handler ? { handler } : {}), ...(h.ref ? { handlerRef: h.ref } : {}),
  })
}

function recordUse(st: JsExtractState, call: ts.CallExpression, receiver: string, method: string, pos: number, line: number): void {
  const { ctx, facts } = st
  let args = [...call.arguments], prefix: string | undefined
  if (method === 'addHook') {
    const hook = literalText(args[0])
    if (!hook || !['onRequest', 'preHandler', 'preValidation', 'preParsing'].includes(hook)) return
    args = args.slice(1)
  } else if (method === 'register') {
    prefix = literalText(objectProp(args[1] && unwrap(args[1]), 'prefix'))
    args = args.slice(0, 1)
  } else {
    const p = literalText(args[0])
    if (p !== undefined) { prefix = p.endsWith('/*') ? p.slice(0, -2) : p.endsWith('*') ? p.slice(0, -1) : p; args = args.slice(1) }
  }
  const useArgs: UseArg[] = []
  for (const a of args) {
    const ua = unwrap(a)
    if (isFnLike(ua)) {
      const s = summarizeFn(ctx, `use@${lineOf(ctx, ua)}`, ua)
      const name = `inline@${s.line}`
      facts.functions.set(name, s)
      useArgs.push({ mw: { name, chain: [name], line: s.line } })
      continue
    }
    for (const mw of mwRefOf(ctx, ua)) {
      const root = rootName(mw.chain)
      if (facts.routerVars.has(root) && mw.chain.length === 1) useArgs.push({ mw, localRouter: root })
      else if (mw.chain.length === 1 && ctx.imports.get(root)?.resolved) useArgs.push({ mw, importFile: ctx.imports.get(root)!.resolved! })
      else useArgs.push({ mw })
    }
  }
  if (useArgs.length > 0) facts.uses.push({ receiver, pos, line, ...(prefix !== undefined ? { prefix } : {}), args: useArgs })
}

const GQL_OP_DECOS: ReadonlySet<string> = new Set(['Query', 'Mutation', 'Subscription', 'ResolveField'])
const TRPC_OPS: ReadonlySet<string> = new Set(['query', 'mutation', 'subscription'])
const TRPC_ROUTER_FACTORIES: ReadonlySet<string> = new Set(['router', 'createTRPCRouter', 'createRouter', 'mergeRouters'])

export interface TrpcProcedureDef {
  readonly op: 'query' | 'mutation' | 'subscription'; readonly method: 'GET' | 'POST'; readonly file: string
  readonly line: number; readonly endLine: number; readonly pos: number; readonly mws: readonly MwRef[]
  readonly handler?: FnSummary; readonly handlerRef?: readonly string[]
}
export type TrpcObjectEntry = { readonly kind: 'prop'; readonly key: string; readonly value: TrpcNode } | { readonly kind: 'spread'; readonly value: TrpcNode }
export type TrpcNode =
  | { readonly kind: 'procedure'; readonly proc: TrpcProcedureDef }
  | { readonly kind: 'object'; readonly entries: readonly TrpcObjectEntry[]; readonly explicitRouter: boolean; readonly routerNodeId?: string }
  | { readonly kind: 'merge'; readonly refs: readonly TrpcNode[]; readonly routerNodeId?: string }
  | { readonly kind: 'ref'; readonly chain: readonly string[]; readonly line: number }
export interface TrpcExplicitRouter { readonly id: string; readonly node: TrpcNode }
export interface TrpcFileFacts { readonly defs: Map<string, TrpcNode>; readonly explicitRouters: TrpcExplicitRouter[] }
export type ParsedJsFacts = JsFacts & { readonly trpc: TrpcFileFacts }

function trpcFactoryKind(n: ts.Node | undefined): 'router' | 'merge' | undefined {
  if (!n || !ts.isCallExpression(n) || n.arguments.length === 0) return undefined
  const name = chainOf(n.expression)?.at(-1) ?? ''
  return TRPC_ROUTER_FACTORIES.has(name) ? (name === 'mergeRouters' ? 'merge' : 'router') : undefined
}

/** Extract `...procedure.use(mw).input(s).query|mutation|subscription(fn)` anchored at its defining node. */
function extractTrpcProcedure(ctx: JsCtx, expr: ts.Expression, anchorNode: ts.Node): TrpcProcedureDef | undefined {
  const mws: MwRef[] = []
  let op: 'query' | 'mutation' | 'subscription' | undefined, fn: ts.Expression | undefined, cur: ts.Expression = unwrap(expr)
  while (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression)) {
    const name = cur.expression.name.text
    if (TRPC_OPS.has(name) && !op) { op = name as 'query' | 'mutation' | 'subscription'; fn = cur.arguments[0] }
    else if (name === 'use') for (const a of cur.arguments) mws.unshift(...mwRefOf(ctx, a))
    cur = unwrap(cur.expression.expression)
  }
  const ufn = op && fn ? unwrap(fn) : undefined
  if (!op || !ufn || literalText(ufn) !== undefined || ts.isNumericLiteral(ufn) || ts.isTemplateExpression(ufn)) return undefined
  const base = chainOf(cur), line = lineOf(ctx, anchorNode)
  if (base) mws.unshift({ name: base.join('.'), chain: base, line })
  const h = unwrapHandler(ctx, ufn)
  if (h.wrappers.length > 0) mws.push(...h.wrappers)
  const handler = h.fn ? summarizeFn(ctx, op, h.fn) : undefined
  return { op, method: op === 'query' ? 'GET' : 'POST', file: ctx.appRel, line, endLine: endLineOf(ctx, anchorNode), pos: anchorNode.getStart(ctx.sf), mws, ...(handler ? { handler } : {}), ...(h.ref ? { handlerRef: h.ref } : {}) }
}

function extractTrpcObjectEntries(ctx: JsCtx, obj: ts.ObjectLiteralExpression, captured: Set<ts.Node>, depth: number): TrpcObjectEntry[] {
  const entries: TrpcObjectEntry[] = []
  for (const p of obj.properties) {
    if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) {
      const val = extractTrpcNode(ctx, p.initializer, p, captured, undefined, depth + 1)
      if (val) entries.push({ kind: 'prop', key: p.name.text, value: val })
    } else if (ts.isShorthandPropertyAssignment(p)) entries.push({ kind: 'prop', key: p.name.text, value: { kind: 'ref', chain: [p.name.text], line: lineOf(ctx, p) } })
    else if (ts.isSpreadAssignment(p)) { const val = extractTrpcNode(ctx, p.expression, p, captured, undefined, depth + 1); if (val) entries.push({ kind: 'spread', value: val }) }
  }
  return entries
}

/** Extract a tRPC procedure, router factory call, plain nested object sub-router, or symbol reference. */
function extractTrpcNode(ctx: JsCtx, expr: ts.Expression, anchorNode: ts.Node, captured: Set<ts.Node>, routerNodeId?: string, depth = 0): TrpcNode | undefined {
  if (depth > 10) return undefined
  const x = unwrap(expr), fk = trpcFactoryKind(x)
  if (fk && ts.isCallExpression(x)) {
    captured.add(x)
    const idField = routerNodeId ? { routerNodeId } : {}
    if (fk === 'merge') {
      const refs = x.arguments.map(a => extractTrpcNode(ctx, a, a, captured, undefined, depth + 1)).filter((n): n is TrpcNode => n !== undefined)
      return refs.length > 0 ? { kind: 'merge', refs, ...idField } : undefined
    }
    const arg0 = unwrap(x.arguments[0]!)
    if (ts.isObjectLiteralExpression(arg0)) return { kind: 'object', entries: extractTrpcObjectEntries(ctx, arg0, captured, depth), explicitRouter: true, ...idField }
    const inner = extractTrpcNode(ctx, arg0, arg0, captured, undefined, depth + 1)
    return inner ? { kind: 'merge', refs: [inner], ...idField } : undefined
  }
  const proc = extractTrpcProcedure(ctx, x, anchorNode)
  if (proc) return { kind: 'procedure', proc }
  if (ts.isObjectLiteralExpression(x)) { const entries = extractTrpcObjectEntries(ctx, x, captured, depth); return entries.length > 0 ? { kind: 'object', entries, explicitRouter: false } : undefined }
  if (ts.isIdentifier(x) || ts.isPropertyAccessExpression(x)) { const chain = chainOf(x); if (chain) return { kind: 'ref', chain, line: lineOf(ctx, anchorNode) } }
  return undefined
}

function collectTopLevelTrpcDefs(ctx: JsCtx, trpc: TrpcFileFacts, captured: Set<ts.Node>): void {
  const bind = (id: string, expr: ts.Expression, anchor: ts.Node): void => {
    const fk = trpcFactoryKind(unwrap(expr)), node = extractTrpcNode(ctx, expr, anchor, captured, fk ? id : undefined)
    if (!node) return
    trpc.defs.set(id, node); if (fk) trpc.explicitRouters.push({ id, node })
  }
  for (const s of ctx.sf.statements) {
    if (ts.isVariableStatement(s)) for (const d of s.declarationList.declarations) { if (ts.isIdentifier(d.name) && d.initializer) bind(d.name.text, d.initializer, d) }
    else if (ts.isExportAssignment(s) && !s.isExportEquals) bind('default', s.expression, s)
    else if (ts.isExportDeclaration(s) && !s.moduleSpecifier && s.exportClause && ts.isNamedExports(s.exportClause)) {
      for (const el of s.exportClause.elements) {
        const local = (el.propertyName ?? el.name).text, exp = el.name.text
        if (exp !== local && !trpc.defs.has(exp)) trpc.defs.set(exp, { kind: 'ref', chain: [local], line: lineOf(ctx, el) })
      }
    }
  }
}

/** NestJS `@Controller()` (HTTP) and `@Resolver()` (`graphql:<Op>.<field>`): class + method guards, public markers. */
function visitNestClass(st: JsExtractState, cls: ts.ClassDeclaration): void {
  const { ctx } = st, decos = (n: ts.Node): ts.Decorator[] => (ts.canHaveDecorators(n) ? [...(ts.getDecorators(n) ?? [])] : [])
  const decoInfo = (d: ts.Decorator): { name: string; args: readonly ts.Expression[] } | undefined => {
    const e = d.expression, c = chainOf(ts.isCallExpression(e) ? e.expression : e)
    return c ? { name: c.join('.'), args: ts.isCallExpression(e) ? e.arguments : [] } : undefined
  }
  const classDecos = decos(cls).map(decoInfo), ctrl = classDecos.find(d => d?.name === 'Controller'), resolver = classDecos.some(d => d?.name === 'Resolver')
  if (!ctrl && !resolver) return
  const prefix = ctrl ? literalText(ctrl.args[0]) ?? literalText(objectProp(ctrl.args[0], 'path')) ?? '' : ''
  const guardsOf = (n: ts.Node): { mws: MwRef[]; isPublic: boolean } => {
    const mws: MwRef[] = []; let isPublic = false
    for (const d of decos(n)) {
      const info = decoInfo(d); if (!info) continue
      if (PUBLIC_MARKERS.has(info.name.toLowerCase())) isPublic = true
      if (info.name === 'UseGuards' || info.name === 'UseInterceptors') for (const a of info.args) mws.push(...mwRefOf(ctx, ts.isNewExpression(unwrap(a)) ? (unwrap(a) as ts.NewExpression).expression : a))
      else if (guardRoleOfName(info.name)) mws.push({ name: info.name, chain: [info.name], line: lineOf(ctx, d) })
    }
    return { mws, isPublic }
  }
  const classGuards = guardsOf(cls)
  for (const m of cls.members) {
    if (!ts.isMethodDeclaration(m) || !m.body) continue
    const httpDeco = ctrl ? decos(m).map(decoInfo).find(d => d && NEXT_METHODS.has(d.name.toUpperCase()) || d?.name === 'All') : undefined
    const gqlDeco = !httpDeco && resolver ? decos(m).map(decoInfo).find(d => d && GQL_OP_DECOS.has(d.name)) : undefined
    if (!httpDeco && !gqlDeco) continue
    const own = guardsOf(m), methodName = m.name && ts.isIdentifier(m.name) ? m.name.text : 'handler', classMws = classGuards.mws
    const route = httpDeco
      ? { kind: 'http_route' as const, method: httpDeco.name.toUpperCase(), path: joinPath(prefix.startsWith('/') || !prefix ? prefix : `/${prefix}`, (() => { const p = literalText(httpDeco.args[0]) ?? ''; return p && !p.startsWith('/') ? `/${p}` : p })()) || '/' }
      : { kind: 'graphql_endpoint' as const, method: 'POST', path: `graphql:${gqlDeco!.name === 'ResolveField' ? 'Field' : gqlDeco!.name}.${gqlDeco!.args.map(a => literalText(objectProp(a, 'name'))).find(Boolean) ?? methodName}` }
    pushRoute(st, { ...route, line: lineOf(ctx, m), endLine: endLineOf(ctx, m), pos: m.getStart(ctx.sf), receiver: cls.name?.text ?? 'controller', mws: [...classMws, ...own.mws], handler: summarizeFn(ctx, methodName, m), scopeOf: mw => (classMws.includes(mw) ? 'router' : 'decorator'), declaredPublic: classGuards.isPublic || own.isPublic })
  }
}

/** Next.js App Router `route.ts` exports, Pages API default exports, and `"use server"` actions. */
function visitNextExports(st: JsExtractState): void {
  const { ctx, facts } = st, routePath = facts.appRel.split('/').pop()?.startsWith('route.') ? nextRoutePath(facts.appRel) : undefined, pagesPath = pagesApiPath(facts.appRel)
  const emitExport = (name: string, node: ts.Node, init: ts.Expression | undefined): void => {
    const h = init ? unwrapHandler(ctx, init) : { wrappers: [] as MwRef[], fn: node }, handler = h.fn ? summarizeFn(ctx, name, h.fn) : undefined
    const base = { line: lineOf(ctx, node), endLine: endLineOf(ctx, node), pos: node.getStart(ctx.sf), mws: h.wrappers, ...(handler ? { handler } : {}), ...(h.ref ? { handlerRef: h.ref } : {}) }
    if (routePath !== undefined && NEXT_METHODS.has(name)) pushRoute(st, { kind: 'nextjs_route_handler', method: name, path: routePath, ...base })
    else if (pagesPath !== undefined && name === 'default') for (const m of handler && handler.methods.size > 0 ? [...handler.methods].sort() : ['ALL']) pushRoute(st, { kind: 'http_route', method: m, path: pagesPath, ...base })
    else if (st.useServerFile && name !== 'default' && (h.fn || init === undefined)) pushRoute(st, { kind: 'nextjs_server_action', method: 'POST', path: `action:${name}`, ...base })
  }
  for (const s of ctx.sf.statements) {
    if (ts.isFunctionDeclaration(s) && hasExportModifier(s)) emitExport(hasDefaultModifier(s) ? 'default' : s.name?.text ?? 'default', s, undefined)
    else if (ts.isVariableStatement(s) && hasExportModifier(s)) for (const d of s.declarationList.declarations) { if (ts.isIdentifier(d.name) && d.initializer) emitExport(d.name.text, d, d.initializer) }
    else if (ts.isExportAssignment(s) && !s.isExportEquals) {
      const e = unwrap(s.expression), fnNode = ts.isIdentifier(e) && ctx.localFns.has(e.text) ? findLocalFnNode(ctx.sf, e.text) : undefined
      if (fnNode) emitExport('default', fnNode.node, fnNode.init); else if (!ts.isIdentifier(e) || !ctx.localFns.has(e.text)) emitExport('default', s, s.expression)
    } else if (ts.isExportDeclaration(s) && !s.moduleSpecifier && s.exportClause && ts.isNamedExports(s.exportClause)) {
      for (const el of s.exportClause.elements) {
        const local = (el.propertyName ?? el.name).text, fnNode = findLocalFnNode(ctx.sf, local)
        if (fnNode) emitExport(el.name.text, fnNode.node, fnNode.init)
        else if (routePath !== undefined && NEXT_METHODS.has(el.name.text)) pushRoute(st, { kind: 'nextjs_route_handler', method: el.name.text, path: routePath, line: lineOf(ctx, el), endLine: lineOf(ctx, el), pos: el.getStart(ctx.sf), mws: [{ name: local, chain: [local], line: lineOf(ctx, el) }], handlerRef: [local] })
      }
    }
  }
}

function findLocalFnNode(sf: ts.SourceFile, name: string): { node: ts.Node; init?: ts.Expression } | undefined {
  for (const s of sf.statements) {
    if (ts.isFunctionDeclaration(s) && s.name?.text === name) return { node: s }
    if (ts.isVariableStatement(s)) for (const d of s.declarationList.declarations) if (ts.isIdentifier(d.name) && d.name.text === name && d.initializer) return { node: d, init: d.initializer }
  }
  return undefined
}

/** Payload-style CMS collection configs (`{ slug, fields, access, auth }`) -> one `cms_collection` entry each. */
function visitCmsCollection(st: JsExtractState, obj: ts.ObjectLiteralExpression): void {
  const { ctx } = st, slug = literalText(objectProp(obj, 'slug')), fields = objectProp(obj, 'fields')
  if (!slug || !fields || !ts.isArrayLiteralExpression(fields)) return
  const line = lineOf(ctx, obj), signals: StaticConfigSignal[] = [], authProp = objectProp(obj, 'auth')
  if (!!authProp && authProp.kind !== ts.SyntaxKind.FalseKeyword) {
    signals.push({ code: 'cms_auth_collection', file: ctx.cite, line })
    if (authProp && ts.isObjectLiteralExpression(authProp) && objectProp(authProp, 'forgotPassword')) signals.push({ code: 'cms_forgot_password_enabled', file: ctx.cite, line: lineOf(ctx, authProp) })
  }
  const access = objectProp(obj, 'access'), accessFns: MwRef[] = []
  for (const op of ['create', 'read', 'update', 'delete']) {
    const v = objectProp(access, op); if (!v) continue
    const pub = isPublicAccessFn(v)
    if (pub && op === 'create') signals.push({ code: 'cms_public_create', file: ctx.cite, line: lineOf(ctx, v) })
    else if (pub && op === 'read') signals.push({ code: 'cms_public_read', file: ctx.cite, line: lineOf(ctx, v) })
    else if (!pub) { const c = chainOf(ts.isCallExpression(unwrap(v)) ? (unwrap(v) as ts.CallExpression).expression : v); if (c) accessFns.push({ name: `access.${op}:${c.join('.')}`, chain: c, line: lineOf(ctx, v) }) }
  }
  pushRoute(st, { kind: 'cms_collection', method: 'CRUD', path: `/api/${slug}`, line, endLine: endLineOf(ctx, obj), pos: obj.getStart(ctx.sf), mws: accessFns, handler: summarizeFn(ctx, `collection:${slug}`, objectProp(obj, 'hooks') ?? obj), signals, routerGroup: 'cms' })
}

function isPublicAccessFn(v: ts.Expression): boolean {
  const x = unwrap(v)
  if (x.kind === ts.SyntaxKind.TrueKeyword) return true
  if (ts.isArrowFunction(x)) {
    const body = ts.isBlock(x.body) ? undefined : unwrap(x.body)
    if (body?.kind === ts.SyntaxKind.TrueKeyword) return true
    if (ts.isBlock(x.body) && x.body.statements.length === 1) { const r = x.body.statements[0]!; return ts.isReturnStatement(r) && r.expression?.kind === ts.SyntaxKind.TrueKeyword }
  }
  return ts.isIdentifier(x) && ['anyone', 'public', 'publicaccess', 'everyone', 'allowall', 'ispublic'].includes(x.text.toLowerCase())
}

/** `new ApolloServer({...})`, `createYoga({...})`, `graphqlHTTP({...})`, `createHandler({...})` -> graphql endpoint. */
function visitGraphql(st: JsExtractState, n: ts.CallExpression | ts.NewExpression): void {
  const { ctx } = st, chain = chainOf(n.expression), last = chain?.[chain.length - 1] ?? ''
  if (!['ApolloServer', 'createYoga', 'graphqlHTTP', 'createHandler', 'createGraphQLHandler', 'startServerAndCreateNextHandler'].includes(last)) return
  if (last === 'createHandler' && !moduleMatches(moduleOf(ctx, rootName(chain!)), ['graphql-http', 'graphql-sse', 'graphql-ws'])) return
  const opts = n.arguments?.[0], signals: StaticConfigSignal[] = [], intro = objectProp(opts, 'introspection') ?? objectProp(opts, 'graphiql')
  if (intro?.kind === ts.SyntaxKind.TrueKeyword) signals.push({ code: 'graphql_introspection_enabled', file: ctx.cite, line: lineOf(ctx, intro) })
  const ctxFn = objectProp(opts, 'context'), handler = ctxFn ? summarizeFn(ctx, 'graphql.context', ctxFn) : undefined
  pushRoute(st, { kind: 'graphql_endpoint', method: 'POST', path: literalText(objectProp(opts, 'graphqlEndpoint')) ?? '/graphql', line: lineOf(ctx, n), endLine: endLineOf(ctx, n), pos: n.getStart(ctx.sf), mws: [], ...(handler ? { handler } : {}), signals })
}

const REQUEST_PARAM_NAMES: ReadonlySet<string> = new Set(['req', 'request', 'ctx', 'c', 'event', 'context'])
const PATH_REF_NAMES: ReadonlySet<string> = new Set(['pathname', 'url', 'path', 'route'])

function enclosingRequestFn(n: ts.Node): ts.SignatureDeclaration | undefined {
  for (let p: ts.Node | undefined = n.parent; p; p = p.parent) {
    if (ts.isFunctionDeclaration(p) || ts.isFunctionExpression(p) || ts.isArrowFunction(p) || ts.isMethodDeclaration(p)) {
      return p.parameters.some(prm => (ts.isIdentifier(prm.name) && REQUEST_PARAM_NAMES.has(prm.name.text))
        || (!!prm.type && ['Request', 'IncomingMessage', 'Context'].some(t => prm.type!.getText().includes(t)))) ? p : undefined
    }
  }
  return undefined
}

/** `if (url.pathname === '/x')`, `if (match(url, method, '/x'))`, `if (path.startsWith('/x/'))` dispatch branch -> route. */
function dispatchBranch(ctx: JsCtx, n: ts.IfStatement): { path: string; method: string; fnName: string } | undefined {
  let path: string | undefined, prefix = false, method = 'ALL', refsPath = false
  const visit = (x: ts.Node): void => {
    if (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)) {
      if (x.text.startsWith('/') && x.text.length > 1 && path === undefined && !x.text.includes(' ')) path = x.text
      else if (HTTP_METHODS.has(x.text.toLowerCase()) && x.text === x.text.toUpperCase()) method = x.text
    } else if (ts.isIdentifier(x) && PATH_REF_NAMES.has(x.text)) refsPath = true
    else if (ts.isPropertyAccessExpression(x)) { if (PATH_REF_NAMES.has(x.name.text)) refsPath = true; if (x.name.text === 'startsWith') prefix = true }
    ts.forEachChild(x, visit)
  }
  visit(n.expression)
  const fn = path !== undefined && refsPath ? enclosingRequestFn(n) : undefined
  if (!fn || path === undefined) return undefined
  return { path: prefix && !path.endsWith('/') ? `${path}/*` : prefix ? `${path}*` : path, method, fnName: fn.name && ts.isIdentifier(fn.name) ? fn.name.text : `fn@${lineOf(ctx, fn)}` }
}

/** Emit dispatch-branch routes for a file when it has >= 2 path-literal branches (hand-rolled `node:http` / worker `fetch`). */
function emitDispatchRoutes(st: JsExtractState, ifs: readonly ts.IfStatement[]): void {
  const { ctx } = st
  if (NEXT_MIDDLEWARE_FILES.has(ctx.appRel) || ctx.appRel.endsWith('.tsx') || ctx.appRel.endsWith('.jsx')) return
  const found = ifs.flatMap(n => { const d = dispatchBranch(ctx, n); return d ? [{ n, d }] : [] })
  if (found.length < 2) return
  for (const { n, d } of found) {
    const handler = summarizeFn(ctx, `${d.method} ${d.path}`, n.thenStatement), block = n.parent
    if (block && ts.isBlock(block)) {
      const pre = newSummary('preamble', 0, 0)
      for (const stmt of block.statements) { if (stmt === n) break; if (!ts.isIfStatement(stmt) || !dispatchBranch(ctx, stmt)) summarizeInto(ctx, stmt, pre) }
      handler.authCalls.push(...pre.authCalls.filter(a => isAuthFamily(a.role))); handler.validates ||= pre.validates && pre.authCalls.length > 0
    }
    pushRoute(st, { kind: 'http_route', method: d.method, path: d.path, line: lineOf(ctx, n), endLine: endLineOf(ctx, n), pos: n.getStart(ctx.sf), receiver: `dispatch:${d.fnName}`, mws: [], handler })
  }
}

const NEXT_MIDDLEWARE_FILES: ReadonlySet<string> = new Set(['middleware.ts', 'middleware.js', 'src/middleware.ts', 'src/middleware.js', 'proxy.ts', 'proxy.js', 'src/proxy.ts', 'src/proxy.js'])

function nextMiddlewareInfo(ctx: JsCtx, functions: ReadonlyMap<string, FnSummary>, reexports: JsFacts['reexports']): JsFacts['nextMiddleware'] {
  if (!NEXT_MIDDLEWARE_FILES.has(ctx.appRel)) return undefined
  const module = summarizeFn(ctx, 'middleware', ctx.sf)
  const authNames = [...new Set([
    ...module.authCalls.filter(a => isAuthFamily(a.role)).map(a => a.name),
    ...[...ctx.imports.keys()].filter(k => isAuthFamily(guardRoleOfName(k)) && ctx.sf.text.includes(k)),
    ...[...functions.values()].flatMap(f => f.authCalls.filter(a => isAuthFamily(a.role)).map(a => a.name)),
    ...[...reexports.entries()].filter(([exp, re]) => (exp === 'middleware' || exp === 'default' || exp === 'proxy') && isAuthFamily(guardRoleOfName(re.imported))).map(([, re]) => re.imported),
  ])]
  let matchers: string[] | undefined
  for (const s of ctx.sf.statements) if (ts.isVariableStatement(s)) for (const d of s.declarationList.declarations) {
    const m = ts.isIdentifier(d.name) && d.name.text === 'config' ? objectProp(d.initializer && unwrap(d.initializer), 'matcher') : undefined
    if (!m) continue
    const um = unwrap(m)
    matchers = ts.isArrayLiteralExpression(um) ? um.elements.flatMap(x => literalText(x as ts.Expression) ?? literalText(objectProp(x as ts.Expression, 'source')) ?? []) : [literalText(um) ?? '/']
  }
  return { matchers, authNames, line: 1 }
}

export function parseJsFile(file: WalkedFile, cite: string, fileSet: ReadonlySet<string>, serverApp: boolean): ParsedJsFacts {
  const lower = file.appRel.toLowerCase()
  const kind = lower.endsWith('.tsx') || lower.endsWith('.jsx') ? ts.ScriptKind.TSX : lower.endsWith('.ts') || lower.endsWith('.mts') || lower.endsWith('.cts') ? ts.ScriptKind.TS : ts.ScriptKind.JS
  const sf = ts.createSourceFile(file.appRel, file.text, ts.ScriptTarget.Latest, true, kind)
  const ctx: JsCtx = { sf, cite, appRel: file.appRel, imports: new Map(), clientVars: new Map(), httpClientVars: new Set(), multerVars: new Map(), localFns: new Set(), fileSet, limiterNodes: new Set() }
  const facts: JsFacts = { appRel: file.appRel, cite, imports: ctx.imports, clientVars: ctx.clientVars, reexports: new Map(), starReexports: [], functions: new Map(), routerVars: new Map(), routes: [], uses: [], signals: [], globalGuards: [], hasRoutes: false }
  const trpc: TrpcFileFacts = { defs: new Map(), explicitRouters: [] }, capturedTrpcCalls = new Set<ts.Node>(), fnNodes: Array<{ name: string; node: ts.Node }> = [], trackedDecls = new Set<ts.VariableDeclaration>()
  const addFn = (name: string, node: ts.Node): void => { ctx.localFns.add(name); fnNodes.push({ name, node }) }
  collectImports(ctx, facts.reexports, facts.starReexports)
  for (const s of sf.statements) {
    if (ts.isFunctionDeclaration(s) && s.name) { addFn(s.name.text, s); if (hasDefaultModifier(s)) facts.defaultExport = s.name.text }
    else if (ts.isFunctionDeclaration(s) && hasDefaultModifier(s)) { addFn('default', s); facts.defaultExport = 'default' }
    else if (ts.isVariableStatement(s)) for (const d of s.declarationList.declarations) {
      if (!ts.isIdentifier(d.name) || !d.initializer) continue
      const init = unwrap(d.initializer)
      if (isFnLike(init) || ts.isCallExpression(init)) addFn(d.name.text, init)
      if (ts.isObjectLiteralExpression(init)) for (const p of init.properties) if (p.name && ts.isIdentifier(p.name) && (ts.isMethodDeclaration(p) || (ts.isPropertyAssignment(p) && isFnLike(unwrap(p.initializer))))) addFn(`${d.name.text}.${p.name.text}`, p)
      trackVariable(ctx, d, facts.routerVars, facts.signals); trackedDecls.add(d)
    } else if (ts.isClassDeclaration(s) && s.name) {
      for (const m of s.members) if (ts.isMethodDeclaration(m) && m.body && m.name && ts.isIdentifier(m.name)) { addFn(`${s.name.text}.${m.name.text}`, m); addFn(m.name.text, m) }
      if (hasDefaultModifier(s)) facts.defaultExport = s.name.text
    } else if (ts.isExportAssignment(s) && !s.isExportEquals) {
      const e = unwrap(s.expression)
      if (ts.isIdentifier(e)) facts.defaultExport = e.text
      else if (isFnLike(e) || ts.isCallExpression(e)) { addFn('default', e); facts.defaultExport = 'default' }
      if (ts.isObjectLiteralExpression(e)) for (const p of e.properties) if (p.name && ts.isIdentifier(p.name) && (ts.isMethodDeclaration(p) || (ts.isPropertyAssignment(p) && isFnLike(unwrap(p.initializer))))) addFn(`default.${p.name.text}`, p)
    }
  }
  for (const { name, node } of fnNodes) facts.functions.set(name, summarizeFn(ctx, name, node))
  collectTopLevelTrpcDefs(ctx, trpc, capturedTrpcCalls)
  const serverFile = serverApp || [...ctx.imports.values()].some(b => moduleMatches(b.spec, SERVER_FRAMEWORK_MODULES)) || facts.routerVars.size > 0
  const st: JsExtractState = { ctx, facts, serverFile, useServerFile: hasDirective(sf.statements, 'use server') }, ifs: ts.IfStatement[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isIfStatement(n)) ifs.push(n)
    if (ts.isVariableDeclaration(n) && !trackedDecls.has(n)) {
      trackVariable(ctx, n, facts.routerVars, facts.signals); trackedDecls.add(n)
      if (ts.isIdentifier(n.name) && n.initializer && !trpc.defs.has(n.name.text) && trpcFactoryKind(unwrap(n.initializer))) {
        const node = extractTrpcNode(ctx, n.initializer, n, capturedTrpcCalls, n.name.text)
        if (node) { trpc.defs.set(n.name.text, node); trpc.explicitRouters.push({ id: n.name.text, node }) }
      }
    }
    if (ts.isCallExpression(n)) {
      visitRouterCall(st, n); visitGraphql(st, n); visitRateLimiterCall(ctx, n, facts.signals)
      if (!capturedTrpcCalls.has(n) && trpcFactoryKind(n)) { const id = `anon@${lineOf(ctx, n)}`, node = extractTrpcNode(ctx, n, n, capturedTrpcCalls, id); if (node) trpc.explicitRouters.push({ id, node }) }
    } else if (ts.isNewExpression(n)) { visitGraphql(st, n); visitRateLimiterCall(ctx, n, facts.signals) }
    else if (ts.isClassDeclaration(n)) visitNestClass(st, n)
    else if (ts.isObjectLiteralExpression(n)) visitCmsCollection(st, n)
    else if ((ts.isFunctionDeclaration(n) || ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && !st.useServerFile && n.body && ts.isBlock(n.body) && hasDirective(n.body.statements, 'use server')) {
      const name = ts.isFunctionDeclaration(n) && n.name ? n.name.text : `inline@${lineOf(ctx, n)}`
      pushRoute(st, { kind: 'nextjs_server_action', method: 'POST', path: `action:${name}`, line: lineOf(ctx, n), endLine: endLineOf(ctx, n), pos: n.getStart(sf), mws: [], handler: summarizeFn(ctx, name, n) })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  if (facts.routes.length === 0 && trpc.explicitRouters.length === 0) emitDispatchRoutes(st, ifs)
  visitNextExports(st)
  facts.signals.push(...summarizeFn(ctx, 'module', sf).signals.filter(x => x.code !== 'signed_upload_missing_length_range'))
  const nm = nextMiddlewareInfo(ctx, facts.functions, facts.reexports)
  return { ...facts, hasRoutes: facts.routes.length > 0, trpc, ...(nm ? { nextMiddleware: nm } : {}) }
}
