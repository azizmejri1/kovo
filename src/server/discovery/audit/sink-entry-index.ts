/**
 * Sink-compiler source index anchored on route-IR entry files: the bounded repo walk plus every in-root entry file
 * (and its package) the walk's budget missed, with route-IR `sourceFile`s normalized to repo-relative POSIX paths.
 */
import ts from 'typescript'
import * as rsb from '../../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../../static-workspace-snapshot.ts'
import { isPassthroughMiddlewareFn } from '../route-ir/ts-extractors.ts'
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import { anchorRouteIrEntryFiles, repoRelSourcePath } from '../route-ir/walker.ts'
import * as dao from './data-access-obligations.ts'
import { staticEarlyBypass, strip } from './middleware-path-bypass.ts'
import * as cg from './sink-callgraph-binder.ts'

export interface SinkEntryIndex {
  readonly routeIr: readonly RouteGuardIRRecord[]
  readonly files: readonly dao.RepoSourceFile[]
  readonly roots: readonly string[]
  readonly truncated: boolean
  /** Files the anchored entry pass added beyond the bounded walk. */
  readonly anchoredFiles: number
}

const fileOf = (rel: string, text: string): dao.RepoSourceFile | null =>
  isSecretWorkspacePath(rel) ? null : { rel, ext: rel.slice(rel.lastIndexOf('.')), text }

export function buildSinkEntryIndex(input: {
  readonly repoDir: string
  readonly allowedRelRoots?: readonly string[] | undefined
  readonly routeIr: readonly RouteGuardIRRecord[]
}): SinkEntryIndex {
  // Server-first 50k-file walk (the Code Auditor sink-index budget): the 20k DAO default truncated 23k-file monorepos.
  const budgets = rsb.resolveCodeAuditorSinkScanBudgets({})
  const walked = cg.walkRelRoots(input, budgets, dao.buildRepoSourceIndex)
  const routeIr = input.routeIr.map(r => ({
    ...r,
    sourceFile: repoRelSourcePath(input.repoDir, r.sourceFile),
    ...(r.guardOrigins
      ? {
          guardOrigins: r.guardOrigins.map(o => ({
            ...o,
            file: repoRelSourcePath(input.repoDir, o.file),
          })),
        }
      : {}),
  }))
  const entryFiles = routeIr.map(r => r.sourceFile).filter(f => cg.underRelRoots(f, walked.roots))
  // Physical OOM ceilings only (the operator-tunable walk default must not decide which routes resolve).
  const hard = rsb.DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS
  const anchored = anchorRouteIrEntryFiles(
    input.repoDir,
    walked,
    entryFiles,
    { maxFiles: hard.maxFiles, maxTotalBytes: hard.maxTotalBytes, maxFileBytes: hard.maxFileBytes },
    (dir, left) =>
      dao.buildRepoSourceIndex(dir, {
        ...budgets,
        maxFiles: left.maxFiles,
        maxTotalBytes: left.maxTotalBytes,
      }),
    fileOf,
  )
  const restricted = dao.restrictToRelRoots(
    { ...walked, files: anchored.files },
    input.allowedRelRoots,
  )
  return {
    routeIr,
    files: restricted.files,
    roots: walked.roots,
    truncated: walked.truncated,
    anchoredFiles: anchored.anchoredFiles,
  }
}

/**
 * Route-IR record -> handler function, by AST value kind (no name tables):
 *  - `handler`: inline function (binder `entryFunctionAt`), a referenced function (`field: resolverFn`, `{ field }`,
 *    `router.post(path, mw, handlerFn)`, `export const POST = withAuth(handlerFn)`, `export default handlerFn`), a
 *    GraphQL field config's `resolve` / `subscribe` member, or the function a handler factory returns
 *    (`export const POST = createRoute({ ... })`). References resolve through the binder's own import / barrel /
 *    tsconfig-paths / workspace-package resolver (one authoritative path), so the handler may live in another file;
 *  - `non_handler`: the record's value is pure data (generated client type maps such as `Mutation: { field: [n, {}] }`
 *    are not resolvers and are never counted as unresolved entrypoints);
 *  - `unresolved`: anything else.
 */
export type EntryHandler =
  | {
      readonly kind: 'handler'
      readonly file: string
      readonly node: ts.FunctionLikeDeclaration
      readonly name: string
    }
  | { readonly kind: 'non_handler' | 'unresolved' }
type Resolved = { readonly file: string; readonly node: ts.FunctionLikeDeclaration } | undefined
const UNRESOLVED: EntryHandler = { kind: 'unresolved' }
const FIELD_CONFIG_RESOLVERS: readonly string[] = ['resolve', 'subscribe']
const DATA_KEYWORDS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.TrueKeyword,
  ts.SyntaxKind.FalseKeyword,
  ts.SyntaxKind.NullKeyword,
  ts.SyntaxKind.StringLiteral,
  ts.SyntaxKind.NumericLiteral,
  ts.SyntaxKind.BigIntLiteral,
  ts.SyntaxKind.NoSubstitutionTemplateLiteral,
  ts.SyntaxKind.RegularExpressionLiteral,
])
const IDENT_RE = /^[A-Za-z_$][\w$]*$/
const isFnLike = (n: ts.Node): n is ts.FunctionLikeDeclaration =>
  ts.isFunctionDeclaration(n) ||
  ts.isFunctionExpression(n) ||
  ts.isArrowFunction(n) ||
  ts.isMethodDeclaration(n)

/** Pure data: literals, and arrays / objects whose every leaf is a literal (a value that can never run a request). */
function isDataLiteral(e: ts.Expression): boolean {
  const x = strip(e)
  if (DATA_KEYWORDS.has(x.kind)) return true
  if (ts.isPrefixUnaryExpression(x)) return ts.isNumericLiteral(x.operand)
  if (ts.isArrayLiteralExpression(x)) return x.elements.every(isDataLiteral)
  if (!ts.isObjectLiteralExpression(x)) return false
  return x.properties.every(p => ts.isPropertyAssignment(p) && isDataLiteral(p.initializer))
}

/** `ident` / `ns.member` (identifier chains only); `this.x` and computed access are never static references. */
function refText(e: ts.Expression, sf: ts.SourceFile): string | undefined {
  const x = strip(e)
  if (ts.isIdentifier(x)) return x.text
  if (ts.isPropertyAccessExpression(x) && refText(x.expression, sf)) return x.getText(sf)
  return undefined
}

/** Resolve a static function reference through the binder's callee resolver (a one-call probe reached from `rel`). */
function functionRef(g: cg.SinkCallGraph, rel: string, ref: string): Resolved {
  const probe = ts.createSourceFile(`${rel}#ref`, `() => ${ref}()`, ts.ScriptTarget.Latest, true)
  const stmt = probe.statements[0]
  const arrow = stmt && ts.isExpressionStatement(stmt) ? stmt.expression : undefined
  if (!arrow || !ts.isArrowFunction(arrow)) return undefined
  const hop = g.reach(rel, arrow, ref).find(r => r.depth === 1 && r.node.body)
  return hop && { file: hop.file, node: hop.node }
}

/** The handler a factory function returns: a returned function expression or a returned local function reference. */
function returnedHandler(g: cg.SinkCallGraph, factory: Resolved): Resolved {
  const body = factory?.node.body
  if (!factory || !body) return undefined
  const sf = factory.node.getSourceFile()
  const returned: ts.Expression[] = []
  if (!ts.isBlock(body)) returned.push(body)
  const visit = (n: ts.Node): void => {
    if (ts.isReturnStatement(n) && n.expression) returned.push(n.expression)
    // Nested functions return their own values, not the factory's.
    if (!isFnLike(n)) ts.forEachChild(n, visit)
  }
  if (ts.isBlock(body)) body.statements.forEach(visit)
  for (const r of returned.map(strip)) {
    if (isFnLike(r) && r.body) return { file: factory.file, node: r }
    const ref = refText(r, sf)
    const hit = ref ? functionRef(g, factory.file, ref) : undefined
    if (hit) return hit
  }
  return undefined
}

function classify(g: cg.SinkCallGraph, rel: string, e: ts.Expression): Resolved | 'data' {
  const sf = g.sourceFile(rel)!
  const x = strip(ts.isAwaitExpression(e) ? e.expression : e)
  if (isFnLike(x) && x.body) return { file: rel, node: x }
  if (isDataLiteral(x)) return 'data'
  const ref = refText(x, sf)
  if (ref) return functionRef(g, rel, ref)
  if (ts.isObjectLiteralExpression(x)) {
    for (const key of FIELD_CONFIG_RESOLVERS) {
      const m = x.properties.find(p => p.name?.getText(sf) === key)
      if (m && ts.isMethodDeclaration(m) && m.body) return { file: rel, node: m }
      if (m && ts.isPropertyAssignment(m)) return classify(g, rel, m.initializer)
    }
    return undefined
  }
  if (!ts.isCallExpression(x)) return undefined
  // Wrapper / middleware chains carry the handler last (`withAuth(h)`, `router.post(path, mw, h)`).
  for (const a of [...x.arguments].reverse()) {
    if (ts.isObjectLiteralExpression(strip(a))) continue
    const hit = classify(g, rel, a)
    if (hit && hit !== 'data') return hit
  }
  // Only a bare factory call returns a handler; `recv.verb(...)` member calls are registrations, never factories.
  const callee = ts.isIdentifier(x.expression) ? x.expression.text : undefined
  return callee ? returnedHandler(g, functionRef(g, rel, callee)) : undefined
}

/** The record's anchor declaration (first node starting on `line`, as `entryFunctionAt`) and its value expression. */
function anchorValue(
  sf: ts.SourceFile,
  line: number,
): { readonly value: ts.Expression; readonly name?: string } | undefined {
  let anchor: ts.Node | undefined
  const visit = (n: ts.Node): void => {
    if (anchor) return
    if (!ts.isSourceFile(n) && sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1 === line)
      anchor = n
    else ts.forEachChild(n, visit)
  }
  visit(sf)
  const n =
    anchor && ts.isVariableStatement(anchor) ? anchor.declarationList.declarations[0] : anchor
  if (!n) return undefined
  if (ts.isVariableDeclaration(n) || ts.isPropertyAssignment(n))
    return n.initializer && { value: n.initializer, name: n.name.getText(sf) }
  if (ts.isShorthandPropertyAssignment(n)) return { value: n.name, name: n.name.text }
  if (ts.isExpressionStatement(n) || ts.isExportAssignment(n)) return { value: n.expression }
  // A construction-chain link (`new Hono()\n  .post(path, h)`) anchors on its member name: the registration call.
  const link = n.parent
  if (ts.isIdentifier(n) && ts.isPropertyAccessExpression(link) && link.name === n) {
    const call = link.parent
    if (ts.isCallExpression(call) && call.expression === link) return { value: call }
  }
  return ts.isCallExpression(n) ? { value: n } : undefined
}

export function resolveEntryHandler(g: cg.SinkCallGraph, rel: string, line: number): EntryHandler {
  const direct = g.entryFunctionAt(rel, line)
  if (direct) return { kind: 'handler', file: rel, ...direct }
  const sf = g.sourceFile(rel)
  const at = sf && anchorValue(sf, line)
  if (!at) return UNRESOLVED
  const hit = classify(g, rel, at.value)
  if (hit === 'data') return { kind: 'non_handler' }
  if (!hit) return UNRESOLVED
  const own =
    hit.node.name && !ts.isComputedPropertyName(hit.node.name)
      ? hit.node.name.getText(hit.node.getSourceFile())
      : 'handler'
  return { kind: 'handler', file: hit.file, node: hit.node, name: at.name ?? own }
}

/**
 * Guard-chain labels of a route registration's data-binding middleware (`validator('json', Schema)`: a literal target
 * plus a schema reference shapes the request, it never establishes identity). Labels match the route IR's own
 * (`callee` text without whitespace); a non-registration anchor (exported handler, decorator) yields none.
 */
export function dataBindingLabels(
  g: cg.SinkCallGraph,
  rel: string,
  line: number,
): ReadonlySet<string> {
  const sf = g.sourceFile(rel)
  const at = sf && anchorValue(sf, line)
  const call = at && strip(at.value)
  const out = new Set<string>()
  if (!sf || !call || !ts.isCallExpression(call)) return out
  for (const a of call.arguments.slice(1, -1).map(strip)) {
    if (!ts.isCallExpression(a)) continue
    const literal = a.arguments.some(x => ts.isStringLiteralLike(strip(x)))
    const schema = a.arguments.some(x => refText(x, sf) !== undefined)
    if (literal && schema) out.add(a.expression.getText(sf).replace(/\s+/g, ''))
  }
  return out
}

// ---- CWE-306 auth family: non-identity middleware + request shapes ---------------------------------------------

/** Request validator middleware packages: a route-level request-shape binding, never identity. */
const VALIDATOR_MODULES: readonly string[] = [
  '@hono/standard-validator',
  '@hono/zod-validator',
  '@hono/valibot-validator',
  '@hono/typebox-validator',
  '@hono/arktype-validator',
  'express-validator',
  'celebrate',
  'zod-express-middleware',
]
/**
 * Built-in non-identity plumbing (context, CORS, CSRF, request ids, logging, headers, compression, caching, body
 * parsing, rate limits, uploads). Identity modules (`hono/jwt`, `hono/basic-auth`, `hono/bearer-auth`, `passport`, ...)
 * are deliberately absent: they stay identity guards.
 */
const PLUMBING_MODULES: readonly string[] = [
  'hono/context-storage',
  'hono/cors',
  'hono/csrf',
  'hono/request-id',
  'hono/logger',
  'hono/secure-headers',
  'hono/compress',
  'hono/etag',
  'hono/timeout',
  'hono/body-limit',
  'hono/timing',
  'hono/cache',
  'hono/powered-by',
  'hono/pretty-json',
  'hono/trailing-slash',
  'cors',
  'helmet',
  'compression',
  'morgan',
  'pino-http',
  'cookie-parser',
  'body-parser',
  '@fastify/cors',
  '@fastify/helmet',
  '@fastify/compress',
  '@fastify/cookie',
  '@fastify/formbody',
]
const RATE_LIMIT_MODULES: readonly string[] = [
  'express-rate-limit',
  'rate-limiter-flexible',
  '@upstash/ratelimit',
  'hono-rate-limiter',
  '@fastify/rate-limit',
  'koa-ratelimit',
  'express-slow-down',
]
const UPLOAD_MODULES: readonly string[] = [
  'multer',
  'busboy',
  'formidable',
  'express-fileupload',
  '@fastify/multipart',
  'multiparty',
]
const CSRF_MODULES: readonly string[] = ['hono/csrf', 'csurf', 'csrf-csrf', 'lusca']
const DENY_STATUS: ReadonlySet<string> = new Set(['401', '403'])
const FILE_CTORS: ReadonlySet<string> = new Set(['File', 'Blob'])
const OBJECT_SCHEMA_CALLS: ReadonlySet<string> = new Set(['object', 'strictObject', 'looseObject'])
const SCHEMA_DEPTH = 4 // kovo-cap: physical:schema-alias-hops

const moduleIn = (spec: string | undefined, list: readonly string[]): boolean =>
  spec !== undefined && list.some(m => spec === m || spec.startsWith(`${m}/`))
const rootIdent = (label: string): string => label.split(/[.(]/)[0] ?? ''

/** The body denies on its own: a `throw` or a `401` / `403` status literal anywhere inside it. */
export function bodyDenies(fn: ts.FunctionLikeDeclaration): boolean {
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    hit = ts.isThrowStatement(n) || (ts.isNumericLiteral(n) && DENY_STATUS.has(n.text))
    if (!hit) ts.forEachChild(n, visit)
  }
  if (fn.body) visit(fn.body)
  return hit
}

/** A depth-1 callee of `fn` (binder resolver) whose body denies on its own (a throwing / `401` principal helper). */
export function firstHopDenies(reached: readonly cg.ReachedFn[]): boolean {
  return reached.some(r => r.depth === 1 && bodyDenies(r.node))
}

/** Module specifier a local identifier of `sf` is imported / required from (undefined when declared locally). */
function importSpecOf(sf: ts.SourceFile, ident: string): string | undefined {
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier)) {
      const c = st.importClause
      const nb = c?.namedBindings
      const named =
        c?.name?.text === ident ||
        (nb && ts.isNamespaceImport(nb) && nb.name.text === ident) ||
        (nb && ts.isNamedImports(nb) && nb.elements.some(el => el.name.text === ident))
      if (named) return st.moduleSpecifier.text
    }
    if (!ts.isVariableStatement(st)) continue
    for (const d of st.declarationList.declarations) {
      const init = d.initializer && strip(d.initializer)
      const req =
        init &&
        ts.isCallExpression(init) &&
        ts.isIdentifier(init.expression) &&
        init.expression.text === 'require' &&
        init.arguments[0] &&
        ts.isStringLiteralLike(init.arguments[0])
          ? init.arguments[0].text
          : undefined
      const bound = ts.isIdentifier(d.name)
        ? d.name.text === ident
        : ts.isObjectBindingPattern(d.name) &&
          d.name.elements.some(el => ts.isIdentifier(el.name) && el.name.text === ident)
      if (req && bound) return req
    }
  }
  return undefined
}

/**
 * Package a guard label's root identifier comes from: its own import / require, else (one hop) the package of the
 * callee a same-file `const x = pkg(...)` / `new Pkg(...)` initializer calls (`const upload = multer()`).
 */
function labelModule(sf: ts.SourceFile, label: string): string | undefined {
  const root = rootIdent(label)
  const direct = importSpecOf(sf, root)
  if (direct !== undefined) return direct
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue
    for (const d of st.declarationList.declarations) {
      const init = d.initializer && strip(d.initializer)
      if (!init || !ts.isIdentifier(d.name) || d.name.text !== root) continue
      const callee =
        ts.isCallExpression(init) || ts.isNewExpression(init) ? init.expression : undefined
      return callee ? importSpecOf(sf, rootIdent(callee.getText(sf))) : undefined
    }
  }
  return undefined
}

/** A label imported (directly or via a one-hop factory const) from a non-identity middleware package. */
function plumbingLabel(g: cg.SinkCallGraph, file: string, label: string): boolean {
  const sf = g.sourceFile(file)
  const spec = sf ? labelModule(sf, label) : undefined
  return [
    VALIDATOR_MODULES,
    PLUMBING_MODULES,
    RATE_LIMIT_MODULES,
    UPLOAD_MODULES,
    CSRF_MODULES,
  ].some(list => moduleIn(spec, list))
}

/** `next()` / `await next()` (parenthesized or not) invoking the middleware's `next` parameter. */
function callsNext(e: ts.Expression | undefined, next: string): boolean {
  let x = e
  while (x && (ts.isAwaitExpression(x) || ts.isParenthesizedExpression(x))) x = x.expression
  return (
    !!x && ts.isCallExpression(x) && ts.isIdentifier(x.expression) && x.expression.text === next
  )
}

/** Own (non-nested-function) `return` statements under `n`. */
function ownReturns(n: ts.Node): ts.ReturnStatement[] {
  const out: ts.ReturnStatement[] = []
  const visit = (c: ts.Node): void => {
    if (ts.isReturnStatement(c)) out.push(c)
    if (!isFnLike(c)) ts.forEachChild(c, visit)
  }
  visit(n)
  return out
}

/**
 * Unconditional post-hook passthrough: a top-level `await next()` / `return next()` statement that every call reaches
 * (no own `return` before it), with only void `return;` / `return next()` afterwards, and no `throw` or `401` / `403`
 * literal anywhere ({@link bodyDenies}). Covers response-decorating middleware (`await next(); if (re) return; ...`).
 */
function unconditionalNextBody(fn: ts.FunctionLikeDeclaration): boolean {
  if (!fn.body || !ts.isBlock(fn.body) || bodyDenies(fn)) return false
  const p1 = fn.parameters[1]
  const next = p1 && ts.isIdentifier(p1.name) ? p1.name.text : 'next'
  const stmts = fn.body.statements
  const at = stmts.findIndex(
    s =>
      (ts.isExpressionStatement(s) && callsNext(s.expression, next)) ||
      (ts.isReturnStatement(s) && callsNext(s.expression, next)),
  )
  if (at < 0) return false
  if (stmts.slice(0, at).some(s => ownReturns(s).length > 0)) return false
  return stmts
    .slice(at + 1)
    .flatMap(ownReturns)
    .every(r => r.expression === undefined || callsNext(r.expression, next))
}

/** AST-verified passthrough body ({@link isPassthroughMiddlewareFn} or {@link unconditionalNextBody}). */
function passthroughBody(fn: ts.FunctionLikeDeclaration): boolean {
  return isPassthroughMiddlewareFn(fn) || unconditionalNextBody(fn)
}

/** AST-verified passthrough: {@link passthroughBody} and no depth-1 callee that denies on its own. */
function passthroughFn(
  g: cg.SinkCallGraph,
  file: string,
  fn: ts.FunctionLikeDeclaration,
  name: string,
): boolean {
  return passthroughBody(fn) && !firstHopDenies(g.reach(file, fn, name))
}

/** A middleware identifier resolving (binder resolver) to a passthrough function, or to a factory returning one. */
function resolvedPassthrough(g: cg.SinkCallGraph, file: string, label: string): boolean {
  if (!IDENT_RE.test(label) || !g.sourceFile(file)) return false
  const fn = functionRef(g, file, label)
  if (!fn) return false
  if (passthroughFn(g, fn.file, fn.node, label)) return true
  const inner = returnedHandler(g, fn)
  return inner !== undefined && passthroughFn(g, inner.file, inner.node, label)
}

/** First function starting on `line` of `file` that satisfies `pred`. */
function inlineFnAt(
  g: cg.SinkCallGraph,
  file: string,
  line: number,
  pred: (fn: ts.FunctionLikeDeclaration) => boolean,
): ts.FunctionLikeDeclaration | undefined {
  const sf = g.sourceFile(file)
  let hit: ts.FunctionLikeDeclaration | undefined
  const visit = (n: ts.Node): void => {
    if (hit) return
    const at = sf!.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
    if (at === line && isFnLike(n) && pred(n)) hit = n
    else if (at <= line) ts.forEachChild(n, visit)
  }
  if (sf) visit(sf)
  return hit
}

/** The inline middleware the route IR marked `inlinePassthrough` at `line`, re-verified with its first hop. */
function inlinePassthroughAt(
  g: cg.SinkCallGraph,
  file: string,
  line: number,
  label: string,
): boolean {
  const hit = inlineFnAt(g, file, line, isPassthroughMiddlewareFn)
  // Fail-closed: an inline function the index cannot re-locate stays an identity guard.
  return hit !== undefined && !firstHopDenies(g.reach(file, hit, label))
}

/** Module-level `const` initializer resolver of `file` (same file, else its relative import). */
const regexConst =
  (g: cg.SinkCallGraph, file: string) =>
  (name: string): ts.Expression | undefined =>
    constInit(g, file, name)?.init

/** A chain label (identifier or `inline@L<n>` origin) whose middleware statically bypasses `template`. */
function pathBypassed(
  g: cg.SinkCallGraph,
  file: string,
  label: string,
  line: number | undefined,
  template: string,
): boolean {
  if (line !== undefined && label.startsWith('inline@L'))
    return (
      inlineFnAt(g, file, line, fn => staticEarlyBypass(fn, template, regexConst(g, file))) !==
      undefined
    )
  if (!IDENT_RE.test(label) || !g.sourceFile(file)) return false
  const fn = functionRef(g, file, label)
  return fn !== undefined && staticEarlyBypass(fn.node, template, regexConst(g, fn.file))
}

/**
 * Guard-chain labels of `rec` that never establish identity (strict superset of {@link dataBindingLabels}):
 *  1. data-binding validators (`validator('form', Schema)`);
 *  2. labels imported (directly, or through a one-hop `const x = pkg()` factory) from a validator, CSRF, rate-limit,
 *     upload or built-in plumbing package (`hono/csrf`, `hono/cors`, `helmet`, `multer`, ...);
 *  3. AST-verified passthrough middleware: an inline function the route IR marked `inlinePassthrough`, or an identifier
 *     resolving to a function (or `createMiddleware(fn)` / factory) that calls `next()`, never throws, has no `401` /
 *     `403` literal, and has no depth-1 callee whose body throws or carries a `401` / `403` literal;
 *  4. a middleware whose leading `if (<static path test>) return next()` provably bypasses `rec.pathTemplate`
 *     ({@link staticEarlyBypass}: `NON_PAGE_RE.test(c.req.path)` / `path.startsWith('/api/')`).
 * A local middleware that denies on its own (a hand-rolled CSRF check returning `403`) stays a guard.
 * Fail-closed: an unresolved external middleware matching none of these stays an identity guard. A label repeated in
 * the chain is non-identity only when EVERY occurrence is.
 */
export function nonIdentityGuardLabels(
  g: cg.SinkCallGraph,
  rec: RouteGuardIRRecord,
): ReadonlySet<string> {
  const data = dataBindingLabels(g, rec.sourceFile, rec.line)
  const origins = rec.guardOrigins?.length === rec.guardChain.length ? rec.guardOrigins : undefined
  const verdict = new Map<string, boolean>()
  rec.guardChain.forEach((label, i) => {
    const o = origins?.[i]
    const file = o?.file ?? rec.sourceFile
    const ok =
      data.has(label) ||
      (o?.inlinePassthrough === true && inlinePassthroughAt(g, file, o.line, label)) ||
      plumbingLabel(g, file, label) ||
      resolvedPassthrough(g, file, label) ||
      pathBypassed(g, file, label, o?.line, rec.pathTemplate)
    verdict.set(label, (verdict.get(label) ?? true) && ok)
  })
  return new Set([...verdict].filter(([, ok]) => ok).map(([label]) => label))
}

/** Route-level request shape a hunter must reproduce (secret-free: field names and framing only). */
export interface RequestShapeHints {
  readonly contentType?: string
  /** Body field names a validator schema / upload middleware declares. */
  readonly fields: readonly string[]
  readonly fileFields: readonly string[]
  /** CSRF middleware guards the chain: a same-origin `Origin` header is required on every arm. */
  readonly requiresSameOriginHeader: boolean
  readonly hint?: string
}

/** Relative module of `from` -> an indexed repo file (extension / `index.*` probing); aliases stay unresolved. */
function relModule(g: cg.SinkCallGraph, from: string, spec: string): string | undefined {
  if (!spec.startsWith('.')) return undefined
  const segs = from.split('/').slice(0, -1)
  for (const s of spec.split('/')) {
    if (s === '..') segs.pop()
    else if (s && s !== '.') segs.push(s)
  }
  const base = segs.join('/').replace(/\.(?:[cm]?js|jsx)$/, '')
  const exts = ['.ts', '.tsx', '.mts', '.js', '.jsx', '.mjs']
  return [base, ...exts.map(e => `${base}${e}`), ...exts.map(e => `${base}/index${e}`)].find(f =>
    g.files.has(f),
  )
}

/** Initializer of a `const name = ...` declared in `file`, else in the relative module it is imported from. */
function constInit(
  g: cg.SinkCallGraph,
  file: string,
  name: string,
): { readonly file: string; readonly init: ts.Expression } | undefined {
  const sf = g.sourceFile(file)
  if (!sf) return undefined
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue
    for (const d of st.declarationList.declarations)
      if (ts.isIdentifier(d.name) && d.name.text === name && d.initializer)
        return { file, init: d.initializer }
  }
  const spec = importSpecOf(sf, name)
  const target = spec ? relModule(g, file, spec) : undefined
  return target && target !== file ? constInit(g, target, name) : undefined
}

/** `z.object({ ... })` field names (+ file-typed fields: `z.instanceof(File | Blob)` / `z.file()`) through aliases. */
function schemaFields(
  g: cg.SinkCallGraph,
  file: string,
  e: ts.Expression,
  out: Map<string, boolean>,
  depth = 0,
): void {
  const x = strip(e)
  if (depth > SCHEMA_DEPTH) return
  if (ts.isIdentifier(x)) {
    const hit = constInit(g, file, x.text)
    if (hit) schemaFields(g, hit.file, hit.init, out, depth + 1)
    return
  }
  if (!ts.isCallExpression(x) || !ts.isPropertyAccessExpression(x.expression)) return
  const member = x.expression.name.text
  const obj = x.arguments[0] && strip(x.arguments[0])
  if ((OBJECT_SCHEMA_CALLS.has(member) || member === 'extend') && obj) {
    if (ts.isObjectLiteralExpression(obj))
      for (const p of obj.properties) {
        const key = p.name?.getText(obj.getSourceFile()).replace(/['"]/g, '')
        if (key)
          out.set(
            key,
            (out.get(key) ?? false) || (ts.isPropertyAssignment(p) && fileTyped(p.initializer)),
          )
      }
  }
  if (!OBJECT_SCHEMA_CALLS.has(member))
    schemaFields(g, file, x.expression.expression, out, depth + 1)
}

function fileTyped(e: ts.Node): boolean {
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const m = n.expression.name.text
      const a0 = n.arguments[0]
      hit =
        m === 'file' ||
        (m === 'instanceof' && !!a0 && ts.isIdentifier(a0) && FILE_CTORS.has(a0.text))
    }
    if (!hit) ts.forEachChild(n, visit)
  }
  visit(e)
  return hit
}

/** Body target a handler reads: `c.req.valid('form' | 'json')`, `c.req.parseBody()` / `formData()`, `req.json()`. */
function handlerBodyTarget(fn: ts.FunctionLikeDeclaration): string | undefined {
  let target: string | undefined
  const visit = (n: ts.Node): void => {
    if (target) return
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const m = n.expression.name.text
      const a0 = n.arguments[0]
      const recv = n.expression.expression.getText(n.getSourceFile()).toLowerCase()
      if (
        m === 'valid' &&
        a0 &&
        ts.isStringLiteralLike(a0) &&
        (a0.text === 'form' || a0.text === 'json')
      )
        target = a0.text
      else if (m === 'parseBody' || (m === 'formData' && recv.endsWith('req'))) target = 'form'
      else if (m === 'json' && (recv.endsWith('req') || recv.endsWith('request'))) target = 'json'
    }
    if (!target) ts.forEachChild(n, visit)
  }
  if (fn.body) visit(fn.body)
  return target
}

/**
 * Request shape of a route registration: validator middleware targets + schema fields (`sValidator('form', Schema)`,
 * `zValidator(...)`, `validator(...)`), upload middleware file fields (`upload.single('file')`), the handler's own body
 * reader, and whether CSRF middleware in the chain requires a same-origin `Origin` header. Syntax-only; a schema that
 * does not resolve (same file or relative import) contributes no fields.
 */
export function extractRequestShapeHints(
  g: cg.SinkCallGraph,
  rec: RouteGuardIRRecord,
): RequestShapeHints {
  const sf = g.sourceFile(rec.sourceFile)
  const at = sf && anchorValue(sf, rec.line)
  const call = at && strip(at.value)
  const fields = new Map<string, boolean>()
  let target: string | undefined
  for (const a of sf && call && ts.isCallExpression(call)
    ? call.arguments.slice(1, -1).map(strip)
    : []) {
    if (!ts.isCallExpression(a)) continue
    const args = a.arguments.map(strip)
    const lit = args.find(ts.isStringLiteralLike)
    const member = ts.isPropertyAccessExpression(a.expression) ? a.expression.name.text : ''
    if (
      (member === 'single' || member === 'array') &&
      lit &&
      moduleIn(labelModule(sf!, a.expression.getText(sf)), UPLOAD_MODULES)
    ) {
      fields.set(lit.text, true)
      target ??= 'form'
      continue
    }
    const schema = args.find(
      x => x !== lit && (refText(x, sf!) !== undefined || ts.isCallExpression(x)),
    )
    if (!lit || !schema) continue
    target ??= lit.text === 'form' || lit.text === 'json' ? lit.text : undefined
    if (lit.text === 'form' || lit.text === 'json') schemaFields(g, rec.sourceFile, schema, fields)
  }
  const fn = resolveEntryHandler(g, rec.sourceFile, rec.line)
  target ??= fn.kind === 'handler' ? handlerBodyTarget(fn.node) : undefined
  const origins = rec.guardOrigins?.length === rec.guardChain.length ? rec.guardOrigins : undefined
  const requiresSameOriginHeader = rec.guardChain.some((l, i) => {
    const file = g.sourceFile(origins?.[i]?.file ?? rec.sourceFile)
    return file !== undefined && moduleIn(labelModule(file, l), CSRF_MODULES)
  })
  const fileFields = [...fields].filter(([, f]) => f).map(([k]) => k)
  const contentType =
    target === 'form' || fileFields.length > 0
      ? 'multipart/form-data'
      : target === 'json'
        ? 'application/json'
        : undefined
  const plain = [...fields].filter(([, f]) => !f).map(([k]) => k)
  const parts = [
    contentType,
    fileFields.length > 0 ? `file field(s): ${fileFields.join(', ')}` : '',
    plain.length > 0 ? `field(s): ${plain.join(', ')}` : '',
    requiresSameOriginHeader ? 'include Origin: <origin:0> (CSRF middleware)' : '',
  ].filter(Boolean)
  return {
    ...(contentType ? { contentType } : {}),
    fields: [...fields.keys()],
    fileFields,
    requiresSameOriginHeader,
    ...(parts.length > 0 ? { hint: parts.join('; ') } : {}),
  }
}
