/**
 * Static early-bypass evaluation for route middleware: a leading `if (<static request-path test>) return next()`
 * decided against a route's static path prefix (`NON_PAGE_RE.test(c.req.path)` on `/api/files/upload`). Pure AST +
 * literal evaluation; fail-closed on anything it cannot decide.
 */
import ts from 'typescript'
import { runUntrustedRegex } from '../../safe-regex.ts'

/** Module-level `const` initializer of a name visible to the middleware's file (undefined when unresolved). */
export type ConstResolver = (name: string) => ts.Expression | undefined

export function strip(e: ts.Expression): ts.Expression {
  let cur = e
  // Each step moves to a strict sub-expression, so AST depth bounds the loop.
  while (
    ts.isParenthesizedExpression(cur) ||
    ts.isAsExpression(cur) ||
    ts.isSatisfiesExpression(cur) ||
    ts.isNonNullExpression(cur) ||
    ts.isTypeAssertionExpression(cur)
  )
    cur = cur.expression
  return cur
}

/** Request-path aliases visible at a middleware's leading statements (`c.req.path`, `const { path } = c.req`). */
interface PathEnv {
  readonly ctx: string
  readonly req: Set<string>
  readonly path: Set<string>
  /** Every name the function binds (params + leading consts): these shadow module-level regex consts. */
  readonly declared: Set<string>
}
const isReqExpr = (e: ts.Expression, env: PathEnv): boolean => {
  const x = strip(e)
  if (ts.isIdentifier(x)) return env.req.has(x.text)
  if (!ts.isPropertyAccessExpression(x) || x.name.text !== 'req') return false
  const recv = strip(x.expression)
  return ts.isIdentifier(recv) && recv.text === env.ctx
}
const isPathExpr = (e: ts.Expression, env: PathEnv): boolean => {
  const x = strip(e)
  if (ts.isIdentifier(x)) return env.path.has(x.text)
  return ts.isPropertyAccessExpression(x) && x.name.text === 'path' && isReqExpr(x.expression, env)
}

/** No call / construction / await / assignment anywhere: evaluating it can never deny or mutate. */
function pureInit(e: ts.Node): boolean {
  if (ts.isCallExpression(e) || ts.isNewExpression(e) || ts.isAwaitExpression(e)) return false
  if (ts.isTaggedTemplateExpression(e) || ts.isYieldExpression(e) || ts.isDeleteExpression(e))
    return false
  if (ts.isPrefixUnaryExpression(e) || ts.isPostfixUnaryExpression(e)) return false
  const op = ts.isBinaryExpression(e) ? e.operatorToken.kind : undefined
  if (op !== undefined && op >= ts.SyntaxKind.FirstAssignment && op <= ts.SyntaxKind.LastAssignment)
    return false
  return ts.forEachChild(e, c => (pureInit(c) ? undefined : true)) === undefined
}

/** Bind a pure leading `const` statement into `env`; false (stop, fail-closed) on anything else. */
function bindLeadingConst(st: ts.VariableStatement, env: PathEnv): boolean {
  if (!(st.declarationList.flags & ts.NodeFlags.Const)) return false
  for (const d of st.declarationList.declarations) {
    if (!d.initializer || !pureInit(d.initializer)) return false
    const init = d.initializer
    if (ts.isIdentifier(d.name)) {
      env.declared.add(d.name.text)
      if (isPathExpr(init, env)) env.path.add(d.name.text)
      else if (isReqExpr(init, env)) env.req.add(d.name.text)
      continue
    }
    if (!ts.isObjectBindingPattern(d.name)) return false
    const x = strip(init)
    const fromCtx = ts.isIdentifier(x) && x.text === env.ctx
    for (const el of d.name.elements) {
      if (el.dotDotDotToken || !ts.isIdentifier(el.name)) return false
      const key = el.propertyName ? el.propertyName.getText() : el.name.text
      env.declared.add(el.name.text)
      if (el.initializer) continue
      if (key === 'path' && isReqExpr(init, env)) env.path.add(el.name.text)
      else if (key === 'req' && fromCtx) env.req.add(el.name.text)
    }
  }
  return true
}

/**
 * Decide a regex literal on a static path prefix: a match inside the prefix holds for every extension of it when the
 * pattern has no `$` or word-boundary assertion and no stateful `g` / `y` flag. Execution goes through the
 * ReDoS-validated {@link runUntrustedRegex} chokepoint (rejects lookarounds, backreferences, nested quantifiers and
 * long patterns). `false` (never claimed) whenever the literal is undecidable.
 */
function regexTakenOn(lit: ts.RegularExpressionLiteral, prefix: string): boolean {
  const cut = lit.text.lastIndexOf('/')
  const src = lit.text.slice(1, cut)
  const flags = lit.text.slice(cut + 1)
  if (/[gy]/.test(flags) || /\$|\\[bB]/.test(src)) return false
  const res = runUntrustedRegex(src, prefix, { flags })
  return res.ok && res.matched
}

/**
 * Static request-path test (`RE.test(path)`, `path.startsWith('lit')`, `||` of those) decided on `prefix`; `true` =
 * provably taken for every concrete path under the prefix, `false` = static but not proven, undefined = not static.
 */
function staticPathTest(
  e: ts.Expression,
  env: PathEnv,
  prefix: string,
  constOf: ConstResolver,
): boolean | undefined {
  const x = strip(e)
  if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.BarBarToken) {
    const l = staticPathTest(x.left, env, prefix, constOf)
    const r = staticPathTest(x.right, env, prefix, constOf)
    return l === undefined || r === undefined ? undefined : l || r
  }
  if (!ts.isCallExpression(x) || x.arguments.length !== 1) return undefined
  if (!ts.isPropertyAccessExpression(x.expression)) return undefined
  const recv = strip(x.expression.expression)
  const arg = x.arguments[0]!
  const method = x.expression.name.text
  if (method === 'startsWith')
    return isPathExpr(recv, env) && ts.isStringLiteralLike(arg)
      ? prefix.startsWith(arg.text)
      : undefined
  if (method !== 'test' || !isPathExpr(arg, env)) return undefined
  let lit: ts.Expression | undefined = recv
  if (ts.isIdentifier(recv)) lit = env.declared.has(recv.text) ? undefined : constOf(recv.text)
  if (!lit || !ts.isRegularExpressionLiteral(strip(lit))) return undefined
  return regexTakenOn(strip(lit) as ts.RegularExpressionLiteral, prefix)
}

/** `return next()` / `return await next()` (optionally the sole statement of a block). */
function returnsNext(s: ts.Statement, next: string): boolean {
  const r = ts.isBlock(s) && s.statements.length === 1 ? s.statements[0]! : s
  if (!ts.isReturnStatement(r) || !r.expression) return false
  let x = strip(r.expression)
  if (ts.isAwaitExpression(x)) x = strip(x.expression)
  return (
    ts.isCallExpression(x) &&
    x.arguments.length === 0 &&
    ts.isIdentifier(x.expression) &&
    x.expression.text === next
  )
}

/**
 * Static early bypass: among `fn`'s leading statements (pure `const`s and `if (<static path test>) return next()`),
 * one whose test is provably taken for every concrete path under `template`'s static prefix. The middleware then
 * hands the request on before running anything else. Fail-closed on any other leading statement, a negated or
 * runtime condition, an `else`, or a branch that returns anything but `next()`.
 */
export function staticEarlyBypass(
  fn: ts.FunctionLikeDeclaration,
  template: string,
  constOf: ConstResolver,
): boolean {
  const [p0, p1] = fn.parameters
  if (!fn.body || !ts.isBlock(fn.body) || !p0 || !p1) return false
  if (!ts.isIdentifier(p0.name) || !ts.isIdentifier(p1.name)) return false
  const next = p1.name.text
  const ctx = p0.name.text
  const env: PathEnv = { ctx, req: new Set(), path: new Set(), declared: new Set([ctx, next]) }
  const dyn = template.search(/[:*{([?]/)
  const prefix = dyn < 0 ? template : template.slice(0, dyn)
  for (const st of fn.body.statements) {
    if (ts.isVariableStatement(st)) {
      if (!bindLeadingConst(st, env)) return false
      continue
    }
    if (!ts.isIfStatement(st) || st.elseStatement || !returnsNext(st.thenStatement, next))
      return false
    const taken = staticPathTest(st.expression, env, prefix, constOf)
    if (taken === undefined) return false
    if (taken) return true
  }
  return false
}
