/**
 * Sink-compiler source index anchored on route-IR entry files: the bounded repo walk plus every in-root entry file
 * (and its package) the walk's budget missed, with route-IR `sourceFile`s normalized to repo-relative POSIX paths.
 */
import ts from 'typescript'
import * as rsb from '../../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../../static-workspace-snapshot.ts'
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import { anchorRouteIrEntryFiles, repoRelSourcePath } from '../route-ir/walker.ts'
import * as dao from './data-access-obligations.ts'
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
  const budgets = rsb.resolveDataAccessObligationScanBudgets({})
  const walked = cg.walkRelRoots(input, budgets, dao.buildRepoSourceIndex)
  const routeIr = input.routeIr.map(r => ({
    ...r,
    sourceFile: repoRelSourcePath(input.repoDir, r.sourceFile),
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
const isFnLike = (n: ts.Node): n is ts.FunctionLikeDeclaration =>
  ts.isFunctionDeclaration(n) ||
  ts.isFunctionExpression(n) ||
  ts.isArrowFunction(n) ||
  ts.isMethodDeclaration(n)

function strip(e: ts.Expression): ts.Expression {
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
