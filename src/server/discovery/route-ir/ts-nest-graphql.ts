/**
 * Syntax-only GraphQL + NestJS fact extraction for `ts-extractors.ts` (Council 34, Wave 0-B).
 *
 *   - GraphQL resolver maps (`{ Query: {...}, Mutation: {...} }`) and Pothos root fields;
 *   - NestJS `@Controller` + verb decorators, and GraphQL resolver classes. A class is a resolver when it carries
 *     `@Resolver(...)` OR any of its methods carries a root-operation decorator (`@Query` / `@Mutation` /
 *     `@Subscription`), so composed class decorators (`applyDecorators(Resolver(), ...)` re-exported under a
 *     workspace name) are not silently dropped. Class- and method-level `@UseGuards(...)` labels are kept as written.
 */
import ts from 'typescript'
import type { PathPiece } from './import-graph.ts'
import { joinRoutePath } from './import-graph.ts'
import type { LocalRecord, OpType } from './ts-extractors.ts'
import type { RouteIRParamLocation, RouteIRParamSlot } from './types.ts'

/** The `FileWalker` surface the GraphQL / NestJS extractors read and write. */
export interface GraphqlWalkerPort {
  readonly facts: { readonly local: LocalRecord[] }
  line(n: ts.Node): number
  label(e: ts.Expression, keepArgs?: boolean): string
  path(e: ts.Expression | undefined): PathPiece | null
  flatten(args: readonly ts.Expression[]): ts.Expression[]
  slots(fn: ts.Node | undefined): RouteIRParamSlot[]
}

const opMap = (q: string, m: string, s: string): ReadonlyMap<string, OpType> =>
  new Map([
    [q, 'QUERY'],
    [m, 'MUTATION'],
    [s, 'SUBSCRIPTION'],
  ])
export const GQL_ROOTS = opMap('Query', 'Mutation', 'Subscription')
const NEST_VERBS: ReadonlyMap<string, string> = new Map([
  ['Get', 'GET'],
  ['Post', 'POST'],
  ['Put', 'PUT'],
  ['Patch', 'PATCH'],
  ['Delete', 'DELETE'],
  ['Head', 'HEAD'],
  ['Options', 'OPTIONS'],
  ['All', 'ALL'],
])
const POTHOS_SINGLE = opMap('queryField', 'mutationField', 'subscriptionField')
const POTHOS_MULTI = opMap('queryFields', 'mutationFields', 'subscriptionFields')
const POTHOS_TYPE = opMap('queryType', 'mutationType', 'subscriptionType')
/** NestJS input decorators (`@Args` = GraphQL arguments, carried in the request body). */
const NEST_PARAM_DECORATORS: ReadonlyMap<string, RouteIRParamLocation> = new Map([
  ['Param', 'path'],
  ['Query', 'query'],
  ['Body', 'body'],
  ['Args', 'body'],
])

export const propName = (n: ts.PropertyName | undefined): string | null =>
  !n
    ? null
    : ts.isIdentifier(n) ||
        ts.isStringLiteral(n) ||
        ts.isNumericLiteral(n) ||
        ts.isPrivateIdentifier(n)
      ? n.text
      : null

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

function gql(
  w: GraphqlWalkerPort,
  op: OpType,
  field: string,
  at: ts.Node,
  guards: readonly string[],
  fn?: ts.Node,
): void {
  w.facts.local.push({
    framework: 'graphql',
    protocol: 'graphql',
    method: op,
    path: `#gql:${field}`,
    line: w.line(at),
    guardChain: guards,
    slots: w.slots(fn),
    proven: true,
  })
}

/** Wrapper calls around a resolver (`requireX(resolver)`) and Pothos `authScopes` options, as written. */
function fieldGuards(v: ts.Node | undefined): string[] {
  const out: string[] = []
  let cur = v
  while (
    cur &&
    ts.isCallExpression(cur) &&
    ts.isIdentifier(cur.expression) &&
    cur.arguments.length > 0
  ) {
    out.push(cur.expression.text)
    cur = cur.arguments[cur.arguments.length - 1]
  }
  const scan = (n: ts.Node): void => {
    if (ts.isPropertyAssignment(n) && propName(n.name) === 'authScopes') out.push('authScopes')
    else ts.forEachChild(n, scan)
  }
  if (v) scan(v)
  return out
}

/** Root fields of one resolver-map root object (`Query: { users: ..., user(...) {...} }`). */
export function gqlObject(w: GraphqlWalkerPort, op: OpType, obj: ts.ObjectLiteralExpression): void {
  for (const p of obj.properties) {
    const key = propName(p.name)
    if (!key || ts.isSpreadAssignment(p)) continue
    const v = ts.isPropertyAssignment(p) ? p.initializer : undefined
    gql(w, op, key, p, fieldGuards(v), ts.isMethodDeclaration(p) ? p : v)
  }
}

/** Pothos `queryField('x', ...)` / `queryFields(t => ({...}))` / `queryType({ fields })` root fields. */
export function pothosCall(w: GraphqlWalkerPort, call: ts.CallExpression, name: string): void {
  const single = POTHOS_SINGLE.get(name)
  const a0 = call.arguments[0]
  if (single && a0 && ts.isStringLiteralLike(a0)) {
    gql(w, single, a0.text, call, fieldGuards(call.arguments[1]), call.arguments[1])
    return
  }
  const multi = POTHOS_MULTI.get(name)
  const typed = POTHOS_TYPE.get(name)
  const fieldsFn = multi
    ? a0
    : typed && a0 && ts.isObjectLiteralExpression(a0)
      ? a0.properties.find(
          (p): p is ts.PropertyAssignment =>
            ts.isPropertyAssignment(p) && propName(p.name) === 'fields',
        )?.initializer
      : undefined
  const obj = returnedObject(fieldsFn)
  if (obj) gqlObject(w, (multi ?? typed)!, obj)
}

interface Decorator {
  readonly name: string
  readonly args: readonly ts.Expression[]
}

/** `@Name(...)` / `@Name` / `@ns.Name(...)` decorators of `n` by their (last) identifier as written. */
function decorators(n: ts.Node): Decorator[] {
  if (!ts.canHaveDecorators(n)) return []
  return (ts.getDecorators(n) ?? []).flatMap((d): Decorator[] => {
    const e = d.expression
    const callee = ts.isCallExpression(e) ? e.expression : e
    const args = ts.isCallExpression(e) ? e.arguments : []
    if (ts.isIdentifier(callee)) return [{ name: callee.text, args }]
    return ts.isPropertyAccessExpression(callee) ? [{ name: callee.name.text, args }] : []
  })
}

function nestPrefix(w: GraphqlWalkerPort, arg: ts.Expression | undefined): PathPiece {
  if (arg && ts.isObjectLiteralExpression(arg)) {
    const p = arg.properties.find(
      (x): x is ts.PropertyAssignment => ts.isPropertyAssignment(x) && propName(x.name) === 'path',
    )
    return p
      ? (w.path(p.initializer) ?? { text: '/:param', proven: false })
      : { text: '', proven: true }
  }
  return arg
    ? (w.path(w.flatten([arg])[0]) ?? { text: '/:param', proven: false })
    : { text: '', proven: true }
}

function nestParamSlots(m: ts.MethodDeclaration): RouteIRParamSlot[] {
  return m.parameters.flatMap(p =>
    decorators(p).flatMap(d => {
      const loc = NEST_PARAM_DECORATORS.get(d.name)
      const a = d.args[0]
      return loc && a && ts.isStringLiteralLike(a) ? [{ name: a.text, location: loc }] : []
    }),
  )
}

/** NestJS `@Controller` HTTP routes and GraphQL resolver-class root fields of one class declaration. */
export function nestClass(w: GraphqlWalkerPort, node: ts.ClassDeclaration): void {
  const decs = decorators(node)
  const ctl = decs.find(d => d.name === 'Controller')
  const methods = node.members.filter(ts.isMethodDeclaration).map(m => ({ m, decs: decorators(m) }))
  const rootOps = methods.some(x => x.decs.some(d => GQL_ROOTS.has(d.name)))
  const isResolver = decs.some(d => d.name === 'Resolver') || (!ctl && rootOps)
  if (!ctl && !isResolver) return
  const useGuards = (ds: readonly Decorator[]): string[] =>
    ds.filter(d => d.name === 'UseGuards').flatMap(d => d.args.map(a => w.label(a, true)))
  const classGuards = useGuards(decs)
  const prefix = ctl ? nestPrefix(w, ctl.args[0]) : { text: '', proven: true }
  for (const { m, decs: mdecs } of methods) {
    const guards = [...classGuards, ...useGuards(mdecs)]
    const methodName = propName(m.name) ?? 'anonymous'
    for (const d of mdecs) {
      const verb = ctl ? NEST_VERBS.get(d.name) : undefined
      const op = isResolver ? GQL_ROOTS.get(d.name) : undefined
      if (verb) {
        const sub = d.args[0]
          ? (w.path(d.args[0]) ?? { text: '/:param', proven: false })
          : { text: '', proven: true }
        w.facts.local.push({
          framework: 'nestjs',
          protocol: 'http',
          method: verb,
          path: joinRoutePath(prefix.text, sub.text),
          line: w.line(m),
          guardChain: guards,
          slots: nestParamSlots(m),
          proven: prefix.proven && sub.proven,
        })
      } else if (op) {
        const opts = d.args.find(ts.isObjectLiteralExpression)
        const named = opts?.properties.find(
          (p): p is ts.PropertyAssignment =>
            ts.isPropertyAssignment(p) && propName(p.name) === 'name',
        )
        const field =
          named && ts.isStringLiteralLike(named.initializer) ? named.initializer.text : methodName
        w.facts.local.push({
          framework: 'nestjs',
          protocol: 'graphql',
          method: op,
          path: `#gql:${field}`,
          line: w.line(m),
          guardChain: guards,
          slots: nestParamSlots(m),
          proven: true,
        })
      }
    }
  }
}
