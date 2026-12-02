/**
 * V9-A2 white-box auth-guard asymmetry X-ray. Parses a repo into the typed route/guard/secret IR (TS/JS via
 * the compiler AST below, Python/Go/Ruby via `auth-xray-parsers.ts`), then derives peer-majority auth-guard
 * asymmetries (missing / weaker-sibling / skipped guards per service + method family), cross-service
 * secret/header/token producer -> consumer edges, guard-consistency metrics and a compact (< 2KB) brief.
 * Structural and deterministic: no network, no code execution, no secret values captured.
 */
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript'
import { isReadOnlyPublicMetadataRoute, resolveMountPrefixesAndLivePaths } from './auth-xray-mounts.ts'
import { detectRepoLayout, isLowSignalDirName, multiRepoWalkBudget, pathPriorityScore, repoForRelPath, type RepoLayout } from './multirepo-layout.ts'
import {
  addRoute, guardEvalRank, guardSatisfies, headerId, inferLanguageFromPath, isAuthnLineage, isWeakerSibling, makeGuard,
  memoGuards, newParseResult, normalizePath, parseLineSource, pushSecret, regexToPath, secretCore, toMethod,
} from './auth-xray-parsers.ts'
import type {
  ExtractedGuard, ExtractedRoute, FileParseResult, GuardKind, GuardSource, HttpMethod, MethodFamily, RouteCond,
  RepoServiceScope, SecretEdgeDirection, SecretEdgeKind, SecretHeaderOccurrence, SupportedLanguage,
} from './auth-xray-parsers.ts'

export type {
  ExtractedGuard, ExtractedRoute, FileParseResult, GuardKind, GuardSource, HttpMethod, MethodFamily,
  SecretEdgeDirection, SecretEdgeKind, SecretHeaderOccurrence, SupportedLanguage,
} from './auth-xray-parsers.ts'

export interface AuthXRayOptions {
  maxFiles?: number; maxFileBytes?: number; minPeerCount?: number; majorityThreshold?: number
  excludeDirs?: readonly string[]; knownLivePaths?: readonly string[]
}

export type AsymmetryKind = 'missing_guard' | 'weaker_sibling_guard' | 'skipped_guard'

export interface AuthGuardAsymmetryFinding {
  id: string; kind: AsymmetryKind; severity: 'high' | 'medium'
  service: string; file: string; line: number; language: SupportedLanguage
  method: HttpMethod; methodFamily: MethodFamily; path: string
  expectedGuard: string; expectedGuardKind: GuardKind; observedGuards: string[]; weakerGuard?: string
  peerEnforcedCount: number; peerTotalCount: number; peerCoverageRatio: number; peerExamples: string[]
}

export interface SecretEdgeEndpoint { service: string; file: string; line: number; contextSnippet: string }

export interface CrossServiceSecretEdge {
  id: string; kind: SecretEdgeKind; identifier: string; displayName: string
  producers: SecretEdgeEndpoint[]; consumers: SecretEdgeEndpoint[]; services: string[]; files: string[]
  crossService: boolean; hasProducerAndConsumer: boolean
}

export interface AuthXRayServiceSummary {
  name: string; languages: SupportedLanguage[]; files: number; routes: number; protectedRoutes: number; publicRoutes: number
}

export interface AuthXRaySummary {
  filesScanned: number; languages: SupportedLanguage[]; servicesDetected: number
  totalRoutes: number; protectedRoutes: number; publicRoutes: number
  asymmetryCount: number; highSeverityAsymmetryCount: number; crossServiceEdgeCount: number; guardConsistencyRatio: number
  /** Unreadable directories (recorded, never silently dropped) and whether the walk stopped at `maxFiles`. */
  unreadableEntries: number; truncated: boolean
  durationMs: number
}

export interface AuthXRayReport {
  version: 1; repoDir: string; summary: AuthXRaySummary; services: AuthXRayServiceSummary[]
  routes: ExtractedRoute[]; asymmetries: AuthGuardAsymmetryFinding[]; secretEdges: CrossServiceSecretEdge[]
}

// ---- TypeScript / JavaScript front-end (compiler AST) -----------------------------------------

interface TsCtx { sf: ts.SourceFile; fns: Map<string, ts.Node>; memo: Map<string, ExtractedGuard[]>; res: FileParseResult; routeReceivers?: Map<string, string> }
interface Scope { guards: ExtractedGuard[]; vars: Map<string, RouteCond>; method?: HttpMethod }

const ROUTE_VERBS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'options', 'head', 'all'])
const CLIENT_RECEIVER = /^(?:axios|client|https?|fetch|request|got|ky|superagent|agent|\$http|supertest)$/i
const PATHISH = /^(?:path|pathname|url|uri|route|reqPath|urlPath|requestPath|routePath)$/i
const METHODISH = /^(?:method|verb|httpMethod|reqMethod|requestMethod)$/i
const ROUTE_CALLEE = /match|route|exec|test|pattern|path/i
const MW_KEYS: ReadonlySet<string> = new Set(['prehandler', 'onrequest', 'prevalidation', 'middleware', 'middlewares', 'guards', 'guard', 'before', 'beforehandle'])
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken])

/** Declaration/type positions whose identifiers are plumbing, not secret producers/consumers. */
const NON_VALUE_PARENT: ReadonlyArray<(n: ts.Node) => boolean> = [
  ts.isPropertySignature, ts.isParameter, ts.isImportSpecifier, ts.isImportClause, ts.isExportSpecifier,
  ts.isTypeReferenceNode, ts.isInterfaceDeclaration, ts.isTypeAliasDeclaration,
]

const lineOf = (sf: ts.SourceFile, n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
const stmtsOf = (s: ts.Statement): readonly ts.Statement[] => (ts.isBlock(s) ? s.statements : [s])

const calleeName = (e: ts.Expression): string | undefined => (ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : undefined)

function nameOf(e: ts.Expression): string {
  if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression)) return nameOf(e.expression.expression)
  if (ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e)) return nameOf(e.expression)
  return calleeName(e) ?? ''
}

function stringOf(n: ts.Node): string | undefined {
  if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) return n.text
  if (ts.isTemplateExpression(n)) return n.head.text + n.templateSpans.map(s => `{p}${s.literal.text}`).join('')
  return undefined
}

function pathLiteral(n: ts.Node, allowRoot: boolean): string | undefined {
  const s = stringOf(n)?.replace(/^\{p\}/, '')
  if (!s || !s.startsWith('/') || s.startsWith('//') || s.includes(' ') || (!allowRoot && s.length < 2)) return undefined
  return normalizePath(s)
}

function tsGuards(ctx: TsCtx, node: ts.Node, source: GuardSource, depth: number): ExtractedGuard[] {
  const out: ExtractedGuard[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const name = calleeName(n.expression)
      const g = name ? makeGuard(name, lineOf(ctx.sf, n), source) : undefined
      if (g) out.push(g)
      else if (name && depth < 2 && ctx.fns.has(name)) out.push(...tsHelperGuards(ctx, name, depth + 1))
    }
    ts.forEachChild(n, visit)
  }
  visit(node)
  return out
}

function tsHelperGuards(ctx: TsCtx, name: string, depth: number): ExtractedGuard[] {
  const body = ctx.fns.get(name)
  return memoGuards(ctx.memo, `${name}@${depth}`, () => (body ? tsGuards(ctx, body, 'handler_call', depth) : []))
}

function tsArgGuards(ctx: TsCtx, arg: ts.Expression, source: GuardSource): ExtractedGuard[] {
  if (ts.isArrayLiteralExpression(arg)) return arg.elements.flatMap(e => tsArgGuards(ctx, e, source))
  if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) return tsGuards(ctx, arg.body, source, 0)
  const name = ts.isCallExpression(arg) ? calleeName(arg.expression) : calleeName(arg)
  const g = name ? makeGuard(name, lineOf(ctx.sf, arg), source) : undefined
  if (g) return [g]
  if (ts.isCallExpression(arg)) return tsGuards(ctx, arg, source, 0)
  return name && ctx.fns.has(name) ? tsHelperGuards(ctx, name, 1) : []
}

function collectFns(sf: ts.SourceFile): Map<string, ts.Node> {
  const fns = new Map<string, ts.Node>()
  const visit = (n: ts.Node): void => {
    if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name && ts.isIdentifier(n.name) && n.body) fns.set(n.name.text, n.body)
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer
      && (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))) fns.set(n.name.text, n.initializer.body)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return fns
}

type UseMap = Map<string, Array<{ prefix: string; guards: ExtractedGuard[] }>>

function tsFrameworkCall(ctx: TsCtx, n: ts.CallExpression, uses: UseMap): void {
  const name = calleeName(n.expression)?.toLowerCase()
  if (!name) return
  const recv = ts.isPropertyAccessExpression(n.expression) ? n.expression.expression.getText(ctx.sf) : ''
  const args = n.arguments
  const first = args[0] ? stringOf(args[0]) : undefined
  if (name === 'use' || name === 'addhook') {
    if (name === 'addhook' && !(first && /^(?:onRequest|preHandler|preValidation)$/.test(first))) return
    const prefix = name === 'use' && first?.startsWith('/') ? normalizePath(first) : ''
    const guards = args.slice(first !== undefined ? 1 : 0).flatMap(a => tsArgGuards(ctx, a, 'middleware'))
    if (guards.length) uses.set(recv, [...(uses.get(recv) ?? []), { prefix, guards }])
    return
  }
  let method: HttpMethod | undefined
  let path: string | undefined
  let rest: readonly ts.Expression[] = []
  if (ROUTE_VERBS.has(name) && recv && !CLIENT_RECEIVER.test(recv) && args.length >= 2) {
    method = toMethod(name); path = pathLiteral(args[0]!, true); rest = args.slice(1)
  } else if (first && first === first.toUpperCase() && toMethod(first) && args.length >= 3
    && (ts.isExpressionStatement(n.parent) || ts.isArrayLiteralExpression(n.parent))) {
    method = toMethod(first); path = pathLiteral(args[1]!, true); rest = args.slice(2)
  }
  const handler = rest[rest.length - 1]
  if (!method || !path || !handler || ts.isObjectLiteralExpression(handler) || stringOf(handler) !== undefined) return
  const guards = [
    ...(uses.get(recv) ?? []).filter(u => path.startsWith(u.prefix)).flatMap(u => u.guards),
    ...rest.slice(0, -1).flatMap(a => tsArgGuards(ctx, a, 'middleware')),
    ...tsArgGuards(ctx, handler, 'handler_call'),
  ]
  const handlerName = calleeName(handler)
  const added = addRoute(ctx.res, lineOf(ctx.sf, n), method, path, guards, handlerName ? { handlerName } : {})
  if (added && recv && ctx.routeReceivers) ctx.routeReceivers.set(added.id, recv)
}

function tsRouteObject(ctx: TsCtx, n: ts.ObjectLiteralExpression): void {
  const props = new Map<string, ts.Expression>()
  for (const p of n.properties) {
    if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) props.set(p.name.text.toLowerCase(), p.initializer)
    else if (ts.isShorthandPropertyAssignment(p)) props.set(p.name.text.toLowerCase(), p.name)
  }
  const mExpr = props.get('method') ?? props.get('methods')
  const pExpr = props.get('path') ?? props.get('url') ?? props.get('route') ?? props.get('pattern')
  const path = pExpr ? pathLiteral(pExpr, true) : undefined
  if (!mExpr || !path) return
  const guards: ExtractedGuard[] = []
  let publicHint = false
  for (const [key, expr] of props) {
    const on = expr.kind === ts.SyntaxKind.TrueKeyword
    if (MW_KEYS.has(key) || key === 'handler') { guards.push(...tsArgGuards(ctx, expr, key === 'handler' ? 'handler_call' : 'middleware')); continue }
    if (!on && expr.kind !== ts.SyntaxKind.FalseKeyword) continue
    publicHint ||= on ? /^(?:public|anonymous|skipauth)$/.test(key) : /^(?:auth|authrequired|requireauth)$/.test(key)
    const g = on ? makeGuard(key, lineOf(ctx.sf, expr), 'middleware') : undefined
    if (g) guards.push(g)
  }
  const raw = ts.isArrayLiteralExpression(mExpr) ? mExpr.elements.map(e => stringOf(e) ?? '') : [stringOf(mExpr) ?? '']
  for (const m of raw.map(toMethod)) if (m) addRoute(ctx.res, lineOf(ctx.sf, n), m, path, guards, publicHint ? { publicHint } : {})
}

function condCall(n: ts.CallExpression, init: boolean, out: RouteCond): void {
  const name = calleeName(n.expression) ?? ''
  const recv = ts.isPropertyAccessExpression(n.expression) ? n.expression.expression : undefined
  const arg0 = n.arguments[0]
  const pushRe = (text: string): void => {
    const p = regexToPath(text.slice(1, text.lastIndexOf('/')))
    if (p) out.paths.push(p)
  }
  if (recv && name === 'startsWith' && PATHISH.test(nameOf(recv))) {
    const s = arg0 ? stringOf(arg0) : undefined
    if (s?.startsWith('/') && s.length > 1) out.paths.push(normalizePath(`${s}*`))
    return
  }
  if (recv && (name === 'test' || name === 'exec') && ts.isRegularExpressionLiteral(recv)) return pushRe(recv.text)
  if (name === 'match' && arg0 && ts.isRegularExpressionLiteral(arg0)) return pushRe(arg0.text)
  if ((init && !ROUTE_CALLEE.test(name)) || makeGuard(name, 0, 'handler_call')) return
  let path: string | undefined
  const methods: HttpMethod[] = []
  const scan = (a: ts.Node, depth: number): void => {
    if (path || depth > 3 || ts.isFunctionLike(a)) return
    const s = stringOf(a)
    if (s !== undefined) {
      const m = s === s.toUpperCase() ? toMethod(s) : undefined
      if (m) methods.push(m)
      else path = pathLiteral(a, false)
      return
    }
    ts.forEachChild(a, c => scan(c, depth + 1))
  }
  n.arguments.forEach(a => scan(a, 0))
  if (path) out.paths.push(path), out.methods.push(...methods)
}

function analyzeRouteCond(e: ts.Node, vars: ReadonlyMap<string, RouteCond>, init: boolean): RouteCond {
  const out: RouteCond = { paths: [], methods: [] }
  const visit = (n: ts.Node): void => {
    if (ts.isParenthesizedExpression(n) || ts.isAwaitExpression(n) || ts.isNonNullExpression(n)) return visit(n.expression)
    if (ts.isConditionalExpression(n)) return (visit(n.whenTrue), visit(n.whenFalse))
    if (ts.isIdentifier(n)) {
      const v = vars.get(n.text)
      if (v) out.paths.push(...v.paths), out.methods.push(...v.methods)
      return
    }
    if (ts.isCallExpression(n)) return condCall(n, init, out)
    if (!ts.isBinaryExpression(n)) return
    const op = n.operatorToken.kind
    if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken
      || op === ts.SyntaxKind.QuestionQuestionToken) return (visit(n.left), visit(n.right))
    if (op !== ts.SyntaxKind.EqualsEqualsEqualsToken && op !== ts.SyntaxKind.EqualsEqualsToken) return
    for (const [a, b] of [[n.left, n.right], [n.right, n.left]] as const) {
      const lit = stringOf(b)
      if (lit === undefined) continue
      const m = lit === lit.toUpperCase() ? toMethod(lit) : undefined
      if (m && METHODISH.test(nameOf(a))) out.methods.push(m)
      const p = !m && PATHISH.test(nameOf(a)) ? pathLiteral(b, true) : undefined
      if (p) out.paths.push(p)
    }
  }
  visit(e)
  return out
}

function tsDispatch(ctx: TsCtx, stmts: readonly ts.Statement[], scope: Scope): number {
  const pre = [...scope.guards]
  const vars = new Map(scope.vars)
  let emitted = 0
  for (const st of stmts) {
    const local: Scope = { guards: pre, vars, ...(scope.method ? { method: scope.method } : {}) }
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        if (!d.initializer) continue
        const c = analyzeRouteCond(d.initializer, vars, true)
        if (c.paths.length && ts.isIdentifier(d.name)) vars.set(d.name.text, c)
        else pre.push(...tsGuards(ctx, d.initializer, 'handler_call', 0))
      }
    } else if (ts.isIfStatement(st)) emitted += tsIf(ctx, st, local, pre)
    else if (ts.isSwitchStatement(st)) emitted += tsSwitch(ctx, st, local)
    else if (ts.isTryStatement(st)) emitted += tsDispatch(ctx, st.tryBlock.statements, local)
    else if (ts.isExpressionStatement(st)) pre.push(...tsGuards(ctx, st, 'handler_call', 0))
  }
  return emitted
}

function tsIf(ctx: TsCtx, st: ts.IfStatement, scope: Scope, pre: ExtractedGuard[]): number {
  const cond = analyzeRouteCond(st.expression, scope.vars, false)
  let emitted = 0
  if (cond.paths.length) emitted += tsPathBlock(ctx, st, cond, scope)
  else {
    const condGuards = tsGuards(ctx, st.expression, 'handler_call', 0)
    const method = cond.methods[0] ?? scope.method
    emitted += tsDispatch(ctx, stmtsOf(st.thenStatement), { guards: [...scope.guards, ...condGuards], vars: scope.vars, ...(method ? { method } : {}) })
    if (!cond.methods.length) pre.push(...condGuards)
  }
  if (st.elseStatement) emitted += tsDispatch(ctx, stmtsOf(st.elseStatement), scope)
  return emitted
}

/** A path block either prefix-dispatches to nested routes, splits by nested method checks, or is one route. */
function tsPathBlock(ctx: TsCtx, st: ts.IfStatement, cond: RouteCond, scope: Scope): number {
  const body = stmtsOf(st.thenStatement)
  const method = cond.methods[0] ?? scope.method
  const nested = tsDispatch(ctx, body, { guards: scope.guards, vars: scope.vars, ...(method ? { method } : {}) })
  if (nested > 0) return nested
  const line = lineOf(ctx.sf, st)
  const methodIfs = new Map<ts.Statement, HttpMethod[]>()
  for (const s of cond.methods.length ? [] : body) {
    const c = ts.isIfStatement(s) ? analyzeRouteCond(s.expression, scope.vars, false) : undefined
    if (c?.methods.length && !c.paths.length) methodIfs.set(s, c.methods)
  }
  let count = 0
  if (!methodIfs.size) {
    const guards = [...scope.guards, ...tsGuards(ctx, st.thenStatement, 'handler_call', 0)]
    for (const p of cond.paths) for (const m of cond.methods.length ? cond.methods : [method ?? 'ALL']) addRoute(ctx.res, line, m, p, guards), count++
    return count
  }
  const shared: ExtractedGuard[] = []
  for (const s of body) {
    const ms = methodIfs.get(s)
    if (!ms || !ts.isIfStatement(s)) { shared.push(...tsGuards(ctx, s, 'handler_call', 0)); continue }
    const guards = [...scope.guards, ...shared, ...tsGuards(ctx, s.thenStatement, 'handler_call', 0)]
    for (const m of ms) for (const p of cond.paths) addRoute(ctx.res, lineOf(ctx.sf, s), m, p, guards), count++
  }
  const residual = body.length - 1 > Math.max(...[...methodIfs.keys()].map(k => body.indexOf(k)))
  if (residual) for (const p of cond.paths) addRoute(ctx.res, line, 'ALL', p, [...scope.guards, ...shared]), count++
  return count
}

function tsSwitch(ctx: TsCtx, st: ts.SwitchStatement, scope: Scope): number {
  const pathSwitch = PATHISH.test(nameOf(st.expression))
  let pending: RouteCond = { paths: [], methods: [] }
  let count = 0
  for (const clause of st.caseBlock.clauses) {
    if (!ts.isCaseClause(clause)) { pending = { paths: [], methods: [] }; continue }
    const lit = pathSwitch ? pathLiteral(clause.expression, true) : undefined
    const cond = lit ? { paths: [lit], methods: [] } : analyzeRouteCond(clause.expression, scope.vars, false)
    pending = { paths: [...pending.paths, ...cond.paths], methods: [...pending.methods, ...cond.methods] }
    if (!clause.statements.length) continue
    const guards = [...scope.guards, ...clause.statements.flatMap(s => tsGuards(ctx, s, 'handler_call', 0))]
    for (const p of pending.paths) addRoute(ctx.res, lineOf(ctx.sf, clause), pending.methods[0] ?? scope.method ?? 'ALL', p, guards), count++
    pending = { paths: [], methods: [] }
  }
  return count
}

function tsHeaderDirection(n: ts.Node): SecretEdgeDirection {
  const p = n.parent
  if (ts.isPropertyAssignment(p) && p.name === n) return 'producer'
  if (ts.isElementAccessExpression(p)) {
    const gp = p.parent
    return ts.isBinaryExpression(gp) && gp.left === p && gp.operatorToken.kind === ts.SyntaxKind.EqualsToken ? 'producer' : 'consumer'
  }
  if (!ts.isCallExpression(p)) return 'consumer'
  const name = (calleeName(p.expression) ?? '').toLowerCase()
  if (/^(?:setheader|set|append|writehead|setrequestheader|add)$/.test(name)) return 'producer'
  return name === 'header' && p.arguments.indexOf(n as ts.Expression) < p.arguments.length - 1 ? 'producer' : 'consumer'
}

function tsSecretDirection(n: ts.Node): SecretEdgeDirection {
  let cur: ts.Node = n
  for (let i = 0; i < 6 && cur.parent; i++) {
    const p: ts.Node = cur.parent
    if (ts.isBinaryExpression(p)) {
      if (EQUALITY.has(p.operatorToken.kind)) return 'consumer'
      if (p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.left === cur) return 'producer'
    }
    if (ts.isCallExpression(p)) {
      const name = calleeName(p.expression) ?? ''
      if (/verify|compare|equal|check|validate|authori|authentic|assert|match/i.test(name)) return 'consumer'
      if (/hmac|sign|mint|issue|create|generate|encode|fetch|request|send|^set|append|post|put|emit/i.test(name)) return 'producer'
    }
    if ((ts.isPropertyAssignment(p) || ts.isVariableDeclaration(p) || ts.isFunctionDeclaration(p)) && p.name === cur) return 'producer'
    if (ts.isFunctionLike(p) || ts.isBlock(p)) break
    cur = p
  }
  return 'consumer'
}

function tsSecrets(ctx: TsCtx, text: readonly string[]): void {
  const visit = (n: ts.Node): void => {
    const push = (kind: SecretEdgeKind, id: string, dir: SecretEdgeDirection): void => {
      const line = lineOf(ctx.sf, n)
      pushSecret(ctx.res, kind, id, (n as ts.StringLiteral | ts.Identifier).text, dir, line, text[line - 1] ?? '')
    }
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
      const h = headerId(n.text)
      const s = /^[A-Z][A-Z0-9_]+$/.test(n.text) ? secretCore(n.text) : undefined
      if (h) push('custom_header', h, tsHeaderDirection(n))
      if (s) push(s.kind, s.core, tsSecretDirection(n))
    } else if (ts.isIdentifier(n) && !NON_VALUE_PARENT.some(is => is(n.parent))) {
      const s = secretCore(n.text)
      if (s) push(s.kind, s.core, tsSecretDirection(n))
    }
    ts.forEachChild(n, visit)
  }
  visit(ctx.sf)
}

function parseTypeScriptSource(res: FileParseResult, content: string, routeReceivers?: Map<string, string>): void {
  const kind = res.file.endsWith('x') ? (res.language === 'typescript' ? ts.ScriptKind.TSX : ts.ScriptKind.JSX)
    : res.language === 'typescript' ? ts.ScriptKind.TS : ts.ScriptKind.JS
  const sf = ts.createSourceFile(res.file, content, ts.ScriptTarget.Latest, true, kind)
  const ctx: TsCtx = { sf, fns: collectFns(sf), memo: new Map(), res, ...(routeReceivers ? { routeReceivers } : {}) }
  const uses: UseMap = new Map()
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) tsFrameworkCall(ctx, n, uses)
    else if (ts.isObjectLiteralExpression(n)) tsRouteObject(ctx, n)
    if (ts.isFunctionLike(n) && 'body' in n && n.body && ts.isBlock(n.body)) tsDispatch(ctx, n.body.statements, { guards: [], vars: new Map() })
    ts.forEachChild(n, visit)
  }
  visit(sf)
  tsSecrets(ctx, content.split('\n'))
}

function parseSourceFile(relPath: string, content: string, routeReceivers?: Map<string, string>, scope?: RepoServiceScope): FileParseResult | undefined {
  const res = newParseResult(relPath, scope)
  if (!res) return undefined
  if (res.language === 'typescript' || res.language === 'javascript') parseTypeScriptSource(res, content, routeReceivers)
  else parseLineSource(res, content, routeReceivers)
  return res
}

// ---- Repo walk + asymmetry / edge analysis -----------------------------------------------------

const DEFAULT_EXCLUDE_DIRS: readonly string[] = [
  'node_modules', '.git', 'dist', 'build', '.next', '.output', 'coverage', 'vendor', 'target', '__pycache__', '.venv',
  'venv', 'tests', '__tests__', 'test', 'spec', 'truth', 'solvers', 'harness', 'fixtures',
]
const SKIP_FILE = /(?:\.test|\.spec|_test|_spec)\.[a-z]+$|^test_[^/]*\.py$|^conftest\.py$/i
const WRITE_CRITICAL: ReadonlySet<GuardKind> = new Set<GuardKind>(['session', 'admin', 'tenant', 'hmac_signature'])
const KIND_ORDER: Readonly<Record<SecretEdgeKind, number>> = { custom_header: 0, hmac_secret: 1, service_token: 2 }


interface ResolvedOptions { maxFiles: number; maxFileBytes: number; minPeerCount: number; majorityThreshold: number; exclude: ReadonlySet<string> }

interface WalkResult { files: Array<{ rel: string; content: string }>; unreadable: string[]; truncated: boolean }

/**
 * Bounded DFS from `startRel`: collects up to `scanCap` candidate paths (stat only), keeps the `cap`
 * highest path-priority files in walk order, then reads them. `deferLowSignal` walks asset/docs/template
 * dirs last. Single-repo walks use `cap === scanCap` with no deferral (plain first-N DFS order).
 */
function walkTree(
  repoDir: string, startRel: string, opts: ResolvedOptions, cap: number, scanCap: number,
  skipRel: ReadonlySet<string>, deferLowSignal: boolean, unreadable: string[],
): { files: Array<{ rel: string; content: string }>; truncated: boolean } {
  const candidates: string[] = []
  const stack: string[] = [startRel], deferred: string[] = []
  while ((stack.length || deferred.length) && candidates.length < scanCap) {
    const relDir = stack.length ? stack.pop() ?? '' : deferred.pop() ?? ''
    let entries: string[] = []
    try { entries = readdirSync(join(repoDir, relDir)).sort() } catch (err) {
      unreadable.push(`${relDir || '.'}: ${err instanceof Error ? err.message : String(err)}`)
    }
    const dirs: string[] = []
    for (const name of entries) {
      if (candidates.length >= scanCap) break
      const rel = relDir ? `${relDir}/${name}` : name
      const st = lstatSync(join(repoDir, rel), { throwIfNoEntry: false })
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        if (opts.exclude.has(name) || name.startsWith('.') || skipRel.has(rel)) continue
        if (deferLowSignal && isLowSignalDirName(name)) deferred.push(rel)
        else dirs.push(rel)
      } else if (st.isFile() && st.size <= opts.maxFileBytes && !SKIP_FILE.test(name) && inferLanguageFromPath(name)) {
        candidates.push(rel)
      }
    }
    stack.push(...dirs.reverse())
  }
  let selected = candidates
  if (candidates.length > cap) {
    const keep = new Set(candidates.map((rel, idx) => ({ rel, idx, score: pathPriorityScore(rel) }))
      .sort((a, b) => b.score - a.score || a.idx - b.idx).slice(0, cap).map(c => c.rel))
    selected = candidates.filter(rel => keep.has(rel))
  }
  const files: Array<{ rel: string; content: string }> = []
  for (const rel of selected) {
    try { files.push({ rel, content: readFileSync(join(repoDir, rel), 'utf8') }) } catch (err) {
      unreadable.push(`${rel}: ${err instanceof Error ? err.message : String(err)}`)
    }
  }
  return { files, truncated: candidates.length >= scanCap || candidates.length > cap }
}

/**
 * Walk the repo. Multi-repo `<owner>/<repo>` parents get a per-repo fair-share cap (scaled with repo count
 * inside a bounded workspace total; an explicit `maxFiles` stays the workspace total) so no repo starves
 * the rest, plus a bounded residual walk for loose directories outside any repo root.
 */
function walkRepo(repoDir: string, opts: ResolvedOptions, layout: RepoLayout, explicitMaxFiles?: number): WalkResult {
  const unreadable: string[] = []
  if (layout.kind !== 'repo_parent' || layout.repos.length === 0) {
    const walk = walkTree(repoDir, '', opts, opts.maxFiles, opts.maxFiles, new Set(), false, unreadable)
    return { files: walk.files, unreadable, truncated: walk.files.length >= opts.maxFiles }
  }
  const budget = multiRepoWalkBudget(layout.repos.length, explicitMaxFiles)
  const repoRoots = new Set(layout.repos.map(r => r.relRoot))
  const files: Array<{ rel: string; content: string }> = []
  let truncated = false
  for (const repo of layout.repos) {
    const remaining = budget.total - files.length
    if (remaining <= 0) { truncated = true; break }
    const cap = Math.min(budget.perRepo, remaining)
    const walk = walkTree(repoDir, repo.relRoot, opts, cap, Math.max(cap, budget.scanPerRepo), repoRoots, true, unreadable)
    files.push(...walk.files); truncated ||= walk.truncated
  }
  const residualCap = Math.min(budget.perRepo, budget.total - files.length)
  if (residualCap > 0) {
    const walk = walkTree(repoDir, '', opts, residualCap, Math.max(residualCap, budget.scanPerRepo), repoRoots, true, unreadable)
    files.push(...walk.files); truncated ||= walk.truncated
  }
  return { files, unreadable, truncated }
}

const normName = (s: string): string => s.replace(/[^A-Za-z0-9]/g, '').toLowerCase()
const isPredicate = (normalizedName: string): boolean => /^(?:is|has|can)[a-z]/.test(normalizedName)
const satisfies = (route: ExtractedRoute, kind: GuardKind): boolean => route.guards.some(g => guardSatisfies(g.kind, kind))
const signature = (r: ExtractedRoute): string => `${r.method} ${r.path} (${r.file}:${r.line})`

/** Most common peer guard for `kind` (exact-kind guards preferred over stronger satisfying ones). */
function mostCommonGuard(peers: readonly ExtractedRoute[], kind: GuardKind): { name: string; normalized: string; predicateOnly: boolean } {
  const counts = new Map<string, { name: string; score: number; predicate: boolean }>()
  for (const g of peers.flatMap(p => p.guards.filter(x => guardSatisfies(x.kind, kind)))) {
    const c = counts.get(g.normalizedName) ?? { name: g.name, score: 0, predicate: isPredicate(g.normalizedName) }
    counts.set(g.normalizedName, { ...c, score: c.score + (g.kind === kind ? 1000 : 1) })
  }
  const ranked = [...counts.entries()].sort((a, b) => b[1].score - a[1].score || a[0].localeCompare(b[0]))
  return { name: ranked[0]?.[1].name ?? kind, normalized: ranked[0]?.[0] ?? kind, predicateOnly: ranked.every(([, c]) => c.predicate) }
}

/** Evaluate one peer group: each guard kind enforced by a peer majority is checked against every candidate. */
function evaluateGroup(
  peers: readonly ExtractedRoute[], candidates: readonly ExtractedRoute[], opts: ResolvedOptions,
  found: Map<string, AuthGuardAsymmetryFinding>,
): void {
  const kinds = [...new Set(peers.flatMap(p => p.guards.map(g => g.kind)))].sort((a, b) => guardEvalRank(b) - guardEvalRank(a) || a.localeCompare(b))
  for (const kind of kinds) {
    const enforcing = peers.filter(p => satisfies(p, kind))
    const ratio = enforcing.length / peers.length
    if (ratio < opts.majorityThreshold || enforcing.length === peers.length) continue
    const expected = mostCommonGuard(enforcing, kind)
    for (const route of candidates) {
      const lineageKey = `${route.id}|${isAuthnLineage(kind) ? 'authn' : kind}`
      if (satisfies(route, kind) || found.has(lineageKey)) continue
      const skipped = route.skippedGuards.find(s => normName(s) === expected.normalized)
      const weaker = route.guards.find(g => isWeakerSibling(g.kind, kind))
      const findingKind: AsymmetryKind = skipped ? 'skipped_guard' : weaker ? 'weaker_sibling_guard' : 'missing_guard'
      const publicMetaRead = !skipped && isReadOnlyPublicMetadataRoute(route)
      const high = !publicMetaRead && (!!skipped || ((ratio >= 0.75 || (route.methodFamily === 'write' && WRITE_CRITICAL.has(kind))) && !expected.predicateOnly))
      found.set(lineageKey, {
        id: `${findingKind}:${route.id}:${kind}`, kind: findingKind, severity: high ? 'high' : 'medium',
        service: route.service, file: route.file, line: route.line, language: route.language, method: route.method,
        methodFamily: route.methodFamily, path: route.path, expectedGuard: expected.name, expectedGuardKind: kind,
        observedGuards: route.guards.map(g => g.name), ...(weaker && !skipped ? { weakerGuard: weaker.name } : {}),
        peerEnforcedCount: enforcing.length, peerTotalCount: peers.length, peerCoverageRatio: Math.round(ratio * 1000) / 1000,
        peerExamples: enforcing.filter(p => p.id !== route.id).slice(0, 3).map(signature),
      })
    }
  }
}

function detectAsymmetries(routes: readonly ExtractedRoute[], opts: ResolvedOptions): AuthGuardAsymmetryFinding[] {
  const byService = new Map<string, ExtractedRoute[]>()
  for (const r of routes) if (!r.hasPublicHint) byService.set(r.service, [...(byService.get(r.service) ?? []), r])
  const found = new Map<string, AuthGuardAsymmetryFinding>()
  for (const serviceRoutes of byService.values()) {
    const small: ExtractedRoute[] = []
    for (const family of ['write', 'read'] as const) {
      const group = serviceRoutes.filter(r => r.methodFamily === family)
      if (group.length >= opts.minPeerCount) evaluateGroup(group, group, opts, found)
      else small.push(...group)
    }
    if (small.length && serviceRoutes.length >= opts.minPeerCount) evaluateGroup(serviceRoutes, small, opts, found)
  }
  return [...found.values()].sort((a, b) => Number(b.severity === 'high') - Number(a.severity === 'high')
    || b.peerCoverageRatio - a.peerCoverageRatio || a.file.localeCompare(b.file) || a.line - b.line || a.id.localeCompare(b.id))
}

function synthesizeEdges(occurrences: readonly SecretHeaderOccurrence[]): CrossServiceSecretEdge[] {
  const groups = new Map<string, SecretHeaderOccurrence[]>()
  for (const o of occurrences) groups.set(`${o.kind}|${o.identifier}`, [...(groups.get(`${o.kind}|${o.identifier}`) ?? []), o])
  const edges: CrossServiceSecretEdge[] = []
  const endpoint = (o: SecretHeaderOccurrence): SecretEdgeEndpoint => ({ service: o.service, file: o.file, line: o.line, contextSnippet: o.contextSnippet })
  for (const [key, occ] of groups) {
    const files = [...new Set(occ.map(o => o.file))].sort()
    const services = [...new Set(occ.map(o => o.service))].sort()
    if (files.length < 2 && services.length < 2) continue
    const producers = occ.filter(o => o.direction === 'producer').map(endpoint)
    const consumers = occ.filter(o => o.direction === 'consumer').map(endpoint)
    const first = occ[0]!
    edges.push({
      id: `edge:${key}`, kind: first.kind, identifier: first.identifier, displayName: first.displayName, producers, consumers,
      services, files, crossService: services.length >= 2, hasProducerAndConsumer: producers.length > 0 && consumers.length > 0,
    })
  }
  const rank = (e: CrossServiceSecretEdge): number => (e.crossService && e.hasProducerAndConsumer ? 0 : e.crossService ? 1 : 2)
  return edges.sort((a, b) => rank(a) - rank(b) || KIND_ORDER[a.kind] - KIND_ORDER[b.kind] || a.identifier.localeCompare(b.identifier))
}

function summarizeServices(results: readonly FileParseResult[]): AuthXRayServiceSummary[] {
  const byName = new Map<string, AuthXRayServiceSummary>()
  for (const r of results) {
    if (!r.routes.length && !r.secretOccurrences.length) continue
    const s = byName.get(r.service) ?? { name: r.service, languages: [], files: 0, routes: 0, protectedRoutes: 0, publicRoutes: 0 }
    byName.set(r.service, {
      ...s, files: s.files + 1, routes: s.routes + r.routes.length, languages: [...new Set([...s.languages, r.language])].sort(),
      protectedRoutes: s.protectedRoutes + r.routes.filter(x => x.guards.length > 0).length,
      publicRoutes: s.publicRoutes + r.routes.filter(x => x.hasPublicHint).length,
    })
  }
  return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name))
}

export function analyzeRepoAuthXRay(repoDir: string, opts: AuthXRayOptions = {}): AuthXRayReport {
  const started = performance.now()
  const resolved: ResolvedOptions = {
    maxFiles: opts.maxFiles ?? 400, maxFileBytes: opts.maxFileBytes ?? 256 * 1024, minPeerCount: opts.minPeerCount ?? 3,
    majorityThreshold: opts.majorityThreshold ?? 0.6, exclude: new Set(opts.excludeDirs ?? DEFAULT_EXCLUDE_DIRS),
  }
  const layout = detectRepoLayout(repoDir)
  const walk = walkRepo(repoDir, resolved, layout, opts.maxFiles)
  const routeReceivers = new Map<string, string>()
  const results = walk.files.flatMap(f => {
    const repo = repoForRelPath(layout, f.rel)
    return parseSourceFile(f.rel, f.content, routeReceivers, repo ? { relRoot: repo.relRoot, key: repo.key } : undefined) ?? []
  })
  resolveMountPrefixesAndLivePaths({ files: walk.files, results, routeReceivers, ...(opts.knownLivePaths ? { knownLivePaths: opts.knownLivePaths } : {}) })
  const routes = results.flatMap(r => r.routes)
  const asymmetries = detectAsymmetries(routes, resolved)
  const secretEdges = synthesizeEdges(results.flatMap(r => r.secretOccurrences))
  const services = summarizeServices(results)
  const nonPublic = routes.filter(r => !r.hasPublicHint).length
  const asymmetricRoutes = new Set(asymmetries.map(a => `${a.service}:${a.file}:${a.line}:${a.method}:${a.path}`)).size
  return {
    version: 1, repoDir, services, routes, asymmetries, secretEdges,
    summary: {
      filesScanned: walk.files.length, languages: [...new Set(results.map(r => r.language))].sort(),
      servicesDetected: services.length, totalRoutes: routes.length,
      protectedRoutes: routes.filter(r => r.guards.length > 0).length, publicRoutes: routes.length - nonPublic,
      asymmetryCount: asymmetries.length, highSeverityAsymmetryCount: asymmetries.filter(a => a.severity === 'high').length,
      crossServiceEdgeCount: secretEdges.filter(e => e.crossService).length,
      guardConsistencyRatio: nonPublic === 0 ? 1 : Math.round((1 - asymmetricRoutes / nonPublic) * 1000) / 1000,
      unreadableEntries: walk.unreadable.length, truncated: walk.truncated,
      durationMs: Math.round((performance.now() - started) * 10) / 10,
    },
  }
}

const shortFile = (file: string): string => file.split('/').slice(-2).join('/')

function asymmetryLine(a: AuthGuardAsymmetryFinding): string {
  const what = a.kind === 'skipped_guard' ? `skips ${a.expectedGuard}`
    : a.kind === 'weaker_sibling_guard' ? `weaker ${a.weakerGuard ?? '?'} vs ${a.expectedGuard}` : `missing ${a.expectedGuard}`
  return `- [${a.severity}] ${a.method} ${a.path} @ ${shortFile(a.file)}:${a.line} ${what} [${a.expectedGuardKind}] peers ${a.peerEnforcedCount}/${a.peerTotalCount}`
}

function edgeLine(e: CrossServiceSecretEdge): string {
  const side = (xs: readonly SecretEdgeEndpoint[]): string => [...new Set(xs.map(x => x.service))].join(',') || '?'
  return `- ${e.displayName} [${e.kind}]: ${side(e.producers)} -> ${side(e.consumers)}`
}

/** Compact deterministic investigator brief; never longer than `maxChars`. */
export function renderAuthXRayBrief(report: AuthXRayReport, maxChars = 1900): string {
  const s = report.summary
  const head = [
    `# Auth X-Ray: ${s.languages.join('/') || 'none'}`, `${s.totalRoutes} routes (${s.publicRoutes} public)`,
    `guard consistency ${Math.round(s.guardConsistencyRatio * 100)}%`,
    `${s.asymmetryCount} asymmetries (${s.highSeverityAsymmetryCount} high)`, `${s.crossServiceEdgeCount} cross-service edges`,
  ].join(' | ')
  let asym = report.asymmetries.slice(0, 10).map(asymmetryLine)
  let edges = report.secretEdges.slice(0, 6).map(edgeLine)
  const dropped = (): boolean => asym.length < report.asymmetries.length || edges.length < report.secretEdges.length
  const render = (): string => [
    head,
    ...(asym.length ? ['## Auth-guard asymmetries', ...asym] : []),
    ...(edges.length ? ['## Cross-service secret/header edges (producer -> consumer)', ...edges] : []),
    ...(dropped() ? ['...'] : []),
  ].join('\n')
  let text = render()
  while (text.length > maxChars && asym.length + edges.length > 0) {
    if (asym.length >= edges.length && asym.length > 0) asym = asym.slice(0, -1)
    else edges = edges.slice(0, -1)
    text = render()
  }
  return text.length <= maxChars ? text : `${text.slice(0, Math.max(0, maxChars - 3))}...`.slice(0, maxChars)
}
