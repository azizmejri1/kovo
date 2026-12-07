/**
 * C21 sink call-graph binder: a syntax-only (`ts.createSourceFile`, never a type checker) bounded walk from one
 * entrypoint handler through 0-4 import / call hops (route -> controller -> service -> helper -> ORM) into the service
 * functions that reach ORM / HTTP / auth sinks, plus upward guard-body reach (`guard-predicate-ast.ts`).
 *
 * Module resolution reuses the route-IR `ImportGraph` (relative specifiers, `tsconfig` / `jsconfig` `paths`, barrels)
 * and adds workspace-package specifiers (`@scope/lib`, `@scope/lib/sub`) from every `package.json` under the repo root,
 * so a monorepo app reaches its shared packages without an app-boundary block. Caller taint is carried positionally
 * across hops (entry params -> callee params, object-literal args -> destructured params). Re-exports the
 * privilege-tier lattice (`privilege-tier-lattice.ts`). No eval, no network, bounded fan-out.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import ts from 'typescript'
import { SINK_CALLGRAPH_REACH_BUDGETS } from '../../core/budgets/run-safety-budgets-sink-scan.ts'
import { MAX_SINK_CALL_DEPTH, SINK_REACH_FANOUT_MAX } from '../../run-safety-budgets.ts'
import { buildImportGraph, type ImportGraph } from '../route-ir/import-graph.ts'
import type { RouteIRSourceFile } from '../route-ir/types.ts'
import {
  analyzeGuardAndWherePredicates,
  reachGuardBodies,
  type GuardBodyResolver,
  type GuardPredicateReport,
} from './guard-predicate-ast.ts'
import * as ptl from './privilege-tier-lattice.ts'
import { isFn, NON_CALLER_PARAMS, recordReachedTaint } from './privilege-tier-lattice.ts'
export { consumesTaint } from './guard-predicate-ast.ts'
export {
  denyGateShape,
  guardChainEvidence,
  lookupCallEvidence,
  privilegeTierOf,
  tierRank,
  type DenyGateCall,
  type GuardEvidence,
  type PrivilegeTier,
  type RoleLadder,
} from './privilege-tier-lattice.ts'
/** Every deny gate under `root` with the {@link lookupCallEvidence} of the presence-tested local (else none). */
function denyGates(root: ts.Node): Array<{ gate: ts.IfStatement; evidence: ptl.GuardEvidence[] }> {
  const inits = new Map<string, ts.Expression>()
  const out: Array<{ gate: ts.IfStatement; evidence: ptl.GuardEvidence[] }> = []
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer)
      inits.set(n.name.text, ptl.stripTrivia(n.initializer))
    if (ts.isIfStatement(n) && ptl.denies(n.thenStatement)) {
      // Only presence of a LOOKED-UP ROW is interpretable; a decision call inside the condition is opaque policy.
      const op = ptl.presenceOperand(n.expression)
      const src = op && ts.isIdentifier(op) ? inits.get(op.text) : undefined
      out.push({
        gate: n,
        evidence: src && ts.isCallExpression(src) ? ptl.lookupCallEvidence(src) : [],
      })
    }
    ts.forEachChild(n, visit)
  }
  visit(root)
  return out
}

/**
 * Residual handler text once every WEAK deny gate (`authenticated` / `tenant_member` tier: lookup evidence plus each
 * identifier / string literal ranked only on `ladder`) is excised; what survives stays a veto for the caller.
 */
export function residualDenyText(body: string, ladder: ptl.RoleLadder): string {
  const sf = ts.createSourceFile('deny.ts', body, ts.ScriptTarget.Latest, true)
  let out = '',
    at = 0
  for (const g of denyGates(sf)) {
    const roles: ptl.GuardEvidence[] = []
    const visit = (n: ts.Node): void => {
      if (ts.isIdentifier(n) || ts.isStringLiteralLike(n))
        roles.push({ kind: 'role', token: n.text })
      ts.forEachChild(n, visit)
    }
    visit(g.gate)
    const tier = ptl.privilegeTierOf([...roles, ...g.evidence], ladder)
    const start = g.gate.getStart(sf)
    if (start < at || (tier !== 'authenticated' && tier !== 'tenant_member')) continue
    out += body.slice(at, start)
    at = g.gate.getEnd()
  }
  return out + body.slice(at)
}

/** Effective call-graph walk: the sink-scan widening, never below the central ceilings. */
const REACH_DEPTH = Math.max(MAX_SINK_CALL_DEPTH, SINK_CALLGRAPH_REACH_BUDGETS.maxDepth)
const REACH_FANOUT = Math.max(SINK_REACH_FANOUT_MAX, SINK_CALLGRAPH_REACH_BUDGETS.fanoutMax)

// ---- repo files + resolution --------------------------------------------------------------------------------------

interface WalkedIndex<F> {
  readonly files: readonly F[]
  readonly truncated: boolean
  readonly bytesRead: number
}
/** Normalized repo-relative roots (`./apps/web/` -> `apps/web`); absolute-escaping / `..` roots are dropped. */
function normalizeRelRoots(roots: readonly string[] | undefined): string[] {
  const segs = (r: string): string[] =>
    r
      .split('\\')
      .join('/')
      .split('/')
      .filter(x => x && x !== '.')
  return [...new Set((roots ?? []).map(segs).filter(x => x.length && !x.includes('..')))].map(x =>
    x.join('/'),
  )
}
/** In-root entrypoints the bounded walk never indexed count as unresolved; out-of-root ones are simply skipped. */
export const underRelRoots = (rel: string, roots: readonly string[]): boolean =>
  roots.length === 0 || roots.some(r => rel === r || rel.startsWith(`${r}/`))
/** Walk ONLY the allowed roots (pruned during the walk) on the budget earlier roots left; rels re-prefixed to repo. */
export function walkRelRoots<
  F extends { readonly rel: string },
  B extends { readonly maxFiles: number; readonly maxTotalBytes: number },
>(
  at: { readonly repoDir: string; readonly allowedRelRoots?: readonly string[] | undefined },
  budgets: B,
  walk: (dir: string, budgets: B) => WalkedIndex<F>,
): WalkedIndex<F> & { readonly roots: readonly string[] } {
  const { repoDir } = at
  const rels = normalizeRelRoots(at.allowedRelRoots)
  if (rels.length === 0) return { ...walk(repoDir, budgets), roots: [] }
  const files = new Map<string, F>()
  let bytesRead = 0,
    truncated = false
  for (const r of rels) {
    const left = {
      ...budgets,
      maxFiles: budgets.maxFiles - files.size,
      maxTotalBytes: budgets.maxTotalBytes - bytesRead,
    }
    if (left.maxFiles <= 0 || left.maxTotalBytes <= 0) {
      truncated = true
      break
    }
    const sub = walk(join(repoDir, r), left)
    for (const f of sub.files) files.set(`${r}/${f.rel}`, { ...f, rel: `${r}/${f.rel}` })
    bytesRead += sub.bytesRead
    truncated ||= sub.truncated
  }
  return { files: [...files.values()], truncated, bytesRead, roots: rels }
}

export const isTsLike = (rel: string): boolean =>
  /\.(?:[cm]?[jt]sx?)$/.test(rel) && !rel.endsWith('.d.ts')
export interface SinkRepoFile {
  readonly rel: string
  readonly text: string
}
export interface ReachedFn {
  readonly file: string
  readonly name: string
  readonly node: ts.FunctionLikeDeclaration
  readonly depth: number
  /** Local names carrying caller-controlled data inside this function. */
  readonly tainted: ReadonlySet<string>
}
export interface SinkCallGraph {
  readonly files: ReadonlyMap<string, string>
  sourceFile(rel: string): ts.SourceFile | undefined
  /** The handler function declared at `line` (builder chains unwrap to their final function argument). */
  entryFunctionAt(
    rel: string,
    line: number,
  ): { readonly node: ts.FunctionLikeDeclaration; readonly name: string } | undefined
  /** Entry + callee functions within {@link REACH_DEPTH} levels, with positional caller taint. */
  reach(rel: string, entry: ts.FunctionLikeDeclaration, name: string): ReachedFn[]
  /** Entrypoints whose reach set hit {@link REACH_FANOUT} (structured truncation telemetry). */
  fanoutTruncatedEntries(): number
  /** Property names of the decorated DTO classes (`@InputType` / class-validator) bound by `fn`'s input parameters. */
  inputDtoKeys(rel: string, fn: ts.FunctionLikeDeclaration): string[]
  /**
   * Upward guard bodies of `guardChain` (resolved from `rel`) + `reached` functions: caller-chosen disjunctions, and -
   * given a `sink` (node + its caller taint) - deny gates split by whether their parameter lineage binds the sink.
   */
  guardPredicates(
    rel: string,
    guardChain: readonly string[],
    reached: readonly ReachedFn[],
    opts?: { readonly sink?: GuardPredicateSink },
  ): GuardPredicateReport
}

interface ImportRef {
  readonly spec: string
  readonly imported: string
}
/** Framework input decorators: the ONLY decorated parameters carrying caller data (never `@AuthUser`-style principals). */
const INPUT_PARAM_DECORATORS: ReadonlySet<string> = new Set('Args Body Param Query'.split(' '))
const decoratorNames = (n: ts.Node): string[] =>
  (ts.canHaveDecorators(n) ? (ts.getDecorators(n) ?? []) : []).map(d => {
    const e = ts.isCallExpression(d.expression) ? d.expression.expression : d.expression
    return ts.isIdentifier(e) ? e.text : ''
  })
const isInputParam = (p: ts.ParameterDeclaration): boolean =>
  decoratorNames(p).some(d => INPUT_PARAM_DECORATORS.has(d))
/** Undecorated params are caller data by position; decorated ones only through an input decorator. */
const isCallerParam = (p: ts.ParameterDeclaration): boolean =>
  decoratorNames(p).length === 0 || isInputParam(p)
const lineOf = (sf: ts.SourceFile, pos: number): number =>
  sf.getLineAndCharacterOfPosition(pos).line + 1

/** `constructor(private readonly svc: Service)` -> `svc` -> `Service` (NestJS-style injected collaborators). */
const ctorTypes = (cls: ts.ClassLikeDeclaration | undefined): Map<string, string> => {
  const out = new Map<string, string>()
  const add = (n: ts.ParameterDeclaration | ts.PropertyDeclaration): void => {
    const t = n.type && ts.isTypeReferenceNode(n.type) ? n.type.typeName : undefined
    if (ts.isIdentifier(n.name) && t && ts.isIdentifier(t)) out.set(n.name.text, t.text)
  }
  for (const m of cls?.members ?? []) {
    if (ts.isConstructorDeclaration(m)) m.parameters.forEach(add)
    if (ts.isPropertyDeclaration(m)) add(m)
  }
  return out
}
const taintOf = (expr: ts.Expression, tainted: ReadonlySet<string>): boolean => {
  let hit = false
  const visit = (n: ts.Node): void => {
    const p = n.parent
    const nameSlot =
      (ts.isPropertyAccessExpression(p) || ts.isPropertyAssignment(p)) && p.name === n
    hit ||= ts.isIdentifier(n) && tainted.has(n.text) && !nameSlot
    if (!hit) ts.forEachChild(n, visit)
  }
  visit(expr)
  return hit
}
/** Property names of a decorated DTO class (`@InputType` / class-validator: the class or any property decorated). */
function dtoKeysOf(cls: ts.ClassDeclaration | undefined): string[] {
  const props = cls?.members.filter(ts.isPropertyDeclaration) ?? []
  const decorated = (n: ts.Node): boolean => decoratorNames(n).length > 0
  if (!cls || !(decorated(cls) || props.some(decorated))) return []
  return props.flatMap(m => (ts.isIdentifier(m.name) ? [m.name.text] : []))
}

/** Binding names in a parameter / destructuring pattern. */
function bindingNames(n: ts.BindingName): string[] {
  if (ts.isIdentifier(n)) return [n.text]
  return n.elements.flatMap(e => (ts.isOmittedExpression(e) ? [] : bindingNames(e.name)))
}

/** Last function argument of a call / builder chain (`client.schema(s).action(async () => ...)` -> the arrow). */
export function unwrapHandler(e: ts.Node | undefined): ts.FunctionLikeDeclaration | undefined {
  let cur: ts.Node | undefined = e
  // Every step moves to a strict sub-node (expression / last argument / receiver), so AST depth bounds the walk.
  while (cur) {
    if (isFn(cur)) return cur
    if (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isAwaitExpression(cur)) {
      cur = cur.expression
      continue
    }
    if (!ts.isCallExpression(cur)) return undefined
    const fnArg = [...cur.arguments]
      .reverse()
      .find(
        (a): a is ts.ArrowFunction | ts.FunctionExpression =>
          ts.isArrowFunction(a) || ts.isFunctionExpression(a),
      )
    if (fnArg) return fnArg
    const last = cur.arguments[cur.arguments.length - 1]
    if (last && ts.isCallExpression(last)) {
      cur = last
      continue
    }
    cur = ts.isPropertyAccessExpression(cur.expression) ? cur.expression.expression : undefined
  }
  return undefined
}

/**
 * AST line of a resolver member named `field`: a method / property under a `<rootType>: { ... }` resolver-map key
 * (GraphQL root type grammar) or declared in a decorated class (`@Resolver()`), else undefined.
 */
export function resolverMemberLine(
  sf: ts.SourceFile,
  field: string,
  rootType: string,
): number | undefined {
  let line: number | undefined
  const visit = (n: ts.Node): void => {
    if (line !== undefined) return
    const member =
      ts.isMethodDeclaration(n) || ts.isPropertyAssignment(n) || ts.isPropertyDeclaration(n)
    if (member && n.name.getText(sf) === field) {
      const holder = n.parent
      const rootKey =
        ts.isObjectLiteralExpression(holder) &&
        ts.isPropertyAssignment(holder.parent) &&
        holder.parent.name.getText(sf) === rootType
      const decorated = ts.isClassLike(holder) && (ts.getDecorators(holder)?.length ?? 0) > 0
      if (rootKey || decorated) line = lineOf(sf, n.getStart(sf))
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return line
}

/** Forward taint through `const x = <tainted>` / `const { a } = <tainted>` declarations in source order. */
function propagate(fn: ts.FunctionLikeDeclaration, seed: Set<string>): Set<string> {
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer && taintOf(n.initializer, seed))
      for (const b of bindingNames(n.name)) seed.add(b)
    ts.forEachChild(n, visit)
  }
  if (fn.body) visit(fn.body)
  return seed
}
/** The sink a guard-predicate report splits deny-gate lineage against. */
export type GuardPredicateSink = { readonly node: ts.Node; readonly tainted: ReadonlySet<string> }
/** Upward guard bodies of `chain` (via `resolve`) plus the `reached` functions -> disjunctive-scope + lineage report. */
function guardPredicateReport(
  bodies: readonly ts.FunctionLikeDeclaration[],
  reached: readonly ReachedFn[],
  sink: GuardPredicateSink | undefined,
): GuardPredicateReport {
  const scopes = [...bodies.map(node => ({ node })), ...reached]
  return analyzeGuardAndWherePredicates({ scopes, guardBodies: bodies.length, sink })
}
/** Guard bodies per `rel` + chain, resolved once per call graph (every sink of an entry shares them). */
function guardBodiesMemo(resolver: (rel: string) => GuardBodyResolver) {
  const memo = new Map<string, readonly ts.FunctionLikeDeclaration[]>()
  return (rel: string, chain: readonly string[]): readonly ts.FunctionLikeDeclaration[] => {
    const key = `${rel}\u0000${chain.join('\u0000')}`
    const hit = memo.get(key) ?? reachGuardBodies(chain, resolver(rel))
    memo.set(key, hit)
    return hit
  }
}

/** `package.json` / `tsconfig.json` via the TS JSONC parser (comments tolerated; malformed -> `{}`). */
const readJson = (abs: string): { readonly name?: unknown } =>
  existsSync(abs) ? (ts.parseConfigFileTextToJson(abs, readFileSync(abs, 'utf8')).config ?? {}) : {}

/** Build the bounded call graph over the repo TS/JS files (callers pass the already-walked source set). */
export function buildSinkCallGraph(repoDir: string, files: readonly SinkRepoFile[]): SinkCallGraph {
  const texts = new Map(files.map(f => [f.rel, f.text] as const))
  const sfCache = new Map<string, ts.SourceFile>()
  const sourceFile = (rel: string): ts.SourceFile | undefined => {
    let sf = sfCache.get(rel)
    const text = texts.get(rel)
    if (!sf && text !== undefined && isTsLike(rel)) {
      sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
      sfCache.set(rel, sf)
    }
    return sf
  }
  const dirs = new Set<string>([''])
  for (const f of files) {
    const segs = f.rel.split('/')
    // Every ancestor directory of a walked file (the walker's RouteIR/DAO `maxDepth` budget bounds the depth).
    for (let i = 1; i < segs.length; i += 1) dirs.add(segs.slice(0, i).join('/'))
  }
  const configs: RouteIRSourceFile[] = [],
    packages = new Map<string, string>()
  for (const d of dirs) {
    for (const name of ['tsconfig.json', 'jsconfig.json']) {
      const abs = join(repoDir, d, name)
      if (existsSync(abs))
        configs.push({ path: d ? `${d}/${name}` : name, content: readFileSync(abs, 'utf8') })
    }
    const pkgName = readJson(join(repoDir, d, 'package.json')).name
    if (typeof pkgName === 'string' && pkgName) packages.set(pkgName, d)
  }
  const tsRels = files.filter(f => isTsLike(f.rel)).map(f => f.rel)
  const graph: ImportGraph = buildImportGraph(
    tsRels.map(rel => ({ path: rel, sf: sourceFile(rel)! })),
    configs,
  )
  const probe = (base: string): string | undefined => {
    const exts = ['', '.ts', '.tsx', '.js', '/index.ts', '/index.tsx', '/index.js']
    return exts.map(x => `${base}${x}`).find(c => texts.has(c))
  }
  const resolveSpec = (from: string, spec: string): string | undefined => {
    const hit = graph.resolveModule(from, spec)
    if (hit) return hit
    for (const [pkg, dir] of packages) {
      if (spec !== pkg && !spec.startsWith(`${pkg}/`)) continue
      const sub = spec.slice(pkg.length + 1)
      const bases = sub
        ? [posix.join(dir, 'src', sub), posix.join(dir, sub)]
        : [posix.join(dir, 'src', 'index'), posix.join(dir, 'index'), posix.join(dir, 'src')]
      for (const b of bases) {
        const p = probe(b)
        if (p) return p
      }
    }
    return undefined
  }
  const importsCache = new Map<string, Map<string, ImportRef>>()
  const importsOf = (rel: string): Map<string, ImportRef> => {
    let m = importsCache.get(rel)
    if (m) return m
    m = new Map()
    for (const st of sourceFile(rel)?.statements ?? []) {
      const c = ts.isImportDeclaration(st) ? st.importClause : undefined
      const mod = ts.isImportDeclaration(st) ? st.moduleSpecifier : undefined
      if (!c || !mod || !ts.isStringLiteral(mod)) continue
      const spec = mod.text
      if (c.name) m.set(c.name.text, { spec, imported: 'default' })
      if (c.namedBindings && ts.isNamespaceImport(c.namedBindings))
        m.set(c.namedBindings.name.text, { spec, imported: '*' })
      else if (c.namedBindings)
        for (const el of c.namedBindings.elements)
          m.set(el.name.text, { spec, imported: (el.propertyName ?? el.name).text })
    }
    importsCache.set(rel, m)
    return m
  }
  /** Function-like declarations named `name` in `rel` (fn / const / methods), else from a resolved `extends Base<T>`. */
  const declsNamed = (
    rel: string,
    name: string,
    seen = new Set<string>(),
  ): ts.FunctionLikeDeclaration[] => {
    const sf = sourceFile(rel),
      out: ts.FunctionLikeDeclaration[] = []
    if (!sf || seen.has(rel)) return out
    seen.add(rel)
    const visit = (n: ts.Node): void => {
      if (ts.isFunctionDeclaration(n) && n.name?.text === name && n.body) out.push(n)
      else if (ts.isMethodDeclaration(n) && n.name.getText(sf) === name && n.body) out.push(n)
      else if (
        (ts.isVariableDeclaration(n) || ts.isPropertyAssignment(n)) &&
        n.name.getText(sf) === name
      ) {
        const fn = unwrapHandler(n.initializer)
        if (fn) out.push(fn)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
    if (out.length) return out
    for (const cls of sf.statements.filter(ts.isClassDeclaration))
      for (const h of cls.heritageClauses ?? [])
        for (const t of h.token === ts.SyntaxKind.ExtendsKeyword ? h.types : []) {
          const base = ts.isIdentifier(t.expression)
            ? fileOfIdent(rel, t.expression.text)
            : undefined
          if (base && base.name !== '*') out.push(...declsNamed(base.file, name, seen))
        }
    return out
  }
  /** Resolve the file declaring local identifier `ident` of `rel` (itself when not imported). */
  const fileOfIdent = (
    rel: string,
    ident: string,
  ): { readonly file: string; readonly name: string } | undefined => {
    const imp = importsOf(rel).get(ident)
    if (!imp) return { file: rel, name: ident }
    const target = resolveSpec(rel, imp.spec)
    if (!target) return undefined
    if (imp.imported === '*') return { file: target, name: '*' }
    return graph.resolveExport(target, imp.imported) ?? { file: target, name: imp.imported }
  }
  const calleeTargets = (
    rel: string,
    call: ts.CallExpression,
    cls: ts.ClassLikeDeclaration | undefined,
  ): Array<{ file: string; fn: ts.FunctionLikeDeclaration; name: string }> => {
    const e = call.expression
    let file: string | undefined, member: string | undefined
    if (ts.isIdentifier(e)) {
      const t = fileOfIdent(rel, e.text)
      if (t && t.name !== '*') {
        file = t.file
        member = t.name
      }
    } else if (ts.isPropertyAccessExpression(e)) {
      member = e.name.text
      const recv = e.expression
      if (ts.isIdentifier(recv)) file = fileOfIdent(rel, recv.text)?.file
      else if (
        ts.isPropertyAccessExpression(recv) &&
        recv.expression.kind === ts.SyntaxKind.ThisKeyword
      ) {
        const typeName = ctorTypes(cls).get(recv.name.text)
        file = typeName ? fileOfIdent(rel, typeName)?.file : undefined
      }
    }
    if (
      !file ||
      !member ||
      (file === rel && ts.isPropertyAccessExpression(e) && !ts.isIdentifier(e.expression))
    )
      return []
    // Inherited methods live in their base-class file (source files are keyed by repo-relative `fileName`).
    return declsNamed(file, member).map(fn => ({
      file: fn.getSourceFile().fileName,
      fn,
      name: member!,
    }))
  }
  const entryFunctionAt = (
    rel: string,
    line: number,
  ): { node: ts.FunctionLikeDeclaration; name: string } | undefined => {
    const sf = sourceFile(rel)
    if (!sf) return undefined
    let found: { node: ts.FunctionLikeDeclaration; name: string } | undefined
    const visit = (n: ts.Node): void => {
      if (found) return
      if (lineOf(sf, n.getStart(sf)) === line && !ts.isSourceFile(n)) {
        const named =
          ts.isVariableDeclaration(n) || ts.isPropertyAssignment(n)
            ? n
            : ts.isVariableStatement(n)
              ? n.declarationList.declarations[0]
              : undefined
        const fn = isFn(n)
          ? n
          : unwrapHandler(
              named
                ? named.initializer
                : ts.isExpressionStatement(n)
                  ? n.expression
                  : ts.isCallExpression(n)
                    ? n
                    : undefined,
            )
        if (fn?.body) {
          found = {
            node: fn,
            name: named ? named.name.getText(sf) : (fn.name?.getText(sf) ?? 'handler'),
          }
          return
        }
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
    return found
  }
  let fanoutTruncated = 0
  const reach = (rel: string, entry: ts.FunctionLikeDeclaration, name: string): ReachedFn[] => {
    const sf0 = sourceFile(rel)
    if (!sf0) return []
    const seed = new Set(
      entry.parameters
        .filter(isCallerParam)
        .flatMap(p => bindingNames(p.name))
        .filter(n => !NON_CALLER_PARAMS.has(n)),
    )
    for (const p of entry.parameters)
      if (ts.isObjectBindingPattern(p.name))
        for (const el of p.name.elements)
          if (ts.isIdentifier(el.name) && NON_CALLER_PARAMS.has(el.name.text))
            seed.delete(el.name.text)
    const out: ReachedFn[] = [
      { file: rel, name, node: entry, depth: 0, tainted: propagate(entry, seed) },
    ]
    const seen = new Set<ts.Node>([entry])
    let capped = false
    for (let i = 0; i < out.length && !capped; i += 1) {
      const cur = out[i]!
      if (cur.depth >= REACH_DEPTH - 1 || !cur.node.body) continue
      const sf = sourceFile(cur.file)!,
        cls = ts.findAncestor(cur.node, ts.isClassLike)
      const visit = (n: ts.Node): void => {
        if (ts.isCallExpression(n)) {
          for (const t of calleeTargets(cur.file, n, cls)) {
            if (seen.has(t.fn)) continue
            if (out.length >= REACH_FANOUT) {
              capped = true
              continue
            }
            seen.add(t.fn)
            const tsf = sourceFile(t.file)!,
              taint = new Set<string>()
            t.fn.parameters.forEach((p, k) => {
              const arg = n.arguments[k]
              if (!arg) return
              if (ts.isObjectBindingPattern(p.name) && ts.isObjectLiteralExpression(arg)) {
                for (const el of p.name.elements) {
                  const key = (el.propertyName ?? el.name).getText(tsf)
                  const prop = arg.properties.find(q => q.name?.getText(sf) === key)
                  const val =
                    prop && ts.isPropertyAssignment(prop)
                      ? prop.initializer
                      : prop && ts.isShorthandPropertyAssignment(prop)
                        ? prop.name
                        : undefined
                  if (val && taintOf(val, cur.tainted))
                    for (const b of bindingNames(el.name)) taint.add(b)
                }
              } else if (taintOf(arg, cur.tainted))
                for (const b of bindingNames(p.name)) taint.add(b)
            })
            out.push({
              file: t.file,
              name: t.name,
              node: t.fn,
              depth: cur.depth + 1,
              tainted: propagate(t.fn, taint),
            })
          }
        }
        ts.forEachChild(n, visit)
      }
      visit(cur.node.body)
    }
    if (capped) fanoutTruncated += 1
    for (const r of out) recordReachedTaint(r.node, r.tainted)
    return out
  }
  const inputDtoKeys = (rel: string, fn: ts.FunctionLikeDeclaration): string[] => {
    const out: string[] = []
    for (const p of fn.parameters.filter(isInputParam)) {
      const tn = p.type && ts.isTypeReferenceNode(p.type) ? p.type.typeName : undefined
      const at = tn && ts.isIdentifier(tn) ? fileOfIdent(rel, tn.text) : undefined
      const cls = (at && sourceFile(at.file)?.statements.filter(ts.isClassDeclaration))?.find(
        c => c.name?.text === at!.name,
      )
      out.push(...dtoKeysOf(cls))
    }
    return out
  }
  const guardBodies = guardBodiesMemo(rel => (ident, member) => {
    const t = fileOfIdent(rel, ident)
    return t && t.name !== '*' ? declsNamed(t.file, member ?? t.name) : []
  })
  return {
    files: texts,
    sourceFile,
    entryFunctionAt,
    reach,
    fanoutTruncatedEntries: () => fanoutTruncated,
    inputDtoKeys,
    guardPredicates: (rel, chain, reached, opts) =>
      guardPredicateReport(guardBodies(rel, chain), reached, opts?.sink),
  }
}
