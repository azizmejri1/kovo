/**
 * C21 sink call-graph binder: a syntax-only (`ts.createSourceFile`, never a type checker) bounded walk from one
 * entrypoint handler through 0-2 import / call hops into the service functions that reach ORM / HTTP / auth sinks.
 *
 * Module resolution reuses the route-IR `ImportGraph` (relative specifiers, `tsconfig` / `jsconfig` `paths`, barrels)
 * and adds workspace-package specifiers (`@scope/lib`, `@scope/lib/sub`) from every `package.json` under the repo root,
 * so a monorepo app reaches its shared packages without an app-boundary block. Caller taint is carried positionally
 * across hops (entry params -> callee params, object-literal args -> destructured params). Also hosts the
 * privilege-tier lattice shared by the policy extractor and the sink compiler. No eval, no network, bounded fan-out.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import ts from 'typescript'
import { MAX_SINK_CALL_DEPTH, SINK_REACH_FANOUT_MAX } from '../../run-safety-budgets.ts'
import { buildImportGraph, type ImportGraph } from '../route-ir/import-graph.ts'
import type { RouteIRSourceFile } from '../route-ir/types.ts'

// ---- privilege-tier lattice -------------------------------------------------------------------------------------

/** Ordered privilege tiers (weakest first): `public < authenticated < tenant_member < tenant_admin_or_owner < step_up_mfa`. */
const TIER_RANK = {
  public: 0,
  authenticated: 1,
  tenant_member: 2,
  tenant_admin_or_owner: 3,
  step_up_mfa: 4,
} as const
export type PrivilegeTier = keyof typeof TIER_RANK
export const tierRank = (t: PrivilegeTier): number => TIER_RANK[t]

/**
 * Canonical role ladder supplied by the caller (the policy extractor owns all role vocabulary): `roles` is ordered most
 * privileged first and every rank `<= adminRank` is `tenant_admin_or_owner`, every lower rank `tenant_member`.
 */
export interface RoleLadder {
  readonly roles: readonly string[]
  readonly adminRank: number
}
/**
 * Structural guard evidence (AST shape, never identifier vocabulary):
 * - `role`: a role literal / guard identifier, ranked ONLY against the caller's {@link RoleLadder};
 * - `identity_gate`: a deny gate on the caller's identity alone (presence of a 0/1-reference lookup result) -> `authenticated`;
 * - `resource_binding`: a deny gate on a lookup binding >= 2 caller references (identity x resource) -> `tenant_member`;
 * - `step_up`: a host-classified second-factor check -> `step_up_mfa`;
 * - `capability_gate`: a guard factory pinned to a fixed capability (`Guard(Flag.X)`) -> `tenant_admin_or_owner`.
 */
export type GuardEvidence =
  | { readonly kind: 'role'; readonly token: string }
  | { readonly kind: 'identity_gate' | 'resource_binding' | 'step_up' | 'capability_gate' }
const EVIDENCE_TIER: Readonly<Record<Exclude<GuardEvidence['kind'], 'role'>, PrivilegeTier>> = {
  identity_gate: 'authenticated',
  resource_binding: 'tenant_member',
  step_up: 'step_up_mfa',
  capability_gate: 'tenant_admin_or_owner',
}
const norm = (s: string): string => s.toLowerCase().split('_').join('').split('-').join('')

/** Strongest privilege tier evidenced by structural guard evidence (no second role vocabulary here). */
export function privilegeTierOf(
  evidence: readonly GuardEvidence[],
  ladder: RoleLadder,
): PrivilegeTier {
  let best: PrivilegeTier = 'public'
  const raise = (t: PrivilegeTier): void => {
    if (tierRank(t) > tierRank(best)) best = t
  }
  for (const ev of evidence) {
    if (ev.kind !== 'role') {
      raise(EVIDENCE_TIER[ev.kind])
      continue
    }
    const t = norm(ev.token)
    const rank = t ? ladder.roles.findIndex(k => t.includes(k)) : -1
    if (rank >= 0) raise(rank <= ladder.adminRank ? 'tenant_admin_or_owner' : 'tenant_member')
  }
  return best
}

const stripTrivia = (e: ts.Expression): ts.Expression => {
  let cur = e
  while (ts.isParenthesizedExpression(cur) || ts.isAwaitExpression(cur) || ts.isAsExpression(cur))
    cur = cur.expression
  return cur
}
const isLiteralArg = (a: ts.Expression): boolean =>
  ts.isStringLiteralLike(a) || ts.isNumericLiteral(a) || ts.isTemplateExpression(a)
/**
 * Evidence of a guard lookup call: any literal argument (a permission / action string such as a policy key) is OPAQUE
 * (no tier evidence, the caller stays conservative); >= 2 reference arguments bind identity x resource; fewer gate
 * on identity alone.
 */
export function lookupCallEvidence(c: ts.CallExpression): GuardEvidence[] {
  if (c.arguments.some(isLiteralArg)) return []
  const refs = c.arguments.filter(a => !ts.isObjectLiteralExpression(a) && !isFn(a)).length
  return [{ kind: refs >= 2 ? 'resource_binding' : 'identity_gate' }]
}
/** A guard factory label whose args are all literals / enum members (`Guard(Flag.X)`) pins a fixed capability. */
function guardLabelEvidence(label: string): GuardEvidence[] {
  const sf = ts.createSourceFile('guard.ts', `(${label})`, ts.ScriptTarget.Latest, true)
  const st = sf.statements[0]
  const e = st && ts.isExpressionStatement(st) ? stripTrivia(st.expression) : undefined
  if (!e || !ts.isCallExpression(e) || e.arguments.length === 0) return []
  const fixed = (a: ts.Expression): boolean =>
    isLiteralArg(a) ||
    isLiteralList(a) ||
    (ts.isPropertyAccessExpression(a) && ts.isIdentifier(a.expression))
  return e.arguments.every(fixed) ? [{ kind: 'capability_gate' }] : []
}
/** Route-level guard-chain evidence: each label as a role token (+ capability gate), plus an identity gate when non-empty. */
export function guardChainEvidence(chain: readonly string[]): GuardEvidence[] {
  const ev = chain.flatMap((token): GuardEvidence[] => [
    { kind: 'role', token },
    ...guardLabelEvidence(token),
  ])
  return ev.length ? [...ev, { kind: 'identity_gate' }] : ev
}
const PRESENCE_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
])
/** Operand of a presence test: `!x` / `x == null` / `x === undefined` (else undefined). */
function presenceOperand(cond: ts.Expression): ts.Expression | undefined {
  const c = stripTrivia(cond)
  if (ts.isPrefixUnaryExpression(c) && c.operator === ts.SyntaxKind.ExclamationToken)
    return stripTrivia(c.operand)
  if (!ts.isBinaryExpression(c) || !PRESENCE_OPS.has(c.operatorToken.kind)) return undefined
  const nullish = (x: ts.Expression): boolean =>
    x.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(x) && x.text === 'undefined')
  return nullish(c.right) ? stripTrivia(c.left) : nullish(c.left) ? stripTrivia(c.right) : undefined
}
/** A statement that denies: `throw`, or a `return` / block ending in one (incl. `return res.status(..)`). */
const denies = (st: ts.Statement): boolean =>
  ts.isThrowStatement(st) ||
  ts.isReturnStatement(st) ||
  (ts.isBlock(st) && st.statements.some(x => ts.isThrowStatement(x) || ts.isReturnStatement(x)))

/** Structural shape of a call whose outcome can only deny the request (see {@link denyGateShape}). */
export interface DenyGateCall {
  readonly shape: 'assertion' | 'decision' | 'lookup'
  /** >= 2 reference arguments: the gate binds identity x resource (not identity alone). */
  readonly bindsResource: boolean
}
const isLiteralList = (a: ts.Expression): boolean =>
  ts.isArrayLiteralExpression(a) && a.elements.length > 0 && a.elements.every(isLiteralArg)
/** The function / source-file scope a call lives in (where its result binding can be deny-tested). */
const scopeOf = (n: ts.Node): ts.Node =>
  ts.findAncestor(n.parent, x => isFn(x) || ts.isSourceFile(x)) ?? n.getSourceFile()
/**
 * Deny-gate shape of `c`, purely from syntax (never callee-name grammar):
 *  - `assertion`: the result is discarded (`await assertX(a, b)` as a statement) and the call binds caller state:
 *    >= 2 reference arguments, or >= 1 reference plus a literal / literal-list token (`requireRole(u, ['ADMIN'])`).
 *    Object-literal (ORM `where` / `data`) and callback arguments are never references;
 *  - `decision`: the call sits inside the condition of an `if` that denies (`if (!(await svc.canEdit(d, u))) throw`);
 *  - `lookup`: the call initializes a local that a deny gate in the same scope presence-tests (`if (!m) throw`).
 */
export function denyGateShape(c: ts.CallExpression): DenyGateCall | undefined {
  const refs = c.arguments.filter(
    a => !ts.isObjectLiteralExpression(a) && !isFn(a) && !isLiteralArg(a) && !isLiteralList(a),
  ).length
  const bindsResource = refs >= 2
  const gate = ts.findAncestor(c, ts.isIfStatement)
  if (
    gate &&
    c.pos >= gate.expression.pos &&
    c.end <= gate.expression.end &&
    denies(gate.thenStatement)
  )
    return { shape: 'decision', bindsResource }
  let p: ts.Node = c.parent
  while (ts.isAwaitExpression(p) || ts.isParenthesizedExpression(p) || ts.isAsExpression(p))
    p = p.parent
  if (ts.isExpressionStatement(p)) {
    const tokens = c.arguments.length - refs
    return bindsResource || (refs >= 1 && tokens >= 1)
      ? { shape: 'assertion', bindsResource }
      : undefined
  }
  if (!ts.isVariableDeclaration(p) || !ts.isIdentifier(p.name)) return undefined
  const local = p.name.text
  let tested = false
  const visit = (n: ts.Node): void => {
    if (tested) return
    if (ts.isIfStatement(n) && denies(n.thenStatement)) {
      const op = presenceOperand(n.expression)
      if (op && ts.isIdentifier(op) && op.text === local) tested = true
    }
    ts.forEachChild(n, visit)
  }
  visit(scopeOf(c))
  return tested ? { shape: 'lookup', bindsResource } : undefined
}

/** One deny gate (`if (<cond>) throw|return`) with the structural evidence of the lookup it tests. */
interface DenyGate {
  readonly gate: ts.IfStatement
  readonly evidence: readonly GuardEvidence[]
}
/**
 * Every deny gate under `root`: a presence-tested operand bound to a lookup call earlier in the same window yields
 * {@link lookupCallEvidence}; a decision call tested directly (`if (!(await policy.check(u)))`) or an operand that does
 * not resolve inside `root` yields no evidence (conservative).
 */
function denyGates(root: ts.Node): DenyGate[] {
  const inits = new Map<string, ts.Expression>()
  const out: DenyGate[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer)
      inits.set(n.name.text, stripTrivia(n.initializer))
    if (ts.isIfStatement(n) && denies(n.thenStatement)) {
      // Only presence of a LOOKED-UP ROW is interpretable; a decision call inside the condition is opaque policy.
      const op = presenceOperand(n.expression)
      const src = op && ts.isIdentifier(op) ? inits.get(op.text) : undefined
      out.push({
        gate: n,
        evidence: src && ts.isCallExpression(src) ? lookupCallEvidence(src) : [],
      })
    }
    ts.forEachChild(n, visit)
  }
  visit(root)
  return out
}

/** Tier of one gate: its lookup evidence plus every identifier / string-literal NODE in it, ranked only on `ladder`. */
function gateTier(g: DenyGate, ladder: RoleLadder): PrivilegeTier {
  const roles: GuardEvidence[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) || ts.isStringLiteralLike(n)) roles.push({ kind: 'role', token: n.text })
    ts.forEachChild(n, visit)
  }
  visit(g.gate)
  return privilegeTierOf([...roles, ...g.evidence], ladder)
}

/**
 * Residual text of a JS/TS handler body once every WEAK deny gate (an `authenticated` / `tenant_member` tier gate) is
 * excised (syntax-only AST). The caller re-tests its own deny grammar on the residue: whatever survives (an
 * admin/owner-tier gate, an opaque policy decision, a deny outside any interpretable gate) stays a veto.
 */
export function residualDenyText(body: string, ladder: RoleLadder): string {
  const sf = ts.createSourceFile('deny.ts', body, ts.ScriptTarget.Latest, true)
  let out = '',
    at = 0
  for (const g of denyGates(sf)) {
    const tier = gateTier(g, ladder)
    const start = g.gate.getStart(sf)
    if (start < at || (tier !== 'authenticated' && tier !== 'tenant_member')) continue
    out += body.slice(at, start)
    at = g.gate.getEnd()
  }
  return out + body.slice(at)
}

/**
 * Does `n` consume a caller value in `names` along a TAINTED path? Bare references match by name; a member leaf
 * (`input.id`) only under a tainted root, so a principal path (`workspace.id`) never matches. Key slots never match.
 */
export function consumesTaint(
  n: ts.Node,
  names: ReadonlySet<string>,
  tainted: ReadonlySet<string>,
): boolean {
  let hit = false
  const visit = (x: ts.Node): void => {
    if (hit) return
    const p = x.parent
    if (ts.isIdentifier(x) && names.has(x.text) && p) {
      if (ts.isPropertyAccessExpression(p) && p.name === x) {
        let root: ts.Expression = p.expression
        while (
          ts.isPropertyAccessExpression(root) ||
          ts.isElementAccessExpression(root) ||
          ts.isNonNullExpression(root) ||
          ts.isParenthesizedExpression(root)
        )
          root = root.expression
        hit = ts.isIdentifier(root) && tainted.has(root.text)
      } else hit = !(ts.isPropertyAssignment(p) && p.name === x)
    }
    ts.forEachChild(x, visit)
  }
  visit(n)
  return hit
}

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
  /** Entry + callee functions within {@link MAX_SINK_CALL_DEPTH} levels, with positional caller taint. */
  reach(rel: string, entry: ts.FunctionLikeDeclaration, name: string): ReachedFn[]
  /** Entrypoints whose reach set hit {@link SINK_REACH_FANOUT_MAX} (structured truncation telemetry). */
  fanoutTruncatedEntries(): number
  /** Property names of the decorated DTO classes (`@InputType` / class-validator) bound by `fn`'s input parameters. */
  inputDtoKeys(rel: string, fn: ts.FunctionLikeDeclaration): string[]
}

interface ImportRef {
  readonly spec: string
  readonly imported: string
}
const NON_CALLER_PARAMS: ReadonlySet<string> = new Set(
  'ctx context res reply response next session info h c'.split(' '),
)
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
const isFn = (n: ts.Node): n is ts.FunctionLikeDeclaration =>
  ts.isFunctionDeclaration(n) ||
  ts.isFunctionExpression(n) ||
  ts.isArrowFunction(n) ||
  ts.isMethodDeclaration(n)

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
  /** Forward taint through `const x = <tainted>` / `const { a } = <tainted>` declarations in source order. */
  const propagate = (fn: ts.FunctionLikeDeclaration, seed: Set<string>): Set<string> => {
    const visit = (n: ts.Node): void => {
      if (ts.isVariableDeclaration(n) && n.initializer && taintOf(n.initializer, seed))
        for (const b of bindingNames(n.name)) seed.add(b)
      ts.forEachChild(n, visit)
    }
    if (fn.body) visit(fn.body)
    return seed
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
      if (cur.depth >= MAX_SINK_CALL_DEPTH - 1 || !cur.node.body) continue
      const sf = sourceFile(cur.file)!,
        cls = ts.findAncestor(cur.node, ts.isClassLike)
      const visit = (n: ts.Node): void => {
        if (ts.isCallExpression(n)) {
          for (const t of calleeTargets(cur.file, n, cls)) {
            if (seen.has(t.fn)) continue
            if (out.length >= SINK_REACH_FANOUT_MAX) {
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
  return {
    files: texts,
    sourceFile,
    entryFunctionAt,
    reach,
    fanoutTruncatedEntries: () => fanoutTruncated,
    inputDtoKeys,
  }
}
