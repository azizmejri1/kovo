/**
 * Upward guard-body + disjunctive-predicate analyzer (syntax-only, `ts.createSourceFile`, never a type checker).
 *
 * {@link reachGuardBodies} walks UPWARD from a route's guard chain (route-IR `guardChain` labels: tRPC `.use(...)`
 * middleware, NestJS `@UseGuards(...)` classes via their `canActivate`, inline middleware arrows) into the guard
 * implementation bodies through a caller-supplied resolver (the sink call graph's import resolution).
 * {@link analyzeGuardAndWherePredicates} then inspects those bodies and the reached service functions for DISJUNCTIVE
 * scope predicates where at least one arm is not pinned to the caller's principal / context:
 *  - ORM `OR` / `$or` arrays with an arm that reads a reference but binds no principal key (`OR: [{ userId }, { teamId }]`);
 *  - `??` / `||` fallbacks where a caller-input operand overrides a context / principal scope (`input.teamId ?? ctx.teamId`).
 * Conjunctive scope (`AND: [{ id, organizationId }]`) is never flagged. Bounded by AST size; no eval, no network.
 */
import ts from 'typescript'
import {
  accessSegments,
  denyGateShape,
  isCallerInputRef,
  isFn,
  isPrincipalKey,
  isPrincipalRef,
} from './privilege-tier-lattice.ts'

export type DisjunctionKind = 'or_array' | 'logical_or' | 'nullish'
/** One disjunctive predicate with an arm lacking principal / context binding. */
export interface DisjunctiveBranch {
  readonly kind: DisjunctionKind
  readonly file: string
  readonly line: number
}
export interface GuardPredicateReport {
  /** Disjunctive predicates with an unscoped arm (guard bodies + reached functions). */
  readonly disjunctive: readonly DisjunctiveBranch[]
  /** Guard implementation bodies the upward walk reached. */
  readonly guardBodies: number
  /** Resource-binding deny gates whose caller lineage intersects the sink's (`lineagesIntersect`). */
  readonly lineageBoundGates: number
  /** Deny gates consuming caller data on a lineage DISJOINT from the sink (they never dominate it). */
  readonly unjoinedGates: number
}
/** A function / node to analyze with the local names carrying caller data inside it (when known). */
export interface PredicateScope {
  readonly node: ts.Node
  readonly tainted?: ReadonlySet<string> | undefined
}
/** Resolve a guard identifier (or its `member`, e.g. `canActivate`) to function-like implementation bodies. */
export type GuardBodyResolver = (
  ident: string,
  member?: string,
) => readonly ts.FunctionLikeDeclaration[]

const OR_KEYS: ReadonlySet<string> = new Set(['OR', '$or'])
const parseExpr = (text: string): ts.Expression | undefined => {
  const sf = ts.createSourceFile('predicate.ts', `(${text})`, ts.ScriptTarget.Latest, true)
  const st = sf.statements[0]
  return st && ts.isExpressionStatement(st) ? st.expression : undefined
}
const keyText = (n: ts.PropertyName): string =>
  ts.isIdentifier(n) || ts.isStringLiteralLike(n) ? n.text : ''
const isStatic = (e: ts.Expression): boolean =>
  ts.isLiteralExpression(e) ||
  e.kind === ts.SyntaxKind.TrueKeyword ||
  e.kind === ts.SyntaxKind.FalseKeyword ||
  e.kind === ts.SyntaxKind.NullKeyword

/**
 * Is one `OR` arm pinned to the caller? Scoped when it binds a principal key on a non-caller value (`{ userId }`,
 * `{ ownerId: ctx.user.id }`), reads a context / principal reference (`{ teamId: ctx.teamId }`), or reads no
 * reference at all (`{ isPublic: true }`). An arm reading only bare / caller references (`{ teamId }`) is unscoped.
 */
function armScoped(arm: ts.Expression, tainted: ReadonlySet<string> | undefined): boolean {
  if (!ts.isObjectLiteralExpression(arm)) return isPrincipalRef(arm, tainted)
  let scoped = false,
    reads = false
  const value = (v: ts.Expression, key: string): void => {
    if (isStatic(v)) return
    if (ts.isObjectLiteralExpression(v)) return visitObj(v)
    reads = true
    const callerFree = !tainted || paramLineages(v, tainted).size === 0
    if (isPrincipalRef(v, tainted) || (isPrincipalKey(key) && callerFree)) scoped = true
  }
  const visitObj = (o: ts.ObjectLiteralExpression): void => {
    for (const p of o.properties) {
      if (ts.isShorthandPropertyAssignment(p)) value(p.name, p.name.text)
      else if (ts.isPropertyAssignment(p)) {
        const k = keyText(p.name)
        if (OR_KEYS.has(k)) continue // nested disjunctions are reported on their own
        if (ts.isArrayLiteralExpression(p.initializer))
          p.initializer.elements.forEach(el => value(el, k))
        else value(p.initializer, k)
      }
    }
  }
  visitObj(arm)
  return scoped || !reads
}

/** Disjunctive predicates under `root` with an arm lacking principal / context binding. */
function disjunctionsIn(root: ts.Node, tainted?: ReadonlySet<string>): DisjunctiveBranch[] {
  const out: DisjunctiveBranch[] = []
  const sf = root.getSourceFile()
  const at = (n: ts.Node, kind: DisjunctionKind): void => {
    const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
    out.push({ kind, file: sf.fileName, line })
  }
  const visit = (n: ts.Node): void => {
    if (
      ts.isPropertyAssignment(n) &&
      OR_KEYS.has(keyText(n.name)) &&
      ts.isArrayLiteralExpression(n.initializer) &&
      n.initializer.elements.length >= 2 &&
      n.initializer.elements.some(arm => !armScoped(arm, tainted))
    )
      at(n, 'or_array')
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind
      const kind: DisjunctionKind | undefined =
        op === ts.SyntaxKind.QuestionQuestionToken
          ? 'nullish'
          : op === ts.SyntaxKind.BarBarToken
            ? 'logical_or'
            : undefined
      const ctxSide = (e: ts.Expression): boolean => isPrincipalRef(e, tainted)
      const callerSide = (e: ts.Expression): boolean => isCallerInputRef(e, tainted)
      const mixed =
        (callerSide(n.left) && ctxSide(n.right)) || (ctxSide(n.left) && callerSide(n.right))
      if (kind && mixed) at(n, kind)
    }
    ts.forEachChild(n, visit)
  }
  visit(root)
  return out
}

/** Does `astTextOrNode` hold a disjunctive scope predicate with at least one arm lacking principal / scope binding? */
export function hasDisjunctiveUnscopedBranch(
  astTextOrNode: string | ts.Node,
  tainted?: ReadonlySet<string>,
): boolean {
  const root = typeof astTextOrNode === 'string' ? parseExpr(astTextOrNode) : astTextOrNode
  return root !== undefined && disjunctionsIn(root, tainted).length > 0
}

/** Identifiers a guard label names: the callee root and identifier arguments (`UseGuards(AuthGuard)`, `Guard(Flag.X)`). */
function labelIdents(e: ts.Expression): string[] {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    const p = n.parent
    const memberName = p && ts.isPropertyAccessExpression(p) && p.name === n
    if (ts.isIdentifier(n) && !memberName) out.add(n.text)
    if (!isFn(n)) ts.forEachChild(n, visit)
  }
  visit(e)
  return [...out]
}

/**
 * Guard implementation bodies reached UPWARD from route guard-chain labels: inline middleware arrows parse directly;
 * named guards resolve to their function (tRPC middleware, guard factories) or, for guard classes, `canActivate`.
 */
export function reachGuardBodies(
  labels: readonly string[],
  resolve: GuardBodyResolver,
): ts.FunctionLikeDeclaration[] {
  const out: ts.FunctionLikeDeclaration[] = []
  const seen = new Set<ts.Node>()
  const add = (fn: ts.FunctionLikeDeclaration): void => {
    if (seen.has(fn)) return
    seen.add(fn)
    out.push(fn)
  }
  for (const label of labels) {
    const e = parseExpr(label)
    if (!e) continue
    let inner: ts.Expression = e
    while (ts.isParenthesizedExpression(inner)) inner = inner.expression
    if (isFn(inner)) {
      add(inner)
      continue
    }
    for (const ident of labelIdents(e)) {
      const fns = resolve(ident)
      for (const fn of fns.length ? fns : resolve(ident, 'canActivate')) add(fn)
    }
  }
  return out
}

/** Deny-gate calls under `root` split by whether their caller lineage intersects `sinkLineage`. */
function gateLineage(
  root: ts.Node,
  tainted: ReadonlySet<string>,
  sinkLineage: ReadonlySet<string>,
) {
  let bound = 0,
    unjoined = 0
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const gate = denyGateShape(n, tainted)
      const lineage = gate ? paramLineages(n, tainted) : new Set<string>()
      if (gate && lineage.size > 0) {
        if (
          lineagesIntersect(lineage, sinkLineage) &&
          (gate.shape !== 'assertion' || gate.bindsResource)
        )
          bound += 1
        else if (!lineagesIntersect(lineage, sinkLineage)) unjoined += 1
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(root)
  return { bound, unjoined }
}

/**
 * Guard-body + ORM `where` predicate analysis over `scopes` (upward guard bodies and reached functions). With a
 * `sink` (and its scope's taint), deny gates are split by parameter lineage: a membership check on
 * `input.organizationId` never counts as binding a sink keyed by `input.environmentId`.
 */
export function analyzeGuardAndWherePredicates(input: {
  readonly scopes: readonly PredicateScope[]
  readonly guardBodies?: number
  readonly sink?: { readonly node: ts.Node; readonly tainted: ReadonlySet<string> } | undefined
}): GuardPredicateReport {
  const disjunctive = input.scopes
    .filter(s => hasDisjunctiveUnscopedBranch(s.node, s.tainted))
    .flatMap(s => disjunctionsIn(s.node, s.tainted))
  let lineageBoundGates = 0,
    unjoinedGates = 0
  if (input.sink) {
    const sinkLineage = paramLineages(input.sink.node, input.sink.tainted)
    for (const s of input.scopes) {
      const r = gateLineage(s.node, s.tainted ?? input.sink.tainted, sinkLineage)
      lineageBoundGates += r.bound
      unjoinedGates += r.unjoined
    }
  }
  return { disjunctive, guardBodies: input.guardBodies ?? 0, lineageBoundGates, unjoinedGates }
}

/** Is `x` a key / member-name slot (never a value read)? */
const nameSlot = (x: ts.Node): boolean =>
  (ts.isPropertyAccessExpression(x.parent) || ts.isPropertyAssignment(x.parent)) &&
  (x.parent as ts.PropertyAccessExpression | ts.PropertyAssignment).name === x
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
        const segs = accessSegments(p)
        hit = segs !== undefined && tainted.has(segs[0]!)
      } else hit = !(ts.isPropertyAssignment(p) && p.name === x)
    }
    ts.forEachChild(x, visit)
  }
  visit(n)
  return hit
}
/** Dotted caller lineages `n` reads, rooted at tainted names (`input.organizationId`, bare `teamId`). */
export function paramLineages(n: ts.Node, tainted: ReadonlySet<string>): Set<string> {
  const out = new Set<string>()
  const visit = (x: ts.Node): void => {
    if (ts.isIdentifier(x) && tainted.has(x.text) && !nameSlot(x)) {
      let cur: ts.Node = x,
        path = x.text
      while (ts.isPropertyAccessExpression(cur.parent) && cur.parent.expression === cur) {
        cur = cur.parent
        path += `.${(cur as ts.PropertyAccessExpression).name.text}`
      }
      out.add(path)
      return
    }
    ts.forEachChild(x, visit)
  }
  visit(n)
  return out
}
/** Lineage intersection: equal paths, or one a whole-object prefix (`input` vs `input.id`); siblings never join. */
export const lineagesIntersect = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  [...a].some(x => [...b].some(y => x === y || y.startsWith(`${x}.`) || x.startsWith(`${y}.`)))
