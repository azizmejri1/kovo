/**
 * Upward guard-body + disjunctive-predicate analyzer (syntax-only, `ts.createSourceFile`, never a type checker).
 *
 * {@link reachGuardBodies} walks UPWARD from a route's guard chain (route-IR `guardChain` labels: tRPC `.use(...)`
 * middleware, NestJS `@UseGuards(...)` classes via their `canActivate`, inline middleware arrows) into the guard
 * implementation bodies through a caller-supplied resolver (the sink call graph's import resolution).
 * {@link analyzeGuardAndWherePredicates} then inspects those bodies and the reached service functions for DISJUNCTIVE
 * scope predicates where at least one arm is caller-chosen, by AST parameter / taint provenance only (never identifier
 * vocabulary; unknown provenance stays scoped):
 *  - ORM `OR` / `$or` / TypeORM `where: [..]` arrays with an arm reading caller input and no context / principal value;
 *  - `??` / `||` fallbacks where a caller-input operand overrides a context / principal scope (`input.teamId ?? ctx.teamId`).
 * Conjunctive scope (`AND: [{ id, organizationId }]`) is never flagged. Bounded by AST size; no eval, no network.
 */
import ts from 'typescript'
import {
  accessSegments,
  denyGateShape,
  isCallerInputRef,
  isFn,
  isPrincipalRef,
} from './privilege-tier-lattice.ts'

export type DisjunctionKind = 'or_array' | 'logical_or' | 'nullish'
/** One disjunctive predicate with a caller-chosen arm (`node`: the `OR` property / binary expression). */
export interface DisjunctiveBranch {
  readonly kind: DisjunctionKind
  readonly file: string
  readonly line: number
  readonly node: ts.Node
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
/** Is `n` a key / member-name slot or a callee position (never a value read)? */
const nonValueSlot = (n: ts.Node): boolean => {
  const p = n.parent
  return (
    ((ts.isPropertyAccessExpression(p) || ts.isPropertyAssignment(p)) && p.name === n) ||
    (ts.isCallExpression(p) && p.expression === n)
  )
}
/**
 * Is one disjunctive arm caller-chosen? It reads a caller-input reference (a `tainted` root, else an input container)
 * and no principal / context reference (`{ teamId: input.teamId }`). Static arms (`{ isPublic: true }`), context-bound
 * arms (`{ ownerId: ctx.user.id }`) and arms of unknown provenance (`{ teamId }` with no taint) are never caller-chosen.
 */
function armCallerChosen(arm: ts.Node, tainted: ReadonlySet<string> | undefined): boolean {
  let caller = false,
    context = false
  const classify = (e: ts.Expression): void => {
    if (isPrincipalRef(e, tainted)) context = true
    else if (isCallerInputRef(e, tainted)) caller = true
  }
  const visit = (n: ts.Node): void => {
    if (ts.isPropertyAssignment(n) && OR_KEYS.has(keyText(n.name))) return // nested: reported on its own
    if (ts.isShorthandPropertyAssignment(n)) return classify(n.name)
    const ref = ts.isIdentifier(n) || ts.isPropertyAccessExpression(n)
    const maximal = !ts.isPropertyAccessExpression(n.parent) || n.parent.name === n
    if (ref && maximal && !nonValueSlot(n)) return classify(n)
    ts.forEachChild(n, visit)
  }
  visit(arm)
  return caller && !context
}
/** Arms of a disjunctive ORM predicate: `OR` / `$or: [..]`, or a TypeORM `where: [{..}, {..}]` array. */
function orArms(n: ts.Node): readonly ts.Expression[] {
  if (!ts.isPropertyAssignment(n) || !ts.isArrayLiteralExpression(n.initializer)) return []
  const k = keyText(n.name),
    els = n.initializer.elements
  const typeOrm = k === 'where' && els.every(ts.isObjectLiteralExpression)
  return (OR_KEYS.has(k) || typeOrm) && els.length >= 2 ? els : []
}

/** Disjunctive predicates under `root` with a caller-chosen arm. */
function disjunctionsIn(root: ts.Node, tainted?: ReadonlySet<string>): DisjunctiveBranch[] {
  const out: DisjunctiveBranch[] = []
  const sf = root.getSourceFile()
  const at = (n: ts.Node, kind: DisjunctionKind): void => {
    const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
    out.push({ kind, file: sf.fileName, line, node: n })
  }
  const visit = (n: ts.Node): void => {
    if (orArms(n).some(arm => armCallerChosen(arm, tainted))) at(n, 'or_array')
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
  const perScope = input.scopes.map(s => disjunctionsIn(s.node, s.tainted))
  let lineageBoundGates = 0,
    unjoinedGates = 0
  const sink = input.sink
  if (sink) {
    const sinkLineage = paramLineages(sink.node, sink.tainted)
    input.scopes.forEach((s, i) => {
      const r = gateLineage(s.node, s.tainted ?? sink.tainted, sinkLineage)
      // A gate in a scope holding a caller-chosen disjunction (its lookup admits that arm) never binds the sink.
      if (perScope[i]!.length === 0) lineageBoundGates += r.bound
      unjoinedGates += r.unjoined
    })
  }
  return {
    disjunctive: perScope.flat(),
    guardBodies: input.guardBodies ?? 0,
    lineageBoundGates,
    unjoinedGates,
  }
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
function paramLineages(n: ts.Node, tainted: ReadonlySet<string>): Set<string> {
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
const lineagesIntersect = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  [...a].some(x => [...b].some(y => x === y || y.startsWith(`${x}.`) || x.startsWith(`${y}.`)))
