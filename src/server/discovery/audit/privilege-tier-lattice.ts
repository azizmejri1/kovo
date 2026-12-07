/** C21 privilege-tier lattice + syntax-only deny-gate shapes (split from `sink-callgraph-binder.ts`); a resource-binding
 * gate consumes a principal / context root AND a caller target, and input / schema validators never gate. */
import ts from 'typescript'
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
/** Caller role ladder (owned by the policy extractor): most privileged first; ranks `<= adminRank` are admin/owner. */
export interface RoleLadder {
  readonly roles: readonly string[]
  readonly adminRank: number
}
/** Structural guard evidence: `role` (ranked ONLY on the caller's {@link RoleLadder}), `identity_gate` (identity alone ->
 * `authenticated`), `resource_binding` (identity x resource -> `tenant_member`), `step_up` (`step_up_mfa`),
 * `capability_gate` (guard factory pinned to a fixed capability `Guard(Flag.X)` -> `tenant_admin_or_owner`). */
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
export const isFn = (n: ts.Node): n is ts.FunctionLikeDeclaration =>
  ts.isFunctionDeclaration(n) ||
  ts.isFunctionExpression(n) ||
  ts.isArrowFunction(n) ||
  ts.isMethodDeclaration(n)
export const stripTrivia = (e: ts.Expression): ts.Expression => {
  let cur = e
  while (ts.isParenthesizedExpression(cur) || ts.isAwaitExpression(cur) || ts.isAsExpression(cur))
    cur = cur.expression
  return cur
}
const isLiteralArg = (a: ts.Expression): boolean =>
  ts.isStringLiteralLike(a) || ts.isNumericLiteral(a) || ts.isTemplateExpression(a)
const isLiteralList = (a: ts.Expression): boolean =>
  ts.isArrayLiteralExpression(a) && a.elements.length > 0 && a.elements.every(isLiteralArg)
/** Lookup evidence: a literal arg is OPAQUE (no evidence); >= 2 references bind identity x resource, else identity. */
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
export function presenceOperand(cond: ts.Expression): ts.Expression | undefined {
  const c = stripTrivia(cond)
  if (ts.isPrefixUnaryExpression(c) && c.operator === ts.SyntaxKind.ExclamationToken)
    return stripTrivia(c.operand)
  if (!ts.isBinaryExpression(c) || !PRESENCE_OPS.has(c.operatorToken.kind)) return undefined
  const nullish = (x: ts.Expression): boolean =>
    x.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(x) && x.text === 'undefined')
  return nullish(c.right) ? stripTrivia(c.left) : nullish(c.left) ? stripTrivia(c.right) : undefined
}
/** A statement that denies: `throw`, or a `return` / block ending in one (incl. `return res.status(..)`). */
export const denies = (st: ts.Statement): boolean =>
  ts.isThrowStatement(st) ||
  ts.isReturnStatement(st) ||
  (ts.isBlock(st) && st.statements.some(x => ts.isThrowStatement(x) || ts.isReturnStatement(x)))
/** Caller-input containers on a request / procedure / action argument (`req.body.x`, `input.x`, `parsedInput.x`). */
const INPUT_SEGMENTS: ReadonlySet<string> = new Set(
  'body query params input parsedInput args headers cookies'.split(' '),
)
/** Access-chain segments of a reference (`ctx.user.id` -> `ctx user id`); undefined for non-references. */
export function accessSegments(e: ts.Expression): string[] | undefined {
  const segs: string[] = []
  let cur = stripTrivia(e)
  for (;;) {
    if (ts.isNonNullExpression(cur) || ts.isParenthesizedExpression(cur)) cur = cur.expression
    else if (ts.isPropertyAccessExpression(cur)) {
      segs.unshift(cur.name.text)
      cur = cur.expression
    } else if (ts.isElementAccessExpression(cur)) cur = cur.expression
    else break
  }
  if (ts.isIdentifier(cur)) return [cur.text, ...segs]
  return cur.kind === ts.SyntaxKind.ThisKeyword ? ['this', ...segs] : undefined
}
/** Reference leaves of call arguments: tuple arrays flattened (`[id, ZId]`), literals / objects / callbacks dropped. */
const refLeaves = (args: readonly ts.Expression[]): ts.Expression[] =>
  args.flatMap(a => {
    const e = stripTrivia(a)
    if (ts.isArrayLiteralExpression(e)) return refLeaves(e.elements)
    return ts.isObjectLiteralExpression(e) || isFn(e) || isLiteralArg(e) ? [] : [e]
  })
/** A literal token argument, directly or inside a tuple / list array (`'admin'`, `['ADMIN']`, `[id, 'read']`). */
const hasLiteralToken = (a: ts.Expression): boolean => {
  const e = stripTrivia(a)
  return isLiteralArg(e) || (ts.isArrayLiteralExpression(e) && e.elements.some(hasLiteralToken))
}
/** Root expression of a method receiver chain (`z.string().min(1).parse` -> `z`, `Body.safeParse` -> `Body`). */
function receiverRoot(callee: ts.Expression): ts.Expression | undefined {
  if (!ts.isPropertyAccessExpression(callee)) return undefined
  let cur: ts.Expression = callee.expression
  while (
    ts.isPropertyAccessExpression(cur) ||
    ts.isCallExpression(cur) ||
    ts.isNonNullExpression(cur)
  )
    cur = cur.expression
  return cur
}
/** How a function binds each name it declares: `param`, or `local` (its own `var` / `let` / `const`, never nested fns'). */
type BindingKind = 'param' | 'local'
const BINDINGS = new WeakMap<ts.Node, ReadonlyMap<string, BindingKind>>()
function bindingsOf(fn: ts.FunctionLikeDeclaration): ReadonlyMap<string, BindingKind> {
  const hit = BINDINGS.get(fn)
  if (hit) return hit
  const out = new Map<string, BindingKind>()
  const bind = (n: ts.BindingName, kind: BindingKind): void => {
    if (ts.isIdentifier(n)) {
      if (!out.has(n.text)) out.set(n.text, kind)
    } else for (const el of n.elements) if (!ts.isOmittedExpression(el)) bind(el.name, kind)
  }
  for (const p of fn.parameters) bind(p.name, 'param')
  const visit = (x: ts.Node): void => {
    if (ts.isVariableDeclaration(x)) bind(x.name, 'local')
    if (!isFn(x)) ts.forEachChild(x, visit)
  }
  if (fn.body) ts.forEachChild(fn.body, visit)
  BINDINGS.set(fn, out)
  return out
}
/** Binding of a reference root in its innermost declaring function; `undefined` = module-level / imported / free. */
function rootBinding(a: ts.Expression): BindingKind | undefined {
  const root = accessSegments(a)?.[0]
  if (!root) return undefined
  for (let n: ts.Node | undefined = a.parent; n; n = n.parent) {
    const kind = isFn(n) ? bindingsOf(n).get(root) : undefined
    if (kind) return kind
  }
  return undefined
}
/** A reference rooted outside every enclosing function scope: a module-level / imported constant, never call data. */
function isNonLocalConstant(a: ts.Expression): boolean {
  const root = accessSegments(a)?.[0]
  return root !== undefined && root !== 'this' && rootBinding(a) === undefined
}
/** Roots the scope invokes member methods on (`c.json(..)`, `c.req.valid(..)`): framework objects, cached per function. */
const INVOKED = new WeakMap<ts.Node, ReadonlySet<string>>()
function invokedRoots(n: ts.Node): ReadonlySet<string> {
  const scope = ts.findAncestor(n, isFn) ?? n.getSourceFile()
  const hit = INVOKED.get(scope)
  if (hit) return hit
  const out = new Set<string>()
  const visit = (x: ts.Node): void => {
    if (ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression)) {
      const root = accessSegments(x.expression)?.[0]
      if (root) out.add(root)
    }
    ts.forEachChild(x, visit)
  }
  visit(scope)
  INVOKED.set(scope, out)
  return out
}
/**
 * Caller input as received (an input-container read or a tainted parameter), never a value derived from it locally. A
 * whole tainted parameter the scope invokes methods on (`resolveUserId(c)` beside `c.json(..)`) is the framework request
 * object itself (session / headers), handed over whole: never decoded caller data, so never a shape check over input.
 */
function isDirectCallerInput(a: ts.Expression, tainted: Taint): boolean {
  const segs = accessSegments(a)
  if (!segs || isPrincipalRef(a, tainted)) return false
  if (segs.some(seg => INPUT_SEGMENTS.has(seg))) return true
  if (segs.length === 1 && invokedRoots(a).has(segs[0]!)) return false
  return rootBinding(a) === 'param' && tainted?.has(segs[0]!) === true
}
/**
 * Input / schema validation call, purely by provenance (never callee or schema vocabulary): every value it consumes
 * (reference arguments with tuple arrays flattened, plus the method receiver chain root) is caller input as received or
 * a non-local constant, with no principal / context reference, no locally derived value and no literal token. Authorization needs an identity fact, so a call
 * deciding on caller input and constants alone only checks the input's shape (`validateInputs([id, ZId])`,
 * `Body.safeParse(input)`, `z.string().parse(input.id)`); `validateOwnership(user, doc)` consumes local values and stays
 * a gate.
 */
function isInputOnlyCall(c: ts.CallExpression, tainted: Taint): boolean {
  const leaves = refLeaves(c.arguments)
  if (leaves.length === 0 || c.arguments.some(hasLiteralToken)) return false
  const recv = receiverRoot(c.expression)
  const values = recv ? [...leaves, recv] : leaves
  if (values.some(v => isPrincipalRef(v, tainted))) return false
  return values.every(v => isDirectCallerInput(v, tainted) || isNonLocalConstant(v))
}
/** Roots a function reads caller input THROUGH (`req.body`, `req.params`): request envelopes, cached per function. */
const ENVELOPES = new WeakMap<ts.Node, ReadonlySet<string>>()
function envelopeRoots(n: ts.Node): ReadonlySet<string> {
  const scope = ts.findAncestor(n, isFn) ?? n.getSourceFile()
  const hit = ENVELOPES.get(scope)
  if (hit) return hit
  const out = new Set<string>()
  const visit = (x: ts.Node): void => {
    if (ts.isPropertyAccessExpression(x) && INPUT_SEGMENTS.has(x.name.text)) {
      const root = accessSegments(x.expression)?.[0]
      if (root) out.add(root)
    }
    ts.forEachChild(x, visit)
  }
  visit(scope)
  ENVELOPES.set(scope, out)
  return out
}
/**
 * A non-caller principal / context reference, purely by caller-taint provenance (never identifier vocabulary). Only with
 * caller taint known: a server-populated member of a request envelope the scope reads caller input through (`req.user.id`
 * beside `req.body`), or any function-local root outside `tainted` (`ctx.user.id`, `orgId` the caller never supplied).
 * Without taint the provenance is unknown and nothing is a principal (fail-closed); module-level constants never are.
 */
export function isPrincipalRef(a: ts.Expression, tainted?: ReadonlySet<string>): boolean {
  const segs = tainted && accessSegments(a)
  if (!segs || segs.some(s => INPUT_SEGMENTS.has(s))) return false
  const root = segs[0]!
  if (segs.length >= 3 && envelopeRoots(a).has(root)) return true
  return !tainted.has(root) && !isNonLocalConstant(a)
}
const keyOf = (el: ts.BindingElement): string | undefined => {
  const k = el.propertyName ?? el.name
  return ts.isIdentifier(k) || ts.isStringLiteral(k) ? k.text : undefined
}
const namesOf = (n: ts.BindingName): string[] =>
  ts.isIdentifier(n)
    ? [n.text]
    : n.elements.flatMap(e => (ts.isOmittedExpression(e) ? [] : namesOf(e.name)))
/**
 * Caller-tainted names an entry parameter binds. A destructured parameter that unpacks an input container
 * (`{ ctx, input }`) carries caller data only through those containers; its sibling bindings are framework context.
 * Any other parameter is caller data as a whole. Structural (the shared input-container slots), never parameter names.
 */
export function callerParamNames(p: ts.ParameterDeclaration): string[] {
  if (!ts.isObjectBindingPattern(p.name)) return namesOf(p.name)
  const inputs = p.name.elements.filter(el => INPUT_SEGMENTS.has(keyOf(el) ?? ''))
  return inputs.length > 0 ? inputs.flatMap(el => namesOf(el.name)) : namesOf(p.name)
}
/** A caller-input reference: rooted at a `tainted` name when known, else read through an input container (`input.x`). */
export function isCallerInputRef(a: ts.Expression, tainted?: ReadonlySet<string>): boolean {
  const segs = accessSegments(a)
  if (!segs || isPrincipalRef(a, tainted)) return false
  return tainted?.has(segs[0]!) === true || segs.some(s => INPUT_SEGMENTS.has(s))
}
type Taint = ReadonlySet<string> | undefined
const refTainted = (a: ts.Expression, tainted: Taint): boolean =>
  !tainted || tainted.has(accessSegments(a)?.[0] ?? '')
/** Identity x resource binding: >= 1 principal / context reference AND >= 1 caller target reference. */
function bindsPrincipalAndTarget(refs: readonly ts.Expression[], tainted?: Taint): boolean {
  const principal = refs.some(a => isPrincipalRef(a, tainted))
  return principal && refs.some(a => !isPrincipalRef(a, tainted) && refTainted(a, tainted))
}
/** Caller taint of functions the sink call graph reached (union over entries), keyed by AST node. */
const REACHED_TAINT = new WeakMap<ts.Node, Set<string>>()
/** Record `fn`'s caller-tainted locals (the call-graph walk); {@link denyGateShape} reads them when not given taint. */
export function recordReachedTaint(fn: ts.Node, tainted: ReadonlySet<string>): void {
  const cur = REACHED_TAINT.get(fn)
  if (cur) for (const t of tainted) cur.add(t)
  else REACHED_TAINT.set(fn, new Set(tainted))
}
const reachedTaintOf = (c: ts.Node): ReadonlySet<string> | undefined => {
  for (let n: ts.Node | undefined = c.parent; n; n = n.parent) {
    const t = isFn(n) ? REACHED_TAINT.get(n) : undefined
    if (t) return t
  }
  return undefined
}
/** Structural shape of a call whose outcome can only deny the request (see {@link denyGateShape}). */
export interface DenyGateCall {
  readonly shape: 'assertion' | 'decision' | 'lookup'
  readonly bindsResource: boolean // identity x resource: a principal / context root AND a caller target
}
/** The function / source-file scope a call lives in (where its result binding can be deny-tested). */
const scopeOf = (n: ts.Node): ts.Node =>
  ts.findAncestor(n.parent, x => isFn(x) || ts.isSourceFile(x)) ?? n.getSourceFile()
/**
 * Deny-gate shape of `c`, purely from syntax (input-only calls never gate; object-literal / callback args never reference):
 *  - `assertion`: result discarded (`await assertX(a, b)`) and >= 2 references, or a reference plus a literal token;
 *  - `decision`: inside the condition of an `if` that denies (`if (!(await svc.canEdit(d, u))) throw`);
 *  - `lookup`: initializes a local a deny gate in the same scope presence-tests (`if (!m) throw`).
 * `bindsResource` needs a principal / context root AND a caller target (`tainted`, when known, pins caller roots).
 */
export function denyGateShape(
  c: ts.CallExpression,
  taint?: ReadonlySet<string>,
): DenyGateCall | undefined {
  const tainted = taint ?? reachedTaintOf(c)
  if (isInputOnlyCall(c, tainted)) return undefined
  const refArgs = c.arguments.filter(
    a => !ts.isObjectLiteralExpression(a) && !isFn(a) && !isLiteralArg(a) && !isLiteralList(a),
  )
  const refs = refArgs.length
  const bindsResource = bindsPrincipalAndTarget(refArgs, tainted)
  const gate = ts.findAncestor(c, ts.isIfStatement)
  const inCond = gate && c.pos >= gate.expression.pos && c.end <= gate.expression.end
  if (inCond && denies(gate.thenStatement)) return { shape: 'decision', bindsResource }
  let p: ts.Node = c.parent
  while (ts.isAwaitExpression(p) || ts.isParenthesizedExpression(p) || ts.isAsExpression(p))
    p = p.parent
  const asserted = refs >= 2 || (refs >= 1 && c.arguments.length > refs)
  if (ts.isExpressionStatement(p))
    return asserted ? { shape: 'assertion', bindsResource } : undefined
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
