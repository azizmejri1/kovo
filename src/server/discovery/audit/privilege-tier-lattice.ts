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
/** Parameter names that carry framework context / principal state, never caller data. */
export const NON_CALLER_PARAMS: ReadonlySet<string> = new Set(
  'ctx context res reply response next session info h c'.split(' '),
)
/** Caller-input containers on a request / procedure argument (`req.body.x`, `input.x`). */
const INPUT_SEGMENTS: ReadonlySet<string> = new Set(
  'body query params input args headers cookies'.split(' '),
)
/** Input / schema validator callee or schema constant (`validateInputs`, `safeParse`, `z.string()`, `ZId`, `UserSchema`). */
const VALIDATOR_RE = /^(?:validate|parse|safeParse|assertValid)/
const SCHEMA_RE = /^Z[A-Z0-9]\w*$|Schema$/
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
/** Schema constant / `z.*` chain anywhere along a receiver / call chain (`z.string().parse`, `UserSchema.parse`, `[id, ZId]`). */
const schemaRef = (a: ts.Expression): boolean => {
  const e = stripTrivia(a)
  if (ts.isArrayLiteralExpression(e)) return e.elements.some(schemaRef)
  if (ts.isIdentifier(e)) return e.text === 'z' || SCHEMA_RE.test(e.text)
  if (ts.isPropertyAccessExpression(e) && SCHEMA_RE.test(e.name.text)) return true
  const hop =
    ts.isPropertyAccessExpression(e) || ts.isCallExpression(e) || ts.isNonNullExpression(e)
  return hop && schemaRef(e.expression)
}
/** Input / schema validation call: validator callee name, `z.*` / `*Schema` receiver, or a schema-constant argument. */
function isValidatorCall(c: ts.CallExpression): boolean {
  const e = c.expression
  const leaf = ts.isPropertyAccessExpression(e) ? e.name.text : ts.isIdentifier(e) ? e.text : ''
  return VALIDATOR_RE.test(leaf) || schemaRef(e) || c.arguments.some(schemaRef)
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
 * A non-caller principal / context reference, purely by provenance (never identifier vocabulary): a framework context
 * root (`ctx.user.id`, `session.userId`); a server-populated member of a request envelope the scope reads caller input
 * through (`req.user.id` beside `req.body`); or, with caller taint known, any root outside `tainted` (`orgId` the
 * caller never supplied). Unknown provenance is never a principal (conservative).
 */
export function isPrincipalRef(a: ts.Expression, tainted?: ReadonlySet<string>): boolean {
  const segs = accessSegments(a)
  if (!segs || segs.some(s => INPUT_SEGMENTS.has(s))) return false
  const root = segs[0]!
  if (NON_CALLER_PARAMS.has(root) || (segs.length >= 3 && envelopeRoots(a).has(root))) return true
  return tainted !== undefined && !tainted.has(root)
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
 * Deny-gate shape of `c`, purely from syntax (validators never gate; object-literal / callback args never reference):
 *  - `assertion`: result discarded (`await assertX(a, b)`) and >= 2 references, or a reference plus a literal token;
 *  - `decision`: inside the condition of an `if` that denies (`if (!(await svc.canEdit(d, u))) throw`);
 *  - `lookup`: initializes a local a deny gate in the same scope presence-tests (`if (!m) throw`).
 * `bindsResource` needs a principal / context root AND a caller target (`tainted`, when known, pins caller roots).
 */
export function denyGateShape(
  c: ts.CallExpression,
  taint?: ReadonlySet<string>,
): DenyGateCall | undefined {
  if (isValidatorCall(c)) return undefined
  const tainted = taint ?? reachedTaintOf(c)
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
