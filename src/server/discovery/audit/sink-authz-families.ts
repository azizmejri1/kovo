/**
 * AuthZ sink families of the C21 `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM): parameter-bound ORM
 * tenant scope (`unscoped_orm_access` / `secondary_fk_binding`, incl. disjunctive `OR` branches and global unique-key
 * mutations), all-path step-up dominance over second-factor writes and account teardown (`step_up_factor_omission`),
 * unverified identity merges, and cross-file Surface Cohort role-tier divergence (`weak_or_missing_role_guard`).
 * Structural grammar only (framework / ORM shapes, no app nouns); hypotheses are kernel leads, never findings.
 */
import ts from 'typescript'
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import type { AuthHypothesisExtra } from './sink-auth-family.ts'
import * as dao from './data-access-obligations.ts'
import * as cg from './sink-callgraph-binder.ts'
import type * as sei from './sink-entry-index.ts'
import type { RouteMatchTier } from './sink-template-compile.ts'
import type { SinkEntrypointKind, SinkHypothesisKind } from './sink-hypothesis-compiler.ts'
import { denies } from './privilege-tier-lattice.ts'
import { surfaceCohortKey } from './policy-surface-cohorts.ts'

const PK_OPS = new Set(
  'findUnique findUniqueOrThrow findFirst findFirstOrThrow update upsert delete findOne findOneBy'
    .split(' ')
    .concat('findOneOrFail findOneByOrFail softDelete remove deleteMany updateMany'.split(' ')),
)
const WRITE_OPS = new Set('create createMany update updateMany upsert save insert'.split(' '))

export const EQ_OPS = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])

/** A structural deny gate (`cg.denyGateShape`) that is not itself an ORM data operation (`repo.update(id, data)`). */
export const gateCall = (c: ts.CallExpression, op: string): cg.DenyGateCall | undefined =>
  PK_OPS.has(op) || WRITE_OPS.has(op) ? undefined : cg.denyGateShape(c)

export const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
export const callsIn = (n: ts.Node): ts.CallExpression[] => {
  const out: ts.CallExpression[] = []
  const visit = (x: ts.Node): void => {
    if (ts.isCallExpression(x)) out.push(x)
    ts.forEachChild(x, visit)
  }
  visit(n)
  return out
}
export const calleeOf = (c: ts.CallExpression, sf: ts.SourceFile): string =>
  c.expression.getText(sf).replace(/\s+/g, '').replace(/\?\./g, '.')
export const objArg = (c: ts.CallExpression, i = 0): ts.ObjectLiteralExpression | undefined => {
  const a = c.arguments[i]
  return a && ts.isObjectLiteralExpression(a) ? a : undefined
}
export const keyOf = (p: ts.ObjectLiteralElementLike, sf: ts.SourceFile): string =>
  p.name ? p.name.getText(sf).replace(/['"]/g, '') : ''
export const keysOf = (o: ts.Node, sf: ts.SourceFile): string[] =>
  ts.isObjectLiteralExpression(o) ? o.properties.map(p => keyOf(p, sf)) : []
export function propOf(
  o: ts.Node | undefined,
  key: string,
  sf: ts.SourceFile,
): ts.Expression | undefined {
  if (!o || !ts.isObjectLiteralExpression(o)) return undefined
  const p = o.properties.find(q => keyOf(q, sf) === key)
  if (p && ts.isPropertyAssignment(p)) return p.initializer
  return p && ts.isShorthandPropertyAssignment(p) ? p.name : undefined
}
/** Caller-tainted names referenced by `e` (`input.teamId` -> `teamId`; property-name slots excluded). */
export function taintedNames(e: ts.Node, tainted: ReadonlySet<string>): string[] {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    const p = n.parent
    const nameSlot =
      (ts.isPropertyAccessExpression(p) || ts.isPropertyAssignment(p)) && p.name === n
    if (ts.isIdentifier(n) && tainted.has(n.text) && !nameSlot) {
      out.add(ts.isPropertyAccessExpression(p) && p.expression === n ? p.name.text : n.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(e)
  return [...out]
}
const resultVar = (c: ts.Node): string | undefined => {
  let p: ts.Node | undefined = c.parent
  while (p && (ts.isAwaitExpression(p) || ts.isParenthesizedExpression(p))) p = p.parent
  return p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name) ? p.name.text : undefined
}
const secondaryFk = (k: string): boolean =>
  dao.isFkLikeField(k) && dao.SECONDARY_FK_STEMS.has(dao.fieldStem(k))

export interface Entry {
  readonly rec: RouteGuardIRRecord
  readonly kind: SinkEntrypointKind
  readonly operationKey: string
  readonly name: string
  readonly inputKeys: readonly string[]
  readonly reached: readonly cg.ReachedFn[]
  readonly mutation: boolean
  readonly shape?: sei.RequestShapeHints
  tier: cg.PrivilegeTier
}
interface Site {
  readonly r: cg.ReachedFn
  readonly sf: ts.SourceFile
  readonly c: ts.CallExpression
  readonly callee: string
  readonly parts: readonly string[]
  readonly op: string
}
interface At {
  readonly file: string
  readonly depth: number
}
export type Emit = (
  k: SinkHypothesisKind,
  at: At,
  line: number,
  unbound: readonly string[],
  why: string,
  extra?: AuthHypothesisExtra & { readonly routeMatchTier?: RouteMatchTier },
) => void

export function sitesOf(e: Entry, g: cg.SinkCallGraph): Site[] {
  return e.reached.flatMap(r => {
    const sf = g.sourceFile(r.file)!
    return callsIn(r.node).map(c => {
      const callee = calleeOf(c, sf)
      const parts = callee.split('.')
      return { r, sf, c, callee, parts, op: parts[parts.length - 1] ?? '' }
    })
  })
}

/** Parameter-bound dominance: does any check in the reach set (other than `sink`) consume `names`? */
function dominated(
  names: ReadonlySet<string>,
  e: Entry,
  g: cg.SinkCallGraph,
  sink: ts.Node,
): boolean {
  if (names.size === 0) return false
  return e.reached.some(r => {
    const sf = g.sourceFile(r.file)!
    const hits = (n: ts.Node): boolean => cg.consumesTaint(n, names, r.tainted)
    let found = false
    const visit = (n: ts.Node): void => {
      if (found || n === sink) return
      if (ts.isCallExpression(n) && n.arguments.some(hits)) {
        const where = propOf(objArg(n), 'where', sf)
        const scoped =
          where && dao.tenantStemsIn(keysOf(where, sf).join(' ')).length > 0 && hits(where)
        // A resource-binding assertion, or a deny-tested decision / lookup, consuming the names.
        const gate = gateCall(n, calleeOf(n, sf).split('.').pop() ?? '')
        found =
          Boolean(scoped) ||
          (gate !== undefined && (gate.shape !== 'assertion' || gate.bindsResource))
      } else if (ts.isBinaryExpression(n) && EQ_OPS.has(n.operatorToken.kind) && hits(n)) {
        found = dao.tenantStemsIn(n.getText(sf)).length > 0
      }
      if (!found) ts.forEachChild(n, visit)
    }
    if (r.node.body) visit(r.node.body)
    return found
  })
}

/** `repo.createQueryBuilder(..).where(..).andWhere(..)` filtering by a caller id and no tenant column. */
function queryBuilderSite(s: Site, e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  let chain: ts.Node = s.c
  const clauses: string[] = []
  while (ts.isPropertyAccessExpression(chain.parent) && ts.isCallExpression(chain.parent.parent)) {
    const call: ts.CallExpression = chain.parent.parent
    const member = chain.parent.name.text
    if (member === 'where' || member === 'andWhere')
      clauses.push(call.arguments.map(a => a.getText(s.sf)).join(' '))
    chain = call
  }
  const bound = taintedNames(chain, s.r.tainted)
  // An ANDed clause scopes the query only when every disjunctive (`OR` / `||`) branch of it carries a tenant column.
  const scoped = clauses.some(cl =>
    cl.split(/\bOR\b|\|\|/i).every(b => dao.tenantStemsIn(b).length > 0),
  )
  if (!clauses.length || scoped || !bound.length) return
  if (dominated(new Set([...bound, resultVar(chain) ?? '']), e, g, chain)) return
  const why = `query builder in ${s.r.name} filters by caller id without a tenant predicate`
  emit('unscoped_orm_access', s.r, lineOf(s.sf, s.c), bound, why)
}

/** Caller-supplied secondary FKs a write binds: direct keys, nested `connect`/`set`, DTO spreads. */
function boundFks(data: ts.Expression, s: Site, inputKeys: readonly string[]): string[] {
  const dto = inputKeys.filter(secondaryFk)
  const tainted = (n: ts.Node): boolean => taintedNames(n, s.r.tainted).length > 0
  if (!ts.isObjectLiteralExpression(data)) return tainted(data) ? dto : []
  const fks: string[] = []
  for (const p of data.properties) {
    const key = keyOf(p, s.sf)
    const val = propOf(data, key, s.sf)
    if (ts.isSpreadAssignment(p) && tainted(p.expression)) fks.push(...dto)
    if (val && secondaryFk(key) && tainted(val)) fks.push(key)
    const rel = dao.SECONDARY_FK_STEMS.has(dao.fieldStem(key))
    const nested = rel ? (propOf(val, 'connect', s.sf) ?? propOf(val, 'set', s.sf)) : undefined
    if (nested && tainted(nested)) fks.push(`${key}.connect`)
  }
  return [...new Set(fks)]
}

const MUTATING_LOOKUP = new Set(
  'update upsert delete updateMany deleteMany softDelete remove'.split(' '),
)
const OR_KEYS = new Set(['OR', '$or'])
/** Disjunctive branches of a `where`: Prisma `OR: [..]`, Mongo `$or`, a TypeORM `where: [..]` array. */
function orBranches(where: ts.Node, sf: ts.SourceFile): ts.Node[] {
  if (ts.isArrayLiteralExpression(where)) return [...where.elements]
  const or = [...OR_KEYS].map(k => propOf(where, k, sf)).find(Boolean)
  return or && ts.isArrayLiteralExpression(or) ? [...or.elements] : []
}
const restOf = (where: ts.Node, sf: ts.SourceFile): ts.ObjectLiteralElementLike[] =>
  ts.isObjectLiteralExpression(where)
    ? where.properties.filter(p => !OR_KEYS.has(keyOf(p, sf)))
    : []
const uniqueCache = new WeakMap<cg.SinkCallGraph, ReadonlySet<string>>()
const uniquesOf = (g: cg.SinkCallGraph): ReadonlySet<string> => {
  const hit = uniqueCache.get(g) ?? dao.schemaUniqueFields(g.files.entries())
  uniqueCache.set(g, hit)
  return hit
}

/** Rationale note: caller-data deny gates on a lineage disjoint from the sink exist but never dominate it. */
const unjoinedNote = (report: { readonly unjoinedGates: number }): string =>
  report.unjoinedGates > 0
    ? `; ${report.unjoinedGates} deny gate(s) on a disjoint caller lineage do not dominate the sink`
    : ''

export function ormFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  const scopedRepos = new Set<string>()
  for (const s of sitesOf(e, g)) {
    const { r, sf, c, parts, op } = s
    const line = lineOf(sf, c)
    const dom = (names: string[]): boolean => dominated(new Set(names), e, g, c)
    const guarded = (node: ts.Node) =>
      g.guardPredicates(e.rec.sourceFile, e.rec.guardChain, e.reached, {
        sink: { node, tainted: r.tainted },
      })
    const stems = (n: ts.Node): number => dao.tenantStemsIn(n.getText(sf)).length
    if (/getRepository\w*$/.test(op) && c.arguments.some(a => stems(a) > 0)) {
      scopedRepos.add(resultVar(c) ?? '')
      continue
    }
    if (op === 'createQueryBuilder') queryBuilderSite(s, e, g, emit)
    if (!PK_OPS.has(op) && !WRITE_OPS.has(op)) continue
    const recv = ts.isPropertyAccessExpression(c.expression) ? c.expression.expression : undefined
    const repoCall =
      recv && ts.isCallExpression(recv) && /getRepository/.test(recv.expression.getText(sf))
    const isRepo = /repo(?:sitory)?$/i.test(parts[parts.length - 2] ?? '') || Boolean(repoCall)
    const isPrisma =
      parts.length >= 3 && /^[a-z]\w*$/.test(parts[parts.length - 2] ?? '') && !isRepo
    if (!(isPrisma || isRepo) || scopedRepos.has(parts.slice(0, -1).join('.'))) continue
    // A workspace-scoped repository wrapper (`mgr.getRepository(workspaceId, X)`) is tenant-bound.
    if (scopedRepos.has(parts[0]!) || (repoCall && recv.arguments.some(a => stems(a) > 0))) continue
    const arg0 = objArg(c)
    const viaWhere = isPrisma || op === 'findOne' || op === 'findOneOrFail'
    const where = viaWhere ? propOf(arg0, 'where', sf) : (arg0 ?? c.arguments[0])
    if (PK_OPS.has(op) && where) {
      const ors = orBranches(where, sf),
        rest = restOf(where, sf)
      const keys = ts.isObjectLiteralExpression(where)
        ? rest.map(p => keyOf(p, sf))
        : ors.length
          ? []
          : ['id']
      const lookup = [...keys, ...ors.flatMap(b => keysOf(b, sf))]
      const uniqueKey = (k: string): boolean =>
        MUTATING_LOOKUP.has(op) && dao.isSchemaUniqueKey(k, uniquesOf(g))
      const idKey = lookup.some(
        k => (dao.isRowIdentifierKey(k) || uniqueKey(k)) && !dao.tenantStemOf(k),
      )
      const bound = taintedNames(where, r.tainted)
      const restScoped = keys.some(k => dao.tenantStemOf(k)) || rest.some(p => stems(p) > 0)
      if (idKey && bound.length && !restScoped) {
        // Upward guard bodies + reach set (AST taint provenance): a caller-chosen `OR` arm of THIS where leaves it unscoped;
        // a deny gate whose parameter lineage intersects the where's (and sits in no caller-chosen disjunction) binds it.
        const report = guarded(where)
        const callerArm = report.disjunctive.some(
          d => within(d.node, where) || d.node === where.parent,
        )
        const unscoped = ors.length ? callerArm : !stems(where)
        const bindsLineage = report.lineageBoundGates > 0
        if (unscoped && !bindsLineage && !dom([...bound, resultVar(c) ?? ''])) {
          const why = `${op} in ${r.name} by caller id (${bound.join(', ')}) without a tenant predicate`
          emit('unscoped_orm_access', r, line, bound, why + unjoinedNote(report))
        }
      }
    }
    const data = isPrisma ? propOf(arg0, 'data', sf) : c.arguments[op === 'update' ? 1 : 0]
    if (!WRITE_OPS.has(op) || !data) continue
    const dataNames = taintedNames(data, r.tainted)
    const unbound = boundFks(data, s, e.inputKeys).filter(k => {
      const leaf = k.replace(/\.connect$/, '')
      const stem = dao.fieldStem(leaf)
      return !dom([leaf, `${leaf}Id`, ...dataNames.filter(n => dao.fieldStem(n) === stem)])
    })
    const why = `${op} in ${r.name} binds caller-supplied ${unbound.join(', ')} without a tenant ownership check`
    const fkReport = unbound.length ? guarded(data) : undefined
    if (fkReport && fkReport.lineageBoundGates === 0)
      emit('secondary_fk_binding', r, line, unbound, why + unjoinedNote(fkReport))
  }
}

/** Recognized credential / crypto / OTP / WebAuthn / JWT library specifiers (package grammar, never app vocabulary). */
const CRYPTO_LIBS: ReadonlySet<string> = new Set(
  'otplib speakeasy bcrypt bcryptjs argon2 jose jsonwebtoken crypto node:crypto'.split(' '),
)
const isCryptoLib = (spec: string): boolean =>
  CRYPTO_LIBS.has(spec) || spec.startsWith('@simplewebauthn/')
const cryptoCache = new WeakMap<ts.SourceFile, ReadonlySet<string>>()
/** Local bindings a module imports / requires from a recognized crypto library (`bcrypt`, `{ authenticator }`). */
function cryptoBindings(sf: ts.SourceFile): ReadonlySet<string> {
  const hit = cryptoCache.get(sf)
  if (hit) return hit
  const out = new Set<string>()
  const names = (b: ts.BindingName | ts.NamedImportBindings | undefined): void => {
    if (!b) return
    if (ts.isIdentifier(b) || ts.isNamespaceImport(b))
      out.add(ts.isIdentifier(b) ? b.text : b.name.text)
    else if (ts.isNamedImports(b)) b.elements.forEach(el => out.add(el.name.text))
    else b.elements.forEach(el => ts.isBindingElement(el) && names(el.name))
  }
  for (const st of sf.statements) {
    const imp = ts.isImportDeclaration(st) ? st : undefined
    if (imp && ts.isStringLiteral(imp.moduleSpecifier) && isCryptoLib(imp.moduleSpecifier.text)) {
      if (imp.importClause?.name) out.add(imp.importClause.name.text)
      names(imp.importClause?.namedBindings)
    }
    for (const d of ts.isVariableStatement(st) ? st.declarationList.declarations : []) {
      const init = d.initializer
      const arg = init && ts.isCallExpression(init) ? init.arguments[0] : undefined
      const req = init && ts.isCallExpression(init) && init.expression.getText(sf) === 'require'
      if (req && arg && ts.isStringLiteral(arg) && isCryptoLib(arg.text)) names(d.name)
    }
  }
  cryptoCache.set(sf, out)
  return out
}
/** A call into a recognized crypto library (`bcrypt.compare(..)`, `authenticator.verify(..)`, `jwtVerify(..)`). */
const cryptoCall = (s: Site): boolean => cryptoBindings(s.sf).has(s.parts[0] ?? '')
/** The crypto call's outcome decides the flow: deny-gated (`if (!ok) throw`, `jwt.verify(t, k)`) or returned. */
const decisive = (s: Site): boolean =>
  gateCall(s.c, s.op) !== undefined ||
  ts.isReturnStatement(s.c.parent) ||
  (ts.isAwaitExpression(s.c.parent) && ts.isReturnStatement(s.c.parent.parent)) ||
  ts.isArrowFunction(s.c.parent)
/**
 * Verification steps (structural, never a verb list): a decisive crypto-library call, or a call into a reached function
 * that holds one (`verifyTotpCode(..)` wrapping `authenticator.verify`, an injected `auth.reauthenticate(..)`).
 */
function verificationSteps(sites: readonly Site[]): Site[] {
  const direct = sites.filter(s => cryptoCall(s) && decisive(s))
  const verifiers = new Set(direct.map(s => s.r.name))
  return sites.filter(s => direct.includes(s) || (s.r.name !== s.op && verifiers.has(s.op)))
}
const TEARDOWN_OPS = new Set('delete deleteMany softDelete remove destroy'.split(' '))
const ROW_WRITE_OPS = new Set(
  'update updateMany upsert updateOne findOneAndUpdate findByIdAndUpdate'.split(' '),
)
const BRANCH_OPS = new Set([
  ts.SyntaxKind.AmpersandAmpersandToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.QuestionQuestionToken,
])
/** True when `parent` evaluates `child` only on some paths (an if / ternary arm, a short-circuit RHS, a loop, a catch). */
const branches = (parent: ts.Node, child: ts.Node): boolean =>
  (ts.isIfStatement(parent) && child !== parent.expression) ||
  (ts.isConditionalExpression(parent) && child !== parent.condition) ||
  (ts.isBinaryExpression(parent) &&
    child === parent.right &&
    BRANCH_OPS.has(parent.operatorToken.kind)) ||
  (ts.isIterationStatement(parent, false) && child === parent.statement) ||
  ts.isCatchClause(parent) ||
  ts.isCaseOrDefaultClause(parent)
/** Innermost conditional arm holding `n` inside `fn` (`fn` itself when `n` runs on every path through it). */
function armOf(n: ts.Node, fn: ts.Node): ts.Node {
  for (let child = n, p = n.parent; p && p !== fn; child = p, p = p.parent)
    if (branches(p, child)) return child
  return fn
}
const within = (n: ts.Node, arm: ts.Node): boolean => n.pos >= arm.pos && n.end <= arm.end
interface CredentialSink {
  readonly r: cg.ReachedFn
  readonly sf: ts.SourceFile
  readonly node: ts.Node
  readonly what: string
}
/** All-path dominance: the step-up runs before `sink` on every path (never a one-arm `if (hash) verify(..)`). */
function dominates(step: Site, sink: CredentialSink): boolean {
  const arm = armOf(step.c, step.r.node)
  if (step.r !== sink.r) return arm === step.r.node && step.r.depth <= sink.r.depth
  return step.c.end <= sink.node.getStart(sink.sf) && within(sink.node, arm)
}
/**
 * Credential-state mutations, structurally: a row write / teardown in a module that imports a recognized crypto library
 * (the factor / password / key handling module), or a row write binding a schema-declared `@unique` column to caller data.
 */
function credentialSinks(sites: readonly Site[], uniques: ReadonlySet<string>): CredentialSink[] {
  const out: CredentialSink[] = []
  for (const { r, sf, c, op } of sites) {
    const writes = ROW_WRITE_OPS.has(op),
      tears = TEARDOWN_OPS.has(op)
    if (!writes && !tears) continue
    const payloads = c.arguments.map(a => propOf(a, 'data', sf) ?? propOf(a, '$set', sf) ?? a)
    const uniqueWrite = (o: ts.Node): boolean =>
      ts.isObjectLiteralExpression(o) &&
      o.properties.some(
        p => dao.isSchemaUniqueKey(keyOf(p, sf), uniques) && taintedNames(p, r.tainted).length > 0,
      )
    const what = writes
      ? 'mutates credential / natural-key state'
      : 'tears down a credential-bearing record'
    if (cryptoBindings(sf).size > 0 || (writes && payloads.some(uniqueWrite)))
      out.push({ r, sf, node: c, what })
  }
  return out
}
export function stepUpFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  const sites = sitesOf(e, g),
    steps = verificationSteps(sites)
  for (const sink of credentialSinks(sites, uniquesOf(g))) {
    if (steps.some(s => dominates(s, sink))) continue
    const why = `${sink.r.name} ${sink.what} without a dominating crypto-library verification (step-up) on every path`
    return emit('step_up_factor_omission', sink.r, lineOf(sink.sf, sink.node), [], why)
  }
}

/** Name a reference expression ends in (`profile.email` / `email` -> `email`). */
const refName = (a: ts.Expression): string =>
  ts.isPropertyAccessExpression(a) ? a.name.text : ts.isIdentifier(a) ? a.text : ''
/** A condition beyond bare presence (`if (existing)`): a comparison or a member read (`row.emailVerified`). */
const verifyingCondition = (cond: ts.Expression): boolean => {
  let found = false
  const visit = (n: ts.Node): void => {
    if (
      ts.isPropertyAccessExpression(n) ||
      (ts.isBinaryExpression(n) && EQ_OPS.has(n.operatorToken.kind))
    )
      found = true
    if (!found) ts.forEachChild(n, visit)
  }
  visit(cond)
  return found
}
/** `c` runs only under a verifying condition: an enclosing `if` / `&&` arm, or an earlier deny gate in its function. */
function verifiedAt(c: ts.Node, fn: ts.Node): boolean {
  for (let child: ts.Node = c, p = c.parent; p && p !== fn; child = p, p = p.parent) {
    if (ts.isIfStatement(p) && child !== p.expression && verifyingCondition(p.expression))
      return true
    const and =
      ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
        ? p
        : undefined
    if (and && child === and.right && verifyingCondition(and.left)) return true
  }
  let gated = false
  const visit = (n: ts.Node): void => {
    if (n.pos >= c.pos) return
    if (ts.isIfStatement(n) && denies(n.thenStatement) && verifyingCondition(n.expression))
      gated = true
    if (!gated) ts.forEachChild(n, visit)
  }
  visit(fn)
  return gated
}
/**
 * Unverified identity merge, structurally: a row located by a schema-declared `@unique` natural key bound to caller input
 * (`where: { email: profile.email }`, `getByX(profile.email)`) is then bound together with OTHER caller data in one
 * payload (`link({ userId: existing.id, provider: profile.provider })`), with no verifying condition / deny gate and no
 * dominating crypto-library verification in between.
 */
export function identityFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  const uniques = uniquesOf(g)
  if (!uniques.size) return
  const sites = sitesOf(e, g),
    steps = verificationSteps(sites)
  const located = new Map<string, string>() // located local -> the unique key it was looked up by
  for (const s of sites) {
    const { r, sf, c } = s
    const where = propOf(objArg(c), 'where', sf)
    const keyed = (n: ts.Node, key: string): boolean =>
      dao.isSchemaUniqueKey(key, uniques) && taintedNames(n, r.tainted).length > 0
    const props = where && ts.isObjectLiteralExpression(where) ? where.properties : []
    const key =
      props.map(p => keyOf(p, sf)).find((k, i) => keyed(props[i]!, k)) ??
      c.arguments.map(refName).find((k, i) => keyed(c.arguments[i]!, k))
    if (key !== undefined) {
      located.set(resultVar(c) ?? '', key)
      continue
    }
    if (!located.size) continue
    // A payload binding the located row to caller-supplied identity data (`link({ userId: existing.id, ...profile })`).
    const binds = c.arguments.some(a => {
      const ids = ts.isObjectLiteralExpression(a) ? dao.identifiersIn(a.getText(sf)) : []
      return (
        ids.some(id => located.has(id)) && ids.some(id => r.tainted.has(id) && !located.has(id))
      )
    })
    const sink = { r, sf, node: c, what: '' }
    if (!binds || verifiedAt(c, r.node) || steps.some(st => dominates(st, sink))) continue
    const keys = [...new Set(located.values())]
    const why = `${r.name} binds a row located by caller-supplied unique key(s) to caller identity data without verification`
    return emit('unverified_identity_merge', r, lineOf(sf, c), keys, why)
  }
}

/** Cross-file Surface Cohort of an entry (polyglot siblings keep file + mount chain; tRPC keeps its sub-router). */
function cohortOf(e: Entry, files: ReadonlyMap<string, string>): string {
  const r = e.rec
  if (e.kind === 'polyglot_controller') return `poly|${r.sourceFile}|${r.mountChain.join('')}`
  if (e.kind === 'trpc')
    return `trpc|${r.pathTemplate.replace('#trpc:', '').split('.').slice(0, -1).join('.')}`
  const hint =
    e.kind === 'graphql' ? `POST /graphql${r.pathTemplate}` : `${r.method} ${r.pathTemplate}`
  const surface = {
    file: r.sourceFile,
    resource: r.sourceFile,
    isServerAction: e.kind === 'server_action',
  }
  return surfaceCohortKey({ ...surface, routeHint: hint }, files.get(r.sourceFile)?.split('\n'))
}
/** Guard-tier divergence per cohort x operation class: mutations vs admin-tier siblings, reads vs tenant-guarded siblings. */
export function roleTierFamily(
  entries: readonly Entry[],
  files: ReadonlyMap<string, string>,
  mk: (e: Entry) => Emit,
): void {
  const groups = new Map<string, Map<string, Entry>>()
  for (const e of entries) {
    const key = `${e.mutation ? 'mutation' : 'read'}|${cohortOf(e, files)}` // structural cohort x operation class
    const group = groups.get(key) ?? new Map<string, Entry>()
    const at = e.rec.handler ?? { file: e.rec.sourceFile, line: e.rec.line }
    const loc = `${at.file}:${at.line}`
    groups.set(key, group.set(loc, group.get(loc) ?? e))
  }
  const admin = cg.tierRank('tenant_admin_or_owner'),
    member = cg.tierRank('tenant_member')
  for (const group of groups.values()) {
    const hs = [...group.values()]
    for (const e of hs) {
      const sibs = hs.filter(s => s !== e),
        bar = e.mutation ? admin : member
      const strong = sibs.filter(s => cg.tierRank(s.tier) >= bar)
      if (!strong.length || strong.length * 2 < sibs.length || cg.tierRank(e.tier) >= bar) continue
      const [what, req] = e.mutation
        ? ['sibling mutation(s)', 'tenant_admin_or_owner']
        : ['same-cohort sibling(s)', 'a role / tenant guard']
      const why =
        `${e.name} enforces only ${e.tier} while ${strong.length}/${sibs.length} ${what} ` +
        `(${strong.map(s => s.name).join(', ')}) enforce ${req}`
      const at = e.rec.handler ?? { file: e.rec.sourceFile, line: e.rec.line }
      mk(e)('weak_or_missing_role_guard', { file: at.file, depth: 0 }, at.line, [e.tier], why)
    }
  }
}
