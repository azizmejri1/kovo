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
import * as pf from './sink-polyglot-families.ts'
import type { RouteMatchTier } from './sink-template-compile.ts'
import type { SinkEntrypointKind, SinkHypothesisKind } from './sink-hypothesis-compiler.ts'
import { isSensitiveReadText, surfaceCohortKey } from './policy-surface-cohorts.ts'

const { norm, has, STEP_UP_CALL, FACTOR_KEYS } = pf
const PK_OPS = new Set(
  'findUnique findUniqueOrThrow findFirst findFirstOrThrow update upsert delete findOne findOneBy'
    .split(' ')
    .concat('findOneOrFail findOneByOrFail softDelete remove deleteMany updateMany'.split(' ')),
)
const WRITE_OPS = new Set('create createMany update updateMany upsert save insert'.split(' '))

const FACTOR_CALLS = 'disable2fa disabletwofactor disablemfa removemfa disabletotp removetwofactor'
  .split(' ')
  .concat('deleteuser deleteaccount'.split(' '))
const VERIFIED = 'emailverified verifiedemail isverified emailverifiedat verified'.split(' ')
const IDENTITY_CTX = 'auth sso oauth callback invite signin login link saml oidc provider'.split(
  ' ',
)
const LINK_MODELS = 'account identity membership member oauthaccount provider'.split(' ')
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
/** A property whose value is not caller-controlled: untainted, or a principal path (`req.user.id`, `ctx.session`). */
const principalBound = (
  p: ts.ObjectLiteralElementLike,
  tainted: ReadonlySet<string>,
  sf: ts.SourceFile,
): boolean => {
  const v = ts.isPropertyAssignment(p)
    ? p.initializer
    : ts.isShorthandPropertyAssignment(p)
      ? p.name
      : p
  return (
    !taintedNames(v, tainted).length ||
    /\.(?:user|session|auth|principal|currentUser)\b/.test(v.getText(sf))
  )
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

export function ormFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  const scopedRepos = new Set<string>()
  for (const s of sitesOf(e, g)) {
    const { r, sf, c, parts, op } = s
    const line = lineOf(sf, c)
    const dom = (names: string[]): boolean => dominated(new Set(names), e, g, c)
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
      const globalKey = (k: string): boolean =>
        MUTATING_LOOKUP.has(op) && dao.isGlobalIdentifierKey(k, uniquesOf(g))
      const idKey = lookup.some(
        k => (dao.isRowIdentifierKey(k) || globalKey(k)) && !dao.tenantStemOf(k),
      )
      const bound = taintedNames(where, r.tainted)
      // A disjunctive branch scopes only by binding a tenant / owner key to a non-caller (principal) value.
      const ownBranch = (b: ts.Node): boolean =>
        ts.isObjectLiteralExpression(b)
          ? b.properties.some(
              p => Boolean(dao.tenantStemOf(keyOf(p, sf))) && principalBound(p, r.tainted, sf),
            )
          : stems(b) > 0
      const restScoped = keys.some(k => dao.tenantStemOf(k)) || rest.some(p => stems(p) > 0)
      const unscoped = ors.length
        ? !restScoped && !ors.every(ownBranch)
        : !restScoped && !stems(where)
      if (idKey && bound.length && unscoped && !dom([...bound, resultVar(c) ?? ''])) {
        const why = `${op} in ${r.name} by caller id (${bound.join(', ')}) without a tenant predicate`
        emit('unscoped_orm_access', r, line, bound, why)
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
    if (unbound.length) emit('secondary_fk_binding', r, line, unbound, why)
  }
}

const SHORT_STEP_UP = new Set(['otp', 'totp'])
const LONG_STEP_UP = STEP_UP_CALL.filter(t => !SHORT_STEP_UP.has(t))
const camelTokens = (s: string): string[] =>
  s
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
/** Step-up callee: compound grammar by substring; the short `otp` / `totp` only as whole camel / snake tokens. */
export const stepUpCallee = (callee: string): boolean =>
  has(norm(callee), LONG_STEP_UP) || camelTokens(callee).some(t => SHORT_STEP_UP.has(t))
/** Second-factor state: the shared `FACTOR_KEYS` plus `mfa*` / `passkey*` / `twoFactor*` and backup / recovery codes. */
const factorKey = (k: string): boolean => {
  const n = norm(k)
  const prefixed = ['mfa', 'passkey', 'twofactor'].some(x => n.startsWith(x))
  return FACTOR_KEYS.includes(n) || prefixed || /(?:backup|recovery)codes?$/.test(n)
}
const TEARDOWN_OPS = new Set('delete deleteMany softDelete remove destroy'.split(' '))
const FACTOR_WRITE_OPS = new Set([
  ...WRITE_OPS,
  'updateOne',
  'findOneAndUpdate',
  'findByIdAndUpdate',
])
/** `user` / `users` / `*user*Repository` receivers: the account aggregate itself. */
const accountRepo = (recv: string): boolean =>
  /^users?$/.test(norm(recv)) || /user\w*repo(?:sitory)?$/.test(norm(recv))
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
interface FactorSink {
  readonly r: cg.ReachedFn
  readonly sf: ts.SourceFile
  readonly node: ts.Node
  readonly what: string
}
/** All-path dominance: the step-up runs before `sink` on every path (never a one-arm `if (hash) verify(..)`). */
function dominates(step: Site, sink: FactorSink): boolean {
  const arm = armOf(step.c, step.r.node)
  if (step.r !== sink.r) return arm === step.r.node && step.r.depth <= sink.r.depth
  return step.c.end <= sink.node.getStart(sink.sf) && within(sink.node, arm)
}
/** Second-factor writes (call payloads, factor-model rows, `x.totpSecret = ..`) and account / factor teardown. */
function factorSinks(e: Entry, sites: readonly Site[], g: cg.SinkCallGraph): FactorSink[] {
  const named = FACTOR_CALLS.includes(norm(e.name)),
    out: FactorSink[] = []
  for (const { r, sf, c, parts, op } of sites) {
    const recv = parts[parts.length - 2] ?? ''
    const payloads = c.arguments.map(a => propOf(a, 'data', sf) ?? propOf(a, '$set', sf) ?? a)
    const factorObj = (o: ts.Node): boolean =>
      ts.isObjectLiteralExpression(o) && o.properties.some(p => factorKey(keyOf(p, sf)))
    const writes = FACTOR_WRITE_OPS.has(op) && (factorKey(recv) || payloads.some(factorObj))
    const tears = TEARDOWN_OPS.has(op) && (accountRepo(recv) || factorKey(recv) || named)
    if (writes || tears || FACTOR_CALLS.includes(norm(op)))
      out.push({
        r,
        sf,
        node: c,
        what: writes ? 'overwrites second-factor state' : 'tears down the account / a factor',
      })
  }
  for (const r of e.reached) {
    const sf = g.sourceFile(r.file)!
    const visit = (n: ts.Node): void => {
      const lhs =
        ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken
          ? n.left
          : undefined
      if (lhs && ts.isPropertyAccessExpression(lhs) && factorKey(lhs.name.text))
        out.push({ r, sf, node: n, what: 'overwrites second-factor state' })
      ts.forEachChild(n, visit)
    }
    if (r.node.body) visit(r.node.body)
  }
  return out
}
export function stepUpFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  const sites = sitesOf(e, g),
    steps = sites.filter(s => stepUpCallee(s.callee))
  for (const sink of factorSinks(e, sites, g)) {
    if (steps.some(s => dominates(s, sink))) continue
    const why = `${sink.r.name} ${sink.what} without a step-up (TOTP / re-auth) check on every path`
    return emit('step_up_factor_omission', sink.r, lineOf(sink.sf, sink.node), [], why)
  }
}

/** Name a reference expression ends in (`profile.email` / `email` -> `email`). */
const refName = (a: ts.Expression): string =>
  ts.isPropertyAccessExpression(a) ? a.name.text : ts.isIdentifier(a) ? a.text : ''

export function identityFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  if (!has(norm(`${e.rec.sourceFile} ${e.name} ${e.operationKey}`), IDENTITY_CTX)) return
  if (e.reached.some(r => has(norm(r.node.getText(g.sourceFile(r.file)!)), VERIFIED))) return
  const located = new Set<string>()
  for (const { r, sf, c, parts, op } of sitesOf(e, g)) {
    const model = norm(parts[parts.length - 2] ?? '')
    const arg0 = objArg(c)
    const where = propOf(arg0, 'where', sf)
    // Located by email: a `where: { email }` user lookup, or any lookup call taking an `email` reference argument.
    const byKey = model === 'user' && where && keysOf(where, sf).includes('email')
    if (byKey || c.arguments.some(a => refName(a) === 'email')) {
      located.add(resultVar(c) ?? '')
      continue
    }
    if (!located.size) continue
    const linkModel = LINK_MODELS.includes(model) && (op === 'create' || op === 'upsert')
    const data = propOf(arg0, 'data', sf)
    const relWrite = (p: ts.ObjectLiteralElementLike): boolean => {
      const v = propOf(data, keyOf(p, sf), sf)
      return Boolean(propOf(v, 'create', sf) ?? propOf(v, 'connect', sf))
    }
    const nested =
      op === 'update' &&
      model === 'user' &&
      Boolean(data && ts.isObjectLiteralExpression(data) && data.properties.some(relWrite))
    // A payload binding the located row to caller-supplied identity data (`link({ userId: existing.id, ...profile })`).
    const binds = c.arguments.some(a => {
      const ids = ts.isObjectLiteralExpression(a) ? dao.identifiersIn(a.getText(sf)) : []
      return (
        ids.some(id => located.has(id)) && ids.some(id => r.tainted.has(id) && !located.has(id))
      )
    })
    if (!(linkModel || nested || binds)) continue
    const why = `${r.name} links an existing user located by email without an email-verified check`
    return emit('unverified_identity_merge', r, lineOf(sf, c), ['email'], why)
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
/** Guard-tier divergence per cohort: mutations vs admin-tier sibling mutations; sensitive reads vs guarded siblings. */
export function roleTierFamily(
  entries: readonly Entry[],
  files: ReadonlyMap<string, string>,
  mk: (e: Entry) => Emit,
): void {
  const groups = new Map<string, Map<string, Entry>>()
  for (const e of entries.filter(
    x => x.mutation || isSensitiveReadText(`${x.name} ${x.rec.pathTemplate}`),
  )) {
    const key = cohortOf(e, files)
    const group = groups.get(key) ?? new Map<string, Entry>()
    const at = e.rec.handler ?? { file: e.rec.sourceFile, line: e.rec.line }
    const loc = `${at.file}:${at.line}`
    groups.set(key, group.set(loc, group.get(loc) ?? e))
  }
  const admin = cg.tierRank('tenant_admin_or_owner'),
    member = cg.tierRank('tenant_member')
  for (const group of groups.values()) {
    const hs = [...group.values()],
      muts = hs.filter(s => s.mutation)
    for (const e of hs) {
      const sibs = (e.mutation ? muts : hs).filter(s => s !== e),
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
