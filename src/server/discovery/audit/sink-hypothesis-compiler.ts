/**
 * C21 single-pass 2-hop `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM). From every `RouteGuardIR`
 * entrypoint (HTTP route, `'use server'` action incl. multiline builder chains, tRPC procedure, GraphQL resolver,
 * polyglot controller) it walks 0-2 import / call hops (`sink-callgraph-binder.ts`) and emits typed, route-bound
 * hypotheses across STRUCTURAL sink families (framework grammar only, no app nouns): 1. `unscoped_orm_access` /
 * `secondary_fk_binding`; 2. `weak_or_missing_role_guard` (guard-tier divergence vs sibling mutations);
 * 3. `unchecked_tenant_header`; 4. `outbound_ssrf_sink`; 5. `step_up_factor_omission`; 6. `unverified_identity_merge`;
 * 7. `missing_authentication` ({@link authFamily}); 8. `dynamic_sql_query` / `template_expression_eval` (polyglot +
 * template documents); 9. `high_impact` (6-stack x 5-class + SQL grammar of `sink-high-impact-families.ts`, whose
 * repo-wide {@link compileSinkSites} pass is the single sink-site authority the Code Auditor map projects from).
 * Every suppression is PARAMETER-BOUND: a check only dominates a sink when it consumes the same caller value (or an
 * object fetched by it). Hypotheses are kernel leads, never findings.
 */
import ts from 'typescript'
import { APP_KNOWLEDGE_BRIEFING_MAX_CHARS } from '../../run-safety-budgets.ts'
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import * as dao from './data-access-obligations.ts'
import { ROLE_LADDER, type NextServerActionBinding } from './policy-model-extractor.ts'
import * as cg from './sink-callgraph-binder.ts'
import { authFamily, type AuthHypothesisExtra } from './sink-auth-family.ts'
import * as hi from './sink-high-impact-families.ts'
import * as sei from './sink-entry-index.ts'
import { goHelperHopTruncatedEntries } from './sink-go-helper-hops.ts'
import * as pf from './sink-polyglot-families.ts'
import * as ps from './sink-polyglot-scope.ts'
import * as py from './sink-python-helper-hops.ts'
import {
  allocateCodeSlices,
  isLiveBoundOperation,
  renderHypothesisCodeSlice,
} from './sink-hypothesis-slices.ts'
import { compileTemplateSites, type RouteMatchTier } from './sink-template-compile.ts'
import * as er from './sink-entry-records.ts'

export type SinkFamily =
  | 'orm_tenant_scope'
  | 'role_guard_tier'
  | 'tenant_header'
  | 'outbound_ssrf'
  | 'step_up_factor'
  | 'identity_merge'
  | 'authentication'
  | 'query_injection'
  | 'expression_eval'
  | 'high_impact'
export type SinkHypothesisKind =
  | 'unscoped_orm_access'
  | 'secondary_fk_binding'
  | 'weak_or_missing_role_guard'
  | 'unchecked_tenant_header'
  | 'outbound_ssrf_sink'
  | 'step_up_factor_omission'
  | 'unverified_identity_merge'
  | 'missing_authentication'
  | pf.PolyglotSinkKind
export type SinkEntrypointKind =
  | 'http'
  | 'server_action'
  | 'trpc'
  | 'graphql'
  | 'socketio'
  | 'polyglot_controller'
  | 'template'

export interface CompiledSinkHypothesis {
  readonly id: string
  readonly family: SinkFamily
  readonly kind: SinkHypothesisKind
  /** Sink location (`file:line`) and the entrypoint that reaches it. */
  readonly file: string
  readonly line: number
  readonly entrypointFile: string
  readonly entrypointLine: number
  readonly entrypointKind: SinkEntrypointKind
  readonly operationKey: string
  /** Import / call hops from the entrypoint to the sink (0 = in the handler). */
  readonly hops: number
  /** Caller-controlled names the sink consumes without a dominating, parameter-bound check. */
  readonly unboundParams: readonly string[]
  /** <= 30 source lines around the sink. */
  readonly codeSlice: string
  readonly suggestedOracle: string
  readonly summary: string
  /** `missing_authentication`: request framing to reproduce (content type, file / schema fields, CSRF `Origin`). */
  readonly requestShapeHint?: string
  /** `missing_authentication`: identity-guarded sibling (`METHOD /path`) whose anonymous 401/403 is the premise. */
  readonly guardedSibling?: string
  /** `template`: live-route evidence tier of `operationKey` (ranks slices and `sinkHypothesisRisk`). */
  readonly routeMatchTier?: RouteMatchTier
  readonly cvssPotentialTier?: hi.CvssPotentialTier // `high_impact`: critical = code / command / query execution
}
export { compileSinkSites } from './sink-high-impact-families.ts'
/** Phase-0 Server Action binding: the policy extractor's shape (one authoritative binding type for both consumers). */
export type SinkServerActionBinding = NextServerActionBinding
export interface CompileSinkHypothesesInput {
  readonly repoDir: string
  readonly allowedRelRoots?: readonly string[]
  readonly routeIr: readonly RouteGuardIRRecord[]
  readonly runtimeServerActions?: readonly SinkServerActionBinding[]
  readonly sdlOperations?: readonly dao.GraphqlSdlOperation[]
  /** Extra tenant-context header names beyond the structural `x-<tenant stem>[-id]` grammar. */
  readonly tenantHeaders?: readonly string[]
  /** Phase-0 live route paths: template entry documents bind to the live route serving them (structural suffix). */
  readonly livePaths?: readonly string[]
}
export interface CompiledSinkReport {
  readonly hypotheses: readonly CompiledSinkHypothesis[]
  readonly entrypoints: number
  /** Template documents (Velocity / FreeMarker / JSP / wiki pages) whose request reads bound >= 1 hypothesis. */
  readonly templateEntrypoints: number
  readonly unresolvedEntrypoints: number
  /** Route-IR records whose value is pure data (generated client type maps), not a handler (never unresolved). */
  readonly nonHandlerRecords: number
  readonly byKind: Readonly<Partial<Record<SinkHypothesisKind, number>>>
  /** Any per-cause ceiling below was hit (structured truncation telemetry). */
  readonly truncated: boolean
  /** Source walk hit its file / byte ceiling. */
  readonly walkTruncated: boolean
  /** Template walk hit its file / byte ceiling. */
  readonly templateWalkTruncated: boolean
  /** Template include-hop / fan-out / macro-closure / live-route fan-out ceiling was hit while binding. */
  readonly templateBindTruncated: boolean
  /** Template documents skipped for exceeding the per-file byte ceiling. */
  readonly oversizeSkipped: number
  /** Template sites bound to a Phase-0 live route vs offline `template:<file>` leads. */
  readonly templateSitesRouted: number
  readonly templateSitesUnrouted: number
  /** Hypotheses whose code slice did not fit the ranked briefing budget. */
  readonly slicesDropped: number
  /** Entrypoints whose call reach hit `SINK_REACH_FANOUT_MAX` (deeper callees were not inspected). */
  readonly reachFanoutTruncated: number
  /** Go entrypoints whose helper-hop walk hit `GO_HELPER_HOP_BUDGETS.maxDepth` (deeper tainted calls not followed). */
  readonly goHelperHopTruncated: number
  /** Kept template code slices whose declared header was clipped by `TEMPLATE_SLICE_HEADER_BUDGETS`. */
  readonly sliceHeadersTruncated: number
}

/** kind -> [family, suggested kernel oracle]. */
const KIND_META: Readonly<Record<SinkHypothesisKind, readonly [SinkFamily, string]>> = {
  unscoped_orm_access: ['orm_tenant_scope', 'tenancy-visibility'],
  secondary_fk_binding: ['orm_tenant_scope', 'tenancy-secondary-fk'],
  weak_or_missing_role_guard: ['role_guard_tier', 'intra-tenant-rbac'],
  unchecked_tenant_header: ['tenant_header', 'tenancy-canary'],
  outbound_ssrf_sink: ['outbound_ssrf', 'ssrf'],
  step_up_factor_omission: ['step_up_factor', 'protocol-state'],
  unverified_identity_merge: ['identity_merge', 'identity-binding'],
  missing_authentication: ['authentication', 'missing_authentication'],
  dynamic_sql_query: ['query_injection', 'sqli_boolean'],
  template_expression_eval: ['expression_eval', 'compute_expr'],
  ...hi.HIGH_IMPACT_KIND_META,
}
const PK_OPS = new Set(
  'findUnique findUniqueOrThrow findFirst findFirstOrThrow update upsert delete findOne findOneBy'
    .split(' ')
    .concat('findOneOrFail findOneByOrFail softDelete remove deleteMany updateMany'.split(' ')),
)
const WRITE_OPS = new Set('create createMany update updateMany upsert save insert'.split(' '))
const OUTBOUND = new Set(
  'fetch axios axios.get axios.post axios.put axios.patch axios.request got got.get got.post'
    .split(' ')
    .concat(
      'http.request http.get https.request https.get ky ky.get undici.request request needle'.split(
        ' ',
      ),
    ),
)
const FACTOR_CALLS = 'disable2fa disabletwofactor disablemfa removemfa disabletotp removetwofactor'
  .split(' ')
  .concat('deleteuser deleteaccount'.split(' '))
const VERIFIED = 'emailverified verifiedemail isverified emailverifiedat verified'.split(' ')
const IDENTITY_CTX = 'auth sso oauth callback invite signin login link saml oidc provider'.split(
  ' ',
)
const LINK_MODELS = 'account identity membership member oauthaccount provider'.split(' ')
const EQ_OPS = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
// kovo-cap: render:per-hypothesis code slice (lines before / total lines / chars per line) and summary chars in the briefing
const RENDER = { before: 6, lines: 30, lineChars: 200, summaryChars: 240 } as const
const { norm, has, hostGuardIn, STEP_UP_CALL, FACTOR_KEYS, isTenantHeader } = pf
/** A structural deny gate (`cg.denyGateShape`) that is not itself an ORM data operation (`repo.update(id, data)`). */
const gateCall = (c: ts.CallExpression, op: string): cg.DenyGateCall | undefined =>
  PK_OPS.has(op) || WRITE_OPS.has(op) ? undefined : cg.denyGateShape(c)
const fnv = (s: string): string => {
  let h = 0x811c9dc5
  for (const ch of s) h = Math.imul(h ^ ch.charCodeAt(0), 0x01000193) >>> 0
  return h.toString(16).padStart(8, '0')
}
const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
const callsIn = (n: ts.Node): ts.CallExpression[] => {
  const out: ts.CallExpression[] = []
  const visit = (x: ts.Node): void => {
    if (ts.isCallExpression(x)) out.push(x)
    ts.forEachChild(x, visit)
  }
  visit(n)
  return out
}
const calleeOf = (c: ts.CallExpression, sf: ts.SourceFile): string =>
  c.expression.getText(sf).replace(/\s+/g, '').replace(/\?\./g, '.')
const objArg = (c: ts.CallExpression, i = 0): ts.ObjectLiteralExpression | undefined => {
  const a = c.arguments[i]
  return a && ts.isObjectLiteralExpression(a) ? a : undefined
}
const keyOf = (p: ts.ObjectLiteralElementLike, sf: ts.SourceFile): string =>
  p.name ? p.name.getText(sf).replace(/['"]/g, '') : ''
const keysOf = (o: ts.Node, sf: ts.SourceFile): string[] =>
  ts.isObjectLiteralExpression(o) ? o.properties.map(p => keyOf(p, sf)) : []
function propOf(o: ts.Node | undefined, key: string, sf: ts.SourceFile): ts.Expression | undefined {
  if (!o || !ts.isObjectLiteralExpression(o)) return undefined
  const p = o.properties.find(q => keyOf(q, sf) === key)
  if (p && ts.isPropertyAssignment(p)) return p.initializer
  return p && ts.isShorthandPropertyAssignment(p) ? p.name : undefined
}
/** Caller-tainted names referenced by `e` (`input.teamId` -> `teamId`; property-name slots excluded). */
function taintedNames(e: ts.Node, tainted: ReadonlySet<string>): string[] {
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

interface Entry {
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
type Emit = (
  k: SinkHypothesisKind,
  at: At,
  line: number,
  unbound: readonly string[],
  why: string,
  extra?: AuthHypothesisExtra & Pick<CompiledSinkHypothesis, 'routeMatchTier'>,
) => void

function sitesOf(e: Entry, g: cg.SinkCallGraph): Site[] {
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
  let clauses = ''
  while (ts.isPropertyAccessExpression(chain.parent) && ts.isCallExpression(chain.parent.parent)) {
    const call: ts.CallExpression = chain.parent.parent
    const member = chain.parent.name.text
    if (member === 'where' || member === 'andWhere')
      clauses += ` ${call.arguments.map(a => a.getText(s.sf)).join(' ')}`
    chain = call
  }
  const bound = taintedNames(chain, s.r.tainted)
  if (!clauses || dao.tenantStemsIn(clauses).length || !bound.length) return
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

function ormFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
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
      const keys = ts.isObjectLiteralExpression(where) ? keysOf(where, sf) : ['id']
      const idKey = keys.some(k => dao.isRowIdentifierKey(k) && !dao.tenantStemOf(k))
      const bound = taintedNames(where, r.tainted)
      const unscoped = keys.every(k => !dao.tenantStemOf(k)) && !stems(where)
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

function headerFamily(e: Entry, g: cg.SinkCallGraph, extra: ReadonlySet<string>, emit: Emit): void {
  const sites = sitesOf(e, g)
  const membership = (names: ReadonlySet<string>): boolean =>
    sites.some(s => {
      const hit = s.c.arguments.some(a =>
        dao.identifiersIn(a.getText(s.sf)).some(id => names.has(id)),
      )
      const where = propOf(objArg(s.c), 'where', s.sf)
      // A second tenant-ownership key (canonical DAO stems) bound to a value NOT derived from the header.
      const ownerKey = (p: ts.ObjectLiteralElementLike): boolean => {
        const v = propOf(where, keyOf(p, s.sf), s.sf)
        const ids = v ? dao.identifiersIn(v.getText(s.sf)) : []
        return (
          Boolean(dao.tenantStemOf(keyOf(p, s.sf))) &&
          ids.length > 0 &&
          !ids.some(id => names.has(id))
        )
      }
      const userScoped = Boolean(
        where && ts.isObjectLiteralExpression(where) && where.properties.some(ownerKey),
      )
      return hit && (gateCall(s.c, s.op) !== undefined || userScoped)
    })
  for (const r of e.reached) {
    const sf = g.sourceFile(r.file)!
    const visit = (n: ts.Node): void => {
      ts.forEachChild(n, visit)
      if (!ts.isStringLiteralLike(n) || !isTenantHeader(n.text, extra)) return
      const owner = ts.findAncestor(
        n,
        x => ts.isCallExpression(x) || ts.isElementAccessExpression(x),
      )
      const reader =
        owner && (ts.isCallExpression(owner) || ts.isElementAccessExpression(owner))
          ? owner.expression
          : undefined
      if (!owner || !reader || !/header/i.test(reader.getText(sf))) return
      const decl = ts.findAncestor(owner, ts.isVariableDeclaration)
      const names = new Set(decl ? dao.identifiersIn(decl.name.getText(sf)) : [])
      const h = n.text.toLowerCase()
      const why = `${r.name} reads tenant-context header ${h} without a membership predicate`
      if (!membership(names)) emit('unchecked_tenant_header', r, lineOf(sf, n), [h], why)
    }
    if (r.node.body) visit(r.node.body)
  }
}

function ssrfFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  if (e.reached.some(r => hostGuardIn(r.node.getText(g.sourceFile(r.file)!)))) return
  for (const { r, sf, c, callee } of sitesOf(e, g)) {
    const a = c.arguments[0]
    if (!OUTBOUND.has(callee) || !a) continue
    // A constant origin prefix (`${BASE}/x/${id}`, 'https://h/' + id) pins the host: out of family.
    if (ts.isTemplateExpression(a) && a.head.text) continue
    if (ts.isBinaryExpression(a) && ts.isStringLiteralLike(a.left)) continue
    const bound = taintedNames(
      ts.isObjectLiteralExpression(a) ? (propOf(a, 'url', sf) ?? a) : a,
      r.tainted,
    )
    const why = `${callee} in ${r.name} fetches caller-supplied ${bound.join(', ')} without a host allowlist`
    if (bound.length) emit('outbound_ssrf_sink', r, lineOf(sf, c), bound, why)
  }
}

function stepUpFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  const sites = sitesOf(e, g)
  if (sites.some(s => has(norm(s.callee), STEP_UP_CALL))) return
  for (const { r, sf, c, parts, op } of sites) {
    const data = propOf(objArg(c), 'data', sf)
    const off = (p: ts.ObjectLiteralElementLike): boolean =>
      FACTOR_KEYS.includes(norm(keyOf(p, sf))) &&
      ts.isPropertyAssignment(p) &&
      (p.initializer.kind === ts.SyntaxKind.FalseKeyword ||
        p.initializer.kind === ts.SyntaxKind.NullKeyword)
    const disables = Boolean(
      data && ts.isObjectLiteralExpression(data) && data.properties.some(off),
    )
    const deletes =
      norm(parts[parts.length - 2] ?? '') === 'user' && (op === 'delete' || op === 'deleteMany')
    if (!disables && !deletes && !FACTOR_CALLS.includes(norm(op))) continue
    const what = disables ? 'disables a second factor' : 'deletes the account'
    const why = `${r.name} ${what} without a step-up (TOTP / re-auth) check`
    return emit('step_up_factor_omission', r, lineOf(sf, c), [], why)
  }
}

/** Name a reference expression ends in (`profile.email` / `email` -> `email`). */
const refName = (a: ts.Expression): string =>
  ts.isPropertyAccessExpression(a) ? a.name.text : ts.isIdentifier(a) ? a.text : ''

function identityFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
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

/** Single-word string literals (incl. array elements): role-literal candidates ranked ONLY by the canonical ladder. */
const roleLits = (ns: readonly ts.Node[]): cg.GuardEvidence[] =>
  ns
    .flatMap(n => (ts.isArrayLiteralExpression(n) ? [...n.elements] : [n]))
    .filter(ts.isStringLiteralLike)
    .filter(x => /^\w+$/.test(x.text))
    .map(x => ({ kind: 'role', token: x.text }))

/** Entry tier evidence (structural): IR guard chain (a route-level gate), guard-call shapes + their role literals, and
 * role literals compared / membership-tested in the handler and 1st hop. Second-factor callees reuse {@link STEP_UP_CALL}. */
function entryTier(
  e: Entry,
  g: cg.SinkCallGraph,
  chain: readonly string[] = e.rec.guardChain,
): cg.PrivilegeTier {
  const ev = cg.guardChainEvidence(chain)
  if (chain.some(n => has(norm(n), STEP_UP_CALL))) ev.push({ kind: 'step_up' })
  for (const s of sitesOf(e, g)) {
    if (s.r.depth > 1 || !gateCall(s.c, s.op)) continue
    if (has(norm(s.callee), STEP_UP_CALL)) ev.push({ kind: 'step_up' })
    ev.push(
      { kind: 'role', token: s.callee },
      ...roleLits(s.c.arguments),
      ...cg.lookupCallEvidence(s.c),
    )
  }
  // A first-hop callee that denies on its own (`const { user } = await getSession(c)` throwing / 401): structural only.
  if (sei.firstHopDenies(e.reached)) ev.push({ kind: 'identity_gate' })
  for (const r of e.reached.filter(x => x.depth <= 1)) {
    const visit = (n: ts.Node): void => {
      if (ts.isBinaryExpression(n) && EQ_OPS.has(n.operatorToken.kind))
        ev.push(...roleLits([n.left, n.right]))
      const recv = n.parent
      if (
        ts.isArrayLiteralExpression(n) &&
        ts.isPropertyAccessExpression(recv) &&
        ts.isCallExpression(recv.parent)
      )
        ev.push(...roleLits([n]))
      ts.forEachChild(n, visit)
    }
    if (r.node.body) visit(r.node.body)
  }
  return cg.privilegeTierOf(ev, ROLE_LADDER)
}

function roleTierFamily(entries: readonly Entry[], mk: (e: Entry) => Emit): void {
  const groups = new Map<string, Map<string, Entry>>()
  for (const e of entries.filter(x => x.mutation)) {
    const router = e.rec.pathTemplate.replace('#trpc:', '').split('.').slice(0, -1).join('.')
    // Polyglot siblings share a route group: the declaring file AND its mount chain (Go `Group`, Django `include`).
    const poly = e.kind === 'polyglot_controller' ? `|${e.rec.mountChain.join('')}` : ''
    const key = e.kind === 'trpc' ? `trpc|${router}` : `${e.kind}|${e.rec.sourceFile}${poly}`
    const group = groups.get(key) ?? new Map<string, Entry>()
    const at = e.rec.handler ?? { file: e.rec.sourceFile, line: e.rec.line }
    const loc = `${at.file}:${at.line}`
    groups.set(key, group.set(loc, group.get(loc) ?? e))
  }
  const admin = cg.tierRank('tenant_admin_or_owner')
  for (const group of groups.values()) {
    const hs = [...group.values()]
    for (const e of hs) {
      const sibs = hs.filter(s => s !== e)
      const strong = sibs.filter(s => cg.tierRank(s.tier) >= admin)
      if (!strong.length || strong.length * 2 < sibs.length || cg.tierRank(e.tier) >= admin)
        continue
      const why =
        `${e.name} enforces only ${e.tier} while ${strong.length}/${sibs.length} sibling mutation(s) ` +
        `(${strong.map(s => s.name).join(', ')}) enforce tenant_admin_or_owner`
      const at = e.rec.handler ?? { file: e.rec.sourceFile, line: e.rec.line }
      mk(e)('weak_or_missing_role_guard', { file: at.file, depth: 0 }, at.line, [e.tier], why)
    }
  }
}

const MUTATING = (method: string): boolean =>
  !'GET HEAD OPTIONS QUERY SUBSCRIPTION'.split(' ').includes(method.toUpperCase())

/** Compile route-bound sink hypotheses from the unified route IR over one repo (bounded, total). */
const ACTION_MARK = '#action:'
export function compileSinkHypotheses(input: CompileSinkHypothesesInput): CompiledSinkReport {
  const index = sei.buildSinkEntryIndex(input)
  const routeIr = index.routeIr
  const g = cg.buildSinkCallGraph(input.repoDir, index.files)
  const extra = new Set((input.tenantHeaders ?? []).map(h => h.toLowerCase()))
  const actions = new Map<string, SinkServerActionBinding>()
  for (const a of input.runtimeServerActions ?? []) {
    for (const n of [a.exportName, a.actionName]) if (n) actions.set(n.toLowerCase(), a)
  }
  const out = new Map<string, CompiledSinkHypothesis>()
  const claim = hi.sinkSiteClaims() // a `high_impact` lead never repeats a `file:line` another hypothesis bound
  let unresolved = 0,
    nonHandler = 0
  let templateFiles: ReadonlyMap<string, string> = new Map()
  const mk =
    (
      entry: Pick<Entry, 'kind' | 'operationKey'> & {
        readonly rec: Pick<RouteGuardIRRecord, 'sourceFile' | 'line'>
      },
    ): Emit =>
    (kind, at, line, unbound, summary, extra) => {
      const key = `${kind}|${at.file}|${line}|${entry.rec.sourceFile}|${entry.rec.line}`
      if (out.has(key) || !claim(kind, at.file, line)) return
      const [family, suggestedOracle] = KIND_META[kind]
      const entrypoint = {
        entrypointFile: entry.rec.sourceFile,
        entrypointLine: entry.rec.line,
        entrypointKind: entry.kind,
      }
      const sink = {
        file: at.file,
        line,
        operationKey: entry.operationKey,
        hops: at.depth,
        unboundParams: [...new Set(unbound)],
      }
      out.set(key, {
        id: `sink_${fnv(key)}`,
        family,
        kind,
        ...sink,
        ...entrypoint,
        codeSlice: '', // allocated after every family emitted (rank-then-allocate)
        suggestedOracle,
        summary: summary.slice(0, RENDER.summaryChars),
        ...hi.tierOfKind(kind),
        ...extra,
      })
    }
  const entries: Entry[] = []
  // Python / Go route-table records bind to their handler bodies (one record per class-based-view verb).
  const records = routeIr.flatMap(r => er.expandPolyglotRecord(r, g.files))
  for (const rec of [...records, ...er.sdlRecords(input.sdlOperations ?? [], routeIr, g)]) {
    if (!g.files.has(rec.sourceFile)) {
      unresolved += cg.underRelRoots(rec.sourceFile, index.roots) ? 1 : 0
      continue
    }
    const poly = /\.(?:py|go|rb|java|kt|php|rs)$/.test(rec.sourceFile)
    const mark = rec.opKey.indexOf(ACTION_MARK)
    const actionName = mark >= 0 ? rec.opKey.slice(mark + ACTION_MARK.length) : undefined
    const bound = actionName ? actions.get(actionName.toLowerCase()) : undefined
    const page = bound ? `POST ${bound.pageRoute ?? bound.pagePath ?? rec.pathTemplate}` : ''
    const base = {
      rec,
      kind: poly ? ('polyglot_controller' as const) : rec.protocol,
      operationKey: bound ? `${page}#next-action:${bound.actionId.toLowerCase()}` : rec.opKey,
      mutation: MUTATING(rec.method),
      tier: 'public' as cg.PrivilegeTier,
    }
    if (poly) {
      const e: Entry = { ...base, name: rec.pathTemplate, inputKeys: [], reached: [] }
      if (!pf.polyglotEntry(rec, e.name, g.files, extra, mk(e))) unresolved += 1
      else {
        e.tier = entryTier(e, g) // route / mount / class guard chain only (no TS reach)
        entries.push(e)
        ps.polyglotScopeFamily(rec, e.name, g.files, mk(e))
        py.pythonHelperSsrf(rec, e.name, g.files, mk(e))
      }
      continue
    }
    const fn = sei.resolveEntryHandler(g, rec.sourceFile, rec.line)
    if (fn.kind !== 'handler') {
      if (fn.kind === 'non_handler') nonHandler += 1
      else unresolved += 1
      continue
    }
    const sf = g.sourceFile(fn.file)!
    const isDecl = (n: ts.Node): boolean =>
      ts.isVariableStatement(n) || ts.isPropertyAssignment(n) || ts.isExpressionStatement(n)
    const zod = callsIn(ts.findAncestor(fn.node, isDecl) ?? fn.node).find(
      c => /\.(?:object|strictObject|looseObject)$/.test(calleeOf(c, sf)) && objArg(c),
    )
    const schemaKeys = zod ? keysOf(objArg(zod)!, sf) : []
    const dtoKeys = g.inputDtoKeys(fn.file, fn.node)
    // Validator middleware schemas (`sValidator('form', Schema)`) bind the request body like an inline schema.
    const shape = rec.protocol === 'http' ? sei.extractRequestShapeHints(g, rec) : undefined
    const keys = [
      ...rec.paramSlots.map(p => p.name),
      ...schemaKeys,
      ...dtoKeys,
      ...(shape?.fields ?? []),
    ]
    const inputKeys = [...new Set(keys)]
    const name = actionName ?? fn.name
    const reached = g.reach(fn.file, fn.node, name)
    const e: Entry = { ...base, name, inputKeys, reached, ...(shape ? { shape } : {}) }
    e.tier = entryTier(e, g)
    entries.push(e)
    const emit = mk(e)
    ormFamily(e, g, emit)
    headerFamily(e, g, extra, emit)
    ssrfFamily(e, g, emit)
    stepUpFamily(e, g, emit)
    identityFamily(e, g, emit)
    hi.reachHighImpact(reached, g, emit)
  }
  // Ruby / Java / PHP / Rust tiers are not modeled from their guard chains yet (no evidence either way).
  roleTierFamily(
    entries.filter(e => e.kind !== 'polyglot_controller' || /\.(?:py|go)$/.test(e.rec.sourceFile)),
    mk,
  )
  authFamily(entries, g, (e, labels) => entryTier(e, g, labels), mk)
  const templates = compileTemplateSites(input)
  templateFiles = templates.files
  const templateDocs = new Set<string>()
  for (const t of templates.sites) {
    templateDocs.add(t.entrypointFile)
    const ref = {
      rec: { sourceFile: t.entrypointFile, line: t.entrypointLine },
      kind: 'template' as const,
      operationKey: t.operationKey,
    }
    const shape = t.requestShapeHint ? { requestShapeHint: t.requestShapeHint } : {}
    const extra = { ...shape, routeMatchTier: t.routeMatchTier }
    mk(ref)(t.kind, { file: t.file, depth: t.hops }, t.line, t.unbound, t.why, extra)
  }
  const headerClipped = new Set<string>()
  const sliceOf = (h: CompiledSinkHypothesis): string =>
    renderHypothesisCodeSlice(
      h,
      g.files.get(h.file) ?? templateFiles.get(h.file) ?? '',
      templateFiles.get(h.entrypointFile),
      RENDER,
      () => headerClipped.add(h.id),
    )
  const alloc = allocateCodeSlices([...out.values()], sliceOf, APP_KNOWLEDGE_BRIEFING_MAX_CHARS)
  const slicesDropped = alloc.slicesDropped
  // Dropped slices are already counted under `slicesDropped`; count header clips on kept slices only.
  const sliceHeadersTruncated = [...headerClipped].filter(id => alloc.slices.has(id)).length
  const order = (a: CompiledSinkHypothesis, b: CompiledSinkHypothesis): number =>
    a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || (a.kind < b.kind ? -1 : 1)
  const hypotheses = [...out.values()]
    .map(h => ({ ...h, codeSlice: alloc.slices.get(h.id) ?? '' }))
    .sort(order)
  const byKind: Partial<Record<SinkHypothesisKind, number>> = {}
  for (const h of hypotheses) byKind[h.kind] = (byKind[h.kind] ?? 0) + 1
  const reachFanoutTruncated = g.fanoutTruncatedEntries()
  const goHelperHopTruncated = goHelperHopTruncatedEntries(g.files)
  const routed = templates.sites.filter(t => isLiveBoundOperation(t.operationKey)).length
  const truncated =
    index.truncated ||
    templates.truncated ||
    templates.oversizeSkipped > 0 ||
    slicesDropped > 0 ||
    reachFanoutTruncated > 0 ||
    goHelperHopTruncated > 0 ||
    sliceHeadersTruncated > 0
  return {
    hypotheses,
    entrypoints: entries.length,
    templateEntrypoints: templateDocs.size,
    unresolvedEntrypoints: unresolved,
    nonHandlerRecords: nonHandler,
    byKind,
    truncated,
    walkTruncated: index.truncated,
    templateWalkTruncated: templates.walkTruncated,
    templateBindTruncated: templates.bindTruncated,
    oversizeSkipped: templates.oversizeSkipped,
    templateSitesRouted: routed,
    templateSitesUnrouted: templates.sites.length - routed,
    slicesDropped,
    reachFanoutTruncated,
    goHelperHopTruncated,
    sliceHeadersTruncated,
  }
}
