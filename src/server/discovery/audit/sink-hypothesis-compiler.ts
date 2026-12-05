/**
 * C21 single-pass 2-hop `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM).
 *
 * From every `RouteGuardIR` entrypoint (HTTP route, `'use server'` action incl. multiline builder chains, tRPC
 * procedure, GraphQL resolver, polyglot controller) it walks 0-2 import / call hops (`sink-callgraph-binder.ts`) and
 * emits typed, route-bound verification hypotheses across six STRUCTURAL sink families (framework grammar only, no
 * app nouns):
 *   1. `unscoped_orm_access` / `secondary_fk_binding` — PK access with a caller id and no tenant predicate, or a
 *      write binding a caller-supplied secondary FK (direct, nested `connect:` or a variable DTO spread);
 *   2. `weak_or_missing_role_guard` — guard-tier lattice divergence against sibling mutations;
 *   3. `unchecked_tenant_header` — a tenant-context request header read without a membership predicate;
 *   4. `outbound_ssrf_sink` — a caller URL reaching an outbound HTTP client without an allowlist / pinning guard;
 *   5. `step_up_factor_omission` — MFA disable / account deletion without a step-up (TOTP / re-auth) check;
 *   6. `unverified_identity_merge` — an auth / invite handler linking an existing user by email without a verified check.
 * Every suppression is PARAMETER-BOUND: a check only dominates a sink when it consumes the same caller value (or an
 * object fetched by it). Hypotheses are leads for the confirmation kernel, never findings.
 */
import ts from 'typescript'
import { APP_KNOWLEDGE_BRIEFING_MAX_CHARS, resolveDataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import {
  buildRepoSourceIndex, fieldStem, identifiersIn, isFkLikeField, SECONDARY_FK_STEMS, TENANT_STEMS, tenantStemOf, tenantStemsIn, wordOccurrences,
  type GraphqlSdlOperation,
} from './data-access-obligations.ts'
import { buildSinkCallGraph, isTsLike, privilegeTierOf, tierRank, type PrivilegeTier, type ReachedFn, type SinkCallGraph } from './sink-callgraph-binder.ts'

export type SinkFamily = 'orm_tenant_scope' | 'role_guard_tier' | 'tenant_header' | 'outbound_ssrf' | 'step_up_factor' | 'identity_merge'
export type SinkHypothesisKind = 'unscoped_orm_access' | 'secondary_fk_binding' | 'weak_or_missing_role_guard' | 'unchecked_tenant_header'
  | 'outbound_ssrf_sink' | 'step_up_factor_omission' | 'unverified_identity_merge'
export type SinkEntrypointKind = 'http' | 'server_action' | 'trpc' | 'graphql' | 'polyglot_controller'

export interface CompiledSinkHypothesis {
  readonly id: string; readonly family: SinkFamily; readonly kind: SinkHypothesisKind
  /** Sink location (`file:line`) and the entrypoint that reaches it. */
  readonly file: string; readonly line: number; readonly entrypointFile: string; readonly entrypointLine: number
  readonly entrypointKind: SinkEntrypointKind; readonly operationKey: string
  /** Import / call hops from the entrypoint to the sink (0 = in the handler). */
  readonly hops: number
  /** Caller-controlled names the sink consumes without a dominating, parameter-bound check. */
  readonly unboundParams: readonly string[]
  /** <= 30 source lines around the sink. */
  readonly codeSlice: string
  readonly suggestedOracle: string
  readonly summary: string
}
export interface SinkServerActionBinding { readonly actionId: string; readonly exportName?: string; readonly actionName?: string; readonly pageRoute?: string }
export interface CompileSinkHypothesesInput {
  readonly repoDir: string; readonly allowedRelRoots?: readonly string[]; readonly routeIr: readonly RouteGuardIRRecord[]
  readonly runtimeServerActions?: readonly SinkServerActionBinding[]; readonly sdlOperations?: readonly GraphqlSdlOperation[]
  /** Extra tenant-context header names (lower-case) beyond the structural `x-<tenant stem>[-id]` grammar. */
  readonly tenantHeaders?: readonly string[]
}
export interface CompiledSinkReport {
  readonly hypotheses: readonly CompiledSinkHypothesis[]; readonly entrypoints: number; readonly unresolvedEntrypoints: number
  readonly byKind: Readonly<Partial<Record<SinkHypothesisKind, number>>>
  /** Walk ceiling or the briefing char ceiling was hit (structured truncation telemetry). */
  readonly truncated: boolean; readonly slicesDropped: number
}

const FAMILY: Readonly<Record<SinkHypothesisKind, SinkFamily>> = {
  unscoped_orm_access: 'orm_tenant_scope', secondary_fk_binding: 'orm_tenant_scope', weak_or_missing_role_guard: 'role_guard_tier',
  unchecked_tenant_header: 'tenant_header', outbound_ssrf_sink: 'outbound_ssrf', step_up_factor_omission: 'step_up_factor', unverified_identity_merge: 'identity_merge',
}
const ORACLE: Readonly<Record<SinkHypothesisKind, string>> = {
  unscoped_orm_access: 'tenancy-visibility', secondary_fk_binding: 'tenancy-secondary-fk', weak_or_missing_role_guard: 'intra-tenant-rbac',
  unchecked_tenant_header: 'tenancy-canary', outbound_ssrf_sink: 'oob-custody', step_up_factor_omission: 'protocol-state', unverified_identity_merge: 'identity-binding',
}
const PK_OPS: ReadonlySet<string> = new Set(['findUnique', 'findUniqueOrThrow', 'findFirst', 'findFirstOrThrow', 'update', 'upsert', 'delete', 'findOne', 'findOneBy', 'findOneOrFail', 'findOneByOrFail', 'softDelete', 'remove'])
const WRITE_OPS: ReadonlySet<string> = new Set(['create', 'createMany', 'update', 'updateMany', 'upsert', 'save', 'insert'])
const OWNERSHIP_CALL_TOKENS: readonly string[] = ['assert', 'ensure', 'check', 'verify', 'authoriz', 'can', 'require', 'guard', 'permission', 'access', 'ismember', 'belongs']
const MEMBERSHIP_TOKENS: readonly string[] = ['member', 'membership', 'access', 'belong', 'assert', 'ensure', 'verify', 'check', 'authoriz', 'can']
const OUTBOUND_CLIENTS: ReadonlySet<string> = new Set([
  'fetch', 'axios', 'axios.get', 'axios.post', 'axios.put', 'axios.patch', 'axios.request', 'got', 'got.get', 'got.post', 'http.request', 'http.get',
  'https.request', 'https.get', 'ky', 'ky.get', 'undici.request', 'request', 'needle',
])
const URL_GUARD_TOKENS: readonly string[] = ['allowlist', 'allowedhost', 'allowedorigin', 'isallowed', 'validateurl', 'safeurl', 'isprivate', 'ssrf', 'assertpublic', 'hostallow', 'whitelist', 'pinned']
/** Matched against CALLEE names only (a `totpSecret: null` data key is the sink, never the check). */
const STEP_UP_CHECK_TOKENS: readonly string[] = [
  'totp', 'otp', 'authenticator', 'verifytwofactor', 'verify2fa', 'verifycode', 'reauthenticat', 'verifypassword', 'comparepassword', 'checkpassword',
  'bcryptcompare', 'argon2verify', 'stepup', 'webauthn',
]
const FACTOR_KEYS: readonly string[] = ['twofactorenabled', 'mfaenabled', 'totpenabled', 'otpenabled', 'twofactorsecret', 'totpsecret', 'mfasecret', 'otpsecret']
const FACTOR_CALL_TOKENS: readonly string[] = ['disable2fa', 'disabletwofactor', 'disablemfa', 'removemfa', 'disabletotp', 'removetwofactor', 'deleteuser', 'deleteaccount']
const VERIFIED_TOKENS: readonly string[] = ['emailverified', 'verifiedemail', 'isverified', 'emailverifiedat', 'verified']
const IDENTITY_CONTEXT_TOKENS: readonly string[] = ['auth', 'sso', 'oauth', 'callback', 'invite', 'signin', 'login', 'link', 'saml', 'oidc', 'provider']
const LINK_MODEL_STEMS: readonly string[] = ['account', 'identity', 'membership', 'member', 'oauthaccount', 'provider']
const POLY_OUTBOUND: readonly string[] = ['requests.get(', 'requests.post(', 'httpx.get(', 'httpx.post(', 'urlopen(', 'http.Get(', 'http.Post(', 'http.NewRequest(', 'Net::HTTP.get(', 'HTTParty.get(', 'Faraday.get(', 'getForObject(', 'URI.open(']
const POLY_REQUEST_MARKERS: readonly string[] = ['request.args', 'request.GET', 'request.json', 'request.data', 'request.form', 'params[', 'r.URL.Query', 'c.Query(', 'c.PostForm(', 'FormValue(', '@RequestParam', 'req.query', 'req.body']
const POLYGLOT = (f: string): boolean => /\.(?:py|go|rb|java|kt|php|rs)$/.test(f)
const norm = (s: string): string => s.toLowerCase().split('_').join('').split('-').join('').split('.').join('')

const fnv = (s: string): string => {
  let h = 0x811c9dc5
  for (const ch of s) { h ^= ch.charCodeAt(0); h = Math.imul(h, 0x01000193) >>> 0 }
  return h.toString(16).padStart(8, '0')
}
const callsIn = (n: ts.Node): ts.CallExpression[] => {
  const out: ts.CallExpression[] = []
  const visit = (x: ts.Node): void => { if (ts.isCallExpression(x)) out.push(x); ts.forEachChild(x, visit) }
  visit(n)
  return out
}
const calleeOf = (c: ts.CallExpression, sf: ts.SourceFile): string => c.expression.getText(sf).replace(/\s+/g, '').replace(/\?\./g, '.')
const objArg = (c: ts.CallExpression, i = 0): ts.ObjectLiteralExpression | undefined => { const a = c.arguments[i]; return a && ts.isObjectLiteralExpression(a) ? a : undefined }
const keyOf = (p: ts.ObjectLiteralElementLike, sf: ts.SourceFile): string => (p.name ? p.name.getText(sf).replace(/['"]/g, '') : '')
function propOf(o: ts.ObjectLiteralExpression | undefined, key: string, sf: ts.SourceFile): ts.Expression | undefined {
  for (const p of o?.properties ?? []) {
    if (keyOf(p, sf) !== key) continue
    if (ts.isPropertyAssignment(p)) return p.initializer
    if (ts.isShorthandPropertyAssignment(p)) return p.name
  }
  return undefined
}
/** Caller-tainted identifier names referenced by `e` (property-name positions excluded). */
function taintedNames(e: ts.Node, tainted: ReadonlySet<string>): string[] {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && tainted.has(n.text)) {
      const p = n.parent
      if (!(ts.isPropertyAccessExpression(p) && p.name === n) && !(ts.isPropertyAssignment(p) && p.name === n)) {
        out.add(ts.isPropertyAccessExpression(p) && p.expression === n ? p.name.text : n.text)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(e)
  return [...out]
}
const resultVar = (c: ts.Node): string | undefined => {
  let p: ts.Node | undefined = c.parent
  while (p && (ts.isAwaitExpression(p) || ts.isParenthesizedExpression(p) || ts.isAsExpression(p))) p = p.parent
  return p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name) ? p.name.text : undefined
}
const isSecondaryStem = (stem: string): boolean => SECONDARY_FK_STEMS.has(stem)

interface Entry {
  readonly rec: RouteGuardIRRecord; readonly kind: SinkEntrypointKind; readonly operationKey: string; readonly name: string
  readonly inputKeys: readonly string[]; readonly reached: readonly ReachedFn[]; tier: PrivilegeTier; readonly mutation: boolean
}
type Emit = (kind: SinkHypothesisKind, file: string, line: number, entry: Entry, hops: number, unbound: readonly string[], summary: string) => void

/** Parameter-bound dominance: does any check in the reach set (other than `sink`) consume one of `names`? */
function dominated(names: ReadonlySet<string>, reached: readonly ReachedFn[], g: SinkCallGraph, sink: ts.Node): boolean {
  if (names.size === 0) return false
  const hits = (n: ts.Node, sf: ts.SourceFile): boolean => identifiersIn(n.getText(sf)).some(id => names.has(id))
  for (const r of reached) {
    const sf = g.sourceFile(r.file)!
    let found = false
    const visit = (n: ts.Node): void => {
      if (found || n === sink) return
      if (ts.isCallExpression(n)) {
        const callee = calleeOf(n, sf), last = norm(callee.split('.').pop() ?? '')
        const argHit = n.arguments.some(a => hits(a, sf))
        if (argHit && OWNERSHIP_CALL_TOKENS.some(t => last.includes(t))) { found = true; return }
        const where = propOf(objArg(n), 'where', sf)
        if (argHit && where && ts.isObjectLiteralExpression(where) && tenantStemsIn(where.properties.map(p => keyOf(p, sf)).join(' ')).length > 0 && hits(where, sf)) { found = true; return }
      }
      if (ts.isBinaryExpression(n) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(n.operatorToken.kind)
        && hits(n, sf) && tenantStemsIn(n.getText(sf)).length > 0) { found = true; return }
      ts.forEachChild(n, visit)
    }
    if (r.node.body) visit(r.node.body)
    if (found) return true
  }
  return false
}

function ormFamily(e: Entry, g: SinkCallGraph, emit: Emit): void {
  const scopedRepos = new Set<string>()
  for (const r of e.reached) {
    const sf = g.sourceFile(r.file)!
    for (const c of callsIn(r.node)) {
      const callee = calleeOf(c, sf), parts = callee.split('.'), op = parts[parts.length - 1] ?? '', line = sf.getLineAndCharacterOfPosition(c.getStart(sf)).line + 1
      if (/getRepository\w*$/.test(op) && c.arguments.some(a => tenantStemsIn(a.getText(sf)).length > 0)) { const v = resultVar(c); if (v) scopedRepos.add(v); continue }
      if (op === 'createQueryBuilder') {
        let chain: ts.Node = c, clauses = ''
        while (ts.isPropertyAccessExpression(chain.parent) && ts.isCallExpression(chain.parent.parent)) {
          chain = chain.parent.parent
          const m = (chain as ts.CallExpression).expression as ts.PropertyAccessExpression
          if (m.name.text === 'where' || m.name.text === 'andWhere') clauses += ` ${(chain as ts.CallExpression).arguments.map(a => a.getText(sf)).join(' ')}`
        }
        const bound = taintedNames(chain, r.tainted)
        if (clauses && tenantStemsIn(clauses).length === 0 && bound.length && !dominated(new Set([...bound, resultVar(chain) ?? '']), e.reached, g, chain)) {
          emit('unscoped_orm_access', r.file, line, e, r.depth, bound, `query builder in ${r.name} filters by caller id without a tenant predicate`)
        }
        continue
      }
      if (!PK_OPS.has(op) && !WRITE_OPS.has(op)) continue
      const recvNode = ts.isPropertyAccessExpression(c.expression) ? c.expression.expression : undefined
      const repoCall = recvNode && ts.isCallExpression(recvNode) && /getRepository/.test(recvNode.expression.getText(sf)) ? recvNode : undefined
      const recv = parts.slice(0, -1).join('.'), isRepo = /repo(?:sitory)?$/i.test(parts[parts.length - 2] ?? '') || repoCall !== undefined
      const isPrisma = parts.length >= 3 && /^[a-z]\w*$/.test(parts[parts.length - 2] ?? '') && !isRepo
      if (!(isPrisma || isRepo) || scopedRepos.has(recv) || scopedRepos.has(parts[0]!)) continue
      // A workspace-scoped repository wrapper (`manager.getRepository(workspaceId, Entity)`) is tenant-bound at the source.
      if (repoCall && repoCall.arguments.some(a => tenantStemsIn(a.getText(sf)).length > 0)) continue
      const arg0 = objArg(c), whereExpr = isPrisma || op === 'findOne' || op === 'findOneOrFail' ? propOf(arg0, 'where', sf) : arg0 ?? c.arguments[0]
      if (PK_OPS.has(op) && whereExpr) {
        const whereKeys = ts.isObjectLiteralExpression(whereExpr) ? whereExpr.properties.map(p => keyOf(p, sf)) : ['id']
        const idKeys = whereKeys.filter(k => k === 'id' || k === 'uuid' || k === 'slug' || (isFkLikeField(k) && !tenantStemOf(k)))
        const bound = taintedNames(whereExpr, r.tainted)
        if (idKeys.length && bound.length && whereKeys.every(k => !tenantStemOf(k)) && tenantStemsIn(whereExpr.getText(sf)).length === 0) {
          const names = new Set([...bound, ...(resultVar(c) ? [resultVar(c)!] : [])])
          if (!dominated(names, e.reached, g, c)) emit('unscoped_orm_access', r.file, line, e, r.depth, bound, `${op} in ${r.name} by caller id (${bound.join(', ')}) without a tenant predicate`)
        }
      }
      if (!WRITE_OPS.has(op)) continue
      const data = isPrisma ? propOf(arg0, 'data', sf) : op === 'update' ? c.arguments[1] : c.arguments[0]
      if (!data) continue
      const fks: string[] = []
      if (ts.isObjectLiteralExpression(data)) {
        for (const p of data.properties) {
          const key = keyOf(p, sf), val = ts.isPropertyAssignment(p) ? p.initializer : ts.isShorthandPropertyAssignment(p) ? p.name : undefined
          if (ts.isSpreadAssignment(p) && taintedNames(p.expression, r.tainted).length) fks.push(...e.inputKeys.filter(k => isFkLikeField(k) && isSecondaryStem(fieldStem(k))))
          if (!val) continue
          if (isFkLikeField(key) && isSecondaryStem(fieldStem(key)) && taintedNames(val, r.tainted).length) fks.push(key)
          if (ts.isObjectLiteralExpression(val) && isSecondaryStem(fieldStem(key))) {
            const nested = propOf(val, 'connect', sf) ?? propOf(val, 'set', sf)
            if (nested && taintedNames(nested, r.tainted).length) fks.push(`${key}.connect`)
          }
        }
      } else if (taintedNames(data, r.tainted).length) fks.push(...e.inputKeys.filter(k => isFkLikeField(k) && isSecondaryStem(fieldStem(k))))
      const leaf = (k: string): string => k.replace(/\.connect$/, '')
      const unbound = [...new Set(fks)].filter(k => {
        const names = new Set([leaf(k), `${leaf(k)}Id`, ...taintedNames(data, r.tainted).filter(n => fieldStem(n) === fieldStem(leaf(k)))])
        return !dominated(names, e.reached, g, c)
      })
      if (unbound.length) emit('secondary_fk_binding', r.file, line, e, r.depth, unbound, `${op} in ${r.name} binds caller-supplied ${unbound.join(', ')} without a tenant ownership check`)
    }
  }
}

const isTenantHeader = (name: string, extra: ReadonlySet<string>): boolean => {
  const n = name.toLowerCase()
  if (extra.has(n)) return true
  if (!n.startsWith('x-')) return false
  const stems = n.slice(2).split('-').filter(s => s !== 'id' && s !== 'key')
  return stems.length > 0 && stems.length <= 2 && stems.some(s => TENANT_STEMS.has(s) && s !== 'user')
}

function headerFamily(e: Entry, g: SinkCallGraph, extra: ReadonlySet<string>, emit: Emit): void {
  for (const r of e.reached) {
    const sf = g.sourceFile(r.file)!
    const visit = (n: ts.Node): void => {
      const lit = ts.isStringLiteralLike(n) && isTenantHeader(n.text, extra) ? n : undefined
      const owner = lit && ts.findAncestor(lit, x => ts.isCallExpression(x) || ts.isElementAccessExpression(x))
      if (lit && owner && /header/i.test(owner.getText(sf).slice(0, 80))) {
        const top = ts.findAncestor(owner, x => ts.isVariableDeclaration(x))
        const names = new Set(top && ts.isVariableDeclaration(top) ? identifiersIn(top.name.getText(sf)) : [])
        const membership = names.size > 0 && e.reached.some(rr => {
          const s2 = g.sourceFile(rr.file)!
          return callsIn(rr.node).some(c => {
            if (!c.arguments.some(a => identifiersIn(a.getText(s2)).some(id => names.has(id)))) return false
            const last = norm(calleeOf(c, s2)), where = propOf(objArg(c), 'where', s2)
            return MEMBERSHIP_TOKENS.some(t => last.includes(t)) || Boolean(where && /\buserId\b|\bmembers?\b|\buser\b/.test(where.getText(s2)))
          })
        })
        if (!membership) emit('unchecked_tenant_header', r.file, sf.getLineAndCharacterOfPosition(lit.getStart(sf)).line + 1, e, r.depth, [lit.text.toLowerCase()],
          `${r.name} reads tenant-context header ${lit.text.toLowerCase()} without a membership predicate`)
      }
      ts.forEachChild(n, visit)
    }
    if (r.node.body) visit(r.node.body)
  }
}

function ssrfFamily(e: Entry, g: SinkCallGraph, emit: Emit): void {
  const guarded = e.reached.some(r => URL_GUARD_TOKENS.some(t => norm(r.node.getText(g.sourceFile(r.file)!)).includes(t)))
  if (guarded) return
  for (const r of e.reached) {
    const sf = g.sourceFile(r.file)!
    for (const c of callsIn(r.node)) {
      if (!OUTBOUND_CLIENTS.has(calleeOf(c, sf))) continue
      const a = c.arguments[0]
      if (!a) continue
      // A constant origin prefix (`${BASE}/x/${id}` / 'https://api/' + id) pins the host: path-only injection is out of family.
      if (ts.isTemplateExpression(a) && a.head.text.length > 0) continue
      if (ts.isBinaryExpression(a) && ts.isStringLiteralLike(a.left)) continue
      const target = ts.isObjectLiteralExpression(a) ? propOf(a, 'url', sf) ?? a : a
      const bound = taintedNames(target, r.tainted)
      if (bound.length) emit('outbound_ssrf_sink', r.file, sf.getLineAndCharacterOfPosition(c.getStart(sf)).line + 1, e, r.depth, bound, `${calleeOf(c, sf)} in ${r.name} fetches caller-supplied ${bound.join(', ')} without a host allowlist`)
    }
  }
}

function stepUpFamily(e: Entry, g: SinkCallGraph, emit: Emit): void {
  const callees = e.reached.flatMap(r => callsIn(r.node).map(c => norm(calleeOf(c, g.sourceFile(r.file)!))))
  if (callees.some(t => STEP_UP_CHECK_TOKENS.some(k => t.includes(k)))) return
  for (const r of e.reached) {
    const sf = g.sourceFile(r.file)!
    for (const c of callsIn(r.node)) {
      const callee = calleeOf(c, sf), parts = callee.split('.'), last = norm(parts[parts.length - 1] ?? ''), model = norm(parts[parts.length - 2] ?? '')
      const data = propOf(objArg(c), 'data', sf)
      const disablesFactor = data && ts.isObjectLiteralExpression(data) && data.properties.some(p => {
        const v = ts.isPropertyAssignment(p) ? p.initializer.getText(sf) : ''
        return FACTOR_KEYS.includes(norm(keyOf(p, sf))) && (v === 'false' || v === 'null')
      })
      const deletesAccount = (model === 'user' && (last === 'delete' || last === 'deletemany')) || FACTOR_CALL_TOKENS.some(t => last === t)
      if (!disablesFactor && !deletesAccount) continue
      emit('step_up_factor_omission', r.file, sf.getLineAndCharacterOfPosition(c.getStart(sf)).line + 1, e, r.depth, [],
        `${r.name} ${disablesFactor ? 'disables a second factor' : 'deletes the account'} without a step-up (TOTP / re-auth) check`)
      return
    }
  }
}

function identityFamily(e: Entry, g: SinkCallGraph, emit: Emit): void {
  const ctx = norm(`${e.rec.sourceFile} ${e.name} ${e.operationKey}`)
  if (!IDENTITY_CONTEXT_TOKENS.some(t => ctx.includes(t))) return
  if (e.reached.some(r => { const t = norm(r.node.getText(g.sourceFile(r.file)!)); return VERIFIED_TOKENS.some(k => t.includes(k)) })) return
  let byEmail = false
  for (const r of e.reached) {
    const sf = g.sourceFile(r.file)!
    for (const c of callsIn(r.node)) {
      const callee = calleeOf(c, sf), parts = callee.split('.'), last = parts[parts.length - 1] ?? '', model = norm(parts[parts.length - 2] ?? '')
      const where = propOf(objArg(c), 'where', sf)
      if ((model === 'user' && where && ts.isObjectLiteralExpression(where) && where.properties.some(p => keyOf(p, sf) === 'email')) || /^(?:find|get)User(?:By)?Email$/i.test(last)) { byEmail = true; continue }
      const linkModel = LINK_MODEL_STEMS.includes(model) && (last === 'create' || last === 'upsert')
      const nestedLink = last === 'update' && model === 'user' && /accounts?\s*:\s*\{\s*(?:create|connect)/.test(c.getText(sf))
      if (byEmail && (linkModel || nestedLink || /^(?:link|merge|connect)(?:Account|Identity|User)/i.test(last))) {
        emit('unverified_identity_merge', r.file, sf.getLineAndCharacterOfPosition(c.getStart(sf)).line + 1, e, r.depth, ['email'],
          `${r.name} links an existing user located by email without an email-verified check`)
        return
      }
    }
  }
}

/** Guard texts evidencing the entry tier: IR guard chain + guard-like calls / role literals in the handler and its 1st hop. */
function entryTier(rec: RouteGuardIRRecord, reached: readonly ReachedFn[], g: SinkCallGraph): PrivilegeTier {
  const texts = [...rec.guardChain]
  for (const r of reached) {
    if (r.depth > 1) continue
    const sf = g.sourceFile(r.file)!
    for (const c of callsIn(r.node)) {
      const callee = calleeOf(c, sf), last = norm(callee.split('.').pop() ?? '')
      if (OWNERSHIP_CALL_TOKENS.some(t => last.includes(t)) || /role/i.test(c.getText(sf).slice(0, 200))) texts.push(callee, ...c.arguments.filter(ts.isStringLiteralLike).map(a => `${a.text}`))
    }
    const visit = (n: ts.Node): void => {
      if (ts.isBinaryExpression(n) && /role/i.test(n.left.getText(sf)) && ts.isStringLiteralLike(n.right)) texts.push(n.right.text)
      if (ts.isArrayLiteralExpression(n) && /role/i.test(n.parent.getText(sf).slice(0, 200))) texts.push(...n.elements.filter(ts.isStringLiteralLike).map(x => x.text))
      ts.forEachChild(n, visit)
    }
    if (r.node.body) visit(r.node.body)
  }
  return privilegeTierOf(texts)
}

function roleTierFamily(entries: readonly Entry[], emit: Emit): void {
  const groups = new Map<string, Entry[]>()
  for (const e of entries) {
    if (!e.mutation) continue
    const key = e.kind === 'trpc' ? `trpc|${e.rec.pathTemplate.replace('#trpc:', '').split('.').slice(0, -1).join('.')}` : `${e.kind}|${e.rec.sourceFile}`
    groups.set(key, [...(groups.get(key) ?? []), e])
  }
  for (const hs of groups.values()) {
    const uniq = [...new Map(hs.map(h => [`${h.rec.sourceFile}:${h.rec.line}`, h] as const)).values()]
    for (const e of uniq) {
      const sibs = uniq.filter(s => s !== e), strong = sibs.filter(s => tierRank(s.tier) >= tierRank('tenant_admin_or_owner'))
      if (strong.length === 0 || strong.length * 2 < sibs.length || tierRank(e.tier) >= tierRank('tenant_admin_or_owner')) continue
      emit('weak_or_missing_role_guard', e.rec.sourceFile, e.rec.line, e, 0, [e.tier],
        `${e.name} enforces only ${e.tier} while ${strong.length}/${sibs.length} sibling mutation(s) (${strong.map(s => s.name).join(', ')}) enforce tenant_admin_or_owner`)
    }
  }
}

/** Lexical single-hop pass over a polyglot controller body (outbound SSRF, tenant header, step-up omission). */
function polyglotEntry(e: Entry, text: string, extra: ReadonlySet<string>, emit: Emit): void {
  const lines = text.split('\n'), start = e.rec.line - 1, indent = (l: string): number => l.length - l.trimStart().length
  let end = Math.min(lines.length, start + 120)
  for (let i = start + 2; i < end; i += 1) { const l = lines[i]!; if (l.trim() && indent(l) <= indent(lines[start] ?? '') && /^\s*(?:def |func |public |private |@|class |end\b|})/.test(l)) { end = i; break } }
  const body = lines.slice(start, end).join('\n'), lower = norm(body)
  const requestVars = new Set<string>()
  for (const l of lines.slice(start, end)) {
    const m = /^\s*(?:var\s+|let\s+|final\s+)?([A-Za-z_]\w*)\s*:?=/.exec(l)
    if (m && POLY_REQUEST_MARKERS.some(k => l.includes(k))) requestVars.add(m[1]!)
  }
  for (let i = start; i < end; i += 1) {
    const l = lines[i]!
    const sink = POLY_OUTBOUND.find(k => l.includes(k))
    if (sink && !URL_GUARD_TOKENS.some(t => lower.includes(t))) {
      const arg = l.slice(l.indexOf(sink) + sink.length)
      const bound = identifiersIn(arg.split(')')[0] ?? '').filter(id => requestVars.has(id))
      if (bound.length || POLY_REQUEST_MARKERS.some(k => arg.includes(k))) emit('outbound_ssrf_sink', e.rec.sourceFile, i + 1, e, 0, bound.length ? bound : ['request'], `${sink.slice(0, -1)} in ${e.name} fetches a caller-supplied URL without a host allowlist`)
    }
    for (const m of l.matchAll(/["']([Xx]-[A-Za-z-]+)["']/g)) {
      if (!isTenantHeader(m[1]!, extra) || !/header/i.test(l)) continue
      const v = /^\s*(?:var\s+|let\s+)?([A-Za-z_]\w*)\s*:?=/.exec(l)?.[1]
      const checked = v && lines.slice(i + 1, end).some(x => x.includes(v) && MEMBERSHIP_TOKENS.some(t => norm(x).includes(t)))
      if (!checked) emit('unchecked_tenant_header', e.rec.sourceFile, i + 1, e, 0, [m[1]!.toLowerCase()], `${e.name} reads tenant-context header ${m[1]!.toLowerCase()} without a membership predicate`)
    }
  }
  const checkLines = lines.slice(start, end).filter(l => l.includes('(') && !FACTOR_KEYS.some(k => norm(l).includes(k))).map(norm)
  if (FACTOR_KEYS.some(k => lower.includes(k)) && /(?:false|nil|none|null)/i.test(body) && !checkLines.some(l => STEP_UP_CHECK_TOKENS.some(t => l.includes(t)))) {
    emit('step_up_factor_omission', e.rec.sourceFile, e.rec.line, e, 0, [], `${e.name} disables a second factor without a step-up (TOTP / re-auth) check`)
  }
}

const entryKindOf = (r: RouteGuardIRRecord): SinkEntrypointKind => (POLYGLOT(r.sourceFile) ? 'polyglot_controller' : r.protocol)
const isMutation = (r: RouteGuardIRRecord): boolean => !['GET', 'HEAD', 'OPTIONS', 'QUERY', 'SUBSCRIPTION'].includes(r.method.toUpperCase())

/** Compile route-bound sink hypotheses from the unified route IR over one repo (bounded, never throws on bad input). */
export function compileSinkHypotheses(input: CompileSinkHypothesesInput): CompiledSinkReport {
  const budgets = resolveDataAccessObligationScanBudgets({})
  const index = buildRepoSourceIndex(input.repoDir, budgets)
  const roots = (input.allowedRelRoots ?? []).map(r => r.replace(/^\.?\/+|\/+$/g, '')).filter(Boolean)
  const inRoots = (rel: string): boolean => roots.length === 0 || roots.some(r => rel === r || rel.startsWith(`${r}/`))
  const g = buildSinkCallGraph(input.repoDir, index.files.map(f => ({ rel: f.rel, text: f.text })))
  const extra = new Set((input.tenantHeaders ?? []).map(h => h.toLowerCase()))
  const actionByName = new Map((input.runtimeServerActions ?? []).flatMap(a => [a.exportName, a.actionName].filter((n): n is string => !!n).map(n => [n.toLowerCase(), a] as const)))
  const records: RouteGuardIRRecord[] = [...input.routeIr]
  const gqlFields = new Set(records.filter(r => r.protocol === 'graphql').map(r => r.pathTemplate.replace('#gql:', '')))
  for (const op of input.sdlOperations ?? []) {
    if (gqlFields.has(op.field)) continue
    for (const [rel, text] of g.files) {
      if (!isTsLike(rel) || !/resolver/i.test(rel + text.slice(0, 4_000))) continue
      const at = wordOccurrences(text, op.field).find(i => { const rest = text.slice(i + op.field.length).trimStart(); return rest.startsWith(':') || rest.startsWith('(') })
      if (at === undefined) continue
      const line = text.slice(0, at).split('\n').length, method = op.type.toUpperCase()
      records.push({ opKey: `graphql:${method} #gql:${op.field}`, protocol: 'graphql', framework: 'graphql', method, pathTemplate: `#gql:${op.field}`, sourceFile: rel, line, mountChain: [], guardChain: [], paramSlots: [], provenance: 'inferred', confidence: 0.4 })
      gqlFields.add(op.field)
      break
    }
  }
  const out = new Map<string, CompiledSinkHypothesis>()
  let briefingChars = 0, slicesDropped = 0, unresolved = 0
  const emit: Emit = (kind, file, line, entry, hops, unbound, summary) => {
    const key = `${kind}|${file}|${line}|${entry.rec.sourceFile}|${entry.rec.line}`
    if (out.has(key)) return
    const lines = (g.files.get(file) ?? '').split('\n'), from = Math.max(0, line - 6)
    let codeSlice = lines.slice(from, from + 30).map(l => (l.length > 200 ? `${l.slice(0, 200)}…` : l)).join('\n')
    if (briefingChars + codeSlice.length > APP_KNOWLEDGE_BRIEFING_MAX_CHARS) { codeSlice = ''; slicesDropped += 1 } else briefingChars += codeSlice.length
    out.set(key, {
      id: `sink_${fnv(key)}`, family: FAMILY[kind], kind, file, line, entrypointFile: entry.rec.sourceFile, entrypointLine: entry.rec.line, entrypointKind: entry.kind,
      operationKey: entry.operationKey, hops, unboundParams: [...new Set(unbound)], codeSlice, suggestedOracle: ORACLE[kind], summary: summary.slice(0, 240),
    })
  }
  const entries: Entry[] = []
  for (const rec of records) {
    if (!inRoots(rec.sourceFile)) continue
    const kind = entryKindOf(rec), actionName = rec.opKey.includes('#action:') ? rec.opKey.slice(rec.opKey.indexOf('#action:') + 8) : undefined
    const bound = actionName ? actionByName.get(actionName.toLowerCase()) : undefined
    const operationKey = bound ? `POST ${bound.pageRoute ?? rec.pathTemplate}#next-action:${bound.actionId.toLowerCase()}` : rec.opKey
    if (kind === 'polyglot_controller') {
      const text = g.files.get(rec.sourceFile)
      if (text === undefined) { unresolved += 1; continue }
      polyglotEntry({ rec, kind, operationKey, name: rec.pathTemplate, inputKeys: [], reached: [], tier: 'public', mutation: isMutation(rec) }, text, extra, emit)
      continue
    }
    const fn = g.entryFunctionAt(rec.sourceFile, rec.line)
    if (!fn) { unresolved += 1; continue }
    const reached = g.reach(rec.sourceFile, fn.node, actionName ?? fn.name)
    const sf = g.sourceFile(rec.sourceFile)!, stmt = ts.findAncestor(fn.node, n => ts.isVariableStatement(n) || ts.isPropertyAssignment(n) || ts.isExpressionStatement(n)) ?? fn.node
    const zod = callsIn(stmt).find(c => /\.(?:object|strictObject|looseObject)$/.test(calleeOf(c, sf)) && objArg(c))
    const inputKeys = [...new Set([...rec.paramSlots.map(p => p.name), ...(zod ? objArg(zod)!.properties.map(p => keyOf(p, sf)) : [])])]
    const e: Entry = { rec, kind, operationKey, name: actionName ?? fn.name, inputKeys, reached, tier: 'public', mutation: isMutation(rec) }
    e.tier = entryTier(rec, reached, g)
    entries.push(e)
    ormFamily(e, g, emit); headerFamily(e, g, extra, emit); ssrfFamily(e, g, emit); stepUpFamily(e, g, emit); identityFamily(e, g, emit)
  }
  roleTierFamily(entries, emit)
  const hypotheses = [...out.values()].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || (a.kind < b.kind ? -1 : 1)))
  const byKind: Partial<Record<SinkHypothesisKind, number>> = {}
  for (const h of hypotheses) byKind[h.kind] = (byKind[h.kind] ?? 0) + 1
  return { hypotheses, entrypoints: entries.length, unresolvedEntrypoints: unresolved, byKind, truncated: index.truncated || slicesDropped > 0, slicesDropped }
}
