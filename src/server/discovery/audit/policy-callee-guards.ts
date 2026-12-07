/**
 * Bounded 1-hop callee guard resolution for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * A handler that calls a helper / service function defined in the same file, the same Go package, or a module the
 * handler's file imports inherits that helper's OWN role guard (e.g. `loadManageableTeam()` checking `role !== ADMIN` in
 * `lib/team-access.ts`). Only distinctive compound helper names resolve, ambiguous names (several reachable definitions
 * in different files) never resolve, and nothing is followed past one hop (0-FP direction). Language grammar only, no
 * target-app identifiers. Hitting the per-handler ceiling is reported (`capped`), never silent.
 */
import { collectGuardBodyVerdicts, isVacuousGuardLabel, type GuardBodyEvidence, type GuardVerdictIndex } from './guard-body-liveness.ts'

/** Per-handler ceiling on resolved callee guards (scan stays linear; hitting it marks the policy model `truncated`). */
export const MAX_CALLEE_GUARDS_PER_UNIT = 8
/** Import / module-reference lines across TS/JS, Python, Ruby, PHP, Java, and Go (incl. Go import-block string lines). */
const IMPORT_LINE_RE = /^\s*(?:import\b|from\s+[\w.]+\s+import\b|export\b.*\bfrom\b|\}\s*from\b|use\s+[\w\\]|require(?:_relative)?\b|include\b|extend\b)|\brequire\s*\(|\bimport\s*\(|^\s*(?:[\w.]+\s+)?"[\w./-]+"\s*$/
const INDEX_STEMS: ReadonlySet<string> = new Set(['index', '__init__', 'mod', 'main', 'init'])
/** Distinctive helper names only (`assertAdminPermission`, `require_team_role`): bare verbs (`delete`, `update`) never resolve. */
const COMPOUND_NAME_RE = /[a-z0-9][A-Z]|[A-Za-z0-9]_[A-Za-z]/

/** Minimal handler-unit shape (structurally satisfied by the extractor's `Unit`). */
export interface CalleeUnitLike {
  readonly name: string; readonly file: string; readonly lang: string; readonly routeHint?: string | undefined; readonly handlerLike: boolean
  readonly tokens: ReadonlySet<string>; readonly guards: readonly { readonly roles: readonly string[]; readonly text: string }[]
}
/** One inherited guard: the referenced helper name, its privileged roles, and the helper's guard text. */
export interface CalleeGuardHit { readonly ref: string; readonly roles: readonly string[]; readonly text: string }
interface CalleeDef<U> { readonly unit: U; readonly roles: readonly string[]; readonly text: string }

function importTokens(text: string): ReadonlySet<string> {
  const out = new Set<string>()
  for (const l of text.split('\n')) if (IMPORT_LINE_RE.test(l)) for (const t of l.toLowerCase().split(/[^a-z0-9_-]+/)) if (t) out.add(t)
  return out
}
const dirOf = (rel: string): string => rel.slice(0, Math.max(0, rel.lastIndexOf('/')))
/** Module name a caller would import a file by: Go = package dir; `index` / `__init__` = parent dir; else basename. */
function moduleStem(rel: string, lang: string): string {
  const parts = rel.toLowerCase().split('/'), base = (parts.pop() ?? '').replace(/\.\w+$/, '')
  return lang === 'go' || INDEX_STEMS.has(base) ? parts[parts.length - 1] ?? '' : base
}

/**
 * Resolve 1-hop callee guards for every handler-like unit. Must run on the units' OWN (unresolved) guards, before the
 * extractor merges class / route / helper guards into them. `privRoles` keeps only privileged roles; `rankRoles` orders.
 */
export function collectCalleeGuards<U extends CalleeUnitLike>(
  units: readonly U[], fileText: ReadonlyMap<string, string>,
  privRoles: (roles: readonly string[]) => string[], rankRoles: (roles: readonly string[]) => string[],
): { readonly byUnit: Map<U, CalleeGuardHit[]>; readonly capped: boolean } {
  const defs = new Map<string, CalleeDef<U>[]>()
  for (const u of units) {
    if (u.routeHint || u.name.length < 6 || !COMPOUND_NAME_RE.test(u.name)) continue
    const own = u.guards.filter(g => privRoles(g.roles).length > 0)
    if (own.length) defs.set(u.name, [...(defs.get(u.name) ?? []), { unit: u, roles: privRoles(own.flatMap(g => g.roles)), text: own[0]!.text }])
  }
  const byUnit = new Map<U, CalleeGuardHit[]>(), importCache = new Map<string, ReadonlySet<string>>()
  if (defs.size === 0) return { byUnit, capped: false }
  const importsOf = (rel: string): ReadonlySet<string> => {
    let s = importCache.get(rel)
    if (!s) { s = importTokens(fileText.get(rel) ?? ''); importCache.set(rel, s) }
    return s
  }
  let capped = false
  for (const u of units) {
    if (!u.handlerLike) continue
    const hits: CalleeGuardHit[] = []
    for (const tok of u.tokens) {
      const cands = tok === u.name ? undefined : defs.get(tok)
      if (!cands) continue
      const reach = cands.filter(d => d.unit !== u && (d.unit.file === u.file || (u.lang === 'go' && d.unit.lang === 'go' && dirOf(d.unit.file) === dirOf(u.file))
        || importsOf(u.file).has(moduleStem(d.unit.file, d.unit.lang))))
      const local = reach.filter(d => d.unit.file === u.file), pick = local.length ? local : reach
      if (!pick.length || new Set(pick.map(d => d.unit.file)).size !== 1) continue
      if (hits.length >= MAX_CALLEE_GUARDS_PER_UNIT) { capped = true; break }
      hits.push({ ref: tok, roles: rankRoles(pick.flatMap(d => d.roles)), text: `${tok} -> ${pick[0]!.text}`.slice(0, 160) })
    }
    if (hits.length) byUnit.set(u, hits)
  }
  return { byUnit, capped }
}

/** Innermost still-open `callee({ ...` object-literal argument in the preceding text (`requireTeamRole({`, `.meta({`). */
const OPEN_CALL_ARG_RE = /([A-Za-z_$][\w$]*)\s*\(\s*\{[^(){}]*(?:\{[^(){}]*\}[^(){}]*)*$/
/** Callees whose object argument is a write payload / response body, never a role restriction. */
const NON_GUARD_CALLEE_RE = /^(?:json|send|render|respond|reply|status|ok|created|push|emit|log|info|warn|error|debug|assign|parse|stringify|(?:create|update|upsert|insert|save|set|add|seed|invite|register)\w*)$/i

const inWhereCtx = (before: string): boolean => before.lastIndexOf('where') > Math.max(before.lastIndexOf('data'), before.lastIndexOf('values'))
/**
 * Plural `roles:` key is a role restriction when it sits in a query filter (`where`, incl. `buildXWhereQuery({`) or is
 * an object argument to a guard-ish call (`requireTeamRole({ roles })`, `.meta({ roles })`), never a write payload.
 */
function rolesArgCtx(before: string): boolean {
  if (inWhereCtx(before.toLowerCase())) return true
  const m = OPEN_CALL_ARG_RE.exec(before)
  return !!m && !NON_GUARD_CALLEE_RE.test(m[1]!) && !/\b(?:data|values|create|update|set)\s*:/.test(m[0])
}
/**
 * Interpret one `role(s):` key match (groups: 1 key, 2 `{ in: [..] }`, 3 `[..]`, 4 value, 5 permission-map key). Singular
 * `role:` counts only inside a query filter; plural `roles:` also as a guard-call argument. `SOME_PERMISSIONS_MAP['MANAGE_X']`
 * names its roles or defaults to `admin`; read-only map keys are not restrictions.
 */
export function roleKeyGuardPart(
  m: RegExpExecArray, before: string, rolesInArgs: (text: string) => string[],
): { readonly roles: string[]; readonly action?: string } | undefined {
  if (!(m[1] === 'roles' ? rolesArgCtx(before) : inWhereCtx(before))) return undefined
  const key = m[5]
  if (key === undefined) return { roles: rolesInArgs(m[2] ?? m[3] ?? m[4] ?? '') }
  if (!/permission|role/i.test(m[4] ?? '') || /^(?:VIEW|READ|GET|LIST)_/i.test(key)) return undefined
  const explicit = rolesInArgs(key)
  return { roles: explicit.length ? explicit : ['admin'], action: key }
}

// ---- restriction-shape & route-anchor hygiene (0-FP direction) --------------------------------------------------
//
// A white-box `admin` premise must come from a guard that DENIES non-privileged callers on THAT route. These
// shared primitives (used by every guard rule, so helpers, 1-hop callees, and handler bodies all pass through them)
// drop four non-restrictive shapes and one unanchored-route shape:
//   - explicit opt-out / delegated guards (`NoPermissionGuard`, `PublicEndpointGuard`, `CustomPermissionGuard`);
//   - dynamic `*PermissionGuard` classes / factories without a static flag (`canActivate` is resolved; see `nestGuardShape`);
//   - privileged fast-paths that only GRANT (`if (role === 'ADMIN') return true`, `return true if user.admin?`, early data
//     returns `if (isAdmin) return svc.all()`) unless the very next statement unconditionally denies,
//     alternatives (`isAdmin || hasPermission(..)`), and data-scoping role reads (`role === 'ADMIN' ? all : own`, `members.filter(m => m.role === 'ADMIN')`);
//   - route hints whose class prefix or path argument is not a string literal, or whose path is all wildcards
//     (`GET /:a/:b`), which would bind the premise to every route of that arity.

/** Guards that declare "no permission here" or delegate the check elsewhere: never a role restriction. */
const OPT_OUT_GUARD_RE = /\b(?:No|Public|Custom|Optional|Skip|Anonymous)(?=[A-Z])\w*Guard\b/g
export const isOptOutGuard = (name: string): boolean => /^(?:No|Public|Custom|Optional|Skip|Anonymous)(?=[A-Z])\w*Guard\b/.test(name.trim())
/** `@UseGuards(...)` argument list with opt-out / delegated guards removed. */
export const stripOptOutGuards = (inner: string): string => inner.replace(OPT_OUT_GUARD_RE, '')

/** Fixed permission-flag arguments (`PermissionFlagType.WORKSPACE`, `MANAGE_BILLING`, `'billing:manage'`): privileged by design. */
const STATIC_PERM_ARGS_RE = /^\s*\[?\s*(?:[A-Z]\w*(?:\.\w+)+|[A-Z][A-Z0-9_]*|'[\w:. -]+'|"[\w:. -]+")(?:\s*,\s*(?:[A-Z]\w*(?:\.\w+)+|[A-Z][A-Z0-9_]*|'[\w:. -]+'|"[\w:. -]+"))*\s*,?\s*\]?\s*$/
const ROLE_NAMED_GUARD_RE = /^\w*(?:SuperAdmin|Admin|Owner|Staff|Role)\w*Guard$/
/** `*PermissionGuard` / `*PermissionsGuard` class names (one shared matcher; the name only routes to body resolution, it never certifies). */
const PERMISSION_GUARD_SUFFIX_RE = /Permissions?Guard$/
const isPermissionNamedGuard = (name: string): boolean => PERMISSION_GUARD_SUFFIX_RE.test(name)
/** NestJS guard-list shape: does it restrict by role, may it default to `admin`, and which guard classes need `canActivate` resolution? */
export interface NestGuardShape { readonly restricts: boolean; readonly adminDefault: boolean; readonly refs: readonly string[] }

/**
 * Role-restriction shape of a `@UseGuards(...)` argument list (opt-outs already stripped) or a single `*PermissionGuard(...)`
 * factory. Only role-named guards (`AdminGuard`, `RolesGuard`) and permission factories over STATIC flags
 * (`SettingsPermissionGuard(PermissionFlagType.WORKSPACE)`) may default to `admin`. A dynamic factory
 * (`PermissionGuard(req => req.params.scope)`) never does, and a bare `*PermissionGuard` class is returned in `refs` so the
 * extractor resolves its `canActivate` body instead (a grant-only admin fast-path there is not a restriction). Guard classes in
 * `vacuous` (`collectVacuousGuardNames`: the body grants with no identity / role check) never restrict, whatever their name.
 * C6-P1: when `vacuous` carries body verdicts (`GuardVerdictIndex`), ONLY a `proven_enforced` role / privilege body restricts
 * (even under an opaque name); unresolved / unknown / vacuous guards never do. Without verdicts the name shape is provisional:
 * `dropVacuousGuards` body-resolves it before any premise or lead suppression.
 */
export function nestGuardShape(list: string, vacuous?: GuardVerdictIndex): NestGuardShape {
  const items: string[] = []
  let depth = 0, cur = ''
  for (const ch of list) {
    if (ch === ',' && depth === 0) { items.push(cur); cur = ''; continue }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1)
    cur += ch
  }
  items.push(cur)
  let restricts = false, adminDefault = false
  const refs: string[] = []
  for (const item of items) {
    const m = /^\s*(?:new\s+)?([\w$.]+)\s*(?:\(([\s\S]*?)\)?\s*)?$/.exec(item)
    const name = m?.[1]?.split('.').pop() ?? ''
    if (!m || !name) continue
    if (vacuous?.has(name)) continue // body-inspected guard that grants unconditionally: a name is not a restriction
    if (/\bWorkspacePermission\./.test(item)) { restricts = adminDefault = true; continue }
    const ev = vacuous?.verdicts?.get(name), proven = ev?.verdict === 'proven_enforced' && ev.admin
    if (isOptOutGuard(name) || (vacuous?.verdicts && !proven)) continue // C6-P1: with body evidence, an unproven body never restricts
    const permNamed = isPermissionNamedGuard(name)
    // A proven body certifies a bare guard class; a generic policy FACTORY (`AccessPolicyGuard(policy)`) restricts only as its
    // policy argument does (`extractNestPermissionFlagHits`), never by its proven body or a CONST_CASE argument alone.
    if (ROLE_NAMED_GUARD_RE.test(name) || (proven && !permNamed && m[2] === undefined)) { restricts = adminDefault = true; continue }
    if (!permNamed) continue
    restricts = true
    if (m[2] === undefined) refs.push(name)
    else if (STATIC_PERM_ARGS_RE.test(m[2])) adminDefault = true
  }
  return { restricts, adminDefault, refs }
}

const ROLE_WORD_RE = /role|admin|owner|staff|superuser|manager|maintainer|moderator/i
const GRANT_RE = /^(?:return\s+(?:await\s+)?(?:true\b|next\s*\((?!\s*(?:new\b|err))|handler\s*\(|resolve\s*\()|(?:await\s+)?next\s*\(\s*\))/i
/** Halting deny statements (`throw`, `next(new ForbiddenError())`, `next(err)`, Sinatra `halt`, Ruby `return nil`, `res.status(403)`). */
const DENY_NEXT_RE =
  /^(?:halt\b|return\s+nil\b|(?:return\s+)?next\s*\(\s*(?:new\b|err)|throw\b|raise\b|abort\b|deny\b|return\s+(?:false|null|none)\b|(?:return\s+)?(?:res|response|reply|ctx|c)\.(?:status|code|sendStatus)\(\s*40[13])/i
/** Named deny returns / renders, incl. Go writers (`c.JsonApiErr(403, ..)`, `http.Error(w, .., http.StatusForbidden)`, `c.AbortWithStatus(401)`). */
const DENY_STMT_RE =
  /^(?:return\b.*\b(?:40[13]|forbidden|unauthori[sz]ed|permissiondenied|accessdenied)\b|head\s*\(?\s*:forbidden|render\b.*:forbidden|(?:\w+\.)?(?:JsonApiErr|Abort\w*|WriteHeader|(?:http|response)\.Error)\(.*?\b(?:40[13]|Status(?:Forbidden|Unauthorized)))/i
const isDenyStatement = (stmt: string): boolean => DENY_STMT_RE.test(stmt) || DENY_NEXT_RE.test(stmt)
/** Local data-scoping statement (`coreFilter = "1"`, `filter := x`, `scope = scope.where(..)`, `@items <<`): narrows data, never denies. */
const ASSIGN_STMT_RE = /^(?:(?:let|var|const|my|local)\s+)?[@$]{0,2}[A-Za-z_][\w$.@]*(?:\[[^\]]*\])?\s*(?:[-+*|&]?=(?![=~>])|:=|\|\|=|<<)/
const PREFIX_COND_RE = /^\s*(?:\}\s*)?(?:else\s*)?(?:if|elif|elsif|unless)\b/
/**
 * A privileged branch's consequent that GRANTS: `return true` / `next()`, or an early data return (`return this.svc.a(id)`,
 * `return ctx.db.project.findMany()`) that is not itself a deny (`return res.status(403)`, `return null`).
 */
const isGrantStatement = (stmt: string): boolean => GRANT_RE.test(stmt) || (/^return\s+\S/i.test(stmt) && !isDenyStatement(stmt))
/** Role read inside a collection callback / comprehension (`members.filter(m => m.role === 'ADMIN')`): data, not the caller. */
const DATA_SELECT_RE = /\.(?:filter|map|sort|count|reduce|groupBy|partition|reject|select|flatMap)\s*(?:\(\s*(?:\(?\s*[\w$]+\s*\)?\s*=>|lambda\b)|\{\s*\|)[^()]*$|\bfor\s+\w+\s+in\b[^\]]*\bif\b[^\]]*$/
const COND_KW_RE = /\b(?:if|elif|elsif|unless|when|return)\b/g
const stmtLines = (post: string): string[] => post.split('\n').map(l => l.trim()).filter(l => l && !/^[})\]]+;?$/.test(l))

/** Condition of the statement holding the match (balanced `if (...)`, else up to `:` / `;` / `{`) and the text after it. */
function conditionOf(lineBefore: string, rest: string): readonly [string, string] {
  let kwEnd = -1
  for (const k of lineBefore.matchAll(COND_KW_RE)) kwEnd = k.index + k[0].length
  const s = kwEnd < 0 ? rest : `${lineBefore.slice(kwEnd)}${rest}`.trimStart()
  if (kwEnd >= 0 && s.startsWith('(')) {
    for (let k = 0, d = 0; k < s.length; k += 1) {
      if (s[k] === '(') d += 1
      else if (s[k] === ')' && (d -= 1) === 0) return [s.slice(1, k), s.slice(k + 1)]
    }
  }
  const sep = /[:;{]\s*(?=$|return\b|#)/.exec(s)
  return sep ? [s.slice(0, sep.index), s.slice(sep.index + 1)] : [s, '']
}

/**
 * True when a role comparison / role flag match is NOT a restriction on the caller (see section header). `before` is the
 * text preceding the match (incl. up to two earlier lines), `matched` the match, `after` the rest of its line, `post` the
 * next few source lines (may be empty). Multi-line conditions keep today's behavior (restrictive).
 */
export function nonRestrictiveRoleCheck(before: string, matched: string, after: string, post: string): boolean {
  const lineBefore = before.slice(before.lastIndexOf('\n') + 1)
  if (DATA_SELECT_RE.test(lineBefore) || /^\s*\)?\s*\?(?![.?])/.test(after)) return true
  const negated = /!==|!=|\bnot\s+in\b/.test(matched) || /!\s*[\w$.?[\]'"()]*$/.test(lineBefore) || /\bnot\s+[\w$.(]*$/.test(lineBefore)
  const [cond, tail] = conditionOf(lineBefore, `${matched}${after}`)
  const parts = cond.split(negated ? /&&|\band\b/ : /\|\||\bor\b/)
  if (parts.length > 1 && parts.some(p => p.trim() && !ROLE_WORD_RE.test(p))) return true
  if (negated || /\bunless\b/.test(lineBefore)) return scopesDataOnMiss(lineBefore, `${matched}${after}`, post)
  const postfix = /\b(return\s+\S[^;]*?|next)\s+if\b[^;]*$/.exec(lineBefore)?.[1]
  if (!postfix && !/\b(?:if|elif|elsif)\b/.test(lineBefore)) return false
  const lines = stmtLines(post), inline = postfix ? '' : tail.replace(/^\s*:?\s*\{?\s*/, '').trim()
  const consequent = (postfix === 'next' ? 'return true' : postfix || inline || lines.shift() || '').replace(/^\{\s*/, '')
  if (!isGrantStatement(consequent)) return false
  return !isDenyStatement(lines[0] ?? '')
}

/**
 * True when the `if` / `unless` statement holding a match denies: its inline consequent (after the balanced condition, or a
 * Python `cond: stmt` tail), else its next statement line, is a deny statement. One deny grammar with {@link nonRestrictiveRoleCheck}.
 */
export function deniesOnMatch(lineBefore: string, matchedAndAfter: string, post: string): boolean {
  return isDenyStatement(consequentStatements(lineBefore, matchedAndAfter, post)[0] ?? '')
}

/**
 * Consequent statements of the `if` / `unless` holding a match: the inline tail after the balanced condition, a one-line
 * brace block (`if !c.HasRole(x) { f = "1" }`), or a Python `cond: stmt` tail (never a Ruby `:symbol`), then the next lines.
 */
function consequentStatements(lineBefore: string, matchedAndAfter: string, post: string): string[] {
  const [cond, tail] = conditionOf(lineBefore, matchedAndAfter)
  const block = /^[^{}]*\{\s*([^{}]*?\S)\s*\}\s*$/.exec(matchedAndAfter)?.[1]
  const inline = (tail || block || /(?<!:):(?![:\w])\s*(\S.*)$/.exec(cond)?.[1] || '').replace(/^\s*:?\s*\{?\s*/, '').trim()
  const lines = stmtLines(post)
  return inline ? [inline, ...lines] : lines
}

/**
 * A NEGATED role check (`if !c.HasRole(ADMIN) {`, `unless user.admin?`, `scope = x unless admin?`) whose consequent only
 * narrows data (assignment) and is not followed by a deny scopes results for non-privileged callers: never a role guard.
 * A denying consequent, an unrecognized one, or a negation outside an `if` / `unless` keeps today's (restrictive) behavior.
 */
function scopesDataOnMiss(lineBefore: string, matchedAndAfter: string, post: string): boolean {
  if (!PREFIX_COND_RE.test(lineBefore)) {
    const postfix = /^\s*(\S.*?)\s+(?:if|unless)\b/.exec(lineBefore)?.[1]
    return postfix !== undefined && ASSIGN_STMT_RE.test(postfix) && !isDenyStatement(postfix)
  }
  const [first = '', next = ''] = consequentStatements(lineBefore, matchedAndAfter, post)
  return ASSIGN_STMT_RE.test(first) && !isDenyStatement(first) && !isDenyStatement(next)
}

/** Sentinel class prefix for `@Controller(SOME_CONST)` / multi-line / template prefixes the extractor cannot resolve. */
export const UNRESOLVED_ROUTE_PREFIX = '\u0000unresolved'
const CLASS_ROUTE_DECO_RE = /@(?:Controller|RequestMapping|RestController)\(([^)]*)(\)?)/
/**
 * Literal class route prefix (`@Controller('x')`, `@Controller({ path: 'x' })`, `@Controller(['x'])`, `@RequestMapping(value = "x")`),
 * else sentinel. Only a single-element array literal resolves; a multi-element array mounts several prefixes (fail closed).
 */
export function classRoutePrefix(line: string): string | undefined {
  const m = CLASS_ROUTE_DECO_RE.exec(line)
  if (!m) return undefined
  const raw = m[1]!.trim(), arg = /^\[\s*((['"])[^'"`$]*\2)\s*,?\s*\]/.exec(raw)?.[1] ?? raw
  if (!arg && m[2]) return undefined
  const lit = /^(?:\{\s*)?(?:(?:value|path)\s*[=:]\s*)?(['"])([^'"`$]*)\1/.exec(arg)
  return lit ? lit[2] : UNRESOLVED_ROUTE_PREFIX
}
const ROUTE_ARG_RE = /@(?:(?:Get|Post|Put|Patch|Delete|All)(?:Mapping)?|\w+\.(?:get|post|put|patch|delete|route))\(\s*(?:(?:value|path)\s*=\s*)?(?:(['"])([^'"`$]*)\1|(?=[),]))/
/** Route path of a method route decorator under `prefix`: literal (or empty) path arguments only, else `undefined`. */
export function decoratorRoutePath(line: string, prefix: string | undefined): string | undefined {
  const m = ROUTE_ARG_RE.exec(line)
  if (!m || prefix === UNRESOLVED_ROUTE_PREFIX) return undefined
  return `/${[prefix ?? '', m[2] ?? ''].map(s => s.replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/')}`
}
const WILDCARD_SEG_RE = /^(?::\w+\??|\{[^}]*\}|\[\[?(?:\.\.\.)?[^\]]+\]\]?|\*\w*|<[^>]*>)$/
/** `METHOD /path` hint with no static path segment (`GET /:a/:b`, `GET /{id}`): it would bind to every route of that arity. */
export function unanchoredRouteHint(hint: string | undefined): boolean {
  const m = /^[A-Z]+\s+(\/[^\s#?]*)$/.exec(hint?.trim() ?? '')
  const segs = m ? m[1]!.split('/').filter(Boolean) : []
  return segs.length > 0 && segs.every(s => WILDCARD_SEG_RE.test(s))
}

/** Guard-class identifiers whose NAME alone made a NestJS guard list restrictive (`*AdminGuard`, `*RoleGuard`, `*PermissionGuard`). */
const nameTrustedGuardIds = (label: string): string[] =>
  [...label.matchAll(/[A-Za-z_$][\w$]*/g)].map(m => m[0]).filter(id => (ROLE_NAMED_GUARD_RE.test(id) || isPermissionNamedGuard(id)) && !isOptOutGuard(id))

/** Does `text` name a restricting guard class / factory (`*AdminGuard`, `*PermissionGuard(..)`) whose body is not proven vacuous? */
export const namesNonVacuousGuard = (text: string, index: GuardVerdictIndex): boolean =>
  nameTrustedGuardIds(text).some(id => !index.has(id))

/**
 * Drop guards whose every guard-like identifier names a vacuous guard class / middleware (body-inspected, not name-trusted).
 * C6-P1: when `vacuous` carries body verdicts (`GuardVerdictIndex`), also drop guards restrictive only by a guard-class NAME
 * (`@UseGuards(AdminGuard)`, `SettingsPermissionGuard(FLAG)`) unless one of those classes / factories has a
 * `proven_enforced` role / privilege body: an unresolved or unknown guard never certifies a route nor suppresses a lead.
 */
export function dropVacuousGuards<G extends { readonly text: string }>(guards: readonly G[], vacuous: GuardVerdictIndex): G[] {
  const verdicts = vacuous.verdicts
  if (vacuous.size === 0 && !verdicts) return [...guards]
  return guards.filter(g => {
    if (isVacuousGuardLabel(g.text, vacuous)) return false
    const named = verdicts ? nameTrustedGuardIds(g.text) : []
    return named.length === 0 || named.some(id => { const ev = verdicts!.get(id); return ev?.verdict === 'proven_enforced' && ev.admin })
  })
}

// ---- NestJS `mixin(...)` guard factories ------------------------------------------------------------------------

/** Concise-arrow guard factory returning an inline mixin class: `export const XGuard = (flag): Type<CanActivate> => mixin(class .. {`. */
const CONCISE_MIXIN_FACTORY_RE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:<[^>()]*>\s*)?\([^)]*\)\s*(?::\s*[^=;{]+?)?=>\s*mixin\s*\(\s*(class\b[^{]*)\{/g
/** Index of the `}` closing `text[open]`, skipping string / template literals and comments; -1 when unbalanced. */
function closeBraceAt(text: string, open: number): number {
  for (let k = open, d = 0; k < text.length; k += 1) {
    const ch = text[k]!
    if (ch === '"' || ch === "'" || ch === '`') { for (k += 1; k < text.length && text[k] !== ch; k += text[k] === '\\' ? 2 : 1); continue }
    if (ch === '/' && text[k + 1] === '/') { k = text.indexOf('\n', k); if (k < 0) return -1; continue }
    if (ch === '/' && text[k + 1] === '*') { k = text.indexOf('*/', k + 2) + 1; if (k <= 0) return -1; continue }
    if (ch === '{') d += 1
    else if (ch === '}' && (d -= 1) === 0) return k
  }
  return -1
}
/**
 * Body verdicts of concise-arrow NestJS `mixin(class ..)` guard factories, recorded under the FACTORY name the call sites use
 * (`@UseGuards(SettingsPermissionsGuard(FLAG))`). Each inline class is classified by the same `canActivate` body classifier
 * as block-bodied factories (`collectGuardBodyVerdicts`), so a factory is never "unresolved" merely for its arrow shape.
 */
export function collectMixinFactoryVerdicts(files: Iterable<{ readonly text: string }>): Map<string, GuardBodyEvidence> {
  const shims: Array<{ readonly text: string }> = [], names = new Set<string>(), all = [...files]
  for (const f of all) {
    if (!f.text.includes('mixin') || !f.text.includes('canActivate')) continue
    for (const m of f.text.matchAll(CONCISE_MIXIN_FACTORY_RE)) {
      const open = m.index + m[0].length - 1, close = closeBraceAt(f.text, open)
      if (close > open) { shims.push({ text: `const ${m[1]} = () => {\n${m[2]}${f.text.slice(open, close + 1)}\n}` }); names.add(m[1]!) }
    }
  }
  // Factory names only; a delegating `canActivate` resolves its 1-hop callee across the whole source index.
  return new Map(shims.length ? [...collectGuardBodyVerdicts(shims, all)].filter(([n]) => names.has(n)) : [])
}
/** `index` plus mixin-factory verdicts; a name resolved both ways keeps a verdict only when both agree (ambiguity never certifies). */
export function withMixinFactoryVerdicts(index: GuardVerdictIndex, mixins: ReadonlyMap<string, GuardBodyEvidence>): GuardVerdictIndex {
  if (mixins.size === 0) return index
  const verdicts = new Map(index.verdicts ?? [])
  for (const [name, ev] of mixins) {
    const prev = verdicts.get(name)
    const agreed = prev?.verdict === ev.verdict
      ? { verdict: ev.verdict, admin: prev.admin && ev.admin, tenant: prev.tenant && ev.tenant } : undefined
    verdicts.set(name, !prev ? ev : agreed ?? { verdict: 'unknown', admin: false, tenant: false })
  }
  return Object.assign(new Set([...verdicts].filter(([, e]) => e.verdict === 'vacuous').map(([n]) => n)), { verdicts })
}

// ---- source block grammar (shared by the extractor and its schema parser) ----------------------------------------

export const stripStrings = (l: string): string => l.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, '""').replace(/\/\/.*$/, '')
export const indentOf = (l: string): number => l.length - l.trimStart().length
/** Last line (0-based) of the block opened at `start`: brace balance, or indentation for Python / Ruby. */
export function blockEnd(lines: readonly string[], start: number, brace: boolean): number {
  if (!brace) {
    const ind = indentOf(lines[start] ?? '')
    for (let i = start + 1; i < lines.length; i += 1) {
      const t = (lines[i] ?? '').trim()
      if (t && !t.startsWith('#') && indentOf(lines[i] ?? '') <= ind) return t === 'end' ? i : i - 1
    }
    return lines.length - 1
  }
  let depth = 0, opened = false
  for (let i = start; i < lines.length && i - start < 4_000; i += 1) {
    const s = stripStrings(lines[i] ?? ''), t = s.trim()
    for (const ch of s) { if (ch === '{') { depth += 1; opened = true } else if (ch === '}') depth -= 1 }
    if (depth < 0) return i
    if (opened && depth === 0 && (i === start ? t.endsWith('}') : t.startsWith('}') || t.endsWith('}'))) return i
    if (!opened && (t.endsWith(';') || i - start >= 12)) return i
  }
  return Math.min(lines.length - 1, start + 4_000)
}

/** End line of a tRPC procedure chain (`prop: authenticatedProcedure.meta({...}).input(...).mutation(...)`). */
export function trpcProcedureEnd(lines: readonly string[], start: number): number {
  let braces = 0, parens = 0, seenCall = false
  for (let i = start; i < lines.length && i - start < 4_000; i += 1) {
    const s = stripStrings(lines[i] ?? '')
    for (const ch of s) {
      if (ch === '{') braces += 1
      else if (ch === '}') braces -= 1
      else if (ch === '(') { parens += 1; seenCall = true }
      else if (ch === ')') parens -= 1
    }
    if (braces < 0 || parens < 0) return Math.max(start, i - 1)
    if (braces === 0 && parens === 0) {
      let next = i + 1
      while (next < lines.length && !(lines[next] ?? '').trim()) next += 1
      if ((lines[next] ?? '').trim().startsWith('.')) continue
      if (seenCall || s.trim().endsWith(',') || s.trim().endsWith(';')) return i
    }
  }
  return Math.min(lines.length - 1, start + 4_000)
}
