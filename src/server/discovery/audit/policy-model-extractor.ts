/**
 * v10 Phase 3a: polyglot whole-app Policy Model & Role-Restriction Premise Extractor.
 *
 * A zero-LLM, deterministic defensive-QA pass that reads the app's own authorization code (TS/JS, Python, Ruby,
 * Go, PHP, Java) and produces:
 *
 *   - `rules`             one `can(role, action, objectType, scope)` row per recognized guard (decorators, role calls,
 *                         role comparisons / flags, policy & ability checks, `before_action`, route middleware);
 *   - `rolePremises`      explicit role-restriction premises (`whitebox_guard_premise` per role-guarded handler and
 *                         `sibling_handler_premise` per lead). `intra_tenant_rbac_bfla` uses these premises; it never infers
 *                         owner-only from a cross-tenant denial;
 *   - `missingGuardLeads` sibling RBAC divergence: handlers on the SAME resource / controller enforce a privileged
 *                         role while a privileged sibling enforces none. A clean twin, where every privileged handler
 *                         carries the guard, yields zero leads.
 *
 * The patterns are language / framework grammar only, with no target-app identifiers. When a handler shows any authz
 * or deny signal we cannot interpret, it is never a lead (conservative, 0-FP direction). The source walk is the
 * bounded, secret-free, server-first `buildPolicySourceIndex`. Truncation is reported, never silent.
 */
import { resolvePolicyModelScanBudget, type PolicyModelScanOverrides } from '../../run-safety-budgets.ts'
import { enclosingSymbolAt, identifiersIn, jsDeclarations, type RepoSourceFile, type RepoSourceIndex, type SymbolStyle } from './data-access-obligations.ts'
import { buildPolicySourceIndex, withUnifiedPolicyWalk } from './policy-source-walk.ts' // server-first 50k walk: backend guards first
import { blockEnd, collectCalleeGuards, collectMixinFactoryVerdicts, decoratorRoutePath, dropVacuousGuards, expandCalleeHelperFiles } from './policy-callee-guards.ts'
import { isOptOutGuard, nestGuardShape } from './policy-callee-guards.ts'
import { bindsCallerSubject } from './policy-caller-subject.ts' // structural self-service subject (caller identity)
import { deniesOnMatch, nonRestrictiveRoleCheck, roleKeyGuardPart, stripOptOutGuards, stripStrings, trpcProcedureEnd, unanchoredRouteHint, withMixinFactoryVerdicts } from './policy-callee-guards.ts'
import { collectVacuousGuardNames, maskDeadCode, type GuardVerdictIndex } from './guard-body-liveness.ts'
import { classDecoratorGroupStart, classDecoratorRoutePrefix, decoratorArgSpanLines, decoratorLineShape, decoratorGroupStart, decoratorTexts, multiLineUseGuardsSpans } from './policy-decorator-spans.ts'
import { namesUnprovenGuard, ownSchemaPremiseMatcher } from './policy-decorator-spans.ts'
import { canonicalRoleOperationKey } from './policy-schema-premises.ts' // C25: canonical OperationKey for every premise
import { BOOLEAN_FLAG_READ_RE, booleanFlagGuardPart, extractSchemaRolePremises, nestGqlOperationHint, readOpenApiSpecFiles, serverActionNameBinder, serverActionOperationHint, type NextServerActionBinding, type SchemaRoleTools } from './policy-schema-premises.ts'
export { bindServerActionsToPolicyLeads, type NextServerActionBinding } from './policy-schema-premises.ts'
import { builderGuardHits, collectBuilderGuardRoles } from './policy-builder-guards.ts' // `role_procedure`: structural `.use()` builders
import { residualDenyText, type RoleLadder } from './sink-callgraph-binder.ts' // C21 privilege-tier lattice
import { collectTrpcRouterKeys } from './trpc-router-keys.ts' // split-file tRPC router keys
import { collectCallArgRoleGuards } from './policy-call-arg-guards.ts' // multi-line role-set call arguments (Next.js / tRPC)
import { callArgAllowSet, lineGuardContext } from './policy-role-sets.ts' // role allow sets: every token privileged, else no role
import { applyGoRouteTable, goRouteSiblingReads } from './policy-go-routes.ts' // Go route-group table -> METHOD /full/path
import { applyRailsRouteTable } from './policy-ruby-routes.ts' // Rails routes.rb + filters + Pundit -> METHOD /full/path
import { collectJaxRsRoutes } from './policy-java-routes.ts' // JAX-RS @Path resources (+ implementing bodies) -> METHOD /full/path
import { JAVA_RAILS_PREFILTER_RE, javaMethodOverridesClassSecurity, javaRailsGuardRules } from './policy-java-rails-extractors.ts'
import { createPolicyRoleIndex, declaresPolicyClass, isPolicyClassName, isSelfScopePolicyMethod } from './policy-class-scope.ts' // class-scoped policy keys + self_scope
export type PolicyLanguage = 'typescript' | 'python' | 'ruby' | 'go' | 'php' | 'java'
export type PolicyGuardKind = 'role_decorator' | 'permission_decorator' | 'role_call' | 'ability_check' | 'role_comparison' | 'role_flag'
  | 'role_procedure' | 'policy_authorize' | 'before_action' | 'middleware' | 'policy_method' | 'permission_class' | 'dependency'
export type PolicyScope = 'tenant' | 'global' | 'unknown'

/** One extracted `can(role, action, objectType, scope)` authorization rule. */
export interface PolicyRule {
  readonly role: string; readonly action: string; readonly objectType: string; readonly scope: PolicyScope; readonly guardKind: PolicyGuardKind
  readonly file: string; readonly line: number; readonly enclosingSymbol: string; readonly language: PolicyLanguage; readonly routeHint?: string
}
export interface ResourcePolicySummary {
  readonly resource: string; readonly file: string; readonly language: PolicyLanguage; readonly handlers: number; readonly guardedHandlers: number
  readonly roles: readonly string[]; readonly unguardedPrivileged: readonly string[]
}
/** Explicit role-restriction premise (white-box guard, sibling-handler, or schema annotation evidence) for `intra_tenant_rbac_bfla`. */
export interface ExtractedRolePremise {
  readonly kind: 'whitebox_guard_premise' | 'sibling_handler_premise' | 'schema_role_annotation'; readonly resource: string
  readonly operationHint: string; readonly requiredRoles: readonly string[]; readonly file: string; readonly line: number
  readonly evidenceSummary: string
}
export interface MissingRoleGuardLead {
  /** v11: guard strength observed on the handler (sibling-divergence leads are always unguarded => `none`). */
  readonly guardStrengthTier?: GuardStrengthTier
  readonly id: string; readonly language: PolicyLanguage; readonly resource: string; readonly file: string; readonly line: number
  readonly enclosingSymbol: string; readonly operationHint: string; readonly requiredRoles: readonly string[]; readonly guardedSiblings: readonly string[]
  readonly confidence: 'high' | 'medium'; readonly reason: 'role_defining_mutation' | 'privileged_sibling_divergence'
  readonly routeHint?: string; readonly nextActionId?: string; readonly rolePremise: ExtractedRolePremise
}
/**
 * v11 recall-biased guard strength ladder per handler (weakest first). Upstream lead signal ONLY: it never creates or
 * relaxes a kernel `whitebox_guard` / sibling role premise (those stay conservative in `rolePremises`).
 */
export type GuardStrengthTier = 'none' | 'authn_only' | 'weak_perm' | 'role_perm' | 'owner_only'
/** One sensitive handler (privileged action / privileged read / mutation) whose guard is weaker than a role check. */
export interface GuardLevelLead {
  readonly id: string; readonly language: PolicyLanguage; readonly resource: string; readonly file: string; readonly line: number
  readonly enclosingSymbol: string; readonly operationHint: string; readonly verb: string; readonly guardStrengthTier: GuardStrengthTier
  readonly sensitivity: 'privileged_action' | 'privileged_read' | 'mutation'; readonly routeHint?: string; readonly nextActionId?: string
  readonly callerSubject?: boolean // body binds a value to the caller's own auth identity (self-service subject)
}
export interface PolicyModel {
  readonly rules: readonly PolicyRule[]; readonly roleHierarchy: readonly string[]; readonly resourcePolicies: readonly ResourcePolicySummary[]
  readonly missingGuardLeads: readonly MissingRoleGuardLead[]; readonly rolePremises: readonly ExtractedRolePremise[]
  /** v11 recall leads: weakly guarded sensitive handlers incl. privileged reads (never kernel premises). */
  readonly guardLevelLeads: readonly GuardLevelLead[]
  /** Handler count per guard strength tier (every handler, incl. reads), for recall telemetry. */
  readonly guardTierCounts: Readonly<Record<GuardStrengthTier, number>>
  readonly truncated: boolean; readonly filesScanned: number
  readonly unguardedOperations?: readonly string[] // canonical keys of route-bound handlers with no restricting guard
}
// ---- role vocabulary ------------------------------------------------------------------------------------------

/** Canonical role ladder (most privileged first); `roleHierarchy` is the observed subset in this order. */
export const ROLE_RANK: readonly string[] = [
  'superadmin', 'owner', 'admin', 'manager', 'maintainer', 'moderator', 'staff', 'billing', 'editor', 'member', 'viewer', 'guest',
]
/** Canonical tier ladder for the C21 lattice: ranks at or above `admin` are `tenant_admin_or_owner`. */
export const ROLE_LADDER: RoleLadder = { roles: ROLE_RANK, adminRank: ROLE_RANK.indexOf('admin') }
const PRIVILEGED_ROLES: ReadonlySet<string> = new Set(['superadmin', 'owner', 'admin', 'manager', 'maintainer', 'moderator', 'staff'])
const ROLE_ALIASES: Readonly<Record<string, string>> = { superuser: 'superadmin', administrator: 'admin', sysadmin: 'superadmin' }
const NAME_ROLE_WORDS: readonly string[] = ['superadmin', 'superuser', 'owner', 'admin', 'staff', 'manager', 'maintainer', 'moderator']
const roleOf = (token: string): string | undefined => {
  let t = token.toLowerCase().replace(/[^a-z0-9]/g, '')
  if (t.startsWith('role') && t.length > 4) t = t.slice(4)
  t = ROLE_ALIASES[t] ?? t
  return ROLE_RANK.includes(t) ? t : undefined
}
const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]
export const rankRoles = (roles: readonly string[]): string[] =>
  uniq(roles).sort((a, b) => (ROLE_RANK.indexOf(a) + 1 || 99) - (ROLE_RANK.indexOf(b) + 1 || 99) || a.localeCompare(b))
/** Roles named explicitly in an argument / literal list (`'ADMIN'`, `Role.OWNER`, `:owner`, `ROLE_ADMIN`). */
const rolesInArgs = (text: string): string[] => rankRoles(identifiersIn(text).map(roleOf).filter((r): r is string => !!r))
/** Roles implied by a guard identifier name (`requireOrgAdmin`, `is_superuser`, `IsOrgOwner`); never a procedure builder. */
const rolesInName = (name: string): string[] => {
  const lower = name.toLowerCase().replace(/[^a-z]/g, '')
  if (lower.includes('ownership')) return []
  const hits = NAME_ROLE_WORDS.filter(w => lower.includes(w)).map(w => ROLE_ALIASES[w] ?? w)
  return rankRoles(hits.includes('superadmin') ? hits.filter(h => h !== 'admin') : hits)
}
export const privRoles = (roles: readonly string[]): string[] => roles.filter(r => PRIVILEGED_ROLES.has(r))
/** Boolean privilege flag (`admin`, `isAdmin`, `is_staff`, `is_superuser`) -> its tier; `isOwner` flags bind a resource, never a tier. */
const flagRoles = (flag: string): string[] =>
  privRoles(rolesInArgs(flag.replace(/^(?:is|has)_?(?=[A-Za-z])/i, ''))).filter(r => r !== 'owner')
const SCHEMA_TOOLS: SchemaRoleTools = { rolesInArgs, rolesInName, privRoles, rankRoles }
let parseVerdicts: GuardVerdictIndex | undefined // body verdicts of the extraction in progress (set before `parseFile`)
// ---- guard grammar ---------------------------------------------------------------------------------------------

interface Guard {
  readonly kind: PolicyGuardKind; roles: string[]; readonly line: number; action?: string; objectType?: string; readonly text: string
  readonly refs?: readonly string[]; readonly only?: readonly string[]; readonly except?: readonly string[]
}
type GuardPart = Partial<Pick<Guard, 'roles' | 'action' | 'objectType' | 'refs'>>
type GuardRule = readonly [RegExp, PolicyGuardKind, ReadonlySet<PolicyLanguage> | null,
  (m: RegExpExecArray, before: string, post: string) => GuardPart | undefined]
const L = (...langs: PolicyLanguage[]): ReadonlySet<PolicyLanguage> => new Set(langs)
const callArgs = (s: string): string[] => callArgAllowSet(s, SCHEMA_TOOLS), args = (s?: string): GuardPart => ({ roles: callArgs(s ?? '') })
const named = (s: string | undefined): GuardPart => ({ roles: rolesInName(s ?? '') })
/** True when a `role:` key sits inside a query filter (`where: { role: ... }`) rather than a write payload. */
const inWhereCtx = (before: string): boolean => before.lastIndexOf('where') > Math.max(before.lastIndexOf('data'), before.lastIndexOf('values'))
/** `if (x.role === 'owner') throw` DENIES the named role (owners may not do X): never a requirement on the caller. */
function deniesNamedRole(m: RegExpExecArray, before: string, post: string): boolean {
  const lineBefore = before.slice(before.lastIndexOf('\n') + 1), after = m.input.slice(m.index + m[0].length)
  if (/!==|!=|\bnot\s+in\b/.test(m[0]) || /(?:!|\bnot\s|\bunless\b)[^&|]*$/.test(lineBefore)) return false
  return /\b(?:if|elif|elsif)\b/.test(lineBefore) && deniesOnMatch(lineBefore, `${m[0]}${after}`, post)
}
const cmp = (m: RegExpExecArray, b: string, post: string): GuardPart | undefined => (deniesNamedRole(m, b, post) ? undefined : args(m[1]))
/** Boolean role PREDICATES (`hasRole`, `has_role?`) share the soft grammar: a data-scoping branch is not a guard; asserting calls always are. */
const predicate = (m: RegExpExecArray, b: string, post: string): GuardPart | undefined =>
  (nonRestrictiveRoleCheck(b, m[0], m.input.slice(m.index + m[0].length), post) ? undefined : args(m[1]))
const AUTHN_ONLY = /^(?:IsAuthenticated|AllowAny|IsAuthenticatedOrReadOnly|permissions\.IsAuthenticated|permissions\.AllowAny)$/
const GUARD_RULES: readonly GuardRule[] = [
  [/@Roles\s*\(([^)]*)\)/g, 'role_decorator', L('typescript'), m => args(m[1])],
  [/@UseGuards\s*\(((?:[^()]|\([^()]*\))*)\)/g, 'permission_decorator', L('typescript'), m => {
    const inner = stripOptOutGuards(m[1] ?? ''), shape = nestGuardShape(inner, parseVerdicts)
    const explicit = rankRoles([...rolesInArgs(inner), ...rolesInName(inner)])
    if (!shape.restricts) return undefined // dynamic `*PermissionGuard` never defaults to admin; bare guard classes resolve `canActivate`
    return { roles: explicit.length ? explicit : shape.adminDefault ? ['admin'] : [], action: inner.trim().slice(0, 80) || 'guard', ...(shape.refs.length ? { refs: [...shape.refs] } : {}) }
  }],
  [/\b\w*Permissions?Guard\s*\(([^)]*)\)/g, 'permission_decorator', L('typescript'), (m, b) => {
    if (/@UseGuards\s*\([^)\n]*$/.test(b) || isOptOutGuard(m[0])) return undefined
    const inner = m[1] ?? '', explicit = rankRoles([...rolesInArgs(inner), ...rolesInName(inner)]), admin = nestGuardShape(m[0]).adminDefault
    return { roles: explicit.length ? explicit : admin ? ['admin'] : [], action: inner.trim().slice(0, 80) || 'permission' }
  }],
  [/\b(\w*(?:SuperAdmin|Admin|Owner|Staff)\w*Guard)\b/g, 'role_decorator', L('typescript'), (m, b) =>
    (/@UseGuards\s*\(/.test(b) && !/@UseGuards\s*\([^)\n]*$/.test(b) && !/\bclass\s+$/.test(b) && !isOptOutGuard(m[1]!) ? named(m[1]) : undefined)],
  [/@(?:RequirePermissions?|Permissions|CheckPolicies|CheckAbility)\s*\(\s*['"]?([\w:.-]*)/g, 'permission_decorator', L('typescript'),
    m => ({ action: m[1] || 'permission' })],
  [/\b(?:[rR]equire|[aA]ssert|[cC]heck|[eE]nsure)(?:Any)?Roles?\s*\(([^)]*)\)/g, 'role_call', null, (m, b) => (/@(?:Pre|Post)Authorize\b[^\n]*$/.test(b) ? undefined : args(m[1]))],
  [/\b[hH]as(?:Any)?Roles?\s*\(([^)]*)\)/g, 'role_call', null, (m, b, post) => (/@(?:Pre|Post)Authorize\b[^\n]*$/.test(b) ? undefined : predicate(m, b, post))],
  [/\b(?:has_role\?|has_any_role\?)\s*\(?([^)\n]*)/g, 'role_call', L('ruby', 'python'), predicate],
  [/\b(?:require_role|ensure_role|check_role)\s*\(?([^)\n]*)/g, 'role_call', L('ruby', 'python'), m => args(m[1])],
  [/\b(?:require|assert|ensure|must|check|verify|only)\w{0,16}?(?:admin|owner|superuser|staff|manager|maintainer)\w*[!?]?/gi,
    'role_call', null, m => named(m[0])],
  [/\b(?:admin|owner|staff)_?only\b/gi, 'role_call', null, m => named(m[0])],
  [/\b(?:is|can)_?(?:org|team|workspace|organi[sz]ation|project|account|super|site|tenant|instance)?_?(?:admin|owner|superuser|superadmin|staff)\b/gi,
    'role_flag', null, m => named(m[0])],
  [/\.(admin|owner|superuser|superadmin|staff|manager)\?/g, 'role_flag', L('ruby'), m => named(m[1])],
  [BOOLEAN_FLAG_READ_RE, 'role_flag', null, (m, b, post) => booleanFlagGuardPart(m, b, post, flagRoles)], // `if (!x.admin) throw`
  // Member reads only (`membership.role`): a bare `role` binding is as often the REQUESTED role (input validation) as the caller's.
  [/(?:\.|->|\[['":])(?:get)?role\w*['"]?\]?(?:\(\))?(?:\.\w+)?\s*(?:===|!==|==|!=|\.equals\()\s*([\w.:'"-]+)/gi, 'role_comparison', null, cmp],
  [/(['"][\w-]+['"]|\b[A-Z]\w*(?:\.|::)\w+)\s*(?:===|!==|==|!=)\s*[\w$?.>-]*(?:\.|->|\[['":])(?:get)?[rR]ole\b/g, 'role_comparison', null, cmp],
  [/\[([^\]]*)\]\s*\.(?:includes|include\?)\(\s*[\w$?.>-]*(?:\.|->)role\w*\s*\)/gi, 'role_comparison', null, cmp],
  [/(?:\.|\[['"])role\w*['"]?\]?\s+(?:not\s+)?in\s+[[({]([^\])}]*)/gi, 'role_comparison', L('python'), cmp],
  [/\b(roles?)\s*:\s*(?:\{\s*in\s*:\s*\[([^\]]*)\]|\[([^\]]*)\]|([\w.'"]+)(?:\[\s*['"]([\w-]+)['"]\s*\])?)/g, 'role_comparison', L('typescript'), (m, b) => roleKeyGuardPart(m, b, callArgs)],
  [/\b(?:ability|abilities|caslAbility|currentAbility)\.(?:can|cannot)\s*\(\s*['"](\w+)['"]\s*,\s*['"]?(\w+)/g, 'ability_check', L('typescript'),
    m => ({ action: m[1], objectType: m[2] })],
  [/\bauthorize!\s*\(?\s*:(\w+)\s*,\s*@?(\w+)/g, 'ability_check', L('ruby'), m => ({ action: m[1], objectType: m[2] })],
  [/\bauthorize[\s(]+@?(\w+)(?:\s*,\s*:(\w+)\??)?/g, 'policy_authorize', L('ruby'), m => ({ objectType: m[1], ...(m[2] ? { action: m[2] } : {}) })],
  [/\$this->authorize\(\s*['"]([\w-]+)['"](?:\s*,\s*(?:\$(?:\w+->)*(\w+)|\[?\s*(\w+)::class))?/g, 'policy_authorize', L('php'), m => ({ action: m[1], ...(m[2] ?? m[3] ? { objectType: m[2] ?? m[3] } : {}) })],
  [/\bGate::(?:authorize|allows|denies|check|inspect|any)\(\s*\[?\s*['"]([\w-]+)['"]/g, 'policy_authorize', L('php'), m => ({ action: m[1] })],
  [/->(?:can|cannot)\(\s*['"]([\w-]+)['"]/g, 'policy_authorize', L('php'), m => ({ action: m[1] })],
  [/middleware\(\s*\[?\s*['"](can|role|permission|ability|abilities):([^'"]+)['"]/g, 'middleware', L('php'),
    m => (m[1] === 'role' ? args(m[2]) : { action: (m[2] ?? '').split(',')[0] })],
  [/@permission_required\(\s*['"]?([\w.:-]*)/g, 'permission_decorator', L('python'), m => ({ action: m[1] || 'permission' })],
  [/@user_passes_test\(([^)\n]*)/g, 'role_call', L('python'), m => named(m[1])],
  [/@(?:staff_member_required|superuser_required|admin_required)\b/g, 'role_decorator', L('python'), m => named(m[0])],
  [/\bpermission_classes\s*=\s*[[(]([^\])]*)/g, 'permission_class', L('python'), m => {
    const refs = (m[1] ?? '').split(',').map(s => s.trim()).filter(s => s && !AUTHN_ONLY.test(s))
    return refs.length ? { roles: rankRoles(refs.flatMap(rolesInName)), refs: refs.map(r => r.split('.').pop()!), action: refs.join('|') } : undefined
  }],
  [/\b(?:Depends|Security)\(\s*(\w+)\s*(?:\(([^)]*)\))?/g, 'dependency', L('python'),
    m => ({ roles: rankRoles([...rolesInArgs(m[2] ?? ''), ...rolesInName(m[1] ?? '')]), refs: [m[1] ?? ''] })],
  ...javaRailsGuardRules({ rolesInArgs, rolesInName, privRoles, rankRoles }), // Spring SpEL / JSR-250 / XWiki rights / Rails predicates
]
const GUARD_PREFILTER_A = /role|admin|owner|permission|authori|abilit|staff|superuser|procedure|secured|gate::|middleware|depends|useguards/i
const GUARD_PREFILTER_B = /security\(|passes_test|only|manager|maintainer|moderator|\bcan\b|->can/i
const hasGuardWords = (t: string): boolean => GUARD_PREFILTER_A.test(t) || GUARD_PREFILTER_B.test(t) || JAVA_RAILS_PREFILTER_RE.test(t)
function detectGuards(text: string, lang: PolicyLanguage, line: number, pre = '', post: () => string = () => ''): Guard[] {
  if (!hasGuardWords(text)) return []
  const out: Guard[] = []
  for (const [re, kind, langs, fn] of GUARD_RULES) {
    if (langs && !langs.has(lang)) continue
    re.lastIndex = 0
    for (let m = re.exec(text); m; m = re.exec(text)) {
      const g = fn(m, pre + text.slice(0, m.index), post()), soft = kind === 'role_comparison' || kind === 'role_flag'
      if (g && !(soft && nonRestrictiveRoleCheck(pre + text.slice(0, m.index), m[0], text.slice(m.index + m[0].length), post())) && ((g.roles?.length ?? 0) > 0 || g.action || g.objectType || (g.refs?.length ?? 0) > 0)) {
        out.push({ kind, roles: g.roles ?? [], line, text: text.trim().slice(0, 160), ...(g.action ? { action: g.action } : {}),
          ...(g.objectType ? { objectType: g.objectType } : {}), ...(g.refs ? { refs: g.refs } : {}) })
      }
    }
  }
  return out
}
/** `only:` / `except:` (Rails) and `->only([...])` / `->except([...])` (Laravel) action filters on a class-level guard. */
function actionFilter(text: string, key: 'only' | 'except'): string[] | undefined {
  const m = (key === 'only' ? /\bonly(?::\s*|\(\s*)\[?([^\]\n)]*)/ : /\bexcept(?::\s*|\(\s*)\[?([^\]\n)]*)/).exec(text)
  return m ? identifiersIn(m[1] ?? '').map(s => s.toLowerCase()) : undefined
}
// ---- file structure: classes, handler units, routes ----------------------------------------------------------

const LANG_BY_EXT: Readonly<Record<string, PolicyLanguage>> = {
  '.ts': 'typescript', '.tsx': 'typescript', '.mts': 'typescript', '.cts': 'typescript', '.js': 'typescript', '.jsx': 'typescript', '.mjs': 'typescript',
  '.cjs': 'typescript', '.py': 'python', '.rb': 'ruby', '.go': 'go', '.php': 'php', '.java': 'java', '.kt': 'java',
}
const STYLE: Readonly<Record<PolicyLanguage, SymbolStyle>> = { typescript: 'js', python: 'py', ruby: 'rb', go: 'go', php: 'php', java: 'java' }
const CLASS_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:(?:public|private|protected|final|abstract|static|sealed|open|data)\s+)*class\s+([A-Za-z_]\w*)(.*)$/
const GO_RECV_RE = /^func\s*\(\s*\w*\s*\*?\s*(\w+)\s*\)/
const HANDLER_CLASS_RE = /(?:Controller|Handlers?|Resource|ViewSet|APIView|Views?|Resolver|Router|Api|API|Endpoints?)$/
const HANDLER_DIR_RE = /(?:^|\/)(?:controllers?|handlers?|routers?|routes?|views?|resolvers?|api|endpoints?|actions?|procedures?|trpc)(?:\/|[._-]|$)|(?:^|\/)[\w-]+-(?:router|resolver|controller)(?:\/|$)/i
const HANDLER_FILE_RE = /(?:controller|handler|router|resolver|views|endpoint)s?\.\w+$/i
const isHandlerPath = (rel: string): boolean => HANDLER_DIR_RE.test(rel) || HANDLER_FILE_RE.test(rel)
const POLICY_CLASS_RE = /(?:Policy|Ability|Permission)$|^Is[A-Z]/
const CTOR_NAMES: ReadonlySet<string> = new Set(['constructor', '__construct', 'initialize', '__init__', 'init', 'new'])
const RES_SUFFIX_RE = /(?:Controller|Handlers?|Resource|ViewSet|APIView|Views?|Resolver|Router|Api|API|Endpoints?|Service|Procedures?|Policy)$/
const GENERIC_STEMS: ReadonlySet<string> = new Set(
  ['route', 'routes', 'index', 'handler', 'handlers', 'controller', 'views', 'api', 'router', 'page', 'actions', 'main'],
)
const PRIV_VERB_RE = /delete|destroy|remove|purge|revoke|ban|suspend|promote|demote|transfer|invite|grant|archive|impersonat/i
const PRIV_OBJECT_RE = /role|billing|subscription|setting|permission|member|owner|admin|danger|plan/i
/** Self-service flows (accept an invite, leave a team, edit own profile) are never privileged sibling candidates. */
const SELF_SERVICE_RE = /accept|decline|leave|join|self|profile|password|login|logout|register|signup|verify|confirm|^me$|^own/i
/**
 * Clearly privileged tenant-level actions (grammar only, no app identifiers): tenant teardown (`deleteOrg`,
 * `destroy_workspace`, `OrganizationsController#destroy`), role / permission change, ownership transfer, and
 * billing / plan / API-key / webhook / SSO mutation. These may become a lead with a single owner/admin-guarded
 * sibling mutation (medium confidence). Any other object in the name (`removeTeamMember`) disqualifies the teardown rule.
 */
const TENANT_OBJ_RE = /^(?:orgs?|organi[sz]ations?|workspaces?|teams?|tenants?|compan(?:y|ies))$/
const TEARDOWN_VERB_RE = /^(?:delete|destroy|remove|purge|wipe|close|terminate|deactivate|disable)$/
const FILLER_WORDS: ReadonlySet<string> = new Set(['my', 'current', 'this', 'the', 'by', 'id', 'action', 'handler', 'route', 'procedure', 'entire', 'whole'])
const ROLE_CHANGE_VERB_RE = /^(?:change|update|set|assign|grant|revoke|edit|modify|promote|demote)$/
const ROLE_OBJ_RE = /^(?:roles?|permissions?|privileges?|admins?|owners?)$/
const SENSITIVE_CONFIG_OBJ_RE = /^(?:billing|plans?|subscriptions?|apikeys?|webhooks?|sso|saml|oidc|scim)$/
const CONFIG_MUTATION_VERB_RE =
  /^(?:create|add|update|set|change|edit|modify|delete|remove|destroy|rotate|revoke|regenerate|reset|cancel|upgrade|downgrade|enable|disable|configure)$/
const nameWords = (name: string): string[] =>
  name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/\bapi[\s_-]*keys?\b/gi, 'apikey').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
function tenantPrivilegedAction(name: string, resource: string): boolean {
  const words = nameWords(name), verbs = words.filter(w => TEARDOWN_VERB_RE.test(w))
  const objects = words.filter(w => !TEARDOWN_VERB_RE.test(w) && !FILLER_WORDS.has(w))
  if (verbs.length && (objects.length ? objects.every(w => TENANT_OBJ_RE.test(w)) : TENANT_OBJ_RE.test(resource))) return true
  if (words.includes('transfer') && words.some(w => /^owner(?:ship)?s?$/.test(w) || TENANT_OBJ_RE.test(w))) return true
  if (words.some(w => /^(?:promote|demote)$/.test(w)) || (words.some(w => ROLE_CHANGE_VERB_RE.test(w)) && words.some(w => ROLE_OBJ_RE.test(w)))) return true
  return words.some(w => CONFIG_MUTATION_VERB_RE.test(w)) && words.some(w => SENSITIVE_CONFIG_OBJ_RE.test(w))
}
const KEEP_WITHOUT_ROLES: ReadonlySet<PolicyGuardKind> = new Set(
  ['permission_decorator', 'permission_class', 'policy_authorize', 'ability_check', 'middleware'],
)
const ROLE_WRITE_RE = /\brole['"]?\s*(?:=>|:)|(?:\.|->)role\s*=(?!=)|\bset_?role\s*\(|\[['"]role['"]\]\s*=(?!=)/i
const WRITE_VERB_RE = /\b(?:update|create|save|upsert|insert|set|assign|promote|demote|change|patch|put)\w*[!?]?\s*\(|\.(?:update|save|create)\w*[!?]?\b/i
/** Authz / deny signal grammar. Only an OPAQUE one (uninterpretable, or >= admin tier) suppresses a lead; see {@link opaqueDeny}. */
const DENY_SIGNAL_RE =
  /(?<!un)authori[sz]e|permission|forbidden|access_?denied|accessdenied|permission_?denied|statusforbidden|\b403\b|policy|ability|\bcan\?|abort\(/i
/** A deny signal survives once AST-classified weak (authn / member-tier) gates are excised; non-TS stays conservative. */
const opaqueDeny = (body: string, lang: PolicyLanguage): boolean =>
  DENY_SIGNAL_RE.test(body) && (lang !== 'typescript' || DENY_SIGNAL_RE.test(residualDenyText(body, ROLE_LADDER)))
const ROUTE_DECO_RE = /@(?:(Get|Post|Put|Patch|Delete|All)(?:Mapping)?|\w+\.(get|post|put|patch|delete|route))\(\s*(?:value\s*=\s*|path\s*=\s*)?['"]?([^'")]*)/
const GQL_DECO_RE = /@(Mutation|Query)\s*\(((?:[^()]|\([^()]*\))*)\)/
const TRPC_ROUTER_DECL_RE = // `const xRouter = router({` or an inline nested sub-router property `settings: router({` (BH21-02)
  /(?:\b(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=|^\s*([A-Za-z_$]\w*)\s*:)\s*(?:createTRPCRouter|createRouter|t\.router|router)\s*\(\s*\{/
const TS_MULTILINE_METHOD_RE = /^\s*(?:(?:public|private|protected|static|readonly|override|async)\s+)*([A-Za-z_$]\w*)\s*(?:<[^>{};]*>)?\s*\([^)]*$/
const CONTROL_KW_RE = /^(?:if|for|while|switch|catch|return|super|constructor)$/
const NEXT_DYNAMIC_SEG_RE = /^\[\[?(?:\.\.\.)?[^\]]+\]\]?$/
const NEXT_VERBS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
const normNextSeg = (s: string): string => (NEXT_DYNAMIC_SEG_RE.test(s) ? ':id' : s)
const trpcRouterName = (raw: string): string => raw.replace(/Router$/, '').replace(/[-_](?:router|routes?)$/i, '')
const NON_GROUP_DIRS: ReadonlySet<string> = new Set([
  'src', 'app', 'apps', 'packages', 'server', 'api', 'trpc', 'routers', 'router', 'routes', 'procedures',
  'controllers', 'handlers', 'resolvers', 'endpoints', 'actions', 'utils', 'lib', 'helpers', 'middleware', 'shared', 'common', 'types',
])
function trpcRouterDirInfo(rel: string): { readonly dir: string; readonly routerName: string; readonly resource: string } | undefined {
  const parts = rel.split('/').filter(Boolean)
  if (parts.length < 2) return undefined
  const dir = parts.slice(0, -1).join('/'), parent = parts[parts.length - 2]!
  if (/^[\w-]+[-_]router$/i.test(parent)) {
    const routerName = trpcRouterName(parent)
    return { dir, routerName, resource: resKey(routerName) }
  }
  const gp = parts.length >= 3 ? parts[parts.length - 3]!.toLowerCase() : ''
  const inGroupDir = gp === 'routers' || gp === 'router' || parts.slice(0, -1).some(s => s.toLowerCase() === 'trpc')
  if (inGroupDir && !NON_GROUP_DIRS.has(parent.toLowerCase())) {
    const routerName = trpcRouterName(parent)
    return { dir, routerName, resource: resKey(routerName) }
  }
  return undefined
}
const resKey = (s: string): string => s.replace(/[^A-Za-z0-9]/g, '').toLowerCase()
const normRes = (cls: string): string => resKey(cls.replace(RES_SUFFIX_RE, '')) || resKey(cls)
function fileRes(rel: string): string {
  const parts = rel.split('/'), stem = (parts[parts.length - 1] ?? '').replace(/\.[^.]+$/, '')
    .replace(/[._-]?(?:controller|handlers?|router|routes?|views?|resolver|api|endpoints?|actions?|procedures?|service)$/i, '')
  return resKey(!stem || GENERIC_STEMS.has(stem.toLowerCase()) ? (parts[parts.length - 2] ?? stem) : stem)
}
const joinPath = (a = '', b = ''): string => `/${[a, b].map(s => s.replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/')}`

function multiLineTsMethodName(lines: readonly string[], i: number): string | undefined {
  const m = TS_MULTILINE_METHOD_RE.exec(lines[i] ?? '')
  if (!m || CONTROL_KW_RE.test(m[1]!)) return undefined
  for (let j = i + 1; j < lines.length && j - i <= 10; j += 1) {
    const t = stripStrings(lines[j] ?? '').trim()
    if (t.includes('{')) return m[1]
    if (t.endsWith(';')) return undefined
  }
  return undefined
}

/** Declaration (`export const X = client`) heading the leading-dot method chain that continues on line `i`. */
function chainDeclAt(lines: readonly string[], i: number): { readonly name: string; readonly line: number } | undefined {
  for (let j = i - 1; j >= 0; j -= 1) {
    const m = /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]*)?=(?![=>])/.exec(lines[j] ?? '')
    if (m) return { name: m[1]!, line: j }
    if (!/^\s*\??\./.test(lines[j] ?? '') && !/^\s*[)\]}]/.test(lines[j] ?? '')) return undefined
  }
  return undefined
}
interface ClassInfo { readonly name: string; readonly start: number; readonly end: number; readonly ext: string
  readonly deco: number; readonly prefix: string | undefined }
interface Unit {
  readonly name: string; readonly file: string; readonly lang: PolicyLanguage; readonly start: number; readonly end: number; readonly deco: number
  readonly cls?: string; readonly resource: string; readonly isPrivate: boolean; readonly policyClass: boolean; handlerLike: boolean
  readonly isServerAction: boolean; readonly mutatesRole: boolean; readonly denySignal: boolean; readonly tokens: ReadonlySet<string>
  guards: Guard[]; routeHint?: string; nextActionId?: string; ambiguous?: boolean
}
interface ParsedFile { readonly file: string; readonly lang: PolicyLanguage; readonly units: Unit[]; readonly classGuards: Array<{ cls: string; g: Guard }> }

function parseFile(f: RepoSourceFile, lang: PolicyLanguage, trpcKeys: ReadonlyMap<string, string> = new Map()): ParsedFile {
  const lines = maskDeadCode(f.text).split('\n'), brace = lang !== 'python' && lang !== 'ruby', style = STYLE[lang] // live code only: dead / post-exit guards & denies never count
  // Route-registration lines bind their guards to the registered handler (see `collectRoutes`), not to the enclosing function.
  const lineGuards = lines.map((l, i) => (isRouteLine(l) ? [] : detectGuards(l, lang, i + 1, ...lineGuardContext(lines, i))))
  const classes: ClassInfo[] = []
  lines.forEach((l, i) => {
    const m = CLASS_RE.exec(l.replace(/\bclass\s+(?:\w+::)+/, 'class ')) // Ruby `class A::B::C` -> `C`
    if (!m || (lang === 'typescript' && /^\s*\*|\/\//.test(l))) return
    const deco = classDecoratorGroupStart(lines, i, brace, style), prefix = classDecoratorRoutePrefix(lines, deco, i)
    classes.push({ name: m[1]!, start: i, end: blockEnd(lines, i, brace), ext: m[2] ?? '', deco, prefix })
  })
  const classAt = (i: number): ClassInfo | undefined => classes.filter(c => c.start < i && i <= c.end).sort((a, b) => b.start - a.start)[0]
  const privateMarks = lang === 'ruby' ? lines.flatMap((l, i) => (/^\s*(?:private|protected)\s*$/.test(l) ? [i] : [])) : []
  const useServer = /^\s*['"]use server['"]/m.test(f.text)
  const trpcRouters: Array<{ name: string; start: number; end: number }> = []
  if (lang === 'typescript') {
    lines.forEach((l, i) => {
      const m = TRPC_ROUTER_DECL_RE.exec(l)
      if (m) trpcRouters.push({ name: m[1] ? trpcRouterName(m[1]) : m[2]!, start: i, end: blockEnd(lines, i, true) })
    })
  }
  const trpcRouterAt = (i: number): string | undefined => trpcRouters.filter(r => r.start < i && i <= r.end) // outermost first:
    .sort((a, b) => a.start - b.start).map(r => r.name).join('.') || undefined // `project.settings` (BH21-02)
  const routerDir = lang === 'typescript' ? trpcRouterDirInfo(f.rel) : undefined
  const units: Unit[] = [], covered = new Uint8Array(lines.length), astDecls = lang === 'typescript' ? jsDeclarations(lines) : []
  const inDecoArgs = lang === 'typescript' ? decoratorArgSpanLines(lines) : undefined
  for (let i = 0, lastEnd = -1; i < lines.length; i += 1) {
    if (i <= lastEnd || inDecoArgs?.[i]) continue // nested decorator properties (`authPrincipals: {`) are never handlers
    const raw = lines[i] ?? '', c = classAt(i), ast = /^\s*@/.test(raw) ? undefined : astDecls.find(d => (d.nameLine ?? d.line) === i + 1)
    let name = ast?.name ?? enclosingSymbolAt([raw], 1, style).name
    if (name === '(module)' && lang === 'typescript' && c) name = multiLineTsMethodName(lines, i) ?? '(module)'
    if (name === '(module)' || (lang === 'typescript' && /^\s*(?:if|for|while|switch|catch|return)\b/.test(raw))) continue
    const chainHead = lang === 'typescript' && !c && /^\s*\??\./.test(raw) ? chainDeclAt(lines, i) : undefined // `client.schema(..).action(..)`
    if (chainHead) name = chainHead.name
    const isTrpcProc = lang === 'typescript' && /\b\w*procedure\b/i.test(raw)
    const end = Math.max(isTrpcProc ? trpcProcedureEnd(lines, i) : blockEnd(lines, i, brace), (ast?.endLine ?? 0) - 1)
    // bracket-balanced: `{` / `}` inside a multi-line `@UseGuards(Policy({ .. }))` never truncates the group
    const deco = decoratorGroupStart(lines, chainHead?.line ?? i, c ? c.start : -1, 24, brace, decoratorLineShape(lines, style, brace))
    const cls = c?.name ?? (lang === 'go' ? GO_RECV_RE.exec(raw.trim())?.[1] : undefined)
    const isCtor = CTOR_NAMES.has(name)
    lastEnd = end
    if (!isCtor) for (let k = deco; k <= end; k += 1) covered[k] = 1
    if (isCtor) continue
    const body = lines.slice(deco, end + 1), text = body.join('\n'), t0 = raw.trim()
    const isPrivate = /^(?:private|protected)\b|^#/.test(t0) || (lang === 'python' && name.startsWith('_'))
      || privateMarks.some(p => p < i && (!c || p > c.start))
    let routeHint: string | undefined
    for (const { text: l } of decoratorTexts(lines, deco, i + 1)) { // multi-line `@Patch(\n ':id',\n)` spans joined
      const m = ROUTE_DECO_RE.exec(l)
      if (m) { const p = decoratorRoutePath(l, c?.prefix); if (p !== undefined) routeHint = `${(m[1] ?? m[2] ?? 'ANY').toUpperCase().replace('ROUTE', 'ANY').replace('ALL', 'ANY')} ${p}`; break }
    }
    if (!routeHint && lang === 'typescript' && deco < i) {
      const gqlM = GQL_DECO_RE.exec(lines.slice(deco, i).join('\n'))
      if (gqlM) routeHint = nestGqlOperationHint(gqlM[1]!, gqlM[2] ?? '', name) // same key as the SDL field
    }
    if (!routeHint && lang === 'typescript' && (isTrpcProc || (/\.(?:mutation|query)\s*\(/.test(text) && /procedure/i.test(text)))) {
      const isQueryOnly = /\.query\s*\(/.test(text) && !/\.mutation\s*\(/.test(text)
      const router = trpcRouterAt(i) ?? routerDir?.routerName ?? fileRes(f.rel)
      const isObjProp = /^\s*([A-Za-z_$]\w*)\s*:/.exec(raw)?.[1] === name
      const proc = isObjProp ? name : (name.replace(/(?:Route|Procedure)$/, '') || name)
      const mounted = isObjProp ? undefined : trpcKeys.get(name) // split-file router key (`get: getEnvelopeRoute`)
      routeHint = `${isQueryOnly ? 'GET' : 'POST'} /api/trpc/${mounted ?? `${router ? `${router}.` : ''}${proc}`}`
    }
    if (!routeHint && NEXT_VERBS.has(name) && /(?:^|\/)app\/(.*)\/route\.\w+$/.test(f.rel)) {
      routeHint = `${name} ${joinPath(/(?:^|\/)app\/(.*)\/route\.\w+$/.exec(f.rel)![1]!.split('/').filter(s => !/^\(.*\)$/.test(s)).map(normNextSeg).join('/'))}`
    }
    const mutatesRole = body.some((l, k) => ROLE_WRITE_RE.test(l) && !inWhereCtx(`${body[k - 1] ?? ''}${l.split(/\brole\b/i)[0]}`)
      && (WRITE_VERB_RE.test(l) || WRITE_VERB_RE.test(body[k - 1] ?? '')))
    const policyClass = !!cls && (POLICY_CLASS_RE.test(cls) || /BasePermission/.test(c?.ext ?? ''))
    units.push({
      name, file: f.rel, lang, start: i + 1, end: end + 1, deco: deco + 1, ...(cls ? { cls } : {}),
      resource: cls ? normRes(cls) : (routerDir?.resource || fileRes(f.rel)),
      isPrivate, policyClass, isServerAction: useServer && !cls, mutatesRole,
      denySignal: opaqueDeny(lines.slice(i + 1, end + 1).join('\n'), lang),
      tokens: new Set(identifiersIn(text)),
      guards: [...lineGuards.slice(deco, end + 1).flat(), // + balanced multi-line `@UseGuards(\n ..\n)` spans, joined
        ...(inDecoArgs ? multiLineUseGuardsSpans(lines, deco, i).flatMap(g => detectGuards(g.text, lang, g.line + 1)) : [])],
      ...(routeHint ? { routeHint } : {}),
      handlerLike: !policyClass && (!!routeHint || useServer || /procedure/i.test(t0) || (cls ? HANDLER_CLASS_RE.test(cls) : isHandlerPath(f.rel))),
    })
  }
  const classGuards: Array<{ cls: string; g: Guard }> = []
  for (const c of classes) {
    const scoped = (i: number, gs: readonly Guard[]): void => {
      if (lang === 'ruby' && /\bskip_\w+|\b(?:if|unless):/.test(lines[i] ?? '')) return // conditional / skipped Rails filters prove no role
      const only = actionFilter(lines[i] ?? '', 'only'), except = actionFilter(lines[i] ?? '', 'except')
      for (const g of gs) classGuards.push({ cls: c.name, g: { ...g, ...(only ? { only } : {}), ...(except ? { except } : {}) } })
    }
    for (let j = c.deco; j < c.start; j += 1) scoped(j, lineGuards[j] ?? []) // bracket-balanced class decorator group
    if (inDecoArgs) for (const g of multiLineUseGuardsSpans(lines, c.deco, c.start)) scoped(g.line, detectGuards(g.text, lang, g.line + 1))
    for (let i = c.start + 1; i <= c.end; i += 1) {
      if (covered[i]) continue
      const ba = /\bbefore_action\s+:(\w+[!?]?)/.exec(lines[i] ?? '')
      const gs: Guard[] = ba
        ? [{ kind: 'before_action', roles: rolesInName(ba[1]!), line: i + 1, action: ba[1]!, text: (lines[i] ?? '').trim(),
            refs: [ba[1]!.replace(/[!?]$/, '')] }]
        : []
      scoped(i, [...gs, ...(lineGuards[i] ?? [])])
    }
  }
  return { file: f.rel, lang, units, classGuards }
}

interface RouteEntry { readonly hint: string; readonly guards: Guard[] }
const RAILS_ROUTE_RE = /\b(get|post|put|patch|delete)\s+['"]([^'"]+)['"]\s*,\s*to:\s*['"]([\w/]+)#(\w+)['"]/
const LARAVEL_ROUTE_RE = /Route::(get|post|put|patch|delete|any)\(\s*['"]([^'"]+)['"]\s*,\s*\[\s*(\w+)::class\s*,\s*['"](\w+)['"]\s*\]\s*\)(.*)$/
const GENERIC_ROUTE_RE = /\.(get|post|put|patch|delete|Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE|HandleFunc|Handle)\(\s*['"`](\/[^'"`]*)['"`]\s*,(.*)/
const isRouteLine = (l: string): boolean => RAILS_ROUTE_RE.test(l) || LARAVEL_ROUTE_RE.test(l) || GENERIC_ROUTE_RE.test(l)
const ROUTE_FILE_RE = /Route::|routes\.draw|\.(?:get|post|put|patch|delete|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\(\s*['"`]\//

/** Route registrations (Rails / Laravel / Express / Go) keyed `resource#action` and `#handler`, with route-level + group guards. */
function collectRoutes(f: RepoSourceFile, lang: PolicyLanguage, into: Map<string, RouteEntry[]>): void {
  const lines = f.text.split('\n'), scopes: Array<{ minDepth: number; guards: Guard[] }> = []
  let depth = 0
  lines.forEach((l, i) => {
    const before = depth, gs = detectGuards(l, lang, i + 1)
    const rails = RAILS_ROUTE_RE.exec(l), lara = rails ? null : LARAVEL_ROUTE_RE.exec(l), gen = rails || lara ? null : GENERIC_ROUTE_RE.exec(l)
    for (const ch of stripStrings(l)) { if (ch === '{') depth += 1; else if (ch === '}') depth -= 1 }
    while (scopes.length && depth < scopes[scopes.length - 1]!.minDepth) scopes.pop()
    const active = scopes.flatMap(s => s.guards)
    const add = (key: string, method: string, path: string, own: Guard[]): void => {
      const list = into.get(key) ?? []
      const verb = method.toUpperCase().replace('HANDLEFUNC', 'ANY').replace('HANDLE', 'ANY')
      list.push({ hint: `${verb} ${path}`, guards: [...active, ...own] }); into.set(key, list)
    }
    if (rails) add(`${resKey(rails[3]!.split('/').pop()!)}#${rails[4]!.toLowerCase()}`, rails[1]!, rails[2]!, gs)
    else if (lara) add(`${normRes(lara[3]!)}#${lara[4]!.toLowerCase()}`, lara[1]!, joinPath('', lara[2]!), detectGuards(lara[5] ?? '', lang, i + 1))
    else if (gen) { const h = identifiersIn(gen[3] ?? '').pop(); if (h) add(`#${h.toLowerCase()}`, gen[1]!, gen[2]!, gs) }
    else if (gs.length && /\b(?:group|Group|use|Use)\s*\(/.test(l)) scopes.push({ minDepth: depth > before ? before + 1 : before, guards: gs })
  })
}

/** JAX-RS resource methods -> routed units (Allman-style bodies the line parser misses become units); annotation guards only. */
function applyJaxRsRoutes(parsed: ParsedFile[], files: readonly RepoSourceFile[]): void {
  const textOf = new Map(files.map(f => [f.rel, f.text]))
  for (const b of collectJaxRsRoutes(files)) {
    let p = parsed.find(x => x.file === b.file)
    if (!p) parsed.push((p = { file: b.file, lang: 'java', units: [], classGuards: [] }))
    // Java class-level guards are annotations ABOVE the class; body lines the class scan saw (Allman members) are member guards.
    const cg = p.classGuards
    for (let k = cg.length - 1; k >= 0; k -= 1) if (cg[k]!.cls === b.cls && cg[k]!.g.line > b.classLine) cg.splice(k, 1)
    let u = p.units.find(x => x.name === b.symbol && x.cls === b.cls)
    if (u?.routeHint) continue // one route per handler unit (first binding wins)
    if (!u) {
      const lines = maskDeadCode(textOf.get(b.file) ?? '').split('\n'), span = lines.slice(b.deco - 1, b.end)
      const annotations = span.slice(0, b.start - b.deco + 1) // guards come only from standard annotations
      u = { name: b.symbol, file: b.file, lang: 'java', start: b.start, end: b.end, deco: b.deco, cls: b.cls, resource: normRes(b.cls),
        isPrivate: false, policyClass: false, handlerLike: true, isServerAction: false, mutatesRole: false,
        tokens: new Set(identifiersIn(span.join('\n'))), denySignal: opaqueDeny(lines.slice(b.start, b.end).join('\n'), 'java'),
        guards: annotations.flatMap((l, k) => detectGuards(l, 'java', b.deco + k)) }
      p.units.push(u)
    }
    u.routeHint = `${b.method} ${b.path}`; u.handlerLike = true
  }
}
// ---- assembly ---------------------------------------------------------------------------------------------------

const emptyTierCounts = (): Record<GuardStrengthTier, number> => ({ none: 0, authn_only: 0, weak_perm: 0, role_perm: 0, owner_only: 0 })
const OWNER_ONLY_ROLES: ReadonlySet<string> = new Set(['owner', 'superadmin'])
/**
 * Authentication-only markers (session / login / JWT checks that carry no role or permission). Guard detection drops
 * them on purpose (they are not role guards for the sibling-divergence premises); they only lift a `none` tier to
 * `authn_only` for the recall-lead tiering below.
 */
const AUTHN_MARKER_RE = /\bIsAuthenticated\b|\blogin_required\b|\bLoginRequiredMixin\b|\bauthenticate_user!|\brequire_login\b|\brequireAuth\b|\bensureAuthenticated\b|\bisAuthenticated\b|\bprotectedProcedure\b|\bJwtAuthGuard\b|\bAuthGuard\b|\bget_current_user\b|\bcurrent_active_user\b|\bgetServerSession\b|\bwithAuth\b/
const CLASS_MEMBER_START_RE = /^\s+@|^\s+(?:async\s+)?def\s|^\s+(?:(?:public|private|protected|static|async)\s+)*\w+\s*\([^)]*\)\s*(?::[^={]+)?\{\s*$/
/** True when the handler (its decorators / body) or its enclosing class header carries an authentication-only marker. */
function hasAuthnMarker(lines: readonly string[] | undefined, u: Pick<Unit, 'deco' | 'start' | 'end' | 'cls'>): boolean {
  if (!lines) return false
  const from = Math.max(0, Math.min(u.deco, u.start) - 1), to = Math.min(lines.length, u.end)
  for (let i = from; i < to; i += 1) if (AUTHN_MARKER_RE.test(lines[i] ?? '')) return true
  if (!u.cls) return false
  const classIdx = lines.findIndex(l => l.includes(`class ${u.cls}`))
  if (classIdx < 0) return false
  for (let i = classDecoratorGroupStart(lines, classIdx, true); i < classIdx; i += 1) if (AUTHN_MARKER_RE.test(lines[i] ?? '')) return true
  for (let i = classIdx; i < Math.min(lines.length, from, classIdx + 40); i += 1) {
    if (i > classIdx && CLASS_MEMBER_START_RE.test(lines[i] ?? '')) break
    if (AUTHN_MARKER_RE.test(lines[i] ?? '')) return true
  }
  return false
}
/** Guard strength of one handler's resolved guards (strongest guard wins). */
function guardStrengthTierOf(guards: readonly { readonly kind: PolicyGuardKind; readonly roles: readonly string[] }[]): GuardStrengthTier {
  if (guards.length === 0) return 'none'
  const priv = privRoles(guards.flatMap(g => g.roles))
  if (priv.length > 0) return priv.every(r => OWNER_ONLY_ROLES.has(r)) ? 'owner_only' : 'role_perm'
  if (guards.some(g => g.roles.length > 0 || g.kind === 'permission_decorator' || g.kind === 'permission_class' || g.kind === 'ability_check' || g.kind === 'policy_authorize' || g.kind === 'policy_method')) return 'weak_perm'
  return 'authn_only'
}

const verbOf = (name: string): string => {
  const n = name.toLowerCase()
  if (/delete|destroy|remove|purge|revoke/.test(n)) return 'delete'
  if (/update|edit|patch|set|change|promote|demote|transfer|move|assign/.test(n)) return 'update'
  if (/create|add|invite|new|store|post/.test(n)) return 'create'
  return /list|index|show|get|find|read|view|fetch/.test(n) ? 'read' : 'manage'
}
const scopeOf = (text: string, roles: readonly string[]): PolicyScope =>
  roles.includes('superadmin') || /superuser|super_?admin|is_staff|site_?admin|instance_?admin|sysadmin/i.test(text) ? 'global'
    : /org|team|workspace|tenant|member|project|account/i.test(text) ? 'tenant' : 'unknown'
const fnv = (s: string): string => {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i += 1) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0 }
  return h.toString(16).padStart(8, '0')
}

/** Extract the whole-app policy model (rules, role premises, sibling RBAC divergence leads) from a repo root or a prebuilt index. */
export function extractPolicyModel(input: {
  readonly repoRoot?: string; readonly index?: RepoSourceIndex; readonly env?: Readonly<Record<string, string | undefined>>
  /** Explicit caps (clamped to the hard ceilings in `run-safety-budgets.ts`); otherwise `KOVO_POLICY_*` env, then defaults. */
  readonly limits?: PolicyModelScanOverrides
  /** Optional Phase-0 Next.js Server Actions (`pageRoute` + `Next-Action` ID) to bind onto matching `'use server'` leads & premises. */
  readonly runtimeServerActions?: readonly NextServerActionBinding[]
}): PolicyModel {
  const env = input.env ?? process.env, overrides = input.limits ? { overrides: input.limits } : {}
  const lim = withUnifiedPolicyWalk(resolvePolicyModelScanBudget({ env, ...overrides }), env, input.limits?.maxFiles)
  const index = input.index ?? (input.repoRoot ? buildPolicySourceIndex(input.repoRoot, lim.walk) : undefined)
  if (!index) return { rules: [], roleHierarchy: [], resourcePolicies: [], missingGuardLeads: [], rolePremises: [], guardLevelLeads: [], guardTierCounts: emptyTierCounts(), truncated: false, filesScanned: 0 }
  const parsed: ParsedFile[] = [], routes = new Map<string, RouteEntry[]>()
  let truncated = index.truncated
  const trpcKeys = collectTrpcRouterKeys(index.files)
  const guardIndex = withMixinFactoryVerdicts(collectVacuousGuardNames(index.files), collectMixinFactoryVerdicts(index.files))
  parseVerdicts = guardIndex // body verdicts BEFORE parsing: `@UseGuards(Opaque)` restricts only by a proven body (C6-P1)
  for (const f of index.files) {
    const lang = LANG_BY_EXT[f.ext]
    if (!lang) continue
    if (ROUTE_FILE_RE.test(f.text)) collectRoutes(f, lang, routes)
    if (hasGuardWords(f.text) || isHandlerPath(f.rel) || declaresPolicyClass(f.text)) parsed.push(parseFile(f, lang, trpcKeys))
  }
  expandCalleeHelperFiles(index.files, parsed, privRoles, f => LANG_BY_EXT[f.ext] && parseFile(f, LANG_BY_EXT[f.ext]!, trpcKeys))
  applyJaxRsRoutes(parsed, index.files)
  const units = parsed.flatMap(p => p.units)
  const callArgTools = { rolesInArgs, privRoles, deniesAuthz: (t: string) => DENY_SIGNAL_RE.test(t) }
  for (const [u, gs] of collectCallArgRoleGuards(index.files, units, callArgTools)) {
    u.guards.push(...gs.map(g => ({ kind: 'role_call' as const, roles: [...g.roles], line: g.line, text: g.text })))
  }
  // Helper guards (`require_owner!`, `requireOrgAdmin()`, DRF `IsOrgOwner`) and policy abilities (Pundit / Laravel / Gate).
  // Policy methods are keyed by class only (`InboxPolicy#show?` -> `inbox.show`, never bare `show`); Gate abilities by name.
  const helperRoles = new Map<string, string[]>(), gateRoles = new Map<string, string[]>(), policyIdx = createPolicyRoleIndex(rankRoles)
  const addRoles = (m: Map<string, string[]>, k: string, roles: readonly string[]): void => {
    if (roles.length) m.set(k, rankRoles([...(m.get(k) ?? []), ...roles]))
  }
  const fileByRel = new Map(index.files.map(f => [f.rel, f.text])), fileLines = new Map<string, readonly string[]>()
  const linesOf = (rel: string): readonly string[] | undefined => {
    let ls = fileLines.get(rel)
    if (!ls) { const text = fileByRel.get(rel); if (text === undefined) return undefined; ls = text.split('\n'); fileLines.set(rel, ls) }
    return ls
  }
  const selfScoped = (u: Unit): boolean => isSelfScopePolicyMethod((linesOf(u.file) ?? []).slice(u.start - 1, u.end),
    k => u.guards.some(g => g.line === u.start + k && privRoles(g.roles).length > 0)) // membership / ownership grant: no role tier
  for (let pass = 0; pass < 2; pass += 1) {
    for (const u of units) {
      const helperHits = [...helperRoles].filter(([h]) => h !== u.name && u.tokens.has(h)).flatMap(([, r]) => r)
      const all = privRoles([...u.guards.flatMap(g => g.roles), ...helperHits])
      if (u.policyClass && u.cls) {
        const policyMethod = isPolicyClassName(u.cls), roles = all.length && policyMethod && selfScoped(u) ? [] : all
        addRoles(helperRoles, u.cls, roles.length ? roles : privRoles(rolesInName(u.cls)))
        if (policyMethod) policyIdx.record(u.cls, `${u.file}#${u.cls}`, u.name, roles)
      } else if (!u.handlerLike || /^(?:require|assert|ensure|check|authori[sz]e|must|verify|guard|only|is|has|can)|(?:required|only|guard)$/i.test(u.name)) {
        if (/require|assert|ensure|check|authori|must|verify|guard|only|admin|owner|staff|role/i.test(u.name)) addRoles(helperRoles, u.name, all)
        else if (u.name === 'canActivate' && u.cls && /Guard$/.test(u.cls)) addRoles(helperRoles, u.cls, all) // NestJS guard class body
      }
    }
  }
  for (const f of index.files) {
    if (f.ext !== '.php' || !f.text.includes('Gate::define')) continue
    for (const m of f.text.matchAll(/Gate::define\(\s*['"]([\w-]+)['"]([\s\S]{0,600}?)\}\s*\)/g)) {
      addRoles(gateRoles, m[1]!.toLowerCase(), privRoles(m[2]!.split('\n').flatMap(l => detectGuards(l, 'php', 0)).flatMap(g => g.roles)))
    }
  }
  const resolve = (g: Guard, unit?: Unit): Guard => {
    const roles = [...g.roles, ...(g.refs ?? []).flatMap(r => helperRoles.get(r) ?? [])]
    if (g.kind === 'policy_authorize' || g.kind === 'middleware' || g.kind === 'ability_check') {
      const action = (g.action ?? unit?.name ?? '').toLowerCase().replace(/\?$/, '')
      const gate = unit?.lang === 'php' ? gateRoles.get(action) : undefined // Laravel `Gate::define` named abilities
      roles.push(...((g.objectType ? policyIdx.lookup(g.objectType, action) : undefined) ?? gate ?? [])) // unresolved: fail closed
    }
    return { ...g, roles: rankRoles(roles) }
  }
  const callee = collectCalleeGuards(units, fileByRel, privRoles, rankRoles, { repoRoot: input.repoRoot }) // OWN guards, pre-resolution
  const builders = collectBuilderGuardRoles(index.files, (t, n, pre, post) => privRoles(detectGuards(t, 'typescript', n, pre, post)
    .flatMap(g => g.roles)), n => helperRoles.get(n), rankRoles, callee.rolesOfCall)
  const bld = builderGuardHits(units, fileByRel, builders.roles, builders.factories, callArgs)
  if (callee.capped || builders.truncatedDefinitions > 0) truncated = true
  const actionFor = serverActionNameBinder(input.runtimeServerActions, units.filter(u => u.isServerAction)) // BH21-01: shared name -> null
  const nameOwners = new Map<string, Set<string>>()
  for (const u of units) if (u.handlerLike) nameOwners.set(u.name.toLowerCase(), (nameOwners.get(u.name.toLowerCase()) ?? new Set()).add(u.resource))
  for (const p of parsed) {
    for (const u of p.units) {
      const lname = u.name.toLowerCase(), helperHits = [...helperRoles].filter(([h]) => h !== u.name && !helperRoles.has(u.name) && u.tokens.has(h))
      const ownSecurity = u.lang === 'java' && javaMethodOverridesClassSecurity(linesOf(u.file), u.deco, u.start) // replaces class-level
      const classGs = ownSecurity ? [] : p.classGuards
        .filter(x => x.cls === u.cls && (!x.g.only || x.g.only.includes(lname)) && !(x.g.except ?? []).includes(lname)).map(x => x.g)
      const exact = routes.get(`${u.resource}#${lname}`) ?? [], byName = u.handlerLike ? routes.get(`#${lname}`) ?? [] : []
      if (byName.some(r => r.guards.length) && (nameOwners.get(lname)?.size ?? 0) > 1) u.ambiguous = true
      u.routeHint ??= (exact[0] ?? byName[0])?.hint; if (unanchoredRouteHint(u.routeHint)) delete u.routeHint // `GET /:a/:b` binds every route
      if (u.isServerAction && !u.routeHint) { // a name declared by >1 `'use server'` unit never binds by name alone (fail closed)
        const hit = actionFor(u.name, u.file)
        if (hit) { u.routeHint = serverActionOperationHint(hit); u.nextActionId = hit.actionId } else if (hit === null) u.ambiguous = true
      }
      u.guards = dropVacuousGuards([
        ...u.guards, ...classGs, ...[...exact, ...byName].flatMap(r => r.guards),
        ...helperHits.map(([h, roles]) => ({ kind: 'role_call' as const, roles, line: u.start, text: h, refs: [h] })),
        ...(bld.byUnit.get(u) ?? []).map(b => ({ kind: 'role_procedure' as const, roles: [...b.roles], line: b.line, text: b.text })),
        ...(callee.byUnit.get(u) ?? []).filter(c => !helperHits.some(([h]) => h === c.ref)).map(c => ({ kind: 'role_call' as const, roles: [...c.roles], line: u.start, text: c.text, refs: [c.ref] })),
      ], guardIndex).map(g => resolve(g, u))
        .filter(g => g.roles.length > 0 || KEEP_WITHOUT_ROLES.has(g.kind)
          || (g.kind === 'before_action' && /authori|permission|polic|access/i.test(g.action ?? '')))
        .filter((g, k, all) => all.findIndex(o => o.line === g.line && o.roles.join() === g.roles.join() && (o.action ?? '') === (g.action ?? '')) === k)
    }
  }
  const goBound = applyGoRouteTable(units, index.files, (ids, a) => privRoles(rankRoles([...ids.flatMap(rolesInName), ...rolesInArgs(a)])),
    w => { const r = roleOf(w); return r !== undefined && !PRIVILEGED_ROLES.has(r) })
  for (const u of applyRailsRouteTable(units, index.files, n => privRoles(rolesInName(n)))) goBound.add(u) // Rails route-bound units
  // Rules.
  const rules: PolicyRule[] = []
  for (const u of units) {
    for (const g of u.guards) {
      for (const role of g.roles.length ? g.roles : [g.kind === 'permission_decorator' || g.kind === 'permission_class' ? 'permission' : 'policy']) {
        if (rules.length >= lim.maxRules) { truncated = true; break }
        rules.push({ role, action: g.action ?? (u.policyClass ? u.name : verbOf(u.name)), objectType: g.objectType ?? (u.cls ? normRes(u.cls) : u.resource),
          scope: scopeOf(`${g.text} ${u.resource}`, g.roles), guardKind: u.policyClass && g.kind === 'role_comparison' ? 'policy_method' : g.kind,
          file: u.file, line: g.line, enclosingSymbol: u.name, language: u.lang, ...(u.routeHint ? { routeHint: u.routeHint } : {}) })
      }
    }
  }
  // Resources, premises, sibling RBAC divergence leads.
  const groups = new Map<string, Unit[]>()
  for (const u of units) {
    if (!u.handlerLike || u.isPrivate || helperRoles.has(u.name) || bld.receivers.has(u.name)) continue
    const groupScope = u.lang === 'typescript' && !u.cls ? trpcRouterDirInfo(u.file)?.dir ?? u.file : u.file
    groups.set(`${groupScope}|${u.resource}`, [...(groups.get(`${groupScope}|${u.resource}`) ?? []), u])
  }
  const resourcePolicies: ResourcePolicySummary[] = [], rolePremises: ExtractedRolePremise[] = [], missingGuardLeads: MissingRoleGuardLead[] = []
  const urPriv = (u: Unit): string[] => privRoles(rankRoles(u.guards.flatMap(g => g.roles))) // two guards on one line may share a role
  const isTenantPriv = (u: Unit): boolean => !SELF_SERVICE_RE.test(u.name) && tenantPrivilegedAction(u.name, u.resource)
  const isPriv = (u: Unit): boolean => u.mutatesRole || isTenantPriv(u)
    || (!SELF_SERVICE_RE.test(u.name) && (PRIV_VERB_RE.test(u.name) || (PRIV_OBJECT_RE.test(u.name) && !['read', 'manage'].includes(verbOf(u.name)))))
  const isMutation = (u: Unit): boolean => u.mutatesRole || (verbOf(u.name) !== 'read' && (u.isServerAction || verbOf(u.name) !== 'manage'))
    || Boolean(u.routeHint && (u.routeHint.includes('#gql:mutation:') || u.routeHint.startsWith('POST /api/trpc/') || u.routeHint.includes('#next-action:')))
    || /^(?:POST|PUT|PATCH|DELETE)\s+\/[^\s#]*$/i.test(u.routeHint ?? '') // REST mutation verb (never a multiplexed `#op` key)
  const pushPremise = (raw: ExtractedRolePremise): ExtractedRolePremise => { // C25: canonical OperationKey at extraction time
    const p = { ...raw, operationHint: canonicalRoleOperationKey(raw.operationHint) }
    if (rolePremises.length < lim.maxPremises) rolePremises.push(p); else truncated = true
    return p
  }
  for (const hs of groups.values()) {
    const guarded = hs.filter(u => urPriv(u).length > 0), priv = hs.filter(isPriv), first = hs[0]!
    if (!hs.some(u => u.guards.length > 0)) continue
    if (resourcePolicies.length < lim.maxResources) {
      resourcePolicies.push({
        resource: first.resource, file: first.file, language: first.lang, handlers: hs.length, guardedHandlers: hs.filter(u => u.guards.length).length,
        roles: rankRoles(hs.flatMap(u => u.guards.flatMap(g => g.roles))),
        unguardedPrivileged: priv.filter(u => !u.guards.length && !u.ambiguous).map(u => u.name),
      })
    } else truncated = true
    for (const u of guarded) {
      const g = u.guards.find(x => privRoles(x.roles).length)!
      pushPremise({
        kind: 'whitebox_guard_premise', resource: u.resource, operationHint: u.routeHint ?? u.name, requiredRoles: urPriv(u), file: u.file, line: g.line,
        evidenceSummary: `${g.kind} on ${u.name} requires ${urPriv(u).join('|')}`,
      })
    }
    const goReads = goRouteSiblingReads(hs, guarded, goBound) // unguarded GET on a stem whose mutations are all role-guarded
    for (const c of new Set([...priv, ...goReads])) {
      if (c.guards.length || c.denySignal || c.ambiguous) continue
      const sibs = guarded.filter(u => u !== c), guardedPriv = sibs.filter(isPriv).length
      if (!sibs.length) continue
      const share = guardedPriv / Math.max(1, priv.length - 1)
      const reason = c.mutatesRole ? 'role_defining_mutation' as const : 'privileged_sibling_divergence' as const
      const confidence = goReads.has(c) && !priv.includes(c) ? 'medium' as const
        : c.mutatesRole || (sibs.length >= 3 && guardedPriv >= 2 && share >= 0.6) ? 'high' as const
        // 1-guarded-sibling rule: one owner/admin-guarded sibling mutation suffices for a clearly privileged tenant-level action.
        : (sibs.length >= 2 && guardedPriv >= 1) || (isTenantPriv(c) && sibs.some(isMutation)) ? 'medium' as const : undefined
      if (!confidence) continue
      const counts = new Map<string, number>()
      for (const s of sibs) for (const r of urPriv(s)) counts.set(r, (counts.get(r) ?? 0) + 1)
      const requiredRoles = rankRoles([...counts].filter(([, n]) => n * 2 >= sibs.length).map(([r]) => r))
      const names = sibs.slice(0, 6).map(s => s.name), operationHint = c.routeHint ?? `${verbOf(c.name)} ${c.resource} (${c.name})`
      const siblingPremise: ExtractedRolePremise = {
        kind: 'sibling_handler_premise', resource: c.resource, operationHint, requiredRoles, file: c.file, line: c.start,
        evidenceSummary: `${sibs.length} sibling handler(s) on ${c.resource} (${names.join(', ')}) enforce ${requiredRoles.join('|')}; `
          + `${c.name} enforces no role guard${c.mutatesRole ? ' and performs a role-defining mutation' : ''}`,
      }
      if (missingGuardLeads.length >= lim.maxLeads) { truncated = true; break }
      const rolePremise = pushPremise(siblingPremise)
      missingGuardLeads.push({ guardStrengthTier: 'none', id: `rbac_${fnv(`${c.file}:${c.start}:${c.name}`)}`, language: c.lang, resource: c.resource, file: c.file, line: c.start,
        enclosingSymbol: c.name, operationHint, requiredRoles, guardedSiblings: names, confidence, reason, ...(c.routeHint ? { routeHint: c.routeHint } : {}),
        ...(c.nextActionId ? { nextActionId: c.nextActionId } : {}), rolePremise,
      })
    }
  }
  // Schema annotations (SDL directives, OpenAPI role extensions / privileged scopes) bind their own operation keys.
  const specs = input.repoRoot ? readOpenApiSpecFiles(input.repoRoot, lim.walk) : { files: [], truncated: false }
  if (specs.truncated) truncated = true
  for (const p of extractSchemaRolePremises([...index.files, ...specs.files], SCHEMA_TOOLS, guardIndex)) pushPremise(p)
  // v11 recall leads: tier every handler; weakly guarded sensitive handlers (incl. privileged reads) become upstream leads.
  // Ranked BEFORE the finite cap: weak handlers in files that already carry a verified guard premise (sibling-bearing
  // resolvers / controllers, the highest-signal BFLA candidates) first, so walk order never truncates them away.
  const guardTierCounts = emptyTierCounts(), leadIds = new Set(missingGuardLeads.map(l => `${l.file}:${l.line}`))
  const premiseFiles = new Set(rolePremises.filter(p => p.kind !== 'sibling_handler_premise').map(p => p.file))
  const schemaGuarded = ownSchemaPremiseMatcher(rolePremises, privRoles)
  const rankedLeads: [GuardLevelLead[], GuardLevelLead[]] = [[], []], unguardedOps = new Set<string>()
  for (const hs of groups.values()) {
    for (const u of hs) {
      const guardTier = schemaGuarded(u) ? 'role_perm' : guardStrengthTierOf(u.guards) // own declarative policy premise
      const tier: GuardStrengthTier = guardTier === 'none' && hasAuthnMarker(linesOf(u.file), u) ? 'authn_only' : guardTier
      guardTierCounts[tier] += 1
      // Cleanly unguarded only: an opaque deny, an ambiguous binding, or an unproven named guard stays unbound (fail closed).
      const hint = (tier === 'none' || tier === 'authn_only') && !u.ambiguous && !u.denySignal ? u.routeHint : undefined
      if (hint && !namesUnprovenGuard(linesOf(u.file) ?? [], u, guardIndex)) unguardedOps.add(canonicalRoleOperationKey(hint))
      if (tier === 'role_perm' || tier === 'owner_only' || u.ambiguous || u.denySignal || leadIds.has(`${u.file}:${u.start}`)) continue
      const verb = verbOf(u.name), privileged = isPriv(u)
      const sensitivity = privileged ? 'privileged_action' as const : verb === 'read' && PRIV_OBJECT_RE.test(`${u.name} ${u.resource}`) && !SELF_SERVICE_RE.test(u.name) ? 'privileged_read' as const : isMutation(u) ? 'mutation' as const : undefined
      if (!sensitivity) continue
      rankedLeads[premiseFiles.has(u.file) ? 0 : 1].push({ id: `guard_${fnv(`${u.file}:${u.start}:${u.name}`)}`, language: u.lang,
        resource: u.resource, file: u.file, line: u.start, enclosingSymbol: u.name,
        operationHint: u.routeHint ?? `${verb} ${u.resource} (${u.name})`, verb, guardStrengthTier: tier, sensitivity,
        ...(u.routeHint ? { routeHint: u.routeHint } : {}), ...(u.nextActionId ? { nextActionId: u.nextActionId } : {}), ...(bindsCallerSubject(linesOf(u.file) ?? [], u.start, u.end) ? { callerSubject: true } : {}) })
    }
  }
  const allGuardLevelLeads = rankedLeads.flat(), guardLevelLeads = allGuardLevelLeads.slice(0, lim.maxGuardLevelLeads)
  const unguardedOperations = [...unguardedOps].slice(0, lim.maxGuardLevelLeads) // same finite cap as the tier leads
  if (guardLevelLeads.length < allGuardLevelLeads.length || unguardedOperations.length < unguardedOps.size) truncated = true
  // CanCanCan ability rows (`can :manage, Project if user.admin?`) are rules without a handler unit.
  for (const f of index.files) {
    if (f.ext !== '.rb' || !/^\s*can\s+:/m.test(f.text)) continue
    f.text.split('\n').forEach((l, i, ls) => {
      const m = /^\s*can\s+:(\w+)\s*,\s*([\w:]+)/.exec(l)
      if (!m || rules.length >= lim.maxRules) return
      const ctx = [l, ...ls.slice(Math.max(0, i - 3), i).filter(x => /\bif\b|\bwhen\b/.test(x))].join(' ')
      const roles = rankRoles([...detectGuards(ctx, 'ruby', i + 1).flatMap(g => g.roles), ...rolesInArgs(/has_role\?\s*\(?\s*:(\w+)/.exec(ctx)?.[1] ?? '')])
      for (const role of roles.length ? roles : ['user']) {
        rules.push({ role, action: m[1]!, objectType: m[2]!, scope: scopeOf(ctx, roles), guardKind: 'ability_check', file: f.rel, line: i + 1,
          enclosingSymbol: enclosingSymbolAt(ls, i + 1, 'rb').name, language: 'ruby' })
      }
    })
  }
  return {
    rules, roleHierarchy: rankRoles(rules.map(r => r.role).filter(r => ROLE_RANK.includes(r))), resourcePolicies, missingGuardLeads, rolePremises,
    guardLevelLeads, guardTierCounts, truncated, filesScanned: index.files.length, unguardedOperations,
  }
}
