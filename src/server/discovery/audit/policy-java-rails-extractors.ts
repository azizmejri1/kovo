/**
 * Java (Spring method security / JAX-RS / XWiki rights) and Ruby on Rails role-predicate guard grammar for the policy
 * model extractor. Pure line-level rules: the host extractor (`policy-model-extractor.ts`) owns units, class guards and
 * premise assembly; this module only decides which privileged roles one guard expression REQUIRES.
 *
 *   - Spring `@PreAuthorize` SpEL is evaluated as an or / and expression: a role is claimed only when EVERY disjunct
 *     requires a privileged role (`hasAnyRole('ADMIN','USER')`, `hasRole('ADMIN') or #id == principal.id`,
 *     `permitAll()`, `isAuthenticated()` yield none).
 *   - `@Secured` / `@RolesAllowed` lists are disjunctions: one member-level entry (`ROLE_USER`, `"member"`) yields none.
 *   - A method-level security annotation replaces the class-level one (Spring / JSR-250 semantics), see
 *     {@link javaMethodOverridesClassSecurity}.
 *   - XWiki: `checkAccess(Right.ADMIN|PROGRAM, ..)` throws on denial; `hasAccess` / `hasAdminRights` / `hasProgrammingRights`
 *     count only when negated in a denying `if`.
 *   - Rails: role predicates (`administrator?`, `super_admin?`, `role?(:admin)`; names resolved by the host vocabulary) count only in a deny context (`head|render|raise
 *     ... unless pred`, `unless pred` block whose first statement denies, `if !pred` deny) or as a bare predicate statement
 *     (Pundit policy method body). Authentication-only checks (`authenticate_user!`, `@Authenticated`, `isLoggedIn`) never
 *     match any rule here (0-FP direction).
 */
import { deniesOnMatch } from './policy-callee-guards.ts'

/** Role vocabulary helpers supplied by the host extractor (single source of truth for `ROLE_RANK` / `PRIVILEGED_ROLES`). */
export interface JavaRailsRoleTools {
  readonly rolesInArgs: (text: string) => string[]
  readonly rolesInName: (name: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
  readonly rankRoles: (roles: readonly string[]) => string[]
}
export interface JavaRailsGuardPart {
  readonly roles?: string[]
  readonly action?: string
}
export type JavaRailsGuardKind = 'role_decorator' | 'role_call' | 'role_flag'
export type JavaRailsGuardRule = readonly [
  RegExp,
  JavaRailsGuardKind,
  ReadonlySet<'java' | 'ruby'>,
  (m: RegExpExecArray, before: string, post: string) => JavaRailsGuardPart | undefined,
]

/** Extra prefilter words (XWiki programming right) the host's generic guard-word prefilter does not cover. */
export const JAVA_RAILS_PREFILTER_RE = /Right\.PROGRAM|ProgrammingRights/

const JAVA = new Set<'java'>(['java'])
const RUBY = new Set<'ruby'>(['ruby'])

/** Split at depth-0 occurrences of `sep` (outside parentheses and quotes). */
function splitTop(expr: string, sep: RegExp): string[] {
  const out: string[] = []
  let depth = 0,
    quote = '',
    start = 0
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i]!
    if (quote) {
      if (ch === quote) quote = ''
      continue
    }
    if (ch === "'" || ch === '"') quote = ch
    else if (ch === '(') depth += 1
    else if (ch === ')') depth -= 1
    else if (depth === 0) {
      const m = sep.exec(expr.slice(i))
      if (m && m.index === 0) {
        out.push(expr.slice(start, i))
        i += m[0].length - 1
        start = i + 1
      }
    }
  }
  out.push(expr.slice(start))
  return out.map(s => s.trim()).filter(Boolean)
}

/** Privileged roles required by a role list where ANY entry grants access; one non-privileged entry yields none. */
function anyOfRoles(items: readonly string[], t: JavaRailsRoleTools): string[] {
  const per = items.map(item => t.privRoles(t.rolesInArgs(item)))
  return per.length > 0 && per.every(r => r.length > 0) ? t.rankRoles(per.flat()) : []
}

const SPEL_ROLE_ATOM_RE = /^has(?:Any)?(?:Role|Authority)\s*\(([^()]*)\)$/

/** Privileged roles a SpEL `@PreAuthorize` expression requires on every allowing path (empty when any path is open). */
export function springExpressionRoles(expr: string, t: JavaRailsRoleTools): string[] {
  const disjuncts = splitTop(expr, /^(?:\s+or\s+|\|\|)/i)
  const roles: string[] = []
  for (const d of disjuncts) {
    const required = splitTop(d, /^(?:\s+and\s+|&&)/i).flatMap(c => {
      const atom = c.trim()
      if (/^(?:!|not\s)/i.test(atom)) return []
      if (atom.startsWith('(') && atom.endsWith(')'))
        return springExpressionRoles(atom.slice(1, -1), t)
      const m = SPEL_ROLE_ATOM_RE.exec(atom)
      return m ? anyOfRoles(splitTop(m[1] ?? '', /^,/), t) : []
    })
    if (required.length === 0) return []
    roles.push(...required)
  }
  return t.rankRoles(roles)
}

/** `@Secured({..})` / `@RolesAllowed({..})` entry list (string literals or constant refs). */
const annotationListItems = (inner: string): string[] =>
  splitTop(inner.replace(/^\s*(?:value\s*=\s*)?\{?|\}?\s*$/g, ''), /^,/)

const XWIKI_RIGHT_ROLE: Readonly<Record<string, string>> = { ADMIN: 'admin', PROGRAM: 'superadmin' }
const RB_DENY_HEAD_RE =
  /(?:^|[;\s])(?:head|render|raise|redirect_to|throw|fail|return\s+(?:false|head|render|redirect_to)\b|halt)\b[^;]*$/
const RB_DENY_STMT_RE =
  /^\s*(?:head|render|raise|redirect_to|throw|fail|return\s+(?:false|head|render|redirect_to)\b|halt)\b/

const NEGATED_QUALIFIER_RE = /^(?:not|non|un)$/

/**
 * Privileged roles named by a Ruby predicate method: one exact role noun (host vocabulary, incl. aliases such as
 * `administrator`) optionally preceded by ONE scope qualifier (`super_admin?`, `account_owner?`). Compound / negated /
 * derived names (`admin_or_agent?`, `non_admin?`, `admin_mode?`, `adminable?`) name no role.
 */
function rubyRolePredicateRoles(name: string, t: JavaRailsRoleTools): string[] {
  const segs = name.split('_')
  if (segs.length > 2 || NEGATED_QUALIFIER_RE.test(segs.length === 2 ? segs[0]! : '')) return []
  if (t.rolesInArgs(segs[segs.length - 1]!).length === 0) return []
  return t.privRoles(t.rolesInName(name))
}

/**
 * True when a Ruby predicate match sits in a deny context: postfix `deny unless pred`, an `unless pred` block whose first
 * statement denies, a negated `if !pred` / `if not pred` deny, or a bare predicate statement (policy-method body value).
 */
function rubyPredicateDenies(m: RegExpExecArray, before: string, post: string): boolean {
  const lineBefore = before.slice(before.lastIndexOf('\n') + 1)
  const after = m.input.slice(m.index + m[0].length)
  const postfix = /^(.*)\bunless\b[^;]*$/.exec(lineBefore)
  if (postfix && postfix[1]!.trim()) return RB_DENY_HEAD_RE.test(postfix[1]!)
  if (/^\s*unless\b/.test(lineBefore))
    return RB_DENY_STMT_RE.test(post.split('\n').find(l => l.trim()) ?? '')
  if (/\bif\s+(?:!|not\s+)[\w@.&]*$/.test(lineBefore))
    return deniesOnMatch(lineBefore, `${m[0]}${after}`, post)
  return /^\s*[\w@.&]*$/.test(lineBefore) && /^\s*(?:&&[^|]*)?$/.test(after)
}

/** Java + Ruby guard rules, appended to the host `GUARD_RULES` (they replace its generic Spring annotation rules). */
export function javaRailsGuardRules(t: JavaRailsRoleTools): readonly JavaRailsGuardRule[] {
  const priv = (roles: string[]): JavaRailsGuardPart | undefined =>
    roles.length ? { roles } : undefined
  return [
    [
      /@PreAuthorize\(\s*(?:value\s*=\s*)?"([^"]*)"/g,
      'role_decorator',
      JAVA,
      m => priv(springExpressionRoles(m[1] ?? '', t)),
    ],
    [
      /@(?:Secured|RolesAllowed)\s*\(([^)]*)\)/g,
      'role_decorator',
      JAVA,
      m => priv(anyOfRoles(annotationListItems(m[1] ?? ''), t)),
    ],
    [
      /\b(?:checkAccess|checkRight)\s*\(\s*(?:Right\.)?(ADMIN|PROGRAM)\b/g,
      'role_call',
      JAVA,
      m => ({ roles: [XWIKI_RIGHT_ROLE[m[1]!]!], action: `right:${m[1]!.toLowerCase()}` }),
    ],
    [
      /!\s*[\w.()]*?\b(?:hasAccess\s*\(\s*(?:Right\.)?(ADMIN|PROGRAM)\b|has(?:Wiki)?(Admin|Programming)Rights\s*\()/g,
      'role_call',
      JAVA,
      (m, before, post) => {
        const lineBefore = before.slice(before.lastIndexOf('\n') + 1)
        if (!deniesOnMatch(lineBefore, m.input.slice(m.index), post)) return undefined
        const right = m[1] ?? (m[2] === 'Admin' ? 'ADMIN' : 'PROGRAM')
        return { roles: [XWIKI_RIGHT_ROLE[right]!], action: `right:${right.toLowerCase()}` }
      },
    ],
    [
      /\.([a-z]\w*)\?/g,
      'role_flag',
      RUBY,
      (m, before, post) =>
        rubyPredicateDenies(m, before, post)
          ? priv(rubyRolePredicateRoles(m[1] ?? '', t))
          : undefined,
    ],
    [
      /\.role\?\s*\(?\s*[:'"](\w+)['"]?\s*\)?/g,
      'role_flag',
      RUBY,
      (m, before, post) =>
        rubyPredicateDenies(m, before, post)
          ? priv(t.privRoles(t.rolesInArgs(m[1] ?? '')))
          : undefined,
    ],
  ]
}

/** Spring method security (`@PreAuthorize` / `@PostAuthorize` / `@Secured`). */
const SPRING_METHOD_SECURITY_RE = /^\s*@(?:(?:Pre|Post)Authorize|Secured)\b/
/** JSR-250 / Vaadin method security (`@RolesAllowed` / `@PermitAll` / `@DenyAll` / `@AnonymousAllowed`). */
const JSR250_METHOD_SECURITY_RE = /^\s*@(?:(?:Roles|Anonymous)Allowed|(?:Permit|Deny)All)\b/

/**
 * Spring / JSR-250: a method-level security annotation REPLACES the class-level one (`@PermitAll` on a method of a
 * `@RolesAllowed("admin")` class is open), so class-level annotation guards must not be unioned onto that method.
 */
export function javaMethodOverridesClassSecurity(
  lines: readonly string[] | undefined,
  deco: number,
  start: number,
): boolean {
  return (
    !!lines &&
    lines
      .slice(Math.max(0, deco - 1), start)
      .some(l => SPRING_METHOD_SECURITY_RE.test(l) || JSR250_METHOD_SECURITY_RE.test(l))
  )
}
