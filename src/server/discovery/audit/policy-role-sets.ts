/**
 * Role ALLOW-SET grammar shared by the policy-model extractor's line-local guard rules and the multi-line call-argument
 * pass (`policy-call-arg-guards.ts`).
 *
 * An allow set (`requireRole(ctx, ['owner', 'manager'])`, `@Roles('admin', 'owner')`, `['owner', 'admin'].includes(m.role)`,
 * PHP `role:admin|owner`) restricts ordinary members only when EVERY token is a privileged role. One member-tier or
 * unresolved token (`'member'`, `'user'`, `Role.AGENT`, `'org_admin'`) lets that caller through, so the whole set yields
 * no role (0-FP direction). The veto rests on the injected role vocabulary alone: no word list of its own.
 *
 * `roleKeyPre` widens the lead-in of a `roles:` key line to its enclosing call opener when that opener sits more than
 * two lines above (multi-line `where: buildXWhereQuery({ teamId, userId, roles: MAP['MANAGE_X'] })`), bounded by
 * `POLICY_ROLE_KEY_SCAN_BUDGETS`; past the bound or without an opener it keeps the 2-line default (fail closed).
 */
import { POLICY_ROLE_KEY_SCAN_BUDGETS } from '../../run-safety-budgets.ts'
import { stripStrings } from './policy-callee-guards.ts'

/** Role vocabulary of the extractor (injected so this module carries no word list of its own). */
export interface RoleSetTools {
  readonly rolesInArgs: (text: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
}

const LIST_SEP_RE = /[,|]/
/**
 * Scalar role literal: quoted string, `Enum.MEMBER`, a capitalized member of a namespace (`models.ROLE_ADMIN`), Ruby
 * `:sym`, or a `CONST_CASE` constant. A lower-case binding (`ctx.member`, `user`) is the checked subject, never a role.
 */
const SCALAR_LITERAL_RE =
  /^(?:'[^']*'|"[^"]*"|[A-Z]\w*(?:\.\w+)+|[\w$]+(?:\.[\w$]+)*\.[A-Z]\w*|:\w+|[A-Z][A-Z0-9_]+)$/
const IDENT_RE = /^[A-Za-z_$][\w$.]*$/
const OBJECT_KEY_RE = /^[A-Za-z_$][\w$]*\s*:\s*(?!:)/
const STRING_RE = /(["'`])(?:\\.|(?!\1).)*\1/g
const ROLE_KEY_LINE_RE = /\broles?\s*:/

/** Every token of an allow-set literal resolves to a privileged role, else `[]`. */
export function allowSetRoles(list: string, tools: RoleSetTools): string[] {
  const tokens = list
    .split(LIST_SEP_RE)
    .map(t => t.trim())
    .filter(Boolean)
  const roles = tools.rolesInArgs(list)
  const allRoles = tokens.length > 0 && tokens.every(t => tools.rolesInArgs(t).length > 0)
  return allRoles && roles.length > 0 && tools.privRoles(roles).length === roles.length ? roles : []
}

/** A single-token list keeps its role (any tier, for `rules` rows); a multi-token list is an allow set. */
const listRoles = (list: string, tools: RoleSetTools): string[] =>
  list.split(LIST_SEP_RE).filter(t => t.trim()).length > 1
    ? allowSetRoles(list, tools)
    : tools.rolesInArgs(list)

/** Top-level comma-separated arguments (string-masked bracket depth; an unbalanced tail stays one argument). */
function topLevelArgs(text: string): string[] {
  const mk = text.replace(STRING_RE, q => '_'.repeat(q.length)) // length-preserving string mask
  const out: string[] = []
  let depth = 0,
    from = 0
  for (let k = 0; k < mk.length; k += 1) {
    const c = mk[k]
    if (c === '(' || c === '[' || c === '{') depth += 1
    else if (c === ')' || c === ']' || c === '}') depth -= 1
    else if (c === ',' && depth === 0) {
      out.push(text.slice(from, k))
      from = k + 1
    }
  }
  out.push(text.slice(from))
  return out.map(a => a.trim()).filter(Boolean)
}

/**
 * Roles a call's argument text restricts to. Array literals and 2+ scalar literals are allow sets (one non-privileged
 * token vetoes the whole call); object literals recurse into their values (keyed values are read one by one, so
 * `{ type: 'org', roles: [..] }` is not a variadic set); non-role identifiers (`ctx`, `user`) are ignored. A lone
 * argument keeps today's single-role read (a PHP `a|b` list is an allow set) so single comparisons keep their rows.
 */
export function callArgAllowSet(argsText: string, tools: RoleSetTools, variadic = true): string[] {
  const roles: string[] = [],
    scalars: string[] = [],
    all = topLevelArgs(argsText)
  if (variadic && all.length === 1 && !/^[[{]/.test(all[0]!)) return listRoles(all[0]!, tools) // `x === 'owner'`, PHP `a|b`
  for (const raw of all) {
    const arg = raw.replace(OBJECT_KEY_RE, '')
    if (arg.startsWith('[')) {
      const set = allowSetRoles(
        arg.slice(1, arg.lastIndexOf(']') > 0 ? arg.lastIndexOf(']') : undefined),
        tools,
      )
      if (set.length === 0) return []
      roles.push(...set)
    } else if (arg.startsWith('{')) {
      const inner = arg.slice(1, arg.lastIndexOf('}') > 0 ? arg.lastIndexOf('}') : undefined)
      if (tools.rolesInArgs(inner).length === 0) continue
      const set = callArgAllowSet(inner, tools, false)
      if (set.length === 0) return []
      roles.push(...set)
    } else if (SCALAR_LITERAL_RE.test(arg)) scalars.push(arg)
    else if (!IDENT_RE.test(arg)) roles.push(...tools.rolesInArgs(arg))
  }
  if (scalars.length > 1 && variadic) {
    const set = allowSetRoles(scalars.join(','), tools)
    if (set.length === 0) return []
    roles.push(...set)
  } else roles.push(...scalars.flatMap(t => tools.rolesInArgs(t)))
  return [...new Set(roles)]
}

/** Masked bracket balance walking back from `line[at]`: `[line, column]` of the innermost unclosed `(`, if any. */
function unclosedCallOpener(
  lines: readonly string[],
  i: number,
  at: number,
  maxBack: number,
): readonly [number, number] | undefined {
  let depth = 0
  for (let j = i; j >= 0 && j >= i - maxBack; j -= 1) {
    const s = stripStrings(j === i ? (lines[j] ?? '').slice(0, at) : (lines[j] ?? ''))
    for (let k = s.length - 1; k >= 0; k -= 1) {
      const c = s[k]
      if (c === ')' || c === ']' || c === '}') depth += 1
      else if (c === '(' || c === '[' || c === '{') {
        if (depth > 0) depth -= 1
        else if (c === '(') return [j, k]
      }
    }
  }
  return undefined
}

/** The opened call is the value of a query-filter key (`where: buildXWhereQuery(`), never a guard helper's argument. */
const WHERE_VALUE_CALL_RE = /\bwhere\s*:\s*(?:await\s+)?[\w$.]+\s*\($/

/**
 * Lead-in text for line `i`: the 2-line default, or, for a `roles:` key whose enclosing call opener lies beyond that
 * window (within `maxBack` lines) AND is the value of a `where:` filter, the opener line's own 2-line lead-in through
 * line `i - 1`. A multi-line guard-helper argument stays with the call-argument pass, which demands callee deny evidence.
 */
export function roleKeyPre(
  lines: readonly string[],
  i: number,
  maxBack: number = POLICY_ROLE_KEY_SCAN_BUDGETS.maxCallOpenerLookbackLines,
): string {
  const fallback = `${lines[i - 2] ?? ''}\n${lines[i - 1] ?? ''}\n`
  const key = ROLE_KEY_LINE_RE.exec(lines[i] ?? '')
  if (!key) return fallback
  const [j, col] = unclosedCallOpener(lines, i, key.index, maxBack) ?? [i, 0]
  const opener = stripStrings(`${lines[j - 1] ?? ''}\n${(lines[j] ?? '').slice(0, col + 1)}`)
  if (j >= i - 2 || !WHERE_VALUE_CALL_RE.test(opener)) return fallback
  return `${lines.slice(Math.max(0, j - 2), i).join('\n')}\n`
}

/** Line-local guard context for line `i`: its lead-in (`roleKeyPre`) and the next four lines (lazily joined). */
export const lineGuardContext = (lines: readonly string[], i: number): [string, () => string] => [
  roleKeyPre(lines, i),
  () => lines.slice(i + 1, i + 5).join('\n'),
]
