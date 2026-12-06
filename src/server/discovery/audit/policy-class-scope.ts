/**
 * Class-scoped policy-method role index for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * Pundit / Laravel / CASL policy methods are keyed strictly by `<policy class stem>.<method>` (`InboxPolicy#show?` ->
 * `inbox.show`, matching `authorize @inbox, :show?`). There is NO bare-method-name key: one class restricting `show?` to
 * administrators must never leak that requirement into every other class's `show?`. A guard resolves only when exactly
 * one policy class definition owns the key; an unknown or ambiguous class (two namespaced `InboxPolicy` definitions)
 * resolves to no roles (fail closed), and roles are never unioned across distinct classes.
 *
 * Membership / ownership predicates (`assigned_inboxes.include?(record)`, `record.account_id == ...`, `user.id == ...`)
 * are `self_scope` access: a policy method that grants through one of them (not only in conjunction with a role check)
 * carries no privileged role requirement.
 */

/** Policy-class name suffixes stripped on both the producer (class) and consumer (guard object type) side. */
const POLICY_CLASS_SUFFIXES = ['Policy', 'Ability'] as const

/** True for a Pundit / Laravel / CASL style policy class name (`InboxPolicy`, `Ability`, `PostAbility`). */
export function isPolicyClassName(cls: string): boolean {
  return POLICY_CLASS_SUFFIXES.some(s => cls.endsWith(s))
}

/** Normalized policy stem: `InboxPolicy`, `Inbox`, `inbox`, `InboxAbility` -> `inbox`; `inbox_member` -> `inboxmember`. */
export function policyClassStem(name: string): string {
  const flat = name.replace(/[^A-Za-z0-9]/g, '')
  const suffix = POLICY_CLASS_SUFFIXES.find(
    s => flat.length > s.length && flat.toLowerCase().endsWith(s.toLowerCase()),
  )
  return (suffix ? flat.slice(0, flat.length - suffix.length) : flat).toLowerCase()
}

/** Canonical class-scoped key for one policy method (`show?` and `show` collapse). */
export function policyMethodKey(classOrObjectType: string, method: string): string {
  return `${policyClassStem(classOrObjectType)}.${method.toLowerCase().replace(/[?!]$/, '')}`
}

/** True when the file declares a policy class (`class InboxPolicy`, `class Public::InboxPolicy`, `export class PostPolicy`). */
export function declaresPolicyClass(text: string): boolean {
  return /\bclass\s+(?:\w+::)*\w+Policy\b/.test(text)
}

/** Collection membership: `assigned_inboxes.include?(record)`, `record.users.include?(user)`, `members.includes(currentUser)`. */
const MEMBERSHIP_INCLUDE_RE =
  /\.(?:include\?|includes|exists\?|contains)\(\s*@?(?:Current\.)?(?:record|resource|user|current_?user)\s*\)/i
/** Ownership / same-scope field equality against the policy record: `record.account_id == x`, `x === resource.userId`. */
const RECORD_FIELD_EQ_RE =
  /(?:^|[^\w.])@?(?:record|resource)\.\w+\s*={2,3}|={2,3}\s*@?(?:record|resource)\.\w+/
/** Caller identity equality: `user.id == record.user_id`, `currentUser.id === x`. */
const CALLER_ID_EQ_RE =
  /\b(?:current_?)?user\.id\s*={2,3}|={2,3}\s*@?(?:Current\.)?(?:current_?)?user\.id\b/i
const CONJUNCTION_RE = /&&|\band\b/
const DISJUNCTION_RE = /\|\||\bor\b/
const COMMENT_LINE_RE = /^\s*(?:#|\/\/|\*|\/\*)/

/** True when the line carries a membership / ownership (self-scope) predicate. */
export function hasSelfScopePredicate(line: string): boolean {
  return (
    MEMBERSHIP_INCLUDE_RE.test(line) || RECORD_FIELD_EQ_RE.test(line) || CALLER_ID_EQ_RE.test(line)
  )
}

/**
 * `self_scope` classification of one policy-method body. `lines` are the method's source lines; `privilegedLine(k)` says
 * whether line `k` (index into `lines`) carries a privileged role check. A self-scope predicate counts as an alternative
 * grant (=> self_scope) unless it is joined to a privileged check only by conjunction within its expression window (the
 * line and its neighbours): `administrator? && record.account_id == user.account_id` still requires the role.
 */
export function isSelfScopePolicyMethod(
  lines: readonly string[],
  privilegedLine: (k: number) => boolean,
): boolean {
  return lines.some((line, k) => {
    if (COMMENT_LINE_RE.test(line) || !hasSelfScopePredicate(line)) return false
    const near = [k - 1, k, k + 1].filter(
      j => j >= 0 && j < lines.length && !COMMENT_LINE_RE.test(lines[j] ?? ''),
    )
    const text = near.map(j => lines[j] ?? '').join('\n')
    const conjunctiveWithRole =
      near.some(privilegedLine) && CONJUNCTION_RE.test(text) && !DISJUNCTION_RE.test(text)
    return !conjunctiveWithRole
  })
}

export interface PolicyRoleIndex {
  /** Record one policy method's roles under its class-scoped key; `owner` identifies the defining class (file + class). */
  readonly record: (cls: string, owner: string, method: string, roles: readonly string[]) => void
  /**
   * Roles for `authorize <objectType>, :<action>`: the owning class's roles when exactly one policy class definition owns
   * the key, `[]` when several do (ambiguous: fail closed), `undefined` when no policy class owns it (caller may consult
   * a named-ability registry such as Laravel `Gate::define`, never another class's method).
   */
  readonly lookup: (objectType: string | undefined, action: string) => readonly string[] | undefined
}

/** Build an empty class-scoped policy role index. `rank` canonicalizes a merged role list (same-owner merges only). */
export function createPolicyRoleIndex(
  rank: (roles: readonly string[]) => string[],
): PolicyRoleIndex {
  const byKey = new Map<string, Map<string, string[]>>()
  return {
    record(cls, owner, method, roles) {
      const key = policyMethodKey(cls, method)
      const owners = byKey.get(key) ?? new Map<string, string[]>()
      owners.set(owner, rank([...(owners.get(owner) ?? []), ...roles]))
      byKey.set(key, owners)
    },
    lookup(objectType, action) {
      if (!objectType || !policyClassStem(objectType) || !action) return undefined
      const owners = byKey.get(policyMethodKey(objectType, action))
      if (!owners) return undefined
      if (owners.size !== 1) return [] // ambiguous (namespaced duplicates): fail closed
      return [...owners.values()][0] ?? []
    },
  }
}
