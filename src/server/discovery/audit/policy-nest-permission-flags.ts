/**
 * NestJS declarative permission-flag access policies (`@UseGuards(AccessPolicyGuard({ requiredPermissionFlags: [Flag.X] }))`,
 * or the same guard over a `const POLICY = { requiredPermissionFlags: [..] }` object) bound to the decorated GraphQL resolver
 * (`@Query` / `@Mutation`) or REST controller (`@Get` / `@Post` ..) method, class-level `@UseGuards` included.
 *
 * Grammar only: the caller maps a hit to its operation key and role. Like a fixed permission-guard factory argument
 * (`STATIC_PERM_ARGS_RE` in `policy-callee-guards.ts`), a non-empty list of STATIC flags is privileged by design, and binds only
 * when the repo carries enforcement evidence: some source reads the key back (`policy.requiredPermissionFlags`,
 * `{ requiredPermissionFlags } = policy`), so a policy object no guard consumes never restricts. 0-FP direction: an empty flag
 * list, any dynamic / spread flag item, an opt-out guard (`NoPermissionGuard`), an ambiguous or missing policy constant, a key
 * outside a `@UseGuards(...)` policy, or a guard list without `requiredPermissionFlags` (bare `WorkspaceAuthGuard`) yields
 * nothing. Role-bearing policy shapes (static role lists, literal-`true` keys, a named policy behind a body-proven factory) are
 * surfaced as raw tokens in `roleSignals`; the caller's role vocabulary decides whether they name a privileged role.
 * Permission-guard FACTORIES (`SettingsPermissionGuard(Flag.X)`) are NOT read here: their admin default needs a proven
 * `canActivate` body (C6-P1, `nestGuardShape` in `policy-callee-guards.ts`).
 */

import type { GuardVerdictIndex } from './guard-body-liveness.ts'

const OPT_OUT_GUARD_RE = /^(?:No|Public|Custom|Optional|Skip|Anonymous)(?=[A-Z])\w*Guard$/
const FLAG_KEY = 'requiredPermissionFlags'
/** Static flag item: an enum member (`PermissionFlagType.SECURITY` -> `SECURITY`) or a string literal (`'billing:manage'`). */
const FLAG_ITEM_RE = /^(?:[A-Z]\w*(?:\.\w+)*\.(\w+)|(['"])([\w:. -]+)\2)$/
/** Static role-list key of a declarative policy (`requiredRoles`, `allowedRoles`, `roles`). */
const ROLE_LIST_KEY_RE = /^(?:required|allowed)?[Rr]oles$/
/** One top-level `key: value` property of an object literal (quoted keys allowed). */
const PROP_RE = /^(['"]?)([A-Za-z_$][\w$]*)\1\s*:\s*([\s\S]+)$/
/**
 * `const NAME = { .. }`, incl. an inline object type annotation (`: { a: T } =`) and a wrapper call around the literal
 * (`Object.freeze({ .. })`, `defineAccessPolicy<T>({ .. })`); the match ends at the literal's `{`.
 */
const CONST_OBJECT_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::(?:\{[^{}]*\}|[^=;{])+)?=\s*(?:[A-Za-z_$][\w$.]*\s*(?:<[^>()]*>)?\s*\(\s*)?\{/g
const GQL_DECOS: ReadonlySet<string> = new Set(['Query', 'Mutation'])
const HTTP_DECOS: ReadonlySet<string> = new Set(['Get', 'Post', 'Put', 'Patch', 'Delete'])
/** Method declaration after a decorator group: lowercase modifier keywords, then `name(` / `name<`. */
const MEMBER_RE = /^(?:[a-z]+\s+)*([A-Za-z_$][\w$]*)\s*[(<]/
const CLASS_RE = /^(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/

/**
 * A role-bearing declarative policy signal (grammar only; the caller maps tokens to roles):
 *   - `role_list`: every item of a static `requiredRoles` / `allowedRoles` / `roles` list the guard machinery reads back;
 *   - `admin_flag`: a top-level key set to literal `true` (`isAdminOnly: true`) the guard machinery reads back;
 *   - `role_named_policy`: the policy constant's name (`ADMIN_PANEL_ACCESS_POLICY`), guarded by a factory whose `canActivate`
 *     body is `proven_enforced` with a privilege subject; `flags` are the flags the resolved constant carries, if any.
 */
export interface NestPolicyRoleSignal {
  readonly reason: 'role_list' | 'admin_flag' | 'role_named_policy'
  readonly tokens: readonly string[]
  readonly flags?: readonly string[]
}
export interface NestPermissionFlagHit {
  readonly line: number
  readonly method: string
  /** GraphQL operation decorator (`query` / `mutation`) and its raw argument text. */
  readonly gql?: { readonly kind: string; readonly decoArgs: string }
  /** REST route (`POST /settings/security`) from `@Controller(prefix)` + the method decorator path. */
  readonly route?: string
  /** Static `requiredPermissionFlags` (only when some source reads the key back). */
  readonly flags: readonly string[]
  /** Role-bearing policy signals (method- and class-level), see {@link NestPolicyRoleSignal}. */
  readonly roleSignals?: readonly NestPolicyRoleSignal[]
}
interface FlagSource {
  readonly rel: string
  readonly text: string
}

/** Index of the bracket closing `text[open]`, skipping JS strings / template literals / comments; -1 if unbalanced. */
function jsClose(text: string, open: number): number {
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' }
  const stack: string[] = []
  for (let k = open; k < text.length; k += 1) {
    const ch = text[k]!
    if (ch === '"' || ch === "'" || ch === '`') {
      for (k += 1; k < text.length && text[k] !== ch; k += text[k] === '\\' ? 2 : 1);
      continue
    }
    if (ch === '/' && text[k + 1] === '/') {
      const nl = text.indexOf('\n', k)
      if (nl < 0) return -1
      k = nl
      continue
    }
    if (ch === '/' && text[k + 1] === '*') {
      const end = text.indexOf('*/', k + 2)
      if (end < 0) return -1
      k = end + 1
      continue
    }
    if (pairs[ch]) stack.push(pairs[ch]!)
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (stack.pop() !== ch) return -1
      if (stack.length === 0) return k
    }
  }
  return -1
}
/** Leading / trailing line and block comments (and whitespace) stripped from one item. */
const stripItemComments = (item: string): string =>
  item
    .replace(/^(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)+/, '')
    .replace(/(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)+$/, '')
/** Comma-separated items at bracket depth 0 (strings respected via `jsClose`; comments skipped and stripped). */
function topLevelItems(s: string): string[] {
  const out: string[] = []
  let start = 0
  const done = (rest: string[]): string[] => rest.map(stripItemComments).filter(Boolean)
  for (let k = 0; k < s.length; k += 1) {
    const ch = s[k]!
    if (ch === '/' && (s[k + 1] === '/' || s[k + 1] === '*')) {
      const end = s[k + 1] === '/' ? s.indexOf('\n', k) : s.indexOf('*/', k + 2) + 1
      if (end <= 0) return done([...out, s.slice(start)])
      k = end
    } else if (ch === '(' || ch === '[' || ch === '{' || ch === '"' || ch === "'" || ch === '`') {
      const end = ch === '(' || ch === '[' || ch === '{' ? jsClose(s, k) : s.indexOf(ch, k + 1)
      if (end < 0) return done([...out, s.slice(start)])
      k = end
    } else if (ch === ',') {
      out.push(s.slice(start, k))
      start = k + 1
    }
  }
  out.push(s.slice(start))
  return done(out)
}
const skipTrivia = (text: string, at: number): number => {
  for (;;) {
    const m = /^(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)/.exec(text.slice(at, at + 4096))
    if (!m) return at
    at += m[0].length
  }
}
const lineOfOffset = (text: string, at: number): number => text.slice(0, at).split('\n').length
const firstStringArg = (args: string): string | undefined =>
  /^\s*(?:['"`]([^'"`]*)['"`]|\{[^}]*\bpath\s*:\s*['"`]([^'"`]*)['"`])/
    .exec(args)
    ?.slice(1)
    .find(x => x !== undefined)

/** Static items of an array literal value (`[A.X, 'y']`): undefined when not an array or any item is dynamic / spread. */
function staticListItems(value: string): string[] | undefined {
  const v = value.trim()
  if (!v.startsWith('[') || jsClose(v, 0) !== v.length - 1) return undefined
  const items = topLevelItems(v.slice(1, -1))
  return items.every(i => FLAG_ITEM_RE.test(i)) ? items : undefined
}
/** What ONE policy object literal declares at its top level (nested objects such as `authPrincipals: { .. }` are opaque). */
interface PolicyFacts {
  /** Static `requiredPermissionFlags` (empty for `[]`); undefined when absent or dynamic. */
  readonly flags?: readonly string[]
  /** Static role-list items keyed by their key. */
  readonly roleLists: ReadonlyMap<string, readonly string[]>
  /** Top-level keys whose value is the literal `true`. */
  readonly trueKeys: readonly string[]
}
function policyFacts(obj: string): PolicyFacts | undefined {
  const o = obj.trim()
  if (!o.startsWith('{') || jsClose(o, 0) !== o.length - 1) return undefined
  let flags: string[] | undefined
  const roleLists = new Map<string, string[]>(),
    trueKeys: string[] = []
  for (const item of topLevelItems(o.slice(1, -1))) {
    if (item.startsWith('...')) return undefined // a spread hides (or overrides) what the policy declares
    const m = PROP_RE.exec(item)
    if (!m) continue
    const key = m[2]!,
      value = stripItemComments(m[3]!)
    if (key === FLAG_KEY) {
      const items = staticListItems(value)
      flags = items?.map(i => {
        const fm = FLAG_ITEM_RE.exec(i)!
        return fm[1] ?? fm[3]!
      })
      if (!items) return undefined // a dynamic flag list hides the policy: no signal at all
    } else if (ROLE_LIST_KEY_RE.test(key)) {
      const items = staticListItems(value)
      if (items?.length) roleLists.set(key, items)
    } else if (value === 'true') trueKeys.push(key)
  }
  return { ...(flags ? { flags } : {}), roleLists, trueKeys }
}

/** Object-literal texts of every `const NAME = { .. }` / `const NAME: T = { .. }` declaration in `text`, keyed by name. */
function constObjects(text: string): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const m of text.matchAll(CONST_OBJECT_RE)) {
    const open = m.index + m[0].length - 1,
      close = jsClose(text, open)
    if (close > 0) out.set(m[1]!, [...(out.get(m[1]!) ?? []), text.slice(open, close + 1)])
  }
  return out
}
/** Value of top-level property `prop` of object literal `obj` (`{ ADMIN: { .. } }` -> `{ .. }`). */
function objectProp(obj: string, prop: string): string | undefined {
  const o = obj.trim()
  if (!o.startsWith('{')) return undefined
  for (const item of topLevelItems(o.slice(1, -1))) {
    const m = PROP_RE.exec(item)
    if (m?.[2] === prop) return stripItemComments(m[3]!)
  }
  return undefined
}

const isIdentAt = (text: string, at: number, key: string): boolean =>
  !/[\w$]/.test(text[at - 1] ?? '') && !/[\w$]/.test(text[at + key.length] ?? '')
/** Offset of the `{` opening the innermost brace pair enclosing `at` (strings ignored, bounded lookback), or -1. */
function enclosingBrace(text: string, at: number): number {
  for (let k = at - 1, depth = 0; k >= 0 && at - k < 4_096; k -= 1) {
    const ch = text[k]!
    if (ch === '}' || ch === ')' || ch === ']') depth += 1
    else if (ch === '(' || ch === '[') {
      if (depth === 0) return -1
      depth -= 1
    } else if (ch === '{') {
      if (depth === 0) return k
      depth -= 1
    }
  }
  return -1
}
/** True when the brace pattern opened at `open` is a destructuring target (`} =`, `}: T =`, `}: T)`, `})`, or nested). */
function isDestructuringPattern(text: string, open: number, hops = 0): boolean {
  const close = jsClose(text, open)
  if (close < 0 || hops > 4) return false
  const after = text.slice(close + 1, close + 257)
  if (/^\s*=(?![=>])/.test(after)) return true
  if (/^\s*:\s*[^=;{}()]*?(?:\{[^{}]*\}[^=;{}()]*?)?\s*(?:=(?![=>])|\))/.test(after)) return true
  if (/^\s*\)/.test(after) && /\(\s*$/.test(text.slice(Math.max(0, open - 64), open))) return true
  // A nested pattern (`{ policy: { key } } = x`): the parent pattern decides.
  if (/^\s*[,}]/.test(after) && /:\s*$/.test(text.slice(Math.max(0, open - 64), open))) {
    const parent = enclosingBrace(text, open)
    return parent >= 0 && isDestructuringPattern(text, parent, hops + 1)
  }
  return false
}
/** One occurrence of `key` at `at` reads the key back: member / bracket access or a destructuring pattern entry. */
function consumesKeyAt(text: string, at: number, key: string): boolean {
  const before = text.slice(Math.max(0, at - 4), at),
    after = text.slice(at + key.length, at + key.length + 64)
  if (/(?<!\.)\.\s*$|\?\.\s*$/.test(before) && !/^\s*:/.test(after) && !/\.\.\.\s*$/.test(before))
    return true
  if (/\[\s*['"]$/.test(before) && /^['"]\s*\]/.test(after)) return true
  // Destructuring entry: `{ key }`, `{ key = [] }`, `{ key: alias }` (never a literal declaration `key: [..]` / `key: true`).
  if (/^\s*:\s*(?:\[|true\b|false\b|['"`]|[A-Z{(]|\d)/.test(after)) return false
  if (!/^\s*(?:[,}]|=(?![=>])|:\s*[a-z_$][\w$]*\s*(?:[,}]|=(?![=>])))/.test(after)) return false
  const open = enclosingBrace(text, at)
  return open >= 0 && isDestructuringPattern(text, open)
}
/**
 * Enforcement evidence for a declarative policy key: some source reads `key` back (`policy.key`, `policy?.key`,
 * `policy['key']`, `{ key } = policy`, `{ key: alias } = policy`, `{ policy: { key } } = ctx`, `{ key = [] }: T = ..`,
 * `({ key }: T) =>`); an object-literal property declaration (`key: [..]`, `key: true`) never counts.
 */
export function hasKeyConsumer(files: readonly { readonly text: string }[], key: string): boolean {
  for (const f of files) {
    const text = f.text
    for (let at = text.indexOf(key); at >= 0; at = text.indexOf(key, at + key.length))
      if (isIdentAt(text, at, key) && consumesKeyAt(text, at, key)) return true
  }
  return false
}

interface GuardListSignals {
  readonly flags: readonly string[]
  readonly roleSignals: readonly NestPolicyRoleSignal[]
}
interface ResolveCtx {
  readonly resolve: (name: string) => string | undefined
  readonly consumed: (key: string) => boolean
  readonly guardIndex?: GuardVerdictIndex | undefined
}
/** Policy object of a guard-factory argument: inline literal, a resolved constant, or `OBJ.PROP` of a resolved constant. */
function policyArg(
  arg: string,
  resolve: (name: string) => string | undefined,
): { obj?: string; name?: string } {
  if (arg.startsWith('{')) return { obj: arg }
  const m = /^([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?$/.exec(arg)
  if (!m) return {}
  const base = resolve(m[1]!),
    name = m[2] ?? m[1]!
  if (!m[2]) return { name, ...(base ? { obj: base } : {}) }
  const prop = base ? objectProp(base, m[2]) : undefined
  const obj = prop && /^[A-Za-z_$][\w$]*$/.test(prop) ? resolve(prop) : prop
  return { name, ...(obj?.startsWith('{') ? { obj } : {}) }
}
/** Flags and role-bearing signals carried by a `@UseGuards(...)` argument list (opt-out guards never contribute). */
function guardListSignals(inner: string, ctx: ResolveCtx): GuardListSignals {
  const flags: string[] = [],
    roleSignals: NestPolicyRoleSignal[] = []
  for (const item of topLevelItems(inner)) {
    const m = /^(?:new\s+)?([\w$.]+)\s*\(([\s\S]*)\)$/.exec(item)
    const guard = m?.[1]?.split('.').pop() ?? ''
    if (!m || !/Guard$/.test(guard) || OPT_OUT_GUARD_RE.test(guard)) continue
    const ev = ctx.guardIndex?.verdicts?.get(guard)
    if (ctx.guardIndex?.has(guard) || ev?.verdict === 'vacuous') continue // a vacuous guard enforces nothing it declares
    const args = topLevelItems(m[2] ?? '')
    if (args.length !== 1) continue
    const { obj, name } = policyArg(args[0]!, ctx.resolve)
    const facts = obj ? policyFacts(obj) : undefined
    if (obj && !facts) continue
    if (facts?.flags?.length && ctx.consumed(FLAG_KEY)) flags.push(...facts.flags)
    for (const [key, items] of facts?.roleLists ?? [])
      if (ctx.consumed(key)) roleSignals.push({ reason: 'role_list', tokens: items })
    for (const key of facts?.trueKeys ?? [])
      if (ctx.consumed(key)) roleSignals.push({ reason: 'admin_flag', tokens: [key] })
    // A named policy behind a factory whose body proves a privilege deny; an explicit empty flag list declares no restriction.
    if (
      name &&
      ev?.verdict === 'proven_enforced' &&
      ev.admin &&
      !(facts?.flags && facts.flags.length === 0)
    )
      roleSignals.push({
        reason: 'role_named_policy',
        tokens: [name],
        ...(facts?.flags ? { flags: facts.flags } : {}),
      })
  }
  return { flags: [...new Set(flags)], roleSignals }
}

interface DecoGroup {
  readonly decos: { readonly name: string; readonly args: string }[]
  readonly next: number
}
/** Decorator group starting at `at` (`@A(..) @B(..) ...`) and the offset of the declaration that follows it. */
function decoGroupAt(text: string, at: number): DecoGroup | undefined {
  const decos: { name: string; args: string }[] = []
  for (let k = at; ;) {
    const m = /^@([A-Za-z_$][\w$.]*)\s*/.exec(text.slice(k, k + 256))
    if (!m) return decos.length ? { decos, next: k } : undefined
    let end = k + m[0].length,
      args = ''
    if (text[end] === '(') {
      const close = jsClose(text, end)
      if (close < 0) return undefined
      args = text.slice(end + 1, close)
      end = close + 1
    }
    decos.push({ name: m[1]!.split('.').pop()!, args })
    k = skipTrivia(text, end)
  }
}

/**
 * Every decorated resolver / controller method guarded (method- or class-level) by a declarative access policy: a static
 * `requiredPermissionFlags` list or a role-bearing signal ({@link NestPolicyRoleSignal}), each key bound only when some source
 * reads it back (enforcement evidence). `files` is the whole source index: an identifier policy argument resolves to a
 * same-file constant first, else to the single repo-wide definition of that name (an ambiguous or missing definition binds no
 * object). `guardIndex` carries `canActivate` body verdicts for the role-named policy shape.
 */
export function extractNestPermissionFlagHits(
  files: readonly FlagSource[],
  guardIndex?: GuardVerdictIndex,
): { readonly rel: string; readonly hits: NestPermissionFlagHit[] }[] {
  const consumers = new Map<string, boolean>()
  const consumed = (key: string): boolean => {
    let hit = consumers.get(key)
    if (hit === undefined) consumers.set(key, (hit = hasKeyConsumer(files, key)))
    return hit
  }
  const globalDefs = new Map<string, readonly string[]>()
  const globalConst = (name: string): string | undefined => {
    let defs = globalDefs.get(name)
    if (!defs) {
      const found: string[] = []
      for (const f of files)
        if (f.text.includes(name)) found.push(...(constObjects(f.text).get(name) ?? []))
      globalDefs.set(name, (defs = found))
    }
    return defs.length === 1 ? defs[0] : undefined
  }
  const out: { rel: string; hits: NestPermissionFlagHit[] }[] = []
  for (const f of files) {
    if (!f.text.includes('@UseGuards') || !/@UseGuards\s*\(/.test(f.text)) continue
    const text = f.text,
      hits: NestPermissionFlagHit[] = []
    let localDefs: Map<string, string[]> | undefined
    const resolve = (name: string): string | undefined => {
      const local = (localDefs ??= constObjects(text)).get(name) ?? []
      return local.length === 1 ? local[0] : local.length ? undefined : globalConst(name)
    }
    const ctx: ResolveCtx = { resolve, consumed, guardIndex }
    // Class-level guards / controller prefix keyed by the offset of their class declaration; a method binds the nearest preceding
    // class, so an undecorated sibling class in the same file never inherits another class's policy.
    const classAt = [...text.matchAll(/\bclass\s+[A-Za-z_$]/g)].map(m => m.index)
    const classInfo = new Map<number, GuardListSignals & { readonly prefix: string }>()
    const enclosingClass = (at: number) => {
      const decl = classAt.filter(c => c < at).pop()
      return decl === undefined ? undefined : classInfo.get(decl)
    }
    for (let at = text.indexOf('@'); at >= 0;) {
      const g = /[\w$]/.test(text[at - 1] ?? '') ? undefined : decoGroupAt(text, at)
      if (!g) {
        at = text.indexOf('@', at + 1)
        continue
      }
      const decl = text.slice(g.next, g.next + 256)
      const lists = g.decos
        .filter(d => d.name === 'UseGuards')
        .map(d => guardListSignals(d.args, ctx))
      const guardFlags = [...new Set(lists.flatMap(l => l.flags))],
        guardRoles = lists.flatMap(l => l.roleSignals)
      const cls = CLASS_RE.exec(decl)
      if (cls) {
        const ctrl = g.decos.find(d => d.name === 'Controller')
        classInfo.set(g.next + cls[0].lastIndexOf('class'), {
          flags: guardFlags,
          roleSignals: guardRoles,
          prefix: ctrl ? (firstStringArg(ctrl.args) ?? '') : '',
        })
      } else {
        const member = MEMBER_RE.exec(decl),
          owner = enclosingClass(g.next),
          prefix = owner?.prefix ?? ''
        const flags = [...new Set([...(owner?.flags ?? []), ...guardFlags])]
        const roleSignals = [...(owner?.roleSignals ?? []), ...guardRoles]
        const gql = g.decos.find(d => GQL_DECOS.has(d.name)),
          http = g.decos.find(d => HTTP_DECOS.has(d.name))
        if (member && (flags.length || roleSignals.length) && (gql || http)) {
          const path = `/${[prefix, http ? (firstStringArg(http.args) ?? '') : '']
            .map(s => s.replace(/^\/+|\/+$/g, ''))
            .filter(Boolean)
            .join('/')}`
          hits.push({
            line: lineOfOffset(text, g.next),
            method: member[1]!,
            flags,
            ...(roleSignals.length ? { roleSignals } : {}),
            ...(gql
              ? { gql: { kind: gql.name.toLowerCase(), decoArgs: gql.args } }
              : { route: `${http!.name.toUpperCase()} ${path}` }),
          })
        }
      }
      at = text.indexOf('@', g.next)
    }
    if (hits.length) out.push({ rel: f.rel, hits })
  }
  return out
}
