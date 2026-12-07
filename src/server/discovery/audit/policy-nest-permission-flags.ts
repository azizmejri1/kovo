/**
 * NestJS declarative permission-flag access policies (`@UseGuards(XPolicyGuard({ requiredPermissionFlags: [Flag.X] }))`,
 * or the same guard over a `const POLICY = { requiredPermissionFlags: [..] }` object) bound to the decorated GraphQL resolver
 * (`@Query` / `@Mutation`) or REST controller (`@Get` / `@Post` ..) method, class-level `@UseGuards` included.
 *
 * Grammar only: the caller maps a hit to its operation key and role. A non-empty list of STATIC flags is a hit only
 * when the repo carries enforcement evidence: some source reads the key back (`policy.requiredPermissionFlags`,
 * `{ requiredPermissionFlags } = policy`), so a policy object no guard consumes never restricts. 0-FP direction: an empty flag
 * list, any dynamic / spread flag item, an opt-out guard (`NoPermissionGuard`), an ambiguous or missing policy constant, a key
 * outside a `@UseGuards(...)` policy, or a guard list without `requiredPermissionFlags` (a bare authn guard) yields
 * nothing, as does a guard factory whose `canActivate` body is vacuous (`guardIndex`). Key and constant NAMES never decide.
 * A permission-guard FACTORY over static flags (`XPermissionGuard(Flag.X)`) contributes its flags ONLY when its
 * `canActivate` body is `proven_enforced` over a privilege subject (`guardIndex`, C6-P1); an unresolved / unproven body never
 * does. Flag NAMES never decide either: the caller drops every flag a repo role preset grants to a non-privileged role
 * (`memberGrantedFlags`, a structural AST scan with the role vocabulary injected), so a member-held capability never binds.
 * `authPrincipals` (the principal kinds a policy admits, e.g. session vs. API-key bearer) is carried as metadata. REST routes
 * take the framework mount prefix (`policy-framework-prefixes.ts`) when the caller supplies a resolver.
 */

import ts from 'typescript'
import type { GuardVerdictIndex } from './guard-body-liveness.ts'

/** Bare flag of one static factory argument (`Flag.X` -> `X`, `'scope:verb'`), else undefined. */
export function staticFlagOf(item: string): string | undefined {
  const fm = FLAG_ITEM_RE.exec(item.trim())
  return fm ? (fm[1] ?? fm[3]) : undefined
}

const OPT_OUT_GUARD_RE = /^(?:No|Public|Custom|Optional|Skip|Anonymous)(?=[A-Z])\w*Guard$/
const FLAG_KEY = 'requiredPermissionFlags'
/** Static flag item: an enum member (`Flag.X` -> `X`) or a string literal (`'scope:verb'`). */
const FLAG_ITEM_RE = /^(?:[A-Z]\w*(?:\.\w+)*\.(\w+)|(['"])([\w:. -]+)\2)$/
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

export interface NestPermissionFlagHit {
  readonly line: number
  readonly method: string
  /** GraphQL operation decorator (`query` / `mutation`) and its raw argument text. */
  readonly gql?: { readonly kind: string; readonly decoArgs: string }
  /** REST route (`POST /settings/security`) from `@Controller(prefix)` + the method decorator path. */
  readonly route?: string
  /** Static `requiredPermissionFlags` (only when some source reads the key back), or a proven factory's static flags. */
  readonly flags: readonly string[]
  /** Principal kinds the policy admits (`authPrincipals` keys not set to `false`, e.g. `userSession`, `apiKey`). */
  readonly authPrincipals?: readonly string[]
}
interface FlagSource {
  readonly rel: string
  readonly text: string
}

/** Index of the bracket closing `text[open]`, skipping JS strings / template literals / comments; -1 if unbalanced. */
export function jsClose(text: string, open: number): number {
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
export const stripItemComments = (item: string): string =>
  item
    .replace(/^(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)+/, '')
    .replace(/(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)+$/, '')
/** Comma-separated items at bracket depth 0 (strings respected via `jsClose`; comments skipped and stripped). */
export function topLevelItems(s: string): string[] {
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
/** One static string (`'x'`, `"x"`, `` `x` `` with no `${..}`), optionally a single-element array `['x']`. */
const ROUTE_LITERAL_RE = /^(?:\[\s*)?(['"`])([^'"`$\\]*)\1(?:\s*,?\s*\])?$/
/** `{ path: 'x', .. }` object options carrying exactly one static `path`. */
const ROUTE_PATH_PROP_RE =
  /^\{(?:[^{}[\]]*,)?\s*path\s*:\s*(['"`])([^'"`$\\]*)\1\s*(?:,[^{}[\]]*)?\}$/
/**
 * Static route argument of `@Controller(..)` / `@Get(..)`: `''` for empty args, the literal for exactly one static string
 * (`'x'`, `['x']`, `{ path: 'x' }`), else `undefined` (constants, templates with `${..}`, multi-element arrays, expressions).
 */
const staticRouteArg = (args: string): string | undefined => {
  const a = args.trim()
  if (!a) return ''
  const lit = ROUTE_LITERAL_RE.exec(a)
  // A half-bracketed match (`['x'` / `'x']`) is not a single static string: fail closed.
  if (lit) return a.startsWith('[') === a.endsWith(']') ? lit[2] : undefined
  if (a.split(/\bpath\s*:/).length !== 2) return undefined
  return ROUTE_PATH_PROP_RE.exec(a)?.[2]
}

/** Static items of an array literal value (`[A.X, 'y']`): undefined when not an array or any item is dynamic / spread. */
function staticListItems(value: string): string[] | undefined {
  const v = value.trim()
  if (!v.startsWith('[') || jsClose(v, 0) !== v.length - 1) return undefined
  const items = topLevelItems(v.slice(1, -1))
  return items.every(i => FLAG_ITEM_RE.test(i)) ? items : undefined
}
/**
 * Static `requiredPermissionFlags` of ONE policy object literal (nested objects such as `authPrincipals: { .. }` are opaque):
 * `[]` when the key is absent or the list is empty; undefined when the literal is malformed, spreads, or lists a dynamic flag.
 */
function policyFlags(obj: string): string[] | undefined {
  const o = obj.trim()
  if (!o.startsWith('{') || jsClose(o, 0) !== o.length - 1) return undefined
  let flags: string[] = []
  for (const item of topLevelItems(o.slice(1, -1))) {
    if (item.startsWith('...')) return undefined // a spread hides (or overrides) what the policy declares
    const m = PROP_RE.exec(item)
    if (m?.[2] !== FLAG_KEY) continue
    const items = staticListItems(stripItemComments(m[3]!))
    if (!items) return undefined // a dynamic flag list hides the policy: no signal at all
    flags = items.map(i => {
      const fm = FLAG_ITEM_RE.exec(i)!
      return fm[1] ?? fm[3]!
    })
  }
  return flags
}

/** Object-literal texts of every `const NAME = { .. }` / `const NAME: T = { .. }` declaration in `text`, keyed by name. */
export function constObjects(text: string): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const m of text.matchAll(CONST_OBJECT_RE)) {
    const open = m.index + m[0].length - 1,
      close = jsClose(text, open)
    if (close > 0) out.set(m[1]!, [...(out.get(m[1]!) ?? []), text.slice(open, close + 1)])
  }
  return out
}
/** Value of top-level property `prop` of object literal `obj` (`{ ADMIN: { .. } }` -> `{ .. }`). */
export function objectProp(obj: string, prop: string): string | undefined {
  const o = obj.trim()
  if (!o.startsWith('{')) return undefined
  for (const item of topLevelItems(o.slice(1, -1))) {
    const m = PROP_RE.exec(item)
    if (m?.[2] === prop) return stripItemComments(m[3]!)
  }
  return undefined
}

/** Admitted principal kinds of a policy object's `authPrincipals: { kind: true | { .. } }` (`false` entries dropped). */
function policyPrincipals(obj: string): string[] {
  const value = objectProp(obj, 'authPrincipals')
  if (!value?.startsWith('{')) return []
  return topLevelItems(value.slice(1, -1)).flatMap(item => {
    const m = PROP_RE.exec(item)
    return m && stripItemComments(m[3]!) !== 'false' ? [m[2]!] : []
  })
}

const isIdentAt = (text: string, at: number, key: string): boolean =>
  !/[\w$]/.test(text[at - 1] ?? '') && !/[\w$]/.test(text[at + key.length] ?? '')
/**
 * Offset of the `{` opening the innermost brace pair enclosing `at`, or -1: walks back by bracket balance only, stopping at that
 * `{`, at an unbalanced `(` / `[` (the key sits in a call / array, not a pattern), or at the file start.
 */
function enclosingBrace(text: string, at: number): number {
  for (let k = at - 1, depth = 0; k >= 0; k -= 1) {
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

interface ResolveCtx {
  readonly resolve: (name: string) => string | undefined
  readonly consumed: (key: string) => boolean
  readonly guardIndex?: GuardVerdictIndex | undefined
}
/** Policy object of a guard-factory argument: inline literal, a resolved constant, or `OBJ.PROP` of a resolved constant. */
function policyArg(arg: string, resolve: (name: string) => string | undefined): string | undefined {
  if (arg.startsWith('{')) return arg
  const m = /^([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?$/.exec(arg)
  const base = m ? resolve(m[1]!) : undefined
  if (!m || !base || !m[2]) return base
  const prop = objectProp(base, m[2])
  const obj = prop && /^[A-Za-z_$][\w$]*$/.test(prop) ? resolve(prop) : prop
  return obj?.startsWith('{') ? obj : undefined
}
interface GuardListPolicy {
  readonly flags: string[]
  readonly principals: string[]
  /** Flags of a declarative policy object (a proven factory's flags are in `flags` only). */
  readonly policyFlags: string[]
}
/**
 * Static flags carried by a `@UseGuards(...)` argument list (opt-out and vacuous guards never contribute): a declarative policy
 * object, or a static-flag guard factory whose `canActivate` body is proven to deny non-privileged callers.
 */
function guardListFlags(inner: string, ctx: ResolveCtx): GuardListPolicy {
  const flags: string[] = [],
    principals: string[] = [],
    declared: string[] = []
  for (const item of topLevelItems(inner)) {
    const m = /^(?:new\s+)?([\w$.]+)\s*\(([\s\S]*)\)$/.exec(item)
    const guard = m?.[1]?.split('.').pop() ?? ''
    if (!m || !/Guard$/.test(guard) || OPT_OUT_GUARD_RE.test(guard)) continue
    const ev = ctx.guardIndex?.verdicts?.get(guard)
    if (ctx.guardIndex?.has(guard) || ev?.verdict === 'vacuous') continue // enforces nothing it declares
    const args = topLevelItems(m[2] ?? '')
    const obj = args.length === 1 ? policyArg(args[0]!, ctx.resolve) : undefined
    const found = obj ? policyFlags(obj) : undefined
    if (found?.length && ctx.consumed(FLAG_KEY)) {
      flags.push(...found)
      declared.push(...found)
      principals.push(...policyPrincipals(obj!))
      continue
    }
    const factoryFlags = obj ? [] : args.map(staticFlagOf)
    // C6-P1: only a proven privilege-restricting `canActivate` body certifies a factory's static flags.
    if (
      factoryFlags.length &&
      factoryFlags.every(f => f !== undefined) &&
      ev?.verdict === 'proven_enforced' &&
      ev.admin
    )
      flags.push(...(factoryFlags as string[]))
  }
  return { flags: [...new Set(flags)], principals: [...new Set(principals)], policyFlags: declared }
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
 * `requiredPermissionFlags` list, bound only when some source reads the key back (enforcement evidence). `files` is the whole
 * source index: an identifier policy argument resolves to a same-file constant first, else to the single repo-wide definition
 * of that name (an ambiguous or missing definition binds no object). `guardIndex` carries `canActivate` body verdicts: a
 * vacuous guard factory binds nothing. `mountPrefix` (file, controller class, controller route) returns the framework mount
 * prefix of a REST route (`''` when none); `undefined` there is ambiguous and binds no REST route (fail closed).
 */
export function extractNestPermissionFlagHits(
  files: readonly FlagSource[],
  guardIndex?: GuardVerdictIndex,
  mountPrefix?: (rel: string, controller: string, path: string) => string | undefined,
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
    const classInfo = new Map<
      number,
      // `prefix` undefined: a non-literal `@Controller(..)` argument (fail closed: no REST route binds under it).
      GuardListPolicy & { readonly prefix: string | undefined; readonly name: string }
    >()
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
        .map(d => guardListFlags(d.args, ctx))
      const guardFlags = [...new Set(lists.flatMap(l => l.flags))],
        guardPrincipals = lists.flatMap(l => l.principals),
        guardPolicyFlags = lists.flatMap(l => l.policyFlags)
      const cls = CLASS_RE.exec(decl)
      if (cls) {
        const ctrl = g.decos.find(d => d.name === 'Controller')
        classInfo.set(g.next + cls[0].lastIndexOf('class'), {
          flags: guardFlags,
          principals: guardPrincipals,
          policyFlags: guardPolicyFlags,
          prefix: ctrl ? staticRouteArg(ctrl.args) : '',
          name: cls[1]!,
        })
      } else {
        const member = MEMBER_RE.exec(decl),
          owner = enclosingClass(g.next),
          prefix = owner ? owner.prefix : ''
        const flags = [...new Set([...(owner?.flags ?? []), ...guardFlags])]
        const principals = [...new Set([...(owner?.principals ?? []), ...guardPrincipals])]
        const gql = g.decos.find(d => GQL_DECOS.has(d.name)),
          http = g.decos.find(d => HTTP_DECOS.has(d.name))
        const sub = http && !gql ? staticRouteArg(http.args) : ''
        const route = [prefix ?? '', sub ?? '']
          .map(s => s.replace(/^\/+|\/+$/g, ''))
          .filter(Boolean)
          .join('/')
        const mount = gql || !mountPrefix ? '' : mountPrefix(f.rel, owner?.name ?? '', route)
        // Unresolved controller prefix, method path or mount prefix: never collapse it to an unrelated route (clean-twin 0 FP).
        const restUnresolved =
          !gql && (prefix === undefined || sub === undefined || mount === undefined)
        // A proven factory alone binds only a mounted REST key: the extractor's own guard shape already keys GraphQL and
        // unmounted routes (`nestGuardShape`, same member-grant predicate), so a second premise there would only duplicate it.
        const declared = (owner?.policyFlags.length ?? 0) + guardPolicyFlags.length > 0
        if (
          member &&
          flags.length &&
          (gql || http) &&
          !restUnresolved &&
          (declared || (!gql && mount))
        ) {
          const path = `/${[mount ?? '', route].filter(Boolean).join('/')}`
          hits.push({
            line: lineOfOffset(text, g.next),
            method: member[1]!,
            flags,
            ...(principals.length ? { authPrincipals: principals } : {}),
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

/** Role vocabulary of the extractor (injected: this module carries no role or flag word list of its own). */
export interface FlagGrantRoleTools {
  readonly rolesInArgs: (text: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
}
/** Text of a static property key (`MEMBER`, `'member'`, computed `[Role.MEMBER]`), else undefined. */
const propertyKeyText = (name: ts.PropertyName, sf: ts.SourceFile): string | undefined =>
  ts.isComputedPropertyName(name)
    ? name.expression.getText(sf)
    : ts.isIdentifier(name) || ts.isStringLiteral(name)
      ? name.text
      : undefined
/** A static scalar initializer (`'Member'`, `Role.MEMBER`) a preset may carry as its role identity. */
const isStaticScalar = (e: ts.Expression): boolean =>
  ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isPropertyAccessExpression(e)
/** Roles a flag array is granted to: its property key, else its object's static scalar siblings; `[]` when unattributed. */
function presetRoles(
  arr: ts.ArrayLiteralExpression,
  sf: ts.SourceFile,
  tools: FlagGrantRoleTools,
): string[] {
  const prop = arr.parent
  if (!ts.isPropertyAssignment(prop) || prop.initializer !== arr) return []
  const byKey = tools.rolesInArgs(propertyKeyText(prop.name, sf) ?? '')
  if (byKey.length) return byKey
  const siblings = prop.parent.properties.flatMap(p =>
    p !== prop && ts.isPropertyAssignment(p) && isStaticScalar(p.initializer)
      ? [p.initializer.getText(sf)]
      : [],
  )
  return tools.rolesInArgs(siblings.join(','))
}
/**
 * A requirement-shaped flag list (never a grant): inside a decorator (`@UseGuards(..)`, `@RequirePermissions([..])`), a
 * declarative policy's `requiredPermissionFlags`, or a direct call argument (`hasAll(ctx, [..])`, `Guard([..])`).
 */
function isRequirementList(arr: ts.ArrayLiteralExpression): boolean {
  const parent = arr.parent
  if (
    (ts.isCallExpression(parent) || ts.isNewExpression(parent)) &&
    parent.arguments?.includes(arr)
  )
    return true
  if (
    ts.isPropertyAssignment(parent) &&
    parent.initializer === arr &&
    ts.isIdentifier(parent.name) &&
    parent.name.text === FLAG_KEY
  )
    return true
  for (let n: ts.Node | undefined = parent; n && !ts.isSourceFile(n); n = n.parent)
    if (ts.isDecorator(n)) return true
  return false
}
interface FlagList {
  readonly flags: readonly string[]
  /** Granted to a non-privileged (or unattributed) role: never proof of admin exclusivity. */
  readonly grant: boolean
}
/** Every static, non-requirement flag array literal of one file (TypeScript AST) with its preset attribution. */
function flagLists(f: FlagSource, tools: FlagGrantRoleTools): FlagList[] {
  const out: FlagList[] = [],
    sf = ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, true)
  const visit = (node: ts.Node): void => {
    if (ts.isArrayLiteralExpression(node) && node.elements.length > 0 && !isRequirementList(node)) {
      const flags = node.elements.map(e => staticFlagOf(e.getText(sf)))
      if (flags.every(x => x !== undefined)) {
        const roles = presetRoles(node, sf, tools)
        out.push({
          flags: flags as string[],
          grant: !roles.length || tools.privRoles(roles).length < roles.length,
        })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}
/** True when `name` occurs in `text` as a whole identifier / token (not inside a longer one). */
const hasToken = (text: string, name: string): boolean => {
  for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + name.length))
    if (isIdentAt(text, at, name)) return true
  return false
}
/** Member-grant predicate over static permission flags (`memberFlagGrants`), carried on the extractor's guard index. */
export type MemberFlagGrants = (flag: string) => boolean
/** Guard verdict index plus the repo's structural member grants (absent: no flag ever certifies a role, fail closed). */
export type FlagGrantIndex = GuardVerdictIndex & { readonly memberGranted?: MemberFlagGrants }
/**
 * Lazy predicate: does some repo role preset grant `flag` to a non-privileged role? By TypeScript AST over the files that
 * carry the flag token: every static flag array literal (`[Flag.A, 'b:c']`) that is not requirement-shaped
 * (`isRequirementList`) is a grant UNLESS its role attribution (`presetRoles`: the property key, e.g. `{ ADMIN: [..] }` /
 * `{ [Role.OWNER]: [..] }`, else static scalar siblings, e.g. `{ label: 'Admin', flags: [..] }`) resolves to privileged
 * roles only. An unattributed listing (`const FLAGS = [..]`) is no proof of admin exclusivity, so it counts as a grant
 * (0-FP direction). Flag and constant NAMES never decide; per-file parses and per-flag answers are memoized.
 */
export function memberFlagGrants(
  files: readonly FlagSource[],
  tools: FlagGrantRoleTools,
): MemberFlagGrants {
  const parsed = new Map<FlagSource, readonly FlagList[]>(),
    memo = new Map<string, boolean>()
  return flag => {
    let hit = memo.get(flag)
    if (hit !== undefined) return hit
    hit = false
    for (const f of files) {
      if (!hasToken(f.text, flag)) continue
      let lists = parsed.get(f)
      if (!lists) parsed.set(f, (lists = flagLists(f, tools)))
      if (lists.some(l => l.grant && l.flags.includes(flag))) {
        hit = true
        break
      }
    }
    memo.set(flag, hit)
    return hit
  }
}
