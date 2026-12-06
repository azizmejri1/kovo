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
 * outside a `@UseGuards(...)` policy, or a guard list without `requiredPermissionFlags` (bare `WorkspaceAuthGuard`) yields nothing. Permission-guard FACTORIES (`SettingsPermissionGuard(Flag.X)`) are NOT read here: their
 * admin default needs a proven `canActivate` body (C6-P1, `nestGuardShape` in `policy-callee-guards.ts`).
 */

const OPT_OUT_GUARD_RE = /^(?:No|Public|Custom|Optional|Skip|Anonymous)(?=[A-Z])\w*Guard$/
const FLAG_KEY_RE = /\brequiredPermissionFlags\s*:\s*\[/g
/** Static flag item: an enum member (`PermissionFlagType.SECURITY` -> `SECURITY`) or a string literal (`'billing:manage'`). */
const FLAG_ITEM_RE = /^(?:[A-Z]\w*(?:\.\w+)*\.(\w+)|(['"])([\w:. -]+)\2)$/
/** The key read back by guard machinery (member access or destructuring), never an object-literal declaration. */
const FLAG_CONSUMER_RE =
  /(?:\?\.|\.)requiredPermissionFlags\b(?!\s*:)|\{[^{}:]*\brequiredPermissionFlags\b[^{}:]*\}\s*=/
const CONST_OBJECT_RE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;{]+)?=\s*\{/g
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
  readonly flags: readonly string[]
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
/** Comma-separated items at bracket depth 0 (strings respected via `jsClose`). */
function topLevelItems(s: string): string[] {
  const out: string[] = []
  let start = 0
  for (let k = 0; k < s.length; k += 1) {
    const ch = s[k]!
    if (ch === '(' || ch === '[' || ch === '{' || ch === '"' || ch === "'" || ch === '`') {
      const end = ch === '(' || ch === '[' || ch === '{' ? jsClose(s, k) : s.indexOf(ch, k + 1)
      if (end < 0) return [...out, s.slice(start)].map(x => x.trim()).filter(Boolean)
      k = end
    } else if (ch === ',') {
      out.push(s.slice(start, k))
      start = k + 1
    }
  }
  out.push(s.slice(start))
  return out.map(x => x.trim()).filter(Boolean)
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

/** Required flags of ONE policy object: exactly one non-empty, all-static `requiredPermissionFlags` list; else undefined. */
function policyObjectFlags(obj: string): string[] | undefined {
  const lists: string[][] = []
  for (const m of obj.matchAll(FLAG_KEY_RE)) {
    const open = m.index + m[0].length - 1,
      close = jsClose(obj, open)
    if (close < 0) return undefined
    const flags: string[] = []
    for (const item of topLevelItems(obj.slice(open + 1, close))) {
      const fm = FLAG_ITEM_RE.exec(item)
      const flag = fm?.[1] ?? fm?.[3]
      if (!flag) return undefined
      flags.push(flag)
    }
    if (!flags.length) return undefined
    lists.push(flags)
  }
  return lists.length === 1 ? lists[0] : undefined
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

/** Required flags carried by a `@UseGuards(...)` argument list (inline policy objects or resolved policy constants). */
function guardListFlags(
  inner: string,
  resolve: (name: string) => string | undefined,
): string[] | undefined {
  const flags: string[] = []
  for (const item of topLevelItems(inner)) {
    const m = /^(?:new\s+)?([\w$.]+)\s*\(([\s\S]*)\)$/.exec(item)
    const name = m?.[1]?.split('.').pop() ?? ''
    if (!m || !/Guard$/.test(name) || OPT_OUT_GUARD_RE.test(name)) continue
    const args = topLevelItems(m[2] ?? '')
    if (args.length !== 1) continue
    const arg = args[0]!
    const obj = arg.startsWith('{')
      ? arg
      : /^[A-Za-z_$][\w$]*$/.test(arg)
        ? resolve(arg)
        : undefined
    const hit = obj ? policyObjectFlags(obj) : undefined
    if (hit) flags.push(...hit)
  }
  return flags.length ? [...new Set(flags)] : undefined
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
 * Every decorated resolver / controller method guarded (method- or class-level) by a static `requiredPermissionFlags` access
 * policy, when some source reads the key back (enforcement evidence). `files` is the whole source index: an identifier policy argument resolves to a same-file constant first, else
 * to the single repo-wide definition of that name (an ambiguous or missing definition binds nothing).
 */
export function extractNestPermissionFlagHits(
  files: readonly FlagSource[],
): { readonly rel: string; readonly hits: NestPermissionFlagHit[] }[] {
  const candidates = files.filter(f => f.text.includes('requiredPermissionFlags'))
  if (!candidates.some(f => FLAG_CONSUMER_RE.test(f.text))) return [] // no guard reads the key back: no enforcement evidence
  const globalDefs = new Map<string, string[]>()
  for (const f of candidates)
    for (const [name, defs] of constObjects(f.text))
      globalDefs.set(name, [...(globalDefs.get(name) ?? []), ...defs])
  const globalConst = (name: string): string | undefined => {
    const defs = globalDefs.get(name)
    return defs?.length === 1 ? defs[0] : undefined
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
    // Class-level guards / controller prefix keyed by the offset of their class declaration; a method binds the nearest preceding
    // class, so an undecorated sibling class in the same file never inherits another class's policy.
    const classAt = [...text.matchAll(/\bclass\s+[A-Za-z_$]/g)].map(m => m.index)
    const classInfo = new Map<
      number,
      { readonly flags: readonly string[]; readonly prefix: string }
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
      const guardFlags = [
        ...new Set(
          g.decos
            .filter(d => d.name === 'UseGuards')
            .flatMap(d => guardListFlags(d.args, resolve) ?? []),
        ),
      ]
      const cls = CLASS_RE.exec(decl)
      if (cls) {
        const ctrl = g.decos.find(d => d.name === 'Controller')
        classInfo.set(g.next + cls[0].lastIndexOf('class'), {
          flags: guardFlags,
          prefix: ctrl ? (firstStringArg(ctrl.args) ?? '') : '',
        })
      } else {
        const member = MEMBER_RE.exec(decl),
          owner = enclosingClass(g.next),
          prefix = owner?.prefix ?? ''
        const flags = [...new Set([...(owner?.flags ?? []), ...guardFlags])]
        const gql = g.decos.find(d => GQL_DECOS.has(d.name)),
          http = g.decos.find(d => HTTP_DECOS.has(d.name))
        if (member && flags.length && (gql || http)) {
          const path = `/${[prefix, http ? (firstStringArg(http.args) ?? '') : '']
            .map(s => s.replace(/^\/+|\/+$/g, ''))
            .filter(Boolean)
            .join('/')}`
          hits.push({
            line: lineOfOffset(text, g.next),
            method: member[1]!,
            flags,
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
