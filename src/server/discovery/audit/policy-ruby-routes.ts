/**
 * Ruby on Rails route-table + controller-filter + Pundit grammar for the policy model extractor (framework grammar
 * only, no target-app identifiers).
 *
 *   - `config/routes.rb` (and `config/routes/*.rb`): `namespace` / `scope` (path, `module:`, `controller:`) /
 *     `controller` / nested `resources` + `resource` (`only:` / `except:` / `controller:` / `path:` / `param:`) /
 *     `member` / `collection` / `on:` / verb routes (`to: 'c#a'`, `'p' => 'c#a'`, `action:`) / `match via:` / `root`
 *     resolve every `controller#action` to a canonical `METHOD /full/path` template.
 *   - Controllers: `before_action` / `skip_before_action` (`only:` / `except:`; `if:` / `unless:` filters are
 *     conditional and never a premise) inherited through superclasses and included modules; a filter or action that
 *     calls Pundit `authorize` (incl. `super(Model)` delegation and the `controller_name.classify` default) resolves to
 *     `<Model>Policy#<action>?`; a filter that denies unless a privileged role predicate holds yields those roles.
 *   - Policies: a query method yields roles ONLY when every disjunct of its result requires a privileged role
 *     predicate (`@account_user.administrator?`, `user.admin?`, `current_user.super_admin?`). `true`, member-level
 *     predicates, record ownership, or anything uninterpretable yields none (0-FP direction).
 *
 * Roles come from the caller-supplied `rolesOf` (the extractor's role vocabulary), so authentication-only filters
 * (`authenticate_user!`) yield none.
 */
import type { RepoSourceFile } from './data-access-obligations.ts'

/** One Rails route: canonical HTTP method + joined path template bound to `controller#action`. */
export interface RailsRouteBinding {
  readonly method: string
  readonly path: string
  readonly controller: string
  readonly action: string
  readonly file: string
  readonly line: number
}
/** Privileged roles implied by one identifier (`administrator`, `super_admin`); empty for authn / member words. */
export type RubyRolesOf = (name: string) => readonly string[]
const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]
const IDENT_RE = /[A-Za-z_]\w*[?!]?/g
const idents = (s: string): string[] => s.match(IDENT_RE) ?? []
const joinMod = (...parts: readonly (string | undefined)[]): string =>
  parts
    .flatMap(p => (p ?? '').split('/'))
    .filter(Boolean)
    .join('/')
const joinPath = (...parts: readonly string[]): string => `/${joinMod(...parts)}`
const underscore = (s: string): string =>
  s
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z\d])([A-Z])/g, '$1_$2')
    .toLowerCase()
const camelize = (s: string): string =>
  s
    .split('_')
    .filter(Boolean)
    .map(w => w[0]!.toUpperCase() + w.slice(1))
    .join('')
function singularize(w: string): string {
  if (/ies$/.test(w)) return w.replace(/ies$/, 'y')
  if (/(?:ss|x|z|ch|sh|us)es$/.test(w)) return w.replace(/es$/, '')
  return /[^s]s$/.test(w) ? w.replace(/s$/, '') : w
}
function pluralize(w: string): string {
  if (/s$/.test(w)) return w
  return /[^aeiou]y$/.test(w) ? w.replace(/y$/, 'ies') : `${w}s`
}
/** A Ruby line without its trailing comment (quote-aware: `'c#a'` and `"#{x}"` survive). */
function stripComment(line: string): string {
  let q = ''
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!
    if (q) {
      if (ch === '\\') i += 1
      else if (ch === q) q = ''
    } else if (ch === '"' || ch === "'") q = ch
    else if (ch === '#') return line.slice(0, i)
  }
  return line
}
/** String interiors blanked (same length) so keywords / separators inside literals are not structural. */
function maskStrings(code: string): string {
  let out = ''
  let q = ''
  for (let i = 0; i < code.length; i += 1) {
    const ch = code[i]!
    if (q) {
      if (ch === '\\') {
        out += '  '
        i += 1
        continue
      }
      if (ch === q) q = ''
      out += ch === q || !q ? ch : ' '
    } else {
      if (ch === '"' || ch === "'") q = ch
      out += ch
    }
  }
  return out
}
const OPENER_WORDS: ReadonlySet<string> = new Set(
  'class module def if unless while until case begin for'.split(' '),
)
const DO_RE = /\bdo\b\s*(?:\|[^|]*\|)?\s*$/
const END_RE = /(?<![.\w])end\b(?![?!\w])/g
const ASSIGN_OPEN_RE = /=\s*(?:if|unless|case|begin)\b/
const ENDLESS_DEF_RE = /^def\s+(?:self\.)?[\w]+[?!]?\s*(?:\([^)]*\))?\s*=(?![=~>])/
/** Block openers / closers of one masked statement. */
function blockDelta(masked: string): { opens: number; closes: number } {
  const t = masked.trim()
  const first = /^\w+/.exec(t)?.[0] ?? ''
  let opens = 0
  if (OPENER_WORDS.has(first) && !ENDLESS_DEF_RE.test(t)) opens += 1
  if (DO_RE.test(t)) opens += 1
  if (ASSIGN_OPEN_RE.test(t)) opens += 1
  return { opens, closes: (t.match(END_RE) ?? []).length }
}
/** `;`-separated statements of a line (split on the masked text so literals never split). */
function statements(code: string): Array<{ text: string; masked: string }> {
  const masked = maskStrings(code)
  const out: Array<{ text: string; masked: string }> = []
  let start = 0
  for (let i = 0; i <= masked.length; i += 1) {
    if (i === masked.length || masked[i] === ';') {
      const text = code.slice(start, i).trim()
      if (text) out.push({ text, masked: masked.slice(start, i).trim() })
      start = i + 1
    }
  }
  return out
}

// ---- routes.rb ----------------------------------------------------------------------------------------------------
interface RouteRes {
  readonly base: string
  readonly member: string
  readonly controller: string
}
interface RouteScope {
  readonly path: string
  readonly module: string
  readonly controller?: string
  readonly res?: RouteRes
  readonly dead?: boolean
  /** `member` / `collection` block: canonical action names (`destroy`, `update`, ...) add no path segment. */
  readonly level?: 'member' | 'collection'
}
const symOrStr = (s: string | undefined): string | undefined => {
  const m = /^\s*(?::(\w+[?!]?)|['"]([^'"]*)['"])/.exec(s ?? '')
  return m ? (m[1] ?? m[2]) : undefined
}
/** Value of a `key: :sym` / `key: 'str'` / `:key => 'str'` option. */
function opt(args: string, key: string): string | undefined {
  for (const m of args.matchAll(/(?:\b(\w+):|:(\w+)\s*=>)\s*/g))
    if ((m[1] ?? m[2]) === key) return symOrStr(args.slice(m.index + m[0].length))
  return undefined
}
/** Identifier list of a `key: [:a, :b]` / `key: %i[a b]` / `key: :a` option. */
function optList(args: string, key: string): string[] | undefined {
  for (const m of args.matchAll(/(?:\b(\w+):|:(\w+)\s*=>)\s*/g)) {
    if ((m[1] ?? m[2]) !== key) continue
    const rest = args.slice(m.index + m[0].length)
    const list = /^(?:\[([^\]]*)\]|%[iIwW][[(]([^\])]*)[\])])/.exec(rest)
    if (list) return idents(list[1] ?? list[2] ?? '')
    const one = symOrStr(rest)
    return one === undefined ? [] : [one]
  }
  return undefined
}
const firstPositional = (args: string): string | undefined =>
  /^\s*\w+:(?!:)/.test(args) ? undefined : symOrStr(args)
const CANONICAL_ACTIONS: ReadonlySet<string> = new Set(
  'index create new show update destroy'.split(' '),
)
const cleanRoutePath = (p: string): string => p.replace(/\([^)]*\)/g, '')
const PLURAL_ACTIONS: ReadonlyArray<readonly [string, string, string]> = [
  ['index', 'GET', ''],
  ['create', 'POST', ''],
  ['new', 'GET', 'new'],
  ['edit', 'GET', ':id/edit'],
  ['show', 'GET', ':id'],
  ['update', 'PATCH', ':id'],
  ['update', 'PUT', ':id'],
  ['destroy', 'DELETE', ':id'],
]
/** Singular `resource`: no `index`, no `:id` segment. */
const SINGULAR_ACTIONS = PLURAL_ACTIONS.filter(([a]) => a !== 'index').map(
  ([a, m, suffix]) => [a, m, suffix.replace(/^:id\/?/, '')] as const,
)
/** Walk one routes file into bindings. */
function fileRailsRoutes(f: RepoSourceFile): RailsRouteBinding[] {
  const out: RailsRouteBinding[] = []
  const stack: RouteScope[] = [{ path: '', module: '' }]
  for (const { code, i } of logicalLines(f.text)) {
    const masked = maskStrings(code)
    const { opens, closes } = blockDelta(masked)
    const cur = stack[stack.length - 1]!
    const verb = /^\w+/.exec(code)?.[0] ?? ''
    let args = code.slice(verb.length)
    const doAt = DO_RE.exec(maskStrings(args))
    if (doAt) args = args.slice(0, doAt.index)
    args = args.trim()
    if (args.startsWith('(') && args.endsWith(')')) args = args.slice(1, -1)
    const emit = (method: string, path: string, controller: string | undefined, action: string) => {
      if (!controller || !action || cur.dead) return
      out.push({
        method,
        path: joinPath(cleanRoutePath(path)),
        controller,
        action,
        file: f.rel,
        line: i + 1,
      })
    }
    let child: RouteScope | undefined
    if (verb === 'namespace') {
      const name = firstPositional(args)
      if (name)
        child = {
          path: joinPath(cur.path, opt(args, 'path') ?? name),
          module: joinMod(cur.module, opt(args, 'module') ?? name),
        }
    } else if (verb === 'scope') {
      const ctrl = opt(args, 'controller')
      child = {
        ...cur,
        path: joinPath(cur.path, firstPositional(args) ?? opt(args, 'path') ?? ''),
        module: joinMod(cur.module, opt(args, 'module')),
        ...(ctrl ? { controller: joinMod(cur.module, opt(args, 'module'), ctrl) } : {}),
      }
    } else if (verb === 'controller') {
      const name = firstPositional(args)
      if (name) child = { ...cur, controller: joinMod(cur.module, name) }
    } else if (verb === 'resources' || verb === 'resource') {
      const plural = verb === 'resources'
      const names = idents(args.split(/\b\w+:(?!:)|=>/)[0] ?? '')
      const only = optList(args, 'only')
      const except = optList(args, 'except') ?? []
      for (const name of names) {
        const controller = joinMod(
          cur.module,
          opt(args, 'module'),
          opt(args, 'controller') ?? (plural ? name : pluralize(name)),
        )
        const base = joinPath(cur.path, opt(args, 'path') ?? name)
        const param = opt(args, 'param') ?? 'id'
        for (const [action, method, suffix] of plural ? PLURAL_ACTIONS : SINGULAR_ACTIONS) {
          if ((only && !only.includes(action)) || except.includes(action)) continue
          emit(method, joinPath(base, suffix.replace(':id', `:${param}`)), controller, action)
        }
        const member = plural ? joinPath(base, `:${param}`) : base
        const nested = plural ? joinPath(base, `:${singularize(name)}_${param}`) : base
        child = { path: nested, module: cur.module, controller, res: { base, member, controller } }
      }
    } else if ((verb === 'member' || verb === 'collection') && cur.res) {
      child = {
        ...cur,
        path: verb === 'member' ? cur.res.member : cur.res.base,
        controller: cur.res.controller,
        level: verb,
      }
    } else if (/^(?:get|post|put|patch|delete|match|root)$/.test(verb)) {
      const rocket = /^\s*['"]([^'"]*)['"]\s*=>\s*['"]([\w/]+)#(\w+)['"]/.exec(args)
      const to = rocket ? `${rocket[2]}#${rocket[3]}` : (opt(args, 'to') ?? '')
      const toM = /^([\w/]+)#(\w+)$/.exec(to)
      const pos = rocket ? rocket[1] : verb === 'root' ? '' : firstPositional(args)
      const rootTo = verb === 'root' && !toM ? /^([\w/]+)#(\w+)$/.exec(symOrStr(args) ?? '') : null
      const target = toM ?? rootTo
      const on = opt(args, 'on')
      const base =
        on === 'member' ? cur.res?.member : on === 'collection' ? cur.res?.base : cur.path
      const isSym = /^\s*:/.test(args)
      const seg = verb === 'root' ? '' : (opt(args, 'path') ?? pos ?? '')
      const controller = target
        ? joinMod(cur.module, target[1])
        : ((opt(args, 'controller') ? joinMod(cur.module, opt(args, 'controller')) : undefined) ??
          (on ? cur.res?.controller : cur.controller))
      const action = target?.[2] ?? opt(args, 'action') ?? (isSym ? pos : undefined) ?? ''
      const canonical = (on || cur.level) && isSym && CANONICAL_ACTIONS.has(action)
      const methods =
        verb === 'match'
          ? (optList(args, 'via') ?? ['all']).map(v => (v === 'all' ? 'ANY' : v.toUpperCase()))
          : [verb === 'root' ? 'GET' : verb.toUpperCase()]
      const path = joinPath(base ?? '', canonical ? '' : seg)
      if (base !== undefined) for (const m of methods) emit(m, path, controller, action)
    } else if (verb === 'concern') child = { ...cur, dead: true }
    for (let k = 0; k < opens; k += 1)
      stack.push(k === 0 ? (child ?? cur) : stack[stack.length - 1]!)
    for (let k = 0; k < closes && stack.length > 1; k += 1) stack.pop()
  }
  return out
}
/** Comment-free, trimmed logical lines: a line ending in `,` / `(` / `[` / `{` continues onto the next. */
function logicalLines(text: string): Array<{ code: string; i: number }> {
  const out: Array<{ code: string; i: number }> = []
  let pending: { code: string; i: number } | undefined
  text.split('\n').forEach((raw, i) => {
    const code = stripComment(raw).trim()
    if (!code && !pending) return
    pending = pending ? { code: `${pending.code} ${code}`, i: pending.i } : { code, i }
    if (!/[,([{]$/.test(maskStrings(pending.code))) {
      out.push(pending)
      pending = undefined
    }
  })
  if (pending) out.push(pending)
  return out
}
const ROUTES_FILE_RE = /(?:^|\/)config\/routes(?:\.rb$|\/)/
/** Route table over every Rails routes file (`config/routes.rb`, `config/routes/**.rb`) in the index. */
export function collectRailsRouteTable(files: readonly RepoSourceFile[]): RailsRouteBinding[] {
  return files.filter(f => f.ext === '.rb' && ROUTES_FILE_RE.test(f.rel)).flatMap(fileRailsRoutes)
}

// ---- Ruby class / module / def index ---------------------------------------------------------------------------
interface RubyDef {
  readonly name: string
  readonly params: readonly string[]
  readonly body: string[]
  readonly isPrivate: boolean
  readonly line: number
}
interface RubyFilter {
  readonly names: readonly string[]
  readonly only?: readonly string[]
  readonly except?: readonly string[]
  readonly conditional: boolean
  readonly skip: boolean
  readonly line: number
  readonly text: string
}
interface RubyClass {
  readonly name: string
  readonly scopes: readonly string[]
  readonly superclass?: string
  readonly file: string
  readonly line: number
  endLine: number
  readonly defs: Map<string, RubyDef>
  readonly filters: RubyFilter[]
  readonly includes: string[]
  readonly aliases: Map<string, string>
}
type Frame =
  | { readonly kind: 'class'; readonly cls: RubyClass; vis: boolean }
  | { readonly kind: 'def'; readonly def: RubyDef; readonly cls?: RubyClass }
  | { readonly kind: 'block' }
const CLASS_HEAD_RE = /^(class|module)\s+((?:::)?[A-Z][\w:]*)(?:\s*<\s*((?:::)?[A-Z][\w:]*))?/
const DEF_HEAD_RE = /^def\s+(?:self\.)?(\w+[?!=]?)\s*(?:\(([^)]*)\)|([^=;]*))?/
const FILTER_RE = /^(?:prepend_|append_)?(skip_)?before_action\b\s*\(?(.*)$/
function parseFilter(skip: boolean, args: string, line: number, text: string): RubyFilter {
  const head = args.split(/\b\w+:(?!:)|->|\bdo\b|\{/)[0] ?? ''
  const names = [...head.matchAll(/:(\w+[?!]?)/g)].map(m => m[1]!)
  const only = optList(args, 'only')
  const except = optList(args, 'except')
  return {
    names,
    ...(only ? { only } : {}),
    ...(except ? { except } : {}),
    conditional: /\b(?:if|unless):/.test(args),
    skip,
    line,
    text,
  }
}
function parseRubyFile(f: RepoSourceFile): RubyClass[] {
  const out: RubyClass[] = []
  const stack: Frame[] = []
  const classes = (): RubyClass[] => stack.flatMap(fr => (fr.kind === 'class' ? [fr.cls] : []))
  f.text.split('\n').forEach((raw, i) => {
    for (const st of statements(stripComment(raw))) {
      let { text, masked } = st
      const top = stack[stack.length - 1]
      const def = [...stack].reverse().find(fr => fr.kind === 'def')
      const cls = [...stack].reverse().find(fr => fr.kind === 'class')
      if (top?.kind === 'def' && masked === 'end') {
        stack.pop()
        continue
      }
      if (def?.kind === 'def') def.def.body.push(text)
      const { opens, closes } = blockDelta(masked)
      const inline = /^(private|protected|public)\s+(def\b.*)$/.exec(text)
      if (inline) {
        text = inline[2]!
        masked = maskStrings(text)
      }
      const head = CLASS_HEAD_RE.exec(text)
      const dh = DEF_HEAD_RE.exec(text)
      if (head && !def) {
        const outer = classes()
        const prefix = outer.length ? `${outer[outer.length - 1]!.name}::` : ''
        const name = head[2]!.startsWith('::') ? head[2]!.slice(2) : `${prefix}${head[2]!}`
        const parts = name.split('::')
        const c: RubyClass = {
          name,
          scopes: uniq([
            ...outer.map(o => o.name),
            ...parts.slice(1).map((_, k) => parts.slice(0, k + 1).join('::')),
          ]),
          ...(head[3] ? { superclass: head[3] } : {}),
          file: f.rel,
          line: i + 1,
          endLine: i + 1,
          defs: new Map(),
          filters: [],
          includes: [],
          aliases: new Map(),
        }
        out.push(c)
        stack.push({ kind: 'class', cls: c, vis: true })
        for (let k = 1; k < opens; k += 1) stack.push({ kind: 'block' })
      } else if (dh && !ENDLESS_DEF_RE.test(text)) {
        const owner = cls?.kind === 'class' ? cls : undefined
        const d: RubyDef = {
          name: dh[1]!,
          params: idents(dh[2] ?? dh[3] ?? '').filter(p => !/^(?:nil|true|false)$/.test(p)),
          body: [],
          isPrivate: !!inline && inline[1] !== 'public' ? true : owner ? !owner.vis : false,
          line: i + 1,
        }
        if (owner && !def) owner.cls.defs.set(d.name, d)
        stack.push({ kind: 'def', def: d, ...(owner ? { cls: owner.cls } : {}) })
        for (let k = 1; k < opens; k += 1) stack.push({ kind: 'block' })
        for (let k = 0; k < closes && stack.length; k += 1) stack.pop()
        continue
      } else {
        if (cls?.kind === 'class' && !def) classBodyStatement(cls, text, i + 1)
        for (let k = 0; k < opens; k += 1) stack.push({ kind: 'block' })
      }
      for (let k = 0; k < closes && stack.length; k += 1) {
        const fr = stack.pop()!
        if (fr.kind === 'class') fr.cls.endLine = i + 1
      }
    }
  })
  for (const fr of stack) if (fr.kind === 'class') fr.cls.endLine = Number.MAX_SAFE_INTEGER
  return out
}
function classBodyStatement(
  fr: { cls: RubyClass; vis: boolean },
  text: string,
  line: number,
): void {
  const c = fr.cls
  if (/^(?:private|protected)$/.test(text)) fr.vis = false
  else if (text === 'public') fr.vis = true
  const fm = FILTER_RE.exec(text)
  if (fm) c.filters.push(parseFilter(!!fm[1], fm[2] ?? '', line, text))
  const inc = /^include\s+(.+)$/.exec(text)
  if (inc) c.includes.push(...(inc[1]!.match(/(?:::)?[A-Z][\w:]*/g) ?? []))
  const al =
    /^alias_method\s+:(\w+[?!]?)\s*,\s*:(\w+[?!]?)/.exec(text) ??
    /^alias\s+:?(\w+[?!]?)\s+:?(\w+[?!]?)/.exec(text)
  if (al) c.aliases.set(al[1]!, al[2]!)
}
class RubyIndex {
  readonly byName = new Map<string, RubyClass[]>()
  readonly byShort = new Map<string, RubyClass[]>()
  readonly byFile = new Map<string, RubyClass[]>()
  constructor(files: readonly RepoSourceFile[]) {
    for (const f of files) {
      for (const c of parseRubyFile(f)) {
        const short = c.name.split('::').pop()!
        this.byName.set(c.name, [...(this.byName.get(c.name) ?? []), c])
        this.byShort.set(short, [...(this.byShort.get(short) ?? []), c])
        this.byFile.set(c.file, [...(this.byFile.get(c.file) ?? []), c])
      }
    }
  }
  /** Lexical constant lookup, then a unique short-name match; ambiguous names never resolve. */
  resolve(name: string, scopes: readonly string[]): RubyClass[] {
    const bare = name.replace(/^::/, '')
    for (let k = scopes.length; k >= 0; k -= 1) {
      const hit = this.byName.get(k ? `${scopes[k - 1]}::${bare}` : bare)
      if (hit) return hit
    }
    const short = this.byShort.get(bare.split('::').pop()!) ?? []
    return uniq(short.map(c => c.name)).length === 1 ? short : []
  }
  /** Method-resolution chain: the class (all reopenings), its included modules (last first), then the superclass. */
  chain(c: RubyClass, seen = new Set<string>()): RubyClass[] {
    if (seen.has(c.name)) return []
    seen.add(c.name)
    const same = this.byName.get(c.name) ?? [c]
    const incs = same.flatMap(s =>
      [...s.includes].reverse().flatMap(n => this.resolve(n, s.scopes)),
    )
    const sup = same.find(s => s.superclass)
    return [
      ...same,
      ...uniq(incs).flatMap(m => this.chain(m, seen)),
      ...(sup ? this.resolve(sup.superclass!, sup.scopes).flatMap(s => this.chain(s, seen)) : []),
    ]
  }
  classAt(file: string, line: number): RubyClass | undefined {
    return (this.byFile.get(file) ?? [])
      .filter(c => c.line <= line && line <= c.endLine)
      .sort((a, b) => b.line - a.line)[0]
  }
}
interface DefHit {
  readonly def: RubyDef
  readonly at: number
}
function findDef(chain: readonly RubyClass[], name: string, from = 0): DefHit | undefined {
  for (let at = from; at < chain.length; at += 1) {
    const c = chain[at]!
    const def = c.defs.get(name) ?? c.defs.get(c.aliases.get(name) ?? '')
    if (def) return { def, at }
  }
  return undefined
}

// ---- role predicates & Pundit policies ------------------------------------------------------------------------
const RECORD_RECEIVER_RE = /(?:^|[.\s(])@?(?:record|resource|scope)$/
/** Privileged roles one conjunct requires (`user.admin?`, `x&.administrator?`, `has_role?(:admin)`), else none. */
function predicateRoles(term: string, rolesOf: RubyRolesOf): string[] {
  let t = term.trim()
  while (t.startsWith('(') && t.endsWith(')')) t = t.slice(1, -1).trim()
  if (/^(?:!|not\b)/.test(t)) return []
  // Exactly a `role` attribute / method (bare or on a receiver chain): `member.role == "owner"` / `role == :admin`.
  const cmp = /^(?:@?[A-Za-z_]\w*(?:&?\.\w+)*&?\.)?role\s*==\s*['":]*(\w+)['"]?$/.exec(t)
  if (cmp) return [...rolesOf(cmp[1]!)]
  const list =
    /^(?:%[iw][[(]([^\])]*)[\])]|\[([^\]]*)\])\.include\?\(\s*(?:@?[A-Za-z_]\w*(?:&?\.\w+)*&?\.)?role\s*\)$/.exec(
      t,
    )
  if (list) {
    const each = idents(list[1] ?? list[2] ?? '').map(w => rolesOf(w))
    return each.length && each.every(r => r.length) ? uniq(each.flat()) : []
  }
  const m = /^(?:(.*?)(?:&\.|\.))?(\w+)\?\s*(?:\(([^)]*)\))?$/.exec(t)
  if (!m || RECORD_RECEIVER_RE.test(m[1] ?? '')) return []
  if (/^has_(?:any_)?roles?$/.test(m[2]!)) return uniq(idents(m[3] ?? '').flatMap(rolesOf))
  return [...rolesOf(m[2]!)]
}
/**
 * Roles a boolean condition strictly requires: EVERY `||` / `or` disjunct must carry a privileged predicate in one of
 * its `&&` conjuncts (policy helper predicates are followed in `chain`; `visited` holds the helper names already on
 * the call stack, so mutually recursive helpers terminate as "no proof"). Otherwise none.
 */
function conditionRoles(
  cond: string,
  rolesOf: RubyRolesOf,
  chain: readonly RubyClass[],
  visited: ReadonlySet<string>,
): string[] {
  const roles: string[] = []
  for (const disj of cond.split(/\|\||\bor\b/)) {
    const conj = disj.split(/&&|\band\b/)
    const own = conj.flatMap(c => {
      const bare = /^\s*(\w+\?)\s*$/.exec(c)?.[1]
      if (bare && visited.has(bare)) return [] // cycle: a helper never proves its own role requirement
      const helper = bare ? findDef(chain, bare) : undefined
      return helper
        ? queryRoles(helper.def, rolesOf, chain, new Set([...visited, bare!]))
        : predicateRoles(c, rolesOf)
    })
    if (!own.length) return []
    roles.push(...own)
  }
  return uniq(roles)
}
const ASSIGN_RE = /(?<![=!<>])=(?![=~>])/
/** Roles a policy query method strictly requires (`return true if <cond>` statements + a final expression). */
function queryRoles(
  def: RubyDef,
  rolesOf: RubyRolesOf,
  chain: readonly RubyClass[],
  visited: ReadonlySet<string>,
): string[] {
  const conds: string[] = []
  def.body.forEach((s, k) => {
    const early = /^return\s+true\s+if\s+(.+)$/.exec(s)
    if (early) conds.push(early[1]!)
    else if (
      k === def.body.length - 1 &&
      !/^(?:if|unless|raise|case)\b/.test(s) &&
      !ASSIGN_RE.test(s)
    )
      conds.push(s.replace(/^return\s+/, ''))
    else conds.push('')
  })
  if (!conds.length || conds.some(c => !c)) return []
  const perCond = conds.map(c => conditionRoles(c, rolesOf, chain, visited))
  return perCond.every(r => r.length) ? uniq(perCond.flat()) : []
}
const DENY_HEAD_RE = /^(?:raise|head|render|redirect_to|return|fail)\b/
/**
 * Roles a (non-Pundit) filter body enforces: `<deny> unless <cond>`, `<deny> if !<cond>`, or `unless <cond>` + deny.
 * Undefined when the body holds no readable deny condition at all.
 */
function denyFilterRoles(body: readonly string[], rolesOf: RubyRolesOf): string[] | undefined {
  const roles: string[] = []
  let seen = false
  body.forEach((s, k) => {
    const unless = DENY_HEAD_RE.test(s) ? /\bunless\s+(.+)$/.exec(s) : null
    const ifNot = DENY_HEAD_RE.test(s) ? /\bif\s+(?:!|not\s+)(.+)$/.exec(s) : null
    const block = /^unless\s+(.+)$/.exec(s)
    const cond =
      unless?.[1] ??
      ifNot?.[1] ??
      (block && DENY_HEAD_RE.test(body[k + 1] ?? '') ? block[1] : undefined)
    if (cond) roles.push(...conditionRoles(cond, rolesOf, [], new Set()))
    seen ||= !!cond
  })
  return seen ? uniq(roles) : undefined
}
const AUTHORIZE_RE =
  /\bauthorize\b(?![!?])[ \t]*\(?[ \t]*([^,)\n]+?)[ \t]*(?:,[ \t]*:(\w+)\??[ \t]*)?(?:\)|,|$)/m
const SUPER_RE = /\bsuper\b\s*(?:\(\s*([^)]*?)\s*\)|\s+([A-Z][\w:]*))?/
interface Check {
  readonly roles: string[]
  readonly checked: boolean
  readonly text: string
}
interface EvalCtx {
  readonly idx: RubyIndex
  readonly rolesOf: RubyRolesOf
  readonly action: string
  readonly ctrlModel: string
}
/** Pundit model of an `authorize` argument (constant, `@ivar`, defaulted parameter), else undefined. */
function modelOf(
  expr: string,
  params: readonly string[],
  arg: string | undefined,
  ctx: EvalCtx,
): string | undefined {
  const e = expr.trim()
  if (/^(?:::)?[A-Z][\w:]*$/.test(e)) return e.split('::').pop()
  const ivar = /^@(\w+)$/.exec(e)
  if (ivar) return camelize(ivar[1]!)
  if (/^\w+$/.test(e) && params.includes(e))
    return arg ? modelOf(arg, [], undefined, ctx) : ctx.ctrlModel
  return /controller_name\b/.test(e) ? ctx.ctrlModel : undefined
}
/** Pundit verdict for `<Model>Policy#<query>`: roles strictly required, `checked` whenever a policy call is present. */
function policyCheck(model: string | undefined, query: string, ctx: EvalCtx): Check {
  const text = `authorize ${model ?? '?'} -> ${model ?? '?'}Policy#${query}?`
  const pols = model ? ctx.idx.resolve(`${model}Policy`, []) : []
  if (uniq(pols.map(p => p.name)).length !== 1) return { roles: [], checked: true, text }
  const chain = ctx.idx.chain(pols[0]!)
  const hit = findDef(chain, `${query}?`)
  return {
    roles: hit ? queryRoles(hit.def, ctx.rolesOf, chain, new Set([hit.def.name])) : [],
    checked: true,
    text,
  }
}
/**
 * Verdict of one method body run before / as the action (Pundit `authorize`, `super` delegation, role deny). Roles
 * come only from the parsed body; a `super` hop always resolves strictly further up `chain`, so it terminates.
 */
function bodyCheck(
  chain: readonly RubyClass[],
  hit: DefHit,
  arg: string | undefined,
  ctx: EvalCtx,
): Check {
  const body = hit.def.body.join('\n')
  const auth = AUTHORIZE_RE.exec(body)
  if (auth)
    return policyCheck(modelOf(auth[1]!, hit.def.params, arg, ctx), auth[2] ?? ctx.action, ctx)
  const sup = SUPER_RE.exec(body)
  if (sup) {
    const next = findDef(chain, hit.def.name, hit.at + 1)
    if (next) return bodyCheck(chain, next, sup[1] || sup[2] || arg, ctx)
  }
  const roles = denyFilterRoles(hit.def.body, ctx.rolesOf) ?? []
  return { roles, checked: roles.length > 0, text: `${hit.def.name}: ${roles.join('|')}` }
}
/** Effective `before_action` filters of `action` (ancestors first, `skip_before_action` applied). */
function effectiveFilters(
  chain: readonly RubyClass[],
  action: string,
): Array<{ name: string; f: RubyFilter }> {
  const applies = (f: RubyFilter): boolean =>
    (!f.only || f.only.includes(action)) && !(f.except ?? []).includes(action)
  let active: Array<{ name: string; f: RubyFilter }> = []
  for (const c of [...chain].reverse()) {
    for (const f of c.filters) {
      if (!applies(f)) continue
      if (f.skip) active = active.filter(a => !f.names.includes(a.name))
      else active.push(...f.names.map(name => ({ name, f })))
    }
  }
  return active
}
/** Role checks enforced on one routed controller action. */
function actionChecks(
  idx: RubyIndex,
  chain: readonly RubyClass[],
  cls: RubyClass,
  def: RubyDef,
  rolesOf: RubyRolesOf,
): Check[] {
  const ctrl = cls.name.replace(/^.*::/, '').replace(/Controller$/, '')
  const ctx: EvalCtx = {
    idx,
    rolesOf,
    action: def.name,
    ctrlModel: camelize(singularize(underscore(ctrl))),
  }
  const out: Check[] = []
  for (const { name, f } of effectiveFilters(chain, def.name)) {
    const hit = findDef(chain, name)
    // An unindexed filter body (gem / engine helper) proves no role: names alone are never evidence.
    const c = hit
      ? bodyCheck(chain, hit, undefined, ctx)
      : { roles: [], checked: false, text: f.text }
    // A conditional filter (`if:` / `unless:`) never proves a role requirement, but still marks a check.
    out.push(
      f.conditional ? { roles: [], checked: c.checked || c.roles.length > 0, text: f.text } : c,
    )
  }
  const own = AUTHORIZE_RE.exec(def.body.join('\n'))
  if (own) out.push(bodyCheck(chain, { def, at: chain.length }, undefined, ctx))
  return out
}

// ---- binding onto extractor handler units ---------------------------------------------------------------------
interface RubyGuardShape {
  readonly kind: string
  roles: string[]
  readonly line: number
  readonly text: string
}
/** Structural mirror of the extractor's handler unit (only the fields route binding reads / writes). */
export interface RubyUnitShape {
  readonly name: string
  readonly lang: string
  readonly file: string
  readonly start: number
  handlerLike: boolean
  routeHint?: string
  guards: RubyGuardShape[]
}
const controllerKey = (cls: string): string =>
  underscore(cls.replace(/::/g, '/')).replace(/_controller$/, '')
/**
 * Bind Rails route-table entries onto Ruby controller action units: the routed `METHOD /full/path` becomes the
 * unit's route hint. An action mounted on several routes (`PATCH` + `PUT`, nested + shallow) keeps the first route on
 * the unit and gets one appended clone per further route, so every bound route carries the same guards; inherited `before_action` role filters and Pundit policy roles become guards. A routed action
 * whose Pundit query is NOT strictly privileged gets an empty-role `policy_authorize` guard so it is never mistaken
 * for an unguarded sibling. Returns the units bound this way.
 */
export function applyRailsRouteTable<U extends RubyUnitShape>(
  units: U[],
  files: readonly RepoSourceFile[],
  rolesOf: RubyRolesOf,
): Set<U> {
  const bound = new Set<U>()
  const table = collectRailsRouteTable(files)
  if (!table.length) return bound
  const byKey = new Map<string, RailsRouteBinding[]>()
  for (const b of table) {
    const k = `${b.controller}#${b.action}`
    byKey.set(k, [...(byKey.get(k) ?? []), b])
  }
  const idx = new RubyIndex(files.filter(f => f.ext === '.rb' && !ROUTES_FILE_RE.test(f.rel)))
  const extra: U[] = []
  for (const u of units) {
    if (u.lang !== 'ruby') continue
    const cls = idx.classAt(u.file, u.start)
    if (!cls || !cls.name.endsWith('Controller')) continue
    const def = cls.defs.get(u.name) ?? [...cls.defs.values()].find(d => d.line === u.start)
    if (!def || def.isPrivate) continue
    const routes = byKey.get(`${controllerKey(cls.name)}#${def.name}`)
    if (!routes) continue
    u.routeHint = `${routes[0]!.method} ${routes[0]!.path}`
    u.handlerLike = true
    bound.add(u)
    const chain = idx.chain(cls)
    // This module is the single authority for routed Rails filters: drop the extractor's per-line guards on filter
    // declarations (it sees no inheritance / skip / condition) and re-derive them from the effective filter chain.
    const declared = new Set(
      chain.filter(c => c.file === u.file).flatMap(c => c.filters.map(f => f.line)),
    )
    u.guards = u.guards.filter(g => !declared.has(g.line))
    const checks = actionChecks(idx, chain, cls, def, rolesOf)
    const have = new Set(u.guards.flatMap(g => g.roles))
    let added = false
    for (const c of checks) {
      if (!c.roles.length || c.roles.every(r => have.has(r))) continue
      const kind = c.text.startsWith('authorize ') ? 'policy_authorize' : 'before_action'
      u.guards.push({ kind, roles: [...c.roles], line: def.line, text: c.text })
      c.roles.forEach(r => have.add(r))
      added = true
    }
    const marker = checks.find(c => c.checked)
    if (!added && marker && !u.guards.length)
      u.guards.push({ kind: 'policy_authorize', roles: [], line: def.line, text: marker.text })
    for (const r of routes.slice(1)) {
      const guards = u.guards.map(g => ({ ...g, roles: [...g.roles] }))
      extra.push({ ...u, routeHint: `${r.method} ${r.path}`, guards })
    }
  }
  units.push(...extra)
  extra.forEach(u => bound.add(u))
  return bound
}
