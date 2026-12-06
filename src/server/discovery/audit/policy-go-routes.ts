/**
 * Go route-group grammar for the policy model extractor (framework grammar only, no target-app identifiers).
 *
 * Resolves every Go route registration to a full `METHOD /joined/path` template plus the handler symbol it binds,
 * walking nested route groups across the common router shapes:
 *
 *   - Macaron-style `r.Group("/p", func(sub T) { ... }, mw...)` (middleware before or after the func literal);
 *   - chi `r.Route("/p", func(r chi.Router) { r.Use(mw); r.Get(...) })` (`Use` applies to later registrations);
 *   - Gin / Echo `g := r.Group("/p", mw...); g.GET(...)` (assigned group variables chain their parent prefix);
 *   - chi pathless `r.Group(func(r chi.Router) { r.Use(mw); ... })` and `r.With(mw...)` chains (`.Get`, `.Group`,
 *     `.Route`): middleware is bounded by the func-literal body / the chained call and never leaks to siblings.
 *
 * Local middleware aliases (`guard := mw.SomethingAdmin(cfg)`) resolve to their defining expression within the same
 * top-level function (package-level declarations are visible file-wide). Roles come from
 * the caller-supplied `rolesOf` (the extractor's role vocabulary), so authentication-only middleware yields none.
 */
import type { RepoSourceFile } from './data-access-obligations.ts'

/** One Go route registration with its joined path and the privileged roles its group / route middleware requires. */
export interface GoRouteBinding {
  readonly method: string
  readonly path: string
  readonly symbol: string
  readonly qualifier?: string
  readonly roles: readonly string[]
  readonly file: string
  readonly line: number
  readonly text: string
}
/** Privileged roles implied by a middleware expression: callee identifiers + the raw argument text. */
export type GoRolesOf = (calleeIdents: readonly string[], argText: string) => readonly string[]
/** True when one camelCase word names a non-privileged (lower) principal role of the caller's role ladder. */
export type GoLowerRole = (word: string) => boolean

type Span = readonly [number, number]
interface GroupNode {
  readonly idx: number
  readonly receiver: string
  readonly assigned?: string
  readonly body?: Span
  readonly param?: string
  readonly rel: string
  readonly roles: readonly string[]
}
interface Ctx {
  readonly prefix: string
  readonly roles: readonly string[]
}
interface UseCall {
  readonly idx: number
  readonly receiver: string
  readonly roles: readonly string[]
}

const GROUP_RE = /(?:\b(\w+)\s*:?=\s*)?(?:\b(\w+)|(\)))\s*\.\s*(?:Group|Route)\s*\(/g
const USE_RE = /\b(\w+)\s*\.\s*Use\s*\(/g
const ROUTE_RE =
  /(\w+|\))\s*\.\s*(Get|Post|Put|Patch|Delete|Head|Options|Any|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Handle|HandleFunc)\s*\(/g
const WITH_HEAD_RE = /(?:\b(\w+)\s*:?=\s*)?(?:\b(\w+)|(\)))\s*\.\s*With\s*$/
const ALIAS_RE = /\b(\w+)\s*(?::=|=(?!=))\s*([^\n;]+)/g
const IDENT_RE = /[A-Za-z_]\w*/g
const PARAM_SEG_RE = /^(?::|\*|\{|<)/

const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]
const idents = (s: string): string[] => s.match(IDENT_RE) ?? []
const joinPath = (...parts: readonly string[]): string =>
  `/${parts
    .flatMap(p => p.split('/'))
    .filter(Boolean)
    .join('/')}`

/** Blank out string interiors and comments (same length, newlines kept) so brackets / calls are structural. */
export function maskGoSource(text: string): string {
  const out = [...text]
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!
    if (ch === '/' && text[i + 1] === '/') {
      for (; i < text.length && text[i] !== '\n'; i += 1) out[i] = ' '
    } else if (ch === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2)
      const stop = end < 0 ? text.length : end + 2
      for (; i < stop; i += 1) if (text[i] !== '\n') out[i] = ' '
      i -= 1
    } else if (ch === '"' || ch === '`' || ch === "'") {
      for (i += 1; i < text.length && text[i] !== ch; i += 1) {
        if (ch !== '`' && text[i] === '\\') out[i++] = ' '
        if (ch !== '`' && text[i] === '\n') break
        if (text[i] !== '\n') out[i] = ' '
      }
    }
  }
  return out.join('')
}

/** Index of the bracket matching the opener at `open` in masked source (or the text end when unbalanced). */
export function matchClose(masked: string, open: number): number {
  let depth = 0
  for (let i = open; i < masked.length; i += 1) {
    const ch = masked[i]
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') {
      depth -= 1
      if (depth === 0) return i
    }
  }
  return masked.length
}

/** Index of the bracket opening the closer at `close` in masked source (or -1 when unbalanced). */
function matchOpen(masked: string, close: number): number {
  let depth = 0
  for (let i = close; i >= 0; i -= 1) {
    const ch = masked[i]
    if (ch === ')' || ch === ']' || ch === '}') depth += 1
    else if (ch === '(' || ch === '[' || ch === '{') {
      depth -= 1
      if (depth === 0) return i
    }
  }
  return -1
}

/** Top-level comma-separated argument spans between `open` (exclusive) and `close` (exclusive). */
function splitArgs(masked: string, open: number, close: number): Span[] {
  const spans: Span[] = []
  let depth = 0
  let start = open + 1
  for (let i = open + 1; i < close; i += 1) {
    const ch = masked[i]
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1
    else if (ch === ',' && depth === 0) {
      spans.push([start, i])
      start = i + 1
    }
  }
  if (masked.slice(start, close).trim()) spans.push([start, close])
  return spans
}

/** Value of a Go string literal argument, or undefined when the argument is not a literal. */
function literalOf(text: string, [s, e]: Span): string | undefined {
  const t = text.slice(s, e).trim()
  return (t.startsWith('"') && t.endsWith('"')) || (t.startsWith('`') && t.endsWith('`'))
    ? t.slice(1, -1)
    : undefined
}

/** Body span + first parameter name of a `func(p T) { ... }` literal argument. */
function funcLiteral(masked: string, [s, e]: Span): { body: Span; param?: string } | undefined {
  const t = masked.slice(s, e)
  const lead = t.length - t.trimStart().length
  if (!t.trimStart().startsWith('func')) return undefined
  const paren = masked.indexOf('(', s + lead)
  if (paren < 0 || paren >= e) return undefined
  const pClose = matchClose(masked, paren)
  const brace = masked.indexOf('{', pClose)
  if (brace < 0 || brace >= e) return undefined
  const param = idents(masked.slice(paren + 1, pClose))[0]
  return { body: [brace, matchClose(masked, brace)], ...(param ? { param } : {}) }
}

/** Callee identifiers outside any parentheses of an expression (`mw.Foo(cfg)` -> `mw`, `Foo`). */
function calleeIdents(expr: string): string[] {
  let depth = 0
  let outer = ''
  for (const ch of expr) {
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1
    outer += depth === 0 && ch !== ')' && ch !== ']' && ch !== '}' ? ch : ' '
  }
  return idents(outer)
}

/** camelCase / PascalCase words of an identifier (`reqOrgAdminOrTeamAdmin` -> req Org Admin Or Team Admin). */
const camelWords = (id: string): string[] => id.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+/g) ?? []
/**
 * Disjunctive compound middleware (`OrgAdminFolderAdminOrTeamAdmin`, `AdminOrEditorAndFeatureEnabled`) that admits a
 * lower or resource-scoped principal: never an unconditional org-wide role premise (0-FP direction). Structural split
 * on the `Or` word; roles come only from the caller's vocabulary (`rolesOf` / `lowerRole`, no local word list). Any
 * word naming a lower ladder role (`Editor`, `Viewer`, `Member`) or two or more distinctly scoped privileged role
 * segments across the disjuncts (`OrgAdmin` / `FolderAdmin` / `TeamAdmin`) disqualifies the name. A non-principal
 * feature gate disjunct (`AdminOrFeatureEnabled`, CVE-2022-21713) keeps the single privileged role premise.
 */
function admitsLowerDisjunct(id: string, rolesOf: GoRolesOf, lowerRole: GoLowerRole): boolean {
  const words = camelWords(id)
  const disjuncts: string[][] = [[]]
  words.forEach((w, i) => {
    if (w === 'Or' && i > 0 && i < words.length - 1) disjuncts.push([])
    else disjuncts[disjuncts.length - 1]!.push(w)
  })
  if (disjuncts.length < 2) return false
  if (words.some(lowerRole)) return true
  const privileged = (name: string): boolean => rolesOf([name], '').length > 0
  const segments = new Set<string>()
  for (const d of disjuncts) {
    let acc = ''
    for (const w of d) {
      acc += w
      if (!privileged(w)) continue
      segments.add(acc)
      acc = ''
    }
  }
  return segments.size >= 2
}

/** Roles of one middleware expression, following local alias assignments (cycle-safe). */
function exprRoles(
  rawExpr: string,
  aliases: ReadonlyMap<string, string>,
  rolesOf: GoRolesOf,
  lowerRole: GoLowerRole,
  seen: Set<string>,
  grants: GoGrantIndex = new Map(),
): string[] {
  const expr = rawExpr.replace(IDENT_RE, id =>
    admitsLowerDisjunct(id, rolesOf, lowerRole) ? ' '.repeat(id.length) : id,
  )
  const callee = calleeIdents(expr)
  const open = expr.indexOf('(')
  const own = [
    ...rolesOf(callee, open >= 0 ? expr.slice(open) : ''),
    ...evaluatorRoles(expr, grants, rolesOf),
  ]
  for (const id of idents(expr)) {
    const def = aliases.get(id)
    if (def === undefined || seen.has(id)) continue
    seen.add(id)
    own.push(...exprRoles(def, aliases, rolesOf, lowerRole, seen, grants))
  }
  return uniq(own)
}

// ---- RBAC permission evaluators (`ac.EvalPermission(action)` resolved through `RoleRegistration` grant tables) ----

/** Permission action key -> least-privileged ladder role granted it; `''` when a lower / unrecognized principal holds it. */
type GoGrantIndex = ReadonlyMap<string, string>
const REGISTRATION_RE = /\bRoleRegistration\s*\{/g
const GRANT_LIST_RE = /\bGrants\s*:\s*\[\]\s*string\s*\{/
const ACTION_FIELD_RE = /\bAction\s*:\s*(?:([\w.]+)|"([^"\n]*)")/g
const EVALUATOR_RE = /\bEvalPermission\s*\(/g
/** Action key of an action expression: the last identifier (`ac.ActionOrgUsersAdd`) or a string literal's value. */
const actionKey = (expr: string): string | undefined => {
  const t = expr.trim()
  return /^"[^"]*"$/.test(t) ? t.slice(1, -1) : /^[\w.]+$/.test(t) ? idents(t).pop() : undefined
}
/** The less privileged of two ladder roles (`''` = open wins); ranking comes from the caller's `rolesOf` vocabulary. */
const leastPrivileged = (a: string | undefined, b: string, rolesOf: GoRolesOf): string =>
  a === undefined ? b : a === '' || b === '' ? '' : (rolesOf([], `${a} ${b}`).at(-1) ?? '')

/**
 * Grant tables of `RoleRegistration{ Role: {..., Permissions: [{Action: X}]}, Grants: []string{...} }` literals across Go
 * files: every action maps to the least privileged role any registration grants it. A grant naming a lower ladder role
 * (`org.RoleViewer`) or no recognizable privileged role opens the action (`''`, fail-closed); unregistered actions are absent.
 */
function collectGoPermissionGrants(
  files: readonly RepoSourceFile[],
  rolesOf: GoRolesOf,
  lowerRole: GoLowerRole,
): Map<string, string> {
  const out = new Map<string, string>()
  for (const f of files) {
    if (f.ext !== '.go' || !f.text.includes('RoleRegistration')) continue
    const masked = maskGoSource(f.text)
    for (const m of masked.matchAll(REGISTRATION_RE)) {
      const open = m.index + m[0].length - 1
      const close = matchClose(masked, open)
      const g = GRANT_LIST_RE.exec(masked.slice(open, close))
      if (!g) continue
      const gOpen = open + g.index + g[0].length - 1
      let granted: string | undefined
      for (const span of splitArgs(masked, gOpen, matchClose(masked, gOpen))) {
        const ids = idents(f.text.slice(span[0], span[1]))
        const roles = ids.some(id => camelWords(id).some(lowerRole)) ? [] : rolesOf(ids, '')
        granted = leastPrivileged(granted, roles.at(-1) ?? '', rolesOf)
      }
      if (granted === undefined) continue
      for (const a of f.text.slice(open, close).matchAll(ACTION_FIELD_RE)) {
        const key = a[2] ?? idents(a[1]!).pop()
        if (key) out.set(key, leastPrivileged(out.get(key), granted, rolesOf))
      }
    }
  }
  return out
}

/**
 * Roles of the scope-less `EvalPermission(action)` evaluators in a middleware expression. Fail-closed: any evaluator with
 * a scope argument (resource-scoped principals such as a team admin may hold it), an unregistered action, or an open grant
 * yields none; otherwise the least privileged granted role across them (a lower bound for both `EvalAny` and `EvalAll`).
 */
function evaluatorRoles(expr: string, grants: GoGrantIndex, rolesOf: GoRolesOf): string[] {
  let role: string | undefined
  for (const m of expr.matchAll(EVALUATOR_RE)) {
    const open = m.index + m[0].length - 1
    const args = splitArgs(expr, open, matchClose(expr, open))
    const key = args.length === 1 ? actionKey(expr.slice(args[0]![0], args[0]![1])) : undefined
    role = leastPrivileged(role, (key !== undefined ? grants.get(key) : undefined) ?? '', rolesOf)
  }
  return role ? [role] : []
}

const lineAt = (text: string, idx: number): number => text.slice(0, idx).split('\n').length

/** chi `recv.With(mw...)[.With(...)]` chain whose last call closes at `close`: base receiver, assignment, middleware. */
interface WithChain {
  readonly receiver: string
  readonly assigned?: string
  readonly mw: readonly Span[]
}
function withChainAt(masked: string, close: number): WithChain | undefined {
  const mw: Span[] = []
  for (let end = close; ;) {
    const open = matchOpen(masked, end)
    if (open < 0) return undefined
    mw.push(...splitArgs(masked, open, end))
    const lineStart = masked.lastIndexOf('\n', open) + 1
    const head = WITH_HEAD_RE.exec(masked.slice(lineStart, open))
    if (!head) return undefined
    if (head[2]) return { receiver: head[2], ...(head[1] ? { assigned: head[1] } : {}), mw }
    end = lineStart + head.index + head[0].lastIndexOf(')')
  }
}

/** Spans of top-level `func` declarations (signature start .. body close) in masked source. */
function topFuncSpans(masked: string): Span[] {
  const spans: Span[] = []
  for (const m of masked.matchAll(/(?:^|\n)func\b/g)) {
    const start = m.index + (m[0].startsWith('\n') ? 1 : 0)
    let depth = 0
    for (let i = start + 4; i < masked.length; i += 1) {
      const ch = masked[i]
      if (ch === '(' || ch === '[') depth += 1
      else if (ch === ')' || ch === ']') depth -= 1
      else if (ch === '{' && depth === 0) {
        spans.push([start, matchClose(masked, i)])
        break
      } else if (ch === '\n' && depth === 0) break
    }
  }
  return spans
}

/** Walk one Go file into route bindings. */
function fileRoutes(
  f: RepoSourceFile,
  rolesOf: GoRolesOf,
  lowerRole: GoLowerRole,
  grants: GoGrantIndex,
): GoRouteBinding[] {
  const { text } = f
  const masked = maskGoSource(text)
  const funcs = topFuncSpans(masked)
  /** Start of the top-level func declaration enclosing `idx`, or -1 at package level. */
  const funcScopeAt = (idx: number): number =>
    funcs.find(([s, e]) => s <= idx && idx <= e)?.[0] ?? -1
  /** Alias definitions keyed by enclosing top-level func (-1 = package level, visible file-wide). */
  const aliasScopes = new Map<number, Map<string, string>>()
  for (const m of masked.matchAll(ALIAS_RE)) {
    const rhs = m[2]!.trim()
    if (/\.\s*(?:Group|Route)\s*\(/.test(rhs) || rhs.startsWith('func')) continue
    const scope = funcScopeAt(m.index)
    const defs = aliasScopes.get(scope) ?? new Map<string, string>()
    aliasScopes.set(scope, defs)
    defs.set(m[1]!, text.slice(m.index + m[0].length - m[2]!.length, m.index + m[0].length).trim())
  }
  const aliasesAt = (idx: number): Map<string, string> => {
    const scope = funcScopeAt(idx)
    return new Map([
      ...(aliasScopes.get(-1) ?? []),
      ...(scope < 0 ? [] : (aliasScopes.get(scope) ?? [])),
    ])
  }
  const roles = (s: Span): string[] =>
    exprRoles(text.slice(s[0], s[1]), aliasesAt(s[0]), rolesOf, lowerRole, new Set(), grants)
  const topFuncAt = (idx: number): number => masked.lastIndexOf('\nfunc ', idx)
  const uses: UseCall[] = []
  for (const m of masked.matchAll(USE_RE)) {
    const open = m.index + m[0].length - 1
    uses.push({
      idx: m.index,
      receiver: m[1]!,
      roles: splitArgs(masked, open, matchClose(masked, open)).flatMap(roles),
    })
  }
  const groups: Array<GroupNode & { ctx: Ctx }> = []
  /** Prefix + roles in force for a call on `receiver` at `idx` (assigned group var, enclosing group body, `Use`). */
  const ctxAt = (idx: number, receiver: string): Ctx => {
    const viaVar = groups
      .filter(g => g.assigned === receiver && g.idx < idx && topFuncAt(g.idx) === topFuncAt(idx))
      .pop()
    const body = groups.filter(g => g.body && g.body[0] < idx && idx < g.body[1]).pop()
    const base = viaVar?.ctx ?? body?.ctx ?? { prefix: '', roles: [] }
    const from = viaVar?.idx ?? body?.body?.[0] ?? topFuncAt(idx)
    const scopeBody = (u: UseCall): boolean =>
      groups.filter(g => g.body && g.body[0] < u.idx && u.idx < g.body[1]).pop() === body
    const used = uses.filter(
      u =>
        u.receiver === receiver &&
        from < u.idx &&
        u.idx < idx &&
        topFuncAt(u.idx) === topFuncAt(idx) &&
        scopeBody(u),
    )
    return { prefix: base.prefix, roles: uniq([...base.roles, ...used.flatMap(u => u.roles)]) }
  }
  for (const m of masked.matchAll(GROUP_RE)) {
    const open = m.index + m[0].length - 1
    const args = splitArgs(masked, open, matchClose(masked, open))
    const chain = m[3] ? withChainAt(masked, m.index) : undefined
    const receiver = m[2] ?? chain?.receiver
    const assigned = m[1] ?? chain?.assigned
    if (!receiver) continue
    const lit0 = args[0] ? literalOf(text, args[0]) : undefined
    let fn: ReturnType<typeof funcLiteral>
    const mw: string[] = [...(chain?.mw ?? []).flatMap(roles)]
    for (const a of lit0 === undefined ? args : args.slice(1)) {
      const lit = funcLiteral(masked, a)
      if (lit) fn = lit
      else if (a !== args[0] || lit0 !== undefined) mw.push(...roles(a))
    }
    // A pathless group (chi `Group(func ...)`, or a non-literal prefix) still bounds its `Use` calls to its body;
    // an assigned one (`adm := r.With(mw).Group(nil)`) still chains its middleware onto later `adm.*` routes.
    if (lit0 === undefined && !fn && !assigned) continue
    const rel = lit0 ?? ''
    const parent = ctxAt(m.index, receiver)
    const node: GroupNode = {
      idx: m.index,
      receiver,
      rel,
      roles: mw,
      ...(assigned ? { assigned } : {}),
      ...(fn ? { body: fn.body, ...(fn.param ? { param: fn.param } : {}) } : {}),
    }
    groups.push({
      ...node,
      ctx: { prefix: joinPath(parent.prefix, rel), roles: uniq([...parent.roles, ...mw]) },
    })
  }
  const out: GoRouteBinding[] = []
  for (const m of masked.matchAll(ROUTE_RE)) {
    const open = m.index + m[0].length - 1
    const args = splitArgs(masked, open, matchClose(masked, open))
    const path = args[0] ? literalOf(text, args[0]) : undefined
    const last = args[args.length - 1]
    if (
      path === undefined ||
      (path && !path.startsWith('/')) ||
      args.length < 2 ||
      !last ||
      funcLiteral(masked, last)
    )
      continue
    const hIds = idents(text.slice(last[0], last[1]))
    const symbol = hIds[hIds.length - 1]
    if (!symbol) continue
    const hText = text.slice(last[0], last[1])
    const before = hText.slice(0, hText.lastIndexOf(symbol)).trimEnd()
    const qualifier = before.endsWith('.') ? idents(before).pop() : undefined
    const chain = m[1] === ')' ? withChainAt(masked, m.index) : undefined
    const chained =
      m[1] !== ')' ? [] : (chain?.mw ?? [[masked.lastIndexOf('\n', m.index) + 1, m.index] as Span])
    const ctx = ctxAt(m.index, m[1] === ')' ? (chain?.receiver ?? '') : m[1]!)
    const own = [...chained, ...args.slice(1, -1)].flatMap(roles)
    const verb = m[2]!.toUpperCase()
    out.push({
      method: verb === 'HANDLE' || verb === 'HANDLEFUNC' ? 'ANY' : verb,
      path: joinPath(ctx.prefix, path),
      symbol,
      ...(qualifier ? { qualifier } : {}),
      roles: uniq([...ctx.roles, ...own]),
      file: f.rel,
      line: lineAt(text, m.index),
      text: text.slice(m.index, matchClose(masked, open) + 1).trim(),
    })
  }
  return out
}

/** Route table over every `.go` file in the index. */
export function collectGoRouteTable(
  files: readonly RepoSourceFile[],
  rolesOf: GoRolesOf,
  lowerRole: GoLowerRole,
): GoRouteBinding[] {
  const grants = collectGoPermissionGrants(files, rolesOf, lowerRole)
  return files
    .filter(
      f =>
        f.ext === '.go' &&
        /\.\s*(?:Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE|Handle\w*|Any)\s*\(/.test(
          f.text,
        ),
    )
    .flatMap(f => fileRoutes(f, rolesOf, lowerRole, grants))
}

// ---- binding onto extractor handler units ---------------------------------------------------------------------

interface GoGuardShape {
  readonly kind: string
  roles: string[]
  readonly line: number
  readonly text: string
}
/** Structural mirror of the extractor's handler unit (only the fields route binding reads / writes). */
export interface GoUnitShape {
  readonly name: string
  readonly lang: string
  readonly file: string
  readonly start: number
  handlerLike: boolean
  routeHint?: string
  guards: GoGuardShape[]
}

const RECV_VAR_RE = /^\s*func\s*\(\s*(\w+)\s/
const dirName = (rel: string): string => rel.split('/').slice(-2, -1)[0] ?? ''

/**
 * Bind Go route-table entries onto handler units: the full `METHOD /path` becomes the unit's route hint and the
 * group / route middleware roles (when EVERY registration of the handler requires them) become a `middleware` guard.
 * A symbol binds to the unit whose receiver variable / package matches the handler qualifier, else to the only Go
 * unit of that name; ambiguous symbols never bind. Returns the units bound this way.
 */
export function applyGoRouteTable<U extends GoUnitShape>(
  units: readonly U[],
  files: readonly RepoSourceFile[],
  rolesOf: GoRolesOf,
  lowerRole: GoLowerRole,
): Set<U> {
  const bound = new Set<U>()
  const table = collectGoRouteTable(files, rolesOf, lowerRole)
  if (!table.length) return bound
  const textOf = new Map(files.map(f => [f.rel, f.text.split('\n')]))
  const byName = new Map<string, U[]>()
  for (const u of units) if (u.lang === 'go') byName.set(u.name, [...(byName.get(u.name) ?? []), u])
  const regs = new Map<U, GoRouteBinding[]>()
  for (const b of table) {
    const cands = byName.get(b.symbol) ?? []
    const recvOf = (u: U): string | undefined =>
      RECV_VAR_RE.exec(textOf.get(u.file)?.[u.start - 1] ?? '')?.[1]
    const qualified = b.qualifier
      ? cands.filter(u => recvOf(u) === b.qualifier || dirName(u.file) === b.qualifier)
      : []
    const pick = qualified.length ? qualified : cands
    if (pick.length !== 1) continue
    regs.set(pick[0]!, [...(regs.get(pick[0]!) ?? []), b])
  }
  for (const [u, bs] of regs) {
    const first = bs[0]!
    u.routeHint = `${first.method} ${first.path}`
    u.handlerLike = true
    bound.add(u)
    const roles = first.roles.filter(r => bs.every(b => b.roles.includes(r)))
    if (roles.length)
      u.guards.push({
        kind: 'middleware',
        roles: [...roles],
        line: u.start,
        text: first.text.slice(0, 160),
      })
  }
  return bound
}

const pathOf = (hint: string | undefined): string => hint?.split(' ')[1] ?? ''
const methodOf = (hint: string | undefined): string => hint?.split(' ')[0] ?? ''
/** Route collection stem: the path with trailing parameter segments dropped (`/a/:id/members/:uid` -> `/a/:id/members`). */
const stemOf = (path: string): string => {
  const segs = path.split('/').filter(Boolean)
  while (segs.length && PARAM_SEG_RE.test(segs[segs.length - 1]!)) segs.pop()
  return `/${segs.join('/')}`
}

/**
 * Unguarded Go read handlers (route-table bound `GET`) whose route collection stem is shared ONLY by role-guarded
 * mutation siblings in the same handler group: at least two of them, one registered on the read's exact path (the
 * collection write). Any unguarded mutation or other read on the stem disqualifies it; a bare collection list next
 * to a guarded item delete (`GET /x` vs `DELETE /x/{id}`) never qualifies.
 */
export function goRouteSiblingReads<U extends GoUnitShape>(
  group: readonly U[],
  guarded: readonly U[],
  bound: ReadonlySet<U>,
): Set<U> {
  const out = new Set<U>()
  for (const c of group) {
    if (!bound.has(c) || c.guards.length || methodOf(c.routeHint) !== 'GET') continue
    const stem = stemOf(pathOf(c.routeHint))
    const sibs = group.filter(u => u !== c && bound.has(u) && stemOf(pathOf(u.routeHint)) === stem)
    const allGuardedMutations = sibs.every(
      u => guarded.includes(u) && methodOf(u.routeHint) !== 'GET',
    )
    const samePathMutation = sibs.some(u => pathOf(u.routeHint) === pathOf(c.routeHint))
    if (sibs.length >= 2 && allGuardedMutations && samePathMutation) out.add(c)
  }
  return out
}
