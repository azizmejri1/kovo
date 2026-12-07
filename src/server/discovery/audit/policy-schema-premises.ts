/**
 * Schema-level role premises and operation-key grammar for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 *   - operation keys: ONE formatter per multiplexed transport key
 *     (GraphQL resolver decorators and SDL fields share `gqlOperationHint`; Next.js Server Action export names and Phase-0
 *     action ids share `serverActionOperationHint`), so a code-first resolver and its SDL field bind the same `operationKey`;
 *   - `schema_role_annotation` premises from GraphQL SDL directives (`@auth(requires: ADMIN)`, `@hasRole(role: OWNER)`) and
 *     OpenAPI operation role extensions / privileged OAuth scopes (JSON, YAML, or `@openapi` JSDoc blocks);
 *   - boolean privilege flag guards (`if (!req.accountability?.admin) throw ..`, `if not user.is_staff: raise ..`);
 *   - NestJS declarative access policies with static `requiredPermissionFlags` (`policy-nest-permission-flags.ts`).
 *
 * Grammar only: role vocabulary is injected by the extractor (`SchemaRoleTools`), never matched here. 0-FP direction: an
 * annotation that also admits a non-privileged role, an OR'd security requirement without a privileged scope, an ownership
 * rule (`allow: owner`), or a boolean flag read that is not a negated deny condition yields nothing.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { mintOperationKey } from '../../protocol/operation-key.ts'
import type { DataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../../static-workspace-snapshot.ts'
import { orderRepoWalkEntries } from './data-access-obligations.ts'
import { deniesOnMatch, indentOf } from './policy-callee-guards.ts'
import type { GuardVerdictIndex } from './guard-body-liveness.ts'
import { extractNestPermissionFlagHits } from './policy-nest-permission-flags.ts'
import { pairServerActionHolders } from './policy-source-walk.ts'

// ---- operation keys (one formatter per multiplexed transport) ------------------------------------------------------

/**
 * `POST /graphql#gql:<kind>:<field>`: shared by resolver decorators and SDL fields. The transport path is the universal GraphQL
 * default, never inferred from file names; the host matcher binds the `#gql:` operation id on any GraphQL transport endpoint.
 */
const gqlOperationHint = (kind: string, field: string): string =>
  `POST /graphql#gql:${kind.toLowerCase()}:${field}`
/**
 * C25: canonical `OperationKey` of a route-shaped role-premise operation hint (`METHOD /path[#opId]`, minted with the
 * identity path normalizer so REST keys stay byte-identical); a non-route hint (`delete team (deleteTeam)`) stays verbatim.
 */
export function canonicalRoleOperationKey(hint: string): string {
  const m = /^([A-Za-z]+)\s+(\/\S*)$/.exec(hint.trim())
  return m ? mintOperationKey({ method: m[1]!, endpoint: m[2]! }) : hint.trim()
}
/** Operation key of a NestJS `@Query(..)` / `@Mutation(..)` decorator: explicit `name:` / leading string, else the method name. */
export function nestGqlOperationHint(kind: string, decoArgs: string, method: string): string {
  const opName =
    /\bname\s*:\s*['"]([A-Za-z_]\w*)['"]/.exec(decoArgs)?.[1] ??
    /^\s*['"]([A-Za-z_]\w*)['"]/.exec(decoArgs)?.[1] ??
    method
  return gqlOperationHint(kind, opName)
}

export interface NextServerActionBinding {
  readonly actionId: string
  readonly exportName?: string
  readonly actionName?: string
  readonly pagePath?: string
  readonly pageRoute?: string
  readonly origin?: string
}
export interface ResolvedServerAction {
  readonly actionId: string
  readonly pageRoute: string
}
/** `POST <pageRoute>#next-action:<id>`: the one key shape for a paired Server Action (ids are case-insensitive hex). */
export const serverActionOperationHint = (a: ResolvedServerAction): string =>
  `POST ${a.pageRoute}#next-action:${a.actionId.toLowerCase()}`
const SERVER_ACTION_ID_BAD_RE = /[\s\r\n\0]/
function normServerActionPage(a: Pick<NextServerActionBinding, 'pagePath' | 'pageRoute'>): string {
  const raw = (a.pagePath ?? a.pageRoute ?? '/').trim()
  if (!raw) return '/'
  const clean = (raw.startsWith('/') ? raw : `/${raw}`).split(/[?#]/, 1)[0]!.replace(/\/{2,}/g, '/')
  return clean.length > 1 && clean.endsWith('/') ? clean.slice(0, -1) : clean || '/'
}
/** Export-name key: case-insensitive, surrounding whitespace ignored (one rule for source exports and Phase-0 names). */
export const serverActionNameKey = (name: string): string => name.trim().toLowerCase()
/**
 * Phase-0 Server Actions keyed by export name; a concrete page route wins over the `/` fallback for the SAME action id.
 * Fail closed (BH21-01): an export name shared by two distinct action ids is ambiguous and never binds by name alone.
 */
export function buildServerActionMap(
  actions: readonly NextServerActionBinding[] | undefined,
): Map<string, ResolvedServerAction> {
  const byName = new Map<string, ResolvedServerAction>()
  const ambiguous = new Set<string>()
  for (const a of actions ?? []) {
    const actionId = typeof a.actionId === 'string' ? a.actionId.trim() : ''
    const rawName = serverActionNameKey(a.exportName ?? a.actionName ?? '')
    if (!actionId || SERVER_ACTION_ID_BAD_RE.test(actionId) || !rawName) continue
    const pageRoute = normServerActionPage(a)
    const prev = byName.get(rawName)
    if (prev && prev.actionId.toLowerCase() !== actionId.toLowerCase()) ambiguous.add(rawName)
    else if (!prev || (prev.pageRoute === '/' && pageRoute !== '/'))
      byName.set(rawName, { actionId, pageRoute })
  }
  for (const name of ambiguous) byName.delete(name)
  return byName
}
/** A `'use server'` declaration (or a lead on one): export name plus its declaration site. */
interface ServerActionHolder {
  readonly name: string
  readonly file: string
  readonly start: number
}
/**
 * Export-name keys declared by more than one `'use server'` unit (or lead file): a name-only Phase-0 binding cannot tell
 * which declaration an action id belongs to, so every holder of such a name stays unbound (BH21-01, fail closed).
 */
function collidingServerActionNames(holders: readonly ServerActionHolder[]): ReadonlySet<string> {
  const sites = new Map<string, Set<string>>()
  for (const h of holders) {
    const key = serverActionNameKey(h.name)
    sites.set(key, (sites.get(key) ?? new Set()).add(`${h.file}:${h.start}`))
  }
  return new Set([...sites].filter(([, s]) => s.size > 1).map(([k]) => k))
}
/**
 * Name-only Server Action binder over the declarations in scope: the unique Phase-0 action for an export name, `null` when
 * the name is ambiguous (declared at more than one site, or shared by distinct action ids), `undefined` when unknown.
 */
export function serverActionNameBinder(
  actions: readonly NextServerActionBinding[] | undefined,
  holders: readonly ServerActionHolder[],
): (name: string, file?: string) => ResolvedServerAction | null | undefined {
  const byName = buildServerActionMap(actions)
  const shared = collidingServerActionNames(holders)
  const paired = new Map<string, ReadonlyMap<string, ResolvedServerAction>>()
  return (name, file) => {
    const key = serverActionNameKey(name)
    if (!shared.has(key)) return byName.get(key)
    // C26: a colliding name binds only through a unique (pageRoute, action dir) bijection (`pairServerActionHolders`).
    let pairs = paired.get(key)
    if (!pairs) paired.set(key, (pairs = pairCollidingServerActions(key, actions, holders)))
    return (file === undefined ? undefined : pairs.get(file)) ?? null
  }
}
/** Holder file -> Phase-0 action of one colliding export name, when the route pairing is a unique bijection. */
function pairCollidingServerActions(
  key: string,
  actions: readonly NextServerActionBinding[] | undefined,
  holders: readonly ServerActionHolder[],
): Map<string, ResolvedServerAction> {
  const pages = new Map<string, string[]>()
  for (const a of actions ?? []) {
    const id = typeof a.actionId === 'string' ? a.actionId.trim() : ''
    if (!id || SERVER_ACTION_ID_BAD_RE.test(id)) continue
    if (serverActionNameKey(a.exportName ?? a.actionName ?? '') !== key) continue
    pages.set(id.toLowerCase(), [...(pages.get(id.toLowerCase()) ?? []), normServerActionPage(a)])
  }
  const files = holders.filter(h => serverActionNameKey(h.name) === key).map(h => h.file)
  const ids = [...pages].map(([id, ps]) => ({ id, pages: ps }))
  const pick = (id: string): string => pages.get(id)!.find(p => p !== '/') ?? '/'
  const pairs = pairServerActionHolders(files, ids)
  return new Map([...pairs].map(([f, id]) => [f, { actionId: id, pageRoute: pick(id) }]))
}
interface ServerActionLeadLike {
  readonly file?: string
  readonly line?: number
  readonly enclosingSymbol: string
  readonly routeHint?: string
  readonly nextActionId?: string
  readonly operationHint: string
  readonly rolePremise: { readonly operationHint: string }
}
/** Bind Phase-0 discovered Next.js Server Actions (`POST <pageRoute>#next-action:<id>`) onto pre-extracted `'use server'` leads. */
export function bindServerActionsToPolicyLeads<L extends ServerActionLeadLike>(
  leads: readonly L[],
  actions: readonly NextServerActionBinding[] | undefined,
): readonly L[] {
  if (!actions?.length || leads.length === 0) return leads
  const actionFor = serverActionNameBinder(
    actions,
    leads.map(l => ({ name: l.enclosingSymbol, file: l.file ?? '', start: l.line ?? 0 })),
  )
  return leads.map(lead => {
    if (lead.nextActionId || lead.routeHint?.includes('#next-action:')) return lead
    const hit = actionFor(lead.enclosingSymbol, lead.file)
    if (!hit || (lead.routeHint && lead.routeHint.trim().startsWith('/'))) return lead
    const routeHint = serverActionOperationHint(hit)
    return {
      ...lead,
      routeHint,
      operationHint: routeHint,
      nextActionId: hit.actionId,
      rolePremise: { ...lead.rolePremise, operationHint: routeHint },
    }
  })
}

// ---- schema role annotations: GraphQL SDL directives + OpenAPI role extensions ------------------------------------

/** Role vocabulary injected by the extractor (`rankRoles` orders most privileged first). */
export interface SchemaRoleTools {
  readonly rolesInArgs: (text: string) => string[]
  readonly rolesInName: (name: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
  readonly rankRoles: (roles: readonly string[]) => string[]
}
export interface SchemaRolePremise {
  readonly kind: 'schema_role_annotation'
  readonly resource: string
  readonly operationHint: string
  readonly requiredRoles: readonly string[]
  readonly file: string
  readonly line: number
  readonly evidenceSummary: string
}
interface SchemaFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}

/** Value tokens of an annotation value (keys and literals dropped; `Role.ADMIN` -> `ADMIN`). */
const valueTokens = (v: string): string[] =>
  v
    .replace(/[A-Za-z_][\w-]*\s*:(?![:\w])/g, ' ')
    .split(/[^\w.]+/)
    .map(t => t.split('.').pop() ?? '')
    .filter(t => t && !/^(?:true|false|null)$/i.test(t))
/** Comma-separated items at bracket depth 0 (quotes respected). */
function topLevelItems(s: string): string[] {
  const out: string[] = []
  let depth = 0,
    quote = '',
    cur = ''
  for (const ch of s) {
    if (quote) {
      if (ch === quote) quote = ''
    } else if (ch === '"' || ch === "'") quote = ch
    else if ('([{'.includes(ch)) depth += 1
    else if (')]}'.includes(ch)) depth -= 1
    else if (ch === ',' && depth === 0) {
      out.push(cur)
      cur = ''
      continue
    }
    cur += ch
  }
  return [...out, cur].filter(x => x.trim())
}
/**
 * Access-restricting directive argument keys (GraphQL arguments are always named): graphql-tools `requires:`, `@hasRole(role:)` /
 * `roles:`, Amplify `rules:` / `groups:`, AppSync `cognito_groups:`, scope directives `scopes:`, `@hasPermission(permissions:)`.
 * Descriptive (`message:`, `reason:`) and unrelated (`fields:`, `maxAge:`, `scope:` of `@cacheControl`) arguments never count.
 */
const ACCESS_ARG_KEYS: ReadonlySet<string> = new Set([
  'requires',
  'require',
  'role',
  'roles',
  'rules',
  'group',
  'groups',
  'cognito_groups',
  'scopes',
  'permission',
  'permissions',
])
const NAMED_ARG_RE = /^\s*([A-Za-z_]\w*)\s*:(?!:)([\s\S]*)$/
/**
 * Role values under the access argument keys of a directive argument list, or `undefined` when no access key is present. A
 * non-group access strategy (`allow: owner|public|private`) admits callers by ownership or authentication alone, so it
 * contributes a non-role value that defeats the all-privileged test.
 */
function accessValues(args: string | undefined): string[] | undefined {
  if (args === undefined) return undefined
  const open = args
    .replace(/\ballow\s*:\s*['"]?groups\b['"]?/gi, ' ')
    .replace(/\ballow\s*:\s*['"]?\w+['"]?/gi, ' open_access ')
  const access = topLevelItems(open)
    .map(p => NAMED_ARG_RE.exec(p))
    .filter((k): k is RegExpExecArray => !!k && ACCESS_ARG_KEYS.has(k[1]!))
  return access.length ? access.flatMap(k => valueTokens(k[2]!)) : undefined
}
/**
 * The least-privileged role an annotation admits, when EVERY admitted value is a privileged role (`[ADMIN, OWNER]` -> admin);
 * `[ADMIN, USER]` (a non-privileged alternative) and value-less annotations yield nothing.
 */
function annotationRole(values: readonly string[], t: SchemaRoleTools): string | undefined {
  const roles = values.map(v => t.privRoles(t.rolesInArgs(v))[0])
  if (!roles.length || roles.some(r => !r)) return undefined
  return t.rankRoles(roles as string[]).pop()
}
const lineOfOffset = (text: string, at: number): number => text.slice(0, at).split('\n').length
/** Index of the bracket closing `text[open]` (`{`/`(`), skipping SDL strings / block strings and `#` comments; -1 if unbalanced. */
function closeOf(text: string, open: number): number {
  const o = text[open]!,
    c = o === '{' ? '}' : ')'
  for (let k = open, d = 0; k < text.length; k += 1) {
    const ch = text[k]!
    if (ch === '"') {
      const block = text.startsWith('"""', k),
        end = text.indexOf(block ? '"""' : '"', k + (block ? 3 : 1))
      if (end < 0) return -1
      k = end + (block ? 2 : 0)
      continue
    }
    if (ch === '#') {
      const nl = text.indexOf('\n', k)
      if (nl < 0) return -1
      k = nl
      continue
    }
    if (ch === o) d += 1
    else if (ch === c && (d -= 1) === 0) return k
  }
  return -1
}
const SDL_TYPE_RE = /^[ \t]*(?:extend[ \t]+)?type[ \t]+(Query|Mutation)\b([^{=\n]*)\{/gm
const SDL_SKIP_RE = /(?:\s|,|#[^\n]*|"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*")*/y
const SDL_NAME_RE = /[A-Za-z_]\w*/y
const SDL_TYPE_REF_RE = /\s*:\s*\[*\s*[A-Za-z_]\w*\s*!?\s*(?:\]\s*!?\s*)*/y
const SDL_DIRECTIVE_RE = /\s*@([A-Za-z_]\w*)/y
const sticky = (re: RegExp, text: string, at: number): RegExpExecArray | null => {
  re.lastIndex = at
  return re.exec(text)
}
/** `@name(args)` directives starting at `at`: [directive texts, end offset]. */
function directivesAt(text: string, at: number): [string[], number] {
  const out: string[] = []
  for (let m = sticky(SDL_DIRECTIVE_RE, text, at); m; m = sticky(SDL_DIRECTIVE_RE, text, at)) {
    at = m.index + m[0].length
    const ws = /^\s*/.exec(text.slice(at, at + 64))![0].length,
      close = text[at + ws] === '(' ? closeOf(text, at + ws) : -1
    out.push(close > 0 ? `@${m[1]}${text.slice(at + ws, close + 1)}` : `@${m[1]}`)
    if (close > 0) at = close + 1
  }
  return [out, at]
}
const DIRECTIVE_PARTS_RE = /^@(\w+)(?:\(([\s\S]*)\))?$/
/**
 * Access semantics of one directive, from its grammar alone: it restricts when it carries an access argument key (its role is
 * the least-privileged admitted value) or its name carries privileged role vocabulary (`@admin`, `@isAdmin`, via the injected
 * `rolesInName`). Any other directive (`@deprecated`, `@cacheControl`, `@key`) is not an access directive.
 */
function directiveAccess(d: string, t: SchemaRoleTools): { restricts: boolean; role?: string } {
  const m = DIRECTIVE_PARTS_RE.exec(d)
  if (!m) return { restricts: false }
  const values = accessValues(m[2])
  const role = values ? annotationRole(values, t) : t.privRoles(t.rolesInName(m[1]!))[0]
  return { restricts: values !== undefined || role !== undefined, ...(role ? { role } : {}) }
}
const isRoleDirective = (d: string, t: SchemaRoleTools): boolean => directiveAccess(d, t).restricts
/** Privileged role required by a directive list (any role-restricting directive suffices: directives compose with AND). */
function directiveRole(
  directives: readonly string[],
  t: SchemaRoleTools,
): { role: string; directive: string } | undefined {
  for (const d of directives) {
    const role = directiveAccess(d, t).role
    if (role) return { role, directive: d.replace(/\s+/g, ' ') }
  }
  return undefined
}
function sdlPremises(f: SchemaFile, t: SchemaRoleTools): SchemaRolePremise[] {
  const out: SchemaRolePremise[] = [],
    text = f.text
  for (const tm of text.matchAll(SDL_TYPE_RE)) {
    const open = tm.index + tm[0].length - 1,
      close = closeOf(text, open),
      head = tm[2] ?? '',
      typeDirs = directivesAt(head, Math.max(0, head.indexOf('@')))[0]
    for (let at = open + 1; close > 0 && at < close;) {
      at += sticky(SDL_SKIP_RE, text, at)![0].length
      const name = sticky(SDL_NAME_RE, text, at)
      if (!name || at >= close) break
      const fieldAt = at
      at += name[0].length
      at += /^\s*/.exec(text.slice(at, at + 64))![0].length
      if (text[at] === '(') {
        const end = closeOf(text, at)
        if (end < 0) break
        at = end + 1
      }
      const ref = sticky(SDL_TYPE_REF_RE, text, at)
      if (!ref) {
        at += 1
        continue
      }
      const [dirs, next] = directivesAt(text, ref.index + ref[0].length)
      at = next
      // A field-level role directive overrides the type-level one; when it admits a non-privileged role, nothing binds.
      const hit =
        directiveRole(dirs, t) ??
        (dirs.some(d => isRoleDirective(d, t)) ? undefined : directiveRole(typeDirs, t))
      if (!hit) continue
      const kind = tm[1]!.toLowerCase()
      out.push({
        kind: 'schema_role_annotation',
        resource: name[0].toLowerCase(),
        operationHint: gqlOperationHint(kind, name[0]),
        requiredRoles: [hit.role],
        file: f.rel,
        line: lineOfOffset(text, fieldAt),
        evidenceSummary: `graphql ${kind} ${name[0]} ${hit.directive} requires ${hit.role}`.slice(
          0,
          200,
        ),
      })
    }
  }
  return out
}

/** Minimal YAML subset (block maps / lists, flow `[a, b]` lists, quoted / plain scalars): enough for OpenAPI `paths`. */
type Yaml = string | Yaml[] | { [k: string]: Yaml }
interface YLine {
  readonly ind: number
  readonly t: string
}
const unquote = (s: string): string => s.trim().replace(/^(['"])([\s\S]*)\1$/, '$2')
const yamlScalar = (s: string): Yaml =>
  /^\[[^\]]*\]$/.test(s.trim())
    ? s.trim().slice(1, -1).split(',').map(unquote).filter(Boolean)
    : unquote(s)
const YAML_KEY_RE = /^("[^"]*"|'[^']*'|[^\s"'#][^:#]*?)\s*:(?:\s+(.*))?$/
const YAML_BLOCK_SCALAR_RE = /^[|>][+-]?\d*[+-]?$/
/**
 * An inline value at line `i` plus its deeper-indented continuation lines (a `|` / `>` block scalar body or a multi-line
 * plain scalar). Consuming them keeps the parent block's indentation walk intact (BH21-03): leaving them behind would
 * end every enclosing block early and silently drop later sibling keys (`security: []`) and paths.
 */
function yamlInlineValue(ls: YLine[], i: number, ind: number, raw: string): [Yaml, number] {
  let n = i + 1
  while (n < ls.length && ls[n]!.ind > ind) n += 1
  const more = ls.slice(i + 1, n).map(l => l.t)
  if (YAML_BLOCK_SCALAR_RE.test(raw.trim()))
    return [more.join(raw.trim().startsWith('|') ? '\n' : ' '), n]
  return [more.length ? [unquote(raw), ...more].join(' ') : yamlScalar(raw), n]
}
function yamlBlock(ls: YLine[], i: number, ind: number): [Yaml, number] {
  if (ls[i]!.t === '-' || ls[i]!.t.startsWith('- ')) {
    const list: Yaml[] = []
    while (i < ls.length && ls[i]!.ind === ind && (ls[i]!.t === '-' || ls[i]!.t.startsWith('- '))) {
      const rest = ls[i]!.t.slice(1).trimStart()
      if (!rest) {
        if (ls[i + 1] && ls[i + 1]!.ind > ind) {
          const [v, n] = yamlBlock(ls, i + 1, ls[i + 1]!.ind)
          list.push(v)
          i = n
        } else i += 1
        continue
      }
      if (YAML_KEY_RE.test(rest)) {
        ls[i] = { ind: ind + ls[i]!.t.length - rest.length, t: rest }
        const [v, n] = yamlBlock(ls, i, ls[i]!.ind)
        list.push(v)
        i = n
        continue
      }
      const [v, n] = yamlInlineValue(ls, i, ind, rest)
      list.push(v)
      i = n
    }
    return [list, i]
  }
  const obj: { [k: string]: Yaml } = {}
  while (i < ls.length && ls[i]!.ind === ind) {
    const m = YAML_KEY_RE.exec(ls[i]!.t)
    if (!m) {
      i += 1
      continue
    }
    const key = unquote(m[1]!),
      next = ls[i + 1]
    if (m[2]) {
      const [v, n] = yamlInlineValue(ls, i, ind, m[2])
      obj[key] = v
      i = n
    } else if (next && (next.ind > ind || (next.ind === ind && next.t.startsWith('-')))) {
      const [v, n] = yamlBlock(ls, i + 1, next.ind)
      obj[key] = v
      i = n
    } else {
      obj[key] = ''
      i += 1
    }
  }
  return [obj, i]
}
export function parseYamlSubset(src: string): Yaml | undefined {
  const ls = src
    .split('\n')
    .map(l => l.replace(/\s+#.*$/, '').replace(/\t/g, '  '))
    .filter(l => l.trim() && !/^\s*#/.test(l) && !/^\s*(?:---|\.\.\.)\s*$/.test(l))
    .map(l => ({ ind: indentOf(l), t: l.trim() }))
  return ls.length ? yamlBlock(ls, 0, ls[0]!.ind)[0] : undefined
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const asList = (v: unknown): string[] =>
  Array.isArray(v)
    ? v.filter((x): x is string => typeof x === 'string')
    : typeof v === 'string'
      ? v.split(/[\s,]+/).filter(Boolean)
      : []
const ROLE_EXT_RE = /^x-(?:required-|allowed-)?roles?$/i
const OAS_METHODS: ReadonlySet<string> = new Set(['get', 'put', 'post', 'delete', 'patch'])
/** Privileged role of a security requirement list: every OR'd requirement must carry a privileged scope (any AND'd scheme). */
function scopeRole(security: unknown, t: SchemaRoleTools): string | undefined {
  if (!Array.isArray(security) || security.length === 0) return undefined
  const perReq = security.map(req =>
    isRec(req)
      ? t
          .rankRoles(
            Object.values(req)
              .flatMap(asList)
              .flatMap(s => t.privRoles(t.rolesInArgs(s.replace(/[:./-]/g, ' ')))),
          )
          .pop()
      : undefined,
  )
  return perReq.some(r => !r) ? undefined : t.rankRoles(perReq as string[]).pop()
}
function openApiPremises(
  doc: unknown,
  rel: string,
  text: string,
  t: SchemaRoleTools,
): SchemaRolePremise[] {
  if (!isRec(doc) || !isRec(doc.paths)) return []
  const servers = Array.isArray(doc.servers)
    ? doc.servers.map(s =>
        isRec(s) && typeof s.url === 'string' ? s.url.replace(/^[a-z]+:\/\/[^/]+/i, '') : '',
      )
    : []
  const base =
    typeof doc.basePath === 'string'
      ? doc.basePath
      : servers.length && servers.every(s => s === servers[0])
        ? servers[0]!
        : ''
  const out: SchemaRolePremise[] = []
  for (const [path, item] of Object.entries(doc.paths)) {
    if (!path.startsWith('/') || !isRec(item)) continue
    for (const [method, op] of Object.entries(item)) {
      if (!OAS_METHODS.has(method) || !isRec(op)) continue
      const ext = [...Object.entries(op), ...Object.entries(item)].find(([k]) =>
        ROLE_EXT_RE.test(k),
      )
      const extRole = ext ? annotationRole(asList(ext[1]).flatMap(valueTokens), t) : undefined
      const role = ext ? extRole : scopeRole(op.security ?? doc.security, t)
      if (!role) continue
      const full = `/${[base, path]
          .map(s => s.replace(/^\/+|\/+$/g, ''))
          .filter(Boolean)
          .join('/')}`,
        hint = `${method.toUpperCase()} ${full}`
      const at = text.indexOf(path),
        annotation = ext ? `${ext[0]}=[${asList(ext[1]).join(',')}]` : 'security scope'
      out.push({
        kind: 'schema_role_annotation',
        resource:
          full
            .split('/')
            .filter(s => s && !/[{:]/.test(s))
            .pop() ?? full,
        operationHint: hint,
        requiredRoles: [role],
        file: rel,
        line: at < 0 ? 1 : lineOfOffset(text, at),
        evidenceSummary: `openapi ${hint} ${annotation} requires ${role}`.slice(0, 200),
      })
    }
  }
  return out
}
const JSDOC_OPENAPI_RE =
  /\/\*\*((?:(?!\*\/)[\s\S])*?@(?:openapi|swagger)\b(?:(?!\*\/)[\s\S])*)\*\//g
/** `@openapi` / `@swagger` JSDoc YAML blocks (swagger-jsdoc): top-level path keys, or a full document with `paths`. */
function jsdocOpenApiDocs(text: string): unknown[] {
  const out: unknown[] = []
  for (const m of text.matchAll(JSDOC_OPENAPI_RE)) {
    const body = m[1]!.split('\n').map(l => l.replace(/^\s*\*\s?/, ''))
    const doc = parseYamlSubset(
      body.slice(body.findIndex(l => /@(?:openapi|swagger)\b/.test(l)) + 1).join('\n'),
    )
    out.push(
      isRec(doc) && !doc.paths && Object.keys(doc).some(k => k.startsWith('/'))
        ? { paths: doc }
        : doc,
    )
  }
  return out
}
const SPEC_TEXT_RE = /^\s*\{?\s*["']?(?:openapi|swagger)["']?\s*:/m
/** Schema role premises across SDL files (incl. code-first `typeDefs`), OpenAPI JSON / YAML specs, and `@openapi` JSDoc blocks. */
export function extractSchemaRolePremises(
  files: readonly SchemaFile[],
  tools: SchemaRoleTools,
  guardIndex?: GuardVerdictIndex,
): SchemaRolePremise[] {
  const out: SchemaRolePremise[] = []
  for (const f of files) {
    if (f.text.includes('type Query') || f.text.includes('type Mutation'))
      out.push(...sdlPremises(f, tools))
    if ((f.ext === '.json' || f.ext === '.yaml' || f.ext === '.yml') && SPEC_TEXT_RE.test(f.text)) {
      let doc: unknown
      if (f.ext === '.json') {
        try {
          doc = JSON.parse(f.text) as unknown
        } catch {
          doc = undefined
        }
      } else doc = parseYamlSubset(f.text)
      out.push(...openApiPremises(doc, f.rel, f.text, tools))
    } else if (f.text.includes('@openapi') || f.text.includes('@swagger')) {
      for (const doc of jsdocOpenApiDocs(f.text))
        out.push(...openApiPremises(doc, f.rel, f.text, tools))
    }
  }
  out.push(...nestPermissionFlagPremises(files, tools, guardIndex))
  const seen = new Set<string>()
  return out.filter(
    p =>
      !seen.has(`${p.operationHint}|${p.requiredRoles[0]}`) &&
      !!seen.add(`${p.operationHint}|${p.requiredRoles[0]}`),
  )
}

/**
 * Product-capability flag tokens: a flag naming a feature or tool (`PermissionFlagType.AI`, `WORKFLOWS`, `VIEWS`, `UPLOAD_FILE`,
 * `EXPORT_CSV`, `SEND_EMAIL_TOOL`) gates a capability that default non-admin roles hold by design (Twenty grants `Member`
 * `canAccessAllTools` / `canAccessAllAgentChatChannels`), never a governance surface. A `SETTINGS` token flips it back: a flag that
 * configures a capability (`AI_SETTINGS`) is a settings permission.
 */
const CAPABILITY_FLAG_TOKENS: ReadonlySet<string> = new Set([
  'AI',
  'CHAT',
  'WORKFLOW',
  'WORKFLOWS',
  'VIEW',
  'VIEWS',
  'UPLOAD',
  'DOWNLOAD',
  'EXPORT',
  'IMPORT',
  'SEND',
  'CONNECT',
  'CONNECTED',
  'TOOL',
  'TOOLS',
  'FILE',
  'FILES',
  'CSV',
  'EMAIL',
])
const SETTINGS_FLAG_TOKENS: ReadonlySet<string> = new Set(['SETTING', 'SETTINGS'])
/** A flag that guards governance (settings / security / access management), not a product capability every member holds. */
function isGovernanceFlag(flag: string): boolean {
  const tokens = flag
    .toUpperCase()
    .split(/[^A-Z0-9]+/)
    .filter(Boolean)
  if (tokens.some(x => SETTINGS_FLAG_TOKENS.has(x))) return true
  return tokens.length > 0 && !tokens.some(x => CAPABILITY_FLAG_TOKENS.has(x))
}

/**
 * NestJS resolver / controller methods behind a static `requiredPermissionFlags` access policy (role injected via tools). The policy
 * requires ALL its flags, so it binds admin when at least one flag is a governance flag; a list of capability flags only
 * (`[PermissionFlagType.AI]`) binds nothing (0-FP: user-tier feature flags never imply admin). `guardIndex` drops vacuous guards.
 */
function nestPermissionFlagPremises(
  files: readonly SchemaFile[],
  t: SchemaRoleTools,
  guardIndex?: GuardVerdictIndex,
): SchemaRolePremise[] {
  const role = t.privRoles(t.rolesInArgs('ADMIN'))[0]
  if (!role) return []
  return extractNestPermissionFlagHits(files, guardIndex).flatMap(({ rel, hits }) =>
    hits.flatMap(h => {
      const governance = h.flags.filter(isGovernanceFlag)
      if (!governance.length) return []
      return [
        {
          kind: 'schema_role_annotation' as const,
          resource: h.method.toLowerCase(),
          operationHint: h.gql
            ? nestGqlOperationHint(h.gql.kind, h.gql.decoArgs, h.method)
            : h.route!,
          requiredRoles: [role],
          file: rel,
          line: h.line,
          evidenceSummary:
            `nest ${h.gql?.kind ?? 'route'} ${h.method} requiredPermissionFlags ${governance.join('|')} requires ${role}`.slice(
              0,
              200,
            ),
        },
      ]
    }),
  )
}

const SPEC_NAME_RE = /(?:^|[._-])(?:openapi|swagger)(?:[._-][\w-]*)*\.(?:json|ya?ml)$/i
const SPEC_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  'vendor',
  'dist',
  'build',
  'coverage',
])
/**
 * Standalone OpenAPI spec files (`openapi.yaml`, `swagger.json`, `api.openapi.yml`) under `repoRoot`, which the source index
 * does not carry. Bounded by the policy walk budget (entries visited, depth, per-file and total bytes); `truncated` when hit.
 */
export function readOpenApiSpecFiles(
  repoRoot: string,
  walk: DataAccessObligationScanBudgets,
): { readonly files: SchemaFile[]; readonly truncated: boolean } {
  const files: SchemaFile[] = []
  let root: string,
    visited = 0,
    bytes = 0,
    truncated = false
  try {
    root = realpathSync(repoRoot)
  } catch {
    return { files, truncated }
  }
  const visit = (abs: string, rel: string, depth: number): void => {
    let names: string[]
    try {
      names = orderRepoWalkEntries(readdirSync(abs))
    } catch {
      return
    }
    for (const name of names) {
      if ((visited += 1) > walk.maxFiles || bytes >= walk.maxTotalBytes) {
        truncated = true
        return
      }
      if (name.startsWith('.') || SPEC_SKIP_DIRS.has(name)) continue
      const childAbs = join(abs, name),
        childRel = rel ? `${rel}/${name}` : name
      let st
      try {
        st = lstatSync(childAbs, { throwIfNoEntry: false })
      } catch {
        continue
      }
      if (!st || st.isSymbolicLink()) continue // never follow links out of the repo
      if (st.isDirectory()) {
        if (depth < walk.maxDepth) visit(childAbs, childRel, depth + 1)
        if (truncated) return
        continue
      }
      if (
        !SPEC_NAME_RE.test(name) ||
        !st.isFile() ||
        st.size > walk.maxFileBytes ||
        isSecretWorkspacePath(childRel)
      )
        continue
      try {
        const text = readFileSync(childAbs, 'utf8')
        bytes += text.length
        files.push({ rel: childRel, ext: name.slice(name.lastIndexOf('.')).toLowerCase(), text })
      } catch {
        /* unreadable */
      }
    }
  }
  visit(root, '', 0)
  return { files, truncated }
}

// ---- boolean privilege flag guards ---------------------------------------------------------------------------------

/** Property-chain read, optionally negated / compared to a boolean (`!req.accountability?.admin`, `u.is_admin !== true`). */
export const BOOLEAN_FLAG_READ_RE =
  /(?:\bnot\s+|!\s*)?(?:[A-Za-z_$][\w$]*(?:\?\.|\.|->))+([A-Za-z_$][\w$]*)\b(?!\s*(?:[(?.]|->))(?:\s*([!=]==?)\s*(true|false)\b)?/gi
const FLAG_COND_RE = /\b(?:if|unless|elif|elsif)\b[^;{}]*$/
/**
 * Boolean privilege flag guard: a negated flag read (`!x.admin`, `x.admin !== true`, `x.admin === false`, `not x.is_staff`,
 * `unless x.admin`) in an `if` / `unless` condition whose consequent denies (shared `deniesOnMatch` grammar). `flagRoles` maps the flag name to its privileged
 * role(s) (`is_active` maps to none: never a guard). Any other read (data scoping, ternaries, grant fast-paths) yields nothing.
 */
export function booleanFlagGuardPart(
  m: RegExpExecArray,
  before: string,
  post: string,
  flagRoles: (flag: string) => string[],
): { readonly roles: string[] } | undefined {
  const roles = flagRoles(m[1] ?? '')
  const lineBefore = before.slice(before.lastIndexOf('\n') + 1),
    cond = FLAG_COND_RE.exec(lineBefore)
  if (!roles.length || !cond) return undefined
  const prefixNeg = /^(?:!|not\s)/i.test(m[0]),
    cmp = m[2]
  const negated = cmp ? !prefixNeg && cmp.startsWith('!') === /^true$/i.test(m[3] ?? '') : prefixNeg
  if (negated === /^unless\b/.test(cond[0]) || /!\s*\(?\s*$/.test(lineBefore)) return undefined
  const after = m.input.slice(m.index + m[0].length)
  return deniesOnMatch(lineBefore, `${m[0]}${after}`, post) ? { roles } : undefined
}
