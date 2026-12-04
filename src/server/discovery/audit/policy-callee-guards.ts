/**
 * Bounded 1-hop callee guard resolution for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * A handler that calls a helper / service function defined in the same file, the same Go package, or a module the
 * handler's file imports inherits that helper's OWN role guard (e.g. `loadManageableTeam()` checking `role !== ADMIN` in
 * `lib/team-access.ts`). Only distinctive compound helper names resolve, ambiguous names (several reachable definitions
 * in different files) never resolve, and nothing is followed past one hop (0-FP direction). Language grammar only, no
 * target-app identifiers. Hitting the per-handler ceiling is reported (`capped`), never silent.
 */

/** Per-handler ceiling on resolved callee guards (scan stays linear; hitting it marks the policy model `truncated`). */
export const MAX_CALLEE_GUARDS_PER_UNIT = 8
/** Import / module-reference lines across TS/JS, Python, Ruby, PHP, Java, and Go (incl. Go import-block string lines). */
const IMPORT_LINE_RE = /^\s*(?:import\b|from\s+[\w.]+\s+import\b|export\b.*\bfrom\b|\}\s*from\b|use\s+[\w\\]|require(?:_relative)?\b|include\b|extend\b)|\brequire\s*\(|\bimport\s*\(|^\s*(?:[\w.]+\s+)?"[\w./-]+"\s*$/
const INDEX_STEMS: ReadonlySet<string> = new Set(['index', '__init__', 'mod', 'main', 'init'])
/** Distinctive helper names only (`assertAdminPermission`, `require_team_role`): bare verbs (`delete`, `update`) never resolve. */
const COMPOUND_NAME_RE = /[a-z0-9][A-Z]|[A-Za-z0-9]_[A-Za-z]/

/** Minimal handler-unit shape (structurally satisfied by the extractor's `Unit`). */
export interface CalleeUnitLike {
  readonly name: string; readonly file: string; readonly lang: string; readonly routeHint?: string | undefined; readonly handlerLike: boolean
  readonly tokens: ReadonlySet<string>; readonly guards: readonly { readonly roles: readonly string[]; readonly text: string }[]
}
/** One inherited guard: the referenced helper name, its privileged roles, and the helper's guard text. */
export interface CalleeGuardHit { readonly ref: string; readonly roles: readonly string[]; readonly text: string }
interface CalleeDef<U> { readonly unit: U; readonly roles: readonly string[]; readonly text: string }

function importTokens(text: string): ReadonlySet<string> {
  const out = new Set<string>()
  for (const l of text.split('\n')) if (IMPORT_LINE_RE.test(l)) for (const t of l.toLowerCase().split(/[^a-z0-9_-]+/)) if (t) out.add(t)
  return out
}
const dirOf = (rel: string): string => rel.slice(0, Math.max(0, rel.lastIndexOf('/')))
/** Module name a caller would import a file by: Go = package dir; `index` / `__init__` = parent dir; else basename. */
function moduleStem(rel: string, lang: string): string {
  const parts = rel.toLowerCase().split('/'), base = (parts.pop() ?? '').replace(/\.\w+$/, '')
  return lang === 'go' || INDEX_STEMS.has(base) ? parts[parts.length - 1] ?? '' : base
}

/**
 * Resolve 1-hop callee guards for every handler-like unit. Must run on the units' OWN (unresolved) guards, before the
 * extractor merges class / route / helper guards into them. `privRoles` keeps only privileged roles; `rankRoles` orders.
 */
export function collectCalleeGuards<U extends CalleeUnitLike>(
  units: readonly U[], fileText: ReadonlyMap<string, string>,
  privRoles: (roles: readonly string[]) => string[], rankRoles: (roles: readonly string[]) => string[],
): { readonly byUnit: Map<U, CalleeGuardHit[]>; readonly capped: boolean } {
  const defs = new Map<string, CalleeDef<U>[]>()
  for (const u of units) {
    if (u.routeHint || u.name.length < 6 || !COMPOUND_NAME_RE.test(u.name)) continue
    const own = u.guards.filter(g => privRoles(g.roles).length > 0)
    if (own.length) defs.set(u.name, [...(defs.get(u.name) ?? []), { unit: u, roles: privRoles(own.flatMap(g => g.roles)), text: own[0]!.text }])
  }
  const byUnit = new Map<U, CalleeGuardHit[]>(), importCache = new Map<string, ReadonlySet<string>>()
  if (defs.size === 0) return { byUnit, capped: false }
  const importsOf = (rel: string): ReadonlySet<string> => {
    let s = importCache.get(rel)
    if (!s) { s = importTokens(fileText.get(rel) ?? ''); importCache.set(rel, s) }
    return s
  }
  let capped = false
  for (const u of units) {
    if (!u.handlerLike) continue
    const hits: CalleeGuardHit[] = []
    for (const tok of u.tokens) {
      const cands = tok === u.name ? undefined : defs.get(tok)
      if (!cands) continue
      const reach = cands.filter(d => d.unit !== u && (d.unit.file === u.file || (u.lang === 'go' && d.unit.lang === 'go' && dirOf(d.unit.file) === dirOf(u.file))
        || importsOf(u.file).has(moduleStem(d.unit.file, d.unit.lang))))
      const local = reach.filter(d => d.unit.file === u.file), pick = local.length ? local : reach
      if (!pick.length || new Set(pick.map(d => d.unit.file)).size !== 1) continue
      if (hits.length >= MAX_CALLEE_GUARDS_PER_UNIT) { capped = true; break }
      hits.push({ ref: tok, roles: rankRoles(pick.flatMap(d => d.roles)), text: `${tok} -> ${pick[0]!.text}`.slice(0, 160) })
    }
    if (hits.length) byUnit.set(u, hits)
  }
  return { byUnit, capped }
}

/** Innermost still-open `callee({ ...` object-literal argument in the preceding text (`requireTeamRole({`, `.meta({`). */
const OPEN_CALL_ARG_RE = /([A-Za-z_$][\w$]*)\s*\(\s*\{[^(){}]*(?:\{[^(){}]*\}[^(){}]*)*$/
/** Callees whose object argument is a write payload / response body, never a role restriction. */
const NON_GUARD_CALLEE_RE = /^(?:json|send|render|respond|reply|status|ok|created|push|emit|log|info|warn|error|debug|assign|parse|stringify|(?:create|update|upsert|insert|save|set|add|seed|invite|register)\w*)$/i

const inWhereCtx = (before: string): boolean => before.lastIndexOf('where') > Math.max(before.lastIndexOf('data'), before.lastIndexOf('values'))
/**
 * Plural `roles:` key is a role restriction when it sits in a query filter (`where`, incl. `buildXWhereQuery({`) or is
 * an object argument to a guard-ish call (`requireTeamRole({ roles })`, `.meta({ roles })`), never a write payload.
 */
function rolesArgCtx(before: string): boolean {
  if (inWhereCtx(before.toLowerCase())) return true
  const m = OPEN_CALL_ARG_RE.exec(before)
  return !!m && !NON_GUARD_CALLEE_RE.test(m[1]!) && !/\b(?:data|values|create|update|set)\s*:/.test(m[0])
}
/**
 * Interpret one `role(s):` key match (groups: 1 key, 2 `{ in: [..] }`, 3 `[..]`, 4 value, 5 permission-map key). Singular
 * `role:` counts only inside a query filter; plural `roles:` also as a guard-call argument. `SOME_PERMISSIONS_MAP['MANAGE_X']`
 * names its roles or defaults to `admin`; read-only map keys are not restrictions.
 */
export function roleKeyGuardPart(
  m: RegExpExecArray, before: string, rolesInArgs: (text: string) => string[],
): { readonly roles: string[]; readonly action?: string } | undefined {
  if (!(m[1] === 'roles' ? rolesArgCtx(before) : inWhereCtx(before))) return undefined
  const key = m[5]
  if (key === undefined) return { roles: rolesInArgs(m[2] ?? m[3] ?? m[4] ?? '') }
  if (!/permission|role/i.test(m[4] ?? '') || /^(?:VIEW|READ|GET|LIST)_/i.test(key)) return undefined
  const explicit = rolesInArgs(key)
  return { roles: explicit.length ? explicit : ['admin'], action: key }
}
