/**
 * Cross-file Surface Cohorts + role-lattice amplification (defensive white-box QA, `$0` LLM). A cohort groups handlers
 * of one visible surface across files: REST mount prefix (incl. `@Controller`), GraphQL root entity (every `@Resolver`
 * of one entity), tRPC (sub-)router over split procedure files, or a `'use server'` action family. ADVISORY leads only
 * (never kernel premises): `privilege_lattice_amplification` (a sub_admin-admitting guard on a tier >= 3 authority
 * mutation) and `cohort_guard_divergence` (an unguarded sensitive multi-record read while >= 50% of its cohort siblings
 * enforce a guard). Also hosts the route-table grammar and tRPC router-dir keys (grammar only; roles are injected).
 */
import { identifiersIn, type RepoSourceFile } from './data-access-obligations.ts'
import { stripStrings } from './policy-callee-guards.ts'

/** v11 recall-biased guard strength ladder per handler (weakest first). Upstream lead signal ONLY. */
export type GuardStrengthTier = 'none' | 'authn_only' | 'weak_perm' | 'role_perm' | 'owner_only'

export const resKey = (s: string): string => s.replace(/[^A-Za-z0-9]/g, '').toLowerCase()
export const joinPath = (a = '', b = ''): string =>
  `/${[a, b]
    .map(s => s.replace(/^\/+|\/+$/g, ''))
    .filter(Boolean)
    .join('/')}`

// ---- tRPC router directories ------------------------------------------------------------------------------------

export const trpcRouterName = (raw: string): string =>
  raw.replace(/Router$/, '').replace(/[-_](?:router|routes?)$/i, '')
const NON_GROUP_DIRS: ReadonlySet<string> = new Set(
  'src app apps packages server api trpc routers router routes procedures controllers handlers resolvers'
    .split(' ')
    .concat('endpoints actions utils lib helpers middleware shared common types'.split(' ')),
)
export type TrpcRouterDir = {
  readonly dir: string
  readonly routerName: string
  readonly resource: string
}
/** Split-file tRPC router directory (`routers/project/*.ts`, `project-router/*.ts`) shared by its procedure files. */
export function trpcRouterDirInfo(rel: string): TrpcRouterDir | undefined {
  const parts = rel.split('/').filter(Boolean)
  if (parts.length < 2) return undefined
  const dir = parts.slice(0, -1).join('/'),
    parent = parts[parts.length - 2]!
  const gp = parts.length >= 3 ? parts[parts.length - 3]!.toLowerCase() : ''
  const inGroupDir =
    gp === 'routers' || gp === 'router' || parts.slice(0, -1).some(s => s.toLowerCase() === 'trpc')
  const named = /^[\w-]+[-_]router$/i.test(parent)
  if (!named && !(inGroupDir && !NON_GROUP_DIRS.has(parent.toLowerCase()))) return undefined
  const routerName = trpcRouterName(parent)
  return { dir, routerName, resource: resKey(routerName) }
}

/** Declaration (`export const X = client`) heading the leading-dot method chain that continues on line `i`. */
export function chainDeclAt(
  lines: readonly string[],
  i: number,
): { readonly name: string; readonly line: number } | undefined {
  for (let j = i - 1; j >= 0; j -= 1) {
    const m =
      /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]*)?=(?![=>])/.exec(
        lines[j] ?? '',
      )
    if (m) return { name: m[1]!, line: j }
    if (!/^\s*\??\./.test(lines[j] ?? '') && !/^\s*[)\]}]/.test(lines[j] ?? '')) return undefined
  }
  return undefined
}

// ---- route tables (Rails / Laravel / Express / Go) ----------------------------------------------------------------

export type RouteEntry<G> = { readonly hint: string; readonly guards: G[] }
const RAILS_ROUTE_RE =
  /\b(get|post|put|patch|delete)\s+['"]([^'"]+)['"]\s*,\s*to:\s*['"]([\w/]+)#(\w+)['"]/
const LARAVEL_ROUTE_RE =
  /Route::(get|post|put|patch|delete|any)\(\s*['"]([^'"]+)['"]\s*,\s*\[\s*(\w+)::class\s*,\s*['"](\w+)['"]\s*\]\s*\)(.*)$/
const GENERIC_ROUTE_RE =
  /\.(get|post|put|patch|delete|Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE|HandleFunc|Handle)\(\s*['"`](\/[^'"`]*)['"`]\s*,(.*)/
export const isRouteLine = (l: string): boolean =>
  RAILS_ROUTE_RE.test(l) || LARAVEL_ROUTE_RE.test(l) || GENERIC_ROUTE_RE.test(l)
export const ROUTE_FILE_RE =
  /Route::|routes\.draw|\.(?:get|post|put|patch|delete|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\(\s*['"`]\//

/** Route registrations keyed `resource#action` and `#handler`, with route-level + group guards (`detect`). */
export function collectRoutes<G>(
  f: RepoSourceFile,
  detect: (text: string, line: number) => G[],
  normRes: (cls: string) => string,
  into: Map<string, RouteEntry<G>[]>,
): void {
  const lines = f.text.split('\n'),
    scopes: Array<{ minDepth: number; guards: G[] }> = []
  let depth = 0
  lines.forEach((l, i) => {
    const before = depth,
      gs = detect(l, i + 1)
    const rails = RAILS_ROUTE_RE.exec(l),
      lara = rails ? null : LARAVEL_ROUTE_RE.exec(l)
    const gen = rails || lara ? null : GENERIC_ROUTE_RE.exec(l)
    for (const ch of stripStrings(l)) depth += ch === '{' ? 1 : ch === '}' ? -1 : 0
    while (scopes.length && depth < scopes[scopes.length - 1]!.minDepth) scopes.pop()
    const active = scopes.flatMap(s => s.guards)
    const add = (key: string, method: string, path: string, own: G[]): void => {
      const verb = method.toUpperCase().replace('HANDLEFUNC', 'ANY').replace('HANDLE', 'ANY')
      const entry = { hint: `${verb} ${path}`, guards: [...active, ...own] }
      into.set(key, [...(into.get(key) ?? []), entry])
    }
    const railsCtl = rails ? resKey(rails[3]!.split('/').pop()!) : ''
    if (rails) add(`${railsCtl}#${rails[4]!.toLowerCase()}`, rails[1]!, rails[2]!, gs)
    else if (lara) {
      const own = detect(lara[5] ?? '', i + 1)
      add(`${normRes(lara[3]!)}#${lara[4]!.toLowerCase()}`, lara[1]!, joinPath('', lara[2]!), own)
    } else if (gen) {
      const h = identifiersIn(gen[3] ?? '').pop()
      if (h) add(`#${h.toLowerCase()}`, gen[1]!, gen[2]!, gs)
    } else if (gs.length && /\b(?:group|Group|use|Use)\s*\(/.test(l))
      scopes.push({ minDepth: depth > before ? before + 1 : before, guards: gs })
  })
}

// ---- surface cohort keys ------------------------------------------------------------------------------------------

/** One handler as the cohort pass sees it (projected by the policy extractor after guard resolution). */
export interface SurfaceCohortUnit {
  readonly name: string
  readonly file: string
  readonly line: number
  readonly resource: string
  readonly cls?: string
  readonly routeHint?: string
  readonly nextActionId?: string
  readonly isServerAction: boolean
  readonly read: boolean
  readonly tier: GuardStrengthTier
  /** Privileged roles admitted by each resolved guard (one list per guard; guards compose with AND). */
  readonly guardRoles: readonly (readonly string[])[]
  /** Extractor verdict: a tier >= 3 authority mutation (tenant teardown, role / permission grant, SSO / key config). */
  readonly authoritySurface: boolean
}
const SUFFIXES =
  'controller controllers resolver resolvers router routes route service handler api index'
const SUFFIX_WORDS: ReadonlySet<string> = new Set(SUFFIXES.split(' '))
const nameWords = (s: string): string[] =>
  s
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
/** Leading entity word of a class / file stem (`ProjectActivityResolver` / `project-activity.resolver` -> `project`). */
export function entityOf(s: string): string {
  const w = nameWords(s).find(x => !SUFFIX_WORDS.has(x)) ?? resKey(s)
  return w.length > 3 && w.endsWith('s') && !w.endsWith('ss') ? w.slice(0, -1) : w
}
const fileStem = (rel: string): string => (rel.split('/').pop() ?? rel).replace(/\..*$/, '')
const dirOf = (rel: string): string => rel.split('/').slice(0, -1).join('/')
/** REST mount prefix: leading `api` / version / param segments plus the first resource segment. */
export function restMountPrefix(path: string): string {
  const out: string[] = []
  for (const s of path.split('/').filter(Boolean)) {
    out.push(s)
    if (s !== 'api' && !/^v\d+$/i.test(s) && !/^[:{[*$]/.test(s)) break
  }
  return `/${out.join('/')}`
}
/** `@Resolver(() => Project)` / `@Resolver('Project')` type argument above `class <cls>` (the GraphQL root entity). */
function resolverEntityOf(lines: readonly string[], cls: string | undefined): string | undefined {
  const at = cls
    ? lines.findIndex(l => l.includes(`class ${cls} `) || l.endsWith(`class ${cls}`))
    : lines.length // no class known (route-IR record): the file's resolver decorator
  for (let k = at - 1; k >= 0 && (!cls || k >= at - 8); k -= 1) {
    const m = /@Resolver\(\s*(?:\(\s*\)\s*=>\s*)?\[?\s*['"]?([A-Za-z_]\w*)/.exec(lines[k] ?? '')
    if (m) return entityOf(m[1]!)
  }
  return undefined
}
/** Cross-file cohort key of one handler (single-file `file|resource` only when no surface is known). */
export type CohortSurface = Pick<SurfaceCohortUnit, 'file' | 'resource' | 'isServerAction'> &
  Partial<Pick<SurfaceCohortUnit, 'cls' | 'routeHint'>>
export function surfaceCohortKey(u: CohortSurface, lines: readonly string[] = []): string {
  const hint = u.routeHint ?? ''
  if (hint.includes('#gql:'))
    return `graphql|${resolverEntityOf(lines, u.cls) ?? entityOf(u.cls ?? fileStem(u.file))}`
  const trpc = /^[A-Z]+ \/api\/trpc\/([\w.]+)/.exec(hint)?.[1]?.split('.')
  if (trpc) return `trpc|${trpc.slice(0, Math.max(1, trpc.length - 1)).join('.')}`
  if (u.isServerAction || hint.includes('#next-action:'))
    return `action|${dirOf(u.file)}|${entityOf(fileStem(u.file))}`
  const rest = /^[A-Z]+ (\/[^\s#]*)$/.exec(hint)?.[1]
  return rest ? `rest|${restMountPrefix(rest)}` : `unit|${u.file}|${u.resource}`
}

// ---- advisory cohort leads ----------------------------------------------------------------------------------------

export type SurfaceCohortLeadKind = 'privilege_lattice_amplification' | 'cohort_guard_divergence'
export interface SurfaceCohortLead {
  readonly id: string
  readonly kind: SurfaceCohortLeadKind
  /** Upstream lead only: never a kernel role premise, never a host role premise. */
  readonly advisory: true
  readonly cohort: string
  readonly file: string
  readonly line: number
  readonly enclosingSymbol: string
  readonly operationHint: string
  readonly routeHint?: string
  readonly nextActionId?: string
  readonly guardStrengthTier: GuardStrengthTier
  /** `privilege_lattice_amplification`: lowest lattice tier the handler's guard admits (sub_admin = 2.5). */
  readonly latticeTier?: number
  readonly guardedSiblings: readonly string[]
  readonly summary: string
}
export interface SurfaceCohortTools {
  /** Strict lattice tier of a canonical role (owner 4 > admin 3 > sub_admin 2.5 > member 2 > viewer 1). */
  readonly latticeTierOf: (role: string) => number | undefined
  readonly leadId: (seed: string) => string
  readonly linesOf: (rel: string) => readonly string[] | undefined
  readonly maxLeads: number
}
const SUB_ADMIN_TIER = 2.5
const AUTHORITY_TIER = 3
/** Token / scope / identity-provider objects: authority surfaces beyond the extractor's tenant-privileged grammar. */
const AUTHORITY_WORDS: ReadonlySet<string> = new Set(['token', 'tokens', 'scope', 'scopes', 'idp'])
/** Multi-record / activity / timeline / metadata reads (sensitive aggregate reads). */
const READS =
  'activity activities timeline metadata history audit log logs events feed export list all search'
const SENSITIVE_READ_WORDS: ReadonlySet<string> = new Set(READS.split(' '))
const GUARDED_TIERS = new Set<GuardStrengthTier>(['weak_perm', 'role_perm', 'owner_only'])

/** Lowest tier each guard admits; guards compose with AND, so the handler admits the strictest of them. */
function admittedTier(
  u: SurfaceCohortUnit,
  tierOf: SurfaceCohortTools['latticeTierOf'],
): number | undefined {
  let tier: number | undefined
  for (const roles of u.guardRoles) {
    const tiers = roles.map(tierOf).filter((t): t is number => t !== undefined)
    if (tiers.length) tier = Math.max(tier ?? 0, Math.min(...tiers))
  }
  return tier
}
const isAuthority = (u: SurfaceCohortUnit): boolean =>
  u.authoritySurface || (!u.read && nameWords(u.name).some(w => AUTHORITY_WORDS.has(w)))
export const isSensitiveReadText = (text: string): boolean =>
  nameWords(text).some(w => SENSITIVE_READ_WORDS.has(w))
const isSensitiveRead = (u: SurfaceCohortUnit): boolean =>
  u.read && isSensitiveReadText(`${u.name} ${u.routeHint ?? ''}`)

/** Advisory cohort leads (lattice amplification + cross-file read-guard divergence), bounded by `maxLeads`. */
export function extractSurfaceCohortLeads(
  units: readonly SurfaceCohortUnit[],
  tools: SurfaceCohortTools,
): { readonly leads: SurfaceCohortLead[]; readonly truncated: boolean } {
  const cohorts = new Map<string, SurfaceCohortUnit[]>()
  const keyOf = new Map<SurfaceCohortUnit, string>()
  for (const u of units) {
    const key = surfaceCohortKey(u, tools.linesOf(u.file))
    keyOf.set(u, key)
    cohorts.set(key, [...(cohorts.get(key) ?? []), u])
  }
  const all: SurfaceCohortLead[] = []
  const lead = (
    u: SurfaceCohortUnit,
    kind: SurfaceCohortLeadKind,
    sibs: readonly string[],
    why: string,
  ) =>
    all.push({
      id: `cohort_${tools.leadId(`${kind}:${u.file}:${u.line}:${u.name}`)}`,
      kind,
      advisory: true,
      cohort: keyOf.get(u)!,
      file: u.file,
      line: u.line,
      enclosingSymbol: u.name,
      operationHint: u.routeHint ?? u.name,
      ...(u.routeHint ? { routeHint: u.routeHint } : {}),
      ...(u.nextActionId ? { nextActionId: u.nextActionId } : {}),
      guardStrengthTier: u.tier,
      ...(kind === 'privilege_lattice_amplification' ? { latticeTier: SUB_ADMIN_TIER } : {}),
      guardedSiblings: sibs,
      summary: why,
    })
  for (const u of units) {
    if (admittedTier(u, tools.latticeTierOf) !== SUB_ADMIN_TIER || !isAuthority(u)) continue
    const why = `${u.name} admits a sub_admin role (tier ${SUB_ADMIN_TIER}) yet mutates a tier >= ${AUTHORITY_TIER} authority surface`
    lead(u, 'privilege_lattice_amplification', [], why)
  }
  for (const [key, hs] of cohorts) {
    for (const u of hs) {
      if (!isSensitiveRead(u) || GUARDED_TIERS.has(u.tier)) continue
      const sibs = hs.filter(s => s !== u),
        guarded = sibs.filter(s => GUARDED_TIERS.has(s.tier))
      if (!guarded.length || guarded.length * 2 < sibs.length) continue
      const files = new Set(guarded.map(s => s.file)).size
      const why = `${u.name} reads ${key} with ${u.tier} while ${guarded.length}/${sibs.length} cohort sibling(s) in ${files} file(s) enforce a guard`
      const names = guarded.map(s => s.name)
      lead(u, 'cohort_guard_divergence', names, why)
    }
  }
  return { leads: all.slice(0, tools.maxLeads), truncated: all.length > tools.maxLeads }
}
