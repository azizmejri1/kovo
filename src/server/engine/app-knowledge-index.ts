/**
 * C17 read-only App Knowledge Index (Move 4, seam C17-E9).
 *
 * Aggregates the host-known static + Phase-0 picture of the target (live routes, AuthXRay routes and guard
 * asymmetries, ORM data-access obligations, policy role premises, GraphQL SDL operations, Next.js Server
 * Actions, CodeGraph route-handler bindings) into:
 *
 *   - a compact, bounded **T=0 Architecture Map** (one page) every swarm worker sees in its stable prefix;
 *   - a structured `queryAppKnowledgeIndex(index, query)` lookup that backs the worker `repo_search` tool.
 *
 * The index is strictly read-only and frozen: it exposes NO work queue and never enqueues leads. Static
 * entries are reference material a worker may consult; they are never auto-promoted into swarm work, so
 * unverified static leads cannot flood Flash's queue. Ranking is purely structural (path / symbol token
 * overlap and field filters) — no vocabulary lists or semantic regexes.
 */
import type {
  DataAccessObligation,
  GraphqlSdlOperation,
} from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { CodeGraphStats, RouteHandlerBinding } from '../discovery/graph/code-graph-port.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'
import { routeModuleOf } from './swarm-blackboard.ts'

export type AppKnowledgeKind =
  | 'live_route'
  | 'static_route'
  | 'guard_asymmetry'
  | 'orm_obligation'
  | 'role_premise'
  | 'sdl_operation'
  | 'server_action'
  | 'route_handler'

export interface AppKnowledgeEntry {
  readonly id: string
  readonly kind: AppKnowledgeKind
  readonly origin?: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly module?: string
  readonly file?: string
  readonly line?: number
  readonly symbol?: string
  readonly summary: string
  readonly tokens: readonly string[]
}

export interface AppKnowledgeIndexInput {
  readonly routes: readonly GridRoute[]
  readonly authXRay?: AuthXRayReport | null
  readonly obligations?: readonly DataAccessObligation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly serverActions?: readonly RuntimeServerAction[]
  readonly codeGraph?: {
    readonly stats: CodeGraphStats
    readonly routeHandlers?: readonly RouteHandlerBinding[]
  } | null
  /** Architecture-map character budget (one page). */
  readonly maxMapChars?: number
}

export interface AppKnowledgeIndexStats {
  readonly byKind: Readonly<Partial<Record<AppKnowledgeKind, number>>>
  readonly origins: readonly string[]
}

export interface AppKnowledgeIndex {
  readonly entries: readonly AppKnowledgeEntry[]
  readonly stats: AppKnowledgeIndexStats
  readonly architectureMap: string
}

export interface AppKnowledgeQuery {
  readonly text?: string
  readonly kinds?: readonly AppKnowledgeKind[]
  readonly origin?: string
  readonly method?: string
  readonly pathPrefix?: string
  readonly file?: string
  readonly limit?: number
}

export interface AppKnowledgeMatch {
  readonly entry: AppKnowledgeEntry
  readonly score: number
}

export const DEFAULT_APP_KNOWLEDGE_MAP_CHARS = 4_000 // kovo-cap: render:one-page-architecture-map
export const DEFAULT_APP_KNOWLEDGE_QUERY_LIMIT = 20 // kovo-cap: render:repo-search-result-page
const MAX_QUERY_LIMIT = 100 // kovo-cap: render:repo-search-result-page
const MAP_MODULES_PER_ORIGIN = 12
const MAP_LISTED_PER_SECTION = 8

/** Structural tokens: lowercase alphanumeric runs of a path / symbol / file (path params dropped). */
export function knowledgeTokens(...parts: readonly (string | undefined)[]): string[] {
  const out = new Set<string>()
  for (const part of parts) {
    if (!part) continue
    const spaced = part.replace(/\{[^}]*\}|:[A-Za-z_]\w*/g, ' ').replace(/([a-z])([A-Z])/g, '$1 $2')
    for (const tok of spaced.toLowerCase().split(/[^a-z0-9]+/)) if (tok.length > 1) out.add(tok)
  }
  return [...out]
}

type Draft = Omit<AppKnowledgeEntry, 'tokens' | 'module'>
const at = (file: string, line: number, symbol?: string) => ({ file, line, symbol })

function collectDrafts(input: AppKnowledgeIndexInput): Draft[] {
  const drafts: Draft[] = []
  for (const r of input.routes) {
    const summary = `${r.method} ${r.pathTemplate}${r.isMutation ? ' (mutation)' : ''}`
    drafts.push({
      id: `live:${r.routeKey}`,
      kind: 'live_route',
      origin: r.origin,
      method: r.method,
      pathTemplate: r.pathTemplate,
      summary,
    })
  }
  for (const r of input.authXRay?.routes ?? []) {
    const guards = r.guards.map(g => g.name).join(',') || 'none'
    drafts.push({
      id: `xray:${r.id}`,
      kind: 'static_route',
      method: r.method,
      pathTemplate: r.path,
      ...at(r.file, r.line, r.handlerName),
      summary: `${r.service} ${r.method} ${r.path} guards=${guards}`,
    })
  }
  for (const a of input.authXRay?.asymmetries ?? []) {
    const summary = `${a.severity} ${a.kind}: ${a.method} ${a.path} lacks ${a.expectedGuard} (${a.peerEnforcedCount}/${a.peerTotalCount} peers)`
    drafts.push({
      id: `asym:${a.id}`,
      kind: 'guard_asymmetry',
      method: a.method,
      pathTemplate: a.path,
      ...at(a.file, a.line),
      summary,
    })
  }
  for (const o of input.obligations ?? []) {
    drafts.push({
      id: `orm:${o.id}`,
      kind: 'orm_obligation',
      ...at(o.file, o.line, o.enclosingSymbol),
      summary: `${o.kind} ${o.model}: ${o.summary}`,
    })
  }
  for (const p of input.policyLeads ?? []) {
    const summary = `${p.reason} ${p.resource} ${p.operationHint} requires ${p.requiredRoles.join('|')}`
    drafts.push({
      id: `policy:${p.id}`,
      kind: 'role_premise',
      pathTemplate: p.routeHint,
      ...at(p.file, p.line, p.enclosingSymbol),
      summary,
    })
  }
  for (const s of input.sdlOperations ?? []) {
    drafts.push({
      id: `sdl:${s.type}:${s.field}`,
      kind: 'sdl_operation',
      ...at(s.file, s.line, s.field),
      summary: `GraphQL ${s.type}.${s.field}`,
    })
  }
  for (const a of input.serverActions ?? []) {
    const page = a.pageRoute ?? a.pagePath
    drafts.push({
      id: `action:${a.actionId}`,
      kind: 'server_action',
      origin: a.origin,
      pathTemplate: page,
      symbol: a.exportName,
      summary: `server action ${a.exportName ?? a.actionId.slice(0, 12) /* kovo-cap: render:action-id-excerpt */}${page ? ` on ${page}` : ''}`,
    })
  }
  for (const h of input.codeGraph?.routeHandlers ?? []) {
    const summary = `${h.framework} ${h.method} ${h.path} -> ${h.handler} mw=${h.middleware.length}`
    drafts.push({
      id: `handler:${h.file}:${h.line}:${h.method}:${h.path}`,
      kind: 'route_handler',
      method: h.method,
      pathTemplate: h.path,
      ...at(h.handlerFile ?? h.file, h.handlerLine ?? h.line, h.handler),
      summary,
    })
  }
  return drafts
}

/** Build the frozen read-only index (pure; no I/O; inputs are pre-bounded by their own scan budgets). */
export function buildAppKnowledgeIndex(input: AppKnowledgeIndexInput): AppKnowledgeIndex {
  const drafts = collectDrafts(input)
  const seen = new Set<string>()
  const entries: AppKnowledgeEntry[] = []
  for (const d of drafts) {
    if (seen.has(d.id)) continue
    seen.add(d.id)
    const module = d.pathTemplate ? routeModuleOf(d.pathTemplate) : undefined
    const tokens = knowledgeTokens(d.pathTemplate, d.symbol, d.file, d.summary)
    entries.push(
      Object.freeze({ ...d, ...(module ? { module } : {}), tokens: Object.freeze(tokens) }),
    )
  }
  const byKind: Partial<Record<AppKnowledgeKind, number>> = {}
  for (const e of entries) byKind[e.kind] = (byKind[e.kind] ?? 0) + 1
  const origins = [...new Set(input.routes.map(r => r.origin))].sort()
  const stats = Object.freeze({
    byKind: Object.freeze(byKind),
    origins: Object.freeze(origins),
  })
  const architectureMap = renderArchitectureMap(entries, stats, input)
  return Object.freeze({ entries: Object.freeze(entries), stats, architectureMap })
}

function renderArchitectureMap(
  entries: readonly AppKnowledgeEntry[],
  stats: AppKnowledgeIndexStats,
  input: AppKnowledgeIndexInput,
): string {
  const maxChars = Math.max(400, input.maxMapChars ?? DEFAULT_APP_KNOWLEDGE_MAP_CHARS)
  const kinds = Object.entries(stats.byKind)
    .map(([k, n]) => `${k}=${n}`)
    .join(' ')
  const lines = [`# T=0 Architecture Map (${entries.length} entries; ${kinds || 'empty'})`]
  const graph = input.codeGraph?.stats
  if (graph) {
    const langs = graph.languages.join(',') || 'none'
    lines.push(
      `code graph: ${graph.filesIndexed} files, ${graph.symbolsIndexed} symbols [${langs}]${graph.truncated ? ' (truncated)' : ''}`,
    )
  }
  for (const origin of stats.origins) {
    const modules = new Map<string, { routes: number; mutations: number }>()
    for (const r of input.routes) {
      if (r.origin !== origin) continue
      const m = modules.get(routeModuleOf(r.pathTemplate)) ?? { routes: 0, mutations: 0 }
      m.routes += 1
      if (r.isMutation) m.mutations += 1
      modules.set(routeModuleOf(r.pathTemplate), m)
    }
    const ranked = [...modules.entries()].sort((a, b) => b[1].routes - a[1].routes)
    const listed = ranked
      .slice(0, MAP_MODULES_PER_ORIGIN)
      .map(([m, c]) => `${m}(${c.routes}/${c.mutations}w)`)
    const more =
      ranked.length > MAP_MODULES_PER_ORIGIN
        ? ` +${ranked.length - MAP_MODULES_PER_ORIGIN} more`
        : ''
    lines.push(`origin ${origin}: ${listed.join(' ')}${more}`)
  }
  for (const kind of ['guard_asymmetry', 'role_premise', 'orm_obligation'] as const) {
    const section = entries.filter(e => e.kind === kind)
    if (section.length === 0) continue
    lines.push(`## ${kind} (${section.length}; reference only, unverified)`)
    for (const e of section.slice(0, MAP_LISTED_PER_SECTION)) {
      lines.push(`- ${e.summary}${e.file ? ` @ ${e.file}:${e.line ?? 0}` : ''}`)
    }
  }
  const sdl = stats.byKind.sdl_operation ?? 0
  const actions = stats.byKind.server_action ?? 0
  if (sdl + actions > 0) lines.push(`graphql operations: ${sdl}; server actions: ${actions}`)
  lines.push('Use repo_search for details; static entries are hypotheses until verified live.')
  let out = ''
  for (const line of lines) {
    if (out.length + line.length + 1 > maxChars) return `${out}\n…[map truncated]`
    out += (out ? '\n' : '') + line
  }
  return out
}

/** Structured lookup (filters first, then token-overlap ranking; stable tie-break by index order). */
export function queryAppKnowledgeIndex(
  index: AppKnowledgeIndex,
  query: AppKnowledgeQuery,
): AppKnowledgeMatch[] {
  const limit = Math.min(
    MAX_QUERY_LIMIT,
    Math.max(1, query.limit ?? DEFAULT_APP_KNOWLEDGE_QUERY_LIMIT),
  )
  const kinds = query.kinds && query.kinds.length > 0 ? new Set(query.kinds) : null
  const method = query.method?.toUpperCase()
  const wanted = knowledgeTokens(query.text)
  const matches: AppKnowledgeMatch[] = []
  for (const entry of index.entries) {
    if (kinds && !kinds.has(entry.kind)) continue
    if (query.origin && entry.origin !== undefined && entry.origin !== query.origin) continue
    if (method && entry.method !== undefined && entry.method.toUpperCase() !== method) continue
    if (query.pathPrefix && !(entry.pathTemplate ?? '').startsWith(query.pathPrefix)) continue
    if (query.file && !(entry.file ?? '').includes(query.file)) continue
    let score = 1
    if (wanted.length > 0) {
      const have = new Set(entry.tokens)
      const hits = wanted.filter(t => have.has(t)).length
      if (hits === 0) continue
      score = hits / wanted.length
    }
    matches.push({ entry, score })
  }
  return matches.sort((a, b) => b.score - a.score).slice(0, limit)
}

/** Compact tool-result rendering for `repo_search` (structured fields only). */
export function renderKnowledgeMatches(matches: readonly AppKnowledgeMatch[]): string {
  if (matches.length === 0) return JSON.stringify({ ok: true, matches: [] })
  const rows = matches.map(({ entry: e, score }) => ({
    id: e.id,
    kind: e.kind,
    score: Math.round(score * 100) / 100,
    summary: e.summary,
    ...(e.origin ? { origin: e.origin } : {}),
    ...(e.file ? { file: e.file, line: e.line } : {}),
  }))
  return JSON.stringify({ ok: true, matches: rows })
}
