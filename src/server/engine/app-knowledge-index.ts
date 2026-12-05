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
import {
  bindServerActionsToPolicyLeads,
  type MissingRoleGuardLead,
} from '../discovery/audit/policy-model-extractor.ts'
import type { CodeGraphStats, RouteHandlerBinding } from '../discovery/graph/code-graph-port.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/index.ts'
import { pairStaticServerActions, staticHttpRoutes } from './app-knowledge-static-ops.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { resolveGraphqlSurface, type GraphqlOperationAtMount } from './matrix-sweep-graphql-ops.ts'
import { enrichMatrixSweepRoutes } from './matrix-sweep-route-enrichment.ts'
import { isTrpcPath } from './matrix-sweep-protocol-slots.ts'
import {
  resolveStaticTenantHeaderSurface,
  type StaticTenantHeaderHint,
} from './matrix-sweep-tenant-headers.ts'
import { getDiscoveredServerActions, mergeServerActions } from './next-action-hydrate.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'
import { routeModuleOf } from './swarm-blackboard.ts'
import { resolveTrpcMountPrefix } from './trpc-mount-prefix.ts'
import {
  buildHostRolePremisesFromPolicy,
  type IntraTenantRolePremise,
} from '../verify/inline/live-tenancy-verifier.ts'

export type AppKnowledgeKind =
  | 'live_route'
  | 'static_route'
  | 'guard_asymmetry'
  | 'orm_obligation'
  | 'role_premise'
  | 'sdl_operation'
  | 'server_action'
  | 'route_handler'
  | 'tenant_header'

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
  /** Static route-IR records (App Router `route.ts` / HTTP handlers + page-bound `'use server'` actions, with `file:line`). */
  readonly staticRoutes?: readonly RouteGuardIRRecord[]
  readonly codeGraph?: {
    readonly stats: CodeGraphStats
    readonly routeHandlers?: readonly RouteHandlerBinding[]
  } | null
  /** Tenant-context header names observed on live persona traffic (`PersonaObjectLedger`), as the sweep planner merges. */
  readonly observedTenantHeaders?: readonly string[]
  /** The session's full host role premises (`buildHostRolePremisesFromPolicy` over every policy role premise). */
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  /** One-page character budget shared by the architecture map and the Turn-1 Action/World Briefing. */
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
  /** Host-known protocol surfaces, resolved by the SAME primitives the `--no-llm` matrix sweep consumes. */
  readonly surface: ProtocolSurface
  /** Deterministic, run-wide byte-stable Turn-1 briefing (worker kickoff head; KV-prefix shared by every worker). */
  readonly turnOneBriefing: string
  readonly briefingStats: TurnOneBriefingStats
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

/** `module` overrides the path-derived module when the entry's op template differs from its display path. */
type Draft = Omit<AppKnowledgeEntry, 'tokens' | 'module'> & { readonly module?: string }
const at = (file: string, line: number, symbol?: string) => ({ file, line, symbol })

function collectDrafts(input: AppKnowledgeIndexInput, surface: ProtocolSurface): Draft[] {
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
  // Route-IR HTTP handlers (App Router `route.ts`, Pages API, mounted routers) the AuthXRay pass did not already list.
  for (const r of staticHttpRoutes(input.staticRoutes, input.authXRay?.routes ?? [])) {
    drafts.push({
      id: `ir:${r.sourceFile}:${r.line}:${r.opKey}`,
      kind: 'static_route',
      method: r.method,
      pathTemplate: r.pathTemplate,
      ...at(r.sourceFile, r.line),
      summary: `${r.framework} ${r.method} ${r.pathTemplate} guards=${r.guardChain.join(',') || 'none'}`,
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
  for (const p of surface.rolePremises) {
    if (p.source !== 'session_premise') continue
    drafts.push({
      id: p.leadId,
      kind: 'role_premise',
      ...(p.file ? at(p.file, p.line) : {}),
      summary: `${p.reason} ${p.operationKey} requires ${p.requiredRoles.join('|')}`,
    })
  }
  // SDL + route/policy-lead suffix ops (one merged list, as the sweep sees it), each on its resolved transport mount.
  const sdlByKey = new Map(
    (input.sdlOperations ?? []).map(op => [`${op.type}:${op.field}`, op] as const),
  )
  for (const op of surface.graphqlOperations) {
    const src = sdlByKey.get(`${op.type}:${op.field}`)
    drafts.push({
      id: `sdl:${op.type}:${op.field}`,
      kind: 'sdl_operation',
      method: 'POST',
      pathTemplate: op.mount,
      module: routeModuleOf(graphqlOpTemplate(op)),
      ...at(src?.file ?? op.mount, src?.line ?? 0, op.field),
      summary: `GraphQL ${op.type}.${op.field} @ ${op.mount}`,
    })
  }
  for (const h of surface.tenantHeaders) {
    const hints = h.routeHints.length > 0 ? `; route hints ${h.routeHints.join(', ')}` : ''
    drafts.push({
      id: `tenant_header:${h.headerName}`,
      kind: 'tenant_header',
      ...(h.files[0] ? at(h.files[0], 0) : {}),
      symbol: h.headerName,
      summary: `tenant-context header ${h.headerName} read in ${h.files.length} file(s)${hints}`,
    })
  }
  const actionSources = pairStaticServerActions(input.serverActions ?? [], input.staticRoutes)
  for (const { action: a, source: src } of actionSources.live) {
    const page = a.pageRoute ?? a.pagePath
    const name = a.exportName ?? a.actionId.slice(0, 12) // kovo-cap: render:action-id-excerpt
    drafts.push({
      id: `action:${a.actionId}`,
      kind: 'server_action',
      origin: a.origin,
      pathTemplate: page,
      ...(page ? { module: routeModuleOf(`${page}#next-action:${a.actionId}`) } : {}),
      ...(src ? at(src.file, src.line) : {}),
      symbol: a.exportName,
      summary: `server action ${name}${page ? ` on ${page}` : ''}${src ? ` (source ${src.file}:${src.line})` : ''}`,
    })
  }
  for (const d of actionSources.sourceOnly) drafts.push({ ...d, kind: 'server_action' })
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

/** Build the frozen read-only index (inputs pre-bounded by their own scan budgets; the only I/O is the bounded
 * static tenant-header scan shared with the `--no-llm` planner). */
export function buildAppKnowledgeIndex(input: AppKnowledgeIndexInput): AppKnowledgeIndex {
  // The engine's AuthXRay report carries the repo root the `--no-llm` tenant-header planner scans (seam parity).
  const surface = buildProtocolSurface({
    routes: input.routes,
    ...(input.policyLeads ? { policyLeads: input.policyLeads } : {}),
    ...(input.sdlOperations ? { sdlOperations: input.sdlOperations } : {}),
    ...(input.serverActions ? { serverActions: input.serverActions } : {}),
    ...(input.observedTenantHeaders ? { observedTenantHeaders: input.observedTenantHeaders } : {}),
    ...(input.hostRolePremises ? { hostRolePremises: input.hostRolePremises } : {}),
    repoDir: input.authXRay?.repoDir ?? null,
    ...(input.authXRay ? { authXRay: input.authXRay } : {}),
  })
  const drafts = collectDrafts(input, surface)
  const seen = new Set<string>()
  const entries: AppKnowledgeEntry[] = []
  for (const d of drafts) {
    if (seen.has(d.id)) continue
    seen.add(d.id)
    const module = d.module ?? (d.pathTemplate ? routeModuleOf(d.pathTemplate) : undefined)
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
  const pageChars = Math.max(400, input.maxMapChars ?? DEFAULT_APP_KNOWLEDGE_MAP_CHARS)
  const architectureMap = renderArchitectureMap(entries, stats, input, pageChars)
  const briefing = renderTurnOneBriefing(surface, pageChars)
  return Object.freeze({
    entries: Object.freeze(entries),
    stats,
    architectureMap,
    surface,
    turnOneBriefing: briefing.text,
    briefingStats: briefing.stats,
  })
}

function renderArchitectureMap(
  entries: readonly AppKnowledgeEntry[],
  stats: AppKnowledgeIndexStats,
  input: AppKnowledgeIndexInput,
  maxChars: number,
): string {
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
  const liveActions = entries.filter(
    e => e.kind === 'server_action' && e.id.startsWith('action:'),
  ).length
  if (sdl + actions > 0) {
    lines.push(
      `graphql operations: ${sdl}; server actions: ${actions} (${liveActions} with a live Next-Action id)`,
    )
  }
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

// ---- Shared protocol surface + Turn-1 Action/World Briefing ----------------------------------------------------------

export interface BriefingServerAction {
  readonly actionId: string
  readonly origin: string
  readonly exportName?: string
  readonly page?: string
  /** A white-box role-guard lead binds to this action (`bindServerActionsToPolicyLeads`). */
  readonly policyBound: boolean
}

export interface BriefingTrpcProcedure {
  readonly procedure: string
  readonly kind: 'mutation' | 'query'
  readonly origin: string
  readonly method: string
  readonly path: string
}

export interface BriefingRolePremise {
  /** `policy_lead`: a white-box missing-guard lead; `session_premise`: a session host premise no lead covers. */
  readonly source: 'policy_lead' | 'session_premise'
  readonly leadId: string
  readonly operationKey: string
  readonly requiredRoles: readonly string[]
  readonly reason: MissingRoleGuardLead['reason'] | IntraTenantRolePremise['kind']
  readonly confidence: MissingRoleGuardLead['confidence']
  /** True when `buildHostRolePremisesFromPolicy` (the kernel's premise builder) accepts the lead's premise. */
  readonly hostVerified: boolean
  readonly file: string
  readonly line: number
}

export interface ProtocolSurface {
  readonly serverActions: readonly BriefingServerAction[]
  readonly trpcProcedures: readonly BriefingTrpcProcedure[]
  readonly graphqlMounts: readonly string[]
  readonly graphqlOperations: readonly GraphqlOperationAtMount[]
  readonly tenantHeaders: readonly StaticTenantHeaderHint[]
  readonly rolePremises: readonly BriefingRolePremise[]
}

export interface ProtocolSurfaceInput {
  readonly routes: readonly GridRoute[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly serverActions?: readonly RuntimeServerAction[]
  readonly observedTenantHeaders?: readonly string[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly repoDir?: string | null
  /** Precomputed AuthXRay report for `repoDir` (skips a re-scan in the shared route enrichment). */
  readonly authXRay?: AuthXRayReport | null
}

export type BriefingSection =
  | 'server_actions'
  | 'trpc_procedures'
  | 'graphql_operations'
  | 'tenant_headers'
  | 'role_premises'

export interface TurnOneBriefingStats {
  readonly chars: number
  /** Rows rendered per section. */
  readonly listed: Readonly<Record<BriefingSection, number>>
  /** Rows dropped per section by the character budget; the full list stays in `repo_search`. */
  readonly truncated: Readonly<Record<BriefingSection, number>>
  readonly charBudgetHit: boolean
}

const TRPC_PROCEDURE_RE = /\/trpc\/([^?#]+)/
const TRPC_SCHEME = 'trpc:'
const TRPC_SUFFIX = '#trpc:'
const TRPC_MOUNT_PARAM_START = new Set(['{', '[', ':', '$', '*'])
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE', 'MUTATION'])

/**
 * Procedure list of every canonical tRPC route form the extractors emit: `/api/trpc/<proc>` / `/trpc/<proc>` (live +
 * enriched static), `trpc:<proc>` (static route matrix), and `<mount>#trpc:<proc>` (Operation IR suffix).
 */
function trpcProceduresOfRoute(pathTemplate: string): string | undefined {
  const t = pathTemplate.trim()
  if (t.startsWith(TRPC_SCHEME)) return t.slice(TRPC_SCHEME.length).split(/[?#]/)[0]
  const suffix = t.indexOf(TRPC_SUFFIX)
  if (suffix >= 0) return t.slice(suffix + TRPC_SUFFIX.length).split(/[?#]/)[0]
  return isTrpcPath(t) ? TRPC_PROCEDURE_RE.exec(t)?.[1] : undefined
}

function surfaceTrpcProcedures(routes: readonly GridRoute[]): BriefingTrpcProcedure[] {
  const out = new Map<string, BriefingTrpcProcedure>()
  // A bare static `trpc:<proc>` row renders on the SAME resolved live mount the matrix sweep sends to.
  const mount = resolveTrpcMountPrefix(routes).primary
  for (const r of routes) {
    if (r.isAuthInfra) continue
    const raw = trpcProceduresOfRoute(r.pathTemplate)
    if (raw === undefined) continue
    const method = r.method.toUpperCase()
    const kind = r.isMutation || MUTATING_METHODS.has(method) ? 'mutation' : 'query'
    for (const procedure of (raw ?? '').split(',').map(p => p.trim())) {
      const key = `${r.origin}|${kind}|${procedure}`
      // A catch-all mount (`/api/trpc/{trpc}`, `[trpc]`, `:path`, `$trpc`) is a handler, never a procedure.
      if (!procedure || TRPC_MOUNT_PARAM_START.has(procedure[0]!) || out.has(key)) continue
      const path = r.pathTemplate.trim().startsWith(TRPC_SCHEME)
        ? `${mount}/${procedure}`
        : r.pathTemplate
      out.set(key, { procedure, kind, origin: r.origin, method, path })
    }
  }
  return [...out.values()].sort(
    (a, b) => cmp(a.kind, b.kind) || cmp(a.procedure, b.procedure) || cmp(a.origin, b.origin),
  )
}

function sessionPremiseRow(p: IntraTenantRolePremise): BriefingRolePremise {
  const where =
    p.kind === 'whitebox_guard'
      ? { file: p.file, line: p.line }
      : { file: p.kind === 'schema_role_annotation' ? p.schemaRef : '', line: 0 }
  return {
    source: 'session_premise',
    leadId: `premise:${p.kind}:${p.operationKey}:${p.requiredRole}`,
    operationKey: p.operationKey,
    requiredRoles: [p.requiredRole],
    reason: p.kind,
    confidence: 'high',
    hostVerified: p.hostVerified,
    ...where,
  }
}

function surfaceRolePremises(
  leads: readonly MissingRoleGuardLead[],
  sessionPremises: readonly IntraTenantRolePremise[],
): BriefingRolePremise[] {
  const out: BriefingRolePremise[] = leads.map(lead => {
    const host = buildHostRolePremisesFromPolicy([lead.rolePremise])[0]
    return {
      source: 'policy_lead',
      leadId: lead.id,
      operationKey: host?.operationKey ?? lead.routeHint ?? lead.operationHint,
      requiredRoles: [...lead.requiredRoles],
      reason: lead.reason,
      confidence: lead.confidence,
      hostVerified: host !== undefined,
      file: lead.file,
      line: lead.line,
    }
  })
  const covered = new Set(
    out.flatMap(p => p.requiredRoles.map(r => `${p.operationKey}|${r}`.toLowerCase())),
  )
  for (const p of sessionPremises) {
    const key = `${p.operationKey}|${p.requiredRole}`.toLowerCase()
    if (covered.has(key)) continue
    covered.add(key)
    out.push(sessionPremiseRow(p))
  }
  const rank = (p: BriefingRolePremise): number =>
    (p.hostVerified ? 0 : 4) +
    (p.confidence === 'high' ? 0 : 2) +
    (p.reason === 'privileged_sibling_divergence' ? 0 : 1)
  return out.sort(
    (a, b) => rank(a) - rank(b) || cmp(a.operationKey, b.operationKey) || cmp(a.leadId, b.leadId),
  )
}

/**
 * Resolve the host-known protocol surfaces through the SAME primitives the `--no-llm` matrix sweep uses
 * (`mergeServerActions` + `bindServerActionsToPolicyLeads`, `withSuffixGraphqlOperations` via `resolveGraphqlSurface`,
 * `resolveStaticTenantHeaderSurface`, `buildHostRolePremisesFromPolicy`), so the agentic briefing can never silently
 * drop a capability the deterministic floor sees. Output order is stable (no input-order or locale dependence).
 */
export function buildProtocolSurface(input: ProtocolSurfaceInput): ProtocolSurface {
  const actions = mergeServerActions(input.serverActions, getDiscoveredServerActions(input.routes))
  const leads = input.policyLeads ? bindServerActionsToPolicyLeads(input.policyLeads, actions) : []
  const boundIds = new Set(
    leads.map(l => l.nextActionId?.trim().toLowerCase()).filter((id): id is string => !!id),
  )
  const serverActions = actions
    .map(a => {
      const page = a.pageRoute ?? a.pagePath
      return {
        actionId: a.actionId,
        origin: a.origin,
        ...(a.exportName ? { exportName: a.exportName } : {}),
        ...(page ? { page } : {}),
        policyBound: boundIds.has(a.actionId.trim().toLowerCase()),
      }
    })
    .sort(
      (a, b) =>
        Number(b.policyBound) - Number(a.policyBound) ||
        cmp(a.page ?? '', b.page ?? '') ||
        cmp(a.actionId, b.actionId),
    )
  const graphql = resolveGraphqlSurface({
    routes: input.routes,
    ...(input.sdlOperations ? { sdlOperations: input.sdlOperations } : {}),
    ...(input.policyLeads ? { policyLeads: input.policyLeads } : {}),
  })
  // Observed ledger header names merge exactly as `planTenantHeaderSwapSlots` merges them with the static scan.
  const tenant = resolveStaticTenantHeaderSurface({
    repoDir: input.repoDir ?? null,
    ...(input.observedTenantHeaders ? { staticHeaders: input.observedTenantHeaders } : {}),
  })
  return Object.freeze({
    serverActions: Object.freeze(serverActions),
    trpcProcedures: Object.freeze(surfaceTrpcProcedures(trpcSurfaceRoutes(input))),
    graphqlMounts: Object.freeze([...graphql.mounts]),
    graphqlOperations: Object.freeze([...graphql.operations]),
    tenantHeaders: Object.freeze([...tenant.hints]),
    rolePremises: Object.freeze(surfaceRolePremises(leads, input.hostRolePremises ?? [])),
  })
}

/**
 * Routes the tRPC surface reads: with a repo, the SAME `enrichMatrixSweepRoutes` primitive the `--no-llm` sweep runs
 * (static `trpc:<proc>` procedures projected onto the app's live `/api/trpc` or `/trpc` mount), so the agentic
 * briefing never lists `0` procedures for a tRPC app whose procedures only the static extractor sees.
 */
function trpcSurfaceRoutes(input: ProtocolSurfaceInput): readonly GridRoute[] {
  if (!input.repoDir) return input.routes
  return enrichMatrixSweepRoutes({
    baseRoutes: input.routes,
    primaryOrigin: input.routes.find(r => !r.isAuthInfra)?.origin ?? input.routes[0]?.origin,
    repoDir: input.repoDir,
    ...(input.authXRay !== undefined ? { precomputedAuthXRay: input.authXRay } : {}),
  })
}

/** Round-robin GraphQL ops across mounts (mutations first per mount) so a non-default mount is never crowded out. */
function interleaveByMount(ops: readonly GraphqlOperationAtMount[]): GraphqlOperationAtMount[] {
  const byMount = new Map<string, GraphqlOperationAtMount[]>()
  for (const op of ops) byMount.set(op.mount, [...(byMount.get(op.mount) ?? []), op])
  const queues = [...byMount.keys()].sort().map(m => byMount.get(m)!)
  const out: GraphqlOperationAtMount[] = []
  for (let i = 0; out.length < ops.length; i += 1) for (const q of queues) if (q[i]) out.push(q[i]!)
  return out
}

function briefingSections(
  surface: ProtocolSurface,
): ReadonlyArray<{ section: BriefingSection; title: string; rows: string[] }> {
  const mounts = surface.graphqlMounts.join(', ')
  return [
    {
      section: 'role_premises',
      title: 'Role premises (white-box sibling RBAC guard diffs; host-verified bind the kernel)',
      rows: surface.rolePremises.map(
        p =>
          `${p.hostVerified ? 'host-verified' : 'lead'} ${p.operationKey} requires ${p.requiredRoles.join('|')} ` +
          `(${p.reason}, ${p.confidence})${p.file ? ` @ ${p.file}${p.line > 0 ? `:${p.line}` : ''}` : ''}`,
      ),
    },
    {
      section: 'server_actions',
      title: 'Next.js Server Actions (POST <page> with header Next-Action: <id>)',
      rows: surface.serverActions.map(
        a =>
          `${a.page ?? '/'} next-action=${a.actionId}${a.exportName ? ` export=${a.exportName}` : ''}` +
          `${a.policyBound ? ' [role-guard lead]' : ''} @ ${a.origin}`,
      ),
    },
    {
      section: 'trpc_procedures',
      title: 'tRPC procedures',
      rows: surface.trpcProcedures.map(
        t => `${t.kind} ${t.procedure} -> ${t.method} ${t.origin}${t.path}`,
      ),
    },
    {
      section: 'graphql_operations',
      title: `GraphQL operations (mounts: ${mounts || 'none'})`,
      rows: interleaveByMount(surface.graphqlOperations).map(
        op => `${op.mount} ${op.type === 'Mutation' ? 'mutation' : 'query'} ${op.field}`,
      ),
    },
    {
      section: 'tenant_headers',
      title: 'Tenant-context headers (swap per persona for cross-tenant checks)',
      rows: surface.tenantHeaders.map(
        h =>
          `${h.headerName} ${h.files.length > 0 ? `read in ${h.files.join(', ')}` : 'observed on live persona traffic'}` +
          (h.routeHints.length > 0 ? `; route hints ${h.routeHints.join(', ')}` : ''),
      ),
    },
  ]
}

const zeroCounts = (): Record<BriefingSection, number> => ({
  server_actions: 0,
  trpc_procedures: 0,
  graphql_operations: 0,
  tenant_headers: 0,
  role_premises: 0,
})

/**
 * Deterministic Turn-1 briefing: a pure function of the frozen surface (stable sort, no clocks / counters / per-turn
 * state), so the same run renders byte-identical text for every worker and every turn (provider prefix-cache hits).
 * Bounded only by the one-page character budget (`maxMapChars`): rows are allocated round-robin across sections so a
 * large section never crowds out a small one, and every row the budget drops is counted in `truncated`.
 */
export function renderTurnOneBriefing(
  surface: ProtocolSurface,
  maxChars: number,
): { readonly text: string; readonly stats: TurnOneBriefingStats } {
  const listed = zeroCounts()
  const truncated = zeroCounts()
  const all = briefingSections(surface).filter(s => s.rows.length > 0)
  if (all.length === 0) {
    return { text: '', stats: { chars: 0, listed, truncated, charBudgetHit: false } }
  }
  const title =
    '# Turn-1 Action/World Briefing (host-known surfaces; hypotheses until verified live)'
  const footer =
    'Full lists: repo_search kinds [role_premise, server_action, live_route, sdl_operation, tenant_header].'
  const lineCost = (line: string): number => line.length + 1
  const moreLine = (n: number): string => `- …+${n} more`
  // Fixed cost per kept section: its header plus a worst-case "+N more" line, so row allocation never overruns.
  let remaining = maxChars - title.length - lineCost(footer)
  let charBudgetHit = false
  const kept: Array<(typeof all)[number] & { header: string }> = []
  for (const s of all) {
    const header = `## ${s.title} (${s.rows.length})`
    const fixed = lineCost(header) + lineCost(moreLine(s.rows.length))
    if (charBudgetHit || fixed > remaining) {
      charBudgetHit = true
      truncated[s.section] = s.rows.length
      continue
    }
    remaining -= fixed
    kept.push({ ...s, header })
  }
  // Round-robin row allocation: a section closes at its first row that no longer fits (rows stay a ranked prefix).
  const open = new Set(kept.map(s => s.section))
  for (let i = 0; open.size > 0; i += 1) {
    for (const s of kept) {
      if (!open.has(s.section)) continue
      const row = s.rows[i]
      if (row === undefined) {
        open.delete(s.section)
        continue
      }
      const cost = lineCost(`- ${row}`)
      if (cost > remaining) {
        charBudgetHit = true
        open.delete(s.section)
        continue
      }
      remaining -= cost
      listed[s.section] += 1
    }
  }
  const lines = [title]
  for (const s of kept) {
    lines.push(s.header, ...s.rows.slice(0, listed[s.section]).map(row => `- ${row}`))
    truncated[s.section] = s.rows.length - listed[s.section]
    if (truncated[s.section] > 0) lines.push(moreLine(truncated[s.section]))
  }
  lines.push(footer)
  const text = lines.join('\n')
  return { text, stats: { chars: text.length, listed, truncated, charBudgetHit } }
}

/** Op-suffixed route template of a GraphQL operation (`/graphql#gql:mutation:updateOrder`), the live-route form. */
export function graphqlOpTemplate(op: GraphqlOperationAtMount): string {
  return `${op.mount}#gql:${op.type === 'Mutation' ? 'mutation' : 'query'}:${op.field}`
}
