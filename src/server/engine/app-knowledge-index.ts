/**
 * C17 read-only App Knowledge Index (Move 4, seam C17-E9).
 *
 * Aggregates the host-known static + Phase-0 picture of the target (live routes, AuthXRay routes and guard
 * asymmetries, ORM data-access obligations, policy role premises, GraphQL SDL operations, Next.js Server
 * Actions, CodeGraph route-handler bindings) and the run session's ONE `SessionStaticSurface` (route IR,
 * route-bound sink hypotheses, every static `'use server'` export incl. source-only ones) into:
 *
 *   - a risk-ranked **T=0 Architecture Map** every swarm worker sees in its stable prefix (sink hypotheses first);
 *   - per-unit sink dossiers (`buildUnitSinkDossier`) injected into each hunter's kickoff;
 *   - a structured `queryAppKnowledgeIndex(index, query)` lookup that backs the worker `repo_search` tool.
 *
 * Rendering is bounded only by the physical context-window ceiling `APP_KNOWLEDGE_BRIEFING_MAX_CHARS`
 * (`run-safety-budgets.ts`), allocated across map lanes by `allocatePromptBudget`; every row it drops is counted
 * and stays reachable via `repo_search`.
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
  type PolicyModel,
} from '../discovery/audit/policy-model-extractor.ts'
import type { CodeGraphStats, RouteHandlerBinding } from '../discovery/graph/code-graph-port.ts'
import type { CompiledSinkHypothesis } from '../discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/index.ts'
import { APP_KNOWLEDGE_BRIEFING_MAX_CHARS } from '../run-safety-budgets.ts'
import { renderTurnOneBriefing, type TurnOneBriefingStats } from './app-knowledge-briefing.ts'
import {
  pairStaticServerActions,
  staticHttpRoutes,
  type SourceOnlyActionDraft,
} from './app-knowledge-static-ops.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { rankGraphqlOperations, type RankedGraphqlOperation } from './graphql-op-priority.ts'
import { resolveGraphqlSurface, type GraphqlOperationAtMount } from './matrix-sweep-graphql-ops.ts'
import { enrichMatrixSweepRoutes } from './static-obligation-sweep.ts'
import { isTrpcPath } from './matrix-sweep-protocol-slots.ts'
import {
  resolveStaticTenantHeaderSurface,
  type StaticTenantHeaderHint,
} from './matrix-sweep-tenant-headers.ts'
import { mergeServerActions } from './next-action-hydrate.ts'
import { allocatePromptBudget, architectureMapLanes, promptLineChars } from './prompt-budget.ts'
import type { PromptBudgetAllocatedEvent } from './prompt-budget.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'
import { routeModuleOf, sinkHypothesisRisk } from './swarm-blackboard.ts'
import { orderHypothesisUnitsByFamilyDiversity } from './swarm-hypothesis-unit-order.ts'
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
  | 'sink_hypothesis'

/**
 * Structural subset of the run session's `SessionStaticSurface` (`orchestration/session-static-surface.ts`) the index
 * consumes: the scoped route IR, route-bound sink hypotheses, and the static Server Action pairing (live + source-only).
 */
export interface AppKnowledgeStaticSurface {
  readonly routeIr: readonly RouteGuardIRRecord[]
  readonly sinkHypotheses: readonly CompiledSinkHypothesis[]
  readonly serverActions: { readonly sourceOnly: readonly SourceOnlyActionDraft[] }
  readonly advisoryPolicyLeads?: AdvisoryPolicyLeads | null
}

/** Advisory policy leads (weak-guard tiers, cross-file cohort / lattice leads): `repo_search` reference, never premises. */
export type AdvisoryPolicyLeads = Partial<Pick<PolicyModel, 'guardLevelLeads' | 'cohortLeads'>>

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
  /** `static_route`: the source declares no route / mount guard at all (empty guard chain). */
  readonly unguarded?: boolean
}

export interface AppKnowledgeIndexInput {
  readonly routes: readonly GridRoute[]
  readonly authXRay?: AuthXRayReport | null
  readonly obligations?: readonly DataAccessObligation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  /** Advisory leads (indexed as `guard_asymmetry` reference rows only); falls back to the static surface's. */
  readonly advisoryPolicyLeads?: AdvisoryPolicyLeads | null
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly serverActions?: readonly RuntimeServerAction[]
  /** Static route-IR records (App Router `route.ts` / HTTP handlers + page-bound `'use server'` actions, with `file:line`). */
  readonly staticRoutes?: readonly RouteGuardIRRecord[]
  /** The run session's static surface: its route IR supersedes `staticRoutes`; sink hypotheses + source-only actions. */
  readonly staticSurface?: AppKnowledgeStaticSurface | null
  readonly codeGraph?: {
    readonly stats: CodeGraphStats
    readonly routeHandlers?: readonly RouteHandlerBinding[]
  } | null
  /** Tenant-context header names observed on live persona traffic (`PersonaObjectLedger`), as the sweep planner merges. */
  readonly observedTenantHeaders?: readonly string[]
  /** The session's full host role premises (`buildHostRolePremisesFromPolicy` over every policy role premise). */
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  /** Character budget shared by the architecture map and the Turn-1 briefing (default: the context-window ceiling). */
  readonly maxMapChars?: number
  /** Structured `swarm.prompt_budget.allocated` telemetry of the architecture map's lane allocation. */
  readonly onPromptBudget?: (event: PromptBudgetAllocatedEvent) => void
}

export interface AppKnowledgeIndexStats {
  readonly byKind: Readonly<Partial<Record<AppKnowledgeKind, number>>>
  readonly origins: readonly string[]
  /** Static `'use server'` exports indexed (paired with a live Next-Action id + source-only). */
  readonly staticActionsCount: number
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

export const DEFAULT_APP_KNOWLEDGE_QUERY_LIMIT = 20 // kovo-cap: render:repo-search-result-page
const MAX_QUERY_LIMIT = 100 // kovo-cap: render:repo-search-result-page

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

const staticRoutesOf = (input: AppKnowledgeIndexInput): readonly RouteGuardIRRecord[] | undefined =>
  input.staticSurface?.routeIr ?? input.staticRoutes

function collectDrafts(input: AppKnowledgeIndexInput, surface: ProtocolSurface): Draft[] {
  const drafts: Draft[] = []
  // Sink hypotheses lead the index (risk-ranked): kernel leads with the sink `file:line`, never findings.
  for (const h of surface.sinkHypotheses) {
    const params = h.unboundParams.length > 0 ? ` unbound=${h.unboundParams.join(',')}` : ''
    // Entrypoint, guarded sibling and dispatch-guard request shape reach architectureMap + repo_search verbatim.
    const distinctEntry =
      h.entrypointFile && (h.entrypointFile !== h.file || h.entrypointLine !== h.line)
    const entry = distinctEntry ? ` entry=${h.entrypointFile}:${h.entrypointLine}` : ''
    const sibling = h.guardedSibling ? ` [guarded sibling: ${h.guardedSibling}]` : ''
    const shape = h.requestShapeHint ? ` [request shape: ${h.requestShapeHint}]` : ''
    drafts.push({
      id: `sink:${h.id}`,
      kind: 'sink_hypothesis',
      module: routeModuleOf(h.operationKey),
      ...at(h.file, h.line),
      summary:
        `${h.kind} ${h.operationKey}${entry} hops=${h.hops}${params} oracle=${h.suggestedOracle}: ` +
        `${h.summary}${sibling}${shape}`,
    })
  }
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
      ...(r.guards.length === 0 ? { unguarded: true } : {}),
    })
  }
  // Route-IR HTTP handlers (App Router `route.ts`, Pages API, mounted routers) the AuthXRay pass did not already list.
  for (const r of staticHttpRoutes(staticRoutesOf(input), input.authXRay?.routes ?? [])) {
    drafts.push({
      id: `ir:${r.sourceFile}:${r.line}:${r.opKey}`,
      kind: 'static_route',
      method: r.method,
      pathTemplate: r.pathTemplate,
      ...at(r.sourceFile, r.line),
      summary: `${r.framework} ${r.method} ${r.pathTemplate} guards=${r.guardChain.join(',') || 'none'}`,
      ...(r.guardChain.length === 0 ? { unguarded: true } : {}),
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
  drafts.push(
    ...advisoryDrafts(input.advisoryPolicyLeads ?? input.staticSurface?.advisoryPolicyLeads),
  )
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
  const resolvers = graphqlResolverSources(staticRoutesOf(input))
  for (const op of surface.graphqlOperations) {
    // The backend `@Resolver` source (route IR) binds the op to its domain file; then the SDL field; then the mount.
    const src =
      resolvers.get(`${op.type}:${op.field}`.toUpperCase()) ??
      sdlByKey.get(`${op.type}:${op.field}`)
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
  const actionSources = pairStaticServerActions(input.serverActions ?? [], staticRoutesOf(input))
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
  for (const d of input.staticSurface?.serverActions.sourceOnly ?? actionSources.sourceOnly)
    drafts.push({ ...d, kind: 'server_action' })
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

/** GraphQL route-IR records (`#gql:<field>` on its resolver file) keyed `TYPE:FIELD` (upper-cased). */
function graphqlResolverSources(
  routes: readonly RouteGuardIRRecord[] | undefined,
): Map<string, { readonly file: string; readonly line: number }> {
  const out = new Map<string, { readonly file: string; readonly line: number }>()
  for (const r of routes ?? []) {
    const key = `${r.method}:${r.pathTemplate.replace('#gql:', '')}`.toUpperCase()
    if (r.protocol === 'graphql' && !out.has(key))
      out.set(key, { file: r.sourceFile, line: r.line })
  }
  return out
}

/** Advisory weak-guard / cohort leads as `guard_asymmetry` reference rows (never role premises or queue work). */
function advisoryDrafts(leads: AdvisoryPolicyLeads | null | undefined): Draft[] {
  const guard = (leads?.guardLevelLeads ?? []).map(l => ({
    id: `guard_level:${l.id}`,
    kind: 'guard_asymmetry' as const,
    pathTemplate: l.routeHint,
    ...at(l.file, l.line, l.enclosingSymbol),
    summary: `advisory guard_level_lead ${l.sensitivity} ${l.operationHint} guard=${l.guardStrengthTier}`,
  }))
  const cohort = (leads?.cohortLeads ?? []).map(l => ({
    id: `cohort:${l.id}`,
    kind: 'guard_asymmetry' as const,
    pathTemplate: l.routeHint,
    ...at(l.file, l.line, l.enclosingSymbol),
    summary: `advisory ${l.kind} ${l.operationHint} [${l.cohort}]: ${l.summary}`,
  }))
  return [...guard, ...cohort]
}

/** Live action id (lower-cased) -> the static `'use server'` export `file:line` it paired with. */
function pairedLiveSourceMap(
  live: ReturnType<typeof pairStaticServerActions>['live'],
): Map<string, { readonly file: string; readonly line: number }> {
  const out = new Map<string, { readonly file: string; readonly line: number }>()
  for (const { action, source } of live) {
    const id = action.actionId.trim().toLowerCase()
    if (source && id && !out.has(id)) out.set(id, { file: source.file, line: source.line })
  }
  return out
}

/** Build the frozen read-only index (inputs pre-bounded by their own scan budgets; the only I/O is the bounded
 * static tenant-header scan shared with the `--no-llm` planner). */
export function buildAppKnowledgeIndex(input: AppKnowledgeIndexInput): AppKnowledgeIndex {
  const staticRoutes = staticRoutesOf(input)
  const pairing = pairStaticServerActions(input.serverActions ?? [], staticRoutes)
  const sourceOnly = input.staticSurface?.serverActions.sourceOnly ?? pairing.sourceOnly
  const pairedLiveSources = pairedLiveSourceMap(pairing.live)
  // The engine's AuthXRay report carries the repo root the `--no-llm` tenant-header planner scans (seam parity).
  const surface = buildProtocolSurface({
    ...(sourceOnly.length > 0 ? { staticServerActions: sourceOnly } : {}),
    ...(pairedLiveSources.size > 0 ? { pairedLiveSources } : {}),
    ...(input.staticSurface ? { sinkHypotheses: input.staticSurface.sinkHypotheses } : {}),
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
    const entry = { ...d, ...(module ? { module } : {}), tokens: Object.freeze(tokens) }
    entries.push(Object.freeze(entry))
  }
  const byKind: Partial<Record<AppKnowledgeKind, number>> = {}
  for (const e of entries) byKind[e.kind] = (byKind[e.kind] ?? 0) + 1
  const origins = [...new Set(input.routes.map(r => r.origin))].sort()
  const actionRecords = (staticRoutes ?? []).filter(r => r.protocol === 'server_action')
  const staticExports = new Set(actionRecords.map(r => `${r.sourceFile}:${r.line}`)).size
  const stats = Object.freeze({
    byKind: Object.freeze(byKind),
    origins: Object.freeze(origins),
    staticActionsCount: Math.max(staticExports, sourceOnly.length),
  })
  const pageChars = Math.max(400, input.maxMapChars ?? APP_KNOWLEDGE_BRIEFING_MAX_CHARS)
  const architectureMap = allocatePromptBudget(
    pageChars,
    architectureMapLanes(entries, stats, input, routeModuleOf),
    { surface: 'architecture_map', cost: promptLineChars, onAllocated: input.onPromptBudget },
  ).text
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
  /** Static `'use server'` export no harvested live Next-Action id paired with (`actionId` is empty). */
  readonly sourceOnly?: true
  readonly file?: string
  readonly line?: number
  /** Route-bound sink hypotheses whose entrypoint is this action (absent when none). */
  readonly sinkHypotheses?: number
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
  readonly graphqlOperations: readonly RankedGraphqlOperation[]
  readonly tenantHeaders: readonly StaticTenantHeaderHint[]
  readonly rolePremises: readonly BriefingRolePremise[]
  /** Route-bound sink hypotheses, risk-ranked (`sinkHypothesisRisk`); Tier-0 `hyp/*` units + dossiers read these. */
  readonly sinkHypotheses: readonly CompiledSinkHypothesis[]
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
  /** Static `'use server'` exports no live id paired with (`SessionStaticSurface.serverActions.sourceOnly`). */
  readonly staticServerActions?: readonly SourceOnlyActionDraft[]
  /** Live action id (lower-cased) -> paired static export `file:line` (`pairStaticServerActions(...).live`). */
  readonly pairedLiveSources?: ReadonlyMap<string, { readonly file: string; readonly line: number }>
  readonly sinkHypotheses?: readonly CompiledSinkHypothesis[]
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
 * Family-diversified sink hypothesis order (the Tier-0 unit invariant, `orderHypothesisUnitsByFamilyDiversity`, applied
 * per hypothesis): round-robin across sink families, rarest family first, riskiest (`sinkHypothesisRisk`) then `id`
 * within a family. A bulk family (dozens of ORM rows) can never bury a single CWE-306 lead on every downstream surface
 * (index, Turn-1 briefing, architecture map, dossiers). Byte-stable for identical input.
 */
export function orderSinkHypothesesByFamilyDiversity<
  T extends Pick<
    CompiledSinkHypothesis,
    | 'id'
    | 'family'
    | 'hops'
    | 'unboundParams'
    | 'operationKey'
    | 'requestShapeHint'
    | 'routeMatchTier'
  >,
>(hs: readonly T[]): T[] {
  const groups = hs.map(h => ({
    h,
    module: h.id,
    family: h.family,
    risk: sinkHypothesisRisk(h),
    ids: 1,
  }))
  return orderHypothesisUnitsByFamilyDiversity(groups).map(g => g.h)
}

/**
 * Resolve the host-known protocol surfaces through the SAME primitives the `--no-llm` matrix sweep uses
 * (`mergeServerActions` + `bindServerActionsToPolicyLeads`, `withSuffixGraphqlOperations` via `resolveGraphqlSurface`,
 * `resolveStaticTenantHeaderSurface`, `buildHostRolePremisesFromPolicy`), so the agentic briefing can never silently
 * drop a capability the deterministic floor sees. Output order is stable (no input-order or locale dependence).
 */
export function buildProtocolSurface(input: ProtocolSurfaceInput): ProtocolSurface {
  const actions = mergeServerActions(input.serverActions)
  const leads = input.policyLeads ? bindServerActionsToPolicyLeads(input.policyLeads, actions) : []
  const boundIds = new Set(
    leads.map(l => l.nextActionId?.trim().toLowerCase()).filter((id): id is string => !!id),
  )
  const sinkHypotheses = orderSinkHypothesesByFamilyDiversity(input.sinkHypotheses ?? [])
  // Sink hypotheses per action entrypoint: live ids via `#next-action:<id>`, static exports via `file:line`.
  const sinksAt = new Map<string, number>()
  const bump = (key: string): void => void sinksAt.set(key, (sinksAt.get(key) ?? 0) + 1)
  for (const h of sinkHypotheses) {
    if (h.entrypointKind !== 'server_action') continue
    const mark = h.operationKey.indexOf('#next-action:')
    if (mark >= 0) bump(`id:${h.operationKey.slice(mark + '#next-action:'.length).toLowerCase()}`)
    else bump(`at:${h.entrypointFile}:${h.entrypointLine}`)
  }
  const sinkCount = (n: number | undefined) => (n ? { sinkHypotheses: n } : {})
  const live: BriefingServerAction[] = actions.map(a => {
    const page = a.pageRoute ?? a.pagePath
    const id = a.actionId.trim().toLowerCase()
    const src = input.pairedLiveSources?.get(id)
    return {
      actionId: a.actionId,
      origin: a.origin,
      ...(a.exportName ? { exportName: a.exportName } : {}),
      ...(page ? { page } : {}),
      policyBound: boundIds.has(id),
      ...(src ? { file: src.file, line: src.line } : {}),
      ...sinkCount(
        sinksAt.get(`id:${id}`) ?? (src ? sinksAt.get(`at:${src.file}:${src.line}`) : undefined),
      ),
    }
  })
  // Every static `'use server'` export is part of the surface, even when no live Next-Action id was harvested.
  const primaryOrigin =
    input.routes.find(r => !r.isAuthInfra)?.origin ?? input.routes[0]?.origin ?? ''
  const sourceOnly: BriefingServerAction[] = (input.staticServerActions ?? []).map(d => ({
    actionId: '',
    origin: primaryOrigin,
    exportName: d.symbol,
    ...(d.pathTemplate ? { page: d.pathTemplate } : {}),
    policyBound: false,
    sourceOnly: true,
    file: d.file,
    line: d.line,
    ...sinkCount(sinksAt.get(`at:${d.file}:${d.line}`)),
  }))
  // Risk-ranked: role-guard-bound, then sink-bound (more hypotheses first), then live before source-only.
  const risk = (a: BriefingServerAction): number =>
    (a.policyBound ? 1_000 : 0) + (a.sinkHypotheses ?? 0) * 10 + (a.sourceOnly ? 0 : 1)
  const serverActions = [...live, ...sourceOnly].sort(
    (a, b) =>
      risk(b) - risk(a) ||
      cmp(a.page ?? '', b.page ?? '') ||
      cmp(a.actionId || (a.exportName ?? ''), b.actionId || (b.exportName ?? '')) ||
      cmp(a.file ?? '', b.file ?? ''),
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
  const rolePremises = surfaceRolePremises(leads, input.hostRolePremises ?? [])
  // Guard-bound (role-guard lead / role premise) privileged mutations rank first on every downstream surface.
  const graphqlOperations = rankGraphqlOperations(
    graphql.operations,
    input.policyLeads ?? [],
    rolePremises.map(p => p.operationKey),
  )
  return Object.freeze({
    serverActions: Object.freeze(serverActions),
    trpcProcedures: Object.freeze(surfaceTrpcProcedures(trpcSurfaceRoutes(input))),
    graphqlMounts: Object.freeze([...graphql.mounts]),
    graphqlOperations: Object.freeze(graphqlOperations),
    tenantHeaders: Object.freeze([...tenant.hints]),
    rolePremises: Object.freeze(rolePremises),
    sinkHypotheses: Object.freeze(sinkHypotheses),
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

/** Op-suffixed route template of a GraphQL operation (`/graphql#gql:mutation:updateOrder`), the live-route form. */
export function graphqlOpTemplate(op: GraphqlOperationAtMount): string {
  return `${op.mount}#gql:${op.type === 'Mutation' ? 'mutation' : 'query'}:${op.field}`
}
