/**
 * v10 Phase 2: pre-bind `data_access_obligation` leads to the already-discovered static route matrix.
 *
 * The Phase 1 KVM forensics showed obligation dossiers arriving with only `file:line` + enclosing ORM symbol, so the
 * asset owner burned its source-call budget (hundreds of `repo_bash` calls org-wide) mapping symbols to live
 * entrypoints the static matrix already knew. Binding here is deterministic, host-side, and conservative: a lead is
 * bound only to a route of the same app, and an ambiguous cross-file symbol match stays unbound.
 */
import { normalizePathTemplate } from './negative-knowledge.ts'
import { normWorkspaceRel } from './whitebox-shard-paths.ts'

/** Structural subset of `ObligationLeadSummary` (whitebox-dossiers) needed for binding. */
export interface BindableObligation {
  readonly appId?: string; readonly kind: string; readonly file: string; readonly line: number; readonly enclosingSymbol: string
}
/** Structural subset of `StaticRouteSummary` (whitebox-dossiers) needed for binding. */
export interface BindableRoute {
  readonly appId?: string; readonly method: string; readonly path: string; readonly file: string; readonly line?: number
  readonly handler?: string; readonly isServerAction?: boolean; readonly actionId?: string; readonly pagePath?: string
  readonly relatedFiles?: readonly string[]
}

/** How an obligation was pre-bound to a static route (strongest first). */
export type ObligationRouteBindingKind = 'handler_symbol' | 'same_file' | 'symbol_in_app' | 'related_file'
export interface ObligationRouteBinding<R extends BindableRoute = BindableRoute> {
  readonly route: R; readonly kind: ObligationRouteBindingKind; readonly alternates: number
}

const BINDING_RANK: Readonly<Record<ObligationRouteBindingKind, number>> = { handler_symbol: 4, same_file: 3, symbol_in_app: 2, related_file: 1 }
const READ_ONLY_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])

/** Last identifier segment of a symbol / logical op (`Svc.findOne` -> `findone`, `graphql:Mutation.deleteTeam` -> `deleteteam`). */
function symbolTail(raw: string | undefined): string | undefined {
  const tail = raw?.trim().split(/[.:#/]+/).filter(Boolean).pop()?.toLowerCase()
  return tail && /^[a-z_$][\w$]*$/.test(tail) ? tail : undefined
}
const routeSymbolTail = (r: BindableRoute): string | undefined => symbolTail(r.handler) ?? (r.path.startsWith('/') ? undefined : symbolTail(r.path))

/**
 * Cross-match an obligation against static routes. Tiers (strongest first): the route's handler / logical op names
 * the obligation's enclosing symbol in the same or a resolved handler file (`handler_symbol`); the nearest route
 * declared at or above the obligation line in the same file, or the file's only route (`same_file`); a unique
 * handler-symbol match elsewhere in the same app (`symbol_in_app`); the obligation file reached through a route's
 * resolved handler files (`related_file`). Ties prefer a state-changing method for write obligations, then path order.
 */
export function bindObligationToStaticRoute<R extends BindableRoute>(o: BindableObligation, routes: readonly R[]): ObligationRouteBinding<R> | undefined {
  const file = normWorkspaceRel(o.file), sym = symbolTail(o.enclosingSymbol), appId = o.appId?.trim().toLowerCase()
  if (!file || routes.length === 0) return undefined
  const sameApp = (r: R): boolean => !appId || !r.appId || r.appId.trim().toLowerCase() === appId
  const related = (r: R): boolean => (r.relatedFiles ?? []).some(f => normWorkspaceRel(f) === file)
  const candidates: Array<{ readonly route: R; readonly kind: ObligationRouteBindingKind }> = []
  for (const r of routes) {
    if (!sameApp(r) || !sym || routeSymbolTail(r) !== sym) continue
    candidates.push({ route: r, kind: normWorkspaceRel(r.file) === file || related(r) ? 'handler_symbol' : 'symbol_in_app' })
  }
  const inFile = routes.filter(r => sameApp(r) && normWorkspaceRel(r.file) === file)
  const preceding = inFile.filter(r => typeof r.line === 'number' && r.line > 0 && r.line <= o.line)
  const nearestLine = preceding.reduce((m, r) => Math.max(m, r.line ?? 0), 0)
  for (const r of preceding.length > 0 ? preceding.filter(r => r.line === nearestLine) : inFile.length === 1 ? inFile : []) candidates.push({ route: r, kind: 'same_file' })
  for (const r of routes) if (sameApp(r) && related(r)) candidates.push({ route: r, kind: 'related_file' })
  if (candidates.length === 0) return undefined
  const best = Math.max(...candidates.map(c => BINDING_RANK[c.kind]))
  const top = [...new Map(candidates.filter(c => BINDING_RANK[c.kind] === best).map(c => [`${c.route.method} ${c.route.path} ${c.route.file}`, c] as const)).values()]
  // A cross-file symbol match is only trusted when unique (common names like `update` would otherwise mis-bind).
  if (top[0]!.kind === 'symbol_in_app' && top.length > 1) return undefined
  const wantsWrite = o.kind !== 'unscoped_entity_lookup'
  const methodRank = (r: R): number => (READ_ONLY_METHODS.has(r.method.trim().toUpperCase()) === wantsWrite ? 1 : 0)
  top.sort((a, b) => methodRank(a.route) - methodRank(b.route) || (a.route.path < b.route.path ? -1 : a.route.path > b.route.path ? 1 : 0))
  return { route: top[0]!.route, kind: top[0]!.kind, alternates: top.length - 1 }
}

/** Route-bound dossier fields for an obligation (empty object when no static route matches). */
export interface ObligationRouteFields {
  readonly method?: string; readonly pathTemplate?: string; readonly routeOrAction?: string; readonly relatedFiles?: readonly string[]
  readonly actionId?: string; /** Human-facing entrypoint label + binding provenance for the dossier hint / detail. */ readonly entry?: string
  readonly bindingNote?: string; readonly bindingKind?: ObligationRouteBindingKind
}

/**
 * Concrete HTTP routes bind `method` + `pathTemplate`; a Server Action binds its page path + action id; logical ops
 * (tRPC / GraphQL) bind `routeOrAction` only (never an invented HTTP path).
 */
export function obligationRouteFields(o: BindableObligation, routes: readonly BindableRoute[]): ObligationRouteFields {
  const binding = bindObligationToStaticRoute(o, routes)
  if (!binding) return {}
  const r = binding.route, method = r.method.trim().toUpperCase() || 'POST'
  const pathTemplate = r.path.startsWith('/') ? normalizePathTemplate(r.path) : r.isServerAction && r.pagePath ? normalizePathTemplate(r.pagePath) : undefined
  const routeOrAction = `${method} ${pathTemplate ?? r.path}`
  const actionId = r.isServerAction && r.actionId ? r.actionId : undefined
  const ownFile = normWorkspaceRel(o.file)
  // kovo-cap: render:dossier-related-files-list
  const relatedFiles = [...new Set([r.file, ...(r.relatedFiles ?? [])].map(normWorkspaceRel).filter(f => f && f !== ownFile))].slice(0, 8)
  const entry = `${routeOrAction}${actionId ? ` (Server Action ${actionId})` : ''}`
  return {
    ...(pathTemplate ? { method, pathTemplate } : {}), routeOrAction, ...(relatedFiles.length ? { relatedFiles } : {}), ...(actionId ? { actionId } : {}),
    entry, bindingKind: binding.kind, bindingNote: `route=${entry} (bound: ${binding.kind}${binding.alternates ? `, +${binding.alternates} alt` : ''})`,
  }
}
