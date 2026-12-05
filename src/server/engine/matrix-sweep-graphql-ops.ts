/**
 * Code-first GraphQL operations for the matrix sweep (layer `v9`).
 * NestJS / code-first schemas ship no SDL file, so their root operations reach the sweep only as operation suffixes on
 * AST routes and policy-lead route hints (`POST /graphql#gql:query:company`, `POST /metadata#deleteFoo`). This module
 * lifts those suffixes into SDL-equivalent `GraphqlSdlOperation`s (with the owning transport endpoint recorded in `file`)
 * and collapses suffixed routes onto one transport row per endpoint, so every sweep stage (baseline seeding, slot planning,
 * victim-canary seeding, confirmation) consumes one merged operation list instead of a per-stage reparse.
 */
import type { GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { GridRoute } from './proxy-grid.ts'

const GQL_TRANSPORT_PATH_RE = /^\/(?:api\/)?(?:graphql|gql|graphiql|graphql-api|metadata)$/i
const GQL_OP_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/
const ROUTE_HINT_RE = /^(?:GET|POST)\s+(\/\S+)$/i
const MUTATION_VERB_RE = /^(?:create|update|upsert|delete|remove|destroy|add|set|insert|invite|revoke|rotate|reset|enable|disable|activate|deactivate|archive|restore|transfer|assign|unassign)(?=[A-Z0-9_]|$)/
const MUTATION_VERB_B_RE = /^(?:accept|approve|reject|generate|initiate|verify|validate|change|edit|save|submit|import|merge|move|duplicate|publish|unpublish|send|cancel|renew|link|unlink|grant|toggle|mark|upload|sync|connect|disconnect)(?=[A-Z0-9_]|$)/
/** Upper bound on ops lifted from one route table (hostile / huge schemas stay bounded; SDL ops always win dedup). */
export const MAX_SUFFIX_GRAPHQL_OPERATIONS = 5_000

const isMutationName = (name: string): boolean => MUTATION_VERB_RE.test(name) || MUTATION_VERB_B_RE.test(name)

/** Parse `<transport>#gql:<kind>:<f1>,<f2>` or `<transport>#<opName>` into ops; `null` when not a GraphQL operation suffix. */
export function parseGraphqlOperationSuffix(rawPath: string): { readonly transportPath: string; readonly ops: ReadonlyArray<{ type: 'Query' | 'Mutation'; field: string }> } | null {
  const hashIdx = rawPath.indexOf('#'); if (hashIdx <= 0) return null
  const transportPath = (rawPath.slice(0, hashIdx).split('?')[0] ?? '').trim(), suffix = rawPath.slice(hashIdx + 1).trim()
  if (!GQL_TRANSPORT_PATH_RE.test(transportPath) || !suffix) return null
  if (suffix.startsWith('gql:')) {
    const [kind = '', fields = ''] = suffix.slice(4).split(':', 2), lk = kind.toLowerCase()
    if (lk !== 'query' && lk !== 'mutation') return null
    const ops = fields.split(',').map(f => f.trim()).filter(f => GQL_OP_NAME_RE.test(f) && !f.startsWith('__')).map(field => ({ type: lk === 'query' ? 'Query' as const : 'Mutation' as const, field }))
    return ops.length > 0 ? { transportPath, ops } : null
  }
  if (!GQL_OP_NAME_RE.test(suffix) || suffix.startsWith('__')) return null
  return { transportPath, ops: [{ type: isMutationName(suffix) ? 'Mutation' : 'Query', field: suffix }] }
}

/** Lift route / policy-lead operation suffixes into SDL-equivalent ops (`file` = owning transport path, e.g. `/metadata`). */
export function deriveSuffixGraphqlOperations(routes: readonly GridRoute[], policyLeads?: readonly MissingRoleGuardLead[]): GraphqlSdlOperation[] {
  const out: GraphqlSdlOperation[] = [], seen = new Set<string>()
  const take = (raw: string): void => {
    const parsed = parseGraphqlOperationSuffix(raw); if (!parsed) return
    for (const op of parsed.ops) {
      const k = `${op.type}:${op.field}`
      if (seen.has(k) || out.length >= MAX_SUFFIX_GRAPHQL_OPERATIONS) continue
      seen.add(k); out.push({ type: op.type, field: op.field, file: parsed.transportPath, line: 0 })
    }
  }
  for (const r of routes) take(r.pathTemplate)
  for (const lead of policyLeads ?? []) { const m = lead.routeHint ? ROUTE_HINT_RE.exec(lead.routeHint.trim()) : null; if (m) take(m[1]!) }
  return out
}

/** Collapse operation-suffixed GraphQL routes onto one transport row per `origin method endpoint` (first row wins). */
export function collapseSuffixedGraphqlRoutes(routes: readonly GridRoute[]): GridRoute[] {
  if (!routes.some(r => parseGraphqlOperationSuffix(r.pathTemplate))) return [...routes]
  const out: GridRoute[] = [], seen = new Set<string>()
  for (const r of routes) {
    const parsed = parseGraphqlOperationSuffix(r.pathTemplate), pathTemplate = parsed?.transportPath ?? r.pathTemplate
    const key = `${r.origin.trim().toLowerCase()} ${r.method.toUpperCase()} ${pathTemplate}`
    if (seen.has(key)) continue
    seen.add(key); out.push(parsed ? { ...r, routeKey: key, pathTemplate } : r)
  }
  return out
}

/**
 * Single sweep-stage entry: merge suffix-derived ops into `sdlOperations` (SDL first, deduped by `type:field`) and hand back
 * transport-only routes. Idempotent, so every stage may call it on its own deps without double counting.
 */
export function withSuffixGraphqlOperations<T extends { readonly routes?: readonly GridRoute[]; readonly sdlOperations?: readonly GraphqlSdlOperation[]; readonly policyLeads?: readonly MissingRoleGuardLead[] }>(deps: T): T {
  const routes = deps.routes ?? [], derived = deriveSuffixGraphqlOperations(routes, deps.policyLeads)
  const collapsed = collapseSuffixedGraphqlRoutes(routes), routesChanged = collapsed.length !== routes.length || collapsed.some((r, i) => r !== routes[i])
  const sdl = deps.sdlOperations ?? [], have = new Set(sdl.map(op => `${op.type}:${op.field}`)), extra = derived.filter(op => !have.has(`${op.type}:${op.field}`))
  if (extra.length === 0 && !routesChanged) return deps
  return { ...deps, ...(deps.routes ? { routes: collapsed } : {}), ...(sdl.length > 0 || extra.length > 0 ? { sdlOperations: [...sdl, ...extra] } : {}) }
}

const RUNTIME_MOUNT_PREFIX = 'runtime:'
const METADATA_MOUNT_RE = /\/metadata$/i
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** Owning transport mount recorded on an op: suffix-derived (`/metadata`) or Phase-0 introspected (`runtime:/metadata`).
 * `null` for SDL files (the planners then target the primary transport). */
export function graphqlOperationMount(op: Pick<GraphqlSdlOperation, 'file'>): string | null {
  const raw = op.file.startsWith(RUNTIME_MOUNT_PREFIX) ? op.file.slice(RUNTIME_MOUNT_PREFIX.length) : op.file
  const path = (raw.split('?')[0] ?? '').trim()
  return GQL_TRANSPORT_PATH_RE.test(path) ? path : null
}

export interface GraphqlOperationAtMount { readonly type: GraphqlSdlOperation['type']; readonly field: string; readonly mount: string }
export interface GraphqlSurface { readonly mounts: readonly string[]; readonly operations: readonly GraphqlOperationAtMount[] }
export interface GraphqlSurfaceDeps {
  readonly routes: readonly GridRoute[]; readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
}

/**
 * Resolve every merged op (SDL + route/policy-lead suffixes, via `withSuffixGraphqlOperations`) onto the transport mount the
 * sweep planners target: the op's own mount when recorded, else the first non-metadata transport route, else `/graphql`.
 * Returns the sorted mount list (live transport routes included) and the ops in stable `mount, type, field` order.
 */
export function resolveGraphqlSurface(deps: GraphqlSurfaceDeps): GraphqlSurface {
  const { routes, policyLeads } = deps
  const merged = withSuffixGraphqlOperations({ routes, sdlOperations: deps.sdlOperations ?? [], policyLeads: policyLeads ?? [] })
  const mounts = new Set<string>()
  for (const r of merged.routes) {
    const p = (r.pathTemplate.split('?')[0] ?? '').trim()
    if (!r.isAuthInfra && GQL_TRANSPORT_PATH_RE.test(p)) mounts.add(p)
  }
  const primary = [...mounts].sort().find(m => !METADATA_MOUNT_RE.test(m)) ?? null
  const operations: GraphqlOperationAtMount[] = []
  for (const op of merged.sdlOperations) {
    const mount = graphqlOperationMount(op) ?? primary ?? '/graphql'
    mounts.add(mount)
    operations.push({ type: op.type, field: op.field, mount })
  }
  operations.sort((a, b) => cmp(a.mount, b.mount) || cmp(a.type, b.type) || cmp(a.field, b.field))
  return { mounts: [...mounts].sort(), operations }
}
