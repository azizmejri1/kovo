/**
 * Structural swarm route shape: post-param resource sharding of REST paths and bounded op-domain chunking of
 * multiplexed protocol families. Split from `swarm-blackboard.ts` (which re-exports `routeModuleOf`).
 *
 * A REST module keeps its whole leading static run (the mount: `api/v1/accounts`, `xwiki/rest/wikis`) and then walks
 * past every `:param` / `{param}` / `[param]` / concrete-ID container segment, keeping the first static segment after
 * each one as a child-resource family (at most `SWARM_MAX_RESOURCE_SHARD_DEPTH`), so
 * `/api/v1/accounts/:id/conversations` and `/api/v1/accounts/:id/contacts` become separate work units instead of one
 * tenant-prefix monolith. No vocabulary: only segment shape decides.
 */
import { isReadOnlyHttpMethod } from '../core/scope/policy-method-override.ts'
import { normalizePathTemplate } from '../core/url/path-shape.ts'
import {
  SWARM_MAX_OPS_PER_PROTOCOL_UNIT,
  SWARM_MAX_RESOURCE_SHARD_DEPTH,
} from '../run-safety-budgets.ts'

/** Logical family of a multiplexed protocol operation (`gql:mutation:x` -> `mutations`, `next-action:id` -> `actions`). */
const GQL_OP_FAMILY: Readonly<Record<string, string>> = {
  mutation: 'mutations',
  query: 'queries',
  subscription: 'subscriptions',
}
export const TRPC_SEGMENT = 'trpc'
/** GraphQL read op kinds; the HTTP read verbs come from the scope policy's `isReadOnlyHttpMethod` primitive. */
const GQL_READ_OP_KINDS: ReadonlySet<string> = new Set(['QUERY', 'SUBSCRIPTION'])
/**
 * Operation-verb mutating split for swarm units and Code Auditor missions: HTTP read verbs (shared core primitive) and
 * GraphQL `QUERY` / `SUBSCRIPTION` op kinds read; every other verb (`POST`, `MUTATION`, `ACTION`, …) mutates. Distinct
 * from the kernel's HTTP-only `isMutatingMethod` (oracle-invariants), which the engine layer may not value-import.
 */
export const isMutatingOperationVerb = (method: string): boolean =>
  !isReadOnlyHttpMethod(method) && !GQL_READ_OP_KINDS.has(method.toUpperCase())

export interface SwarmRouteShape {
  readonly module: string
  /** Operation family of a multiplexed protocol op (`mutations`, `queries`, `actions`, `trpc`, …), else `undefined`. */
  readonly family?: string
  /** Operation name inside the family module (`createOnePerson`, `document.delete`, an action id), else `undefined`. */
  readonly op?: string
}

const DIGITS_RE = /^\d+$/
const PARAM_PREFIXES: readonly string[] = ['{', ':', '[', '<', '*']

const isParamSegment = (seg: string): boolean =>
  PARAM_PREFIXES.some(p => seg.startsWith(p)) || DIGITS_RE.test(seg)

/**
 * Post-param resource module of a path: the leading static run (params before it are mount params, e.g. a locale),
 * then the first static segment after each param container, up to `SWARM_MAX_RESOURCE_SHARD_DEPTH` families. Static
 * segments after a family with no param between (`/conversations/filter`) stay in that family. A tRPC mount keeps its
 * router (`/api/trpc/doc.get` -> `api/trpc/doc`).
 */
function pathShapeOf(path: string): { module: string; op?: string } {
  const segs = normalizePathTemplate(path).split('/').filter(Boolean)
  const out: string[] = []
  let afterParam = false
  let families = 0
  for (let i = 0; i < segs.length; i += 1) {
    const seg = segs[i]!
    if (isParamSegment(seg)) {
      afterParam = out.length > 0
      continue
    }
    const lower = seg.toLowerCase()
    if (lower === TRPC_SEGMENT && !afterParam && families === 0) {
      out.push(lower)
      const procedure = segs[i + 1]?.split(',')[0]
      const router = procedure?.split('.')[0]
      if (!procedure || !router || isParamSegment(router)) break
      out.push(router.toLowerCase())
      return { module: out.join('/'), op: procedure }
    }
    if (afterParam) {
      if (families >= SWARM_MAX_RESOURCE_SHARD_DEPTH) break
      families += 1
      afterParam = false
      out.push(lower)
    } else if (families === 0) out.push(lower)
  }
  return { module: out.length > 0 ? out.join('/') : '/' }
}

/** Splits an absolute URL / `METHOD /path` route hint into its path and `#op` suffix (or a bare `<scheme>:<op>`). */
function splitTemplate(pathTemplate: string): { path: string; op: string } {
  let t = pathTemplate.trim()
  const sp = t.indexOf(' ')
  if (sp > 0 && !t.startsWith('/')) t = t.slice(sp + 1).trim()
  const scheme = t.indexOf('://')
  if (scheme > 0) {
    const slash = t.indexOf('/', scheme + 3)
    t = slash >= 0 ? t.slice(slash) : '/'
  }
  const hash = t.indexOf('#')
  const path = (hash >= 0 ? t.slice(0, hash) : t).split('?')[0] ?? ''
  const op = hash >= 0 ? t.slice(hash + 1) : ''
  return !path.startsWith('/') && path.indexOf(':') > 0 ? { path: '/', op: path } : { path, op }
}

/** True for a route-shaped template (`/path`, `METHOD /path`, URL, `<scheme>:<op>`), false for a bare handler symbol. */
export const isRouteTemplate = (pathTemplate: string): boolean =>
  splitTemplate(pathTemplate).path.startsWith('/')

/**
 * Structural route shape. Multiplexed protocol suffixes (`#gql:…`, `#next-action:…`, `#trpc:…`) and static
 * `<scheme>:<op>` forms (`trpc:doc.get`, `action:save`, `graphql:Mutation.f`) collapse into one family module per
 * mount (`graphql/mutations`, `dashboard/actions`, `trpc/doc`) carrying the op name, so the planner can chunk an
 * oversized family. A leading `METHOD ` (policy route hints) and an absolute URL origin are dropped.
 */
export function routeShapeOf(pathTemplate: string): SwarmRouteShape {
  const { path, op } = splitTemplate(pathTemplate)
  const base = pathShapeOf(path)
  const colon = op.indexOf(':')
  if (colon <= 0)
    return base.module.split('/').includes(TRPC_SEGMENT)
      ? { ...base, family: TRPC_SEGMENT }
      : { module: base.module }
  const protocol = op.slice(0, colon).toLowerCase()
  const rest = op.slice(colon + 1)
  const join = (...parts: string[]): string =>
    [...(base.module === '/' ? [] : [base.module]), ...parts].join('/')
  if (protocol === TRPC_SEGMENT) {
    const router = (rest.split('.')[0] ?? '').toLowerCase()
    const mount = base.module.split('/').includes(TRPC_SEGMENT) ? [] : [TRPC_SEGMENT]
    const parts = [...mount, ...(router && !base.module.endsWith(`/${router}`) ? [router] : [])]
    const module = parts.length > 0 ? join(...parts) : base.module
    return { module, family: TRPC_SEGMENT, ...(rest ? { op: rest } : {}) }
  }
  if (protocol === 'gql' || protocol === 'graphql') {
    const sep = rest.search(/[:.]/)
    const known = GQL_OP_FAMILY[(sep > 0 ? rest.slice(0, sep) : rest).toLowerCase()]
    const family = known ?? 'operations'
    const name = known !== undefined && sep > 0 ? rest.slice(sep + 1) : rest
    return { module: join(family), family, ...(name ? { op: name } : {}) }
  }
  const family = protocol === 'next-action' || protocol === 'action' ? 'actions' : protocol
  return { module: join(family), family, ...(rest ? { op: rest } : {}) }
}

/** Work-claim module: post-param resource module (`/api/v1/accounts/{id}/contacts` -> `api/v1/accounts/contacts`). */
export function routeModuleOf(pathTemplate: string): string {
  return routeShapeOf(pathTemplate).module
}

const CAMEL_BOUNDARY_RE = /(?=[A-Z])|[_\-\s]+/

/** Structural op domain: the last camelCase / snake_case token of the op's last dotted part (`createOnePerson` -> `person`). */
export function protocolOpDomain(op: string): string {
  const leaf = op.split('.').at(-1) ?? op
  const tokens = leaf.split(CAMEL_BOUNDARY_RE).filter(Boolean)
  return (tokens.at(-1) ?? leaf).toLowerCase() || 'ops'
}

export interface SwarmProtocolChunk {
  readonly module: string
  readonly ops: readonly string[]
}

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/**
 * Bounded op-domain chunks of one protocol family module: identity when it holds at most
 * `SWARM_MAX_OPS_PER_PROTOCOL_UNIT` ops; otherwise ops are grouped by structural domain (sorted, byte-stable) and
 * packed greedily so a domain stays whole unless it alone overflows a chunk. Chunk modules are children of the family
 * module (`graphql/mutations/person`, `graphql/mutations/person~2`), so ancestor-binding signals still reach them.
 */
export function chunkProtocolFamily(module: string, ops: readonly string[]): SwarmProtocolChunk[] {
  const unique = [...new Set(ops)]
  if (unique.length <= SWARM_MAX_OPS_PER_PROTOCOL_UNIT) return [{ module, ops: unique }]
  const groups = new Map<string, string[]>()
  for (const op of unique.sort(byText)) {
    const domain = protocolOpDomain(op)
    groups.set(domain, [...(groups.get(domain) ?? []), op])
  }
  const chunks: { domain: string; ops: string[] }[] = []
  for (const domain of [...groups.keys()].sort(byText)) {
    const group = groups.get(domain)!
    let last = chunks.at(-1)
    if (!last || last.ops.length + group.length > SWARM_MAX_OPS_PER_PROTOCOL_UNIT) {
      last = { domain, ops: [] }
      chunks.push(last)
    }
    for (const op of group) {
      if (last.ops.length >= SWARM_MAX_OPS_PER_PROTOCOL_UNIT) {
        last = { domain, ops: [] }
        chunks.push(last)
      }
      last.ops.push(op)
    }
  }
  const seen = new Map<string, number>()
  return chunks.map(c => {
    const n = (seen.get(c.domain) ?? 0) + 1
    seen.set(c.domain, n)
    return { module: `${module}/${c.domain}${n > 1 ? `~${n}` : ''}`, ops: c.ops }
  })
}

/** Host-authored brief of a chunked protocol family unit (op names only; bounded by the chunk size). */
export function protocolChunkBrief(
  origin: string,
  chunk: SwarmProtocolChunk,
  index: number,
  of: number,
): string {
  return (
    `Protocol chunk ${chunk.module} on ${origin} (chunk ${index + 1} of ${of} in its family): ` +
    `${chunk.ops.length} operation(s): ${chunk.ops.join(', ')}. Exercise each across personas (repo_search for its ` +
    'source), and verify_finding every anomaly before complete().'
  )
}

/** Host-authored brief of a unit minted from static white-box ops (the live harvest captured no wire frame for it). */
export function staticModuleBrief(
  origin: string,
  module: string,
  known: number,
  ops: readonly string[],
): string {
  const listed = ops.length > 0 ? `: ${ops.join(', ')}` : ''
  return (
    `Static white-box module ${module} on ${origin}: the live harvest captured no wire frames here, but the mounted ` +
    `source declares ${known} operation(s)${listed}. Use repo_search to recover each operation wire shape, drive it ` +
    'live across personas, and verify_finding every anomaly before complete().'
  )
}
