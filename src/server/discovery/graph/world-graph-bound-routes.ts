/**
 * Multi-origin World Graph route binding: projects declared operations and observed endpoint
 * groups into compact `METHOD https://host:port/exact/path [auth=<scheme>]` lines so planners and
 * workers always see each route bound to its full origin and discovered/observed auth scheme.
 * Emitted only when the snapshot spans >= 2 origins (single-origin snapshots stay unchanged).
 */
import { canonicalOrigin, formatBoundRoute, normalizeAuthScheme, observedAuthFromMatrix } from '../../boundary/transport/route-binding.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { WorldGraphDeclaredOperation } from './world-graph-openapi.ts'

/** Maximum bound-route lines carried by one snapshot (pruned first by the byte-budget serializer). */
const BOUND_ROUTE_CAP = 48

interface BoundRouteGroupInput {
  origin: string
  methods: readonly string[]
  sampleTemplates: readonly string[]
  authMatrix: Record<string, { '2xx': number; '401': number; '403': number }>
}

interface BoundRouteCandidate { origin: string; key: string; line: string }

/** Distinct canonical origins referenced by declared operations and endpoint groups. */
function boundRouteOrigins(groups: readonly BoundRouteGroupInput[], ops: readonly WorldGraphDeclaredOperation[]): string[] {
  return [...new Set([...groups.map(g => canonicalOrigin(g.origin)), ...ops.map(op => canonicalOrigin(op.origin))].filter(Boolean))].sort()
}

/** Declared-op auth label: resolved scheme first, then the raw declared requirement. */
function declaredOperationAuth(op: Pick<WorldGraphDeclaredOperation, 'authScheme' | 'authRequirement'>): string | undefined {
  return normalizeAuthScheme(op.authScheme ?? op.authRequirement)
}

function collectCandidates(groups: readonly BoundRouteGroupInput[], ops: readonly WorldGraphDeclaredOperation[]): BoundRouteCandidate[] {
  const seen = new Set<string>()
  const out: BoundRouteCandidate[] = []
  const push = (origin: string, method: string, pathTemplate: string, authScheme?: string) => {
    const o = canonicalOrigin(origin)
    if (!o) return
    const key = `${o}|${method.toUpperCase()}|${normalizeRouteTemplate(pathTemplate)}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ origin: o, key, line: formatBoundRoute({ origin: o, method, pathTemplate, authScheme }) })
  }
  for (const op of ops) push(op.origin, op.method, op.operationName ? `${op.pathTemplate}#${op.operationName}` : op.pathTemplate, declaredOperationAuth(op))
  for (const group of groups) {
    const observed = observedAuthFromMatrix(group.authMatrix)
    for (const template of group.sampleTemplates) {
      for (const method of group.methods) push(group.origin, method, template, observed)
    }
  }
  return out
}

/**
 * Round-robin across origins so every approved origin is represented when the cap binds; returns
 * `[]` for single-origin snapshots.
 */
export function buildWorldGraphBoundRoutes(input: {
  groups: readonly BoundRouteGroupInput[]
  declaredOperations: readonly WorldGraphDeclaredOperation[]
  cap?: number
}): { boundRoutes: string[]; omitted: number } {
  if (boundRouteOrigins(input.groups, input.declaredOperations).length < 2) return { boundRoutes: [], omitted: 0 }
  const cap = Math.max(0, Math.floor(input.cap ?? BOUND_ROUTE_CAP))
  const byOrigin = new Map<string, BoundRouteCandidate[]>()
  const candidates = collectCandidates(input.groups, input.declaredOperations)
  for (const c of candidates) byOrigin.set(c.origin, [...(byOrigin.get(c.origin) ?? []), c])
  const queues = [...byOrigin.keys()].sort().map(origin => byOrigin.get(origin)!)
  const boundRoutes: string[] = []
  for (let i = 0; boundRoutes.length < cap && queues.some(q => i < q.length); i += 1) {
    for (const q of queues) {
      if (boundRoutes.length >= cap) break
      if (i < q.length) boundRoutes.push(q[i]!.line)
    }
  }
  return { boundRoutes, omitted: Math.max(0, candidates.length - boundRoutes.length) }
}
