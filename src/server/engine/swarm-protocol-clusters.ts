/**
 * Host-known protocol clusters (split from `swarm-worker.ts`, which re-exports `swarmProtocolClusters`): the Tier-1
 * `proto/*` unit inputs, counts only.
 */
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import { isTrpcPath } from './matrix-sweep-protocol-slots.ts'
import type { GridRoute } from './proxy-grid.ts'
import {
  sinkHypothesisTransport,
  type SwarmProtocolCluster,
  type SwarmProtocolTransport,
} from './swarm-blackboard.ts'
import { REST_MUTATING_METHODS } from './swarm-module-signals.ts'

/**
 * Host-known protocol clusters (Tier-1 `proto/*` units), counts only: Server Actions (live + source-only), tRPC
 * procedures, GraphQL operations (on the first origin that carries a GraphQL mount), and mutating REST routes when
 * white-box REST sink hypotheses exist.
 */
export function swarmProtocolClusters(
  index: AppKnowledgeIndex,
  routes: readonly GridRoute[],
): SwarmProtocolCluster[] {
  const cells = new Map<
    string,
    { origin: string; transport: SwarmProtocolTransport; ops: number; muts: number }
  >()
  const add = (origin: string, transport: SwarmProtocolTransport, mutation: boolean): void => {
    if (!origin) return
    const key = `${origin}|${transport}`
    const c = cells.get(key) ?? { origin, transport, ops: 0, muts: 0 }
    c.ops += 1
    if (mutation) c.muts += 1
    cells.set(key, c)
  }
  for (const a of index.surface.serverActions) add(a.origin, 'next-action', true)
  for (const t of index.surface.trpcProcedures) add(t.origin, 'trpc', t.kind === 'mutation')
  const gqlMounts = new Set(index.surface.graphqlMounts)
  const gqlOrigin = routes.find(r =>
    gqlMounts.has((r.pathTemplate.split('?')[0] ?? '').trim()),
  )?.origin
  for (const op of index.surface.graphqlOperations)
    add(gqlOrigin ?? '', 'graphql', op.type === 'Mutation')
  // REST is already partitioned into route-module units: a `proto/rest` cluster only hunts white-box REST sinks.
  const restSinks = index.surface.sinkHypotheses.some(h => sinkHypothesisTransport(h) === 'rest')
  for (const r of restSinks ? routes : []) {
    const path = r.pathTemplate
    const protocol =
      path.includes('#') || isTrpcPath(path) || gqlMounts.has(path.split('?')[0] ?? '')
    if (r.isAuthInfra || protocol) continue
    const mutation = r.isMutation === true || REST_MUTATING_METHODS.has(r.method.toUpperCase())
    if (mutation) add(r.origin, 'rest', true)
  }
  return [...cells.values()].map(c => ({
    origin: c.origin,
    transport: c.transport,
    operations: c.ops,
    mutations: c.muts,
  }))
}
