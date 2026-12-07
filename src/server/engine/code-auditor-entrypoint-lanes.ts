/**
 * Code Auditor kickoff entrypoint-index lanes (pure helpers for `code-auditor-worker.ts`).
 *
 * Built from the host-known protocol surface: route-bound sink hypotheses, unpremised AuthZ anomalies (compiled
 * `missing_authentication` hypotheses first, carrying the guarded sibling and request-shape hint when the compiler
 * recorded them), mutating static HTTP routes impact-first (sink-bound, then guard-asymmetry targets, then routine
 * CRUD, so a plain REST / upload handler is never crowded out by a large RPC surface), paired Server Actions, and tRPC / GraphQL operations. Every row carries only
 * structural facts (`method path`, `operationKey`, `file:line`, guard names): zero source text.
 */
import type { CompiledSinkHypothesis } from '../discovery/audit/sink-hypothesis-compiler.ts'
import { isPublicOrStaticAssetPath } from '../invariant-runtime-parity.ts'
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import { isAuthInfraRoute } from './capability-matrix-prober.ts'
import { operationRouteKey, sinkHypothesisLane } from './code-auditor-nudges.ts'
import type { PromptLane } from './prompt-budget.ts'
import { sinkHypothesisRisk } from './swarm-blackboard.ts'
import { orderSinkHypothesesByImpact } from './swarm-impact-rank.ts'

const at = (file: string | undefined, line: number | undefined): string =>
  file ? ` @ ${file}${line !== undefined && line > 0 ? `:${line}` : ''}` : ''

const MUTATING_HTTP_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/**
 * Optional compiler hints (`requestShapeHint`, `guardedSibling`) read structurally, so this lane renders them whether
 * or not the compiled hypothesis type declares them. Strings verbatim; flat objects as their scalar values.
 */
function hintText(value: unknown): string | null {
  if (typeof value === 'string') return value.trim() || null
  if (value === null || typeof value !== 'object') return null
  const parts = Object.values(value).filter(v => typeof v === 'string' || typeof v === 'number')
  return parts.length > 0 ? parts.join(' ') : null
}

function missingAuthAnomaly(h: CompiledSinkHypothesis): string {
  const hints = h as CompiledSinkHypothesis & {
    readonly requestShapeHint?: unknown
    readonly guardedSibling?: unknown
  }
  const sibling = hintText(hints.guardedSibling)
  const shape = hintText(hints.requestShapeHint)
  return [
    `missing-authentication ${h.operationKey}${at(h.entrypointFile || h.file, h.entrypointLine || h.line)}`,
    `(oracle ${h.suggestedOracle}): ${h.summary}`,
    sibling ? `[guarded sibling: ${sibling}]` : '',
    shape ? `[request shape: ${shape}]` : '',
  ]
    .filter(Boolean)
    .join(' ')
}

/**
 * Impact tier of each lead-targeted route (`METHOD /path`, lower = first): 0 = a compiled sink hypothesis binds the
 * route (injection / template / SSRF / upload / sandbox sinks reached from a live handler), 1 = a guard-asymmetry entry
 * targets it. Untargeted (routine CRUD) routes are absent and rank last.
 */
function leadTargetedRouteTiers(knowledge: AppKnowledgeIndex): ReadonlyMap<string, number> {
  const out = new Map<string, number>()
  for (const h of knowledge.surface.sinkHypotheses) out.set(operationRouteKey(h.operationKey), 0)
  for (const e of knowledge.entries) {
    const key = e.method && e.pathTemplate ? `${e.method.toUpperCase()} ${e.pathTemplate}` : null
    if (e.kind === 'guard_asymmetry' && key && !out.has(key)) out.set(key, 1)
  }
  return out
}
const UNTARGETED_ROUTE_TIER = 2

const isAnonymousByDesign = (method: string, pathTemplate: string): boolean =>
  isPublicOrStaticAssetPath(pathTemplate) ||
  isAuthInfraRoute({
    routeKey: `${method} ${pathTemplate}`,
    origin: '',
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: true,
    isAuthInfra: false,
    authoritative: false,
  })

/**
 * Mutating static HTTP routes (auth-infra / public paths excluded), impact-first: sink-bound routes, then
 * guard-asymmetry targets, then routine CRUD handlers (index order within a tier). Each row renders the entry summary
 * (framework, method, path, guard chain) forward.
 */
function httpMutationRows(knowledge: AppKnowledgeIndex): string[] {
  const targeted = leadTargetedRouteTiers(knowledge)
  const rows: { readonly tier: number; readonly row: string }[] = []
  for (const e of knowledge.entries) {
    const method = e.method?.toUpperCase()
    if (e.kind !== 'static_route' || !method || !e.pathTemplate) continue
    if (!MUTATING_HTTP_METHODS.has(method) || isAnonymousByDesign(method, e.pathTemplate)) continue
    const tier = targeted.get(`${method} ${e.pathTemplate}`) ?? UNTARGETED_ROUTE_TIER
    rows.push({ tier, row: `${e.summary}${at(e.file, e.line)}` })
  }
  return rows.sort((a, b) => a.tier - b.tier).map(r => r.row)
}

/** Index lanes: sink hypotheses, AuthZ anomalies, HTTP mutations, Server Actions (paired first), tRPC / GraphQL ops. */
export function entrypointIndexLanes(knowledge: AppKnowledgeIndex): PromptLane[] {
  const { surface } = knowledge
  const anomalies = [
    ...surface.sinkHypotheses
      .filter(h => h.kind === 'missing_authentication')
      .map(missingAuthAnomaly),
    ...surface.rolePremises
      .filter(p => !p.hostVerified)
      .map(
        p =>
          `role-premise ${p.operationKey} requires ${p.requiredRoles.join('|')} (${p.reason}, ${p.confidence})` +
          at(p.file, p.line),
      ),
    ...knowledge.entries
      .filter(e => e.kind === 'guard_asymmetry')
      .map(e => `guard-asymmetry ${e.summary}${at(e.file, e.line)}`),
  ]
  const mutations = httpMutationRows(knowledge)
  const paired = surface.serverActions.filter(a => a.actionId && !a.sourceOnly)
  const unpaired = surface.serverActions.filter(a => !a.actionId || a.sourceOnly)
  const actions = [
    ...paired.map(
      a =>
        `${a.exportName ?? '(unnamed export)'} -> ${a.actionId} (POST ${a.page ?? '/'} @ ${a.origin})` +
        `${a.policyBound ? ' [role-guard lead]' : ''}${at(a.file, a.line)}`,
    ),
    ...unpaired.map(
      a =>
        `${a.exportName ?? '(unnamed export)'} -> (no live id paired; source only)${at(a.file, a.line)}`,
    ),
  ]
  const operations = [
    ...surface.trpcProcedures.map(
      t => `trpc ${t.kind} ${t.procedure} -> ${t.method} ${t.path} @ ${t.origin}`,
    ),
    ...surface.graphqlOperations.map(
      op => `graphql ${op.type === 'Mutation' ? 'mutation' : 'query'} ${op.field} @ ${op.mount}`,
    ),
  ]
  // Tier 1 (sink hypotheses + unpremised anomalies) fills before the tier-2 static inventories can crowd it out; sink
  // hypotheses render impact-first (pre-auth reach, then structural sink risk) so the lane budget keeps them.
  const sinkHypotheses = orderSinkHypothesesByImpact(surface.sinkHypotheses, sinkHypothesisRisk)
  return [
    sinkHypothesisLane({ ...knowledge, surface: { ...surface, sinkHypotheses } }),
    {
      id: 'auditor_authz_anomalies',
      priority: 1,
      header: `## Unpremised RBAC / tenant anomalies (Track 1 seeds) (${anomalies.length})`,
      items: anomalies,
      reach: 'repo_search kinds [sink_hypothesis, role_premise, live_route]',
    },
    {
      id: 'auditor_http_mutations',
      priority: 2,
      header: `## Mutating HTTP routes, lead-targeted first (Track 1 seeds) (${mutations.length})`,
      items: mutations,
      reach: 'repo_search kinds [static_route]',
    },
    {
      id: 'auditor_server_actions',
      priority: 2,
      header: `## Server Actions: export -> Next-Action id (${actions.length})`,
      items: actions,
      reach: 'repo_search kinds [server_action]',
    },
    {
      id: 'auditor_rpc_operations',
      priority: 2,
      header: `## tRPC / GraphQL operations (${operations.length})`,
      items: operations,
      reach: 'repo_search kinds [live_route, sdl_operation]',
    },
  ]
}
