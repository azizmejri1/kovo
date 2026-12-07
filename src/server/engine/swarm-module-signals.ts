/**
 * Host-known swarm module signals + hunter focus leads (split from `swarm-worker.ts`).
 *
 *   - `swarmModuleSignals`: structural Tier-0 / Tier-1 priority signals over the frozen `AppKnowledgeIndex` that rank
 *     and mint swarm work units (`planSwarmWorkUnits`).
 *   - `renderModuleFocusLeads`: the bounded focus block a module hunter's kickoff carries.
 *   - `MISSING_AUTH_HYPOTHESIS_KICKOFF_RULE`: the CWE-306 `hyp/authentication/*` hunter rule (one Mode D script).
 *   - `EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE`: the compute_expr `hyp/expression_eval/*` hunter rule (one Mode D script).
 *   - `QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE`: the query_differential `hyp/query_injection/*` hunter rule (Mode D).
 */
import { SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX } from '../run-safety-budgets.ts'
import { MISSING_AUTH_PROVE_RECIPE } from '../verify/script/plain-reproducer-shim.ts'
import { graphqlOpTemplate, type AppKnowledgeIndex } from './app-knowledge-index.ts'
import { PRIVILEGED_GRAPHQL_ORACLES } from './graphql-op-priority.ts'
import {
  routeModuleOf,
  SWARM_HYPOTHESIS_UNIT_PREFIX,
  SWARM_UNIT_TIER,
  type SwarmModuleSignal,
  type SwarmWhiteBoxSignal,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'
import { computeExprProveRecipe, queryDiffProveRecipe } from './swarm-unit-planning.ts'

/** Mutating REST methods (Tier-1 `proto/rest` cluster counting, unguarded static mutation signals). */
export const REST_MUTATING_METHODS: ReadonlySet<string> = new Set([
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
])

/** `hyp/authentication/*`: the CWE-306 sink-hypothesis units. */
export const isMissingAuthHypothesisUnit = (module: string): boolean =>
  module.startsWith(`${SWARM_HYPOTHESIS_UNIT_PREFIX}authentication/`)

/**
 * CWE-306 `hyp/authentication/*` hunter rule: the kernel settles missing authentication only from ONE Mode D script
 * (anonymous guarded-sibling 401/403 + `ctx.prove.isolation({ probePersona: null })`); cited exchanges or a separate
 * sandbox run can never settle it, so the hunter goes straight to `verify_finding({ script })`.
 */
export const MISSING_AUTH_HYPOTHESIS_KICKOFF_RULE =
  'Missing-authentication unit (CWE-306, white-box): for each dossier hypothesis, confirm with read_source that the ' +
  'handler and its middleware chain carry no identity check, then submit ONE Mode D verify_finding({ script }) built ' +
  'from the recipe below (never a separate run_sandbox_script run: it cannot settle CWE-306). Frame the body exactly as ' +
  "the dossier's `request shape:` says and use its `guarded sibling:` route as the anonymous 401/403 guard. " +
  `${MISSING_AUTH_PROVE_RECIPE} On reject, follow its nextHint and retry. Call complete() only after a ` +
  'verify_finding verdict for every hypothesis.'

/** `hyp/expression_eval/*`: the compute_expr (template / expression evaluation) sink-hypothesis units. */
export const isExpressionEvalHypothesisUnit = (module: string): boolean =>
  module.startsWith(`${SWARM_HYPOTHESIS_UNIT_PREFIX}expression_eval/`)

/**
 * compute_expr `hyp/expression_eval/*` hunter rule: only `ctx.prove.injection` inside ONE Mode D script mints the
 * host-custody arithmetic challenges, so a sandbox scriptRunId or cited exchanges can never settle these hypotheses.
 */
export const EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE =
  'Expression-evaluation unit (compute_expr, white-box): for each dossier hypothesis, confirm with read_source that ' +
  'caller data reaches the evaluator, then submit ONE Mode D verify_finding({ oracle, script }) calling ' +
  'ctx.prove.injection (never the AuthZ victim/attacker/readback proof). Prefer { captureId, slot } from a ' +
  'captured 2xx exchange over hand-built raw arms so cookies, CSRF, content-type, and sibling params stay exact. ' +
  `${computeExprProveRecipe('ssti')} On reject, ` +
  'follow its nextHint and retry. Call complete() only after a verify_finding verdict for every hypothesis.'

/** `hyp/query_injection/*`: the query_differential (SQLi / NoSQLi boolean pair) sink-hypothesis units. */
export const isQueryInjectionHypothesisUnit = (module: string): boolean =>
  module.startsWith(`${SWARM_HYPOTHESIS_UNIT_PREFIX}query_injection/`)

/**
 * query_differential `hyp/query_injection/*` hunter rule: only `ctx.prove.booleanDiff` inside ONE Mode D script mints
 * the host-stamped boolean pair, so a sandbox scriptRunId, cited exchanges or a reproducer can never settle it.
 */
export const QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE =
  'Query-injection unit (query_differential, white-box): for each dossier hypothesis, confirm with read_source that ' +
  'caller data reaches the query builder, then submit ONE Mode D verify_finding({ oracle, script }) calling ' +
  'ctx.prove.booleanDiff (never a separate run_sandbox_script proof). Prefer { captureId, slot } from a captured ' +
  '2xx exchange over hand-built raw arms so booleanBase, cookies, CSRF, content-type, and sibling params are ' +
  `extracted verbatim and host-stamped automatically. ${queryDiffProveRecipe('sqli_boolean')} ` +
  'On reject, follow its nextHint and retry. Call complete() only after a verify_finding verdict for every hypothesis.'

/**
 * Host-known swarm priority signals (C17 work-unit ranking): white-box role premises + guard asymmetries (tier 0),
 * policy-bound Server Actions and CWE-306 `missing_authentication` sink hypotheses (tier 0), other Server Actions /
 * tRPC mutations / GraphQL mutations / unguarded static REST mutations (tier 1). Purely
 * structural over the frozen index; deterministic order. `staticOp` signals (source-declared ops) mint a unit when no
 * live module binds them; read-tier signals never render as focus leads.
 */
export function swarmModuleSignals(index: AppKnowledgeIndex): SwarmModuleSignal[] {
  const { policy_lead: lead, protocol_mutation: proto, read } = SWARM_UNIT_TIER
  const out: SwarmModuleSignal[] = []
  for (const p of index.surface.rolePremises) {
    out.push({
      pathTemplate: p.operationKey,
      tier: lead,
      label: `${p.hostVerified ? 'host-verified role premise' : 'role-guard lead'} ${p.operationKey} requires ${p.requiredRoles.join('|')}`,
      staticOp: true,
    })
  }
  for (const e of index.entries) {
    if (e.kind !== 'guard_asymmetry' || !e.pathTemplate) continue
    out.push({ pathTemplate: e.pathTemplate, tier: lead, label: `guard asymmetry ${e.summary}` })
  }
  for (const a of index.surface.serverActions) {
    if (!a.page) continue
    if (a.sourceOnly) {
      out.push({
        origin: a.origin,
        pathTemplate: `${a.page}#next-action:${a.exportName ?? ''}`,
        tier: proto,
        label: `server action ${a.exportName ?? '?'} on POST ${a.page} (source only: harvest its Next-Action id)`,
      })
      continue
    }
    out.push({
      origin: a.origin,
      pathTemplate: `${a.page}#next-action:${a.actionId}`,
      tier: a.policyBound ? lead : proto,
      label: `server action ${a.exportName ?? a.actionId} on POST ${a.page} (Next-Action: ${a.actionId})${a.policyBound ? ' [role-guard lead]' : ''}`,
      staticOp: true,
    })
  }
  // Every static tRPC procedure / GraphQL op mints work when no live frame binds its router; queries rank as reads.
  for (const t of index.surface.trpcProcedures) {
    const mutation = t.kind === 'mutation'
    out.push({
      ...(t.origin ? { origin: t.origin } : {}),
      pathTemplate: t.path,
      tier: mutation ? proto : read,
      label: `tRPC ${mutation ? 'mutation' : t.kind} ${t.procedure} -> ${t.method} ${t.path}`,
      staticOp: true,
    })
  }
  // A guard-bound privileged mutation (role-guard lead / role premise) is a Tier-0 lead with its oracle families.
  for (const op of index.surface.graphqlOperations) {
    const mutation = op.type === 'Mutation'
    const privileged = mutation && op.policyBound === true
    const verify = privileged ? ` [role-guard lead: ${PRIVILEGED_GRAPHQL_ORACLES.join(' / ')}]` : ''
    out.push({
      pathTemplate: graphqlOpTemplate(op),
      tier: privileged ? lead : mutation ? proto : read,
      label: `GraphQL ${mutation ? 'mutation' : op.type.toLowerCase()} ${op.field} @ POST ${op.mount}${verify}`,
      staticOp: true,
    })
  }
  // Source-derived (white-box) signals: planned only with white-box sink planning (never on a seed-only ablation).
  const whiteBox: SwarmWhiteBoxSignal[] = []
  // CWE-306: every compiled missing_authentication hypothesis is a Tier-0 lead (Mode D verify_finding script).
  for (const h of index.surface.sinkHypotheses) {
    if (h.kind !== 'missing_authentication') continue
    const sibling = h.guardedSibling ? ` [guarded sibling ${h.guardedSibling}]` : ''
    whiteBox.push({
      pathTemplate: h.operationKey,
      tier: lead,
      label: `missing authentication (CWE-306) ${h.operationKey}${sibling}: Mode D verify_finding({ script })`,
      staticOp: true,
      whiteBox: true,
    })
  }
  // Unguarded static REST mutations (no route / mount guard in source) mint beside tRPC / GraphQL mutations.
  const restMutations = new Set<string>()
  for (const e of index.entries) {
    const method = e.method?.toUpperCase() ?? ''
    if (e.kind !== 'static_route' || !e.unguarded || !e.pathTemplate) continue
    if (!REST_MUTATING_METHODS.has(method)) continue
    const op = `${method} ${e.pathTemplate}`
    if (restMutations.has(op)) continue
    restMutations.add(op)
    whiteBox.push({
      pathTemplate: op,
      tier: proto,
      label: `unguarded static mutation ${op} (no route guard in source)`,
      staticOp: true,
      whiteBox: true,
    })
  }
  return [...out, ...whiteBox]
}

/** True when `signalModule` binds to `focusModule` (same module or one is a family/ancestor of the other). */
const moduleBinds = (signalModule: string, focusModule: string): boolean =>
  signalModule === focusModule ||
  signalModule.startsWith(`${focusModule}/`) ||
  focusModule.startsWith(`${signalModule}/`)

/**
 * Deterministic, bounded focus block for a hunter's kickoff: the policy leads / Server Actions / tRPC / GraphQL
 * mutations whose module binds to the hunter's work unit, policy leads first. Empty string when none bind.
 */
export function renderModuleFocusLeads(
  index: AppKnowledgeIndex,
  focus: Pick<SwarmWorkUnit, 'origin' | 'module'>,
  signals: readonly SwarmModuleSignal[] = swarmModuleSignals(index),
): string {
  const rows = signals
    .filter(
      s =>
        s.tier < SWARM_UNIT_TIER.read &&
        (s.origin === undefined || s.origin === focus.origin) &&
        moduleBinds(routeModuleOf(s.pathTemplate), focus.module),
    )
    .sort((a, b) => a.tier - b.tier || (a.label < b.label ? -1 : a.label > b.label ? 1 : 0))
  const labels = [...new Set(rows.map(s => s.label))]
  if (labels.length === 0) return ''
  const shown = labels.slice(0, SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX).map(l => `- ${l}`)
  const more =
    labels.length > SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX
      ? [`- …+${labels.length - SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX} more (repo_search)`]
      : []
  return [
    `High-signal leads in ${focus.module} (host-known hypotheses; verify live):`,
    ...shown,
    ...more,
  ].join('\n')
}
