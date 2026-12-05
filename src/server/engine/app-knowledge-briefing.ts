/**
 * Turn-1 Action/World Briefing renderer (split from `app-knowledge-index.ts`): a deterministic, byte-stable render of
 * the frozen `ProtocolSurface` (sink hypotheses first, then role premises, Server Actions, tRPC, GraphQL, tenant
 * headers) that leads every swarm worker's kickoff. Bounded only by the caller's character budget (default: the
 * context-window ceiling `APP_KNOWLEDGE_BRIEFING_MAX_CHARS`); every dropped row is counted in `truncated`.
 */
import type { ProtocolSurface } from './app-knowledge-index.ts'
import type { GraphqlOperationAtMount } from './matrix-sweep-graphql-ops.ts'

export type BriefingSection =
  | 'sink_hypotheses'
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
      section: 'sink_hypotheses',
      title:
        'Route-bound sink hypotheses (white-box, risk-ranked; kernel leads until verified live)',
      rows: surface.sinkHypotheses.map(
        h =>
          `${h.kind} ${h.operationKey} -> ${h.file}:${h.line} (hops=${h.hops}` +
          `${h.unboundParams.length > 0 ? `; unbound ${h.unboundParams.join(',')}` : ''}; oracle ${h.suggestedOracle})`,
      ),
    },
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
      rows: surface.serverActions.map(a =>
        a.sourceOnly
          ? `${a.page ?? '/'} export=${a.exportName ?? '?'} [source only: harvest its Next-Action id]` +
            `${a.sinkHypotheses ? ` [${a.sinkHypotheses} sink hypothesis(es)]` : ''} @ ${a.file}:${a.line}`
          : `${a.page ?? '/'} next-action=${a.actionId}${a.exportName ? ` export=${a.exportName}` : ''}` +
            `${a.policyBound ? ' [role-guard lead]' : ''}` +
            `${a.sinkHypotheses ? ` [${a.sinkHypotheses} sink hypothesis(es)]` : ''} @ ${a.origin}`,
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
  sink_hypotheses: 0,
  server_actions: 0,
  trpc_procedures: 0,
  graphql_operations: 0,
  tenant_headers: 0,
  role_premises: 0,
})

/**
 * Deterministic Turn-1 briefing: a pure function of the frozen surface (stable sort, no clocks / counters / per-turn
 * state), so the same run renders byte-identical text for every worker and every turn (provider prefix-cache hits).
 * Bounded only by the character budget (`maxMapChars`, default the context-window ceiling): rows are allocated round-robin across sections so a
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
    'Full lists: repo_search kinds [sink_hypothesis, role_premise, server_action, live_route, sdl_operation, tenant_header].'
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
