/**
 * Turn-1 Action/World Briefing renderer (split from `app-knowledge-index.ts`): a deterministic, byte-stable render of
 * the frozen `ProtocolSurface` (sink hypotheses first, then role premises, Server Actions, tRPC, GraphQL, tenant
 * headers) that leads every swarm worker's kickoff. Bounded only by the caller's character budget (default: the
 * context-window ceiling `APP_KNOWLEDGE_BRIEFING_MAX_CHARS`); every dropped row is counted in `truncated`.
 *
 * Live Wire Contract & Captured Anomalies (`liveWireContractLanes`): budget lanes for the Persona World State page —
 * the detected tRPC transformer (`superjson` | `plain`, from the Plane-2 templates, else the run's Plane-1 captured tRPC
 * frames, through the shared slot codec) with its
 * exact GET / POST wire template, each persona's observed non-secret tenant headers, high-signal captured anomalies
 * pointing at `ctx.captured()` / `ctx.replay()` with their pre-recorded `hostExchangeId`s, and every working wire
 * template ranked by richness (the page allocator trims and counts the remainder).
 */
import {
  detectTrpcSuperjson,
  type ExploreProtocolFrame,
} from '../verify/rpc/explore-rpc-protocol.ts'
import type { ProtocolSurface } from './app-knowledge-index.ts'
import type { GraphqlOperationAtMount } from './matrix-sweep-graphql-ops.ts'
import type { PromptLane } from './prompt-budget.ts'
import type { WireExemplar } from './wire-template-catalog.ts'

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
      rows: surface.sinkHypotheses.map(h => {
        const sink = `${h.file}:${h.line}`
        const distinctEntry =
          h.entrypointFile && (h.entrypointFile !== h.file || h.entrypointLine !== h.line)
        const loc = distinctEntry ? `${h.entrypointFile}:${h.entrypointLine} -> ${sink}` : sink
        return (
          `${h.kind} ${h.operationKey} -> ${loc} (hops=${h.hops}` +
          `${h.unboundParams.length > 0 ? `; unbound ${h.unboundParams.join(',')}` : ''}; oracle ${h.suggestedOracle}` +
          `${h.guardedSibling ? `; guarded sibling: ${h.guardedSibling}` : ''}` +
          `${h.requestShapeHint ? `; request shape: ${h.requestShapeHint}` : ''})`
        )
      }),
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

// ---- Live Wire Contract & Captured Anomalies (Persona World State lanes) ------------------------------------------

/** Secret-free observed tenant header of one persona (`PersonaObjectLedger.listTenantHeaders` row). */
export interface LiveWireTenantHeader {
  readonly personaId: string
  readonly headerName: string
  readonly value: string
}

/** Captured differential anomaly pointing at a replayable template (`ctx.captured()` / `ctx.replay()`). */
export interface LiveWireAnomaly {
  readonly captureId: string
  readonly operationKey: string
  readonly diffClass?: string
  readonly persona?: string | null
  readonly exchangeIds: readonly string[]
}

export interface LiveWireContractInput {
  /** Working wire templates, richest first (rendered whole; the page allocator trims and counts). */
  readonly wireTemplates?: readonly WireExemplar[]
  readonly tenantHeaders?: readonly LiveWireTenantHeader[]
  readonly anomalies?: readonly LiveWireAnomaly[]
  /** Plane-1 captured tRPC frames (`RunGraph.capturedWireVault`): transformer fallback when no template carries one. */
  readonly capturedTrpcFrames?: readonly ExploreProtocolFrame[]
  /** One-line renderer for a working template (the Persona World State exemplar format). */
  readonly formatTemplate?: (ex: WireExemplar) => string
}

const isTrpcExemplar = (ex: WireExemplar): boolean =>
  ex.redactedBodySkeleton?.kind === 'trpc' ||
  Boolean(ex.protocolHeaders.xTrpcSource) ||
  (ex.operationKey ?? '').includes('#trpc:')

/** Redacted wire exemplars as protocol-detection frames (body skeletons keep the envelope keys). */
export function wireExemplarProtocolFrames(
  exemplars: readonly WireExemplar[],
): ExploreProtocolFrame[] {
  return exemplars.map(ex => {
    const shape = ex.redactedBodySkeleton?.jsonShape
    const ct = ex.protocolHeaders.contentType
    return {
      method: ex.method,
      pathAndQuery: ex.path,
      ...(ct ? { headers: { 'content-type': ct } } : {}),
      body: shape === undefined ? null : JSON.stringify(shape),
      ...(isTrpcExemplar(ex) ? { transport: 'trpc' } : {}),
    }
  })
}

/** Detected tRPC transformer over captured templates (`undefined` when no tRPC template carries a signal). */
export function detectWireTrpcTransformer(
  exemplars: readonly WireExemplar[],
): 'superjson' | 'plain' | undefined {
  const verdict = detectTrpcSuperjson(wireExemplarProtocolFrames(exemplars.filter(isTrpcExemplar)))
  return verdict === undefined ? undefined : verdict ? 'superjson' : 'plain'
}

function wireContractRows(
  templates: readonly WireExemplar[],
  capturedTrpcFrames: readonly ExploreProtocolFrame[],
): string[] {
  const captured = detectTrpcSuperjson(capturedTrpcFrames)
  const transformer =
    detectWireTrpcTransformer(templates) ??
    (captured === undefined ? undefined : captured ? 'superjson' : 'plain')
  if (!transformer) return []
  const input = transformer === 'superjson' ? '{"json":<input>}' : '<input>'
  const rows = [
    `tRPC transformer: ${transformer} — query GET <mount>/<procedure>?input=<url-encoded ${input}>; ` +
      `mutation POST <mount>/<procedure> body ${input} (ctx.trpc frames this automatically)`,
  ]
  const trpc = templates.filter(isTrpcExemplar)
  for (const ex of [trpc.find(t => t.method === 'GET'), trpc.find(t => t.method !== 'GET')])
    if (ex)
      rows.push(
        `captured ${ex.method} ${ex.origin}${ex.path} [status=${ex.responseStatus}; persona=${ex.personaLabel}]`,
      )
  return rows
}

function tenantHeaderRows(headers: readonly LiveWireTenantHeader[]): string[] {
  const byPersona = new Map<string, string[]>()
  for (const h of headers) {
    const pairs = byPersona.get(h.personaId) ?? []
    const pair = `${h.headerName}=${h.value}`
    if (!pairs.includes(pair)) byPersona.set(h.personaId, [...pairs, pair])
  }
  return [...byPersona.keys()].sort().map(p => `${p}: ${byPersona.get(p)!.join(', ')}`)
}

function anomalyRows(anomalies: readonly LiveWireAnomaly[]): string[] {
  return anomalies.map(a => {
    const ids = a.exchangeIds.length > 0 ? ` hostExchangeIds=${a.exchangeIds.join(',')}` : ''
    return (
      `captureId=${a.captureId} ${a.operationKey}` +
      `${a.diffClass ? ` diff=${a.diffClass}` : ''}${a.persona ? ` persona=${a.persona}` : ''}${ids}` +
      ` -> ctx.replay("${a.captureId}", { persona })`
    )
  })
}

/**
 * Persona World State lanes for the Live Wire Contract & Captured Anomalies section: wire contract, persona tenant
 * headers, and anomalies at priority 1 (small, high-signal), working templates at priority 2. Pure and byte-stable.
 */
export function liveWireContractLanes(input: LiveWireContractInput): PromptLane[] {
  const templates = input.wireTemplates ?? []
  const lanes: PromptLane[] = [
    {
      id: 'live_wire_contract',
      priority: 1,
      header: 'Live Wire Contract (captured protocol framing; reuse it verbatim):',
      items: wireContractRows(templates, input.capturedTrpcFrames ?? []),
    },
    {
      id: 'persona_tenant_headers',
      priority: 1,
      header:
        'Observed tenant headers per persona (auto-attached by ctx.trpc / ctx.gql / ctx.nextAction / ' +
        'ctx.replay; pass opts.headers to swap for cross-tenant checks):',
      items: tenantHeaderRows(input.tenantHeaders ?? []),
    },
    {
      id: 'autorize_anomalies',
      priority: 1,
      header:
        'Captured anomalies (ctx.captured({ anomalyOnly: true }) lists them; ctx.replay(captureId, { persona }) ' +
        're-sends one host-side):',
      items: anomalyRows(input.anomalies ?? []),
      reach: 'ctx.captured({ anomalyOnly: true })',
    },
  ]
  if (input.formatTemplate)
    lanes.push({
      id: 'wire_templates',
      priority: 2,
      header:
        'Working redacted wire templates (reuse exact protocol headers and body skeletons; ' +
        'ctx.captured() returns the concrete frames):',
      items: templates.map(input.formatTemplate),
      reach: 'ctx.captured()',
    })
  return lanes
}
