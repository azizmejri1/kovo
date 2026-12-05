/**
 * C22 priority-ranked global prompt budget allocator (`allocatePromptBudget`).
 *
 * One shared primitive every bounded prompt renderer (T=0 Architecture Map, live blackboard digest, Persona World
 * State) routes through instead of a private "render lines until the counter runs out" loop:
 *
 *   - `Σ allocated <= totalTokens` for every returned allocation (whole items only, never a mid-item splice);
 *   - P0 lanes (`system`, `sink_dossier`, `active_exchanges`) are reserved first and NEVER trimmed — a budget that
 *     cannot hold them (plus the mandatory omission accounting) fails fast with `PromptBudgetOverflowError`;
 *   - lower tiers (1 → 3) are filled in strict priority order, round-robin across the lanes of one tier so a large
 *     lane never crowds out a small sibling, each lane keeping a ranked prefix of its items;
 *   - zero silent drops: a trimmed lane ends with its own notice carrying the remaining count, and lanes omitted
 *     whole are named (with their item total) in one closing omission notice;
 *   - one structured `swarm.prompt_budget.allocated` telemetry event per allocation (counts only, never content).
 *
 * `architectureMapLanes` is the lane view of the T=0 Architecture Map (`buildAppKnowledgeIndex`), kept beside the
 * allocator so the map's tiering and the allocator's guarantees are reviewed together.
 *
 * The unit is whatever `cost` measures (default: an estimated token count; char-budgeted callers pass
 * `promptLineChars`). `cost` must be non-decreasing in line length; a violation fails closed.
 */
import type {
  AppKnowledgeEntry,
  AppKnowledgeIndexInput,
  AppKnowledgeIndexStats,
} from './app-knowledge-index.ts'
import type { GridRoute } from './proxy-grid.ts'

export const P0_PROMPT_LANES = Object.freeze([
  'system',
  'sink_dossier',
  'active_exchanges',
] as const)
export type P0PromptLaneId = (typeof P0_PROMPT_LANES)[number]
export type PromptLanePriority = 0 | 1 | 2 | 3
export const PROMPT_BUDGET_ALLOCATED_EVENT = 'swarm.prompt_budget.allocated'

export interface PromptLane {
  readonly id: string
  /** Rank of a non-P0 lane (1 = highest, default 2); P0 lane ids are always priority 0. */
  readonly priority?: Exclude<PromptLanePriority, 0>
  /** Section header, rendered only when at least one item survives. */
  readonly header?: string
  /** Whole ranked units, most important first: the allocator keeps a prefix and never splices an item. */
  readonly items: readonly string[]
  /** Where the trimmed remainder stays reachable (appended to the lane's truncation notice). */
  readonly reach?: string
}

export type PromptLaneStatus = 'full' | 'trimmed' | 'omitted'

export interface PromptLaneAllocation {
  readonly id: string
  readonly priority: PromptLanePriority
  readonly status: PromptLaneStatus
  /** Rendered lines: header + kept items + the truncation notice when trimmed (empty when omitted). */
  readonly lines: readonly string[]
  readonly requested: number
  readonly allocated: number
  readonly keptItems: number
  readonly totalItems: number
  readonly omittedItems: number
  readonly notice?: string
}

export interface PromptBudgetLaneTelemetry {
  readonly id: string
  readonly priority: PromptLanePriority
  readonly status: PromptLaneStatus
  readonly requested: number
  readonly allocated: number
  readonly kept: number
  readonly omitted: number
}

export interface PromptBudgetAllocatedEvent {
  readonly type: typeof PROMPT_BUDGET_ALLOCATED_EVENT
  readonly surface: string
  readonly totalTokens: number
  readonly requested: number
  readonly allocated: number
  readonly trimmedLanes: readonly string[]
  readonly omittedLanes: readonly string[]
  readonly omittedItems: number
  readonly lanes: readonly PromptBudgetLaneTelemetry[]
}

export interface PromptBudgetAllocation {
  readonly totalTokens: number
  readonly allocated: number
  /** Per-lane outcome, in input (render) order. */
  readonly lanes: readonly PromptLaneAllocation[]
  /** Closing accounting line naming every lane omitted whole (absent when none was). */
  readonly omissionNotice?: string
  /** Every lane's lines in input order, then the omission notice, joined by newlines. */
  readonly text: string
  readonly event: PromptBudgetAllocatedEvent
}

export interface PromptBudgetOptions {
  /** Telemetry label of the rendered surface (e.g. `architecture_map`, `blackboard_digest`). */
  readonly surface?: string
  /** Cost of one rendered line incl. its separator (default `estimatePromptTokens`). */
  readonly cost?: (line: string) => number
  readonly onAllocated?: ((event: PromptBudgetAllocatedEvent) => void) | undefined
}

/** The budget cannot hold the P0 lanes plus the mandatory omission accounting (a caller sizing bug). */
export class PromptBudgetOverflowError extends Error {
  readonly code = 'prompt_budget_p0_overflow'
  readonly surface: string
  readonly totalTokens: number
  readonly required: number

  constructor(surface: string, totalTokens: number, required: number) {
    super(
      `prompt budget ${totalTokens} for ${surface} cannot hold its P0 lanes and omission accounting (${required} required)`,
    )
    this.name = 'PromptBudgetOverflowError'
    this.surface = surface
    this.totalTokens = totalTokens
    this.required = required
  }
}

/** Estimated tokens (~4 chars per token) of one line plus its newline separator. */
export const estimatePromptTokens = (line: string): number => Math.ceil((line.length + 1) / 4)
/** Exact characters of one line plus its newline separator (the joined text never exceeds the char budget). */
export const promptLineChars = (line: string): number => line.length + 1

const P0_IDS: ReadonlySet<string> = new Set(P0_PROMPT_LANES)
const LOWER_TIERS = [1, 2, 3] as const

export function promptLanePriority(lane: Pick<PromptLane, 'id' | 'priority'>): PromptLanePriority {
  return P0_IDS.has(lane.id) ? 0 : (lane.priority ?? 2)
}

function promptLaneTrimNotice(
  lane: Pick<PromptLane, 'id' | 'reach'>,
  omitted: number,
  total: number,
): string {
  return `- …[${lane.id}: +${omitted} of ${total} omitted for the prompt budget${lane.reach ? `; ${lane.reach}` : ''}]`
}

function promptOmissionNotice(lanes: readonly Pick<PromptLane, 'id' | 'items'>[]): string {
  const items = lanes.reduce((n, l) => n + l.items.length, 0)
  return `…[prompt budget: omitted ${lanes.map(l => `${l.id}(${l.items.length})`).join(', ')}; +${items} item(s)]`
}

interface LanePlan {
  readonly lane: PromptLane
  readonly priority: PromptLanePriority
  readonly headerCost: number
  readonly itemCosts: readonly number[]
  readonly requested: number
  kept: number
  notice?: string
  omitted: boolean
}

const sum = (xs: readonly number[]): number => xs.reduce((a, b) => a + b, 0)

/** Fill one lower tier from `remaining`; returns what is left (refunds of unused notice / header reservations included). */
function fillTier(
  tier: readonly LanePlan[],
  remaining: number,
  cost: (line: string) => number,
): number {
  const tierCost = sum(tier.map(p => p.requested))
  if (tierCost <= remaining) {
    for (const p of tier) p.kept = p.itemCosts.length
    return remaining - tierCost
  }
  // Fixed cost per admitted lane: its header plus a worst-case notice, so item allocation can never overrun.
  const admitted: Array<{ plan: LanePlan; worstNotice: number }> = []
  for (const plan of tier) {
    const total = plan.itemCosts.length
    const worstNotice = cost(promptLaneTrimNotice(plan.lane, total, total))
    if (plan.headerCost + worstNotice > remaining) {
      plan.omitted = true
      continue
    }
    remaining -= plan.headerCost + worstNotice
    admitted.push({ plan, worstNotice })
  }
  // Round-robin rows: a lane closes at its first item that no longer fits (kept items stay a ranked prefix).
  const open = new Set(admitted.map(a => a.plan))
  for (let i = 0; open.size > 0; i += 1) {
    for (const { plan } of admitted) {
      if (!open.has(plan)) continue
      const c = plan.itemCosts[i]
      if (c === undefined || c > remaining) {
        open.delete(plan)
        continue
      }
      remaining -= c
      plan.kept = i + 1
    }
  }
  for (const { plan, worstNotice } of admitted) {
    const total = plan.itemCosts.length
    if (plan.kept === total) {
      remaining += worstNotice
    } else if (plan.kept === 0) {
      plan.omitted = true
      remaining += plan.headerCost + worstNotice
    } else {
      plan.notice = promptLaneTrimNotice(plan.lane, total - plan.kept, total)
      remaining += worstNotice - cost(plan.notice)
    }
  }
  return remaining
}

export function allocatePromptBudget(
  totalTokens: number,
  lanes: readonly PromptLane[],
  options: PromptBudgetOptions = {},
): PromptBudgetAllocation {
  const surface = options.surface ?? 'prompt'
  if (!Number.isFinite(totalTokens) || totalTokens < 0) {
    throw new RangeError(`prompt budget for ${surface} must be a finite non-negative number`)
  }
  const total = Math.floor(totalTokens)
  const cost = options.cost ?? estimatePromptTokens
  const ids = new Set<string>()
  for (const lane of lanes) {
    if (ids.has(lane.id)) throw new RangeError(`duplicate prompt lane id ${lane.id} on ${surface}`)
    ids.add(lane.id)
  }
  const plans: LanePlan[] = lanes.map(lane => {
    const headerCost = lane.header !== undefined ? cost(lane.header) : 0
    const itemCosts = lane.items.map(cost)
    const requested = itemCosts.length === 0 ? 0 : headerCost + sum(itemCosts)
    return {
      lane,
      priority: promptLanePriority(lane),
      headerCost,
      itemCosts,
      requested,
      kept: 0,
      omitted: false,
    }
  })
  const requested = sum(plans.map(p => p.requested))
  if (requested <= total) {
    for (const p of plans) p.kept = p.itemCosts.length
  } else {
    const p0Cost = sum(plans.filter(p => p.priority === 0).map(p => p.requested))
    for (const p of plans) if (p.priority === 0) p.kept = p.itemCosts.length
    const lower = plans.filter(p => p.priority > 0 && p.itemCosts.length > 0)
    // Worst case every lower lane is omitted whole: its accounting line is reserved up front.
    const reserve = cost(promptOmissionNotice(lower.map(p => p.lane)))
    let remaining = total - p0Cost - reserve
    if (remaining < 0) throw new PromptBudgetOverflowError(surface, total, p0Cost + reserve)
    for (const tier of LOWER_TIERS) {
      remaining = fillTier(
        lower.filter(p => p.priority === tier),
        remaining,
        cost,
      )
    }
  }
  const omittedPlans = plans.filter(p => p.omitted)
  const omissionNotice =
    omittedPlans.length > 0 ? promptOmissionNotice(omittedPlans.map(p => p.lane)) : undefined
  const allocations = plans.map(planAllocation)
  const allocated =
    sum(allocations.map(a => a.allocated)) +
    (omissionNotice !== undefined ? cost(omissionNotice) : 0)
  if (allocated > total) {
    throw new PromptBudgetOverflowError(surface, total, allocated)
  }
  const event: PromptBudgetAllocatedEvent = Object.freeze({
    type: PROMPT_BUDGET_ALLOCATED_EVENT,
    surface,
    totalTokens: total,
    requested,
    allocated,
    trimmedLanes: allocations.filter(a => a.status === 'trimmed').map(a => a.id),
    omittedLanes: allocations.filter(a => a.status === 'omitted').map(a => a.id),
    omittedItems: sum(allocations.map(a => a.omittedItems)),
    lanes: allocations.map(a => ({
      id: a.id,
      priority: a.priority,
      status: a.status,
      requested: a.requested,
      allocated: a.allocated,
      kept: a.keptItems,
      omitted: a.omittedItems,
    })),
  })
  options.onAllocated?.(event)
  const text = [
    ...allocations.flatMap(a => a.lines),
    ...(omissionNotice !== undefined ? [omissionNotice] : []),
  ]
  return Object.freeze({
    totalTokens: total,
    allocated,
    lanes: Object.freeze(allocations),
    ...(omissionNotice !== undefined ? { omissionNotice } : {}),
    text: text.join('\n'),
    event,
  })

  function planAllocation(p: LanePlan): PromptLaneAllocation {
    const totalItems = p.itemCosts.length
    const status: PromptLaneStatus = p.omitted
      ? 'omitted'
      : p.kept < totalItems
        ? 'trimmed'
        : 'full'
    const keptItems = p.omitted ? 0 : p.kept
    const lines =
      keptItems === 0
        ? []
        : [
            ...(p.lane.header !== undefined ? [p.lane.header] : []),
            ...p.lane.items.slice(0, keptItems),
            ...(p.notice !== undefined ? [p.notice] : []),
          ]
    const allocated =
      keptItems === 0
        ? 0
        : p.headerCost +
          sum(p.itemCosts.slice(0, keptItems)) +
          (p.notice !== undefined ? cost(p.notice) : 0)
    return Object.freeze({
      id: p.lane.id,
      priority: p.priority,
      status,
      lines: Object.freeze(lines),
      requested: p.requested,
      allocated,
      keptItems,
      totalItems,
      omittedItems: totalItems - keptItems,
      ...(p.notice !== undefined ? { notice: p.notice } : {}),
    })
  }
}

// ---- T=0 Architecture Map lanes ---------------------------------------------------------------------------------

/** Route → module grouping (`routeModuleOf`, injected so the blackboard can import this allocator cycle-free). */
type ModuleOf = (pathTemplate: string) => string

/** Static reference sections of the map, in render order, with their prompt-budget tier. */
const ARCHITECTURE_MAP_SECTIONS = [
  ['sink_hypothesis', 1],
  ['guard_asymmetry', 2],
  ['role_premise', 2],
  ['orm_obligation', 3],
] as const

/** Every module of one origin, risk-ranked (mutating routes weigh double, then route count). */
function originModulesLine(
  origin: string,
  routes: readonly GridRoute[],
  moduleOf: ModuleOf,
): string {
  const modules = new Map<string, { routes: number; mutations: number }>()
  for (const r of routes) {
    if (r.origin !== origin) continue
    const key = moduleOf(r.pathTemplate)
    const m = modules.get(key) ?? { routes: 0, mutations: 0 }
    m.routes += 1
    if (r.isMutation) m.mutations += 1
    modules.set(key, m)
  }
  const risk = (c: { routes: number; mutations: number }): number => c.mutations * 2 + c.routes
  const ranked = [...modules.entries()].sort((a, b) => risk(b[1]) - risk(a[1]))
  return `origin ${origin}: ${ranked.map(([m, c]) => `${m}(${c.routes}/${c.mutations}w)`).join(' ')}`
}

/**
 * T=0 Architecture Map as prompt lanes (lane order = render order): the P0 `system` header + usage line, then the
 * code graph, origin modules, protocol summary, sink hypotheses (risk-ranked index order) and the reference-only
 * static sections by tier. A trimmed section names its remainder; every row stays reachable via `repo_search`.
 */
export function architectureMapLanes(
  entries: readonly AppKnowledgeEntry[],
  stats: AppKnowledgeIndexStats,
  input: Pick<AppKnowledgeIndexInput, 'routes' | 'codeGraph'>,
  moduleOf: ModuleOf,
): PromptLane[] {
  const g = input.codeGraph?.stats
  const kinds = Object.entries(stats.byKind)
    .map(([k, n]) => `${k}=${n}`)
    .join(' ')
  const head = `# T=0 Architecture Map (${entries.length} entries; ${kinds || 'empty'})`
  const usage = 'Use repo_search for details; static entries are hypotheses until verified live.'
  const langs = g ? g.languages.join(',') || 'none' : ''
  const graph = g
    ? `code graph: ${g.filesIndexed} files, ${g.symbolsIndexed} symbols [${langs}]${g.truncated ? ' (truncated)' : ''}`
    : undefined
  const sdl = stats.byKind.sdl_operation ?? 0
  const actions = stats.byKind.server_action ?? 0
  const liveActions = entries.filter(e => e.kind === 'server_action' && e.id.startsWith('action:'))
  const protocol = `graphql operations: ${sdl}; server actions: ${actions} (${liveActions.length} with a live Next-Action id)`
  const lanes: PromptLane[] = [
    { id: 'system', items: [head, usage] },
    { id: 'code_graph', priority: 1, items: graph ? [graph] : [] },
    {
      id: 'origin_modules',
      priority: 1,
      items: stats.origins.map(o => originModulesLine(o, input.routes, moduleOf)),
      reach: 'repo_search kinds [live_route]',
    },
    { id: 'protocol_summary', priority: 1, items: sdl + actions > 0 ? [protocol] : [] },
  ]
  for (const [kind, priority] of ARCHITECTURE_MAP_SECTIONS) {
    const rows = entries.filter(e => e.kind === kind)
    lanes.push({
      id: kind,
      priority,
      header: `## ${kind} (${rows.length}; reference only, unverified)`,
      items: rows.map(e => `- ${e.summary}${e.file ? ` @ ${e.file}:${e.line ?? 0}` : ''}`),
      reach: `repo_search kinds [${kind}]`,
    })
  }
  return lanes
}
