/**
 * W3-B — Planner `StepSource` adapters and deterministic composition.
 *
 * Three planner families feed the frontier through the `StepSource` SPI:
 *  - threat model (`recon` / `deterministic` / `planning` phases),
 *  - chain planner (`planning` / `investigation`),
 *  - post-confirmation variant sweep (`investigation` / `verification`).
 *
 * Each adapter wraps a host-bound `StepProposalProvider`; the default provider proposes nothing, so
 * `STEP_SOURCES` is a safe, frozen default composition until the host binds live providers.
 *
 * `composeStepSources` runs sources sequentially in order, hands each source only the remaining
 * proposal budget, stops on abort / expired deadline / exhausted run budget, stamps `sourceId` from
 * the owning source, drops proposals on root-violation edges the view already reports closed
 * (Primitive 2; configurable so the `FrontierPort` can own that rejection instead), and returns a
 * frozen list ordered by descending `priority` (ties: source order, then source-local order).
 */
import { normalizeRootViolationEdgeKey } from '../frontier/frontier-port.ts'
import type { PlannerView, StepBudget, StepProposal, StepSource } from '../spi.ts'
import type { RunPhaseId } from '../state/types.ts'

/** A proposal as emitted by a provider; `sourceId` is always re-stamped by the owning source. */
export type StepProposalDraft = Omit<StepProposal, 'sourceId'> & { readonly sourceId?: string }

export type StepProposalProvider = (
  view: PlannerView,
  budget: StepBudget,
  signal: AbortSignal,
) => readonly StepProposalDraft[] | Promise<readonly StepProposalDraft[]>

export interface PlannerStepSourceOptions {
  /** Phases in which the source proposes; outside them it returns `[]` without calling the provider. */
  readonly phases?: readonly RunPhaseId[]
}

export interface ComposeStepSourcesOptions {
  /**
   * Drop proposals whose `rootViolationKey` is already in `view.closedRootViolationEdges`
   * (default `true`). Pass `false` to let them through so `FrontierPort.preview` records the
   * `closed_root_edge` rejection and `closedByRootEdge` telemetry itself.
   */
  readonly filterClosedRootEdges?: boolean
  /** Clock used for `budget.deadlineMs` (absolute epoch ms). Default `Date.now`. */
  readonly now?: () => number
}

const emptyProvider: StepProposalProvider = () => []

function capOf(budget: StepBudget): number {
  const max = budget.maxProposals
  if (!Number.isFinite(max)) return max > 0 ? Number.POSITIVE_INFINITY : 0
  return Math.max(0, Math.floor(max))
}

function createPlannerStepSource(
  id: string,
  defaultPhases: readonly RunPhaseId[],
  provider: StepProposalProvider,
  opts: PlannerStepSourceOptions,
): StepSource {
  const phases = Object.freeze([...(opts.phases ?? defaultPhases)])
  return Object.freeze({
    id,
    async propose(view: PlannerView, budget: StepBudget, signal: AbortSignal): Promise<readonly StepProposal[]> {
      const cap = capOf(budget)
      if (signal.aborted || cap <= 0 || !phases.includes(view.phase)) return Object.freeze([])
      const drafts = await provider(view, budget, signal)
      return Object.freeze(drafts.slice(0, cap).map(d => Object.freeze({ ...d, sourceId: id })))
    },
  })
}

export const THREAT_MODEL_STEP_SOURCE_ID = 'threat-model'
export const CHAIN_PLANNER_STEP_SOURCE_ID = 'chain-planner'
export const VARIANT_SWEEP_STEP_SOURCE_ID = 'variant-sweep'

export function createThreatModelStepSource(provider: StepProposalProvider = emptyProvider, opts: PlannerStepSourceOptions = {}): StepSource {
  return createPlannerStepSource(THREAT_MODEL_STEP_SOURCE_ID, ['recon', 'deterministic', 'planning'], provider, opts)
}

export function createChainPlannerStepSource(provider: StepProposalProvider = emptyProvider, opts: PlannerStepSourceOptions = {}): StepSource {
  return createPlannerStepSource(CHAIN_PLANNER_STEP_SOURCE_ID, ['planning', 'investigation'], provider, opts)
}

export function createVariantSweepStepSource(provider: StepProposalProvider = emptyProvider, opts: PlannerStepSourceOptions = {}): StepSource {
  return createPlannerStepSource(VARIANT_SWEEP_STEP_SOURCE_ID, ['investigation', 'verification'], provider, opts)
}

/** Default ordered composition (threat model → chain planner → variant sweep); frozen, stateless. */
export const STEP_SOURCES: readonly StepSource[] = Object.freeze([
  createThreatModelStepSource(),
  createChainPlannerStepSource(),
  createVariantSweepStepSource(),
])

function deadlineExpired(budget: StepBudget, now: () => number): boolean {
  return budget.deadlineMs !== undefined && now() >= budget.deadlineMs
}

interface RankedProposal {
  readonly proposal: StepProposal
  readonly sourceIndex: number
  readonly localIndex: number
}

function rankProposals(ranked: readonly RankedProposal[]): readonly StepProposal[] {
  const ordered = [...ranked].sort((a, b) =>
    b.proposal.priority - a.proposal.priority || a.sourceIndex - b.sourceIndex || a.localIndex - b.localIndex)
  return Object.freeze(ordered.map(r => r.proposal))
}

/**
 * Compose `sources` into one budgeted proposal list. Sources run sequentially; abort, an expired
 * `deadlineMs`, or an exhausted budget stop composition before the next source is invoked. Output
 * from the source that was running when the signal aborted is discarded; earlier sources' output is
 * returned. A source that throws (while not aborted) propagates its error — no silent fallback.
 */
export async function composeStepSources(
  sources: readonly StepSource[],
  view: PlannerView,
  budget: StepBudget,
  signal: AbortSignal,
  opts: ComposeStepSourcesOptions = {},
): Promise<readonly StepProposal[]> {
  const now = opts.now ?? Date.now
  const cap = capOf(budget)
  const filterClosed = opts.filterClosedRootEdges ?? true
  const closedEdges = new Set(view.closedRootViolationEdges.map(normalizeRootViolationEdgeKey).filter(k => k !== ''))
  const ranked: RankedProposal[] = []
  if (cap <= 0 || view.budgets.exhausted) return Object.freeze([])
  for (const [sourceIndex, source] of sources.entries()) {
    const remaining = cap - ranked.length
    if (remaining <= 0 || signal.aborted || deadlineExpired(budget, now)) break
    let proposals: readonly StepProposal[]
    try {
      proposals = await source.propose(view, Object.freeze({ ...budget, maxProposals: remaining }), signal)
    } catch (err) {
      if (signal.aborted) break
      throw err
    }
    if (signal.aborted) break
    let localIndex = 0
    for (const p of proposals) {
      if (ranked.length >= cap) break
      const edge = p.rootViolationKey !== undefined ? normalizeRootViolationEdgeKey(p.rootViolationKey) : ''
      if (filterClosed && edge !== '' && closedEdges.has(edge)) continue
      const proposal = p.sourceId === source.id && Object.isFrozen(p) ? p : Object.freeze({ ...p, sourceId: source.id })
      ranked.push({ proposal, sourceIndex, localIndex: localIndex++ })
    }
  }
  return rankProposals(ranked)
}
