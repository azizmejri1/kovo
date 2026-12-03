/**
 * v6 graphwire probe-plan selection.
 *
 * Phase-0 persists every AST/declared route in the endpoint store (lossless) and reports a ranked,
 * clustered probe plan. Consumers use this module to bound *probe breadth* to that plan without
 * ever trimming the store. Extracted from `execution.ts` to keep the orchestrator shrinking.
 */
import type { CodeToRuntimeHypothesis } from '../../discovery/graph/program-graph.ts'

/** Compact Phase-0 ranked probe plan emitted by the Program-Graph recon. */
export interface Phase0ProbePlanSummary {
  totalRoutes?: number
  priority?: number
  schemaTyped?: number
  longTail?: number
  clusters?: number
  representatives?: number
  probeSubset?: number
  sample?: readonly string[]
}

/** Extra Phase-0 result fields emitted by the Program-Graph recon (graphwire). */
export interface Phase0GraphwireExtras {
  probePlan?: Phase0ProbePlanSummary
  codeToRuntimeHypotheses?: readonly CodeToRuntimeHypothesis[]
}

/** Per-run Phase-0 plan cache. The plan only orders probing; it never rewrites the endpoint store. */
export class ProbePlanRegistry {
  private readonly plans = new Map<string, Phase0ProbePlanSummary>()

  record(events: { event: (...args: any[]) => unknown }, runId: string, plan: Phase0ProbePlanSummary | undefined): void {
    if (!plan) return
    this.plans.set(runId, plan)
    try {
      events.event(
        runId,
        'deterministic_engine.probe_plan_ready',
        `Ranked probe plan ready: ${plan.probeSubset ?? plan.sample?.length ?? 0}/${plan.totalRoutes ?? '?'} routes prioritized (full store retained).`,
        {
          totalRoutes: plan.totalRoutes ?? null,
          priority: plan.priority ?? null,
          schemaTyped: plan.schemaTyped ?? null,
          clusters: plan.clusters ?? null,
          probeSubset: plan.probeSubset ?? plan.sample?.length ?? null,
        },
      )
    } catch { /* run may be gone */ }
  }

  /** Latest known ranked plan: in-memory after Phase-0, else the event log (resumed runs). */
  get(events: { eventsAfter: (...args: any[]) => Array<{ kind: string; detail: unknown }> }, runId: string): Phase0ProbePlanSummary | null {
    const cached = this.plans.get(runId)
    if (cached) return cached
    try {
      const event = events.eventsAfter(runId, 0).filter(e => e.kind === 'phase0.probe_plan').at(-1)
      const detail = event?.detail as Phase0ProbePlanSummary | undefined
      if (detail && Array.isArray(detail.sample) && detail.sample.length) {
        this.plans.set(runId, detail)
        return detail
      }
    } catch { /* store unavailable */ }
    return null
  }
}
