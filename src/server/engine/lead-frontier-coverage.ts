/**
 * Lead Market -> FrontierLedger projection (Council 7 conservation law on the live lead frontier).
 *
 * The market's backing (`MemoryFrontier` / durable `FrontierStore`) holds each lead's CURRENT status; Wave-2 deepening can
 * reopen a resolved lead, so the ledger is rebuilt from final states on every snapshot (the ledger is permutation-invariant:
 * the snapshot depends only on each item's final state). Every lead lands in exactly one bucket, keyed
 * `lead x protocol x source`, and `assertConservation()` runs before the coverage is reported. The backing's own status
 * counters must agree with the per-item projection, otherwise the frontier lost or double-counted an item.
 */
import { boundedTake, FrontierConservationError, FrontierLedger, type FrontierCoverageSnapshot } from './frontier-ledger.ts'
import type { ExecutableLead } from './lead-market.ts'
import { frontierProtocol } from '../storage/repos/frontier-store.ts'

/** Frontier source of a lead: the emitting specialist, else its host seed channel (never a raw id or target string). */
function leadSource(lead: ExecutableLead): string {
  if (lead.specialistId) return lead.specialistId
  if (lead.obligationKind) return 'obligation'
  return lead.id.startsWith('hyp_') ? 'hypothesis' : 'market'
}

/** Status counts reported by the frontier backing itself (`FrontierBacking.count`), cross-checked against the projection. */
export interface LeadBackingCounts {
  readonly queued: number
  readonly inFlight: number
}

/**
 * Projects every lead onto a fresh `FrontierLedger` (queued / inFlight / probed / verdicted / confirmed), asserts the
 * conservation law, cross-checks the backing's queued/in-flight counters, and returns the coverage snapshot.
 * `escalated_resolved` leads finished probing without a kernel verdict (inconclusive or escalation-refuted).
 */
export function leadFrontierCoverage(leads: Iterable<ExecutableLead>, backing: LeadBackingCounts): FrontierCoverageSnapshot {
  const ledger = new FrontierLedger()
  for (const lead of leads) {
    ledger.discover(lead.id, { lane: 'lead', protocol: frontierProtocol(lead.operationKey), source: leadSource(lead) })
    if (lead.status === 'queued') continue
    ledger.dispatch(lead.id)
    if (lead.status === 'confirmed' || lead.status === 'refuted') ledger.recordVerdict(lead.id, { confirmed: lead.status === 'confirmed' })
    else if (lead.status === 'escalated_resolved') ledger.recordProbe(lead.id)
  }
  ledger.assertConservation()
  const totals = ledger.totals()
  if (totals.queued !== backing.queued || totals.inFlight !== backing.inFlight) {
    throw new FrontierConservationError(
      `lead frontier drift: backing reports queued ${backing.queued} / inFlight ${backing.inFlight}, `
        + `items project to queued ${totals.queued} / inFlight ${totals.inFlight}`,
    )
  }
  return ledger.getCoverageSnapshot()
}

/** Physical byte bound on the snapshot's rendered `topLeads` window (render-only: every lead stays in the frontier). */
const TOP_LEADS_RENDER_BYTES = 2_048

/**
 * Byte-bounded render window over the ranked queue (`boundedTake`, never a count cap). The untaken tail is not dropped: it
 * stays queued in the frontier (counted by `coverage.totals.queued`) and its size is reported as `topLeadsOmitted`.
 */
export function renderTopLeads<T>(ranked: readonly T[]): { readonly topLeads: T[]; readonly topLeadsOmitted: number } {
  let topLeadsOmitted = 0
  const spill = (tail: readonly T[]): void => { topLeadsOmitted = tail.length }
  const topLeads = boundedTake(ranked, { guardId: 'LEAD_MARKET_TOP_LEADS_BYTES', maxBytes: TOP_LEADS_RENDER_BYTES, spill })
  return { topLeads, topLeadsOmitted }
}
