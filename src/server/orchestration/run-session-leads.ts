/**
 * C19 W1 (`C19-E1`..`C19-E7`): the run session's review-lead escrow lifecycle, identical for BOTH turn sources.
 *
 *   open   `createRunSessionLeadEscrow` binds ONE `ReviewLeadEscrow` per session; its structured `v9.lead.*` events go to
 *          the run event log and the `seam.lead.*` trace counters.
 *   during kernel rejections reach the escrow only through the silent rejection tap (`verify/leads/rejection-tap.ts`);
 *          confirmations reach it through the run's `FindingSink` (`observeLeadConfirmed`).
 *   close  `settleRunSessionLeads` (called by `closeRunSession` after every worker settled and BEFORE the run status /
 *          report is written) flushes the escrow through the pure admission and upserts each admitted lead into the
 *          finding-free `verification_leads` store.
 * A lead never becomes a finding, never changes confirmed counts / exit codes, and nothing here is model-visible.
 */
import type { VerificationLead } from '../../lead.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import type { Run } from '../store.ts'
import {
  createReviewLeadEscrow,
  type ReviewLeadEscrow,
  type ReviewLeadEscrowEvent,
} from '../verify/leads/lead-escrow.ts'
import { leadOperationCovers, leadOperationKey, leadOrigin } from '../verify/leads/rejection-tap.ts'

/** Bind the session's escrow (both modes); `runWorkload` scales the finite lead ceiling. */
export function createRunSessionLeadEscrow(
  graph: Pick<LiveRunGraph, 'storage' | 'trace'>,
  run: Pick<Run, 'id'>,
  runWorkload: number,
): ReviewLeadEscrow {
  const onEvent = (e: ReviewLeadEscrowEvent): void => {
    if (e.type === 'v9.lead.evaluated') graph.trace.count('seam.lead.evaluated')
    else if (e.type === 'v9.lead.admitted') graph.trace.count('seam.lead.admitted')
    else if (e.type === 'v9.lead.refuted') graph.trace.count('seam.lead.refuted')
    try {
      graph.storage.event(
        run.id,
        e.type,
        `Review lead escrow: ${e.type.slice('v9.lead.'.length)}`,
        {
          ...e,
        },
      )
    } catch {
      /* store closed: the trace counter above still records the edge */
    }
  }
  return createReviewLeadEscrow({ runWorkload, onEvent })
}

/** Confirmed `(origin, operationKey)` pairs per session escrow (template-aware suppression at settlement). */
const confirmedOps = new WeakMap<object, Array<{ origin: string; op: string }>>()

const coveredByConfirmed = (escrow: object, lead: VerificationLead): boolean =>
  (confirmedOps.get(escrow) ?? []).some(
    c =>
      c.origin === lead.origin &&
      (leadOperationCovers(c.op, lead.operationKey) ||
        leadOperationCovers(lead.operationKey, c.op)),
  )

/** FindingSink confirm hook: an operation confirmed in the run suppresses every lead on it (`C19-E7`). */
export function observeLeadConfirmed(
  escrow: Pick<ReviewLeadEscrow, 'observeConfirmed'>,
  trace: Pick<LiveRunGraph['trace'], 'count'>,
  origin: string,
  method: string,
  path: string,
): void {
  const confirmed = { origin: leadOrigin(origin), op: leadOperationKey(method, path) }
  escrow.observeConfirmed(confirmed.origin, confirmed.op)
  const list = confirmedOps.get(escrow) ?? []
  list.push(confirmed)
  confirmedOps.set(escrow, list)
  trace.count('seam.lead.confirmed_observed')
}

function splitOperationKey(operationKey: string): { method: string; pathTemplate: string } {
  const space = operationKey.indexOf(' ')
  return space > 0
    ? { method: operationKey.slice(0, space), pathTemplate: operationKey.slice(space + 1) }
    : { method: '*', pathTemplate: operationKey }
}

const leadExchangeIds = (lead: VerificationLead): string[] => [
  ...new Set([lead.probeExchangeId, ...lead.witnesses.flatMap(w => w.exchangeIds)]),
]

export interface RunSessionLeadSettlement {
  readonly admitted: number
  readonly persisted: number
  readonly failed: number
}

/**
 * Post-settlement, one-shot: flush the escrow (`C19-E2`), admit (`C19-E3`/`E4`) and persist every admitted lead into
 * `verification_leads` (`C19-E5`). A persistence failure is reported as one structured event, never thrown.
 */
export function settleRunSessionLeads(
  graph: Pick<LiveRunGraph, 'storage' | 'trace'>,
  run: Pick<Run, 'id'>,
  escrow: ReviewLeadEscrow,
): RunSessionLeadSettlement {
  // A confirmed template operation (`/orgs/:id/...`) also suppresses its concrete-path leads.
  const leads = escrow.flush().filter(lead => !coveredByConfirmed(escrow, lead))
  graph.trace.count('seam.lead.flushed')
  let persisted = 0
  const failures: string[] = []
  for (const lead of leads) {
    try {
      graph.storage.upsertVerificationLead({
        runId: run.id,
        origin: lead.origin,
        ...splitOperationKey(lead.operationKey),
        operationKey: lead.operationKey,
        vulnClass: lead.family,
        oracle: lead.oracle,
        rejectCode: lead.reasonCode,
        admitClass: lead.admitClass,
        witnessKind: lead.witnesses.map(w => w.kind).join(','),
        exchangeIds: leadExchangeIds(lead),
        evidence: {
          leadId: lead.leadId,
          witnesses: lead.witnesses.map(w => ({ kind: w.kind, exchangeIds: [...w.exchangeIds] })),
        },
      })
      persisted += 1
    } catch (err) {
      failures.push(err instanceof Error ? err.name : typeof err)
    }
  }
  graph.trace.count('seam.lead.persisted', persisted)
  if (failures.length > 0) {
    try {
      graph.storage.event(run.id, 'v9.lead.persist_failed', 'Review lead persistence failed.', {
        failed: failures.length,
        errorNames: [...new Set(failures)],
      })
    } catch {
      /* store closed */
    }
  }
  return { admitted: leads.length, persisted, failed: failures.length }
}
