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

/** Secret-free per-escrow admission tally (finite enum keys only), read once by `settleRunSessionLeads`. */
interface LeadSettlementTally {
  evaluated: number
  readonly dropReasons: Map<string, number>
  readonly rejectClasses: Map<string, number>
}
const settlementTallies = new WeakMap<object, LeadSettlementTally>()

const bump = (counts: Map<string, number>, key: string): void => {
  counts.set(key, (counts.get(key) ?? 0) + 1)
}

/** Durable run event; a closed store is surfaced on the `seam.lead.event_dropped` trace counter, never swallowed. */
function writeLeadEvent(
  graph: Pick<LiveRunGraph, 'storage' | 'trace'>,
  runId: string,
  kind: string,
  message: string,
  detail: Record<string, unknown>,
): void {
  try {
    graph.storage.event(runId, kind, message, detail)
  } catch {
    graph.trace.count('seam.lead.event_dropped')
  }
}

/** Bind the session's escrow (both modes); `runWorkload` scales the finite lead ceiling. */
export function createRunSessionLeadEscrow(
  graph: Pick<LiveRunGraph, 'storage' | 'trace'>,
  run: Pick<Run, 'id'>,
  runWorkload: number,
): ReviewLeadEscrow {
  const tally: LeadSettlementTally = {
    evaluated: 0,
    dropReasons: new Map(),
    rejectClasses: new Map(),
  }
  const onEvent = (e: ReviewLeadEscrowEvent): void => {
    if (e.type === 'v9.lead.evaluated') {
      graph.trace.count('seam.lead.evaluated')
      tally.evaluated += 1
      bump(tally.rejectClasses, e.rejectClass)
      if (!e.admitted) bump(tally.dropReasons, e.dropReason ?? 'unspecified')
    } else if (e.type === 'v9.lead.admitted') graph.trace.count('seam.lead.admitted')
    else if (e.type === 'v9.lead.refuted') graph.trace.count('seam.lead.refuted')
    writeLeadEvent(
      graph,
      run.id,
      e.type,
      `Review lead escrow: ${e.type.slice('v9.lead.'.length)}`,
      {
        ...e,
      },
    )
  }
  const escrow = createReviewLeadEscrow({ runWorkload, onEvent })
  settlementTallies.set(escrow, tally)
  return escrow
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

/** FindingSink confirm hook: an operation confirmed in the run suppresses every lead on it (`C19-E7`, opId-aware). */
export function observeLeadConfirmed(
  escrow: Pick<ReviewLeadEscrow, 'observeConfirmed'>,
  trace: Pick<LiveRunGraph['trace'], 'count'>,
  origin: string,
  method: string,
  path: string,
  opId?: string,
): void {
  // BH16-04: a multiplexed opId is part of the identity, so `POST /graphql#gql:A` never suppresses `#gql:B`.
  const confirmed = { origin: leadOrigin(origin), op: leadOperationKey(method, path, opId) }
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
  /** Escrowed candidates the pure admission evaluated at flush (one `v9.lead.evaluated` event each). */
  readonly evaluated: number
  /** Admitted leads handed to persistence (after confirmed-operation suppression). */
  readonly admitted: number
  /** Admitted leads dropped because an operation confirmed in the run covers them (`C19-E7`). */
  readonly suppressedByConfirmed: number
  readonly persisted: number
  readonly failed: number
}

const settledEscrows = new WeakSet<object>()

const sortedCounts = (counts: ReadonlyMap<string, number> | undefined): Record<string, number> =>
  Object.fromEntries([...(counts ?? [])].sort(([a], [b]) => a.localeCompare(b)))

/**
 * Post-settlement, one-shot: flush the escrow (`C19-E2`), admit (`C19-E3`/`E4`) and persist every admitted lead into
 * `verification_leads` (`C19-E5`). A persistence failure is reported as one structured event, never thrown. One
 * secret-free `v9.lead.settled` event always closes the funnel (`evaluated -> admitted -> persisted` + drop reasons),
 * so "evaluated leads but zero `verification_leads` rows" is attributable from the run DB alone.
 */
export function settleRunSessionLeads(
  graph: Pick<LiveRunGraph, 'storage' | 'trace'>,
  run: Pick<Run, 'id'>,
  escrow: ReviewLeadEscrow,
): RunSessionLeadSettlement {
  // The escrow flush is one-shot: a repeat close persists nothing and must not overwrite the funnel with zeros.
  if (settledEscrows.has(escrow)) {
    return { evaluated: 0, admitted: 0, suppressedByConfirmed: 0, persisted: 0, failed: 0 }
  }
  settledEscrows.add(escrow)
  const flushed = escrow.flush()
  // A confirmed template operation (`/orgs/:id/...`) also suppresses its concrete-path leads.
  const leads = flushed.filter(lead => !coveredByConfirmed(escrow, lead))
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
    writeLeadEvent(graph, run.id, 'v9.lead.persist_failed', 'Review lead persistence failed.', {
      failed: failures.length,
      errorNames: [...new Set(failures)],
    })
  }
  const tally = settlementTallies.get(escrow)
  settlementTallies.delete(escrow)
  const settlement: RunSessionLeadSettlement = {
    evaluated: tally?.evaluated ?? 0,
    admitted: leads.length,
    suppressedByConfirmed: flushed.length - leads.length,
    persisted,
    failed: failures.length,
  }
  graph.trace.count('seam.lead.settled')
  writeLeadEvent(
    graph,
    run.id,
    'v9.lead.settled',
    `Review leads settled: ${settlement.evaluated} evaluated, ${settlement.admitted} admitted, ${persisted} persisted.`,
    {
      ...settlement,
      dropReasons: sortedCounts(tally?.dropReasons),
      rejectClasses: sortedCounts(tally?.rejectClasses),
    },
  )
  return settlement
}
