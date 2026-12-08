/**
 * C19 W0: run-scoped, silent review-lead escrow.
 *
 * During the run the escrow only COLLECTS kernel-rejected `verify` attempts (`observeRejection`); it never surfaces a
 * lead, finding, or prompt hint mid-run. A `refuted` verdict on a key exculpates it for the rest of the run
 * (`exculpatoryPoison`), and an operation confirmed in the run suppresses every lead on it. Only `flush()` (called
 * post-settlement, once) runs the pure admission over the escrowed candidates, deduplicates to one lead per
 * `(origin, operationKey, family)`, and enforces the finite run ceiling from `resolveReviewLeadRunBudget`.
 * Structured, secret-free telemetry: `v9.lead.evaluated` / `v9.lead.admitted` / `v9.lead.refuted` / `v9.lead.truncated`.
 */
import {
  leadKeyOf,
  type LeadAdmissionDecision,
  type LeadRejectClass,
  type VerificationLead,
} from '../../../lead.ts'
import { resolveReviewLeadRunBudget } from '../../run-safety-budgets.ts'
import {
  classifyLeadCandidate,
  confirmedOperationKeyOf,
  evaluateLeadAdmission,
  type LeadAdmissionInput,
  type LeadCandidate,
} from './lead-admission.ts'
import { isClassifiedRejectCode } from './reject-lattice.ts'

export type ReviewLeadEscrowEvent =
  | {
      readonly type: 'v9.lead.evaluated'
      readonly leadKey: string
      readonly reasonCode: string
      readonly reasonCodeClassified: boolean
      readonly rejectClass: LeadRejectClass
      readonly admitted: boolean
      readonly dropReason: string | null
    }
  | {
      readonly type: 'v9.lead.admitted'
      readonly leadKey: string
      readonly leadId: string
      readonly admitClass: string
      readonly witnessKinds: readonly string[]
    }
  | { readonly type: 'v9.lead.refuted'; readonly leadKey: string; readonly reasonCode: string }
  | {
      readonly type: 'v9.lead.truncated'
      readonly stage: 'observe' | 'flush'
      readonly ceiling: number
      readonly dropped: number
    }

export interface ReviewLeadEscrowOptions {
  /** Explicit lead ceiling (still clamped to the hard ceiling); default scales with `runWorkload`. */
  readonly maxLeads?: number
  readonly runWorkload?: number
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly onEvent?: (event: ReviewLeadEscrowEvent) => void
}
export interface ReviewLeadEscrowFlushDeps {
  /** Additional `confirmedOperationKeyOf(origin, operationKey)` keys confirmed in the run (e.g. the endpoint ledger). */
  readonly confirmedOperationKeys?: Iterable<string>
  /** Admission override (tests / replay); defaults to the pure `evaluateLeadAdmission`. */
  readonly evaluate?: (input: LeadAdmissionInput) => LeadAdmissionDecision
}
export interface ReviewLeadEscrow {
  observeRejection(candidate: LeadCandidate): void
  observeConfirmed(origin: string, operationKey: string): void
  exculpatoryPoison(key: {
    readonly origin: string
    readonly operationKey: string
    readonly family: string
  }): void
  /** Post-settlement, one-shot: later calls (and later observations) yield nothing. */
  flush(deps?: ReviewLeadEscrowFlushDeps): readonly VerificationLead[]
}

export function createReviewLeadEscrow(opts: ReviewLeadEscrowOptions = {}): ReviewLeadEscrow {
  const budget = resolveReviewLeadRunBudget(
    {
      ...(opts.maxLeads !== undefined ? { explicit: opts.maxLeads } : {}),
      ...(opts.runWorkload !== undefined ? { runWorkload: opts.runWorkload } : {}),
    },
    opts.env,
  )
  const pending = new Map<string, LeadCandidate[]>()
  const poisoned = new Set<string>()
  const confirmed = new Set<string>()
  let observed = 0,
    observeDropped = 0,
    settled = false
  const emit = (e: ReviewLeadEscrowEvent): void => opts.onEvent?.(e)

  const poison = (key: string, reasonCode: string): void => {
    if (poisoned.has(key)) return
    poisoned.add(key)
    observed -= pending.get(key)?.length ?? 0
    pending.delete(key)
    emit({ type: 'v9.lead.refuted', leadKey: key, reasonCode })
  }

  return {
    observeRejection(candidate) {
      if (settled) return
      const key = leadKeyOf(candidate)
      if (classifyLeadCandidate(candidate) === 'refuted') return poison(key, candidate.reasonCode)
      if (poisoned.has(key)) return
      if (observed >= budget.maxObserved) {
        observeDropped++
        return
      }
      const list = pending.get(key) ?? []
      list.push(candidate)
      pending.set(key, list)
      observed++
    },
    observeConfirmed(origin, operationKey) {
      if (!settled) confirmed.add(confirmedOperationKeyOf(origin, operationKey))
    },
    exculpatoryPoison(key) {
      if (!settled) poison(leadKeyOf(key), 'exculpatory_poison')
    },
    flush(deps = {}) {
      if (settled) return []
      settled = true
      if (observeDropped > 0) {
        emit({
          type: 'v9.lead.truncated',
          stage: 'observe',
          ceiling: budget.maxObserved,
          dropped: observeDropped,
        })
      }
      const confirmedKeys = new Set([...confirmed, ...(deps.confirmedOperationKeys ?? [])])
      const evaluate = deps.evaluate ?? evaluateLeadAdmission
      const leads: VerificationLead[] = []
      let flushDropped = 0
      for (const [key, candidates] of pending) {
        for (const candidate of candidates) {
          const d = evaluate({ candidate, confirmedOperationKeys: confirmedKeys })
          emit({
            type: 'v9.lead.evaluated',
            leadKey: key,
            reasonCode: candidate.reasonCode,
            reasonCodeClassified: isClassifiedRejectCode(candidate.reasonCode),
            rejectClass: d.rejectClass,
            admitted: d.admitted,
            dropReason: d.admitted ? null : d.dropReason,
          })
          if (!d.admitted) continue
          if (leads.length >= budget.maxLeads) flushDropped++
          else {
            leads.push(d.lead)
            emit({
              type: 'v9.lead.admitted',
              leadKey: key,
              leadId: d.lead.leadId,
              admitClass: d.lead.admitClass,
              witnessKinds: d.lead.witnesses.map(w => w.kind),
            })
          }
          break
        }
      }
      pending.clear()
      if (flushDropped > 0) {
        emit({
          type: 'v9.lead.truncated',
          stage: 'flush',
          ceiling: budget.maxLeads,
          dropped: flushDropped,
        })
      }
      return Object.freeze(leads)
    },
  }
}
