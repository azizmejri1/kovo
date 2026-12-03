/**
 * fx-4 — typed `Result<T, BrokerRejection>` at broker admission seams.
 *
 * Internal admission helpers return a tagged `BrokerRejection` instead of throwing, so callers can
 * branch on `kind` without `instanceof` chains. Public broker-facing signatures stay unchanged:
 * the seam owner converts an `Err` back into its existing exception via `unwrapOrThrow`.
 */
import { err, ok, type Result } from './result.ts'

export type BrokerRejectionKind = 'denied' | 'budget_exhausted' | 'circuit_open' | 'approval_required'

export interface BrokerRejection {
  readonly kind: BrokerRejectionKind
  readonly message: string
  readonly meta?: Readonly<Record<string, number | string | boolean>>
}

export interface RequestBudgetInput {
  /** Operation label used in the rejection message (e.g. `race_burst`). */
  readonly label: string
  /** Requests this operation would charge up front. */
  readonly count: number
  readonly spentRequests: number
  /** `<= 0` means unlimited. */
  readonly budgetRequests: number
}

/** Up-front request-budget admission: `Err(budget_exhausted)` when `count` would overrun a finite budget. */
export function evaluateRequestBudget(input: RequestBudgetInput): Result<void, BrokerRejection> {
  const { label, count, spentRequests, budgetRequests } = input
  if (budgetRequests <= 0 || spentRequests + count <= budgetRequests) return ok(undefined)
  return err({
    kind: 'budget_exhausted',
    message: `${label} of ${count} request(s) would exceed the run request budget (${spentRequests}/${budgetRequests}).`,
    meta: { count, spentRequests, budgetRequests },
  })
}
