/**
 * W3-A1 — Orchestration service-provider interfaces consumed by W3-B (frontier/planning) and
 * W3-C (assignment runners/ledger).
 *
 *  - `StepSource` proposes candidate steps from a read-only `PlannerView`.
 *  - `FrontierPort` previews proposals purely (dedupe, in-flight, closed root-violation edges, caps)
 *    and commits a preview optimistically against an expected frontier revision.
 *  - `AssignmentLedger` leases plans and settles outcomes; `AssignmentRunner` executes one leased
 *    assignment inside a `RunScope`.
 *
 * Primitive 2 (root-violation edge closure): proposals carry an optional `rootViolationKey`, and
 * `FrontierPort.closeRootViolationEdge` closes an edge once its primary finding is confirmed, so
 * later proposals on the same edge are rejected as `closed_root_edge` instead of re-investigated.
 */
import type { RunScope } from './scope/run-scope.ts'
import type {
  AssignmentKind,
  AssignmentOutcome,
  AssignmentPlan,
  BudgetSnapshot,
  FrontierSnapshot,
  RunPhaseId,
  RunRevision,
} from './state/types.ts'

export {
  createRunScope,
  RunScopeRegistry,
  RunTombstonedError,
} from './scope/run-scope.ts'
export type {
  LateWriteAfterDisposeEvent,
  RunDrainReport,
  RunScope,
  RunScopeOptions,
  TombstoneMode,
} from './scope/run-scope.ts'

// ============================================================================
// Step sources (planning)
// ============================================================================

export interface StepProposal {
  readonly id: string
  /** `StepSource.id` that produced this proposal. */
  readonly sourceId: string
  readonly kind: AssignmentKind
  readonly target: string
  readonly priority: number
  /** Primitive 2 hook: the root-violation edge this step would investigate. */
  readonly rootViolationKey?: string
  readonly metadata?: Readonly<Record<string, unknown>>
}

export interface StepBudget {
  readonly maxProposals: number
  readonly remainingRequests?: number
  readonly remainingUsd?: number
  readonly deadlineMs?: number
}

/** Read-only projection of `RunState` handed to step sources. */
export interface PlannerView {
  readonly runId: string
  readonly phase: RunPhaseId
  readonly revision: RunRevision
  readonly frontier: FrontierSnapshot
  readonly budgets: BudgetSnapshot
  readonly inFlightIds: readonly string[]
  readonly closedRootViolationEdges: readonly string[]
}

export interface StepSource {
  readonly id: string
  propose(view: PlannerView, budget: StepBudget, signal: AbortSignal): Promise<readonly StepProposal[]>
}

// ============================================================================
// Frontier
// ============================================================================

export type FrontierRejectionReason =
  | 'duplicate'
  | 'in_flight'
  | 'closed_root_edge'
  | 'budget_cap'
  | 'stale'
  | (string & {})

export interface FrontierRejection {
  readonly proposalId: string
  readonly reason: FrontierRejectionReason
  readonly rootViolationKey?: string
}

export interface FrontierRootEdgeClosure {
  readonly proposalId: string
  readonly rootViolationKey: string
  readonly reason: string
}

export interface FrontierPreviewCounts {
  readonly proposed: number
  readonly accepted: number
  readonly rejected: number
  readonly closedByRootEdge: number
}

export interface FrontierPreview {
  /** Frontier revision the preview was computed against. */
  readonly revision: number
  readonly accepted: readonly StepProposal[]
  readonly rejected: readonly FrontierRejection[]
  readonly closedByRootEdge: readonly FrontierRootEdgeClosure[]
  readonly counts: FrontierPreviewCounts
}

export interface FrontierCommitResult {
  readonly committed: readonly string[]
  /** `true` when `expectedRevision` no longer matches; nothing is committed in that case. */
  readonly stale: boolean
}

export interface FrontierPort {
  /** Pure preview against confirmed / in-flight / closed root edges + caps. Performs no writes. */
  preview(proposals: readonly StepProposal[]): FrontierPreview
  /** Optimistic commit of a preview; must refuse (stale) if the frontier revision moved. */
  commit(preview: FrontierPreview, expectedRevision: number): FrontierCommitResult
  /** Primitive 2: close a root-violation edge once its primary finding is confirmed. */
  closeRootViolationEdge?(edgeKey: string, primaryFindingId: string): void
}

// ============================================================================
// Assignments
// ============================================================================

export interface Assignment<K extends AssignmentKind = AssignmentKind> {
  readonly id: string
  readonly runId: string
  readonly kind: K
  readonly plan: AssignmentPlan
  readonly leaseId: string
}

export interface AssignmentRunner<K extends AssignmentKind = AssignmentKind> {
  readonly kind: K
  run(a: Assignment<K>, scope: RunScope): Promise<AssignmentOutcome<K>>
}

export interface Lease {
  readonly leaseId: string
  readonly assignmentId: string
  readonly runId: string
  readonly acquiredAt: number
  readonly expiresAt?: number
}

export interface AssignmentLedger {
  /** Lease a plan; `null` when the plan is already leased/settled or the run cannot accept work. */
  lease(p: AssignmentPlan): Lease | null
  settle(id: string, o: AssignmentOutcome): void
  inFlight(runId: string): readonly string[]
}
