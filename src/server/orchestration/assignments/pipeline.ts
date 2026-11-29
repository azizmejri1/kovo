/**
 * W3-C — `AssignmentPipeline`: leases a plan from an `AssignmentLedger`, resolves the typed
 * `AssignmentRunner<K>` for its lane/kind, runs it inside a `RunScope`, and ALWAYS settles the
 * ledger and releases the lease (even on throw, abort, or a missing runner).
 *
 * Lanes: the three named execution lanes (`investigation`, `floor`, `verify_followup`) map onto
 * canonical `AssignmentKind`s (`investigation`, `deterministic`, `verification`). A plan built with
 * `createLaneAssignmentPlan` carries `metadata.lane`, so its lane runner wins over the kind runner.
 *
 * A disposed or aborted `RunScope` never acquires a lease or launches a runner (no orphaned
 * assignments after run teardown).
 */
import type { Assignment, AssignmentLedger, AssignmentRunner, Lease, RunScope } from '../spi.ts'
import type { AssignmentKind, AssignmentOutcome, AssignmentPlan } from '../state/types.ts'

export type AssignmentLane = 'investigation' | 'floor' | 'verify_followup'

export type LaneAssignmentKind<L extends AssignmentLane> = L extends 'investigation'
  ? 'investigation'
  : L extends 'floor'
    ? 'deterministic'
    : 'verification'

export const ASSIGNMENT_LANE_TO_KIND: Readonly<Record<AssignmentLane, AssignmentKind>> = Object.freeze({
  investigation: 'investigation',
  floor: 'deterministic',
  verify_followup: 'verification',
})

export type AssignmentRunnerRegistry = Partial<{ readonly [K in AssignmentKind]: AssignmentRunner<K> }> & {
  readonly floor?: AssignmentRunner<'deterministic'>
  readonly verify_followup?: AssignmentRunner<'verification'>
}

export type AssignmentRejectionReason = 'lease_unavailable' | 'scope_disposed' | 'missing_runner'

export interface AssignmentPipelineRejected {
  readonly status: 'rejected'
  readonly reason: AssignmentRejectionReason
  readonly assignmentId: string
  readonly runId: string
  readonly kind: AssignmentKind
}

export interface AssignmentPipelineSettled {
  readonly status: 'settled'
  readonly assignmentId: string
  readonly runId: string
  readonly kind: AssignmentKind
  readonly leaseId: string
  readonly outcome: AssignmentOutcome
}

export type AssignmentPipelineResult = AssignmentPipelineRejected | AssignmentPipelineSettled

interface PipelineEventBase {
  readonly assignmentId: string
  readonly runId: string
  readonly kind: AssignmentKind
}

export type AssignmentPipelineEvent =
  | (PipelineEventBase & { readonly type: 'rejected'; readonly reason: AssignmentRejectionReason })
  | (PipelineEventBase & { readonly type: 'leased'; readonly leaseId: string })
  | (PipelineEventBase & { readonly type: 'started'; readonly leaseId: string; readonly lane?: AssignmentLane })
  | (PipelineEventBase & { readonly type: 'settled'; readonly leaseId: string; readonly outcome: AssignmentOutcome })

export interface AssignmentPipelineOptions {
  readonly ledger: AssignmentLedger
  readonly runners: AssignmentRunnerRegistry
  /** Structured lifecycle telemetry; observer errors are isolated and never break settlement. */
  readonly onEvent?: (event: AssignmentPipelineEvent) => void
}

export interface AssignmentPipeline {
  readonly ledger: AssignmentLedger
  execute(plan: AssignmentPlan, scope: RunScope): Promise<AssignmentPipelineResult>
  executeLane<L extends AssignmentLane>(
    lane: L,
    input: Omit<AssignmentPlan, 'kind'>,
    scope: RunScope,
  ): Promise<AssignmentPipelineResult>
}

const LANES: ReadonlySet<string> = new Set<AssignmentLane>(['investigation', 'floor', 'verify_followup'])

function isAssignmentLane(value: unknown): value is AssignmentLane {
  return typeof value === 'string' && LANES.has(value)
}

/** Builds a plan for a named lane: canonical `kind` plus `metadata.lane` for exact runner resolution. */
export function createLaneAssignmentPlan<L extends AssignmentLane>(
  lane: L,
  input: Omit<AssignmentPlan, 'kind'>,
): AssignmentPlan {
  return { ...input, kind: ASSIGNMENT_LANE_TO_KIND[lane], metadata: { ...input.metadata, lane } }
}

/** Lane runner first (when `metadata.lane` is set), then the kind runner, then kind->lane fallbacks. */
function resolveRunner(runners: AssignmentRunnerRegistry, plan: AssignmentPlan): AssignmentRunner | undefined {
  const table = runners as Readonly<Record<string, AssignmentRunner | undefined>>
  const lane = plan.metadata?.lane
  if (isAssignmentLane(lane)) return table[lane] ?? table[plan.kind]
  const byKind = table[plan.kind]
  if (byKind) return byKind
  if (plan.kind === 'deterministic') return runners.floor as AssignmentRunner | undefined
  if (plan.kind === 'verification') return runners.verify_followup as AssignmentRunner | undefined
  return undefined
}

function describeError(err: unknown): string {
  if (err instanceof Error) return err.message || err.name
  return typeof err === 'string' ? err : String(err)
}

function scopeIsClosed(scope: RunScope): boolean {
  return scope.disposed || scope.signal.aborted
}

function releaseLease(lease: Lease): void {
  const handle = lease as Lease & { release?: unknown }
  if ('release' in handle && typeof handle.release === 'function') (handle.release as () => void)()
}

function terminalOutcome(
  plan: AssignmentPlan,
  status: AssignmentOutcome['status'],
  error: string,
): AssignmentOutcome {
  return { assignmentId: plan.id, kind: plan.kind, status, error }
}

export function createAssignmentPipeline(opts: AssignmentPipelineOptions): AssignmentPipeline {
  const { ledger, runners, onEvent } = opts
  const emit = (event: AssignmentPipelineEvent): void => {
    if (!onEvent) return
    try {
      onEvent(event)
    } catch (observerErr) {
      // Telemetry observers must never break settlement or lease cleanup.
      void observerErr
    }
  }
  const reject = (plan: AssignmentPlan, reason: AssignmentRejectionReason): AssignmentPipelineRejected => {
    const base = { assignmentId: plan.id, runId: plan.runId, kind: plan.kind }
    emit({ ...base, type: 'rejected', reason })
    return { ...base, status: 'rejected', reason }
  }

  const execute = async (plan: AssignmentPlan, scope: RunScope): Promise<AssignmentPipelineResult> => {
    if (scopeIsClosed(scope)) return reject(plan, 'scope_disposed')
    const lease = ledger.lease(plan)
    if (!lease) return reject(plan, 'lease_unavailable')
    const base = { assignmentId: plan.id, runId: plan.runId, kind: plan.kind, leaseId: lease.leaseId }
    emit({ ...base, type: 'leased' })
    let outcome: AssignmentOutcome | undefined
    let settledOutcome: AssignmentOutcome | undefined
    let rejection: AssignmentRejectionReason | undefined
    try {
      if (scopeIsClosed(scope)) {
        rejection = 'scope_disposed'
        outcome = terminalOutcome(plan, 'cancelled', 'run scope disposed before assignment start')
        return reject(plan, rejection)
      }
      const runner = resolveRunner(runners, plan)
      if (!runner) {
        rejection = 'missing_runner'
        outcome = terminalOutcome(plan, 'failed', `no assignment runner registered for kind '${plan.kind}'`)
        return reject(plan, rejection)
      }
      const assignment: Assignment = { id: plan.id, runId: plan.runId, kind: runner.kind, plan, leaseId: lease.leaseId }
      const lane = plan.metadata?.lane
      emit({ ...base, type: 'started', ...(isAssignmentLane(lane) ? { lane } : {}) })
      outcome = await runner.run(assignment, scope)
    } catch (err) {
      outcome = terminalOutcome(plan, scopeIsClosed(scope) ? 'cancelled' : 'failed', describeError(err))
    } finally {
      settledOutcome = outcome ?? terminalOutcome(plan, 'failed', 'assignment produced no outcome')
      ledger.settle(plan.id, settledOutcome)
      releaseLease(lease)
      if (rejection === undefined) emit({ ...base, type: 'settled', outcome: settledOutcome })
    }
    return { ...base, status: 'settled', outcome: settledOutcome }
  }

  return {
    ledger,
    execute,
    executeLane: (lane, input, scope) => execute(createLaneAssignmentPlan(lane, input), scope),
  }
}
