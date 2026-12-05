/**
 * Phase-Agnostic Orphan Reaper (`R3-07`) and the authoritative assignment-claim facade.
 *
 * The claim owner (`claimAssignment`, `ClaimHandle`, `AssignmentClaimRegistry`, lease budgeting,
 * idempotent settlement with paired chain-step co-transitions) lives in
 * `storage/repos/runs-claim.ts` so `RunsRepository` reaches it without an upward import; this
 * module re-exports the SAME bindings for `Execution` (`execution.ts`) and adds the reaper.
 */
import { settleOrReport, type SettlementErrorReporter } from './run-disposers.ts'
import type { Assignment, Run } from './storage/store-session.ts'
import {
  applyPairedStepCoTransition,
  type AssignmentClaimRegistry,
  type AssignmentClaimStore,
} from './storage/repos/runs-claim.ts'

export {
  AssignmentClaimRegistry,
  claimAssignment,
  type AssignmentClaimStore,
  type ClaimAssignmentInput,
  type ClaimHandle,
  type ClaimSettleInput,
  type ClaimSettleResult,
  type ClaimTerminalOrParkedStatus,
} from './storage/repos/runs-claim.ts'

export interface ReapOrphanedRunningOptions {
  activeAssignmentIds: ReadonlySet<string>
  activeLeases?: ReadonlySet<string>
  claimRegistry?: AssignmentClaimRegistry
  hasActiveDeterministicPass?: boolean
  now?: number
  reportError?: SettlementErrorReporter
  onVerificationOrRetestExpired?: (assignment: Assignment, reason: string) => void
}

export interface ReapOrphanedRunningResult {
  readonly reapedIds: string[]
  readonly skippedLiveHandle: number
  readonly skippedParkedOrNonRunning: number
}

/**
 * Phase-agnostic orphaned assignment reaper (`R3-07`).
 *
 * Scans ALL phases of `run.id` and reclaims any `status === 'running'` assignment row
 * that has no live in-memory owner handle (`claimRegistry`, `activeAssignmentIds`, or
 * shared parent `activeLeases`). Never touches `waiting_approval` parked workers or
 * legitimately long-running sessions that still hold a live owner handle.
 */
export function reapOrphanedRunningAssignments(
  store: AssignmentClaimStore,
  run: Pick<Run, 'id' | 'goalRevision'>,
  options: ReapOrphanedRunningOptions,
): ReapOrphanedRunningResult {
  const now = options.now ?? Date.now()
  const reportError = options.reportError ?? ((runId, kind, msg, detail) => {
    store.event(runId, kind, msg, detail)
  })
  const workers = store.workerList(run.id)
  const reapedIds: string[] = []
  let skippedLiveHandle = 0
  let skippedParkedOrNonRunning = 0

  for (const w of workers) {
    if (w.status !== 'running') {
      skippedParkedOrNonRunning += 1
      continue
    }
    const hasLiveOwner =
      Boolean(options.claimRegistry?.has(w.id))
      || options.activeAssignmentIds.has(w.id)
      || Boolean(w.lease && options.activeLeases?.has(w.lease))
    if (hasLiveOwner) {
      skippedLiveHandle += 1
      continue
    }
    const leaseExpired = w.leaseExpiresAt !== null && w.leaseExpiresAt <= now
    // Protect legacy deterministic floor-lane workers while their deterministic pass is active
    // and their lease has not expired (their module is outside this stream's lease).
    if (options.hasActiveDeterministicPass && w.phase === 'investigation' && !w.stepId && !leaseExpired) {
      skippedLiveHandle += 1
      continue
    }
    const reason = leaseExpired
      ? 'Worker lease expired with no live owner handle.'
      : 'Orphaned running assignment had no live owner handle.'
    if ((w.phase === 'verification' || w.phase === 'retest') && options.onVerificationOrRetestExpired) {
      const res = settleOrReport(
        run.id,
        'assignment.reap_verification',
        () => { options.onVerificationOrRetestExpired!(w, reason) },
        reportError,
        { assignmentId: w.id, phase: w.phase, leaseExpired },
      )
      if (res.ok) reapedIds.push(w.id)
      continue
    }
    const res = settleOrReport(
      run.id,
      'assignment.reap_orphan',
      () => store.transaction(() => {
        const cur = store.worker(w.id)
        if (cur.status !== 'running' || cur.lease !== w.lease) return false
        store.updateWorker(cur.id, {
          status: 'failed',
          lease: null,
          leaseExpiresAt: null,
          outcome: reason,
        })
        if (cur.phase === 'investigation' && cur.stepId) {
          applyPairedStepCoTransition(store, run.id, cur.id, cur.stepId, 'ready', true)
        }
        store.event(
          run.id,
          'assignment.reaped',
          `Reclaimed orphaned ${cur.phase} assignment (${cur.title}): ${reason}`,
          {
            assignmentId: cur.id,
            phase: cur.phase,
            stepId: cur.stepId,
            leaseExpired,
            reason,
          },
        )
        return true
      }, { behavior: 'immediate' }),
      reportError,
      { assignmentId: w.id, phase: w.phase, leaseExpired },
    )
    if (res.ok && res.value) reapedIds.push(w.id)
  }

  return { reapedIds, skippedLiveHandle, skippedParkedOrNonRunning }
}

/**
 * Purge all in-memory active jobs and claim handles belonging to `runId` during
 * `Execution.cleanupRunState(runId)` so a leaked entry never keeps `isRunTrackedActive`
 * true or triggers spurious `RunDeleteBusyError` (`R3-07`).
 */
export function purgeActiveJobsForRun<
  T extends { assignment: { runId: string }; controller: AbortController },
>(
  active: Map<string, T>,
  runId: string,
  claimRegistry?: AssignmentClaimRegistry,
): number {
  let removed = 0
  for (const [id, job] of [...active.entries()]) {
    if (job.assignment.runId !== runId) continue
    try {
      job.controller.abort(new Error('run state cleaned up'))
    } catch (abortErr) {
      void abortErr
    }
    active.delete(id)
    removed += 1
  }
  claimRegistry?.disposeRun(runId)
  return removed
}
