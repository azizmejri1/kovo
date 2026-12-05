/**
 * Persisted lifecycle co-transitions and the exhaustive startup crash-recovery contract (`R3-20`).
 *
 *  1. Atomic co-transitions when a run changes status (`paused`, `budget_paused`,
 *     `running`, `stopped`, `failed`, `complete`) — preserving in-flight investigation
 *     steps on pause->resume and enforcing full terminal closure on terminal states.
 *  2. Exhaustive startup crash-recovery contract across ALL 7 `RunStatus` values.
 *
 * Store-owned (raw SQL writes) and storage-layer: the transition tables/validator it enforces live
 * in `core/ports/lifecycle.ts`; `src/server/lifecycle.ts` re-exports this module for app callers.
 */
import type { DatabaseSync } from 'node:sqlite'
import type { RunStatus } from '../../../domain.ts'
import { assertNever, isCanonicalRunStatus, isTerminalRunStatus } from '../../run-status.ts'
import { validateLifecycleTransition } from '../../core/ports/lifecycle.ts'
import type { Run } from '../store-session.ts'

// ============================================================================
// Co-Transitions on Persisted Run Status Changes
// ============================================================================

export interface RunCoTransitionContext {
  client: DatabaseSync
  event: (runId: string | null, kind: string, message: string, detail?: Record<string, unknown>) => void
  refreshReadyChainSteps?: (runId: string, goalRevision: number) => void
}

export interface RunCoTransitionReport {
  assignmentsUpdated: number
  chainStepsUpdated: number
  boardMembersUpdated: number
  approvalsUpdated: number
  leasesUpdated: number
}

function settleTerminalRunEntitiesSql(
  client: DatabaseSync,
  runId: string,
  terminalStatus: 'stopped' | 'failed' | 'complete',
  now: number,
  reasonPrefix: string,
): RunCoTransitionReport {
  const outcomeText = `${reasonPrefix} (${terminalStatus}).`
  const assignChanges = terminalStatus === 'complete'
    ? client.prepare(
        `UPDATE assignments
         SET status = 'canceled', lease = NULL, lease_expires_at = NULL, approval_parked_at = NULL,
             outcome = coalesce(outcome, ?)
         WHERE run_id = ? AND phase != 'retest' AND status IN ('queued', 'running', 'paused', 'waiting_approval')`,
      ).run(outcomeText, runId)
    : client.prepare(
        `UPDATE assignments
         SET status = 'canceled', lease = NULL, lease_expires_at = NULL, approval_parked_at = NULL,
             outcome = coalesce(outcome, ?)
         WHERE run_id = ? AND status IN ('queued', 'running', 'paused', 'waiting_approval')`,
      ).run(outcomeText, runId)

  const stepChanges = client.prepare(
    `UPDATE chain_steps
     SET status = 'canceled', assigned_worker_id = NULL, updated_at = ?
     WHERE run_id = ? AND status = 'running'`,
  ).run(now, runId)

  const boardChanges = client.prepare(
    `UPDATE board_members
     SET state = 'retired', active_assignment_id = NULL, updated_at = ?
     WHERE run_id = ? AND state != 'retired'`,
  ).run(now, runId)

  const approvalChanges = client.prepare(
    `UPDATE approval_requests
     SET status = 'canceled', decided_at = ?
     WHERE run_id = ? AND status = 'pending'`,
  ).run(now, runId)

  let leasesUpdated = 0
  try {
    const leaseChanges = client.prepare(
      `UPDATE approval_leases
       SET status = 'revoked', updated_at = ?
       WHERE run_id = ? AND status = 'active'`,
    ).run(now, runId)
    leasesUpdated = Number((leaseChanges as { changes?: number }).changes ?? 0)
  } catch {
    // Legacy test schemas without approval_leases table.
  }

  return {
    assignmentsUpdated: Number((assignChanges as { changes?: number }).changes ?? 0),
    chainStepsUpdated: Number((stepChanges as { changes?: number }).changes ?? 0),
    boardMembersUpdated: Number((boardChanges as { changes?: number }).changes ?? 0),
    approvalsUpdated: Number((approvalChanges as { changes?: number }).changes ?? 0),
    leasesUpdated,
  }
}

/**
 * Apply authoritative co-transitions across `assignments`, `chain_steps`, `board_members`,
 * `approval_requests`, and `approval_leases` when `run` transitions to `nextStatus`.
 */
export function applyRunStatusCoTransitions(
  ctx: RunCoTransitionContext,
  run: Pick<Run, 'id' | 'status' | 'goalRevision'>,
  nextStatus: RunStatus,
  now = Date.now(),
): RunCoTransitionReport {
  validateLifecycleTransition('run', run.status, nextStatus, {
    context: 'setStatus',
    runId: run.id,
    entityId: run.id,
    onWarning: w => {
      ctx.event(run.id, 'lifecycle.transition_warning', `Illegal run transition ${w.from} -> ${w.to}.`, {
        entity: w.entity,
        from: w.from,
        to: w.to,
        context: w.context ?? null,
      })
    },
  })

  switch (nextStatus) {
    case 'paused':
    case 'budget_paused': {
      // Pause active/queued/unparked assignments while preserving operator-parked waiting_approval slots.
      const assignChanges = ctx.client.prepare(
        `UPDATE assignments
         SET status = 'paused', lease = NULL, lease_expires_at = NULL
         WHERE run_id = ?
           AND status IN ('queued', 'running', 'waiting_approval')
           AND NOT (status = 'waiting_approval' AND approval_parked_at IS NOT NULL)`,
      ).run(run.id)

      // Requeue non-parked in-flight investigation steps back to `ready` so pause->resume never drops work.
      const stepChanges = ctx.client.prepare(
        `UPDATE chain_steps
         SET status = 'ready', assigned_worker_id = NULL, updated_at = ?
         WHERE run_id = ? AND goal_revision = ? AND status = 'running'
           AND NOT EXISTS (
             SELECT 1 FROM assignments a
             WHERE a.id = chain_steps.assigned_worker_id
               AND a.status = 'waiting_approval'
               AND a.approval_parked_at IS NOT NULL
           )`,
      ).run(now, run.id, run.goalRevision)

      const boardChanges = ctx.client.prepare(
        `UPDATE board_members
         SET state = 'waiting', active_assignment_id = NULL, updated_at = ?
         WHERE run_id = ? AND state = 'working'`,
      ).run(now, run.id)

      return {
        assignmentsUpdated: Number((assignChanges as { changes?: number }).changes ?? 0),
        chainStepsUpdated: Number((stepChanges as { changes?: number }).changes ?? 0),
        boardMembersUpdated: Number((boardChanges as { changes?: number }).changes ?? 0),
        approvalsUpdated: 0,
        leasesUpdated: 0,
      }
    }
    case 'running': {
      const assignChanges = ctx.client.prepare(
        `UPDATE assignments
         SET status = 'queued', lease = NULL, lease_expires_at = NULL
         WHERE run_id = ? AND goal_revision = ? AND status = 'paused'`,
      ).run(run.id, run.goalRevision)

      // Preserve any stranded running investigation step on resume by requeuing it to ready.
      const stepChanges = ctx.client.prepare(
        `UPDATE chain_steps
         SET status = 'ready', assigned_worker_id = NULL, updated_at = ?
         WHERE run_id = ? AND goal_revision = ? AND status = 'running'
           AND (
             assigned_worker_id IS NULL
             OR NOT EXISTS (
               SELECT 1 FROM assignments a
               WHERE a.id = chain_steps.assigned_worker_id
                 AND a.status IN ('running', 'waiting_approval')
             )
           )`,
      ).run(now, run.id, run.goalRevision)

      const chainStepsUpdated = Number((stepChanges as { changes?: number }).changes ?? 0)
      if (chainStepsUpdated > 0) {
        ctx.refreshReadyChainSteps?.(run.id, run.goalRevision)
      }

      return {
        assignmentsUpdated: Number((assignChanges as { changes?: number }).changes ?? 0),
        chainStepsUpdated,
        boardMembersUpdated: 0,
        approvalsUpdated: 0,
        leasesUpdated: 0,
      }
    }
    case 'waiting':
      return {
        assignmentsUpdated: 0,
        chainStepsUpdated: 0,
        boardMembersUpdated: 0,
        approvalsUpdated: 0,
        leasesUpdated: 0,
      }
    case 'stopped':
    case 'failed':
    case 'complete':
      return settleTerminalRunEntitiesSql(ctx.client, run.id, nextStatus, now, 'Run ended')
    default:
      return assertNever(nextStatus, 'Unhandled RunStatus in applyRunStatusCoTransitions')
  }
}

// ============================================================================
// Exhaustive Startup Crash-Recovery Contract (All 7 RunStatus Values)
// ============================================================================

export interface CrashRecoveryReport {
  pausedRuns: number
  requeuedAssignments: number
  requeuedSteps: number
  closedTerminalRuns: number
  resetBoardMembers: number
  expiredApprovals: number
  expiredLeases: number
  reclaimedContainers: Array<{ runId: string; containerName: string }>
  changed: boolean
}

export interface CrashRecoveryContext {
  client: DatabaseSync
  workspaceId: string
  event: (runId: string | null, kind: string, message: string, detail?: Record<string, unknown>) => void
}

/**
 * Idempotent crash-recovery contract covering EVERY `RunStatus` (`waiting`, `running`,
 * `paused`, `budget_paused`, `stopped`, `failed`, `complete`):
 *  - `running`: transitions to `paused`, requeues `running` chain steps to `ready`, requeues
 *    non-parked active/paused assignments to `queued`, resets `working` board members, emits `interrupted`.
 *  - `paused` / `budget_paused`: keeps status, requeues stranded non-parked `running` chain steps
 *    to `ready`, requeues non-parked `running`/`paused`/`waiting_approval` assignments to `queued`
 *    (explicitly codified contract), resets `working` board members.
 *  - `waiting`: keeps status, requeues any stranded `running` assignments/steps and `working` board members.
 *  - `stopped` / `failed` / `complete`: closes any stranded non-terminal assignments, `running` steps,
 *    non-retired board members, `pending` approvals, and `active` leases (preserving `retest` on `complete`).
 *  - Workspace-wide: expires past-due `approval_requests` and `approval_leases`, and reclaims ALL
 *    `running` and `orphaned` `lab_containers` rows (returning them for `LabRunner.ensureStartupRecovery`).
 *  - Permanently `failed` / `complete` / `canceled` assignments are NEVER re-queued.
 */
function recoverSingleRunRow(
  ctx: CrashRecoveryContext,
  row: { id: string; status: string; goalRevision: number },
  now: number,
  report: CrashRecoveryReport,
  buckets: { interruptedRunIds: string[]; nonTerminalRunIds: string[]; waitingRunIds: string[] },
): void {
  if (!isCanonicalRunStatus(row.status)) {
    if (isTerminalRunStatus(row.status)) {
      const closed = settleTerminalRunEntitiesSql(ctx.client, row.id, 'stopped', now, 'Crash recovery terminal closure')
      const total = closed.assignmentsUpdated + closed.chainStepsUpdated + closed.boardMembersUpdated + closed.approvalsUpdated + closed.leasesUpdated
      if (total > 0) {
        report.closedTerminalRuns += 1
        report.resetBoardMembers += closed.boardMembersUpdated
      }
    }
    return
  }

  const status: RunStatus = row.status
  switch (status) {
    case 'running': {
      ctx.client.prepare('UPDATE runs SET status = ? WHERE id = ?').run('paused', row.id)
      const steps = ctx.client.prepare(
        `UPDATE chain_steps
         SET status = 'ready', assigned_worker_id = NULL, updated_at = ?
         WHERE run_id = ? AND status = 'running'
           AND NOT EXISTS (
             SELECT 1 FROM assignments a
             WHERE a.id = chain_steps.assigned_worker_id
               AND a.status = 'waiting_approval'
               AND a.approval_parked_at IS NOT NULL
           )`,
      ).run(now, row.id)
      report.requeuedSteps += Number((steps as { changes?: number }).changes ?? 0)
      report.pausedRuns += 1
      buckets.interruptedRunIds.push(row.id)
      buckets.nonTerminalRunIds.push(row.id)
      break
    }
    case 'paused':
    case 'budget_paused': {
      const steps = ctx.client.prepare(
        `UPDATE chain_steps
         SET status = 'ready', assigned_worker_id = NULL, updated_at = ?
         WHERE run_id = ? AND status = 'running'
           AND NOT EXISTS (
             SELECT 1 FROM assignments a
             WHERE a.id = chain_steps.assigned_worker_id
               AND a.status = 'waiting_approval'
               AND a.approval_parked_at IS NOT NULL
           )`,
      ).run(now, row.id)
      report.requeuedSteps += Number((steps as { changes?: number }).changes ?? 0)
      buckets.nonTerminalRunIds.push(row.id)
      break
    }
    case 'waiting': {
      const steps = ctx.client.prepare(
        `UPDATE chain_steps
         SET status = 'ready', assigned_worker_id = NULL, updated_at = ?
         WHERE run_id = ? AND status = 'running'`,
      ).run(now, row.id)
      report.requeuedSteps += Number((steps as { changes?: number }).changes ?? 0)
      buckets.waitingRunIds.push(row.id)
      break
    }
    case 'stopped':
    case 'failed':
    case 'complete': {
      const closed = settleTerminalRunEntitiesSql(ctx.client, row.id, status, now, 'Crash recovery terminal closure')
      const total = closed.assignmentsUpdated + closed.chainStepsUpdated + closed.boardMembersUpdated + closed.approvalsUpdated + closed.leasesUpdated
      if (total > 0) {
        report.closedTerminalRuns += 1
        report.resetBoardMembers += closed.boardMembersUpdated
      }
      break
    }
    default:
      assertNever(status, 'Unhandled RunStatus in reconcilePersistedCrashRecovery')
  }
}

export function reconcilePersistedCrashRecovery(
  ctx: CrashRecoveryContext,
  now = Date.now(),
): CrashRecoveryReport {
  const report: CrashRecoveryReport = {
    pausedRuns: 0,
    requeuedAssignments: 0,
    requeuedSteps: 0,
    closedTerminalRuns: 0,
    resetBoardMembers: 0,
    expiredApprovals: 0,
    expiredLeases: 0,
    reclaimedContainers: [],
    changed: false,
  }

  const allRuns = ctx.client.prepare(
    'SELECT id, status, goal_revision AS goalRevision FROM runs WHERE workspace_id = ?',
  ).all(ctx.workspaceId) as Array<{ id: string; status: string; goalRevision: number }>

  const buckets = {
    interruptedRunIds: [] as string[],
    nonTerminalRunIds: [] as string[],
    waitingRunIds: [] as string[],
  }

  for (const row of allRuns) {
    recoverSingleRunRow(ctx, row, now, report, buckets)
  }

  const { interruptedRunIds, nonTerminalRunIds, waitingRunIds } = buckets

  if (nonTerminalRunIds.length > 0) {
    const placeholders = nonTerminalRunIds.map(() => '?').join(', ')
    const requeued = ctx.client.prepare(
      `UPDATE assignments
       SET status = 'queued', lease = NULL, lease_expires_at = NULL
       WHERE run_id IN (${placeholders}) AND (
         status IN ('running', 'paused')
         OR (status = 'waiting_approval' AND approval_parked_at IS NULL)
       )`,
    ).run(...nonTerminalRunIds) as { changes?: number }
    report.requeuedAssignments += Number(requeued.changes ?? 0)

    const resetMembers = ctx.client.prepare(
      `UPDATE board_members
       SET state = 'waiting', active_assignment_id = NULL, updated_at = ?
       WHERE run_id IN (${placeholders}) AND state = 'working'`,
    ).run(now, ...nonTerminalRunIds) as { changes?: number }
    report.resetBoardMembers += Number(resetMembers.changes ?? 0)
  }

  if (waitingRunIds.length > 0) {
    const placeholders = waitingRunIds.map(() => '?').join(', ')
    const requeuedWaiting = ctx.client.prepare(
      `UPDATE assignments
       SET status = 'queued', lease = NULL, lease_expires_at = NULL
       WHERE run_id IN (${placeholders}) AND status = 'running'`,
    ).run(...waitingRunIds) as { changes?: number }
    report.requeuedAssignments += Number(requeuedWaiting.changes ?? 0)

    const resetWaitingMembers = ctx.client.prepare(
      `UPDATE board_members
       SET state = 'waiting', active_assignment_id = NULL, updated_at = ?
       WHERE run_id IN (${placeholders}) AND state = 'working'`,
    ).run(now, ...waitingRunIds) as { changes?: number }
    report.resetBoardMembers += Number(resetWaitingMembers.changes ?? 0)
  }

  const expiredApprovals = ctx.client.prepare(
    `UPDATE approval_requests
     SET status = 'expired', decided_at = ?,
         policy_note = coalesce(policy_note, 'Expired approval lease cleared during crash recovery.')
     WHERE status = 'pending' AND expires_at < ?
       AND run_id IN (SELECT id FROM runs WHERE workspace_id = ?)`,
  ).run(now, now, ctx.workspaceId) as { changes?: number }
  report.expiredApprovals = Number(expiredApprovals.changes ?? 0)

  try {
    const expiredLeases = ctx.client.prepare(
      `UPDATE approval_leases
       SET status = 'expired', updated_at = ?
       WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at < ?
         AND run_id IN (SELECT id FROM runs WHERE workspace_id = ?)`,
    ).run(now, now, ctx.workspaceId) as { changes?: number }
    report.expiredLeases = Number(expiredLeases.changes ?? 0)
  } catch {
    // Legacy test schemas without approval_leases table.
  }

  // Reclaim ALL running/orphaned lab_containers across ALL runs in this workspace (any RunStatus).
  const workspaceRunIdSet = new Set(allRuns.map(r => r.id))
  const containerRows = (ctx.client.prepare(
    `SELECT id, run_id AS runId, container_name AS containerName, status
     FROM lab_containers
     WHERE status IN (?, ?)`,
  ).all('orphaned', 'running') as Array<{ id: string; runId: string; containerName: string; status: string }>)
    .filter(row => row.status === 'orphaned' || workspaceRunIdSet.has(row.runId))

  if (containerRows.length > 0) {
    const unique = new Map(containerRows.map(row => [row.id, row]))
    const ids = [...unique.keys()]
    ctx.client.prepare(
      `DELETE FROM lab_containers WHERE id IN (${ids.map(() => '?').join(', ')})`,
    ).run(...ids)
    report.reclaimedContainers = [...unique.values()].map(row => ({
      runId: row.runId,
      containerName: row.containerName,
    }))
  }

  for (const runId of interruptedRunIds) {
    ctx.event(runId, 'interrupted', 'The application restarted. Resume to continue from saved evidence.')
  }

  report.changed = (
    report.pausedRuns > 0
    || report.requeuedAssignments > 0
    || report.requeuedSteps > 0
    || report.closedTerminalRuns > 0
    || report.resetBoardMembers > 0
    || report.expiredApprovals > 0
    || report.expiredLeases > 0
    || report.reclaimedContainers.length > 0
  )

  if (report.reclaimedContainers.length > 0 || report.expiredApprovals > 0 || report.closedTerminalRuns > 0) {
    ctx.event(null, 'recovery.completed', 'Crash recovery reclaimed runtime state.', {
      pausedRuns: report.pausedRuns,
      requeuedAssignments: report.requeuedAssignments,
      requeuedSteps: report.requeuedSteps,
      closedTerminalRuns: report.closedTerminalRuns,
      resetBoardMembers: report.resetBoardMembers,
      expiredApprovals: report.expiredApprovals,
      expiredLeases: report.expiredLeases,
      reclaimedContainers: report.reclaimedContainers.map(row => row.containerName).slice(0, 50), // kovo-cap: render:event-detail preview (full list stays in the returned report)
    })
  }

  return report
}
