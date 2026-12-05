import { randomUUID } from 'node:crypto'
import {
  cancelOobDrainForRun,
  isDeletedRunRaceError,
  isOobDrainActive,
} from '../core/ports/oob-drain.ts'
import {
  deriveRunActivity,
  isRunDeleteBlocked,
  isTerminalRunStatus,
  type RunActivity,
} from '../run-status.ts'
import type { Store } from '../store.ts'

// Active-run delete guards moved verbatim from `src/server/store.ts` (re-exported by the facade).

export class RunDeleteBusyError extends Error {
  readonly code = 'RUN_DELETE_BUSY'
  readonly status = 409
  readonly activeRunIds: string[]

  constructor(activeRunIds: readonly string[], message?: string) {
    super(
      message ??
        `Cannot delete while in-flight tasks are still draining for run(s): ${activeRunIds.join(', ')}. Retry after active work settles.`,
    )
    this.name = 'RunDeleteBusyError'
    this.activeRunIds = [...activeRunIds]
  }
}

export interface DeleteExecutionControl {
  wake: () => void
  getLabTargetHandle: (runId: string) => unknown
  disposeRun?: (
    runId: string,
    options?: {
      terminalState?: 'completed' | 'failed' | 'canceled'
      reason?: string
      timeoutMs?: number
    },
  ) => Promise<{ tasksTimedOut?: number } | null>
  isRunTrackedActive?: (runId: string) => boolean
}

export interface DeleteLabControl {
  getTarget: (runId: string) => unknown
  stopLabTarget: (runId: string) => Promise<unknown>
}

function getRunDeleteActivity(
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  runId: string,
): RunActivity {
  const base = db.runActivity(runId)
  const countOf = (code: string) => base.blockingReasons.find(r => r.code === code)?.count ?? 0
  return deriveRunActivity({
    status: base.lifecycle,
    runningAssignments: countOf('live_workers'),
    parkedApprovalAssignments: base.hasParkedApprovals
      ? Math.max(1, countOf('parked_approvals'))
      : 0,
    runningLabContainers: Math.max(
      countOf('running_lab_container'),
      exec.getLabTargetHandle(runId) || labRunner.getTarget(runId) ? 1 : 0,
    ),
    oobDrainActive: isOobDrainActive(runId),
    trackedActiveTasks: Boolean(exec.isRunTrackedActive?.(runId)),
  })
}

const isRunActiveForDelete = (
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  runId: string,
) => getRunDeleteActivity(db, exec, labRunner, runId).hasLiveWork

async function stopRunsBeforeDelete(
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  runIds: readonly string[],
  waitTimeoutMs = 2_500,
): Promise<void> {
  const timedOutRuns = new Set<string>()
  for (const runId of runIds) {
    cancelOobDrainForRun(runId)
    try {
      const current = db.run(runId)
      if (!isTerminalRunStatus(current.status)) {
        db.command({ requestId: randomUUID(), runId, action: 'stop' })
      }
    } catch (error) {
      // Run may already be stopped, ended, or concurrently deleted; never swallow unexpected storage bugs.
      const msg = error instanceof Error ? error.message : ''
      if (!isDeletedRunRaceError(error) && !/already ended/i.test(msg)) throw error
    }
    if (exec.disposeRun) {
      const report = await exec.disposeRun(runId, {
        terminalState: 'canceled',
        reason: 'run deleted',
        timeoutMs: waitTimeoutMs,
      })
      if (report && (report.tasksTimedOut ?? 0) > 0) {
        timedOutRuns.add(runId)
      }
    }
    await labRunner.stopLabTarget(runId).catch(() => undefined)
  }
  exec.wake()

  const deadline = Date.now() + Math.max(0, waitTimeoutMs)
  while (Date.now() < deadline) {
    const stillActive = runIds.some(runId => isRunActiveForDelete(db, exec, labRunner, runId))
    if (!stillActive) break
    await new Promise(resolve => setTimeout(resolve, 100))
    exec.wake()
  }

  for (const runId of runIds) {
    if (isRunActiveForDelete(db, exec, labRunner, runId)) {
      timedOutRuns.add(runId)
    }
  }
  if (timedOutRuns.size > 0) {
    throw new RunDeleteBusyError([...timedOutRuns])
  }
}

export async function deleteRunWithActiveGuard(
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  input: { runId: string; stopActive?: boolean; waitTimeoutMs?: number },
): Promise<{ deleted: boolean; projectId: string; runId: string }> {
  const activity = getRunDeleteActivity(db, exec, labRunner, input.runId)
  const needsStop = isRunDeleteBlocked(activity)
  if (needsStop && !input.stopActive) {
    throw new Error(
      activity.hasLiveWork
        ? 'This run is currently active. Stop the run first (or choose Stop & Delete) before deleting it.'
        : 'This run has parked approval requests awaiting decision. Confirm Stop & Delete before deleting it.',
    )
  }
  if (needsStop && input.stopActive) {
    await stopRunsBeforeDelete(db, exec, labRunner, [input.runId], input.waitTimeoutMs)
  } else {
    cancelOobDrainForRun(input.runId)
    const report = await exec.disposeRun?.(input.runId, {
      terminalState: 'canceled',
      reason: 'run deleted',
      timeoutMs: input.waitTimeoutMs ?? 2_500,
    })
    if (report && (report.tasksTimedOut ?? 0) > 0) throw new RunDeleteBusyError([input.runId])
    await labRunner.stopLabTarget(input.runId).catch(() => undefined)
  }
  const result = db.deleteRun(input.runId)
  if (result.deleted) exec.wake()
  return result
}

export async function deleteProjectWithActiveGuard(
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  input: { projectId: string; stopActive?: boolean; waitTimeoutMs?: number },
): Promise<{ deleted: boolean; projectId: string; deletedRuns: number }> {
  let detail: ReturnType<Store['projectDetail']> | null = null
  try {
    detail = db.projectDetail(input.projectId)
  } catch {
    return { deleted: false, projectId: input.projectId, deletedRuns: 0 }
  }
  const allRunIds = detail.runs.map(r => r.id)
  const blockedRunIds = allRunIds.filter(runId =>
    isRunDeleteBlocked(getRunDeleteActivity(db, exec, labRunner, runId)),
  )
  if (blockedRunIds.length > 0 && !input.stopActive) {
    throw new Error(
      `This project has ${blockedRunIds.length} active ${blockedRunIds.length === 1 ? 'run' : 'runs'} or parked approvals. Stop active runs first (or choose Stop & Delete) before deleting the project.`,
    )
  }
  if (blockedRunIds.length > 0 && input.stopActive)
    await stopRunsBeforeDelete(db, exec, labRunner, blockedRunIds, input.waitTimeoutMs)
  const remainingRunIds =
    blockedRunIds.length > 0 && input.stopActive
      ? allRunIds.filter(id => !blockedRunIds.includes(id))
      : allRunIds
  for (const runId of remainingRunIds) {
    cancelOobDrainForRun(runId)
    const report = await exec.disposeRun?.(runId, {
      terminalState: 'canceled',
      reason: 'project deleted',
      timeoutMs: input.waitTimeoutMs ?? 2_500,
    })
    if (report && (report.tasksTimedOut ?? 0) > 0) throw new RunDeleteBusyError([runId])
    await labRunner.stopLabTarget(runId).catch(() => undefined)
  }
  const result = db.deleteProject(input.projectId)
  if (result.deleted) exec.wake()
  return result
}
