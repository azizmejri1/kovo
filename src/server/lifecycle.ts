/**
 * Persisted lifecycle facade plus the Always-On Emit-Only Liveness Checker (`R3-20`).
 *
 * The persisted state machine lives below `app` so the storage layer enforces it without an upward
 * import: transition tables/validator + startup stash in `core/ports/lifecycle.ts`, SQL co-transitions
 * + startup crash recovery in `storage/repos/lifecycle-persistence.ts`. Both are re-exported here.
 * This module adds the always-on, emit-only `checkRunLiveness()` invoked in the scheduler wake loop.
 */
import type { Run } from './storage/store-session.ts'
import { recordQaAnomaly } from './qa-anomalies.ts'
import { isTerminalRunStatus } from './run-status.ts'

export * from './core/ports/lifecycle.ts'
export * from './storage/repos/lifecycle-persistence.ts'

// ============================================================================
// Always-On Emit-Only Liveness & Terminal-Closure Checker (`checkRunLiveness`)
// ============================================================================

export type RunLivenessViolationCode =
  | 'terminal_run_active_assignment'
  | 'terminal_run_running_step'
  | 'terminal_run_working_board_member'
  | 'terminal_run_pending_approval'
  | 'terminal_run_active_lease'
  | 'paused_run_running_assignment'
  | 'paused_run_running_step'
  | 'running_step_dead_worker'
  | 'running_assignment_expired_lease'
  | 'working_board_member_idle'
  | 'run_status_phase_mismatch'

/**
 * Grace window for in-flight board-member transitions: a working member whose roster row was
 * updated within this window, or whose idle observation is younger than this window, is not yet
 * a `working_board_member_idle` violation (the worker `finally` resets it synchronously).
 */
export const BOARD_MEMBER_IDLE_GRACE_MS = 5_000

export interface RunLivenessViolation {
  code: RunLivenessViolationCode
  runId: string
  entityId?: string | null
  message: string
  detail?: Record<string, unknown>
}

export interface RunLivenessSnapshot {
  run: Pick<Run, 'id' | 'status' | 'phase' | 'goalRevision'>
  assignments: ReadonlyArray<{
    id: string
    phase: string
    status: string
    leaseExpiresAt?: number | null
    approvalParkedAt?: number | null
  }>
  chainSteps: ReadonlyArray<{
    id: string
    goalRevision: number
    status: string
    assignedWorkerId?: string | null
  }>
  boardMembers?: ReadonlyArray<{
    id: string
    handle: string
    state: string
    activeAssignmentId?: string | null
    updatedAt?: number | null
  }>
  approvalRequests?: ReadonlyArray<{
    id: string
    status: string
  }>
  approvalLeases?: ReadonlyArray<{
    id: string
    status: string
  }>
  activeAssignmentIds?: ReadonlySet<string>
  now?: number
  /** Override for `BOARD_MEMBER_IDLE_GRACE_MS` (tests); `0` disables the in-flight grace. */
  boardMemberGraceMs?: number
}

function collectTerminalRunViolations(
  run: Pick<Run, 'id' | 'status'>,
  assignments: RunLivenessSnapshot['assignments'],
  chainSteps: RunLivenessSnapshot['chainSteps'],
  boardMembers: NonNullable<RunLivenessSnapshot['boardMembers']>,
  approvalRequests: NonNullable<RunLivenessSnapshot['approvalRequests']>,
  approvalLeases: NonNullable<RunLivenessSnapshot['approvalLeases']>,
  violations: RunLivenessViolation[],
): void {
  for (const a of assignments) {
    if (run.status === 'complete' && a.phase === 'retest') continue
    if (a.status === 'running' || a.status === 'paused' || a.status === 'waiting_approval' || a.status === 'queued') {
      violations.push({
        code: 'terminal_run_active_assignment',
        runId: run.id,
        entityId: a.id,
        message: `Terminal run ${run.id} (${run.status}) has non-terminal assignment ${a.id} (${a.status}).`,
        detail: { runStatus: run.status, assignmentId: a.id, assignmentStatus: a.status, phase: a.phase },
      })
    }
  }
  for (const step of chainSteps) {
    if (step.status === 'running') {
      violations.push({
        code: 'terminal_run_running_step',
        runId: run.id,
        entityId: step.id,
        message: `Terminal run ${run.id} (${run.status}) still has running chain step ${step.id}.`,
        detail: { runStatus: run.status, stepId: step.id, assignedWorkerId: step.assignedWorkerId ?? null },
      })
    }
  }
  for (const m of boardMembers) {
    if (m.state === 'working') {
      violations.push({
        code: 'terminal_run_working_board_member',
        runId: run.id,
        entityId: m.id,
        message: `Terminal run ${run.id} (${run.status}) still has working board member ${m.handle}.`,
        detail: { runStatus: run.status, memberId: m.id, handle: m.handle },
      })
    }
  }
  for (const req of approvalRequests) {
    if (req.status === 'pending') {
      violations.push({
        code: 'terminal_run_pending_approval',
        runId: run.id,
        entityId: req.id,
        message: `Terminal run ${run.id} (${run.status}) still has pending approval request ${req.id}.`,
        detail: { runStatus: run.status, approvalId: req.id },
      })
    }
  }
  for (const lease of approvalLeases) {
    if (lease.status === 'active') {
      violations.push({
        code: 'terminal_run_active_lease',
        runId: run.id,
        entityId: lease.id,
        message: `Terminal run ${run.id} (${run.status}) still has active approval lease ${lease.id}.`,
        detail: { runStatus: run.status, leaseId: lease.id },
      })
    }
  }
}

/**
 * Pure, emit-only liveness & terminal-closure invariant checker.
 * NEVER mutates database or runtime state; returns every detected violation for structured telemetry.
 */
export function checkRunLiveness(snapshot: RunLivenessSnapshot): RunLivenessViolation[] {
  const violations: RunLivenessViolation[] = []
  const { run, assignments, chainSteps } = snapshot
  const boardMembers = snapshot.boardMembers ?? []
  const approvalRequests = snapshot.approvalRequests ?? []
  const approvalLeases = snapshot.approvalLeases ?? []
  const activeAssignmentIds = snapshot.activeAssignmentIds
  const now = snapshot.now ?? Date.now()
  const workerById = new Map(assignments.map(a => [a.id, a]))

  if (run.phase === 'complete' && run.status !== 'complete') {
    violations.push({
      code: 'run_status_phase_mismatch',
      runId: run.id,
      message: `Run ${run.id} has phase="complete" but status="${run.status}".`,
      detail: { phase: run.phase, status: run.status },
    })
  }

  if (isTerminalRunStatus(run.status)) {
    collectTerminalRunViolations(run, assignments, chainSteps, boardMembers, approvalRequests, approvalLeases, violations)
    return violations
  }

  if (run.status === 'paused' || run.status === 'budget_paused') {
    for (const a of assignments) {
      if (a.status === 'running') {
        violations.push({
          code: 'paused_run_running_assignment',
          runId: run.id,
          entityId: a.id,
          message: `Paused run ${run.id} (${run.status}) still has running assignment ${a.id}.`,
          detail: { runStatus: run.status, assignmentId: a.id },
        })
      }
    }
    for (const step of chainSteps) {
      if (step.goalRevision !== run.goalRevision || step.status !== 'running') continue
      const assigned = step.assignedWorkerId ? workerById.get(step.assignedWorkerId) : undefined
      const parkedApproval = assigned?.status === 'waiting_approval' && assigned.approvalParkedAt != null
      if (!parkedApproval) {
        violations.push({
          code: 'paused_run_running_step',
          runId: run.id,
          entityId: step.id,
          message: `Paused run ${run.id} (${run.status}) still has unparked running chain step ${step.id}.`,
          detail: { runStatus: run.status, stepId: step.id, assignedWorkerId: step.assignedWorkerId ?? null },
        })
      }
    }
  }

  for (const step of chainSteps) {
    if (step.goalRevision !== run.goalRevision || step.status !== 'running') continue
    const worker = step.assignedWorkerId ? workerById.get(step.assignedWorkerId) : undefined
    const hasLiveHandle = Boolean(step.assignedWorkerId && activeAssignmentIds?.has(step.assignedWorkerId))
    if (!hasLiveHandle && (!worker || worker.status === 'complete' || worker.status === 'failed' || worker.status === 'canceled')) {
      violations.push({
        code: 'running_step_dead_worker',
        runId: run.id,
        entityId: step.id,
        message: `Running chain step ${step.id} on run ${run.id} points to missing/terminal worker ${step.assignedWorkerId ?? 'null'}.`,
        detail: { stepId: step.id, assignedWorkerId: step.assignedWorkerId ?? null, workerStatus: worker?.status ?? null },
      })
    }
  }

  if (run.status === 'running' && activeAssignmentIds) {
    for (const a of assignments) {
      if (a.status !== 'running') continue
      if (activeAssignmentIds.has(a.id)) continue
      if (typeof a.leaseExpiresAt === 'number' && a.leaseExpiresAt < now) {
        violations.push({
          code: 'running_assignment_expired_lease',
          runId: run.id,
          entityId: a.id,
          message: `Running assignment ${a.id} on run ${run.id} has expired lease with no live handle.`,
          detail: { assignmentId: a.id, leaseExpiresAt: a.leaseExpiresAt, now },
        })
      }
    }
  }

  const boardGraceMs = Math.max(0, snapshot.boardMemberGraceMs ?? BOARD_MEMBER_IDLE_GRACE_MS)
  for (const m of boardMembers) {
    if (m.state !== 'working') continue
    // In-flight: the assignment still has a live in-process handle (its `finally` resets the member).
    if (m.activeAssignmentId && activeAssignmentIds?.has(m.activeAssignmentId)) continue
    // In-flight: the roster row was just written (assignment row may lag the member upsert).
    if (typeof m.updatedAt === 'number' && now - m.updatedAt < boardGraceMs) continue
    const worker = m.activeAssignmentId ? workerById.get(m.activeAssignmentId) : undefined
    if (!worker || worker.status === 'complete' || worker.status === 'failed' || worker.status === 'canceled') {
      violations.push({
        code: 'working_board_member_idle',
        runId: run.id,
        entityId: m.id,
        message: `Working board member ${m.handle} on run ${run.id} has no active assignment.`,
        detail: { memberId: m.id, handle: m.handle, activeAssignmentId: m.activeAssignmentId ?? null },
      })
    }
  }

  return violations
}

export interface EmitRunLivenessStore {
  workerList: (runId: string) => RunLivenessSnapshot['assignments']
  listChainSteps: (runId: string, goalRevision?: number) => RunLivenessSnapshot['chainSteps']
  listBoardMembers?: (runId: string) => NonNullable<RunLivenessSnapshot['boardMembers']>
  listApprovalRequests?: (runId: string) => NonNullable<RunLivenessSnapshot['approvalRequests']>
  listApprovalLeases?: (runId: string) => NonNullable<RunLivenessSnapshot['approvalLeases']>
}

/** Codes whose first observation is debounced by `BOARD_MEMBER_IDLE_GRACE_MS` (transient in-flight races). */
const DEBOUNCED_LIVENESS_CODES: ReadonlySet<RunLivenessViolationCode> = new Set(['working_board_member_idle'])

/** First-observed timestamps for debounced signatures, keyed by the caller's dedupe map (no signature change). */
const pendingSinceByLedger = new WeakMap<Map<string, Set<string>>, Map<string, Map<string, number>>>()

/**
 * Always-on, emit-only wake-loop liveness check: inspects `run`, deduplicates by violation
 * signature per run, emits `run.invariant_violation` events, and records anomalies in
 * `qa-anomalies.ts` without mutating any DB state. The dedupe set is sticky for the run's
 * lifetime (callers evict it on run disposal) so a flapping entity is reported once, never
 * re-emitted after each clean sweep. Debounced codes emit only once observed for >= the grace window.
 */
export function emitRunLivenessViolations(
  storage: EmitRunLivenessStore,
  run: Pick<Run, 'id' | 'status' | 'phase' | 'goalRevision'>,
  activeAssignmentIds: ReadonlySet<string>,
  emittedSignaturesByRun: Map<string, Set<string>>,
  emitEvent: (runId: string, kind: string, message: string, detail?: Record<string, unknown>) => void,
  now = Date.now(),
): RunLivenessViolation[] {
  const violations = checkRunLiveness({
    run,
    assignments: storage.workerList(run.id),
    chainSteps: storage.listChainSteps(run.id, run.goalRevision),
    boardMembers: storage.listBoardMembers?.(run.id) ?? [],
    approvalRequests: storage.listApprovalRequests?.(run.id) ?? [],
    approvalLeases: storage.listApprovalLeases?.(run.id) ?? [],
    activeAssignmentIds,
    now,
  })

  let pendingByRun = pendingSinceByLedger.get(emittedSignaturesByRun)
  if (!pendingByRun) {
    pendingByRun = new Map()
    pendingSinceByLedger.set(emittedSignaturesByRun, pendingByRun)
  }
  const pending = pendingByRun.get(run.id)
  if (violations.length === 0) {
    // Sticky dedupe: never wipe emitted signatures on a clean sweep; only drop debounce candidates.
    if (pending) pendingByRun.delete(run.id)
    return []
  }

  let seen = emittedSignaturesByRun.get(run.id)
  if (!seen) {
    seen = new Set<string>()
    emittedSignaturesByRun.set(run.id, seen)
  }

  const currentSignatures = new Set<string>()
  const newlyEmitted: RunLivenessViolation[] = []
  let runPending = pending
  for (const v of violations) {
    const sig = `${v.code}:${v.entityId ?? ''}`
    currentSignatures.add(sig)
    if (seen.has(sig)) continue
    if (DEBOUNCED_LIVENESS_CODES.has(v.code)) {
      if (!runPending) { runPending = new Map(); pendingByRun.set(run.id, runPending) }
      const firstSeen = runPending.get(sig)
      if (firstSeen === undefined) { runPending.set(sig, now); continue }
      if (now - firstSeen < BOARD_MEMBER_IDLE_GRACE_MS) continue
      runPending.delete(sig)
    }
    seen.add(sig)
    newlyEmitted.push(v)
    emitEvent(run.id, 'run.invariant_violation', v.message, {
      code: v.code,
      entityId: v.entityId ?? null,
      ...(v.detail ?? {}),
    })
    recordQaAnomaly(
      {
        kind: 'run_invariant_violation',
        routeOrOrigin: `/runs/${run.id}`,
        summary: v.message,
        detail: {
          runId: run.id,
          code: v.code,
          entityId: v.entityId ?? null,
          ...(v.detail ?? {}),
        },
        ts: now,
      },
      { force: true },
    )
  }

  if (runPending) {
    for (const sig of [...runPending.keys()]) if (!currentSignatures.has(sig)) runPending.delete(sig)
    if (runPending.size === 0) pendingByRun.delete(run.id)
  }
  return newlyEmitted
}

/** Evict per-run liveness dedupe + debounce state (call on run disposal). */
export function clearRunLivenessState(emittedSignaturesByRun: Map<string, Set<string>>, runId: string): void {
  emittedSignaturesByRun.delete(runId)
  pendingSinceByLedger.get(emittedSignaturesByRun)?.delete(runId)
}
