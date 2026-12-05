/**
 * `src/server/run-actor.ts` facade split: the root module stays a backward-compatible facade over
 * `src/server/orchestration/run-actor-{types,state,helpers,handlers}.ts`.
 *
 * Locks (fast, hermetic, no I/O):
 *  - the exact runtime export surface of `run-actor.ts` (pre-split symbol set, nothing added or dropped);
 *  - re-exports are the SAME bindings as the sub-module exports (one authoritative implementation, no copies);
 *  - the concrete `RunTier3ApprovalCoordinator` extends the orchestration base and routes every pending
 *    approval-row settlement through its single `settlePendingApprovalRequest` write.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as facade from '../src/server/run-actor.ts'
import { RunTier3ApprovalCoordinatorBase } from '../src/server/orchestration/run-actor-handlers.ts'
import * as helpers from '../src/server/orchestration/run-actor-helpers.ts'
import * as state from '../src/server/orchestration/run-actor-state.ts'
import * as types from '../src/server/orchestration/run-actor-types.ts'
import type { Tier3ApprovalCoordinatorHost } from '../src/server/run-actor.ts'

/** Runtime (value) exports of `run-actor.ts` before the split. */
const PRE_SPLIT_VALUE_EXPORTS = [
  'HOST_FLOOR_PRODUCER',
  'HOST_PLANNER_PRODUCER',
  'InvalidRunTransitionError',
  'MAX_VERIFICATION_WORKER_ATTEMPTS',
  'PHASE_A_FLOOR_MAX_WALL_CLOCK_MS',
  'PHASE_A_FLOOR_MIN_WALL_CLOCK_MS',
  'PHASE_A_FLOOR_WALL_CLOCK_SHARE',
  'PhaseRequestBudgetTracker',
  'RUN_ACTOR_TRANSITIONS',
  'RunActor',
  'RunTier3ApprovalCoordinator',
  'TERMINAL_RUN_ACTOR_STATES',
  'TRUSTED_DET_LEAD_SOURCES',
  'TaskSupervisor',
  'WORKER_FACT_PRODUCER',
  'buildWorkerApprovalRequestFacts',
  'canTransition',
  'deriveRunActorState',
  'drainTimedOutRunActor',
  'installRunActorRejectionGuard',
  'isExecutionRunTrackedActive',
  'isOrphanedRunAbortError',
  'isTerminalRunActorState',
  'isTrustedHostControlFact',
  'pauseRunsForKillSwitch',
  'recordRunAssignmentMetrics',
  'recordRunFloorMetrics',
  'recordVerificationOrRetestFailure',
  'resolveAutoApprovalDecidedBy',
  'resolvePhaseAFloorWallClockMs',
  'resolveRunTenantId',
  'rollbackRejectedWorkerSpawn',
  'teardownRunStaging',
  'trackDetLeadFactForRun',
].sort()

test('run-actor facade keeps the exact pre-split runtime export surface', () => {
  assert.deepEqual(Object.keys(facade).sort(), PRE_SPLIT_VALUE_EXPORTS)
})

test('run-actor facade re-exports the sub-module bindings themselves (no copies)', () => {
  const owners: ReadonlyArray<Record<string, unknown>> = [types, state, helpers]
  let reexported = 0
  for (const owner of owners) {
    for (const [name, value] of Object.entries(owner)) {
      if (!Object.hasOwn(facade, name)) continue
      assert.equal(
        (facade as Record<string, unknown>)[name],
        value,
        `${name} must be the same binding`,
      )
      reexported++
    }
  }
  // Every export not defined in the facade itself comes from exactly one sub-module.
  const facadeOwned = [
    'RunActor',
    'MAX_VERIFICATION_WORKER_ATTEMPTS',
    'recordVerificationOrRetestFailure',
    'drainTimedOutRunActor',
    'teardownRunStaging',
    'RunTier3ApprovalCoordinator',
  ]
  assert.equal(reexported, PRE_SPLIT_VALUE_EXPORTS.length - facadeOwned.length)
})

test('FSM contract survives the split: canTransition mirrors RUN_ACTOR_TRANSITIONS', () => {
  for (const [from, targets] of Object.entries(facade.RUN_ACTOR_TRANSITIONS)) {
    for (const to of Object.keys(facade.RUN_ACTOR_TRANSITIONS)) {
      assert.equal(
        facade.canTransition(from as facade.RunActorState, to as facade.RunActorState),
        targets.has(to as facade.RunActorState),
      )
    }
  }
  for (const terminal of facade.TERMINAL_RUN_ACTOR_STATES)
    assert.equal(facade.isTerminalRunActorState(terminal), true)
})

test('RunTier3ApprovalCoordinator settles expired pending approvals through its single row write', () => {
  const now = Date.now()
  const writes: Array<Record<string, unknown>> = []
  const updatedWorkers: Array<{ id: string; status: unknown }> = []
  const request = {
    id: 'apr-1',
    assignmentId: 'w-1',
    status: 'pending',
    expiresAt: now - 1,
    createdAt: now - 10,
    decidedAt: null as number | null,
  }
  const storage = {
    workerList: () => [{ id: 'w-1', status: 'waiting_approval' }],
    listApprovalRequests: () => [request],
    worker: () => ({ status: 'waiting_approval', phase: 'recon', stepId: null }),
    transaction: (fn: () => void) => fn(),
    updateWorker: (id: string, patch: { status: unknown }) => {
      updatedWorkers.push({ id, status: patch.status })
    },
    db: {
      update: () => ({
        set: (values: Record<string, unknown>) => ({
          where: () => ({
            run: () => {
              writes.push(values)
            },
          }),
        }),
      }),
    },
  }
  const host = {
    storage,
    active: new Map(),
    scheduleWake: () => {},
  } as unknown as Tier3ApprovalCoordinatorHost
  const coordinator = new facade.RunTier3ApprovalCoordinator(host)
  assert.ok(coordinator instanceof RunTier3ApprovalCoordinatorBase)

  const run = { id: 'run-1', phase: 'recon' } as unknown as Parameters<
    typeof coordinator.reconcileSettledApprovalWorkers
  >[0]
  coordinator.reconcileSettledApprovalWorkers(run)

  assert.equal(writes.length, 1)
  assert.equal(writes[0]!.status, 'expired')
  assert.equal(typeof writes[0]!.decidedAt, 'number')
  assert.equal(request.status, 'expired')
  assert.deepEqual(updatedWorkers, [{ id: 'w-1', status: 'failed' }])
})
