/**
 * The ONE close path of the shared `RunSession` (`run-session.ts`), for BOTH turn sources: world state, persona clones,
 * refreshers, worker row, live claim, origin coverage, threat model, sweep coverage, seeded steps and run status, plus
 * the `seam.breaker.observed` / `seam.frontier.persisted` / `seam.session.closed` counters. `closeUnsettledRun` is
 * `Execution`'s backstop for a session that ended without settling its run row.
 */
import { type LiveRunGraph, type LiveRunSessionClose } from '../engine/live-adapters.ts'
import {
  persistV9ThreatModel,
  recordV9OriginCoverage,
  settleV9SeededSteps,
} from '../engine/live-seam-helpers.ts'
import { releaseV9RunWorldState } from '../engine/run-world-state.ts'
import { FrontierStore } from '../storage/repos/frontier-store.ts'
import type { RunSession } from './run-session.ts'
import { settleRunSessionLeads } from './run-session-leads.ts'

/** ONE finalizer for both turn sources: world state, clones, refreshers, worker, claim, coverage, seeded steps, run status. */
export function closeRunSession(
  session: RunSession,
  input: LiveRunSessionClose,
  disposeClones: () => void,
  releaseLiveClaim: (() => void) | null,
): void {
  const { graph, run, assignment, secrets } = session
  const { storage } = graph
  releaseV9RunWorldState(run.id, session.wireCatalog)
  try {
    disposeClones()
  } catch {
    /* ignore */
  }
  try {
    graph.personaAuth.stopRunRefreshers(run.id)
  } catch {
    /* ignore */
  }
  try {
    const existing = storage.worker(assignment.id)
    const terminal =
      existing !== undefined &&
      (existing.status === 'complete' ||
        existing.status === 'failed' ||
        existing.status === 'canceled')
    const turns = input.turnsUsed > 0 ? { turnsUsed: input.turnsUsed } : {}
    if (!terminal)
      storage.updateWorker(assignment.id, {
        status: input.workerStatus,
        lease: null,
        leaseExpiresAt: null,
        ...turns,
        outcome: input.workerOutcome,
      })
    else if (input.turnsUsed > 0) storage.updateWorker(assignment.id, turns)
  } catch {
    /* ignore */
  }
  try {
    releaseLiveClaim?.()
  } catch {
    /* ignore */
  }
  try {
    recordV9OriginCoverage(graph, run, assignment, graph.originBudgetBreaker, secrets)
  } catch {
    /* ignore if closed */
  }
  graph.trace.count(
    'seam.breaker.observed',
    graph.originBudgetBreaker
      .originStats()
      .reduce((n, st) => n + st.responses + st.timeouts + st.throttled, 0),
  )
  graph.trace.count('seam.frontier.persisted', countPersistedFrontier(graph))
  let settleSeeded = false
  try {
    settleSeeded = storage.run(run.id).status === 'running' && input.runStatus !== 'budget_paused'
  } catch {
    /* ignore */
  }
  const threat = input.threatModel
  try {
    if (threat)
      persistV9ThreatModel(
        storage,
        run,
        threat.assets,
        session.approvedCandidateOrigins,
        threat.confirmedOrigins,
      )
  } catch {
    /* advisory */
  }
  const sweep = input.sweep
  try {
    if (sweep)
      session.coverage.closeSweep(session.approvedCandidateOrigins, [...sweep.exchanges], {
        completed: sweep.completed,
        terminationReason: sweep.terminationReason,
      })
  } catch {
    /* advisory */
  }
  try {
    if (settleSeeded) settleV9SeededSteps(storage, run, assignment.id, threat?.assets ?? null)
  } catch {
    /* advisory */
  }
  // C19 W1 (C19-E2..E5): every worker settled; flush + admit + persist review leads BEFORE the report is written.
  settleRunSessionLeads(graph, run, session.reviewLeadEscrow)
  if (input.runStatus) settleRunStatus(session, input.runStatus, input.partialReport)
  graph.trace.count('seam.session.closed')
  try {
    storage.event(
      run.id,
      'seam.session.closed',
      `Run session closed (${session.turnSource} turn source).`,
      {
        assignmentId: assignment.id,
        turnSource: session.turnSource,
        trace: graph.trace.snapshot(),
      },
    )
  } catch {
    /* ignore if closed */
  }
}

/** Durable frontier rows this run persisted on the run DB (`RunGraph.frontierStore`); advisory, 0 when unreadable. */
function countPersistedFrontier(graph: LiveRunGraph): number {
  let store: FrontierStore | null = null
  try {
    store = new FrontierStore(graph.frontierStore)
    return store.count()
  } catch {
    return 0
  } finally {
    store?.close()
  }
}

function settleRunStatus(
  session: RunSession,
  status: NonNullable<LiveRunSessionClose['runStatus']>,
  partialReport: boolean,
): void {
  const { storage } = session.graph
  const runId = session.run.id
  try {
    storage.transaction(() => {
      const fresh = storage.run(runId)
      if (fresh.status !== 'running') return
      if (status !== 'complete') {
        storage.setStatus(fresh, status)
        storage.writeReport(storage.run(runId), true)
        return
      }
      storage.updateRun(runId, { phase: 'complete' })
      storage.setStatus(storage.run(runId), 'complete')
      storage.writeReport(storage.run(runId), partialReport)
    })
  } catch {
    /* ignore if closed */
  }
}

/**
 * After a v9 task ends un-aborted, the run must have left `running` (the session close settles it). If it did not, close
 * it explicitly as `failed` so the tick loop never re-enters the engine for a run whose session already finished.
 */
export function closeUnsettledRun(
  storage: LiveRunGraph['storage'],
  runId: string,
  aborted: boolean,
): void {
  if (aborted) return
  try {
    storage.transaction(() => {
      const current = storage.run(runId)
      if (current.status !== 'running' || current.phase !== 'investigation') return
      storage.event(
        runId,
        'v9.option7.unsettled',
        'Option 7 v9 engine ended without closing the run; failing it instead of re-entering the engine.',
        { phase: current.phase },
      )
      storage.setStatus(current, 'failed')
      storage.writeReport(storage.run(runId), true)
    })
  } catch {
    /* store closed */
  }
}
