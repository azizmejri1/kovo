/**
 * W3-A2 — Pure deterministic run FSM: `reduceRunState(state, input) -> { state, effects }`.
 *
 *  - 100% pure and synchronous: no I/O, no clock, no randomness and no module-level mutable state.
 *    Time only enters through `tick.nowMs` and `ReduceOptions.deadlineAtMs`.
 *  - Never mutates its input: every changed branch of `RunState` is rebuilt and frozen; unchanged
 *    branches are shared by reference. A refused / no-op input returns the SAME `state` object and
 *    zero effects, so callers can detect "ignored" with `next.state === prev`.
 *  - Phase progression is linear (`recon -> deterministic -> planning -> investigation ->
 *    verification -> reporting -> completed`). `phase_complete` may skip FORWARD via `nextPhase`
 *    (or fail the run with `nextPhase: 'failed'`), never backwards; stale / out-of-order completions
 *    are ignored. Terminal phases (`completed`, `failed`, `cancelled`) refuse every later input.
 *  - `planAssignments` is the pure entry for newly committed work (records `queued` assignments and
 *    emits `dispatch` effects); `composePhaseDrivers` layers per-phase `PhaseDriver`s on top.
 */
import type { RunStatus } from '../../../domain.ts'
import type {
  AssignmentOutcome,
  AssignmentPlan,
  AssignmentState,
  BudgetSnapshot,
  Effect,
  FrontierSnapshot,
  PhaseDriver,
  Reducer,
  RunCommand,
  RunInput,
  RunPhaseId,
  RunState,
  Transition,
  VerdictSummary,
} from './types.ts'

export interface ReduceOptions {
  /** Absolute wall-clock deadline (ms epoch). `tick` derives `budgets.remainingMs` from it. */
  readonly deadlineAtMs?: number
}

/** Canonical linear phase order; terminal `failed` / `cancelled` sit outside it. */
export const RUN_PHASE_ORDER: readonly RunPhaseId[] = Object.freeze([
  'recon', 'deterministic', 'planning', 'investigation', 'verification', 'reporting', 'completed',
])

export function isTerminalRunPhase(phase: RunPhaseId): boolean {
  return phase === 'completed' || phase === 'failed' || phase === 'cancelled'
}

/** Successor in `RUN_PHASE_ORDER`, or `null` for `completed` and the off-order terminal phases. */
export function nextRunPhase(phase: RunPhaseId): RunPhaseId | null {
  const idx = RUN_PHASE_ORDER.indexOf(phase)
  return idx >= 0 && idx < RUN_PHASE_ORDER.length - 1 ? RUN_PHASE_ORDER[idx + 1]! : null
}

/** Position in `RUN_PHASE_ORDER` (`-1` for `failed` / `cancelled`). */
export function runPhaseIndex(phase: RunPhaseId): number {
  return RUN_PHASE_ORDER.indexOf(phase)
}

const NO_EFFECTS: readonly Effect[] = Object.freeze([])

function unchanged(state: RunState): Transition {
  return Object.freeze({ state, effects: NO_EFFECTS })
}

/** `state` must be a freshly built snapshot (it is frozen here); use `effectsOnly` for the input state. */
function transition(state: RunState, effects: readonly Effect[]): Transition {
  return Object.freeze({ state: Object.freeze(state), effects: Object.freeze([...effects]) })
}

/** Same (caller-owned, never frozen here) state plus effects. */
function effectsOnly(state: RunState, effects: readonly Effect[]): Transition {
  return Object.freeze({ state, effects: Object.freeze([...effects]) })
}

function isInFlight(a: AssignmentState): boolean {
  return a.status === 'queued' || a.status === 'running'
}

function countInFlight(assignments: Readonly<Record<string, AssignmentState>>): number {
  let n = 0
  for (const a of Object.values(assignments)) if (isInFlight(a)) n += 1
  return n
}

function withFrontier(frontier: FrontierSnapshot, patch: Partial<FrontierSnapshot>): FrontierSnapshot {
  return Object.freeze({ ...frontier, ...patch })
}

function capHit(b: BudgetSnapshot): boolean {
  return (b.maxUsd > 0 && b.spentUsd >= b.maxUsd)
    || (b.maxRequests > 0 && b.usedRequests >= b.maxRequests)
    || (b.maxTurns > 0 && b.usedTurns >= b.maxTurns)
}

function wallClockExhausted(b: BudgetSnapshot): boolean {
  return b.remainingMs !== undefined && b.remainingMs <= 0
}

function runPersist(state: RunState): Effect {
  return { type: 'persist', entity: 'run', payload: { runId: state.runId, phase: state.phase, status: state.status, revision: state.revision } }
}

function emit(kind: string, message: string, detail?: Readonly<Record<string, unknown>>): Effect {
  return detail ? { type: 'emit', kind, message, detail } : { type: 'emit', kind, message }
}

/** Terminal transition: cancels in-flight assignments, persists, emits, then disposes (always last). */
function terminate(state: RunState, phase: RunPhaseId, status: RunStatus, kind: string, reason: string): Transition {
  const assignments: Record<string, AssignmentState> = { ...state.assignments }
  for (const [id, a] of Object.entries(assignments)) {
    if (isInFlight(a)) assignments[id] = Object.freeze({ ...a, status: 'cancelled' })
  }
  const next: RunState = {
    ...state,
    phase,
    status,
    assignments: Object.freeze(assignments),
    frontier: withFrontier(state.frontier, { inFlight: 0 }),
  }
  return transition(next, [
    runPersist(next),
    emit(kind, reason, { runId: state.runId, from: state.phase, to: phase }),
    { type: 'dispose', reason },
  ])
}

function budgetExhaustedPause(state: RunState, budgets: BudgetSnapshot, effects: Effect[]): RunState {
  const next: RunState = { ...state, budgets, status: state.status === 'running' ? 'budget_paused' : state.status }
  effects.push(runPersist(next), emit('run.budget_exhausted', 'Run budget cap reached; run paused.', { runId: state.runId }))
  return next
}

function settleBudgets(b: BudgetSnapshot, metrics: Readonly<Record<string, number>> | undefined): BudgetSnapshot {
  if (!metrics) return b
  const add = (key: string): number => (Number.isFinite(metrics[key]) ? Math.max(0, metrics[key]!) : 0)
  const next = {
    ...b,
    spentUsd: b.spentUsd + add('costUsd'),
    usedRequests: b.usedRequests + add('requests'),
    usedTurns: b.usedTurns + add('turns'),
  }
  return Object.freeze({ ...next, exhausted: b.exhausted || capHit(next) })
}

function reduceSettled(state: RunState, assignmentId: string, outcome: AssignmentOutcome): Transition {
  const current = state.assignments[assignmentId]
  if (!current || !isInFlight(current)) {
    return effectsOnly(state, [emit('assignment.stale', 'Ignored settlement for an unknown or already-settled assignment.', { assignmentId })])
  }
  const goalRevision = outcome.metrics?.goalRevision
  const staleRevision = typeof goalRevision === 'number' && goalRevision < state.revision.goal
  const assignments = Object.freeze({ ...state.assignments, [assignmentId]: Object.freeze({ ...current, status: outcome.status }) })
  const budgets = settleBudgets(state.budgets, outcome.metrics)
  const frontier = withFrontier(state.frontier, { inFlight: countInFlight(assignments), completed: state.frontier.completed + 1 })
  let next: RunState = { ...state, assignments, budgets, frontier }
  const effects: Effect[] = [
    { type: 'persist', entity: 'assignment', payload: { runId: state.runId, assignmentId, kind: current.kind, status: outcome.status, staleRevision } },
    emit(staleRevision ? 'assignment.stale_revision' : 'assignment.settled', `Assignment ${outcome.status}.`, { assignmentId, status: outcome.status }),
  ]
  if (!staleRevision && outcome.status === 'completed') {
    for (const candidate of outcome.verifyCandidates ?? []) effects.push({ type: 'verify', candidate })
  }
  if (budgets.exhausted && !state.budgets.exhausted) next = budgetExhaustedPause(next, budgets, effects)
  return transition(next, effects)
}

function reduceVerdict(state: RunState, verdict: VerdictSummary): Transition {
  const key = verdict.rootViolationKey?.trim()
  const closes = verdict.confirmed && key !== undefined && key !== '' && !state.frontier.closedRootEdges.includes(key)
  const frontier = closes
    ? withFrontier(state.frontier, {
      closedRootEdges: Object.freeze([...state.frontier.closedRootEdges, key]),
      revision: state.frontier.revision + 1,
    })
    : state.frontier
  const build = closes ? transition : effectsOnly
  return build(closes ? { ...state, frontier } : state, [
    { type: 'persist', entity: 'verdict', payload: { runId: state.runId, ...verdict } },
    emit(verdict.confirmed ? 'verdict.confirmed' : 'verdict.rejected', verdict.confirmed ? 'Candidate confirmed.' : 'Candidate rejected.', {
      candidateId: verdict.candidateId,
      ...(verdict.findingId ? { findingId: verdict.findingId } : {}),
      ...(closes ? { closedRootEdge: key } : {}),
    }),
  ])
}

function statusChange(state: RunState, status: RunStatus, kind: string, message: string): Transition {
  const next: RunState = { ...state, status }
  return transition(next, [runPersist(next), emit(kind, message, { runId: state.runId })])
}

function reduceOperator(state: RunState, command: RunCommand): Transition {
  switch (command.type) {
    case 'pause':
      return state.status === 'running' ? statusChange(state, 'paused', 'run.paused', command.reason ?? 'Run paused by operator.') : unchanged(state)
    case 'resume': {
      const resumable = state.status === 'waiting' || state.status === 'paused' || (state.status === 'budget_paused' && !state.budgets.exhausted)
      return resumable ? statusChange(state, 'running', 'run.resumed', command.reason ?? 'Run resumed.') : unchanged(state)
    }
    case 'stop':
    case 'cancel':
      return terminate(state, 'cancelled', 'stopped', 'run.cancelled', command.reason ?? `Run ${command.type === 'stop' ? 'stopped' : 'cancelled'} by operator.`)
    case 'update_goal':
    case 'update_scope': {
      const field = command.type === 'update_goal' ? 'goal' : 'scope'
      const next: RunState = { ...state, revision: Object.freeze({ ...state.revision, [field]: state.revision[field] + 1 }) }
      return transition(next, [runPersist(next), emit(`run.${field}_updated`, `Run ${field} revision bumped.`, { revision: next.revision[field] })])
    }
    case 'raise_budget': {
      const raised = {
        ...state.budgets,
        maxUsd: command.maxUsd ?? state.budgets.maxUsd,
        maxRequests: command.maxRequests ?? state.budgets.maxRequests,
        maxTurns: command.maxTurns ?? state.budgets.maxTurns,
      }
      const budgets: BudgetSnapshot = Object.freeze({ ...raised, exhausted: capHit(raised) || wallClockExhausted(raised) })
      const next: RunState = { ...state, budgets }
      return transition(next, [runPersist(next), emit('run.budget_raised', 'Run budget raised.', { exhausted: budgets.exhausted })])
    }
  }
}

function reduceTick(state: RunState, nowMs: number, options: ReduceOptions): Transition {
  const deadline = options.deadlineAtMs
  const remainingMs = deadline !== undefined && Number.isFinite(nowMs) ? Math.max(0, deadline - nowMs) : state.budgets.remainingMs
  const timed: BudgetSnapshot = remainingMs === state.budgets.remainingMs
    ? state.budgets
    : Object.freeze({ ...state.budgets, ...(remainingMs !== undefined ? { remainingMs } : {}) })
  if (wallClockExhausted(timed)) {
    const exhausted = Object.freeze({ ...timed, exhausted: true })
    return terminate({ ...state, budgets: exhausted }, 'completed', 'complete', 'run.wall_clock_exhausted', 'wall_clock_exhausted')
  }
  if (state.status === 'running' && !timed.exhausted && capHit(timed)) {
    const effects: Effect[] = []
    return transition(budgetExhaustedPause(state, Object.freeze({ ...timed, exhausted: true }), effects), effects)
  }
  return timed === state.budgets ? unchanged(state) : transition({ ...state, budgets: timed }, NO_EFFECTS)
}

function reducePhaseComplete(state: RunState, phase: RunPhaseId, requested: RunPhaseId | undefined): Transition {
  if (phase !== state.phase) return unchanged(state)
  if (requested === 'failed') return terminate(state, 'failed', 'failed', 'run.failed', `Phase ${phase} failed.`)
  const target = requested ?? nextRunPhase(phase)
  if (!target || runPhaseIndex(target) <= runPhaseIndex(phase)) return unchanged(state)
  if (target === 'completed') return terminate(state, 'completed', 'complete', 'run.completed', 'run completed')
  const next: RunState = { ...state, phase: target }
  return transition(next, [runPersist(next), emit('phase.entered', `Entered ${target}.`, { from: phase, to: target })])
}

/**
 * The pure run reducer. `options` is optional so `reduceRunState` is itself a `Reducer`.
 * Terminal states refuse every input (same state, zero effects).
 */
export function reduceRunState(state: RunState, input: RunInput, options: ReduceOptions = {}): Transition {
  if (isTerminalRunPhase(state.phase)) return unchanged(state)
  switch (input.type) {
    case 'assignment_settled': return reduceSettled(state, input.assignmentId, input.outcome)
    case 'verdict': return reduceVerdict(state, input.verdict)
    case 'operator': return reduceOperator(state, input.command)
    case 'tick': return reduceTick(state, input.nowMs, options)
    case 'kill_switch': return terminate(state, 'cancelled', 'stopped', 'run.kill_switch', `kill_switch: ${input.reason}`)
    case 'phase_complete': return reducePhaseComplete(state, input.phase, input.nextPhase)
  }
}

/**
 * Pure intake of newly committed work: each unknown plan id for this run becomes a `queued`
 * assignment plus one `dispatch` effect. Known ids, foreign-run plans, terminal states and
 * paused/waiting runs dispatch nothing.
 */
export function planAssignments(state: RunState, plans: readonly AssignmentPlan[]): Transition {
  if (isTerminalRunPhase(state.phase) || state.status !== 'running') return unchanged(state)
  const assignments: Record<string, AssignmentState> = { ...state.assignments }
  const effects: Effect[] = []
  for (const plan of plans) {
    if (plan.runId !== state.runId || assignments[plan.id]) continue
    assignments[plan.id] = Object.freeze({
      id: plan.id,
      kind: plan.kind,
      status: 'queued',
      ...(plan.target !== undefined ? { target: plan.target } : {}),
      ...(plan.rootViolationKey !== undefined ? { rootViolationKey: plan.rootViolationKey } : {}),
    })
    effects.push({ type: 'dispatch', plan })
  }
  if (effects.length === 0) return unchanged(state)
  const frozen = Object.freeze(assignments)
  return transition({ ...state, assignments: frozen, frontier: withFrontier(state.frontier, { inFlight: countInFlight(frozen) }) }, effects)
}

function chain(prev: Transition, next: Transition): Transition {
  if (next.effects.length === 0 && next.state === prev.state) return prev
  return Object.freeze({ state: next.state, effects: Object.freeze([...prev.effects, ...next.effects]) })
}

/**
 * Layer per-phase `PhaseDriver`s over a base reducer. For each input: run `base`; if the phase is
 * unchanged, let the current phase's driver react via `on`; on every phase change call the new
 * phase's `enter`; then auto-advance while the current driver's `next()` names a successor. The
 * auto-advance loop is bounded by the phase count, so a misbehaving driver cannot spin forever.
 * Purity is preserved as long as the drivers themselves are pure.
 */
export function composePhaseDrivers(drivers: readonly PhaseDriver[], base: Reducer = reduceRunState): Reducer {
  const byPhase = new Map<RunPhaseId, PhaseDriver>(drivers.map(d => [d.phase, d]))
  const enterIfChanged = (prev: RunState, t: Transition): Transition => {
    const driver = t.state.phase !== prev.phase ? byPhase.get(t.state.phase) : undefined
    return driver && !isTerminalRunPhase(t.state.phase) ? chain(t, driver.enter(t.state)) : t
  }
  return (state, input) => {
    let t = base(state, input)
    if (t.state.phase === state.phase && !isTerminalRunPhase(t.state.phase)) {
      const driver = byPhase.get(t.state.phase)
      if (driver) t = chain(t, driver.on(t.state, input))
    } else {
      t = enterIfChanged(state, t)
    }
    for (let guard = 0; guard <= RUN_PHASE_ORDER.length && !isTerminalRunPhase(t.state.phase); guard += 1) {
      const target = byPhase.get(t.state.phase)?.next(t.state) ?? null
      if (target === null) break
      const before = t.state
      const advanced = base(before, { type: 'phase_complete', phase: before.phase, nextPhase: target })
      if (advanced.state.phase === before.phase) break
      t = enterIfChanged(before, chain(t, advanced))
    }
    return t
  }
}
