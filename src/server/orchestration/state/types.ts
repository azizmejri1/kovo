/**
 * W3-A1 — Pure orchestration FSM contracts: `RunState`, `RunInput`, `Effect`, `Reducer`, `PhaseDriver`.
 *
 * Pure types plus one pure constructor (`createInitialRunState`). No I/O, no side effects and no
 * module-level mutable state: reducers and phase drivers built on these contracts must return a
 * new `RunState` plus a list of `Effect` descriptions, and the host interprets those effects.
 *
 * Naming note: `RunState` is the orchestration snapshot. It is distinct from `RunContext`
 * (`src/server/run-context.ts`, the per-run resource/abort owner) and from `RunActorState`
 * (`src/server/run-actor.ts`, the legacy actor FSM label).
 */
import type { RunStatus } from '../../../domain.ts'

// ============================================================================
// Phases
// ============================================================================

export type RunPhaseId =
  | 'recon'
  | 'deterministic'
  | 'planning'
  | 'investigation'
  | 'verification'
  | 'reporting'
  | 'completed'
  | 'failed'
  | 'cancelled'

/** String-compatible alias so callers can carry forward-compatible phase names without casts. */
export type RunPhaseName = RunPhaseId | (string & {})

// ============================================================================
// Snapshots
// ============================================================================

export interface BudgetSnapshot {
  readonly maxUsd: number
  readonly spentUsd: number
  readonly maxRequests: number
  readonly usedRequests: number
  readonly maxTurns: number
  readonly usedTurns: number
  readonly remainingMs?: number
  readonly exhausted: boolean
}

export interface FrontierSnapshot {
  readonly pending: number
  readonly inFlight: number
  readonly completed: number
  /** Root-violation edge keys closed after a primary finding was confirmed (Primitive 2). */
  readonly closedRootEdges: readonly string[]
  readonly revision: number
}

// ============================================================================
// Assignments
// ============================================================================

export type AssignmentKind = 'recon' | 'deterministic' | 'investigation' | 'verification' | 'reporting'

export type AssignmentStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'

export type AssignmentSettledStatus = 'completed' | 'failed' | 'cancelled'

export interface AssignmentState {
  readonly id: string
  readonly kind: AssignmentKind
  readonly status: AssignmentStatus
  readonly target?: string
  readonly rootViolationKey?: string
  readonly startedAt?: number
  readonly settledAt?: number
}

export interface AssignmentPlan {
  readonly id: string
  readonly runId: string
  readonly kind: AssignmentKind
  readonly target?: string
  readonly rootViolationKey?: string
  readonly priority?: number
  readonly metadata?: Readonly<Record<string, unknown>>
}

export interface VerifyCandidate {
  readonly id: string
  readonly vulnClass: string
  readonly target: string
  readonly rootViolationKey?: string
  readonly evidence?: Readonly<Record<string, unknown>>
}

export interface AssignmentOutcome<K extends AssignmentKind = AssignmentKind> {
  readonly assignmentId: string
  readonly kind: K
  readonly status: AssignmentSettledStatus
  readonly summary?: string
  readonly error?: string
  readonly verifyCandidates?: readonly VerifyCandidate[]
  readonly metrics?: Readonly<Record<string, number>>
}

export interface VerdictSummary {
  readonly candidateId: string
  readonly confirmed: boolean
  readonly findingId?: string
  readonly rootViolationKey?: string
  readonly reason?: string
}

// ============================================================================
// Operator commands
// ============================================================================

export type RunCommand =
  | { readonly type: 'pause'; readonly reason?: string }
  | { readonly type: 'resume'; readonly reason?: string }
  | { readonly type: 'stop'; readonly reason?: string }
  | { readonly type: 'cancel'; readonly reason?: string }
  | { readonly type: 'update_goal'; readonly goal: string }
  | { readonly type: 'update_scope'; readonly scope: Readonly<Record<string, unknown>> }
  | {
    readonly type: 'raise_budget'
    readonly maxUsd?: number
    readonly maxRequests?: number
    readonly maxTurns?: number
  }

export type RunCommandType = RunCommand['type']

// ============================================================================
// State, inputs, effects
// ============================================================================

export interface RunRevision {
  readonly goal: number
  readonly scope: number
}

export interface RunState {
  readonly runId: string
  readonly phase: RunPhaseId
  readonly status: RunStatus
  readonly revision: RunRevision
  readonly frontier: FrontierSnapshot
  readonly assignments: Readonly<Record<string, AssignmentState>>
  readonly budgets: BudgetSnapshot
}

export type RunInput =
  | { readonly type: 'assignment_settled'; readonly assignmentId: string; readonly outcome: AssignmentOutcome }
  | { readonly type: 'verdict'; readonly verdict: VerdictSummary }
  | { readonly type: 'operator'; readonly command: RunCommand }
  | { readonly type: 'tick'; readonly nowMs: number }
  | { readonly type: 'kill_switch'; readonly reason: string }
  | { readonly type: 'phase_complete'; readonly phase: RunPhaseId; readonly nextPhase?: RunPhaseId }

export type RunInputType = RunInput['type']

export type Effect =
  | { readonly type: 'dispatch'; readonly plan: AssignmentPlan }
  | { readonly type: 'verify'; readonly candidate: VerifyCandidate }
  | { readonly type: 'persist'; readonly entity: string; readonly payload: Readonly<Record<string, unknown>> }
  | {
    readonly type: 'emit'
    readonly kind: string
    readonly message: string
    readonly detail?: Readonly<Record<string, unknown>>
  }
  | { readonly type: 'timer'; readonly key: string; readonly delayMs: number; readonly action: 'set' | 'cancel' }
  | { readonly type: 'dispose'; readonly reason: string }

export type EffectType = Effect['type']

/** Result of a pure transition: the next snapshot plus the effects the host must interpret. */
export interface Transition {
  readonly state: RunState
  readonly effects: readonly Effect[]
}

export type Reducer = (state: RunState, input: RunInput) => Transition

export interface PhaseDriver<P extends RunPhaseId = RunPhaseId> {
  readonly phase: P
  enter(s: RunState): Transition
  on(s: RunState, i: RunInput): Transition
  /** The phase to move to once this phase is done, or `null` while it still has work. */
  next(s: RunState): RunPhaseId | null
}

// ============================================================================
// Pure constructor
// ============================================================================

export interface InitialRunStateOptions {
  readonly phase?: RunPhaseId
  readonly status?: RunStatus
  readonly revision?: Partial<RunRevision>
  readonly budgets?: Partial<BudgetSnapshot>
  readonly frontier?: Partial<FrontierSnapshot>
}

/**
 * Build the canonical frozen initial `RunState`. Defaults: `phase: 'recon'`, `status: 'waiting'`,
 * zero revisions, zeroed frontier/budgets and no assignments. Nested objects are frozen too.
 */
export function createInitialRunState(runId: string, opts: InitialRunStateOptions = {}): RunState {
  const frontier: FrontierSnapshot = Object.freeze({
    pending: opts.frontier?.pending ?? 0,
    inFlight: opts.frontier?.inFlight ?? 0,
    completed: opts.frontier?.completed ?? 0,
    closedRootEdges: Object.freeze([...(opts.frontier?.closedRootEdges ?? [])]),
    revision: opts.frontier?.revision ?? 0,
  })
  const budgets: BudgetSnapshot = Object.freeze({
    maxUsd: opts.budgets?.maxUsd ?? 0,
    spentUsd: opts.budgets?.spentUsd ?? 0,
    maxRequests: opts.budgets?.maxRequests ?? 0,
    maxTurns: opts.budgets?.maxTurns ?? 0,
    usedRequests: opts.budgets?.usedRequests ?? 0,
    usedTurns: opts.budgets?.usedTurns ?? 0,
    ...(opts.budgets?.remainingMs !== undefined ? { remainingMs: opts.budgets.remainingMs } : {}),
    exhausted: opts.budgets?.exhausted ?? false,
  })
  return Object.freeze({
    runId,
    phase: opts.phase ?? 'recon',
    status: opts.status ?? 'waiting',
    revision: Object.freeze({ goal: opts.revision?.goal ?? 0, scope: opts.revision?.scope ?? 0 }),
    frontier,
    assignments: Object.freeze({}),
    budgets,
  })
}
