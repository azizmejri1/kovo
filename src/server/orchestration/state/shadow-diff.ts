/**
 * W3-A2 — `RunShadowComparator`: a shadow `RunState` driven by the pure reducer alongside the
 * legacy `Execution` lifecycle, diffed against what legacy actually did.
 *
 *  - `observe(legacy)` translates a legacy run snapshot (phase, status, in-flight assignments) into
 *    `RunInput`s / `planAssignments` intake, feeds them through the reducer, then compares the
 *    shadow snapshot with the observation. Because the reducer refuses backwards phase moves,
 *    resurrection after a terminal transition and dispatch into a terminal run, every legacy
 *    behavior the FSM would forbid surfaces as a structured `shadow_diff` event.
 *  - Diffs are de-duplicated per field (one event per divergence until it re-aligns) and kept in a
 *    bounded ring for `getDiffs()`; `getStats()` exposes counters for tests and ops.
 *  - Shadow-observe only: it never throws (reducer, observer and callback failures are counted)
 *    and never feeds anything back into legacy control flow.
 *
 * Instance-owned state only; there is no module-level mutable state.
 */
import type { RunStatus } from '../../../domain.ts'
import { isTerminalRunPhase, planAssignments, reduceRunState, runPhaseIndex } from './reduce.ts'
import { createInitialRunState } from './types.ts'
import type { AssignmentKind, AssignmentPlan, Reducer, RunInput, RunPhaseId, RunState, Transition } from './types.ts'

export type ShadowDiffField = 'phase' | 'status' | 'in_flight'

export interface ShadowDiffEvent {
  readonly type: 'shadow_diff'
  readonly runId: string
  /** Monotonic per-comparator sequence number. */
  readonly seq: number
  readonly field: ShadowDiffField
  readonly legacy: string | number
  readonly shadow: string | number
  /** Observation label (e.g. `wake`, `terminal`). */
  readonly source: string
}

/** One in-flight legacy assignment (matches `Execution`'s active-job shape structurally). */
export interface LegacyActiveAssignment {
  readonly assignment: { readonly id: string; readonly runId: string; readonly phase?: string }
}

export interface LegacyRunObservation {
  /** Legacy `Phase` (`consent` … `complete`) or a canonical `RunPhaseId`. */
  readonly phase: string
  readonly status: RunStatus | (string & {})
  /** Every active legacy assignment (any run); filtered by run id. Omit to skip in-flight diffing. */
  readonly active?: Iterable<LegacyActiveAssignment>
}

export interface LegacyVerdictObservation {
  readonly replaySpecId: string
  readonly status: string
  readonly findingId?: string | null
  readonly rootViolationKey?: string | null
}

export type LegacyTerminalState = 'completed' | 'failed' | 'canceled'

export interface RunShadowStats {
  readonly observations: number
  readonly inputsApplied: number
  readonly inputsIgnored: number
  readonly diffs: number
  readonly suppressedDuplicates: number
  readonly reducerErrors: number
  readonly callbackErrors: number
}

export interface RunShadowComparatorOptions {
  readonly runId: string
  readonly initialState?: RunState
  /** Defaults to `reduceRunState`. */
  readonly reducer?: Reducer
  readonly onDiff?: (event: ShadowDiffEvent) => void
  /** Observes every applied shadow transition (e.g. a shadow-mode effect interpreter). */
  readonly onTransition?: (input: RunInput | { readonly type: 'plan' }, transition: Transition) => void
  /** Bounded diff ring size (default 64, min 1). */
  readonly maxDiffs?: number
}

/** Legacy `Phase` -> canonical phase. `null` when the legacy label has no canonical meaning. */
export function mapLegacyPhase(phase: string): RunPhaseId | null {
  switch (phase) {
    case 'consent': case 'discovery': case 'review': case 'recon': return 'recon'
    case 'deterministic': return 'deterministic'
    case 'threat_model': case 'planning': return 'planning'
    case 'investigation': return 'investigation'
    case 'verification': return 'verification'
    case 'reporting': return 'reporting'
    case 'complete': case 'completed': return 'completed'
    case 'failed': return 'failed'
    case 'cancelled': return 'cancelled'
    default: return null
  }
}

/** Coarse lifecycle class; the resumable non-running statuses (`waiting`, `paused`, `budget_paused`) compare equal. */
function lifecycleOf(status: string): string {
  return status === 'budget_paused' || status === 'waiting' ? 'paused' : status
}

function isLegacyTerminalStatus(status: string): boolean {
  return status === 'complete' || status === 'stopped' || status === 'failed'
}

function kindOfLegacyPhase(phase: string | undefined): AssignmentKind {
  if (phase === 'discovery') return 'recon'
  if (phase === 'verification' || phase === 'retest') return 'verification'
  return 'investigation'
}

const DEFAULT_RING = 64

export class RunShadowComparator {
  readonly runId: string
  private state: RunState
  private readonly reducer: Reducer
  private readonly onDiff: ((event: ShadowDiffEvent) => void) | undefined
  private readonly onTransition: RunShadowComparatorOptions['onTransition']
  private readonly maxDiffs: number
  private readonly ring: ShadowDiffEvent[] = []
  private readonly openDiffs = new Map<ShadowDiffField, string>()
  private seq = 0
  private stats = { observations: 0, inputsApplied: 0, inputsIgnored: 0, diffs: 0, suppressedDuplicates: 0, reducerErrors: 0, callbackErrors: 0 }

  constructor(opts: RunShadowComparatorOptions) {
    this.runId = opts.runId
    this.state = opts.initialState ?? createInitialRunState(opts.runId)
    this.reducer = opts.reducer ?? reduceRunState
    this.onDiff = opts.onDiff
    this.onTransition = opts.onTransition
    this.maxDiffs = Math.max(1, Math.floor(opts.maxDiffs ?? DEFAULT_RING))
  }

  getState(): RunState { return this.state }
  getStats(): RunShadowStats { return Object.freeze({ ...this.stats }) }
  getDiffs(): readonly ShadowDiffEvent[] { return Object.freeze([...this.ring]) }

  /** Feed one input to the shadow reducer. Returns `null` (and counts) if the reducer throws. */
  apply(input: RunInput): Transition | null {
    return this.commit(input, () => this.reducer(this.state, input))
  }

  /** Mirror a legacy verification verdict (`confirmed` iff legacy status is `confirmed`). */
  verdict(v: LegacyVerdictObservation): Transition | null {
    return this.apply({
      type: 'verdict',
      verdict: {
        candidateId: v.replaySpecId,
        confirmed: v.status === 'confirmed',
        ...(v.findingId ? { findingId: v.findingId } : {}),
        ...(v.rootViolationKey ? { rootViolationKey: v.rootViolationKey } : {}),
      },
    })
  }

  /** Mirror a legacy terminal disposal (kill-switch reasons map onto `kill_switch`). */
  terminate(terminal: LegacyTerminalState, reason: string): Transition | null {
    if (terminal === 'completed') return this.apply({ type: 'phase_complete', phase: this.state.phase, nextPhase: 'completed' })
    if (terminal === 'failed') return this.apply({ type: 'phase_complete', phase: this.state.phase, nextPhase: 'failed' })
    if (/kill.?switch/i.test(reason)) return this.apply({ type: 'kill_switch', reason })
    return this.apply({ type: 'operator', command: { type: 'cancel', reason } })
  }

  /** Sync the shadow from one legacy observation, then diff it. Returns the diffs emitted now. */
  observe(obs: LegacyRunObservation, source = 'observe'): readonly ShadowDiffEvent[] {
    this.stats.observations += 1
    const legacyPhase = mapLegacyPhase(obs.phase)
    const legacyIds = obs.active ? this.legacyInFlight(obs.active) : null
    this.syncPhase(legacyPhase)
    this.syncStatus(obs.status)
    if (legacyIds) this.syncInFlight(legacyIds)
    const emitted: ShadowDiffEvent[] = []
    // Legacy keeps its last phase label on stop/fail, so a terminal status is compared via `status` only.
    if (legacyPhase && (!isLegacyTerminalStatus(obs.status) || isTerminalRunPhase(legacyPhase))) this.compare('phase', legacyPhase, this.state.phase, source, emitted)
    this.compare('status', lifecycleOf(obs.status), lifecycleOf(this.state.status), source, emitted)
    if (legacyIds) this.compare('in_flight', legacyIds.size, this.state.frontier.inFlight, source, emitted)
    return Object.freeze(emitted)
  }

  private legacyInFlight(active: Iterable<LegacyActiveAssignment>): Map<string, string | undefined> {
    const ids = new Map<string, string | undefined>()
    for (const job of active) if (job.assignment.runId === this.runId) ids.set(job.assignment.id, job.assignment.phase)
    return ids
  }

  private syncPhase(target: RunPhaseId | null): void {
    if (!target || target === 'failed' || target === 'cancelled' || isTerminalRunPhase(this.state.phase)) return
    if (runPhaseIndex(target) > runPhaseIndex(this.state.phase)) {
      this.apply({ type: 'phase_complete', phase: this.state.phase, nextPhase: target })
    }
  }

  private syncStatus(status: string): void {
    const shadow = this.state.status
    if (status === 'running' && shadow !== 'running') this.apply({ type: 'operator', command: { type: 'resume', reason: 'legacy running' } })
    else if (lifecycleOf(status) === 'paused' && shadow === 'running') this.apply({ type: 'operator', command: { type: 'pause', reason: `legacy ${status}` } })
    else if (status === 'stopped') this.terminate('canceled', 'legacy stopped')
    else if (status === 'failed') this.terminate('failed', 'legacy failed')
    else if (status === 'complete') this.terminate('completed', 'legacy complete')
  }

  private syncInFlight(legacy: ReadonlyMap<string, string | undefined>): void {
    const plans: AssignmentPlan[] = []
    for (const [id, phase] of legacy) {
      if (!this.state.assignments[id]) plans.push({ id, runId: this.runId, kind: kindOfLegacyPhase(phase) })
    }
    if (plans.length > 0) this.commit({ type: 'plan' }, () => planAssignments(this.state, plans))
    for (const a of Object.values(this.state.assignments)) {
      if ((a.status === 'queued' || a.status === 'running') && !legacy.has(a.id)) {
        this.apply({ type: 'assignment_settled', assignmentId: a.id, outcome: { assignmentId: a.id, kind: a.kind, status: 'completed' } })
      }
    }
  }

  private commit(input: RunInput | { readonly type: 'plan' }, step: () => Transition): Transition | null {
    let t: Transition
    try {
      t = step()
    } catch (err) {
      void err
      this.stats.reducerErrors += 1
      return null
    }
    if (t.state === this.state && t.effects.length === 0) this.stats.inputsIgnored += 1
    else this.stats.inputsApplied += 1
    this.state = t.state
    if (this.onTransition) {
      try {
        this.onTransition(input, t)
      } catch (observerErr) {
        void observerErr
        this.stats.callbackErrors += 1
      }
    }
    return t
  }

  private compare(field: ShadowDiffField, legacy: string | number, shadow: string | number, source: string, out: ShadowDiffEvent[]): void {
    if (legacy === shadow) {
      this.openDiffs.delete(field)
      return
    }
    const signature = `${legacy}|${shadow}`
    if (this.openDiffs.get(field) === signature) {
      this.stats.suppressedDuplicates += 1
      return
    }
    this.openDiffs.set(field, signature)
    this.seq += 1
    const event: ShadowDiffEvent = Object.freeze({ type: 'shadow_diff', runId: this.runId, seq: this.seq, field, legacy, shadow, source })
    this.stats.diffs += 1
    this.ring.push(event)
    if (this.ring.length > this.maxDiffs) this.ring.splice(0, this.ring.length - this.maxDiffs)
    out.push(event)
    if (!this.onDiff) return
    try {
      this.onDiff(event)
    } catch (callbackErr) {
      void callbackErr
      this.stats.callbackErrors += 1
    }
  }
}

export function createRunShadowComparator(opts: RunShadowComparatorOptions): RunShadowComparator {
  return new RunShadowComparator(opts)
}
