/**
 * W3-A2 — `RunSupervisor`: per-run facade over the pure FSM.
 *
 * Owns one `RunScope`, the current `RunState`, the (driver-composed) reducer and an
 * `EffectInterpreter`, and coordinates an optional `FrontierPort` + `AssignmentPipeline`:
 *
 *  - `dispatch(input)` reduces one input and interprets its effects. Inputs produced while
 *    interpreting (assignment settlements from the pipeline, verdicts returned by the `verify` port)
 *    are queued and drained in order, so transitions are strictly serial and deterministic.
 *  - `submitProposals(proposals)` previews + commits them on the frontier, turns committed
 *    proposals into `dispatch` effects (`planAssignments`) and runs each through the pipeline.
 *  - `runToCompletion()` drives `recon -> ... -> completed`, optionally submitting per-phase work.
 *  - `kill_switch` / `cancel` reduce to a terminal state whose `dispose` effect disposes the scope.
 *
 * Shadow mode (`mode: 'shadow'`) is the legacy-observe cutover path: the state is owned by a
 * `RunShadowComparator` fed from legacy observations, effects are interpreted with observe-only
 * ports (no dispatch / verify / persist is ever executed), and `RunSupervisorRegistry` keeps one
 * shadow supervisor per live run for `Execution`.
 *
 * Instance-owned state only; there is no module-level mutable state.
 */
import { createEffectInterpreter, type EffectInterpreter, type EffectInterpreterDeps, type EffectPorts } from './effects/interpreter.ts'
import type { AssignmentPipeline } from './assignments/pipeline.ts'
import { createRunScope, type RunDrainReport, type RunScope } from './scope/run-scope.ts'
import type { FrontierPort, StepProposal } from './spi.ts'
import { composePhaseDrivers, isTerminalRunPhase, planAssignments, reduceRunState, RUN_PHASE_ORDER, type ReduceOptions } from './state/reduce.ts'
import {
  createRunShadowComparator,
  type LegacyActiveAssignment,
  type LegacyTerminalState,
  type LegacyVerdictObservation,
  type RunShadowComparator,
  type ShadowDiffEvent,
} from './state/shadow-diff.ts'
import { createInitialRunState } from './state/types.ts'
import type { AssignmentPlan, PhaseDriver, Reducer, RunInput, RunPhaseId, RunState, Transition, VerdictSummary } from './state/types.ts'

export type RunSupervisorMode = 'active' | 'shadow'

export interface RunSupervisorOptions {
  readonly runId: string
  readonly mode?: RunSupervisorMode
  /** Defaults to a fresh `createRunScope(runId)` owned by the supervisor. */
  readonly scope?: RunScope
  readonly initialState?: RunState
  readonly drivers?: readonly PhaseDriver[]
  readonly reduceOptions?: ReduceOptions
  /** Host ports. In shadow mode only `emit`, `onTimer` and `dispose` are ever used. */
  readonly ports?: EffectPorts
  readonly frontier?: FrontierPort
  readonly pipeline?: AssignmentPipeline
  readonly timers?: Pick<EffectInterpreterDeps, 'setTimer' | 'clearTimer'>
  readonly onEffectError?: EffectInterpreterDeps['onError']
  /** Shadow mode: structured `shadow_diff` sink. */
  readonly onDiff?: (event: ShadowDiffEvent) => void
}

export interface RunSupervisorStep {
  readonly input: RunInput
  readonly transition: Transition
}

export interface ProposalSubmission {
  readonly committed: readonly string[]
  readonly stale: boolean
  readonly steps: readonly RunSupervisorStep[]
}

/** Per-phase work hook for `runToCompletion`. */
export type PhaseWorkSource = (phase: RunPhaseId, state: RunState) => readonly StepProposal[] | Promise<readonly StepProposal[]>

function isVerdictSummary(value: unknown): value is VerdictSummary {
  if (!value || typeof value !== 'object') return false
  const v = value as Partial<VerdictSummary>
  return typeof v.candidateId === 'string' && typeof v.confirmed === 'boolean'
}

function planFromProposal(runId: string, p: StepProposal): AssignmentPlan {
  return {
    id: p.id,
    runId,
    kind: p.kind,
    target: p.target,
    priority: p.priority,
    ...(p.rootViolationKey !== undefined ? { rootViolationKey: p.rootViolationKey } : {}),
    metadata: { ...p.metadata, sourceId: p.sourceId },
  }
}

export class RunSupervisor {
  readonly runId: string
  readonly mode: RunSupervisorMode
  private readonly scope: RunScope
  private readonly reducer: Reducer
  private readonly interpreter: EffectInterpreter
  private readonly frontier: FrontierPort | undefined
  private readonly pipeline: AssignmentPipeline | undefined
  private readonly shadow: RunShadowComparator | undefined
  private state: RunState
  private readonly queue: RunInput[] = []
  private draining: Promise<void> | null = null
  private readonly steps: RunSupervisorStep[] = []

  constructor(opts: RunSupervisorOptions) {
    this.runId = opts.runId
    this.mode = opts.mode ?? 'active'
    this.scope = opts.scope ?? createRunScope(opts.runId)
    this.state = opts.initialState ?? createInitialRunState(opts.runId)
    const base: Reducer = (s, i) => reduceRunState(s, i, opts.reduceOptions)
    this.reducer = opts.drivers?.length ? composePhaseDrivers(opts.drivers, base) : base
    this.frontier = opts.frontier
    this.pipeline = this.mode === 'active' ? opts.pipeline : undefined
    const host = opts.ports ?? {}
    const ports: EffectPorts = this.mode === 'shadow'
      ? { ...(host.emit ? { emit: host.emit } : {}), ...(host.onTimer ? { onTimer: host.onTimer } : {}), ...(host.dispose ? { dispose: host.dispose } : {}) }
      : { ...host, dispatch: (plan, scope) => this.runAssignment(plan, scope, host), verify: (c, scope) => this.runVerify(c, scope, host) }
    this.interpreter = createEffectInterpreter({ scope: this.scope, ports, ...opts.timers, ...(opts.onEffectError ? { onError: opts.onEffectError } : {}) })
    this.shadow = this.mode === 'shadow'
      ? createRunShadowComparator({
        runId: opts.runId,
        initialState: this.state,
        reducer: this.reducer,
        ...(opts.onDiff ? { onDiff: opts.onDiff } : {}),
        onTransition: (_input, t) => { void this.interpreter.interpret(t.effects) },
      })
      : undefined
  }

  getState(): RunState { return this.shadow ? this.shadow.getState() : this.state }
  getScope(): RunScope { return this.scope }
  getShadow(): RunShadowComparator | undefined { return this.shadow }
  /** Every transition applied in active mode, in order. */
  getSteps(): readonly RunSupervisorStep[] { return Object.freeze([...this.steps]) }

  /** Active mode: reduce `input` (plus any inputs it causes) and interpret every effect, serially. */
  async dispatch(input: RunInput): Promise<Transition> {
    if (this.shadow) return this.shadow.apply(input) ?? { state: this.shadow.getState(), effects: [] }
    const before = this.steps.length
    this.queue.push(input)
    await this.drain()
    return this.steps[before]?.transition ?? { state: this.state, effects: [] }
  }

  /** Active mode: frontier preview -> optimistic commit -> `dispatch` effects through the pipeline. */
  async submitProposals(proposals: readonly StepProposal[]): Promise<ProposalSubmission> {
    if (this.shadow || !this.frontier || isTerminalRunPhase(this.state.phase)) return { committed: [], stale: false, steps: [] }
    const preview = this.frontier.preview(proposals)
    const result = this.frontier.commit(preview, preview.revision)
    if (result.stale || result.committed.length === 0) return { committed: result.committed, stale: result.stale, steps: [] }
    const committed = new Set(result.committed)
    const plans = preview.accepted.filter(p => committed.has(p.id)).map(p => planFromProposal(this.runId, p))
    const before = this.steps.length
    const t = planAssignments(this.state, plans)
    this.state = t.state
    await this.interpreter.interpret(t.effects)
    await this.drain()
    return { committed: result.committed, stale: false, steps: Object.freeze(this.steps.slice(before)) }
  }

  /** Active mode: drive the run phase by phase until it reaches a terminal phase. */
  async runToCompletion(work?: PhaseWorkSource): Promise<RunState> {
    if (this.state.status === 'waiting') await this.dispatch({ type: 'operator', command: { type: 'resume', reason: 'supervisor start' } })
    for (let guard = 0; guard <= RUN_PHASE_ORDER.length && !isTerminalRunPhase(this.state.phase); guard += 1) {
      const phase = this.state.phase
      const proposals = work ? await work(phase, this.state) : []
      if (proposals.length > 0) await this.submitProposals(proposals)
      if (isTerminalRunPhase(this.state.phase) || this.scope.signal.aborted) break
      await this.dispatch({ type: 'phase_complete', phase })
      if (this.state.phase === phase) break
    }
    return this.getState()
  }

  /** Shadow mode: mirror one legacy run snapshot. */
  observeLegacy(run: { readonly phase: string; readonly status: string }, active?: Iterable<LegacyActiveAssignment>, source = 'wake'): readonly ShadowDiffEvent[] {
    return this.shadow ? this.shadow.observe({ phase: run.phase, status: run.status, ...(active ? { active } : {}) }, source) : []
  }

  observeVerdict(v: LegacyVerdictObservation): void { this.shadow?.verdict(v) }
  observeTerminal(terminal: LegacyTerminalState, reason: string): void { this.shadow?.terminate(terminal, reason) }

  dispose(reason: string): Promise<RunDrainReport> {
    return this.scope.dispose(reason)
  }

  private async drain(): Promise<void> {
    if (this.draining) return this.draining
    this.draining = (async () => {
      for (let input = this.queue.shift(); input; input = this.queue.shift()) {
        const transition = this.reducer(this.state, input)
        this.state = transition.state
        this.steps.push(Object.freeze({ input, transition }))
        await this.interpreter.interpret(transition.effects)
      }
    })().finally(() => { this.draining = null })
    return this.draining
  }

  private async runAssignment(plan: AssignmentPlan, scope: RunScope, host: EffectPorts): Promise<unknown> {
    if (!this.pipeline) return host.dispatch?.(plan, scope)
    const result = await this.pipeline.execute(plan, scope)
    const outcome = result.status === 'settled'
      ? result.outcome
      : { assignmentId: plan.id, kind: plan.kind, status: result.reason === 'scope_disposed' ? 'cancelled' as const : 'failed' as const, error: result.reason }
    this.queue.push({ type: 'assignment_settled', assignmentId: plan.id, outcome })
    return result
  }

  private async runVerify(candidate: Parameters<NonNullable<EffectPorts['verify']>>[0], scope: RunScope, host: EffectPorts): Promise<unknown> {
    const verdict = await host.verify?.(candidate, scope)
    if (isVerdictSummary(verdict)) {
      if (verdict.confirmed && verdict.rootViolationKey) this.frontier?.closeRootViolationEdge?.(verdict.rootViolationKey, verdict.findingId ?? verdict.candidateId)
      this.queue.push({ type: 'verdict', verdict })
    }
    return verdict
  }
}

export function createRunSupervisor(opts: RunSupervisorOptions): RunSupervisor {
  return new RunSupervisor(opts)
}

export interface RunSupervisorRegistryOptions {
  readonly onDiff?: (event: ShadowDiffEvent) => void
  /** Upper bound on live shadow supervisors; the oldest is disposed past it (default 512). */
  readonly maxRuns?: number
}

const SHADOW_RUNS_DEFAULT = 512

/**
 * Instance-owned registry of shadow-mode supervisors keyed by run id (one per live legacy run).
 * Every method is observe-only and never throws into the legacy caller.
 */
export class RunSupervisorRegistry {
  private readonly runs = new Map<string, RunSupervisor>()
  private readonly onDiff: ((event: ShadowDiffEvent) => void) | undefined
  private readonly maxRuns: number
  private failures = 0

  constructor(opts: RunSupervisorRegistryOptions = {}) {
    this.onDiff = opts.onDiff
    this.maxRuns = Math.max(1, Math.floor(opts.maxRuns ?? SHADOW_RUNS_DEFAULT))
  }

  get size(): number { return this.runs.size }
  /** Count of shadow failures isolated from the legacy caller. */
  get failureCount(): number { return this.failures }
  get(runId: string): RunSupervisor | undefined { return this.runs.get(runId) }

  observe(run: { readonly id: string; readonly phase: string; readonly status: string }, active?: Iterable<LegacyActiveAssignment>): void {
    this.guard(() => { this.ensure(run.id).observeLegacy(run, active) })
  }

  verdict(runId: string, v: LegacyVerdictObservation): void {
    this.guard(() => { this.ensure(runId).observeVerdict(v) })
  }

  terminate(runId: string, terminal: LegacyTerminalState, reason: string): void {
    this.guard(() => { this.runs.get(runId)?.observeTerminal(terminal, reason) })
  }

  dispose(runId: string): void {
    const sup = this.runs.get(runId)
    if (!sup) return
    this.runs.delete(runId)
    sup.dispose('run disposed').catch(() => { this.failures += 1 })
  }

  private ensure(runId: string): RunSupervisor {
    const existing = this.runs.get(runId)
    if (existing) return existing
    if (this.runs.size >= this.maxRuns) {
      const oldest = this.runs.keys().next().value
      if (oldest !== undefined) this.dispose(oldest)
    }
    const sup = createRunSupervisor({ runId, mode: 'shadow', ...(this.onDiff ? { onDiff: this.onDiff } : {}) })
    this.runs.set(runId, sup)
    return sup
  }

  private guard(fn: () => void): void {
    try {
      fn()
    } catch (err) {
      void err
      this.failures += 1
    }
  }
}
