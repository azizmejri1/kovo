/**
 * Council 15 Phase 2A composition-root port: the ONE per-run service graph.
 *
 * `app/compose/compose-run.ts:composeRun` is the only producer of a `RunGraph`; it constructs every run-scoped
 * service exactly once (credential provenance, canary registry, origin breaker, frontier store, finding sink,
 * exchange recorder, persona object ledger, run scope, seam trace). `orchestration/run-session.ts:openRunSession` consumes it for BOTH
 * `agentic` and `--no-llm` runs. `core` cannot name `Store` / `RequestBroker`, so the concrete service types are
 * bound through the `RunGraphBindings` type map (the engine's `LiveRunGraph`).
 *
 * Invariant (locked by `tests/run-graph-composition-root.test.ts` and `check-architecture-ratchets` G3): `RunGraph`
 * has ZERO optional `?` members — a missing service fails at composition time, never as a silent `?? new X()`.
 */
import type { RunScope as NativeRunScope } from '../fx/run-scope.ts'

/** C22 LLM runtime seam edges (profile resolution, wire compat, prompt budget, compactor, tool-result bytes). */
const C22_LLM_SEAM_COUNTERS = [
  'llm.runtime_profile.resolved',
  'llm.wire_compat.cache_policy_applied',
  'llm.turn.context_rows',
  'swarm.prompt_budget.allocated',
  'swarm.compactor.turns_metered',
  'swarm.compactor.folded',
  'swarm.compactor.overflow_recovered',
  'swarm.compactor.amnesia_rereads',
  'llm.tool_result.bytes_recorded',
] as const

/** Structured seam-edge counters (blueprint §5 E7–E9) recorded on `RunGraph.trace`. */
const SEAM_COUNTERS = [
  'seam.compose.run',
  'seam.session.personas',
  'seam.frontier.persisted',
  'seam.canary.detached',
  'seam.credprov.instances',
  'seam.breaker.observed',
  'seam.session.closed',
  'seam.scope.registered',
  'seam.scope.disposed',
  'swarm.exchange.host_id_passthrough',
  'swarm.turn.assistant_text_preserved',
  'swarm.working_set.turns_guarded',
  'swarm.repl.scripts_executed',
  'swarm.repl.broker_exchanges_recorded',
  'swarm.verify_finding.witness_replays_executed',
  'swarm.verify_finding.host_premises_attested',
  'swarm.verify_finding.kernel_evaluations',
  'swarm.knowledge_index.built',
  'swarm.matrix_parallel.completed',
  'swarm.workers.async_spawned',
  'swarm.durable_transcript.turns_written',
  'swarm.sibling_sweep.spawned',
  // C19 W1 review-lead escrow seam edges (C19-E1..E7).
  'seam.lead.tapped',
  'seam.lead.flushed',
  'seam.lead.evaluated',
  'seam.lead.admitted',
  'seam.lead.persisted',
  'seam.lead.refuted',
  'seam.lead.confirmed_observed',
  ...C22_LLM_SEAM_COUNTERS,
] as const
export type SeamCounter = (typeof SEAM_COUNTERS)[number]
const SEAM_COUNTER_SET: ReadonlySet<string> = new Set(SEAM_COUNTERS)
export const isSeamCounter = (name: string): name is SeamCounter => SEAM_COUNTER_SET.has(name)
type SeamTraceSnapshot = Readonly<Record<SeamCounter, number>>

export interface SeamTrace {
  count(counter: SeamCounter, by?: number): void
  get(counter: SeamCounter): number
  snapshot(): SeamTraceSnapshot
}

/** Fresh zeroed counter set (one per composed run). */
export function createSeamTrace(): SeamTrace {
  const counts = new Map<SeamCounter, number>(SEAM_COUNTERS.map(c => [c, 0]))
  return {
    count(counter, by = 1) {
      if (Number.isFinite(by) && by > 0)
        counts.set(counter, (counts.get(counter) ?? 0) + Math.floor(by))
    },
    get: counter => counts.get(counter) ?? 0,
    snapshot: () => Object.freeze(Object.fromEntries(counts)) as SeamTraceSnapshot,
  }
}

export interface RunScopeDrainReport {
  readonly registered: number
  readonly disposed: number
  readonly errors: readonly string[]
}

/** Run-owned LIFO teardown (`RunGraph.scope`): a child of the run's native scope, drained by `RunSession.close`. */
export interface RunScope {
  readonly signal: AbortSignal
  /** Native scope for `use` / `acquire` adopters (the `repo_bash` pool, the browser seam). */
  readonly native: NativeRunScope
  defer(name: string, cleanup: () => void | Promise<void>): void
  drainAndDispose(): Promise<RunScopeDrainReport>
}

/**
 * Wrap a native scope as the run's `RunScope` port. Every `defer` and every disposed cleanup is counted on `trace`
 * (`seam.scope.registered` / `seam.scope.disposed`); a failing cleanup never skips later ones.
 */
export function createRunScopePort(native: NativeRunScope, trace: SeamTrace): RunScope {
  let registered = 0
  let disposed = 0
  const errors: string[] = []
  let drained: Promise<RunScopeDrainReport> | null = null
  return {
    get signal() {
      return native.signal
    },
    native,
    defer(name, cleanup) {
      native.defer(async () => {
        try {
          await cleanup()
        } catch (err) {
          errors.push(`${name}: ${err instanceof Error ? err.message : String(err)}`.slice(0, 400))
        } finally {
          disposed += 1
          trace.count('seam.scope.disposed')
        }
      })
      registered += 1
      trace.count('seam.scope.registered')
    },
    drainAndDispose() {
      drained ??= native.dispose().then(
        () => ({ registered, disposed, errors: [...errors] }),
        (err: unknown) => ({
          registered,
          disposed,
          errors: [...errors, err instanceof Error ? err.message : String(err)],
        }),
      )
      return drained
    },
  }
}

/** Concrete service types a layer binds into `RunGraph` (the engine binds `LiveRunGraphBindings`). */
interface RunGraphBindings {
  readonly config: unknown
  readonly storage: unknown
  readonly broker: unknown
  readonly personaAuth: unknown
  readonly canaryBroker: unknown
  readonly backend: unknown
  readonly profiles: unknown
  readonly run: unknown
  readonly assignment: unknown
  readonly quarantine: unknown
  readonly coverageRecorder: unknown
  readonly canaryRegistry: unknown
  readonly credentialProvenance: unknown
  readonly originBudgetBreaker: unknown
  readonly personaLedger: unknown
  readonly frontierStore: unknown
  readonly findingSink: unknown
  readonly exchangeRecorder: unknown
  readonly tenantCustodyLease: unknown
}

/** The frozen, zero-optional per-run service graph built once by `composeRun`. */
export interface RunGraph<T extends RunGraphBindings> {
  readonly runId: string
  readonly config: T['config']
  readonly storage: T['storage']
  readonly broker: T['broker']
  readonly personaAuth: T['personaAuth']
  readonly canaryBroker: T['canaryBroker']
  readonly backend: T['backend']
  readonly profiles: T['profiles']
  readonly signal: AbortSignal
  readonly permitted: (run: T['run'], origin: string) => boolean
  readonly claimLiveAssignment: (assignment: T['assignment']) => (() => void) | null
  readonly priorQuarantine: (run: T['run']) => readonly T['quarantine'][]
  readonly recordCoverage: T['coverageRecorder']
  readonly canaryRegistry: T['canaryRegistry']
  readonly credentialProvenance: T['credentialProvenance']
  readonly originBudgetBreaker: T['originBudgetBreaker']
  readonly personaLedger: T['personaLedger']
  readonly frontierStore: T['frontierStore']
  readonly findingSink: T['findingSink']
  readonly exchangeRecorder: T['exchangeRecorder']
  /** C20: the run's ONE per-tenant custody lease, held by every proof pass's `seed -> probe -> anon` window. */
  readonly tenantCustodyLease: T['tenantCustodyLease']
  readonly scope: RunScope
  readonly trace: SeamTrace
}
