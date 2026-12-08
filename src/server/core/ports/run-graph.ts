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
import type { NamedSecret } from '../redact/redact-types.ts'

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

/** C29 + C30 swarm scheduler, unit coalescing, Code Auditor mission and blueprint-gate seam edges. */
const C29_C30_SWARM_SEAM_COUNTERS = [
  'swarm.scheduler.lane_admitted',
  'swarm.scheduler.lane_admitted.leads',
  'swarm.scheduler.lane_admitted.surface',
  'swarm.worker.lease_yielded',
  'swarm.unit_coalesce.autorize_groups_created',
  'swarm.code_auditor.missions_planned',
  'swarm.code_auditor.mission_started',
  'swarm.code_auditor.variant_minted',
  'swarm.code_auditor.variant_truncated',
  'swarm.code_auditor.callchain_truncated',
  'swarm.code_auditor.blueprint_skeptic',
  'swarm.blueprint_gate.evaluated',
  'swarm.blueprint_gate.refuted_patterns_recorded',
] as const
/**
 * C32: same-tenant `LiveRoleDenialLedger` counters (pair recorded / ceiling truncation), the dynamic RBAC premise kernel
 * evaluation (`--no-llm` Plane-1 + agentic `verify_finding`), and CAM guard anchor host verification.
 */
const C32_RBAC_SEAM_COUNTERS = [
  'rbac.live_denial_ledger.pairs_recorded',
  'rbac.live_denial_ledger.truncated',
  'kernel.intra_tenant_rbac.dynamic_premise_evaluated',
  'rbac.cam_guard_anchor.host_verified',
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
  'autorize.handoff.tier0_units_scheduled',
  'autorize.repl.template_replays',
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
  'seam.lead.settled',
  'seam.lead.event_dropped',
  'finding.cvss_v31.calibrated',
  ...C22_LLM_SEAM_COUNTERS,
  ...C29_C30_SWARM_SEAM_COUNTERS,
  ...C32_RBAC_SEAM_COUNTERS,
] as const
export type SeamCounter = (typeof SEAM_COUNTERS)[number]
const SEAM_COUNTER_SET: ReadonlySet<string> = new Set(SEAM_COUNTERS)
export const isSeamCounter = (name: string): name is SeamCounter => SEAM_COUNTER_SET.has(name)
type SeamTraceSnapshot = Readonly<Record<SeamCounter, number>>

/**
 * Record a string-typed seam counter (verify / kernel callbacks name counters as `string`) on the run trace. Only a
 * registered `SEAM_COUNTERS` name lands; an unregistered one returns `false` so the caller's event stream stays the record.
 */
export function countSeamCounter(
  trace: Pick<SeamTrace, 'count'>,
  counter: string,
  by = 1,
): boolean {
  if (!isSeamCounter(counter)) return false
  trace.count(counter, by)
  return true
}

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

/** C24 W0-A wire transport family of a captured exchange (`jsonrpc` / `ws` fold into `rest`). */
export type CapturedWireTransport = 'rest' | 'trpc' | 'graphql' | 'next-action' | 'form'

/**
 * Plane-1 scrub contract: body / query field keys whose VALUES the vault (and the Plane-2 catalog) always redact.
 * Every other field keeps its verbatim value and JSON type.
 */
export const CAPTURED_WIRE_SECRET_FIELD_KEY_RE =
  /(?:password|passwd|secret|token|apikey|api_key|cookie|authorization|bearer|jwt|private_key|signing_key|hmac|salt|csrf|xsrf|credential|signature)/i

/** One verified HTTP exchange as the host saw it (input to the Plane-1 vault; raw, never persisted as-is). */
export interface CapturedWireInput {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly responseStatus: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly personaLabel?: string
  /** Host `broker_exchanges.id` when the exchange was recorded by the broker. */
  readonly hostExchangeId?: string
  readonly secrets?: readonly NamedSecret[]
}

/**
 * Plane-1 host-only lossless capture: concrete path/query, every non-credential request header (tenant-context and
 * protocol headers verbatim), verbatim bodies (only secret-keyed fields / registered secrets scrubbed). Credential
 * headers (`cookie`, `authorization`, `proxy-authorization`, `x-api-key`, CSRF values) are never retained; the CSRF
 * header NAME is kept in `csrfHeaderName` so a replay can re-mint it from the persona's own session.
 */
export interface CapturedWireFrame {
  readonly captureId: string
  readonly persona: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly pathTemplate: string
  readonly pathTruncated: boolean
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly csrfHeaderName: string | null
  readonly rawRequestBody: string | null
  readonly requestBodyTruncated: boolean
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseMediaType: string
  readonly rawResponseBody: string | null
  readonly responseBodyTruncated: boolean
  readonly hostExchangeId: string | null
  readonly transport: CapturedWireTransport
  readonly operationKey: string
  readonly isMutation: boolean
  /** Concrete non-secret entity ids seen in the path, request body, and (JSON or Flight) response body. */
  readonly entityIds: readonly string[]
  readonly capturedAtMs: number
}

export interface CapturedWireFilter {
  readonly origin?: string
  readonly persona?: string
  readonly method?: string
  readonly transport?: CapturedWireTransport
  readonly operationKey?: string
  readonly pathTemplate?: string
  readonly limit?: number
}

/** `M -> R` causal link: a successful readback `R` observed after mutation `M` (shared entity id or route family). */
export interface CausalReadbackLink {
  readonly mutationId: string
  readonly readbackId: string
  readonly via: 'entity_id' | 'route_family'
  readonly sharedEntityIds: readonly string[]
}

export interface CapturedWireVaultCounters {
  readonly 'autorize.vault.bound': number
  readonly 'autorize.harvest.wire_frames_captured': number
  readonly 'autorize.vault.frames_retained': number
  readonly 'autorize.vault.frames_evicted': number
  readonly 'autorize.vault.frames_rejected': number
  readonly 'autorize.vault.causal_links': number
  readonly 'autorize.vault.bytes_retained': number
}

/** Structural port of the run's Plane-1 `CapturedWireVault` (engine implementation; `core` names no engine type). */
export interface CapturedWireVaultPort {
  readonly boundRunId: string | null
  record(input: CapturedWireInput): CapturedWireFrame | null
  onRecord(listener: (frame: CapturedWireFrame) => void): () => void
  getById(captureId: string): CapturedWireFrame | undefined
  listReplayable(filter?: CapturedWireFilter): readonly CapturedWireFrame[]
  listTemplates(filter?: CapturedWireFilter): readonly CapturedWireFrame[]
  causalReadbacks(captureId: string): readonly CausalReadbackLink[]
  snapshotCounters(): CapturedWireVaultCounters
}

/** Concrete service types a layer binds into `RunGraph` (the engine binds `LiveRunGraphBindings`). */
interface RunGraphBindings {
  readonly config: unknown
  readonly storage: unknown
  readonly broker: unknown
  readonly browser: unknown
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
  readonly browser: T['browser']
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
  /** C24 W0-A: the run's ONE Plane-1 lossless wire capture store (shared by browser, broker, and replay lanes). */
  readonly capturedWireVault: CapturedWireVaultPort
  readonly scope: RunScope
  readonly trace: SeamTrace
}
