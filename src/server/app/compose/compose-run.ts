/**
 * Council 15 C15-2A per-run composition root.
 *
 * `composeRun(deps, run)` builds the ONE frozen, zero-optional `RunGraph` for a run: a single
 * `CredentialProvenanceStore`, a single `RunCanaryRegistry` bound to `run.id` (never detached), a single
 * `HostTimeoutBreaker` (origin budget breaker), a single `PersonaObjectLedger`, the durable asset `FrontierStore`
 * descriptor, the run's ONE `FindingSink` slot + `ExchangeRecorder`, the run's ONE Plane-1 `CapturedWireVault`
 * (owned by the run's `WireTemplateCatalog`), a child `RunScope` of the run's native scope, and a fresh `SeamTrace`. Both `agentic` and `--no-llm` sessions (`orchestration/run-session.ts`) run over it; every
 * default (`?? new X()`) is resolved HERE, once, never at a call site.
 */
import type { PersonaAuthManager } from '../../boundary/auth/persona-auth.ts'
import type { ScopedBrowser } from '../../boundary/browser/scoped-browser.ts'
import type { RequestBroker } from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import { CredentialProvenanceStore } from '../../core/auth/credential-provenance.ts'
import { createRunScopePort, createSeamTrace } from '../../core/ports/run-graph.ts'
import { categoryToOwaspCoverageCategory } from '../../coverage-category.ts'
import { getRunCanaryRegistry } from '../../engine/entity-factory.ts'
import {
  HostTimeoutBreaker,
  type HostTimeoutBreakerOptions,
} from '../../engine/host-timeout-breaker.ts'
import {
  effectiveV9DurationMs,
  type LiveRunGraph,
  type RunFindingSinkSlot,
  type V9CoverageRecorder,
  type V9PriorQuarantine,
} from '../../engine/live-adapters.ts'
import type { V9TurnTimeoutOverrides } from '../../engine/live-turn-driver.ts'
import { PersonaObjectLedger } from '../../engine/persona-object-ledger.ts'
import { resolveRunCapturedWireVault } from '../../engine/run-world-state.ts'
import { liveRunScope } from '../../run-disposers.ts'
import type { ResolvedModelProfile } from '../../runtime/llm/model-settings.ts'
import type { WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import type { Assignment, Run, Store } from '../../store.ts'
import { recordWireExchange } from '../../verify/exchange-recorder.ts'
import { createFindingSink, type FindingSink } from '../../verify/finding-sink.ts'
import { createTenantCustodyLease } from '../../verify/inline/tenant-custody-lease.ts'

/** Composition-root inputs: app-lifetime collaborators + per-run policy hooks (defaults resolved by `composeRun`). */
export interface RunComposeDeps {
  readonly storage: Store
  readonly broker: RequestBroker
  readonly browser?: ScopedBrowser
  readonly personaAuth: PersonaAuthManager
  readonly canaryBroker: CanaryBroker
  readonly backend?: WorkerBackend
  readonly profiles: readonly ResolvedModelProfile[]
  readonly signal: AbortSignal
  readonly maxDurationMs: number
  readonly permitted: (run: Run, origin: string) => boolean
  readonly hostTimeouts?: HostTimeoutBreakerOptions
  readonly turnTimeouts?: V9TurnTimeoutOverrides
  readonly browserDiscovery?: boolean
  readonly claimLiveAssignment?: (assignment: Assignment) => (() => void) | null
  readonly priorQuarantine?: (run: Run) => readonly V9PriorQuarantine[]
  readonly recordCoverage?: V9CoverageRecorder
}

/** Host coverage sink: taxonomy category -> OWASP cell, scope-gated, written through the authoritative `upsertCoverageEntry`. */
function createCoverageRecorder(
  storage: Store,
  permitted: (run: Run, origin: string) => boolean,
): V9CoverageRecorder {
  return (run, assignmentId, entry) => {
    const category = categoryToOwaspCoverageCategory(entry.category)
    if (!category) return
    const fresh = storage.run(run.id)
    const key = entry.origin.toLowerCase()
    // Report rows join on the exact approved candidate origin, so canonicalize the engine's (lower-cased) origin.
    const origin =
      fresh.candidates.find(c => fresh.approved.includes(c.id) && c.origin.toLowerCase() === key)
        ?.origin ?? entry.origin
    if (!permitted(fresh, origin)) return
    storage.upsertCoverageEntry(fresh, assignmentId, {
      origin,
      category,
      status: entry.status,
      summary: entry.summary,
      ...(entry.linkedFindingId ? { linkedFindingId: entry.linkedFindingId } : {}),
      ...(entry.proofGapReason ? { proofGapReason: entry.proofGapReason } : {}),
      ...(entry.route ? { route: entry.route } : {}),
      ...(entry.exchangeIds?.length ? { exchangeIds: entry.exchangeIds } : {}),
    })
  }
}

/** The run's ONE finding sink: bound exactly once by `openRunSession`; a second bind fails fast. */
function createFindingSinkSlot(storage: Store, run: Run): RunFindingSinkSlot {
  let sink: FindingSink | null = null
  return {
    bind(deps) {
      if (sink)
        throw new Error(`RunGraph ${run.id}: FindingSink is already bound (one sink per run).`)
      sink = createFindingSink({ storage, run, ...deps })
      return sink
    },
    get bound() {
      return sink
    },
  }
}

/**
 * Build the run's frozen `RunGraph`. Fails fast on a blank run id or a run whose scope teardown already started
 * (never a detached `''` registry or an orphan scope).
 */
export function composeRun(deps: RunComposeDeps, run: Run): LiveRunGraph {
  const runId = run.id.trim()
  if (!runId)
    throw new Error('composeRun requires a run with a non-empty id (no detached run services).')
  const native = liveRunScope(runId, deps.signal)
  if (!native)
    throw new Error(
      `composeRun: run ${runId} is already tearing down; refusing to compose a detached RunGraph.`,
    )
  const trace = createSeamTrace()
  trace.count('seam.compose.run')
  const canaryRegistry = getRunCanaryRegistry(runId)
  if (canaryRegistry.runId !== runId) {
    trace.count('seam.canary.detached')
    throw new Error(`composeRun: canary registry for run ${runId} is detached.`)
  }
  const credentialProvenance = new CredentialProvenanceStore()
  trace.count('seam.credprov.instances')
  const { storage } = deps
  // Torn down with the run's catalog (`releaseV9RunWorldState` / the `v9-wire-template-catalog` run disposer).
  const capturedWireVault = resolveRunCapturedWireVault(runId)
  const graph: LiveRunGraph = {
    runId,
    config: Object.freeze({
      maxDurationMs: effectiveV9DurationMs(run, deps.maxDurationMs),
      turnTimeouts: deps.turnTimeouts ?? {},
      browserDiscovery: deps.browserDiscovery ?? true,
    }),
    storage,
    broker: deps.broker,
    browser: deps.browser ?? null,
    personaAuth: deps.personaAuth,
    canaryBroker: deps.canaryBroker,
    backend: deps.backend ?? null,
    profiles: deps.profiles,
    signal: deps.signal,
    permitted: deps.permitted,
    claimLiveAssignment: deps.claimLiveAssignment ?? (() => null),
    priorQuarantine: deps.priorQuarantine ?? (() => []),
    recordCoverage: deps.recordCoverage ?? createCoverageRecorder(storage, deps.permitted),
    canaryRegistry,
    credentialProvenance,
    originBudgetBreaker: new HostTimeoutBreaker(deps.hostTimeouts),
    personaLedger: new PersonaObjectLedger(),
    frontierStore: { db: storage.client, runId },
    findingSink: createFindingSinkSlot(storage, run),
    exchangeRecorder: { record: input => recordWireExchange(storage, { run, ...input }) },
    tenantCustodyLease: createTenantCustodyLease(),
    capturedWireVault,
    scope: createRunScopePort(native.child(), trace),
    trace,
  }
  return Object.freeze(graph)
}
