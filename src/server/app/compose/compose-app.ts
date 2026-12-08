/**
 * Council 15 C15-2A app-level composition root: the ONE place `Execution`'s long-lived services are constructed.
 *
 * `Execution` (orchestration) never `new`s its collaborators: it asks its `AppRuntime` to compose them
 * (`AppRuntime.composeExecutionServices`), which resolves every caller override exactly once here — the runtime-owned
 * `CanaryBroker`, the persona auth manager, the egress broker (wired to persona re-auth + isolated-session minting
 * when owned), the scoped browser pool, the sandbox worker backend and the shared lab runner — and reports which ones
 * this engine owns (so `Execution.stop()` closes only those).
 */
import { PersonaAuthManager } from '../../boundary/auth/persona-auth.ts'
import { ScopedBrowser } from '../../boundary/browser/scoped-browser.ts'
import type { RequestBroker } from '../../boundary/transport/broker.ts'
import { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import { getSharedLabRunner, type LabRunner } from '../../lab-runner.ts'
import { LinuxWorkerBackend, type WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import type { Store } from '../../store.ts'

/** Caller-injected collaborators (tests, CLI, harness); anything absent is composed here. */
export interface ExecutionServiceOverrides {
  readonly broker?: RequestBroker
  readonly browser?: ScopedBrowser
  readonly canaryBroker?: CanaryBroker
  readonly backend?: WorkerBackend
  readonly personaAuth?: PersonaAuthManager
  readonly labRunner?: LabRunner
}

export interface ExecutionServices {
  readonly canaryBroker: CanaryBroker
  readonly personaAuth: PersonaAuthManager
  readonly broker: RequestBroker
  readonly browser: ScopedBrowser
  /** True when the browser was composed here, so `Execution.stop()` must close its Chromium pool + loopback proxy. */
  readonly ownsBrowser: boolean
  readonly backend: WorkerBackend
  readonly labRunner: LabRunner
  readonly ownsLabRunner: boolean
}

/** The runtime surface the composer needs (the live `AppRuntime`). */
interface ExecutionServiceRuntime {
  readonly isDisposed: boolean
  hasCanaryBroker(): boolean
  readonly canaryBroker: CanaryBroker
  attachCanaryBroker(broker: CanaryBroker): void
}

/** Production broker factory (`execution.ts:createBroker`: network fixture / offline resolution / default egress). */
export type BrokerFactory = (options: {
  storage: Store
  canaryBroker: CanaryBroker
}) => RequestBroker

/** ONE canary broker per runtime: an injected broker is attached to a runtime without one; otherwise the runtime's own. */
function resolveCanaryBroker(
  storage: Store,
  runtime: ExecutionServiceRuntime,
  injected: CanaryBroker | undefined,
): CanaryBroker {
  if (injected) {
    if (!runtime.isDisposed && !runtime.hasCanaryBroker()) runtime.attachCanaryBroker(injected)
    return injected
  }
  if (!runtime.isDisposed && runtime.hasCanaryBroker()) return runtime.canaryBroker
  const composed = new CanaryBroker({ storage })
  if (!runtime.isDisposed) runtime.attachCanaryBroker(composed)
  return composed
}

/** An engine-owned broker re-authenticates personas (run-scoped first, unscoped fallback) and mints isolated sessions. */
function wireOwnedBroker(
  broker: RequestBroker,
  storage: Store,
  personaAuth: PersonaAuthManager,
): RequestBroker {
  // The broker's caller signal and observed pool generation bound every re-auth (abort + single-flight dedup).
  broker.setReauth(async (personaHandle, runId, _origin, options) => {
    const { signal, observedGeneration } = options ?? {}
    if (!runId)
      return personaAuth.requestReauth(personaHandle, observedGeneration, undefined, signal)
    if (personaAuth.sessions.has(personaHandle, runId))
      return personaAuth.requestReauth(personaHandle, observedGeneration, runId, signal)
    if (await personaAuth.requestReauth(personaHandle, observedGeneration, runId, signal))
      return true
    const probe = personaAuth.cloneSession(personaHandle)
    if (!probe) return false
    const isUnscoped = !probe.runId
    probe.dispose()
    // The observed generation belongs to the run-scoped entry: never dedup the unscoped fallback against it.
    return isUnscoped
      ? personaAuth.requestReauth(personaHandle, undefined, undefined, signal)
      : false
  })
  broker.setMintIsolatedSession(({ personaHandle, runId, origin }) =>
    personaAuth.mintIsolatedPersonaSession(personaHandle, runId, { storage, origin }),
  )
  return broker
}

/** Compose `Execution`'s long-lived services from `overrides` (each default resolved exactly once). */
export function composeExecutionServices(
  storage: Store,
  runtime: ExecutionServiceRuntime,
  overrides: ExecutionServiceOverrides,
  createBroker: BrokerFactory,
): ExecutionServices {
  const canaryBroker = resolveCanaryBroker(storage, runtime, overrides.canaryBroker)
  const personaAuth = overrides.personaAuth ?? new PersonaAuthManager()
  const broker =
    overrides.broker ??
    wireOwnedBroker(createBroker({ storage, canaryBroker }), storage, personaAuth)
  return {
    canaryBroker,
    personaAuth,
    broker,
    // `storage` activates second-order canary scanning inside the browser context too.
    browser: overrides.browser ?? new ScopedBrowser(broker, { storage }),
    ownsBrowser: !overrides.browser,
    backend:
      overrides.backend ??
      new LinuxWorkerBackend({
        workspace: { id: storage.workspace.id, directory: storage.directory },
      }),
    labRunner: overrides.labRunner ?? getSharedLabRunner(),
    ownsLabRunner: Boolean(overrides.labRunner),
  }
}
