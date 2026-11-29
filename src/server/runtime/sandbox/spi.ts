/**
 * W1-C: `SandboxRuntime` SPI — the explicit contract every sandbox backend conforms to.
 *
 * Two runtime kinds exist today:
 *   - `docker`  — `--network none` worker containers (`LinuxWorkerBackend`): agent worker sessions,
 *                 one-shot jobs, static-AST verification, warm pools. Replay-only backends (e.g. the
 *                 benchmark `local-jq` backend) satisfy `WorkerBackend` structurally but advertise no
 *                 `session` capability, so callers can fail fast instead of producing an inert run.
 *   - `process` — pooled disposable `child_process.fork` isolates (`UntrustedComputePool`,
 *                 `isolation: 'process'`) for untrusted parsing that may hit native code.
 *
 * Adding a runtime = one file under `runtimes/` + one registry line in `runtimes/index.ts`.
 * This module is type-first: its only value export is the registry builder.
 */
import type { UntrustedTaskKind, UntrustedTaskOptions } from './untrusted-compute-pool.ts'
import type {
  AstVerifyRequest,
  AstVerifyResult,
  WorkerBackend,
  WorkerJob,
  WorkerResult,
  WorkerSession,
  WorkerSessionOptions,
} from './worker-backend.ts'

export type SandboxRuntimeKind = 'docker' | 'process'

export type SandboxIsolation = 'container' | 'os_process'

export type SandboxCapability =
  /** Long-lived interactive worker session (`openSession`): required by `Execution` specialist workers. */
  | 'session'
  /** One-shot isolated job (`run`). */
  | 'exec'
  /** Host-orchestrated static AST verification. */
  | 'static_ast'
  /** Per-run warm container pool sizing / eviction. */
  | 'warm_pool'
  /** Bounded untrusted parse/compute tasks. */
  | 'untrusted_compute'

export interface SandboxAvailability {
  readonly available: boolean
  /** Actionable diagnostic when unavailable (never contains secrets). */
  readonly reason: string | null
}

/** Static, side-effect-free description of a runtime kind. */
export interface SandboxRuntimeDescriptor<K extends SandboxRuntimeKind = SandboxRuntimeKind> {
  readonly kind: K
  readonly isolation: SandboxIsolation
  /** Maximum capability set this kind can offer (a concrete instance may offer fewer). */
  readonly capabilities: readonly SandboxCapability[]
  readonly description: string
}

interface SandboxRuntimeLifecycle<K extends SandboxRuntimeKind> {
  readonly kind: K
  readonly isolation: SandboxIsolation
  /** Capabilities THIS instance actually offers. */
  readonly capabilities: ReadonlySet<SandboxCapability>
  /** Cheap, synchronous capability/availability probe (no container or process is started). */
  probe(): SandboxAvailability
  /** Release pooled containers/processes owned by this runtime. Idempotent. */
  dispose(): Promise<void>
}

export interface DockerSandboxRuntime extends SandboxRuntimeLifecycle<'docker'> {
  readonly backend: WorkerBackend
  openSession(assignmentId: string, signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession>
  exec(job: WorkerJob, signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerResult>
  verifyStaticAst(assignmentId: string, req: AstVerifyRequest, signal: AbortSignal, options?: WorkerSessionOptions): Promise<AstVerifyResult>
}

export interface ProcessSandboxRuntime extends SandboxRuntimeLifecycle<'process'> {
  runTask<TResult = unknown>(kind: UntrustedTaskKind, payload: unknown, options?: UntrustedTaskOptions): Promise<TResult>
}

export type SandboxRuntime = DockerSandboxRuntime | ProcessSandboxRuntime

export interface DockerSandboxDeps {
  readonly backend: WorkerBackend
}

export interface ProcessSandboxDeps {
  /** Injected process-isolated pool (defaults to the shared process pool). */
  readonly pool?: {
    readonly isolation: 'thread' | 'process'
    run<TResult = unknown>(kind: string, payload: unknown, options?: UntrustedTaskOptions): Promise<TResult>
    stats(): { closed: boolean }
    close(): Promise<void>
  }
}

export interface SandboxRuntimeDepsByKind {
  docker: DockerSandboxDeps
  process: ProcessSandboxDeps
}

export interface SandboxRuntimeByKind {
  docker: DockerSandboxRuntime
  process: ProcessSandboxRuntime
}

/** A registrable runtime: its descriptor plus a factory for live instances. */
export interface SandboxRuntimeFactory<K extends SandboxRuntimeKind = SandboxRuntimeKind> extends SandboxRuntimeDescriptor<K> {
  create(deps: SandboxRuntimeDepsByKind[K]): SandboxRuntimeByKind[K]
}

export type SandboxRuntimeFactories = { readonly [K in SandboxRuntimeKind]: SandboxRuntimeFactory<K> }

export interface SandboxRuntimeRegistry {
  readonly kinds: readonly SandboxRuntimeKind[]
  get<K extends SandboxRuntimeKind>(kind: K): SandboxRuntimeFactory<K>
  describe(): readonly SandboxRuntimeDescriptor[]
}

/**
 * Build the frozen runtime registry. Fails closed on a factory registered under the wrong key, an
 * empty capability set, or an unknown kind lookup (no silent fallback to another runtime).
 */
export function createSandboxRuntimeRegistry(factories: SandboxRuntimeFactories): SandboxRuntimeRegistry {
  const kinds = Object.freeze(Object.keys(factories) as SandboxRuntimeKind[])
  for (const kind of kinds) {
    const factory = factories[kind]
    if (factory.kind !== kind) throw new Error(`sandbox runtime registered as '${kind}' declares kind '${factory.kind}'`)
    if (factory.capabilities.length === 0) throw new Error(`sandbox runtime '${kind}' declares no capabilities`)
  }
  const frozen = Object.freeze({ ...factories })
  return Object.freeze({
    kinds,
    get<K extends SandboxRuntimeKind>(kind: K): SandboxRuntimeFactory<K> {
      if (!Object.prototype.hasOwnProperty.call(frozen, kind)) throw new Error(`unknown sandbox runtime kind '${String(kind)}'`)
      return frozen[kind] as SandboxRuntimeFactory<K>
    },
    describe(): readonly SandboxRuntimeDescriptor[] {
      return kinds.map(kind => {
        const { isolation, capabilities, description } = frozen[kind]
        return Object.freeze({ kind, isolation, capabilities, description })
      })
    },
  })
}
