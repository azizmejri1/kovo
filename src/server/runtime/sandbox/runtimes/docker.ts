/**
 * W1-C: `docker` `SandboxRuntime` — adapts a `WorkerBackend` (normally `LinuxWorkerBackend`).
 *
 * Only a backend branded `sandboxKind: 'docker'` (the real `--network none` container backend)
 * advertises the `session` capability; any other structural `WorkerBackend` (e.g. the benchmark
 * replay-only `local-jq` backend) is treated as replay-only so callers fail fast rather than
 * running an inert agentic session. Type-only import of the backend keeps this adapter cycle-free.
 */
import type { DockerSandboxRuntime, SandboxCapability, SandboxRuntimeFactory } from '../spi.ts'
import type { WorkerBackend } from '../worker-backend.ts'

const DOCKER_CAPABILITIES: readonly SandboxCapability[] = Object.freeze(['session', 'exec', 'static_ast', 'warm_pool'])
const REPLAY_ONLY_CAPABILITIES: readonly SandboxCapability[] = Object.freeze(['static_ast'])

function isContainerBackend(backend: WorkerBackend): boolean {
  return (backend as { readonly sandboxKind?: unknown }).sandboxKind === 'docker'
}

export const dockerSandboxRuntime: SandboxRuntimeFactory<'docker'> = Object.freeze({
  kind: 'docker',
  isolation: 'container',
  capabilities: DOCKER_CAPABILITIES,
  description: '--network none worker containers: agent worker sessions, one-shot jobs, static AST verification, warm pools.',
  create({ backend }: { backend: WorkerBackend }): DockerSandboxRuntime {
    const containerBacked = isContainerBackend(backend)
    const capabilities = new Set<SandboxCapability>(containerBacked ? DOCKER_CAPABILITIES : REPLAY_ONLY_CAPABILITIES)
    let disposed = false
    return Object.freeze({
      kind: 'docker' as const,
      isolation: 'container' as const,
      backend,
      capabilities,
      probe() {
        if (disposed) return { available: false, reason: 'docker sandbox runtime was disposed' }
        if (!containerBacked) {
          return { available: false, reason: 'replay-only worker backend: agentic worker sessions need the Docker worker backend (--verifier docker)' }
        }
        return { available: true, reason: null }
      },
      openSession: (assignmentId: string, signal: AbortSignal, options?: Parameters<WorkerBackend['openSession']>[2]) =>
        backend.openSession(assignmentId, signal, options),
      exec: (job: Parameters<WorkerBackend['run']>[0], signal: AbortSignal, options?: Parameters<WorkerBackend['run']>[2]) =>
        backend.run(job, signal, options),
      verifyStaticAst: (assignmentId: string, req: Parameters<WorkerBackend['verifyStaticAst']>[1], signal: AbortSignal, options?: Parameters<WorkerBackend['verifyStaticAst']>[3]) =>
        backend.verifyStaticAst(assignmentId, req, signal, options),
      async dispose() {
        if (disposed) return
        disposed = true
        await backend.closeWarmPool?.()
      },
    })
  },
})
