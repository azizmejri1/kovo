/**
 * W1-C: `process` `SandboxRuntime` — pooled disposable `child_process.fork` isolates
 * (`UntrustedComputePool`, `isolation: 'process'`) for untrusted parsing that may reach native
 * parsers, so a native crash/OOM never takes down the Kovo host.
 */
import type { ProcessSandboxDeps, ProcessSandboxRuntime, SandboxCapability, SandboxRuntimeFactory } from '../spi.ts'
import type { UntrustedTaskKind, UntrustedTaskOptions } from '../untrusted-compute-pool.ts'
import { closeSharedUntrustedProcessPool, getSharedUntrustedProcessPool } from '../untrusted-compute-pool.ts'

const PROCESS_CAPABILITIES: readonly SandboxCapability[] = Object.freeze(['untrusted_compute'])

export const processSandboxRuntime: SandboxRuntimeFactory<'process'> = Object.freeze({
  kind: 'process',
  isolation: 'os_process',
  capabilities: PROCESS_CAPABILITIES,
  description: 'Pooled disposable child-process isolates for untrusted parsing (native-crash isolation).',
  create(deps: ProcessSandboxDeps = {}): ProcessSandboxRuntime {
    if (deps.pool && deps.pool.isolation !== 'process') {
      throw new Error(`process sandbox runtime requires a process-isolated pool (got '${deps.pool.isolation}')`)
    }
    const injected = deps.pool
    const pool = () => injected ?? getSharedUntrustedProcessPool()
    return Object.freeze({
      kind: 'process' as const,
      isolation: 'os_process' as const,
      capabilities: new Set<SandboxCapability>(PROCESS_CAPABILITIES),
      probe() {
        if (injected && injected.stats().closed) return { available: false, reason: 'process sandbox pool is closed' }
        return { available: true, reason: null }
      },
      runTask<TResult = unknown>(kind: UntrustedTaskKind, payload: unknown, options?: UntrustedTaskOptions): Promise<TResult> {
        return pool().run<TResult>(kind, payload, options)
      },
      async dispose() {
        if (injected) await injected.close()
        else await closeSharedUntrustedProcessPool()
      },
    })
  },
})
