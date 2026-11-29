/**
 * W1-C: `SandboxRuntime` registry. New runtime = one file in this directory + one line below.
 */
import { createSandboxRuntimeRegistry } from '../spi.ts'
import { dockerSandboxRuntime } from './docker.ts'
import { processSandboxRuntime } from './process.ts'

export const SANDBOX_RUNTIMES = createSandboxRuntimeRegistry({
  docker: dockerSandboxRuntime,
  process: processSandboxRuntime,
})
