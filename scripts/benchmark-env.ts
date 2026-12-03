/**
 * Shared benchmark-run knobs for the product runners (`scripts/benchmark-realistic.ts`,
 * `scripts/benchmark-reason.ts`, `scripts/benchmark-multihop.ts`): in-run worker concurrency
 * defaults/ceiling and OOB canary port validation.
 *
 * The procedural engine environment (`createEngineEnv` / `discoverEndpoints`) that drove the
 * frozen `benchmark-probes` harness was deleted in Benchmarks v2 Phase 1a; every runner now
 * scores the real `Execution` orchestrator.
 */
import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'

/**
 * In-run worker concurrency (how many investigation assignments `Execution` may run at once) is
 * independent of benchmark *cell* concurrency (how many app/seed cells run in parallel). A cell
 * with one worker slot cannot use the steps the planner authored, so the agentic default is 6;
 * the deterministic (`--no-llm`) lane is sequential and stays at 1.
 */
export const DEFAULT_AGENTIC_WORKER_CONCURRENCY = 6
export const DEFAULT_NO_LLM_WORKER_CONCURRENCY = 1
/** Engine-side ceiling (`maxWorkerConcurrency` in src/domain.ts). */
export const MAX_RUN_WORKER_CONCURRENCY = 16

export function defaultWorkerConcurrency(noLlm: boolean): number {
  return noLlm ? DEFAULT_NO_LLM_WORKER_CONCURRENCY : DEFAULT_AGENTIC_WORKER_CONCURRENCY
}

/** Clamp a requested in-run worker concurrency to the engine ceiling; never returns < 1. */
export function resolveWorkerConcurrency(
  requested: number | null | undefined,
  opts: { noLlm?: boolean } = {},
): number {
  const fallback = defaultWorkerConcurrency(Boolean(opts.noLlm))
  if (typeof requested !== 'number' || !Number.isFinite(requested)) return fallback
  return Math.max(1, Math.min(MAX_RUN_WORKER_CONCURRENCY, Math.trunc(requested)))
}

/**
 * Validate the OOB port wiring shared by the graded harness and the app:
 * a running listener must expose exactly a port the app's egress allowlist was given.
 */
export function resolveOobCallbackPorts(
  canaryBroker: CanaryBroker,
  oobCallbackPorts: number[] | undefined,
): number[] {
  const listener = canaryBroker.listenerInfo()
  const listenerPort = listener.running ? listener.port : null
  const allowed = [...new Set(oobCallbackPorts ?? (listenerPort != null ? [listenerPort] : []))]
  for (const port of allowed) {
    if (!Number.isInteger(port) || port <= 0 || port > 65_535) {
      throw new Error(`oobCallbackPorts must be exact loopback ports (got ${port})`)
    }
  }
  if (listenerPort != null && !allowed.includes(listenerPort)) {
    throw new Error(
      `canary listener port ${listenerPort} is not in oobCallbackPorts [${allowed.join(', ')}]; `
      + 'the target app would block the callback',
    )
  }
  return allowed
}
