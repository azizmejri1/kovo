/**
 * Run-scoped shared provider circuit (provider cooldown ledger) for live v9 turns.
 *
 * Every parallel multi-lens hunter, white-box planner, specialist, and asset investigator of ONE run
 * routes through the same `ProviderCircuitBreakerRouter` (configured with
 * `ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY`), so a `stall_timeout` / `rate_limited` /
 * repeated-5xx observed by one sibling cools that profile for all siblings immediately instead of each
 * one independently burning a 40-90s stall on it. Distinct runs never share health state.
 *
 * Lifecycle: entries are dropped by the `registerRunDisposer` hook when the run's state is cleaned up,
 * and the registry is bounded (`MAX_TRACKED_RUN_PROVIDER_CIRCUITS`, oldest evicted) as an OOM backstop.
 */
import { registerRunDisposer } from '../run-disposers.ts'
import { ProviderCircuitBreakerRouter, type ProviderCircuitBreakerOptions } from './provider-circuit-breaker.ts'

/** OOM backstop on concurrently tracked runs (normal teardown goes through the run disposer). */
export const MAX_TRACKED_RUN_PROVIDER_CIRCUITS = 256

const runProviderCircuits = new Map<string, ProviderCircuitBreakerRouter>()

/** Drop a run's shared provider circuit (idempotent). */
export function releaseRunProviderCircuit(runId: string): void {
  runProviderCircuits.delete(runId)
}

registerRunDisposer('engine.run-provider-circuit', releaseRunProviderCircuit)

/**
 * Get (or lazily create) the run's shared provider circuit. `options` only apply on creation (e.g. an
 * injected clock in tests); run-shared cooldown defaults are layered under them.
 */
export function runProviderCircuit(runId: string, options: ProviderCircuitBreakerOptions = {}): ProviderCircuitBreakerRouter {
  const existing = runProviderCircuits.get(runId)
  if (existing) return existing
  while (runProviderCircuits.size >= MAX_TRACKED_RUN_PROVIDER_CIRCUITS) {
    const oldest = runProviderCircuits.keys().next()
    if (oldest.done) break
    runProviderCircuits.delete(oldest.value)
  }
  const router = new ProviderCircuitBreakerRouter({ ...ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY, ...options })
  runProviderCircuits.set(runId, router)
  return router
}
