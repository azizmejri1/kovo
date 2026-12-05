/**
 * OOB drain registry port (storage -> orchestration inversion).
 *
 * The storage layer (`Store`, `storage/oob-relay.ts`) must abort in-flight OOB drain polls when a
 * run is stopped or deleted and must report whether a run is still finalizing, but the drain loop
 * and its per-run registry live in `orchestration/assignments/oob-drain.ts`. That module registers
 * itself here at load time, so storage reaches it without an upward import.
 *
 * The inert default is exact, not a fallback: drains and async finalizations can only exist after
 * `oob-drain.ts` has been loaded (which registers the real registry), so with nothing registered
 * there is provably nothing active to report or cancel.
 */

export interface OobDrainRegistryPort {
  /** True while a run has an active OOB drain poll or async finalization in flight. */
  isActive(runId: string): boolean
  /** Abort any in-flight OOB drain poll for `runId`. */
  cancel(runId: string): void
}

const INERT_REGISTRY: OobDrainRegistryPort = Object.freeze({
  isActive: () => false,
  cancel: () => {},
})

let registry: OobDrainRegistryPort = INERT_REGISTRY

/** Install the process-wide drain registry; returns an idempotent unregister handle. */
export function registerOobDrainRegistry(port: OobDrainRegistryPort): () => void {
  registry = port
  return () => {
    if (registry === port) registry = INERT_REGISTRY
  }
}

/** True while a run has an active OOB drain poll or async finalization in flight. */
export function isOobDrainActive(runId: string): boolean {
  return registry.isActive(runId)
}

/** Abort any in-flight OOB drain poll for `runId` (called when stopping/deleting a run). */
export function cancelOobDrainForRun(runId: string): void {
  registry.cancel(runId)
}

/**
 * Identify benign race errors raised when a run is deleted concurrently while async finalization
 * or OOB drain is completing. Genuine unexpected storage failures (e.g. disk I/O, corruption)
 * return `false` so they are never silently swallowed.
 */
export function isDeletedRunRaceError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false
  const err = error as { message?: unknown; code?: unknown; errstr?: unknown; cause?: unknown }
  const message = typeof err.message === 'string' ? err.message : ''
  const errstr = typeof err.errstr === 'string' ? err.errstr : ''
  const code = typeof err.code === 'string' ? err.code : ''
  if (/\brun not found\b/i.test(message)) return true
  if (/FOREIGN KEY constraint failed/i.test(message) || /FOREIGN KEY constraint failed/i.test(errstr)) return true
  if (code === 'SQLITE_CONSTRAINT_FOREIGNKEY') return true
  if (err.cause && err.cause !== error) return isDeletedRunRaceError(err.cause)
  return false
}
