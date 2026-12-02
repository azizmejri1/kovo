/**
 * SPEEDUP-DYAD(d) parallel run startup + workload-scaled worker concurrency.
 *
 * Run startup used to be fully serialized: persona logins finished before the scan-start linked-repo
 * sync even began (the drive loop gates the threat model on auth), personas logged in one by one, and
 * linked repos synced one by one. This module owns the execution-side halves:
 *
 *  - `prefetchScanStartRepoSync` / `joinScanStartRepoSync`: start the scan-start repo sync as its own
 *    supervised run task WHILE persona auth runs, then let the threat model join that same promise
 *    instead of starting a second sync. Persona auth and repo sync share no state (auth touches
 *    persona sessions/custody; sync touches `/repos` + project specs), and the threat model — the
 *    only consumer of synced repos/pinned SHAs — still awaits the sync before discovery.
 *  - `scaleRunWorkerConcurrency`: persist the workload-scaled `run.workerConcurrency` once per scope
 *    revision so every reader (dispatch, AIMD ceiling, verification) sees ONE authoritative value.
 *
 * The bounded fan-out primitives live in the `core` layer (`run-safety-budgets.ts`) so `boundary`
 * (persona auth) and `remediation` (repo sync) callers can use them; they are re-exported here.
 */
import { defaultWorkerConcurrency } from '../../domain.ts'
import { registerRunDisposer } from '../run-disposers.ts'
import { resolveRunWorkerConcurrency } from '../run-safety-budgets.ts'
import { syncLinkedReposAtScanStart } from '../remediation/scan-start-repo-sync.ts'
import type { ScanStartRepoSyncOutcome } from '../remediation/scan-start-repo-sync.ts'
import type { Run, Store } from '../store.ts'
import { parseEnvPhaseBConcurrencyOverride } from './assignments/exec-dispatch.ts'

export {
  resolveRunWorkerConcurrency,
  resolveStartupConcurrency,
  runBoundedParallel,
  runKeyedExclusive,
  settledValuesOrThrow,
} from '../run-safety-budgets.ts'
export type { BoundedSettled, ResolvedRunWorkerConcurrency } from '../run-safety-budgets.ts'

type ScanStartStore = Parameters<typeof syncLinkedReposAtScanStart>[0]
type ScanStartRun = Parameters<typeof syncLinkedReposAtScanStart>[1]
/** Supervised spawner (`RunActor.spawn(...).promise`): resolves `undefined` when aborted, failed, or never started. */
export type SpawnRepoSyncTask = (fn: (signal: AbortSignal) => Promise<ScanStartRepoSyncOutcome>) => Promise<ScanStartRepoSyncOutcome | undefined>

const prefetchedRepoSyncsByRun = new Map<string, Promise<ScanStartRepoSyncOutcome | undefined>>()
registerRunDisposer('startup-parallel:scan-start-repo-sync', runId => { prefetchedRepoSyncsByRun.delete(runId) })

/** Start the scan-start linked-repo sync in the background (idempotent per run) so it overlaps persona auth. */
export function prefetchScanStartRepoSync(store: ScanStartStore, run: ScanStartRun, spawn: SpawnRepoSyncTask): void {
  if (prefetchedRepoSyncsByRun.has(run.id)) return
  prefetchedRepoSyncsByRun.set(run.id, spawn(signal => syncLinkedReposAtScanStart(store, run, { signal })))
}

/**
 * Join a prefetched scan-start sync (consuming it), or run it now with the caller's signal. A prefetch
 * that aborted/failed/never started settles `undefined` and is re-run here, so a paused-then-resumed
 * run never skips the sync.
 */
export async function joinScanStartRepoSync(
  store: ScanStartStore,
  run: ScanStartRun,
  signal: AbortSignal,
): Promise<ScanStartRepoSyncOutcome> {
  const prefetched = prefetchedRepoSyncsByRun.get(run.id)
  prefetchedRepoSyncsByRun.delete(run.id)
  const outcome = prefetched ? await prefetched : undefined
  return outcome ?? await syncLinkedReposAtScanStart(store, run, { signal })
}

/** Per-run memo: scope revision last resolved + the value this module persisted. */
const scaledWorkerConcurrencyByRun = new Map<string, { scopeRevision: number; persisted: number }>()
registerRunDisposer('startup-parallel:worker-concurrency', runId => { scaledWorkerConcurrencyByRun.delete(runId) })

export interface ScaleRunWorkerConcurrencyInput {
  approvedHosts: () => number
  mountedRepos: () => number
  /** `ExecutionOptions.workerConcurrencyOverride` (explicit always wins; nothing is persisted). */
  explicitOverride?: number
  env?: NodeJS.ProcessEnv
}

/**
 * Persist the workload-scaled worker concurrency on the run row (upward only) and emit
 * `run.worker_concurrency_scaled`. No-op when an explicit option/env override is active, when the
 * run carries an operator-chosen non-default concurrency, or when the scope revision was already
 * resolved. Small 1–3 host runs resolve to the historical default and are never rewritten.
 */
export function scaleRunWorkerConcurrency(
  storage: Pick<Store, 'updateRun' | 'event'>,
  run: Run,
  input: ScaleRunWorkerConcurrencyInput,
): Run {
  const memo = scaledWorkerConcurrencyByRun.get(run.id)
  if (memo?.scopeRevision === run.scopeRevision) return run
  const ownsValue = run.workerConcurrency === defaultWorkerConcurrency || run.workerConcurrency === memo?.persisted
  const envOverride = parseEnvPhaseBConcurrencyOverride(input.env ?? process.env)
  if (!ownsValue || input.explicitOverride !== undefined || envOverride !== undefined) {
    scaledWorkerConcurrencyByRun.set(run.id, { scopeRevision: run.scopeRevision, persisted: memo?.persisted ?? -1 })
    return run
  }
  const resolved = resolveRunWorkerConcurrency({
    approvedHosts: input.approvedHosts(),
    mountedRepos: input.mountedRepos(),
    budgetUsd: run.budgetUsd,
    env: {},
  })
  const next = Math.max(run.workerConcurrency, resolved.concurrency)
  scaledWorkerConcurrencyByRun.set(run.id, { scopeRevision: run.scopeRevision, persisted: next })
  if (next === run.workerConcurrency) return run
  storage.updateRun(run.id, { workerConcurrency: next })
  storage.event(run.id, 'run.worker_concurrency_scaled', `Worker concurrency scaled ${run.workerConcurrency} → ${next} for run workload.`, {
    previous: run.workerConcurrency,
    workerConcurrency: next,
    scaled: resolved.scaled,
    source: resolved.source,
    hardMax: resolved.hardMax,
  })
  // Patch the caller's hydrated row (lease-derived fields) rather than returning the raw update row.
  return { ...run, workerConcurrency: next }
}
