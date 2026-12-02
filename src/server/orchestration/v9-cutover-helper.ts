/**
 * Kill-v8 Stage 1 cutover: pure Option 7 v9 is the single authoritative live LLM engine.
 *
 * Every live (non-`--no-llm`) run is v9-owned unless the `KOVO_V9_ENGINE=0` legacy rollback is set:
 * `Execution` never calls v8 `driveInvestigation` (Tier-A lead seeding, Wave 1 invariant chains, the
 * chain planner, v8 specialist dispatch) on a v9-owned run, a server-restart resume of an
 * `investigation`-phase run re-enters v9 (Phase-0 is skipped via `phase0CompletedAt`), and a v9 run
 * that cannot start fails loudly instead of silently falling back to the v8 threat model.
 * The host side of v9 Report parity (OWASP coverage cells) lives here so `v9` never imports
 * `orchestration`.
 */
import { defaultWorkerConcurrency, maxWorkerConcurrency } from '../../domain.ts'
import { categoryToOwaspCoverageCategory } from '../coverage-category.ts'
import type { Run, Store } from '../store.ts'
import { parseEnvPhaseBConcurrencyOverride } from './assignments/exec-dispatch.ts'
import { scaleRunWorkerConcurrency, type ScaleRunWorkerConcurrencyInput } from './startup-parallel.ts'
import { buildV9LiveSeam, maybeRunV9Option7Engine, shouldUseV9Option7Engine, type V9CoverageRecorder, type V9LiveSeamHost } from '../v9/index.ts'

export { assertV9ModelConfigured } from '../v9/index.ts'

/** True when Option 7 v9 owns every live run of this `Execution` (`--no-llm` and `KOVO_V9_ENGINE=0` keep their own paths). */
export function v9OwnsLiveRuns(deterministicOnly: boolean): boolean {
  return !deterministicOnly && shouldUseV9Option7Engine()
}

/** Host coverage sink for v9: taxonomy category -> OWASP cell, scope-gated, written through the authoritative `upsertCoverageEntry`. */
export function createV9CoverageRecorder(storage: Store, permitted: (run: Run, origin: string) => boolean): V9CoverageRecorder {
  return (run, assignmentId, entry) => {
    const category = categoryToOwaspCoverageCategory(entry.category)
    if (!category) return
    const fresh = storage.run(run.id), key = entry.origin.toLowerCase()
    // Report rows join on the exact approved candidate origin, so canonicalize the engine's (lower-cased) origin.
    const origin = fresh.candidates.find(c => fresh.approved.includes(c.id) && c.origin.toLowerCase() === key)?.origin ?? entry.origin
    if (!permitted(fresh, origin)) return
    storage.upsertCoverageEntry(fresh, assignmentId, {
      origin, category, status: entry.status, summary: entry.summary,
      ...(entry.linkedFindingId ? { linkedFindingId: entry.linkedFindingId } : {}),
      ...(entry.proofGapReason ? { proofGapReason: entry.proofGapReason } : {}),
      ...(entry.route ? { route: entry.route } : {}),
      ...(entry.exchangeIds?.length ? { exchangeIds: entry.exchangeIds } : {}),
    })
  }
}

/**
 * v9 Crown-Jewel Asset Owner pool width, with the same precedence as the v8 Phase-B AIMD ceiling: explicit
 * `workerConcurrencyOverride` > `KOVO_PHASE_B_CONCURRENCY`/`KOVO_WORKER_CONCURRENCY` > a non-default (workload-scaled or
 * operator-chosen, >= 2) `run.workerConcurrency`. `undefined` keeps the engine's own default (the legacy single-slot `1`
 * starvation guard and default runs are unchanged); the engine clamps whatever it receives to its own hard cap.
 */
export function resolveV9AssetConcurrency(run: Pick<Run, 'workerConcurrency'>, explicitOverride?: number, env: NodeJS.ProcessEnv = process.env): number | undefined {
  if (explicitOverride !== undefined) return Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(explicitOverride)))
  const fromEnv = parseEnvPhaseBConcurrencyOverride(env)
  if (fromEnv !== undefined) return fromEnv
  return run.workerConcurrency >= 2 && run.workerConcurrency !== defaultWorkerConcurrency ? Math.min(maxWorkerConcurrency, Math.floor(run.workerConcurrency)) : undefined
}

/**
 * Run the live v9 engine for one (Phase-0-prepared) run; a seam that does not start is a hard failure, never a v8 fallback.
 * `concurrency` routes the v9 run through the SAME authoritative `scaleRunWorkerConcurrency` primitive v8 used (persisted
 * `run.workerConcurrency` + one `run.worker_concurrency_scaled` event per scope revision) and sizes the v9 asset pool from it.
 */
export async function runV9Cutover(host: V9LiveSeamHost, preparedRun: Run, concurrency?: ScaleRunWorkerConcurrencyInput): Promise<void> {
  const run = concurrency ? scaleRunWorkerConcurrency(host.storage, preparedRun, concurrency) : preparedRun
  const seamHost: V9LiveSeamHost = host.recordCoverage ? host : { ...host, recordCoverage: createV9CoverageRecorder(host.storage, host.permitted) }
  const assetConcurrency = resolveV9AssetConcurrency(run, concurrency?.explicitOverride, concurrency?.env)
  const seam = buildV9LiveSeam(seamHost, run)
  const started = maybeRunV9Option7Engine(assetConcurrency !== undefined ? { ...seam, assetConcurrency } : seam, run)
  if (started === null) throw new Error('Option 7 v9 engine did not start for a v9-owned run; refusing the legacy v8 fallback.')
  await started
}

/**
 * After a v9 task ends un-aborted, the run must have left `running` (finalize closes it). If it did not, close it
 * explicitly as `failed` so the tick loop never re-enters v9 for a run whose engine already finished.
 */
export function closeUnsettledV9Run(storage: Store, runId: string, aborted: boolean): void {
  if (aborted) return
  try {
    storage.transaction(() => {
      const current = storage.run(runId)
      if (current.status !== 'running' || current.phase !== 'investigation') return
      storage.event(runId, 'v9.option7.unsettled', 'Option 7 v9 engine ended without closing the run; failing it instead of re-entering the engine.', { phase: current.phase })
      storage.setStatus(current, 'failed')
      storage.writeReport(storage.run(runId), true)
    })
  } catch { /* store closed */ }
}
