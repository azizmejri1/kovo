/**
 * Phase-0 bounded-concurrency primitives (SPEEDUP-DYAD S1).
 *
 * One authoritative place for how Phase-0 fans out work:
 *   - `mapOriginsWithConcurrency` runs per-origin recon across DISTINCT origins in bounded lanes
 *     (default 6, `KOVO_PHASE0_ORIGIN_CONCURRENCY`, clamped to `1..12`), starting items in the
 *     caller's priority order (`prioritizePhase0Origins`: auth-allowlisted origins first) and
 *     returning results in input order. Per-origin politeness (broker per-origin in-flight/RPS caps,
 *     dead-host / edge-wall quarantine) is enforced inside each origin's worker and the broker, so
 *     widening lanes parallelizes ACROSS origins without raising the load on any single host.
 *   - `runBoundedPool` is the shared lane runner for inner pools (seed paths, JS chunks, ...).
 *   - `createPhase0Semaphore` bounds a shared scarce resource (browser contexts) across origin lanes.
 *
 * Lane counts come from the single authoritative `resolveTargetLoadPolicy().lanes` (DD-05), so the
 * policy snapshot and the live Phase-0 pool can never drift.
 */
import { resolveTargetLoadPolicy, TARGET_LOAD_POLICY_ENV_KEYS } from '../../target-load-policy.ts'

/** Phase-0 origin lanes: `KOVO_PHASE0_ORIGIN_CONCURRENCY` (clamped `1..12`), default 6 — via `resolveTargetLoadPolicy().lanes`. */
export function resolvePhase0OriginConcurrency(envValue = process.env.KOVO_PHASE0_ORIGIN_CONCURRENCY): number {
  return resolveTargetLoadPolicy({ env: { [TARGET_LOAD_POLICY_ENV_KEYS.phase0OriginConcurrency]: envValue } }).lanes.phase0OriginConcurrency
}

/**
 * Run `worker` over `items` with at most `concurrency` in flight. Items START in input order (lane
 * N picks the next unclaimed index), so priority ordering of the input is preserved. When
 * `shouldStop` returns true, lanes stop claiming new items (in-flight items finish).
 */
export async function runBoundedPool<T>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<void>,
  shouldStop?: () => boolean,
): Promise<void> {
  if (items.length === 0) return
  const lanes = Math.max(1, Math.min(Math.floor(Number.isFinite(concurrency) ? concurrency : 1), items.length))
  let cursor = 0
  const runLane = async (): Promise<void> => {
    while (true) {
      if (shouldStop?.()) return
      const idx = cursor
      cursor += 1
      if (idx >= items.length) return
      await worker(items[idx]!, idx)
    }
  }
  await Promise.all(Array.from({ length: lanes }, () => runLane()))
}

export interface MapOriginsOptions {
  /** Explicit lane count; defaults to `resolvePhase0OriginConcurrency()` (env-aware). */
  concurrency?: number
  /** Stop claiming further origins (e.g. run aborted / budget exhausted). */
  shouldStop?: () => boolean
}

/**
 * Bounded-concurrency map across distinct Phase-0 origins. Results are returned in input order;
 * origins never claimed because `shouldStop` fired are `undefined`. A worker rejection rejects the
 * whole map (same fail-fast contract as `Promise.all`), so callers keep their own per-origin
 * error isolation.
 */
export async function mapOriginsWithConcurrency<T, R>(
  origins: readonly T[],
  worker: (origin: T, index: number) => Promise<R>,
  options: MapOriginsOptions = {},
): Promise<Array<R | undefined>> {
  const results = new Array<R | undefined>(origins.length).fill(undefined)
  const concurrency = options.concurrency ?? resolvePhase0OriginConcurrency()
  await runBoundedPool(origins, concurrency, async (origin, index) => {
    results[index] = await worker(origin, index)
  }, options.shouldStop)
  return results
}

/**
 * Counting semaphore with FIFO waiters and direct permit hand-off (a released permit goes straight
 * to the oldest waiter, so a newly arriving caller can never overshoot `limit`). Abort-aware.
 */
export function createPhase0Semaphore(limit: number) {
  const max = Math.max(1, Math.floor(limit))
  let active = 0
  const waiters: Array<() => void> = []
  const release = () => {
    const next = waiters.shift()
    if (next) next() // permit transferred: `active` unchanged
    else active -= 1
  }
  return {
    get active(): number { return active },
    async withPermit<T>(fn: () => Promise<T>, signal?: AbortSignal): Promise<T> {
      if (signal?.aborted) throw new Error('aborted')
      if (active >= max) {
        await new Promise<void>((resolve, reject) => {
          const wake = () => {
            signal?.removeEventListener('abort', onAbort)
            resolve()
          }
          const onAbort = () => {
            const idx = waiters.indexOf(wake)
            if (idx >= 0) waiters.splice(idx, 1)
            reject(new Error('aborted'))
          }
          signal?.addEventListener('abort', onAbort, { once: true })
          waiters.push(wake)
        })
      } else {
        active += 1
      }
      try {
        return await fn()
      } finally {
        release()
      }
    },
  }
}
