/**
 * Bounded run-startup fan-out helpers (SPEEDUP-DYAD(d), split from `run-safety-budgets.ts`): settled bounded-parallel
 * execution and an in-process keyed async mutex. Fan-out widths are resolved by `resolveStartupConcurrency`.
 */

export type BoundedSettled<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: unknown }

/**
 * Run `task` over `items` with at most `concurrency` in flight. Results are returned in INPUT order
 * as settled records: one item's failure never aborts its siblings. Once `signal` aborts, items that
 * have not started yet settle as failures carrying the abort reason (in-flight items observe the
 * signal themselves).
 */
export async function runBoundedParallel<I, T>(
  items: readonly I[],
  concurrency: number,
  task: (item: I, index: number) => Promise<T>,
  options: { signal?: AbortSignal } = {},
): Promise<BoundedSettled<T>[]> {
  const settled: BoundedSettled<T>[] = new Array(items.length)
  const width = Math.max(
    1,
    Math.min(items.length, Number.isFinite(concurrency) ? Math.floor(concurrency) : 1),
  )
  let cursor = 0
  const lane = async (): Promise<void> => {
    while (cursor < items.length) {
      const index = cursor++
      if (options.signal?.aborted) {
        settled[index] = {
          ok: false,
          error: options.signal.reason ?? new Error('Bounded parallel run aborted.'),
        }
        continue
      }
      try {
        settled[index] = { ok: true, value: await task(items[index] as I, index) }
      } catch (error) {
        settled[index] = { ok: false, error }
      }
    }
  }
  await Promise.all(Array.from({ length: width }, lane))
  return settled
}

/** Unwrap settled results in input order, rethrowing the first (lowest-index) failure. */
export function settledValuesOrThrow<T>(settled: readonly BoundedSettled<T>[]): T[] {
  const values: T[] = []
  for (const entry of settled) {
    if (!entry.ok) throw entry.error
    values.push(entry.value)
  }
  return values
}

const keyedExclusiveTails = new Map<string, Promise<void>>()

/**
 * In-process async mutex keyed by `key`: `fn` runs only after every earlier holder of the same key
 * settled. Used to keep check-then-commit critical sections (e.g. the project disk-quota check +
 * atomic repo swap) race-free once their callers run concurrently.
 */
export async function runKeyedExclusive<T>(key: string, fn: () => Promise<T> | T): Promise<T> {
  const previous = keyedExclusiveTails.get(key) ?? Promise.resolve()
  let release!: () => void
  const mine = new Promise<void>(resolveRelease => {
    release = resolveRelease
  })
  const tail = previous.then(() => mine)
  keyedExclusiveTails.set(key, tail)
  await previous
  try {
    return await fn()
  } finally {
    release()
    if (keyedExclusiveTails.get(key) === tail) keyedExclusiveTails.delete(key)
  }
}
