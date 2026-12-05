/**
 * Test-only helper: call ONE named export of a repo module on a `worker_threads` worker and resolve
 * with its structured-clone result.
 *
 *   import type * as CheckUnwired from '../scripts/check-unwired.ts'
 *   const live = runExportInWorker<typeof CheckUnwired, 'runUnwiredCheck'>(
 *     new URL('../scripts/check-unwired.ts', import.meta.url), 'runUnwiredCheck', { rootDir: REPO_ROOT })
 *   ...
 *   const res = await live   // inside the test that asserts on it
 *
 * Use it for multi-second, CPU-bound, synchronous live-repo walks (ts.Program builds, reachability
 * scans) so a suite can start them at module load: they then overlap other tests' subprocess waits
 * instead of running back to back on the main thread, and their large heaps die with the worker
 * rather than inflating the test process (which makes every later sync `git`/CLI fork slower).
 *
 * It runs the SAME exported function with the SAME arguments, so assertions on the result are
 * unchanged. Arguments and results must be structured-cloneable (plain data, Map/Set, Error).
 * A thrown error rejects the returned promise; the promise is pre-handled so a result that is
 * started early but awaited later never surfaces as an unhandled rejection before its test runs.
 *
 * Memory cap: each live-repo ts.Program walk holds a ~1 GB heap. Every worker (and any heavy CLI a
 * suite routes through `withHeavyWalkSlot`) shares ONE process-wide limiter of
 * `MAX_CONCURRENT_HEAVY_WALKS` (2), so a suite that starts 3+ walks at module load still keeps at
 * most 2 programs alive at once — peak RSS stays well under a 7 GB CI runner while overlap remains.
 */
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads'

type AnyFn = (...args: never[]) => unknown

interface RunExportRequest {
  readonly kovoRunExport: true
  readonly moduleUrl: string
  readonly exportName: string
  readonly args: readonly unknown[]
}

type RunExportReply = { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: unknown }

interface StreamExportRequest extends Omit<RunExportRequest, 'kovoRunExport'> {
  readonly kovoStreamExport: true
}

type StreamExportMessage =
  | { readonly kind: 'item'; readonly value: unknown }
  | { readonly kind: 'done' }
  | { readonly kind: 'error'; readonly error: unknown }

/** At most this many heavy walks (workers + slotted CLIs) run at once in one test process. */
export const MAX_CONCURRENT_HEAVY_WALKS = 2

let activeHeavyWalks = 0
const heavyWalkWaiters: Array<() => void> = []

function acquireHeavyWalkSlot(): Promise<void> {
  if (activeHeavyWalks < MAX_CONCURRENT_HEAVY_WALKS) {
    activeHeavyWalks += 1
    return Promise.resolve()
  }
  return new Promise<void>((resolveSlot) => { heavyWalkWaiters.push(resolveSlot) })
}

function releaseHeavyWalkSlot(): void {
  const next = heavyWalkWaiters.shift()
  if (next) next() // hand the slot straight to the next waiter (FIFO = start order)
  else activeHeavyWalks -= 1
}

/**
 * Run `start` once a heavy-walk slot is free and hold the slot until its promise settles. Use it for
 * a multi-second ts.Program CLI subprocess so it counts against the same cap as the workers.
 */
export async function withHeavyWalkSlot<T>(start: () => Promise<T>): Promise<T> {
  await acquireHeavyWalkSlot()
  try {
    return await start()
  } finally {
    releaseHeavyWalkSlot()
  }
}

function isRunExportRequest(data: unknown): data is RunExportRequest {
  return typeof data === 'object' && data !== null && (data as { kovoRunExport?: unknown }).kovoRunExport === true
}

export function runExportInWorker<M extends Record<K, AnyFn>, K extends keyof M & string>(
  moduleUrl: URL,
  exportName: K,
  ...args: Parameters<M[K]>
): Promise<Awaited<ReturnType<M[K]>>> {
  const request: RunExportRequest = { kovoRunExport: true, moduleUrl: moduleUrl.href, exportName, args }
  const result = withHeavyWalkSlot(() => spawnRunExport<Awaited<ReturnType<M[K]>>>(request))
  result.catch(() => {})
  return result
}

/** Item type of an export that returns an `AsyncIterable` (e.g. an `async function*`). */
type StreamItem<F> = F extends (...args: never[]) => AsyncIterable<infer T> ? T : never

/**
 * Light-worker variant for a batch export that returns an `AsyncIterable` (an `async function*`): every yielded
 * item is posted back as soon as it is produced, and `onItem` sees it immediately, so a caller can settle
 * per-item work (e.g. one `test(...)` per seed) without waiting on the rest of the batch. Resolves once the stream
 * completes and the worker has exited; rejects on a thrown error or an early worker exit. Runs OUTSIDE the
 * heavy-walk limiter: only for a small, caller-bounded fan-out of light (~0.4 GB, no ts.Program) workers.
 */
export function streamExportInLightWorker<M extends Record<K, AnyFn>, K extends keyof M & string>(
  moduleUrl: URL,
  exportName: K,
  onItem: (item: StreamItem<M[K]>) => void,
  ...args: Parameters<M[K]>
): Promise<void> {
  const request: StreamExportRequest = { kovoStreamExport: true, moduleUrl: moduleUrl.href, exportName, args }
  const result = new Promise<void>((resolvePromise, reject) => {
    const worker = new Worker(new URL(import.meta.url), { workerData: request })
    let outcome: { readonly ok: true } | { readonly ok: false; readonly error: unknown } | null = null
    worker.on('message', (msg: StreamExportMessage) => {
      if (msg.kind === 'item') {
        try {
          onItem(msg.value as StreamItem<M[K]>)
        } catch (error) {
          outcome ??= { ok: false, error }
          void worker.terminate()
        }
        return
      }
      outcome ??= msg.kind === 'done' ? { ok: true } : { ok: false, error: msg.error }
      void worker.terminate()
    })
    worker.once('error', (error) => {
      outcome ??= { ok: false, error }
    })
    worker.once('exit', (code) => {
      if (outcome === null) reject(new Error(`streamExportInLightWorker(${exportName}) worker exited with code ${code} before finishing`))
      else if (outcome.ok) resolvePromise()
      else reject(outcome.error)
    })
  })
  result.catch(() => {})
  return result
}

function isStreamExportRequest(data: unknown): data is StreamExportRequest {
  return typeof data === 'object' && data !== null && (data as { kovoStreamExport?: unknown }).kovoStreamExport === true
}

function spawnRunExport<T>(request: RunExportRequest): Promise<T> {
  return new Promise<T>((resolvePromise, reject) => {
    const worker = new Worker(new URL(import.meta.url), { workerData: request })
    // Settle only on 'exit' so a heavy-walk slot is held until the worker's heap is torn down.
    let outcome: RunExportReply | null = null
    worker.once('message', (reply: RunExportReply) => {
      outcome = reply
      void worker.terminate()
    })
    worker.once('error', (error) => {
      outcome ??= { ok: false, error }
    })
    worker.once('exit', (code) => {
      if (outcome === null) reject(new Error(`runExportInWorker(${request.exportName}) worker exited with code ${code} before replying`))
      else if (outcome.ok) resolvePromise(outcome.value as T)
      else reject(outcome.error)
    })
  })
}

// Worker entry: this same file is the worker script (no eval'd source strings).
if (!isMainThread && parentPort && isRunExportRequest(workerData)) {
  const port = parentPort
  const { moduleUrl, exportName, args } = workerData
  try {
    const mod = (await import(moduleUrl)) as Record<string, unknown>
    const fn = mod[exportName]
    if (typeof fn !== 'function') throw new TypeError(`${moduleUrl} has no exported function ${exportName}`)
    const value: unknown = await (fn as (...a: readonly unknown[]) => unknown)(...args)
    port.postMessage({ ok: true, value } satisfies RunExportReply)
  } catch (error) {
    port.postMessage({ ok: false, error } satisfies RunExportReply)
  }
}

if (!isMainThread && parentPort && isStreamExportRequest(workerData)) {
  const port = parentPort
  const { moduleUrl, exportName, args } = workerData
  try {
    const mod = (await import(moduleUrl)) as Record<string, unknown>
    const fn = mod[exportName]
    if (typeof fn !== 'function') throw new TypeError(`${moduleUrl} has no exported function ${exportName}`)
    const stream = (fn as (...a: readonly unknown[]) => unknown)(...args)
    if (typeof (stream as { [Symbol.asyncIterator]?: unknown } | null)?.[Symbol.asyncIterator] !== 'function') {
      throw new TypeError(`${moduleUrl} export ${exportName} did not return an AsyncIterable`)
    }
    for await (const value of stream as AsyncIterable<unknown>) port.postMessage({ kind: 'item', value } satisfies StreamExportMessage)
    port.postMessage({ kind: 'done' } satisfies StreamExportMessage)
  } catch (error) {
    port.postMessage({ kind: 'error', error } satisfies StreamExportMessage)
  }
}
