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

function isRunExportRequest(data: unknown): data is RunExportRequest {
  return typeof data === 'object' && data !== null && (data as { kovoRunExport?: unknown }).kovoRunExport === true
}

export function runExportInWorker<M extends Record<K, AnyFn>, K extends keyof M & string>(
  moduleUrl: URL,
  exportName: K,
  ...args: Parameters<M[K]>
): Promise<Awaited<ReturnType<M[K]>>> {
  const request: RunExportRequest = { kovoRunExport: true, moduleUrl: moduleUrl.href, exportName, args }
  const result = new Promise<Awaited<ReturnType<M[K]>>>((resolvePromise, reject) => {
    const worker = new Worker(new URL(import.meta.url), { workerData: request })
    let settled = false
    worker.once('message', (reply: RunExportReply) => {
      settled = true
      if (reply.ok) resolvePromise(reply.value as Awaited<ReturnType<M[K]>>)
      else reject(reply.error)
      void worker.terminate()
    })
    worker.once('error', (error) => {
      settled = true
      reject(error)
    })
    worker.once('exit', (code) => {
      if (!settled) reject(new Error(`runExportInWorker(${exportName}) worker exited with code ${code} before replying`))
    })
  })
  result.catch(() => {})
  return result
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
