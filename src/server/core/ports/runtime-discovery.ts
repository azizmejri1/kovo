/**
 * Runtime <-> discovery seam for bounded untrusted compute (H-33..H-39, R4-H-16).
 *
 * The sandboxed `UntrustedComputePool` lives in `runtime/sandbox/`, while the parsers and graph
 * builders it isolates (ProgramGraph, invariant synthesis, static framework routes, HTML/OpenAPI
 * surface parsing) live in `discovery/`. Neither layer may import the other, so:
 *
 * - discovery owns its task handlers in a discovery-layer worker entry and submits tasks through
 *   the {@link ComputePoolPort} that `runtime/sandbox/untrusted-compute-pool.ts` registers when it
 *   loads (the composition root always loads it before a run starts);
 * - both worker entries share one wire loop ({@link serveComputeWorkerTasks});
 * - the task option shape and the abort error are shared pure types owned here.
 *
 * There is deliberately no in-process fallback: running untrusted parsing on the host thread would
 * silently drop the isolation guarantee, so an unregistered port fails fast.
 */
import { isMainThread, parentPort } from 'node:worker_threads'

export interface UntrustedTaskOptions {
  timeoutMs?: number
  signal?: AbortSignal
  maxPayloadBytes?: number
}

export class UntrustedComputeAbortedError extends Error {
  constructor(message = 'Untrusted compute task was aborted.') {
    super(message)
    this.name = 'UntrustedComputeAbortedError'
  }
}

/**
 * Pool lane a task runs on:
 * - `thread`: bounded `worker_threads` isolate with the default parser limits;
 * - `process`: disposable `child_process.fork` worker (native parsers, e.g. `js_harvest`);
 * - `host-compute`: post-ProgramGraph scanners (larger heap, 10s default deadline).
 */
export type ComputeTaskLane = 'thread' | 'process' | 'host-compute'

export interface ComputeTaskRoute {
  readonly lane: ComputeTaskLane
  /** App-root-relative worker entry serving the task kind; omitted = the runtime entry of the lane. */
  readonly workerEntry?: string
  /** `graph` admits repository-sized payloads up to the pool hard cap; default is the standard budget. */
  readonly payloadBudget?: 'standard' | 'graph'
}

export interface ComputePoolPort {
  run<TResult>(
    kind: string,
    payload: unknown,
    opts: UntrustedTaskOptions,
    route: ComputeTaskRoute,
  ): Promise<TResult>
}

let registeredPool: ComputePoolPort | undefined

/** Installed by `runtime/sandbox/untrusted-compute-pool.ts` at load time. */
export function registerComputePoolPort(port: ComputePoolPort): void {
  registeredPool = port
}

/** Whether the composition root installed the sandboxed pool (callers fail closed when it did not). */
export const isComputePoolRegistered = (): boolean => registeredPool !== undefined

/**
 * Submit a task to the registered sandboxed pool. With no pool registered the task fails closed as
 * an abort, so every caller's abort-propagation path surfaces the misconfiguration instead of
 * degrading it into an empty parse result.
 */
export function runComputeTask<TResult>(
  kind: string,
  payload: unknown,
  opts: UntrustedTaskOptions,
  route: ComputeTaskRoute,
): Promise<TResult> {
  if (!registeredPool) {
    return Promise.reject(
      new UntrustedComputeAbortedError(
        `No untrusted compute pool registered for task "${kind}": load runtime/sandbox/untrusted-compute-pool.ts ` +
          'in the composition root before running sandboxed discovery tasks.',
      ),
    )
  }
  return registeredPool.run<TResult>(kind, payload, opts, route)
}

export interface ComputeWorkerTaskRequest {
  id: string
  kind: string
  payload: unknown
}

export interface ComputeWorkerTaskResponse {
  id: string
  ok: boolean
  result?: unknown
  error?: {
    name: string
    message: string
    lineNumber?: number
    code?: string
  }
}

export type ComputeWorkerTaskError = NonNullable<ComputeWorkerTaskResponse['error']>

/** Default worker-side error serializer (name + message only; never stacks). */
export function serializeComputeWorkerError(err: unknown): ComputeWorkerTaskError {
  if (err instanceof Error) {
    return { name: err.name || 'Error', message: err.message }
  }
  return { name: 'Error', message: String(err) }
}

async function answerComputeTask(
  msg: ComputeWorkerTaskRequest,
  execute: (kind: string, payload: unknown) => Promise<unknown>,
  serializeError: (err: unknown) => ComputeWorkerTaskError,
): Promise<ComputeWorkerTaskResponse> {
  try {
    return { id: msg.id, ok: true, result: await execute(msg.kind, msg.payload) }
  } catch (err) {
    return { id: msg.id, ok: false, error: serializeError(err) }
  }
}

/**
 * Worker-side task loop shared by every untrusted-compute worker entry. Serves `worker_threads`
 * messages when running as a worker isolate and, with `ipc: true`, disposable `child_process.fork`
 * IPC messages (`R2-H-23`) when running as a forked child. No-op on the host main thread.
 */
export function serveComputeWorkerTasks(
  execute: (kind: string, payload: unknown) => Promise<unknown>,
  options: { serializeError?: (err: unknown) => ComputeWorkerTaskError; ipc?: boolean } = {},
): void {
  const serializeError = options.serializeError ?? serializeComputeWorkerError
  if (!isMainThread && parentPort) {
    const port = parentPort
    port.on('message', (msg: ComputeWorkerTaskRequest) => {
      void answerComputeTask(msg, execute, serializeError).then(response =>
        port.postMessage(response),
      )
    })
    return
  }
  if (options.ipc && isMainThread && typeof process.send === 'function') {
    process.on('message', (raw: unknown) => {
      const msg = raw as ComputeWorkerTaskRequest | null | undefined
      if (!msg || typeof msg.id !== 'string' || typeof msg.kind !== 'string') return
      void answerComputeTask(msg, execute, serializeError).then(response => {
        if (process.connected) process.send?.(response)
      })
    })
  }
}
