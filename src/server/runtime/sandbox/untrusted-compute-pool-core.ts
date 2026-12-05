/**
 * `UntrustedComputePool`: bounded `worker_threads` / `child_process.fork` pool with hard wall-clock
 * termination, bounded concurrency and queue depth, and payload-size admission control.
 */
import { fork, type ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { Worker, type ResourceLimits } from 'node:worker_threads'
import { resolveAppAsset } from '../app-paths.ts'
import { ComposeParseError } from '../../compose-parse.ts'
import {
  clampInt,
  DEFAULT_UNTRUSTED_MAX_CONCURRENCY,
  DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
  DEFAULT_UNTRUSTED_MAX_QUEUE_SIZE,
  DEFAULT_UNTRUSTED_TASK_TIMEOUT_MS,
  DEFAULT_WORKER_RESOURCE_LIMITS,
  MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
  UntrustedComputeAbortedError,
  UntrustedComputePayloadTooLargeError,
  UntrustedComputeQueueFullError,
  UntrustedComputeTimeoutError,
  UntrustedComputeWorkerError,
  type UntrustedComputeIsolation,
  type UntrustedComputePoolOptions,
  type UntrustedTaskKind,
  type UntrustedTaskOptions,
  type WorkerTaskRequest,
  type WorkerTaskResponse,
} from './untrusted-compute-pool-contract.ts'

interface PendingTask {
  id: string
  kind: string
  payload: unknown
  timeoutMs: number
  signal?: AbortSignal
  resolve: (value: unknown) => void
  reject: (reason: unknown) => void
  onAbortQueued?: () => void
}

interface PoolWorkerSlot {
  isolation: UntrustedComputeIsolation
  worker?: Worker
  child?: ChildProcess
  busy: boolean
  tasksCompleted: number
  retired: boolean
}

/**
 * Bounded iterative byte-size estimator for structured-clone payloads. Short-circuits as soon as
 * `limit` is exceeded so adversarial payloads cannot stall or OOM the host before worker dispatch.
 */
function estimateBoundedPayloadBytes(value: unknown, limit: number): number {
  const seen = new Set<object>()
  const stack: unknown[] = [value]
  let total = 0
  let visited = 0
  // kovo-cap: physical:UNTRUSTED_PAYLOAD_ESTIMATE_OOM_GUARD — node walk bound before worker dispatch.
  const MAX_NODES = 200_000

  while (stack.length > 0) {
    const item = stack.pop()
    visited += 1
    if (visited > MAX_NODES) return limit + 1
    if (item === null || item === undefined) {
      total += 4
    } else if (typeof item === 'string') {
      total += Buffer.byteLength(item, 'utf8')
    } else if (typeof item === 'number' || typeof item === 'boolean') {
      total += 8
    } else if (typeof item === 'bigint' || typeof item === 'symbol') {
      total += 16
    } else if (Buffer.isBuffer(item) || ArrayBuffer.isView(item)) {
      total += item.byteLength
    } else if (item instanceof ArrayBuffer) {
      total += item.byteLength
    } else if (typeof item === 'object') {
      if (seen.has(item)) continue
      seen.add(item)
      if (Array.isArray(item)) {
        total += 16
        for (let i = item.length - 1; i >= 0; i -= 1) stack.push(item[i])
      } else if (item instanceof Map) {
        total += 16
        for (const [k, v] of item.entries()) {
          stack.push(v)
          stack.push(k)
        }
      } else if (item instanceof Set) {
        total += 16
        for (const v of item.values()) stack.push(v)
      } else {
        total += 16
        for (const [k, v] of Object.entries(item)) {
          total += Buffer.byteLength(k, 'utf8')
          stack.push(v)
        }
      }
    }
    if (total > limit) return total
  }
  return total
}

function reconstructWorkerError(errInfo: NonNullable<WorkerTaskResponse['error']>): Error {
  if (errInfo.name === 'ComposeParseError') {
    // `ComposeParseError` constructor prefixes "Compose parse error ...: "; strip prefix if already formatted.
    const stripped = errInfo.message.replace(/^Compose parse error(?:\s*\(line \d+\))?:\s*/, '')
    return new ComposeParseError(stripped, errInfo.lineNumber)
  }
  const err = new Error(errInfo.message)
  err.name = errInfo.name || 'Error'
  return err
}

export class UntrustedComputePool {
  readonly maxConcurrency: number
  readonly maxQueueSize: number
  readonly defaultTimeoutMs: number
  readonly maxPayloadBytes: number
  readonly resourceLimits: ResourceLimits
  readonly maxTasksPerWorker: number
  readonly isolation: UntrustedComputeIsolation
  private readonly workerEntry: URL | string
  private readonly workerData: unknown
  private readonly slots = new Set<PoolWorkerSlot>()
  private readonly idle: PoolWorkerSlot[] = []
  private readonly queue: PendingTask[] = []
  private closed = false

  constructor(options: UntrustedComputePoolOptions = {}) {
    this.maxConcurrency = clampInt(options.maxConcurrency, DEFAULT_UNTRUSTED_MAX_CONCURRENCY, 1, 16)
    this.maxQueueSize = clampInt(options.maxQueueSize, DEFAULT_UNTRUSTED_MAX_QUEUE_SIZE, 1, 1024)
    this.defaultTimeoutMs = clampInt(
      options.defaultTimeoutMs,
      DEFAULT_UNTRUSTED_TASK_TIMEOUT_MS,
      10,
      120_000,
    )
    this.maxPayloadBytes = clampInt(
      options.maxPayloadBytes,
      DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
      1024,
      MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
    )
    this.maxTasksPerWorker = clampInt(options.maxTasksPerWorker, 100, 1, 10_000)
    this.isolation = options.isolation === 'process' ? 'process' : 'thread'
    this.workerEntry =
      options.workerEntry ?? resolveAppAsset('src/server/parser-worker-entry.ts', import.meta.url)
    this.workerData = options.workerData
    this.resourceLimits = {
      maxOldGenerationSizeMb: clampInt(
        options.resourceLimits?.maxOldGenerationSizeMb,
        DEFAULT_WORKER_RESOURCE_LIMITS.maxOldGenerationSizeMb,
        8,
        1024,
      ),
      maxYoungGenerationSizeMb: clampInt(
        options.resourceLimits?.maxYoungGenerationSizeMb,
        DEFAULT_WORKER_RESOURCE_LIMITS.maxYoungGenerationSizeMb,
        2,
        256,
      ),
      stackSizeMb: clampInt(
        options.resourceLimits?.stackSizeMb,
        DEFAULT_WORKER_RESOURCE_LIMITS.stackSizeMb,
        1,
        32,
      ),
      ...(options.resourceLimits?.codeRangeSizeMb !== undefined
        ? { codeRangeSizeMb: clampInt(options.resourceLimits.codeRangeSizeMb, 16, 4, 256) }
        : {}),
    }
  }

  stats(): {
    activeCount: number
    idleCount: number
    queuedCount: number
    totalWorkers: number
    maxConcurrency: number
    maxQueueSize: number
    closed: boolean
  } {
    let activeCount = 0
    for (const slot of this.slots) {
      if (slot.busy) activeCount += 1
    }
    return {
      activeCount,
      idleCount: this.idle.length,
      queuedCount: this.queue.length,
      totalWorkers: this.slots.size,
      maxConcurrency: this.maxConcurrency,
      maxQueueSize: this.maxQueueSize,
      closed: this.closed,
    }
  }

  run<TResult = unknown>(
    kind: UntrustedTaskKind | string,
    payload: unknown,
    opts: UntrustedTaskOptions = {},
  ): Promise<TResult> {
    if (this.closed) {
      return Promise.reject(
        new UntrustedComputeWorkerError('UntrustedComputePool has been closed.'),
      )
    }
    if (opts.signal?.aborted) {
      return Promise.reject(new UntrustedComputeAbortedError())
    }

    const maxPayloadBytes = clampInt(
      opts.maxPayloadBytes,
      this.maxPayloadBytes,
      1024,
      MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
    )
    const payloadBytes = estimateBoundedPayloadBytes(payload, maxPayloadBytes)
    if (payloadBytes > maxPayloadBytes) {
      return Promise.reject(new UntrustedComputePayloadTooLargeError(payloadBytes, maxPayloadBytes))
    }

    const timeoutMs = clampInt(opts.timeoutMs, this.defaultTimeoutMs, 10, 120_000)
    return new Promise<TResult>((resolve, reject) => {
      const task: PendingTask = {
        id: randomUUID(),
        kind,
        payload,
        timeoutMs,
        signal: opts.signal,
        resolve: value => resolve(value as TResult),
        reject,
      }

      const slot = this.acquireSlot()
      if (slot) {
        this.dispatchToSlot(slot, task)
        return
      }

      if (this.queue.length >= this.maxQueueSize) {
        reject(new UntrustedComputeQueueFullError(this.maxQueueSize))
        return
      }

      if (task.signal) {
        const onAbort = () => {
          const idx = this.queue.indexOf(task)
          if (idx >= 0) {
            this.queue.splice(idx, 1)
            reject(new UntrustedComputeAbortedError())
          }
        }
        task.onAbortQueued = onAbort
        task.signal.addEventListener('abort', onAbort, { once: true })
      }
      this.queue.push(task)
    })
  }

  private acquireSlot(): PoolWorkerSlot | null {
    while (this.idle.length > 0) {
      const candidate = this.idle.pop()!
      if (!candidate.retired && this.slots.has(candidate)) {
        if (
          candidate.isolation === 'process' &&
          (!candidate.child || !candidate.child.connected || candidate.child.killed)
        ) {
          this.retireSlot(candidate)
          continue
        }
        candidate.busy = true
        return candidate
      }
    }
    if (this.slots.size >= this.maxConcurrency) {
      return null
    }
    if (this.isolation === 'process') {
      const entryPath =
        this.workerEntry instanceof URL ? fileURLToPath(this.workerEntry) : this.workerEntry
      const maxOldSpaceMb = Math.max(
        128,
        this.resourceLimits.maxOldGenerationSizeMb ??
          DEFAULT_WORKER_RESOURCE_LIMITS.maxOldGenerationSizeMb,
      )
      const child = fork(entryPath, [], {
        execArgv: [`--max-old-space-size=${maxOldSpaceMb}`],
        // Strip host process.env so untrusted child processes never have access to host secrets.
        env: {},
        serialization: 'advanced',
        stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
      })
      const slot: PoolWorkerSlot = {
        isolation: 'process',
        child,
        busy: true,
        tasksCompleted: 0,
        retired: false,
      }
      this.slots.add(slot)
      child.once('exit', () => {
        slot.retired = true
        this.slots.delete(slot)
        const idleIdx = this.idle.indexOf(slot)
        if (idleIdx >= 0) this.idle.splice(idleIdx, 1)
      })
      return slot
    }
    const worker = new Worker(this.workerEntry, {
      resourceLimits: this.resourceLimits,
      execArgv: [],
      // Strip host process.env so untrusted worker tasks never have access to host secrets.
      env: {},
      ...(this.workerData !== undefined ? { workerData: this.workerData } : {}),
    })
    const slot: PoolWorkerSlot = {
      isolation: 'thread',
      worker,
      busy: true,
      tasksCompleted: 0,
      retired: false,
    }
    this.slots.add(slot)
    worker.once('exit', () => {
      slot.retired = true
      this.slots.delete(slot)
      const idleIdx = this.idle.indexOf(slot)
      if (idleIdx >= 0) this.idle.splice(idleIdx, 1)
    })
    return slot
  }

  private unrefSlot(slot: PoolWorkerSlot): void {
    if (slot.worker) {
      slot.worker.unref()
    } else if (slot.child) {
      slot.child.unref()
      ;(slot.child as unknown as { channel?: { unref?: () => void } }).channel?.unref?.()
    }
  }

  private refSlot(slot: PoolWorkerSlot): void {
    if (slot.worker) {
      slot.worker.ref()
    } else if (slot.child) {
      slot.child.ref()
      ;(slot.child as unknown as { channel?: { ref?: () => void } }).channel?.ref?.()
    }
  }

  private terminateSlot(slot: PoolWorkerSlot): Promise<unknown> {
    if (slot.worker) {
      return slot.worker.terminate().catch(() => undefined)
    }
    if (slot.child) {
      const child = slot.child
      if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve()
      return new Promise<void>(resolve => {
        let done = false
        const finish = () => {
          if (done) return
          done = true
          clearTimeout(fallback)
          resolve()
        }
        child.once('exit', finish)
        const fallback = setTimeout(finish, 250)
        fallback.unref?.()
        try {
          child.kill('SIGKILL')
        } catch {
          finish()
        }
      })
    }
    return Promise.resolve()
  }

  private retireSlot(slot: PoolWorkerSlot): void {
    slot.retired = true
    slot.busy = false
    this.slots.delete(slot)
    const idleIdx = this.idle.indexOf(slot)
    if (idleIdx >= 0) this.idle.splice(idleIdx, 1)
    void this.terminateSlot(slot)
  }

  private releaseOrRetireSlot(slot: PoolWorkerSlot): void {
    slot.tasksCompleted += 1
    if (
      this.closed ||
      slot.retired ||
      !this.slots.has(slot) ||
      slot.tasksCompleted >= this.maxTasksPerWorker ||
      (slot.isolation === 'process' && (!slot.child || !slot.child.connected || slot.child.killed))
    ) {
      this.retireSlot(slot)
      this.drainQueue()
      return
    }
    slot.busy = false
    this.unrefSlot(slot)
    this.idle.push(slot)
    this.drainQueue()
  }

  private drainQueue(): void {
    if (this.closed) return
    while (this.queue.length > 0) {
      const slot = this.acquireSlot()
      if (!slot) return
      const nextTask = this.queue.shift()!
      if (nextTask.signal && nextTask.onAbortQueued) {
        nextTask.signal.removeEventListener('abort', nextTask.onAbortQueued)
      }
      if (nextTask.signal?.aborted) {
        slot.busy = false
        this.unrefSlot(slot)
        this.idle.push(slot)
        nextTask.reject(new UntrustedComputeAbortedError())
        continue
      }
      this.dispatchToSlot(slot, nextTask)
    }
  }

  private dispatchToSlot(slot: PoolWorkerSlot, task: PendingTask): void {
    this.refSlot(slot)
    let settled = false

    const onMessage = (raw: unknown) => {
      const msg = raw as WorkerTaskResponse | null | undefined
      if (!msg || msg.id !== task.id || settled) return
      settled = true
      cleanupListeners()
      this.releaseOrRetireSlot(slot)
      if (msg.ok) {
        task.resolve(msg.result)
      } else {
        task.reject(
          reconstructWorkerError(msg.error ?? { name: 'Error', message: 'Worker task failed.' }),
        )
      }
    }

    const onError = (err: Error) => {
      if (settled) return
      settled = true
      cleanupListeners()
      this.retireSlot(slot)
      this.drainQueue()
      task.reject(new UntrustedComputeWorkerError(err.message))
    }

    const onThreadExit = (code: number) => {
      if (settled) return
      settled = true
      cleanupListeners()
      this.retireSlot(slot)
      this.drainQueue()
      task.reject(
        new UntrustedComputeWorkerError(`Worker thread exited unexpectedly with code ${code}.`),
      )
    }

    const onProcessExit = (code: number | null, sig: NodeJS.Signals | null) => {
      if (settled) return
      settled = true
      cleanupListeners()
      this.retireSlot(slot)
      this.drainQueue()
      task.reject(
        new UntrustedComputeWorkerError(
          `Worker process exited unexpectedly (code=${code ?? 'null'}, signal=${sig ?? 'none'}).`,
        ),
      )
    }

    const onProcessDisconnect = () => {
      if (settled) return
      settled = true
      cleanupListeners()
      this.retireSlot(slot)
      this.drainQueue()
      task.reject(
        new UntrustedComputeWorkerError('Worker process IPC channel disconnected unexpectedly.'),
      )
    }

    const onAbort = () => {
      if (settled) return
      settled = true
      cleanupListeners()
      this.retireSlot(slot)
      this.drainQueue()
      task.reject(new UntrustedComputeAbortedError())
    }

    const cleanupListeners = () => {
      clearTimeout(timer)
      if (slot.worker) {
        slot.worker.off('message', onMessage)
        slot.worker.off('error', onError)
        slot.worker.off('exit', onThreadExit)
      }
      if (slot.child) {
        slot.child.off('message', onMessage)
        slot.child.off('error', onError)
        slot.child.off('exit', onProcessExit)
        slot.child.off('disconnect', onProcessDisconnect)
      }
      if (task.signal) task.signal.removeEventListener('abort', onAbort)
    }

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      cleanupListeners()
      // Hard wall-clock termination: destroy the isolate/process so infinite loops/ReDoS cannot linger.
      this.retireSlot(slot)
      this.drainQueue()
      task.reject(new UntrustedComputeTimeoutError(task.kind, task.timeoutMs))
    }, task.timeoutMs)
    timer.unref?.()

    if (slot.worker) {
      slot.worker.on('message', onMessage)
      slot.worker.once('error', onError)
      slot.worker.once('exit', onThreadExit)
    } else if (slot.child) {
      slot.child.on('message', onMessage)
      slot.child.once('error', onError)
      slot.child.once('exit', onProcessExit)
      slot.child.once('disconnect', onProcessDisconnect)
    }
    if (task.signal) {
      if (task.signal.aborted) {
        onAbort()
        return
      }
      task.signal.addEventListener('abort', onAbort, { once: true })
    }

    const request: WorkerTaskRequest = {
      id: task.id,
      kind: task.kind,
      payload: task.payload,
    }
    try {
      if (slot.worker) {
        slot.worker.postMessage(request)
      } else if (slot.child) {
        slot.child.send(request, err => {
          if (err && !settled) {
            settled = true
            cleanupListeners()
            this.retireSlot(slot)
            this.drainQueue()
            task.reject(new UntrustedComputeWorkerError(err.message))
          }
        })
      }
    } catch (err) {
      if (!settled) {
        settled = true
        cleanupListeners()
        this.retireSlot(slot)
        this.drainQueue()
        task.reject(
          new UntrustedComputeWorkerError(err instanceof Error ? err.message : String(err)),
        )
      }
    }
  }

  async close(): Promise<void> {
    if (this.closed) return
    this.closed = true
    while (this.queue.length > 0) {
      const pending = this.queue.shift()!
      if (pending.signal && pending.onAbortQueued) {
        pending.signal.removeEventListener('abort', pending.onAbortQueued)
      }
      pending.reject(
        new UntrustedComputeWorkerError('UntrustedComputePool closed while task was queued.'),
      )
    }
    this.idle.length = 0
    const activeSlots = [...this.slots]
    for (const slot of activeSlots) slot.retired = true
    this.slots.clear()
    await Promise.allSettled(activeSlots.map(slot => this.terminateSlot(slot)))
  }
}
