/**
 * Shared contract for the bounded untrusted-compute pool: task wire types, default limits, typed
 * errors, and pool/task option shapes. Re-exported verbatim by `untrusted-compute-pool.ts`.
 */
import type { ResourceLimits } from 'node:worker_threads'
import type { ComposeParseOptions } from '../../compose-parse.ts'

export type UntrustedComputeIsolation = 'thread' | 'process'

export type UntrustedTaskKind =
  | 'parse_compose'
  | 'parse_compose_env'
  | 'parse_json'
  | 'parse_json_or_yaml'
  | 'js_harvest'
  | 'extract_html'
  | 'extract_program_graph'
  | 'build_program_graph'
  | 'search_repo'
  | 'synthesize_invariants'
  | 'map_services_to_origins'
  | 'extract_static_framework_routes'

export interface WorkerTaskRequest {
  id: string
  kind: UntrustedTaskKind | string
  payload: unknown
}

export interface WorkerTaskResponse {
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

export const DEFAULT_WORKER_RESOURCE_LIMITS: Readonly<
  Required<
    Pick<ResourceLimits, 'maxOldGenerationSizeMb' | 'maxYoungGenerationSizeMb' | 'stackSizeMb'>
  >
> = {
  maxOldGenerationSizeMb: 64,
  maxYoungGenerationSizeMb: 16,
  stackSizeMb: 4,
}

export const DEFAULT_UNTRUSTED_TASK_TIMEOUT_MS = 5_000
export const DEFAULT_UNTRUSTED_MAX_CONCURRENCY = 2
// kovo-cap: physical:UNTRUSTED_POOL_BACKPRESSURE_GUARD — fail-closed pending-task queue depth per pool.
export const DEFAULT_UNTRUSTED_MAX_QUEUE_SIZE = 64
export const DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024
export const MAX_UNTRUSTED_PAYLOAD_BYTES_CAP = 32 * 1024 * 1024

export class UntrustedComputePayloadTooLargeError extends Error {
  readonly actualBytes: number
  readonly maxBytes: number

  constructor(actualBytes: number, maxBytes: number) {
    super(`Untrusted compute payload exceeds maximum size (${actualBytes} > ${maxBytes} bytes).`)
    this.name = 'UntrustedComputePayloadTooLargeError'
    this.actualBytes = actualBytes
    this.maxBytes = maxBytes
  }
}

export class UntrustedComputeTimeoutError extends Error {
  readonly timeoutMs: number
  readonly taskKind: string

  constructor(taskKind: string, timeoutMs: number) {
    super(
      `Untrusted compute task "${taskKind}" exceeded wall-clock timeout of ${timeoutMs}ms and was terminated.`,
    )
    this.name = 'UntrustedComputeTimeoutError'
    this.taskKind = taskKind
    this.timeoutMs = timeoutMs
  }
}

export class UntrustedComputeQueueFullError extends Error {
  readonly maxQueueSize: number

  constructor(maxQueueSize: number) {
    super(`Untrusted compute pool queue is full (limit: ${maxQueueSize}).`)
    this.name = 'UntrustedComputeQueueFullError'
    this.maxQueueSize = maxQueueSize
  }
}

export class UntrustedComputeAbortedError extends Error {
  constructor(message = 'Untrusted compute task was aborted.') {
    super(message)
    this.name = 'UntrustedComputeAbortedError'
  }
}

export class UntrustedComputeWorkerError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'UntrustedComputeWorkerError'
  }
}

export interface UntrustedComputePoolOptions {
  /** Maximum concurrent worker isolates/processes (clamped 1..16). Defaults to 2. */
  maxConcurrency?: number
  /** Maximum pending tasks waiting for a worker slot (clamped 1..1024). Defaults to 64. */
  maxQueueSize?: number
  /** Default wall-clock timeout per task in ms (clamped 10..120000). Defaults to 5000ms. */
  defaultTimeoutMs?: number
  /** V8 resource limits enforced per worker isolate / child process. */
  resourceLimits?: ResourceLimits
  /** Recycle a worker after this many completed tasks (defaults to 100). */
  maxTasksPerWorker?: number
  /** Maximum serialized payload size accepted per task in bytes (defaults to 4 MiB). */
  maxPayloadBytes?: number
  /** Optional custom worker script URL/path (defaults to `../../parser-worker-entry.ts`). */
  workerEntry?: URL | string
  /** Optional structured-clone `workerData` passed to worker_threads isolates. */
  workerData?: unknown
  /**
   * Isolation backend:
   * - `'thread'`: bounded `worker_threads` V8 isolate (default for pure JS tasks & custom thread entries)
   * - `'process'`: pooled disposable `child_process.fork` IPC worker (full crash/SIGSEGV isolation for native parsers)
   */
  isolation?: UntrustedComputeIsolation
}

export interface UntrustedTaskOptions {
  timeoutMs?: number
  signal?: AbortSignal
  maxPayloadBytes?: number
}

export interface ParseComposeInWorkerOptions extends ComposeParseOptions, UntrustedTaskOptions {}

export function clampInt(
  value: number | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback
  return Math.max(min, Math.min(max, Math.floor(value)))
}
