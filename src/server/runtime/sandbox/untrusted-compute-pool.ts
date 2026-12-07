/**
 * Bounded `worker_threads` pool for untrusted parsing and repo-ingestion tasks (H-33..H-39).
 *
 * Isolates host Node event loop and V8 heap from pathological target repositories, Compose files,
 * and regex/AST inputs:
 *   - Strict V8 `resourceLimits` (`maxOldGenerationSizeMb`, `maxYoungGenerationSizeMb`, `stackSizeMb`)
 *   - Hard wall-clock `timeoutMs` calling `worker.terminate()` on overrun
 *   - Bounded concurrency and bounded queue depth (fail-closed backpressure)
 *   - Idle workers are `unref()`'d so they never pin process shutdown
 */
import { cpus } from 'node:os'
import { isMainThread, workerData } from 'node:worker_threads'
import { resolveAppAsset } from '../app-paths.ts'
import {
  resolveHostComputePoolConcurrency,
  type HostComputePoolConcurrency,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import type { ParsedComposeDocument } from '../../compose-parse.ts'
import {
  registerComputePoolPort,
  serveComputeWorkerTasks,
  type ComputeTaskRoute,
} from '../../core/ports/runtime-discovery.ts'
import {
  DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
  MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
  type ParseComposeInWorkerOptions,
  type UntrustedComputePoolOptions,
  type UntrustedTaskKind,
  type UntrustedTaskOptions,
} from './untrusted-compute-pool-contract.ts'
import { UntrustedComputePool } from './untrusted-compute-pool-core.ts'
import { executeSearchRepoScan, type SearchRepoWorkerRequest } from './untrusted-compute-pool-search-repo.ts'

export type {
  ParseComposeInWorkerOptions,
  UntrustedComputeIsolation,
  UntrustedComputePoolOptions,
  UntrustedTaskKind,
  UntrustedTaskOptions,
  WorkerTaskRequest,
  WorkerTaskResponse,
} from './untrusted-compute-pool-contract.ts'
export {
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
} from './untrusted-compute-pool-contract.ts'
export { UntrustedComputePool } from './untrusted-compute-pool-core.ts'
export type {
  SearchRepoTruncationReason,
  SearchRepoWorkerRequest,
  SearchRepoWorkerResult,
} from './untrusted-compute-pool-search-repo.ts'
export { executeSearchRepoScan } from './untrusted-compute-pool-search-repo.ts'

let sharedPool: UntrustedComputePool | undefined
let sharedProcessPool: UntrustedComputePool | undefined
let sharedHostComputePool: UntrustedComputePool | undefined
/** Pools serving another layer's worker entry, keyed by `<lane>:<entry>` (bounded by code constants). */
const routedPools = new Map<string, UntrustedComputePool>()

const HOST_COMPUTE_WORKER_ROLE = 'kovo-host-compute'
const DEFAULT_POST_GRAPH_TASK_TIMEOUT_MS = 10_000

/**
 * C26 W0: host-compute lane width, resolved once per process from `HOST_COMPUTE_POOL_CONCURRENCY_CAP` (one isolate per
 * core up to the registered cap / `KOVO_HOST_COMPUTE_CONCURRENCY`). Exported as structured clamp telemetry.
 */
export const HOST_COMPUTE_POOL_CONCURRENCY: HostComputePoolConcurrency = Object.freeze(
  resolveHostComputePoolConcurrency(cpus().length),
)
let hostComputeClampReported = false

/**
 * Host-compute lane limits shared by repo search, post-ProgramGraph scanners (`R4-H-15`, `R4-H-16`) and the routed
 * discovery-entry `grep_source` scan (C30: concurrent code auditors' greps run off the host event loop, 10s deadline).
 */
const HOST_COMPUTE_POOL_OPTIONS: Readonly<UntrustedComputePoolOptions> = Object.freeze({
  isolation: 'thread',
  maxConcurrency: HOST_COMPUTE_POOL_CONCURRENCY.maxConcurrency,
  defaultTimeoutMs: DEFAULT_POST_GRAPH_TASK_TIMEOUT_MS,
  maxPayloadBytes: MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
  resourceLimits: {
    maxOldGenerationSizeMb: 128,
    maxYoungGenerationSizeMb: 32,
    stackSizeMb: 4,
  },
})

export function getSharedUntrustedComputePool(): UntrustedComputePool {
  if (!sharedPool || sharedPool.stats().closed) {
    sharedPool = new UntrustedComputePool({ isolation: 'thread' })
  }
  return sharedPool
}

/**
 * Shared thread pool dedicated to off-host repo search (`R4-H-15`). Runs isolated worker threads
 * backed by this module with hard wall-clock termination on timeout.
 */
function getSharedHostComputePool(): UntrustedComputePool {
  if (!sharedHostComputePool || sharedHostComputePool.stats().closed) {
    const lane = HOST_COMPUTE_POOL_CONCURRENCY
    if (lane.clamped && !hostComputeClampReported) {
      hostComputeClampReported = true
      const clampDetail = JSON.stringify({
        cores: lane.cores,
        cap: lane.cap,
        maxConcurrency: lane.maxConcurrency,
        source: lane.source,
      })
      console.warn(`[untrusted-compute-pool] host_compute_concurrency_clamped ${clampDetail}`)
    }
    sharedHostComputePool = new UntrustedComputePool({
      ...HOST_COMPUTE_POOL_OPTIONS,
      workerEntry: resolveAppAsset('src/server/runtime/sandbox/untrusted-compute-pool.ts', import.meta.url),
      workerData: { kovoWorkerRole: HOST_COMPUTE_WORKER_ROLE },
    })
  }
  return sharedHostComputePool
}

/**
 * Shared pooled disposable child-process pool (`child_process.fork` + IPC) used for tasks that may
 * invoke native parsers (e.g. `@swc/core` in `js_harvest`) so even a native SIGSEGV/OOM is isolated
 * from the Kovo host process (`R2-H-23`).
 */
export function getSharedUntrustedProcessPool(): UntrustedComputePool {
  if (!sharedProcessPool || sharedProcessPool.stats().closed) {
    sharedProcessPool = new UntrustedComputePool({ isolation: 'process' })
  }
  return sharedProcessPool
}

export async function closeSharedUntrustedProcessPool(): Promise<void> {
  const pool = sharedProcessPool
  sharedProcessPool = undefined
  if (pool) {
    await pool.close()
  }
}

export async function closeSharedUntrustedComputePool(): Promise<void> {
  const pools = [sharedPool, sharedProcessPool, sharedHostComputePool, ...routedPools.values()]
  sharedPool = undefined
  sharedProcessPool = undefined
  sharedHostComputePool = undefined
  routedPools.clear()
  await Promise.allSettled(pools.flatMap(pool => (pool ? [pool.close()] : [])))
}

export function runUntrustedTask<TResult = unknown>(
  kind: UntrustedTaskKind | string,
  payload: unknown,
  opts?: UntrustedTaskOptions,
): Promise<TResult> {
  if (kind === 'js_harvest') {
    return getSharedUntrustedProcessPool().run<TResult>(kind, payload, opts)
  }
  if (kind === 'search_repo') {
    return getSharedHostComputePool().run<TResult>(kind, payload, opts)
  }
  return getSharedUntrustedComputePool().run<TResult>(kind, payload, opts)
}

/**
 * Worker entries of other layers (the discovery task entry) must be app-root-relative
 * `src/server/**\/*-worker-entry.ts` modules; anything else fails closed before a worker spawns.
 */
function admitRoutedWorkerEntry(workerEntry: string): string {
  if (!workerEntry.startsWith('src/server/') || !workerEntry.endsWith('-worker-entry.ts') || workerEntry.includes('..')) {
    throw new Error(`Refusing untrusted compute worker entry outside src/server/**/*-worker-entry.ts: ${workerEntry}`)
  }
  return resolveAppAsset(workerEntry, import.meta.url)
}

function poolForRoute(route: ComputeTaskRoute): UntrustedComputePool {
  if (route.workerEntry === undefined) {
    if (route.lane === 'process') return getSharedUntrustedProcessPool()
    if (route.lane === 'host-compute') return getSharedHostComputePool()
    return getSharedUntrustedComputePool()
  }
  const key = `${route.lane}:${route.workerEntry}`
  const existing = routedPools.get(key)
  if (existing && !existing.stats().closed) return existing
  const workerEntry = admitRoutedWorkerEntry(route.workerEntry)
  const pool = route.lane === 'host-compute'
    ? new UntrustedComputePool({ ...HOST_COMPUTE_POOL_OPTIONS, workerEntry })
    : new UntrustedComputePool({ isolation: route.lane, workerEntry })
  routedPools.set(key, pool)
  return pool
}

registerComputePoolPort({
  run: async <TResult>(kind: string, payload: unknown, opts: UntrustedTaskOptions, route: ComputeTaskRoute) =>
    poolForRoute(route).run<TResult>(kind, payload, {
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxPayloadBytes: opts.maxPayloadBytes
        ?? (route.payloadBudget === 'graph' ? MAX_UNTRUSTED_PAYLOAD_BYTES_CAP : DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES),
    }),
})

/**
 * Parse a Docker Compose YAML document inside an isolated, memory- and wall-clock-bounded
 * `worker_threads` pool (`H-38`). Never forwards `process.env` into the worker.
 */
export function parseComposeInWorker(
  yamlText: string,
  opts: ParseComposeInWorkerOptions = {},
): Promise<ParsedComposeDocument> {
  const safeEnv: Record<string, string | undefined> = {}
  if (opts.env && opts.env !== process.env) {
    for (const [key, val] of Object.entries(opts.env)) {
      if (val === undefined || typeof val === 'string') {
        safeEnv[key] = val
      }
    }
  }
  return runUntrustedTask<ParsedComposeDocument>(
    'parse_compose',
    {
      yamlText,
      options: {
        env: safeEnv,
        ...(opts.maxServices !== undefined ? { maxServices: opts.maxServices } : {}),
        ...(opts.maxBytes !== undefined ? { maxBytes: opts.maxBytes } : {}),
      },
    },
    {
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      ...(opts.maxBytes !== undefined ? { maxPayloadBytes: opts.maxBytes + 4096 } : {}),
    },
  )
}

async function executeHostComputeTask(kind: string, payload: unknown): Promise<unknown> {
  if (kind !== 'search_repo') {
    throw new Error(`Unsupported host-compute worker task kind: ${String(kind)} (registered: search_repo)`)
  }
  const req = (payload ?? {}) as SearchRepoWorkerRequest
  if (!req || typeof req.realTarget !== 'string' || typeof req.query !== 'string') {
    throw new Error('search_repo worker task requires realTarget and query strings')
  }
  return executeSearchRepoScan(req)
}

if (
  !isMainThread
  && workerData
  && typeof workerData === 'object'
  && (workerData as { kovoWorkerRole?: unknown }).kovoWorkerRole === HOST_COMPUTE_WORKER_ROLE
) {
  serveComputeWorkerTasks(executeHostComputeTask)
}
