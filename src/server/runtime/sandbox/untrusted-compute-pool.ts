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
import { isMainThread, parentPort, workerData } from 'node:worker_threads'
import { resolveAppAsset } from '../app-paths.ts'
import type { ParsedComposeDocument } from '../../compose-parse.ts'
import type { SynthesizeInvariantsInput, SynthesizeInvariantsResult } from '../../invariant-synthesizer.ts'
import type { StaticExtractedRoute, StaticServerActionHint } from '../../discovery/providers/phase0-recon.ts'
import type { MonorepoOriginInput, ProgramGraph, ServiceOriginMapping } from '../../discovery/graph/program-graph.ts'
import type { StaticWorkspaceSnapshot } from '../../static-workspace-snapshot.ts'
import {
  DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
  MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
  type ParseComposeInWorkerOptions,
  type UntrustedTaskKind,
  type UntrustedTaskOptions,
  type WorkerTaskRequest,
  type WorkerTaskResponse,
} from './untrusted-compute-pool-contract.ts'
import { UntrustedComputePool } from './untrusted-compute-pool-core.ts'
import type { ExtractedHtmlSurface } from './untrusted-compute-pool-parsers.ts'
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
export type { ExtractedHtmlSurface } from './untrusted-compute-pool-parsers.ts'
export {
  extractHtmlLinksAndScripts,
  parseJsonOrYaml,
  parseYamlLikeDocument,
  sanitizeSameOriginPath,
} from './untrusted-compute-pool-parsers.ts'
export type {
  SearchRepoTruncationReason,
  SearchRepoWorkerRequest,
  SearchRepoWorkerResult,
} from './untrusted-compute-pool-search-repo.ts'
export { executeSearchRepoScan } from './untrusted-compute-pool-search-repo.ts'

let sharedPool: UntrustedComputePool | undefined
let sharedProcessPool: UntrustedComputePool | undefined
let sharedHostComputePool: UntrustedComputePool | undefined

const HOST_COMPUTE_TASK_KINDS = new Set<string>([
  'search_repo',
  'synthesize_invariants',
  'map_services_to_origins',
  'extract_static_framework_routes',
])

const HOST_COMPUTE_WORKER_ROLE = 'kovo-host-compute'
const DEFAULT_POST_GRAPH_TASK_TIMEOUT_MS = 10_000

export function getSharedUntrustedComputePool(): UntrustedComputePool {
  if (!sharedPool || sharedPool.stats().closed) {
    sharedPool = new UntrustedComputePool({ isolation: 'thread' })
  }
  return sharedPool
}

/**
 * Shared thread pool dedicated to off-host repo search & post-ProgramGraph repo-content scanners
 * (`R4-H-15`, `R4-H-16`). Runs isolated worker threads backed by this module with hard wall-clock
 * termination on timeout.
 */
function getSharedHostComputePool(): UntrustedComputePool {
  if (!sharedHostComputePool || sharedHostComputePool.stats().closed) {
    sharedHostComputePool = new UntrustedComputePool({
      isolation: 'thread',
      maxConcurrency: 4,
      defaultTimeoutMs: DEFAULT_POST_GRAPH_TASK_TIMEOUT_MS,
      maxPayloadBytes: MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
      resourceLimits: {
        maxOldGenerationSizeMb: 128,
        maxYoungGenerationSizeMb: 32,
        stackSizeMb: 4,
      },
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
  const threadPool = sharedPool
  const procPool = sharedProcessPool
  const hostComputePool = sharedHostComputePool
  sharedPool = undefined
  sharedProcessPool = undefined
  sharedHostComputePool = undefined
  await Promise.allSettled([
    ...(threadPool ? [threadPool.close()] : []),
    ...(procPool ? [procPool.close()] : []),
    ...(hostComputePool ? [hostComputePool.close()] : []),
  ])
}

export function runUntrustedTask<TResult = unknown>(
  kind: UntrustedTaskKind | string,
  payload: unknown,
  opts?: UntrustedTaskOptions,
): Promise<TResult> {
  if (kind === 'js_harvest') {
    return getSharedUntrustedProcessPool().run<TResult>(kind, payload, opts)
  }
  if (HOST_COMPUTE_TASK_KINDS.has(kind)) {
    return getSharedHostComputePool().run<TResult>(kind, payload, opts)
  }
  return getSharedUntrustedComputePool().run<TResult>(kind, payload, opts)
}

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

/** Parse untrusted JSON or YAML-like text (OpenAPI / route-map) inside the bounded worker pool. */
export function parseJsonOrYamlInWorker(
  rawBody: string,
  opts: UntrustedTaskOptions & { maxBytes?: number } = {},
): Promise<unknown> {
  return runUntrustedTask<unknown>(
    'parse_json_or_yaml',
    {
      text: rawBody,
      ...(opts.maxBytes !== undefined ? { maxBytes: opts.maxBytes } : {}),
    },
    {
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxPayloadBytes: opts.maxPayloadBytes ?? DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
    },
  )
}

/** Run `jsHarvest` on untrusted JS bundle / source-map content inside the bounded worker pool. */
export function jsHarvestInWorker(
  content: string,
  sourceName = '',
  options?: Record<string, unknown>,
  taskOpts: UntrustedTaskOptions = {},
): Promise<Record<string, unknown>> {
  return runUntrustedTask<Record<string, unknown>>(
    'js_harvest',
    {
      content,
      sourceName,
      ...(options ? { options } : {}),
    },
    {
      timeoutMs: taskOpts.timeoutMs,
      signal: taskOpts.signal,
      maxPayloadBytes: taskOpts.maxPayloadBytes ?? DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
    },
  )
}

/** Extract links, scripts, forms, and inputs from untrusted HTML inside the bounded worker pool. */
export function extractHtmlLinksAndScriptsInWorker(
  html: string,
  origin: string,
  opts: UntrustedTaskOptions & { maxBytes?: number } = {},
): Promise<ExtractedHtmlSurface> {
  return runUntrustedTask<ExtractedHtmlSurface>(
    'extract_html',
    {
      html,
      origin,
      ...(opts.maxBytes !== undefined ? { maxBytes: opts.maxBytes } : {}),
    },
    {
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxPayloadBytes: opts.maxPayloadBytes ?? DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
    },
  )
}

/** Build a cross-framework `ProgramGraph` from untrusted repository source files inside the bounded worker pool. */
export function extractProgramGraphInWorker(
  input: {
    files?: ReadonlyArray<{ path: string; content: string }>
    repo?: string
    maxFileBytes?: number
  },
  opts: UntrustedTaskOptions = {},
): Promise<ProgramGraph> {
  return runUntrustedTask<ProgramGraph>(
    'extract_program_graph',
    input,
    {
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxPayloadBytes: opts.maxPayloadBytes ?? MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
    },
  )
}

// ===========================================================================
// R4-H-16: Off-host post-ProgramGraph pipeline workers (repo search lives in
// `untrusted-compute-pool-search-repo.ts`)
// ===========================================================================

export interface StaticFrameworkRoutesWorkerResult {
  routes: StaticExtractedRoute[]
  frameworks: string[]
  serverActions: StaticServerActionHint[]
}

/**
 * Run `synthesizeInvariants` off the host event loop inside `UntrustedComputePool` with a hard
 * wall-clock deadline (`R4-H-16`). Authoritative worker API for `exec-recon-planner.ts` (WS-10).
 */
export function synthesizeInvariantsInWorker(
  input: SynthesizeInvariantsInput,
  opts: UntrustedTaskOptions = {},
): Promise<SynthesizeInvariantsResult> {
  return runUntrustedTask<SynthesizeInvariantsResult>(
    'synthesize_invariants',
    input,
    {
      timeoutMs: opts.timeoutMs ?? DEFAULT_POST_GRAPH_TASK_TIMEOUT_MS,
      signal: opts.signal,
      maxPayloadBytes: opts.maxPayloadBytes ?? MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
    },
  )
}

/**
 * Run `mapServicesToOrigins` (compose, k8s ingress, and Dockerfile `EXPOSE` scanning) off the
 * host event loop inside `UntrustedComputePool` with a hard wall-clock deadline (`R4-H-16`).
 */
export function mapServicesToOriginsInWorker(
  input: MonorepoOriginInput,
  opts: UntrustedTaskOptions = {},
): Promise<ServiceOriginMapping[]> {
  return runUntrustedTask<ServiceOriginMapping[]>(
    'map_services_to_origins',
    input,
    {
      timeoutMs: opts.timeoutMs ?? DEFAULT_POST_GRAPH_TASK_TIMEOUT_MS,
      signal: opts.signal,
      maxPayloadBytes: opts.maxPayloadBytes ?? MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
    },
  )
}

/**
 * Run `extractStaticFrameworkRoutes` off the host event loop inside `UntrustedComputePool` with a
 * hard wall-clock deadline (`R4-H-16`).
 */
export function extractStaticFrameworkRoutesInWorker(
  input: {
    reposDir: string
    staticSnapshot?: StaticWorkspaceSnapshot
  },
  opts: UntrustedTaskOptions = {},
): Promise<StaticFrameworkRoutesWorkerResult> {
  return runUntrustedTask<StaticFrameworkRoutesWorkerResult>(
    'extract_static_framework_routes',
    input,
    {
      timeoutMs: opts.timeoutMs ?? DEFAULT_POST_GRAPH_TASK_TIMEOUT_MS,
      signal: opts.signal,
      maxPayloadBytes: opts.maxPayloadBytes ?? MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
    },
  )
}

// Unified post-graph worker registry keeping all three off-host pipeline entrypoints wired in-module
// while external callers (WS-10 `exec-recon-planner.ts` / `phase0-recon.ts`) migrate onto them.
const POST_GRAPH_WORKER_ENTRYPOINTS = {
  synthesize_invariants: synthesizeInvariantsInWorker,
  map_services_to_origins: mapServicesToOriginsInWorker,
  extract_static_framework_routes: extractStaticFrameworkRoutesInWorker,
} as const

async function executeHostComputeTask(kind: string, payload: unknown): Promise<unknown> {
  switch (kind) {
    case 'search_repo': {
      const req = (payload ?? {}) as SearchRepoWorkerRequest
      if (!req || typeof req.realTarget !== 'string' || typeof req.query !== 'string') {
        throw new Error('search_repo worker task requires realTarget and query strings')
      }
      return executeSearchRepoScan(req)
    }
    case 'synthesize_invariants': {
      const req = (payload ?? {}) as SynthesizeInvariantsInput
      if (!req || typeof req.mode !== 'string') {
        throw new Error('synthesize_invariants worker task requires a valid SynthesizeInvariantsInput')
      }
      const { synthesizeInvariants } = await import('../../invariant-synthesizer.ts')
      return synthesizeInvariants(req)
    }
    case 'map_services_to_origins': {
      const req = (payload ?? {}) as MonorepoOriginInput
      if (!req || !Array.isArray(req.services) || !Array.isArray(req.origins)) {
        throw new Error('map_services_to_origins worker task requires services and origins arrays')
      }
      const { mapServicesToOrigins } = await import('../../discovery/graph/program-graph.ts')
      return mapServicesToOrigins(req)
    }
    case 'extract_static_framework_routes': {
      const req = (payload ?? {}) as { reposDir?: string; staticSnapshot?: StaticWorkspaceSnapshot }
      const { extractStaticFrameworkRoutes } = await import('../../discovery/providers/phase0-recon.ts')
      return extractStaticFrameworkRoutes(typeof req?.reposDir === 'string' ? req.reposDir : '', req?.staticSnapshot)
    }
    default:
      throw new Error(`Unsupported host-compute worker task kind: ${String(kind)} (registered: ${Object.keys(POST_GRAPH_WORKER_ENTRYPOINTS).join(', ')})`)
  }
}

function serializeHostComputeError(err: unknown): NonNullable<WorkerTaskResponse['error']> {
  if (err instanceof Error) {
    return { name: err.name || 'Error', message: err.message }
  }
  return { name: 'Error', message: String(err) }
}

if (
  !isMainThread
  && parentPort
  && workerData
  && typeof workerData === 'object'
  && (workerData as { kovoWorkerRole?: unknown }).kovoWorkerRole === HOST_COMPUTE_WORKER_ROLE
) {
  const port = parentPort
  port.on('message', (msg: WorkerTaskRequest) => {
    void (async () => {
      try {
        const result = await executeHostComputeTask(msg.kind, msg.payload)
        const response: WorkerTaskResponse = { id: msg.id, ok: true, result }
        port.postMessage(response)
      } catch (err) {
        const response: WorkerTaskResponse = {
          id: msg.id,
          ok: false,
          error: serializeHostComputeError(err),
        }
        port.postMessage(response)
      }
    })()
  })
}
