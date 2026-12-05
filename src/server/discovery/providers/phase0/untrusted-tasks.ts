/**
 * Typed sandboxed discovery tasks (H-33..H-39, R4-H-16).
 *
 * Untrusted target bytes (HTML pages, OpenAPI/route-map documents, JS bundles) and repository
 * sources (ProgramGraph, invariant synthesis, compose/ingress origin mapping, static framework
 * routes) are parsed off the host event loop inside the runtime `UntrustedComputePool`, reached
 * through the core `ComputePoolPort`. Discovery task kinds are served by the discovery-layer
 * worker entry (`untrusted-task-worker-entry.ts`); `js_harvest` stays on the runtime process lane
 * so native parser crashes are isolated in a disposable child process (`R2-H-23`).
 */
import {
  runComputeTask,
  type ComputeTaskRoute,
  type UntrustedTaskOptions,
} from '../../../core/ports/runtime-discovery.ts'
import type {
  SynthesizeInvariantsInput,
  SynthesizeInvariantsResult,
} from '../../../invariant-synthesizer.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type {
  MonorepoOriginInput,
  ProgramGraph,
  ServiceOriginMapping,
} from '../../graph/program-graph.ts'
import type { ExtractedHtmlSurface } from './surface-parsers.ts'
import type { StaticExtractedRoute, StaticServerActionHint } from './types.ts'

const DISCOVERY_TASK_WORKER_ENTRY =
  'src/server/discovery/providers/phase0/untrusted-task-worker-entry.ts'

const SURFACE_PARSE_ROUTE: ComputeTaskRoute = Object.freeze({
  lane: 'thread',
  workerEntry: DISCOVERY_TASK_WORKER_ENTRY,
})
const PROGRAM_GRAPH_ROUTE: ComputeTaskRoute = Object.freeze({
  lane: 'thread',
  workerEntry: DISCOVERY_TASK_WORKER_ENTRY,
  payloadBudget: 'graph',
})
const POST_GRAPH_ROUTE: ComputeTaskRoute = Object.freeze({
  lane: 'host-compute',
  workerEntry: DISCOVERY_TASK_WORKER_ENTRY,
  payloadBudget: 'graph',
})
const JS_HARVEST_ROUTE: ComputeTaskRoute = Object.freeze({ lane: 'process' })

/** Parse untrusted JSON or YAML-like text (OpenAPI / route-map) inside the bounded worker pool. */
export function parseJsonOrYamlInWorker(
  rawBody: string,
  opts: UntrustedTaskOptions & { maxBytes?: number } = {},
): Promise<unknown> {
  const { maxBytes, ...taskOpts } = opts
  return runComputeTask<unknown>(
    'parse_json_or_yaml',
    { text: rawBody, ...(maxBytes !== undefined ? { maxBytes } : {}) },
    taskOpts,
    SURFACE_PARSE_ROUTE,
  )
}

/** Run `jsHarvest` on untrusted JS bundle / source-map content inside the bounded worker pool. */
export function jsHarvestInWorker(
  content: string,
  sourceName = '',
  options?: Record<string, unknown>,
  taskOpts: UntrustedTaskOptions = {},
): Promise<Record<string, unknown>> {
  return runComputeTask<Record<string, unknown>>(
    'js_harvest',
    { content, sourceName, ...(options ? { options } : {}) },
    taskOpts,
    JS_HARVEST_ROUTE,
  )
}

/** Extract links, scripts, forms, and inputs from untrusted HTML inside the bounded worker pool. */
export function extractHtmlLinksAndScriptsInWorker(
  html: string,
  origin: string,
  opts: UntrustedTaskOptions & { maxBytes?: number } = {},
): Promise<ExtractedHtmlSurface> {
  const { maxBytes, ...taskOpts } = opts
  return runComputeTask<ExtractedHtmlSurface>(
    'extract_html',
    { html, origin, ...(maxBytes !== undefined ? { maxBytes } : {}) },
    taskOpts,
    SURFACE_PARSE_ROUTE,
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
  return runComputeTask<ProgramGraph>('extract_program_graph', input, opts, PROGRAM_GRAPH_ROUTE)
}

export interface StaticFrameworkRoutesWorkerResult {
  routes: StaticExtractedRoute[]
  frameworks: string[]
  serverActions: StaticServerActionHint[]
}

/**
 * Run `synthesizeInvariants` off the host event loop on the host-compute lane with a hard
 * wall-clock deadline (`R4-H-16`).
 */
export function synthesizeInvariantsInWorker(
  input: SynthesizeInvariantsInput,
  opts: UntrustedTaskOptions = {},
): Promise<SynthesizeInvariantsResult> {
  return runComputeTask<SynthesizeInvariantsResult>(
    'synthesize_invariants',
    input,
    opts,
    POST_GRAPH_ROUTE,
  )
}

/**
 * Run `mapServicesToOrigins` (compose, k8s ingress, and Dockerfile `EXPOSE` scanning) off the
 * host event loop on the host-compute lane with a hard wall-clock deadline (`R4-H-16`).
 */
export function mapServicesToOriginsInWorker(
  input: MonorepoOriginInput,
  opts: UntrustedTaskOptions = {},
): Promise<ServiceOriginMapping[]> {
  return runComputeTask<ServiceOriginMapping[]>(
    'map_services_to_origins',
    input,
    opts,
    POST_GRAPH_ROUTE,
  )
}

/**
 * Run `extractStaticFrameworkRoutes` off the host event loop on the host-compute lane with a
 * hard wall-clock deadline (`R4-H-16`).
 */
export function extractStaticFrameworkRoutesInWorker(
  input: {
    reposDir: string
    staticSnapshot?: StaticWorkspaceSnapshot
  },
  opts: UntrustedTaskOptions = {},
): Promise<StaticFrameworkRoutesWorkerResult> {
  return runComputeTask<StaticFrameworkRoutesWorkerResult>(
    'extract_static_framework_routes',
    input,
    opts,
    POST_GRAPH_ROUTE,
  )
}

// Unified off-host post-graph registry keeping all three entrypoints wired in-module while the
// remaining host callers (`phase0-recon.ts` static routes, WS-10 invariant seeding) migrate onto them.
const POST_GRAPH_WORKER_ENTRYPOINTS = Object.freeze({
  synthesize_invariants: synthesizeInvariantsInWorker,
  map_services_to_origins: mapServicesToOriginsInWorker,
  extract_static_framework_routes: extractStaticFrameworkRoutesInWorker,
})
