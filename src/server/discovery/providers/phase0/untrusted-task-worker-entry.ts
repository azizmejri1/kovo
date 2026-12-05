/**
 * Discovery-layer worker entry for sandboxed untrusted parsing and repo-scanning tasks
 * (H-33..H-39, R4-H-16). Spawned by the runtime `UntrustedComputePool` (thread and host-compute
 * lanes) through the core `ComputePoolPort`; see `untrusted-tasks.ts` for the typed host wrappers.
 *
 * Runs inside a V8 isolate bounded by `resourceLimits` and terminated on wall-clock timeout. Never
 * reads host `process.env` or executes dynamic code. Heavy analyzers load lazily per task kind.
 */
import { serveComputeWorkerTasks } from '../../../core/ports/runtime-discovery.ts'
import type { SynthesizeInvariantsInput } from '../../../invariant-synthesizer.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type { MonorepoOriginInput } from '../../graph/program-graph.ts'
import { extractHtmlLinksAndScripts, parseJsonOrYaml } from './surface-parsers.ts'

const MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
const MAX_HTML_BYTES = 2 * 1024 * 1024
const MAX_PROGRAM_GRAPH_BYTES = 24 * 1024 * 1024

interface ParseDocumentPayload {
  text: string
  maxBytes?: number
}

interface ExtractHtmlPayload {
  html: string
  origin: string
  maxBytes?: number
}

interface ExtractProgramGraphPayload {
  files?: ReadonlyArray<{ path: string; content: string }>
  repo?: string
  maxFileBytes?: number
  staticSnapshot?: StaticWorkspaceSnapshot
}

/** Caller-requested byte ceiling, clamped to the task's hard ceiling. */
function admitTextBytes(
  text: string,
  requested: number | undefined,
  ceiling: number,
  label: string,
): void {
  const maxBytes =
    typeof requested === 'number' && Number.isFinite(requested) && requested > 0
      ? Math.min(requested, ceiling)
      : ceiling
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`${label} exceeds maximum size of ${maxBytes} bytes`)
  }
}

function admitProgramGraphPayload(req: ExtractProgramGraphPayload): void {
  if (!req || (!Array.isArray(req.files) && !req.staticSnapshot)) {
    throw new Error('extract_program_graph requires files or staticSnapshot')
  }
  if (!Array.isArray(req.files)) return
  let totalBytes = 0
  for (const file of req.files) {
    if (!file || typeof file.path !== 'string' || typeof file.content !== 'string') {
      throw new Error('extract_program_graph files entries must have string path and content')
    }
    totalBytes += Buffer.byteLength(file.content, 'utf8')
    if (totalBytes > MAX_PROGRAM_GRAPH_BYTES) {
      throw new Error(
        `extract_program_graph input exceeds maximum size of ${MAX_PROGRAM_GRAPH_BYTES} bytes`,
      )
    }
  }
}

async function executeDiscoveryTask(kind: string, payload: unknown): Promise<unknown> {
  switch (kind) {
    case 'parse_json_or_yaml': {
      const req = (payload ?? {}) as ParseDocumentPayload
      if (typeof req.text !== 'string') {
        throw new Error('Document input text must be a string')
      }
      admitTextBytes(req.text, req.maxBytes, MAX_DOCUMENT_BYTES, 'Document input')
      return parseJsonOrYaml(req.text)
    }
    case 'extract_html': {
      const req = (payload ?? {}) as ExtractHtmlPayload
      if (typeof req.html !== 'string' || typeof req.origin !== 'string') {
        throw new Error('extract_html requires html and origin strings')
      }
      admitTextBytes(req.html, req.maxBytes, MAX_HTML_BYTES, 'HTML input')
      return extractHtmlLinksAndScripts(req.html, req.origin)
    }
    case 'extract_program_graph':
    case 'build_program_graph': {
      const req = (payload ?? {}) as ExtractProgramGraphPayload
      admitProgramGraphPayload(req)
      const { extractProgramGraph } = await import('../../graph/program-graph.ts')
      return extractProgramGraph(req)
    }
    case 'synthesize_invariants': {
      const req = (payload ?? {}) as SynthesizeInvariantsInput
      if (!req || typeof req.mode !== 'string') {
        throw new Error(
          'synthesize_invariants worker task requires a valid SynthesizeInvariantsInput',
        )
      }
      const { synthesizeInvariants } = await import('../../../invariant-synthesizer.ts')
      return synthesizeInvariants(req)
    }
    case 'map_services_to_origins': {
      const req = (payload ?? {}) as MonorepoOriginInput
      if (!req || !Array.isArray(req.services) || !Array.isArray(req.origins)) {
        throw new Error('map_services_to_origins worker task requires services and origins arrays')
      }
      const { mapServicesToOrigins } = await import('../../graph/program-graph.ts')
      return mapServicesToOrigins(req)
    }
    case 'extract_static_framework_routes': {
      const req = (payload ?? {}) as { reposDir?: string; staticSnapshot?: StaticWorkspaceSnapshot }
      const { extractStaticFrameworkRoutes } = await import('../phase0-recon.ts')
      return extractStaticFrameworkRoutes(
        typeof req?.reposDir === 'string' ? req.reposDir : '',
        req?.staticSnapshot,
      )
    }
    default:
      throw new Error(`Unsupported discovery compute task kind: ${String(kind)}`)
  }
}

serveComputeWorkerTasks(executeDiscoveryTask)
