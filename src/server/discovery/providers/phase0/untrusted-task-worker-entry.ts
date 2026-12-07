/**
 * Discovery-layer worker entry for sandboxed untrusted parsing and repo-scanning tasks
 * (H-33..H-39, R4-H-16). Spawned by the runtime `UntrustedComputePool` (thread and host-compute
 * lanes) through the core `ComputePoolPort`; see `untrusted-tasks.ts` for the typed host wrappers.
 *
 * Runs inside a V8 isolate bounded by `resourceLimits` and terminated on wall-clock timeout. Never
 * reads host `process.env` or executes dynamic code. Heavy analyzers load lazily per task kind.
 */
import { readFileSync, realpathSync, statSync } from 'node:fs'
import { relative, sep } from 'node:path'
import { serveComputeWorkerTasks } from '../../../core/ports/runtime-discovery.ts'
import type { SynthesizeInvariantsInput } from '../../../invariant-synthesizer.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type { MonorepoOriginInput } from '../../graph/program-graph.ts'
import {
  enumerateWorkspaceFiles,
  selectWorkspaceFiles,
  workspaceEnumerationCeiling,
} from '../../workspace-file-budget.ts'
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

/** Directories `grep_source` / `read_source` never descend into (dependency, build, VCS, cache output). */
export const SOURCE_EXCLUDED_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'coverage',
  '.cache',
  'vendor',
  '__pycache__',
])

/** NUL byte in the first 4 KiB: treated as a binary file and never searched or returned. */
export function isLikelyBinarySource(buf: Buffer): boolean {
  const limit = Math.min(buf.length, 4096)
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0) return true
  }
  return false
}

/**
 * One `grep_source` scan over a host-jailed tree (`start` = canonical file or directory inside `canonicalRoot`).
 * Ceilings come from the host (`engine/source-tools.ts`), so the worker lane and the in-process fallback share them.
 */
export interface GrepSourceScanRequest {
  readonly canonicalRoot: string
  readonly start: string
  readonly query: string
  readonly offset: number
  readonly pageSize: number
  readonly maxFiles: number
  readonly maxFileBytes: number
  readonly maxRetained: number
  readonly maxSnippetChars: number
  /** Soft wall-clock budget (ms) below the pool's hard deadline: remaining files are reported as deferred. */
  readonly softDeadlineMs?: number
}

/** Page window + counters of one scan (`reachable` = retained matches, `totalMatches` keeps counting past retention). */
/** A scan the jail refused (typed, never inferred from an error message): `req.start` resolves outside the root. */
export interface GrepSourceScanRefusal {
  readonly refused: 'PATH_OUTSIDE_REPO'
}

export interface GrepSourceScanResult {
  readonly refused?: undefined
  readonly page: readonly string[]
  readonly reachable: number
  readonly totalMatches: number
  readonly filesScanned: number
  readonly filesDeferred: number
  readonly deadlineExceeded: boolean
}

const insideRoot = (root: string, candidate: string): boolean =>
  candidate === root || candidate.startsWith(`${root}${sep}`)

/**
 * Prioritized, fair-shared scan (`selectWorkspaceFiles`) of every eligible file under `req.start`. `matchLine` defaults
 * to the case-insensitive literal matcher; `halt` lets a step-budgeted matcher stop the scan early. A `req.start` that
 * escapes `req.canonicalRoot` (realpath re-checked here, defence in depth) is a typed `PATH_OUTSIDE_REPO` refusal;
 * throws only when `req.start` cannot be traversed.
 */
export function scanGrepSourceTree(
  req: GrepSourceScanRequest,
  matchLine?: (line: string) => boolean,
  halt: () => boolean = () => false,
): GrepSourceScanResult | GrepSourceScanRefusal {
  const root = realpathSync(req.canonicalRoot),
    start = realpathSync(req.start)
  if (!insideRoot(root, start)) return { refused: 'PATH_OUTSIDE_REPO' }
  const needle = req.query.toLowerCase()
  const match = matchLine ?? ((line: string): boolean => line.toLowerCase().includes(needle))
  const deadline =
    req.softDeadlineMs !== undefined ? Date.now() + req.softDeadlineMs : Number.POSITIVE_INFINITY
  const retained: string[] = []
  let filesScanned = 0,
    filesDeferred = 0,
    totalMatches = 0,
    deadlineExceeded = false
  const scanFile = (realFile: string): void => {
    if (filesScanned >= req.maxFiles || halt()) return
    let buf: Buffer
    try {
      const st = statSync(realFile)
      if (!st.isFile() || st.size > req.maxFileBytes) return
      buf = readFileSync(realFile)
    } catch {
      return
    } // unreadable / vanished file: skipped like any ineligible file
    if (isLikelyBinarySource(buf)) return
    filesScanned += 1
    const rel = relative(root, realFile).split(sep).join('/')
    const lines = buf.toString('utf8').split('\n')
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!.endsWith('\r') ? lines[i]!.slice(0, -1) : lines[i]! // CRLF: `$` must match before the \r
      if (!match(line)) continue
      totalMatches += 1
      if (retained.length < req.maxRetained)
        retained.push(`${rel}:${i + 1}: ${line.trim().slice(0, req.maxSnippetChars)}`)
    }
  }
  const st = statSync(start)
  if (st.isFile()) scanFile(start)
  else if (st.isDirectory()) {
    const walk = enumerateWorkspaceFiles(start, {
      maxEntries: workspaceEnumerationCeiling(req.maxFiles),
      includeDir: name => !SOURCE_EXCLUDED_DIRS.has(name) && !name.startsWith('.'),
      includeFile: (_name, _rel, size) => size <= req.maxFileBytes,
    })
    const picked = selectWorkspaceFiles(walk.entries, req.maxFiles)
    if (walk.enumerationCapped || picked.deferred > 0)
      filesDeferred = picked.deferred + (walk.enumerationCapped ? 1 : 0)
    for (let i = 0; i < picked.selected.length; i += 1) {
      if (Date.now() > deadline) {
        deadlineExceeded = true
        filesDeferred += picked.selected.length - i
        break
      }
      const entry = picked.selected[i]!
      if (insideRoot(root, entry.full)) scanFile(entry.full)
    }
  }
  return {
    page: retained.slice(req.offset, req.offset + req.pageSize),
    reachable: retained.length,
    totalMatches,
    filesScanned,
    filesDeferred,
    deadlineExceeded,
  }
}

function admitGrepSourceRequest(payload: unknown): GrepSourceScanRequest {
  const req = (payload ?? {}) as Partial<GrepSourceScanRequest> & { regex?: unknown }
  if (
    typeof req.canonicalRoot !== 'string' ||
    typeof req.start !== 'string' ||
    typeof req.query !== 'string'
  ) {
    throw new Error('grep_source worker task requires canonicalRoot, start and query strings')
  }
  // The worker lane runs literal scans only: regex patterns compile host-side to a step-budgeted VM.
  if (req.regex === true) throw new Error('grep_source worker task does not accept regex patterns')
  const counts = [
    req.offset,
    req.pageSize,
    req.maxFiles,
    req.maxFileBytes,
    req.maxRetained,
    req.maxSnippetChars,
  ]
  if (!counts.every(n => typeof n === 'number' && Number.isInteger(n) && n >= 0)) {
    throw new Error('grep_source worker task requires non-negative integer page and ceiling fields')
  }
  return req as GrepSourceScanRequest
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
    case 'grep_source':
      return scanGrepSourceTree(admitGrepSourceRequest(payload))
    default:
      throw new Error(`Unsupported discovery compute task kind: ${String(kind)}`)
  }
}

serveComputeWorkerTasks(executeDiscoveryTask)
