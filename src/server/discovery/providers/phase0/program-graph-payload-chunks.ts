/**
 * Byte-budgeted ProgramGraph worker handoff for large repositories.
 *
 * The untrusted-compute pool rejects any structured-clone payload above its 32 MiB physical cap,
 * so a single large polyglot repo (where per-repo partitioning yields one bucket) used to fail
 * `extract_program_graph` outright and leave `phase0.code_slices` with zero slices. This module
 * estimates the source payload on the host and, when it exceeds the inline budget, splits the
 * files into deterministic path-ordered chunks (repo first, then cumulative bytes), extracts each
 * chunk in its own worker task, and merges the graphs losslessly. Every chunked run reports
 * structured telemetry (payload bytes, chunk count, skipped chunks/files) instead of a silent drop.
 */
import { UntrustedComputeAbortedError } from '../../../core/ports/runtime-discovery.ts'
import type { ProgramGraph } from '../../graph/program-graph.ts'
import { runBoundedPool } from '../phase0-concurrency.ts'
import { mergeProgramGraphs, partitionSourceFilesByRepo } from './program-graph-merge.ts'
import { extractProgramGraphInWorker } from './untrusted-tasks.ts'

type SourceFile = { path: string; content: string }

// kovo-cap: physical:UNTRUSTED_PAYLOAD_IPC_GUARD — inline worker payload budget, 8 MiB under the 32 MiB pool cap.
export const PROGRAM_GRAPH_WORKER_PAYLOAD_BUDGET_BYTES = 24 * 1024 * 1024
// kovo-cap: physical:UNTRUSTED_PAYLOAD_ESTIMATE_OOM_GUARD — files per chunk, under the pool's 200k-node estimate walk.
const CHUNK_FILE_CEILING = 40_000
/** Per-file structured-clone overhead the pool estimator charges (object + `path`/`content` keys). */
const FILE_ENVELOPE_BYTES = 16 + 4 + 7 + 8
const CHUNK_WORKER_CONCURRENCY = 2

export interface ProgramGraphPayloadChunk {
  repo: string
  files: SourceFile[]
  bytes: number
}

export interface ProgramGraphChunkTelemetry {
  payloadBytes: number
  budgetBytes: number
  chunks: number
  extractedChunks: number
  skippedChunks: number
  skippedFiles: number
}

export function sourceFilePayloadBytes(file: SourceFile): number {
  return (
    FILE_ENVELOPE_BYTES +
    Buffer.byteLength(file.path, 'utf8') +
    Buffer.byteLength(file.content, 'utf8')
  )
}

/** Host-side estimate of the `extract_program_graph` payload (mirrors the pool's byte estimator). */
export function estimateSourceFilesPayloadBytes(files: readonly SourceFile[]): number {
  let total = 64
  for (const file of files) total += sourceFilePayloadBytes(file)
  return total
}

/**
 * Deterministically split source files into chunks that each fit `budgetBytes`: grouped by mounted
 * repo, path-sorted so sibling modules stay together, then cut on cumulative bytes / file count.
 * A single file larger than the budget gets its own chunk (the pool then rejects only that chunk).
 */
export function chunkSourceFilesByPayloadBudget(
  files: readonly SourceFile[],
  mountedRepos: readonly string[],
  budgetBytes: number = PROGRAM_GRAPH_WORKER_PAYLOAD_BUDGET_BYTES,
): ProgramGraphPayloadChunk[] {
  const budget = Math.max(1024, Math.floor(budgetBytes))
  const chunks: ProgramGraphPayloadChunk[] = []
  for (const bucket of partitionSourceFilesByRepo(files, mountedRepos)) {
    const sorted = [...bucket.files].sort((a, b) =>
      a.path < b.path ? -1 : a.path > b.path ? 1 : 0,
    )
    let current: ProgramGraphPayloadChunk = { repo: bucket.repo, files: [], bytes: 64 }
    for (const file of sorted) {
      const bytes = sourceFilePayloadBytes(file)
      const full = current.bytes + bytes > budget || current.files.length >= CHUNK_FILE_CEILING
      if (current.files.length > 0 && full) {
        chunks.push(current)
        current = { repo: bucket.repo, files: [], bytes: 64 }
      }
      current.files.push(file)
      current.bytes += bytes
    }
    if (current.files.length > 0) chunks.push(current)
  }
  return chunks
}

export type ProgramGraphWorkerExtract = (
  input: { files: SourceFile[]; repo?: string },
  opts: { timeoutMs: number; signal?: AbortSignal },
) => Promise<ProgramGraph>

/**
 * Extract a ProgramGraph across byte-budgeted worker chunks and merge the parts in chunk order.
 * Failed chunks are skipped with a structured warning; throws only when every chunk failed or the
 * run was aborted, so one hostile file can never zero out the whole workspace graph.
 */
export async function extractProgramGraphInPayloadChunks(input: {
  files: readonly SourceFile[]
  mountedRepos: readonly string[]
  repoLabel?: string
  timeoutMs: number
  signal?: AbortSignal
  budgetBytes?: number
  extract?: ProgramGraphWorkerExtract
}): Promise<{ graph: ProgramGraph; telemetry: ProgramGraphChunkTelemetry }> {
  const budgetBytes = input.budgetBytes ?? PROGRAM_GRAPH_WORKER_PAYLOAD_BUDGET_BYTES
  const extract = input.extract ?? extractProgramGraphInWorker
  const chunks = chunkSourceFilesByPayloadBudget(input.files, input.mountedRepos, budgetBytes)
  const parts: Array<ProgramGraph | undefined> = Array.from({ length: chunks.length })
  const failures: string[] = []
  let skippedFiles = 0
  await runBoundedPool(
    chunks,
    CHUNK_WORKER_CONCURRENCY,
    async (chunk, index) => {
      if (input.signal?.aborted) return
      try {
        parts[index] = await extract(
          { files: chunk.files, repo: chunk.repo },
          { timeoutMs: input.timeoutMs, signal: input.signal },
        )
      } catch (err) {
        if (input.signal?.aborted || err instanceof UntrustedComputeAbortedError) throw err
        skippedFiles += chunk.files.length
        const msg = err instanceof Error ? err.message : String(err)
        failures.push(
          `ProgramGraph chunk ${index + 1}/${chunks.length} (${chunk.files.length} files) skipped: ${msg}`,
        )
      }
    },
    () => Boolean(input.signal?.aborted),
  )
  if (input.signal?.aborted) throw new UntrustedComputeAbortedError()
  const extracted = parts.filter((part): part is ProgramGraph => part !== undefined)
  if (extracted.length === 0) {
    throw new Error(failures[0] ?? 'ProgramGraph chunked worker extraction produced no graph')
  }
  const telemetry: ProgramGraphChunkTelemetry = {
    payloadBytes: estimateSourceFilesPayloadBytes(input.files),
    budgetBytes,
    chunks: chunks.length,
    extractedChunks: extracted.length,
    skippedChunks: chunks.length - extracted.length,
    skippedFiles,
  }
  const merged = mergeProgramGraphs(extracted, input.repoLabel)
  const summary =
    `ProgramGraph payload ${telemetry.payloadBytes} B exceeded the ${budgetBytes} B worker IPC budget; ` +
    `extracted ${telemetry.extractedChunks}/${telemetry.chunks} byte-budgeted chunks ` +
    `(skippedChunks=${telemetry.skippedChunks}, skippedFiles=${telemetry.skippedFiles}).`
  return {
    graph: { ...merged, warnings: [...merged.warnings, summary, ...failures.sort()] },
    telemetry,
  }
}
