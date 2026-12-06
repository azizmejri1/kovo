/**
 * Large single-repo workspaces must never zero out `phase0.code_slices` by overflowing the
 * untrusted-compute IPC payload cap: the ProgramGraph worker handoff splits the source payload into
 * deterministic byte-budgeted chunks, merges the parts, and reports structured chunk telemetry.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { extractProgramGraph } from '../src/server/discovery/graph/program-graph.ts'
import {
  PROGRAM_GRAPH_WORKER_PAYLOAD_BUDGET_BYTES,
  chunkSourceFilesByPayloadBudget,
  estimateSourceFilesPayloadBytes,
  extractProgramGraphInPayloadChunks,
  type ProgramGraphWorkerExtract,
} from '../src/server/discovery/providers/phase0/program-graph-payload-chunks.ts'
import { MAX_UNTRUSTED_PAYLOAD_BYTES_CAP } from '../src/server/runtime/sandbox/untrusted-compute-pool-contract.ts'

const BUDGET = 64 * 1024

/** One mounted repo whose total source payload is ~4x the inline budget (padding = vendored bulk). */
function syntheticLargeRepo(): Array<{ path: string; content: string }> {
  const files: Array<{ path: string; content: string }> = []
  for (let f = 0; f < 32; f += 1) {
    const lines = ["import express from 'express'", 'const app = express()']
    for (let r = 0; r < 5; r += 1) {
      const i = f * 5 + r
      lines.push(
        `export async function handler${i}(req: any, res: any) {`,
        `  return res.json(await db.query("SELECT * FROM t${i} WHERE id = " + req.params.id))`,
        '}',
        `app.get('/api/r${i}/:id', handler${i})`,
      )
    }
    lines.push(`// ${'x'.repeat(8 * 1024)}`)
    files.push({
      path: `bigapp/src/routes/mod${String(f).padStart(2, '0')}.ts`,
      content: lines.join('\n'),
    })
  }
  return files
}

/** In-process stand-in for the worker pool that enforces the same hard payload rejection. */
function capEnforcingExtract(capBytes: number, calls: number[]): ProgramGraphWorkerExtract {
  return async input => {
    const bytes = estimateSourceFilesPayloadBytes(input.files)
    calls.push(bytes)
    if (bytes > capBytes) {
      throw new Error(
        `Untrusted compute payload exceeds maximum size (${bytes} > ${capBytes} bytes).`,
      )
    }
    return extractProgramGraph({ files: input.files, repo: input.repo })
  }
}

describe('ProgramGraph worker payload chunking (code slices on large repos)', () => {
  test('inline budget stays strictly under the untrusted-compute pool cap', () => {
    assert.ok(PROGRAM_GRAPH_WORKER_PAYLOAD_BUDGET_BYTES < MAX_UNTRUSTED_PAYLOAD_BYTES_CAP)
  })

  test('oversized single-repo payload fails one-shot but chunked extraction keeps every route', async () => {
    const files = syntheticLargeRepo()
    const total = estimateSourceFilesPayloadBytes(files)
    assert.ok(total > BUDGET * 3, `synthetic payload ${total} B exceeds budget`)

    const oneShot: number[] = []
    await assert.rejects(
      capEnforcingExtract(BUDGET, oneShot)({ files, repo: 'bigapp' }, { timeoutMs: 1000 }),
      /exceeds maximum size/,
    )

    const calls: number[] = []
    const { graph, telemetry } = await extractProgramGraphInPayloadChunks({
      files,
      mountedRepos: ['bigapp'],
      repoLabel: 'bigapp',
      timeoutMs: 1000,
      budgetBytes: BUDGET,
      extract: capEnforcingExtract(BUDGET, calls),
    })
    assert.ok(
      calls.length > 1 && calls.every(bytes => bytes <= BUDGET),
      'every chunk fits the budget',
    )
    assert.equal(telemetry.chunks, calls.length)
    assert.equal(telemetry.extractedChunks, telemetry.chunks)
    assert.equal(telemetry.skippedChunks, 0)
    assert.equal(telemetry.skippedFiles, 0)
    assert.equal(telemetry.payloadBytes, total)
    assert.equal(graph.repo, 'bigapp')
    assert.equal(graph.filesScanned, files.length)
    assert.equal(graph.routes.length, 160, 'non-zero, lossless route set across chunks')
    assert.ok(
      graph.warnings.some(w => w.includes('byte-budgeted chunks')),
      'structured chunk warning',
    )
  })

  test('chunking is deterministic, path-ordered, and repo-grouped', () => {
    const files = [
      ...syntheticLargeRepo(),
      { path: 'other/src/a.ts', content: 'export const a = 1' },
    ]
    const a = chunkSourceFilesByPayloadBudget(files, ['bigapp', 'other'], BUDGET)
    const b = chunkSourceFilesByPayloadBudget([...files].reverse(), ['other', 'bigapp'], BUDGET)
    assert.deepEqual(
      a.map(c => c.files.map(f => f.path)),
      b.map(c => c.files.map(f => f.path)),
    )
    assert.ok(a.every(c => c.files.every(f => f.path.startsWith(`${c.repo}/`))))
    assert.equal(a.flatMap(c => c.files).length, files.length, 'no file dropped by chunking')
    assert.ok(a.every(c => c.bytes <= BUDGET))
  })

  test('a single failing chunk is skipped with telemetry instead of zeroing the graph', async () => {
    const files = syntheticLargeRepo()
    let n = 0
    const flaky: ProgramGraphWorkerExtract = async input => {
      n += 1
      if (n === 1) throw new Error('worker isolate crashed')
      return extractProgramGraph({ files: input.files, repo: input.repo })
    }
    const { graph, telemetry } = await extractProgramGraphInPayloadChunks({
      files,
      mountedRepos: ['bigapp'],
      timeoutMs: 1000,
      budgetBytes: BUDGET,
      extract: flaky,
    })
    assert.equal(telemetry.skippedChunks, 1)
    assert.ok(telemetry.skippedFiles > 0)
    assert.ok(graph.routes.length > 0 && graph.routes.length < 160)
    assert.ok(graph.warnings.some(w => w.includes('skipped: worker isolate crashed')))
  })

  test('all chunks failing surfaces an error rather than an empty graph', async () => {
    await assert.rejects(
      extractProgramGraphInPayloadChunks({
        files: syntheticLargeRepo(),
        mountedRepos: ['bigapp'],
        timeoutMs: 1000,
        budgetBytes: BUDGET,
        extract: async () => {
          throw new Error('boom')
        },
      }),
      /boom/,
    )
  })
})
