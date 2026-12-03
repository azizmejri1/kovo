/**
 * Zero-LLM `LocalJqBackend` test helper (Benchmarks v2 P3a: extracted from `scripts/benchmark-backend.ts`).
 *
 * Runs ONLY the exact `jq '<filter>' /evidence/replay-results.json > /work/outcome.json` command shape
 * that `ReplayVerifier` emits, via execFile (no shell), on a temp copy of the evidence. It is replay-only:
 * worker sessions and static AST verification are unsupported. `scripts/benchmark-backend.ts` re-exports
 * it for the legacy runner until that runner is retired.
 */
import { execFile } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { WorkerBackend, WorkerSession } from '../../src/server/runtime/sandbox/worker-backend.ts'

type RunFn = WorkerBackend['run']

const jqCommandShape = /^jq '([\s\S]*)' \/evidence\/replay-results\.json > \/work\/outcome\.json$/

export function execFileText(file: string, args: string[], timeoutMs: number): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise(resolve => {
    execFile(file, args, { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024, env: { PATH: process.env.PATH } }, (err, stdout, stderr) => {
      const code = err ? (typeof (err as { code?: unknown }).code === 'number' ? (err as { code: number }).code : 1) : 0
      resolve({ code, stdout: String(stdout), stderr: String(stderr) })
    })
  })
}

export class LocalJqBackend implements WorkerBackend {
  run: RunFn = async (job, signal) => {
    signal.throwIfAborted()
    const match = jqCommandShape.exec(job.command)
    if (!match) {
      return { exitCode: 2, stdout: '', stderr: 'LocalJqBackend only evaluates the verifier jq assertion command.', outputs: {} }
    }
    const filter = match[1].replaceAll(`'\\''`, `'`)
    const file = job.files.find(f => f.name === 'replay-results.json')
    if (!file) return { exitCode: 2, stdout: '', stderr: 'missing replay-results.json evidence file', outputs: {} }
    const dir = mkdtempSync(join(tmpdir(), 'kovo-bench-jq-'))
    try {
      const evidencePath = join(dir, 'replay-results.json')
      writeFileSync(evidencePath, file.content, { mode: 0o600 })
      const res = await execFileText('jq', [filter, evidencePath], Math.min(job.timeoutMs ?? 30_000, 30_000))
      const outputs: Record<string, string> = res.code === 0 ? { 'outcome.json': res.stdout } : {}
      return { exitCode: res.code, stdout: res.stdout, stderr: res.stderr.slice(0, 2000), outputs }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }

  async openSession(): Promise<WorkerSession> {
    throw new Error('LocalJqBackend does not support worker sessions.')
  }

  async verifyStaticAst(): Promise<never> {
    throw new Error('LocalJqBackend does not support static AST verification.')
  }
}
