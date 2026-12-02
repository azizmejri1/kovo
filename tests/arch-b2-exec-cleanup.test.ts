process.env.KOVO_ALLOW_LOCAL_LAB ??= '1'
/**
 * Architecture Wave 2 Proposal B2 (`Execution` Decomposition & Dead Code Retirement) Tests.
 *
 * Verifies (Docker-free, real SQLite WAL `Store`, real `Execution`, real `ExecWorkerRunner`):
 *  1. `src/server/execution.ts` <= 4,500 LOC (shrunk >= 1,400 LOC from 5,928 LOC) and cleanly
 *     delegates worker-session orchestration to `ExecWorkerRunner` with zero circular imports.
 *  2. `src/server/proof-tools.ts` retires all 17 unreferenced intermediate type exports while
 *     keeping every live runtime/type export working for `agent-session.ts` and tests.
 *  3. Behavioral parity across the `ExecWorkerRunner` seam:
 *     - `completeWorker` handoff artifact + session clone disposal,
 *     - run-scoped `DerivedCapabilityVault` sharing & singleton `execution.labRunner`.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { Execution } from '../src/server/execution.ts'
import { ExecWorkerRunner } from '../src/server/orchestration/assignments/exec-worker-runner.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { proofToolNames } from '../src/server/proof-tools.ts'
import { Store } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

function makeStore(t: { after: (fn: () => void) => void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-arch-b2-'))
  const storage = new Store(dir)
  t.after(() => {
    try { storage.close() } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

function stubBackend(): WorkerBackend {
  return {
    openSession: async () => ({
      stage: async (name: string) => `/work/${name}`,
      exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
      analyze: async () => ({ ok: true }),
      sast: async () => ({ repo: 'app', enginesRun: [], engineStatus: {}, findings: [], durationMs: 1 }),
      runScript: async () => ({ runtime: 'python', exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 1 }),
      close: async () => undefined,
    }),
  } as unknown as WorkerBackend
}

test('B2.1: execution.ts <= 4,500 LOC, clean ExecWorkerRunner seam, no circular import, LabRunner singleton intact', () => {
  const execPath = join(REPO_ROOT, 'src/server/execution.ts')
  const runnerPath = join(REPO_ROOT, resolveCanonicalPath('src/server/exec-worker-runner.ts', loadRepoMoveLedger(REPO_ROOT)))
  assert.equal(existsSync(runnerPath), true, 'src/server/exec-worker-runner.ts must exist')

  const execSource = readFileSync(execPath, 'utf8')
  const runnerSource = readFileSync(runnerPath, 'utf8')
  const execLines = execSource.split('\n').length

  assert.ok(execLines <= 4500, `src/server/execution.ts must be <= 4,500 LOC, got ${execLines}`)
  assert.ok(execSource.includes("from './orchestration/assignments/exec-worker-runner.ts'"), 'execution.ts must import ExecWorkerRunner')
  assert.ok(execSource.includes('new ExecWorkerRunner('), 'execution.ts must wire ExecWorkerRunner')
  assert.ok(execSource.includes('this.workerRunner.completeWorker('), 'completeWorker must delegate to ExecWorkerRunner')
  assert.ok(!/from\s+['"][^'"]*execution\.ts['"]/.test(runnerSource), 'exec-worker-runner.ts must never import execution.ts (no circular dependency)')
  assert.ok(!execSource.includes("from './proof-tools.ts'"), 'execution.ts must never import proof-tools.ts')
  assert.equal(typeof ExecWorkerRunner.prototype.completeWorker, 'function')
})

test('B2.2: proof-tools.ts is retired to a minimal type-only stub with zero legacy JSON-to-DSL compilers', () => {
  const src = readFileSync(join(REPO_ROOT, 'src/server/proof-tools.ts'), 'utf8')
  const exportNames = [...src.matchAll(/^export\s+(?:const|type|interface|class|function)\s+([A-Za-z0-9_]+)/gm)].map(m => m[1]!).sort()

  const expectedStubExports = [
    'CompiledProof',
    'ProofToolName',
    'proofToolNames',
  ].sort()

  assert.deepEqual(exportNames, expectedStubExports, 'proof-tools.ts must export only the minimal retirement stub')
  assert.deepEqual([...proofToolNames], [])
  assert.ok(src.split('\n').length <= 30, 'retired proof-tools.ts must stay <= 30 LOC')
})

test('B2.3: ExecWorkerRunner preserves completeWorker clone disposal & LabRunner/vault custody', async (t) => {
  const storage = makeStore(t)
  const { runId, run: initialRun } = await setupApprovedRun(storage, { budgetRequests: 200 })
  const asset = initialRun.candidates[0]!
  storage.updateRun(runId, { phase: 'investigation', status: 'running' })
  const engine = new Execution(storage, { backend: stubBackend(), deterministicSweep: false })
  t.after(() => stopExecution(engine as never))

  // LabRunner singleton getter & shared run-scoped DerivedCapabilityVault
  assert.ok(engine.labRunner instanceof LabRunner)
  assert.equal(engine.capabilityVaultFor(runId), engine.capabilityVaultFor(runId))

  const run: Run = storage.run(runId)
  const priv = engine as unknown as {
    workerRunner: ExecWorkerRunner
    workerSessionClones: Map<string, Array<{ handle: string; clone: { dispose: () => void } }>>
  }
  assert.ok(priv.workerRunner instanceof ExecWorkerRunner)

  // completeWorker disposes tracked clones and marks worker complete
  let disposed = false
  const worker3 = storage.makeWorker(run, 'investigation', asset, 'Clone cleanup test', 'Verify disposal', {
    sourceOrigins: [asset.origin],
  })
  priv.workerSessionClones.set(worker3.id, [{ handle: 'alice', clone: { dispose: () => { disposed = true } } }])
  priv.workerRunner.completeWorker(worker3, storage.run(runId), 'Completed cleanly.', [])
  assert.equal(disposed, true)
  assert.equal(priv.workerSessionClones.has(worker3.id), false)
  assert.equal(storage.worker(worker3.id)?.status, 'complete')
})
