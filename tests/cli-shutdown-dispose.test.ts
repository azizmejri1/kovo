/**
 * CLI / Execution shutdown hygiene (audit hardening batch).
 *
 *  1. `runCli` must run every scan on ONE `AppRuntime` composition root (Execution reuses the CLI's
 *     runtime instead of minting a second registry runtime that owns the OOB relay / canary broker)
 *     and must `dispose()` it in `finally`, on completion AND on error. A leaked runtime kept the OOB
 *     relay listen socket + `oob-relay.sqlite` FD open after `status: "complete"` and hung the CLI.
 *  2. `Execution.stop()` during a `--no-llm` run must abort the in-flight deterministic engine pass
 *     through the supervised-task signal, not wait out the 5s RunContext drain timeout.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'

import { runCli } from '../scripts/cli.ts'
import type { AppRuntime } from '../src/server/app-runtime.ts'
import { Execution } from '../src/server/execution.ts'
import { Store, type Run } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type ExecutionInternals = {
  runtime: AppRuntime
  storage: Store
  driveNoLlmInvestigation: (run: Run) => void
  prePhase0SeededSteps: Map<string, boolean>
  floorLane: { runEngineInvestigation: (run: Run, opts?: { signal?: AbortSignal }) => Promise<void> }
}

function registeredRuntime(dataDir: string): AppRuntime | undefined {
  const registry = (globalThis as Record<symbol, Map<string, AppRuntime> | undefined>)[Symbol.for('kovo.appRuntime')]
  return registry?.get(resolve(dataDir))
}

function tempOutputDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-dispose-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Patch `Execution.prototype.start` for one runCli call; restores the original afterwards. */
async function runCliWithStart(
  t: TestContext,
  onStart: (engine: ExecutionInternals, outputDir: string) => void,
): Promise<{ code: number; runtimes: AppRuntime[]; outputDir: string }> {
  const outputDir = tempOutputDir(t)
  const proto = Execution.prototype as unknown as { start: () => void }
  const originalStart = proto.start
  const runtimes: AppRuntime[] = []
  proto.start = function patchedStart(this: ExecutionInternals) {
    runtimes.push(this.runtime)
    onStart(this, outputDir)
  }
  try {
    const code = await runCli([
      '--local-lab', '--origin', 'http://127.0.0.1:9', '--no-llm', '--timeout-sec', '5', '--output-dir', outputDir,
    ])
    return { code, runtimes, outputDir }
  } finally {
    proto.start = originalStart
  }
}

function assertRuntimeDisposed(runtimes: AppRuntime[], outputDir: string): void {
  assert.equal(runtimes.length, 1, 'Execution.start ran exactly once')
  const runtime = runtimes[0]!
  assert.equal(runtime.isDisposed, true, 'the CLI AppRuntime is disposed when runCli returns')
  assert.equal(runtime.hasOobRelay(), false, 'OOB relay (listen socket + oob-relay.sqlite FD) is closed')
  assert.equal(runtime.hasCanaryBroker(), false, 'canary broker is released')
  assert.equal(runtime.hasStore(), false, 'owned store is closed')
  const leaked = registeredRuntime(join(outputDir, 'data'))
  assert.ok(!leaked || leaked.isDisposed, 'no live AppRuntime remains registered for the scan data dir')
}

test('runCli: Execution shares the CLI AppRuntime and it is disposed after a completed scan', async (t) => {
  const { code, runtimes, outputDir } = await runCliWithStart(t, (engine, outputDir) => {
    // The composition root owns the OOB relay / broker that leaked before the fix.
    assert.equal(engine.runtime, registeredRuntime(join(outputDir, 'data')), 'Execution reuses the CLI runtime (single root)')
    assert.equal(engine.runtime.hasCanaryBroker(), true, 'the CLI runtime owns the canary broker')
    const [run] = engine.storage.runnable()
    assert.ok(run, 'runCli created a run before starting the engine')
    engine.storage.updateRun(run.id, { status: 'complete' })
  })
  assert.notEqual(code, 2, 'a completed empty scan never reports findings')
  assertRuntimeDisposed(runtimes, outputDir)
})

test('runCli: the CLI AppRuntime is disposed when the scan throws', async (t) => {
  const { code, runtimes, outputDir } = await runCliWithStart(t, () => {
    throw new Error('simulated engine start failure')
  })
  assert.equal(code, 1, 'a scan failure exits 1')
  assertRuntimeDisposed(runtimes, outputDir)
})

test('Execution.stop() aborts an in-flight --no-llm engine pass promptly (no 5s drain wait)', async (t) => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { budgetRequests: 500 })
  storage.updateRun(runId, { phase: 'investigation', status: 'running' })
  const run = storage.run(runId)
  const execution = new Execution(storage, { deterministicOnly: true })
  t.after(() => execution.stop())
  const internals = execution as unknown as ExecutionInternals
  internals.prePhase0SeededSteps.set(`${run.id}:${run.goalRevision}:${run.scopeRevision}`, false)

  let received: AbortSignal | undefined
  let entered!: () => void
  const started = new Promise<void>(r => { entered = r })
  // A long engine pass that only settles when its lane signal aborts (bounded so a regression fails, not hangs).
  internals.floorLane.runEngineInvestigation = async (_run, opts = {}) => {
    received = opts.signal
    entered()
    await new Promise<void>(done => {
      const fallback = setTimeout(done, 10_000)
      opts.signal?.addEventListener('abort', () => { clearTimeout(fallback); done() }, { once: true })
    })
  }

  internals.driveNoLlmInvestigation(storage.run(runId))
  await started
  assert.ok(received, 'the deterministic engine pass receives the supervised-task abort signal')
  assert.equal(received.aborted, false)

  const t0 = Date.now()
  await execution.stop()
  const elapsed = Date.now() - t0
  assert.equal(received.aborted, true, 'stop() aborts the in-flight engine pass')
  assert.ok(elapsed < 2_000, `stop() returned in ${elapsed}ms; must not wait out the 5s drain timeout`)
})
