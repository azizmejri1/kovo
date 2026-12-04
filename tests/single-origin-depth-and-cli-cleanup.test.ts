/**
 * Stream 18 — single-origin depth + CLI cleanup (Wave 1 OSS CVE hunt regressions).
 *
 *  1. `Execution.stop()` closes an engine-owned `ScopedBrowser` (pooled Chromium child + `EgressLoopbackProxy`
 *     listener) so `scripts/cli.ts` exits after `status=complete`; run disposal releases only that run's contexts.
 *  2. CLI `--repo` staging lands at `<reposDir>/local/<name>` (2 levels deep), so `listMountedRepos()` /
 *     `resolveV9RepoDir()` / `detectRepoLayout()` resolve monorepos AND flat repos to exactly one repo root.
 *  3. An explicit 40m / `$8` single-origin deep audit keeps its requested wall clock (not the ~11m scaled default),
 *     so the v9 global turn cap leaves Wave-2 headroom; default runs keep their historical caps and triage breadth.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { cliExecutionDurationOptions, cliRequestedRunDurationMs, cliSummarySpentUsd, mountLocalReposReadOnlyCopy, parseCliArgs } from '../scripts/cli.ts'
import { RunWallClockBudgets } from '../src/server/orchestration/run-wallclock-helper.ts'
import { closeOwnedScopedBrowser, releaseScopedBrowserForRun } from '../src/server/orchestration/browser-lifecycle.ts'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { Execution } from '../src/server/execution.ts'
import { listMountedRepos, projectReposDir } from '../src/server/remediation/github-repo-sync.ts'
import { resolveRunWallClockBudget, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS } from '../src/server/run-safety-budgets.ts'
import type { Store } from '../src/server/store.ts'
import { DEEP_RUN_MAX_ASSETS, resolveDeepRunMaxAssets } from '../src/server/engine/deep-run-breadth.ts'
import { computeV9TotalTurnCap, V9_MIN_TOTAL_TURNS } from '../src/server/engine/broker-policy.ts'
import { computeV9DeadlineMs } from '../src/server/engine/live-adapters.ts'
import { detectRepoLayout } from '../src/server/engine/multirepo-layout.ts'
import { resolveV9RepoDir } from '../src/server/engine/repo-bash.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const NO_ENV: Record<string, string | undefined> = {}

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A real child process + real loopback listener standing in for pooled Chromium + `EgressLoopbackProxy`. */
async function fakePoolHandles(t: TestContext) {
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' })
  const exited = new Promise<void>(resolve => child.once('exit', () => resolve()))
  const server = createServer()
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()))
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); server.close() })
  const chromium = {
    isConnected: () => child.exitCode === null && child.signalCode === null,
    on: () => undefined, off: () => undefined, removeListener: () => undefined,
    close: async () => { child.kill('SIGTERM'); await exited },
  }
  const proxy = { close: async () => { await new Promise<void>(resolve => server.close(() => resolve())) } }
  return { child, exited, server, chromium, proxy }
}

test('Execution.stop() closes an engine-owned ScopedBrowser: Chromium child exits and the loopback proxy stops listening', async (t) => {
  const { storage } = makeStore(t)
  const execution = new Execution(storage, { deterministicOnly: true })
  t.after(() => execution.stop())
  const handles = await fakePoolHandles(t)
  // Seed the pool exactly as `ensurePoolBrowser` / `ensurePoolProxy` would after a first visit.
  const pool = execution.browser as unknown as { poolBrowser: unknown; poolProxy: unknown }
  pool.poolBrowser = handles.chromium
  pool.poolProxy = handles.proxy
  assert.equal(handles.server.listening, true)

  await execution.stop()
  // Bounded so a regression (pool left open) fails fast instead of hanging the suite.
  const childGone = await Promise.race([handles.exited.then(() => true), new Promise<boolean>(r => setTimeout(r, 2_000, false).unref())])
  assert.equal(childGone, true, 'pooled Chromium child exited within 2s of Execution.stop()')
  assert.ok(handles.child.exitCode !== null || handles.child.signalCode !== null, 'pooled Chromium child process terminated')
  assert.equal(handles.server.listening, false, 'EgressLoopbackProxy listener closed')
  assert.equal(pool.poolBrowser, null)
  assert.equal(pool.poolProxy, null)
})

test('Execution.stop() never closes an injected (caller-owned) browser; run disposal releases only that run', async (t) => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { budgetRequests: 50 })
  const calls: string[] = []
  const injected = {
    releaseRun: async (id: string) => { calls.push(`release:${id}`); return 1 },
    close: async () => { calls.push('close') },
  }
  const execution = new Execution(storage, { deterministicOnly: true, browser: injected as unknown as ScopedBrowser })
  ;(execution as unknown as { cleanupRunState(id: string): void }).cleanupRunState(runId)
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(calls, [`release:${runId}`], 'cleanupRunState releases the run contexts without closing the shared pool')
  await execution.stop()
  assert.deepEqual(calls, [`release:${runId}`], 'a caller-owned browser pool stays open for the caller (warm pool across runs)')
})

test('browser lifecycle helpers are best-effort: rejecting or missing methods never throw into disposal', async () => {
  const warnings: string[] = []
  const onWarning = (w: Error) => { warnings.push(w.message) }
  process.on('warning', onWarning)
  try {
    await releaseScopedBrowserForRun({ releaseRun: async () => { throw new Error('ctx gone') } }, 'run-x')
    await releaseScopedBrowserForRun({}, 'run-x')
    await releaseScopedBrowserForRun(null, 'run-x')
    await closeOwnedScopedBrowser({ close: async () => { throw new Error('already closed') } }, true)
    let closed = 0
    await closeOwnedScopedBrowser({ close: async () => { closed += 1 } }, false)
    assert.equal(closed, 0, 'not owned -> never closed')
    await new Promise(resolve => setImmediate(resolve))
  } finally {
    process.off('warning', onWarning)
  }
  assert.equal(warnings.length, 2, 'each teardown failure surfaces one bounded warning')
})

function writeMonorepo(root: string): void {
  mkdirSync(join(root, 'apps', 'web', 'src'), { recursive: true })
  mkdirSync(join(root, 'packages', 'db'), { recursive: true })
  writeFileSync(join(root, 'package.json'), '{"name":"mono","private":true}\n')
  writeFileSync(join(root, 'apps', 'web', 'package.json'), '{"name":"web"}\n')
  writeFileSync(join(root, 'apps', 'web', 'src', 'index.ts'), 'export const x = 1\n')
  writeFileSync(join(root, 'packages', 'db', 'package.json'), '{"name":"db"}\n')
}

function writeFlatRepo(root: string): void {
  mkdirSync(root, { recursive: true })
  writeFileSync(join(root, 'package.json'), '{"name":"flat"}\n')
  writeFileSync(join(root, 'index.ts'), 'export const y = 2\n')
}

for (const [label, dirName, write] of [
  ['monorepo (apps/ + packages/)', 'acme mono', writeMonorepo],
  ['flat single-dir repo', 'flat-svc', writeFlatRepo],
] as const) {
  test(`CLI --repo staging is 2 levels deep for a ${label}`, (t) => {
    const work = tempDir(t, 'kovo-cli-repo-')
    const src = join(work, dirName)
    write(src)
    const dataDir = join(work, 'data')
    const projectId = 'proj-cli-stage'
    const reposDir = projectReposDir(dataDir, projectId)
    const mounted = mountLocalReposReadOnlyCopy([src], reposDir)
    const safe = dirName.replace(/[^a-zA-Z0-9._-]/g, '_')
    assert.deepEqual(mounted, [`local/${safe}`])
    assert.deepEqual(listMountedRepos(reposDir), [`/repos/local/${safe}`], 'exactly one mounted repo (no fake per-subdir repos)')
    const resolved = resolveV9RepoDir({ directory: dataDir } as unknown as Store, projectId)
    assert.equal(resolved, join(reposDir, 'local', safe))
    assert.equal(detectRepoLayout(resolved!).kind, 'single')
  })
}

test('CLI --repo staging de-duplicates colliding basenames instead of merging two repos', (t) => {
  const work = tempDir(t, 'kovo-cli-repo-dupe-')
  writeFlatRepo(join(work, 'a', 'svc'))
  writeFlatRepo(join(work, 'b', 'svc'))
  const reposDir = projectReposDir(join(work, 'data'), 'proj-dupe')
  assert.deepEqual(mountLocalReposReadOnlyCopy([join(work, 'a', 'svc'), join(work, 'b', 'svc')], reposDir), ['local/svc', 'local/svc-2'])
  assert.deepEqual(listMountedRepos(reposDir), ['/repos/local/svc', '/repos/local/svc-2'])
})

test('explicit --timeout-sec threads an operator duration floor; the default keeps the scaled wall clock', () => {
  assert.equal(cliRequestedRunDurationMs(parseCliArgs(['scan', '--origin', 'https://app.example.test'])), undefined)
  const deep = parseCliArgs(['scan', '--origin', 'https://app.example.test', '--timeout-sec', '2400', '--budget-usd', '8'])
  assert.equal(deep.timeoutExplicit, true)
  const requested = cliRequestedRunDurationMs(deep)
  assert.equal(requested, 2_280_000, '40m minus a 2m finalize margin')
  assert.equal(cliRequestedRunDurationMs({ timeoutSec: 30, timeoutExplicit: true }), 60_000, 'never below one minute')
})

test('explicit --timeout-sec is the engine run budget both below and above the scaled default', () => {
  assert.deepEqual(cliExecutionDurationOptions(parseCliArgs(['scan', '--origin', 'https://app.example.test'])), {}, 'default keeps the scaled budget')

  // Regression: `--timeout-sec 300` used to thread only a floor, so the engine kept its ~630s scaled budget and
  // the CLI's 300s poll loop aborted every agentic cell with status=stopped.
  const short = cliExecutionDurationOptions(parseCliArgs(['scan', '--origin', 'https://app.example.test', '--timeout-sec', '300']))
  assert.deepEqual(short, { maxDurationMs: 270_000 }, '300s minus a 30s finalize margin')
  assert.ok(!('requestedMaxDurationMs' in short), 'never the floor-only option')
  const floorOnly = resolveRunWallClockBudget({ budgetUsd: 4, approvedHosts: 1, requestedMaxDurationMs: 270_000, env: NO_ENV })
  assert.ok(floorOnly.ms > 300_000, `the floor-only path overruns the CLI deadline (${floorOnly.ms}ms)`)
  const resolved = resolveRunWallClockBudget({ budgetUsd: 4, approvedHosts: 1, explicitMs: short.maxDurationMs, env: NO_ENV })
  assert.deepEqual([resolved.ms, resolved.source], [270_000, 'explicit'])
  assert.equal(resolveRunWallClockBudget({ explicitMs: short.maxDurationMs, env: { KOVO_MAX_DURATION_MS: '9000000' } }).ms, 270_000, 'flag beats env')

  const deep = cliExecutionDurationOptions(parseCliArgs(['scan', '--origin', 'https://app.example.test', '--timeout-sec', '2400', '--budget-usd', '8']))
  assert.deepEqual(deep, { maxDurationMs: 2_280_000 })
  assert.equal(resolveRunWallClockBudget({ budgetUsd: 8, approvedHosts: 1, explicitMs: deep.maxDurationMs, env: NO_ENV }).ms, 2_280_000, 'deep runs still exceed the ~11m scaled default')

  // The Execution host reader resolves the same explicit budget for an approved run.
  const events: string[] = []
  const budgets = new RunWallClockBudgets({
    storage: { client: { prepare: () => ({ get: () => undefined }) }, run: () => { throw new Error('unused') } } as never,
    approvedHostCount: () => 1, mountedRepoCount: () => 0, event: (_id, kind) => { events.push(kind) },
  }, short.maxDurationMs, undefined)
  assert.equal(budgets.defaultMs, 270_000)
  const run = { id: 'r-1', projectId: 'p-1', candidates: [], budgetUsd: 4 } as never
  assert.equal(budgets.resolve(run), 270_000)
  assert.deepEqual(events, ['run.wall_clock_budget'])
})

test('summary.json spentUsd reports the run row spend, 0 when unmeasured', () => {
  assert.equal(cliSummarySpentUsd({ spentUsd: 1.234 }), 1.234)
  assert.equal(cliSummarySpentUsd({ spentUsd: 0 }), 0)
  assert.equal(cliSummarySpentUsd({}), 0)
  assert.equal(cliSummarySpentUsd({ spentUsd: Number.NaN }), 0)
  assert.equal(cliSummarySpentUsd({ spentUsd: '3' }), 0)
})

test('resolveRunWallClockBudget honors max(scaled, operator request) for a 40m/$8 single-origin deep run', () => {
  const scaled = resolveRunWallClockBudget({ budgetUsd: 8, approvedHosts: 1, env: NO_ENV })
  assert.equal(scaled.source, 'scaled')
  assert.equal(scaled.ms, 670_000, 'default behavior unchanged without a request (~11m)')

  const deep = resolveRunWallClockBudget({ budgetUsd: 8, approvedHosts: 1, requestedMaxDurationMs: 2_400_000, env: NO_ENV })
  assert.equal(deep.ms, 2_400_000)
  assert.equal(deep.source, 'operator')
  assert.equal(deep.clamped, false)

  const small = resolveRunWallClockBudget({ budgetUsd: 8, approvedHosts: 1, requestedMaxDurationMs: 120_000, env: NO_ENV })
  assert.equal(small.ms, 670_000, 'a request below the scaled budget never shortens the run')
  assert.equal(small.source, 'scaled')

  const huge = resolveRunWallClockBudget({ budgetUsd: 8, approvedHosts: 1, requestedMaxDurationMs: 10 * 3_600_000, env: NO_ENV })
  assert.equal(huge.ms, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.requestedMaxDurationMs)
  assert.equal(huge.ms, 180 * 60_000)
  assert.equal(huge.clamped, true)

  const explicit = resolveRunWallClockBudget({ budgetUsd: 8, approvedHosts: 1, explicitMs: 5_000, requestedMaxDurationMs: 2_400_000, env: NO_ENV })
  assert.equal(explicit.ms, 5_000, 'an explicit host override stays authoritative')
  assert.equal(explicit.source, 'explicit')
})

test('v9 global turn cap leaves Wave-2 headroom for a 40m single-origin audit and keeps default caps', () => {
  const minutesFor = (durationMs: number): number => (computeV9DeadlineMs(0, durationMs) - 0) / 60_000
  const wave1Turns = 224
  const before = computeV9TotalTurnCap(minutesFor(670_000), 1)
  assert.equal(before, V9_MIN_TOTAL_TURNS, 'the collapsed ~11m window gave the 220 floor')
  assert.ok(before <= wave1Turns, 'which Wave-1 alone exhausts (Wave-2 skipped at 0 turns)')

  const requested = cliRequestedRunDurationMs({ timeoutSec: 2400, timeoutExplicit: true })!
  const ms = resolveRunWallClockBudget({ budgetUsd: 8, approvedHosts: 1, requestedMaxDurationMs: requested, env: NO_ENV }).ms
  const cap = computeV9TotalTurnCap(minutesFor(ms), 1)
  assert.ok(cap >= 500, `40m deep cap ${cap} >= 500`)
  assert.ok(cap - wave1Turns >= 3 * 20 * 4, 'room for 3 Wave-2 rounds x 4 branches x 20 turns')
  assert.equal(computeV9TotalTurnCap(40, 1), 572)
  assert.equal(computeV9TotalTurnCap(30, 1), 432, 'normal 30m single-origin cap unchanged')
  assert.equal(computeV9TotalTurnCap(9.75, 21), 388, 'normal multi-origin cap unchanged')
  assert.equal(computeV9TotalTurnCap(240, 80), 900, 'finite DoS ceiling')
})

test('crown-jewel triage widens to 12 assets only for an explicitly deep single/few-origin run', () => {
  const deep = { endpoints: 60, origins: 1, budgetUsd: 8, deadlineMinutes: 38 }
  assert.equal(resolveDeepRunMaxAssets(deep), DEEP_RUN_MAX_ASSETS)
  assert.equal(DEEP_RUN_MAX_ASSETS, 12)
  assert.equal(resolveDeepRunMaxAssets({ ...deep, endpoints: 24 }), undefined, 'small surface keeps the default 8')
  assert.equal(resolveDeepRunMaxAssets({ ...deep, budgetUsd: 4.99 }), undefined, 'normal budget keeps the default 8')
  assert.equal(resolveDeepRunMaxAssets({ ...deep, deadlineMinutes: 11 }), undefined, 'short window keeps the default 8')
  assert.equal(resolveDeepRunMaxAssets({ ...deep, origins: 3 }), undefined, 'multi-origin runs keep the default 8')
  assert.equal(resolveDeepRunMaxAssets({ endpoints: 60, origins: 1 }), undefined, 'unknown budget/deadline keeps the default 8')
})
