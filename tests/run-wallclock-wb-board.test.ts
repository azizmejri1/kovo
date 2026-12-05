/**
 * C2 Stream C — run wall-clock scaling and
 * `working_board_member_idle` false-positive elimination (hermetic, behavioral, <5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import { WarmSpecialistController } from '../src/server/board-tools.ts'
import { Execution } from '../src/server/execution.ts'
import {
  BOARD_MEMBER_IDLE_GRACE_MS,
  checkRunLiveness,
  clearRunLivenessState,
  emitRunLivenessViolations,
  type EmitRunLivenessStore,
  type RunLivenessSnapshot,
} from '../src/server/lifecycle.ts'
import { ExecBoardManager, type ExecBoardHost } from '../src/server/orchestration/frontier/exec-board.ts'
import {
  RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS,
  resolveRunWallClockBudget,
} from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

const MIN = 60_000
const NO_ENV: Readonly<Record<string, string | undefined>> = {}

// ---------------------------------------------------------------------------
// 1. Workload-scaled run wall-clock budget
// ---------------------------------------------------------------------------

test('wall-clock: a 1-host $1 scan keeps ~10m while a 21-host / 15-repo / $25 scan scales to 30-45m', () => {
  const small = resolveRunWallClockBudget({ budgetUsd: 1, approvedHosts: 1, mountedRepos: 0, env: NO_ENV })
  assert.equal(small.source, 'scaled')
  assert.ok(small.ms >= 10 * MIN && small.ms <= 12 * MIN, `small scan ${small.ms}`)
  const smallFive = resolveRunWallClockBudget({ budgetUsd: 5, approvedHosts: 1, env: NO_ENV })
  assert.ok(smallFive.ms >= 10 * MIN && smallFive.ms <= 12 * MIN, `1-host $5 scan ${smallFive.ms}`)

  const large = resolveRunWallClockBudget({ budgetUsd: 25, approvedHosts: 21, mountedRepos: 15, env: NO_ENV })
  assert.equal(large.source, 'scaled')
  assert.ok(large.ms >= 30 * MIN && large.ms <= 45 * MIN, `large scan ${large.ms}`)
  assert.equal(large.clamped, false)

  // Monotone in every workload dimension.
  const base = { budgetUsd: 10, approvedHosts: 5, mountedRepos: 3, env: NO_ENV }
  const b = resolveRunWallClockBudget(base).ms
  assert.ok(resolveRunWallClockBudget({ ...base, approvedHosts: 6 }).ms > b)
  assert.ok(resolveRunWallClockBudget({ ...base, mountedRepos: 4 }).ms > b)
  assert.ok(resolveRunWallClockBudget({ ...base, budgetUsd: 11 }).ms > b)
})

test('wall-clock: hard 4h ceiling and malformed inputs fail safe', () => {
  const huge = resolveRunWallClockBudget({ budgetUsd: 100_000, approvedHosts: 5_000, mountedRepos: 5_000, env: NO_ENV })
  assert.equal(huge.ms, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.maxDurationMs)
  assert.equal(huge.ms, 4 * 3_600_000)
  assert.equal(huge.clamped, true)
  const junk = resolveRunWallClockBudget({ budgetUsd: Number.NaN, approvedHosts: -3, mountedRepos: Number.POSITIVE_INFINITY, env: NO_ENV })
  assert.ok(Number.isFinite(junk.ms) && junk.ms >= 10 * MIN && junk.ms <= 4 * 3_600_000)
})

test('wall-clock: explicit ms and KOVO_MAX_DURATION_MS override scaling (explicit wins), clamped to 4h', () => {
  const workload = { budgetUsd: 25, approvedHosts: 21, mountedRepos: 15 }
  const explicit = resolveRunWallClockBudget({ ...workload, explicitMs: 5_000, env: { KOVO_MAX_DURATION_MS: '7000' } })
  assert.deepEqual([explicit.ms, explicit.source], [5_000, 'explicit'])
  const fromEnv = resolveRunWallClockBudget({ ...workload, env: { KOVO_MAX_DURATION_MS: '7000' } })
  assert.deepEqual([fromEnv.ms, fromEnv.source], [7_000, 'env'])
  const badEnv = resolveRunWallClockBudget({ ...workload, env: { KOVO_MAX_DURATION_MS: 'soon' } })
  assert.equal(badEnv.source, 'scaled')
  const tooLong = resolveRunWallClockBudget({ explicitMs: 10 * 3_600_000, env: NO_ENV })
  assert.deepEqual([tooLong.ms, tooLong.clamped], [4 * 3_600_000, true])
})

function makeApprovedRun(t: test.TestContext): { store: Store; runId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c2-wallclock-'))
  const store = new Store(dir)
  t.after(() => {
    try { store.close() } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true })
  })
  const proj = store.createProject(newProject.parse({ requestId: randomUUID(), name: 'Wall Clock App', environment: 'public', seeds: ['https://wallclock.example.test'] }))
  const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: proj.id, goal: 'Assess wall clock', capabilityTier: 1 }))
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const discovered = store.run(created.id)
  store.command({
    requestId: randomUUID(), runId: created.id, action: 'scope', assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision, consent: true, saveProject: true, capabilityTier: 1,
  })
  return { store, runId: created.id }
}

function wallClockEvents(store: Store, runId: string): Array<{ maxDurationMs?: number; source?: string }> {
  const rows = store.client.prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = 'run.wall_clock_budget' ORDER BY id`).all(runId) as Array<{ detail: string }>
  return rows.map(r => JSON.parse(r.detail) as { maxDurationMs?: number; source?: string })
}

type WallClockProbe = { runMaxDurationMs(run: { id: string; maxDurationMs?: number }): number }

test('wall-clock: Execution resolves the per-run budget once, persists it, and restores it after restart', async t => {
  const env = withEnv({ KOVO_MAX_DURATION_MS: undefined })
  t.after(() => env[Symbol.dispose]())
  const { store, runId } = makeApprovedRun(t)
  const run = store.run(runId)
  const approvedHosts = new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)).size
  assert.ok(approvedHosts >= 1)
  const expected = resolveRunWallClockBudget({ budgetUsd: run.budgetUsd, approvedHosts, mountedRepos: 0, env: NO_ENV }).ms

  const engine = new Execution(store, {})
  t.after(() => engine.stop())
  const probe = engine as unknown as WallClockProbe
  assert.equal(probe.runMaxDurationMs({ id: runId }), expected)
  assert.equal(probe.runMaxDurationMs(run), expected)
  const persisted = wallClockEvents(store, runId)
  assert.equal(persisted.length, 1, 'resolved budget must be persisted exactly once per run')
  assert.equal(persisted[0]!.maxDurationMs, expected)
  assert.equal(persisted[0]!.source, 'scaled')

  // Restart: a fresh engine restores the persisted value instead of re-resolving.
  const restarted = new Execution(store, {})
  t.after(() => restarted.stop())
  assert.equal((restarted as unknown as WallClockProbe).runMaxDurationMs({ id: runId }), expected)
  assert.equal(wallClockEvents(store, runId).length, 1)

  // An explicit run-level duration still wins (fast-test contract).
  assert.equal(probe.runMaxDurationMs({ id: runId, maxDurationMs: 5_000 }), 5_000)
})

test('wall-clock: caller maxDurationMs option overrides scaling for a fresh run', async t => {
  const { store, runId } = makeApprovedRun(t)
  const fast = new Execution(store, { maxDurationMs: 5_000 })
  t.after(() => fast.stop())
  assert.equal((fast as unknown as WallClockProbe).runMaxDurationMs({ id: runId }), 5_000)
})

// ---------------------------------------------------------------------------
// 2. working_board_member_idle: live-handle/grace exemption, sticky dedupe, terminal reset
// ---------------------------------------------------------------------------

const RUN = { id: 'run_board', status: 'running', phase: 'investigation', goalRevision: 1 } as const

function snapshot(opts: { workerStatus: string; live?: boolean; updatedAt?: number; now: number }): RunLivenessSnapshot {
  return {
    run: RUN as unknown as RunLivenessSnapshot['run'],
    assignments: [{ id: 'asg_1', phase: 'investigation', status: opts.workerStatus }],
    chainSteps: [],
    boardMembers: [{ id: 'bm_1', handle: 'bola', state: 'working', activeAssignmentId: 'asg_1', updatedAt: opts.updatedAt ?? opts.now - 60_000 }],
    activeAssignmentIds: new Set(opts.live ? ['asg_1'] : []),
    now: opts.now,
  }
}

test('liveness: a working member whose assignment is terminal but still has a live handle or a fresh roster row is not idle', () => {
  const now = 1_000_000
  const idle = (s: RunLivenessSnapshot) => checkRunLiveness(s).filter(v => v.code === 'working_board_member_idle').length
  assert.equal(idle(snapshot({ workerStatus: 'complete', live: true, now })), 0, 'live in-process handle => in-flight transition')
  assert.equal(idle(snapshot({ workerStatus: 'complete', updatedAt: now - 1_000, now })), 0, 'fresh roster row => inside grace window')
  assert.equal(idle(snapshot({ workerStatus: 'running', now })), 0)
  assert.equal(idle(snapshot({ workerStatus: 'complete', now })), 1, 'stale + no live handle => real violation')
  assert.equal(idle({ ...snapshot({ workerStatus: 'complete', updatedAt: now - 1_000, now }), boardMemberGraceMs: 0 }), 1)
})

function flappingStore(state: { stuck: boolean }): EmitRunLivenessStore {
  return {
    workerList: () => [{ id: 'asg_1', phase: 'investigation', status: 'complete' }],
    listChainSteps: () => [],
    listBoardMembers: () => (state.stuck ? [{ id: 'bm_1', handle: 'bola', state: 'working', activeAssignmentId: 'asg_1', updatedAt: 0 }] : []),
  }
}

test('liveness: 51 flapping sweeps emit working_board_member_idle at most once (sticky dedupe), transient blips never emit', () => {
  const emitted: string[] = []
  const emit = (_runId: string, _kind: string, _msg: string, detail?: Record<string, unknown>) => { emitted.push(String(detail?.code)) }

  // Transient blips: idle for one sweep, clean the next (shorter than the grace window) -> zero emissions.
  const ledgerA = new Map<string, Set<string>>()
  const blip = { stuck: false }
  let now = 10_000_000
  for (let i = 0; i < 51; i += 1) {
    blip.stuck = true
    emitRunLivenessViolations(flappingStore(blip), RUN, new Set(), ledgerA, emit, now)
    now += 1_000
    blip.stuck = false
    emitRunLivenessViolations(flappingStore(blip), RUN, new Set(), ledgerA, emit, now)
    now += 1_000
  }
  assert.equal(emitted.filter(c => c === 'working_board_member_idle').length, 0, 'sub-grace transitions must never emit')

  // Persistent flapping: each idle period outlasts the grace window -> reported exactly once for the run.
  const ledgerB = new Map<string, Set<string>>()
  const flap = { stuck: false }
  for (let i = 0; i < 51; i += 1) {
    flap.stuck = true
    emitRunLivenessViolations(flappingStore(flap), RUN, new Set(), ledgerB, emit, now)
    emitRunLivenessViolations(flappingStore(flap), RUN, new Set(), ledgerB, emit, now + BOARD_MEMBER_IDLE_GRACE_MS + 1)
    now += BOARD_MEMBER_IDLE_GRACE_MS * 3
    flap.stuck = false
    emitRunLivenessViolations(flappingStore(flap), RUN, new Set(), ledgerB, emit, now)
    now += 1_000
  }
  assert.equal(emitted.filter(c => c === 'working_board_member_idle').length, 1, 'dedupe must stay sticky across clean sweeps')

  // Run disposal evicts the sticky ledger.
  clearRunLivenessState(ledgerB, RUN.id)
  assert.equal(ledgerB.has(RUN.id), false)
})

function makeBoard(store: Store, handles = new Map<string, string>()): ExecBoardManager {
  return new ExecBoardManager({
    storage: store,
    warm: new WarmSpecialistController(),
    boardHandleByAssignment: handles,
    approvedOriginsSet: () => new Set<string>(),
    scheduleWake: () => {},
  } as unknown as ExecBoardHost)
}

test('board: terminal assignments reset their roster member even when the in-memory handle map was lost', t => {
  const { store, runId } = makeApprovedRun(t)
  const run = store.run(runId)
  const asset = run.candidates[0]!
  const worker = store.makeWorker(run, 'investigation', asset, 'Board Worker', 'Verify controls')
  store.upsertBoardMember(run, { handle: 'bola', role: 'specialist', specialistProfile: 'bola-bfla-specialist', sessionId: worker.sessionId, activeAssignmentId: worker.id, state: 'working', sourceOrigins: [asset.origin] })
  const board = makeBoard(store) // empty boardHandleByAssignment: simulates restart / evicted map

  // Still running: never touched.
  assert.equal(board.settleTerminalAssignmentMembers(store.run(runId), new Set()), 0)
  assert.equal(store.boardMember(runId, 'bola')?.state, 'working')

  store.client.prepare("UPDATE assignments SET status = 'complete' WHERE id = ?").run(worker.id)
  // Live in-process handle: the worker's own finally owns the reset.
  assert.equal(board.settleTerminalAssignmentMembers(store.run(runId), new Set([worker.id])), 0)
  assert.equal(store.boardMember(runId, 'bola')?.state, 'working')

  assert.equal(board.settleTerminalAssignmentMembers(store.run(runId), new Set()), 1)
  const member = store.boardMember(runId, 'bola')
  assert.notEqual(member?.state, 'working')
  assert.equal(member?.activeAssignmentId, null)

  // Liveness after settle: no idle violation, even with zero grace.
  const ledger = new Map<string, Set<string>>()
  const out = emitRunLivenessViolations(store, store.run(runId), new Set(), ledger, () => {}, Date.now() + 60_000)
  assert.equal(out.filter(v => v.code === 'working_board_member_idle').length, 0)
})

test('board: finishing a stale assignment never clobbers a member already re-assigned to a newer assignment', t => {
  const { store, runId } = makeApprovedRun(t)
  const run = store.run(runId)
  const asset = run.candidates[0]!
  const oldWorker = store.makeWorker(run, 'investigation', asset, 'Old Worker', 'Verify controls')
  const newWorker = store.makeWorker(run, 'investigation', asset, 'New Worker', 'Verify controls')
  const handles = new Map<string, string>([[oldWorker.id, 'bola']])
  store.upsertBoardMember(run, { handle: 'bola', role: 'specialist', specialistProfile: 'bola-bfla-specialist', sessionId: newWorker.sessionId, activeAssignmentId: newWorker.id, state: 'working', sourceOrigins: [asset.origin] })
  store.client.prepare("UPDATE assignments SET status = 'complete' WHERE id = ?").run(oldWorker.id)
  makeBoard(store, handles).finishBoardMember(store.run(runId), oldWorker.id)
  const member = store.boardMember(runId, 'bola')
  assert.equal(member?.state, 'working')
  assert.equal(member?.activeAssignmentId, newWorker.id)
  assert.equal(handles.has(oldWorker.id), false, 'stale mapping is still released')
})
