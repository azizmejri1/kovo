/**
 * C2 Stream C — run wall-clock scaling, multi-repo white-box hypothesis fair share, and
 * `working_board_member_idle` false-positive elimination (hermetic, behavioral, <5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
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
  resolveWhiteBoxHypothesisCap,
} from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import type { InvestigatorAction, Option7TurnDriver } from '../src/server/v9/option7-coordinator.ts'
import { planWhiteBoxHypothesesDetailed } from '../src/server/v9/whitebox-planner.ts'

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
  const saved = process.env.KOVO_MAX_DURATION_MS
  delete process.env.KOVO_MAX_DURATION_MS
  t.after(() => { if (saved === undefined) delete process.env.KOVO_MAX_DURATION_MS; else process.env.KOVO_MAX_DURATION_MS = saved })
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
// 2. Multi-repo white-box hypothesis cap + per-repo fair-share floor
// ---------------------------------------------------------------------------

const ORG = 'acme-org'
const REPOS = Array.from({ length: 15 }, (_, i) => `svc-${String(i + 1).padStart(2, '0')}`)
const ORIGINS = ['https://app.example.test', 'https://api.example.test']

function put(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}

function routeModule(name: string): string {
  return [
    `import express from 'express'`,
    `const router = express.Router()`,
    `router.get('/api/${name}/:id', (req, res) => res.json({ id: req.params.id }))`,
    `export default router`,
    '',
  ].join('\n')
}

function buildMultiRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c2-wb-multi-'))
  for (const repo of REPOS) {
    put(root, `${ORG}/${repo}/package.json`, JSON.stringify({ name: repo, private: true }))
    put(root, `${ORG}/${repo}/src/routes/items.ts`, routeModule(repo))
  }
  return root
}

/** 36 candidates: 26 high-priority ones concentrated in 2 repos, 10 low-priority ones spread over the other 13. */
function starvingCandidates(): unknown[] {
  const out: unknown[] = []
  for (let i = 0; i < 26; i += 1) {
    const repo = REPOS[i % 2]!
    out.push({ title: `Hot ${repo} lead ${i}`, priority: 99 - (i % 5), routes: [`GET /api/${repo}/${i}`], steps: ['1. a', '2. b'], sourceFiles: [`${ORG}/${repo}/src/routes/items.ts:3`] })
  }
  for (let i = 0; i < 10; i += 1) {
    const repo = REPOS[2 + (i % 13)]!
    out.push({ title: `Cold ${repo} lead ${i}`, priority: 40, routes: [`GET /api/${repo}/${i}`], steps: ['1. a'], sourceFiles: [`${ORG}/${repo}/src/routes/items.ts:3`] })
  }
  // Three more cold repos only appear once each so every one of the 15 repos is represented.
  for (const repo of REPOS.slice(12)) {
    out.push({ title: `Tail ${repo} lead`, priority: 30, routes: [`GET /api/${repo}/tail`], steps: ['1. a'], sourceFiles: [`${ORG}/${repo}/src/routes/items.ts:3`] })
  }
  return out
}

const driverReturning = (items: unknown[]): Option7TurnDriver => async () =>
  [{ tool: 'submit_whitebox_hypotheses', hypotheses: items } as unknown as InvestigatorAction]

const repoOf = (file?: string): string | undefined => (file?.startsWith(`${ORG}/`) ? file.split('/')[1] : undefined)

test('wb_plan: hypothesis cap scales with repo count (1 repo stays 10) and is bounded by budget and 30', () => {
  assert.equal(resolveWhiteBoxHypothesisCap({ repoCount: 1, env: NO_ENV }), 10)
  assert.equal(resolveWhiteBoxHypothesisCap({ env: NO_ENV }), 10)
  assert.equal(resolveWhiteBoxHypothesisCap({ repoCount: 15, env: NO_ENV }), 30)
  assert.equal(resolveWhiteBoxHypothesisCap({ repoCount: 8, budgetUsd: 25, env: NO_ENV }), 16)
  assert.equal(resolveWhiteBoxHypothesisCap({ repoCount: 15, budgetUsd: 2, env: NO_ENV }), 10, 'tiny budgets keep the base cap')
  assert.equal(resolveWhiteBoxHypothesisCap({ repoCount: 500, env: NO_ENV }), 30)
  assert.equal(resolveWhiteBoxHypothesisCap({ repoCount: 15, env: { KOVO_WB_MAX_HYPOTHESES: '12' } }), 12)
  assert.equal(resolveWhiteBoxHypothesisCap({ repoCount: 1, explicit: 99, env: NO_ENV }), 30)
})

test('wb_plan: 15 repos x 36 candidates -> cap > 10 and every repo gets >= 1 hypothesis', async () => {
  const root = buildMultiRepo()
  try {
    const candidates = starvingCandidates()
    assert.ok(candidates.length >= 36)
    let statsSeen: Awaited<ReturnType<typeof planWhiteBoxHypothesesDetailed>> | null = null
    const res = await planWhiteBoxHypothesesDetailed({
      repoDir: root, allowedOrigins: ORIGINS, allowedPersonas: ['member_a'], turnDriver: driverReturning(candidates), budgetUsd: 25,
      onStats: s => { statsSeen = s as typeof statsSeen },
    })
    assert.equal(res.reposDetected, 15)
    assert.equal(res.hypothesisCap, 30)
    assert.ok(res.hypotheses.length > 10 && res.hypotheses.length <= 30, `selected ${res.hypotheses.length}`)
    const repos = new Set(res.hypotheses.map(h => repoOf(h.file)))
    for (const repo of REPOS) assert.ok(repos.has(repo), `repo ${repo} starved to 0 hypotheses`)
    assert.equal(res.reposWithHypotheses, 15)
    assert.equal(Object.values(res.hypothesesPerRepo ?? {}).reduce((a, b) => a + b, 0), res.hypotheses.length)
    // Global priority order is preserved and ids are re-sequenced.
    const priorities = res.hypotheses.map(h => h.priority ?? 0)
    assert.deepEqual(priorities, [...priorities].sort((a, b) => b - a))
    assert.deepEqual(res.hypotheses.map(h => h.id), res.hypotheses.map((_, i) => `wb_plan_${i + 1}`))
    assert.ok(statsSeen !== null && (statsSeen as { reposWithHypotheses?: number }).reposWithHypotheses === 15, 'onStats carries per-repo selection telemetry')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('wb_plan: with a forced cap below the repo count, each selected hypothesis comes from a distinct repo first', async () => {
  const root = buildMultiRepo()
  try {
    const res = await planWhiteBoxHypothesesDetailed({
      repoDir: root, allowedOrigins: ORIGINS, allowedPersonas: ['member_a'], turnDriver: driverReturning(starvingCandidates()), maxHypotheses: 10,
    })
    assert.equal(res.hypotheses.length, 10)
    assert.equal(new Set(res.hypotheses.map(h => repoOf(h.file))).size, 10, 'fair-share floor deals one per repo before priority fill')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('wb_plan: a single repo still caps at 10 by priority', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c2-wb-single-'))
  try {
    put(root, 'package.json', JSON.stringify({ name: 'mono', private: true }))
    put(root, 'src/routes/items.ts', routeModule('mono'))
    const items = Array.from({ length: 15 }, (_, i) => ({ title: `Mono lead ${i}`, priority: 50 + i, routes: [`GET /api/mono/${i}`], steps: ['1. a'], sourceFiles: ['src/routes/items.ts:3'] }))
    const res = await planWhiteBoxHypothesesDetailed({ repoDir: root, allowedOrigins: ORIGINS, allowedPersonas: ['member_a'], turnDriver: driverReturning(items) })
    assert.equal(res.hypothesisCap, 10)
    assert.equal(res.hypotheses.length, 10)
    assert.equal(res.hypotheses[0]?.priority, 64)
    assert.equal(res.hypothesesPerRepo, undefined)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

// ---------------------------------------------------------------------------
// 3. working_board_member_idle: live-handle/grace exemption, sticky dedupe, terminal reset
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
