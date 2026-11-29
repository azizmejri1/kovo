/**
 * W3-B — planner `StepSource` adapters + `composeStepSources`, `FrontierPort` preview/commit with
 * Universal Precision Primitive 2 (root-violation edge closure), the `ExecBoardManager` frontier
 * integration, and ledger/shim parity for the four W3-B moves.
 *
 * Hermetic: no store, no network, no Docker, no model calls.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import {
  computeDeclarationsAstFingerprint,
  inspectReexportShim,
  isPureReexportShim,
  loadRepoMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import * as legacyBoard from '../src/server/exec-board.ts'
import * as legacyMultiOrigin from '../src/server/exec-recon-multiorigin.ts'
import * as legacyPlanner from '../src/server/exec-recon-planner.ts'
import * as legacyProbePlan from '../src/server/probe-plan.ts'
import { createInitialRunState } from '../src/server/orchestration/index.ts'
import type { PlannerView, StepBudget, StepProposal, StepSource } from '../src/server/orchestration/spi.ts'
import * as canonicalBoard from '../src/server/orchestration/frontier/exec-board.ts'
import { ExecBoardManager, type ExecBoardHost } from '../src/server/orchestration/frontier/exec-board.ts'
import {
  createFrontierPort,
  DefaultFrontierPort,
  normalizeRootViolationEdgeKey,
  type FrontierRootEdgeClosureRecord,
} from '../src/server/orchestration/frontier/index.ts'
import * as canonicalProbePlan from '../src/server/orchestration/frontier/probe-plan.ts'
import * as canonicalMultiOrigin from '../src/server/orchestration/planner/exec-recon-multiorigin.ts'
import * as canonicalPlanner from '../src/server/orchestration/planner/exec-recon-planner.ts'
import {
  CHAIN_PLANNER_STEP_SOURCE_ID,
  composeStepSources,
  createChainPlannerStepSource,
  createThreatModelStepSource,
  createVariantSweepStepSource,
  ExecReconPlanner,
  STEP_SOURCES,
  THREAT_MODEL_STEP_SOURCE_ID,
  VARIANT_SWEEP_STEP_SOURCE_ID,
  type StepProposalDraft,
} from '../src/server/orchestration/planner/index.ts'
import type { Run, Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const LEDGER = loadRepoMoveLedger(REPO_ROOT)

const W3B_MOVES: ReadonlyArray<readonly [from: string, to: string]> = [
  ['src/server/exec-recon-planner.ts', 'src/server/orchestration/planner/exec-recon-planner.ts'],
  ['src/server/exec-recon-multiorigin.ts', 'src/server/orchestration/planner/exec-recon-multiorigin.ts'],
  ['src/server/exec-board.ts', 'src/server/orchestration/frontier/exec-board.ts'],
  ['src/server/probe-plan.ts', 'src/server/orchestration/frontier/probe-plan.ts'],
]

function proposal(id: string, extra: Partial<StepProposal> = {}): StepProposal {
  return { id, sourceId: 'test', kind: 'investigation', target: `/t/${id}`, priority: 1, ...extra }
}

function draft(id: string, extra: Partial<StepProposalDraft> = {}): StepProposalDraft {
  return { id, kind: 'investigation', target: `/t/${id}`, priority: 1, ...extra }
}

function plannerView(overrides: Partial<PlannerView> = {}, exhausted = false): PlannerView {
  const state = createInitialRunState('run-w3b', { phase: 'investigation', budgets: { exhausted } })
  return {
    runId: state.runId,
    phase: state.phase,
    revision: state.revision,
    frontier: state.frontier,
    budgets: state.budgets,
    inFlightIds: [],
    closedRootViolationEdges: state.frontier.closedRootEdges,
    ...overrides,
  }
}

const liveSignal = (): AbortSignal => new AbortController().signal

function recordingSource(id: string, drafts: readonly StepProposalDraft[], calls: string[], onCall?: () => void): StepSource {
  return {
    id,
    async propose(_view, budget) {
      calls.push(`${id}:${budget.maxProposals}`)
      onCall?.()
      return drafts.map(d => ({ ...d, sourceId: 'spoofed' }))
    },
  }
}

// ---------------------------------------------------------------------------------------------
// 1. Move ledger + D3=A shims
// ---------------------------------------------------------------------------------------------

test('W3-B move ledger: four W3 planner/frontier moves with valid fingerprints, validated against the tree', () => {
  const entries = LEDGER.moves.filter(m => m.wave === 'W3'
    && (m.to.startsWith('src/server/orchestration/planner/') || m.to.startsWith('src/server/orchestration/frontier/')))
  assert.deepEqual(entries.map(e => [e.from, e.to]), W3B_MOVES.map(([f, t]) => [f, t]))
  for (const e of entries) {
    assert.equal(e.kind, 'move')
    assert.equal(e.shimExpiresWave, 'W4-D')
    assert.ok(typeof e.astFingerprint === 'string' && /^[0-9a-f]{64}$/.test(e.astFingerprint), e.from)
    assert.equal(e.astFingerprint, computeDeclarationsAstFingerprint(join(REPO_ROOT, e.to)), `fingerprint drift for ${e.to}`)
    assert.equal(resolveCanonicalPath(e.from, LEDGER), e.to)
  }
  const result = validateLedgerEntries(REPO_ROOT, LEDGER, { currentWave: 'W3' })
  assert.deepEqual(result.errors, [])
  assert.equal(result.ok, true)
})

test('W3-B legacy paths are pure D3=A `export *` shims re-exporting identical bindings', () => {
  for (const [from, to] of W3B_MOVES) {
    const abs = join(REPO_ROOT, from)
    assert.equal(isPureReexportShim(abs), true, from)
    const shim = inspectReexportShim(abs)
    assert.equal(shim.ok, true)
    const expected = `./${to.slice('src/server/'.length)}`
    assert.deepEqual(shim.ok ? shim.specifiers : [], [expected])
    assert.equal(readFileSync(abs, 'utf8'), `export * from '${expected}'\n`)
  }
  const pairs: ReadonlyArray<readonly [Record<string, unknown>, Record<string, unknown>]> = [
    [legacyPlanner, canonicalPlanner],
    [legacyMultiOrigin, canonicalMultiOrigin],
    [legacyBoard, canonicalBoard],
    [legacyProbePlan, canonicalProbePlan],
  ]
  for (const [legacy, canonical] of pairs) {
    assert.deepEqual(Object.keys(legacy).sort(), Object.keys(canonical).sort())
    assert.ok(Object.keys(canonical).length > 0)
    for (const key of Object.keys(canonical)) assert.equal(legacy[key], canonical[key], key)
  }
})

// ---------------------------------------------------------------------------------------------
// 2. FrontierPort.preview() purity, dedupe, in-flight, caps
// ---------------------------------------------------------------------------------------------

test('FrontierPort.preview is pure: identical inputs give deep-equal previews with zero state mutation', () => {
  const port = createFrontierPort({ inFlightIds: ['busy'], maxAccepted: 2 })
  port.closeRootViolationEdge('edge:root', 'finding-1')
  const revision = port.getRevision()
  const closedBefore = port.getClosedRootViolationEdges()
  const batch = [proposal('a'), proposal('busy'), proposal('b', { rootViolationKey: 'edge:root' }), proposal('c'), proposal('d')]
  const first = port.preview(batch)
  const second = port.preview(batch)
  assert.deepEqual(first, second)
  assert.notEqual(first, second)
  assert.equal(port.getRevision(), revision)
  assert.deepEqual(port.getClosedRootViolationEdges(), closedBefore)
  assert.equal(port.isCommitted('a'), false)
  assert.ok(Object.isFrozen(first) && Object.isFrozen(first.accepted) && Object.isFrozen(first.rejected) && Object.isFrozen(first.counts))
  assert.equal(first.revision, revision)
})

test('FrontierPort.preview dedupes within-batch, already-committed and in-flight proposals deterministically', () => {
  const inFlight = new Set(['host-busy'])
  const port = createFrontierPort({ getInFlightIds: () => inFlight })
  const committedPreview = port.preview([proposal('done')])
  assert.deepEqual(port.commit(committedPreview, committedPreview.revision), { committed: ['done'], stale: false })
  port.markInFlight('local-busy')

  const preview = port.preview([
    proposal('x'), proposal('x'), proposal('done'), proposal('host-busy'), proposal('local-busy'), proposal('y'),
  ])
  assert.deepEqual(preview.accepted.map(p => p.id), ['x', 'y'])
  assert.deepEqual(preview.rejected, [
    { proposalId: 'x', reason: 'duplicate' },
    { proposalId: 'done', reason: 'duplicate' },
    { proposalId: 'host-busy', reason: 'in_flight' },
    { proposalId: 'local-busy', reason: 'in_flight' },
  ])
  assert.deepEqual(preview.counts, { proposed: 6, accepted: 2, rejected: 4, closedByRootEdge: 0 })

  port.clearInFlight('local-busy')
  inFlight.delete('host-busy')
  assert.deepEqual(port.preview([proposal('host-busy'), proposal('local-busy')]).accepted.map(p => p.id), ['host-busy', 'local-busy'])
})

test('FrontierPort.preview enforces maxAccepted as budget_cap without mutating state', () => {
  const port = new DefaultFrontierPort({ maxAccepted: 2, initialRevision: 7 })
  const preview = port.preview([proposal('p1'), proposal('p2'), proposal('p3'), proposal('p1'), proposal('p4')])
  assert.equal(preview.revision, 7)
  assert.deepEqual(preview.accepted.map(p => p.id), ['p1', 'p2'])
  assert.deepEqual(preview.rejected.map(r => [r.proposalId, r.reason]), [['p3', 'budget_cap'], ['p1', 'duplicate'], ['p4', 'budget_cap']])
  assert.equal(preview.counts.proposed, preview.counts.accepted + preview.counts.rejected)
  assert.equal(port.getRevision(), 7)
  assert.deepEqual(createFrontierPort({ maxAccepted: 0 }).preview([proposal('z')]).rejected, [{ proposalId: 'z', reason: 'budget_cap' }])
})

// ---------------------------------------------------------------------------------------------
// 3. FrontierPort.commit() optimistic revision check
// ---------------------------------------------------------------------------------------------

test('FrontierPort.commit refuses stale revisions without mutating, commits + bumps revision on match', () => {
  const port = createFrontierPort()
  const preview = port.preview([proposal('a'), proposal('b')])
  assert.deepEqual(port.commit(preview, preview.revision + 1), { committed: [], stale: true })
  assert.equal(port.getRevision(), 0)
  assert.equal(port.isCommitted('a'), false)

  assert.deepEqual(port.commit(preview, 0), { committed: ['a', 'b'], stale: false })
  assert.equal(port.getRevision(), 1)
  assert.deepEqual(port.commit(preview, 0), { committed: [], stale: true }, 'replaying the same preview is stale')
  assert.deepEqual(port.commit(preview, 1), { committed: [], stale: true }, 'preview revision must also match')

  const next = port.preview([proposal('a'), proposal('c')])
  assert.deepEqual(next.rejected, [{ proposalId: 'a', reason: 'duplicate' }])
  assert.deepEqual(port.commit(next, next.revision), { committed: ['c'], stale: false })
  assert.equal(port.getRevision(), 2)
})

test('closing a root-violation edge invalidates pre-closure previews (optimistic concurrency)', () => {
  const port = createFrontierPort()
  const before = port.preview([proposal('v1', { rootViolationKey: 'edge:sqli:/api/items' })])
  assert.equal(before.accepted.length, 1)
  port.closeRootViolationEdge('edge:sqli:/api/items', 'finding-primary')
  assert.equal(port.getRevision(), before.revision + 1)
  assert.deepEqual(port.commit(before, before.revision), { committed: [], stale: true })
  assert.equal(port.isCommitted('v1'), false)

  port.closeRootViolationEdge('  EDGE:sqli:/api/items ', 'finding-other')
  assert.equal(port.getRevision(), before.revision + 1, 're-closing an edge is idempotent and does not bump the revision')
  assert.deepEqual(port.getClosedRootViolationEdges(), [['edge:sqli:/api/items', 'finding-primary']], 'first primary finding wins')
  port.closeRootViolationEdge('   ', 'finding-blank')
  assert.equal(port.getClosedRootViolationEdges().length, 1, 'blank edge keys are ignored')
})

// ---------------------------------------------------------------------------------------------
// 4. Primitive 2 frontier closure
// ---------------------------------------------------------------------------------------------

test('Primitive 2: a closed root edge blocks lateral-spray variants v2–v5; other edges and keyless proposals pass', () => {
  const port = createFrontierPort()
  const root = 'orders:/api/orders/:id:bola'
  const v1 = port.preview([proposal('v1', { rootViolationKey: root })])
  port.commit(v1, v1.revision)
  port.closeRootViolationEdge(root, 'finding-v1')

  const spray = ['v2', 'v3', 'v4', 'v5'].map(id => proposal(id, { rootViolationKey: id === 'v4' ? `  ORDERS:/api/orders/:id:BOLA ` : root }))
  const preview = port.preview([
    ...spray,
    proposal('other-edge', { rootViolationKey: 'users:/api/users/:id:bola' }),
    proposal('keyless'),
  ])
  assert.deepEqual(preview.accepted.map(p => p.id), ['other-edge', 'keyless'])
  const expectedClosures: FrontierRootEdgeClosureRecord[] = spray.map(p => ({
    proposalId: p.id,
    rootViolationKey: p.rootViolationKey!,
    reason: 'root_violation_edge_closed',
    primaryFindingId: 'finding-v1',
  }))
  assert.deepEqual(preview.closedByRootEdge, expectedClosures)
  assert.deepEqual(preview.rejected, spray.map(p => ({ proposalId: p.id, reason: 'closed_root_edge', rootViolationKey: p.rootViolationKey })))
  assert.deepEqual(preview.counts, { proposed: 6, accepted: 2, rejected: 4, closedByRootEdge: 4 })
  assert.equal(port.isRootViolationEdgeClosed('ORDERS:/api/orders/:id:bola'), true)
})

test('normalizeRootViolationEdgeKey trims, collapses whitespace and lowercases; blank keys normalize to empty', () => {
  assert.equal(normalizeRootViolationEdgeKey('  Edge:A \t  B\n'), 'edge:a b')
  assert.equal(normalizeRootViolationEdgeKey('edge:a b'), normalizeRootViolationEdgeKey('EDGE:A   B'))
  assert.equal(normalizeRootViolationEdgeKey('   '), '')
  assert.equal(normalizeRootViolationEdgeKey(undefined as unknown as string), '')
})

test('FrontierPort instances have fully isolated state (no shared module singleton)', () => {
  const a = createFrontierPort()
  const b = createFrontierPort()
  a.closeRootViolationEdge('edge:shared', 'finding-a')
  a.markInFlight('step-1')
  const pa = a.preview([proposal('c1')])
  a.commit(pa, pa.revision)
  const preview = b.preview([proposal('c1'), proposal('step-1'), proposal('s', { rootViolationKey: 'edge:shared' })])
  assert.deepEqual(preview.accepted.map(p => p.id), ['c1', 'step-1', 's'])
  assert.equal(b.getRevision(), 0)
  assert.equal(a.getRevision(), 2)
  assert.deepEqual(b.getClosedRootViolationEdges(), [])
})

// ---------------------------------------------------------------------------------------------
// 5. StepSource composition
// ---------------------------------------------------------------------------------------------

test('composeStepSources aggregates threat-model / chain-planner / variant-sweep sources with stamped sourceIds', async () => {
  const sources = [
    createThreatModelStepSource(() => [draft('tm-1', { priority: 1 })], { phases: ['investigation'] }),
    createChainPlannerStepSource(async () => [draft('cp-1', { priority: 5 }), draft('cp-2', { priority: 1, sourceId: 'spoofed' })]),
    createVariantSweepStepSource(() => [draft('vs-1', { priority: 5 })]),
  ]
  const out = await composeStepSources(sources, plannerView(), { maxProposals: 10 }, liveSignal())
  assert.deepEqual(out.map(p => [p.id, p.sourceId]), [
    ['cp-1', CHAIN_PLANNER_STEP_SOURCE_ID],
    ['vs-1', VARIANT_SWEEP_STEP_SOURCE_ID],
    ['tm-1', THREAT_MODEL_STEP_SOURCE_ID],
    ['cp-2', CHAIN_PLANNER_STEP_SOURCE_ID],
  ], 'priority desc, ties by source order then local order')
  assert.ok(Object.isFrozen(out) && out.every(p => Object.isFrozen(p)))

  // Default phase gating: the threat model does not propose during investigation.
  const gated = await composeStepSources([createThreatModelStepSource(() => [draft('tm-x')])], plannerView(), { maxProposals: 5 }, liveSignal())
  assert.deepEqual(gated, [])
  assert.deepEqual(STEP_SOURCES.map(s => s.id), [THREAT_MODEL_STEP_SOURCE_ID, CHAIN_PLANNER_STEP_SOURCE_ID, VARIANT_SWEEP_STEP_SOURCE_ID])
  assert.ok(Object.isFrozen(STEP_SOURCES))
  assert.deepEqual(await composeStepSources(STEP_SOURCES, plannerView(), { maxProposals: 5 }, liveSignal()), [])
})

test('composeStepSources strictly enforces maxProposals, exhausted budgets and expired deadlines', async () => {
  const calls: string[] = []
  const sources = [
    recordingSource('s1', [draft('a'), draft('b')], calls),
    recordingSource('s2', [draft('c'), draft('d'), draft('e')], calls),
    recordingSource('s3', [draft('f')], calls),
  ]
  const capped = await composeStepSources(sources, plannerView(), { maxProposals: 3 }, liveSignal())
  assert.deepEqual(capped.map(p => p.id), ['a', 'b', 'c'])
  assert.deepEqual(calls, ['s1:3', 's2:1'], 'each source only gets the remaining budget; s3 is never invoked')
  assert.ok(capped.every(p => p.sourceId !== 'spoofed'))

  calls.length = 0
  assert.deepEqual(await composeStepSources(sources, plannerView(), { maxProposals: 0 }, liveSignal()), [])
  assert.deepEqual(await composeStepSources(sources, plannerView({}, true), { maxProposals: 5 }, liveSignal()), [])
  assert.deepEqual(await composeStepSources(sources, plannerView(), { maxProposals: 5, deadlineMs: 1_000 }, liveSignal(), { now: () => 1_000 }), [])
  assert.deepEqual(calls, [], 'no source invoked for zero/exhausted/expired budgets')

  let clock = 0
  const timed = [
    recordingSource('t1', [draft('t1-a')], calls, () => { clock = 50 }),
    recordingSource('t2', [draft('t2-a')], calls),
  ]
  const partial = await composeStepSources(timed, plannerView(), { maxProposals: 5, deadlineMs: 50 }, liveSignal(), { now: () => clock })
  assert.deepEqual(partial.map(p => p.id), ['t1-a'])
  assert.deepEqual(calls, ['t1:5'], 'deadline expiring mid-composition stops before the next source')
})

test('composeStepSources respects AbortSignal before and between sources', async () => {
  const calls: string[] = []
  const pre = new AbortController()
  pre.abort()
  assert.deepEqual(await composeStepSources([recordingSource('s1', [draft('a')], calls)], plannerView(), { maxProposals: 5 }, pre.signal), [])
  assert.deepEqual(calls, [])

  const mid = new AbortController()
  const sources = [
    recordingSource('s1', [draft('a')], calls),
    recordingSource('s2', [draft('b')], calls, () => mid.abort()),
    recordingSource('s3', [draft('c')], calls),
  ]
  const out = await composeStepSources(sources, plannerView(), { maxProposals: 5 }, mid.signal)
  assert.deepEqual(out.map(p => p.id), ['a'], 'output of the source running at abort time is discarded')
  assert.deepEqual(calls, ['s1:5', 's2:4'])

  const failing: StepSource = { id: 'boom', async propose() { throw new Error('provider failed') } }
  await assert.rejects(composeStepSources([failing], plannerView(), { maxProposals: 1 }, liveSignal()), /provider failed/)
})

test('composeStepSources drops proposals on view-closed root edges by default and can defer to the FrontierPort', async () => {
  const source = createVariantSweepStepSource(() => [
    draft('v2', { rootViolationKey: 'Edge:Root' }),
    draft('w1', { rootViolationKey: 'edge:other' }),
  ])
  const view = plannerView({ closedRootViolationEdges: ['  edge:root '] })
  const filtered = await composeStepSources([source], view, { maxProposals: 5 }, liveSignal())
  assert.deepEqual(filtered.map(p => p.id), ['w1'])
  const unfiltered = await composeStepSources([source], view, { maxProposals: 5 }, liveSignal(), { filterClosedRootEdges: false })
  assert.deepEqual(unfiltered.map(p => p.id), ['v2', 'w1'])

  const port = createFrontierPort()
  port.closeRootViolationEdge('edge:root', 'finding-root')
  const preview = port.preview(unfiltered)
  assert.deepEqual(preview.closedByRootEdge, [{ proposalId: 'v2', rootViolationKey: 'Edge:Root', reason: 'root_violation_edge_closed', primaryFindingId: 'finding-root' }])
})

test('end-to-end: compose -> preview -> commit -> closeRootViolationEdge -> lateral spray blocked', async () => {
  const root = 'tenant-a:/api/invoices/:id:idor'
  let wave = 0
  const sweep = createVariantSweepStepSource(() => {
    wave += 1
    return wave === 1
      ? [draft('v1', { rootViolationKey: root, priority: 9 }), draft('probe-x', { priority: 2 })]
      : ['v2', 'v3', 'v4', 'v5'].map(id => draft(id, { rootViolationKey: root, priority: 5 })).concat(draft('probe-y'))
  })
  const port = createFrontierPort()
  const budget: StepBudget = { maxProposals: 8 }
  const plan = (view: PlannerView): Promise<readonly StepProposal[]> =>
    ExecReconPlanner.prototype.proposeFrontierSteps.call(null, view, budget, liveSignal(), [sweep])

  const firstPreview = port.preview(await plan(plannerView()))
  assert.deepEqual(firstPreview.accepted.map(p => p.id), ['v1', 'probe-x'])
  assert.deepEqual(port.commit(firstPreview, firstPreview.revision), { committed: ['v1', 'probe-x'], stale: false })
  port.closeRootViolationEdge(root, 'finding-v1')

  // The view lags the port (edge not yet projected): the FrontierPort still blocks the spray.
  const second = port.preview(await plan(plannerView()))
  assert.deepEqual(second.accepted.map(p => p.id), ['probe-y'])
  assert.deepEqual(second.closedByRootEdge.map(c => c.proposalId), ['v2', 'v3', 'v4', 'v5'])
  assert.equal(second.counts.closedByRootEdge, 4)
  assert.deepEqual(port.commit(second, second.revision), { committed: ['probe-y'], stale: false })

  // Once projected into the PlannerView, the planner stops proposing on the closed edge at all.
  const third = await plan(plannerView({ closedRootViolationEdges: port.getClosedRootViolationEdges().map(([k]) => k) }))
  assert.deepEqual(third.map(p => p.id), ['probe-y'])
  assert.deepEqual(port.preview(third).rejected, [{ proposalId: 'probe-y', reason: 'duplicate' }])
})

// ---------------------------------------------------------------------------------------------
// 6. ExecBoardManager integration
// ---------------------------------------------------------------------------------------------

function boardFixture(): { board: ExecBoardManager; evicted: string[] } {
  const evicted: string[] = []
  const host = {
    storage: { boardMember: () => null } as unknown as Store,
    warm: { evictRun: (runId: string) => { evicted.push(runId) } },
    boardHandleByAssignment: new Map<string, string>(),
    approvedOriginsSet: () => new Set<string>(),
    scheduleWake: () => {},
  } as unknown as ExecBoardHost
  return { board: new ExecBoardManager(host), evicted }
}

test('ExecBoardManager owns one isolated FrontierPort per run and evicts it on cleanupRun', () => {
  const { board, evicted } = boardFixture()
  const port = board.frontierPortFor('run-1')
  assert.ok(port instanceof DefaultFrontierPort)
  assert.equal(board.frontierPortFor('run-1'), port)
  assert.notEqual(board.frontierPortFor('run-2'), port)

  const preview = board.previewProposals('run-1', [proposal('a'), proposal('a')])
  assert.deepEqual(preview.counts, { proposed: 2, accepted: 1, rejected: 1, closedByRootEdge: 0 })
  assert.deepEqual(board.commitProposals('run-1', preview), { committed: ['a'], stale: false })
  assert.deepEqual(board.commitProposals('run-1', preview), { committed: [], stale: true })
  board.closeRootViolationEdge('run-1', 'edge:x', 'finding-x')
  assert.equal(board.previewProposals('run-1', [proposal('b', { rootViolationKey: 'edge:x' })]).counts.closedByRootEdge, 1)
  assert.equal(board.previewProposals('run-2', [proposal('b', { rootViolationKey: 'edge:x' })]).counts.accepted, 1)

  board.cleanupRun('run-1')
  assert.deepEqual(evicted, ['run-1'])
  assert.notEqual(board.frontierPortFor('run-1'), port, 'a fresh port after cleanup')
  assert.equal(board.frontierPortFor('run-1').getRevision(), 0)
})

test('ExecBoardManager.postVerificationVerdict closes a root edge only for confirmed verdicts carrying a key + finding', () => {
  const { board } = boardFixture()
  const run = { id: 'run-v' } as Run
  const base = { replaySpecId: 'spec-1', title: 'IDOR on invoices', rootViolationKey: 'edge:invoices' }
  assert.equal(board.postVerificationVerdict(run, { ...base, status: 'dismissed', findingId: 'f-1' }), null)
  assert.equal(board.frontierPortFor('run-v').isRootViolationEdgeClosed('edge:invoices'), false)
  assert.equal(board.postVerificationVerdict(run, { ...base, status: 'confirmed', findingId: null }), null)
  assert.equal(board.frontierPortFor('run-v').isRootViolationEdgeClosed('edge:invoices'), false)
  assert.equal(board.postVerificationVerdict(run, { replaySpecId: 'spec-2', title: 'no key', status: 'confirmed', findingId: 'f-2' }), null)
  assert.deepEqual(board.frontierPortFor('run-v').getClosedRootViolationEdges(), [])

  assert.equal(board.postVerificationVerdict(run, { ...base, status: 'confirmed', findingId: 'f-1' }), null)
  assert.deepEqual(board.frontierPortFor('run-v').getClosedRootViolationEdges(), [['edge:invoices', 'f-1']])
  // Re-posting the same verdict is deduped by the board yet the closure stays idempotent.
  board.postVerificationVerdict(run, { ...base, status: 'confirmed', findingId: 'f-1' })
  assert.equal(board.frontierPortFor('run-v').getRevision(), 1)
})
