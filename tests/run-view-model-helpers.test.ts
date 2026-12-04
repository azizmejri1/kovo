// Run/settings view-model helper contracts (hermetic, no browser, no .tsx).
//
// Salvaged from the retired never-run Playwright suites tests/ui/ui-bucket-b{1,2,3}-*.test.ts, whose
// static `src/**/*.tsx` imports made `node --test` fail to load the whole file
// (ERR_UNKNOWN_FILE_EXTENSION), so these pure `.ts` contracts never executed. Covers:
//   - model pool failover tiers + the reorder primitive against a temp Store (B1);
//   - the useServerDraft reconciliation contract (pristine follows, dirty/held never clobbered) (B1);
//   - one run vocabulary (mode × lifecycle × phase), state-aware run hero, failure-first triage
//     and the requests/min traffic sparkline (B2 [U4]/[U6]/[U7]);
//   - the single triage-aware findings projection and fix lifecycle derivation (B3 [U3]).
// Rendered DOM/geometry for these views lives in tests/ui/ui-polish-*.test.ts and
// tests/ui/e2e-ui-journeys.test.ts.
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { and, eq } from 'drizzle-orm'
import { configureModelPool, POOL_TIER_PRESETS } from '../scripts/configure-model-pool.ts'
import { canApproveDiscovery, canReviewScope, DEFAULT_PROVIDER } from '../src/domain.ts'
import { setModelProfilePrioritiesInStore } from '../src/server/app/rpc/models.ts'
import {
  lifecycleBreakdown,
  RUN_LIFECYCLES,
  RUN_PHASES,
  runLifecycleLabel,
  runLifecycleMeta,
  runLifecycleOf,
  runModeMeta,
  runModeOf,
  runPhaseOf,
} from '../src/components/run-state.ts'
import { runStatusLabel } from '../src/components/run/meta.ts'
import {
  ACTIVE_NOW_CAP,
  awaitingApprovalTitle,
  buildAttentionLane,
  buildTrafficSparkline,
  buildTurnTimeline,
  buildVerdict,
  capActiveNow,
  deriveRunHero,
  failureSignature,
  matchesTurnFilter,
  normalizeRunDetail,
  SPARK_QUIET_MS,
  toolOpenByDefault,
  traceWindow,
} from '../src/components/run/model.ts'
import type { Assignment, Detail, FindingRow } from '../src/components/run/model.ts'
import {
  editServerDraft,
  initialServerDraft,
  reconcileServerDraft,
  serverDraftFlags,
} from '../src/components/settings/useServerDraft.ts'
import {
  ACTIVE_TRIAGE_BUCKETS, indexFindingFixStates, projectRunFindings, projectTriagedFindings, runFindingsScopeContext,
} from '../src/findings-view.ts'
import type { FindingsViewInputRow } from '../src/findings-view.ts'
import { failoverPriorities, failoverRoleLabel } from '../src/model-pool-presets.ts'
import { listModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { modelProfiles } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'

const ORDER_DEPS = { modelProfiles, and, eq }

function writeKeyFile(dir: string, name: string, key: string): string {
  const path = join(dir, name)
  writeFileSync(path, `${key}\n`, { mode: 0o600 })
  return path
}

describe('B1 model pool failover tiers (internal CLI tiers + product ranking helpers)', () => {
  it('internal benchmark tiers live only in scripts/configure-model-pool.ts: ranked, keyless, HTTPS, above the default provider', async () => {
    assert.deepEqual(POOL_TIER_PRESETS.map(t => t.idKey), ['morph', 'opencode'])
    assert.deepEqual(POOL_TIER_PRESETS.map(t => t.tier), ['Primary', 'Fallback 1'])
    const priorities = POOL_TIER_PRESETS.map(t => t.priority)
    assert.deepEqual([...priorities].sort((a, b) => b - a), priorities, 'highest priority (tried first) leads')
    for (const tier of POOL_TIER_PRESETS) {
      assert.equal('key' in tier, false, `${tier.idKey}: a tier never carries a key`)
      assert.match(tier.endpoint, /^https:\/\//, `${tier.idKey}: HTTPS endpoint`)
      assert.ok(tier.priority > 100, `${tier.idKey}: tried before the default OpenRouter fallback (100)`)
      assert.notEqual(tier.endpoint, DEFAULT_PROVIDER.endpoint)
    }

    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-b1-pool-'))
    try {
      const keys = mkdtempSync(join(tmpdir(), 'kovo-b1-keys-'))
      const result = await configureModelPool({
        dataDir,
        morphKeyFile: writeKeyFile(keys, 'morph.key', 'morph-test-key-0001'),
        opencodeKeyFile: writeKeyFile(keys, 'opencode.key', 'opencode-test-key-0002'),
      })
      rmSync(keys, { recursive: true, force: true })
      assert.deepEqual(result.upserted.map(u => u.action), ['created', 'created'])
      for (const tier of POOL_TIER_PRESETS) {
        const saved = result.profiles.find(p => p.name === tier.name)
        assert.ok(saved, `${tier.idKey} profile saved`)
        assert.deepEqual(
          { endpoint: saved.endpoint, model: saved.model, protocol: saved.protocol, priority: saved.priority, contextWindow: saved.contextWindow, thinkingLevel: saved.thinkingLevel },
          { endpoint: tier.endpoint, model: tier.model, protocol: tier.protocol, priority: tier.priority, contextWindow: tier.contextWindow, thinkingLevel: tier.thinkingLevel },
        )
      }
    } finally {
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  it('failover ranks: rank 1 = Primary, priorities persist in steps of 10 (descending), stale orders are refused', async () => {
    assert.deepEqual(failoverPriorities(3), [30, 20, 10])
    assert.deepEqual([1, 2, 3, 4].map(failoverRoleLabel), ['Primary', 'Fallback 1', 'Fallback 2', 'Fallback 3'])

    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-b1-reorder-'))
    const storage = new Store(dataDir, { autoRecover: false })
    try {
      for (const [name, priority] of [['Alpha', 300], ['Bravo', 200], ['Charlie', 100]] as const) {
        await saveModelProfile({ name, endpoint: 'https://example.test/v1', model: `vendor/${name.toLowerCase()}`, protocol: 'responses', key: `sk-test-${name}-0001`, priority }, storage, { skipConnectionCheck: true })
      }
      const before = listModelProfiles(storage)
      assert.deepEqual(before.map(p => p.name), ['Alpha', 'Bravo', 'Charlie'])
      const reordered = [before[1]!.id, before[2]!.id, before[0]!.id]
      const result = setModelProfilePrioritiesInStore(reordered, storage, ORDER_DEPS)
      assert.deepEqual(result.priorities.map(p => p.priority), [30, 20, 10])
      const after = listModelProfiles(storage)
      assert.deepEqual(after.map(p => [p.name, p.priority]), [['Bravo', 30], ['Charlie', 20], ['Alpha', 10]])
      assert.throws(() => setModelProfilePrioritiesInStore(reordered.slice(0, 2), storage, ORDER_DEPS), /model pool changed/)
      assert.throws(() => setModelProfilePrioritiesInStore([...reordered.slice(0, 2), randomUUID()], storage, ORDER_DEPS), /model pool changed/)
      assert.deepEqual(listModelProfiles(storage).map(p => p.priority), [30, 20, 10], 'refused orders write nothing')
    } finally {
      storage.close()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

describe('B1 useServerDraft contract (pristine follows, dirty/held never clobbered)', () => {
  it('pristine drafts follow the server; dirty drafts are protected and flag serverChanged', () => {
    let s = initialServerDraft('Acme')
    s = reconcileServerDraft(s, 'Acme v2')
    assert.deepEqual(s, { draft: 'Acme v2', base: 'Acme v2', server: 'Acme v2', pinned: false }, 'pristine syncs')
    assert.equal(reconcileServerDraft(s, 'Acme v2'), s, 'no-op reconcile returns the same object (safe in render)')

    s = editServerDraft(s, 'My draft')
    assert.deepEqual(serverDraftFlags(s), { dirty: true, serverChanged: false })
    s = reconcileServerDraft(s, 'Renamed elsewhere')
    assert.equal(s.draft, 'My draft', 'background refresh never overwrites a dirty draft')
    assert.deepEqual(serverDraftFlags(s), { dirty: true, serverChanged: true })

    // Accept / reset: load the latest server value and end pristine.
    const accepted = initialServerDraft(s.server)
    assert.deepEqual(serverDraftFlags(accepted), { dirty: false, serverChanged: false })
    assert.equal(accepted.draft, 'Renamed elsewhere')

    // Our own save landing (server === draft) converges without touching the draft.
    const converged = reconcileServerDraft(s, 'My draft')
    assert.deepEqual(converged, { draft: 'My draft', base: 'My draft', server: 'My draft', pinned: false })
    assert.equal(editServerDraft(converged, prev => `${prev}!`).draft, 'My draft!')
  })

  it('a held (focused) pristine field is not overwritten until it is released', () => {
    let s = initialServerDraft('Acme')
    s = reconcileServerDraft(s, 'Changed', { hold: true })
    assert.equal(s.draft, 'Acme', 'focused input keeps its value')
    assert.deepEqual(serverDraftFlags(s), { dirty: false, serverChanged: true })
    s = reconcileServerDraft(s, 'Changed', { hold: false })
    assert.deepEqual(s, { draft: 'Changed', base: 'Changed', server: 'Changed', pinned: false }, 'released field follows')

    // Regression: while "Updated elsewhere" shows, re-typing the old value is an explicit choice —
    // releasing focus (clicking Save) must not snap the field to the server value.
    let held = reconcileServerDraft(initialServerDraft('Original'), 'Renamed', { hold: true })
    held = editServerDraft(held, 'Typo')
    held = editServerDraft(held, 'Original')
    held = reconcileServerDraft(held, 'Renamed', { hold: false })
    assert.equal(held.draft, 'Original', 'pinned draft survives blur')
    assert.deepEqual(serverDraftFlags(held), { dirty: true, serverChanged: true })
    assert.equal(reconcileServerDraft(held, 'Original').pinned, false, 'saving it converges and unpins')

    const eq = (a: { v: number }, b: { v: number }) => a.v === b.v
    const obj = initialServerDraft({ v: 1 })
    assert.equal(reconcileServerDraft(obj, { v: 1 }, { equals: eq }), obj, 'custom equality avoids churn on new objects')
  })
})

const NO_RAW = /\b(undefined|null|NaN)\b|1000\.0[kKM]/

describe('[U4] one run vocabulary: mode × lifecycle × phase', () => {
  it('maps tier × policy onto Passive / Supervised / Autonomous (tier 0 → Offline)', () => {
    assert.equal(runModeOf({ capabilityTier: 1, approvalPolicy: 'auto_review' }), 'passive')
    assert.equal(runModeOf({ capabilityTier: 2, approvalPolicy: 'strict' }), 'passive')
    assert.equal(runModeOf({ capabilityTier: 3, approvalPolicy: 'auto_review' }), 'supervised')
    assert.equal(runModeOf({ capabilityTier: 3, approvalPolicy: 'strict' }), 'supervised')
    assert.equal(runModeOf({ capabilityTier: 3, approvalPolicy: 'yolo' }), 'autonomous')
    assert.equal(runModeOf({ capabilityTier: 0, approvalPolicy: 'yolo' }), 'offline')
    assert.deepEqual(['passive', 'supervised', 'autonomous'].map(m => runModeMeta[m as 'passive'].label), ['Passive', 'Supervised', 'Autonomous'])
    for (const meta of Object.values(runModeMeta)) assert.equal(meta.scanLabel.startsWith(meta.label), true, `${meta.scanLabel} extends ${meta.label}`)
  })

  it('collapses every run status onto six lifecycles with label, tone and icon', () => {
    const expected: Record<string, string> = {
      running: 'running', waiting: 'awaiting_approval', paused: 'paused', budget_paused: 'paused',
      complete: 'complete', failed: 'failed', stopped: 'stopped', queued: 'paused', completed: 'complete', canceled: 'stopped',
    }
    for (const [status, lc] of Object.entries(expected)) assert.equal(runLifecycleOf(status), lc, status)
    assert.deepEqual(RUN_LIFECYCLES.map(lc => runLifecycleMeta[lc].label), ['Running', 'Paused', 'Awaiting approval', 'Complete', 'Failed', 'Stopped'])
    for (const lc of RUN_LIFECYCLES) {
      const m = runLifecycleMeta[lc]
      assert.ok(m.label && m.tone && m.icon && m.dot.startsWith('bg-'), lc)
    }
    // The shared run-line / rail label reads the same vocabulary.
    assert.equal(runStatusLabel('waiting'), 'Awaiting approval')
    assert.equal(runStatusLabel('budget_paused'), 'Paused')
    assert.equal(runLifecycleLabel(undefined), 'Stopped')
    assert.equal(runLifecycleOf('nonsense'), 'stopped')
  })

  it('posture breakdown counts each lifecycle exactly instead of lumping them under "in progress"', () => {
    const runs = [{ status: 'running' }, { status: 'waiting' }, { status: 'paused' }, { status: 'budget_paused' }, { status: 'complete' }]
    assert.equal(lifecycleBreakdown(runs).text, '1 running · 2 paused · 1 awaiting approval · 1 complete')
    assert.equal(lifecycleBreakdown([{ status: 'paused' }, { status: 'waiting' }]).text, '1 paused · 1 awaiting approval')
    assert.equal(lifecycleBreakdown([{ status: 'running' }, { status: 'waiting' }]).text, '1 running · 1 awaiting approval')
    // A terminal run still winding down live work reads as running in a live-only breakdown.
    assert.equal(lifecycleBreakdown([{ status: 'stopped' }], { liveOnly: true }).text, '1 running')
    assert.equal(lifecycleBreakdown([]).text, '')
    assert.equal(lifecycleBreakdown(Array.from({ length: 1_200 }, () => ({ status: 'complete' }))).text, '1,200 complete')
  })

  it('places run and worker phases on one labelled 5-step track', () => {
    assert.deepEqual(RUN_PHASES.map(p => p.label), ['Scope', 'Threat model', 'Investigation', 'Verification', 'Report'])
    const cases: [string, number, string][] = [
      ['consent', 1, 'Scope'], ['discovery', 1, 'Scope'], ['review', 1, 'Scope'], ['threat_model', 2, 'Threat model'],
      ['investigation', 3, 'Investigation'], ['verification', 4, 'Verification'], ['retest', 4, 'Verification'], ['complete', 5, 'Report'],
    ]
    for (const [phase, index, label] of cases) {
      const info = runPhaseOf(phase)
      assert.equal(info.index, index, phase)
      assert.equal(info.total, 5)
      assert.equal(info.ariaLabel, `Phase ${index} of 5: ${label}`)
    }
    assert.equal(runPhaseOf('complete').done, true)
    assert.equal(runPhaseOf(null).index, 1)
  })

  it('discovery consent is approvable exactly while waiting in consent; scope review keeps its own guard', () => {
    assert.equal(canApproveDiscovery('consent', 'waiting'), true)
    for (const status of ['running', 'paused', 'complete', 'failed', 'stopped', 'budget_paused'] as const) assert.equal(canApproveDiscovery('consent', status), false)
    assert.equal(canApproveDiscovery('review', 'waiting'), false)
    // Unchanged server-side scope guard: consent is not a scope-review phase.
    assert.equal(canReviewScope('consent', 'waiting'), false)
    assert.equal(canReviewScope('review', 'waiting'), true)
  })
})

describe('[U4] state-aware run hero', () => {
  const base = {
    phase: 'investigation', roundNo: 2, spentUsd: 4, budgetUsd: 25, spentRequests: 120, budgetRequests: 2_000,
    workers: [] as { status: string; outcome?: string | null }[], endedAt: Date.UTC(2026, 10, 20, 14, 2), fmtWhen: () => 'Nov 20, 14:02',
  }
  const hero = (over: Partial<Parameters<typeof deriveRunHero>[0]> & { status: string }) => deriveRunHero({ ...base, ...over })

  it('running: no filled primary, live summary, quiet inspect link', () => {
    const h = hero({ status: 'running', liveSummary: '2 active workers · IDOR differential', workers: [{ status: 'running' }] })
    assert.equal(h.lifecycle, 'running')
    assert.equal(h.title, 'Running — Investigation')
    assert.equal(h.primary, null)
    assert.equal(h.secondary?.id, 'inspect')
    assert.match(h.detail, /IDOR differential/)
  })

  it('budget paused names which budget stopped the run and offers Raise budget', () => {
    const req = hero({ status: 'budget_paused', spentRequests: 2_000, budgetRequests: 2_000 })
    assert.equal(req.title, 'Paused at request budget — 2,000 / 2,000')
    assert.deepEqual(req.primary, { id: 'raise_budget', label: 'Raise budget' })
    const usd = hero({ status: 'budget_paused', spentUsd: 25, budgetUsd: 25, budgetRequests: 0 })
    assert.equal(usd.title, 'Paused at spend budget — $25.00 / $25.00')
    assert.equal(hero({ status: 'budget_paused' }).title, 'Paused at budget')
  })

  it('paused offers Resume; awaiting approval offers Approve & start', () => {
    const p = hero({ status: 'paused', workers: [{ status: 'paused' }, { status: 'waiting_approval' }] })
    assert.equal(p.title, 'Paused — ready to resume')
    assert.deepEqual(p.primary, { id: 'resume', label: 'Resume' })
    assert.match(p.detail, /2 workers parked/)
    const w = hero({ status: 'waiting', phase: 'consent' })
    assert.equal(w.title, 'Awaiting approval — discovery consent')
    assert.equal(w.title, awaitingApprovalTitle('consent'))
    assert.deepEqual(w.primary, { id: 'approve', label: 'Approve & start' })
    assert.equal(hero({ status: 'waiting', phase: 'review' }).title, 'Awaiting approval — scope review')
  })

  it('failed counts exited workers and offers Show failed workers; stopped/complete carry no primary', () => {
    const f = hero({ status: 'failed', workers: [{ status: 'failed', outcome: 'Worker failed: UpstreamTimeout after 30s waiting for the model endpoint; parked.' }, { status: 'failed' }, { status: 'failed' }, { status: 'complete' }] })
    assert.equal(f.title, 'Failed — 3 workers exited')
    assert.equal(f.detail, 'UpstreamTimeout after 30s waiting for the model endpoint')
    assert.deepEqual(f.primary, { id: 'show_failed', label: 'Show failed workers' })
    assert.equal(hero({ status: 'failed' }).primary, null)
    const s = hero({ status: 'stopped', reportLabel: 'Report v2 (partial) · Nov 20, 14:02' })
    assert.equal(s.title, 'Stopped Nov 20, 14:02')
    assert.equal(s.primary, null)
    const c = hero({ status: 'complete', phase: 'complete', reportLabel: 'Report v3 · Nov 20, 14:02', context: ['Autonomous', '3 hosts'] })
    assert.equal(c.title, 'Complete — finished Nov 20, 14:02')
    assert.equal(c.detail, 'Report v3 · Nov 20, 14:02 · Autonomous · 3 hosts')
    assert.equal(c.primary, null)
  })

  it('never leaks raw null/undefined into hero copy across every status', () => {
    for (const status of ['running', 'waiting', 'paused', 'budget_paused', 'complete', 'failed', 'stopped', 'weird']) {
      const h = hero({ status, reportLabel: null, context: [null, undefined, false, ''], workers: [{ status: 'failed', outcome: null }] })
      assert.doesNotMatch(h.title + ' ' + h.detail, NO_RAW, status)
      assert.ok(!(h.title + h.detail).includes(' ·  ·'), status)
    }
  })
})

function worker(id: string, status: string, over: Partial<Assignment> = {}): Assignment {
  return { id, status, phase: 'investigation', title: `Worker ${id}`, objective: '', outcome: null, sourceOrigins: [], createdAt: Number(id.replace(/\D/g, '')) || 0, turnsUsed: 1, maxTurns: 10, requestsUsed: 1, ...over } as unknown as Assignment
}

describe('[U6] failure-first triage', () => {
  it('folds volatile tokens so identical failures share one signature', () => {
    const a = failureSignature('Worker failed: UpstreamTimeout after 30s waiting for the model endpoint; the step was parked.')
    const b = failureSignature('Worker failed: UpstreamTimeout after 41s waiting for the model endpoint; parked again')
    assert.equal(a, b)
    assert.equal(a, 'UpstreamTimeout after Ns waiting for the model endpoint')
    assert.equal(failureSignature('Upstream returned 503 after 3 retries.'), 'Upstream returned 503 after N retries')
    assert.equal(failureSignature(null), 'Worker exited without a recorded reason')
    assert.ok(failureSignature('x'.repeat(400)).length <= 96)
  })

  it('groups failed workers ×N, lists approvals and stalled workers, each worker once', () => {
    const ws = [
      ...Array.from({ length: 5 }, (_, i) => worker(`f${i}`, 'failed', { outcome: `UpstreamTimeout after ${30 + i}s waiting for the model endpoint; parked.` })),
      worker('g1', 'failed', { outcome: 'Scope guard denied a request outside the approved hosts.' }),
      worker('a1', 'waiting_approval'),
      worker('p1', 'paused'),
      worker('r1', 'running'),
      worker('c1', 'complete'),
    ]
    const live = buildAttentionLane(ws, 'running')
    assert.deepEqual(live.groups.map(g => [g.kind, g.workers.length]), [['failed', 5], ['failed', 1], ['approval', 1], ['stalled', 1]])
    assert.equal(live.ids.size, 8)
    assert.ok(!live.ids.has('r1') && !live.ids.has('c1'))
    // A paused run parks its workers on purpose: they stay in Active now, not "stalled".
    const paused = buildAttentionLane(ws, 'paused')
    assert.deepEqual(paused.groups.map(g => g.kind), ['failed', 'failed', 'approval'])
    // Terminal runs keep only the failures.
    assert.deepEqual(buildAttentionLane(ws, 'complete').groups.map(g => g.kind), ['failed', 'failed'])
    // Scale: 5,000 workers stay fast and grouped.
    const t0 = Date.now()
    const many = Array.from({ length: 5_000 }, (_, i) => worker(`m${i}`, i % 2 ? 'failed' : 'complete', { outcome: `UpstreamTimeout after ${i}s; parked.` }))
    const lane = buildAttentionLane(many, 'running')
    assert.equal(lane.groups.length, 1)
    assert.equal(lane.groups[0]!.workers.length, 2_500)
    assert.ok(Date.now() - t0 < 2_000)
  })

  it('caps Active now at 6 rows behind "Show all"', () => {
    assert.equal(ACTIVE_NOW_CAP, 6)
    const nine = Array.from({ length: 9 }, (_, i) => i)
    assert.deepEqual(capActiveNow(nine, false), { shown: [0, 1, 2, 3, 4, 5], hidden: 3 })
    assert.deepEqual(capActiveNow(nine, true), { shown: nine, hidden: 0 })
    assert.deepEqual(capActiveNow([1, 2], false), { shown: [1, 2], hidden: 0 })
  })

  it('turn timeline: proportional bars, outcome segments, filters, equal ticks without durations', () => {
    const turns = [
      { turn: 1, durationMs: 2_000, tools: [{ id: 'a', status: 'ok' as const, durationMs: 1_500 }, { id: 'b', status: 'ok' as const, durationMs: 500 }] },
      { turn: 2, durationMs: 14_000, tools: [{ id: 'c', status: 'error' as const, durationMs: 13_000 }] },
      { turn: 3, durationMs: 7_000, tools: [{ id: 'd', status: 'finding' as const }] },
      { turn: 4, tools: [] },
    ]
    const tl = buildTurnTimeline(turns)
    assert.equal(tl.proportional, true)
    assert.equal(tl.rows[1]!.width, 1)
    assert.equal(tl.rows[0]!.width, 2 / 14)
    assert.deepEqual(tl.rows[0]!.segments.map(s => s.share), [0.75, 0.25])
    assert.deepEqual(tl.counts, { all: 4, errors: 1, findings: 1, slow: 1 })
    assert.deepEqual(tl.rows.filter(r => matchesTurnFilter(r, 'slow')).map(r => r.turn), [2])
    assert.deepEqual(tl.rows.filter(r => matchesTurnFilter(r, 'errors')).map(r => r.turn), [2])
    assert.ok(tl.rows[3]!.width > 0, 'no-duration turn still draws a tick')
    const flat = buildTurnTimeline([{ turn: 1, tools: [{ id: 'x', status: 'ok' }, { id: 'y', status: 'pending' }] }, { turn: 2, tools: [] }])
    assert.equal(flat.proportional, false)
    assert.deepEqual(flat.rows.map(r => r.width), [1, 1])
    assert.deepEqual(flat.rows[0]!.segments.map(s => s.share), [0.5, 0.5])
    assert.equal(toolOpenByDefault('ok'), false)
    assert.equal(toolOpenByDefault('pending'), false)
    assert.equal(toolOpenByDefault('error'), true)
    assert.equal(toolOpenByDefault('finding'), true)
  })

  it('windows traces past 40 turns and leaves short traces whole', () => {
    assert.deepEqual(traceWindow(40, 0), { start: 0, end: 40, windowed: false })
    const w = traceWindow(150, 0)
    assert.equal(w.windowed, true)
    assert.ok(w.end - w.start <= 40)
    const mid = traceWindow(150, 100)
    assert.ok(mid.start <= 100 && mid.end > 100)
    assert.ok(traceWindow(150, 149).end === 150)
  })
})

describe('[U7] requests/min traffic sparkline', () => {
  const now = Date.UTC(2026, 10, 28, 12, 0)
  const MIN = 60_000

  it('live runs chart the last 60 minutes with a req/min cap line and denied ticks', () => {
    const exchanges = [
      ...Array.from({ length: 40 }, (_, i) => ({ createdAt: now - 5 * MIN + i * 100, status: i % 10 === 0 ? 403 : 200 })),
      { createdAt: now - 30 * MIN, status: 429 },
      { createdAt: now - 30 * MIN + 10, status: 503 },
      { createdAt: now - 3 * 60 * MIN, status: 200 }, // outside the live window
    ]
    const s = buildTrafficSparkline({ status: 'running', createdAt: now - 4 * 60 * MIN, now, maxRpsPerOrigin: 1, exchanges, events: [] })
    assert.equal(s.window, 'live')
    assert.equal(s.buckets.length, 60)
    assert.equal(s.t1, now)
    assert.equal(s.bucketMs, MIN)
    assert.equal(s.capPerMin, 60)
    assert.equal(s.capInScale, true)
    assert.equal(s.peakPerMin, 40)
    assert.equal(s.total, 42)
    assert.equal(s.denied, 6)
    assert.equal(s.buckets[55]!.count, 40)
    assert.equal(s.buckets[55]!.denied, 4)
    assert.equal(s.buckets[30]!.denied, 2)
    assert.equal(s.quiet, false)
    assert.ok(s.yMax >= s.capPerMin)
  })

  it('terminal runs chart the full traffic span (never stretched by late records)', () => {
    const start = now - 6 * 60 * MIN
    const exchanges = Array.from({ length: 30 }, (_, i) => ({ createdAt: start + i * 10 * MIN, status: 200 }))
    const s = buildTrafficSparkline({ status: 'complete', createdAt: start, now, maxRpsPerOrigin: 20, exchanges, events: [] })
    assert.equal(s.window, 'full')
    assert.equal(s.t0, start)
    assert.ok(s.t1 >= start + 290 * MIN && s.t1 <= start + 300 * MIN, `ends at last traffic, got ${(s.t1 - start) / MIN} min`)
    assert.ok(s.buckets.length <= 60)
    assert.equal(s.buckets.reduce((a, b) => a + b.count, 0), 30)
    assert.equal(s.capInScale, false, 'a 1,200/min cap is labelled off-scale next to ~0.1/min traffic')
    assert.equal(s.quiet, false)
    const forced = buildTrafficSparkline({ status: 'running', createdAt: start, now, maxRpsPerOrigin: 20, exchanges, events: [], window: 'full' })
    assert.equal(forced.window, 'full')
  })

  it('prefers broker events, flags quiet live runs, and has a clean empty state', () => {
    const events = [
      { kind: 'broker.allowed', createdAt: now - 20 * MIN },
      { kind: 'broker.allowed', createdAt: now - 20 * MIN + 1 },
      { kind: 'broker.denied', createdAt: now - 19 * MIN },
      { kind: 'worker.complete', createdAt: now },
    ]
    const s = buildTrafficSparkline({ status: 'paused', createdAt: now - 90 * MIN, now, maxRpsPerOrigin: 5, exchanges: [{ createdAt: now - 40 * MIN, status: 200 }], events })
    assert.equal(s.total, 2, 'event stream wins over the loaded exchange window')
    assert.equal(s.denied, 1)
    assert.equal(s.quiet, true, 'no traffic in the last 10 minutes of a live run')
    assert.equal(s.lastAt, now - 19 * MIN)
    assert.ok(now - (s.lastAt ?? 0) > SPARK_QUIET_MS)
    const empty = buildTrafficSparkline({ status: 'running', createdAt: now - MIN, now, maxRpsPerOrigin: 5, exchanges: [], events: [] })
    assert.equal(empty.empty, true)
    assert.equal(empty.quiet, false)
    assert.equal(empty.peakPerMin, 0)
    assert.ok(empty.buckets.every(b => b.perMin === 0))
    const junk = buildTrafficSparkline({ status: 'complete', createdAt: NaN, now, maxRpsPerOrigin: 0, exchanges: [{ createdAt: NaN, status: 200 }], events: [{ kind: 'broker.allowed', createdAt: Infinity }] })
    assert.equal(junk.empty, true)
    assert.ok(junk.buckets.length >= 1 && Number.isFinite(junk.t0) && Number.isFinite(junk.t1))
  })
})

const A = 'https://app.b3-proof.example'
const B = 'https://api.b3-proof.example'

type Row = FindingsViewInputRow & { title: string; evidenceIds: string[]; findingKind: string }
let seq = 0
function row(over: Partial<Row> & Pick<Row, 'status'>): Row {
  seq += 1
  return { id: `u-${seq}`, origin: A, severity: 'medium', title: `Finding ${seq}`, evidenceIds: [], findingKind: 'baseline_check', verificationStatus: null, ...over }
}

function mixedRows(): Row[] {
  return [
    row({ status: 'confirmed', severity: 'critical' }),
    row({ status: 'confirmed', severity: 'high' }),
    row({ status: 'confirmed', severity: 'medium', operatorTriage: { status: 'open', severityOverride: 'high', notes: '' } }),
    row({ status: 'needs_review', severity: 'high' }),
    row({ status: 'needs_review', severity: 'low' }),
    row({ status: 'static_verified', severity: 'medium', verificationTier: 'static_verified' }),
    row({ status: 'pending', severity: 'low' }),
    row({ status: 'proposed', severity: 'low' }),
    row({ status: 'inconclusive', severity: 'medium' }),
    row({ status: 'dismissed', severity: 'high' }),
    row({ status: 'confirmed', severity: 'critical', operatorTriage: { status: 'false_positive', severityOverride: 'critical', notes: 'benign canary' } }),
    row({ status: 'confirmed', severity: 'high', operatorTriage: { status: 'accepted_risk', severityOverride: 'critical', notes: '' } }),
    row({ status: 'needs_review', severity: 'medium', operatorTriage: { status: 'false_positive', severityOverride: null, notes: '' } }),
    row({ status: 'confirmed', severity: 'high', origin: 'https://out-of-scope.example' }),
  ]
}

function fakeDetail(overrides: Record<string, unknown> = {}): Detail {
  const createdAt = 1_700_000_000_000
  const candidates = [{ id: 'asset-1', origin: A, source: 'seed', thirdParty: false }, { id: 'asset-2', origin: B, source: 'seed', thirdParty: false }]
  const base = {
    run: {
      id: 'run-1', projectId: 'proj-1', workspaceId: 'ws-1', tenantId: 'default', originalGoal: 'Verify auth', goal: 'Verify auth',
      goalRevision: 1, scopeRevision: 1, coordinatorId: 'coord-1', phase: 'investigation', status: 'paused', sourceMode: 'public', capabilityTier: 2,
      approvalPolicy: 'auto_review', approvedEndpointPatterns: [], approvedPersonaIds: [], roundNo: 1, budgetUsd: 25, budgetRequests: 0, spentUsd: 1,
      spentTokens: 1000, spentRequests: 10, turnsUsed: 2, maxRpsPerOrigin: 5, workerConcurrency: 6, workerMaxTurns: 150, dynamicStepBudget: null,
      multiTrialEnabled: true, phase0CompletedAt: null, reviewPlan: null, candidates, approved: ['asset-1', 'asset-2'], authOrigins: [], assetOrigins: [],
      environmentMode: 'prod_readonly', routeDenylist: [], createdAt,
    },
    project: { id: 'proj-1', workspaceId: 'ws-1', tenantId: 'default', name: 'Demo', environment: 'public', seeds: [A], defaultScope: [A], labConfig: null, sandboxWriteAllowlist: [], createdAt },
    personas: [], specs: [], threatModel: null, chainSteps: [], facts: [], graphEdges: [], digests: [], assignments: [], approvals: [], exchangesSummary: [],
    coverageEntries: [], endpoints: [], endpointParams: [], apiDependencies: [], labTelemetry: [], openProofGaps: [], sastRuns: [], surfaceProbes: [],
    patchProposals: [], replaySpecs: [], retestRuns: [], findings: [], provenanceCounts: { deterministic_floor: 0, agent_confirmed: 0, static_advisory: 0, open_proof_gap: 0 },
    messages: [], boardMembers: [], boardMessages: [], evidence: [], reports: [], cursor: 0, hasModel: true, labTarget: null, localLabEnvEnabled: false,
  }
  return { ...base, ...overrides } as unknown as Detail
}

describe('[U3] single triage-aware findings projection', () => {
  it('bucket totals equal the headline projection counts and the All tab is the active sum', () => {
    const rows = mixedRows()
    const ctx = { approvedOrigins: [A, B] }
    const p = projectTriagedFindings(rows, ctx)
    const c = projectRunFindings(rows, ctx).counts
    assert.equal(p.counts.confirmed, c.confirmed)
    assert.equal(p.counts.needs_review, c.needsReview)
    assert.equal(p.counts.dismissed, c.dismissed)
    assert.equal(p.counts.suppressed, c.suppressed)
    assert.equal(p.counts.static_verified, c.advisories)
    assert.equal(p.counts.pending, c.pending)
    assert.equal(p.counts.inconclusive, c.inconclusive)
    assert.equal(p.counts.excluded, c.excluded)
    assert.equal(p.counts.all, ACTIVE_TRIAGE_BUCKETS.reduce((n, b) => n + p.counts[b], 0))
    assert.equal(p.rows.length, p.counts.all + p.counts.suppressed)
    assert.deepEqual([p.counts.confirmed, p.counts.needs_review, p.counts.dismissed, p.counts.suppressed, p.counts.excluded], [3, 2, 1, 3, 1])
  })

  it('needs_review is never confirmed: disposition unverified, counted under needsReview only', () => {
    const p = projectTriagedFindings(mixedRows())
    const review = p.rows.filter(r => r.finding.status === 'needs_review' && r.bucket !== 'suppressed')
    assert.equal(review.length, 2)
    for (const r of review) {
      assert.equal(r.bucket, 'needs_review')
      assert.equal(r.item.disposition, 'unverified')
      assert.notEqual(r.item.disposition, 'confirmed')
    }
    assert.ok(!p.view.confirmed.some(x => x.finding.status === 'needs_review'))
  })

  it('false_positive / accepted_risk with a severity override route to Suppressed, never Confirmed or Critical', () => {
    const p = projectTriagedFindings(mixedRows())
    const suppressed = p.rows.filter(r => r.item.suppressedBy)
    assert.equal(suppressed.length, 3)
    for (const r of suppressed) assert.equal(r.bucket, 'suppressed')
    const active = p.rows.filter(r => r.bucket !== 'suppressed')
    assert.ok(!active.some(r => r.item.suppressedBy), 'no suppressed row in an active bucket')
    assert.equal(p.view.counts.byConfirmedSeverity.critical, 1, 'only the untriaged critical counts as confirmed critical')
    assert.ok(!p.view.confirmed.some(x => x.suppressedBy))
  })

  it('effective severity is severityOverride ?? severity and keeps the machine severity', () => {
    const p = projectTriagedFindings(mixedRows())
    const overridden = p.rows.find(r => r.finding.operatorTriage?.status === 'open')!
    assert.equal(overridden.effectiveSeverity, 'high')
    assert.equal(overridden.machineSeverity, 'medium')
    assert.equal(overridden.severityOverridden, true)
    assert.ok(p.rows.filter(r => r !== overridden && !r.finding.operatorTriage?.severityOverride).every(r => !r.severityOverridden))
  })

  it('agrees with buildVerdict for the same run (scope context mirrors the headline)', () => {
    const findings = mixedRows() as unknown as FindingRow[]
    const d = normalizeRunDetail(fakeDetail({ findings }))
    const v = buildVerdict(d, d.findings, false)
    const p = projectTriagedFindings(d.findings, runFindingsScopeContext(d.run, d.facts))
    assert.equal(p.counts.confirmed, v.confirmed)
    assert.equal(p.counts.suppressed, v.suppressed)
    assert.equal(p.counts.dismissed, v.n.dismissed)
    assert.equal(p.counts.static_verified + p.counts.confirmed, v.reportable)
  })
})

describe('[U3] fix lifecycle derivation', () => {
  it('derives none / verifying / verified_fixed / still_reproducible from retests and retest workers', () => {
    const t = 1_700_000_000_000
    const fs = [{ id: 'a' }, { id: 'b' }, { id: 'c', replaySpecId: 'rs-c' }, { id: 'd' }, { id: 'e' }, { id: 'f-1' }]
    const m = indexFindingFixStates(fs, {
      retestRuns: [
        { findingId: 'a', verdict: 'reproduced', createdAt: t },
        { findingId: 'a', verdict: 'fixed', createdAt: t + 10 },
        { findingId: 'b', verdict: 'fixed', createdAt: t + 10 },
        { findingId: 'b', verdict: 'reproduced', createdAt: t + 20 },
        { findingId: 'd', verdict: 'inconclusive', createdAt: t },
        null,
        { findingId: 42 as unknown as string, verdict: 'fixed' },
      ],
      assignments: [
        { phase: 'retest', status: 'running', objective: 'Verify Fix for replay rs-c' },
        { phase: 'retest', status: 'complete', objective: 'e' },
        { phase: 'retest', status: 'queued', objective: 'Verify Fix for finding f-12' },
        null,
      ],
      replaySpecs: [{ id: 'rs-c', findingId: 'c' }, null],
    })
    assert.deepEqual(m.get('a'), { state: 'verified_fixed', at: t + 10 })
    assert.deepEqual(m.get('b'), { state: 'still_reproducible', at: t + 20 })
    assert.equal(m.get('c')?.state, 'verifying')
    assert.equal(m.get('d')?.state, 'none')
    assert.deepEqual(m.get('e'), { state: 'none', at: null })
    assert.equal(m.get('f-1')?.state, 'none', 'ids match as whole tokens, never as substrings (f-1 vs f-12, a vs "replay")')
    assert.doesNotThrow(() => indexFindingFixStates([{ id: 'x' }], { retestRuns: null, assignments: undefined, replaySpecs: null }))
  })
})
