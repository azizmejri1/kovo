/**
 * Stream E1 — smart parallel-trial pacing (fast, hermetic, behavioral; no source-text assertions).
 *
 * Pins, through runtime behavior only: multi-trial fan-out spends at most one upfront duplicate
 * trial per hypothesis and only on truly idle worker slots (running assignments count as busy).
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'

import { computeMultiTrialFanout, multiTrialSurplusSlots, planMultiTrialExpansion } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { Execution } from '../src/server/execution.ts'
import type { Run } from '../src/server/store.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeStore, setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = 'https://app.example.test'

function stubBackend(): WorkerBackend {
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async openSession(): Promise<WorkerSession> {
      return {
        stage: async name => `/evidence/${name}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async req => ({ verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
        close: async () => undefined,
      }
    },
    async verifyStaticAst(_aid, req) {
      return { verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
    },
  }
}

interface EngineInternals {
  expandEligibleMultiTrialSteps(run: Run): void
  active: Map<string, unknown>
}

async function engineFixture(t: TestContext) {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
  const engine = new Execution(storage, { backend: stubBackend(), deterministicSweep: false })
  t.after(() => stopExecution(engine as unknown as Parameters<typeof stopExecution>[0]))
  const internals = engine as unknown as EngineInternals
  return { storage, run: storage.run(runId), internals }
}

// ---------------------------------------------------------------------------
// (4) Parallel-trial fan-out pacing
// ---------------------------------------------------------------------------

const queuedStep = (id: number, priority: number, extra: Record<string, unknown> = {}) => ({
  id: `step-${id}`, title: `Hypothesis ${id}`, status: 'ready' as const, priority, dependsOnFactIds: [] as string[], trialGroupId: null as string | null, ...extra,
})

test('(4) high-priority suspects get at most one upfront duplicate trial', () => {
  for (const priority of [88, 92, 96, 100]) {
    assert.equal(computeMultiTrialFanout({ multiTrialEnabled: true, workerConcurrency: 8 }, { priority, dependsOnFactIds: [], trialGroupId: null }), 2, `priority ${priority}`)
  }
  assert.equal(computeMultiTrialFanout({ multiTrialEnabled: true, workerConcurrency: 8 }, { priority: 60, dependsOnFactIds: ['f1'], trialGroupId: null }, new Set(['f1'])), 2)
  assert.equal(computeMultiTrialFanout({ multiTrialEnabled: true, workerConcurrency: 8 }, { priority: 85, dependsOnFactIds: [], trialGroupId: null }), 1)
  assert.equal(computeMultiTrialFanout({ multiTrialEnabled: true, workerConcurrency: 8 }, { priority: 99, dependsOnFactIds: [], trialGroupId: 'grp' }), 1, 'existing trials never re-expand')
  const idle = planMultiTrialExpansion({ steps: [queuedStep(1, 96)], concurrency: 8 })
  assert.deepEqual(idle.map(e => e.fanout), [2], 'an idle fleet still adds exactly one duplicate')
})

test('(4) duplicate trials only spend truly idle slots: running assignments count as busy', () => {
  assert.equal(multiTrialSurplusSlots(1, 6, 5), 0)
  assert.equal(multiTrialSurplusSlots(1, 6, 4), 1)
  assert.equal(multiTrialSurplusSlots(1, 6, -3), 5, 'negative active counts clamp to 0')
  const steps = [queuedStep(1, 96), queuedStep(2, 92)]
  assert.deepEqual(planMultiTrialExpansion({ steps, concurrency: 6, activeAssignments: 4 }), [], 'busy fleet: no upfront duplicates')
  const one = planMultiTrialExpansion({ steps, concurrency: 6, activeAssignments: 3 })
  assert.deepEqual(one.map(e => [e.step.id, e.fanout]), [['step-1', 2]], 'one idle slot buys one duplicate for the top hypothesis')
  const both = planMultiTrialExpansion({ steps, concurrency: 6, activeAssignments: 0 })
  assert.deepEqual(both.map(e => e.fanout), [2, 2])
})

test('(4) live Execution expansion caps a priority-96 suspect at one duplicate and skips a busy fleet', async (t: TestContext) => {
  const { storage, run, internals } = await engineFixture(t)
  const step = storage.addChainStep(run, { title: 'Source audit verify · POST /api/v1/export', hypothesis: 'Missing ownership check', category: 'access_control', priority: 96, targetAssetIds: run.approved })
  storage.updateChainStep(step.id, { status: 'ready' })
  const groupOf = (id: string) => storage.listChainSteps(run.id).find(s => s.id === id)?.trialGroupId ?? null

  // Busy fleet: every other worker slot is held by a running investigation assignment.
  const conc = run.workerConcurrency
  for (let i = 0; i < conc - 1; i += 1) internals.active.set(`busy-${i}`, { assignment: { runId: run.id, phase: 'investigation' }, controller: new AbortController() })
  internals.expandEligibleMultiTrialSteps(storage.run(run.id))
  assert.equal(groupOf(step.id), null, 'no duplicate trial beside a busy fleet')

  internals.active.clear()
  internals.expandEligibleMultiTrialSteps(storage.run(run.id))
  const group = groupOf(step.id)
  assert.ok(group, 'idle fleet expands the suspect')
  assert.equal(storage.listChainSteps(run.id).filter(s => s.trialGroupId === group).length, 2, 'primary + exactly one duplicate trial')
})
