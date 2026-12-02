/**
 * v7 execution-throughput — unit & contract tests for Backlog #4 (`execution.ts`):
 *
 *  1. Demoting unstarted trial duplicates (`trialIndex > 0`) strictly behind distinct primary
 *     ready steps across all lanes, and accounting for existing queued trial groups in surplus.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  planMultiTrialExpansion,
  planRoundRobinDispatch,
} from '../src/server/execution.ts'
import type { DispatchLaneStep } from '../src/server/execution.ts'

const origin = 'https://target.example.invalid'

function step(id: string, overrides: Partial<DispatchLaneStep> = {}): DispatchLaneStep {
  return {
    id,
    seq: Number(id.replace(/\D+/g, '')) || 1,
    priority: 80,
    title: `Step ${id}`,
    category: 'broken-access-control',
    hypothesis: `Investigate /api/v1/resource/${id}`,
    skills: [],
    dependsOnFactIds: [],
    dependsOnStepIds: [],
    sourceOrigins: [origin],
    trialIndex: 0,
    ...overrides,
  }
}

test('planRoundRobinDispatch demotes unstarted trial duplicates strictly behind all distinct primary ready steps', () => {
  const steps: DispatchLaneStep[] = [
    // High-priority duplicate trial (priority 100, trialIndex 1 & 2) must NOT displace lower-priority primary hypotheses!
    step('t1-primary', { seq: 1, priority: 100, trialIndex: 0 }),
    step('t1-dup-1', { seq: 2, priority: 100, trialIndex: 1 }),
    step('t1-dup-2', { seq: 3, priority: 100, trialIndex: 2 }),
    step('primary-workflow', { seq: 4, priority: 60, category: 'business-logic', title: 'Workflow check', trialIndex: 0 }),
    step('primary-route', { seq: 5, priority: 55, title: 'Another route check', trialIndex: 0 }),
    step('primary-lead', { seq: 6, priority: 50, title: 'det_lead upgrade · /api/v1/items', trialIndex: 0 }),
  ]

  // With 4 slots: all 4 distinct primary steps (including lead) must win before any duplicate trial.
  const fourSlots = planRoundRobinDispatch(steps, 4)
  assert.equal(fourSlots.ordered.length, 4)
  assert.ok(
    fourSlots.ordered.every(entry => (entry.trialIndex ?? 0) === 0),
    `expected only primary steps in 4 slots, got: ${fourSlots.ordered.map(s => `${s.id}(t=${s.trialIndex})`).join(', ')}`,
  )

  // With 6 slots: the 2 surplus slots are filled by the duplicate trials AFTER all 4 primary steps.
  const sixSlots = planRoundRobinDispatch(steps, 6)
  assert.equal(sixSlots.ordered.length, 6)
  assert.deepEqual(
    sixSlots.ordered.slice(4).map(entry => entry.id),
    ['t1-dup-1', 't1-dup-2'],
    'duplicate trials fill only surplus capacity after distinct primary hypotheses',
  )
})

test('planMultiTrialExpansion subtracts existing queued trial-group steps from surplus slots', () => {
  const steps = [
    // Existing queued 2-trial group already occupies 2 of 3 slots.
    { id: 'g1-0', status: 'ready' as const, priority: 96, trialGroupId: 'grp-1', dependsOnFactIds: [], dependsOnStepIds: [] },
    { id: 'g1-1', status: 'ready' as const, priority: 96, trialGroupId: 'grp-1', dependsOnFactIds: [], dependsOnStepIds: [] },
    // One fresh hypothesis takes the 3rd slot -> 0 surplus left!
    { id: 'fresh-1', status: 'ready' as const, priority: 96, trialGroupId: null, dependsOnFactIds: [], dependsOnStepIds: [] },
  ]
  assert.deepEqual(planMultiTrialExpansion({ steps, concurrency: 3 }), [])
  // With concurrency 5 (2 surplus slots), fresh-1 expands by at most one upfront duplicate (E1 pacing).
  const expanded = planMultiTrialExpansion({ steps, concurrency: 5 })
  assert.equal(expanded.length, 1)
  assert.equal(expanded[0]?.step.id, 'fresh-1')
  assert.equal(expanded[0]?.fanout, 2)
})
