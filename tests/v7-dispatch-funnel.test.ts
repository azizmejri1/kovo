/**
 * v7 dispatch funnel — coverage regression tests.
 *
 * The measured v7 defect: the planner reported a plan (opsportal 7 hypotheses, acme 19) while the
 * scheduler dispatched one or two investigations and left the rest `ready`. The loss pinned here,
 * without network or Docker:
 *
 *  - a dry-round or coordinator-done stop could abandon dispatchable ready steps while worker
 *     slots were free. The funnel reports it loudly instead of silently under-reporting coverage.
 *
 * It also pins the dependency-sanitisation contract: a planner-emitted parent id that does not
 * exist can never be satisfied, so it must not strand a step as permanently `pending`.
 *
 * All fixtures are synthetic: no benchmark/app/route/seed literals.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  DISPATCH_FUNNEL_COUNT_KEYS,
  circuitBreakAction,
  dispatchableReadySteps,
  emptyDispatchFunnel,
  evaluateDispatchStop,
  normalizeDispatchStopReason,
  permanentlyBlockedStepIds,
} from '../src/server/execution.ts'

interface FakeStep {
  id: string
  seq: number
  status: 'pending' | 'ready' | 'running' | 'complete' | 'canceled' | 'tainted' | 'blocked'
  priority: number
  title: string
  category: string
  hypothesis: string
  skills: string[]
  dependsOnFactIds: string[]
  dependsOnStepIds: string[]
  sourceOrigins: string[]
  trialGroupId?: string | null
  trialIndex?: number
}

const origin = 'https://app.example.invalid'

function planStep(index: number, overrides: Partial<FakeStep> = {}): FakeStep {
  return {
    id: `step-${index}`,
    seq: index,
    status: 'ready',
    priority: 96,
    title: `Investigate class ${index} on the object API`,
    category: 'broken-access-control',
    hypothesis: 'Probe the named route for a cross-persona differential.',
    skills: [],
    dependsOnFactIds: [],
    dependsOnStepIds: [],
    sourceOrigins: [origin],
    trialGroupId: null,
    trialIndex: 0,
    ...overrides,
  }
}

// ============================================================================
// 2. Dependency sanitisation — unknown ids cannot strand a plan
// ============================================================================

test('a pending step citing an unknown parent fact is permanently blocked, not dispatchable', () => {
  const steps = [
    planStep(1, { status: 'pending', dependsOnFactIds: ['fact-known'] }),
    planStep(2, { status: 'pending', dependsOnFactIds: ['fact-missing'] }),
    planStep(3, { status: 'pending', dependsOnStepIds: ['step-missing'] }),
    planStep(4, { status: 'pending', dependsOnStepIds: ['step-5'] }),
    planStep(5, { status: 'complete' }),
    planStep(6, { status: 'pending', dependsOnStepIds: ['step-7'] }),
    planStep(7, { status: 'canceled' }),
  ] as FakeStep[]
  const knownFacts = new Set(['fact-known'])
  assert.deepEqual(permanentlyBlockedStepIds(steps, knownFacts).sort(), ['step-2', 'step-3', 'step-6'])
  const ready = dispatchableReadySteps(steps, knownFacts).map(step => step.id).sort()
  assert.deepEqual(ready, ['step-1', 'step-4'], 'only steps with satisfiable dependencies stay dispatchable')
})

test('a step becomes permanently blocked after its parent is canceled', () => {
  const steps = [
    planStep(1, { status: 'canceled' }),
    planStep(2, { status: 'pending', dependsOnStepIds: ['step-1'] }),
  ] as FakeStep[]
  assert.deepEqual(permanentlyBlockedStepIds(steps), ['step-2'])
  assert.deepEqual(dispatchableReadySteps(steps), [])
})

test('all-ready queue has no dependency loss', () => {
  const steps = [planStep(1), planStep(2), planStep(3)]
  assert.deepEqual(permanentlyBlockedStepIds(steps, new Set()), [])
  assert.equal(dispatchableReadySteps(steps, new Set()).length, 3)
})

// ============================================================================
// 3. Dry/coordinator stop must not strand dispatchable ready work
// ============================================================================

test('dry stop with ready work and a free slot is deferred, never silently stranded', () => {
  const evaluation = evaluateDispatchStop({
    decision: 'stop', reason: 'diminishing_returns', remainingReady: 3, freeSlots: 2,
  })
  assert.equal(evaluation.decision, 'continue')
  assert.equal(evaluation.deferred, true)
  assert.equal(evaluation.stranded, false)
  assert.equal(evaluation.stopReason, 'dry_rounds')
})

test('dry stop with ready work and an idle fleet is a stranded violation', () => {
  const evaluation = evaluateDispatchStop({
    decision: 'stop', reason: 'diminishing_returns', remainingReady: 4, freeSlots: 0, inFlight: 0,
  })
  assert.equal(evaluation.decision, 'stop')
  assert.equal(evaluation.stranded, true)
  assert.equal(evaluation.remainingReady, 4)
})

test('dry stop with every slot busy is not a violation: the queue drains behind in-flight work', () => {
  const evaluation = evaluateDispatchStop({
    decision: 'stop', reason: 'diminishing_returns', remainingReady: 12, freeSlots: 0, inFlight: 6,
  })
  assert.equal(evaluation.decision, 'stop')
  assert.equal(evaluation.stranded, false)
  assert.equal(evaluation.remainingReady, 12)
})

test('a genuinely dry queue still stops (diminishing_returns, zero ready steps)', () => {
  const evaluation = evaluateDispatchStop({
    decision: 'stop', reason: 'diminishing_returns', remainingReady: 0, freeSlots: 6,
  })
  assert.equal(evaluation.decision, 'stop')
  assert.equal(evaluation.stranded, false)
  assert.equal(normalizeDispatchStopReason('diminishing_returns'), 'dry_rounds')
})

test('coordinator_done with ready work is deferred while slots are free', () => {
  const evaluation = evaluateDispatchStop({
    decision: 'stop', reason: 'coordinator_done', remainingReady: 5, freeSlots: 6,
  })
  assert.equal(evaluation.decision, 'continue')
  assert.equal(evaluation.deferred, true)
})

test('budget/request/wall exhaustion may stop with ready work and is not a violation', () => {
  for (const reason of ['budget_exhausted', 'requests_exhausted', 'wallclock_exhausted']) {
    const evaluation = evaluateDispatchStop({
      decision: 'stop', reason, remainingReady: 9, freeSlots: 0,
      budgetExhausted: reason === 'budget_exhausted',
      requestExhausted: reason === 'requests_exhausted',
      wallExhausted: reason === 'wallclock_exhausted',
    })
    assert.equal(evaluation.decision, 'stop', reason)
    assert.equal(evaluation.stranded, false, reason)
  }
})

test('a continue decision never reports a deferred or stranded stop', () => {
  const evaluation = evaluateDispatchStop({ decision: 'continue', reason: 'continue', remainingReady: 0, freeSlots: 6 })
  assert.equal(evaluation.decision, 'continue')
  assert.equal(evaluation.deferred, false)
  assert.equal(evaluation.stranded, false)
})

test('dry-round stop reason vocabulary maps the scheduler reason', () => {
  assert.equal(normalizeDispatchStopReason('diminishing_returns'), 'dry_rounds')
  assert.equal(normalizeDispatchStopReason('coordinator_done'), 'coordinator_done')
  assert.equal(normalizeDispatchStopReason('continue'), 'running')
  assert.equal(normalizeDispatchStopReason(null), 'running')
})

// ============================================================================
// 4. Structured funnel counts
// ============================================================================

test('empty funnel starts every structured planned → filtered* → enqueued count at zero', () => {
  const funnel = emptyDispatchFunnel(3)
  for (const key of DISPATCH_FUNNEL_COUNT_KEYS) assert.equal(funnel[key], 0, `${key} starts at zero`)
  assert.ok(DISPATCH_FUNNEL_COUNT_KEYS.includes('planned') && DISPATCH_FUNNEL_COUNT_KEYS.includes('enqueued'))
  assert.ok(DISPATCH_FUNNEL_COUNT_KEYS.filter(key => key.startsWith('filtered')).length >= 5)
  assert.equal(funnel.roundNo, 3)
  assert.equal(funnel.stopReason, 'running')
  assert.equal(emptyDispatchFunnel().roundNo, 0)
})

// ============================================================================
// 6. Circuit-breaker scope: route cooldowns may not pause a run
// ============================================================================

test('route-scoped 5xx cooldown never blocks dispatch or pauses the run', () => {
  assert.equal(circuitBreakAction({
    originWide: false, approvedOrigins: ['a', 'b'], trippedOrigin: 'a',
  }), 'continue')
})

test('origin-wide trip with one approved origin pauses the run (safety invariant kept)', () => {
  assert.equal(circuitBreakAction({
    originWide: true, approvedOrigins: [origin], trippedOrigin: origin,
  }), 'pause_run')
})

test('origin-wide trip with healthy sibling origins blocks only the tripped origin', () => {
  assert.equal(circuitBreakAction({
    originWide: true, approvedOrigins: ['a', 'b'], trippedOrigin: 'a', isOpen: origin => origin === 'b',
  }), 'pause_run', 'both origins open -> pause')
  assert.equal(circuitBreakAction({
    originWide: true, approvedOrigins: ['a', 'b'], trippedOrigin: 'a', isOpen: () => false,
  }), 'block_origin', 'healthy sibling -> isolate, keep running')
})
