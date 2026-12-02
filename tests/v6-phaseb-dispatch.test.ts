/**
 * v6 Phase B F2 — dispatch policy tests.
 *
 * The Phase-B diagnosis found that four det_lead upgrade steps (priority 88) consumed 80% of the
 * agentic wall clock while 8/11 unconfirmed target classes never ran. These tests pin the two
 * independent fixes:
 *
 *  1. leads are contract-detected and capped (`DET_LEAD_CONCURRENT_CAP`);
 *  2. the scheduler fills slots round-robin with a hard concurrent-lead cap, so no category starves.
 *
 * All fixtures are generic/synthetic: no benchmark/app/route/seed literals.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ASSIGNMENT_BRIEF_MAX_BYTES,
  assertAssignmentBriefSize,
  buildAssignmentBriefPacket,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import {
  DET_LEAD_CONCURRENT_CAP,
  classifyDispatchLane,
  isDetLeadDispatchStep,
  planRoundRobinDispatch,
} from '../src/server/execution.ts'
import type { DispatchLaneStep } from '../src/server/execution.ts'

const origin = 'https://app.example.invalid'

function step(overrides: Partial<DispatchLaneStep> & Pick<DispatchLaneStep, 'id'>): DispatchLaneStep {
  return {
    seq: Number(overrides.id.replace(/\D/g, '')) || 1,
    priority: 70,
    title: `Investigate ${overrides.id}`,
    category: 'broken-access-control',
    hypothesis: 'Probe the named route for a differential.',
    skills: [],
    dependsOnFactIds: [],
    dependsOnStepIds: [],
    sourceOrigins: [origin],
    ...overrides,
  }
}

function lead(id: string, priority = 96): DispatchLaneStep {
  return step({
    id,
    priority,
    title: `det_lead upgrade · authz_matrix DELETE /api/items/:id (${id})`,
    hypothesis: 'The deterministic floor observed an unproven authz_matrix signal at DELETE /api/items/:id.',
  })
}

// ============================================================================
// 1. Lead priority + lead detection
// ============================================================================

test('concurrent lead cap is two', () => {
  assert.equal(DET_LEAD_CONCURRENT_CAP, 2)
})

test('lead detection is contract-based, not priority-based', () => {
  assert.equal(isDetLeadDispatchStep(lead('step-1')), true)
  assert.equal(isDetLeadDispatchStep(step({ id: 'step-2', title: 'Cross-persona BOLA/IDOR matrix' })), false)
  assert.equal(classifyDispatchLane(lead('step-1')), 'lead')
})

// ============================================================================
// 2. Round-robin dispatch
// ============================================================================

test('4 leads and 6 slots: at most 2 leads, at least 4 class/route assignments', () => {
  const steps = [
    lead('lead-1'), lead('lead-2'), lead('lead-3'), lead('lead-4'),
    step({ id: 'route-1', priority: 92 }),
    step({ id: 'route-2', priority: 88 }),
    step({ id: 'wf-1', title: 'Checkout workflow state transition bypass', category: 'business-logic' }),
    step({ id: 'biz-1', title: 'Seat quantity invariant on billing', category: 'business-logic' }),
    step({ id: 'race-1', title: 'Race the credit redemption endpoint', category: 'business-logic' }),
    step({ id: 'chain-1', title: 'Chain stored canary into admin render', dependsOnStepIds: ['route-1'] }),
  ]
  const plan = planRoundRobinDispatch(steps, 6, { leadCap: DET_LEAD_CONCURRENT_CAP })
  assert.equal(plan.ordered.length, 6)
  assert.ok(plan.selectedByLane.lead <= DET_LEAD_CONCURRENT_CAP)
  const nonLead = plan.ordered.filter(candidate => !isDetLeadDispatchStep(candidate)).length
  assert.ok(nonLead >= 4, `expected at least 4 class/route assignments, got ${nonLead}`)
  assert.ok(plan.deferredLeads >= 2)
})

test('active leads consume the cap before new leads are scheduled', () => {
  const steps = [
    lead('lead-1'), lead('lead-2'), lead('lead-3'),
    step({ id: 'route-1' }), step({ id: 'route-2' }), step({ id: 'route-3' }), step({ id: 'route-4' }),
  ]
  const plan = planRoundRobinDispatch(steps, 4, { leadCap: DET_LEAD_CONCURRENT_CAP, activeLeadCount: 1 })
  assert.equal(plan.selectedByLane.lead, 1)
  assert.equal(plan.ordered.filter(candidate => !isDetLeadDispatchStep(candidate)).length, 3)
})

test('no ready class/route step starves while a lead beyond the cap is deferred', () => {
  const steps = [lead('lead-1'), lead('lead-2'), lead('lead-3'), lead('lead-4'), step({ id: 'route-1', priority: 99 }), step({ id: 'race-1', title: 'Concurrent refund race' })]
  const plan = planRoundRobinDispatch(steps, 4, { leadCap: DET_LEAD_CONCURRENT_CAP })
  assert.equal(plan.selectedByLane.lead, 2)
  assert.deepEqual(plan.ordered.filter(candidate => candidate.id.startsWith('route') || candidate.id.startsWith('race')).map(candidate => candidate.id).sort(), ['race-1', 'route-1'])
  assert.equal(plan.deferredLeads, 2)
})

test('leads may overflow only when no non-lead ready step remains', () => {
  const steps = [lead('lead-1'), lead('lead-2'), lead('lead-3'), step({ id: 'route-1' })]
  const plan = planRoundRobinDispatch(steps, 4, { leadCap: DET_LEAD_CONCURRENT_CAP })
  assert.equal(plan.selectedByLane.lead, 3)
  assert.equal(plan.selectedByLane.route, 1)
  assert.equal(plan.deferredLeads, 0)
})

test('round-robin is deterministic and input-order independent', () => {
  const steps = [
    lead('lead-1'), lead('lead-2'), lead('lead-3'), lead('lead-4'),
    step({ id: 'route-1', priority: 80 }), step({ id: 'route-2', priority: 80 }),
    step({ id: 'wf-1', title: 'Workflow transition skip' }),
    step({ id: 'biz-1', title: 'Business invariant on quantity' }),
    step({ id: 'race-1', title: 'Race condition on credits' }),
    step({ id: 'chain-1', title: 'Chain second-order canary', dependsOnStepIds: ['route-1'] }),
  ]
  const forward = planRoundRobinDispatch(steps, 6, { leadCap: 2 })
  const reversed = planRoundRobinDispatch([...steps].reverse(), 6, { leadCap: 2 })
  assert.deepEqual(forward.ordered.map(candidate => candidate.id), reversed.ordered.map(candidate => candidate.id))
  assert.deepEqual(forward.selectedByLane, reversed.selectedByLane)
})

test('semantic classes are classified and each lane gets a turn', () => {
  const lanes = [
    ['route', step({ id: 'r', title: 'Cross-persona read on invoices' })],
    ['workflow', step({ id: 'w', title: 'Workflow approval bypass' })],
    ['business_logic', step({ id: 'b', title: 'Seat quantity invariant' })],
    ['race', step({ id: 'c', title: 'Double-spend race on credits' })],
    ['chain', step({ id: 'ch', title: 'Chain the canary into admin render', dependsOnStepIds: ['x'] })],
  ] as const
  for (const [lane, candidate] of lanes) assert.equal(classifyDispatchLane(candidate), lane)
  const plan = planRoundRobinDispatch(lanes.map(([, candidate]) => candidate), 5, { leadCap: 2 })
  assert.deepEqual(plan.ordered.map(candidate => candidate.id).sort(), ['b', 'c', 'ch', 'r', 'w'])
})

// ============================================================================
// 3. Assignment brief size assertion
// ============================================================================

test('brief size cap holds and the assertion fires on oversize text', () => {
  const packet = buildAssignmentBriefPacket({
    missionKind: 'class_scan',
    origin,
    routes: Array.from({ length: 40 }, (_, index) => ({
      method: 'GET',
      path: `/api/resource/${index}/${'x'.repeat(40)}`,
      params: ['id', 'owner', 'tenant'],
      riskScore: index,
    })),
    personas: Array.from({ length: 8 }, (_, index) => ({
      handle: `persona_${index}`,
      harvestedIds: [`res-${index}`],
    })),
  })
  assert.ok(packet.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES)
  assert.doesNotThrow(() => assertAssignmentBriefSize(packet.text))
  assert.throws(() => assertAssignmentBriefSize(packet.text, 32), RangeError)
})
