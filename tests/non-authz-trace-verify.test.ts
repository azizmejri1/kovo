/**
 * `verify_finding` rejection settlement (`verify-reject-leads.ts`): witness-replay preflight gaps stay `glue` (never poison
 * the review-lead escrow nor launder coverage to `no_issue_found`); non-AuthZ rejections keep the requested class family.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { settleVerifyFindingRejection } from '../src/server/engine/verify-reject-leads.ts'
import { createReviewLeadEscrow } from '../src/server/verify/leads/lead-escrow.ts'
import { createLeadRejectionTap } from '../src/server/verify/leads/rejection-tap.ts'

test('verify_finding settlement: witness-replay preflight never poisons the escrow; non-AuthZ keeps its class family', () => {
  const ORIGIN = 'http://127.0.0.1:4499'
  const recorded = [
    {
      exchangeId: 'ex-w',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/orgs/42/keys',
      status: 200,
    },
    {
      exchangeId: 'ex-m',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/signup',
      status: 201,
    },
  ] as never[]
  const escrowEvents: Array<{ type: string }> = []
  const escrow = createReviewLeadEscrow({ onEvent: e => void escrowEvents.push(e) })
  const tap = createLeadRejectionTap({
    escrow,
    runId: 'run-settle',
    recordedExchanges: () => recorded,
  })
  const cells: Array<Record<string, unknown>> = []
  const coverage = { report: (c: Record<string, unknown>) => void cells.push(c) }

  // (1) `no_victim_setup` is a host preflight gap, not a kernel refutation: glue class, needs_follow_up, no poison.
  const preflight = settleVerifyFindingRejection(
    coverage as never,
    tap,
    {},
    { verified: false, mode: 'A', failureCode: 'no_victim_setup', rejectedBy: 'witness_replay' },
    ['ex-w'],
    recorded,
  )
  assert.deepEqual(preflight, {
    family: 'verify_finding',
    oracleId: 'verify_finding',
    reason: 'preflight_no_victim_setup',
    rejectClass: 'glue',
    failedStage: 'no_victim_setup',
    operationKey: 'POST /api/orgs/:id/keys',
  })
  assert.equal(cells[0]!.status, 'needs_follow_up')
  assert.equal(cells[0]!.category, 'broken-access-control')
  assert.equal(cells[0]!.proofGapReason, 'glue:preflight_no_victim_setup')
  assert.equal(escrowEvents.filter(e => e.type === 'v9.lead.refuted').length, 0)

  // (2) Non-AuthZ: the family / coverage cell is the requested class; the kernel sub-oracle rides as oracleId.
  const mass = settleVerifyFindingRejection(
    coverage as never,
    tap,
    { oracle: 'mass_assignment' },
    {
      verified: false,
      mode: 'A',
      failureCode: 'benign_not_distinct',
      rejectedBy: 'kernel:authority_twin_mass_assign',
    },
    ['ex-m'],
    recorded,
  )
  assert.equal(mass?.family, 'mass_assignment')
  assert.equal(mass?.oracleId, 'authority_twin_mass_assign')
  assert.equal(mass?.reason, 'benign_not_distinct')
  assert.equal(mass?.operationKey, 'POST /api/signup')
  assert.equal(cells[1]!.category, 'mass_assignment')

  // (3) Arg-shape / confirmed / Mode D: nothing settles, nothing to report.
  for (const out of [
    { verified: false, mode: 'A', failureCode: 'missing_trace', rejectedBy: 'verify_finding_args' },
    { verified: true, mode: 'A' },
    { verified: false, mode: 'D', failureCode: 'x', rejectedBy: 'kernel:script' },
  ])
    assert.equal(
      settleVerifyFindingRejection(coverage as never, tap, {}, out, ['ex-w'], recorded),
      null,
    )
  assert.equal(cells.length, 2)
})
