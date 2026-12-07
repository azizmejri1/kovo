/**
 * Role-premise projection parity: the live RBAC verifier's host premises (`buildHostRolePremisesFromPolicy`) and the
 * structural coverage index (`buildPolicyOperationIndex`) read ONE projection (`role-premise-projection.ts`), so
 * `op_guarded` is claimed only where the kernel can bind a premise. A restricted operation the projection cannot bind
 * (weak role-less permission guard, non-privileged role premise, a privileged role absent from the guard evidence)
 * settles `op_guarded_unbindable` and routes into the weak-permission pivot instead of a generic missing-premise loop
 * (control vs. variant; the settlement never refutes, never confirms, and the kernel stays untouched).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { createWeakPermPivot } from '../src/server/engine/rbac-weak-perm-pivot.ts'
import { settleVerifyFindingRejection } from '../src/server/engine/verify-reject-leads.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import { buildHostRolePremisesFromPolicy as verifierProjection } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import {
  buildPolicyOperationIndex,
  classifyExchangePremiseCoverage,
  type PolicyModelOperations,
} from '../src/server/verify/inline/role-premise-coverage.ts'
import {
  buildHostRolePremisesFromPolicy,
  kernelBindablePremiseKeys,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'

const ORIGIN = 'https://app.example.test'
const RBAC = 'intra_tenant_rbac_bfla'
const MISSING = 'missing_role_restriction_premise'

const guardPremise = (
  operationHint: string,
  requiredRoles: string[],
  evidenceSummary: string,
): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise',
  resource: 'WidgetsController',
  operationHint,
  requiredRoles,
  file: 'src/widgets.controller.ts',
  line: 21,
  evidenceSummary,
})

const MODEL: PolicyModelOperations = {
  rolePremises: [
    // (a) bindable: a privileged role named in the handler's own guard evidence; non-canonical template on purpose.
    guardPremise('DELETE /api/widgets/{widgetId}', ['admin'], 'requireRole(admin)'),
    // unbindable: non-privileged role, and a privileged role the guard evidence never names.
    guardPremise('POST /api/widgets/:id/share', ['member'], 'requireRole(member)'),
    guardPremise('POST /api/widgets/:id/lock', ['admin'], 'checkAccess(ctx)'),
  ],
  guardLevelLeads: [
    // (b) weak_perm-only: a restricting guard naming no privileged role.
    { routeHint: 'PATCH /api/widgets/:id', guardStrengthTier: 'weak_perm' },
    { routeHint: 'GET /api/widgets/:id/stats', guardStrengthTier: 'authn_only' },
  ],
}
const INDEX = buildPolicyOperationIndex(MODEL)

const exchange = (id: string, method: string, pathAndQuery: string): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method,
  pathAndQuery,
  persona: 'org_a_member',
  requestHeaders: { 'content-type': 'application/json' },
  status: 200,
  timestampMs: 1,
})

function settle(ex: RecordedRequestExchange, code = MISSING) {
  const reports: Array<{ status: string }> = []
  const settled = settleVerifyFindingRejection(
    { report: r => void reports.push(r as unknown as { status: string }) },
    null,
    { oracle: RBAC, terminalExchangeId: ex.exchangeId },
    { verified: false, mode: 'A', failureCode: code, rejectedBy: `kernel:${RBAC}` },
    [ex.exchangeId],
    [ex],
    INDEX,
  )
  return { settled, status: reports[0]?.status }
}

test('parity: the verifier re-exports the ONE projection and the index guarded set is exactly its bindable keys', () => {
  assert.equal(verifierProjection, buildHostRolePremisesFromPolicy)
  const hostKeys = [...new Set(verifierProjection(MODEL.rolePremises).map(p => p.operationKey))]
  assert.deepEqual(hostKeys, ['DELETE /api/widgets/:id'])
  assert.deepEqual(INDEX.guarded, hostKeys)
  assert.deepEqual(kernelBindablePremiseKeys(MODEL.rolePremises), hostKeys)
  assert.deepEqual(INDEX.guardedUnbindable, [
    'POST /api/widgets/:id/share',
    'POST /api/widgets/:id/lock',
    'PATCH /api/widgets/:id',
  ])
  assert.deepEqual(INDEX.weakPermOnly, ['PATCH /api/widgets/:id'])
  assert.deepEqual(INDEX.unguarded, ['GET /api/widgets/:id/stats'])
})

test('(a) a kernel-bindable premise classifies op_guarded and keeps the premise_gap follow-up without a pivot basis', () => {
  const ex = exchange('hx_del', 'DELETE', '/api/widgets/4021')
  assert.equal(classifyExchangePremiseCoverage(ex, INDEX), 'op_guarded')
  const { settled, status } = settle(ex)
  assert.deepEqual(
    [
      settled?.reason,
      settled?.rejectClass,
      settled?.premiseCoverage,
      settled?.premiseBasis,
      status,
    ],
    [MISSING, 'premise_gap', 'op_guarded', undefined, 'needs_follow_up'],
  )
})

test('(b) weak_perm-only and unbindable role premises settle op_guarded_unbindable and route to the weak-perm pivot', () => {
  const weak = exchange('hx_patch', 'PATCH', '/api/widgets/4021')
  const nonPriv = exchange('hx_share', 'POST', '/api/widgets/4021/share')
  const unnamed = exchange('hx_lock', 'POST', '/api/widgets/4021/lock')
  const all = [weak, nonPriv, unnamed]
  const pivot = createWeakPermPivot({
    resolveExchange: id => all.find(e => e.exchangeId === id),
    policyIndex: () => INDEX,
    onEvicted: () => assert.fail('no eviction expected'),
  })
  for (const ex of all) {
    const { settled, status } = settle(ex)
    assert.deepEqual(
      [
        settled?.reason,
        settled?.rejectClass,
        settled?.premiseCoverage,
        settled?.premiseBasis,
        status,
      ],
      [MISSING, 'premise_gap', 'op_guarded_unbindable', 'weak_perm_only', 'needs_follow_up'],
      ex.exchangeId,
    )
    const args = { oracle: RBAC, terminalExchangeId: ex.exchangeId }
    assert.equal(
      pivot.preGate(args, [ex.exchangeId]),
      null,
      'the first attempt always reaches the kernel',
    )
    const hint = pivot.observe(args, [ex.exchangeId], settled) ?? ''
    assert.ok(hint.includes('tenancy_canary'), ex.exchangeId)
    // The pivot hint only offers kernel-bindable operations, never an unbindable one.
    assert.ok(hint.includes('DELETE /api/widgets/:id'))
    for (const k of INDEX.guardedUnbindable ?? []) assert.ok(!hint.includes(k), k)
    assert.equal(pivot.preGate(args, [ex.exchangeId])?.failureCode, 'rbac_weak_perm_only_repeat')
  }
})

test('(c) zero FP: unguarded stays final, unbound stays a gap, non-premise codes are never re-routed', () => {
  const stats = settle(exchange('hx_stats', 'GET', '/api/widgets/4021/stats'))
  assert.deepEqual(
    [stats.settled?.reason, stats.settled?.premiseCoverage, stats.settled?.premiseBasis],
    ['premise_not_applicable', 'op_unguarded', undefined],
  )
  const unbound = settle(exchange('hx_other', 'DELETE', '/api/gadgets/4021'))
  assert.deepEqual(
    [unbound.settled?.reason, unbound.settled?.premiseCoverage, unbound.status],
    [MISSING, 'op_unbound', 'needs_follow_up'],
  )
  // A non-premise reject code on an unbindable op is never memoized by the pivot (no FP suppression of real gaps).
  const weak = exchange('hx_patch', 'PATCH', '/api/widgets/4021')
  const pivot = createWeakPermPivot({
    resolveExchange: id => (id === weak.exchangeId ? weak : undefined),
    policyIndex: () => INDEX,
    onEvicted: () => assert.fail('no eviction expected'),
  })
  const args = { oracle: RBAC, terminalExchangeId: weak.exchangeId }
  assert.equal(pivot.observe(args, [], settle(weak, 'missing_privileged_control').settled), null)
  assert.equal(pivot.preGate(args, []), null)
  // No model at all: nothing is guarded, unbindable or settled final.
  assert.deepEqual(buildPolicyOperationIndex(null), { guarded: [], unguarded: [] })
})
