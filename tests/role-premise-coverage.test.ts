/**
 * Structural role-premise coverage (`role-premise-coverage.ts`): the GraphQL placeholder binder, the policy operation index
 * (`op_guarded | op_guarded_unbindable | op_unguarded | op_unbound`), and the final `premise_not_applicable` settlement of an RBAC premise miss on an
 * operation the policy model extracted without a restricting guard (control vs. variant; guarded / unbound stay premise gaps).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { settleVerifyFindingRejection } from '../src/server/engine/verify-reject-leads.ts'
import { VERIFY_REJECT_CODE_RE } from '../src/server/engine/verify-reject-telemetry.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import {
  buildPolicyOperationIndex,
  classifyExchangePremiseCoverage,
  classifyPremiseCoverage,
  GRAPHQL_PLACEHOLDER_PATH,
  graphqlEndpointBinds,
  operationKeyMatchesProbe,
} from '../src/server/verify/inline/role-premise-coverage.ts'
import type { PolicyRolePremiseInput } from '../src/server/verify/inline/role-premise-projection.ts'
import {
  classifyKernelRejectCode,
  finalRbacPremiseRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'

const ORIGIN = 'https://app.example.test'
const HDRS = { 'content-type': 'application/json' }
const gqlBody = (op: string) =>
  JSON.stringify({ query: `mutation ${op} { ${op}(id: "n1") { id } }`, operationName: op })
const gqlProbe = (path: string, op: string) =>
  decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path, headers: HDRS, body: gqlBody(op) })

test('GraphQL binder: the policy placeholder path binds any GraphQL endpoint; any other premise path binds exactly', () => {
  assert.equal(GRAPHQL_PLACEHOLDER_PATH, '/graphql')
  assert.equal(graphqlEndpointBinds('/graphql', '/api/graph'), true)
  assert.equal(graphqlEndpointBinds('/api/graph', '/api/graph'), true)
  assert.equal(graphqlEndpointBinds('/api/graph', '/graphql'), false)
  assert.equal(graphqlEndpointBinds('/admin-graph', '/api/graph'), false)
  for (const path of ['/graphql', '/api/graph']) {
    const probe = gqlProbe(path, 'renameNote')
    assert.equal(probe.transport, 'graphql', path)
    assert.equal(
      operationKeyMatchesProbe('POST /graphql#gql:mutation:renameNote', probe),
      true,
      path,
    )
    // Variant: a different operation id never binds, whatever the endpoint.
    assert.equal(
      operationKeyMatchesProbe('POST /graphql#gql:mutation:deleteNote', probe),
      false,
      path,
    )
  }
  // Variant: a concrete (non-placeholder) premise endpoint binds only that endpoint.
  assert.equal(
    operationKeyMatchesProbe(
      'POST /api/graph#gql:mutation:renameNote',
      gqlProbe('/api/graph', 'renameNote'),
    ),
    true,
  )
  assert.equal(
    operationKeyMatchesProbe(
      'POST /api/graph#gql:mutation:renameNote',
      gqlProbe('/graphql', 'renameNote'),
    ),
    false,
  )
})

/** A kernel-bindable target guard premise (privileged role named in the handler's own guard evidence). */
const adminPremise = (operationHint: string): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise',
  resource: 'ProjectsController',
  operationHint,
  requiredRoles: ['admin'],
  file: 'src/projects.controller.ts',
  line: 12,
  evidenceSummary: 'requireRole(admin)',
})

const MODEL = {
  rolePremises: [
    adminPremise('DELETE /api/projects/:id'),
    adminPremise('POST /graphql#gql:mutation:rotateKey'),
  ],
  guardLevelLeads: [
    { routeHint: 'GET /api/projects/:id/report', guardStrengthTier: 'authn_only' },
    { routeHint: 'POST /graphql#gql:mutation:renameNote', guardStrengthTier: 'none' },
    { routeHint: 'POST /api/projects/:id/archive', guardStrengthTier: 'weak_perm' },
    // A premise-bearing operation is guarded even when a lead also lists it.
    { routeHint: 'DELETE /api/projects/:id', guardStrengthTier: 'none' },
    { guardStrengthTier: 'none' },
  ],
}

test('policy operation index: bindable role premises are guarded, weak permission guards unbindable; none / authn-only unguarded', () => {
  const index = buildPolicyOperationIndex(MODEL)
  assert.deepEqual(index.unguarded, [
    'GET /api/projects/:id/report',
    'POST /graphql#gql:mutation:renameNote',
  ])
  assert.ok(!index.guarded.includes('POST /api/projects/:id/archive'))
  assert.deepEqual(index.guardedUnbindable, ['POST /api/projects/:id/archive'])
  assert.deepEqual(buildPolicyOperationIndex(null), { guarded: [], unguarded: [] })
  const rest = (method: string, path: string) =>
    decodeProtocolRequest({ origin: ORIGIN, method, path, headers: HDRS })
  assert.equal(classifyPremiseCoverage(rest('DELETE', '/api/projects/4021'), index), 'op_guarded')
  assert.equal(
    classifyPremiseCoverage(rest('POST', '/api/projects/4021/archive'), index),
    'op_guarded_unbindable',
  )
  assert.equal(
    classifyPremiseCoverage(rest('GET', '/api/projects/4021/report'), index),
    'op_unguarded',
  )
  assert.equal(classifyPremiseCoverage(gqlProbe('/api/graph', 'renameNote'), index), 'op_unguarded')
  assert.equal(classifyPremiseCoverage(gqlProbe('/api/graph', 'rotateKey'), index), 'op_guarded')
  assert.equal(classifyPremiseCoverage(rest('GET', '/api/settings'), index), 'op_unbound')
  assert.equal(
    classifyPremiseCoverage(rest('GET', '/api/projects/4021/report'), null),
    'op_unbound',
  )
  for (const c of [
    'op_guarded',
    'op_guarded_unbindable',
    'op_unguarded',
    'op_unbound',
    'premise_not_applicable',
  ])
    assert.match(c, VERIFY_REJECT_CODE_RE)
})

test('policy operation index: unguardedOperations (plain reads, generic-name REST writes) are unguarded; guarded still wins', () => {
  const rest = (method: string, path: string) =>
    decodeProtocolRequest({ origin: ORIGIN, method, path, headers: HDRS })
  const index = buildPolicyOperationIndex({
    ...MODEL,
    unguardedOperations: ['GET /api/views/:id', 'POST /api/views', 'DELETE /api/projects/:id', ' '],
  })
  assert.ok(index.unguarded.includes('GET /api/views/:id'))
  assert.ok(index.unguarded.includes('POST /api/views'))
  assert.ok(!index.unguarded.includes(''))
  assert.equal(classifyPremiseCoverage(rest('GET', '/api/views/4021'), index), 'op_unguarded')
  assert.equal(classifyPremiseCoverage(rest('POST', '/api/views'), index), 'op_unguarded')
  // Fail-closed: a role-premise operation stays guarded even when also listed as unguarded.
  assert.ok(!index.unguarded.includes('DELETE /api/projects/:id'))
  assert.equal(classifyPremiseCoverage(rest('DELETE', '/api/projects/4021'), index), 'op_guarded')
  // Control: without the field the plain read is unbound (it is never a tier lead).
  assert.equal(
    classifyPremiseCoverage(rest('GET', '/api/views/4021'), buildPolicyOperationIndex(MODEL)),
    'op_unbound',
  )
})

test('lattice: only an op_unguarded missing premise settles final premise_not_applicable', () => {
  assert.equal(
    finalRbacPremiseRejectCode('missing_role_restriction_premise', 'op_unguarded'),
    'premise_not_applicable',
  )
  assert.equal(classifyKernelRejectCode('premise_not_applicable'), 'refuted')
  for (const cov of ['op_guarded', 'op_guarded_unbindable', 'op_unbound', undefined]) {
    assert.equal(
      finalRbacPremiseRejectCode('missing_role_restriction_premise', cov),
      'missing_role_restriction_premise',
    )
  }
  // A malformed premise citation or a non-premise code is never re-coded.
  assert.equal(
    finalRbacPremiseRejectCode('invalid_whitebox_guard_premise', 'op_unguarded'),
    'invalid_whitebox_guard_premise',
  )
  assert.equal(
    finalRbacPremiseRejectCode('missing_privileged_control', 'op_unguarded'),
    'missing_privileged_control',
  )
})

const terminal: RecordedRequestExchange = {
  exchangeId: 'hx_probe',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/projects/4021/report?format=csv',
  persona: 'org_a_member',
  requestHeaders: HDRS,
  status: 200,
  timestampMs: 1,
}
function settle(oracle: string, code: string, recorded: RecordedRequestExchange[] = [terminal]) {
  const reports: Array<Record<string, unknown>> = []
  const settled = settleVerifyFindingRejection(
    {
      report: r => {
        reports.push(r as unknown as Record<string, unknown>)
      },
    },
    null,
    { oracle, terminalExchangeId: 'hx_probe' },
    { verified: false, mode: 'A', failureCode: code, rejectedBy: `kernel:${oracle}` },
    ['hx_probe'],
    recorded,
    buildPolicyOperationIndex(MODEL),
  )
  return { settled, status: reports[0]?.status }
}

test('verify_finding settlement: RBAC premise miss on an unguarded operation is final; guarded / other oracles stay gaps', () => {
  const unguarded = settle('intra_tenant_rbac_bfla', 'missing_role_restriction_premise')
  assert.deepEqual(
    [
      unguarded.settled?.reason,
      unguarded.settled?.rejectClass,
      unguarded.settled?.premiseCoverage,
      unguarded.status,
    ],
    ['premise_not_applicable', 'refuted', 'op_unguarded', 'no_issue_found'],
  )
  const guardedEx = { ...terminal, method: 'DELETE', pathAndQuery: '/api/projects/4021' }
  const guarded = settle('intra_tenant_rbac_bfla', 'missing_role_restriction_premise', [guardedEx])
  assert.deepEqual(
    [
      guarded.settled?.reason,
      guarded.settled?.rejectClass,
      guarded.settled?.premiseCoverage,
      guarded.status,
    ],
    ['missing_role_restriction_premise', 'premise_gap', 'op_guarded', 'needs_follow_up'],
  )
  const tenancy = settle('tenancy_canary', 'missing_role_restriction_premise')
  assert.equal(tenancy.settled?.premiseCoverage, undefined)
  assert.equal(tenancy.settled?.rejectClass, 'premise_gap')
  assert.equal(classifyExchangePremiseCoverage(terminal, null), 'op_unbound')
})

test('R4: no endpoint alias pair is hardcoded (a concrete non-placeholder premise path never binds another endpoint)', () => {
  // The retired matcher aliased one app-specific GraphQL mount with the placeholder in BOTH directions.
  const onPlaceholder = gqlProbe('/graphql', 'renameNote')
  for (const mount of ['/metadata', '/api/graph', '/admin-graph']) {
    assert.equal(
      operationKeyMatchesProbe(`POST ${mount}#gql:mutation:renameNote`, onPlaceholder),
      false,
      mount,
    )
    assert.equal(
      operationKeyMatchesProbe(
        `POST ${mount}#gql:mutation:renameNote`,
        gqlProbe(mount, 'renameNote'),
      ),
      true,
      mount,
    )
    // Only the policy-minted placeholder path is endpoint-agnostic.
    assert.equal(
      operationKeyMatchesProbe(
        'POST /graphql#gql:mutation:renameNote',
        gqlProbe(mount, 'renameNote'),
      ),
      true,
      mount,
    )
  }
})
