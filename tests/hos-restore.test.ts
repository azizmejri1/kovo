/**
 * hos-restore: read-only GraphQL classification in the live oracle invariants
 * (`src/server/oracle-invariants.ts`): read-only GraphQL queries over POST are reads, not state
 * changes, and a cross-actor GraphQL query is judged as a read disclosure.
 *
 * The observable-read inference, state-variant derivation, function-state delta spec and
 * shared-endpoint attribution cases covered the procedural harness (`benchmark-probes`,
 * `benchmark-specs`, `benchmark-score`) deleted in Benchmarks v2 Phase 1a.
 *
 * No benchmark-app literal appears in these assertions: every input is a synthetic shape.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { assessAuthorizationImpact, isReadOnlyGraphqlRequest, stepMutatesState, stepReadsState } from '../src/server/oracle-invariants.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'

// ---------------------------------------------------------------------------
// Read-only GraphQL over POST
// ---------------------------------------------------------------------------

describe('hos-restore: read-only GraphQL classification', () => {
  test('query documents over POST are reads; mutations stay state-changing', () => {
    const query = { method: 'POST', requestJson: { query: 'query($id: ID!){ node(id: $id){ id } }' } }
    const shorthand = { method: 'POST', requestJson: { query: '{ __typename }' } }
    const mutation = { method: 'POST', requestJson: { query: 'mutation { deleteOrg(id: "1") { ok } }' } }
    const opaque = { method: 'POST', requestJson: { payload: 'binary' } }
    assert.equal(isReadOnlyGraphqlRequest(query), true)
    assert.equal(isReadOnlyGraphqlRequest(shorthand), true)
    assert.equal(isReadOnlyGraphqlRequest(mutation), false)
    assert.equal(isReadOnlyGraphqlRequest(opaque), false)
    assert.equal(stepReadsState(query), true)
    assert.equal(stepMutatesState(query), false)
    assert.equal(stepMutatesState(mutation), true)
  })

  test('a cross-actor GraphQL query is judged as a read disclosure, not an unreadable mutation', () => {
    const actor = (handle: string, role: ActorIdentity['role'], tenant: string): ActorIdentity => ({
      handle, role, tenant, auth: 'bearer', sameSite: null,
    })
    const graphqlQuery = { query: 'query($id: ID!){ user(id: $id){ id tenantId invoices { id memo } } }' }
    const body = JSON.stringify({ data: { user: { id: 'u-owner', tenantId: 'tenant-a', invoices: [{ id: '7', memo: 'renewal' }] } } })
    const step = (id: string, arm: 'control' | 'probe', handle: string, role: ActorIdentity['role'], tenant: string): ImpactStep => ({
      id, arm, method: 'POST', route: '/graphql', status: 200,
      actor: actor(handle, role, tenant),
      json: JSON.parse(body), body, requestJson: graphqlQuery,
    })
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [step('c1', 'control', 'owner', 'member', 'tenant-a'), step('p1', 'probe', 'other', 'member', 'tenant-b')],
    })
    assert.equal(assessment.satisfied, true, assessment.reason)
    assert.equal(assessment.evidence.persisted, false)
  })
})
