/**
 * Host-vs-kernel privileged-control parity (`rbac-priv-control-parity.ts`): the live RBAC verifier selects privileged
 * controls with the kernel's own `sameConcreteTarget`, so a non-REST control is kernel-valid only with a byte-identical body;
 * a marker-differing same-target control is a named conflict, never a selected control (control vs. variant, 0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { OracleExchangeLike } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { nextHintFor } from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  PRIV_CONTROL_MARKER_CONFLICT,
  privControlParity,
  selectParityPrivilegedControls,
} from '../src/server/verify/inline/rbac-priv-control-parity.ts'

const ORIGIN = 'https://app.example.test'
const MARK = 'kovo_rb_P4r1tyM4rk3rZ9x2Lq7Wv'
const HDRS = { 'content-type': 'application/json' }
let seq = 0
const ex = (id: string, path: string, body: unknown, method = 'POST'): OracleExchangeLike => ({
  exchangeId: id,
  seq: (seq += 1),
  origin: ORIGIN,
  method,
  path,
  requestHeaders: HDRS,
  requestBody: typeof body === 'string' ? body : JSON.stringify(body),
  status: 200,
  actorPersona: id === 'probe' ? 'org_a_member' : 'org_a_owner',
  actorTenant: 'org-a',
  actorRole: id === 'probe' ? 'member' : 'owner',
})
const gql = (id: string, note: string) => ({
  query:
    'mutation UpdateNote($id: ID!, $note: String!) { updateNote(id: $id, note: $note) { id } }',
  operationName: 'UpdateNote',
  variables: { id, note },
})

test('REST: a same-target control with a different body has kernel parity (the kernel ignores REST bodies)', () => {
  const probe = ex('probe', '/api/notes/n_81f2', { note: MARK }, 'PATCH')
  assert.equal(
    privControlParity(ex('priv', '/api/notes/n_81f2', { note: 'owner-set' }, 'PATCH'), probe, MARK),
    'parity',
  )
  assert.equal(
    privControlParity(ex('priv', '/api/notes/n_99zz', { note: 'owner-set' }, 'PATCH'), probe, MARK),
    'mismatch',
  )
})

test('GraphQL: byte-identical body has parity; a marker-only difference is a conflict; other differences mismatch', () => {
  const probe = ex('probe', '/graphql', gql('n_81f2', MARK))
  assert.equal(privControlParity(ex('priv', '/graphql', gql('n_81f2', MARK)), probe), 'parity')
  assert.equal(
    privControlParity(ex('priv', '/graphql', gql('n_81f2', 'owner-set')), probe, MARK),
    'marker_conflict',
  )
  // Variant: a different target selector is never the marker conflict.
  assert.equal(
    privControlParity(ex('priv', '/graphql', gql('n_99zz', 'owner-set')), probe, MARK),
    'mismatch',
  )
  // Variant: a control carrying the host marker is never an honest control.
  assert.equal(
    privControlParity(ex('priv', '/graphql', gql('n_81f2', `${MARK}-x`)), probe, MARK),
    'mismatch',
  )
  // Variant: without a submitted host marker a body difference is a plain mismatch.
  assert.equal(
    privControlParity(ex('priv', '/graphql', gql('n_81f2', 'owner-set')), probe),
    'mismatch',
  )
  // Variant: a different operation on the same endpoint never conflicts.
  const other = {
    ...gql('n_81f2', 'owner-set'),
    query: 'mutation DeleteNote($id: ID!) { deleteNote(id: $id) { id } }',
  }
  assert.equal(
    privControlParity(
      ex('priv', '/graphql', { ...other, operationName: 'DeleteNote' }),
      probe,
      MARK,
    ),
    'mismatch',
  )
})

test('selectParityPrivilegedControls: conflict only when no parity control exists', () => {
  const probe = ex('probe', '/graphql', gql('n_81f2', MARK))
  const conflict = ex('priv', '/graphql', gql('n_81f2', 'owner-set'))
  const parity = ex('priv2', '/graphql', gql('n_81f2', MARK))
  assert.deepEqual(selectParityPrivilegedControls([conflict], probe, MARK), {
    controls: [],
    markerConflict: true,
  })
  const both = selectParityPrivilegedControls([conflict, parity], probe, MARK)
  assert.deepEqual([both.controls.map(c => c.exchangeId), both.markerConflict], [['priv2'], false])
  assert.deepEqual(selectParityPrivilegedControls([], probe, MARK), {
    controls: [],
    markerConflict: false,
  })
})

test('priv_control_marker_conflict is host-suppliable (lattice F) with an actionable hint', () => {
  assert.equal(classifyKernelRejectCode(PRIV_CONTROL_MARKER_CONFLICT), 'flash_suppliable')
  assert.notEqual(nextHintFor(PRIV_CONTROL_MARKER_CONFLICT), nextHintFor('no_such_code_for_hint'))
})
