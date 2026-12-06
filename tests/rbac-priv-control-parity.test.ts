/**
 * Host-vs-kernel privileged-control parity (`rbac-priv-control-parity.ts`): the live RBAC verifier selects privileged
 * controls with the kernel's own `sameConcreteTarget` OR `markerSwapControl` (non-REST mutation body equal to the probe
 * except a benign swap of the host-marker leaf); any other marker-differing control is a named conflict (control vs. variant).
 * The kernel loopback below proves the same predicate end to end: vulnerable twin confirms, clean twin and bypasses reject.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  evaluateIntraTenantRbac,
  markerSwapControl,
  type IntraTenantRbacExchange,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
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

test('GraphQL: byte-identical body or a benign marker-leaf swap has parity; a non-benign swap conflicts; others mismatch', () => {
  const probe = ex('probe', '/graphql', gql('n_81f2', MARK))
  assert.equal(privControlParity(ex('priv', '/graphql', gql('n_81f2', MARK)), probe), 'parity')
  assert.equal(
    privControlParity(ex('priv', '/graphql', gql('n_81f2', 'owner-set')), probe, MARK),
    'parity',
  )
  // Variant: a structural (non-scalar) replacement of the marker leaf is never a swap twin.
  assert.equal(
    privControlParity(ex('priv', '/graphql', gql('n_81f2', 'owner"} {x')), probe, MARK),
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
  const conflict = ex('priv', '/graphql', gql('n_81f2', 'owner"} {x'))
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

// ---- Kernel loopback: same-tenant GraphQL create with a host-minted marker (vulnerable vs. clean twin, 0 FP) ----
const RB = 'kovo_rb_5c0e7d2a9b41f863e7a05d1c4b92f6e3'
const CREATE_Q =
  'mutation CreateSkill($input: CreateSkillInput!) { createSkill(input: $input) { id name } }'
const LIST_Q = {
  operationName: 'Skills',
  query: 'query Skills { skills { id name } }',
  variables: {},
}
const create = (name: string, scope = 'workspace', query = CREATE_Q) => ({
  operationName: 'CreateSkill',
  query,
  variables: { input: { name, scope } },
})
type Persona = 'owner_a' | 'admin_a' | 'member_a' | null
const ROLE: Record<string, string> = { owner_a: 'owner', admin_a: 'admin', member_a: 'member' }
const gx = (
  id: string,
  s: number,
  persona: Persona,
  body: unknown,
  status: number,
  res: unknown,
): IntraTenantRbacExchange => ({
  exchangeId: id,
  seq: s,
  origin: ORIGIN,
  method: 'POST',
  path: '/graphql',
  requestHeaders: { ...HDRS, ...(persona ? { authorization: `Bearer t-${persona}` } : {}) },
  requestBody: body,
  status,
  responseBody: JSON.stringify(res),
  responseJson: res,
  actorPersona: persona,
  actorTenant: persona ? 'tenant-a' : null,
  actorRole: persona ? ROLE[persona]! : null,
})
const ok = (name: string) => ({ data: { createSkill: { id: 'sk_x', name } } })
const FORBIDDEN = {
  data: { createSkill: null },
  errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
}
const UNAUTH = { errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }] }
interface Variant {
  privBody?: unknown
  privRes?: unknown
  privPersona?: Persona
  probeStatus?: number
  probeRes?: unknown
  anonBody?: unknown
  extra?: IntraTenantRbacExchange[]
}
function runCreate(v: Variant = {}) {
  const priv = gx(
    'priv',
    1,
    v.privPersona ?? 'owner_a',
    v.privBody ?? create('owner-baseline'),
    200,
    v.privRes ?? ok('owner-baseline'),
  )
  const before = gx('before', 2, 'owner_a', LIST_Q, 200, {
    data: { skills: [{ id: 'sk_1', name: 'owner-baseline' }] },
  })
  const probe = gx('probe', 3, 'member_a', create(RB), v.probeStatus ?? 200, v.probeRes ?? ok(RB))
  const anon = gx('anon', 4, null, v.anonBody ?? create('anon-control'), 401, UNAUTH)
  const landed = (v.probeStatus ?? 200) === 200 && v.probeRes === undefined
  const after = gx('after', 5, 'owner_a', LIST_Q, 200, {
    data: {
      skills: [
        ...(landed ? [{ id: 'sk_2', name: RB }] : []),
        { id: 'sk_1', name: 'owner-baseline' },
      ],
    },
  })
  const operationKey = buildOracleFactGraph([probe]).exchangesById.get(
    oracleFactId(probe),
  )!.operationKey
  const transcript = [priv, before, anon, after, ...(v.extra ?? [])]
  return evaluateIntraTenantRbac({
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: true,
      operationKey,
      requiredRole: 'owner',
      file: 'src/skills/skill.resolver.ts',
      line: 42,
      symbol: 'createSkill',
      guardPattern: 'requireRole("owner")',
      scope: 'target',
    },
    targetTenant: 'tenant-a',
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript,
    readbackMarker: RB,
    readbackField: 'name',
  })
}

test('kernel loopback: vulnerable twin confirms when the owner control differs only in the host-marker leaf', () => {
  const v = runCreate()
  assert.deepEqual(
    [v.confirmed, v.rejectedBy, v.evidence.readbackVerified],
    [true, null, true],
    v.reason,
  )
})

test('kernel loopback: clean twin (member create denied) never confirms', () => {
  assert.equal(runCreate({ probeStatus: 200, probeRes: FORBIDDEN }).confirmed, false)
  assert.equal(runCreate({ probeStatus: 403, probeRes: FORBIDDEN }).confirmed, false)
})

test('kernel loopback: marker-swap bypass variants reject fail-closed', () => {
  const rej = (v: Variant) => runCreate(v).rejectedBy
  // Non-marker leaf differs (scope / target selector / operation text) -> not the same concrete operation.
  assert.equal(rej({ privBody: create('owner-baseline', 'global') }), 'invalid_privileged_control')
  const extraField = { input: { name: 'owner-baseline', scope: 'workspace', isAdmin: true } }
  assert.equal(
    rej({ privBody: { ...create('owner-baseline'), variables: extraField } }),
    'invalid_privileged_control',
  )
  assert.equal(
    rej({ privBody: create('owner-baseline', 'workspace', `${CREATE_Q} `) }),
    'invalid_privileged_control',
  )
  // Marker leaf replaced by a structural / empty value -> not a benign scalar swap.
  assert.equal(rej({ privBody: create('x") { id } #') }), 'invalid_privileged_control')
  assert.equal(rej({ privBody: create('') }), 'invalid_privileged_control')
  assert.equal(rej({ privBody: create(42 as unknown as string) }), 'invalid_privileged_control')
  // Privileged control carries the probe's marker (taint) -> no swap twin, and no marker-free anon twin qualifies.
  assert.equal(rej({ privBody: create(`${RB}x`) }), 'invalid_privileged_control')
  assert.equal(rej({ privBody: create(RB), privRes: ok(RB) }), 'missing_anon_denied_control')
  // Privileged control denied in a 200 GraphQL error envelope -> no privileged success.
  assert.equal(rej({ privRes: FORBIDDEN }), 'invalid_privileged_control')
  // Privileged control by a role below the required owner role.
  assert.equal(rej({ privPersona: 'admin_a' }), 'invalid_privileged_control')
  // Any other exchange reflecting the marker disarms the twin (provenance stays strict).
  const leak = gx('leak', 6, 'owner_a', LIST_Q, 200, { data: { skills: [] } })
  assert.equal(
    rej({ extra: [{ ...leak, requestBody: { ...LIST_Q, variables: { q: RB } } }] }),
    'invalid_privileged_control',
  )
})

test('markerSwapControl: never applies to reads, REST, or weak markers', () => {
  const facts = (a: OracleExchangeLike, b: OracleExchangeLike) => {
    const g = buildOracleFactGraph([a, b]).exchangesById
    return [g.get(oracleFactId(a))!, g.get(oracleFactId(b))!] as const
  }
  const [c1, p1] = facts(
    gx('c', 1, 'owner_a', create('owner-baseline'), 200, ok('x')),
    gx('p', 2, 'member_a', create(RB), 200, ok(RB)),
  )
  assert.equal(markerSwapControl(c1, p1, RB), true)
  assert.equal(markerSwapControl(c1, p1, 'kovo_rb_short'), false)
  assert.equal(markerSwapControl(c1, p1, undefined), false)
  const readQ = (n: string) => ({
    operationName: 'Skill',
    query: 'query Skill($n: String!) { skill(name: $n) { id } }',
    variables: { n },
  })
  const [c2, p2] = facts(
    gx('c', 1, 'owner_a', readQ('owner-baseline'), 200, {}),
    gx('p', 2, 'member_a', readQ(RB), 200, {}),
  )
  assert.equal(markerSwapControl(c2, p2, RB), false)
  const [c3, p3] = facts(
    { ...gx('c', 1, 'owner_a', { name: 'owner-baseline' }, 200, {}), path: '/api/skills' },
    { ...gx('p', 2, 'member_a', { name: RB }, 200, {}), path: '/api/skills' },
  )
  assert.equal(markerSwapControl(c3, p3, RB), false)
})
