/**
 * C20-M1 kernel soundness pins: Next-Flight in-band `serverError` classification, flow_canary seed self-veto,
 * fail-closed sibling/lattice intra-tenant RBAC premises, and the GraphQL `/metadata` path segment.
 * Paired TP + clean-twin FP cases; pure and synchronous. (Live-denied guarded READ sibling premises are not admitted yet.)
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { classifyNextActionResponse } from '../src/server/core/http/next-flight.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
} from '../src/server/kernel/oracles/flow-canary.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  isDeniedOrNotFoundFact,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { decodeGraphqlRequest } from '../src/server/protocol/codecs/graphql.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://127.0.0.1'
const FLIGHT_HDRS = { 'content-type': 'text/x-component' }
const ACTION_HDRS = {
  'next-action': '7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e0a1b2c3d',
  'content-type': 'text/plain;charset=UTF-8',
}
const flight = (row: string): string => `0:{"a":"$@1","f":"","b":"dev"}\n1:${row}\n`

test('next-flight: HTTP 200 next-safe-action serverError/validation envelopes are never success', () => {
  const cls = (row: string) =>
    classifyNextActionResponse({
      status: 200,
      headers: FLIGHT_HDRS,
      body: flight(row),
      requestHeaders: ACTION_HDRS,
    })
  assert.equal(cls('{"serverError":"Not authorized"}'), 'rsc_auth_denial')
  assert.equal(cls('{"serverError":"Permission denied"}'), 'rsc_auth_denial')
  assert.equal(cls('{"serverError":"Something exploded"}'), 'rsc_error')
  assert.equal(cls('{"validationErrors":{"name":{"_errors":["Required"]}}}'), 'rsc_error')
  assert.equal(cls('{"fieldErrors":{"email":["bad"]}}'), 'rsc_error')
  assert.equal(cls('{"formErrors":["bad"]}'), 'rsc_error')
  // Clean twin: real data and empty error maps stay success.
  assert.equal(cls('{"data":{"id":"p_1","name":"Widget"}}'), 'success')
  assert.equal(cls('{"data":{"id":"p_1"},"validationErrors":{}}'), 'success')
})

test('next-flight: serverError denial fact is denied (anon control) and non-ok (probe rejects)', () => {
  const ex = (
    id: string,
    persona: string | null,
    row: string,
    seq: number,
  ): IntraTenantRbacExchange => ({
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'POST',
    path: '/settings',
    requestHeaders: ACTION_HDRS,
    requestBody: '[{"plan":"team"}]',
    status: 200,
    responseHeaders: FLIGHT_HDRS,
    responseBody: flight(row),
    actorPersona: persona,
    actorTenant: persona ? 'org-a' : null,
    actorRole: persona ? 'member' : null,
  })
  const anon = ex('anon', null, '{"serverError":"Not authorized"}', 1)
  const g = buildOracleFactGraph([anon])
  const f = g.exchangesById.get(oracleFactId(anon))!
  assert.equal(f.transport, 'next-action')
  assert.equal(f.semanticOutcome, 'denied')
  assert.equal(isDeniedOrNotFoundFact(f), true)
  const premise: IntraTenantRolePremise = {
    kind: 'role_defining_mutation',
    hostVerified: true,
    operationKey: f.operationKey,
    requiredRole: 'owner',
    effectKind: 'billing_change',
    changedField: 'plan',
  }
  const priv = { ...ex('priv', 'org-a:owner', '{"data":{"plan":"team"}}', 2), actorRole: 'owner' }
  const probe = ex('probe', 'org-a:member', '{"serverError":"Not authorized"}', 3)
  const v = evaluateIntraTenantRbac({
    probeExchange: probe,
    premise,
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [],
    targetTenant: 'org-a',
  })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'probe_not_ok')
})

const FC = 'kovo_fc_3d9a7c1e5b8f2d4a6c0e9b7f'
function flowInput(
  extra: FlowCanaryFact[] = [],
  seedGrant?: { target: string | null },
  probeIdentifiers: readonly string[] | null = ['bob@b.test'],
  inviteEmail = 'carol@a.test',
): FlowCanaryInput {
  const base: FlowCanaryFact[] = [
    {
      exchangeId: 'seed',
      seq: 2,
      principalId: 'alice',
      tenantId: 'tenant-a',
      status: 200,
      requestTarget: 'POST /api/trpc/org.member.invite.create',
      requestBytes: JSON.stringify({ json: { note: FC, email: inviteEmail } }),
      responseBytes: '{"result":{"data":{"id":"inv_1"}}}',
      ...(seedGrant ? { shareGrant: seedGrant } : {}),
    },
    {
      exchangeId: 'prb',
      seq: 5,
      principalId: 'bob',
      tenantId: 'tenant-b',
      status: 200,
      requestTarget: 'GET /api/trpc/org.member.invite.get?input=inv_1',
      requestBytes: '',
      responseBytes: `{"note":"${FC}"}`,
    },
    {
      exchangeId: 'anon',
      seq: 6,
      principalId: 'anon',
      tenantId: null,
      isAnonymous: true,
      status: 401,
      requestTarget: 'GET /api/trpc/org.member.invite.get?input=inv_1',
      requestBytes: '',
      responseBytes: '{"error":"unauthorized"}',
    },
  ]
  return {
    canary: FC,
    mintLedger: new Map([
      [
        FC,
        {
          value: FC,
          purpose: 'tenancy_seed',
          ownerPrincipalId: 'alice',
          ownerTenantId: 'tenant-a',
          seq: 1,
        },
      ],
    ]),
    factLog: [...base, ...extra].sort((a, b) => a.seq - b.seq),
    seedExchangeId: 'seed',
    probeExchangeId: 'prb',
    anonControlExchangeId: 'anon',
    ...(probeIdentifiers ? { probeIdentifiers } : {}),
  }
}

test('flow_canary: victim seed on an invite route never self-vetoes; post-seed share grants still veto', () => {
  assert.equal(evaluateFlowCanary(flowInput([], { target: null })).confirmed, true)
  const grant: FlowCanaryFact = {
    exchangeId: 'share',
    seq: 3,
    principalId: 'alice',
    tenantId: 'tenant-a',
    status: 200,
    requestTarget: 'POST /api/trpc/org.member.share',
    requestBytes: '{"json":{"id":"inv_1"}}',
    responseBytes: '{}',
    shareGrant: { target: null },
  }
  const v = evaluateFlowCanary(flowInput([grant], { target: null }))
  assert.equal(v.confirmed, false)
  assert.equal(v.reasonCode, 'intervening_share_grant')
  // Seed whose grant resolves to the prober (or names them) still vetoes.
  assert.equal(
    evaluateFlowCanary(flowInput([], { target: 'bob' })).reasonCode,
    'intervening_share_grant',
  )
  assert.equal(
    evaluateFlowCanary(flowInput([], { target: 'public' })).reasonCode,
    'intervening_share_grant',
  )
  // R3-05 clean twins: the seed invite IS the share that reaches the prober (named by email, not persona handle).
  const share = (ids: readonly string[] | null, email: string) =>
    evaluateFlowCanary(flowInput([], { target: null }, ids, email)).reasonCode
  assert.equal(share(['bob@b.test'], 'bob@b.test'), 'intervening_share_grant')
  assert.equal(share(['bob@b.test'], 'BOB%40b.test'), 'intervening_share_grant')
  // No host-attested prober identity, or an attested identity without an email: an email grantee is unattributable.
  assert.equal(share(null, 'carol@a.test'), 'intervening_share_grant')
  assert.equal(share([], 'carol@a.test'), 'intervening_share_grant')
  // Seed grant naming the prober tenant still vetoes.
  assert.equal(share(['bob@b.test'], 'ops@tenant-b.test'), 'intervening_share_grant')
})

const opKey = (method: string, path: string): string =>
  decodeProtocolRequest({ origin: ORIGIN, method, path }).operationKey
const member = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
const owner = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const MARK = 'kovo_rb_c20a1b2c3d4e5f60718293a4b5c6d7e8'
const rx = (
  id: string,
  seq: number,
  who: typeof member | typeof owner | null,
  method: string,
  path: string,
  status: number,
  requestBody?: unknown,
  responseJson?: unknown,
): IntraTenantRbacExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method,
  path,
  status,
  ...(requestBody !== undefined ? { requestBody } : {}),
  ...(responseJson !== undefined ? { responseJson } : {}),
  actorPersona: who?.actorPersona ?? null,
  actorTenant: who?.actorTenant ?? null,
  actorRole: who?.actorRole ?? null,
})
function writeCase(
  path: string,
  effectKind: string,
  targetSubject: string,
  actorSubject: string | null = 'u_member3',
): IntraTenantRbacInput {
  const premise = {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey: opKey('POST', path),
    file: 'src/routes/users.ts',
    line: 40,
    symbol: 'deleteUser',
    guardPattern: 'requireRole("admin")',
    requiredRole: 'admin',
    scope: 'sibling',
    effectKind,
    targetSubject,
    ...(actorSubject !== null ? { actorSubject } : {}),
  } as unknown as IntraTenantRolePremise
  const readPath = path.replace(/\/[a-z-]+$/, '')
  return {
    probeExchange: rx(
      'probe',
      3,
      member,
      'POST',
      path,
      200,
      { note: MARK },
      { ok: true, id: 'x_1' },
    ),
    premise,
    privilegedControlExchange: rx(
      'priv',
      1,
      owner,
      'POST',
      path,
      200,
      { note: 'owner-set' },
      { ok: true, id: 'x_1' },
    ),
    beforeReadExchange: rx('before', 2, owner, 'GET', readPath, 200, undefined, {
      id: 'x_1',
      note: 'owner-set',
    }),
    afterReadExchange: rx('after', 4, owner, 'GET', readPath, 200, undefined, {
      id: 'x_1',
      note: MARK,
    }),
    anonExchanges: [rx('anon', 5, null, 'POST', path, 401, undefined, { error: 'unauthorized' })],
    transcript: [],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'note',
  }
}

test('intra_tenant_rbac sibling lattice: non-self api_key_mint / mfa / role_change confirm; self-service + collaborative reject', () => {
  for (const [eff, path] of [
    ['api_key_mint', '/api/users/u_admin7/api-keys'],
    ['mfa_or_reauth_factor', '/api/users/u_admin7/mfa'],
    ['role_change', '/api/users/u_admin7/role'],
  ] as const) {
    const v = evaluateIntraTenantRbac(writeCase(path, eff, 'u_admin7'))
    assert.equal(v.confirmed, true, `${eff}: ${v.reason}`)
    assert.equal(v.evidence.readbackVerified, true)
    // Same proof without the anon denial still rejects.
    assert.equal(
      evaluateIntraTenantRbac({ ...writeCase(path, eff, 'u_admin7'), anonExchanges: [] }).confirmed,
      false,
    )
  }
  const rejects = (input: IntraTenantRbacInput): void => {
    const v = evaluateIntraTenantRbac(input)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'invalid_whitebox_guard_premise')
  }
  // Self-service (updateOwnProfile): subject is the actor.
  rejects(writeCase('/api/users/org-a:member/profile', 'permission_change', 'org-a:member'))
  // Collaborative createItem: no lattice effect, or no effect at all.
  const collab = writeCase('/api/projects/p_1/items', 'billing_change', 'p_1')
  rejects(collab)
  rejects({
    ...collab,
    premise: { ...collab.premise!, effectKind: undefined },
  } as unknown as IntraTenantRbacInput)
  // Subject missing or not bound to the probe request.
  rejects({
    ...collab,
    premise: { ...collab.premise!, effectKind: 'api_key_mint', targetSubject: undefined },
  } as unknown as IntraTenantRbacInput)
  rejects(writeCase('/api/users/u_admin7/api-keys', 'api_key_mint', 'u_other9'))
  // R3-05 clean twins: self-service on the actor's OWN app id (persona key differs) never admits a sibling premise.
  rejects(writeCase('/api/users/u_member3/mfa', 'mfa_or_reauth_factor', 'u_member3'))
  rejects(writeCase('/api/users/u_member3/api-keys', 'api_key_mint', 'u_member3', null))
  rejects(writeCase('/api/orgs/o_1/members/u_member3/leave', 'user_delete', 'o_1'))
  // No host-attested actor subject, `me`/`self` aliases, and substring-only / non-id subjects fail closed.
  rejects(writeCase('/api/users/u_admin7/api-keys', 'api_key_mint', 'u_admin7', null))
  rejects(writeCase('/api/users/me/mfa', 'mfa_or_reauth_factor', 'me'))
  rejects(writeCase('/api/users/self/mfa', 'mfa_or_reauth_factor', 'self'))
  rejects(writeCase('/api/users/u_admin77/role', 'role_change', 'u_admin7'))
  rejects(writeCase('/api/users/alice/role', 'role_change', 'alice'))
})

test('graphql codec: POST /metadata decodes identically to POST /graphql', () => {
  const view = (path: string) => ({
    origin: ORIGIN,
    method: 'POST',
    pathTemplate: path,
    query: {},
    headers: { 'content-type': 'application/json' },
    bodyJson: { query: 'query Q { users { id } }', operationName: 'Q' },
  })
  const a = decodeGraphqlRequest(view('/v1/metadata')),
    b = decodeGraphqlRequest(view('/v1/graphql'))
  assert.ok(a && b)
  assert.deepEqual(a, b)
  const pq = (path: string) => ({
    ...view(path),
    bodyJson: { extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } } },
  })
  assert.deepEqual(
    decodeGraphqlRequest(pq('/v1/metadata')),
    decodeGraphqlRequest(pq('/v1/graphql')),
  )
})
