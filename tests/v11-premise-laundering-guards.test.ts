/**
 * Council 4 Phase 1: premise-laundering guards for the live intra-tenant RBAC/BFLA verifier.
 *
 * FP Class 2 (`GET /rest/companies` confirmed as `intra_tenant_rbac_bfla`) came from four host-premise launderers in
 * `src/server/verify/inline/live-tenancy-verifier.ts`:
 *   1. sibling-inferred premises promoted to binding `whitebox_guard` (scope target, hostVerified) premises;
 *   2. a defaulted `owner` role plus a synthesized `(requires <role>)` guardPattern that satisfied the kernel token check;
 *   3. `:id` premise segments matching static resource nouns (`GET /rest/:objectNamePlural` vs `GET /rest/companies`);
 *   4. host-inferred `role_defining_mutation` premises on read-only endpoints.
 * Every vector must reject (0 FP), while an explicit target guard (`@Roles('ADMIN')`) on a literal route still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  buildHostRolePremisesFromPolicy, evaluateLiveTenancyOrRbac, type IntraTenantRolePremise, type PolicyRolePremiseInput,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'http://app.local'
const UUID = '7f8e9a10-1234-4abc-8def-0123456789ab'

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: 'owner' | 'member', secret: string): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${handle} (org-a ${privilege})`, tenantRef: 'org-a', privilege,
    originAllowlist: [ORIGIN], authKind: 'bearer', headerName: 'Authorization', secret, canaryMarkers: [],
  })
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'owner', 'tok-owner-a-placeholder-1111')],
    ['org_a_member', mk('org_a_member', 'member', 'tok-member-a-placeholder-2222')],
  ])
}

/** Privileged control (owner 200) -> member probe (200, same body) -> anon control (401) on one concrete path. */
function readTranscript(method: string, pathAndQuery: string, body: unknown = { data: [{ id: 'c1', name: 'Acme' }] }): RecordedRequestExchange[] {
  return [
    { exchangeId: 'ex_owner', origin: ORIGIN, method, pathAndQuery, persona: 'org_a_owner', status: 200, responseJson: body, timestampMs: 1 },
    { exchangeId: 'ex_member', origin: ORIGIN, method, pathAndQuery, persona: 'org_a_member', status: 200, responseJson: body, timestampMs: 2 },
    { exchangeId: 'ex_anon', origin: ORIGIN, method, pathAndQuery, status: 401, responseJson: { error: 'unauthenticated' }, timestampMs: 3 },
  ]
}

function verify(hostRolePremises: readonly IntraTenantRolePremise[] | undefined, method: string, pathAndQuery: string) {
  return evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', personas: personas(), ...(hostRolePremises ? { hostRolePremises: [...hostRolePremises] } : {}),
    recordedExchanges: readTranscript(method, pathAndQuery),
    terminalExchangeId: 'ex_member', ownerExchangeId: 'ex_owner', controlExchangeId: 'ex_anon',
  })
}

const guard = (operationHint: string, requiredRoles: string[], evidenceSummary: string): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise', resource: 'companies', operationHint, requiredRoles, file: 'src/rest/rest.controller.ts', line: 12, evidenceSummary,
})
const sibling = (operationHint: string, requiredRoles: string[], evidenceSummary: string): PolicyRolePremiseInput => ({
  kind: 'sibling_handler_premise', resource: 'companies', operationHint, requiredRoles, file: 'src/rest/rest.controller.ts', line: 40, evidenceSummary,
})

test('positive control: explicit @Roles(ADMIN) target guard on a literal route still confirms', () => {
  const premises = buildHostRolePremisesFromPolicy([guard('GET /rest/companies', ['admin'], 'role_decorator on findManyCompanies requires admin')])
  assert.equal(premises.length, 1)
  const p = premises[0]!
  assert.ok(p.kind === 'whitebox_guard' && p.scope === 'target' && p.hostVerified === true)
  assert.equal(p.kind === 'whitebox_guard' ? p.guardPattern : '', 'role_decorator on findManyCompanies requires admin')
  const res = verify(premises, 'GET', '/rest/companies')
  assert.equal(res.confirmed, true, res.reason)
  assert.equal(res.evidence.premiseKind, 'whitebox_guard')

  // A literal-route guard with a parameterized tail binds concrete ID-shaped segments only.
  const idPremises = buildHostRolePremisesFromPolicy([guard('GET /rest/companies/:id', ['admin'], 'role_decorator on findOneCompany requires admin')])
  const idRes = verify(idPremises, 'GET', `/rest/companies/${UUID}`)
  assert.equal(idRes.confirmed, true, idRes.reason)
})

test('vector 1: sibling-inferred premises never launder into binding whitebox_guard target premises', () => {
  const premises = buildHostRolePremisesFromPolicy([
    sibling('GET /rest/companies', ['admin'], '3 sibling handler(s) on companies (deleteOne, updateOne, createOne) enforce admin; findMany enforces no role guard'),
    sibling('POST /rest/companies', ['admin'], '2 sibling handler(s) on companies (deleteOne, updateOne) enforce admin; createOne enforces no role guard'),
    sibling('PATCH /rest/companies/:id', ['owner'], '2 sibling handler(s) on companies (deleteOne, createOne) enforce owner; updateOne enforces no role guard'),
  ])
  assert.equal(premises.filter(p => p.kind === 'whitebox_guard').length, 0, 'sibling evidence must never become a target guard')
  assert.deepEqual(premises, [])
  for (const [method, path] of [['GET', '/rest/companies'], ['POST', '/rest/companies'], ['PATCH', `/rest/companies/${UUID}`]] as const) {
    const res = verify(buildHostRolePremisesFromPolicy([
      sibling(`${method} /rest/companies${method === 'PATCH' ? '/:id' : ''}`, ['admin'], '3 sibling handler(s) on companies (a, b, c) enforce admin; x enforces no role guard'),
    ]), method, path)
    assert.equal(res.confirmed, false, `${method} ${path} must not confirm from sibling evidence`)
  }
  assert.equal(verify(buildHostRolePremisesFromPolicy([sibling('GET /rest/companies', ['admin'], '3 sibling handler(s) enforce admin; findMany enforces no role guard')]), 'GET', '/rest/companies').rejectedBy,
    'missing_role_restriction_premise')
})

test('vector 1 (kept path): a sibling premise only yields a role_defining_mutation from the TARGET handler\'s own mutation name', () => {
  const hint = 'POST /settings#next-action:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
  const own = buildHostRolePremisesFromPolicy([{ ...sibling(hint, ['owner'], '1 sibling handler(s) on server (changeMemberRole) enforce owner; deleteOrg enforces no role guard'), resource: 'server' }])
  assert.equal(own.length, 1)
  assert.equal(own[0]!.kind, 'role_defining_mutation')
  assert.equal(own[0]!.kind === 'role_defining_mutation' ? own[0]!.effectKind : null, 'org_delete')
  // Sibling names (deleteOrg) must not lend their mutation effect to an unrelated target (listThings).
  const borrowed = buildHostRolePremisesFromPolicy([{ ...sibling(hint, ['owner'], '1 sibling handler(s) on server (deleteOrg) enforce owner; listThings enforces no role guard'), resource: 'server' }])
  assert.deepEqual(borrowed, [])
})

test('vector 2: no defaulted owner role and no synthesized "(requires <role>)" guardPattern', () => {
  const premises = buildHostRolePremisesFromPolicy([
    guard('GET /rest/companies', [], 'permission_decorator on findMany'),
    guard('GET /rest/people', ['member'], 'role_call on findPeople requires member'),
    guard('GET /rest/opportunities', ['permission'], 'permission_decorator on findOpportunities requires permission'),
    guard('GET /rest/notes', ['admin'], 'SettingsPermissionGuard on findNotes'),
    guard('GET /rest/tasks', ['admin'], 'role_call on findTasks requires administrator'),
    sibling('DELETE /rest/workspaces/:id', [], '2 sibling handler(s) on workspaces enforce nothing; deleteWorkspace enforces no role guard'),
  ])
  assert.deepEqual(premises, [], 'every premise lacking an explicit privileged role token in its own guard evidence is dropped')
  for (const path of ['/rest/companies', '/rest/people', '/rest/opportunities', '/rest/notes', '/rest/tasks']) {
    const res = verify(premises, 'GET', path)
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'missing_role_restriction_premise')
  }
  // Explicit guards keep their evidence verbatim (never suffixed with a fabricated role clause).
  const explicit = buildHostRolePremisesFromPolicy([guard('GET /rest/companies', ['owner', 'admin'], 'role_comparison on findMany requires owner|admin')])
  assert.equal(explicit.length, 1)
  assert.ok(explicit.every(p => p.kind !== 'whitebox_guard' || !p.guardPattern.includes('(requires')))
  // An any-of guard (`owner|admin`) admits its LEAST privileged role: binding `owner` would flag a legitimate admin.
  assert.equal(explicit[0]!.requiredRole, 'admin')
})

test('vector 3: `:id` premise segments never bind static resource nouns (twenty GET /rest/companies FP)', () => {
  const premises = buildHostRolePremisesFromPolicy([
    guard('GET /rest/:objectNamePlural', ['admin'], 'role_decorator on findMany requires admin'),
    guard('GET /rest/:id', ['admin'], 'role_decorator on findOne requires admin'),
    guard('GET /:a/:b', ['owner'], 'role_call on handler requires owner'),
    guard('GET /api/{version}/companies', ['admin'], 'role_decorator on list requires admin'),
  ])
  assert.equal(premises.length, 4, 'explicit guards are still emitted; only their matching is constrained')
  for (const path of ['/rest/companies', '/rest/people', '/api/v2/companies']) {
    const res = verify(premises, 'GET', path)
    assert.equal(res.confirmed, false, `${path} must not bind a wildcard premise`)
    assert.equal(res.rejectedBy, 'missing_role_restriction_premise', `${path}: ${res.rejectedBy}`)
  }
  // The same wildcard premise still binds a genuinely dynamic (ID-shaped) segment, so explicit guards keep recall.
  const dyn = verify(premises, 'GET', `/rest/${UUID}`)
  assert.equal(dyn.confirmed, true, dyn.reason)
  const nextJs = verify(buildHostRolePremisesFromPolicy([guard('GET /api/environments/[envId]/surveys', ['owner'], 'role_call on GET requires owner')]), 'GET', '/api/environments/clx_env_1/surveys')
  assert.equal(nextJs.confirmed, true, nextJs.reason)
})

test('vector 4: host never mints role_defining_mutation premises from keywords on read-only endpoints', () => {
  for (const path of ['/api/org/members', '/api/billing/plan', '/api/settings/roles', '/api/workspace/delete', '/api/keys/rotate', '/rest/companies']) {
    const res = verify(undefined, 'GET', path)
    assert.equal(res.confirmed, false, `GET ${path}`)
    assert.equal(res.rejectedBy, 'missing_role_restriction_premise', `GET ${path}: ${res.rejectedBy}`)
    assert.notEqual(res.evidence.premiseKind, 'role_defining_mutation')
  }
  // Policy-model read hints with role-defining keywords also never become mutation premises.
  const readHints = buildHostRolePremisesFromPolicy([
    sibling('GET /api/org/members', ['owner'], '2 sibling handler(s) on members enforce owner; listMembers enforces no role guard'),
    sibling('POST /graphql#gql:query:workspaceMembers', ['owner'], '2 sibling handler(s) on members enforce owner; workspaceMembers enforces no role guard'),
  ])
  assert.deepEqual(readHints, [])
  // A genuinely state-mutating role-defining operation still reaches the kernel with an inferred mutation premise.
  const del = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', personas: personas(),
    recordedExchanges: [{ exchangeId: 'd1', origin: ORIGIN, method: 'DELETE', pathAndQuery: '/api/orgs/org-a', persona: 'org_a_member', status: 200, responseJson: { deleted: true }, timestampMs: 1 }],
    terminalExchangeId: 'd1',
  })
  assert.equal(del.confirmed, false)
  assert.equal(del.evidence.premiseKind, 'role_defining_mutation')
})
