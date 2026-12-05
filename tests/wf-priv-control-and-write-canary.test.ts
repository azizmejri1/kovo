/**
 * Regression & contract tests for host privileged-control selectors (`live-tenancy-verifier.ts` &
 * `verify-auto-choreograph.ts`): multiplexed request-body equality (`sameConcreteTarget`), HTTP 2xx,
 * `requiredRole` rank filtering, and highest-rank-before-recency tie-breaking on tRPC / GraphQL / REST.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { evaluateLiveTenancyOrRbac } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { buildOpaqueRoleRbacClaim } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const TOKENS = {
  org_a_owner: 'tok-wf-owner-a-1111',
  org_a_admin: 'tok-wf-admin-a-2222',
  org_a_member: 'tok-wf-member-a-3333',
  org_b_owner: 'tok-wf-owner-b-4444',
} as const
type PersonaKey = keyof typeof TOKENS

const TRPC_ID_QUERY = (idToken: string): string => encodeURIComponent(JSON.stringify({ json: { id: '__ID__' } })).replace('__ID__', idToken)

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey, tenantRef: string, privilege: 'owner' | 'admin' | 'member'): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${handle} (${tenantRef} ${privilege})`, tenantRef, privilege, originAllowlist: [origin],
    authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle], canaryMarkers: [],
  })
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_a_admin', mk('org_a_admin', 'org-a', 'admin')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

const ORIGIN = 'https://app.example.test'
function mkRecorded(partial: Partial<RecordedRequestExchange> & Pick<RecordedRequestExchange, 'exchangeId' | 'method' | 'pathAndQuery' | 'status'>): RecordedRequestExchange {
  return {
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000,
    requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    ...partial,
  }
}

test('Fix 3 [tRPC]: matching-body owner control beats later different-body owner exchange & poisoned ownerExchangeId', () => {
  const personas = makePersonas(ORIGIN)
  const targetBody = { json: { teamId: 'team_1', memberId: 'u_member', role: 'admin' } }
  const otherBody = { json: { teamId: 'team_2', memberId: 'u_other', role: 'viewer' } }
  const premise: IntraTenantRolePremise = {
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'POST /api/trpc/team.updateRole',
    file: 'trpc/team.ts', line: 12, symbol: 'team.updateRole', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
  }
  const recorded: RecordedRequestExchange[] = [
    mkRecorded({ exchangeId: 'ex_match', persona: 'org_a_owner', method: 'POST', pathAndQuery: '/api/trpc/team.updateRole', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 200, responseJson: { result: { data: { json: { id: 'u_member', role: 'admin' } } } } }),
    // Later 2xx owner call on the SAME tRPC path with a DIFFERENT JSON body — previously shadowed ex_match!
    mkRecorded({ exchangeId: 'ex_shadow', persona: 'org_a_owner', method: 'POST', pathAndQuery: '/api/trpc/team.updateRole', requestJson: otherBody, requestBody: JSON.stringify(otherBody), status: 200, responseJson: { result: { data: { json: { id: 'u_other', role: 'viewer' } } } } }),
    mkRecorded({ exchangeId: 'ex_before', persona: 'org_a_owner', method: 'GET', pathAndQuery: `/api/trpc/team.getMember?input=${TRPC_ID_QUERY('u_member')}`, status: 200, responseJson: { result: { data: { json: { id: 'u_member', role: 'member' } } } } }),
    mkRecorded({ exchangeId: 'ex_probe', persona: 'org_a_member', method: 'POST', pathAndQuery: '/api/trpc/team.updateRole', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 200, responseJson: { result: { data: { json: { id: 'u_member', role: 'admin' } } } } }),
    mkRecorded({ exchangeId: 'ex_after', persona: 'org_a_owner', method: 'GET', pathAndQuery: `/api/trpc/team.getMember?input=${TRPC_ID_QUERY('u_member')}`, status: 200, responseJson: { result: { data: { json: { id: 'u_member', role: 'admin' } } } } }),
    mkRecorded({ exchangeId: 'ex_anon', persona: 'anon', method: 'POST', pathAndQuery: '/api/trpc/team.updateRole', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 401, responseJson: { error: { json: { message: 'UNAUTHORIZED' } } } }),
  ]

  // Even when ownerExchangeId is explicitly poisoned with ex_shadow, host filters it out and selects ex_match.
  const out = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded, personas,
    terminalExchangeId: 'ex_probe', ownerExchangeId: 'ex_shadow', controlExchangeId: 'ex_anon', hostRolePremises: [premise],
  })
  assert.equal(out.confirmed, true, out.reason)
  assert.ok(out.exchangeIds.includes('ex_match'))
  assert.equal(out.exchangeIds.includes('ex_shadow'), false)

  // Clean twin: ONLY different-body privileged exchange exists -> fail closed (missing_privileged_control, 0 FP).
  const cleanOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded.filter(e => e.exchangeId !== 'ex_match'), personas,
    terminalExchangeId: 'ex_probe', controlExchangeId: 'ex_anon', hostRolePremises: [premise],
  })
  assert.equal(cleanOut.confirmed, false)
  assert.equal(cleanOut.rejectedBy, 'missing_privileged_control')
})

test('Fix 3 [GraphQL]: matching-body owner control beats later different-variables owner exchange (0 FP when absent)', () => {
  const personas = makePersonas(ORIGIN)
  const targetBody = { query: 'query($orgId:ID!){orgSecrets(orgId:$orgId){key}}', variables: { orgId: 'org-1' } }
  const otherBody = { query: 'query($orgId:ID!){orgSecrets(orgId:$orgId){key}}', variables: { orgId: 'org-2' } }
  const premise: IntraTenantRolePremise = {
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'POST /graphql#gql:query:orgSecrets',
    file: 'gql/org.ts', line: 50, symbol: 'orgSecrets', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
  }
  const recorded: RecordedRequestExchange[] = [
    mkRecorded({ exchangeId: 'gql_match', persona: 'org_a_owner', method: 'POST', pathAndQuery: '/graphql', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 200, responseJson: { data: { orgSecrets: { key: 'k1' } } } }),
    mkRecorded({ exchangeId: 'gql_shadow', persona: 'org_a_owner', method: 'POST', pathAndQuery: '/graphql', requestJson: otherBody, requestBody: JSON.stringify(otherBody), status: 200, responseJson: { data: { orgSecrets: { key: 'k2' } } } }),
    mkRecorded({ exchangeId: 'gql_probe', persona: 'org_a_member', method: 'POST', pathAndQuery: '/graphql', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 200, responseJson: { data: { orgSecrets: { key: 'k1' } } } }),
    mkRecorded({ exchangeId: 'gql_anon', persona: 'anon', method: 'POST', pathAndQuery: '/graphql', requestJson: targetBody, requestBody: JSON.stringify(targetBody), status: 401, responseJson: { errors: [{ message: 'UNAUTHENTICATED' }] } }),
  ]

  const out = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded, personas,
    terminalExchangeId: 'gql_probe', controlExchangeId: 'gql_anon', hostRolePremises: [premise],
  })
  assert.equal(out.confirmed, true, out.reason)
  assert.ok(out.exchangeIds.includes('gql_match'))
  assert.equal(out.exchangeIds.includes('gql_shadow'), false)

  const cleanOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded.filter(e => e.exchangeId !== 'gql_match'), personas,
    terminalExchangeId: 'gql_probe', controlExchangeId: 'gql_anon', hostRolePremises: [premise],
  })
  assert.equal(cleanOut.confirmed, false)
  assert.equal(cleanOut.rejectedBy, 'missing_privileged_control')
})

test('Fix 3 [rank & 2xx]: resolves premise/requiredRole before selection, enforces rank >= requiredRole, breaks ties by highest rank', () => {
  const personas = makePersonas(ORIGIN)
  const ownerPremise: IntraTenantRolePremise = {
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/org/billing',
    file: 'routes/billing.ts', line: 10, symbol: 'getBilling', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
  }
  const adminPremise: IntraTenantRolePremise = { ...ownerPremise, guardPattern: 'requireRole("admin")', requiredRole: 'admin' }
  const recorded: RecordedRequestExchange[] = [
    mkRecorded({ exchangeId: 'ex_owner_ok', persona: 'org_a_owner', method: 'GET', pathAndQuery: '/api/org/billing', status: 200, responseJson: { plan: 'enterprise' } }),
    mkRecorded({ exchangeId: 'ex_owner_500', persona: 'org_a_owner', method: 'GET', pathAndQuery: '/api/org/billing', status: 500, responseJson: { error: 'boom' } }),
    // More recent admin 2xx exchange — previously beat ex_owner_ok by recency and caused invalid_privileged_control!
    mkRecorded({ exchangeId: 'ex_admin_recent', persona: 'org_a_admin', method: 'GET', pathAndQuery: '/api/org/billing', status: 200, responseJson: { plan: 'enterprise' } }),
    mkRecorded({ exchangeId: 'ex_member_probe', persona: 'org_a_member', method: 'GET', pathAndQuery: '/api/org/billing', status: 200, responseJson: { plan: 'enterprise' } }),
    mkRecorded({ exchangeId: 'ex_anon_401', persona: 'anon', method: 'GET', pathAndQuery: '/api/org/billing', status: 401, responseJson: { error: 'unauth' } }),
  ]

  // requiredRole = owner: admin (rank 3 < 4) and 500 owner are rejected; ex_owner_ok (rank 4, 200) wins -> CONFIRMED.
  const ownerOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded, personas,
    terminalExchangeId: 'ex_member_probe', ownerExchangeId: 'ex_admin_recent', controlExchangeId: 'ex_anon_401', hostRolePremises: [ownerPremise],
  })
  assert.equal(ownerOut.confirmed, true, ownerOut.reason)
  assert.ok(ownerOut.exchangeIds.includes('ex_owner_ok'))
  assert.equal(ownerOut.exchangeIds.includes('ex_admin_recent'), false)

  // requiredRole = admin: both owner (rank 4) and admin (rank 3) qualify; highest rank beats recency -> ex_owner_ok wins.
  const adminOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded, personas,
    terminalExchangeId: 'ex_member_probe', controlExchangeId: 'ex_anon_401', hostRolePremises: [adminPremise],
  })
  assert.equal(adminOut.confirmed, true, adminOut.reason)
  assert.ok(adminOut.exchangeIds.includes('ex_owner_ok'))

  // Clean twin: requiredRole = owner with NO 2xx owner exchange (only 500 owner + 200 admin) -> rejected (0 FP).
  const cleanOut = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: recorded.filter(e => e.exchangeId !== 'ex_owner_ok'), personas,
    terminalExchangeId: 'ex_member_probe', controlExchangeId: 'ex_anon_401', hostRolePremises: [ownerPremise],
  })
  assert.equal(cleanOut.confirmed, false)
  assert.equal(cleanOut.rejectedBy, 'missing_privileged_control')
})

test('Fix 3 [verify-auto-choreograph]: buildOpaqueRoleRbacClaim enforces multiplexed body equality, 2xx ok, requiredRole rank & rank tie-break', () => {
  const personas = makePersonas(ORIGIN)
  personas.set('org_a_tier1', {
    id: 'p_tier1', handle: 'org_a_tier1', roleLabel: 'tier1_staff', tenantRef: 'org-a', privilege: 'tier1_staff' as unknown as ResolvedPersona['privilege'],
    originAllowlist: [ORIGIN], authKind: 'bearer', headerName: 'Authorization', secret: 'tok-tier1', canaryMarkers: [],
  })
  const factLog = new HostFactLog()
  const matchBody = JSON.stringify({ json: { teamId: 't1', flag: true } })
  const otherBody = JSON.stringify({ json: { teamId: 't2', flag: false } })
  const opKey = 'POST /api/trpc/team.audit'
  type FactRole = Parameters<HostFactLog['recordExchange']>[0]['actorRole']
  const addEx = (exchangeId: string, actor: string, actorRole: string, status: number, body: string, resBody: string) =>
    factLog.recordExchange({
      exchangeId, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/trpc/team.audit',
      actor, actorTenant: 'org-a', actorRole: actorRole as FactRole, status,
      requestHeaders: { 'content-type': 'application/json' }, responseHeaders: { 'content-type': 'application/json' },
      rawRequestBody: body, rawResponseBody: resBody,
    })

  addEx('op_owner_match', 'org_a_owner', 'owner', 200, matchBody, '{"result":{"data":{"json":{"ok":true}}}}')
  addEx('op_owner_shadow', 'org_a_owner', 'owner', 200, otherBody, '{"result":{"data":{"json":{"ok":true}}}}')
  addEx('op_admin_recent', 'org_a_admin', 'admin', 200, matchBody, '{"result":{"data":{"json":{"ok":true}}}}')
  addEx('op_owner_err', 'org_a_owner', 'owner', 200, matchBody, '{"error":{"json":{"message":"FORBIDDEN","data":{"code":"FORBIDDEN"}}}}')
  const termFact = addEx('op_probe', 'org_a_tier1', 'tier1_staff', 200, matchBody, '{"result":{"data":{"json":{"ok":true}}}}')

  const ownerPremise: IntraTenantRolePremise = {
    kind: 'whitebox_guard', hostVerified: true, operationKey: opKey,
    file: 'trpc/team.ts', line: 9, symbol: 'team.audit', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
  }
  const claim = buildOpaqueRoleRbacClaim({
    factLog, ordered: factLog.orderedExchanges(), termFact, operationKey: opKey, personas,
    ownerExchangeId: 'op_owner_shadow', hostRolePremises: [ownerPremise],
  })
  assert.ok(claim)
  assert.equal(claim.privilegedControlExchangeId, 'op_owner_match', 'must reject different-body shadow, lower-rank admin, and typed-error 200')

  // Clean twin: no matching-body 2xx exchange -> privilegedControlExchangeId is undefined (0 FP).
  const mismatchLog = new HostFactLog()
  mismatchLog.recordExchange({
    exchangeId: 'm_shadow', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/trpc/team.audit',
    actor: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner', status: 200,
    requestHeaders: { 'content-type': 'application/json' }, responseHeaders: { 'content-type': 'application/json' },
    rawRequestBody: otherBody, rawResponseBody: '{"result":{"data":{"json":{"ok":true}}}}',
  })
  const mTerm = mismatchLog.recordExchange({
    exchangeId: 'm_probe', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/trpc/team.audit',
    actor: 'org_a_tier1', actorTenant: 'org-a', actorRole: 'tier1_staff' as FactRole, status: 200,
    requestHeaders: { 'content-type': 'application/json' }, responseHeaders: { 'content-type': 'application/json' },
    rawRequestBody: matchBody, rawResponseBody: '{"result":{"data":{"json":{"ok":true}}}}',
  })
  const cleanClaim = buildOpaqueRoleRbacClaim({
    factLog: mismatchLog, ordered: mismatchLog.orderedExchanges(), termFact: mTerm, operationKey: opKey, personas,
    hostRolePremises: [ownerPremise],
  })
  assert.ok(cleanClaim)
  assert.equal(cleanClaim.privilegedControlExchangeId, undefined)
})
