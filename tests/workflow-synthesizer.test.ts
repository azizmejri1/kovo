/**
 * Behavioral unit tests for the Stateful Multi-Actor Workflow Synthesizer and LeadMarket integration.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { LeadMarket } from '../src/server/engine/lead-market.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import {
  DEFAULT_MAX_WORKFLOW_PLANS,
  synthesizeWorkflowPlans,
  workflowPlanToLeadInput,
  type RoleRestrictionPremise,
} from '../src/server/engine/workflow-synthesizer.ts'

const ORIGIN = 'https://app.example.test'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org_a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org_a_member', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'org_b_owner', tenantId: 'org_b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]

const FOLDER_B_ID = 'fld_9001ab12cd34'
const PROJECT_B_ID = '11111111-2222-4333-8444-555555555552'
const WORKSPACE_B_ID = 'ws_5003ef45ab67'
const TEAM_B_ID = 'tm_3004cd78ef90'
const WORKSPACE_A_ID = '11111111-2222-4333-8444-555555555551'

function buildBaseLedger(): PersonaObjectLedger {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  assert.equal(ledger.record({
    resourceId: FOLDER_B_ID,
    entityKind: 'folder',
    ownerPersona: 'org_b_owner',
    tenant: 'org_b',
    role: 'owner',
    fieldName: 'folderId',
    mintSource: 'live_create',
    origin: ORIGIN,
    canaryMarker: 'cnry_folder_b_9001',
    sampleReadTemplate: 'GET /api/folders/:id',
    sampleMutateTemplate: 'POST /api/folders',
  }), true)
  assert.equal(ledger.record({
    resourceId: PROJECT_B_ID,
    entityKind: 'project',
    ownerPersona: 'org_b_owner',
    tenant: 'org_b',
    role: 'owner',
    fieldName: 'projectId',
    mintSource: 'live_create',
    origin: ORIGIN,
    canaryMarker: 'cnry_project_b_7002',
  }), true)
  assert.equal(ledger.record({
    resourceId: WORKSPACE_B_ID,
    entityKind: 'workspace',
    ownerPersona: 'org_b_owner',
    tenant: 'org_b',
    role: 'owner',
    fieldName: 'workspaceId',
    mintSource: 'browser',
    origin: ORIGIN,
    canaryMarker: 'cnry_ws_b_5003',
  }), true)
  assert.equal(ledger.record({
    resourceId: TEAM_B_ID,
    entityKind: 'team',
    ownerPersona: 'org_b_owner',
    tenant: 'org_b',
    role: 'owner',
    fieldName: 'teamId',
    mintSource: 'live_create',
    origin: ORIGIN,
    canaryMarker: 'cnry_team_b_3004',
  }), true)
  assert.equal(ledger.record({
    resourceId: WORKSPACE_A_ID,
    entityKind: 'workspace',
    ownerPersona: 'org_a_owner',
    tenant: 'org_a',
    role: 'owner',
    fieldName: 'workspaceId',
    mintSource: 'live_create',
    origin: ORIGIN,
    canaryMarker: 'cnry_ws_a_1001',
  }), true)
  return ledger
}

test('1: synthesizes cross-tenant secondary-FK attach chains across REST, GraphQL, tRPC, and Next-Action while ignoring secret/non-entity keys', () => {
  const catalog = new WireTemplateCatalog()
  // REST mutation with direct secondary FK + non-entity keys that must be ignored
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/documents',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ title: 'Draft', folderId: 'fld_a_111', requestId: 'req_1', sessionId: 'sess_1' }),
    responseStatus: 201,
    personaLabel: 'org_a_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'GET',
    path: `/api/folders/${FOLDER_B_ID}`,
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })
  // GraphQL mutation with nested ORM connect.id + matching query readback
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    requestHeaders: { 'content-type': 'application/json', 'apollo-require-preflight': 'true' },
    requestBody: JSON.stringify({
      operationName: 'attachProjectItem',
      query: 'mutation attachProjectItem($input: AttachInput!) { attachProjectItem(input: $input) { id } }',
      variables: { input: { project: { connect: { id: 'proj_a_111' } } } },
    }),
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({
      operationName: 'getProject',
      query: 'query getProject($id: ID!) { project(id: $id) { id name } }',
      variables: { id: 'proj_b_7002' },
    }),
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })
  // tRPC mutation with SuperJSON envelope referencing workspaceId
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/trpc/document.attachToWorkspace',
    requestHeaders: { 'content-type': 'application/json', 'x-trpc-source': 'react' },
    requestBody: JSON.stringify({ json: { workspaceId: 'ws_a_1001', label: 'note' } }),
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })
  // Next-Action positional Flight array referencing teamId
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/settings/members',
    requestHeaders: { 'content-type': 'text/plain', 'next-action': 'act_attach_team_01' },
    requestBody: JSON.stringify([{ teamId: 'tm_a_111', invite: true }]),
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })

  const plans = synthesizeWorkflowPlans({
    catalog,
    ledger: buildBaseLedger(),
    principals: PRINCIPALS,
  })
  const fkPlans = plans.filter(p => p.archetype === 'cross_tenant_secondary_fk')

  const restPlan = fkPlans.find(p => p.transport === 'rest' && p.operationKey === 'POST /api/documents')
  assert.ok(restPlan, 'must synthesize REST cross-tenant secondary-FK plan')
  assert.equal(restPlan.victimPersona, 'org_b_owner')
  assert.equal(restPlan.actorPersona, 'org_a_owner')
  assert.equal(restPlan.targetSlotPath, 'folderId')
  assert.equal(restPlan.targetResourceId, FOLDER_B_ID)
  assert.equal(restPlan.canaryMarker, 'cnry_folder_b_9001')
  assert.equal(restPlan.steps.length, 3)
  assert.equal(restPlan.steps[0]!.actorPersona, 'org_b_owner')
  assert.equal(restPlan.steps[1]!.actorPersona, 'org_a_owner')
  assert.equal(restPlan.steps[2]!.actorPersona, 'org_b_owner')
  assert.equal(restPlan.steps[2]!.kind, 'verify_readback')

  const gqlPlan = fkPlans.find(p => p.transport === 'graphql' && p.operationKey === 'POST /graphql#gql:mutation:attachProjectItem')
  assert.ok(gqlPlan, 'must synthesize GraphQL nested connect.id cross-tenant plan')
  assert.equal(gqlPlan.targetSlotPath, 'input.project.connect.id')
  assert.equal(gqlPlan.targetResourceId, PROJECT_B_ID)
  assert.equal(gqlPlan.steps[2]!.operationKey, 'POST /graphql#gql:query:getProject')
  assert.equal(gqlPlan.steps[2]!.transport, 'graphql')

  const trpcPlan = fkPlans.find(
    p => p.transport === 'trpc' && p.operationKey === 'POST /api/trpc/document.attachToWorkspace' && p.victimPersona === 'org_b_owner',
  )
  assert.ok(trpcPlan, 'must synthesize tRPC cross-tenant secondary-FK plan')
  assert.equal(trpcPlan.targetSlotPath, 'json.workspaceId')
  assert.equal(trpcPlan.targetResourceId, WORKSPACE_B_ID)

  const nextActionPlan = fkPlans.find(p => p.transport === 'next-action' && p.operationKey === 'POST /settings/members#next-action:act_attach_team_01')
  assert.ok(nextActionPlan, 'must synthesize Next-Action cross-tenant secondary-FK plan')
  assert.equal(nextActionPlan.targetSlotPath, '[0].teamId')
  assert.equal(nextActionPlan.targetResourceId, TEAM_B_ID)

  assert.ok(
    fkPlans.every(p => p.targetSlotPath !== 'requestId' && p.targetSlotPath !== 'sessionId'),
    'non-entity tracking IDs must never become secondary-FK plans',
  )
})

test('2: intra-tenant owner-vs-member chains require an explicit role-restriction premise (0 noise without premise)', () => {
  const catalog = new WireTemplateCatalog()
  catalog.record({
    origin: ORIGIN,
    method: 'PATCH',
    path: `/api/workspaces/${WORKSPACE_A_ID}/billing`,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ plan: 'enterprise' }),
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/notes',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ body: 'hello' }),
    responseStatus: 201,
    personaLabel: 'org_a_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({
      operationName: 'updateWorkspacePolicy',
      query: 'mutation updateWorkspacePolicy($strict: Boolean!) { updateWorkspacePolicy(strict: $strict) { id } }',
      variables: { strict: true },
    }),
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/trpc/workspace.promoteMember',
    requestHeaders: { 'content-type': 'application/json', 'x-trpc-source': 'react' },
    requestBody: JSON.stringify({ json: { role: 'admin' } }),
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })

  const ledger = buildBaseLedger()

  // Without explicit roleRestrictionPremises -> ZERO intra-tenant role plans!
  const withoutPremises = synthesizeWorkflowPlans({ catalog, ledger, principals: PRINCIPALS })
  assert.equal(
    withoutPremises.filter(p => p.archetype === 'intra_tenant_role_escalation').length,
    0,
    'must emit 0 intra-tenant role chains when no explicit role-restriction premise is supplied',
  )

  // With explicit premises covering REST, GraphQL, and tRPC (but NOT /api/notes)
  const premises: RoleRestrictionPremise[] = [
    {
      pathTemplate: '/api/workspaces/:id/billing',
      method: 'PATCH',
      allowedRoles: ['owner'],
      entityKind: 'workspace',
      sourceRef: 'src/routes/billing.ts:42',
    },
    {
      operationName: 'updateWorkspacePolicy',
      allowedRoles: ['owner', 'admin'],
      deniedRoles: ['member'],
      entityKind: 'workspace',
      sourceRef: 'src/resolvers/policy.ts:88',
    },
    {
      operationKey: 'POST /api/trpc/workspace.promoteMember',
      allowedRoles: ['owner'],
      sourceRef: 'packages/trpc/workspace.ts:119',
    },
    {
      // Premise that allows members -> must NOT synthesize member escalation!
      operationKey: 'POST /api/notes',
      allowedRoles: ['owner', 'member'],
    },
  ]

  const withPremises = synthesizeWorkflowPlans({
    catalog,
    ledger,
    principals: PRINCIPALS,
    roleRestrictionPremises: premises,
  })
  const rbacPlans = withPremises.filter(p => p.archetype === 'intra_tenant_role_escalation')
  assert.equal(rbacPlans.length, 3, `expected exactly 3 premise-gated RBAC chains, got ${rbacPlans.length}`)
  assert.ok(rbacPlans.every(p => p.victimPersona === 'org_a_owner' && p.actorPersona === 'org_a_member'))
  assert.ok(rbacPlans.every(p => p.vulnClass === 'bfla' && p.targetOracle === 'authz'))
  assert.ok(rbacPlans.every(p => p.steps[0]!.actorRole === 'owner' && p.steps[1]!.actorRole === 'member' && p.steps[2]!.actorRole === 'owner'))
  assert.ok(rbacPlans.some(p => p.transport === 'rest' && p.premiseRef === 'src/routes/billing.ts:42'))
  assert.ok(rbacPlans.some(p => p.transport === 'graphql' && p.operationKey === 'POST /graphql#gql:mutation:updateWorkspacePolicy'))
  assert.ok(rbacPlans.some(p => p.transport === 'trpc' && p.operationKey === 'POST /api/trpc/workspace.promoteMember'))
  assert.ok(!rbacPlans.some(p => p.operationKey === 'POST /api/notes'), 'operations permitting member role must not emit escalation chains')
})

test('3: synthesizes lifecycle state-transition / revocation replay chains across REST, GraphQL, and tRPC (with anon fallback)', () => {
  const catalog = new WireTemplateCatalog()
  // REST create -> delete -> readback
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/shares',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ title: 'Public link' }),
    responseStatus: 201,
    personaLabel: 'org_b_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'DELETE',
    path: '/api/shares/11111111-2222-4333-8444-555555555599',
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/shares/11111111-2222-4333-8444-555555555599',
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })
  // GraphQL publish -> revoke -> get
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({
      operationName: 'publishReport',
      query: 'mutation publishReport { publishReport { id } }',
    }),
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({
      operationName: 'revokeReport',
      query: 'mutation revokeReport($id: ID!) { revokeReport(id: $id) { ok } }',
      variables: { id: 'rep_b_202' },
    }),
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({
      operationName: 'getReport',
      query: 'query getReport($id: ID!) { report(id: $id) { id } }',
      variables: { id: 'rep_b_202' },
    }),
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })
  // tRPC issue -> revoke -> get
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/trpc/invite.create',
    requestHeaders: { 'content-type': 'application/json', 'x-trpc-source': 'react' },
    requestBody: JSON.stringify({ json: { email: 'user@example.test' } }),
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/trpc/invite.revoke',
    requestHeaders: { 'content-type': 'application/json', 'x-trpc-source': 'react' },
    requestBody: JSON.stringify({ json: { id: 'inv_b_303' } }),
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/trpc/invite.get',
    requestHeaders: { 'x-trpc-source': 'react' },
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })

  const plans = synthesizeWorkflowPlans({ catalog, ledger: [], principals: PRINCIPALS })
  const lifePlans = plans.filter(p => p.archetype === 'lifecycle_revocation_replay')
  assert.equal(lifePlans.length, 3, `expected 3 lifecycle revocation plans across REST/GraphQL/tRPC, got ${lifePlans.length}`)

  const restLife = lifePlans.find(p => p.transport === 'rest')!
  assert.equal(restLife.steps[0]!.operationKey, 'POST /api/shares')
  assert.equal(restLife.steps[1]!.kind, 'transition')
  assert.equal(restLife.steps[1]!.operationKey, 'DELETE /api/shares/:id')
  assert.equal(restLife.steps[2]!.kind, 'verify_revocation')
  assert.equal(restLife.steps[2]!.operationKey, 'GET /api/shares/:id')
  assert.equal(restLife.steps[2]!.actorPersona, 'org_a_owner')

  const gqlLife = lifePlans.find(p => p.transport === 'graphql')!
  assert.equal(gqlLife.steps[0]!.operationKey, 'POST /graphql#gql:mutation:publishReport')
  assert.equal(gqlLife.steps[1]!.operationKey, 'POST /graphql#gql:mutation:revokeReport')
  assert.equal(gqlLife.steps[2]!.operationKey, 'POST /graphql#gql:query:getReport')

  const trpcLife = lifePlans.find(p => p.transport === 'trpc')!
  assert.equal(trpcLife.steps[0]!.operationKey, 'POST /api/trpc/invite.create')
  assert.equal(trpcLife.steps[1]!.operationKey, 'POST /api/trpc/invite.revoke')
  assert.equal(trpcLife.steps[2]!.operationKey, 'GET /api/trpc/invite.get')

  // Single-tenant + anon principal falls back to anon replay verification
  const singleTenantPlans = synthesizeWorkflowPlans({
    catalog,
    ledger: [],
    principals: [PRINCIPALS[2]!, PRINCIPALS[3]!],
  })
  const anonReplay = singleTenantPlans.find(p => p.archetype === 'lifecycle_revocation_replay' && p.transport === 'rest')
  assert.ok(anonReplay)
  assert.equal(anonReplay.actorPersona, 'anon')
  assert.equal(anonReplay.steps[2]!.actorPersona, 'anon')
})

test('4: deterministic planId deduplication, order invariance, maxPlans cap enforcement, and origin filtering', () => {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  // Seed multiple victim IDs of the same entityKind (one with canary) to verify dedup prefers canary
  ledger.record({
    resourceId: 'fld_b_plain',
    entityKind: 'folder',
    ownerPersona: 'org_b_owner',
    tenant: 'org_b',
    role: 'owner',
    fieldName: 'folderId',
    mintSource: 'browser',
    origin: ORIGIN,
  })
  ledger.record({
    resourceId: 'fld_b_canary',
    entityKind: 'folder',
    ownerPersona: 'org_b_owner',
    tenant: 'org_b',
    role: 'owner',
    fieldName: 'folderId',
    mintSource: 'live_create',
    origin: ORIGIN,
    canaryMarker: 'cnry_preferred_128bit',
  })

  const exemplars = Array.from({ length: 55 }, (_, i) => ({
    origin: i < 50 ? ORIGIN : 'https://other.example.test',
    method: 'POST',
    path: `/api/batch/op${i}`,
    pathTemplate: `/api/batch/op${i}`,
    protocolHeaders: { contentType: 'application/json' },
    redactedBodySkeleton: { kind: 'json' as const, jsonShape: { folderId: 'fld_a_1' } },
    responseStatus: 200,
    extractedEntityIds: [],
    personaLabel: 'org_a_owner',
  }))

  const forward = synthesizeWorkflowPlans({ catalog: exemplars, ledger, principals: PRINCIPALS, allowedOrigins: [ORIGIN] })
  const reversed = synthesizeWorkflowPlans({ catalog: [...exemplars].reverse(), ledger, principals: PRINCIPALS, allowedOrigins: [ORIGIN] })

  assert.equal(DEFAULT_MAX_WORKFLOW_PLANS, 40)
  assert.equal(forward.length, 40, 'default maxPlans must cap output at 40')
  assert.deepEqual(
    forward.map(p => p.planId),
    reversed.map(p => p.planId),
    'planId generation and ranking order must be 100% deterministic across input permutations',
  )
  assert.ok(forward.every(p => p.origin === ORIGIN), 'allowedOrigins must filter out other origins')
  assert.ok(forward.every(p => p.targetResourceId === 'fld_b_canary'), 'deduplication must prefer canary-marked victim resources')

  const tightCap = synthesizeWorkflowPlans({ catalog: exemplars, ledger, principals: PRINCIPALS, allowedOrigins: [ORIGIN], maxPlans: 5 })
  assert.equal(tightCap.length, 5)
  assert.deepEqual(tightCap.map(p => p.planId), forward.slice(0, 5).map(p => p.planId))
})

test('5: LeadMarket.ingestWorkflowPlans and seedWorkflowPlans rank stateful workflow leads and deduplicate cleanly', () => {
  const catalog = new WireTemplateCatalog()
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/documents',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ folderId: 'fld_a_1' }),
    responseStatus: 201,
    personaLabel: 'org_a_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'PATCH',
    path: `/api/workspaces/${WORKSPACE_A_ID}/roles`,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ role: 'owner' }),
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/shares',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ name: 'link' }),
    responseStatus: 201,
    personaLabel: 'org_b_owner',
  })
  catalog.record({
    origin: ORIGIN,
    method: 'DELETE',
    path: '/api/shares/11111111-2222-4333-8444-555555555598',
    responseStatus: 200,
    personaLabel: 'org_b_owner',
  })

  const ledger = buildBaseLedger()
  const premises: RoleRestrictionPremise[] = [
    { pathTemplate: '/api/workspaces/:id/roles', method: 'PATCH', allowedRoles: ['owner'], sourceRef: 'src/roles.ts:15' },
  ]

  const market = new LeadMarket()
  // Seed a lower-priority generic lead first to verify workflow plans outrank it
  market.enqueue({
    id: 'generic_low_lead',
    operationKey: 'GET /api/public/info',
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/public/info',
    vulnClass: 'open_redirect',
    targetOracle: 'redirect',
    expectedCostUsd: 0.25,
    evidenceStrength: 0.35,
  })

  const plans = synthesizeWorkflowPlans({ catalog, ledger, principals: PRINCIPALS, roleRestrictionPremises: premises })
  assert.equal(plans.length, 3)

  // Verify direct conversion helper
  const converted = workflowPlanToLeadInput(plans[0]!)
  assert.equal(converted.specialistId, 'workflow_synthesizer')
  assert.equal(converted.id, plans[0]!.planId)

  const ingest1 = market.ingestWorkflowPlans(plans)
  assert.equal(ingest1.ingested, 3)
  assert.equal(ingest1.deduplicated, 0)
  assert.equal(ingest1.rejected, 0)

  // Re-ingesting identical plans deduplicates cleanly
  const ingest2 = market.ingestWorkflowPlans(plans)
  assert.equal(ingest2.ingested, 0)
  assert.equal(ingest2.deduplicated, 3)

  // Top popped leads must be our high-value stateful workflow leads ahead of generic_low_lead
  const first = market.popNext()!
  const second = market.popNext()!
  const third = market.popNext()!
  const fourth = market.popNext()!
  assert.equal(first.specialistId, 'workflow_synthesizer')
  assert.equal(second.specialistId, 'workflow_synthesizer')
  assert.equal(third.specialistId, 'workflow_synthesizer')
  assert.equal(fourth.id, 'generic_low_lead')
  assert.ok(first.priorityScore >= second.priorityScore && second.priorityScore >= third.priorityScore)

  // Focused asset materialization preserves operationKey and invariant kind
  const routes: GridRoute[] = [
    { routeKey: `${ORIGIN} POST /api/documents`, origin: ORIGIN, method: 'POST', pathTemplate: '/api/documents', authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]
  const fkLead = [first, second, third].find(l => l.vulnClass === 'secondary_fk_bola')!
  const asset = market.toFocusedAsset(fkLead, routes, [...PRINCIPALS])
  assert.equal(asset.invariants[0]!.kind, 'tenant_isolation')
  assert.equal(asset.codeAuditHypotheses?.[0]?.routeOrAction, 'POST /api/documents')

  // seedWorkflowPlans convenience wrapper on a fresh market
  const freshMarket = new LeadMarket()
  const seeded = freshMarket.seedWorkflowPlans({ catalog, ledger, principals: PRINCIPALS, roleRestrictionPremises: premises })
  assert.equal(seeded.synthesized, 3)
  assert.equal(seeded.ingested, 3)
  assert.equal(freshMarket.size(), 3)
})
