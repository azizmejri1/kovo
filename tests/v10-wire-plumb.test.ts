/**
 * V10-P1 Wire Plumbing unit & integration tests:
 *   1. `toBrokerRequest`: auto `csrfBind` + same-origin `Origin`/`Referer` on cookie-auth mutations,
 *      omitted cleanly when `csrfMode: 'omit'`.
 *   2. `executeV9BrokerWebSocket`: wires `broker.executeWebSocket` (or `probeWebsocket`) with persona admission.
 *   3. `PersonaObjectLedger` & `extractCreatedResourceIds`: deep extraction across GraphQL, batched tRPC SuperJSON,
 *      REST, and `listResourceSamples` hydration + cross-org & intra-tenant (`org-a:member` vs `org-a:owner`) lookup.
 *   4. `WireTemplateCatalog`: strict secret redaction while preserving GraphQL, `Next-Action`, `x-trpc-source`, CSRF presence.
 *   5. `vulnClassForInvariant('input_execution_safety')`: preserves `'injection'` (never `'broken_access_control'`).
 *   6. `renderPersonaWorldState` & `maybeRunV9Option7Engine`: threads bounded world state into system prompts.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { BrokerHttpRequest, BrokerWebsocketRequest, BrokerWebsocketResult, Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResourceSampleRow } from '../src/server/resource-harvest.ts'
import type { Run } from '../src/server/store.ts'
import type { CrownJewelAsset, SecurityInvariant } from '../src/server/engine/asset-triage.ts'
import type { CompiledReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import {
  executeV9BrokerWebSocket,
  extractDeepEntityIds,
  hydratePersonaLedgerFromStorage,
  maybeRunV9Option7Engine,
  PersonaObjectLedger,
  renderPersonaWorldState,
  toBrokerRequest,
  vulnClassForInvariant,
  WireTemplateCatalog,
  type V9EngineHttpRequest,
  type V9WebSocketCapableBroker,
} from '../src/server/engine/index.ts'
import { extractCreatedResourceIds } from '../src/server/engine/option7-helpers.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'

const ORIGIN = 'https://app.example.test'

function makePersona(handle: string, authKind: ResolvedPersona['authKind'], originAllowlist = [ORIGIN]): ResolvedPersona {
  return {
    id: `p-${handle}`,
    handle,
    roleLabel: handle.includes(':') ? handle.split(':')[1]! : 'member',
    tenantRef: handle.includes(':') ? handle.split(':')[0]! : 'org-a',
    privilege: handle.endsWith('owner') ? 'owner' : 'member',
    originAllowlist,
    authKind,
    headerName: authKind === 'cookie' ? 'Cookie' : null,
    secret: authKind === 'cookie' ? 'sid=opaque_session_val_123456' : 'tok_opaque_bearer_123456',
    canaryMarkers: [],
  }
}

function makeGrant(personas: readonly ResolvedPersona[]): Grant {
  return {
    tier: 3,
    tenantId: 'test-tenant',
    maxRpsPerOrigin: 20,
    allowLocalLab: true,
    personas: new Map(personas.map(p => [p.handle, p])),
    secrets: [],
    canRead: () => true,
    isStateChangeApproved: () => true,
    audit: () => undefined,
  } as unknown as Grant
}

function makeEgressCtx(personas: readonly ResolvedPersona[]) {
  return {
    run: { id: 'run-v10-1', scopeRevision: 1 } as unknown as Run,
    assignmentId: 'asgn-v10-1',
    grant: makeGrant(personas),
    secrets: [],
  }
}

function makeDraft(impactTier: CompiledReplayDraft['terminal']['impactTier'] = 'resource_mutation'): CompiledReplayDraft {
  return {
    draftId: 'draft-1',
    terminal: {
      exchangeId: 'ex-1',
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/templates/render',
      status: 200,
      impactTier,
      resourceFamily: 'templates',
      readbacks: {},
    },
    control: {
      source: 'synthesized',
      request: { origin: ORIGIN, method: 'POST', path: '/api/v1/templates/render', personaId: 'org-a:member' },
    },
    hops: [{
      hopId: 'hop-1',
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/templates/render',
      status: 200,
      personaId: 'org-a:member',
      consumedCapabilities: [],
      mintedCapabilities: [],
      derivations: [],
    }],
    causalEdges: [],
    replaySpec: {} as CompiledReplayDraft['replaySpec'],
    diagnostics: { cycleBreaks: [], depthTruncations: [], prunedExchangeCount: 0, redactedSecretCount: 0 },
  } as unknown as CompiledReplayDraft
}

describe('V10-P1 toBrokerRequest auto-CSRF & Origin/Referer plumbing', () => {
  const cookieOwner = makePersona('org-a:owner', 'cookie')
  const loginMember = makePersona('org-a:member', 'login')
  const bearerBot = makePersona('org-b:owner', 'bearer')
  const ctx = makeEgressCtx([cookieOwner, loginMember, bearerBot])

  it('attaches csrfBind and default same-origin Origin/Referer on cookie-authenticated mutations', () => {
    const req: V9EngineHttpRequest = {
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/surveys',
      headers: { 'Content-Type': 'application/json' },
      body: '{"name":"NPS"}',
      principalId: 'org-a:owner',
    }
    const { brokerReq, usePersona } = toBrokerRequest(ctx, req, () => undefined)
    assert.equal(usePersona, true)
    assert.equal(brokerReq.csrfBind, true)
    assert.equal(brokerReq.headers?.Origin, ORIGIN)
    assert.equal(brokerReq.headers?.Referer, `${ORIGIN}/`)
    assert.equal(brokerReq.persona, 'org-a:owner')
  })

  it('also enables csrfBind on login-adapter cookie sessions', () => {
    const { brokerReq } = toBrokerRequest(ctx, {
      origin: ORIGIN,
      method: 'PATCH',
      path: '/api/v1/surveys/srv_1',
      headers: {},
      principalId: 'org-a:member',
    }, () => undefined)
    assert.equal(brokerReq.csrfBind, true)
    assert.equal(brokerReq.headers?.Origin, ORIGIN)
    assert.equal(brokerReq.headers?.Referer, `${ORIGIN}/`)
  })

  it('omits csrfBind and default Origin/Referer when csrfMode is omit (for CSRF verification)', () => {
    const { brokerReq } = toBrokerRequest(ctx, {
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/surveys',
      headers: { 'Content-Type': 'application/json' },
      body: '{"name":"CrossOriginCheck"}',
      principalId: 'org-a:owner',
      csrfMode: 'omit',
    }, () => undefined)
    assert.equal(brokerReq.csrfBind, undefined)
    assert.equal(brokerReq.headers?.Origin, undefined)
    assert.equal(brokerReq.headers?.Referer, undefined)
  })

  it('preserves caller-supplied Origin and Referer overrides (both auto and omit modes)', () => {
    const { brokerReq } = toBrokerRequest(ctx, {
      origin: ORIGIN,
      method: 'DELETE',
      path: '/api/v1/surveys/srv_1',
      headers: { origin: 'https://cross-origin.example', referer: 'https://cross-origin.example/form' },
      principalId: 'org-a:owner',
      csrfMode: 'omit',
    }, () => undefined)
    assert.equal(brokerReq.csrfBind, undefined)
    assert.equal(brokerReq.headers?.origin, 'https://cross-origin.example')
    assert.equal(brokerReq.headers?.referer, 'https://cross-origin.example/form')
    assert.equal(brokerReq.headers?.Origin, undefined)
  })

  it('does not enable csrfBind on GET reads or bearer-only mutations', () => {
    const getRes = toBrokerRequest(ctx, {
      origin: ORIGIN,
      method: 'GET',
      path: '/api/v1/surveys',
      headers: {},
      principalId: 'org-a:owner',
    }, () => undefined)
    assert.equal(getRes.brokerReq.csrfBind, undefined)
    assert.equal(getRes.brokerReq.headers?.Origin, undefined)

    const bearerMut = toBrokerRequest(ctx, {
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/surveys',
      headers: {},
      principalId: 'org-b:owner',
    }, () => undefined)
    assert.equal(bearerMut.brokerReq.csrfBind, undefined)
    assert.equal(bearerMut.brokerReq.headers?.Origin, ORIGIN)
    assert.equal(bearerMut.brokerReq.headers?.Referer, `${ORIGIN}/`)
  })
})

describe('V10-P1 executeV9BrokerWebSocket adapter helper', () => {
  it('wires broker.executeWebSocket when present and falls back to probeWebsocket', async () => {
    const cookieOwner = makePersona('org-a:owner', 'cookie')
    const grant = makeGrant([cookieOwner])
    const seen: BrokerWebsocketRequest[] = []
    const okResult: BrokerWebsocketResult = {
      origin: ORIGIN, pathAndQuery: '/ws/events?room=1', personaHandle: 'org-a:owner', originHeader: ORIGIN,
      connected: true, upgradeStatus: 101, upgradeHeaders: {}, subprotocol: 'graphql-transport-ws',
      sentFrames: 1, receivedFrames: 1, totalBytes: 24, frames: [], closeCode: 1000, closeReason: null, error: null, durationMs: 12,
    }
    const execBroker: V9WebSocketCapableBroker = {
      async executeWebSocket(req) { seen.push(req); return okResult },
    }
    const res1 = await executeV9BrokerWebSocket(execBroker, grant, AbortSignal.timeout(5_000), [], {
      origin: ORIGIN,
      path: '/ws/events',
      query: { room: '1' },
      headers: { Cookie: 'should-be-stripped=1', 'X-Client': 'qa' },
      principalId: 'org-a:owner',
      subprotocols: ['graphql-transport-ws'],
      sendMessages: ['{"type":"connection_init"}'],
    })
    assert.equal(res1.connected, true)
    assert.equal(seen.length, 1)
    assert.equal(seen[0]!.persona, 'org-a:owner')
    assert.equal(seen[0]!.originHeader, ORIGIN)
    assert.equal(seen[0]!.pathAndQuery, '/ws/events?room=1')
    assert.equal(seen[0]!.headers?.Cookie, undefined)
    assert.equal(seen[0]!.headers?.['X-Client'], 'qa')

    const probeBroker: V9WebSocketCapableBroker = {
      async probeWebsocket(req) { seen.push(req); return okResult },
    }
    const res2 = await executeV9BrokerWebSocket(probeBroker, grant, AbortSignal.timeout(5_000), [], {
      origin: ORIGIN,
      path: '/ws/live',
    })
    assert.equal(res2.upgradeStatus, 101)
    assert.equal(seen.length, 2)
    assert.equal(seen[1]!.persona, undefined)
  })
})

describe('V10-P1 PersonaObjectLedger deep extraction, hydration & 3-persona queries', () => {
  it('extracts entity IDs from deep GraphQL, batched tRPC SuperJSON, and REST payloads without depth-4 blindspot', () => {
    const graphqlPayload = {
      data: {
        createCompany: {
          id: 'cmp_884210',
          workspace: { id: 'ws_119044', environment: { id: 'env_773109' } },
          organizationId: 'org_900112',
        },
      },
    }
    const gqlIds = extractDeepEntityIds(graphqlPayload, { path: '/graphql' })
    assert.ok(gqlIds.some(e => e.resourceId === 'cmp_884210' && e.entityKind === 'company' && e.fieldName === 'id'))
    assert.ok(gqlIds.some(e => e.resourceId === 'ws_119044' && e.entityKind === 'workspace'))
    assert.ok(gqlIds.some(e => e.resourceId === 'env_773109' && e.entityKind === 'environment'))
    assert.ok(gqlIds.some(e => e.resourceId === 'org_900112' && e.fieldName === 'organizationId' && e.isSecondaryFk))

    const trpcBatchedSuperJson = [
      {
        result: {
          data: {
            json: {
              id: 'srv_550199',
              environmentId: 'env_990211',
              segmentId: 'seg_330488',
              surveyId: 'srv_550199',
              teamId: 'tm_771234',
              nested: { workspaceId: 'ws_445566' },
            },
          },
        },
      },
    ]
    const trpcIds = extractDeepEntityIds(trpcBatchedSuperJson, { path: '/api/trpc/survey.create' })
    assert.ok(trpcIds.some(e => e.resourceId === 'srv_550199' && e.fieldName === 'id'))
    assert.ok(trpcIds.some(e => e.resourceId === 'env_990211' && e.fieldName === 'environmentId' && e.isSecondaryFk))
    assert.ok(trpcIds.some(e => e.resourceId === 'seg_330488' && e.fieldName === 'segmentId' && e.isSecondaryFk))
    assert.ok(trpcIds.some(e => e.resourceId === 'tm_771234' && e.fieldName === 'teamId' && e.isSecondaryFk))
    assert.ok(trpcIds.some(e => e.resourceId === 'ws_445566' && e.fieldName === 'workspaceId' && e.isSecondaryFk))

    // Also prove option7-helpers.ts extractCreatedResourceIds clears the legacy depth-4 blindspot.
    const downstream = new Set(['srv_550199', 'env_990211', 'ws_445566'])
    const createdCands = extractCreatedResourceIds(trpcBatchedSuperJson, downstream)
    assert.ok(createdCands.some(c => c.value === 'srv_550199'), 'extractCreatedResourceIds finds depth-5 tRPC SuperJSON id')
    assert.ok(createdCands.some(c => c.value === 'ws_445566'), 'extractCreatedResourceIds finds depth-6 nested workspaceId')
  })

  it('hydrates from listResourceSamples and supports cross-org + intra-tenant (org-a:member vs org-a:owner) queries', () => {
    const principals: GridPrincipal[] = [
      { id: 'org-a:owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
      { id: 'org-a:member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
      { id: 'org-b:owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
      { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    ]
    const ledger = new PersonaObjectLedger({ principals })

    const harvested: ResourceSampleRow[] = [
      {
        id: 'rs-1', runId: 'run-1', ownerPersona: 'org-a:owner', resourceKey: 'json:documentId',
        collectionPath: '/api/v1/documents', resourceId: 'doc_a_owner_01', origin: ORIGIN,
        endpoint: '/api/v1/documents/doc_a_owner_01', method: 'GET', mediaType: 'application/json',
        authenticated: true, createdAt: 1000, updatedAt: 1000,
      },
      {
        id: 'rs-2', runId: 'run-1', ownerPersona: 'org-a:member', resourceKey: 'json:documentId',
        collectionPath: '/api/v1/documents', resourceId: 'doc_a_member_02', origin: ORIGIN,
        endpoint: '/api/v1/documents/doc_a_member_02', method: 'GET', mediaType: 'application/json',
        authenticated: true, createdAt: 1001, updatedAt: 1001,
      },
    ]
    const hydratedCount = hydratePersonaLedgerFromStorage(ledger, { listResourceSamples: () => harvested }, 'run-1')
    assert.equal(hydratedCount, 2)

    ledger.ingestLiveResponse({
      origin: ORIGIN,
      method: 'POST',
      path: '/graphql',
      status: 200,
      ownerPersona: 'org-a:owner',
      responseJson: { data: { createCompany: { id: 'cmp_org_a_99', environmentId: 'env_org_a_77', apiKey: 'sk_live_never_store_this_999999' } } },
    })
    ledger.ingestLiveResponse({
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/companies',
      status: 201,
      ownerPersona: 'org-b:owner',
      responseJson: { id: 'cmp_org_b_55', environmentId: 'env_org_b_66' },
    })

    // Never stores secret values!
    assert.equal(ledger.list().some(e => e.resourceId.includes('sk_live_')), false)

    // Cross-org query: org-b:owner excludes itself and finds org-a's companies & documents.
    const crossOrgCompanies = ledger.query({ excludePersona: 'org-b:owner', entityKind: 'company' })
    assert.deepEqual(crossOrgCompanies.map(e => e.resourceId), ['cmp_org_a_99'])
    assert.equal(crossOrgCompanies[0]!.tenant, 'org-a')
    assert.equal(crossOrgCompanies[0]!.mintSource, 'live_create')

    // Intra-tenant role query: org-a:member finds org-a:owner's resources (same tenant, different role; excludes org-a:member & org-b:owner).
    const intraTenantTargets = ledger.query({ sameTenantDifferentRole: 'org-a:member' })
    assert.ok(intraTenantTargets.length >= 2)
    assert.ok(intraTenantTargets.every(e => e.tenant === 'org-a' && e.ownerPersona === 'org-a:owner'))
    assert.ok(intraTenantTargets.some(e => e.resourceId === 'doc_a_owner_01' && e.mintSource === 'resource_harvest'))
    assert.ok(intraTenantTargets.some(e => e.resourceId === 'env_org_a_77' && e.fieldName === 'environmentId'))
    assert.equal(intraTenantTargets.some(e => e.ownerPersona === 'org-b:owner'), false)
    assert.equal(intraTenantTargets.some(e => e.ownerPersona === 'org-a:member'), false)
  })
})

describe('V10-P1 WireTemplateCatalog redaction & protocol fidelity', () => {
  it('redacts cookies, Authorization, CSRF values, and secrets while preserving GraphQL, Next-Action, and x-trpc-source', () => {
    const catalog = new WireTemplateCatalog()
    const rawCookie = 'sid=raw_session_cookie_secret_987654'
    const rawBearer = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEifQ.sig_secret_part_123456'
    const rawCsrf = 'csrf_live_secret_value_abcdef1234'
    const rawApiKey = 'sk_live_secret_key_999988887777'
    const namedSecrets = [{ value: 'custom-vault-secret-42', placeholder: '[secret:vault]' }]

    // 1) GraphQL POST with Apollo preflight + sensitive headers + secret variable
    const gql = catalog.record({
      origin: ORIGIN,
      method: 'POST',
      path: `/graphql?api_key=${rawApiKey}`,
      requestHeaders: {
        Cookie: rawCookie,
        Authorization: `Bearer ${rawBearer}`,
        'X-API-Key': rawApiKey,
        'X-CSRF-Token': rawCsrf,
        'apollo-require-preflight': 'true',
        'content-type': 'application/json; charset=utf-8',
      },
      requestBody: JSON.stringify({
        operationName: 'CreateCompany',
        query: 'mutation CreateCompany($input: CompanyInput!) { createCompany(input: $input) { id } }',
        variables: { input: { name: 'Acme', password: 'super-secret-password-1', note: 'custom-vault-secret-42' } },
      }),
      responseStatus: 200,
      responseBody: JSON.stringify({ data: { createCompany: { id: 'cmp_424242', workspaceId: 'ws_989898' } } }),
      personaLabel: 'org-a:owner',
      secrets: namedSecrets,
    })
    assert.ok(gql)
    assert.equal(gql.protocolHeaders.apolloRequirePreflight, 'true')
    assert.equal(gql.protocolHeaders.contentType, 'application/json')
    assert.equal(gql.protocolHeaders.hasCsrfToken, true)
    assert.equal(gql.protocolHeaders.csrfHeaderName, 'x-csrf-token')
    assert.equal(gql.redactedBodySkeleton?.kind, 'graphql')
    assert.equal(gql.redactedBodySkeleton?.graphqlOperationName, 'CreateCompany')
    assert.ok(gql.redactedBodySkeleton?.graphqlQuery?.includes('mutation CreateCompany'))
    assert.equal((gql.redactedBodySkeleton?.variablesShape?.input as Record<string, unknown>)?.password, '[redacted]')
    assert.ok(gql.extractedEntityIds.some(e => e.resourceId === 'cmp_424242'))

    // 2) Next.js Server Action
    const nextActionHex = 'a1b2c3d4e5f60718293a4b5c6d7e8f9011223344'
    const nextEx = catalog.record({
      origin: ORIGIN,
      method: 'POST',
      path: '/settings/billing',
      requestHeaders: {
        'Next-Action': nextActionHex,
        'Content-Type': 'text/plain;charset=UTF-8',
        Cookie: rawCookie,
      },
      requestBody: JSON.stringify([{ organizationId: 'org_123456', apiKey: rawApiKey }]),
      responseStatus: 200,
      personaLabel: 'org-a:owner',
      secrets: namedSecrets,
    })
    assert.ok(nextEx)
    assert.equal(nextEx.protocolHeaders.nextAction, nextActionHex)
    assert.equal(nextEx.redactedBodySkeleton?.kind, 'next_action')

    // 3) tRPC SuperJSON call
    const trpcEx = catalog.record({
      origin: ORIGIN,
      method: 'POST',
      path: '/api/trpc/survey.create?batch=1',
      requestHeaders: {
        'x-trpc-source': 'nextjs-react',
        'content-type': 'application/json',
        Authorization: `Bearer ${rawBearer}`,
      },
      requestBody: JSON.stringify({ '0': { json: { environmentId: 'env_101', title: 'Q4', secretToken: rawBearer } } }),
      responseStatus: 200,
      responseBody: JSON.stringify([{ result: { data: { json: { id: 'srv_8080' } } } }]),
      personaLabel: 'org-a:member',
      secrets: namedSecrets,
    })
    assert.ok(trpcEx)
    assert.equal(trpcEx.protocolHeaders.xTrpcSource, 'nextjs-react')
    assert.equal(trpcEx.redactedBodySkeleton?.kind, 'trpc')
    assert.ok(trpcEx.extractedEntityIds.some(e => e.resourceId === 'srv_8080'))

    // Zero raw secrets anywhere in the entire serialized catalog snapshot!
    const serialized = JSON.stringify(catalog.snapshot())
    for (const secret of [rawCookie, rawBearer, rawCsrf, rawApiKey, 'super-secret-password-1', 'custom-vault-secret-42']) {
      assert.equal(serialized.includes(secret), false, `catalog leaked secret substring: ${secret.slice(0, 12)}`)
    }
  })
})

describe('V10-P1 vulnClassForInvariant & Persona World State prompt view', () => {
  it('maps input_execution_safety to injection instead of broken_access_control', () => {
    const inv: SecurityInvariant = {
      id: 'inv-exec-1',
      kind: 'input_execution_safety',
      targetRouteKeys: [`${ORIGIN} POST /api/v1/templates/render`],
      requiredEvidence: ['executable_or_duplicate_payload_accepted'],
      priority: 50,
    }
    const clsStandard = vulnClassForInvariant(inv, makeDraft('resource_mutation'), false)
    const clsPriv = vulnClassForInvariant(inv, makeDraft('privileged_state_mutation'), false)
    assert.notEqual(clsStandard, 'broken_access_control')
    assert.notEqual(clsPriv, 'broken_access_control')
    assert.equal(clsStandard, 'injection')
    assert.equal(clsPriv, 'injection')
  })

  it('renders a compact bounded Persona World State block in prompt-views and threads it through maybeRunV9Option7Engine', async () => {
    const ledger = new PersonaObjectLedger()
    ledger.record({
      resourceId: 'env_org_a_100',
      entityKind: 'environment',
      ownerPersona: 'org-a:owner',
      tenant: 'org-a',
      role: 'owner',
      fieldName: 'environmentId',
      mintSource: 'resource_harvest',
      origin: ORIGIN,
    })
    const catalog = new WireTemplateCatalog()
    catalog.record({
      origin: ORIGIN,
      method: 'POST',
      path: '/api/trpc/survey.create',
      requestHeaders: { 'x-trpc-source': 'nextjs-react', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ json: { environmentId: 'env_org_a_100' } }),
      responseStatus: 200,
      responseBody: JSON.stringify({ result: { data: { json: { id: 'srv_200' } } } }),
      personaLabel: 'org-a:owner',
    })

    const block = renderPersonaWorldState({ personaLedger: ledger, wireCatalog: catalog, allowedOrigins: [ORIGIN], maxChars: 900 })
    assert.ok(block.includes('## Persona World State'))
    assert.ok(block.includes('org-a:owner'))
    assert.ok(block.includes('env_org_a_100'))
    assert.ok(block.includes('x-trpc-source:nextjs-react'))
    assert.ok(block.length <= 900)

    const asset: CrownJewelAsset = {
      assetId: 'asset_surveys', category: 'domain_surveys', title: 'Surveys', origins: [ORIGIN],
      routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 80,
    }
    const prompt = renderAssetOwnerSystemPrompt({
      asset, principals: [], allowedOrigins: [ORIGIN], personaLedger: ledger, wireCatalog: catalog,
    })
    assert.ok(prompt.includes('## Persona World State'))
    assert.ok(prompt.includes('env_org_a_100'))

    // Verify maybeRunV9Option7Engine hydrates listResourceSamples and threads Persona World State into system prompt.
    let seenSystemPrompt = ''
    const ok = await maybeRunV9Option7Engine({
      storage: {
        event: () => undefined,
        listEndpoints: () => [{ origin: ORIGIN, method: 'GET', pathTemplate: '/api/v1/surveys' }],
        run: () => ({ id: 'run-ws-1', approvedPersonaIds: ['org-a:owner', 'org-b:owner'] }),
        listResourceSamples: () => [{
          id: 's1', runId: 'run-ws-1', ownerPersona: 'org-a:owner', resourceKey: 'json:surveyId',
          collectionPath: '/api/v1/surveys', resourceId: 'srv_harvested_77', origin: ORIGIN,
          endpoint: '/api/v1/surveys/srv_harvested_77', method: 'GET', mediaType: 'application/json',
          authenticated: true, createdAt: 1, updatedAt: 1,
        }],
      },
      allowedOrigins: [ORIGIN],
      v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '{}' }),
      v9Verifier: async () => ({ verified: false, reason: 'none' }),
      v9TurnDriver: async req => {
        seenSystemPrompt = req.messages[0]?.content ?? ''
        return [{ tool: 'complete', summary: 'done' }]
      },
    }, { id: 'run-ws-1' })
    assert.equal(ok, true)
    assert.ok(seenSystemPrompt.includes('## Persona World State'))
    assert.ok(seenSystemPrompt.includes('srv_harvested_77'))
  })
})
