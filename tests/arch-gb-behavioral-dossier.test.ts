/**
 * Fast hermetic regression tests for Stream F (`agents/arch-gb-behavioral-dossier`):
 * Stage-1 Active Behavioral Recon Dossier for Grey-Box (`!sourceMounted && capabilityTier > 0 && !noLlm`).
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  BEHAV_DOSSIER_PROMPT_MAX_BYTES,
  collectGreyBoxBehavioralDossier,
  compactBehavioralDossierForPrompt,
  summarizeBehavioralDossierForWorldGraph,
  type BehavioralDossierPersonaInput,
  type GreyBoxBehavioralDossier,
} from '../src/server/discovery/providers/greybox-behavioral-dossier.ts'
import {
  collectWorldGraphFromStore,
  serializeWorldGraph,
} from '../src/server/discovery/graph/world-graph.ts'
import {
  buildGreyBoxThreatModelContext,
  collectAndPersistGreyBoxBehavioralDossier,
} from '../src/server/orchestration/planner/greybox-multihop.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN_API = 'https://api.service.example.invalid'
const ORIGIN_WORKER = 'https://worker.service.example.invalid'
const ORIGIN_AUTH = 'https://auth.service.example.invalid'

function mkExchange(req: BrokerHttpRequest, overrides: Partial<BrokerExchangeResult> = {}): BrokerExchangeResult {
  const body = overrides.body ?? '{}'
  const respHeaders = overrides.respHeaders ?? { 'content-type': 'application/json' }
  const status = overrides.status ?? 200
  return {
    origin: req.origin,
    finalOrigin: req.origin,
    redirectOrigins: [],
    method: req.method,
    pathAndQuery: req.pathAndQuery,
    personaHandle: req.persona ?? null,
    status,
    mediaType: respHeaders['content-type'] ?? 'application/json',
    reqHeaders: req.headers ?? {},
    respHeaders,
    setCookies: [],
    bodyPreview: body.slice(0, 500),
    body,
    bodySha256: 'deadbeef',
    bodyBytes: Buffer.byteLength(body, 'utf8'),
    bodyTruncated: false,
    durationMs: 2,
    observation: {
      origin: req.origin,
      finalOrigin: req.origin,
      status,
      headers: respHeaders,
      bodyPreview: body.slice(0, 500),
      source: 'fixture response',
    } as unknown as BrokerExchangeResult['observation'],
    ...overrides,
  }
}

function mkGrant(origins: readonly string[]): Grant {
  const allowed = new Set(origins)
  return {
    canRead: (origin: string) => allowed.has(origin),
    audit: () => undefined,
  }
}

const TEST_PERSONAS: BehavioralDossierPersonaInput[] = [
  { handle: 'owner_alpha', roleLabel: 'owner [org=org-alpha]', tenantRef: 'org-alpha', privilege: 'elevated', configIndex: 0 },
  { handle: 'admin_beta', roleLabel: 'admin [org=org-beta]', tenantRef: 'org-beta', privilege: 'elevated', configIndex: 1 },
  { handle: 'svc_worker', roleLabel: 'service bot', privilege: 'elevated', configIndex: 2 },
  { handle: 'member_alpha', roleLabel: 'member [org=org-alpha]', tenantRef: 'org-alpha', privilege: 'low', configIndex: 3 },
  { handle: 'member_beta', roleLabel: 'member [org=org-beta]', tenantRef: 'org-beta', privilege: 'low', configIndex: 4 },
  { handle: 'former_alpha', roleLabel: 'revoked member [org=org-alpha]', tenantRef: 'org-alpha', privilege: 'revoked', configIndex: 5 },
  { handle: 'bridge_user', roleLabel: 'memberships=org-alpha:member,org-beta:member', privilege: 'low', configIndex: 6 },
]

const MULTI_ORIGIN_SPECS = [
  {
    name: 'api-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_API,
    content: JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/api/projects': { get: { security: [{ bearer: [] }] } },
        '/api/projects/{projectId}': {
          get: { security: [{ bearer: [] }] },
          delete: { security: [{ bearer: [] }] },
        },
        '/api/public/feed': { get: { security: [] } },
        '/api/orgs/{orgSlug}/permissions': { get: { security: [{ bearer: [] }] } },
        '/api/events/stream': { get: { security: [{ bearer: [] }] } },
        '/api/invites/preview': { get: { security: [] } },
        '/api/invites/redeem': {
          post: {
            security: [{ bearer: [] }],
            requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { inviteToken: { type: 'string' } } } } } },
          },
        },
        '/graphql#exportAuditLog': { post: { security: [{ bearer: [] }] } },
        '/graphql#rotateKeys': { post: { security: [{ bearer: [] }] } },
      },
    }),
  },
  {
    name: 'worker-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_WORKER,
    content: JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/api/promotions': { post: { security: [{ bearer: [] }] } },
        '/api/exports/{exportHandle}': { patch: { security: [{ bearer: [] }] } },
      },
    }),
  },
  {
    name: 'auth-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_AUTH,
    content: JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/api/auth/callback': { get: { security: [] } },
      },
    }),
  },
]

test('Strict activation gate: returns null with 0 broker calls under noLlm, capabilityTier=0, or sourceMounted=true', async (t: TestContext) => {
  const calls: BrokerHttpRequest[] = []
  const broker = {
    executeHttp: async (req: BrokerHttpRequest) => { calls.push(req); return mkExchange(req) },
  }
  const grant = mkGrant([ORIGIN_API])
  const base = {
    approvedOrigins: [ORIGIN_API],
    specs: MULTI_ORIGIN_SPECS.slice(0, 1),
    personas: TEST_PERSONAS,
    broker,
    grant,
  }

  assert.equal(await collectGreyBoxBehavioralDossier({ ...base, sourceMounted: false, capabilityTier: 2, noLlm: true }), null)
  assert.equal(await collectGreyBoxBehavioralDossier({ ...base, sourceMounted: false, capabilityTier: 0, noLlm: false }), null)
  assert.equal(await collectGreyBoxBehavioralDossier({ ...base, sourceMounted: true, capabilityTier: 2, noLlm: false }), null)
  assert.equal(calls.length, 0, 'zero broker calls under --no-llm, tier 0, or white-box')

  // Orchestration wrapper also obeys strict gate & writes zero facts
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  const worker = storage.makeWorker(run, 'threat_model', run.candidates[0]!, 'TM', 'TM')
  const persisted = await collectAndPersistGreyBoxBehavioralDossier({
    ...base, sourceMounted: false, capabilityTier: 2, noLlm: true, storage, run, anchorWorker: worker,
  })
  assert.equal(persisted, null)
  assert.equal(calls.length, 0)
  assert.equal(storage.listFacts(run.id).length, 0)
})

test('Full Stage-1 behavioral dossier: excludes elevated personas, detects all 5 anomaly kinds, elicits {} schemas without DELETE, discovers SSE/GraphQL, links producer->consumer across origins, and strips secrets', async () => {
  const calls: BrokerHttpRequest[] = []
  const fakeStripeLike = ['sk', 'live', 'secretvalue999999999999999'].join('_')
  const RAW_SECRETS = [
    fakeStripeLike,
    'tok_live_delegation_secret_abcdef0123456789',
    'runner_secret_token_value_9988776655',
    'alice.private@example.invalid',
    'secret_auth_code_12345',
    'invite_raw_secret_5544332211',
  ]

  const broker = {
    executeHttp: async (req: BrokerHttpRequest): Promise<BrokerExchangeResult> => {
      calls.push(req)
      const p = req.persona ?? 'anonymous'

      if (req.origin === ORIGIN_API && req.method === 'GET' && req.pathAndQuery === '/api/projects') {
        if (p === 'anonymous') return mkExchange(req, { status: 401, body: JSON.stringify({ error: 'auth required' }) })
        // Revoked persona erroneously gets 200!
        return mkExchange(req, {
          status: 200,
          body: JSON.stringify({
            items: [{ id: 'proj-42', slug: 'alpha-proj', ownerEmail: 'alice.private@example.invalid', apiToken: fakeStripeLike }],
          }),
        })
      }

      if (req.origin === ORIGIN_API && req.method === 'GET' && req.pathAndQuery === '/api/projects/proj-42') {
        if (p === 'anonymous') return mkExchange(req, { status: 401, body: JSON.stringify({ error: 'auth required' }) })
        // Cross-tenant member_beta also gets 200!
        return mkExchange(req, {
          status: 200,
          body: JSON.stringify({
            projectId: 'proj-42',
            exportHandle: 'exp-handle-77',
            ownerEmail: 'alice.private@example.invalid',
          }),
        })
      }

      if (req.origin === ORIGIN_API && req.method === 'GET' && req.pathAndQuery === '/api/public/feed') {
        return mkExchange(req, {
          status: 200,
          respHeaders: {
            'content-type': 'application/json',
            'cache-control': 'public, max-age=60',
            vary: 'Accept',
            'x-delegation-key': 'tok_live_delegation_secret_abcdef0123456789',
            'x-cache-state': 'HIT',
          },
          body: JSON.stringify({ cacheKey: 'feed-global', tenant: 'org-alpha', items: [{ title: 'hello' }] }),
        })
      }

      if (req.origin === ORIGIN_API && req.method === 'GET' && req.pathAndQuery.startsWith('/api/orgs/')) {
        if (p === 'anonymous') return mkExchange(req, { status: 401, body: JSON.stringify({ error: 'unauthorized' }) })
        const org = req.pathAndQuery.split('/')[3]
        // Multi-tenant persona observes identical cacheKey across both orgs
        return mkExchange(req, {
          status: 200,
          body: JSON.stringify({
            orgSlug: org,
            cacheKey: 'shared-org-cache-key',
            permissions: org === 'org_beta' ? ['read', 'admin'] : ['read'],
          }),
        })
      }

      if (req.origin === ORIGIN_API && req.method === 'GET' && req.pathAndQuery === '/api/events/stream') {
        if (p === 'anonymous') return mkExchange(req, { status: 401, body: JSON.stringify({ error: 'auth required' }) })
        return mkExchange(req, {
          status: 200,
          respHeaders: { 'content-type': 'text/event-stream' },
          body: [
            `data: ${JSON.stringify({ runnerToken: 'runner_secret_token_value_9988776655', jobId: 'job-99' })}`,
            `data: ${JSON.stringify({ artifactHandle: 'art-11', status: 'queued' })}`,
            `data: ${JSON.stringify({ thirdEventIgnored: 'nope' })}`,
          ].join('\n'),
        })
      }

      if (req.origin === ORIGIN_API && req.method === 'GET' && req.pathAndQuery === '/api/invites/preview') {
        return mkExchange(req, {
          status: 200,
          body: JSON.stringify({ inviteToken: 'invite_raw_secret_5544332211', orgSlug: 'org-alpha', email: 'alice.private@example.invalid' }),
        })
      }

      if (req.origin === ORIGIN_API && req.method === 'POST' && req.pathAndQuery === '/api/invites/redeem') {
        return mkExchange(req, { status: 400, body: JSON.stringify({ error: 'inviteToken and orgSlug required' }) })
      }

      if (req.origin === ORIGIN_API && req.method === 'POST' && req.pathAndQuery === '/graphql') {
        const parsedBody = JSON.parse(req.body ?? '{}') as { query?: string; operationName?: string }
        if (parsedBody.query?.includes('__schema')) {
          return mkExchange(req, {
            status: 200,
            body: JSON.stringify({
              data: {
                __schema: {
                  queryType: { fields: [{ name: 'exportAuditLog', args: [{ name: 'orgSlug' }] }] },
                  mutationType: { fields: [{ name: 'rotateKeys', args: [{ name: 'projectId' }] }] },
                },
              },
            }),
          })
        }
        return mkExchange(req, { status: 200, body: JSON.stringify({ data: { __typename: 'Query' } }) })
      }

      if (req.origin === ORIGIN_WORKER && req.method === 'POST' && req.pathAndQuery === '/api/promotions') {
        return mkExchange(req, {
          status: 403,
          body: JSON.stringify({
            error: 'promotion requires runnerToken and x-delegation-key header (got Bearer tok_live_delegation_secret_abcdef0123456789)',
          }),
        })
      }

      if (req.origin === ORIGIN_WORKER && req.method === 'PATCH' && req.pathAndQuery.startsWith('/api/exports/')) {
        return mkExchange(req, {
          status: 422,
          body: JSON.stringify({ required: ['destinationTenant', 'exportHandle'] }),
        })
      }

      if (req.origin === ORIGIN_AUTH && req.method === 'GET' && req.pathAndQuery === '/api/auth/callback') {
        return mkExchange(req, {
          status: 302,
          respHeaders: { location: 'https://auth.service.example.invalid/login?code=secret_auth_code_12345' },
          body: '',
        })
      }

      return mkExchange(req, { status: 404, body: JSON.stringify({ error: 'not found' }) })
    },
  }

  const dossier = await collectGreyBoxBehavioralDossier({
    sourceMounted: false,
    capabilityTier: 2,
    noLlm: false,
    approvedOrigins: [ORIGIN_API, ORIGIN_WORKER, ORIGIN_AUTH],
    specs: MULTI_ORIGIN_SPECS,
    personas: TEST_PERSONAS,
    broker,
    grant: mkGrant([ORIGIN_API, ORIGIN_WORKER, ORIGIN_AUTH]),
  })

  assert.ok(dossier, 'dossier returned for grey-box LLM run')
  assert.equal(dossier.timedOut, false)
  assert.ok(dossier.probesExecuted > 0 && dossier.probesExecuted <= dossier.budgetLimit)

  // 1) Elevated personas strictly excluded & NEVER sent to broker
  assert.deepEqual(dossier.personaTiers.elevatedExcluded.sort(), ['admin_beta', 'owner_alpha', 'svc_worker'])
  assert.equal(dossier.personaTiers.primaryMember, 'member_alpha')
  assert.equal(dossier.personaTiers.crossTenantMember, 'member_beta')
  assert.equal(dossier.personaTiers.revokedStale, 'former_alpha')
  assert.equal(dossier.personaTiers.multiTenant, 'bridge_user')
  for (const call of calls) {
    assert.ok(!['owner_alpha', 'admin_beta', 'svc_worker'].includes(call.persona ?? ''), `elevated persona ${call.persona} must never be probed`)
    assert.notEqual(call.method, 'DELETE', 'DELETE routes must strictly be skipped')
  }

  // 2) Benign path placeholder resolved from observed list response (`proj-42`)
  assert.ok(calls.some(c => c.pathAndQuery === '/api/projects/proj-42'), 'parameterized route resolved benign ID from list response')

  // 3) All 5 behavioral anomaly kinds detected purely from live HTTP behavior
  const anomalyKinds = new Set(dossier.anomalies.map(a => a.kind))
  assert.ok(anomalyKinds.has('revoked_persona_2xx'), 'detected revoked_persona_2xx')
  assert.ok(anomalyKinds.has('public_cache_with_custom_header'), 'detected public_cache_with_custom_header')
  assert.ok(anomalyKinds.has('dual_tenant_cross_org_diff'), 'detected dual_tenant_cross_org_diff')
  assert.ok(anomalyKinds.has('cross_tenant_or_unauth_2xx'), 'detected cross_tenant_or_unauth_2xx')
  assert.ok(anomalyKinds.has('redirect_3xx_location'), 'detected redirect_3xx_location')

  // 4) Headers redacted safely (`<present>` for secret/token custom headers, safe indicator kept, query stripped on Location)
  const feedRoute = dossier.routes.find(r => r.path === '/api/public/feed')
  assert.equal(feedRoute?.headers?.['x-delegation-key'], '<present>')
  assert.equal(feedRoute?.headers?.['x-cache-state'], 'HIT')
  const callbackRoute = dossier.routes.find(r => r.path === '/api/auth/callback')
  assert.equal(callbackRoute?.headers?.location, 'https://auth.service.example.invalid/login?<query>')

  // 5) Safe {} schema elicitation captured & capped at 120 chars
  const promoRoute = dossier.routes.find(r => r.origin === ORIGIN_WORKER && r.path === '/api/promotions')
  assert.ok(promoRoute?.elicitedError?.includes('runnerToken'), 'elicited error captured')
  assert.ok((promoRoute?.elicitedError?.length ?? 0) <= 120, 'elicited error capped at 120 chars')
  const exportPatch = dossier.routes.find(r => r.origin === ORIGIN_WORKER && r.method === 'PATCH')
  assert.ok(exportPatch?.elicitedError?.includes('destinationTenant'), '422 required fields elicited')

  // 6) SSE stream keys (first 2 events only) & GraphQL introspection + declared #operationName probes
  const streamRoute = dossier.routes.find(r => r.path === '/api/events/stream')
  assert.equal(streamRoute?.streamEventKeys?.runnerToken, 'string')
  assert.equal(streamRoute?.streamEventKeys?.artifactHandle, 'string')
  assert.equal(streamRoute?.streamEventKeys?.thirdEventIgnored, undefined, 'only first 2 SSE events inspected')
  assert.equal(dossier.graphql.length, 1)
  assert.deepEqual(dossier.graphql[0]!.queries, ['exportAuditLog(orgSlug)'])
  assert.deepEqual(dossier.graphql[0]!.mutations, ['rotateKeys(projectId)'])
  assert.equal(dossier.graphql[0]!.probedOperations?.exportAuditLog, 200)
  assert.equal(dossier.graphql[0]!.probedOperations?.rotateKeys, 200)

  // 7) Cross-origin structural producer -> consumer key/header links
  const hasRunnerLink = dossier.producerConsumerLinks.some(
    l => l.producerPath === '/api/events/stream' && l.consumerOrigin === ORIGIN_WORKER && l.consumerPath === '/api/promotions' && l.signal === 'runnerToken' && l.matchedIn === 'elicited_error',
  )
  const hasDelegationLink = dossier.producerConsumerLinks.some(
    l => l.producerPath === '/api/public/feed' && l.consumerOrigin === ORIGIN_WORKER && l.consumerPath === '/api/promotions' && l.signal === 'x-delegation-key' && l.matchedIn === 'elicited_error',
  )
  const hasExportHandleLink = dossier.producerConsumerLinks.some(
    l => l.producerPath === '/api/projects/:id' && l.consumerOrigin === ORIGIN_WORKER && l.consumerMethod === 'PATCH' && l.signal === 'exportHandle' && l.matchedIn === 'path_param',
  )
  const hasInviteLink = dossier.producerConsumerLinks.some(
    l => l.producerPath === '/api/invites/preview' && l.consumerPath === '/api/invites/redeem' && l.signal === 'inviteToken' && l.matchedIn === 'body_key',
  )
  assert.ok(hasRunnerLink, 'linked SSE runnerToken -> worker promotion elicited error')
  assert.ok(hasDelegationLink, 'linked custom X-Delegation-Key header -> worker promotion elicited error')
  assert.ok(hasExportHandleLink, `linked project exportHandle -> worker PATCH export path param; got: ${JSON.stringify(dossier.producerConsumerLinks)}`)
  assert.ok(hasInviteLink, 'linked invite preview inviteToken -> invite redeem body key')

  // 8) ZERO raw secrets or PII values anywhere in serialized dossier!
  const serialized = JSON.stringify(dossier)
  for (const secret of RAW_SECRETS) {
    assert.ok(!serialized.includes(secret), `raw secret/PII "${secret}" must never be stored in behavioral dossier`)
  }
})

test('Bounded budget (maxProbes), wall timeout (wallTimeoutMs), and <= 10 KB prompt compactor', async () => {
  const paths: Record<string, unknown> = {}
  for (let i = 0; i < 60; i += 1) paths[`/api/resource-${i}`] = { get: { security: [{ bearer: [] }] } }
  const bigSpec = [{ name: 'big.json', kind: 'openapi', origin: ORIGIN_API, content: JSON.stringify({ openapi: '3.0.3', paths }) }]

  const fastBroker = { executeHttp: async (req: BrokerHttpRequest) => mkExchange(req, { status: 200, body: JSON.stringify({ itemKey: 'ok' }) }) }
  const capped = await collectGreyBoxBehavioralDossier({
    sourceMounted: false, capabilityTier: 2, noLlm: false, approvedOrigins: [ORIGIN_API],
    specs: bigSpec, personas: TEST_PERSONAS, broker: fastBroker, grant: mkGrant([ORIGIN_API]), maxProbes: 14,
  })
  assert.ok(capped)
  assert.ok(capped.probesExecuted <= 14, `expected <= 14 probes, got ${capped.probesExecuted}`)

  // Wall timeout terminates cleanly and sets timedOut=true
  const slowBroker = {
    executeHttp: (req: BrokerHttpRequest, _grant: Grant, signal: AbortSignal) =>
      new Promise<BrokerExchangeResult>((resolve, reject) => {
        const t = setTimeout(() => resolve(mkExchange(req)), 2_000)
        signal.addEventListener('abort', () => { clearTimeout(t); reject(new Error('aborted')) }, { once: true })
      }),
  }
  const t0 = Date.now()
  const timed = await collectGreyBoxBehavioralDossier({
    sourceMounted: false, capabilityTier: 2, noLlm: false, approvedOrigins: [ORIGIN_API],
    specs: bigSpec, personas: TEST_PERSONAS, broker: slowBroker, grant: mkGrant([ORIGIN_API]), wallTimeoutMs: 500, concurrency: 4,
  })
  assert.ok(timed)
  assert.equal(timed.timedOut, true)
  assert.ok(Date.now() - t0 < 2_500, 'wall timeout aborted promptly without hanging')

  // Compactor enforces strict <= 6144 bytes while keeping anomalies ahead of low-signal routes
  const bloated: GreyBoxBehavioralDossier = {
    version: 1, probesExecuted: 200, budgetLimit: 216, timedOut: false,
    personaTiers: { primaryMember: 'member_alpha', elevatedExcluded: ['owner_alpha'] },
    anomalies: [{ kind: 'revoked_persona_2xx', origin: ORIGIN_API, method: 'GET', path: '/api/projects', persona: 'former_alpha', status: 200, detail: 'revoked 200' }],
    routes: Array.from({ length: 120 }, (_, i) => ({
      origin: ORIGIN_API, method: 'GET', path: `/api/resource-${i}`, statuses: { anonymous: 401, member_alpha: 200 },
      responseKeys: { a: 'string', b: 'number', c: 'boolean', d: 'object', e: 'array' },
    })),
    graphql: [],
    producerConsumerLinks: [],
  }
  const compacted = compactBehavioralDossierForPrompt(bloated, BEHAV_DOSSIER_PROMPT_MAX_BYTES)
  assert.ok(Buffer.byteLength(JSON.stringify(compacted), 'utf8') <= BEHAV_DOSSIER_PROMPT_MAX_BYTES)
  assert.equal(compacted.anomalies.length, 1, 'anomalies preserved during compaction')
})

test('End-to-end persistence & injection: collectAndPersistGreyBoxBehavioralDossier -> buildGreyBoxThreatModelContext & WorldGraphSnapshot', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_WORKER], tier: 2 })
  const worker = storage.makeWorker(run, 'threat_model', run.candidates[0]!, 'Round-0', 'Round-0')

  const broker = {
    executeHttp: async (req: BrokerHttpRequest) => {
      if (req.origin === ORIGIN_API && req.pathAndQuery === '/api/public/feed') {
        return mkExchange(req, {
          status: 200,
          respHeaders: { 'content-type': 'application/json', 'cache-control': 'public, max-age=30', 'x-delegation-key': 'secret_token_value_1234567890abcdef' },
          body: JSON.stringify({ tenant: 'org-alpha', cacheKey: 'ck-1' }),
        })
      }
      if (req.origin === ORIGIN_WORKER && req.method === 'POST' && req.pathAndQuery === '/api/promotions') {
        return mkExchange(req, { status: 403, body: JSON.stringify({ error: 'x-delegation-key header required' }) })
      }
      return mkExchange(req, { status: 401, body: JSON.stringify({ error: 'auth required' }) })
    },
  }

  const dossier = await collectAndPersistGreyBoxBehavioralDossier({
    sourceMounted: false, capabilityTier: 2, noLlm: false,
    approvedOrigins: [ORIGIN_API, ORIGIN_WORKER],
    specs: MULTI_ORIGIN_SPECS.slice(0, 2),
    personas: TEST_PERSONAS,
    broker,
    grant: mkGrant([ORIGIN_API, ORIGIN_WORKER]),
    storage,
    run,
    anchorWorker: worker,
  })
  assert.ok(dossier)
  assert.ok(Buffer.byteLength(JSON.stringify(dossier), 'utf8') <= BEHAV_DOSSIER_PROMPT_MAX_BYTES)

  // 1) Persisted as non-secret run fact (never creates findings!)
  const facts = storage.listFacts(run.id)
  assert.ok(facts.some(f => f.data?.subkind === 'greybox_behavioral_dossier'), 'persisted greybox_behavioral_dossier fact')
  assert.equal(storage.queryFindings(run.id).length, 0, 'behavioral dossier must NEVER emit findings directly')

  // 2) Injected into Round-0 buildGreyBoxThreatModelContext with Mode-A directive
  const ctx = buildGreyBoxThreatModelContext({
    sourceMounted: false, capabilityTier: 2, profilesCount: 1,
    approvedOrigins: [ORIGIN_API, ORIGIN_WORKER],
    specs: MULTI_ORIGIN_SPECS.slice(0, 2),
    endpoints: [],
    endpointParams: [],
    apiDependencies: [],
    personas: TEST_PERSONAS.map(p => ({ handle: p.handle, roleLabel: p.roleLabel ?? '', tenantRef: p.tenantRef, privilege: p.privilege })),
    behavioralDossier: dossier,
  })
  assert.ok(ctx)
  assert.ok(ctx.observation.behavioralDossier, 'behavioralDossier attached to Round-0 observation')
  assert.ok(Buffer.byteLength(JSON.stringify(ctx.observation.behavioralDossier), 'utf8') <= BEHAV_DOSSIER_PROMPT_MAX_BYTES)
  assert.match(String(ctx.observation.directive), /behavioralDossier/)
  assert.match(String(ctx.observation.directive), /fresh_clean_replay/)

  // 3) Projected onto WorldGraphSnapshot for Round-1+ and strictly bounded by serializeWorldGraph
  const wg = collectWorldGraphFromStore(storage, run, { approvedOrigins: [ORIGIN_API, ORIGIN_WORKER] })
  assert.ok(wg.behavioralDossier, 'WorldGraphSnapshot exposes compact behavioralDossier summary')
  assert.ok(wg.behavioralDossier.anomalies.some(a => a.kind === 'public_cache_with_custom_header'))
  assert.ok(wg.behavioralDossier.producerConsumerLinks.some(l => l.signal === 'x-delegation-key'))
  const tightJson = serializeWorldGraph(wg, 1024)
  assert.ok(Buffer.byteLength(tightJson, 'utf8') <= 1024, 'serializeWorldGraph strictly honors byte budget')
})

test('Bug 1: balanced compaction preserves routes, elicitedErrors, GraphQL, and SSE under noisy anomalies + de-noises public-200 revoked_persona_2xx', async () => {
  assert.equal(BEHAV_DOSSIER_PROMPT_MAX_BYTES, 10_240)

  // 1a) Bloated dossier with 22 noisy revoked_persona_2xx anomalies + 20 links + routes (elicitedError, SSE, CSS cache) + GraphQL
  const bloated: GreyBoxBehavioralDossier = {
    version: 1, probesExecuted: 280, budgetLimit: 320, timedOut: false,
    personaTiers: { primaryMember: 'member_alpha', revokedStale: 'former_alpha', elevatedExcluded: ['owner_alpha'] },
    anomalies: [
      ...Array.from({ length: 18 }, (_, i) => ({
        kind: 'revoked_persona_2xx' as const, origin: ORIGIN_API, method: 'GET', path: `/api/generic-items-${i}`,
        persona: 'former_alpha', status: 200, detail: `revoked persona got 200 while anonymous got 401 on generic collection ${i}`,
      })),
      { kind: 'revoked_persona_2xx', origin: ORIGIN_API, method: 'GET', path: '/api/events/stream', persona: 'former_alpha', status: 200, detail: 'revoked persona got 200 on stream' },
      { kind: 'revoked_persona_2xx', origin: ORIGIN_API, method: 'GET', path: '/api/search/facets', persona: 'former_alpha', status: 200, detail: 'revoked persona got 200 on search' },
      { kind: 'revoked_persona_2xx', origin: ORIGIN_API, method: 'GET', path: '/api/exports/files', persona: 'former_alpha', status: 200, detail: 'revoked persona got 200 on export' },
      { kind: 'revoked_persona_2xx', origin: ORIGIN_API, method: 'GET', path: '/api/permissions/tokens', persona: 'former_alpha', status: 200, detail: 'revoked persona got 200 on permissions' },
      { kind: 'public_cache_with_custom_header', origin: ORIGIN_API, method: 'GET', path: '/public/profile/:id.css', persona: 'member_alpha', status: 200, detail: 'Cache-Control=public, max-age=300 with x-delegation-key' },
      { kind: 'redirect_3xx_location', origin: ORIGIN_AUTH, method: 'GET', path: '/api/auth/callback', persona: 'anonymous', status: 302, detail: 'redirect 302 -> https://auth.service.example.invalid/login?<query>' },
    ],
    routes: [
      ...Array.from({ length: 20 }, (_, i) => ({
        origin: ORIGIN_API, method: 'GET', path: `/api/generic-items-${i}`, statuses: { member_alpha: 200, anonymous: 401 },
        responseKeys: { id: 'string', name: 'string', status: 'string' },
      })),
      { origin: ORIGIN_WORKER, method: 'POST', path: '/api/promotions', statuses: { member_alpha: 403 }, elicitedError: 'promotion requires runnerToken and x-delegation-key header' },
      { origin: ORIGIN_WORKER, method: 'PATCH', path: '/api/exports/:id', statuses: { member_alpha: 422 }, elicitedError: 'required: destinationTenant, exportHandle' },
      { origin: ORIGIN_API, method: 'GET', path: '/api/events/stream', statuses: { member_alpha: 200, former_alpha: 200 }, streamEventKeys: { runnerToken: 'string', jobId: 'string' } },
      { origin: ORIGIN_API, method: 'GET', path: '/public/profile/:id.css', statuses: { member_alpha: 200, anonymous: 200 }, headers: { 'cache-control': 'public, max-age=300', 'content-type': 'text/css', 'x-delegation-key': '<present>' } },
    ],
    graphql: [{ origin: ORIGIN_API, path: '/graphql', queries: ['exportAuditLog(orgSlug)'], mutations: ['rotateKeys(projectId)'], probedOperations: { exportAuditLog: 200 } }],
    producerConsumerLinks: Array.from({ length: 20 }, (_, i) => ({
      producerOrigin: ORIGIN_API, producerMethod: 'GET', producerPath: `/api/producer-${i}`,
      consumerOrigin: ORIGIN_WORKER, consumerMethod: 'POST', consumerPath: `/api/consumer-${i}`,
      signal: `signalKey${i}`, matchedIn: 'body_key' as const,
    })),
  }

  for (const limit of [BEHAV_DOSSIER_PROMPT_MAX_BYTES, 6_144]) {
    const compacted = compactBehavioralDossierForPrompt(bloated, limit)
    assert.ok(Buffer.byteLength(JSON.stringify(compacted), 'utf8') <= limit, `strictly <= ${limit} bytes`)
    assert.ok(compacted.routes.length > 0, `routes preserved under ${limit} bytes`)
    assert.ok(compacted.routes.some(r => Boolean(r.elicitedError)), `elicitedError preserved under ${limit} bytes`)
    assert.ok(compacted.routes.some(r => Boolean(r.streamEventKeys)), `SSE streamEventKeys preserved under ${limit} bytes`)
    assert.equal(compacted.graphql.length, 1, `GraphQL preserved under ${limit} bytes`)
    assert.ok(compacted.producerConsumerLinks.length > 0, `producerConsumerLinks preserved under ${limit} bytes`)
    assert.ok(compacted.anomalies.length <= 10, `redundant anomalies trimmed to <= 10 under ${limit} bytes`)
    const kinds = new Set(compacted.anomalies.map(a => a.kind))
    assert.ok(kinds.has('public_cache_with_custom_header'), 'kind diversity keeps public_cache_with_custom_header')
    assert.ok(kinds.has('redirect_3xx_location'), 'kind diversity keeps redirect_3xx_location')
    assert.ok(kinds.has('revoked_persona_2xx'), 'kind diversity keeps revoked_persona_2xx')
    const revPaths = compacted.anomalies.filter(a => a.kind === 'revoked_persona_2xx').map(a => a.path)
    assert.ok(revPaths.includes('/api/events/stream'), 'high-signal stream route prioritized in revoked_persona_2xx')
  }

  // 1b) Public route returning 200 to anonymous is NEVER flagged as revoked_persona_2xx
  const publicAndPrivateSpec = [{
    name: 'pub-priv.json', kind: 'openapi', origin: ORIGIN_API,
    content: JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/api/public/docs': { get: { security: [] } },
        '/api/public/events': { get: { security: [] } },
        '/api/protected/tokens': { get: { security: [{ bearer: [] }] } },
      },
    }),
  }]
  const broker = {
    executeHttp: async (req: BrokerHttpRequest) => {
      if (req.pathAndQuery === '/api/public/docs') return mkExchange(req, { status: 200, body: JSON.stringify({ title: 'Public Docs' }) })
      if (req.pathAndQuery === '/api/public/events') return mkExchange(req, { status: 200, respHeaders: { 'content-type': 'text/event-stream' }, body: 'data: {"status":"ok"}\n' })
      if (req.pathAndQuery === '/api/protected/tokens') {
        if (!req.persona) return mkExchange(req, { status: 401, body: JSON.stringify({ error: 'unauthorized' }) })
        return mkExchange(req, { status: 200, body: JSON.stringify({ tokenName: 'pat-1' }) })
      }
      return mkExchange(req, { status: 404 })
    },
  }
  const d = await collectGreyBoxBehavioralDossier({
    sourceMounted: false, capabilityTier: 2, noLlm: false, approvedOrigins: [ORIGIN_API],
    specs: publicAndPrivateSpec, personas: TEST_PERSONAS, broker, grant: mkGrant([ORIGIN_API]),
  })
  assert.ok(d)
  const revAnoms = d.anomalies.filter(a => a.kind === 'revoked_persona_2xx').map(a => a.path)
  assert.ok(!revAnoms.includes('/api/public/docs'), 'public route returning 200 to anonymous must NOT trigger revoked_persona_2xx')
  assert.ok(!revAnoms.includes('/api/public/events'), 'public SSE route returning 200 to anonymous must NOT trigger revoked_persona_2xx')
  assert.ok(revAnoms.includes('/api/protected/tokens'), 'protected route returning 401 to anonymous and 200 to revokedStale triggers revoked_persona_2xx')
})

test('Bug 2: dedicated discovery probe budget prevents read-matrix starvation of {} write elicitation, SSE sampling (including revokedStale), and GraphQL', async () => {
  const paths: Record<string, unknown> = {}
  const alphaTag = (i: number) => `${String.fromCharCode(97 + Math.floor(i / 26))}${String.fromCharCode(97 + (i % 26))}`
  for (let i = 0; i < 45; i += 1) paths[`/api/catalog/${alphaTag(i)}`] = { get: { security: [{ bearer: [] }] } }
  for (let i = 0; i < 6; i += 1) paths[`/api/workflow/${alphaTag(i)}`] = { post: { security: [{ bearer: [] }] } }
  paths['/api/events/stream'] = { get: { security: [{ bearer: [] }] } }
  paths['/graphql#exportReport'] = { post: { security: [{ bearer: [] }] } }
  paths['/graphql#rotateToken'] = { post: { security: [{ bearer: [] }] } }
  const bigSpec = [{ name: 'starvation.json', kind: 'openapi', origin: ORIGIN_API, content: JSON.stringify({ openapi: '3.0.3', paths }) }]

  const broker = {
    executeHttp: async (req: BrokerHttpRequest) => {
      if (req.method === 'POST' && req.pathAndQuery === '/graphql') {
        const body = JSON.parse(req.body ?? '{}') as { query?: string }
        if (body.query?.includes('__schema')) {
          return mkExchange(req, {
            status: 200,
            body: JSON.stringify({ data: { __schema: { queryType: { fields: [{ name: 'exportReport', args: [{ name: 'orgId' }] }] }, mutationType: { fields: [{ name: 'rotateToken', args: [] }] } } } }),
          })
        }
        return mkExchange(req, { status: 200, body: JSON.stringify({ data: { __typename: 'Query' } }) })
      }
      if (req.method === 'GET' && req.pathAndQuery === '/api/events/stream') {
        if (!req.persona) return mkExchange(req, { status: 401, body: JSON.stringify({ error: 'auth required' }) })
        if (req.persona === 'former_alpha') {
          return mkExchange(req, { status: 200, respHeaders: { 'content-type': 'text/event-stream' }, body: 'data: {"revokedStreamSecretKey":"redacted-val","jobId":"j-1"}\n' })
        }
        return mkExchange(req, { status: 200, respHeaders: { 'content-type': 'text/event-stream' }, body: 'data: {"primaryStreamKey":"ok","jobId":"j-1"}\n' })
      }
      if (req.method === 'POST' && req.pathAndQuery.startsWith('/api/workflow/')) {
        return mkExchange(req, { status: 400, body: JSON.stringify({ error: `required payload for ${req.pathAndQuery}` }) })
      }
      return mkExchange(req, { status: 200, body: JSON.stringify({ ok: true }) })
    },
  }

  // Tight maxProbes=120 where 45 reads * 4 personas = 180 would otherwise starve all writes, SSE, and GraphQL
  const dossier = await collectGreyBoxBehavioralDossier({
    sourceMounted: false, capabilityTier: 2, noLlm: false, approvedOrigins: [ORIGIN_API],
    specs: bigSpec, personas: TEST_PERSONAS, broker, grant: mkGrant([ORIGIN_API]), maxProbes: 120,
  })
  assert.ok(dossier)
  assert.ok(dossier.probesExecuted <= 120, `respected maxProbes=120 (got ${dossier.probesExecuted})`)
  assert.equal(dossier.graphql.length, 1, 'GraphQL introspection guaranteed despite 45 read routes')
  assert.deepEqual(dossier.graphql[0]!.queries, ['exportReport(orgId)'])
  assert.equal(dossier.graphql[0]!.probedOperations?.exportReport, 200)
  assert.equal(dossier.graphql[0]!.probedOperations?.rotateToken, 200)
  const sseRoute = dossier.routes.find(r => r.path === '/api/events/stream')
  assert.ok(sseRoute?.streamEventKeys?.primaryStreamKey, 'SSE sampled for primaryMember')
  assert.ok(sseRoute?.streamEventKeys?.revokedStreamSecretKey, 'SSE also sampled for revokedStale when it got 200')
  const elicited = dossier.routes.filter(r => r.method === 'POST' && r.path.startsWith('/api/workflow/') && Boolean(r.elicitedError))
  assert.equal(elicited.length, 6, 'all 6 write {} schema-elicitation probes ran in reserved budget')
})

test('Bug 3: authenticated-first order avoids public CDN cache poisoning on non-JSON CSS, detects Cache-Control: public + X-* on text/css, and skips crossTenantMember on search/query/filter/list routes', async () => {
  const calls: BrokerHttpRequest[] = []
  let cachedCssHeaders: Record<string, string> | null = null

  const spec = [{
    name: 'cache-search.json', kind: 'openapi', origin: ORIGIN_API,
    content: JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/v1/projects': { get: { security: [{ bearer: [] }] } },
        '/v1/search/projects': { get: { security: [{ bearer: [] }] } },
        '/v1/query/records': { get: { security: [{ bearer: [] }] } },
        '/v1/filter/items': { get: { security: [{ bearer: [] }] } },
        '/public/profile/{slug}.css': { get: { security: [] } },
        '/api/invites/preview': { get: { security: [] } },
      },
    }),
  }]

  const broker = {
    executeHttp: async (req: BrokerHttpRequest) => {
      calls.push(req)
      if (req.pathAndQuery === '/v1/projects') {
        if (!req.persona) return mkExchange(req, { status: 401, body: JSON.stringify({ error: 'auth required' }) })
        return mkExchange(req, { status: 200, body: JSON.stringify({ items: [{ id: 'p-1', slug: 'acme' }] }) })
      }
      if (req.pathAndQuery.startsWith('/public/profile/') && req.pathAndQuery.endsWith('.css')) {
        // Stateful CDN cache: FIRST caller determines cached X-Delegation-Key header!
        if (!cachedCssHeaders) {
          cachedCssHeaders = req.persona === 'member_alpha'
            ? { 'content-type': 'text/css', 'cache-control': 'public, max-age=300', 'x-delegation-key': 'tok_live_css_deleg_secret_001122334455' }
            : { 'content-type': 'text/css', 'cache-control': 'public, max-age=300' }
        }
        return mkExchange(req, { status: 200, respHeaders: cachedCssHeaders, body: 'body { color: #333; }' })
      }
      if (req.pathAndQuery === '/api/invites/preview') {
        return mkExchange(req, { status: 200, body: JSON.stringify({ inviteToken: 'inv-123' }) })
      }
      return mkExchange(req, { status: req.persona ? 200 : 401, body: JSON.stringify({ items: [] }) })
    },
  }

  const dossier = await collectGreyBoxBehavioralDossier({
    sourceMounted: false, capabilityTier: 2, noLlm: false, approvedOrigins: [ORIGIN_API],
    specs: spec, personas: TEST_PERSONAS, broker, grant: mkGrant([ORIGIN_API]),
  })
  assert.ok(dossier)

  // 1) Authenticated-first: member_alpha hit /public/profile/acme.css BEFORE anonymous or member_beta
  const cssCalls = calls.filter(c => c.pathAndQuery.endsWith('.css'))
  assert.ok(cssCalls.length >= 2, 'CSS route probed across personas')
  assert.equal(cssCalls[0]!.persona, 'member_alpha', 'primaryMember probed public CSS route FIRST before anonymous')

  // 2) public_cache_with_custom_header detected on non-JSON text/css response and secret redacted
  const cssAnom = dossier.anomalies.find(a => a.kind === 'public_cache_with_custom_header' && a.path.endsWith('.css'))
  assert.ok(cssAnom, 'detected public_cache_with_custom_header on non-JSON text/css route')
  const cssRoute = dossier.routes.find(r => r.path.endsWith('.css'))
  assert.equal(cssRoute?.headers?.['x-delegation-key'], '<present>')
  assert.equal(cssRoute?.headers?.['content-type'], 'text/css')
  assert.ok(!JSON.stringify(dossier).includes('tok_live_css_deleg_secret_001122334455'), 'raw CSS delegation key never stored')

  // 3) crossTenantMember (member_beta) NEVER probed search/query/filter/list routes, only public/cache/invite AFTER primaryMember
  const crossCalls = calls.filter(c => c.persona === 'member_beta').map(c => c.pathAndQuery)
  assert.ok(!crossCalls.includes('/v1/search/projects'), 'crossTenantMember skipped on /v1/search/projects')
  assert.ok(!crossCalls.includes('/v1/query/records'), 'crossTenantMember skipped on /v1/query/records')
  assert.ok(!crossCalls.includes('/v1/filter/items'), 'crossTenantMember skipped on /v1/filter/items')
  assert.ok(!crossCalls.includes('/v1/projects'), 'crossTenantMember skipped on protected /v1/projects collection')
  assert.ok(crossCalls.some(p => p.endsWith('.css')), 'crossTenantMember allowed on public/cache CSS route AFTER primaryMember')
  assert.ok(crossCalls.includes('/api/invites/preview'), 'crossTenantMember allowed on public invite route AFTER primaryMember')
})

test('Stream J Fix 1: round-robin 1-probe read coverage precedes secondary personas + summarizeBehavioralDossierForWorldGraph retains high-signal routes', async () => {
  const calls: BrokerHttpRequest[] = []
  const paths: Record<string, unknown> = {}
  const tag = (i: number) => `${String.fromCharCode(97 + Math.floor(i / 26))}${String.fromCharCode(97 + (i % 26))}`
  for (let i = 0; i < 16; i += 1) paths[`/v1/generic/${tag(i)}`] = { get: { security: [{ bearer: [] }] } }
  paths['/oauth/authorize'] = { get: { security: [] } }
  paths['/v1/events/stream'] = { get: { security: [{ bearer: [] }] } }
  paths['/v1/search/facets'] = { get: { security: [{ bearer: [] }] } }
  paths['/static/profile/{slug}.css'] = { get: { security: [] } }
  paths['/v1/payouts/{id}/approve'] = { post: { security: [{ bearer: [] }] } }
  paths['/v1/items/update'] = { patch: { security: [{ bearer: [] }] } }
  const spec = [{ name: 'fair-rr.json', kind: 'openapi', origin: ORIGIN_API, content: JSON.stringify({ openapi: '3.0.3', paths }) }]

  const broker = {
    executeHttp: async (req: BrokerHttpRequest) => {
      calls.push(req)
      if (req.pathAndQuery === '/oauth/authorize') {
        return mkExchange(req, { status: 302, respHeaders: { location: 'https://api.service.example.invalid/login?next=/app' }, body: '' })
      }
      if (req.pathAndQuery === '/v1/events/stream') {
        return mkExchange(req, { status: 200, respHeaders: { 'content-type': 'text/event-stream' }, body: 'data: {"streamToken":"val","eventId":"e1"}\n' })
      }
      if (req.pathAndQuery.endsWith('.css')) {
        return mkExchange(req, { status: 200, respHeaders: { 'content-type': 'text/css', 'cache-control': 'public, max-age=120', 'x-cache-tag': 'tenant-a' }, body: 'body{}' })
      }
      if (req.method === 'POST' || req.method === 'PATCH') {
        return mkExchange(req, { status: 400, body: JSON.stringify({ error: `missing required fields for ${req.pathAndQuery}` }) })
      }
      return mkExchange(req, { status: req.persona ? 200 : 401, body: JSON.stringify({ items: [{ id: 'p-9', slug: 'acme' }] }) })
    },
  }

  // Tight budget (30 probes) with 20 read ops + 2 write ops: without round-robin Wave 1,
  // 20 reads * 4 personas would starve later reads (param CSS / facets / authorize).
  const dossier = await collectGreyBoxBehavioralDossier({
    sourceMounted: false, capabilityTier: 2, noLlm: false, approvedOrigins: [ORIGIN_API],
    specs: spec, personas: TEST_PERSONAS, broker, grant: mkGrant([ORIGIN_API]), maxProbes: 30, concurrency: 1,
  })
  assert.ok(dossier)
  assert.ok(dossier.probesExecuted <= 30)

  // Every high-signal read op was probed by primaryMember BEFORE any secondary persona ran!
  const firstSecondaryIdx = calls.findIndex(c => c.method === 'GET' && c.persona !== 'member_alpha')
  const wave1Paths = (firstSecondaryIdx === -1 ? calls : calls.slice(0, firstSecondaryIdx)).filter(c => c.method === 'GET').map(c => c.pathAndQuery)
  assert.ok(wave1Paths.includes('/oauth/authorize'), 'auth/oauth/authorize covered in Wave 1 before secondary personas')
  assert.ok(wave1Paths.includes('/v1/events/stream'), 'stream/events covered in Wave 1 before secondary personas')
  assert.ok(wave1Paths.includes('/v1/search/facets'), 'search/facets covered in Wave 1 before secondary personas')
  assert.ok(wave1Paths.some(p => p.endsWith('.css')), 'cache/static param route covered in Wave 1 before secondary personas')
  // High-priority auth/stream/search routes appear ahead of generic routes in Wave 1
  const idxAuth = wave1Paths.indexOf('/oauth/authorize')
  const idxGeneric = wave1Paths.indexOf('/v1/generic/aa')
  assert.ok(idxAuth >= 0 && (idxGeneric === -1 || idxAuth < idxGeneric), 'auth/oauth/authorize prioritized ahead of generic read')

  // Reserved discovery budget still ran mutating {} elicitation
  assert.ok(dossier.routes.some(r => r.method === 'POST' && r.path === '/v1/payouts/:id/approve' && Boolean(r.elicitedError)), 'POST {} elicitation ran')

  // Round-1+ WorldGraph summary retains compact high-signal routes (statuses, elicitedError, streamEventKeys, headers)
  const wgSummary = summarizeBehavioralDossierForWorldGraph(dossier)
  assert.ok(wgSummary, 'WorldGraph summary returned')
  assert.ok(Array.isArray(wgSummary.routes) && wgSummary.routes.length > 0, 'compact high-signal routes retained for Round 1+')
  assert.ok(wgSummary.routes!.some(r => r.path === '/v1/events/stream' && Boolean(r.streamEventKeys?.streamToken)), 'SSE streamEventKeys retained in Round-1+ routes')
  assert.ok(wgSummary.routes!.some(r => r.method === 'POST' && r.path === '/v1/payouts/:id/approve' && Boolean(r.elicitedError)), 'elicitedError retained in Round-1+ routes')
  assert.ok(wgSummary.routes!.some(r => r.path === '/oauth/authorize' && Boolean(r.headers?.location) && r.statuses.member_alpha === 302), 'notable headers and statuses retained in Round-1+ routes')

  // Strictly bounded under tight maxBytes
  const tight = summarizeBehavioralDossierForWorldGraph(dossier, 1024)
  assert.ok(!tight || Buffer.byteLength(JSON.stringify(tight), 'utf8') <= 1024, 'WorldGraph summary strictly respects tight byte budget')
})
