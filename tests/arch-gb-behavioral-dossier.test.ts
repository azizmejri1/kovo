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

test('Bounded budget (maxProbes), wall timeout (wallTimeoutMs), and <= 6 KB prompt compactor', async () => {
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
