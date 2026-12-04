import assert from 'node:assert/strict'
import { cpSync, mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { runV10MatrixSweepNoLlm } from '../src/server/orchestration/v9-cutover-helper.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { Store } from '../src/server/store.ts'
import {
  buildMatrixSweepPlan, executeMatrixSweep, formatMatrixSweepSummary, KOVO_V10_MATRIX_SWEEP_ENV,
  type MatrixSweepHttpResponse, type MatrixSweepTransport,
} from '../src/server/engine/matrix-sweep.ts'
import { runOption7MatrixSweepPipeline, seedAuthenticatedBaselines } from '../src/server/engine/matrix-sweep-confirm.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4310'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org-a:owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org-a:member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'org-b:owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]

const makeRoute = (method: string, pathTemplate: string, isAuthInfra = false): GridRoute => ({
  routeKey: `${ORIGIN} ${method.toUpperCase()} ${pathTemplate}`,
  origin: ORIGIN,
  method: method.toUpperCase(),
  pathTemplate,
  authSchemes: ['cookie'],
  isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase()),
  isAuthInfra,
  authoritative: true,
})

test('1: seedAuthenticatedBaselines 401/403 3-segment prefix circuit-breaker + Pass-2 reservation', async () => {
  const seenPaths: string[] = []
  const transport: MatrixSweepTransport = async req => {
    seenPaths.push(`${req.method} ${req.path}`)
    if (req.path.startsWith('/api/v1/management/')) {
      return { status: 401, exchangeId: `ex_${seenPaths.length}`, headers: { 'content-type': 'application/json' }, bodyText: '{"error":"api_key_required"}' }
    }
    if (req.path.startsWith('/api/v2/management/')) {
      return { status: 403, exchangeId: `ex_${seenPaths.length}`, headers: { 'content-type': 'application/json' }, bodyText: '{"error":"forbidden"}' }
    }
    if (req.path === '/api/auth/session') {
      return {
        status: 200, exchangeId: `ex_${seenPaths.length}`, headers: { 'content-type': 'application/json' },
        bodyText: JSON.stringify({ user: { id: 'usr_a_1001', environmentId: 'cme1234567890abcd', organizationId: 'cmo1234567890abcd' } }),
      }
    }
    if (req.path === '/api/v1/environments/cme1234567890abcd/surveys') {
      return {
        status: 200, exchangeId: `ex_${seenPaths.length}`, headers: { 'content-type': 'application/json' },
        bodyText: JSON.stringify({ data: [{ id: 'cms999888777666aa', environmentId: 'cme1234567890abcd' }] }),
      }
    }
    return { status: 404, exchangeId: `ex_${seenPaths.length}`, headers: { 'content-type': 'application/json' }, bodyText: '{"error":"not_found"}' }
  }

  // 10 API-key management routes under /api/v1/management/* + 8 under /api/v2/management/* + 18 filler Pass-1 routes
  // that would starve Pass 2 without the prefix circuit-breaker and Pass-2 reservation.
  const routes: GridRoute[] = [
    ...Array.from({ length: 10 }, (_, i) => makeRoute('GET', `/api/v1/management/resource${i}`)),
    ...Array.from({ length: 8 }, (_, i) => makeRoute('GET', `/api/v2/management/resource${i}`)),
    ...Array.from({ length: 18 }, (_, i) => makeRoute('GET', `/api/v1/other${i}/list`)),
    makeRoute('GET', '/api/v1/environments/:environmentId/surveys/:surveyId'),
  ]
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const catalog = new WireTemplateCatalog()

  const res = await seedAuthenticatedBaselines({
    transport, routes, principals: PRINCIPALS, allowedOrigins: [ORIGIN], wireCatalog: catalog, personaLedger: ledger,
  })

  const v1MgmtCalls = seenPaths.filter(p => p.startsWith('GET /api/v1/management/'))
  const v2MgmtCalls = seenPaths.filter(p => p.startsWith('GET /api/v2/management/'))
  assert.equal(v1MgmtCalls.length, 2, `expected /api/v1/management prefix to trip after 2 consecutive 401s, got ${v1MgmtCalls.length}`)
  assert.equal(v2MgmtCalls.length, 2, `expected /api/v2/management prefix to trip after 2 consecutive 403s, got ${v2MgmtCalls.length}`)
  assert.ok(seenPaths.includes('GET /'), 'Pass-2 must probe GET / even when routes.length > 1')
  assert.ok(seenPaths.includes('GET /api/auth/session'), 'Pass-2 reserved allowance must run session fallback even when Pass 1 hits its cap')
  assert.ok(seenPaths.includes('GET /api/v1/environments/cme1234567890abcd/surveys'), 'Pass-2 must materialize nested App Router collection')
  assert.ok(ledger.list().some(e => e.resourceId === 'cms999888777666aa'), 'Pass-2 nested survey ID must land in PersonaObjectLedger')
  assert.ok(res.attempted <= 32, `default cap must be respected (<= 32), got ${res.attempted}`)
})

test('2: SSR 307 Location & 2xx finalUrl parent-ID harvesting into PersonaObjectLedger (and ignoring /auth/login redirects)', async () => {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })

  // Authenticated 307 Location harvests environmentId
  const envHits = ledger.ingestRedirectOrPathIds({
    origin: ORIGIN, urlOrPath: '/environments/cme1234567890abcd/surveys', ownerPersona: 'org-a:owner', status: 307,
  })
  assert.equal(envHits.length, 1)
  assert.equal(envHits[0]!.entityKind, 'environment')
  assert.equal(envHits[0]!.fieldName, 'environmentId')
  assert.equal(envHits[0]!.resourceId, 'cme1234567890abcd')
  assert.equal(envHits[0]!.tenant, 'org-a')

  // Multi-parent same-origin absolute URL harvests both organizationId + projectId
  const multiHits = ledger.ingestRedirectOrPathIds({
    origin: ORIGIN,
    urlOrPath: `${ORIGIN}/organizations/cmo9876543210wxyz/projects/cmp1122334455aabb/settings`,
    ownerPersona: 'org-a:owner',
    status: 302,
  })
  assert.equal(multiHits.length, 2)
  assert.ok(multiHits.some(e => e.fieldName === 'organizationId' && e.resourceId === 'cmo9876543210wxyz'))
  assert.ok(multiHits.some(e => e.fieldName === 'projectId' && e.resourceId === 'cmp1122334455aabb'))

  // 2xx finalUrl harvests workspaceId + teamId
  const wsHits = ledger.ingestRedirectOrPathIds({
    origin: ORIGIN,
    urlOrPath: `${ORIGIN}/workspaces/ws_org_a_101/teams/tm_org_a_202/overview`,
    ownerPersona: 'org-a:owner',
    status: 200,
  })
  assert.equal(wsHits.length, 2)
  assert.ok(wsHits.some(e => e.fieldName === 'workspaceId' && e.resourceId === 'ws_org_a_101'))
  assert.ok(wsHits.some(e => e.fieldName === 'teamId' && e.resourceId === 'tm_org_a_202'))

  // Unauthenticated / auth / login / cross-origin / 4xx / non-ID segments MUST be ignored
  const rejectedCases = [
    { urlOrPath: '/auth/login?callbackUrl=%2Fenvironments%2Fcme9999999999xxxx', ownerPersona: 'org-a:owner', status: 307 },
    { urlOrPath: '/login/environments/cme9999999999xxxx', ownerPersona: 'org-a:owner', status: 302 },
    { urlOrPath: '/signin?next=/projects/cmp9999999999xxxx', ownerPersona: 'org-a:owner', status: 302 },
    { urlOrPath: '/signup', ownerPersona: 'org-a:owner', status: 302 },
    { urlOrPath: '/api/auth/signin', ownerPersona: 'org-a:owner', status: 302 },
    { urlOrPath: 'https://evil.example/environments/cme8888888888xxxx', ownerPersona: 'org-a:owner', status: 302 },
    { urlOrPath: '/environments/cme7777777777xxxx/surveys', ownerPersona: 'anon', status: 307 },
    { urlOrPath: '/environments/cme6666666666xxxx/surveys', ownerPersona: 'org-a:owner', status: 401 },
    { urlOrPath: '/environments/new', ownerPersona: 'org-a:owner', status: 200 },
  ]
  for (const tc of rejectedCases) {
    assert.deepEqual(ledger.ingestRedirectOrPathIds({ origin: ORIGIN, ...tc }), [], `must ignore ${JSON.stringify(tc)}`)
  }

  // End-to-end seedAuthenticatedBaselines with routes.length > 1: GET / -> 307 Location unlocks Pass-2 surveys seed
  const e2eLedger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const e2eCatalog = new WireTemplateCatalog()
  const seen: string[] = []
  const routes: GridRoute[] = [
    makeRoute('GET', '/'),
    makeRoute('GET', '/api/v1/environments/:environmentId/surveys'),
    makeRoute('GET', '/api/v1/environments/:environmentId/surveys/:surveyId'),
    makeRoute('DELETE', '/api/v1/environments/:environmentId/surveys/:surveyId'),
  ]
  const seedRes = await seedAuthenticatedBaselines({
    transport: async (req): Promise<MatrixSweepHttpResponse> => {
      seen.push(`${req.method} ${req.path}`)
      if (req.method === 'GET' && req.path === '/') {
        return { status: 307, exchangeId: 'ex_root', headers: { Location: '/environments/cme_redirect_1001/surveys' } }
      }
      if (req.method === 'GET' && req.path === '/api/v1/environments/cme_redirect_1001/surveys') {
        return {
          status: 200, exchangeId: 'ex_surveys', headers: { 'content-type': 'application/json' },
          bodyText: JSON.stringify({ data: [{ id: 'cms_survey_2002', environmentId: 'cme_redirect_1001' }] }),
        }
      }
      return { status: 404, exchangeId: 'ex_404', headers: { 'content-type': 'application/json' }, bodyText: '{}' }
    },
    routes, principals: PRINCIPALS, allowedOrigins: [ORIGIN], wireCatalog: e2eCatalog, personaLedger: e2eLedger,
  })
  assert.ok(seen.includes('GET /'), 'GET / must be probed even when routes.length > 1')
  assert.ok(seen.includes('GET /api/v1/environments/cme_redirect_1001/surveys'), 'redirect-harvested environmentId must materialize Pass-2 nested collection')
  assert.ok(e2eLedger.list().some(e => e.fieldName === 'environmentId' && e.resourceId === 'cme_redirect_1001'))
  assert.ok(e2eLedger.list().some(e => e.resourceId === 'cms_survey_2002'))
  assert.ok(seedRes.succeeded >= 2)
})

test('3: Next.js App Router nested routes plan > 20 slots (DELETE, /invite, REST read exemplar, secondary-FK read & REST POST fallback) with 0 clean-twin FP', async () => {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const catalog = new WireTemplateCatalog()

  ledger.ingestRedirectOrPathIds({
    origin: ORIGIN,
    urlOrPath: '/organizations/cmo_org_a_1001/projects/cmp_proj_a_1002/environments/cme_env_a_1003/surveys',
    ownerPersona: 'org-a:owner',
    status: 307,
  })
  ledger.record({ resourceId: 'cms_srv_a_2001', entityKind: 'survey', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin: ORIGIN })
  ledger.record({ resourceId: 'cmw_wh_a_2002', entityKind: 'webhook', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin: ORIGIN })
  ledger.record({ resourceId: 'cmt_tag_a_2003', entityKind: 'tag', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin: ORIGIN })
  ledger.record({ resourceId: 'cmd_doc_a_2004', entityKind: 'document', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin: ORIGIN })
  ledger.record({ resourceId: 'cmm_mem_a_2005', entityKind: 'member', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin: ORIGIN })

  // Record an entity-bearing REST read exemplar AND a static root exemplar
  catalog.record({
    origin: ORIGIN, method: 'GET', path: '/api/v1/environments/cme_env_a_1003/displays/cmd_disp_3001',
    responseStatus: 200, responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 'cmd_disp_3001', environmentId: 'cme_env_a_1003' }),
    personaLabel: 'org-a:owner',
  })
  catalog.record({
    origin: ORIGIN, method: 'GET', path: '/api/v1/me',
    responseStatus: 200, responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ ok: true }),
    personaLabel: 'org-a:owner',
  })

  const routes: GridRoute[] = [
    // Nested App Router GETs
    makeRoute('GET', '/api/v1/environments/:environmentId/surveys'),
    makeRoute('GET', '/api/v1/environments/:environmentId/surveys/:surveyId'),
    makeRoute('GET', '/api/v1/environments/:environmentId/surveys/:surveyId/responses'),
    makeRoute('GET', '/api/v1/environments/:environmentId/surveys/:surveyId/summary'),
    makeRoute('GET', '/api/v1/environments/:environmentId/action-classes'),
    makeRoute('GET', '/api/v1/environments/:environmentId/tags'),
    makeRoute('GET', '/api/v1/environments/:environmentId/tags/:tagId'),
    makeRoute('GET', '/api/v1/environments/:environmentId/webhooks'),
    makeRoute('GET', '/api/v1/environments/:environmentId/webhooks/:webhookId'),
    makeRoute('GET', '/api/v1/environments/:environmentId/segments'),
    makeRoute('GET', '/api/v1/environments/:environmentId/attribute-classes'),
    makeRoute('GET', '/api/v1/environments/:environmentId/integrations'),
    makeRoute('GET', '/api/v1/environments/:environmentId/people'),
    makeRoute('GET', '/api/v1/organizations/:organizationId/projects'),
    makeRoute('GET', '/api/v1/organizations/:organizationId/teams'),
    makeRoute('GET', '/api/v1/organizations/:organizationId/members'),
    makeRoute('GET', '/api/v1/projects/:projectId/environments'),
    // DELETE & privileged mutations including /invite and non-privileged /share
    makeRoute('DELETE', '/api/v1/environments/:environmentId/surveys/:surveyId'),
    makeRoute('DELETE', '/api/v1/environments/:environmentId/webhooks/:webhookId'),
    makeRoute('DELETE', '/api/v1/environments/:environmentId/tags/:tagId'),
    makeRoute('DELETE', '/api/v1/organizations/:organizationId/members/:memberId'),
    makeRoute('POST', '/api/v1/organizations/:organizationId/invites'),
    makeRoute('PATCH', '/api/v1/organizations/:organizationId/billing'),
    makeRoute('POST', '/api/v1/organizations/:organizationId/api-keys'),
    makeRoute('POST', '/api/v1/documents/:documentId/share'),
    // REST POST create routes for secondary-FK fallback
    makeRoute('POST', '/api/v1/environments/:environmentId/surveys'),
    makeRoute('POST', '/api/v1/environments/:environmentId/webhooks'),
    makeRoute('POST', '/api/v1/surveys'),
  ]

  const plan = buildMatrixSweepPlan({ catalog, ledger, routes, maxSlots: 60 })
  assert.ok(plan.slots.length > 20, `expected > 20 planned slots on App Router surface, got ${plan.slots.length}`)

  // DELETE routes planned as intra_tenant_role_premise
  assert.ok(
    plan.slots.some(s => s.kind === 'intra_tenant_role_premise' && s.request.method === 'DELETE' && s.request.path === '/api/v1/environments/cme_env_a_1003/surveys/cms_srv_a_2001'),
    'DELETE /api/v1/environments/:environmentId/surveys/:surveyId must be planned as intra_tenant_role_premise',
  )
  // /invite NOT suppressed by SHARE_ONLY_RE
  assert.ok(
    plan.slots.some(s => s.kind === 'intra_tenant_role_premise' && s.request.path === '/api/v1/organizations/cmo_org_a_1001/invites'),
    'POST /api/v1/organizations/:organizationId/invites must NOT be suppressed by SHARE_ONLY_RE',
  )
  // Non-privileged /share IS still suppressed
  assert.ok(
    !plan.slots.some(s => s.request.path.includes('/share')),
    'non-privileged /share route must remain suppressed by SHARE_ONLY_RE',
  )
  // Entity-bearing REST read exemplar planned; static root /api/v1/me NOT planned
  assert.ok(
    plan.slots.some(s => s.kind === 'cross_tenant_primary_id' && s.request.path === '/api/v1/environments/cme_env_a_1003/displays/cmd_disp_3001'),
    'entity-bearing REST read exemplar must produce a cross_tenant_primary_id slot',
  )
  assert.ok(
    !plan.slots.some(s => s.request.path === '/api/v1/me'),
    'static root REST exemplar /api/v1/me must NOT produce a cross_tenant_primary_id slot',
  )
  // Secondary-FK REST POST create fallback works when parent entry has primary fieldName='id'
  const idOnlyLedger = new PersonaObjectLedger({ principals: PRINCIPALS })
  idOnlyLedger.record({ resourceId: 'env_primary_id_9001', entityKind: 'environment', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest', origin: ORIGIN })
  const restPostPlan = buildMatrixSweepPlan({
    ledger: idOnlyLedger,
    routes: [makeRoute('POST', '/api/v1/surveys')],
  })
  assert.ok(
    restPostPlan.slots.some(s => s.kind === 'cross_tenant_secondary_fk' && s.request.path === '/api/v1/surveys' && s.request.body?.includes('env_primary_id_9001')),
    'REST POST route must fall back to pickVictimEntry(parentEntity, victimEntries, false) for secondary-FK create slots',
  )

  // Clean twin execution: every cross-tenant & low-priv request denied with 403 -> 0 anomalies (0 FP)
  const cleanRes = await executeMatrixSweep({
    enabled: true,
    allowedOrigins: [ORIGIN],
    routes,
    principals: PRINCIPALS,
    wireCatalog: catalog,
    personaLedger: ledger,
    transport: async req => ({
      status: req.principalId === 'org-a:owner' ? 200 : 403,
      exchangeId: 'ex_clean',
      headers: { 'content-type': 'application/json' },
      bodyText: req.principalId === 'org-a:owner' ? JSON.stringify({ id: 'ok_1' }) : '{"error":"forbidden"}',
    }),
  })
  assert.equal(cleanRes.anomaliesFound, 0, 'clean twin must yield 0 anomalies')
  assert.equal(cleanRes.seededObjectsCount, ledger.list().length)
  assert.equal(cleanRes.enrichedRoutesCount, routes.length)
})

test('4: seededObjectsCount & enrichedRoutesCount emitted as non-null numbers in formatMatrixSweepSummary & runOption7MatrixSweepPipeline', async () => {
  const tel = formatMatrixSweepSummary({
    sweepId: 'v10-matrix-sweep:test123',
    slotsPlanned: 25,
    slotsExecuted: 22,
    anomaliesFound: 2,
    leadsProduced: [],
    confirmedCount: 1,
    seededObjectsCount: 7,
    enrichedRoutesCount: 48,
    elapsedMs: 120,
    aborted: false,
  }, ORIGIN)
  assert.equal(tel.fact.data.seededObjectsCount, 7)
  assert.equal(tel.fact.data.enrichedRoutesCount, 48)
  assert.ok(tel.note.includes('seeded=7'))
  assert.ok(tel.note.includes('routes=48'))

  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const catalog = new WireTemplateCatalog()
  const routes: GridRoute[] = [
    makeRoute('GET', '/api/v1/environments/:environmentId/surveys'),
    makeRoute('GET', '/api/v1/environments/:environmentId/surveys/:surveyId'),
  ]
  const pipe = await runOption7MatrixSweepPipeline({
    allowedOrigins: [ORIGIN],
    routes,
    principals: PRINCIPALS,
    wireCatalog: catalog,
    personaLedger: ledger,
    transport: async (req): Promise<MatrixSweepHttpResponse> => {
      if (req.principalId === 'org-a:owner' && req.method === 'GET' && req.path === '/') {
        return { status: 307, exchangeId: 'ex_r', headers: { location: '/environments/cme_pipe_1001/surveys' } }
      }
      if (req.principalId === 'org-a:owner' && req.method === 'GET' && req.path === '/api/v1/environments/cme_pipe_1001/surveys') {
        return { status: 200, exchangeId: 'ex_s', headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify({ data: [{ id: 'cms_pipe_2002', environmentId: 'cme_pipe_1001' }] }) }
      }
      return { status: 403, exchangeId: 'ex_d', headers: { 'content-type': 'application/json' }, bodyText: '{"error":"forbidden"}' }
    },
  })
  assert.equal(typeof pipe.result.seededObjectsCount, 'number')
  assert.ok((pipe.result.seededObjectsCount ?? 0) >= 2, `expected seededObjectsCount >= 2, got ${pipe.result.seededObjectsCount}`)
  assert.equal(pipe.result.enrichedRoutesCount, routes.length)
  assert.equal(pipe.telemetry.fact.data.seededObjectsCount, pipe.result.seededObjectsCount)
  assert.equal(pipe.telemetry.fact.data.enrichedRoutesCount, routes.length)
})

test('5: --no-llm v9-cutover-helper forwards runtimeServerActions into extractPolicyModel + executeMatrixSweep and emits non-null seededObjectsCount/enrichedRoutesCount', async t => {
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })

  const seenNextActions: string[] = []
  const server = createServer((req, res) => {
    const nextAction = req.headers['next-action']
    if (typeof nextAction === 'string') seenNextActions.push(nextAction)
    if (req.method === 'GET' && req.url === '/') {
      res.writeHead(307, { Location: '/environments/cme_nollm_1001/surveys' })
      res.end()
      return
    }
    if (req.method === 'GET' && req.url === '/environments/cme_nollm_1001/surveys') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end('<html><body>Surveys</body></html>')
      return
    }
    res.writeHead(403, { 'content-type': 'application/json' })
    res.end('{"error":"forbidden"}')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

  const dir = mkdtempSync(join(tmpdir(), 'kovo-v10-oss-slots-nollm-'))
  t.after(() => { rmSync(dir, { recursive: true, force: true }) })
  const storage = new Store(dir)
  t.after(() => storage.close())
  const broker = new RequestBroker()
  const personaAuth = new PersonaAuthManager()
  const canaryBroker = new CanaryBroker({ storage })

  const { run: approved } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [origin],
    tier: 3,
    personas: [
      { handle: 'org-a:owner', roleLabel: 'owner', authKind: 'bearer', secret: 'tok_owner_a_secret_1234' },
      { handle: 'org-a:member', roleLabel: 'member', authKind: 'bearer', secret: 'tok_member_a_secret_1234' },
      { handle: 'org-b:owner', roleLabel: 'owner', authKind: 'bearer', secret: 'tok_owner_b_secret_1234' },
    ],
    goal: 'V10 OSS matrix slots seam parity & telemetry test',
  })

  // Create a minimal Next.js Server Action repo with one guarded owner action and one unguarded privileged sibling action
  const repoMount = join(projectReposDir(dir, approved.projectId), 'nextapp')
  mkdirSync(join(repoMount, 'app', 'settings'), { recursive: true })
  writeFileSync(join(repoMount, 'app', 'settings', 'actions.ts'), [
    `'use server'`,
    `export async function updateOrganizationBilling(orgId: string) {`,
    `  await requireOrgOwner(orgId)`,
    `  return { ok: true }`,
    `}`,
    `export async function deleteOrganizationAction(orgId: string) {`,
    `  return db.organization.delete({ where: { id: orgId } })`,
    `}`,
    `export async function rotateApiKeyAction(orgId: string) {`,
    `  return db.apiKey.update({ where: { orgId }, data: { rotated: true } })`,
    `}`,
  ].join('\n'))
  void cpSync

  // Persist Phase-0 runtime server action fact so loadRuntimeServerActionsFromStorage finds it
  const actionId = 'a1b2c3d4e5f60718293a4b5c6d7e8f9011223344'
  const seedWorker = storage.makeWorker(approved, 'discovery', approved.candidates[0], 'Phase-0 seed', 'Seed runtime server action')
  storage.addFact(approved, seedWorker, {
    kind: 'note',
    origin,
    summary: 'Runtime Next.js Server Action rotateApiKeyAction',
    data: {
      subkind: 'next_server_actions',
      origin,
      actions: [{ actionId, exportName: 'rotateApiKeyAction', pageRoute: '/settings', origin }],
    },
  })

  const events: Array<{ kind: string; detail?: Record<string, unknown> }> = []
  storage.onRunEvent(approved.id, ev => { events.push({ kind: ev.kind, ...(ev.detail ? { detail: ev.detail } : {}) }) })

  const summary = await runV10MatrixSweepNoLlm(
    {
      storage, broker, personaAuth, canaryBroker,
      maxDurationMs: 15_000, profiles: [], signal: new AbortController().signal,
      permitted: () => true,
    },
    approved,
    { [KOVO_V10_MATRIX_SWEEP_ENV]: '1', KOVO_V10_POLICY_LEADS: '1' },
  )

  assert.equal(typeof summary.sweep.seededObjectsCount, 'number')
  assert.ok((summary.sweep.seededObjectsCount ?? 0) >= 1, `expected redirect-seeded environmentId in seededObjectsCount, got ${summary.sweep.seededObjectsCount}`)
  assert.equal(typeof summary.sweep.enrichedRoutesCount, 'number')
  assert.ok((summary.sweep.enrichedRoutesCount ?? 0) >= 1)
  assert.ok(seenNextActions.includes(actionId), `expected --no-llm executeMatrixSweep to dispatch Next-Action ${actionId}, saw ${JSON.stringify(seenNextActions)}`)

  const facts = storage.listFacts(approved.id, { limit: 100 })
  const msFact = facts.find(f => f.data && typeof f.data === 'object' && f.data.event === 'v10.matrix_sweep.completed')
  assert.ok(msFact, 'must persist v10.matrix_sweep.completed fact')
  assert.equal(typeof msFact.data?.seededObjectsCount, 'number')
  assert.equal(typeof msFact.data?.enrichedRoutesCount, 'number')

  const msEvent = events.find(e => e.kind === 'v10.matrix_sweep.completed')
  assert.ok(msEvent, 'must emit v10.matrix_sweep.completed event')
  assert.equal(typeof msEvent.detail?.seededObjectsCount, 'number')
  assert.equal(typeof msEvent.detail?.enrichedRoutesCount, 'number')
})
