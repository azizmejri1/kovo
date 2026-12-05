import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { MatrixTenancyCorroborationOutcome } from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import {
  buildMatrixSweepPlan, executeMatrixSweep, type MatrixSweepHttpResponse, type MatrixSweepSlot,
  type MatrixSweepTransport,
} from '../src/server/engine/matrix-sweep.ts'
import {
  confirmMatrixSweepAnomalies, confirmPreSweepSecondaryFkObligations, enrichMatrixSweepRoutes,
  runOption7MatrixSweepPipeline, seedAuthenticatedBaselines,
} from '../src/server/engine/matrix-sweep-confirm.ts'
import { planProtocolMatrixSlots } from '../src/server/engine/matrix-sweep-protocol-slots.ts'
import {
  extractNextChunkUrlsFromHtml, scanChunkUrlTokens, extractServerActionParamShapesFromRepo, extractServerActionRefsFromJs,
  hydrateServerActionBody, inferPagePathFromChunkUrl, MAX_NEXT_CHUNK_FETCHES,
} from '../src/server/engine/next-action-hydrate.ts'
import { PersonaObjectLedger, type PersonaObjectEntry } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org-a:owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org-a:member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'org-b:owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]

const makeRoute = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method.toUpperCase()} ${pathTemplate}`,
  origin,
  method: method.toUpperCase(),
  pathTemplate,
  authSchemes: ['bearer'],
  isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase()),
  isAuthInfra: false,
  authoritative: true,
})

const makeEntry = (overrides: Partial<PersonaObjectEntry> & { resourceId: string; entityKind: string; fieldName: string }): PersonaObjectEntry => ({
  ownerPersona: 'org-a:owner',
  tenant: 'org-a',
  role: 'owner',
  mintSource: 'resource_harvest',
  origin: 'http://127.0.0.1:4321',
  ...overrides,
})

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function makeLoopbackTransport(): MatrixSweepTransport {
  let seq = 0
  return async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId && req.principalId !== 'anon') headers['x-test-actor'] = req.principalId
    const res = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body: req.body } : {}),
      redirect: 'manual',
    })
    const bodyText = await res.text()
    const outHeaders: Record<string, string> = {}
    res.headers.forEach((v, k) => { outHeaders[k] = v })
    return {
      status: res.status,
      exchangeId: `ex_na_${++seq}`,
      headers: outHeaders,
      bodyText,
    } satisfies MatrixSweepHttpResponse
  }
}

test('1: extractServerActionRefsFromJs parses webpack, turbopack, direct, and registerServerReference bundles', () => {
  const idA = '7f3a9b1c2d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a'
  const idB = '00112233445566778899aabbccddeeff0011223344'
  const idC = 'abcdef0123456789abcdef0123456789abcdef01'
  const idD = 'fedcba9876543210fedcba9876543210fedcba98'
  const bundle = [
    `var a=(0,r.createServerReference)("${idA.toUpperCase()}",(0,r.callServer),void 0,(0,r.findSourceMapURL),"createApiKeyAction");`,
    `var dup=createServerReference("${idA}",callServer,void 0,findSourceMapURL,"createApiKeyAction");`,
    `const b=(0,__TURBOPACK__imported__module__$5b$app$5d$.createServerReference)('${idB}',n.callServer,void 0,n.findSourceMapURL,'deleteWebhookAction');`,
    `export const c=createServerReference("${idC}",fn,void 0,fn,"updateOrganizationRole");`,
    `registerServerReference(inviteMemberAction,"${idD}","inviteMemberAction");`,
    `createServerReference("not-a-hex-hash",fn,void 0,fn,"ignoredAction");`,
  ].join('\n')

  const refs = extractServerActionRefsFromJs(bundle)
  assert.deepEqual(refs, [
    { actionId: idA, actionName: 'createApiKeyAction' },
    { actionId: idB, actionName: 'deleteWebhookAction' },
    { actionId: idC, actionName: 'updateOrganizationRole' },
    { actionId: idD, actionName: 'inviteMemberAction' },
  ])
})

test('2: extractNextChunkUrlsFromHtml prioritizes app chunks, skips vendor/cross-origin chunks, and keeps the full chunk map within budget', () => {
  const origin = 'http://127.0.0.1:4321'
  const extraChunks = Array.from({ length: 16 }, (_, i) => `<script src="/_next/static/chunks/page-${i}.js"></script>`).join('')
  const html = `
    <html><head>
      <script src="/_next/static/chunks/webpack-abc123.js"></script>
      <script src="/_next/static/chunks/framework-def456.js"></script>
      <script src="/_next/static/chunks/main-app-999.js"></script>
      <script src="https://evil.example/_next/static/chunks/app/evil/page-1.js"></script>
      <script src="${origin}/_next/static/chunks/app/(dashboard)/settings/page-xyz.js"></script>
      <script src="/_next/static/chunks/app-page.js"></script>
      ${extraChunks}
    </head></html>
  `
  const urls = extractNextChunkUrlsFromHtml(html, origin)
  // full same-origin app chunk map (16 extra + app page + app-page.js), bounded by the scaled budget, never a 12-cap
  assert.equal(urls.length, 18)
  assert.ok(urls.length <= MAX_NEXT_CHUNK_FETCHES)
  assert.equal(urls[0], '/_next/static/chunks/app/(dashboard)/settings/page-xyz.js')
  assert.ok(urls.includes('/_next/static/chunks/app-page.js'))
  assert.ok(urls.every(u => !u.includes('webpack-') && !u.includes('framework-') && !u.includes('main-app-') && !u.includes('evil')))
  assert.equal(inferPagePathFromChunkUrl('/_next/static/chunks/app/(dashboard)/settings/page-xyz.js'), '/settings')
})

test('3: extractServerActionParamShapesFromRepo & hydrateServerActionBody handle object, positional, and wrapped "use server" actions', t => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-na-shapes-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  mkdirSync(join(repoDir, 'app', 'dashboard'), { recursive: true })
  mkdirSync(join(repoDir, 'app', 'non-server'), { recursive: true })

  writeFileSync(join(repoDir, 'app', 'dashboard', 'actions.ts'), `'use server'
import { z } from 'zod'

interface UpdateSurveyInput {
  surveyId: string
  environmentId: string
  title: string
}

const ZCreateWebhookInput = z.object({
  organizationId: z.string(),
  url: z.string(),
  name: z.string(),
})

export async function createApiKeyAction({ environmentId, label }: { environmentId: string; label: string }) {
  return { environmentId, label }
}

export async function updateSurveyAction(input: UpdateSurveyInput) {
  return input
}

export async function moveDocumentAction(id: string, projectId: string, data: { title: string }) {
  return { id, projectId, data }
}

export const createWebhookAction = authenticatedActionClient.schema(ZCreateWebhookInput).action(async ({ parsedInput }) => parsedInput)

export async function getEnvironmentAction(environmentId: string) {
  return { environmentId }
}
`, 'utf8')

  writeFileSync(join(repoDir, 'app', 'non-server', 'helper.ts'), `
export async function createIgnoredHelper({ environmentId }: { environmentId: string }) { return environmentId }
`, 'utf8')

  const shapes = extractServerActionParamShapesFromRepo(repoDir)
  assert.ok(!shapes.some(s => s.actionName === 'createIgnoredHelper'), 'must skip files without "use server" directive')

  const apiKeyShape = shapes.find(s => s.actionName === 'createApiKeyAction')
  assert.ok(apiKeyShape)
  assert.equal(apiKeyShape.paramKind, 'object')
  assert.deepEqual(apiKeyShape.fkFields, ['environmentId'])
  assert.equal(apiKeyShape.isMutating, true)
  assert.equal(apiKeyShape.inferredPagePath, '/dashboard')

  const surveyShape = shapes.find(s => s.actionName === 'updateSurveyAction')
  assert.ok(surveyShape)
  assert.equal(surveyShape.paramKind, 'object')
  assert.deepEqual(surveyShape.fkFields, ['surveyId', 'environmentId'])

  const moveShape = shapes.find(s => s.actionName === 'moveDocumentAction')
  assert.ok(moveShape)
  assert.equal(moveShape.paramKind, 'positional')
  assert.deepEqual(moveShape.fkFields, ['projectId'])
  assert.equal(moveShape.isMutating, true)

  const webhookShape = shapes.find(s => s.actionName === 'createWebhookAction')
  assert.ok(webhookShape)
  assert.equal(webhookShape.paramKind, 'object')
  assert.deepEqual(webhookShape.fkFields, ['organizationId'])

  const readShape = shapes.find(s => s.actionName === 'getEnvironmentAction')
  assert.ok(readShape)
  assert.equal(readShape.isMutating, false)

  const victimEntries: PersonaObjectEntry[] = [
    makeEntry({ resourceId: 'env_org_a_1001', entityKind: 'environment', fieldName: 'environmentId' }),
    makeEntry({ resourceId: 'proj_org_a_2001', entityKind: 'project', fieldName: 'projectId' }),
    makeEntry({ resourceId: 'doc_org_a_3001', entityKind: 'document', fieldName: 'id' }),
  ]
  const attackerEntries: PersonaObjectEntry[] = [
    makeEntry({ ownerPersona: 'org-b:owner', tenant: 'org-b', resourceId: 'doc_org_b_9001', entityKind: 'document', fieldName: 'id' }),
  ]

  // Object arg hydration
  const hydObj = hydrateServerActionBody(apiKeyShape, victimEntries, attackerEntries)
  assert.equal(hydObj.secondaryFkField, 'environmentId')
  assert.equal(hydObj.victimEntityKind, 'environment')
  assert.equal(hydObj.victimFkId, 'env_org_a_1001')
  assert.deepEqual(JSON.parse(hydObj.body), [{ environmentId: 'env_org_a_1001', label: 'kovo_qa_key' }])

  // Positional arg hydration: attacker primary `id` + victim parent FK `projectId` + nested object placeholder
  const hydPos = hydrateServerActionBody(moveShape, victimEntries, attackerEntries)
  assert.equal(hydPos.secondaryFkField, 'projectId')
  assert.equal(hydPos.victimFkId, 'proj_org_a_2001')
  assert.deepEqual(JSON.parse(hydPos.body), ['doc_org_b_9001', 'proj_org_a_2001', { title: 'kovo_qa_probe' }])

  // Canary injection preserves secondary FK
  const hydCanary = hydrateServerActionBody(apiKeyShape, victimEntries, attackerEntries, { canary: 'kovo_tc_0123456789abcdef0123456789abcdef' })
  assert.deepEqual(JSON.parse(hydCanary.body), [{ environmentId: 'env_org_a_1001', label: 'kovo_tc_0123456789abcdef0123456789abcdef' }])
})

test('4: planProtocolMatrixSlots hydrates Next.js Server Action bodies, plans both RBAC + secondary_fk_write slots, and supports up to 16 actions', () => {
  const origin = 'http://127.0.0.1:4321'
  const routes = [makeRoute(origin, 'POST', '/dashboard')]
  const victimEntries = [makeEntry({ resourceId: 'env_org_a_1001', entityKind: 'environment', fieldName: 'environmentId' })]
  const discoveredServerActions = Array.from({ length: 18 }, (_, i) => ({
    origin,
    actionId: `${i.toString(16).padStart(2, '0')}${'a'.repeat(38)}`,
    exportName: `createApiKey${i}Action`,
    pagePath: '/dashboard',
  }))
  const serverActionShapes = discoveredServerActions.map(a => ({
    actionName: a.exportName!,
    file: 'app/dashboard/actions.ts',
    paramKind: 'object' as const,
    paramNames: ['environmentId', 'label'],
    fkFields: ['environmentId'],
    stringFields: ['label'],
    isMutating: true,
    inferredPagePath: '/dashboard',
  }))

  const slots: MatrixSweepSlot[] = []
  planProtocolMatrixSlots({
    sdlOperations: [],
    routes,
    victimEntries,
    victimTenant: 'org-a',
    crossAttacker: { persona: 'org-b:owner', tenant: 'org-b', role: 'owner', anonymous: false },
    intraActor: { persona: 'org-a:member', tenant: 'org-a', role: 'member', anonymous: false },
    discoveredServerActions,
    serverActionShapes,
    slots,
  })

  const rbacSlots = slots.filter(s => s.kind === 'intra_tenant_role_premise' && s.request.transport === 'next-action')
  const fkSlots = slots.filter(s => s.kind === 'cross_tenant_secondary_fk' && s.request.transport === 'next-action')
  assert.equal(rbacSlots.length, 18, 'lossless planner (C7: MAX_NEXT_ACTION_MUT deleted) must plan all 18 eligible RBAC slots')
  assert.equal(fkSlots.length, 18, 'must plan all 18 cross-tenant secondary-FK Next.js Server Action slots (no count cap)')
  assert.equal(fkSlots[0]!.mode, 'secondary_fk_write')
  assert.ok(fkSlots[0]!.reason.includes('secondaryFkField=environmentId'))
  assert.ok(fkSlots[0]!.reason.includes('victimEntityKind=environment'))
  assert.deepEqual(JSON.parse(fkSlots[0]!.request.body!), [{ environmentId: 'env_org_a_1001', label: 'kovo_qa_key' }])
  assert.deepEqual(JSON.parse(rbacSlots[0]!.request.body!), [{ environmentId: 'env_org_a_1001', label: 'kovo_qa_key' }])
})

test('5: Loopback Next.js App Router E2E (Vulnerable vs Clean Twin, 0 FP): chunk discovery -> body/FK hydration -> untouched secondary_fk_write kernel confirmation (agentic + --no-llm)', async t => {
  const createKeyActionId = '7f3a9b1c2d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a'
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-na-e2e-repo-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  mkdirSync(join(repoDir, 'app', 'dashboard'), { recursive: true })
  writeFileSync(join(repoDir, 'app', 'dashboard', 'actions.ts'), `'use server'
export async function createApiKeyAction(input: { environmentId: string; label: string }) {
  return input
}
`, 'utf8')

  const runScenario = async (mode: 'vulnerable' | 'clean', flow: 'agentic' | 'no_llm') => {
    interface KeyRec { id: string; environmentId: string; label: string; ownerTenant: string }
    const keys: KeyRec[] = []
    let keySeq = 0
    const fetchedChunks: string[] = []
    const observedActionBodies: string[] = []

    const actorOf = (req: IncomingMessage): { id: string; tenant: string; role: string } | null => {
      const h = req.headers['x-test-actor']
      const id = typeof h === 'string' ? h : ''
      const role = id.endsWith(':owner') ? 'owner' : 'member'
      if (id.startsWith('org-a:')) return { id, tenant: 'org-a', role }
      if (id.startsWith('org-b:')) return { id, tenant: 'org-b', role }
      return null
    }
    const sendJson = (res: ServerResponse, status: number, payload: unknown) => {
      res.statusCode = status
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify(payload))
    }

    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)

        if (method === 'GET' && pathOnly === '/') {
          res.statusCode = 200
          res.setHeader('content-type', 'text/html; charset=utf-8')
          res.end(`<!doctype html><html><head>
            <script src="/_next/static/chunks/webpack-vendor.js"></script>
            <script src="/_next/static/chunks/app-page.js"></script>
          </head><body>Dashboard</body></html>`)
          return
        }
        if (method === 'GET' && pathOnly.startsWith('/_next/static/chunks/')) {
          fetchedChunks.push(pathOnly)
          res.statusCode = 200
          res.setHeader('content-type', 'application/javascript')
          if (pathOnly === '/_next/static/chunks/app-page.js') {
            res.end(`(self.webpackChunk=self.webpackChunk||[]).push([[1],{1:function(e,t,r){t.createApiKeyAction=(0,r.createServerReference)("${createKeyActionId}",(0,r.callServer),void 0,(0,r.findSourceMapURL),"createApiKeyAction")}}]);`)
          } else {
            res.end('// vendor')
          }
          return
        }
        if (method === 'GET' && pathOnly === '/api/environments') {
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          const envs = actor.tenant === 'org-a'
            ? [{ id: 'env_org_a_1001', name: 'Org A Prod' }]
            : [{ id: 'env_org_b_2002', name: 'Org B Prod' }]
          return sendJson(res, 200, { environments: envs })
        }
        if (method === 'GET' && pathOnly === '/api/api-keys') {
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          return sendJson(res, 200, { apiKeys: keys.filter(k => k.ownerTenant === actor.tenant) })
        }
        if (method === 'POST' && pathOnly === '/dashboard') {
          const nextAction = typeof req.headers['next-action'] === 'string' ? req.headers['next-action'].trim().toLowerCase() : ''
          if (nextAction !== createKeyActionId) return sendJson(res, 404, { error: 'action_not_found' })
          const raw = await readBody(req)
          observedActionBodies.push(raw)
          res.setHeader('content-type', 'text/x-component')
          if (!actor) {
            res.statusCode = 401
            res.end('0:{"ok":false,"error":"UNAUTHENTICATED"}\n')
            return
          }
          let parsed: unknown
          try { parsed = JSON.parse(raw) } catch { res.statusCode = 400; res.end('0:{"error":"bad_json"}\n'); return }
          if (!Array.isArray(parsed) || !parsed[0] || typeof parsed[0] !== 'object') {
            res.statusCode = 400
            res.end('0:{"error":"expected_action_args_array"}\n')
            return
          }
          const arg0 = parsed[0] as Record<string, unknown>
          const environmentId = typeof arg0.environmentId === 'string' ? arg0.environmentId : ''
          const label = typeof arg0.label === 'string' ? arg0.label : (typeof arg0.name === 'string' ? arg0.name : '')
          if (!environmentId || !label) {
            res.statusCode = 400
            res.end('0:{"error":"missing_fields"}\n')
            return
          }
          const envOwner = environmentId === 'env_org_a_1001' ? 'org-a' : environmentId === 'env_org_b_2002' ? 'org-b' : null
          if (!envOwner) {
            res.statusCode = 404
            res.end('0:{"error":"env_not_found"}\n')
            return
          }
          if (mode === 'clean' && (envOwner !== actor.tenant || actor.role !== 'owner')) {
            res.statusCode = 403
            res.end('0:{"ok":false,"error":"FORBIDDEN"}\n')
            return
          }
          const rec: KeyRec = { id: `key_rec_${++keySeq}_${actor.tenant}`, environmentId, label, ownerTenant: actor.tenant }
          keys.push(rec)
          res.statusCode = 200
          res.end(`0:${JSON.stringify(rec)}\n`)
          return
        }
        sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
    const transport = makeLoopbackTransport()
    const baseRoutes: GridRoute[] = [
      makeRoute(origin, 'GET', '/'),
      makeRoute(origin, 'GET', '/api/environments'),
      makeRoute(origin, 'GET', '/api/api-keys'),
      makeRoute(origin, 'POST', '/dashboard'),
    ]
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    const catalog = new WireTemplateCatalog()
    const confirmed: MatrixTenancyCorroborationOutcome[] = []

    if (flow === 'agentic') {
      const pipe = await runOption7MatrixSweepPipeline({
        allowedOrigins: [origin],
        routes: baseRoutes,
        principals: PRINCIPALS,
        transport,
        wireCatalog: catalog,
        personaLedger: ledger,
        repoDir,
        onConfirmed: o => { confirmed.push(o); return { findingId: `f_${confirmed.length}`, created: true } },
      })
      return { confirmed, confirmedCount: pipe.result.confirmedCount ?? 0, anomaliesFound: pipe.result.anomaliesFound, fetchedChunks, observedActionBodies, ledger, routes: baseRoutes }
    }

    // `--no-llm` flow (mirrors `v9-cutover-helper.ts` WITHOUT passing runtimeServerActions or repoDir -> pure black-box chunk discovery too!)
    const routes = enrichMatrixSweepRoutes({ baseRoutes, primaryOrigin: origin })
    const seedRes = await seedAuthenticatedBaselines({ transport, routes, principals: PRINCIPALS, allowedOrigins: [origin], wireCatalog: catalog, personaLedger: ledger })
    assert.ok(seedRes.discoveredServerActions?.some(a => a.actionId === createKeyActionId && a.exportName === 'createApiKeyAction'),
      `--no-llm seeder must discover createApiKeyAction hash from JS chunk, got ${JSON.stringify(seedRes.discoveredServerActions)}`)
    const preConf = await confirmPreSweepSecondaryFkObligations({
      transport, principals: PRINCIPALS, allowedOrigins: [origin], routes, wireCatalog: catalog, personaLedger: ledger,
      onConfirmed: o => { confirmed.push(o); return { findingId: `f_${confirmed.length}`, created: true } },
    })
    const plan = buildMatrixSweepPlan({ catalog, ledger, routes, maxSlots: 60 })
    assert.ok(plan.slots.some(s => s.kind === 'cross_tenant_secondary_fk' && s.request.transport === 'next-action' && s.request.body?.includes('env_org_a_1001')),
      'buildMatrixSweepPlan must plan hydrated cross_tenant_secondary_fk Next-Action slot via routes bridge in --no-llm mode')
    const sweep = await executeMatrixSweep({
      allowedOrigins: [origin], routes, principals: PRINCIPALS, transport, wireCatalog: catalog, personaLedger: ledger,
    })
    const conf = await confirmMatrixSweepAnomalies({
      anomalies: sweep.anomalies ?? [], leadsProduced: sweep.leadsProduced, transport, principals: PRINCIPALS, allowedOrigins: [origin], routes, wireCatalog: catalog, personaLedger: ledger,
      preConfirmedOpKeys: preConf.confirmedOpKeys,
      onConfirmed: o => { confirmed.push(o); return { findingId: `f_${confirmed.length}`, created: true } },
    })
    return { confirmed, confirmedCount: preConf.confirmed.length + conf.confirmed.length, anomaliesFound: sweep.anomaliesFound, fetchedChunks, observedActionBodies, ledger, routes }
  }

  for (const flow of ['agentic', 'no_llm'] as const) {
    const vuln = await runScenario('vulnerable', flow)
    assert.ok(vuln.fetchedChunks.includes('/_next/static/chunks/app-page.js'), `${flow}: must fetch app-page.js chunk`)
    assert.ok(!vuln.fetchedChunks.includes('/_next/static/chunks/webpack-vendor.js'), `${flow}: must skip vendor webpack chunk`)
    assert.ok(vuln.observedActionBodies.some(b => b.includes('env_org_a_1001')), `${flow}: must hydrate victim environmentId into Next-Action JSON array body`)
    assert.ok(vuln.confirmedCount >= 1, `${flow} vulnerable twin must confirm >= 1 secondary_fk_write finding, got ${vuln.confirmedCount}`)
    assert.ok(vuln.confirmed.some(c => c.oracleId === 'tenancy_canary' && c.verdict && 'mode' in c.verdict && c.verdict.mode === 'secondary_fk_write' && c.path === '/dashboard'),
      `${flow} vulnerable twin must confirm via untouched tenancy_canary secondary_fk_write on POST /dashboard, got ${JSON.stringify(vuln.confirmed.map(c => ({ o: c.oracleId, m: c.verdict && 'mode' in c.verdict ? c.verdict.mode : null, p: c.path })))}`)

    const clean = await runScenario('clean', flow)
    assert.equal(clean.confirmedCount, 0, `${flow} clean twin returning 403 must yield 0 confirmed (0 FP)`)
    assert.equal(clean.confirmed.length, 0, `${flow} clean twin must emit 0 confirmed outcomes (0 FP)`)
    assert.equal(clean.anomaliesFound, 0, `${flow} clean twin must yield 0 anomalies (0 FP)`)
  }
})

test('NAH-1: chunk URL extraction is linear on adversarial marker repetitions and matches the legacy regex semantics', () => {
  const origin = 'http://127.0.0.1:4321'
  const adversarial = '/_next/static/chunks/'.repeat(24_000)
  for (const html of [adversarial, `${adversarial}x.js`, `https://a${adversarial}`]) {
    const started = performance.now()
    extractNextChunkUrlsFromHtml(html, origin)
    const elapsed = performance.now() - started
    assert.ok(elapsed < 50, `chunk scan took ${elapsed.toFixed(1)}ms on a ${html.length}-char adversarial page`)
  }
  // Behavior parity with the retired regex on ordinary markup (relative, absolute, query, case, .json tail).
  const legacy = /(?:https?:\/\/[^"'`<>\\\s]+)?\/_next\/static\/chunks\/[^"'`<>\\\s]+\.js(?:\?[^"'`<>\\\s]*)?/gi
  const sample = [
    '<script src="/_next/static/chunks/app/page-1.js?v=2"></script>',
    `<link href='${origin}/_next/static/chunks/app/a/layout-9.js'>`,
    '<script src=/_NEXT/static/chunks/Upper.JS></script>',
    '"/_next/static/chunks/data.json"',
    'x=/_next/static/chunks/.js y=/_next/static/chunks/a.jsx',
    '"https:///_next/static/chunks/b.js"',
  ].join('\n')
  assert.deepEqual(scanChunkUrlTokens(sample), sample.match(legacy) ?? [])
})
