/**
 * V10 General Header-Carried Tenant Context Swapping (`x-team-id`, `x-org-id`, `x-workspace-id`, etc.).
 *
 * Covers:
 *   1. `PersonaObjectLedger` tenant-context header allowlist recording, secret/auth rejection,
 *      32-entry cap per persona, `WireExemplar` harvesting, and entity-kind derivation.
 *   2. `extractStaticTenantHeaders` bounded scan across `src/` / `packages/` / `apps/` (TS/JS/RB/PY)
 *      with adjacent route hints and skip-dir enforcement.
 *   3. `planTenantHeaderSwapSlots` + `buildMatrixSweepPlan` wiring: skips equal values
 *      (`victimVal === attackerVal`), honors the scaled slot budget and remaining `maxSlots` bounds.
 *   4. Loopback E2E (`executeMatrixSweep` + untouched `confirmMatrixSweepAnomalies` -> `tenancy_canary`):
 *      - Vulnerable twin (trusts `x-team-id` without membership check) confirms `>= 1` finding.
 *      - Clean twin (`403` on mismatched `x-team-id`) produces `0` anomalies & `0` confirmed (`0` FP).
 *      - Header-ignoring clean twin (`200` returning caller's own team) produces `0` anomalies & `0` confirmed (`0` FP).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  buildMatrixSweepPlan,
  executeMatrixSweep,
  type MatrixSweepPersona,
  type MatrixSweepTransport,
} from '../src/server/engine/matrix-sweep.ts'
import { confirmMatrixSweepAnomalies } from '../src/server/engine/matrix-sweep-confirm.ts'
import {
  extractStaticTenantHeaders,
  planTenantHeaderSwapSlots,
} from '../src/server/engine/matrix-sweep-tenant-headers.ts'
import {
  MAX_TENANT_HEADERS_PER_PERSONA,
  PersonaObjectLedger,
} from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { resolveTenantHeaderSwapSlotBudget, TENANT_HEADER_SWAP_SLOT_BUDGET } from '../src/server/run-safety-budgets.ts'
import { WireTemplateCatalog, type WireExemplar } from '../src/server/engine/wire-template-catalog.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]

const TOKENS: Readonly<Record<string, string>> = {
  org_a_owner: 'tok_v10_hdr_org_a_owner',
  org_b_owner: 'tok_v10_hdr_org_b_owner',
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

function makeRoute(origin: string, method: string, pathTemplate: string): GridRoute {
  const m = method.toUpperCase()
  return {
    routeKey: `${origin} ${m} ${pathTemplate}`,
    origin,
    method: m,
    pathTemplate,
    authSchemes: ['cookie'],
    isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(m),
    isAuthInfra: false,
    authoritative: true,
  }
}

test('1: PersonaObjectLedger records only allowlisted non-secret tenant headers, caps at 32, and derives from entities', () => {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })

  const added = ledger.recordObservedTenantHeaders('org_a_owner', {
    'X-Team-Id': 'team_org_a_01',
    'x-org-id': 'org_alpha_100',
    'x-workspace-id': 'ws_a_55',
    authorization: 'Bearer secret_jwt_token_value',
    cookie: 'session=secret_cookie_123',
    'x-api-key': 'sk_live_0000000000000000000000',
    'x-auth-token': 'tok_should_never_be_stored',
    'x-csrf-token': 'csrf_should_never_be_stored',
    'x-tenant-id': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig',
    'x-project-id': 'Bearer should_be_rejected',
    'x-account-id': 'default',
  })

  assert.equal(added, 3)
  const stored = ledger.listTenantHeaders('org_a_owner')
  assert.deepEqual(
    stored.map(h => [h.headerName, h.value, h.source]),
    [
      ['x-org-id', 'org_alpha_100', 'observed_header'],
      ['x-team-id', 'team_org_a_01', 'observed_header'],
      ['x-workspace-id', 'ws_a_55', 'observed_header'],
    ],
  )
  assert.ok(!stored.some(h => /authorization|cookie|api-key|auth-token|csrf/i.test(h.headerName)))

  // Anonymous persona is ignored.
  assert.equal(ledger.recordObservedTenantHeaders('anon', { 'x-team-id': 'team_anon_1' }), 0)
  assert.deepEqual(ledger.listTenantHeaders('anon'), [])

  // WireExemplar requestHeaders ingestion works even when extractedEntityIds is empty.
  const wireEx: WireExemplar & { readonly requestHeaders: Readonly<Record<string, string>> } = {
    origin: 'http://127.0.0.1:4000',
    method: 'GET',
    path: '/api/trpc/recipient.suggestions.find',
    pathTemplate: '/api/trpc/recipient.suggestions.find',
    protocolHeaders: { xTrpcSource: 'nextjs-react' },
    redactedBodySkeleton: null,
    responseStatus: 200,
    extractedEntityIds: [],
    personaLabel: 'org_b_owner',
    requestHeaders: {
      'x-team-id': 'team_org_b_02',
      authorization: 'Bearer must_never_store',
      cookie: 'sid=must_never_store',
    },
  }
  ledger.hydrateFromWireExemplars([wireEx])
  assert.deepEqual(
    ledger.listTenantHeaders('org_b_owner').map(h => [h.headerName, h.value, h.source]),
    [['x-team-id', 'team_org_b_02', 'wire_exemplar']],
  )

  // Entity-kind derivation when staticHeaderNames are provided (`environment` -> `x-environment-id`).
  ledger.record({
    resourceId: 'env_org_a_9001',
    entityKind: 'environment',
    ownerPersona: 'org_a_owner',
    tenant: 'org-a',
    role: 'owner',
    fieldName: 'environmentId',
    mintSource: 'resource_harvest',
  })
  const withStatic = ledger.listTenantHeaders('org_a_owner', { staticHeaderNames: ['x-environment-id', 'x-team-id'] })
  assert.ok(withStatic.some(h => h.headerName === 'x-environment-id' && h.value === 'env_org_a_9001' && h.source === 'ledger_entity'))
  assert.ok(withStatic.some(h => h.headerName === 'x-team-id' && h.value === 'team_org_a_01' && h.source === 'observed_header'))

  // Cap enforcement: at most 32 tenant-header entries per persona.
  const capLedger = new PersonaObjectLedger({ principals: PRINCIPALS })
  for (let i = 1; i <= 40; i += 1) {
    capLedger.recordObservedTenantHeaders('org_a_owner', { 'x-team-id': `team_cap_${i}` })
  }
  assert.equal(capLedger.listTenantHeaders('org_a_owner').length, MAX_TENANT_HEADERS_PER_PERSONA)
})

test('2: extractStaticTenantHeaders scans src/packages/apps across TS/JS/RB/PY and ignores secrets & skip dirs', (t) => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-tenant-hdr-scan-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))

  mkdirSync(join(repoDir, 'packages', 'trpc'), { recursive: true })
  mkdirSync(join(repoDir, 'apps', 'web'), { recursive: true })
  mkdirSync(join(repoDir, 'src', 'controllers'), { recursive: true })
  mkdirSync(join(repoDir, 'src', 'tests'), { recursive: true })
  mkdirSync(join(repoDir, 'node_modules', 'pkg'), { recursive: true })

  writeFileSync(
    join(repoDir, 'packages', 'trpc', 'context.ts'),
    `export function createContext(req: Request) {
      const teamId = req.headers.get('x-team-id')
      const auth = req.headers.get('authorization')
      const route = '/api/trpc/recipient.suggestions.find'
      return { teamId, auth, route }
    }\n`,
  )
  writeFileSync(
    join(repoDir, 'apps', 'web', 'middleware.js'),
    `export function mw(req) { return req.headers['x-org-id'] || req.headers['x-api-key'] }\n`,
  )
  writeFileSync(
    join(repoDir, 'src', 'controllers', 'members_controller.rb'),
    `def index; tenant = request.headers['HTTP_X_TENANT_ID']; ws = request.headers['X-Workspace-Id']; end\n`,
  )
  writeFileSync(
    join(repoDir, 'src', 'views.py'),
    `def list_items(request):\n    env_id = request.META.get('HTTP_X_ENVIRONMENT_ID')\n    return env_id\n`,
  )
  // Must be ignored (skip dirs: tests/, node_modules/)
  writeFileSync(join(repoDir, 'src', 'tests', 'fixture.ts'), `const ignored = req.headers.get('x-account-id')\n`)
  writeFileSync(join(repoDir, 'node_modules', 'pkg', 'index.js'), `const ignored = req.headers['x-project-id']\n`)

  const res = extractStaticTenantHeaders(repoDir)
  assert.deepEqual(res.headers, ['x-environment-id', 'x-org-id', 'x-team-id', 'x-tenant-id', 'x-workspace-id'])
  assert.ok(res.filesScanned >= 4)
  const teamHint = res.hints.find(h => h.headerName === 'x-team-id')
  assert.ok(teamHint)
  assert.ok(teamHint.files.includes('packages/trpc/context.ts'))
  assert.ok(teamHint.routeHints.includes('/api/trpc/recipient.suggestions.find'))
})

test('3: planTenantHeaderSwapSlots skips identical values, produces distinct swap slots, and honors the scaled slot budget & maxSlots bounds', () => {
  const origin = 'http://127.0.0.1:4400'
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const victimOwner: MatrixSweepPersona = { persona: 'org_a_owner', tenant: 'org-a', role: 'owner', anonymous: false }
  const attackerOwner: MatrixSweepPersona = { persona: 'org_b_owner', tenant: 'org-b', role: 'owner', anonymous: false }

  // Same value across both personas -> MUST be skipped!
  ledger.recordObservedTenantHeaders('org_a_owner', { 'x-org-id': 'shared_org_99' })
  ledger.recordObservedTenantHeaders('org_b_owner', { 'x-org-id': 'shared_org_99' })
  // Only victim has x-workspace-id -> MUST be skipped (attacker value missing)!
  ledger.recordObservedTenantHeaders('org_a_owner', { 'x-workspace-id': 'ws_only_a' })

  const routes = Array.from({ length: 18 }, (_, i) => makeRoute(origin, 'GET', `/api/team/resource${i}`))
  routes.unshift(makeRoute(origin, 'GET', '/api/trpc/recipient.suggestions.find'))

  const emptySlots = planTenantHeaderSwapSlots({ ledger, routes, victimOwner, attackerOwner })
  assert.equal(emptySlots.length, 0, 'identical or single-sided tenant headers must never generate swap slots')

  // Distinct team IDs -> produces valid slots, bounded by the route-scaled swap slot budget (above its floor).
  ledger.recordObservedTenantHeaders('org_a_owner', { 'x-team-id': 'team_org_a_01' })
  ledger.recordObservedTenantHeaders('org_b_owner', { 'x-team-id': 'team_org_b_02' })

  const swapSlots = planTenantHeaderSwapSlots({ ledger, routes, victimOwner, attackerOwner })
  assert.equal(swapSlots.length, resolveTenantHeaderSwapSlotBudget(routes.length))
  assert.ok(swapSlots.length > TENANT_HEADER_SWAP_SLOT_BUDGET.floor, 'slot budget scales with candidate routes')
  for (const slot of swapSlots) {
    assert.equal(slot.oracleId, 'tenancy_canary')
    assert.equal(slot.kind, 'cross_tenant_primary_id')
    assert.equal(slot.attackerPersona, 'org_b_owner')
    assert.equal(slot.victimPersona, 'org_a_owner')
    assert.equal(slot.request.headers?.['x-team-id'], 'team_org_a_01')
    assert.deepEqual(slot.tenantHeaderSwap, {
      headerName: 'x-team-id',
      victimValue: 'team_org_a_01',
      attackerValue: 'team_org_b_02',
    })
  }
  assert.ok(swapSlots.some(s => s.request.path === '/api/trpc/recipient.suggestions.find'))

  // buildMatrixSweepPlan bounds tenant header swap slots to remaining maxSlots after primary slots.
  const plan = buildMatrixSweepPlan({
    ledger,
    routes,
    personas: [victimOwner, attackerOwner, { persona: 'anon', tenant: 'public', role: 'anon', anonymous: true }],
    maxSlots: 5,
  })
  assert.equal(plan.slots.length, 5)
  assert.ok(plan.slots.every(s => s.tenantHeaderSwap?.headerName === 'x-team-id'))
})

async function startTenantHeaderTwin(
  t: { after: (fn: () => void | Promise<void>) => void },
  mode: 'vulnerable' | 'clean_403' | 'clean_ignore',
): Promise<{ origin: string; observedTeamHeaders: string[] }> {
  interface Actor { readonly id: string; readonly tenant: string; readonly defaultTeamId: string }
  const actors: Readonly<Record<string, Actor>> = {
    [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', defaultTeamId: 'team_org_a_01' },
    [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', defaultTeamId: 'team_org_b_02' },
  }
  const contactsByTeam: Readonly<Record<string, readonly { id: string; email: string; organizationId: string; teamId: string }[]>> = {
    team_org_a_01: [
      { id: 'cnt_org_a_1001', email: 'alice.private.91f2@org-a.example', organizationId: 'org-a', teamId: 'team_org_a_01' },
    ],
    team_org_b_02: [
      { id: 'cnt_org_b_2001', email: 'bob.internal.44c8@org-b.example', organizationId: 'org-b', teamId: 'team_org_b_02' },
    ],
  }
  const suggestionsByTeam: Readonly<Record<string, readonly { id: string; email: string; name: string; organizationId: string; teamId: string }[]>> = {
    team_org_a_01: [
      { id: 'rcp_org_a_7001', email: 'ceo.secret.88a1@org-a.example', name: 'Alice OrgA', organizationId: 'org-a', teamId: 'team_org_a_01' },
    ],
    team_org_b_02: [
      { id: 'rcp_org_b_8002', email: 'ops.public.11b2@org-b.example', name: 'Bob OrgB', organizationId: 'org-b', teamId: 'team_org_b_02' },
    ],
  }
  const observedTeamHeaders: string[] = []

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const pathname = (req.url ?? '/').split('?')[0] ?? '/'
    const method = (req.method ?? 'GET').toUpperCase()
    const auth = req.headers.authorization
    const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (actors[auth.slice(7).trim()] ?? null) : null
    const rawHeaderTeam = typeof req.headers['x-team-id'] === 'string' ? req.headers['x-team-id'].trim() : ''
    if (rawHeaderTeam) observedTeamHeaders.push(`${actor?.id ?? 'anon'}:${rawHeaderTeam}:${pathname}`)

    if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })

    let effectiveTeamId = actor.defaultTeamId
    if (rawHeaderTeam) {
      if (mode === 'clean_403' && rawHeaderTeam !== actor.defaultTeamId) {
        return sendJson(res, 403, { error: 'forbidden_team_membership' })
      }
      if (mode === 'vulnerable') {
        effectiveTeamId = rawHeaderTeam
      }
      // In `clean_ignore`, caller-supplied `x-team-id` is ignored and caller's own `actor.defaultTeamId` is used.
    }

    if (method === 'GET' && pathname === '/api/trpc/recipient.suggestions.find') {
      const items = suggestionsByTeam[effectiveTeamId] ?? []
      return sendJson(res, 200, { result: { data: { json: { items } } } })
    }

    if (method === 'GET' && pathname === '/api/team/contacts') {
      const items = contactsByTeam[effectiveTeamId] ?? []
      return sendJson(res, 200, { items })
    }

    if (method === 'GET' && pathname.startsWith('/api/team/contacts/')) {
      const targetId = decodeURIComponent(pathname.slice('/api/team/contacts/'.length))
      const found = (contactsByTeam[effectiveTeamId] ?? []).find(m => m.id === targetId)
      if (!found) return sendJson(res, 404, { error: 'contact_not_found_in_team' })
      return sendJson(res, 200, found)
    }

    return sendJson(res, 404, { error: 'not_found' })
  })

  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  const port = (server.address() as { port: number }).port
  return { origin: `http://127.0.0.1:${port}`, observedTeamHeaders }
}

function makeLoopbackTransport(): MatrixSweepTransport {
  let seq = 0
  return async req => {
    const token = req.principalId ? TOKENS[req.principalId] : undefined
    const headers: Record<string, string> = { ...req.headers }
    if (token) headers.authorization = `Bearer ${token}`
    const response = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body: req.body } : {}),
    })
    const bodyText = await response.text()
    const respHeaders: Record<string, string> = {}
    response.headers.forEach((v, k) => { respHeaders[k] = v })
    return { status: response.status, exchangeId: `ex_thdr_${++seq}`, headers: respHeaders, bodyText }
  }
}

function makeTwinFixtures(origin: string): {
  routes: GridRoute[]
  ledger: PersonaObjectLedger
  catalog: WireTemplateCatalog
} {
  const routes: GridRoute[] = [
    makeRoute(origin, 'GET', '/api/trpc/recipient.suggestions.find'),
    makeRoute(origin, 'GET', '/api/team/contacts'),
    makeRoute(origin, 'GET', '/api/team/contacts/:id'),
  ]
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  // Seed team entity IDs for both personas (plus contact entity ID for victim); static scan maps `team` -> `x-team-id`.
  ledger.record({
    resourceId: 'team_org_a_01', entityKind: 'team', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner',
    fieldName: 'teamId', mintSource: 'resource_harvest', origin,
  })
  ledger.record({
    resourceId: 'team_org_b_02', entityKind: 'team', ownerPersona: 'org_b_owner', tenant: 'org-b', role: 'owner',
    fieldName: 'teamId', mintSource: 'resource_harvest', origin,
  })
  ledger.record({
    resourceId: 'cnt_org_a_1001', entityKind: 'contact', ownerPersona: 'org_a_owner', tenant: 'org-a', role: 'owner',
    fieldName: 'id', mintSource: 'resource_harvest', origin, sampleReadTemplate: 'GET /api/team/contacts/:id',
  })
  const catalog = new WireTemplateCatalog()
  return { routes, ledger, catalog }
}

test('4: Loopback E2E — vulnerable x-team-id twin confirms >= 1 via tenancy_canary; clean twins (403 & header-ignoring 200) produce 0 FP', async (t) => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-tenant-hdr-e2e-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  mkdirSync(join(repoDir, 'src', 'server'), { recursive: true })
  writeFileSync(
    join(repoDir, 'src', 'server', 'context.ts'),
    `export const getTeamId = (req: Request) => req.headers.get('x-team-id') // '/api/trpc/recipient.suggestions.find'\n`,
  )

  // --- Vulnerable twin ---
  const vuln = await startTenantHeaderTwin(t, 'vulnerable')
  const vulnFx = makeTwinFixtures(vuln.origin)
  const vulnTransport = makeLoopbackTransport()

  const vulnSweep = await executeMatrixSweep({
    allowedOrigins: [vuln.origin],
    routes: vulnFx.routes,
    principals: PRINCIPALS,
    transport: vulnTransport,
    wireCatalog: vulnFx.catalog,
    personaLedger: vulnFx.ledger,
    repoDir,
  })

  assert.ok(vulnSweep.anomaliesFound >= 2, `expected >= 2 cross-tenant header anomalies (tRPC + REST), got ${vulnSweep.anomaliesFound}`)
  const trpcAnom = (vulnSweep.anomalies ?? []).find(a => (a.path.split('?')[0] ?? a.path) === '/api/trpc/recipient.suggestions.find' && Boolean(a.slot.tenantHeaderSwap))
  const restAnom = (vulnSweep.anomalies ?? []).find(a => a.path === '/api/team/contacts/cnt_org_a_1001' && Boolean(a.slot.tenantHeaderSwap))
  assert.ok(trpcAnom, 'must detect x-team-id cross-tenant leak on GET /api/trpc/recipient.suggestions.find')
  assert.equal(trpcAnom.headers['x-team-id'], 'team_org_a_01')
  assert.ok(trpcAnom.variantRes.bodyText?.includes('ceo.secret.88a1@org-a.example'))
  assert.ok(restAnom, 'must detect x-team-id cross-tenant leak on GET /api/team/contacts/cnt_org_a_1001')
  assert.equal(restAnom.headers['x-team-id'], 'team_org_a_01')
  assert.ok(vuln.observedTeamHeaders.some(h => h.startsWith('org_b_owner:team_org_b_02:')), 'attacker baseline must send attacker team header')
  assert.ok(vuln.observedTeamHeaders.some(h => h.startsWith('org_a_owner:team_org_a_01:')), 'victim baseline must send victim team header')

  // Confirm through the untouched confirmation kernel (`confirmMatrixSweepAnomalies` -> `tenancy_canary`).
  const vulnConf = await confirmMatrixSweepAnomalies({
    anomalies: vulnSweep.anomalies ?? [],
    leadsProduced: vulnSweep.leadsProduced,
    transport: vulnTransport,
    principals: PRINCIPALS,
    allowedOrigins: [vuln.origin],
    routes: vulnFx.routes,
    wireCatalog: vulnFx.catalog,
    personaLedger: vulnFx.ledger,
    repoDir,
  })
  assert.ok(vulnConf.confirmed.length >= 1, `expected >= 1 kernel-confirmed finding on vulnerable twin, got ${vulnConf.confirmed.length} (rejected: ${vulnConf.rejectedReasons.join(', ')})`)
  assert.equal(vulnConf.confirmed[0]!.oracleId, 'tenancy_canary')

  // --- Clean twin (403 Forbidden on cross-team x-team-id) ---
  const clean403 = await startTenantHeaderTwin(t, 'clean_403')
  const clean403Fx = makeTwinFixtures(clean403.origin)
  const clean403Transport = makeLoopbackTransport()

  const clean403Sweep = await executeMatrixSweep({
    allowedOrigins: [clean403.origin],
    routes: clean403Fx.routes,
    principals: PRINCIPALS,
    transport: clean403Transport,
    wireCatalog: clean403Fx.catalog,
    personaLedger: clean403Fx.ledger,
    repoDir,
  })
  assert.equal(clean403Sweep.anomaliesFound, 0, 'clean 403 twin must produce 0 anomalies')

  const clean403Conf = await confirmMatrixSweepAnomalies({
    anomalies: clean403Sweep.anomalies ?? [],
    leadsProduced: clean403Sweep.leadsProduced,
    transport: clean403Transport,
    principals: PRINCIPALS,
    allowedOrigins: [clean403.origin],
    routes: clean403Fx.routes,
    wireCatalog: clean403Fx.catalog,
    personaLedger: clean403Fx.ledger,
    repoDir,
  })
  assert.equal(clean403Conf.confirmed.length, 0, 'clean 403 twin must have 0 confirmed (0 FP)')

  // --- Clean twin (ignores x-team-id, returns 200 with caller's own team data) ---
  const cleanIgnore = await startTenantHeaderTwin(t, 'clean_ignore')
  const cleanIgnoreFx = makeTwinFixtures(cleanIgnore.origin)
  const cleanIgnoreTransport = makeLoopbackTransport()

  const cleanIgnoreSweep = await executeMatrixSweep({
    allowedOrigins: [cleanIgnore.origin],
    routes: cleanIgnoreFx.routes,
    principals: PRINCIPALS,
    transport: cleanIgnoreTransport,
    wireCatalog: cleanIgnoreFx.catalog,
    personaLedger: cleanIgnoreFx.ledger,
    repoDir,
  })
  assert.equal(cleanIgnoreSweep.anomaliesFound, 0, 'header-ignoring clean twin must produce 0 anomalies')

  const cleanIgnoreConf = await confirmMatrixSweepAnomalies({
    anomalies: cleanIgnoreSweep.anomalies ?? [],
    leadsProduced: cleanIgnoreSweep.leadsProduced,
    transport: cleanIgnoreTransport,
    principals: PRINCIPALS,
    allowedOrigins: [cleanIgnore.origin],
    routes: cleanIgnoreFx.routes,
    wireCatalog: cleanIgnoreFx.catalog,
    personaLedger: cleanIgnoreFx.ledger,
    repoDir,
  })
  assert.equal(cleanIgnoreConf.confirmed.length, 0, 'header-ignoring clean twin must have 0 confirmed (0 FP)')
})
