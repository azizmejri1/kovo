/**
 * Council 24 Pass 1: `$0` Autorize Replayer, 4-Gate Fail-Closed Classifier, Untouched-Kernel Confirmer,
 * Headless Fallback, and `PersonaObjectLedger.ingestCapturedFrame` — vulnerable + patched clean-twin loopback suite.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import { confirmAutorizeAnomalies } from '../src/server/engine/autorize-confirm.ts'
import {
  classifyAutorizeReplay,
  type AutorizeArmObservation,
} from '../src/server/engine/autorize-diff.ts'
import {
  executeAutorizeReplay,
  type AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import type { WorldSetupTransport } from '../src/server/engine/engine-types.ts'
import { getRunCanaryRegistry, type RunEntityFactory } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { runStaticObligationSweep } from '../src/server/engine/static-obligation-sweep.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org_a_owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_a_member',
    tenantId: 'org-a',
    role: 'member',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_b_owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'anon',
    tenantId: 'public',
    role: 'anon',
    privilegeTier: 'anon',
    authState: 'unverified',
    multiTenant: false,
  },
]

const TOKEN_BY_PERSONA: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-org-a-owner',
  org_a_member: 'tok-org-a-member',
  org_b_owner: 'tok-org-b-owner',
}

interface Actor {
  readonly id: string
  readonly tenant: string
  readonly role: string
}
const ACTOR_BY_TOKEN: Readonly<Record<string, Actor>> = {
  'tok-org-a-owner': { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
  'tok-org-a-member': { id: 'org_a_member', tenant: 'org-a', role: 'member' },
  'tok-org-b-owner': { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
}

type TwinMode = 'vulnerable' | 'clean'

async function startAutorizeTwin(t: test.TestContext, mode: TwinMode): Promise<{ origin: string }> {
  const invoices = new Map<string, { id: string; tenant: string; title: string; amount: number }>([
    [
      'inv_a_1001',
      { id: 'inv_a_1001', tenant: 'org-a', title: 'Alpha Q4 Contract', amount: 42000 },
    ],
    ['inv_b_2002', { id: 'inv_b_2002', tenant: 'org-b', title: 'Beta Q4 Contract', amount: 18500 }],
  ])
  const notes = new Map<string, { id: string; tenant: string; title: string }>([
    ['note_a_9001', { id: 'note_a_9001', tenant: 'org-a', title: 'Initial Victim Note' }],
    ['note_b_9002', { id: 'note_b_9002', tenant: 'org-b', title: 'Initial Attacker Note' }],
  ])
  const readBody = (req: IncomingMessage): Promise<string> =>
    new Promise(resolve => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(Buffer.from(c)))
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    })
  const sendJson = (res: ServerResponse, status: number, payload: unknown): void => {
    const body = JSON.stringify(payload)
    res.writeHead(status, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(body),
    })
    res.end(body)
  }

  const server = createServer(async (req, res) => {
    const method = (req.method ?? 'GET').toUpperCase()
    const path = (req.url ?? '/').split('?')[0] ?? '/'
    const auth = String(req.headers.authorization ?? '')
      .replace(/^Bearer\s+/i, '')
      .trim()
    const actor = ACTOR_BY_TOKEN[auth] ?? null

    if (method === 'GET' && path === '/api/public-catalog') {
      return sendJson(res, 200, {
        plans: [
          { id: 'plan-free', name: 'Free' },
          { id: 'plan-pro', name: 'Pro' },
        ],
      })
    }
    if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })

    // 1. Cross-tenant detail read (list anchor: GET /api/invoices; detail: GET /api/invoices/:id)
    if (method === 'GET' && path === '/api/invoices') {
      const rows = [...invoices.values()].filter(i => i.tenant === actor.tenant)
      return sendJson(res, 200, { items: rows })
    }
    const invMatch = /^\/api\/invoices\/([^/]+)$/.exec(path)
    if (method === 'GET' && invMatch) {
      const row = invoices.get(invMatch[1]!)
      if (!row) return sendJson(res, 404, { error: 'not_found' })
      if (mode === 'clean' && row.tenant !== actor.tenant)
        return sendJson(res, 403, { error: 'forbidden' })
      return sendJson(res, 200, row)
    }

    // 2. Tenant-header swap (GET /api/tenant-reports honors x-tenant-id when vulnerable; ignores it on clean twin)
    if (method === 'GET' && path === '/api/tenant-reports') {
      const hdr = String(req.headers['x-tenant-id'] ?? '').trim()
      const effectiveTenant = mode === 'vulnerable' && hdr ? hdr : actor.tenant
      const rows = [...invoices.values()]
        .filter(i => i.tenant === effectiveTenant)
        .map(i => ({ id: i.id, tenantId: i.tenant, title: i.title }))
      return sendJson(res, 200, { tenant: effectiveTenant, reports: rows })
    }

    // 3. Cross-tenant write + causal readback (PATCH /api/notes/:id -> GET /api/notes/:id)
    const noteMatch = /^\/api\/notes\/([^/]+)$/.exec(path)
    if (noteMatch) {
      const row = notes.get(noteMatch[1]!)
      if (!row) return sendJson(res, 404, { error: 'not_found' })
      if (method === 'GET') {
        if (row.tenant !== actor.tenant) return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, row)
      }
      if (method === 'PATCH') {
        if (mode === 'clean' && row.tenant !== actor.tenant)
          return sendJson(res, 403, { error: 'forbidden' })
        const raw = await readBody(req)
        const parsed = raw ? (JSON.parse(raw) as { title?: string }) : {}
        if (typeof parsed.title === 'string') row.title = parsed.title
        return sendJson(res, 200, row)
      }
    }

    // 4. Intra-tenant privileged read (GET /api/admin/audit-settings)
    if (method === 'GET' && path === '/api/admin/audit-settings') {
      if (mode === 'clean' && actor.role !== 'owner')
        return sendJson(res, 403, { error: 'owner_required' })
      return sendJson(res, 200, {
        tenant: actor.tenant,
        retentionDays: 365,
        webhookSigningMode: 'strict',
        auditSinkId: `sink-${actor.tenant}-01`,
      })
    }

    // 5. Intra-tenant redacted read (same-tenant member gets redacted projection -> FIELD_REDACTED_CLEAN)
    if (method === 'GET' && path === '/api/org/billing-overview') {
      if (actor.role === 'owner') {
        return sendJson(res, 200, {
          tenant: actor.tenant,
          plan: 'enterprise',
          stripeCustomerId: `cus_${actor.tenant}_999`,
          taxId: 'US-99-887766',
          billingEmail: `billing@${actor.tenant}.test`,
          invoiceLimit: 500,
        })
      }
      return sendJson(res, 200, { tenant: actor.tenant, plan: 'enterprise' })
    }

    return sendJson(res, 404, { error: 'not_found' })
  })

  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address()
  assert.ok(addr && typeof addr === 'object')
  t.after(() => server.close())
  return { origin: `http://127.0.0.1:${addr.port}` }
}

function makeLoopbackTransport(): AutorizeReplayTransport {
  let seq = 0
  return async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.persona && TOKEN_BY_PERSONA[req.persona]) {
      headers.authorization = `Bearer ${TOKEN_BY_PERSONA[req.persona]}`
    }
    const res = await fetch(`${req.origin}${req.pathAndQuery}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD'
        ? { body: req.body }
        : {}),
    })
    const text = await res.text()
    const responseHeaders: Record<string, string> = {}
    res.headers.forEach((v, k) => {
      responseHeaders[k.toLowerCase()] = v
    })
    return {
      status: res.status,
      responseHeaders,
      responseBody: text,
      hostExchangeId: `ex-az-${++seq}`,
    }
  }
}

function makeTestPersonas(origin: string): ReadonlyMap<string, ResolvedPersona> {
  return new Map<string, ResolvedPersona>(
    PRINCIPALS.filter(p => p.role !== 'anon').map(p => [
      p.id,
      {
        id: p.id,
        handle: p.id,
        tenantRef: p.tenantId,
        loginConfig: { email: `${p.id}@${p.tenantId}.test` },
        originAllowlist: [origin],
      } as unknown as ResolvedPersona,
    ]),
  )
}

function makeTestEntityFactory(
  runId: string,
  origin: string,
  ledger: PersonaObjectLedger,
  transport: AutorizeReplayTransport,
): RunEntityFactory {
  const setupTransport: WorldSetupTransport = async req => {
    const res = await transport({
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.path,
      headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(req.principalId ? { persona: req.principalId } : {}),
    })
    if (!res) return { status: 0, exchangeId: '', headers: {}, bodyText: '' }
    return {
      status: res.status,
      exchangeId: res.hostExchangeId,
      headers: res.responseHeaders,
      bodyText: res.responseBody,
    }
  }
  return getRunCanaryRegistry(runId).createFactory({
    ledger,
    allowedOrigins: [origin],
    transport: setupTransport,
  })
}

async function seedCapturedTraffic(
  origin: string,
  vault: CapturedWireVault,
  ledger: PersonaObjectLedger,
  transport: AutorizeReplayTransport,
): Promise<void> {
  const capture = async (
    persona: string,
    method: string,
    path: string,
    headers: Record<string, string> = { accept: 'application/json' },
    body?: string,
  ) => {
    const res = await transport({
      origin,
      method,
      pathAndQuery: path,
      headers,
      ...(body !== undefined ? { body } : {}),
      persona,
    })
    assert.ok(res)
    const frame = vault.record({
      origin,
      method,
      path,
      requestHeaders: headers,
      ...(body !== undefined ? { requestBody: body } : {}),
      responseStatus: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      personaLabel: persona,
      hostExchangeId: res.hostExchangeId,
    })
    if (frame) ledger.ingestCapturedFrame(frame)
  }
  // Victim owner captures: list + detail + tenant-header + mutation + causal readback + admin read + redacted read + public
  await capture('org_a_owner', 'GET', '/api/invoices')
  await capture('org_a_owner', 'GET', '/api/invoices/inv_a_1001')
  await capture('org_a_owner', 'GET', '/api/tenant-reports', {
    accept: 'application/json',
    'x-tenant-id': 'org-a',
  })
  await capture('org_b_owner', 'GET', '/api/tenant-reports', {
    accept: 'application/json',
    'x-tenant-id': 'org-b',
  })
  await capture(
    'org_a_owner',
    'PATCH',
    '/api/notes/note_a_9001',
    { accept: 'application/json', 'content-type': 'application/json' },
    JSON.stringify({ title: 'Victim Owner Baseline Title' }),
  )
  await capture('org_a_owner', 'GET', '/api/notes/note_a_9001')
  await capture('org_a_owner', 'GET', '/api/admin/audit-settings')
  await capture('org_a_owner', 'GET', '/api/org/billing-overview')
  await capture('org_a_owner', 'GET', '/api/public-catalog')
}

describe('Council 24 Pass 1 — Autorize replay, 4-gate classifier, untouched kernel confirm', () => {
  test('vulnerable twin confirms cross-tenant read, tenant-header swap, cross-tenant write, and premise-backed RBAC; unpremised RBAC returns dossier only', async t => {
    const { origin } = await startAutorizeTwin(t, 'vulnerable')
    const transport = makeLoopbackTransport()
    const vault = new CapturedWireVault()
    const ledger = new PersonaObjectLedger()
    ledger.registerPrincipals(PRINCIPALS)
    await seedCapturedTraffic(origin, vault, ledger, transport)

    const replay = await executeAutorizeReplay({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      personas: makeTestPersonas(origin),
      allowedOrigins: [origin],
      transport,
    })
    const kinds = new Set(replay.anomalies.map(a => a.kind))
    assert.ok(
      kinds.has('ANOMALY_CROSS_TENANT_READ'),
      `expected cross-tenant read anomaly, got ${[...kinds]}`,
    )
    assert.ok(
      kinds.has('ANOMALY_TENANT_HEADER_SWAP'),
      `expected tenant-header swap anomaly, got ${[...kinds]}`,
    )
    assert.ok(
      kinds.has('ANOMALY_CROSS_TENANT_WRITE'),
      `expected cross-tenant write anomaly, got ${[...kinds]}`,
    )
    assert.ok(
      kinds.has('ANOMALY_INTRA_TENANT_RBAC'),
      `expected intra-tenant RBAC anomaly, got ${[...kinds]}`,
    )
    assert.ok(
      replay.vetoCounts.PUBLIC_OR_ANON >= 1,
      'public catalog must be vetoed as PUBLIC_OR_ANON',
    )
    assert.ok(
      replay.vetoCounts.FIELD_REDACTED_CLEAN >= 1,
      'redacted billing overview must be vetoed as FIELD_REDACTED_CLEAN',
    )

    // 1. Without host role premise: cross-tenant read, header swap, and write confirm; intra-tenant RBAC NEVER force-confirms.
    const noPremise = await confirmAutorizeAnomalies({
      anomalies: replay.anomalies,
      vault,
      principals: PRINCIPALS,
      transport,
      entityFactory: makeTestEntityFactory('run-az-vuln-nopremise', origin, ledger, transport),
      canaryRunId: 'run-az-vuln-nopremise',
    })
    assert.ok(
      noPremise.confirmed.some(
        c =>
          c.vulnClass === 'cross_tenant_data_access' && c.path.includes('/api/invoices/inv_a_1001'),
      ),
    )
    assert.ok(
      noPremise.confirmed.some(
        c => c.vulnClass === 'cross_tenant_data_access' && c.path.includes('/api/tenant-reports'),
      ),
    )
    assert.ok(
      noPremise.confirmed.some(
        c => c.vulnClass === 'cross_tenant_write' && c.path.includes('/api/notes/note_a_9001'),
      ),
    )
    assert.equal(
      noPremise.confirmed.some(c => c.oracleId === 'intra_tenant_rbac_bfla'),
      false,
      'unpremised RBAC must never force-confirm',
    )
    const unpremised = noPremise.dossiers.find(d => d.kind === 'ANOMALY_INTRA_TENANT_RBAC')
    assert.equal(unpremised?.status, 'unpremised_dossier')
    assert.equal(unpremised?.rejectedBy, 'missing_role_restriction_premise')

    // 2. With host-verified role premise: intra-tenant RBAC confirms through untouched kernel.
    const premises: readonly IntraTenantRolePremise[] = [
      {
        kind: 'whitebox_guard',
        hostVerified: true,
        operationKey: 'GET /api/admin/audit-settings',
        requiredRole: 'owner',
        file: 'src/routes/admin.ts',
        line: 42,
        symbol: 'getAuditSettings',
        guardPattern: 'requireRole("owner")',
        scope: 'target',
        routeTemplate: '/api/admin/audit-settings',
      },
    ]
    const withPremise = await confirmAutorizeAnomalies({
      anomalies: replay.anomalies.filter(a => a.kind === 'ANOMALY_INTRA_TENANT_RBAC'),
      vault,
      principals: PRINCIPALS,
      transport,
      entityFactory: makeTestEntityFactory('run-az-vuln-premise', origin, ledger, transport),
      hostRolePremises: premises,
      canaryRunId: 'run-az-vuln-premise',
    })
    assert.equal(withPremise.confirmed.length, 1)
    assert.equal(withPremise.confirmed[0]!.oracleId, 'intra_tenant_rbac_bfla')
    assert.equal(withPremise.dossiers[0]!.status, 'confirmed')
  })

  test('clean twin produces 0 anomalies and 0 FP across all mechanisms', async t => {
    const { origin } = await startAutorizeTwin(t, 'clean')
    const transport = makeLoopbackTransport()
    const vault = new CapturedWireVault()
    const ledger = new PersonaObjectLedger()
    ledger.registerPrincipals(PRINCIPALS)
    await seedCapturedTraffic(origin, vault, ledger, transport)

    const replay = await executeAutorizeReplay({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      personas: makeTestPersonas(origin),
      allowedOrigins: [origin],
      transport,
    })
    assert.equal(
      replay.anomalies.filter(a => a.kind !== 'ANOMALY_INTRA_TENANT_RBAC').length,
      0,
      `clean twin must emit 0 cross-tenant anomalies, got ${JSON.stringify(replay.anomalies.map(a => a.kind))}`,
    )
    assert.equal(
      replay.anomalies.some(a => a.pathAndQuery === '/api/admin/audit-settings'),
      false,
      'clean twin denies member on /api/admin/audit-settings',
    )
    assert.ok(replay.vetoCounts.DENIED_CLEAN >= 1)
    assert.ok(replay.vetoCounts.SELF_SCOPED_CLEAN >= 1)
    assert.ok(replay.vetoCounts.PUBLIC_OR_ANON >= 1)

    const confirm = await confirmAutorizeAnomalies({
      anomalies: replay.anomalies,
      vault,
      principals: PRINCIPALS,
      transport,
      entityFactory: makeTestEntityFactory('run-az-clean', origin, ledger, transport),
      canaryRunId: 'run-az-clean',
      hostRolePremises: [
        {
          kind: 'whitebox_guard',
          hostVerified: true,
          operationKey: 'GET /api/admin/audit-settings',
          requiredRole: 'owner',
          file: 'src/routes/admin.ts',
          line: 42,
          symbol: 'getAuditSettings',
          guardPattern: 'requireRole("owner")',
          scope: 'target',
          routeTemplate: '/api/admin/audit-settings',
        },
      ],
    })
    assert.equal(confirm.confirmed.length, 0, 'clean twin must have 0 FP across all mechanisms')
  })

  test('classifier vetoes SHARED_STATIC_CLEAN and replayer enforces SESSION_DESTRUCTIVE_RE + assertNoCrossTenantSelfGrant', async () => {
    const vault = new CapturedWireVault()
    const frame = vault.record({
      origin: 'https://app.test',
      method: 'GET',
      path: '/api/reference/countries',
      requestHeaders: { accept: 'application/json' },
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ countries: [{ code: 'US', name: 'United States' }] }),
      personaLabel: 'org_a_owner',
      hostExchangeId: 'ex-ref-1',
    })
    assert.ok(frame)
    const obs = (status: number, body: string, id: string): AutorizeArmObservation => ({
      arm: 'cross_victim_ctx',
      persona: 'org_b_owner',
      tenant: 'org-b',
      role: 'owner',
      method: 'GET',
      pathAndQuery: '/api/reference/countries',
      requestHeaders: { accept: 'application/json' },
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: body,
      hostExchangeId: id,
    })
    const identical = JSON.stringify({ countries: [{ code: 'US', name: 'United States' }] })
    const diff = classifyAutorizeReplay({
      frame,
      victimTenant: 'org-a',
      variant: obs(200, identical, 'ex-v'),
      anon: {
        ...obs(401, '{"error":"unauth"}', 'ex-a'),
        arm: 'anon_ctrl',
        persona: 'anon',
        tenant: 'public',
        role: 'anon',
      },
      ownCtx: { ...obs(200, identical, 'ex-o'), arm: 'cross_own_ctx' },
      victimLedgerIds: new Set(['inv-a-1001']),
    })
    assert.equal(diff.outcome, 'vetoed')
    assert.equal(diff.veto, 'SHARED_STATIC_CLEAN')

    // Destructive + self-grant frames must never be replayed.
    const guardVault = new CapturedWireVault()
    guardVault.record({
      origin: 'https://app.test',
      method: 'POST',
      path: '/api/auth/logout',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ reason: 'done' }),
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"ok":true}',
      personaLabel: 'org_a_owner',
    })
    guardVault.record({
      origin: 'https://app.test',
      method: 'POST',
      path: '/api/members/invite',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ email: 'owner@org-a.test', note: 'welcome' }),
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"ok":true}',
      personaLabel: 'org_a_owner',
    })
    const personas = new Map<string, ResolvedPersona>([
      [
        'org_a_owner',
        {
          id: 'org_a_owner',
          handle: 'org_a_owner',
          tenantRef: 'org-a',
          loginConfig: { email: 'owner@org-a.test' },
          originAllowlist: ['https://app.test'],
        } as unknown as ResolvedPersona,
      ],
      [
        'org_b_owner',
        {
          id: 'org_b_owner',
          handle: 'org_b_owner',
          tenantRef: 'org-b',
          loginConfig: { email: 'owner@org-b.test' },
          originAllowlist: ['https://app.test'],
        } as unknown as ResolvedPersona,
      ],
    ])
    let sent = 0
    const guardLedger = new PersonaObjectLedger({ principals: PRINCIPALS })
    const guardRes = await executeAutorizeReplay({
      vault: guardVault,
      personaLedger: guardLedger,
      principals: PRINCIPALS.filter(p => p.id !== 'org_a_member'),
      personas,
      allowedOrigins: ['https://app.test'],
      transport: async () => {
        sent += 1
        return { status: 200, responseHeaders: {}, responseBody: '{}', hostExchangeId: 'ex-g' }
      },
    })
    assert.equal(guardRes.framesSkippedDestructive, 1)
    assert.ok(guardRes.framesSkippedSelfGrant >= 1)
    assert.equal(sent, 0, 'neither destructive nor cross-tenant self-grant frames may be sent')
  })

  test('PersonaObjectLedger.ingestCapturedFrame ingests tenant headers, JSON entities, and Next.js Flight frames', () => {
    const ledger = new PersonaObjectLedger()
    ledger.registerPrincipals(PRINCIPALS)
    const vault = new CapturedWireVault()
    const jsonFrame = vault.record({
      origin: 'https://app.test',
      method: 'GET',
      path: '/api/projects',
      requestHeaders: { accept: 'application/json', 'x-tenant-id': 'org-a' },
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ projects: [{ id: 'proj-alpha-77', name: 'Core' }] }),
      personaLabel: 'org_a_owner',
    })
    const flightFrame = vault.record({
      origin: 'https://app.test',
      method: 'POST',
      path: '/dashboard',
      requestHeaders: { 'next-action': 'a'.repeat(40), accept: 'text/x-component' },
      requestBody: '["proj-alpha-77"]',
      responseStatus: 200,
      responseHeaders: { 'content-type': 'text/x-component' },
      responseBody: '0:{"ok":true,"invoice":{"id":"inv-flight-881"}}\n',
      personaLabel: 'org_a_owner',
    })
    assert.ok(jsonFrame && flightFrame)
    assert.ok(ledger.ingestCapturedFrame(jsonFrame).entitiesAdded >= 1)
    assert.ok(ledger.ingestCapturedFrame(flightFrame).entitiesAdded >= 1)
    assert.ok(
      ledger
        .listTenantHeaders('org_a_owner')
        .some(h => h.headerName === 'x-tenant-id' && h.value === 'org-a'),
    )
    const ids = new Set(ledger.list().map(e => e.resourceId))
    assert.ok(ids.has('proj-alpha-77'))
    assert.ok(ids.has('inv-flight-881'))
  })

  test('runStaticObligationSweep activates only on empty vault and populates replayable frames for headless targets', async t => {
    const { origin } = await startAutorizeTwin(t, 'vulnerable')
    const transport = makeLoopbackTransport()
    const vault = new CapturedWireVault()
    const ledger = new PersonaObjectLedger()
    ledger.registerPrincipals(PRINCIPALS)
    const routes: readonly GridRoute[] = [
      {
        routeKey: `${origin} GET /api/invoices`,
        origin,
        method: 'GET',
        pathTemplate: '/api/invoices',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} GET /api/invoices/:id`,
        origin,
        method: 'GET',
        pathTemplate: '/api/invoices/:id',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
    ]
    const first = await runStaticObligationSweep({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      routes,
      allowedOrigins: [origin],
      transport,
    })
    assert.equal(first.activated, true)
    assert.ok(
      first.framesCaptured >= 2,
      'headless sweep captures collection + materialized detail frames',
    )
    const second = await runStaticObligationSweep({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      routes,
      allowedOrigins: [origin],
      transport,
    })
    assert.equal(second.activated, false, 'non-empty vault skips headless fallback')
    assert.equal(second.requestsSent, 0)
  })
})

describe('Autorize replay static-asset frame exclusion', () => {
  const ORIGIN = 'https://app.example.test'
  type Sent = { path: string; persona: string | undefined }
  const jsonTransport =
    (sent: Sent[]): AutorizeReplayTransport =>
    async req => {
      sent.push({ path: req.pathAndQuery, persona: req.persona })
      return {
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ ok: true, path: req.pathAndQuery }),
        hostExchangeId: `ex-na-${sent.length}`,
      }
    }
  const recordFrame = (
    vault: CapturedWireVault,
    method: string,
    path: string,
    contentType: string,
    body = '',
    requestHeaders: Record<string, string> = { accept: '*/*' },
    requestBody?: string,
  ) => {
    const frame = vault.record({
      origin: ORIGIN,
      method,
      path,
      requestHeaders,
      ...(requestBody !== undefined ? { requestBody } : {}),
      responseStatus: 200,
      responseHeaders: { 'content-type': contentType },
      responseBody: body,
      personaLabel: 'org_a_owner',
      hostExchangeId: `cap-${path}`,
    })
    assert.ok(frame, `vault records ${path}`)
  }
  const STATIC_FRAMES: ReadonlyArray<readonly [string, string]> = [
    // Static file extension (classified even when the server mislabels the media type).
    ['/_next/static/chunks/main-abc.js', 'application/javascript'],
    ['/styles/app.css', 'text/plain'],
    ['/media/inter.woff2', 'application/octet-stream'],
    ['/img/hero.png', 'application/octet-stream'],
    ['/icons/logo.svg', 'text/plain'],
    ['/bundle/main.js.map', 'application/json'],
    // Static response media type with no file extension.
    ['/theme', 'text/css'],
    ['/runtime', 'application/javascript'],
    ['/font-face', 'font/woff2'],
    ['/blob/brand', 'image/png'],
  ]

  test('static-asset frames (file extension or response media type) send 0 arms', async () => {
    const vault = new CapturedWireVault()
    for (const [path, ct] of STATIC_FRAMES) recordFrame(vault, 'GET', path, ct, 'x')
    const sent: Sent[] = []
    const replay = await executeAutorizeReplay({
      vault,
      personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }),
      principals: PRINCIPALS,
      personas: makeTestPersonas(ORIGIN),
      allowedOrigins: [ORIGIN],
      transport: jsonTransport(sent),
    })
    assert.equal(replay.armsSent, 0)
    assert.equal(sent.length, 0)
    assert.equal(replay.framesConsidered, 0)
    assert.equal(replay.framesSkippedNonApplication, vault.listTemplates().length)
    assert.ok(replay.framesSkippedNonApplication > 0)
  })

  test('API, tRPC, GraphQL, and Next-Action frames still replay across every arm beside static noise', async () => {
    const vault = new CapturedWireVault()
    for (const [path, ct] of STATIC_FRAMES) recordFrame(vault, 'GET', path, ct, 'x')
    const json = 'application/json'
    recordFrame(vault, 'GET', '/api/projects', json, JSON.stringify({ items: [{ name: 'a' }] }))
    recordFrame(vault, 'GET', '/api/trpc/project.list', json, JSON.stringify({ result: {} }))
    recordFrame(vault, 'GET', '/assets/api/manifest', json, JSON.stringify({ assets: 1 }))
    // No path-substring heuristic: application endpoints under `/assets/` or `/static/` stay replayable.
    recordFrame(vault, 'GET', '/assets/123', json, JSON.stringify({ id: 123 }))
    recordFrame(vault, 'GET', '/assets/catalog', 'text/html', '<html>catalog</html>')
    recordFrame(vault, 'GET', '/static/chunks/vendor', 'text/plain', 'vendor')
    recordFrame(
      vault,
      'POST',
      '/graphql',
      json,
      JSON.stringify({ data: { projects: [] } }),
      { 'content-type': 'application/json' },
      JSON.stringify({ query: 'query Projects { projects { name } }' }),
    )
    recordFrame(
      vault,
      'POST',
      '/dashboard',
      'text/x-component',
      '0:{"a":1}',
      { 'next-action': 'ab'.repeat(20), 'content-type': 'text/plain;charset=UTF-8' },
      '[]',
    )
    // Exclusion is structural only: an HTML page is never skipped because of words in its path.
    recordFrame(vault, 'GET', '/auth/settings', 'text/html', '<html>settings</html>')
    const sent: Sent[] = []
    const replay = await executeAutorizeReplay({
      vault,
      personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }),
      principals: PRINCIPALS,
      personas: makeTestPersonas(ORIGIN),
      allowedOrigins: [ORIGIN],
      transport: jsonTransport(sent),
    })
    const staticPaths = new Set(STATIC_FRAMES.map(([p]) => p))
    assert.deepEqual(
      sent.filter(s => staticPaths.has(s.path.split('?')[0]!)),
      [],
      'no static-asset frame is ever replayed',
    )
    const armsFor = (path: string) =>
      new Set(sent.filter(s => s.path.startsWith(path)).map(s => s.persona ?? 'anon'))
    for (const path of ['/api/projects', '/api/trpc/project.list', '/assets/api/manifest']) {
      assert.deepEqual(
        [...armsFor(path)].sort(),
        ['anon', 'org_a_member', 'org_b_owner'],
        `${path} replays the anon control, cross-tenant, and intra-tenant arms`,
      )
      assert.equal(sent.filter(s => s.path.startsWith(path)).length, 4, `${path} sends all 4 arms`)
    }
    for (const path of [
      '/graphql',
      '/dashboard',
      '/auth/settings',
      '/assets/123',
      '/assets/catalog',
      '/static/chunks/vendor',
    ]) {
      assert.ok(armsFor(path).has('anon'), `${path} still replays`)
      assert.ok(armsFor(path).has('org_b_owner'), `${path} reaches the cross-tenant arm`)
    }
    assert.equal(replay.framesSkippedNonApplication, STATIC_FRAMES.length)
  })
})

describe('Autorize confirm — RBAC mutation readbackField and scoped cross-tenant read transcript', () => {
  type Project = { id: string; tenant: string; title: string; relatedId?: string }
  async function startProjectTwin(t: test.TestContext, mode: TwinMode): Promise<string> {
    const projects = new Map<string, Project>([
      [
        'prj_a_5001',
        { id: 'prj_a_5001', tenant: 'org-a', title: 'Alpha', relatedId: 'prj_a_5002' },
      ],
      ['prj_a_5002', { id: 'prj_a_5002', tenant: 'org-a', title: 'Alpha Two' }],
      ['prj_b_6001', { id: 'prj_b_6001', tenant: 'org-b', title: 'Beta' }],
    ])
    const settings = new Map<string, { tenant: string; displayName: string }>([
      ['org-a', { tenant: 'org-a', displayName: 'Alpha Settings' }],
      ['org-b', { tenant: 'org-b', displayName: 'Beta Settings' }],
    ])
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(Buffer.from(c)))
      req.on('end', () => {
        const send = (status: number, payload: unknown): void => {
          const body = JSON.stringify(payload)
          res.writeHead(status, { 'content-type': 'application/json' })
          res.end(body)
        }
        const method = (req.method ?? 'GET').toUpperCase()
        const path = (req.url ?? '/').split('?')[0] ?? '/'
        const auth = String(req.headers.authorization ?? '')
          .replace(/^Bearer\s+/i, '')
          .trim()
        const actor = ACTOR_BY_TOKEN[auth]
        if (!actor) return send(401, { error: 'unauthenticated' })
        if (method === 'GET' && path === '/api/projects') {
          return send(200, { items: [...projects.values()].filter(p => p.tenant === actor.tenant) })
        }
        const prj = /^\/api\/projects\/([^/]+)$/.exec(path)
        if (method === 'GET' && prj) {
          const row = projects.get(prj[1]!)
          if (!row) return send(404, { error: 'not_found' })
          if (mode === 'clean' && row.tenant !== actor.tenant)
            return send(403, { error: 'forbidden' })
          return send(200, row)
        }
        const row = path === '/api/org/settings' ? settings.get(actor.tenant) : undefined
        if (row && method === 'GET') return send(200, row)
        if (row && method === 'PATCH') {
          if (mode === 'clean' && actor.role !== 'owner')
            return send(403, { error: 'owner_required' })
          const raw = Buffer.concat(chunks).toString('utf8')
          const parsed = raw ? (JSON.parse(raw) as { displayName?: string }) : {}
          if (typeof parsed.displayName === 'string') row.displayName = parsed.displayName
          return send(200, row)
        }
        return send(404, { error: 'not_found' })
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    assert.ok(addr && typeof addr === 'object')
    t.after(() => server.close())
    return `http://127.0.0.1:${addr.port}`
  }

  async function seedProjects(origin: string, transport: AutorizeReplayTransport) {
    const vault = new CapturedWireVault()
    const ledger = new PersonaObjectLedger()
    ledger.registerPrincipals(PRINCIPALS)
    const capture = async (method: string, path: string, body?: string) => {
      const headers: Record<string, string> = {
        accept: 'application/json',
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      }
      const res = await transport({
        origin,
        method,
        pathAndQuery: path,
        headers,
        ...(body !== undefined ? { body } : {}),
        persona: 'org_a_owner',
      })
      assert.ok(res)
      const frame = vault.record({
        origin,
        method,
        path,
        requestHeaders: headers,
        ...(body !== undefined ? { requestBody: body } : {}),
        responseStatus: res.status,
        responseHeaders: res.responseHeaders,
        responseBody: res.responseBody,
        personaLabel: 'org_a_owner',
        hostExchangeId: res.hostExchangeId,
      })
      if (frame) ledger.ingestCapturedFrame(frame)
    }
    await capture('GET', '/api/projects')
    await capture('GET', '/api/projects/prj_a_5001')
    await capture('GET', '/api/projects/prj_a_5002')
    await capture('PATCH', '/api/org/settings', JSON.stringify({ displayName: 'Baseline' }))
    await capture('GET', '/api/org/settings')
    const replay = await executeAutorizeReplay({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      personas: makeTestPersonas(origin),
      allowedOrigins: [origin],
      transport,
    })
    return { vault, ledger, origin, replay }
  }

  const SETTINGS_PREMISE: IntraTenantRolePremise = {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey: 'PATCH /api/org/settings',
    requiredRole: 'owner',
    file: 'src/routes/org.ts',
    line: 17,
    symbol: 'updateOrgSettings',
    guardPattern: 'requireRole("owner")',
    scope: 'target',
    routeTemplate: '/api/org/settings',
  }

  test('intra-tenant RBAC mutation passes readbackField and confirms on vulnerable twin, 0 FP on clean twin', async t => {
    for (const mode of ['vulnerable', 'clean'] as const) {
      const transport = makeLoopbackTransport()
      const { vault, ledger, origin, replay } = await seedProjects(
        await startProjectTwin(t, mode),
        transport,
      )
      const rbac = replay.anomalies.filter(
        a => a.kind === 'ANOMALY_INTRA_TENANT_RBAC' && a.method === 'PATCH',
      )
      if (mode === 'clean') assert.equal(rbac.length, 0, 'clean twin denies member mutation')
      else
        assert.equal(
          rbac.length,
          1,
          `expected PATCH RBAC anomaly, got ${replay.anomalies.map(a => a.kind)}`,
        )
      const runId = `run-az-rbac-mut-${mode}`
      const confirm = await confirmAutorizeAnomalies({
        anomalies: mode === 'clean' ? replay.anomalies : rbac,
        vault,
        principals: PRINCIPALS,
        transport,
        entityFactory: makeTestEntityFactory(runId, origin, ledger, transport),
        hostRolePremises: [SETTINGS_PREMISE],
        canaryRunId: runId,
      })
      if (mode === 'clean') {
        assert.equal(confirm.confirmed.length, 0, 'clean twin must have 0 FP')
        continue
      }
      assert.equal(
        confirm.rejectedReasons.some(r => r.includes('missing_readback_field')),
        false,
      )
      assert.equal(
        confirm.confirmed.length,
        1,
        `rejected: ${confirm.rejectedReasons.join(',')} ${JSON.stringify(confirm.dossiers.map(d => [d.status, d.rejectedBy, d.reason]))}`,
      )
      assert.equal(confirm.confirmed[0]!.oracleId, 'intra_tenant_rbac_bfla')
    }
  })

  test('earlier cross-tenant probe echoing the next victim id does not veto the next read confirmation', async t => {
    const transport = makeLoopbackTransport()
    const { vault, ledger, origin, replay } = await seedProjects(
      await startProjectTwin(t, 'vulnerable'),
      transport,
    )
    const reads = replay.anomalies.filter(
      a =>
        a.kind === 'ANOMALY_CROSS_TENANT_READ' &&
        /\/api\/projects\/prj_a_500[12]$/.test(a.pathAndQuery),
    )
    // Order: prj_a_5001 (its probe response carries `relatedId: prj_a_5002`) before prj_a_5002.
    const ordered = [...reads].sort((a, b) => a.pathAndQuery.localeCompare(b.pathAndQuery))
    assert.equal(
      ordered.length,
      2,
      `expected 2 cross-tenant read anomalies, got ${replay.anomalies.map(a => a.kind)}`,
    )
    const confirm = await confirmAutorizeAnomalies({
      anomalies: ordered,
      vault,
      principals: PRINCIPALS,
      transport,
      entityFactory: makeTestEntityFactory('run-az-read-scoped', origin, ledger, transport),
      canaryRunId: 'run-az-read-scoped',
    })
    assert.equal(
      confirm.rejectedReasons.some(r => r.includes('baseline_object_in_attacker_collection')),
      false,
      `rejected: ${confirm.rejectedReasons.join(',')}`,
    )
    assert.ok(confirm.confirmed.some(c => c.path.endsWith('/api/projects/prj_a_5001')))
    assert.ok(confirm.confirmed.some(c => c.path.endsWith('/api/projects/prj_a_5002')))

    const cleanTransport = makeLoopbackTransport()
    const clean = await seedProjects(await startProjectTwin(t, 'clean'), cleanTransport)
    const cleanConfirm = await confirmAutorizeAnomalies({
      anomalies: clean.replay.anomalies,
      vault: clean.vault,
      principals: PRINCIPALS,
      transport: cleanTransport,
      entityFactory: makeTestEntityFactory(
        'run-az-read-scoped-clean',
        clean.origin,
        clean.ledger,
        cleanTransport,
      ),
      canaryRunId: 'run-az-read-scoped-clean',
    })
    assert.equal(cleanConfirm.confirmed.length, 0, 'clean twin must have 0 FP')
  })
})

describe('C25 W1-B — Mode-1 RunEntityFactory mintAndBind + coverage-gap static obligation sweep', () => {
  test('Mode 1 FIRST: learned POST /api/widgets recipe mints fresh 128-bit kovo_tc_ victim object and confirms (0 FP on clean twin)', async t => {
    for (const mode of ['vulnerable', 'clean'] as const) {
      let nextId = 100
      const widgets = new Map<string, { id: string; tenant: string; title: string }>([
        ['1', { id: '1', tenant: 'org-a', title: 'Initial Victim Widget' }],
      ])
      const server = createServer((req, res) => {
        const chunks: Buffer[] = []
        req.on('data', c => chunks.push(Buffer.from(c)))
        req.on('end', () => {
          const send = (status: number, payload: unknown): void => {
            const body = JSON.stringify(payload)
            res.writeHead(status, { 'content-type': 'application/json' })
            res.end(body)
          }
          const method = (req.method ?? 'GET').toUpperCase()
          const path = (req.url ?? '/').split('?')[0] ?? '/'
          const auth = String(req.headers.authorization ?? '')
            .replace(/^Bearer\s+/i, '')
            .trim()
          const actor = ACTOR_BY_TOKEN[auth]
          if (!actor) return send(401, { error: 'unauthenticated' })
          if (method === 'POST' && path === '/api/widgets') {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as {
              title?: string
            }
            const id = String(++nextId)
            const rec = { id, tenant: actor.tenant, title: parsed.title ?? 'untitled' }
            widgets.set(id, rec)
            return send(201, rec)
          }
          const m = /^\/api\/widgets\/([^/]+)$/.exec(path)
          if (method === 'GET' && m) {
            const row = widgets.get(m[1]!)
            if (!row) return send(404, { error: 'not_found' })
            if (mode === 'clean' && row.tenant !== actor.tenant) {
              return send(403, { error: 'forbidden' })
            }
            return send(200, row)
          }
          return send(404, { error: 'not_found' })
        })
      })
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
      t.after(() => server.close())
      const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
      const transport = makeLoopbackTransport()
      const vault = new CapturedWireVault()
      const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
      const capture = async (method: string, path: string, body?: string) => {
        const headers: Record<string, string> = {
          accept: 'application/json',
          ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        }
        const res = await transport({
          origin,
          method,
          pathAndQuery: path,
          headers,
          ...(body !== undefined ? { body } : {}),
          persona: 'org_a_owner',
        })
        assert.ok(res)
        const frame = vault.record({
          origin,
          method,
          path,
          requestHeaders: headers,
          ...(body !== undefined ? { requestBody: body } : {}),
          responseStatus: res.status,
          responseHeaders: res.responseHeaders,
          responseBody: res.responseBody,
          personaLabel: 'org_a_owner',
          hostExchangeId: res.hostExchangeId,
        })
        if (frame) ledger.ingestCapturedFrame(frame)
      }
      await capture('POST', '/api/widgets', JSON.stringify({ title: 'Seed Widget' }))
      await capture('GET', '/api/widgets/1')

      const replay = await executeAutorizeReplay({
        vault,
        personaLedger: ledger,
        principals: PRINCIPALS,
        personas: makeTestPersonas(origin),
        allowedOrigins: [origin],
        transport,
      })
      const runId = `run-az-mode1-${mode}`
      const factory = makeTestEntityFactory(runId, origin, ledger, transport)
      const confirm = await confirmAutorizeAnomalies({
        anomalies: replay.anomalies,
        vault,
        principals: PRINCIPALS,
        transport,
        entityFactory: factory,
        canaryRunId: runId,
      })
      if (mode === 'clean') {
        assert.equal(confirm.confirmed.length, 0, 'clean twin must produce 0 FP')
        continue
      }
      assert.ok(
        factory.snapshotCounters()['fixture.mints_ok'] >= 1,
        `expected fixture.mints_ok >= 1, got ${JSON.stringify(factory.snapshotCounters())}`,
      )
      assert.ok(
        confirm.setupWriteExchanges >= 1,
        `expected setupWriteExchanges >= 1, got ${confirm.setupWriteExchanges}`,
      )
      assert.equal(
        confirm.confirmed.length,
        1,
        `expected Mode-1 confirmation without list anchor; rejected=${confirm.rejectedReasons.join(',')}`,
      )
      assert.equal(confirm.confirmed[0]!.vulnClass, 'cross_tenant_data_access')
      assert.ok(
        confirm.confirmed[0]!.path.startsWith('/api/widgets/10'),
        `probe must target freshly minted widget id, got ${confirm.confirmed[0]!.path}`,
      )
    }
  })

  test('coverage-gap static-obligation-sweep seeds uncovered routes even when vault is non-empty and skips covered ones', async t => {
    const { origin } = await startAutorizeTwin(t, 'vulnerable')
    const sentPaths: string[] = []
    const baseTransport = makeLoopbackTransport()
    const transport: AutorizeReplayTransport = async req => {
      sentPaths.push(`${req.method} ${req.pathAndQuery}`)
      return baseTransport(req)
    }
    const vault = new CapturedWireVault()
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    const seedRes = await baseTransport({
      origin,
      method: 'GET',
      pathAndQuery: '/api/invoices',
      headers: { accept: 'application/json' },
      persona: 'org_a_owner',
    })
    assert.ok(seedRes)
    const preFrame = vault.record({
      origin,
      method: 'GET',
      path: '/api/invoices',
      requestHeaders: { accept: 'application/json' },
      responseStatus: seedRes.status,
      responseHeaders: seedRes.responseHeaders,
      responseBody: seedRes.responseBody,
      personaLabel: 'org_a_owner',
      hostExchangeId: seedRes.hostExchangeId,
    })
    assert.ok(preFrame)
    ledger.ingestCapturedFrame(preFrame)

    const routes: readonly GridRoute[] = [
      {
        routeKey: `${origin} GET /api/invoices`,
        origin,
        method: 'GET',
        pathTemplate: '/api/invoices',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} GET /api/tenant-reports`,
        origin,
        method: 'GET',
        pathTemplate: '/api/tenant-reports',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
    ]
    const gap = await runStaticObligationSweep({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      routes,
      allowedOrigins: [origin],
      transport,
    })
    assert.equal(gap.activated, true, 'must activate for uncovered routes even on non-empty vault')
    assert.ok(
      sentPaths.some(p => p === 'GET /api/tenant-reports'),
      `uncovered route must be seeded, sent=${sentPaths.join(',')}`,
    )
    assert.equal(
      sentPaths.some(p => p === 'GET /api/invoices'),
      false,
      `already-covered route must not be re-seeded, sent=${sentPaths.join(',')}`,
    )
    const repeat = await runStaticObligationSweep({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      routes,
      allowedOrigins: [origin],
      transport,
    })
    assert.equal(repeat.activated, false, 'once all routes are covered, sweep is a no-op')
    assert.equal(repeat.requestsSent, 0)
  })
})
