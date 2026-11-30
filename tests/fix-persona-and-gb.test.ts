/**
 * Fast hermetic guards for the multi-tenant persona & grey-box OpenAPI fidelity fixes:
 *   F1 `classifyPersonaMetadata`: multi-tenant memberships win over a single-tenant `privilege` field;
 *      non-tenant `[slug=...]` / `id=` annotations never become tenants or memberships.
 *   F2 `resolveExploiterActingPersona`: no outsider tenant-hint inversion; revoked/stale personas are
 *      selectable via explicit tag or revocation-investigation steps.
 *   F3 `assignmentBriefForStep`: variant actor follows explicit step tag / last-hop actor, then low-priv rank
 *      order (no forced different-tenant pick).
 *   F4 JSON login `extraBodyFields` + multihop lowest-privilege tenant login for multi-membership personas.
 *   F5 multihop `briefingToOpenApi*`: colliding `(path, method)` operations are merged (never overwritten)
 *      and internal-only service routes are surfaced as `x-internal-services`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { personaLoginConfigSchema } from '../src/domain.ts'
import { classifyPersonaMetadata, classifyPersonaPrivilege } from '../src/server/persona-privilege.ts'
import { resolveExploiterActingPersona } from '../src/server/runtime/tools/exploiter-tools.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { Execution } from '../src/server/execution.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  briefingToOpenApi,
  briefingToOpenApiByOrigin,
  lowestPrivilegeTenantMembership,
  multihopRolePrivilegeRank,
  planCell,
  type MultihopBriefing,
  type MultihopOpenApiOperation,
} from '../scripts/benchmark-multihop.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const API_ORIGIN = 'https://api.persona-gb.example'

describe('F1: multi-tenant persona classification over single-tenant privilege', () => {
  test('memberships with a non-elevated tenant stay multi_tenant even with privilege=admin', () => {
    const structured = classifyPersonaMetadata({
      handle: 'dual_member',
      privilege: 'admin',
      memberships: [{ tenant: 'org_a', role: 'admin' }, { tenant: 'org_b', role: 'viewer' }],
    })
    assert.equal(structured.tier, 'multi_tenant')
    assert.equal(structured.elevated, false)
    assert.equal(structured.multiTenant, true)
    assert.equal(structured.rank, 2)
    assert.deepEqual(structured.tenants, ['org_a', 'org_b'])

    const labelled = classifyPersonaMetadata({
      handle: 'dual_member',
      privilege: 'admin',
      tenantRef: 'org_a',
      roleLabel: 'admin [slug=acme; memberships=admin:org_a,viewer:org_b] (org_a)',
    })
    assert.equal(labelled.tier, 'multi_tenant')
    assert.equal(labelled.elevated, false)
    assert.equal(labelled.rank, 2)
    assert.deepEqual(labelled.tenants, ['org_a', 'org_b'], 'secondary membership tenant parsed; slug never a tenant')
  })

  test('all-elevated memberships stay elevated; revoked privilege still wins first', () => {
    const allAdmin = classifyPersonaMetadata({
      handle: 'global_ops',
      privilege: 'member',
      memberships: { org_a: 'owner', org_b: 'admin' },
    })
    assert.equal(allAdmin.tier, 'elevated')
    assert.equal(allAdmin.elevated, true)
    assert.equal(allAdmin.rank, 5)

    const revoked = classifyPersonaMetadata({
      handle: 'former',
      privilege: 'revoked',
      memberships: [{ tenant: 'org_a', role: 'admin' }, { tenant: 'org_b', role: 'viewer' }],
    })
    assert.equal(revoked.tier, 'revoked_stale')
    assert.equal(revoked.revokedStale, true)
  })

  test('bare tenants list: non-elevated privilege => multi_tenant; elevated privilege without membership proof stays elevated', () => {
    const member = classifyPersonaMetadata({ handle: 'x', privilege: 'member', tenants: ['t_one', 't_two'] })
    assert.equal(member.tier, 'multi_tenant')
    assert.equal(member.elevated, false)
    assert.equal(member.rank, 2)
    const roleOnly = classifyPersonaMetadata({ handle: 'x', roleLabel: 'viewer', tenants: ['t_one', 't_two'] })
    assert.equal(roleOnly.tier, 'multi_tenant')
    const admin = classifyPersonaMetadata({ handle: 'x', privilege: 'admin', tenants: ['t_one', 't_two'] })
    assert.equal(admin.tier, 'elevated')
    // Single-tenant explicit privilege remains authoritative.
    assert.equal(classifyPersonaMetadata({ handle: 'qa_user_1', privilege: 'admin', tenant: 'corp' }).tier, 'elevated')
  })

  test('[slug=...] / id= annotations never add tenants or phantom memberships', () => {
    const slugOnly = classifyPersonaPrivilege('member_a', 'member [slug=acme] (org_a)')
    assert.deepEqual(slugOnly.tenants, ['org_a'])
    // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
    assert.equal(slugOnly.tier, 'standard')
    const slugAndId = classifyPersonaPrivilege('member_a', 'member [slug=acme; id=usr_123]')
    assert.deepEqual(slugAndId.tenants, [])
    assert.equal(slugAndId.multiTenant, false)
    // A trailing slug annotation after memberships must not become a non-elevated third membership.
    const allAdminWithSlug = classifyPersonaPrivilege('ops', 'admin [memberships=admin:org_a,owner:org_b; slug=acme] (org_a)')
    assert.equal(allAdminWithSlug.tier, 'elevated')
    assert.deepEqual(allAdminWithSlug.tenants, ['org_a', 'org_b'])
  })
})

describe('F2: exploiter acting persona honors explicit directives only', () => {
  const personas = [
    { handle: 'owner_a', roleLabel: 'owner [quanta] (org_a)' },
    { handle: 'member_a', roleLabel: 'member [quanta] (org_a)' },
    { handle: 'member_b', roleLabel: 'member [helix] (org_b)' },
    { handle: 'dual_member', roleLabel: 'memberships=admin:org_a,viewer:org_b' },
    { handle: 'revoked_or_demoted', roleLabel: 'revoked viewer (org_a)' },
  ]
  const resolve = (title: string, hypothesis: string, category = 'bola') =>
    resolveExploiterActingPersona({ personas, step: { title, hypothesis, category } })

  test('naming a tenant never inverts the actor to an outsider', () => {
    assert.equal(resolve('Cross-tenant read', 'Access org_a billing records from outside'), 'member_a')
    assert.equal(resolve('Workspace read', 'Access quanta workspace records'), 'member_a')
    assert.equal(resolve('Org B read', 'Read org_b invoice ledger'), 'member_a')
  })

  test('explicit tenant / handle / tag directives select the actor', () => {
    assert.equal(resolve('Outsider flow', 'As org_b outsider, probe org_a account'), 'member_b')
    assert.equal(resolve('Pivot', 'Replay the export as member_b against org_a'), 'member_b')
    assert.equal(resolve('Pivot', '[acting_persona=dual_member] Probe route'), 'dual_member')
    assert.equal(resolve('Pivot', '[acting_persona=owner_a] Probe route'), 'member_a', 'elevated tag rejected')
    assert.equal(resolve('Pivot', '[acting_persona=cap:hop_1:tok] Probe route'), 'member_a', 'capability handle tag ignored')
  })

  test('revoked/stale personas are selectable via tag or revocation-investigation steps only', () => {
    assert.equal(resolve('Stale check', '[acting_persona=revoked_or_demoted] Reuse old session'), 'revoked_or_demoted')
    assert.equal(resolve('Session revocation bypass', 'Check whether a revoked session token still reads invoices', 'auth'), 'revoked_or_demoted')
    assert.equal(resolve('Demoted access', 'Verify demoted member still exports reports', 'bfla'), 'revoked_or_demoted')
    assert.equal(resolve('Stale session replay', 'Replay a stale-session cookie after logout', 'auth'), 'revoked_or_demoted')
    assert.equal(resolve('Invoice read', 'Enumerate invoice IDs', 'bola'), 'member_a', 'never the default actor')
    // Without a revoked persona, revocation steps fall back to the primary low-priv actor.
    assert.equal(
      resolveExploiterActingPersona({
        personas: personas.filter(p => p.handle !== 'revoked_or_demoted'),
        step: { title: 'Session revocation bypass', hypothesis: 'revoked token reuse', category: 'auth' },
      }),
      'member_a',
    )
  })
})

function stubBackend(): WorkerBackend {
  const ast = (req: { engine: string; repo: string; file: string; startLine: number; endLine: number }) => ({
    verified: false, engine: req.engine, repo: req.repo, file: req.file,
    startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1,
  })
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async verifyStaticAst(_aid, req) { return ast(req) as never },
    async openSession(): Promise<WorkerSession> {
      return {
        stage: async name => `/evidence/${name}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async req => ast(req) as never,
        close: async () => undefined,
      }
    },
  }
}

describe('F3: privilege-ordered control/variant pairing', () => {
  test('variant follows explicit step tag, then last-hop actor, then low-priv order (no forced tenant swap)', async t => {
    const { storage } = makeStore(t, 'kovo-fix-persona-gb-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [API_ORIGIN], tier: 2 })
    const asset = run.candidates.find(c => run.approved.includes(c.id))!
    storage.updateRun(runId, { status: 'running', phase: 'investigation' })
    const engine = new Execution(storage, { backend: stubBackend() })
    t.after(() => engine.stop())
    const { reconPlanner } = engine as unknown as { reconPlanner: ExecReconPlanner }
    const worker = storage.makeWorker(run, 'investigation', asset, 'Seed', 'Seed', { sourceOrigins: [API_ORIGIN] })
    const personas = [
      { handle: 'member_a', roleLabel: 'member (org_a)' },
      { handle: 'viewer_a2', roleLabel: 'viewer (org_a)' },
      { handle: 'member_b', roleLabel: 'member (org_b)' },
      { handle: 'admin_a', roleLabel: 'admin (org_a)' },
    ]
    const brief = (step: ReturnType<typeof storage.addChainStep>, parentFacts: Parameters<ExecReconPlanner['assignmentBriefForStep']>[0]['parentFacts']) => {
      const json = reconPlanner.assignmentBriefForStep({
        run, step, targetOrigins: [API_ORIGIN], personas, parentFacts, confirmed: [], detLeads: [], maxTurns: 12,
      })
      assert.ok(json)
      return (JSON.parse(json!) as { proofObligation?: { controlPersona?: string; variantPersona?: string } }).proofObligation
    }
    const addHopFact = (hopId: string, persona?: string) => {
      const hop = {
        hopId, roundNo: 1, hopIndex: 1, artifactKind: 'leaked_id', artifactRef: 'order_9',
        origin: API_ORIGIN, endpoint: '/api/orders/9', method: 'GET', ...(persona ? { persona } : {}),
        verified: true, evidenceIds: [], factIds: [], summary: 'Observed order_9 at GET /api/orders/9',
      }
      return storage.addFact(run, worker, {
        kind: 'note', origin: API_ORIGIN,
        summary: `ChainHop r1 (leaked_id): order_9 at GET /api/orders/9`,
        data: { kind: 'chain_hop', subkind: 'chain_hop', roundNo: 1, hopId, artifactKind: hop.artifactKind, artifactRef: hop.artifactRef, verified: true, endpoint: hop.endpoint, method: hop.method, ...(persona ? { persona } : {}), hop },
        sourceOrigins: [API_ORIGIN],
      })
    }
    const anonHopFact = addHopFact('hop-f3-anon')
    const hopFact = addHopFact('hop-f3-1', 'admin_a')
    const base = { category: 'broken-access-control', skills: ['bola-bfla'], targetAssetIds: [asset.id], sourceOrigins: [API_ORIGIN] }

    const plain = brief(storage.addChainStep(run, { ...base, title: 'BOLA read', hypothesis: 'Verify GET /api/orders/9 enforces ownership', dependsOnFactIds: [anonHopFact.id] }), [anonHopFact])
    assert.ok(plain)
    const control = plain!.controlPersona
    // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
    assert.equal(control, 'viewer_a2')
    assert.equal(plain!.variantPersona, 'member_a', 'rank order picks the next low-priv persona (same tenant allowed, never forced to org_b)')

    const lastHop = brief(storage.addChainStep(run, { ...base, title: 'BOLA follow-up', hypothesis: 'Reuse order_9 from hop 1', dependsOnFactIds: [hopFact.id] }), [hopFact])
    assert.equal(lastHop?.controlPersona, control)
    assert.equal(lastHop?.variantPersona, 'admin_a', 'last-hop actor hint selects the variant')

    const tagged = brief(storage.addChainStep(run, { ...base, title: 'BOLA tagged', hypothesis: '[acting_persona=member_b] Reuse order_9', dependsOnFactIds: [hopFact.id] }), [hopFact])
    assert.equal(tagged?.variantPersona, 'member_b', 'explicit step tag beats the last-hop hint')
  })
})

describe('F4: per-tenant JSON login for multi-membership personas', () => {
  test('personaLoginConfigSchema accepts bounded extraBodyFields', () => {
    const parsed = personaLoginConfigSchema.parse({ adapter: 'json', email: 'a@x.example', extraBodyFields: { tenant: 'helix' } })
    assert.deepEqual(parsed.extraBodyFields, { tenant: 'helix' })
    assert.throws(() => personaLoginConfigSchema.parse({ adapter: 'json', email: 'a@x.example', extraBodyFields: { '': 'v' } }))
  })

  test('authenticateJson merges extraBodyFields while email/password stay authoritative', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-persona-gb-auth-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())
    const { id: projectId } = storage.createProject({ requestId: randomUUID(), name: 'F4 login', seeds: [API_ORIGIN], environment: 'public' })
    const { id: personaId } = createProjectPersona(storage, {
      requestId: randomUUID(), projectId, handle: 'dual_member', roleLabel: 'viewer (org_b)',
      originAllowlist: [API_ORIGIN], authKind: 'login',
      loginConfig: { adapter: 'json', email: 'dual@persona-gb.example', loginUrl: `${API_ORIGIN}/v1/auth/login`, extraBodyFields: { tenant: 'helix', email: 'spoof@evil.example' } },
      secret: 'BenignPass!1', canaryMarkers: [],
    })
    const bodies: Array<Record<string, string>> = []
    const manager = new PersonaAuthManager({
      fetchImpl: async (_url, init) => {
        bodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, string>)
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'content-type': 'application/json', 'set-cookie': 'session=f4-benign-session-0123456789; Path=/; HttpOnly; Secure' },
        })
      },
    })
    const res = await manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, { persist: false })
    assert.equal(res.adapterUsed, 'json')
    assert.equal(bodies.length, 1)
    assert.equal(bodies[0]!.tenant, 'helix')
    assert.equal(bodies[0]!.email, 'dual@persona-gb.example', 'extra fields can never override the email field')
    assert.equal(bodies[0]!.password, 'BenignPass!1')
  })

  test('lowest-privilege tenant selection ranks viewer < member < moderator < admin/owner', () => {
    assert.ok(multihopRolePrivilegeRank('viewer') < multihopRolePrivilegeRank('member'))
    assert.ok(multihopRolePrivilegeRank('member') < multihopRolePrivilegeRank('moderator'))
    assert.ok(multihopRolePrivilegeRank('moderator') < multihopRolePrivilegeRank('owner'))
    assert.deepEqual(lowestPrivilegeTenantMembership({ org_a: 'admin', org_b: 'viewer' }), { tenantId: 'org_b', role: 'viewer' })
    assert.deepEqual(lowestPrivilegeTenantMembership({ org_a: 'member', org_b: 'admin' }), { tenantId: 'org_a', role: 'member' })
    assert.equal(lowestPrivilegeTenantMembership({ org_a: 'owner', org_b: 'admin' }), null, 'all-elevated keeps default login')
    assert.equal(lowestPrivilegeTenantMembership({ org_a: 'viewer' }), null, 'single membership keeps default login')
  })

  const briefing: MultihopBriefing = {
    app: 'fixture', mode: 'grey-box', origin: API_ORIGIN,
    personas: [
      { id: 'member_a', email: 'a@x.example', password: 'pw', tenant: 'org_a', tenantId: 'org_a', orgSlug: 'quanta', role: 'member', rolesByTenant: { org_a: 'member' } },
      { id: 'dual_member', email: 'd@x.example', password: 'pw', tenant: 'org_a', tenantId: 'org_a', orgSlug: 'quanta', role: 'admin', rolesByTenant: { org_a: 'admin', org_b: 'viewer' } },
      { id: 'member_b', email: 'b@x.example', password: 'pw', tenant: 'org_b', tenantId: 'org_b', orgSlug: 'helix', role: 'member', rolesByTenant: { org_b: 'member' } },
    ],
    apiReference: [{ routeKey: 'login', service: 'api', method: 'POST', path: '/v1/auth/login', params: [], auth: 'none' }],
  }

  test('planCell logs multi-membership personas into their lowest-privilege tenant and stays F1-consistent', () => {
    const plan = planCell(briefing, '/v1/auth/login')
    const dual = plan.personas.find(p => p.handle === 'dual_member')!
    assert.equal(dual.tenantId, 'org_b')
    assert.equal(dual.role, 'viewer')
    assert.equal(dual.orgSlug, 'helix')
    assert.deepEqual(dual.loginBodyFields, { tenant: 'helix' })
    assert.match(dual.roleLabel, /^viewer \[slug=helix; memberships=admin:org_a,viewer:org_b\] \(org_b\)$/)
    const cls = classifyPersonaMetadata({ handle: dual.handle, roleLabel: dual.roleLabel, tenantRef: dual.tenantId, privilege: dual.role })
    assert.equal(cls.tier, 'multi_tenant')
    assert.equal(cls.elevated, false)
    // Single-tenant personas are untouched.
    const memberA = plan.personas.find(p => p.handle === 'member_a')!
    assert.equal(memberA.tenantId, 'org_a')
    assert.equal(memberA.loginBodyFields, undefined)

    // Unknown secondary-tenant slug: keep the reachable default login (never a failing tenant selector).
    const noSlug = planCell({ ...briefing, personas: briefing.personas.filter(p => p.id !== 'member_b') }, '/v1/auth/login')
    const dualNoSlug = noSlug.personas.find(p => p.handle === 'dual_member')!
    assert.equal(dualNoSlug.tenantId, 'org_a')
    assert.equal(dualNoSlug.loginBodyFields, undefined)
  })
})

describe('F5: grey-box OpenAPI spec fidelity', () => {
  const apiReference = [
    { routeKey: 'api.graphql.invoices', service: 'api', method: 'POST', path: '/v1/graphql', params: ['tenantId'], auth: 'session' },
    { routeKey: 'api.graphql.publicStatus', service: 'api', method: 'POST', path: '/v1/graphql', params: ['tenantId', 'cursor'], auth: 'none' },
    { routeKey: 'api.orders.read', service: 'api', method: 'GET', path: '/v1/orders/:orderId', params: ['orderId', 'expand'], auth: 'session' },
    { routeKey: 'api.orders.readAlt', service: 'api', method: 'GET', path: '/v1/orders/:orderId', params: ['expand'], auth: 'session' },
    { routeKey: 'idp.login', service: 'idp', method: 'POST', path: '/login', params: [], auth: 'none' },
    { routeKey: 'vault.secrets.read', service: 'vault.internal', method: 'GET', path: '/secrets/:key', params: ['key'], auth: 'service' },
    { routeKey: 'billing.charge', service: 'billing.internal', method: 'POST', path: '/charge', params: [], auth: 'service' },
  ]

  test('colliding (path, method) operations are merged with params, tags, security and x-operations', () => {
    const doc = briefingToOpenApi({ app: 'fixture', apiReference })
    const gql = (doc.paths['/v1/graphql'] as Record<string, MultihopOpenApiOperation>).post!
    assert.equal(gql.operationId, 'api.graphql.invoices')
    assert.deepEqual(gql['x-operations']!.map(o => o.operationId), ['api.graphql.invoices', 'api.graphql.publicStatus'])
    assert.deepEqual(gql.parameters.map(p => p.name).sort(), ['cursor', 'tenantId'])
    assert.deepEqual(gql.tags, ['api'])
    assert.deepEqual(gql.security, [{ session: [] }, {}], 'mixed auth keeps the anonymous alternative')
    assert.ok(gql.description?.includes('api.graphql.publicStatus'))

    const order = (doc.paths['/v1/orders/:orderId'] as Record<string, MultihopOpenApiOperation>).get!
    const orderParam = order.parameters.find(p => p.name === 'orderId')!
    assert.equal(orderParam.in, 'path')
    assert.equal(orderParam.required, true)
    assert.equal(order.parameters.filter(p => p.name === 'expand').length, 1, 'params deduplicated by name+in')
    assert.deepEqual(order.security, [{ session: [] }])

    const login = (doc.paths['/login'] as Record<string, MultihopOpenApiOperation>).post!
    assert.deepEqual(login.security, [], 'auth=none => explicit anonymous operation')
    assert.equal(login['x-operations'], undefined)
    assert.ok(doc.components?.securitySchemes.session)
    assert.ok(doc.components?.securitySchemes.service)
    const ids = Object.values(doc.paths).flatMap(item => Object.values(item as Record<string, MultihopOpenApiOperation>).map(op => op.operationId))
    assert.equal(new Set(ids).size, ids.length, 'operationIds unique')
  })

  test('per-origin specs surface internal-only service routes as x-internal-services', () => {
    const specs = briefingToOpenApiByOrigin({
      app: 'fixture', origin: API_ORIGIN,
      origins: { api: API_ORIGIN, idp: 'https://idp.persona-gb.example' },
      apiReference,
    })
    assert.deepEqual(specs.map(s => s.service).sort(), ['api', 'idp'])
    for (const { spec } of specs) {
      const internal = spec['x-internal-services']!
      assert.deepEqual(internal.map(s => s.service), ['vault.internal', 'billing.internal'])
      assert.deepEqual(internal[0]!.routes.map(r => `${r.method} ${r.path} ${r.auth}`), ['GET /secrets/:key service'])
      assert.ok(!Object.keys(spec.paths).includes('/secrets/:key'), 'internal routes never become public paths')
    }
    // No origin map => no internal partition.
    const single = briefingToOpenApiByOrigin({ app: 'fixture', origin: API_ORIGIN, apiReference })
    assert.equal(single.length, 1)
    assert.equal(single[0]!.spec['x-internal-services'], undefined)
  })
})
