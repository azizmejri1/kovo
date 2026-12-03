/**
 * Fast hermetic guards for the multi-tenant persona & grey-box OpenAPI fidelity fixes:
 *   F1 `classifyPersonaMetadata`: multi-tenant memberships win over a single-tenant `privilege` field;
 *      non-tenant `[slug=...]` / `id=` annotations never become tenants or memberships.
 *   F3 `assignmentBriefForStep`: variant actor follows explicit step tag / last-hop actor, then low-priv rank
 *      order (no forced different-tenant pick).
 *   F4 JSON login `extraBodyFields` for multi-membership personas.
 *   (The multihop-runner F4 tenant-selection and F5 `briefingToOpenApi*` guards were retired with
 *   `scripts/benchmark-multihop.ts` in Benchmarks v2 P2.)
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { personaLoginConfigSchema } from '../src/domain.ts'
import { classifyPersonaMetadata, classifyPersonaPrivilege } from '../src/server/persona-privilege.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { Execution } from '../src/server/execution.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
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

describe('F4: per-tenant JSON login for multi-membership personas (product login adapter)', () => {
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
})
