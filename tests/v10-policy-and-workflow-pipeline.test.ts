/**
 * v10 Phase 3 pipeline wiring: `KOVO_V10_POLICY_LEADS` (default ON, `=0` opts out) -> policy dossiers (chunked + sharded) ->
 * `synthesizeWorkflowPlans` multi-actor plans on the white-box output -> `LeadMarket.ingestWorkflowPlans`, which
 * supersedes the raw dossier lead on the same operation instead of duplicating it.
 *
 * Hermetic: polyglot mechanism-kit twins (Ruby / PHP / TS) + a synthetic NestJS workspace, scripted turn driver,
 * Trivy off, no network. Assertions are structural (archetypes, personas, operation keys, counts) only.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { LeadMarket } from '../src/server/engine/lead-market.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import { POLICY_LEADS_ENV } from '../src/server/engine/whitebox-deterministic-promotion.ts'
import { describeWhiteBoxStaticMatrix, runWhiteBoxPipeline, type WhiteBoxPipelineResult } from '../src/server/engine/whitebox-pipeline.ts'

const KIT = join(import.meta.dirname, '..', 'benchmarks', 'mechanism-kit', 'apps')
const ORIGIN = 'http://127.0.0.1:4310'
const PERSONAS = ['anon', 'org_a_owner', 'org_a_member', 'org_b_owner'] as const
const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org_a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org_a_member', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'org_b_owner', tenantId: 'org_b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]
/** Discovery-observed live routes (edgekit mounts tRPC at `/trpc`, batched). */
const LIVE_ROUTES = [{ origin: ORIGIN, pathTemplate: '/trpc/project.list,task.create' }, { origin: ORIGIN, pathTemplate: '/graphql' }]
const PLANNER_TOOL = 'submit_whitebox_hypotheses'

const turnDriver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> =>
  req.toolNames.includes(PLANNER_TOOL)
    ? [{ tool: PLANNER_TOOL, hypotheses: [] } as unknown as InvestigatorAction]
    : [{ tool: 'complete', summary: 'no further leads' } as InvestigatorAction]

const run = (repoDir: string, env: NodeJS.ProcessEnv): Promise<WhiteBoxPipelineResult> => runWhiteBoxPipeline({
  repoDir, allowedOrigins: [ORIGIN], allowedPersonas: [...PERSONAS], liveRoutes: LIVE_ROUTES, turnDriver, trivy: 'off', env,
})
const ON = { [POLICY_LEADS_ENV]: '1' }
const rbacOf = (r: WhiteBoxPipelineResult) => r.hypotheses.filter(h => h.rolePremise !== undefined)
/**
 * Result shape with every wall-clock `elapsedMs` (top-level stats AND nested e.g. `planStats.chunkResults[*]`) zeroed,
 * for exact flag-OFF comparisons. Keys are kept, never dropped, so the "no new keys" comparison stays strict.
 */
const zeroElapsedMs = (v: unknown): unknown => {
  if (Array.isArray(v)) return v.map(zeroElapsedMs)
  if (v === null || typeof v !== 'object') return v
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, k === 'elapsedMs' && typeof x === 'number' ? 0 : zeroElapsedMs(x)]))
}
const stable = (r: WhiteBoxPipelineResult) => zeroElapsedMs(r)

// ---- polyglot mechanism-kit twins ------------------------------------------------------------------------------

const RBAC_TWINS = [
  { app: 'railforge', opKey: 'PATCH /memberships/:id/role', file: 'app/controllers/memberships_controller.rb' },
  { app: 'laradesk', opKey: 'POST /members/{member}/promote', file: 'app/Http/Controllers/MemberController.php' },
] as const

test('kit vulnerable twins (Ruby, PHP): prioritized policy dossier + intra-tenant org_a_member workflow plan', { skip: !existsSync(KIT) }, async () => {
  for (const { app, opKey, file } of RBAC_TWINS) {
    const r = await run(join(KIT, app, 'vulnerable'), ON)
    assert.equal(r.matrixStats.policyLeads, 1, `${app}: one policy lead`)
    assert.equal(r.matrixStats.policyDossiers, 1, `${app}: one role-premise dossier`)
    const dossier = rbacOf(r)[0]!
    assert.equal(`${dossier.method} ${dossier.pathTemplate}`, opKey)
    assert.ok((dossier.priority ?? 0) >= 90, `${app}: policy dossier is high priority`)

    const plans = r.workflowPlans ?? []
    assert.equal(r.matrixStats.workflowPlans, plans.length)
    assert.equal(plans.length, 1, `${app}: one evidence-backed workflow plan (got ${plans.map(p => p.archetype).join(',')})`)
    const plan = plans[0]!
    assert.equal(plan.archetype, 'intra_tenant_role_escalation')
    assert.equal(plan.operationKey, opKey)
    assert.equal(plan.origin, ORIGIN)
    assert.equal(plan.actorPersona, 'org_a_member')
    assert.equal(plan.victimPersona, 'org_a_owner')
    assert.equal(plan.vulnClass, 'bfla')
    assert.ok(plan.premiseRef?.startsWith(`${file}:`), `${app}: plan cites the policy premise (${plan.premiseRef})`)
    assert.deepEqual(plan.steps.map(s => [s.kind, s.actorPersona]), [['setup', 'org_a_owner'], ['probe', 'org_a_member'], ['verify_readback', 'org_a_owner']])
    assert.ok(plan.priorityScore > 0)
    assert.match(describeWhiteBoxStaticMatrix(r.matrixStats), /1 role-premise dossier\(s\), 1 workflow plan\(s\)/)
  }
})

test('kit vulnerable twin (TS edgekit): cross-tenant secondary-FK workflow plans bound to the live tRPC procedure', { skip: !existsSync(KIT) }, async () => {
  const r = await run(join(KIT, 'edgekit', 'vulnerable'), ON)
  const plans = r.workflowPlans ?? []
  assert.ok(plans.length >= 1, 'secondary-FK obligation yields workflow plans')
  for (const plan of plans) {
    assert.equal(plan.archetype, 'cross_tenant_secondary_fk')
    assert.equal(plan.transport, 'trpc')
    assert.equal(plan.operationKey, 'POST /trpc/task.create', 'batched live path is unbatched to the obligation procedure')
    assert.equal(plan.targetSlotPath, 'project.connect.id')
    assert.equal(plan.entityKind, 'project')
    assert.equal(plan.vulnClass, 'secondary_fk_bola')
    const tenantOf = (id: string) => PRINCIPALS.find(p => p.id === id)!.tenantId
    assert.notEqual(tenantOf(plan.actorPersona), tenantOf(plan.victimPersona), 'actor and victim are in different tenants')
    assert.ok(plan.targetResourceId?.startsWith('wb-pending:project@'), 'white-box victim objects are symbolic, to be minted live')
  }
  assert.ok(plans.some(p => p.actorPersona === 'org_b_owner' && p.victimPersona === 'org_a_owner'), 'org_b -> org_a chain present')
  // Without a discovered entrypoint the obligation stays unbound: no guessed operation.
  const unbound = await runWhiteBoxPipeline({ repoDir: join(KIT, 'edgekit', 'vulnerable'), allowedOrigins: [ORIGIN], allowedPersonas: [...PERSONAS], turnDriver, trivy: 'off', env: ON })
  assert.deepEqual(unbound.workflowPlans, [])
})

test('kit clean twins (Ruby, PHP, TS): zero policy leads, zero dossiers, zero workflow plans', { skip: !existsSync(KIT) }, async () => {
  for (const app of ['railforge', 'laradesk', 'edgekit']) {
    const r = await run(join(KIT, app, 'clean'), ON)
    assert.equal(r.matrixStats.policyLeads, 0, `${app}: 0 policy leads`)
    assert.equal(r.matrixStats.policyDossiers, 0, `${app}: 0 dossiers`)
    assert.equal(rbacOf(r).length, 0)
    assert.deepEqual(r.workflowPlans, [], `${app}: 0 workflow plans`)
    assert.equal(r.matrixStats.workflowPlans, 0)
  }
})

test('flag OFF (explicit KOVO_V10_POLICY_LEADS=0|false|off opt-out): zero policy leads and a byte-identical result (no new keys)', { skip: !existsSync(KIT) }, async () => {
  for (const app of ['railforge', 'laradesk', 'edgekit']) {
    const off = await run(join(KIT, app, 'vulnerable'), { [POLICY_LEADS_ENV]: '0' })
    const offs = [off, await run(join(KIT, app, 'vulnerable'), { [POLICY_LEADS_ENV]: 'false' }), await run(join(KIT, app, 'vulnerable'), { [POLICY_LEADS_ENV]: 'off' })]
    for (const r of offs) {
      assert.equal(rbacOf(r).length, 0, `${app}: flag OFF emits no policy dossiers`)
      assert.ok(!('workflowPlans' in r), `${app}: no workflowPlans key`)
      for (const k of ['policyLeads', 'policyModelTruncated', 'policyDossiers', 'workflowPlans'] as const) assert.ok(!(k in r.matrixStats), `${app}: no ${k} stat`)
      assert.doesNotMatch(describeWhiteBoxStaticMatrix(r.matrixStats), /workflow plan/)
      assert.deepEqual(stable(r), stable(off))
    }
    // Flag ON (default when unset, or =1) only adds: every flag-OFF dossier is still emitted unchanged.
    const unset = await run(join(KIT, app, 'vulnerable'), {})
    const on = await run(join(KIT, app, 'vulnerable'), ON)
    assert.deepEqual(stable(unset), stable(on), `${app}: unset env equals explicit ON (default-ON)`)
    // v11: flag ON also adds premise-free guard-strength recall dossiers (same single policy pass, same flag).
    assert.deepEqual(on.hypotheses.filter(h => h.rolePremise === undefined && !h.authCheck?.startsWith('guard strength')).map(h => h.id), off.hypotheses.map(h => h.id))
  }
})

// ---- sharded / multi-app path ------------------------------------------------------------------------------------

function put(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}
function nestController(res: string, twin: 'vulnerable' | 'clean'): string {
  const cls = `${res[0]!.toUpperCase()}${res.slice(1)}Controller`
  return [
    `import { Controller, Delete, Get, Param, Post } from '@nestjs/common'`, `@Controller('${res}')`, `export class ${cls} {`,
    `  @Get()`, `  list() {`, `    return []`, `  }`,
    ...['remove', 'archive', 'transferOwnership'].flatMap(m => [`  @Post(':id/${m}')`, `  @Roles(Role.OWNER, Role.ADMIN)`, `  async ${m}(@Param('id') id: string) {`, `    return this.svc.${m}(id)`, `  }`]),
    `  @Delete(':id/keys')`, ...(twin === 'clean' ? [`  @Roles(Role.OWNER, Role.ADMIN)`] : []),
    `  async revokeApiKeys(@Param('id') id: string) {`, `    return this.svc.revokeApiKeys(id)`, `  }`, `}`,
  ].join('\n')
}
const NEST_PKG = (name: string) => `${JSON.stringify({ name, dependencies: { '@nestjs/common': '10.0.0', '@nestjs/core': '10.0.0' } }, null, 2)}\n`

test('sharded and chunked pipelines synthesize identical workflow plans from the same policy dossiers', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-p3-wf-single-'))
  try {
    put(root, 'package.json', NEST_PKG('projects-api'))
    for (const res of ['projects', 'boards', 'reports']) put(root, `src/${res}/${res}.controller.ts`, nestController(res, 'vulnerable'))
    const chunked = await run(root, { ...ON, KOVO_WB_SHARDED_AUDITOR: '0' })
    const sharded = await run(root, { ...ON, KOVO_WB_SHARDED_AUDITOR: '1' })
    assert.equal(chunked.matrixStats.mode, 'chunked')
    assert.equal(sharded.matrixStats.mode, 'sharded_app')
    for (const r of [chunked, sharded]) {
      assert.equal(r.matrixStats.policyDossiers, 3, 'one dossier per controller')
      assert.equal(r.workflowPlans?.length, 3)
      assert.ok(r.workflowPlans!.every(p => p.archetype === 'intra_tenant_role_escalation' && p.method === 'DELETE' && p.actorPersona === 'org_a_member'))
    }
    const ids = (r: WhiteBoxPipelineResult) => (r.workflowPlans ?? []).map(p => p.planId).sort()
    assert.deepEqual(ids(sharded), ids(chunked))
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('multi-app workspace (sharded): per-app policy dossiers -> deduplicated workflow plans; clean apps contribute none', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-p3-wf-multi-'))
  try {
    put(root, 'package.json', `${JSON.stringify({ name: 'org', private: true, workspaces: ['apps/*'] }, null, 2)}\n`)
    put(root, 'apps/api/package.json', NEST_PKG('api'))
    put(root, 'apps/api/src/projects/projects.controller.ts', nestController('projects', 'vulnerable'))
    put(root, 'apps/admin/package.json', NEST_PKG('admin'))
    put(root, 'apps/admin/src/boards/boards.controller.ts', nestController('boards', 'vulnerable'))
    put(root, 'apps/billing/package.json', NEST_PKG('billing'))
    put(root, 'apps/billing/src/reports/reports.controller.ts', nestController('reports', 'clean'))
    const r = await run(root, ON)
    assert.equal(r.matrixStats.mode, 'sharded_app')
    assert.equal(r.matrixStats.policyDossiers, 2, 'one dossier per vulnerable app, none for the clean app')
    const plans = r.workflowPlans ?? []
    assert.equal(plans.length, 2)
    assert.equal(new Set(plans.map(p => p.planId)).size, plans.length, 'plan ids are unique across shards')
    assert.deepEqual(plans.map(p => p.pathTemplate).sort(), ['/boards/:id/keys', '/projects/:id/keys'])
    assert.ok(plans.every(p => p.premiseRef?.includes('.controller.ts:')))

    const off = await run(root, { [POLICY_LEADS_ENV]: '0' })
    assert.equal(rbacOf(off).length, 0)
    assert.equal((await run(root, {})).workflowPlans?.length, 2, 'unset env is default-ON')
    assert.ok(!('workflowPlans' in off))
  } finally { rmSync(root, { recursive: true, force: true }) }
})

// ---- LeadMarket ingestion ---------------------------------------------------------------------------------------

test('LeadMarket.ingestWorkflowPlans supersedes the raw policy dossier lead on the same operation (no duplicate)', { skip: !existsSync(KIT) }, async () => {
  const r = await run(join(KIT, 'railforge', 'vulnerable'), ON)
  const routes = [{ routeKey: `${ORIGIN} PATCH /memberships/:id/role`, origin: ORIGIN, method: 'PATCH', pathTemplate: '/memberships/:id/role', authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true }]
  const market = new LeadMarket()
  market.seedFromDiscovery({ routes, principals: PRINCIPALS, codeAuditHypotheses: r.hypotheses })
  const onOp = () => market.listQueued().filter(l => l.operationKey === 'PATCH /memberships/:id/role')
  assert.equal(onOp().length, 1, 'raw dossier lead seeded')
  const raw = onOp()[0]!

  const ingest = market.ingestWorkflowPlans(r.workflowPlans ?? [])
  assert.deepEqual({ ingested: ingest.ingested, superseded: ingest.superseded, deduplicated: ingest.deduplicated, rejected: ingest.rejected },
    { ingested: 1, superseded: 1, deduplicated: 0, rejected: 0 })
  const leads = onOp()
  assert.equal(leads.length, 1, 'workflow plan replaces the raw lead instead of duplicating the operation')
  const wf = leads[0]!
  assert.equal(wf.specialistId, 'workflow_synthesizer')
  assert.equal(wf.handlerFileLine, raw.handlerFileLine, 'handler citation carried forward')
  assert.ok(wf.evidenceStrength >= raw.evidenceStrength)
  assert.deepEqual([...wf.requiredPersonas], ['org_a_owner', 'org_a_member'])
  assert.equal(market.getLead(raw.id), undefined)
  assert.equal(market.frontierState().unresolvedObligations, market.listQueued().filter(l => l.obligationKind).length, 'superseded lead leaves no orphan obligation')
  assert.equal(market.popNext()?.id, wf.id, 'workflow lead is prioritized first')

  // Re-ingesting the same plans is idempotent.
  const again = market.ingestWorkflowPlans(r.workflowPlans ?? [])
  assert.equal(again.ingested + again.superseded, 0)
  assert.equal(again.deduplicated, 1)
})

test('LeadMarket.ingestWorkflowPlans never re-probes an operation whose raw lead is already in flight', { skip: !existsSync(KIT) }, async () => {
  const r = await run(join(KIT, 'laradesk', 'vulnerable'), ON)
  const routes = [{ routeKey: `${ORIGIN} POST /members/{member}/promote`, origin: ORIGIN, method: 'POST', pathTemplate: '/members/{member}/promote', authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true }]
  const market = new LeadMarket()
  market.seedFromDiscovery({ routes, principals: PRINCIPALS, codeAuditHypotheses: r.hypotheses })
  const inFlight = market.popNext()!
  assert.equal(inFlight.operationKey, 'POST /members/{member}/promote')
  const ingest = market.ingestWorkflowPlans(r.workflowPlans ?? [])
  assert.deepEqual({ ingested: ingest.ingested, superseded: ingest.superseded, deduplicated: ingest.deduplicated }, { ingested: 0, superseded: 0, deduplicated: 1 })
  assert.deepEqual([...ingest.leadIds], [inFlight.id])
  assert.equal(market.listQueued().filter(l => l.operationKey === inFlight.operationKey).length, 0)
})

test('LeadMarket: cross-tenant secondary-FK plans supersede a raw tenant-isolation lead and collapse symmetric chains', { skip: !existsSync(KIT) }, async () => {
  const r = await run(join(KIT, 'edgekit', 'vulnerable'), ON)
  const market = new LeadMarket()
  market.enqueue({ id: 'raw_fk', operationKey: 'POST /trpc/task.create', vulnClass: 'tenant_isolation', targetOracle: 'authz', handlerFileLine: 'server/trpc.ts:13', evidenceStrength: 0.7, obligationKind: 'unverified_secondary_fk_binding' })
  // An unrelated oracle on the same operation is a different concern and is kept.
  market.enqueue({ id: 'raw_inj', operationKey: 'POST /trpc/task.create', vulnClass: 'sql_injection', targetOracle: 'injection' })
  const ingest = market.ingestWorkflowPlans(r.workflowPlans ?? [])
  assert.equal(ingest.superseded, 1)
  assert.equal(ingest.ingested, 1)
  assert.equal(ingest.deduplicated, (r.workflowPlans ?? []).length - 1, 'symmetric tenant chains share one market lead')
  const authz = market.listQueued().filter(l => l.operationKey === 'POST /trpc/task.create' && l.targetOracle === 'authz')
  assert.equal(authz.length, 1)
  assert.equal(authz[0]!.vulnClass, 'secondary_fk_bola')
  assert.equal(authz[0]!.handlerFileLine, 'server/trpc.ts:13')
  assert.ok(market.getLead('raw_inj'), 'different-oracle lead untouched')
  assert.equal(market.frontierState().unresolvedObligations, 1, 'the superseded raw obligation is carried by the workflow lead, not orphaned')
})
