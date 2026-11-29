/**
 * Class-level fast guard: grey-box World Graph visibility & coverage starvation.
 *
 *  1. `groupPrefix` groups top-level versioned (`/v<N>/<res>`), `/api[/v<N>]/<res>` and
 *     `/rest[/v<N>]/<res>` APIs per resource (no single `/v1` mega-group).
 *  2. `serializeWorldGraph` keeps distinct groups + multiple unprobed samples at the grey-box budget
 *     and still fits tight budgets.
 *  3. Grey-box `queueHighRiskCoverageSteps` never silently drops discovered API routes below the
 *     white-box risk floor; `scoreEndpointRisk` ranks mutating/high-value routes above static/health.
 *  4. Multi-tenant `rolesByTenant` + sealed-capability guidance reach the planner prompt without credentials.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildWorldGraphSnapshot, groupPrefix, GREY_BOX_WORLD_GRAPH_BYTE_BUDGET, serializeWorldGraph, worldGraphByteBudget,
  type WorldGraphExchangeInput, type WorldGraphSnapshot,
} from '../src/server/discovery/graph/world-graph.ts'
import { scoreEndpointRisk } from '../src/server/discovery/providers/phase0-recon.ts'
import { derivePersonaTenancy, isMultiTenantTenancy, plannerMessages } from '../src/server/llm-planner.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { Execution } from '../src/server/execution.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://gb-worldgraph.example.invalid'

test('groupPrefix groups versioned / namespaced REST APIs per resource', () => {
  assert.equal(groupPrefix('/v1/runners/shared/events'), '/v1/runners')
  assert.equal(groupPrefix('/v1/search/projects'), '/v1/search')
  assert.equal(groupPrefix('/v1/automations'), '/v1/automations')
  assert.equal(groupPrefix('/v2/deployments/:id/promote'), '/v2/deployments')
  assert.equal(groupPrefix('/api/v1/projects/:id'), '/api/v1/projects')
  assert.equal(groupPrefix('/rest/v2/orders/:id'), '/rest/v2/orders')
  assert.equal(groupPrefix('/api/users/:id'), '/api/users')
  assert.equal(groupPrefix('/rest/items'), '/rest/items')
  assert.equal(groupPrefix('/:id'), '/')
  assert.equal(groupPrefix('/v1/:id'), '/v1', 'a version segment followed by a param stays a single version group')
  assert.equal(groupPrefix('/health'), '/health')
})

const RESOURCES = [
  'runners', 'search', 'automations', 'deployments', 'projects', 'repos', 'pipelines', 'builds', 'previews',
  'invites', 'tokens', 'exports', 'webhooks', 'orders', 'disputes', 'members', 'audit',
]

function greyBoxSnapshot(): WorldGraphSnapshot {
  const endpoints: Array<{ origin: string; method: string; pathTemplate: string }> = []
  for (const res of RESOURCES) {
    for (const [method, suffix] of [['GET', ''], ['POST', ''], ['GET', '/:id'], ['PATCH', '/:id/settings']] as const) {
      endpoints.push({ origin: ORIGIN, method, pathTemplate: `/v1/${res}${suffix}` })
    }
  }
  // Only the collection route of each resource has been probed at runtime.
  const exchanges: WorldGraphExchangeInput[] = RESOURCES.flatMap(res => [
    { origin: ORIGIN, method: 'GET', pathAndQuery: `/v1/${res}`, personaHandle: 'alice', status: 200 },
    { origin: ORIGIN, method: 'GET', pathAndQuery: `/v1/${res}`, personaHandle: null, status: 401 },
  ])
  return buildWorldGraphSnapshot({ runId: 'run-gb', approvedOrigins: [ORIGIN], endpoints, exchanges, byteBudget: GREY_BOX_WORLD_GRAPH_BYTE_BUDGET })
}

test('serializeWorldGraph preserves distinct /v1 groups + multiple unprobed samples at the grey-box budget', () => {
  const snapshot = greyBoxSnapshot()
  assert.ok(snapshot.stats.endpoints >= 35)
  assert.equal(snapshot.groups.length, RESOURCES.length, 'one group per /v1 resource, never a single /v1 group')
  assert.equal(worldGraphByteBudget(false), GREY_BOX_WORLD_GRAPH_BYTE_BUDGET)
  assert.equal(worldGraphByteBudget(true), 4096)

  const json = serializeWorldGraph(snapshot, GREY_BOX_WORLD_GRAPH_BYTE_BUDGET)
  assert.ok(Buffer.byteLength(json, 'utf8') <= GREY_BOX_WORLD_GRAPH_BYTE_BUDGET)
  const parsed = JSON.parse(json) as WorldGraphSnapshot
  assert.ok(parsed.groups.length >= 15, `kept ${parsed.groups.length} groups`)
  assert.equal(parsed.truncation.omittedGroups, 0)
  const multi = parsed.groups.filter(g => g.sampleTemplates.length >= 2)
  assert.ok(multi.length >= 15, `groups with >= 2 samples: ${multi.length}`)
  for (const group of parsed.groups) {
    assert.ok(group.sampleTemplates.length <= 3)
    assert.notEqual(group.sampleTemplates[0], group.prefix, 'unprobed templates lead the sample list over the probed collection route')
  }

  for (const budget of [4096, 2048]) {
    const tight = serializeWorldGraph(snapshot, budget)
    assert.ok(Buffer.byteLength(tight, 'utf8') <= budget, `fits ${budget}B`)
    const tp = JSON.parse(tight) as WorldGraphSnapshot
    assert.equal(tp.groups.length + tp.truncation.omittedGroups, RESOURCES.length, 'omitted group count stays exact')
  }
})

test('scoreEndpointRisk ranks mutating + high-value API routes above static/health GET routes', () => {
  const health = scoreEndpointRisk('GET', '/health')
  const asset = scoreEndpointRisk('GET', '/static/app.js')
  const plainRead = scoreEndpointRisk('GET', '/v1/widgets')
  for (const [method, path] of [['GET', '/v1/search/projects'], ['GET', '/v1/runners/shared/events'], ['POST', '/v1/automations'],
    ['POST', '/v2/deployments/:id/promote'], ['POST', '/v1/widgets']] as const) {
    const score = scoreEndpointRisk(method, path)
    assert.ok(score >= 60, `${method} ${path} = ${score}`)
    assert.ok(score > plainRead && score > health && score > asset, `${method} ${path} outranks plain/static reads`)
  }
  assert.ok(health < plainRead && asset < plainRead, 'static/health reads stay below plain API reads')
  assert.equal(scoreEndpointRisk('POST', '/v1/widgets') - plainRead, 15, 'state-mutating methods add +15')
})

function stubBackend(): WorkerBackend {
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async verifyStaticAst(_aid, req) {
      return { verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
    },
    async openSession() { throw new Error('no worker sessions in this hermetic test') },
  }
}

test('grey-box queueHighRiskCoverageSteps does not silently drop discovered /v1 API routes', async t => {
  const { storage } = makeStore(t, 'kovo-gb-worldgraph-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
  const engine = new Execution(storage, { backend: stubBackend() })
  t.after(() => engine.stop())
  const { reconPlanner } = engine as unknown as { reconPlanner: ExecReconPlanner }
  const routes = [['GET', '/v1/search/projects'], ['GET', '/v1/runners/shared/events'], ['POST', '/v1/automations']] as const
  for (const [method, pathTemplate] of routes) {
    // Pre-fix risk (base 45 + 12 for mutating) sat below the white-box floor of 60 — model that starvation band.
    storage.upsertEndpoint({ runId, origin: ORIGIN, method, pathTemplate, source: 'openapi', riskScore: method === 'POST' ? 57 : 45 })
  }
  storage.upsertEndpoint({ runId, origin: ORIGIN, method: 'GET', pathTemplate: '/favicon.ico', source: 'spa_crawl', riskScore: 30 })
  const seeded = reconPlanner.queueHighRiskCoverageSteps(run, new Set([ORIGIN]), 20, [], 10)
  for (const [method, path] of routes) assert.ok(seeded.endpoints.includes(`${method} ${path}`), `${method} ${path} seeded: ${seeded.endpoints.join(', ')}`)
  assert.equal(seeded.endpoints[0], 'POST /v1/automations', 'risk-descending order')
  assert.ok(!seeded.endpoints.includes('GET /favicon.ico'), 'sub-floor static routes stay excluded')
})

test('multi-tenant rolesByTenant + sealed-capability guidance reach the planner prompt without credentials', () => {
  const tenancy = derivePersonaTenancy([
    { handle: 'dana', roleLabel: 'memberships=acme:admin, globex:viewer', privilege: null },
    { handle: 'frank', roleLabel: 'member [memberships=admin:org-a,member:org-b] (org-b)', privilege: null },
    { handle: 'erin', roleLabel: 'member', tenantRef: 'globex', privilege: 'member' },
  ])
  const dana = tenancy.find(p => p.handle === 'dana')!
  assert.deepEqual(dana.rolesByTenant, { acme: 'admin', globex: 'viewer' })
  assert.deepEqual(tenancy.find(p => p.handle === 'frank')!.rolesByTenant, { org_a: 'admin', org_b: 'member' })
  assert.deepEqual(tenancy.find(p => p.handle === 'erin')!.rolesByTenant, { globex: 'member' })
  assert.equal(isMultiTenantTenancy(tenancy), true)

  const snapshot = greyBoxSnapshot()
  const base = { runId: 'run-gb', goal: 'verify authorization boundaries', roundNo: 1, snapshot, approvedOrigins: [ORIGIN], profiles: [], remainingStepCap: 4 }
  const prompt = plannerMessages({ ...base, personaTenancy: tenancy }, '{}', 4)
  assert.ok(prompt.systemPrompt.includes('tenant-scoped session'))
  assert.ok(prompt.systemPrompt.includes('ctx.seal_capability') && prompt.systemPrompt.includes('Authorization Bearer'))
  const header = JSON.parse(prompt.user.split('\nWORLD_GRAPH=')[0]!) as { personaTenancy?: unknown }
  assert.deepEqual(header.personaTenancy, tenancy)
  for (const key of ['secret', 'password', 'loginConfig', 'session']) assert.ok(!prompt.user.includes(key), `no ${key} in planner context`)

  const single = plannerMessages({ ...base, personaTenancy: derivePersonaTenancy([{ handle: 'solo', roleLabel: 'member', tenantRef: 'acme' }]) }, '{}', 4)
  assert.ok(!single.systemPrompt.includes('tenant-scoped session'), 'single-tenant runs keep the base prompt')
  assert.ok(!single.user.includes('personaTenancy'))
})
