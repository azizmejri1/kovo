/**
 * v6 determinism contract: identical inputs produce the identical probe plan/confirmation set.
 *
 * The floor is measured by repeating the same cell and comparing confirmed site ids; at the unit
 * level that reduces to canonical ordering:
 *  - endpoint ranking / phase-0 plan selection / variant collapse are total orders that never
 *    inherit store row order (SQLite breaks risk ties on random row ids);
 *  - persona pairs and harvested object ids are canonical, so probe payloads are byte-identical;
 *  - `det_lead` upgrade selection is severity/identity ordered, not fact-row ordered;
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { Execution, selectRankedProbeTargets } from '../src/server/execution.ts'
import {
  collapseRouteVariants,
  enumerateHypotheses,
  rankEndpoints,
  rankEngineParams,
} from '../src/server/discovery/detectors/deterministic-engine.ts'
import type { EndpointHarvest, EngineEndpoint, EngineParam } from '../src/server/discovery/detectors/deterministic-engine.ts'
import { graphLeadTargets } from '../src/server/graph-leads.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Internals = {
  recordFloorMetrics: (runId: string, reason: string) => void
}

function internals(execution: Execution): Internals {
  return execution as unknown as Internals
}

function endpoint(overrides: Partial<EngineEndpoint> & Pick<EngineEndpoint, 'id' | 'method' | 'pathTemplate'>): EngineEndpoint {
  return {
    origin: 'http://127.0.0.1:4100',
    params: [],
    riskScore: 40,
    ...overrides,
  }
}

function permutations<T>(items: readonly T[]): T[][] {
  return [[...items], [...items].reverse(), [...items].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))]
}

test('endpoint ranking is a total order independent of store arrival order', () => {
  const endpoints: EngineEndpoint[] = [
    endpoint({ id: 'e1', method: 'GET', pathTemplate: '/api/invoices' }),
    endpoint({ id: 'e2', method: 'POST', pathTemplate: '/api/invoices' }),
    endpoint({ id: 'e3', method: 'GET', pathTemplate: '/api/invoices' }),
    endpoint({ id: 'e4', method: 'DELETE', pathTemplate: '/api/invoices' }),
    endpoint({ id: 'e5', method: 'GET', pathTemplate: '/api/orders' }),
  ]
  const keys = permutations(endpoints).map(order =>
    rankEndpoints(order).map(ep => `${ep.origin}|${ep.method.toUpperCase()}|${ep.pathTemplate}`))
  assert.deepEqual(keys[1], keys[0])
  assert.deepEqual(keys[2], keys[0])
  assert.equal(keys[0].length, endpoints.length, 'no endpoint is dropped by ranking')
})

test('phase-0 probe-plan selection and route collapse never depend on input order', () => {
  const endpoints: EngineEndpoint[] = [
    endpoint({ id: 'a', method: 'GET', pathTemplate: '/api/items', riskScore: 50 }),
    endpoint({ id: 'b', method: 'POST', pathTemplate: '/api/items', riskScore: 50 }),
    endpoint({ id: 'c', method: 'GET', pathTemplate: '/api/items/:id', riskScore: 50 }),
    endpoint({ id: 'd', method: 'GET', pathTemplate: '/api/items/:itemId', riskScore: 50 }),
    endpoint({ id: 'e', method: 'GET', pathTemplate: '/api/users/:id', riskScore: 50 }),
  ]
  const plan = { totalRoutes: 5, sample: ['GET /api/items', 'GET /api/users/:id'] }
  const selected = permutations(endpoints).map(order =>
    selectRankedProbeTargets(order, plan, { cap: 3 }).targets.map(ep => `${ep.method} ${ep.pathTemplate}`))
  assert.deepEqual(selected[1], selected[0])
  assert.deepEqual(selected[2], selected[0])
  assert.deepEqual(selected[0].slice(0, 2), ['GET /api/items', 'GET /api/users/:id'])
  // Fill order is the canonical total order, never the caller's array order.
  assert.deepEqual(selected[0][2], 'GET /api/items/:id')

  const collapsed = permutations(endpoints).map(order =>
    collapseRouteVariants(order).map(ep => `${ep.method} ${ep.pathTemplate}`).sort())
  assert.deepEqual(collapsed[1], collapsed[0])
  assert.deepEqual(collapsed[2], collapsed[0])
})

test('enumeration, persona pairs and harvested ids are canonical', () => {
  const endpoints: EngineEndpoint[] = [
    endpoint({
      id: 'ep-invoice',
      method: 'GET',
      pathTemplate: '/api/invoices/:id',
      riskScore: 55,
      params: [{ name: 'id', location: 'path', declaredType: 'integer' }],
    }),
    endpoint({
      id: 'ep-search',
      method: 'GET',
      pathTemplate: '/api/search',
      riskScore: 45,
      params: [
        { name: 'q', location: 'query', declaredType: 'string' },
        { name: 'sort', location: 'query', declaredType: 'string' },
      ],
    }),
  ]
  const harvests = new Map<string, EndpointHarvest>([
    ['ep-invoice', {
      ownerIds: ['10', '2', '7'],
      otherIds: ['11', '3'],
      fields: ['id', 'total', 'status'],
      values: { total: ['42'], status: ['paid'] },
      otherValues: {},
      seedValues: ['invoice'],
      activeQueryParams: [],
      viewerIds: ['12', '4'],
    }],
    ['ep-search', {
      ownerIds: [],
      otherIds: [],
      fields: [],
      values: {},
      otherValues: {},
      seedValues: [],
      activeQueryParams: ['q'],
      viewerIds: [],
    }],
  ])
  const personas = [
    { handle: 'zara', roleLabel: 'member (beta)', privilege: 'member' as const, tenant: 'beta' },
    { handle: 'alice', roleLabel: 'member (acme)', privilege: 'member' as const, tenant: 'acme' },
    { handle: 'bob', roleLabel: 'viewer (acme)', privilege: 'viewer' as const, tenant: 'acme' },
    { handle: 'root', roleLabel: 'admin', privilege: 'admin' as const },
  ]
  const run = (order: readonly EngineEndpoint[], harvestOrder: EndpointHarvest[]) => enumerateHypotheses(
    rankEndpoints(collapseRouteVariants(order)),
    new Map([
      ['ep-invoice', harvestOrder[0]!],
      ['ep-search', harvestOrder[1]!],
    ]),
    { tier: 3, personas: [...personas].reverse() },
  ).map(hyp => ({
    key: hyp.key,
    probeClass: hyp.probeClass,
    path: hyp.pathAndQuery,
    owner: hyp.ownerPersona ?? null,
    other: hyp.otherPersona ?? null,
    ids: hyp.resourceIds ?? [],
  }))

  const a = run(endpoints, [...harvests.values()])
  const b = run([...endpoints].reverse(), [...harvests.values()])
  assert.deepEqual(b, a, 'permuted endpoint order produces the identical hypothesis set')
  assert.ok(a.length > 0)
  assert.ok(a.some(hyp => hyp.ids.length > 0), 'object-level hypotheses carry harvested ids')
})

test('parameter ranking is stable on equal scores', () => {
  const params: EngineParam[] = [
    { name: 'zeta', location: 'query', declaredType: 'string' },
    { name: 'alpha', location: 'query', declaredType: 'string' },
    { name: 'beta', location: 'query', declaredType: 'string' },
  ]
  const a = rankEngineParams(params).map(item => item.param.name)
  const b = rankEngineParams([...params].reverse()).map(item => item.param.name)
  assert.deepEqual(a, ['alpha', 'beta', 'zeta'])
  assert.deepEqual(b, a)
})

test('program-graph leads are severity/identity ordered, not fact-row ordered', () => {
  const facts = [
    { origin: 'http://b.example', data: { kind: 'det_lead', source: 'program_graph', method: 'GET', endpoint: '/b', severity: 'medium' } },
    { origin: 'http://a.example', data: { kind: 'det_lead', source: 'program_graph', method: 'POST', endpoint: '/z', severity: 'critical' } },
    { origin: 'http://a.example', data: { kind: 'det_lead', source: 'program_graph', method: 'GET', endpoint: '/a', severity: 'high' } },
  ]
  const a = graphLeadTargets(facts).map(target => `${target.method} ${target.origin}${target.pathTemplate}`)
  const b = graphLeadTargets([...facts].reverse()).map(target => `${target.method} ${target.origin}${target.pathTemplate}`)
  assert.deepEqual(a, ['POST http://a.example/z', 'GET http://a.example/a', 'GET http://b.example/b'])
  assert.deepEqual(b, a)
})

test('floor summary metrics survive event-log pagination (deep floor emits >3k events)', async (t) => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { budgetRequests: 2_000 })
  storage.updateRun(runId, { phase: 'investigation', status: 'running' })
  const execution = new Execution(storage)
  t.after(() => execution.stop())

  for (let i = 0; i < 3_500; i += 1) storage.event(runId, 'deterministic_engine.probe', `probe ${i}`, { i })
  storage.event(runId, 'deterministic_engine.summary', 'floor summary', { requestsUsed: 1_161, confirmed: 9, stoppedReason: 'complete' })
  storage.event(runId, 'deterministic_engine.lead', 'lead', { endpoint: '/api/x' })

  internals(execution).recordFloorMetrics(runId, 'phase3')
  const summary = storage.eventsAfter(runId, 0, 5_000).filter(event => event.kind === 'deterministic_floor.summary').at(-1)
  assert.ok(summary, 'summary emitted after a >3k-event floor')
  const detail = summary!.detail as Record<string, unknown>
  assert.equal(detail.floorRequests, 1_161)
  assert.equal(detail.floorStandaloneExpected, 9)
  assert.equal(detail.floorLeadsEmitted, 1)
})
