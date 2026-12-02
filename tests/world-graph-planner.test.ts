/**
 * Track B Cut 1 — pure-fact World Graph + lightweight closed-loop planner (behavioral tests only).
 *
 * Covers: deterministic <= 4 KB serialization with exact truncation accounting on a 500-endpoint app,
 * per-principal auth-matrix prioritization and edge/fact caps, compact program-graph controller
 * summary, planner answer parsing, and the `$0` / `--no-llm` deterministic fallback plan.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildDeterministicFallbackPlan,
  decidePlannerAnswer,
  plannerResponseSchema,
} from '../src/server/llm-planner.ts'
import {
  buildWorldGraphSnapshot,
  serializeWorldGraph,
  type BuildWorldGraphInput,
  type WorldGraphExchangeInput,
  type WorldGraphSnapshot,
} from '../src/server/discovery/graph/world-graph.ts'

const ORIGIN_A = 'https://app.example.test'
const ORIGIN_B = 'https://api.example.test'

function exchange(path: string, personaHandle: string | null, status: number, method = 'GET', origin = ORIGIN_A): WorldGraphExchangeInput {
  return { origin, method, pathAndQuery: path, personaHandle, status }
}

/** Digit-free route segment (`normalizeRouteTemplate` collapses digit-bearing segments to `:id`). */
function word(i: number): string {
  return `res${String(i).padStart(3, '0').replace(/\d/g, d => 'abcdefghij'[Number(d)]!)}`
}

/** Synthetic 500-endpoint app: 100 resource prefixes x 5 routes, plus edges/facts/code routes. */
function largeAppInput(): BuildWorldGraphInput {
  const endpoints: BuildWorldGraphInput['endpoints'][number][] = []
  const exchanges: WorldGraphExchangeInput[] = []
  for (let r = 0; r < 100; r += 1) {
    const base = `/api/v1/${word(r)}-with-a-long-descriptive-name`
    for (const [method, suffix] of [['GET', ''], ['GET', '/{id}'], ['POST', ''], ['PATCH', '/{id}'], ['DELETE', '/{id}']] as const) {
      endpoints.push({ origin: ORIGIN_A, method, pathTemplate: `${base}${suffix}` })
    }
    exchanges.push(exchange(`${base}/${1000 + r}`, 'alice', 200), exchange(`${base}/${1000 + r}`, null, r % 2 ? 401 : 200))
  }
  return {
    runId: 'run-large', approvedOrigins: [ORIGIN_A, ORIGIN_B], endpoints, exchanges,
    apiDependencies: Array.from({ length: 40 }, (_, i) => ({
      id: `dep-${i}`, resourceKey: `resource_${i}_identifier`, producerOrigin: ORIGIN_A, producerMethod: 'POST',
      producerPath: `/api/v1/resource-${i}/create`, consumerOrigin: i % 2 ? ORIGIN_B : ORIGIN_A, consumerMethod: 'GET', consumerPath: `/v2/items/${i}`,
    })),
    facts: Array.from({ length: 60 }, (_, i) => ({
      id: `fact-${String(i).padStart(2, '0')}`, origin: ORIGIN_A, kind: i % 3 ? 'note' : 'policy_gap',
      summary: `Observed structured response field difference number ${i} `.repeat(6), data: { route: `/api/v1/resource-${i}` },
    })),
    programGraph: {
      routes: Array.from({ length: 30 }, (_, i) => ({ id: `r${i}`, method: 'POST', path: `/api/v1/controller-${i}`, file: `services/api/controller-${i}.ts`, guards: i % 2 ? ['requireAuth'] : [] })),
      nodes: Array.from({ length: 30 }, (_, i) => ({ id: `s${i}`, kind: 'sink', symbol: 'db.query', sinkKind: 'sql' })),
      edges: Array.from({ length: 30 }, (_, i) => ({ fromId: `r${i}`, toId: `s${i}` })),
    },
  }
}

test('500-endpoint app serializes strictly <= 4096 UTF-8 bytes with exact truncation accounting', () => {
  const input = largeAppInput()
  const snapshot = buildWorldGraphSnapshot(input)
  assert.equal(snapshot.groups.length + snapshot.truncation.omittedGroups, 100, 'build-time group cap accounts for every prefix group')
  const json = serializeWorldGraph(snapshot, 4096)
  assert.ok(Buffer.byteLength(json, 'utf8') <= 4096, `serialized ${Buffer.byteLength(json, 'utf8')} bytes`)
  const parsed = JSON.parse(json) as WorldGraphSnapshot
  assert.equal(parsed.truncation.byteBudget, 4096)
  assert.equal(parsed.truncation.serializedBytes, Buffer.byteLength(json, 'utf8'), 'serializedBytes is the exact output size')
  assert.equal(parsed.groups.length + parsed.truncation.omittedGroups, 100)
  assert.equal(parsed.edges.length + parsed.truncation.omittedEdges, 40)
  assert.equal(parsed.facts.length + parsed.truncation.omittedFacts, 60)
  assert.equal(parsed.codeRoutes.length + parsed.truncation.omittedCodeRoutes, 30)
  assert.ok(parsed.groups.length >= 1, 'highest-priority groups survive pruning')
  assert.equal(serializeWorldGraph(snapshot, 4096), json, 'serialization is deterministic')
  assert.equal(snapshot.truncation.serializedBytes, undefined, 'input snapshot is not mutated')

  // Multi-byte summaries still respect the UTF-8 byte budget (not the UTF-16 length).
  const wide = buildWorldGraphSnapshot({ ...input, facts: input.facts!.map(f => ({ ...f, summary: '観測されたレスポンス差分 '.repeat(20) })) })
  const wideJson = serializeWorldGraph(wide, 2048)
  assert.ok(Buffer.byteLength(wideJson, 'utf8') <= 2048)
  const wideParsed = JSON.parse(wideJson) as WorldGraphSnapshot
  assert.equal(wideParsed.facts.length + wideParsed.truncation.omittedFacts, 60)
})

test('per-principal auth matrix ranks auth-asymmetric / mutating / unconfirmed groups first and caps edges/facts', () => {
  const snapshot = buildWorldGraphSnapshot({
    runId: 'run-matrix',
    endpoints: [
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/v1/catalog' },
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/v1/reports/{id}' },
      { origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/v1/orders' },
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/v1/orders/{id}' },
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/v1/invoices/{id}' },
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/health' },
    ],
    exchanges: [
      exchange('/api/v1/orders/41', 'alice', 200), exchange('/api/v1/orders/41', 'bob', 403), exchange('/api/v1/orders/41', null, 401),
      exchange('/api/v1/orders', 'alice', 201, 'POST'), exchange('/api/v1/orders', 'bob', 500, 'POST'),
      exchange('/api/v1/catalog', 'alice', 200), exchange('/api/v1/catalog', 'bob', 200), exchange('/api/v1/catalog', null, 200),
      exchange('/api/v1/reports/9', 'alice', 200), exchange('/api/v1/reports/9', null, 401),
      exchange('/api/v1/invoices/7', 'alice', 200), exchange('/api/v1/invoices/7', 'bob', 200),
    ],
    confirmedRefs: [{ origin: ORIGIN_A, method: 'GET', path: '/api/v1/reports/123' }],
    apiDependencies: Array.from({ length: 24 }, (_, i) => ({
      id: `dep-${String(i).padStart(2, '0')}`, resourceKey: `order_id_${i}`, producerOrigin: ORIGIN_A, producerMethod: 'POST', producerPath: `/api/v1/orders/${i}`,
      consumerOrigin: i < 3 ? ORIGIN_B : ORIGIN_A, consumerMethod: 'GET', consumerPath: `/v2/fulfil/${i}`,
    })),
    ledgerEdges: [{ edgeId: 'edge-ledger-1', fromOrigin: ORIGIN_A, from: 'member value_binding', toOrigin: ORIGIN_B, to: 'scoped_token http' }],
    facts: Array.from({ length: 30 }, (_, i) => ({
      id: `fact-${String(i).padStart(2, '0')}`, origin: ORIGIN_A, kind: 'note', summary: `Observed field ${i} ${'x'.repeat(300)}`,
      data: i === 29 ? { subkind: 'det_lead', route: '/api/v1/orders/5' } : {},
    })),
  })
  const orders = snapshot.groups.find(g => g.prefix === '/api/v1/orders')!
  assert.deepEqual(orders.authMatrix.alice, { '2xx': 2, '401': 0, '403': 0, other: 0 })
  assert.deepEqual(orders.authMatrix.bob, { '2xx': 0, '401': 0, '403': 1, other: 1 })
  assert.deepEqual(orders.authMatrix.anon, { '2xx': 0, '401': 1, '403': 0, other: 0 }, "null persona keys as 'anon'")
  assert.equal(orders.authAsymmetric, true)
  assert.equal(orders.mutating, true)
  assert.deepEqual(orders.methods, ['GET', 'POST'])
  assert.equal(snapshot.groups[0]!.prefix, '/api/v1/orders', 'asymmetric + mutating + unconfirmed group ranks first')

  const rank = (prefix: string) => snapshot.groups.findIndex(g => g.prefix === prefix)
  const catalog = snapshot.groups[rank('/api/v1/catalog')]!
  assert.equal(catalog.authAsymmetric, false, 'uniform 2xx across principals is symmetric')
  const reports = snapshot.groups[rank('/api/v1/reports')]!
  assert.equal(reports.confirmed, true, 'fully confirmed group is flagged')
  assert.ok(rank('/api/v1/invoices') < rank('/api/v1/reports') && rank('/api/v1/catalog') < rank('/api/v1/reports'),
    'unconfirmed read-only groups outrank an already-confirmed group')
  assert.equal(rank('/api/v1/reports'), snapshot.groups.length - 1, 'confirmed group ranks last')
  assert.ok(snapshot.groups.every(g => g.sampleTemplates.length <= 3))

  assert.equal(snapshot.edges.length, 16)
  assert.equal(snapshot.truncation.omittedEdges, 25 - 16)
  assert.ok(snapshot.edges.slice(0, 4).every(e => e.crossOrigin), 'cross-origin edges first')
  assert.equal(snapshot.edges[0]!.hostVerified, true, 'host-verified cross-origin ledger edge leads')
  assert.equal(snapshot.facts.length, 16)
  assert.equal(snapshot.truncation.omittedFacts, 14)
  assert.equal(snapshot.facts[0]!.id, 'fact-29', 'unconfirmed lead fact ranks first')
  assert.equal(snapshot.facts[0]!.lead, true)
  assert.ok(snapshot.facts.every(f => f.summary.length <= 120), 'fact summaries truncated to <= 120 chars')
})

test('compact program-graph controller summary keeps <= 12 routes with guards/sinks, unguarded sinks first', () => {
  const base: BuildWorldGraphInput = { runId: 'run-code', endpoints: [], exchanges: [] }
  assert.deepEqual(buildWorldGraphSnapshot(base).codeRoutes, [], 'no program graph -> no code routes')
  const snapshot = buildWorldGraphSnapshot({
    ...base,
    programGraph: {
      routes: Array.from({ length: 20 }, (_, i) => ({
        id: `route-${i}`, method: i % 2 ? 'get' : 'post', path: `/api/v1/widgets/${word(i)}`, file: `src/controllers/widgets-${i}.ts`,
        guards: i < 10 ? ['requireSession', 'ownsWidget'] : [],
      })),
      nodes: [{ id: 'sink-a', kind: 'sink', sinkKind: 'sql' }, { id: 'sink-b', kind: 'sink', sinkKind: 'fetch' }, { id: 'mw', kind: 'middleware' }],
      edges: [{ fromId: 'route-12', toId: 'sink-a' }, { fromId: 'route-12', toId: 'sink-b' }, { fromId: 'route-3', toId: 'sink-a' }, { fromId: 'route-4', toId: 'mw' }],
    },
  })
  assert.equal(snapshot.codeRoutes.length, 12)
  assert.equal(snapshot.truncation.omittedCodeRoutes, 8)
  assert.deepEqual(snapshot.codeRoutes[0], { method: 'POST', path: `/api/v1/widgets/${word(12)}`, file: 'src/controllers/widgets-12.ts', guards: [], sinks: ['sql', 'fetch'] })
  assert.deepEqual(snapshot.codeRoutes[1]!.sinks, ['sql'])
  assert.deepEqual(snapshot.codeRoutes[1]!.guards, ['requireSession', 'ownsWidget'])
})

test('decidePlannerAnswer and plannerResponseSchema accept a minimal valid planner answer', () => {
  const parsed = decidePlannerAnswer(JSON.stringify({ newSteps: [] }), 4)
  assert.equal(parsed.parseError, null)
  assert.equal(plannerResponseSchema.safeParse({ newSteps: [{ title: 't', hypothesis: 'h', origins: [ORIGIN_A] }] }).success, true)
})

test('$0 / --no-llm deterministic fallback plan synthesizes bounded proposals', () => {
  const snapshot = buildWorldGraphSnapshot({
    runId: 'run-floor', approvedOrigins: [ORIGIN_A, ORIGIN_B],
    endpoints: [{ origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/v1/catalog' }],
    exchanges: [
      exchange('/api/v1/orders/4', 'alice', 200), exchange('/api/v1/orders/4', null, 401),
      exchange('/api/v1/payouts/2', 'alice', 200, 'PATCH'), exchange('/api/v1/payouts/2', 'bob', 403, 'PATCH'),
      exchange('/api/v1/catalog', 'alice', 200), exchange('/api/v1/catalog', null, 200),
    ],
    facts: [
      { id: 'lead-1', origin: ORIGIN_A, kind: 'note', summary: 'Deterministic lead on export route.', data: { subkind: 'det_lead', route: '/api/v1/exports/9' } },
      { id: 'note-1', origin: ORIGIN_A, kind: 'note', summary: 'Plain observation without a route.' },
    ],
    apiDependencies: [{ id: 'dep-x', resourceKey: 'payout_id', producerOrigin: ORIGIN_A, producerMethod: 'POST', producerPath: '/api/v1/payouts', consumerOrigin: ORIGIN_B, consumerMethod: 'GET', consumerPath: '/v2/ledger/{id}' }],
  })
  const steps = buildDeterministicFallbackPlan({ snapshot, approvedOrigins: [ORIGIN_A, ORIGIN_B], remainingStepCap: 10 })
  assert.ok(steps.some(s => s.category === 'broken-access-control' && s.hypothesis.includes('/api/v1/payouts/:id') && s.priority === 88))
  assert.ok(steps.some(s => s.dependsOnFactIds.includes('lead-1') && s.hypothesis.includes('/api/v1/exports/:id')))
  assert.ok(steps.some(s => s.skills.includes('cross-host-chaining') && s.origins[0] === ORIGIN_B))
  assert.ok(!steps.some(s => s.title.includes('/api/v1/catalog')), 'symmetric groups produce no proposals')
  assert.ok(!steps.some(s => s.dependsOnFactIds.includes('note-1')), 'route-less non-lead facts produce no proposals')

  assert.equal(buildDeterministicFallbackPlan({ snapshot, approvedOrigins: [ORIGIN_A, ORIGIN_B], remainingStepCap: 2 }).length, 2)
  assert.equal(buildDeterministicFallbackPlan({ snapshot, approvedOrigins: [ORIGIN_A], remainingStepCap: 10, maxNewSteps: 3 }).length, 3)
  assert.deepEqual(buildDeterministicFallbackPlan({ snapshot, approvedOrigins: [ORIGIN_A, ORIGIN_B], remainingStepCap: 0 }), [])
  const onlyA = buildDeterministicFallbackPlan({ snapshot, approvedOrigins: [ORIGIN_A], remainingStepCap: 10 })
  assert.ok(onlyA.every(s => s.origins.every(o => o === ORIGIN_A)), 'proposals stay inside approved origins')
})
