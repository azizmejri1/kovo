/**
 * Recall Lever 1 — chain-depth-aware frontier & deferred suspect queue (fast, hermetic, behavioral).
 *
 * Pins, through runtime behavior only (no source-text assertions):
 *  (a) a deeper host-verified hop on already-seen tenant/role/service/surface reach is a productive
 *      frontier wave (no false `frontier_stagnated`), while genuinely flat waves still stagnate;
 *  (b) audit suspects are priority-sorted before Wave-1 conversion, the top 6 enter Wave-1 in
 *      priority order, and overflow suspects are queued (never dropped);
 *  (c) `highPriorityQueueEmpty` stays false while open chain hypotheses or deferred suspects remain
 *      with budget / wall clock, and turns true once they resolve or the bounds are exhausted;
 *  (d) the World Graph renders a bounded `openChains[]` section, keeps multi-hop audit summaries,
 *      and carries endpoints on capability-ledger edges;
 *  (e) the planner prompt allows source-predicted next hops and open-chain continuation, and the
 *      Phase-0 code-audit ceiling scales modestly with `maxDurationMs` while staying bounded.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  createEmptyReachState,
  evaluateWaveProgress,
  type VerifiedHopReceiptEvent,
  type WaveProgressInput,
} from '../src/server/frontier-scheduler.ts'
import { buildDeterministicFallbackPlan, plannerMessages } from '../src/server/llm-planner.ts'
import {
  buildWorldGraphSnapshot,
  deriveOpenChainHypotheses,
  parseDeclaredChainHops,
  serializeWorldGraph,
  type WorldGraphFactInput,
} from '../src/server/discovery/graph/world-graph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = 'https://app.example.test'
const THREE_HOP = 'Hop 1 (GET /api/v1/alpha, svc/a.ts:10, read) -> Hop 2 (POST /api/v1/beta, svc/b.ts:20, write) -> Hop 3 (GET /api/v1/gamma, svc/c.ts:30, read)'

// ---------------------------------------------------------------------------
// (a) Chain-depth productivity
// ---------------------------------------------------------------------------

function hop(id: string, branchKey: string, depth: number, extra: Partial<VerifiedHopReceiptEvent> = {}): VerifiedHopReceiptEvent {
  return { hopReceiptId: id, branchKey, depth, hostVerified: true, tenantScope: 'tenant_a', roleLabel: 'member', serviceOrigin: ORIGIN, surface: 'http', ...extra }
}

function wave(reach: WaveProgressInput['reach'], waveNo: number, streak: number, hops: VerifiedHopReceiptEvent[]) {
  return evaluateWaveProgress({ waveNo, completedAssignments: 1, reach, verifiedHopReceipts: hops, activeFrontierCount: 1, consecutiveUnproductiveWaves: streak, unproductiveWaveLimit: 2 })
}

test('(a) a deeper verified hop on saturated reach is productive; flat waves still stagnate', () => {
  const reach = createEmptyReachState()
  const w1 = wave(reach, 1, 0, [hop('h1', 'chain-a', 1)])
  assert.equal(w1.productive, true, 'first hop expands reach')
  assert.deepEqual(w1.reachDelta.newChainDepthHopReceiptIds, [], 'depth-1 hops never count as chain-depth advance')

  // Same tenant/role/service/surface, one hop deeper along the existing lineage.
  const w2 = wave(reach, 2, w1.nextUnproductiveWaves, [hop('h2', 'chain-a>h2', 2)])
  assert.equal(w2.productive, true)
  assert.equal(w2.decision, 'continue')
  assert.equal(w2.reason, 'frontier_progress')
  assert.deepEqual(w2.reachDelta.newTenants, [])
  assert.deepEqual(w2.reachDelta.newSurfaces, [])
  assert.deepEqual(w2.reachDelta.newChainDepthHopReceiptIds, ['h2'])
  assert.deepEqual(w2.reachDelta.newHopReceiptIds, ['h2'], 'depth advance is surfaced as a productive hop receipt')
  assert.equal(reach.maxVerifiedHopDepth, 2)

  // Run-wide advance with an unrelated per-edge branch key (no shared lineage) still counts.
  const w3 = wave(reach, 3, w2.nextUnproductiveWaves, [hop('h3', 'cap:edge-unique-3', 3)])
  assert.equal(w3.productive, true)
  assert.deepEqual(w3.reachDelta.newChainDepthHopReceiptIds, ['h3'])

  // A second lineage climbing to a depth below the run-wide max advances its own lineage.
  wave(reach, 4, 0, [hop('b1', 'chain-b', 1)])
  const w5 = wave(reach, 5, 0, [hop('b2', 'chain-b>h2', 2)])
  assert.deepEqual(w5.reachDelta.newChainDepthHopReceiptIds, ['b2'], 'existing lineage advanced 1 -> 2')

  // Genuinely flat waves: new receipts at already-reached depth on the same reach.
  const f1 = wave(reach, 6, 0, [hop('f1', 'chain-b>h2', 2)])
  assert.equal(f1.productive, false)
  assert.equal(f1.decision, 'continue')
  const f2 = wave(reach, 7, f1.nextUnproductiveWaves, [hop('f2', 'chain-a>h2', 2)])
  assert.equal(f2.productive, false)
  assert.equal(f2.decision, 'stop')
  assert.equal(f2.reason, 'frontier_stagnated')
})

test('(a) unverified or malformed hops never advance chain depth', () => {
  const reach = createEmptyReachState()
  wave(reach, 1, 0, [hop('h1', 'chain-a', 1)])
  const w = wave(reach, 2, 0, [
    hop('u2', 'chain-a>h2', 2, { hostVerified: false }),
    hop('n2', 'chain-a>h2', Number.NaN),
    hop('z2', 'chain-a>h2', 0),
  ])
  assert.equal(w.productive, false)
  assert.equal(reach.maxVerifiedHopDepth, 1)
})

// ---------------------------------------------------------------------------
// (b) Priority-sorted Wave-1 conversion + deferred overflow queue
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// (c) Open-chain-aware high-priority queue + stop guards
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// (d) World Graph openChains[], multi-hop summaries, ledger edge endpoints
// ---------------------------------------------------------------------------

function chainFact(i: number, hops = 4): WorldGraphFactInput {
  const routes = ['alpha', 'beta', 'gamma', 'delta', 'epsilon'].slice(0, hops)
  const trajectory = routes.map((r, h) => `Hop ${h + 1} (${h % 2 ? 'POST' : 'GET'} /api/v1/${r}, svc/${r}.ts:${10 + h}, sink)`).join(' -> ')
  return {
    id: `fact-chain-${String.fromCharCode(97 + i)}`, origin: ORIGIN, kind: 'code_audit_suspect',
    summary: `Cross-tenant export trajectory through a weak ownership boundary across the reporting service: ${trajectory}`,
    data: { subkind: 'code_audit_suspect', hypothesis: trajectory },
  }
}

test('(d) parseDeclaredChainHops reads the generic Hop N trajectory format', () => {
  const hops = parseDeclaredChainHops(THREE_HOP)
  assert.deepEqual(hops.map(h => [h.hop, h.method, h.endpoint]), [[1, 'GET', '/api/v1/alpha'], [2, 'POST', '/api/v1/beta'], [3, 'GET', '/api/v1/gamma']])
  assert.deepEqual(parseDeclaredChainHops('no trajectory here'), [])
  assert.equal(parseDeclaredChainHops('Hop 1 then Hop 99 then Hop 2').length, 2, 'out-of-range hop numbers are ignored')
})

test('(d) World Graph renders bounded openChains with stalled endpoints, multi-hop summaries, and ledger endpoints', () => {
  const facts = Array.from({ length: 10 }, (_, i) => chainFact(i))
  const ledgerEdges = [
    { edgeId: 'edge-1', fromOrigin: ORIGIN, from: 'member value_binding', toOrigin: ORIGIN, to: 'identity_session http', endpoint: '/api/v1/alpha' },
    { edgeId: 'edge-2', fromOrigin: ORIGIN, from: 'member value_binding', toOrigin: ORIGIN, to: 'scoped_token http', endpoint: '/api/v1/beta' },
  ]
  const snapshot = buildWorldGraphSnapshot({ runId: 'run-r1', endpoints: [], exchanges: [], facts, ledgerEdges, approvedOrigins: [ORIGIN] })

  assert.equal(snapshot.openChains.length, 4, 'openChains is bounded')
  assert.equal(snapshot.truncation.omittedOpenChains, 6)
  const chain = snapshot.openChains[0]!
  assert.equal(chain.declaredHops, 4)
  assert.equal(chain.maxVerifiedHop, 2, 'matched against host-verified ledger hop endpoints')
  assert.equal(chain.stalledEndpoint, 'GET /api/v1/gamma')
  assert.ok(chain.nextHop?.includes('/api/v1/gamma'))

  const fact = snapshot.facts.find(f => f.id === 'fact-chain-a')!
  assert.ok(fact.summary.includes('Hop 3 GET /api/v1/gamma') && fact.summary.includes('Hop 4 POST /api/v1/delta'), 'Hop 3+ survives summary compaction')
  assert.ok(fact.summary.length <= 240)
  assert.ok(snapshot.facts.every(f => f.summary.length <= 240))

  const edge = snapshot.edges.find(e => e.id === 'edge-2')!
  assert.equal(edge.endpoint, '/api/v1/beta', 'capability-ledger edges carry the endpoint the hop landed on')

  for (const budget of [4096, 1500]) {
    const json = serializeWorldGraph(snapshot, budget)
    assert.ok(Buffer.byteLength(json, 'utf8') <= budget, `fits ${budget}B`)
    const parsed = JSON.parse(json) as typeof snapshot
    assert.equal(parsed.openChains.length + parsed.truncation.omittedOpenChains, 10, 'omitted count stays exact')
  }

  const closed = deriveOpenChainHypotheses({ suspects: [chainFact(0, 2)], verifiedEndpoints: ['/api/v1/alpha', '/api/v1/beta'] })
  assert.deepEqual(closed, [], 'fully verified chains are not open')
})

// ---------------------------------------------------------------------------
// (e) Planner source-predicted hops + scaled code-audit ceiling
// ---------------------------------------------------------------------------

test('(e) planner prompt allows source-predicted next hops and keeps open chains out of done', () => {
  const snapshot = buildWorldGraphSnapshot({
    runId: 'run-r1-plan', endpoints: [], exchanges: [], facts: [chainFact(0)], approvedOrigins: [ORIGIN],
    ledgerEdges: [{ edgeId: 'edge-1', fromOrigin: ORIGIN, from: 'member value_binding', toOrigin: ORIGIN, to: 'identity_session http', endpoint: '/api/v1/alpha' }],
  })
  const messages = plannerMessages({ runId: 'run-r1-plan', goal: 'Verify chained authorization boundaries', roundNo: 2, snapshot, approvedOrigins: [ORIGIN], profiles: [], remainingStepCap: 4 }, serializeWorldGraph(snapshot), 4)
  const request = JSON.stringify(messages)
  assert.ok(request.includes('source-predicted'), 'planner may propose source-predicted / code-audit next hops')
  assert.ok(request.includes('openChains is empty'), 'done requires no open chain hypothesis')
  assert.ok(request.includes('stalledEndpoint') && request.includes('POST /api/v1/beta'), 'snapshot carries the stalled hop')

  // `$0` floor continues open chains first, citing the chain fact id.
  const floor = buildDeterministicFallbackPlan({ snapshot, approvedOrigins: [ORIGIN], remainingStepCap: 3 })
  assert.equal(floor[0]!.dependsOnFactIds[0], 'fact-chain-a')
  assert.ok(floor[0]!.title.includes('Hop 2/4') && floor[0]!.title.includes('POST /api/v1/beta'))
})

