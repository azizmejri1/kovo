/**
 * C32 2-lane swarm queue collapse (hermetic, fake drivers, `$0` LLM, < 2s):
 *   (a) the WDRR scheduler admits `leads` (CAM `bp/*` blueprints + Plane-1 differential leads, ~60%) and `surface`
 *       (everything else, ~40%) with `swarm.scheduler.lane_admitted.leads` / `.surface` emitted on every admission;
 *   (b) `SwarmFrontierLedger.noteFinished` mints ZERO speculative Pass-2 `hyp/*` / `bp/*` retries; a differential lead
 *       re-admits once, and only when a new entity recipe / tenant premise lands for its resource;
 *   (c) Pass-1 before Pass-2 on both lanes, `surface` precedence (spawns > `proto` mutations > high-impact sinks), and
 *       the `leads` blueprint / differential alternation;
 *   (d) only 0-hop sink hypotheses become `hyp/*` surface units; `>0`-hop sinks stay with the Code Auditor (CAM).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  CODE_AUDITOR_POOL_BOUNDS,
  SWARM_LANE_SHARES,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { isSeamCounter } from '../src/server/core/ports/run-graph.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { missionWorkerCap } from '../src/server/engine/code-auditor-scheduler.ts'
import {
  SwarmBlackboard,
  swarmClaimKey,
  type SwarmUnitTrack,
  type SwarmWorkUnit,
} from '../src/server/engine/swarm-blackboard.ts'
import { runSwarm, type SwarmTranscriptSink } from '../src/server/engine/swarm-coordinator.ts'
import {
  createLaneDeficits,
  selectNextLaneUnit,
  swarmLaneOf,
  type LaneQueueUnit,
  type SwarmLane,
} from '../src/server/engine/swarm-lane-scheduler.ts'
import { resolveWorkClassLease } from '../src/server/engine/swarm-turn-leases.ts'
import {
  admitNextSwarmWorker,
  createSwarmAdmissionState,
  SWARM_LANE_ADMITTED_EVENT,
} from '../src/server/engine/swarm-unit-admission.ts'
import {
  mintPass2FrontierUnits,
  SwarmFrontierLedger,
} from '../src/server/engine/swarm-unit-planning.ts'
import type { SwarmWorkerTurnDriver } from '../src/server/engine/swarm-worker.ts'

const A = 'https://app.test'

const unit = (
  module: string,
  track?: SwarmUnitTrack,
  pass?: 1 | 2,
  spt?: number,
): SwarmWorkUnit => ({
  origin: A,
  module,
  claimKey: swarmClaimKey(A, module),
  ...(track ? { track } : {}),
  ...(pass ? { pass } : {}),
  ...(spt !== undefined ? { structuralPriorityTier: spt } : {}),
})

/** Drain a queue through the lane scheduler, returning the admitted units in order. */
function drain<U extends LaneQueueUnit>(queue: U[]): U[] {
  const deficits = createLaneDeficits()
  const out: U[] = []
  for (
    let sel = selectNextLaneUnit(queue, deficits);
    sel;
    sel = selectNextLaneUnit(queue, deficits)
  ) {
    queue.splice(sel.index, 1)
    out.push(sel.unit)
  }
  return out
}

const isPass2 = (u: LaneQueueUnit): boolean => u.pass === 2

describe('2-lane WDRR scheduler', () => {
  it('admits leads ~60% / surface ~40% and emits both per-lane counters on every admission', () => {
    const units: SwarmWorkUnit[] = []
    for (let i = 0; i < 200; i++) units.push(unit(`autorize/rest/op${i}`, 'autorize'))
    for (let i = 0; i < 200; i++) units.push(unit(`hyp/f${i % 5}/m${i}`, 'high_impact_sink', 1, 9))
    for (let i = 0; i < 200; i++) units.push(unit(`api/rest${i}`, 'rest'))
    const bps = Array.from({ length: 200 }, (_, i) => unit(`bp/${i + 1}/sqli`, 'blueprint'))
    const counters = new Map<string, number>()
    const admittedEvents: Array<Record<string, unknown>> = []
    const ctx = {
      state: createSwarmAdmissionState(),
      blueprints: {
        get length() {
          return bps.length
        },
        peek: () => bps[0],
        take: () => bps.shift(),
      },
      units,
      windingDown: false,
      pendingCount: () => 0,
      takePending: () => undefined,
      claimUnit: (u: SwarmWorkUnit) => u,
      onEvent: (kind: string, detail: Record<string, unknown>) => {
        counters.set(kind, (counters.get(kind) ?? 0) + 1)
        if (kind === SWARM_LANE_ADMITTED_EVENT) admittedEvents.push(detail)
      },
    }
    const picks = Array.from({ length: 100 }, () => admitNextSwarmWorker(ctx)!)
    const byLane: Record<SwarmLane, number> = { leads: 0, surface: 0 }
    for (const u of picks) byLane[swarmLaneOf(u)]++
    for (const lane of Object.keys(SWARM_LANE_SHARES) as SwarmLane[])
      assert.ok(
        Math.abs(byLane[lane] - SWARM_LANE_SHARES[lane] * 100) <= 1,
        `${lane}: ${byLane[lane]}`,
      )
    const leads = counters.get('swarm.scheduler.lane_admitted.leads') ?? 0
    const surface = counters.get('swarm.scheduler.lane_admitted.surface') ?? 0
    assert.ok(leads > 0 && surface > 0)
    assert.deepEqual([leads, surface], [byLane.leads, byLane.surface])
    assert.equal(counters.get(SWARM_LANE_ADMITTED_EVENT), 100)
    assert.ok(
      admittedEvents.every(
        d => d.lane === swarmLaneOf({ module: String(d.module) }) || d.lane === 'leads',
      ),
    )
    assert.ok(isSeamCounter('swarm.scheduler.lane_admitted.leads'))
    assert.ok(isSeamCounter('swarm.scheduler.lane_admitted.surface'))
    // Both CAM blueprints and differential leads ride the leads lane (alternating head), never starving each other.
    const leadPicks = picks.filter(u => swarmLaneOf(u) === 'leads')
    const bpPicks = leadPicks.filter(u => u.module.startsWith('bp/')).length
    assert.ok(
      Math.abs(bpPicks - (leadPicks.length - bpPicks)) <= 1,
      `bp ${bpPicks}/${leadPicks.length}`,
    )
  })

  it('steals the empty lane share and returns null on an empty queue', () => {
    const sel = selectNextLaneUnit([unit('api/a', 'rest')], createLaneDeficits())!
    assert.equal(sel.lane, 'surface')
    assert.deepEqual(sel.stolenFrom, ['leads'])
    assert.equal(selectNextLaneUnit([], createLaneDeficits()), null)
    const shareSum = Object.values(SWARM_LANE_SHARES).reduce((a, b) => a + b, 0)
    assert.ok(Math.abs(shareSum - 1) < 1e-9, 'lane shares sum to 1')
  })

  it('routes CAM blueprints and differential leads to leads; hyp/* sinks, proto and rest to surface', () => {
    assert.equal(swarmLaneOf(unit('bp/1/sqli', 'blueprint')), 'leads')
    assert.equal(swarmLaneOf(unit('autorize/rest/op')), 'leads')
    assert.equal(swarmLaneOf(unit('api/lead', 'policy-lead')), 'leads')
    assert.equal(swarmLaneOf(unit('hyp/query_injection/orders', 'high_impact_sink')), 'surface')
    assert.equal(swarmLaneOf(unit('proto/trpc', 'proto')), 'surface')
    assert.equal(swarmLaneOf(unit('api/rest', 'rest')), 'surface')
    const bb = new SwarmBlackboard()
    const res = bb.enqueueBlueprintUnit({
      vulnClass: 'sqli',
      origin: A,
      method: 'GET',
      endpoint: '/api/reports/:id',
      sinkFile: 'src/reports.ts',
      emittedBy: 'code-auditor',
    })
    assert.ok(res.enqueued)
    assert.equal(res.unit.track, 'blueprint')
    assert.equal(swarmLaneOf(res.unit), 'leads')
  })

  it('surface order: pinned spawns > proto mutations > high-impact sinks (SPT desc) > rest, FIFO within', () => {
    const order = drain<LaneQueueUnit>([
      unit('api/r1', 'rest'),
      unit('hyp/a/low', 'blueprint', 1, 3),
      unit('proto/p1', 'proto'),
      unit('hyp/a/high', 'high_impact_sink', 1, 15),
      { module: '', laneHead: true },
      unit('proto/p2', 'proto'),
      unit('api/r2', 'rest'),
    ]).map(u => u.module)
    assert.deepEqual(order, [
      '',
      'proto/p1',
      'proto/p2',
      'hyp/a/high',
      'hyp/a/low',
      'api/r1',
      'api/r2',
    ])
  })
})

describe('Pass-1 before Pass-2', () => {
  it('Pass-2 lead retries never preempt untouched Pass-1 work on either lane', () => {
    const retries = Array.from({ length: 30 }, (_, i) => unit(`api/retry${i}`, 'policy-lead', 2))
    const fresh = [
      ...Array.from({ length: 10 }, (_, i) => unit(`api/s${i}`, 'rest')),
      ...Array.from({ length: 10 }, (_, i) => unit(`autorize/rest/op${i}`, 'autorize')),
    ]
    const order = drain([...retries, ...fresh])
    assert.equal(order.length, 50, 'no unit dropped')
    assert.equal(order.findIndex(isPass2), 20, 'every Pass-1 unit runs before the first retry')
  })

  it('a lane holding only Pass-2 retries is treated as empty while Pass-1 work is queued', () => {
    const deficits = createLaneDeficits()
    const sel = selectNextLaneUnit(
      [unit('api/lead', 'policy-lead', 2), unit('api/a', 'rest')],
      deficits,
    )
    assert.equal(sel?.unit.module, 'api/a')
    assert.ok(sel?.stolenFrom.includes('leads'), 'the Pass-2-only lane share is redistributed')
    assert.equal(deficits.leads, 0, 'the hidden lane accrues no credit')
  })

  it('mintPass2FrontierUnits marks retried leads pass 2 and keeps fresh frontier units Pass 1', () => {
    const lead = unit('api/lead', 'policy-lead')
    const res = mintPass2FrontierUnits({
      origins: [A],
      observations: [{ origin: A, method: 'POST', pathTemplate: '/api/widgets', status: 200 }],
      knownClaimKeys: new Set([lead.claimKey]),
      retryable: [{ unit: lead, seedMark: 0 }],
      seedMarkOf: () => 2,
      isQuarantined: () => false,
    })
    const retry = res.units.find(u => u.claimKey === lead.claimKey)
    assert.equal(retry?.pass, 2)
    assert.equal(retry?.track, 'policy-lead', 'the retry keeps its original track')
    const fresh = res.units.filter(u => u.claimKey !== lead.claimKey)
    assert.deepEqual(
      fresh.map(u => [u.module, u.pass]),
      [['api/widgets', undefined]],
    )
  })
})

describe('SwarmFrontierLedger.noteFinished', () => {
  const finish = (ledger: SwarmFrontierLedger, workerId: string, u: SwarmWorkUnit) => {
    ledger.noteClaimed(workerId, u, resolveWorkClassLease(u))
    ledger.noteFinished(workerId, false)
  }

  it('mints 0 speculative Pass-2 hyp/* or bp/* retries, even after new seed knowledge lands', () => {
    const board = new SwarmBlackboard()
    const ledger = new SwarmFrontierLedger(board)
    const speculative = [
      ...Array.from({ length: 20 }, (_, i) =>
        unit(`hyp/query_injection/m${i}`, 'high_impact_sink', 1, 12),
      ),
      ...Array.from({ length: 10 }, (_, i) => unit(`hyp/ssrf/m${i}`, 'blueprint', 1, 3)),
      ...Array.from({ length: 10 }, (_, i) => unit(`bp/${i + 1}/sqli`, 'blueprint')),
    ]
    ledger.admit(speculative)
    speculative.forEach((u, i) => finish(ledger, `hunter-${i}`, u))
    board.attestTenant('tenant-b')
    board.recordRecipe({
      entity: 'order',
      origin: A,
      method: 'POST',
      pathTemplate: '/orders',
      discoveredBy: 's',
    })
    const res = ledger.refresh([A], () => false)
    assert.equal(res.units.filter(isPass2).length, 0)
    assert.deepEqual(res.retried, [])
  })

  it('re-admits a differential lead once, only after a new recipe lands on its own resource', () => {
    const board = new SwarmBlackboard()
    const ledger = new SwarmFrontierLedger(board)
    const lead = unit('api/orders', 'policy-lead')
    ledger.admit([lead])
    finish(ledger, 'hunter-1', lead)
    board.recordRecipe({
      entity: 'invoice',
      origin: A,
      method: 'POST',
      pathTemplate: '/api/invoices',
      discoveredBy: 's',
    })
    board.recordRecipe({
      entity: 'order',
      origin: 'https://other.test',
      method: 'POST',
      pathTemplate: '/api/orders',
      discoveredBy: 's',
    })
    assert.equal(
      ledger.refresh([A], () => false).retried.length,
      0,
      'recipes for other resources never re-admit',
    )
    board.recordRecipe({
      entity: 'order',
      origin: A,
      method: 'POST',
      pathTemplate: '/api/orders',
      discoveredBy: 's',
    })
    const res = ledger.refresh([A], () => false)
    assert.deepEqual(
      res.units.map(u => [u.module, u.pass]),
      [['api/orders', 2]],
    )
    board.attestTenant('tenant-c')
    assert.equal(ledger.refresh([A], () => false).units.length, 0, 'retried at most once')
  })

  it('a new attested tenant premise re-admits an unconfirmed autorize lead', () => {
    const board = new SwarmBlackboard()
    const ledger = new SwarmFrontierLedger(board)
    const lead = unit('autorize/rest/orders', 'autorize')
    ledger.admit([lead])
    finish(ledger, 'hunter-1', lead)
    assert.equal(ledger.refresh([A], () => false).units.length, 0)
    board.attestTenant('tenant-b')
    assert.deepEqual(
      ledger.refresh([A], () => false).units.map(u => u.module),
      ['autorize/rest/orders'],
    )
  })
})

describe('sink hypothesis routing', () => {
  const sink = (id: string, operationKey: string, hops: number): CompiledSinkHypothesis => ({
    id,
    family: 'orm_tenant_scope',
    kind: 'unscoped_orm_access',
    file: 'src/orders.ts',
    line: 12,
    entrypointFile: 'src/orders.ts',
    entrypointLine: 4,
    entrypointKind: 'http',
    operationKey,
    hops,
    unboundParams: ['orderId'],
    codeSlice: '',
    suggestedOracle: 'tenancy_canary',
    summary: 'ORM write keyed by a caller-controlled id without a tenant predicate',
  })

  it('only 0-hop sinks become hyp/* surface units; >0-hop sinks stay with the CAM', async () => {
    const knowledge = buildAppKnowledgeIndex({
      routes: [],
      staticSurface: {
        routeIr: [],
        sinkHypotheses: [
          sink('s0', 'http:POST /api/orders', 0),
          sink('s2', 'http:POST /api/items', 2),
        ],
        serverActions: { sourceOnly: [] },
      },
    })
    const bb = new SwarmBlackboard()
    const claimed: string[] = []
    bb.onEvent(e => {
      if (e.kind === 'work_claimed') claimed.push(e.claim.module)
    })
    const driver: SwarmWorkerTurnDriver = async req => ({
      actions: [{ tool: 'complete', callId: `k_${req.workerId}_${req.turn}`, reason: 'done' }],
    })
    let turns = 0
    const transcript: SwarmTranscriptSink = {
      recordTurn: () => void (turns += 1),
      flush: async () => undefined,
      turnsWritten: () => turns,
    }
    await runSwarm({
      runId: 'run_queue_collapse_hops',
      origins: [A],
      routes: [],
      knowledge,
      blackboard: bb,
      driver,
      executeTool: async () => '{"ok":true}',
      transcript,
      hunterPoolMin: 1,
      hunterPoolMax: 1,
      maxTotalTurns: 50,
    })
    const hyp = claimed.filter(m => m.startsWith('hyp/'))
    assert.deepEqual(hyp, ['hyp/orm_tenant_scope/api/orders'])
  })
})

describe('CAM mission concurrency floor', () => {
  it('never collapses to one serial mission worker on a positive governor limit', () => {
    assert.ok(missionWorkerCap(6) >= CODE_AUDITOR_POOL_BOUNDS.minSlots)
    for (let limit = 1; limit <= 6; limit++)
      assert.equal(missionWorkerCap(limit), CODE_AUDITOR_POOL_BOUNDS.minSlots, String(limit))
    assert.equal(missionWorkerCap(1_000), CODE_AUDITOR_POOL_BOUNDS.maxSlots)
    for (const stalled of [0, -4, Number.NaN]) assert.equal(missionWorkerCap(stalled), 1)
  })
})
