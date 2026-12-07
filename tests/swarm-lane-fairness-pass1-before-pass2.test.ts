/**
 * Swarm lane fairness class guards: Pass-2 retries never preempt untouched Pass-1 work on any lane, the `sweep` lane
 * orders `policy-lead` > `proto` > `rest`, `bp/*` units carry the `blueprint` track, the CAM mission pool never
 * collapses to one serial worker on a positive governor limit, and a run-scale queue keeps the sweep lane's share.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  CODE_AUDITOR_POOL_BOUNDS,
  SWARM_LANE_SHARES,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { missionWorkerCap } from '../src/server/engine/code-auditor-scheduler.ts'
import {
  SwarmBlackboard,
  swarmClaimKey,
  type SwarmUnitTrack,
  type SwarmWorkUnit,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  createLaneDeficits,
  selectNextLaneUnit,
  swarmLaneOf,
  type LaneQueueUnit,
} from '../src/server/engine/swarm-lane-scheduler.ts'
import {
  admitNextSwarmWorker,
  createSwarmAdmissionState,
} from '../src/server/engine/swarm-unit-admission.ts'
import { mintPass2FrontierUnits } from '../src/server/engine/swarm-unit-planning.ts'

const A = 'https://app.test'

const unit = (module: string, track?: SwarmUnitTrack, pass?: 1 | 2): SwarmWorkUnit => ({
  origin: A,
  module,
  claimKey: swarmClaimKey(A, module),
  ...(track ? { track } : {}),
  ...(pass ? { pass } : {}),
})

/** Drain a queue through the lane scheduler, returning the admitted units in order. */
function drain<U extends LaneQueueUnit>(queue: U[]): U[] {
  const deficits = createLaneDeficits()
  const out: U[] = []
  for (;;) {
    const sel = selectNextLaneUnit(queue, deficits)
    if (!sel) return out
    queue.splice(sel.index, 1)
    out.push(sel.unit)
  }
}

const isPass2 = (u: LaneQueueUnit): boolean => u.pass === 2

describe('Pass-1 before Pass-2 lane admission', () => {
  it('50 Pass-2 hyp/* retries never preempt 10 untouched Pass-1 sweep units', () => {
    const retries = Array.from({ length: 50 }, (_, i) =>
      unit(`hyp/query_injection/r${i}`, 'high_impact_sink', 2),
    )
    const tracks = ['policy-lead', 'proto', 'rest'] as const
    const sweep = Array.from({ length: 10 }, (_, i) => unit(`api/s${i}`, tracks[i % 3]))
    const order = drain([...retries, ...sweep])
    assert.equal(order.length, 60)
    assert.ok(
      order.slice(0, 10).every(u => !isPass2(u) && swarmLaneOf(u.module) === 'sweep'),
      'every Pass-1 sweep unit runs before the first Pass-2 retry',
    )
    assert.ok(order.slice(10).every(isPass2), 'the retries run once Pass 1 drains (never dropped)')
  })

  it('a lane holding only Pass-2 retries is treated as empty while Pass-1 work is queued', () => {
    const deficits = createLaneDeficits()
    const queue = [unit('hyp/x/retry', 'high_impact_sink', 2), unit('api/a', 'rest')]
    const sel = selectNextLaneUnit(queue, deficits)
    assert.equal(sel?.unit.module, 'api/a')
    assert.ok(sel?.stolenFrom.includes('hyp'), 'the Pass-2-only lane share is redistributed')
    assert.equal(deficits.hyp, 0, 'the hidden lane accrues no credit')
  })

  it('production admission forwards pass/track to the lane scheduler (no field erasure at the seam)', () => {
    const units = [
      unit('hyp/query_injection/retry', 'high_impact_sink', 2),
      unit('api/rest', 'rest'),
      unit('api/lead', 'policy-lead'),
    ]
    const ctx = {
      state: createSwarmAdmissionState(),
      blueprints: { length: 0, peek: () => undefined, take: () => undefined },
      units,
      windingDown: false,
      pendingCount: () => 0,
      takePending: () => undefined,
      claimUnit: (u: SwarmWorkUnit) => u.module,
      onEvent: () => undefined,
    }
    const picks = [admitNextSwarmWorker(ctx), admitNextSwarmWorker(ctx), admitNextSwarmWorker(ctx)]
    assert.deepEqual(picks, ['api/lead', 'api/rest', 'hyp/query_injection/retry'])
  })

  it('mintPass2FrontierUnits marks retried units pass 2 and keeps fresh frontier units Pass 1', () => {
    const lead = unit('api/lead', 'policy-lead')
    const res = mintPass2FrontierUnits({
      origins: [A],
      observations: [{ origin: A, method: 'POST', pathTemplate: '/api/widgets', status: 200 }],
      knownClaimKeys: new Set([lead.claimKey]),
      retryable: [{ unit: lead, seedMark: 0 }],
      seedMark: 2,
      isQuarantined: () => false,
    })
    const retry = res.units.find(u => u.claimKey === lead.claimKey)
    assert.equal(retry?.pass, 2)
    assert.equal(retry?.track, 'policy-lead', 'the retry keeps its original track')
    const fresh = res.units.filter(u => u.claimKey !== lead.claimKey)
    assert.equal(fresh.length, 1)
    assert.equal(fresh[0]!.pass, undefined, 'a never-run frontier unit stays Pass 1')
  })
})

describe('sweep lane track precedence', () => {
  it('orders policy-lead > proto > rest/other deterministically, FIFO within each track', () => {
    const queue = [
      unit('api/r1', 'rest'),
      unit('proto/p1', 'proto'),
      unit('api/u1'),
      unit('api/l1', 'policy-lead'),
      unit('proto/p2', 'proto'),
      unit('api/r2', 'rest'),
      unit('api/l2', 'policy-lead'),
    ]
    const order = drain(queue).map(u => u.module)
    assert.deepEqual(order, [
      'api/l1',
      'api/l2',
      'proto/p1',
      'proto/p2',
      'api/r1',
      'api/u1',
      'api/r2',
    ])
  })

  it('a pinned lane-head spawn still heads the sweep lane', () => {
    const order = drain<LaneQueueUnit>([
      unit('api/l1', 'policy-lead'),
      { module: '', laneHead: true },
    ])
    assert.deepEqual(
      order.map(u => u.module),
      ['', 'api/l1'],
    )
  })
})

describe('blueprint unit track', () => {
  it('enqueueBlueprintUnit stamps the high-impact blueprint track on every bp/* unit', () => {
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
    assert.equal(swarmLaneOf(res.unit.module), 'bp')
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

describe('run-scale lane fairness', () => {
  it('200 Pass-1 units + 30 Pass-2 retries: sweep keeps >= 25% of early admissions and Pass 2 waits', () => {
    const queue: SwarmWorkUnit[] = [
      ...Array.from({ length: 46 }, (_, i) => unit(`hyp/fam${i % 5}/m${i}`, 'high_impact_sink')),
      ...Array.from({ length: 30 }, (_, i) => unit(`autorize/rest/op${i}`, 'autorize')),
      ...Array.from({ length: 40 }, (_, i) => unit(`api/lead${i}`, 'policy-lead')),
      ...Array.from({ length: 40 }, (_, i) => unit(`proto/c${i}`, 'proto')),
      ...Array.from({ length: 40 }, (_, i) => unit(`api/rest${i}`, 'rest')),
      ...Array.from({ length: 4 }, (_, i) => unit(`bp/${i + 1}/sqli`, 'blueprint')),
    ]
    assert.equal(queue.length, 200)
    // Adversarial: the Pass-2 retries sit at the head of the queue on the hyp and sweep lanes.
    queue.unshift(
      ...Array.from({ length: 20 }, (_, i) => unit(`hyp/retry/r${i}`, 'high_impact_sink', 2)),
      ...Array.from({ length: 10 }, (_, i) => unit(`api/retry${i}`, 'policy-lead', 2)),
    )
    const order = drain(queue)
    assert.equal(order.length, 230, 'no unit dropped')
    const firstPass2 = order.findIndex(isPass2)
    assert.equal(firstPass2, 200, 'zero Pass-2 retries run before Pass 1 drains')
    const early = order.slice(0, 40)
    const sweepEarly = early.filter(u => swarmLaneOf(u.module) === 'sweep').length
    assert.ok(sweepEarly / early.length >= 0.25, `sweep early share ${sweepEarly}/40`)
    const lanes = new Set(early.map(u => swarmLaneOf(u.module)))
    assert.deepEqual([...lanes].sort(), ['autorize', 'bp', 'hyp', 'sweep'], 'no lane starved early')
    const sweepTracks = order
      .slice(0, 200)
      .filter(u => swarmLaneOf(u.module) === 'sweep')
      .map(u => u.track)
    assert.ok(
      sweepTracks.slice(0, 40).every(t => t === 'policy-lead'),
      'policy-lead heads the sweep lane',
    )
    const shareSum = Object.values(SWARM_LANE_SHARES).reduce((a, b) => a + b, 0)
    assert.ok(Math.abs(shareSum - 1) < 1e-9, 'lane shares sum to 1')
  })
})
