/**
 * C29 W0A swarm scheduling primitives (pure, hermetic, `$0` LLM):
 *   (a) 4-lane fair-share scheduler admits every `hyp/*` SPT tier (SPT desc) even under heavy `bp/*` bursts;
 *   (b) finite work-class turn leases, the single progress renewal, the non-confirming verify breaker and wind-down;
 *   (c) burn-rate pacer widens 16 -> 32 while spend lags, never past the LLM concurrency governor limit;
 *   (d) resource-grouped Autorize coalescing packs 4-8 operations per unit without dropping any dossier;
 *   (e) the asset pool width never short-circuits on an internally scaled `run.workerConcurrency`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { maxWorkerConcurrency } from '../src/domain.ts'
import { LLM_CONCURRENCY_GOVERNOR_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import {
  CODE_AUDITOR_POOL_BOUNDS,
  SWARM_AUTORIZE_COALESCE,
  SWARM_BURN_RATE_PACER,
  SWARM_LANE_SHARES,
  SWARM_WORK_CLASS_LEASES,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { resolveCodeAuditorUsdCeiling } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import {
  CODE_AUDITOR_SCHEDULER_BOUNDS,
  missionUsdCap,
  missionWorkerCap,
} from '../src/server/engine/code-auditor-scheduler.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { runSwarm } from '../src/server/engine/swarm-coordinator.ts'
import {
  AUTORIZE_UNIT_COALESCE_GROUPS,
  autorizeResourcePrefix,
  autorizeUnitModuleOf,
  isAutorizeUnitModule,
  planAutorizeWorkUnits,
} from '../src/server/engine/autorize-handoff.ts'
import type { AutorizeAnomalyDossier } from '../src/server/engine/autorize-confirm.ts'
import {
  createLaneDeficits,
  resolveBurnRatePoolWidth,
  selectNextLaneUnit,
  swarmLaneOf,
  type LaneQueueUnit,
  type SwarmLane,
} from '../src/server/engine/swarm-lane-scheduler.ts'
import {
  advanceTurnLease,
  createTurnLeaseState,
  evaluateTurnLease,
  resolveWorkClassLease,
  turnLeaseLimit,
  type TurnLeaseState,
} from '../src/server/engine/swarm-turn-leases.ts'
import {
  resolveV9AssetConcurrency,
  sessionAssetSurface,
} from '../src/server/orchestration/run-session-turn-sources.ts'

const unit = (module: string, spt?: number): LaneQueueUnit => ({
  module,
  ...(spt === undefined ? {} : { structuralPriorityTier: spt }),
})

describe('4-lane fair-share scheduler', () => {
  it('admits all 20 hyp units across every SPT tier (SPT desc) during a heavy bp burst', () => {
    const trace = createSeamTrace()
    const deficits = createLaneDeficits()
    const spts = Array.from({ length: 20 }, (_, i) => (i * 7) % 18)
    const queue: LaneQueueUnit[] = spts.map((spt, i) => unit(`hyp/family-${i}/cluster`, spt))
    let bpSeq = 0
    const admitted: LaneQueueUnit[] = []
    for (let pick = 0; pick < 40; pick++) {
      for (let k = 0; k < 3; k++) queue.push(unit(`bp/blueprint-${bpSeq++}`))
      const sel = selectNextLaneUnit(queue, deficits, trace)
      assert.ok(sel)
      queue.splice(sel.index, 1)
      admitted.push(sel.unit)
    }
    const hyp = admitted.filter(u => swarmLaneOf(u.module) === 'hyp')
    assert.equal(hyp.length, 20, '20/20 hyp admitted inside 40 picks')
    assert.ok(
      hyp.some(u => (u.structuralPriorityTier ?? 0) < 8),
      'low-SPT hyp units are never locked out',
    )
    const order = hyp.map(u => u.structuralPriorityTier ?? 0)
    assert.deepEqual(
      order,
      [...order].sort((a, b) => b - a),
      'hyp lane drains SPT desc',
    )
    assert.equal(trace.get('swarm.scheduler.lane_admitted'), 40)
  })

  it('converges to the lane shares when every lane has work, and steals empty-lane share', () => {
    const deficits = createLaneDeficits()
    const queue: LaneQueueUnit[] = []
    for (let i = 0; i < 100; i++)
      queue.push(
        unit(`hyp/f/${i}`, 9),
        unit(`bp/${i}`),
        unit(`autorize/rest/op_${i}`),
        unit(`GET /r${i}`),
      )
    const counts: Record<SwarmLane, number> = { hyp: 0, bp: 0, autorize: 0, sweep: 0 }
    for (let pick = 0; pick < 100; pick++) {
      const sel = selectNextLaneUnit(queue, deficits)!
      queue.splice(sel.index, 1)
      counts[sel.lane]++
    }
    for (const lane of Object.keys(SWARM_LANE_SHARES) as SwarmLane[])
      assert.ok(
        Math.abs(counts[lane] - SWARM_LANE_SHARES[lane] * 100) <= 1,
        `${lane}: ${counts[lane]}`,
      )
    const only = [unit('bp/x'), unit('GET /a')]
    const sel = selectNextLaneUnit(only, createLaneDeficits())!
    assert.deepEqual([...sel.stolenFrom].sort(), ['autorize', 'hyp'])
    assert.equal(selectNextLaneUnit([], createLaneDeficits()), null)
  })
})

describe('finite work-class turn leases', () => {
  it('resolves a finite lease for every work class', () => {
    const L = SWARM_WORK_CLASS_LEASES
    const cases: Array<[Parameters<typeof resolveWorkClassLease>[0], number]> = [
      [{ module: 'hyp/sqli/c1', structuralPriorityTier: 15 }, L.hypHighSpt],
      [{ module: 'hyp/sqli/c1', structuralPriorityTier: 3 }, L.hyp],
      [{ module: 'bp/b1' }, L.bp],
      [{ module: 'autorize/rest/op' }, L.autorize],
      [{ module: 'proto/trpc' }, L.proto],
      [{ module: 'GET /items' }, L.rest],
      [{ role: 'scout' }, L.scout],
      [{ role: 'sibling_sweep', module: 'bp/x' }, L.siblingSweep],
    ]
    for (const [u, turns] of cases) {
      const lease = resolveWorkClassLease(u)
      assert.equal(lease.baseTurns, turns, JSON.stringify(u))
      assert.equal(lease.maxTurns, turns + L.progressRenewalTurns)
    }
  })

  it('exhausts at the base lease; grants exactly one progress renewal', () => {
    const trace = createSeamTrace()
    const run = (s: TurnLeaseState, turns: number): TurnLeaseState => {
      for (let i = 0; i < turns; i++) s = advanceTurnLease(s, { kind: 'turn' })
      return s
    }
    let s = run(
      createTurnLeaseState({ module: 'autorize/rest/op' }),
      SWARM_WORK_CLASS_LEASES.autorize,
    )
    assert.deepEqual(evaluateTurnLease(s, {}, trace), {
      action: 'yield',
      reason: 'lease_exhausted',
      turnsRemaining: 0,
    })
    s = run(createTurnLeaseState({ module: 'bp/b1' }), 5)
    s = advanceTurnLease(s, { kind: 'verify', confirmed: true })
    s = advanceTurnLease(s, { kind: 'verify', confirmed: true })
    assert.equal(
      turnLeaseLimit(s),
      SWARM_WORK_CLASS_LEASES.bp + SWARM_WORK_CLASS_LEASES.progressRenewalTurns,
    )
    s = run(s, turnLeaseLimit(s) - 6)
    assert.equal(evaluateTurnLease(s).action, 'continue')
    s = run(s, 1)
    assert.equal(evaluateTurnLease(s, {}, trace).reason, 'lease_exhausted')
    const stale = advanceTurnLease(createTurnLeaseState({ module: 'bp/b2' }), {
      kind: 'verify',
      confirmed: false,
    })
    assert.equal(stale.renewed, false, 'a non-confirming verdict is not progress')
    assert.equal(trace.get('swarm.scheduler.lease_yielded'), 2)
  })

  it('trips the non-confirming verify breaker; a confirmation resets it; wind-down preempts at 80%', () => {
    let s = createTurnLeaseState({ module: 'hyp/xss/c', structuralPriorityTier: 16 })
    for (let i = 0; i < SWARM_WORK_CLASS_LEASES.maxConsecutiveNonConfirmingVerify - 1; i++)
      s = advanceTurnLease(s, { kind: 'verify', confirmed: false })
    assert.equal(evaluateTurnLease(s).action, 'continue')
    const reset = advanceTurnLease(s, { kind: 'verify', confirmed: true })
    assert.equal(reset.consecutiveNonConfirmingVerify, 0)
    s = advanceTurnLease(s, { kind: 'verify', confirmed: false })
    assert.equal(evaluateTurnLease(s).reason, 'non_confirming_verify_breaker')
    const fresh = createTurnLeaseState({ role: 'scout' })
    assert.equal(evaluateTurnLease(fresh, { runElapsedFraction: 0.79 }).action, 'continue')
    assert.equal(evaluateTurnLease(fresh, { runElapsedFraction: 0.8 }).reason, 'wind_down')
  })
})

describe('burn-rate pool pacer', () => {
  const base = {
    baseWidth: 16,
    budgetUsd: 8,
    windowMs: 30 * 60_000,
    throttleRate: 0,
    governorLimit: LLM_CONCURRENCY_GOVERNOR_BOUNDS.initialLimit,
  }
  it('widens 16 -> 32 while spend lags, pinned at the pacer max inside the governor', () => {
    let width = 16
    const seen: number[] = []
    for (let minute = 1; minute <= 6; minute++) {
      const r = resolveBurnRatePoolWidth({
        ...base,
        currentWidth: width,
        spentUsd: 0.01,
        elapsedMs: minute * 60_000,
      })
      assert.ok(r.width <= LLM_CONCURRENCY_GOVERNOR_BOUNDS.initialLimit)
      width = r.width
      seen.push(width)
    }
    assert.deepEqual(seen, [20, 24, 28, 32, 32, 32])
    assert.equal(SWARM_BURN_RATE_PACER.maxWidth, maxWorkerConcurrency)
    const pinned = resolveBurnRatePoolWidth({
      ...base,
      currentWidth: 32,
      spentUsd: 0,
      elapsedMs: 60_000,
    })
    assert.equal(pinned.clampedBy, 'max_width')
  })

  it('never exceeds a narrowed governor; shrinks on throttling or overspend; holds at T=0', () => {
    const capped = resolveBurnRatePoolWidth({
      ...base,
      governorLimit: 22,
      currentWidth: 20,
      spentUsd: 0,
      elapsedMs: 600_000,
    })
    assert.deepEqual([capped.width, capped.clampedBy], [22, 'governor'])
    const throttled = resolveBurnRatePoolWidth({
      ...base,
      currentWidth: 28,
      spentUsd: 0,
      elapsedMs: 600_000,
      throttleRate: 0.02,
    })
    assert.deepEqual([throttled.width, throttled.reason], [24, 'throttled'])
    const floor = resolveBurnRatePoolWidth({
      ...base,
      currentWidth: 16,
      spentUsd: 0,
      elapsedMs: 600_000,
      throttleRate: 1,
    })
    assert.equal(floor.width, 16)
    const ahead = resolveBurnRatePoolWidth({
      ...base,
      currentWidth: 24,
      spentUsd: 7,
      elapsedMs: 600_000,
    })
    assert.deepEqual([ahead.width, ahead.reason], [20, 'ahead'])
    const start = resolveBurnRatePoolWidth({ ...base, currentWidth: 16, spentUsd: 0, elapsedMs: 0 })
    assert.deepEqual([start.width, start.reason], [16, 'on_pace'])
  })
})

describe('C29/C30 central budgets', () => {
  it('code auditor pool: the CAM scheduler reads the registered bounds (one registry)', () => {
    const b = CODE_AUDITOR_POOL_BOUNDS
    const s = CODE_AUDITOR_SCHEDULER_BOUNDS
    assert.deepEqual(
      [s.minWorkers, s.maxWorkers, s.missionGovernorShare, s.missionMaxTurns, s.coverageRatio],
      [b.minSlots, b.maxSlots, b.governorShare, b.missionMaxTurns, b.missionMinReadFraction],
    )
    assert.equal(missionWorkerCap(undefined), b.minSlots)
    assert.equal(missionWorkerCap(1_000), b.maxSlots)
    assert.equal(missionUsdCap(8), resolveCodeAuditorUsdCeiling(8).ceilingUsd)
    assert.equal(missionUsdCap(Number.POSITIVE_INFINITY), Number.POSITIVE_INFINITY)
  })

  it('code auditor Flash USD ceiling scales with the run budget; unbudgeted is unbounded', () => {
    assert.equal(resolveCodeAuditorUsdCeiling(8).ceilingUsd, 3.2)
    assert.equal(resolveCodeAuditorUsdCeiling(undefined).ceilingUsd, Number.POSITIVE_INFINITY)
    assert.equal(resolveCodeAuditorUsdCeiling(Number.NaN).source, 'unbudgeted')
  })
})

const ORIGIN = 'http://app.test'
let dossierSeq = 0
function dossier(
  transport: AutorizeAnomalyDossier['transport'],
  method: string,
  path: string,
  origin = ORIGIN,
) {
  const n = ++dossierSeq
  return {
    dossierId: `dossier-${n}`,
    status: 'unpremised_dossier',
    kind: 'ANOMALY_CROSS_TENANT_READ',
    captureId: `cap-${n}`,
    origin,
    method,
    pathAndQuery: path,
    pathTemplate: path,
    transport,
    operationKey: `${method} ${path}`,
    ownerPersona: 'tenant_a_owner',
    attackerPersona: 'tenant_b_owner',
    victimTenant: 'tenant-a',
    attackerTenant: 'tenant-b',
    hostExchangeIds: [`gx-${n}`],
    armExchangeIds: {
      owner: `gx-o-${n}`,
      probe: `gx-p-${n}`,
      anon: `gx-a-${n}`,
      attackerBaseline: null,
    },
    rejectedBy: 'missing_role_restriction_premise',
    reason: 'premise missing',
  } satisfies AutorizeAnomalyDossier
}

describe('resource-grouped Autorize unit coalescing', () => {
  it('coalesces 46 single-op dossiers into dense 4-8 op units without dropping a dossier', () => {
    const sizes = [9, 8, 6, 5, 4, 3, 2, 1, 1]
    const ds: AutorizeAnomalyDossier[] = []
    sizes.forEach((count, r) => {
      for (let i = 0; i < count; i++)
        ds.push(dossier('rest', i % 2 ? 'PATCH' : 'GET', `/api/r${r}/:id/sub${i}`))
    })
    for (let i = 0; i < 7; i++)
      ds.push(dossier('trpc', 'POST', `/api/trpc/router${i % 2}.proc${i}`))
    assert.equal(ds.length, 46)
    ds.push({ ...dossier('rest', 'GET', '/api/r0/:id/sub0'), status: 'confirmed' })
    ds.push(dossier('rest', 'GET', '/api/r0/:id/out', 'http://other.test'))
    const groups: Array<{ module: string; operations: number }> = []
    const units = planAutorizeWorkUnits([ORIGIN], ds, { onCoalesced: g => void groups.push(g) })
    assert.ok(units.length >= 6 && units.length <= 10, `46 ops -> ${units.length} units`)
    const { minOpsPerUnit: lo, maxOpsPerUnit: hi } = SWARM_AUTORIZE_COALESCE
    for (const u of units) {
      const ops = (u.brief ?? '').split('\n').filter(l => l.startsWith('## ')).length
      assert.ok(ops >= lo && ops <= hi, `${u.module}: ${ops} ops`)
      assert.ok(isAutorizeUnitModule(u.module))
      assert.equal(u.module.split('/')[1], u.module.includes('/trpc/') ? 'trpc' : 'rest')
      assert.ok(u.brief?.includes('Turn lease: 16 turns (autorize)'))
    }
    assert.equal(new Set(units.map(u => u.claimKey)).size, units.length, 'unique claim keys')
    const briefs = units.map(u => u.brief ?? '').join('\n')
    for (const d of ds.slice(0, 46)) {
      const hits = units.filter(u => (u.brief ?? '').includes(`dossier ${d.dossierId} `)).length
      assert.equal(hits, 1, `${d.dossierId} lands in exactly one unit`)
      assert.ok(briefs.includes(`templateId=${d.captureId}`))
    }
    assert.ok(!briefs.includes(`dossier dossier-${ds.length - 1} `), 'confirmed dossier excluded')
    assert.ok(!briefs.includes('other.test'), 'out-of-scope origin excluded')
    assert.deepEqual(
      groups.map(g => g.module),
      units.map(u => u.module),
      'every multi-op unit is reported once',
    )
  })

  it('the swarm coordinator emits one autorize_groups_created event per coalesced unit', async () => {
    const ds = Array.from({ length: 6 }, (_, i) => dossier('rest', 'GET', `/api/coal/:id/s${i}`))
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    let turns = 0
    await runSwarm({
      runId: 'run_autorize_coalesce_seam',
      origins: [ORIGIN],
      routes: [],
      knowledge: buildAppKnowledgeIndex({ routes: [] }),
      autorizeDossiers: ds,
      driver: async req => ({
        actions: [{ tool: 'complete', callId: `c_${req.workerId}`, reason: 'done' }],
      }),
      executeTool: async () => '{"ok":true}',
      transcript: {
        recordTurn: () => void (turns += 1),
        flush: async () => undefined,
        turnsWritten: () => turns,
      },
      maxTotalTurns: 50,
      onEvent: (kind, detail) => void events.push([kind, detail]),
    })
    const groups = events.filter(([k]) => k === AUTORIZE_UNIT_COALESCE_GROUPS).map(([, d]) => d)
    assert.equal(groups.length, 1)
    assert.equal(groups[0]!.operations, 6)
  })

  it('keeps the legacy single-op unit for a lone operation (streamed dossiers)', () => {
    const d = dossier('rest', 'GET', '/api/solo/:id')
    const groups: unknown[] = []
    const onCoalesced = (g: unknown) => void groups.push(g)
    const [u, ...rest] = planAutorizeWorkUnits([ORIGIN], [d, { ...d, dossierId: 'dup' }], {
      onCoalesced,
    })
    assert.equal(rest.length, 0)
    assert.equal(u!.module, autorizeUnitModuleOf(d))
    assert.ok(u!.brief?.includes('dossier dup '))
    assert.equal(groups.length, 0)
    assert.equal(
      autorizeResourcePrefix({ pathTemplate: '/api/trpc/router.proc?batch=1' }),
      'api/trpc',
    )
    assert.equal(autorizeResourcePrefix({ pathTemplate: '/:id/x' }), '_root')
  })
})

describe('asset pool width', () => {
  const surface = { endpoints: 800, sdlOperations: 0, serverActions: 0, origins: 1 }
  it('does not short-circuit on an internally scaled workerConcurrency of 7', () => {
    const r = resolveV9AssetConcurrency({ workerConcurrency: 7 }, surface, undefined, {})
    assert.deepEqual([r.source, r.concurrency], ['surface', r.surface.slots])
    assert.equal(r.surface.slots, 24)
    const multi = resolveV9AssetConcurrency(
      { workerConcurrency: 7 },
      { ...surface, endpoints: 2000, origins: 3 },
      undefined,
      {},
    )
    assert.equal(multi.concurrency, 32)
  })

  it('a scaled run value only floors the surface; operator narrowing and explicit overrides still win', () => {
    const small = { ...surface, endpoints: 10 }
    assert.deepEqual(
      [resolveV9AssetConcurrency({ workerConcurrency: 12 }, small, undefined, {}).concurrency],
      [12],
    )
    assert.equal(
      resolveV9AssetConcurrency({ workerConcurrency: 3 }, surface, undefined, {}).source,
      'run',
    )
    assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 7 }, surface, 5, {}).concurrency, 5)
    assert.equal(
      resolveV9AssetConcurrency({ workerConcurrency: 7 }, surface, 99, {}).concurrency,
      maxWorkerConcurrency,
    )
  })

  it('counts max(live ops, static route IR ops) at T=0', () => {
    const base = {
      routes: ['GET /a', 'GET /b'],
      sdlOperations: [{}],
      runtimeServerActions: [],
      approvedOrigins: [ORIGIN],
    }
    const live = sessionAssetSurface({ ...base, staticSurface: { routeIr: [] } } as never)
    assert.equal(live.endpoints + live.sdlOperations + live.serverActions, 3)
    const statics = sessionAssetSurface({
      ...base,
      staticSurface: { routeIr: Array.from({ length: 400 }) },
    } as never)
    assert.equal(statics.endpoints + statics.sdlOperations + statics.serverActions, 400)
  })
})
