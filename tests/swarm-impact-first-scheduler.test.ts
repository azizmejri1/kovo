/**
 * Impact-first swarm scheduling + Code Auditor reasoning-pool ceilings: >= 75% of scheduled slots on high-impact
 * `hyp/*` work over mixed workloads (no CRUD first-round preemption), the workload-scaled CRUD sweep turn cap (12 on a
 * standard run; surface-scaled, run-fraction and finite-max bounded) on a live coordinator, Pass-2 retry eligibility of
 * high-impact units, CVSS-tiered `BlueprintUnitQueue` order, and the reasoning-pool governor (distinct-pool binding,
 * workload-scaled turns / shard (24 standard), <= 20% run USD, clean tactical fallback). Hermetic, < 5s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { entrypointIndexLanes } from '../src/server/engine/code-auditor-entrypoint-lanes.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import {
  planSwarmWorkUnits,
  SwarmBlackboard,
  swarmClaimKey,
  type SwarmSinkHypothesisRef,
  type SwarmWorkUnit,
} from '../src/server/engine/swarm-blackboard.ts'
import { runSwarm, type SwarmTranscriptSink } from '../src/server/engine/swarm-coordinator.ts'
import {
  crudScaledLease,
  cvssPotentialTier,
  mergeImpactFirst,
  bindCodeAuditorReasoningPool,
  REASONING_POOL_BOUND_EVENT,
  REASONING_POOL_TRUNCATED_EVENT,
  resolveDistinctReasoningPool,
  SWARM_CRUD_UNIT_TURN_CAPPED_EVENT,
  SWARM_HIGH_IMPACT_SLOT_ADMITTED_EVENT,
  type ReasoningTruncation,
} from '../src/server/engine/swarm-impact-rank.ts'
import { resolveSwarmWorkerLease } from '../src/server/engine/swarm-hunter-pacing.ts'
import { resolveWorkClassLease } from '../src/server/engine/swarm-turn-leases.ts'
import { requeueFairShare, SwarmFrontierLedger } from '../src/server/engine/swarm-unit-planning.ts'
import { BlueprintUnitQueue } from '../src/server/engine/swarm-wind-down.ts'
import type { SwarmWorkerTurnDriver } from '../src/server/engine/swarm-worker.ts'
import {
  CODE_AUDITOR_REASONING_SHARD_TURN_BUDGET,
  CODE_AUDITOR_REASONING_USD_FRACTION,
  resolveCodeAuditorReasoningShardTurnCap,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import {
  resolveSwarmCrudUnitTurnCap,
  SWARM_CRUD_UNIT_TURN_BUDGET,
  SWARM_HIGH_IMPACT_MIN_SHARE,
  SWARM_WORK_CLASS_LEASES,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { planAuditorShards } from '../src/server/engine/swarm-coordinator-helpers.ts'

/** A standard 15m run: the duration-scaled global turn budget (900s x 1.2 turns/s). */
const STANDARD_RUN_TURNS = 1080
const STANDARD_RUN_MS = 15 * 60_000

const A = 'https://a.test'
const B = 'https://b.test'

function route(origin: string, method: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `${method} ${origin}${pathTemplate}`,
    origin,
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: method !== 'GET',
    isAuthInfra: false,
    authoritative: true,
  }
}

const hypothesis = (family: string, i: number, routeMatchTier?: 2 | 3): SwarmSinkHypothesisRef => ({
  id: `h-${family}-${i}`,
  family,
  kind: `${family}_sink`,
  operationKey: `http:GET /${family}/r${i}`,
  entrypointKind: 'http',
  hops: 0,
  unboundParams: ['q'],
  ...(routeMatchTier !== undefined ? { routeMatchTier } : {}),
})

const unit = (module: string, track?: SwarmWorkUnit['track']): SwarmWorkUnit => ({
  origin: A,
  module,
  claimKey: swarmClaimKey(A, module),
  ...(track ? { track } : {}),
})

const highImpactShare = (units: readonly SwarmWorkUnit[]): number =>
  units.length === 0 ? 0 : units.filter(u => isHigh(u)).length / units.length

const isHigh = (u: SwarmWorkUnit): boolean =>
  u.track === 'high_impact_sink' || u.track === 'blueprint'

function memorySink(): SwarmTranscriptSink {
  let n = 0
  return { recordTurn: () => void (n += 1), flush: async () => undefined, turnsWritten: () => n }
}

describe('impact-first planning (>= 75% Crit/High slots)', () => {
  it('mergeImpactFirst keeps >= SWARM_HIGH_IMPACT_MIN_SHARE of every prefix high-impact while any remains', () => {
    const high = Array.from({ length: 30 }, (_, i) => `h${i}`)
    const crud = Array.from({ length: 30 }, (_, i) => `c${i}`)
    const merged = mergeImpactFirst(high, crud)
    assert.equal(merged.length, 60, 'nothing dropped')
    let highSeen = 0
    for (let k = 0; k < 40; k += 1) {
      if (merged[k]!.startsWith('h')) highSeen += 1
      assert.ok(highSeen / (k + 1) >= SWARM_HIGH_IMPACT_MIN_SHARE, `prefix ${k + 1}: ${highSeen}`)
    }
    assert.deepEqual(
      mergeImpactFirst([], ['c0', 'c1']),
      ['c0', 'c1'],
      'black-box: CRUD order unchanged',
    )
  })

  it('a mixed workload schedules >= 75% high-impact units while hyp/* work remains; first-wave CRUD never preempts', () => {
    const routes = [
      ...Array.from({ length: 12 }, (_, i) => route(A, i % 2 ? 'POST' : 'GET', `/crud${i}/{id}`)),
      route(B, 'GET', '/landing'),
    ]
    const hyps = [
      ...['query_injection', 'outbound_fetch', 'expression_eval'].flatMap(f =>
        [1, 2, 3, 4].map(i => hypothesis(f, i, 3)),
      ),
      ...[1, 2, 3, 4].map(i => hypothesis('file_access', i)),
    ]
    const leadUnits = Array.from({ length: 40 }, (_, i) => unit(`autorize/rest/op${i}`))
    const units = planSwarmWorkUnits([A, B], routes, [], {
      leadUnits,
      hypotheses: hyps,
      protocols: [{ origin: A, transport: 'graphql', operations: 4, mutations: 2 }],
    })
    const hypUnits = units.filter(u => u.module.startsWith('hyp/'))
    assert.ok(hypUnits.length >= 8, `hyp/* units planned: ${hypUnits.length}`)
    assert.ok(hypUnits.every(isHigh), 'every hyp/* unit rides a high-impact track')
    assert.ok(
      hypUnits.some(u => u.track === 'high_impact_sink'),
      'live-bound sinks ride high_impact_sink',
    )
    assert.ok(isHigh(units[0]!), 'a Tier-0 hyp/* unit holds the first slot')
    const window = Math.floor(hypUnits.length / SWARM_HIGH_IMPACT_MIN_SHARE)
    assert.ok(highImpactShare(units.slice(0, window)) >= SWARM_HIGH_IMPACT_MIN_SHARE)
    const covered = units
      .slice(0, window)
      .filter(u => !isHigh(u))
      .map(u => u.origin)
    assert.ok(
      covered.includes(A) && covered.includes(B),
      'first-wave origin coverage rides the CRUD share',
    )
    assert.equal(
      units.filter(u => u.module.startsWith('autorize/')).length,
      40,
      'no CRUD unit dropped',
    )
  })

  it('requeueFairShare re-merges streamed units impact-first and materializes the rest track', () => {
    const queue = Array.from({ length: 6 }, (_, i) => unit(`crud${i}`, 'policy-lead'))
    requeueFairShare(queue, [
      ...Array.from({ length: 6 }, (_, i) => unit(`hyp/query_injection/r${i}`, 'high_impact_sink')),
      unit('autorize/rest/streamed'),
    ])
    assert.ok(highImpactShare(queue.slice(0, 8)) >= SWARM_HIGH_IMPACT_MIN_SHARE)
    assert.equal(queue.find(u => u.module === 'autorize/rest/streamed')?.track, 'rest')
  })
})

describe('CRUD sweep turn cap', () => {
  it('resolves 12 turns on a standard 15m run and scales smoothly with discovered surface up to the finite max', () => {
    assert.deepEqual(
      { ...SWARM_CRUD_UNIT_TURN_BUDGET },
      { min: 8, defaultTurns: 12, max: 36, runTurnFraction: 0.04 },
    )
    assert.ok(Object.isFrozen(SWARM_CRUD_UNIT_TURN_BUDGET))
    const standard = { runMaxTurns: STANDARD_RUN_TURNS, discoveredOps: 120 }
    assert.deepEqual(resolveSwarmCrudUnitTurnCap(standard), {
      cap: 12,
      scaled: 12,
      clampedBy: null,
    })
    assert.equal(resolveSwarmCrudUnitTurnCap().cap, 12, 'unknown workload => defaultTurns')
    assert.equal(resolveSwarmCrudUnitTurnCap({ ...standard, discoveredOps: 720 }).cap, 12)
    const caps = [720, 1080, 1440, 2160].map(
      discoveredOps => resolveSwarmCrudUnitTurnCap({ ...standard, discoveredOps }).cap,
    )
    assert.deepEqual(caps, [12, 18, 24, 36], 'linear past the hunter-pool saturation surface')
    const huge = resolveSwarmCrudUnitTurnCap({ runMaxTurns: 6000, discoveredOps: 100_000 })
    assert.deepEqual(huge, { cap: 36, scaled: 1667, clampedBy: 'max' }, 'finite runaway ceiling')
  })

  it('never lets one CRUD unit take more than 4% of a small run budget (floored at min)', () => {
    const big = { discoveredOps: 2160 }
    assert.deepEqual(resolveSwarmCrudUnitTurnCap({ ...big, runMaxTurns: 500 }), {
      cap: 20,
      scaled: 36,
      clampedBy: 'run_fraction',
    })
    assert.deepEqual(resolveSwarmCrudUnitTurnCap({ runMaxTurns: 100 }), {
      cap: 8,
      scaled: 12,
      clampedBy: 'run_fraction',
    })
    for (const runMaxTurns of [0, -5, Number.NaN, Number.POSITIVE_INFINITY])
      assert.equal(resolveSwarmCrudUnitTurnCap({ runMaxTurns }).cap, 12, String(runMaxTurns))
  })

  it('crudScaledLease lifts a CRUD lease to the workload-scaled cap and leaves high-impact / bp leases alone', () => {
    const crud = resolveSwarmCrudUnitTurnCap({ runMaxTurns: STANDARD_RUN_TURNS })
    const lease = (u: SwarmWorkUnit) => resolveWorkClassLease({ ...u, role: 'hunter' })
    for (const track of ['autorize', 'policy-lead', 'proto', 'rest'] as const) {
      const u = unit('m', track)
      assert.deepEqual(
        crudScaledLease(lease(u), u, crud),
        lease(u),
        `${track}: base lease >= cap 12`,
      )
    }
    const large = resolveSwarmCrudUnitTurnCap({
      runMaxTurns: STANDARD_RUN_TURNS,
      discoveredOps: 1440,
    })
    const rest = unit('m', 'rest')
    const scaled = crudScaledLease(lease(rest), rest, large)
    assert.equal(scaled.baseTurns, 24, 'larger surface => larger CRUD lease base')
    assert.equal(scaled.maxTurns, 24 + SWARM_WORK_CLASS_LEASES.progressRenewalTurns)
    for (const u of [
      unit('hyp/x/y', 'high_impact_sink'),
      unit('hyp/x/y', 'blueprint'),
      unit('bp/1/sqli'),
    ])
      assert.deepEqual(crudScaledLease(lease(u), u, large), lease(u), u.module)
  })

  it('the frontier ledger resolves the cap once from the run workload and reports the lease on every CRUD launch', () => {
    const board = new SwarmBlackboard()
    const ledger = new SwarmFrontierLedger(board, 400, 2160)
    assert.deepEqual(ledger.crudTurnCap, { cap: 16, scaled: 36, clampedBy: 'run_fraction' })
    const sweep = unit('orders', 'rest')
    ledger.admit([sweep])
    const lease = resolveSwarmWorkerLease({ role: 'hunter', unit: sweep, crud: ledger.crudTurnCap })
    assert.equal(lease.workClass, 'rest')
    assert.equal(lease.baseTurns, 16)
    const ev = ledger.noteClaimed('hunter-1', sweep, lease)
    assert.equal(ev?.kind, SWARM_CRUD_UNIT_TURN_CAPPED_EVENT)
    assert.equal(ev?.detail.maxTurns, 16)
    assert.equal(ev?.detail.workClass, 'rest')
    assert.equal(ev?.detail.cap, 16)
    assert.equal(ev?.detail.scaled, 36)
    assert.equal(ev?.detail.clampedBy, 'run_fraction')
  })

  it('a live coordinator stops a CRUD sweep hunter at its finite rest lease and reports the truncation', async () => {
    const routes = [route(A, 'POST', '/orders')]
    const knowledge = buildAppKnowledgeIndex({ routes })
    const turnsBy = new Map<string, number>()
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.role !== 'hunter')
        return { actions: [{ tool: 'complete', callId: `c_${req.workerId}`, reason: 'done' }] }
      turnsBy.set(req.workerId, req.turn)
      return {
        actions: [
          {
            tool: 'http_request',
            callId: `k_${req.workerId}_${req.turn}`,
            path: `/orders/${req.turn}`,
          },
        ],
      }
    }
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const result = await runSwarm({
      runId: 'run_crud_turn_cap',
      origins: [A],
      routes,
      knowledge,
      blackboard: new SwarmBlackboard(),
      driver,
      executeTool: async () => '{"ok":true}',
      transcript: memorySink(),
      hunterPoolMin: 1,
      hunterPoolMax: 1,
      maxTotalTurns: STANDARD_RUN_TURNS,
      onEvent: (kind, detail) => events.push([kind, detail]),
    })
    const hunter = result.workers.find(w => w.workerId.startsWith('hunter'))
    assert.ok(hunter, 'the CRUD unit launched')
    assert.equal(hunter.turnsUsed, SWARM_WORK_CLASS_LEASES.rest)
    assert.equal(hunter.stopReason, 'max_turns')
    assert.equal(hunter.leaseYield, 'lease_exhausted')
    const capped = events.filter(([k]) => k === SWARM_CRUD_UNIT_TURN_CAPPED_EVENT)
    assert.equal(capped.length, 1)
    assert.equal(capped[0]![1].maxTurns, SWARM_WORK_CLASS_LEASES.rest)
    assert.equal(capped[0]![1].clampedBy, null)
    assert.equal(capped[0]![1].module, 'orders')
    assert.ok(!events.some(([k]) => k === SWARM_HIGH_IMPACT_SLOT_ADMITTED_EVENT))
  })
})

describe('Pass-2 retries cover high-impact units', () => {
  it('an unconfirmed hyp/* unit re-mints once after new seed knowledge lands', () => {
    const board = new SwarmBlackboard()
    const ledger = new SwarmFrontierLedger(board)
    const hyp = unit('hyp/query_injection/orders', 'high_impact_sink')
    const sweep = unit('home', 'rest')
    ledger.admit([hyp, sweep])
    const admitted = ledger.noteClaimed('hunter-1', hyp, resolveWorkClassLease(hyp))
    assert.equal(admitted?.kind, SWARM_HIGH_IMPACT_SLOT_ADMITTED_EVENT)
    assert.equal(admitted?.detail.share, 1)
    ledger.noteFinished('hunter-1', false)
    ledger.noteClaimed('hunter-2', sweep, resolveWorkClassLease(sweep))
    ledger.noteFinished('hunter-2', false)
    assert.equal(ledger.refresh([A], () => false).retried.length, 0, 'no new seed knowledge yet')
    board.attestTenant('tenant-b')
    const res = ledger.refresh([A], () => false)
    assert.deepEqual(
      res.units.map(u => [u.module, u.track]),
      [['hyp/query_injection/orders', 'high_impact_sink']],
      'the high-impact unit retries; the plain rest sweep does not',
    )
    assert.match(res.units[0]!.brief ?? '', /^Pass-2 retry/)
  })
})

describe('BlueprintUnitQueue CVSS potential tiers', () => {
  const bp = (vulnClass: string, endpoint: string, authGap?: string) => ({
    method: 'POST',
    endpoint,
    vulnClass,
    ...(authGap ? { authGap } : {}),
  })

  it('serves critical before high before medium, pre-auth reach first within a band', () => {
    assert.ok(cvssPotentialTier({ vulnClass: 'rce' }) < cvssPotentialTier({ vulnClass: 'sqli' }))
    assert.ok(
      cvssPotentialTier({ vulnClass: 'sqli' }) < cvssPotentialTier({ vulnClass: 'open_redirect' }),
    )
    assert.ok(
      cvssPotentialTier({ vulnClass: 'sqli', authGap: 'no session check' }) <
        cvssPotentialTier({ vulnClass: 'sqli' }),
    )
    const q = new BlueprintUnitQueue()
    q.push(unit('bp/1/open_redirect'), bp('open_redirect', '/a'))
    q.push(unit('bp/2/sqli'), bp('sqli', '/b'))
    q.push(unit('bp/3/sqli'), bp('sqli', '/c', 'handler skips the session guard'))
    q.push(unit('bp/4/command_injection'), bp('command_injection', '/d'))
    const order = [q.take(), q.take(), q.take(), q.take()].map(u => u?.module)
    assert.deepEqual(order, [
      'bp/4/command_injection',
      'bp/3/sqli',
      'bp/2/sqli',
      'bp/1/open_redirect',
    ])
  })

  it('a refuted endpoint still ranks last regardless of tier', () => {
    const q = new BlueprintUnitQueue()
    q.push(unit('bp/1/rce'), bp('rce', '/x'))
    q.take()
    q.recordOutcome(swarmClaimKey(A, 'bp/1/rce'), 'refuted')
    q.push(unit('bp/2/rce'), bp('rce', '/x'))
    q.push(unit('bp/3/open_redirect'), bp('open_redirect', '/y'))
    assert.equal(q.take()?.module, 'bp/3/open_redirect')
    assert.equal(q.peekBestRank(), 5)
  })
})

describe('Code Auditor reasoning pool', () => {
  const profile = (id: string, roleAffinity: ResolvedModelProfile['roleAffinity'], priority = 1) =>
    ({ id, enabled: true, roleAffinity, priority }) as ResolvedModelProfile

  it('binds only distinct enabled reasoning profiles (empty => clean tactical fallback)', () => {
    const flash = profile('flash', 'tactical')
    const pro = profile('pro', 'reasoning', 2)
    const off = { ...profile('off', 'reasoning'), enabled: false } as ResolvedModelProfile
    assert.deepEqual(
      resolveDistinctReasoningPool([flash, pro, off], [flash]).map(p => p.id),
      ['pro'],
    )
    assert.deepEqual(resolveDistinctReasoningPool([flash], [flash]), [])
    assert.deepEqual(
      resolveDistinctReasoningPool([pro], [pro]),
      [],
      'a reasoning profile already serving tactical is not distinct',
    )
  })

  const harness = (
    bound: boolean,
    budgetUsd: number | null = 10,
    runDurationMs = STANDARD_RUN_MS,
  ) => {
    const metrics = { costUsd: 0 }
    const profiles = [
      profile('flash', 'tactical'),
      ...(bound ? [profile('pro', 'reasoning', 2)] : []),
    ]
    const { pool, reasoningGov: gov } = bindCodeAuditorReasoningPool(
      profiles,
      { budgetUsd: budgetUsd ?? undefined },
      runDurationMs,
      metrics,
      resolveProfilePoolForRole,
    )
    assert.deepEqual(
      pool.map(p => p.id),
      ['flash'],
      'hunters stay on the tactical pool',
    )
    assert.deepEqual(
      gov.driverDeps.reasoningPool?.map(p => p.id),
      bound ? ['pro'] : undefined,
    )
    const events: Array<[string, Record<string, unknown>]> = []
    const roles: string[] = []
    let cost = 0
    const driver = gov.wrap(
      (kind, _message, detail) => events.push([kind, detail]),
      async (req: {
        readonly branchId: string
        readonly role?: 'tactical' | 'reasoning'
        readonly shardOps?: number
      }) => {
        roles.push(req.role ?? 'tactical')
        metrics.costUsd += cost
        return req.role
      },
    )
    const drive = (
      branchId: string,
      role: 'tactical' | 'reasoning',
      usd = 0,
      shardOps?: number,
    ) => {
      cost = usd
      return driver({ branchId, role, ...(shardOps !== undefined ? { shardOps } : {}) })
    }
    const truncations = () =>
      events
        .filter(([k]) => k === REASONING_POOL_TRUNCATED_EVENT)
        .map(([, d]) => d as unknown as ReasoningTruncation)
    return { gov, events, truncations, roles, drive, metrics }
  }

  it('resolves 24 shard turns on a standard 15m run and scales with shard size x run window to the finite max', () => {
    assert.deepEqual(
      { ...CODE_AUDITOR_REASONING_SHARD_TURN_BUDGET },
      { min: 12, defaultTurns: 24, max: 60, opsPerTurn: 10, standardRunMs: STANDARD_RUN_MS },
    )
    assert.ok(Object.isFrozen(CODE_AUDITOR_REASONING_SHARD_TURN_BUDGET))
    const cap = (shardOps?: number, runDurationMs?: number) =>
      resolveCodeAuditorReasoningShardTurnCap({
        ...(shardOps !== undefined ? { shardOps } : {}),
        ...(runDurationMs !== undefined ? { runDurationMs } : {}),
      })
    assert.deepEqual(cap(), { cap: 24, scaled: 24, clampedBy: null })
    assert.deepEqual(cap(160, STANDARD_RUN_MS), { cap: 24, scaled: 24, clampedBy: null })
    assert.deepEqual(
      [240, 360, 480].map(ops => cap(ops, STANDARD_RUN_MS).cap),
      [24, 36, 48],
      'larger shards earn more reasoning turns',
    )
    assert.equal(cap(240, 2 * STANDARD_RUN_MS).cap, 48, 'a 30m run doubles the shard window')
    assert.deepEqual(cap(5000, 4 * STANDARD_RUN_MS), { cap: 60, scaled: 2000, clampedBy: 'max' })
    assert.deepEqual(cap(100, 5 * 60_000), { cap: 12, scaled: 8, clampedBy: 'min' })
    assert.equal(cap(Number.NaN, Number.POSITIVE_INFINITY).cap, 24, 'non-finite inputs => default')
  })

  it('planned shards carry their size into the governor; a larger shard keeps the reasoning pool longer', async () => {
    const dirs = ['billing', 'accounts']
    const entries = Array.from({ length: 900 }, (_, i) => ({
      file: `srv/api/${dirs[i % 3 === 0 ? 0 : 1]}/h${i}.ts`,
    }))
    const shards = planAuditorShards(entries)
    assert.deepEqual(
      shards.map(s => s.ops),
      [600, 300],
      'bin-packed domain load',
    )
    assert.equal(planAuditorShards(entries.slice(0, 40))[0]!.ops, 40, 'single shard = every entry')
    const h = harness(true, null)
    for (let i = 0; i < 70; i += 1) {
      await h.drive('code-auditor-small', 'reasoning', 0, 300)
      await h.drive('code-auditor-large', 'reasoning', 0, 600)
    }
    const t = h.truncations()
    assert.deepEqual(
      t.map(x => [
        x.shardId,
        x.reason,
        x.maxTurnsPerShard,
        x.shardOps,
        x.capScaled,
        x.capClampedBy,
      ]),
      [
        ['code-auditor-small', 'turn_cap', 30, 300, 30, null],
        ['code-auditor-large', 'turn_cap', 60, 600, 60, null],
      ],
    )
    assert.equal(h.gov.reasoningTurns, 90)
  })

  it('reports a max-clamped shard cap on its truncation event', async () => {
    const h = harness(true, null, 2 * STANDARD_RUN_MS)
    for (let i = 0; i < 61; i += 1) await h.drive('code-auditor-1', 'reasoning', 0, 900)
    assert.deepEqual(
      h.truncations().map(x => [x.maxTurnsPerShard, x.capScaled, x.capClampedBy]),
      [[60, 180, 'max']],
    )
  })

  it('caps each shard at 24 reasoning turns on a standard run, then demotes to the tactical pool (reported once)', async () => {
    const h = harness(true, null)
    for (let i = 0; i < 30; i += 1) await h.drive('code-auditor-1', 'reasoning')
    await h.drive('code-auditor-2', 'reasoning')
    assert.equal(h.roles.filter(r => r === 'reasoning').length, 25)
    assert.deepEqual(h.roles.slice(24, 30), Array(6).fill('tactical'))
    assert.equal(h.truncations().length, 1)
    assert.equal(h.truncations()[0]!.reason, 'turn_cap')
    assert.equal(h.truncations()[0]!.shardId, 'code-auditor-1')
    assert.equal(h.gov.demotedTurns, 6)
  })

  it('demotes every shard once reasoning spend reaches 20% of the run USD budget; hunters are never governed', async () => {
    assert.equal(CODE_AUDITOR_REASONING_USD_FRACTION, 0.2)
    const h = harness(true, 10)
    assert.equal(h.gov.usdCeiling, 2)
    await h.drive('hunter-1', 'tactical', 5)
    assert.equal(
      h.gov.reasoningSpendUsd(),
      0,
      'tactical spend outside a reasoning turn is not attributed',
    )
    await h.drive('code-auditor-1', 'reasoning', 1.5)
    await h.drive('code-auditor-2', 'reasoning', 0.6)
    assert.ok(h.gov.reasoningSpendUsd() >= 2)
    assert.equal(await h.drive('code-auditor-1', 'reasoning'), 'tactical')
    assert.equal(await h.drive('code-auditor-2', 'reasoning'), 'tactical')
    assert.deepEqual(
      h.truncations().map(t => [t.shardId, t.reason]),
      [
        ['code-auditor-1', 'usd_fraction'],
        ['code-auditor-2', 'usd_fraction'],
      ],
    )
  })

  it('unbound: every turn passes through untouched (the live driver falls back to the tactical pool)', async () => {
    const h = harness(false)
    for (let i = 0; i < 30; i += 1) await h.drive('code-auditor-1', 'reasoning', 1)
    assert.ok(
      h.roles.every(r => r === 'reasoning'),
      'request role kept; no reasoningPool is wired',
    )
    assert.equal(h.truncations().length, 0)
    assert.equal(h.gov.reasoningTurns, 0)
    const bound = h.events.filter(([k]) => k === REASONING_POOL_BOUND_EVENT)
    assert.equal(bound.length, 1, 'the fallback is reported once')
    assert.equal(bound[0]![1].bound, false)
  })

  it('bound: the binding is reported once, on the first Code Auditor turn only', async () => {
    const h = harness(true, 10)
    await h.drive('hunter-1', 'tactical')
    assert.equal(h.events.length, 0, 'hunter turns never report or consume the reasoning pool')
    await h.drive('code-auditor-1', 'reasoning')
    await h.drive('code-auditor-2', 'reasoning')
    const bound = h.events.filter(([k]) => k === REASONING_POOL_BOUND_EVENT)
    assert.equal(bound.length, 1)
    assert.deepEqual(
      { ...bound[0]![1] },
      {
        bound: true,
        reasoningProfiles: 1,
        tacticalProfiles: 1,
        usdCeiling: 2,
        maxTurnsPerShard: 24,
      },
    )
  })

  it('a failed reasoning turn still settles its in-flight spend window', async () => {
    const h = harness(true, 10)
    await assert.rejects(
      h.gov.drive({ branchId: 'code-auditor-1', role: 'reasoning' }, async () => {
        h.metrics.costUsd += 3
        throw new Error('provider down')
      }),
    )
    assert.equal(h.gov.reasoningSpendUsd(), 3)
    h.metrics.costUsd += 4
    assert.equal(h.gov.reasoningSpendUsd(), 3, 'no window left open')
  })
})

describe('Code Auditor entrypoint lanes (impact-first)', () => {
  const compiled = (
    id: string,
    kind: string,
    operationKey: string,
    hops: number,
  ): CompiledSinkHypothesis =>
    ({
      id,
      family: 'query_injection',
      kind,
      file: `src/${id}.ts`,
      line: 5,
      entrypointFile: `src/${id}.ts`,
      entrypointLine: 1,
      entrypointKind: 'http',
      operationKey,
      hops,
      unboundParams: ['q'],
      codeSlice: '',
      suggestedOracle: 'sqli_boolean',
      summary: 'caller-controlled value reaches the sink',
    }) as CompiledSinkHypothesis

  const irRoute = (pathTemplate: string, line: number): RouteGuardIRRecord => ({
    opKey: `http:POST ${pathTemplate}`,
    protocol: 'http',
    framework: 'express',
    method: 'POST',
    pathTemplate,
    sourceFile: 'src/routes.ts',
    line,
    mountChain: [],
    guardChain: ['requireSession'],
    paramSlots: [],
    provenance: 'proven',
    confidence: 1,
  })

  it('renders pre-auth sinks first, then sink-bound mutating routes ahead of routine CRUD', () => {
    const routes = [route(A, 'POST', '/notes'), route(A, 'POST', '/search')]
    const knowledge = buildAppKnowledgeIndex({
      routes,
      staticSurface: {
        routeIr: [irRoute('/notes', 3), irRoute('/archive', 6), irRoute('/search', 9)],
        sinkHypotheses: [
          compiled('deep', 'dynamic_sql_query', 'http:POST /search', 4),
          compiled('unauth', 'missing_authentication', 'http:POST /export', 2),
        ],
        serverActions: { sourceOnly: [] },
      },
    })
    const lanes = entrypointIndexLanes(knowledge)
    const sinks = lanes.find(l => l.id === 'auditor_sink_hypotheses')!.items
    assert.match(sinks[0]!, /missing_authentication/)
    const mutations = lanes.find(l => l.id === 'auditor_http_mutations')!.items
    const at = (p: string) => mutations.findIndex(r => r.includes(`POST ${p} `))
    assert.equal(mutations.length, 3, mutations.join(' | '))
    assert.equal(at('/search'), 0, 'the sink-bound route leads routine CRUD')
    assert.ok(at('/notes') < at('/archive'), 'index order within the routine CRUD tier')
  })
})
