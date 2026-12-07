/**
 * C29 4-lane fair-share hunter-slot scheduling between streamed Code Auditor `bp/*` blueprints and compiled Tier-0
 * `hyp/*` units: a blueprint burst never starves ANY hypothesis tier (no SPT floor lockout: projected / unrouted
 * hypotheses get the `hyp` lane share too, highest SPT first), blueprints keep their own `bp` lane share, pending
 * spawns head the `sweep` lane, and quarantined units fall through to the next pick in the same pump cycle. Hermetic
 * (fake drivers), < 2s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  planSwarmWorkUnits,
  SwarmBlackboard,
  swarmClaimKey,
  type SwarmWorkUnit,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  SwarmCoordinator,
  type SwarmTranscriptSink,
} from '../src/server/engine/swarm-coordinator.ts'
import type { SwarmWorkerTurnDriver } from '../src/server/engine/swarm-worker.ts'
import { BlueprintUnitQueue } from '../src/server/engine/swarm-wind-down.ts'
import {
  admitNextSwarmWorker,
  createSwarmAdmissionState,
  SWARM_LANE_ADMITTED_EVENT,
} from '../src/server/engine/swarm-unit-admission.ts'
import { swarmLaneOf } from '../src/server/engine/swarm-lane-scheduler.ts'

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

type HypSpec = Pick<CompiledSinkHypothesis, 'id' | 'family' | 'operationKey'> &
  Partial<Pick<CompiledSinkHypothesis, 'requestShapeHint' | 'routeMatchTier'>>

function hypothesis(spec: HypSpec): CompiledSinkHypothesis {
  return {
    kind: spec.family === 'query_injection' ? 'dynamic_sql_query' : 'template_expression_eval',
    file: `src/${spec.id}.ts`,
    line: 10,
    entrypointFile: `src/${spec.id}.ts`,
    entrypointLine: 2,
    entrypointKind: 'http',
    hops: 0,
    unboundParams: ['q'],
    codeSlice: '',
    suggestedOracle: 'sqli_boolean',
    summary: 'caller-controlled value reaches the sink',
    ...spec,
  }
}

/** Synthetic hypotheses spanning every structural band (exact/same-space guarded, unguarded, projected, unrouted). */
const GUARDED_EXACT_ALT = hypothesis({
  id: 'expr_exact_alt',
  family: 'expression_eval',
  operationKey: 'http:GET /viewa/doc',
  routeMatchTier: 3,
  requestShapeHint: 'GET query params: fmt=feed; alternate routes: /geta/doc',
})
const GUARDED_EXACT = hypothesis({
  id: 'query_exact',
  family: 'query_injection',
  operationKey: 'http:GET /viewb/doc',
  routeMatchTier: 3,
  requestShapeHint: 'GET query params: op=list',
})
const GUARDED_SAME_SPACE_ALT = hypothesis({
  id: 'query_space_alt',
  family: 'query_injection',
  operationKey: 'http:GET /viewc/doc',
  routeMatchTier: 2,
  requestShapeHint: 'GET query params: op=list; alternate routes: /getc/doc',
})
const GUARDED_SAME_SPACE = hypothesis({
  id: 'expr_space',
  family: 'expression_eval',
  operationKey: 'http:GET /viewd/doc',
  routeMatchTier: 2,
  requestShapeHint: 'GET query params: fmt=feed',
})
const UNGUARDED_EXACT = hypothesis({
  id: 'query_unguarded',
  family: 'query_injection',
  operationKey: 'http:GET /viewe/doc',
})
const PROJECTED = hypothesis({
  id: 'expr_projected',
  family: 'expression_eval',
  operationKey: 'http:GET /viewf/doc',
  routeMatchTier: 1,
  requestShapeHint: 'GET query params: fmt=feed',
})
const UNROUTED = hypothesis({
  id: 'expr_unrouted',
  family: 'expression_eval',
  operationKey: 'template:pages/doc.vm',
})

const sptByModule = (hyps: readonly CompiledSinkHypothesis[]) =>
  new Map(
    planSwarmWorkUnits([A], [], [], { hypotheses: hyps }).map(u => [
      u.module,
      u.structuralPriorityTier,
    ]),
  )

function memorySink(): SwarmTranscriptSink {
  let n = 0
  return { recordTurn: () => void (n += 1), flush: async () => undefined, turnsWritten: () => n }
}

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  const fail = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout: ${label}`)), ms)
  })
  return Promise.race([p, fail]).finally(() => clearTimeout(timer))
}

const blueprint = (origin: string, vulnClass: string, n: number) => ({
  vulnClass,
  origin,
  method: 'GET',
  endpoint: `/api/burst/${n}`,
  sinkFile: `src/burst${n}.ts`,
  emittedBy: 'code-auditor',
})

const BURST = ['bola', 'sqli', 'sqli', 'bfla', 'bfla', 'sqli', 'ssti', 'bfla', 'ssti'] as const

/**
 * Run one single-slot coordinator: the first planned hunter holds the slot while `burst` blueprints queue, then
 * every launch is recorded in order (claimed module for hunters).
 */
async function runBurst(input: {
  readonly hyps: readonly CompiledSinkHypothesis[]
  readonly burst: readonly string[]
  readonly origins?: readonly string[]
  readonly blueprintOrigin?: string
  readonly quarantined?: ReadonlySet<string>
  /** Cross the wind-down threshold while the first planned hunter holds the slot. */
  readonly windDown?: boolean
  /** Extra plain sweep route templates planned on every origin. */
  readonly extraPaths?: readonly string[]
}) {
  const origins = input.origins ?? [A]
  const paths = ['/api/reports/:id', ...(input.extraPaths ?? [])]
  const routes = origins.flatMap(o => paths.map(p => route(o, 'GET', p)))
  const knowledge = buildAppKnowledgeIndex({
    routes,
    staticSurface: {
      routeIr: [],
      sinkHypotheses: [...input.hyps],
      serverActions: { sourceOnly: [] },
    },
  })
  const bb = new SwarmBlackboard()
  const claimed = new Map<string, string>()
  bb.onEvent(e => {
    if (e.kind === 'work_claimed') claimed.set(e.claim.workerId, e.claim.module)
  })
  const launched: string[] = []
  const events: Array<[string, Readonly<Record<string, unknown>>]> = []
  let release!: () => void
  const gate = new Promise<void>(resolve => (release = resolve))
  let gated = false
  let wallClock = 0.1
  const driver: SwarmWorkerTurnDriver = async req => {
    if (req.role === 'hunter' && !gated) {
      gated = true
      if (input.windDown) wallClock = 0.9
      await gate
    }
    return {
      actions: [{ tool: 'complete', callId: `k_${req.workerId}_${req.turn}`, reason: 'done' }],
    }
  }
  const quarantined = input.quarantined ?? new Set<string>()
  const coord = new SwarmCoordinator({
    runId: 'run_fair_scheduling',
    origins: [...origins],
    routes,
    knowledge,
    blackboard: bb,
    driver,
    executeTool: async () => '{"ok":true}',
    transcript: memorySink(),
    hunterPoolMin: 1,
    hunterPoolMax: 1,
    maxTotalTurns: 400,
    breaker: { check: origin => ({ quarantined: quarantined.has(origin) }) },
    runProgress: () => ({ wallClock, spend: null }),
    onEvent: (kind, detail) => {
      events.push([kind, detail])
      if (kind === 'worker_started' && detail.role !== 'scout')
        launched.push(claimed.get(String(detail.workerId)) ?? String(detail.role))
    },
  })
  const done = coord.run()
  const bpModules = input.burst.map((vulnClass, i) => {
    const r = bb.enqueueBlueprintUnit(blueprint(input.blueprintOrigin ?? A, vulnClass, i + 1))
    assert.ok(r.enqueued)
    return r.unit.module
  })
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(launched.length, 1, 'the single slot is still held by the first planned hunter')
  release()
  await withTimeout(done, 3_000, 'fair scheduling burst')
  const lanes = events.filter(([k]) => k === SWARM_LANE_ADMITTED_EVENT).map(([, d]) => d)
  return { launched, events, lanes, bpModules }
}

describe('hyp/* units carry their structural priority tier', () => {
  it('planSwarmWorkUnits attaches the exact max structuralPriorityTier band to each hyp/* unit', () => {
    const spt = sptByModule([
      GUARDED_EXACT_ALT,
      GUARDED_EXACT,
      GUARDED_SAME_SPACE_ALT,
      GUARDED_SAME_SPACE,
      UNGUARDED_EXACT,
      PROJECTED,
      UNROUTED,
    ])
    assert.equal(spt.get('hyp/expression_eval/viewa/doc'), 17)
    assert.equal(spt.get('hyp/query_injection/viewb/doc'), 16)
    assert.equal(spt.get('hyp/query_injection/viewc/doc'), 15)
    assert.equal(spt.get('hyp/expression_eval/viewd/doc'), 14)
    assert.equal(spt.get('hyp/query_injection/viewe/doc'), 11)
    const projected = spt.get('hyp/expression_eval/viewf/doc')!
    assert.ok(projected >= 4 && projected <= 7, `projected band: ${projected}`)
    const unrouted = [...spt].find(
      ([m]) => m.startsWith('hyp/expression_eval/') && m.includes('template'),
    )
    assert.ok(unrouted && unrouted[1]! <= 3, `unrouted band: ${String(unrouted?.[1])}`)
  })

  it('non-hyp units carry no tier', () => {
    const units = planSwarmWorkUnits([A], [route(A, 'GET', '/api/reports/:id')], [], {})
    assert.ok(units.length > 0)
    for (const u of units) assert.equal(u.structuralPriorityTier, undefined)
  })
})

describe('BlueprintUnitQueue.peekBestRank', () => {
  const unit = (module: string): SwarmWorkUnit => ({
    origin: A,
    module,
    claimKey: swarmClaimKey(A, module),
  })
  const bp = (vulnClass: string, endpoint: string) => ({ method: 'GET', endpoint, vulnClass })

  it('reports the rank (and unit) take() would serve without mutating the queue', () => {
    const q = new BlueprintUnitQueue()
    assert.equal(q.peekBestRank(), null)
    assert.equal(q.peek(), undefined)
    q.push(unit('bp/1/sqli'), bp('sqli', '/a'))
    q.push(unit('bp/2/sqli'), bp('sqli', '/b'))
    assert.equal(q.peek()?.module, 'bp/1/sqli')
    assert.equal(q.peekBestRank(), 0)
    assert.equal(q.peekBestRank(), 0)
    assert.equal(q.length, 2)
    assert.equal(q.take()?.module, 'bp/1/sqli')
    assert.equal(q.peekBestRank(), 1, 'fresh endpoint, repeat class')
    q.push(unit('bp/3/bola'), bp('bola', '/a'))
    assert.equal(
      q.peekBestRank(),
      1,
      'repeat class on a fresh endpoint still outranks a repeat endpoint',
    )
    assert.equal(q.take()?.module, 'bp/2/sqli')
    assert.equal(q.peekBestRank(), 2, 'repeat endpoint, fresh class')
    q.recordOutcome(swarmClaimKey(A, 'bp/1/sqli'), 'confirmed')
    assert.equal(q.peekBestRank(), 4, 'confirmed endpoint')
    q.recordOutcome(swarmClaimKey(A, 'bp/2/sqli'), 'refuted')
    q.push(unit('bp/4/ssti'), bp('ssti', '/b'))
    q.take()
    assert.equal(q.peekBestRank(), 5, 'refuted endpoint ranks last')
  })
})

const ALL_HYPS = [
  GUARDED_EXACT_ALT,
  GUARDED_EXACT,
  GUARDED_SAME_SPACE_ALT,
  GUARDED_SAME_SPACE,
  UNGUARDED_EXACT,
  PROJECTED,
  UNROUTED,
]

describe('admitNextSwarmWorker (pure lane pick)', () => {
  const bpQueue = (modules: string[]) => ({
    get length() {
      return modules.length
    },
    peek: () =>
      modules[0]
        ? { origin: A, module: modules[0], claimKey: swarmClaimKey(A, modules[0]) }
        : undefined,
    take: () => {
      const m = modules.shift()
      return m ? { origin: A, module: m, claimKey: swarmClaimKey(A, m) } : undefined
    },
  })

  it('pending spawns head the sweep lane, then planned sweep units; every admission is reported', () => {
    const units: SwarmWorkUnit[] = [
      { origin: A, module: 'reports', claimKey: swarmClaimKey(A, 'reports') },
    ]
    const pending = ['sweep']
    const events: Array<Record<string, unknown>> = []
    const ctx = {
      state: createSwarmAdmissionState(),
      blueprints: bpQueue([]),
      units,
      windingDown: false,
      pendingCount: () => pending.length,
      takePending: () => pending.shift(),
      claimUnit: (u: SwarmWorkUnit) => u.module,
      onEvent: (_k: string, d: Record<string, unknown>) => void events.push(d),
    }
    assert.equal(admitNextSwarmWorker(ctx), 'sweep')
    assert.equal(admitNextSwarmWorker(ctx), 'reports')
    assert.equal(admitNextSwarmWorker(ctx), null)
    assert.deepEqual(
      events.map(e => [e.lane, e.pending === true]),
      [
        ['sweep', true],
        ['sweep', false],
      ],
    )
  })

  it('a low-SPT hyp/* unit takes its lane share during a blueprint burst (no SPT floor lockout)', () => {
    const units = planSwarmWorkUnits([A], [], [], { hypotheses: [PROJECTED, UNROUTED] })
    const bps = Array.from({ length: 10 }, (_, i) => `bp/${i + 1}/sqli`)
    const ctx = {
      state: createSwarmAdmissionState(),
      blueprints: bpQueue(bps),
      units,
      windingDown: false,
      pendingCount: () => 0,
      takePending: () => undefined,
      claimUnit: (u: SwarmWorkUnit) => u.module,
      onEvent: () => undefined,
    }
    const picks = Array.from({ length: 5 }, () => admitNextSwarmWorker(ctx)!)
    const hyps = picks.filter(m => m.startsWith('hyp/'))
    assert.equal(
      hyps.length,
      2,
      `both sub-floor hyp/* units admitted in 5 picks: ${picks.join(', ')}`,
    )
    assert.equal(hyps[0], 'hyp/expression_eval/viewf/doc', 'higher SPT first')
  })

  it('a skipped claim (quarantined / demoted) is consumed and the next pick runs in the same call', () => {
    const units = planSwarmWorkUnits([A], [], [], { hypotheses: [GUARDED_EXACT, UNGUARDED_EXACT] })
    const ctx = {
      state: createSwarmAdmissionState(),
      blueprints: bpQueue([]),
      units,
      windingDown: false,
      pendingCount: () => 0,
      takePending: () => undefined,
      claimUnit: (u: SwarmWorkUnit) =>
        u.module === 'hyp/query_injection/viewb/doc' ? null : u.module,
      onEvent: () => undefined,
    }
    const total = units.length
    const picks: string[] = []
    for (let p = admitNextSwarmWorker(ctx); p !== null; p = admitNextSwarmWorker(ctx)) picks.push(p)
    assert.ok(picks.includes('hyp/query_injection/viewe/doc'), picks.join(', '))
    assert.ok(!picks.includes('hyp/query_injection/viewb/doc'), 'the skipped unit never launches')
    assert.equal(units.length, 0, 'the skipped unit was consumed')
    assert.equal(
      picks.length,
      total - 1,
      'the skip never ends a call empty-handed: the next pick ran',
    )
  })

  it('wound down: low-tier planned units are skipped (counted) once nothing admissible remains', () => {
    const units: SwarmWorkUnit[] = [
      { origin: A, module: 'reports', claimKey: swarmClaimKey(A, 'reports') },
      { origin: A, module: 'proto/trpc', claimKey: swarmClaimKey(A, 'proto/trpc') },
    ]
    const events: Array<[string, Record<string, unknown>]> = []
    const ctx = {
      state: createSwarmAdmissionState(),
      blueprints: bpQueue(['bp/1/sqli']),
      units,
      windingDown: true,
      pendingCount: () => 0,
      takePending: () => undefined,
      claimUnit: (u: SwarmWorkUnit) => u.module,
      onEvent: (k: string, d: Record<string, unknown>) => void events.push([k, d]),
    }
    assert.equal(admitNextSwarmWorker(ctx), 'bp/1/sqli')
    assert.equal(admitNextSwarmWorker(ctx), null)
    assert.equal(units.length, 0)
    const skipped = events.find(([k]) => k === 'swarm.wind_down.planned_units_skipped')?.[1]
    assert.deepEqual(skipped, { skipped: 2, byModuleKind: { reports: 1, proto: 1 } })
  })
})

describe('SwarmCoordinator 4-lane fair-share admission', () => {
  it('a 9-blueprint burst never starves any hyp/* tier; hyp units run SPT-desc beside the bp lane', async () => {
    const { launched, lanes, bpModules } = await runBurst({ hyps: ALL_HYPS, burst: BURST })
    assert.equal(
      launched[0],
      'api/reports',
      'the sweep lane (largest share) holds the first planned slot',
    )
    assert.equal(
      launched[1],
      'hyp/expression_eval/viewa/doc',
      'the top-tier hyp/* takes the next slot',
    )
    const hypOrder = launched.filter(m => m.startsWith('hyp/'))
    assert.equal(hypOrder.length, ALL_HYPS.length, 'every hypothesis tier launched')
    const spt = sptByModule(ALL_HYPS)
    const tiers = hypOrder.map(m => spt.get(m)!)
    assert.deepEqual(
      tiers,
      [...tiers].sort((a, b) => b - a),
      'hyp lane serves highest SPT first',
    )
    const at = (m: string) => launched.indexOf(m)
    for (const m of bpModules) assert.ok(at(m) >= 0, `blueprint launched: ${m}`)
    const lastBp = Math.max(...bpModules.map(at))
    for (const m of hypOrder)
      assert.ok(at(m) < lastBp, `${m} interleaves with the burst (never locked out behind it)`)
    const lowTier = hypOrder.filter(m => spt.get(m)! < 8)
    assert.equal(lowTier.length, 2, 'projected + unrouted hypotheses are scheduled')
    // Every hunter launch is one reported lane pick whose lane matches the unit's module prefix.
    assert.equal(lanes.length, launched.length)
    for (const d of lanes) assert.equal(d.lane, swarmLaneOf(String(d.module)))
  })

  it('without competing hyp/* units consecutive blueprints keep every free slot', async () => {
    const { launched, bpModules } = await runBurst({ hyps: [], burst: ['sqli', 'sqli'] })
    assert.deepEqual(
      launched.filter(m => m.startsWith('bp/')),
      bpModules,
      'blueprints launch in signal-density order',
    )
  })

  it('once wound down, Tier-0 hyp/* units and blueprints keep sharing slots; low-tier sweep units never launch', async () => {
    const { launched, bpModules, events } = await runBurst({
      hyps: [GUARDED_EXACT_ALT, GUARDED_EXACT],
      burst: ['sqli', 'sqli'],
      windDown: true,
      extraPaths: ['/api/billing/:id'],
    })
    assert.ok(
      events.some(([k]) => k === 'swarm.wind_down.entered'),
      'the run wound down',
    )
    assert.equal(launched[0], 'api/reports', 'pre-wind-down: the sweep lane holds the first slot')
    assert.deepEqual(
      [...launched.slice(1)].sort(),
      [...bpModules, 'hyp/expression_eval/viewa/doc', 'hyp/query_injection/viewb/doc'].sort(),
    )
    assert.ok(!launched.includes('api/billing'), 'the plain sweep unit is skipped once wound down')
    const skipped = events.find(([k]) => k === 'swarm.wind_down.planned_units_skipped')?.[1]
    assert.deepEqual(skipped?.byModuleKind, { api: 1 }, 'the skipped sweep unit is counted')
  })

  it('quarantined hyp/* units are skipped and the blueprints launch in the same pump cycle', async () => {
    const { launched, bpModules, events } = await runBurst({
      hyps: [GUARDED_EXACT_ALT, UNGUARDED_EXACT],
      burst: ['sqli', 'bola'],
      origins: [A, B],
      blueprintOrigin: B,
      quarantined: new Set([A]),
    })
    const skipped = events
      .filter(([k]) => k === 'unit_skipped_quarantined')
      .map(([, d]) => String(d.module))
    assert.ok(
      skipped.includes('hyp/expression_eval/viewa/doc') &&
        skipped.includes('hyp/query_injection/viewe/doc'),
    )
    assert.ok(!launched.some(m => m.startsWith('hyp/')), 'no quarantined hyp/* launched')
    for (const m of bpModules) assert.ok(launched.includes(m), `blueprint launched: ${m}`)
  })
})
