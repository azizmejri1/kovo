/**
 * Fair hunter-slot scheduling between streamed Code Auditor `bp/*` blueprints and compiled Tier-0 `hyp/*` units: a
 * blueprint burst never starves a crawled-space concrete-guarded sink hypothesis, live-bound hypotheses alternate with
 * fresh-class blueprints, speculative / offline hypotheses never throttle blueprints, and quarantined competitors fall
 * through to the blueprint in the same pump cycle. Hermetic (fake drivers), < 2s.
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
  SWARM_FAIR_HYP_INTERLEAVED_EVENT,
  takeCompetingHypothesisUnit,
} from '../src/server/engine/swarm-unit-admission.ts'
import { SWARM_FAIR_SCHEDULING_BUDGETS } from '../src/server/run-safety-budgets.ts'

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
}) {
  const origins = input.origins ?? [A]
  const routes = origins.map(o => route(o, 'GET', '/api/reports/:id'))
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
  const fair = events.filter(([k]) => k === SWARM_FAIR_HYP_INTERLEAVED_EVENT).map(([, d]) => d)
  return { launched, events, fair, bpModules }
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

  it('reports the rank take() would serve without mutating the queue', () => {
    const q = new BlueprintUnitQueue()
    assert.equal(q.peekBestRank(), null)
    q.push(unit('bp/1/sqli'), bp('sqli', '/a'))
    q.push(unit('bp/2/sqli'), bp('sqli', '/b'))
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

describe('takeCompetingHypothesisUnit', () => {
  const units = (): SwarmWorkUnit[] =>
    planSwarmWorkUnits([A], [route(A, 'GET', '/api/reports/:id')], [], {
      hypotheses: [UNGUARDED_EXACT, GUARDED_EXACT, PROJECTED],
    })

  it('prefers the guarded band over an earlier unguarded hyp/* and never takes non-hyp or sub-floor units', () => {
    const queue = units()
    const before = queue.length
    const first = takeCompetingHypothesisUnit(
      queue,
      SWARM_FAIR_SCHEDULING_BUDGETS.liveBoundHypMinSpt,
    )
    assert.equal(first?.module, 'hyp/query_injection/viewb/doc')
    const second = takeCompetingHypothesisUnit(
      queue,
      SWARM_FAIR_SCHEDULING_BUDGETS.liveBoundHypMinSpt,
    )
    assert.equal(second?.module, 'hyp/query_injection/viewe/doc')
    assert.equal(
      takeCompetingHypothesisUnit(queue, SWARM_FAIR_SCHEDULING_BUDGETS.liveBoundHypMinSpt),
      undefined,
    )
    assert.equal(queue.length, before - 2)
    assert.ok(
      queue.some(u => u.module === 'hyp/expression_eval/viewf/doc'),
      'projected unit stays queued',
    )
  })

  it('the high-priority floor never admits an unguarded hyp/*', () => {
    const queue = units().filter(u => u.module !== 'hyp/query_injection/viewb/doc')
    assert.equal(
      takeCompetingHypothesisUnit(queue, SWARM_FAIR_SCHEDULING_BUDGETS.highPriorityHypMinSpt),
      undefined,
    )
  })
})

describe('admitNextSwarmWorker (pure)', () => {
  it('with no blueprint queued: pending spawns, then planned units, resetting the blueprint streak', () => {
    const state = { consecutiveBlueprints: 3 }
    const units: SwarmWorkUnit[] = [
      { origin: A, module: 'reports', claimKey: swarmClaimKey(A, 'reports') },
    ]
    const pending = ['sweep']
    const ctx = {
      state,
      blueprints: { length: 0, peekBestRank: () => null, take: () => undefined },
      units,
      windingDown: false,
      takePending: () => pending.shift(),
      claimUnit: (take: () => SwarmWorkUnit | undefined) => take()?.module ?? null,
      onEvent: () => assert.fail('no event expected'),
    }
    assert.equal(admitNextSwarmWorker(ctx), 'sweep')
    assert.equal(state.consecutiveBlueprints, 0)
    state.consecutiveBlueprints = 2
    assert.equal(admitNextSwarmWorker(ctx), 'reports')
    assert.equal(state.consecutiveBlueprints, 0)
    assert.equal(admitNextSwarmWorker(ctx), null)
  })
})

describe('SwarmCoordinator fair blueprint vs. hyp/* admission', () => {
  it('a 9-blueprint burst never starves a top-tier guarded hyp/* unit', async () => {
    const { launched, fair, bpModules } = await runBurst({
      hyps: [
        GUARDED_EXACT_ALT,
        GUARDED_EXACT,
        GUARDED_SAME_SPACE_ALT,
        GUARDED_SAME_SPACE,
        UNGUARDED_EXACT,
      ],
      burst: BURST,
    })
    const after = launched.slice(1)
    assert.equal(
      launched[0],
      'hyp/expression_eval/viewa/doc',
      'impact-first: the top-tier hyp/* holds the first planned slot (no CRUD first-round preemption)',
    )
    assert.equal(
      after[0],
      bpModules[0],
      'the first fresh-class blueprint takes the first freed slot',
    )
    assert.match(after[1]!, /^hyp\//, 'a guarded hyp/* takes the second slot')
    const [freshClass, repeatClass] = [
      [0, 1, 3, 6].map(i => bpModules[i]!),
      [2, 4, 5, 7, 8].map(i => bpModules[i]!),
    ]
    const at = (m: string) => after.indexOf(m)
    for (const m of [...freshClass, ...repeatClass])
      assert.ok(at(m) >= 0, `blueprint launched: ${m}`)
    const guarded = [
      'hyp/query_injection/viewb/doc',
      'hyp/query_injection/viewc/doc',
      'hyp/expression_eval/viewd/doc',
    ]
    const firstRepeat = Math.min(...repeatClass.map(at))
    for (const m of guarded)
      assert.ok(
        at(m) >= 0 && at(m) < firstRepeat,
        `${m} launched before every repeat-class blueprint`,
      )
    // Within the guarded band the planned family-diversity round-robin order is kept (expr, query, expr, query).
    assert.deepEqual(
      fair.map(d => [d.reason, d.hypothesisSpt]),
      [
        ['interleave_quota', 16],
        ['interleave_quota', 14],
        ['interleave_quota', 15],
        ['interleave_quota', 11],
      ],
    )
    assert.equal(fair[3]!.blueprintBestRank, 1)
    assert.ok(
      at('hyp/query_injection/viewe/doc') < Math.max(...repeatClass.map(at)),
      'unguarded live hyp/* interleaves too',
    )
    for (const d of fair)
      assert.deepEqual(Object.keys(d).sort(), [
        'blueprintBestRank',
        'hypothesisSpt',
        'module',
        'origin',
        'queuedBlueprints',
        'reason',
      ])
  })

  it('once wound down, a repeat-class blueprint still yields to a guarded hyp/* unit', async () => {
    // Impact-first: the top-tier hyp/* holds the first planned slot; the next guarded hyp/* competes with the burst.
    const { launched, fair, bpModules, events } = await runBurst({
      hyps: [GUARDED_EXACT_ALT, GUARDED_EXACT],
      burst: ['sqli', 'sqli'],
      windDown: true,
    })
    assert.equal(launched[0], 'hyp/expression_eval/viewa/doc')
    assert.ok(
      events.some(([k]) => k === 'swarm.wind_down.entered'),
      'the run wound down',
    )
    assert.deepEqual(launched.slice(1), [
      bpModules[0],
      'hyp/query_injection/viewb/doc',
      bpModules[1],
    ])
    assert.deepEqual(
      fair.map(d => d.reason),
      ['high_priority_over_repeat_bp'],
    )
  })

  it('projected and unrouted hyp/* units never throttle blueprints', async () => {
    const { launched, fair, bpModules } = await runBurst({
      hyps: [PROJECTED, UNROUTED],
      burst: ['sqli', 'bola', 'ssti'],
    })
    assert.equal(
      launched[0],
      'hyp/expression_eval/viewf/doc',
      'impact-first: the projected hyp/* holds the first planned slot',
    )
    assert.deepEqual(launched.slice(1, 4), bpModules)
    assert.equal(fair.length, 0)
    assert.ok(
      launched.slice(4).some(m => m.startsWith('hyp/expression_eval/') && m.includes('template')),
      'the unrouted hyp/* still runs afterwards',
    )
  })

  it('quarantined competing hyp/* units are skipped and the next blueprint launches in the same pump cycle', async () => {
    const { launched, fair, bpModules, events } = await runBurst({
      hyps: [GUARDED_EXACT_ALT, UNGUARDED_EXACT],
      burst: ['sqli', 'bola'],
      origins: [A, B],
      blueprintOrigin: B,
      quarantined: new Set([A]),
    })
    assert.equal(fair.length, 0)
    assert.deepEqual(launched.slice(1, 3), bpModules)
    const skipped = events
      .filter(([k]) => k === 'unit_skipped_quarantined')
      .map(([, d]) => String(d.module))
    assert.ok(
      skipped.includes('hyp/expression_eval/viewa/doc') &&
        skipped.includes('hyp/query_injection/viewe/doc'),
    )
    assert.ok(!launched.some(m => m.startsWith('hyp/')), 'no quarantined hyp/* launched')
  })

  it('without competing hyp/* units consecutive blueprints keep every free slot', async () => {
    const { launched, fair, bpModules } = await runBurst({ hyps: [], burst: ['sqli', 'sqli'] })
    assert.deepEqual(
      launched.slice(1, 3),
      bpModules,
      'consecutive blueprints run when no hyp/* competes',
    )
    assert.equal(fair.length, 0)
  })
})
