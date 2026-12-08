/**
 * C29 / C30 swarm cutover seams wired into the live Swarm engine (hermetic, fake drivers, `$0` LLM, < 3s):
 *   (a) 2-lane (leads / surface) fair-share admission converges to the registered lane shares at run scale (thousands of queued units);
 *   (b) finite work-class turn leases: the unit-wide non-confirming verify breaker, the single progress renewal, and
 *       the active-hunter wind-down wrap-up turn (preemptible workers only);
 *   (c) the burn-rate pool pacer widens while spend lags and never passes the LLM concurrency governor limit;
 *   (d) Gate-A blueprint admission on the board's run ledger: read-anchor, dead module, root-cause saturation, and
 *       hunter verdicts (`noteOutcome`) releasing slots / damping refuted root causes (re-opened by a new guard file);
 *       end to end, a launched Code Auditor's unread-sink blueprint never consumes a hunter slot and the hunter's
 *       verdict lands on `SwarmBlackboard.blueprintGate`;
 *   (e) single-endpoint micro-unit coalescing (method-class + liveness aware) and Pass-2 never re-mints a packed module;
 *   (f) the board's `onConfirmedFinding` hook (CAM Tier-D variant sweeps) fires once per confirmed finding.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  SWARM_LANE_SHARES,
  SWARM_WORK_CLASS_LEASES,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { llmConcurrencyGovernorFor } from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import type { CodeAuditorTurnDriver } from '../src/server/engine/code-auditor-worker.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  planSwarmWorkUnits,
  routeModuleOf,
  SwarmBlackboard,
  swarmClaimKey,
  swarmModuleIsDead,
  type SwarmWorkUnit,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  admitBlueprintGateA,
  type BlueprintCandidate,
} from '../src/server/engine/swarm-blueprint-gate.ts'
import { runSwarm, type SwarmTranscriptSink } from '../src/server/engine/swarm-coordinator.ts'
import { SwarmBurnRatePacer } from '../src/server/engine/swarm-hunter-pacing.ts'
import { swarmLaneOf, type SwarmLane } from '../src/server/engine/swarm-lane-scheduler.ts'
import { resolveWorkClassLease } from '../src/server/engine/swarm-turn-leases.ts'
import {
  admitNextSwarmWorker,
  createSwarmAdmissionState,
} from '../src/server/engine/swarm-unit-admission.ts'
import { coalesceMicroUnits } from '../src/server/engine/swarm-unit-coalesce.ts'
import { SwarmFrontierLedger } from '../src/server/engine/swarm-unit-planning.ts'
import {
  HUNTER_WIND_DOWN_NOTICE,
  hunterWindDownFraction,
} from '../src/server/engine/swarm-wind-down.ts'
import {
  runSwarmWorkerLoop,
  type SwarmWorkerAction,
  type SwarmWorkerSpec,
  type SwarmWorkerTurnRequest,
} from '../src/server/engine/swarm-worker.ts'
import { emitRecipe } from './helpers/cam-recipe-draft.ts'

const A = 'https://a.test'

function route(method: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `${method} ${A}${pathTemplate}`,
    origin: A,
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: method !== 'GET',
    isAuthInfra: false,
    authoritative: true,
  }
}

function memorySink(): SwarmTranscriptSink {
  let n = 0
  return { recordTurn: () => void (n += 1), flush: async () => undefined, turnsWritten: () => n }
}

const unitOf = (module: string, extra: Partial<SwarmWorkUnit> = {}): SwarmWorkUnit => ({
  origin: A,
  module,
  claimKey: swarmClaimKey(A, module),
  ...extra,
})

describe('2-lane fair-share admission at run scale', () => {
  it('admits 3,500 queued units with every lane converging to its registered share (class-level guard)', () => {
    const units: SwarmWorkUnit[] = []
    for (let i = 0; i < 1_000; i++)
      units.push(unitOf(`hyp/f${i % 7}/r${i}`, { structuralPriorityTier: i % 18 }))
    for (let i = 0; i < 1_000; i++) units.push(unitOf(`autorize/rest/op${i}`))
    for (let i = 0; i < 1_000; i++) units.push(unitOf(`m${i}`))
    const bps = Array.from({ length: 500 }, (_, i) => unitOf(`bp/${i + 1}/sqli`))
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
      onEvent: () => undefined,
    }
    const started = performance.now()
    const picks: SwarmWorkUnit[] = []
    for (let u = admitNextSwarmWorker(ctx); u; u = admitNextSwarmWorker(ctx)) picks.push(u)
    assert.equal(picks.length, 3_500, 'every unit admitted, none dropped')
    assert.ok(performance.now() - started < 2_500, 'run-scale admission stays fast')
    const window = picks.slice(0, 100)
    for (const lane of Object.keys(SWARM_LANE_SHARES) as SwarmLane[]) {
      const n = window.filter(u => swarmLaneOf(u) === lane).length
      assert.ok(Math.abs(n - SWARM_LANE_SHARES[lane] * 100) <= 1, `${lane}: ${n}/100`)
    }
    const hypSpt = picks
      .filter(u => u.module.startsWith('hyp/'))
      .map(u => u.structuralPriorityTier!)
    assert.deepEqual(
      hypSpt,
      [...hypSpt].sort((a, b) => b - a),
      'surface lane serves hyp units SPT desc',
    )
  })
})

interface WorkerRun {
  readonly spec: Partial<SwarmWorkerSpec>
  readonly script: (turn: number) => SwarmWorkerAction[]
  readonly result?: (action: SwarmWorkerAction, turn: number) => Record<string, unknown>
  readonly fraction?: number | null
}

async function runLeasedWorker(input: WorkerRun) {
  const requests: SwarmWorkerTurnRequest[] = []
  const seams: Array<[string, Readonly<Record<string, unknown>>]> = []
  let turn = 0
  const summary = await runSwarmWorkerLoop({
    spec: {
      workerId: 'hunter-1',
      role: 'hunter',
      brief: 'Probe the invoices module.',
      maxTurns: 480,
      lease: resolveWorkClassLease({ role: 'hunter', module: 'invoices' }),
      ...input.spec,
    },
    driver: async req => {
      requests.push(req)
      turn = req.turn
      return { actions: input.script(req.turn) }
    },
    executeTool: async (_id, action) =>
      JSON.stringify(input.result?.(action, turn) ?? { ok: true, status: 200 }),
    host: {
      blackboard: new SwarmBlackboard(),
      knowledge: buildAppKnowledgeIndex({ routes: [] }),
      routeCatalog: '',
      spawnWorker: () => ({ accepted: false, reason: 'test' }),
      isOriginQuarantined: () => false,
      turnBudgetExhausted: () => false,
      runWindDownFraction: () => input.fraction ?? null,
      onSeamEvent: (kind, detail) => seams.push([kind, detail]),
    },
    onTurn: () => undefined,
  })
  return { summary, requests, seams }
}

const send = (turn: number): SwarmWorkerAction[] => [
  { tool: 'http_send', callId: `s${turn}`, method: 'GET', path: `/api/invoices/${turn}` },
]
const verify = (turn: number): SwarmWorkerAction[] => [
  {
    tool: 'verify_finding',
    callId: `v${turn}`,
    oracle: `oracle_${turn}`,
    exchangeIds: [`ex${turn}`],
  },
]

describe('finite work-class turn leases in the worker loop', () => {
  it('the kickoff carries the lease line and the lease ends a hunter that never completes', async () => {
    const run = await runLeasedWorker({ spec: {}, script: send })
    assert.equal(run.summary.stopReason, 'max_turns')
    assert.equal(run.summary.leaseYield, 'lease_exhausted')
    assert.equal(run.summary.turnsUsed, SWARM_WORK_CLASS_LEASES.rest)
    assert.match(String(run.requests[0]!.messages[0]!.content), /Turn lease: 14 turns \(rest\)/)
  })

  it('trips the unit-wide breaker after consecutive non-confirming verdicts across distinct pairs', async () => {
    const run = await runLeasedWorker({
      spec: {},
      script: verify,
      result: () => ({ ok: true, verified: false, confirmed: false, failureCode: 'no_diff' }),
    })
    const n = SWARM_WORK_CLASS_LEASES.maxConsecutiveNonConfirmingVerify
    assert.equal(run.summary.leaseYield, 'non_confirming_verify_breaker')
    assert.equal(run.summary.stopReason, 'max_turns')
    assert.equal(run.summary.turnsUsed, n)
    const yielded = run.seams.find(([k]) => k === 'swarm.worker.lease_yielded')?.[1]
    assert.equal(yielded?.consecutiveNonConfirmingVerify, n)
  })

  it('a kernel confirmation grants the single progress renewal (never a second one)', async () => {
    const run = await runLeasedWorker({
      spec: {},
      script: turn => (turn <= 2 ? verify(turn) : send(turn)),
      result: action =>
        action.tool === 'verify_finding' ? { ok: true, verified: true } : { ok: true },
    })
    assert.equal(run.summary.leaseYield, 'lease_exhausted')
    assert.equal(
      run.summary.turnsUsed,
      SWARM_WORK_CLASS_LEASES.rest + SWARM_WORK_CLASS_LEASES.progressRenewalTurns,
    )
  })

  it('wind-down: a preemptible hunter gets ONE wrap-up turn with the notice; a post-wind-down hunter is exempt', async () => {
    const preempted = await runLeasedWorker({
      spec: { windDownPreemptible: true },
      script: send,
      fraction: 0.9,
    })
    assert.equal(preempted.summary.stopReason, 'wind_down')
    assert.equal(preempted.summary.leaseYield, 'wind_down')
    assert.equal(preempted.summary.turnsUsed, 1)
    const live = preempted.requests[0]!.messages.at(-1)!.content
    assert.ok(String(live).includes(HUNTER_WIND_DOWN_NOTICE))
    assert.ok(preempted.seams.some(([k]) => k === 'swarm.worker.wind_down_wrap_up'))
    const exempt = await runLeasedWorker({
      spec: { windDownPreemptible: false },
      script: turn => (turn < 3 ? send(turn) : [{ tool: 'complete', callId: 'c', reason: 'done' }]),
      fraction: 0.95,
    })
    assert.equal(exempt.summary.stopReason, 'complete')
    assert.equal(exempt.summary.turnsUsed, 3)
  })

  it('hunterWindDownFraction aligns the preemption with the bounded-tail swarm wind-down', () => {
    assert.equal(hunterWindDownFraction({ wallClock: 0.8, spend: null }), 0.8)
    assert.ok(
      hunterWindDownFraction({ wallClock: 0.9, spend: null, wallClockThreshold: 0.95 })! < 0.8,
    )
    assert.equal(
      hunterWindDownFraction({ wallClock: 0.95, spend: null, wallClockThreshold: 0.95 }),
      0.8,
    )
    assert.equal(hunterWindDownFraction({ wallClock: 0.1, spend: 0.85 }), 0.85)
    assert.equal(hunterWindDownFraction({ wallClock: null, spend: null }), null)
  })
})

describe('burn-rate pool pacer', () => {
  it('holds the launch width without a burn sample, widens while spend lags, and narrows under throttling', () => {
    const pacer = new SwarmBurnRatePacer(16)
    assert.equal(pacer.sample(null), null)
    assert.equal(pacer.sample({ wallClock: 0.5, spend: null }), null)
    assert.equal(pacer.width, 16)
    const lagging = {
      wallClock: 0.5,
      spend: 0,
      burn: { spentUsd: 0, elapsedMs: 500, windowMs: 1_000, budgetUsd: 20 },
    }
    const widths: number[] = []
    for (let i = 0; i < 5; i++) {
      pacer.sample(lagging)
      widths.push(pacer.width)
    }
    assert.deepEqual(widths, [20, 24, 28, 32, 32], 'widens by the pacer step up to the max width')
    const governor = llmConcurrencyGovernorFor('pacer-test-profile')
    governor.noteThrottle('http_429')
    const throttled = pacer.sample(lagging)
    assert.equal(throttled?.reason, 'throttled')
    assert.ok(pacer.width <= governor.snapshot().limit, 'never past the governor limit')
    assert.ok(pacer.width >= 16, 'never below the launch width')
  })
})

describe('Gate-A blueprint admission', () => {
  const bp = (n: number, extra: Partial<BlueprintCandidate> = {}): BlueprintCandidate => ({
    vulnClass: 'sqli',
    origin: A,
    method: 'GET',
    endpoint: `/api/reports/${n}`,
    sinkFile: 'src/a.ts',
    emittedBy: 'aud-1:m1',
    ...extra,
  })

  it('read-anchor, dead module, saturation; hunter verdicts release slots and damp refuted root causes', () => {
    const board = new SwarmBlackboard()
    const ledger = board.blueprintGate
    const state = {
      repoDir: '/work/repo',
      readFiles: new Set(['./src/a.ts', 'src/b.ts']),
      isDeadEndpoint: (o: string, e: string) =>
        swarmModuleIsDead(board.observationsFor(o), o, routeModuleOf(e)),
      ledger,
    }
    const reasons: string[] = []
    /** Admit + bind the enqueued unit (what `serveEmitBlueprint` does); `null` = rejected. */
    const admit = (n: number, extra: Partial<BlueprintCandidate> = {}): string | null => {
      const res = admitBlueprintGateA(bp(n, extra), state)
      if (!res.admitted) {
        reasons.push(res.reason)
        return null
      }
      const claimKey = unitOf(`bp/${n}/sqli`).claimKey
      ledger.bindUnit(claimKey, res.rootCauseKey, {
        sinkFile: res.blueprint.sinkFile,
        vulnClass: res.blueprint.vulnClass,
        ...(extra.guardFile ? { guardFile: extra.guardFile } : {}),
      })
      return claimKey
    }

    assert.equal(admit(1, { sinkFile: 'src/unread.ts' }), null)
    const k2 = admit(2)
    const k3 = admit(3, { sinkFile: '/work/repo/src/a.ts' })
    const k4 = admit(4)
    assert.ok(k2 && k3 && k4)
    assert.equal(admit(5), null, 'root cause saturated')
    board.ingestObservation({
      source: 'request_broker',
      origin: A,
      method: 'GET',
      pathTemplate: '/api/dead',
      status: 404,
    })
    assert.equal(admit(6, { vulnClass: 'ssrf', endpoint: '/api/dead', sinkFile: 'src/b.ts' }), null)
    assert.deepEqual(reasons, ['UNREAD_SINK_FILE', 'ROOT_CAUSE_SATURATED', 'DEAD_MODULE'])

    // A live refutation releases the slot and damps the root cause; a confirmation only releases its slot;
    // an inconclusive hunter keeps it; a settled (or unknown) unit is never released twice.
    ledger.noteOutcome(k2, 'refuted')
    ledger.noteOutcome(k3, 'confirmed')
    ledger.noteOutcome(k4, 'inconclusive')
    ledger.noteOutcome(k2, 'refuted')
    ledger.noteOutcome(unitOf('bp/99/sqli').claimKey, 'confirmed')
    assert.equal(ledger.refutedPatterns().length, 1)
    assert.equal(ledger.unconfirmedCount('src/a.ts|sqli'), 1)
    assert.equal(admit(7), null)
    assert.equal(reasons.at(-1), 'ROOT_CAUSE_REFUTED')
    assert.ok(admit(8, { guardFile: 'src/guard.ts' }), 'a new guard file re-opens the root cause')
  })

  it('end to end: a launched Code Auditor blueprint on an unread sink never consumes a hunter slot', async () => {
    const routes = [route('GET', '/api/reports/:id'), route('POST', '/api/export')]
    const emit = (vulnClass: string, method: string, endpoint: string, sinkFile: string) =>
      emitRecipe({ vulnClass, method, endpoint, sinkFile }, `e_${vulnClass}`)
    const auditor: CodeAuditorTurnDriver = async req =>
      req.turn === 1
        ? {
            actions: [
              { tool: 'read_source', callId: 'r1', path: 'src/reports.ts' },
              emit('sqli', 'GET', '/api/reports/:id', 'src/reports.ts'),
              emit('ssrf', 'POST', '/api/export', 'src/unread.ts'),
            ],
          }
        : { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'audit exhausted' }] }
    const hunts: string[] = []
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const blackboard = new SwarmBlackboard()
    const result = await runSwarm({
      runId: 'run_gate_a_e2e',
      origins: [A],
      routes,
      knowledge: buildAppKnowledgeIndex({ routes }),
      blackboard,
      driver: async req => {
        const kickoff = String(req.messages[0]?.content ?? '')
        if (req.turn === 1 && kickoff.includes('Exploit Blueprint')) {
          hunts.push(req.workerId)
          // The live proof is rejected with a refuted-class kernel code: genuine target-denial evidence.
          return { actions: [{ tool: 'verify_finding', callId: 'v1', scriptRunId: 'sr_1' }] }
        }
        return {
          actions: [{ tool: 'complete', callId: `k_${req.workerId}_${req.turn}`, reason: 'done' }],
        }
      },
      executeTool: async (_w, action) =>
        action.tool === 'verify_finding'
          ? JSON.stringify({
              ok: true,
              tool: 'verify_finding',
              verified: false,
              confirmed: false,
              failureCode: 'control_not_denied',
            })
          : '{"ok":true,"lines":[]}',
      transcript: memorySink(),
      codeAuditor: { driver: auditor },
      hunterPoolMin: 1,
      hunterPoolMax: 1,
      maxTotalTurns: 200,
      onEvent: (kind, detail) => void events.push([kind, detail]),
    })
    const gated = events.filter(([k]) => k === 'swarm.blueprint_gate.evaluated')
    assert.deepEqual(
      gated.map(([, d]) => d.reason ?? 'admitted'),
      ['admitted', 'UNREAD_SINK_FILE'],
    )
    assert.equal(hunts.length, 1, 'only the read-anchored blueprint reached a hunter')
    assert.equal(result.blueprintVerification.launched, 1)
    assert.equal(result.blueprintVerification.queued, 0)
    // The hunter's verify_finding was refuted by the kernel: its verdict damps the root cause on the board ledger.
    assert.deepEqual(
      blackboard.blueprintGate.refutedPatterns().map(p => [p.sinkFile, p.vulnClass, p.reason]),
      [['src/reports.ts', 'sqli', 'live_refuted']],
    )
    assert.equal(blackboard.blueprintGate.unconfirmedCount('src/reports.ts|sqli'), 0)
  })
})

describe('single-endpoint micro-unit coalescing', () => {
  it('packs live single-endpoint modules per method class; Pass-2 never re-mints a packed module', () => {
    const routes = [
      route('GET', '/r1'),
      route('GET', '/r2'),
      route('GET', '/r3'),
      route('POST', '/w1'),
      route('POST', '/w2'),
      route('GET', '/multi'),
      route('POST', '/multi'),
      route('GET', '/dead'),
    ]
    const units = ['r1', 'r2', 'w1', 'r3', 'w2', 'multi', 'dead'].map(m =>
      unitOf(m, { track: 'rest' }),
    )
    const dead = [{ origin: A, pathTemplate: '/dead', status: 404 }]
    const packed = coalesceMicroUnits(units, routes, 'rest', dead)
    assert.deepEqual(
      packed.map(u => [u.module, u.coalescedClaimKeys?.length ?? 0]),
      [
        ['r1', 2],
        ['w1', 1],
        ['multi', 0],
        ['dead', 0],
      ],
    )
    assert.match(packed[0]!.brief!, /3 single-endpoint modules \(GET \/r1; GET \/r2; GET \/r3\)/)
    assert.deepEqual(
      coalesceMicroUnits(units, routes, 'policy-lead'),
      units,
      'policy leads never pack',
    )

    const board = new SwarmBlackboard()
    const ledger = new SwarmFrontierLedger(board)
    ledger.admit(packed)
    board.ingestObservation({
      source: 'request_broker',
      origin: A,
      method: 'GET',
      pathTemplate: '/r2',
      status: 200,
    })
    board.ingestObservation({
      source: 'request_broker',
      origin: A,
      method: 'GET',
      pathTemplate: '/fresh',
      status: 200,
    })
    assert.deepEqual(
      ledger.refresh([A], () => false).units.map(u => u.module),
      ['fresh'],
    )
  })

  it('planning packs plain read micro-units but keeps the first-wave origin coverage unit alone', () => {
    const routes = Array.from({ length: 12 }, (_, i) => route('GET', `/page${i}`))
    const units = planSwarmWorkUnits([A], routes)
    const covered = units.flatMap(u => [u.module, ...(u.coalescedClaimKeys ?? [])])
    assert.equal(covered.length, 12, 'every module stays covered')
    assert.ok(units.length <= 3, `12 micro-units packed into ${units.length} units`)
    assert.equal(units[0]!.coalescedClaimKeys, undefined, 'first-wave coverage unit')
  })
})

describe('onConfirmedFinding variant-sweep hook', () => {
  it('the board hook fires once per newly confirmed finding beside the sibling-sweep fan-out', async () => {
    const routes = [route('GET', '/orders/:id'), route('PATCH', '/orders/:id')]
    const seen: string[] = []
    const blackboard = new SwarmBlackboard()
    blackboard.onConfirmedFinding(f => void seen.push(f.findingId))
    const finding = {
      findingId: 'f-1',
      origin: A,
      method: 'GET',
      pathTemplate: '/orders/:id',
      oracle: 'tenancy_canary',
      summary: 'kernel confirmed',
      workerId: 'pre-swarm',
    }
    const result = await runSwarm({
      runId: 'run_confirmed_hook',
      origins: [A],
      routes,
      knowledge: buildAppKnowledgeIndex({ routes }),
      driver: async req => ({
        actions: [{ tool: 'complete', callId: `c_${req.workerId}`, reason: 'done' }],
      }),
      executeTool: async () => '{"ok":true}',
      transcript: memorySink(),
      blackboard,
      preConfirmed: [finding, finding],
    })
    assert.deepEqual(seen, ['f-1'])
    assert.equal(result.siblingSweepsSpawned, 1)
  })
})
