/**
 * Swarm wall-clock / budget recovery: the `bp/*` queue serves blueprints by expected signal density (never-verified
 * endpoint / vulnerability class first, refuted endpoints last), the soft wind-down latches once the run's wall-clock
 * or USD share crosses the threshold, the Code Auditor flushes pending blueprints and hands off to live verification,
 * and every unit a run stop discards (unverified blueprints included) is accounted for in telemetry.
 * Hermetic (fake drivers), < 2s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import type { CodeAuditorTurnDriver } from '../src/server/engine/code-auditor-worker.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import {
  SwarmBlackboard,
  swarmClaimKey,
  type SwarmWorkUnit,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  runSwarm,
  SwarmCoordinator,
  type SwarmTranscriptSink,
} from '../src/server/engine/swarm-coordinator.ts'
import type { SwarmWorkerTurnDriver } from '../src/server/engine/swarm-worker.ts'
import {
  BlueprintUnitQueue,
  SWARM_WIND_DOWN_BUDGET_FRACTION,
  blueprintVerificationOutcome,
  projectSwarmRunMetrics,
  resolveSwarmRunProgress,
  swarmWindDownTrigger,
} from '../src/server/engine/swarm-wind-down.ts'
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
const ROUTES = [route('GET', '/api/reports/:id'), route('POST', '/api/export')]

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

const emit = (vulnClass: string, method: string, endpoint: string, sinkFile: string) =>
  emitRecipe({ vulnClass, method, endpoint, sinkFile }, `c_${vulnClass}_${sinkFile}`)
/** Gate A read-anchor: an auditor reads a sink file before emitting a blueprint on it. */
const read = (path: string) => ({ tool: 'read_source', callId: `r_${path}`, path })

let unitSeq = 0
function bpUnit(vulnClass: string): SwarmWorkUnit {
  const module = `bp/${++unitSeq}/${vulnClass}`
  return { origin: A, module, claimKey: swarmClaimKey(A, module) }
}

const lastContent = (req: { readonly messages: readonly { readonly content: unknown }[] }) =>
  String(req.messages[req.messages.length - 1]?.content ?? '')

describe('BlueprintUnitQueue signal-density ranking', () => {
  it('serves distinct endpoints and classes before redundant same-endpoint blueprints (FIFO on ties)', () => {
    const q = new BlueprintUnitQueue()
    const a1 = bpUnit('sqli')
    const a2 = bpUnit('ssrf')
    const b1 = bpUnit('sqli')
    const c1 = bpUnit('path_traversal')
    q.push(a1, { method: 'GET', endpoint: '/a', vulnClass: 'sqli' })
    q.push(a2, { method: 'get', endpoint: '/a', vulnClass: 'ssrf' })
    q.push(b1, { method: 'GET', endpoint: '/b', vulnClass: 'sqli' })
    q.push(c1, { method: 'POST', endpoint: '/c', vulnClass: 'path_traversal' })
    // a1 first (fresh/fresh); then c1 (fresh endpoint + fresh class) beats b1 (fresh endpoint, sqli seen) and a2.
    assert.deepEqual(
      [q.take(), q.take(), q.take(), q.take()].map(u => u?.module),
      [a1.module, c1.module, b1.module, a2.module],
    )
    assert.equal(q.take(), undefined)
    assert.equal(q.stats().launched, 4)
  })

  it('ranks blueprints on an already-refuted endpoint last and on a confirmed endpoint behind fresh ones', () => {
    const q = new BlueprintUnitQueue()
    const first = bpUnit('sqli')
    q.push(first, { method: 'GET', endpoint: '/r', vulnClass: 'sqli' })
    assert.equal(q.take()?.module, first.module)
    q.recordOutcome(first.claimKey, 'refuted')
    const confirmedSrc = bpUnit('idor')
    q.push(confirmedSrc, { method: 'GET', endpoint: '/ok', vulnClass: 'idor' })
    assert.equal(q.take()?.module, confirmedSrc.module)
    q.recordOutcome(confirmedSrc.claimKey, 'confirmed')

    const retryRefuted = bpUnit('xss')
    const onConfirmed = bpUnit('ssrf')
    const repeat = bpUnit('sqli')
    q.push(retryRefuted, { method: 'GET', endpoint: '/r', vulnClass: 'xss' })
    q.push(onConfirmed, { method: 'GET', endpoint: '/ok', vulnClass: 'ssrf' })
    q.push(repeat, { method: 'PUT', endpoint: '/fresh', vulnClass: 'sqli' })
    assert.deepEqual(
      [q.take(), q.take(), q.take()].map(u => u?.module),
      [repeat.module, onConfirmed.module, retryRefuted.module],
    )
    assert.deepEqual(q.stats(), {
      queued: 0,
      launched: 5,
      confirmed: 1,
      refuted: 1,
      inconclusive: 0,
    })
  })

  it('classifies hunter outcomes: confirmations win, only target denial refutes, the rest stay inconclusive', () => {
    const denial = { source: 'hunter', kind: 'kernel_refuted', code: 'probe_denied' } as const
    assert.equal(
      blueprintVerificationOutcome({ stopReason: 'aborted', confirmedFindings: 1 }),
      'confirmed',
    )
    assert.equal(
      blueprintVerificationOutcome({
        stopReason: 'complete',
        confirmedFindings: 1,
        blueprintRefutation: denial,
      }),
      'confirmed',
    )
    assert.equal(
      blueprintVerificationOutcome({
        stopReason: 'complete',
        confirmedFindings: 0,
        blueprintRefutation: denial,
      }),
      'refuted',
    )
    // C34: a self-settled, stalled or turn-capped hunter without denial evidence is no evidence of safety.
    for (const stopReason of ['complete', 'stalled', 'max_turns'] as const)
      assert.equal(
        blueprintVerificationOutcome({ stopReason, confirmedFindings: 0 }),
        'inconclusive',
        stopReason,
      )
    assert.equal(
      blueprintVerificationOutcome({ stopReason: 'terminated', confirmedFindings: 0 }),
      'inconclusive',
    )
    assert.equal(
      blueprintVerificationOutcome({ stopReason: 'aborted', confirmedFindings: 0 }),
      'inconclusive',
    )
    const q = new BlueprintUnitQueue()
    q.recordOutcome('https://a.test::planned/module', 'refuted') // non-blueprint key: no-op
    assert.equal(q.stats().refuted, 0)
    q.push(bpUnit('sqli'))
    q.push(bpUnit('ssrf'))
    assert.equal(q.clear(), 2)
    assert.equal(q.length, 0)
  })
})

describe('swarm wind-down trigger', () => {
  it('resolves wall-clock and USD shares and treats absent or degenerate budgets as null', () => {
    assert.deepEqual(
      resolveSwarmRunProgress({
        nowMs: 1_850,
        runStartedAtMs: 1_000,
        deadlineMs: 2_000,
        budgetUsd: 3,
        spentUsd: 1.5,
      }),
      {
        wallClock: 0.85,
        spend: 0.5,
        burn: { spentUsd: 1.5, elapsedMs: 850, windowMs: 1_000, budgetUsd: 3 },
      },
    )
    assert.deepEqual(resolveSwarmRunProgress({ nowMs: 5 }), { wallClock: null, spend: null })
    assert.deepEqual(
      resolveSwarmRunProgress({
        nowMs: 5,
        runStartedAtMs: 9,
        deadlineMs: 9,
        budgetUsd: 0,
        spentUsd: 1,
      }),
      { wallClock: null, spend: null },
    )
  })

  it('latches on the most-consumed budget at or past the threshold, never below it', () => {
    assert.ok(SWARM_WIND_DOWN_BUDGET_FRACTION >= 0.8 && SWARM_WIND_DOWN_BUDGET_FRACTION < 1)
    assert.equal(swarmWindDownTrigger({ wallClock: 0.5, spend: 0.79 }, 0.8), null)
    assert.equal(swarmWindDownTrigger({ wallClock: null, spend: null }), null)
    assert.deepEqual(swarmWindDownTrigger({ wallClock: 0.81, spend: 0.93 }, 0.8), {
      trigger: 'spend',
      fraction: 0.93,
      threshold: 0.8,
    })
    assert.equal(
      swarmWindDownTrigger({ wallClock: 0.8, spend: Number.NaN }, 0.8)?.trigger,
      'wall_clock',
    )
  })
})

describe('SwarmCoordinator graceful wind-down', () => {
  it('flushes the Code Auditor on wind-down and hands every emitted blueprint to live verification', async () => {
    let wallClock = 0.1
    const auditorTurns: number[] = []
    const auditor: CodeAuditorTurnDriver = async req => {
      auditorTurns.push(req.turn)
      const live = lastContent(req)
      if (req.turn === 1) {
        assert.doesNotMatch(live, /RUN WIND-DOWN/)
        wallClock = 0.86 // the run clock crosses the threshold while the auditor is mid-audit
        return {
          actions: [
            read('src/reports.ts'),
            emit('sqli', 'GET', '/api/reports/:id', 'src/reports.ts'),
          ],
        }
      }
      assert.match(live, /RUN WIND-DOWN \(86% of the wall clock used\)/)
      if (req.turn === 2)
        return {
          actions: [read('src/export.ts'), emit('ssrf', 'POST', '/api/export', 'src/export.ts')],
        }
      if (req.turn === 3)
        return { actions: [{ tool: 'read_source', callId: 'r3', path: 'src/x.ts' }] }
      throw new Error('a wind-down turn without a new blueprint must end the audit')
    }
    const blueprintHunts: string[] = []
    const driver: SwarmWorkerTurnDriver = async req => {
      const kickoff = req.messages.map(m => String(m.content)).join('\n')
      if (req.role === 'hunter' && kickoff.includes('Exploit Blueprint') && req.turn === 1)
        blueprintHunts.push(req.workerId)
      return {
        actions: [{ tool: 'complete', callId: `k_${req.workerId}_${req.turn}`, reason: 'done' }],
      }
    }
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const result = await withTimeout(
      runSwarm({
        runId: 'run_wind_down_flush',
        origins: [A],
        routes: ROUTES,
        knowledge: buildAppKnowledgeIndex({ routes: ROUTES }),
        driver,
        executeTool: async () => '{"ok":true,"lines":[]}',
        transcript: memorySink(),
        codeAuditor: { driver: auditor },
        hunterPoolMin: 2,
        hunterPoolMax: 2,
        maxTotalTurns: 200,
        runProgress: () => ({ wallClock, spend: null }),
        onEvent: (kind, detail) => void events.push([kind, detail]),
      }),
      3_000,
      'wind-down flush',
    )
    assert.deepEqual(auditorTurns, [1, 2, 3])
    const entered = events.filter(([k]) => k === 'swarm.wind_down.entered')
    assert.equal(entered.length, 1, 'wind-down latches once')
    assert.equal(entered[0]![1].trigger, 'wall_clock')
    assert.equal(entered[0]![1].codeAuditorActive, true)
    assert.ok(events.some(([k]) => k === 'swarm.code_auditor.wound_down'))
    assert.equal(result.codeAuditor?.stopReason, 'complete')
    assert.equal(result.codeAuditor?.woundDown, true)
    assert.equal(result.codeAuditor?.blueprintsEmitted, 2)
    assert.equal(result.windDown?.trigger, 'wall_clock')
    assert.equal(
      blueprintHunts.length,
      2,
      'both blueprints (incl. the flushed one) reached a live hunter',
    )
    assert.equal(result.blueprintVerification.launched, 2)
    assert.equal(result.blueprintVerification.queued, 0)
    assert.ok(
      !events.some(([k]) => k === 'swarm.units_dropped'),
      'nothing dropped on a graceful wind-down',
    )
    // The run-metrics projection (`v9.option7.completed` swarm detail) carries both end-of-run fields verbatim.
    const metrics = projectSwarmRunMetrics(result)
    assert.deepEqual(metrics.windDown, result.windDown)
    assert.equal(metrics.windDown?.trigger, 'wall_clock')
    assert.deepEqual(metrics.blueprintVerification, result.blueprintVerification)
    assert.equal(metrics.blueprintVerification.launched, 2)
    assert.equal(metrics.workers, result.workers.length)
    assert.equal(metrics.codeAuditor, result.codeAuditor)
  })

  it('never winds down without a run-progress seam or below the threshold', async () => {
    const auditor: CodeAuditorTurnDriver = async req => {
      assert.doesNotMatch(lastContent(req), /RUN WIND-DOWN/)
      return req.turn === 1
        ? { actions: [emit('sqli', 'GET', '/api/reports/:id', 'src/reports.ts')] }
        : { actions: [{ tool: 'complete', callId: 'done', reason: 'audit exhausted' }] }
    }
    const driver: SwarmWorkerTurnDriver = async req => ({
      actions: [{ tool: 'complete', callId: `k_${req.workerId}_${req.turn}`, reason: 'done' }],
    })
    for (const runProgress of [undefined, () => ({ wallClock: 0.79, spend: 0.2 })]) {
      const events: string[] = []
      const result = await withTimeout(
        runSwarm({
          runId: 'run_no_wind_down',
          origins: [A],
          routes: ROUTES,
          knowledge: buildAppKnowledgeIndex({ routes: ROUTES }),
          driver,
          executeTool: async () => '{"ok":true}',
          transcript: memorySink(),
          codeAuditor: { driver: auditor },
          hunterPoolMin: 1,
          hunterPoolMax: 1,
          maxTotalTurns: 200,
          ...(runProgress ? { runProgress } : {}),
          onEvent: kind => void events.push(kind),
        }),
        3_000,
        'no wind-down',
      )
      assert.equal(result.windDown, null)
      assert.equal(
        projectSwarmRunMetrics(result).windDown,
        null,
        'projection keeps the null wind-down',
      )
      assert.equal(result.codeAuditor?.woundDown, undefined)
      assert.ok(!events.includes('swarm.wind_down.entered'))
    }
  })

  it('accounts for every queued blueprint a run stop discards (no silent drop)', async () => {
    const auditor: CodeAuditorTurnDriver = async req => {
      if (req.turn === 1)
        return {
          actions: [
            ...['src/reports.ts', 'src/export.ts', 'src/acl.ts'].map(read),
            emit('sqli', 'GET', '/api/reports/:id', 'src/reports.ts'),
            emit('ssrf', 'POST', '/api/export', 'src/export.ts'),
            emit('idor', 'GET', '/api/reports/:id', 'src/acl.ts'),
          ],
        }
      return { actions: [], terminated: 'timed_out' }
    }
    // The single hunter slot stays busy until the run stop aborts it, so all three blueprints are still queued.
    const driver: SwarmWorkerTurnDriver = req =>
      new Promise(resolve => {
        const done = () => resolve({ actions: [], terminated: 'aborted' })
        if (req.signal?.aborted) return done()
        req.signal?.addEventListener('abort', done, { once: true })
      })
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const result = await withTimeout(
      runSwarm({
        runId: 'run_drop_accounting',
        origins: [A],
        routes: ROUTES,
        knowledge: buildAppKnowledgeIndex({ routes: ROUTES }),
        driver,
        executeTool: async () => '{"ok":true}',
        transcript: memorySink(),
        codeAuditor: { driver: auditor },
        hunterPoolMin: 1,
        hunterPoolMax: 1,
        maxTotalTurns: 200,
        onEvent: (kind, detail) => void events.push([kind, detail]),
      }),
      3_000,
      'drop accounting',
    )
    const dropped = events.filter(([k]) => k === 'swarm.units_dropped')
    assert.equal(dropped.length, 1)
    const detail = dropped[0]![1]
    assert.equal(detail.blueprintUnitsDropped, 3)
    assert.equal(
      detail.unitsDropped,
      Number(detail.plannedUnitsDropped) + Number(detail.blueprintUnitsDropped),
    )
    assert.equal(detail.windDown, false)
    assert.equal(result.codeAuditor?.stopReason, 'terminated')
    assert.equal(result.blueprintVerification.launched, 0)
  })
})

describe('SwarmCoordinator blueprint preemption and Tier-0 wind-down admission', () => {
  const B = 'https://b.test'
  const missingAuthBlueprint = (endpoint: string) => ({
    vulnClass: 'missing_authentication',
    origin: A,
    method: 'POST',
    endpoint,
    sinkFile: 'src/routes/upload.ts',
    emittedBy: 'code-auditor',
  })
  /** Launch sequence: claimed module for hunters, role for unclaimed (spawned) workers. */
  function launchLog(bb: SwarmBlackboard) {
    const claimed = new Map<string, string>()
    const launched: string[] = []
    bb.onEvent(e => {
      if (e.kind === 'work_claimed') claimed.set(e.claim.workerId, e.claim.module)
    })
    const onEvent = (kind: string, detail: Readonly<Record<string, unknown>>) => {
      if (kind !== 'worker_started' || detail.role === 'scout') return
      launched.push(claimed.get(String(detail.workerId)) ?? String(detail.role))
    }
    return { launched, onEvent }
  }
  const completeTurn = (req: { readonly workerId: string; readonly turn: number }) => ({
    actions: [{ tool: 'complete', callId: `k_${req.workerId}_${req.turn}`, reason: 'done' }],
  })

  it('a freed hunter slot serves the queued blueprint (leads lane) and then the pinned sibling sweep', async () => {
    const bb = new SwarmBlackboard()
    const log = launchLog(bb)
    let release!: () => void
    const gate = new Promise<void>(resolve => (release = resolve))
    let gated = false
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.role === 'hunter' && !gated) {
        gated = true
        await gate // the only hunter slot stays busy while both queues fill
      }
      return completeTurn(req)
    }
    const coord = new SwarmCoordinator({
      runId: 'run_blueprint_preempts_sweep',
      origins: [A],
      routes: ROUTES,
      knowledge: buildAppKnowledgeIndex({ routes: ROUTES }),
      blackboard: bb,
      driver,
      executeTool: async () => '{"ok":true}',
      transcript: memorySink(),
      hunterPoolMin: 1,
      hunterPoolMax: 1,
      maxTotalTurns: 200,
      onEvent: log.onEvent,
    })
    const done = coord.run()
    const sweep = coord.spawnWorker({
      role: 'sibling_sweep',
      brief: 'Sweep sibling handlers of a confirmed finding.',
      focus: { origin: A, module: 'reports' },
      parentId: 'hunter-x',
    })
    assert.equal(sweep.accepted, true)
    const queued = bb.enqueueBlueprintUnit(missingAuthBlueprint('/api/uploads/pdf'))
    assert.equal(queued.enqueued, true)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(
      log.launched.length,
      1,
      'the single slot is still held by the first planned hunter',
    )
    release()
    await withTimeout(done, 3_000, 'blueprint preemption')
    const bpModule = queued.enqueued ? queued.unit.module : ''
    assert.match(bpModule, /^bp\/\d+\/missing_authentication$/)
    // leads (0.6) out-credits surface (0.4) on the first contested pick; the pending spawn heads the surface lane.
    assert.equal(log.launched[1], bpModule, 'the blueprint claims the freed slot first')
    assert.equal(
      log.launched[2],
      'sibling_sweep',
      'the sibling sweep takes the next slot (never starved)',
    )
  })

  it('once wound down, blueprints and Tier-0 hyp/* units run and low-tier planned units never launch', async () => {
    const routes = [
      ...ROUTES,
      { ...route('GET', '/api/items/:id'), origin: B, routeKey: `GET ${B}/api/items/:id` },
    ]
    const hypothesis: CompiledSinkHypothesis = {
      id: 'sink_orm',
      family: 'orm_tenant_scope',
      kind: 'unscoped_orm_access',
      file: 'src/orders.ts',
      line: 12,
      entrypointFile: 'src/orders.ts',
      entrypointLine: 4,
      entrypointKind: 'http',
      operationKey: 'http:POST /api/orders',
      hops: 0,
      unboundParams: ['orderId'],
      codeSlice: '',
      suggestedOracle: 'tenancy_canary',
      summary: 'ORM write keyed by a caller-controlled id without a tenant predicate',
    }
    const knowledge = buildAppKnowledgeIndex({
      routes,
      staticSurface: {
        routeIr: [],
        // Both Tier-0 hyp/* units are admitted post-wind-down (a planned surface unit takes the first slot).
        sinkHypotheses: [
          hypothesis,
          { ...hypothesis, id: 'sink_orm_items', operationKey: 'http:POST /api/items' },
        ],
        serverActions: { sourceOnly: [] },
      },
    })
    const bb = new SwarmBlackboard()
    const log = launchLog(bb)
    let wallClock = 0.1
    let firstHunter = true
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.role === 'hunter' && firstHunter) {
        firstHunter = false
        wallClock = 0.9 // the run crosses the wind-down threshold while the first planned hunter works
        bb.enqueueBlueprintUnit(missingAuthBlueprint('/api/uploads/pdf'))
      }
      return completeTurn(req)
    }
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const result = await withTimeout(
      runSwarm({
        runId: 'run_wind_down_tier0_admission',
        origins: [A, B],
        routes,
        knowledge,
        blackboard: bb,
        driver,
        executeTool: async () => '{"ok":true}',
        transcript: memorySink(),
        hunterPoolMin: 1,
        hunterPoolMax: 1,
        maxTotalTurns: 200,
        runProgress: () => ({ wallClock, spend: null }),
        onEvent: (kind, detail) => {
          events.push([kind, detail])
          log.onEvent(kind, detail)
        },
      }),
      3_000,
      'wind-down admission',
    )
    assert.equal(result.windDown?.trigger, 'wall_clock')
    const [first, ...afterWindDown] = log.launched
    assert.ok(
      first !== undefined && !/^(hyp|bp|autorize)\//.test(first),
      `pre-wind-down: a planned surface unit ran first: ${first}`,
    )
    assert.equal(
      afterWindDown.length,
      3,
      `only Tier-0 / blueprint work launched: ${afterWindDown.join(', ')}`,
    )
    assert.equal(
      afterWindDown.filter(m => m.startsWith('hyp/')).length,
      2,
      'both Tier-0 hyp/* units ran',
    )
    assert.equal(
      afterWindDown.filter(m => /^bp\/\d+\/missing_authentication$/.test(m)).length,
      1,
      'the blueprint ran',
    )
    const skipped = events.filter(([k]) => k === 'swarm.wind_down.planned_units_skipped')
    assert.equal(
      skipped.length,
      1,
      'skipped low-tier units are accounted for, never silently dropped',
    )
    assert.ok(Number(skipped[0]![1].skipped) >= 2, 'the CRUD first-wave units were skipped')
    assert.equal(result.blueprintVerification.launched, 1)
    assert.ok(!events.some(([k]) => k === 'swarm.units_dropped'))
  })
})
