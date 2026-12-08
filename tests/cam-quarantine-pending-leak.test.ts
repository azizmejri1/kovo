/**
 * BH21 CAM blueprint-queue backpressure never leaks on a mid-run quarantined origin.
 *   - The swarm coordinator `take()`s a `bp/*` unit and skips it when its origin is quarantined: no claim, no release
 *     board event. The CAM's backpressure depth is the swarm's own `bp` lane (`blueprintsQueued`), so a skipped unit
 *     drains it; a board-event mirror (enqueued minus claimed) would leak every skipped unit and latch the
 *     `ElasticMissionScheduler` paused for the rest of the run.
 *   - Healthy-origin blueprints still lease, CAM missions resume and complete, and `whenIdle()` resolves promptly.
 * Hermetic (fake drivers / missions), < 2s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { runCamScheduler } from '../src/server/engine/code-auditor-cam.ts'
import { blueprintWatermarks } from '../src/server/engine/code-auditor-scheduler.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { SwarmBlackboard, type SwarmWorkUnit } from '../src/server/engine/swarm-blackboard.ts'
import {
  SwarmCoordinator,
  type SwarmTranscriptSink,
} from '../src/server/engine/swarm-coordinator.ts'
import {
  admitNextSwarmWorker,
  createSwarmAdmissionState,
} from '../src/server/engine/swarm-unit-admission.ts'
import type { SwarmWorkerTurnDriver } from '../src/server/engine/swarm-worker.ts'
import { BlueprintUnitQueue } from '../src/server/engine/swarm-wind-down.ts'

const HEALTHY = 'https://healthy.test'
const QUARANTINED = 'https://tarpit.test'
const QUARANTINED_BLUEPRINTS = 20
const HEALTHY_BLUEPRINTS = 4

const blueprint = (origin: string, n: number) => ({
  vulnClass: n % 2 ? 'bola' : 'sqli',
  origin,
  method: 'GET',
  endpoint: `/api/leak/${n}`,
  sinkFile: `src/leak${n}.ts`,
  emittedBy: 'code-auditor',
})

function enqueueBurst(bb: SwarmBlackboard): { healthy: string[]; quarantined: string[] } {
  const out = { healthy: [] as string[], quarantined: [] as string[] }
  for (let i = 0; i < QUARANTINED_BLUEPRINTS + HEALTHY_BLUEPRINTS; i += 1) {
    const sick = i < QUARANTINED_BLUEPRINTS
    const r = bb.enqueueBlueprintUnit(blueprint(sick ? QUARANTINED : HEALTHY, i + 1))
    assert.ok(r.enqueued)
    ;(sick ? out.quarantined : out.healthy).push(r.unit.module)
  }
  return out
}

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  const fail = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout: ${label}`)), ms)
  })
  return Promise.race([p, fail]).finally(() => clearTimeout(timer))
}

const tick = (ms = 2): Promise<void> => new Promise(r => setTimeout(r, ms))

function route(origin: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `GET ${origin}${pathTemplate}`,
    origin,
    method: 'GET',
    pathTemplate,
    authSchemes: [],
    isMutation: false,
    isAuthInfra: false,
    authoritative: true,
  }
}

/** One route per distinct guard file: several Tier A missions plus a Tier C cohort. */
function camKnowledge() {
  const routeIr: RouteGuardIRRecord[] = Array.from({ length: 72 }, (_, i) => ({
    opKey: `http:GET /api/m${i}`,
    protocol: 'http',
    framework: 'express',
    method: 'GET',
    pathTemplate: `/api/m${i}`,
    sourceFile: `src/routes/m${i}.ts`,
    line: 2,
    mountChain: [],
    guardChain: [`guard${i}`],
    guardOrigins: [{ label: `guard${i}`, file: `src/guards/g${i}.ts`, line: 1 }],
    paramSlots: [],
    provenance: 'proven',
    confidence: 1,
  }))
  return buildAppKnowledgeIndex({
    routes: [],
    staticSurface: { routeIr, sinkHypotheses: [], serverActions: { sourceOnly: [] } },
  })
}

describe('CAM backpressure on a quarantined-origin blueprint burst', () => {
  it('skipped quarantined bp/* units drain the depth: the scheduler resumes and every mission completes', async () => {
    const bb = new SwarmBlackboard()
    const queue = new BlueprintUnitQueue()
    bb.onBlueprintUnit((unit, bp) => queue.push(unit, bp))
    // What a board-event mirror would hold: enqueued `bp/*` modules never seen claimed.
    const mirrored = new Set<string>()
    bb.onEvent(ev => {
      if (ev.kind === 'blueprint_enqueued') mirrored.add(ev.unit.module)
      if (ev.kind === 'work_claimed') mirrored.delete(ev.claim.module)
    })
    const poolCap = 4
    const marks = blueprintWatermarks(poolCap)
    const events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }> = []
    const paused = () => events.some(e => e.kind === 'swarm.code_auditor.mission_paused')
    let release!: () => void
    const gate = new Promise<void>(resolve => (release = resolve))
    // Aborted in `finally`: a regressed (latched-paused) scheduler fails this test instead of hanging the runner.
    const abort = new AbortController()
    try {
      const cam = runCamScheduler({
        knowledge: camKnowledge(),
        blackboard: bb,
        signal: abort.signal,
        runtime: { repoDir: '.', poolCap },
        shouldStop: () => false,
        blueprintsQueued: () => queue.length,
        runMission: async () => {
          await gate
          await tick()
          return { assignedTargets: 1, checkedTargets: 1, turnsUsed: 1, costUsd: 0 }
        },
        onEvent: (kind, detail) => void events.push({ kind, detail }),
      })
      await tick(5)
      // Mid-run: the auditor streams a burst while the first missions are in flight.
      const burst = enqueueBurst(bb)
      assert.ok(queue.length >= marks.high, `depth=${queue.length} high=${marks.high}`)
      release()
      await tick(20)
      assert.ok(paused(), 'a full blueprint queue pauses mission leasing')

      // The coordinator's admission path: quarantined units are taken and skipped (no board event).
      const admission = createSwarmAdmissionState()
      const skipped: string[] = []
      const hunters: SwarmWorkUnit[] = []
      for (;;) {
        const unit = admitNextSwarmWorker<SwarmWorkUnit>({
          state: admission,
          blueprints: queue,
          units: [],
          windingDown: false,
          pendingCount: () => 0,
          takePending: () => undefined,
          claimUnit: u => {
            if (u.origin !== QUARANTINED) return u
            skipped.push(u.module)
            return null
          },
          onEvent: () => undefined,
        })
        if (!unit) break
        hunters.push(unit)
      }
      assert.deepEqual(skipped.sort(), [...burst.quarantined].sort())
      assert.equal(queue.length, 0)
      for (const [i, unit] of hunters.entries()) {
        const claim = bb.tryClaim({ origin: unit.origin, module: unit.module, workerId: `h${i}` })
        assert.ok(claim)
        bb.releaseClaim(claim.key, `h${i}`, 'refuted')
      }
      // The leak class this guards: a board-event mirror keeps every skipped unit (>= the high watermark) forever.
      assert.equal(mirrored.size, QUARANTINED_BLUEPRINTS)
      assert.ok(mirrored.size >= marks.high)

      const result = await withTimeout(cam, 1_500, 'CAM resumes after the quarantined burst drains')
      assert.equal(result.stoppedBy, undefined)
      assert.equal(result.incomplete.length, 0)
      assert.equal(result.completed.length, result.missions)
      const flips = events.filter(
        e =>
          e.kind === 'swarm.code_auditor.mission_paused' ||
          e.kind === 'swarm.code_auditor.mission_resumed',
      )
      assert.equal(flips.at(-1)?.kind, 'swarm.code_auditor.mission_resumed')
    } finally {
      release()
      abort.abort()
    }
  })

  it('the swarm coordinator skips every quarantined bp/* unit, still hunts healthy ones and goes idle', async () => {
    const routes = [route(HEALTHY, '/api/reports/:id'), route(QUARANTINED, '/api/reports/:id')]
    const knowledge = buildAppKnowledgeIndex({
      routes,
      staticSurface: { routeIr: [], sinkHypotheses: [], serverActions: { sourceOnly: [] } },
    })
    const bb = new SwarmBlackboard()
    const claimed = new Set<string>()
    bb.onEvent(e => {
      if (e.kind === 'work_claimed') claimed.add(e.claim.module)
    })
    const quarantined = new Set<string>()
    const skipped: string[] = []
    let n = 0
    const transcript: SwarmTranscriptSink = {
      recordTurn: () => void (n += 1),
      flush: async () => undefined,
      turnsWritten: () => n,
    }
    const driver: SwarmWorkerTurnDriver = async req => {
      await tick(1)
      return {
        actions: [{ tool: 'complete', callId: `k_${req.workerId}_${req.turn}`, reason: 'done' }],
      }
    }
    const coord = new SwarmCoordinator({
      runId: 'run_cam_quarantine_leak',
      origins: [HEALTHY, QUARANTINED],
      routes,
      knowledge,
      blackboard: bb,
      driver,
      executeTool: async () => '{"ok":true}',
      transcript,
      hunterPoolMin: 2,
      hunterPoolMax: 2,
      maxTotalTurns: 400,
      breaker: { check: origin => ({ quarantined: quarantined.has(origin) }) },
      onEvent: (kind, detail) => {
        if (kind === 'unit_skipped_quarantined') skipped.push(String(detail.module))
      },
    })
    const done = coord.run()
    // The origin trips its breaker mid-run, right as the auditor streams its blueprint burst.
    quarantined.add(QUARANTINED)
    const burst = enqueueBurst(bb)
    await withTimeout(done, 1_500, 'coordinator idles after the quarantined burst')
    await withTimeout(coord.whenIdle(), 200, 'whenIdle after run')
    for (const module of burst.quarantined) {
      assert.ok(skipped.includes(module), `skipped ${module}`)
      assert.ok(!claimed.has(module), `never claimed ${module}`)
    }
    for (const module of burst.healthy) assert.ok(claimed.has(module), `hunted ${module}`)
  })
})
