/**
 * C30 CAM mission USD metering + mission concurrency source.
 *   - A mission is billed only its OWN LLM spend (`CamMissionRunOutcome.costUsd`, summed from its served turns'
 *     provider-reported cost), never the whole-run spend meter concurrent hunters also drive.
 *   - The CAM's own summed spend still stops leasing at its registered USD share (`stoppedBy: 'usd'`).
 *   - The mission worker cap is cut from the live `LlmConcurrencyGovernor` limit (or an injected governor), never
 *     the small hunter pool cap.
 * Hermetic (fake missions / drivers), < 2s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { LLM_CONCURRENCY_GOVERNOR_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import {
  buildAppKnowledgeIndex,
  type AppKnowledgeIndex,
} from '../src/server/engine/app-knowledge-index.ts'
import {
  attachCodeAuditorRuntime,
  planCamMissions,
  runCamScheduler,
  type CamMissionRunOutcome,
  type CodeAuditorRuntime,
} from '../src/server/engine/code-auditor-cam.ts'
import { missionUsdCap, missionWorkerCap } from '../src/server/engine/code-auditor-scheduler.ts'
import { runCodeAuditorLoop } from '../src/server/engine/code-auditor-worker.ts'
import { llmConcurrencyGovernorTotals } from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import { SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import { defaultSwarmContextBudget } from '../src/server/engine/swarm-worker.ts'

/** One route per distinct guard file: the planner yields several Tier A trust missions plus a Tier C cohort. */
function multiMissionKnowledge(): AppKnowledgeIndex {
  const routeIr: RouteGuardIRRecord[] = Array.from({ length: 24 }, (_, i) => ({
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
    staticSurface: {
      routeIr,
      sinkHypotheses: [],
      serverActions: { sourceOnly: [] },
      advisoryPolicyLeads: [],
    },
  })
}

interface SchedulerRun {
  readonly result: Awaited<ReturnType<typeof runCamScheduler>>
  readonly events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }>
  readonly peak: number
}

async function runScheduler(
  runtime: CodeAuditorRuntime,
  mission: () => Promise<CamMissionRunOutcome>,
): Promise<SchedulerRun> {
  const events: SchedulerRun['events'] = []
  let running = 0
  let peak = 0
  const result = await runCamScheduler({
    knowledge: multiMissionKnowledge(),
    blackboard: new SwarmBlackboard(),
    signal: new AbortController().signal,
    runtime,
    shouldStop: () => false,
    blueprintsQueued: () => 0,
    runMission: async () => {
      running += 1
      peak = Math.max(peak, running)
      try {
        return await mission()
      } finally {
        running -= 1
      }
    },
    onEvent: (kind, detail) => void events.push({ kind, detail }),
  })
  return { result, events, peak }
}

const tick = (ms = 3): Promise<void> => new Promise(r => setTimeout(r, ms))
const covered = (costUsd: number): CamMissionRunOutcome => ({
  assignedTargets: 1,
  checkedTargets: 1,
  turnsUsed: 1,
  costUsd,
})

describe('CAM mission USD metering', () => {
  it('bills each mission its own costUsd: concurrent hunter spend never stops the CAM on usd', async () => {
    const planned = planCamMissions(multiMissionKnowledge()).missions.length
    assert.ok(planned >= 6, `planned=${planned}`)
    // The run-wide meter climbs $5 per mission (hunters), far past the CAM share; the CAM must not read it.
    let hunterSpend = 0
    const withRunMeter = { repoDir: '.', runBudgetUsd: 8, poolCap: 4, spentUsd: () => hunterSpend }
    const runtime: CodeAuditorRuntime = withRunMeter
    const run = await runScheduler(runtime, async () => {
      hunterSpend += 5
      await tick()
      return covered(0.02)
    })
    assert.ok(hunterSpend >= 5 * planned, `hunterSpend=${hunterSpend}`)
    assert.equal(run.result.stoppedBy, undefined)
    assert.equal(run.result.completed.length, planned)
    assert.equal(run.result.incomplete.length, 0)
    assert.ok(Math.abs(run.result.spentUsd - 0.02 * planned) < 1e-9, `spent=${run.result.spentUsd}`)
  })

  it('stops cleanly with stoppedBy usd once the CAM own summed costUsd reaches its USD share', async () => {
    const runBudgetUsd = 8
    const cap = missionUsdCap(runBudgetUsd)
    const run = await runScheduler({ repoDir: '.', runBudgetUsd, poolCap: 4 }, async () => {
      await tick()
      return covered(cap / 2)
    })
    assert.equal(run.result.stoppedBy, 'usd')
    assert.ok(run.result.spentUsd >= cap, `spent=${run.result.spentUsd} cap=${cap}`)
    assert.ok(run.result.incomplete.some(m => m.reason === 'unleased'))
  })

  it('a missing / non-finite mission costUsd meters as 0 (never NaN-poisons the CAM total)', async () => {
    const outcomes = [covered(Number.NaN), { ...covered(0), costUsd: undefined }, covered(-1)]
    let k = 0
    const run = await runScheduler(
      { repoDir: '.', runBudgetUsd: 8, poolCap: 4 },
      async () => outcomes[k++ % outcomes.length]!,
    )
    assert.equal(run.result.spentUsd, 0)
    assert.equal(run.result.stoppedBy, undefined)
  })

  it('the mission worker sums its served turns provider-reported costUsd into the CAM spend', async () => {
    const knowledge = buildAppKnowledgeIndex({ routes: [], staticSurface: null })
    attachCodeAuditorRuntime(knowledge, { repoDir: '.', runBudgetUsd: 8 })
    const events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }> = []
    const blackboard = new SwarmBlackboard()
    let turns = 0
    await runCodeAuditorLoop({
      workerId: 'code_auditor-1',
      driver: async () => {
        turns += 1
        const usage = { actualInputTokens: 100, costUsd: 0.03 }
        const read = { tool: 'read_source', callId: `r${turns}`, path: `f${turns}.ts` }
        if (turns < 3) return { actions: [read], usage }
        return { actions: [{ tool: 'complete', callId: 'done', summary: 'swept' }], usage }
      },
      executeSource: async (_w, action) =>
        JSON.stringify({ ok: true, path: action.path, lines: [] }),
      host: {
        blackboard,
        knowledge,
        origins: ['https://app.test'],
        signal: new AbortController().signal,
        turnBudgetExhausted: () => false,
        isRunStop: () => false,
        onEvent: (kind, detail) => void events.push({ kind, detail }),
      },
      onTurn: () => undefined,
      onDriverOutcome: () => undefined,
      contextBudget: defaultSwarmContextBudget(),
    })
    const finished = events.find(e => e.kind === 'swarm.code_auditor.missions_finished')?.detail
    assert.equal(turns, 3)
    assert.ok(Math.abs(Number(finished?.spentUsd) - 0.09) < 1e-9, `spent=${finished?.spentUsd}`)
  })
})

describe('CAM mission concurrency source', () => {
  it('cuts the worker cap from the live governor limit, not the small hunter pool cap', async () => {
    const limits = Object.values(llmConcurrencyGovernorTotals().profiles).map(p => p.limit)
    const liveLimit =
      limits.length > 0 ? Math.min(...limits) : LLM_CONCURRENCY_GOVERNOR_BOUNDS.initialLimit
    const run = await runScheduler({ repoDir: '.', runBudgetUsd: 8, poolCap: 4 }, async () => {
      await tick(5)
      return covered(0.01)
    })
    const planned = run.events.find(e => e.kind === 'swarm.code_auditor.missions_planned')?.detail
    assert.equal(planned?.workerCap, missionWorkerCap(Math.max(4, liveLimit)))
    assert.ok(Number(planned?.workerCap) >= 2, `workerCap=${planned?.workerCap}`)
    assert.ok(run.result.maxConcurrent >= 2 && run.peak >= 2, `peak=${run.peak}`)
  })

  for (const [limit, cap] of [
    [4, 2],
    [0, 1],
  ] as const) {
    it(`an injected governor is read live (deterministic): limit ${limit} => ${cap} mission(s) at a time`, async () => {
      const run = await runScheduler(
        { repoDir: '.', runBudgetUsd: 8, poolCap: 4, governor: { snapshot: () => ({ limit }) } },
        async () => {
          await tick(5)
          return covered(0.01)
        },
      )
      const planned = run.events.find(e => e.kind === 'swarm.code_auditor.missions_planned')?.detail
      assert.equal(missionWorkerCap(limit), cap)
      assert.equal(planned?.workerCap, cap)
      assert.equal(run.result.maxConcurrent, cap)
      assert.equal(run.peak, cap)
    })
  }
})
