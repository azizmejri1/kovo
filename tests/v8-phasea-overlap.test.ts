/**
 * v8 Phase A floor contracts that survive Kill-v8 Stage 2.
 *
 * Proves (zero Docker, real SQLite WAL `Store`, real `Execution`, real `ExecFloorLane`):
 *  1. `ExecFloorLane.runEngineInvestigation` rejects `threat_model` unless `allowThreatModelPhase`
 *     is set, and runs cleanly when `allowThreatModelPhase: true`.
 *  2. `--no-llm` / `deterministicOnly` drives the deterministic engine in `investigation` without
 *     `allowThreatModelPhase` and advances to verification.
 *
 * The v8 `runSourceFirstCodeAudit` code_audit/floor overlap and the agentic deterministic lane
 * (`startDeterministicLane`, `shouldStartDeterministicLane`, `driveInvestigation`) were deleted.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'

import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import type { ExecFloorLane } from '../src/server/orchestration/assignments/exec-floor-lane.ts'
import type { Run } from '../src/server/store.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN_API = 'http://api.overlap.test:8081'

function stubBackend(): WorkerBackend {
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async openSession(): Promise<WorkerSession> {
      return {
        stage: async name => `/evidence/${name}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async req => ({ verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
        close: async () => undefined,
      }
    },
    async verifyStaticAst(_aid, req) {
      return { verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
    },
  }
}

type LaneCallOpts = {
  signal?: AbortSignal
  maxDurationMs?: number
  onAssignment?: (assignmentId: string) => void
  allowThreatModelPhase?: boolean
}

type ExecInternals = {
  floorLane: ExecFloorLane
  runEngineInvestigation: (run: Run, opts?: LaneCallOpts) => Promise<void>
  driveNoLlmInvestigation: (run: Run) => void
}

function internals(execution: Execution): ExecInternals {
  return execution as unknown as ExecInternals
}

// ============================================================================
// 1. ExecFloorLane.runEngineInvestigation threat_model phase guard
// ============================================================================

test('ExecFloorLane.runEngineInvestigation requires allowThreatModelPhase during threat_model', async (t) => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  storage.updateRun(runId, { phase: 'threat_model', status: 'running' })

  const fastBroker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transport: async () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }),
  })
  const execution = new Execution(storage, { backend: stubBackend(), broker: fastBroker, floorRequestBudget: 20, agentRequestBudget: 100 })
  t.after(() => execution.stop())
  const eng = internals(execution)

  // Without flag: must return immediately without claiming a worker or emitting probe selection telemetry.
  let assignedWithoutFlag: string | null = null
  await eng.floorLane.runEngineInvestigation(storage.run(runId), {
    onAssignment: id => { assignedWithoutFlag = id },
  })
  assert.equal(assignedWithoutFlag, null, 'threat_model must be rejected without allowThreatModelPhase')
  assert.equal(
    storage.eventsAfter(runId, 0).filter(e => e.kind === 'deterministic_engine.probe_selection').length,
    0,
  )

  // With allowThreatModelPhase: true: passes the phase guard, emits probe_selection, and claims a worker.
  let assignedWithFlag: string | null = null
  await eng.floorLane.runEngineInvestigation(storage.run(runId), {
    allowThreatModelPhase: true,
    maxDurationMs: 2_000,
    onAssignment: id => { assignedWithFlag = id },
  })
  assert.ok(assignedWithFlag, 'allowThreatModelPhase: true must allow floor engine to claim its worker during threat_model')
  assert.ok(
    storage.eventsAfter(runId, 0).some(e => e.kind === 'deterministic_engine.probe_selection'),
    'allowThreatModelPhase: true must enter probe selection during threat_model',
  )
  assert.equal(
    storage.eventsAfter(runId, 0).filter(e => e.kind === 'broker.denied').length,
    0,
    'allowThreatModelPhase: true must authorize floor HTTP requests during threat_model',
  )
})

// ============================================================================
// 2. --no-llm / deterministicOnly stays on the deterministic engine path
// ============================================================================

test('--no-llm / deterministicOnly drives the deterministic engine in investigation without allowThreatModelPhase', async (t) => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })

  const noLlmExec = new Execution(storage, { deterministicOnly: true, deterministicSweep: 'always', backend: stubBackend() })
  t.after(() => noLlmExec.stop())
  const noLlm = internals(noLlmExec)

  // In investigation phase, --no-llm drives runEngineInvestigation and advances to verification as before.
  let engineCalled = 0
  let engineAllowThreatModel: boolean | undefined
  noLlm.runEngineInvestigation = async (_r, opts = {}) => {
    engineCalled += 1
    engineAllowThreatModel = opts.allowThreatModelPhase
  }
  storage.updateRun(runId, { phase: 'investigation', status: 'running' })
  noLlm.driveNoLlmInvestigation(storage.run(runId))
  await delay(25)
  assert.equal(engineCalled, 1, '--no-llm must run deterministic engine in investigation')
  assert.equal(engineAllowThreatModel, undefined, '--no-llm calls runEngineInvestigation without allowThreatModelPhase')
  assert.ok(['verification', 'complete'].includes(storage.run(runId).phase), '--no-llm advances to verification')
})
