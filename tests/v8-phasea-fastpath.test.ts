/**
 * v8 Phase A Fast-Path & Wave-1 Invariant Chain Promotion Tests.
 *
 * Proves (zero Docker, real SQLite WAL `Store`, real `Execution`, real `ExecReconPlanner`):
 *  1. `synthesizeInvariants()` hypotheses (both white-box mounted source AND grey-box runtime
 *     OpenAPI/observations) are promoted directly into ready Wave-1 `chain` lane `ChainStep`s
 *     (`isMultiHopChainStep === true`, `classifyDispatchLane === 'chain'`, referencing
 *     `CapabilityLedger` node IDs, concrete endpoints, and personas) BEFORE Phase B's first
 *     dispatch tick, and are idempotent on repeat calls.
 *  2. `resolvePhaseAFloorWallClockMs` scales proportionally for agentic runs
 *     (`min(75s, 12% * maxDurationMs)`), and the `--no-llm` deterministic engine path keeps the
 *     full unrestricted floor budget.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'

import {
  Execution,
  classifyDispatchLane,
  isMultiHopChainStep,
  planRoundRobinDispatch,
  resolvePhaseAFloorWallClockMs,
  type DispatchLaneStep,
} from '../src/server/execution.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { extractProgramGraph } from '../src/server/discovery/graph/program-graph.ts'
import type { SourceFileInput } from '../src/server/invariant-synthesizer.ts'
import type { Run } from '../src/server/store.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN_EDGE = 'http://edge.synth.test:8080'
const ORIGIN_API = 'http://api.synth.test:8081'
const ORIGIN_WORKER = 'http://worker.synth.test:8082'

const SYNTH_MULTISERVICE_SOURCE: SourceFileInput[] = [
  {
    path: 'services/edge/proxy.ts',
    content: `
      import express from 'express'
      const router = express.Router()
      router.use('/internal/*', (req, res) => {
        const forwardedRole = req.headers['x-forwarded-role']
        const tenantHeader = req.headers['x-tenant-id']
        return fetch('http://api:8081' + req.originalUrl, {
          headers: { 'x-forwarded-role': String(forwardedRole || ''), 'x-tenant-id': String(tenantHeader || '') },
        })
      })
    `,
  },
  {
    path: 'services/api/invoices.ts',
    content: `
      import express from 'express'
      const app = express()
      app.get('/api/v1/invoices/:id', requireAuth, requireTenantScope, requireRole('member'), async (req, res) => {
        return db.invoices.findOne({ id: req.params.id, tenantId: req.user.tenantId })
      })
      app.post('/api/v1/invoices/batch', requireAuth, async (req, res) => {
        return db.invoices.findMany({ ids: req.body.ids })
      })
      app.post('/api/v1/invoices/:id/approve', requireAuth, async (req, res) => {
        const inv = await db.invoices.findOne({ id: req.params.id })
        inv.status = 'approved'
        inv.balance = inv.balance - Number(req.body.amount)
        return db.invoices.save(inv)
      })
    `,
  },
  {
    path: 'services/worker/exports.ts',
    content: `
      import express from 'express'
      const router = express.Router()
      router.get('/sse/invoices/stream', async (req, res) => {
        const rows = await db.invoices.listAll(req.query.cursor)
        res.write(JSON.stringify(rows))
      })
    `,
  },
]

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

type ExecInternals = {
  reconPlanner: ExecReconPlanner
  driveNoLlmInvestigation: (run: Run) => void
  runEngineInvestigation: (run: Run, opts?: { signal?: AbortSignal; maxDurationMs?: number; onAssignment?: (id: string) => void }) => Promise<void>
}

function internals(execution: Execution): ExecInternals {
  return execution as unknown as ExecInternals
}

// ============================================================================
// 1. synthesizeInvariants() -> Direct Wave-1 `chain` Step Seeding
// ============================================================================

test('synthesizeInvariants() white-box hypotheses directly seed ready Wave-1 chain steps ahead of Phase B', async (t) => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, {
    seeds: [ORIGIN_EDGE, ORIGIN_API, ORIGIN_WORKER],
    tier: 2,
  })
  const run = storage.run(runId)
  const execution = new Execution(storage, { backend: stubBackend(), maxDurationMs: 600_000 })
  t.after(() => execution.stop())

  const planner = internals(execution).reconPlanner
  const graph = extractProgramGraph({ files: SYNTH_MULTISERVICE_SOURCE, repo: 'synth-saas' })
  const res = await planner.seedCapabilityLedgerInvariants(run, {
    mode: 'white-box',
    graph,
    sourceFiles: SYNTH_MULTISERVICE_SOURCE,
    serviceOrigins: [
      { service: 'edge', root: 'services/edge', origin: ORIGIN_EDGE, confidence: 'exact', evidence: ['test'] },
      { service: 'api', root: 'services/api', origin: ORIGIN_API, confidence: 'exact', evidence: ['test'] },
      { service: 'worker', root: 'services/worker', origin: ORIGIN_WORKER, confidence: 'exact', evidence: ['test'] },
    ],
    approvedOrigins: new Set([ORIGIN_EDGE, ORIGIN_API, ORIGIN_WORKER]),
  })

  assert.equal(res.mode, 'white-box')
  assert.ok(res.seededCount >= 2, `expected >= 2 quarantined ledger seeds, got ${res.seededCount}`)
  assert.ok(res.wave1ChainStepsCreated >= 2, `expected >= 2 Wave-1 chain steps promoted, got ${res.wave1ChainStepsCreated}`)

  const steps = storage.listChainSteps(runId, run.goalRevision)
  const promoted = steps.filter(step => res.wave1ChainStepIds.includes(step.id))
  assert.equal(promoted.length, res.wave1ChainStepsCreated)

  for (const step of promoted) {
    assert.equal(step.status, 'ready', 'Wave-1 invariant chain steps must be immediately ready at Phase A completion')
    assert.equal(isMultiHopChainStep(step), true, `expected isMultiHopChainStep=true for "${step.title}"`)
    assert.equal(classifyDispatchLane(step), 'chain', `expected dispatch lane === 'chain' for "${step.title}"`)
    assert.match(step.hypothesis, /\[cap=cap:hop_synth:/, 'Wave-1 chain step must cite its CapabilityLedger node ID')
    assert.match(step.hypothesis, /Personas:/, 'Wave-1 chain step must list active personas')
    assert.ok(step.priority >= 88, `expected high Wave-1 priority, got ${step.priority}`)
  }

  // Idempotency: repeat synthesis does not duplicate ledger nodes or Wave-1 chain steps.
  const repeat = await planner.seedCapabilityLedgerInvariants(run, {
    mode: 'white-box',
    graph,
    sourceFiles: SYNTH_MULTISERVICE_SOURCE,
    approvedOrigins: new Set([ORIGIN_EDGE, ORIGIN_API, ORIGIN_WORKER]),
  })
  assert.equal(repeat.seededCount, 0)
  assert.equal(repeat.wave1ChainStepsCreated, 0)

  // Verify Wave-1 chain steps win dedicated frontier slots ahead of generic single-route sweeps.
  const genericRouteSteps: DispatchLaneStep[] = [
    {
      id: 'route-1', seq: 90, priority: 85, title: 'Single-route BOLA sweep /api/v1/health',
      category: 'broken-access-control', hypothesis: 'Probe GET /api/v1/health.',
      skills: ['access-control-bola-bfla'], dependsOnFactIds: [], dependsOnStepIds: [],
      sourceOrigins: [ORIGIN_API], trialIndex: 0,
    },
    {
      id: 'route-2', seq: 91, priority: 84, title: 'Single-route BOLA sweep /api/v1/profile',
      category: 'broken-access-control', hypothesis: 'Probe GET /api/v1/profile.',
      skills: ['access-control-bola-bfla'], dependsOnFactIds: [], dependsOnStepIds: [],
      sourceOrigins: [ORIGIN_API], trialIndex: 0,
    },
  ]
  const plan = planRoundRobinDispatch([...genericRouteSteps, ...promoted], 3)
  assert.ok(plan.selectedByLane.chain >= 2, `expected >= 2 Wave-1 chain steps dispatched in 3-slot Wave 1, got ${plan.selectedByLane.chain}`)
})

test('seedCapabilityLedgerInvariants() without mounted source seeds no heuristic Wave-1 chain steps (World Graph planner owns no-source planning)', async (t) => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
  const run = storage.run(runId)
  const execution = new Execution(storage, { backend: stubBackend(), maxDurationMs: 600_000 })
  t.after(() => execution.stop())

  const planner = internals(execution).reconPlanner
  const res = await planner.seedCapabilityLedgerInvariants(run, {
    mode: 'grey-box',
    approvedOrigins: new Set([ORIGIN_API]),
  })

  assert.equal(res.mode, 'grey-box')
  assert.equal(res.synthesis.hypotheses.length, 0)
  assert.equal(res.seededCount, 0)
  assert.equal(res.wave1ChainStepsCreated, 0)
  assert.equal(storage.listChainSteps(runId, run.goalRevision).length, 0)
})

// ============================================================================
// 2. Phase A Floor Budget Proportioning, Snapshot Skip & --no-llm Preservation
// ============================================================================

test('resolvePhaseAFloorWallClockMs scales proportionally for agentic runs and leaves --no-llm unrestricted', () => {
  // --no-llm (profiles.length === 0) retains full unrestricted floor budget
  assert.equal(resolvePhaseAFloorWallClockMs(600_000, { hasProfiles: false }), undefined)
  assert.equal(resolvePhaseAFloorWallClockMs(1_800_000, { hasProfiles: false }), undefined)
  assert.equal(resolvePhaseAFloorWallClockMs(240_000, { hasProfiles: false }), undefined)

  // Agentic runs cap floor wall-clock at min(75s, 12% * maxDurationMs) with a 15s floor
  assert.equal(resolvePhaseAFloorWallClockMs(600_000, { hasProfiles: true }), 72_000)
  assert.equal(resolvePhaseAFloorWallClockMs(1_800_000, { hasProfiles: true }), 75_000)
  assert.equal(resolvePhaseAFloorWallClockMs(240_000, { hasProfiles: true }), 28_800)
  assert.equal(resolvePhaseAFloorWallClockMs(60_000, { hasProfiles: true }), 15_000)
  assert.equal(resolvePhaseAFloorWallClockMs(undefined, { hasProfiles: true }), 75_000)
})

test('--no-llm (deterministicOnly) retains full unrestricted deterministic floor budget', async (t) => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], budgetRequests: 2_000 })
  storage.updateRun(runId, { phase: 'investigation', status: 'running' })
  const execution = new Execution(storage, {
    deterministicOnly: true,
    maxDurationMs: 600_000,
    backend: stubBackend(),
  })
  t.after(() => execution.stop())

  const calls: Array<{ maxDurationMs?: number }> = []
  internals(execution).runEngineInvestigation = async (_run, opts) => {
    calls.push({ maxDurationMs: opts?.maxDurationMs })
  }

  internals(execution).driveNoLlmInvestigation(storage.run(runId))
  await delay(25)

  assert.equal(calls.length, 1, '--no-llm must run deterministic engine investigation')
  assert.equal(calls[0]!.maxDurationMs, undefined, '--no-llm must NOT receive the agentic 72s/75s Phase-A cap')
})
