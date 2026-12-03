// @isolated: folds v8-chain-continuation (6.8s seed) plus scoped process.env/umask writes (v8-q33-auth-and-json, v8-docker-perms)
/**
 * Group suite: multi-hop chain budgets, Phase A fast path, derived Verify SDK auth injection, and worker SDK/RPC mount permissions.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v8-chain-continuation.test.ts
 *   - tests/v8-phasea-fastpath.test.ts
 *   - tests/v8-q33-auth-and-json.test.ts
 *   - tests/v8-docker-perms.test.ts
 */
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { extractProgramGraph } from '../src/server/discovery/graph/program-graph.ts'
import {
  CHAIN_CONTINUATION_SKILL_PREFIX,
  classifyDispatchLane,
  type DispatchLaneStep,
  Execution,
  extractContinuationDepth,
  isChainContinuationStep,
  isMultiHopChainStep,
  planAssignmentBudget,
  planRoundRobinDispatch,
  resolvePhaseAFloorWallClockMs,
  resolveWorkerSettlementMs,
  resolveWorkerWallClockMs,
} from '../src/server/execution.ts'
import type { SourceFileInput } from '../src/server/invariant-synthesizer.ts'
import {
  CHECKPOINT_CAP_SKILL_PREFIX,
  type ExecReconPlanner,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { redact } from '../src/server/redact.ts'
import {
  ensureRpcMountReadable,
  prepareVerifySdkMount,
  readVerifySdkFiles,
  WarmWorkerPool,
  type WorkerBackend,
  workerContainerCreateArgs,
  type WorkerSession,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type { Run } from '../src/server/store.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_TOKEN_NAME,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { type HttpExchange, hydrateExchange, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('multi-hop chain wall-clock budget and dispatch lane ordering (formerly v8-chain-continuation)', () => {
  /**
   * v8 Multi-Hop Chain Wall-Clock Budget, Dispatch Lane Ordering & Workspace Digest Tests.
   *
   * Proves (Docker-free, real SQLite WAL `Store`, real `Execution`, synthetic mock Responses LLM server):
   *  1. `resolveWorkerWallClockMs` scales multi-hop `chain` / continuation steps proportionally
   *     with `resolveWorkerSettlementMs` at `max(wall - 25s, wall * 0.82)`, while single-route
   *     sweeps stay at 120s.
   *  2. `planRoundRobinDispatch` ranks unstarted planner chains ahead of sealed depth-1 continuations
   *     and generic Wave-1 stubs.
   *  3. `buildWorkspaceSourceDigest` produces a bounded (`<= 8 KB`) multi-service route/guard/sink map.
   *
   * The v8 hop-continuation rotation (`enqueueHopContinuationOnRotation`) and the v8
   * `runSourceFirstCodeAudit` lane were deleted in Kill-v8 Stage 2.
   */

  const ORIGIN = 'https://app.example.invalid'

  // ============================================================================
  // 1. Multi-Hop `chain` Wall-Clock Budget & Settlement
  // ============================================================================

  test('resolveWorkerWallClockMs scales multi-hop chain steps (180s/270s/300s/240s) while keeping single-route sweeps at 120s', () => {
    const multiHopStep = {
      title: 'Cross-service token pivot',
      hypothesis: 'Pivot derived capability across services [chain_hops=h1->h2->h3]',
      category: 'broken-access-control',
      skills: ['multihop-chains', 'chain-primitives'],
      dependsOnStepIds: [],
    }
    const continuationStep = {
      title: 'Cross-service token pivot [continuation #1]',
      hypothesis: 'Resume the verified hop chain from the checkpoint and finish it in one verification script.',
      category: 'broken-access-control',
      skills: [`${CHAIN_CONTINUATION_SKILL_PREFIX}1`],
      dependsOnStepIds: ['parent-step-1'],
    }
    const singleRouteStep = {
      title: 'Single-route access sweep',
      hypothesis: 'Verify GET /api/v1/items/:id authorization matrix.',
      category: 'broken-access-control',
      skills: ['bola-bfla'],
      dependsOnStepIds: [],
    }

    assert.equal(isMultiHopChainStep(multiHopStep), true)
    assert.equal(isMultiHopChainStep(continuationStep), true)
    assert.equal(isChainContinuationStep(continuationStep), true)
    assert.equal(extractContinuationDepth(continuationStep), 1)
    assert.equal(isMultiHopChainStep(singleRouteStep), false)

    // Multi-hop chain scaling: clamp(180s, 210s, floor(runDurationMs * 0.30)), default 210s
    assert.equal(resolveWorkerWallClockMs(multiHopStep, 600_000), 180_000)   // 10m -> 180s
    assert.equal(resolveWorkerWallClockMs(multiHopStep, 660_000), 198_000)   // 11m -> 198s
    assert.equal(resolveWorkerWallClockMs(multiHopStep, 900_000), 210_000)   // 15m -> 210s cap
    assert.equal(resolveWorkerWallClockMs(multiHopStep, 1_800_000), 210_000) // 30m -> 210s cap
    assert.equal(resolveWorkerWallClockMs(multiHopStep, 300_000), 180_000)   // 5m  -> 180s floor
    assert.equal(resolveWorkerWallClockMs(multiHopStep, undefined), 210_000) // unset -> 210s default
    assert.equal(resolveWorkerWallClockMs(multiHopStep, 0), 210_000)
    assert.equal(resolveWorkerWallClockMs(continuationStep, 900_000), 210_000)

    // Single-route sweeps stay fast at 120s regardless of run duration
    assert.equal(resolveWorkerWallClockMs(singleRouteStep, 600_000), 120_000)
    assert.equal(resolveWorkerWallClockMs(singleRouteStep, 900_000), 120_000)
    assert.equal(resolveWorkerWallClockMs(singleRouteStep, 1_800_000), 120_000)
    assert.equal(resolveWorkerWallClockMs(singleRouteStep, undefined), 120_000)

    // Multi-hop settlement: max(wallMs - 25s, wallMs * 0.82)
    assert.equal(resolveWorkerSettlementMs(180_000, true), 155_000)
    assert.equal(resolveWorkerSettlementMs(210_000, true), 185_000)
    assert.equal(resolveWorkerSettlementMs(240_000, true), 215_000)
    assert.equal(resolveWorkerSettlementMs(100_000, true), 82_000)
    assert.equal(resolveWorkerSettlementMs(120_000, false), 105_000)

    // planAssignmentBudget wires multiHopChain proportionally while leaving legacy single-step at 120s
    const chainBudget15m = planAssignmentBudget({
      routes: ['/api/v1/tokens', '/api/v1/webhooks'],
      parentEvidenceIds: [],
      dependsOnStepIds: [],
      multiHopChain: true,
      runDurationMs: 900_000,
      baseMaxTurns: 25,
      baseWallClockMs: 160_000,
    })
    assert.equal(chainBudget15m.kind, 'chain')
    assert.equal(chainBudget15m.wallClockMs, 210_000)
    assert.equal(chainBudget15m.wallClockSettlementMs, 185_000)

    const singleBudget15m = planAssignmentBudget({
      routes: ['/api/v1/items/:id'],
      parentEvidenceIds: [],
      dependsOnStepIds: [],
      multiHopChain: false,
      runDurationMs: 900_000,
      baseMaxTurns: 25,
      baseWallClockMs: 160_000,
    })
    assert.equal(singleBudget15m.kind, 'single_step')
    assert.equal(singleBudget15m.wallClockMs, 120_000)
  })

  // ============================================================================
  // 2. Dispatch Lane Ordering
  // ============================================================================

  test('planRoundRobinDispatch fairly interleaves unstarted source/planner chains ahead of sealed depth-1 continuations and generic Wave-1 stubs', () => {
    const coldPlannerChain: DispatchLaneStep = {
      id: 'chain-cold-1',
      seq: 1,
      priority: 100,
      title: 'Fresh cold chain hypothesis',
      category: 'broken-access-control',
      hypothesis: 'Investigate cross-service chain [chain_hops=h1->h2->h3]',
      skills: ['multihop-chains', 'chain-primitives'],
      dependsOnFactIds: [],
      dependsOnStepIds: [],
      sourceOrigins: [ORIGIN],
      trialIndex: 0,
    }
    const wave1Stub: DispatchLaneStep = {
      id: 'chain-wave1-stub',
      seq: 2,
      priority: 96,
      title: 'Wave-1 chain · Cross-service boundary chain (edge/http)',
      category: 'broken-access-control',
      hypothesis: '[chain_hops=3] [lane=chain] [inv_hyp=inv-1] [cap=cap:hop_synth:edge] Multi-hop invariant chain',
      skills: ['multihop-chains', 'chain-primitives'],
      dependsOnFactIds: [],
      dependsOnStepIds: [],
      sourceOrigins: [ORIGIN],
      trialIndex: 0,
    }
    const contStep: DispatchLaneStep = {
      id: 'chain-cont-1',
      seq: 5,
      priority: 85,
      title: 'Verified Hop 1-2 continuation [continuation #1]',
      category: 'broken-access-control',
      hypothesis: 'Resume the verified hop chain from the checkpoint and finish it in one verification script.',
      skills: [
        'multihop-chains',
        'chain-primitives',
        `${CHAIN_CONTINUATION_SKILL_PREFIX}1`,
        `${CHECKPOINT_CAP_SKILL_PREFIX}cap:hop_cont_1:derived_signer`,
      ],
      dependsOnFactIds: ['f-cp'],
      dependsOnStepIds: ['chain-parent-1'],
      sourceOrigins: [ORIGIN],
      trialIndex: 0,
    }
    const routeSweep: DispatchLaneStep = {
      id: 'route-1',
      seq: 3,
      priority: 99,
      title: 'Single-route access sweep',
      category: 'broken-access-control',
      hypothesis: 'Probe GET /api/v1/items/1.',
      skills: ['bola-bfla'],
      dependsOnFactIds: [],
      dependsOnStepIds: [],
      sourceOrigins: [ORIGIN],
      trialIndex: 0,
    }

    const withPlanner = planRoundRobinDispatch([wave1Stub, coldPlannerChain, routeSweep, contStep], 3)
    assert.equal(withPlanner.ordered[0]?.id, 'chain-cold-1', 'unstarted planner multi-hop chain must rank first')
    assert.equal(withPlanner.ordered[1]?.id, 'chain-cont-1', 'depth-1 sealed continuation must outrank generic Wave-1 boundary stub')

    const vsWave1Only = planRoundRobinDispatch([wave1Stub, routeSweep, contStep], 2)
    assert.equal(vsWave1Only.ordered[0]?.id, 'chain-cont-1', 'depth-1 sealed continuation must beat generic Wave-1 stub in chain lane')
  })
})

describe('Phase A fast path and Wave-1 invariant chain promotion (formerly v8-phasea-fastpath)', () => {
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
})

describe('derived bearer/cookie injection, json null hydration, and seal diagnostics (formerly v8-q33-auth-and-json)', async () => {
  /**
   * v8 Queue #33 Regression Suite — Derived Bearer/Cookie Injection, `json: null` Hydration,
   * and Non-JSON `capability.seal` `jsonPath` Fallback / Scrubbed Diagnostics.
   *
   * Defensive QA: exercises real loopback HTTP server + `VerifyRpcServer` + TS SDK
   * to assert wire-level `Authorization: Bearer <rawToken>` and `Cookie:` headers across all
   * four call patterns, `hydrateExchange` handling of `json: null` and BOM bodies,
   * and non-JSON `capability.seal` diagnostics + retired-regex fail-closed without ever leaking raw secrets.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  const MINTED_SESSION_TOKEN = 'minted_sess_tok_q33_9a8b7c6d5e4f'
  const MINTED_HMAC_SECRET = 'hmac_key_q33_real_secret_123456'
  const MINTED_COOKIE_VAL = 'cookie_val_q33_1122334455667788'
  const MEMBER_B_BEARER = 'member_b_base_bearer_token_00001'
  const COOKIE_USER_SID = 'cookie_user_base_session_9988776655'
  const HEADER_USER_SECRET = 'header_user_tenant_secret_554433'
  const UNSEALED_PLAIN_SECRET = 'SUPER_UNSEALED_SECRET_VALUE_888777666'
  const UNSEALED_JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0X2FkbWluIn0.fakeSig9988776655'

  interface WireCapture {
    path: string
    authorization: string | undefined
    cookie: string | undefined
    xTenant: string | undefined
  }
  const wireCaptures: WireCapture[] = []

  function jsonRes(res: ServerResponse, status: number, value: unknown, extraHeaders?: Record<string, string>): void {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), ...(extraHeaders ?? {}) })
    res.end(body)
  }

  const fixture = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined
    const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined
    const xTenant = typeof req.headers['x-tenant'] === 'string' ? req.headers['x-tenant'] : undefined
    wireCaptures.push({ path: url.pathname, authorization: auth, cookie, xTenant })

    if (url.pathname === '/v1/mint-session' && req.method === 'POST') {
      return jsonRes(res, 200, {
        token: MINTED_SESSION_TOKEN,
        secret: MINTED_HMAC_SECRET,
        prefixed: `Bearer ${MINTED_SESSION_TOKEN}`,
        cookiePair: `sid=${MINTED_COOKIE_VAL}`,
        nullableToken: null,
        token_count: 5,
      }, { 'set-cookie': `sess_cookie=${MINTED_COOKIE_VAL}; Path=/; HttpOnly` })
    }

    if (url.pathname === '/v1/me') {
      if (auth === `Bearer ${MINTED_SESSION_TOKEN}`) {
        return jsonRes(res, 200, { ok: true, actor: 'minted', note: 'derived-value-intact', xTenant: xTenant ?? null })
      }
      return jsonRes(res, 401, { error: 'session required' })
    }

    if (url.pathname === '/v1/me-cookie') {
      if (cookie && (cookie.includes(`sess_cookie=${MINTED_COOKIE_VAL}`) || cookie.includes(`sid=${MINTED_COOKIE_VAL}`))) {
        return jsonRes(res, 200, { ok: true, actor: 'cookie-minted' })
      }
      return jsonRes(res, 401, { error: 'session required' })
    }

    if (url.pathname === '/v1/settle-sig-check') {
      const expected = createHmac('sha256', MINTED_HMAC_SECRET).update('POST /v1/settle').digest('hex')
      if (req.headers['x-sig'] === expected) return jsonRes(res, 200, { ok: true, sig: 'valid' })
      return jsonRes(res, 403, { error: 'bad signature' })
    }

    if (url.pathname === '/v1/cookie-user-ping') {
      if (cookie && cookie.includes(`session=${COOKIE_USER_SID}`)) return jsonRes(res, 200, { ok: true, actor: 'cookie_user' })
      return jsonRes(res, 401, { error: 'session required' })
    }

    if (url.pathname === '/v1/boundary-item') {
      if (auth === `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 200, { owner: 'member_b', item: 'item-q33', private: 'member-b-private-note-77' })
      return jsonRes(res, 403, { error: 'forbidden' })
    }

    if (url.pathname === '/v1/non-json-404') {
      const body = `Not found for resource: token=${UNSEALED_PLAIN_SECRET} Bearer ${UNSEALED_JWT} trailing text beyond sixty chars`
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'content-length': Buffer.byteLength(body) })
      return res.end(body)
    }

    if (url.pathname === '/v1/csv-export') {
      const body = 'id,token\nrow1,csv-tok-88776655\n'
      res.writeHead(200, { 'content-type': 'text/csv', 'content-length': Buffer.byteLength(body) })
      return res.end(body)
    }

    if (url.pathname === '/v1/bom-json') {
      const body = `\uFEFF${JSON.stringify({ status: 'ok', count: 3 })}`
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
      return res.end(body)
    }

    return jsonRes(res, 404, { error: 'not_found' })
  })

  const port = await new Promise<number>((resolvePort, reject) => {
    fixture.once('error', reject)
    fixture.listen(0, '127.0.0.1', () => {
      const addr = fixture.address()
      if (!addr || typeof addr === 'string') reject(new Error('no port'))
      else resolvePort(addr.port)
    })
  })
  const origin = `http://127.0.0.1:${port}`
  test.after(() => new Promise<void>(r => { fixture.closeAllConnections(); fixture.close(() => r()) }))

  function makeGrant(): Grant {
    const memberB: ResolvedPersona = {
      id: 'persona-member-b', handle: 'member_b', roleLabel: 'member (org_b)',
      originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: MEMBER_B_BEARER, canaryMarkers: [],
    }
    const cookieUser: ResolvedPersona = {
      id: 'persona-cookie-user', handle: 'cookie_user', roleLabel: 'member (org_c)',
      originAllowlist: [origin], authKind: 'cookie', headerName: null, secret: `session=${COOKIE_USER_SID}`, canaryMarkers: [],
    }
    const headerUser: ResolvedPersona = {
      id: 'persona-header-user', handle: 'header_user', roleLabel: 'member (org_h)',
      originAllowlist: [origin], authKind: 'header', headerName: 'X-Tenant', secret: HEADER_USER_SECRET, canaryMarkers: [],
    }
    return {
      origin, tier: 3, allowLocalLab: true, allowedPorts: [port], maxRpsPerOrigin: 200,
      personas: new Map([['member_b', memberB], ['cookie_user', cookieUser], ['header_user', headerUser]]),
      canRead: candidate => candidate === origin,
      isStateChangeApproved: () => true,
      audit: () => {},
    }
  }

  function bindEnv(server: VerifyRpcServer): () => void {
    const keys = [VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_NONCE_ENV] as const
    const prev = keys.map(k => process.env[k])
    process.env[VERIFY_RPC_SOCKET_ENV] = server.socketPath
    process.env[VERIFY_RPC_TOKEN_ENV] = join(server.hostDir, 'token')
    process.env[VERIFY_RPC_CONTEXT_ENV] = join(server.hostDir, 'context.json')
    process.env[VERIFY_NONCE_ENV] = server.nonce
    return () => keys.forEach((k, i) => { if (prev[i] === undefined) delete process.env[k]; else process.env[k] = prev[i] })
  }

  async function startRpc(t: test.TestContext): Promise<{ server: VerifyRpcServer; ctx: VerifyContext }> {
    const server = new VerifyRpcServer({
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: makeGrant(),
      runId: `run-q33-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-q33',
      targetOrigins: [origin],
    })
    await server.start()
    t.after(() => server.close())
    const restore = bindEnv(server)
    t.after(restore)
    return { server, ctx: new VerifyContext() }
  }

  // ============================================================================
  // 1. Derived Session Token / Bearer / Cookie Injection (All 4 Patterns End-to-End)
  // ============================================================================

  test('derived session token injects Authorization: Bearer <rawToken> on wire across all 4 call patterns + cookie/override edge cases', async (t) => {
    wireCaptures.length = 0
    const { ctx } = await startRpc(t)

    const mint = await ctx.http_send('/v1/mint-session', { method: 'POST', as: 'member_b', role: 'probe' })
    assert.equal(mint.status, 200)
    // Worker MUST receive valid parseable JSON with secrets redacted (never broken JSON or raw secret leakage!)
    const mintJson = mint.json as Record<string, unknown>
    assert.ok(mintJson && typeof mintJson === 'object', `mint.json must parse cleanly, got body=${mint.body}`)
    assert.equal(mintJson.token, '[redacted]')
    assert.equal(mintJson.secret, '[redacted]')
    assert.equal(mintJson.nullableToken, null)
    assert.equal(mintJson.token_count, 5)
    assert.equal(mint.body.includes(MINTED_SESSION_TOKEN), false, 'raw session token must never leak in worker response body')
    assert.equal(mint.body.includes(MINTED_HMAC_SECRET), false, 'raw hmac secret must never leak in worker response body')
    assert.equal(mint.headers['set-cookie'], '[redacted]', 'Set-Cookie header must stay redacted for worker')

    // Seal across slot & kind combinations (omitted/generic_secret, api_token, bearer_token, session_token, header_secret without headerName, already-Bearer-prefixed)
    const capDefault = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'tok', jsonPath: 'token' })
    assert.equal(capDefault.scrubbedPreview.includes(MINTED_HMAC_SECRET), false, 'seal scrubbedPreview must never leak other unsealed secrets')
    assert.equal(capDefault.scrubbedPreview.includes(MINTED_SESSION_TOKEN), false, 'seal scrubbedPreview must never leak sealed secret')
    const capHmac = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'hmac_key', jsonPath: 'secret', kind: 'hmac_key' })
    const hmacSig = await ctx.hmac_sign({ secretHandle: capHmac.handle, payload: 'POST /v1/settle', alg: 'sha256', encoding: 'hex' })
    // Current custody contract: a signature derived from a sealed key comes back as an opaque `cap:` handle
    // (raw derived secret never reaches the worker); the host interpolates the real HMAC on the wire.
    const realSig = createHmac('sha256', MINTED_HMAC_SECRET).update('POST /v1/settle').digest('hex')
    assert.ok(hmacSig.handle.startsWith('cap:hop_h1:hmac_'), `hmac_sign must return a derived cap handle, got ${hmacSig.handle}`)
    assert.equal(JSON.stringify(hmacSig).includes(realSig), false, 'raw derived signature must never reach the worker')
    assert.equal(JSON.stringify(hmacSig).includes(MINTED_HMAC_SECRET), false, 'raw hmac secret must never reach the worker')
    const sigCheck = await ctx.http_send('/v1/settle-sig-check', { headers: { 'x-sig': hmacSig.handle } })
    assert.equal(sigCheck.status, 200, 'hmac_sign must sign with REAL unredacted secret, not [redacted]')
    const capApi = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'token', jsonPath: '$.token', kind: 'api_token' })
    const capBearer = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'session', jsonPath: '$.token', kind: 'bearer_token' })
    const capSessAlias = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'session_token', jsonPath: '$.token', kind: 'session_token' as never })
    const capHeaderNoName = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'hdr_noname', jsonPath: '$.token', kind: 'header_secret' })
    const capPrefixed = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'prefixed_tok', jsonPath: '$.prefixed' })
    const capSetCookie = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'ck_hdr', cookie: 'sess_cookie' })
    // Injection target is inferred from explicit target / sealed kind metadata (verify-rpc inferCapabilityTarget), not
    // value shape: a cookie-shaped `name=value` pair is sealed with kind 'cookie' to inject as Cookie.
    const capCookiePair = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'ck_pair', jsonPath: '$.cookiePair', kind: 'cookie' })

    const assertWireBearer = async (label: string, fn: () => Promise<HttpExchange>, expectTenant?: string) => {
      const before = wireCaptures.length
      const res = await fn()
      assert.equal(res.status, 200, `${label}: expected 200, got ${res.status} body=${res.body}`)
      assert.equal((res.json as { actor: string; note: string }).actor, 'minted', label)
      // Ensure ephemeralPersona no longer scrubs the English word "derived" out of responses
      assert.equal((res.json as { note: string }).note, 'derived-value-intact', `${label}: must not scrub literal word "derived"`)
      const cap = wireCaptures[before]
      assert.ok(cap && cap.path === '/v1/me', `${label}: missing wire capture`)
      assert.equal(cap.authorization, `Bearer ${MINTED_SESSION_TOKEN}`, `${label}: wire Authorization mismatch`)
      if (expectTenant) assert.equal(cap.xTenant, expectTenant, `${label}: expected base persona X-Tenant`)
      return { res, cap }
    }

    // Pattern (a): `{ capability: capHandle }` (no target, no as) across slots/kinds + passing full sealed object
    for (const [label, handle] of [
      ['a-default-generic', capDefault.handle],
      ['a-api-token', capApi.handle],
      ['a-bearer-token', capBearer.handle],
      ['a-session-token-alias', capSessAlias.handle],
      ['a-header-secret-without-name', capHeaderNoName.handle],
      ['a-prefixed-no-double-bearer', capPrefixed.handle],
    ] as const) {
      await assertWireBearer(label, () => ctx.http_send('/v1/me', { capability: handle }))
    }
    await assertWireBearer('a-sealed-object', () => ctx.http('/v1/me', { capability: capDefault as unknown as string }))

    // Pattern (a) cookie variants: Set-Cookie sealed via `cookie:` and cookie-shaped `name=val`
    for (const [label, handle, expectedCookie] of [
      ['a-cookie-from-set-cookie', capSetCookie.handle, `sess_cookie=${MINTED_COOKIE_VAL}`],
      ['a-cookie-pair-shape', capCookiePair.handle, `sid=${MINTED_COOKIE_VAL}`],
    ] as const) {
      const before = wireCaptures.length
      const res = await ctx.http_send('/v1/me-cookie', { capability: handle })
      assert.equal(res.status, 200, `${label}: got ${res.status} ${res.body}`)
      assert.equal(wireCaptures[before]?.cookie, expectedCookie, label)
    }

    // Pattern (b): `{ capability: { handle, target: 'bearer' } }` without `as`, with bearer `as: 'member_b'`,
    // with cookie `as: 'cookie_user'` (after cookie_user has already been registered in broker session-sharing table),
    // and with header `as: 'header_user'`
    await assertWireBearer('b-explicit-bearer', () => ctx.http_send('/v1/me', { capability: { handle: capDefault.handle, target: 'bearer' } }))
    await assertWireBearer('b-override-member-b-bearer', () => ctx.http_send('/v1/me', { capability: { handle: capDefault.handle, target: 'bearer' }, as: 'member_b' }))
    await assertWireBearer('b-override-prefixed-no-double', () => ctx.http_send('/v1/me', { capability: { handle: capPrefixed.handle, target: 'bearer' }, as: 'member_b' }))

    const cookiePing = await ctx.http_send('/v1/cookie-user-ping', { as: 'cookie_user' })
    assert.equal(cookiePing.status, 200)
    const { cap: cookieUserOverride } = await assertWireBearer('b-override-cookie-user-no-collision', () =>
      ctx.http_send('/v1/me', { capability: { handle: capDefault.handle, target: 'bearer' }, as: 'cookie_user' }))
    assert.equal(cookieUserOverride.cookie, undefined, 'derived bearer must not carry base persona session cookie')

    // R3-H-4(a) (verify-rpc step 5): a capability-supplied credential drops EVERY base-persona credential header,
    // including custom header-auth secrets such as header_user's X-Tenant, so the base persona never rides along.
    const { cap: headerUserOverride } = await assertWireBearer('b-drop-header-user-credential', () =>
      ctx.http_send('/v1/me', { capability: { handle: capDefault.handle, target: 'bearer' }, as: 'header_user' }))
    assert.equal(headerUserOverride.xTenant, undefined, 'derived bearer must not carry base persona header credential')

    // Pattern (c): inline `headers` with Authorization (mixed/lower case, bare, double-Bearer) & Cookie
    await assertWireBearer('c-Authorization-Bearer', () => ctx.http_send('/v1/me', { headers: { Authorization: `Bearer ${capDefault.handle}` } }))
    await assertWireBearer('c-lowercase-authorization', () => ctx.http_send('/v1/me', { headers: { authorization: `Bearer ${capDefault.handle}` } }))
    await assertWireBearer('c-double-Bearer-collapsed', () => ctx.http_send('/v1/me', { headers: { authorization: `Bearer Bearer ${capDefault.handle}` } }))
    await assertWireBearer('c-bare-handle-Authorization', () => ctx.http_send('/v1/me', { headers: { Authorization: capDefault.handle } }))
    await assertWireBearer('c-inline-prefixed-no-double', () => ctx.http_send('/v1/me', { headers: { Authorization: `Bearer ${capPrefixed.handle}` } }))

    for (const [label, hdrs] of [
      ['c-Cookie-inline', { Cookie: `sess_cookie=${capSetCookie.handle}` }],
      ['c-lowercase-cookie-inline', { cookie: `sess_cookie=${capSetCookie.handle}` }],
    ] as const) {
      const before = wireCaptures.length
      const res = await ctx.http_send('/v1/me-cookie', { headers: hdrs })
      assert.equal(res.status, 200, `${label}: ${res.body}`)
      assert.equal(wireCaptures[before]?.cookie, `sess_cookie=${MINTED_COOKIE_VAL}`, label)
    }

    // Security control: raw non-capability Authorization header is STILL rejected by the broker
    await assert.rejects(
      () => ctx.http_send('/v1/me', { headers: { Authorization: 'Bearer unauthorized-raw-token' } }),
      /cannot be set directly/i,
    )
  })

  // ============================================================================
  // 2. `hydrateExchange` `json: null` Bug
  // ============================================================================

  test('TS hydrateExchange parses valid JSON body even when raw.json is null (+ BOM & prove_* sub-exchanges)', async (t) => {
    const { ctx } = await startRpc(t)

    // Direct TS unit check: raw.json === null must fall through to parseJsonSafe(body)
    const withNullJson = hydrateExchange({
      exchangeId: 'gx-null-1', status: 200, method: 'GET', pathAndQuery: '/v1/me',
      mediaType: 'application/json', headers: { 'content-type': 'application/json' },
      body: '{"ok":true,"count":42}', text: '', json: null, data: null,
      bodyPreview: '{"ok":true,"count":42}', bodyBytes: 22, bodySha256: 'abc', durationMs: 1, personaHandle: null,
    })
    assert.deepEqual(withNullJson.json, { ok: true, count: 42 })
    assert.deepEqual(withNullJson.data, { ok: true, count: 42 })
    assert.equal(withNullJson.text, '{"ok":true,"count":42}')

    // Direct TS unit check: non-null raw.json is preserved
    const withPreParsed = hydrateExchange({
      exchangeId: 'gx-pre-1', status: 200, method: 'GET', pathAndQuery: '/v1/me',
      mediaType: 'application/json', headers: {}, body: '{"other":1}', text: '',
      json: { pre: true }, data: null, bodyPreview: '', bodyBytes: 11, bodySha256: 'abc', durationMs: 1, personaHandle: null,
    })
    assert.deepEqual(withPreParsed.json, { pre: true })
    assert.deepEqual(withPreParsed.data, { pre: true })

    // UTF-8 BOM JSON body parses cleanly via ctx.http_send
    const bom = await ctx.http_send('/v1/bom-json')
    assert.equal(bom.status, 200)
    assert.deepEqual(bom.json, { status: 'ok', count: 3 })
    assert.deepEqual(bom.data, { status: 'ok', count: 3 })

    // prove_access_boundary sub-exchanges hydrate .json and .data in TS SDK too
    const boundary = await ctx.prove_access_boundary({ controlPersona: 'header_user', probePersona: 'member_b', route: '/v1/boundary-item' })
    assert.equal(boundary.probe.status, 200)
    assert.deepEqual(boundary.probe.json, { owner: 'member_b', item: 'item-q33', private: 'member-b-private-note-77' })
    assert.deepEqual(boundary.probe.data, { owner: 'member_b', item: 'item-q33', private: 'member-b-private-note-77' })
    assert.deepEqual(boundary.control.json, { error: 'forbidden' })

    // Direct redact() JSON syntax preservation + plain-text backward compatibility
    const redactedJson = redact(JSON.stringify({ token: 'real_secret_xyz', secret: 'hmac_key_123', access_token: 'abc999', nullable_token: null, token_count: 5, nested: { token: { type: 'string' } } }))
    const parsedRedacted = JSON.parse(redactedJson) as Record<string, unknown>
    assert.equal(parsedRedacted.token, '[redacted]')
    assert.equal(parsedRedacted.secret, '[redacted]')
    assert.equal(parsedRedacted.access_token, '[redacted]')
    assert.equal(parsedRedacted.nullable_token, null)
    assert.equal(parsedRedacted.token_count, 5)
    assert.deepEqual(parsedRedacted.nested, { token: { type: 'string' } })
    assert.equal(redact('api_key = "super-secret-value"'), '[redacted]')
  })

  // ============================================================================
  // 3. Non-JSON `capability.seal` `jsonPath` Fallback & Actionable Scrubbed Diagnostics
  // ============================================================================

  test('capability.seal fails closed on the retired regex selector and throws scrubbed status/content-type diagnostics on non-JSON jsonPath', async (t) => {
    const { server, ctx } = await startRpc(t)
    const msgOf = (err: unknown) => (err instanceof Error ? err.message : String(err))

    const csvEx = await ctx.http_send('/v1/csv-export')
    assert.equal(csvEx.status, 200)

    // R2-C-3: the regex selector is retired and fails closed — no silent regex fallback, even when paired with
    // jsonPath on a non-JSON body. Nothing is sealed.
    for (const [i, sel] of [{ jsonPath: '$.token', regex: 'row1,([a-z0-9-]+)' }, { regex: 'row1,([a-z0-9-]+)' }].entries()) {
      await assert.rejects(
        () => ctx.seal_capability({ exchange: csvEx, hopReceiptId: 'h2', slot: `csv_tok_${i}`, ...sel } as never),
        (err: unknown) => {
          assert.ok(msgOf(err).includes('regex selector is retired'), msgOf(err))
          return true
        },
      )
      assert.equal(server.capabilityVault.getMeta(`cap:hop_h2:csv_tok_${i}`), null, 'retired regex selector must not seal anything')
    }

    // jsonPath only on 200 text/csv -> actionable error naming HTTP 200 + text/csv + structured selector hint
    await assert.rejects(
      () => ctx.seal_capability({ exchange: csvEx, hopReceiptId: 'h2', slot: 'csv_fail', jsonPath: '$.token' }),
      (err: unknown) => {
        const msg = msgOf(err)
        assert.ok(msg.includes('non-JSON response'), msg)
        assert.ok(msg.includes('HTTP 200'), msg)
        assert.ok(msg.includes('text/csv'), msg)
        assert.ok(msg.includes('header/setCookie'), msg)
        assert.equal(msg.includes('csv-tok-88776655'), false, 'must never leak unsealed CSV value')
        return true
      },
    )

    // jsonPath only on 404 text/plain containing unsealed secret & JWT -> names HTTP 404, NEVER raw secrets, no unbounded preview
    const notFoundEx = await ctx.http_send('/v1/non-json-404')
    assert.equal(notFoundEx.status, 404)
    await assert.rejects(
      () => ctx.seal_capability({ exchange: notFoundEx, hopReceiptId: 'h2', slot: 'nf_fail', jsonPath: '$.token' }),
      (err: unknown) => {
        const msg = msgOf(err)
        assert.ok(msg.includes('HTTP 404'), msg)
        assert.equal(msg.includes(UNSEALED_PLAIN_SECRET), false, 'must never leak unsealed raw secret in diagnostic')
        assert.equal(msg.includes(UNSEALED_JWT), false, 'must never leak unsealed raw JWT in diagnostic')
        const previewMatch = /preview: "([^"]*)"/.exec(msg)
        if (previewMatch) assert.ok(previewMatch[1]!.length <= 60, `preview exceeded 60 chars: ${previewMatch[1]!.length}`)
        return true
      },
    )
  })

  // ============================================================================
  // 4. LOC Ceilings & Zero Benchmark Contamination
  // ============================================================================

  test('LOC ceilings and zero v8 benchmark contamination hold', () => {
    const loc = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8').trimEnd().split('\n').length
    assert.ok(loc('src/server/verify/rpc/verify-rpc.ts') <= 2300, `verify-rpc.ts LOC=${loc('src/server/verify/rpc/verify-rpc.ts')} > 2300`)
    assert.ok(loc('worker/kovo_verify/kovo_verify.ts') <= 900, `kovo_verify.ts LOC=${loc('worker/kovo_verify/kovo_verify.ts')} > 900`)
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

describe('non-root Docker worker SDK and RPC mount permissions under umask 0077 (formerly v8-docker-perms)', () => {
  const createServer = createNetServer // import alias: createServer from 'node:net' (name collides with a sibling block)
  // Regression tests for non-root Docker worker (UID 10001) permissions under host umask 0077.
  // Covers:
  //   1. kovo_verify SDK staging (`prepareVerifySdkMount` / `readVerifySdkFiles`) on 0700/0600 host paths
  //   2. `/kovo-rpc` bind-mount permission hardening (`ensureRpcMountReadable` / `workerContainerCreateArgs`)
  //   3. Direct `WarmWorkerPool` staging of 0700/0600 `reposDir`
  //   4. `worker/Dockerfile` chmod + non-root UID 10001 build-time readability/boot invariants

  function withUmask077<T>(fn: () => T): T {
    const prev = process.umask(0o077)
    try {
      return fn()
    } finally {
      process.umask(prev)
    }
  }

  async function withUmask077Async<T>(fn: () => Promise<T>): Promise<T> {
    const prev = process.umask(0o077)
    try {
      return await fn()
    } finally {
      process.umask(prev)
    }
  }

  test('prepareVerifySdkMount stages 0o700/0o600 mock SDK into 0o755/0o644 container-readable copy under umask 0077', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-sdk-perms-'))
    try {
      withUmask077(() => {
        const mockSdkDir = join(scratch, 'kovo_verify')
        mkdirSync(mockSdkDir, { mode: 0o700 })
        chmodSync(mockSdkDir, 0o700)
        const mockSdkFile = join(mockSdkDir, 'kovo_verify.ts')
        const sdkBody = 'export const KOVO_VERIFY_TEST_SDK = "ok"\n'
        writeFileSync(mockSdkFile, sdkBody, { mode: 0o600 })
        chmodSync(mockSdkFile, 0o600)

        assert.equal(statSync(mockSdkDir).mode & 0o777, 0o700, 'precondition: host SDK dir is 0o700')
        assert.equal(statSync(mockSdkFile).mode & 0o777, 0o600, 'precondition: host SDK file is 0o600')

        const prepared = prepareVerifySdkMount(mockSdkDir)
        try {
          assert.equal(prepared.staged, true, '0o700/0o600 SDK dir must be staged for UID 10001 readability')
          assert.notEqual(prepared.mountDir, realpathSync(mockSdkDir))

          const stagedDirMode = statSync(prepared.mountDir).mode & 0o777
          const stagedFile = join(prepared.mountDir, 'kovo_verify.ts')
          const stagedFileMode = statSync(stagedFile).mode & 0o777
          assert.equal(stagedDirMode, 0o755, 'staged SDK dir must be 0o755')
          assert.equal(stagedDirMode & 0o005, 0o005, 'staged SDK dir must grant o+rx for container UID 10001')
          assert.equal(stagedFileMode, 0o644, 'staged kovo_verify.ts must be 0o644')
          assert.equal(stagedFileMode & 0o004, 0o004, 'staged kovo_verify.ts must grant o+r for container UID 10001')
          assert.equal(readFileSync(stagedFile, 'utf8'), sdkBody)

          // Original host files must remain untouched.
          assert.equal(statSync(mockSdkDir).mode & 0o777, 0o700)
          assert.equal(statSync(mockSdkFile).mode & 0o777, 0o600)

          // readVerifySdkFiles reads cleanly from both explicit 0700/0600 path and KOVO_VERIFY_SDK_DIR env.
          const loadedDirect = readVerifySdkFiles(mockSdkDir)
          assert.deepEqual(loadedDirect, [{ name: 'kovo_verify.ts', content: sdkBody }])

          const prevEnv = process.env.KOVO_VERIFY_SDK_DIR
          process.env.KOVO_VERIFY_SDK_DIR = mockSdkDir
          try {
            const loadedEnv = readVerifySdkFiles()
            assert.deepEqual(loadedEnv, [{ name: 'kovo_verify.ts', content: sdkBody }])
          } finally {
            if (prevEnv === undefined) delete process.env.KOVO_VERIFY_SDK_DIR
            else process.env.KOVO_VERIFY_SDK_DIR = prevEnv
          }
        } finally {
          const stagedDir = prepared.mountDir
          prepared.cleanup()
          prepared.cleanup() // idempotent
          assert.equal(existsSync(stagedDir), false, 'cleanup must remove staged SDK directory')
        }

        // Already world-readable 0o755/0o644 SDK directory binds directly without copying.
        chmodSync(mockSdkDir, 0o755)
        chmodSync(mockSdkFile, 0o644)
        const direct = prepareVerifySdkMount(mockSdkDir)
        assert.equal(direct.staged, false, '0o755/0o644 SDK dir should not be unnecessarily copied')
        assert.equal(direct.mountDir, realpathSync(mockSdkDir))
        direct.cleanup()
        assert.equal(existsSync(mockSdkFile), true, 'direct cleanup must never delete caller SDK dir')
      })
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('ensureRpcMountReadable & workerContainerCreateArgs make 0o700/0o600 rpcMountDir accessible to container UID 10001', async () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-rpc-perms-'))
    const server = createServer()
    try {
      await withUmask077Async(async () => {
        const rpcDir = join(scratch, 'rpc-restricted')
        mkdirSync(rpcDir, { mode: 0o700 })
        chmodSync(rpcDir, 0o700)
        const tokenPath = join(rpcDir, VERIFY_RPC_TOKEN_NAME)
        const contextPath = join(rpcDir, VERIFY_RPC_CONTEXT_NAME)
        const socketPath = join(rpcDir, VERIFY_RPC_SOCKET_NAME)
        writeFileSync(tokenPath, 'test-token\n', { mode: 0o600 })
        chmodSync(tokenPath, 0o600)
        writeFileSync(contextPath, '{"nonce":"abc"}\n', { mode: 0o600 })
        chmodSync(contextPath, 0o600)
        await new Promise<void>((resolve, reject) => {
          server.once('error', reject)
          server.listen(socketPath, () => {
            server.off('error', reject)
            resolve()
          })
        })
        chmodSync(socketPath, 0o600)

        assert.equal(statSync(rpcDir).mode & 0o777, 0o700)
        assert.equal(statSync(tokenPath).mode & 0o777, 0o600)
        assert.equal(statSync(contextPath).mode & 0o777, 0o600)
        assert.equal(lstatSync(socketPath).mode & 0o777, 0o600)

        const resolved = ensureRpcMountReadable(rpcDir)
        assert.equal(resolved, realpathSync(rpcDir))
        assert.equal(statSync(rpcDir).mode & 0o777, 0o750, 'RPC dir must be group-scoped 0o750 (no world bits)')
        assert.equal(statSync(rpcDir).mode & 0o007, 0, 'RPC dir must have zero world permission bits')
        assert.equal(statSync(tokenPath).mode & 0o777, 0o640, 'RPC token must be group-scoped 0o640 (no world bits)')
        assert.equal(statSync(tokenPath).mode & 0o007, 0, 'RPC token must have zero world permission bits')
        assert.equal(statSync(contextPath).mode & 0o777, 0o640, 'RPC context.json must be group-scoped 0o640 (no world bits)')
        assert.equal(statSync(contextPath).mode & 0o007, 0, 'RPC context.json must have zero world permission bits')
        assert.equal(lstatSync(socketPath).mode & 0o777, 0o660, 'RPC Unix socket must be group-scoped 0o660 (no world bits)')
        assert.equal(lstatSync(socketPath).mode & 0o007, 0, 'RPC Unix socket must have zero world permission bits')

        // Re-restrict and confirm workerContainerCreateArgs enforces the same guarantee + --group-add automatically.
        chmodSync(rpcDir, 0o700)
        chmodSync(tokenPath, 0o600)
        chmodSync(contextPath, 0o600)
        chmodSync(socketPath, 0o600)

        const args = workerContainerCreateArgs({
          image: 'kovo-worker:v4',
          name: 'kovo-00000000-0000-0000-0000-000000000001',
          assignmentId: 'asgn-rpc-perms',
          runLabel: 'run-rpc-perms',
          options: { rpcMountDir: rpcDir },
        })
        assert.ok(args.includes(`type=bind,source=${realpathSync(rpcDir)},target=/kovo-rpc,readonly`))
        const hostGid = typeof process.getgid === 'function' ? process.getgid() : 0
        if (hostGid > 0) {
          const groupAddIdx = args.indexOf('--group-add')
          assert.ok(groupAddIdx >= 0 && args[groupAddIdx + 1] === String(hostGid), 'must pass --group-add <hostGid> for group-scoped RPC access')
        }
        assert.equal(statSync(rpcDir).mode & 0o777, 0o750)
        assert.equal(statSync(tokenPath).mode & 0o777, 0o640)
        assert.equal(statSync(contextPath).mode & 0o777, 0o640)
        assert.equal(lstatSync(socketPath).mode & 0o777, 0o660)
      })
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()))
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('WarmWorkerPool stages 0o700/0o600 reposDir into 0o755/0o644 readable mount and cleans up on close()', async () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-warm-perms-'))
    try {
      await withUmask077Async(async () => {
        const reposDir = join(scratch, 'restricted-repo')
        mkdirSync(reposDir, { mode: 0o700 })
        chmodSync(reposDir, 0o700)
        const file = join(reposDir, 'index.ts')
        writeFileSync(file, 'export const ok = 1\n', { mode: 0o600 })
        chmodSync(file, 0o600)

        let observedMountDir = ''
        const runner = async (args: string[]) => {
          if (args[0] === 'container' && args[1] === 'create') {
            const mountArg = args.find(arg => arg.includes('target=/repos,readonly')) ?? ''
            observedMountDir = /^type=bind,source=([^,]+),target=\/repos,readonly$/.exec(mountArg)?.[1] ?? ''
            return 'created'
          }
          return ''
        }

        const pool = new WarmWorkerPool({
          cell: 'cell-perms-test',
          image: 'kovo-worker:v4',
          dockerRunner: runner,
          runLabel: 'run-perms-test',
          options: { reposDir },
          capacity: 1,
        })

        let taken: string | null = null
        try {
          const warmed = await pool.warm()
          assert.ok(warmed, 'warm pool must prewarm container')
          assert.ok(observedMountDir, 'container create must bind-mount /repos')
          assert.notEqual(observedMountDir, realpathSync(reposDir), '0o700 reposDir must be staged')
          assert.equal(statSync(observedMountDir).mode & 0o777, 0o755)
          assert.equal(statSync(join(observedMountDir, 'index.ts')).mode & 0o777, 0o644)

          // Caller passing original reposDir still matches the warm pool signature.
          taken = await pool.take(AbortSignal.timeout(5_000), { reposDir })
          assert.equal(taken, warmed, 'warm pool take() must match caller reposDir signature')
        } finally {
          await pool.close()
        }
        // Move Q1: close() defers staged /repos deletion while an active taken container is still
        // outstanding, and cleans it up as soon as the last outstanding container is released.
        assert.equal(existsSync(observedMountDir), true, 'WarmWorkerPool.close() must defer staged /repos cleanup while a container is still checked out')
        if (taken) await pool.release(taken)
        assert.equal(existsSync(observedMountDir), false, 'WarmWorkerPool must clean up staged /repos dir once outstanding containers are released')
      })
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('worker/Dockerfile grants world-readable permissions across /opt/kovo-worker and /opt/kovo-rules and runs UID 10001 boot check', () => {
    const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
    const dockerfile = readFileSync(join(repoRoot, 'worker', 'Dockerfile'), 'utf8')

    assert.match(
      dockerfile,
      /chmod 0644 \/opt\/kovo-worker\/package\.json \/opt\/kovo-worker\/package-lock\.json/,
      'Dockerfile must chmod 0644 package.json & package-lock.json after COPY (immune to host umask 0077)',
    )
    assert.match(
      dockerfile,
      /chmod -R a\+rX \/opt\/kovo-worker(?:\s|$)/,
      'Dockerfile must chmod -R a+rX /opt/kovo-worker',
    )
    assert.match(
      dockerfile,
      /chmod -R a\+rX \/opt\/kovo-worker \/opt\/kovo-rules/,
      'Dockerfile must apply chmod -R a+rX across /opt/kovo-worker and /opt/kovo-rules after final COPY',
    )
    assert.match(
      dockerfile,
      /USER 10001:10001[\s\S]*find \/opt\/kovo-worker \/opt\/kovo-rules ! -readable[\s\S]*bridge\.ts --session/,
      'Dockerfile must verify non-root UID 10001 readability and bridge.ts boot at build time',
    )
  })
})
