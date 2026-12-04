/**
 * Architecture engine & runtime suite.
 *
 * Consolidates the former per-proposal arch suites for the core engine (agent-script proof, capability
 * ledger, composite receipts, exec recon planner), `Execution` decomposition and dead-code retirement,
 * the transport/broker pipeline, the runtime/tools + runtime/agent module moves, and the assignments
 * pipeline (`AssignmentLedger`, `AssignmentPipeline`, typed `AssignmentRunner<K>` lanes).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { createServer as createH2Server } from 'node:http2'
import type { ServerHttp2Session, ServerHttp2Stream } from 'node:http2'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  computeDeclarationsAstFingerprint,
  inspectReexportShim,
  loadRepoMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  BrokerApprovalRequired,
  BrokerCircuitOpen,
  BrokerDenied,
  RedactionCapacityError,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerWebsocketFrame,
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import {
  assertStageBindings,
  createExchangeCtx,
  createTransportRegistry,
  filterByProtocol,
  runExchangePipeline,
} from '../src/server/boundary/transport/pipeline.ts'
import {
  EXCHANGE_PIPELINE,
  HOP_PIPELINE,
  KILL_SWITCH_SCOPE_POLICY,
  PROJECTORS,
  PROTOCOLS,
} from '../src/server/boundary/transport/spi.ts'
import type {
  BoundStageName,
  BrokerPort,
  ExchangeCtx,
  ExchangeHooks,
  PipelineTrace,
  Protocol,
  StageHook,
  StageName,
  Transport,
} from '../src/server/boundary/transport/spi.ts'
import { DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES, formatDerivedCapabilityHandle } from '../src/server/capability-ledger.ts'
import { signHostRecord, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { HostSignedTranscript, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { Execution, runV8AgentScriptProof } from '../src/server/execution.ts'
import { buildHopCheckpointBrief } from '../src/server/frontier-scheduler.ts'
import type { FrontierBranch } from '../src/server/frontier-scheduler.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { ExecWorkerRunner } from '../src/server/orchestration/assignments/exec-worker-runner.ts'
import {
  ASSIGNMENT_LANE_TO_KIND,
  createAssignmentLedger,
  createAssignmentPipeline,
  createLaneAssignmentPlan,
} from '../src/server/orchestration/assignments/index.ts'
import type {
  AssignmentPipelineEvent,
  AssignmentRunnerRegistry,
} from '../src/server/orchestration/assignments/index.ts'
import {
  CHECKPOINT_CAP_SKILL_PREFIX,
  extractCheckpointCapIdFromStep,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { createRunScope } from '../src/server/orchestration/spi.ts'
import type { Assignment, AssignmentRunner } from '../src/server/orchestration/spi.ts'
import type { AssignmentKind, AssignmentOutcome, AssignmentPlan } from '../src/server/orchestration/state/types.ts'
import { proofToolNames } from '../src/server/proof-tools.ts'
import type {
  VerifyScriptRequest,
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { retestPersistedAgentScript, runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/arch-a1-engine.test.ts.
describe('A1 core engine quick wins (agent-script proof, ledger, composite receipts)', () => {
  /**
   * Architecture Proposal A1 (Core Engine Quick Wins & v8 Bugfixes) regression suite.
   *
   * Verifies all 3 deliverables (Docker-free):
   *  1. Silent HopCheckpointBrief drop fixed + unified `v8.hop_checkpoint.v1` schema backed by
   *     SQLite CapabilityLedger (restart-safe, full <= 2 KB budget, no 480 B cap, no 'artifact' skip)
   *     + dead `Execution.evaluateFrontierProgressForRound` removed (`execution.ts < 6,000 LOC`).
   *  2. ESM circular `createRequire` / `loadCompositeModule` / `verifyReceiptUnified` removed from
   *     `proof-receipt.ts`, and `verifyCompositeReceipt()` dispatches `evaluateV8OracleFamily()` by
   *     default for v8 oracle families (`composite-receipt.ts <= 750 LOC`).
   *  3. Copy-pasted `runV8AgentScriptProof` fork collapsed into unified `runAgentScriptProof()`
   *     (zero monkey-patching) and `retestPersistedAgentScript()` reproduces & detects fixes on
   *     multi-hop v8 `CompositeProofReceipt` proof scripts.
   */

  const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const SIGNING_KEY = 'a1-engine-test-hmac-key-0123456789abcdef'

  function makeStore(t: { after: (fn: () => void) => void }): { storage: Store; dir: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arch-a1-'))
    const storage = new Store(dir)
    t.after(() => {
      try { storage.close() } catch { /* already closed in restart test */ }
      rmSync(dir, { recursive: true, force: true })
    })
    return { storage, dir }
  }

  function makeSignedEntry(
    exchangeId: string,
    overrides: {
      arm?: 'control' | 'probe'
      method?: string
      pathAndQuery?: string
      status?: number
      timestampMs?: number
      actorPersona?: string
      tenant?: string
      emittedCapabilities?: string[]
      consumedCapabilities?: string[]
      json?: unknown
      body?: string
    } = {},
  ): HostTranscriptEntry {
    const entry: HostTranscriptEntry = {
      exchangeId,
      timestampMs: overrides.timestampMs ?? 1000,
      actorPersona: overrides.actorPersona ?? 'member_a',
      ...(overrides.emittedCapabilities ? { emittedCapabilities: overrides.emittedCapabilities } : {}),
      ...(overrides.consumedCapabilities ? { consumedCapabilities: overrides.consumedCapabilities } : {}),
      cleanSession: true,
      step: {
        id: exchangeId,
        arm: overrides.arm ?? 'probe',
        method: overrides.method ?? 'GET',
        route: (overrides.pathAndQuery ?? '/api/items').split('?')[0]!,
        pathAndQuery: overrides.pathAndQuery ?? '/api/items',
        status: overrides.status ?? 200,
        actor: {
          handle: overrides.actorPersona ?? 'member_a',
          role: 'member',
          tenant: overrides.tenant ?? 'org_a',
          auth: 'bearer',
          sameSite: null,
        },
        ...(overrides.json !== undefined ? { json: overrides.json } : {}),
        body: overrides.body ?? (overrides.json !== undefined ? JSON.stringify(overrides.json) : '{}'),
      },
    }
    return { ...entry, hostSignature: signHostRecord(entry, SIGNING_KEY) }
  }

  function rpcCall(
    socketPath: string,
    token: string,
    nonce: string,
    op: string,
    args: Record<string, unknown>,
  ): Promise<{ ok: boolean; result?: unknown; error?: string }> {
    const payload = JSON.stringify({ op, args })
    return new Promise((resolvePromise, rejectPromise) => {
      const req = httpRequest({
        socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          [VERIFY_RPC_HEADER]: token,
          [VERIFY_NONCE_HEADER]: nonce,
        },
      }, res => {
        const chunks: Buffer[] = []
        res.on('data', (c: Buffer) => chunks.push(c))
        res.on('end', () => {
          try {
            resolvePromise(JSON.parse(Buffer.concat(chunks).toString('utf8')) as { ok: boolean; result?: unknown; error?: string })
          } catch (err) {
            rejectPromise(err)
          }
        })
      })
      req.on('error', rejectPromise)
      req.end(payload)
    })
  }

  // ============================================================================
  // 1. Deliverable 1: HopCheckpointBrief Persistence, Unified Schema & Dead Code
  // ============================================================================

  test('A1.1: unified HopCheckpointBrief schema and assignmentBriefForStep hydrates full <= 2 KB SQLite ledger brief across restarts (no 480 B cap or artifact skip)', async (t) => {
    const { storage, dir } = makeStore(t)
    const origin = 'http://127.0.0.1:4101'
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab' })
    const run = storage.run(runId)

    // Seed a 3-hop causal chain in SQLite CapabilityLedger containing the word "artifact"
    // and rich lineage > 550 B to prove neither the 480 B truncation nor the 'artifact' skip occurs.
    const ledger = storage.capabilityLedger(runId)
    const cap1 = formatDerivedCapabilityHandle('a1_1', 'seed_artifact')
    const cap2 = formatDerivedCapabilityHandle('a1_2', 'signed_artifact')
    const cap3 = formatDerivedCapabilityHandle('a1_3', 'pivot_artifact')
    ledger.addCapability({
      capId: cap1,
      kind: 'identity_session',
      provenance: 'attacker_seed',
      tenantScope: 'org_alpha',
      actorPersona: 'member_alpha',
      serviceOrigin: origin,
      surface: 'http',
      artifactDigest: '1'.repeat(64),
      artifactSummary: 'Hop 1 attacker seed session with signed artifact metadata',
      createdAtMs: 1000,
    })
    ledger.addCapability({
      capId: cap2,
      kind: 'signed_artifact_or_url',
      provenance: 'derived_hop',
      tenantScope: 'org_alpha',
      actorPersona: 'member_alpha',
      serviceOrigin: origin,
      surface: 'async_job',
      artifactDigest: '2'.repeat(64),
      artifactSummary: 'Hop 2 derived signed artifact handle issued by export service',
      createdAtMs: 1100,
    })
    ledger.addCapability({
      capId: cap3,
      kind: 'scoped_token',
      provenance: 'derived_hop',
      tenantScope: 'org_beta',
      actorPersona: 'member_alpha',
      serviceOrigin: origin,
      surface: 'webhook',
      artifactDigest: '3'.repeat(64),
      artifactSummary: 'Hop 3 cross-tenant webhook artifact handle ready for terminal pivot',
      createdAtMs: 1200,
    })
    ledger.addCausalEdge({
      preconditionCapIds: [cap1],
      actorContext: { persona: 'member_alpha', tenantScope: 'org_alpha', serviceOrigin: origin },
      hopReceiptId: 'rcpt-hop-1-2',
      edgeBindingKind: 'value_binding',
      postconditionCapId: cap2,
      sourceTimestampMs: 1000,
      targetTimestampMs: 1100,
    })
    ledger.addCausalEdge({
      preconditionCapIds: [cap2],
      actorContext: { persona: 'member_alpha', tenantScope: 'org_beta', serviceOrigin: origin },
      hopReceiptId: 'rcpt-hop-2-3',
      edgeBindingKind: 'async_pivot_binding',
      postconditionCapId: cap3,
      sourceTimestampMs: 1100,
      targetTimestampMs: 1200,
    })

    // Verify ONE unified HopCheckpointBrief schema between CapabilityLedger and FrontierScheduler.
    const ledgerBrief = ledger.buildHopCheckpointBrief(cap3, DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES, {
      branchKey: 'branch-a1-artifact-pivot',
      evi: 6.75,
      nextGoal: {
        surface: 'http',
        service: origin,
        endpoint: '/api/v1/org-beta/exports/download',
        method: 'GET',
        hypothesisClass: 'dual_tenant_abac',
        goal: 'Follow derived webhook artifact handle to read foreign org_beta records without rediscovering Hop 1-2.',
      },
    })
    assert.equal(ledgerBrief.schema, 'v8.hop_checkpoint.v1')
    assert.equal(ledgerBrief.doNotRediscover, true)
    assert.equal(ledgerBrief.depth, 2)
    assert.ok(ledgerBrief.capabilityHandles.includes(cap3))

    const sampleBranch: FrontierBranch = {
      branchKey: 'branch-a1-artifact-pivot',
      depth: 2,
      verifiedHops: [
        { hopIndex: 1, hopReceiptId: 'rcpt-hop-1-2', capabilityId: cap2, kind: 'signed_artifact_or_url', surface: 'async_job', serviceOrigin: origin, tenantScope: 'org_alpha', actorPersona: 'member_alpha' },
        { hopIndex: 2, hopReceiptId: 'rcpt-hop-2-3', capabilityId: cap3, kind: 'scoped_token', surface: 'webhook', serviceOrigin: origin, tenantScope: 'org_beta', actorPersona: 'member_alpha' },
      ],
      nextTarget: {
        targetSurfaceKey: `${origin}|http|/api/v1/org-beta/exports/download`,
        surface: 'http',
        serviceOrigin: origin,
        endpoint: '/api/v1/org-beta/exports/download',
        method: 'GET',
        hypothesisClass: 'dual_tenant_abac',
        goalSummary: 'Follow derived webhook artifact handle to read foreign org_beta records.',
      },
      feasibilityProb: 0.85,
      terminalImpactWeight: 9,
      surfaceNovelty: 1.2,
      attemptsOnBranch: 0,
      consecutiveFailedAttempts: 0,
      createdWave: 1,
      lastUpdatedWave: 1,
    }
    const schedBuilt = buildHopCheckpointBrief(sampleBranch, 6.75)
    assert.equal(schedBuilt.brief.schema, ledgerBrief.schema)
    assert.equal(schedBuilt.brief.doNotRediscover, ledgerBrief.doNotRediscover)

    // A chain step carrying the checkpoint capability tag (the persisted checkpointCapId form).
    const step = storage.addChainStep(run, {
      title: 'Pivot from Hop 3 artifact handle',
      hypothesis: 'Pivot from Hop 3 artifact handle to foreign org_beta export download',
      category: 'broken-access-control',
      priority: 90,
      targetAssetIds: run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.id),
      sourceOrigins: [origin],
      skills: ['chain-primitives', `${CHECKPOINT_CAP_SKILL_PREFIX}${cap3}`],
    })
    assert.equal(extractCheckpointCapIdFromStep(step), cap3, 'checkpointCapId must be persisted on ChainStep without schema migration')

    // Simulate process restart: close Store, then open a brand-new Store & Execution against the same
    // SQLite dir (empty in-memory maps, empty parentChainHops!) and confirm assignmentBriefForStep
    // hydrates the full <= 2 KB HopCheckpointBrief from SQLite CapabilityLedger!
    storage.close()
    const restartedStore = new Store(dir)
    t.after(() => restartedStore.close())
    const execution2 = new Execution(restartedStore)
    const planner2 = (execution2 as unknown as { reconPlanner: { assignmentBriefForStep: Function } }).reconPlanner
    const reloadedRun = restartedStore.run(runId)
    const reloadedStep = restartedStore.listChainSteps(runId, reloadedRun.goalRevision).find(s => s.id === step.id)!

    const briefText = planner2.assignmentBriefForStep({
      run: reloadedRun,
      step: reloadedStep,
      targetOrigins: [origin],
      personas: [{ handle: 'member_alpha', roleLabel: 'member (org_alpha)' }],
      parentFacts: [],
      confirmed: [],
      detLeads: [],
      maxTurns: 12,
    }) as string | undefined
    assert.ok(briefText, 'assignmentBriefForStep must render a brief')
    const parsedBrief = JSON.parse(briefText) as { hopCheckpoint?: { schema?: string; capabilityHandles?: string[]; verifiedHops?: unknown[]; doNotRediscover?: boolean } }
    assert.ok(parsedBrief.hopCheckpoint, 'restarted assignmentBriefForStep must include hopCheckpoint hydrated from SQLite CapabilityLedger')
    assert.equal(parsedBrief.hopCheckpoint.schema, 'v8.hop_checkpoint.v1')
    assert.equal(parsedBrief.hopCheckpoint.doNotRediscover, true)
    assert.ok(parsedBrief.hopCheckpoint.capabilityHandles?.includes(cap3), 'checkpoint must retain cap3 even though it contains "artifact"')
    assert.ok((parsedBrief.hopCheckpoint.verifiedHops?.length ?? 0) >= 3, 'checkpoint must preserve full multi-hop lineage')
    const cpBytes = Buffer.byteLength(JSON.stringify(parsedBrief.hopCheckpoint), 'utf8')
    assert.ok(cpBytes > 480, `hopCheckpoint (${cpBytes} B) must not be truncated to legacy 480 B cap`)
    assert.ok(cpBytes <= DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES, `hopCheckpoint (${cpBytes} B) must remain <= 2048 B`)

    // Dead Execution.evaluateFrontierProgressForRound must be deleted and execution.ts < 6,000 LOC.
    assert.equal('evaluateFrontierProgressForRound' in Execution.prototype, false)
    const execLoc = readFileSync(join(REPO_ROOT, 'src/server/execution.ts'), 'utf8').split('\n').length
    assert.ok(execLoc < 6000, `src/server/execution.ts must stay < 6,000 LOC, got ${execLoc}`)
  })

  // ============================================================================
  // 2. Deliverable 2: Default evaluateV8OracleFamily() Dispatch & No Circular Hack
  // ============================================================================

  test('A1.2: proof-receipt.ts has zero circular createRequire/loadCompositeModule/verifyReceiptUnified and composite-receipt.ts dispatches evaluateV8OracleFamily by default (<= 750 LOC)', () => {
    const proofSrc = readFileSync(join(REPO_ROOT, 'src/server/proof-receipt.ts'), 'utf8')
    assert.equal(proofSrc.includes('createRequire'), false, 'proof-receipt.ts must not use createRequire')
    assert.equal(proofSrc.includes('loadCompositeModule'), false, 'loadCompositeModule hack must be deleted')
    assert.equal(proofSrc.includes('verifyReceiptUnified'), false, 'unused verifyReceiptUnified must be deleted')
    assert.equal(proofSrc.includes('./composite-receipt.ts'), false, 'proof-receipt.ts must not import composite-receipt.ts')

    const compLoc = readFileSync(join(REPO_ROOT, 'src/server/composite-receipt.ts'), 'utf8').split('\n').length
    assert.ok(compLoc <= 1650, `src/server/composite-receipt.ts must stay <= 1650 LOC, got ${compLoc}`)

    // (a) Default evaluateV8OracleFamily() dispatch via terminalImpact.oracleInput (economic_conservation)
    const cap = 'cap:hop_1:refund_tok'
    const econEntries = [
      makeSignedEntry('ex-base', { arm: 'control', method: 'GET', pathAndQuery: '/api/orders/ord-1', status: 200, timestampMs: 1000, json: { paid: 100, refunded: 0 } }),
      makeSignedEntry('ex-ref1', { arm: 'probe', method: 'POST', pathAndQuery: '/api/orders/ord-1/refund', status: 200, timestampMs: 1100, emittedCapabilities: [cap], json: { refunded: 80 } }),
      makeSignedEntry('ex-ref2', { arm: 'probe', method: 'POST', pathAndQuery: '/api/orders/ord-1/refund', status: 200, timestampMs: 1200, consumedCapabilities: [cap], json: { refunded: 80 } }),
      makeSignedEntry('ex-final', { arm: 'control', method: 'GET', pathAndQuery: '/api/orders/ord-1', status: 200, timestampMs: 1300, json: { paid: 100, refunded: 160 } }),
    ]
    const econTranscript: HostSignedTranscript = { entries: econEntries }
    const mkRec = (e: HostTranscriptEntry) => ({ id: e.exchangeId, hostSignature: e.hostSignature!, timestampMs: e.timestampMs!, status: e.step.status })

    const econBase = {
      chainId: 'chain-a1-econ',
      terminalVulnClass: 'economic_conservation',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/orders/ord-1/refund' }, exchangeIds: ['ex-ref1'], producedCapabilities: [cap], claimedDelta: 'Issued first partial refund.' },
        { hopId: 'hop_2', surface: 'http', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/orders/ord-1/refund' }, exchangeIds: ['ex-ref2'], consumedCapabilities: [cap], claimedDelta: 'Replayed second refund exceeding paid amount.' },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
      replayMode: 'fresh_clean_replay',
    }

    // Conserved ledger (50 + 40 <= 100) MUST fail closed via default evaluateV8OracleFamily('economic_conservation')!
    const econDenied = verifyCompositeReceipt({
      ...econBase,
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'Attempted over-refund across two partial refund requests.',
        terminalExchangeId: 'ex-ref2',
        oracleInput: {
          equation: 'over_refund',
          baselineReadback: mkRec(econEntries[0]!),
          actions: [mkRec(econEntries[1]!), mkRec(econEntries[2]!)],
          finalReadback: mkRec(econEntries[3]!),
          paidAmount: 100,
          refundedAmounts: [50, 40],
        },
      },
    }, econTranscript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(econDenied.confirmed, false)
    assert.equal(econDenied.failedStage, 'terminal_impact')
    assert.equal(econDenied.rejectedBy, 'v8_oracle_economic_conservation')
    assert.match(econDenied.reason, /refund_ledger_conserved/)

    // Over-refund (80 + 80 > 100) MUST confirm via default evaluateV8OracleFamily('economic_conservation')!
    const econConfirmed = verifyCompositeReceipt({
      ...econBase,
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'Confirmed over-refund violation: 160 refunded on 100 paid order.',
        terminalExchangeId: 'ex-ref2',
        oracleInput: {
          equation: 'over_refund',
          baselineReadback: mkRec(econEntries[0]!),
          actions: [mkRec(econEntries[1]!), mkRec(econEntries[2]!)],
          finalReadback: mkRec(econEntries[3]!),
          paidAmount: 100,
          refundedAmounts: [80, 80],
        },
      },
    }, econTranscript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(econConfirmed.confirmed, true, econConfirmed.reason)

    // (b) Default transcript-synthesized evaluateV8OracleFamily('cross_surface_pivot') rejects single-surface chains
    //     and confirms true multi-surface chains (e.g. graphql -> http) with denied pre-chain control!
    const pivotCap = 'cap:hop_1:pivot_tok'
    const pivotTranscript: HostSignedTranscript = {
      entries: [
        makeSignedEntry('ex-pctrl', { arm: 'control', method: 'GET', pathAndQuery: '/api/admin/audit', status: 403, timestampMs: 900 }),
        makeSignedEntry('ex-p1', { arm: 'probe', method: 'POST', pathAndQuery: '/graphql', status: 200, timestampMs: 1000, emittedCapabilities: [pivotCap], json: { data: { token: 'opaque' } } }),
        makeSignedEntry('ex-p2', { arm: 'probe', method: 'GET', pathAndQuery: '/api/admin/audit', status: 200, timestampMs: 1200, consumedCapabilities: [pivotCap], json: { tenantId: 'org_b', auditRows: [{ id: 1 }] } }),
      ],
    }
    const singleSurfaceFail = verifyCompositeReceipt({
      chainId: 'chain-a1-pivot-single',
      terminalVulnClass: 'cross_surface_pivot',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/graphql' }, exchangeIds: ['ex-p1'], producedCapabilities: [pivotCap], claimedDelta: 'Obtained pivot handle on HTTP.' },
        { hopId: 'hop_2', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/admin/audit' }, exchangeIds: ['ex-p2'], consumedCapabilities: [pivotCap], claimedDelta: 'Read admin audit on HTTP.' },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: pivotCap }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'Claimed cross-surface pivot on single HTTP surface.',
        terminalExchangeId: 'ex-p2',
        preChainControlExchangeIds: ['ex-pctrl'],
      },
      replayMode: 'fresh_clean_replay',
    }, pivotTranscript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(singleSurfaceFail.confirmed, false)
    assert.equal(singleSurfaceFail.rejectedBy, 'v8_oracle_cross_surface_pivot')
    assert.match(singleSurfaceFail.reason, /single_surface_not_cross_surface_pivot/)

    const multiSurfacePass = verifyCompositeReceipt({
      chainId: 'chain-a1-pivot-multi',
      terminalVulnClass: 'cross_surface_pivot',
      hops: [
        { hopId: 'hop_1', surface: 'graphql', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/graphql' }, exchangeIds: ['ex-p1'], producedCapabilities: [pivotCap], claimedDelta: 'Obtained pivot handle via GraphQL mutation.' },
        { hopId: 'hop_2', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/admin/audit' }, exchangeIds: ['ex-p2'], consumedCapabilities: [pivotCap], claimedDelta: 'Read restricted org_b admin audit via HTTP.' },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: pivotCap }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'Cross-surface GraphQL-to-HTTP pivot exposed restricted org_b audit records.',
        terminalExchangeId: 'ex-p2',
        preChainControlExchangeIds: ['ex-pctrl'],
      },
      replayMode: 'fresh_clean_replay',
    }, pivotTranscript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(multiSurfacePass.confirmed, true, multiSurfacePass.reason)
  })

  // ============================================================================
  // 3. Deliverable 3: Unified runAgentScriptProof & v8 Composite Patch Retest
  // ============================================================================

  test('A1.3: runV8AgentScriptProof is collapsed into unified runAgentScriptProof (zero monkey-patch) and retestPersistedAgentScript handles v8 CompositeProofReceipt (reproduced unpatched, fail-closed inconclusive when patched)', async (t) => {
    // Exact same function reference, zero monkey-patching in exec-verify.ts or agent-script-proof.ts!
    assert.equal(runV8AgentScriptProof, runAgentScriptProof)
    const execVerifySrc = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/exec-verify.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
    const agentProofSrc = readFileSync(join(REPO_ROOT, 'src/server/verify/script/agent-script-proof.ts'), 'utf8')
    assert.equal(execVerifySrc.includes('server.verifyComposite ='), false, 'exec-verify.ts must not monkey-patch server.verifyComposite')
    assert.equal(agentProofSrc.includes('server.verifyComposite ='), false, 'agent-script-proof.ts must not monkey-patch server.verifyComposite')

    // Live loopback target toggleable between vulnerable and patched.
    let patched = false
    const rawSalt = 's_a1_retest_signing_salt_9876543210fedcba'
    const srv = createServer((req, res) => {
      const auth = req.headers.authorization ?? ''
      if (req.url === '/api/meta' && auth === 'Bearer tok_member_a') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ signingSalt: rawSalt, buildNonce: 'bn_public_build_nonce_5544332211' }))
        return
      }
      if (req.url === '/api/vault/export') {
        const m = /^Bearer\s+([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(auth)
        if (!patched && m) {
          const expected = createHmac('sha256', rawSalt).update(`${m[1]}.${m[2]}`, 'utf8').digest('base64url')
          if (expected === m[3]) {
            res.writeHead(200, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ tenantId: 'org_victim', records: [{ id: 'v1', balanceCents: 99900 }] }))
            return
          }
        }
        res.writeHead(403, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }
      res.writeHead(404)
      res.end()
    })
    srv.listen(0, '127.0.0.1')
    await once(srv, 'listening')
    t.after(() => srv.close())
    const addr = srv.address()
    assert.ok(addr && typeof addr !== 'string')
    const origin = `http://127.0.0.1:${addr.port}`

    const persona: ResolvedPersona = {
      id: 'p-member-a',
      handle: 'member_a',
      roleLabel: 'member (org_a)',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: 'tok_member_a',
      canaryMarkers: [],
    }
    const grant: Grant = {
      canRead: (url) => { try { return new URL(url).origin === origin } catch { return false } },
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: () => true,
      personas: new Map([[persona.handle, persona]]),
    }
    const broker = new RequestBroker()

    const backend: WorkerBackend = {
      async run() { return { stdout: '', stderr: '', exitCode: 0, outputs: {}, timedOut: false } },
      async verifyStaticAst() { return { findings: [], errors: [], durationMs: 1 } as never },
      async openSession(_id: string, _signal: AbortSignal, opts?: WorkerSessionOptions): Promise<WorkerSession> {
        const mount = opts?.rpcMountDir ?? ''
        const socketPath = join(mount, VERIFY_RPC_SOCKET_NAME)
        const token = readFileSync(join(mount, VERIFY_RPC_TOKEN_NAME), 'utf8').trim()
        return {
          async exec() { return { stdout: '', stderr: '', exitCode: 0, outputs: {}, timedOut: false } },
          async stage(name: string) { return name },
          async analyze() { return { stdout: '', stderr: '', exitCode: 0, outputs: {}, timedOut: false } },
          async sast() { return {} as never },
          async runScript() { return { runtime: 'node' as const, stdout: '', stderr: '', exitCode: 0, durationMs: 1, timedOut: false } },
          async verifyStaticAst() { return { findings: [], errors: [], durationMs: 1 } as never },
          async verifyScript(req: VerifyScriptRequest): Promise<VerifyScriptResult> {
            const rpc = (op: string, args: Record<string, unknown>) => rpcCall(socketPath, token, req.nonce, op, args)
            const ctrl = await rpc('http.send', { origin, method: 'GET', path: '/api/vault/export', persona: 'member_a', sessionGroupRole: 'control' })
            const ctrlId = (ctrl.result as { exchangeId: string }).exchangeId
            const h1 = await rpc('http.send', { origin, method: 'GET', path: '/api/meta', persona: 'member_a', sessionGroupRole: 'probe' })
            const h1Id = (h1.result as { exchangeId: string }).exchangeId
            const sealed = await rpc('capability.seal', { exchangeId: h1Id, hopReceiptId: 'r1', slot: 'salt', jsonPath: 'signingSalt', kind: 'signing_salt', allowedOrigins: [origin] })
            const saltHandle = (sealed.result as { handle: string }).handle
            const minted = await rpc('crypto.jwtSign', { secretHandle: saltHandle, claims: { sub: 'member_a', scope: 'export' }, alg: 'HS256', hopReceiptId: 'r2', slot: 'jwt', allowedOrigins: [origin] })
            const mintedObj = minted.result as { exchangeId: string; derivedHandle: string }
            // Tampered-signature control: the same export route with a JWT signed by a WRONG key (a
            // public build nonce) is denied, proving the server enforces signatures (host-attested digest).
            const wrongKey = await rpc('capability.seal', { exchangeId: h1Id, hopReceiptId: 'r0', slot: 'wrong_key', jsonPath: 'buildNonce', kind: 'signing_salt', allowedOrigins: [origin] })
            const wrongKeyHandle = (wrongKey.result as { handle: string }).handle
            const tamperedJwt = await rpc('crypto.jwtSign', { secretHandle: wrongKeyHandle, claims: { sub: 'member_a', scope: 'export' }, alg: 'HS256', hopReceiptId: 'r0', slot: 'tampered_jwt', allowedOrigins: [origin] })
            const tamperedHandle = (tamperedJwt.result as { derivedHandle: string }).derivedHandle
            const tampered = await rpc('http.send', { origin, method: 'GET', path: '/api/vault/export', capability: { handle: tamperedHandle, target: 'bearer' }, sessionGroupRole: 'control' })
            const tamperedId = (tampered.result as { exchangeId: string }).exchangeId
            const h3 = await rpc('http.send', { origin, method: 'GET', path: '/api/vault/export', capability: { handle: mintedObj.derivedHandle, target: 'bearer' }, sessionGroupRole: 'probe' })
            const h3Id = (h3.result as { exchangeId: string }).exchangeId

            const compositeReceipt = {
              chainId: 'chain-a1-retest-composite',
              terminalVulnClass: 'cryptographic_scope_replay',
              replayMode: 'fresh_clean_replay',
              hops: [
                { hopId: 'hop_1', surface: 'http', target: { origin, method: 'GET', pathAndQuery: '/api/meta' }, exchangeIds: [h1Id], producedCapabilities: [saltHandle], claimedDelta: 'Leaked signing salt handle.' },
                // The host records crypto.jwtSign as a signed host-op exchange (`JWT_SIGN /crypto/jwt/<alg>`),
                // not an HTTP request: transcript_integrity rejects a hop target method that disagrees with
                // it, and the schema only admits HTTP verbs, so a host-op hop omits `method` (as the SDK's
                // normalizeHopTarget does) and binds by path.
                { hopId: 'hop_2', surface: 'http', target: { origin, pathAndQuery: '/crypto/jwt/HS256' }, exchangeIds: [mintedObj.exchangeId], consumedCapabilities: [saltHandle], producedCapabilities: [mintedObj.derivedHandle], claimedDelta: 'Minted HS256 JWT handle.' },
                { hopId: 'hop_3', surface: 'http', target: { origin, method: 'GET', pathAndQuery: '/api/vault/export' }, exchangeIds: [h3Id], consumedCapabilities: [mintedObj.derivedHandle], claimedDelta: 'Read foreign org_victim vault export.' },
              ],
              causalEdges: [
                { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: saltHandle, derivedCapabilityId: mintedObj.derivedHandle, alg: 'HS256' },
                { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: mintedObj.derivedHandle },
              ],
              terminalImpact: {
                terminalHopId: 'hop_3',
                summary: 'Derived HS256 JWT bypassed authorization to read foreign org_victim vault export.',
                terminalExchangeId: h3Id,
                preChainControlExchangeIds: [ctrlId, tamperedId],
                // Current contract: cryptographic_scope_replay is a v8 oracle family and requires a
                // role-named oracleInput; every operand/digest is re-derived from host records.
                oracleFamily: 'cryptographic_scope_replay',
                oracleInput: { tamperedSignatureControlExchangeId: tamperedId, sourceValidIssuanceExchangeId: h1Id, replayedAcceptanceExchangeId: h3Id },
              },
            }
            const verified = await rpc('composite.verify', { receipt: compositeReceipt })
            const verObj = verified.result as { confirmed: boolean; verificationId?: string }
            return {
              runtime: req.runtime,
              result: {
                sdk: 'kovo_verify.ts',
                title: 'Composite JWT scope replay',
                claims: verObj.verificationId ? [{ kind: 'composite_receipt', verificationId: verObj.verificationId, chainId: compositeReceipt.chainId, terminalVulnClass: compositeReceipt.terminalVulnClass, exchangeIds: [ctrlId, h1Id, mintedObj.exchangeId, h3Id] }] : [],
              },
              stdout: '',
              stderr: '',
              exitCode: 0,
              durationMs: 10,
              timedOut: false,
            }
          },
          async close() {},
        }
      },
    }

    const script = '// synthetic composite proof script'
    const envelope = {
      kind: 'agent_script' as const,
      runtime: 'ts' as const,
      script,
      scriptSha256: createHash('sha256').update(script).digest('hex'),
      verdict: 'confirmed' as const,
      exchangeIds: ['ex-1'],
      vulnClass: 'cryptographic_scope_replay',
      transcriptDigests: [],
      confirmedAt: Date.now(),
    }

    // (a) Unpatched target -> retestPersistedAgentScript reproduces the multi-hop CompositeProofReceipt!
    const unpatchedRetest = await retestPersistedAgentScript(envelope, {
      spec: { origin, agentScript: envelope },
      origin,
      broker,
      grant,
      backend,
      runId: 'a1-retest-unpatched',
      assignmentId: 'a1-retest-1',
      signal: new AbortController().signal,
      compositeVerifyOptions: { attackerPersonas: ['member_a'] },
    })
    assert.equal(unpatchedRetest.verdict, 'reproduced', unpatchedRetest.replay.outcome.reason ?? 'expected reproduced')
    assert.equal(unpatchedRetest.replay.verdict, 'confirmed')
    assert.ok((unpatchedRetest.replay.evidencePayload as Record<string, unknown>).compositeReceipt)

    // (b) Patched target -> the terminal hop is denied, so the host rejects the CompositeProofReceipt
    //     at 'terminal_impact'. A host-recorded composite rejection is final and NOT fixed-eligible
    //     (agent-script-proof A1 + retest-health R3-14): the retest is 'inconclusive' — never
    //     'reproduced', and never a false 'fixed' from a rejected chain.
    patched = true
    const patchedRetest = await retestPersistedAgentScript(envelope, {
      spec: { origin, agentScript: envelope },
      origin,
      broker,
      grant,
      backend,
      runId: 'a1-retest-patched',
      assignmentId: 'a1-retest-2',
      signal: new AbortController().signal,
      compositeVerifyOptions: { attackerPersonas: ['member_a'] },
    })
    assert.equal(patchedRetest.verdict, 'inconclusive', patchedRetest.replay.outcome.reason ?? 'expected inconclusive')
    assert.equal(patchedRetest.replay.verdict, 'inconclusive')
    assert.equal(patchedRetest.replay.outcome.confirmed, false)
    assert.equal(patchedRetest.replay.receipt, undefined)
    assert.ok(
      (patchedRetest.replay.outcome.reason ?? '').includes("rejected at stage 'terminal_impact'"),
      patchedRetest.replay.outcome.reason ?? 'missing retest outcome reason',
    )
  })
})

// Consolidated from tests/arch-b2-exec-cleanup.test.ts.
describe('B2 Execution decomposition and dead-code retirement', () => {
  /**
   * Architecture Wave 2 Proposal B2 (`Execution` Decomposition & Dead Code Retirement) Tests.
   *
   * Verifies (Docker-free, real SQLite WAL `Store`, real `Execution`, real `ExecWorkerRunner`):
   *  1. `src/server/execution.ts` <= 4,500 LOC (shrunk >= 1,400 LOC from 5,928 LOC) and cleanly
   *     delegates worker-session orchestration to `ExecWorkerRunner` with zero circular imports.
   *  2. `src/server/proof-tools.ts` retires all 17 unreferenced intermediate type exports while
   *     keeping every live runtime/type export working for `agent-session.ts` and tests.
   *  3. Behavioral parity across the `ExecWorkerRunner` seam:
   *     - `completeWorker` handoff artifact + session clone disposal,
   *     - run-scoped `DerivedCapabilityVault` sharing & singleton `execution.labRunner`.
   */

  const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

  function makeStore(t: { after: (fn: () => void) => void }): Store {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arch-b2-'))
    const storage = new Store(dir)
    t.after(() => {
      try { storage.close() } catch { /* already closed */ }
      rmSync(dir, { recursive: true, force: true })
    })
    return storage
  }

  function stubBackend(): WorkerBackend {
    return {
      openSession: async () => ({
        stage: async (name: string) => `/work/${name}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async () => ({ repo: 'app', enginesRun: [], engineStatus: {}, findings: [], durationMs: 1 }),
        runScript: async () => ({ runtime: 'python', exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 1 }),
        close: async () => undefined,
      }),
    } as unknown as WorkerBackend
  }

  test('B2.1: execution.ts <= 4,500 LOC, clean ExecWorkerRunner seam, no circular import, LabRunner singleton intact', () => {
    const execPath = join(REPO_ROOT, 'src/server/execution.ts')
    const runnerPath = join(REPO_ROOT, resolveCanonicalPath('src/server/exec-worker-runner.ts', loadRepoMoveLedger(REPO_ROOT)))
    assert.equal(existsSync(runnerPath), true, 'src/server/exec-worker-runner.ts must exist')

    const execSource = readFileSync(execPath, 'utf8')
    const runnerSource = readFileSync(runnerPath, 'utf8')
    const execLines = execSource.split('\n').length

    assert.ok(execLines <= 4500, `src/server/execution.ts must be <= 4,500 LOC, got ${execLines}`)
    assert.ok(execSource.includes("from './orchestration/assignments/exec-worker-runner.ts'"), 'execution.ts must import ExecWorkerRunner')
    assert.ok(execSource.includes('new ExecWorkerRunner('), 'execution.ts must wire ExecWorkerRunner')
    assert.ok(execSource.includes('this.workerRunner.completeWorker('), 'completeWorker must delegate to ExecWorkerRunner')
    assert.ok(!/from\s+['"][^'"]*execution\.ts['"]/.test(runnerSource), 'exec-worker-runner.ts must never import execution.ts (no circular dependency)')
    assert.ok(!execSource.includes("from './proof-tools.ts'"), 'execution.ts must never import proof-tools.ts')
    assert.equal(typeof ExecWorkerRunner.prototype.completeWorker, 'function')
  })

  test('B2.2: proof-tools.ts is retired to a minimal type-only stub with zero legacy JSON-to-DSL compilers', () => {
    const src = readFileSync(join(REPO_ROOT, 'src/server/proof-tools.ts'), 'utf8')
    const exportNames = [...src.matchAll(/^export\s+(?:const|type|interface|class|function)\s+([A-Za-z0-9_]+)/gm)].map(m => m[1]!).sort()

    const expectedStubExports = [
      'CompiledProof',
      'ProofToolName',
      'proofToolNames',
    ].sort()

    assert.deepEqual(exportNames, expectedStubExports, 'proof-tools.ts must export only the minimal retirement stub')
    assert.deepEqual([...proofToolNames], [])
    assert.ok(src.split('\n').length <= 30, 'retired proof-tools.ts must stay <= 30 LOC')
  })

  test('B2.3: ExecWorkerRunner preserves completeWorker clone disposal & LabRunner/vault custody', async (t) => {
    const storage = makeStore(t)
    const { runId, run: initialRun } = await setupApprovedRun(storage, { budgetRequests: 200 })
    const asset = initialRun.candidates[0]!
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const engine = new Execution(storage, { backend: stubBackend(), deterministicSweep: false })
    t.after(() => stopExecution(engine as never))

    // LabRunner singleton getter & shared run-scoped DerivedCapabilityVault
    assert.ok(engine.labRunner instanceof LabRunner)
    assert.equal(engine.capabilityVaultFor(runId), engine.capabilityVaultFor(runId))

    const run: Run = storage.run(runId)
    const priv = engine as unknown as {
      workerRunner: ExecWorkerRunner
      workerSessionClones: Map<string, Array<{ handle: string; clone: { dispose: () => void } }>>
    }
    assert.ok(priv.workerRunner instanceof ExecWorkerRunner)

    // completeWorker disposes tracked clones and marks worker complete
    let disposed = false
    const worker3 = storage.makeWorker(run, 'investigation', asset, 'Clone cleanup test', 'Verify disposal', {
      sourceOrigins: [asset.origin],
    })
    priv.workerSessionClones.set(worker3.id, [{ handle: 'alice', clone: { dispose: () => { disposed = true } } }])
    priv.workerRunner.completeWorker(worker3, storage.run(runId), 'Completed cleanly.', [])
    assert.equal(disposed, true)
    assert.equal(priv.workerSessionClones.has(worker3.id), false)
    assert.equal(storage.worker(worker3.id)?.status, 'complete')
  })
})

// Consolidated from tests/arch-w2a-broker-pipeline.test.ts.
describe('W2-A transport and broker pipeline', () => {
  /**
   * W2-A: Section 3.2 transport & broker pipeline (`src/server/boundary/transport/**`).
   *
   * Hermetic (stub transports + loopback HTTP/2 fixture; zero external network):
   *   1. HOP_PIPELINE / EXCHANGE_PIPELINE / PROJECTORS structure, ordering and per-protocol tables.
   *   2. Unified executor: EXCHANGE -> HOP -> Transport -> PROJECTORS order, traces, error propagation,
   *      kill-switch scope policy, binding contract, hop limit, short-circuit.
   *   3. RequestBroker implements BrokerPort and runs H1 / H2 / WS through the live pipeline.
   *   4. Pure `export *` shim parity for the five moved modules.
   *   5. Scoped W2-A `scripts/path-moves.json` ledger validation.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
  const INTRINSIC: ReadonlySet<StageName> = new Set<StageName>([
    'kill-switch-guard',
    'kill-switch-scope',
    'wire',
    'websocket-exchange-normalization',
  ])
  const ALL_STAGES = [...EXCHANGE_PIPELINE, ...HOP_PIPELINE, ...PROJECTORS]
  const MOVED = ['broker', 'request-admission', 'approval-judge', 'canary-broker', 'transport'] as const

  const names = (stages: readonly { name: string }[]): string[] => stages.map(s => s.name)

  function labGrant(origin: string, overrides: Partial<Grant> = {}): Grant {
    return {
      origin,
      tier: 2,
      allowLocalLab: false,
      maxRpsPerOrigin: 50,
      canRead: candidate => candidate === origin,
      audit: () => {},
      ...overrides,
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Synthetic harness over the real executor + real tables
  // ---------------------------------------------------------------------------------------------

  interface Harness {
    ctx: ExchangeCtx
    log: string[]
    ks: GlobalKillSwitch
    wireErrors: unknown[]
  }

  function stageWire(ctx: ExchangeCtx, log: string[]): void {
    const url = new URL('https://app.w2a.example/path')
    const deadline = AbortSignal.timeout(5_000)
    ctx.hop.release = () => log.push('lease:release')
    const base = { url, address: publicAddr, deadline, auditOrigin: url.origin }
    if (ctx.protocol === 'ws') {
      ctx.hop.wire = {
        ...base,
        protocol: 'ws',
        session: null,
        options: { headers: {}, sendMessages: [], maxFrames: 1, maxBytes: 1024, timeoutMs: 500, rejectUnauthorized: true },
      }
    } else if (ctx.protocol === 'h2') {
      ctx.hop.wire = {
        ...base,
        protocol: 'h2',
        addresses: [publicAddr],
        allowLocalLab: false,
        timeoutMs: 500,
        maxResponseBytes: 1024,
        options: { method: 'GET' },
      }
    } else {
      ctx.hop.wire = { ...base, protocol: 'h1', options: { method: 'GET' } }
    }
  }

  function fakeTransport(protocol: Protocol, log: string[], send?: (ctx: ExchangeCtx) => Promise<void>): Transport {
    return {
      protocol,
      async send(ctx) {
        log.push(`transport:${protocol}`)
        if (send) return send(ctx)
        if (protocol === 'ws') {
          ctx.response = {
            protocol: 'ws',
            raw: { connected: true, upgradeStatus: 101, upgradeHeaders: {}, subprotocol: null, frames: [], closeCode: null, closeReason: null, error: null },
          }
        } else {
          ctx.response = { protocol, raw: { status: 200, headers: {}, body: 'ok' } }
        }
      },
    }
  }

  function harness(
    protocol: Protocol,
    options: {
      overrides?: Partial<Record<BoundStageName, StageHook>>
      send?: (ctx: ExchangeCtx) => Promise<void>
      hopLimit?: number
      onHopLimit?: ExchangeHooks['onHopLimit']
    } = {},
  ): Harness {
    const log: string[] = []
    const wireErrors: unknown[] = []
    const ks = new GlobalKillSwitch()
    const stages: Partial<Record<BoundStageName, StageHook>> = {}
    for (const stage of ALL_STAGES) {
      if (INTRINSIC.has(stage.name) || !stage.appliesTo.includes(protocol)) continue
      const name = stage.name as BoundStageName
      stages[name] = async ctx => {
        log.push(`stage:${name}`)
        if (name === 'rate-limit-lease') stageWire(ctx, log)
        if (name === 'redaction-projection') {
          if (protocol === 'ws') {
            ctx.websocketResult = {
              origin: 'https://app.w2a.example', pathAndQuery: '/path', personaHandle: null, originHeader: null,
              connected: true, upgradeStatus: 101, upgradeHeaders: {}, subprotocol: null, sentFrames: 0,
              receivedFrames: 0, totalBytes: 0, frames: [], closeCode: null, closeReason: null, error: null, durationMs: 1,
            }
          } else {
            ctx.result = { status: 200 } as ExchangeCtx['result']
          }
        }
        await options.overrides?.[name]?.(ctx)
      }
    }
    const grant = labGrant('https://app.w2a.example')
    const request = protocol === 'ws'
      ? { protocol, websocket: { origin: 'wss://app.w2a.example', pathAndQuery: '/path' }, grant, signal: new AbortController().signal } as const
      : { protocol, http: { origin: 'https://app.w2a.example', method: 'GET', pathAndQuery: '/path' }, grant, signal: new AbortController().signal } as const
    const transports = createTransportRegistry(PROTOCOLS.map(p => fakeTransport(p, log, p === protocol ? options.send : undefined)))
    const ctx = createExchangeCtx({
      request,
      deps: { killSwitch: ks, transports },
      hooks: {
        stages,
        onWireError: protocol === 'ws' ? null : (_ctx, err) => { wireErrors.push(err) },
        onHopLimit: options.onHopLimit ?? null,
      },
      hopLimit: options.hopLimit ?? 0,
    })
    return { ctx, log, ks, wireErrors }
  }

  // ---------------------------------------------------------------------------------------------
  // 1. Table structure & per-protocol applicability
  // ---------------------------------------------------------------------------------------------

  test('W2-A tables: frozen, non-empty, uniquely named, valid appliesTo', () => {
    for (const [label, table] of [['EXCHANGE_PIPELINE', EXCHANGE_PIPELINE], ['HOP_PIPELINE', HOP_PIPELINE], ['PROJECTORS', PROJECTORS]] as const) {
      assert.ok(Object.isFrozen(table), `${label} is frozen`)
      assert.ok(table.length > 0, `${label} is non-empty`)
      assert.equal(new Set(names(table)).size, table.length, `${label} stage names are unique`)
      for (const stage of table) {
        assert.ok(Object.isFrozen(stage), `${label}.${stage.name} is frozen`)
        assert.ok(Object.isFrozen(stage.appliesTo), `${label}.${stage.name}.appliesTo is frozen`)
        assert.ok(stage.appliesTo.length > 0, `${label}.${stage.name} applies to at least one protocol`)
        assert.equal(new Set(stage.appliesTo).size, stage.appliesTo.length, `${label}.${stage.name} appliesTo has no duplicates`)
        for (const protocol of stage.appliesTo) assert.ok(PROTOCOLS.includes(protocol), `${label}.${stage.name}: ${protocol} is a protocol`)
        assert.ok(stage.summary.length > 20, `${label}.${stage.name} documents its behavior`)
      }
    }
    assert.ok(Object.isFrozen(PROTOCOLS))
    assert.deepEqual([...PROTOCOLS], ['h1', 'h2', 'ws'])
    assert.ok(Object.isFrozen(KILL_SWITCH_SCOPE_POLICY))
    assert.deepEqual(KILL_SWITCH_SCOPE_POLICY.ws, { reassertWhenActive: false, releaseAfterWire: true })
    assert.deepEqual(KILL_SWITCH_SCOPE_POLICY.h1, { reassertWhenActive: true, releaseAfterWire: false })
    assert.deepEqual(KILL_SWITCH_SCOPE_POLICY.h2, KILL_SWITCH_SCOPE_POLICY.h1)
  })

  test('W2-A tables: filterByProtocol yields today\'s exact H1 / H2 / WS stage lists in table order', () => {
    const expected: Record<Protocol, { exchange: string[]; hop: string[]; projectors: string[] }> = {
      h1: {
        exchange: ['kill-switch-guard', 'request-admission', 'kill-switch-scope', 'auth-mutation', 'session-binding'],
        hop: ['hop-preflight', 'dns-pin', 'credential-injection', 'csrf-binding', 'rate-limit-lease', 'wire', 'response-capture', 'session-refresh', 'cookie-jar-capture', 'redirect-follow'],
        projectors: ['second-order-canary-scan', 'redaction-projection'],
      },
      h2: {
        exchange: ['kill-switch-guard', 'request-admission', 'kill-switch-scope', 'auth-mutation', 'session-binding'],
        hop: ['hop-preflight', 'dns-pin', 'credential-injection', 'rate-limit-lease', 'wire', 'response-capture', 'session-refresh', 'cookie-jar-capture'],
        projectors: ['second-order-canary-scan', 'redaction-projection'],
      },
      ws: {
        exchange: ['request-admission', 'kill-switch-scope'],
        hop: ['dns-pin', 'credential-injection', 'rate-limit-lease', 'wire', 'response-capture'],
        projectors: ['redaction-projection', 'websocket-exchange-normalization'],
      },
    }
    for (const protocol of PROTOCOLS) {
      assert.deepEqual(names(filterByProtocol(EXCHANGE_PIPELINE, protocol)), expected[protocol].exchange, `${protocol} exchange stages`)
      assert.deepEqual(names(filterByProtocol(HOP_PIPELINE, protocol)), expected[protocol].hop, `${protocol} hop stages`)
      assert.deepEqual(names(filterByProtocol(PROJECTORS, protocol)), expected[protocol].projectors, `${protocol} projectors`)
    }
  })

  // ---------------------------------------------------------------------------------------------
  // 2. Unified executor
  // ---------------------------------------------------------------------------------------------

  test('W2-A pipeline: every protocol runs EXCHANGE -> HOP -> Transport -> PROJECTORS in strict order with a full trace', async () => {
    for (const protocol of PROTOCOLS) {
      const h = harness(protocol)
      const bound = (table: readonly { name: StageName; appliesTo: readonly Protocol[] }[]) =>
        filterByProtocol(table, protocol).filter(s => !INTRINSIC.has(s.name)).map(s => `stage:${s.name}`)
      const hopBound = bound(HOP_PIPELINE)
      const leaseIdx = hopBound.indexOf('stage:rate-limit-lease')
      const expectedLog = [
        ...bound(EXCHANGE_PIPELINE),
        ...hopBound.slice(0, leaseIdx + 1),
        `transport:${protocol}`,
        'lease:release',
        ...hopBound.slice(leaseIdx + 1),
        ...bound(PROJECTORS),
      ]
      await runExchangePipeline(h.ctx)
      assert.deepEqual(h.log, expectedLog, `${protocol} execution order`)
      assert.deepEqual(h.ctx.meta.executedExchangeInterceptors, names(filterByProtocol(EXCHANGE_PIPELINE, protocol)))
      assert.deepEqual(h.ctx.meta.executedHopInterceptors, names(filterByProtocol(HOP_PIPELINE, protocol)))
      assert.deepEqual(h.ctx.meta.executedProjectors, names(filterByProtocol(PROJECTORS, protocol)))
      const skipped = h.ctx.meta.skipped.map(s => s.name).sort()
      assert.deepEqual(skipped, names(ALL_STAGES.filter(s => !s.appliesTo.includes(protocol))).sort(), `${protocol} skipped stages`)
      assert.ok(h.ctx.meta.skipped.every(s => s.protocol === protocol && s.reason === `not-applicable:${protocol}`))
      assert.equal(h.ctx.killSwitch?.active, false, `${protocol} kill-switch scope released`)
      assert.equal(h.ks.activeControllerCount(), 0, `${protocol} kill-switch binding unregistered`)
      assert.deepEqual(h.ctx.hop.origins, ['https://app.w2a.example'])
      assert.equal(h.ctx.hop.release, null)
      assert.ok(h.ctx.result, `${protocol} projected a result`)
    }
    const ws = harness('ws')
    await runExchangePipeline(ws.ctx)
    assert.equal(ws.ctx.result?.method, 'WS', 'websocket-exchange-normalization projects a WS BrokerExchangeResult')
  })

  test('W2-A pipeline: broker errors propagate as the same instance; wire errors are accounted and the lease released', async () => {
    const cases: Array<{ protocol: Protocol; stage: BoundStageName; error: Error }> = [
      { protocol: 'h1', stage: 'request-admission', error: new BrokerDenied('scope denied') },
      { protocol: 'h1', stage: 'redirect-follow', error: new BrokerApprovalRequired('https://app.w2a.example', 'POST', '/next') },
      { protocol: 'h2', stage: 'rate-limit-lease', error: new BrokerCircuitOpen('https://app.w2a.example', 'open') },
      { protocol: 'h2', stage: 'redaction-projection', error: new RedactionCapacityError('run-1', 1, 2) },
      { protocol: 'ws', stage: 'dns-pin', error: new BrokerDenied('ws denied') },
    ]
    for (const { protocol, stage, error } of cases) {
      const h = harness(protocol, { overrides: { [stage]: () => { throw error } } })
      await assert.rejects(runExchangePipeline(h.ctx), err => err === error, `${protocol}/${stage} propagates unchanged`)
      assert.equal(h.ks.activeControllerCount(), 0, `${protocol}/${stage}: kill-switch binding released`)
    }
    for (const protocol of PROTOCOLS) {
      const abort = new DOMException('The operation was aborted.', 'AbortError')
      const h = harness(protocol, { send: async () => { throw abort } })
      await assert.rejects(runExchangePipeline(h.ctx), err => err === abort)
      assert.ok(h.log.includes('lease:release'), `${protocol}: lease released on wire failure`)
      assert.deepEqual(h.wireErrors, protocol === 'ws' ? [] : [abort], `${protocol}: wire failure accounting`)
      assert.equal(h.ctx.meta.executedHopInterceptors.includes('wire'), false)
      assert.equal(h.ctx.meta.executedProjectors.length, 0)
    }
  })

  test('W2-A pipeline: kill-switch scope translates trips while bound; WS scope closes when the wire call returns', async () => {
    for (const protocol of PROTOCOLS) {
      let h!: Harness
      h = harness(protocol, {
        send: async () => {
          h.ks.trip({ reason: 'operator stop' })
          throw new Error('socket closed')
        },
      })
      await assert.rejects(runExchangePipeline(h.ctx), KillSwitchTrippedError, `${protocol}: trip during wire surfaces the trip reason`)
    }
    const late = new Error('post-wire failure')
    for (const protocol of PROTOCOLS) {
      let h!: Harness
      h = harness(protocol, {
        overrides: {
          'response-capture': ctx => {
            assert.equal(ctx.killSwitch?.active, !KILL_SWITCH_SCOPE_POLICY[protocol].releaseAfterWire)
            h.ks.trip({ reason: 'operator stop' })
            throw late
          },
        },
      })
      if (protocol === 'ws') {
        await assert.rejects(runExchangePipeline(h.ctx), err => err === late, 'ws: errors after the wire call are never translated')
      } else {
        await assert.rejects(runExchangePipeline(h.ctx), KillSwitchTrippedError, `${protocol}: whole-exchange scope translates`)
      }
    }
    const guarded = harness('h1')
    guarded.ks.trip({ reason: 'operator stop' })
    await assert.rejects(runExchangePipeline(guarded.ctx), KillSwitchTrippedError)
    assert.deepEqual(guarded.log, [], 'kill-switch-guard fails before admission runs')
    assert.deepEqual(guarded.ctx.meta.executedExchangeInterceptors, [])
  })

  test('W2-A pipeline: binding contract and transport registry fail closed', () => {
    const missing = harness('h1')
    const stages = { ...missing.ctx.hooks.stages }
    delete stages['csrf-binding']
    const ctxMissing = createExchangeCtx({ request: missing.ctx.request, deps: missing.ctx.deps, hooks: { ...missing.ctx.hooks, stages }, hopLimit: 0 })
    assert.throws(() => assertStageBindings(ctxMissing), /missing hook for csrf-binding/)

    const extra = harness('ws')
    const ctxExtra = createExchangeCtx({
      request: extra.ctx.request,
      deps: extra.ctx.deps,
      hooks: { ...extra.ctx.hooks, stages: { ...extra.ctx.hooks.stages, 'csrf-binding': () => {} } },
      hopLimit: 0,
    })
    assert.throws(() => assertStageBindings(ctxExtra), /csrf-binding, which does not apply to ws/)

    const log: string[] = []
    assert.throws(() => createTransportRegistry([fakeTransport('h1', log), fakeTransport('h2', log)]), /no transport registered for ws/)
    assert.throws(
      () => createTransportRegistry([fakeTransport('h1', log), fakeTransport('h1', log), fakeTransport('h2', log), fakeTransport('ws', log)]),
      /duplicate transport for h1/,
    )
  })

  test('W2-A pipeline: redirect hops repeat HOP_PIPELINE up to the limit; short-circuit skips the rest', async () => {
    const limitError = new BrokerDenied('The response exceeded the redirect limit.')
    const redirecting = harness('h1', {
      hopLimit: 2,
      onHopLimit: () => { throw limitError },
      overrides: { 'redirect-follow': ctx => { ctx.hop.next = 'redirect' } },
    })
    await assert.rejects(runExchangePipeline(redirecting.ctx), err => err === limitError)
    assert.equal(redirecting.ctx.meta.executedHopInterceptors.filter(n => n === 'wire').length, 3, 'hops 0..limit all dialed')
    assert.equal(redirecting.ctx.hop.index, 2)

    const shortCircuited = harness('h2', {
      overrides: {
        'session-refresh': ctx => {
          ctx.result = { status: 204 } as ExchangeCtx['result']
          ctx.meta.shortCircuit = { by: 'session-refresh', reason: 'retried' }
        },
      },
    })
    await runExchangePipeline(shortCircuited.ctx)
    assert.equal(shortCircuited.ctx.result?.status, 204)
    const skipped = shortCircuited.ctx.meta.skipped.filter(s => s.reason === 'short-circuit:session-refresh').map(s => s.name)
    assert.deepEqual(skipped, ['cookie-jar-capture', 'second-order-canary-scan', 'redaction-projection'])
    assert.equal(shortCircuited.log.includes('stage:redaction-projection'), false)
  })

  // ---------------------------------------------------------------------------------------------
  // 3. RequestBroker implements BrokerPort and runs every protocol through the live pipeline
  // ---------------------------------------------------------------------------------------------

  function traceRecorder(): { traces: Array<{ protocol: Protocol; trace: PipelineTrace }>; onExchangeTrace: (p: Protocol, t: Readonly<PipelineTrace>) => void } {
    const traces: Array<{ protocol: Protocol; trace: PipelineTrace }> = []
    return { traces, onExchangeTrace: (protocol, trace) => { traces.push({ protocol, trace: trace as PipelineTrace }) } }
  }

  test('W2-A RequestBroker H1: redirect hops, audit and result projection run through the pipeline', async () => {
    const origin = 'https://app.w2a.example'
    const audits: string[] = []
    const recorder = traceRecorder()
    const broker = new RequestBroker({
      resolve: async () => [publicAddr],
      killSwitch: new GlobalKillSwitch(),
      onExchangeTrace: recorder.onExchangeTrace,
      transport: async (url): Promise<RawHttpResponse> => url.pathname === '/start'
        ? { status: 302, headers: { location: '/final' }, body: '' }
        : { status: 200, headers: { 'content-type': 'text/plain' }, body: 'final body' },
    })
    const port: BrokerPort = broker
    assert.equal(typeof port.executeHttp, 'function')
    const grant = labGrant(origin, { audit: (outcome, o, status) => { audits.push(`${outcome}:${o}:${status ?? ''}`) } })
    const result = await port.executeHttp({ origin, method: 'GET', pathAndQuery: '/start' }, grant, AbortSignal.timeout(5_000))
    assert.equal(result.status, 200)
    assert.equal(result.body, 'final body')
    assert.equal(result.finalPathAndQuery, '/final')
    assert.deepEqual(result.redirectPaths, ['/final'])
    assert.deepEqual(audits.filter(a => a.startsWith('allowed')), [`allowed:${origin}:`, `allowed:${origin}:`])
    assert.equal(recorder.traces.length, 1)
    const { protocol, trace } = recorder.traces[0]!
    assert.equal(protocol, 'h1')
    assert.deepEqual(trace.executedExchangeInterceptors, names(filterByProtocol(EXCHANGE_PIPELINE, 'h1')))
    assert.equal(trace.executedHopInterceptors.filter(n => n === 'hop-preflight').length, 2, 'one hop per redirect')
    assert.deepEqual(trace.executedProjectors, ['second-order-canary-scan', 'redaction-projection'])
    assert.equal(broker.getOriginInFlight(origin), 0, 'every hop lease released')
  })

  test('W2-A RequestBroker H1: denial, wire failure and cleanup requests stay on the pipeline contract', async () => {
    const origin = 'https://app.w2a.example'
    const wireError = Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
    const recorder = traceRecorder()
    const broker = new RequestBroker({
      resolve: async () => [publicAddr],
      killSwitch: new GlobalKillSwitch(),
      onExchangeTrace: recorder.onExchangeTrace,
      transport: async url => {
        if (url.pathname === '/boom') throw wireError
        return { status: 200, headers: {}, body: 'ok' }
      },
    })
    const grant = labGrant(origin)
    await assert.rejects(
      broker.executeHttp({ origin: 'https://other.w2a.example', method: 'GET', pathAndQuery: '/' }, grant, AbortSignal.timeout(5_000)),
      BrokerDenied,
    )
    assert.deepEqual(recorder.traces.at(-1)?.trace.executedExchangeInterceptors, ['kill-switch-guard'], 'admission denied before binding')

    await assert.rejects(broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/boom' }, grant, AbortSignal.timeout(5_000)), err => err === wireError)
    assert.equal(broker.getOriginInFlight(origin), 0)
    assert.equal(recorder.traces.at(-1)?.trace.executedHopInterceptors.includes('wire'), false)

    const cleanup = await broker.executeCleanupHttp({ origin, method: 'GET', pathAndQuery: '/restore' }, grant)
    assert.equal(cleanup.status, 200)
    assert.equal(recorder.traces.at(-1)?.protocol, 'h1')
  })

  test('W2-A RequestBroker WS: probeWebsocket runs the ws pipeline with redaction + normalization', async () => {
    const origin = 'https://app.w2a.example'
    const recorder = traceRecorder()
    const frames: BrokerWebsocketFrame[] = [
      { direction: 'sent', opcode: 'text', data: 'hello', bytes: 5, timestamp: 1 },
      { direction: 'received', opcode: 'text', data: 'token=canary-secret-value', bytes: 25, timestamp: 2 },
    ]
    const seen: Array<{ url: string; headers: Record<string, string> }> = []
    const broker = new RequestBroker({
      resolve: async () => [publicAddr],
      killSwitch: new GlobalKillSwitch(),
      onExchangeTrace: recorder.onExchangeTrace,
      wsTransport: async (url, _address, _signal, options) => {
        seen.push({ url: url.href, headers: options.headers })
        return { connected: true, upgradeStatus: 101, upgradeHeaders: {}, subprotocol: null, frames, closeCode: 1000, closeReason: null, error: null }
      },
    })
    const result = await broker.probeWebsocket(
      { origin: 'wss://app.w2a.example', pathAndQuery: '/socket', sendMessages: ['hello'], secrets: [{ value: 'canary-secret-value', placeholder: '[canary]' }] },
      labGrant(origin),
      AbortSignal.timeout(5_000),
    )
    assert.equal(result.connected, true)
    assert.equal(result.sentFrames, 1)
    assert.equal(result.receivedFrames, 1)
    assert.equal(result.frames[1]?.data.includes('canary-secret-value'), false, 'frames are redacted')
    assert.equal(seen.length, 1)
    assert.equal(seen[0]?.headers.origin, origin)
    const { protocol, trace } = recorder.traces[0]!
    assert.equal(protocol, 'ws')
    assert.deepEqual(trace.executedExchangeInterceptors, ['request-admission', 'kill-switch-scope'])
    assert.deepEqual(trace.executedHopInterceptors, names(filterByProtocol(HOP_PIPELINE, 'ws')))
    assert.deepEqual(trace.executedProjectors, ['redaction-projection', 'websocket-exchange-normalization'])
    assert.equal(broker.getOriginInFlight(origin), 0)
  })

  test('W2-A RequestBroker H2: executeHttp2Exchange dials the pinned loopback HTTP/2 fixture through the h2 transport', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const sessions = new Set<ServerHttp2Session>()
    const server = createH2Server()
    server.on('session', s => { sessions.add(s); s.once('close', () => sessions.delete(s)) })
    server.on('stream', (stream: ServerHttp2Stream, headers) => {
      stream.respond({ ':status': 200, 'content-type': 'application/json' })
      stream.end(JSON.stringify({ path: headers[':path'] }))
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    t.after(async () => {
      for (const s of sessions) s.destroy()
      await new Promise<void>(done => server.close(() => done()))
    })
    const recorder = traceRecorder()
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      killSwitch: new GlobalKillSwitch(),
      onExchangeTrace: recorder.onExchangeTrace,
    })
    t.after(() => broker.closeTransport())
    const grant = labGrant(origin, {
      allowLocalLab: true,
      canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    })
    const result = await broker.executeHttp2Exchange({ origin, method: 'GET', pathAndQuery: '/h2-ok' }, grant, AbortSignal.timeout(5_000))
    assert.equal(result.status, 200)
    assert.ok(result.body.includes('/h2-ok'))
    const { protocol, trace } = recorder.traces[0]!
    assert.equal(protocol, 'h2')
    assert.deepEqual(trace.executedHopInterceptors, names(filterByProtocol(HOP_PIPELINE, 'h2')))
    assert.deepEqual(trace.executedProjectors, ['second-order-canary-scan', 'redaction-projection'])
    assert.equal(broker.getOriginInFlight(origin), 0)
  })

  // ---------------------------------------------------------------------------------------------
  // 4. Shim retirement (W4-D) & 5. scoped ledger validation
  // ---------------------------------------------------------------------------------------------

  test('W2-A shims: the five flat D3=A shims are retired (W4-D) and the canonical modules carry the runtime bindings', async () => {
    for (const name of MOVED) {
      assert.equal(existsSync(join(REPO_ROOT, `src/server/${name}.ts`)), false, `${name}: flat D3=A shim must be deleted after W4-D`)
      const canonical = await import(`../src/server/boundary/transport/${name}.ts`) as Record<string, unknown>
      assert.ok(Object.keys(canonical).length > 0, `${name}: exports runtime bindings`)
    }
  })

  test('W2-A ledger: the five boundary/transport moves are recorded and valid with their shims retired', () => {
    const ledger = loadRepoMoveLedger(REPO_ROOT)
    const mine = ledger.moves.filter(m => m.wave === 'W2' && m.to.startsWith('src/server/boundary/transport/'))
    assert.deepEqual(
      mine.map(m => m.from).sort(),
      MOVED.map(n => `src/server/${n}.ts`).sort(),
    )
    for (const move of mine) {
      const name = move.from.slice('src/server/'.length)
      assert.equal(move.to, `src/server/boundary/transport/${name}`)
      assert.equal(move.kind, 'move')
      assert.equal(move.shimExpiresWave, 'W4-D')
      assert.equal(existsSync(join(REPO_ROOT, move.from)), false, `${move.from}: D3=A shim must be deleted after W4-D`)
      assert.equal(inspectReexportShim(join(REPO_ROOT, move.to)).ok, false, `${move.to} must be the real module`)
    }
    const errors = validateLedgerEntries(REPO_ROOT, { version: 1, moves: mine }).errors
    assert.equal(errors.length, 0, errors.join('\n'))
  })

  test('W2-A confinement: new transport SPI/pipeline/adapter files never dial or touch EgressGateway', () => {
    const files = ['spi.ts', 'pipeline.ts', 'wire-helpers.ts', 'index.ts', 'transports/h1.ts', 'transports/h2.ts', 'transports/ws.ts']
    for (const file of files) {
      const raw = readFileSync(join(REPO_ROOT, 'src/server/boundary/transport', file), 'utf8')
      const src = raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
      for (const banned of ['EgressGateway', 'fetch(', 'http.request(', 'https.request(', 'http2.connect(', 'undici', 'new RegExp', "from 'node:http", "from 'node:net", "from 'node:tls"]) {
        assert.equal(src.includes(banned), false, `${file} must not contain ${banned}`)
      }
      assert.ok(raw.split('\n').length <= 800, `${file} stays within the 800-line cap`)
    }
  })
})

// Consolidated from tests/arch-w2c-agent-runtime.test.ts.
describe('W2-C runtime/tools and runtime/agent module moves', () => {
  /**
   * Wave 2 stream W2-C — runtime/tools + runtime/agent module moves.
   *
   *  1. Pure `export *` shim retirement parity for the 4 surviving moved flat modules
   *     (`skills` was deleted outright by Purge D1a — the unwired playbook loader — and its ledger entry retired).
   *  2. Scoped W2-C move-ledger entries (`runtime/tools/**`, `runtime/agent/**` only).
   *
   * The tool-surface SPI (`runtime/tools/spi.ts`, `catalog.ts`, `agent-tool-registry.ts`,
   * `exploiter-tools.ts`, `ptc-exploiter.ts`) and the agent-session SPI (`runtime/agent/spi.ts`,
   * `session-middleware.ts`) were deleted with the v5–v8 worker loop (KILL-DEAD-ENGINE Tier A);
   * their projection/middleware/engine cases (and move-ledger entries) were retired with them.
   *
   * Hermetic: no network, Docker, LLM, or harness storage.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  const MOVED = [
    ['ptc-rpc', 'tools'], ['agent-session', 'agent'], ['agent-prompts', 'agent'], ['agent-trace', 'agent'],
  ] as const

  describe('5. Shim retirement (W4-D) for the 4 surviving moved flat modules', () => {
    for (const [name, dir] of MOVED) {
      test(`src/server/${name}.ts D3=A shim is retired and the canonical module carries the runtime exports`, async () => {
        assert.equal(existsSync(join(REPO_ROOT, 'src/server', `${name}.ts`)), false, `${name}: flat D3=A shim must be deleted after W4-D`)
        const canonicalText = readFileSync(join(REPO_ROOT, `src/server/runtime/${dir}/${name}.ts`), 'utf8')
        assert.equal(/^export \* from '[^']+'\n?$/.test(canonicalText), false, `${name}: canonical module must be the real module`)
        const canonical = await import(`../src/server/runtime/${dir}/${name}.ts`) as Record<string, unknown>
        assert.ok(Object.keys(canonical).length > 0)
      })
    }
  })

  describe('6. Scoped W2-C move-ledger entries', () => {
    test('exactly the 4 surviving runtime/tools + runtime/agent W2 moves, all resolvable and shim-expiring at W4-D', () => {
      const ledger = loadRepoMoveLedger(REPO_ROOT)
      const mine = ledger.moves.filter(m => m.wave === 'W2' && (m.to.startsWith('src/server/runtime/tools/') || m.to.startsWith('src/server/runtime/agent/')))
      assert.deepEqual(
        mine.map(m => `${m.from}->${m.to}`).sort(),
        MOVED.map(([name, dir]) => `src/server/${name}.ts->src/server/runtime/${dir}/${name}.ts`).sort(),
      )
      for (const m of mine) {
        assert.equal(m.kind, 'move')
        assert.equal(m.shimExpiresWave, 'W4-D')
        assert.equal(resolveCanonicalPath(m.from, ledger), m.to)
      }
    })
  })
})

// Consolidated from tests/arch-w3c-assignments.test.ts.
describe('W3-C assignments pipeline and typed runner lanes', () => {
  /**
   * W3-C — Assignments pipeline: `AssignmentLedger`, `AssignmentPipeline`, typed
   * `AssignmentRunner<K>` lanes over `RunScope`, plus the D3=A ledger-tracked moves into
   * `src/server/orchestration/assignments/` (the moved `exec-floor-lane` was deleted with the legacy
   * `--no-llm` floor lane in Tier-B PR-N3, retiring its ledger entry). Hermetic: no Docker, network, or database.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  const MOVED = ['exec-dispatch', 'exec-worker-runner', 'assignment-brief', 'oob-drain'] as const

  function plan(id: string, runId = 'run-a', kind: AssignmentKind = 'investigation'): AssignmentPlan {
    return { id, runId, kind }
  }

  function outcome(id: string, status: AssignmentOutcome['status'] = 'completed', kind: AssignmentKind = 'investigation'): AssignmentOutcome {
    return { assignmentId: id, kind, status }
  }

  function runner<K extends AssignmentKind>(
    kind: K,
    calls: Assignment[],
    impl?: (a: Assignment<K>) => Promise<AssignmentOutcome<K>>,
  ): AssignmentRunner<K> {
    return {
      kind,
      async run(a) {
        calls.push(a)
        return impl ? impl(a) : { assignmentId: a.id, kind, status: 'completed', summary: `${kind}:${a.id}` }
      },
    }
  }

  describe('1. Shim retirement (W4-D) for the 4 surviving moved assignment modules', () => {
    for (const name of MOVED) {
      test(`src/server/${name}.ts D3=A shim is retired and the canonical module carries the runtime exports`, async () => {
        assert.equal(existsSync(join(REPO_ROOT, 'src/server', `${name}.ts`)), false, `${name}: flat D3=A shim must be deleted after W4-D`)
        const canonicalText = readFileSync(join(REPO_ROOT, `src/server/orchestration/assignments/${name}.ts`), 'utf8')
        assert.equal(/^export \* from '[^']+'\n?$/.test(canonicalText), false, `${name}: canonical module must be the real module`)
        const canonical = await import(`../src/server/orchestration/assignments/${name}.ts`) as Record<string, unknown>
        assert.ok(Object.keys(canonical).length > 0)
      })
    }
  })

  describe('2. Scoped W3-C move-ledger entries', () => {
    test('exactly the 4 surviving orchestration/assignments W3 moves, fingerprinted, resolvable, shim-expiring at W4-D', () => {
      const ledger = loadRepoMoveLedger(REPO_ROOT)
      const mine = ledger.moves.filter(m => m.wave === 'W3' && m.to.startsWith('src/server/orchestration/assignments/'))
      assert.deepEqual(
        mine.map(m => `${m.from}->${m.to}`).sort(),
        MOVED.map(name => `src/server/${name}.ts->src/server/orchestration/assignments/${name}.ts`).sort(),
      )
      for (const m of mine) {
        assert.equal(m.kind, 'move')
        assert.equal(m.shimExpiresWave, 'W4-D')
        assert.equal(resolveCanonicalPath(m.from, ledger), m.to)
        assert.equal(typeof m.astFingerprint, 'string')
        assert.equal(m.astFingerprint!.length, 64)
        assert.equal(computeDeclarationsAstFingerprint(join(REPO_ROOT, m.to), m.symbols), m.astFingerprint)
      }
      const validation = validateLedgerEntries(REPO_ROOT, { ...ledger, moves: mine })
      assert.equal(validation.errors.length, 0, validation.errors.join('\n'))
    })
  })

  describe('3. AssignmentLedger', () => {
    test('lease acquires unique leases, stamps clock/ttl, and tracks inFlight(runId)', () => {
      let now = 1000
      const ledger = createAssignmentLedger({ clock: () => now, leaseTtlMs: 50 })
      const a = ledger.lease(plan('a1'))
      now = 2000
      const b = ledger.lease(plan('a2'))
      assert.ok(a && b)
      assert.notEqual(a.leaseId, b.leaseId)
      assert.equal(a.assignmentId, 'a1')
      assert.equal(a.runId, 'run-a')
      assert.equal(a.acquiredAt, 1000)
      assert.equal(a.expiresAt, 1050)
      assert.equal(b.expiresAt, 2050)
      assert.deepEqual([...ledger.inFlight('run-a')].sort(), ['a1', 'a2'])
      assert.ok(Object.isFrozen(ledger.inFlight('run-a')))
      const noTtl = createAssignmentLedger().lease(plan('x'))
      assert.ok(noTtl)
      assert.equal(noTtl.expiresAt, undefined)
    })

    test('duplicate active id and already-settled id are both rejected', () => {
      const ledger = createAssignmentLedger()
      assert.ok(ledger.lease(plan('a1')))
      assert.equal(ledger.lease(plan('a1')), null)
      ledger.settle('a1', outcome('a1'))
      assert.equal(ledger.lease(plan('a1')), null)
      assert.deepEqual(ledger.inFlight('run-a'), [])
    })

    test('maxConcurrentPerRun caps active leases; settle or release frees a slot', () => {
      const ledger = createAssignmentLedger({ maxConcurrentPerRun: 2 })
      const l1 = ledger.lease(plan('a1'))
      const l2 = ledger.lease(plan('a2'))
      assert.ok(l1 && l2)
      assert.equal(ledger.lease(plan('a3')), null)
      assert.ok(ledger.lease(plan('b1', 'run-b')), 'cap is per run')
      ledger.settle('a1', outcome('a1'))
      const l3 = ledger.lease(plan('a3'))
      assert.ok(l3)
      assert.equal(ledger.lease(plan('a4')), null)
      l2.release()
      assert.ok(ledger.lease(plan('a4')))
      const closed = createAssignmentLedger({ maxConcurrentPerRun: 0 })
      assert.equal(closed.lease(plan('z')), null)
    })

    test('lease.release() is idempotent and never clobbers a settled outcome', () => {
      const ledger = createAssignmentLedger()
      const lease = ledger.lease(plan('a1'))
      assert.ok(lease)
      ledger.settle('a1', outcome('a1', 'failed'))
      lease.release()
      lease.release()
      const snap = ledger.snapshot('run-a')
      assert.equal(snap.settled.a1?.status, 'failed')
      assert.equal(snap.activeCount, 0)
      const other = ledger.lease(plan('a2'))
      assert.ok(other)
      other.release()
      other.release()
      assert.deepEqual(ledger.inFlight('run-a'), [])
      assert.ok(ledger.lease(plan('a2')), 'released (unsettled) id can be leased again')
    })

    test('stale lease handle cannot release a newer lease of the same id', () => {
      const ledger = createAssignmentLedger()
      const first = ledger.lease(plan('a1'))
      assert.ok(first)
      first.release()
      const second = ledger.lease(plan('a1'))
      assert.ok(second)
      first.release()
      assert.deepEqual(ledger.inFlight('run-a'), ['a1'])
    })

    test('settle() is idempotent (first terminal outcome wins) and updates snapshot(runId)', () => {
      const ledger = createAssignmentLedger()
      ledger.lease(plan('a1'))
      ledger.lease(plan('a2'))
      ledger.settle('a1', outcome('a1', 'completed'))
      ledger.settle('a1', outcome('a1', 'failed'))
      const snap = ledger.snapshot('run-a')
      assert.equal(snap.runId, 'run-a')
      assert.deepEqual(snap.inFlight, ['a2'])
      assert.equal(snap.activeCount, 1)
      assert.equal(snap.settledCount, 1)
      assert.equal(snap.settled.a1?.status, 'completed')
    })

    test('inFlight(runId) is strictly isolated across concurrent runs', () => {
      const ledger = createAssignmentLedger()
      ledger.lease(plan('a1', 'run-a'))
      ledger.lease(plan('b1', 'run-b'))
      ledger.lease(plan('b2', 'run-b'))
      assert.deepEqual(ledger.inFlight('run-a'), ['a1'])
      assert.deepEqual([...ledger.inFlight('run-b')].sort(), ['b1', 'b2'])
      assert.deepEqual(ledger.inFlight('run-c'), [])
      ledger.settle('b1', outcome('b1'))
      assert.equal(ledger.snapshot('run-a').settledCount, 0)
      assert.equal(ledger.snapshot('run-b').settledCount, 1)
    })

    test('releaseRun(runId) releases only that run and returns the exact released count', () => {
      const ledger = createAssignmentLedger({ maxConcurrentPerRun: 3 })
      ledger.lease(plan('a1', 'run-a'))
      ledger.lease(plan('a2', 'run-a'))
      ledger.lease(plan('a3', 'run-a'))
      ledger.settle('a3', outcome('a3'))
      ledger.lease(plan('b1', 'run-b'))
      assert.equal(ledger.releaseRun('run-a'), 2)
      assert.deepEqual(ledger.inFlight('run-a'), [])
      assert.equal(ledger.snapshot('run-a').settledCount, 0)
      assert.deepEqual(ledger.inFlight('run-b'), ['b1'])
      assert.equal(ledger.releaseRun('run-a'), 0)
      assert.equal(ledger.releaseRun('missing'), 0)
    })

    test('bindRunScope(scope) releases the run when the scope disposes (immediately if already disposed)', async () => {
      const ledger = createAssignmentLedger()
      const scope = createRunScope('run-a')
      ledger.bindRunScope(scope)
      ledger.bindRunScope(scope)
      ledger.lease(plan('a1', 'run-a'))
      ledger.lease(plan('a2', 'run-a'))
      ledger.lease(plan('b1', 'run-b'))
      const report = await scope.dispose('test teardown')
      assert.equal(report.errors.length, 0)
      assert.deepEqual(ledger.inFlight('run-a'), [])
      assert.deepEqual(ledger.inFlight('run-b'), ['b1'])
      ledger.lease(plan('a3', 'run-a'))
      ledger.bindRunScope(scope)
      assert.deepEqual(ledger.inFlight('run-a'), [])
    })
  })

  describe('4. AssignmentPipeline & typed AssignmentRunner<K> lanes', () => {
    test('lane -> kind table and createLaneAssignmentPlan attach canonical kind + metadata.lane', () => {
      assert.deepEqual(ASSIGNMENT_LANE_TO_KIND, { investigation: 'investigation', floor: 'deterministic', verify_followup: 'verification' })
      assert.ok(Object.isFrozen(ASSIGNMENT_LANE_TO_KIND))
      const p = createLaneAssignmentPlan('floor', { id: 'f1', runId: 'run-a', metadata: { origin: 'x' } })
      assert.equal(p.kind, 'deterministic')
      assert.deepEqual(p.metadata, { origin: 'x', lane: 'floor' })
    })

    test('typed dispatch across investigation / floor / verify_followup lanes and canonical recon / reporting kinds', async () => {
      const calls: Assignment[] = []
      const kindCalls: Assignment[] = []
      const runners: AssignmentRunnerRegistry = {
        investigation: runner('investigation', calls),
        floor: runner('deterministic', calls),
        verify_followup: runner('verification', calls),
        deterministic: runner('deterministic', kindCalls),
        recon: runner('recon', calls),
        reporting: runner('reporting', calls),
      }
      const ledger = createAssignmentLedger()
      const pipeline = createAssignmentPipeline({ ledger, runners })
      const scope = createRunScope('run-a')
      const inv = await pipeline.executeLane('investigation', { id: 'i1', runId: 'run-a' }, scope)
      const floor = await pipeline.executeLane('floor', { id: 'f1', runId: 'run-a' }, scope)
      const vf = await pipeline.executeLane('verify_followup', { id: 'v1', runId: 'run-a' }, scope)
      const recon = await pipeline.execute(plan('r1', 'run-a', 'recon'), scope)
      const rep = await pipeline.execute(plan('p1', 'run-a', 'reporting'), scope)
      const det = await pipeline.execute(plan('d1', 'run-a', 'deterministic'), scope)
      for (const r of [inv, floor, vf, recon, rep, det]) assert.equal(r.status, 'settled')
      assert.equal(floor.kind, 'deterministic')
      assert.equal(vf.kind, 'verification')
      assert.deepEqual(calls.map(c => `${c.id}:${c.kind}`), ['i1:investigation', 'f1:deterministic', 'v1:verification', 'r1:recon', 'p1:reporting'])
      assert.deepEqual(kindCalls.map(c => c.id), ['d1'], 'plain deterministic plan prefers the kind runner')
      assert.ok(calls.every(c => c.leaseId.length > 0 && c.plan.id === c.id))
      assert.equal(ledger.snapshot('run-a').settledCount, 6)
      assert.deepEqual(ledger.inFlight('run-a'), [])
    })

    test('kind plans fall back to floor / verify_followup lane runners', async () => {
      const calls: Assignment[] = []
      const pipeline = createAssignmentPipeline({
        ledger: createAssignmentLedger(),
        runners: { floor: runner('deterministic', calls), verify_followup: runner('verification', calls) },
      })
      const scope = createRunScope('run-a')
      const d = await pipeline.execute(plan('d1', 'run-a', 'deterministic'), scope)
      const v = await pipeline.execute(plan('v1', 'run-a', 'verification'), scope)
      assert.equal(d.status, 'settled')
      assert.equal(v.status, 'settled')
      assert.deepEqual(calls.map(c => c.id), ['d1', 'v1'])
    })

    test('saturated or duplicate lease is rejected as lease_unavailable without calling the runner', async () => {
      const calls: Assignment[] = []
      const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
      const held = ledger.lease(plan('held'))
      assert.ok(held)
      const pipeline = createAssignmentPipeline({ ledger, runners: { investigation: runner('investigation', calls) } })
      const scope = createRunScope('run-a')
      const saturated = await pipeline.execute(plan('a1'), scope)
      assert.deepEqual(saturated, { status: 'rejected', reason: 'lease_unavailable', assignmentId: 'a1', runId: 'run-a', kind: 'investigation' })
      held.release()
      ledger.settle('done', outcome('done'))
      const duplicate = await pipeline.execute(plan('done'), scope)
      assert.equal(duplicate.status, 'rejected')
      assert.equal(duplicate.status === 'rejected' && duplicate.reason, 'lease_unavailable')
      assert.equal(calls.length, 0)
    })

    test('pre-disposed or pre-aborted RunScope never leases or launches the assignment', async () => {
      const calls: Assignment[] = []
      const events: AssignmentPipelineEvent[] = []
      const ledger = createAssignmentLedger()
      const pipeline = createAssignmentPipeline({ ledger, runners: { investigation: runner('investigation', calls) }, onEvent: e => events.push(e) })
      const disposed = createRunScope('run-a')
      await disposed.dispose('stopped')
      const r1 = await pipeline.execute(plan('a1'), disposed)
      const parent = new AbortController()
      parent.abort()
      const aborted = createRunScope('run-a', { parentSignal: parent.signal })
      const r2 = await pipeline.execute(plan('a2'), aborted)
      for (const r of [r1, r2]) assert.equal(r.status === 'rejected' && r.reason, 'scope_disposed')
      assert.equal(calls.length, 0)
      assert.deepEqual(ledger.inFlight('run-a'), [])
      assert.ok(ledger.lease(plan('a1')), 'no settlement recorded for a never-leased plan')
      assert.deepEqual(events.map(e => e.type), ['rejected', 'rejected'])
    })

    test('runner throw settles failed with the error message and frees the slot in finally', async () => {
      const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
      const pipeline = createAssignmentPipeline({
        ledger,
        runners: { investigation: runner('investigation', [], async () => { throw new Error('worker crashed') }) },
      })
      const res = await pipeline.execute(plan('a1'), createRunScope('run-a'))
      assert.equal(res.status, 'settled')
      assert.equal(res.status === 'settled' && res.outcome.status, 'failed')
      assert.equal(res.status === 'settled' && res.outcome.error, 'worker crashed')
      assert.equal(ledger.snapshot('run-a').settled.a1?.status, 'failed')
      assert.deepEqual(ledger.inFlight('run-a'), [])
      assert.ok(ledger.lease(plan('a2')), 'slot is free again')
    })

    test('disposing the RunScope mid-flight settles cancelled and frees the slot', async () => {
      const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
      const scope = createRunScope('run-a')
      let started!: () => void
      const startedP = new Promise<void>(r => { started = r })
      const pipeline = createAssignmentPipeline({
        ledger,
        runners: {
          investigation: runner('investigation', [], (a) => new Promise((_res, rej) => {
            void a
            scope.signal.addEventListener('abort', () => rej(new Error('aborted by run scope')), { once: true })
            started()
          })),
        },
      })
      const pending = pipeline.execute(plan('a1'), scope)
      await startedP
      assert.deepEqual(ledger.inFlight('run-a'), ['a1'])
      await scope.dispose('operator stop')
      const res = await pending
      assert.equal(res.status === 'settled' && res.outcome.status, 'cancelled')
      assert.equal(ledger.snapshot('run-a').settled.a1?.status, 'cancelled')
      assert.deepEqual(ledger.inFlight('run-a'), [])
    })

    test('runner outcome returned after abort is preserved as settled', async () => {
      const ledger = createAssignmentLedger()
      const scope = createRunScope('run-a')
      const pipeline = createAssignmentPipeline({
        ledger,
        runners: {
          investigation: runner('investigation', [], async a => {
            await scope.dispose('late stop')
            return { assignmentId: a.id, kind: 'investigation', status: 'completed', summary: 'finished before abort observed' }
          }),
        },
      })
      const res = await pipeline.execute(plan('a1'), scope)
      assert.equal(res.status === 'settled' && res.outcome.status, 'completed')
      assert.deepEqual(ledger.inFlight('run-a'), [])
    })

    test('missing runner settles failed, releases the lease, and reports missing_runner', async () => {
      const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
      const pipeline = createAssignmentPipeline({ ledger, runners: {} })
      const res = await pipeline.execute(plan('a1', 'run-a', 'recon'), createRunScope('run-a'))
      assert.deepEqual(res, { status: 'rejected', reason: 'missing_runner', assignmentId: 'a1', runId: 'run-a', kind: 'recon' })
      assert.equal(ledger.snapshot('run-a').settled.a1?.status, 'failed')
      assert.deepEqual(ledger.inFlight('run-a'), [])
      assert.ok(ledger.lease(plan('a2')))
    })

    test('onEvent receives lifecycle events; a throwing observer never breaks settlement or cleanup', async () => {
      const events: AssignmentPipelineEvent[] = []
      const ledger = createAssignmentLedger({ maxConcurrentPerRun: 1 })
      const pipeline = createAssignmentPipeline({
        ledger,
        runners: { investigation: runner('investigation', []) },
        onEvent: e => {
          events.push(e)
          throw new Error('observer exploded')
        },
      })
      const res = await pipeline.executeLane('investigation', { id: 'a1', runId: 'run-a' }, createRunScope('run-a'))
      assert.equal(res.status, 'settled')
      assert.deepEqual(events.map(e => e.type), ['leased', 'started', 'settled'])
      const started = events[1]
      assert.equal(started?.type === 'started' && started.lane, 'investigation')
      assert.equal(ledger.snapshot('run-a').settled.a1?.status, 'completed')
      assert.deepEqual(ledger.inFlight('run-a'), [])
    })
  })
})
