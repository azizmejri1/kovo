/**
 * Retest truth, effective-config, and composite parity-gate policy suite.
 *
 * Consolidates former per-ticket r2 files (retest-health truthfulness across the three retest engines,
 * engine-emitted effective_config with the Store write guard and worker identity, and the composite-terminal
 * parity resolver plus mandatory Parity-case gate). Each former file lives in its own `describe` block with
 * its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  computeEffectiveConfig,
  EffectiveConfigMismatchError,
  extractObservedEffectiveConfig,
} from '../scripts/bench-ledger.ts'
import { DEFAULT_WORKER_IMAGE, inspectDockerWorkerImage, resolveWorkerImageRef } from '../scripts/benchmark-backend.ts'
import {
  checkGitRepo,
  evaluateContractChange,
  evaluateParityGate,
  isConfirmationKernelFile,
  isParityCorpusFile,
  loadParityCorpusIds,
  parseParityCaseTrailers,
} from '../scripts/check-contract-change.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { deriveSignedTerminalOrigin, signHostRecord } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { resolveCompositeTerminalExchange } from '../src/server/composite-terminal.ts'
import { conventionalWordlistEnabled } from '../src/server/discovery/detectors/deterministic-engine.ts'
import { Execution } from '../src/server/execution.ts'
import {
  assessDeclarativeRetestHealth,
  assessRetestHealth,
  buildAgentScriptRetestInputs,
  classifyRetestHealth,
  isFixedEligibleFailureReason,
} from '../src/server/retest-health.ts'
import type { RetestFailureReason, RetestHealthAssessment } from '../src/server/retest-health.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type {
  VerifyScriptRequest,
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { InvariantError } from '../src/server/storage/store-session.ts'
import {
  classifyRetestHealth as engineClassifyRetestHealth,
  retestPersistedRecipe,
} from '../src/server/verify/floor/floor-recipe-engine.ts'
import {
  resolveCompositeTerminalExchange as execResolveCompositeTerminalExchange,
  inspectCompositeHostOrigin,
} from '../src/server/verify/inline/exec-verify.ts'
import type { HostRecordedExchangeView } from '../src/server/verify/inline/exec-verify.ts'
import {
  retestPersistedAgentScript,
  retestReplaySpec,
  runAgentScriptProof,
} from '../src/server/verify/replay/replay-verifier.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SDK_VERSION,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_TOKEN_NAME,
  VERIFY_SDK_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { KOVO_VERIFY_SDK_VERSION, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/r2-04-retest-truth.test.ts.
describe('retest truthfulness across floor, replay, and agent-script engines', () => {
  /**
   * R2-04: Retest truthfulness invariants across all three retest engines
   * (floor recipe engine, declarative replay verifier, and agent-script proof engine).
   *
   * Verifies:
   *   1. Shared `assessRetestHealth(baseline, probeArms, session)` and re-exported `classifyRetestHealth`
   *      enforce strict typed failure reasons (`claim_not_reproduced` is the ONLY reason eligible for `fixed`).
   *   2. `receipt_unbuildable`, `composite_stage_rejected`, `session_drifted`, `probe_unhealthy`, and
   *      `baseline_unhealthy` ALWAYS map to `inconclusive` (NEVER `dismissed` / `fixed`).
   *   3. `runAgentScriptProof` emits typed reasons instead of overloaded `oracle_failed`, and
   *      `retestPersistedAgentScript` gates `fixed` strictly on `assessRetestHealth(...)`.
   *   4. `retestReplaySpec` (declarative path) gates `fixed` on `assessRetestHealth(...)` + receipt
   *      buildability, and `!deterministicProofPassed` maps to `inconclusive` even when `controlPassed=true`.
   */

  function sha256(s: string): string {
    return createHash('sha256').update(s, 'utf8').digest('hex')
  }

  function makeAuthGrant(origin: string): Grant {
    const personas = new Map([
      ['owner_a', {
        id: 'p-owner-a',
        handle: 'owner_a',
        roleLabel: 'owner (tenant-a)',
        originAllowlist: [origin],
        authKind: 'bearer' as const,
        headerName: 'Authorization',
        secret: 'tok-owner-a',
        canaryMarkers: [],
      }],
      ['viewer_b', {
        id: 'p-viewer-b',
        handle: 'viewer_b',
        roleLabel: 'viewer (tenant-b)',
        originAllowlist: [origin],
        authKind: 'bearer' as const,
        headerName: 'Authorization',
        secret: 'tok-viewer-b',
        canaryMarkers: [],
      }],
      ['member_b', {
        id: 'p-member-b',
        handle: 'member_b',
        roleLabel: 'member (tenant-b)',
        originAllowlist: [origin],
        authKind: 'bearer' as const,
        headerName: 'Authorization',
        secret: 'tok-member-b',
        canaryMarkers: [],
      }],
    ])
    return makeLabGrant(origin, { tier: 3, personas })
  }

  async function rpcCall(
    socketPath: string,
    token: string,
    nonce: string,
    op: string,
    args: Record<string, unknown>,
  ): Promise<{ ok: boolean; result?: Record<string, unknown>; error?: string }> {
    const body = JSON.stringify({ op, args })
    return await new Promise((resolvePromise, rejectPromise) => {
      const req = httpRequest(
        {
          socketPath,
          path: '/rpc',
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(body),
            [VERIFY_RPC_HEADER]: token,
            [VERIFY_NONCE_HEADER]: nonce,
          },
        },
        res => {
          let data = ''
          res.setEncoding('utf8')
          res.on('data', chunk => { data += chunk })
          res.on('end', () => {
            try { resolvePromise(JSON.parse(data) as { ok: boolean; result?: Record<string, unknown>; error?: string }) }
            catch (err) { rejectPromise(err) }
          })
        },
      )
      req.on('error', rejectPromise)
      req.end(body)
    })
  }

  function makeFakeBackend(
    fn: (ctx: {
      req: VerifyScriptRequest
      nonce: string
      rpc: (op: string, args: Record<string, unknown>) => Promise<{ ok: boolean; result?: Record<string, unknown>; error?: string }>
    }) => Promise<VerifyScriptResult>,
  ): WorkerBackend {
    return {
      async run() { throw new Error('unused') },
      async verifyStaticAst() { throw new Error('unused') },
      async openSession(_id: string, _signal: AbortSignal, opts?: WorkerSessionOptions): Promise<WorkerSession> {
        const rpcDir = opts?.rpcMountDir ?? ''
        return {
          async stage() { throw new Error('unused') },
          async exec() { throw new Error('unused') },
          async analyze() { throw new Error('unused') },
          async sast() { throw new Error('unused') },
          async runScript() { throw new Error('unused') },
          async verifyStaticAst() { throw new Error('unused') },
          async verifyScript(req: VerifyScriptRequest): Promise<VerifyScriptResult> {
            const socketPath = join(rpcDir, VERIFY_RPC_SOCKET_NAME)
            const token = readFileSync(join(rpcDir, VERIFY_RPC_TOKEN_NAME), 'utf8').trim()
            const ctx = JSON.parse(readFileSync(join(rpcDir, VERIFY_RPC_CONTEXT_NAME), 'utf8')) as { nonce: string }
            const rpc = (op: string, args: Record<string, unknown>) => rpcCall(socketPath, token, ctx.nonce, op, args)
            return fn({ req, nonce: ctx.nonce, rpc })
          },
          async close() {},
        }
      },
    }
  }

  test('R2-04: floor-recipe-engine re-exports canonical classifyRetestHealth and assessRetestHealth enforces strict reason allowlist', () => {
    assert.equal(engineClassifyRetestHealth, classifyRetestHealth)
    assert.equal(isFixedEligibleFailureReason('claim_not_reproduced'), true)
    const forbiddenReasons: readonly RetestFailureReason[] = [
      'receipt_unbuildable',
      'composite_stage_rejected',
      'session_drifted',
      'probe_unhealthy',
      'baseline_unhealthy',
    ]
    for (const reason of forbiddenReasons) {
      assert.equal(isFixedEligibleFailureReason(reason), false, `${reason} must never be eligible for fixed`)
      const res = assessRetestHealth(
        { controlArms: [{ role: 'entitled', status: 200, authenticated: true }] },
        { arms: [{ role: 'probe', status: 403, authenticated: true }] },
        { failureReason: reason },
      )
      assert.equal(res.healthy, false, `assessRetestHealth must mark ${reason} unhealthy`)
      assert.equal(res.failureReason, reason)
    }

    // Healthy baseline + definitively denied probe + claim_not_reproduced -> healthy
    const clean = assessRetestHealth(
      {
        controlArms: [
          { role: 'entitled_read', status: 200, authenticated: true },
          { role: 'denied_control', status: 403, authenticated: true, expectDenied: true },
        ],
        accessBoundary: true,
        entitledControlPresent: true,
        entitledControlStatus: 200,
      },
      {
        arms: [{ role: 'probe_request', status: 403, authenticated: true }],
        requireDefinitiveDenial: true,
      },
      { failureReason: 'claim_not_reproduced' },
    )
    assert.equal(clean.healthy, true)
    assert.equal(clean.code, 'healthy')
    assert.equal(clean.failureReason, 'claim_not_reproduced')
  })

  test('R2-04: assessRetestHealth rejects deterministicProofPassed=false, 5xx/429/302 probes, and authenticated 401 on setup/control/probe', () => {
    const detFailed = assessDeclarativeRetestHealth(
      { kind: 'http_chain', category: 'bola', cwe: 'CWE-639', steps: [{ id: 'c', role: 'control' }, { id: 'p', role: 'probe' }] },
      {
        verdict: 'dismissed',
        outcome: { confirmed: false, controlPassed: true },
        evidencePayload: {
          steps: {
            c: { id: 'c', role: 'control', status: 200, personaHandle: 'owner_a' },
            p: { id: 'p', role: 'probe', status: 403, personaHandle: 'member_b' },
          },
        },
      },
      { deterministicProofPassed: false, proofFailureReason: 'Proof-of-execution check did not pass.', receiptBuildable: true },
    )
    assert.equal(detFailed.healthy, false)
    assert.equal(detFailed.failureReason, 'probe_unhealthy')

    // Setup 401 -> session_drifted
    const setupDrift = assessRetestHealth(
      {
        setupArms: [{ role: 'setup_auth', status: 401, authenticated: true }],
        controlArms: [{ role: 'ctl', status: 200, authenticated: true }],
      },
      { arms: [{ role: 'prb', status: 403, authenticated: true }] },
      {},
    )
    assert.equal(setupDrift.healthy, false)
    assert.equal(setupDrift.failureReason, 'session_drifted')

    // Control 401 -> session_drifted
    const ctlDrift = assessRetestHealth(
      { controlArms: [{ role: 'ctl', status: 401, authenticated: true, allowDenied: true }] },
      { arms: [{ role: 'prb', status: 403, authenticated: true }] },
      {},
    )
    assert.equal(ctlDrift.healthy, false)
    assert.equal(ctlDrift.failureReason, 'session_drifted')

    // Probe 500, 429, 302 -> probe_unhealthy
    for (const status of [500, 503, 429, 408, 302, 0] as const) {
      const res = assessRetestHealth(
        { controlArms: [{ role: 'ctl', status: 200, authenticated: true }] },
        { arms: [{ role: 'prb', status, authenticated: true }] },
        {},
      )
      assert.equal(res.healthy, false, `probe HTTP ${status} must be unhealthy`)
      assert.equal(res.failureReason, 'probe_unhealthy')
    }
  })

  test('R2-04: agent-script engine splits oracle_failed into typed reasons and maps unbuildable/composite/drifted to inconclusive, clean fix to fixed', async (t) => {
    let mode: 'unbuildable' | 'drifted' | 'probe_500' | 'clean_fix' = 'unbuildable'
    const server = createServer((req, res) => {
      req.resume()
      res.setHeader('content-type', 'application/json')
      const auth = req.headers.authorization ?? ''
      if (req.url === '/api/inbox/alert-1/read') {
        res.statusCode = 200
        res.end(JSON.stringify({ id: 'alert-1', read: true }))
        return
      }
      if (auth === 'Bearer tok-owner-a') {
        res.statusCode = 200
        res.end(JSON.stringify({ id: 'inv_1', owner_id: 'owner_a', tenant_id: 'tenant-a', email: 'a@tenant-a.example' }))
        return
      }
      if (auth === 'Bearer tok-viewer-b') {
        res.statusCode = 403
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }
      if (mode === 'drifted') {
        res.statusCode = 401
        res.end(JSON.stringify({ error: 'expired token' }))
        return
      }
      if (mode === 'probe_500') {
        res.statusCode = 500
        res.end(JSON.stringify({ error: 'internal server error' }))
        return
      }
      res.statusCode = 403
      res.end(JSON.stringify({ error: 'forbidden' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
    t.after(async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    })

    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant = makeAuthGrant(origin)

    const backend = makeFakeBackend(async ({ req, nonce, rpc }) => {
      if (mode === 'unbuildable') {
        const ctl = await rpc('http', { origin, method: 'POST', path: '/api/inbox/alert-1/read', persona: 'owner_a', sessionGroupRole: 'control', headers: { 'content-type': 'application/json' }, body: '{"read":true}' })
        const prb = await rpc('http', { origin, method: 'POST', path: '/api/inbox/alert-1/read', persona: 'member_b', sessionGroupRole: 'probe', headers: { 'content-type': 'application/json' }, body: '{"read":true}' })
        return {
          runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 5, timedOut: false,
          result: {
            nonce, title: 'Mutating boundary without readback',
            claims: [{ kind: 'boundary', boundaryClass: 'access', controlExchangeId: String(ctl.result!.exchangeId), probeExchangeId: String(prb.result!.exchangeId), resourceTenant: 'tenant-a' }],
          },
        }
      }
      const ctl = await rpc('http', { origin, method: 'GET', path: '/api/invoices/inv_1', persona: 'owner_a', sessionGroupRole: 'control' })
      const denied = await rpc('http', { origin, method: 'GET', path: '/api/invoices/inv_1', persona: 'viewer_b', sessionGroupRole: 'control' })
      const prb = await rpc('http', { origin, method: 'GET', path: '/api/invoices/inv_1', persona: 'member_b', sessionGroupRole: 'probe' })
      return {
        runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 5, timedOut: false,
        result: {
          nonce, title: 'Cross-tenant invoice read',
          claims: [{ kind: 'impact', impactClass: 'authorization', probeExchangeId: String(prb.result!.exchangeId), controlExchangeIds: [String(ctl.result!.exchangeId), String(denied.result!.exchangeId)], resourceTenant: 'tenant-a' }],
        },
      }
    })

    const script = '// r2-04 test script\nexport default async () => ({})\n'
    const envelope = {
      kind: 'agent_script' as const,
      runtime: 'ts' as const,
      script,
      scriptSha256: sha256(script),
      verdict: 'confirmed' as const,
      exchangeIds: ['orig-1'],
      vulnClass: 'bola',
      transcriptDigests: [],
      confirmedAt: Date.now(),
    }

    // (a) Unbuildable receipt -> runAgentScriptProof emits 'receipt_unbuildable', retest returns 'inconclusive'
    mode = 'unbuildable'
    const unbuildableProof = await runAgentScriptProof({
      script, runtime: 'ts', broker, grant, backend, runId: 'r204-u', assignmentId: 'a-u', targetOrigins: [origin], signal: AbortSignal.timeout(10_000),
    })
    assert.equal(unbuildableProof.verdict.confirmed, false)
    assert.equal(unbuildableProof.verdict.reason, 'receipt_unbuildable')
    const unbuildableRetest = await retestPersistedAgentScript(envelope, {
      spec: { origin, agentScript: envelope }, origin, broker, grant, backend, runId: 'r204-u2', assignmentId: 'a-u2', signal: AbortSignal.timeout(10_000),
    })
    assert.equal(unbuildableRetest.verdict, 'inconclusive')
    assert.equal(unbuildableRetest.replay.verdict, 'inconclusive')
    assert.equal((unbuildableRetest.replay.evidencePayload.retestHealth as RetestHealthAssessment).failureReason, 'receipt_unbuildable')

    // (b) Drifted session (401) -> runAgentScriptProof emits 'session_drifted', retest returns 'inconclusive'
    mode = 'drifted'
    const driftedProof = await runAgentScriptProof({
      script, runtime: 'ts', broker, grant, backend, runId: 'r204-d', assignmentId: 'a-d', targetOrigins: [origin], signal: AbortSignal.timeout(10_000),
    })
    assert.equal(driftedProof.verdict.reason, 'session_drifted')
    const driftedRetest = await retestPersistedAgentScript(envelope, {
      spec: { origin, agentScript: envelope }, origin, broker, grant, backend, runId: 'r204-d2', assignmentId: 'a-d2', signal: AbortSignal.timeout(10_000),
    })
    assert.equal(driftedRetest.verdict, 'inconclusive')
    assert.equal((driftedRetest.replay.evidencePayload.retestHealth as RetestHealthAssessment).failureReason, 'session_drifted')

    // (c) Probe 500 -> retest returns 'inconclusive' with probe_unhealthy (never fixed)
    mode = 'probe_500'
    const errRetest = await retestPersistedAgentScript(envelope, {
      spec: { origin, agentScript: envelope }, origin, broker, grant, backend, runId: 'r204-500', assignmentId: 'a-500', signal: AbortSignal.timeout(10_000),
    })
    assert.equal(errRetest.verdict, 'inconclusive')
    assert.equal((errRetest.replay.evidencePayload.retestHealth as RetestHealthAssessment).failureReason, 'probe_unhealthy')

    // (d) Genuine clean fix -> runAgentScriptProof emits 'claim_not_reproduced', retest returns 'fixed'
    mode = 'clean_fix'
    const cleanProof = await runAgentScriptProof({
      script, runtime: 'ts', broker, grant, backend, runId: 'r204-f', assignmentId: 'a-f', targetOrigins: [origin], signal: AbortSignal.timeout(10_000),
    })
    assert.equal(cleanProof.verdict.reason, 'claim_not_reproduced')
    const cleanRetest = await retestPersistedAgentScript(envelope, {
      spec: { origin, agentScript: envelope }, origin, broker, grant, backend, runId: 'r204-f2', assignmentId: 'a-f2', signal: AbortSignal.timeout(10_000),
    })
    assert.equal(cleanRetest.verdict, 'fixed', cleanRetest.replay.outcome.reason ?? '')
    assert.equal(cleanRetest.replay.verdict, 'dismissed')
    assert.equal((cleanRetest.replay.evidencePayload.retestHealth as RetestHealthAssessment).healthy, true)
    assert.equal((cleanRetest.replay.evidencePayload.retestHealth as RetestHealthAssessment).failureReason, 'claim_not_reproduced')

    // (e) Direct check: buildAgentScriptRetestInputs + assessRetestHealth rejects composite_stage_rejected
    const compInputs = buildAgentScriptRetestInputs({
      confirmed: false,
      verdictReason: 'composite_stage_rejected',
      verdictDetail: 'CompositeProofReceipt rejected at stage edge_binding',
      attempts: [{ exitCode: 0, signaturesValid: true, nonceMismatch: false, oraclePassed: false }],
      exchanges: [],
      compositeRejectedStage: 'edge_binding',
    })
    const compHealth = assessRetestHealth(compInputs.baseline, compInputs.probeArms, compInputs.session)
    assert.equal(compHealth.healthy, false)
    assert.equal(compHealth.failureReason, 'composite_stage_rejected')
  })

  test('R2-04: floor retestPersistedRecipe returns inconclusive with session_drifted on expired auth token and fixed on clean 403', async () => {
    const origin = 'http://127.0.0.1:4599'
    const grant = makeAuthGrant(origin)
    const runWith = async (statuses: readonly number[]) => {
      let idx = 0
      const broker = new RequestBroker({
        transport: async () => {
          const status = statuses[idx++] ?? 500
          return {
            status,
            headers: { 'content-type': 'application/json' },
            body: status === 200 ? '{"id":"inv_1","owner_id":"owner_a","email":"a@tenant-a.example"}' : '{"error":"nope"}',
          }
        },
      })
      return retestPersistedRecipe({
        envelope: {
          recipeId: 'access_boundary',
          args: {
            origin,
            method: 'GET',
            pathAndQuery: '/api/invoices/inv_1',
            vulnClass: 'bola',
            owner: { handle: 'owner_a', role: 'owner', tenant: 'tenant-a' },
            denied: { handle: 'viewer_b', role: 'viewer', tenant: 'tenant-b' },
            probe: { handle: 'member_b', role: 'member', tenant: 'tenant-b' },
          },
        },
        specKind: 'http_chain',
        vulnClass: 'bola',
        endpoint: '/api/invoices/inv_1',
        origin,
        broker,
        grant,
        signal: AbortSignal.timeout(5_000),
      })
    }

    const drifted = await runWith([200, 403, 401])
    assert.equal(drifted.verdict, 'inconclusive')
    assert.equal((drifted.replay.evidencePayload.retestHealth as RetestHealthAssessment).failureReason, 'session_drifted')

    const fixed = await runWith([200, 403, 403])
    assert.equal(fixed.verdict, 'fixed')
    assert.equal((fixed.replay.evidencePayload.retestHealth as RetestHealthAssessment).failureReason, 'claim_not_reproduced')
  })
})

// Consolidated from tests/r2-06-effective-cfg.test.ts.
describe('effective_config emission, wordlist default, and Store write guard', () => {
  /**
   * R2-06 vertical slice tests:
   *  1. `conventionalWordlistEnabled()` defaults OFF (`false`) and requires explicit opt-in.
   *  2. `Execution` emits ONE structured `run.effective_config` event near run start (with R2-23
   *     floor duration & request cap policy), and `computeEffectiveConfig` reads it and FAILS
   *     closed (`EffectiveConfigMismatchError`) whenever a caller-declared literal disagrees.
   *  3. Store refuses harness-built `verifiedInline` / `runtime_confirmed` without a verifier-issued
   *     receipt or authorized host `backingKind`.
   *  4. (retired) the `certify-v8` / `certify-phase1` provenance refusals were removed with the
   *     legacy standalone certifiers in Benchmarks v2 (Phase 1a / `b2-p2-retire-certify-v8`).
   *  5. `verify-rpc.ts` + `kovo_verify.ts` align on `kovo_verify/v8` and enforce the `hello` / header
   *     handshake (rejecting stale `v6-mvp` or mismatched versions, accepting matching `kovo_verify/v8`).
   *  6. `scripts/benchmark-backend.ts` resolves `KOVO_WORKER_IMAGE` identically to `LinuxWorkerBackend`
   *     and parses `kovo.worker.source_hash` / `kovo.worker.sdk_version` LABELs (matching `worker/Dockerfile`).
   *  7. `scripts/hillclimb-loop.sh` exits non-zero when the agentic leg is skipped (no Docker socket).
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')

  function makeSimpleSpec(origin: string, path = '/api/items/1'): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      origin,
      title: 'Synthetic differential verification fixture',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Synthetic test fixture.',
      impact: 'Cross-account data read.',
      remediation: 'Enforce ownership check.',
      recheckInstructions: 'Replay control and probe.',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "200", expected: "403" }',
      spaCatchallControl: false,
      steps: [
        { id: 'c1', role: 'control', description: 'Control', request: { origin, method: 'GET', pathAndQuery: path, followRedirects: false }, expectedStatus: 403 },
        { id: 'p1', role: 'probe', description: 'Probe', request: { origin, method: 'GET', pathAndQuery: path, followRedirects: false }, expectedStatus: 200 },
      ],
    }
  }

  function makeConfirmedFinding(id: string, origin: string, scopeRevision: number, replaySpecId: string): Finding {
    return {
      id,
      origin,
      title: 'Synthetic access boundary finding',
      status: 'confirmed',
      severity: 'high',
      reason: 'Control denied; probe succeeded.',
      remediation: 'Check ownership.',
      evidenceIds: [],
      scopeRevision,
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'Synthetic verification fixture.',
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
      replaySpecId,
    }
  }

  function sendRawRpc(
    socketPath: string,
    headers: Record<string, string>,
    payload: Record<string, unknown>,
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const data = JSON.stringify(payload)
    return new Promise((resolvePromise, reject) => {
      const req = httpRequest(
        {
          socketPath,
          path: '/rpc',
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'content-length': String(Buffer.byteLength(data)),
            ...headers,
          },
        },
        res => {
          const chunks: Buffer[] = []
          res.on('data', (c: Buffer) => chunks.push(c))
          res.on('end', () => {
            resolvePromise({
              status: res.statusCode ?? 0,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>,
            })
          })
        },
      )
      req.on('error', reject)
      req.end(data)
    })
  }

  describe('R2-06: wordlist default OFF, effective_config event, Store guard, worker identity & hillclimb', () => {
    test('1. conventionalWordlistEnabled() defaults OFF and requires explicit opt-in', () => {
      assert.equal(conventionalWordlistEnabled({}), false)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: '' }), false)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: '0' }), false)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: 'false' }), false)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: '1' }), true)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: 'true' }), true)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: 'on' }), true)
    })

    test('2. Execution emits run.effective_config once and computeEffectiveConfig fails closed on caller literal mismatch', async t => {
      const { storage } = makeStore(t, 'r2-06-effective-cfg-')
      const { runId } = await setupApprovedRun(storage, { budgetRequests: 400 })
      const engine = new Execution(storage, { deterministicOnly: true, maxDurationMs: 300_000 })
      t.after(async () => { await engine.stop() })
      // Invoke private tick/recorder by starting and waking once, then stopping cleanly.
      ;(engine as unknown as { ensureEffectiveConfigRecorded: (r: ReturnType<typeof storage.run>, p: unknown[]) => void })
        .ensureEffectiveConfigRecorded(storage.run(runId), [])
      // Calling a second time must be idempotent (only ONE event emitted).
      ;(engine as unknown as { ensureEffectiveConfigRecorded: (r: ReturnType<typeof storage.run>, p: unknown[]) => void })
        .ensureEffectiveConfigRecorded(storage.run(runId), [])

      const events = storage.eventsAfter(runId, 0, 200)
      const cfgEvents = events.filter(e => e.kind === 'run.effective_config')
      assert.equal(cfgEvents.length, 1, 'Execution must emit exactly one run.effective_config event per run')

      const observed = extractObservedEffectiveConfig(events)
      assert.ok(observed, 'extractObservedEffectiveConfig must parse the engine event')
      assert.equal(observed.deterministicOnly, true)
      assert.equal(observed.wordlistOn, false)
      assert.equal(observed.sdkVersion, VERIFY_RPC_SDK_VERSION)
      assert.equal(typeof observed.floorDurationMs, 'number')
      assert.equal(typeof observed.floorRequestCap, 'number')
      assert.equal(observed.floorPolicy, 'no_llm_240s')

      // Matching caller config succeeds and hashes observed fields.
      const ok = computeEffectiveConfig({
        observedEvents: events,
        deterministicOnly: true,
        wordlistOn: false,
        sdkVersion: VERIFY_RPC_SDK_VERSION,
        env: {},
      })
      assert.match(ok.effectiveConfigHash, /^[0-9a-f]{64}$/)
      assert.equal(ok.effectiveConfig.wordlistOn, false)
      assert.equal(ok.effectiveConfig.floorDurationMs, observed.floorDurationMs)

      // Caller literal disagreeing with observed event MUST throw EffectiveConfigMismatchError!
      assert.throws(
        () => computeEffectiveConfig({
          observedEvents: events,
          deterministicOnly: true,
          wordlistOn: true, // disagrees with observed wordlistOn=false!
          env: {},
        }),
        (err: unknown) => err instanceof EffectiveConfigMismatchError && err.mismatches.some(m => m.field === 'wordlistOn'),
      )
      assert.throws(
        () => computeEffectiveConfig({
          observedEvents: events,
          deterministicOnly: false, // disagrees with observed deterministicOnly=true!
          env: {},
        }),
        (err: unknown) => err instanceof EffectiveConfigMismatchError && err.mismatches.some(m => m.field === 'deterministicOnly'),
      )
      assert.throws(
        () => computeEffectiveConfig({
          observedEvents: events,
          sdkVersion: 'kovo_verify/v6-mvp', // disagrees with observed kovo_verify/v8!
          env: {},
        }),
        (err: unknown) => err instanceof EffectiveConfigMismatchError && err.mismatches.some(m => m.field === 'sdkVersion'),
      )
    })

    test('3. Store refuses harness-built verifiedInline & runtime_confirmed without receipt or authorized backingKind', async t => {
      const { storage } = makeStore(t, 'r2-06-store-guard-')
      const { runId } = await setupApprovedRun(storage, { budgetRequests: 300 })
      const run = storage.run(runId)
      const asset = run.candidates[0]!
      const origin = asset.origin
      const worker = storage.makeWorker(run, 'investigation', asset, 'Harness', 'Test harness guard')

      // (a) verifiedInline: true with no diff, no receipt, no backingKind -> MUST throw
      assert.throws(
        () => storage.createReplaySpec(run, worker, randomUUID(), makeSimpleSpec(origin), [origin], {
          verifiedInline: true,
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.unbacked_verified_inline',
      )

      // (b) verifiedInline: true tagged harness_assisted -> MUST throw
      assert.throws(
        () => storage.createReplaySpec(run, worker, randomUUID(), makeSimpleSpec(origin), [origin], {
          verifiedInline: true,
          backingKind: 'harness_assisted',
          lastVerificationDiff: { verdict: 'confirmed', controlPassed: true, stepStatuses: [], retriesRemaining: 0 },
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.harness_assisted_confirmation',
      )

      // (c) verifiedInline: true with requireReceiptOrBackingKind and bare self-built diff -> MUST throw
      assert.throws(
        () => storage.createReplaySpec(run, worker, randomUUID(), makeSimpleSpec(origin), [origin], {
          verifiedInline: true,
          requireReceiptOrBackingKind: true,
          lastVerificationDiff: { verdict: 'confirmed', controlPassed: true, stepStatuses: [], retriesRemaining: 0 },
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.unbacked_verified_inline',
      )

      // (d) upsertChainFinding with harness_assisted or requireReceiptOrBackingKind without receipt -> MUST throw
      const fid = randomUUID()
      const spec = storage.createReplaySpec(run, worker, fid, makeSimpleSpec(origin), [origin], {
        verifiedInline: true,
        backingKind: 'inline_verifier',
        lastVerificationDiff: { verdict: 'confirmed', controlPassed: true, stepStatuses: [], retriesRemaining: 0 },
      })
      assert.throws(
        () => storage.upsertChainFinding(run, asset.id, makeConfirmedFinding(fid, origin, run.scopeRevision, spec.id), spec.id, [origin], {
          backingKind: 'harness_assisted',
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.harness_assisted_confirmation',
      )
      assert.throws(
        () => storage.upsertChainFinding(run, asset.id, makeConfirmedFinding(fid, origin, run.scopeRevision, spec.id), spec.id, [origin], {
          requireReceiptOrBackingKind: true,
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.confirmation_evidence',
      )

      // (e) Verifier-issued confirmed ProofReceipt succeeds cleanly even under requireReceiptOrBackingKind
      const receiptFid = randomUUID()
      const receiptSpec = storage.createReplaySpec(run, worker, receiptFid, makeSimpleSpec(origin, '/api/items/9'), [origin], {
        verifiedInline: true,
        requireReceiptOrBackingKind: true,
        proof: {
          replaySpecId: '',
          findingId: receiptFid,
          verdict: 'confirmed',
          runtime: 'ts',
          scriptSha256: 'c'.repeat(64),
          artifactId: null,
          receipt: {
            receipt: {
              vulnClass: 'idor',
              target: { origin, method: 'GET', pathAndQuery: '/api/items/9' },
              exchangeIds: ['ex-1'],
              oobEventIds: [],
              browserTraceIds: [],
              claimedDelta: 'Cross-account read verified.',
            },
            verification: {
              confirmed: true,
              vulnClass: 'idor',
              rule: 'idor',
              reason: 'Verified.',
              observed: '200',
              expected: '403',
            },
          },
          createdAt: Date.now(),
        },
      })
      const saved = storage.upsertChainFinding(
        run, asset.id, makeConfirmedFinding(receiptFid, origin, run.scopeRevision, receiptSpec.id), receiptSpec.id, [origin],
        { requireReceiptOrBackingKind: true },
      )
      assert.equal(saved.status, 'confirmed')
    })

    test('5. verify-rpc.ts & kovo_verify.ts align on kovo_verify/v8 and enforce hello/header handshake', async t => {
      assert.equal(VERIFY_RPC_SDK_VERSION, 'kovo_verify/v8')
      assert.equal(KOVO_VERIFY_SDK_VERSION, VERIFY_RPC_SDK_VERSION)

      const grant: Grant = {
        canRead: () => true,
        audit: () => undefined,
        allowLocalLab: true,
        tier: 3,
        personas: new Map(),
        secrets: [],
      }
      const rpc = new VerifyRpcServer({
        broker: new RequestBroker(),
        grant,
        runId: 'run-handshake',
        assignmentId: 'assign-handshake',
        targetOrigins: ['http://127.0.0.1:9999'],
      })
      await rpc.start()
      t.after(async () => { await rpc.close() })

      // Raw hello with stale sdkVersion MUST be rejected (both in hello payload and header).
      const badHeader = await sendRawRpc(
        rpc.socketPath,
        {
          [VERIFY_RPC_HEADER]: rpc.token,
          [VERIFY_NONCE_HEADER]: rpc.nonce,
          [VERIFY_SDK_HEADER]: 'kovo_verify/v6-mvp',
        },
        { op: 'hello', args: { sdkVersion: VERIFY_RPC_SDK_VERSION } },
      )
      assert.equal(badHeader.status, 403)
      assert.equal(badHeader.body.ok, false)

      const badPayload = await sendRawRpc(
        rpc.socketPath,
        {
          [VERIFY_RPC_HEADER]: rpc.token,
          [VERIFY_NONCE_HEADER]: rpc.nonce,
          [VERIFY_SDK_HEADER]: VERIFY_RPC_SDK_VERSION,
        },
        { op: 'hello', args: { sdkVersion: 'kovo_verify/v6-mvp' } },
      )
      assert.equal(badPayload.status, 200)
      assert.equal(badPayload.body.ok, false)
      assert.match(String(badPayload.body.error), /SDK version mismatch/i)

      // Matching VerifyContext.hello() MUST succeed and return kovo_verify/v8.
      const verifyEnv = withEnv({
        [VERIFY_RPC_SOCKET_ENV]: rpc.socketPath,
        [VERIFY_RPC_TOKEN_ENV]: join(rpc.hostDir, 'token'),
        [VERIFY_RPC_CONTEXT_ENV]: join(rpc.hostDir, 'context.json'),
        [VERIFY_NONCE_ENV]: rpc.nonce,
      })
      try {
        const ctx = new VerifyContext()
        assert.equal(ctx.sdkVersion, VERIFY_RPC_SDK_VERSION)
        const hello = await ctx.hello()
        assert.equal(hello.sdkVersion, VERIFY_RPC_SDK_VERSION)
        assert.equal(hello.runId, 'run-handshake')
        await assert.rejects(() => ctx.hello('kovo_verify/v6-mvp'), /SDK version mismatch/i)
      } finally {
        verifyEnv[Symbol.dispose]()
      }
    })

    test('6. benchmark-backend resolves KOVO_WORKER_IMAGE and inspects LABELs matching worker/Dockerfile', async () => {
      assert.equal(resolveWorkerImageRef({}), DEFAULT_WORKER_IMAGE)
      assert.equal(resolveWorkerImageRef({ KOVO_WORKER_IMAGE: 'kovo-worker:custom-sha' }), 'kovo-worker:custom-sha')
      const inspected = await inspectDockerWorkerImage('kovo-worker:custom-sha', async (_file, args) => {
        if (args[0] === 'info') return { code: 0, stdout: '27.0.0\n', stderr: '' }
        assert.equal(args[args.length - 1], 'kovo-worker:custom-sha')
        return { code: 0, stdout: 'sha256:deadbeef0123\tabcdef123456\tkovo_verify/v8\n', stderr: '' }
      })
      assert.deepEqual(inspected, {
        imageRef: 'kovo-worker:custom-sha',
        imageId: 'sha256:deadbeef0123',
        sourceHash: 'abcdef123456',
        sdkVersion: 'kovo_verify/v8',
      })
      const dockerfile = readFileSync(join(REPO_ROOT, 'worker/Dockerfile'), 'utf8')
      assert.match(dockerfile, /ARG\s+KOVO_WORKER_SOURCE_HASH/)
      assert.match(dockerfile, /LABEL\s+[^\n]*kovo\.worker\.source_hash=/)
      assert.match(dockerfile, /kovo\.worker\.sdk_version=/)
    })

    test('7. hillclimb-loop.sh exits non-zero when agentic leg is skipped (docker unreachable)', t => {
      const tmp = mkdtempSync(join(tmpdir(), 'r2-06-hillclimb-'))
      t.after(() => rmSync(tmp, { recursive: true, force: true }))
      const fakeBin = join(tmp, 'bin')
      const outDir = join(tmp, 'out')
      writeFileSync(join(tmp, 'dummy'), '')
      // Create stub `docker` returning rc 1 and stub `npm` returning rc 0 so check leg is instant.
      spawnSync('mkdir', ['-p', fakeBin])
      const fakeDocker = join(fakeBin, 'docker')
      writeFileSync(fakeDocker, '#!/usr/bin/env bash\nexit 1\n')
      chmodSync(fakeDocker, 0o755)
      const fakeNpm = join(fakeBin, 'npm')
      writeFileSync(fakeNpm, '#!/usr/bin/env bash\necho ok\nexit 0\n')
      chmodSync(fakeNpm, 0o755)

      const res = spawnSync('bash', [join(REPO_ROOT, 'scripts/hillclimb-loop.sh'), '--smoke'], {
        cwd: REPO_ROOT,
        env: {
          ...process.env,
          PATH: `${fakeBin}:${process.env.PATH ?? ''}`,
          HILLCLIMB_SKIP_REALISTIC: '1',
          HILLCLIMB_OUT: outDir,
        },
        encoding: 'utf8',
      })
      assert.notEqual(res.status, 0, `expected non-zero exit when agentic leg is skipped; stdout=${res.stdout}`)
      const agenticRc = readFileSync(join(outDir, 'agentic.rc'), 'utf8').trim()
      assert.notEqual(agenticRc, '0')
      assert.match(readFileSync(join(outDir, 'agentic.log'), 'utf8'), /skipped/i)
    })

    test('8. LinuxWorkerBackend & Execution emit immutable workerImageId/workerSourceHash without mutable-tag fallback and expose isStopped', async t => {
      const fakeDockerRunner = async () => ''
      const expectedDigest = 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
      const expectedSourceHash = 'abcdef0123456789abcdef0123456789abcdef01'

      // (a) Explicit inspected digest/sourceHash flow cleanly into run.effective_config
      const backendWithIds = new LinuxWorkerBackend({
        image: 'kovo-worker:v4',
        imageId: expectedDigest,
        sourceHash: expectedSourceHash,
        dockerRunner: fakeDockerRunner,
      })
      assert.equal(backendWithIds.workerImage, 'kovo-worker:v4')
      assert.equal(backendWithIds.workerImageId, expectedDigest)
      assert.equal(backendWithIds.workerSourceHash, expectedSourceHash)

      const { storage: storageA } = makeStore(t, 'r2-06-worker-id-explicit-')
      const { runId: runIdA } = await setupApprovedRun(storageA, { budgetRequests: 400 })
      const engineA = new Execution(storageA, { deterministicOnly: true, backend: backendWithIds, maxDurationMs: 300_000 })
      assert.equal(engineA.isStopped, false, 'isStopped must be false before stop()')
      t.after(async () => { await engineA.stop() })
      ;(engineA as unknown as { ensureEffectiveConfigRecorded: (r: ReturnType<typeof storageA.run>, p: unknown[]) => void })
        .ensureEffectiveConfigRecorded(storageA.run(runIdA), [])

      const eventsA = storageA.eventsAfter(runIdA, 0, 200)
      const obsA = extractObservedEffectiveConfig(eventsA)
      assert.ok(obsA)
      assert.equal(obsA.workerImageId, expectedDigest)
      assert.equal(obsA.workerSourceHash, expectedSourceHash)
      const cfgA = computeEffectiveConfig({
        observedEvents: eventsA,
        deterministicOnly: true,
        wordlistOn: false,
        workerImageId: expectedDigest,
        workerSourceHash: expectedSourceHash,
        sdkVersion: VERIFY_RPC_SDK_VERSION,
        env: {},
      })
      assert.equal(cfgA.effectiveConfig.workerImageId, expectedDigest)
      assert.equal(cfgA.effectiveConfig.workerSourceHash, expectedSourceHash)

      // Mismatched digest still fails closed
      assert.throws(
        () => computeEffectiveConfig({
          observedEvents: eventsA,
          workerImageId: 'sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
          env: {},
        }),
        (err: unknown) => err instanceof EffectiveConfigMismatchError && err.mismatches.some(m => m.field === 'workerImageId'),
      )

      await engineA.stop()
      assert.equal(engineA.isStopped, true, 'isStopped must flip to true after stop()')

      // (b) Custom dockerRunner seam without imageId/sourceHash MUST return null (never mutable tag 'kovo-worker:v4')
      const backendNoIds = new LinuxWorkerBackend({
        image: 'kovo-worker:v4',
        dockerRunner: fakeDockerRunner,
      })
      assert.equal(backendNoIds.workerImage, 'kovo-worker:v4')
      assert.equal(backendNoIds.workerImageId, null, 'must never fabricate mutable tag as immutable workerImageId')
      assert.equal(backendNoIds.workerSourceHash, null)

      const { storage: storageB } = makeStore(t, 'r2-06-worker-id-null-')
      const { runId: runIdB } = await setupApprovedRun(storageB, { budgetRequests: 400 })
      const engineB = new Execution(storageB, { deterministicOnly: true, backend: backendNoIds, maxDurationMs: 300_000 })
      t.after(async () => { await engineB.stop() })
      ;(engineB as unknown as { ensureEffectiveConfigRecorded: (r: ReturnType<typeof storageB.run>, p: unknown[]) => void })
        .ensureEffectiveConfigRecorded(storageB.run(runIdB), [])

      const eventsB = storageB.eventsAfter(runIdB, 0, 200)
      const obsB = extractObservedEffectiveConfig(eventsB)
      assert.ok(obsB)
      assert.equal(obsB.workerImageId, null, 'run.effective_config must emit null, never mutable tag kovo-worker:v4')
      assert.equal(obsB.workerSourceHash, null)
      // Caller-supplied inspected digest must NOT clash with null observed workerImageId
      const cfgB = computeEffectiveConfig({
        observedEvents: eventsB,
        deterministicOnly: true,
        wordlistOn: false,
        workerImageId: expectedDigest,
        workerSourceHash: expectedSourceHash,
        sdkVersion: VERIFY_RPC_SDK_VERSION,
        env: {},
      })
      assert.equal(cfgB.effectiveConfig.workerImageId, expectedDigest)
    })
  })
})

// Consolidated from tests/r2-11-parity-gate.test.ts.
describe('composite-terminal parity resolver and mandatory Parity-case gate', () => {
  /**
   * R2-11 regression tests (`plans/claude_quality_2.md` §11):
   *  1. Canonical `src/server/composite-terminal.ts` resolver parity across `composite-receipt.ts`
   *     (`deriveSignedTerminalOrigin`) and `exec-verify.ts` (`resolveCompositeTerminalExchange` /
   *     `inspectCompositeHostOrigin`), including receipts omitting `terminalExchangeId`.
   *  2. Mandatory `Parity-case:` rule in `scripts/check-contract-change.ts` on confirmation-kernel
   *     diffs (unit tests + real temp git repo CLI tests).
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const CHECK_CONTRACT_TS = join(REPO_ROOT, 'scripts/check-contract-change.ts')
  const SIGNING_KEY = 'r2-11-unit-test-signing-key-123456'

  function makeTempGitRepo(t: { after: (fn: () => void) => void }, prefix: string): {
    repo: string
    git: (...args: string[]) => string
  } {
    const repo = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
    git('init', '-b', 'main')
    git('config', 'user.email', 'r211-test@example.invalid')
    git('config', 'user.name', 'R211 Tester')
    return { repo, git }
  }

  function makeTranscriptEntry(
    exchangeId: string,
    arm: 'control' | 'probe' | 'setup',
    status: number,
    origin?: string,
  ): HostTranscriptEntry {
    const base: HostTranscriptEntry = {
      exchangeId,
      ...(origin !== undefined ? { origin } : {}),
      timestampMs: 1_700_000_000_000,
      actorPersona: 'member_a',
      cleanSession: true,
      step: {
        id: exchangeId,
        arm,
        method: 'GET',
        route: '/v1/exports/download',
        pathAndQuery: '/v1/exports/download',
        status,
        actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
        body: '{"ok":true}',
        responseHeaders: { 'content-type': 'application/json' },
      },
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  }

  function toView(e: HostTranscriptEntry): HostRecordedExchangeView {
    return {
      exchangeId: e.exchangeId,
      origin: e.origin ?? '',
      method: e.step.method,
      pathAndQuery: e.step.pathAndQuery ?? e.step.route ?? '',
      status: e.step.status,
      sessionRole: e.step.arm,
    }
  }

  // ============================================================================
  // 1. Canonical src/server/composite-terminal.ts resolver & cross-module parity
  // ============================================================================

  test('composite-terminal: deterministic precedence and exact parity between composite-receipt.ts and exec-verify.ts', () => {
    const originA = 'http://127.0.0.1:4510'
    const originB = 'http://127.0.0.1:4511'

    const ctrl = makeTranscriptEntry('ex_ctrl', 'control', 403, originA)
    const prbFail = makeTranscriptEntry('ex_prb_500', 'probe', 500, originA)
    const prbOk1 = makeTranscriptEntry('ex_prb_200_a', 'probe', 200, originA)
    const prbOk2 = makeTranscriptEntry('ex_prb_200_b', 'probe', 201, originB)
    const ctrlNoOrigin = makeTranscriptEntry('ex_ctrl_noorig', 'control', 200, '')
    const setupWithOrigin = makeTranscriptEntry('ex_setup_orig', 'setup', 200, originA)

    const makeReceipt = (exchangeIds: string[], terminalExchangeId?: string, declaredOrigin = originB): CompositeProofReceipt => ({
      chainId: 'r2-11-term-test',
      terminalVulnClass: 'bola',
      hops: [
        {
          hopId: 'hop_term',
          surface: 'http',
          target: { origin: declaredOrigin, method: 'GET', pathAndQuery: '/v1/exports/download' },
          exchangeIds,
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Terminal exchange resolution test.',
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_term',
        ...(terminalExchangeId ? { terminalExchangeId } : {}),
        claimedImpact: 'Terminal exchange resolution test.',
        summary: 'Terminal exchange resolution test.',
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    })

    const allEntries = [ctrl, prbFail, prbOk1, prbOk2, ctrlNoOrigin, setupWithOrigin]
    const viewMap = new Map(allEntries.map(e => [e.exchangeId, toView(e)]))

    // 1) Explicit terminalExchangeId wins over later probe 2xx.
    const explicitRec = makeReceipt(['ex_ctrl', 'ex_prb_200_a', 'ex_prb_200_b'], 'ex_prb_200_a', originA)
    assert.equal(resolveCompositeTerminalExchange(explicitRec, allEntries)?.exchangeId, 'ex_prb_200_a')
    assert.equal(execResolveCompositeTerminalExchange(explicitRec, viewMap)?.exchangeId, 'ex_prb_200_a')
    assert.equal(deriveSignedTerminalOrigin(explicitRec, allEntries), originA)

    // 2) Omitted terminalExchangeId selects the LAST 2xx probe exchange.
    const omittedRec = makeReceipt(['ex_ctrl', 'ex_prb_200_a', 'ex_prb_200_b', 'ex_prb_500'], undefined, originB)
    assert.equal(resolveCompositeTerminalExchange(omittedRec, allEntries)?.exchangeId, 'ex_prb_200_b')
    assert.equal(execResolveCompositeTerminalExchange(omittedRec, viewMap)?.exchangeId, 'ex_prb_200_b')
    assert.equal(deriveSignedTerminalOrigin(omittedRec, allEntries), originB)
    const inspected = inspectCompositeHostOrigin(omittedRec, viewMap)
    assert.equal(inspected.ok, true)
    if (inspected.ok) {
      assert.equal(inspected.origin, originB)
      assert.equal(inspected.terminalExchange.exchangeId, 'ex_prb_200_b')
    }

    // 3) No 2xx probe -> selects last probe exchange.
    const non2xxProbeRec = makeReceipt(['ex_ctrl', 'ex_prb_500'], undefined, originA)
    assert.equal(resolveCompositeTerminalExchange(non2xxProbeRec, allEntries)?.exchangeId, 'ex_prb_500')
    assert.equal(execResolveCompositeTerminalExchange(non2xxProbeRec, viewMap)?.exchangeId, 'ex_prb_500')

    // 4) No probe exchange -> selects last exchange with non-empty signed origin (resolving the old divergence!).
    const noProbeRec = makeReceipt(['ex_setup_orig', 'ex_ctrl_noorig'], undefined, originA)
    assert.equal(resolveCompositeTerminalExchange(noProbeRec, allEntries)?.exchangeId, 'ex_setup_orig')
    assert.equal(execResolveCompositeTerminalExchange(noProbeRec, viewMap)?.exchangeId, 'ex_setup_orig')
    assert.equal(deriveSignedTerminalOrigin(noProbeRec, allEntries), originA)
    const inspectedNoProbe = inspectCompositeHostOrigin(noProbeRec, viewMap)
    assert.equal(inspectedNoProbe.ok, true)
    if (inspectedNoProbe.ok) {
      assert.equal(inspectedNoProbe.origin, originA)
      assert.equal(inspectedNoProbe.terminalExchange.exchangeId, 'ex_setup_orig')
    }

    // 5) No exchange has origin -> returns last exchange deterministically and origin resolves to null.
    const emptyOriginRec = makeReceipt(['ex_ctrl_noorig'], undefined, originA)
    assert.equal(resolveCompositeTerminalExchange(emptyOriginRec, allEntries)?.exchangeId, 'ex_ctrl_noorig')
    assert.equal(deriveSignedTerminalOrigin(emptyOriginRec, allEntries), null)
    assert.equal(inspectCompositeHostOrigin(emptyOriginRec, viewMap).ok, false)
  })

  // ============================================================================
  // 2. Mandatory Parity-case: rule in scripts/check-contract-change.ts
  // ============================================================================

  test('check-contract-change identifies all confirmation-kernel files and loads checked-in parity corpus IDs', () => {
    const kernelFiles = [
      'src/server/kernel/floor/recipe-verdicts.ts',
      'src/server/kernel/floor/engine-verdicts.ts',
      'src/server/verify-claims.ts',
      'src/server/proof-receipt.ts',
      'src/server/composite-receipt.ts',
      'src/server/composite-terminal.ts',
      'src/server/oracle-invariants.ts',
      'src/server/kernel/receipts/composite-host.ts',
      'src/server/v8-oracle-families.ts',
      'src/server/v8-oracle-hydrate.ts',
      'src/server/kernel/support/structural-diff.ts',
      'src/server/kernel/support/signed-url-mint.ts',
      'src/server/kernel/receipts/composite-script.ts',
    ]
    for (const f of kernelFiles) {
      assert.equal(isConfirmationKernelFile(f), true, `expected ${f} to match confirmation-kernel classifier`)
    }
    // W4-A1: the live floor/replay runners (and their D3=A shims) are demoted out of the kernel.
    for (const f of [
      'src/server/replay-verifier.ts',
      'src/server/floor-recipes.ts',
      'src/server/floor-recipe-engine.ts',
      'src/server/verify/replay/replay-verifier.ts',
      'src/server/verify/floor/floor-recipes.ts',
      'src/server/verify/floor/floor-recipe-engine.ts',
      // W4-A3: the remaining verify I/O runners and their D3=A shims.
      'src/server/verify-rpc.ts',
      'src/server/verify-support.ts',
      'src/server/verify-runner.ts',
      'src/server/agent-script-proof.ts',
      'src/server/verify/rpc/verify-rpc.ts',
      'src/server/verify/script/verify-support.ts',
      'src/server/verify/script/verify-runner.ts',
      'src/server/verify/script/agent-script-proof.ts',
    ]) {
      assert.equal(isConfirmationKernelFile(f), false, `expected demoted runner ${f} outside the confirmation kernel`)
    }
    assert.equal(isConfirmationKernelFile('src/server/floor-recipe.test.ts'), false)
    assert.equal(isConfirmationKernelFile('src/server/ui-server.ts'), false)
    assert.equal(isConfirmationKernelFile('src/domain.ts'), false)

    assert.equal(isParityCorpusFile('tests/parity/corpus/boolean-differential-tp.json'), true)
    assert.equal(isParityCorpusFile('tests/parity/corpus/README.md'), false)
    assert.equal(isParityCorpusFile('tests/path-parity.test.ts'), false)

    const corpusIds = loadParityCorpusIds(REPO_ROOT)
    assert.ok(corpusIds.has('cross-tenant-bola-tp'))
    assert.ok(corpusIds.has('composite-no-terminal-id-tp'))
    assert.ok(corpusIds.has('boolean-integer-coercion-fp'))

    assert.deepEqual(
      parseParityCaseTrailers('fix kernel\n\nParity-case: composite-no-terminal-id-tp — exercises terminal fallback\nParity-case: boolean-differential-tp\n'),
      ['composite-no-terminal-id-tp', 'boolean-differential-tp'],
    )
  })

  test('evaluateParityGate / evaluateContractChange enforce corpus touch or valid existing Parity-case: <id> on kernel diffs', () => {
    const knownIds = new Set(['cross-tenant-bola-tp', 'composite-no-terminal-id-tp'])
    const kernelOnlyDiff = [
      'diff --git a/src/server/proof-receipt.ts b/src/server/proof-receipt.ts',
      '--- a/src/server/proof-receipt.ts',
      '+++ b/src/server/proof-receipt.ts',
      '@@ -100,3 +100,3 @@',
      '-  return false',
      '+  return true',
    ].join('\n')

    // 1) Missing corpus touch and missing Parity-case trailer -> FAIL in strict, WARN in warn mode.
    const failStrict = evaluateContractChange({
      diffText: kernelOnlyDiff,
      commitMessages: 'fix(receipt): tighten check\n',
      mode: 'strict',
      sourceLabel: 'test',
      knownParityCaseIds: knownIds,
    })
    assert.equal(failStrict.ok, false)
    assert.equal(failStrict.parity?.required, true)
    assert.equal(failStrict.parity?.ok, false)

    const warnDirty = evaluateParityGate({
      diffText: kernelOnlyDiff,
      commitMessages: '',
      mode: 'warn',
      knownParityCaseIds: knownIds,
    })
    assert.equal(warnDirty.ok, true)
    assert.equal(warnDirty.warned, true)

    // 2) Fabricated / nonexistent Parity-case ID -> FAIL closed!
    const invalidId = evaluateContractChange({
      diffText: kernelOnlyDiff,
      commitMessages: 'fix(receipt): tighten check\n\nParity-case: does-not-exist-in-corpus\n',
      mode: 'strict',
      sourceLabel: 'test',
      knownParityCaseIds: knownIds,
    })
    assert.equal(invalidId.ok, false)
    assert.deepEqual(invalidId.parity?.invalidParityCaseIds, ['does-not-exist-in-corpus'])

    // 3) Valid existing Parity-case ID -> PASS!
    const validId = evaluateContractChange({
      diffText: kernelOnlyDiff,
      commitMessages: 'fix(receipt): tighten check\n\nParity-case: composite-no-terminal-id-tp\n',
      mode: 'strict',
      sourceLabel: 'test',
      knownParityCaseIds: knownIds,
    })
    assert.equal(validId.ok, true)
    assert.deepEqual(validId.parity?.validParityCaseIds, ['composite-no-terminal-id-tp'])

    // 4) Diff touching tests/parity/corpus/*.json -> PASS without Parity-case trailer!
    const kernelPlusCorpusDiff = [
      kernelOnlyDiff,
      'diff --git a/tests/parity/corpus/new-case-tp.json b/tests/parity/corpus/new-case-tp.json',
      '--- /dev/null',
      '+++ b/tests/parity/corpus/new-case-tp.json',
      '@@ -0,0 +1,1 @@',
      '+{"id":"new-case-tp"}',
    ].join('\n')
    const corpusPass = evaluateContractChange({
      diffText: kernelPlusCorpusDiff,
      commitMessages: 'fix(receipt): add corpus case\n',
      mode: 'strict',
      sourceLabel: 'test',
      knownParityCaseIds: knownIds,
    })
    assert.equal(corpusPass.ok, true)
    assert.deepEqual(corpusPass.parity?.corpusFilesTouched, ['tests/parity/corpus/new-case-tp.json'])

    // 5) Deleting a corpus file must NOT satisfy the parity rule!
    const deletedCorpusDiff = [
      kernelOnlyDiff,
      'diff --git a/tests/parity/corpus/old-case.json b/tests/parity/corpus/old-case.json',
      '--- a/tests/parity/corpus/old-case.json',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-{"id":"old-case"}',
    ].join('\n')
    const deletedFail = evaluateParityGate({
      diffText: deletedCorpusDiff,
      commitMessages: 'delete corpus case\n',
      mode: 'strict',
      knownParityCaseIds: knownIds,
    })
    assert.equal(deletedFail.ok, false)
  })

  test('check-contract-change CLI enforces Parity-case: <id> on real temp git repo kernel commits', (t) => {
    const { repo, git } = makeTempGitRepo(t, 'r211-parity-cli-')
    mkdirSync(join(repo, 'src/server'), { recursive: true })
    mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })

    writeFileSync(join(repo, 'src/server/composite-terminal.ts'), 'export const v = 1\n')
    writeFileSync(
      join(repo, 'tests/parity/corpus/sample-case-tp.json'),
      JSON.stringify({ id: 'sample-case-tp' }) + '\n',
    )
    git('add', '.')
    git('commit', '-m', 'init')

    // Edit confirmation-kernel file without touching corpus and without Parity-case trailer -> CLI FAIL!
    writeFileSync(join(repo, 'src/server/composite-terminal.ts'), 'export const v = 2\n')
    git('add', 'src/server/composite-terminal.ts')
    git('commit', '-m', 'edit kernel without parity reference')

    const failNoTrailer = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
    assert.equal(failNoTrailer.status, 1, 'kernel commit without corpus diff or Parity-case must fail')
    assert.ok(failNoTrailer.stderr.includes('Parity-case:'))

    // Amend with nonexistent Parity-case ID -> CLI FAIL!
    git('commit', '--amend', '-m', 'edit kernel\n\nParity-case: fabricated-id-999')
    const failBadId = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
    assert.equal(failBadId.status, 1, 'nonexistent Parity-case ID must fail')
    assert.ok(failBadId.stderr.includes('fabricated-id-999'))

    // Amend with existing Parity-case ID -> CLI PASS!
    git('commit', '--amend', '-m', 'edit kernel\n\nParity-case: sample-case-tp')
    const passValidId = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
    assert.equal(passValidId.status, 0, `valid Parity-case ID must pass: ${passValidId.stderr}`)
    assert.ok(passValidId.stdout.includes('parity-gate'))
    assert.equal(checkGitRepo({ rootDir: repo, baseRef: 'HEAD~1' }).ok, true)
  })
})
