// @isolated: slow run-activity store/SQL parity fixtures and typed-retry worker sessions (~5s combined)
/**
 * Typed retry governance and derived run-activity runtime suite.
 *
 * Consolidates former per-ticket r3 files (typed failure codes with a single RetryGovernor, and the single
 * derived RunActivity with STEP_STATUS-driven report metrics, triage-aware confirmed parity, and the
 * exhaustiveness lint). Each former file lives in its own `describe` block with its original cases and
 * assertions unchanged.
 */

import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import ts from 'typescript'
import { checkExhaustiveSource, loadDefaultGuardedUnions, runExhaustiveCheck } from '../scripts/check-exhaustive.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { buildVerdict } from '../src/components/run/model.ts'
import type { Detail, FindingRow } from '../src/components/run/model.ts'
import { newProject, newRun } from '../src/domain.ts'
import type { Finding, InlineVerifyFeedback, ReportBody } from '../src/domain.ts'
import { projectRunFindings } from '../src/findings-view.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { reportHighlights } from '../src/report-summary.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { FindingCodec } from '../src/server/core/dedup/finding-codec.ts'
import { assessBooleanDifferential } from '../src/server/oracle-invariants.ts'
import { verifyReceipt } from '../src/server/proof-receipt.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { classifyAgentScriptOracleFailure, classifyRetestHealth } from '../src/server/retest-health.ts'
import type { RetestHealthAssessment } from '../src/server/retest-health.ts'
import {
  deriveBooleanRemediationCode,
  deriveImpactRemediationCode,
  isPositiveRemediationOracleCode,
  isTypedOracleRemediationCode,
} from '../src/server/retry-governor.ts'
import type { OracleFailureCode } from '../src/server/retry-governor.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  deriveRunActivity,
  isRunDeleteBlocked,
  isRunInProgress,
  summarizeReportChainSteps,
} from '../src/server/run-status.ts'
import {
  privateModelProfiles,
  recordProfileFailure,
  recordProfileSuccess,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { classifyProviderFailure, evaluateRoleProviderCircuit } from '../src/server/runtime/llm/provider.ts'
import {
  computeProviderRetryBackoffMs,
  defaultRetryGovernor,
  isRunWallClockExhausted,
  noteLatestProviderFailureForProfile,
  RetryGovernor,
  shouldRetryProviderTransport,
} from '../src/server/runtime/llm/retry-backoff.ts'
import type {
  VerifyScriptRequest,
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { buildSarifLog, exportReportSarif } from '../src/server/sarif-export.ts'
import { deleteProjectWithActiveGuard, deleteRunWithActiveGuard, Store } from '../src/server/store.ts'
import type { DeleteExecutionControl, DeleteLabControl } from '../src/server/store.ts'
import type { FloorRecipeExecution } from '../src/server/verify/floor/floor-recipes.ts'
import { retestPersistedAgentScript, runAgentScriptProof } from '../src/server/verify/replay/replay-verifier.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { chainStepStatuses, STEP_STATUS } from '../src/step-status.ts'
import { makeLabGrant, makeStore } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

// Consolidated from tests/r3-14-typed-retry.test.ts.
describe('typed failure codes and single RetryGovernor', () => {
  /**
   * R3-14: Host decisions switch on typed codes stored where they are produced,
   * and one RetryGovernor honours the run's budgets.
   *
   * Covers:
   *   2. Persisted typed `failureKind` next to `lastError` in `model-settings.ts` and
   *      typed-only `evaluateRoleProviderCircuit` in `provider.ts` — truncated/redacted
   *      auth & quota outages still trip `provider_paused` with zero `model_failure` cascade.
   *   3. Fail-safe default in `agent-script-proof.ts` / `classifyAgentScriptOracleFailure` —
   *      unrecognized/unhealthy/empty-claim failures fail closed to inconclusive, NEVER `fixed`.
   *   4. Typed `OracleFailureCode` switching in `retest-health.ts` — wording changes in
   *      `verification.reason` preserve verdicts; unknown/missing codes fail closed.
   *   5. Single disposer-registered `RetryGovernor` sharing per-run caps across all three retry
   *      paths (`provider_transient`, `provider_stall`, `step_requeue`) and transport backoff.
   *   6. TypeScript AST decision-module prose-regex guard (zero regexes over `reason`,
   *      `lastError`, `message`, or `summary` in decision modules; zero `wallClockExhausted: false`;
   *      zero duplicate per-run retry maps in worker/planner).
   */

  const ORIGIN = 'https://r3-14-typed-retry.example.invalid'

  function sha256(s: string): string {
    return createHash('sha256').update(s, 'utf8').digest('hex')
  }

  function makeAuthGrant(origin: string): Grant {
    const personas = new Map([
      ['owner_a', {
        id: 'p-owner-a', handle: 'owner_a', roleLabel: 'owner (tenant-a)',
        originAllowlist: [origin], authKind: 'bearer' as const, headerName: 'Authorization', secret: 'tok-owner-a', canaryMarkers: [],
      }],
      ['viewer_b', {
        id: 'p-viewer-b', handle: 'viewer_b', roleLabel: 'viewer (tenant-b)',
        originAllowlist: [origin], authKind: 'bearer' as const, headerName: 'Authorization', secret: 'tok-viewer-b', canaryMarkers: [],
      }],
      ['member_b', {
        id: 'p-member-b', handle: 'member_b', roleLabel: 'member (tenant-b)',
        originAllowlist: [origin], authKind: 'bearer' as const, headerName: 'Authorization', secret: 'tok-member-b', canaryMarkers: [],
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

  function makeScriptBackend(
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

  // ============================================================================
  // 2. Persisted failureKind survives truncation/redaction & trips provider_paused
  // ============================================================================

  test('R3-14.2: truncated & redacted auth/quota outage still trips provider_paused via persisted failureKind', async t => {
    const { storage } = makeStore(t, 'kovo-r314-circuit-')

    const saved = await saveModelProfile({
      name: 'Truncated Outage Profile',
      endpoint: 'http://127.0.0.1:18089/v1',
      model: 'fixture-model',
      protocol: 'responses',
      key: 'fixture-key-secret-99999',
      priority: 100,
      roleAffinity: 'any',
    }, storage, { skipConnectionCheck: true })

    // Long (>350 chars) noise prefix followed by the real 401 auth error at the tail.
    // After redact().slice(0, 300), `lastError` contains ZERO auth keywords!
    const longNoisePrefix = `Upstream gateway diagnostic payload: ${'x'.repeat(340)} | `
    const fullAuthMessage = `${longNoisePrefix}HTTP 401 unauthorized invalid_api_key Bearer sk-live-secret-token`
    recordProfileFailure(saved.id, fullAuthMessage, true, storage)

    const loadedAuth = privateModelProfiles(storage)
    assert.equal(loadedAuth.length, 1)
    assert.equal(classifyProviderFailure(loadedAuth[0]!.lastError ?? ''), null, 'truncated lastError prose alone cannot be re-classified')
    assert.equal(loadedAuth[0]!.failureKind, 'auth', 'persisted failureKind must preserve auth across truncation/redaction')
    assert.equal(loadedAuth[0]!.failureHard, true)

    const authCircuit = evaluateRoleProviderCircuit(loadedAuth)
    assert.equal(authCircuit.hardOpen, true)
    assert.equal(authCircuit.kind, 'auth')
    assert.deepEqual(authCircuit.profileIds, [saved.id])

    // Success clears persisted failureKind.
    recordProfileSuccess(saved.id, storage)
    const afterRecovery = privateModelProfiles(storage)
    assert.equal(afterRecovery[0]!.failureKind, null)
    assert.equal(evaluateRoleProviderCircuit(afterRecovery).hardOpen, false)

    // Typed handoff from providerPool with generic redacted prose still persists quota and pauses run.
    noteLatestProviderFailureForProfile(saved.id, { kind: 'quota', hard: true, status: 402, recordedAt: Date.now() })
    recordProfileFailure(saved.id, '[redacted upstream failure summary]', true, storage)

    const loadedQuota = privateModelProfiles(storage)
    assert.equal(loadedQuota[0]!.failureKind, 'quota')
    assert.equal(classifyProviderFailure(loadedQuota[0]!.lastError ?? ''), null)
    const quotaCircuit = evaluateRoleProviderCircuit(loadedQuota)
    assert.equal(quotaCircuit.hardOpen, true)
    assert.equal(quotaCircuit.kind, 'quota')
  })

  // ============================================================================
  // 3. Fail-safe default in agent-script-proof.ts
  // ============================================================================

  test('R3-14.3: agent-script-proof fails closed on unclassified/empty-claim/unhealthy oracle failures instead of defaulting to claim_not_reproduced', async (t) => {
    // Pure unit checks for classifyAgentScriptOracleFailure
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false,
        drifted: false,
        hasCaptureWithClaims: false,
        receiptBuilt: false,
        attempts: [{ exitCode: 0, signaturesValid: true, nonceMismatch: false, oraclePassed: false }],
        exchanges: [],
      }),
      'receipt_unbuildable',
      'missing capture/claims must never default to claim_not_reproduced',
    )
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false,
        drifted: false,
        hasCaptureWithClaims: true,
        receiptBuilt: true,
        verdictReason: 'oracle_failed',
        oracleFailureCode: 'remediation_access_denied',
        attempts: [{ exitCode: 1, signaturesValid: true, nonceMismatch: false, oraclePassed: false }],
        exchanges: [
          { exchangeId: 'c1', origin: ORIGIN, method: 'GET', pathAndQuery: '/a', status: 200, body: '{}', sessionRole: 'control', personaHandle: 'owner_a' },
          { exchangeId: 'p1', origin: ORIGIN, method: 'GET', pathAndQuery: '/a', status: 403, body: '{}', sessionRole: 'probe', personaHandle: 'member_b' },
        ],
        vulnClass: 'bola',
      }),
      'baseline_unhealthy',
      'non-zero script exit must fail closed',
    )
    // F1 & F2 regression guard: healthy authenticated 200 control + 403 probe + built receipt (rule != none),
    // but NO positive remediation OracleFailureCode (structural rejection / oracle_disagreement / omitted)
    // MUST fail closed to receipt_unbuildable / probe_unhealthy — NEVER claim_not_reproduced/fixed!
    const healthyBolaExchanges = [
      { exchangeId: 'c1', origin: ORIGIN, method: 'GET', pathAndQuery: '/a', status: 200, body: '{}', sessionRole: 'control' as const, personaHandle: 'owner_a' },
      { exchangeId: 'p1', origin: ORIGIN, method: 'GET', pathAndQuery: '/a', status: 403, body: '{}', sessionRole: 'probe' as const, personaHandle: 'member_b' },
    ]
    const cleanAttempt = [{ exitCode: 0, signaturesValid: true, nonceMismatch: false, oraclePassed: false }]
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false, drifted: false, hasCaptureWithClaims: true, receiptBuilt: true,
        verdictReason: 'oracle_failed', oracleFailureCode: 'oracle_disagreement', rejectedByReceipt: true,
        attempts: cleanAttempt, exchanges: healthyBolaExchanges, vulnClass: 'bola',
      }),
      'receipt_unbuildable',
      'F1: structural receipt rejection with healthy arms must stay receipt_unbuildable, never claim_not_reproduced',
    )
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false, drifted: false, hasCaptureWithClaims: true, receiptBuilt: true,
        verdictReason: 'oracle_failed', oracleFailureCode: null, rejectedByReceipt: true,
        attempts: cleanAttempt, exchanges: healthyBolaExchanges, vulnClass: 'bola',
      }),
      'receipt_unbuildable',
      'F1: missing oracleFailureCode on receipt rejection with healthy arms must fail closed',
    )
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false, drifted: false, hasCaptureWithClaims: true, receiptBuilt: true,
        verdictReason: 'oracle_failed', oracleFailureCode: null, rejectedByReceipt: false,
        attempts: cleanAttempt, exchanges: healthyBolaExchanges, vulnClass: 'bola',
      }),
      'probe_unhealthy',
      'F2: oracle_failed with healthy arms and no positive remediation code must fail closed',
    )
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false, drifted: false, hasCaptureWithClaims: true, receiptBuilt: true,
        verdictReason: 'oracle_failed', oracleFailureCode: 'remediation_access_denied', rejectedByReceipt: false,
        attempts: cleanAttempt, exchanges: healthyBolaExchanges, vulnClass: 'bola',
      }),
      'claim_not_reproduced',
      'positive host remediation code plus healthy arms emits claim_not_reproduced',
    )

    // Live runAgentScriptProof + retestPersistedAgentScript checks
    let probeStatus = 403
    const server = createServer((req, res) => {
      req.resume()
      res.setHeader('content-type', 'application/json')
      const auth = req.headers.authorization ?? ''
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
      res.statusCode = probeStatus
      res.end(JSON.stringify({ error: `status-${probeStatus}` }))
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
    const script = '// r3-14 fail-safe test\nexport default async () => ({})\n'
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

    // (a) Script emits 0 claims despite 200/403 HTTP exchanges -> receipt_unbuildable (never claim_not_reproduced/fixed)
    const zeroClaimsBackend = makeScriptBackend(async ({ req, nonce, rpc }) => {
      await rpc('http', { origin, method: 'GET', path: '/api/invoices/inv_1', persona: 'owner_a', sessionGroupRole: 'control' })
      await rpc('http', { origin, method: 'GET', path: '/api/invoices/inv_1', persona: 'member_b', sessionGroupRole: 'probe' })
      return {
        runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 5, timedOut: false,
        result: { nonce, title: 'Zero claims retest', claims: [] },
      }
    })
    const zeroProof = await runAgentScriptProof({
      script, runtime: 'ts', broker, grant, backend: zeroClaimsBackend,
      runId: 'r314-z1', assignmentId: 'a-z1', targetOrigins: [origin], signal: AbortSignal.timeout(10_000),
    })
    assert.equal(zeroProof.verdict.confirmed, false)
    assert.equal(zeroProof.verdict.reason, 'claims_missing')
    const zeroRetest = await retestPersistedAgentScript(envelope, {
      spec: { origin, agentScript: envelope }, origin, broker, grant, backend: zeroClaimsBackend,
      runId: 'r314-z2', assignmentId: 'a-z2', signal: AbortSignal.timeout(10_000),
    })
    assert.equal(zeroRetest.verdict, 'inconclusive')
    assert.equal((zeroRetest.replay.evidencePayload.retestHealth as RetestHealthAssessment).failureReason, 'receipt_unbuildable')

    // (b) Script with valid claims hitting probe HTTP 500 -> runAgentScriptProof emits probe_unhealthy directly
    probeStatus = 500
    const probe500Backend = makeScriptBackend(async ({ req, nonce, rpc }) => {
      const ctl = await rpc('http', { origin, method: 'GET', path: '/api/invoices/inv_1', persona: 'owner_a', sessionGroupRole: 'control' })
      const denied = await rpc('http', { origin, method: 'GET', path: '/api/invoices/inv_1', persona: 'viewer_b', sessionGroupRole: 'control' })
      const prb = await rpc('http', { origin, method: 'GET', path: '/api/invoices/inv_1', persona: 'member_b', sessionGroupRole: 'probe' })
      return {
        runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 5, timedOut: false,
        result: {
          nonce, title: 'BOLA probe 500',
          claims: [{ kind: 'impact', impactClass: 'authorization', probeExchangeId: String(prb.result!.exchangeId), controlExchangeIds: [String(ctl.result!.exchangeId), String(denied.result!.exchangeId)], resourceTenant: 'tenant-a' }],
        },
      }
    })
    const errProof = await runAgentScriptProof({
      script, runtime: 'ts', broker, grant, backend: probe500Backend,
      runId: 'r314-p500', assignmentId: 'a-p500', targetOrigins: [origin], signal: AbortSignal.timeout(10_000),
    })
    assert.equal(errProof.verdict.confirmed, false)
    assert.equal(errProof.verdict.reason, 'probe_unhealthy', 'probe 500 must fail closed in runAgentScriptProof itself')
  })

  // ============================================================================
  // 4. Typed OracleFailureCode in retest-health.ts (wording-change invariant)
  // ============================================================================

  test('R3-14.4: classifyRetestHealth switches strictly on top-level host OracleFailureCode (immune to prose & forged evidence.failureCode) and proof-receipt emits real typed codes', () => {
    const makeExec = (
      recipeId: 'boolean_or_timing' | 'persisted_mutation' | 'conserved_balance',
      rule: 'boolean' | 'timing' | 'impact' | 'conserved_balance',
      reason: string,
      failureCode?: OracleFailureCode,
      extraEvidence?: Record<string, unknown>,
    ): FloorRecipeExecution => ({
      result: {
        recipeId,
        confirmed: false,
        steps: [
          { exchangeId: 'c1', role: 'benign_control', arm: 'control', method: 'GET', pathAndQuery: '/api/q', status: 200, durationMs: 5 },
          { exchangeId: 'p1', role: 'probe_request', arm: 'probe', method: 'GET', pathAndQuery: '/api/q', status: 200, durationMs: 5 },
        ],
        exchangeIds: ['c1', 'p1'],
        oobEventIds: [],
        transcript: { entries: [] },
        verification: {
          confirmed: false,
          vulnClass: 'sqli',
          rule,
          ...(failureCode ? { failureCode } : {}),
          reason,
          observed: '',
          expected: '',
          evidence: { ...(extraEvidence ?? {}) },
        },
      },
      receipt: { vulnClass: 'sqli', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/q' }, exchangeIds: ['c1', 'p1'], oobEventIds: [], browserTraceIds: [], claimedDelta: '' } as never,
      failure: { code: 'receipt_rejected', message: reason, missingRoles: [] },
    } as unknown as FloorRecipeExecution)

    const typedPairs: ReadonlyArray<{
      recipeId: 'boolean_or_timing' | 'persisted_mutation' | 'conserved_balance'
      rule: 'boolean' | 'timing' | 'impact' | 'conserved_balance'
      code: OracleFailureCode
      oldProse: string
    }> = [
      { recipeId: 'boolean_or_timing', rule: 'boolean', code: 'remediation_boolean_no_delta', oldProse: 'no structural response change' },
      { recipeId: 'boolean_or_timing', rule: 'timing', code: 'remediation_timing_no_separation', oldProse: 'not distinguishable delay' },
      { recipeId: 'persisted_mutation', rule: 'impact', code: 'remediation_mutation_idempotent', oldProse: 'identical to the baseline (idempotent no-op)' },
      { recipeId: 'conserved_balance', rule: 'conserved_balance', code: 'remediation_balance_conserved', oldProse: 'balance conserved within balance' },
    ]

    for (const pair of typedPairs) {
      assert.equal(isTypedOracleRemediationCode(pair.recipeId, pair.rule, pair.code), true)
      assert.equal(isPositiveRemediationOracleCode(pair.code), true)
      // Completely reworded prose with host top-level failureCode -> healthy / claim_not_reproduced!
      const reworded = classifyRetestHealth(
        makeExec(pair.recipeId, pair.rule, 'Arbitrary reworded diagnostic message #9981', pair.code),
      )
      assert.equal(reworded.healthy, true, `${pair.recipeId}/${pair.code} must remain healthy regardless of prose wording`)
      assert.equal(reworded.failureReason, 'claim_not_reproduced')

      // F3: Untrusted forged `evidence.failureCode` without top-level host `verification.failureCode` MUST FAIL CLOSED!
      const forgedEvidence = classifyRetestHealth(
        makeExec(pair.recipeId, pair.rule, pair.oldProse, undefined, { failureCode: pair.code }),
      )
      assert.equal(forgedEvidence.healthy, false, `${pair.recipeId} must ignore untrusted evidence.failureCode`)
      assert.equal(forgedEvidence.code, 'oracle_disagreement')
      assert.equal(forgedEvidence.failureReason, 'probe_unhealthy')

      // Unknown typed code -> FAILS CLOSED!
      const unknownCode = classifyRetestHealth(
        makeExec(pair.recipeId, pair.rule, pair.oldProse, 'oracle_disagreement'),
      )
      assert.equal(unknownCode.healthy, false)
      assert.equal(unknownCode.code, 'oracle_disagreement')
    }

    // Typed composite stage rejection works regardless of prose wording.
    const compTyped = classifyRetestHealth(
      makeExec('persisted_mutation', 'impact', 'Reworded opaque rejection text', 'composite_stage_rejected', { failedStage: 'edge_binding' }),
    )
    assert.equal(compTyped.healthy, false)
    assert.equal(compTyped.failureReason, 'composite_stage_rejected')

    // F4: recipe_error with non-empty exchangeIds still fails closed to baseline_unhealthy (never healthy/fixed).
    const recipeErrExec = {
      ...makeExec('persisted_mutation', 'impact', 'Receipt unbuildable in harness'),
      failure: { code: 'recipe_error', message: 'Receipt unbuildable in harness', missingRoles: [] },
    } as unknown as FloorRecipeExecution
    const recipeErrHealth = classifyRetestHealth(recipeErrExec)
    assert.equal(recipeErrHealth.healthy, false)
    assert.equal(recipeErrHealth.failureReason, 'baseline_unhealthy')

    // F3: Real host proof-receipt.ts verifyReceipt emits closed-union top-level failureCode!
    const cleanBolaVer = verifyReceipt(
      {
        vulnClass: 'bola',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/inv_1' },
        exchangeIds: ['ctl', 'prb'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Cross-tenant read',
        resourceTenant: 'tenant-a',
      },
      {
        entries: [
          { exchangeId: 'ctl', origin: ORIGIN, step: { id: 'ctl', arm: 'control', method: 'GET', route: '/api/invoices/inv_1', pathAndQuery: '/api/invoices/inv_1', status: 200, actor: { handle: 'owner_a', role: 'owner', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { id: 'inv_1', tenant_id: 'tenant-a' } } },
          { exchangeId: 'prb', origin: ORIGIN, step: { id: 'prb', arm: 'probe', method: 'GET', route: '/api/invoices/inv_1', pathAndQuery: '/api/invoices/inv_1', status: 403, actor: { handle: 'member_b', role: 'member', tenant: 'tenant-b', auth: 'bearer', sameSite: null }, json: { error: 'forbidden' } } },
        ],
      },
    )
    assert.equal(cleanBolaVer.confirmed, false)
    assert.equal(cleanBolaVer.failureCode, 'remediation_access_denied')

    const stubVer = verifyReceipt(
      {
        vulnClass: 'bola',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/invoices/inv_1/export' },
        exchangeIds: ['ctl', 'prb'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Export stub',
        resourceTenant: 'tenant-a',
      },
      {
        entries: [
          { exchangeId: 'ctl', origin: ORIGIN, step: { id: 'ctl', arm: 'control', method: 'POST', route: '/api/invoices/inv_1/export', pathAndQuery: '/api/invoices/inv_1/export', status: 200, actor: { handle: 'owner_a', role: 'owner', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { jobId: 'j1', status: 'queued' } } },
          { exchangeId: 'prb', origin: ORIGIN, step: { id: 'prb', arm: 'probe', method: 'POST', route: '/api/invoices/inv_1/export', pathAndQuery: '/api/invoices/inv_1/export', status: 200, actor: { handle: 'member_b', role: 'member', tenant: 'tenant-b', auth: 'bearer', sameSite: null }, json: { jobId: 'j2', status: 'queued' } } },
        ],
      },
    )
    assert.equal(stubVer.confirmed, false)
    assert.equal(stubVer.failureCode, 'oracle_disagreement')

    // R3-05 re-review (#1378) 4 rejecting regression cases:
    // (a) Probe 404 decoy -> failureCode must NOT be positive; classifier returns inconclusive.
    const decoy404Ver = verifyReceipt(
      {
        vulnClass: 'bola',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/inv_1' },
        exchangeIds: ['ctl', 'prb404'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: '404 decoy probe',
        resourceTenant: 'tenant-a',
      },
      {
        entries: [
          { exchangeId: 'ctl', origin: ORIGIN, step: { id: 'ctl', arm: 'control', method: 'GET', route: '/api/invoices/inv_1', pathAndQuery: '/api/invoices/inv_1', status: 200, actor: { handle: 'owner_a', role: 'owner', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { id: 'inv_1' } } },
          { exchangeId: 'prb404', origin: ORIGIN, step: { id: 'prb404', arm: 'probe', method: 'GET', route: '/api/invoices/inv_1', pathAndQuery: '/api/invoices/inv_1', status: 404, actor: { handle: 'member_b', role: 'member', tenant: 'tenant-b', auth: 'bearer', sameSite: null }, json: { error: 'not_found' } } },
        ],
      },
    )
    assert.equal(decoy404Ver.confirmed, false)
    assert.equal(decoy404Ver.failureCode, 'oracle_disagreement')
    assert.equal(isPositiveRemediationOracleCode(decoy404Ver.failureCode), false)
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false, drifted: false, hasCaptureWithClaims: true, receiptBuilt: true,
        verdictReason: 'oracle_failed', oracleFailureCode: decoy404Ver.failureCode, rejectedByReceipt: true,
        attempts: [{ exitCode: 0, signaturesValid: true, nonceMismatch: false, oraclePassed: false }],
        exchanges: [
          { exchangeId: 'ctl', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/inv_1', status: 200, body: '{}', sessionRole: 'control', personaHandle: 'owner_a' },
          { exchangeId: 'prb404', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/inv_1', status: 404, body: '{}', sessionRole: 'probe', personaHandle: 'member_b' },
        ],
        vulnClass: 'bola',
      }),
      'receipt_unbuildable',
      '404 decoy probe must stay inconclusive, never claim_not_reproduced',
    )

    // (b) 202 job-stub mutation with identical readbacks -> failureCode must NOT be positive!
    const jobStub202Ver = verifyReceipt(
      {
        vulnClass: 'mass_assignment',
        target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: '/api/profile' },
        exchangeIds: ['r1', 'mut202', 'r2'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Mass assignment job stub',
      },
      {
        entries: [
          { exchangeId: 'r1', origin: ORIGIN, step: { id: 'r1', arm: 'control', method: 'GET', route: '/api/profile', pathAndQuery: '/api/profile', status: 200, actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { role: 'member' } } },
          { exchangeId: 'mut202', origin: ORIGIN, step: { id: 'mut202', arm: 'probe', method: 'PATCH', route: '/api/profile', pathAndQuery: '/api/profile', status: 202, requestJson: { role: 'admin' }, actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { jobId: 'job_99', status: 'queued' } } },
          { exchangeId: 'r2', origin: ORIGIN, step: { id: 'r2', arm: 'control', method: 'GET', route: '/api/profile', pathAndQuery: '/api/profile', status: 200, actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { role: 'member' } } },
        ],
      },
    )
    assert.equal(jobStub202Ver.confirmed, false)
    assert.equal(jobStub202Ver.failureCode, 'oracle_disagreement')
    assert.equal(isPositiveRemediationOracleCode(jobStub202Ver.failureCode), false)
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false, drifted: false, hasCaptureWithClaims: true, receiptBuilt: true,
        verdictReason: 'oracle_failed', oracleFailureCode: jobStub202Ver.failureCode, rejectedByReceipt: true,
        attempts: [{ exitCode: 0, signaturesValid: true, nonceMismatch: false, oraclePassed: false }],
        exchanges: [
          { exchangeId: 'r1', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/profile', status: 200, body: '{"role":"member"}', sessionRole: 'control', personaHandle: 'member_a' },
          { exchangeId: 'mut202', origin: ORIGIN, method: 'PATCH', pathAndQuery: '/api/profile', status: 202, body: '{"jobId":"job_99","status":"queued"}', sessionRole: 'probe', personaHandle: 'member_a' },
          { exchangeId: 'r2', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/profile', status: 200, body: '{"role":"member"}', sessionRole: 'control', personaHandle: 'member_a' },
        ],
        vulnClass: 'mass_assignment',
      }),
      'receipt_unbuildable',
      '202 job-stub mutation must stay inconclusive, never claim_not_reproduced',
    )

    // (c) Echoed-only Boolean differential -> failureCode must NOT be positive!
    const echoedBool = assessBooleanDifferential({
      param: 'q',
      rounds: [
        {
          baseline: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item', json: { q: 'item', items: [1, 2] } },
          control: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item%20AND%201%3D1', json: { q: 'item AND 1=1', items: [1, 2] } },
          probe: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item%20AND%201%3D2', json: { q: '', items: [1, 2] } },
        },
        {
          baseline: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item', json: { q: 'item', items: [1, 2] } },
          control: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item%20AND%202%3D2', json: { q: 'item AND 2=2', items: [1, 2] } },
          probe: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item%20AND%202%3D3', json: { q: '', items: [1, 2] } },
        },
      ],
    })
    assert.equal(echoedBool.satisfied, false)
    assert.equal((echoedBool.evidence as { echoedOnly?: boolean }).echoedOnly, true, 'assessBooleanDifferential must mark echoed reflection as echoedOnly=true')
    const echoedCode = deriveBooleanRemediationCode(echoedBool.evidence as Record<string, unknown>)
    assert.equal(echoedCode, 'oracle_disagreement', 'echoed-only boolean reflection must never emit positive remediation code')
    assert.equal(isPositiveRemediationOracleCode(echoedCode), false)
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false, drifted: false, hasCaptureWithClaims: true, receiptBuilt: true,
        verdictReason: 'oracle_failed', oracleFailureCode: echoedCode, rejectedByReceipt: true,
        attempts: [{ exitCode: 0, signaturesValid: true, nonceMismatch: false, oraclePassed: false }],
        exchanges: [
          { exchangeId: 'c1', origin: ORIGIN, method: 'GET', pathAndQuery: '/search?q=item', status: 200, body: '{}', sessionRole: 'control' },
          { exchangeId: 'p1', origin: ORIGIN, method: 'GET', pathAndQuery: '/search?q=item', status: 200, body: '{}', sessionRole: 'probe' },
        ],
        vulnClass: 'sqli',
      }),
      'receipt_unbuildable',
    )
    // Contrast: genuine identical-response boolean remediation (no reflection, empty changedPaths) DOES emit positive code.
    const cleanRemediatedBool = assessBooleanDifferential({
      param: 'q',
      rounds: [
        {
          baseline: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item', json: { items: [1, 2] } },
          control: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item%20AND%201%3D1', json: { items: [1, 2] } },
          probe: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item%20AND%201%3D2', json: { items: [1, 2] } },
        },
        {
          baseline: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item', json: { items: [1, 2] } },
          control: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item%20AND%202%3D2', json: { items: [1, 2] } },
          probe: { status: 200, method: 'GET', origin: ORIGIN, persona: null, pathAndQuery: '/search?q=item%20AND%202%3D3', json: { items: [1, 2] } },
        },
      ],
    })
    assert.equal(cleanRemediatedBool.satisfied, false)
    assert.equal(deriveBooleanRemediationCode(cleanRemediatedBool.evidence as Record<string, unknown>), 'remediation_boolean_no_delta')

    // (d) Anonymous control paired with authenticated probe -> failureCode must NOT be positive!
    const anonControlCode = deriveImpactRemediationCode('authorization', [
      { arm: 'control', method: 'GET', status: 200, route: '/api/invoices/inv_1', actor: { handle: null, tenant: null } },
      { arm: 'probe', method: 'GET', status: 403, route: '/api/invoices/inv_1', actor: { handle: 'member_b', tenant: 'tenant-b' } },
    ])
    assert.equal(anonControlCode, 'oracle_disagreement', 'anonymous control with authenticated probe must never emit positive remediation code')
    assert.equal(isPositiveRemediationOracleCode(anonControlCode), false)
    assert.equal(
      classifyAgentScriptOracleFailure({
        hasCompositeFailure: false, drifted: false, hasCaptureWithClaims: true, receiptBuilt: true,
        verdictReason: 'oracle_failed', oracleFailureCode: anonControlCode, rejectedByReceipt: true,
        attempts: [{ exitCode: 0, signaturesValid: true, nonceMismatch: false, oraclePassed: false }],
        exchanges: [
          { exchangeId: 'ctl', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/inv_1', status: 200, body: '{}', sessionRole: 'control' },
          { exchangeId: 'prb', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/inv_1', status: 403, body: '{}', sessionRole: 'probe', personaHandle: 'member_b' },
        ],
        vulnClass: 'bola',
      }),
      'receipt_unbuildable',
      'anonymous control rejection must stay inconclusive, never claim_not_reproduced',
    )
  })

  // ============================================================================
  // 5. Single RetryGovernor cross-path cap, disposer eviction & transport helpers
  // ============================================================================

  test('R3-14.5: single RetryGovernor enforces unified per-key cap across all paths, honours budgets, and drains via runAllRunDisposers', () => {
    const gov = new RetryGovernor()
    const now = 1_700_000_000_000
    const baseInput = {
      runId: 'run-gov-1',
      retryKey: 'GET /api/items::bola',
      retryable: true,
      stepSkills: [] as string[],
      runStatus: 'running',
      runPhase: 'investigation',
      budgetExhausted: false,
      requestBudgetExhausted: false,
      runCreatedAt: now - 5_000,
      maxDurationMs: 60_000,
      nowMs: now,
      existingStepCount: 2,
      effectiveStepCap: 10,
    }

    assert.equal(isRunWallClockExhausted(now - 61_000, 60_000, now), true)
    assert.equal(isRunWallClockExhausted(now - 5_000, 60_000, now), false)

    // First transient retry allowed and recorded
    const d1 = gov.evaluate({ ...baseInput, path: 'provider_transient', failureCode: 'rate_limited', emitted: false, toolCallsExecutedInTurn: 0 })
    assert.equal(d1.allowed, true)
    gov.recordRetry(baseInput.runId, baseInput.retryKey, 'provider_transient')

    // Same key is now capped across BOTH provider_stall AND step_requeue!
    const dStall = gov.evaluate({ ...baseInput, path: 'provider_stall', failureCode: 'stall', emitted: true, toolCallsExecutedInTurn: 0 })
    assert.equal(dStall.allowed, false)
    assert.equal(dStall.reason, 'retry_cap_reached')

    const dRequeue = gov.evaluate({ ...baseInput, path: 'step_requeue', stepStatus: 'turn_capped' })
    assert.equal(dRequeue.allowed, false)
    assert.equal(dRequeue.reason, 'retry_cap_reached')

    // Mid-stream tool execution blocks retry on a fresh key
    const dMid = gov.evaluate({ ...baseInput, retryKey: 'POST /api/transfer::race', path: 'provider_transient', failureCode: 'stream_drop', emitted: true, toolCallsExecutedInTurn: 2 })
    assert.equal(dMid.allowed, false)
    assert.equal(dMid.reason, 'midstream_tool_call_executed')

    // Exhausted wall clock blocks retry on a fresh key
    const dWall = gov.evaluate({ ...baseInput, retryKey: 'GET /api/fresh::sqli', path: 'provider_transient', failureCode: 'server', runCreatedAt: now - 70_000 })
    assert.equal(dWall.allowed, false)
    assert.equal(dWall.reason, 'wall_clock_exhausted')
    assert.equal(dWall.wallClockExhausted, true)

    // Default governor drains cleanly through process-wide runAllRunDisposers
    const dispRunId = 'run-r314-disposer-check'
    defaultRetryGovernor.recordRetry(dispRunId, 'GET /x::bola', 'step_requeue')
    assert.equal(defaultRetryGovernor.getRunStats(dispRunId)?.totalRetries, 1)
    runAllRunDisposers(dispRunId)
    assert.equal(defaultRetryGovernor.getRunStats(dispRunId), null, 'runAllRunDisposers must evict RetryGovernor per-run state')

    // Transport retry helpers
    assert.equal(shouldRetryProviderTransport({ retryable: true, hard: false, isLastCandidate: true, transientAttempts: 0, maxTransportRetries: 2 }), true)
    assert.equal(shouldRetryProviderTransport({ retryable: true, hard: true, isLastCandidate: true, transientAttempts: 0, maxTransportRetries: 2 }), false)
    assert.equal(shouldRetryProviderTransport({ retryable: true, hard: false, isLastCandidate: false, transientAttempts: 0, maxTransportRetries: 2 }), false)
    assert.equal(computeProviderRetryBackoffMs({ retryAfterMs: 25_000, attempt: 1, baseMs: 350 }), 10_000)
    assert.equal(computeProviderRetryBackoffMs({ attempt: 2, baseMs: 350 }), 700)
  })

  // ============================================================================
  // 6. AST Decision-Module Prose-Regex Guard & Single Retry-Governor Invariant
  // ============================================================================

  function parseAst(relPath: string): ts.SourceFile {
    const abs = resolve(relPath)
    return ts.createSourceFile(relPath, readFileSync(abs, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  }

  function findNamedFunctionNode(sf: ts.SourceFile, fnName: string): ts.Node | null {
    let found: ts.Node | null = null
    const visit = (node: ts.Node) => {
      if (found) return
      if ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) && node.name && ts.isIdentifier(node.name) && node.name.text === fnName) {
        found = node
        return
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
    return found
  }

  const PROSE_IDENTIFIERS = new Set(['reason', 'lastError', 'message', 'summary'])

  function exprTouchesProseField(node: ts.Node): boolean {
    let hit = false
    const visit = (n: ts.Node) => {
      if (hit) return
      if (ts.isIdentifier(n) && PROSE_IDENTIFIERS.has(n.text)) {
        hit = true
        return
      }
      if (ts.isPropertyAccessExpression(n) && PROSE_IDENTIFIERS.has(n.name.text)) {
        hit = true
        return
      }
      ts.forEachChild(n, visit)
    }
    visit(node)
    return hit
  }

  function collectProseRegexCalls(root: ts.Node, sf: ts.SourceFile): Array<{ line: number; text: string }> {
    const hits: Array<{ line: number; text: string }> = []
    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const method = node.expression.name.text
        const receiver = node.expression.expression
        // Case A: /.../.test(prose) or RE.test(prose) or RE.exec(prose)
        if (method === 'test' || method === 'exec') {
          const arg0 = node.arguments[0]
          if (arg0 && exprTouchesProseField(arg0)) {
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
            hits.push({ line, text: node.getText(sf) })
          }
        }
        // Case B: prose.match(/.../) or prose.search(/.../)
        if (method === 'match' || method === 'search') {
          if (exprTouchesProseField(receiver)) {
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
            hits.push({ line, text: node.getText(sf) })
          }
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(root)
    return hits
  }

  test('R3-14.6: AST guard bans prose regexes in decision modules, bans wallClockExhausted:false, and enforces single RetryGovernor', () => {
    // 1. Decision modules must have ZERO regex checks over reason / lastError / message / summary.
    const decisionTargets: Array<{ file: string; fnName?: string }> = [
      { file: 'src/server/retest-health.ts', fnName: 'classifyRetestHealth' },
      { file: 'src/server/runtime/llm/provider.ts', fnName: 'evaluateRoleProviderCircuit' },
      { file: resolveCanonicalPath('src/server/agent-script-proof.ts', loadRepoMoveLedger(process.cwd())), fnName: 'runAgentScriptProof' },
      { file: resolveCanonicalPath('src/server/agent-script-proof.ts', loadRepoMoveLedger(process.cwd())), fnName: 'retestPersistedAgentScript' },
      { file: 'src/server/retry-governor.ts' },
      { file: 'src/server/runtime/llm/retry-backoff.ts' },
      { file: 'src/server/runtime/llm/failure-policy.ts' },
      { file: 'src/server/runtime/llm/model-pool.ts' },
    ]
    for (const target of decisionTargets) {
      const sf = parseAst(target.file)
      const scopeNode = target.fnName ? findNamedFunctionNode(sf, target.fnName) : sf
      assert.ok(scopeNode, `expected AST node ${target.fnName ?? '<module>'} in ${target.file}`)
      const hits = collectProseRegexCalls(scopeNode, sf)
      assert.deepEqual(hits, [], `unexpected prose-regex decision call in ${target.file}${target.fnName ? `::${target.fnName}` : ''}`)
    }

    // 2. evaluateRoleProviderCircuit must NEVER call classifyProviderFailure or read profile.lastError.
    const providerSf = parseAst('src/server/runtime/llm/provider.ts')
    const circuitFn = findNamedFunctionNode(providerSf, 'evaluateRoleProviderCircuit')
    assert.ok(circuitFn)
    const forbiddenCircuitRefs: string[] = []
    const visitCircuit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'classifyProviderFailure') {
        forbiddenCircuitRefs.push('classifyProviderFailure')
      }
      if (ts.isPropertyAccessExpression(node) && node.name.text === 'lastError') {
        forbiddenCircuitRefs.push('lastError')
      }
      ts.forEachChild(node, visitCircuit)
    }
    visitCircuit(circuitFn)
    assert.deepEqual(forbiddenCircuitRefs, [], 'evaluateRoleProviderCircuit must read persisted failureKind only')

    // 3. exec-worker-runner.ts must have ZERO hardcoded `wallClockExhausted: false` and ZERO local retry maps.
    const workerSf = parseAst(resolveCanonicalPath('src/server/exec-worker-runner.ts', loadRepoMoveLedger(process.cwd())))
    const hardcodedWallFalse: number[] = []
    const duplicateWorkerMaps: string[] = []
    const visitWorker = (node: ts.Node) => {
      if (
        ts.isPropertyAssignment(node)
        && ts.isIdentifier(node.name)
        && node.name.text === 'wallClockExhausted'
        && node.initializer.kind === ts.SyntaxKind.FalseKeyword
      ) {
        hardcodedWallFalse.push(workerSf.getLineAndCharacterOfPosition(node.getStart(workerSf)).line + 1)
      }
      if (
        ts.isPropertyDeclaration(node)
        && ts.isIdentifier(node.name)
        && (node.name.text === 'providerRetryCountsByRun' || node.name.text === 'providerRetriesTotalByRun')
      ) {
        duplicateWorkerMaps.push(node.name.text)
      }
      ts.forEachChild(node, visitWorker)
    }
    visitWorker(workerSf)
    assert.deepEqual(hardcodedWallFalse, [], 'exec-worker-runner.ts must never hardcode wallClockExhausted: false')
    assert.deepEqual(duplicateWorkerMaps, [], 'exec-worker-runner.ts must delegate retry state to RetryGovernor')

    // 4. exec-recon-planner.ts must have ZERO local retryCountsByRun map.
    // W3-B move (scripts/path-moves.json): legacy `src/server/exec-recon-planner.ts` is a pure shim.
    const plannerSf = parseAst(resolveCanonicalPath('src/server/exec-recon-planner.ts', loadRepoMoveLedger(resolve('.'))))
    const duplicatePlannerMaps: string[] = []
    const visitPlanner = (node: ts.Node) => {
      if (ts.isPropertyDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === 'retryCountsByRun') {
        duplicatePlannerMaps.push(node.name.text)
      }
      ts.forEachChild(node, visitPlanner)
    }
    visitPlanner(plannerSf)
    assert.deepEqual(duplicatePlannerMaps, [], 'exec-recon-planner.ts must delegate retry state to RetryGovernor')
  })
})

// Consolidated from tests/r3-18-run-activity.test.ts.
describe('derived RunActivity, STEP_STATUS report metrics, and confirmed parity', () => {
  /**
   * R3-18 Verification Suite (`tests/r3-18-run-activity.test.ts`):
   *  1. Paused run with parked `waiting_approval` worker: `isRunActive` is false, `runActivity`
   *     reports `hasLiveWork: false`, `hasParkedApprovals: true`, `blockingReasons: ['parked_approvals']`,
   *     and `deleteRunWithActiveGuard` refuses unconfirmed delete while confirming with `stopActive: true`.
   *  2. Report step metrics & `glyphs.tsx` derived directly from `STEP_STATUS` (`turn_capped`,
   *     `model_failure`, `infra_failed`, `nudged_out`, `rotated_partial`).
   *  3. `deriveRunActivity` shipped identically on `RunDetail`, `ProjectDetail`, and `Store.runActivity`.
   *  4. Triage-aware confirmed SQL predicate (`operatorConfirmedFindingPredicateSql`) 1:1 parity
   *     with `projectRunFindings(...).counts.confirmed` across workspace & project rollups.
   *  5. Terminal `projectRunFindings` collapsible-duplicate fixture: duplicate multi-step chains &
   *     multiple baseline HTTP header hygiene findings collapse identically across `projectRunFindings`,
   *     `buildVerdict`, `reportHighlights`, `exportReportMarkdown`, and `buildSarifLog`.
   *  6. `scripts/check-exhaustive.ts` catches missing branches / missing `assertNever` and passes on repo.
   */

  const TEST_ORIGIN = 'https://r3-18-qa.example.test'

  function makeTempStore(t: TestContext, prefix = 'kovo-r3-18-'): { dir: string; store: Store } {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    const store = new Store(dir)
    t.after(() => {
      try { store.close() } catch { /* already closed */ }
      rmSync(dir, { recursive: true, force: true })
    })
    return { dir, store }
  }

  function setupApprovedRun(store: Store, name = 'R3-18 App', origin = TEST_ORIGIN) {
    const project = store.createProject(newProject.parse({
      requestId: randomUUID(),
      name,
      environment: 'public',
      seeds: [origin],
    }))
    const created = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: `Assess ${name}`,
      capabilityTier: 3,
    }))
    store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
    const discovered = store.run(created.id)
    store.command({
      requestId: randomUUID(),
      runId: created.id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      saveProject: true,
      capabilityTier: 3,
    })
    const run = store.run(created.id)
    const asset = run.candidates[0]!
    const worker = store.makeWorker(run, 'investigation', asset, 'R3-18 Worker', 'Verify controls')
    return { projectId: project.id, runId: run.id, run, asset, worker }
  }

  function sampleHttpSpec(title: string, origin = TEST_ORIGIN): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      origin,
      title,
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Authorization boundary bypass',
      impact: 'Cross-account record read',
      remediation: 'Enforce strict resource ownership validation',
      recheckInstructions: 'Replay control vs variant requests',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [{
        id: 'probe-1',
        role: 'probe',
        description: 'Read foreign resource',
        request: { origin, method: 'GET', pathAndQuery: '/api/items/42', followRedirects: false },
      }],
    } as unknown as DeclarativeReplaySpec
  }

  function sampleStaticSpec(title: string, origin = TEST_ORIGIN): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'static_ast_proof',
      origin,
      title,
      category: 'injection-input',
      cwe: 'CWE-89',
      severity: 'medium',
      severityRationale: 'Static query interpolation pattern',
      impact: 'Potential untrusted query composition',
      remediation: 'Use parameterized query bindings',
      recheckInstructions: 'Re-run static AST check',
      engine: 'ast-grep',
      repo: 'app',
      file: 'src/db.ts',
      startLine: 12,
      endLine: 16,
      rulePattern: 'db.query($X)',
      runtimeProofGap: 'Verified via static AST match only.',
    } as unknown as DeclarativeReplaySpec
  }

  function confirmedFeedback(): InlineVerifyFeedback {
    return {
      verdict: 'confirmed',
      verificationTier: 'runtime_confirmed',
      controlPassed: true,
      assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
      stepStatuses: [{ id: 'probe-1', role: 'probe', status: 200, bodyLen: 32 }],
      retriesRemaining: 0,
    }
  }

  function staticFeedback(): InlineVerifyFeedback {
    return {
      verdict: 'static_verified',
      verificationTier: 'static_verified',
      controlPassed: true,
      assertionSummary: { observed: 'ast-match', expected: 'ast-match' },
      stepStatuses: [],
      retriesRemaining: 0,
    }
  }

  describe('R3-18: Single derived RunActivity & paused-run parked-approval handling', () => {
    test('paused run with parked waiting_approval row is NOT active work, but blocks unconfirmed delete via blockingReasons', async t => {
      const { store } = makeTempStore(t, 'kovo-r3-18-parked-')
      const { projectId, runId, run, worker } = setupApprovedRun(store, 'Parked Approval App')

      // Park the worker waiting on an approval, then pause the run (pause preserves parked waiting_approval rows).
      store.parkWorkerForApproval(run, worker.id)
      store.command({ requestId: randomUUID(), runId, action: 'pause' })

      const pausedRun = store.run(runId)
      assert.equal(pausedRun.status, 'paused')
      const parkedWorker = store.worker(worker.id)
      assert.equal(parkedWorker.status, 'waiting_approval')
      assert.ok(parkedWorker.approvalParkedAt !== null, 'parked approval timestamp must be preserved across pause')

      // Core R3-18 bug fix: parked waiting_approval on paused run MUST NOT count as active live work.
      assert.equal(store.isRunActive(runId), false, 'paused run with parked approval must NOT report isRunActive=true')

      const activity = store.runActivity(runId)
      assert.equal(activity.lifecycle, 'paused')
      assert.equal(activity.hasLiveWork, false)
      assert.equal(activity.hasParkedApprovals, true)
      assert.equal(isRunDeleteBlocked(activity), true)
      assert.ok(
        activity.blockingReasons.some(reason => reason.code === 'parked_approvals'),
        `expected blockingReasons to include parked_approvals, got: ${JSON.stringify(activity.blockingReasons)}`,
      )

      // RunDetail and ProjectDetail must ship the exact same derived RunActivity.
      const detail = store.runDetail(runId)
      assert.deepEqual(detail.activity, activity)

      const projDetail = store.projectDetail(projectId)
      const projRun = projDetail.runs.find(r => r.id === runId)!
      assert.ok(projRun)
      assert.equal(projRun.isActive, false)
      assert.deepEqual(projRun.activity, activity)
      assert.equal(isRunInProgress(projRun.activity), true, 'paused non-terminal run stays in-progress')
      assert.equal(isRunDeleteBlocked(projRun.activity), true, 'parked approval blocks unconfirmed delete')

      // Delete guard must refuse silently discarding a parked operator approval unless stopActive: true.
      const mockExec: DeleteExecutionControl = {
        wake: () => undefined,
        getLabTargetHandle: () => undefined,
      }
      const mockLab: DeleteLabControl = {
        getTarget: () => undefined,
        stopLabTarget: async () => undefined,
      }

      await assert.rejects(
        () => deleteRunWithActiveGuard(store, mockExec, mockLab, { runId }),
        /parked approval/i,
        'Unconfirmed delete of paused run with parked approval must require explicit confirmation',
      )
      await assert.rejects(
        () => deleteProjectWithActiveGuard(store, mockExec, mockLab, { projectId }),
        /parked approval/i,
        'Unconfirmed project delete with parked approval must require explicit confirmation',
      )

      // Confirmed Stop & Delete cleanly stops the run, settles parked approval, and deletes without busy timeout.
      const deleted = await deleteRunWithActiveGuard(store, mockExec, mockLab, {
        runId,
        stopActive: true,
        waitTimeoutMs: 500,
      })
      assert.deepEqual(deleted, { deleted: true, projectId, runId })
    })

    test('deriveRunActivity separates live work, parked approvals, lab containers, and terminal runs cleanly', () => {
      const running = deriveRunActivity({ status: 'running', runningAssignments: 2, parkedApprovalAssignments: 1 })
      assert.equal(running.hasLiveWork, true)
      assert.equal(running.hasParkedApprovals, true)
      assert.deepEqual(running.blockingReasons.map(r => r.code), ['run_running', 'live_workers', 'parked_approvals'])

      const pausedWithParked = deriveRunActivity({ status: 'paused', runningAssignments: 0, parkedApprovalAssignments: 1 })
      assert.equal(pausedWithParked.hasLiveWork, false)
      assert.equal(pausedWithParked.hasParkedApprovals, true)
      assert.deepEqual(pausedWithParked.blockingReasons.map(r => r.code), ['parked_approvals'])

      const pausedClean = deriveRunActivity({ status: 'paused' })
      assert.equal(pausedClean.hasLiveWork, false)
      assert.equal(pausedClean.hasParkedApprovals, false)
      assert.deepEqual(pausedClean.blockingReasons, [])

      const complete = deriveRunActivity({ status: 'complete', parkedApprovalAssignments: 2 })
      assert.equal(complete.hasLiveWork, false)
      assert.equal(complete.hasParkedApprovals, false)
      assert.deepEqual(complete.blockingReasons, [])
    })
  })

  describe('R3-18: STEP_STATUS-driven report step metrics & glyphs.tsx rendering', () => {
    test('summarizeReportChainSteps and writeReport count turn_capped, model_failure, infra_failed, nudged_out, rotated_partial from STEP_STATUS', t => {
      const summary = summarizeReportChainSteps([
        { status: 'complete' },
        { status: 'pending' },
        { status: 'turn_capped' },
        { status: 'model_failure' },
        { status: 'infra_failed' },
        { status: 'nudged_out' },
        { status: 'rotated_partial' },
        { status: 'tainted' },
      ])
      assert.equal(summary.completed, 1)
      assert.equal(summary.tainted, 1)
      assert.equal(summary.untested, 6, 'all non-complete, non-tainted active/lost-work STEP_STATUS entries count as untested')
      assert.equal(summary.incompleteByStatus.turn_capped, 1)
      assert.equal(summary.incompleteByStatus.model_failure, 1)
      assert.equal(summary.incompleteByStatus.infra_failed, 1)

      // End-to-end Store.writeReport persists STEP_STATUS-derived metrics & gap copy.
      const { store } = makeTempStore(t, 'kovo-r3-18-steps-')
      const { runId, run, asset } = setupApprovedRun(store, 'Step Metrics App')
      const s1 = store.addChainStep(run, { title: 'Step complete', hypothesis: 'H1', targetAssetIds: [asset.id] })
      const s2 = store.addChainStep(run, { title: 'Step turn capped', hypothesis: 'H2', targetAssetIds: [asset.id] })
      const s3 = store.addChainStep(run, { title: 'Step model failure', hypothesis: 'H3', targetAssetIds: [asset.id] })
      const s4 = store.addChainStep(run, { title: 'Step infra failed', hypothesis: 'H4', targetAssetIds: [asset.id] })
      store.updateChainStep(s1.id, { status: 'complete' })
      store.updateChainStep(s2.id, { status: 'turn_capped' })
      store.updateChainStep(s3.id, { status: 'model_failure' })
      store.updateChainStep(s4.id, { status: 'infra_failed' })

      const reportId = store.writeReport(store.run(runId), false)
      const report = store.runDetail(runId).reports.find(r => r.id === reportId)!
      assert.equal(report.body.metrics?.chainStepsCompleted, 1)
      assert.equal(report.body.metrics?.chainStepsUntested, 3, 'turn_capped + model_failure + infra_failed must be counted as untested')
      assert.ok(
        report.body.gaps.some(g => g.includes('3 planned investigation steps remained untested')),
        `expected gap copy mentioning 3 untested steps, got: ${JSON.stringify(report.body.gaps)}`,
      )
    })

    test('glyphs.tsx derives every ChainStepStatus exhaustively from STEP_STATUS (including turn_capped, model_failure, infra_failed)', () => {
      const glyphsPath = join(import.meta.dirname, '..', 'src', 'components', 'run', 'glyphs.tsx')
      const source = readFileSync(glyphsPath, 'utf8')
      const sf = ts.createSourceFile(glyphsPath, source, ts.ScriptTarget.Latest, true)
      const handledStepCases = new Set<string>()
      let hasAssertNever = false

      function visit(node: ts.Node): void {
        if (ts.isFunctionDeclaration(node) && node.name?.text === 'renderStepStatusGlyph') {
          const walkFn = (n: ts.Node) => {
            if (ts.isSwitchStatement(n)) {
              for (const clause of n.caseBlock.clauses) {
                if (ts.isDefaultClause(clause)) {
                  hasAssertNever = clause.getText(sf).includes('assertNever')
                } else if (ts.isStringLiteral(clause.expression)) {
                  handledStepCases.add(clause.expression.text)
                }
              }
            }
            ts.forEachChild(n, walkFn)
          }
          walkFn(node)
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)

      assert.equal(hasAssertNever, true, 'renderStepStatusGlyph must enforce assertNever in default clause')
      for (const status of chainStepStatuses) {
        assert.equal(
          handledStepCases.has(status),
          true,
          `glyphs.tsx renderStepStatusGlyph must explicitly handle STEP_STATUS entry "${status}" (glyph=${STEP_STATUS[status].glyph})`,
        )
      }
    })
  })

  describe('R3-18: Triage-aware SQL/TS confirmed parity & terminal projectRunFindings dedupe/collapse', () => {
    test('TS/SQL parity: operatorConfirmedFindingPredicateSql matches projectRunFindings().counts.confirmed across every triage/status combo', t => {
      const { store } = makeTempStore(t, 'kovo-r3-18-parity-')
      const { projectId, runId, run, asset, worker } = setupApprovedRun(store, 'Parity App')

      const addEv = (label: string) => store.addArtifact(run, worker, 'replay', label, JSON.stringify({ origin: TEST_ORIGIN })).id

      const addConfirmedChain = (title: string, fp: string) => {
        const id = randomUUID()
        const spec = store.createReplaySpec(run, worker, id, sampleHttpSpec(title), [TEST_ORIGIN], {
          verifiedInline: true,
          lastVerificationDiff: confirmedFeedback(),
        })
        store.upsertChainFinding(run, asset.id, {
          id,
          origin: TEST_ORIGIN,
          title,
          status: 'confirmed',
          severity: 'high',
          category: 'broken-access-control',
          cwe: 'CWE-639',
          reason: title,
          remediation: 'Enforce ownership checks',
          evidenceIds: [addEv(title)],
          scopeRevision: run.scopeRevision,
          verificationTier: 'runtime_confirmed',
          fingerprintHash: fp,
        }, spec.id, [TEST_ORIGIN])
        return id
      }

      const openConfirmedId = addConfirmedChain('Open Confirmed IDOR', 'fp-parity-open')
      const opConfirmedId = addConfirmedChain('Operator Confirmed IDOR', 'fp-parity-opconf')
      const fixedConfirmedId = addConfirmedChain('Fixed Confirmed IDOR', 'fp-parity-fixed')
      const fpId = addConfirmedChain('False Positive IDOR', 'fp-parity-fp')
      const acceptedId = addConfirmedChain('Accepted Risk IDOR', 'fp-parity-accepted')
      const supersededId = addConfirmedChain('Superseded IDOR', 'fp-parity-superseded')

      // Static advisory (must NOT be counted as confirmed in SQL or TS)
      const staticId = randomUUID()
      const staticSpec = store.createReplaySpec(run, worker, staticId, sampleStaticSpec('Static SQL Sink'), [TEST_ORIGIN], {
        verifiedInline: true,
        lastVerificationDiff: staticFeedback(),
      })
      store.upsertChainFinding(run, asset.id, {
        id: staticId,
        origin: TEST_ORIGIN,
        title: 'Static SQL Sink',
        status: 'static_verified',
        severity: 'medium',
        category: 'injection-input',
        cwe: 'CWE-89',
        reason: 'Static sink',
        remediation: 'Parameterize query',
        evidenceIds: [addEv('static')],
        scopeRevision: run.scopeRevision,
        verificationTier: 'static_verified',
        fingerprintHash: 'fp-parity-static',
      }, staticSpec.id, [TEST_ORIGIN])

      // Apply operator triage overlays & supersession
      const scoped = store.forTenant('default')
      scoped.triageFinding(openConfirmedId, { status: 'open' }, { runId })
      scoped.triageFinding(opConfirmedId, { status: 'confirmed_by_operator' }, { runId })
      scoped.triageFinding(fixedConfirmedId, { status: 'fixed' }, { runId })
      scoped.triageFinding(fpId, { status: 'false_positive', notes: 'benign decoy' }, { runId })
      scoped.triageFinding(acceptedId, { status: 'accepted_risk', notes: 'accepted' }, { runId })
      store.client.prepare('UPDATE findings SET superseded_by_finding_id = ? WHERE id = ?').run(openConfirmedId, supersededId)

      // 1. TS projection count
      const detail = store.runDetail(runId)
      const tsView = projectRunFindings(detail.findings, {
        approvedOrigins: [TEST_ORIGIN],
        approvedAssetIds: [asset.id],
      })
      assert.equal(tsView.counts.confirmed, 3, 'open + confirmed_by_operator + fixed = 3 operator-confirmed findings')
      assert.equal(tsView.counts.suppressed, 2, 'false_positive + accepted_risk = 2 suppressed findings')
      assert.equal(tsView.counts.advisories, 1, 'static_verified = 1 advisory')

      // 2. SQL triage-aware twin count
      const sqlOpConfirmed = FindingCodec.countOperatorConfirmedForRun(store.client, runId)
      assert.equal(sqlOpConfirmed, tsView.counts.confirmed, 'SQL operator-confirmed count must match projectRunFindings().counts.confirmed 1:1')

      // 3. Machine-confirmed count remains scorer-independent (5 non-superseded runtime-confirmed rows)
      assert.equal(FindingCodec.countConfirmedForRun(store.client, runId), 5)

      // 4. Operator SQL rollups in workspaceSummary and projectDetail match TS projection 1:1
      const ws = store.workspaceSummary()
      const wsProj = ws.projects.find(p => p.id === projectId)!
      assert.equal(wsProj.latestRun?.confirmedCount, tsView.counts.confirmed, 'workspaceSummary.latestRun.confirmedCount must match TS projection')
      assert.equal(ws.recentRuns.find(r => r.id === runId)?.confirmedCount, tsView.counts.confirmed, 'workspaceSummary.recentRuns.confirmedCount must match TS projection')

      const pd = store.projectDetail(projectId)
      assert.equal(pd.runs.find(r => r.id === runId)?.confirmedCount, tsView.counts.confirmed, 'projectDetail.runs.confirmedCount must match TS projection')
    })

    test('Collapsible-duplicate fixture: projectRunFindings dedupes chains & collapses baseline headers identically across all surfaces', t => {
      const { store } = makeTempStore(t, 'kovo-r3-18-dedupe-')
      const { runId, run, asset, worker } = setupApprovedRun(store, 'Dedupe Fixture App')
      const ev1 = store.addArtifact(run, worker, 'replay', 'ev-1', JSON.stringify({ origin: TEST_ORIGIN })).id
      const ev2 = store.addArtifact(run, worker, 'replay', 'ev-2', JSON.stringify({ origin: TEST_ORIGIN })).id

      // Collapsible pair 1: two multi_step_chain findings sharing origin-wide CWE-942 (CORS)
      const chainDupA: Finding = {
        id: randomUUID(),
        origin: TEST_ORIGIN,
        title: 'Permissive CORS on /api/v1/profile',
        status: 'confirmed',
        severity: 'high',
        reason: 'Reflected arbitrary origin with credentials',
        remediation: 'Restrict Access-Control-Allow-Origin to allowlist',
        impact: 'Cross-origin session data theft',
        recheck: 'Replay cross-origin fetch',
        category: 'cors-client-side',
        cwe: 'CWE-942',
        confidence: 'high',
        verification: 'Confirmed via replay',
        findingKind: 'multi_step_chain',
        verificationTier: 'runtime_confirmed',
        evidenceIds: [ev1],
        scopeRevision: run.scopeRevision,
        fingerprintHash: 'fp-cors-1',
      }
      const chainDupB: Finding = {
        ...chainDupA,
        id: randomUUID(),
        title: 'Permissive CORS on /api/v1/orders',
        severity: 'medium',
        evidenceIds: [ev2],
        fingerprintHash: 'fp-cors-2',
      }

      // Collapsible pair 2: two baseline HTTP security-header hygiene findings on the same origin
      const headerCsp: Finding = {
        id: randomUUID(),
        origin: TEST_ORIGIN,
        title: 'Content Security Policy is not enforced',
        status: 'confirmed',
        severity: 'low',
        reason: 'Missing Content-Security-Policy header',
        remediation: 'Add a restrictive Content-Security-Policy header.',
        impact: 'Reduced client-side defense in depth',
        recheck: 'Inspect response headers',
        category: 'Browser hardening',
        cwe: 'CWE-693',
        confidence: 'high',
        verification: 'Header check',
        findingKind: 'baseline_check',
        evidenceIds: [ev1],
        scopeRevision: run.scopeRevision,
        check: { id: 'content-security-policy', caseId: 'csp', observed: 'missing', expected: 'present' },
      }
      const headerNosniff: Finding = {
        ...headerCsp,
        id: randomUUID(),
        title: 'MIME sniffing protection missing',
        severity: 'informational',
        reason: 'Missing X-Content-Type-Options: nosniff',
        remediation: 'Set X-Content-Type-Options: nosniff.',
        evidenceIds: [ev2],
        check: { id: 'nosniff', caseId: 'nosniff', observed: 'missing', expected: 'nosniff' },
      }

      const rawFindings = [chainDupA, chainDupB, headerCsp, headerNosniff]

      // 1. Direct projectRunFindings collapses 4 raw rows -> 2 canonical confirmed findings (1 CORS chain + 1 consolidated header posture)
      const direct = projectRunFindings(rawFindings, { approvedOrigins: [TEST_ORIGIN] })
      assert.equal(direct.counts.confirmed, 2, '2 duplicate CORS chains + 2 header hygiene rows must collapse to 2 confirmed findings')
      assert.equal(direct.counts.reportable, 2)
      assert.equal(direct.confirmed.some(item => item.finding.title.startsWith('HTTP Security Header Posture (2 header gaps)')), true)
      assert.equal(direct.confirmed.filter(item => item.finding.cwe === 'CWE-942').length, 1)

      // 2. buildVerdict agrees (2 confirmed)
      const detail = store.runDetail(runId) as unknown as Detail
      const verdict = buildVerdict(detail, rawFindings as unknown as FindingRow[], false)
      assert.equal(verdict.confirmed, 2)
      assert.equal(verdict.reportable, 2)

      // 3. reportHighlights agrees (2 confirmed, 1 chainConfirmed, 1 headerPostureCount)
      const reportBody: ReportBody = {
        goal: run.goal,
        capabilityTier: run.capabilityTier,
        scope: run.candidates,
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        coverage: [],
        findings: rawFindings,
        gaps: [],
      }
      const highlights = reportHighlights(reportBody)
      assert.equal(highlights.confirmed, 2)
      assert.equal(highlights.chainConfirmed, 1)
      assert.equal(highlights.headerPostureCount, 1)

      // 4. buildSarifLog agrees (2 confirmed, 2 reportable — without post-projection dedupe!)
      const sarif = buildSarifLog({
        runId,
        reportVersion: 1,
        goal: run.goal,
        capabilityTier: run.capabilityTier,
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        approvedOrigins: [TEST_ORIGIN],
        findings: rawFindings,
      })
      assert.equal(sarif.runs[0]!.properties.confirmedCount, 2)
      assert.equal(sarif.runs[0]!.properties.reportableCount, 2)
      assert.equal(sarif.runs[0]!.results.length, 2)

      // 5. Markdown export agrees (persisted report + live export)
      const specA = store.createReplaySpec(run, worker, chainDupA.id, sampleHttpSpec(chainDupA.title), [TEST_ORIGIN], {
        verifiedInline: true,
        lastVerificationDiff: confirmedFeedback(),
      })
      const specB = store.createReplaySpec(run, worker, chainDupB.id, sampleHttpSpec(chainDupB.title), [TEST_ORIGIN], {
        verifiedInline: true,
        lastVerificationDiff: confirmedFeedback(),
      })
      store.upsertChainFinding(run, asset.id, chainDupA, specA.id, [TEST_ORIGIN])
      store.upsertChainFinding(run, asset.id, chainDupB, specB.id, [TEST_ORIGIN])
      store.upsertFindingRecord({
        runId,
        assetId: asset.id,
        goalRevision: run.goalRevision,
        findingId: headerCsp.id,
        checkId: headerCsp.check!.id,
        caseId: headerCsp.check!.caseId!,
        findingKind: 'baseline_check',
        sourceOrigins: [TEST_ORIGIN],
        verificationTier: 'baseline_confirmed',
        verificationClass: 'runtime_confirmed',
        finding: headerCsp,
      })
      store.upsertFindingRecord({
        runId,
        assetId: asset.id,
        goalRevision: run.goalRevision,
        findingId: headerNosniff.id,
        checkId: headerNosniff.check!.id,
        caseId: headerNosniff.check!.caseId!,
        findingKind: 'baseline_check',
        sourceOrigins: [TEST_ORIGIN],
        verificationTier: 'baseline_confirmed',
        verificationClass: 'runtime_confirmed',
        finding: headerNosniff,
      })
      const reportId = store.writeReport(store.run(runId), false)
      const md = exportReportMarkdown(store, runId, reportId).content
      assert.ok(md.includes('**2 runtime/baseline confirmed findings**'), `Markdown header must report 2 collapsed confirmed findings:\n${md.slice(0, 400)}`)
      const exportedSarif = exportReportSarif(store, runId, reportId).log
      assert.equal(exportedSarif.runs[0]!.properties.confirmedCount, 2)
    })
  })

  describe('R3-18: scripts/check-exhaustive.ts AST exhaustiveness lint', () => {
    test('passes on the live repository with 0 violations', () => {
      const report = runExhaustiveCheck()
      assert.equal(
        report.ok,
        true,
        `check-exhaustive failed on repo:\n${report.violations.map(v => `${v.file}:${v.line} ${v.reason}`).join('\n')}`,
      )
      assert.ok(report.switchesChecked >= 4, `expected >= 4 checked union switches, got ${report.switchesChecked}`)
    })

    test('detects missing ChainStepStatus / RunStatus / ReplayVerdict branches and missing assertNever', () => {
      const unions = loadDefaultGuardedUnions(join(import.meta.dirname, '..'))

      // Missing `turn_capped`, `model_failure`, etc. on ChainStepStatus
      const badStepSwitch = `
      function label(status: string) {
        switch (status) {
          case 'pending':
          case 'ready':
          case 'running':
          case 'complete':
            return status
          default:
            return 'other'
        }
      }
    `
      const stepRes = checkExhaustiveSource('src/fake-step.ts', badStepSwitch, unions)
      assert.equal(stepRes.violations.length, 1)
      assert.equal(stepRes.violations[0]!.unionName, 'ChainStepStatus')
      assert.ok(stepRes.violations[0]!.missingMembers.includes('turn_capped'))
      assert.ok(stepRes.violations[0]!.missingMembers.includes('model_failure'))
      assert.equal(stepRes.violations[0]!.hasAssertNever, false)

      // Missing `assertNever` on an otherwise full ReplayVerdict switch
      const badVerdictSwitch = `
      function score(verdict: string) {
        switch (verdict) {
          case 'confirmed':
          case 'static_verified':
          case 'dismissed':
          case 'inconclusive':
            return 1
          default:
            return 0
        }
      }
    `
      const verdictRes = checkExhaustiveSource('src/fake-verdict.ts', badVerdictSwitch, unions)
      assert.equal(verdictRes.violations.length, 1)
      assert.equal(verdictRes.violations[0]!.unionName, 'ReplayVerdict')
      assert.equal(verdictRes.violations[0]!.missingMembers.length, 0)
      assert.equal(verdictRes.violations[0]!.hasAssertNever, false)

      // Full RunStatus switch with assertNever passes
      const goodRunSwitch = `
      function bucket(status: RunStatus) {
        switch (status) {
          case 'waiting':
          case 'running':
          case 'paused':
          case 'budget_paused':
          case 'stopped':
          case 'failed':
          case 'complete':
            return status
          default:
            return assertNever(status)
        }
      }
    `
      const goodRes = checkExhaustiveSource('src/fake-good.ts', goodRunSwitch, unions)
      assert.equal(goodRes.violations.length, 0)
    })
  })
})
