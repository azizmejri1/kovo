// @fixes R2-21, R2-H-14, R2-H-16, R2-H-21, R2-H-22
/**
 * R2 provider policy, verify UX and worker staging suite.
 *
 * Consolidates the former per-ticket r2 files for the per-profile provider runtime policy (failover
 * recompute, `providerOptionsFor`, pricing truth, abort-path cost estimate, record-only ledger fields),
 * verify UX hardening (non-destructive script persistence with integrity checks, replay infra-failure
 * callouts), and the DooD worker (readable repo-tree staging, worker isolation).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import { eq } from 'drizzle-orm'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript'
import {
  appendLedgerRow,
  compareLedgerRows,
  computeCostPerConfirmed,
  LEDGER_SCHEMA_VERSION,
  readLedgerRows,
  resolveGitState,
} from '../scripts/bench-ledger.ts'
import type { LedgerRow } from '../scripts/bench-ledger.ts'
import { normFStatus } from '../src/components/run/meta.ts'
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import type { Finding } from '../src/domain.ts'
import type { AgentScriptProofEnvelope, DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { DerivedCapabilityVault } from '../src/server/boundary/custody/derived.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { LAB_LABELS } from '../src/server/lab-proxy.ts'
import type { DockerRunner as LabDockerRunner } from '../src/server/lab-proxy.ts'
import {
  CONSERVATIVE_FALLBACK_PRICING,
  DEFAULT_NO_TOKEN_WATCHDOG_MS,
  isDefaultFlashModel,
  MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS,
  providerOptionsFor,
  REASONING_NO_TOKEN_WATCHDOG_MS,
  resolveProfilePricing,
  resolveProviderRuntimePolicy,
} from '../src/server/provider-runtime-policy.ts'
import type { ProviderRuntimePolicy } from '../src/server/provider-runtime-policy.ts'
import {
  checkModelConnection,
  privateModelProfiles,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  createProviderStreamTelemetry,
  resolveProfileNoTokenWatchdogMs,
} from '../src/server/runtime/llm/provider-stream.ts'
import { estimateCostUsd, providerPool } from '../src/server/runtime/llm/provider.ts'
import type { UsageEvent } from '../src/server/runtime/llm/provider.ts'
import { disposeRunTokenTelemetry, getRunTokenTelemetrySummary } from '../src/server/runtime/llm/token-telemetry.ts'
import type { ProviderUsageTelemetryInput } from '../src/server/runtime/llm/token-telemetry.ts'
import {
  ContainerSupervisor,
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_SESSION_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import {
  isOwnerProvablyDead,
  LinuxWorkerBackend,
  prepareReposMount,
  prepareSessionScratchDir,
  resolveDoodMountArg,
  stageReadableReposTree,
  WarmWorkerPool,
  WORKER_OWNER_PID_LABEL,
  WORKER_OWNER_PID_NS_LABEL,
  WORKER_OWNER_START_TIME_LABEL,
  WORKER_POOL_INSTANCE_LABEL,
  WORKER_SESSION_LABEL,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type { DockerRunner, WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { canaries, findings, modelProfiles } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import type { ReplaySpecRow } from '../src/server/store.ts'
import {
  bindConfirmedFindingIdentity,
  buildReplayFindingPatch,
  cweFamilyForReceiptClass,
  ExecVerifier,
  findOobMatchingReplaySpec,
  isCweConsistentWithReceiptClass,
  isSensitiveRepoEntry,
  isSensitiveRepoRelativePath,
  probeCanaryClass,
} from '../src/server/verify/inline/exec-verify.ts'
import type { ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import type { ReplayVerificationResult } from '../src/server/verify/replay/replay-verifier.ts'
import {
  VERIFY_RPC_CONTAINER_DIR,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
} from '../src/server/verify/rpc/verify-rpc.ts'
import {
  buildCompositeVerifyOptionsFromGrant,
  PERSISTED_SCRIPT_INTEGRITY_ERROR,
  resolveVerifyRpcHostDir,
  retestPersistedAgentScript,
  verifyPersistedScriptIntegrity,
} from '../src/server/verify/script/agent-script-proof.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

// Consolidated from tests/r2-21-prov-policy.test.ts.
describe('R2-21 provider runtime policy and cost ledger', () => {
  /**
   * R2-21: Provider runtime policy, unified `providerOptionsFor`, pricing truth,
   * abort-path output cost estimation, split `stallAborts` vs `slowTurns`, and
   * record-only `costPerConfirmed` / `wastedUsd` ledger fields.
   */

  function makeProfile(overrides: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
    return {
      id: overrides.id ?? 'prof-r2-21',
      name: overrides.name ?? 'R2-21 Fixture',
      endpoint: overrides.endpoint ?? 'http://127.0.0.1:18080/v1',
      model: overrides.model ?? 'fixture-model-v1',
      protocol: overrides.protocol ?? 'responses',
      key: overrides.key ?? 'fixture-key-123456',
      enabled: overrides.enabled ?? true,
      priority: overrides.priority ?? 100,
      contextWindow: overrides.contextWindow ?? 128_000,
      maxTokens: overrides.maxTokens ?? 4_096,
      thinkingLevel: overrides.thinkingLevel ?? 'off',
      roleAffinity: overrides.roleAffinity ?? 'any',
      inputCostPerMtok: overrides.inputCostPerMtok ?? 1.0,
      cachedInputCostPerMtok: overrides.cachedInputCostPerMtok ?? 0.25,
      outputCostPerMtok: overrides.outputCostPerMtok ?? 4.0,
      healthState: overrides.healthState ?? 'closed',
      cooldownUntil: overrides.cooldownUntil ?? null,
      lastError: overrides.lastError ?? null,
    }
  }

  function responsesSse(eventsList: Record<string, unknown>[]): string {
    return eventsList.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
  }

  const TEST_GIT_SHA = resolveGitState().gitSha

  function makeLedgerRow(overrides: Partial<LedgerRow> = {}): LedgerRow {
    return {
      schemaVersion: LEDGER_SCHEMA_VERSION,
      recordedAt: '2026-11-26T00:00:00.000Z',
      suite: 'realistic-bench',
      gitSha: TEST_GIT_SHA,
      dirty: false,
      benchmarkVersion: 'a'.repeat(64),
      effectiveConfigHash: 'b'.repeat(64),
      app: 'acme-saas',
      split: 'dev',
      mode: 'grey-box',
      llm: 'agentic',
      seed: 1,
      repeat: 1,
      certifying: true,
      reportable: true,
      status: 'VALID',
      targets: 20,
      confirmed: 10,
      recall: 0.5,
      rawPrecision: 1,
      strictPrecision: 1,
      precision: 1,
      decoyFalsePositives: 0,
      unmatchedFalsePositives: 0,
      costUsd: 2.5,
      durationMs: 15_000,
      ...overrides,
    }
  }

  // ============================================================================
  // 1. PR-21a: ProviderRuntimePolicy from explicit fields, failover recompute,
  //    no model-name regexes, split stallAborts vs slowTurns
  // ============================================================================

  describe('R2-21a: ProviderRuntimePolicy explicit fields, per-failover recompute, split stream telemetry', () => {
    test('provider-stream.ts deletes hardcoded model-name regexes and derives watchdog tiers solely from explicit fields', () => {
      const streamSource = readFileSync(resolve('src/server/runtime/llm/provider-stream.ts'), 'utf8')
      assert.equal(/REASONING_MODEL_RE/.test(streamSource), false, 'hardcoded model-name regex must be deleted')
      assert.equal(/deepseek-v4/.test(streamSource), false, 'hardcoded model family name must not appear in provider-stream.ts')

      // Model name alone NEVER escalates timeout tier without explicit thinkingLevel / roleAffinity
      const flashOff = resolveProviderRuntimePolicy(
        { model: 'deepseek/deepseek-v4.1-flash-1017', thinkingLevel: 'off', roleAffinity: 'fast', contextWindow: 1_048_576, maxTokens: 16_384 },
        { env: {} },
      )
      assert.equal(flashOff.timeoutTier, 'fast')
      assert.equal(flashOff.noTokenWatchdogMs, DEFAULT_NO_TOKEN_WATCHDOG_MS)
      assert.equal(resolveProfileNoTokenWatchdogMs({ model: 'openai/o3-reasoner', thinkingLevel: 'off', roleAffinity: 'fast' }, {}), DEFAULT_NO_TOKEN_WATCHDOG_MS)

      // Explicit thinkingLevel=medium -> medium tier (45s) regardless of model name
      const med = resolveProviderRuntimePolicy(
        { model: 'deepseek/deepseek-v4.1-flash-1017', thinkingLevel: 'medium', roleAffinity: 'tactical' },
        { env: {} },
      )
      assert.equal(med.timeoutTier, 'medium')
      assert.equal(med.noTokenWatchdogMs, MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS)

      // Explicit thinkingLevel=high or roleAffinity=reasoning -> reasoning tier (60s) for any model name
      const highCustom = resolveProviderRuntimePolicy(
        { model: 'opaque-internal-model', thinkingLevel: 'high', roleAffinity: 'tactical', contextWindow: 200_000, maxTokens: 8_192 },
        { env: {} },
      )
      assert.equal(highCustom.timeoutTier, 'reasoning')
      assert.equal(highCustom.reasoningCapable, true)
      assert.equal(highCustom.noTokenWatchdogMs, REASONING_NO_TOKEN_WATCHDOG_MS)

      // Compaction reserve is derived per profile contextWindow/maxTokens (never hardcoded to 1M primary)
      const smallCtx = resolveProviderRuntimePolicy({ model: 'small-32k', contextWindow: 32_000, maxTokens: 4_096 }, { env: {} })
      const largeCtx = resolveProviderRuntimePolicy({ model: 'large-1m', contextWindow: 1_048_576, maxTokens: 16_384 }, { env: {} })
      assert.ok(smallCtx.compactionReserveTokens < largeCtx.compactionReserveTokens, 'smaller context window must yield smaller compaction reserve')
      assert.ok(smallCtx.compactionReserveTokens <= Math.floor(32_000 * 0.35), 'compaction reserve must stay bounded to candidate window')
    })

    test('providerPool recomputes ProviderRuntimePolicy per failover candidate', async () => {
      const fastPrimary = makeProfile({
        id: 'prof-fast-128k',
        model: 'fast-128k',
        priority: 100,
        contextWindow: 128_000,
        maxTokens: 4_096,
        thinkingLevel: 'off',
        roleAffinity: 'fast',
        inputCostPerMtok: 0.5,
        cachedInputCostPerMtok: 0.1,
        outputCostPerMtok: 1.5,
      })
      const reasoningBackup = makeProfile({
        id: 'prof-reason-256k',
        model: 'reason-256k',
        priority: 50,
        contextWindow: 256_000,
        maxTokens: 16_384,
        thinkingLevel: 'high',
        roleAffinity: 'reasoning',
        inputCostPerMtok: 5.0,
        cachedInputCostPerMtok: 1.0,
        outputCostPerMtok: 20.0,
      })

      const observedPolicies: ProviderRuntimePolicy[] = []
      let calls = 0
      const { models, model } = providerPool(
        [fastPrimary, reasoningBackup],
        'dedupe-judge',
        providerOptionsFor({ id: 'run-failover-policy' }, 'fast', 'dedupe-judge', {
          profile: fastPrimary,
          maxTransportRetries: 0,
          transportRetryBaseMs: 0,
          onCandidatePolicy: policy => observedPolicies.push(policy),
          fetch: async () => {
            calls += 1
            if (calls === 1) {
              return new Response(
                JSON.stringify({ error: { message: 'Temporary 503 on fast primary' } }),
                { status: 503, headers: { 'content-type': 'application/json' } },
              )
            }
            return new Response(
              responsesSse([
                { type: 'response.created', response: { id: 'resp_fo', status: 'in_progress' } },
                { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'msg_fo', role: 'assistant', content: [], status: 'in_progress' } },
                { type: 'response.output_text.delta', output_index: 0, delta: 'ok' },
                {
                  type: 'response.completed',
                  response: {
                    id: 'resp_fo',
                    status: 'completed',
                    output: [{ type: 'message', id: 'msg_fo', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'ok' }] }],
                    usage: { input_tokens: 100, output_tokens: 10 },
                  },
                },
              ]),
              { status: 200, headers: { 'content-type': 'text/event-stream' } },
            )
          },
        }),
      )

      const stream = models.stream(model, {
        systemPrompt: 'Failover policy test.',
        messages: [{ role: 'user', content: 'Check.', timestamp: Date.now() }],
        tools: [],
      })
      for await (const _ev of stream) { /* drain */ }
      const res = await stream.result()
      assert.equal(res.stopReason, 'stop')
      assert.equal(calls, 2)
      assert.equal(observedPolicies.length, 2, 'must recompute ProviderRuntimePolicy for each failover candidate')

      assert.equal(observedPolicies[0]!.profileId, 'prof-fast-128k')
      assert.equal(observedPolicies[0]!.timeoutTier, 'fast')
      assert.equal(observedPolicies[0]!.firstEventTimeoutMs, 30_000)
      assert.equal(observedPolicies[0]!.contextWindow, 128_000)

      assert.equal(observedPolicies[1]!.profileId, 'prof-reason-256k')
      assert.equal(observedPolicies[1]!.timeoutTier, 'reasoning')
      assert.equal(observedPolicies[1]!.firstEventTimeoutMs, REASONING_NO_TOKEN_WATCHDOG_MS)
      assert.equal(observedPolicies[1]!.contextWindow, 256_000)
      assert.ok(
        observedPolicies[1]!.compactionReserveTokens > observedPolicies[0]!.compactionReserveTokens,
        'failover candidate must recompute its own compactionReserveTokens',
      )
      assert.equal(observedPolicies[1]!.pricing.outputCostPerMtok, 20.0)
    })

    test('stream telemetry cleanly splits stallAborts from slowTurns without conflation', async () => {
      const telemetry = createProviderStreamTelemetry(1_000)
      assert.deepEqual(telemetry.snapshot(), { stallAborts: 0, slowTurns: 0 })

      // Stall abort increments ONLY stallAborts
      telemetry.recordStallAbort()
      assert.deepEqual(telemetry.snapshot(), { stallAborts: 1, slowTurns: 0 })

      // Fast completed turn increments neither
      assert.equal(telemetry.recordCompletedTurn(400), false)
      assert.deepEqual(telemetry.snapshot(), { stallAborts: 1, slowTurns: 0 })

      // Slow completed turn increments ONLY slowTurns
      assert.equal(telemetry.recordCompletedTurn(2_500), true)
      assert.deepEqual(telemetry.snapshot(), { stallAborts: 1, slowTurns: 1 })

      // Live providerPool first-event stall increments stallAborts (not slowTurns)
      const liveTelemetry = createProviderStreamTelemetry(10)
      const profile = makeProfile()
      let stallErr: unknown
      try {
        const { models, model } = providerPool([profile], 'worker-investigation', {
          streamTelemetry: liveTelemetry,
          firstEventTimeoutMs: 40,
          idleTimeoutMs: 100,
          totalTimeoutMs: 1_000,
          maxTransportRetries: 0,
          fetch: async (_input, init) => new Promise<Response>((_res, reject) => {
            init?.signal?.addEventListener('abort', () => reject(init.signal?.reason ?? new Error('aborted')), { once: true })
          }),
        })
        const stream = models.stream(model, {
          systemPrompt: 'Stall test.',
          messages: [{ role: 'user', content: 'Wait.', timestamp: Date.now() }],
          tools: [],
        })
        for await (const _ev of stream) { /* drain */ }
        await stream.result()
      } catch (err) {
        stallErr = err
      }
      assert.ok(stallErr instanceof Error)
      assert.deepEqual(liveTelemetry.snapshot(), { stallAborts: 1, slowTurns: 0 })
    })
  })

  // ============================================================================
  // 2. PR-21b: Unified providerOptionsFor across all 5 call sites + no literals
  // ============================================================================

  describe('R2-21b: Unified providerOptionsFor and zero hardcoded firstEventTimeoutMs literals', () => {
    test('zero hardcoded firstEventTimeoutMs numeric literals remain in src/server/ outside provider-runtime-policy.ts', () => {
      const serverDir = resolve('src/server')
      const offenders: string[] = []
      const literalRe = /\bfirstEventTimeoutMs\s*:\s*\d/
      for (const entry of readdirSync(serverDir)) {
        if (!entry.endsWith('.ts') || entry === 'provider-runtime-policy.ts') continue
        const content = readFileSync(join(serverDir, entry), 'utf8')
        const lines = content.split('\n')
        for (let i = 0; i < lines.length; i += 1) {
          if (literalRe.test(lines[i]!)) {
            offenders.push(`src/server/${entry}:${i + 1}: ${lines[i]!.trim()}`)
          }
        }
      }
      assert.deepEqual(offenders, [], `Found hardcoded firstEventTimeoutMs literals outside policy module:\n${offenders.join('\n')}`)
    })

    test('semantic-audit reasoning affinity never gets capped below 60s reasoning tier and injects runId', () => {
      const semanticOpts = providerOptionsFor({ id: 'run-sem-1' }, 'reasoning', 'semantic-audit', {
        profile: makeProfile({ thinkingLevel: 'off', roleAffinity: 'any' }),
      })
      assert.equal(semanticOpts.runId, 'run-sem-1')
      assert.equal(semanticOpts.roleAffinity, 'reasoning')
      assert.equal(semanticOpts.purpose, 'semantic-audit')
      assert.equal(semanticOpts.runtimePolicyManaged, true)
      assert.ok(
        (semanticOpts.firstEventTimeoutMs ?? 0) >= REASONING_NO_TOKEN_WATCHDOG_MS,
        `semantic-audit firstEventTimeoutMs must be >= ${REASONING_NO_TOKEN_WATCHDOG_MS}ms (got ${semanticOpts.firstEventTimeoutMs})`,
      )

      const judgeFastOpts = providerOptionsFor('run-judge-1', 'fast', 'approval-safety-judge', {
        profile: makeProfile({ thinkingLevel: 'off', roleAffinity: 'fast' }),
      })
      assert.equal(judgeFastOpts.runId, 'run-judge-1')
      assert.equal(judgeFastOpts.firstEventTimeoutMs, 20_000)

      const dedupeOpts = providerOptionsFor('run-dedupe-1', 'fast', 'dedupe-judge', {
        profile: makeProfile({ thinkingLevel: 'off', roleAffinity: 'fast' }),
      })
      assert.equal(dedupeOpts.runId, 'run-dedupe-1')
      assert.equal(dedupeOpts.firstEventTimeoutMs, 30_000)

      const patchOpts = providerOptionsFor('run-patch-1', 'reasoning', 'patch-author', {
        profile: makeProfile({ thinkingLevel: 'high', roleAffinity: 'reasoning' }),
      })
      assert.equal(patchOpts.firstEventTimeoutMs, REASONING_NO_TOKEN_WATCHDOG_MS)

      const connOpts = providerOptionsFor(undefined, 'fast', 'connection')
      assert.equal(connOpts.firstEventTimeoutMs, 35_000)
      assert.equal(connOpts.runId, undefined)
    })
  })

  // ============================================================================
  // 3. PR-21c: Pricing truth, provider-reported cost preference, abort-path spend
  // ============================================================================

  describe('R2-21c: Conservative non-Flash pricing, no null-price USD cap bypass, provider-reported & abort-path cost', () => {
    test('non-Flash profiles never silently default to Flash prices and null pricing is strictly rejected', async t => {
      assert.equal(isDefaultFlashModel(DEFAULT_PROVIDER.model), true)
      assert.equal(isDefaultFlashModel('anthropic/claude-opus-4'), false)

      // Direct pricing resolution for non-Flash model without explicit rates -> conservative high fallback
      const opusFallback = resolveProfilePricing({ model: 'anthropic/claude-opus-4' })
      assert.equal(opusFallback.source, 'conservative_fallback')
      assert.equal(opusFallback.inputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.inputCostPerMtok)
      assert.equal(opusFallback.outputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.outputCostPerMtok)
      assert.ok(opusFallback.inputCostPerMtok > DEFAULT_PROVIDER.inputCostPerMtok * 10)

      // estimateCostUsd on a non-Flash model with omitted or null prices uses conservative fallback (NEVER 0 or Flash)
      const conservativeUsd = estimateCostUsd(
        { endpoint: 'https://api.anthropic.com/v1', model: 'anthropic/claude-opus-4', protocol: 'messages', key: 'sk-test-12345678' },
        1_000_000,
        1_000_000,
      )
      assert.equal(conservativeUsd, CONSERVATIVE_FALLBACK_PRICING.inputCostPerMtok + CONSERVATIVE_FALLBACK_PRICING.outputCostPerMtok)

      const flashUsd = estimateCostUsd(
        { endpoint: 'https://openrouter.ai/api/v1', model: DEFAULT_PROVIDER.model, protocol: 'responses', key: 'sk-test-12345678' },
        1_000_000,
        1_000_000,
      )
      assert.equal(flashUsd, DEFAULT_PROVIDER.inputCostPerMtok + DEFAULT_PROVIDER.outputCostPerMtok)

      // saveModelProfile validation on SQLite store
      const { storage } = makeStore(t, 'kovo-r2-21-pricing-')

      // (a) Null pricing MUST be rejected (never disables USD cap)
      await assert.rejects(
        () => saveModelProfile(
          {
            name: 'Null Price Attempt',
            endpoint: 'https://api.openai.com/v1',
            model: 'gpt-5',
            protocol: 'responses',
            key: 'sk-null-price-attempt-123456',
            inputCostPerMtok: null as unknown as number,
            outputCostPerMtok: null as unknown as number,
          },
          storage,
          { skipConnectionCheck: true },
        ),
        /null pricing is forbidden|finite non-negative/i,
      )

      await assert.rejects(
        () => checkModelConnection(
          {
            name: 'Null Price Check',
            endpoint: 'https://api.openai.com/v1',
            model: 'gpt-5',
            protocol: 'responses',
            key: 'sk-null-price-check-123456',
            outputCostPerMtok: null as unknown as number,
          },
          storage,
        ),
        /null pricing is forbidden|finite non-negative/i,
      )

      // (b) requireExplicitPricing rejects non-Flash profile without explicit prices
      await assert.rejects(
        () => saveModelProfile(
          {
            name: 'Strict Opus Missing Prices',
            endpoint: 'https://api.anthropic.com/v1',
            model: 'anthropic/claude-opus-4',
            protocol: 'messages',
            key: 'sk-strict-opus-missing-123456',
          },
          storage,
          { skipConnectionCheck: true, requireExplicitPricing: true },
        ),
        /Explicit inputCostPerMtok and outputCostPerMtok are required/i,
      )

      // (c) Non-Flash profile without explicit prices falls back to conservative pricing (NOT Flash 0.15/0.60)
      const savedConservative = await saveModelProfile(
        {
          name: 'Conservative Opus',
          endpoint: 'https://api.anthropic.com/v1',
          model: 'anthropic/claude-opus-4',
          protocol: 'messages',
          key: 'sk-conservative-opus-123456',
        },
        storage,
        { skipConnectionCheck: true },
      )
      const row = storage.db.select().from(modelProfiles).where(eq(modelProfiles.id, savedConservative.id)).get()!
      assert.equal(row.inputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.inputCostPerMtok)
      assert.equal(row.cachedInputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.cachedInputCostPerMtok)
      assert.equal(row.outputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.outputCostPerMtok)

      // (d) Explicit pricing on non-Flash profile is preserved verbatim (and omitted cached rate defaults to input rate, not Flash 0.003)
      const savedExplicit = await saveModelProfile(
        {
          name: 'Explicit Sonnet',
          endpoint: 'https://api.anthropic.com/v1',
          model: 'anthropic/claude-sonnet-4',
          protocol: 'messages',
          key: 'sk-explicit-sonnet-123456',
          inputCostPerMtok: 3.0,
          outputCostPerMtok: 15.0,
        },
        storage,
        { skipConnectionCheck: true, requireExplicitPricing: true },
      )
      const loaded = privateModelProfiles(storage).find(p => p.id === savedExplicit.id)!
      assert.equal(loaded.inputCostPerMtok, 3.0)
      assert.equal(loaded.cachedInputCostPerMtok, 3.0)
      assert.equal(loaded.outputCostPerMtok, 15.0)
    })

    test('prefers provider-reported cost when present in SSE usage payload', async () => {
      const profile = makeProfile({
        inputCostPerMtok: 1.0,
        cachedInputCostPerMtok: 0.25,
        outputCostPerMtok: 4.0,
      })
      const usages: UsageEvent[] = []
      const { models, model } = providerPool([profile], 'worker-investigation', {
        onUsage: u => usages.push(u),
        maxTransportRetries: 0,
        fetch: async () => new Response(
          responsesSse([
            { type: 'response.created', response: { id: 'resp_cost', status: 'in_progress' } },
            { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'msg_cost', role: 'assistant', content: [], status: 'in_progress' } },
            { type: 'response.output_text.delta', output_index: 0, delta: 'done' },
            {
              type: 'response.completed',
              response: {
                id: 'resp_cost',
                status: 'completed',
                output: [{ type: 'message', id: 'msg_cost', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'done' }] }],
                usage: { input_tokens: 1_000, output_tokens: 500, cost: 0.0425 },
              },
            },
          ]),
          { status: 200, headers: { 'content-type': 'text/event-stream' } },
        ),
      })

      const stream = models.stream(model, {
        systemPrompt: 'Cost reporting test.',
        messages: [{ role: 'user', content: 'Hi.', timestamp: Date.now() }],
        tools: [],
      })
      for await (const _ev of stream) { /* drain */ }
      await stream.result()

      assert.equal(usages.length, 1)
      assert.equal(usages[0]!.costUsd, 0.0425)
      assert.equal(usages[0]!.costSource, 'provider_reported')
      assert.equal(Boolean(usages[0]!.costEstimated), false)
    })

    test('mid-stream abort/stall after streamed deltas records > 0 estimated USD spend labeled as estimate', async t => {
      const runId = `run-r2-21-abort-cost-${Date.now()}`
      t.after(() => disposeRunTokenTelemetry(runId))

      const profile = makeProfile({
        inputCostPerMtok: 2.0,
        cachedInputCostPerMtok: 0.5,
        outputCostPerMtok: 10.0,
      })
      const usages: UsageEvent[] = []
      const telemetryEvents: ProviderUsageTelemetryInput[] = []
      const encoder = new TextEncoder()

      const { models, model } = providerPool([profile], 'worker-investigation', {
        runId,
        onUsage: u => usages.push(u),
        onTelemetry: ev => telemetryEvents.push(ev),
        firstEventTimeoutMs: 500,
        idleTimeoutMs: 60,
        totalTimeoutMs: 2_000,
        maxTransportRetries: 0,
        fetch: async () => {
          const body = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(encoder.encode(responsesSse([
                { type: 'response.created', response: { id: 'resp_abort', status: 'in_progress' } },
                { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'msg_abort', role: 'assistant', content: [], status: 'in_progress' } },
                { type: 'response.output_text.delta', output_index: 0, delta: 'Streamed partial investigation findings before mid-stream stall... ' },
                { type: 'response.output_text.delta', output_index: 0, delta: 'More output tokens streamed before upstream hung.' },
              ])))
              // Never close -> triggers idleTimeoutMs stall before terminal usage frame
            },
          })
          return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } })
        },
      })

      const stream = models.stream(model, {
        systemPrompt: 'Abort-path cost test.',
        messages: [{ role: 'user', content: 'Analyze target.', timestamp: Date.now() }],
        tools: [],
      })
      for await (const _ev of stream) { /* drain */ }
      const result = await stream.result()
      assert.equal(result.stopReason, 'error')

      assert.equal(usages.length, 1, 'mid-stream stall/abort must still emit estimated usage')
      assert.ok(usages[0]!.costUsd > 0, `abort-path costUsd must be > 0 (got ${usages[0]!.costUsd})`)
      assert.ok(usages[0]!.outputTokens > 0, `abort-path estimated outputTokens must be > 0 (got ${usages[0]!.outputTokens})`)
      assert.equal(usages[0]!.costEstimated, true, 'abort-path spend must be labeled costEstimated=true')
      assert.equal(usages[0]!.costSource, 'abort_delta_estimate')

      const summary = getRunTokenTelemetrySummary(runId)
      assert.ok(summary.totalCostUsd > 0, 'token telemetry must record abort-path totalCostUsd > 0')
      assert.ok(summary.retryStallWasteUsd > 0, 'token telemetry must attribute abort-path spend to retryStallWasteUsd')
      assert.ok(telemetryEvents.some(ev => ev.outcome === 'stalled' && (ev.costUsd ?? 0) > 0))
    })
  })

  // ============================================================================
  // 4. PR-21d: bench-ledger.ts record-only costPerConfirmed & wastedUsd
  // ============================================================================

  describe('R2-21d: bench-ledger persists record-only costPerConfirmed and wastedUsd without gating', () => {
    test('appendLedgerRow computes/persists costPerConfirmed & wastedUsd and never gates on cost thresholds', t => {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-r2-21-ledger-'))
      t.after(() => rmSync(dir, { recursive: true, force: true }))
      const ledgerPath = join(dir, 'ledger.jsonl')

      assert.equal(computeCostPerConfirmed(2.5, 10), 0.25)
      assert.equal(computeCostPerConfirmed(2.5, 0), null)

      // Auto-computed costPerConfirmed + explicit wastedUsd
      const row1 = appendLedgerRow(makeLedgerRow({ gitSha: TEST_GIT_SHA, confirmed: 10, costUsd: 2.5, wastedUsd: 0.42 }), ledgerPath)
      assert.equal(row1.costPerConfirmed, 0.25)
      assert.equal(row1.wastedUsd, 0.42)

      // Zero confirmed -> costPerConfirmed is null; omitted wastedUsd -> null
      const row2 = appendLedgerRow(makeLedgerRow({ gitSha: TEST_GIT_SHA, confirmed: 0, recall: 0, costUsd: 5.0 }), ledgerPath)
      assert.equal(row2.costPerConfirmed, null)
      assert.equal(row2.wastedUsd, null)

      // Record-only / no gate: arbitrarily high costPerConfirmed & wastedUsd still succeed cleanly
      const row3 = appendLedgerRow(makeLedgerRow({ gitSha: TEST_GIT_SHA, confirmed: 1, costUsd: 999.0, wastedUsd: 500.0 }), ledgerPath)
      assert.equal(row3.costPerConfirmed, 999.0)
      assert.equal(row3.wastedUsd, 500.0)

      const loaded = readLedgerRows(ledgerPath)
      assert.equal(loaded.length, 3)
      assert.equal(loaded[0]!.costPerConfirmed, 0.25)
      assert.equal(loaded[0]!.wastedUsd, 0.42)
      assert.equal(loaded[1]!.costPerConfirmed, null)
      assert.equal(loaded[1]!.wastedUsd, null)
      assert.equal(loaded[2]!.costPerConfirmed, 999.0)
      assert.equal(loaded[2]!.wastedUsd, 500.0)

      const cmp = compareLedgerRows(loaded[0]!, loaded[2]!)
      assert.equal(cmp.costPerConfirmedDelta, 998.75)
      assert.equal(cmp.wastedUsdDelta, 499.58)
    })
  })
})

// Consolidated from tests/r2-ws15-verify-ux.test.ts.
describe('R2-WS15 verify UX and script integrity', () => {
  /** Compile and load `extractReplayInfraFailure` + `ReplayFailureCallout` directly from `queue-read.tsx`. */
  function loadReplayCalloutModule(): {
    extractReplayInfraFailure: (finding: { status?: string; verification?: string | null }, replayDiff?: unknown) => string | null
    ReplayFailureCallout: (props: { reason: string }) => React.ReactElement
  } {
    const src = readFileSync(join(process.cwd(), 'src/components/run/views/queue-read.tsx'), 'utf8')
    const start = src.indexOf('const REPLAY_INFRA_ERROR_RE =')
    const end = src.indexOf('/** Code locations list shared by Queue and Finding inspectors. */')
    assert.ok(start >= 0 && end > start, 'Expected replay callout helpers in queue-read.tsx')
    const snippet = src.slice(start, end)
    const transpiled = ts.transpileModule(snippet, {
      compilerOptions: {
        module: ts.ModuleKind.CommonJS,
        target: ts.ScriptTarget.ES2022,
        jsx: ts.JsxEmit.React,
      },
    }).outputText
    const exportsObj: Record<string, unknown> = {}
    const StubIcon = ({ name, className }: { name: string; className?: string }) =>
      React.createElement('span', { 'data-icon': name, className })
    const fn = new Function('exports', 'React', 'normFStatus', 'Icon', transpiled)
    fn(exportsObj, React, normFStatus, StubIcon)
    return exportsObj as {
      extractReplayInfraFailure: (finding: { status?: string; verification?: string | null }, replayDiff?: unknown) => string | null
      ReplayFailureCallout: (props: { reason: string }) => React.ReactElement
    }
  }

  function makeTempDir(prefix: string, t: test.TestContext): string {
    const dir = mkdtempSync(join(tmpdir(), `kovo-ws15-${prefix}-`))
    t.after(() => {
      try { rmSync(dir, { recursive: true, force: true }) } catch { /* ignore */ }
    })
    return dir
  }

  function makeStore(t: test.TestContext) {
    const dir = makeTempDir('store', t)
    const storage = new Store(dir)
    t.after(() => storage.close())
    return { dir, storage }
  }

  function makeAttemptReport(attempt: 1 | 2, digest: string) {
    return {
      attempt,
      nonce: `nonce-${digest}`,
      exitCode: 0,
      durationMs: 5,
      oraclePassed: true,
      failures: [],
      claimCount: 1,
      exchangeCount: 2,
      transcriptDigest: digest,
      signaturesValid: true,
      causal: [],
      title: null,
      nonceMismatch: false,
      rejectedBy: null,
      missingEvidence: [],
      transcriptSummary: [],
    }
  }

  function makeDummyBackend(onOpenSession?: () => void): WorkerBackend {
    return {
      async run() {
        return { exitCode: 0, stdout: '', stderr: '', outputs: {}, durationMs: 1, timedOut: false }
      },
      async verifyStaticAst() {
        return {
          verified: false,
          engine: 'ast-grep',
          repo: 'app',
          file: 'src/a.ts',
          startLine: 1,
          endLine: 1,
          matchedLines: [],
          codeExcerpt: '',
          matchCount: 0,
          durationMs: 1,
        }
      },
      async openSession() {
        onOpenSession?.()
        throw new Error('openSession should not have been called')
      },
    }
  }

  function makeExecVerifier(
    storage: Store,
    opts: {
      backend?: WorkerBackend
      canaryBroker?: CanaryBroker
      vault?: DerivedCapabilityVault
    } = {},
  ) {
    const broker = new RequestBroker()
    const canaryBroker = opts.canaryBroker ?? new CanaryBroker({ storage })
    const backend = opts.backend ?? makeDummyBackend()
    const host: ExecVerifyHost = {
      storage,
      broker,
      browser: null as unknown as ExecVerifyHost['browser'],
      canaryBroker,
      backend,
      approvedOriginsSet: run => new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)),
      permitted: (run, origin) => run.candidates.some(c => run.approved.includes(c.id) && c.origin === origin),
      check: job => storage.run(job.assignment.runId),
      buildGrant: (_job, run, permitted) => ({
        grant: makeLabGrant([...permitted][0] ?? run.candidates[0]!.origin),
        secrets: [],
        currentSecrets: () => [],
      }),
      projectReposMount: () => ({ reposDir: undefined, mountedRepos: [] }),
      isCanaryDnsConfigured: () => false,
      isCanaryListenerConfigured: () => false,
      markEndpointCoverage: () => undefined,
      markReplaySpecCoverage: () => undefined,
      waitForTier3Approval: async () => ({ approved: true }),
      postVerificationVerdict: () => null,
      cancelSiblingTrialsOnConfirmation: () => undefined,
      scheduleVariantSweepForFinding: () => undefined,
      completeWorker: () => undefined,
      recordSpecVerification: () => undefined,
      resolveInlineVerdictRow: (_runId, row) => row,
      ...(opts.vault ? { capabilityVaultFor: () => opts.vault! } : {}),
    }
    return new ExecVerifier(host)
  }

  function makeHttpChainSpec(origin: string, overrides: Partial<Extract<DeclarativeReplaySpec, { kind: 'http_chain' }>> = {}): Extract<DeclarativeReplaySpec, { kind: 'http_chain' }> {
    return {
      version: 1,
      kind: 'http_chain',
      spaCatchallControl: false,
      origin,
      title: 'Cross-tenant order read',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Unauthorized cross-tenant read',
      impact: 'Foreign tenant record disclosed',
      remediation: 'Enforce tenant check',
      recheckInstructions: 'Replay request',
      assertionsJq: 'true',
      steps: [
        {
          id: 'control',
          role: 'control',
          description: 'Control request',
          request: { origin, method: 'GET', pathAndQuery: '/api/orders/1', followRedirects: false },
        },
        {
          id: 'probe',
          role: 'probe',
          description: 'Probe request',
          request: { origin, method: 'GET', pathAndQuery: '/api/orders/2', followRedirects: false },
        },
      ],
      ...overrides,
    }
  }

  // ============================================================================
  // 1. R2-H-16: Non-destructive script persistence & SHA-256 integrity check
  // ============================================================================

  test('R2-H-16: persistAgentScriptProof preserves executable script without heuristic redaction while scrubbing exact secrets and titles', async (t) => {
    const origin = 'http://127.0.0.1:4510'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'verification', asset, 'Verifier', 'Persist script proof')
    const verifier = makeExecVerifier(storage)

    // Ordinary script containing synthetic forged JWT + password literal + Bearer header (NOT in allSecrets).
    const syntheticJwt = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyMSIsInJvbGUiOiJhZG1pbiJ9.'
    const rawScript = [
      `const forged = "${syntheticJwt}";`,
      `const loginBody = { username: "demo", password: "synthetic-demo-password" };`,
      `const authHeader = "Bearer synthetic-bearer-value-12345";`,
      `export default async function run(ctx) { return ctx.result({ title: "JWT alg=none bypass" }); }`,
    ].join('\n')
    const expectedSha = createHash('sha256').update(rawScript).digest('hex')

    const secretInTitle = 'sk-real-secret-value-99999'
    const persisted = verifier.persistAgentScriptProof({
      run,
      assignment,
      script: rawScript,
      runtime: 'ts',
      title: `JWT bypass exposing ${secretInTitle}`,
      secrets: [{ value: secretInTitle, placeholder: '[redacted:api-key]' }],
      proof: {
        verdict: {
          confirmed: true,
          reason: 'confirmed',
          detail: 'Two fresh runs confirmed auth bypass.',
          attempts: [makeAttemptReport(1, 'a'.repeat(64)), makeAttemptReport(2, 'a'.repeat(64))],
          disagreements: [],
          claimTitle: null,
          rejectedBy: null,
          missingEvidence: [],
          transcriptSummary: [],
        },
        exchanges: [
          {
            exchangeId: 'ex-ctrl-1',
            method: 'GET',
            pathAndQuery: '/api/admin/me',
            origin,
            status: 401,
            sessionRole: 'control',
            requestHeaders: {},
            responseHeaders: {},
          },
          {
            exchangeId: 'ex-probe-1',
            method: 'GET',
            pathAndQuery: '/api/admin/me',
            origin,
            status: 200,
            sessionRole: 'probe',
            requestHeaders: {},
            responseHeaders: {},
          },
        ],
        receipt: {
          receipt: {
            vulnClass: 'jwt_forgery',
            target: { origin, method: 'GET', pathAndQuery: '/api/admin/me' },
            exchangeIds: ['ex-ctrl-1', 'ex-probe-1'],
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: 'Forged token bypassed authentication',
          },
          verification: {
            confirmed: true,
            vulnClass: 'jwt_forgery',
            rule: 'auth_bypass',
            reason: 'Forged JWT accepted where baseline returned 401',
            observed: '200 vs 401',
            expected: '401',
          },
        },
        compositeReceipt: null,
        vulnClass: 'jwt_forgery',
        transcriptDigests: ['a'.repeat(64)],
        sealedCapabilities: [],
        transcriptRecords: [],
        hostTranscript: null,
        claimTitle: null,
        severity: 'high',
        description: null,
      },
    })

    const specRow = storage.getReplaySpec(run.id, persisted.replaySpecId)
    const envelope = (specRow.spec as { agentScript?: AgentScriptProofEnvelope }).agentScript
    assert.ok(envelope, 'persisted replay spec must carry agentScript envelope')
    assert.equal(envelope.scriptSha256, expectedSha)
    // Executable script MUST NOT have been heuristically mangled by `redact()`.
    assert.equal(envelope.script, rawScript)
    assert.ok(envelope.script.includes(syntheticJwt))
    assert.ok(envelope.script.includes('synthetic-demo-password'))
    assert.ok(envelope.script.includes('Bearer synthetic-bearer-value-12345'))
    assert.deepEqual(verifyPersistedScriptIntegrity(envelope, expectedSha), { ok: true, actualSha256: expectedSha })

    // Title MUST still have known secrets redacted (H-18 step 8).
    const findingRow = storage.db.select().from(findings).all().find(f => f.id === persisted.findingId)
    assert.ok(findingRow)
    assert.ok(!findingRow.finding.title.includes(secretInTitle), 'known secret must be redacted from title')
  })

  test('R2-H-16: retestPersistedAgentScript and reverifyAgentScriptProof return inconclusive (never fixed/dismissed) on SHA-256 mismatch', async (t) => {
    const origin = 'http://127.0.0.1:4511'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'verification', asset, 'Verifier', 'Check SHA integrity')
    let openSessionCalled = false
    const backend = makeDummyBackend(() => { openSessionCalled = true })
    const verifier = makeExecVerifier(storage, { backend })
    const broker = new RequestBroker()

    const originalScript = 'const tok = "eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ."; export default async () => {};'
    const originalSha = createHash('sha256').update(originalScript).digest('hex')
    const redactedCorruptedScript = 'const tok = "[redacted]"; export default async () => {};'

    const tamperedEnvelope: AgentScriptProofEnvelope = {
      kind: 'agent_script',
      runtime: 'ts',
      script: redactedCorruptedScript,
      scriptSha256: originalSha,
      verdict: 'confirmed',
      vulnClass: 'jwt_forgery',
      exchangeIds: ['ex-1'],
      transcriptDigests: ['b'.repeat(64)],
      confirmedAt: Date.now(),
    }

    const check = verifyPersistedScriptIntegrity(tamperedEnvelope, originalSha)
    assert.equal(check.ok, false)
    if (!check.ok) assert.equal(check.reason, PERSISTED_SCRIPT_INTEGRITY_ERROR)

    // 1) Retest path MUST return `inconclusive`, NEVER `fixed` or `dismissed`, and never open a worker session.
    const retest = await retestPersistedAgentScript(tamperedEnvelope, {
      spec: makeHttpChainSpec(origin),
      broker,
      grant: makeLabGrant(origin),
      backend,
      signal: new AbortController().signal,
      origin,
    })
    assert.equal(retest.verdict, 'inconclusive')
    assert.equal(retest.replay.verdict, 'inconclusive')
    assert.equal(openSessionCalled, false)
    assert.match(retest.replay.outcome.reason ?? '', /SHA-256 mismatch/i)

    // 2) Reverify path MUST also return `inconclusive`, NEVER `dismissed`, and preserve existing finding reason.
    const findingId = randomUUID()
    const spec = { ...makeHttpChainSpec(origin, { cwe: 'CWE-347', category: 'auth-identity' }), agentScript: tamperedEnvelope }
    const specRow = storage.createReplaySpec(run, assignment, findingId, spec, [origin], {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        verificationTier: 'runtime_confirmed',
        controlPassed: true,
        assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
        stepStatuses: [],
        retriesRemaining: 1,
      },
      proof: {
        replaySpecId: '',
        findingId,
        verdict: 'confirmed',
        runtime: 'ts',
        scriptSha256: originalSha,
        artifactId: null,
        receipt: null,
        createdAt: Date.now(),
      },
    })
    const originalReason = 'Forged alg=none JWT grants access to /api/admin/me.'
    storage.upsertChainFinding(run, asset.id, {
      id: findingId,
      origin,
      title: 'JWT alg=none authentication bypass',
      status: 'confirmed',
      severity: 'high',
      reason: originalReason,
      remediation: 'Pin JWT algorithm.',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      category: 'auth-identity',
      cwe: 'CWE-347',
      confidence: 'high',
      verification: 'ProofReceipt ex-1 · auth_bypass rule · confirmed',
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
      replaySpecId: specRow.id,
    }, specRow.id, [origin])

    const proofRecord = storage.replaySpecProof(run.id, specRow.id)!
    const reverify = await verifier.reverifyAgentScriptProof(run, {
      job: { assignment, controller: new AbortController() } as unknown as Parameters<ExecVerifier['reverifyAgentScriptProof']>[1]['job'],
      grant: makeLabGrant(origin),
      currentSecrets: () => [],
      findingId,
      replaySpecId: specRow.id,
    }, proofRecord)
    assert.ok(reverify)
    assert.equal(reverify.status, 'inconclusive')
    assert.equal(openSessionCalled, false)
    const updatedRow = storage.db.select().from(findings).all().find(f => f.id === findingId)
    assert.equal(updatedRow?.finding.status, 'inconclusive')
    assert.equal(updatedRow?.finding.reason, originalReason, 'existing finding description must be preserved on integrity-mismatch inconclusive')
  })

  // ============================================================================
  // 2. R2-H-14 / H-18: CWE receipt binding, class drift, OOB structured selection, store chokepoint
  // ============================================================================

  test('R2-H-14 / H-18: bindConfirmedFindingIdentity binds CWE/category strictly to verified receipt class and rejects class drift', () => {
    const origin = 'http://127.0.0.1:4512'
    assert.equal(cweFamilyForReceiptClass('ssrf').cwe, 'CWE-918')
    assert.equal(cweFamilyForReceiptClass('xxe').cwe, 'CWE-611')
    assert.equal(cweFamilyForReceiptClass('open_redirect').cwe, 'CWE-601')
    assert.equal(isCweConsistentWithReceiptClass('CWE-89', 'ssrf'), false)
    assert.equal(isCweConsistentWithReceiptClass('CWE-918', 'ssrf'), true)
    assert.equal(isCweConsistentWithReceiptClass('CWE-863', 'bola'), true)

    const existing: Finding = {
      id: randomUUID(),
      origin,
      title: 'Mislabeled SQLi claim',
      status: 'pending',
      severity: 'high',
      reason: 'Model claimed SQLi but receipt proved SSRF.',
      remediation: 'Fix it.',
      evidenceIds: [],
      scopeRevision: 1,
      category: 'injection-input',
      cwe: 'CWE-89',
    }
    const mislabelledSpec = makeHttpChainSpec(origin, {
      title: 'Mislabeled SQLi spec',
      cwe: 'CWE-89',
      category: 'injection-input',
    })
    const ssrfReplay: ReplayVerificationResult = {
      verdict: 'confirmed',
      verificationTier: 'runtime_confirmed',
      outcome: { confirmed: true, controlPassed: true, observed: 'OOB hit', expected: 'OOB hit' },
      exchangeIds: ['ex-1'],
      exchanges: [],
      evidencePayload: {},
      evidenceSha256: 'c'.repeat(64),
      receipt: {
        mode: 'strict',
        receipt: {
          vulnClass: 'ssrf',
          target: { origin, method: 'POST', pathAndQuery: '/api/fetch' },
          exchangeIds: ['ex-1'],
          oobEventIds: ['oob-1'],
          browserTraceIds: [],
          claimedDelta: 'Server fetched canary URL',
        },
        verification: {
          confirmed: true,
          vulnClass: 'ssrf',
          rule: 'oob',
          reason: 'OOB callback delivered',
          observed: 'delivered',
          expected: 'delivered',
        },
      },
    }

    // Mismatched spec.cwe (CWE-89) MUST be overridden by the confirmed receipt class (CWE-918 / ssrf-redirects).
    const bound = bindConfirmedFindingIdentity(existing, mislabelledSpec, ssrfReplay)
    assert.equal(bound.cwe, 'CWE-918')
    assert.equal(bound.category, 'ssrf-redirects')

    // In-family spec.cwe (CWE-863 within authorization family) is preserved.
    const authSpec = makeHttpChainSpec(origin, { cwe: 'CWE-863', category: 'broken-access-control' })
    const bolaReplay: ReplayVerificationResult = {
      ...ssrfReplay,
      receipt: {
        mode: 'strict',
        receipt: {
          vulnClass: 'bola',
          target: { origin, method: 'GET', pathAndQuery: '/api/orders/2' },
          exchangeIds: ['ex-1'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Foreign order returned',
        },
        verification: {
          confirmed: true,
          vulnClass: 'bola',
          rule: 'impact',
          reason: 'Cross-tenant read confirmed',
          observed: '200',
          expected: '403',
        },
      },
    }
    const boundInFamily = bindConfirmedFindingIdentity(existing, authSpec, bolaReplay)
    assert.equal(boundInFamily.cwe, 'CWE-863')
    assert.equal(boundInFamily.category, 'broken-access-control')
  })

  test('H-18: findOobMatchingReplaySpec uses structured fields only (never substring scan) and store chokepoint protects confirmed identity', async (t) => {
    const origin = 'http://127.0.0.1:4513'
    const otherOrigin = 'http://127.0.0.1:4599'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'verification', asset, 'Verifier', 'Check OOB spec selection')

    const subId = 'sub-real-12345'
    const carrierId = 'ex-carrier-67890'
    // Spoofed spec embedding subId and carrierId inside its title/impact text (NOT structured fields).
    const spoofSpec = makeHttpChainSpec(origin, {
      title: `Spoofed finding mentioning ${subId} and ${carrierId}`,
      impact: `Contains ${subId}`,
    })
    const realSpec = {
      ...makeHttpChainSpec(origin, { title: 'Real SSRF spec', cwe: 'CWE-918', category: 'ssrf-redirects' }),
      agentScript: {
        kind: 'agent_script' as const,
        runtime: 'ts' as const,
        script: 'export default async () => {}',
        scriptSha256: createHash('sha256').update('export default async () => {}').digest('hex'),
        verdict: 'confirmed' as const,
        vulnClass: 'ssrf',
        exchangeIds: [carrierId],
        transcriptDigests: [],
        confirmedAt: Date.now(),
      },
    }
    const wrongOriginSpec = {
      ...makeHttpChainSpec(otherOrigin, { title: 'Other origin spec', cwe: 'CWE-918', category: 'ssrf-redirects' }),
      oobSubscriptionId: subId,
    } as unknown as DeclarativeReplaySpec

    const spoofRow: ReplaySpecRow = storage.createReplaySpec(run, assignment, randomUUID(), spoofSpec, [origin])
    const wrongOriginRow: ReplaySpecRow = storage.createReplaySpec(run, assignment, randomUUID(), wrongOriginSpec, [otherOrigin])
    const realRow: ReplaySpecRow = storage.createReplaySpec(run, assignment, randomUUID(), realSpec, [origin])

    // Substring spoof in title/impact MUST NOT match.
    assert.equal(
      findOobMatchingReplaySpec([spoofRow, wrongOriginRow], { subscriptionId: subId, carrierExchangeId: carrierId, origin }),
      undefined,
    )
    // Structured match on same origin MUST match the real row.
    assert.equal(
      findOobMatchingReplaySpec([spoofRow, wrongOriginRow, realRow], { subscriptionId: subId, carrierExchangeId: carrierId, origin })?.id,
      realRow.id,
    )

    // Store chokepoint: confirmed finding cannot have fingerprintHash/replaySpecId/identity mutated via updateProposedFinding or upsertChainFinding.
    const confirmedId = randomUUID()
    const confirmedSpec = storage.createReplaySpec(run, assignment, confirmedId, makeHttpChainSpec(origin), [origin], {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        verificationTier: 'runtime_confirmed',
        controlPassed: true,
        assertionSummary: { observed: '200', expected: '403' },
        stepStatuses: [],
        retriesRemaining: 1,
      },
    })
    const swapSpec = storage.createReplaySpec(run, assignment, confirmedId, makeHttpChainSpec(origin, { cwe: 'CWE-78', title: 'Swapped RCE' }), [origin])
    const origFp = 'fp-immutable-001'
    storage.upsertChainFinding(run, asset.id, {
      id: confirmedId,
      origin,
      title: 'Confirmed BOLA',
      status: 'confirmed',
      severity: 'medium',
      reason: 'Cross-tenant disclosure.',
      remediation: 'Check ownership.',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      category: 'broken-access-control',
      cwe: 'CWE-639',
      fingerprintHash: origFp,
      confidence: 'high',
      verification: 'Zero-LLM confirmed',
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
      replaySpecId: confirmedSpec.id,
    }, confirmedSpec.id, [origin])

    const afterProposed = storage.updateProposedFinding(run, confirmedId, {
      replaySpecId: swapSpec.id,
      fingerprintHash: 'fp-mutated-999',
      finding: { cwe: 'CWE-78', title: 'Mutated', severity: 'critical', category: 'injection-input' },
    })
    assert.equal(afterProposed.cwe, 'CWE-639')
    assert.equal(afterProposed.replaySpecId, confirmedSpec.id)
    assert.equal(afterProposed.fingerprintHash, origFp)
    const dbRow = storage.db.select().from(findings).all().find(f => f.id === confirmedId)
    assert.equal(dbRow?.fingerprintHash, origFp)
    assert.equal(dbRow?.replaySpecId, confirmedSpec.id)
  })

  // ============================================================================
  // 3. H-20: Run-scoped late OOB carrier map (request-side only, rejects echo-only)
  // ============================================================================

  test('H-20: ExecVerifier run-scoped OOB carrier map promotes late prove.oob callbacks and rejects echo-only carriers', async (t) => {
    const origin = 'http://127.0.0.1:4514'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'verification', asset, 'Verifier', 'OOB late promotion')
    const canaryBroker = new CanaryBroker({ storage })
    const verifier = makeExecVerifier(storage, { canaryBroker })

    assert.deepEqual(probeCanaryClass(`ssrf:prove_oob (${origin})`), { vulnClass: 'ssrf', origin, param: null })

    const token = 'oobtok1234567890abcdef'
    const canaryId = randomUUID()
    storage.db.insert(canaries).values({
      id: canaryId,
      runId: run.id,
      assignmentId: assignment.id,
      token,
      purpose: `ssrf:prove_oob (${origin})`,
      createdAt: Date.now(),
    }).run()

    // Echo-only carrier (token only in responseBody, not in path/headers/requestBody) MUST be rejected.
    verifier.recordOobCarrier(run.id, token, {
      exchangeId: 'ex-echo-only',
      origin,
      method: 'GET',
      pathAndQuery: '/api/echo',
      status: 200,
      personaHandle: null,
      assignmentId: assignment.id,
      reqHeaders: {},
      respHeaders: {},
      requestBody: '',
      responseBody: `reflected ${token}`,
    })
    assert.equal(verifier.getOobCarrier(run.id, token), undefined, 'echo-only carrier must not be stored')

    // Real request-side carrier (token in requestBody) IS recorded even without a SQLite broker_exchanges row.
    verifier.recordOobCarrier(run.id, token, {
      exchangeId: 'ex-prove-oob-1',
      origin,
      method: 'POST',
      pathAndQuery: '/api/webhooks/test',
      status: 202,
      personaHandle: 'member_a',
      assignmentId: assignment.id,
      reqHeaders: { 'content-type': 'application/json' },
      respHeaders: {},
      requestBody: JSON.stringify({ url: `http://127.0.0.1:9999/c/${token}` }),
      responseBody: '{"queued":true}',
    })
    assert.ok(verifier.getOobCarrier(run.id, token))

    const subId = `sub-${randomUUID()}`
    const converted = verifier.convertOobPromotions(run.id, [{
      stage: 'late',
      latencyMs: 12_500,
      subscription: {
        id: subId,
        runId: run.id,
        canaryId,
        token,
        artifact: 'ssrf:prove_oob',
        status: 'promoted',
        immediateMs: 3_000,
        windowMs: 60_000,
        createdAt: Date.now() - 15_000,
        expiresAt: Date.now() + 45_000,
        promotedAt: Date.now(),
        callbackId: 'cb-1',
      },
      callback: {
        callbackId: 'cb-1',
        token,
        canaryId,
        protocol: 'http',
        method: 'GET',
        path: `/c/${token}`,
        remoteAddress: '127.0.0.1',
        headers: {},
        receivedAt: Date.now(),
      },
    } as unknown as ReturnType<CanaryBroker['promoteLate']>[number]])

    assert.equal(converted, 1)
    const promoted = storage.db.select().from(findings).all().find(f => f.runId === run.id && f.finding.cwe === 'CWE-918')
    assert.ok(promoted, 'late OOB callback should promote into a confirmed CWE-918 finding')
    assert.equal(promoted.finding.status, 'confirmed')
    assert.equal(promoted.verificationTier, 'runtime_confirmed')
  })

  // ============================================================================
  // 4. R2-H-22: DooD RPC scratch dir staging via prepareSessionScratchDir(sid, 'rpc')
  // ============================================================================

  test('R2-H-22: resolveVerifyRpcHostDir stages under per-session scratch rpc subdir so resolveDoodMountArg succeeds', (t) => {
    const scratchDir = makeTempDir('dood-scratch', t)
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_CONTAINER_SCRATCH_DIR: scratchDir,
      KOVO_WORKER_SCRATCH_VOLUME: 'kovo_worker_scratch',
    }
    const rpcDir = resolveVerifyRpcHostDir('assign-42', 1, env)
    assert.ok(rpcDir, 'DooD mode must return a staged scratch directory')
    assert.ok(rpcDir.startsWith(scratchDir + '/'), `expected rpcDir under ${scratchDir}, got ${rpcDir}`)
    assert.ok(rpcDir.endsWith('/rpc'), `expected rpcDir to use per-session /rpc subdir, got ${rpcDir}`)
    assert.ok(!rpcDir.startsWith('/dev/shm'), 'DooD RPC dir must never use /dev/shm')

    const mountArg = resolveDoodMountArg(rpcDir, '/run/kovo-verify', { env })
    assert.match(mountArg, /^type=volume,source=kovo_worker_scratch,target=\/run\/kovo-verify,volume-subpath=[^,]+\/rpc$/)
  })

  // ============================================================================
  // 5. H-39 sensitive scriptPath refusal, R2-C-2 param safety, warmPoolPolicy & H-11 options
  // ============================================================================

  test('H-39: readAgentProofScript refuses sensitive repo files, symlinks, and traversal while reading normal scripts', (t) => {
    const { storage } = makeStore(t)
    const verifier = makeExecVerifier(storage)
    const reposDir = makeTempDir('repos', t)
    const outsideDir = makeTempDir('outside', t)

    mkdirSync(join(reposDir, 'scripts'), { recursive: true })
    mkdirSync(join(reposDir, '.ssh'), { recursive: true })
    mkdirSync(join(reposDir, '.git'), { recursive: true })
    mkdirSync(join(reposDir, 'credentials'), { recursive: true })

    writeFileSync(join(reposDir, 'scripts/proof.ts'), 'export default async function () { return true }\n')
    writeFileSync(join(reposDir, '.env'), 'DB_PASS=secret\n')
    writeFileSync(join(reposDir, '.env.production.js'), 'module.exports = { secret: "x" }\n')
    writeFileSync(join(reposDir, '.ssh/id_rsa'), 'PRIVATE KEY\n')
    writeFileSync(join(reposDir, '.git/config'), '[remote "origin"]\nurl = https://u:p@example.com/r.git\n')
    writeFileSync(join(reposDir, 'secrets.json'), '{"apiKey":"123"}\n')
    writeFileSync(join(reposDir, 'server.pem'), 'PEM DATA\n')
    writeFileSync(join(reposDir, 'credentials/prod.txt'), 'token=abc\n')
    writeFileSync(join(outsideDir, 'escape.ts'), 'export default 1\n')
    symlinkSync(join(reposDir, '.env'), join(reposDir, 'scripts/link-to-env.ts'))
    symlinkSync(join(outsideDir, 'escape.ts'), join(reposDir, 'scripts/link-outside.ts'))

    assert.equal(isSensitiveRepoEntry('.ssh', '.ssh', true), true)
    assert.equal(isSensitiveRepoRelativePath('.env.production.js'), true)
    assert.equal(isSensitiveRepoRelativePath('scripts/proof.ts'), false)

    assert.match(verifier.readAgentProofScript(reposDir, 'scripts/proof.ts'), /return true/)

    for (const blocked of [
      '.env',
      '.env.production.js',
      '.ssh/id_rsa',
      '.git/config',
      'secrets.json',
      'server.pem',
      'credentials/prod.txt',
      'scripts/link-to-env.ts',
      'scripts/link-outside.ts',
      '../outside/escape.ts',
    ]) {
      assert.throws(
        () => verifier.readAgentProofScript(reposDir, blocked),
        /sensitive|workspace/i,
        `expected readAgentProofScript to refuse "${blocked}"`,
      )
    }
  })

  test('H-11: composite verify options derive attacker and forbidden-shortcut personas from the grant', () => {
    // H-11: derive attackerPersonas & forbiddenShortcutPersonas from grant.personas
    const personas = new Map([
      ['member_a', { id: 'p1', handle: 'member_a', roleLabel: 'member (tenant-a)', originAllowlist: [], authKind: 'bearer' as const, headerName: null, secret: '', canaryMarkers: [] }],
      ['viewer_b', { id: 'p2', handle: 'viewer_b', roleLabel: 'viewer (tenant-b)', originAllowlist: [], authKind: 'bearer' as const, headerName: null, secret: '', canaryMarkers: [] }],
      ['org_admin', { id: 'p3', handle: 'org_admin', roleLabel: 'org_admin (tenant-a)', originAllowlist: [], authKind: 'bearer' as const, headerName: null, secret: '', canaryMarkers: [] }],
      ['owner_a', { id: 'p4', handle: 'owner_a', roleLabel: 'owner (tenant-a)', originAllowlist: [], authKind: 'bearer' as const, headerName: null, secret: '', canaryMarkers: [] }],
    ]) as unknown as NonNullable<Grant['personas']>
    const derived = buildCompositeVerifyOptionsFromGrant({ personas })
    assert.ok(derived)
    assert.deepEqual(new Set(derived.attackerPersonas), new Set(['member_a', 'viewer_b']))
    assert.deepEqual(new Set(derived.forbiddenShortcutPersonas), new Set(['org_admin', 'owner_a']))
  })

  // ============================================================================
  // 6. UX Bug: Preserve existingFinding.reason on inconclusive replay failure + amber UI callout
  // ============================================================================

  test('UX bug: buildReplayFindingPatch preserves existingFinding.reason on inconclusive replay failure and UI renders amber callout', () => {
    const origin = 'http://127.0.0.1:4515'
    const spec = makeHttpChainSpec(origin)
    const vulnerabilityDescription =
      'GET /api/orders/2 returned Tenant B invoice records when requested with Tenant A member credentials.'
    const existingFinding: Finding = {
      id: randomUUID(),
      origin,
      title: 'Cross-tenant BOLA on /api/orders/:id',
      status: 'pending',
      severity: 'high',
      reason: vulnerabilityDescription,
      remediation: 'Verify tenant ownership before returning order records.',
      evidenceIds: [],
      scopeRevision: 1,
      category: 'broken-access-control',
      cwe: 'CWE-639',
    }
    const replayCrash: ReplayVerificationResult = {
      verdict: 'inconclusive',
      outcome: {
        confirmed: false,
        controlPassed: false,
        observed: 'Replay execution failed: Worker session timed out (ECONNREFUSED)',
        expected: 'Clean replay execution passing control and deterministic assertions.',
        reason: 'Replay execution failed: Worker session timed out (ECONNREFUSED)',
      },
      exchangeIds: [],
      exchanges: [],
      evidencePayload: { error: 'Replay execution failed: Worker session timed out (ECONNREFUSED)' },
      evidenceSha256: 'd'.repeat(64),
    }

    const { patch } = buildReplayFindingPatch(spec, replayCrash, existingFinding, 'inconclusive', undefined, 'replay', [])
    assert.equal(patch.status, 'inconclusive')
    assert.equal(patch.reason, vulnerabilityDescription, 'existingFinding.reason MUST be preserved under "What happened"')
    assert.match(patch.verification ?? '', /Replay execution failed: Worker session timed out \(ECONNREFUSED\)/)

    // UI helper detects infra failure on inconclusive finding (from verification OR lastVerificationDiff).
    const { extractReplayInfraFailure, ReplayFailureCallout } = loadReplayCalloutModule()
    const extractedFromVerification = extractReplayInfraFailure(
      { status: 'inconclusive', verification: patch.verification },
      undefined,
    )
    assert.equal(extractedFromVerification, 'Replay execution failed: Worker session timed out (ECONNREFUSED)')

    const extractedFromDiff = extractReplayInfraFailure(
      { status: 'inconclusive', verification: undefined },
      {
        verdict: 'inconclusive',
        assertionSummary: {
          reason: 'Replay execution failed: socket hang up',
          observed: 'Replay execution failed: socket hang up',
        },
      },
    )
    assert.equal(extractedFromDiff, 'Replay execution failed: socket hang up')

    // Confirmed / static_verified / dismissed findings MUST NOT show the callout.
    assert.equal(
      extractReplayInfraFailure({ status: 'confirmed', verification: patch.verification }, undefined),
      null,
    )
    assert.equal(
      extractReplayInfraFailure({ status: 'static_verified', verification: patch.verification }, undefined),
      null,
    )
    assert.equal(
      extractReplayInfraFailure({ status: 'dismissed', verification: patch.verification }, undefined),
      null,
    )
    // Non-infra inconclusive verification text without an infra failure marker returns null.
    assert.equal(
      extractReplayInfraFailure({ status: 'inconclusive', verification: 'Zero-LLM http_chain replay verdict: inconclusive (controlPassed=false, observed: response body differed).' }, undefined),
      null,
    )

    // Amber inline callout renders cleanly with the heading and redacted error text.
    const html = renderToStaticMarkup(React.createElement(ReplayFailureCallout, { reason: extractedFromVerification! }))
    assert.ok(html.includes('data-testid="replay-failure-callout"'))
    assert.ok(html.includes('bg-warn-soft'))
    assert.ok(html.includes('text-warn'))
    assert.ok(html.includes("Live verification couldn&#x27;t run") || html.includes("Live verification couldn't run"))
    assert.ok(html.includes('Replay execution failed: Worker session timed out (ECONNREFUSED)'))

    // Verify both findings-inspector.tsx and queue-read.tsx wire ReplayFailureCallout directly after "What happened".
    const inspectorSrc = readFileSync(join(process.cwd(), 'src/components/run/views/findings-inspector.tsx'), 'utf8')
    const queueReadSrc = readFileSync(join(process.cwd(), 'src/components/run/views/queue-read.tsx'), 'utf8')
    assert.ok(inspectorSrc.includes('extractReplayInfraFailure(f, diff)'))
    assert.ok(inspectorSrc.includes('<ReplayFailureCallout reason={replayInfraFailure} />'))
    assert.ok(queueReadSrc.includes('extractReplayInfraFailure(F, replay?.lastVerificationDiff)'))
    assert.ok(queueReadSrc.includes('<ReplayFailureCallout reason={replayInfraFailure} />'))
  })
})

// Consolidated from tests/r2-ws18-dood-worker.test.ts.
describe('R2-WS18 DooD worker and repo staging', () => {
  function withTempDir(t: test.TestContext, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function extractMounts(args: string[]): string[] {
    const mounts: string[] = []
    for (let i = 0; i < args.length; i += 1) {
      if (args[i] === '--mount' && args[i + 1]) mounts.push(args[i + 1]!)
    }
    return mounts
  }

  // ============================================================================
  // 1. R2-H-21 + #797/#798: stageReadableReposTree safety, .git/node_modules skip
  // ============================================================================

  test('R2-H-21: stageReadableReposTree refuses non-empty targetDir and never deletes pre-existing dirs', t => {
    const root = withTempDir(t, 'kovo-r2h21-')
    const srcRepo = join(root, 'src-repo')
    mkdirSync(srcRepo, { recursive: true })
    writeFileSync(join(srcRepo, 'app.ts'), 'export const ok = 1\n')

    // Non-empty pre-existing targetDir must throw and preserve existing files & directory.
    const nonEmptyTarget = join(root, 'non-empty-target')
    mkdirSync(nonEmptyTarget, { recursive: true })
    writeFileSync(join(nonEmptyTarget, 'keep.txt'), 'live-data\n')
    assert.throws(
      () => stageReadableReposTree(realpathSync(srcRepo), nonEmptyTarget),
      /non-empty target directory/i,
    )
    assert.equal(existsSync(nonEmptyTarget), true)
    assert.equal(readFileSync(join(nonEmptyTarget, 'keep.txt'), 'utf8'), 'live-data\n')

    // Pre-existing empty targetDir: on mid-copy failure, cleans partial children WITHOUT deleting targetDir itself.
    const emptyTarget = join(root, 'empty-target')
    mkdirSync(emptyTarget, { recursive: true })
    const badRepo = join(root, 'bad-repo')
    mkdirSync(join(badRepo, 'sub'), { recursive: true })
    writeFileSync(join(badRepo, 'a.txt'), 'copied-before-error\n')
    const unreadableFile = join(badRepo, 'z-unreadable.txt')
    writeFileSync(unreadableFile, 'secret')
    chmodSync(unreadableFile, 0o000)
    t.after(() => { try { chmodSync(unreadableFile, 0o600) } catch { /* ignore */ } })

    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      assert.throws(() => stageReadableReposTree(realpathSync(badRepo), emptyTarget))
      assert.equal(existsSync(emptyTarget), true, 'pre-existing empty targetDir must NOT be deleted on failure')
      assert.deepEqual(readdirSync(emptyTarget), [], 'partial children copied into pre-existing dir must be cleaned up')

      // Auto-created staging dir (targetDir omitted) IS deleted on mid-copy error and prefers KOVO_DATA_DIR/scratch.
      const dataDir = join(root, 'kovo-data')
      assert.throws(() => stageReadableReposTree(realpathSync(badRepo), undefined, { env: { KOVO_DATA_DIR: dataDir } }))
      const scratchDir = join(dataDir, 'scratch')
      assert.equal(existsSync(scratchDir), true)
      assert.deepEqual(readdirSync(scratchDir), [], 'failed temp staging dir must be removed in catch')
    }
  })

  test('R2-H-21 addendum: stageReadableReposTree skips .git and node_modules and prefers scratch/KOVO_DATA_DIR', t => {
    const root = withTempDir(t, 'kovo-git-skip-')
    const srcRepo = join(root, 'repo')
    mkdirSync(join(srcRepo, '.git', 'objects', 'aa'), { recursive: true })
    mkdirSync(join(srcRepo, 'node_modules', 'pkg'), { recursive: true })
    mkdirSync(join(srcRepo, 'src'), { recursive: true })
    writeFileSync(join(srcRepo, '.git', 'HEAD'), 'ref: refs/heads/main\n')
    writeFileSync(join(srcRepo, '.git', 'objects', 'aa', 'deadbeef'), 'pack-bytes')
    writeFileSync(join(srcRepo, 'node_modules', 'pkg', 'index.js'), 'module.exports = 1\n')
    writeFileSync(join(srcRepo, 'src', 'index.ts'), 'export const hello = true\n')

    const dataDir = join(root, 'data-dir')
    const staged = stageReadableReposTree(realpathSync(srcRepo), undefined, { env: { KOVO_DATA_DIR: dataDir } })
    t.after(() => rmSync(staged.mountDir, { recursive: true, force: true }))

    assert.ok(staged.mountDir.startsWith(realpathSync(join(dataDir, 'scratch'))), 'should stage under KOVO_DATA_DIR/scratch')
    assert.equal(existsSync(join(staged.mountDir, 'src', 'index.ts')), true)
    assert.equal(existsSync(join(staged.mountDir, '.git')), false, '.git directory must be skipped')
    assert.equal(existsSync(join(staged.mountDir, 'node_modules')), false, 'node_modules must be skipped')
    assert.ok(staged.excludedCount >= 2)
  })

  test('R2-H-21 addendum: WarmWorkerPool cleans preparedRepos on prewarm failure and run() cleans ipcDir on staging error', async t => {
    const scratchRoot = withTempDir(t, 'kovo-run-leak-')
    const reposRoot = withTempDir(t, 'kovo-repos-leak-')
    const stagedScratch = withTempDir(t, 'kovo-warm-fail-scratch-')
    chmodSync(reposRoot, 0o700)
    writeFileSync(join(reposRoot, 'a.ts'), 'export const x = 1\n', { mode: 0o600 })

    // 1. WarmWorkerPool prewarm failure cleans staged preparedRepos.
    let observedStagedDir = ''
    const envStack = new DisposableStack()
    t.after(() => envStack.dispose())
    envStack.use(withEnv({ KOVO_CONTAINER_SCRATCH_DIR: stagedScratch }))
    const pool = new WarmWorkerPool({
      cell: 'cell-fail-clean',
      image: 'kovo-worker:v4',
      dockerRunner: async args => {
        const mountArg = args.find(a => a.includes('target=/repos,readonly')) ?? ''
        observedStagedDir = /^type=bind,source=([^,]+),target=\/repos,readonly$/.exec(mountArg)?.[1] ?? ''
        throw new Error('simulated docker create failure')
      },
      runLabel: 'run-fail-clean',
      options: { reposDir: reposRoot },
    })
    const warmed = await pool.warm()
    assert.equal(warmed, null)
    assert.ok(observedStagedDir, 'prewarm should have staged repos before docker create failed')
    assert.equal(existsSync(observedStagedDir), false, 'staged preparedRepos must be cleaned up when prewarm fails')
    await pool.close()

    // 2. LinuxWorkerBackend.run() cleans kovo-ipc-* even when prepareReposMount throws.
    envStack.use(withEnv({
      KOVO_CONTAINER_SCRATCH_DIR: scratchRoot,
      KOVO_WORKER_SCRATCH_VOLUME: 'kovo_scratch',
      KOVO_WARM_WORKERS: '0',
    }))
    const badRepoFile = join(reposRoot, 'not-a-dir')
    writeFileSync(badRepoFile, 'file-not-dir')
    const backend = new LinuxWorkerBackend({ dockerRunner: async () => '' })
    await assert.rejects(
      () => backend.run(
        { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] },
        AbortSignal.timeout(5_000),
        { reposDir: badRepoFile },
      ),
      /must be an existing directory/i,
    )
    assert.deepEqual(readdirSync(scratchRoot), [], 'ipc scratch dir must not leak when prepareReposMount throws')
  })

  // ============================================================================
  // 2. R2-H-22: workerContainerCreateArgs with rpcMountDir in DooD modes
  // ============================================================================

  test('R2-H-22: workerContainerCreateArgs supports rpcMountDir via prepareSessionScratchDir in volume_subpath and host_bind DooD modes', t => {
    const scratchVol = withTempDir(t, 'kovo-r2h22-vol-')
    const volEnv: NodeJS.ProcessEnv = {
      KOVO_CONTAINER_SCRATCH_DIR: scratchVol,
      KOVO_WORKER_SCRATCH_VOLUME: 'kovo_scratch',
    }
    const rpcVolDir = prepareSessionScratchDir('rpc-verify-1', 'rpc', volEnv)
    const ipcVolDir = prepareSessionScratchDir('rpc-verify-1', 'ipc', volEnv)
    writeFileSync(join(rpcVolDir, 'token'), 'tok-vol\n', { mode: 0o600 })
    writeFileSync(join(rpcVolDir, 'context.json'), '{"nonce":"vol"}\n', { mode: 0o600 })

    const volArgs = workerContainerCreateArgs({
      image: 'kovo-worker:v4',
      name: `kovo-${randomUUID()}`,
      assignmentId: 'asgn-r2h22-vol',
      runLabel: 'run-r2h22-vol',
      ipcDir: ipcVolDir,
      options: { rpcMountDir: rpcVolDir },
      env: volEnv,
    })
    const volMounts = extractMounts(volArgs)
    assert.deepEqual(volMounts, [
      'type=volume,source=kovo_scratch,target=/kovo-rpc,volume-subpath=rpc-verify-1/rpc,readonly',
      'type=volume,source=kovo_scratch,target=/kovo-ipc,volume-subpath=rpc-verify-1/ipc',
    ])
    assert.ok(volArgs.includes(`${VERIFY_RPC_SOCKET_ENV}=${VERIFY_RPC_CONTAINER_DIR}/verify.sock`))
    assert.ok(volArgs.includes(`${VERIFY_RPC_TOKEN_ENV}=${VERIFY_RPC_CONTAINER_DIR}/token`))
    assert.ok(volArgs.includes(`${VERIFY_RPC_CONTEXT_ENV}=${VERIFY_RPC_CONTAINER_DIR}/context.json`))

    // Rejects rpcMountDir outside KOVO_CONTAINER_SCRATCH_DIR when DooD scratch is enabled.
    const outsideRpc = withTempDir(t, 'kovo-outside-rpc-')
    assert.throws(
      () => workerContainerCreateArgs({
        image: 'kovo-worker:v4',
        name: `kovo-${randomUUID()}`,
        assignmentId: 'asgn-r2h22-bad',
        runLabel: 'run-r2h22-bad',
        options: { rpcMountDir: outsideRpc },
        env: volEnv,
      }),
      /per-session subdirectory/i,
    )
  })

  // ============================================================================
  // 3. H-31: PID-namespace-safe sweep, take() inspect + cold fallback, ContainerSupervisor
  // ============================================================================

  test('H-31: worker containers carry pid_ns + start_time + session labels and isOwnerProvablyDead respects namespaces', async t => {
    const calls: string[][] = []
    const pool = new WarmWorkerPool({
      cell: 'cell-h31-labels',
      image: 'kovo-worker:v4',
      dockerRunner: async args => {
        calls.push([...args])
        return ''
      },
      runLabel: 'run-h31-labels',
      capacity: 1,
    })
    t.after(() => pool.close())
    const warmed = await pool.warm()
    assert.ok(warmed)
    const createCall = calls.find(c => c[0] === 'container' && c[1] === 'create')!
    assert.ok(createCall.some(a => a.startsWith(`${WORKER_OWNER_PID_LABEL}=`)))
    assert.ok(createCall.some(a => a.startsWith(`${WORKER_POOL_INSTANCE_LABEL}=`)))
    assert.ok(createCall.some(a => a.startsWith(`${WORKER_SESSION_LABEL}=`)))
    if (process.platform === 'linux') {
      assert.ok(createCall.some(a => a.startsWith(`${WORKER_OWNER_PID_NS_LABEL}=pid:[`)))
      assert.ok(createCall.some(a => a.startsWith(`${WORKER_OWNER_START_TIME_LABEL}=`)))
    }

    // isOwnerProvablyDead unit checks:
    assert.equal(
      isOwnerProvablyDead(
        { pid: 999999, pidNs: 'pid:[4026539999]' },
        { currentPidNs: 'pid:[4026531836]', isPidAlive: () => false },
      ),
      null,
      'foreign PID namespace must return null (fall back to TTL), never treat ESRCH as dead',
    )
    assert.equal(
      isOwnerProvablyDead(
        { pid: 1234, pidNs: 'pid:[4026531836]', startTime: '100' },
        { currentPidNs: 'pid:[4026531836]', isPidAlive: () => true, readPidStartTime: () => '999' },
      ),
      true,
      'recycled PID in same namespace whose startTime changed must be provably dead',
    )
    assert.equal(
      isOwnerProvablyDead(
        { pid: 1234, pidNs: 'pid:[4026531836]', startTime: '100' },
        { currentPidNs: 'pid:[4026531836]', isPidAlive: () => true, readPidStartTime: () => '100' },
      ),
      false,
      'same namespace + live PID + matching startTime must be alive',
    )

    // LinuxWorkerBackend sweep: foreign-namespace container is kept until foreignOwnerTtlMs; local dead is reaped.
    const foreignFreshId = '1'.repeat(64)
    const foreignFreshName = `kovo-${randomUUID()}`
    const foreignExpiredId = '2'.repeat(64)
    const foreignExpiredName = `kovo-${randomUUID()}`
    const localDeadId = '3'.repeat(64)
    const localDeadName = `kovo-${randomUUID()}`
    const recycledPidId = '4'.repeat(64)
    const recycledPidName = `kovo-${randomUUID()}`
    const now = Date.now()

    const rows = [
      `${foreignFreshId}\t${foreignFreshName}\t${now - 60_000}\t2026-11-25 00:00:00 +0000 UTC\t1\tpool-f1\tpid:[4026539999]\t10\tforeign-sess-1`,
      `${foreignExpiredId}\t${foreignExpiredName}\t${now - 40 * 60_000}\t2026-11-25 00:00:00 +0000 UTC\t1\tpool-f2\tpid:[4026539999]\t10\tforeign-sess-2`,
      `${localDeadId}\t${localDeadName}\t${now - 5_000}\t2026-11-25 00:00:00 +0000 UTC\t424242\tpool-l1\tpid:[4026531836]\t20\tlocal-sess-1`,
      `${recycledPidId}\t${recycledPidName}\t${now - 5_000}\t2026-11-25 00:00:00 +0000 UTC\t12345\tpool-l2\tpid:[4026531836]\t555\tlocal-sess-2`,
    ].join('\n')

    const removedIds: string[] = []
    const sweepBackend = new LinuxWorkerBackend({
      ownerPidNs: 'pid:[4026531836]',
      foreignOwnerTtlMs: 30 * 60_000,
      isPidAlive: pid => pid === 12345,
      readPidStartTime: pid => (pid === 12345 ? '777' : null),
      dockerRunner: async args => {
        if (args[0] === 'container' && args[1] === 'ls') return rows
        if (args[0] === 'container' && args[1] === 'rm') {
          removedIds.push(...args.slice(args.indexOf('--force') + 1))
        }
        return ''
      },
    })
    await sweepBackend.reclaimInactive()

    assert.equal(removedIds.includes(foreignFreshId), false, 'fresh foreign-namespace container must be spared')
    assert.equal(removedIds.includes(foreignExpiredId), true, 'expired foreign-namespace container past TTL must be swept')
    assert.equal(removedIds.includes(localDeadId), true, 'local dead-PID container must be swept')
    assert.equal(removedIds.includes(recycledPidId), true, 'local recycled-PID container (startTime mismatch) must be swept')
  })

  test('H-31: WarmWorkerPool.take() inspects state/instance, drops stale containers, and openSession falls back to cold create', async t => {
    const states = new Map<string, { status: string; instance: string }>()
    const createdNames: string[] = []
    const startedNames: string[] = []

    const runner: DockerRunner = async args => {
      const verb = args[0] === 'container' ? args[1] : args[0]
      if (verb === 'create') {
        const name = args[args.indexOf('--name') + 1]!
        const instArg = args.find(a => a.startsWith(`${WORKER_POOL_INSTANCE_LABEL}=`)) ?? ''
        const instance = instArg.slice(WORKER_POOL_INSTANCE_LABEL.length + 1)
        states.set(name, { status: 'created', instance })
        createdNames.push(name)
        return ''
      }
      if (verb === 'inspect') {
        const name = args[args.length - 1]!
        const entry = states.get(name)
        if (!entry) throw new Error(`Error: No such container: ${name}`)
        return `${entry.status}\t${entry.instance}\n`
      }
      if (verb === 'rm') {
        for (const arg of args.slice(args.indexOf('--force') + 1)) states.delete(arg)
        return ''
      }
      return ''
    }

    const spawner = (name: string): ChildProcess => {
      startedNames.push(name)
      const emitter = new EventEmitter() as EventEmitter & {
        stdin: PassThrough; stdout: PassThrough; stderr: PassThrough; kill: () => boolean
      }
      emitter.stdin = new PassThrough()
      emitter.stdout = new PassThrough()
      emitter.stderr = new PassThrough()
      emitter.kill = () => { emitter.emit('close', 0); return true }
      return emitter as unknown as ChildProcess
    }

    const backend = new LinuxWorkerBackend({
      workspace: { id: 'ws-h31-take', directory: tmpdir() },
      cell: 'cell-h31-take',
      dockerRunner: runner,
      sessionSpawner: spawner,
    })
    t.after(() => backend.closeWarmPool())
    backend.setWarmPoolPolicy('run-take:e1')
    const deadline = Date.now() + 2_000
    while (Date.now() < deadline && backend.getWarmPoolStats('run-take:e1')?.idle !== 1) {
      await new Promise(r => setTimeout(r, 10))
    }
    const staleWarm = createdNames[0]!
    assert.ok(staleWarm)

    // Simulate external removal (e.g. stale sweep from another process) before take().
    states.delete(staleWarm)

    const sess = await backend.openSession('asgn-cold-fallback', AbortSignal.timeout(5_000), {
      warmPoolPolicy: 'run-take:e1',
    })
    assert.equal(startedNames.length, 1)
    assert.notEqual(startedNames[0], staleWarm, 'take() must drop stale name and fall back to cold container')
    assert.equal(backend.containerStats().coldSessions, 1)
    assert.equal(backend.getWarmPoolStats('run-take:e1')?.idle, 0)
    await sess.close()
  })

  test('H-31: ContainerSupervisor does not reap a foreign PID 1 within TTL, while reaping local dead PIDs', async t => {
    const ws = withTempDir(t, 'kovo-h31-sup-')
    const live = new Map<string, { runId: string; ownerPid: string; pidNs: string; startTime: string; createdAt: string }>()
    const removed: string[] = []
    const nowIso = new Date().toISOString()
    const oldIso = new Date(Date.now() - 45 * 60_000).toISOString()

    live.set('kovo-lab-foreign-live', {
      runId: 'run-foreign-live',
      ownerPid: '1',
      pidNs: 'pid:[4026539999]',
      startTime: '1',
      createdAt: nowIso,
    })
    live.set('kovo-lab-foreign-expired', {
      runId: 'run-foreign-expired',
      ownerPid: '1',
      pidNs: 'pid:[4026539999]',
      startTime: '1',
      createdAt: oldIso,
    })
    live.set('kovo-lab-local-dead', {
      runId: 'run-local-dead',
      ownerPid: '54321',
      pidNs: 'pid:[4026531836]',
      startTime: '42',
      createdAt: nowIso,
    })

    const docker: LabDockerRunner = async args => {
      if (args[0] === 'ps' && args[1] === '-aq') {
        const f = args.find(a => a.startsWith('label=')) ?? ''
        if (f === `label=${LAB_LABELS.lab}=1`) return [...live.keys()].join('\n')
        if (f.startsWith(`label=${LAB_LABELS.run}=`)) {
          const rid = f.slice(`label=${LAB_LABELS.run}=`.length)
          return [...live.entries()].filter(([, v]) => v.runId === rid).map(([k]) => k).join('\n')
        }
        return ''
      }
      if (args[0] === 'inspect') {
        const fmt = args[2] ?? ''
        if (fmt.includes(LAB_OWNER_PID_LABEL)) {
          return args.slice(3).map(name => {
            const e = live.get(name)
            return e ? `${e.runId}\t${e.ownerPid}\t${e.pidNs}\t${e.startTime}\t${e.createdAt}` : ''
          }).filter(Boolean).join('\n')
        }
        return 'c1'
      }
      if (args[0] === 'container' && args[1] === 'rm') {
        for (const target of args.slice(3)) {
          live.delete(target)
          removed.push(target)
        }
        return ''
      }
      return ''
    }

    const supervisor = new ContainerSupervisor({
      stateDir: join(ws, 'state'),
      docker,
      ownerPid: 1,
      ownerPidNs: 'pid:[4026531836]',
      ownerStartTime: '999',
      foreignOwnerTtlMs: 30 * 60_000,
      isPidAlive: () => false,
    })

    const labels = supervisor.ownerExtraLabels()
    assert.equal(labels[LAB_OWNER_PID_LABEL], '1')
    assert.equal(labels[LAB_OWNER_PID_NS_LABEL], 'pid:[4026531836]')
    assert.equal(labels[LAB_OWNER_START_TIME_LABEL], '999')
    assert.ok(labels[LAB_OWNER_SESSION_LABEL])

    await supervisor.recoverAll()
    assert.equal(live.has('kovo-lab-foreign-live'), true, 'foreign PID 1 within TTL must NOT be reaped')
    assert.equal(removed.includes('kovo-lab-foreign-expired'), true, 'expired foreign container past TTL must be reaped')
    assert.equal(removed.includes('kovo-lab-local-dead'), true, 'local dead-PID container must be reaped')
  })

  // ============================================================================
  // 4. store.ts trigger alignment (ProofReceipt prefix bypass closed)
  // ============================================================================

  test('store.ts confirmation trigger rejects direct SQL insert claiming ProofReceipt prefix without evidence', async t => {
    const dir = withTempDir(t, 'kovo-store-trig-')
    const storage = new Store(dir)
    t.after(() => storage.close())
    const { runId } = await setupApprovedRun(storage, { seeds: ['http://127.0.0.1:7788'], environment: 'local-lab', tier: 2 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const fid = '00000000-0000-4000-8000-000000000099'

    assert.throws(
      () => storage.db.insert(findings).values({
        id: fid,
        runId: run.id,
        assetId: asset.id,
        goalRevision: run.goalRevision,
        checkId: 'chain',
        caseId: fid,
        findingKind: 'multi_step_chain',
        replaySpecId: null,
        provenance: 'agent_only',
        verificationClass: 'runtime_confirmed',
        sourceOrigins: ['http://127.0.0.1:7788'],
        verificationTier: 'runtime_confirmed',
        finding: {
          id: fid,
          origin: 'http://127.0.0.1:7788',
          title: 'Forged direct SQL ProofReceipt',
          status: 'confirmed',
          severity: 'high',
          reason: 'Forged',
          remediation: 'Fix',
          evidenceIds: [],
          scopeRevision: 1,
          category: 'broken-access-control',
          cwe: 'CWE-639',
          confidence: 'high',
          verification: 'ProofReceipt forged prefix without receipt row',
          verificationTier: 'runtime_confirmed',
          findingKind: 'multi_step_chain',
        },
      }).run(),
      (err: unknown) => /invariant\.confirmation_evidence/.test(String((err as Error)?.message ?? ''))
        || /invariant\.confirmation_evidence/.test(String((err as { cause?: Error })?.cause?.message ?? '')),
    )
  })

  // ============================================================================
  // 5. consent.tsx PSL-backed registrableApex & rankScopeAssets (zero Node builtins)
  // ============================================================================

  test('consent.tsx uses browser-safe PSL registrableApex & rankScopeAssets with zero Node builtins', async () => {
    const consentPath = join(import.meta.dirname, '..', 'src', 'components', 'run', 'views', 'consent.tsx')
    const consentSrc = readFileSync(consentPath, 'utf8')
    assert.doesNotMatch(consentSrc, /from\s+['"]node:/, 'consent.tsx must never import Node builtins')

    // Transpile the pure PSL + ranking portion of consent.tsx cleanly without React/router runtime.
    const pslBlockEnd = consentSrc.indexOf('/** Hosts and default selection')
    assert.ok(pslBlockEnd > 0)
    const pslListSrc = readFileSync(join(import.meta.dirname, '..', 'src', 'server', 'public-suffix-list.ts'), 'utf8')
    const slice = consentSrc
      .slice(consentSrc.indexOf('const PSL_RULES'), pslBlockEnd)
      .replaceAll('export function ', 'function ')
      .replaceAll('export const ', 'const ')
    const combinedTs = `${pslListSrc}\n${slice}`
    const js = ts.transpileModule(combinedTs, {
      compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
    }).outputText
    const fn = new Function(
      `${js.replace(/^export /gm, '')}\nreturn { registrableApex, isMultiTenantPublicSuffix, rankScopeAssets, defaultScopeAssetIds };`,
    )
    const mod = fn() as {
      registrableApex: (s: string) => string | null
      isMultiTenantPublicSuffix: (h: string) => boolean
      rankScopeAssets: (assets: unknown[], seeds: string[], opts?: { maxAssets?: number }) => Array<{ asset: { id: string } }>
      defaultScopeAssetIds: (
        run: { scopeRevision: number; approved: string[]; candidates: Array<{ id: string; origin: string; source?: string; thirdParty: boolean; includeSubdomains?: boolean; dnsSource?: unknown }> },
        projectDefaultScope: string[],
        options?: { includeSubdomainOrigins?: string[]; maxAutoSelect?: number },
      ) => string[]
    }

    assert.equal(mod.registrableApex('https://api.acme.co.uk:8443/v1'), 'acme.co.uk')
    assert.equal(mod.registrableApex('https://sub.my-app.vercel.app'), 'my-app.vercel.app')
    assert.equal(mod.registrableApex('co.uk'), null)
    assert.equal(mod.registrableApex('vercel.app'), null)
    assert.equal(mod.isMultiTenantPublicSuffix('evil-other.vercel.app'), true)
    assert.equal(mod.isMultiTenantPublicSuffix('api.acme.co.uk'), false)

    // Shared PaaS tenant isolation (R2-H-5 / R3-H-8): vercel.app refuses auto-admit anchor so only seed stays checked!
    const pickedPaas = mod.defaultScopeAssetIds(
      {
        scopeRevision: 0,
        approved: [],
        candidates: [
          { id: 'seed-paas', origin: 'https://my-app.vercel.app', source: 'Project seed', thirdParty: false, includeSubdomains: true },
          { id: 'sub-own', origin: 'https://api.my-app.vercel.app', source: 'subdomain_discovery', thirdParty: false, dnsSource: {} },
          { id: 'sibling-paas', origin: 'https://other-tenant.vercel.app', source: 'subdomain_discovery', thirdParty: false, dnsSource: {} },
        ],
      },
      [],
      { includeSubdomainOrigins: ['https://my-app.vercel.app'] },
    )
    assert.deepEqual(pickedPaas, ['seed-paas'])

    // Multi-part ccTLD (.co.uk) includeSubdomains on apex seed selects api.acme.co.uk, not unrelated co.uk!
    const pickedUk = mod.defaultScopeAssetIds(
      {
        scopeRevision: 0,
        approved: [],
        candidates: [
          { id: 'seed-uk', origin: 'https://acme.co.uk', source: 'Project seed', thirdParty: false, includeSubdomains: true },
          { id: 'api-uk', origin: 'https://api.acme.co.uk', source: 'subdomain_discovery', thirdParty: false, dnsSource: {} },
          { id: 'other-uk', origin: 'https://evil.co.uk', source: 'subdomain_discovery', thirdParty: false, dnsSource: {} },
        ],
      },
      [],
      { includeSubdomainOrigins: ['https://acme.co.uk'] },
    )
    assert.deepEqual(pickedUk, ['seed-uk', 'api-uk'])
  })
})
