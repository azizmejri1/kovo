/**
 * R10 Move 4: Worker throughput & stall-ceiling hardening tests.
 *
 * Verifies:
 *  1. Tighter provider stream timeouts (`defaultFirstEventTimeoutMs = 45_000`,
 *     `defaultIdleTimeoutMs = 60_000`) while honoring explicit option and env overrides.
 *  2. Tighter chain / multi-hop wall-clock caps (`180_000` / `210_000`) in `exec-dispatch.ts`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'

import {
  CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS,
  MULTI_HOP_CHAIN_DEFAULT_WALL_CLOCK_MS,
  MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS,
  resolveAssignmentBudget,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  defaultFirstEventTimeoutMs,
  defaultIdleTimeoutMs,
  provider,
  type ProviderConfig,
} from '../src/server/runtime/llm/provider.ts'

function makeProviderConfig(endpoint: string, overrides: Partial<ProviderConfig> = {}): ProviderConfig {
  return {
    name: 'Test-OpenRouter',
    endpoint,
    model: 'test/flash-model',
    protocol: 'responses',
    key: 'sk-test-r10-throughput-1234',
    contextWindow: 128_000,
    maxTokens: 4_096,
    thinkingLevel: 'off',
    roleAffinity: 'tactical',
    ...overrides,
  }
}

describe('R10 Move 4: Provider stream stall defaults and overrides', () => {
  test('tightens defaultFirstEventTimeoutMs to 45s and defaultIdleTimeoutMs to 60s', () => {
    assert.equal(defaultFirstEventTimeoutMs, 45_000)
    assert.equal(defaultIdleTimeoutMs, 60_000)
  })

  test('honors explicit option overrides and env overrides for first-event and idle timeouts', async t => {
    const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
    const prevFirst = process.env.KOVO_PROVIDER_FIRST_EVENT_TIMEOUT_MS
    const prevIdle = process.env.KOVO_PROVIDER_IDLE_TIMEOUT_MS
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    t.after(() => {
      if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
      else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
      if (prevFirst === undefined) delete process.env.KOVO_PROVIDER_FIRST_EVENT_TIMEOUT_MS
      else process.env.KOVO_PROVIDER_FIRST_EVENT_TIMEOUT_MS = prevFirst
      if (prevIdle === undefined) delete process.env.KOVO_PROVIDER_IDLE_TIMEOUT_MS
      else process.env.KOVO_PROVIDER_IDLE_TIMEOUT_MS = prevIdle
    })

    // Hang before response headers so firstEventTimeoutMs fires predictably.
    const hangServer = createServer((req) => {
      req.resume()
    }).listen(0, '127.0.0.1')
    await once(hangServer, 'listening')
    t.after(async () => {
      hangServer.closeAllConnections()
      await new Promise<void>(resolve => hangServer.close(() => resolve()))
    })
    const port = (hangServer.address() as AddressInfo).port
    const cfg = makeProviderConfig(`http://127.0.0.1:${port}`)

    // (a) Env override works when option is omitted.
    process.env.KOVO_PROVIDER_FIRST_EVENT_TIMEOUT_MS = '120'
    process.env.KOVO_PROVIDER_IDLE_TIMEOUT_MS = '250'
    const envProv = provider(cfg, 'worker-investigation', { maxTransportRetries: 0 })
    const t0 = Date.now()
    const envStream = envProv.models.stream(
      envProv.model,
      { systemPrompt: 'Wait for headers.', messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }] },
    )
    for await (const _ev of envStream) { /* consume */ }
    const envRes = await envStream.result()
    const envElapsed = Date.now() - t0
    assert.equal(envRes.stopReason, 'error', 'env firstEventTimeoutMs override must abort stalled stream')
    assert.ok(envElapsed < 1_500, `expected env firstEventTimeoutMs (~120ms) abort, took ${envElapsed}ms`)

    // (b) Explicit option override takes precedence over a long env value.
    process.env.KOVO_PROVIDER_FIRST_EVENT_TIMEOUT_MS = '30000'
    const optProv = provider(cfg, 'worker-investigation', {
      firstEventTimeoutMs: 110,
      idleTimeoutMs: 250,
      maxTransportRetries: 0,
    })
    const t1 = Date.now()
    const optStream = optProv.models.stream(
      optProv.model,
      { systemPrompt: 'Wait for headers.', messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }] },
    )
    for await (const _ev of optStream) { /* consume */ }
    const optRes = await optStream.result()
    const optElapsed = Date.now() - t1
    assert.equal(optRes.stopReason, 'error', 'explicit firstEventTimeoutMs override must abort stalled stream')
    assert.ok(optElapsed < 1_500, `expected option firstEventTimeoutMs (~110ms) abort, took ${optElapsed}ms`)
  })
})

describe('R10 Move 4: Bounded worker wall-clock ceiling & stall credit', () => {
  test('tightens chain and multi-hop wall-clock caps to 180s and 210s', () => {
    assert.equal(CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS, 180_000)
    assert.equal(MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS, 210_000)
    assert.ok(MULTI_HOP_CHAIN_DEFAULT_WALL_CLOCK_MS <= MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS)

    const multiHop = resolveAssignmentBudget(
      { budgetClass: 'multi_hop_chain' },
      { baseMaxTurns: 30, baseWallClockMs: 180_000, runDurationMs: 1_800_000 },
    )
    assert.equal(multiHop.wallClockMs, 210_000)

    const multiStep = resolveAssignmentBudget(
      { budgetClass: 'multi_step', dependsOnFactIds: ['f1'] },
      { baseMaxTurns: 30, baseWallClockMs: 240_000, runDurationMs: 1_800_000 },
    )
    assert.equal(multiStep.wallClockMs, 180_000)
  })
})
